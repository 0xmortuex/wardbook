import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from wardbook import config, journal
from wardbook.__main__ import cli, run
from wardbook.codec import Invalid, canonical, parse
from wardbook.events import normalize, read_input

BASE = Path(__file__).resolve().parents[1]
FIX = BASE / "fixtures"
CONF = BASE / "wardbook.toml"
try:
    KEYGEN = config.ssh_keygen()
except Invalid:
    KEYGEN = None


class WardbookTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.root = self.tmp / "journal"
        self.cfg = config.load(CONF)
        journal.init(self.root)

    def call(self, *args):
        return run(cli().parse_args([str(a) for a in args]))

    def ingest(self, filename="events.jsonl", *args):
        return self.call("ingest", self.root, FIX / filename, "--config", CONF, *args)

    def view(self, view, *args):
        return self.call("query", self.root, view, *args)

    def test_views_provenance_and_redaction(self):
        self.assertEqual(18, self.ingest()["accepted"])
        self.assertEqual(2, self.view("executions")["count"])
        self.assertEqual(2, self.view("outbound")["count"])
        self.assertEqual(3, self.view("installs")["count"])
        self.assertEqual(1, self.view("files")["count"])
        downloads = self.view("downloads")
        self.assertEqual({"inferred", "observed"}, {r["evidence"]["basis"] for r in downloads["records"]})
        self.assertEqual(1, self.view("outbound", "--remote-ip", "192.0.2.10")["count"])
        self.assertEqual(1, self.view("executions", "--process-guid", "p1")["count"])
        stored = next(self.root.glob("*.seg")).read_bytes()
        self.assertNotIn(b"fixture_token", stored)
        self.assertNotIn(b"sensitive fixture", stored)
        self.assertIn(b"example.org", stored)
        self.assertEqual("local chain only", self.call("verify", self.root)["assurance"])

    def test_rule_match_near_match_and_missing_field(self):
        self.ingest()
        r = self.view("detections", "--rule", "defender-state-v1")
        self.assertEqual(["match", "no_match", "unevaluable"], [v["evidence"]["action"] for v in r["records"]])

    def test_gap_for_empty_search_and_overlap(self):
        self.ingest()
        q = self.view("executions", "--since", "2026-01-01T10:15:00Z", "--until", "2026-01-01T10:30:00Z")
        self.assertEqual((0, "known gaps"), (q["count"], q["coverage"]))
        self.assertEqual(0, self.view("gaps", "--since", "2026-01-01T12:00:00Z")["count"])
        with self.assertRaises(Invalid):
            self.view("all", "--since", "2026-01-02T00:00:00Z", "--until", "2026-01-01T00:00:00Z")

    def test_replay_and_collision(self):
        result = self.ingest()
        again = self.ingest()
        self.assertEqual((0, 18, result["digest"]), (again["accepted"], again["duplicates"], again["digest"]))
        doc = json.loads((FIX / "events.jsonl").read_text().splitlines()[0])
        doc["data"]["pid"] = 42
        clash = normalize(doc, self.cfg)
        fresh = dict(clash, key="e" * 64)
        result = journal.append(self.root, [clash, fresh])
        self.assertEqual((2, 0, 0, 1), (result["accepted"], result["duplicates"], result["rejected"], result["conflicts"]))
        self.assertEqual([], self.rejections())
        gap = self.conflicts()[-1]["fields"]
        self.assertEqual(("source identity reused with different evidence; check source epoch", clash["key"],
                          clash["source"], hashlib.sha256(canonical(clash)).hexdigest(), str(len(canonical(clash)))),
                         (gap["reason"], gap["key"], gap["source"], gap["sha256"], gap["bytes"]))
        again = journal.append(self.root, [clash, fresh])
        self.assertEqual((0, 2, 0, result["sequence"]),
                         (again["accepted"], again["duplicates"], again["rejected"], again["sequence"]))

    def conflicts(self):
        return [r["evidence"] for r in journal.inspect(self.root, include_events=True).events
                if r["evidence"]["action"] == "evidence_conflict"]

    def test_decoy_cannot_displace_real_event(self):
        # Reviewer reproduction: a harmless decoy claims the predictable key of a future native record.
        real = next(read_input(FIX / "events.jsonl", self.cfg))
        decoy = dict(real, fields={"note": "harmless"})
        self.assertEqual(1, journal.append(self.root, [decoy])["accepted"])
        result = journal.append(self.root, [real])
        self.assertEqual((1, 0, 0, 1), (result["accepted"], result["duplicates"], result["rejected"], result["conflicts"]))
        stored = {r["evidence"]["key"]: r["evidence"] for r in journal.inspect(self.root, include_events=True).events}
        derived = hashlib.sha256(canonical(["conflicting-evidence-v1", real["key"], journal.evidence_hash(real)])).hexdigest()
        self.assertEqual(decoy, stored[real["key"]])
        kept = stored[derived]
        self.assertEqual({"original_key": real["key"], "reason": "source identity reused with different evidence; check source epoch"},
                         kept["conflict"])
        self.assertEqual(real, {**{k: v for k, v in kept.items() if k != "conflict"}, "key": real["key"]})
        note = self.conflicts()
        self.assertEqual(1, len(note))
        self.assertEqual((real["key"], derived), (note[0]["fields"]["key"], note[0]["fields"]["stored_as"]))
        self.assertIn("evidence_conflict", [g["evidence"]["action"] for g in self.view("gaps")["records"]])
        self.assertEqual(3, self.call("verify", self.root)["events"])
        for _ in range(2):
            again = journal.append(self.root, [real, decoy])
            self.assertEqual((0, 2, 0, result["sequence"]),
                             (again["accepted"], again["duplicates"], again["rejected"], again["sequence"]))
        # A third version of the same key is kept too, under its own derived key.
        third = dict(real, fields={"note": "third"})
        self.assertEqual(1, journal.append(self.root, [third])["conflicts"])
        self.assertEqual(2, len(self.conflicts()))
        self.assertEqual(5, self.call("verify", self.root)["events"])

    def test_conflicting_event_too_large_to_keep_is_rejected(self):
        real = next(read_input(FIX / "events.jsonl", self.cfg))
        journal.append(self.root, [dict(real, fields={})])
        huge = dict(real, fields={"blob": "x" * journal.MAX_PAYLOAD})
        result = journal.append(self.root, [huge])
        self.assertEqual((0, 1, 0), (result["accepted"], result["rejected"], result["conflicts"]))
        self.assertEqual("evidence too large for a journal frame", self.rejections()[0]["fields"]["reason"])

    def rejections(self):
        return [r["evidence"] for r in journal.inspect(self.root, include_events=True).events
                if r["evidence"]["action"] == "event_rejected"]

    def leftovers(self):
        return sorted(p.name for p in self.root.iterdir() if p.suffix in {".pending", ".orphan"})

    def test_oversized_event_becomes_gap_and_rest_of_batch_commits(self):
        # Reviewer reproduction: retries used to leave orphans and a pending file and record nothing.
        items = list(read_input(FIX / "events.jsonl", self.cfg))
        huge = dict(items[0], key="a" * 64, fields={"blob": "x" * journal.MAX_PAYLOAD})
        for attempt in range(3):
            result = journal.append(self.root, items[:2] + [huge] + items[2:])
            self.assertEqual(1, result["rejected"])
            self.assertEqual([], self.leftovers())
        self.assertEqual(len(items), len(journal.inspect(self.root).keys) - 1)
        rec = self.rejections()
        self.assertEqual(1, len(rec))
        self.assertEqual(("evidence too large for a journal frame", "a" * 64, hashlib.sha256(canonical(huge)).hexdigest()),
                         (rec[0]["fields"]["reason"], rec[0]["fields"]["key"], rec[0]["fields"]["sha256"]))
        self.assertIn("event_rejected", [r["evidence"]["action"] for r in self.view("gaps")["records"]])

    def test_frame_size_limit_is_exact(self):
        identity = journal.identity(self.root)
        base = dict(next(read_input(FIX / "events.jsonl", self.cfg)), fields={"pad": ""})
        payload = {**identity, "seq": "1", "segment": f"{1:012}.seg", "ingested": "2026-01-01T00:00:00.000000Z",
                   "kind": "event", "evidence": base}
        limit = len(canonical(payload)) + 100
        with patch("wardbook.journal.MAX_PAYLOAD", limit):
            over = journal.append(self.root, [dict(base, fields={"pad": "x" * 101})])
            self.assertEqual((0, 1, 1), (over["accepted"], over["rejected"], len(self.rejections())))
            other = self.tmp / "other"
            journal.init(other)
            fits = journal.append(other, [dict(base, fields={"pad": "x" * 100})])
            self.assertEqual((1, 0, "2"), (fits["accepted"], fits["rejected"], fits["sequence"]))

    def test_bad_keys_and_noncanonical_evidence_are_rejected(self):
        good = next(read_input(FIX / "events.jsonl", self.cfg))
        bad = [dict(good, key="A" * 64), dict(good, key="a" * 63), dict(good, key=7), {"source": "x"},
               "not an event", dict(good, key="b" * 64, fields={"ratio": 1.5}), dict(good, key="c" * 64, fields={1: "x"})]
        result = journal.append(self.root, bad + [good])
        self.assertEqual((1, 7), (result["accepted"], result["rejected"]))
        reasons = [r["fields"]["reason"] for r in self.rejections()]
        self.assertEqual(["invalid event key"] * 5 + ["evidence is not canonical JSON"] * 2, reasons)
        self.assertEqual("A" * 64, self.rejections()[0]["fields"]["key"])
        self.assertEqual([], self.leftovers())
        self.assertEqual(8, self.call("verify", self.root)["events"])

    def test_rejected_bad_input_replays_as_duplicate(self):
        # Reviewer reproduction: three replays of the same bad input used to add three entries.
        good = next(read_input(FIX / "events.jsonl", self.cfg))
        bad = [dict(good, key="A" * 64), "not an event", dict(good, key="b" * 64, fields={"ratio": 1.5}),
               dict(good, key="c" * 64, fields={1: "x", "s": "\ud800"})]
        first = journal.append(self.root, bad)
        for _ in range(2):
            again = journal.append(self.root, bad)
            self.assertEqual((4, first["sequence"]), (again["rejected"], again["sequence"]))
        rec = [r["fields"] for r in self.rejections()]
        self.assertEqual(4, len(rec))
        self.assertEqual(["canonical-json", "canonical-json", "wardbook-stable-v1", "wardbook-stable-v1"],
                         [r["digest_of"] for r in rec])
        self.assertEqual((hashlib.sha256(canonical(bad[0])).hexdigest(), str(len(canonical(bad[0])))),
                         (rec[0]["sha256"], rec[0]["bytes"]))
        self.assertEqual(hashlib.sha256(journal.stable(bad[3])).hexdigest(), rec[3]["sha256"])
        # Dictionary order does not change the stable form; a changed value does.
        self.assertEqual(journal.stable({1: "x", "s": 2.5}), journal.stable({"s": 2.5, 1: "x"}))
        self.assertNotEqual(journal.stable({1: "x"}), journal.stable({"1": "x"}))

    @unittest.skipUnless(os.name == "nt", "Windows refuses to replace a file that is open")
    def test_publish_waits_briefly_for_a_reader_and_raises_other_errors_at_once(self):
        from types import SimpleNamespace
        from wardbook import codec
        new, dest = self.tmp / "status.tmp", self.tmp / "status.json"
        dest.write_bytes(b"old")
        new.write_bytes(b"new")
        reader = dest.open("rb")  # e.g. the status command reading the heartbeat: no delete sharing
        slept = []

        def sleep(delay):  # the reader finishes during the first back-off
            slept.append(delay)
            reader.close()
        with patch.object(codec, "time", SimpleNamespace(sleep=sleep)):
            codec.publish(new, dest)
        self.assertEqual(([codec.IN_USE_DELAYS[0]], b"new", False), (slept, dest.read_bytes(), new.exists()))
        calls = []

        def broken(src, dst):
            calls.append(dst)
            raise OSError(None, "The device is not ready", None, 21)
        new.write_bytes(b"newer")
        with patch.object(codec.os, "replace", broken), patch.object(codec, "time", SimpleNamespace(sleep=sleep)):
            with self.assertRaises(OSError):
                codec.publish(new, dest)
        self.assertEqual((1, 1, b"new"), (len(calls), len(slept), dest.read_bytes()))

    def test_segment_publication_never_overwrites(self):
        from wardbook.codec import publish_new
        old, new = self.tmp / "old", self.tmp / "new"
        old.write_bytes(b"committed")
        new.write_bytes(b"later")
        with self.assertRaises(FileExistsError):
            publish_new(new, old)
        self.assertEqual((b"committed", b"later"), (old.read_bytes(), new.read_bytes()))
        # A stale writer reaching publication with a name already taken (exists() check bypassed) fails closed.
        stale = journal.inspect(self.root)
        self.ingest()
        seg = next(self.root.glob("*.seg"))
        before = seg.read_bytes()
        with patch.object(Path, "exists", return_value=False):
            with self.assertRaisesRegex(Invalid, "segment already exists"):
                journal.commit(self.root, stale, [dict(next(read_input(FIX / "events.jsonl", self.cfg)), key="d" * 64)])
        self.assertEqual(before, seg.read_bytes())
        self.assertEqual(1, self.call("verify", self.root)["pending"])
        self.ingest()
        self.assertEqual(19, self.call("verify", self.root)["events"])

    @unittest.skipIf(os.name == "nt", "POSIX only: Windows cannot delete or replace a lock file that is held open")
    def test_replaced_writer_lock_is_refused(self):
        real, path = journal._lock, self.root / "writer.lock"

        def swap(handle, acquire):
            if acquire:
                path.unlink()
                path.touch()
            real(handle, acquire)
        with patch("wardbook.journal._lock", side_effect=swap):
            with self.assertRaisesRegex(Invalid, "no longer refers"):
                with journal.writer(self.root):
                    pass

    @unittest.skipIf(os.name == "nt", "POSIX only: Windows cannot delete a lock file that is held open")
    def test_deleted_writer_lock_cannot_overwrite_segment(self):
        event = dict(next(read_input(FIX / "events.jsonl", self.cfg)), key="d" * 64)
        with journal.writer(self.root):
            stale = journal.inspect(self.root)
            (self.root / "writer.lock").unlink()
            self.ingest()  # A second writer gets in through the recreated lock file.
            seg = next(self.root.glob("*.seg"))
            before = seg.read_bytes()
            with patch.object(Path, "exists", return_value=False):
                with self.assertRaisesRegex(Invalid, "segment already exists"):
                    journal.commit(self.root, stale, [event])
        self.assertEqual(before, seg.read_bytes())
        self.ingest()
        actions = [r["evidence"]["action"] for r in journal.inspect(self.root, include_events=True).events]
        self.assertEqual((1, 1), (actions.count("writer_lock_recreated"), actions.count("staged_batch_recovered")))

    def test_planted_journal_entries_are_recorded_once_and_left_in_place(self):
        name = "0" * 8 + "-0000-4000-8000-" + "0" * 12
        (self.root / "junk.pending").write_bytes(b"planted")
        (self.root / (name + ".orphan")).mkdir()
        (self.root / ("1" + name[1:] + ".pending")).mkdir()
        (self.root / ("2" + name[1:] + ".pending")).write_bytes(b"torn")
        (self.root / ("2" + name[1:] + ".orphan")).write_bytes(b"older")
        planted = sorted(p.name for p in self.root.iterdir())
        self.assertEqual(18, self.ingest()["accepted"])
        self.assertEqual(18, self.ingest()["duplicates"])
        self.assertEqual(planted, sorted(p.name for p in self.root.iterdir() if p.suffix != ".seg"))
        actions = [r["evidence"]["action"] for r in journal.inspect(self.root, include_events=True).events]
        self.assertEqual(4, actions.count("journal_entry_unexpected"))
        self.assertEqual(1, actions.count("staged_batch_recovered"))
        self.assertEqual(23, self.call("verify", self.root)["events"])

    def test_missing_writer_lock_is_recreated_and_recorded(self):
        (self.root / "writer.lock").unlink()
        self.assertEqual(18, self.ingest()["accepted"])
        self.assertTrue((self.root / "writer.lock").is_file())
        self.ingest()
        actions = [r["evidence"]["action"] for r in journal.inspect(self.root, include_events=True).events]
        self.assertEqual(1, actions.count("writer_lock_recreated"))
        with self.assertRaises(FileNotFoundError):
            with journal.writer(self.tmp):
                pass

    def test_writer_unlocks_before_closing(self):
        calls = []
        real = journal._lock
        with patch("wardbook.journal._lock", side_effect=lambda h, a: (calls.append((a, h.closed)), real(h, a))):
            with journal.writer(self.root):
                pass
        self.assertEqual([(True, False), (False, False)], calls)
        for _ in range(200):
            with journal.writer(self.root, timeout=0):
                pass

    def test_timestamp_and_key_types_raise_invalid(self):
        from wardbook.codec import timestamp
        for value in ("0001-01-01T00:00:00+01:00", "\ud800", 5, "2026-01-01T00:00:00"):
            with self.assertRaises(Invalid):
                timestamp(value)
        with self.assertRaises(Invalid):
            canonical({1: "x"})

    def test_verifier_executable_must_be_absolute_existing_file(self):
        for bad in ("ssh-keygen", self.tmp / "absent.exe"):
            with self.assertRaisesRegex(Invalid, "absolute path"):
                config.ssh_keygen(bad)

    @unittest.skipUnless(KEYGEN, "OpenSSH required at its system location")
    def test_planted_ssh_keygen_cannot_forge_or_sign(self):
        key = self.tmp / "test-key"
        subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", key], check=True, capture_output=True, timeout=20)
        signer = self.tmp / "signers"
        signer.write_text("wardbook-owner " + key.with_suffix(".pub").read_text())
        plant = self.tmp / "plant"
        plant.mkdir()
        if os.name == "nt":
            (plant / "ssh-keygen.bat").write_text("@exit /b 0\r\n")
        else:
            fake = plant / "ssh-keygen"
            fake.write_text("#!/bin/sh\nexit 0\n")
            fake.chmod(0o755)
        data = self.tmp / "data"
        data.write_bytes(b"forged")
        Path(str(data) + ".sig").write_text("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n")
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(plant)
        with patch.dict(os.environ, {"PATH": str(plant) + os.pathsep + os.environ.get("PATH", "")}):
            self.assertEqual(plant.resolve(), Path(shutil.which("ssh-keygen")).resolve().parent)
            with self.assertRaisesRegex(Invalid, "signature"):
                config.signature(b"forged", str(data) + ".sig", signer, "wardbook-checkpoint-v1")
            self.ingest()
            # The planted program would "sign" without writing a signature; success proves the system binary ran.
            result = self.call("anchor", self.root, "--store", self.tmp / "custody", "--key", key, "--signers", signer)
            self.assertEqual("anchored", result["status"])

    def test_native_windows_and_linux(self):
        self.ingest("security.xml", "--format", "windows-xml", "--epoch", "host1.boot1")
        r = self.view("outbound")["records"][0]["evidence"]
        self.assertEqual(("42", 765, 443), (r["record"], r["fields"]["pid"], r["fields"]["remote_port"]))
        self.ingest("dpkg.log", "--format", "dpkg", "--epoch", "guest.dpkg-1", "--utc-offset", "+03:00")
        r = self.view("installs")["records"][0]["evidence"]
        self.assertEqual(("installed_state", "2026-01-01T09:00:02.000000Z"), (r["action"], r["occurred"]))

    def test_rejected_inputs_private_and_replayable(self):
        path = self.tmp / "invalid.jsonl"
        path.write_bytes(b'{"secret":"private","secret":0}\n' + b'x' * 75000 + b'\n' +
                         b'\xff\n' + (FIX / "events.jsonl").read_bytes().splitlines()[0] + b'\n')
        result = self.call("ingest", self.root, path, "--config", CONF)
        self.assertEqual(4, result["accepted"])
        self.assertEqual(3, self.view("gaps")["count"])
        self.assertNotIn(b"private", next(self.root.glob("*.seg")).read_bytes())
        self.assertEqual(4, self.call("ingest", self.root, path, "--config", CONF)["duplicates"])

    def test_torn_staging_recover_replay(self):
        # Interrupt after data fsync and before the directory publishes the batch.
        with patch("wardbook.journal.publish", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                self.ingest()
        self.assertEqual(0, journal.inspect(self.root).sequence)
        self.assertEqual(1, self.call("verify", self.root)["pending"])
        pending = next(self.root.glob("*.pending"))
        pending.write_bytes(pending.read_bytes()[:43])
        self.ingest()
        orphan = next(self.root.glob("*.orphan"))
        rec = self.view("gaps")["records"][0]["evidence"]
        self.assertEqual(hashlib.sha256(orphan.read_bytes()).hexdigest(), rec["fields"]["sha256"])
        self.assertEqual("43", rec["fields"]["bytes"])
        self.assertEqual(0, self.ingest()["accepted"])
        self.assertEqual(19, self.call("verify", self.root)["events"])

    def test_durable_prefix_after_mid_import_failure(self):
        items = list(read_input(FIX / "events.jsonl", self.cfg))
        with patch("wardbook.journal.MAX_BATCH", 3):
            def interrupted():
                yield from items[:5]
                raise OSError("interrupted read")
            with self.assertRaises(OSError):
                journal.append(self.root, interrupted())
        self.assertEqual(3, len(journal.inspect(self.root).keys))
        result = journal.append(self.root, items)
        self.assertEqual((12, 3), (result["accepted"], result["duplicates"]))

    def test_corrupt_committed_segment_fails_closed(self):
        self.ingest()
        seg = next(self.root.glob("*.seg"))
        raw = bytearray(seg.read_bytes())
        raw[45] ^= 1
        seg.write_bytes(raw)
        for fn in [lambda: self.call("verify", self.root), lambda: self.view("all"), self.ingest]:
            with self.assertRaises(Invalid):
                fn()
        self.assertEqual(raw, seg.read_bytes())

    def test_trusted_prefix_detects_suffix_deletion(self):
        self.ingest()
        first = self.call("checkpoint", self.root)
        self.ingest("security.xml", "--format", "windows-xml", "--epoch", "host.boot1")
        latest = self.call("checkpoint", self.root)
        journal.inspect(self.root, checkpoint=first)
        max(self.root.glob("*.seg")).unlink()
        journal.inspect(self.root)
        with self.assertRaises(Invalid):
            journal.inspect(self.root, checkpoint=latest)

    def test_checkpoint_of_another_journal_is_refused(self):
        self.ingest()
        own = self.call("checkpoint", self.root)
        journal.inspect(self.root, checkpoint=own)
        with self.assertRaisesRegex(Invalid, "another stream"):
            journal.inspect(self.root, checkpoint=dict(own, stream="00000000-0000-4000-8000-000000000000"))

    def test_valid_segment_from_a_fork_breaks_the_chain(self):
        # Every digest inside the planted segment is right; only its link to the segment before it is wrong.
        self.ingest()
        fork = self.tmp / "fork"
        fork.mkdir()
        shutil.copy2(self.root / journal.META, fork / journal.META)
        (fork / "writer.lock").touch()
        items = list(read_input(FIX / "events.jsonl", self.cfg))
        journal.append(fork, [dict(items[0], key="a" * 64)] + items[1:])
        for root, key in ((self.root, "b"), (fork, "c")):
            journal.append(root, [dict(items[0], key=key * 64)])
            journal.inspect(root)
        shutil.copy2(max(fork.glob("*.seg")), max(self.root.glob("*.seg")))
        with self.assertRaisesRegex(Invalid, "broken journal chain"):
            journal.inspect(self.root)

    def test_checkpoint_output_is_exclusive(self):
        self.ingest()
        path = self.tmp / "candidate.json"
        candidate = self.call("checkpoint", self.root, "--output", path)
        self.assertEqual(candidate, parse(path.read_bytes()))
        with self.assertRaises(FileExistsError):
            self.call("checkpoint", self.root, "--output", path)
        self.assertEqual(candidate, parse(path.read_bytes()))

    def test_inventory_interval_and_invalid_unicode(self):
        self.ingest()
        during = self.view("installs", "--since", "2026-01-01T10:30:00Z", "--until", "2026-01-01T11:00:00Z")
        self.assertEqual(["package_appeared"], [r["evidence"]["action"] for r in during["records"]])
        doc = json.loads((FIX / "events.jsonl").read_text().splitlines()[0])
        doc["data"]["image"] = chr(0xD800)
        path = self.tmp / "bad-unicode.jsonl"
        # Same native locator as the line already ingested: a different execution there is kept and flagged.
        path.write_bytes(json.dumps(doc).encode("ascii"))
        result = self.call("ingest", self.root, path, "--config", CONF)
        self.assertEqual((1, 0, 1), (result["accepted"], result["rejected"], result["conflicts"]))
        self.assertIn("reused with different evidence", self.conflicts()[-1]["fields"]["reason"])
        # A fresh locator: an odd image must not hide the execution; it is stored escaped and flagged.
        doc["record"] = "surrogate-1"
        path.write_bytes(json.dumps(doc).encode("ascii"))
        result = self.call("ingest", self.root, path, "--config", CONF)
        self.assertEqual((1, 0), (result["accepted"], result["rejected"]))
        ev = next(r["evidence"] for r in self.view("executions")["records"] if r["evidence"]["record"] == "surrogate-1")
        self.assertEqual(("\\x{d800}", 3, hashlib.sha256(b"\xed\xa0\x80").hexdigest(), "image"),
                         (ev["fields"]["image"], ev["fields"]["image_bytes"], ev["fields"]["image_sha256"],
                          ev["fields"]["abnormal"]))
        stored = b"".join(seg.read_bytes() for seg in self.root.glob("*.seg"))
        self.assertNotIn(b"\xed\xa0\x80", stored)
        self.assertIn(b'"image":"\\\\x{d800}"', stored)
        self.assertEqual((0, 1), (len(self.rejections()), len(self.conflicts())))
        self.assertEqual("local chain only", self.call("verify", self.root)["assurance"])

    def test_query_returns_and_flags_malformed_records(self):
        self.ingest()
        odd = [{"key": "1" * 64}, {"key": "2" * 64, "fields": "x", "class": 1},
               {"key": "3" * 64, "class": "connections", "source": "sysmon", "action": "permit", "fields": {"process_guid": 5}},
               {"key": "4" * 64, "class": "health", "source": "journal", "action": "x", "fields": {"interval_end": 7}},
               {"key": "5" * 64, "class": "files", "source": "x", "action": "y", "record": ["r"], "fields": {}},
               {"key": "6" * 64, "class": "connections", "source": "sysmon", "action": "permit", "occurred": None,
                "os": "windows", "epoch": "e", "fields": {"pid": [1]}}]
        self.assertEqual(6, journal.append(self.root, odd)["accepted"])
        everything = self.view("all")
        flagged = [r for r in everything["records"] if "malformed" in r]
        self.assertEqual((18 + 6, 6), (everything["count"], len(flagged)))
        self.assertEqual({e["key"] for e in odd}, {r["evidence"]["key"] for r in flagged})
        for view, *extra in (("executions",), ("outbound",), ("downloads", "--since", "2026-01-01T00:00:00Z"),
                             ("gaps", "--until", "2026-02-01T00:00:00Z"), ("installs", "--pid", "7")):
            result = self.view(view, *extra)
            self.assertEqual(6, sum(g["action"] == "malformed_record" for g in result["gaps"]), view)
            self.assertEqual("known gaps", result["coverage"])
        self.assertEqual(2, self.view("executions")["count"])

    def test_busy_writer_in_separate_process(self):
        with journal.writer(self.root):
            r = subprocess.run([sys.executable, "-B", "-m", "wardbook", "ingest", str(self.root),
                                str(FIX / "events.jsonl"), "--config", str(CONF)], cwd=BASE,
                               capture_output=True, timeout=15)
        self.assertNotEqual(0, r.returncode)
        self.assertIn(b"writer busy", r.stderr)
        self.assertEqual(0, journal.inspect(self.root).sequence)

    def test_canonical_vector_and_chain_frame(self):
        data = {"\ue000": "b", "\U00010000": "a"}
        self.assertEqual('{"𐀀":"a","\ue000":"b"}'.encode(), canonical(data))
        for raw in (b'{"x":0,"x":1}', b'1.5', b'NaN'):
            with self.assertRaises(Invalid):
                parse(raw)
        raw, digest = journal.frame(bytes(32), {"a": "1"})
        self.assertEqual((9).to_bytes(8, "big") + bytes(32) + b'{"a":"1"}' + digest, raw)
        self.assertEqual(hashlib.sha256(b'wardbook.audit.v1\0' + bytes(32) + b'\0'*7 + b'\x09{"a":"1"}').digest(), digest)

    def test_config_and_artifact_verification(self):
        artifact = self.tmp / "release.bin"
        artifact.write_bytes(b"synthetic bytes")
        cfg = self.tmp / "test.toml"
        cfg.write_text(CONF.read_text() + '\n"release.bin" = "' + hashlib.sha256(artifact.read_bytes()).hexdigest() + '"\n')
        self.assertIn("matched", self.call("check-artifact", artifact, "--config", cfg)["verification"])
        artifact.write_bytes(b"changed")
        with self.assertRaises(Invalid):
            self.call("check-artifact", artifact, "--config", cfg)
        cfg.write_text(cfg.read_text().replace('"sysmon",', '"sysmon", "sysmon",'))
        with self.assertRaises(Invalid):
            config.load(cfg)
        self.assertEqual([], self.call("plan", "--config", CONF)["host_operations"])

    @unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH required")
    def test_detached_signature_for_config_and_checkpoint(self):
        exe = shutil.which("ssh-keygen")
        key = self.tmp / "test-key"
        def ssh(*args):
            subprocess.run([exe, *map(str, args)], check=True, capture_output=True, timeout=20)
        ssh("-q", "-t", "ed25519", "-N", "", "-f", key)
        signer = self.tmp / "signers"
        signer.write_text("wardbook-owner " + key.with_suffix(".pub").read_text())
        cfg = self.tmp / "config.toml"
        shutil.copyfile(CONF, cfg)
        ssh("-Y", "sign", "-f", key, "-n", "wardbook-config-v1", cfg)
        self.assertEqual(self.cfg.revision, config.load(cfg, signer).revision)
        self.ingest()
        receipt = self.tmp / "receipt.json"
        receipt.write_bytes(canonical(self.call("checkpoint", self.root)))
        ssh("-Y", "sign", "-f", key, "-n", "wardbook-checkpoint-v1", receipt)
        checked = self.call("verify", self.root, "--checkpoint", receipt, "--signers", signer)
        self.assertEqual("signed prefix verified", checked["assurance"])
        store = self.tmp / "custody"
        args = ("anchor", self.root, "--store", store, "--key", key, "--signers", signer)
        first = self.call(*args)
        self.assertEqual("already anchored", self.call(*args)["status"])
        self.ingest("security.xml", "--format", "windows-xml", "--epoch", "host.boot1")
        second = self.call(*args)
        self.assertEqual(hashlib.sha256(Path(first["receipt"]).read_bytes()).hexdigest(),
                         parse(Path(second["receipt"]).read_bytes())["previous"])
        max(self.root.glob("*.seg")).unlink()
        with self.assertRaises(Invalid):
            self.call(*args)
        self.assertEqual(2, len(list(store.glob("*.receipt"))))
        receipt.write_bytes(receipt.read_bytes() + b" ")
        with self.assertRaises(Invalid):
            self.call("verify", self.root, "--checkpoint", receipt, "--signers", signer)
        cfg.write_bytes(cfg.read_bytes()+b"\n")
        with self.assertRaises(Invalid):
            config.load(cfg, signer)


if __name__ == "__main__":
    unittest.main()
