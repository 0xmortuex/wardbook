"""Tests for wardbook.retention: signed expiry of checkpointed journal prefixes, and recovery from custody.

Two small custody worlds are built once per run (signing with ssh-keygen is slow) and copied for each test:
  A: segments 1-4 ingested and signed 40 days ago, segment 5 recent and unsigned.
  B: independently dated records for the 30-day boundary (see B_PLAN).
The one check replaced is retention.trust(), which demands a root-owned or ACL-protected system trust directory;
it is made to return a temporary directory holding the two public signer files. All signature checks stay real.
"""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import errno
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from wardbook import anchor as anchor_module
from wardbook import config, custody, journal, retention
from wardbook.__main__ import cli, run
from wardbook.codec import Invalid, canonical, parse, sha
from tests.test_journal_folders import JournalRule, give_journal_rule

KEYGEN = str(config.ssh_keygen())
A_PLAN = [(-40, -40)] * 4      # (ingestion day offset, verifier receipt day offset) per segment
B_PLAN = [(-40, -40),          # 1: old record, old receipt: eligible
          (-29, -40),          # 2: young record inside an old signed segment
          (-40, -29),          # 3: old record, young verifier time
          (5, -40),            # 4: ingestion time in the future
          (-40, -40)]          # 5: newest signed segment, always kept live
W = {}


class Crash(BaseException):
    """A simulated power loss or kill: nothing in the code under test may catch it."""


def iso(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="microseconds").replace("+00:00", "Z")


class Clock:
    value = None

    def at(self, days):
        self.value = iso(days)

    def __call__(self):
        return self.value


def keygen(path):
    subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True, capture_output=True,
                   timeout=30, stdin=subprocess.DEVNULL)


def sign(path, key, namespace):
    Path(str(path) + ".sig").unlink(missing_ok=True)
    subprocess.run([KEYGEN, "-Y", "sign", "-f", str(key), "-n", namespace, str(path)], check=True,
                   capture_output=True, timeout=30, stdin=subprocess.DEVNULL)


def file_sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def segment_events(tag, n):
    def event(name, **kw):
        return {"key": sha(canonical([tag, n, name])), "source": "test", "class": "files", "action": "seen",
                "record": f"{tag}{n}-{name}", "occurred": "2025-01-01T00:00:00Z", "basis": "observed",
                "fields": {"path": f"C:\\data\\{tag}{n}-{name}.txt"}, **kw}
    cursor = {"key": sha(canonical([tag, n, "cursor"])), "source": "wardbook", "class": "health",
              "action": "file_cursor", "epoch": "e1", "record": "dpkg", "occurred": None, "basis": "observed",
              "fields": {"source": "dpkg", "state": "healthy", "offset": str(n * 100), "generation": "0",
                         "lines": str(n)}}
    third = ({"key": sha(canonical([tag, n, "job"])), "source": "scheduler", "class": "jobs", "action": "started",
              "record": f"job-{n}", "occurred": None, "basis": "observed", "fields": {"job": "nightly"}}
             if n == 1 else event("second"))
    return [event("first"), cursor, third]


def build_world(base, tag, plan, hot):
    base.mkdir()
    (base / "share").mkdir()
    (base / "verifier").mkdir()
    root, exchange, vault = base / "journal", base / "share" / "exchange", base / "verifier" / "vault"
    journal.init(root)
    custody.provision(root / journal.META, exchange, vault)
    clock = Clock()
    events = []
    with patch.object(journal, "utc_now", clock):
        for n, (ingested, _) in enumerate(plan, 1):
            clock.at(ingested)
            events.append(segment_events(tag, n))
            journal.append(root, events[-1])
    custody.offer(root, exchange, W["ckpt_signers"])
    with patch.object(anchor_module, "utc_now", clock):
        for _, signed in plan:
            clock.at(signed)
            custody.receive(exchange, vault, W["ckpt_key"], W["ckpt_signers"], limit=1)
    for n in range(len(plan) + 1, len(plan) + 1 + hot):
        events.append(segment_events(tag, n))
        journal.append(root, events[-1])
    state = journal.inspect(root, include_events=True)
    receipts = [parse((vault / "receipts" / f"{n:012}.receipt" / "checkpoint.json").read_bytes())
                for n in range(1, len(plan) + 1)]
    return {"root": root, "exchange": exchange, "vault": vault, "events": events, "state": state, "receipts": receipts,
            "hashes": {n: file_sha(root / f"{n:012}.seg") for n in range(1, len(plan) + hot + 1)},
            "base": base}


def prepare(vault, out, first, limit=64, days=30, signers=None):
    return run(cli().parse_args(["retention-prepare", str(vault), str(out), "--first", str(first), "--limit",
                                 str(limit), "--days", str(days), "--checkpoint-signers",
                                 str(signers or W["ckpt_signers"])]))


def approve(out, key=None):
    sign(Path(out) / retention.MANIFEST, key or W["ret_key"], retention.NAMESPACE)
    return file_sha(Path(out) / retention.MANIFEST)


def apply(root, package, digest):
    return run(cli().parse_args(["retention-apply", str(root), str(package), "--approve", digest]))


def restore(root, vault, first, digest, command="retention-restore"):
    return run(cli().parse_args([command, str(root), str(vault), "--first", str(first), "--approve", digest]))


def setUpModule():
    temp = tempfile.TemporaryDirectory()
    W["temp"] = temp
    base = Path(temp.name)
    keys = base / "keys"
    keys.mkdir()
    for name in ("ckpt", "ret", "other"):
        keygen(keys / name)
        W[name + "_key"] = keys / name
    trust = base / "trust"
    trust.mkdir()
    for name, principal, key in (("checkpoint_allowed_signers", "wardbook-owner", "ckpt"),
                                 ("retention_allowed_signers", "wardbook-retention", "ret")):
        (trust / name).write_text(f"{principal} {(keys / (key + '.pub')).read_text()}")
    (keys / "wrong-principal").write_text("wardbook-owner " + (keys / "other.pub").read_text())
    W["trust"], W["ckpt_signers"] = trust, trust / "checkpoint_allowed_signers"
    W["A"] = build_world(base / "worldA", "a", A_PLAN, 1)
    W["B"] = build_world(base / "worldB", "b", B_PLAN, 0)
    patcher = patch.object(retention, "trust", return_value=trust)
    patcher.start()
    W["patcher"] = patcher
    packs = base / "packs"
    packs.mkdir()
    for name, first, limit in (("A", 1, 2), ("B", 3, 1)):
        prepare(W["A"]["vault"], packs / name, first, limit)
        W["digest" + name] = approve(packs / name)
        W["pack" + name] = packs / name
    prepare(W["B"]["vault"], packs / "foreign", 1, 1)
    W["digestForeign"] = approve(packs / "foreign")
    W["packForeign"] = packs / "foreign"
    for name, steps in (("retiredA", "A"), ("retiredAB", "AB")):
        shutil.copytree(W["A"]["root"], base / name)
        for step in steps:
            apply(base / name, W["pack" + step], W["digest" + step])
        W[name] = base / name


def tearDownModule():
    W["patcher"].stop()
    W["temp"].cleanup()
    W.clear()


class Case(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        patcher = patch.object(retention, "trust", return_value=W["trust"])
        patcher.start()
        self.addCleanup(patcher.stop)

    def copy(self, source, name):
        target = self.tmp / name
        shutil.copytree(source, target)
        return target

    def journal_a(self):
        self.root = self.copy(W["A"]["root"], "journal")
        return self.root

    def vault_a(self):
        self.vault = self.copy(W["A"]["vault"], "vault")
        return self.vault

    def retired_a(self):
        self.root = self.copy(W["retiredA"], "journal")
        self.assertEqual(2, journal.inspect(self.root).expired_segments)
        return self.root

    def retired_ab(self):
        self.root = self.copy(W["retiredAB"], "journal")
        self.assertEqual(3, journal.inspect(self.root).expired_segments)
        return self.root

    def package(self, name):
        return self.copy(W["pack" + name], "pack" + name)

    def hot(self, root):
        return {p.name: p.read_bytes() for p in sorted(root.glob("*.seg"))}

    def retired_dirs(self, root):
        return sorted(p.name for p in root.glob("*.retired"))

    def leftovers(self, root):
        return sorted(p.name for p in root.iterdir() if p.name.startswith(("retention-", "rehydrate-"))
                      and p.name != "retention-maintenance" and p.is_dir())

    def assertUntouched(self, root, hot, retired=()):
        self.assertEqual(hot, self.hot(root))
        self.assertEqual(list(retired), self.retired_dirs(root))
        self.assertEqual([], self.leftovers(root))

    def forge(self, source, mutate, key=None, name="forged"):
        """Copy a signed package, change its manifest and sign it again. Returns (directory, digest)."""
        target = self.tmp / name
        shutil.copytree(source, target)
        manifest = parse((target / retention.MANIFEST).read_bytes())
        manifest = mutate(manifest) or manifest
        (target / retention.MANIFEST).write_bytes(canonical(manifest) + b"\n")
        return target, approve(target, key)

    def assertUnverifiable(self, root):
        with self.assertRaises((Invalid, OSError)):
            journal.inspect(root)
        with self.assertRaises((Invalid, OSError)):
            run(cli().parse_args(["verify", str(root)]))

    def assertRefusedWithoutDeleting(self, root, package, digest, exception=Invalid, intact=True):
        hot, retired = self.hot(root), self.retired_dirs(root)
        with self.assertRaises(exception):
            apply(root, package, digest)
        self.assertUntouched(root, hot, retired)
        if intact:
            journal.inspect(root)


class PrepareTest(Case):
    def test_prepare_covers_signed_old_segments_and_keeps_the_newest_signed_segment_live(self):
        self.vault_a()
        out = self.tmp / "out"
        result = prepare(self.vault, out, 1)
        self.assertEqual((3, 3), (result["eligible"], result["last_segment"]))
        self.assertFalse(result["signed_by_retention"])
        manifest = parse((out / retention.MANIFEST).read_bytes())
        self.assertEqual(journal.identity(W["A"]["root"]), manifest["identity"])
        self.assertEqual([1, 2, 3], [m["segment"] for m in manifest["members"]])
        self.assertEqual({"sequence": 0, "digest": "0" * 64}, manifest["start"])
        self.assertEqual([W["A"]["hashes"][n] for n in (1, 2, 3)], [m["original_sha256"] for m in manifest["members"]])
        self.assertEqual(W["A"]["receipts"][2]["digest"], manifest["members"][-1]["seal"])
        self.assertEqual(sha((out / "checkpoint.json").read_bytes()), manifest["checkpoint_sha256"])
        self.assertEqual(sorted(["manifest.json", "checkpoint.json", "checkpoint.json.sig"]),
                         sorted(p.name for p in out.iterdir()))
        self.assertEqual(file_sha(out / "manifest.json"), result["manifest_sha256"])

    def test_thirty_day_boundary_uses_independent_record_and_verifier_dates(self):
        vault = self.copy(W["B"]["vault"], "vault")
        by_first = {}
        for first in (1, 2, 3, 4):
            by_first[first] = prepare(vault, self.tmp / f"out{first}", first, 1)["eligible"]
        # 1: old and old. 2: young record in an old segment. 3: young verifier time. 4: ingestion time in the future.
        self.assertEqual({1: 1, 2: 0, 3: 0, 4: 0}, by_first)
        for first in (2, 3, 4):
            self.assertFalse((self.tmp / f"out{first}").exists())

    def test_range_stops_at_the_first_segment_that_is_not_yet_thirty_days_old(self):
        vault = self.copy(W["B"]["vault"], "vault")
        result = prepare(vault, self.tmp / "out", 1)
        self.assertEqual((1, 1), (result["eligible"], result["last_segment"]))

    def test_a_longer_window_than_the_data_age_selects_nothing(self):
        vault = self.vault_a()
        self.assertEqual(0, prepare(vault, self.tmp / "out", 1, days=60)["eligible"])
        self.assertFalse((self.tmp / "out").exists())
        self.assertEqual(3, prepare(vault, self.tmp / "out30", 1, days=39)["eligible"])

    def test_window_and_range_arguments_are_bounded(self):
        vault = self.vault_a()
        for kwargs in ({"days": 29}, {"days": 36501}, {"limit": 0}, {"limit": 129}, {"first": 0}):
            args = {"first": 1, **kwargs}
            with self.assertRaises(Invalid, msg=kwargs):
                prepare(vault, self.tmp / "out", **args)
        self.assertFalse((self.tmp / "out").exists())

    def test_prepare_refuses_a_damaged_mirror_original(self):
        vault = self.vault_a()
        seg = vault / "mirror" / f"{2:012}.seg"
        raw = bytearray(seg.read_bytes())
        raw[60] ^= 1
        seg.write_bytes(raw)
        with self.assertRaises(Invalid):
            prepare(vault, self.tmp / "out", 1)
        self.assertFalse((self.tmp / "out").exists())

    def test_prepare_refuses_a_truncated_or_appended_mirror_original(self):
        vault = self.vault_a()
        seg = vault / "mirror" / f"{1:012}.seg"
        good = seg.read_bytes()
        for bad in (good[:-5], good + b"x", good[:-72]):
            seg.write_bytes(bad)
            with self.assertRaises(Invalid):
                prepare(vault, self.tmp / "out", 1)
        self.assertFalse((self.tmp / "out").exists())

    def test_prepare_refuses_a_missing_mirror_original(self):
        vault = self.vault_a()
        (vault / "mirror" / f"{2:012}.seg").unlink()
        with self.assertRaises((Invalid, OSError)):
            prepare(vault, self.tmp / "out", 1)
        self.assertFalse((self.tmp / "out").exists())

    def test_prepare_refuses_a_mirror_original_swapped_for_another_journals(self):
        vault = self.vault_a()
        shutil.copyfile(W["B"]["vault"] / "mirror" / f"{1:012}.seg", vault / "mirror" / f"{1:012}.seg")
        with self.assertRaises(Invalid):
            prepare(vault, self.tmp / "out", 1)
        self.assertFalse((self.tmp / "out").exists())

    def test_prepare_refuses_a_receipt_swapped_for_another_journals_or_unsigned(self):
        vault = self.vault_a()
        receipt = vault / "receipts" / f"{2:012}.receipt"
        shutil.rmtree(receipt)
        shutil.copytree(W["B"]["vault"] / "receipts" / f"{2:012}.receipt", receipt)
        with self.assertRaises(Invalid):
            prepare(vault, self.tmp / "out", 1)
        with self.assertRaises(Invalid):
            prepare(self.copy(W["A"]["vault"], "vault2"), self.tmp / "out", 1, signers=W["ckpt_signers"].parent / "retention_allowed_signers")
        self.assertFalse((self.tmp / "out").exists())

    def test_prepare_refuses_a_vault_without_signed_segments(self):
        root = self.tmp / "empty-journal"
        journal.init(root)
        custody.provision(root / journal.META, self.tmp / "ex", self.tmp / "vt")
        with self.assertRaisesRegex(Invalid, "no signed segments"):
            prepare(self.tmp / "vt", self.tmp / "out", 1)

    def test_prepare_refuses_existing_output_nested_output_and_busy_vault(self):
        vault = self.vault_a()
        (self.tmp / "taken").mkdir()
        with self.assertRaises(Invalid):
            prepare(vault, self.tmp / "taken", 1)
        with self.assertRaisesRegex(Invalid, "separate"):
            prepare(vault, vault / "out", 1)
        with journal.writer(vault):
            with self.assertRaisesRegex(Invalid, "writer busy"):
                prepare(vault, self.tmp / "out", 1)
        self.assertFalse((self.tmp / "out").exists())

    def test_prepare_with_exhausted_disk_leaves_no_package(self):
        vault = self.vault_a()
        with patch.object(custody, "durable_file", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            with self.assertRaises(OSError):
                prepare(vault, self.tmp / "out", 1)
        self.assertFalse((self.tmp / "out").exists())
        self.assertEqual([], [p.name for p in self.tmp.iterdir() if p.name.startswith("retention-")])
        self.assertEqual(3, prepare(vault, self.tmp / "out", 1)["eligible"])

    def test_prepare_refuses_an_other_streams_vault_checkpoint_signers(self):
        vault = self.vault_a()
        other = self.tmp / "other-signers"
        other.write_text((W["trust"].parent / "keys" / "wrong-principal").read_text())
        with self.assertRaises(Invalid):
            prepare(vault, self.tmp / "out", 1, signers=other)


class ApplyTest(Case):
    def test_apply_retires_the_prefix_and_full_verification_still_passes(self):
        root = self.journal_a()
        before = journal.inspect(root, include_events=True)
        sizes = {n: (root / f"{n:012}.seg").stat().st_size for n in (1, 2)}
        result = apply(root, W["packA"], W["digestA"])
        self.assertEqual(sum(sizes.values()), result["released_hot_bytes"])
        self.assertEqual("8", result["through_sequence"])
        self.assertEqual([f"{n:012}.seg" for n in (3, 4, 5, 6)], sorted(self.hot(root)))
        self.assertEqual(["000000000001.retired"], self.retired_dirs(root))
        after = journal.inspect(root, include_events=True)
        self.assertEqual((2, 8), (after.expired_segments, after.expired_sequence))
        for key, value in before.keys.items():
            self.assertEqual(value, after.keys[key])
        # The chain tip is the original chain extended only by the retention history event.
        self.assertEqual(before.sequence + 2, after.sequence)
        verified = run(cli().parse_args(["verify", str(root)]))
        self.assertEqual((2, "8"), (verified["expired_segments"], verified["expired_through_sequence"]))

    def test_continuity_index_size_matches_the_documented_layout(self):
        root = self.journal_a()
        result = apply(root, W["packA"], W["digestA"])
        rows = [r for r in W["A"]["state"].events if int(r["seq"]) <= 8]
        operational = [r for r in rows if r["evidence"]["source"] in ("wardbook", "scheduler")]
        expected = 100 * len(rows) + 32 * 2 + sum(len(canonical(r)) for r in operational)
        self.assertEqual(expected, result["continuity_bytes"])
        self.assertEqual(expected, (root / "000000000001.retired" / retention.INDEX).stat().st_size)

    def test_retired_range_keeps_only_operational_original_rows(self):
        root = self.retired_a()
        state = journal.inspect(root, include_events=True)
        expired = [r for r in state.events if int(r["seq"]) <= 8]
        self.assertEqual(["file_cursor", "started", "file_cursor"], [r["evidence"]["action"] for r in expired])
        original = {r["seq"]: r for r in W["A"]["state"].events}
        for row in expired:
            self.assertEqual(original[row["seq"]], row)
        stored = b"".join(p.read_bytes() for p in root.rglob("*") if p.is_file())
        self.assertNotIn(b"a1-first.txt", stored)

    def test_apply_is_idempotent_for_a_completed_package(self):
        root = self.retired_a()
        again = apply(root, W["packA"], W["digestA"])
        self.assertEqual(0, again["released_hot_bytes"])
        retention_events = [r["evidence"]["action"] for r in journal.inspect(root, include_events=True).events
                            if r["evidence"]["source"] == "retention"]
        self.assertEqual(["local_prefix_expired"], retention_events)

    def test_query_reports_the_expired_boundary_and_the_retention_history(self):
        root = self.retired_a()
        out = run(cli().parse_args(["query", str(root), "retention"]))
        self.assertEqual(["local_prefix_expired"], [r["evidence"]["action"] for r in out["records"]])
        self.assertEqual("known gaps", out["coverage"])
        self.assertEqual(("local_history_expired", "8"), (out["gaps"][0]["action"], out["gaps"][0]["through_seq"]))

    # signature, identity, range and age refusals; nothing may be deleted by any of them
    def test_wrong_approval_digest_is_refused_and_nothing_is_deleted(self):
        root = self.journal_a()
        self.assertRefusedWithoutDeleting(root, W["packA"], "0" * 64)
        self.assertRefusedWithoutDeleting(root, W["packA"], W["digestB"])

    def test_manifest_signed_by_the_wrong_key_is_refused_and_nothing_is_deleted(self):
        root = self.journal_a()
        package, digest = self.forge(W["packA"], lambda m: m, key=W["other_key"])
        self.assertRefusedWithoutDeleting(root, package, digest)

    def test_checkpoint_key_cannot_authorize_expiry(self):
        root = self.journal_a()
        package, digest = self.forge(W["packA"], lambda m: m, key=W["ckpt_key"])
        self.assertRefusedWithoutDeleting(root, package, digest)

    def test_manifest_with_swapped_signature_is_refused_and_nothing_is_deleted(self):
        root = self.journal_a()
        package = self.package("A")
        shutil.copyfile(W["packB"] / "manifest.json.sig", package / "manifest.json.sig")
        self.assertRefusedWithoutDeleting(root, package, W["digestA"])

    def test_manifest_altered_after_signing_is_refused_and_nothing_is_deleted(self):
        root = self.journal_a()
        package = self.package("A")
        (package / "manifest.json").write_bytes((package / "manifest.json").read_bytes().replace(b"\"days\":30", b"\"days\":31"))
        self.assertRefusedWithoutDeleting(root, package, file_sha(package / "manifest.json"))

    def test_manifest_for_another_journals_identity_is_refused_even_when_correctly_signed(self):
        root = self.journal_a()
        foreign = journal.identity(W["B"]["root"])
        package, digest = self.forge(W["packA"], lambda m: {**m, "identity": foreign})
        self.assertRefusedWithoutDeleting(root, package, digest)

    def test_a_real_package_of_another_journal_is_refused_and_nothing_is_deleted(self):
        root = self.journal_a()
        self.assertRefusedWithoutDeleting(root, W["packForeign"], W["digestForeign"])

    def test_checkpoint_swapped_for_another_journals_signed_receipt_is_refused(self):
        root = self.journal_a()
        package = self.package("A")
        donor = W["B"]["vault"] / "receipts" / f"{1:012}.receipt"
        shutil.copyfile(donor / "checkpoint.json", package / "checkpoint.json")
        shutil.copyfile(donor / "checkpoint.json.sig", package / "checkpoint.json.sig")
        self.assertRefusedWithoutDeleting(root, package, W["digestA"])

    def test_checkpoint_swapped_for_an_earlier_receipt_of_the_same_journal_is_refused(self):
        root = self.journal_a()
        package = self.package("A")
        donor = W["A"]["vault"] / "receipts" / f"{1:012}.receipt"
        shutil.copyfile(donor / "checkpoint.json", package / "checkpoint.json")
        shutil.copyfile(donor / "checkpoint.json.sig", package / "checkpoint.json.sig")
        self.assertRefusedWithoutDeleting(root, package, W["digestA"])

    def test_checkpoint_bytes_altered_or_missing_are_refused(self):
        root = self.journal_a()
        package = self.package("A")
        raw = (package / "checkpoint.json").read_bytes()
        (package / "checkpoint.json").write_bytes(raw.replace(b"checkpoint-v1", b"checkpoint-v2"))
        self.assertRefusedWithoutDeleting(root, package, W["digestA"])
        (package / "checkpoint.json").write_bytes(raw)
        (package / "checkpoint.json.sig").unlink()
        self.assertRefusedWithoutDeleting(root, package, W["digestA"], (Invalid, OSError))

    def test_package_with_missing_or_oversized_document_is_refused(self):
        root = self.journal_a()
        package = self.package("A")
        (package / "manifest.json").write_bytes(b"x" * 70000)
        self.assertRefusedWithoutDeleting(root, package, W["digestA"])
        (package / "manifest.json").unlink()
        self.assertRefusedWithoutDeleting(root, package, W["digestA"], (Invalid, OSError))

    def test_package_and_journal_must_be_separate_directories(self):
        root = self.journal_a()
        inside = root / "pack"
        shutil.copytree(W["packA"], inside)
        self.assertRefusedWithoutDeleting(root, inside, W["digestA"])

    def test_non_contiguous_range_is_refused_when_an_earlier_range_is_still_hot(self):
        root = self.journal_a()
        self.assertRefusedWithoutDeleting(root, W["packB"], W["digestB"])

    def test_range_that_repeats_an_already_retired_segment_is_refused(self):
        root = self.retired_a()
        hot, retired = self.hot(root), self.retired_dirs(root)
        package, digest = self.forge(W["packB"], lambda m: {**m, "first": 2, "members": [{**m["members"][0], "segment": 2}]})
        with self.assertRaises(Invalid):
            apply(root, package, digest)
        self.assertUntouched(root, hot, retired)

    def test_manifest_listing_segments_that_are_not_contiguous_is_refused(self):
        root = self.journal_a()
        m_a, m_b = (parse((W["pack" + n] / "manifest.json").read_bytes()) for n in "AB")
        package, digest = self.forge(W["packB"], lambda m: {**m_a, "members": [m_a["members"][0], m_b["members"][0]],
                                                              "checkpoint_sha256": m_b["checkpoint_sha256"]})
        self.assertRefusedWithoutDeleting(root, package, digest)

    def test_manifest_with_wrong_boundaries_or_seals_is_refused_even_when_signed(self):
        root = self.journal_a()
        mutations = {
            "sequence gap": lambda m: {**m, "members": [{**m["members"][0], "first_seq": 2}, m["members"][1]]},
            "wrong seal": lambda m: {**m, "members": [m["members"][0], {**m["members"][1], "seal": "f" * 64}]},
            "shortened": lambda m: {**m, "members": m["members"][:1]},
            "empty": lambda m: {**m, "members": []},
            "wrong predecessor digest": lambda m: {**m, "start": {**m["start"], "digest": "1" * 64}},
            "wrong predecessor sequence": lambda m: {**m, "start": {**m["start"], "sequence": 1}},
            "wrong first segment": lambda m: {**m, "first": 2},
            "bad index hash": lambda m: {**m, "index_sha256": "e" * 64},
            "bad original hash": lambda m: {**m, "members": [{**m["members"][0], "original_sha256": "d" * 64}, m["members"][1]]},
        }
        for name, mutate in mutations.items():
            with self.subTest(name):
                package, digest = self.forge(W["packA"], mutate, name="forged-" + name.replace(" ", "-"))
                self.assertRefusedWithoutDeleting(root, package, digest)

    def test_range_that_is_not_yet_expired_is_refused_even_when_signed(self):
        root = self.journal_a()
        package, digest = self.forge(W["packA"], lambda m: {**m, "cutoff": iso(-5)})
        self.assertRefusedWithoutDeleting(root, package, digest)

    def test_window_shorter_than_thirty_days_is_refused_even_when_signed(self):
        root = self.journal_a()
        package, digest = self.forge(W["packA"], lambda m: {**m, "days": 7})
        self.assertRefusedWithoutDeleting(root, package, digest)

    def test_member_with_a_future_ingestion_time_is_refused_even_when_signed(self):
        root = self.journal_a()
        def future(m):
            m["members"][1]["latest_ingestion"] = iso(+5)
            return m
        package, digest = self.forge(W["packA"], future)
        self.assertRefusedWithoutDeleting(root, package, digest)

    def test_receipt_time_after_the_cutoff_is_refused_even_when_signed(self):
        root = self.journal_a()
        package, digest = self.forge(W["packA"], lambda m: {**m, "cutoff": iso(-41)})
        self.assertRefusedWithoutDeleting(root, package, digest)

    def test_damaged_hot_original_is_refused_and_nothing_is_deleted(self):
        root = self.journal_a()
        seg = root / f"{2:012}.seg"
        raw = bytearray(seg.read_bytes())
        raw[50] ^= 1
        seg.write_bytes(raw)
        self.assertRefusedWithoutDeleting(root, W["packA"], W["digestA"], intact=False)
        self.assertTrue((root / f"{1:012}.seg").exists())

    def test_missing_hot_original_is_refused_and_nothing_is_deleted(self):
        root = self.journal_a()
        (root / f"{2:012}.seg").unlink()
        self.assertRefusedWithoutDeleting(root, W["packA"], W["digestA"], (Invalid, OSError), intact=False)

    def test_hot_original_replaced_by_another_journals_is_refused(self):
        root = self.journal_a()
        shutil.copyfile(W["B"]["root"] / f"{1:012}.seg", root / f"{1:012}.seg")
        self.assertRefusedWithoutDeleting(root, W["packA"], W["digestA"], intact=False)

    def test_unrecognized_hot_copy_after_publication_is_kept_for_investigation(self):
        root = self.journal_a()
        with crash_on_unlink(1, after=False):
            with self.assertRaises(Crash):
                apply(root, W["packA"], W["digestA"])
        seg = root / f"{2:012}.seg"
        seg.write_bytes(seg.read_bytes() + b"tampered after publication")
        with self.assertRaisesRegex(Invalid, "unrecognized hot copy"):
            apply(root, W["packA"], W["digestA"])
        self.assertTrue(seg.exists())
        self.assertTrue(seg.read_bytes().endswith(b"tampered after publication"))
        journal.inspect(root)

    # writers and resources
    def test_busy_journal_writer_is_refused_and_nothing_is_deleted(self):
        root = self.journal_a()
        hot, retired = self.hot(root), self.retired_dirs(root)
        with journal.writer(root):
            with self.assertRaisesRegex(Invalid, "writer busy"):
                apply(root, W["packA"], W["digestA"])
        self.assertUntouched(root, hot, retired)
        self.assertEqual(sum(len(b) for n, b in hot.items() if n < "000000000003"),
                         apply(root, W["packA"], W["digestA"])["released_hot_bytes"])

    def test_second_maintenance_operation_is_refused_while_one_is_running(self):
        root = self.journal_a()
        hot, retired = self.hot(root), self.retired_dirs(root)
        (root / "retention-maintenance").mkdir()
        with journal.writer(root / "retention-maintenance", create=True):
            with self.assertRaisesRegex(Invalid, "writer busy"):
                apply(root, W["packA"], W["digestA"])
        self.assertEqual(hot, self.hot(root))
        self.assertEqual(retired, self.retired_dirs(root))
        apply(root, W["packA"], W["digestA"])

    def test_collector_appending_while_the_index_is_staged_does_not_break_expiry(self):
        root = self.journal_a()
        real = retention.write_index
        extra = {"key": sha(b"concurrent"), "source": "test", "class": "files", "action": "seen", "record": "late",
                 "occurred": None, "basis": "observed", "fields": {}}
        def racing(*args):
            real(*args)
            self.assertEqual(1, journal.append(root, [extra])["accepted"])
        with patch.object(retention, "write_index", racing):
            apply(root, W["packA"], W["digestA"])
        state = journal.inspect(root, include_events=True)
        self.assertIn(extra["key"], state.keys)
        self.assertEqual(2, state.expired_segments)
        self.assertEqual([], [n for n in self.hot(root) if n < "000000000003"])

    def test_disk_exhaustion_while_staging_the_index_leaves_the_journal_unchanged_and_retryable(self):
        root = self.journal_a()
        hot, retired = self.hot(root), self.retired_dirs(root)
        full = OSError(errno.ENOSPC, "No space left on device")
        for target, name in ((retention, "write_index"), (custody, "durable_file"), (retention, "move_directory")):
            with self.subTest(name), patch.object(target, name, side_effect=full):
                with self.assertRaises(OSError):
                    apply(root, W["packA"], W["digestA"])
                self.assertUntouched(root, hot, retired)
                journal.inspect(root)
        self.assertEqual("8", apply(root, W["packA"], W["digestA"])["through_sequence"])

    def test_disk_exhaustion_while_writing_the_index_leaves_no_partial_index(self):
        root = self.journal_a()
        hot = self.hot(root)
        real_open = Path.open

        class Full:
            def __init__(self, handle):
                self.handle = handle

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.handle.close()

            def write(self, data):
                raise OSError(errno.ENOSPC, "No space left on device")

        def failing(path, mode="r", *a, **k):
            handle = real_open(path, mode, *a, **k)
            return Full(handle) if path.name == retention.INDEX else handle
        with patch.object(Path, "open", failing):
            with self.assertRaises(OSError):
                apply(root, W["packA"], W["digestA"])
        self.assertUntouched(root, hot)
        journal.inspect(root)
        self.assertEqual("8", apply(root, W["packA"], W["digestA"])["through_sequence"])

    # interruptions
    def completed_after(self, root, interrupted_hot):
        """An interrupted operation, retried with the same package and digest, completes."""
        remaining = sum(len(b) for n, b in interrupted_hot.items() if n < "000000000003")
        result = apply(root, W["packA"], W["digestA"])
        self.assertEqual(remaining, result["released_hot_bytes"])
        self.assertEqual([f"{n:012}.seg" for n in (3, 4, 5, 6)], sorted(self.hot(root)))
        state = journal.inspect(root, include_events=True)
        self.assertEqual(2, state.expired_segments)
        self.assertEqual(["local_prefix_expired"], [r["evidence"]["action"] for r in state.events
                                                    if r["evidence"]["source"] == "retention"])
        self.assertEqual([], self.leftovers(root))

    def test_interruption_while_staging_the_index_leaves_a_verifying_journal_and_can_be_retried(self):
        root = self.journal_a()
        hot = self.hot(root)
        with patch.object(retention, "write_index", side_effect=Crash):
            with self.assertRaises(Crash):
                apply(root, W["packA"], W["digestA"])
        self.assertEqual((hot, []), (self.hot(root), self.retired_dirs(root)))
        self.assertEqual(0, journal.inspect(root).expired_segments)
        self.completed_after(root, hot)

    def test_interruption_before_the_manifest_is_published_deletes_nothing(self):
        root = self.journal_a()
        hot = self.hot(root)
        with patch.object(retention, "move_directory", side_effect=Crash):
            with self.assertRaises(Crash):
                apply(root, W["packA"], W["digestA"])
        self.assertEqual((hot, []), (self.hot(root), self.retired_dirs(root)))
        self.assertEqual(0, journal.inspect(root).expired_segments)
        self.completed_after(root, hot)

    def test_no_hot_file_is_removed_before_the_manifest_is_durably_published(self):
        root = self.journal_a()
        seen = []
        real = retention.move_directory
        def watching(source, destination):
            seen.append(sorted(self.hot(root)))
            real(source, destination)
            seen.append((destination / retention.INDEX).exists())
        real_unlink = Path.unlink
        def unlink(path, *a, **k):
            if path.suffix == ".seg":
                seen.append(("unlink", path.name, bool((root / "000000000001.retired" / "manifest.json.sig").exists())))
            return real_unlink(path, *a, **k)
        with patch.object(retention, "move_directory", watching), patch.object(Path, "unlink", unlink):
            apply(root, W["packA"], W["digestA"])
        self.assertEqual([f"{n:012}.seg" for n in range(1, 6)], seen[0])
        self.assertTrue(seen[1])
        self.assertEqual([("unlink", "000000000001.seg", True), ("unlink", "000000000002.seg", True)], seen[2:])

    def test_interruption_on_both_sides_of_each_file_removal_keeps_a_verifying_journal(self):
        for nth in (1, 2):
            for after in (False, True):
                with self.subTest(file=nth, after_removal=after):
                    root = self.copy(W["A"]["root"], f"journal-{nth}-{after}")
                    with crash_on_unlink(nth, after):
                        with self.assertRaises(Crash):
                            apply(root, W["packA"], W["digestA"])
                    state = journal.inspect(root)
                    self.assertEqual(2, state.expired_segments)
                    self.assertEqual(8, state.expired_sequence)
                    present = [n for n in (1, 2) if (root / f"{n:012}.seg").exists()]
                    expected = {(1, False): [1, 2], (1, True): [2], (2, False): [2], (2, True): []}[(nth, after)]
                    self.assertEqual(expected, present)
                    self.assertEqual(run(cli().parse_args(["verify", str(root)]))["expired_segments"], 2)
                    self.completed_after(root, self.hot(root))

    def test_interruption_after_the_last_removal_before_the_history_event_can_be_completed(self):
        root = self.journal_a()
        with patch.object(retention, "archive_event", side_effect=Crash):
            with self.assertRaises(Crash):
                apply(root, W["packA"], W["digestA"])
        self.assertEqual(2, journal.inspect(root).expired_segments)
        self.assertEqual([], [n for n in self.hot(root) if n < "000000000003"])
        self.completed_after(root, {})

    def test_interrupted_expiry_can_be_reversed_from_the_archive(self):
        root, vault = self.journal_a(), self.vault_a()
        with crash_on_unlink(2, after=False):
            with self.assertRaises(Crash):
                apply(root, W["packA"], W["digestA"])
        self.assertFalse((root / f"{1:012}.seg").exists())
        result = restore(root, vault, 1, W["digestA"])
        self.assertEqual("rehydrated", result["status"])
        for n in (1, 2):
            self.assertEqual(W["A"]["hashes"][n], file_sha(root / f"{n:012}.seg"))
        self.assertEqual([], self.retired_dirs(root))
        self.assertEqual(0, journal.inspect(root).expired_segments)

    def test_unlink_failure_surfaces_instead_of_being_swallowed(self):
        root = self.journal_a()
        real = Path.unlink
        def refuse(path, *a, **k):
            if path.suffix == ".seg":
                raise PermissionError(errno.EACCES, "denied")
            return real(path, *a, **k)
        with patch.object(Path, "unlink", refuse):
            with self.assertRaises(PermissionError):
                apply(root, W["packA"], W["digestA"])
        self.assertEqual(2, journal.inspect(root).expired_segments)
        self.assertEqual(sorted(self.hot(root)), [f"{n:012}.seg" for n in range(1, 6)])


@contextmanager
def crash_on_unlink(nth, after):
    real = Path.unlink
    seen = []
    def unlink(path, *a, **k):
        if path.suffix == ".seg":
            seen.append(path.name)
            if len(seen) == nth:
                if after:
                    real(path, *a, **k)
                raise Crash(path.name)
        return real(path, *a, **k)
    with patch.object(Path, "unlink", unlink):
        yield seen


class AfterExpiryTest(Case):
    def originals(self, *segments):
        return [e for n in segments for e in W["A"]["events"][n - 1]]

    def test_replayed_events_from_the_retired_prefix_are_still_duplicates(self):
        root = self.retired_a()
        before = journal.inspect(root)
        replay = self.originals(1, 2)
        result = journal.append(root, replay)
        self.assertEqual((0, 6, 0, 0), (result["accepted"], result["duplicates"], result["rejected"], result["conflicts"]))
        after = journal.inspect(root)
        self.assertEqual((before.sequence, before.digest, before.segments), (after.sequence, after.digest, after.segments))

    def test_replay_gives_the_same_outcome_before_and_after_expiry(self):
        pristine = self.journal_a()
        replay = self.originals(1, 2, 3)
        expected = journal.append(pristine, replay)
        retired = self.copy(W["retiredA"], "retired")
        got = journal.append(retired, replay)
        for field in ("accepted", "duplicates", "rejected", "conflicts"):
            self.assertEqual(expected[field], got[field], field)

    def test_replay_ignores_the_config_revision_like_before_expiry(self):
        root = self.retired_a()
        replay = [{**e, "config": "another-revision"} for e in self.originals(1)]
        result = journal.append(root, replay)
        self.assertEqual((0, 3), (result["accepted"], result["duplicates"]))

    def test_conflicting_replay_of_a_retired_event_is_kept_with_its_conflict_marker(self):
        root = self.retired_a()
        original = self.originals(1)[0]
        changed = {**original, "fields": {"path": "C:\\data\\different.txt"}}
        result = journal.append(root, [changed])
        self.assertEqual((1, 0, 0, 1), (result["accepted"], result["duplicates"], result["rejected"], result["conflicts"]))
        derived = sha(canonical(["conflicting-evidence-v1", original["key"], journal.evidence_hash(changed)]))
        events = {r["evidence"]["key"]: r["evidence"] for r in journal.inspect(root, include_events=True).events}
        kept = events[derived]
        self.assertEqual(original["key"], kept["conflict"]["original_key"])
        self.assertEqual(changed["fields"], kept["fields"])
        notes = [e for e in events.values() if e["action"] == "evidence_conflict"]
        self.assertEqual([(original["key"], derived)], [(n["fields"]["key"], n["fields"]["stored_as"]) for n in notes])
        again = journal.append(root, [changed, original])
        self.assertEqual((0, 2, 0), (again["accepted"], again["duplicates"], again["conflicts"]))

    def test_conflicting_replay_of_a_retained_operational_row_is_also_kept(self):
        root = self.retired_a()
        cursor = self.originals(1)[1]
        changed = {**cursor, "fields": {**cursor["fields"], "offset": "999999"}}
        result = journal.append(root, [changed])
        self.assertEqual((1, 1), (result["accepted"], result["conflicts"]))
        self.assertEqual((0, 1), tuple(journal.append(root, [cursor])[k] for k in ("accepted", "duplicates")))

    def test_bookmarks_resume_from_the_original_rows(self):
        root = self.retired_a()
        rows = journal.inspect(root, include_events=True).events
        cursors = [r for r in rows if r["evidence"]["action"] == "file_cursor"]
        latest_pre = [r for r in W["A"]["state"].events if r["evidence"]["action"] == "file_cursor"]
        self.assertEqual(latest_pre, cursors)
        # The newest cursor is the one a restarting collector would resume from, as in dpkg.watch_lines.
        newest = next(r["evidence"] for r in reversed(rows)
                      if (r["evidence"]["source"], r["evidence"]["action"], r["evidence"].get("epoch"),
                          r["evidence"]["record"]) == ("wardbook", "file_cursor", "e1", "dpkg"))
        self.assertEqual("500", newest["fields"]["offset"])
        retired_only = [r for r in cursors if int(r["seq"]) <= 8]
        self.assertEqual(["100", "200"], [r["evidence"]["fields"]["offset"] for r in retired_only])

    def test_old_checkpoints_still_verify_against_the_compacted_journal(self):
        root = self.retired_a()
        for number, receipt in enumerate(W["A"]["receipts"], 1):
            with self.subTest(receipt=number):
                state = journal.inspect(root, checkpoint=receipt)
                self.assertEqual(receipt["digest"], state.prefix[int(receipt["sequence"])])

    def test_signed_old_checkpoint_verifies_through_the_command_line(self):
        root = self.retired_a()
        receipt = W["A"]["vault"] / "receipts" / f"{2:012}.receipt" / "checkpoint.json"
        out = run(cli().parse_args(["verify", str(root), "--checkpoint", str(receipt), "--signers", str(W["ckpt_signers"])]))
        self.assertEqual(("signed prefix verified", "8"), (out["assurance"], out["verified_prefix"]))

    def test_old_checkpoint_with_wrong_digest_or_foreign_stream_is_refused(self):
        root = self.retired_a()
        forged = {**W["A"]["receipts"][0], "digest": "ab" * 32}
        with self.assertRaisesRegex(Invalid, "checkpoint absent or inconsistent"):
            journal.inspect(root, checkpoint=forged)
        with self.assertRaisesRegex(Invalid, "another stream"):
            journal.inspect(root, checkpoint=W["B"]["receipts"][0])
        shifted = {**W["A"]["receipts"][1], "sequence": "7"}
        with self.assertRaises(Invalid):
            journal.inspect(root, checkpoint=shifted)

    def test_collection_continues_and_the_extended_journal_verifies_and_delivers(self):
        root = self.retired_a()
        exchange = self.copy(W["A"]["exchange"], "exchange")
        vault = self.copy(W["A"]["vault"], "vault")
        before = journal.inspect(root)
        fresh = {"key": sha(b"after expiry"), "source": "test", "class": "files", "action": "seen", "record": "new",
                 "occurred": None, "basis": "observed", "fields": {}}
        result = journal.append(root, [fresh])
        self.assertEqual(1, result["accepted"])
        after = journal.inspect(root, include_events=True)
        self.assertEqual((before.sequence + 2, before.segments + 1), (after.sequence, after.segments))
        self.assertTrue((root / f"{after.segments:012}.seg").exists())
        self.assertIn(fresh["key"], after.keys)
        offered = custody.offer(root, exchange, W["ckpt_signers"])
        self.assertEqual((3, 4), (offered["uploaded_segments"], offered["signed_segments"]))
        signed = custody.receive(exchange, vault, W["ckpt_key"], W["ckpt_signers"])
        self.assertEqual(3, signed["signed_this_pass"])
        self.assertEqual(after.segments, journal.inspect(vault / "mirror").segments)

    def test_delivery_receipts_before_the_retirement_boundary_are_not_regressions(self):
        root = self.retired_a()
        exchange = self.copy(W["A"]["exchange"], "exchange")
        offered = custody.offer(root, exchange, W["ckpt_signers"])
        self.assertEqual(4, offered["signed_segments"])

    def test_missing_continuity_index_is_rebuilt_from_the_archive(self):
        root = self.retired_a()
        vault = self.vault_a()
        index = root / "000000000001.retired" / retention.INDEX
        original = index.read_bytes()
        index.unlink()
        self.assertUnverifiable(root)
        out = restore(root, vault, 1, W["digestA"], "retention-reindex")
        self.assertEqual("index rebuilt from archived originals", out["status"])
        self.assertEqual(original, index.read_bytes())
        self.assertEqual(2, journal.inspect(root).expired_segments)

    def test_corrupted_continuity_index_is_rebuilt_from_the_archive(self):
        root = self.retired_a()
        vault = self.vault_a()
        index = root / "000000000001.retired" / retention.INDEX
        original = index.read_bytes()
        index.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        self.assertUnverifiable(root)
        restore(root, vault, 1, W["digestA"], "retention-reindex")
        self.assertEqual(original, index.read_bytes())
        journal.inspect(root)

    def test_index_rebuild_from_a_damaged_archive_is_refused_and_replaces_nothing(self):
        root = self.retired_a()
        vault = self.vault_a()
        index = root / "000000000001.retired" / retention.INDEX
        index.unlink()
        seg = vault / "mirror" / f"{1:012}.seg"
        raw = bytearray(seg.read_bytes())
        raw[70] ^= 1
        seg.write_bytes(raw)
        with self.assertRaises(Invalid):
            restore(root, vault, 1, W["digestA"], "retention-reindex")
        self.assertFalse(index.exists())
        self.assertEqual([], self.leftovers(root))

    def test_rehydration_restores_bytes_identical_to_the_independently_retained_hashes(self):
        root, vault = self.retired_a(), self.vault_a()
        result = restore(root, vault, 1, W["digestA"])
        self.assertEqual(("rehydrated", "8"), (result["status"], result["through_sequence"]))
        for n in (1, 2):
            data = (root / f"{n:012}.seg").read_bytes()
            self.assertEqual(W["A"]["hashes"][n], hashlib.sha256(data).hexdigest())
            self.assertEqual((W["A"]["root"] / f"{n:012}.seg").read_bytes(), data)
        self.assertEqual([], self.retired_dirs(root))
        history = list(root.glob(f"{1:012}.{W['digestA']}.restored"))
        self.assertEqual(1, len(history))
        state = journal.inspect(root, include_events=True)
        self.assertEqual((0, 0), (state.expired_segments, state.expired_sequence))
        for key, value in W["A"]["state"].keys.items():
            self.assertEqual(value, state.keys[key])
        actions = [r["evidence"]["action"] for r in state.events if r["evidence"]["source"] == "retention"]
        self.assertEqual(["local_prefix_expired", "local_prefix_rehydrated"], actions)

    def test_multiple_ranges_are_rehydrated_newest_first(self):
        root, vault = self.retired_ab(), self.vault_a()
        hot, retired = self.hot(root), self.retired_dirs(root)
        self.assertEqual(["000000000001.retired", "000000000003.retired"], retired)
        with self.assertRaisesRegex(Invalid, "most recently expired range first"):
            restore(root, vault, 1, W["digestA"])
        self.assertUntouched(root, hot, retired)
        restore(root, vault, 3, W["digestB"])
        self.assertEqual(["000000000001.retired"], self.retired_dirs(root))
        self.assertEqual(2, journal.inspect(root).expired_segments)
        self.assertEqual(W["A"]["hashes"][3], file_sha(root / f"{3:012}.seg"))
        restore(root, vault, 1, W["digestA"])
        self.assertEqual([], self.retired_dirs(root))
        for n in (1, 2, 3):
            self.assertEqual(W["A"]["hashes"][n], file_sha(root / f"{n:012}.seg"))
        self.assertEqual(0, journal.inspect(root).expired_segments)

    def test_retirement_then_rehydration_then_retirement_again(self):
        root, vault = self.journal_a(), self.vault_a()
        apply(root, W["packA"], W["digestA"])
        restore(root, vault, 1, W["digestA"])
        apply(root, W["packA"], W["digestA"])
        restore(root, vault, 1, W["digestA"])
        state = journal.inspect(root, include_events=True)
        self.assertEqual(0, state.expired_segments)
        self.assertEqual(["local_prefix_expired", "local_prefix_rehydrated"] * 2,
                         [r["evidence"]["action"] for r in state.events if r["evidence"]["source"] == "retention"])
        self.assertEqual(2, len([p for p in root.iterdir() if ".restored" in p.name]))
        for n in (1, 2):
            self.assertEqual(W["A"]["hashes"][n], file_sha(root / f"{n:012}.seg"))

    def test_rehydration_from_a_damaged_archive_is_refused_and_the_journal_still_verifies(self):
        root, vault = self.retired_a(), self.vault_a()
        seg = vault / "mirror" / f"{2:012}.seg"
        raw = bytearray(seg.read_bytes())
        raw[90] ^= 1
        seg.write_bytes(raw)
        with self.assertRaises(Invalid):
            restore(root, vault, 1, W["digestA"])
        self.assertEqual(["000000000001.retired"], self.retired_dirs(root))
        self.assertEqual(2, journal.inspect(root).expired_segments)
        self.assertEqual([], self.leftovers(root))
        shutil.copyfile(W["A"]["vault"] / "mirror" / seg.name, seg)
        restore(root, vault, 1, W["digestA"])
        self.assertEqual(W["A"]["hashes"][2], file_sha(root / seg.name))

    def test_rehydration_with_a_missing_archive_original_is_refused(self):
        root, vault = self.retired_a(), self.vault_a()
        (vault / "mirror" / f"{2:012}.seg").unlink()
        with self.assertRaises((Invalid, OSError)):
            restore(root, vault, 1, W["digestA"])
        self.assertEqual(["000000000001.retired"], self.retired_dirs(root))
        self.assertEqual(2, journal.inspect(root).expired_segments)

    def test_rehydration_from_another_journals_archive_is_refused(self):
        root = self.retired_a()
        hot, retired = self.hot(root), self.retired_dirs(root)
        for command in ("retention-restore", "retention-reindex"):
            with self.assertRaises(Invalid):
                restore(root, W["B"]["vault"], 1, W["digestA"], command)
        self.assertUntouched(root, hot, retired)

    def test_rehydration_needs_the_matching_approval_digest(self):
        root, vault = self.retired_a(), self.vault_a()
        for digest in (W["digestB"], "0" * 64, "not-a-digest"):
            with self.assertRaises(Invalid):
                restore(root, vault, 1, digest)
        self.assertEqual(["000000000001.retired"], self.retired_dirs(root))

    def test_rehydration_with_exhausted_disk_keeps_the_signed_history_in_force(self):
        root, vault = self.retired_a(), self.vault_a()
        with patch.object(custody, "copy_segment", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            with self.assertRaises(OSError):
                restore(root, vault, 1, W["digestA"])
        self.assertEqual(["000000000001.retired"], self.retired_dirs(root))
        self.assertEqual(2, journal.inspect(root).expired_segments)
        restore(root, vault, 1, W["digestA"])

    def test_rehydration_interrupted_between_the_two_restored_originals_can_be_retried(self):
        root, vault = self.retired_a(), self.vault_a()
        real = retention.publish_new
        calls = []
        def second_fails(source, destination):
            calls.append(destination.name)
            if len(calls) == 2:
                raise Crash
            real(source, destination)
        with patch.object(retention, "publish_new", second_fails):
            with self.assertRaises(Crash):
                restore(root, vault, 1, W["digestA"])
        self.assertEqual([f"{n:012}.seg" for n in (1, 3, 4, 5, 6)], sorted(self.hot(root)))
        self.assertEqual(2, journal.inspect(root).expired_segments)
        restore(root, vault, 1, W["digestA"])
        self.assertEqual(0, journal.inspect(root).expired_segments)
        self.assertEqual([W["A"]["hashes"][1], W["A"]["hashes"][2]],
                         [file_sha(root / f"{n:012}.seg") for n in (1, 2)])

    def test_rehydration_interrupted_before_switching_readers_leaves_signed_history_in_force(self):
        root, vault = self.retired_a(), self.vault_a()
        with patch.object(retention, "move_directory", side_effect=Crash):
            with self.assertRaises(Crash):
                restore(root, vault, 1, W["digestA"])
        self.assertEqual(["000000000001.retired"], self.retired_dirs(root))
        self.assertEqual(2, journal.inspect(root).expired_segments)
        self.assertEqual([f"{n:012}.seg" for n in range(1, 7)], sorted(self.hot(root)))
        restore(root, vault, 1, W["digestA"])
        self.assertEqual(0, journal.inspect(root).expired_segments)

    def test_rehydration_interrupted_after_switching_readers_is_completed_by_a_retry(self):
        root, vault = self.retired_a(), self.vault_a()
        with patch.object(retention, "archive_event", side_effect=Crash):
            with self.assertRaises(Crash):
                restore(root, vault, 1, W["digestA"])
        self.assertEqual(0, journal.inspect(root).expired_segments)
        self.assertEqual("already rehydrated", restore(root, vault, 1, W["digestA"])["status"])
        actions = [r["evidence"]["action"] for r in journal.inspect(root, include_events=True).events
                   if r["evidence"]["source"] == "retention"]
        self.assertEqual(["local_prefix_expired", "local_prefix_rehydrated"], actions)

    def test_restore_of_a_range_that_was_never_retired_is_refused(self):
        root, vault = self.journal_a(), self.vault_a()
        with self.assertRaises((Invalid, OSError)):
            restore(root, vault, 1, W["digestA"])
        self.assertEqual([], self.retired_dirs(root))


class AccessListTest(JournalRule, Case):
    """What an administrator's retention command renames into the journal is read by every later journal read, the
    service's included: it must carry the journal's access list, not the list of the temporary folder it was staged
    in (tests.test_journal_folders: on Windows the journal rule and the security descriptors read back; elsewhere
    mode 0o700 on the folders)."""

    def test_retired_pack_rebuilt_index_and_restored_segments_carry_the_journals_rule(self):
        root, vault = self.journal_a(), self.vault_a()
        give_journal_rule(root)
        apply(root, W["packA"], W["digestA"])
        pack = root / "000000000001.retired"
        parts = [pack / name for name in (*retention.ATTACHMENTS, retention.INDEX)]
        self.assertJournalRule(pack, *parts, root / "retention-maintenance", root=root)
        (pack / retention.INDEX).unlink()
        restore(root, vault, 1, W["digestA"], "retention-reindex")
        self.assertJournalRule(pack / retention.INDEX, root=root)
        restore(root, vault, 1, W["digestA"])
        history = root / f"{1:012}.{W['digestA']}.restored"
        self.assertJournalRule(root / f"{1:012}.seg", root / f"{2:012}.seg", history,
                               *(history / part.name for part in parts), root=root)
        self.assertEqual([], self.leftovers(root))
        journal.inspect(root)


class TamperedRetirementTest(Case):
    """After retirement every signed or chained part is needed: any change, swap or removal fails verification."""

    def pack(self):
        return self.root / "000000000001.retired"

    def flip(self, path, offset=10):
        raw = bytearray(path.read_bytes())
        raw[offset] ^= 1
        path.write_bytes(raw)

    def test_untampered_retirement_verifies(self):
        root = self.retired_a()
        journal.inspect(root)
        run(cli().parse_args(["verify", str(root)]))

    def test_altered_manifest_fails(self):
        root = self.retired_a()
        self.flip(self.pack() / "manifest.json", 40)
        self.assertUnverifiable(root)

    def test_removed_manifest_fails(self):
        root = self.retired_a()
        (self.pack() / "manifest.json").unlink()
        self.assertUnverifiable(root)

    def test_altered_manifest_signature_fails(self):
        root = self.retired_a()
        sig = self.pack() / "manifest.json.sig"
        data = bytearray(sig.read_bytes())
        data[len(data) // 2] = ord("A") if data[len(data) // 2] != ord("A") else ord("B")
        sig.write_bytes(data)
        self.assertUnverifiable(root)

    def test_removed_manifest_signature_fails(self):
        root = self.retired_a()
        (self.pack() / "manifest.json.sig").unlink()
        self.assertUnverifiable(root)

    def test_manifest_signature_swapped_for_another_ranges_fails(self):
        root = self.retired_ab()
        shutil.copyfile(root / "000000000003.retired" / "manifest.json.sig", self.pack() / "manifest.json.sig")
        self.assertUnverifiable(root)

    def test_manifest_signed_by_an_unlisted_key_fails(self):
        root = self.retired_a()
        sign(self.pack() / "manifest.json", W["other_key"], retention.NAMESPACE)
        self.assertUnverifiable(root)

    def test_manifest_signature_in_the_wrong_namespace_fails(self):
        root = self.retired_a()
        sign(self.pack() / "manifest.json", W["ret_key"], "wardbook-checkpoint-v1")
        self.assertUnverifiable(root)

    def test_manifest_resigned_with_altered_boundary_fails(self):
        root = self.retired_a()
        manifest = parse((self.pack() / "manifest.json").read_bytes())
        manifest["members"][1]["seal"] = "c" * 64
        (self.pack() / "manifest.json").write_bytes(canonical(manifest) + b"\n")
        sign(self.pack() / "manifest.json", W["ret_key"], retention.NAMESPACE)
        self.assertUnverifiable(root)

    def test_manifest_resigned_with_altered_index_hash_fails(self):
        root = self.retired_a()
        manifest = parse((self.pack() / "manifest.json").read_bytes())
        manifest["index_sha256"] = "0" * 64
        (self.pack() / "manifest.json").write_bytes(canonical(manifest) + b"\n")
        sign(self.pack() / "manifest.json", W["ret_key"], retention.NAMESPACE)
        self.assertUnverifiable(root)

    def test_altered_continuity_data_fails(self):
        root = self.retired_a()
        self.flip(self.pack() / retention.INDEX, 5)
        self.assertUnverifiable(root)

    def test_truncated_or_extended_continuity_data_fails(self):
        root = self.retired_a()
        index = self.pack() / retention.INDEX
        good = index.read_bytes()
        for bad in (good[:-1], good[:-32], good + b"\0", b""):
            index.write_bytes(bad)
            self.assertUnverifiable(root)

    def test_removed_continuity_data_fails(self):
        root = self.retired_a()
        (self.pack() / retention.INDEX).unlink()
        self.assertUnverifiable(root)

    def test_continuity_data_swapped_for_another_ranges_fails(self):
        root = self.retired_ab()
        shutil.copyfile(root / "000000000003.retired" / retention.INDEX, self.pack() / retention.INDEX)
        self.assertUnverifiable(root)

    def test_altered_tying_checkpoint_fails(self):
        root = self.retired_a()
        self.flip(self.pack() / "checkpoint.json", 12)
        self.assertUnverifiable(root)

    def test_altered_tying_checkpoint_signature_fails(self):
        root = self.retired_a()
        sig = self.pack() / "checkpoint.json.sig"
        data = bytearray(sig.read_bytes())
        data[len(data) // 2] = ord("A") if data[len(data) // 2] != ord("A") else ord("B")
        sig.write_bytes(data)
        self.assertUnverifiable(root)

    def test_removed_tying_checkpoint_fails(self):
        root = self.retired_a()
        (self.pack() / "checkpoint.json").unlink()
        self.assertUnverifiable(root)

    def test_tying_checkpoint_swapped_for_an_earlier_signed_receipt_fails(self):
        root = self.retired_a()
        donor = W["A"]["vault"] / "receipts" / f"{1:012}.receipt"
        shutil.copyfile(donor / "checkpoint.json", self.pack() / "checkpoint.json")
        shutil.copyfile(donor / "checkpoint.json.sig", self.pack() / "checkpoint.json.sig")
        self.assertUnverifiable(root)

    def test_tying_checkpoint_swapped_for_another_journals_fails(self):
        root = self.retired_a()
        donor = W["B"]["vault"] / "receipts" / f"{2:012}.receipt"
        shutil.copyfile(donor / "checkpoint.json", self.pack() / "checkpoint.json")
        shutil.copyfile(donor / "checkpoint.json.sig", self.pack() / "checkpoint.json.sig")
        self.assertUnverifiable(root)

    def test_removed_retirement_directory_fails(self):
        root = self.retired_a()
        shutil.rmtree(self.pack())
        self.assertUnverifiable(root)

    def test_retirement_directory_renamed_to_another_range_fails(self):
        root = self.retired_a()
        self.pack().rename(root / "000000000002.retired")
        self.assertUnverifiable(root)

    def test_retirement_directory_replaced_by_a_plain_file_fails(self):
        root = self.retired_a()
        shutil.rmtree(self.pack())
        self.pack().write_bytes(b"not a directory")
        self.assertUnverifiable(root)

    def test_altered_remaining_segment_fails(self):
        root = self.retired_a()
        self.flip(root / f"{4:012}.seg", 70)
        self.assertUnverifiable(root)

    def test_truncated_remaining_segment_fails(self):
        root = self.retired_a()
        seg = root / f"{4:012}.seg"
        seg.write_bytes(seg.read_bytes()[:-10])
        self.assertUnverifiable(root)

    def test_removed_remaining_segments_fail(self):
        for removed in ((3,), (4,), (3, 4, 5, 6)):
            with self.subTest(removed=removed):
                root = self.copy(W["retiredA"], "j" + "".join(map(str, removed)))
                for n in removed:
                    (root / f"{n:012}.seg").unlink()
                self.assertUnverifiable(root)

    def test_remaining_segment_swapped_for_another_journals_fails(self):
        root = self.retired_a()
        shutil.copyfile(W["B"]["root"] / f"{4:012}.seg", root / f"{4:012}.seg")
        self.assertUnverifiable(root)

    def test_remaining_segment_swapped_for_another_position_of_the_same_journal_fails(self):
        root = self.retired_a()
        shutil.copyfile(root / f"{5:012}.seg", root / f"{4:012}.seg")
        self.assertUnverifiable(root)

    def test_removed_newer_retirement_directory_fails(self):
        root = self.retired_ab()
        shutil.rmtree(root / "000000000003.retired")
        self.assertUnverifiable(root)

    def test_hot_copy_of_a_retired_segment_does_not_override_the_signed_history(self):
        root = self.retired_a()
        shutil.copyfile(W["B"]["root"] / f"{1:012}.seg", root / f"{1:012}.seg")
        journal.inspect(root)
        self.assertEqual(2, journal.inspect(root).expired_segments)

    def test_checkpoint_beyond_the_retired_prefix_still_catches_truncation_of_live_segments(self):
        root = self.retired_a()
        journal.inspect(root, checkpoint=W["A"]["receipts"][3])
        for n in (4, 5, 6):
            (root / f"{n:012}.seg").unlink()
        journal.inspect(root)  # the bare chain cannot notice a missing tail ...
        with self.assertRaisesRegex(Invalid, "checkpoint absent or inconsistent"):  # ... but a signed checkpoint can
            journal.inspect(root, checkpoint=W["A"]["receipts"][3])


if __name__ == "__main__":
    unittest.main()
