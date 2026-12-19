"""Checkpoint exchange tests. The 'share' is modelled as two temporary directories (exchange and vault)."""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from wardbook import anchor as anchor_module
from wardbook import config, custody, journal
from wardbook.codec import Invalid, canonical, parse, sha
from wardbook.events import normalize
from wardbook.service import health

BASE = Path(__file__).resolve().parents[1]
CONF = BASE / "wardbook.toml"


def package_event(cfg, number):
    return normalize({"os": "linux", "source": "dpkg", "epoch": "guest.dpkg-1", "record": str(number),
                      "event": "installed", "time": "2026-01-01T09:00:00Z",
                      "data": {"package": f"pkg{number}", "version": "1.0"}}, cfg)


@unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH required")
class CustodyTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.cfg = config.load(CONF)
        self.root = self.tmp / "journal"
        journal.init(self.root)
        self.count = 0
        self.exchange = self.tmp / "share" / "exchange"
        self.vault = self.tmp / "verifier" / "vault"
        (self.tmp / "share").mkdir()
        (self.tmp / "verifier").mkdir()
        self.key = self.tmp / "verifier-key"
        subprocess.run([shutil.which("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
                       check=True, capture_output=True, timeout=20)
        self.signers = self.tmp / "signers"
        self.signers.write_text("wardbook-owner " + self.key.with_suffix(".pub").read_text())

    # helpers
    def add(self, n=1):
        for _ in range(n):
            self.count += 1
            journal.append(self.root, [package_event(self.cfg, self.count)])

    def enroll(self):
        return custody.provision(self.root / journal.META, self.exchange, self.vault)

    def offer(self, **kw):
        return custody.offer(self.root, self.exchange, self.signers, **kw)

    def receive(self, **kw):
        return custody.receive(self.exchange, self.vault, self.key, self.signers, **kw)

    def status(self, max_age=3600):
        return custody.custody_status(self.vault, self.signers, max_age)

    def incoming(self):
        return sorted(p.name for p in (self.exchange / "incoming").glob("*.seg"))

    def receipts(self, base):
        return sorted(p.name for p in (base / "receipts").glob("*.receipt"))

    def other_stream(self, name):
        """A second, unrelated journal enrolled into a different share."""
        other = self.tmp / name
        journal.init(other)
        exchange, vault = self.tmp / (name + "-exchange"), self.tmp / (name + "-vault")
        custody.provision(other / journal.META, exchange, vault)
        return other, exchange, vault

    def test_custody_works_with_a_checkpoint_only_signers_file_that_control_commands_refuse(self):
        from wardbook import control
        self.signers.write_text('wardbook-owner namespaces="wardbook-checkpoint-v1" ' + self.key.with_suffix(".pub").read_text())
        self.add()
        self.enroll()
        self.offer()
        self.assertEqual(1, self.receive()["signed_this_pass"])
        self.assertEqual(1, self.offer()["signed_segments"])
        with self.assertRaisesRegex(Invalid, r'line 1 must carry one namespaces="\.\.\." option listing only wardbook-config-v1,'):
            config.restricted_signers(self.signers, control.NAMESPACES)

    # enrollment
    def test_enrollment_creates_marked_private_layout(self):
        self.add()
        result = self.enroll()
        identity = journal.identity(self.root)
        self.assertEqual(identity["stream"], result["stream"])
        for base in (self.exchange, self.vault):
            self.assertTrue((base / custody.MARKER).is_file())
            self.assertTrue((base / "receipts").is_dir())
        self.assertTrue((self.exchange / "incoming").is_dir())
        self.assertTrue((self.vault / "mirror" / journal.META).is_file())
        self.assertEqual(identity, journal.identity(self.vault / "mirror"))
        self.assertEqual(0, len(list((self.vault / "mirror").glob("*.seg"))))

    def test_enrollment_rejects_wrong_file_existing_or_nested_locations(self):
        with self.assertRaisesRegex(Invalid, "identity.json"):
            custody.provision(self.root / "writer.lock", self.exchange, self.vault)
        self.exchange.mkdir()
        with self.assertRaisesRegex(Invalid, "new exchange"):
            self.enroll()
        self.exchange.rmdir()
        with self.assertRaisesRegex(Invalid, "separate"):
            custody.provision(self.root / journal.META, self.root / "exchange", self.vault)
        with self.assertRaisesRegex(Invalid, "separate"):
            custody.provision(self.root / journal.META, self.exchange, self.exchange / "vault")
        self.assertFalse(self.exchange.exists())

    # absent or changed share
    def test_absent_share_directory_is_an_error_not_an_empty_delivery(self):
        self.add()
        self.enroll()
        shutil.rmtree(self.exchange)
        with self.assertRaises(FileNotFoundError):
            self.offer()
        with self.assertRaises(FileNotFoundError):
            self.receive()

    def test_incomplete_share_is_rejected(self):
        self.add()
        self.enroll()
        (self.exchange / "incoming").rmdir()
        with self.assertRaisesRegex(Invalid, "incomplete"):
            self.offer()

    def test_share_replaced_by_another_stream_is_rejected(self):
        self.add()
        self.enroll()
        _, foreign_exchange, _ = self.other_stream("foreign")
        with self.assertRaisesRegex(Invalid, "identity mismatch"):
            custody.offer(self.root, foreign_exchange, self.signers)
        with self.assertRaisesRegex(Invalid, "identity mismatch"):
            custody.receive(foreign_exchange, self.vault, self.key, self.signers)
        self.assertEqual([], self.incoming())

    def test_marker_altered_in_place_is_rejected(self):
        self.add()
        self.enroll()
        marker = self.exchange / custody.MARKER
        marker.write_bytes(marker.read_bytes() + b" ")
        with self.assertRaisesRegex(Invalid, "identity mismatch"):
            self.offer()

    def test_journal_and_share_must_be_separate(self):
        self.add()
        self.enroll()
        with self.assertRaisesRegex(Invalid, "separate"):
            custody.offer(self.root, self.root / "delivery-state", self.signers)

    # submission
    def test_offer_uploads_new_segments_once(self):
        self.add(3)
        self.enroll()
        first = self.offer()
        self.assertEqual((3, 3, 0, 3, None), (first["uploaded_segments"], first["local_segments"],
                                              first["signed_segments"], first["unanchored_segments"],
                                              first["signed_at"]))
        self.assertEqual([f"{n:012}.seg" for n in (1, 2, 3)], self.incoming())
        for n in (1, 2, 3):
            self.assertEqual((self.root / f"{n:012}.seg").read_bytes(),
                             (self.exchange / "incoming" / f"{n:012}.seg").read_bytes())
        self.assertEqual(0, self.offer()["uploaded_segments"])
        self.assertEqual([], [p for p in (self.exchange / "incoming").iterdir() if p.is_dir()])

    def test_offer_conflicting_existing_submission_fails(self):
        self.add(2)
        self.enroll()
        self.offer()
        target = self.exchange / "incoming" / f"{1:012}.seg"
        target.write_bytes(target.read_bytes() + b"x")
        with self.assertRaisesRegex(Invalid, "conflicts with local journal"):
            self.offer()

    def test_offer_copy_refuses_oversized_segment(self):
        self.add()
        self.enroll()
        with patch.object(custody, "MAX_SEGMENT", 16):
            with self.assertRaises(Invalid):
                self.offer()
        self.assertEqual([], self.incoming())
        self.assertEqual([], list((self.exchange / "incoming").iterdir()))

    def test_overlapping_delivery_with_identical_submission_is_accepted(self):
        self.add(2)
        self.enroll()
        shutil.copyfile(self.root / f"{1:012}.seg", self.exchange / "incoming" / f"{1:012}.seg")
        result = self.offer()
        self.assertEqual(1, result["uploaded_segments"])
        self.assertEqual(2, len(self.incoming()))

    def test_concurrent_submission_race_identical_and_conflicting(self):
        self.add()
        self.enroll()
        real_link = os.link
        dest = self.exchange / "incoming" / f"{1:012}.seg"

        def racing(payload):
            def link(src, dst):
                dest.write_bytes(payload if payload is not None else Path(src).read_bytes())
                return real_link(src, dst)  # raises FileExistsError
            return link
        with patch("wardbook.custody.os.link", racing(b"someone else")):
            with self.assertRaisesRegex(Invalid, "concurrent submission conflicts"):
                self.offer()
        dest.unlink()
        with patch("wardbook.custody.os.link", racing(None)):
            self.assertEqual(1, self.offer()["uploaded_segments"])

    # receipts and receiving
    def test_full_cycle_signs_and_publishes_receipts(self):
        self.add(2)
        self.enroll()
        self.offer()
        result = self.receive()
        self.assertEqual(2, result["signed_this_pass"])
        self.assertEqual(2, result["signed_segments"])
        self.assertEqual(self.receipts(self.vault), self.receipts(self.exchange))
        self.assertEqual(2, len(self.receipts(self.exchange)))
        after = self.offer()
        self.assertEqual((2, 0), (after["signed_segments"], after["unanchored_segments"]))
        self.assertIsNotNone(after["signed_at"])
        self.assertEqual(0, self.receive()["signed_this_pass"])
        self.add()
        self.assertEqual(1, self.offer()["uploaded_segments"])
        self.assertEqual(1, self.receive()["signed_this_pass"])
        self.assertEqual(3, self.status()["signed_segments"])

    def test_receive_with_nothing_incoming_signs_nothing(self):
        self.add()
        self.enroll()
        result = self.receive()
        self.assertEqual(0, result["signed_this_pass"])
        self.assertEqual([], self.receipts(self.vault))

    def test_corrupted_incoming_segment_is_not_mirrored_or_signed(self):
        self.add(2)
        self.enroll()
        self.offer()
        segment = self.exchange / "incoming" / f"{1:012}.seg"
        raw = bytearray(segment.read_bytes())
        raw[45] ^= 1
        segment.write_bytes(raw)
        with self.assertRaises(Invalid):
            self.receive()
        self.assertEqual([], list((self.vault / "mirror").glob("*.seg")))
        self.assertEqual([], self.receipts(self.vault))
        self.assertEqual([], self.receipts(self.exchange))
        self.assertEqual([], [p for p in self.vault.iterdir() if p.name.startswith("incoming-")])

    def test_truncated_and_oversized_incoming_segments_are_rejected(self):
        self.add()
        self.enroll()
        self.offer()
        segment = self.exchange / "incoming" / f"{1:012}.seg"
        good = segment.read_bytes()
        segment.write_bytes(good[:-10])
        with self.assertRaises(Invalid):
            self.receive()
        segment.write_bytes(good)
        with patch.object(custody, "MAX_SEGMENT", 16):
            with self.assertRaisesRegex(Invalid, "size budget"):
                self.receive()
        self.assertEqual(1, self.receive()["signed_this_pass"])

    def test_incoming_segment_from_other_stream_is_rejected(self):
        self.add()
        self.enroll()
        other, _, _ = self.other_stream("foreign")
        journal.append(other, [package_event(self.cfg, 1)])
        shutil.copyfile(other / f"{1:012}.seg", self.exchange / "incoming" / f"{1:012}.seg")
        with self.assertRaises(Invalid):
            self.receive()
        self.assertEqual([], self.receipts(self.vault))

    def test_interrupted_signing_then_restart_recovers_mirrored_segment(self):
        self.add(2)
        self.enroll()
        self.offer()
        failed = subprocess.CompletedProcess([], 1, b"", b"")
        with patch.object(anchor_module.subprocess, "run", return_value=failed):
            with self.assertRaisesRegex(Invalid, "signing failed"):
                self.receive()
        # The verified segment is already mirrored but no receipt exists yet.
        self.assertEqual(1, len(list((self.vault / "mirror").glob("*.seg"))))
        self.assertEqual([], self.receipts(self.vault))
        self.assertEqual([], [p for p in self.vault.iterdir() if p.name.startswith("unsigned-")])
        result = self.receive()
        self.assertEqual(2, result["signed_this_pass"])
        self.assertEqual(2, len(self.receipts(self.exchange)))

    def test_interrupted_publication_then_restart_republishes_retained_receipt(self):
        self.add()
        self.enroll()
        self.offer()
        with patch.object(custody, "publish_receipt", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                self.receive()
        self.assertEqual(1, len(self.receipts(self.vault)))
        self.assertEqual([], self.receipts(self.exchange))
        self.assertEqual(0, self.offer()["signed_segments"])
        self.assertEqual(0, self.receive()["signed_this_pass"])
        self.assertEqual(self.receipts(self.vault), self.receipts(self.exchange))
        self.assertEqual(1, self.offer()["signed_segments"])

    def test_staged_publication_directory_never_becomes_a_partial_receipt(self):
        self.add()
        self.enroll()
        self.offer()
        self.receive()
        private = self.vault / "receipts" / f"{1:012}.receipt"
        public = self.exchange / "receipts" / f"{2:012}.receipt"
        with patch.object(custody, "sync_dir", side_effect=OSError("no space")):
            with self.assertRaises(OSError):
                custody.publish_receipt(private, public, self.signers)
        self.assertFalse(public.exists())
        self.assertEqual([], [p for p in public.parent.iterdir() if p.name.startswith("publishing-")])

    def test_publish_receipt_conflict_and_idempotence(self):
        self.add(2)
        self.enroll()
        self.offer()
        self.receive()
        first = self.vault / "receipts" / f"{1:012}.receipt"
        second = self.vault / "receipts" / f"{2:012}.receipt"
        custody.publish_receipt(first, self.exchange / "receipts" / first.name, self.signers)
        with self.assertRaisesRegex(Invalid, "conflicts with private custody"):
            custody.publish_receipt(second, self.exchange / "receipts" / first.name, self.signers)

    def test_receive_refuses_when_public_receipts_run_ahead_of_private(self):
        self.add(2)
        self.enroll()
        self.offer()
        self.receive()
        shutil.rmtree(self.vault / "receipts" / f"{2:012}.receipt")
        with self.assertRaises(Invalid):
            self.receive()

    def test_receive_refuses_diverged_public_and_private_history(self):
        self.add(2)
        self.enroll()
        self.offer()
        self.receive()
        public = self.exchange / "receipts"
        private = self.vault / "receipts"
        # Swap in the (valid, signed) receipt 1 as the public tip while retained history says 2.
        shutil.rmtree(public / f"{2:012}.receipt")
        self.assertEqual(1, len(self.receipts(self.exchange)))
        self.assertEqual(2, len(self.receipts(self.vault)))
        # Republication of the missing tip is the legitimate recovery and must succeed...
        self.assertEqual(0, self.receive()["signed_this_pass"])
        self.assertEqual(self.receipts(self.vault), self.receipts(self.exchange))
        # ...but a public tip that differs from the retained one must fail.
        shutil.rmtree(public / f"{2:012}.receipt")
        shutil.copytree(private / f"{1:012}.receipt", public / f"{2:012}.receipt")
        with self.assertRaises(Invalid):
            self.receive()

    def test_overlapping_receivers_are_serialised_by_the_vault_lock(self):
        self.add()
        self.enroll()
        self.offer()
        with journal.writer(self.vault):
            with self.assertRaisesRegex(Invalid, "writer busy"):
                self.receive()
        self.assertEqual(1, self.receive()["signed_this_pass"])

    # missing / regressed / tampered receipts
    def test_missing_receipt_in_sequence_is_detected(self):
        self.add(2)
        self.enroll()
        self.offer()
        self.receive()
        shutil.rmtree(self.exchange / "receipts" / f"{1:012}.receipt")
        with self.assertRaisesRegex(Invalid, "sequence is incomplete"):
            self.offer()

    def test_acknowledgment_that_disappears_after_being_observed_is_detected(self):
        self.add(2)
        self.enroll()
        self.offer()
        self.receive()
        self.assertEqual(2, self.offer()["signed_segments"])
        shutil.rmtree(self.exchange / "receipts" / f"{2:012}.receipt")
        with self.assertRaisesRegex(Invalid, "disappeared or regressed"):
            self.offer()
        shutil.rmtree(self.exchange / "receipts" / f"{1:012}.receipt")
        with self.assertRaisesRegex(Invalid, "disappeared or regressed"):
            self.offer()

    def test_regressed_share_restored_from_older_copy_is_detected(self):
        self.add(2)
        self.enroll()
        self.offer(limit=1)
        self.receive(limit=1)
        old_copy = self.tmp / "old-share"
        shutil.copytree(self.exchange, old_copy)
        self.offer(limit=1)
        self.receive(limit=1)
        self.assertEqual(2, self.offer()["signed_segments"])
        shutil.rmtree(self.exchange)
        shutil.copytree(old_copy, self.exchange)
        with self.assertRaisesRegex(Invalid, "disappeared or regressed"):
            self.offer()

    def test_receipt_replaced_after_observation_is_detected(self):
        self.add(2)
        self.enroll()
        self.offer()
        self.receive()
        self.offer()
        # A different, validly signed receipt chain of the same length: re-run against a rebuilt vault.
        shutil.rmtree(self.exchange / "receipts" / f"{2:012}.receipt")
        stray = self.vault / "receipts" / f"{2:012}.receipt"
        saved = parse((self.root / "delivery-state" / "ack.json").read_bytes())
        tampered = canonical({**saved, "receipt_sha256": "0" * 64})
        (self.root / "delivery-state" / "ack.json").write_bytes(tampered)
        shutil.copytree(stray, self.exchange / "receipts" / stray.name)
        with self.assertRaisesRegex(Invalid, "changed"):
            self.offer()

    def test_tampered_or_unsigned_receipt_is_rejected(self):
        self.add()
        self.enroll()
        self.offer()
        self.receive()
        receipt = self.exchange / "receipts" / f"{1:012}.receipt" / "checkpoint.json"
        original = receipt.read_bytes()
        receipt.write_bytes(original.replace(b'"segments":1', b'"segments":9'))
        with self.assertRaisesRegex(Invalid, "signature"):
            self.offer()
        receipt.write_bytes(original)
        (receipt.parent / "checkpoint.json.sig").unlink()
        with self.assertRaises(Invalid):
            self.offer()

    def test_receipt_signed_by_untrusted_key_is_rejected(self):
        self.add()
        self.enroll()
        self.offer()
        self.receive()
        intruder = self.tmp / "intruder"
        subprocess.run([shutil.which("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-f", str(intruder)],
                       check=True, capture_output=True, timeout=20)
        wrong = self.tmp / "wrong-signers"
        wrong.write_text("wardbook-owner " + intruder.with_suffix(".pub").read_text())
        with self.assertRaisesRegex(Invalid, "signature"):
            custody.offer(self.root, self.exchange, wrong)

    def test_oversized_receipt_is_rejected(self):
        folder = self.tmp / "receipt"
        folder.mkdir()
        (folder / "checkpoint.json").write_bytes(b" " * 8193)
        with self.assertRaisesRegex(Invalid, "oversized"):
            custody.signed_receipt(folder, self.signers)

    def test_receipt_beyond_local_journal_is_rejected(self):
        self.add(2)
        self.enroll()
        self.offer()
        self.receive()
        real = journal.inspect
        with patch.object(journal, "inspect", wraps=real) as spy:
            def shorter(root, **kw):
                state = real(root, **kw)
                state.segments = 1
                return state
            spy.side_effect = shorter
            with self.assertRaisesRegex(Invalid, "beyond the local journal"):
                self.offer()

    # backlog
    def test_offer_stages_at_most_64_segments_beyond_acknowledgment(self):
        self.add(66)
        self.enroll()
        first = self.offer()
        self.assertEqual((64, 66, 0, 66), (first["uploaded_segments"], first["local_segments"],
                                           first["signed_segments"], first["unanchored_segments"]))
        self.assertEqual(64, len(self.incoming()))
        self.assertNotIn(f"{65:012}.seg", self.incoming())
        self.assertEqual(0, self.offer()["uploaded_segments"])
        self.assertEqual(64, len(self.incoming()))

    def test_receive_signs_at_most_64_segments_per_pass_and_resumes(self):
        self.add(66)
        self.enroll()
        self.offer(limit=100)
        self.assertEqual(66, len(self.incoming()))
        # Signature verification of the growing chain dominates the cost; the signing path stays real.
        with patch.object(custody, "signature"), patch.object(anchor_module, "signature"):
            first = self.receive()
            self.assertEqual((64, 64), (first["signed_this_pass"], first["signed_segments"]))
            self.assertEqual(64, len(self.receipts(self.exchange)))
            second = self.receive()
            self.assertEqual((2, 66), (second["signed_this_pass"], second["signed_segments"]))
            self.assertEqual(66, len(self.receipts(self.exchange)))

    def test_receive_limit_parameter_bounds_one_pass(self):
        self.add(3)
        self.enroll()
        self.offer()
        self.assertEqual(2, self.receive(limit=2)["signed_this_pass"])
        self.assertEqual(2, len(self.receipts(self.exchange)))
        self.assertEqual(1, self.receive(limit=2)["signed_this_pass"])

    # freshness
    def heartbeat_and_deliver(self):
        self.add()
        health(self.root, self.cfg, "delivery", "checkpoint_heartbeat", "healthy")
        self.enroll()
        self.offer()
        self.receive()

    @staticmethod
    def clock(offset):
        class Clock(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime.now(tz) + offset
        return Clock

    def test_status_is_current_with_fresh_receipt_and_heartbeat(self):
        self.heartbeat_and_deliver()
        status = self.status()
        self.assertTrue(status["current"])
        self.assertEqual(2, status["signed_segments"])
        self.assertEqual(2, status["mirror_segments"])
        self.assertTrue(0 <= status["receipt_age_seconds"] < 60)
        self.assertTrue(0 <= status["endpoint_heartbeat_age_seconds"] < 60)

    def test_status_is_stale_when_heartbeat_and_receipt_are_old(self):
        self.heartbeat_and_deliver()
        with patch("wardbook.custody.datetime", self.clock(timedelta(hours=2))):
            status = self.status(max_age=600)
        self.assertFalse(status["current"])
        self.assertGreater(status["receipt_age_seconds"], 7000)
        self.assertGreater(status["endpoint_heartbeat_age_seconds"], 7000)
        with patch("wardbook.custody.datetime", self.clock(timedelta(hours=2))):
            self.assertTrue(self.status(max_age=604800)["current"])

    def test_status_is_stale_without_any_heartbeat_even_if_receipt_is_fresh(self):
        self.add()
        self.enroll()
        self.offer()
        self.receive()
        status = self.status()
        self.assertIsNone(status["endpoint_heartbeat_age_seconds"])
        self.assertIsNotNone(status["receipt_age_seconds"])
        self.assertFalse(status["current"])

    def test_status_with_no_receipts_is_not_current(self):
        self.add()
        self.enroll()
        status = self.status()
        self.assertEqual((None, None, 0, False), (status["signed_at"], status["receipt_age_seconds"],
                                                 status["signed_segments"], status["current"]))

    def test_heartbeat_after_the_last_signed_sequence_does_not_count(self):
        self.add()
        self.enroll()
        self.offer()
        self.receive()
        health(self.root, self.cfg, "delivery", "checkpoint_heartbeat", "healthy")
        self.offer()
        real_run = subprocess.run
        failed = subprocess.CompletedProcess([], 1, b"", b"")

        def fail_signing_only(cmd, *a, **kw):
            # subprocess.run is one shared function: verification must keep working
            return failed if "sign" in cmd else real_run(cmd, *a, **kw)
        with patch.object(anchor_module.subprocess, "run", side_effect=fail_signing_only):
            with self.assertRaisesRegex(Invalid, "signing failed"):
                self.receive()
        status = self.status()
        self.assertEqual((1, 2), (status["signed_segments"], status["mirror_segments"]))
        self.assertIsNone(status["endpoint_heartbeat_age_seconds"])
        self.assertFalse(status["current"])

    def test_non_service_or_other_action_events_are_not_heartbeats(self):
        self.add()
        health(self.root, self.cfg, "delivery", "something_else", "healthy")
        self.enroll()
        self.offer()
        self.receive()
        self.assertIsNone(self.status()["endpoint_heartbeat_age_seconds"])

    def signed_entry(self, ingested=None, **evidence):
        self.count += 1
        event = {"key": sha(canonical(["test-heartbeat", self.count])), "source": "service",
                 "action": "checkpoint_heartbeat", "class": "health", "record": "delivery", "basis": "observed",
                 "occurred": None, "fields": {"state": "healthy"}, **evidence}
        event = {k: v for k, v in event.items() if v is not None}
        if ingested is None:
            journal.append(self.root, [event])
        else:
            real_commit = journal.commit

            def stamped(*a, **kw):  # only the stored frames carry the malformed time, not append's own clock
                with patch("wardbook.journal.utc_now", return_value=ingested):
                    return real_commit(*a, **kw)
            with patch("wardbook.journal.commit", stamped):
                journal.append(self.root, [event])
        self.offer()
        self.receive()

    def test_malformed_endpoint_entries_are_not_current_and_exit_2(self):
        from wardbook.__main__ import main
        self.add()
        self.enroll()
        cases = [({"ingested": "2026-01-01T00:00:00"}, "ingestion time"), ({"ingested": 5}, "ingestion time"),
                 ({"ingested": "garbage"}, "ingestion time"), ({"ingested": "0001-01-01T00:00:00+01:00"}, "ingestion time"),
                 ({"source": None}, "lacks a source"), ({"action": None}, "lacks a source")]
        for kwargs, reason in cases:
            with self.subTest(**{k: str(v) for k, v in kwargs.items()}):
                self.signed_entry(**kwargs)
                status = self.status()
                self.assertFalse(status["current"])
                self.assertIn(reason, status["reason"])
                with patch("sys.stdout", None):
                    self.assertEqual(2, main(["custody-status", str(self.vault), "--signers", str(self.signers)]))
        self.signed_entry()
        status = self.status()
        self.assertEqual((True, None), (status["current"], status["reason"]))

    def test_malformed_cached_acknowledgment_is_invalid(self):
        self.add()
        self.enroll()
        self.offer()
        self.receive()
        self.offer()
        (self.root / "delivery-state" / "ack.json").write_bytes(canonical({"segments": "1"}))
        with self.assertRaisesRegex(Invalid, "cached custody acknowledgment"):
            self.offer()

    def test_status_age_threshold_bounds(self):
        self.add()
        self.enroll()
        for bad in (0, 4, 604801):
            with self.assertRaisesRegex(Invalid, "threshold"):
                self.status(bad)
        self.assertFalse(self.status(5)["current"])
        self.assertFalse(self.status(604800)["current"])

    def test_status_on_absent_or_foreign_vault_fails(self):
        self.add()
        self.enroll()
        shutil.rmtree(self.vault / "receipts")
        with self.assertRaisesRegex(Invalid, "incomplete"):
            self.status()
        with self.assertRaises(FileNotFoundError):
            custody.custody_status(self.tmp / "absent", self.signers, 600)


if __name__ == "__main__":
    unittest.main()
