import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wardbook import config, journal
from wardbook.dpkg import read_dpkg, watch_dpkg


class LiveDpkgTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "journal"
        journal.init(self.root)
        self.cfg = config.load(Path(__file__).resolve().parents[1] / "wardbook.toml")
        self.path = Path(tmp.name) / "dpkg.log"
        self.path.write_text("2026-01-01 01:02:03 status installed old:amd64 1.0\n", encoding="utf-8")

    def watch(self, on_ready):
        return watch_dpkg(self.root, self.path, "vm.log1", "+00:00", self.cfg, 0.5, ready=on_ready)

    def test_initial_replay_live_append_then_saved_replay(self):
        def write():
            with self.path.open("ab") as out:
                out.write(b"2026-01-01 01:04:00 status installed new:amd64 2.0\n")
        result = self.watch(write)
        self.assertEqual((2, None), (result["accepted"], result["gap_reason"]))
        events = [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]
        self.assertEqual(["saved-dpkg-log", "live-dpkg-log"], [e["capture"] for e in events])
        replay = journal.append(self.root, read_dpkg(self.path, "vm.log1", "+00:00", self.cfg))
        self.assertEqual((0, 2), (replay["accepted"], replay["duplicates"]))

    def test_truncation_emits_gap(self):
        result = self.watch(lambda: self.path.write_bytes(b""))
        self.assertEqual("source_generation_changed", result["gap_reason"])
        ev = journal.inspect(self.root, include_events=True).events[-1]["evidence"]
        self.assertEqual(("health", "degraded"), (ev["class"], ev["fields"]["state"]))

    def test_no_partial_line_committed(self):
        def partial():
            with self.path.open("ab") as out:
                out.write(b"2026-01-01 01:04:00 status installed unfinished")
        result = self.watch(partial)
        self.assertEqual("unconsumed_at_deadline", result["gap_reason"])
        self.assertEqual(1, result["accepted"])

    def test_overwrite_during_last_sleep_is_a_gap(self):
        # Move the clock past the deadline on the first sleep, after initial replay.
        clock = [0.0]
        def replace_tail(_):
            self.path.write_bytes(self.path.read_bytes().replace(b"old:", b"new:"))
            clock[0] = 1.0
        with patch("wardbook.dpkg.time.monotonic", side_effect=lambda: clock[0]), \
             patch("wardbook.dpkg.time.sleep", side_effect=replace_tail):
            result = self.watch(None)
        self.assertEqual("source_prefix_changed", result["gap_reason"])
        events = [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]
        self.assertEqual(["installed_state", "source_prefix_changed"], [e["action"] for e in events])
