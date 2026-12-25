"""journal.append in a long-running process: the state it keeps between calls, what makes it read in full again, and
the full reads that hand records over instead of collecting them. Reads are counted, never timed."""
from contextlib import contextmanager
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from wardbook import alerts, appcontrol, journal, outbound, snapshot, winevt
from wardbook.__main__ import cli, run
from wardbook.codec import Invalid, canonical, sha

BASE = Path(__file__).resolve().parents[1]
WAIT = 30


def event(name, **fields):
    return {"key": sha(canonical(["append-test", name])), "source": "test", "class": "files", "action": "seen",
            "record": str(name), "occurred": "2026-01-01T00:00:00Z", "basis": "observed", "fields": fields}


def bookmark(n, epoch="e.1", source="security"):
    return {"key": sha(canonical(["bookmark", n, epoch, source])), "source": "wardbook", "class": "health",
            "action": "windows_bookmark", "epoch": epoch, "record": source, "occurred": None, "basis": "observed",
            "fields": {"source": source, "state": "healthy", "bookmark": f"<b{n}/>", "generation": "0"}}


@contextmanager
def segments_read():
    """The names of the segments verified while the block runs."""
    read, real = [], journal.consume_segment

    def counting(st, part, **kw):
        read.append(part.name)
        return real(st, part, **kw)
    with patch.object(journal, "consume_segment", counting):
        yield read


def seg(n):
    return f"{n:012}.seg"


class Case(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.root = self.tmp / "journal"
        journal.init(self.root)

    def fill(self, count=3):
        for n in range(count):
            journal.append(self.root, [event(n)])

    def records(self):
        return [r["evidence"]["record"] for r in journal.inspect(self.root, include_events=True).events]


class KeptState(Case):
    def test_a_later_append_reads_no_old_segment(self):
        self.fill(5)
        with segments_read() as read:
            result = journal.append(self.root, [event("new"), event(0)])
        self.assertEqual([], read)
        self.assertEqual((1, 1, "12"), (result["accepted"], result["duplicates"], result["sequence"]))
        self.assertEqual(["0", "1", "2", "3", "4", "new"], self.records())

    def test_another_process_s_append_is_the_only_segment_read(self):
        self.fill()
        code = ("import sys; from pathlib import Path; from wardbook import journal; from tests.test_journal_append "
                "import event; journal.append(Path(sys.argv[1]), [event('other')])")
        subprocess.run([sys.executable, "-B", "-c", code, str(self.root)], cwd=BASE, check=True, timeout=60)
        with segments_read() as read:
            result = journal.append(self.root, [event("other"), event("mine")])
        self.assertEqual([seg(4)], read)
        self.assertEqual((1, 1), (result["accepted"], result["duplicates"]))  # the other process's key is known
        self.assertEqual(["0", "1", "2", "other", "mine"], self.records())

    def test_conflicting_evidence_is_still_kept_beside_the_first(self):
        self.fill()
        with segments_read() as read:
            result = journal.append(self.root, [event(1, path="changed")])
        self.assertEqual(([], 1), (read, result["conflicts"]))
        self.assertEqual(["0", "1", "2", "1", event(1)["key"]], self.records())

    def test_a_changed_old_segment_causes_a_full_read_that_refuses_it(self):
        def flip(path):
            raw = bytearray(path.read_bytes())
            raw[45] ^= 1
            path.write_bytes(raw)

        def same_time(path):  # another size, the old modification time
            info = path.stat()
            path.write_bytes(path.read_bytes() + b"x")
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))

        def same_size(path):  # the old size, another modification time
            info = path.stat()
            flip(path)
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 10**9))
        for change in (same_time, same_size):
            with self.subTest(change=change.__name__):
                self.root = self.tmp / change.__name__
                journal.init(self.root)
                self.fill()
                with segments_read() as read:
                    journal.append(self.root, [event("before")])
                self.assertEqual([], read)
                change(self.root / seg(2))
                for _ in range(2):  # and it stays refused
                    with segments_read() as read, self.assertRaises(Invalid):
                        journal.append(self.root, [event("after")])
                    self.assertIn(seg(1), read)
                self.assertFalse((self.root / seg(5)).exists())

    def test_a_deleted_segment_is_refused(self):
        self.fill()
        with segments_read() as read:
            journal.append(self.root, [event("before")])
        self.assertEqual([], read)
        (self.root / seg(2)).unlink()
        with self.assertRaisesRegex(Invalid, "missing or unexpected segment"):
            journal.append(self.root, [event("after")])
        self.assertFalse((self.root / seg(5)).exists())

    def test_a_planted_segment_is_refused(self):
        self.fill()
        with segments_read() as read:
            journal.append(self.root, [event("before")])
        self.assertEqual([], read)
        for name in (seg(9), "extra.seg", seg(5)):
            with self.subTest(name=name):
                (self.root / name).write_bytes(b"planted")
                with self.assertRaises(Invalid):
                    journal.append(self.root, [event("after")])
                (self.root / name).unlink()
        self.assertEqual(1, journal.append(self.root, [event("after")])["accepted"])

    def test_a_folder_recreated_at_the_same_path_starts_a_new_chain(self):
        self.fill()
        with segments_read() as read:
            journal.append(self.root, [event("before")])
        self.assertEqual([], read)
        old = journal.identity(self.root)
        shutil.rmtree(self.root)
        journal.init(self.root)
        result = journal.append(self.root, [event(0)])
        self.assertEqual((1, 0, "2"), (result["accepted"], result["duplicates"], result["sequence"]))
        self.assertNotEqual(old, journal.identity(self.root))
        self.assertEqual(["0"], self.records())

    def test_an_empty_folder_recreated_gets_records_of_its_own_identity(self):
        journal.append(self.root, [])  # kept: no segment whose absence could show the change
        shutil.rmtree(self.root)
        journal.init(self.root)
        journal.append(self.root, [event(0)])
        self.assertEqual(["0"], self.records())

    def test_a_failed_commit_leaves_nothing_behind_in_memory(self):
        self.fill()
        with segments_read() as read:
            journal.append(self.root, [event("before")])
        self.assertEqual([], read)
        real, calls = journal.publish, []

        def second_fails(source, dest):
            calls.append(dest.name)
            if len(calls) == 2:
                raise OSError("interrupted")
            real(source, dest)
        batch = [event(f"b{n}") for n in range(5)]
        with patch.object(journal, "MAX_BATCH", 2), patch.object(journal, "publish", second_fails):
            with self.assertRaisesRegex(OSError, "interrupted"):
                journal.append(self.root, batch)
        with segments_read() as read:
            result = journal.append(self.root, batch)  # the first two are on disk, the third and fourth are not
        self.assertEqual([seg(n) for n in range(1, 6)], read)
        self.assertEqual((3, 2), (result["accepted"], result["duplicates"]))
        actions = [r["evidence"]["action"] for r in journal.inspect(self.root, include_events=True).events]
        self.assertEqual(1, actions.count("staged_batch_recovered"))
        self.assertEqual(["b0", "b1", "b2", "b3", "b4"], [r for r in self.records() if r.startswith("b") and len(r) == 2])

    def test_a_pending_file_of_another_writer_is_recovered_without_a_full_read(self):
        self.fill()
        (self.root / (journal.new_id() + ".pending")).write_bytes(b"torn")
        with segments_read() as read:
            journal.append(self.root, [event("new")])
            journal.append(self.root, [event("newer")])
        self.assertEqual([], read)
        self.assertEqual(1, len(list(self.root.glob("*.orphan"))))
        actions = [r["evidence"]["action"] for r in journal.inspect(self.root, include_events=True).events]
        self.assertEqual(1, actions.count("staged_batch_recovered"))

    def test_threads_queue_behind_each_other_instead_of_failing_busy(self):
        self.fill()
        entered, release, outcomes = threading.Event(), threading.Event(), []
        real = journal.commit

        def slow(*args):
            entered.set()
            release.wait(WAIT)
            return real(*args)

        def add(name):
            try:
                outcomes.append(journal.append(self.root, [event(name)])["accepted"])
            except Exception as exc:
                outcomes.append(exc)
        threads = [threading.Thread(target=add, args=(f"t{n}",), daemon=True) for n in range(6)]
        with patch.object(journal, "commit", slow):
            threads[0].start()
            self.assertTrue(entered.wait(WAIT))
            for thread in threads[1:]:
                thread.start()
            threads[1].join(4)  # longer than the 3 s another process is waited for
            self.assertEqual([], outcomes)
            release.set()
            for thread in threads:
                thread.join(WAIT)
        self.assertEqual([1] * 6, outcomes)
        self.assertEqual(9, len(self.records()))

    def test_the_queue_is_bounded_by_the_caller(self):
        self.fill()
        with journal.HELD[os.path.realpath(self.root)].lock:
            with self.assertRaisesRegex(Invalid, "writer busy"):
                journal.append(self.root, [event("x")], wait=0.05)
        self.assertEqual(1, journal.append(self.root, [event("x")])["accepted"])

    def test_the_first_full_read_does_not_hold_the_writer_lock(self):
        self.fill()
        journal.HELD.clear()  # as a process that has not appended yet
        real, free = journal.inspect, []

        def inspect(root, **kw):
            with journal.writer(root):  # another process could commit now
                free.append(True)
            return real(root, **kw)
        with patch.object(journal, "inspect", inspect):
            self.assertEqual(1, journal.append(self.root, [event("x")])["accepted"])
        self.assertEqual([True], free)


class ExpiredHistory(Case):
    """A signed summary that stands in for deleted segments, which versions before 0.1 accepted, is never trusted."""
    REFUSED = "'000000000001.retired' stands in for deleted journal records"

    def test_every_read_refuses_it_and_nothing_is_written(self):
        self.fill()
        (self.root / "000000000001.retired").mkdir()
        before = sorted(p.name for p in self.root.iterdir())
        for name, read in (("inspect", lambda: journal.inspect(self.root)),
                           ("newest", lambda: journal.newest(self.root, lambda record: True)),
                           ("append", lambda: journal.append(self.root, [event("new")])),
                           ("verify", lambda: run(cli().parse_args(["verify", str(self.root)]))),
                           ("query", lambda: run(cli().parse_args(["query", str(self.root), "all"]))),
                           ("panel", lambda: snapshot.Summary.seed(self.root)),
                           ("alerts", lambda: alerts.Runner(self.root, Streaming.CFG)),
                           ("outbound", lambda: outbound.Learner.seed(self.root)),
                           ("app control", lambda: appcontrol.segments(self.root))):
            with self.subTest(name), self.assertRaisesRegex(Invalid, self.REFUSED):
                read()
        self.assertEqual(before, sorted(p.name for p in self.root.iterdir()))

    def test_one_that_appears_while_the_process_runs_is_refused_by_the_next_append(self):
        self.fill()
        (self.root / "000000000001.retired").write_bytes(b"")  # any kind of entry, not only a folder
        for _ in range(2):
            with self.assertRaisesRegex(Invalid, self.REFUSED):
                journal.append(self.root, [event("new")])
        self.assertFalse((self.root / seg(4)).exists())
        (self.root / "000000000001.retired").unlink()
        self.assertEqual(1, journal.append(self.root, [event("new")])["accepted"])

    def test_there_is_no_command_that_deletes_records(self):
        for name in ("prepare", "apply", "restore", "reindex"):
            with self.subTest(name), patch("sys.stderr", io.StringIO()) as err, self.assertRaises(SystemExit):
                cli().parse_args(["retention-" + name])
            self.assertIn("invalid choice", err.getvalue())


class Streaming(Case):
    CFG = SimpleNamespace(alerts={"enabled": True}, delivery={}, profile="windows", channels=frozenset({"security"}),
                          revision="a" * 64)

    def setUp(self):
        super().setUp()
        for n in range(6):
            journal.append(self.root, [event(n), bookmark(n), bookmark(n, epoch="e.2")])

    def most_held(self, read):
        """The most records any State held while read() ran, after each verified segment."""
        most, real = [0], journal.consume_segment

        def counting(st, part, **kw):
            real(st, part, **kw)
            most.append(len(st.events))
        with patch.object(journal, "consume_segment", counting):
            read()
        self.assertGreaterEqual(len(most), 7)  # it did read the journal
        return max(most)

    def test_startup_reads_hold_one_segment_at_a_time(self):
        class Opened(Exception):
            pass
        started = []

        class Log:
            def subscribe(self, source, prior):
                started.append(prior)
                raise Opened

        def watch():
            with patch.object(winevt, "EventLog", Log), self.assertRaises(Opened):
                winevt.watch_windows(self.root, "security", "e.1", self.CFG, 5)
        for name, read in (("collector", watch), ("alerts", lambda: alerts.Runner(self.root, self.CFG)),
                           ("snapshot", lambda: snapshot.Summary.seed(self.root))):
            with self.subTest(name):
                self.assertEqual(3, self.most_held(read))
        self.assertEqual(["<b5/>"], started)  # the newest bookmark of its own epoch

    def test_a_broken_chain_raises_and_keeps_no_evaluator(self):
        path = self.root / seg(5)
        raw = bytearray(path.read_bytes())
        raw[45] ^= 1
        path.write_bytes(raw)
        for read in (lambda: alerts.Runner(self.root, self.CFG), lambda: snapshot.Summary.seed(self.root),
                     lambda: journal.newest(self.root, lambda record: True)):
            with self.assertRaises(Invalid):
                read()


if __name__ == "__main__":
    unittest.main()
