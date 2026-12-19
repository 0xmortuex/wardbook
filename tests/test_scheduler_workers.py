import json
import os
import platform
import py_compile
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from wardbook import journal, releases, scheduler, workers
from wardbook.codec import Invalid, canonical, sha

PROFILE = platform.system().lower()
WAIT = 15
INTERVAL = 3600
REPO_ID = "b" * 64
SNAPSHOT = "a" * 64


def iso(delta_seconds):
    when = datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)
    return when.isoformat(timespec="microseconds").replace("+00:00", "Z")


def make_cfg(jobs=None, pins=None, profile=PROFILE):
    return SimpleNamespace(revision="a" * 64, profile=profile, jobs=jobs or {}, pins=pins or {})


def make_release(base, kind, binary=b"fake worker executable"):
    """Stage a release directory exactly as approved_binary expects it. The binary is never executed."""
    asset = ("restic_0.20.0_windows_amd64.zip" if kind == "backup" else "osv-scanner_windows_amd64.exe") \
        if PROFILE == "windows" else \
        ("restic_0.20.0_linux_amd64.bz2" if kind == "backup" else "osv-scanner_linux_amd64")
    directory = base / f"release-{kind}"
    directory.mkdir(exist_ok=True)
    exe = directory / releases.engine_name(kind)
    exe.write_bytes(binary)
    archive_sha = sha(b"archive-" + kind.encode())
    receipt = canonical({"schema": 1, "kind": kind, "platform": PROFILE, "arch": "amd64", "asset": asset,
                         "archive_sha256": archive_sha, "binary_sha256": sha(binary),
                         "verified_at": "2026-01-01T00:00:00.000000Z", "verifier_sha256": "0" * 64,
                         "provenance": {}})
    (directory / "release.json").write_bytes(receipt)
    return {"release_dir": str(directory), "receipt_sha256": sha(receipt)}, {asset: archive_sha}, exe


class FakeRunner:
    """Stands in for workers.Runner: records each call and answers through a handler."""

    def __init__(self, directory, handler):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.env = {}
        self.handler = handler
        self.calls = []

    def remaining(self):
        return 60

    def run(self, arguments, codes=(0,), limit=16 * 1024 * 1024):
        self.calls.append([str(a) for a in arguments])
        return self.handler(arguments, codes)


class ScriptRunner(workers.Runner):
    """The real Runner, but the 'external tool' is a small Python script instead of the missing binary."""

    def __init__(self, directory, timeout, stop=None, *, script):
        super().__init__(directory, timeout, stop)
        self.script = script
        self.seen = []

    def run(self, arguments, codes=(0,), limit=16 * 1024 * 1024):
        self.seen.append([str(a) for a in arguments[1:]])
        return super().run([sys.executable, "-I", str(self.script), *arguments[1:]], codes, limit)


def restic_handler(summary_lines=None, repo_id=REPO_ID):
    def handle(arguments, codes):
        if "cat" in arguments:
            return 0, json.dumps({"id": repo_id}).encode()
        if "backup" in arguments:
            lines = summary_lines if summary_lines is not None else [
                {"message_type": "status", "percent_done": 0.5},
                {"message_type": "summary", "snapshot_id": SNAPSHOT, "total_files_processed": 3,
                 "total_bytes_processed": 99}]
            return 0, "\n".join(json.dumps(x) for x in lines).encode()
        if "restore" in arguments:
            return 0, b""
        raise AssertionError(f"unexpected call {arguments}")
    return handle


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name).resolve()
        self.root = self.tmp / "journal"
        journal.init(self.root)
        self.work = self.tmp / "work"
        self.data = self.tmp / "data"
        self.data.mkdir()
        (self.data / "a.txt").write_text("hello")
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.password = self.tmp / "secrets" / "pw"
        self.password.parent.mkdir()
        self.password.write_text("hunter2")
        self.args = SimpleNamespace(journal=self.root, config=self.tmp / "c.toml", config_signers=self.tmp / "s")

    def events(self, action=None):
        rows = [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]
        rows = [e for e in rows if e["source"] == "scheduler"]
        return [e for e in rows if action is None or e["action"] == action]

    def backup_spec(self):
        release, pins, _ = make_release(self.tmp, "backup")
        self.pins = pins
        return {"kind": "backup", "interval_seconds": INTERVAL, "timeout_seconds": 60, **release,
                "repository": str(self.repo), "repository_id": REPO_ID, "password_file": str(self.password),
                "inputs": [str(self.data)]}

    def runner(self, handler):
        return FakeRunner(self.work, handler)


class SchedulerBase(Fixture):
    def setUp(self):
        super().setUp()
        self.now = 10_000 * INTERVAL + 5
        patcher = patch("wardbook.scheduler.time", SimpleNamespace(time=lambda: self.now))
        patcher.start()
        self.addCleanup(patcher.stop)

    def inventory_job(self, **extra):
        return {"kind": "inventory", "interval_seconds": INTERVAL, "timeout_seconds": 60, "scope_id": "s1", **extra}

    def run_due(self, cfg, **kw):
        return scheduler.run_due(self.args, cfg, **kw)


class RunDueTest(SchedulerBase):
    def test_wrong_profile_is_refused_before_any_state_is_created(self):
        with self.assertRaises(Invalid):
            self.run_due(make_cfg({"a": self.inventory_job()}, profile="fixture"))
        self.assertFalse((self.root / "jobs-state").exists())

    def test_completed_job_records_intent_findings_and_completion_once(self):
        cfg = make_cfg({"a": self.inventory_job()})
        with patch("wardbook.scheduler.dispatch", return_value=({"n": 1}, [{"package": "p"}, {"package": "q"}])) as d:
            first = self.run_due(cfg)
            second = self.run_due(cfg)
        self.assertEqual("completed", first["jobs"][0]["status"])
        self.assertEqual([{"job": "a", "status": "already handled", "last_outcome": "completed"}], second["jobs"])
        self.assertEqual(1, d.call_count)
        self.assertEqual(["started", "finding", "finding", "completed"], [e["action"] for e in self.events()])
        self.assertEqual({e["record"] for e in self.events()}, {first["jobs"][0]["run"]})

    def test_failed_job_consumes_its_interval_and_keeps_worker_diagnostic(self):
        cfg = make_cfg({"a": self.inventory_job()})
        with patch("wardbook.scheduler.dispatch", side_effect=workers.WorkerError("job time budget expired")) as d:
            first = self.run_due(cfg)
            second = self.run_due(cfg)
        self.assertEqual("failed", first["jobs"][0]["status"])
        self.assertEqual("job time budget expired", first["jobs"][0]["reason"])
        self.assertEqual("already handled", second["jobs"][0]["status"])
        self.assertEqual("failed", second["jobs"][0]["last_outcome"])
        self.assertEqual(1, d.call_count)
        failed = self.events("failed")[0]
        self.assertEqual(("health", "degraded"), (failed["class"], failed["fields"]["state"]))

    def test_unexpected_error_text_is_not_journaled(self):
        cfg = make_cfg({"a": self.inventory_job()})
        with patch("wardbook.scheduler.dispatch", side_effect=OSError("C:\\secret\\path")):
            result = self.run_due(cfg)
        self.assertEqual("OSError", result["jobs"][0]["reason"])
        self.assertNotIn("secret", json.dumps(self.events()))

    def test_next_interval_runs_again_and_counts_missed_slots(self):
        cfg = make_cfg({"a": self.inventory_job()})
        with patch("wardbook.scheduler.dispatch", return_value=({}, [])):
            self.run_due(cfg)
            self.now += 4 * INTERVAL
            result = self.run_due(cfg)
        self.assertEqual("completed", result["jobs"][0]["status"])
        started = self.events("started")
        self.assertNotIn("missed_slots", started[0]["fields"])
        self.assertEqual(3, started[1]["fields"]["missed_slots"])

    def test_adjacent_interval_reports_no_missed_slots(self):
        cfg = make_cfg({"a": self.inventory_job()})
        with patch("wardbook.scheduler.dispatch", return_value=({}, [])):
            self.run_due(cfg)
            self.now += INTERVAL
            self.run_due(cfg)
        self.assertEqual(0, self.events("started")[1]["fields"]["missed_slots"])

    def test_jobs_run_in_name_order_and_stop_event_halts_dispatch(self):
        cfg = make_cfg({"b": self.inventory_job(), "a": self.inventory_job()})
        order = []
        stop = threading.Event()

        def fake(cfg, spec, name, run, args, state, runner):
            order.append(name)
            stop.set()
            return {}, []
        with patch("wardbook.scheduler.dispatch", fake):
            result = self.run_due(cfg, stop=stop)
        self.assertEqual(["a"], order)
        self.assertEqual(["a"], [j["job"] for j in result["jobs"]])

    def test_two_concurrent_callers_only_one_dispatches(self):
        cfg = make_cfg({"a": self.inventory_job()})
        entered, release = threading.Event(), threading.Event()
        outcome = {}

        def blocking(*a):
            entered.set()
            self.assertTrue(release.wait(WAIT))
            return {}, []

        def first():
            try:
                outcome["result"] = self.run_due(cfg)
            except BaseException as exc:  # handed to the test thread
                outcome["error"] = exc
        with patch("wardbook.scheduler.dispatch", side_effect=blocking) as d:
            thread = threading.Thread(target=first, daemon=True)
            thread.start()
            try:
                self.assertTrue(entered.wait(WAIT))
                with self.assertRaisesRegex(Invalid, "busy"):
                    self.run_due(cfg)
                with self.assertRaisesRegex(Invalid, "busy"):
                    scheduler.acknowledge(SimpleNamespace(journal=self.root, job="a", run_id="x"), cfg)
            finally:
                release.set()
                thread.join(WAIT)
        self.assertFalse(thread.is_alive())
        self.assertNotIn("error", outcome)
        self.assertEqual(1, d.call_count)
        self.assertEqual(["started", "completed"], [e["action"] for e in self.events()])

    def test_lock_is_released_after_a_run(self):
        cfg = make_cfg({"a": self.inventory_job()})
        with patch("wardbook.scheduler.dispatch", return_value=({}, [])):
            self.run_due(cfg)
            self.now += INTERVAL
            self.assertEqual("completed", self.run_due(cfg)["jobs"][0]["status"])


class InterruptionTest(SchedulerBase):
    def interrupt(self, cfg):
        with patch("wardbook.scheduler.dispatch", side_effect=workers.WorkerInterrupted("service is stopping")):
            return self.run_due(cfg)

    def test_interrupted_job_keeps_its_intent_and_blocks_only_itself(self):
        cfg = make_cfg({"a": self.inventory_job(), "b": self.inventory_job()})
        first = self.interrupt(cfg)
        self.assertEqual([("a", "interrupted")], [(j["job"], j["status"]) for j in first["jobs"]])
        self.assertEqual(["started"], [e["action"] for e in self.events()])
        ran = []

        def fake(cfg, spec, name, *a):
            ran.append(name)
            return {}, []
        with patch("wardbook.scheduler.dispatch", fake):
            second = self.run_due(cfg)
        self.assertEqual(["b"], ran)
        self.assertEqual({"a": "interrupted", "b": "completed"}, {j["job"]: j["status"] for j in second["jobs"]})
        self.assertEqual(first["jobs"][0]["run"], second["jobs"][0]["run"])

    def test_interrupted_backup_retains_intent_and_tag_for_inspection(self):
        spec = self.backup_spec()
        cfg = make_cfg({"docs": spec}, self.pins)
        calls = []

        def handler(arguments, codes):
            calls.append([str(a) for a in arguments])
            if "cat" in arguments:
                return 0, json.dumps({"id": REPO_ID}).encode()
            raise workers.WorkerInterrupted("service is stopping")
        factory = lambda directory, timeout, stop=None: FakeRunner(directory, handler)
        with patch("wardbook.scheduler.Runner", factory):
            result = self.run_due(cfg)
        job = result["jobs"][0]
        self.assertEqual("interrupted", job["status"])
        self.assertEqual(["started"], [e["action"] for e in self.events()])
        self.assertIn("wardbook-" + job["run"], calls[-1])
        # A retry does not launch restic again while the intent is open.
        calls.clear()
        with patch("wardbook.scheduler.Runner", factory):
            again = self.run_due(cfg)
        self.assertEqual([], calls)
        self.assertEqual({"job": "docs", "status": "interrupted", "run": job["run"]}, again["jobs"][0])

    def test_acknowledge_releases_the_job_for_later_intervals_only(self):
        cfg = make_cfg({"a": self.inventory_job()})
        run = self.interrupt(cfg)["jobs"][0]["run"]
        ack = SimpleNamespace(journal=self.root, job="a", run_id=run)
        self.assertEqual({"job": "a", "run": run, "status": "acknowledged", "outcome": "unknown"},
                         scheduler.acknowledge(ack, cfg))
        event = self.events("acknowledged")[0]
        self.assertEqual(("health", "degraded", "unknown"),
                         (event["class"], event["fields"]["state"], event["fields"]["outcome"]))
        with patch("wardbook.scheduler.dispatch", return_value=({}, [])) as d:
            same_slot = self.run_due(cfg)
            self.now += INTERVAL
            next_slot = self.run_due(cfg)
        self.assertEqual("already handled", same_slot["jobs"][0]["status"])
        self.assertEqual("acknowledged", same_slot["jobs"][0]["last_outcome"])
        self.assertEqual("completed", next_slot["jobs"][0]["status"])
        self.assertEqual(1, d.call_count)

    def test_acknowledging_twice_is_refused(self):
        cfg = make_cfg({"a": self.inventory_job()})
        run = self.interrupt(cfg)["jobs"][0]["run"]
        ack = SimpleNamespace(journal=self.root, job="a", run_id=run)
        scheduler.acknowledge(ack, cfg)
        before = len(self.events())
        with self.assertRaisesRegex(Invalid, "exact interrupted job"):
            scheduler.acknowledge(ack, cfg)
        self.assertEqual(before, len(self.events()))

    def test_acknowledge_needs_exact_job_and_run(self):
        cfg = make_cfg({"a": self.inventory_job(), "b": self.inventory_job()})
        run = self.interrupt(cfg)["jobs"][0]["run"]
        for job, run_id in (("a", "0" * 36), ("b", run), ("zzz", run)):
            with self.assertRaises(Invalid):
                scheduler.acknowledge(SimpleNamespace(journal=self.root, job=job, run_id=run_id), cfg)
        self.assertEqual([], self.events("acknowledged"))

    def test_completed_job_cannot_be_acknowledged(self):
        cfg = make_cfg({"a": self.inventory_job()})
        with patch("wardbook.scheduler.dispatch", return_value=({}, [])):
            run = self.run_due(cfg)["jobs"][0]["run"]
        with self.assertRaises(Invalid):
            scheduler.acknowledge(SimpleNamespace(journal=self.root, job="a", run_id=run), cfg)

    def test_unlisted_exception_leaves_intent_open(self):
        cfg = make_cfg({"a": self.inventory_job()})
        with patch("wardbook.scheduler.dispatch", side_effect=ZeroDivisionError):
            with self.assertRaises(ZeroDivisionError):
                self.run_due(cfg)
        self.assertEqual(["started"], [e["action"] for e in self.events()])
        with patch("wardbook.scheduler.dispatch") as d:
            self.assertEqual("interrupted", self.run_due(cfg)["jobs"][0]["status"])
        d.assert_not_called()


class DispatchBackupTest(SchedulerBase):
    def script(self, body):
        path = self.tmp / "fake_restic.py"
        path.write_text(body)
        return path

    def run_backup(self, script):
        cfg = make_cfg({"docs": self.backup_spec()}, self.pins)
        factory = partial(ScriptRunner, script=script)
        with patch("wardbook.scheduler.Runner", factory):
            return self.run_due(cfg)["jobs"][0]

    def test_successful_backup_journals_snapshot_and_repository(self):
        script = self.script(
            "import sys, json\n"
            "if 'cat' in sys.argv: print(json.dumps({'id': '%s'}))\n"
            "elif 'backup' in sys.argv:\n"
            "    print(json.dumps({'message_type': 'status'}))\n"
            "    print(json.dumps({'message_type': 'summary', 'snapshot_id': '%s', 'total_files_processed': 1,"
            " 'total_bytes_processed': 5}))\n" % (REPO_ID, SNAPSHOT))
        job = self.run_backup(script)
        self.assertEqual(("completed", SNAPSHOT, REPO_ID), (job["status"], job["snapshot"], job["repository_id"]))
        done = self.events("completed")[0]["fields"]
        self.assertEqual((1, 5), (done["files_processed"], done["bytes_processed"]))

    def test_partial_backup_exit_code_is_a_failure_with_no_snapshot_recorded(self):
        script = self.script(
            "import sys, json\n"
            "if 'cat' in sys.argv: print(json.dumps({'id': '%s'}))\n"
            "elif 'backup' in sys.argv:\n"
            "    print(json.dumps({'message_type': 'summary', 'snapshot_id': '%s', 'total_files_processed': 1,"
            " 'total_bytes_processed': 5}))\n"
            "    sys.exit(3)\n" % (REPO_ID, SNAPSHOT))
        job = self.run_backup(script)
        self.assertEqual(("failed", "worker exit code 3"), (job["status"], job["reason"]))
        self.assertEqual([], self.events("completed"))
        self.assertFalse(any("snapshot" in e["fields"] for e in self.events()))

    def test_backup_without_summary_is_a_failure(self):
        script = self.script(
            "import sys, json\n"
            "if 'cat' in sys.argv: print(json.dumps({'id': '%s'}))\n" % REPO_ID)
        job = self.run_backup(script)
        self.assertEqual("failed", job["status"])
        self.assertIn("snapshot summary", job["reason"])

    def test_wrong_repository_identity_fails_before_backup(self):
        script = self.script("import json\nprint(json.dumps({'id': '%s'}))\n" % ("c" * 64))
        job = self.run_backup(script)
        self.assertEqual("failed", job["status"])
        self.assertIn("repository identity", job["reason"])

    def test_non_object_tool_output_fails_the_job_and_later_jobs_still_run(self):
        script = self.script("print('[1, 2]')\n")
        cfg = make_cfg({"docs": self.backup_spec(), "pk": self.inventory_job()}, self.pins)
        with patch("wardbook.scheduler.Runner", partial(ScriptRunner, script=script)), \
                patch("wardbook.scheduler.internal_cli", return_value={"sha256": "0" * 64, "sources": []}):
            jobs = {j["job"]: j for j in self.run_due(cfg)["jobs"]}
        self.assertEqual(("failed", "Invalid"), (jobs["docs"]["status"], jobs["docs"]["reason"]))
        self.assertEqual("completed", jobs["pk"]["status"])
        self.assertEqual(["completed", "failed"], sorted(e["action"] for e in self.events() if e["action"] != "started"))


class DispatchInventoryIntegrityTest(SchedulerBase):
    def cli(self, calls):
        def fake(runner, *a):
            calls.append([str(x) for x in a])
            if a[0] == "snapshot-packages":
                Path(a[1]).write_bytes(b"snapshot-%d" % len(calls))
                return {"sha256": sha(Path(a[1]).read_bytes()), "sources": ["dpkg"]}
            if a[0] == "reconcile-packages":
                return {"accepted": 2}
            return {"checked": 4, "findings": 1}
        return fake

    def test_inventory_first_run_is_reference_then_reconciles_against_it(self):
        cfg = make_cfg({"pk": self.inventory_job()})
        calls = []
        with patch("wardbook.scheduler.internal_cli", self.cli(calls)):
            first = self.run_due(cfg)["jobs"][0]
            self.now += INTERVAL
            second = self.run_due(cfg)["jobs"][0]
        self.assertFalse(first["previous_snapshot"])
        self.assertTrue(second["previous_snapshot"])
        self.assertEqual(2, second["journal_entries_added"])
        self.assertEqual(["snapshot-packages", "snapshot-packages", "reconcile-packages"], [c[0] for c in calls])
        self.assertEqual(first["inventory_scope"], second["inventory_scope"])

    def test_tampered_reference_snapshot_fails_the_run(self):
        cfg = make_cfg({"pk": self.inventory_job()})
        calls = []
        with patch("wardbook.scheduler.internal_cli", self.cli(calls)):
            self.run_due(cfg)
            snapshot = next((self.root / "jobs-state" / "inventory").rglob("*.json"))
            snapshot.write_bytes(b"substituted")
            self.now += INTERVAL
            result = self.run_due(cfg)["jobs"][0]
        self.assertEqual("failed", result["status"])
        self.assertIn("prior inventory digest differs", result["reason"])
        self.assertNotIn("reconcile-packages", [c[0] for c in calls])

    def test_integrity_job_passes_signed_inputs_and_run_id(self):
        spec = {"kind": "integrity", "interval_seconds": INTERVAL, "timeout_seconds": 60, "root": str(self.data),
                "manifest": str(self.tmp / "m.json"), "signers": str(self.tmp / "sig")}
        calls = []
        with patch("wardbook.scheduler.internal_cli", self.cli(calls)):
            result = self.run_due(make_cfg({"files": spec}))["jobs"][0]
        self.assertEqual(("completed", 4), (result["status"], result["checked"]))
        call = calls[0]
        self.assertEqual("check-files", call[0])
        self.assertEqual(result["run"], call[call.index("--run-id") + 1])
        self.assertIn(str(self.tmp / "sig"), call)


class RestoreBackupTest(Fixture):
    def setUp(self):
        super().setUp()
        self.spec = self.backup_spec()
        self.cfg = make_cfg({"docs": self.spec, "pk": {"kind": "inventory", "interval_seconds": INTERVAL,
                                                       "timeout_seconds": 60, "scope_id": "s"}}, self.pins)
        self.calls = []

        def handler(arguments, codes):
            self.calls.append([str(a) for a in arguments])
            return restic_handler()(arguments, codes)
        self.factory = lambda directory, timeout, stop=None: FakeRunner(directory, handler)
        # Restores need a snapshot this job completed in this journal.
        with patch("wardbook.scheduler.Runner", self.factory):
            scheduler.run_due(self.args, make_cfg({"docs": self.spec}, self.pins))
        self.calls.clear()
        self.conf = self.tmp / "conf"
        self.trust = self.tmp / "trust"

    def restore(self, target, snapshot=SNAPSHOT, job="docs", handler=None):
        factory = self.factory if handler is None else (lambda d, t, stop=None: FakeRunner(d, handler))
        args = SimpleNamespace(journal=self.root, job=job, snapshot=snapshot, target=target,
                               config=self.conf / "c.toml", config_signers=self.trust / "allowed_signers")
        with patch("wardbook.scheduler.Runner", factory):
            return scheduler.restore_backup(args, self.cfg)

    def events(self, action=None):
        return [e for e in super().events(action) if e["action"].startswith("restore")]

    def test_snapshot_not_completed_by_this_job_is_refused_before_journaling(self):
        with self.assertRaisesRegex(Invalid, "not one this job completed"):
            self.restore(self.tmp / "r", snapshot="e" * 64)
        self.cfg.jobs["other"] = dict(self.spec)
        with self.assertRaisesRegex(Invalid, "not one this job completed"):
            self.restore(self.tmp / "r", job="other")
        self.cfg.jobs["docs"] = {**self.spec, "repository_id": "f" * 64}
        with self.assertRaisesRegex(Invalid, "not one this job completed"):
            self.restore(self.tmp / "r")
        self.assertEqual([], self.events())
        self.assertEqual([], self.calls)

    def test_target_inside_release_trust_or_config_directory_is_refused(self):
        self.conf.mkdir()
        self.trust.mkdir()
        for target in (Path(self.spec["release_dir"]) / "x", self.conf / "x", self.trust / "x"):
            with self.subTest(target=str(target)):
                with self.assertRaisesRegex(Invalid, "outside the monitored sources and state"):
                    self.restore(target)
        self.assertEqual([], self.calls)

    def test_missing_source_folder_is_not_created_by_a_restore(self):
        shutil.rmtree(self.data)
        with self.assertRaisesRegex(Invalid, "outside the monitored sources and state"):
            self.restore(self.data)
        self.assertFalse(self.data.exists())

    @unittest.skipUnless(os.name == "nt", "Windows name normalisation")
    def test_windows_alias_of_a_source_folder_is_refused(self):
        shutil.rmtree(self.data)
        for name in (self.data.name + ".", self.data.name + " ", self.data.name + "::$DATA", "NUL"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(Invalid, "not a plain directory name"):
                    self.restore(self.data.parent / name)
        self.assertFalse(self.data.exists())

    def test_restore_into_new_target_is_verified_and_journaled(self):
        target = self.tmp / "recovered"
        result = self.restore(target)
        self.assertEqual({"target": str(target), "snapshot": SNAPSHOT, "repository_id": REPO_ID,
                          "restore_verified": True}, result)
        self.assertTrue(target.is_dir())
        call = next(c for c in self.calls if "restore" in c)
        self.assertIn("--verify", call)
        self.assertEqual(str(target), call[call.index("--target") + 1])
        self.assertEqual(["restore_started", "restore_completed"], [e["action"] for e in self.events()])

    def test_target_swapped_after_the_check_is_refused_and_removed(self):
        # Simulated: creating a junction needs privileges, so the resolution of the created directory is patched.
        target = self.tmp / "recovered"
        real = Path.resolve

        def swapped(path, *a, **kw):
            return self.data / path.name if path == target else real(path, *a, **kw)
        with patch.object(Path, "resolve", swapped):
            with self.assertRaisesRegex(Invalid, "moved while"):
                self.restore(target)
        self.assertFalse(target.exists())
        self.assertFalse(any("restore" in c for c in self.calls))

    def test_existing_target_is_refused_and_left_untouched(self):
        target = self.tmp / "recovered"
        target.mkdir()
        (target / "keep.txt").write_text("precious")
        with self.assertRaises(FileExistsError):
            self.restore(target)
        self.assertEqual("precious", (target / "keep.txt").read_text())
        self.assertFalse(any("restore" in c for c in self.calls))
        self.assertEqual(["restore_started", "restore_failed"], [e["action"] for e in self.events()])

    def test_interrupted_restore_keeps_partial_target_and_retry_needs_new_one(self):
        target = self.tmp / "recovered"

        def partial(arguments, codes):
            if "cat" in arguments:
                return 0, json.dumps({"id": REPO_ID}).encode()
            (target / "half.bin").write_bytes(b"x")
            raise workers.WorkerError("worker exit code 1")
        with self.assertRaises(workers.WorkerError):
            self.restore(target, handler=partial)
        self.assertTrue((target / "half.bin").exists())
        self.assertEqual("restore_failed", self.events()[-1]["action"])
        with self.assertRaises(FileExistsError):
            self.restore(target)
        self.restore(self.tmp / "recovered-2")
        self.assertEqual("restore_completed", self.events()[-1]["action"])

    def test_target_inside_protected_locations_is_refused(self):
        for target in (self.repo / "x", self.data / "x", self.root / "x", self.data):
            with self.subTest(target=str(target)):
                with self.assertRaisesRegex(Invalid, "outside the monitored sources and state"):
                    self.restore(target)
        self.assertFalse((self.repo / "x").exists() or (self.data / "x").exists())

    def test_target_with_missing_parent_is_refused(self):
        with self.assertRaises(FileNotFoundError):
            self.restore(self.tmp / "missing" / "recovered")

    def test_partial_snapshot_id_and_wrong_job_are_refused_before_journaling(self):
        for kw in ({"snapshot": SNAPSHOT[:8]}, {"snapshot": "A" * 64}, {"job": "pk"}, {"job": "nope"}):
            with self.subTest(**kw):
                with self.assertRaises(Invalid):
                    self.restore(self.tmp / "r", **kw)
        self.assertEqual([], self.events())

    def test_wrong_platform_profile_is_refused(self):
        self.cfg.profile = "fixture"
        with self.assertRaises(Invalid):
            self.restore(self.tmp / "r")


class BackupWorkerTest(Fixture):
    def test_backup_command_tags_run_and_passes_resolved_inputs_after_separator(self):
        spec = self.backup_spec()
        runner = self.runner(restic_handler())
        summary, findings = workers.backup(spec, make_cfg(pins=self.pins), "run-1", runner, self.root)
        self.assertEqual(({"snapshot": SNAPSHOT, "repository_id": REPO_ID, "files_processed": 3,
                           "bytes_processed": 99}, []), (summary, findings))
        call = runner.calls[-1]
        self.assertEqual("wardbook-run-1", call[call.index("--tag") + 1])
        self.assertEqual([str(self.data)], call[call.index("--") + 1:])
        self.assertIn("--no-cache", call)

    def test_summary_must_be_unique_and_have_a_full_snapshot_id(self):
        good = {"message_type": "summary", "snapshot_id": SNAPSHOT, "total_files_processed": 1,
                "total_bytes_processed": 1}
        cases = {"none": [], "duplicate": [good, good], "short id": [{**good, "snapshot_id": "abc"}],
                 "uppercase": [{**good, "snapshot_id": "A" * 64}]}
        for label, lines in cases.items():
            with self.subTest(label):
                with self.assertRaisesRegex(workers.WorkerError, "identifiable snapshot"):
                    workers.backup(self.backup_spec_cached(), make_cfg(pins=self.pins), "r",
                                   self.runner(restic_handler(lines)), self.root)

    def backup_spec_cached(self):
        if not hasattr(self, "_spec"):
            self._spec = self.backup_spec()
        return self._spec

    def test_repository_identity_mismatch_stops_before_backup(self):
        spec = self.backup_spec()
        runner = self.runner(restic_handler(repo_id="d" * 64))
        with self.assertRaisesRegex(workers.WorkerError, "repository identity"):
            workers.backup(spec, make_cfg(pins=self.pins), "r", runner, self.root)
        self.assertEqual(1, len(runner.calls))

    def test_password_inside_repository_is_refused(self):
        spec = self.backup_spec()
        inside = self.repo / "pw"
        inside.write_text("x")
        spec["password_file"] = str(inside)
        runner = self.runner(restic_handler())
        with self.assertRaisesRegex(workers.WorkerError, "credential or repository layout"):
            workers.backup(spec, make_cfg(pins=self.pins), "r", runner, self.root)
        self.assertEqual([], runner.calls)

    def test_sources_overlapping_private_state_are_refused(self):
        spec = self.backup_spec()
        for label, source in (("repo", self.repo), ("password dir", self.password.parent), ("journal", self.root),
                              ("parent of journal", self.tmp), ("work", self.work)):
            with self.subTest(label):
                self.work.mkdir(exist_ok=True)
                runner = self.runner(restic_handler())
                with self.assertRaisesRegex(workers.WorkerError, "overlap"):
                    workers.backup({**spec, "inputs": [str(source)]}, make_cfg(pins=self.pins), "r", runner, self.root)
                self.assertFalse(any("backup" in c for c in runner.calls))

    def test_tool_output_with_wrong_json_shape_is_refused_with_a_specific_message(self):
        summary = {"message_type": "summary", "snapshot_id": SNAPSHOT, "total_files_processed": 1,
                   "total_bytes_processed": 1}
        cases = [({"cat": b"[]"}, "repository config is not a JSON object"),
                 ({"cat": b'"text"'}, "repository config is not a JSON object"),
                 ({"backup": b"[1]"}, "backup output line is not a JSON object"),
                 ({"backup": json.dumps({**summary, "snapshot_id": 5}).encode()}, "snapshot ID is not a string"),
                 ({"backup": json.dumps({**summary, "total_files_processed": "1"}).encode()}, "not non-negative integers"),
                 ({"backup": json.dumps({**summary, "total_bytes_processed": -1}).encode()}, "not non-negative integers")]
        for replies, message in cases:
            def handle(arguments, codes, replies=replies):
                for key, raw in replies.items():
                    if key in arguments:
                        return 0, raw
                return restic_handler()(arguments, codes)
            with self.subTest(message=message, replies=replies):
                with self.assertRaisesRegex(Invalid, message):
                    workers.backup(self.backup_spec_cached(), make_cfg(pins=self.pins), "r", self.runner(handle),
                                   self.root)

    def test_missing_source_is_an_error_not_a_skip(self):
        spec = self.backup_spec()
        spec["inputs"] = [str(self.data / "gone")]
        with self.assertRaises(FileNotFoundError):
            workers.backup(spec, make_cfg(pins=self.pins), "r", self.runner(restic_handler()), self.root)


class ApprovedBinaryTest(Fixture):
    def setUp(self):
        super().setUp()
        self.spec = self.backup_spec()
        self.cfg = make_cfg(pins=self.pins)
        self.exe = Path(self.spec["release_dir"]) / releases.engine_name("backup")

    def approve(self, spec=None, cfg=None):
        self.work.mkdir(exist_ok=True)
        with releases.approved_binary(spec or self.spec, cfg or self.cfg, self.work) as binary:
            return binary

    def test_unmodified_release_is_accepted_as_a_private_copy(self):
        self.assertEqual(self.work / self.exe.name, self.approve())
        self.assertFalse((self.work / self.exe.name).exists())

    def test_worker_runs_the_private_copy_not_the_release_file(self):
        runner = self.runner(restic_handler())
        workers.backup(self.spec, self.cfg, "r", runner, self.root)
        self.assertEqual({str(self.work / self.exe.name)}, {c[0] for c in runner.calls})
        self.assertFalse((self.work / self.exe.name).exists())

    def test_changed_worker_executable_is_refused(self):
        self.exe.write_bytes(b"trojan")
        with self.assertRaisesRegex(Invalid, "executable digest mismatch"):
            self.approve()
        runner = self.runner(restic_handler())
        with self.assertRaises(Invalid):
            workers.backup(self.spec, self.cfg, "r", runner, self.root)
        self.assertEqual([], runner.calls)

    def test_changed_executable_fails_scheduled_job_without_running_anything(self):
        self.exe.write_bytes(b"trojan")
        ran = []
        factory = lambda d, t, stop=None: FakeRunner(d, lambda a, c: ran.append(a))
        with patch("wardbook.scheduler.Runner", factory), \
                patch("wardbook.scheduler.time", SimpleNamespace(time=lambda: 10_000 * INTERVAL + 5)):
            result = scheduler.run_due(self.args, make_cfg({"docs": self.spec}, self.pins))["jobs"][0]
        self.assertEqual(("failed", "Invalid"), (result["status"], result["reason"]))
        self.assertEqual([], ran)

    def test_receipt_not_matching_signed_selection_is_refused(self):
        (Path(self.spec["release_dir"]) / "release.json").write_bytes(b'{"schema":1}')
        with self.assertRaisesRegex(Invalid, "receipt differs"):
            self.approve()

    def test_changed_pin_is_refused(self):
        cfg = make_cfg(pins={name: "f" * 64 for name in self.pins})
        with self.assertRaisesRegex(Invalid, "pin changed"):
            self.approve(cfg=cfg)

    def test_receipt_for_another_kind_is_refused(self):
        osv_release, osv_pins, _ = make_release(self.tmp, "advisories")
        spec = {**self.spec, **osv_release}
        with self.assertRaisesRegex(Invalid, "does not match the worker"):
            self.approve(spec, make_cfg(pins=osv_pins))


class InternalCliTest(Fixture):
    def test_child_interpreter_ignores_bytecode_caches_in_the_source_tree(self):
        runner = self.runner(lambda a, c: (0, b"{}"))
        scheduler.internal_cli(runner, "check-files")
        command = runner.calls[0]
        flags = command[1:command.index("-c")]
        self.assertEqual(["-I", "-B", "-X", f"pycache_prefix={self.work / 'pycache'}"], flags)
        # Plant a stale cache that never checks its source, then give the source clean content.
        pkg = self.tmp / "src" / "plantpkg"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("")
        mod = pkg / "mod.py"
        mod.write_text("print('PLANTED')\n")
        py_compile.compile(str(mod), invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH, doraise=True)
        mod.write_text("print('source')\n")
        start = "import sys; sys.path.insert(0, sys.argv.pop(1)); import plantpkg.mod"

        def child(options):
            return subprocess.run([sys.executable, *options, "-c", start, str(pkg.parent)], capture_output=True,
                                  text=True, check=True, timeout=60).stdout.strip()
        self.assertEqual("PLANTED", child(["-I", "-B"]))
        self.assertEqual("source", child(flags))
        self.assertFalse((self.work / "pycache").exists())


class RunnerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name).resolve()

    def py(self, runner, code, **kw):
        return runner.run([sys.executable, "-I", "-c", code], **kw)

    def test_output_and_allowed_exit_codes(self):
        runner = workers.Runner(self.dir, 30)
        self.assertEqual((0, b"hi"), self.py(runner, "import sys; sys.stdout.write('hi')"))
        self.assertEqual((1, b""), self.py(runner, "import sys; sys.exit(1)", codes=(0, 1)))

    def test_unexpected_exit_code_is_an_error(self):
        runner = workers.Runner(self.dir, 30)
        with self.assertRaisesRegex(workers.WorkerError, "exit code 128"):
            self.py(runner, "import sys; sys.exit(128)", codes=(0, 1))

    def test_output_budget_is_enforced(self):
        runner = workers.Runner(self.dir, 30)
        with self.assertRaisesRegex(workers.WorkerError, "byte budget"):
            self.py(runner, "import sys; sys.stdout.write('x' * 200000)", limit=1000)

    def test_time_budget_kills_the_child(self):
        runner = workers.Runner(self.dir, 1)
        started = time.monotonic()
        with self.assertRaisesRegex(workers.WorkerError, "time budget"):
            self.py(runner, "import time; time.sleep(60)")
        self.assertLess(time.monotonic() - started, 20)

    def test_stop_event_before_start_and_during_run(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaises(workers.WorkerInterrupted):
            self.py(workers.Runner(self.dir, 30, stop), "pass")
        stop = threading.Event()
        timer = threading.Timer(0.5, stop.set)
        timer.start()
        self.addCleanup(timer.cancel)
        started = time.monotonic()
        with self.assertRaises(workers.WorkerInterrupted):
            self.py(workers.Runner(self.dir, 30, stop), "import time; time.sleep(60)")
        self.assertLess(time.monotonic() - started, 20)

    def test_environment_is_scrubbed_and_confined_to_work_directory(self):
        runner = workers.Runner(self.dir, 30)
        with patch.dict(os.environ, {"WARDBOOK_SECRET_PROBE": "leak", "OSV_SCANNER_X": "y"}):
            runner = workers.Runner(self.dir, 30)
            _, raw = self.py(runner, "import os, json; print(json.dumps(dict(os.environ)))")
        seen = json.loads(raw)
        self.assertNotIn("WARDBOOK_SECRET_PROBE", seen)
        self.assertEqual(str(self.dir), seen["HOME"])
        self.assertEqual("C", seen["LC_ALL"])
        _, cwd = self.py(runner, "import os; print(os.getcwd())")
        self.assertEqual(str(self.dir), cwd.decode().strip())

    def test_stderr_is_discarded(self):
        runner = workers.Runner(self.dir, 30)
        _, raw = self.py(runner, "import sys; sys.stderr.write('secret path'); sys.stdout.write('ok')")
        self.assertEqual(b"ok", raw)


class DatabaseStagingBase(Fixture):
    ECOSYSTEM_FILE = "osv-scalibr/npm/all.zip"

    def make_db(self, files=None, as_of=None, max_age=168, kind="advisories"):
        files = files or {self.ECOSYSTEM_FILE: b"database v1"}
        db = self.tmp / "db"
        db.mkdir(exist_ok=True)
        for name, content in files.items():
            (db / name).parent.mkdir(parents=True, exist_ok=True)
            (db / name).write_bytes(content)
        return {"database_dir": str(db), "database_files": {n: sha(c) for n, c in files.items()},
                "database_as_of": as_of or iso(-3600), "max_database_age_hours": max_age}

    def advisory_spec(self, **overrides):
        release, pins, _ = make_release(self.tmp, "advisories")
        self.pins = pins
        lock = self.tmp / "package-lock.json"
        lock.write_bytes(b'{"lock": 1}')
        spec = {"kind": "advisories", "interval_seconds": INTERVAL, "timeout_seconds": 60, **release,
                "inputs": [str(lock)], **self.make_db()}
        spec.update(overrides)
        return spec


class StageDatabaseTest(DatabaseStagingBase):
    def stage(self, spec):
        self.work.mkdir(exist_ok=True)
        return workers.stage_database(spec, self.runner(lambda a, c: None))

    def test_fresh_pinned_database_is_copied_into_workspace(self):
        target = self.stage(self.advisory_spec())
        self.assertEqual(b"database v1", (target / self.ECOSYSTEM_FILE).read_bytes())
        self.assertTrue(target.is_relative_to(self.work))

    def test_stale_database_is_refused(self):
        with self.assertRaisesRegex(workers.WorkerError, "stale or future"):
            self.stage(self.advisory_spec(database_as_of=iso(-169 * 3600)))

    def test_future_dated_database_is_refused(self):
        with self.assertRaisesRegex(workers.WorkerError, "stale or future"):
            self.stage(self.advisory_spec(database_as_of=iso(+3600)))

    def test_substituted_database_member_is_refused(self):
        spec = self.advisory_spec()
        (Path(spec["database_dir"]) / self.ECOSYSTEM_FILE).write_bytes(b"attacker database")
        with self.assertRaisesRegex(workers.WorkerError, "digest mismatch"):
            self.stage(spec)

    def test_missing_database_member_is_an_error(self):
        spec = self.advisory_spec()
        (Path(spec["database_dir"]) / self.ECOSYSTEM_FILE).unlink()
        with self.assertRaises(FileNotFoundError):
            self.stage(spec)

    def test_member_outside_approved_directory_is_refused(self):
        outside = self.tmp / "outside.zip"
        outside.write_bytes(b"x")
        spec = self.advisory_spec()
        spec["database_files"] = {"../outside.zip": sha(b"x")}
        with self.assertRaisesRegex(workers.WorkerError, "outside the approved directory"):
            self.stage(spec)


def osv_output(packages, ecosystem="npm"):
    return json.dumps({"results": [{"packages": [
        {"package": {"name": n, "version": v, "ecosystem": ecosystem},
         "vulnerabilities": [{"id": i} for i in ids]} for n, v, ids in packages]}]}).encode()


class AdvisoriesWorkerTest(DatabaseStagingBase):
    def run_worker(self, responses, spec=None):
        spec = spec or self.advisory_spec()
        shutil.rmtree(self.work, ignore_errors=True)
        self.work.mkdir()
        runner = self.runner(lambda a, c: responses.pop(0))
        return workers.advisories(spec, make_cfg(pins=self.pins), runner), runner

    def test_matches_become_sorted_findings_bound_to_lockfile_digest(self):
        out = osv_output([("zeta", "1.0.0", ["GHSA-2", "GHSA-1"]), ("alpha", "2.0.0", []), ("beta", "3.0.0", ["GHSA-3"])])
        (summary, findings), runner = self.run_worker([(1, out)])
        self.assertEqual((3, 3), (summary["packages_scanned"], summary["advisory_matches"]))
        self.assertEqual([("beta", "GHSA-3"), ("zeta", "GHSA-1"), ("zeta", "GHSA-2")],
                         [(f["package"], f["advisory"]) for f in findings])
        self.assertEqual({sha(b'{"lock": 1}')}, {f["manifest_sha256"] for f in findings})
        self.assertEqual(0, findings[0]["input_index"])
        self.assertEqual({"database_as_of", "database_manifest_sha256"} - set(summary), set())

    def test_clean_scan_exit_zero_has_no_findings(self):
        (summary, findings), _ = self.run_worker([(0, osv_output([("alpha", "1.0.0", [])]))])
        self.assertEqual(([], 1), (findings, summary["packages_scanned"]))

    def test_command_is_offline_with_isolated_lockfile_and_empty_override(self):
        spec = self.advisory_spec()
        _, runner = self.run_worker([(0, osv_output([("a", "1", [])]))], spec)
        call = runner.calls[0]
        for flag in ("--offline", "--all-packages", "--format=json"):
            self.assertIn(flag, call)
        lock = Path(call[call.index("--lockfile") + 1])
        self.assertNotEqual(Path(spec["inputs"][0]), lock)
        self.assertTrue(lock.is_relative_to(self.work))
        override = Path(call[call.index("--config") + 1])
        self.assertNotIn("=", override.read_text())
        self.assertEqual(str(self.work / "db"), runner.env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"])

    def test_no_packages_json_with_exit_zero_is_indeterminate(self):
        for payload in (b'{"results": []}', b'{"results": null}'):
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(workers.WorkerError, "indeterminate"):
                    self.run_worker([(0, payload)])

    def test_osv_no_packages_exit_code_128_fails_the_job(self):
        script = self.tmp / "fake_osv.py"
        script.write_text("import sys; sys.exit(128)\n")
        spec = self.advisory_spec()
        self.work.mkdir(exist_ok=True)
        runner = ScriptRunner(self.work, 30, script=script)
        with self.assertRaisesRegex(workers.WorkerError, "exit code 128"):
            workers.advisories(spec, make_cfg(pins=self.pins), runner)
        self.assertTrue(runner.seen)

    def test_osv_no_packages_exit_code_128_through_scheduler_is_a_failed_job(self):
        script = self.tmp / "fake_osv.py"
        script.write_text("import sys; sys.exit(128)\n")
        cfg = make_cfg({"deps": self.advisory_spec()}, self.pins)
        with patch("wardbook.scheduler.Runner", partial(ScriptRunner, script=script)), \
                patch("wardbook.scheduler.time", SimpleNamespace(time=lambda: 10_000 * INTERVAL + 5)):
            result = scheduler.run_due(self.args, cfg)["jobs"][0]
        self.assertEqual(("failed", "worker exit code 128"), (result["status"], result["reason"]))
        self.assertEqual([], self.events("finding"))

    def test_exit_code_and_matches_must_agree(self):
        with self.assertRaisesRegex(workers.WorkerError, "indeterminate"):
            self.run_worker([(1, osv_output([("a", "1", [])]))])
        with self.assertRaisesRegex(workers.WorkerError, "indeterminate"):
            self.run_worker([(0, osv_output([("a", "1", ["GHSA-1"])]))])

    def test_osv_output_with_wrong_json_shape_is_refused_with_a_specific_message(self):
        pkg = {"package": {"name": "a", "version": "1", "ecosystem": "npm"}}
        cases = [([], "OSV output is not a JSON object"),
                 ({"results": {"x": 1}}, "OSV results are not a list"),
                 ({"results": ["x"]}, "OSV result group is not an object"),
                 ({"results": [{"packages": {}}]}, "OSV package list is not a list"),
                 ({"results": [{"packages": [7]}]}, "OSV package entry is not an object"),
                 ({"results": [{"packages": [{"package": "a"}]}]}, "OSV package identity is not an object"),
                 ({"results": [{"packages": [{**pkg, "vulnerabilities": "GHSA"}]}]}, "OSV vulnerabilities are not a list"),
                 ({"results": [{"packages": [{**pkg, "vulnerabilities": ["GHSA"]}]}]}, "OSV vulnerability entry is not an object")]
        for payload, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(Invalid, message):
                self.run_worker([(1, json.dumps(payload).encode())])

    def test_ecosystem_without_pinned_database_is_refused(self):
        with self.assertRaisesRegex(workers.WorkerError, "no pinned local database"):
            self.run_worker([(0, osv_output([("a", "1", [])], ecosystem="PyPI"))])

    def test_directory_input_is_not_a_lockfile(self):
        spec = self.advisory_spec(inputs=[str(self.data)])
        with self.assertRaisesRegex(workers.WorkerError, "explicit lockfile"):
            self.run_worker([], spec)

    def test_oversized_lockfile_is_refused(self):
        spec = self.advisory_spec()
        Path(spec["inputs"][0]).write_bytes(b"0" * (32 * 1024 * 1024 + 1))
        with self.assertRaisesRegex(workers.WorkerError, "size budget"):
            self.run_worker([], spec)

    def test_stale_database_stops_before_scanner_is_launched(self):
        spec = self.advisory_spec(database_as_of=iso(-10_000 * 3600))
        with self.assertRaisesRegex(workers.WorkerError, "stale"):
            self.run_worker([], spec)

    def test_substituted_database_stops_before_scanner_is_launched(self):
        spec = self.advisory_spec()
        (Path(spec["database_dir"]) / self.ECOSYSTEM_FILE).write_bytes(b"swapped")
        self.work.mkdir(exist_ok=True)
        runner = self.runner(lambda a, c: self.fail("scanner must not run"))
        with self.assertRaisesRegex(workers.WorkerError, "digest mismatch"):
            workers.advisories(spec, make_cfg(pins=self.pins), runner)
        self.assertEqual([], runner.calls)

    def test_changed_scanner_executable_stops_before_anything_is_staged(self):
        spec = self.advisory_spec()
        (Path(spec["release_dir"]) / releases.engine_name("advisories")).write_bytes(b"trojan")
        self.work.mkdir(exist_ok=True)
        runner = self.runner(lambda a, c: self.fail("scanner must not run"))
        with self.assertRaisesRegex(Invalid, "executable digest mismatch"):
            workers.advisories(spec, make_cfg(pins=self.pins), runner)
        self.assertFalse((self.work / "db").exists())

    def test_finding_budget_is_enforced(self):
        many = [("p%d" % i, "1", ["A-1"]) for i in range(8193)]
        with self.assertRaisesRegex(workers.WorkerError, "budget"):
            self.run_worker([(1, osv_output(many))])

    def test_findings_reach_the_journal_through_the_scheduler(self):
        spec = self.advisory_spec()
        cfg = make_cfg({"deps": spec}, self.pins)
        handler = lambda a, c: (1, osv_output([("lodash", "4.0.0", ["GHSA-x"])]))
        factory = lambda d, t, stop=None: FakeRunner(d, handler)
        with patch("wardbook.scheduler.Runner", factory), \
                patch("wardbook.scheduler.time", SimpleNamespace(time=lambda: 10_000 * INTERVAL + 5)):
            result = scheduler.run_due(self.args, cfg)["jobs"][0]
        self.assertEqual(("completed", 1), (result["status"], result["advisory_matches"]))
        finding = self.events("finding")[0]
        self.assertEqual(("advisories", "lodash", "GHSA-x"),
                         (finding["class"], finding["fields"]["package"], finding["fields"]["advisory"]))


class MalwareWorkerTest(DatabaseStagingBase):
    PIN = "c" * 64

    def spec(self, **overrides):
        scan = self.tmp / "scan"
        scan.mkdir(exist_ok=True)
        spec = {"kind": "malware", "scanner_sha256": self.PIN, "inputs": [str(scan)],
                **self.make_db({"main.cvd": b"main", "daily.cld": b"daily"})}
        spec.update(overrides)
        return spec

    def scan(self, spec, codes=(0,), observed=None):
        self.work.mkdir(exist_ok=True)
        shutil.rmtree(self.work / "db", ignore_errors=True)
        queue = list(codes)
        runner = self.runner(lambda a, c: (queue.pop(0), b""))
        with patch("wardbook.workers.digest", return_value=observed or self.PIN) as dig:
            result = workers.malware(spec, runner)
        return result, runner, dig

    def test_clean_and_alerting_scopes(self):
        second = self.tmp / "scan2"
        second.mkdir()
        spec = self.spec()
        spec["inputs"].append(str(second))
        (summary, alerts), runner, dig = self.scan(spec, codes=(0, 1))
        self.assertEqual(Path("/usr/bin/clamscan"), dig.call_args[0][0])
        self.assertEqual((2, 1), (summary["scopes"], summary["scopes_with_alerts"]))
        self.assertEqual([{"input_index": 1, "disposition": "scanner_alert"}], alerts)
        for flag in ("--follow-file-symlinks=0", "--follow-dir-symlinks=0", "--cross-fs=no", "--alert-exceeds-max=yes"):
            self.assertIn(flag, runner.calls[0])

    def test_changed_scanner_executable_is_refused(self):
        with self.assertRaisesRegex(workers.WorkerError, "differs from signed distro pin"):
            self.scan(self.spec(), observed="d" * 64)

    def test_stale_or_substituted_database_is_refused(self):
        with self.assertRaisesRegex(workers.WorkerError, "stale"):
            self.scan(self.spec(database_as_of=iso(-10_000 * 3600)))
        spec = self.spec()
        (Path(spec["database_dir"]) / "main.cvd").write_bytes(b"swapped")
        with self.assertRaisesRegex(workers.WorkerError, "digest mismatch"):
            self.scan(spec)

    def test_input_overlapping_workspace_is_refused(self):
        self.work.mkdir(exist_ok=True)
        for target in (self.work, self.tmp):
            with self.subTest(target=str(target)):
                with self.assertRaisesRegex(workers.WorkerError, "overlaps its temporary workspace"):
                    self.scan(self.spec(inputs=[str(target)]))

    def test_scanner_error_exit_code_is_a_failure(self):
        with self.assertRaisesRegex(workers.WorkerError, "worker exit code"):
            self.work.mkdir(exist_ok=True)
            runner = ScriptRunner(self.work, 30, script=self.write_script("import sys; sys.exit(2)\n"))
            with patch("wardbook.workers.digest", return_value=self.PIN):
                workers.malware(self.spec(), runner)

    def write_script(self, body):
        path = self.tmp / "fake_clam.py"
        path.write_text(body)
        return path


if __name__ == "__main__":
    unittest.main()
