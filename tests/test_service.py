from contextlib import contextmanager
import json
import os
import platform
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from wardbook import appcontrol, codec, journal, service, snapshot
from wardbook.codec import Invalid, canonical

PROFILE = platform.system().lower()
WAIT = 15


def make_cfg(sources=None, jobs=None, delivery=None, profile=PROFILE, panel=None, alerts=None):
    # Mirrors config.Config: every table the loader knows is present, {} when the signed file has none, and a Linux
    # source names its file (config.validate_service), here after itself; the Windows collector reads the epoch only.
    sources = {name: {"path": name, "utc_offset": "+00:00", **spec} for name, spec in (sources or {}).items()}
    return SimpleNamespace(revision="a" * 64, profile=profile, jobs=jobs or {}, delivery=delivery,
                           service={"poll_seconds": 5, "sources": sources},
                           panel=panel or {}, alerts=alerts or {}, channels=frozenset(sources))


def status_doc(updated, phase="running"):
    return canonical({"schema": 1, "phase": phase, "pid": 1, "started": updated, "updated": updated,
                      "config": "a" * 64, "components": {}})


def iso(delta_seconds):
    when = datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)
    return when.isoformat(timespec="microseconds").replace("+00:00", "Z")


class ServiceBase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.root = self.tmp / "journal"
        journal.init(self.root)
        self.args = SimpleNamespace(journal=self.root, config=self.tmp / "c.toml", config_signers=self.tmp / "s")
        self.threads = []
        self.stops = []
        self.addCleanup(self.reap)
        # The alert evaluator reads this PC's drive letters through snapshot.PROVIDERS: a fake here, no real query.
        self.drive_reads = []
        lookup = patch.dict(snapshot.PROVIDERS, {"drive_devices": lambda: self.drive_reads.append(1) or appcontrol.Drives({
            "c:": "\\device\\harddiskvolume3"})})
        lookup.start()
        self.addCleanup(lookup.stop)

    def reap(self):
        for stop in self.stops:
            stop.set()
        for thread in self.threads:
            thread.join(WAIT)

    def start(self, cfg, patches=()):
        """Run serve() in a thread; returns (stop, ready, outcome)."""
        stop, ready, outcome = threading.Event(), threading.Event(), {}
        self.stops.append(stop)

        def target():
            try:
                with patch("wardbook.service.config.load", return_value=cfg):
                    outcome["result"] = service.serve(self.args, stop, ready=ready.set)
            except BaseException as exc:  # reported back to the test thread, never swallowed
                outcome["error"] = exc
        thread = threading.Thread(target=target, daemon=True)
        self.threads.append(thread)
        thread.start()
        return stop, ready, outcome, thread

    def finish(self, stop, thread):
        stop.set()
        thread.join(WAIT)
        self.assertFalse(thread.is_alive(), "service did not stop")

    def events(self):
        return [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]

    def actions(self):
        return [(e["source"], e["action"]) for e in self.events() if e["source"] == "service"]

    def status(self):
        return json.loads(service.status_bytes(self.root / "service-state" / "status.json"))


class ServeLifecycleTest(ServiceBase):
    def test_refuses_wrong_profile_or_empty_selection(self):
        stop = threading.Event()
        with patch("wardbook.service.config.load", return_value=make_cfg({"x": {}}, profile="fixture")):
            with self.assertRaises(Invalid):
                service.serve(self.args, stop)
        with patch("wardbook.service.config.load", return_value=make_cfg({})):
            with self.assertRaisesRegex(Invalid, "at least one collector"):
                service.serve(self.args, stop)

    def test_start_stop_while_collector_is_busy(self):
        entered = threading.Event()

        def busy(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            entered.set()
            stop.wait(WAIT)  # a collector mid-read; only the stop signal releases it
            return {"gap_reason": None, "accepted": 0}
        cfg = make_cfg({"security": {"epoch": "e.1", "path": "p", "utc_offset": "+00:00"}})
        with patch("wardbook.service.watch_windows", busy), patch("wardbook.service.watch_dpkg", busy), \
                patch("wardbook.service.watch_audit", busy):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(ready.wait(WAIT))
            self.assertTrue(entered.wait(WAIT))
            running = self.status()
            self.assertEqual(("running", cfg.revision), (running["phase"], running["config"]))
            self.assertEqual("reading", running["components"]["security"]["state"])
            self.finish(stop, thread)
        self.assertEqual({"result": {"phase": "stopped", "config": cfg.revision}}, outcome)
        self.assertEqual("stopped", self.status()["phase"])
        self.assertEqual([("service", "service_started"), ("service", "service_stopped")], self.actions())

    def test_stop_while_scheduler_worker_is_busy(self):
        entered = threading.Event()
        seen = {}

        def busy(args, cfg, *, stop=None):
            seen["stop"] = stop
            entered.set()
            stop.wait(WAIT)
            return {"jobs": [{"job": "j", "status": "interrupted", "run": "r"}]}
        cfg = make_cfg(jobs={"j": {"kind": "inventory"}})
        with patch("wardbook.service.run_due", busy):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(entered.wait(WAIT))
            self.finish(stop, thread)
        self.assertIs(stop, seen["stop"])
        self.assertIn("result", outcome)
        # An interrupted job leaves the scheduler degraded, naming the job.
        self.assertEqual({"state": "degraded", "reason": "j"},
                         {k: self.status()["components"]["scheduler"][k] for k in ("state", "reason")})

    def test_collector_error_is_reported_and_retried(self):
        calls = []
        retried = threading.Event()

        def flaky(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            calls.append(1)
            if len(calls) == 1:
                raise OSError("secret path C:\\private")
            retried.set()
            stop.wait(WAIT)
            return {"gap_reason": None}
        cfg = make_cfg({"security": {"epoch": "e.1"}})
        with patch("wardbook.service.watch_windows", flaky), patch("wardbook.service.watch_dpkg", flaky), \
                patch("wardbook.service.watch_audit", flaky):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(retried.wait(WAIT))
            self.finish(stop, thread)
        bad = [e for e in self.events() if e["action"] == "collector_unavailable"]
        self.assertEqual(1, len(bad))
        # Type and message, so the cause survives the stop.
        self.assertEqual("OSError: secret path C:\\private", bad[0]["fields"]["reason"])
        self.assertIn("result", outcome)

    def test_interrupted_collector_is_degraded_then_retried(self):
        calls = []
        retried = threading.Event()

        def interrupted(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            calls.append(1)
            if len(calls) == 1:
                return {"gap_reason": "source_disappeared", "interrupted": "source_disappeared"}
            retried.set()
            stop.wait(WAIT)
            return {"gap_reason": None}
        cfg = make_cfg({"security": {"epoch": "e.1"}})
        with patch("wardbook.service.watch_windows", interrupted), patch("wardbook.service.watch_dpkg", interrupted), \
                patch("wardbook.service.watch_audit", interrupted):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(retried.wait(WAIT))
            self.assertTrue(thread.is_alive())
            self.finish(stop, thread)
        self.assertEqual(2, len(calls))
        self.assertIn("result", outcome)

    def test_unexpected_exception_is_recorded_and_other_components_keep_running(self):
        calls = []
        failed_twice = threading.Event()
        other_running = threading.Event()

        def boom(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            if str(name) == "security":  # the Linux collectors get the source's path here
                calls.append(1)
                if len(calls) >= 2:
                    failed_twice.set()
                raise KeyError("unexpected")
            other_running.set()
            stop.wait(WAIT)
            return {"gap_reason": None}
        cfg = make_cfg({"security": {"epoch": "e.1"}, "sysmon": {"epoch": "e.2"}})
        with patch("wardbook.service.watch_windows", boom), patch("wardbook.service.watch_dpkg", boom), \
                patch("wardbook.service.watch_audit", boom):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(failed_twice.wait(WAIT))  # retried, not fatal
            self.assertTrue(other_running.wait(WAIT))
            self.assertTrue(thread.is_alive())
            self.finish(stop, thread)
        self.assertIn("result", outcome)
        failed = [e for e in self.events() if e["action"] == "component_failed"]
        self.assertEqual(("failed", "KeyError: 'unexpected'"), (failed[0]["fields"]["state"], failed[0]["fields"]["reason"]))
        self.assertEqual("stopped", self.status()["phase"])
        self.assertEqual("KeyError: 'unexpected'", self.status()["components"]["security"]["last_failure"]["reason"])

    def test_scheduler_crash_leaves_collectors_running(self):
        crashed = threading.Event()

        def collector(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            stop.wait(WAIT)
            return {"gap_reason": None}

        def crash(args, cfg, *, stop=None):
            crashed.set()
            raise RuntimeError("scheduler broke")
        cfg = make_cfg({"security": {"epoch": "e.1"}}, jobs={"j": {}})
        with patch("wardbook.service.watch_windows", collector), patch("wardbook.service.watch_dpkg", collector), \
                patch("wardbook.service.watch_audit", collector), patch("wardbook.service.run_due", crash):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(crashed.wait(WAIT))
            self.assertTrue(ready.wait(WAIT))
            self.assertTrue(thread.is_alive())
            self.assertEqual("reading", self.status()["components"]["security"]["state"])
            self.finish(stop, thread)
        self.assertIn("result", outcome)
        failed = [e for e in self.events() if e["action"] == "component_failed"]
        self.assertEqual(("scheduler", "RuntimeError: scheduler broke"), (failed[0]["record"], failed[0]["fields"]["reason"]))

    def test_stop_is_bounded_and_a_forced_stop_is_reported(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def stubborn(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            release.wait(WAIT)  # ignores the stop signal
            return {"gap_reason": None}
        cfg = make_cfg({"security": {"epoch": "e.1"}})
        with patch("wardbook.service.watch_windows", stubborn), patch("wardbook.service.watch_dpkg", stubborn), \
                patch("wardbook.service.watch_audit", stubborn), patch("wardbook.service.JOIN_SECONDS", 0.2):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(ready.wait(WAIT))
            self.finish(stop, thread)
        self.assertEqual(["security"], outcome["result"]["forced_stop"])
        self.assertEqual(["security"], self.status()["forced_stop"])
        stopped = [e for e in self.events() if e["action"] == "service_stopped"]
        self.assertEqual("degraded", stopped[0]["fields"]["state"])
        self.assertIn("forced stop", stopped[0]["fields"]["reason"])

    def test_stopping_is_written_before_components_are_awaited(self):
        phases = []
        original = service.write_status
        release = threading.Event()
        self.addCleanup(release.set)

        def stubborn(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            release.wait(WAIT)  # still running while the coordinator waits for it
            return {"gap_reason": None}

        def recording(state, doc):
            phases.append((doc["phase"], [t.name for t in threading.enumerate() if t.name == "wardbook-security"]))
            original(state, doc)
        cfg = make_cfg({"security": {"epoch": "e.1"}})
        with patch("wardbook.service.watch_windows", stubborn), patch("wardbook.service.watch_dpkg", stubborn), \
                patch("wardbook.service.watch_audit", stubborn), patch("wardbook.service.JOIN_SECONDS", 0.2), \
                patch("wardbook.service.write_status", recording):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(ready.wait(WAIT))
            self.finish(stop, thread)
        # "stopping" is written while the collector is still alive, before the bounded wait for it.
        self.assertEqual(("stopping", ["wardbook-security"]), phases[-2])
        self.assertEqual("stopped", phases[-1][0])

    def test_record_failure_keeps_components_and_marks_failed(self):
        state = self.root / "service-state"
        state.mkdir()
        (state / "status.json").write_bytes(status_doc(iso(-1)))
        service.record_failure(self.root, "Invalid: signature or trusted signer verification failed")
        st = service.read_status(self.root)
        self.assertEqual(("failed", False), (st["phase"], st["heartbeat_current"]))
        self.assertIn("signature", st["reason"])

    def test_describe_is_bounded_and_single_line(self):
        text = service.describe(OSError("a\nb\x00c" + "x" * 1000))
        self.assertTrue(text.startswith("OSError: a b c"))
        self.assertEqual(300, len(text))
    def test_delivery_failure_is_reported_once_per_reason(self):
        calls = []
        enough = threading.Event()

        def offer(root, exchange, signers):
            calls.append(1)
            if len(calls) >= 4:
                enough.set()
            raise OSError("exchange offline")
        cfg = make_cfg(delivery={"exchange": str(self.tmp / "x"), "signers": str(self.tmp / "s"), "interval_seconds": 0.05})
        with patch("wardbook.service.offer", offer):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(enough.wait(WAIT))
            self.finish(stop, thread)
        unavailable = [e for e in self.events() if e["action"] == "custody_unavailable"]
        self.assertEqual(1, len(unavailable))
        self.assertEqual("degraded", self.status()["components"]["delivery"]["state"])

    def test_delivery_awaiting_signature_status(self):
        seen = threading.Event()

        def offer(root, exchange, signers):
            seen.set()
            return {"unanchored_segments": 2, "signed_segments": 5}
        cfg = make_cfg(delivery={"exchange": "x", "signers": "s", "interval_seconds": 30})
        with patch("wardbook.service.offer", offer):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(seen.wait(WAIT))
            self.finish(stop, thread)
        self.assertEqual("awaiting_signature", self.status()["components"]["delivery"]["state"])

    def test_second_service_on_same_journal_is_refused(self):
        def busy(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            stop.wait(WAIT)
            return {"gap_reason": None}
        cfg = make_cfg({"security": {"epoch": "e.1"}})
        with patch("wardbook.service.watch_windows", busy), patch("wardbook.service.watch_dpkg", busy), \
                patch("wardbook.service.watch_audit", busy):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(ready.wait(WAIT))
            second_stop = threading.Event()
            self.stops.append(second_stop)
            with patch("wardbook.service.config.load", return_value=cfg):
                with self.assertRaisesRegex(Invalid, "writer busy"):
                    service.serve(self.args, second_stop)
            # The refused instance must not have disturbed the running one.
            self.assertTrue(thread.is_alive())
            self.assertEqual("running", self.status()["phase"])
            self.finish(stop, thread)
        self.assertEqual(1, self.actions().count(("service", "service_started")))

    def test_service_journal_writer_overlaps_with_external_appender(self):
        # Another process holding the main journal lock briefly must not wedge startup (append waits up to 3s).
        def busy(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            stop.wait(WAIT)
            return {"gap_reason": None}
        cfg = make_cfg({"security": {"epoch": "e.1"}})
        release = threading.Timer(0.3, lambda: None)
        with patch("wardbook.service.watch_windows", busy), patch("wardbook.service.watch_dpkg", busy), \
                patch("wardbook.service.watch_audit", busy):
            with journal.writer(self.root):
                stop, ready, outcome, thread = self.start(cfg)
                release.start()
                release.join(WAIT)
            self.assertTrue(ready.wait(WAIT))
            self.finish(stop, thread)
        self.assertEqual(2, len(self.actions()))

    def busy_collector(self):
        def busy(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            stop.wait(WAIT)
            return {"gap_reason": None}
        return [patch("wardbook.service.watch_windows", busy), patch("wardbook.service.watch_dpkg", busy),
                patch("wardbook.service.watch_audit", busy)]

    def wait_for(self, condition):
        deadline = datetime.now() + timedelta(seconds=WAIT)
        while datetime.now() < deadline:
            if condition():
                return True
            threading.Event().wait(0.05)
        return False

    def test_without_an_alerts_table_no_alert_component_runs(self):
        cfg = make_cfg({"security": {"epoch": "e.1"}})
        p = self.busy_collector()
        with p[0], p[1], p[2]:
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(ready.wait(WAIT))
            self.assertNotIn("wardbook-alerts", [t.name for t in threading.enumerate()])
            self.finish(stop, thread)
        self.assertNotIn("alerts", self.status()["components"])
        self.assertFalse((self.root / "alerts-state").exists())
        self.assertEqual([("service", "service_started"), ("service", "service_stopped")], self.actions())

    def test_alert_passes_read_the_journal_once_and_report_running(self):
        from wardbook import alerts
        passes = []
        real_update, real_inspect = alerts.Runner.update, journal.inspect
        full = []

        def update(runner, components=None):
            passes.append(components)
            return real_update(runner, components)

        def inspect(root, **kw):
            if kw.get("include_events"):
                full.append(root)
            return real_inspect(root, **kw)
        cfg = make_cfg({"security": {"epoch": "e.1"}}, alerts={"enabled": True})
        p = self.busy_collector()
        with p[0], p[1], p[2], patch("wardbook.service.ALERT_SECONDS", 0.05), \
                patch.object(alerts.Runner, "update", update), patch.object(journal, "inspect", inspect):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(ready.wait(WAIT))
            self.assertTrue(self.wait_for(lambda: len(passes) >= 3))
            self.assertTrue(self.wait_for(lambda: self.status()["components"].get("alerts", {}).get("state") == "running"))
            self.finish(stop, thread)
        self.assertEqual(1, len(full))  # the seed; later passes read only new segments
        self.assertEqual(1, len(self.drive_reads))  # this PC's drive letters: read once, with the seed
        self.assertEqual("reading", passes[-1]["security"]["state"])  # current component states are passed in
        self.assertIn("result", outcome)

    def test_failing_alert_evaluator_does_not_stop_collectors(self):
        from wardbook import alerts
        calls = []

        def broken(runner, components=None):
            calls.append(1)
            raise (Invalid("journal writer busy") if len(calls) <= 2 else RuntimeError("evaluator broke"))
        cfg = make_cfg({"security": {"epoch": "e.1"}}, alerts={"enabled": True})
        p = self.busy_collector()
        with p[0], p[1], p[2], patch("wardbook.service.ALERT_SECONDS", 0.05), \
                patch.object(alerts.Runner, "update", broken):
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(ready.wait(WAIT))
            seen = {}

            def failed():
                seen["status"] = service.read_status(self.root)
                return seen["status"]["components"].get("alerts", {}).get("state") == "failed"
            self.assertTrue(self.wait_for(failed))
            self.assertTrue(thread.is_alive())
            self.assertEqual("reading", seen["status"]["components"]["security"]["state"])
            self.assertFalse(seen["status"]["heartbeat_current"])  # status reflects the unhealthy component
            self.assertIn("alerts", seen["status"]["unhealthy_components"])
            self.finish(stop, thread)
        self.assertIn("result", outcome)
        events = self.events()
        busy = [e for e in events if e["action"] == "alerts_unavailable"]
        self.assertEqual((1, "Invalid: journal writer busy"), (len(busy), busy[0]["fields"]["reason"]))  # once per reason
        failed = [e for e in events if e["action"] == "component_failed"]
        self.assertEqual(("alerts", "RuntimeError: evaluator broke"), (failed[0]["record"], failed[0]["fields"]["reason"]))

    @contextmanager
    def refusing(self, refused):
        """journal.append raises while refused is set, except for the service's start entry."""
        real = journal.append

        def append(root, events, **kw):
            events = list(events)
            if refused.is_set() and events[0]["action"] != "service_started":
                raise Invalid("journal writer busy")
            return real(root, events, **kw)
        with patch.object(journal, "append", append), patch("wardbook.service.STATUS_SECONDS", 0.05):
            yield

    def test_a_refused_failure_report_does_not_end_the_component(self):
        for error in (OSError("source offline"), KeyError("unexpected")):  # collect's own handler, and supervise's
            with self.subTest(error=error):
                refused, retried, calls = threading.Event(), threading.Event(), []
                refused.set()

                def flaky(root, name, epoch, cfg, seconds, *, stop=None, **kw):
                    calls.append(1)
                    if len(calls) == 1:
                        raise error
                    retried.set()
                    stop.wait(WAIT)
                    return {"gap_reason": None}
                cfg = make_cfg({"security": {"epoch": "e.1"}})
                with self.refusing(refused), patch.multiple("wardbook.service", watch_windows=flaky, watch_dpkg=flaky,
                                                            watch_audit=flaky):
                    stop, ready, outcome, thread = self.start(cfg)
                    try:
                        self.assertTrue(retried.wait(WAIT), "the component was not retried")
                        self.assertTrue(self.wait_for(lambda: "journal" in self.status()["components"] and
                                                      self.status()["components"]["security"]["state"] == "reading"))
                        status = service.read_status(self.root)
                        security, waiting = status["components"]["security"], status["components"]["journal"]
                        self.assertEqual(("reading", service.describe(error)),
                                         (security["state"], security["last_failure"]["reason"]))
                        self.assertEqual("degraded", waiting["state"])
                        self.assertRegex(waiting["reason"], r"^1 service entries not journaled yet, first security "
                                                            r"\w+: Invalid: journal writer busy$")
                        self.assertFalse(status["heartbeat_current"])
                        refused.clear()
                        self.assertTrue(self.wait_for(lambda: self.status()["components"]["journal"]["state"] == "running"))
                        self.assertTrue(service.read_status(self.root)["heartbeat_current"])
                    finally:
                        self.finish(stop, thread)
                self.assertEqual({"phase": "stopped", "config": cfg.revision}, outcome["result"])
                kept = [e for e in self.events() if e["fields"].get("reason") == service.describe(error)]
                self.assertEqual(1, len(kept))
                self.assertEqual(security["last_failure"]["at"][:19], kept[0]["occurred"][:19])  # when it happened

    def test_every_other_component_survives_a_refused_report(self):
        from wardbook import alerts
        refused = threading.Event()
        refused.set()
        counts = {"scheduler": 0, "panel": 0, "alerts": 0, "delivery": 0}

        def failing(name, error):
            def call(*args, **kw):
                counts[name] += 1
                raise error
            return call
        cfg = make_cfg({"security": {"epoch": "e.1"}}, jobs={"j": {}}, alerts={"enabled": True},
                       panel={"directory": str(self.tmp / "panel"), "interval_seconds": 0.05},
                       delivery={"exchange": "x", "signers": "s", "interval_seconds": 0.05})
        p = self.busy_collector()
        with self.refusing(refused), p[0], p[1], p[2], patch("wardbook.service.ALERT_SECONDS", 0.05), \
                patch("wardbook.service.run_due", failing("scheduler", RuntimeError("jobs"))), \
                patch("wardbook.service.offer", failing("delivery", OSError("share"))), \
                patch.object(snapshot, "Writer", lambda *a, **kw: SimpleNamespace(
                    cycle=failing("panel", snapshot.Failed("write", "folder")))), \
                patch.object(alerts.Runner, "update", failing("alerts", Invalid("journal writer busy"))):
            # Every pass of delivery starts with a heartbeat entry: refused too, so offer runs only after the journal
            # accepts writes again.
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(self.wait_for(lambda: min(counts[n] for n in ("scheduler", "panel", "alerts")) >= 3), counts)
            self.assertEqual("degraded", self.status()["components"]["delivery"]["state"])
            refused.clear()
            self.assertTrue(self.wait_for(lambda: counts["delivery"] >= 1), counts)
            self.finish(stop, thread)
        self.assertIn("result", outcome)
        recorded = {(e["record"], e["action"]) for e in self.events()}
        self.assertLessEqual({("scheduler", "component_failed"), ("panel", "panel_unavailable"),
                              ("alerts", "alerts_unavailable"), ("delivery", "custody_unavailable")}, recorded)

    def test_a_stop_the_journal_refuses_ends_cleanly_and_the_status_file_says_so(self):
        refused = threading.Event()
        cfg = make_cfg({"security": {"epoch": "e.1"}})
        p = self.busy_collector()
        with self.refusing(refused), p[0], p[1], p[2]:
            stop, ready, outcome, thread = self.start(cfg)
            self.assertTrue(ready.wait(WAIT))
            refused.set()
            self.finish(stop, thread)
        self.assertEqual({"result": {"phase": "stopped", "config": cfg.revision, "unjournaled": 1}}, outcome)
        status = self.status()
        self.assertEqual("stopped", status["phase"])
        self.assertIn("first service service_stopped: Invalid: journal writer busy", status["components"]["journal"]["reason"])

    def test_a_restarted_scheduler_is_not_shown_failed_while_a_job_runs(self):
        calls, running = [], threading.Event()

        def jobs(args, cfg, *, stop=None):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("scheduler broke")
            running.set()
            stop.wait(WAIT)
            return {"jobs": []}
        with patch("wardbook.service.run_due", jobs), patch("wardbook.service.STATUS_SECONDS", 0.05):
            stop, ready, outcome, thread = self.start(make_cfg(jobs={"j": {}}))
            self.assertTrue(running.wait(WAIT))
            self.assertTrue(self.wait_for(lambda: self.status()["components"]["scheduler"]["state"] == "running"))
            self.assertEqual("RuntimeError: scheduler broke",
                             self.status()["components"]["scheduler"]["last_failure"]["reason"])
            self.finish(stop, thread)

    def test_refuses_unreadable_journal(self):
        (self.root / "identity.json").write_bytes(b"{}")
        with patch("wardbook.service.config.load", return_value=make_cfg({"security": {"epoch": "e"}})):
            with self.assertRaises(Invalid):
                service.serve(self.args, threading.Event())


@unittest.skipUnless(os.name == "nt", "winerror codes are Windows-only")
class StatusRefusalTest(ServiceBase):
    """status.json publication refused: service.publish (after codec's own short retries) is stubbed per attempt."""
    CFG = make_cfg({"security": {"epoch": "e.1"}})

    def setUp(self):
        super().setUp()
        self.writes = []  # the phase of each status write attempt
        self.refuse = lambda phase, n: None  # the error for attempt n, or None to write
        real = service.publish

        def publish(src, dst):
            phase = json.loads(Path(src).read_bytes())["phase"]
            error = self.refuse(phase, len(self.writes))
            self.writes.append(phase)
            if error is not None:
                raise error
            return real(src, dst)

        def collector(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            stop.wait(WAIT)
            return {"gap_reason": None}
        for p in (patch("wardbook.service.publish", publish), patch("wardbook.service.STATUS_SECONDS", 0.05),
                  patch.multiple("wardbook.service", watch_windows=collector, watch_dpkg=collector,
                                 watch_audit=collector)):
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def in_use():
        return PermissionError(None, "The process cannot access the file because it is being used", None, 32)

    def until(self, condition):
        deadline = time.monotonic() + WAIT
        while not condition():
            self.assertLess(time.monotonic(), deadline, "condition not reached")
            time.sleep(0.02)

    def notes(self, action):
        return [e["fields"]["reason"] for e in self.events() if e["action"] == action]

    def test_refused_once_then_written_keeps_running_and_reports_the_episode(self):
        self.refuse = lambda phase, n: self.in_use() if n == 1 else None  # n 0 is the start-up write
        stop, ready, outcome, thread = self.start(self.CFG)
        self.assertTrue(ready.wait(WAIT))
        self.until(lambda: len(self.writes) >= 4)
        self.assertTrue(thread.is_alive())
        self.finish(stop, thread)
        self.assertIn("result", outcome)
        self.assertEqual("stopped", self.status()["phase"])
        unwritable, written = self.notes("status_unwritable"), self.notes("status_written")
        self.assertEqual(1, len(unwritable))
        self.assertRegex(unwritable[0], r"^the running status was not written: PermissionError: .*being used")
        self.assertEqual(1, len(written))
        self.assertRegex(written[0], r"^status written again after 1 refused attempts over \d+ s$")
        actions = [a for _, a in self.actions()]
        self.assertLess(actions.index("status_unwritable"), actions.index("status_written"))

    def test_a_status_refusal_the_journal_refuses_too_does_not_end_the_service(self):
        self.refuse = lambda phase, n: self.in_use() if n == 1 else None
        real, refused = journal.append, threading.Event()
        refused.set()

        def append(root, events, **kw):
            events = list(events)
            if refused.is_set() and events[0]["action"] != "service_started":
                raise Invalid("journal writer busy")
            return real(root, events, **kw)
        with patch.object(journal, "append", append):
            stop, ready, outcome, thread = self.start(self.CFG)
            self.assertTrue(ready.wait(WAIT))
            self.until(lambda: len(self.writes) >= 6 or not thread.is_alive())
            self.assertTrue(thread.is_alive(), outcome)
            refused.clear()
            self.until(lambda: self.notes("status_written"))
            self.finish(stop, thread)
        self.assertIn("result", outcome)
        self.assertEqual((1, 1), (len(self.notes("status_unwritable")), len(self.notes("status_written"))))

    def test_refused_past_the_threshold_ends_the_service_with_the_reason(self):
        self.refuse = lambda phase, n: self.in_use() if n >= 1 else None
        with patch("wardbook.service.STATUS_REFUSAL_SECONDS", 0.3):
            stop, ready, outcome, thread = self.start(self.CFG)
            thread.join(WAIT)
        self.assertFalse(thread.is_alive())
        error = outcome["error"]
        self.assertIsInstance(error, RuntimeError)
        self.assertRegex(str(error), r"^the service status file could not be written for \d+ s \(\d+ attempts, last: "
                                     r"PermissionError: .*\); stopping rather than running without a heartbeat$")
        self.assertIsInstance(error.__cause__, PermissionError)
        self.assertGreater(self.writes.count("running"), 3)  # several heartbeats were tried
        unwritable = self.notes("status_unwritable")  # once for the episode, then each refused final write
        self.assertEqual(["running", "stopping", "stopped"], [r.split()[1] for r in unwritable])
        self.assertEqual("running", self.status()["phase"])  # the last written status; the journal has the trace
        self.assertEqual("service_stopped", self.actions()[-1][1])

    def test_unrelated_error_ends_the_service_at_once(self):
        for error in (OSError(None, "There is not enough space on the disk", None, 112),
                      PermissionError(None, "A required privilege is not held by the client", None, 1314)):
            with self.subTest(error=error):
                self.writes.clear()
                self.refuse = lambda phase, n, error=error: error if n == 1 else None
                stop, ready, outcome, thread = self.start(self.CFG)
                thread.join(WAIT)
                self.assertFalse(thread.is_alive())
                self.assertIs(error, outcome["error"])
                self.assertEqual(["running", "running", "stopping", "stopped"], self.writes)  # no retry
                self.assertEqual([], self.notes("status_unwritable"))
                self.assertEqual("stopped", self.status()["phase"])

    def test_refused_final_writes_are_journaled_and_the_stop_stays_clean(self):
        self.refuse = lambda phase, n: self.in_use() if phase in {"stopping", "stopped"} else None
        stop, ready, outcome, thread = self.start(self.CFG)
        self.assertTrue(ready.wait(WAIT))
        self.finish(stop, thread)
        self.assertEqual({"result": {"phase": "stopped", "config": self.CFG.revision}}, outcome)
        self.assertEqual(["stopping", "stopped"], [r.split()[1] for r in self.notes("status_unwritable")])
        self.assertEqual("running", self.status()["phase"])
        self.assertEqual(["status_unwritable", "status_unwritable", "service_stopped"],
                         [a for _, a in self.actions()][-3:])


class StatusTest(ServiceBase):
    def write(self, raw):
        state = self.root / "service-state"
        state.mkdir(exist_ok=True)
        (state / "status.json").write_bytes(raw)

    def test_fresh_heartbeat_is_current(self):
        self.write(status_doc(iso(-2)))
        st = service.read_status(self.root)
        self.assertTrue(st["heartbeat_current"])
        self.assertLess(st["heartbeat_age_seconds"], 10)

    def test_stale_heartbeat_is_not_current(self):
        self.write(status_doc(iso(-3600)))
        st = service.read_status(self.root)
        self.assertFalse(st["heartbeat_current"])
        self.assertGreaterEqual(st["heartbeat_age_seconds"], 3600)

    def test_boundary_and_future_dated_heartbeat(self):
        self.write(status_doc(iso(-46)))
        self.assertFalse(service.read_status(self.root)["heartbeat_current"])
        self.write(status_doc(iso(600)))
        self.assertFalse(service.read_status(self.root)["heartbeat_current"])

    def test_stopped_or_failed_phase_is_never_current(self):
        for phase in ("stopped", "failed"):
            self.write(status_doc(iso(-1), phase))
            self.assertFalse(service.read_status(self.root)["heartbeat_current"])

    def assert_not_current(self, reason):
        st = service.read_status(self.root)
        self.assertFalse(st["heartbeat_current"])
        self.assertIn(reason, st["reason"])

    def test_oversize_and_missing_status(self):
        self.write(b" " * 70000)
        self.assert_not_current("size limit")
        (self.root / "service-state" / "status.json").unlink()
        self.assert_not_current("missing")

    def test_unreadable_status(self):
        self.write(b"")
        (self.root / "service-state" / "status.json").unlink()
        (self.root / "service-state" / "status.json").mkdir()  # opening a directory fails with an OSError
        self.assert_not_current("unreadable")

    @unittest.skipUnless(os.name == "nt", "only Windows refuses to open a file that is being replaced")
    def test_a_status_refused_while_it_is_replaced_is_read_again(self):
        self.write(status_doc(iso(-1)))
        real, attempts = Path.open, len(codec.IN_USE_DELAYS) + 1
        for refusals, current in ((1, True), (attempts, False)):  # a replace in progress; a lasting refusal
            with self.subTest(refusals=refusals):
                left, slept = [PermissionError(13, "Permission denied")] * refusals, []

                def refusing(path, *args, **kw):
                    if left:
                        raise left.pop()
                    return real(path, *args, **kw)
                with patch.object(Path, "open", refusing), \
                        patch.object(service, "time", SimpleNamespace(sleep=slept.append)):
                    st = service.read_status(self.root)
                self.assertEqual((current, list(codec.IN_USE_DELAYS[:refusals])), (st["heartbeat_current"], slept))
                if not current:
                    self.assertIn("status file is unreadable: PermissionError", st["reason"])

    def test_malformed_status_is_not_current(self):
        fresh = json.loads(status_doc(iso(-1)))
        cases = {
            b'{"phase": "running", "phase": "stopped"}': "not valid JSON",
            b"not json": "not valid JSON",
            b"[1, 2]": "not a JSON object",
            canonical({k: v for k, v in fresh.items() if k != "updated"}): "updated is missing",
            canonical({k: v for k, v in fresh.items() if k != "components"}): "components is missing",
            canonical({k: v for k, v in fresh.items() if k != "phase"}): "phase is missing",
            canonical({**fresh, "phase": 1}): "phase has the wrong type",
            canonical({**fresh, "pid": "1"}): "pid has the wrong type",
            canonical({**fresh, "components": []}): "components has the wrong type",
            canonical({**fresh, "updated": "2026-01-01T00:00:00"}): "no UTC offset",
            canonical({**fresh, "updated": "yesterday"}): "not an ISO 8601 time",
            canonical({**fresh, "components": {"security": "reading"}}): "security is not an object",
            canonical({**fresh, "components": {"security": {"reason": None}}}): "security has a missing",
            canonical({**fresh, "components": {"security": {"state": 3, "reason": None}}}): "security has a missing",
        }
        for raw, reason in cases.items():
            with self.subTest(reason=reason, raw=raw[:40]):
                self.write(raw)
                self.assert_not_current(reason)

    def test_unhealthy_component_makes_the_heartbeat_not_current(self):
        for state in ("degraded", "failed", "held"):
            doc = json.loads(status_doc(iso(-1)))
            doc["components"] = {"security": {"state": state, "reason": "r"}, "sysmon": {"state": "reading"}}
            self.write(canonical(doc))
            st = service.read_status(self.root)
            self.assertFalse(st["heartbeat_current"], state)
            self.assertEqual({"security": {"state": state, "reason": "r"}}, st["unhealthy_components"])

    def test_stale_file_survives_after_stop_signal_reports_stopped(self):
        def busy(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            stop.wait(WAIT)
            return {"gap_reason": None}
        with patch("wardbook.service.watch_windows", busy), patch("wardbook.service.watch_dpkg", busy), \
                patch("wardbook.service.watch_audit", busy):
            stop, ready, outcome, thread = self.start(make_cfg({"security": {"epoch": "e.1"}}))
            self.assertTrue(ready.wait(WAIT))
            self.assertTrue(service.read_status(self.root)["heartbeat_current"])
            self.finish(stop, thread)
        st = service.read_status(self.root)
        self.assertEqual(("stopped", False), (st["phase"], st["heartbeat_current"]))


if __name__ == "__main__":
    unittest.main()
