"""Panel snapshot writer: contract validity, privacy, hostile text, caps, sequence, folder check and service wiring.

Every snapshot the writer produces is validated with panel/tools/snapshot_check.py. A temporary folder cannot satisfy
the real ACL check (it is owned by the test user, not an administrator), so most tests patch that one function,
wardbook.snapshot.acl_check; ProtectionCheck runs the real one against a temporary folder and expects a refusal.
The machine-fact providers (snapshot.PROVIDERS) are replaced in every test: by default each refuses, so no test reads
Windows state; Facts supplies its own stand-ins. Only ServiceManager queries the real service manager (read-only).
"""
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import platform
import re
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from wardbook import __main__ as cli, appcontrol, codec, custody, journal, service, snapshot
from wardbook.codec import Invalid, canonical, sha
from wardbook.config import load, validate_panel
from wardbook.events import read_input, rule_result
from wardbook.job_config import plain_path
from wardbook.windows_xml import read_xml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "panel" / "tools"))
import make_snapshot_js  # noqa: E402
import snapshot_check  # noqa: E402

MARKER = "ZQX-PRIVATE-7731-MARKER"
WAIT = 15


def iso(delta_seconds=0):
    when = datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)
    return when.isoformat(timespec="microseconds").replace("+00:00", "Z")


def make_cfg(sources=("security", "sysmon", "defender", "msi"), jobs=None, delivery=None, panel=None, alerts=None,
             defender=None):
    # Mirrors config.Config: every table the loader knows is present, {} when the signed file has none.
    return SimpleNamespace(revision="a" * 64, profile="windows", channels=frozenset(sources), jobs=jobs or {},
                           delivery=delivery or {}, panel=panel or {}, alerts=alerts or {}, defender=defender or {},
                           service={"poll_seconds": 5, "sources": {s: {"epoch": s + ".1"} for s in sources}})


def offline(*args, **kw):
    raise Invalid("provider not used in this test")


OFFLINE = dict.fromkeys(("scm", "defender", "defender_preferences", "bitlocker", "bitlocker_shell", "account",
                         "membership", "ledger", "control_read", "control_observe", "receipt", "drive_devices"), offline)
OWNER = {"directory": "C:\\ProgramData\\Wardbook\\panel", "interval_seconds": 10, "owner_account": "owner"}


def settle(writer):
    """Wait for the fact reads the last cycle started (they run in their own threads)."""
    for fact in writer.facts.values():
        fact.join(WAIT)


def decode(data):
    text = data.decode("ascii")
    match = re.fullmatch(r"wardbookSnapshot\((.*)\);\n", text, re.S)
    assert match, "not a single wardbookSnapshot call"
    return json.loads(match.group(1))


def local_paths():
    """The panel folder's form is judged by the Windows rule. Elsewhere a temporary folder is below no drive root: the
    rule for this system's paths judges it, so that the rest of the writer runs there too."""
    return patch("wardbook.snapshot.plain_path",
                 lambda value, profile: plain_path(value, "windows" if os.name == "nt" else "linux"))


class Base(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.root = self.tmp / "journal"
        journal.init(self.root)
        self.out = self.tmp / "panel"
        self.out.mkdir()
        self.n = 0
        self.acl_patch = patch("wardbook.snapshot.acl_check")  # see the module docstring
        self.acl = self.acl_patch.start()
        self.addCleanup(self.acl_patch.stop)
        paths = local_paths()
        paths.start()
        self.addCleanup(paths.stop)
        providers = patch.dict(snapshot.PROVIDERS, OFFLINE)
        providers.start()
        self.addCleanup(providers.stop)
        # Failed fact reads would be journaled (panel_read_failed) by whichever cycle runs after their thread ends,
        # which would make the row and gap counts below depend on timing; ReadFailures turns it back on.
        journaled = patch.dict(snapshot.JOURNALED, clear=True)
        journaled.start()
        self.addCleanup(journaled.stop)
        self.status()

    def status(self, phase="running", age=0, components=None):
        state = self.root / "service-state"
        state.mkdir(exist_ok=True)
        default = {"security": {"state": "reading", "updated": iso(-age), "reason": None, "last_failure": None}}
        doc = {"schema": 1, "phase": phase, "pid": 4242, "started": iso(-3600), "updated": iso(-age),
               "config": "a" * 64, "components": default if components is None else components}
        (state / "status.json").write_bytes(canonical(doc))

    def event(self, cls, action, fields, *, source="sysmon", code="1", occurred=None, basis="observed", **extra):
        self.n += 1
        return {"key": sha(canonical(["snapshot-test", self.n, cls, action])), "os": "windows", "source": source,
                "epoch": "test.1", "host": None, "boot": None, "record": str(self.n), "event": code,
                "occurred": iso(-60) if occurred is None else occurred, "class": cls, "action": action,
                "basis": basis, "fields": fields, "config": "a" * 64, **extra}

    def append(self, *events):
        result = journal.append(self.root, list(events))
        self.assertEqual(0, result["rejected"])
        return result

    def writer(self, cfg=None):
        return snapshot.Writer(self.root, self.out, cfg or make_cfg())

    def write(self, writer=None, cfg=None):
        (writer or self.writer(cfg)).cycle()
        return self.read()

    def read(self):
        data = (self.out / "snapshot.js").read_bytes()
        self.assertLessEqual(len(data), snapshot.MAX_BYTES)
        self.assertEqual(data, make_snapshot_js.encode(decode(data)))
        doc = decode(data)
        snapshot_check.validate(doc)
        return doc

    def rows(self, doc, kind=None):
        return [r for r in doc["activity"]["recent"] if kind is None or r["kind"] == kind]


class Contract(Base):
    def test_empty_journal(self):
        doc = self.write()
        self.assertEqual((1, 10, 1), (doc["sequence"], doc["interval_seconds"], doc["schema"]))
        self.assertEqual([], doc["activity"]["recent"])
        self.assertEqual({"downloads": 0, "installs": 0, "executions": 0, "outbound": 0, "outbound_first_seen": 0},
                         doc["activity"]["counts"])
        self.assertEqual([{"written": doc["written"], "rows": 0}], doc["recent_writes"])
        self.assertEqual("running", doc["service"]["phase"])
        for block in (doc["integrity"]["checkpoints"], doc["alerts"]):
            self.assertEqual("not_collected", block["status"])
            self.assertTrue(block["reason"])
        for block in (doc["programs"]["app_control"], doc["programs"]["outbound"]):
            self.assertEqual(("collected", "audit" if block is doc["programs"]["outbound"] else "off", [], []),
                             (block["status"], block["mode"], block["pending"], block["allow_list"]))
        for block in (doc["service"]["scm"], doc["integrity"]["chain"], doc["protection"]["bitlocker"],
                      doc["protection"]["controls"]):
            self.assertEqual("unknown", block["status"])  # every provider refuses here; the first verify is later
            self.assertTrue(block["reason"])
        self.assertEqual({"status": "not_collected", "reason": "Owner account not configured: the signed "
                          "configuration has no [panel] owner_account."}, doc["protection"]["account"])
        self.assertEqual(("collected", "unknown", None), (doc["protection"]["defender"]["status"],
                         doc["protection"]["defender"]["realtime"], doc["protection"]["defender"]["realtime_event"]))
        lanes = {lane["source"] for lane in doc["record_strip"]["lanes"]}
        self.assertEqual({"security", "sysmon", "defender", "msi"}, lanes)
        self.assertTrue(all(lane["counts"] == [0] * 96 for lane in doc["record_strip"]["lanes"]))

    def test_fixture_journals(self):
        cfg = load(ROOT / "wardbook.toml")
        events = list(read_input(ROOT / "fixtures" / "events.jsonl", cfg))
        events += list(read_xml(ROOT / "fixtures" / "security.xml", "fixture.security.1", cfg, None, None))
        events += [r for r in map(rule_result, events) if r]
        journal.append(self.root, events)
        doc = self.write(cfg=make_cfg(sources=sorted(cfg.channels & set(snapshot.COMPONENTS))))
        kinds = {r["kind"] for r in self.rows(doc)}
        self.assertEqual({"executions", "outbound", "downloads", "installs", "protection", "gap"}, kinds)
        self.assertIn("C:\\Fixture\\hello.exe", [r.get("image") for r in self.rows(doc, "executions")])
        self.assertIn("192.0.2.42", [r.get("remote_ip") for r in self.rows(doc, "outbound")])
        # Fixture times are far older than 24 hours: nothing counts in the window, rows are still the newest.
        self.assertEqual(0, doc["activity"]["counts"]["outbound"])
        self.assertEqual("collected", doc["protection"]["defender"]["status"])

    def test_synthetic_events_of_every_class(self):
        old = iso(-3 * 86400)
        self.append(
            self.event("executions", "process_start", {"image": "C:\\A\\a.exe", "pid": 10, "parent_pid": 4}),
            self.event("connections", "permit", {"direction": "outbound", "remote_ip": "192.0.2.1", "remote_port": 443,
                                                 "protocol": "tcp", "image": "C:\\A\\a.exe", "pid": 10},
                       source="security", code="5156"),
            self.event("connections", "deny", {"direction": "outbound", "remote_ip": "2001:db8::1", "remote_port": 53,
                                               "protocol": "udp", "image": "C:\\A\\A.EXE", "pid": 10},
                       source="security", code="5157"),
            self.event("connections", "permit", {"direction": "inbound", "remote_ip": "192.0.2.9"}, source="security",
                       code="5156"),
            self.event("connections", "permit", {"direction": "outbound", "remote_ip": "192.0.2.2", "image": "C:\\B\\b.exe"},
                       source="security", code="5156", occurred=old),
            self.event("downloads", "download_completed", {"path": "C:\\D\\x.zip", "origin_host": "example.org"},
                       source="browser", code="download_completed"),
            self.event("installs", "install_success", {"package": "Pkg", "version": "1.0", "writer_sid": "S-1-5-18",
                                                       "provider_form": "classic"}, source="msi",
                       code="install_completed", basis="reported"),
            self.event("software_changes", "package_changed", {"package": "Pkg", "version": "2", "previous_version": "1",
                                                               "interval_start": iso(-7200), "scope": "s"},
                       source="inventory", code="changed", basis="inferred"),
            self.event("protection", "state_observed", {"state": "disabled", "component": "realtime"}, source="defender",
                       code="protection_state"),
            self.event("protection", "asr_blocked", {"image": "C:\\A\\a.exe"}, source="defender", code="1121"),
            self.event("health", "log_cleared", {"source": "security", "state": "degraded"}, source="security",
                       code="1102"),
            self.event("files", "file_created", {"path": "C:\\D\\f.txt"}),
            self.event("scripts", "script_block_recorded", {"script_id": "x", "part": "1", "parts": "1"},
                       source="powershell", code="4104"),
            self.event("malware", "threat_detected", {"threat_id": "1"}, source="defender", code="1116"),
            self.event("application_control", "would_block", {"path": "C:\\x.dll"}, source="codeintegrity", code="3076"),
            self.event("process_lifecycle", "process_end", {"image": "C:\\A\\a.exe", "pid": 10}),
            self.event("detections", "match", {"rule": "defender-state-v1"}, source="wardbook", code=None),
            self.event("posture", "matched", {"setting": "x"}, source="posture", code=None),
        )
        doc = self.write()
        counts = doc["activity"]["counts"]
        self.assertEqual({"downloads": 1, "installs": 1, "executions": 1, "outbound": 2, "outbound_first_seen": 1}, counts)
        self.assertEqual({"executions": 1, "outbound": 3, "downloads": 1, "installs": 1, "software_changes": 1,
                          "protection": 2, "gap": 1},
                         {k: len(self.rows(doc, k)) for k in ("executions", "outbound", "downloads", "installs",
                                                              "software_changes", "protection", "gap")})
        firsts = {r["remote_ip"]: r["first_seen"] for r in self.rows(doc, "outbound")}
        # C:\A\a.exe first, then the same program (case-insensitive path): not first seen. b.exe is first seen.
        self.assertEqual({"192.0.2.1": True, "2001:db8::1": False, "192.0.2.2": True}, firsts)
        install = self.rows(doc, "installs")[0]
        self.assertEqual(("reported", "S-1-5-18", "classic"), (install["basis"], install["writer_sid"], install["provider_form"]))
        defender = doc["protection"]["defender"]
        self.assertEqual(("disabled", "5001"), (defender["realtime"], defender["realtime_event"]["event"]))
        gap = doc["integrity"]["gaps"][-1]
        self.assertEqual(("security", "log_cleared"), (gap["source"], gap["action"]))
        self.assertEqual(gap["start"], gap["end"])
        times = [r["time"] for r in self.rows(doc)]
        self.assertEqual(sorted(times, reverse=True), times)  # newest first
        sysmon = next(lane for lane in doc["record_strip"]["lanes"] if lane["source"] == "sysmon")
        self.assertEqual(3, sum(sysmon["counts"]))  # process start, file created and process end

    def test_unhealthy_collector_and_stale_heartbeat(self):
        failure = {"reason": "OSError: subscription failed", "at": iso(-120)}
        self.status(age=3600, components={
            "security": {"state": "degraded", "updated": iso(-3600), "reason": "OSError: subscription failed",
                         "last_failure": failure},
            "sysmon": {"state": "held", "updated": "not a time", "reason": None, "last_failure": None},
            "panel": {"state": "running", "updated": iso(), "reason": None, "last_failure": None}})
        self.append(self.event("health", "collector_unavailable",
                               {"source": "security", "state": "degraded", "interval_start": iso(-120),
                                "interval_end": iso(-120), "reason": "OSError: subscription failed"},
                               source="service", code=None))
        doc = self.write()
        components = {c["name"]: c for c in doc["service"]["components"]}
        self.assertEqual({"security", "sysmon"}, set(components))  # the writer itself is not a contract component
        self.assertEqual(("degraded", "OSError: subscription failed"),
                         (components["security"]["state"], components["security"]["last_failure"]["reason"]))
        self.assertEqual(("unknown", None), (components["sysmon"]["state"], components["sysmon"]["updated"]))
        heartbeat = datetime.strptime(doc["service"]["heartbeat"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        self.assertGreater((datetime.now(timezone.utc) - heartbeat).total_seconds(), 3500)  # passed through, not refreshed
        self.assertEqual("collector_unavailable", doc["integrity"]["gaps"][-1]["action"])
        self.assertEqual("OSError: subscription failed", self.rows(doc, "gap")[0]["text"])

    def test_missing_status_is_not_written(self):
        (self.root / "service-state" / "status.json").unlink()
        with self.assertRaisesRegex(snapshot.Failed, "status file is missing"):
            self.writer().cycle()
        self.assertFalse((self.out / "snapshot.js").exists())

    def test_gap_window(self):
        self.append(
            self.event("health", "coverage", {"source": "sysmon", "state": "unavailable", "interval_start": iso(-3 * 86400),
                                              "interval_end": iso(-2 * 86400)}, source="health", code="coverage"),
            self.event("health", "coverage", {"source": "sysmon", "state": "unavailable", "interval_start": iso(-600)},
                       source="health", code="coverage"),
            {"key": sha(b"note"), "class": "health", "action": "writer_lock_recreated", "source": "journal",
             "record": "writer.lock", "occurred": None, "basis": "observed",
             "fields": {"state": "degraded", "reason": "writer.lock was missing and has been recreated"}})
        doc = self.write()
        gaps = doc["integrity"]["gaps"]
        self.assertEqual(2, len(gaps))  # the one that ended two days ago is outside the last 24 hours
        self.assertEqual((None, "sysmon"), (gaps[0]["end"], gaps[0]["source"]))  # ongoing
        self.assertEqual(("journal", "writer_lock_recreated"), (gaps[1]["source"], gaps[1]["action"]))
        self.assertIsNotNone(gaps[1]["start"])  # a point note: its ingestion time

    def test_missing_checkpoint(self):
        delivery = {"exchange": "C:\\x", "signers": "C:\\s", "interval_seconds": 900}
        self.status(components={"delivery": {"state": "degraded", "updated": iso(), "last_failure": None,
                                             "reason": "custody_unavailable: no signed receipt"}})
        doc = self.write(cfg=make_cfg(delivery=delivery))
        self.assertEqual("unknown", doc["integrity"]["checkpoints"]["status"])  # the exchange is not there
        self.assertIn("Custody receipts", doc["integrity"]["checkpoints"]["reason"])
        self.assertEqual("unknown", doc["integrity"]["chain"]["status"])
        self.assertEqual("degraded", doc["service"]["components"][0]["state"])
        self.assertIn("delivery", {lane["source"] for lane in doc["record_strip"]["lanes"]})
        self.assertNotIn(b"signed prefix verified", (self.out / "snapshot.js").read_bytes())

    def test_job_results(self):
        def job(name, run, action, fields, cls="jobs"):
            return self.event(cls, action, {"job": name, **fields}, source="scheduler", code=None, record=run)
        base = {"kind": "advisories", "scheduled_epoch": 1, "interval_seconds": 86400}
        events = [job("advisories", "r" * 64, "started", base)]
        events += [job("advisories", "r" * 64, "finding", {"package": "pkg", "version": str(i), "ecosystem": "npm",
                                                           "advisory": f"OSV-{i}"}, cls="advisories") for i in range(20)]
        events.append(job("advisories", "r" * 64, "completed", {**base, "packages_scanned": 12, "advisory_matches": 20}))
        backup = {"kind": "backup", "scheduled_epoch": 1, "interval_seconds": 86400}
        events += [job("backup", "b" * 64, "started", backup),
                   job("backup", "b" * 64, "failed", {**backup, "reason": "backup sources overlap", "state": "degraded"},
                       cls="health"),
                   job("inventory", "i" * 64, "started", {"kind": "inventory", "interval_seconds": 21600}),
                   job("files", "f" * 64, "started", {"kind": "integrity", "interval_seconds": 3600}),
                   job("posture", "p" * 64, "started", {"kind": "posture", "interval_seconds": 3600}),
                   job("posture", "p" * 64, "acknowledged", {"kind": "posture", "state": "degraded"}, cls="health")]
        self.append(*events)
        self.status(components={"scheduler": {"state": "degraded", "updated": iso(), "reason": "backup, inventory",
                                              "last_failure": None}})
        doc = self.write(cfg=make_cfg(jobs={"advisories": {}}))
        items = {i["job"]: i for i in doc["jobs"]["items"]}
        adv = items["advisories"]
        self.assertEqual(("completed", "advisories", 16), (adv["status"], adv["kind"], len(adv["findings"])))
        self.assertEqual({"id": "OSV-0", "package": "pkg 0", "severity": "unknown"}, adv["findings"][0])
        self.assertEqual("advisory matches 20, packages scanned 12", adv["summary"])
        self.assertEqual(("failed", "backup sources overlap", None),
                         (items["backup"]["status"], items["backup"]["summary"], items["backup"]["findings"]))
        self.assertEqual(("interrupted", None), (items["inventory"]["status"], items["inventory"]["finished"]))
        self.assertEqual("running", items["files"]["status"])
        self.assertEqual(("acknowledged", "other"), (items["posture"]["status"], items["posture"]["kind"]))
        self.assertEqual(86400, adv["interval_seconds"])


class AlertsBlock(Base):
    def enabled(self):
        # The default quiet start reads the journal's birth time, which Linux Python does not give: a signed date there.
        return make_cfg(alerts={"enabled": True, **({} if os.name == "nt" else {"notify_quiet_until": "2026-11-08"})})

    def evaluate(self, cfg):
        from wardbook import alerts
        return alerts.update(self.root, cfg, components={})

    def test_disabled_alerts_are_not_collected(self):
        doc = self.write()
        self.assertEqual("not_collected", doc["alerts"]["status"])
        self.assertIn("turned off", doc["alerts"]["reason"])

    def test_enabled_block_comes_from_the_evaluator_and_follows_new_records(self):
        cfg = self.enabled()
        writer = self.writer(cfg)
        doc = self.write(writer)
        self.assertEqual("unknown", doc["alerts"]["status"])  # no evaluation has completed yet
        self.assertIn("No alert rule evaluation", doc["alerts"]["reason"])
        self.append(self.event("protection", "state_observed", {"state": "disabled", "component": "realtime"},
                               source="defender", code="protection_state"),
                    self.event("protection", "config_changed", {"setting": MARKER, "exclusion": "yes"},
                               source="defender", code="config_changed"))
        self.evaluate(cfg)
        doc = self.write(writer)  # the same writer: the alert records arrive through Summary.advance
        block = doc["alerts"]
        self.assertEqual("collected", block["status"])
        self.assertEqual(["defender-off", "defender-exclusion"], [a["rule"] for a in block["open"]])
        self.assertEqual("high", block["open"][0]["severity"])  # critical is shown as the contract's high
        self.assertTrue(block["open"][0]["meaning"].startswith("Critical."))
        self.assertEqual(len(snapshot.alerts.RULES), len(block["rules"]))
        self.assertNotIn(MARKER.encode(), (self.out / "snapshot.js").read_bytes())
        self.assertEqual(block, self.write(cfg=cfg)["alerts"])  # a new writer's seed read gives the same block

    def test_failing_evaluator_is_unknown_with_the_reason(self):
        cfg = self.enabled()
        self.evaluate(cfg)
        self.status(components={"alerts": {"state": "failed", "updated": iso(), "reason": "RuntimeError: broke",
                                           "last_failure": {"reason": "RuntimeError: broke", "at": iso()}}})
        block = self.write(cfg=cfg)["alerts"]
        self.assertEqual("unknown", block["status"])
        self.assertIn("RuntimeError: broke", block["reason"])

    def test_a_defender_threat_reaches_the_snapshot_with_what_defender_did(self):
        cfg = self.enabled()
        writer = self.writer(cfg)
        path = "C:\\Users\\example\\Downloads\\tool.exe"
        base = {"threat_id": "2147735503", "threat_name": "Trojan:Win32/Sabsik.FL.A!ml", "severity_name": "Severe",
                "threat_path": "file:_" + path}
        self.append(self.event("malware", "threat_detected", base, source="defender", code="1116", basis="reported",
                               native_event_id="1116", occurred=iso(-120)),
                    self.event("malware", "threat_action_reported", {**base, "action_name": "Quarantine"},
                               source="defender", code="1117", basis="reported", native_event_id="1117",
                               occurred=iso(-60)))
        self.evaluate(cfg)
        item, = self.write(writer)["alerts"]["open"]
        d = item["defender"]
        self.assertEqual(("malware", "Trojan:Win32/Sabsik.FL.A!ml", "machine-learning", "Severe", "quarantined"),
                         (item["rule"], d["threat_name"], d["basis"], d["severity_name"], d["action"]))
        self.assertEqual([(path, "quarantined")], [(f["path"], f["action"]) for f in d["files"]])
        self.assertEqual(item, self.write(cfg=cfg)["alerts"]["open"][0])  # a new writer's seed read agrees
        # Hostile text in every new field: the snapshot stays valid and bounded (read() validates it).
        hostile = "<script>alert(1)</script>\u202e\u200b\ufeff" * 40
        self.append(self.event("malware", "threat_action_reported",
                               {"threat_id": "7", "threat_name": hostile, "severity_name": hostile,
                                "action_name": hostile, "threat_path": ";".join(["file:_C:\\" + hostile] * 12)},
                               source="defender", code="1117", basis="reported", native_event_id="1117"))
        self.evaluate(cfg)
        other = next(a for a in self.write(writer)["alerts"]["open"] if a["defender"]["threat_name"] != base["threat_name"])
        self.assertEqual(("other", "not stated", 1), (other["defender"]["action"], other["defender"]["basis"],
                                                      len(other["defender"]["files"])))

    def test_hostile_subjects_give_a_valid_snapshot(self):
        cfg = self.enabled()
        hostile = "<script>alert(1)</script></script><!--&amp;\u2028\u2029\u202e\u200b\ufeff"
        self.append(*[self.event("executions", "process_start",
                                 # One folder each: programs sharing a folder would collapse into a flood alert.
                                 {"image": "C:\\" + hostile + str(i) + "\\" + "\U0001F600" * 2000, "sha256": f"{i:064x}"})
                      for i in range(40)])
        self.evaluate(cfg)
        block = self.write(cfg=cfg)["alerts"]  # read() validates the whole snapshot with snapshot_check
        self.assertEqual(32, len(block["open"]))
        self.assertIn("Not shown: unknown-program 8.", block["reason"])


class Privacy(Base):
    def test_command_lines_scripts_and_payloads_never_reach_the_snapshot(self):
        self.append(
            self.event("executions", "process_start", {"image": "C:\\A\\a.exe", "pid": 1, "command_line": MARKER,
                                                       "parent_command_line": MARKER, "environment": MARKER},
                       payload=MARKER, raw=MARKER),
            self.event("scripts", "script_block_recorded", {"script_block": MARKER, "script_id": MARKER, "pid": 2},
                       source="powershell", code="4104"),
            self.event("connections", "permit", {"direction": "outbound", "remote_ip": "192.0.2.1", "url": MARKER,
                                                 "command_line": MARKER}, source="security", code="5156",
                       data={"CommandLine": MARKER}),
            self.event("downloads", "download_completed", {"path": "C:\\D\\x", "origin_url": MARKER,
                                                           "query": MARKER}, source="browser",
                       code="download_completed"),
            self.event("protection", "config_changed", {"setting": MARKER, "exclusion": "yes"}, source="defender",
                       code="config_changed"),
            self.event("health", "collector_unavailable", {"source": "sysmon", "state": "degraded", "env": MARKER},
                       source="service", code=None))
        cfg = load(ROOT / "wardbook.toml")
        line = {"os": "windows", "source": "sysmon", "event": "1", "epoch": "e.1", "record": "99", "time": iso(-5),
                "data": {"image": "C:\\A\\b.exe", "pid": 3, "command_line": MARKER, "CommandLine": MARKER}}
        jsonl = self.tmp / "e.jsonl"
        jsonl.write_text(json.dumps(line) + "\n", encoding="utf-8")
        journal.append(self.root, list(read_input(jsonl, cfg)))
        doc = self.write()
        # Two executions, outbound, download, Defender change and the gap: rows, with only their summary fields.
        self.assertEqual(6, len(self.rows(doc)))
        data = (self.out / "snapshot.js").read_bytes()
        self.assertNotIn(MARKER.encode(), data)
        self.assertNotIn(MARKER, json.dumps(doc, ensure_ascii=False))


class Hostile(Base):
    def test_hostile_strings_round_trip_as_data(self):
        script = "<script>alert(1)</script></script><!--&amp;\u2028\u2029\u202e\u200b\ufeff\u0001x);wardbookSnapshot({"
        long_image = "C:\\" + script + "\U0001F600" * 400
        self.append(
            self.event("executions", "process_start", {"image": long_image, "pid": 7}),
            self.event("installs", "install_success", {"package": "P\x00" + "\u202e" * 300, "version": "v" * 200},
                       source="msi", code="install_completed", basis="reported"),
            self.event("connections", "permit", {"direction": "outbound", "remote_ip": "192.0.2.1<", "image": "x"},
                       source="security", code="5156"))
        doc = self.write()
        data = (self.out / "snapshot.js").read_bytes()
        for raw in (b"<", b">", b"&", "\u2028".encode(), "\u2029".encode()):
            self.assertNotIn(raw, data)
        self.assertEqual(1, data.count(b"wardbookSnapshot(") - data.count(b"x);wardbookSnapshot({"))
        image = self.rows(doc, "executions")[0]["image"]
        self.assertEqual(long_image[:300], image)  # cut to 300 code points, otherwise unchanged
        install = self.rows(doc, "installs")[0]
        self.assertEqual(("P" + "\u202e" * 159, "v" * 80), (install["package"], install["version"]))  # NUL removed
        self.assertEqual([], self.rows(doc, "outbound"))  # an address outside the contract's form is not a row
        self.assertEqual(1, snapshot.Summary.seed(self.root).skipped)


class Caps(Base):
    def test_flood_of_events_keeps_lists_and_size_within_the_contract(self):
        now = datetime.now(timezone.utc)
        events = [self.event("executions", "process_start", {"image": f"C:\\p\\{i}.exe", "pid": i},
                             occurred=(now - timedelta(seconds=50000 - i)).isoformat())
                  for i in range(49700)]
        big = "\U0001F600" * 300  # 300 code points, 3,600 bytes once escaped
        events += [self.event("health", "collector_unavailable", {"source": "sysmon", "state": "degraded",
                                                                  "reason": "r" * 500}, source="service", code=None,
                              occurred=(now - timedelta(seconds=400 - i)).isoformat()) for i in range(100)]
        events += [self.event("connections", "permit", {"direction": "outbound", "remote_ip": "192.0.2.7", "pid": i,
                                                        "image": big[:-3] + f"{i:03}"}, source="security", code="5156",
                              occurred=(now - timedelta(seconds=300 - i)).isoformat()) for i in range(200)]
        self.append(*events)
        doc = self.write()
        data = (self.out / "snapshot.js").read_bytes()
        self.assertLessEqual(len(data), snapshot.MAX_BYTES)
        recent, omitted = doc["activity"]["recent"], doc["activity"]["omitted"]
        self.assertGreater(omitted, 0)
        self.assertEqual(100, len(recent) + omitted)
        self.assertTrue(recent[0]["image"].endswith("199"))  # newest kept, oldest dropped
        self.assertEqual(64, len(doc["integrity"]["gaps"]))
        self.assertEqual(400, len(doc["integrity"]["gaps"][-1]["reason"]))
        self.assertEqual({"downloads": 0, "installs": 0, "executions": 49700, "outbound": 200, "outbound_first_seen": 200},
                         doc["activity"]["counts"])
        self.assertEqual(50000, doc["recent_writes"][-1]["rows"])

    def test_remainder_over_the_budget_is_not_written(self):
        # The contract's only remedy is dropping activity rows; 64 maximal astral gap reasons alone exceed the budget.
        self.write()
        before = (self.out / "snapshot.js").read_bytes()
        self.append(*[self.event("health", "collector_unavailable", {"source": "sysmon", "state": "degraded",
                                                                     "reason": "\U0001F600" * 400}, source="service",
                                 code=None) for _ in range(64)])
        with self.assertRaisesRegex(snapshot.Failed, "without activity rows") as caught:
            self.writer().cycle()
        self.assertEqual("build", caught.exception.kind)
        self.assertEqual(before, (self.out / "snapshot.js").read_bytes())


class Sequence(Base):
    def test_sequence_and_recent_writes_survive_a_restart(self):
        writer = self.writer()
        for expected in (1, 2, 3):
            self.assertEqual(expected, self.write(writer)["sequence"])
        self.append(self.event("executions", "process_start", {"image": "C:\\a.exe"}),
                    self.event("executions", "process_start", {"image": "C:\\b.exe"}))
        doc = self.write()  # a new writer: a restarted service
        self.assertEqual(4, doc["sequence"])
        self.assertEqual([0, 0, 0, 2], [w["rows"] for w in doc["recent_writes"]])
        (self.root / "service-state" / snapshot.STATE).unlink()  # state lost: the file in the folder still counts
        self.assertEqual(5, self.write()["sequence"])
        (self.root / "service-state" / snapshot.STATE).unlink()
        (self.out / "snapshot.js").write_bytes(b"garbage")
        with self.assertRaisesRegex(snapshot.Failed, "refusing to restart the sequence"):
            self.writer().cycle()
        self.assertEqual(b"garbage", (self.out / "snapshot.js").read_bytes())

    def test_recent_writes_are_capped(self):
        writer = self.writer()
        for _ in range(35):
            writer.cycle()
        doc = self.read()
        self.assertEqual((35, 30), (doc["sequence"], len(doc["recent_writes"])))

    def test_replace_failure_keeps_the_previous_file_and_retries(self):
        writer = self.writer()
        self.write(writer)
        before = (self.out / "snapshot.js").read_bytes()
        real = os.replace

        def locked(src, dst):
            if Path(dst).name == "snapshot.js":
                raise PermissionError(13, "The process cannot access the file because it is being used")
            return real(src, dst)
        self.append(self.event("executions", "process_start", {"image": "C:\\a.exe"}))
        with patch.object(snapshot.os, "replace", locked):
            for count in (1, 2):
                with self.assertRaisesRegex(snapshot.Failed, f"retried next cycle \\({count} in a row\\)") as caught:
                    writer.cycle()
                self.assertEqual("replace", caught.exception.kind)
        self.assertEqual(before, (self.out / "snapshot.js").read_bytes())
        self.assertEqual(["notices.json", "snapshot.js"], sorted(p.name for p in self.out.iterdir()))  # no temporary file left
        doc = self.write(writer)
        self.assertEqual(2, doc["sequence"])  # +1 per successful write; failed attempts are not writes
        self.assertEqual([0, 1], [w["rows"] for w in doc["recent_writes"]])

    def in_use_stubs(self, replace_failures, unlink_failures=()):
        """os.replace of snapshot.js raising replace_failures in turn (then the real replace), os.unlink of the
        temporary file raising unlink_failures in turn, and codec's sleeps recorded instead of slept."""
        real_replace, real_unlink = os.replace, os.unlink
        replace_errors, unlink_errors = list(replace_failures), list(unlink_failures)
        calls = {"replace": 0, "unlink": 0, "slept": []}

        def replace(src, dst):
            if Path(dst).name == "snapshot.js":
                calls["replace"] += 1
                if replace_errors:
                    raise replace_errors.pop(0)
            return real_replace(src, dst)

        def unlink(path):
            if Path(path).name.startswith(".snapshot-"):
                calls["unlink"] += 1
                if unlink_errors:
                    raise unlink_errors.pop(0)
            return real_unlink(path)
        for p in (patch.object(snapshot.os, "replace", replace), patch.object(snapshot.os, "unlink", unlink),
                  patch.object(codec, "time", SimpleNamespace(sleep=calls["slept"].append))):
            p.start()
            self.addCleanup(p.stop)
        return calls

    @unittest.skipUnless(os.name == "nt", "winerror codes are Windows-only")
    def test_replace_refused_once_as_in_use_is_retried_within_the_cycle(self):
        writer = self.writer()
        self.write(writer)
        calls = self.in_use_stubs([PermissionError(None, "being used by another process", None, 32)])
        doc = self.write(writer)
        self.assertEqual(2, doc["sequence"])
        self.assertEqual((2, [codec.IN_USE_DELAYS[0]]), (calls["replace"], calls["slept"]))
        self.assertEqual(0, writer.replace_failures)
        self.assertEqual(["notices.json", "snapshot.js"], sorted(p.name for p in self.out.iterdir()))

    @unittest.skipUnless(os.name == "nt", "winerror codes are Windows-only")
    def test_replace_refused_throughout_the_retry_skips_the_cycle_and_cleans_up(self):
        writer = self.writer()
        self.write(writer)
        before = (self.out / "snapshot.js").read_bytes()
        attempts = len(codec.IN_USE_DELAYS) + 1
        calls = self.in_use_stubs([PermissionError(None, "Access is denied", None, 5)] * attempts,
                                  [PermissionError(None, "being used by another process", None, 32)])
        with self.assertRaisesRegex(snapshot.Failed, r"Access is denied.*retried next cycle \(1 in a row\)") as caught:
            writer.cycle()
        self.assertEqual("replace", caught.exception.kind)
        self.assertEqual((attempts, 2), (calls["replace"], calls["unlink"]))  # bounded; the temp removal retried
        self.assertEqual([*codec.IN_USE_DELAYS, codec.IN_USE_DELAYS[0]], calls["slept"])
        self.assertLess(sum(codec.IN_USE_DELAYS), 0.5)
        self.assertEqual(before, (self.out / "snapshot.js").read_bytes())
        self.assertEqual(["notices.json", "snapshot.js"], sorted(p.name for p in self.out.iterdir()))  # no temporary file left
        self.assertEqual(2, self.write(writer)["sequence"])  # the next cycle writes

    @unittest.skipUnless(os.name == "nt", "winerror codes are Windows-only")
    def test_unrelated_replace_errors_are_not_retried(self):
        writer = self.writer()
        self.write(writer)
        before = (self.out / "snapshot.js").read_bytes()
        for error, raised in ((OSError(None, "There is not enough space on the disk", None, 112), OSError),
                              (PermissionError(None, "A required privilege is not held", None, 1314), snapshot.Failed)):
            with self.subTest(error=error):
                calls = self.in_use_stubs([error])
                with self.assertRaises(raised) as caught:
                    writer.cycle()
                self.assertIs(error, caught.exception if raised is OSError else caught.exception.__cause__)
                self.assertEqual((1, []), (calls["replace"], calls["slept"]))
                self.assertEqual(before, (self.out / "snapshot.js").read_bytes())
                self.assertEqual(["notices.json", "snapshot.js"], sorted(p.name for p in self.out.iterdir()))

    @unittest.skipUnless(os.name == "nt", "Windows refuses to replace a file that is open")
    def test_reader_holding_the_file_delays_the_write_by_a_cycle_only(self):
        writer = self.writer()
        self.write(writer)
        with (self.out / "snapshot.js").open("rb"):  # a reader without delete sharing, for longer than the retry
            with self.assertRaisesRegex(snapshot.Failed, r"WinError 5") as caught:
                writer.cycle()
        self.assertEqual("replace", caught.exception.kind)
        self.assertEqual(["notices.json", "snapshot.js"], sorted(p.name for p in self.out.iterdir()))
        self.assertEqual(2, self.write(writer)["sequence"])


class Notices(Base):
    """notices.json (wardbook.notices): written by write_atomic under its own name, after snapshot.js, and a failed
    write journaled once until a write succeeds again (plan 6.2)."""

    def feed(self):
        return json.loads((self.out / "notices.json").read_bytes())

    def notes(self):
        return [r["evidence"]["fields"] for r in journal.inspect(self.root, include_events=True).events
                if r["evidence"]["action"] == "notices_write_failed"]

    def refuse(self, refused):
        real = os.replace

        def replace(src, dst):
            if Path(dst).name == "notices.json" and refused["now"]:
                # as Windows raises it: the file name is the random temporary file, a new one every attempt
                raise PermissionError(13, "The process cannot access the file because it is being used", str(src),
                                      32)
            return real(src, dst)
        p = patch.object(snapshot.os, "replace", replace)
        p.start()
        self.addCleanup(p.stop)

    def test_write_atomic_with_both_names(self):
        seen = []
        real = os.replace

        def replace(src, dst):
            seen.append((Path(src).name, Path(dst).name))
            return real(src, dst)
        with patch.object(snapshot.os, "replace", replace):
            snapshot.write_atomic(self.out, b"one")
            snapshot.write_atomic(self.out, b"two", "notices.json")
        self.assertEqual(["snapshot.js", "notices.json"], [d for _, d in seen])
        self.assertTrue(seen[0][0].startswith(".snapshot-") and seen[0][0].endswith(".tmp"))
        self.assertTrue(seen[1][0].startswith(".notices-") and seen[1][0].endswith(".tmp"))
        self.assertEqual((b"one", b"two"), ((self.out / "snapshot.js").read_bytes(),
                                            (self.out / "notices.json").read_bytes()))

    def test_a_failed_replace_leaves_no_partial_file(self):
        (self.out / "notices.json").write_bytes(b"previous")

        def broken(src, dst):
            self.assertEqual(b"x" * 100000, Path(src).read_bytes())  # complete before the replace
            raise OSError(28, "There is not enough space on the disk")
        with patch.object(snapshot.os, "replace", broken), self.assertRaises(OSError):
            snapshot.write_atomic(self.out, b"x" * 100000, "notices.json")
        self.assertEqual(["notices.json"], sorted(p.name for p in self.out.iterdir()))
        self.assertEqual(b"previous", (self.out / "notices.json").read_bytes())

    def test_the_cycle_writes_the_feed_after_the_snapshot(self):
        writer = self.writer()
        doc = self.write(writer)
        feed = self.feed()
        self.assertEqual(("wardbook-notice-v1", doc["sequence"], doc["written"], doc["service"]["heartbeat"]),
                         (feed["type"], feed["seq"], feed["written"], feed["heartbeat"]))
        self.assertEqual(("not_collected", [], None, None), (feed["alerts"], feed["open"], feed["counts"],
                                                             feed["quiet_until"]))
        st = journal.inspect(self.root)
        self.assertEqual({"sequence": st.sequence, "digest": st.digest.hex()}, feed["journal_tip"])

    def test_a_failing_feed_write_leaves_the_snapshot_written_and_is_journaled_once(self):
        clock = [time.time()]
        writer = snapshot.Writer(self.root, self.out, make_cfg(), clock=lambda: clock[0])
        refused = {"now": True}
        self.refuse(refused)
        for n in range(1, 4):
            self.assertEqual(n, self.write(writer)["sequence"])  # snapshot.js is written every cycle
            clock[0] += 10
        self.assertFalse((self.out / "notices.json").exists())
        notes = self.notes()
        self.assertEqual(1, len(notes))
        self.assertEqual(("panel", "degraded"), (notes[0]["source"], notes[0]["state"]))
        self.assertRegex(notes[0]["reason"], r"^notices: notices\.json could not be written "
                                             r"\(PermissionError: .*\); the previous file stays")
        self.assertEqual(["snapshot.js"], sorted(p.name for p in self.out.iterdir()))  # no temporary file left
        refused["now"] = False
        self.write(writer)
        self.assertEqual(4, self.feed()["seq"])
        refused["now"] = True
        for _ in range(3):
            clock[0] += 61  # due again by age, so each cycle tries and fails
            self.write(writer)
        self.assertEqual(2, len(self.notes()))  # once more after the success in between
        self.assertEqual(4, self.feed()["seq"])  # the previous feed stays

    @unittest.skipUnless(os.name == "nt", "[alerts] is a Windows profile table; Linux Python gives no birth time")
    def test_a_changed_reason_is_a_new_episode_and_journaled_again(self):
        clock = [time.time()]
        writer = snapshot.Writer(self.root, self.out, make_cfg(alerts={"enabled": True}), clock=lambda: clock[0])
        refused = {"now": True}
        self.refuse(refused)
        self.write(writer)
        self.write(writer)
        self.assertEqual(1, len(self.notes()))
        # the reason changes while the write still fails: a missing identity.json now stops the feed first
        quiet = "notices: notices.json not written: quiet_until could not read the journal creation time (FileNotFoundError:"
        real = os.stat

        def stat(path, *args, **kw):
            if Path(path).name == "identity.json" and refused["now"]:
                raise FileNotFoundError(2, "The system cannot find the file specified")
            return real(path, *args, **kw)
        with patch.object(snapshot.os, "stat", stat):
            self.write(writer)
            self.write(writer)
        notes = self.notes()
        self.assertEqual(2, len(notes))  # once for the first reason, once for the changed one
        self.assertTrue(notes[-1]["reason"].startswith(quiet), notes[-1])
        self.assertFalse(notes[0]["reason"].startswith("notices.json not written"))
        refused["now"] = False
        clock[0] += 61  # due by age
        self.write(writer)  # succeeds
        self.assertTrue((self.out / "notices.json").exists())
        refused["now"] = True
        clock[0] += 61
        self.write(writer)  # fails again, a new episode of the first reason
        self.assertEqual(3, len(self.notes()))

    def test_a_held_file_is_one_episode_though_each_attempt_names_another_temporary_file(self):
        """The reviewer's probe: the reason text of a refused replace changes every attempt (the temporary name);
        the episode key does not."""
        (self.out / "notices.json").mkdir()  # a folder where the file should be: every replace is refused
        texts, keys = [], []
        for _ in range(3):
            with self.assertRaises(OSError) as caught:
                snapshot.write_atomic(self.out, b"{}", "notices.json")
            texts.append(snapshot.why(caught.exception))
            keys.append(snapshot.failure_key(caught.exception))
        self.assertEqual(3, len(set(texts)))  # the display text names each temporary file
        self.assertEqual(1, len(set(keys)))
        self.assertFalse(any(".tmp" in str(part) for part in keys[0]))

    def test_a_held_file_is_journaled_once_over_many_cycles(self):
        clock = [time.time()]
        writer = snapshot.Writer(self.root, self.out, make_cfg(), clock=lambda: clock[0])
        self.refuse({"now": True})
        for _ in range(4):
            self.write(writer)
            clock[0] += 61
        notes = self.notes()
        self.assertEqual(1, len(notes))
        self.assertRegex(notes[0]["reason"], r"\(PermissionError: .*\(\.notices-.*\.tmp\)\)")  # text kept for display

    def test_the_note_is_shown_among_the_panel_gaps(self):
        writer = self.writer()
        self.refuse({"now": True})
        self.write(writer)
        gaps = self.write(writer)["integrity"]["gaps"]  # the next snapshot has read the note
        self.assertTrue(any("notices.json could not be written" in json.dumps(g) for g in gaps), gaps)
        self.assertEqual(1, len(self.notes()))


class FullRead(Base):
    def test_cycles_after_the_first_do_not_read_the_whole_journal(self):
        calls = []
        real = journal.inspect

        def counting(root, **kw):
            if kw.get("include_events"):
                calls.append(root)
            return real(root, **kw)
        writer = self.writer()
        with patch.object(journal, "inspect", counting):
            writer.cycle()
            for i in range(2):
                self.append(self.event("executions", "process_start", {"image": f"C:\\{i}.exe"}))
                writer.cycle()
                doc = self.read()
                self.assertEqual(f"C:\\{i}.exe", self.rows(doc)[0]["image"])
                self.assertEqual(i + 1, doc["activity"]["counts"]["executions"])
        self.assertEqual(1, len(calls))


POLICY = "{862ED6E9-3F81-4CCA-8100-5F6D707E4821}"  # wardbook's App Control audit policy
APP = "\\device\\harddiskvolume3\\users\\owner\\appdata\\local\\app\\app.exe"
TOOL = "\\Device\\HarddiskVolume3\\Users\\owner\\Downloads\\tool.exe"


class Programs(Base):
    """programs.outbound and programs.app_control from the two learners, fed by the writer's own journal read."""

    def ingest(self, *rows):
        """Exported events as `wardbook ingest` reads them (JSONL, mapped field names), appended to the journal."""
        path = self.tmp / f"export-{self.n}.jsonl"
        lines = []
        for source, code, data in rows:
            self.n += 1
            lines.append(json.dumps({"os": "windows", "source": source, "event": code, "epoch": source + ".1",
                                     "record": str(self.n), "time": iso(-120 + self.n % 60), "data": data}))
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.append(*read_input(path, load(ROOT / "wardbook.toml")))

    def connection(self, image=APP, ip="192.0.2.10", port=443, pid=10):
        return ("security", "5156", {"direction": "outbound", "remote_ip": ip, "remote_port": port, "protocol": "tcp",
                                     "image": image, "pid": pid})

    def would_block(self, path=TOOL, activity=1, sha="ab" * 32):
        data = {"path": path, "policy_id": POLICY, "activity_id": f"00000000-0000-4000-8000-{activity:012d}"}
        return ("codeintegrity", "3076", {**data, "sha256": sha} if sha else data)

    def unsigned(self, activity=1):
        return ("codeintegrity", "3089", {"activity_id": f"00000000-0000-4000-8000-{activity:012d}",
                                          "signature_count": "0"})

    def loaded(self):
        return ("codeintegrity", "3099", {"policy_id": POLICY})

    def test_both_blocks_come_from_the_learners_and_pass_the_contract(self):
        self.ingest(self.loaded(), self.would_block(), self.unsigned(), self.connection(),
                    self.connection(ip="192.0.2.11"), self.connection(port=53, ip="192.0.2.53"))
        doc = self.write()
        out, app = doc["programs"]["outbound"], doc["programs"]["app_control"]
        self.assertEqual(("collected", "audit", None), (out["status"], out["mode"], out["applied"]))
        self.assertEqual({("192.0.2.10", 443), ("192.0.2.11", 443), ("192.0.2.53", 53)},
                         {(p["remote_ip"], p["remote_port"]) for p in out["pending"]})
        row = out["pending"][0]
        self.assertEqual(("app.exe", APP, "needs_review", "exact"), (row["program"], row["path"], row["status"],
                                                                     row["destination_kind"]))
        self.assertIn("unresolved", row["flags"])  # no process record ties the volume to a drive letter
        self.assertEqual(("collected", "audit", 1), (app["status"], app["mode"], len(app["pending"])))
        self.assertIn("inferred from the last load event", app["mode_note"])
        tool = app["pending"][0]
        self.assertEqual(("tool.exe", TOOL, "not_signed", "ab" * 32, "hash"),
                         (tool["program"], tool["path"], tool["signer_status"], tool["hash"], tool["proposal"]))
        self.assertIn("user_writable", tool["flags"])
        (rule,) = app["allow_list"]
        self.assertEqual(("hash", TOOL, None), (rule["rule"], rule["path"], rule["approval"]))

    def test_a_failing_learner_is_unknown_with_the_reason_journaled_once_and_the_rest_is_written(self):
        real = snapshot.outbound.Learner.add

        def add(learner, record):
            if record["evidence"]["fields"].get("remote_ip") == "192.0.2.99":
                raise RuntimeError("learner broke")
            return real(learner, record)
        self.ingest(self.loaded(), self.would_block(), self.connection())
        writer = self.writer()
        with patch.object(snapshot.outbound.Learner, "add", add):
            self.assertEqual("collected", self.write(writer)["programs"]["outbound"]["status"])
            self.ingest(self.connection(ip="192.0.2.99"), self.connection(ip="192.0.2.98"))
            for sequence in (2, 3, 4):
                doc = self.write(writer)
                self.assertEqual(sequence, doc["sequence"])  # every cycle still writes
                block = doc["programs"]["outbound"]
                self.assertEqual("unknown", block["status"])
                self.assertIn("RuntimeError: learner broke", block["reason"])
                self.assertIn("rebuilt with the next full journal read", block["reason"])
                self.assertEqual("collected", doc["programs"]["app_control"]["status"])
                self.assertEqual(3, doc["activity"]["counts"]["outbound"])  # the summaries kept folding
        notes = [r["evidence"] for r in journal.inspect(self.root, include_events=True).events
                 if r["evidence"]["action"] == "panel_block_unavailable"]
        self.assertEqual(1, len(notes))
        self.assertIn("programs.outbound: The outbound allow-list learner failed", notes[0]["fields"]["reason"])
        self.assertIn("panel_block_unavailable", [g["action"] for g in doc["integrity"]["gaps"]])
        self.assertEqual("collected", self.write()["programs"]["outbound"]["status"])  # a new writer's read rebuilds it

    def test_a_block_that_cannot_be_built_or_a_learner_that_cannot_start_is_unknown(self):
        self.ingest(self.loaded(), self.would_block(), self.connection())
        writer = self.writer()
        with patch.object(snapshot.appcontrol, "programs_app_control", side_effect=KeyError("pending")):
            doc = self.write(writer)
        self.assertEqual("unknown", doc["programs"]["app_control"]["status"])
        self.assertIn("could not build its block", doc["programs"]["app_control"]["reason"])
        self.assertEqual("collected", doc["programs"]["outbound"]["status"])
        self.assertEqual("collected", self.write(writer)["programs"]["app_control"]["status"])  # the learner was kept
        with patch.dict(snapshot.PROVIDERS, {"system_volume": lambda: (_ for _ in ()).throw(OSError(5, "Access is denied"))}):
            writer = self.writer()
            doc = self.write(writer)
        self.assertIn("could not start: OSError: Access is denied", doc["programs"]["app_control"]["reason"])
        # The outbound learner keeps its table without the system drive: nothing judged, nothing proposed, and said.
        self.assertEqual("collected", doc["programs"]["outbound"]["status"])
        self.assertTrue(doc["programs"]["outbound"]["mode_note"].startswith(
            "System drive unknown: no folder is judged, nothing proposed."))
        learner = writer.summary.learners["outbound"]
        self.assertEqual((None, "OSError: Access is denied"), (learner.system, learner.system_problem))
        notes = [r["evidence"]["fields"]["reason"] for r in journal.inspect(self.root, include_events=True).events
                 if r["evidence"]["action"] == "panel_block_unavailable"]
        self.assertEqual(2, len(notes))

    def test_the_system_volume_comes_from_the_os(self):
        volume = snapshot.system_volume()
        if os.name == "nt":
            self.assertEqual(os.environ["SystemRoot"][:2].upper(), volume.upper())
        else:
            self.assertIsNone(volume)
        seen = []
        with patch.dict(snapshot.PROVIDERS, {"system_volume": lambda: seen.append(1) or "C:"}):
            writer = self.writer()
            for _ in range(3):
                writer.cycle()
        self.assertEqual([1], seen)  # read once per full read, for both learners
        self.assertEqual("c:", writer.summary.learners["app_control"].system_volume)
        self.assertEqual("C", writer.summary.learners["outbound"].system)

    def test_the_drive_devices_reach_both_learners_and_a_refusal_is_stated(self):
        devices, reads = appcontrol.Drives({"c:": "\\device\\harddiskvolume3"}, ["E:"]), []
        with patch.dict(snapshot.PROVIDERS, {"system_volume": lambda: "C:",
                                             "drive_devices": lambda: reads.append(1) or devices}):
            writer = self.writer()
            writer.cycle()
        learner = writer.summary.learners["app_control"]
        self.assertEqual((devices, None), (learner.devices, learner.unrecognised))
        out = writer.summary.learners["outbound"]
        self.assertEqual(({3: "C"}, None, ["E:"]), (out.drives, out.drives_problem, out.letters_not_read))
        self.assertEqual([1], reads)
        with patch.dict(snapshot.PROVIDERS, {"system_volume": lambda: "C:"}):  # drive_devices refuses (OFFLINE)
            writer = self.writer()
            writer.cycle()
        learner = writer.summary.learners["app_control"]
        self.assertIsNone(learner.devices)
        self.assertIn("system folders could not be recognised", learner.unrecognised)
        self.assertIn("provider not used in this test", learner.unrecognised)
        self.assertIsNone(writer.summary.learners["outbound"].drives)
        self.assertIn("provider not used in this test", writer.summary.learners["outbound"].drives_problem)


    def test_second_and_third_cycles_do_no_full_read_and_the_learners_follow_new_segments(self):
        calls = []
        real = journal.inspect

        def counting(root, **kw):
            if kw.get("include_events"):
                calls.append(root)
            return real(root, **kw)
        refuse = lambda *a, **kw: (_ for _ in ()).throw(AssertionError("a learner must not read the journal itself"))
        writer = self.writer()
        with patch.object(journal, "inspect", counting), patch.object(snapshot.outbound.Learner, "seed", refuse), \
                patch.object(snapshot.appcontrol.Learner, "seed", refuse):
            writer.cycle()
            for i in (1, 2):
                self.ingest(self.connection(ip=f"192.0.2.{i}"), self.would_block(f"C:\\Users\\owner\\t{i}.exe", i))
                writer.cycle()
                doc = self.read()
                self.assertEqual(i, len(doc["programs"]["outbound"]["pending"]))
                self.assertEqual(i, len(doc["programs"]["app_control"]["pending"]))
        self.assertEqual(1, len(calls))

    def test_a_slow_block_is_rebuilt_at_most_once_a_minute(self):
        clock = [time.time()]
        writer = snapshot.Writer(self.root, self.out, make_cfg(), clock=lambda: clock[0])
        self.ingest(self.connection())
        self.assertEqual(1, len(self.write(writer)["programs"]["outbound"]["pending"]))
        self.ingest(self.connection(ip="192.0.2.77"))
        self.assertEqual(2, len(self.write(writer)["programs"]["outbound"]["pending"]))  # new records: rebuilt
        built = datetime.fromtimestamp(int(clock[0]), timezone.utc).strftime("%H:%M:%S")
        with patch.object(snapshot, "BUILD_SECONDS", -1):  # every build counts as slow
            self.ingest(self.connection(ip="192.0.2.78"))
            clock[0] += 10
            doc = self.write(writer)
            block = doc["programs"]["outbound"]
            self.assertEqual(2, len(block["pending"]))
            # Reused under a newer `written`: the block says how old it is.
            self.assertEqual(f"As of {built} UTC.", block["reason"])
            self.assertNotEqual(doc["written"][11:19], built)
            clock[0] += 60
            block = self.write(writer)["programs"]["outbound"]
            self.assertEqual((3, None), (len(block["pending"]), block["reason"]))  # rebuilt: as fresh as `written`

    def test_bounded_keeps_the_producers_reason(self):
        big = lambda n: [{"program": f"p{i}.exe", "path": "C:\\Users\\owner\\" + "x" * 280} for i in range(n)]
        command = " List every file: wardbook appcontrol-report <journal> --config ... --all"
        for own in (None, "Partial: 9 files untracked." + command, "P" * (300 - len(command)) + command):
            with self.subTest(own=own):
                block = snapshot.bounded({"status": "collected", "reason": own, "pending": big(300), "allow_list": [],
                                          "omitted": {"pending": 0, "allow_list": 0}})
                self.assertLessEqual(len(block["reason"]), 300)
                self.assertTrue(block["reason"].startswith(own or "Left out"), block["reason"])
                self.assertGreater(block["omitted"]["pending"], 0)
                if own is None or len(own) < 200:
                    self.assertTrue(block["reason"].endswith(
                        f"Left out to keep the snapshot within its size limit: {block['omitted']['pending']} pending "
                        "and 0 allow-list entries."), block["reason"])
                else:
                    self.assertEqual(own, block["reason"])  # the appended sentence is cut first (counts in omitted)
        mid = "M" * 260
        self.assertEqual(mid + " Left out to keep the snapshot within...",
                         snapshot.reasoned("", mid, "Left out to keep the snapshot within its size limit."))
        # A lead (the as-of time) and a full reason: the reason's middle is cut, its start and command stay.
        joined = snapshot.reasoned("As of 12:00:00 UTC.", "P" * (300 - len(command)) + command, "Left out.")
        self.assertEqual(300, len(joined))
        self.assertTrue(joined.startswith("As of 12:00:00 UTC. PPP") and joined.endswith(command), joined)
        self.assertIsNone(snapshot.reasoned("", None, None))

    def test_flood_keeps_each_block_and_the_file_within_the_budget(self):
        smile = "\U0001F600" * 300  # 300 code points, 3,600 bytes once escaped
        events = []
        for i in range(300):
            events.append(self.event("connections", "permit", {
                "direction": "outbound", "remote_ip": f"192.0.2.{i % 250}", "remote_port": 443, "protocol": "tcp",
                "image": f"C:\\Users\\owner\\{i}\\{smile}.exe", "pid": i}, source="security", code="5156"))
            events.append(self.event("application_control", "would_block", {
                "path": f"C:\\Users\\owner\\{i}\\{smile}.exe", "policy_id": POLICY[1:-1].lower(), "sha256": f"{i:064x}",
                "activity_id": f"00000000-0000-4000-8000-{i:012d}"}, source="codeintegrity", code="3076"))
        self.append(*events)
        doc = self.write()
        self.assertLessEqual(len((self.out / "snapshot.js").read_bytes()), snapshot.MAX_BYTES)
        for name in ("outbound", "app_control"):
            block = doc["programs"][name]
            self.assertEqual("collected", block["status"])
            self.assertLessEqual(len(snapshot.encode(block)), snapshot.PROGRAM_BYTES + 32)
            self.assertIn("Left out to keep the snapshot within its size limit", block["reason"])
            self.assertGreater(block["omitted"]["pending"], 0)
        self.assertGreater(doc["activity"]["omitted"], 0)

    def test_hostile_strings_round_trip_as_data(self):
        hostile = "<script>alert(1)</script><!--&amp;\u2028\u2029\u202e\u200b\ufeff\x00x);wardbookSnapshot({"
        self.ingest(self.loaded(), self.would_block("C:\\Users\\owner\\" + hostile + ".exe"),
                    self.connection("C:\\Users\\owner\\" + hostile + ".exe"))
        doc = self.write()
        data = (self.out / "snapshot.js").read_bytes()
        for raw in (b"<", b">", b"&", "\u2028".encode(), "\u2029".encode(), b"\\u0000"):
            self.assertNotIn(raw, data)
        self.assertEqual(1, data.count(b"wardbookSnapshot(") - data.count(b"x);wardbookSnapshot({"))
        # Recorded salvaged (escaped, flagged); the blocks carry that recorded text unchanged, as data.
        stored = {k: r["evidence"]["fields"][k] for r in journal.inspect(self.root, include_events=True).events
                  for k in ("image", "path") if k in r["evidence"]["fields"]}
        self.assertTrue(stored["image"].startswith("C:\\\\Users\\\\owner\\\\<script>alert(1)</script><!--&amp;\\x{2028}"))
        out, app = doc["programs"]["outbound"]["pending"], doc["programs"]["app_control"]["pending"]
        self.assertEqual((stored["image"], "needs_review"), (out[0]["path"], out[0]["status"]))
        self.assertEqual(stored["path"], app[0]["path"])
        self.assertIn("escaped", app[0]["flags"])


def z(delta_seconds=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ledger_row(seq, item, action, fields, tx="tx-1", occurred=None):
    return {"seq": str(seq), "evidence": {"source": "control-helper", "record": tx, "action": action, "class": "controls",
                                          "occurred": occurred or iso(-86400 * 3), "fields": {"item": item, **fields}}}


LEDGER = [
    ledger_row(1, "asr-ransomware", "apply_intent", {"target": {"action": 1}, "restore_point": {"sequence": 41}}),
    ledger_row(2, "asr-ransomware", "apply_configured", {"readback": {"action": 1}}),
    ledger_row(3, "llmnr-off", "apply_intent", {"target": {"value": 0}, "restore_point": {"sequence": 39}}, "tx-2"),
    ledger_row(4, "llmnr-off", "apply_configured", {}, "tx-2"),
    ledger_row(5, "llmnr-off", "rollback_intent", {}, "tx-2"),
    ledger_row(6, "llmnr-off", "rollback_observation", {"matches": True}, "tx-2", iso(-86400)),
    ledger_row(7, "rdp-off", "apply_intent", {"target": {"value": 1}, "restore_point": {"sequence": 40}}, "tx-3"),
    ledger_row(8, "rdp-off", "apply_configured", {}, "tx-3"),
    {"seq": "9", "evidence": {"source": "control-receipt", "record": "x", "action": "apply_intent", "fields": {}}},
]


PANEL_CONTROLS = sorted(c for c in snapshot.win.all_controls() if c != snapshot.win.APPCONTROL)


def control_read(control, subject=None):
    if control in snapshot.win.PREFERENCES:
        return {"value": 2, "stored": True}
    if control == snapshot.win.TRUSTED_FOLDER:
        return {"folder": subject, "excluded": True}
    if control.startswith("asr-"):
        return {"action": {"asr-ransomware": 1, "asr-office-children": 6, "asr-untrusted-usb": 0}.get(control)}
    if control in snapshot.win.AUDIT:
        return {"bits": 1}
    value = {"llmnr-off": None, "uac-enable": None, "hvci-enable": 1, "lsa-protection": 2}.get(
        control, snapshot.win.REGISTRY[control][2])
    return {"value": value, "missing_keys": 0}


def control_observe(control):
    if control.startswith("asr-") or snapshot.win.defender_setting(control):
        return {"engine": "1.1", "platform": "4.18", "running_mode": "Normal", "real_time": True}
    return {"smb1-server-off": {"smb1_server_enabled": False}, "lsa-protection": {"wininit_12_since_boot": False},
            "vbs-enable": {"vbs_running": True, "memory_integrity_running": False},
            "hvci-enable": {"vbs_running": True, "memory_integrity_running": False}}.get(control, {"basis": "x"})


HEALTHY = {
    "scm": lambda: "running",
    "defender": lambda: {"realtime": True, "tamper": True, "mode": "Normal", "engine": "1.1.10000.1",
                         "platform": "4.18.10000.1", "quick_scan_end": z(-3600), "full_scan_end": None},
    "defender_preferences": lambda: {"defender_cloud_block_level": 0, "defender_cloud_membership": 2,
                                     "defender_controlled_folders": 3, "defender_network_protection": 1,
                                     "defender_pua": 2},
    "bitlocker": lambda: [{"mount": "C:", "protection": 1, "conversion": 1, "method": 6, "protectors": [1, 3, 3]},
                          {"mount": "D:", "protection": 0, "conversion": 1, "method": 7, "protectors": [2]},
                          {"mount": "", "protection": 1, "conversion": 1, "method": 6, "protectors": []}],
    "bitlocker_shell": lambda: [{"mount": "C:", "value": 1}, {"mount": "D:", "value": 2}],
    "account": lambda: {"min_password_length": 12, "lockout_threshold": 10, "lockout_seconds": 600},
    "membership": lambda name: {"is_admin": name == "owner"},
    "ledger": lambda: (snapshot.ledger_history(LEDGER), {}), "control_read": control_read, "control_observe": control_observe,
}
PS_ERROR = ("Windows provider rejected the operation or its state could not be read: Get-CimInstance : Access denied "
            f"At line:1 char:183 + ... $v=Get-CimInstance {MARKER} + CategoryInfo : PermissionDenied")


class Facts(Base):
    def facts_writer(self, providers=None, cfg=None, clock=None):
        with patch.dict(snapshot.PROVIDERS, {**HEALTHY, **(providers or {})}):
            return snapshot.Writer(self.root, self.out, cfg or make_cfg(), **({"clock": clock} if clock else {}))

    def items(self, doc):
        return {i["id"]: i for i in doc["protection"]["controls"]["items"]}

    def test_healthy_facts(self):
        self.append(self.event("executions", "process_start", {"image": "C:\\a.exe"}))
        writer = self.facts_writer(cfg=make_cfg(panel=OWNER))
        writer.prime()
        doc = self.write(writer)
        self.assertEqual(("collected", "running"), (doc["service"]["scm"]["status"], doc["service"]["scm"]["state"]))
        d = doc["protection"]["defender"]
        self.assertEqual(("enabled", None, "on", "normal", "1.1.10000.1", "4.18.10000.1", None),
                         (d["realtime"], d["realtime_event"], d["tamper"], d["mode"], d["engine"], d["platform"],
                          d["full_scan_end"]))
        self.assertIsNotNone(d["quick_scan_end"])
        self.assertIn("Read by the service at", d["reason"])
        self.assertEqual([{"mount": "C:", "protection": "on", "method": "xts_aes_128", "protectors": ["tpm", "recovery_password"],
                           "protectors_reported": True},
                          {"mount": "D:", "protection": "suspended", "method": "xts_aes_256", "protectors": ["other"],
                           "protectors_reported": True}],
                         doc["protection"]["bitlocker"]["volumes"])
        self.assertIn("Read by the service at", doc["protection"]["bitlocker"]["reason"])  # WMI answered: preferred
        account = doc["protection"]["account"]
        self.assertEqual({"status": "collected", "name": "owner", "is_admin": True, "min_password_length": 12,
                          "lockout_threshold": 10, "lockout_minutes": 10, "hello": "unknown"},
                         {k: v for k, v in account.items() if k != "reason"})
        self.assertIn("Windows Hello state is not read.", account["reason"])
        items = self.items(doc)
        self.assertEqual(set(PANEL_CONTROLS), set(items))
        self.assertEqual(("block", "block", 41, None), tuple(items["asr-ransomware"][k] for k in (
            "requested", "effective", "restore_point", "rollback_tested")))
        self.assertIn("No rollback is recorded as tested", items["asr-ransomware"]["note"])
        llmnr = items["llmnr-off"]  # rolled back: not requested any more; its rollback was observed
        self.assertEqual((None, "off", None), (llmnr["requested"], llmnr["effective"], llmnr["restore_point"]))
        self.assertIsNotNone(llmnr["rollback_tested"])
        self.assertEqual(("on", "on", 40), (items["rdp-off"]["requested"], items["rdp-off"]["effective"],
                                            items["rdp-off"]["restore_point"]))
        self.assertEqual({"asr-office-children": "warn", "asr-untrusted-usb": "off", "asr-lsass": "unknown",
                          "asr-drivers": "off", "hvci-enable": "pending", "lsa-protection": "pending", "vbs-enable": "on",
                          "smb1-server-off": "on", "uac-enable": "unknown", "audit-process-creation": "on",
                          "audit-filtering-connections": "off"},
                         {k: items[k]["effective"] for k in ("asr-office-children", "asr-untrusted-usb", "asr-lsass",
                                                             "asr-drivers", "hvci-enable", "lsa-protection", "vbs-enable",
                                                             "smb1-server-off", "uac-enable", "audit-process-creation",
                                                             "audit-filtering-connections")})
        self.assertIsNone(items["uac-enable"]["verified"])  # unknown is never shown as verified
        self.assertIsNotNone(items["rdp-off"]["verified"])
        tip = journal.inspect(self.root)
        chain = doc["integrity"]["chain"]
        self.assertEqual(("collected", "ok", tip.sequence, tip.digest.hex(), "local chain only", None),
                         (chain["status"], chain["result"], chain["sequence"], chain["digest"], chain["assurance"],
                          chain["verified_prefix"]))

    def test_defender_not_in_effect_and_newer_event(self):
        observe = lambda c: {"running_mode": "Passive Mode", "real_time": False} if c.startswith("asr-") else control_observe(c)
        writer = self.facts_writer({"control_observe": observe, "defender": lambda: {
            "realtime": None, "tamper": None, "mode": "Not running", "engine": "x.y", "platform": "", "quick_scan_end": None,
            "full_scan_end": None}})
        writer.prime()
        self.append(self.event("protection", "state_observed", {"state": "disabled", "component": "realtime"},
                               source="defender", code="protection_state"))
        doc = self.write(writer)
        d = doc["protection"]["defender"]
        self.assertEqual(("disabled", "5001", "unknown", "unknown", None, None),
                         (d["realtime"], d["realtime_event"]["event"], d["tamper"], d["mode"], d["engine"], d["platform"]))
        items = self.items(doc)
        self.assertEqual(("not_in_effect", "off"), (items["asr-ransomware"]["effective"], items["asr-untrusted-usb"]["effective"]))

    def test_unreadable_facts_are_unknown_with_the_reason_and_no_script_text(self):
        denied = lambda *a, **kw: (_ for _ in ()).throw(Invalid(PS_ERROR))
        writer = self.facts_writer(dict.fromkeys(("scm", "defender", "bitlocker", "bitlocker_shell", "account",
                                                  "membership", "ledger"), denied), cfg=make_cfg(panel=OWNER))
        writer.prime()
        doc = self.write(writer)
        p = doc["protection"]
        for block in (doc["service"]["scm"], p["bitlocker"], p["account"], p["controls"]):
            self.assertEqual("unknown", block["status"])
            self.assertIn("Access denied", block["reason"])
        self.assertIn("the summary of the control ledger could not be read", p["controls"]["reason"])
        self.assertEqual(("collected", "unknown", "unknown", None), (p["defender"]["status"], p["defender"]["tamper"],
                                                                     p["defender"]["mode"], p["defender"]["engine"]))
        self.assertNotIn(MARKER.encode(), (self.out / "snapshot.js").read_bytes())
        self.assertNotIn(b"At line", (self.out / "snapshot.js").read_bytes())

    def test_unregistered_service_and_failing_control_reads(self):
        def read(control):
            if control == "rdp-off":
                raise OSError(5, "Access is denied", "C:\\Users\\someone\\secret\\x")
            if control.startswith("audit-"):
                raise OSError(1314, "A required privilege is not held by the client")
            return control_read(control)
        writer = self.facts_writer({"scm": lambda: None, "control_read": read,
                                    "control_observe": lambda c: (_ for _ in ()).throw(Invalid("denied"))})
        writer.prime()
        doc = self.write(writer)
        self.assertEqual("not_applicable", doc["service"]["scm"]["status"])
        items = self.items(doc)
        self.assertEqual(("unknown", None), (items["rdp-off"]["effective"], items["rdp-off"]["verified"]))
        self.assertIn("Access is denied (x)", items["rdp-off"]["note"])
        self.assertNotIn(b"someone", (self.out / "snapshot.js").read_bytes())
        self.assertEqual("unknown", items["audit-process-creation"]["effective"])
        self.assertEqual("unknown", items["asr-ransomware"]["effective"])  # set to block, Defender state unreadable
        self.assertEqual("unknown", items["hvci-enable"]["effective"])
        self.assertEqual("on", items["autorun-off"]["effective"])  # needs no observation

    def test_stale_readings_turn_unknown_and_failed_control_reads_keep_their_time(self):
        clock = [time.time()]
        calls = {"fail": False}

        def flaky(value):
            def read(*a):
                if calls["fail"]:
                    raise Invalid("provider busy")
                return value(*a)
            return read
        writer = self.facts_writer({k: flaky(HEALTHY[k]) for k in ("defender", "bitlocker", "bitlocker_shell", "ledger",
                                                                   "control_read")}, clock=lambda: clock[0])
        writer.prime()
        first = self.write(writer)
        verified = self.items(first)["rdp-off"]["verified"]
        calls["fail"] = True
        clock[0] += 2000  # past every interval: each fact is read again and fails
        writer.cycle()
        settle(writer)
        doc = self.write(writer)
        p = doc["protection"]
        self.assertEqual("unknown", p["defender"]["tamper"])  # 2000 s is beyond the 15-minute limit
        self.assertEqual("collected", p["bitlocker"]["status"])  # within its hour, with the failure in the reason
        self.assertIn("A later read at", p["bitlocker"]["reason"])
        self.assertEqual(verified, self.items(doc)["rdp-off"]["verified"])  # the ledger read failed; the block is older
        clock[0] += 2000
        writer.cycle()
        settle(writer)
        doc = self.write(writer)
        self.assertEqual("unknown", doc["protection"]["bitlocker"]["status"])
        self.assertIn("too old to show", doc["protection"]["bitlocker"]["reason"])
        calls["fail"] = False
        clock[0] += 1000  # past every retry interval
        writer.cycle()
        settle(writer)
        items = self.items(self.write(writer))
        self.assertGreater(items["rdp-off"]["verified"], verified)

    def test_control_read_failure_keeps_the_last_reading(self):
        clock = [time.time()]
        fail = {"rdp-off": False}

        def read(control):
            if fail.get(control):
                raise Invalid("busy")
            return control_read(control)
        writer = self.facts_writer({"control_read": read}, clock=lambda: clock[0])
        writer.prime()
        before = self.items(self.write(writer))["rdp-off"]
        fail["rdp-off"] = True
        clock[0] += 1801
        writer.cycle()
        settle(writer)
        after = self.items(self.write(writer))["rdp-off"]
        self.assertEqual((before["effective"], before["verified"]), (after["effective"], after["verified"]))
        self.assertIn("failed: Invalid: busy. Shown: the reading from", after["note"])

    def test_the_panel_never_lists_app_control_policies_and_a_refused_read_shows_the_cause_alone(self):
        """The service is not an administrator, and CiTool refuses its policy listing to one that is not (seen on the
        test machine for an unelevated prompt). The panel's controls are the catalog, which does not hold the App
        Control audit control: the service never asks for that listing. A read that stops for want of administrator
        rights shows its cause as the reason and no advice: "run ... from an elevated prompt" is said by the commands
        an owner runs, never to a reader of the panel."""
        asked = []
        cause = snapshot.win.LISTING_NEEDS_ADMIN

        def read(control, *subject):
            asked.append(control)
            if control == "rdp-off":
                raise snapshot.win.NeedsAdministrator(cause)
            return control_read(control, *subject)
        writer = self.facts_writer({"control_read": read})
        writer.prime()
        items = self.items(self.write(writer))
        # Every row but the trusted folder, which no signed folder names here (it is not read then).
        self.assertEqual([c for c in PANEL_CONTROLS if c != snapshot.win.TRUSTED_FOLDER], sorted(set(asked)))
        self.assertNotIn(snapshot.win.APPCONTROL, asked)
        self.assertNotIn(snapshot.win.APPCONTROL, items)
        self.assertIn(snapshot.win.APPCONTROL, snapshot.win.all_controls())
        self.assertEqual(("unknown", None), (items["rdp-off"]["effective"], items["rdp-off"]["verified"]))
        self.assertRegex(items["rdp-off"]["note"], r"^The read at .+ failed: NeedsAdministrator: CiTool --list-policies needs "
                         r"administrator rights on this Windows build \(access denied\)\.( |$)")
        self.assertNotIn("elevated prompt", items["rdp-off"]["note"])

    def test_hanging_and_raising_providers_do_not_delay_the_write(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def hang():
            release.wait(WAIT)
            return HEALTHY["bitlocker"]()
        def hang_shell():
            release.wait(WAIT)
            return HEALTHY["bitlocker_shell"]()

        def hang_membership(name):
            release.wait(WAIT)
            return HEALTHY["membership"](name)
        writer = self.facts_writer({"bitlocker": hang, "bitlocker_shell": hang_shell, "membership": hang_membership,
                                    "defender": lambda: 1 / 0, "account": lambda: [][1]}, cfg=make_cfg(panel=OWNER))
        hung = {"bitlocker", "bitlocker_shell", "membership"}
        began = time.monotonic()
        writer.cycle()
        doc = self.read()
        self.assertLess(time.monotonic() - began, 5)
        self.assertEqual("unknown", doc["protection"]["bitlocker"]["status"])
        self.assertIn("has not answered yet", doc["protection"]["bitlocker"]["reason"])
        for name, fact in writer.facts.items():
            if name not in hung:
                fact.join(WAIT)
        doc = self.write(writer)
        self.assertEqual(2, doc["sequence"])
        self.assertIn("ZeroDivisionError", doc["protection"]["defender"]["reason"])
        account = doc["protection"]["account"]
        self.assertEqual("unknown", account["status"])  # policy failed, membership not answered yet
        self.assertIn("IndexError", account["reason"])
        self.assertIn("has not answered yet", account["reason"])
        release.set()
        for name in hung:
            writer.facts[name].join(WAIT)
        doc = self.write(writer)
        self.assertEqual("collected", doc["protection"]["bitlocker"]["status"])
        account = doc["protection"]["account"]
        self.assertEqual(("collected", True, None), (account["status"], account["is_admin"],
                                                     account["min_password_length"]))  # the failed policy is null
        self.assertIn("IndexError", account["reason"])

    def test_slow_schedule(self):
        clock = [time.time()]
        calls = Counter()

        def counted(name, read):
            def call(*a, **kw):
                calls[name] += 1
                return read(*a, **kw)
            return call
        providers = {name: counted(name, read) for name, read in HEALTHY.items()}
        providers["inspect"] = counted("inspect", journal.inspect)
        writer = self.facts_writer(providers, cfg=make_cfg(panel=OWNER), clock=lambda: clock[0])
        for _ in range(360):  # one hour of 10-second cycles
            writer.cycle()
            settle(writer)
            clock[0] += 10
        self.assertEqual(360, self.read()["sequence"])
        names = ("scm", "defender", "defender_preferences", "bitlocker", "bitlocker_shell", "account", "membership",
                 "ledger", "inspect")
        self.assertEqual({"scm": 60, "defender": 12, "defender_preferences": 12, "bitlocker": 4, "bitlocker_shell": 4,
                          "account": 4, "membership": 4, "ledger": 2, "inspect": 1}, {k: calls[k] for k in names})
        self.assertEqual(2 * (len(PANEL_CONTROLS) - 1), calls["control_read"])  # no trusted folder configured
        self.assertLessEqual(calls["control_observe"], 2 * 6)  # once per provider group per refresh
        clock[0] += 6 * 3600
        writer.cycle()
        settle(writer)
        self.assertEqual(2, calls["inspect"])

    def test_failed_chain_verify_is_a_collected_failure(self):
        self.append(self.event("executions", "process_start", {"image": "C:\\a.exe"}))
        writer = self.facts_writer({"inspect": lambda root, **kw: (_ for _ in ()).throw(Invalid("broken journal chain"))})
        writer.prime()
        doc = self.write(writer)
        chain = doc["integrity"]["chain"]
        tip = journal.inspect(self.root)
        self.assertEqual(("collected", "failed", tip.sequence, tip.digest.hex(), "local chain only"),
                         (chain["status"], chain["result"], chain["sequence"], chain["digest"], chain["assurance"]))
        self.assertIn("broken journal chain", chain["reason"])

    def exchange(self, receipts):
        identity = journal.identity(self.root)
        exchange = self.tmp / "exchange"
        for sub in ("incoming", "receipts"):
            (exchange / sub).mkdir(parents=True)
        (exchange / custody.MARKER).write_bytes(canonical({"protocol": 1, **identity}))
        previous = None
        for n, (sequence, digest, signed_at) in enumerate(receipts, 1):
            folder = exchange / "receipts" / f"{n:012}.receipt"
            folder.mkdir()
            raw = canonical({"type": "checkpoint-v1", **identity, "sequence": str(sequence), "digest": digest,
                             "time": signed_at, "segments": n, "previous": previous})
            (folder / "checkpoint.json").write_bytes(raw)
            previous = sha(raw)
        return exchange

    def test_receipts_and_signed_prefix(self):
        tips = []
        for i in range(2):
            self.append(self.event("executions", "process_start", {"image": f"C:\\{i}.exe"}))
            st = journal.inspect(self.root)
            tips.append((st.sequence, st.digest.hex()))
        exchange = self.exchange([(*tips[0], iso(-30 * 3600)), (*tips[1], iso(-3600))])
        checked = []

        def signed(directory, signers):
            checked.append(directory.name)
            raw = (directory / "checkpoint.json").read_bytes()
            return json.loads(raw), raw
        cfg = make_cfg(delivery={"exchange": str(exchange), "signers": str(self.tmp / "s"), "interval_seconds": 900})
        writer = self.facts_writer({"receipt": signed}, cfg=cfg)
        writer.prime()
        doc = self.write(writer)
        cp, chain = doc["integrity"]["checkpoints"], doc["integrity"]["chain"]
        self.assertEqual(("collected", 900, 1), (cp["status"], cp["expected_every_seconds"], len(cp["receipts_24h"])))
        self.assertEqual(cp["receipts_24h"][-1], cp["last_receipt"])
        self.assertEqual(("ok", "signed prefix verified", tips[1][0]),
                         (chain["result"], chain["assurance"], chain["verified_prefix"]))
        self.assertEqual(["000000000002.receipt", "000000000001.receipt"], checked)
        writer.facts["receipts"].poll(force=True)
        settle(writer)
        self.assertEqual(2, len(checked))  # each receipt's signature is checked once
        bad = exchange / "receipts" / "000000000001.receipt" / "checkpoint.json"
        bad.write_bytes(bad.read_bytes().replace(b'"segments":1', b'"segments":1 '))
        writer.facts["receipts"].poll(force=True)
        settle(writer)
        self.assertIn("succession mismatch", writer.facts["receipts"].view()[1][1])

    def test_budget_with_maximal_facts(self):
        long = "\U0001F600" * 400
        # P6b: every control with an observation at its maxima (8 counts, each split by process).
        counts = {str(3000 + i): {"count": 1000000000, "at_least": True, "lsass": 1000000000, "other_process": 1000000000,
                                  "process_not_named": 1000000000} for i in range(8)}
        ledger = [row for n, c in enumerate(PANEL_CONTROLS) for row in (
            ledger_row(3 * n + 1, c, "apply_intent", {"target": {"action": 1}, "restore_point": {"sequence": 1}}, f"t{n}"),
            ledger_row(3 * n + 2, c, "apply_configured", {}, f"t{n}"),
            ledger_row(3 * n + 3, c, "apply_observation", {"matches": True, "context": {"since": z(-60), "counts": counts}},
                       f"t{n}"))]
        writer = self.facts_writer({"ledger": lambda: (snapshot.ledger_history(ledger), {}),
                                    "control_read": lambda c, *s: (_ for _ in ()).throw(Invalid(long)),
                                    "bitlocker": lambda: [{"mount": f"{chr(67 + i)}:", "protection": 1, "conversion": 1,
                                                           "method": 6, "protectors": list(range(11))} for i in range(12)]})
        writer.prime()
        now = datetime.now(timezone.utc)
        self.append(*[self.event("executions", "process_start", {"image": "C:\\" + long[:290] + f"{i:03}"},
                                 occurred=(now - timedelta(seconds=300 - i)).isoformat()) for i in range(100)])
        doc = self.write(writer)
        self.assertGreater(doc["activity"]["omitted"], 0)
        self.assertEqual(8, len(doc["protection"]["bitlocker"]["volumes"]))
        self.assertTrue(all(len(i["note"]) <= 400 for i in doc["protection"]["controls"]["items"]))
        self.assertTrue(all(len(i["observation"]["context"]["counts"]) == 8 for i in doc["protection"]["controls"]["items"]))

    def test_judge_rules(self):
        observed = lambda c: control_observe(c)
        cases = [("asr-lsass", {"action": None}, "unknown"), ("asr-drivers", {"action": 9}, "unknown"),
                 ("lsa-protection", {"value": 1}, "pending"), ("uac-admin-consent", {"value": 1}, "on"),
                 ("uac-admin-consent", {"value": 5}, "off"), ("winhttp-wpad-off", {"value": None}, "off"),
                 ("rdp-off", {"value": None}, "unknown"), ("vbs-enable", {"value": None}, "on"),
                 ("smb1-server-off", {"value": None}, "on"), ("audit-filtering-connections", {"bits": 3}, "on"),
                 ("audit-filtering-connections", {"bits": 1}, "off"), ("rdp-off", None, "unknown")]
        for control, state, effective in cases:
            with self.subTest(control=control, state=state):
                self.assertEqual(effective, snapshot.judge(control, state, observed)[0])

    def shell_doc(self, values):
        letters = [f"{chr(67 + i)}:" for i in range(len(values))]
        writer = self.facts_writer({"bitlocker": offline, "bitlocker_shell": lambda: [
            {"mount": m, "value": v} for m, v in zip(letters, values)]})
        writer.prime()
        return self.write(writer)["protection"]["bitlocker"]

    def test_shell_bitlocker_values_map_as_windows_documents_them(self):
        expected = {1: "on", 2: "off", 3: "unknown", 4: "unknown", 5: "suspended", 6: "unknown", 7: "unknown",
                    8: "unknown", 0: "unknown", 9: "unknown", -1: "unknown", None: "unknown"}
        for value, state in expected.items():
            with self.subTest(value=value):
                block = self.shell_doc([value])  # validated against the contract by read()
                self.assertEqual(("collected", [{"mount": "C:", "protection": state, "method": "unknown",
                                                 "protectors": [], "protectors_reported": False}]),
                                 (block["status"], block["volumes"]))
                self.assertIn("System.Volume.BitLockerProtection", block["reason"])
                self.assertIn("method unknown, protectors not listed", block["reason"])
                label = snapshot.SHELL_LABELS.get(value, "undocumented")
                if state == "unknown":
                    self.assertIn("Not mapped: C: " + ("no value" if value is None else f"{value} ({label})"),
                                  block["reason"])
                else:
                    self.assertNotIn("Not mapped", block["reason"])

    def test_shell_bitlocker_reason_stays_within_the_contract(self):
        block = self.shell_doc([3, 4, 6, 7, 8, None, 9, 1, 2, 5])
        self.assertEqual(["C:", "D:", "E:", "F:", "G:", "H:", "I:", "J:"], [v["mount"] for v in block["volumes"]])
        self.assertLessEqual(len(block["reason"]), 300)

    def test_bitlocker_unknown_only_when_neither_read_answers(self):
        writer = self.facts_writer({"bitlocker": lambda: (_ for _ in ()).throw(Invalid("Access denied")),
                                    "bitlocker_shell": lambda: (_ for _ in ()).throw(OSError(5, "Access is denied"))})
        writer.prime()
        block = self.write(writer)["protection"]["bitlocker"]
        self.assertEqual("unknown", block["status"])
        self.assertIn("System.Volume.BitLockerProtection) could not be read at", block["reason"])
        self.assertIn("OSError: Access is denied", block["reason"])
        self.assertIn("Win32_EncryptableVolume (administrators only) could not be read", block["reason"])

    def test_a_refused_wmi_read_is_retried_hourly_and_the_shell_fills_the_block(self):
        clock = [time.time()]
        calls = Counter()

        def refused():
            calls["bitlocker"] += 1
            raise Invalid("Get-CimInstance : Access denied")
        writer = self.facts_writer({"bitlocker": refused}, clock=lambda: clock[0])
        for _ in range(360):
            writer.cycle()
            settle(writer)
            clock[0] += 10
        self.assertEqual(1, calls["bitlocker"])  # one PowerShell child an hour at most when refused
        block = self.read()["protection"]["bitlocker"]
        self.assertEqual(("collected", ["on", "off"]), (block["status"], [v["protection"] for v in block["volumes"]]))

    def test_account_facts(self):
        cases = [
            ({"min_password_length": 0, "lockout_threshold": 0, "lockout_seconds": 1800}, {"is_admin": False},
             {"is_admin": False, "min_password_length": 0, "lockout_threshold": 0, "lockout_minutes": 30}, None),
            ({"min_password_length": 14, "lockout_threshold": 5, "lockout_seconds": None}, {"is_admin": True},
             {"is_admin": True, "min_password_length": 14, "lockout_threshold": 5, "lockout_minutes": None},
             "stays locked until an administrator unlocks it"),
            ({"min_password_length": 300, "lockout_threshold": 1000, "lockout_seconds": 99999 * 60 + 60},
             {"is_admin": "yes"},
             {"is_admin": None, "min_password_length": None, "lockout_threshold": None, "lockout_minutes": None}, None),
        ]
        for policy, member, fields, note in cases:
            with self.subTest(policy=policy, member=member):
                writer = self.facts_writer({"account": lambda p=policy: p, "membership": lambda name, m=member: m},
                                           cfg=make_cfg(panel=OWNER))
                writer.prime()
                block = self.write(writer)["protection"]["account"]
                self.assertEqual({"status": "collected", "name": "owner", "hello": "unknown", **fields},
                                 {k: v for k, v in block.items() if k != "reason"})
                self.assertIn("Membership read by the service at", block["reason"])
                self.assertIn("Policy read by the service at", block["reason"])
                if note:
                    self.assertIn(note, block["reason"])

    def test_account_reads_name_the_configured_owner_and_fail_soft(self):
        asked = []
        writer = self.facts_writer({"membership": lambda name: asked.append(name) or (_ for _ in ()).throw(
            Invalid("the owner account named in the signed configuration does not exist on this PC"))},
            cfg=make_cfg(panel=OWNER))
        writer.prime()
        block = self.write(writer)["protection"]["account"]
        self.assertEqual(["owner"], asked)
        self.assertEqual(("collected", None, 12), (block["status"], block["is_admin"], block["min_password_length"]))
        self.assertIn("does not exist on this PC", block["reason"])
        both = self.facts_writer({"account": offline, "membership": lambda name: [][1]}, cfg=make_cfg(panel=OWNER))
        both.prime()
        block = self.write(both)["protection"]["account"]
        self.assertEqual("unknown", block["status"])
        self.assertIn("IndexError", block["reason"])

    def test_missing_owner_account_reads_nothing(self):
        calls = Counter()
        writer = self.facts_writer({"account": lambda: calls.update(["account"]),
                                    "membership": lambda name: calls.update(["membership"])})
        writer.prime()
        self.assertNotIn("account", writer.facts)
        block = self.write(writer)["protection"]["account"]
        self.assertEqual(("not_collected", "Owner account not configured: the signed configuration has no [panel] "
                          "owner_account."), (block["status"], block["reason"]))
        self.assertEqual(0, sum(calls.values()))


class DefenderSettings(Base):
    """Release "Soon" P6a: protection.defender.preferences (Get-MpPreference, its own read), tamper_off_accepted from
    the signed configuration, and warn as a requested ASR mode. Every value not read is unknown with the reason."""
    facts_writer, items = Facts.facts_writer, Facts.items
    FIELDS = ("cloud_block_level", "cloud_membership", "network_protection", "pua", "cfa")

    def defender(self, providers=None, cfg=None):
        writer = self.facts_writer(providers, cfg=cfg)
        writer.prime()
        return self.write(writer)["protection"]["defender"]

    def test_preferences_are_mapped_and_collected(self):
        d = self.defender()
        prefs = d["preferences"]
        self.assertEqual(("collected", "default", "advanced", "block", "audit", "block_disk"),
                         (prefs["status"], *(prefs[k] for k in self.FIELDS)))
        self.assertTrue(prefs["reason"].startswith("Read by the service at"))
        self.assertFalse(d["tamper_off_accepted"])
        for value, word in ((1, "moderate"), (2, "high"), (4, "high_plus"), (6, "zero_tolerance")):
            level = lambda v=value: {**HEALTHY["defender_preferences"](), "defender_cloud_block_level": v}
            self.assertEqual(word, self.defender({"defender_preferences": level})["preferences"]["cloud_block_level"])

    def test_values_outside_the_documented_set_are_unknown_and_named(self):
        odd = lambda: {"defender_cloud_block_level": 3, "defender_cloud_membership": None,
                       "defender_controlled_folders": 9, "defender_network_protection": True, "defender_pua": 0}
        prefs = self.defender({"defender_preferences": odd})["preferences"]
        self.assertEqual(("collected", "unknown", "unknown", "unknown", "off", "unknown"),
                         (prefs["status"], *(prefs[k] for k in self.FIELDS)))
        for text in ("Unknown: cloud block level 3, not a documented value", "cloud membership (MAPSReporting) not "
                     "reported", "controlled folder access 9, not a documented value", "network protection not reported"):
            self.assertIn(text, prefs["reason"])
        self.assertIn("Read by the service at", prefs["reason"])

    def test_a_failing_preference_read_is_unknown_with_the_reason_and_the_rest_is_kept(self):
        denied = lambda: (_ for _ in ()).throw(Invalid(PS_ERROR))
        d = self.defender({"defender_preferences": denied})
        self.assertEqual(("collected", "on", "enabled"), (d["status"], d["tamper"], d["realtime"]))
        self.assertEqual({"status", "reason"}, set(d["preferences"]))
        self.assertEqual("unknown", d["preferences"]["status"])
        self.assertIn("Defender preferences (Get-MpPreference) could not be read", d["preferences"]["reason"])
        self.assertIn("Access denied", d["preferences"]["reason"])
        self.assertNotIn(MARKER.encode(), (self.out / "snapshot.js").read_bytes())

    def test_preferences_not_answered_yet_are_unknown_even_when_the_status_read_failed(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def held():
            release.wait(WAIT)
            return HEALTHY["defender_preferences"]()
        writer = self.facts_writer({"defender": lambda: 1 / 0, "defender_preferences": held})
        writer.cycle()
        writer.facts["defender"].join(WAIT)
        d = self.write(writer)["protection"]["defender"]
        self.assertEqual(("collected", "unknown", "unknown"), (d["status"], d["tamper"], d["preferences"]["status"]))
        self.assertIn("Defender preferences (Get-MpPreference): a read started at", d["preferences"]["reason"])
        self.assertIn("has not answered yet", d["preferences"]["reason"])
        release.set()
        writer.facts["defender_preferences"].join(WAIT)
        d = self.write(writer)["protection"]["defender"]
        self.assertEqual(("unknown", "collected"), (d["tamper"], d["preferences"]["status"]))

    def test_read_at_is_the_time_of_the_shown_reading_as_data(self):
        prefs = self.defender()["preferences"]
        self.assertRegex(prefs["read_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(f"Read by the service at {prefs['read_at']}.", prefs["reason"])  # the same moment, not parsed
        denied = lambda: (_ for _ in ()).throw(Invalid(PS_ERROR))
        self.assertNotIn("read_at", self.defender({"defender_preferences": denied})["preferences"])

    def test_preferences_are_kept_when_the_status_read_fails_and_the_block_is_unknown(self):
        cfg = make_cfg(sources=("security", "sysmon", "msi"))  # no Defender channel: nothing else to show
        d = self.defender({"defender": lambda: 1 / 0}, cfg=cfg)
        self.assertEqual({"status", "reason", "preferences"}, set(d))
        self.assertEqual("unknown", d["status"])
        self.assertIn("Defender status (Get-MpComputerStatus) could not be read", d["reason"])
        self.assertEqual(("collected", "block"), (d["preferences"]["status"], d["preferences"]["network_protection"]))
        self.assertIn("read_at", d["preferences"])
        denied = lambda: (_ for _ in ()).throw(Invalid(PS_ERROR))
        d = self.defender({"defender": lambda: 1 / 0, "defender_preferences": denied}, cfg=cfg)
        self.assertEqual(("unknown", "unknown"), (d["status"], d["preferences"]["status"]))

    def test_tamper_off_accepted_comes_from_the_signed_configuration(self):
        off = lambda: {**HEALTHY["defender"](), "tamper": False}
        d = self.defender({"defender": off}, cfg=make_cfg(defender={"tamper_off_accepted": True}))
        self.assertEqual(("off", True), (d["tamper"], d["tamper_off_accepted"]))
        for table in ({}, {"tamper_off_accepted": False}, {"trusted_folder": "D:\\Example"}):
            with self.subTest(defender=table):
                d = self.defender({"defender": off}, cfg=make_cfg(defender=table))
                self.assertEqual(("off", False), (d["tamper"], d["tamper_off_accepted"]))

    def test_a_warn_apply_in_the_ledger_is_requested_warn(self):
        ledger = [ledger_row(1, "asr-office-children", "apply_intent", {"target": {"action": 6},
                                                                      "restore_point": {"sequence": 43}}, "tx-6"),
                  ledger_row(2, "asr-office-children", "apply_configured", {}, "tx-6")]
        writer = self.facts_writer({"ledger": lambda: (snapshot.ledger_history(ledger), {})})
        writer.prime()
        item = self.items(self.write(writer))["asr-office-children"]
        self.assertEqual(("warn", "warn", 43), (item["requested"], item["effective"], item["restore_point"]))


class ControlRows(Base):
    """Release "Soon" P6b: each control row carries the newest control-observe observation of the transaction it is
    about (context and same_as_before, as soon-int's control.report writes them), and ASR action 5 is unknown in words."""
    facts_writer, items = Facts.facts_writer, Facts.items
    LSA = {"3033": {"count": 3, "at_least": False, "lsass": 2, "other_process": 1, "process_not_named": 0},
           "3063": {"count": 0, "at_least": False, "lsass": 0, "other_process": 0, "process_not_named": 0}}

    def rows(self, ledger, read=None):
        writer = self.facts_writer({"ledger": lambda: (snapshot.ledger_history(ledger), {}), **({"control_read": read} if read else {})})
        writer.prime()
        doc = self.write(writer)
        snapshot_check.validate(doc)
        return self.items(doc)

    def applied(self, item, tx, *more):
        return [ledger_row(1, item, "apply_intent", {"target": {"value": 2}, "restore_point": {"sequence": 50}}, tx),
                ledger_row(2, item, "apply_configured", {}, tx), *more]

    def test_an_apply_observation_brings_its_event_counts(self):
        at, since = iso(-3600), z(-7200)
        ledger = self.applied("lsa-protection", "tx-l", ledger_row(3, "lsa-protection", "apply_observation", {
            "matches": True, "provider": {"wininit_12_since_boot": True}, "boot": "x",
            "context": {"since": since, "counts": self.LSA}}, "tx-l", at))
        o = self.rows(ledger)["lsa-protection"]["observation"]
        self.assertEqual({"phase": "apply", "at": snapshot.seconds(at), "matches": True, "same_as_before": None,
                          "context": {"since": since, "counts": [
                              {"id": 3033, "count": 3, "at_least": False, "lsass": 2, "other_process": 1, "process_not_named": 0},
                              {"id": 3063, "count": 0, "at_least": False, "lsass": 0, "other_process": 0, "process_not_named": 0}]},
                          "context_note": None}, o)
        hvci = self.applied("hvci-enable", "tx-h", ledger_row(3, "hvci-enable", "apply_observation", {
            "matches": True, "context": {"since": z(-7200), "counts": {"3087": {"count": 10000, "at_least": True}}}}, "tx-h"))
        self.assertEqual([{"id": 3087, "count": 10000, "at_least": True}],
                         self.rows(hvci)["hvci-enable"]["observation"]["context"]["counts"])

    def test_same_as_before_after_a_rollback_true_false_and_not_recorded(self):
        for fields, same in (({"same_as_before": True}, True), ({"same_as_before": False}, False), ({}, None),
                             ({"same_as_before": "yes"}, None)):
            with self.subTest(fields=fields):
                ledger = self.applied("rdp-off", "tx-r", ledger_row(3, "rdp-off", "rollback_intent", {}, "tx-r"),
                                      ledger_row(4, "rdp-off", "rollback_configured", {}, "tx-r"),
                                      ledger_row(5, "rdp-off", "rollback_observation", {"matches": True, **fields}, "tx-r"))
                row = self.rows(ledger)["rdp-off"]
                self.assertEqual((None, "rollback", same, None), (row["requested"], row["observation"]["phase"],
                                                                  row["observation"]["same_as_before"],
                                                                  row["observation"]["context"]))

    def test_an_apply_observation_of_a_rolled_back_change_is_not_shown_as_the_state(self):
        ledger = self.applied("rdp-off", "tx-r", ledger_row(3, "rdp-off", "apply_observation", {"matches": True}, "tx-r"),
                              ledger_row(4, "rdp-off", "rollback_intent", {}, "tx-r"))
        self.assertIsNone(self.rows(ledger)["rdp-off"]["observation"])
        self.assertIsNone(self.rows(LEDGER)["rdp-off"]["observation"])  # applied, never observed

    def test_counts_not_read_or_of_another_form_are_null_with_the_reason(self):
        warn = "the event counts of this start could not be read (Invalid: x); the observation is recorded without them"
        cases = (({"context": None, "context_warning": warn}, warn),
                 ({"context": None}, "The event counts of this start could not be read."),
                 ({"context": {"since": z(-60), "counts": {"3087": {"count": -1, "at_least": False}}}}, "form"),
                 ({"context": {"since": z(-60), "counts": {"3033": {"count": 1, "at_least": False, "lsass": 1}}}}, "form"),
                 ({"context": {"since": "soon", "counts": {}}}, "form"), ({"context": [1]}, "form"))
        for fields, note in cases:
            with self.subTest(fields=fields):
                ledger = self.applied("lsa-protection", "tx-l", ledger_row(3, "lsa-protection", "apply_observation",
                                                                           {"matches": False, **fields}, "tx-l"))
                o = self.rows(ledger)["lsa-protection"]["observation"]
                self.assertEqual((None, False), (o["context"], o["matches"]))
                self.assertIn(note, o["context_note"])
        ledger = self.applied("rdp-off", "tx-r", ledger_row(3, "rdp-off", "apply_observation", {"matches": True}, "tx-r"))
        o = self.rows(ledger)["rdp-off"]["observation"]  # a control without counts: no context field at all
        self.assertEqual((None, None), (o["context"], o["context_note"]))

    def test_asr_action_5_is_unknown_in_words(self):
        read = lambda control: {"action": 5} if control == "asr-ransomware" else control_read(control)
        row = self.rows(LEDGER, read)["asr-ransomware"]
        self.assertEqual("unknown", row["effective"])
        self.assertIn("Defender reports action 5 (not configured) for this rule. Microsoft documents that as equivalent "
                      "to off, but a rule that is not configured can be on by default (the LSASS rule), so its effect is "
                      "not known.", row["note"])

    SKIP = {"skipped_records": {"count": 3, "through": "ab" * 32, "statement": "passed over"}}
    SUMMARY = {"would_block_summary": {"status": "evidence", "events": 41, "programs": 3, "coverage_complete": True,
                                       "window": {"start": "2026-12-01T10:00:00.000000Z",
                                                  "end": "2026-12-15T10:00:00.000000Z", "days": 14}}}

    APPLIED = iso(-86400 * 3)  # one time for every apply: two rows are compared, and the panel's text names it

    def apply_of(self, item, tx, seq, fields, *more):
        return [ledger_row(seq, item, "apply_intent", {"target": {"value": 1}, "restore_point": {"sequence": 50 + seq},
                                                       **fields}, tx, self.APPLIED),
                ledger_row(seq + 1, item, "apply_configured", {}, tx, self.APPLIED), *more]

    def test_the_memory_integrity_skip_record_is_shown_and_decides_no_state(self):
        plain = self.rows(self.apply_of("hvci-enable", "tx-h", 1, {}))["hvci-enable"]
        row = self.rows(self.apply_of("hvci-enable", "tx-h", 1, self.SKIP))["hvci-enable"]
        self.assertEqual((None, 3), (plain["skipped_observations"], row["skipped_observations"]))
        self.assertEqual({k: v for k, v in plain.items() if k not in ("skipped_observations", "verified")},
                         {k: v for k, v in row.items() if k not in ("skipped_observations", "verified")})
        off = lambda control: {"value": 0, "missing_keys": 0} if control == "hvci-enable" else control_read(control)
        row = self.rows(self.apply_of("hvci-enable", "tx-h", 1, self.SKIP), off)["hvci-enable"]
        self.assertEqual(("off", 3), (row["effective"], row["skipped_observations"]))
        page = (ROOT / "panel" / "app" / "panel.html").read_text(encoding="utf-8")
        self.assertIn('chip("warn", "Observations passed over"), " ", "Applied after passing over " + fmtN(n) + " '
                      'memory-integrity observation" + (n === 1 ? "" : "s") + " this tool could not read '
                      '(memory_integrity_skip_through in the signed configuration).")', page)

    def test_only_the_newest_apply_brings_its_skip_record_and_its_would_block_summary(self):
        older = self.apply_of("hvci-enable", "tx-a", 1, self.SKIP)
        newer = self.apply_of("hvci-enable", "tx-b", 3, {})
        self.assertIsNone(self.rows(older + newer)["hvci-enable"]["skipped_observations"])
        self.assertEqual(3, self.rows(newer + self.apply_of("hvci-enable", "tx-c", 5, self.SKIP))["hvci-enable"][
            "skipped_observations"])
        rolled = older + [ledger_row(3, "hvci-enable", "rollback_intent", {}, "tx-a"),
                          ledger_row(4, "hvci-enable", "rollback_configured", {}, "tx-a")]
        self.assertIsNone(self.rows(rolled)["hvci-enable"]["skipped_observations"])
        asr = lambda tx, seq, fields: self.apply_of("asr-ransomware", tx, seq, fields)
        self.assertIsNone(self.rows(asr("tx-a", 1, self.SUMMARY) + asr("tx-b", 3, {}))["asr-ransomware"]["would_block"])
        self.assertEqual(41, self.rows(asr("tx-a", 1, {}) + asr("tx-b", 3, self.SUMMARY))["asr-ransomware"][
            "would_block"]["events"])

    def test_the_would_block_summary_arrives_as_counts_or_as_not_recorded_with_the_reason(self):
        row = self.rows(self.apply_of("asr-ransomware", "tx-w", 1, self.SUMMARY))["asr-ransomware"]
        self.assertEqual({"status": "evidence", "events": 41, "programs": 3, "days": 14, "start": "2026-12-01T10:00:00Z",
                          "end": "2026-12-15T10:00:00Z", "complete": True, "reason": None}, row["would_block"])
        self.assertIsNone(self.rows(self.apply_of("asr-ransomware", "tx-w", 1, {}))["asr-ransomware"]["would_block"])
        empty = {"events": None, "programs": None, "days": None, "start": None, "end": None, "complete": None}
        bad = dict(self.SUMMARY["would_block_summary"], events=-1)
        for fields, reason in (({"would_block_summary": None, "would_block_summary_warning": "why"}, "why"),
                               ({"would_block_summary": None}, "No summary was recorded."),
                               ({"would_block_summary": bad}, "The would-block summary recorded at apply is in a form "
                                                              "this panel does not read."),
                               ({"would_block_summary": "x"}, "The would-block summary recorded at apply is in a form "
                                                              "this panel does not read.")):
            with self.subTest(fields=fields):
                row = self.rows(self.apply_of("asr-ransomware", "tx-w", 1, fields))["asr-ransomware"]
                self.assertEqual({"status": "not_recorded", **empty, "reason": reason}, row["would_block"])

    UNFINISHED = "A later change was not completed; no observation is recorded for it."

    def rolled_back_and_seen(self, item="rdp-off"):
        """Change A applied, rolled back and observed the same as before: the green line a later change must not keep."""
        return self.applied(item, "tx-a", ledger_row(3, item, "rollback_intent", {}, "tx-a"),
                            ledger_row(4, item, "rollback_configured", {}, "tx-a"),
                            ledger_row(5, item, "rollback_observation", {"matches": True, "same_as_before": True}, "tx-a"))

    def test_only_the_newest_transaction_speaks_for_the_row(self):
        b = lambda seq, action, fields=None: ledger_row(seq, "rdp-off", action, fields or {}, "tx-b")
        intent = b(6, "apply_intent", {"target": {"value": 2}, "restore_point": {"sequence": 51}})
        cases = {  # B after A: what the row shows
            "write error": ([intent, b(7, "apply_write_error")], None, self.UNFINISHED),
            "read-back mismatch": ([intent, b(7, "apply_readback_mismatch")], None, self.UNFINISHED),
            "intent only": ([intent], None, self.UNFINISHED),
            "applied, not observed": ([intent, b(7, "apply_configured")], None, None),
            "rolled back, not observed": ([intent, b(7, "apply_configured"), b(8, "rollback_intent"),
                                           b(9, "rollback_configured")], None, None),
            "rollback without outcome": ([intent, b(7, "apply_configured"), b(8, "rollback_intent")], None,
                                         "A rollback was started and has no recorded outcome"),
        }
        for name, (more, seen, note) in cases.items():
            with self.subTest(name):
                row = self.rows(self.rolled_back_and_seen() + more)["rdp-off"]
                self.assertEqual(seen, row["observation"])  # never A's "same as before"
                if note:
                    self.assertTrue((row["note"] or "").startswith(note), row["note"])
                else:
                    self.assertNotIn("not completed", row["note"] or "")
        alone = self.rows(self.rolled_back_and_seen())["rdp-off"]  # A alone still shows its observation
        self.assertEqual((True, True), (alone["observation"]["same_as_before"], alone["observation"]["matches"]))
        stray = self.rows(self.applied("rdp-off", "tx-a", ledger_row(3, "rdp-off", "apply_observation", {"matches": True},
                                                                     "tx-zzz")))["rdp-off"]
        self.assertIsNone(stray["observation"])  # an observation of a transaction no intent names is never shown

    def test_an_apply_observation_never_carries_same_as_before(self):
        ledger = self.applied("rdp-off", "tx-r", ledger_row(3, "rdp-off", "apply_observation",
                                                            {"matches": True, "same_as_before": True}, "tx-r"))
        o = self.rows(ledger)["rdp-off"]["observation"]
        self.assertEqual(("apply", None), (o["phase"], o["same_as_before"]))

    def test_a_count_window_without_its_start_says_so(self):
        ledger = self.applied("hvci-enable", "tx-h", ledger_row(3, "hvci-enable", "apply_observation", {
            "matches": True, "context": {"since": None, "counts": {"3087": {"count": 1, "at_least": False}}}}, "tx-h"))
        o = self.rows(ledger)["hvci-enable"]["observation"]
        self.assertIsNone(o["context"])
        self.assertIn("start of the count window was not recorded", o["context_note"])
        self.assertNotIn("form", o["context_note"])

    # -- the Defender preference and trusted-folder rows (all_controls() but App Control) -----------------------------

    def test_defender_preference_rows_show_the_mode_read_and_the_applied_mode_as_requested(self):
        ledger = [
            ledger_row(1, "mp-cloud-level", "apply_intent", {"target": {"value": 4, "stored": "unknown"},
                                                             "restore_point": {"sequence": 60}}, "tx-c"),
            ledger_row(2, "mp-cloud-level", "apply_configured", {}, "tx-c"),
            ledger_row(3, "mp-cfa", "apply_intent", {"target": {"value": 3, "stored": True},
                                                     "restore_point": {"sequence": 61}}, "tx-f"),
            ledger_row(4, "mp-cfa", "apply_configured", {}, "tx-f"),
            ledger_row(5, "mp-pua", "apply_intent", {"target": {"value": 2, "stored": "unknown"},
                                                     "restore_point": {"sequence": 62}}, "tx-p"),
            ledger_row(6, "mp-pua", "apply_configured", {}, "tx-p")]
        values = {"mp-cloud-level": 2, "mp-cfa": 3, "mp-pua": 0, "mp-network-protection": 1}

        def read(control, *subject):
            if control in values:
                return {"value": values[control], "stored": True}
            return control_read(control, *subject)
        items = self.rows(ledger, read)
        got = {c: tuple(items[c][k] for k in ("kind", "requested", "effective", "restore_point")) for c in values}
        self.assertEqual({"mp-cloud-level": ("defender_preference", "high_plus", "high", 60),
                          "mp-cfa": ("defender_preference", "block_disk", "block_disk", 61),
                          "mp-pua": ("defender_preference", "audit", "off", 62),
                          "mp-network-protection": ("defender_preference", None, "block", None)}, got)
        self.assertEqual("Defender controlled folder access", items["mp-cfa"]["name"])
        self.assertIsNotNone(items["mp-cfa"]["verified"])
        self.assertNotIn(snapshot.win.APPCONTROL, items)

    def test_judge_rules_of_the_defender_preferences_and_the_trusted_folder(self):
        normal = {"running_mode": "Normal", "real_time": True}
        asked = []

        def observed(control, answer=normal):
            asked.append(control)
            if isinstance(answer, Exception):
                raise answer
            return answer
        folder = "C:\\Trusted"
        cases = [("mp-cloud-level", {"value": 4}, normal, "high_plus"),
                 ("mp-cloud-level", {"value": 6}, normal, "zero_tolerance"),
                 ("mp-cloud-level", {"value": 1}, normal, "moderate"), ("mp-cloud-level", {"value": 0}, None, "default"),
                 ("mp-cloud-level", {"value": 3}, None, "unknown"), ("mp-pua", {"value": True}, None, "unknown"),
                 ("mp-cfa", {"value": 4}, normal, "audit_disk"), ("mp-network-protection", {"value": 0}, None, "off"),
                 ("mp-pua", {"value": 1}, {"running_mode": "Passive Mode", "real_time": True}, "not_in_effect"),
                 ("mp-cfa", {"value": 2}, {"running_mode": "Normal", "real_time": False}, "not_in_effect"),
                 ("mp-network-protection", {"value": 2}, snapshot.Unobserved("fixture provider"), "unknown"),
                 ("mp-trusted-folder", {"folder": folder, "excluded": True}, normal, "excluded"),
                 ("mp-trusted-folder", {"folder": folder, "excluded": True}, {"running_mode": "Passive Mode", "real_time": True},
                  "not_in_effect"),
                 ("mp-trusted-folder", {"folder": folder, "excluded": True}, snapshot.Unobserved("fixture provider"), "unknown"),
                 ("mp-trusted-folder", {"folder": folder, "excluded": False}, None, "not_excluded"),
                 ("mp-trusted-folder", {"folder": folder, "excluded": "unknown", "reason": "fixture hidden"}, None,
                  "unknown"),
                 ("mp-trusted-folder", {"folder": folder, "excluded": 1}, None, "unknown")]
        for control, state, answer, effective in cases:
            with self.subTest(control=control, state=state):
                asked.clear()
                self.assertEqual(effective, snapshot.judge(control, state, lambda c: observed(c, answer))[0])
                self.assertEqual([control] if answer is not None else [], asked)  # observed only where it decides
        self.assertIn("could not be read: fixture provider", snapshot.judge(
            "mp-pua", {"value": 2}, lambda c: observed(c, snapshot.Unobserved("fixture provider")))[1])
        self.assertEqual("Defender's exclusion list could not be read: fixture hidden", snapshot.judge(
            "mp-trusted-folder", {"folder": folder, "excluded": "unknown", "reason": "fixture hidden"}, observed)[1])

    def test_the_trusted_folder_without_a_configured_folder_is_unknown_and_not_read(self):
        asked = []

        def read(control, *subject):
            asked.append(control)
            return control_read(control, *subject)
        row = self.rows([], read)["mp-trusted-folder"]
        self.assertNotIn("mp-trusted-folder", asked)
        self.assertEqual(("defender_exclusion", None, "unknown", None),
                         (row["kind"], row["requested"], row["effective"], row["verified"]))
        self.assertEqual("No trusted folder is configured: the signed configuration has no [defender] trusted_folder, "
                         "so there is nothing to read.", row["note"])

    def test_the_trusted_folder_is_read_with_the_signed_folder_and_requested_is_exclude(self):
        asked = []

        def read(control, *subject):
            asked.append((control, *subject))
            return control_read(control, *subject)
        ledger = [ledger_row(1, "mp-trusted-folder", "apply_intent", {
                      "target": {"folder": "C:\\Trusted", "excluded": True}, "restore_point": {"sequence": 70}}, "tx-t"),
                  ledger_row(2, "mp-trusted-folder", "apply_configured", {}, "tx-t")]
        writer = self.facts_writer({"ledger": lambda: (snapshot.ledger_history(ledger), {}), "control_read": read},
                                   cfg=make_cfg(defender={"trusted_folder": "C:\\Trusted"}))
        writer.prime()
        doc = self.write(writer)
        snapshot_check.validate(doc)
        row = self.items(doc)["mp-trusted-folder"]
        self.assertIn(("mp-trusted-folder", "C:\\Trusted"), asked)
        self.assertEqual(("defender_exclusion", "exclude", "excluded", 70),
                         (row["kind"], row["requested"], row["effective"], row["restore_point"]))
        self.assertIsNotNone(row["verified"])

    def test_a_failed_read_of_a_new_row_shows_the_prior_reading_with_its_time_or_unknown(self):
        clock = [time.time()]
        fail = {"mp-pua": False, "mp-trusted-folder": False, "mp-cfa": True}

        def read(control, *subject):
            if fail.get(control):
                raise Invalid("busy")
            return control_read(control, *subject)
        writer = self.facts_writer({"control_read": read}, clock=lambda: clock[0],
                                   cfg=make_cfg(defender={"trusted_folder": "C:\\Trusted"}))
        writer.prime()
        before = self.items(self.write(writer))
        self.assertEqual(("unknown", None), (before["mp-cfa"]["effective"], before["mp-cfa"]["verified"]))
        self.assertRegex(before["mp-cfa"]["note"], r"^The read at .+ failed: Invalid: busy\.$")
        fail.update({"mp-pua": True, "mp-trusted-folder": True})
        clock[0] += 1801
        writer.cycle()
        settle(writer)
        after = self.items(self.write(writer))
        for control, effective in (("mp-pua", "audit"), ("mp-trusted-folder", "excluded")):
            with self.subTest(control=control):
                self.assertIsNotNone(before[control]["verified"])
                self.assertEqual((effective, before[control]["verified"]),
                                 (after[control]["effective"], after[control]["verified"]))
                self.assertIn("failed: Invalid: busy. Shown: the reading from", after[control]["note"])


class ReadFailures(Base):
    """A failed BitLocker shell, policy or membership read is journaled once per kind until it reads again."""

    def setUp(self):
        super().setUp()
        journaled = patch.dict(snapshot.JOURNALED, {"bitlocker_shell": "protection.bitlocker",
                                                    "account": "protection.account",
                                                    "membership": "protection.account"})
        journaled.start()
        self.addCleanup(journaled.stop)

    def notes(self):
        return [r["evidence"]["fields"]["reason"] for r in journal.inspect(self.root, include_events=True).events
                if r["evidence"]["action"] == "panel_read_failed"]

    def test_each_failed_read_is_journaled_once_until_it_reads_again(self):
        clock = [time.time()]
        fail = {"shell": True}

        def shell():
            if fail["shell"]:
                raise OSError(5, "Access is denied")
            return [{"mount": "C:", "value": 1}]
        with patch.dict(snapshot.PROVIDERS, {**HEALTHY, "bitlocker": offline, "bitlocker_shell": shell,
                                             "membership": lambda name: [][1]}):
            writer = snapshot.Writer(self.root, self.out, make_cfg(panel=OWNER), clock=lambda: clock[0])
        for _ in range(3):
            writer.cycle()
            settle(writer)
            self.read()
            clock[0] += 700  # past every retry: each failing read fails again
        writer.cycle()
        settle(writer)
        notes = self.notes()
        self.assertEqual(2, len(notes))  # shell and membership, once each; the WMI refusal is expected, not journaled
        self.assertTrue(any(n.startswith("protection.bitlocker: the bitlocker_shell read at") and
                            "OSError: Access is denied" in n for n in notes))
        self.assertTrue(any(n.startswith("protection.account: the membership read at") and "IndexError" in n
                            for n in notes))
        fail["shell"] = False
        clock[0] += 700
        writer.cycle()
        settle(writer)
        writer.cycle()  # the shell read succeeded: re-armed
        fail["shell"] = True
        clock[0] += 1000
        writer.cycle()
        settle(writer)
        writer.cycle()
        self.assertEqual(3, len(self.notes()))
        self.assertEqual("collected", self.read()["protection"]["bitlocker"]["status"])  # within its hour


@unittest.skipUnless(platform.system() == "Windows", "the Windows service manager")
class ServiceManager(unittest.TestCase):
    def test_query_only_reads(self):
        self.assertIsNone(snapshot.service_manager_state("WardbookAudit-not-registered-7731"))
        self.assertEqual("running", snapshot.service_manager_state("EventLog"))


class Folder(Base):
    def test_missing_folder_file_and_journal_overlap_are_refused(self):
        cases = {self.tmp / "absent": "does not exist", self.root / "inside": "separate directories",
                 Path("relative"): "plain absolute local path"}
        (self.root / "inside").mkdir()
        (self.tmp / "file").write_bytes(b"")
        cases[self.tmp / "file"] = "not a plain directory"
        for path, reason in cases.items():
            with self.subTest(path=path):
                with self.assertRaisesRegex(snapshot.Failed, reason) as caught:
                    snapshot.Writer(self.root, path, make_cfg()).cycle()
                self.assertEqual("check", caught.exception.kind)
        self.assertFalse(list(self.tmp.glob("**/snapshot.js")))

    def test_refused_check_is_repeated_at_most_once_a_minute(self):
        self.acl.side_effect = Invalid("untrusted access to control input or ledger")
        clock = [1000.0]
        writer = snapshot.Writer(self.root, self.out, make_cfg(), clock=lambda: clock[0])
        for _ in range(3):
            with self.assertRaisesRegex(snapshot.Failed, "refused: untrusted access"):
                writer.cycle()
        self.assertEqual(1, self.acl.call_count)
        clock[0] += 61
        self.acl.side_effect = None
        writer.cycle()
        self.assertEqual(2, self.acl.call_count)
        self.read()


@unittest.skipUnless(platform.system() == "Windows", "the panel folder check reads Windows ACLs")
class ProtectionCheck(Base):
    def test_real_check_refuses_a_user_owned_folder(self):
        self.acl_patch.stop()  # the real check, reading ACLs only
        self.addCleanup(self.acl_patch.start)  # balanced for the cleanup's stop
        with self.assertRaisesRegex(snapshot.Failed, "refused") as caught:
            self.writer().cycle()
        self.assertEqual("check", caught.exception.kind)
        self.assertFalse((self.out / "snapshot.js").exists())


class Config(unittest.TestCase):
    def test_panel_table(self):
        good = {"directory": "C:\\ProgramData\\Wardbook\\panel", "interval_seconds": 10}
        self.assertEqual(good, validate_panel(good, "windows"))
        self.assertEqual({}, validate_panel({}, "windows"))
        for table, profile in (({**good, "interval_seconds": 5}, "windows"), ({**good, "interval_seconds": 10.0}, "windows"),
                               (good, "linux"), (good, "fixture"), ({"directory": good["directory"]}, "windows"),
                               ({**good, "extra": 1}, "windows"), ({**good, "directory": "C:\\"}, "windows"),
                               ({**good, "directory": "\\\\server\\share\\panel"}, "windows"),
                               ({**good, "directory": "C:\\Wardbook\\..\\panel"}, "windows"),
                               ({**good, "directory": "C:\\Wardbook\\panel\\"}, "windows"),
                               ({**good, "directory": "panel"}, "windows"), ("x", "windows")):
            with self.subTest(table=table, profile=profile):
                with self.assertRaises(Invalid):
                    validate_panel(table, profile)

    def test_owner_account_is_optional_and_strict(self):
        good = {"directory": "C:\\ProgramData\\Wardbook\\panel", "interval_seconds": 10}
        for name in ("owner", "o", "Owner.Name", "owner-2", "first last", "x" * 20, "\u00c7a\u011fr\u0131", "o_1"):
            with self.subTest(name=name):
                self.assertEqual({**good, "owner_account": name}, validate_panel({**good, "owner_account": name},
                                                                                 "windows"))
        for name in ("", " owner", "owner ", "owner.", ".owner", "x" * 21, "PC\\owner", "owner@example.org",
                     "own/er", "own:er", "own;er", "own|er", "own=er", "own,er", "own+er", "own*er", "own?er",
                     "own<er", "own>er", "own[er]", 'own"er', "own\ter", "own\x00er", "own\u202eer", 7, None,
                     ["owner"]):
            with self.subTest(name=name):
                with self.assertRaises(Invalid):
                    validate_panel({**good, "owner_account": name}, "windows")
        with self.assertRaises(Invalid):
            validate_panel({"owner_account": "owner"}, "windows")  # not without the panel folder


class Cli(Base):
    def test_write_snapshot_command_and_busy_service(self):
        argv = ["write-snapshot", str(self.root), "--config", "c.toml", "--config-signers", "s", "--output", str(self.out)]
        with patch("wardbook.__main__.config.load", return_value=make_cfg()):
            self.assertEqual(0, cli.main(argv))
            self.assertEqual(1, self.read()["sequence"])
            with journal.writer(self.root / "service-state"):  # a running service holds this lock
                self.assertEqual(1, cli.main(argv))
            self.assertEqual(0, cli.main(argv))
        self.assertEqual(2, self.read()["sequence"])


class Encoding(unittest.TestCase):
    def test_same_bytes_as_the_reference_encoder(self):
        for name in ("healthy", "attention", "degraded", "hostile"):
            doc = json.loads((ROOT / "panel" / "samples" / f"{name}.json").read_text(encoding="utf-8"))
            self.assertEqual(make_snapshot_js.encode(doc), snapshot.encode(doc))


@unittest.skipUnless(platform.system() == "Windows", "[panel] is a Windows profile table")
class ServiceWiring(Base):
    def serve(self, cfg, cycle=None):
        stop, ready, outcome = threading.Event(), threading.Event(), {}
        args = SimpleNamespace(journal=self.root, config=self.tmp / "c.toml", config_signers=self.tmp / "s")

        def collector(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            stop.wait(WAIT)
            return {"gap_reason": None}

        def target():
            patches = [patch("wardbook.service.config.load", return_value=cfg),
                       patch("wardbook.service.watch_windows", collector), patch("wardbook.service.watch_dpkg", collector),
                       patch("wardbook.service.watch_audit", collector)]
            if cycle:
                patches.append(patch.object(snapshot.Writer, "cycle", cycle))
            for p in patches:
                p.start()
            try:
                outcome["result"] = service.serve(args, stop, ready=ready.set)
            except BaseException as exc:  # reported to the test thread
                outcome["error"] = exc
            finally:
                for p in patches:
                    p.stop()
        thread = threading.Thread(target=target, daemon=True)
        thread.start()
        self.addCleanup(thread.join, WAIT)
        self.addCleanup(stop.set)
        self.assertTrue(ready.wait(WAIT))
        return stop, thread, outcome

    def wait_for(self, condition):
        deadline = datetime.now() + timedelta(seconds=WAIT)
        while datetime.now() < deadline:
            if condition():
                return True
            threading.Event().wait(0.05)
        return False

    def components(self):
        return json.loads(service.status_bytes(self.root / "service-state" / "status.json"))["components"]

    def test_service_writes_snapshots_as_a_component(self):
        cfg = make_cfg(sources=("security",), panel={"directory": str(self.out), "interval_seconds": 10})
        stop, thread, outcome = self.serve(cfg)
        self.assertTrue(self.wait_for(lambda: (self.out / "snapshot.js").exists()))
        self.assertTrue(self.wait_for(lambda: self.components().get("panel", {}).get("state") == "running"))
        doc = self.read()
        self.assertEqual("running", doc["service"]["phase"])
        self.assertEqual(["security"], [c["name"] for c in doc["service"]["components"]])
        self.assertTrue(service.read_status(self.root)["heartbeat_current"])
        stop.set()
        thread.join(WAIT)
        self.assertIn("result", outcome)

    def test_refused_folder_is_reported_in_status_and_collectors_keep_running(self):
        self.acl.side_effect = Invalid("untrusted access to control input or ledger")
        cfg = make_cfg(sources=("security",), panel={"directory": str(self.out), "interval_seconds": 10})
        stop, thread, outcome = self.serve(cfg)
        self.assertTrue(self.wait_for(lambda: self.components().get("panel", {}).get("state") == "degraded"))
        status = service.read_status(self.root)
        self.assertFalse(status["heartbeat_current"])
        self.assertIn("refused", status["unhealthy_components"]["panel"]["reason"])
        self.assertEqual("reading", self.components()["security"]["state"])
        stop.set()
        thread.join(WAIT)
        self.assertFalse((self.out / "snapshot.js").exists())
        notes = [e["evidence"] for e in journal.inspect(self.root, include_events=True).events
                 if e["evidence"]["action"] == "panel_unavailable"]
        self.assertEqual(1, len(notes))

    def test_service_writes_the_evaluators_alerts_block(self):
        self.append(self.event("protection", "tamper_blocked", {"setting": "x"}, source="defender", code="tamper_blocked"))
        cfg = make_cfg(sources=("security",), panel={"directory": str(self.out), "interval_seconds": 10},
                       alerts={"enabled": True})
        with patch("wardbook.service.ALERT_SECONDS", 0.2):
            stop, thread, outcome = self.serve(cfg)
            self.assertTrue(self.wait_for(lambda: (self.out / "snapshot.js").exists()
                                          and self.read()["alerts"]["status"] == "collected"))
        doc = self.read()
        self.assertEqual(["tamper-blocked"], [a["rule"] for a in doc["alerts"]["open"]])
        self.assertEqual("reading", self.components()["security"]["state"])
        stop.set()
        thread.join(WAIT)
        self.assertIn("result", outcome)

    def test_writer_exception_does_not_stop_other_components(self):
        failed = threading.Event()

        def broken(self_):
            failed.set()
            raise RuntimeError("writer broke")
        cfg = make_cfg(sources=("security", "sysmon"), panel={"directory": str(self.out), "interval_seconds": 10})
        stop, thread, outcome = self.serve(cfg, cycle=broken)
        self.assertTrue(failed.wait(WAIT))
        self.assertTrue(self.wait_for(lambda: self.components().get("panel", {}).get("state") == "failed"))
        self.assertTrue(thread.is_alive())
        self.assertEqual({"reading"}, {self.components()[n]["state"] for n in ("security", "sysmon")})
        stop.set()
        thread.join(WAIT)
        self.assertIn("result", outcome)
        failures = [e["evidence"] for e in journal.inspect(self.root, include_events=True).events
                    if e["evidence"]["action"] == "component_failed"]
        self.assertEqual(("panel", "RuntimeError: writer broke"), (failures[0]["record"], failures[0]["fields"]["reason"]))



class DriveDevices(unittest.TestCase):
    """snapshot.drive_devices against a fake kernel32: no real Windows query."""

    class Fake:
        def __init__(self, mask, targets):
            self.mask, self.targets, self.asked = mask, targets, []

        def GetLogicalDrives(self):
            return self.mask

        def QueryDosDeviceW(self, name, buf, size):
            self.asked.append((name, size))
            target = self.targets.get(name)
            if target is None:
                return 0
            names = target.split("|") + ["", ""]  # QueryDosDeviceW: names, each ended by NUL, the list by one more
            text = "\x00".join(names)
            for i, ch in enumerate(text):
                buf[i] = ch
            return len(text)

    def test_hard_disk_volumes_are_mapped_and_other_targets_left_out(self):
        fake = self.Fake(0b11101, {"A:": "\\Device\\Floppy0", "C:": "\\Device\\HarddiskVolume3",
                                   "D:": "\\Device\\HarddiskVolume12", "E:": "\\??\\C:\\Users\\example\\subst"})
        got = snapshot.drive_devices(fake, "C:")
        self.assertEqual({"c:": "\\device\\harddiskvolume3", "d:": "\\device\\harddiskvolume12"}, got)
        self.assertEqual((), got.skipped)
        self.assertEqual(["A:", "C:", "D:", "E:"], [n for n, _ in fake.asked])  # B: is not in the mask

    def test_a_multi_string_answer_gives_its_first_name(self):
        fake = self.Fake(0b100, {"C:": "\\Device\\HarddiskVolume3|\\Device\\HarddiskVolume7"})
        self.assertEqual({"c:": "\\device\\harddiskvolume3"}, snapshot.drive_devices(fake, "C:"))

    @unittest.skipUnless(os.name == "nt", "reads ctypes.get_last_error, which only Windows has")
    def test_an_unreadable_letter_is_skipped_and_listed_except_the_system_drive(self):
        fake = self.Fake(0b11100, {"C:": "\\Device\\HarddiskVolume3", "E:": "\\Device\\HarddiskVolume8"})  # D: removed
        got = snapshot.drive_devices(fake, "C:")
        self.assertEqual(({"c:": "\\device\\harddiskvolume3", "e:": "\\device\\harddiskvolume8"}, ("D:",)),
                         (dict(got), got.skipped))
        with self.assertRaises(OSError):
            snapshot.drive_devices(self.Fake(0, {}), "C:")  # the drives cannot be listed
        with self.assertRaisesRegex(OSError, "the system drive"):
            snapshot.drive_devices(self.Fake(0b1100, {"D:": "\\Device\\HarddiskVolume5"}), "C:")

    def test_the_real_api_is_declared(self):
        if os.name != "nt":
            self.skipTest("kernel32 is on Windows only")
        api = snapshot.device_api()  # declarations only: nothing is called
        self.assertEqual([], api.GetLogicalDrives.argtypes)
        self.assertEqual(3, len(api.QueryDosDeviceW.argtypes))
        self.assertIsNotNone(api.QueryDosDeviceW.restype)

if __name__ == "__main__":
    unittest.main()
