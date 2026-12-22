"""Report-only alert evaluator: every rule fires from events shaped as windows_xml/events (or posture) produce them, and
a near miss does not; the review fixes; lifecycle, incremental passes and the panel block under the contract."""
from datetime import date, datetime, timedelta, timezone
import io
import itertools
import json
import random
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from xml.sax.saxutils import escape, quoteattr

from wardbook import alerts, appcontrol, config, journal, windows_controls, windows_xml
from wardbook.codec import Invalid, canonical, sha

from tests import test_event_adapters as adapters

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "panel" / "tools"))
import snapshot_check  # noqa: E402

AT = "2026-11-01T01:00:00Z"
NOW = "2026-11-01T02:00:00Z"
MARKER = "ZQX-PRIVATE-7731-MARKER"
CFG = SimpleNamespace(profile="windows", revision="a" * 64, limit=65536,
                      channels=frozenset(windows_xml.CHANNELS) | {"browser"})
NS = "http://schemas.microsoft.com/win/2004/08/events/event"
SYSTEM = {"Security": ("Microsoft-Windows-Eventlog", "Security")}
H = "ab" * 32


def at(seconds=0):
    when = datetime(2026, 11, 1, 1, 0, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


class Events:
    """Windows events through the real XML adapter, numbered like a channel."""

    def __init__(self):
        self.n = 0

    def xml(self, source, code, data=None, *, when=AT, activity=None, provider=None):
        self.n += 1
        name, channel = provider or windows_xml.CHANNELS[source][:2]
        items = "".join(f"<Data Name={quoteattr(k)}>{escape(v)}</Data>" for k, v in (data or {}).items())
        correlation = f'<Correlation ActivityID="{{{activity}}}"/>' if activity else ""
        text = (f'<Event xmlns="{NS}"><System><Provider Name="{name}"/><EventID>{code}</EventID>'
                f'<TimeCreated SystemTime="{when}"/><EventRecordID>{self.n}</EventRecordID>{correlation}'
                f"<Channel>{channel}</Channel></System><EventData>{items}</EventData></Event>")
        ev, = windows_xml.decode_xml(text.encode("utf-8"), "test.1", CFG)
        self.assert_accepted(ev)
        return ev

    @staticmethod
    def assert_accepted(ev):
        assert ev["action"] != "input_rejected", ev["fields"]

    def sysmon_start(self, image, sha256=H, pid=100, when=AT, parent=None, **extra):
        data = {"Image": image, "ProcessId": str(pid), "ProcessGuid": "{11111111-1111-1111-1111-111111111111}", **extra}
        if parent:
            data["ParentProcessGuid"] = parent
        if sha256:
            data["Hashes"] = f"MD5={'0' * 32},SHA256={sha256.upper()},IMPHASH={'1' * 32}"
        return self.xml("sysmon", 1, data, when=when)

    def audit(self, path, activity, when=AT, policy="d2bda982-ccf6-4344-ac5b-0b44427b6816", authenticode=None,
              fallback=False):
        """A 3076 with the data names a real one carries; fallback: the older "...Buffer" and PolicyID names."""
        if fallback:
            data = {"FileNameBuffer": path, "ProcessNameBuffer": "\\Device\\HarddiskVolume3\\Windows\\explorer.exe",
                    "PolicyID": "{" + policy + "}"}
        else:
            data = {"File Name": path, "Process Name": "\\Device\\HarddiskVolume3\\Windows\\explorer.exe",
                    "PolicyID": "audit-1", "PolicyGUID": "{" + policy + "}"}
        if authenticode:
            data["SHA256 Hash"] = authenticode
        return self.xml("codeintegrity", 3076, data, when=when, activity=activity)

    def signature(self, activity, count, when=AT):
        return self.xml("codeintegrity", 3089, {"TotalSignatureCount": str(count)}, when=when, activity=activity)

    def connect(self, image, pid=100, direction="%%14593", code=5156, when=AT, origin=None):
        data = {"Application": image, "ProcessID": str(pid), "Direction": direction, "DestAddress": "192.0.2.7",
                "DestPort": "443", "Protocol": "6"}
        if origin:
            data["FilterOrigin"] = origin
        return self.xml("security", code, data, when=when)

    def posture(self, setting, observed, expected=None, when=AT):
        self.n += 1
        return {"key": sha(canonical(["posture-test", self.n])), "source": "posture", "record": "run-1",
                "class": "posture", "action": "drift", "occurred": when, "basis": "native observation",
                "config": "a" * 64, "fields": {"setting": setting, "expected": expected, "observed": observed}}


def learned(e, drive="C", volume=r"\device\harddiskvolume3", when=-600):
    """Two processes started on a drive that connect out by their device path: enough to learn the volume."""
    out = []
    for i in range(2):
        out += [e.sysmon_start(rf"{drive}:\Learn\v{i}.exe", sha256=f"{0xF0 + i:064x}", pid=900 + i, when=at(when)),
                e.connect(volume + rf"\learn\v{i}.exe", pid=900 + i, when=at(when + 1))]
    return out


def live(ev):
    """The record as this PC's live collector writes it (an exported file decodes as saved-windows-xml)."""
    return {**ev, "capture": "live-windows-channel"}


def rows(events, start=1):
    return [{"seq": str(n), "evidence": ev, "ingested": ev.get("occurred") or AT} for n, ev in enumerate(events, start)]


def run(events, config=None, now=NOW, **kw):
    return alerts.evaluate(rows(events), now, config or {}, **kw)


def raised(entries, rule=None):
    return [e["fields"] for e in entries if e["action"] == "raised" and rule in (None, e["fields"]["rule"])]


def status(entries, rule):
    return next(e["fields"] for e in entries if e["action"] == "rule_status" and e["fields"]["rule"] == rule)


def valid_block(block):
    """The block inside a complete contract sample, through the panel's validator."""
    doc = json.loads((ROOT / "panel" / "samples" / "healthy.json").read_text(encoding="utf-8"))
    doc["alerts"] = block
    snapshot_check.validate(doc)
    return block


class Rules(unittest.TestCase):
    """One firing event and one near miss per rule."""

    def setUp(self):
        self.e = Events()

    def fires(self, rule, events, severity, config=None, **kw):
        found = raised(run(events, config, **kw), rule)
        self.assertEqual(1, len(found), found)
        self.assertEqual(severity, found[0]["severity"])
        return found[0]

    def silent(self, rule, events, config=None, **kw):
        self.assertEqual([], raised(run(events, config, **kw), rule))

    def test_unknown_program_from_sysmon(self):
        self.fires("unknown-program", [self.e.sysmon_start(r"C:\Users\owner\Downloads\a.exe")], "high")
        self.fires("unknown-program", [self.e.sysmon_start(r"C:\Tools\a.exe")], "medium")
        # Near miss: a process end of a never-seen program is not a start.
        end = self.e.xml("sysmon", 5, {"Image": r"C:\Tools\b.exe", "ProcessId": "5"})
        self.silent("unknown-program", [end])

    def test_unknown_program_from_app_control(self):
        found = self.fires("unknown-program", [self.e.audit(r"\Device\HarddiskVolume3\Tools\c.exe", "a" * 8 + "-1111-2222-3333-" + "4" * 12)],
                           "medium")
        self.assertEqual("unresolved", found["volume_status"])
        # The older "...Buffer" and PolicyID data names still describe the program.
        old = self.fires("unknown-program", [self.e.audit(r"\Device\HarddiskVolume3\Tools\d.exe", "b" * 8 + "-1111-2222-3333-" + "4" * 12,
                                                          fallback=True)], "medium")
        self.assertIn("d.exe", old["subject"])
        # Near miss: signature details alone describe no program.
        self.silent("unknown-program", [self.e.signature("a" * 8 + "-1111-2222-3333-" + "4" * 12, 0)])

    def test_first_outbound(self):
        self.fires("first-outbound", [self.e.connect(r"\device\harddiskvolume3\tools\n.exe")], "medium")
        inbound = self.e.connect(r"\device\harddiskvolume3\tools\n.exe", direction="%%14592")
        self.silent("first-outbound", [inbound])

    def test_defender_off_from_event_and_posture(self):
        self.fires("defender-off", [self.e.xml("defender", 5001)], "critical")
        self.silent("defender-off", [self.e.xml("defender", 5000)])
        self.fires("defender-off", [self.e.posture("defender_realtime", False, True)], "critical")
        self.silent("defender-off", [self.e.posture("defender_realtime", True, True)])
        self.fires("defender-off", [self.e.posture("defender_mode", "Passive Mode", "Normal")], "critical")

    def test_defender_exclusion_and_setting(self):
        exclusion = self.e.xml("defender", 5007, {"New Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x = 0x0"})
        # Switched on (0): medium. Switched off is high (SoonAlerts).
        setting = self.e.xml("defender", 5007, {"New Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableIOAVProtection = 0x0"})
        self.fires("defender-exclusion", [exclusion], "high")
        self.silent("defender-exclusion", [setting])
        self.fires("defender-setting", [setting], "medium")
        self.silent("defender-setting", [exclusion])
        self.fires("defender-setting", [self.e.xml("defender", 5004)], "medium")

    def test_tamper_blocked(self):
        self.fires("tamper-blocked", [self.e.xml("defender", 5013, {"Value": "TamperProtection"})], "high")
        self.silent("tamper-blocked", [self.e.xml("defender", 1117, {"Threat ID": "2147735503"})])

    def test_malware(self):
        self.fires("malware", [self.e.xml("defender", 1116, {"Threat ID": "2147735503"})], "high")
        self.fires("malware", [self.e.xml("defender", 1118, {"Threat ID": "2147735503"})], "critical")
        # An action report alone is an alert too: the owner is shown what Defender did (see DefenderThreats).
        self.fires("malware", [self.e.xml("defender", 1117, {"Threat ID": "2147735503"})], "high")
        self.silent("malware", [self.e.xml("defender", 1121, {"ID": "56a863a9-875e-4185-98a7-b882c64b5ce5"})])

    def test_log_cleared(self):
        cleared = self.e.xml("security", 1102, provider=SYSTEM["Security"])
        self.assertEqual(("health", "log_cleared"), (cleared["class"], cleared["action"]))
        self.fires("log-cleared", [cleared], "critical")
        bookmark = {"source": "wardbook", "action": "windows_bookmark", "class": "health", "epoch": "test.1",
                    "record": "security", "occurred": None, "basis": "observed", "key": sha(b"bookmark"),
                    "fields": {"source": "security", "state": "healthy", "bookmark": "<b/>", "generation": "0"}}
        self.silent("log-cleared", [bookmark])
        lost = {**bookmark, "action": "windows_bookmark_lost", "key": sha(b"lost"), "occurred": AT,
                "fields": {"source": "security", "state": "degraded", "detected": "saved bookmark refused"}}
        self.fires("log-cleared", [lost], "critical")

    def test_audit_policy(self):
        self.fires("audit-policy", [self.e.xml("security", 4719)], "high")
        self.silent("audit-policy", [self.e.xml("security", 4688, {"NewProcessName": r"C:\a.exe", "NewProcessId": "0x10"})])

    def test_collector_gap_from_a_gap_entry(self):
        stopped = self.e.xml("sysmon", 4, {"State": "Stopped"})
        self.fires("collector-gap", [stopped], "high")
        self.silent("collector-gap", [self.e.xml("sysmon", 4, {"State": "Started"})])  # fix 9

    def test_service_overdue_is_the_notifiers(self):
        out = run([])
        self.assertEqual(("unevaluable", "Evaluated by the user-session notifier from snapshot age."),
                         tuple(status(out, "service-overdue")[k] for k in ("status", "note")))

    def test_checkpoint_overdue(self):
        self.fires("checkpoint-overdue", [], "medium", receipt_time=at(-7200 + 3600))  # NOW - 2 h
        self.fires("checkpoint-overdue", [], "high", receipt_time="2026-10-30T01:00:00Z")
        self.silent("checkpoint-overdue", [], receipt_time=at(1800))  # 30 minutes before NOW

    def test_receipt_chain(self):
        found = self.fires("receipt-chain", [], "high", receipt_error="Invalid: signature or trusted signer verification failed")
        self.assertIn("signature or trusted signer", found["evidence"][0]["text"])
        self.silent("receipt-chain", [], receipt_time=at(1800))

    def test_app_block(self):
        self.fires("app-block", [self.e.xml("codeintegrity", 3077, {"FileNameBuffer": r"\Device\HarddiskVolume3\x.dll"})], "medium")
        self.fires("app-block", [self.e.xml("codeintegrity", 3004, {"FileNameBuffer": r"\Device\HarddiskVolume3\d.sys"})], "high")
        self.fires("app-block", [self.e.xml("applocker", 8029, {"FilePath": r"C:\Users\owner\s.ps1"})], "medium")
        self.silent("app-block", [self.e.xml("codeintegrity", 3099, {"PolicyID": "{d2bda982-ccf6-4344-ac5b-0b44427b6816}"})])

    def test_app_policy(self):
        listed = "d2bda982-ccf6-4344-ac5b-0b44427b6816"
        config = {"policy_ids": [listed]}
        other = self.e.xml("codeintegrity", 3099, {"PolicyID": "{0283ac0f-fff1-49ae-ada1-8a933130cad6}"})
        self.fires("app-policy", [other], "high", config)
        self.silent("app-policy", [self.e.xml("codeintegrity", 3099, {"PolicyID": "{" + listed.upper() + "}"})], config)
        self.assertEqual("unevaluable", status(run([other]), "app-policy")["status"])  # no signed list

    def test_firewall_block(self):
        deny = self.e.connect(r"\device\harddiskvolume3\tools\n.exe", code=5157, origin="Rule Name")
        self.fires("firewall-block", [deny], "medium")
        inbound = self.e.connect(r"\device\harddiskvolume3\tools\n.exe", code=5157, direction="%%14592", origin="x")
        self.silent("firewall-block", [inbound])

    def test_firewall_change(self):
        self.fires("firewall-change", [self.e.xml("security", 4946, {"RuleId": "{0283ac0f-fff1-49ae-ada1-8a933130cad6}"})], "high")
        self.silent("firewall-change", [self.e.xml("security", 4719)])

    def test_defender_rule(self):
        image = {"Process Name": r"C:\Program Files\Office\winword.exe", "ID": "{d4f940ab-401b-4efc-aadc-ad5f3c50688a}"}
        self.fires("defender-rule", [self.e.xml("defender", 1121, image)], "medium")
        self.fires("defender-rule", [self.e.xml("defender", 1129, image)], "medium")  # a warn allowed through
        self.silent("defender-rule", [self.e.xml("defender", 1122, image)])  # audited only

    def test_protection_stale(self):
        config = {"update_max_days": 30}
        self.fires("protection-stale", [self.e.posture("windows_update_age_days", 40)], "medium", config)
        self.silent("protection-stale", [self.e.posture("windows_update_age_days", 10)], config)
        self.assertEqual("unevaluable", status(run([self.e.posture("windows_update_age_days", 40)]), "protection-stale")["status"])

    def test_alert_limit(self):
        programs = [self.e.sysmon_start(rf"C:\Tools\a{i}\p.exe", sha256=f"{i:064x}") for i in range(3)]
        with patch.object(alerts, "BUDGET", 2):
            out = run(programs)
        self.assertEqual("high", raised(out, "alert-limit")[0]["severity"])
        self.assertEqual(1, raised(out, "alert-limit")[0]["limit"]["overflowed"])
        self.assertEqual("evaluated", status(out, "alert-limit")["status"])
        self.silent("alert-limit", programs)

    def test_every_rule_is_covered(self):
        tested = {name.removeprefix("test_") for name in dir(self) if name.startswith("test_")}
        names = {"unknown-program": "unknown_program_from_sysmon", "collector-gap": "collector_gap_from_a_gap_entry",
                 "defender-off": "defender_off_from_event_and_posture", "service-overdue": "service_overdue_is_the_notifiers",
                 "defender-exclusion": "defender_exclusion_and_setting", "defender-setting": "defender_exclusion_and_setting"}
        for rule in alerts.RULES:
            self.assertIn(names.get(rule, rule.replace("-", "_")), tested, rule)

    def test_disabled_rule_is_unevaluable_and_silent(self):
        out = run([self.e.xml("defender", 5001)], {"disabled_rules": ["defender-off"]})
        self.assertEqual([], raised(out))
        self.assertEqual("Disabled by signed configuration.", status(out, "defender-off")["note"])


class Fixes(unittest.TestCase):
    def setUp(self):
        self.e = Events()

    def test_never_seen_self_signed_program_started_after_an_app_control_audit_event_alerts(self):
        """Blocker: App Control audit events from any policy must not turn the never-seen rule off."""
        other = "11111111-2222-3333-4444-555555555555"
        history = [self.e.audit(r"\Device\HarddiskVolume3\Old\other.exe", other, when=at(-600)),
                   self.e.signature(other, 1, when=at(-600))]
        # Sysmon only (the policy produced no audit event for this start): never seen, so it alerts.
        new = self.e.sysmon_start(r"C:\Tools\selfsigned.exe", sha256="cd" * 32)
        found = raised(run([*history, new]), "unknown-program")
        self.assertIn(r"C:\Tools\selfsigned.exe", [f["subject"] for f in found])
        # App Control reports a signature (self-signed) that its policy does not trust: still an alert, saying so.
        mine = "66666666-7777-8888-9999-000000000000"
        audited = [*history, self.e.audit(r"\Device\HarddiskVolume3\Tools\selfsigned2.exe", mine),
                   self.e.signature(mine, 1)]
        found = [f for f in raised(run(audited), "unknown-program") if "selfsigned2" in f["subject"]]
        self.assertEqual(1, len(found))

    def test_one_start_seen_by_sysmon_and_app_control_is_one_alert(self):
        activity = "66666666-7777-8888-9999-000000000000"
        events = [*learned(self.e), self.e.sysmon_start(r"C:\Tools\both.exe", pid=7),
                  self.e.audit(r"\Device\HarddiskVolume3\Tools\both.exe", activity, when=at(2)),
                  self.e.signature(activity, 1, when=at(2))]
        found = [f for f in raised(run(events), "unknown-program") if "both" in f["subject"]]
        self.assertEqual(1, len(found))
        self.assertEqual(1, found[0]["count"])
        self.assertEqual({"sysmon", "codeintegrity"}, {e["source"] for e in found[0]["evidence"]})
        self.assertIn("not allowed by the audit policy", found[0]["signature"])
        # A second start ten minutes later is a repeat of the same alert, not a new one.
        again = [*events, self.e.sysmon_start(r"C:\Tools\both.exe", when=at(600))]
        found = [f for f in raised(run(again), "unknown-program") if "both" in f["subject"]]
        self.assertEqual((1, 2), (len(found), found[0]["count"]))

    def test_unsigned_signature_detail_arriving_after_the_alert_updates_it(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "journal"
            journal.init(root)
            runner = alerts.Runner(root, SimpleNamespace(alerts={"enabled": True}, delivery={}))
            activity = "66666666-7777-8888-9999-000000000000"
            journal.append(root, [self.e.audit(r"\Device\HarddiskVolume3\Tools\late.exe", activity)])
            runner.update()
            journal.append(root, [self.e.signature(activity, 0)])
            runner.update()
            board = board_of(root)
            item, = board["open"]
            self.assertIn("unsigned.", item["meaning"])

    def test_the_runner_reads_the_drive_lookup_once_per_full_read(self):
        cfg, reads = SimpleNamespace(alerts={"enabled": True}, delivery={}), []

        def lookup():
            reads.append(1)
            return appcontrol.Drives({"c:": "\\device\\harddiskvolume3"})

        def refused():
            raise OSError(5, "Access is denied")
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "journal"
            journal.init(root)
            runner = alerts.Runner(root, cfg, devices=lookup)
            runner.update()
            runner.update()
            self.assertEqual((1, {"\\device\\harddiskvolume3": "c:"}), (len(reads), runner.evaluator.drives))
            failed = alerts.Runner(root, cfg, devices=refused).evaluator
            self.assertEqual((None, "OSError: [Errno 5] Access is denied"), (failed.drives, failed.drives_problem))
            plain = alerts.Runner(root, cfg).evaluator  # no reader: votes only, nothing to state
            self.assertEqual((None, None), (plain.drives, plain.drives_problem))

    def test_sysmon_start_without_sha256_alerts_on_path(self):
        out = run([self.e.sysmon_start(r"C:\Tools\nohash.exe", sha256=None)])
        found, = raised(out, "unknown-program")
        self.assertEqual("unavailable", found["hash_status"])
        self.assertIn("SHA256 unavailable", found["evidence"][0]["text"])
        many = [self.e.sysmon_start(rf"C:\Tools\n{i}.exe", sha256=None) for i in range(30)]
        self.assertIn("Sysmon records no SHA256 for most process starts", status(run(many), "unknown-program")["note"])
        hashed = [self.e.sysmon_start(rf"C:\Tools\h{i}.exe", sha256=f"{i:064x}") for i in range(30)]
        self.assertNotIn("no SHA256", status(run(hashed), "unknown-program")["note"])

    def test_device_paths_match_drive_paths(self):
        start = self.e.sysmon_start(r"C:\Tools\new.exe", pid=42)
        mapped = raised(run([*learned(self.e), start,
                             self.e.connect(r"\device\harddiskvolume3\tools\new.exe", pid=42, when=at(5))]),
                        "first-outbound")
        mapped = next(m for m in mapped if "new.exe" in m["subject"])
        self.assertEqual("high", mapped["severity"])
        self.assertNotIn("volume_status", mapped)  # the volume was learned from processes started there
        self.assertEqual(r"c:\tools\new.exe", mapped["subject"])
        single = raised(run([start, self.e.connect(r"\device\harddiskvolume3\tools\new.exe", pid=42, when=at(5))]),
                        "first-outbound")[0]
        self.assertEqual("unresolved", single["volume_status"])  # one process is not enough to learn a volume
        unmapped = raised(run([start, self.e.connect(r"\device\harddiskvolume3\tools\new.exe", pid=43, when=at(5))]),
                          "first-outbound")[0]
        self.assertEqual(("high", "unresolved"), (unmapped["severity"], unmapped["volume_status"]))
        other = raised(run([start, self.e.connect(r"\device\harddiskvolume3\other\new.exe", pid=43, when=at(5))]),
                       "first-outbound")[0]
        self.assertEqual("medium", other["severity"])

    def test_connection_recorded_before_the_start_is_upgraded(self):
        out = run([self.e.connect(r"\device\harddiskvolume3\tools\late.exe", when=at(60)),
                   self.e.sysmon_start(r"C:\Tools\late.exe", when=at(0))])
        self.assertEqual("high", raised(out, "first-outbound")[0]["severity"])

    def test_flood_of_one_rule_does_not_evict_another_and_totals_are_shown(self):
        # Distinct folders, hashes and parents: no flood shape repeats, so each is its own alert.
        flood = [self.e.sysmon_start(rf"C:\Users\owner\AppData\Local\Temp\d{i}\t.exe", sha256=f"{i:064x}", when=at(i))
                 for i in range(40)]
        exclusion = self.e.xml("defender", 5007, {"New Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x = 0x0"},
                               when=at(-3000))
        out = run([exclusion, *flood])
        block = valid_block(alerts.panel_alerts(rows(out), NOW))
        self.assertEqual(32, len(block["open"]))
        self.assertIn("defender-exclusion", [a["rule"] for a in block["open"]])
        self.assertIn("41 open", block["reason"])
        self.assertIn("Not shown: unknown-program 9.", block["reason"])
        note = next(r["note"] for r in block["rules"] if r["id"] == "unknown-program")
        self.assertTrue(note.startswith("Open alerts: 40. "), note)  # first: no cut can take it

    def test_the_longest_coverage_note_loses_nothing_it_says_was_not_read(self):
        """Every sentence at once, the drive problem at its 120-character cut and every letter unread: the whole note,
        with "Open alerts" before it, fits the contract's limit, so no gap in what was read is cut away."""
        ev = alerts.Evaluator({})
        ev.observed |= {"codeintegrity", "sysmon", "security"}
        ev.hashes = [False] * 30
        ev.seen_full = ev.unnamed = ev.outbound_full = True
        ev.drives_problem = "OSError: " + "x" * 300
        ev.letters_not_read = [f"{chr(c)}:" for c in range(ord("a"), ord("z") + 1)]
        for rule in ("unknown-program", "first-outbound"):
            with self.subTest(rule):
                ev.live[rule] = alerts.BUDGET
                status, note = ev.coverage(rule, {(rule, "overflow"), (rule, "flood")})
                shown = alerts.clean(f"Open alerts: {alerts.OPEN * 1000}. {note}", alerts.NOTE_LIMIT)
                for gap in ("Continuous coverage is unconfirmed.", "drive letters could not be read",
                            "Drive letters a:, b:", "z: could not be read: their device paths stay unresolved.",
                            "Budget full", "Flood collapse active", "index is full"):
                    self.assertIn(gap, shown)
                if rule == "unknown-program":
                    for gap in ("records no SHA256", "no usable path", "Removable media is not recorded"):
                        self.assertIn(gap, shown)
                self.assertTrue(shown.endswith(note), len(shown))  # nothing cut
                # the drive sentences come directly after the base sentence
                self.assertTrue(note.startswith("Evaluated available records. Continuous coverage is unconfirmed. "
                                                "This PC's drive letters could not be read ("), note)
        limit = json.loads((ROOT / "panel" / "snapshot.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(alerts.NOTE_LIMIT, limit["properties"]["alerts"]["properties"]["rules"]["items"]["properties"]
                         ["note"]["maxLength"])

    def test_repeating_critical_fact_is_one_alert_with_a_count(self):
        facts = [self.e.posture("defender_tamper", False, True, when=at(i * 3600)) for i in range(50)]
        found, = raised(run(facts, now=at(50 * 3600)), "defender-off")
        self.assertEqual((50, at(0), at(49 * 3600)), (found["count"], found["first"], found["last"]))

    def test_transient_component_failure_raises_no_gap(self):
        ev = alerts.Evaluator({})
        t0 = datetime(2026, 11, 1, 1, tzinfo=timezone.utc)
        failure = {"reason": "Invalid: journal writer busy", "at": t0.isoformat()}
        down = {"panel": {"state": "degraded", "reason": "busy", "last_failure": failure}}
        up = {"panel": {"state": "running", "reason": None, "last_failure": failure}}
        out = ev.evaluate(t0.isoformat(), components=down)
        for minutes in range(1, 15):
            out += ev.evaluate((t0 + timedelta(minutes=minutes)).isoformat(), components=up)
        self.assertEqual([], raised(out, "collector-gap"))

    def test_persistent_failure_raises_and_recovery_closes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "journal"
            journal.init(root)
            clock = [datetime(2026, 11, 1, 1, tzinfo=timezone.utc)]
            runner = alerts.Runner(root, SimpleNamespace(alerts={"enabled": True}, delivery={}),
                                   clock=lambda: clock[0].isoformat())
            down = {"scheduler": {"state": "degraded", "reason": "backup", "last_failure": None},
                    "security": {"state": "reading", "reason": None, "last_failure": None}}
            for _ in range(7):
                runner.update(down)
                clock[0] += timedelta(minutes=1)
            item, = board_of(root)["open"]
            self.assertEqual(("collector-gap", "high"), (item["rule"], item["severity"]))
            self.assertIn("scheduler", item["meaning"])
            runner.update({**down, "scheduler": {"state": "running", "reason": None, "last_failure": None}})
            block = board_of(root, clock[0].isoformat())
            self.assertEqual([], block["open"])
            self.assertIn("Condition cleared: scheduler", block["closed"][0]["outcome"])

    def test_disposition_takes_no_lock_and_reads_no_journal(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "journal"
            journal.init(root)
            journal.append(root, [self.e.xml("defender", 5013)])
            alerts.update(root, SimpleNamespace(alerts={"enabled": True}, delivery={}))
            item, = board_of(root)["open"]
            calls = []
            real = journal.inspect

            def counting(r, **kw):
                if kw.get("include_events"):
                    calls.append(r)
                return real(r, **kw)
            with journal.writer(root / "alerts-state"), patch.object(journal, "inspect", counting):
                alerts.disposition(root, item["id"], "acknowledged", None)
            self.assertEqual([], calls)

    def test_invalid_receipt_chain_is_an_alert(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "journal"
            journal.init(root)
            receipts = Path(tmp) / "exchange" / "receipts" / "000000000001.receipt"
            receipts.mkdir(parents=True)
            (receipts / "checkpoint.json").write_bytes(b"{}")
            cfg = SimpleNamespace(alerts={"enabled": True}, delivery={"exchange": str(Path(tmp) / "exchange"),
                                                                       "signers": str(Path(tmp) / "signers")})
            with patch("wardbook.custody.signed_receipt", side_effect=Invalid("signature or trusted signer verification failed")):
                alerts.update(root, cfg)
            block = board_of(root)
            item, = block["open"]
            self.assertEqual(("receipt-chain", "high"), (item["rule"], item["severity"]))
            self.assertIn("signature or trusted signer verification failed", item["evidence"][0]["text"])
            rule = {r["id"]: r for r in block["rules"]}["checkpoint-overdue"]
            self.assertEqual("unevaluable", rule["status"])

    def test_severity_change_updates_the_existing_alert(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "journal"
            journal.init(root)
            journal.append(root, [self.e.sysmon_start(rf"C:\work\p{i}.exe", sha256=f"{i:064x}") for i in range(5)])
            alerts.update(root, SimpleNamespace(alerts={"enabled": True}, delivery={}))
            before = {a["id"]: a["severity"] for a in board_of(root)["open"]}
            self.assertEqual({"medium"}, set(before.values()))
            alerts.update(root, SimpleNamespace(alerts={"enabled": True, "developer_zone": r"C:\work"}, delivery={}))
            events = [r["evidence"] for r in journal.inspect(root, include_events=True).events]
            self.assertEqual(5, sum(e["action"] == "raised" for e in events))
            self.assertEqual(5, sum(e["action"] == "updated" for e in events))
            after = {a["id"]: a["severity"] for a in board_of(root)["open"]}
            self.assertEqual((set(before), {"low"}), (set(after), set(after.values())))

    def test_zone_paths_are_normalised_and_refused_over_user_folders(self):
        zone = {"developer_zone": r"C:\work"}
        escape_ = raised(run([self.e.sysmon_start(r"C:\work\..\Users\owner\Downloads\x.exe")], zone))[0]
        self.assertEqual("high", escape_["severity"])
        self.assertEqual("info", raised(run([self.e.sysmon_start(r"C:\WORK\sub\x.exe")], zone))[0]["severity"])
        for bad in (r"C:\Users\owner", r"C:\Users\owner\Downloads", r"C:\Users\owner\Desktop\proj",
                    r"C:\Users\owner\AppData\Local", r"C:\Windows", r"C:\Users\owner\SOURCE~1\src"):
            with self.subTest(bad=bad), self.assertRaises(Invalid):
                alerts.validate_config({"enabled": True, "developer_zone": bad}, "windows")
        self.assertEqual(r"C:\Users\owner\source", alerts.validate_config(
            {"enabled": True, "developer_zone": r"C:\Users\owner\source"}, "windows")["developer_zone"])

    def test_short_names_count_as_the_more_severe_location(self):
        found = raised(run([self.e.sysmon_start(r"C:\Users\owner\DOWNLO~1\x.exe")]))[0]
        self.assertEqual("high", found["severity"])

    def test_removable_media_is_stated_unevaluated(self):
        note = status(run([self.e.sysmon_start(r"C:\Tools\a.exe")]), "unknown-program")["note"]
        self.assertIn("Removable media is not recorded", note)

    def test_locate(self):
        self.assertEqual(("c:", "\\users\\b\\x.exe"), alerts.locate(r"\\?\C:\Users\a\..\b\.\X.EXE"))
        self.assertEqual(("\\device\\harddiskvolume3", "\\x.exe"), alerts.locate(r"\Device\HarddiskVolume3\x.exe "))
        self.assertEqual(("c:", "\\x"), alerts.locate("C:/x"))
        self.assertIsNone(alerts.locate(""))


def item_novelty(root):
    """The novelty last recorded for the one threat alert of a journal."""
    recorded = [r["evidence"]["fields"] for r in journal.inspect(root, include_events=True).events
                if r["evidence"].get("source") == alerts.SOURCE and r["evidence"]["action"] in ("raised", "updated")
                and r["evidence"]["fields"].get("rule") == "malware"]
    return recorded[-1].get("novelty", 0)


def board_of(root, now=None):
    return valid_block(alerts.panel_alerts(journal.inspect(root, include_events=True).events, now or alerts.utc_now()))


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.e = Events()
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "journal"
        journal.init(self.root)
        self.cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})

    def test_lifecycle_persists_and_replay_is_idempotent(self):
        journal.append(self.root, [self.e.xml("defender", 5013), self.e.xml("defender", 5013, when=at(60))])
        self.assertGreater(alerts.update(self.root, self.cfg), 0)
        self.assertEqual(0, alerts.update(self.root, self.cfg))  # a new full read derives the same records
        item, = board_of(self.root)["open"]
        self.assertEqual("high", item["severity"])
        self.assertIn("Seen 2 times", item["meaning"])
        alerts.disposition(self.root, item["id"], "acknowledged", None)
        alerts.update(self.root, self.cfg)
        self.assertEqual({"changed": False}, alerts.disposition(self.root, item["id"], "acknowledged", None))
        self.assertIn("Acknowledged", board_of(self.root)["open"][0]["advice"][0])
        alerts.disposition(self.root, item["id"], "closed", "Reviewed")
        alerts.update(self.root, self.cfg)
        block = board_of(self.root)
        self.assertEqual(([], "Reviewed"), (block["open"], block["closed"][0]["outcome"]))
        self.assertEqual({"changed": False}, alerts.disposition(self.root, item["id"], "closed", None))
        # The same evidence after a close is not a new alert; a new occurrence is.
        self.assertEqual(0, alerts.update(self.root, self.cfg))
        journal.append(self.root, [self.e.xml("defender", 5013, when=at(7200))])
        alerts.update(self.root, self.cfg)
        self.assertEqual(1, len(board_of(self.root)["open"]))
        with self.assertRaisesRegex(Invalid, "missing or ambiguous"):
            alerts.disposition(self.root, "0" * 32, "closed", None)

    def test_second_and_third_pass_do_not_read_the_whole_journal(self):
        calls = []
        real = journal.inspect

        def counting(root, **kw):
            if kw.get("include_events"):
                calls.append(root)
            return real(root, **kw)
        with patch.object(journal, "inspect", counting):
            runner = alerts.Runner(self.root, self.cfg)
            for i in range(3):
                journal.append(self.root, [self.e.sysmon_start(rf"C:\Tools\p{i}.exe", sha256=f"{i:064x}")])
                runner.update()
        self.assertEqual(1, len(calls))
        self.assertEqual(3, len(board_of(self.root)["open"]))

    def test_first_seen_index_is_bounded_and_says_so(self):
        with patch.object(alerts, "PROGRAMS", 4):
            out = run([self.e.sysmon_start(rf"C:\Tools\b{i}.exe", sha256=f"{i:064x}") for i in range(6)])
        self.assertEqual(6, len(raised(out, "unknown-program")))  # beyond the index a program alerts as new
        self.assertIn("first-seen index is full", status(out, "unknown-program")["note"])

    def test_open_alerts_are_bounded_and_every_subject_left_out_is_a_member(self):
        programs = [self.e.sysmon_start(rf"C:\Tools\o{i}.exe", sha256=f"{i:064x}") for i in range(6)]
        with patch.object(alerts, "OPEN", 3):
            out = run(programs)
        self.assertEqual(3, len(raised(out, "unknown-program")))  # no room at the overall limit: not opened
        limit, = raised(out, "alert-limit")
        self.assertEqual(3, limit["limit"]["overflowed"])
        self.assertEqual([rf"\tools\o{i}.exe" for i in range(3, 6)],
                         [e["fields"]["subject"] for e in out if e["action"] == "member"
                          and e["fields"]["alert"] == limit["alert"]])
        with patch.object(alerts, "BUDGET", 3):  # the rule's budget: its overflow alert counts the rest
            out = run(programs)
        found = raised(out, "unknown-program")
        overflow, = [f for f in found if "More unknown-program subjects" in f["subject"]]
        self.assertEqual((4, 3), (len(found), overflow["count"]))
        self.assertEqual(3, sum(e["action"] == "member" and e["fields"]["alert"] == overflow["alert"] for e in out))

    def test_hostile_and_maximal_subjects_give_a_valid_block_without_command_lines(self):
        hostile = "<script>alert(1)</script></script><!--&amp;\u2028\u2029\u202e\u200b\ufeff"
        image = "C:\\" + hostile + "\U0001F600" * 2000
        image = image[:2048]
        start = self.e.sysmon_start(image)
        self.assertEqual(image, start["fields"]["image"])
        planted = {"key": sha(b"planted"), "source": "sysmon", "class": "executions", "action": "process_start",
                   "event": "1", "basis": "observed", "occurred": AT, "epoch": "test.1",
                   "fields": {"image": r"C:\Tools\m.exe", "sha256": H, "command_line": MARKER,
                              "parent_command_line": MARKER, "script_block_text": MARKER, "environment": MARKER}}
        script = self.e.xml("powershell", 4104, {"ScriptBlockText": MARKER, "ScriptBlockId": "{11111111-2222-3333-4444-555555555555}",
                                                 "MessageNumber": "1", "MessageTotal": "1"})
        deny = self.e.connect("C:\\" + hostile * 40, code=5157, origin=hostile * 10)
        out = run([start, planted, script, deny])
        self.assertNotIn(MARKER, json.dumps(out, ensure_ascii=False))
        block = valid_block(alerts.panel_alerts(rows(out), NOW))
        self.assertNotIn(MARKER, json.dumps(block, ensure_ascii=False))
        subjects = [a["meaning"] for a in block["open"]]
        self.assertTrue(any("<script>" in s for s in subjects))
        self.assertTrue(all(len(a["meaning"]) <= 800 for a in block["open"]))

    def test_unreadable_alert_records_are_counted_not_shown(self):
        bad = {"seq": "1", "evidence": {"source": alerts.SOURCE, "class": "alerts", "action": "raised",
                                        "key": sha(b"x"), "fields": {"alert": "f" * 64, "rule": "nope"}}}
        status_row = {"seq": "2", "evidence": {"source": alerts.SOURCE, "class": "alerts", "action": "rule_status",
                                               "key": sha(b"y"), "fields": {"rule": "malware", "status": "reduced",
                                                                            "note": "x\x00y"}}}
        block = valid_block(alerts.panel_alerts([bad, status_row], NOW))
        self.assertIn("1 alert records could not be read", block["reason"])

    def test_options(self):
        for bad in ({"enabled": 1}, {"enabled": True, "disabled_rules": ["bogus"]},
                    {"enabled": True, "intelligence_max_days": False}, {"enabled": True, "policy_ids": ["x"]}):
            with self.subTest(bad=bad), self.assertRaises(Invalid):
                alerts.validate_config(bad, "windows")
        with self.assertRaises(Invalid):
            alerts.validate_config({"enabled": True}, "linux")
        self.assertEqual({}, alerts.validate_config({}, "linux"))


class SecondReview(unittest.TestCase):
    """The second review's attack scenarios, each with the fixed behaviour."""

    def setUp(self):
        self.e = Events()
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "journal"
        journal.init(self.root)
        self.cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})

    def index(self):
        return json.loads((self.root / "alerts-state" / "index.json").read_text(encoding="utf-8"))

    def test_new_hash_at_an_acknowledged_path_is_visible_again_with_its_hash(self):
        path = r"C:\Users\owner\Downloads\tool.exe"
        runner = alerts.Runner(self.root, self.cfg)
        journal.append(self.root, [self.e.sysmon_start(path, sha256="aa" * 32)])
        runner.update()
        item, = board_of(self.root)["open"]
        alerts.disposition(self.root, item["id"], "acknowledged", None)
        runner.update()
        # Repeats of what was acknowledged stay quiet: they only raise the count, and the evidence sample fills up.
        journal.append(self.root, [self.e.sysmon_start(path, sha256="aa" * 32, when=at(60 * i)) for i in range(1, 12)])
        runner.update()
        item, = board_of(self.root)["open"]
        self.assertIn("Acknowledged", item["advice"][0])
        self.assertIn("Seen 12 times", item["meaning"])
        # A different file at the same path: unacknowledged again, its hash kept and first.
        journal.append(self.root, [self.e.sysmon_start(path, sha256="bb" * 32, when=at(900))])
        runner.update()
        item, = board_of(self.root)["open"]
        self.assertNotIn("Acknowledged", item["advice"][0])
        self.assertTrue(item["meaning"].startswith("Reopened: materially new since the acknowledgement: another SHA256 "
                                                   + "bb" * 32))
        self.assertIn("bb" * 32 + ", " + "aa" * 32, item["evidence"][0]["text"])
        self.assertIn("New: Sysmon process start", item["evidence"][1]["text"])
        self.assertFalse(next(iter(self.index()["open"].values()))["acknowledged"])
        # The owner can acknowledge the new state; a reseeded evaluator agrees.
        alerts.disposition(self.root, item["id"], "acknowledged", None)
        self.assertEqual(0, alerts.update(self.root, self.cfg))
        self.assertIn("Acknowledged", board_of(self.root)["open"][0]["advice"][0])
        # A first outbound connection and a return after a long absence are materially new too.
        journal.append(self.root, [self.e.connect(path, when=at(1000))])
        alerts.update(self.root, self.cfg)
        program = next(a for a in board_of(self.root)["open"] if a["rule"] == "unknown-program")
        self.assertIn("a first outbound connection", program["meaning"])
        alerts.disposition(self.root, program["id"], "acknowledged", None)
        later = (datetime(2026, 11, 1, 1, tzinfo=timezone.utc) + timedelta(days=40)).strftime("%Y-%m-%dT%H:%M:%SZ")
        journal.append(self.root, [self.e.sysmon_start(path, sha256="bb" * 32, when=later)])
        alerts.update(self.root, self.cfg)
        program = next(a for a in board_of(self.root, later)["open"] if a["rule"] == "unknown-program")
        self.assertIn("days without one", program["meaning"])

    def test_distinct_hashes_beyond_the_cap_are_counted_never_evicted_by_routine_evidence(self):
        path = r"C:\Tools\swap.exe"
        events = [self.e.sysmon_start(path, sha256=f"{i:064x}", when=at(i)) for i in range(1, 12)]
        events += [self.e.sysmon_start(path, sha256=f"{11:064x}", when=at(100 + i)) for i in range(20)]
        found, = raised(run(events), "unknown-program")
        self.assertEqual(alerts.HASHES, len(found["facts"]["hashes"]))
        self.assertEqual((f"{11:064x}", 3), (found["facts"]["hashes"][0], found["facts"]["more"]))
        block = valid_block(alerts.panel_alerts(rows(run(events)), NOW))
        texts = " ".join(e["text"] for e in block["open"][0]["evidence"])
        self.assertIn("3 more not retained", texts)
        self.assertIn(f"{11:064x}", texts)

    def test_a_flood_collapses_and_later_programs_stay_visible(self):
        flood = [self.e.sysmon_start(rf"C:\Users\owner\AppData\Local\Temp\copy{i}.exe", sha256="cc" * 32,
                                     when=at(i % 3000)) for i in range(2048)]
        exclusion = self.e.xml("defender", 5007, {"New Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x = 0x0"},
                               when=at(3100))
        real = self.e.sysmon_start(r"C:\Tools\real.exe", sha256="dd" * 32, when=at(3200))
        out = run([*flood, exclusion, real], now=at(3600))
        self.assertLessEqual(len(raised(out)), 13)
        block = valid_block(alerts.panel_alerts(rows(out), at(3600)))
        subjects = " ".join(a["meaning"] for a in block["open"])
        self.assertIn("defender-exclusion", [a["rule"] for a in block["open"]])
        self.assertIn(r"C:\Tools\real.exe", subjects)
        flood_item, = [a for a in block["open"] if "sharing one hash" in a["meaning"]]
        self.assertIn(f"Flood: {2048 - alerts.FLOOD_AT} new subjects", flood_item["meaning"])
        self.assertIn(f"1 flood alerts count {2048 - alerts.FLOOD_AT} similar new subjects.", block["reason"])
        note = next(r["note"] for r in block["rules"] if r["id"] == "unknown-program")
        self.assertIn("Flood collapse active", note)

    def test_the_limit_never_closes_an_unacknowledged_medium_alert_and_lists_what_it_refused(self):
        """Third review, finding 2: room only from flood, info or acknowledged alerts; else the new one is refused."""
        protected = self.e.xml("security", 4719, when=at(0))  # an unacknowledged high alert of another rule
        programs = [self.e.sysmon_start(rf"C:\Tools\p{i}\x.exe", sha256=f"{i:064x}", when=at(10 + i)) for i in range(5)]
        exclusion = self.e.xml("defender", 5007, {"New Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x = 0x0"},
                               when=at(100))
        critical = self.e.posture("defender_realtime", False, True, when=at(100))
        with patch.object(alerts, "OPEN", 4), patch.object(alerts, "BUDGET", 3):
            out = run([protected, *programs, exclusion], now=at(200))
        self.assertEqual([], [e for e in out if e["action"] == "closed"])  # the medium alerts stay open
        self.assertEqual([], raised(out, "defender-exclusion"))  # no room: not opened...
        limit, = raised(out, "alert-limit")
        self.assertEqual("high", limit["severity"])  # ...but counted in the limit alert
        refused, = [e["fields"] for e in out if e["action"] == "member" and e["fields"]["alert"] == limit["alert"]]
        self.assertEqual("defender-exclusion", refused["rule"])
        self.assertIn("A new high defender-exclusion alert was not opened", " ".join(e["text"] for e in limit["evidence"]))
        block = valid_block(alerts.panel_alerts(rows(out), at(200)))
        self.assertTrue(block["reason"].startswith("6 open:"), block["reason"])
        self.assertIn("Alert limit reached: 3 new subjects got no alert of their own", block["reason"])
        note = next(r["note"] for r in block["rules"] if r["id"] == "unknown-program")
        self.assertIn("Budget full", note)
        item = next(a for a in block["open"] if a["rule"] == "alert-limit")
        self.assertIn("wardbook alert-members <journal> --alert " + item["id"], " ".join(item["advice"]))
        self.assertIn("audit-policy", [a["rule"] for a in block["open"]])
        # Info alerts (inside the developer zone) make room, oldest first.
        zone = [self.e.sysmon_start(rf"C:\work\z{i}\x.exe", sha256=f"{i:064x}", when=at(10 + i)) for i in range(3)]
        ev = alerts.Evaluator({"developer_zone": r"C:\work"})
        with patch.object(alerts, "OPEN", 4), patch.object(alerts, "BUDGET", 3):
            for record in rows([protected, *zone, critical]):
                ev.add(record)
        closed = [g for g in ev.groups.values() if g.closed]
        self.assertEqual([(r"\work\z0\x.exe", "limit")], [(g.subject.casefold()[2:], g.by) for g in closed])
        self.assertTrue(any(g.rule == "defender-off" and not g.closed for g in ev.groups.values()))

    def test_the_limit_closes_an_acknowledged_alert_and_raises_the_new_one(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        with patch.object(alerts, "OPEN", 3), patch.object(alerts, "BUDGET", 3):
            journal.append(self.root, [self.e.sysmon_start(rf"C:\Tools\a{i}\x.exe", sha256=f"{i:064x}", when=at(i))
                                       for i in range(3)])
            alerts.update(self.root, cfg)
            oldest = min(board_of(self.root)["open"], key=lambda a: a["opened"])
            alerts.disposition(self.root, oldest["id"], "acknowledged", None)
            journal.append(self.root, [self.e.xml("defender", 5013, when=at(60))])
            alerts.update(self.root, cfg)
            alerts.update(self.root, cfg)
        block = board_of(self.root)
        self.assertIn("tamper-blocked", [a["rule"] for a in block["open"]])
        self.assertNotIn(oldest["id"], [a["id"] for a in block["open"]])
        self.assertIn("to make room for a high tamper-blocked alert", block["closed"][0]["outcome"])

    def test_a_reused_process_id_does_not_teach_a_volume_or_unlock_a_developer_zone(self):
        zone = {"developer_zone": r"D:\dev"}
        # An earlier process on D: had ID 42; the connection of a later process (C:, also ID 42) is folded before
        # that later process's own start, as journal order allows.
        earlier = self.e.sysmon_start(r"D:\dev\evil.exe", sha256="a1" * 32, pid=42, when=at(0))
        connect = self.e.connect(r"\device\harddiskvolume3\dev\evil.exe", pid=42, when=at(300))
        later = self.e.sysmon_start(r"C:\dev\evil.exe", sha256="a2" * 32, pid=42, when=at(200))
        audit = self.e.audit(r"\Device\HarddiskVolume3\dev\evil.exe", "66666666-7777-8888-9999-000000000001", when=at(310))
        for history in ([earlier, connect, later], [earlier, connect], [*learned(self.e), earlier, connect]):
            with self.subTest(len(history)):
                found = [f for f in raised(run([*history, audit], zone), "unknown-program")
                         if f["evidence"][0]["source"] == "codeintegrity" or "App Control" in f["evidence"][-1]["text"]]
                self.assertTrue(found)
                self.assertNotEqual("info", found[0]["severity"])
        # Consistent evidence from two processes does establish D:, and then the zone applies.
        found = raised(run([*learned(self.e, drive="D"), audit], zone), "unknown-program")
        self.assertEqual("info", next(f for f in found if "evil" in f["subject"])["severity"])

    def test_this_pc_s_records_take_the_drive_lookup_and_imports_keep_the_votes(self):
        """Reviewer's probe p11/nosysmon.py: without Sysmon no vote ever resolves a volume, so a developer-zone build
        on this PC was an unresolved, medium unknown program. The drive lookup is authoritative for this PC's own
        (live) records; an import of the same events keeps the votes."""
        zone = {"developer_zone": r"D:\dev"}
        lookup = appcontrol.Drives({"c:": r"\device\harddiskvolume3", "d:": r"\device\harddiskvolume4"})
        build = self.e.audit(r"\Device\HarddiskVolume4\dev\app\app.exe", "77777777-7777-8888-9999-000000000001")
        found, = raised(run([live(build)], zone, devices=lookup), "unknown-program")
        self.assertEqual(("info", None), (found["severity"], found.get("volume_status")))
        out = self.e.connect(r"\device\harddiskvolume3\tools\n.exe")
        found, = raised(run([live(out)], devices=lookup), "first-outbound")
        self.assertEqual((r"c:\tools\n.exe", None), (found["subject"], found.get("volume_status")))
        # Votes are not consulted for this PC once the lookup was read: two processes saying E: change nothing.
        found = raised(run([*map(live, learned(self.e, drive="E", volume=r"\device\harddiskvolume4")), live(build)],
                           zone, devices=lookup), "unknown-program")
        self.assertEqual("info", next(f for f in found if "app.exe" in f["subject"])["severity"])
        # A volume of this PC the lookup does not hold stays unresolved, whatever the votes say.
        other = self.e.audit(r"\Device\HarddiskVolume9\dev\app\b.exe", "77777777-7777-8888-9999-000000000002")
        found = raised(run([*map(live, learned(self.e, drive="D", volume=r"\device\harddiskvolume9")), live(other)],
                           zone, devices=lookup), "unknown-program")
        hit = next(f for f in found if "b.exe" in f["subject"])
        self.assertEqual(("medium", "unresolved"), (hit["severity"], hit["volume_status"]))
        # Imported records (another PC, or an export) keep the votes, lookup or not.
        found, = raised(run([build], zone, devices=lookup), "unknown-program")
        self.assertEqual(("medium", "unresolved"), (found["severity"], found["volume_status"]))
        found = raised(run([*learned(self.e, drive="D", volume=r"\device\harddiskvolume4"), build], zone,
                           devices=lookup), "unknown-program")
        self.assertEqual("info", next(f for f in found if "app.exe" in f["subject"])["severity"])

    def test_a_failed_drive_lookup_keeps_the_votes_and_says_why(self):
        zone, why = {"developer_zone": r"D:\dev"}, "OSError: [WinError 5] Access is denied"
        build = live(self.e.audit(r"\Device\HarddiskVolume4\dev\app\app.exe", "77777777-7777-8888-9999-000000000003"))
        out = live(self.e.connect(r"\device\harddiskvolume3\tools\n.exe"))
        entries = run([build, out], zone, devices_problem=why)
        found, = raised(entries, "unknown-program")
        self.assertEqual(("medium", "unresolved"), (found["severity"], found["volume_status"]))
        for rule in ("unknown-program", "first-outbound"):
            self.assertIn(f"This PC's drive letters could not be read ({why})", status(entries, rule)["note"])
        found = raised(run([*map(live, learned(self.e, drive="D", volume=r"\device\harddiskvolume4")), build], zone,
                           devices_problem=why), "unknown-program")
        self.assertEqual("info", next(f for f in found if "app.exe" in f["subject"])["severity"])  # as before

    def test_an_ambiguous_device_is_dropped_and_unread_letters_are_stated(self):
        zone = {"developer_zone": r"D:\dev"}
        build = live(self.e.audit(r"\Device\HarddiskVolume4\dev\app\app.exe", "77777777-7777-8888-9999-000000000004"))
        out = live(self.e.connect(r"\device\harddiskvolume3\tools\n.exe"))
        # D: and E: both name volume 4 (the last letter used to win): neither is believed, the path stays unresolved.
        two = appcontrol.Drives({"c:": r"\device\harddiskvolume3", "d:": r"\device\harddiskvolume4",
                                 "e:": r"\device\harddiskvolume4"}, ["F:", "G:"])
        entries = run([build, out], zone, devices=two)
        found = next(f for f in raised(entries, "unknown-program") if "app.exe" in f["subject"])
        self.assertEqual(("medium", "unresolved"), (found["severity"], found["volume_status"]))
        self.assertEqual(r"c:\tools\n.exe", raised(entries, "first-outbound")[0]["subject"])  # volume 3: one letter
        for rule in ("unknown-program", "first-outbound"):
            self.assertIn("Drive letters F:, G: could not be read: their device paths stay unresolved.",
                          status(entries, rule)["note"])

    def test_the_same_path_on_another_volume_is_a_separate_observation(self):
        start = self.e.sysmon_start(r"C:\Tools\same.exe", sha256="b1" * 32, pid=7, when=at(0))
        other = self.e.audit(r"\Device\HarddiskVolume4\Tools\same.exe", "66666666-7777-8888-9999-000000000002", when=at(30))
        found, = [f for f in raised(run([*learned(self.e, "D", r"\device\harddiskvolume4"), start, other]),
                                    "unknown-program") if "same" in f["subject"]]
        self.assertEqual(2, found["count"])
        self.assertEqual({"sysmon", "codeintegrity"}, {e["source"] for e in found["evidence"]})
        self.assertIn("the same path on volume d:", found["novel"])
        unresolved = self.e.audit(r"\Device\HarddiskVolume9\Tools\same.exe", "66666666-7777-8888-9999-000000000003",
                                  when=at(30))
        found, = raised(run([start, unresolved]), "unknown-program")
        self.assertEqual(2, found["count"])  # not provably the same file
        mapped = self.e.audit(r"\Device\HarddiskVolume3\Tools\same.exe", "66666666-7777-8888-9999-000000000004",
                              when=at(30))
        found, = [f for f in raised(run([*learned(self.e), start, mapped]), "unknown-program") if "same" in f["subject"]]
        self.assertEqual(1, found["count"])  # the same full path, volume included: one start

    def test_a_long_reason_keeps_the_totals_and_names_what_it_leaves_out(self):
        board = alerts.Board()
        board.statuses = {"malware": {"id": "malware", "status": "reduced", "note": "x"}}
        for n, rule in enumerate(alerts.RULES):
            for i in range(3):
                board.open[f"{n:02d}{i:062d}"] = {"rank": 1, "last_t": i, "id": f"{n:02d}{i:030d}", "rule": rule,
                                                   "acked": None, "novelty": 0, "novel": None, "kind": None,
                                                   "flood": 0, "limit": (4, 2) if rule == "alert-limit" else None,
                                                   "severity": "high", "title": "t", "opened": AT, "meaning": "m",
                                                   "evidence": [], "advice": ["a"]}
        board.unreadable = 3
        block = board.block(NOW)
        reason = block["reason"]
        self.assertLessEqual(len(reason), 300)
        self.assertTrue(reason.startswith(f"{3 * len(alerts.RULES)} open: {3 * len(alerts.RULES)} high. 32 shown, "
                                          f"{3 * len(alerts.RULES) - 32} not shown. Alert limit reached: 4 new"), reason)
        self.assertRegex(reason, r"Not shown: .* and [0-9]+ more rules\.$")

    def forged_msi(self, n, when=AT):
        """An MsiInstaller record any user could write to the Application log, malformed so the adapter rejects it."""
        text = (f'<Event xmlns="{NS}"><System><Provider Name="MsiInstaller"/><EventID>1033</EventID>'
                f'<TimeCreated SystemTime="{when}"/><EventRecordID>{n}</EventRecordID><Channel>Application</Channel>'
                f"</System><EventData><Data>Forged</Data><Data>1.0</Data></EventData></Event>")
        ev, = windows_xml.decode_xml(text.encode("utf-8"), "test.1", CFG, owner="msi")
        self.assertEqual(("input_rejected", "msi"), (ev["action"], ev["source"]))
        return ev

    def test_a_forged_msi_record_is_medium_and_only_repetition_escalates(self):
        found, = raised(run([self.forged_msi(1)]), "collector-gap")
        self.assertEqual("medium", found["severity"])
        burst = [self.forged_msi(n, when=at(n * 60)) for n in range(1, alerts.REJECT_BURST + 1)]
        found, = raised(run(burst, now=at(3600)), "collector-gap")
        self.assertEqual(("high", alerts.REJECT_BURST), (found["severity"], found["count"]))
        spread = [self.forged_msi(n, when=at(n * 3600)) for n in range(1, alerts.REJECT_BURST + 1)]
        found, = raised(run(spread, now=at(11 * 3600)), "collector-gap")
        self.assertEqual("medium", found["severity"])  # grouped into one alert, rate-limited by its count

    def service(self, action, when):
        self.e.n += 1
        return {"key": sha(canonical(["service-test", self.e.n])), "source": "service", "action": action,
                "class": "health", "basis": "observed", "occurred": when, "record": "service",
                "fields": {"source": "service", "state": "healthy" if action == "service_started" else "unknown",
                           "interval_start": when, "interval_end": when}}

    def test_sysmon_stops_alert_only_without_an_explanation(self):
        stop = lambda s: self.e.xml("sysmon", 4, {"State": "Stopped"}, when=at(s))  # noqa: E731
        start = lambda s: self.e.xml("sysmon", 4, {"State": "Started"}, when=at(s))  # noqa: E731
        expected = {"service restart": [self.service("service_stopped", at(5)), self.service("service_started", at(40)),
                                        stop(0), start(30)],
                    "shutdown": [self.service("service_stopped", at(5)), self.service("service_started", at(600)),
                                 stop(0), start(590)]}
        for name, events in expected.items():
            with self.subTest(name):
                self.assertEqual([], raised(run(events, now=at(7200)), "collector-gap"))
        unexplained = {"restarted late": [stop(0), start(400)], "no restart": [stop(0)],
                       "service stop without its return": [self.service("service_stopped", at(5)),
                                                           self.service("service_started", at(600)), stop(0)]}
        for name, events in unexplained.items():
            with self.subTest(name):
                found, = raised(run(events, now=at(7200)), "collector-gap")
                self.assertEqual("high", found["severity"])
                self.assertIn("Sysmon reported its service stopped", found["evidence"][0]["text"])
        ev = alerts.Evaluator({})  # not judged before its grace period has passed
        for n, record in enumerate(rows([stop(0)]), 1):
            ev.add(record)
        self.assertEqual([], raised(ev.evaluate(at(100)), "collector-gap"))
        self.assertEqual(1, len(raised(ev.evaluate(at(1000)), "collector-gap")))

    def test_a_quick_sysmon_restart_is_a_low_alert_and_repetition_escalates(self):
        """Third review, finding 3: a stop and a start within 60 s is not silent."""
        stop = lambda s: self.e.xml("sysmon", 4, {"State": "Stopped"}, when=at(s))  # noqa: E731
        start = lambda s: self.e.xml("sysmon", 4, {"State": "Started"}, when=at(s))  # noqa: E731
        found, = raised(run([stop(0), start(30)], now=at(7200)), "collector-gap")
        self.assertEqual(("info", "Sysmon collector restarted"), (found["severity"], found["subject"]))
        self.assertEqual(f"Sysmon stopped at {at(0)} and started again at {at(30)}, 30 s later: nothing was recorded "
                         f"by Sysmon in between.", found["evidence"][0]["text"])
        block = valid_block(alerts.panel_alerts(rows(run([stop(0), start(30)], now=at(7200))), at(7200)))
        self.assertEqual("low", block["open"][0]["severity"])
        ev = alerts.Evaluator({})  # judged after SHUTDOWN_NEAR, so that a later wardbook service stop can explain it
        for record in rows([stop(0), start(30)]):
            ev.add(record)
        self.assertEqual([], raised(ev.evaluate(at(60)), "collector-gap"))
        again = [stop(0), start(30), stop(3600), start(3610), stop(90000), start(90005)]
        found, = raised(run(again, now=at(100000)), "collector-gap")
        self.assertEqual(("medium", 3), (found["severity"], found["count"]))
        self.assertIn("Restarts within a day: 2.", " ".join(e["text"] for e in found["evidence"]))

    def test_an_unparseable_policy_id_is_an_unknown_policy_change(self):
        config = {"policy_ids": ["d2bda982-ccf6-4344-ac5b-0b44427b6816"]}
        bad = self.e.xml("codeintegrity", 3099, {"PolicyID": "{not-a-policy}"})
        self.assertNotIn("policy_id", bad["fields"])
        found, = raised(run([bad], config), "app-policy")
        self.assertEqual(("high", "Policy with an unreadable ID"), (found["severity"], found["subject"]))
        missing = self.e.xml("codeintegrity", 3099, {})
        self.assertEqual(1, len(raised(run([missing], config), "app-policy")))

    def test_hostile_maximal_flood_and_reopened_alerts_give_a_valid_block(self):
        hostile = "<script>alert(1)</script><!--&amp;\u2028\u2029\u202e\u200b\ufeff"
        folder = ("C:\\Users\\owner\\Downloads\\" + hostile + "\U0001F600" * 1000)[:1900]
        claims = {"Signature": hostile * 20, "SignatureStatus": hostile, "Signed": "true"}
        starts = [self.e.sysmon_start(folder + rf"\c{i}.exe", sha256="ab" * 32, when=at(i), **claims)
                  for i in range(alerts.FLOOD_AT + 4)]
        starts.append(self.e.sysmon_start(folder + r"\c0.exe", sha256="cd" * 32, when=at(50), **claims))
        planted = {"key": sha(b"planted-2"), "source": "sysmon", "class": "executions", "action": "process_start",
                   "event": "1", "basis": "observed", "occurred": AT, "epoch": "test.1",
                   "fields": {"image": folder + r"\c1.exe", "sha256": "ef" * 32, "command_line": MARKER,
                              "parent_command_line": MARKER, "signer_claimed": hostile}}
        out = run([*starts, planted])
        self.assertNotIn(MARKER, json.dumps(out, ensure_ascii=False))
        block = valid_block(alerts.panel_alerts(rows(out), NOW))
        self.assertNotIn(MARKER, json.dumps(block, ensure_ascii=False))
        self.assertTrue(any("Flood:" in a["meaning"] for a in block["open"]))
        self.assertTrue(any("another SHA256" in e["text"] or "New:" in e["text"]
                            for a in block["open"] for e in a["evidence"]))

    def test_another_signature_state_from_the_same_reporter_is_materially_new(self):
        path = r"C:\Tools\signed.exe"
        valid = self.e.sysmon_start(path, Signature="Example Corp", SignatureStatus="Valid", Signed="true")
        same = self.e.sysmon_start(path, when=at(60), Signature="Example Corp", SignatureStatus="Valid", Signed="true")
        broken = self.e.sysmon_start(path, when=at(120), Signature="Example Corp", SignatureStatus="Expired",
                                     Signed="true")
        self.assertNotIn("novel", raised(run([valid, same]), "unknown-program")[0])
        found, = raised(run([valid, same, broken]), "unknown-program")
        self.assertIn("another signature state (Sysmon: status Expired", found["novel"])
        self.assertEqual(2, len(found["facts"]["signatures"]))

    def test_bulk_close_by_rule_or_subject_pattern(self):
        journal.append(self.root, [self.e.sysmon_start(rf"C:\Users\owner\AppData\Local\Temp\b{i}\x.exe",
                                                       sha256=f"{i:064x}") for i in range(5)]
                       + [self.e.sysmon_start(r"C:\Tools\keep.exe", sha256="ee" * 32), self.e.xml("defender", 5013)])
        alerts.update(self.root, self.cfg)
        with self.assertRaises(Invalid):
            alerts.close_matching(self.root)
        with self.assertRaises(Invalid):
            alerts.close_matching(self.root, rule="no-such-rule")
        pattern = r"*\appdata\local\temp\*"
        events = len(journal.inspect(self.root, include_events=True).events)
        dry = alerts.close_matching(self.root, pattern=pattern)
        self.assertEqual((True, 5, {"unknown-program": 5}, 0, 5),
                         (dry["dry_run"], dry["would_close"], dry["per_rule"], dry["skipped_long"], len(dry["subjects"])))
        self.assertEqual(events, len(journal.inspect(self.root, include_events=True).events))  # nothing recorded
        self.assertEqual({"closed": 5, "per_rule": {"unknown-program": 5}, "skipped_long": 0, "remaining": 0},
                         alerts.close_matching(self.root, pattern=pattern, note="Known test copies", yes=True))
        closures = [r["evidence"]["fields"] for r in journal.inspect(self.root, include_events=True).events
                    if r["evidence"]["action"] == "closed"]
        self.assertEqual({(True, None, pattern, alerts.account())},
                         {(f["bulk"], f["rule"], f["pattern"], f["account"]) for f in closures})
        alerts.update(self.root, self.cfg)
        self.assertEqual({"unknown-program", "tamper-blocked"}, {a["rule"] for a in board_of(self.root)["open"]})
        with patch.object(alerts, "BULK", 1):
            self.assertEqual(1, alerts.close_matching(self.root, rule="unknown-program", yes=True)["closed"])
        alerts.update(self.root, self.cfg)
        self.assertEqual(["tamper-blocked"], [a["rule"] for a in board_of(self.root)["open"]])

    def test_a_pattern_never_closes_a_subject_longer_than_the_index_holds(self):
        temp = r"C:\Users\owner\AppData\Local\Temp" + "\\"
        journal.append(self.root, [self.e.sysmon_start(temp + "s.exe", sha256="a1" * 32),
                                   self.e.sysmon_start(temp + "p" * 250 + r"\x.exe", sha256="a2" * 32)])
        alerts.update(self.root, self.cfg)
        result = alerts.close_matching(self.root, pattern=r"*\temp\*", yes=True)
        self.assertEqual((1, 1), (result["closed"], result["skipped_long"]))
        alerts.update(self.root, self.cfg)
        left, = board_of(self.root)["open"]
        self.assertIn("p" * 100, left["meaning"])
        index = self.root / "alerts-state" / "index.json"  # an index written before "cut": full length is unsure
        doc = json.loads(index.read_text(encoding="utf-8"))
        for entry in doc["open"].values():
            del entry["cut"]
        index.write_bytes(canonical(doc))
        self.assertEqual(1, alerts.close_matching(self.root, pattern=r"*\temp\*")["skipped_long"])


class ThirdReview(unittest.TestCase):
    """The third review's findings, each with the fixed behaviour."""

    def setUp(self):
        self.e = Events()
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "journal"
        journal.init(self.root)
        self.cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})

    def test_a_steered_flood_cannot_make_the_malicious_program_unfindable(self):
        """Finding 1, the reviewer's scenario end to end."""
        parent = "{22222222-2222-2222-2222-222222222222}"
        temp = r"C:\Users\owner\AppData\Local\Temp\x"
        throwaway = lambda i: self.e.sysmon_start(rf"{temp}\t{i}.exe", sha256=f"{0x100 + i:064x}",  # noqa: E731
                                                  when=at(i), parent=parent)
        # Nine throwaways started by one parent within the hour, the malicious program in another folder with the
        # same parent, then eight more variants: a shared parent alone no longer folds it into the flood.
        evil, evil_hash = r"C:\Users\owner\AppData\Roaming\evil\m.exe", "e1" * 32
        journal.append(self.root, [*(throwaway(i) for i in range(9)),
                                   self.e.sysmon_start(evil, sha256=evil_hash, when=at(20), parent=parent),
                                   *(throwaway(i) for i in range(30, 38))])
        alerts.update(self.root, self.cfg)
        block = board_of(self.root, at(3600))
        own = next(a for a in block["open"] if evil in a["meaning"])
        self.assertIn(evil_hash, " ".join(e["text"] for e in own["evidence"]))
        # In the throwaways' own folder, placed so that it is neither among the first nor the newest members shown.
        hidden, hidden_hash = rf"{temp}\h.exe", "e2" * 32
        journal.append(self.root, [*(throwaway(i) for i in range(40, 46)),
                                   self.e.sysmon_start(hidden, sha256=hidden_hash, when=at(50), parent=parent),
                                   *(throwaway(i) for i in range(60, 68))])
        alerts.update(self.root, self.cfg)
        block = board_of(self.root, at(3600))
        self.assertNotIn("h.exe", json.dumps(block, ensure_ascii=False))
        self.assertNotIn(hidden_hash, json.dumps(block, ensure_ascii=False))
        flood = next(a for a in block["open"] if "sharing one folder" in a["meaning"])
        members = 9 + 8 + 6 + 1 + 8 - alerts.FLOOD_AT
        self.assertIn(f"Flood: {members} new subjects sharing one folder are counted here; the evidence shows the "
                      f"first 4 and the newest 4, {members - 8} not shown.", flood["meaning"])
        command = f"wardbook alert-members <journal> --alert {flood['id']}"
        self.assertIn(command, flood["meaning"])  # the alert's own text names the command, and its advice
        self.assertTrue(any(command in a for a in flood["advice"]))
        texts = " ".join(e["text"] for e in flood["evidence"])
        self.assertIn(r"\t8.exe", texts)  # (c) the first member stays after later bursts
        self.assertIn(r"\t67.exe", texts)
        header, *subjects = alerts.members(self.root, flood["id"])
        self.assertEqual(("flood", "open", members, "complete"),
                         (header["kind"], header["state"], header["subjects"], header["history"]))
        entry, = [s for s in subjects if s["paths"] == [hidden]]
        self.assertEqual(([hidden_hash], [parent.strip("{}")], at(50), at(50), 1, []),
                         (entry["sha256"], entry["parents"], entry["first"], entry["last"], entry["records"],
                          entry["other_alerts"]))
        header, *subjects = alerts.members(self.root, flood["id"], limit=2)
        self.assertEqual((2, members - 2, 2), (header["listed"], header["not_listed"], len(subjects)))
        self.assertEqual(0, alerts.update(self.root, self.cfg))  # a full read derives the same member records
        for bad in ("0" * 32, "xyz", flood["id"][:8]):
            with self.subTest(bad=bad), self.assertRaises(Invalid):
                alerts.members(self.root, bad)

    def test_a_hash_pushed_out_of_the_kept_list_stays_listed(self):
        path = r"C:\Users\owner\Downloads\tool.exe"
        journal.append(self.root, [self.e.sysmon_start(path, sha256="aa" * 32)])
        alerts.update(self.root, self.cfg)
        item, = board_of(self.root)["open"]
        alerts.disposition(self.root, item["id"], "acknowledged", None)
        journal.append(self.root, [self.e.sysmon_start(path, sha256=f"{i:064x}", when=at(60 * i)) for i in range(1, 10)])
        alerts.update(self.root, self.cfg)
        item, = board_of(self.root)["open"]
        self.assertNotIn("aa" * 32, json.dumps(item))
        self.assertIn("2 more not retained here: wardbook alert-members lists all.",
                      " ".join(e["text"] for e in item["evidence"]))
        self.assertTrue(any(f"--alert {item['id']}" in a for a in item["advice"]))
        header, entry = alerts.members(self.root, item["id"])
        self.assertEqual((None, 1, 10), (header["kind"], header["subjects"], len(entry["sha256"])))
        self.assertEqual(("aa" * 32, at(0), at(540)), (entry["sha256"][0], entry["first"], entry["last"]))

    @staticmethod
    def raw(n, source, action, fields, event=None):
        """A journal event built directly (thousands of them: the XML adapter would make the test slow)."""
        ev = {"key": sha(canonical(["limit-test", n])), "source": source, "class": "test", "action": action,
              "basis": "observed", "occurred": at(n % 3000), "fields": fields}
        return {**ev, "event": event} if event else ev

    def full(self):
        """2,048 open unacknowledged medium alerts of four rules, none a flood (each in its own folder)."""
        out = []
        for i in range(alerts.BUDGET):
            out += [self.raw(4 * i, "sysmon", "process_start", {"image": rf"C:\Tools\a{i}\x.exe", "sha256": f"{i:064x}"}),
                    self.raw(4 * i + 1, "security", "permit", {"direction": "outbound", "image": rf"C:\Net\b{i}\y.exe"}),
                    self.raw(4 * i + 2, "codeintegrity", "blocked", {"path": rf"C:\Blk\c{i}\z.dll"}, "3077"),
                    self.raw(4 * i + 3, "security", "deny", {"direction": "outbound", "image": rf"C:\Fw\d{i}\w.exe",
                                                             "filter_origin": "Rule"})]
        return out

    def test_a_critical_alert_opens_at_the_limit_within_a_fixed_reserve(self):
        """Fourth review: 2,048 open alerts, then Defender real-time protection is switched off."""
        filled = self.full()
        critical = self.e.posture("defender_realtime", False, True, when=at(3100))
        out = run([*filled, critical], now=at(3600))
        self.assertEqual(alerts.OPEN, sum(f.get("kind") is None for f in raised(out)
                                          if f["rule"] in ("unknown-program", "first-outbound", "app-block",
                                                           "firewall-block")))
        found, = raised(out, "defender-off")
        self.assertEqual("critical", found["severity"])
        limit, = raised(out, "alert-limit")
        self.assertIn(f"from the reserve of {alerts.RESERVE} critical alerts above the open-alert limits: 1 of "
                      f"{alerts.RESERVE} in use.", " ".join(e["text"] for e in limit["evidence"]))
        block = valid_block(alerts.panel_alerts(rows(out), at(3600)))  # maximum size, reserve in use
        self.assertEqual(("defender-off", "high"), (block["open"][0]["rule"], block["open"][0]["severity"]))
        self.assertEqual([], [e for e in out if e["action"] == "closed"])
        # The reserve is bounded: with it full, a further critical alert is counted in the limit alert as before.
        settings = ["defender_realtime", "defender_tamper", "defender_mode"]
        posture = [self.e.posture(s, "Passive" if s == "defender_mode" else False, when=at(3100 + n))
                   for n, s in enumerate(settings)]
        with patch.object(alerts, "OPEN", 4), patch.object(alerts, "RESERVE", 2):
            out = run([*filled[:4], *posture], now=at(3600))
        self.assertEqual(["defender_realtime", "defender_tamper"], sorted(f["subject"] for f in raised(out, "defender-off")))
        limit, = raised(out, "alert-limit")
        self.assertEqual("critical", limit["severity"])
        texts = " ".join(e["text"] for e in limit["evidence"])
        self.assertIn("A new critical defender-off alert was not opened", texts)
        self.assertIn("The reserve of 2 critical alerts above the limits is full.", texts)
        refused, = [e["fields"]["subject"] for e in out if e["action"] == "member"]
        self.assertEqual("defender_mode", refused)

    def test_a_high_alert_at_the_limit_closes_an_unacknowledged_medium_flood_only(self):
        flood = [self.e.sysmon_start(rf"C:\Tools\f\p{i}.exe", sha256=f"{i:064x}", when=at(i))
                 for i in range(alerts.FLOOD_AT + 1)]  # eight own alerts and one flood alert, all medium
        separate = [self.e.sysmon_start(rf"C:\Tools\s{i}\p.exe", sha256=f"{i:064x}", when=at(i))
                    for i in range(alerts.FLOOD_AT + 1)]  # nine own alerts, no flood
        high = self.e.xml("security", 4719, when=at(100))
        with patch.object(alerts, "OPEN", alerts.FLOOD_AT + 1):
            out = run([*flood, high], now=at(200))
            self.assertEqual(1, len(raised(out, "audit-policy")))
            evicted, = [g for g in raised(out, "unknown-program") if g.get("kind") == "flood"]
            ev = alerts.Evaluator({})
            for record in rows([*flood, high]):
                ev.add(record)
            self.assertEqual([("flood", "limit")], [(g.flags["kind"], g.by) for g in ev.groups.values() if g.closed])
            out = run([*separate, high], now=at(200))
        self.assertEqual([], raised(out, "audit-policy"))  # no flood to close: refused as before
        self.assertEqual([], [e for e in out if e["action"] == "closed"])
        limit, = raised(out, "alert-limit")
        self.assertIn("A new high audit-policy alert was not opened", " ".join(e["text"] for e in limit["evidence"]))

    def test_a_new_signing_certificate_under_the_same_names_is_materially_new(self):
        """Finding 4: no Sysmon file hash, the same publisher and issuer names, another certificate."""
        path = r"\Device\HarddiskVolume3\Tools\resigned.exe"
        names = {"TotalSignatureCount": "1", "VerificationError": "0", "PublisherName": "Example Corp",
                 "IssuerName": "Example CA"}

        def signed(n, publisher, issuer="c1" * 32, reverse=False):
            activity = f"66666666-7777-8888-9999-{n:012d}"
            pair = [self.e.audit(path, activity, when=at(600 * n)),
                    self.e.xml("codeintegrity", 3089, {**names, "PublisherTBSHash": publisher, "IssuerTBSHash": issuer},
                               when=at(600 * n), activity=activity)]
            return pair[::-1] if reverse else pair
        first, same = signed(1, "a1" * 32), signed(2, "A1" * 32)
        self.assertNotIn("novel", raised(run([*first, *same]), "unknown-program")[0])
        for name, other, reason in (("publisher", signed(3, "b2" * 32), "another publisher certificate (TBS hash "
                                     + "b2" * 32),
                                    ("issuer", signed(3, "a1" * 32, "d4" * 20), "another issuer certificate"),
                                    ("signature first", signed(3, "b2" * 32, reverse=True), "another publisher")):
            with self.subTest(name):
                found, = raised(run([*first, *same, *other]), "unknown-program")
                self.assertIn(reason, found["novel"])


TOOL = r"C:\Users\example\Downloads\tool.exe"
OTHER = r"C:\Users\example\Downloads\other.exe"
ML = "Trojan:Win32/Sabsik.FL.A!ml"


class DefenderThreats(unittest.TestCase):
    """A Defender threat alert says what Defender found, where, what it did and what its label says about how sure it
    is; a detection and its action report are one alert; another file is visible."""

    def setUp(self):
        self.e = Events()
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "journal"
        journal.init(self.root)
        self.cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})

    def defender(self, code, path=TOOL, action=None, name=ML, threat="2147735503", when=AT, **extra):
        data = {"Threat ID": threat, "Threat Name": name, "Severity Name": "Severe", **extra}
        if path is not None:
            data["Path"] = "file:_" + path
        if action is not None:
            data["Action Name"] = action
        return self.e.xml("defender", code, {k: v for k, v in data.items() if v is not None}, when=when)

    def one(self, events):
        out = run(events)
        found, = raised(out, "malware")
        item, = valid_block(alerts.panel_alerts(rows(out), NOW))["open"]
        return found, item, out

    def test_a_detection_alone_names_the_threat_and_file_and_no_action_yet(self):
        found, item, out = self.one([self.defender(1116, action="Not Applicable")])
        self.assertEqual("high", found["severity"])
        self.assertEqual({"threat_name": ML, "basis": "machine-learning", "severity_name": "Severe",
                          "action": "not reported", "time": AT,
                          "files": [{"path": TOOL, "action": "not reported", "time": AT, "cut": False, "escaped": False,
                                     "after_archive_member": False}],
                          "files_not_shown": 0, "failed_files": 0, "files_untracked": False, "failed_untracked": False,
                          "other_kinds": []},
                         item["defender"])
        self.assertIn(f"Threat {ML} (ID 2147735503)", item["meaning"])
        self.assertTrue(any("alert-members" in a for a in item["advice"]))
        member, = [e["fields"] for e in out if e["action"] == "member"]
        self.assertEqual((found["alert"], TOOL), (member["alert"], member["path"]))

    def test_the_action_report_for_the_same_file_completes_the_one_alert(self):
        found, item, out = self.one([self.defender(1116, action="Not Applicable"),
                                     self.defender(1117, action="Quarantine", when=at(5))])
        self.assertEqual(("high", 2), (found["severity"], found["count"]))
        self.assertEqual(("quarantined", at(5)), (item["defender"]["action"], item["defender"]["time"]))
        self.assertEqual([{"path": TOOL, "action": "quarantined", "time": at(5), "cut": False, "escaped": False,
                           "after_archive_member": False}], item["defender"]["files"])
        self.assertEqual(1, sum(e["action"] == "member" for e in out))  # one file, one member
        self.assertIn("Defender event 1117", item["evidence"][0]["text"])

    def test_an_action_report_alone_and_every_action_name(self):
        for native, action in (("Quarantine", "quarantined"), ("Remove", "removed"), ("Clean", "cleaned"),
                               ("Block", "blocked"), ("Allow", "allowed"), ("No action", "none"),
                               ("User defined", "other"), ("Something new", "other"), (None, "not reported")):
            with self.subTest(native=native):
                found, item, _ = self.one([self.defender(1117, action=native)])
                self.assertEqual(("high", action, action),
                                 (found["severity"], item["defender"]["action"], item["defender"]["files"][0]["action"]))
        for code in (1118, 1119):
            found, item, _ = self.one([self.defender(1116), self.defender(code, action="Remove", when=at(5))])
            self.assertEqual(("critical", "high", "failed"), (found["severity"], item["severity"],
                                                              item["defender"]["action"]))

    def test_the_action_number_answers_where_windows_translates_the_name(self):
        for number, name, action in (("2", "Quarantaine", "quarantined"), ("3", "Supprim\u00e9", "removed"), ("1", None, "cleaned"),
                                     ("10", "X", "blocked"), ("6", "X", "allowed"), ("9", "X", "none"),
                                     ("8", "X", "other"), ("0", "Quarantine", "quarantined"), ("77", "X", "other")):
            with self.subTest(number=number, name=name):
                _, item, _ = self.one([self.defender(1117, action=name, **{"Action ID": number})])
                self.assertEqual(action, item["defender"]["action"])
        # A detection reports no action, whatever number it carries; a failure stays a failure.
        _, item, _ = self.one([self.defender(1116, action="Non applicable", **{"Action ID": "9"})])
        self.assertEqual("not reported", item["defender"]["action"])
        _, item, _ = self.one([self.defender(1118, action="Quarantaine", **{"Action ID": "2"})])
        self.assertEqual("failed", item["defender"]["action"])

    def test_a_warning_recorded_before_the_number_was_read_is_corrected_by_the_next_start(self):
        journal.append(self.root, [self.defender(1117, action="Quarantaine", **{"Action ID": "2"})])
        with patch.object(alerts, "ACTION_IDS", {}):
            alerts.update(self.root, self.cfg)
            self.assertEqual("other", board_of(self.root)["open"][0]["defender"]["action"])
        alerts.update(self.root, self.cfg)
        self.assertEqual("quarantined", board_of(self.root)["open"][0]["defender"]["action"])

    def test_another_file_under_the_same_threat_is_visible_and_listed(self):
        found, item, out = self.one([self.defender(1117, action="Remove"),
                                     self.defender(1117, path=OTHER, action="Quarantine", when=at(9))])
        self.assertEqual([(OTHER, "quarantined"), (TOOL, "removed")],
                         [(f["path"], f["action"]) for f in item["defender"]["files"]])
        self.assertIn("another file " + OTHER, found["novel"])
        self.assertEqual({TOOL, OTHER}, {e["fields"]["path"] for e in out if e["action"] == "member"})
        # The same through the journal: one alert, and wardbook alert-members lists both files.
        journal.append(self.root, [self.defender(1117, action="Remove"),
                                   self.defender(1117, path=OTHER, action="Quarantine", when=at(9))])
        alerts.update(self.root, self.cfg)
        item, = board_of(self.root)["open"]
        header, *listed = alerts.members(self.root, item["id"])
        self.assertEqual(("malware", None), (header["rule"], header["kind"]))
        self.assertEqual({TOOL, OTHER}, {p for i in listed for p in i["paths"]})
        # One event naming several resources: each is a file of the alert, beyond FILES counted and still listed.
        many = ";".join(f"file:_C:\\Users\\example\\Downloads\\f{i}.exe" for i in range(alerts.FILES + 3))
        found, item, out = self.one([self.e.xml("defender", 1117, {"Threat ID": "7", "Path": many,
                                                                   "Action Name": "Remove"})])
        self.assertEqual((alerts.FILES, 3), (len(item["defender"]["files"]), item["defender"]["files_not_shown"]))
        self.assertEqual(alerts.FILES + 3, sum(e["action"] == "member" for e in out))
        self.assertNotIn("novel", found)  # the first report of a threat is not "materially new"

    def test_different_threats_are_different_alerts_and_a_name_joins_without_an_id(self):
        out = run([self.defender(1116), self.defender(1116, threat="99", name="Trojan:Win32/Malgent")])
        self.assertEqual(2, len(raised(out, "malware")))
        found, item, _ = self.one([self.defender(1116, threat=None), self.defender(1117, threat=None, action="Remove")])
        self.assertEqual("removed", item["defender"]["action"])

    def test_basis_comes_from_the_name_only_and_is_never_a_certainty(self):
        for name, basis in ((ML, "machine-learning"), ("Trojan:Win32/Wacatac.B!ML", "machine-learning"),
                            ("Behavior:Win32/Example.A", "behaviour"), ("Trojan:Win32/Malgent", "not stated"),
                            ("Trojan:Win32/Example!rfn", "not stated"), ("Trojan:Win32/Example.A!MTB", "not stated"),
                            ("Virus:Win32/Behavior:x", "not stated"), ("Trojan:Win32/Example!ml.x", "not stated"),
                            ("", "not stated")):
            with self.subTest(name=name):
                self.assertEqual(basis, alerts.label_basis(name))
                if name:
                    _, item, _ = self.one([self.defender(1116, name=name)])
                    self.assertEqual(basis, item["defender"]["basis"])
        self.assertEqual("not stated", alerts.label_basis(None))
        _, item, _ = self.one([self.defender(1116, name=None)])
        self.assertEqual((None, "not stated"), (item["defender"]["threat_name"], item["defender"]["basis"]))
        # A name kept only as an escaped stand-in says nothing about how Defender decided.
        _, item, _ = self.one([self.defender(1116, name="Trojan:Win32/X\u202e!ml")])
        self.assertEqual("not stated", item["defender"]["basis"])
        _, item, out = self.one([self.defender(1116), self.defender(1117, action="Remove", when=at(5))])
        words = json.dumps([item, [e for e in out if e["action"] != "rule_status"]]).casefold()
        for claim in ("certain", "confirmed", "known virus"):
            self.assertNotIn(claim, words)

    def test_hostile_text_in_every_new_field_stays_bounded_text(self):
        hostile = "<script>alert(1)</script>\u202e\u200b\x01\x1b[31m"
        for field, value in (("Threat Name", hostile * 40), ("Severity Name", hostile), ("Action Name", hostile),
                             ("Path", "file:_C:\\" + hostile * 200), ("Path", "file:_C:\\<img src=x onerror=y>" * 60),
                             ("Threat Name", "<b>" + "x" * 300)):
            with self.subTest(field=field, value=value[:20]):
                data = {"Threat ID": "5", "Threat Name": ML, "Path": "file:_" + TOOL, "Action Name": "Remove",
                        field: value}
                found, item, _ = self.one([self.e.xml("defender", 1117, data)])
                d = item["defender"]
                text = json.dumps(d, ensure_ascii=False)
                self.assertFalse(any(c in text for c in "\x00\x01\x1b\u202e\u200b"))  # escaped by the adapter
                self.assertTrue(all(len(f["path"]) <= 300 for f in d["files"]))
                self.assertLessEqual(len(d["threat_name"] or ""), 256)
                self.assertLessEqual(len(d["severity_name"] or ""), 64)
                if field == "Action Name":
                    self.assertEqual("other", d["action"])
        # Planted records (not through the adapter) are cut and cleaned by the evaluator and the board as well.
        planted = {"key": sha(b"planted-threat"), "source": "defender", "class": "malware", "action": "threat_detected",
                   "event": "1116", "native_event_id": "1116", "basis": "reported", "occurred": AT, "epoch": "test.1",
                   "fields": {"threat_id": "1", "threat_name": "N\x00" + "n" * 900, "severity_name": "S" * 900,
                              "threat_path": ";".join(["file:_C:\\" + "p" * 900] * 3) + ";file:_x\ud800y;process:_z",
                              "threat_other": "process:1"}}
        found, item, _ = self.one([planted])
        d = item["defender"]
        self.assertEqual((256, 64), (len(d["threat_name"]), len(d["severity_name"])))
        self.assertNotIn("\x00", d["threat_name"])
        self.assertEqual({("\u2026" + "p" * 299, True), ("xy", False)}, {(f["path"], f["cut"]) for f in d["files"]})
        self.assertEqual(["process"], d["other_kinds"])  # a planted non-file resource is never shown either

    def test_an_acknowledged_threat_reopens_when_defender_reports_an_action(self):
        runner = alerts.Runner(self.root, self.cfg)
        journal.append(self.root, [self.defender(1116, action="Not Applicable")])
        runner.update()
        item, = board_of(self.root)["open"]
        alerts.disposition(self.root, item["id"], "acknowledged", None)
        runner.update()
        # A repeat of the detection stays quiet.
        journal.append(self.root, [self.defender(1116, action="Not Applicable", when=at(30))])
        runner.update()
        item, = board_of(self.root)["open"]
        self.assertIn("Acknowledged", item["advice"][0])
        self.assertTrue(any("alert-members" in a for a in item["advice"]))
        # Defender then removes the file: materially new, shown again with the action.
        journal.append(self.root, [self.defender(1117, action="Remove", when=at(60))])
        runner.update()
        item, = board_of(self.root)["open"]
        self.assertNotIn("Acknowledged", item["advice"][0])
        self.assertTrue(item["meaning"].startswith(f"Reopened: materially new since the acknowledgement: Defender "
                                                   f"reported removed for {TOOL}"))
        self.assertEqual(("removed", "removed"), (item["defender"]["action"], item["defender"]["files"][0]["action"]))
        # A reseeded evaluator agrees, and acknowledging again holds until the next new fact (another file).
        self.assertEqual(0, alerts.update(self.root, self.cfg))
        alerts.disposition(self.root, item["id"], "acknowledged", None)
        self.assertEqual(0, alerts.update(self.root, self.cfg))
        self.assertIn("Acknowledged", board_of(self.root)["open"][0]["advice"][0])
        journal.append(self.root, [self.defender(1117, path=OTHER, action="Quarantine", when=at(90))])
        alerts.update(self.root, self.cfg)
        item, = board_of(self.root)["open"]
        self.assertIn("another file " + OTHER, item["meaning"])
        # A failed action is materially new and raises the alert to critical.
        journal.append(self.root, [self.defender(1118, path=OTHER, when=at(120))])
        alerts.update(self.root, self.cfg)
        item, = board_of(self.root)["open"]
        self.assertEqual("failed", item["defender"]["action"])
        self.assertEqual(0, alerts.update(self.root, self.cfg))

    # -- the review's findings ----------------------------------------------------------------------------------------

    @staticmethod
    def listed(*paths):
        return ";".join("file:_" + p for p in paths)

    def members_in(self, root=None):
        rows_ = journal.inspect(root or self.root, include_events=True).events
        return sum(r["evidence"].get("action") == "member" for r in rows_)

    def test_more_than_eight_files_stay_stable_across_repeats(self):
        paths = [rf"C:\Users\example\Downloads\f{i:02d}.exe" for i in range(12)]
        report = lambda n: self.defender(1117, path=None, action="Remove", when=at(n), Path=self.listed(*paths))  # noqa: E731
        runner = alerts.Runner(self.root, self.cfg)
        journal.append(self.root, [report(0)])
        runner.update()
        item, = board_of(self.root)["open"]
        self.assertEqual((alerts.FILES, 4), (len(item["defender"]["files"]), item["defender"]["files_not_shown"]))
        members = self.members_in()
        self.assertEqual(12, members)
        alerts.disposition(self.root, item["id"], "acknowledged", None)
        runner.update()
        for n in range(1, 11):  # ten identical repeats of the same report, then a report of one file beyond the eight
            journal.append(self.root, [report(60 * n)])
        journal.append(self.root, [self.defender(1117, path=paths[0], action="Remove", when=at(900))])
        runner.update()
        again, = board_of(self.root)["open"]
        self.assertIn("Acknowledged", again["advice"][0])
        self.assertEqual(item["defender"], again["defender"])  # counts, files and times unchanged
        self.assertEqual(members, self.members_in())
        self.assertEqual(0, alerts.update(self.root, self.cfg))  # a full re-read derives the same

    def test_a_failure_stays_visible_after_later_successes(self):
        failed = [self.defender(1116), self.defender(1118, when=at(5))]
        decoys = [self.defender(1117, path=rf"C:\Users\example\Downloads\decoy{i}.exe", action="Quarantine",
                                when=at(10 + i)) for i in range(alerts.FILES)]
        found, item, _ = self.one([*failed, *decoys])
        d = item["defender"]
        self.assertEqual(("failed", 1), (d["action"], d["failed_files"]))
        self.assertEqual((TOOL, "failed"), (d["files"][0]["path"], d["files"][0]["action"]))
        self.assertEqual("critical", found["severity"])
        # A later report for that same file ends it.
        _, item, _ = self.one([*failed, *decoys, self.defender(1117, action="Quarantine", when=at(60))])
        self.assertEqual(("quarantined", 0), (item["defender"]["action"], item["defender"]["failed_files"]))
        # A failure naming no file stays until a later report naming no file.
        _, item, _ = self.one([self.defender(1116), self.defender(1118, path=None, when=at(5)), *decoys])
        self.assertEqual("failed", item["defender"]["action"])
        _, item, _ = self.one([self.defender(1118, path=None), self.defender(1117, path=None, action="Remove",
                                                                             when=at(5))])
        self.assertEqual("removed", item["defender"]["action"])

    def test_a_semicolon_in_a_file_name_is_one_file(self):
        odd = r"C:\Users\example\Downloads\a;b.exe"
        _, item, _ = self.one([self.defender(1117, path=None, action="Remove", Path=self.listed(odd, TOOL))])
        self.assertEqual({odd, TOOL}, {f["path"] for f in item["defender"]["files"]})

    def test_long_paths_keep_the_file_name_and_stay_apart(self):
        stem = "C:\\Users\\example\\" + "d" * 380 + "\\"
        a, b = stem + "first.exe", stem + "second.exe"
        found, item, _ = self.one([self.defender(1117, path=a, action="Remove"),
                                   self.defender(1117, path=b, action="Remove", when=at(5))])
        files = item["defender"]["files"]
        self.assertEqual(2, len(files))
        self.assertEqual({"first.exe", "second.exe"}, {f["path"].rpartition("\\")[2] for f in files})
        self.assertTrue(all(f["cut"] and len(f["path"]) == 300 and f["path"].startswith("\u2026") for f in files))

    def test_a_salvaged_path_is_one_escaped_entry_never_split(self):
        bad = self.listed(r"C:\Users\example\Downloads\x" + "\u202e" + "gpj.exe", TOOL)
        found, item, out = self.one([self.defender(1117, path=None, action="Remove", Path=bad),
                                     self.defender(1117, path=None, action="Remove", Path=bad, when=at(5))])
        f, = item["defender"]["files"]
        self.assertTrue(f["escaped"])
        self.assertIn("\\x{202e}", f["path"])
        self.assertEqual(1, sum(e["action"] == "member" for e in out))
        self.assertNotIn("novel", found)  # the repeat is the same stand-in

    def test_member_records_per_event_are_bounded_and_the_rest_counted(self):
        paths = [rf"C:\d\f{i:03d}" for i in range(100)]
        found, item, out = self.one([self.defender(1117, path=None, action="Remove", Path=self.listed(*paths))])
        members = [e["fields"] for e in out if e["action"] == "member"]
        self.assertEqual(alerts.MEMBERS_PER_EVENT + 1, len(members))
        self.assertIn("36 more new files named by one Defender event", members[-1]["path"])
        self.assertEqual(100 - alerts.FILES, item["defender"]["files_not_shown"])
        # Beyond the tracked bound: flagged once, counts stable; untracked files are still listed, within 64 per event
        # and UNTRACKED_MEMBERS per alert (a repeat cannot be told from a new file, so the alert's total is capped).
        repeat = lambda n: self.defender(1117, path=None, action="Remove", Path=self.listed(*paths), when=at(n))  # noqa: E731
        with patch.object(alerts, "KNOWN_FILES", 40), patch.object(alerts, "UNTRACKED_MEMBERS", 100):
            found, item, out = self.one([repeat(n) for n in range(5)])
        self.assertEqual((True, 40 - alerts.FILES), (item["defender"]["files_untracked"],
                                                     item["defender"]["files_not_shown"]))
        self.assertEqual(40 + 100, sum(e["action"] == "member" for e in out))  # 40 tracked + 24 + 60 + 16 untracked
        self.assertEqual(1, found["novelty"])  # "more than 40 files" once; repeats of untracked files add nothing
        self.assertIn("more than 40 files for one threat", found["novel"])

    def test_a_recurring_detection_is_materially_new_and_a_duplicate_is_not(self):
        runner = alerts.Runner(self.root, self.cfg)
        journal.append(self.root, [self.defender(1116), self.defender(1117, action="Quarantine", when=at(5))])
        runner.update()
        item, = board_of(self.root)["open"]
        alerts.disposition(self.root, item["id"], "acknowledged", None)
        runner.update()
        journal.append(self.root, [self.defender(1116, when=at(3600))])  # it came back
        runner.update()
        item, = board_of(self.root)["open"]
        self.assertTrue(item["meaning"].startswith(f"Reopened: materially new since the acknowledgement: {TOOL} "
                                                   f"detected again after Defender reported quarantined"))
        self.assertEqual((at(3600), "not reported"), (item["defender"]["files"][0]["time"],
                                                      item["defender"]["files"][0]["action"]))
        journal.append(self.root, [self.defender(1117, action="Quarantine", when=at(3605))])
        runner.update()
        item, = board_of(self.root)["open"]
        self.assertEqual((at(3605), "quarantined"), (item["defender"]["time"], item["defender"]["action"]))
        alerts.disposition(self.root, item["id"], "acknowledged", None)
        runner.update()
        journal.append(self.root, [self.defender(1117, action="Quarantine", when=at(3606))])  # a plain duplicate
        runner.update()
        self.assertIn("Acknowledged", board_of(self.root)["open"][0]["advice"][0])
        self.assertEqual(0, alerts.update(self.root, self.cfg))

    # -- the second review ---------------------------------------------------------------------------------------------

    def test_a_forced_detection_never_clears_a_failure(self):
        payload = r"C:\real\payload.exe"
        decoys = [self.defender(1117, path=rf"C:\Users\example\Downloads\decoy{i}.exe", action="Quarantine",
                                when=at(20 + i)) for i in range(alerts.FILES)]
        base = [self.defender(1118, path=payload), self.defender(1116, path=payload, when=at(10))]
        found, item, _ = self.one([*base, *decoys])
        d = item["defender"]
        self.assertEqual(("failed", 1, "critical"), (d["action"], d["failed_files"], found["severity"]))
        self.assertEqual((payload, "failed", "not reported"),
                         (d["files"][0]["path"], d["files"][0]["action"], d["files"][0]["after_failure"]))
        found, _, _ = self.one(base)
        self.assertTrue(found["novel"].startswith(f"{payload} detected again after Defender's action failed"))
        # Another detection, or an action that does not remove it, keeps the failure; only a success clears it.
        for native, after in (("Allow", "allowed"), ("No action", "none")):
            _, item, _ = self.one([*base, self.defender(1117, path=payload, action=native, when=at(40))])
            self.assertEqual(("failed", 1, after), (item["defender"]["action"], item["defender"]["failed_files"],
                                                    item["defender"]["files"][0]["after_failure"]))
        _, item, _ = self.one([*base, self.defender(1117, path=payload, action="Remove", when=at(40))])
        self.assertEqual(("removed", 0), (item["defender"]["action"], item["defender"]["failed_files"]))
        self.assertNotIn("after_failure", item["defender"]["files"][0])
        # A repeat of the detection after the failure is not new again.
        found, _, _ = self.one([*base, self.defender(1116, path=payload, when=at(30))])
        self.assertEqual(1, found["novelty"])  # one "detected again"; its repeat adds nothing

    def replay(self, *later):
        """What is left after a prefix expiry that removed the source records: the alert records only, then later."""
        kept = [r for r in journal.inspect(self.root, include_events=True).events
                if r["evidence"].get("source") == alerts.SOURCE]
        n = max(int(r["seq"]) for r in kept)
        evaluator = alerts.Evaluator({})
        for row in kept + rows(list(later), start=n + 1):
            evaluator.add(row)
        out = evaluator.evaluate(NOW)
        return [e for e in out if e["action"] != "rule_status"], evaluator

    def test_an_expiry_shaped_replay_keeps_a_recorded_failure(self):
        runner = alerts.Runner(self.root, self.cfg)
        journal.append(self.root, [self.defender(1116)])
        runner.update()
        journal.append(self.root, [self.defender(1118, when=at(5))])
        runner.update()
        out, evaluator = self.replay()
        self.assertEqual([], out)  # nothing to write: the newest record holds
        g, = [g for g in evaluator.groups.values() if g.rule == "malware"]
        self.assertEqual(("critical", "failed", 1), (g.severity, alerts.threat_shown(g.flags["threat"]),
                                                     g.flags["threat"]["failed"]))
        self.assertTrue(all(type(k) is bytes and len(k) == 16 for k in evaluator.threat_files[g.key]))  # finding F
        out, _ = self.replay(self.defender(1116, when=at(60)))  # forced again: the failure stays
        threat = next(e["fields"]["threat"] for e in out if e["action"] == "updated")
        self.assertEqual(("failed", 1), (alerts.threat_shown(threat), threat["failed"]))

    def test_an_expiry_shaped_replay_of_twelve_files_stays_acknowledged(self):
        paths = [rf"C:\Users\example\Downloads\f{i:02d}.exe" for i in range(12)]
        report = lambda code, n, **kw: self.defender(code, path=None, when=at(n), Path=self.listed(*paths), **kw)  # noqa: E731
        runner = alerts.Runner(self.root, self.cfg)
        journal.append(self.root, [report(1116, 0)])
        runner.update()
        journal.append(self.root, [report(1117, 5, action="Quarantine")])
        runner.update()
        item, = board_of(self.root)["open"]
        alerts.disposition(self.root, item["id"], "acknowledged", None)
        runner.update()
        self.assertEqual([], self.replay()[0])
        out, evaluator = self.replay(report(1117, 900, action="Quarantine"))  # a plain repeat after the expiry
        self.assertEqual([], [e for e in out if e["action"] in ("raised", "member")])
        self.assertTrue(all(e["fields"].get("novelty", 0) == item_novelty(self.root) for e in out))  # nothing new
        g, = [g for g in evaluator.groups.values() if g.rule == "malware"]
        self.assertTrue(g.acknowledged())
        self.assertEqual(12, g.flags["threat"]["tracked"])
        self.assertEqual({"quarantined"}, {f["action"] for f in g.flags["threat"]["files"]})

    def test_an_expiry_shaped_replay_keeps_program_facts(self):
        path = r"C:\Tools\swap.exe"
        runner = alerts.Runner(self.root, self.cfg)
        journal.append(self.root, [self.e.sysmon_start(path, sha256="aa" * 32)])
        runner.update()
        journal.append(self.root, [self.e.sysmon_start(path, sha256="bb" * 32, when=at(60))])
        runner.update()
        item = next(a for a in board_of(self.root)["open"] if a["rule"] == "unknown-program")
        alerts.disposition(self.root, item["id"], "acknowledged", None)
        runner.update()
        self.assertEqual([], self.replay()[0])
        out, evaluator = self.replay(self.e.sysmon_start(path, sha256="bb" * 32, when=at(900)))
        self.assertEqual([1], [e["fields"]["novelty"] for e in out if e["action"] == "updated"])  # evidence only
        g, = [g for g in evaluator.groups.values() if g.rule == "unknown-program"]
        self.assertTrue(g.acknowledged())

    def test_entries_after_an_archive_member_are_marked_and_names_are_not_cut(self):
        forged = (r"containerfile:_C:\Users\example\Downloads\a.zip;file:_C:\Users\example\Downloads\a.zip->x;"
                  r"file:_C:\Windows\System32\kernel32.dll")
        _, item, _ = self.one([self.defender(1117, path=None, action="Remove", Path=forged)])
        marked = {f["path"]: f["after_archive_member"] for f in item["defender"]["files"]}
        self.assertEqual({r"C:\Users\example\Downloads\a.zip": False, r"C:\Users\example\Downloads\a.zip->x": False,
                          r"C:\Windows\System32\kernel32.dll": True}, marked)
        # Never merged: a resource of any other kind after a member is split off, so its text is never shown (a member
        # name holding ";<letters>:_" is cut there: accepted).
        for named in (r"file:_C:\Users\example\Downloads\a.zip->in.exe;taskx:_" + MARKER,
                      r"file:_C:\Users\example\Downloads\a.zip->x;other:_" + MARKER):
            with self.subTest(named=named):
                _, item, out = self.one([self.defender(1117, path=None, action="Remove", Path=named)])
                self.assertEqual([named.partition(";")[0][len("file:_"):]], [f["path"] for f in item["defender"]["files"]])
                self.assertNotIn(MARKER, json.dumps([item, out]))

    def test_an_untracked_failure_stays_until_the_alert_is_closed(self):
        decoys = [self.defender(1117, path=rf"C:\Users\example\Downloads\decoy{i}.exe", action="Quarantine",
                                when=at(i)) for i in range(4)]
        real = r"C:\real\payload.exe"
        with patch.object(alerts, "KNOWN_FILES", 4):
            found, item, out = self.one([*decoys, self.defender(1118, path=real, when=at(10)),
                                         self.defender(1117, path=None, action="Remove", when=at(20)),
                                         self.defender(1117, path=real, action="Quarantine", when=at(30))])
        d = item["defender"]
        self.assertEqual(("failed", True, 0), (d["action"], d["failed_untracked"], d["failed_files"]))
        self.assertIn(real, {e["fields"]["path"] for e in out if e["action"] == "member"})  # still listed
        with patch.object(alerts, "KNOWN_FILES", 4):
            found, _, _ = self.one([*decoys, self.defender(1118, path=real, when=at(10))])
        self.assertIn(f"Defender reported failed for {real}, a file beyond those tracked", found["novel"])

    # -- the third review ----------------------------------------------------------------------------------------------

    def test_newer_failures_never_push_the_first_failure_out(self):
        payload = r"C:\real\payload.exe"
        decoys = [self.defender(1118, path=rf"C:\Users\example\Downloads\decoy{i}.exe", when=at(10 + i))
                  for i in range(alerts.FILES)]
        _, item, _ = self.one([self.defender(1118, path=payload), *decoys])
        d = item["defender"]
        self.assertEqual((alerts.FILES + 1, alerts.FILES, 1), (d["failed_files"], len(d["files"]), d["files_not_shown"]))
        self.assertEqual(payload, d["files"][-1]["path"])  # the oldest failure, kept with the 7 newest
        self.assertEqual({"failed"}, {f["action"] for f in d["files"]})

    def test_a_partial_expiry_of_the_failure_s_own_record_keeps_the_failure(self):
        payload = r"C:\real\payload.exe"
        runner = alerts.Runner(self.root, self.cfg)
        journal.append(self.root, [self.defender(1118, path=payload),
                                   self.defender(1117, path=r"C:\Users\example\Downloads\decoy.exe",
                                                 action="Quarantine", when=at(5))])
        runner.update()  # one pass: the raised record holds both
        every = journal.inspect(self.root, include_events=True).events
        failure = next(r for r in every if r["evidence"].get("action") == "threat_action_failed")
        kept = [r for r in every if r is not failure]  # only the 1118's own segment expired
        evaluator = alerts.Evaluator({})
        for row in kept:
            evaluator.add(row)
        out = [e for e in evaluator.evaluate(NOW) if e["action"] != "rule_status"]
        self.assertEqual([], out)
        g, = [g for g in evaluator.groups.values() if g.rule == "malware"]
        self.assertEqual(("critical", "failed", 1), (g.severity, alerts.threat_shown(g.flags["threat"]),
                                                     g.flags["threat"]["failed"]))
        # A source folded after the adopted record folds onto it; then a full re-read of the journal agrees.
        evaluator.add(rows([self.defender(1117, path=r"C:\Users\example\Downloads\decoy2.exe", action="Remove",
                                          when=at(60))], start=10**6)[0])
        threat = next(e["fields"]["threat"] for e in evaluator.evaluate(NOW) if e["action"] == "updated")
        self.assertEqual(("failed", 1, 3), (alerts.threat_shown(threat), threat["failed"], threat["tracked"]))
        self.assertEqual(0, alerts.update(self.root, self.cfg))

    def test_a_failure_committed_between_a_pass_s_read_and_its_write_is_carried_over(self):
        runner = alerts.Runner(self.root, self.cfg)
        journal.append(self.root, [self.defender(1117, path=r"C:\Users\example\Downloads\decoy.exe",
                                                 action="Quarantine")])
        runner.update()
        records = [r for r in journal.inspect(self.root, include_events=True).events
                   if r["evidence"].get("source") == alerts.SOURCE]
        # The decoy (which opened the alert) expired; a failure that landed before the raised record, after its pass
        # read the journal, is retained: the record does not hold it.
        late = rows([self.defender(1118, path=r"C:\real\payload.exe", when=at(3))], start=1)
        evaluator = alerts.Evaluator({})
        for row in late + records:
            evaluator.add(row)
        g, = [g for g in evaluator.groups.values() if g.rule == "malware"]
        self.assertEqual(("critical", "failed", 1), (g.severity, alerts.threat_shown(g.flags["threat"]),
                                                     g.flags["threat"]["failed"]))
        self.assertIn(r"C:\real\payload.exe", [f["path"] for f in g.flags["threat"]["files"]])

    def test_an_untracked_failed_file_is_always_listed(self):
        decoys = [self.defender(1117, path=rf"C:\Users\example\Downloads\decoy{i}.exe", action="Quarantine",
                                when=at(i)) for i in range(8)]
        real = r"C:\real\payload.exe"
        with patch.object(alerts, "KNOWN_FILES", 2), patch.object(alerts, "UNTRACKED_MEMBERS", 3):
            found, item, out = self.one([*decoys, self.defender(1118, path=real, when=at(20))])
        members = [e["fields"]["path"] for e in out if e["action"] == "member"]
        self.assertEqual(2 + 3 + 1, len(members))  # 2 tracked, 3 untracked slots (all used by decoys), the failure
        self.assertEqual(real, members[-1])
        self.assertTrue(item["defender"]["failed_untracked"])

    def test_threat_alerts_keep_the_rule_budget_and_limit(self):
        threats = [self.defender(1116, threat=str(100 + i), when=at(i)) for i in range(5)]
        with patch.object(alerts, "BUDGET", 3):
            out = run(threats)
        found = raised(out, "malware")
        overflow, = [f for f in found if f.get("kind") == "overflow"]
        self.assertEqual((4, 2), (len(found), overflow["count"]))
        self.assertNotIn("threat", overflow)  # a counting alert mixes threats: it keeps no threat table
        valid_block(alerts.panel_alerts(rows(out), NOW))


DEFENDER_KEY = r"HKLM\SOFTWARE\Microsoft\Windows Defender"
POLICY_KEY = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender"
ASR_KEY = DEFENDER_KEY + r"\Windows Defender Exploit Guard\ASR\Rules"
LSASS = windows_controls.ASR["lsass"]
OFFICE_CHILDREN = windows_controls.ASR["office-children"]  # not silent: Windows shows its own notice
P1_FIELDS = ("change", "setting_class", "exclusion_kind", "exclusion_shape", "rule_id", "new_action", "switched_off")
P1B_FIELDS = ("old_number", "new_number", "subject_digest")
ACCEPTED = {"tamper_off_accepted": True}


def journaled(root):
    return [r["evidence"] for r in journal.inspect(root, include_events=True).events]


def appended(root, before):
    """The alert records (not rule statuses) a pass appended after the first `before` records."""
    return [e for e in journaled(root)[before:] if e["source"] == alerts.SOURCE and e["action"] != "rule_status"]


class SoonAlerts(unittest.TestCase):
    """Package P5 of the Soon release: silent ASR blocks, Defender 5007 by class, Tamper Protection off by the owner's
    choice, no alert for the five new CodeIntegrity ids, the notify keys, and an upgrade that re-raises nothing."""

    def setUp(self):
        self.e = Events()

    def block(self, rule_id, code=1121, when=AT):
        data = {"Process Name": r"C:\Program Files\ExampleVendor\example.exe"}
        if rule_id:
            data["ID"] = "{" + rule_id + "}"
        return self.e.xml("defender", code, data, when=when)

    def change(self, new=None, old=None, when=AT):
        return self.e.xml("defender", 5007, {k: v for k, v in (("New Value", new), ("Old Value", old)) if v is not None},
                          when=when)

    def one(self, events, rule, config=None, **kw):
        found = raised(run(events, config, **kw), rule)
        self.assertEqual(1, len(found), found)
        return found[0]

    def tamper(self, *values, start=0):
        return [self.e.posture("defender_tamper", v, True, when=at(start + i * 600)) for i, v in enumerate(values)]

    # -- silent ASR rules -----------------------------------------------------------------------------------------------

    def test_six_silent_asr_rules_are_high_and_three_depend_on_the_cloud_level(self):
        names = {"lsass": None, "safe-mode-reboot": None, "office-macro-win32": None, "reader-children": 2,
                 "email-executables": 2, "downloaded-script-executables": 2}
        self.assertEqual({windows_controls.ASR[n]: level for n, level in names.items()}, alerts.SILENT_ASR)
        for name, needed in names.items():
            for level in ("not read", None, 0, 1, 2, 4):
                with self.subTest(name=name, level=level):
                    cloud = [] if level == "not read" else [
                        self.e.posture("defender_cloud_block_level", level, when=at(-60))]
                    found = self.one([*cloud, self.block(windows_controls.ASR[name])], "defender-rule")
                    if needed is None or level in (0, 1):
                        expected = ("high", "no")
                    elif level in (2, 4):
                        expected = ("medium", "yes")  # Windows notifies at High or above
                    else:
                        expected = ("high", "unknown")  # never read, or read without a value: not "notified"
                    self.assertEqual(expected, (found["severity"], found["windows_notified"]))
        # The newest reading counts: a level read without a value after High is unknown again.
        later = [self.e.posture("defender_cloud_block_level", 2, when=at(-120)),
                 self.e.posture("defender_cloud_block_level", None, when=at(-60))]
        found = self.one([*later, self.block(windows_controls.ASR["email-executables"])], "defender-rule")
        self.assertEqual(("high", "unknown"), (found["severity"], found["windows_notified"]))

    def test_other_rule_events_keep_their_severity_and_say_what_they_know(self):
        found = self.one([self.block(OFFICE_CHILDREN)], "defender-rule")
        self.assertEqual("medium", found["severity"])
        self.assertNotIn("windows_notified", found)  # Windows shows its own notice for this rule
        found = self.one([self.block(None)], "defender-rule")  # no rule ID: whether Windows told anyone is unknown
        self.assertEqual(("high", "unknown"), (found["severity"], found["windows_notified"]))
        self.assertIn("the event names no rule", found["evidence"][0]["text"])
        found = self.one([self.block(LSASS, code=1129)], "defender-rule")  # a warn allowed through: not a block
        self.assertEqual("medium", found["severity"])
        self.assertNotIn("windows_notified", found)
        self.assertIn("Allowed through by the person at the keyboard.", found["evidence"][0]["text"])
        for code in (1123, 1126, 1127):
            with self.subTest(code=code):
                self.assertEqual("medium", self.one([self.block(None, code=code)], "defender-rule")["severity"])

    # -- Defender 5007 ------------------------------------------------------------------------------------------------

    def test_5007_severity_by_class(self):
        rule = ASR_KEY + "\\" + windows_controls.ASR["remote-management-children"]
        cases = [  # New Value, Old Value, rule, severity, setting_class
            (DEFENDER_KEY + r"\Exclusions\Paths\C:\ = 0x0", None, "defender-exclusion", "high", "exclusion"),
            (None, DEFENDER_KEY + r"\Exclusions\Paths\D:\Data = 0x0", "defender-exclusion", "high", "exclusion"),
            # Today's code says medium: no "\exclusions\" in the text. The class makes it a high exclusion.
            (POLICY_KEY + "\\Policy Manager\\ExcludedPaths = D:\\Data|C:\\", None, "defender-exclusion", "high",
             "exclusion"),
            (rule + " = 0", None, "defender-setting", "high", "asr_rule"),
            (rule + " = 5", None, "defender-setting", "high", "asr_rule"),  # "not configured": treated as off
            (None, rule + " = 2", "defender-setting", "high", "asr_rule"),  # removed
            (rule + " = 0x6", None, "defender-setting", "medium", "asr_rule"),
            (rule + " = 1", None, "defender-setting", "medium", "asr_rule"),
            (POLICY_KEY + r"\Policy Manager\AttackSurfaceReductionRules = 0", None, "defender-setting", "medium",
             "asr_rule"),  # one value for all rules: no action read
            (DEFENDER_KEY + r"\Real-Time Protection\DisableRealtimeMonitoring = 0x1", None, "defender-setting", "high",
             "realtime"),
            (DEFENDER_KEY + r"\Real-Time Protection\DisableRealtimeMonitoring = 0x0", None, "defender-setting",
             "medium", "realtime"),
            (DEFENDER_KEY + r"\Real-Time Protection\DisableRealtimeMonitoring = 0x7", None, "defender-setting",
             "medium", "realtime"),  # neither on nor off: unknown
            (POLICY_KEY + r"\Policy Manager\AllowBehaviorMonitoring = 0", None, "defender-setting", "high", "behavior"),
            (DEFENDER_KEY + r"\Real-Time Protection\DisableIOAVProtection = 0x1", None, "defender-setting", "high",
             "ioav"),
            (DEFENDER_KEY + r"\Real-Time Protection\DisableScriptScanning = 1", None, "defender-setting", "high",
             "script_scan"),
            (DEFENDER_KEY + r"\Real-Time Protection\DisableScriptScanning", None, "defender-setting", "medium",
             "script_scan"),  # no data: unknown
            (DEFENDER_KEY + r"\Spynet\SpynetReporting = 0x0", None, "defender-setting", "high", "cloud"),
            (DEFENDER_KEY + r"\Windows Defender Exploit Guard\Network Protection\EnableNetworkProtection = 0", None,
             "defender-setting", "high", "network_protection"),  # mode 0 is off
            (DEFENDER_KEY + r"\Signature Updates\ExampleValue = 0x1", None, "defender-setting", "medium", "other"),
            ("not a registry value", None, "defender-setting", "medium", "other"),
        ]
        for new, old, name, severity, cls in cases:
            with self.subTest(new=new, old=old):
                ev = self.change(new, old)
                self.assertEqual(cls, ev["fields"]["setting_class"])
                found = self.one([ev], name)
                # The adapter's subject digest (its folder, or the value name); the setting digest only without one.
                subject = ev["fields"].get("subject_digest") or sha(canonical(ev["fields"]["setting"]))[:16]
                self.assertEqual(severity, found["severity"])
                self.assertEqual(sha(canonical([name, None, f"{cls}|{subject}"])), found["subject_id"])
                self.assertEqual(f"Defender {name.removeprefix('defender-')} {cls}|{subject}", found["subject"])
        found = self.one([self.change(DEFENDER_KEY + r"\Exclusions\Paths\C:\Users\example = 0x0")], "defender-exclusion")
        self.assertIn("(exclusion, kind path, shape user_folder)", found["evidence"][0]["text"])
        self.assertNotIn("example", found["subject"] + found["evidence"][0]["text"])  # the path itself is never shown

    def test_no_5007_is_less_severe_than_today(self):
        """Today (revision 2 at 4e732be) a 5007 is a high defender-exclusion when the adapter's exclusion field says yes,
        else a medium defender-setting, grouped by the value digest. Every combination of the new fields keeps at
        least that; one without a known class keeps today's identity."""
        digest = sha(canonical("x"))[:16]
        classes = [*sorted(alerts.ENUMS["setting_class"]), None, "not-a-class"]
        for cls, exclusion, change, switched, action in itertools.product(
                classes, ("yes", "no", None), ("set", "removed", None), ("yes", "no", "unknown", None),
                [*range(7), None, "0"]):
            f = {k: v for k, v in (("setting", "x"), ("setting_class", cls), ("exclusion", exclusion),
                                   ("change", change), ("switched_off", switched), ("new_action", action))
                 if v is not None}
            rule, severity, subject = alerts.Evaluator({}).setting_change("5007", f, None)[:3]
            today = "high" if exclusion == "yes" else "medium"
            self.assertLessEqual(alerts.RANK[severity], alerts.RANK[today], f)
            if exclusion == "yes":
                self.assertEqual("defender-exclusion", rule, f)
            if cls not in alerts.ENUMS["setting_class"]:
                self.assertEqual(("defender-exclusion" if exclusion == "yes" else "defender-setting", today, digest),
                                 (rule, severity, subject), f)
        # Text the classifier could not place keeps today's severity, through the real adapter.
        odd = self.change(DEFENDER_KEY + r"\Signature Updates\ExampleValue = C:\Exclusions\x")
        self.assertEqual(("other", "yes"), (odd["fields"]["setting_class"], odd["fields"]["exclusion"]))
        self.assertEqual("high", self.one([odd], "defender-exclusion")["severity"])

    # -- CodeIntegrity -------------------------------------------------------------------------------------------------

    def test_the_five_new_code_integrity_ids_raise_no_alert(self):
        data = {"FileNameBuffer": r"C:\Program Files\ExampleVendor\exampleplugin.dll",
                "ProcessNameBuffer": r"C:\Windows\System32\lsass.exe"}
        events = [self.e.xml("codeintegrity", code, data) for code in (3033, 3063, 3065, 3066, 3087)]
        self.assertEqual(["signing_level_blocked", "shared_section_blocked", "shared_section_would_block",
                          "signing_level_would_block", "memory_integrity_incompatible"], [e["action"] for e in events])
        self.assertEqual([], [e for e in run(events) if e["action"] != "rule_status"])
        self.assertEqual([], [x for r in rows(events) for x in alerts.observed(r)])
        # The id sets are not extended: 3004 alone still raises app-block.
        driver = self.e.xml("codeintegrity", 3004, {"FileNameBuffer": r"C:\Windows\System32\drivers\exampledrv.sys"})
        self.assertEqual("high", self.one([driver], "app-block")["severity"])

    # -- Tamper Protection off by the owner's choice ---------------------------------------------------------------------

    def test_tamper_off_accepted_is_quiet_while_off_and_high_on_a_change_to_off(self):
        self.assertEqual([], raised(run(self.tamper(False, False, False), ACCEPTED)))  # the first reading is the baseline
        found = self.one(self.tamper(True, False, False), "defender-setting", ACCEPTED)
        self.assertEqual(("high", sha(canonical(["defender-setting", None, "tamper|off"]))),
                         (found["severity"], found["subject_id"]))
        self.assertEqual([], raised(run(self.tamper(True, False), ACCEPTED), "defender-off"))
        self.assertEqual(2, self.one(self.tamper(True, False, True, False), "defender-setting", ACCEPTED)["count"])
        # A reading without a value changes nothing: the last reading with one is compared.
        found = self.one(self.tamper(True, None, False), "defender-setting", ACCEPTED)
        self.assertIn("changed from on to off", found["evidence"][0]["text"])
        self.assertEqual([], raised(run(self.tamper(False, None, False), ACCEPTED)))
        self.assertEqual([], raised(run(self.tamper(None, False), ACCEPTED)))  # the first reading with a value
        # Without the key, off stays critical, and nothing else is raised.
        self.assertEqual("critical", self.one(self.tamper(True, False), "defender-off")["severity"])
        self.assertEqual([], raised(run(self.tamper(True, False)), "defender-setting"))
        self.assertEqual([], raised(run(self.tamper(True, False), {"tamper_off_accepted": False}), "defender-setting"))
        # Real-time protection off and a running mode other than Normal stay critical with the key.
        for setting, value in (("defender_realtime", False), ("defender_mode", "Passive Mode")):
            with self.subTest(setting=setting):
                found = self.one([self.e.posture(setting, value)], "defender-off", ACCEPTED)
                self.assertEqual("critical", found["severity"])

    def test_tamper_last_follows_the_newest_reading(self):
        ev = alerts.Evaluator(ACCEPTED)
        self.assertIsNone(ev.tamper_last)
        for value, expected in ((None, (None, False)), (True, (True, True)), (None, (True, False)),
                                (False, (False, True)), ("off", (False, False))):
            ev.add(rows([self.e.posture("defender_tamper", value)])[0])
            self.assertEqual(expected, (ev.tamper_last, ev.tamper_newest))

    def test_tamper_last_is_rebuilt_by_the_replay(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={}, defender=ACCEPTED)
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "journal"
            journal.init(root)
            journal.append(root, self.tamper(True, False))
            alerts.update(root, cfg)
            found, = [e["fields"] for e in journaled(root) if e["action"] == "raised"]
            self.assertEqual(("defender-setting", "high"), (found["rule"], found["severity"]))
            self.assertEqual(0, alerts.update(root, cfg))  # the next start replays the journal: not raised again
            journal.append(root, self.tamper(False, start=3600))  # still off
            self.assertEqual(0, alerts.update(root, cfg))
        with TemporaryDirectory() as tmp:  # retention kept no reading from before: the oldest held is the baseline
            root = Path(tmp) / "journal"
            journal.init(root)
            journal.append(root, self.tamper(False, False))
            alerts.update(root, cfg)
            self.assertEqual([], [e for e in journaled(root) if e["action"] == "raised"])

    # -- the upgrade ------------------------------------------------------------------------------------------------------

    def old_form(self, ev):
        """A 5007 as the adapter journaled it before the classes (0c9c27a and older): setting and exclusion only."""
        return {**ev, "fields": {k: v for k, v in ev["fields"].items() if k not in P1_FIELDS}}

    def before_follow_up(self, ev):
        """A 5007 as the adapter journaled it before the subject digest (dcc478f): class, no subject_digest."""
        return {**ev, "fields": {k: v for k, v in ev["fields"].items() if k not in P1B_FIELDS}}

    def history(self):
        return [self.old_form(self.change(DEFENDER_KEY + r"\Exclusions\Paths\C:\ = 0x0", when=at(1))),
                self.old_form(self.change(DEFENDER_KEY + r"\Real-Time Protection\DisableRealtimeMonitoring = 0x1",
                                          when=at(2))),
                self.e.xml("defender", 5004, when=at(3)), self.block(OFFICE_CHILDREN, when=at(4)),
                self.e.xml("codeintegrity", 3004, {"FileNameBuffer": r"C:\Windows\System32\drivers\exampledrv.sys"},
                           when=at(5)),
                self.e.sysmon_start(r"C:\Users\example\Downloads\tool.exe", when=at(6)),
                *self.tamper(True, False, start=600)]

    def test_an_upgrade_from_before_the_classes_raises_nothing_again_but_the_tamper_change(self):
        """The upgrade from a journal written before the 5007 classes (0c9c27a and older). A journal written by the
        adapter classes alone (4e732be) is not covered: P1 never ships without P5 (setting_change says so)."""
        before_cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "journal"
            journal.init(root)
            journal.append(root, self.history())
            alerts.update(root, before_cfg)  # what revision 2 at 4e732be writes for this journal, as pinned here
            opened = {(f["rule"], f["severity"], f["subject"]) for f in
                      (e["fields"] for e in journaled(root) if e["action"] == "raised")}
            exclusion = sha(canonical(DEFENDER_KEY + r"\Exclusions\Paths\C:\ = 0x0"))[:16]
            realtime = sha(canonical(DEFENDER_KEY + r"\Real-Time Protection\DisableRealtimeMonitoring = 0x1"))[:16]
            self.assertLessEqual({("defender-exclusion", "high", "Defender exclusion " + exclusion),
                                  ("defender-setting", "medium", "Defender setting " + realtime),
                                  ("defender-off", "critical", "defender_tamper")}, opened)
            self.assertEqual(7, len(opened))  # with the 5004, the rule block, the driver and the program
            self.assertEqual(2, alerts.REVISION)
            # The upgrade alone: the same identities, nothing raised, updated or closed.
            count = len(journaled(root))
            self.assertEqual(0, alerts.update(root, before_cfg))
            # The upgrade with the owner's key: the on-to-off change the journal holds raises its High once, and the
            # critical defender-off for Tamper Protection closes as its condition ends. Nothing else.
            alerts.update(root, SimpleNamespace(alerts={"enabled": True}, delivery={}, defender=ACCEPTED))
            out = appended(root, count)
            self.assertEqual([("raised", "defender-setting", "high")],
                             [(e["action"], e["fields"]["rule"], e["fields"]["severity"]) for e in out
                              if e["action"] != "closed"])
            closed, = [e["fields"]["alert"] for e in out if e["action"] == "closed"]
            tamper, = [e["fields"] for e in journaled(root) if e["action"] == "raised"
                       and e["fields"]["rule"] == "defender-off"]
            self.assertEqual(tamper["alert"], closed)
            # The next start: nothing again.
            self.assertEqual(0, alerts.update(root, SimpleNamespace(alerts={"enabled": True}, delivery={},
                                                                     defender=ACCEPTED)))

    def test_an_open_rule_alert_whose_severity_rose_is_updated_not_raised_again(self):
        """Records as 4e732be wrote them for a silent rule's block (medium) and a warn override (info): the upgrade
        updates the same alerts to their new severity; it opens no second alert."""
        events = [self.block(LSASS, when=at(1)), self.block(OFFICE_CHILDREN, code=1129, when=at(2))]
        old = []
        for record in alerts.evaluate(rows(events), NOW, {}):
            if record["action"] == "raised":
                f = dict(record["fields"])
                f.pop("windows_notified", None)
                f["severity"] = "info" if "1129" in f["evidence"][0]["text"] else "medium"
                f["evidence"] = [{**f["evidence"][0], "text": f["evidence"][0]["text"].partition(".")[0] + "."}]
                record = {**record, "fields": f}
            old.append(record)
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "journal"
            journal.init(root)
            journal.append(root, events)
            journal.append(root, old)
            count = len(journaled(root))
            alerts.update(root, cfg)
            out = appended(root, count)
            self.assertEqual({("updated", "high"), ("updated", "medium")},
                             {(e["action"], e["fields"]["severity"]) for e in out})
            self.assertEqual(2, len(out))
            self.assertEqual({f["fields"]["alert"] for f in old if f["action"] == "raised"},
                             {e["fields"]["alert"] for e in out})
            self.assertEqual(0, alerts.update(root, cfg))

    def test_windows_notified_keeps_the_most_severe_answer(self):
        rule = windows_controls.ASR["email-executables"]
        level = lambda v, s: self.e.posture("defender_cloud_block_level", v, when=at(s))  # noqa: E731
        events = [level(2, 0), self.block(rule, when=at(1)), level(0, 2), self.block(rule, when=at(3)),
                  level(2, 4), self.block(rule, when=at(5))]
        found = self.one(events, "defender-rule")
        self.assertEqual(("high", "no", 3), (found["severity"], found["windows_notified"], found["count"]))
        found = self.one([level(2, 0), self.block(rule, when=at(1)), level(None, 2), self.block(rule, when=at(3))],
                         "defender-rule")
        self.assertEqual(("high", "unknown"), (found["severity"], found["windows_notified"]))

    def test_the_board_keeps_windows_notified_for_the_feed_and_out_of_the_panel_block(self):
        rule = windows_controls.ASR["email-executables"]
        level = lambda v, s: self.e.posture("defender_cloud_block_level", v, when=at(s))  # noqa: E731
        events = [level(2, 0), self.block(rule, when=at(1)), level(0, 2), self.block(rule, when=at(3)),
                  level(2, 4), self.block(rule, when=at(5)), self.block(OFFICE_CHILDREN, when=at(6))]
        board = alerts.Board()
        for record in run(events):
            board.add({"evidence": record})
        # the silent rule (high) holds the most severe answer, "no"; the rule Windows notifies for (medium) has none
        self.assertEqual([(1, "no"), (2, None)],
                         sorted((i["rank"], i["windows_notified"]) for i in board.open.values()))
        block = board.block(NOW)
        self.assertEqual(2, len(block["open"]))
        for item in block["open"]:  # the panel's snapshot block is unchanged
            self.assertEqual({"advice", "evidence", "id", "meaning", "opened", "rule", "severity", "title"}, set(item))

    def test_disabling_defender_exclusion_now_covers_policy_manager_lists(self):
        listed = self.change(POLICY_KEY + "\\Policy Manager\\ExcludedPaths = D:\\Data|C:\\")
        self.assertEqual("no", listed["fields"]["exclusion"])  # before this release: a medium defender-setting
        self.assertEqual([], raised(run([listed], {"disabled_rules": ["defender-exclusion"]})))

    def test_the_tamper_critical_stays_open_while_the_newest_reading_is_on(self):
        """With the key, the critical defender-off from before it closes only once the newest reading says off; a
        reading that says on (or gives no value) leaves it open, as a recovery does without the key."""
        before = SimpleNamespace(alerts={"enabled": True}, delivery={})
        after = SimpleNamespace(alerts={"enabled": True}, delivery={}, defender=ACCEPTED)
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "journal"
            journal.init(root)
            journal.append(root, self.tamper(False))
            alerts.update(root, before)
            journal.append(root, self.tamper(True, None, start=600))
            alerts.update(root, after)
            self.assertEqual(["defender-off"], [a["rule"] for a in board_of(root)["open"]])
            journal.append(root, self.tamper(False, start=3600))
            alerts.update(root, after)
            open_ = board_of(root)["open"]
            self.assertEqual([("defender-setting", "high")], [(a["rule"], a["severity"]) for a in open_])

    # -- an acknowledged alert and a later weakening ------------------------------------------------------------------

    def acked(self, root, rule):
        """(acknowledged in the index, the panel item) of the one open alert of a rule."""
        item, = [a for a in board_of(root)["open"] if a["rule"] == rule]
        key, = [k for k in alerts.read_index(root)["open"] if k.startswith(item["id"])]
        return alerts.read_index(root)["open"][key]["acknowledged"], item

    def ack(self, root, rule):
        item, = [a for a in board_of(root)["open"] if a["rule"] == rule]
        alerts.disposition(root, item["id"], "acknowledged", None)
        alerts.update(root, SimpleNamespace(alerts={"enabled": True}, delivery={}))  # writes the index

    def stable(self, root, cfg):
        """A restart (a full replay) appends nothing, and a fresh replay derives the recorded state."""
        self.assertEqual(0, alerts.update(root, cfg))
        evaluator = alerts.Evaluator(cfg.alerts)
        for record in journal.inspect(root, include_events=True).events:
            evaluator.add(record)
        self.assertEqual([], [e for e in evaluator.evaluate(alerts.utc_now()) if e["action"] != "rule_status"])

    def journal_root(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name) / "journal"
        journal.init(root)
        return root

    def test_a_weakening_after_an_acknowledgement_reopens_the_alert(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        value = ASR_KEY + "\\" + windows_controls.ASR["remote-management-children"] + " = 1"  # set to block
        journal.append(root, [self.change(value, when=at(1))])
        alerts.update(root, cfg)
        self.ack(root, "defender-setting")
        self.assertEqual(True, self.acked(root, "defender-setting")[0])
        journal.append(root, [self.change(None, value, when=at(60))])  # the same rule removed: same digest, subject
        alerts.update(root, cfg)
        acknowledged, item = self.acked(root, "defender-setting")
        self.assertEqual((False, "high"), (acknowledged, item["severity"]))
        self.assertIn("Reopened: materially new since the acknowledgement: high, more severe than the medium "
                      "acknowledged", item["meaning"])
        self.assertNotIn("Acknowledged", item["advice"][0])
        self.stable(root, cfg)
        # Acknowledged again: a further high change of the same value reopens it again (a change, not a repeat).
        self.ack(root, "defender-setting")
        alerts.update(root, cfg)
        journal.append(root, [self.change(None, value, when=at(120))])
        alerts.update(root, cfg)
        acknowledged, item = self.acked(root, "defender-setting")
        self.assertEqual(False, acknowledged)
        self.assertIn("a high change after the acknowledgement", item["meaning"])
        self.stable(root, cfg)

    def test_a_silent_block_after_an_acknowledged_notified_one_reopens_the_alert(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        rule = windows_controls.ASR["email-executables"]
        journal.append(root, [self.e.posture("defender_cloud_block_level", 2, when=at(0)), self.block(rule, when=at(1))])
        alerts.update(root, cfg)
        self.assertEqual("medium", self.acked(root, "defender-rule")[1]["severity"])
        self.ack(root, "defender-rule")
        journal.append(root, [self.e.posture("defender_cloud_block_level", 0, when=at(60)),
                              self.block(rule, when=at(61))])
        alerts.update(root, cfg)
        acknowledged, item = self.acked(root, "defender-rule")
        self.assertEqual((False, "high"), (acknowledged, item["severity"]))
        self.stable(root, cfg)
        # A further silent block of the same rule and program is a repeat: the acknowledgement covers it.
        self.ack(root, "defender-rule")
        alerts.update(root, cfg)
        journal.append(root, [self.block(rule, when=at(120))])
        alerts.update(root, cfg)
        self.assertEqual(True, self.acked(root, "defender-rule")[0])
        self.stable(root, cfg)

    def test_an_exclusion_acknowledged_removed_and_added_again_reopens_each_time(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        value = DEFENDER_KEY + r"\Exclusions\Paths\C:\Users\example\Downloads = 0x0"
        journal.append(root, [self.change(value, when=at(1))])
        alerts.update(root, cfg)
        for n, step in enumerate((self.change(None, value, when=at(60)), self.change(value, when=at(120)))):
            with self.subTest(step=n):
                self.ack(root, "defender-exclusion")
                alerts.update(root, cfg)
                self.assertEqual(True, self.acked(root, "defender-exclusion")[0])
                journal.append(root, [step])
                alerts.update(root, cfg)
                acknowledged, item = self.acked(root, "defender-exclusion")
                self.assertEqual((False, "high"), (acknowledged, item["severity"]))
                self.stable(root, cfg)

    def test_a_weakening_folded_before_the_acknowledgement_but_not_recorded_reopens_it(self):
        """The owner acknowledged what the index showed (medium); the high change was already in the journal."""
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        value = ASR_KEY + "\\" + windows_controls.ASR["remote-management-children"] + " = 1"
        journal.append(root, [self.change(value, when=at(1))])
        alerts.update(root, cfg)
        journal.append(root, [self.change(None, value, when=at(60))])  # no pass between it and the acknowledgement
        self.ack(root, "defender-setting")
        alerts.update(root, cfg)
        acknowledged, item = self.acked(root, "defender-setting")
        self.assertEqual((False, "high"), (acknowledged, item["severity"]))
        self.stable(root, cfg)

    def test_repeats_and_equal_changes_after_an_acknowledgement_stay_acknowledged(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        journal.append(root, [self.e.sysmon_start(TOOL, when=at(1)),
                              self.change(DEFENDER_KEY + r"\Signature Updates\ExampleValue = 0x1", when=at(2))])
        alerts.update(root, cfg)
        self.ack(root, "unknown-program")
        self.ack(root, "defender-setting")
        journal.append(root, [self.e.sysmon_start(TOOL, when=at(600)),  # the same high program started again
                              self.change(DEFENDER_KEY + r"\Signature Updates\ExampleValue = 0x1", when=at(601))])
        alerts.update(root, cfg)
        self.assertEqual((True, True), (self.acked(root, "unknown-program")[0], self.acked(root, "defender-setting")[0]))
        self.assertEqual("high", self.acked(root, "unknown-program")[1]["severity"])
        self.stable(root, cfg)

    # -- a condition that ends and begins again ----------------------------------------------------------------

    def test_protection_off_again_after_on_reopens_the_acknowledged_alert(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        journal.append(root, [self.e.posture("defender_realtime", False, when=at(1))])
        alerts.update(root, cfg)
        self.ack(root, "defender-off")
        self.assertEqual(True, self.acked(root, "defender-off")[0])
        journal.append(root, [self.e.posture("defender_realtime", True, when=at(60))])  # on: the alert stays open
        alerts.update(root, cfg)
        journal.append(root, [self.e.posture("defender_realtime", False, when=at(120))])
        alerts.update(root, cfg)
        acknowledged, item = self.acked(root, "defender-off")
        self.assertEqual((False, "high"), (acknowledged, item["severity"]))
        self.assertIn("Reopened: materially new since the acknowledgement: off again after being on since the "
                      "acknowledgement", item["meaning"])
        self.stable(root, cfg)
        # A further "off" reading with no on in between is a repeat of the same condition.
        self.ack(root, "defender-off")
        journal.append(root, [self.e.posture("defender_realtime", False, when=at(180))])
        alerts.update(root, cfg)
        self.assertEqual(True, self.acked(root, "defender-off")[0])
        self.stable(root, cfg)

    def test_a_process_protection_event_after_enabled_reopens_the_alert(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        journal.append(root, [self.e.xml("defender", 5001, when=at(1))])
        alerts.update(root, cfg)
        self.ack(root, "defender-off")
        journal.append(root, [self.e.xml("defender", 5000, when=at(60)), self.e.xml("defender", 5001, when=at(61))])
        alerts.update(root, cfg)
        acknowledged, item = self.acked(root, "defender-off")
        self.assertEqual((False, "high", 2), (acknowledged, item["severity"], 2))  # 5001, 5001: no 5000
        self.assertIn("disabled again after it was reported enabled", item["meaning"])
        self.stable(root, cfg)
        # A 5001 with no 5000 in between is a repeat.
        self.ack(root, "defender-off")
        journal.append(root, [self.e.xml("defender", 5001, when=at(120))])
        alerts.update(root, cfg)
        self.assertEqual(True, self.acked(root, "defender-off")[0])
        self.stable(root, cfg)

    def test_tamper_off_again_without_the_key_reopens_the_critical(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        journal.append(root, self.tamper(False, True, False))
        alerts.update(root, cfg)
        self.ack(root, "defender-off")
        self.assertEqual(True, self.acked(root, "defender-off")[0])
        journal.append(root, self.tamper(False, False, start=3600))  # off, off: a repeat
        alerts.update(root, cfg)
        self.assertEqual(True, self.acked(root, "defender-off")[0])
        journal.append(root, self.tamper(True, False, start=7200))  # on, then off again
        alerts.update(root, cfg)
        acknowledged, item = self.acked(root, "defender-off")
        self.assertEqual((False, "high"), (acknowledged, item["severity"]))
        self.stable(root, cfg)

    def test_allowing_a_blocked_program_through_after_an_acknowledgement_reopens_once(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        rule = windows_controls.ASR["safe-mode-reboot"]
        journal.append(root, [self.block(rule, when=at(1))])
        alerts.update(root, cfg)
        self.ack(root, "defender-rule")
        journal.append(root, [self.block(rule, code=1129, when=at(60))])
        alerts.update(root, cfg)
        acknowledged, item = self.acked(root, "defender-rule")
        self.assertEqual(False, acknowledged)
        self.assertIn("allowed through at the keyboard", item["meaning"])
        self.stable(root, cfg)
        # A second warning before the next acknowledgement is a repeat.
        journal.append(root, [self.block(rule, code=1129, when=at(120))])
        alerts.update(root, cfg)
        self.assertEqual(False, self.acked(root, "defender-rule")[0])
        self.ack(root, "defender-rule")
        journal.append(root, [self.block(rule, code=1129, when=at(180))])
        alerts.update(root, cfg)
        self.assertEqual(False, self.acked(root, "defender-rule")[0])
        self.stable(root, cfg)
        # Acknowledged once more: the next warning reopens it again.
        self.ack(root, "defender-rule")
        journal.append(root, [self.block(rule, code=1129, when=at(240))])
        alerts.update(root, cfg)
        self.assertEqual(False, self.acked(root, "defender-rule")[0])

    # -- the 5007 follow-up: subject digest, mode ranks, cloud level, tamper, other --------------------------------------

    def test_a_folder_and_its_temporary_paths_are_one_alert(self):
        folder = DEFENDER_KEY + r"\Exclusions\Paths\C:\Users\example\Downloads = 0x0"
        paths = [DEFENDER_KEY + r"\Exclusions\TemporaryPaths\C:\Users\example\Downloads\tool{}.exe = 0x3".format(
            n) for n in range(3)]
        found = [e for e in run([self.change(folder, when=at(0)), *[self.change(p, when=at(n + 1))
                                                                   for n, p in enumerate(paths)]])]
        raised_ = raised(found, "defender-exclusion")
        self.assertEqual(1, len(raised_))
        self.assertEqual(("high", 4), (raised_[0]["severity"], raised_[0]["count"]))
        self.assertIn("temporary_path", raised_[0]["evidence"][1]["text"])
        self.assertIn("TemporaryPaths key", raised_[0]["evidence"][1]["text"])
        self.assertIn("row 11.20", raised_[0]["evidence"][1]["text"])

    def test_mode_ranks_and_cloud_level(self):
        np_key = DEFENDER_KEY + r"\Windows Defender Exploit Guard\Network Protection\EnableNetworkProtection"
        cfa_key = DEFENDER_KEY + r"\Windows Defender Exploit Guard\Controlled Folder Access\EnableControlledFolderAccess"
        pua_key = DEFENDER_KEY + r"\PUAProtection"
        cloud_key = DEFENDER_KEY + r"\MpEngine\MpCloudBlockLevel"
        cases = [  # old, new, key, severity
            (1, 2, np_key, "high"), (2, 0, np_key, "high"), (2, 1, np_key, "medium"), (1, 1, np_key, "medium"),
            (1, 3, cfa_key, "high"), (3, 2, cfa_key, "high"), (2, 4, cfa_key, "medium"), (2, 0, cfa_key, "high"),
            (1, 2, pua_key, "high"), (0, 1, pua_key, "medium"),
            (4, 0, cloud_key, "high"), (0, 2, cloud_key, "medium"), (2, 4, cloud_key, "medium"),
            (None, 0, cfa_key, "high"), (None, 0, cloud_key, "high"), (None, 1, pua_key, "medium"),
        ]
        for old, new, key, severity in cases:
            with self.subTest(old=old, new=new, key=key):
                self.assertEqual(severity, self.one([self.change(f"{key} = 0x{new:X}",
                                                                 f"{key} = 0x{old:X}" if old is not None else None)],
                                                    "defender-setting")["severity"])
        for key in (np_key, cfa_key, pua_key, cloud_key):  # removed is off whatever the old value
            with self.subTest(key=key):
                found = self.one([self.change(None, key + " = 0x2")], "defender-setting")
                self.assertEqual("high", found["severity"])
                self.assertIn("removed", found["evidence"][0]["text"])

    def test_removing_a_value_that_carries_no_mode_is_medium(self):
        # A value under the mode's key that carries no number (a number row is High when removed: see above).
        for key in (DEFENDER_KEY + r"\Windows Defender Exploit Guard\Network Protection\ExamplePolicy",
                    DEFENDER_KEY + r"\Windows Defender Exploit Guard\Controlled Folder Access\ExamplePolicy"):
            with self.subTest(key=key):
                found = self.one([self.change(None, key + " = 0x1")], "defender-setting")
                self.assertEqual("medium", found["severity"])
                self.assertIn("carries no mode number", found["evidence"][0]["text"])

    def test_a_cloud_level_without_a_readable_level_leaves_the_rule_answer_unknown(self):
        rule = windows_controls.ASR["email-executables"]
        cloud = DEFENDER_KEY + r"\MpEngine\MpCloudBlockLevel"
        self.assertEqual(("medium", "yes"), self.acked_result([self.change(cloud + " = 0x2"), self.block(rule)]))
        # Removed: no level is known any more, so an old one does not keep the answer "yes".
        self.assertEqual(("high", "unknown"),
                         self.acked_result([self.change(cloud + " = 0x2"), self.change(None, cloud + " = 0x2"),
                                            self.block(rule)]))
        flagged = self.change(cloud + " = 0x2")
        flagged["fields"] = {**flagged["fields"], "new_number": "2", "abnormal": "new_number"}
        self.assertEqual(("high", "unknown"), self.acked_result([self.change(cloud + " = 0x4"), flagged,
                                                                 self.block(rule)]))

    def test_an_old_policy_manager_list_alert_joins_the_new_exclusion_record(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        key = POLICY_KEY + "\\Policy Manager\\ExcludedPaths"
        value = key + " = C:\\Users\\example|D:\\Lab"
        journal.append(root, [self.old_form(self.change(value, when=at(1)))])  # before the classes: a setting, medium
        alerts.update(root, cfg)
        old, = board_of(root)["open"]
        self.assertEqual(("defender-setting", "medium"), (old["rule"], old["severity"]))  # dcc478f: not an exclusion
        count = len(journaled(root))
        journal.append(root, [self.change(value, when=at(60))])  # the same value, read as a class-only exclusion
        alerts.update(root, cfg)
        out = appended(root, count)
        self.assertEqual(0, sum(e["action"] == "raised" for e in out))
        now, = board_of(root)["open"]
        self.assertEqual((old["id"], "defender-setting"), (now["id"], now["rule"]))

    def test_a_disabled_setting_rule_does_not_swallow_the_new_exclusion_record(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        key = POLICY_KEY + "\\Policy Manager\\ExcludedPaths"
        value = key + " = C:\\Users\\example|D:\\Lab"
        journal.append(root, [self.old_form(self.change(value, when=at(1)))])
        alerts.update(root, cfg)
        old, = board_of(root)["open"]
        self.assertEqual(("defender-setting", "medium"), (old["rule"], old["severity"]))
        count = len(journaled(root))
        disabled = SimpleNamespace(alerts={"enabled": True, "disabled_rules": ["defender-setting"]}, delivery={})
        journal.append(root, [self.change(value, when=at(60))])  # the owner has since disabled defender-setting
        alerts.update(root, disabled)
        new, = raised(appended(root, count))
        self.assertEqual(("defender-exclusion", "high"), (new["rule"], new["severity"]))
        self.stable(root, disabled)

    def test_a_malformed_number_is_never_fine(self):
        np_key = DEFENDER_KEY + r"\Windows Defender Exploit Guard\Network Protection\EnableNetworkProtection"
        # A set whose New Value is a default prefix without DWORD data, and one whose number is flagged by the adapter.
        found = self.one([self.change("Default\\Windows Defender Exploit Guard\\Network Protection\\"
                                      "EnableNetworkProtection = audit")], "defender-setting")
        self.assertEqual("high", found["severity"])
        self.assertIn("could not be read", found["evidence"][0]["text"])
        flagged = self.change(np_key + " = 0x2")
        flagged["fields"] = {**flagged["fields"], "new_number": "2", "abnormal": "new_number"}
        found = self.one([flagged], "defender-setting")
        self.assertEqual("high", found["severity"])
        # A row under the same key that carries no number by design stays medium.
        found = self.one([self.change(DEFENDER_KEY + r"\Windows Defender Exploit Guard\Network Protection"
                                      r"\ExamplePolicy = 0x1")], "defender-setting")
        self.assertEqual("medium", found["severity"])
        self.assertIn("carries no mode number", found["evidence"][0]["text"])

    def test_a_cloud_level_event_answers_for_the_silent_rules(self):
        rule = windows_controls.ASR["email-executables"]
        block = self.block(rule)
        self.assertEqual(("high", "unknown"), self.acked_result([block]))
        lowered = self.change(DEFENDER_KEY + r"\MpEngine\MpCloudBlockLevel = 0x0")
        self.assertEqual(("high", "no"), self.acked_result([lowered, block]))
        raised_ = self.change(DEFENDER_KEY + r"\MpEngine\MpCloudBlockLevel = 0x2")
        self.assertEqual(("medium", "yes"), self.acked_result([raised_, block]))

    def acked_result(self, events):
        found = self.one(events, "defender-rule")
        return found["severity"], found["windows_notified"]

    def test_tamper_5007_is_medium_and_leaves_the_posture_state_alone(self):
        ev = alerts.Evaluator(ACCEPTED)
        for value in ("0x1", "0x0"):
            ev.add(rows([self.change(DEFENDER_KEY + r"\Features\TamperProtection = " + value)])[0])
            self.assertEqual((None, False), (ev.tamper_last, ev.tamper_newest))
        out = [e for e in ev.evaluate(NOW) if e["action"] == "raised"]
        self.assertEqual(["medium"], [e["fields"]["severity"] for e in out])
        self.assertIn("decided by the posture check", out[0]["fields"]["evidence"][0]["text"])

    def test_asr_back_to_default_and_other_by_name(self):
        rule = ASR_KEY + "\\" + windows_controls.ASR["remote-management-children"]
        found = self.one([self.change("Default\\Windows Defender Exploit Guard\\ASR\\Rules\\"
                                      + windows_controls.ASR["remote-management-children"] + " = 0x0")],
                         "defender-setting")
        self.assertEqual("high", found["severity"])
        self.assertIn("back to its default", found["evidence"][0]["text"])
        self.assertNotIn("off action", found["evidence"][0]["text"])
        # Two changes of one diagnostic value join one medium alert; another value is another alert.
        value = DEFENDER_KEY + r"\SpyNet\ExampleTimeValue = 2026-11-01T01:00:00Z"
        changed = DEFENDER_KEY + r"\SpyNet\ExampleTimeValue = 2026-11-01T01:05:00Z"
        out = run([self.change(value, when=at(0)), self.change(changed, when=at(60)),
                   self.change(DEFENDER_KEY + r"\SpyNet\ExampleOtherValue = 0x1", when=at(120))])
        found = raised(out, "defender-setting")
        self.assertEqual([1, 2], sorted(f["count"] for f in found))
        self.assertEqual(2, len({f["subject_id"] for f in found}))

    def test_a_new_form_record_joins_the_open_alert_of_its_old_subject(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        value = DEFENDER_KEY + r"\Exclusions\Paths\C:\Users\example\Downloads = 0x0"
        old = self.before_follow_up(self.change(value, when=at(1)))
        self.assertNotIn("subject_digest", old["fields"])
        self.assertIn("setting_class", old["fields"])  # an alert of dcc478f: classified, but no digest
        journal.append(root, [old])
        alerts.update(root, cfg)
        before, = [a for a in board_of(root)["open"]]
        count = len(journaled(root))
        journal.append(root, [self.change(value, when=at(60))])  # the same value: one digest of its folder
        alerts.update(root, cfg)
        out = appended(root, count)
        self.assertEqual(0, sum(e["action"] == "raised" for e in out))
        after, = board_of(root)["open"]
        self.assertEqual((before["id"], 2), (after["id"], 2))  # same alert, folded, not raised beside

    def test_a_weaker_mode_and_a_wider_exclusion_after_an_acknowledgement_reopen(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        np_key = DEFENDER_KEY + r"\Windows Defender Exploit Guard\Network Protection\EnableNetworkProtection"
        root = self.journal_root()
        journal.append(root, [self.change(np_key + " = 0x1", when=at(1))])  # block
        alerts.update(root, cfg)
        self.ack(root, "defender-setting")
        journal.append(root, [self.change(np_key + " = 0x2", np_key + " = 0x1", when=at(60))])  # audit: weaker
        alerts.update(root, cfg)
        self.assertEqual(False, self.acked(root, "defender-setting")[0])
        self.stable(root, cfg)
        list_key = POLICY_KEY + "\\Policy Manager\\ExcludedPaths"
        root = self.journal_root()
        journal.append(root, [self.change(list_key + " = C:\\Users\\example", when=at(1))])
        alerts.update(root, cfg)
        self.ack(root, "defender-exclusion")
        journal.append(root, [self.change(list_key + " = D:\\Lab|C:\\Users\\example", when=at(60))])
        alerts.update(root, cfg)
        acknowledged, item = self.acked(root, "defender-exclusion")
        self.assertEqual((False, "high"), (acknowledged, item["severity"]))
        self.stable(root, cfg)

    def test_realtime_on_then_off_under_one_name_subject_reopens(self):
        cfg = SimpleNamespace(alerts={"enabled": True}, delivery={})
        root = self.journal_root()
        key = DEFENDER_KEY + r"\Real-Time Protection\DisableRealtimeMonitoring"
        journal.append(root, [self.change("Default\\Real-Time Protection\\DisableRealtimeMonitoring = 0x0",
                                          when=at(1))])  # on
        alerts.update(root, cfg)
        self.ack(root, "defender-setting")
        journal.append(root, [self.change(key + " = 0x1", when=at(60))])  # off: same name, same subject
        alerts.update(root, cfg)
        open_, = board_of(root)["open"]
        self.assertEqual(("defender-setting", "high", False),
                         (open_["rule"], open_["severity"], self.acked(root, "defender-setting")[0]))
        self.stable(root, cfg)

    def test_a_classified_record_without_a_digest_keeps_the_p5_subject(self):
        ev = self.before_follow_up(self.change(DEFENDER_KEY + r"\Real-Time Protection\DisableIOAVProtection = 0x1"))
        found = self.one([ev], "defender-setting")
        digest = sha(canonical(ev["fields"]["setting"]))[:16]
        self.assertEqual(sha(canonical(["defender-setting", None, "ioav|" + digest])), found["subject_id"])

    def test_no_5007_is_less_severe_than_dcc478f(self):
        """The dcc478f rule: a high defender-exclusion when the exclusion field says yes or the class is exclusion, else
        medium. Every 5007 fixture of the adapter tests, and generated records over every field, keep at least that."""
        captured, real = [], adapters.decode_xml

        def tap(*args, **kw):
            for ev in real(*args, **kw):
                if (ev.get("class"), ev.get("action")) == ("protection", "config_changed"):
                    captured.append(ev["fields"])
                yield ev
        suite = unittest.TestSuite()  # every adapter test: the tap keeps only the 5007 records it decodes
        for name in dir(adapters):
            cls = getattr(adapters, name)
            if isinstance(cls, type) and issubclass(cls, unittest.TestCase):
                suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(cls))
        with patch.object(adapters, "decode_xml", tap):
            result = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
        self.assertTrue(result.wasSuccessful(), result.failures + result.errors)
        self.assertEqual(94, len(captured))
        rng = random.Random(5)
        classes = [*sorted(alerts.ENUMS["setting_class"]), None, "not-a-class"]
        for n in range(3000):
            f = {"setting": DEFENDER_KEY + r"\Example" + str(n) + " = 0x1"}
            if rng.random() < 0.95:
                f["setting_class"] = rng.choice(classes)
            if rng.random() < 0.7:
                f["exclusion"] = rng.choice(["yes", "no"])
            f["change"] = rng.choice(["set", "removed", "default"])
            choice = rng.random()
            if choice < 0.2:
                f["switched_off"] = rng.choice(["yes", "no", "unknown"])
            elif choice < 0.4:
                f["new_action"] = rng.choice([0, 1, 2, 5, 6])
            elif choice < 0.6:
                if rng.random() < 0.7:
                    f["old_number"] = rng.choice([0, 1, 2, 3, 4, 6])
                if rng.random() < 0.9:
                    f["new_number"] = rng.choice([0, 1, 2, 3, 4, 6])
            elif choice < 0.7:
                f["abnormal"] = rng.choice(["new_number", "old_number,new_number"])
            if rng.random() < 0.5:
                f["subject_digest"] = f"{n:016x}"
            captured.append(f)
        for f in captured:
            rule, severity = alerts.Evaluator({}).setting_change("5007", f, None)[:2]
            today = "high" if f.get("exclusion") == "yes" or f.get("setting_class") == "exclusion" else "medium"
            self.assertLessEqual(alerts.RANK[severity], alerts.RANK[today], (f, severity, today))
            if f.get("exclusion") == "yes" or f.get("setting_class") == "exclusion":
                self.assertEqual("defender-exclusion", rule, f)

    # -- signed configuration --------------------------------------------------------------------------------------------

    def test_tamper_off_accepted_in_the_signed_configuration(self):
        self.assertEqual(ACCEPTED, config.validate_defender(ACCEPTED, "windows"))
        both = {"trusted_folder": "C:\\Trusted", "tamper_off_accepted": False}
        self.assertEqual(both, config.validate_defender(both, "windows"))
        for bad in (1, "true", None, [True]):
            with self.subTest(bad=bad), self.assertRaisesRegex(Invalid, "tamper_off_accepted must be true or false"):
                config.validate_defender({"tamper_off_accepted": bad}, "windows")
        for table, profile in ((ACCEPTED, "linux"), (ACCEPTED, "fixture"), ({**ACCEPTED, "other": 1}, "windows")):
            with self.subTest(table=table, profile=profile), self.assertRaisesRegex(Invalid, "Windows profile"):
                config.validate_defender(table, profile)

        def load(extra):
            with TemporaryDirectory() as tmp:
                path = Path(tmp) / "wardbook.toml"
                path.write_text((ROOT / "wardbook.toml").read_text().replace('profile = "fixture"', 'profile = "windows"')
                                + extra, encoding="utf-8")
                return config.load(path)
        self.assertEqual(ACCEPTED, load("\n[defender]\ntamper_off_accepted = true\n").defender)
        # The key does not stand in for the trusted folder the control needs.
        selected = ("\n[controls]\nenvironment = 'guest'\ntarget_id = '" + "ab" * 32 + "'\n"
                    "[controls.items]\nmp-trusted-folder = 'exclude'\n")
        with self.assertRaisesRegex(Invalid, r"^control mp-trusted-folder requires \[defender\] trusted_folder$"):
            load(selected + "\n[defender]\ntamper_off_accepted = true\n")
        # The alert configuration takes the notify keys; a TOML date is kept as YYYY-MM-DD.
        cfg = load("\n[alerts]\nenabled = true\nnotify_quiet_until = 2026-12-12\nnotify_high_per_hour = 5\n"
                   "critical_repeat_minutes = 60\n")
        self.assertEqual({"enabled": True, "notify_quiet_until": "2026-12-12", "notify_high_per_hour": 5,
                          "critical_repeat_minutes": 60}, cfg.alerts)

    def test_notify_keys(self):
        ok = {"enabled": True, "notify_quiet_until": date(2026, 12, 12), "notify_high_per_hour": 1,
              "critical_repeat_minutes": 15}
        self.assertEqual({**ok, "notify_quiet_until": "2026-12-12"}, alerts.validate_config(ok, "windows"))
        for key, value in (("notify_quiet_until", "2026-12-12"), ("notify_high_per_hour", 20),
                           ("critical_repeat_minutes", 1440)):
            with self.subTest(key=key, value=value):
                self.assertEqual(value, alerts.validate_config({"enabled": True, key: value}, "windows")[key])
        bad = [("notify_quiet_until", v) for v in ("2026-13-01", "2026-12-12T00:00:00Z", "12/12/2026", 20261212,
                                                    datetime(2026, 12, 12, tzinfo=timezone.utc))]
        bad += [("notify_high_per_hour", v) for v in (0, 21, True, "5", 5.0)]
        bad += [("critical_repeat_minutes", v) for v in (14, 1441, False, "60")]
        for key, value in bad:
            with self.subTest(key=key, value=value), self.assertRaisesRegex(Invalid, key):
                alerts.validate_config({"enabled": True, key: value}, "windows")


if __name__ == "__main__":
    unittest.main()
