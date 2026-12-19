"""Outbound allow-list, learning mode: identity, proposals, caps, the report, the panel block and the command."""
import ast
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from xml.sax.saxutils import escape

from wardbook import config, journal, outbound
from wardbook.codec import Invalid, canonical
from wardbook.outbound import Learner, programs_outbound
from wardbook.appcontrol import Drives
from wardbook.windows_xml import decode_xml

BASE = Path(__file__).resolve().parents[1]
CONF = BASE / "wardbook.toml"
sys.path.insert(0, str(BASE / "panel" / "tools"))
import snapshot_check  # noqa: E402
from tests.test_offline_cli import wardbook_child  # noqa: E402  (fake volumes in the child)

NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'
NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
MARKER = "CMDLINE-MARKER-7f3a"
VOL3 = "\\device\\harddiskvolume3"
APP = VOL3 + "\\program files\\app\\app.exe"  # Program Files: always needs review while no signer is recorded
TOOL = VOL3 + "\\windows\\system32\\tool.exe"  # inside C:\Windows: can be proposed
SVCHOST = VOL3 + "\\windows\\system32\\svchost.exe"
APP_C, TOOL_C = "C:\\program files\\app\\app.exe", "C:\\windows\\system32\\tool.exe"
try:
    KEYGEN = config.ssh_keygen()
except Invalid:
    KEYGEN = None


def when(days=0, hours=0, minutes=0):
    return (NOW - timedelta(days=days, hours=hours, minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Xml:
    """Exported Windows Event XML, as windows_xml.decode_xml reads it."""

    def __init__(self):
        self.record = 0

    def system(self, provider, channel, code, at):
        self.record += 1
        return (f'<System><Provider Name="{provider}"/><EventID>{code}</EventID><EventRecordID>{self.record}'
                f'</EventRecordID><Channel>{channel}</Channel><TimeCreated SystemTime="{at}"/></System>')

    def data(self, **values):
        return "".join(f'<Data Name="{k}">{escape(str(v))}</Data>' for k, v in values.items())

    def conn(self, at, app, ip, port, proto="6", code=5156, pid=100, direction="%%14593"):
        extra = {"FilterOrigin": "Default Outbound"} if code == 5157 else {}
        body = self.data(Direction=direction, ProcessID=pid, Application=app, DestAddress=ip, DestPort=port,
                         Protocol=proto, **extra)
        return (f'<Event {NS}>{self.system("Microsoft-Windows-Security-Auditing", "Security", code, at)}'
                f'<EventData>{body}</EventData></Event>')

    def start(self, at, image, pid=100):
        body = self.data(NewProcessId=hex(pid), NewProcessName=image, ProcessId="0x4", CommandLine=MARKER)
        return (f'<Event {NS}>{self.system("Microsoft-Windows-Security-Auditing", "Security", 4688, at)}'
                f'<EventData>{body}</EventData></Event>')

    def sysmon(self, at, image, pid, sha):
        body = self.data(Image=image, ProcessId=pid, ProcessGuid="{11111111-2222-3333-4444-555555555555}",
                         Hashes=f"SHA256={sha}", CommandLine=MARKER)
        return (f'<Event {NS}>{self.system("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational", 1, at)}'
                f'<EventData>{body}</EventData></Event>')

    def signed(self, at, image, pid=300, sha=None, status="Valid", signed="True", signer="Contoso Ltd"):
        """A Sysmon process start with Sysmon's signature report (data names UNVERIFIED for event 1)."""
        values = {"Image": image, "ProcessId": pid, "ProcessGuid": "{11111111-2222-3333-4444-555555555555}",
                  "CommandLine": MARKER}
        values.update({} if sha is None else {"Hashes": f"MD5={'0' * 32},SHA256={sha}"})
        values.update({k: v for k, v in (("Signature", signer), ("SignatureStatus", status), ("Signed", signed))
                       if v is not None})
        return (f'<Event {NS}>{self.system("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational", 1, at)}'
                f'<EventData>{self.data(**values)}</EventData></Event>')

    def anchor(self, letter="C", volume=3, pids=(50, 51, 52), days=16):
        """Process starts and matching connections that tie a volume to a letter; days=16 completes a 14-day window."""
        parts = []
        for pid in pids:
            parts += [self.start(when(days), f"{letter}:\\Windows\\System32\\anchor.exe", pid=pid),
                      self.conn(when(days), f"\\device\\harddiskvolume{volume}\\windows\\system32\\anchor.exe",
                                "192.0.2.250", 443, pid=pid)]
        return parts


CFG = config.load(CONF)


LIVE = "live-windows-channel"  # records this PC's own collector wrote; exported files decode as saved-windows-xml


def decode(parts, epoch="sec.1", host="h1", boot="b1", capture=LIVE):
    """As this PC's collector writes them (imports are never judged, so never proposed); capture: an import."""
    return list(decode_xml(("<Events>" + "".join(parts) + "</Events>").encode(), epoch, CFG, host, boot, capture=capture))


def learn(events, clock=NOW.timestamp, system="C:", devices=None, problem=None, system_problem=None):
    learner = Learner(clock=clock, system=system, devices=devices, devices_problem=problem,
                      system_problem=system_problem)
    for seq, ev in enumerate(events, 1):
        learner.add({"seq": str(seq), "evidence": ev})
    return learner


def program(report, path):
    return next(p for p in report["programs"] if p["path"] == path)


def rules_of(report, path):
    return {(r["protocol"], r["remote_port"]): r for r in program(report, path)["rules"]}


def stable(x, app=TOOL, ip="192.0.2.10", port=443, pid=100, days=(10, 7, 4, 2), each=2):
    return [x.conn(when(d, minutes=i), app, ip, port, pid=pid) for d in days for i in range(each)]


def snapshot(block):
    doc = json.loads((BASE / "panel" / "samples" / "healthy.json").read_text(encoding="utf-8"))
    doc["programs"]["outbound"] = block
    snapshot_check.validate(doc)
    return doc


class LearningTest(unittest.TestCase):
    def test_permitted_blocked_resolution_and_program_status(self):
        x = Xml()
        events = decode([*x.anchor(), *stable(x), x.conn(when(0, hours=2), TOOL, "198.51.100.5", 8080, code=5157),
                         x.conn(when(0, hours=3), TOOL, "198.51.100.5", 8080, code=5157)])
        self.assertEqual({"permit", "deny"}, {e["action"] for e in events if e["class"] == "connections"})
        report = learn(events).report(NOW)
        self.assertTrue(report["window"]["complete"])
        tool = program(report, TOOL_C)
        self.assertEqual(("resolved", TOOL, "windows"), (tool["identity"], tool["device_path"], tool["location"]))
        rules = rules_of(report, TOOL_C)
        self.assertEqual("proposed", rules["tcp", 443]["status"], rules["tcp", 443]["reasons"])
        self.assertEqual(["192.0.2.10"], rules["tcp", 443]["remote_addresses"])
        self.assertEqual({"permitted": 8, "blocked": 0, "permitted_whole_days": 8, "periods": 4}, rules["tcp", 443]["window"])
        self.assertEqual("excluded", rules["tcp", 8080]["status"])
        self.assertIn("every attempt in the window was blocked by Windows", rules["tcp", 8080]["reasons"])
        self.assertEqual(("proposed", {"proposed": 1, "needs-review": 0, "excluded": 1}),
                         (tool["status"], tool["rule_statuses"]))  # a program with a proposal shows it
        self.assertEqual(2, report["totals"]["blocked_by_windows"])
        self.assertEqual([], report["would_have_been_blocked"])
        self.assertEqual(2, programs_outbound(learn(events), NOW)["blocked_24h"])

    def test_unresolved_device_path_and_conflicting_volume(self):
        x = Xml()
        alone = "\\device\\harddiskvolume9\\tools\\t.exe"
        both = "\\device\\harddiskvolume4\\x\\y.exe"
        once = "\\device\\harddiskvolume6\\x\\y.exe"
        parts = [*stable(x, app=alone, pid=200), x.start(when(9), "E:\\x\\y.exe", pid=399),
                 x.conn(when(9), once, "192.0.2.1", 443, pid=399)]
        for i, letter in enumerate("CCDD"):
            parts += [x.start(when(11), f"{letter}:\\x\\y.exe", pid=300 + i), x.conn(when(11), both, "192.0.2.1", 443, pid=300 + i)]
        report = learn(decode(parts)).report(NOW)
        lone = program(report, alone)
        self.assertEqual(("unresolved", "no recorded process matched this volume"), (lone["identity"], lone["identity_note"]))
        self.assertTrue(all(r["status"] != "proposed" for r in lone["rules"]))
        self.assertEqual("conflicting drive letters recorded for this volume", program(report, both)["identity_note"])
        self.assertIn("needs 2", program(report, once)["identity_note"])

    def test_a_pid_from_another_boot_does_not_resolve(self):
        x = Xml()
        events = decode([x.start(when(12), "C:\\Windows\\System32\\tool.exe", pid=p) for p in (100, 100)], boot="b0")
        report = learn(events + decode(stable(x))).report(NOW)
        self.assertEqual(("unresolved", {}), (program(report, TOOL)["identity"], report["volume_votes"]))

    def test_two_volumes_and_versioned_folders_stay_separate(self):
        x = Xml()
        other = APP.replace("volume3", "volume5")
        v1 = VOL3 + "\\users\\u\\appdata\\local\\tool\\app-1.2.3\\tool.exe"
        v2 = v1.replace("app-1.2.3", "app-1.2.4")
        sha = "ab" * 32
        events = decode([*x.anchor(), *stable(x, app=APP), *stable(x, app=other, pid=101),
                         x.sysmon(when(12), "C:\\Users\\u\\AppData\\Local\\Tool\\app-1.2.3\\tool.exe", 102, sha),
                         x.sysmon(when(12), "C:\\Users\\u\\AppData\\Local\\Tool\\app-1.2.4\\tool.exe", 103, sha),
                         *stable(x, app=v1, pid=102), *stable(x, app=v2, pid=103)])
        report = learn(events).report(NOW)
        self.assertEqual(5, len(report["programs"]))  # anchor.exe and four distinct paths
        self.assertEqual("unresolved", program(report, other)["identity"])
        p1 = program(report, "C:\\users\\u\\appdata\\local\\tool\\app-1.2.3\\tool.exe")
        program(report, "C:\\users\\u\\appdata\\local\\tool\\app-1.2.4\\tool.exe")
        self.assertEqual({"path differs only in a version folder", "same path on another volume",
                          "same SHA-256 recorded at both paths"}, {s["basis"] for s in report["suggestions"]})
        self.assertTrue(all(s["applied"] is False for s in report["suggestions"]))
        self.assertEqual("user_writable", p1["location"])

    def test_svchost_is_never_proposed_and_its_volume_is_checked(self):
        x = Xml()
        on_d = "\\device\\harddiskvolume8\\windows\\system32\\svchost.exe"
        events = decode([*x.anchor(), *x.anchor("D", 8, (60, 61, 62)), *stable(x, app=SVCHOST, pid=900, days=(10, 8, 6, 4, 2)),
                         *stable(x, app=on_d, pid=901)])
        report = learn(events).report(NOW)
        host = program(report, "C:\\windows\\system32\\svchost.exe")
        self.assertEqual({"needs-review"}, {r["status"] for r in host["rules"]})
        self.assertTrue(any("do not name the service" in r for r in host["reasons"]))
        self.assertFalse(any("outside C:" in r for r in host["reasons"]))
        self.assertTrue(any("svchost.exe outside C:" in r for r in program(report, "D:\\windows\\system32\\svchost.exe")["reasons"]))

    def test_one_off_new_and_unusual_connections_need_review(self):
        x = Xml()
        events = decode([*x.anchor(), *stable(x), x.conn(when(3), TOOL, "192.0.2.20", 22),
                         *stable(x, port=6881, ip="192.0.2.30"),
                         x.conn(when(0, hours=1), VOL3 + "\\windows\\system32\\n.exe", "192.0.2.40", 443, pid=5),
                         *[x.conn(when(d), TOOL, "192.0.2.50", 443, proto="17") for d in (9, 6, 3, 1)],
                         x.conn(when(5), TOOL, "192.0.2.60", 80, direction="%%14592")])
        report = learn(events).report(NOW)
        rules = rules_of(report, TOOL_C)
        self.assertEqual("needs-review", rules["tcp", 22]["status"])
        self.assertIn("seen only once in the window", rules["tcp", 22]["reasons"])
        self.assertIn("unusual remote port", rules["tcp", 6881]["reasons"])
        self.assertEqual("excluded", rules["udp", 443]["status"])
        self.assertNotIn(("tcp", 80), rules)
        self.assertEqual(1, report["skipped"]["inbound"])
        self.assertIn("program first seen within the last 24 hours", program(report, "C:\\windows\\system32\\n.exe")["reasons"])

    def test_would_have_been_blocked_report(self):
        x = Xml()
        events = decode([*x.anchor(), *stable(x), x.conn(when(3), TOOL, "192.0.2.20", 22),
                         x.conn(when(1), TOOL, "192.0.2.21", 22), x.conn(when(20), TOOL, "192.0.2.22", 25)])
        learner = learn(events)
        report = learner.report(NOW)
        (rows,) = report["would_have_been_blocked"]
        self.assertEqual((TOOL_C, 2), (rows["path"], rows["would_block"]))
        self.assertEqual({"192.0.2.20", "192.0.2.21"}, {r["destination"] for r in rows["rows"]})
        programs = learner.proposals(NOW)
        self.assertEqual(10, learner.would_block(programs, NOW, allow={})[1]["would_block"])
        allow = {p["_key"]: [{"protocol": "tcp", "remote_port": 22, "remote_addresses": ["any"]}] for p in programs}
        self.assertEqual(8, learner.would_block(programs, NOW, allow=allow)[1]["would_block"])
        narrow = {p["_key"]: [{"protocol": "tcp", "remote_port": 22, "remote_addresses": ["192.0.2.20"]}] for p in programs}
        self.assertEqual(10, learner.would_block(programs, NOW, allow=narrow)[1]["would_block"])  # partial: whole port

    def test_flood_of_destinations_ports_and_programs_is_bounded_and_counted(self):
        x = Xml()
        flood = [x.conn(when(1, minutes=i % 600), APP, f"203.{i % 100}.{i // 100}.1", 443) for i in range(3000)]
        ports = [x.conn(when(2), APP, "192.0.2.9", 10000 + i) for i in range(40)]
        many = [x.conn(when(1), f"{VOL3}\\flood\\p{i}.exe", "192.0.2.9", 443, pid=i) for i in range(outbound.MAX_PROGRAMS + 88)]
        learner = learn(decode(flood + ports + many))
        report = learner.report(NOW)
        self.assertEqual(outbound.MAX_PROGRAMS, len(learner.programs))
        limits = report["limits"]
        self.assertEqual((89, 0), (limits["programs_evicted"], limits["programs_untracked"]))  # one-shots go, app.exe stays
        entry = next(p for p in learner.programs.values() if p.image == APP).ports["tcp", 443]
        self.assertEqual((outbound.MAX_EXACT, outbound.MAX_PREFIXES), (len(entry.exact), len(entry.prefixes)))
        self.assertLessEqual(len(entry.scopes), len(outbound.SCOPES))
        self.assertEqual(3000, sum(s[0] for t in (entry.exact, entry.prefixes, entry.scopes) for s in t.values()))
        self.assertEqual(3000 - outbound.MAX_EXACT, limits["addresses_to_prefix_events"] + limits["addresses_to_scope_events"])
        self.assertEqual(40 - (outbound.MAX_PORTS - 1), limits["ports_aggregated_events"])
        app = program(report, APP)
        self.assertEqual(1, len([r for r in app["rules"] if r["port_bucket"]]))
        self.assertEqual(89, report["totals"]["untracked_would_block"])
        self.assertEqual(3000 + 40 + len(many), report["totals"]["connections"])
        snapshot(programs_outbound(learner, NOW))

    def test_pid_cache_evictions_are_counted(self):
        x = Xml()
        starts = [x.start(when(5), f"C:\\p\\{i}.exe", pid=i + 1) for i in range(outbound.MAX_PIDS + 10)]
        self.assertEqual(10, learn(decode(starts)).limits["pid_cache_evictions"])

    def test_advance_equals_a_fresh_seed_and_a_failed_advance_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "journal"
            journal.init(root)
            x = Xml()
            journal.append(root, decode([*x.anchor(), *stable(x, days=(10, 7))]))
            with patch.object(journal, "inspect", side_effect=AssertionError("seed must stream")):
                running = Learner.seed(root, clock=NOW.timestamp, system="C:")
            journal.append(root, decode([*stable(x, days=(4, 2)), x.conn(when(0, hours=1), TOOL, "198.51.100.5", 8080, code=5157),
                                         x.conn(when(1), SVCHOST, "192.0.2.7", 53, proto="17", pid=900)]))
            running.advance(root)
            before, segments = canonical(running.report(NOW)), running.state.segments
            bad = root / f"{segments + 1:012}.seg"
            bad.write_bytes(b"\x00" * 7 + b"\x05broken")
            with self.assertRaises(Invalid):
                running.advance(root)
            self.assertEqual((before, segments), (canonical(running.report(NOW)), running.state.segments))
            bad.unlink()
            journal.append(root, decode([x.conn(when(0, hours=2), TOOL, "192.0.2.8", 22)]))
            running.advance(root)
            fresh = Learner.seed(root, clock=NOW.timestamp, system="C:")
            self.assertEqual(canonical(fresh.report(NOW)), canonical(running.report(NOW)))
            self.assertEqual(programs_outbound(fresh, NOW), programs_outbound(running, NOW))
            rules = {r["remote_port"]: r["status"] for r in program(fresh.report(NOW), TOOL_C)["rules"]}
            self.assertEqual({443: "proposed", 22: "needs-review", 8080: "excluded"}, rules)

    def test_snapshot_block_passes_the_contract_with_hostile_and_maximum_strings(self):
        x = Xml()
        hostile = VOL3 + "\\" + "a" * 2000 + "\u202e<script>&\u200b.exe"
        control = VOL3 + "\\bad\x01name.exe"
        parts = [*x.anchor()]
        parts += [x.conn(when(0, minutes=i), app, f"192.0.2.{i + 1}", 443, pid=7) for i in range(40) for app in (hostile, hostile + "x")]
        parts += [x.conn(when(0, minutes=i), control, f"2001:db8::{i + 1:x}", 9999, pid=8) for i in range(5)]
        parts += [x.conn(when(d), f"{VOL3}\\windows\\system32\\{'b' * 150}{i}.exe", "192.0.2.200", 443, pid=1000 + i)
                  for i in range(70) for d in (9, 6, 3, 1, 1)]
        learner = learn(decode(parts))
        block = programs_outbound(learner, NOW)
        snapshot(block)
        self.assertEqual((24, 32), (len(block["pending"]), len(block["allow_list"])))
        self.assertTrue(all(p["status"] == "needs_review" and len(p["program"]) <= 160 and len(p["path"]) <= 300
                            for p in block["pending"]))
        self.assertTrue(any(p["path"].endswith("‮<script>&​.exe") for p in block["pending"]))  # raw: the panel marks it
        self.assertTrue(all(i["status"] == "proposed" and i["approval"] is None and i["added"] is None
                            for i in block["allow_list"]))
        self.assertLessEqual(len(block["mode_note"]), 300)
        self.assertIn("38 proposals, 13 addresses", block["mode_note"])
        self.assertEqual({"pending": 13, "allow_list": 38}, {k: block["omitted"][k] for k in ("pending", "allow_list")})
        self.assertEqual(("audit", None), (block["mode"], block["applied"]))
        raw = {"class": "connections", "source": "security", "action": "permit", "record": "1", "os": "windows",
               "epoch": "e", "occurred": when(1), "host": None, "boot": None,
               "fields": {"direction": "outbound", "image": "\ud800\x00" + "z" * 5000, "remote_ip": "fe80::1%eth0",
                          "remote_port": 70000, "protocol": "gopher", "pid": "x"}}
        learner.add({"seq": "99999", "evidence": raw})
        snapshot(programs_outbound(learner, NOW))
        canonical(learner.report(NOW))

    def test_empty_journal_block_is_valid(self):
        block = programs_outbound(Learner(clock=NOW.timestamp, system="C:"), NOW)
        snapshot(block)
        self.assertEqual(([], [], 0), (block["pending"], block["allow_list"], block["blocked_24h"]))

    def test_command_line_marker_never_appears(self):
        x = Xml()
        events = decode([*x.anchor(), *stable(x), x.sysmon(when(12), "C:\\Windows\\System32\\tool.exe", 100, "cd" * 32),
                         x.conn(when(1), TOOL, "192.0.2.99", 22)])
        crafted = {**events[-1], "key": "f" * 64, "fields": {**events[-1]["fields"], "command_line": MARKER, "payload": MARKER}}
        learner = learn(events + [crafted])
        for out in (learner.report(NOW), programs_outbound(learner, NOW)):
            self.assertNotIn(MARKER.encode(), canonical(out))

    def test_window_and_time_are_checked(self):
        learner = Learner(clock=NOW.timestamp, system="C:")
        for days in (0, 61, "14"):
            with self.assertRaises(Invalid):
                learner.report(NOW, days)
        with self.assertRaises(Invalid):
            learner.report(NOW.replace(tzinfo=None))

    def test_imports_and_calls_cannot_change_windows(self):
        tree = ast.parse((BASE / "wardbook" / "outbound.py").read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported |= {"." * node.level + (node.module or "") + ":" + a.name for a in node.names}
        self.assertEqual({"collections:OrderedDict", "dataclasses:replace", "datetime:datetime", "datetime:timedelta",
                          "datetime:timezone", "hashlib", "ipaddress:ip_address", "ipaddress:ip_network", "os", "re",
                          "time", ".:journal", ".codec:Invalid", ".codec:timestamp", ".retention:load_prefix"}, imported)
        builtins = {"exec", "eval", "compile", "__import__", "open", "getattr", "setattr", "globals", "vars"}
        methods = {"system", "popen", "startfile", "Popen", "run", "call", "check_call", "check_output", "import_module",
                   "spawnv", "execv", "open", "write_text", "write_bytes", "unlink", "remove", "rename", "mkdir", "rmdir",
                   "kill", "ShellExecuteW", "CreateProcessW", "load_module", "exec_module"}
        calls = [n.func for n in ast.walk(tree) if isinstance(n, ast.Call)]
        self.assertEqual(set(), {f.id for f in calls if isinstance(f, ast.Name)} & builtins)
        self.assertEqual(set(), {f.attr for f in calls if isinstance(f, ast.Attribute)} & methods)
        code = ("import sys, wardbook.outbound; print(sorted(m for m in sys.modules if m.startswith('wardbook')))")
        loaded = json.loads(subprocess.run([sys.executable, "-B", "-c", code], cwd=BASE, capture_output=True, text=True,
                                           timeout=20, check=True).stdout.replace("'", '"'))
        self.assertEqual(["wardbook", "wardbook.codec", "wardbook.journal", "wardbook.outbound"], loaded)


class FindingsTest(unittest.TestCase):
    """One test per reviewed finding, reproducing the reviewer's scenario."""

    def test_1_slots_are_reclaimed_and_nothing_vanishes(self):
        x = Xml()
        throwaway = [x.conn(when(5, minutes=i % 900), f"{VOL3}\\t\\{i}.exe", "192.0.2.9", 443, pid=i)
                     for i in range(outbound.MAX_PROGRAMS)]
        real = stable(x, app=APP, pid=9999, days=(9, 6, 3, 1), each=3)
        learner = learn(decode(throwaway + real))
        report = learner.report(NOW)
        self.assertEqual(12, program(report, APP)["retained"]["permitted"])
        self.assertEqual(1, report["limits"]["programs_evicted"])
        self.assertEqual(outbound.MAX_PROGRAMS + 12, report["totals"]["connections"])
        self.assertIn("(programs without a slot)", [p["program"] for p in report["would_have_been_blocked"]])
        block = programs_outbound(learner, NOW)
        snapshot(block)
        self.assertIn("1 connections of 1 evicted or untracked programs", block["mode_note"])

    def test_1_established_programs_are_never_evicted(self):
        x = Xml()
        parts = [x.conn(when(d, minutes=m), f"{VOL3}\\e\\{i}.exe", "192.0.2.9", 443, pid=i)
                 for i in range(outbound.MAX_PROGRAMS) for d in (9, 6, 3) for m in (0, 1)]
        learner = learn(decode(parts + [x.conn(when(1), APP, "192.0.2.9", 443, pid=9999)]))
        report = learner.report(NOW)
        self.assertEqual((0, 1, 1), (report["limits"]["programs_evicted"], report["limits"]["programs_untracked"],
                                     report["totals"]["untracked_would_block"]))
        self.assertNotIn(APP, [p["path"] for p in report["programs"]])

    def test_2_ligature_folder_is_a_different_program(self):
        x = Xml()
        fake = VOL3 + "\\program \ufb01les\\app\\app.exe"
        report = learn(decode([*x.anchor(), *stable(x, app=fake, pid=7), *stable(x, app=APP)])).report(NOW)
        paths = [p["path"] for p in report["programs"]]
        self.assertIn(APP_C, paths)
        self.assertIn("C:\\program \ufb01les\\app\\app.exe", paths)
        self.assertTrue(any("outside printable ASCII" in r for r in program(report, "C:\\program \ufb01les\\app\\app.exe")["reasons"]))
        self.assertEqual("A", outbound.path_key("a"))
        self.assertNotEqual(outbound.path_key("\ufb01"), outbound.path_key("FI"))

    def test_3_temp_chrome_is_never_proposed(self):
        x = Xml()
        temp = VOL3 + "\\users\\u\\appdata\\local\\temp\\chrome.exe"
        parts = [*x.anchor(), *[x.conn(when(1, minutes=-5 + i), temp, "192.0.2.10", 443) for i in range(3)],
                 *stable(x, app=temp, days=(10, 7, 4, 2), each=3)]
        report = learn(decode(parts)).report(NOW)
        chrome = program(report, "C:\\users\\u\\appdata\\local\\temp\\chrome.exe")
        self.assertEqual(("user_writable", "needs-review"), (chrome["location"], chrome["rules"][0]["status"]))
        self.assertTrue(any("normal user can write" in r for r in chrome["reasons"]))
        block = programs_outbound(learn(decode(parts)), NOW)
        self.assertNotIn("chrome.exe", json.dumps(block["allow_list"]))
        self.assertTrue(any("user_writable" in p["flags"] and p["program"] == "chrome.exe" and p["status"] == "needs_review"
                            for p in block["pending"]))

    def test_3_program_files_needs_review_without_a_signer(self):
        x = Xml()
        report = learn(decode([*x.anchor(), *stable(x, app=APP)])).report(NOW)
        self.assertEqual("needs-review", rules_of(report, APP_C)["tcp", 443]["status"])
        self.assertTrue(any("signer not recorded" in r for r in program(report, APP_C)["reasons"]))

    def test_3_periods_are_24_hours_apart_not_calendar_dates(self):
        x = Xml()
        base = datetime(2026, 11, 20, 23, 59, tzinfo=timezone.utc)
        times = [base, base + timedelta(minutes=2), base + timedelta(minutes=3), base + timedelta(hours=48),
                 base + timedelta(hours=48, minutes=1)]
        parts = [*x.anchor(), *[x.conn(t.strftime("%Y-%m-%dT%H:%M:%SZ"), TOOL, "192.0.2.10", 443) for t in times]]
        rule = rules_of(learn(decode(parts)).report(NOW), TOOL_C)["tcp", 443]
        self.assertEqual(2, rule["window"]["periods"])  # 23:59 and 00:01 are one period; three calendar dates
        self.assertIn("seen in 2 separate 24-hour period(s) in the window; needs 3", rule["reasons"])

    def test_3_counts_are_within_the_window(self):
        x = Xml()
        parts = [*x.anchor(), *stable(x, days=(25, 24, 23, 22, 21), each=2), *stable(x, days=(9, 5, 1), each=1)]
        rule = rules_of(learn(decode(parts)).report(NOW), TOOL_C)["tcp", 443]
        self.assertEqual((13, 3, 3), (rule["retained"]["permitted"], rule["window"]["permitted"], rule["window"]["periods"]))
        self.assertIn("permitted 3 times in the window; needs 5", rule["reasons"])

    def test_3_future_dated_events_are_refused_and_counted(self):
        x = Xml()
        future = [x.conn((NOW + timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%SZ"), TOOL, "192.0.2.10", 443) for d in (1, 2, 3)]
        learner = learn(decode([*x.anchor(), *stable(x, days=(9,), each=5), *future]))
        report = learner.report(NOW)
        self.assertEqual(3, report["skipped"]["future_dated"])
        rule = rules_of(report, TOOL_C)["tcp", 443]
        self.assertEqual((1, "needs-review"), (rule["window"]["periods"], rule["status"]))

    def test_3_incomplete_window_proposes_nothing(self):
        x = Xml()
        report = learn(decode([*x.anchor(days=12), *stable(x)])).report(NOW)
        self.assertFalse(report["window"]["complete"])
        rule = rules_of(report, TOOL_C)["tcp", 443]
        self.assertEqual("needs-review", rule["status"])
        self.assertIn("learning window incomplete: no observation at or before its start", rule["reasons"])

    def test_window_edges(self):
        x = Xml()
        start = NOW - timedelta(days=14)
        edge = lambda delta: x.conn((start + delta).strftime("%Y-%m-%dT%H:%M:%SZ"), TOOL, "192.0.2.10", 443)
        inside = rules_of(learn(decode([*x.anchor(), edge(timedelta(hours=1))])).report(NOW), TOOL_C)["tcp", 443]
        self.assertEqual((1, 0, 1), (inside["window"]["permitted"], inside["window"]["permitted_whole_days"],
                                     inside["window"]["periods"]))
        exact = rules_of(learn(decode([*x.anchor(), edge(timedelta(0))])).report(NOW), TOOL_C)["tcp", 443]
        self.assertEqual(1, exact["window"]["periods"])
        before = rules_of(learn(decode([*x.anchor(), edge(-timedelta(hours=1))])).report(NOW), TOOL_C)["tcp", 443]
        self.assertEqual((0, 0), (before["window"]["periods"], before["window"]["permitted_whole_days"]))
        self.assertEqual(1, before["window"]["permitted"])  # the report side counts the whole day it touches

    def test_4_panel_entries_are_unambiguous(self):
        x = Xml()
        fake = VOL3 + "\\windows\\system32\\t\u043eol.exe"  # Cyrillic o
        learner = learn(decode([*x.anchor(), *stable(x), *stable(x, app=fake, pid=7)]))
        block = programs_outbound(learner, NOW)
        snapshot(block)
        (entry,) = block["allow_list"]
        self.assertEqual(("tool.exe", "C:\\windows\\system32\\tool.exe", TOOL, "proposed", [], None),
                         (entry["program"], entry["path"], entry["recorded_path"], entry["status"], entry["flags"],
                          entry["approval"]))
        self.assertIn("no rule", entry["destination"])
        self.assertTrue(any(p["status"] == "needs_review" and p["program"] == "t\u043eol.exe" and "non_ascii" in p["flags"]
                            for p in block["pending"]))

    def test_5_a_stray_vote_does_not_undo_a_mapping_and_votes_expire(self):
        x = Xml()
        parts = [*x.anchor(), *stable(x), x.start(when(3), "Z:\\windows\\system32\\tool.exe", pid=77),
                 x.conn(when(3), TOOL, "192.0.2.10", 443, pid=77)]
        report = learn(decode(parts)).report(NOW)
        self.assertEqual("resolved", program(report, TOOL_C)["identity"])
        self.assertEqual(1, report["limits"]["volume_conflicting_votes"])
        old = decode([*x.anchor(days=40), *stable(x)])
        self.assertEqual("unresolved", program(learn(old).report(NOW), TOOL)["identity"])
        many = decode([*x.anchor(pids=range(50, 60)), *stable(x)])
        report = learn(many).report(NOW)
        self.assertEqual((4, 6), (report["volume_votes"]["3"]["C"]["votes"], report["limits"]["votes_over_boot_cap"]))

    def test_6_aggregated_destinations_are_counted(self):
        x = Xml()
        parts = [*x.anchor(), *[x.conn(when(1, minutes=i), APP, f"192.0.2.{i + 1}", 443) for i in range(17)]]
        learner = learn(decode(parts))
        block = programs_outbound(learner, NOW)
        snapshot(block)
        self.assertNotIn("192.0.2.17", [p["remote_ip"] for p in block["pending"]])
        self.assertIn("1 aggregated destinations (1 connections)", block["mode_note"])
        rows = learner.report(NOW)["would_have_been_blocked"][0]["rows"]
        self.assertIn(("prefix", "192.0.2.0/24"), [(r["destination_kind"], r["destination"]) for r in rows])


APP_START = "C:\\Program Files\\App\\app.exe"  # the same path as APP once volume 3 resolves to C:
OWNED = VOL3 + "\\users\\owner\\appdata\\local\\app\\app.exe"
HELPER = "C:\\Windows\\System32\\contoso-helper.exe"  # inside C:\Windows: its valid signer becomes known


class SignerTest(unittest.TestCase):
    """Signature state from Sysmon's process-start report: valid only when Sysmon says so and nothing disagrees."""

    def report(self, *starts, app=APP, known=True, now=NOW):
        """known: a program inside C:\\Windows that Sysmon reported signed by Contoso Ltd (the signer is known)."""
        x = Xml()
        return learn(decode([*x.anchor(), *stable(x, app=app), *([self.helper(x)] if known else []),
                             *[s(x) for s in starts]])).report(now)

    @staticmethod
    def helper(x, signer="Contoso Ltd"):
        return x.signed(when(13), HELPER, pid=290, signer=signer)

    def start(self, image=APP_START, at=None, **kw):
        return lambda x: x.signed(at or when(12), image, **kw)

    def test_a_valid_signature_from_a_known_signer_is_information_only(self):
        report = self.report(self.start(sha="cd" * 32), self.start(sha="cd" * 32, pid=301))
        app = program(report, APP_C)
        self.assertEqual({"state": "valid", "signer_claimed": "Contoso Ltd", "signed_claimed": "true",
                          "sha256_claimed": ["cd" * 32], "changed": None}, app["signature"])
        # Only the "signer not recorded" reason is gone; outside the allow-listed Windows folders nothing is proposed.
        self.assertEqual(("program_files", [outbound.OUTSIDE], [outbound.say(outbound.ASSUMED, "C")]),
                         (app["location"], app["reasons"], app["flags"]))
        self.assertEqual("needs-review", rules_of(report, APP_C)["tcp", 443]["status"])
        x = Xml()
        block = programs_outbound(learn(decode([*x.anchor(), *stable(x, app=APP), self.helper(x),
                                                x.signed(when(12), APP_START)])), NOW)
        snapshot(block)
        self.assertEqual([], block["allow_list"])
        # The contract's mapping: signer_unknown whenever the location is not inside C:\Windows; folder_unknown for
        # C:\Program Files (assumed administrator-only from its name, not verified).
        self.assertTrue(block["pending"] and all(
            (p["signer"], p["signer_status"], p["status"], p["flags"]) == ("Contoso Ltd", "valid", "needs_review",
                                                                          ["folder_unknown", "signer_unknown"])
            for p in block["pending"]))
        owned = program(self.report(self.start("C:\\Users\\owner\\AppData\\Local\\App\\app.exe"), app=OWNED),
                        "C:\\users\\owner\\appdata\\local\\app\\app.exe")
        self.assertEqual("valid", owned["signature"]["state"])
        self.assertEqual(["location a normal user can write to (outside C:\\Windows and C:\\Program Files)"], owned["reasons"])
        self.assertEqual({"needs-review"}, {r["status"] for r in owned["rules"]})

    def test_a_signer_first_seen_outside_windows_needs_review(self):
        """The reviewer's case: any valid signer, such as an attacker's own certificate, made a program proposed."""
        x = Xml()
        learner = learn(decode([*x.anchor(), *stable(x, app=APP), self.helper(x, signer="Microsoft Windows"),
                                x.signed(when(12), APP_START, signer="Microsoft Corporation")]))
        app = program(learner.report(NOW), APP_C)
        self.assertEqual(("valid", [outbound.OUTSIDE, outbound.FIRST_SIGNER]), (app["signature"]["state"], app["reasons"]))
        self.assertEqual({"needs-review"}, {r["status"] for r in app["rules"]})
        block = programs_outbound(learner, NOW)
        snapshot(block)
        self.assertEqual([], block["allow_list"])
        self.assertTrue(block["pending"] and all(
            (p["signer"], p["signer_status"], p["status"]) == ("Microsoft Corporation", "valid", "needs_review")
            and "signer_unknown" in p["flags"] for p in block["pending"]))
        # A signer known only from another Program Files program, or from any folder of C:\Windows off the allow-list,
        # is not known.
        for image in ("C:\\Program Files\\Other\\o.exe", "C:\\Windows\\Temp\\o.exe",
                      "C:\\Windows\\System32\\Tasks_Migrated\\evil.exe", "C:\\Windows\\System32\\drivers\\o.exe"):
            with self.subTest(image=image):
                y = Xml()
                report = learn(decode([*y.anchor(), *stable(y, app=APP), y.signed(when(13), image, pid=291),
                                       y.signed(when(12), APP_START)])).report(NOW)
                self.assertIn(outbound.FIRST_SIGNER, program(report, APP_C)["reasons"])
        # A known signer whose own Windows program is in conflict is not known.
        y = Xml()
        report = learn(decode([*y.anchor(), *stable(y, app=APP), self.helper(y),
                               y.signed(when(13), HELPER, pid=292, status="Unsigned", signed="False"),
                               y.signed(when(12), APP_START)])).report(NOW)
        self.assertIn(outbound.FIRST_SIGNER, program(report, APP_C)["reasons"])
        # A valid signature without a signer name is never known.
        y = Xml()
        report = learn(decode([*y.anchor(), *stable(y, app=APP), y.signed(when(12), APP_START, signer=None)])).report(NOW)
        self.assertIn(outbound.NO_NAME, program(report, APP_C)["reasons"])

    def test_assumed_folder_and_a_signature_never_propose_a_new_program(self):
        x = Xml()
        report = learn(decode([*x.anchor(), self.helper(x), x.signed(when(12), APP_START),
                               *stable(x, app=APP, days=(0,), each=1)])).report(NOW)
        app = program(report, APP_C)
        self.assertEqual("valid", app["signature"]["state"])
        self.assertIn("program first seen within the last 24 hours", app["reasons"])
        self.assertIn(outbound.say(outbound.ASSUMED, "C"), app["flags"])
        self.assertEqual({"needs-review"}, {r["status"] for r in app["rules"]})

    def test_a_conflict_cannot_vanish_when_earlier_records_expire(self):
        """The reviewer's case: unsigned then valid is a conflict; after a re-seed without the unsigned start (expired)
        the path was valid and proposed. With any expired history no path counts as signed and valid."""
        x = Xml()
        unsigned = x.signed(when(13), APP_START, pid=280, status="Unsigned", signed="False", signer=None)
        rest = decode([*x.anchor(), *stable(x, app=APP), self.helper(x), x.signed(when(12), APP_START)])
        self.assertEqual("conflict", program(learn(decode([unsigned]) + rest).report(NOW), APP_C)["signature"]["state"])
        self.assertEqual("valid", program(learn(rest).report(NOW), APP_C)["signature"]["state"])  # nothing expired
        reseeded = Learner(expired=1, clock=NOW.timestamp, system="C:")  # the unsigned start was seq 1, now expired
        for seq, ev in enumerate(rest, 2):
            reseeded.add({"seq": str(seq), "evidence": ev})
        report = reseeded.report(NOW)
        app = program(report, APP_C)
        self.assertEqual(("history_incomplete", True), (app["signature"]["state"], report["window"]["history_expired"]))
        self.assertIn(outbound.EXPIRED, app["reasons"])
        self.assertEqual({"needs-review"}, {r["status"] for r in app["rules"]})
        block = programs_outbound(reseeded, NOW)
        snapshot(block)
        self.assertEqual([], block["allow_list"])
        self.assertTrue(all(p["signer_status"] == "unknown" for p in block["pending"]))

    def test_an_update_with_the_same_signer_needs_review_once(self):
        old, new = "cd" * 32, "ef" * 32
        changed = self.start(sha=new, pid=302, at=when(0, hours=2))
        report = self.report(self.start(sha=old), changed)
        app = program(report, APP_C)
        self.assertEqual(("updated", [old, new], when(0, hours=2)),
                         (app["signature"]["state"], app["signature"]["sha256_claimed"], app["signature"]["changed"]))
        self.assertEqual([outbound.OUTSIDE, outbound.UPDATED], app["reasons"])
        self.assertEqual({"needs-review"}, {r["status"] for r in app["rules"]})
        # After the stability window (NEW_HOURS) it returns to its earlier reasons; both hashes stay recorded.
        later = program(self.report(self.start(sha=old), changed, now=NOW + timedelta(days=1)), APP_C)
        self.assertEqual(("valid", [old, new], [outbound.OUTSIDE]),
                         (later["signature"]["state"], later["signature"]["sha256_claimed"], later["reasons"]))
        # A plain Sysmon start of either recorded version is no conflict.
        plain = lambda x: x.sysmon(when(1), APP_START, 303, new)
        self.assertEqual("valid", program(self.report(self.start(sha=old), changed, plain, now=NOW + timedelta(days=1)),
                                          APP_C)["signature"]["state"])
        # A signer change or an unsigned start after the update stays a conflict.
        for bad in (self.start(sha=new, pid=304, signer="Other"),
                    self.start(sha=new, pid=304, status="Unsigned", signed="False", signer=None)):
            with self.subTest(bad=bad):
                self.assertEqual("conflict", program(self.report(self.start(sha=old), changed, bad), APP_C)
                                 ["signature"]["state"])
        # More versions than the hash table holds are a conflict.
        many = [self.start(sha=f"{i:064x}", pid=310 + i, at=when(11 - i)) for i in range(outbound.MAX_HASHES + 1)]
        app = program(self.report(*many), APP_C)
        self.assertEqual("conflict", app["signature"]["state"])
        self.assertTrue(any(f"more than {outbound.MAX_HASHES} file versions" in r for r in app["reasons"]))

    def test_allow_list_carries_the_signer_claim_in_its_own_fields(self):
        folder = "; folder assumed admin-only, not verified"
        short = 'A; folder verified admin-only "ok\''
        x = Xml()
        block = programs_outbound(learn(decode([*x.anchor(), *stable(x), x.signed(when(12), TOOL_C, signer=short)])), NOW)
        snapshot(block)
        (entry,) = block["allow_list"]
        # The claim is in signer and signer_status, as on pending entries; destination holds no signer text.
        self.assertEqual((short, "valid"), (entry["signer"], entry["signer_status"]))
        self.assertTrue(entry["destination"].endswith(folder), entry["destination"])
        self.assertNotIn("signer", entry["destination"])
        self.assertNotIn("admin-only \"ok", entry["destination"])
        name = "\u202e<Contoso>&; x" + "S" * 400
        x = Xml()
        parts = [*x.anchor(), x.signed(when(12), TOOL_C, signer=name)]
        parts += [x.conn(when(d, minutes=i), TOOL, f"2001:db8:aaaa:bbbb:cccc:dddd:eeee:{i:04x}", 443)
                  for d in (10, 7, 4, 2) for i in range(4)]
        block = programs_outbound(learn(decode(parts)), NOW)
        snapshot(block)
        (entry,) = block["allow_list"]
        self.assertLessEqual(len(entry["destination"]), 200)
        # The over-long claim is cut to the contract's 160 (the adapter recorded the bidi override escaped).
        self.assertEqual(160, len(entry["signer"]))
        self.assertTrue(entry["signer"].startswith("\\x{202e}<Contoso>&; x"), entry["signer"])
        self.assertEqual("valid", entry["signer_status"])
        self.assertTrue(entry["destination"].endswith(folder) and "signer" not in entry["destination"])
        self.assertTrue(entry["destination"].startswith("tcp 443 to 2001:db8:aaaa"))
        # A program with no signature report: signer null, status unknown (not left out).
        x = Xml()
        (entry,) = programs_outbound(learn(decode([*x.anchor(), *stable(x)])), NOW)["allow_list"]
        self.assertEqual((None, "unknown"), (entry["signer"], entry["signer_status"]))
        self.assertTrue(entry["destination"].endswith(folder) and "signer" not in entry["destination"])
        # Sysmon reported it unsigned: not_signed; signed but not valid: invalid.
        for status, signed, shown in (("Unsigned", "False", "not_signed"), ("Invalid", "True", "invalid")):
            with self.subTest(shown=shown):
                x = Xml()
                block = programs_outbound(learn(decode([*x.anchor(), *stable(x), x.signed(when(12), TOOL_C, status=status,
                                                                                         signed=signed)])), NOW)
                snapshot(block)
                self.assertTrue(block["allow_list"])
                for e in block["allow_list"] + [p for p in block["pending"] if p["path"] == TOOL_C]:
                    self.assertEqual(("Contoso Ltd", shown), (e["signer"], e["signer_status"]))

    def test_only_files_directly_in_the_allow_listed_windows_folders_are_proposed(self):
        """The reviewer's case: System32\\Tasks_Migrated is user-writable on some builds and was proposed."""
        x = Xml()
        migrated = VOL3 + "\\windows\\system32\\tasks_migrated\\evil.exe"
        deeper = VOL3 + "\\windows\\system32\\drivers\\etc\\x.exe"
        wbem = VOL3 + "\\windows\\system32\\wbem\\w.exe"
        learner = learn(decode([*x.anchor(), *stable(x), *stable(x, app=migrated, pid=101), *stable(x, app=deeper, pid=102),
                                *stable(x, app=wbem, pid=103)]))
        report = learner.report(NOW)
        self.assertEqual("proposed", rules_of(report, TOOL_C)["tcp", 443]["status"])  # directly in System32: unchanged
        self.assertEqual("proposed", rules_of(report, "C:\\windows\\system32\\wbem\\w.exe")["tcp", 443]["status"])
        block = programs_outbound(learner, NOW)
        snapshot(block)
        for path in ("C:\\windows\\system32\\tasks_migrated\\evil.exe", "C:\\windows\\system32\\drivers\\etc\\x.exe"):
            with self.subTest(path=path):
                p = program(report, path)
                self.assertEqual(("user_writable", [outbound.say(outbound.WINDOWS_OTHER, "C"), outbound.say(outbound.NO_SIGNER, "C")]),
                                 (p["location"], p["reasons"]))
                self.assertEqual({"needs-review"}, {r["status"] for r in p["rules"]})
                rows = [r for r in block["pending"] if r["path"] == path and r["recorded_path"]]  # P6b: apart
                self.assertTrue(rows and all(r["flags"] == ["user_writable", "signer_unknown"]
                                             and r["status"] == "needs_review" for r in rows))
        self.assertNotIn("evil.exe", json.dumps(block["allow_list"]))
        notepad = outbound.path_key("\\Windows\\notepad.exe")
        self.assertEqual([True, False, True, False, False],
                         [outbound.admin_folder(letter, notepad, system)
                          for letter, system in (("C", "C"), ("D", "C"), ("D", "D"), ("C", "D"), ("C", None))])
        self.assertFalse(outbound.admin_folder("C", outbound.path_key("\\Windows\\System32\\..\\Temp\\x.exe"), "C"))

    def test_conflicting_later_observations_reset_to_needs_review(self):
        cases = {"both signed and valid and not": (self.start(), self.start(status="Unsigned", signed="False", signer=None)),
                 "a different signer": (self.start(), self.start(signer="Contoso Ltd.")),
                 "a different file hash": (self.start(sha="cd" * 32, status="Expired"),
                                           self.start(sha="ef" * 32, status="Expired")),
                 "valid and not ": (self.start(status="Unsigned", signed="False", signer=None), self.start())}
        for why, starts in cases.items():
            with self.subTest(why=why):
                app = program(self.report(*starts), APP_C)
                self.assertEqual(("conflict", None), (app["signature"]["state"], app["signature"]["signer_claimed"]))
                self.assertTrue(any(r.startswith("signature conflict") and why.strip() in r for r in app["reasons"]))
                self.assertEqual({"needs-review"}, {r["status"] for r in app["rules"]})
        # A later valid report does not undo a conflict.
        app = program(self.report(self.start(), self.start(signer="Other"), self.start()), APP_C)
        self.assertEqual("conflict", app["signature"]["state"])

    def test_hash_mismatch_from_a_start_without_a_signature_report(self):
        x = Xml()
        report = learn(decode([*x.anchor(), *stable(x, app=APP), x.signed(when(12), APP_START, sha="cd" * 32),
                               x.sysmon(when(11), APP_START, 302, "ef" * 32)])).report(NOW)
        app = program(report, APP_C)
        self.assertEqual("conflict", app["signature"]["state"])
        self.assertIn("signature conflict: more than one file hash was recorded for this path", app["reasons"])
        block = programs_outbound(learn(decode([*x.anchor(), *stable(x, app=APP), x.signed(when(12), APP_START, sha="cd" * 32),
                                                x.sysmon(when(11), APP_START, 302, "ef" * 32)])), NOW)
        snapshot(block)
        self.assertTrue(all("signer_unknown" in p["flags"] and p["signer_status"] == "unknown" for p in block["pending"]))

    def test_a_claim_without_validity_is_not_valid(self):
        for kw, shown in (({"status": "Expired"}, "invalid"), ({"status": "Unsigned", "signed": "False"}, "not_signed"),
                          ({"signed": None}, "unknown"), ({"status": None, "signed": None}, "unknown")):
            with self.subTest(kw=kw):
                x = Xml()
                learner = learn(decode([*x.anchor(), *stable(x, app=APP), x.signed(when(12), APP_START, **kw)]))
                app = program(learner.report(NOW), APP_C)
                self.assertEqual(("not_valid", "Contoso Ltd"), (app["signature"]["state"], app["signature"]["signer_claimed"]))
                self.assertIn("signer not verified: Sysmon did not report this program's signature as valid", app["reasons"])
                block = programs_outbound(learner, NOW)
                snapshot(block)
                self.assertEqual([], block["allow_list"])
                self.assertTrue(all(p["signer"] == "Contoso Ltd" and p["signer_status"] == shown
                                    and "signer_unknown" in p["flags"] for p in block["pending"]))

    def test_a_security_start_or_an_unresolved_path_gives_no_signature(self):
        x = Xml()
        report = learn(decode([*x.anchor(), *stable(x, app=APP), x.start(when(12), APP_START, pid=303)])).report(NOW)
        self.assertEqual("not_recorded", program(report, APP_C)["signature"]["state"])
        alone = "\\device\\harddiskvolume9\\program files\\app\\app.exe"
        report = learn(decode([*stable(x, app=alone), x.signed(when(12), APP_START)])).report(NOW)
        self.assertEqual("not_recorded", program(report, alone)["signature"]["state"])
        self.assertTrue(any(r.startswith("signer not recorded") for r in program(report, alone)["reasons"]))

    def test_the_signature_table_is_bounded_and_counted(self):
        x = Xml()
        with patch.object(outbound, "MAX_SIGNED", 3):
            learner = learn(decode([x.signed(when(5), f"C:\\p\\{i}.exe", pid=i + 1) for i in range(5)]))
        self.assertEqual((3, 2), (len(learner.signed), learner.limits["signed_paths_untracked"]))


@unittest.skipUnless(KEYGEN, "OpenSSH required")
class DriveLookupTest(unittest.TestCase):
    """This PC's own records (live capture) take the drive lookup; imports keep the votes and are never judged;
    folders are judged on the system drive, never on a hard-coded C:."""
    LOOKUP = Drives({"c:": VOL3})
    IMPORT = "saved-windows-xml"

    def events(self, letter="C", capture=LIVE):
        x = Xml()
        return decode([*x.anchor(letter), *stable(x)], capture=capture)

    def test_a_data_volume_c_is_not_administrator_only_when_windows_is_on_d(self):
        """Reviewer's probe: the system drive is D:, a data volume C: holds a \\Windows\\System32 folder. Before, C:
        alone made it administrator-only and its rule proposed; the texts then named C:\\Windows as the safe place."""
        for name, learner in (("votes", learn(self.events(), system="D:")),
                              ("lookup", learn(self.events(), system="D:", devices=self.LOOKUP))):
            with self.subTest(name):
                report = learner.report(NOW)
                tool = program(report, TOOL_C)
                self.assertEqual(("resolved", "user_writable"), (tool["identity"], tool["location"]))
                self.assertIn("location a normal user can write to (outside D:\\Windows and D:\\Program Files)",
                              tool["reasons"])
                self.assertFalse([r for r in tool["reasons"] if "C:\\" in r], tool["reasons"])
                self.assertEqual(0, report["rules"]["proposed"])
        # The same folder on the system drive D:, recognised from this PC's lookup, is administrator-only.
        report = learn(self.events(), system="D:", devices=Drives({"d:": VOL3})).report(NOW)
        self.assertEqual("windows", program(report, "D:\\windows\\system32\\tool.exe")["location"])
        self.assertEqual("proposed", rules_of(report, "D:\\windows\\system32\\tool.exe")["tcp", 443]["status"])
        self.assertEqual("D:\\WINDOWS\\SYSTEM32", report["admin_folders"][1])
        x = Xml()
        host = learn(decode([*x.anchor(), *stable(x, app=SVCHOST)]), system="D:").report(NOW)
        self.assertIn("svchost.exe outside D:\\Windows\\System32 or SysWOW64",
                      program(host, "C:\\windows\\system32\\svchost.exe")["reasons"])

    def test_the_panel_path_names_the_recorded_device_form(self):
        """P6b: a path resolved from a device path is shown as appcontrol.shown_path shows it, in both lists."""
        block = programs_outbound(learn(self.events(), devices=self.LOOKUP), NOW)
        snapshot(block)
        pairs = {(e["path"], e["recorded_path"]) for e in block["pending"] + block["allow_list"]}
        self.assertIn((TOOL_C, TOOL), pairs)  # apart: the page composes "X (recorded as Y)"
        self.assertNotIn((TOOL_C, None), pairs)
        x = Xml()  # a device path no letter is known for stays the recorded form alone
        lone = programs_outbound(learn(decode([x.conn(when(1), "\\Device\\HarddiskVolume9\\x\\y.exe", "192.0.2.10", 443)]),
                                       devices=self.LOOKUP), NOW)
        self.assertIn(("\\Device\\HarddiskVolume9\\x\\y.exe", None),
                      {(e["path"], e["recorded_path"]) for e in lone["pending"] + lone["allow_list"]})
        long = "\\x" * 140 + "\\tool.exe"  # each form bounded on its own, its end kept
        long_block = programs_outbound(learn(decode([*x.anchor(), *stable(x, app=VOL3 + long)]), devices=self.LOOKUP), NOW)
        shown = [(e["path"], e["recorded_path"]) for e in long_block["pending"] + long_block["allow_list"]]
        self.assertTrue(shown and all(len(a) <= 300 and len(b) <= 300 and a.endswith("tool.exe") and b.endswith("tool.exe")
                                      for a, b in shown), shown)

    def test_an_import_is_never_judged_and_never_proposed(self):
        """The coordinator's decision: an imported record's PC and system drive are not known, as in App Control."""
        report = learn(self.events(capture=self.IMPORT), devices=self.LOOKUP).report(NOW)
        tool = program(report, TOOL_C)  # resolved by its votes
        self.assertEqual(("resolved", "unknown"), (tool["identity"], tool["location"]))
        self.assertIn(outbound.NOT_RECOGNISED.format(why=outbound.IMPORTED), tool["reasons"])
        self.assertEqual(0, report["rules"]["proposed"])
        # One imported connection makes a program of this PC's records an import.
        x = Xml()
        mixed = decode([*x.anchor(), *stable(x)]) + decode([x.conn(when(1), TOOL, "192.0.2.10", 443)], capture=self.IMPORT)
        self.assertEqual("unknown", program(learn(mixed).report(NOW), TOOL_C)["location"])

    def test_svchost_outside_is_said_only_where_folders_are_judged(self):
        """Reviewer's probe p13/texts.py: with no judged location the row read "svchost.exe outside the system
        drive's Windows folder\\System32 or SysWOW64"."""
        for name, capture, system in (("import", self.IMPORT, "C:"), ("system unknown", LIVE, None)):
            with self.subTest(name):
                x = Xml()
                host = program(learn(decode([*x.anchor(), *stable(x, app="\\device\\harddiskvolume3\\tools\\svchost.exe")],
                                            capture=capture), system=system).report(NOW), "C:\\tools\\svchost.exe")
                self.assertEqual("unknown", host["location"])
                self.assertFalse([r for r in host["reasons"] if "svchost.exe outside" in r], host["reasons"])
                self.assertTrue([r for r in host["reasons"] if r.startswith("folder not recognised: ")])
        x = Xml()  # where folders are judged, the reason stays
        host = learn(decode([*x.anchor(), *stable(x, app="\\device\\harddiskvolume3\\tools\\svchost.exe")])).report(NOW)
        self.assertIn("svchost.exe outside C:\\Windows\\System32 or SysWOW64",
                      program(host, "C:\\tools\\svchost.exe")["reasons"])

    def test_without_the_system_drive_nothing_is_judged_and_the_block_says_so(self):
        why = "OSError: [WinError 5] Access is denied"
        learner = learn(self.events(), system=None, devices=self.LOOKUP, system_problem=why)
        report = learner.report(NOW)
        tool = program(report, TOOL_C)
        self.assertEqual("unknown", tool["location"])
        self.assertIn(f"folder not recognised: this PC's system drive could not be read ({why})", tool["reasons"])
        self.assertEqual((0, [], None, why), (report["rules"]["proposed"], report["admin_folders"],
                                              report["drive_lookup"]["system_drive"],
                                              report["drive_lookup"]["system_drive_reason"]))
        self.assertTrue(programs_outbound(learner, NOW)["mode_note"].startswith(
            "System drive unknown: no folder is judged, nothing proposed. Learning only"))

    def test_this_pc_s_records_take_the_lookup_and_not_the_votes(self):
        """Reviewer's probe p11/nosysmon.py: without process records no vote resolves a volume, so every program of
        this PC was "needs-review, location unknown, identity unresolved"."""
        x = Xml()
        alone = decode([*stable(x, days=(16, 10, 7, 4, 2))])  # no process record at all
        report = learn(alone, devices=self.LOOKUP).report(NOW)
        tool = program(report, TOOL_C)
        self.assertEqual(("resolved", "windows"), (tool["identity"], tool["location"]))
        self.assertEqual("proposed", rules_of(report, TOOL_C)["tcp", 443]["status"])
        # Two processes saying E: are not consulted for this PC's records, and cast no vote.
        report = learn(self.events("E"), devices=self.LOOKUP).report(NOW)
        self.assertEqual(("resolved", "windows"), (program(report, TOOL_C)["identity"], program(report, TOOL_C)["location"]))
        self.assertEqual({}, report["volume_votes"])
        self.assertEqual({"read": True, "reason": None, "letters_not_read": [], "system_drive": "C:",
                          "system_drive_reason": None}, report["drive_lookup"])
        # A volume of this PC the lookup does not hold stays unresolved, whatever the votes say; unread letters said.
        learner = learn(self.events(), devices=Drives({"d:": "\\device\\harddiskvolume4"}, ["E:"]))
        report = learner.report(NOW)
        self.assertEqual(("unresolved", "unknown", "this volume had no single drive letter when this PC's drives were "
                                                   "read (letters not read: E:)"),
                         (program(report, TOOL)["identity"], program(report, TOOL)["location"],
                          program(report, TOOL)["identity_note"]))
        self.assertEqual(["E:"], report["drive_lookup"]["letters_not_read"])
        self.assertTrue(programs_outbound(learner, NOW)["mode_note"].startswith("Drive letters not read: E:. Learning"))
        # Two letters naming one device: neither is believed (the last one used to win).
        report = learn(self.events(), devices=Drives({"c:": VOL3, "e:": VOL3})).report(NOW)
        self.assertEqual("unresolved", program(report, TOOL)["identity"])
        # Imports keep the votes, lookup or not: E: from two processes.
        report = learn(self.events("E", self.IMPORT), devices=self.LOOKUP).report(NOW)
        self.assertEqual("resolved", program(report, "E:\\windows\\system32\\tool.exe")["identity"])

    def test_a_failed_lookup_keeps_the_votes_and_says_why(self):
        why = "OSError: [WinError 5] Access is denied"
        learner = learn(self.events(), problem=why)
        report = learner.report(NOW)
        self.assertEqual(("resolved", "windows"), (program(report, TOOL_C)["identity"], program(report, TOOL_C)["location"]))
        self.assertEqual({"read": False, "reason": why, "letters_not_read": [], "system_drive": "C:",
                          "system_drive_reason": None}, report["drive_lookup"])
        self.assertEqual(3, report["volume_votes"]["3"]["C"]["votes"])  # one per anchoring process
        self.assertTrue(programs_outbound(learner, NOW)["mode_note"].startswith(
            "Drive letters unread: paths mapped by process records only. Learning only"))
        unresolved = program(learn(decode(stable(Xml())), problem=why).report(NOW), TOOL)
        self.assertEqual("unresolved", unresolved["identity"])
        self.assertEqual(f"no recorded process matched this volume; this PC's drive letters could not be read ({why})",
                         unresolved["identity_note"])

    def test_a_short_name_is_never_an_administrator_only_folder(self):
        """8.3 names (WINDOW~1, SYSTEM~1, PROGRA~1) hide the long name: ADMIN_FOLDERS is compared exactly, so a path
        through one is judged a folder a normal user can write to, never administrator-only or Program Files."""
        for tail in ("\\windows\\system~1\\tool.exe", "\\window~1\\system32\\tool.exe", "\\progra~1\\app\\app.exe"):
            with self.subTest(tail):
                x = Xml()
                report = learn(decode([*x.anchor(), *stable(x, app=VOL3 + tail)])).report(NOW)
                p = program(report, "C:" + tail)
                self.assertEqual("user_writable", p["location"])
                self.assertEqual(0, report["rules"]["proposed"])


class CommandTest(unittest.TestCase):
    def test_outbound_report_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            root = tmp / "journal"
            journal.init(root)
            x = Xml()
            journal.append(root, decode([*x.anchor(), *stable(x), x.conn(when(1), TOOL, "192.0.2.99", 22)]))
            key, signers, cfg = tmp / "key", tmp / "signers", tmp / "wardbook.toml"
            shutil.copyfile(CONF, cfg)
            run = lambda *a: subprocess.run([str(KEYGEN), *map(str, a)], check=True, capture_output=True, timeout=20,
                                            stdin=subprocess.DEVNULL)
            run("-q", "-t", "ed25519", "-N", "", "-f", key)
            signers.write_text("wardbook-owner " + key.with_suffix(".pub").read_text())
            run("-Y", "sign", "-f", key, "-n", "wardbook-config-v1", cfg)
            before = sorted(p.name for p in root.iterdir())
            args = [*wardbook_child(["outbound-report"]), "outbound-report", str(root), "--config", str(cfg),
                    "--config-signers", str(signers), "--now", when(), "--window-days", "14", "--format", "json"]
            done = subprocess.run(args, cwd=BASE, capture_output=True, timeout=60)
            self.assertEqual(0, done.returncode, done.stderr)
            report = json.loads(done.stdout)
            self.assertEqual(("learning", {"proposed": 1, "needs-review": 1, "excluded": 1}), (report["mode"], report["rules"]))
            self.assertEqual(1, report["totals"]["would_block"])
            self.assertNotIn(MARKER.encode(), done.stdout)
            self.assertEqual(before, sorted(p.name for p in root.iterdir()))  # read-only
            cfg.write_text(cfg.read_text() + "# tampered\n")
            refused = subprocess.run(args, cwd=BASE, capture_output=True, timeout=60)
            self.assertEqual(1, refused.returncode)
            self.assertNotIn(b"Traceback", refused.stderr)


if __name__ == "__main__":
    unittest.main()
