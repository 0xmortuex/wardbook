"""The would-block report (wardbook/wouldblock.py): counts by the weaker mode handed in, never the ledger; statuses;
escaping; caps; a recompute that stops at the journal tip. Every path is invented."""
import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from unittest.mock import patch

from wardbook import config, control, journal, windows_controls as win, wouldblock
from wardbook.codec import Invalid, canonical, sha
from wardbook.events import read_input

BASE = Path(__file__).resolve().parents[1]
RULE, OTHER_RULE = win.ASR["wmi-subscription"], win.ASR["drivers"]
START, NOW = "2026-11-15T00:00:00Z", "2026-11-29T00:00:00Z"
INSIDE, LATER, BEFORE = "2026-11-20T10:00:00Z", "2026-11-21T10:00:00Z", "2026-11-10T10:00:00Z"
TOOL = "C:\\Users\\example\\Downloads\\exampletool.exe"
OTHER = "C:\\Program Files\\ExampleVendor\\exampleagent.exe"
LSASS = "C:\\Windows\\System32\\lsass.exe"
PLUGIN = "C:\\Program Files\\ExampleVendor\\exampleplugin.dll"


def entry(item, action="apply_configured", occurred=START, source="control-helper"):
    """A control-ledger evidence object as control.steps logs it, built by hand."""
    return {"key": "0" * 64, "record": "00000000-0000-4000-8000-000000000001", "action": action, "class": "controls",
            "source": source, "basis": "observed", "occurred": occurred, "config": "0" * 64,
            "fields": {"plan_sha256": "0" * 64, "item": item, "target": {"action": 2}, "readback": {"action": 2}}}


def asr(code, image=TOOL, rule=RULE, at=INSIDE):
    return "defender", code, at, {"rule_id": rule, "image": image}


def gap(start, end, source="defender"):
    return "health", "coverage", end, {"source": source, "state": "degraded", "interval_start": start, "interval_end": end}


def seeded(root, at="2026-11-01T00:00:00.000000Z"):
    """A new journal whose first record was ingested at `at`, before the windows of these tests (a journal that starts
    inside the window is a gap). The record is of no channel a report reads."""
    journal.init(root)
    with patch.object(journal, "utc_now", return_value=at):
        journal.append(root, [{"key": "4" * 64, "class": "posture", "action": "posture_completed", "source": "posture",
                               "record": "0", "occurred": at, "fields": {}}])


class WouldBlockTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.root = self.tmp / "journal"
        seeded(self.root)
        self.number = 0

    def append(self, ev, ingested=None):
        """One hand-built evidence object, appended (ingested now, or at `ingested`)."""
        if ingested is None:
            journal.append(self.root, [ev])
        else:
            with patch.object(journal, "utc_now", return_value=ingested):
                journal.append(self.root, [ev])

    def ingest(self, *rows):
        """rows: (source, event id, time, data), appended as `wardbook ingest` reads an export."""
        lines = []
        for source, code, at, data in rows:
            self.number += 1
            lines.append(json.dumps({"os": "windows", "source": source, "event": code, "epoch": source + ".1",
                                     "record": str(self.number), "time": at, "data": data}))
        path = self.tmp / "export.jsonl"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        result = journal.append(self.root, list(read_input(path, config.load(BASE / "wardbook.toml"))))
        self.assertEqual(0, result["rejected"])

    def build(self, item="asr-wmi-subscription", mode="block", weaker="audit", **kw):
        return wouldblock.build(self.root, item, mode, weaker, entry(item), NOW, **kw)

    def lsa(self, sac=False, days=14):
        return wouldblock.build(self.root, "lsa-protection", "harden", None, None, NOW, audit_days=days,
                                smart_app_control=sac)

    def test_audit_counts_only_1122_of_this_rule_inside_the_window(self):
        self.ingest(asr("1122"), asr("1122", at=LATER), asr("1122", image=OTHER), asr("1122", rule=OTHER_RULE),
                    asr("1122", at=BEFORE), asr("1121"), asr("1129"))
        report = self.build()
        self.assertEqual(("evidence", ["asr_audited"], 3, {}), (report["status"], report["counted"], report["events"],
                                                                report["apart"]))
        self.assertEqual([{"image": TOOL, "count": 2, "first": "2026-11-20T10:00:00.000000Z",
                           "last": "2026-11-21T10:00:00.000000Z", "writable_place": "downloads"},
                          {"image": OTHER, "count": 1, "first": "2026-11-20T10:00:00.000000Z",
                           "last": "2026-11-20T10:00:00.000000Z", "writable_place": None}], report["programs"])
        self.assertEqual({"start": "2026-11-15T00:00:00.000000Z", "end": "2026-11-29T00:00:00.000000Z", "days": 14},
                         report["window"])  # the window starts at the ledger entry handed in
        self.assertEqual("In 14 days of audit, Defender would have stopped 2 programs 3 times.",
                         wouldblock.statement(report))
        self.assertIn(wouldblock.EXCLUSIONS, report["notes"])

    def test_warn_counts_1121_and_1129_with_1129_apart(self):
        self.ingest(asr("1122"), asr("1121"), asr("1129", image=OTHER), asr("1129", image=OTHER),
                    asr("1121", rule=OTHER_RULE))
        report = self.build(weaker="warn")
        self.assertEqual((["asr_blocked", "asr_warn_overridden"], 3, {"allowed_through": 2}),
                         (report["counted"], report["events"], report["apart"]))
        self.assertEqual({OTHER: 2, TOOL: 1}, {p["image"]: p["count"] for p in report["programs"]})
        self.assertEqual("In 14 days of warn, Defender would have stopped 2 programs 3 times. Shown apart: allowed "
                         "through by the person at the keyboard (1129), also counted above: 2.",
                         wouldblock.statement(report))
        # warn itself starts from audit only; block after warn is accepted though catalog() does not list warn yet
        self.assertEqual(1, wouldblock.build(self.root, "asr-wmi-subscription", "warn", "audit",
                                             entry("asr-wmi-subscription"), NOW)["events"])
        with self.assertRaisesRegex(Invalid, "starts from one of audit"):
            wouldblock.build(self.root, "asr-wmi-subscription", "warn", "warn", entry("asr-wmi-subscription"), NOW)

    def test_the_ledger_is_never_read_and_prior_apply_never_called(self):
        self.ingest(asr("1122"))
        refuse = AssertionError("the would-block report must not read the ledger")
        with patch.object(control, "ledger", side_effect=refuse), patch.object(win, "prior_apply", side_effect=refuse):
            report = self.build()
            wouldblock.recompute(self.root, report)
            self.lsa()
        tree = ast.parse(Path(wouldblock.__file__).read_text(encoding="utf-8"))
        names = {a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
        modules = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertNotIn("control", names | modules)
        self.assertNotRegex(Path(wouldblock.__file__).read_text(encoding="utf-8"), r"prior_apply\(|\bledger\(")

    def test_entry_handed_in_must_be_an_apply_of_this_control(self):
        for bad in (entry("asr-drivers"), entry("asr-wmi-subscription", action="rollback_configured"),
                    entry("asr-wmi-subscription", source="control-receipt"), None, {"occurred": START}):
            with self.subTest(bad=bad), self.assertRaisesRegex(Invalid, "weaker-mode entry"):
                wouldblock.build(self.root, "asr-wmi-subscription", "block", "audit", bad, NOW)
        confirmed = wouldblock.build(self.root, "asr-wmi-subscription", "block", "audit",
                                     entry("asr-wmi-subscription", action="apply_confirmed"), NOW)
        self.assertEqual("no_evidence", confirmed["status"])
        with self.assertRaisesRegex(Invalid, "starts after"):
            wouldblock.build(self.root, "asr-wmi-subscription", "block", "audit",
                             entry("asr-wmi-subscription", occurred="2026-11-30T00:00:00Z"), NOW)
        for item, mode in (("mp-cloud-level", "high-plus"), ("hvci-enable", "harden"), ("asr-drivers", "audit"),
                           ("mp-network-protection", "audit")):
            with self.subTest(item=item), self.assertRaisesRegex(Invalid, "no would-block report exists"):
                wouldblock.build(self.root, item, mode, "audit", entry(item), NOW)

    def test_lsa_counts_only_lsass_with_process_not_named_apart(self):
        self.ingest(("codeintegrity", "3065", INSIDE, {"path": PLUGIN, "image": LSASS}),
                    ("codeintegrity", "3066", LATER, {"path": PLUGIN, "image": "\\Device\\HarddiskVolume3\\Windows\\"
                                                                             "System32\\LSASS.EXE"}),
                    ("codeintegrity", "3066", INSIDE, {"path": PLUGIN}),
                    ("codeintegrity", "3065", INSIDE, {"path": PLUGIN, "image": "C:\\Windows\\System32\\examplesvc.exe"}),
                    ("codeintegrity", "3066", INSIDE, {"path": PLUGIN, "image": "C:\\Example\\notlsass.exe"}),
                    ("codeintegrity", "3063", INSIDE, {"path": PLUGIN, "image": LSASS}),
                    ("codeintegrity", "3065", BEFORE, {"path": PLUGIN, "image": LSASS}))
        report = self.lsa()
        self.assertEqual(("evidence", 2, {"process_not_named": 1}, None),
                         (report["status"], report["events"], report["apart"], report["weaker_mode"]))
        self.assertEqual([(PLUGIN, 2)], [(p["image"], p["count"]) for p in report["programs"]])  # by plug-in file
        self.assertEqual("2026-11-15T00:00:00.000000Z", report["window"]["start"])  # audit_days before the report
        self.assertIn(wouldblock.LSA_WINDOW, report["notes"])
        self.assertEqual("In 14 days of Windows' own audit, LSA protection would have stopped at least 1 plug-in from "
                         "loading, at least 2 times. Shown apart: records that name no process (3065 or 3066), not counted as "
                         "lsass.exe: 1.", wouldblock.statement(report))
        with self.assertRaisesRegex(Invalid, "takes no ledger entry"):
            wouldblock.build(self.root, "lsa-protection", "harden", None, entry("lsa-protection"), NOW, audit_days=14,
                             smart_app_control=False)
        with self.assertRaisesRegex(Invalid, "audit_days"):
            self.lsa(days=91)

    def test_each_status_and_only_evidence_is_a_finding(self):
        self.assertEqual("no_evidence", self.build()["status"])
        self.ingest(("codeintegrity", "3076", INSIDE, {"path": TOOL}))  # another channel: still no Defender record
        report = self.build()
        self.assertEqual(("no_evidence", True), (report["status"], report["coverage"]["complete"]))
        self.ingest(("defender", "1116", INSIDE, {"threat_id": "1"}), gap(BEFORE, "2026-11-11T00:00:00Z"),
                    gap(START, INSIDE, source="codeintegrity"))
        report = self.build()  # a Defender record of any kind; gaps outside the window or of another channel
        self.assertEqual(("evidence", 0, True), (report["status"], report["events"], report["coverage"]["complete"]))
        self.ingest(gap("2026-11-16T00:00:00Z", "2026-11-17T00:00:00Z"))
        report = self.build()
        self.assertEqual(("incomplete", False, "coverage"), (report["status"], report["coverage"]["complete"],
                                                             report["coverage"]["gaps"][0]["action"]))
        words = {"incomplete": wouldblock.statement(report)}
        self.ingest(("defender", "1124", INSIDE, {"image": TOOL}), ("defender", "1124", LATER, {"image": TOOL}))
        cfa = self.build("mp-cfa", "block-disk")
        self.assertEqual(("not_measurable", [], {"folder_writes_recorded": 2}, [wouldblock.CFA_LINE, wouldblock.ORDER]),
                         (cfa["status"], cfa["counted"], cfa["apart"], cfa["notes"]))
        words["cfa"] = wouldblock.statement(cfa)
        office = self.build("asr-office-children", office=False)
        self.assertEqual(("not_measurable", wouldblock.OFFICE_LINE), (office["status"], office["notes"][0]))
        self.assertEqual("incomplete", self.build("asr-office-children", office=True)["status"])
        with self.assertRaisesRegex(Invalid, "Office"):
            self.build("asr-office-children")
        with self.assertRaisesRegex(Invalid, "takes no Office"):
            self.build(office=True)
        words["office"] = wouldblock.statement(office)
        sac = self.lsa(sac=True)
        self.assertEqual(("not_measurable", wouldblock.SAC_LINE), (sac["status"], sac["notes"][0]))
        words["sac"] = wouldblock.statement(sac)
        empty = tempfile.TemporaryDirectory()
        self.addCleanup(empty.cleanup)
        seeded(Path(empty.name) / "j")
        quiet = wouldblock.build(Path(empty.name) / "j", "mp-network-protection", "block", "audit",
                                 entry("mp-network-protection"), NOW)
        self.assertEqual("no_evidence", quiet["status"])
        words["no_evidence"] = wouldblock.statement(quiet)
        self.assertEqual("Not measurable: " + wouldblock.CFA_LINE + ". Shown apart: folder writes recorded today "
                         "(1124), which block-disk stops recording: 2.", words["cfa"])
        for name, text in words.items():  # none reads as a count, or as "nothing would be blocked"
            with self.subTest(status=name):
                self.assertNotIn("would have stopped", text)
                self.assertRegex(text, "does not say what would be blocked|shows nothing about what")

    def test_a_malformed_record_and_a_log_clear_are_gaps(self):
        self.ingest(asr("1122"))
        self.ingest(("defender", "104", BEFORE, {"source": "defender", "state": "degraded"}))
        self.assertEqual("evidence", self.build()["status"])  # cleared before the window: nothing in it was removed
        journal.append(self.root, [{"key": "1" * 64, "class": "protection", "action": "asr_audited",
                                    "source": "defender", "record": "x", "occurred": INSIDE, "fields": []}])
        self.ingest(("defender", "104", INSIDE, {"source": "defender", "state": "degraded"}),
                    ("codeintegrity", "104", INSIDE, {"source": "codeintegrity", "state": "degraded"}))
        report = self.build()
        # A clear carries no interval: it is a gap from its own time on (a clear at T removes nothing after T).
        self.assertEqual(("incomplete", ["malformed_record", "log_cleared"], [None, "2026-11-20T10:00:00.000000Z"]),
                         (report["status"], [g["action"] for g in report["coverage"]["gaps"]],
                          report["coverage"]["gaps"][1]["interval"]))
        self.assertEqual(1, report["events"])

    def test_retention_is_a_gap_only_when_it_can_have_removed_part_of_the_window(self):
        identity = journal.identity(self.root)
        ev = {"key": "3" * 64, "class": "protection", "action": "asr_audited", "source": "defender", "record": "1",
              "occurred": INSIDE, "fields": {"rule_id": RULE, "image": TOOL}}
        def retained(ingested):
            state = journal.State(identity, sequence=5, segments=1, expired_segments=1, expired_sequence=5)
            records = [[{"seq": "6", "ingested": ingested, "evidence": ev}]] if ingested else []
            return lambda root: (state, iter(records))
        for ingested, gaps in (("2026-11-14T00:00:00Z", []), ("2026-11-20T11:00:00Z", ["local_history_expired"]),
                               (None, ["local_history_expired"])):
            with self.subTest(ingested=ingested), patch.object(wouldblock, "segments", retained(ingested)):
                report = self.build()
                self.assertEqual(gaps, [g["action"] for g in report["coverage"]["gaps"]])
                self.assertEqual("incomplete" if gaps else "evidence", report["status"])

    def test_programs_are_escaped_only_when_shown(self):
        hostile = "C:\\Users\\example\\Downloads\\a\u202egpj.exe"
        self.ingest(asr("1122", image=hostile), asr("1122", image="C:\\Users\\example\\Downloads\\b\u2066x\u0085.exe"))
        report = self.build()
        self.assertEqual({hostile, "C:\\Users\\example\\Downloads\\b\u2066x\u0085.exe"},
                         {p["image"] for p in report["programs"]})  # stored as the event wrote it
        self.assertEqual({"C:\\Users\\example\\Downloads\\a\\x{202e}gpj.exe",
                          "C:\\Users\\example\\Downloads\\b\\x{2066}x\\x{85}.exe"},
                         {p["image"] for p in wouldblock.shown_report(report)["programs"]})
        for raw, expected in (("\u202a\u202b\u202c\u202d\u202e", "\\x{202a}\\x{202b}\\x{202c}\\x{202d}\\x{202e}"),
                              ("\u2066\u2067\u2068\u2069", "\\x{2066}\\x{2067}\\x{2068}\\x{2069}"),
                              ("a\x00b\x1bc\x7f", "a\\x{0}b\\x{1b}c\\x{7f}"), ("x\ud800y", "x\\x{d800}y"),
                              ("C:\\Program Files\\é.exe", "C:\\Program Files\\é.exe")):
            with self.subTest(raw=raw):
                self.assertEqual(expected, wouldblock.shown(raw))
        long = "C:\\" + "d" * 400 + "\\tail\u202e.exe"
        cut = wouldblock.shown(long)
        self.assertEqual((300, "…"), (len(cut), cut[0]))
        self.assertTrue(cut.endswith("\\tail\\x{202e}.exe"))  # the tail is kept
        edge = wouldblock.shown("\u202e" * 100)  # cut on whole escapes, never inside one
        self.assertTrue(edge.startswith("…\\x{202e}") and len(edge) <= 300)
        self.assertEqual(0, (len(edge) - 1) % len("\\x{202e}"))

    def test_caps_32_programs_and_48_kib(self):
        self.ingest(*[asr("1122", image=f"C:\\Users\\example\\Downloads\\tool{i:02}.exe") for i in range(40)],
                    asr("1122", image="C:\\Users\\example\\Downloads\\tool00.exe"))
        report, full = wouldblock.recompute(self.root, self.build())
        self.assertEqual((32, 8, 40), (len(report["programs"]), report["programs_not_shown"], len(full)))
        self.assertEqual(("C:\\Users\\example\\Downloads\\tool00.exe", 2), (full[0]["image"], full[0]["count"]))
        self.assertEqual(sha(canonical(full)), report["all_sha256"])
        self.assertEqual(full[:32], report["programs"])
        self.assertEqual("In 14 days of audit, Defender would have stopped 40 programs 41 times.",
                         wouldblock.statement(report))
        long = [asr("1122", image="C:\\Users\\example\\Downloads\\" + f"{i:02}" * 900 + ".exe") for i in range(30)]
        self.ingest(*long)
        big = self.build()
        self.assertLessEqual(len(canonical(big)), wouldblock.MAX_BYTES)
        self.assertEqual(70, len(big["programs"]) + big["programs_not_shown"])
        self.assertLess(len(big["programs"]), 32)

    def test_no_command_line_field(self):
        self.ingest(asr("1122"))
        def keys(value):
            if isinstance(value, dict):
                return set(value) | {k for v in value.values() for k in keys(v)}
            return {k for v in value for k in keys(v)} if isinstance(value, list) else set()
        report = self.build()
        self.assertEqual({"type", "control", "mode", "weaker_mode", "created", "window", "journal_tip", "coverage",
                          "status", "counted", "events", "programs", "programs_not_shown", "all_sha256", "apart",
                          "inputs", "notes", "unicode"}, set(report))
        self.assertFalse({k for k in keys(report) if "command" in k or "cmd" in k or "script" in k})

    def test_recompute_stops_at_the_journal_tip(self):
        self.ingest(asr("1122"))
        report = self.build()
        self.ingest(asr("1122", image=OTHER), asr("1122"))  # after the tip: changes nothing
        again, _ = wouldblock.recompute(self.root, report)
        self.assertEqual(report, again)
        self.assertEqual(3, self.build()["events"])  # a fresh read sees them
        self.assertEqual(report, wouldblock.build(self.root, "asr-wmi-subscription", "block", "audit",
                                                  entry("asr-wmi-subscription"), NOW, tip=report["journal_tip"]))
        for tip in ({"sequence": "999", "digest": report["journal_tip"]["digest"]},
                    {"sequence": report["journal_tip"]["sequence"], "digest": "0" * 64},
                    {"sequence": "1", "digest": report["journal_tip"]["digest"]}):
            with self.subTest(tip=tip), self.assertRaisesRegex(Invalid, "journal tip"):
                wouldblock.recompute(self.root, {**report, "journal_tip": tip})
        with self.assertRaisesRegex(Invalid, "window"):
            wouldblock.recompute(self.root, {**report, "created": "2026-11-28T00:00:00Z"})

    def test_from_plan_takes_the_plans_report(self):
        report = self.build()
        plan = {"type": "wardbook-control-v1", "contract": {"control": "asr-wmi-subscription", "mode": "block"},
                "would_block": report}
        self.assertIs(report, wouldblock.from_plan(plan))
        with self.assertRaisesRegex(Invalid, "carries no would-block report"):
            wouldblock.from_plan({**plan, "would_block": None})
        with self.assertRaisesRegex(Invalid, "another control"):
            wouldblock.from_plan({**plan, "contract": {"control": "asr-drivers", "mode": "block"}})
        with self.assertRaisesRegex(Invalid, "invalid change plan"):
            wouldblock.from_plan({**plan, "type": "other"})

    def test_writable_place(self):
        for path, place in (("C:\\Users\\example\\AppData\\Local\\Temp\\x.exe", "temp"),
                            ("C:\\Users\\example\\AppData\\Roaming\\Vendor\\x.exe", "appdata"),
                            ("C:\\ProgramData\\Vendor\\x.exe", "programdata"),
                            ("C:\\Users\\Public\\x.exe", "users_public"), ("D:\\tmp\\x.exe", "tmp"),
                            ("C:\\Program Files\\Vendor\\x.exe", None), ("C:\\Users\\example\\x.exe", None), (None, None)):
            with self.subTest(path=path):
                self.assertEqual(place, wouldblock.writable_place(path))

    def test_network_protection_counts_1125_and_pua_counts_1160_by_file(self):
        reported = "C:\\Users\\example\\Downloads\\examplebundle.exe"
        self.ingest(("defender", "1125", INSIDE, {"image": OTHER}), ("defender", "1125", LATER, {"image": OTHER}),
                    ("defender", "1126", INSIDE, {"image": OTHER}), asr("1122"),
                    ("defender", "1160", INSIDE, {"threat_id": "2", "threat_path": reported}))
        network = self.build("mp-network-protection")
        self.assertEqual((["network_protection_audited"], 2, [(OTHER, 2)]),
                         (network["counted"], network["events"], [(p["image"], p["count"]) for p in network["programs"]]))
        pua = self.build("mp-pua")
        self.assertEqual((["pua_reported"], 1, [(reported, "downloads")]),
                         (pua["counted"], pua["events"], [(p["image"], p["writable_place"]) for p in pua["programs"]]))

    def test_lsa_with_nothing_counted_is_never_evidence(self):
        self.ingest(("codeintegrity", "3076", INSIDE, {"path": TOOL}))  # the channel is alive, 3065/3066 maybe not
        report = self.lsa()
        self.assertEqual(("no_evidence", 0, wouldblock.LSA_UNCOLLECTED), (report["status"], report["events"],
                                                                          report["notes"][0]))
        self.ingest(("codeintegrity", "3066", INSIDE, {"path": PLUGIN}), ("codeintegrity", "3065", LATER, {"path": PLUGIN}))
        report = self.lsa()
        text = wouldblock.statement(report)
        self.assertEqual(("no_evidence", {"process_not_named": 2}), (report["status"], report["apart"]))
        self.assertNotIn("would have stopped", text)
        self.assertTrue(text.startswith("No evidence: " + wouldblock.LSA_UNCOLLECTED))
        self.assertTrue(text.endswith("not counted as lsass.exe: 2."))

    def test_evidence_with_nothing_counted_is_not_worded_as_a_finding(self):
        self.ingest(("defender", "1116", INSIDE, {"threat_id": "1"}), asr("1129"))
        report = self.build()
        self.assertEqual(("evidence", 0), (report["status"], report["events"]))
        self.assertEqual("No record of this kind (asr_audited) in 14 days of audit; this does not show that the stronger "
                         "mode will stop nothing.", wouldblock.statement(report))

    def test_the_protection_switched_off_or_changed_is_a_gap(self):
        self.ingest(asr("1122"), ("defender", "config_changed", INSIDE, {"setting_class": "asr_rule", "rule_id": OTHER_RULE,
                                                                         "change": "set", "new_action": "0"}),
                    ("defender", "config_changed", INSIDE, {"setting_class": "realtime", "switched_off": "no"}),
                    ("defender", "protection_state", INSIDE, {"state": "enabled", "component": "realtime"}),
                    ("defender", "config_changed", BEFORE, {"setting_class": "asr_rule", "rule_id": RULE}))
        self.assertEqual("evidence", self.build()["status"])  # another rule, another setting, on, or before the window
        for row, item, action in (
                (("defender", "config_changed", INSIDE, {"setting_class": "asr_rule", "rule_id": RULE, "new_action": "0"}),
                 "asr-wmi-subscription", "protection_setting_changed"),
                (("defender", "config_changed", INSIDE, {"setting_class": "asr_rule"}), "asr-wmi-subscription",
                 "protection_setting_changed"),  # one value for all rules (Policy Manager): no rule id
                (("defender", "config_changed", INSIDE, {"setting_class": "pua", "change": "set"}), "mp-pua",
                 "protection_setting_changed"),
                (("defender", "config_changed", INSIDE, {"setting_class": "network_protection"}), "mp-network-protection",
                 "protection_setting_changed"),
                (("defender", "protection_state", LATER, {"state": "disabled", "component": "realtime"}), "mp-pua",
                 "protection_off")):
            with self.subTest(item=item, row=row):
                seeded(self.tmp / item / action / str(self.number))
                self.root, before = self.tmp / item / action / str(self.number), self.root
                self.ingest(row)
                report = self.build(item)
                self.assertEqual(("incomplete", [action]),
                                 (report["status"], [g["action"] for g in report["coverage"]["gaps"]]))
                self.root = before

    def fresh(self):
        """Switch the test to a new seeded journal."""
        self.number += 1
        self.root = self.tmp / f"fresh{self.number}"
        seeded(self.root)

    def test_protection_off_before_the_window_and_still_off_is_a_gap(self):
        self.ingest(("defender", "protection_state", "2026-11-10T00:00:00Z", {"state": "disabled", "component": "realtime"}),
                    asr("1122"))
        report = self.build()
        self.assertEqual(("incomplete", [("protection_off", ["2026-11-15T00:00:00.000000Z"] * 2)]),
                         (report["status"], [(g["action"], g["interval"]) for g in report["coverage"]["gaps"]]))
        self.fresh()  # off, then on again before the window starts: no gap
        self.ingest(("defender", "protection_state", "2026-11-10T00:00:00Z", {"state": "disabled", "component": "realtime"}),
                    ("defender", "protection_state", "2026-11-12T00:00:00Z", {"state": "enabled", "component": "realtime"}),
                    asr("1122"))
        self.assertEqual(("evidence", []), (self.build()["status"], self.build()["coverage"]["gaps"]))
        self.ingest(("defender", "protection_state", "2026-11-11T00:00:00Z", {"state": "disabled", "component": "antivirus"}))
        self.assertEqual(["protection_off"], [g["action"] for g in self.build()["coverage"]["gaps"]])  # per component

    def test_a_5007_that_restates_the_weaker_mode_is_not_a_gap(self):
        def rule(**data):
            return "defender", "config_changed", INSIDE, {"setting_class": "asr_rule", **data}
        for row, weaker, status in (
                (rule(rule_id=RULE, change="set", new_action="2"), "audit", "evidence"),  # the audit apply's own 5007
                (rule(rule_id=RULE, change="set", new_action="0x6"), "warn", "evidence"),
                (rule(rule_id=RULE, change="set", new_action="1"), "audit", "incomplete"),
                (rule(rule_id=RULE, change="set", new_action="2"), "warn", "incomplete"),
                (rule(change="set", new_action="2"), "audit", "incomplete"),  # no rule id: the value of all rules
                (rule(rule_id=RULE, change="removed"), "audit", "incomplete"),
                (rule(rule_id=RULE, new_action="2"), "audit", "incomplete")):  # no change recorded
            with self.subTest(row=row, weaker=weaker):
                self.fresh()
                self.ingest(asr("1122"), row)
                self.assertEqual(status, self.build(weaker=weaker)["status"])
        for fields, status in (({"change": "set", "new_number": 2}, "evidence"),
                               ({"change": "set", "new_number": 1}, "incomplete"),
                               ({"change": "set"}, "incomplete"),  # a key row, or a record before old/new numbers
                               ({"change": "default", "new_number": 2}, "incomplete"),
                               ({"change": "removed", "old_number": 2}, "incomplete"),
                               ({"change": "set", "new_number": "2"}, "incomplete")):  # not a number
            with self.subTest(fields=fields):
                self.fresh()
                self.ingest(("defender", "1125", INSIDE, {"image": OTHER}))
                self.append({"key": "9" * 64, "class": "protection", "action": "config_changed", "source": "defender",
                             "record": "n", "occurred": LATER,
                             "fields": {"setting_class": "network_protection", **fields}})
                self.assertEqual(status, self.build("mp-network-protection")["status"])

    def test_records_without_a_named_source_and_a_journal_that_starts_late(self):
        self.ingest(asr("1122"))
        self.append({"key": "5" * 64, "class": "health", "action": "restore_failed", "source": "scheduler",
                     "record": "r", "occurred": INSIDE, "fields": {"job": "backup", "state": "degraded"}})
        self.append({"key": "6" * 64, "class": "health", "action": "input_rejected", "source": "import", "record": "1",
                     "occurred": None, "fields": {"state": "degraded"}}, ingested="2026-11-14T00:00:00.000000Z")
        self.assertEqual("evidence", self.build()["status"])  # a job failure; a rejection ingested before the window
        self.append({"key": "7" * 64, "class": "health", "action": "input_rejected", "source": "import", "record": "2",
                     "occurred": None, "fields": {"state": "degraded"}}, ingested="2026-11-16T00:00:00.000000Z")
        report = self.build()
        self.assertEqual(("incomplete", ["input_rejected"], [None, "2026-11-16T00:00:00.000000Z"]),
                         (report["status"], [g["action"] for g in report["coverage"]["gaps"]],
                          report["coverage"]["gaps"][0]["interval"]))
        late = self.tmp / "late"
        seeded(late, at="2026-11-16T00:00:00.000000Z")
        report = wouldblock.build(late, "asr-wmi-subscription", "block", "audit", entry("asr-wmi-subscription"), NOW)
        self.assertEqual(("incomplete", [{"seq": "0", "source": "journal", "action": "journal_starts_in_window",
                                          "interval": [None, "2026-11-16T00:00:00.000000Z"]}]),
                         (report["status"], report["coverage"]["gaps"]))

    def test_gap_cap_and_record_without_time(self):
        self.append({"key": "8" * 64, "class": "protection", "action": "asr_audited", "source": "defender",
                     "record": "t", "occurred": None, "fields": {"rule_id": RULE}})
        self.ingest(*[gap(f"2026-11-16T{h:02}:00:00Z", f"2026-11-16T{h:02}:30:00Z") for h in range(20)])
        report = self.build()
        self.assertEqual(("incomplete", 16, 5, "record_without_time"),
                         (report["status"], len(report["coverage"]["gaps"]), report["coverage"]["gaps_not_shown"],
                          report["coverage"]["gaps"][0]["action"]))

    def test_retention_past_the_tip_and_the_size_cap_without_programs(self):
        report = self.build()
        state = journal.State(journal.identity(self.root), sequence=50, segments=3, expired_segments=3,
                              expired_sequence=50)
        with patch.object(wouldblock, "segments", lambda root: (state, iter([]))), \
                self.assertRaisesRegex(Invalid, "retention has removed the journal up to and past"):
            wouldblock.recompute(self.root, report)
        with patch.object(wouldblock, "MAX_BYTES", 100), self.assertRaisesRegex(Invalid, "even without programs"):
            self.build()

    def test_programs_in_writable_places_first_and_spellings_grouped(self):
        hidden = "C:\\Users\\example\\Downloads\\rare.exe"
        decoys = [asr("1122", image=f"C:\\Program Files\\ExampleVendor\\decoy{i:02}.exe") for i in range(40)]
        self.ingest(*decoys, asr("1122", image=hidden))
        self.ingest(*[asr("1122", image=f"C:\\Program Files\\ExampleVendor\\decoy{i:02}.exe", at=LATER)
                      for i in range(40)])
        report = self.build()
        self.assertEqual((hidden, 1, 9), (report["programs"][0]["image"], report["programs"][0]["count"],
                                          report["programs_not_shown"]))
        self.assertIn(wouldblock.ORDER, report["notes"])
        first = "C:\\Users\\example\\Downloads\\Caf\u00e9.exe"
        spellings = (first, "c:\\USERS\\example\\downloads\\CAF\u00c9.EXE", "C:/Users/example/Downloads/cafe\u0301.exe",
                     "C:\\Users\\example\\Downloads\\.\\caf\u00e9.exe")
        self.ingest(*[asr("1122", image=s, at=LATER) for s in spellings])
        report = self.build()
        grouped = [p for p in report["programs"] if p["writable_place"] and "caf" in p["image"].casefold()]
        self.assertEqual([(first, 4)], [(p["image"], p["count"]) for p in grouped])  # the first spelling seen
        self.assertEqual(unicodedata.unidata_version, report["unicode"])

    def test_the_same_report_from_separate_processes(self):
        self.ingest(asr("1122"), asr("1122", image=OTHER, at=LATER), gap(START, INSIDE),
                    ("defender", "1124", INSIDE, {"image": TOOL}))
        code = ("import sys; from pathlib import Path; from wardbook import wouldblock; from wardbook.codec import canonical;"
                "e = {'source': 'control-helper', 'action': 'apply_configured', 'occurred': sys.argv[2],"
                " 'fields': {'item': 'asr-wmi-subscription'}};"
                "sys.stdout.buffer.write(canonical(wouldblock.build(Path(sys.argv[1]), 'asr-wmi-subscription', 'block',"
                " 'audit', e, sys.argv[3])))")
        outputs = set()
        for seed, zone in (("1", "UTC"), ("2", "EST5EDT"), ("random", "JST-9")):
            env = {**os.environ, "PYTHONHASHSEED": seed, "TZ": zone}
            run = subprocess.run([sys.executable, "-B", "-c", code, str(self.root), START, NOW], cwd=BASE, env=env,
                                 capture_output=True, timeout=60)
            self.assertEqual(0, run.returncode, run.stderr)
            outputs.add(run.stdout)
        self.assertEqual({canonical(self.build())}, outputs)


if __name__ == "__main__":
    unittest.main()
