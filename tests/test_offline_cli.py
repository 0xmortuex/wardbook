"""Subprocess-level acceptance and crash tests against synthetic evidence."""
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from wardbook import __main__ as cli, alerts, config, journal
from wardbook.codec import Invalid
from wardbook.events import read_input

# A child CLI run includes one ssh-keygen signature check (config.SIGNATURE_SECONDS, 60 s) and can be slow on a loaded
# PC: the limit is well above it, so only a hung child fails here.
CHILD_SECONDS = 180

BASE = Path(__file__).resolve().parents[1]
try:
    KEYGEN = config.ssh_keygen()
except Invalid:
    KEYGEN = None
POLICY = "{862ED6E9-3F81-4CCA-8100-5F6D707E4821}"
ZONE = "C:\\Users\\owner\\dev"


def is_admin():
    import ctypes
    return os.name == "nt" and bool(ctypes.windll.shell32.IsUserAnAdmin())


# appcontrol-report, outbound-report and alerts-evaluate read the system drive and the drives' device names from
# Windows; in a test child both are fakes (C: is \device\harddiskvolume3), so no test queries this PC's volumes.
FAKE_VOLUMES = ("import sys\nfrom wardbook import appcontrol, snapshot, __main__ as m\n"
                "snapshot.system_volume = lambda: 'C:'\n"
                "snapshot.drive_devices = lambda api=None: appcontrol.Drives({'c:': '\\\\device\\\\harddiskvolume3'})\n"
                "raise SystemExit(m.main(sys.argv[1:]))\n")


# control-report run elevated first checks the Python that runs it (-I, folders only administrators can change), which
# an administrator's test run does not pass. The report itself is under test here: the child counts as unelevated.
UNELEVATED = ("import sys\nfrom wardbook import __main__ as m\nm.elevated = lambda: False\n"
              "raise SystemExit(m.main(sys.argv[1:]))\n")


def wardbook_child(args):
    """The command line that runs wardbook in a child; the commands that read volumes with the fakes above, and
    control-report as a standard user."""
    if args and args[0] == "control-report":
        return [sys.executable, "-B", "-c", UNELEVATED]
    if args and args[0] in ("appcontrol-report", "outbound-report", "alerts-evaluate"):
        return [sys.executable, "-B", "-c", FAKE_VOLUMES]
    return [sys.executable, "-B", "-m", "wardbook"]


class SignatureLimit(unittest.TestCase):
    def test_the_signature_check_waits_60_seconds_and_still_fails_closed(self):
        seen = []

        def run(argv, **kw):
            seen.append(kw["timeout"])
            raise subprocess.TimeoutExpired(argv, kw["timeout"])
        with patch.object(config, "ssh_keygen", lambda exe: "ssh-keygen"), patch.object(config.subprocess, "run", run):
            with self.assertRaises(subprocess.TimeoutExpired):  # never accepted
                config.signature(b"data", "x.sig", "signers", "wardbook-config-v1")
        self.assertEqual([60], seen)

    def test_checkpoint_signing_shares_the_limit(self):
        import ast
        import inspect
        from wardbook import anchor
        limits = [k.value for n in ast.walk(ast.parse(inspect.getsource(anchor))) if isinstance(n, ast.Call)
                  for k in n.keywords if k.arg == "timeout"]
        self.assertEqual(["SIGNATURE_SECONDS"], [getattr(v, "id", None) for v in limits])
        self.assertIs(config.SIGNATURE_SECONDS, anchor.SIGNATURE_SECONDS)


class OfflineCliTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.root = self.tmp / "journal"
        self.command("init", self.root)

    def command(self, *args, success=True):
        result = subprocess.run([*wardbook_child(args), *map(str, args)], cwd=BASE, capture_output=True,
                                timeout=CHILD_SECONDS)
        if not success:
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"Traceback", result.stderr)
            return result.stderr
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_cli_workflow(self):
        plan = self.command("plan", "--snapshot", BASE / "fixtures/windows-state.json")
        rows = {r["slot"]: r["state"] for r in plan["comparison"]["capabilities"]}
        self.assertEqual(("unknown", "conflict", "expected", "absent", "different"),
                         tuple(rows[k] for k in ("disk", "firewall", "malware", "process", "dns")))
        self.command("ingest", self.root, BASE / "fixtures/events.jsonl")
        self.assertEqual(1, self.command("query", self.root, "outbound", "--pid", "123")["count"])
        self.assertEqual(18, self.command("verify", self.root)["events"])
        self.command("init", self.root, success=False)
        self.assertEqual(18, self.command("verify", self.root)["events"])

    def test_actual_process_exit_before_publish(self):
        code = """
import os, sys
from pathlib import Path
from wardbook import journal
from wardbook.config import load
from wardbook.events import read_input
journal.publish = lambda *args: os._exit(93)
journal.append(Path(sys.argv[1]), read_input(Path('fixtures/events.jsonl'), load('wardbook.toml')))
"""
        died = subprocess.run([sys.executable, "-B", "-c", code, str(self.root)], cwd=BASE, timeout=CHILD_SECONDS)
        self.assertEqual(93, died.returncode)
        self.assertEqual(1, self.command("verify", self.root)["pending"])
        self.command("ingest", self.root, BASE / "fixtures/events.jsonl")
        self.assertEqual(19, self.command("verify", self.root)["events"])
        self.assertEqual(1, len(list(self.root.glob("*.orphan"))))

    def test_planted_entries_and_deleted_lock_do_not_stop_ingestion(self):
        (self.root / "junk.pending").write_bytes(b"planted")
        (self.root / ("0" * 8 + "-0000-4000-8000-" + "0" * 12 + ".orphan")).mkdir()
        (self.root / "writer.lock").unlink()
        self.command("ingest", self.root, BASE / "fixtures/events.jsonl")
        self.command("ingest", self.root, BASE / "fixtures/events.jsonl")
        self.assertEqual(21, self.command("verify", self.root)["events"])
        self.assertTrue((self.root / "junk.pending").is_file())

    def test_service_status_exits_2_when_heartbeat_not_current(self):
        from datetime import datetime, timedelta, timezone
        state = self.root / "service-state"
        state.mkdir()
        def status(age, components):
            updated = (datetime.now(timezone.utc) - timedelta(seconds=age)).isoformat()
            (state / "status.json").write_text(json.dumps({"phase": "running", "updated": updated, "components": components}))
            return subprocess.run([sys.executable, "-B", "-m", "wardbook", "service-status", str(self.root)],
                                  cwd=BASE, capture_output=True, timeout=CHILD_SECONDS)
        fresh = status(1, {})
        self.assertEqual(0, fresh.returncode, fresh.stderr)
        for age, components in ((3600, {}), (1, {"security": {"state": "held", "reason": "r"}})):
            stale = status(age, components)
            self.assertEqual(2, stale.returncode, stale.stderr)
            self.assertFalse(json.loads(stale.stdout)["heartbeat_current"])

    def test_unknown_source_and_xml_declarations(self):
        path = self.tmp / "event.xml"
        path.write_text('<!DOCTYPE Events><Events/>')
        self.command("ingest", self.root, path, "--format", "windows-xml", "--epoch", "boot1", success=False)
        self.assertEqual("0", self.command("verify", self.root)["sequence"])
        self.command("ingest", self.root, BASE / "fixtures/security.xml", "--format", "windows-xml", success=False)

    def test_empty_store_and_missing_store_differ(self):
        self.assertEqual("0", self.command("verify", self.root)["sequence"])
        self.command("verify", self.tmp / "absent", success=False)
        self.command("checkpoint", self.root, success=False)

    def ingest(self, *rows):
        """Code Integrity and Defender exports as `wardbook ingest` reads them, appended to the journal."""
        path = self.tmp / "export.jsonl"
        path.write_text("\n".join(json.dumps({"os": "windows", "source": s, "event": c, "epoch": s + ".1", "record": str(i),
                                              "time": "2026-11-29T10:00:00Z", "data": d})
                                  for i, (s, c, d) in enumerate(rows, 1)) + "\n", encoding="utf-8")
        result = journal.append(self.root, list(read_input(path, config.load(BASE / "wardbook.toml"))))
        self.assertEqual(0, result["rejected"])

    def signed_config(self, extra=""):
        """A Windows-profile copy of the fixture configuration, signed with a fresh key; (config, signers)."""
        key, signers, cfg = self.tmp / "key", self.tmp / "signers", self.tmp / "wardbook.toml"
        cfg.write_text((BASE / "wardbook.toml").read_text().replace('profile = "fixture"', 'profile = "windows"') + extra)
        run = lambda *a: subprocess.run([str(KEYGEN), *map(str, a)], check=True, capture_output=True, timeout=CHILD_SECONDS,
                                        stdin=subprocess.DEVNULL)
        if not key.exists():
            run("-q", "-t", "ed25519", "-N", "", "-f", key)
            signers.write_text("wardbook-owner " + key.with_suffix(".pub").read_text())
        cfg.with_name(cfg.name + ".sig").unlink(missing_ok=True)
        run("-Y", "sign", "-f", key, "-n", "wardbook-config-v1", cfg)
        return cfg, signers

    @unittest.skipUnless(KEYGEN, "OpenSSH required")
    def test_appcontrol_report_end_to_end(self):
        build = ZONE + "\\app\\target\\debug\\app.exe"
        self.ingest(("codeintegrity", "3099", {"policy_id": POLICY}),
                    ("codeintegrity", "3076", {"path": build, "policy_id": POLICY,
                                               "activity_id": "00000000-0000-4000-8000-000000000001"}),
                    ("codeintegrity", "3076", {"path": "C:\\Users\\owner\\Downloads\\tool.exe", "policy_id": POLICY,
                                               "activity_id": "00000000-0000-4000-8000-000000000002", "sha256": "ab" * 32}))
        cfg, signers = self.signed_config(f"\n[appcontrol]\ndeveloper_zone = '{ZONE}'\n")
        before = sorted(p.name for p in self.root.iterdir())
        args = ["appcontrol-report", self.root, "--config", cfg, "--config-signers", signers, "--now", "2026-11-30T12:00:00Z"]
        report = self.command(*args)
        self.assertEqual(("audit", "nothing; report only", "2026-11-29T10:00:00.000000Z"),
                         (report["mode"], report["blocks"], report["policy"]["last_loaded"]))
        # Ingested envelopes are imports, not records collected on this PC: the zone (a folder of this PC) matches none.
        self.assertEqual((ZONE, 0, "proposal only; not built, not deployed"),
                         (report["developer_zone"]["zone"], report["developer_zone"]["files_inside"],
                          report["developer_zone"]["status"]))
        self.assertEqual(["Hash"], [r["level"] for r in report["proposed_rules"]])
        other = self.command(*args, "--developer-zone", "D:\\elsewhere")
        self.assertEqual(("D:\\elsewhere", 0), (other["developer_zone"]["zone"], other["developer_zone"]["files_inside"]))
        self.assertIn(b"developer zone", self.command(*args, "--developer-zone", "relative\\dir", success=False))
        for bad in ("C:\\", "C:", "C:\\a\\..\\b", "C:\\a\\.\\b"):  # the checks the signed key gets, and no drive root
            with self.subTest(bad=bad):
                self.assertIn(b"developer zone", self.command(*args, "--developer-zone", bad, success=False))
        self.assertEqual(before, sorted(p.name for p in self.root.iterdir()))  # read-only
        cfg.write_text(cfg.read_text() + "# tampered\n")
        self.command(*args, success=False)

    @unittest.skipUnless(KEYGEN, "OpenSSH required")
    def test_appcontrol_report_all_lists_every_file_as_json_lines(self):
        folder = "C:\\Users\\owner\\Downloads\\"
        self.ingest(*[("codeintegrity", "3076", {"path": f"{folder}t{i}.exe", "policy_id": POLICY,
                                                 "activity_id": f"00000000-0000-4000-8000-{i:012d}", "sha256": f"{i:064x}"})
                      for i in range(1, 6)])
        cfg, signers = self.signed_config()
        before = sorted(p.name for p in self.root.iterdir())
        args = ["appcontrol-report", self.root, "--config", cfg, "--config-signers", signers, "--now", "2026-11-30T12:00:00Z"]
        result = subprocess.run([*wardbook_child(args), *map(str, args), "--all"],
                                cwd=BASE, capture_output=True, timeout=CHILD_SECONDS)
        self.assertEqual(0, result.returncode, result.stderr)
        lines = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual({"complete": True, "files": 5}, lines[-1])  # the summary line closes a complete stream
        self.assertEqual({f"{folder}t{i}.exe" for i in range(1, 6)}, {r["path"] for r in lines[:-1]})
        capped = self.command(*args)
        self.assertEqual(capped["entries"], lines[:-1])  # the same per-file facts, in the same order
        self.assertEqual(("complete", None), (capped["limits"]["status"], capped["limits"]["reason"]))
        self.assertEqual(before, sorted(p.name for p in self.root.iterdir()))  # read-only
        for bad in ("relative", "C:\\"):
            with self.subTest(bad=bad):
                self.assertIn(b"developer zone", self.command(*args, "--all", "--developer-zone", bad, success=False))

    @unittest.skipUnless(KEYGEN, "OpenSSH required")
    def test_appcontrol_table_is_checked(self):
        for table in ("developer_zone = 'C:\\\\'", "developer_zone = '\\\\\\\\server\\\\share'", "developer_zone = 'dev'",
                      "developer_zone = 'C:\\\\a\\\\..\\\\b'", "zone = 'C:\\\\a'", "developer_zone = 1"):
            with self.subTest(table=table):
                cfg, signers = self.signed_config(f"\n[appcontrol]\n{table}\n")
                self.assertIn(b"appcontrol", self.command("appcontrol-report", self.root, "--config", cfg,
                                                          "--config-signers", signers, success=False))
        with self.assertRaisesRegex(Invalid, "Windows profile"):
            config.validate_appcontrol({"developer_zone": ZONE}, "fixture")
        self.assertEqual({}, config.validate_appcontrol({}, "fixture"))

    def test_appcontrol_zone_refuses_system_shared_and_profile_folders(self):
        refused = ("C:\\Windows", "c:\\WINDOWS\\", "C:\\Windows\\System32", "D:\\windows\\temp",
                   "C:\\Program Files", "C:\\PROGRAM FILES\\Vendor\\", "C:\\Program Files (x86)",
                   "c:\\program files (x86)\\a\\b", "C:\\ProgramData", "C:\\programdata\\x\\",
                   "C:\\Users", "c:\\USERS\\", "C:\\Users\\owner", "C:\\USERS\\Owner\\", "D:\\users\\owner")
        for zone in refused:
            with self.subTest(zone=zone):
                with self.assertRaises(Invalid):
                    config.validate_appcontrol({"developer_zone": zone}, "windows")
        # An 8.3 short name may stand for a system folder (PROGRA~1 is Program Files): refused anywhere in the path.
        for zone in ("C:\\PROGRA~1\\V", "C:\\Users\\owner\\DOCUME~1\\src", "D:\\dev~2", "C:\\WINDOW~1"):
            with self.subTest(zone=zone):
                with self.assertRaisesRegex(Invalid, "short \\(8.3\\) folder name .*write the folder's long name, or "
                                                     "choose a folder whose name has no ~ followed by a digit"):
                    config.validate_appcontrol({"developer_zone": zone}, "windows")
        for zone in ("C:\\Users\\owner\\src", "c:\\users\\OWNER\\src","D:\\dev", "C:\\Users\\owner\\src\\app",
                     "D:\\dev~x\\app"):
            with self.subTest(zone=zone):
                self.assertEqual({"developer_zone": zone},
                                 config.validate_appcontrol({"developer_zone": zone}, "windows"))

    @unittest.skipUnless(KEYGEN, "OpenSSH required")
    def test_appcontrol_report_flag_inherits_the_zone_rule(self):
        cfg, signers = self.signed_config()
        self.assertIn(b"developer zone", self.command("appcontrol-report", self.root, "--config", cfg, "--config-signers",
                                                      signers, "--developer-zone", "C:\\Users\\owner", success=False))

    def test_control_report_recomputes_from_the_plans_window_and_tip_read_only(self):
        from wardbook import windows_controls, wouldblock
        from wardbook.codec import canonical
        rule, hostile = windows_controls.ASR["wmi-subscription"], "C:\\Users\\example\\Downloads\\a\u202egpj.exe"
        self.ingest(("defender", "1122", {"rule_id": rule, "image": hostile}),
                    ("defender", "1122", {"rule_id": rule, "image": "C:\\Users\\example\\Downloads\\other.exe"}))
        entry = {"source": "control-helper", "action": "apply_configured", "occurred": "2026-11-15T00:00:00Z",
                 "fields": {"item": "asr-wmi-subscription"}}
        report = wouldblock.build(self.root, "asr-wmi-subscription", "block", "audit", entry, "2026-11-30T00:00:00Z")
        plan = self.tmp / "plan.json"
        document = {"type": "wardbook-control-v1", "contract": {"control": "asr-wmi-subscription", "mode": "block"},
                    "would_block": report}
        plan.write_bytes(canonical(document) + b"\n")
        journal.append(self.root, [{"key": "2" * 64, "class": "protection", "action": "asr_audited", "source": "defender",
                                    "record": "9", "occurred": "2026-11-20T10:00:00.000000Z",
                                    "fields": {"rule_id": rule, "image": hostile}}])  # after the plan's journal tip
        before = sorted(p.name for p in self.root.iterdir())
        shown = self.command("control-report", plan, "--journal", self.root)
        self.assertEqual(wouldblock.shown_report(report), shown)  # the plan's window and tip, nothing after them
        self.assertEqual((2, "C:\\Users\\example\\Downloads\\a\\x{202e}gpj.exe"),
                         (shown["events"], shown["programs"][0]["image"]))
        result = subprocess.run([*wardbook_child(["control-report"]), "control-report", str(plan), "--journal",
                                 str(self.root), "--all"], cwd=BASE, capture_output=True, timeout=20)
        self.assertEqual(0, result.returncode, result.stderr)
        *programs, summary = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual({"complete": True, "programs": 2, "all_sha256": report["all_sha256"],
                          "statement": wouldblock.statement(report)}, summary)
        self.assertEqual(wouldblock.statement(report), shown["statement"])  # the status in words, exit 0 for any status
        self.assertEqual(shown["programs"], programs)
        if os.name == "nt":  # run elevated, it is refused in a Python that is not isolated, before anything is read
            code, out, err = self.in_process("control-report", plan, "--journal", self.root, admin=True)
            self.assertEqual((1, b""), (code, out))
            self.assertIn("control-report is running with administrator rights, but Python was not started in isolated", err)
        self.assertEqual(before, sorted(p.name for p in self.root.iterdir()))  # read-only
        plan.write_bytes(canonical({**document, "would_block": None}) + b"\n")
        self.assertIn(b"carries no would-block report",
                      self.command("control-report", plan, "--journal", self.root, success=False))

    def open_alerts(self):
        """Two Defender alerts (defender-off, defender-exclusion) and the evaluator's index."""
        self.ingest(("defender", "protection_state", {"state": "disabled", "component": "realtime"}),
                    ("defender", "config_changed", {"setting": "ExclusionPath", "exclusion": "yes"}))
        alerts.update(self.root, SimpleNamespace(alerts={"enabled": True}, delivery={}), components={})
        return {e["rule"] for e in alerts.read_index(self.root)["open"].values()}

    def in_process(self, *argv, admin):
        out = io.TextIOWrapper(io.BytesIO())
        import ctypes
        with patch.object(ctypes.windll.shell32, "IsUserAnAdmin", return_value=int(admin)), patch.object(sys, "stdout", out), \
                patch.object(sys, "stderr", io.StringIO()) as err:
            code = cli.main([*map(str, argv)])
        return code, out.buffer.getvalue(), err.getvalue()

    @unittest.skipUnless(os.name == "nt", "the administrator check is a Windows call")
    def test_alert_close_many(self):
        self.assertEqual({"defender-off", "defender-exclusion"}, self.open_alerts())
        before = self.command("verify", self.root)["events"]
        if not is_admin():  # a real, unelevated process is refused before anything is read
            self.assertIn(b"requires a Windows administrator",
                          self.command("alert-close-many", self.root, "--rule", "defender-off", success=False))
        code, _, err = self.in_process("alert-close-many", self.root, "--rule", "defender-off", admin=False)
        self.assertEqual((1, "wardbook: recording an owner disposition requires a Windows administrator\n"), (code, err))
        self.assertEqual(before, self.command("verify", self.root)["events"])  # refused: nothing appended
        result = subprocess.run([sys.executable, "-B", "-m", "wardbook", "alert-close-many", str(self.root)],
                                cwd=BASE, capture_output=True, timeout=CHILD_SECONDS)
        self.assertEqual(2, result.returncode)  # --rule is required: a typo cannot close everything
        self.assertIn(b"--rule", result.stderr)
        code, out, err = self.in_process("alert-close-many", self.root, "--rule", "defender-of", admin=True)
        self.assertEqual((1, "wardbook: unknown alert rule\n"), (code, err))
        code, out, _ = self.in_process("alert-close-many", self.root, "--rule", "defender-off", "--subject", "nomatch*",
                                       "--yes", admin=True)
        self.assertEqual((0, 0), (code, json.loads(out)["closed"]))
        code, out, _ = self.in_process("alert-close-many", self.root, "--rule", "defender-off", "--note", "checked",
                                       admin=True)  # without --yes: what would be closed, nothing recorded
        dry = json.loads(out)
        self.assertEqual((0, True, {"defender-off": 1}, ["defender-off"]),
                         (code, dry["dry_run"], dry["per_rule"], [s["rule"] for s in dry["subjects"]]))
        self.assertEqual(before, self.command("verify", self.root)["events"])
        code, out, _ = self.in_process("alert-close-many", self.root, "--rule", "defender-off", "--note", "checked",
                                       "--yes", admin=True)
        self.assertEqual((0, 1, 0), (code, json.loads(out)["closed"], json.loads(out)["remaining"]))
        closed = self.command("query", self.root, "alerts")
        record, = [r["evidence"]["fields"] for r in closed["records"] if r["evidence"]["action"] == "closed"]
        self.assertEqual(("checked", True, "defender-off", None, alerts.account()),
                         (record["note"], record["bulk"], record["rule"], record["pattern"], record["account"]))
        alerts.update(self.root, SimpleNamespace(alerts={"enabled": True}, delivery={}), components={})
        self.assertEqual({"defender-exclusion"}, {e["rule"] for e in alerts.read_index(self.root)["open"].values()})

    def members(self, *args):
        result = subprocess.run([sys.executable, "-B", "-m", "wardbook", "alert-members", str(self.root), *map(str, args)],
                                cwd=BASE, capture_output=True, timeout=CHILD_SECONDS)
        self.assertEqual(0, result.returncode, result.stderr)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_alert_members_lists_every_subject_of_a_flood_read_only(self):
        folder, parent = "C:\\Users\\owner\\AppData\\Local\\Temp\\x\\", "22222222-2222-2222-2222-222222222222"
        rows = [("sysmon", "1", {"image": f"{folder}t{i}.exe", "sha256": f"{0x100 + i:064x}", "parent_guid": parent})
                for i in range(14)]
        rows.insert(12, ("sysmon", "1", {"image": folder + "h.exe", "sha256": "e2" * 32, "parent_guid": parent}))
        self.ingest(*rows)
        alerts.update(self.root, SimpleNamespace(alerts={"enabled": True}, delivery={}), components={})
        flood, = [k for k, e in alerts.read_index(self.root)["open"].items()
                  if e["subject"].startswith("New unknown-program subjects")]
        before = self.command("verify", self.root)["events"]
        header, *subjects = self.members("--alert", flood[:32])  # no administrator needed: it only reads
        self.assertEqual((flood, "flood", 7, 7, 0), (header["alert"], header["kind"], header["subjects"],
                                                    header["listed"], header["not_listed"]))
        hidden, = [s for s in subjects if s["paths"] == [folder + "h.exe"]]
        self.assertEqual((["e2" * 32], [parent], "2026-11-29T10:00:00Z"),
                         (hidden["sha256"], hidden["parents"], hidden["first"]))
        header, *subjects = self.members("--alert", flood, "--limit", "2")
        self.assertEqual((2, 5, 2), (header["listed"], header["not_listed"], len(subjects)))
        self.assertEqual(before, self.command("verify", self.root)["events"])  # read-only
        self.assertIn(b"missing or ambiguous", self.command("alert-members", self.root, "--alert", "0" * 32,
                                                            success=False))
        self.assertIn(b"alert ID", self.command("alert-members", self.root, "--alert", "not-an-id", success=False))

    def test_outbound_report_still_runs(self):
        cfg = self.tmp / "unsigned.toml"
        shutil.copyfile(BASE / "wardbook.toml", cfg)
        self.command("outbound-report", self.root, "--config", cfg, "--config-signers", self.tmp / "absent", success=False)
