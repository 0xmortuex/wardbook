"""The summary of the control ledger: written by the elevated commands, read by the panel's service.

The ledger is administrators only, and so is nothing the service may read. The transactions are the harness's (signed
plans, provider calls replaced); the summary's folder is a temporary one. The access checks run as Windows PowerShell
over temporary files where a test says so, and nothing outside the temporary folder is read or changed.
"""
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from wardbook import control, journal, snapshot, windows_controls as win
from wardbook.codec import Invalid, canonical, parse, sha

from tests.test_controls import OPENSSH, TransactionHarness

REAL_FOLDER = control.summary_folder
REAL_PROTECTED = control.protected
REAL_READINGS = control.admin_readings
AT = "2026-12-01T10:00:00.000000Z"
TRUSTED = r"C:\Trusted"
DEFENDER = {"engine": "1.1", "platform": "4.18", "running_mode": "Normal", "real_time": True}


def reading(read=None, observation=None, failed=None, at=AT):
    """One reading of control.admin_readings."""
    return {"at": at, "read": {"failed": failed} if failed else {"value": read},
            "observation": {"value": observation if observation is not None else {"basis": "audit subsystem policy"}}}


@unittest.skipUnless(OPENSSH, "Windows OpenSSH required")
class SummaryWriter(TransactionHarness):
    def setUp(self):
        super().setUp()
        self.file = self.tmp / control.SUMMARY_FOLDER / control.SUMMARY_FILE

    def events(self):
        return journal.inspect(self.root, include_events=True).events

    def summary(self):
        return parse(self.file.read_bytes())

    def assertCurrent(self, readings=None):
        self.assertEqual({"type": control.SUMMARY_TYPE, "ledger_changed": str(self.root.stat().st_mtime_ns),
                          "history": parse(canonical(snapshot.ledger_history(self.events()))),
                          "readings": readings or {}}, self.summary())

    def admin_doubles(self):
        """win.read and win.observation as an administrator console gets them, for the controls only it may read."""
        def read(item, *subject):
            if item == "audit-process-termination":
                raise OSError(31, "A device attached to the system is not functioning")
            if item == win.TRUSTED_FOLDER:
                return {"folder": subject[0], "excluded": True}
            if item in win.AUDIT:
                return {"bits": 1}
            return dict(self.state)

        def observe(item):
            if item == "smb1-server-off":
                return {"smb1_server_enabled": False}
            return dict(DEFENDER) if win.defender_setting(item) else dict(self.OBSERVED)
        return (patch.object(control, "admin_readings", REAL_READINGS), patch.object(win, "read", read),
                patch.object(win, "observation", observe))

    def test_each_command_records_the_readings_only_an_administrator_can_make_and_a_failed_one_as_failed(self):
        path = self.plan()
        readers, read, observe = self.admin_doubles()
        with readers, read, observe:
            self.run_plan(path)
        readings = self.summary()["readings"]
        self.assertEqual(win.NEEDS_ADMIN - {win.TRUSTED_FOLDER}, set(readings))  # no folder in this configuration
        for item, value in readings.items():
            self.assertTrue(snapshot.admin_reading(value), item)
        self.assertEqual({"value": {"bits": 1}}, readings["audit-process-creation"]["read"])
        self.assertEqual({"failed": "OSError: [Errno 31] A device attached to the system is not functioning"},
                         readings["audit-process-termination"]["read"])
        self.assertEqual({"value": {"smb1_server_enabled": False}}, readings["smb1-server-off"]["observation"])
        self.assertCurrent(readings)

    def test_the_trusted_folder_is_read_where_the_command_knows_it_and_kept_with_its_time_where_not(self):
        self.cfg.defender["trusted_folder"] = TRUSTED
        path = self.plan()
        readers, read, observe = self.admin_doubles()
        with readers, read, observe:
            self.run_plan(path)
            kept = self.summary()["readings"][win.TRUSTED_FOLDER]
            self.assertEqual({"value": {"folder": TRUSTED, "excluded": True}}, kept["read"])
            self.assertEqual({"value": DEFENDER}, kept["observation"])
            time.sleep(0.01)
            self.observe_phase(path, "apply")  # control-observe of another control: no folder known
        readings = self.summary()["readings"]
        self.assertEqual(kept, readings[win.TRUSTED_FOLDER])
        self.assertLess(kept["at"], readings["audit-process-creation"]["at"])

    def test_apply_rollback_and_observe_each_leave_a_current_summary_and_no_other_file(self):
        path = self.plan()
        result = self.run_plan(path)
        self.assertNotIn("summary_warning", result)
        self.assertCurrent()
        self.assertEqual(1, self.summary()["history"][self.ITEM]["applied"]["restore_point"])
        self.run_plan(path, "control-rollback")
        self.assertCurrent()
        self.assertIsNone(self.summary()["history"][self.ITEM]["applied"])
        self.assertNotIn("summary_warning", self.observe_phase(path, "rollback"))
        self.assertCurrent()
        self.assertIs(True, self.summary()["history"][self.ITEM]["observation"]["matches"])
        self.assertEqual([self.file], list(self.file.parent.iterdir()))

    def observe_phase(self, path, phase):
        return control.report(SimpleNamespace(command="control-observe", plan=path, phase=phase,
                                              approve=sha(path.read_bytes()), signers=self.signers))

    def test_the_summary_is_written_under_the_transaction_lock(self):
        real, held = snapshot.write_atomic, []

        def write(*args):
            with self.assertRaisesRegex(Invalid, "busy"), journal.writer(self.root / "transaction-lock"):
                pass
            held.append(True)
            return real(*args)
        path = self.plan()
        with patch.object(snapshot, "write_atomic", write):
            self.run_plan(path)
            self.observe_phase(path, "apply")
        self.assertEqual([True, True], held)

    def test_a_refused_apply_still_leaves_a_summary_of_what_the_ledger_holds(self):
        path = self.plan()
        self.write.side_effect = lambda item, state: 0  # changes nothing: the read-back differs
        with self.assertRaisesRegex(Invalid, "configured readback differs"):
            self.run_plan(path)
        self.assertCurrent()
        self.assertIsNotNone(self.summary()["history"][self.ITEM]["unfinished"])

    def test_no_failure_of_the_summary_changes_an_outcome(self):
        faults = {"replace": (snapshot, "write_atomic", PermissionError(13, "in use")),
                  "folder": (control, "summary_folder", Invalid("untrusted file owner")),
                  "bug": (snapshot, "ledger_history", KeyError("x"))}
        for n, (name, (target, attribute, fault)) in enumerate(faults.items()):
            with self.subTest(fault=name):
                path = self.plan(f"{name}.json")
                before = self.file.read_bytes() if self.file.exists() else None
                with patch.object(target, attribute, side_effect=fault):
                    applied = self.run_plan(path)
                    back = self.run_plan(path, "control-rollback")
                self.assertEqual(("apply_configured", "rollback_configured"), (applied["status"], back["status"]))
                for result in (applied, back):
                    self.assertIn(type(fault).__name__, result["summary_warning"])
                self.assertEqual(["apply_intent", "apply_configured", "summary_write_error", "rollback_intent",
                                  "rollback_configured", "summary_write_error"], self.actions()[-6:])
                self.assertEqual(before, self.file.read_bytes() if self.file.exists() else None)
                self.assertEqual(2 * (n + 1), len(self.writes))
        # The failure's own entries are no transaction: the next apply is judged and summed up as ever.
        self.assertEqual("apply_configured", self.run_plan(self.plan("next.json"))["status"])
        self.assertCurrent()

    def test_a_failed_summary_never_hides_the_error_of_the_transaction(self):
        path = self.plan()
        self.write.side_effect = lambda item, state: 0
        with patch.object(control, "summary_folder", side_effect=OSError("no folder")), \
                self.assertRaisesRegex(Invalid, "configured readback differs"):
            self.run_plan(path)

    def test_the_folder_is_made_for_administrators_with_read_for_the_service_and_checked_every_time(self):
        self.provider_calls = []
        with patch.object(win, "powershell", self.provider_double):
            for _ in range(2):
                self.assertEqual(self.file.parent, REAL_FOLDER(self.root))
        create, *checks = self.provider_calls
        self.assertEqual({"path": str(self.file.parent), "reader": snapshot.SERVICE_SID}, create[1])
        self.assertIn("'ReadAndExecute'", create[0])
        self.assertIn("SetAccessRuleProtection($true,$false)", create[0])
        self.assertEqual([str(self.file.parent)] * 2, [params["path"] for _, params in checks])

    def test_the_lists_windows_builds_for_the_two_folders(self):
        """The creation script as Windows PowerShell runs it, its last line (the creation) replaced by the list."""
        create, asked = "[IO.DirectoryInfo]::new($p.path).Create($acl)", []
        with patch.object(win, "powershell", lambda script, params: asked.append((script, params))):
            control.make_folder(self.tmp / "ledger-like")
            control.make_folder(self.tmp / "summary-like", snapshot.SERVICE_SID)
        tree = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        for (script, params), expected in zip(asked, (tree, tree + f"(A;OICI;0x1200a9;;;{snapshot.SERVICE_SID})")):
            self.assertEqual(1, script.count(create))
            self.assertEqual("O:BA" + expected, win.powershell(script.replace(
                create, "$acl.GetSecurityDescriptorSddlForm('Owner,Access') | ConvertTo-Json -Compress"), params))

    def test_the_ledger_itself_gets_no_reader(self):
        self.real_ledger()
        self.run_plan(self.plan())
        (made,) = [params for script, params in self.provider_calls if ".Create($acl)" in script]
        self.assertIsNone(made["reader"])


class SummaryReader(unittest.TestCase):
    READINGS = {"audit-process-creation": reading({"bits": 1}),
                "smb1-server-off": reading(failed="Invalid: Windows provider rejected the operation")}

    HISTORY = {"rdp-off": {"applied": {"target": {"value": 1}, "at": "2026-01-01T00:00:00Z", "restore_point": 4,
                                       "skipped": None, "would_block": None},
                           "rollback_tested": None, "observation": None, "unfinished": None}}

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.root = self.tmp / "WardbookControlLedger"
        self.file = self.tmp / control.SUMMARY_FOLDER / control.SUMMARY_FILE
        self.checked = []
        for name, value in (("ledger_path", lambda: self.root), ("protected", self.protected),
                            ("ledger", self.refused)):
            patcher = patch.object(control, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def refused(self, *args, **kw):
        raise AssertionError("the service has no rights to the ledger")

    def protected(self, path, tree=False):
        self.assertFalse(Path(path).is_relative_to(self.root), "the service cannot read the ledger's access list")
        self.checked.append(Path(path))

    def put(self, **changed):
        self.root.mkdir(exist_ok=True)
        self.file.parent.mkdir(exist_ok=True)
        self.file.write_bytes(canonical({"type": control.SUMMARY_TYPE, "history": self.HISTORY,
                                         "readings": self.READINGS,
                                         "ledger_changed": str(self.root.stat().st_mtime_ns), **changed}))

    def assertVoid(self, reason):
        with self.assertRaisesRegex(snapshot.Void, reason) as caught:
            snapshot.control_history()
        self.assertLessEqual(len("Void: " + str(caught.exception)), 200)  # snapshot.why keeps all of it

    def test_a_current_summary_is_read_after_the_check_of_its_folder_and_itself(self):
        self.put()
        with patch.object(journal, "inspect", self.refused):
            self.assertEqual((self.HISTORY, self.READINGS), snapshot.control_history())
        self.assertEqual([self.file.parent, self.file], self.checked)

    def test_no_ledger_is_none_and_a_ledger_without_a_summary_is_missing(self):
        self.assertIsNone(snapshot.control_history())
        self.root.mkdir()
        self.assertVoid("is missing; the next control-apply")
        self.file.parent.mkdir()
        self.assertVoid("is missing")

    def test_any_later_change_of_the_ledger_makes_the_summary_stale(self):
        self.put()
        time.sleep(0.05)
        (self.root / "000000000009.seg").write_bytes(b"x")
        self.assertVoid("is older than the ledger")

    def test_a_stale_summary_gives_no_reading_by_an_administrator_either(self):
        self.put()
        time.sleep(0.05)
        (self.root / "000000000009.seg").write_bytes(b"x")
        clock = lambda: 1000.0
        rows = snapshot.Controls(snapshot.control_history, lambda *a: {"bits": 0}, lambda c: {}, clock)
        with self.assertRaisesRegex(snapshot.Void, "is older than the ledger"):
            rows()

    def test_a_ledger_append_during_the_read_makes_the_summary_stale(self):
        self.put()
        checked = self.protected

        def append_meanwhile(path, tree=False):  # a control command appends after the first look at the ledger
            checked(path, tree)
            time.sleep(0.05)
            (self.root / "000000000010.seg").write_bytes(b"x")
        with patch.object(control, "protected", append_meanwhile):
            self.assertVoid("changed while its summary was read")

    def test_a_summary_in_another_form_is_not_read(self):
        row = self.HISTORY["rdp-off"]
        good = reading({"bits": 1})
        for changed in ({"type": "wardbook-control-summary-v1"}, {"type": "wardbook-control-summary-v3"}, {"more": 1},
                        {"history": []}, {"history": {"rdp-off": 1}},
                        {"history": {"rdp-off": {**row, "applied": {}}}}, {"history": {"rdp-off": {**row, "applied": 1}}},
                        {"readings": []}, {"readings": {"rdp-off": good}}, {"readings": {"audit-process-creation": 1}},
                        {"readings": {"audit-process-creation": {**good, "more": 1}}},
                        {"readings": {"audit-process-creation": {**good, "at": "yesterday"}}},
                        {"readings": {"audit-process-creation": {**good, "read": {"failed": 1}}}},
                        {"readings": {"audit-process-creation": {**good, "read": {"value": 1, "failed": "x"}}}},
                        {"readings": {"audit-process-creation": {**good, "observation": None}}}):
            with self.subTest(changed=changed):
                self.put(**changed)
                self.assertVoid("in a form this version does not read")
        for raw in (b"", b"{", b"[" * 5000, b" " * (control.SUMMARY_BYTES + 1)):
            with self.subTest(raw=raw[:4]):
                self.file.write_bytes(raw)
                self.assertVoid("in a form this version does not read")

    def test_a_folder_or_file_others_can_change_is_not_trusted(self):
        self.put()
        for refused in (self.file.parent, self.file):
            for thrown, words in control.NOT_ADMIN_ONLY.items():
                def protected(path, tree=False):
                    if path == refused:
                        raise Invalid("Windows provider rejected the operation: " + thrown)
                with self.subTest(refused=refused.name, thrown=thrown), patch.object(control, "protected", protected):
                    self.assertVoid("is not trusted: " + refused.name + ", or a folder above it, "
                                    + words.replace("(", r"\(").replace(")", r"\)"))

    def test_a_check_that_cannot_run_is_a_failed_read_not_a_verdict(self):
        self.put()
        with patch.object(control, "protected", side_effect=Invalid("provider busy")), \
                self.assertRaisesRegex(Invalid, "^provider busy$") as caught:
            snapshot.control_history()
        self.assertNotIsInstance(caught.exception, snapshot.Void)

    @unittest.skipUnless(sys.platform == "win32", "reads Windows access lists")
    def test_the_real_check_refuses_a_summary_an_ordinary_account_made(self):
        self.put()
        # The temporary folder belongs to this test's account, or inherits entries that let it write.
        with patch.object(control, "protected", REAL_PROTECTED):
            self.assertVoid("is not trusted")

    def test_a_void_reading_ends_the_earlier_one_and_a_failed_one_does_not(self):
        clock, answer = [1000.0], [None]

        def read():
            if isinstance(answer[0], Exception):
                raise answer[0]
            return "value"
        fact = snapshot.Fact("controls", read, 10, 10, 10000, lambda: clock[0])
        seen = []
        for answer[0] in (None, Invalid("provider busy"), snapshot.Void("stale")):
            fact.poll(force=True)
            fact.join(15)
            clock[0] += 1
            seen.append(fact.current(clock[0], "The rows")[0])
        self.assertEqual(["value", "value", None], seen)


class AdminReadings(unittest.TestCase):
    """snapshot.Controls with a summary that holds readings by an administrator: providers replaced by doubles."""
    NOW = 1765000000.0
    REFUSED = win.NeedsAdministrator("Win32_DeviceGuard needs administrator rights (access denied)")

    def rows(self, readings, read=None, observe=None, folder=TRUSTED):
        def own_read(control, subject=None):
            if control in win.AUDIT:
                raise win.NeedsAdministrator(win.AUDIT_NEEDS_ADMIN + " (Access is denied.)")
            if control == win.TRUSTED_FOLDER:
                return {"folder": subject, "excluded": "unknown", "reason": win.LIST_NEEDS_ADMIN}
            if control.startswith("asr-"):
                return {"action": None}
            if control in win.PREFERENCES:
                return {"value": 0, "stored": True}
            return {"value": win.REGISTRY[control][2], "missing_keys": 0}

        def own_observe(control):
            if control in {"smb1-server-off", "vbs-enable", "hvci-enable"}:
                raise self.REFUSED
            if control == "lsa-protection":
                return {"wininit_12_since_boot": True}
            return dict(DEFENDER) if control.startswith("asr-") or win.defender_setting(control) else {}
        controls = snapshot.Controls(lambda: ({}, readings), read or own_read, observe or own_observe,
                                     lambda: self.NOW, folder)
        return controls()["items"]

    def test_a_control_the_service_may_not_read_is_judged_from_the_administrator_reading_as_of_its_time(self):
        at = snapshot.moment(AT).timestamp()
        items = self.rows({"audit-process-creation": reading({"bits": 1}),
                           win.TRUSTED_FOLDER: reading({"folder": TRUSTED, "excluded": True}, DEFENDER),
                           "smb1-server-off": reading({"value": 0, "missing_keys": 0}, {"smb1_server_enabled": False}),
                           "vbs-enable": reading({"value": 1, "missing_keys": 0},
                                                 {"vbs_running": True, "memory_integrity_running": False})})
        for item, effective in (("audit-process-creation", "on"), (win.TRUSTED_FOLDER, "excluded"),
                                ("smb1-server-off", "on"), ("vbs-enable", "on")):
            with self.subTest(item=item):
                self.assertEqual(effective, items[item][0])
                self.assertEqual(at, items[item][1])
                self.assertIn("The reading by an administrator at 2026-12-01T10:00:00Z (the service may not read",
                              items[item][2])

    def test_without_a_reading_the_row_stays_unknown_and_names_the_command_that_records_one(self):
        items = self.rows({})
        for item in win.NEEDS_ADMIN:
            with self.subTest(item=item):
                effective, verified, note = items[item]
                self.assertEqual(("unknown", None), (effective, verified))
                self.assertIn("control-observe (or control-apply, control-rollback), run as administrator, records",
                              note)
        self.assertIn("refused: AuditQuerySystemPolicy needs administrator rights", items["audit-process-creation"][2])
        self.assertIn("Win32_DeviceGuard needs administrator rights", items["hvci-enable"][2])

    def test_a_failed_reading_by_an_administrator_is_shown_as_failed_never_as_a_state(self):
        items = self.rows({"audit-process-creation": reading(failed="OSError: [Errno 31] not functioning")})
        effective, verified, note = items["audit-process-creation"]
        self.assertEqual(("unknown", None), (effective, verified))
        self.assertIn("The reading by an administrator at 2026-12-01T10:00:00Z failed: OSError: [Errno 31] not "
                      "functioning", note)

    def test_a_reading_the_service_makes_itself_is_never_replaced(self):
        def read(control, subject=None):  # this service may read the audit policy and the exclusion list
            if control in win.AUDIT:
                return {"bits": 0}
            if control == win.TRUSTED_FOLDER:
                return {"folder": subject, "excluded": False}
            return {"value": win.REGISTRY[control][2], "missing_keys": 0} if control in win.REGISTRY else {"action": None}

        def observe(control):
            if control == "smb1-server-off":
                return {"smb1_server_enabled": True}
            if control in {"vbs-enable", "hvci-enable"}:  # a failure that is no refusal: the reading is not used
                raise Invalid("Windows provider rejected the operation or its state could not be read: busy")
            return dict(DEFENDER)
        items = self.rows({"audit-process-creation": reading({"bits": 1}),
                           win.TRUSTED_FOLDER: reading({"folder": TRUSTED, "excluded": True}, DEFENDER),
                           "smb1-server-off": reading({"value": 0, "missing_keys": 0}, {"smb1_server_enabled": False}),
                           "vbs-enable": reading({"value": 1, "missing_keys": 0},
                                                 {"vbs_running": True, "memory_integrity_running": False})},
                          read, observe)
        self.assertEqual(("off", self.NOW, None), items["audit-process-creation"])
        self.assertEqual(("not_excluded", self.NOW, None), items[win.TRUSTED_FOLDER])
        self.assertEqual(("pending", self.NOW), items["smb1-server-off"][:2])
        self.assertEqual("unknown", items["vbs-enable"][0])
        self.assertIn("busy", items["vbs-enable"][2])
        self.assertNotIn("administrator", items["vbs-enable"][2])

    def test_a_reading_of_another_setting_or_folder_than_the_one_in_place_is_not_used(self):
        items = self.rows({win.TRUSTED_FOLDER: reading({"folder": r"C:\Other", "excluded": True}, DEFENDER),
                           "smb1-server-off": reading({"value": None, "missing_keys": 1},
                                                      {"smb1_server_enabled": True})})
        self.assertEqual(("unknown", None), items[win.TRUSTED_FOLDER][:2])
        self.assertIn("of another folder than the configured one", items[win.TRUSTED_FOLDER][2])
        self.assertEqual(("unknown", None), items["smb1-server-off"][:2])
        self.assertIn("found another setting than the one in place now", items["smb1-server-off"][2])


class Refusals(unittest.TestCase):
    """What the service meets: a read Windows refuses for want of administrator rights is NeedsAdministrator."""

    def test_a_refused_cim_call_is_needs_administrator_and_any_other_failure_is_not(self):
        scripts = []

        def refused(script, params=None):
            scripts.append(script)
            raise Invalid("Windows provider rejected the operation or its state could not be read: "
                          + win.REFUSED_MARK + " At line:1 char:9")
        for item, what in (("smb1-server-off", "Get-SmbServerConfiguration"), ("hvci-enable", "Win32_DeviceGuard")):
            with self.subTest(item=item), patch.object(win, "powershell", refused), \
                    self.assertRaisesRegex(win.NeedsAdministrator, "^" + what + " needs administrator rights"):
                win.observation(item)
        for script in scripts:
            self.assertTrue(script.startswith("try{"))
            self.assertIn("catch{if($_.CategoryInfo.Category -eq 'PermissionDenied'){throw '" + win.REFUSED_MARK
                          + "'};throw}", script)
        busy = Invalid("Windows provider rejected the operation or its state could not be read: busy")
        with patch.object(win, "powershell", side_effect=busy), self.assertRaises(Invalid) as caught:
            win.observation("vbs-enable")
        self.assertIs(busy, caught.exception)

    @unittest.skipUnless(sys.platform == "win32", "Windows error texts")
    def test_a_refused_audit_query_is_needs_administrator_and_any_other_failure_is_not(self):
        api = MagicMock()
        api.AuditQuerySystemPolicy.return_value = 0
        for code, raised in ((1314, win.NeedsAdministrator), (5, win.NeedsAdministrator), (31, OSError)):
            with self.subTest(code=code), patch.object(win.ctypes, "WinDLL", return_value=api), \
                    patch.object(win.ctypes, "get_last_error", return_value=code), \
                    self.assertRaises(raised) as caught:
                win.audit_bits(win.AUDIT["audit-process-creation"][0])
            self.assertEqual(raised is win.NeedsAdministrator, isinstance(caught.exception, win.NeedsAdministrator))

    def test_the_exclusion_list_refused_to_a_non_administrator_says_so_in_the_shared_words(self):
        with patch.object(win, "policy_number", return_value=None), patch.object(win, "elevated", return_value=False):
            self.assertEqual({"folder": TRUSTED, "excluded": "unknown", "reason": win.LIST_NEEDS_ADMIN},
                             win.exclusion_read(TRUSTED))


if __name__ == "__main__":
    unittest.main()
