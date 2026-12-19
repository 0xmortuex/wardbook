"""Windows control helper: allowlisted operations, registry round trip and change/rollback transactions.

No test here writes to the real registry, audit policy or Defender. Registry writes go to an in-memory
stand-in for winreg, and the transaction tests replace the provider calls on wardbook.windows_controls.
"""
import dataclasses
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path, PureWindowsPath
import re
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from wardbook import config, control, journal, snapshot, windows_controls as win, wouldblock
from wardbook.codec import Invalid, canonical, parse, sha
from wardbook.events import read_input

BASE = Path(__file__).resolve().parents[1]
WINDOWS = sys.platform == "win32"
LLMNR = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
TARGET = "ab" * 32
REAL_LEDGER = control.ledger
MANUAL = "so automatic rollback is refused; the signed plan's rollback_operation describes the manual steps"


class FakeRegistry:
    """Minimal winreg stand-in holding HKLM keys as {path: {value_name: (data, type)}}."""
    HKEY_LOCAL_MACHINE = "HKLM"
    KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY = 1, 2, 256
    REG_DWORD, REG_SZ = 4, 1

    def __init__(self, keys):
        self.keys = {k: dict(v) for k, v in keys.items()}

    class _Handle:
        def __init__(self, path):
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def OpenKey(self, hive, path, reserved, access):
        if path not in self.keys:
            raise FileNotFoundError(path)
        return self._Handle(path)

    def CreateKeyEx(self, hive, path, reserved, access):
        parts = path.split("\\")
        for i in range(1, len(parts) + 1):
            self.keys.setdefault("\\".join(parts[:i]), {})
        return self._Handle(path)

    def QueryValueEx(self, key, name):
        if name not in self.keys[key.path]:
            raise FileNotFoundError(name)
        return self.keys[key.path][name]

    def SetValueEx(self, key, name, reserved, typ, data):
        self.keys[key.path][name] = (data, typ)

    def DeleteValue(self, key, name):
        if name not in self.keys[key.path]:
            raise FileNotFoundError(name)
        del self.keys[key.path][name]

    def QueryInfoKey(self, key):
        children = [k for k in self.keys if k.startswith(key.path + "\\") and "\\" not in k[len(key.path) + 1:]]
        return (len(children), len(self.keys[key.path]), 0)

    def DeleteKeyEx(self, hive, path, access):
        if path not in self.keys:
            raise FileNotFoundError(path)
        del self.keys[path]

    def FlushKey(self, key):
        pass


def parents(path):
    parts = path.split("\\")
    return {"\\".join(parts[:i]): {} for i in range(1, len(parts) + 1)}


class CatalogAndPolicyTest(unittest.TestCase):
    def test_catalog_lists_every_control_with_its_modes(self):
        entries = win.catalog()
        self.assertEqual(len(win.REGISTRY) + len(win.AUDIT) + len(win.ASR), len(entries))
        self.assertEqual(33, len(entries))
        for name in list(win.REGISTRY) + list(win.AUDIT):
            self.assertEqual(["harden"], entries[name]["modes"])
        for name in win.ASR:  # Microsoft gives two rules no warn mode
            self.assertEqual(["audit", "block"] if name in win.ASR_NO_WARN else ["audit", "warn", "block"],
                             entries["asr-" + name]["modes"])
        self.assertEqual({"lsass", "office-injection"}, win.ASR_NO_WARN)
        smb = entries["smb1-server-off"]
        self.assertEqual(["harden"], smb["modes"])
        self.assertEqual(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1", smb["target"])
        self.assertEqual("reboot", smb["activation"])
        self.assertIn("legacy share clients", smb["effect"])

    def test_registry_target_and_refusals(self):
        self.assertEqual({"value": 0, "missing_keys": 0},
                         win.desired("llmnr-off", "harden", {"value": None, "missing_keys": 1}))
        with self.assertRaises(Invalid):
            win.desired("lsa-protection", "harden", {"value": 1, "missing_keys": 0})
        for credential_prompt in (1, 3):
            with self.assertRaises(Invalid):
                win.desired("uac-admin-consent", "harden", {"value": credential_prompt, "missing_keys": 0})
        self.assertEqual(2, win.desired("uac-admin-consent", "harden", {"value": 5, "missing_keys": 0})["value"])

    def test_firmware_locked_virtualization_is_refused(self):
        locked = lambda path, name: {"value": 1 if path == win.DG else None, "missing_keys": 0}
        with patch.object(win, "reg_read", locked):
            for item in ("vbs-enable", "hvci-enable"):
                with self.assertRaises(Invalid):
                    win.desired(item, "harden", {"value": 0, "missing_keys": 0})
        unlocked = lambda path, name: {"value": 1 if name == "EnableVirtualizationBasedSecurity" else None, "missing_keys": 0}
        with patch.object(win, "reg_read", unlocked), \
                patch.object(win, "observation", side_effect=AssertionError("Windows is not asked")):
            self.assertEqual(1, win.desired("hvci-enable", "harden", {"value": 0, "missing_keys": 0})["value"])

    def test_audit_bits_are_added_never_removed(self):
        self.assertEqual({"bits": 3}, win.desired("audit-process-creation", "harden", {"bits": 2}))
        self.assertEqual({"bits": 3}, win.desired("audit-filtering-connections", "harden", {"bits": 0}))
        self.assertEqual({"bits": 1}, win.desired("audit-process-termination", "harden", {"bits": 0}))

    def test_asr_audit_comes_before_block_and_never_weakens_enforcement(self):
        self.assertEqual({"action": 2}, win.desired("asr-lsass", "audit", {"action": 0}))
        self.assertEqual({"action": 2}, win.desired("asr-drivers", "audit", {"action": None}))
        with self.assertRaisesRegex(Invalid, "^absent LSASS rule can inherit block protection.*Add-MpPreference.*new plan"):
            win.desired("asr-lsass", "audit", {"action": None})
        for absent in (None, 0):
            with self.assertRaises(Invalid):
                win.desired("asr-lsass", "block", {"action": absent})
        self.assertEqual({"action": 1}, win.desired("asr-lsass", "block", {"action": 2}))
        for enforcing in (1, 6):
            with self.assertRaises(Invalid):
                win.desired("asr-lsass", "audit", {"action": enforcing})
        with self.assertRaises(Invalid):
            win.desired("asr-lsass", "audit", {"action": 5})

    def test_operations_are_fully_described(self):
        self.assertEqual({"api": "HKLM 64-bit DWORD", "key": LLMNR, "name": "EnableMulticast", "value": 0, "missing_keys": 0},
                         win.operation("llmnr-off", {"value": 0, "missing_keys": 0}))
        with patch.object(win, "system_dir", lambda: Path("S:/sys")):
            argv = win.operation("audit-filtering-connections", {"bits": 1})["argv"]
        self.assertEqual("auditpol.exe", Path(argv[0]).name)
        self.assertEqual(["/set", "/subcategory:{0cce9226-69ae-11d9-bed3-505054503030}", "/success:enable", "/failure:disable"], argv[1:])
        guid = win.ASR["lsass"]
        self.assertEqual("Remove-MpPreference", win.operation("asr-lsass", {"action": None})["cmdlet"])
        added = win.operation("asr-lsass", {"action": 2})
        self.assertEqual(("Add-MpPreference", guid, 2), (added["cmdlet"], added["AttackSurfaceReductionRules_Ids"],
                                                         added["AttackSurfaceReductionRules_Actions"]))
        # A warn rollback writes 6 back, a block rollback writes the warn 6 back: both are Add-MpPreference writes.
        for action in (6, 2):
            op = win.operation("asr-drivers", {"action": action})
            self.assertEqual(("Add-MpPreference", win.ASR["drivers"], action),
                             (op["cmdlet"], op["AttackSurfaceReductionRules_Ids"], op["AttackSurfaceReductionRules_Actions"]))


class SmbAndAsrGuardTest(unittest.TestCase):
    SMB = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
    MACHINE = {"edition": "Professional", "build": 26100, "update": 7, "managed": False,
               "target_id": TARGET, "virtual_model": True}

    def cfg(self, item, mode="harden"):
        return config.Config("c" * 64, "windows", frozenset(), 1024, {}, {},
                             controls={"environment": "guest", "target_id": TARGET, "items": {item: mode}})

    def test_smb1_server_control_is_a_single_registry_dword_set_to_zero(self):
        self.assertEqual((self.SMB, "SMB1", 0), win.REGISTRY["smb1-server-off"][:3])
        self.assertEqual("reboot", win.REGISTRY["smb1-server-off"][4])
        for before in ({"value": None, "missing_keys": 0}, {"value": 1, "missing_keys": 0}, {"value": 0, "missing_keys": 0}):
            self.assertEqual({"value": 0, "missing_keys": 0}, win.desired("smb1-server-off", "harden", before))
        self.assertEqual({"api": "HKLM 64-bit DWORD", "key": self.SMB, "name": "SMB1", "value": 0, "missing_keys": 0},
                         win.operation("smb1-server-off", {"value": 0, "missing_keys": 0}))
        restore = win.operation("smb1-server-off", {"value": None, "missing_keys": 1})
        self.assertEqual((None, 1), (restore["value"], restore["missing_keys"]))

    def test_only_the_smb1_server_control_exists_not_client_or_feature_removal(self):
        self.assertEqual(["smb1-server-off"], [name for name in win.catalog() if "smb" in name])
        self.assertEqual(["harden"], win.catalog()["smb1-server-off"]["modes"])

    def test_smb1_readback_is_a_read_only_query_that_refuses_an_unknown_state(self):
        with patch.object(win, "powershell", return_value={"smb1_server_enabled": False}) as ps:
            self.assertEqual({"smb1_server_enabled": False}, win.observation("smb1-server-off"))
        script = ps.call_args.args[0]
        self.assertIn("Get-SmbServerConfiguration", script)
        self.assertIn("throw 'SMB server protocol state unavailable'", script)
        self.assertNotIn("Set-", script)
        self.assertNotIn("Disable-", script)

    def test_smb1_is_refused_on_a_managed_or_non_pro_target_like_every_control(self):
        cfg = self.cfg("smb1-server-off")
        with self.assertRaisesRegex(Invalid, "local policy management"):
            control.selection(None, cfg, {**self.MACHINE, "managed": True}, "smb1-server-off")
        with self.assertRaisesRegex(Invalid, "target differs"):
            control.selection(None, cfg, {**self.MACHINE, "edition": "Core"}, "smb1-server-off")
        with self.assertRaisesRegex(Invalid, "item not selected"):
            control.selection(None, cfg, self.MACHINE, "rdp-off")
        self.assertEqual("harden", control.selection(None, cfg, self.MACHINE, "smb1-server-off"))

    def test_asr_read_refuses_a_rule_owned_by_local_policy(self):
        with patch.object(win, "powershell", return_value={"action": 2}) as ps:
            self.assertEqual({"action": 2}, win.read("asr-lsass"))
        script, params = ps.call_args.args
        self.assertEqual({"guid": win.ASR["lsass"]}, params)
        self.assertIn(r"HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules", script)
        self.assertIn("GetValueNames() -contains $p.guid", script)
        self.assertIn("throw 'the ASR rule has a managed policy value'", script)
        self.assertIn("throw 'inconsistent ASR collection'", script)
        self.assertLess(script.index("managed policy value"), script.index("Get-MpPreference"))  # ownership is checked first
        refusal = Invalid("Windows provider rejected the operation or its state could not be read: "
                          "the ASR rule has a managed policy value")
        with patch.object(win, "powershell", side_effect=refusal), self.assertRaisesRegex(Invalid, "managed policy value"):
            win.read("asr-lsass")

    def preview(self, before, mode="audit", item="asr-lsass"):
        with tempfile.TemporaryDirectory() as temp:
            active = {"engine": "1", "platform": "1", "running_mode": "Normal", "real_time": True}
            output = Path(temp) / "plan.json"
            # Planned as from an unelevated console (see TransactionHarness.PLAN_ELEVATED): an elevated test process
            # would otherwise run the real code check, through the fake system folder above.
            with (patch.object(win, "machine", lambda: dict(self.MACHINE)), patch.object(win, "read", lambda i: dict(before)),
                  patch.object(win, "observation", lambda i: dict(active)), patch.object(win, "system_dir", lambda: Path("S:/sys")),
                  patch.object(control, "elevated", lambda: False)):
                return control.preview(SimpleNamespace(item=item, output=output, evidence=None, signers=None),
                                       self.cfg(item, mode))

    def test_absent_lsass_rule_is_refused_for_audit_because_it_can_inherit_block(self):
        with self.assertRaisesRegex(Invalid, "absent LSASS rule can inherit block protection"):
            self.preview({"action": None})

    def test_lsass_guard_applies_only_to_an_absent_lsass_rule_in_audit_mode(self):
        plan = self.preview({"action": 0})  # an explicit disabled rule is a visible state, not an inherited default
        self.assertEqual({"action": 2}, plan["contract"]["after"])
        with self.assertRaisesRegex(Invalid, "prior audit deployment"):
            self.preview({"action": None}, mode="block")  # block still needs an audit first
        other = self.preview({"action": None}, item="asr-drivers")
        self.assertEqual({"action": 2}, other["contract"]["after"])
        self.assertTrue(other["change_needed"])

    def test_enforcing_lsass_rule_is_never_downgraded_to_audit(self):
        for enforcing in (1, 6):
            with self.subTest(action=enforcing), self.assertRaisesRegex(Invalid, "existing enforcement takes precedence"):
                self.preview({"action": enforcing})


class AsrWarnUnitTest(unittest.TestCase):
    """The warn mode: offered for every rule but lsass and office-injection, ordered after audit, and its ledger row
    read as 6 (an audit's as 2). No real Windows read: the pieces are called directly."""

    def entry(self, action, target=None, readback=None, record="r1"):
        fields = {"item": "asr-drivers"}
        if target is not None:
            fields["target"] = target
        if readback is not None:
            fields["readback"] = readback
        return {"source": "control-helper", "record": record, "action": action, "fields": fields}

    def test_warn_is_offered_everywhere_but_for_the_two_rules_without_it(self):
        for rule in win.ASR:
            expected = ("audit", "block") if rule in win.ASR_NO_WARN else ("audit", "warn", "block")
            self.assertEqual(expected, win.control_modes("asr-" + rule))
            self.assertEqual(list(expected), win.catalog()["asr-" + rule]["modes"])
        self.assertEqual({"lsass", "office-injection"}, win.ASR_NO_WARN)

    def test_asr_order_names_the_weaker_modes_and_prerequisite_follows_them(self):
        self.assertEqual({"warn": ("audit",), "block": ("audit", "warn")}, win.ASR_ORDER)
        self.assertEqual(("audit",), win.weaker_modes("asr-drivers", "warn"))
        self.assertEqual(("audit", "warn"), win.weaker_modes("asr-drivers", "block"))
        self.assertEqual(("audit",), win.weaker_modes("asr-lsass", "block"))  # no warn mode to name
        self.assertEqual((), win.weaker_modes("asr-drivers", "audit"))
        for mode, needed in (("audit", True), ("warn", True), ("block", False)):
            self.assertIs(needed, win.prerequisite("asr-drivers", mode))

    def test_prior_apply_reads_2_as_audit_and_6_as_warn_and_either_serves_a_block(self):
        audit = self.entry("apply_configured", readback={"action": 2})
        warn = self.entry("apply_confirmed", readback={"action": 6}, record="r2")
        self.assertTrue(win.prior_apply("asr-drivers", "warn", [audit]))
        self.assertTrue(win.prior_apply("asr-drivers", "block", [audit]))
        self.assertTrue(win.prior_apply("asr-drivers", "block", [audit, warn]))
        self.assertTrue(win.prior_apply("asr-drivers", "block", [warn]))
        # A warn is no proof for a warn, a block's read-back none for anything, and the held mode is the one counted.
        self.assertFalse(win.prior_apply("asr-drivers", "warn", [warn]))
        self.assertFalse(win.prior_apply("asr-drivers", "block", [self.entry("apply_configured", readback={"action": 1})]))
        self.assertTrue(win.prior_apply("asr-drivers", "block", [audit, warn], "warn"))
        self.assertFalse(win.prior_apply("asr-drivers", "block", [audit], "warn"))
        self.assertFalse(win.prior_apply("asr-drivers", "block", [warn], "audit"))
        self.assertFalse(win.prior_apply("asr-lsass", "block", [{**warn, "fields": {**warn["fields"], "item": "asr-lsass"}}]))

    def test_a_warn_apply_that_was_rolled_back_cancels_it_and_what_came_before_it_for_a_block(self):
        rows = [self.entry("apply_intent", target={"action": 2}), self.entry("apply_configured", readback={"action": 2}),
                self.entry("apply_intent", target={"action": 6}, record="r2"),
                self.entry("apply_configured", readback={"action": 6}, record="r2")]
        self.assertTrue(win.prior_apply("asr-drivers", "block", rows, "warn"))
        rows.append(self.entry("rollback_intent", record="r2"))
        for held in (None, "audit", "warn"):  # the existing rule: nothing before the last rollback of a weaker apply
            with self.subTest(held=held):
                self.assertFalse(win.prior_apply("asr-drivers", "block", rows, held))
        # The warn's own proof is the audit, whose apply was not rolled back; a later audit confirmation serves a block.
        self.assertTrue(win.prior_apply("asr-drivers", "warn", rows))
        rows.append(self.entry("apply_confirmed", readback={"action": 2}, record="r3"))
        self.assertTrue(win.prior_apply("asr-drivers", "block", rows, "audit"))
        self.assertFalse(win.prior_apply("asr-drivers", "block", rows, "warn"))

    def test_the_actions_written_and_read_are_those_the_report_module_assumes(self):
        self.assertEqual({"audit": 2, "warn": 6, "block": 1}, win.ASR_ACTION)
        self.assertEqual(wouldblock.ASR_VALUE, {m: win.ASR_ACTION[m] for m in wouldblock.ASR_VALUE})
        self.assertEqual(wouldblock.ASR_WEAKER, win.ASR_ORDER)
        for mode, before in (("audit", None), ("warn", 2), ("block", 2), ("block", 6)):
            with self.subTest(mode=mode, before=before):
                after = win.desired("asr-drivers", mode, {"action": before})
                self.assertEqual({"action": win.ASR_ACTION[mode]}, after)
                if mode in wouldblock.ASR_VALUE:
                    self.assertTrue(control.holds_mode("asr-drivers", mode, after))
                    self.assertTrue(win.prior_apply("asr-drivers", "block", [self.entry("apply_configured", readback=after)],
                                                    mode))

    def test_warn_needs_the_audit_proof_and_block_the_proof_of_the_mode_the_rule_is_in(self):
        audit = [self.entry("apply_configured", readback={"action": 2})]
        warn = [self.entry("apply_configured", readback={"action": 6})]
        needs = "^ASR {} requires an apply of {} for this rule recorded in the control ledger by this tool and not rolled back$"
        self.assertEqual({"action": 6}, win.desired("asr-drivers", "warn", {"action": 6}))  # confirm-only
        self.assertEqual({"action": 6}, win.desired("asr-drivers", "warn", {"action": 6}, []))  # and it needs no proof
        self.assertEqual({"action": 6}, win.desired("asr-drivers", "warn", {"action": 2}))  # planning: no ledger read
        with self.assertRaisesRegex(Invalid, needs.format("warn", "audit")):
            win.desired("asr-drivers", "warn", {"action": 2}, [])
        with self.assertRaisesRegex(Invalid, needs.format("warn", "audit")):
            win.desired("asr-drivers", "warn", {"action": 2}, warn)
        self.assertEqual({"action": 6}, win.desired("asr-drivers", "warn", {"action": 2}, audit))
        for absent in (None, 0):
            with self.subTest(absent=absent), self.assertRaisesRegex(Invalid, "^ASR warn requires a prior audit deployment$"):
                win.desired("asr-drivers", "warn", {"action": absent})
            with self.subTest(absent=absent), self.assertRaisesRegex(Invalid, "^ASR block requires a prior audit deployment$"):
                win.desired("asr-drivers", "block", {"action": absent})
        self.assertEqual({"action": 1}, win.desired("asr-drivers", "block", {"action": 1}))  # nothing to change
        self.assertEqual({"action": 1}, win.desired("asr-drivers", "block", {"action": 1}, []))
        for current, held, proof, other in ((2, "audit", audit, warn), (6, "warn", warn, audit)):
            with self.subTest(current=current):
                self.assertEqual({"action": 1}, win.desired("asr-drivers", "block", {"action": current}))
                for ledger in ([], other):  # the other mode's apply is no proof of the mode the rule is in
                    with self.assertRaisesRegex(Invalid, needs.format("block", held)):
                        win.desired("asr-drivers", "block", {"action": current}, ledger)
                self.assertEqual({"action": 1}, win.desired("asr-drivers", "block", {"action": current}, proof))

    FOREIGN_WARN = ("this rule's stored action is 6 (warn), a mode this tool does not have for this rule (Microsoft gives "
                    "the rule no warn mode) and so never applied: it cannot prove a warn it did not set, a block plan "
                    "would have no apply to follow and no would-block report to carry, and what Windows does with a 6 on "
                    "this rule is not known to this tool. An administrator can set the rule's action explicitly with "
                    "Add-MpPreference: to audit (then apply this tool's audit plan, which confirms it, and plan block "
                    "from there) or to block; then create a new plan from that visible state")

    def test_a_block_over_a_warn_on_a_rule_without_a_warn_mode_is_refused_in_its_own_words_at_planning_too(self):
        """It was refused only at apply, for want of "an apply of warn for this rule", which these two rules can never
        have; planning let it through."""
        audit = [{**self.entry("apply_configured", readback={"action": 2}), "fields": {"item": item, "readback": {"action": 2}}}
                 for item in ("asr-lsass", "asr-office-injection")]
        for item in ("asr-lsass", "asr-office-injection"):
            for ledger in (None, [], audit):  # planning, and apply with and without this tool's audit in the ledger
                with self.subTest(item=item, ledger=ledger):
                    with self.assertRaises(Invalid) as caught:
                        win.desired(item, "block", {"action": 6}, ledger)
                    self.assertEqual(self.FOREIGN_WARN, str(caught.exception))
            # From audit, with this tool's audit apply, block is planned and applied as for every rule.
            self.assertEqual({"action": 1}, win.desired(item, "block", {"action": 2}))
            self.assertEqual({"action": 1}, win.desired(item, "block", {"action": 2}, audit))
            with self.assertRaisesRegex(Invalid, "^existing enforcement takes precedence over audit$"):
                win.desired(item, "audit", {"action": 6})
        self.assertNotIn("requires an apply of warn", self.FOREIGN_WARN)
        # A rule that has a warn mode is not touched by this: a 6 is its warn, and block follows the warn apply.
        self.assertEqual({"action": 1}, win.desired("asr-drivers", "block", {"action": 6}))

    def test_the_mode_a_rule_is_in_is_read_from_its_stored_action(self):
        for state, held in (({"action": 2}, "audit"), ({"action": 6}, "warn"), ({"action": 1}, None), ({"action": 0}, None),
                            ({"action": None}, None), ({"action": 5}, None), ({"action": "2"}, None), ({"action": 2.0}, None),
                            ({}, None), (None, None)):
            self.assertEqual(held, win.asr_held("asr-drivers", state), state)
        for control in ("mp-pua", "lsa-protection", "llmnr-off"):
            self.assertIsNone(win.asr_held(control, {"action": 2, "value": 2}))

    def test_audit_is_refused_over_enforcement_and_warn_over_block(self):
        for current in (1, 6):
            with self.subTest(current=current), self.assertRaisesRegex(
                    Invalid, "^existing enforcement takes precedence over audit$"):
                win.desired("asr-drivers", "audit", {"action": current})
        with self.assertRaisesRegex(Invalid, "^existing block enforcement takes precedence over warn$"):
            win.desired("asr-drivers", "warn", {"action": 1})
        # A mode the rule does not have is written by nothing, whatever let it through: no warn for the two rules.
        for item, mode, current in (("asr-lsass", "warn", 2), ("asr-office-injection", "warn", 6), ("asr-drivers", "harden", 2)):
            with self.subTest(item=item, mode=mode), self.assertRaisesRegex(Invalid, "^unsupported control or mode$"):
                win.desired(item, mode, {"action": current})

    def test_value_5_is_refused_with_its_reason_and_reads_as_absent_only_for_the_lsass_audit_refusal(self):
        reason = (r"^unsupported ASR mode 5 \(not configured\): Microsoft's ASR overview calls 5 functionally equivalent "
                  r"to disabled, while the Policy CSP page says \"the rule is enabled with default values\", so neither "
                  r"exact rollback nor the effective state is known$")
        for item, mode in (("asr-drivers", "audit"), ("asr-drivers", "warn"), ("asr-drivers", "block"), ("asr-lsass", "block")):
            with self.subTest(item=item, mode=mode), self.assertRaisesRegex(Invalid, reason):
                win.desired(item, mode, {"action": 5})
        # The LSASS audit refusal treats 5 like absent, in its own words.
        for absent in (None, 5):
            with self.subTest(absent=absent), self.assertRaisesRegex(
                    Invalid, "^absent LSASS rule can inherit block protection.*Add-MpPreference.*new plan"):
                win.desired("asr-lsass", "audit", {"action": absent})
        with self.assertRaisesRegex(Invalid, "^unsupported ASR mode$"):
            win.desired("asr-drivers", "audit", {"action": 7})

    def test_cloud_membership_is_checked_only_for_the_three_cloud_rules(self):
        self.assertEqual({"untrusted-executables", "obfuscated-scripts", "ransomware"}, win.CLOUD_RULES)
        for good in (1, 2):
            win.check_cloud_membership("asr-untrusted-executables", {"cloud_membership": good})
        for bad in (0, 3, None):
            with self.subTest(bad=bad), self.assertRaisesRegex(
                    Invalid, r"^this ASR rule acts only with Microsoft cloud membership, and Defender reports "
                             r"MAPSReporting [^ ]+ \(not 1 or 2\); use a guest and a machine with membership, or "
                             r"choose another rule$"):
                win.check_cloud_membership("asr-obfuscated-scripts", {"cloud_membership": bad})
        win.check_cloud_membership("asr-drivers", {})  # takes no membership

    def test_notice_names_the_weaker_modes_the_prompt_and_the_membership(self):
        provider = {"tamper": True}
        block = win.notice("asr-drivers", "block", provider)
        self.assertIn("an apply of audit or warn for this rule by this tool, not since rolled back",
                      " ".join(block))
        self.assertNotIn("prompt", " ".join(block))
        warn = win.notice("asr-drivers", "warn", provider)
        self.assertIn("an apply of audit for this rule by this tool", " ".join(warn))
        self.assertIn("order enforced at apply: this warn plan applies only if the control ledger records an apply of "
                      "audit for this rule by this tool, not since rolled back; planning reads the ledger only for a "
                      "plan that carries a would-block report, and apply checks the order again", warn)
        prompt = ("Windows shows its own prompt only for rules that notify (ASR reference); unblocking needs "
                  "administrator approval on current platforms (file 03; row 11.3).")
        self.assertIn(prompt, warn)
        # A warn that only confirms the mode in place is asked for no order, and says none; the prompt still holds.
        confirmed = win.notice("asr-drivers", "warn", provider, confirm=True)
        self.assertNotIn("order enforced at apply", " ".join(confirmed))
        self.assertIn(prompt, confirmed)
        self.assertEqual("order enforced at apply: this block plan applies only if the control ledger records an apply "
                         "of audit for this rule by this tool, not since rolled back; planning reads the ledger only for "
                         "a plan that carries a would-block report, and apply checks the order again",
                         win.notice("asr-lsass", "block", provider)[0])  # a rule without warn names audit alone
        for rule in win.CLOUD_RULES:
            with self.subTest(rule=rule):
                self.assertIn("this rule acts only with Microsoft cloud membership (MAPSReporting 1 or 2), which the "
                              "guest and this PC must share; apply refuses when membership is not 1 or 2",
                              win.notice("asr-" + rule, "audit", provider))
        self.assertNotIn("cloud membership", " ".join(win.notice("asr-drivers", "audit", provider)))


class RestartControlsUnitTest(unittest.TestCase):
    """Memory integrity and LSA protection: what desired() refuses and what notice() says, over stand-ins for the
    registry read, the control's own read and the observation. No registry value and no event log is read."""
    @staticmethod
    def needs_vbs(found):
        """The refusal without proof of VBS: what was read (found: the value as the refusal words it), no cause."""
        return ("memory integrity runs inside virtualization-based security (VBS), and this tool found no proof of it. It "
                "read two things: the value EnableVirtualizationBasedSecurity under HKLM" + chr(92) + "SYSTEM" + chr(92)
                + "CurrentControlSet" + chr(92) + "Control" + chr(92) + "DeviceGuard, which is " + found + " and not 1, "
                "and whether VBS runs now, which Windows reports as no. VBS that is set somewhere else (a policy, or a "
                "switch in Windows Security) and has not started is not accepted as proof by this tool, and this tool has "
                "not looked for it. Apply the vbs-enable control, or, if VBS is set elsewhere, restart Windows and plan "
                "again once it runs")

    SECOND_ATTEMPT = (
        "second attempt: if Windows turned memory integrity off by itself after an earlier apply (control-observe then "
        "shows the value as no longer applied, or memory integrity as not running), or control-observe counted "
        "compatibility events (CodeIntegrity 3087), do not apply this plan before the driver that Windows names in those "
        "events is updated or removed. The safeguard that turned it off is not known to work a second time: Microsoft "
        "says it is available only while BootId is less than EnabledBootId + 3, and wardbook never sets EnabledBootId, "
        "so a second apply over the same driver can end in a Windows that does not start. This tool refuses an apply "
        "that would write when its own record of an earlier apply shows one of these after the restart: the value no "
        "longer applied, memory integrity not running while virtualization-based security ran, or such events counted; it "
        "then stays refused until the signed configuration names that record's transaction ([controls] "
        "memory_integrity_retry). A record in which virtualization-based security did not run either is not refused: "
        "judge that one yourself. Planning does not read the record, so this plan is written either way")
    # Transaction ids as control.preview writes them (str(uuid.uuid4())), and the time of an observation.
    T1, T2, T3 = ("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-9222-222222222222",
                  "33333333-3333-4333-a333-333333333333")
    WHEN = "2026-12-01T10:00:00.000000Z"
    GONE = "the value this tool had applied was no longer in place"
    NOT_RUNNING = "memory integrity was not running while virtualization-based security was"

    @staticmethod
    def recorded(tx, when, said):
        return ("control-observe for transaction " + tx + " recorded at " + when + ", after the restart that followed its "
                "apply, that " + said)

    @classmethod
    def retry_refused(cls, tx, when, said, named=None):
        """The refusal of a second apply over this tool's record; named: what the signed configuration names instead."""
        return ("this tool's own record speaks against applying memory integrity again: " + cls.recorded(tx, when, said)
                + ". This tool cannot tell why from that record. If Windows turned memory integrity off by itself, the "
                "safeguard that did it is not known to work a second time (Microsoft: it is available only while BootId is "
                "less than EnabledBootId + 3), and a second apply over the same driver can end in a Windows that does not "
                "start. First update or remove the driver that Windows names (events 3087 in Event Viewer > Applications and Service "
                "Logs > Microsoft > Windows > CodeIntegrity > Operational; the recovery card names the driver steps: it is "
                "the file RECOVERY-CARD.txt, which is in the folder deploy\\windows of the release folder and which the "
                "installer copies into the scripts folder of the installed code folder, %ProgramFiles%\\Wardbook\\scripts "
                "unless another code folder was chosen), or find the other "
                "cause; this tool cannot check that you did. Then record your decision in the signed configuration: in "
                'the table [controls] set memory_integrity_retry = "' + tx + '", sign the configuration and make a new '
                "plan. Nothing else lifts this refusal: not a rollback of that transaction, and no lapse of time"
                + ("" if named is None else ". The signed configuration names transaction " + named + " there, which does "
                   "not match: it is not the transaction of the newest such record (it is older, of another control, or "
                   "unknown to this record), so it lifts nothing"))

    @classmethod
    def retry_acknowledged(cls, tx, when, said):
        """What an apply answers and records when the signed configuration names the record's transaction."""
        return {"retry_acknowledged": {"transaction": tx, "observed": when, "statement": (
            "the signed configuration names transaction " + tx + " as acknowledged ([controls] memory_integrity_retry): "
            "this apply writes memory integrity again although " + cls.recorded(tx, when, said) + ". This tool has not "
            "checked that the cause was removed")}}

    K1, K2, K3 = "ab" * 32, "cd" * 32, "ef" * 32  # record keys as the journal writes them

    @classmethod
    def unreadable(cls, count, told, last, every, folder="WardbookControlLedger under Program Files", kept=0,
                   replaces=False):
        """The refusal of observations in a form this tool does not write. count: how many records refuse; told: how
        they are named (the first three and the last, when there are more than four); last: the key the line gets;
        every: how many unreadable records the ledger holds; kept: how many of them the signed configuration already
        passes over; replaces: the line is there with another key. No word of it tells the owner to take anything out
        of the ledger."""
        one = count == 1
        return ("the control ledger holds " + ("an observation" if one else str(count) + " observations") + " of memory "
                "integrity in a form this tool does not write, and this tool refuses to judge a second apply by a record "
                "it cannot read: " + told + ". The control ledger is " + folder + "; leave it as it is. The entry "
                "[controls] memory_integrity_retry does not lift this. The way out is your decision, recorded in the "
                "signed configuration, to pass " + ("that record" if one else "those records") + " over: in the table "
                '[controls] set memory_integrity_skip_through = "' + last + '"'
                + (" in place of the key that line names now" if replaces else "") + ", sign the configuration and make "
                "a new plan. That is the key of the last such observation. The line passes over every such observation "
                "that the ledger holds up to and including that record (" + str(every) + " now"
                + (", of which the signed configuration already passes over " + str(kept) if kept else "") + ") as if it "
                "were absent: what those records recorded is judged by no one. A record this tool can read is never "
                "passed over, and a record this tool cannot read that the ledger receives after that one still refuses")

    @staticmethod
    def through_idle(key):
        """What a refusal says of a memory_integrity_skip_through key that matches no unreadable record."""
        return ('. The signed configuration names the record key "' + key + '" as the last to be passed over ([controls] '
                "memory_integrity_skip_through), which matches no record this tool cannot read, so it lifts nothing: a "
                "record this tool can read is never passed over")

    @classmethod
    def skipped(cls, count, through):
        """What an apply answers and records when the signed configuration passed records over. count: how many."""
        one = count == 1
        return {"skipped_records": {"count": count, "through": through, "statement": (
            'the signed configuration names the record key "' + through + '" as the last to be passed over ([controls] '
            "memory_integrity_skip_through), which passes over every observation of memory integrity this tool cannot "
            "read that the control ledger holds up to and including that record: this apply was judged without "
            + ("an observation" if one else str(count) + " observations")
            + " of memory integrity in the control ledger that this tool cannot read. What "
            + ("that record" if one else "those records") + " recorded was judged by no one")}}

    @staticmethod
    def through_notice(key):
        return ('passed over: the signed configuration names the record key "' + key + '" as the last to be passed over '
                "([controls] memory_integrity_skip_through). That lifts this tool's refusal to judge a second apply only "
                "if it is the key of an observation of memory integrity in the control ledger that this tool cannot read, "
                "and then for that record and for every such observation the ledger holds before it; what those records "
                "recorded is then judged by no one, and this plan does not say how many they are. A key that matches no "
                "such record lifts nothing, a record this tool can read is never passed over, and such an observation "
                "that the ledger holds after that record still refuses")

    KEYLESS = ("an observation of memory integrity in a form this tool does not write has no record key as the journal "
               "writes one (64 lowercase hexadecimal digits). A control ledger cannot hold such a record: reading the "
               'ledger refuses it first, with "invalid or duplicate evidence key". No entry in the signed configuration '
               "lifts it")

    @staticmethod
    def retry_notice(tx):
        return ("acknowledged: the signed configuration names transaction " + tx + " as acknowledged ([controls] "
                "memory_integrity_retry). That lifts this tool's refusal of a second apply only if it is the transaction "
                "the refusal names, which is the one of the newest record that speaks against the apply; this tool has "
                "not checked that the driver Windows named was updated or removed")

    @classmethod
    def observed(cls, tx, matches=True, vbs=True, running=True, count=0, item="hvci-enable", action="apply_observation",
                 when=None, **fields):
        """A control ledger evidence row as control-observe writes one for memory integrity (the fields read here)."""
        return {"source": "control-helper", "action": action, "record": tx, "occurred": when or cls.WHEN, "fields": {
            "item": item, "matches": matches, "provider": {"vbs_running": vbs, "memory_integrity_running": running},
            "context": {"since": "2026-12-01T09:00:00.000000Z", "counts": {"3087": {"count": count, "at_least": False}}},
            **fields}}
    FOREIGN = ("LSASS already runs protected by a setting wardbook did not make (UEFI variable or Windows default); a "
               "wardbook plan would change nothing it could own or roll back. If RunAsPPL was changed since Windows last "
               "started (a wardbook rollback of this control that still waits for its restart does that), restart Windows "
               "and plan again")
    RESTART = ("restart: a change made by this plan takes effect at the next full start (Restart, not Shut down); "
               "control-observe records nothing until Windows has logged one")
    HVCI_PAGE = ("https://learn.microsoft.com/en-us/windows/security/hardware-security/"
                 "enable-virtualization-based-protection-of-code-integrity")
    OEM_PAGE = "https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement"
    LSA_PAGE = ("https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/"
                "configuring-additional-lsa-protection")
    # Where the owner finds the card, in words that are true with only the unpacked release and on an installed PC.
    CARD_WHERE = ("the file RECOVERY-CARD.txt, which is in the folder deploy\\windows of the release folder and which the "
                  "installer copies into the scripts folder of the installed code folder, %ProgramFiles%\\Wardbook\\scripts "
                  "unless another code folder was chosen")
    CARD_PLACE = "The recovery card is " + CARD_WHERE + ": print it before you apply this plan"
    OFF, ABSENT, ON = {"value": 0, "missing_keys": 0}, {"value": None, "missing_keys": 1}, {"value": 1, "missing_keys": 0}
    UNASKED = AssertionError("Windows is not asked")

    @staticmethod
    def registry(vbs=None, locked=None):
        """reg_read over two values only: the VBS value under DeviceGuard, and one key's firmware lock."""
        held = {(win.DG, "EnableVirtualizationBasedSecurity"): vbs, (locked, "Locked"): 1}
        return lambda path, name: {"value": held.get((path, name)), "missing_keys": 0}

    def test_memory_integrity_is_refused_unless_vbs_is_configured_or_runs(self):
        stopped = {"vbs_running": False, "memory_integrity_running": False}
        for before in (self.OFF, self.ABSENT):
            for vbs in (None, 0, 2):
                observe = MagicMock(return_value=dict(stopped))
                with self.subTest(before=before, vbs=vbs), patch.object(win, "reg_read", self.registry(vbs)), \
                        patch.object(win, "observation", observe):
                    with self.assertRaises(Invalid) as caught:
                        win.desired("hvci-enable", "harden", dict(before))
                    # The refusal says what was read, and names no cause it has not seen.
                    self.assertEqual(self.needs_vbs("absent" if vbs is None else str(vbs)), str(caught.exception))
                    observe.assert_called_once_with("hvci-enable")
                    # Not configured, but running (a Windows default, or a policy): the plan is made.
                    observe.return_value = {**stopped, "vbs_running": True}
                    self.assertEqual({"value": 1, "missing_keys": 0}, win.desired("hvci-enable", "harden", dict(before)))
            # Configured (what the vbs-enable control writes): the value is enough, and Windows is not asked.
            with self.subTest(before=before, vbs=1), patch.object(win, "reg_read", self.registry(1)), \
                    patch.object(win, "observation", side_effect=self.UNASKED):
                self.assertEqual({"value": 1, "missing_keys": 0}, win.desired("hvci-enable", "harden", dict(before)))
        said = self.needs_vbs("absent")
        self.assertIn("Apply the vbs-enable control, or, if VBS is set elsewhere, restart Windows", said)
        self.assertIn("is not accepted as proof by this tool, and this tool has not looked for it", said)
        for cause in ("is not configured", "was never", "because"):  # it read one value: it says so and no more
            self.assertNotIn(cause, said)

    def test_memory_integrity_that_is_already_on_and_the_vbs_control_are_not_asked_for_vbs(self):
        """Already on is answered as "already configured" by the transaction: nothing would be written, so nothing is
        required. The VBS control itself has no such prerequisite. The firmware lock is still refused first."""
        with patch.object(win, "reg_read", self.registry(None)), patch.object(win, "observation", side_effect=self.UNASKED):
            self.assertEqual(self.ON, win.desired("hvci-enable", "harden", dict(self.ON)))
            self.assertEqual(self.ON, win.desired("vbs-enable", "harden", dict(self.OFF)))
        for locked in (win.DG, win.HVCI):
            with patch.object(win, "reg_read", self.registry(None, locked)), \
                    patch.object(win, "observation", side_effect=self.UNASKED), \
                    self.assertRaisesRegex(Invalid, "^firmware-locked virtualization policy requires a separate recovery "
                                                    "workflow$"):
                win.desired("hvci-enable", "harden", dict(self.OFF))

    def test_a_vbs_state_that_cannot_be_read_is_raised_and_never_taken_as_running(self):
        for seen in (None, {}, {"memory_integrity_running": True}, {"vbs_running": 1}, {"vbs_running": "True"}, [True]):
            with self.subTest(seen=seen), patch.object(win, "reg_read", self.registry(0)), \
                    patch.object(win, "observation", return_value=seen), self.assertRaisesRegex(
                        Invalid, "^whether virtualization-based security runs could not be read; refusing to guess$"):
                win.desired("hvci-enable", "harden", dict(self.OFF))
        fault = Invalid("Windows provider rejected the operation or its state could not be read: no such class")
        with patch.object(win, "reg_read", self.registry(0)), patch.object(win, "observation", side_effect=fault), \
                self.assertRaises(Invalid) as caught:
            win.desired("hvci-enable", "harden", dict(self.OFF))
        self.assertIs(fault, caught.exception)

    def lsa(self, before, live, seen):
        """desired() for LSA protection over the value read now (live) and the observation made now (seen)."""
        read = MagicMock(return_value=dict(live)) if live is not None else MagicMock(side_effect=self.UNASKED)
        observe = (MagicMock(return_value=seen) if not isinstance(seen, Exception) else MagicMock(side_effect=seen))
        with patch.object(win, "read", read), patch.object(win, "observation", observe):
            try:
                return win.desired("lsa-protection", "harden", dict(before)), read, observe
            except Invalid as exc:
                return exc, read, observe

    def test_lsa_protection_is_refused_when_lsass_runs_protected_without_runasppl(self):
        target = {"value": 2, "missing_keys": 0}
        for before in (self.ABSENT, self.OFF):
            for live in (self.ABSENT, self.OFF):
                with self.subTest(before=before, live=live):
                    refused, read, observe = self.lsa(before, live, {"wininit_12_since_boot": True})
                    self.assertIsInstance(refused, Invalid)
                    self.assertEqual(self.FOREIGN, str(refused))
                    read.assert_called_once_with("lsa-protection")
                    observe.assert_called_once_with("lsa-protection")
                    # Not protected: the plan is made.
                    self.assertEqual(target, self.lsa(before, live, {"wininit_12_since_boot": False})[0])
        self.assertEqual(self.FOREIGN, win.LSA_FOREIGN)
        self.assertTrue(self.FOREIGN.startswith(
            "LSASS already runs protected by a setting wardbook did not make (UEFI variable or Windows default); a "
            "wardbook plan would change nothing it could own or roll back."))

    def test_lsa_protection_under_its_own_value_is_this_controls_state_and_is_not_refused(self):
        """desired() also runs at every apply. After this control's apply and its restart LSASS runs protected under
        RunAsPPL 2: the value read now is 2, so nothing is asked and the same plan is answered as applied."""
        target, own = {"value": 2, "missing_keys": 0}, {"value": 2, "missing_keys": 0}
        for before in (self.ABSENT, self.OFF):
            made, read, observe = self.lsa(before, own, self.UNASKED)
            self.assertEqual((target, 1, 0), (made, read.call_count, observe.call_count))
        # Planned over a value that is already 2: nothing is read at all.
        made, read, observe = self.lsa(own, None, self.UNASKED)
        self.assertEqual((target, 0, 0), (made, read.call_count, observe.call_count))
        # A value of 1 (with a UEFI variable) keeps its own refusal, before anything is read.
        refused, read, observe = self.lsa(self.ON, None, self.UNASKED)
        self.assertEqual(("existing firmware-lock configuration takes precedence", 0, 0),
                         (str(refused), read.call_count, observe.call_count))

    def test_an_lsa_state_that_cannot_be_read_is_raised_and_never_taken_as_unprotected(self):
        for seen in (None, {}, {"wininit_12_since_boot": 1}, {"wininit_12_since_boot": "False"}, [False]):
            with self.subTest(seen=seen):
                refused = self.lsa(self.ABSENT, self.ABSENT, seen)[0]
                self.assertIsInstance(refused, Invalid)
                self.assertEqual("whether LSASS runs protected could not be read; refusing to guess", str(refused))
        fault = Invalid("Windows provider rejected the operation or its state could not be read: the System log holds no "
                        "operating-system start event (Kernel-General 12)")
        self.assertIs(fault, self.lsa(self.ABSENT, self.ABSENT, fault)[0])

    def test_a_second_apply_of_memory_integrity_is_refused_by_each_of_three_records_alone(self):
        for said, row in (
                (self.GONE, self.observed(self.T1, matches=False, vbs=False, running=False)),
                (self.NOT_RUNNING, self.observed(self.T1, running=False)),
                ("1 compatibility event (CodeIntegrity 3087) was counted", self.observed(self.T1, count=1)),
                ("2 compatibility events (CodeIntegrity 3087) were counted", self.observed(self.T1, count=2)),
                (self.GONE + "; " + self.NOT_RUNNING + "; 3 compatibility events (CodeIntegrity 3087) were counted",
                 self.observed(self.T1, matches=False, running=False, count=3))):
            with self.subTest(said=said):
                with self.assertRaises(Invalid) as caught:
                    win.second_attempt("hvci-enable", [row], None)
                self.assertEqual(self.retry_refused(self.T1, self.WHEN, said), str(caught.exception))
        capped = self.observed(self.T1, context={"since": self.WHEN, "counts": {"3087": {"count": 10000, "at_least": True}}})
        with self.assertRaisesRegex(Invalid, "that at least 10000 compatibility events [(]CodeIntegrity 3087[)] were counted[.]"):
            win.second_attempt("hvci-enable", [capped], None)
        # Not refused: nothing recorded against it; VBS itself did not run, with the value in place (that record says
        # nothing about memory integrity or a driver); counts that could not be read, or a row from before there were
        # any; another control's observation; a rollback observation; and every other control, whatever the rows.
        unread = self.observed(self.T1, context=None, context_warning="the event counts of this start could not be read")
        older = self.observed(self.T1)
        del older["fields"]["context"]
        for rows in ([], [self.observed(self.T1)], [self.observed(self.T1, vbs=False, running=False)], [unread], [older],
                     [self.observed(self.T1, matches=False, item="lsa-protection")],
                     [self.observed(self.T1, matches=False, action="rollback_observation")]):
            with self.subTest(rows=rows):
                self.assertEqual({}, win.second_attempt("hvci-enable", rows, None))
        bad = [self.observed(self.T1, matches=False)]
        for control in ("vbs-enable", "lsa-protection", "asr-lsass", "llmnr-off"):
            self.assertEqual({}, win.second_attempt(control, bad, None))

    def test_only_the_newest_such_record_refuses_and_only_its_transaction_in_the_signed_configuration_lifts_it(self):
        later = "2026-12-03T10:00:00.000000Z"
        two = [self.observed(self.T1, matches=False), self.observed(self.T2, running=False, when=later)]
        for named in (None, self.T1, self.T3):  # no entry; the older record's, which is acknowledged no more; unknown
            with self.subTest(named=named):
                with self.assertRaises(Invalid) as caught:
                    win.second_attempt("hvci-enable", two, named)
                self.assertEqual(self.retry_refused(self.T2, later, self.NOT_RUNNING, named), str(caught.exception))
        self.assertEqual(self.retry_acknowledged(self.T2, later, self.NOT_RUNNING),
                         win.second_attempt("hvci-enable", two, self.T2))
        # A record that the configuration names stays acknowledged while no newer one speaks against the apply: the
        # good observation of the second attempt is not evidence against a third, and it lifts nothing by itself.
        then_good = [self.observed(self.T1, matches=False), self.observed(self.T2, when=later)]
        self.assertEqual(self.retry_acknowledged(self.T1, self.WHEN, self.GONE),
                         win.second_attempt("hvci-enable", then_good, self.T1))
        with self.assertRaises(Invalid) as caught:
            win.second_attempt("hvci-enable", then_good, None)
        self.assertEqual(self.retry_refused(self.T1, self.WHEN, self.GONE), str(caught.exception))
        # Neither does a rollback of that transaction, observed or not; nor an entry that names another control's.
        undone = [self.observed(self.T1, matches=False),
                  {"source": "control-helper", "action": "rollback_intent", "record": self.T1, "occurred": later,
                   "fields": {"item": "hvci-enable"}},
                  {"source": "control-helper", "action": "rollback_configured", "record": self.T1, "occurred": later,
                   "fields": {"item": "hvci-enable"}},
                  self.observed(self.T1, action="rollback_observation", when=later),
                  self.observed(self.T3, item="lsa-protection", when=later)]
        for named in (None, self.T3):
            with self.subTest(named=named):
                with self.assertRaises(Invalid) as caught:
                    win.second_attempt("hvci-enable", undone, named)
                self.assertEqual(self.retry_refused(self.T1, self.WHEN, self.GONE, named), str(caught.exception))

    def test_an_observation_in_a_form_this_tool_does_not_write_refuses_until_the_signed_configuration_names_its_key(self):
        def changed(**fields):
            row = {**self.observed(self.T1), "key": self.K1}
            row["fields"].update(fields)
            return row
        rows = [changed(matches=None), changed(matches=0), changed(provider=None),
                changed(provider={"vbs_running": True}), changed(provider={"vbs_running": 1, "memory_integrity_running": 0}),
                changed(context={"since": self.WHEN}), changed(context={"since": self.WHEN, "counts": {"3087": {"count": "2"}}}),
                changed(context={"since": self.WHEN, "counts": {"3087": {"count": True, "at_least": False}}}),
                changed(context={"since": self.WHEN, "counts": {"3087": {"count": -1, "at_least": False}}}),
                changed(context={"since": self.WHEN, "counts": [2]}), changed(context="none"),
                {**self.observed(self.T1), "key": self.K1, "record": None},
                {**self.observed(self.T1), "key": self.K1, "occurred": 5}]
        good, bad = {**self.observed(self.T2), "key": self.K2}, {**self.observed(self.T3, matches=False), "key": self.K3}
        for row in rows:
            with self.subTest(row=row):
                told = 'the record with the key "' + self.K1 + '"' + (
                    ' (it names the transaction id "' + self.T1 + '")' if isinstance(row.get("record"), str) else "")
                # A good row before it and a refusing row after it change nothing: the form is settled first, and the
                # entry for the readable record (the retry key) does not lift it.
                with self.assertRaises(Invalid) as caught:
                    win.second_attempt("hvci-enable", [good, row, bad], self.T3)
                self.assertEqual(self.unreadable(1, told, self.K1, 1), str(caught.exception))
                # Named in the signed configuration, it is passed over: the others are judged as if it were absent.
                with self.assertRaises(Invalid) as caught:
                    win.second_attempt("hvci-enable", [good, row, bad], None, None, self.K1)
                self.assertEqual(self.retry_refused(self.T3, self.WHEN, self.GONE), str(caught.exception))
                self.assertEqual({**self.skipped(1, self.K1), **self.retry_acknowledged(self.T3, self.WHEN, self.GONE)},
                                 win.second_attempt("hvci-enable", [good, row, bad], self.T3, None, self.K1))
                self.assertEqual(self.skipped(1, self.K1),
                                 win.second_attempt("hvci-enable", [good, row], None, None, self.K1))

    def test_the_refusal_of_unreadable_observations_names_each_record_and_the_one_line_that_passes_them_over(self):
        def foreign(key, **more):
            return {**self.observed(self.T1, matches="yes"), "key": key, **more}
        def bare(key):
            return 'the record with the key "' + key + '"'
        full = ('the record with the key "' + self.K1 + '" (it names the transaction id "' + self.T1
                + '" and the configuration hash "' + "c" * 64 + '")')
        lab = "D:" + chr(92) + "Lab" + chr(92) + "ledger"
        two = [foreign(self.K1, record=None), foreign(self.K2, record=None)]
        three = two + [foreign(self.K3, record=None)]
        for rows, through, folder, said in (
                # Written by hand into the ledger: key, transaction and configuration are there, the form is not.
                ([foreign(self.K1, config="c" * 64)], None, lab, self.unreadable(1, full, self.K1, 1, lab)),
                ([foreign(self.K1, record=None)], None, None, self.unreadable(1, bare(self.K1), self.K1, 1)),
                # Several at once (a later release that writes another form): one refusal, one line, the last key.
                (two, None, None, self.unreadable(2, bare(self.K1) + "; " + bare(self.K2), self.K2, 2)),
                # The first passed over already: the other still refuses, and the line gets its key in place of the
                # one that is there.
                (two, self.K1, None, self.unreadable(1, bare(self.K2), self.K2, 2, kept=1, replaces=True)),
                (three, self.K2, None, self.unreadable(1, bare(self.K3), self.K3, 3, kept=2, replaces=True)),
                # A key that matches no such record lifts nothing, and the refusal says so.
                ([foreign(self.K1, record=None)], self.K3, None,
                 self.unreadable(1, bare(self.K1), self.K1, 1, replaces=True) + self.through_idle(self.K3))):
            with self.subTest(said=said):
                with self.assertRaises(Invalid) as caught:
                    win.second_attempt("hvci-enable", rows, None, folder, through)
                self.assertEqual(said, str(caught.exception))
                # The ledger is left alone: no word of taking files out of it, which an earlier release named here.
                for word in ("out of the folder", "higher number", "numbered files", ".seg", "crude"):
                    self.assertNotIn(word, said)
                self.assertIn("; leave it as it is. The entry", said)
        # A row that came in through a signed receipt is not this tool's own record of this PC and is not judged at
        # all, whatever it says and whatever it lacks (it has no provider and no context): it cannot lock anything.
        for matches in (True, False):
            receipt = {"key": self.K1, "source": "control-receipt", "action": "apply_observation", "record": self.T1,
                       "class": "controls", "basis": "signed ledger export", "occurred": self.WHEN,
                       "fields": {"plan_sha256": "a" * 64, "item": "hvci-enable", "source_stream": self.T2,
                                  "source_sequence": "3", "receipt_sha256": "b" * 64, "matches": matches}}
            self.assertEqual({}, win.second_attempt("hvci-enable", [receipt], None))

    def test_the_skip_never_passes_over_a_record_this_tool_can_read(self):
        """The signed skip is for a record whose form is foreign. Naming the key of a well-formed record of a
        switch-off lifts nothing: only the retry entry answers that record, as before."""
        bad = {**self.observed(self.T1, matches=False), "key": self.K1}
        good = {**self.observed(self.T2), "key": self.K2}
        for through in (self.K1, self.K2):
            with self.subTest(through=through):
                with self.assertRaises(Invalid) as caught:
                    win.second_attempt("hvci-enable", [good, bad], None, None, through)
                self.assertEqual(self.retry_refused(self.T1, self.WHEN, self.GONE) + self.through_idle(through),
                                 str(caught.exception))
                with self.assertRaises(Invalid) as caught:  # nor with a retry entry for another transaction
                    win.second_attempt("hvci-enable", [good, bad], self.T3, None, through)
                self.assertEqual(self.retry_refused(self.T1, self.WHEN, self.GONE, self.T3) + self.through_idle(through),
                                 str(caught.exception))
                # The retry entry lifts it, and nothing is reported as passed over, because nothing was.
                self.assertEqual(self.retry_acknowledged(self.T1, self.WHEN, self.GONE),
                                 win.second_attempt("hvci-enable", [good, bad], self.T1, None, through))
        # With nothing to refuse, a key that names no unreadable record changes nothing.
        self.assertEqual({}, win.second_attempt("hvci-enable", [good], None, None, self.K1))
        # A readable record of a switch-off is judged wherever it stands: before the unreadable records that the key
        # passes over, between two of them, and after. "Up to and including that record" is about unreadable records.
        end = "12" * 32
        first, last = ({**self.observed(self.T3, matches="yes"), "key": key} for key in (self.K3, end))
        for rows in ([bad, first, last], [first, bad, last], [first, last, bad]):
            with self.subTest(rows=[row["key"] for row in rows]):
                with self.assertRaises(Invalid) as caught:
                    win.second_attempt("hvci-enable", rows, None, None, end)
                self.assertEqual(self.retry_refused(self.T1, self.WHEN, self.GONE), str(caught.exception))
                self.assertEqual({**self.skipped(2, end), **self.retry_acknowledged(self.T1, self.WHEN, self.GONE)},
                                 win.second_attempt("hvci-enable", rows, self.T1, None, end))
        self.assertEqual({}, win.second_attempt("lsa-protection", [first, bad], None, None, self.K3))

    def test_any_number_of_unreadable_observations_gets_one_key_that_passes_them_all_over(self):
        """A ledger has no limit on its records and a configuration has a size limit, so the way out is one key: the
        refusal names the key of the last unreadable record whatever their number, and tells a bounded part of them.
        Seventeen is the number at which an earlier form (a list of at most 16 keys) printed a line that the
        configuration refused."""
        def foreign(n):
            return {**self.observed(self.T1, matches="yes"), "key": format(n, "064x"), "record": None}
        def bare(n):
            return 'the record with the key "' + format(n, "064x") + '"'
        def key(n):
            return format(n, "064x")
        def refusal(rows, through=None):
            with self.assertRaises(Invalid) as caught:
                win.second_attempt("hvci-enable", rows, None, None, through)
            return str(caught.exception)
        rows = [foreign(n) for n in range(1, 18)]
        good = {**self.observed(self.T2), "key": "9" * 64}
        # Up to four refusing records are each told.
        self.assertEqual(self.unreadable(4, "; ".join(bare(n) for n in range(1, 5)), key(4), 4), refusal(rows[:4]))
        # Five and more: the first three and the last told, the rest counted.
        self.assertEqual(self.unreadable(5, "; ".join(bare(n) for n in (1, 2, 3)) + "; and 2 more, the last of them "
                                         + bare(5), key(5), 5), refusal(rows[:5]))
        told = "; ".join(bare(n) for n in (1, 2, 3)) + "; and 14 more, the last of them " + bare(17)
        self.assertEqual(self.unreadable(17, told, key(17), 17), refusal(rows))
        # The key passes over that record and every unreadable one before it, and no readable one.
        self.assertEqual(self.skipped(17, key(17)), win.second_attempt("hvci-enable", rows + [good], None, None, key(17)))
        bad = {**self.observed(self.T3, matches=False), "key": "8" * 64}
        self.assertEqual(self.retry_refused(self.T3, self.WHEN, self.GONE), refusal([bad] + rows, key(17)))
        self.assertEqual(self.retry_refused(self.T3, self.WHEN, self.GONE) + self.through_idle("8" * 64),
                         refusal([bad, good], "8" * 64))
        self.assertEqual({}, win.second_attempt("hvci-enable", [good], None, None, "9" * 64))
        # An unreadable record after the named one still refuses, and the line then gets that record's key.
        later = [foreign(n) for n in range(18, 22)]
        self.assertEqual(self.unreadable(4, "; ".join(bare(n) for n in range(18, 22)), key(21), 21, kept=17, replaces=True),
                         refusal(rows + [good] + later, key(17)))
        # A key in the middle passes over what is before it only.
        self.assertEqual(self.unreadable(2, bare(16) + "; " + bare(17), key(17), 17, kept=15, replaces=True),
                         refusal(rows, key(15)))
        # A key that is the key of no unreadable record lifts nothing, and the refusal says so: the key of a record
        # this tool can read, and a key the ledger does not hold.
        self.assertEqual(self.unreadable(1, bare(1), key(1), 1, replaces=True) + self.through_idle("9" * 64),
                         refusal(rows[:1] + [good], "9" * 64))
        self.assertEqual(self.unreadable(17, told, key(17), 17, replaces=True) + self.through_idle("7" * 64),
                         refusal(rows, "7" * 64))
        self.assertEqual({}, win.second_attempt("lsa-protection", rows, None, None, key(17)))

    def test_an_unreadable_observation_without_a_record_key_is_another_failure_and_no_entry_lifts_it(self):
        """A control ledger cannot hold such a record (the transaction test shows the journal storing none), so this
        is a direct caller's rows; it stays refused, with its own message."""
        for key in (None, "ab" * 31, "AB" * 32, self.K1 + "0", 5):
            row = self.observed(self.T1, matches="yes")
            if key is not None:
                row["key"] = key
            for retry, through in ((None, None), (self.T1, self.K1), (None, key if isinstance(key, str) else None)):
                with self.subTest(key=key, through=through):
                    with self.assertRaises(Invalid) as caught:
                        win.second_attempt("hvci-enable", [row, {**self.observed(self.T2, matches="no"), "key": self.K2}],
                                           retry, None, through)
                    self.assertEqual(self.KEYLESS, str(caught.exception))
        # A row this tool can read is judged with or without a key.
        self.assertEqual({}, win.second_attempt("hvci-enable", [self.observed(self.T1)], None))

    def test_a_plan_says_as_a_fact_which_records_the_signed_configuration_names_to_be_passed_over(self):
        base = win.notice("hvci-enable", "harden", {})
        self.assertEqual(base + [self.through_notice(self.K1)], win.notice("hvci-enable", "harden", {}, through=self.K1))
        self.assertEqual(base + [self.retry_notice(self.T1), self.through_notice(self.K2)],
                         win.notice("hvci-enable", "harden", {}, retry=self.T1, through=self.K2))
        self.assertEqual(base + [self.retry_notice(self.T1), self.through_notice(self.K2)],
                         win.notice("hvci-enable", "harden", {}, False, self.T1, self.K2))  # as control.py passes them
        # A plan that carries one of these lines was made after the configuration was signed: no line tells its
        # reader to make a new plan.
        for line in win.notice("hvci-enable", "harden", {}, retry=self.T1, through=self.K2):
            self.assertNotIn("new plan", line)
        # Read for memory integrity only.
        self.assertEqual(win.notice("lsa-protection", "harden", {}),
                         win.notice("lsa-protection", "harden", {}, through=self.K2))

    def test_a_plan_says_as_a_fact_which_transaction_the_signed_configuration_names_as_acknowledged(self):
        plain = win.notice("hvci-enable", "harden", {})
        self.assertEqual(plain + [self.retry_notice(self.T1)], win.notice("hvci-enable", "harden", {}, False, self.T1))
        self.assertEqual(plain, win.notice("hvci-enable", "harden", {}, False, None))
        for control in ("lsa-protection", "vbs-enable"):  # the entry is about memory integrity alone
            self.assertEqual(win.notice(control, "harden", {}), win.notice(control, "harden", {}, False, self.T1))

    def test_the_notices_of_memory_integrity_say_restart_drivers_self_disable_and_recovery(self):
        self.assertEqual([
            self.RESTART,
            "drivers: with memory integrity on, incompatible drivers fail to load; rarely Windows stops with a blue "
            "screen. Compatibility events are CodeIntegrity 3087 (" + self.OEM_PAGE + ")",
            "self-disable: if WasEnabledBy and EnabledBootId are set (wardbook never sets them; Microsoft says "
            "high-security systems should not), Windows may turn memory integrity off by itself after crashes during "
            "boot, and Microsoft says some versions of Windows turn it on again if the boot failures continue. A rollback "
            "then may find a value it did not write: if that is the value from before the apply, the "
            "rollback records it and writes nothing; if not, it stops with 'pre-state changed; automatic overwrite "
            "refused', records nothing, and control-observe has no rollback to observe. That is not a fault: do not retry "
            "the rollback; the signed plan's rollback_operation names the value from before the apply",
            self.SECOND_ATTEMPT,
            "recovery: memory integrity cannot be turned off from inside a Windows that does not start; the way back is "
            "then the Windows Recovery Environment step on Microsoft's page: set the memory integrity value to 0, then "
            "restart (" + self.HVCI_PAGE + "); it is on the recovery card, and this project has not run it. "
            + self.CARD_PLACE], win.notice("hvci-enable", "harden", {}))

    def test_the_notices_of_lsa_protection_say_restart_plug_ins_the_asr_rule_and_recovery(self):
        self.assertEqual([
            self.RESTART,
            "plug-ins: with LSA protection on, LSA plug-ins that are not signed by Microsoft stop loading (Microsoft "
            "names smart card drivers, cryptographic plug-ins and password filters); the would-block report of a plan "
            "that changes the setting lists the ones the journal recorded, and a report that lists none does not show "
            "that there are none (" + self.LSA_PAGE + ")",
            # True today: no place shows the two states together yet, so the line says where each one is.
            "ASR rule for LSASS: this plan does not change it (asr-lsass); it stays as it is. The rule and LSA protection "
            "are two controls, each with its own row among the controls in the panel; control-observe for this plan "
            "records LSA protection only",
            "recovery: this control writes RunAsPPL 2, which Microsoft documents as protection without a UEFI variable, "
            "and its rollback writes the value from before back; a UEFI variable from an earlier RunAsPPL 1 is not "
            "removed by any registry value: that needs Microsoft's opt-out tool, which the recovery card names, and "
            "this project has not run it. " + self.CARD_PLACE],
            win.notice("lsa-protection", "harden", {}))

    def test_only_these_two_controls_carry_the_restart_notices(self):
        self.assertEqual({"hvci-enable", "lsa-protection"}, set(win.RESTART_NOTICES))
        for name, entry in win.all_controls().items():
            if entry["activation"] == "reboot" and name not in win.RESTART_NOTICES:
                self.assertEqual([], win.notice(name, "harden", {}))
        said = " ".join(line for lines in win.RESTART_NOTICES.values() for line in lines)
        for word in ("is safe", "safely", "no risk", "harmless", "nothing to worry", "0 stopped", "none found"):
            self.assertNotIn(word, said)  # a notice says what can happen and what is not known, never that all is well

    def test_the_recovery_card_the_notices_name_is_in_the_repository_and_names_its_sources(self):
        """The card is plain text for a printer: ASCII, every address Microsoft's, the notices' pages among them, the
        one command Microsoft's own, and no path of anyone's PC."""
        card = (BASE / "deploy" / "windows" / "RECOVERY-CARD.txt").read_bytes().decode("ascii")
        self.assertEqual("deploy/windows/RECOVERY-CARD.txt", win.RECOVERY_CARD)
        # The notices name the card's place in words; no notice holds the repository-relative path.
        for control in ("hvci-enable", "lsa-protection"):
            lines = win.notice(control, "harden", {})
            self.assertTrue(lines[-1].endswith(self.CARD_PLACE), lines[-1])
            self.assertNotIn("deploy/windows", " ".join(lines))
        # Both places are true of this tree: the release path, and what the installer copies and where by default.
        self.assertEqual(self.CARD_WHERE, win.CARD_WHERE)
        installer = (BASE / "deploy" / "windows" / "Install-Wardbook.ps1").read_text(encoding="utf-8")
        self.assertIn("$DocFiles = @('RECOVERY-CARD.txt')", installer)
        self.assertIn("[string]$CodeRoot = [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), 'Wardbook'),", installer)
        self.assertIn("$ScriptsDir = [IO.Path]::Combine($CodeRoot, 'scripts')", installer)
        # A refusal names the card and where it is, and does not tell the owner to print it before applying.
        refused = self.retry_refused(self.T1, self.WHEN, self.GONE)  # compared with the real refusal in the tests above
        self.assertIn("the recovery card names the driver steps: it is " + self.CARD_WHERE + "), or find", refused)
        self.assertNotIn("print it", refused)
        # It is shipped: a release folder holds it at that place (MANIFEST.in; tests/test_packaging.py pins the list).
        self.assertIn("include " + win.RECOVERY_CARD, (BASE / "MANIFEST.in").read_text(encoding="utf-8").splitlines())
        self.assertNotIn("\t", card)
        addresses = re.findall(r"https?://\S+", card)
        self.assertEqual([], [a for a in addresses if not a.startswith(("https://learn.microsoft.com/en-us/",
                                                                         "https://www.microsoft.com/download/"))])
        for page in (self.HVCI_PAGE, self.OEM_PAGE, self.LSA_PAGE,
                     "https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/"
                     "windows-recovery-environment--windows-re--technical-reference",
                     "https://www.microsoft.com/download/details.aspx?id=40897"):
            self.assertIn(page + "\r\n", card)
        self.assertIn('\r\nreg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\'
                      'HypervisorEnforcedCodeIntegrity" /v "Enabled" /t REG_DWORD /d 0 /f\r\n', card)
        self.assertEqual(1, len(re.findall(r"(?m)^reg ", card)))  # Microsoft's command, and none of the card's own
        self.assertIn("UNTESTED. Every step in sections 4 and 5 is Microsoft's", card)
        self.assertIn("The wardbook project has run NONE\r\nof them", card)
        flat = " ".join(card.split())
        for said in ("The tool is NOT a way back for a PC that does not start.",
                     "The wardbook project will test exactly this step (Microsoft's step 3, from Windows RE, after a memory "
                     "integrity apply) in its test machine before it recommends either control on a real PC.",
                     '"In some versions of Windows, the auto-disable functionality is designed to revert if the boot '
                     'failures continue even after memory integrity was turned off, indicating that memory integrity was '
                     'not the root cause of the failures." [B]',
                     "do NOT apply memory integrity again before the driver that Windows names",
                     "If you have already updated or removed the driver: wardbook refuses the apply while its record still "
                     "shows the switch-off. The refusal prints the line to put under [controls] (memory_integrity_retry = "
                     '"<the transaction id the refusal names>"); sign the configuration and make a new plan.',
                     "If wardbook recorded after the earlier apply that neither virtualization-based security nor memory "
                     "integrity ran, it does not refuse a second apply: that earlier apply never ran memory integrity, so "
                     "judge the second one yourself."):
            self.assertIn(said, flat)
        self.assertIsNone(re.search(r"(?i)[a-z]:\\users\\|\\\\[a-z0-9]", card))  # no user folder, no network path
        self.assertEqual([], [line for line in card.split("\r\n")
                              if len(line) > 72 and "https://" not in line and not line.startswith("reg add ")])


class SignedSelectionTest(unittest.TestCase):
    def load(self, extra, profile="windows"):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        text = (BASE / "wardbook.toml").read_text(encoding="utf-8").replace('profile = "fixture"', f'profile = "{profile}"')
        path = Path(temp.name) / "wardbook.toml"
        path.write_text(text + "\n" + extra, encoding="utf-8")
        return config.load(path)

    def table(self, items='"llmnr-off" = "harden"', environment="guest", target=TARGET):
        return f'[controls]\nenvironment = "{environment}"\ntarget_id = "{target}"\n[controls.items]\n{items}\n'

    def test_selected_controls_are_loaded(self):
        cfg = self.load(self.table('"llmnr-off" = "harden"\n"asr-lsass" = "audit"'))
        self.assertEqual({"llmnr-off": "harden", "asr-lsass": "audit"}, cfg.controls["items"])
        self.assertEqual({}, self.load("").controls)

    def test_warn_is_selectable_but_not_for_the_two_rules_without_it(self):
        cfg = self.load(self.table('"asr-drivers" = "warn"\n"asr-lsass" = "block"'))
        self.assertEqual({"asr-drivers": "warn", "asr-lsass": "block"}, cfg.controls["items"])
        for rule in ("asr-lsass", "asr-office-injection"):
            with self.subTest(rule=rule), self.assertRaisesRegex(Invalid, "^unsupported control or mode$"):
                self.load(self.table('"' + rule + '" = "warn"'))

    def test_audit_days_is_optional_and_a_whole_number_from_7_to_90(self):
        def table(line):
            return ('[controls]\nenvironment = "guest"\ntarget_id = "' + TARGET + '"\n' + line
                    + '[controls.items]\n"llmnr-off" = "harden"\n')
        self.assertNotIn("audit_days", self.load(table("")).controls)
        self.assertEqual(14, control.audit_days(self.load(table(""))))  # absent means 14
        for days in (7, 30, 90):
            with self.subTest(days=days):
                self.assertEqual(days, control.audit_days(self.load(table(f"audit_days = {days}\n"))))
        for bad in ("6", "91", "0", "-14", "14.0", '"14"', "true", "[14]"):
            with self.subTest(bad=bad), self.assertRaisesRegex(
                    Invalid, r"^\[controls\] audit_days must be a whole number from 7 to 90$"):
                self.load(table(f"audit_days = {bad}\n"))
        # No other new key is taken, and the refusal names it.
        with self.assertRaisesRegex(Invalid, r'^invalid Windows control selection: \[controls\] does not take "audit_hours"$'):
            self.load(table("audit_hours = 14\n"))

    def test_memory_integrity_retry_is_optional_and_only_a_transaction_id_as_this_tool_writes_one(self):
        def table(line):
            return ('[controls]\nenvironment = "guest"\ntarget_id = "' + TARGET + '"\n' + line
                    + '[controls.items]\n"hvci-enable" = "harden"\n')
        # A signed configuration without the key loads as it did before there was one.
        self.assertEqual({"environment": "guest", "target_id": TARGET, "items": {"hvci-enable": "harden"}},
                         self.load(table("")).controls)
        tx = "0f8fad5b-d9cb-469f-a165-70867728950e"
        self.assertEqual(tx, self.load(table(f'memory_integrity_retry = "{tx}"\n')).controls["memory_integrity_retry"])
        self.assertEqual("memory_integrity_retry", win.RETRY_KEY)
        refusal = (r"^\[controls\] memory_integrity_retry must be the transaction id that a wardbook refusal named, in "
                   "quotes and as this tool writes it: 36 characters, lowercase hexadecimal digits in groups of 8, 4, 4, 4 "
                   "and 12 with hyphens between$")
        for bad in ('"' + tx.upper() + '"', '"' + tx.replace("-", "") + '"', '"{' + tx + '}"', '"' + tx + ' "', '""',
                    '"' + tx + '\\n"', '"0f8fad5b-d9cb-169f-a165-70867728950e"',  # the form of another kind of id
                    '"0f8fad5b-d9cb-469f-c165-70867728950e"', '"yes"', "true", "1", '["' + tx + '"]'):
            with self.subTest(bad=bad), self.assertRaisesRegex(Invalid, refusal):
                self.load(table("memory_integrity_retry = " + bad + "\n"))

    def test_the_list_of_an_earlier_form_is_refused_like_any_entry_the_table_does_not_take_and_by_name(self):
        """Only memory_integrity_skip_through is left. Nothing was released with the list
        memory_integrity_skip_record, so there is no migration: a configuration that still carries it is refused
        like any entry the table does not take, and the refusal names the entry, first, with the entry to use."""
        def table(line):
            return ('[controls]\nenvironment = "guest"\ntarget_id = "' + TARGET + '"\n' + line
                    + '[controls.items]\n"hvci-enable" = "harden"\n')
        self.assertEqual([], [name for name in ("SKIP_KEY", "SKIP_MAX") if hasattr(win, name)])
        key, old = "0f" * 32, "memory_integrity_skip_record"
        use = '"' + old + '" (use memory_integrity_skip_through)'
        for line, named in ((old + ' = ["' + key + '"]\n', use),
                            (old + ' = "' + key + '"\n', use),
                            ('memory_integrity_skip_through = "' + key + '"\n' + old + ' = ["' + key + '"]\n', use),
                            ("audit_hours = 14\n" + old + " = []\n", use + ', "audit_hours"'),
                            # A name is text from the file: it is shown as JSON writes it.
                            ('"odd\\nname" = 1\n', '"odd\\nname"')):
            with self.subTest(line=line):
                with self.assertRaises(Invalid) as caught:
                    self.load(table(line))
                self.assertEqual("invalid Windows control selection: [controls] does not take " + named,
                                 str(caught.exception))
        # A table without one of its three required entries is refused as before.
        with self.assertRaisesRegex(Invalid, "^invalid Windows control selection$"):
            self.load('[controls]\nenvironment = "guest"\ntarget_id = "' + TARGET + '"\n')

    def test_the_refusal_of_entries_the_table_does_not_take_stays_small_whatever_the_file_holds(self):
        """The configuration sets no limit on the length of a name or on the number of entries, only on its own
        size. The refusal names three entries at most, each cut to 64 characters, and counts the rest; one name of
        60,000 characters used to give a refusal of 60,062."""
        def refusal(line):
            with self.assertRaises(Invalid) as caught:
                self.load('[controls]\nenvironment = "guest"\ntarget_id = "' + TARGET + '"\n' + line
                          + '[controls.items]\n"hvci-enable" = "harden"\n')
            return str(caught.exception)
        start = "invalid Windows control selection: [controls] does not take "
        long = "k" * 60000
        self.assertEqual(start + '"' + "k" * 64 + '" (cut: 60000 characters)', refusal(long + " = 1\n"))
        # 64 characters are shown whole, 65 are cut.
        self.assertEqual(start + '"' + "a" * 64 + '"', refusal("a" * 64 + " = 1\n"))
        self.assertEqual(start + '"' + "a" * 64 + '" (cut: 65 characters)', refusal("a" * 65 + " = 1\n"))
        # Three are named, in order; the rest are counted.
        self.assertEqual(start + '"n0", "n1", "n2"', refusal("".join(f"n{i} = 1\n" for i in range(3))))
        self.assertEqual(start + '"n0", "n1", "n2" and 1 more', refusal("".join(f"n{i} = 1\n" for i in range(4))))
        many = "".join(f"n{i:04} = 1\n" for i in range(2000))
        self.assertEqual(start + '"n0000", "n0001", "n0002" and 1997 more', refusal(many))
        # The list of the earlier form is named first, wherever it sorts, with the entry to use.
        self.assertEqual(start + '"memory_integrity_skip_record" (use memory_integrity_skip_through), "n0000", "n0001" and 1998 more',
                         refusal(many + "memory_integrity_skip_record = []\n"))
        # A name of characters that JSON writes long (six for one) is still bounded.
        odd = refusal('"' + "\\u0001" * 3000 + '" = 1\n' + '"' + "\\u0002" * 3000 + '" = 1\n' + '"' + "\\u0003" * 3000 + '" = 1\nzz = 1\n')
        self.assertTrue(odd.endswith(" and 1 more"), odd[-40:])
        self.assertLess(len(odd), 1400)

    def test_memory_integrity_skip_through_is_optional_and_only_one_record_key(self):
        def table(line):
            return ('[controls]\nenvironment = "guest"\ntarget_id = "' + TARGET + '"\n' + line
                    + '[controls.items]\n"hvci-enable" = "harden"\n')
        self.assertEqual("memory_integrity_skip_through", win.THROUGH_KEY)
        # A signed configuration without the key loads as it did before there was one.
        self.assertEqual({"environment": "guest", "target_id": TARGET, "items": {"hvci-enable": "harden"}},
                         self.load(table("")).controls)
        key, tx = "0f" * 32, "0f8fad5b-d9cb-469f-a165-70867728950e"
        self.assertEqual(key, self.load(table('memory_integrity_skip_through = "' + key + '"\n')).controls[win.THROUGH_KEY])
        # Beside the retry entry.
        both = self.load(table('memory_integrity_retry = "' + tx + '"\nmemory_integrity_skip_through = "' + key
                               + '"\n')).controls
        self.assertEqual((tx, key), (both["memory_integrity_retry"], both["memory_integrity_skip_through"]))
        refusal = (r"^\[controls\] memory_integrity_skip_through must be the record key that a wardbook refusal named, in "
                   "quotes and as this tool writes it: 64 lowercase hexadecimal digits$")
        for bad in ('["' + key + '"]', '"' + key.upper().replace("0", "A") + '"', '"' + key[:-1] + '"', '"' + key + 'a"',
                    '"' + key + '\\n"', '""', '"' + tx + '"', "true", "1", '"all"', '["' + key + '", "' + "1" * 64 + '"]'):
            with self.subTest(bad=bad), self.assertRaisesRegex(Invalid, refusal):
                self.load(table("memory_integrity_skip_through = " + bad + "\n"))

    def test_whatever_the_number_of_unreadable_observations_the_refusals_line_loads_and_the_texts_stay_small(self):
        """The invariant: for any number of unreadable records, the line the refusal prints is taken by the signed
        configuration, it lifts the refusal, and the refusal, the plan's notice and what the apply records do not
        grow with the number. There is no largest number: 20000 here."""
        shown = re.compile(r'in the table \[controls\] set (memory_integrity_skip_through = "[0-9a-f]{64}"), sign the ')
        base = len(canonical(win.notice("hvci-enable", "harden", {})))
        unit = RestartControlsUnitTest
        for count in (1, 16, 17, 400, 20000):
            with self.subTest(count=count):
                rows = [{**unit.observed(unit.T1, matches="yes", config="c" * 64), "key": format(n, "064x")}
                        for n in range(1, count + 1)]
                with self.assertRaises(Invalid) as caught:
                    win.second_attempt("hvci-enable", rows, None)
                refusal = str(caught.exception)
                line = shown.search(refusal).group(1)
                controls = self.load('[controls]\nenvironment = "guest"\ntarget_id = "' + TARGET + '"\n' + line
                                     + '\n[controls.items]\n"hvci-enable" = "harden"\n').controls
                through = controls["memory_integrity_skip_through"]
                self.assertEqual(rows[-1]["key"], through)
                passed = win.second_attempt("hvci-enable", rows, None, None, through)
                self.assertEqual({"count": count, "through": through},
                                 {k: v for k, v in passed["skipped_records"].items() if k != "statement"})
                # The most these lines add to a plan: the retry line and the one key.
                notice = win.notice("hvci-enable", "harden", {}, retry=unit.T1, through=through)
                self.assertLess(len(refusal), 4096)
                self.assertLess(len(canonical(passed)), 2048)
                self.assertLess(len(canonical(notice)) - base, 2048)

    def test_invalid_selections_are_rejected(self):
        bad = [self.table('"format-disk" = "harden"'), self.table('"llmnr-off" = "block"'),
               self.table('"asr-lsass" = "harden"'), self.table(environment="lab"), self.table(target="xyz"),
               '[controls]\nenvironment = "guest"\ntarget_id = "' + TARGET + '"\n',
               self.table() + 'extra = 1\n']
        for extra in bad:
            with self.subTest(extra=extra), self.assertRaises(Invalid):
                self.load(extra)
        with self.assertRaises(Invalid):
            self.load(self.table(), profile="linux")


class RegistryRoundTripTest(unittest.TestCase):
    def fake(self, keys):
        reg = FakeRegistry(keys)
        patcher = patch.dict(sys.modules, {"winreg": reg})
        patcher.start()
        self.addCleanup(patcher.stop)
        return reg

    def test_absent_keys_are_counted_from_the_first_missing_level(self):
        self.fake(parents(r"SOFTWARE\Policies\Microsoft"))
        self.assertEqual({"value": None, "missing_keys": 2}, win.reg_read(LLMNR, "EnableMulticast"))
        self.fake(parents(LLMNR))
        self.assertEqual({"value": None, "missing_keys": 0}, win.reg_read(LLMNR, "EnableMulticast"))

    def test_non_dword_value_is_refused(self):
        self.fake({**parents(LLMNR), LLMNR: {"EnableMulticast": ("0", FakeRegistry.REG_SZ)}})
        with self.assertRaises(Invalid):
            win.reg_read(LLMNR, "EnableMulticast")

    def test_apply_then_rollback_restores_the_exact_prior_tree(self):
        original = parents(r"SOFTWARE\Policies\Microsoft")
        reg = self.fake(original)
        before = win.reg_read(LLMNR, "EnableMulticast")
        win.reg_write(LLMNR, "EnableMulticast", win.desired("llmnr-off", "harden", before))
        self.assertEqual({"value": 0, "missing_keys": 0}, win.reg_read(LLMNR, "EnableMulticast"))
        win.reg_write(LLMNR, "EnableMulticast", before)
        self.assertEqual(original, reg.keys)
        self.assertEqual(before, win.reg_read(LLMNR, "EnableMulticast"))

    def test_rollback_restores_a_previous_value(self):
        reg = self.fake({**parents(LLMNR), LLMNR: {"EnableMulticast": (1, FakeRegistry.REG_DWORD)}})
        before = win.reg_read(LLMNR, "EnableMulticast")
        win.reg_write(LLMNR, "EnableMulticast", {"value": 0, "missing_keys": 0})
        win.reg_write(LLMNR, "EnableMulticast", before)
        self.assertEqual((1, FakeRegistry.REG_DWORD), reg.keys[LLMNR]["EnableMulticast"])

    def test_rollback_keeps_a_key_that_someone_else_started_using(self):
        reg = self.fake(parents(r"SOFTWARE\Policies\Microsoft\Windows NT"))
        before = win.reg_read(LLMNR, "EnableMulticast")
        win.reg_write(LLMNR, "EnableMulticast", {"value": 0, "missing_keys": 0})
        reg.keys[LLMNR]["OtherPolicy"] = (1, FakeRegistry.REG_DWORD)
        self.assertEqual(1, win.reg_write(LLMNR, "EnableMulticast", before))
        self.assertEqual({"OtherPolicy": (1, FakeRegistry.REG_DWORD)}, reg.keys[LLMNR])
        actual = win.reg_read(LLMNR, "EnableMulticast")
        self.assertEqual(1, win.retained_keys("llmnr-off", before, actual))
        self.assertIsNone(win.retained_keys("llmnr-off", before, {"value": 0, "missing_keys": 0}))
        self.assertEqual(0, win.retained_keys("llmnr-off", before, before))
        existing_key = {"value": None, "missing_keys": 0}
        self.assertEqual(0, win.retained_keys("llmnr-off", existing_key, {"value": None, "missing_keys": 1}))
        self.assertIsNone(win.retained_keys("llmnr-off", existing_key, {"value": 0, "missing_keys": 0}))

    def test_write_reports_the_keys_reg_write_had_to_keep(self):
        reg = self.fake(parents(r"SOFTWARE\Policies\Microsoft\Windows NT"))
        self.assertEqual(0, win.write("llmnr-off", {"value": 0, "missing_keys": 0}))
        reg.keys[LLMNR]["OtherPolicy"] = (1, FakeRegistry.REG_DWORD)
        self.assertEqual(1, win.write("llmnr-off", {"value": None, "missing_keys": 1}))

    def test_firmware_lock_readout_warns_only_when_locked(self):
        self.fake(parents(win.HVCI))
        self.assertEqual({"firmware_lock": {"device_guard_locked": None, "hvci_locked": None}, "warning": None},
                         win.firmware_lock())
        reg = self.fake(parents(win.HVCI))
        reg.keys[win.HVCI]["Locked"] = (1, FakeRegistry.REG_DWORD)
        result = win.firmware_lock()
        self.assertEqual({"device_guard_locked": None, "hvci_locked": 1}, result["firmware_lock"])
        self.assertRegex(result["warning"], "may remain active until the lock is removed.*after a reboot")

    @unittest.skipUnless(WINDOWS, "reads the real registry, read-only")
    def test_real_registry_read_is_read_only_and_typed(self):
        current = win.reg_read(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentMajorVersionNumber")
        self.assertEqual(0, current["missing_keys"])
        self.assertIsInstance(current["value"], int)
        self.assertEqual({"value": None, "missing_keys": 3}, win.reg_read(r"SOFTWARE\WardbookNoSuchKey\A\B", "x"))
        with self.assertRaises(Invalid):
            win.reg_read(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName")


PREG = b"PReg\x01\x00\x00\x00"
EXPLORER = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"


def u16(text):
    return text.encode("utf-16-le")


def pol_entry(key, value="", typ=0, data=b""):
    return (u16("[" + key) + b"\0\0" + u16(";" + value) + b"\0\0" + u16(";") + typ.to_bytes(4, "little")
            + u16(";") + len(data).to_bytes(4, "little") + u16(";") + data + u16("]"))


class RegistryPolTest(unittest.TestCase):
    PLACEHOLDER = PREG + pol_entry(EXPLORER)

    def test_placeholder_only_file_is_not_managed(self):
        self.assertEqual(150, len(self.PLACEHOLDER))
        self.assertEqual([(EXPLORER, "", 0, b"")], win.policy_entries(self.PLACEHOLDER))
        self.assertFalse(win.policy_managed(self.PLACEHOLDER))
        self.assertFalse(win.policy_managed(PREG))

    def test_real_value_is_managed(self):
        raw = PREG + pol_entry(EXPLORER) + pol_entry(EXPLORER, "NoDriveTypeAutoRun", 4, (255).to_bytes(4, "little"))
        self.assertEqual((EXPLORER, "NoDriveTypeAutoRun", 4, b"\xff\0\0\0"), win.policy_entries(raw)[1])
        self.assertTrue(win.policy_managed(raw))

    def test_delete_instructions_are_managed(self):
        for name in ("**del.NoDriveTypeAutoRun", "**delvals."):
            with self.subTest(name=name):
                self.assertTrue(win.policy_managed(PREG + pol_entry(EXPLORER, name, 1, b"")))

    def test_data_containing_delimiters_is_parsed_by_structure(self):
        data = u16(";]") + b";]["
        raw = PREG + pol_entry(EXPLORER, "", 3, data) + pol_entry(EXPLORER)
        self.assertEqual([(EXPLORER, "", 3, data), (EXPLORER, "", 0, b"")], win.policy_entries(raw))
        self.assertTrue(win.policy_managed(raw))

    def test_malformed_files_count_as_managed(self):
        bad = {"bad header": b"PReg\x02\x00\x00\x00" + pol_entry(EXPLORER), "not PReg": b"XReg\x01\x00\x00\x00",
               "empty": b"", "truncated": self.PLACEHOLDER[:-2], "short data": PREG + pol_entry(EXPLORER, "", 3, b"abcd")[:-4],
               "trailing byte": self.PLACEHOLDER + b"\0", "unterminated": PREG + u16("[" + EXPLORER),
               "oversized": PREG + pol_entry(EXPLORER, "", 3, bytes(win.MAX_POLICY))}
        for name, raw in bad.items():
            with self.subTest(name=name):
                with self.assertRaises(Invalid):
                    win.policy_entries(raw)
                self.assertTrue(win.policy_managed(raw))


class MachineTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.sysdir = Path(temp.name)
        self.pol = self.sysdir / "GroupPolicy/Machine/Registry.pol"
        self.scripts = []

    def machine(self, managed):
        def shell(script, params=None):
            self.scripts.append(script)
            return {"machine": "12345678-1234-1234-1234-123456789abc", "firmware": "87654321-4321-4321-4321-cba987654321",
                    "edition": "Professional", "build": 26100, "update": 7, "maker": "Example", "model": "Desk",
                    "managed": managed}
        with patch.object(win, "system_dir", lambda: self.sysdir), patch.object(win, "powershell", shell):
            return win.machine()["managed"]

    def test_policy_file_is_combined_with_the_other_signals(self):
        self.assertFalse(self.machine(False))
        self.assertTrue(self.machine(True))
        self.pol.parent.mkdir(parents=True)
        self.pol.write_bytes(PREG + pol_entry(EXPLORER))
        self.assertFalse(self.machine(False))
        self.assertTrue(self.machine(True))
        self.pol.write_bytes(PREG + pol_entry(EXPLORER, "NoDriveTypeAutoRun", 4, bytes(4)))
        self.assertTrue(self.machine(False))
        self.pol.write_bytes(PREG[:4])
        self.assertTrue(self.machine(False))
        self.assertNotIn("Registry.pol", self.scripts[0])
        self.assertIn("audit.csv", self.scripts[0])

    def test_unreadable_policy_file_counts_as_managed(self):
        self.pol.mkdir(parents=True)
        self.assertTrue(self.machine(False))


NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)


def point(sequence, description, minutes_ago):
    created = (NOW - timedelta(minutes=minutes_ago)).isoformat().replace("+00:00", "Z")
    return {"sequence": sequence, "description": description, "created": created}


class RestorePointChoiceTest(unittest.TestCase):
    def test_newest_point_inside_the_window_is_reused(self):
        points = [point(1, "Windows Update", 300), point(2, "Installed app", 60)]
        self.assertEqual(points[1], control.restore_choice(points, NOW, 1440))
        self.assertIsNone(control.restore_choice([], NOW, 1440))

    def test_point_expires_at_the_window_edge(self):
        self.assertEqual(1, control.restore_choice([point(1, "x", 1439)], NOW, 1440)["sequence"])
        self.assertIsNone(control.restore_choice([point(1, "x", 1440)], NOW, 1440))
        self.assertIsNone(control.restore_choice([point(1, "x", -5)], NOW, 1440))

    def test_a_wardbook_point_is_preferred(self):
        points = [point(1, "Wardbook-apply-a", 120), point(2, "Installed app", 10)]
        self.assertEqual(points[0], control.restore_choice(points, NOW, 1440))
        self.assertEqual(points[1], control.restore_choice(points, NOW, 60))

    def test_recorded_point_is_reused_at_any_age(self):
        old = point(1, "Wardbook-apply-a", 60 * 24 * 90)
        points = [old, point(2, "Wardbook-apply-b", 5)]
        self.assertEqual(old, control.restore_choice(points, NOW, 1440, [{**old, "obtained": "created"}]))

    def test_recorded_points_are_tried_in_order(self):
        gone = {**point(7, "Wardbook-rollback-a", 3000), "obtained": "created"}
        applied = point(1, "Wardbook-apply-a", 5000)
        points = [applied, point(2, "Wardbook-apply-b", 5)]
        self.assertEqual(applied, control.restore_choice(points, NOW, 1440, [gone, {**applied, "obtained": "reused"}]))

    def test_recorded_point_gone_falls_back_to_the_window(self):
        gone = {**point(7, "Wardbook-apply-a", 3000), "obtained": "created"}
        fresh = point(8, "Installed app", 30)
        self.assertEqual(fresh, control.restore_choice([fresh], NOW, 1440, [gone]))
        self.assertIsNone(control.restore_choice([point(8, "x", 3000)], NOW, 1440, [gone]))

    def test_non_default_window(self):
        points = [point(1, "x", 90)]
        self.assertIsNone(control.restore_choice(points, NOW, 60))
        self.assertEqual(points[0], control.restore_choice(points, NOW, 120))
        self.assertIsNone(control.restore_choice(points, NOW, 0))


class RecoveryPointTest(unittest.TestCase):
    def run_point(self, listings, recorded=(), direction="apply"):
        listings = iter(listings)
        create = MagicMock()
        with patch.object(control, "restore_points", lambda: next(listings)), \
                patch.object(control, "create_restore_point", create), \
                patch.object(control, "datetime", MagicMock(now=lambda tz=None: NOW, fromisoformat=datetime.fromisoformat)):
            return control.recovery_point("t", direction, recorded), create

    def test_reuse_creates_nothing(self):
        result, create = self.run_point([{"window": 1440, "points": [point(4, "Installed app", 30)]}])
        self.assertEqual({**point(4, "Installed app", 30), "obtained": "reused"}, result)
        create.assert_not_called()

    def test_created_point_is_confirmed(self):
        made = point(5, "Wardbook-apply-t", 0)
        result, create = self.run_point([{"window": 1440, "points": [point(4, "x", 2000)]},
                                         {"window": 1440, "points": [point(4, "x", 2000), made]}])
        create.assert_called_once_with("Wardbook-apply-t")
        self.assertEqual({**made, "obtained": "created"}, result)

    def test_creation_refused_is_an_explicit_error(self):
        listing = {"window": 1440, "points": [point(4, "Wardbook-rollback-t", 3000)]}
        with self.assertRaisesRegex(Invalid, "created none"):
            self.run_point([listing, listing], direction="rollback")
        with self.assertRaisesRegex(Invalid, "recorded restore point no longer exists"):
            self.run_point([listing, listing], recorded=[point(9, "Wardbook-apply-t", 10)])

    def test_throttled_creation_reuses_a_point_within_one_minute_of_grace(self):
        edge = point(4, "Installed app", 1440)
        listing = {"window": 1440, "points": [edge]}
        result, create = self.run_point([listing, listing])
        create.assert_called_once()
        self.assertEqual({**edge, "obtained": "reused"}, result)
        late = {"window": 1440, "points": [point(4, "Installed app", 1441)]}
        with self.assertRaisesRegex(Invalid, "created none"):
            self.run_point([late, late])


# What Get-WinEvent -FilterHashtable throws for a provider that does not exist (error ID NoMatchingProvidersFound), as
# Windows PowerShell 5.1 printed it for a made-up provider name; here with the name of the provider the helper asks for.
NO_PROVIDER = ('Get-WinEvent : There is not an event provider on the localhost computer that matches '
               '"Microsoft-Windows-Kernel-Boot".')
# What an apply raises when its provider observation fails after its read-back found the applied state; {}: the reason.
APPLIED_UNOBSERVED = (r"^the change of this plan is in place: it was written and read back in its applied state\. But the "
                      r"provider state could not be observed after that \({}\), so apply_configured is not recorded\. Run "
                      r"the same control-apply again: it writes nothing more and records the apply once the provider "
                      r"state can be observed\. Or run control-rollback with this plan to undo the change$")


class PowerShellTest(unittest.TestCase):
    def test_provider_failure_reports_a_bounded_clean_stderr_excerpt(self):
        stderr = ("Checkpoint-Computer : \x1b[31mAccess denied\r\n\tline 2 " + "x" * 1000).encode("utf-8")
        run = MagicMock(return_value=SimpleNamespace(returncode=1, stdout=b"", stderr=stderr))
        with patch.object(win, "system_dir", lambda: Path("S:/sys")), patch.object(win, "windows_dir", lambda: Path("S:/")), \
                patch.object(win.subprocess, "run", run):
            with self.assertRaises(Invalid) as caught:
                win.powershell("Get-Thing")
        prefix = "Windows provider rejected the operation or its state could not be read: "
        message = str(caught.exception)
        self.assertTrue(message.startswith(prefix + "Checkpoint-Computer : [31mAccess denied line 2 xxx"), message)
        self.assertEqual(500, len(message) - len(prefix))
        self.assertFalse(any(ord(c) < 32 or ord(c) == 127 for c in message))

    def test_child_gets_only_the_allow_listed_environment_with_system_paths_from_the_os(self):
        run = MagicMock(return_value=SimpleNamespace(returncode=0, stdout=b'{"ok":true}', stderr=b""))
        planted = {"COR_ENABLE_PROFILING": "1", "COR_PROFILER": "{11111111-1111-1111-1111-111111111111}",
                   "COMPlus_ETWEnabled": "0", "COMPLUS_Version": "v2", "DOTNET_STARTUP_HOOKS": "x.dll",
                   "__PSLockdownPolicy": "0", "PATHEXT": ".EVIL", "PSModulePath": r"U:\evil", "PATH": r"U:\evil",
                   "SystemRoot": r"U:\evil", "WINDIR": r"U:\evil", "SystemDrive": "U:"}
        with patch.object(win, "system_dir", lambda: Path("S:/Win/System32")), \
                patch.object(win, "windows_dir", lambda: Path("S:/Win")), \
                patch.object(win.subprocess, "run", run), patch.dict(win.os.environ, planted):
            self.assertEqual({"ok": True}, win.powershell("Get-Thing"))
        env = run.call_args.kwargs["env"]
        ps = Path("S:/Win/System32/WindowsPowerShell/v1.0")
        self.assertEqual({"SystemRoot": str(Path("S:/Win")), "WINDIR": str(Path("S:/Win")), "SystemDrive": Path("S:/Win").drive,
                          "PATH": win.os.pathsep.join(map(str, (Path("S:/Win/System32"), ps, Path("S:/Win/System32/Wbem")))),
                          "PSModulePath": str(ps / "Modules")}, env)
        for name in planted:
            if name not in env:
                self.assertNotIn(name.casefold(), {k.casefold() for k in env})

    def test_the_real_language_mode_probe_classifies_what_the_child_process_returns(self):
        """win.powershell_language itself (the transaction tests stub it), over a stubbed powershell.exe."""
        def child(returncode=0, stdout=b"", stderr=b""):
            return MagicMock(return_value=SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr))
        full = "Windows PowerShell runs in {} mode, not FullLanguage"
        failed = "Windows PowerShell could not report its language mode \\({}.*counts as restricted"
        for name, run, mode, reason, restricted in (
                ("FullLanguage", child(stdout=b'"FullLanguage"\r\n'), "FullLanguage", None, None),
                ("ConstrainedLanguage", child(stdout=b'"ConstrainedLanguage"\r\n'), "ConstrainedLanguage", None,
                 full.format("ConstrainedLanguage")),
                ("empty output", child(), None, "the probe returned no language mode", failed.format("the probe returned")),
                ("blank output", child(stdout=b"\r\n"), None, "the probe returned no language mode", failed.format("the probe")),
                ("non-zero exit", child(1, b"", b"Cannot invoke: \x1b[31mlanguage mode\r\n"), None,
                 "Invalid: Windows provider rejected the operation or its state could not be read: Cannot invoke: [31m"
                 "language mode", failed.format("Invalid: Windows provider rejected")),
                ("non-zero exit with a mode on stdout", child(5, b'"FullLanguage"'), None,
                 "Invalid: Windows provider rejected the operation or its state could not be read: ", failed.format("Invalid")),
                ("garbage text", child(stdout=b"FullLanguage"), None, "JSONDecodeError: ", failed.format("JSONDecodeError")),
                ("garbage bytes", child(stdout=b"\xff\xfe\x00garbage"), None, "UnicodeDecodeError: ",
                 failed.format("UnicodeDecodeError")),
                ("a number", child(stdout=b"42"), None, "the probe returned no language mode", failed.format("the probe")),
                ("an object", child(stdout=b'{"mode":"FullLanguage"}'), None, "the probe returned no language mode",
                 failed.format("the probe")),
                ("an empty string", child(stdout=b'""'), None, "the probe returned no language mode", failed.format("the probe")),
                ("an unknown mode", child(stdout=b'"fulllanguage"'), "fulllanguage", None, full.format("fulllanguage")),
                ("a timeout", MagicMock(side_effect=subprocess.TimeoutExpired("powershell.exe", 180)), None,
                 "TimeoutExpired: ", failed.format("TimeoutExpired")),
                ("no powershell.exe", MagicMock(side_effect=FileNotFoundError(2, "No such file")), None,
                 "FileNotFoundError: ", failed.format("FileNotFoundError"))):
            with self.subTest(name=name), patch.object(win, "system_dir", lambda: Path("S:/Win/System32")), \
                    patch.object(win, "windows_dir", lambda: Path("S:/Win")), patch.object(win.subprocess, "run", run):
                probe = win.powershell_language()
                self.assertEqual({"mode", "reason"}, set(probe))
                self.assertEqual(mode, probe["mode"])
                if reason is None:
                    self.assertIsNone(probe["reason"])
                else:
                    self.assertTrue(probe["reason"].startswith(reason), probe["reason"])
                    self.assertLessEqual(len(probe["reason"]), 330)
                if restricted is None:
                    self.assertIsNone(control.restricted_shell())
                else:
                    self.assertRegex(control.restricted_shell(), "^" + restricted)
                self.assertIn("LanguageMode", run.call_args.args[0][-1])
                self.assertEqual("powershell.exe", Path(run.call_args.args[0][0]).name)

    def asked(self, call):
        """The script one helper read sends to PowerShell, and what the read returns for a canned answer."""
        with patch.object(win, "powershell", MagicMock(return_value={"answer": True})) as ps:
            result = call()
        self.assertEqual(1, ps.call_count)
        return ps.call_args.args[0], result

    def test_the_start_read_asks_the_system_log_and_takes_only_no_matching_events_as_none(self):
        script, result = self.asked(win.os_start)
        self.assertEqual({"answer": True}, result)
        for part in ("Get-Newest 'Microsoft-Windows-Kernel-General' 12\n", "Get-Newest 'Microsoft-Windows-Kernel-Boot' 27\n",
                     "boot=" + win.BOOT_TIME + ";started=$null;typed=$null;boot_type=$null}",
                     "$start.TimeCreated.ToUniversalTime().ToString('o')", "$type.TimeCreated.ToUniversalTime().ToString('o')",
                     # BootType by its name among the Data elements of EventData, not as the first field; the names are
                     # counted against the properties before a position is taken from them.
                     "$names=@(([xml]$type.ToXml()).SelectNodes('/*[local-name()=''Event'']/*[local-name()=''EventData'']"
                     "/*[local-name()=''Data'']') | ForEach-Object {$_.GetAttribute('Name')})\n",
                     "if($names.Count -ne $type.Properties.Count){throw 'the boot type event (Kernel-Boot 27) does not "
                     "name each of its values: the fields cannot be matched to their names'}\n",
                     "$at=[array]::IndexOf($names,'BootType')\n",
                     "if($at -lt 0){throw 'the boot type event (Kernel-Boot 27) has no field named BootType'}\n",
                     "$value=$type.Properties[$at].Value\n", "if($value -isnot [uint32]){throw ",
                     "@{LogName='System';ProviderName=$provider;Id=$id}", "-MaxEvents 1)[0]}",
                     "catch{if([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}"):
            self.assertIn(part, script)
        self.assertNotIn("SilentlyContinue", script)  # no read is allowed to fail unseen
        self.assertNotIn("Properties[0]", script)
        self.assertIn("LastBootUpTime", win.BOOT_TIME)
        with patch.object(win, "powershell", MagicMock(return_value="2026-12-04T08:57:19.6456500Z")) as ps:
            self.assertEqual("2026-12-04T08:57:19.645650Z", control.boot_time())  # the boot time alone, as before
        self.assertEqual((win.BOOT_TIME + " | ConvertTo-Json -Compress",), ps.call_args.args)

    def test_the_lsa_observation_counts_from_the_start_event_and_hides_no_failed_read(self):
        """It counted from LastBootUpTime, which moves without a restart (a Wininit event from the start then reads
        as older than the boot), and it read the log with -ErrorAction SilentlyContinue."""
        script, result = self.asked(lambda: win.observation("lsa-protection"))
        self.assertEqual({"answer": True}, result)
        self.assertNotIn("LastBootUpTime", script)
        self.assertNotIn("SilentlyContinue", script)
        for part in ("$start=Get-Newest 'Microsoft-Windows-Kernel-General' 12\n",
                     "if(-not $start){throw 'the System log holds no operating-system start event (Kernel-General 12): "
                     "cleared, rolled over or not readable by this account'}\n",
                     "$seen=Get-Newest 'Microsoft-Windows-Wininit' 12 $start.TimeCreated\n",
                     "@{wininit_12_since_boot=($null -ne $seen)} | ConvertTo-Json -Compress",
                     "if($since){$filter.StartTime=$since}",
                     "catch{if([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}"):
            self.assertIn(part, script)

    def test_the_cloud_rules_observation_carries_cloud_membership_and_the_other_rules_do_not(self):
        script, _ = self.asked(lambda: win.observation("asr-untrusted-executables"))
        for part in ("$mp=Get-MpPreference\n", "if($null -eq $mp.MAPSReporting){throw 'cloud membership is unavailable'}\n",
                     "@{engine=[string]$d.AMEngineVersion;platform=[string]$d.AMProductVersion;\n"
                     "running_mode=[string]$d.AMRunningMode;real_time=[bool]$d.RealTimeProtectionEnabled;\n"
                     "cloud_membership=[int]$mp.MAPSReporting} | ConvertTo-Json -Compress"):
            self.assertIn(part, script)
        self.assertNotIn("SilentlyContinue", script)
        for name in ("obfuscated-scripts", "ransomware"):
            self.assertIn("MAPSReporting", self.asked(lambda: win.observation("asr-" + name))[0])
        for name in win.ASR:
            if name not in win.CLOUD_RULES:
                plain = self.asked(lambda: win.observation("asr-" + name))[0]
                self.assertNotIn("MAPSReporting", plain)
                self.assertNotIn("cloud_membership", plain)

    @unittest.skipUnless(WINDOWS, "the Windows PowerShell parser is only available on Windows")
    def test_the_start_scripts_parse_in_windows_powershell(self):
        """Parsed only, never run: a script that does not parse would fail on the first real read."""
        scripts = [self.asked(win.os_start)[0], self.asked(lambda: win.observation("lsa-protection"))[0],
                   self.asked(lambda: win.observation("asr-ransomware"))[0], win.CONTEXT_SCRIPT]
        parse_only = ("$e = $null; $null = [System.Management.Automation.Language.Parser]::ParseInput("
                      "$env:WARDBOOK_PARSE_TEXT, [ref]$null, [ref]$e); foreach ($x in $e) { $x.Message }; 'errors=' + $e.Count")
        for script in scripts:
            done = subprocess.run([shutil.which("powershell"), "-NoProfile", "-NonInteractive", "-Command", parse_only],
                                  capture_output=True, timeout=120, env={**win.os.environ, "WARDBOOK_PARSE_TEXT": script})
            self.assertEqual((0, "errors=0"), (done.returncode, done.stdout.decode("utf-8", "replace").strip()))

    def test_start_seen_keeps_a_missing_event_as_an_answer_and_raises_any_other_form(self):
        seen = {"boot": "2026-12-04T08:57:19.6456500Z", "started": "2026-12-04T08:57:16.0000000Z",
                "typed": "2026-12-04T08:57:16.5000000+00:00", "boot_type": 0}
        with patch.object(win, "os_start", lambda: dict(seen)):
            self.assertEqual({"boot": "2026-12-04T08:57:19.645650Z", "start": {
                "started": "2026-12-04T08:57:16.000000Z", "typed": "2026-12-04T08:57:16.500000Z", "boot_type": 0}},
                control.start_seen())
        with patch.object(win, "os_start", lambda: {**seen, "started": None, "typed": None, "boot_type": None}):
            self.assertEqual({"started": None, "typed": None, "boot_type": None}, control.start_seen()["start"])
        unread = r"^how this Windows last started could not be read \("
        for name, answer, why in (
                ("a string", seen["boot"], "the answer does not hold exactly boot, started, typed, boot_type"),
                ("nothing", None, "the answer does not hold exactly boot"),
                ("a field missing", {k: v for k, v in seen.items() if k != "typed"}, "the answer does not hold exactly boot"),
                ("a field added", {**seen, "uptime": 3}, "the answer does not hold exactly boot"),
                ("no boot time", {**seen, "boot": None}, "timestamp required"),
                ("a boot time without an offset", {**seen, "boot": "2026-12-04T08:57:19"}, "timestamp requires a UTC offset"),
                ("a start time in words", {**seen, "started": "this morning"}, "timestamp is not ISO 8601"),
                ("a type time as a number", {**seen, "typed": 20261204}, "timestamp required"),
                ("a boot type in text", {**seen, "boot_type": "0"}, "boot_type is not a 32-bit number read together with"),
                ("a boot type as a truth value", {**seen, "boot_type": False}, "boot_type is not a 32-bit number"),
                ("a negative boot type", {**seen, "boot_type": -1}, "boot_type is not a 32-bit number"),
                ("a boot type without its event", {**seen, "typed": None}, "boot_type is not a 32-bit number"),
                ("an event without its boot type", {**seen, "boot_type": None}, "boot_type is not a 32-bit number")):
            with self.subTest(name=name), patch.object(win, "os_start", lambda a=answer: a), \
                    self.assertRaisesRegex(Invalid, unread + why):
                control.start_seen()
        # A failure Get-WinEvent does throw (the text as Windows PowerShell 5.1 gave it for a provider that does not
        # exist, error ID NoMatchingProvidersFound). A log the account may not read is not one: -FilterHashtable answers
        # NoMatchingEventsFound for it, which is the null answer above.
        refused = Invalid("Windows provider rejected the operation or its state could not be read: " + NO_PROVIDER)
        with patch.object(win, "os_start", side_effect=refused), \
                self.assertRaisesRegex(Invalid, unread + r"Windows provider rejected .*There is not an event provider on "
                                       r'the localhost computer that matches "Microsoft-Windows-Kernel-Boot"\.\)$'):
            control.start_seen()
        for fault in (OSError("powershell.exe not found"), subprocess.TimeoutExpired("powershell.exe", 180)):
            with self.subTest(fault=fault), patch.object(win, "os_start", side_effect=fault), \
                    self.assertRaises(type(fault)):  # raised as it is: nothing is answered in its place
                control.start_seen()


class EventContextTest(unittest.TestCase):
    """win.context: the CodeIntegrity events since the start, counted for control-observe. The query's answer is a
    stand-in everywhere but in the last test, which runs the real script against a stand-in for Get-WinEvent: no
    event log is read."""
    SINCE = "2026-12-04T08:57:16.645650Z"
    LOG = "Microsoft-Windows-CodeIntegrity/Operational"
    LSASS = "\\Device\\HarddiskVolume3\\Windows\\System32\\lsass.exe"
    OTHER = "\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe"

    def counted(self, item, rows, since=SINCE):
        """context() over a query that answers rows; also the parameters the query was given."""
        ps = MagicMock(return_value={"read": len(rows), "rows": rows})
        with patch.object(win, "powershell", ps):
            counts = win.context(item, since)
        self.assertEqual(1, ps.call_count)
        self.assertEqual(win.CONTEXT_SCRIPT, ps.call_args.args[0])
        return counts, ps.call_args.args[1]

    def test_the_ids_are_those_the_plan_names_and_the_event_adapter_reads(self):
        self.assertEqual(({"hvci-enable": (3087,), "lsa-protection": (3033, 3063)}, 10000, self.LOG),
                         (win.CONTEXT_IDS, win.CONTEXT_CAP, win.CODEINTEGRITY_LOG))
        from wardbook import events  # the adapter's table: no id is counted here that the journal does not know
        for ids in win.CONTEXT_IDS.values():
            for code in ids:
                self.assertIn(("codeintegrity", str(code)), events.MAP)

    def test_memory_integrity_counts_its_compatibility_events_since_the_start(self):
        row = {"id": 3087, "image": None}
        counts, asked = self.counted("hvci-enable", [dict(row) for _ in range(3)])
        self.assertEqual({"3087": {"count": 3, "at_least": False}}, counts)
        self.assertEqual({"log": self.LOG, "ids": [3087], "since": self.SINCE, "cap": 10000, "process": False}, asked)
        # No such event: the id is still named, with 0. The time is passed on in the helper's one form.
        counts, asked = self.counted("hvci-enable", [], since="2026-12-04T09:57:16.645650+01:00")
        self.assertEqual(({"3087": {"count": 0, "at_least": False}}, self.SINCE), (counts, asked["since"]))

    def test_lsa_protection_counts_each_id_and_splits_it_by_the_process_named(self):
        rows = [{"id": 3033, "image": self.LSASS}, {"id": 3033, "image": "LSASS.EXE"},
                {"id": 3033, "image": self.LSASS.upper()}, {"id": 3033, "image": self.OTHER},
                {"id": 3033, "image": "\\Device\\HarddiskVolume3\\Tools\\notlsass.exe"},  # not lsass.exe: its name only ends so
                {"id": 3033, "image": None}, {"id": 3033, "image": ""}, {"id": 3033, "image": "   "},
                {"id": 3063, "image": self.OTHER}, {"id": 3063, "image": " " + self.LSASS + " "}]
        counts, asked = self.counted("lsa-protection", rows)
        self.assertEqual({"3033": {"count": 8, "at_least": False, "lsass": 3, "other_process": 2, "process_not_named": 3},
                          "3063": {"count": 2, "at_least": False, "lsass": 1, "other_process": 1, "process_not_named": 0}},
                         counts)
        self.assertEqual({"log": self.LOG, "ids": [3033, 3063], "since": self.SINCE, "cap": 10000, "process": True}, asked)
        for entry in counts.values():
            self.assertEqual(entry["count"], entry["lsass"] + entry["other_process"] + entry["process_not_named"])
        # Nothing found: both ids, each with every part at 0. That is no finding (a cleared log reads the same).
        empty = {"count": 0, "at_least": False, "lsass": 0, "other_process": 0, "process_not_named": 0}
        self.assertEqual({"3033": empty, "3063": empty}, self.counted("lsa-protection", [])[0])

    def test_a_query_that_returns_as_many_events_as_its_cap_marks_every_count_as_at_least(self):
        with patch.object(win, "CONTEXT_CAP", 4):
            full, asked = self.counted("lsa-protection", [{"id": 3033, "image": self.LSASS} for _ in range(4)])
            below = self.counted("lsa-protection", [{"id": 3033, "image": self.LSASS} for _ in range(3)])[0]
            one = self.counted("hvci-enable", [{"id": 3087, "image": None} for _ in range(4)])[0]
            ps = MagicMock(return_value={"read": 5, "rows": [{"id": 3087, "image": None} for _ in range(5)]})
            with patch.object(win, "powershell", ps), self.assertRaisesRegex(Invalid, "unexpected form"):
                win.context("hvci-enable", self.SINCE)  # more than was asked for is not an answer to this query
        self.assertEqual(4, asked["cap"])
        # The log may hold more of either id, so the id of which none was returned is a lower bound as well.
        self.assertEqual({"3033": {"count": 4, "at_least": True, "lsass": 4, "other_process": 0, "process_not_named": 0},
                          "3063": {"count": 0, "at_least": True, "lsass": 0, "other_process": 0, "process_not_named": 0}},
                         full)
        self.assertEqual([False, False], [entry["at_least"] for entry in below.values()])
        self.assertEqual({"3087": {"count": 4, "at_least": True}}, one)

    def test_every_other_control_has_no_context_and_starts_no_query(self):
        with patch.object(win, "powershell", side_effect=AssertionError("no query for a control without a reading")):
            for name in win.all_controls():
                if name not in win.CONTEXT_IDS:
                    self.assertIsNone(win.context(name, self.SINCE), name)
            self.assertIsNone(win.context("no-such-control", self.SINCE))
            self.assertIsNone(win.context("vbs-enable", "not a time"))  # nothing is asked of it at all
        self.assertEqual({"hvci-enable", "lsa-protection"}, set(win.CONTEXT_IDS))

    def test_an_answer_of_another_form_is_raised_and_never_counted(self):
        row = {"id": 3033, "image": self.LSASS}
        for name, answer in (
                ("nothing", None), ("a list", [dict(row)]), ("no rows", {"read": 0}), ("rows not a list", {"read": 1, "rows": row}),
                ("a field added", {"read": 1, "rows": [dict(row)], "more": True}),
                ("a count that is not the number of rows", {"read": 2, "rows": [dict(row)]}),
                ("a count that is no number", {"read": "1", "rows": [dict(row)]}),
                ("a count that is a truth value", {"read": True, "rows": [dict(row)]}),
                ("a row that is no object", {"read": 1, "rows": ["3033"]}),
                ("a row without image", {"read": 1, "rows": [{"id": 3033}]}),
                ("a row with a field added", {"read": 1, "rows": [{**row, "path": "x"}]}),
                ("an id that was not asked for", {"read": 1, "rows": [{"id": 3065, "image": self.LSASS}]}),
                ("an id as text", {"read": 1, "rows": [{"id": "3033", "image": self.LSASS}]}),
                ("an id as a truth value", {"read": 1, "rows": [{"id": True, "image": self.LSASS}]}),
                ("an image that is no text", {"read": 1, "rows": [{"id": 3033, "image": 7}]})):
            with self.subTest(name=name), patch.object(win, "powershell", MagicMock(return_value=answer)), \
                    self.assertRaisesRegex(Invalid, "^the CodeIntegrity log query returned its events in an unexpected "
                                                    "form; refusing to count them$"):
                win.context("lsa-protection", self.SINCE)

    def test_a_failed_query_and_a_time_that_is_none_are_raised_for_the_caller_to_record(self):
        """control-observe records either as context null with the reason (control.boot_context); context() itself
        answers no count for a log it could not read."""
        fault = Invalid("Windows provider rejected the operation or its state could not be read: " + NO_PROVIDER)
        for item in ("hvci-enable", "lsa-protection"):
            with patch.object(win, "powershell", side_effect=fault), self.assertRaises(Invalid) as caught:
                win.context(item, self.SINCE)
            self.assertIs(fault, caught.exception)
            ps = MagicMock()
            for since in (None, "", "yesterday", "2026-12-04T08:57:16", 1765000000):
                with self.subTest(item=item, since=since), patch.object(win, "powershell", ps), self.assertRaises(Invalid):
                    win.context(item, since)
            ps.assert_not_called()

    def test_the_query_reads_one_log_with_a_cap_and_hides_no_failed_read(self):
        script = win.CONTEXT_SCRIPT
        for part in ("$filter=@{LogName=$p.log;Id=@($p.ids | ForEach-Object {[int]$_});StartTime=$since.ToUniversalTime()}\n",
                     "try{$events=@(Get-WinEvent -FilterHashtable $filter -MaxEvents ([int]$p.cap))}\n",
                     "catch{if([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}\n",
                     "[@Name=''ProcessNameBuffer'']", "[ordered]@{id=[int]$e.Id;image=$image}",
                     "[ordered]@{read=$rows.Count;rows=$rows} | ConvertTo-Json -Compress -Depth 3"):
            self.assertIn(part, script)
        self.assertEqual(1, script.count("Get-WinEvent"))
        for absent in ("SilentlyContinue", "Clear-", "Set-", "Remove-", "wevtutil", "LastBootUpTime"):
            self.assertNotIn(absent, script)  # read-only, and no read is allowed to fail unseen

    STUB = r"""
function New-StubEvent($id,$data){
    $e=New-Object psobject -Property @{Id=$id;Xml='<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>'+$id+'</EventID></System><EventData>'+$data+'</EventData></Event>'}
    $e | Add-Member -MemberType ScriptMethod -Name ToXml -Value {$this.Xml} -PassThru
}
function Get-WinEvent{
    param([hashtable]$FilterHashtable,[int]$MaxEvents)
    $f=$FilterHashtable
    if($f.Count -ne 3 -or $f.LogName -ne 'Microsoft-Windows-CodeIntegrity/Operational'){throw 'stand-in: another log or filter'}
    if((@($f.Id) -join ',') -ne $env:WARDBOOK_STUB_IDS){throw 'stand-in: other ids: '+(@($f.Id) -join ',')}
    if($f.StartTime -isnot [datetime] -or $f.StartTime.Kind -ne [DateTimeKind]::Utc -or $f.StartTime.ToString('o') -ne '2026-12-04T08:57:16.6456500Z'){throw 'stand-in: another start time: '+$f.StartTime}
    if($MaxEvents -ne 10000){throw 'stand-in: another cap'}
    $file='<Data Name="FileNameBuffer">\Device\HarddiskVolume3\Windows\System32\example.dll</Data>'
    switch($env:WARDBOOK_STUB_CASE){
        'several'{
            New-StubEvent 3033 ($file+'<Data Name="ProcessNameBuffer">\Device\HarddiskVolume3\Windows\System32\lsass.exe</Data>')
            New-StubEvent 3063 ($file+'<Data Name="ProcessNameBuffer">\Device\HarddiskVolume3\Windows\System32\svchost.exe</Data>')
            New-StubEvent 3033 $file
            New-StubEvent 3033 ($file+'<Data Name="ProcessNameBuffer"></Data>')
        }
        'one'{New-StubEvent ([int]($env:WARDBOOK_STUB_IDS -split ',')[0]) ($file+'<Data Name="ProcessNameBuffer">\Device\HarddiskVolume3\Windows\System32\lsass.exe</Data>')}
        'none'{Write-Error -Message 'No events were found that match the specified selection criteria.' -ErrorId 'NoMatchingEventsFound' -Category ObjectNotFound}
        'denied'{throw 'stand-in: the log could not be read'}
        default{throw 'stand-in: no case'}
    }
}
"""

    @unittest.skipUnless(WINDOWS, "Windows PowerShell is only available on Windows")
    def test_the_real_script_over_a_stand_in_for_get_winevent_answers_in_the_form_context_counts(self):
        """The script as the helper runs it (Windows PowerShell 5.1 through win.powershell, the parameters on standard
        input), with Get-WinEvent replaced by a function of the same name: a function is found before a cmdlet, so no
        event log is read. The stand-in refuses any filter but the one context() must send. What this shows is the
        form of the answer (one event still a list, none an empty list, an absent name null) and the time handed over
        as a UTC DateTime; it shows nothing about what real events hold."""
        def run(item, case):
            ids = ",".join(map(str, win.CONTEXT_IDS[item]))
            with patch.object(win, "CONTEXT_SCRIPT", self.STUB + win.CONTEXT_SCRIPT), \
                    patch.object(win, "child_env", lambda sysdir, psdir, real=win.child_env: {
                        **real(sysdir, psdir), "WARDBOOK_STUB_CASE": case, "WARDBOOK_STUB_IDS": ids}):
                return win.context(item, self.SINCE)
        self.assertEqual({"3033": {"count": 3, "at_least": False, "lsass": 1, "other_process": 0, "process_not_named": 2},
                          "3063": {"count": 1, "at_least": False, "lsass": 0, "other_process": 1, "process_not_named": 0}},
                         run("lsa-protection", "several"))
        self.assertEqual({"3033": {"count": 1, "at_least": False, "lsass": 1, "other_process": 0, "process_not_named": 0},
                          "3063": {"count": 0, "at_least": False, "lsass": 0, "other_process": 0, "process_not_named": 0}},
                         run("lsa-protection", "one"))
        self.assertEqual({"3087": {"count": 1, "at_least": False}}, run("hvci-enable", "one"))
        self.assertEqual({"3087": {"count": 0, "at_least": False}}, run("hvci-enable", "none"))
        with self.assertRaisesRegex(Invalid, "^Windows provider rejected the operation or its state could not be read: "
                                             ".*stand-in: the log could not be read"):
            run("lsa-protection", "denied")


KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl owner@host"
ALL = ",".join(control.NAMESPACES)
NEEDS = 'must carry one namespaces="..." option listing only ' + ",".join(sorted(control.NAMESPACES))


class SignersRestrictionTest(unittest.TestCase):
    def check(self, text):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / "allowed_signers"
        path.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
        return config.restricted_signers(path, control.NAMESPACES)

    def test_restricted_entries_with_comments_and_blank_lines_are_accepted(self):
        self.check(f'# owner\n\n  wardbook-owner namespaces="{ALL}" {KEY}\r\n'
                   f'wardbook-owner cert-authority,namespaces="wardbook-control-v1",valid-after="20260101" {KEY}\n')
        self.check(f'wardbook-owner namespaces="wardbook-config-v1" {KEY.rsplit(" ", 1)[0]}\n')

    def test_an_entry_without_a_control_only_namespace_list_is_refused(self):
        for name, line in (("none", f"wardbook-owner {KEY}"),
                           ("custody", f'wardbook-owner namespaces="wardbook-checkpoint-v1" {KEY}'),
                           ("mixed", f'wardbook-owner namespaces="wardbook-control-v1,wardbook-checkpoint-v1" {KEY}'),
                           ("pattern", f'wardbook-owner namespaces="wardbook-*" {KEY}'),
                           ("negated", f'wardbook-owner namespaces="!wardbook-checkpoint-v1" {KEY}'),
                           ("empty", f'wardbook-owner namespaces="" {KEY}'),
                           ("empty item", f'wardbook-owner namespaces="wardbook-control-v1," {KEY}'),
                           ("twice", f'wardbook-owner namespaces="wardbook-control-v1",namespaces="x" {KEY}'),
                           ("other only", f'wardbook-owner valid-after="20260101" {KEY}')):
            with self.subTest(name=name), self.assertRaisesRegex(Invalid, "line 1 " + re.escape(NEEDS) + "$"):
                self.check(line + "\n")

    def test_one_unrestricted_entry_refuses_a_shared_file(self):
        with self.assertRaisesRegex(Invalid, "line 3 " + re.escape(NEEDS)):
            self.check(f'wardbook-owner namespaces="{ALL}" {KEY}\n# custody key\nwardbook-owner {KEY}\n')

    def test_unparseable_files_are_refused(self):
        for name, text in (("garbage", "garbage\n"), ("no key", f'wardbook-owner namespaces="{ALL}"\n'),("unknown option", f'wardbook-owner no-touch {KEY}\n'),
                           ("quoted principal", f'"wardbook-owner" namespaces="{ALL}" {KEY}\n'),
                           ("unterminated", f'wardbook-owner namespaces="{ALL} {KEY}\n')):
            with self.subTest(name=name), self.assertRaisesRegex(Invalid, "line 1 is not a recognised principal, options, key entry$"):
                self.check(text)
        with self.assertRaisesRegex(Invalid, "is not plain ASCII$"):
            self.check(f'wardbook-owner namespaces="{ALL}" {KEY} ö\n')
        with self.assertRaisesRegex(Invalid, "is not plain ASCII$"):
            self.check(f'wardbook-owner namespaces="{ALL}" {KEY}\n'.encode("utf-16"))
        for text in ("", "# nothing\n\n"):
            with self.subTest(text=text), self.assertRaisesRegex(Invalid, "has no entries$"):
                self.check(text)
        with self.assertRaisesRegex(Invalid, "^allowed-signers file exceeds size budget$"):
            self.check("#" * 65537)

    def test_check_signers_applies_protection_and_the_restriction(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / "allowed_signers"
        path.write_text(f"wardbook-owner {KEY}\n")
        with patch.object(control, "protected") as protected, self.assertRaisesRegex(Invalid, re.escape(NEEDS)):
            control.check_signers(path)
        self.assertEqual([path, path.absolute().parent], [c.args[0] for c in protected.call_args_list])


class CodeProtectionTest(unittest.TestCase):
    PACKAGE = Path(control.__file__).resolve().parent

    def test_package_directory_and_every_module_are_checked(self):
        with patch.object(control, "protected") as protected:
            control.check_code()
        checked = [c.args[0] for c in protected.call_args_list]
        self.assertEqual(self.PACKAGE, checked[0])
        self.assertLessEqual({*self.PACKAGE.glob("*.py")}, set(checked))
        self.assertIn(self.PACKAGE / "control.py", checked)
        self.assertTrue(all(c.args[1:] == () and not c.kwargs for c in protected.call_args_list))  # never tree mode

    def test_an_unprotected_module_is_named_with_where_to_install(self):
        target = self.PACKAGE / "windows_controls.py"
        def refuse(path, tree=False):
            if path == target:
                raise Invalid("Windows provider rejected the operation or its state could not be read: untrusted file owner")
        with patch.object(control, "protected", refuse), self.assertRaisesRegex(
                Invalid, "^the wardbook code at " + re.escape(str(target)) + " is not protected from non-administrators "
                r"\(.*untrusted file owner\); install Wardbook in an administrator-owned location such as a folder under "
                "Program Files before running an elevated apply or rollback$"):
            control.check_code()

    def test_a_check_that_could_not_run_is_not_reported_as_an_unprotected_location(self):
        target = self.PACKAGE / "windows_controls.py"
        for failure in (Invalid("Windows provider rejected the operation or its state could not be read: Cannot invoke "
                                "method. Method invocation is supported only on core types in this language mode."),
                        OSError("powershell.exe not found"), subprocess.TimeoutExpired("powershell.exe", 180)):
            def broken(path, tree=False):
                if path == target:
                    raise failure
            with self.subTest(failure=type(failure).__name__), patch.object(control, "protected", broken), \
                    self.assertRaisesRegex(Invalid, "^the protection check of the wardbook code at " + re.escape(str(target))
                                           + " could not run .*this says nothing about whether the location is "
                                           "protected.*rollback_operation describes the manual steps$") as caught:
                control.check_code()
            self.assertNotIn("is not protected from non-administrators", str(caught.exception))

    def test_unelevated_planning_does_not_run_the_code_check(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(control, "check_code", side_effect=AssertionError), \
                patch.object(control, "elevated", lambda: False), \
                patch.object(win, "machine", lambda: dict(SmbAndAsrGuardTest.MACHINE)), \
                patch.object(win, "read", lambda i: {"value": None, "missing_keys": 1}), \
                patch.object(win, "observation", lambda i: {"basis": "configured registry value"}):
            plan = control.preview(SimpleNamespace(item="llmnr-off", output=Path(temp) / "p.json", evidence=None, signers=None),
                                   SmbAndAsrGuardTest().cfg("llmnr-off"))
        self.assertTrue(plan["change_needed"])

    def test_elevated_planning_runs_the_code_check_before_anything_is_read(self):
        refusal = Invalid("the wardbook code at X is not protected from non-administrators (untrusted file owner)")
        with tempfile.TemporaryDirectory() as temp, patch.object(control, "check_code", side_effect=refusal), \
                patch.object(control, "elevated", lambda: True), \
                patch.object(win, "machine", side_effect=AssertionError("read before the code check")), \
                self.assertRaisesRegex(Invalid, "is not protected from non-administrators"):
            control.preview(SimpleNamespace(item="llmnr-off", output=Path(temp) / "p.json", evidence=None, signers=None),
                            SmbAndAsrGuardTest().cfg("llmnr-off"))


OPENSSH = WINDOWS and Path(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe").is_file()
SEEDED = "2000-01-01T00:00:00.000000Z"  # when a test journal's first record was ingested: before every window


def seeded_journal(root):
    """The service journal a would-block report is built from, made on first use in a test's own folder: one record
    of no channel a report reads, ingested long ago, so that the journal does not start inside a report's window."""
    if not root.exists():
        journal.init(root)
        with patch.object(journal, "utc_now", return_value=SEEDED):
            journal.append(root, [{"key": "4" * 64, "class": "posture", "action": "posture_completed",
                                   "source": "posture", "record": "0", "occurred": SEEDED, "fields": {}}])
    return root


class StartLog:
    """Stands in for powershell.exe where the helper asks how Windows last started: the boot time Windows reports
    (LastBootUpTime, which a pause or a clock correction moves) and what the System log holds of the last start (the
    newest operating-system start event's time; the newest boot type event's time and BootType). Only restart()
    writes new events. None for started, or for typed with boot_type: the log holds no such event."""
    BEFORE, AFTER = "2000-01-01T08:00:00.0000000Z", "2999-01-01T08:00:00.0000000Z"  # as ToString('o') prints them
    STAMP = {BEFORE: "2000-01-01T08:00:00.000000Z", AFTER: "2999-01-01T08:00:00.000000Z"}  # as the helper records them

    def __init__(self):
        self.boot = self.started = self.typed = self.BEFORE
        self.boot_type = 0
        self.fault = None  # raised in place of an answer
        self.answer = None  # returned in place of the start records
        self.codeintegrity = []  # the rows win.context's query answers: {"id", "image"}, newest first
        self.asked = []  # the parameters of each such query
        self.context_fault = None  # raised in place of that query's answer

    def restart(self, at=AFTER, boot_type=0):
        self.boot = self.started = self.typed = at
        self.boot_type = boot_type

    def powershell(self, script, params=None):
        if "ProcessNameBuffer" in script:  # win.context: the CodeIntegrity events since the start
            self.asked.append(dict(params))
            if self.context_fault is not None:
                raise self.context_fault
            return {"read": len(self.codeintegrity), "rows": [dict(r) for r in self.codeintegrity]}
        if "LastBootUpTime" not in script:
            raise AssertionError("unexpected provider script: " + script[:80])
        if self.fault is not None:
            raise self.fault
        if "Get-WinEvent" not in script:  # control.boot_time: the boot time alone
            return self.boot
        if self.answer is not None:
            return self.answer
        return {"boot": self.boot, "started": self.started, "typed": self.typed, "boot_type": self.boot_type}


@unittest.skipUnless(OPENSSH, "Windows OpenSSH required")
class TransactionHarness(unittest.TestCase):
    """Signs real plans with throwaway keys and replaces the provider calls; holds no tests of its own."""
    ITEM = "llmnr-off"
    OBSERVED = {"basis": "configured registry value"}

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.keygen = shutil.which("ssh-keygen")
        self.key = self.tmp / "owner"
        self.ssh("-q", "-t", "ed25519", "-N", "", "-f", self.key)
        self.signers = self.tmp / "signers"
        self.signers.write_text(f'wardbook-owner namespaces="{",".join(control.NAMESPACES)}" '
                                + self.key.with_suffix(".pub").read_text())
        self.state = {"value": None, "missing_keys": 1}
        self.writes = []
        self.points = []
        self.recorded = []
        self.root = self.tmp / "ledger"
        self.machine = {"edition": "Professional", "build": 26100, "update": 7, "managed": False,
                        "target_id": TARGET, "virtual_model": True}
        self.cfg = self.config()
        self.admin = MagicMock()
        self.admin.windll.shell32.IsUserAnAdmin.return_value = 1
        self.observe = MagicMock(side_effect=lambda item: dict(self.OBSERVED))
        self.write = MagicMock(side_effect=self.apply_write)
        self.code = MagicMock()
        # What the helper reads for a would-block report, replaced: no real journal, Office folder, registry value or
        # exclusion list is read by any test. The journal is made when a plan first needs it (journal_for_plan).
        self.journal = self.tmp / "journal"
        self.office, self.sac = True, False
        self.exclusions = MagicMock(return_value=0)
        for target, name, value in (
            (control, "check_code", self.code),
            (win, "machine", lambda: dict(self.machine)), (win, "read", lambda item: dict(self.state)),
            (win, "write", self.write), (win, "observation", self.observe),
            (control, "ledger", self.ledger), (control, "recovery_point", self.restore_point),
            (control, "summary_folder", self.summary_folder),
            # the readings only an administrator can make: tests/test_control_summary.py reads them through doubles
            (control, "admin_readings", lambda folder, earlier: {}),
            (control, "ctypes", self.admin), (win, "powershell_language", lambda: {"mode": "FullLanguage", "reason": None}),
            (control, "office_installed", lambda: self.office), (control, "smart_app_control", lambda: self.sac),
            (win, "exclusion_count", self.exclusions),
        ):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def ssh(self, *args):
        subprocess.run([self.keygen, *map(str, args)], check=True, capture_output=True, timeout=20)

    def config(self, environment="guest", target=TARGET, items=None):
        return config.Config("c" * 64, "windows", frozenset(), 1024, {}, {},
                             controls={"environment": environment, "target_id": target,
                                       "items": items or {self.ITEM: "harden"}})

    def apply_write(self, item, state):
        self.writes.append((item, dict(state)))
        self.state = dict(state)
        return 0

    def provider_double(self, script, params=None):
        """Stand-in for the Windows provider as control.ledger uses it: answers the ProgramFiles lookup, models
        secure directory creation (exclusive, never over an existing path) and ACL inspection (the path must exist)."""
        self.provider_calls.append((script, dict(params or {})))
        if "GetFolderPath('ProgramFiles')" in script:
            return str(self.tmp)
        if "DirectoryInfo" in script and ".Create($acl)" in script:
            Path(params["path"]).mkdir(parents=False, exist_ok=False)
            return None
        if "Inspect-Object" in script:
            if not Path(params["path"]).exists():
                raise Invalid("Windows provider rejected the operation or its state could not be read: no such path")
            return None
        raise AssertionError("unexpected provider script: " + script[:80])

    def provider_steps(self):
        """The provider calls made so far, reduced to (kind, path, tree) in order."""
        steps = []
        for script, params in self.provider_calls:
            if "GetFolderPath" in script:
                steps.append(("locate", None, None))
            elif ".Create($acl)" in script:
                steps.append(("create", params["path"], None))
            else:
                steps.append(("inspect", params["path"], params["tree"]))
        return steps

    def real_ledger(self):
        """Use control.ledger itself over a provider double that models locating, securely creating and inspecting."""
        self.provider_calls = []
        self.locate = MagicMock(side_effect=self.provider_double)
        for target, name, value in ((control, "ledger", REAL_LEDGER), (win, "powershell", self.locate)):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        return self.tmp / "WardbookControlLedger"

    def ledger(self, create=False):
        if not self.root.exists():
            if not create:
                raise Invalid("control ledger directory is absent")  # as control.ledger says it
            journal.init(self.root)
        journal.identity(self.root)
        return self.root

    def summary_folder(self, root):
        path = root.parent / control.SUMMARY_FOLDER
        path.mkdir(exist_ok=True)
        return path

    def restore_point(self, plan_id, direction, recorded=()):
        self.points.append(direction)
        self.recorded.append(list(recorded))
        if recorded:
            return {**{k: recorded[0][k] for k in ("sequence", "description", "created")}, "obtained": "reused"}
        return {"sequence": len(self.points), "description": "Wardbook-" + direction + "-" + plan_id,
                "created": "2026-11-29T10:00:00Z", "obtained": "created"}

    PLAN_ELEVATED = False  # plans are made from an unelevated console; an elevated plan also runs the code check

    def journal_for_plan(self):
        return seeded_journal(self.journal)

    def plan(self, name="plan.json", cfg=None, evidence=None, guest_plan=None, journal=True, elevated=None):
        """A signed plan. A plan that carries a would-block report (a stronger Defender mode, LSA protection) is made
        as control-plan requires it: elevated and with --journal. journal=False, elevated=False: without them."""
        path = self.tmp / name
        cfg = cfg or self.cfg
        reported = wouldblock.required(self.ITEM, cfg.controls.get("items", {}).get(self.ITEM))
        if elevated is None:
            elevated = self.PLAN_ELEVATED or reported
        if reported and journal:
            self.journal_for_plan()
        with patch.object(control, "elevated", lambda: elevated):
            control.preview(SimpleNamespace(item=self.ITEM, output=path, evidence=evidence, guest_plan=guest_plan,
                                            signers=self.signers, journal=self.journal if journal else None), cfg)
        return self.sign(path)

    def sign(self, path):
        signature = Path(str(path) + ".sig")
        signature.unlink(missing_ok=True)
        self.ssh("-Y", "sign", "-f", self.key, "-n", "wardbook-control-v1", path)
        return path

    def run_plan(self, path, command="control-apply", approve=None, cfg=None, **more):
        args = SimpleNamespace(**{"plan": path, "approve": approve or sha(path.read_bytes()), "signers": self.signers,
                                  "command": command, "evidence": None, "journal": self.journal, **more})
        return control.transaction(args, cfg or self.cfg)

    def actions(self):
        return [r["evidence"]["action"] for r in journal.inspect(self.root, include_events=True).events]


@unittest.skipUnless(OPENSSH, "Windows OpenSSH required")
class TransactionTest(TransactionHarness):
    def test_preview_writes_a_reviewable_plan_and_changes_nothing(self):
        path = self.plan()
        doc = parse(path.read_bytes())
        self.assertEqual({"value": None, "missing_keys": 1}, doc["contract"]["before"])
        self.assertEqual({"value": 0, "missing_keys": 0}, doc["contract"]["after"])
        self.assertEqual("EnableMulticast", doc["forward_operation"]["name"])
        self.assertEqual({"value": None, "missing_keys": 1}, {k: doc["rollback_operation"][k] for k in ("value", "missing_keys")})
        self.assertEqual([], self.writes)
        self.assertFalse(self.root.exists())
        with self.assertRaises(FileExistsError):
            control.preview(SimpleNamespace(item=self.ITEM, output=path, evidence=None, signers=self.signers), self.cfg)

    def test_apply_records_intent_before_writing_and_result_after(self):
        result = self.run_plan(self.plan())
        self.assertEqual("apply_configured", result["status"])
        self.assertEqual({"value": 0, "missing_keys": 0}, self.state)
        self.assertEqual(["apply_intent", "apply_configured"], self.actions())
        self.assertEqual(["apply"], self.points)
        self.assertEqual("policy-refresh", result["activation"])
        journal.inspect(self.root)

    def test_a_plan_changed_and_signed_again_under_its_transaction_id_is_refused_with_the_way_out(self):
        path = self.plan()
        self.assertEqual("apply_configured", self.run_plan(path)["status"])
        tx, recorded = parse(path.read_bytes())["transaction"], sha(path.read_bytes())
        kept = self.tmp / "kept.json"
        kept.write_bytes(path.read_bytes())
        Path(str(kept) + ".sig").write_bytes(Path(str(path) + ".sig").read_bytes())
        # What an editor that rewrites line endings leaves: the same plan, other bytes, signed again.
        path.write_bytes(path.read_bytes().rstrip(b"\n") + b"\r\n")
        self.sign(path)
        self.assertEqual(tx, parse(path.read_bytes())["transaction"])
        said = ("transaction identity was reused: the control ledger recorded transaction " + tx + " for a plan file with "
                "SHA-256 " + recorded + ", and this plan file has SHA-256 " + sha(path.read_bytes()) + ". For an apply, make "
                "a new plan. For a rollback, use the plan file whose SHA-256 the ledger recorded for that transaction ("
                + recorded + "), or undo the change by hand from the signed plan's rollback_operation")
        for command in ("control-apply", "control-rollback"):
            with self.subTest(command=command):
                with self.assertRaises(Invalid) as caught:
                    self.run_plan(path, command)
                self.assertEqual(said, str(caught.exception))
        self.assertEqual((1, ["apply_intent", "apply_configured"]), (len(self.writes), self.actions()))
        # The way out the message names for a rollback: the plan file the ledger recorded.
        self.assertEqual("rollback_configured", self.run_plan(kept, "control-rollback")["status"])

    def test_repeating_a_finished_apply_writes_nothing_more(self):
        path = self.plan()
        self.run_plan(path)
        again = self.run_plan(path)
        self.assertEqual("apply_configured", again["status"])
        self.assertEqual(1, len(self.writes))
        self.assertEqual(["apply_intent", "apply_configured"], self.actions())

    def test_rollback_restores_the_recorded_state_and_blocks_reapply(self):
        path = self.plan()
        self.run_plan(path)
        result = self.run_plan(path, "control-rollback")
        self.assertEqual("rollback_configured", result["status"])
        self.assertEqual({"value": None, "missing_keys": 1}, self.state)
        self.assertEqual(["apply_intent", "apply_configured", "rollback_intent", "rollback_configured"], self.actions())
        with self.assertRaisesRegex(Invalid, "cannot be reapplied"):
            self.run_plan(path)
        self.assertEqual(2, len(self.writes))

    def test_rollback_survives_updates_and_config_or_helper_changes(self):
        real = control.release_digest()
        no_controls = config.Config("c" * 64, "windows", frozenset(), 1024, {}, {})
        cases = [("update", {"update": 8}, None, real), ("build", {"build": 26200}, None, real),
                 ("managed", {"managed": True}, None, real), ("edition", {"edition": "Core"}, None, real),
                 ("revision", {}, config.Config("d" * 64, "windows", frozenset(), 1024, {}, {}, controls=self.cfg.controls), real),
                 ("helper", {}, None, "f" * 64), ("item removed", {}, self.config(items={"autorun-off": "harden"}), real),
                 ("no controls", {}, no_controls, real)]
        for i, (name, change, cfg, helper) in enumerate(cases):
            with self.subTest(name=name):
                path = self.plan(f"drift-{i}.json")
                self.run_plan(path)
                saved = dict(self.machine)
                self.machine.update(change)
                try:
                    with patch.object(control, "release_digest", lambda: helper):
                        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback", cfg=cfg)["status"])
                finally:
                    self.machine = saved
                self.assertEqual({"value": None, "missing_keys": 1}, self.state)

    def test_rollback_on_another_machine_is_refused(self):
        path = self.plan()
        self.run_plan(path)
        self.machine["target_id"] = "cd" * 32
        with self.assertRaisesRegex(Invalid, "machine the plan was reviewed for"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(1, len(self.writes))

    def applied_with_real_ledger(self):
        root = self.real_ledger()
        path = self.plan()
        self.run_plan(path)
        self.assertTrue((root / "identity.json").is_file())
        return path, root

    def test_lost_ledger_refuses_rollback_and_points_to_the_manual_steps(self):
        path, root = self.applied_with_real_ledger()
        shutil.rmtree(root)
        with self.assertRaisesRegex(Invalid, "^control ledger directory is absent, " + re.escape(MANUAL) + "$"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(1, len(self.writes))

    def test_unreadable_ledger_identity_refuses_rollback(self):
        path, root = self.applied_with_real_ledger()
        (root / "identity.json").write_bytes(b"{}")
        with self.assertRaisesRegex(Invalid, "^control ledger is present but unreadable or fails verification, "
                                    + re.escape(MANUAL) + "$"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(1, len(self.writes))

    def test_damaged_ledger_segment_refuses_rollback(self):
        path, root = self.applied_with_real_ledger()
        segment = sorted(root.glob("*.seg"))[-1]
        raw = bytearray(segment.read_bytes())
        raw[-1] ^= 0xFF
        segment.write_bytes(bytes(raw))
        with self.assertRaisesRegex(Invalid, "^control ledger is present but unreadable or fails verification, "
                                    + re.escape(MANUAL) + "$"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(1, len(self.writes))

    def test_failed_ledger_lookup_is_not_reported_as_a_missing_ledger(self):
        path, root = self.applied_with_real_ledger()
        self.locate.side_effect = Invalid("Windows provider rejected the operation or its state could not be read: boom")
        with self.assertRaisesRegex(Invalid, "^the provider call that locates the control ledger failed "
                                    r"\(Windows provider rejected .*: boom\), " + re.escape(MANUAL) + "$"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(1, len(self.writes))
        self.assertTrue(root.is_dir())

    def test_first_apply_creates_the_ledger_through_the_secure_routine_and_inspects_it(self):
        root = self.real_ledger()
        self.run_plan(self.plan())
        self.assertEqual([("locate", None, None), ("inspect", str(self.tmp), False), ("create", str(root), None),
                          ("inspect", str(root), True), ("inspect", str(root), True)], self.provider_steps()[:5])
        create = [s for s, _ in self.provider_calls if ".Create($acl)" in s][0]
        for fragment in ("SetAccessRuleProtection($true,$false)", "S-1-5-32-544", "S-1-5-18", "'FullControl'", "'Allow'"):
            self.assertIn(fragment, create)
        self.assertTrue((root / "identity.json").is_file())
        self.assertEqual(["apply_intent", "apply_configured"],
                         [r["evidence"]["action"] for r in journal.inspect(root, include_events=True).events])

    def test_an_existing_ledger_is_inspected_not_recreated(self):
        root = self.real_ledger()
        path = self.plan()
        self.run_plan(path)
        before = len(self.provider_calls)
        self.run_plan(path, "control-rollback")
        kinds = [k for k, _, _ in self.provider_steps()[before:]]
        self.assertNotIn("create", kinds)
        self.assertIn("inspect", kinds)
        self.assertTrue(root.is_dir())

    def test_a_failed_acl_inspection_stops_apply_before_any_ledger_or_setting_is_created(self):
        root = self.real_ledger()
        real = self.provider_double
        def refuse(script, params=None):
            if "Inspect-Object" in script:
                raise Invalid("Windows provider rejected the operation or its state could not be read: unsafe ACL")
            return real(script, params)
        self.locate.side_effect = refuse
        with self.assertRaisesRegex(Invalid, "unsafe ACL"):
            self.run_plan(self.plan())
        self.assertFalse(root.exists())
        self.assertEqual([], self.writes)

    def test_a_failed_acl_inspection_of_the_new_ledger_refuses_apply_before_any_write(self):
        self.real_ledger()
        real = self.provider_double
        def refuse_tree(script, params=None):
            if "Inspect-Object" in script and params.get("tree"):
                raise Invalid("Windows provider rejected the operation or its state could not be read: ledger ACL")
            return real(script, params)
        self.locate.side_effect = refuse_tree
        with self.assertRaisesRegex(Invalid, "ledger ACL"):
            self.run_plan(self.plan())
        self.assertEqual([], self.writes)

    def test_a_preexisting_ledger_without_identity_is_refused_for_apply_not_adopted(self):
        root = self.real_ledger()
        root.mkdir()
        with self.assertRaisesRegex(Invalid, "^control ledger is present but unreadable or fails verification$"):
            self.run_plan(self.plan())
        self.assertEqual([], self.writes)

    def test_rollback_completes_when_a_created_key_is_now_shared(self):
        path = self.plan()
        self.run_plan(path)
        retained = {"value": None, "missing_keys": 0}
        def shared(item, state):  # reg_write keeps the key another policy now uses
            self.writes.append((item, dict(state)))
            self.state = dict(retained)
            return 1
        self.write.side_effect = shared
        # Interrupted where the result is recorded: the ledger write. (The provider observation after the write no
        # longer interrupts a rollback; RollbackContextTest.)
        real, calls = journal.append, iter([OSError("interrupted before the result was recorded")])
        def flaky(root, events):
            fault = next(calls, None) if events[0]["action"] == "rollback_configured" else None
            if fault is not None:
                raise fault
            return real(root, events)
        with patch.object(journal, "append", flaky), self.assertRaises(OSError):
            self.run_plan(path, "control-rollback")
        self.assertEqual(retained, self.state)
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", retained), (result["status"], result["readback"]))
        self.assertEqual(3, len(self.writes))  # the retry reruns the idempotent write before judging
        events = [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]
        self.assertEqual(("rollback_configured", 1, False), (events[-1]["action"], events[-1]["fields"]["retained_keys"],
                                                             events[-1]["fields"]["key_already_absent"]))
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
        self.assertEqual(3, len(self.writes))

    def last_event(self):
        return journal.inspect(self.root, include_events=True).events[-1]["evidence"]

    def removes_empty_key(self, item, state):  # what reg_write does when nobody else uses the key
        self.writes.append((item, dict(state)))
        self.state = dict(state)
        return 0

    def test_rollback_after_a_failed_apply_removes_the_key_it_created(self):
        path = self.plan()
        def created_key_then_failed(item, state):
            self.writes.append((item, dict(state)))
            self.state = {"value": None, "missing_keys": 0}
            raise PermissionError("access denied")
        self.write.side_effect = created_key_then_failed
        with self.assertRaises(PermissionError):
            self.run_plan(path)
        self.write.side_effect = self.removes_empty_key
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", {"value": None, "missing_keys": 1}), (result["status"], result["readback"]))
        self.assertEqual(("llmnr-off", {"value": None, "missing_keys": 1}), self.writes[-1])
        fields = self.last_event()["fields"]
        self.assertEqual((0, False), (fields["retained_keys"], fields["key_already_absent"]))

    def test_rollback_after_only_the_value_was_deleted_still_writes(self):
        path = self.plan()
        self.run_plan(path)
        self.state = {"value": None, "missing_keys": 0}
        self.write.side_effect = self.removes_empty_key
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
        self.assertEqual(2, len(self.writes))
        self.assertEqual({"value": None, "missing_keys": 1}, self.state)
        self.assertEqual(0, self.last_event()["fields"]["retained_keys"])

    def test_rollback_completes_when_the_key_is_already_gone(self):
        self.state = {"value": None, "missing_keys": 0}
        path = self.plan()
        self.run_plan(path)
        self.state = {"value": None, "missing_keys": 1}  # someone deleted the key after the apply
        def nothing_to_delete(item, state):
            self.writes.append((item, dict(state)))
            return 0
        self.write.side_effect = nothing_to_delete
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", {"value": None, "missing_keys": 1}), (result["status"], result["readback"]))
        self.assertEqual(("llmnr-off", {"value": None, "missing_keys": 0}), self.writes[-1])
        fields = self.last_event()["fields"]
        self.assertEqual((0, True), (fields["retained_keys"], fields["key_already_absent"]))
        self.assertNotIn("warning", result)

    def test_rollback_of_virtualization_reports_a_firmware_lock(self):
        for item in ("vbs-enable", "hvci-enable"):
            for locked_at in (None, win.DG, win.HVCI):
                with self.subTest(item=item, locked_at=locked_at):
                    self.ITEM, self.cfg = item, self.config(items={item: "harden"})
                    self.state = {"value": 0, "missing_keys": 0}
                    lock = {}  # no lock; VBS is configured, which a memory integrity plan requires
                    with patch.object(win, "reg_read", lambda p, name: {
                            "value": 1 if name == "EnableVirtualizationBasedSecurity" else lock.get(p), "missing_keys": 0}):
                        path = self.plan(f"{item}-{locked_at is not None}-{locked_at == win.DG}.json")
                        self.run_plan(path)
                        if locked_at:
                            lock[locked_at] = 1  # the UEFI lock appeared after the apply
                        result = self.run_plan(path, "control-rollback")
                    self.assertEqual(("rollback_configured", {"value": 0, "missing_keys": 0}), (result["status"], self.state))
                    expected = {"device_guard_locked": 1 if locked_at == win.DG else None,
                                "hvci_locked": 1 if locked_at == win.HVCI else None}
                    fields = self.last_event()["fields"]
                    self.assertEqual(expected, result["firmware_lock"])
                    self.assertEqual((expected, result["warning"]), (fields["firmware_lock"], fields["warning"]))
                    if locked_at:
                        self.assertRegex(result["warning"], "UEFI.*may remain active until the lock is removed; "
                                                            "confirm the effective state after a reboot")
                    else:
                        self.assertIsNone(result["warning"])

    def test_rollback_is_offered_the_restore_point_recorded_by_its_apply(self):
        path = self.plan()
        applied = self.run_plan(path)["restore_point"]
        self.assertEqual("created", applied["obtained"])
        result = self.run_plan(path, "control-rollback")
        self.assertEqual([[], [applied]], self.recorded)
        self.assertEqual({**applied, "obtained": "reused"}, result["restore_point"])
        events = [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]
        self.assertEqual(applied, events[0]["fields"]["restore_point"])
        self.assertEqual("reused", events[2]["fields"]["restore_point"]["obtained"])

    def test_rollback_still_works_after_the_plan_has_expired(self):
        path = self.plan()
        self.run_plan(path)
        doc = parse(path.read_bytes())
        self.assertLess(datetime.fromisoformat(doc["expires"]) - datetime.fromisoformat(doc["created"]), timedelta(hours=3))
        late = datetime.now(timezone.utc) + timedelta(days=30)
        with patch.object(control, "datetime", MagicMock(now=lambda tz=None: late, fromisoformat=datetime.fromisoformat)):
            self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])

    def test_restricted_powershell_refuses_every_rollback_and_says_what_to_do(self):
        """Fail closed for a control other than App Control too: the helper's checks cannot run."""
        path = self.plan()
        self.run_plan(path)
        for probe, words in (({"mode": "ConstrainedLanguage", "reason": None}, "runs in ConstrainedLanguage mode"),
                             ({"mode": None, "reason": "Invalid: no output"}, "could not report its language mode")):
            with self.subTest(probe=probe), patch.object(win, "powershell_language", lambda: probe), \
                    self.assertRaises(Invalid) as caught:
                self.run_plan(path, "control-rollback")
            text = str(caught.exception)
            self.assertIn(words, text)
            self.assertTrue(text.endswith("; the helper's checks need it, so automatic rollback is refused; when Windows "
                                          "PowerShell is back in Full Language Mode, run the same command again; the "
                                          "signed plan's rollback_operation describes the manual steps"), text)
        self.assertEqual((1, ["apply_intent", "apply_configured"]), (len(self.writes), self.actions()))
        self.code.assert_called_once_with()  # only by the apply: a restricted rollback stops before the code check

    def test_rollback_needs_a_recorded_apply(self):
        path = self.plan()
        journal.init(self.root)
        with self.assertRaisesRegex(Invalid, "no local privileged apply intent.*manual steps"):
            self.run_plan(path, "control-rollback")
        self.assertEqual([], self.writes)

    def test_approval_digest_and_signature_are_both_required(self):
        path = self.plan()
        with self.assertRaisesRegex(Invalid, "approval digest differs"):
            self.run_plan(path, approve="0" * 64)
        path.write_bytes(path.read_bytes().replace(b'"value":0', b'"value":1'))
        with self.assertRaisesRegex(Invalid, "signature or trusted signer"):
            self.run_plan(path)
        self.assertEqual([], self.writes)

    def test_unmodified_plan_without_its_signature_is_refused(self):
        path = self.plan()
        Path(str(path) + ".sig").unlink()
        with self.assertRaisesRegex(Invalid, "signature or trusted signer"):
            self.run_plan(path)
        self.assertEqual([], self.writes)
        self.assertFalse(self.root.exists())

    def test_unmodified_plan_signed_by_an_untrusted_key_is_refused(self):
        path = self.plan()
        other = self.tmp / "intruder"
        self.ssh("-q", "-t", "ed25519", "-N", "", "-f", other)
        Path(str(path) + ".sig").unlink()
        self.ssh("-Y", "sign", "-f", other, "-n", "wardbook-control-v1", path)
        with self.assertRaisesRegex(Invalid, "signature or trusted signer"):
            self.run_plan(path)
        self.assertEqual([], self.writes)
        self.assertFalse(self.root.exists())

    def test_a_signed_plan_cannot_carry_a_different_operation(self):
        path = self.plan()
        doc = parse(path.read_bytes())
        doc["forward_operation"]["name"] = "SomethingElse"
        path.write_bytes(canonical(doc) + b"\n")
        with self.assertRaisesRegex(Invalid, "allowlisted implementation"):
            self.run_plan(self.sign(path))
        doc = parse(path.read_bytes())
        doc["forward_operation"]["name"] = "EnableMulticast"
        doc["contract"]["after"] = {"value": 1, "missing_keys": 0}
        path.write_bytes(canonical(doc) + b"\n")
        with self.assertRaisesRegex(Invalid, "allowlisted implementation"):
            self.run_plan(self.sign(path))
        self.assertEqual([], self.writes)

    def test_expired_plan_is_refused(self):
        path = self.plan()
        doc = parse(path.read_bytes())
        past = datetime.now(timezone.utc) - timedelta(hours=5)
        doc["created"], doc["expires"] = past.isoformat(), (past + timedelta(hours=2)).isoformat()
        path.write_bytes(canonical(doc) + b"\n")
        with self.assertRaisesRegex(Invalid, "validity interval"):
            self.run_plan(self.sign(path))
        self.assertEqual([], self.writes)

    def test_changed_pre_state_is_never_overwritten(self):
        path = self.plan()
        self.state = {"value": 1, "missing_keys": 0}
        with self.assertRaisesRegex(Invalid, "pre-state changed"):
            self.run_plan(path)
        self.assertEqual([], self.writes)
        self.assertEqual([], self.points)

    def test_changed_provider_state_is_refused(self):
        path = self.plan()
        self.observe.side_effect = lambda item: {"basis": "something else"}
        with self.assertRaisesRegex(Invalid, "provider state changed"):
            self.run_plan(path)
        self.assertEqual([], self.writes)

    def test_failed_write_is_journaled_and_reported_as_the_original_error(self):
        path = self.plan()
        self.write.side_effect = PermissionError("access denied")
        with self.assertRaises(PermissionError):
            self.run_plan(path)
        self.assertEqual(["apply_intent", "apply_write_error"], self.actions())
        self.assertEqual({"value": None, "missing_keys": 1}, self.state)

    def test_readback_mismatch_is_journaled(self):
        path = self.plan()
        self.write.side_effect = lambda item, state: None
        with self.assertRaisesRegex(Invalid, "configured readback differs"):
            self.run_plan(path)
        self.assertEqual(["apply_intent", "apply_readback_mismatch"], self.actions())

    def test_interrupted_apply_resumes_without_a_second_write(self):
        path = self.plan()
        calls = iter([dict(self.OBSERVED), OSError("interrupted before the result was recorded")])
        def flaky(item):
            value = next(calls, dict(self.OBSERVED))
            if isinstance(value, Exception):
                raise value
            return value
        self.observe.side_effect = flaky
        # The write is made and read back when the observation fails: the error says so, and what to run next.
        with self.assertRaisesRegex(Invalid, APPLIED_UNOBSERVED.format("OSError: interrupted before the result was "
                                                                       "recorded")) as caught:
            self.run_plan(path)
        self.assertIsInstance(caught.exception.__cause__, OSError)
        self.assertEqual(["apply_intent"], self.actions())
        self.assertEqual({"value": 0, "missing_keys": 0}, self.state)
        result = self.run_plan(path)
        self.assertEqual("apply_configured", result["status"])
        self.assertEqual(1, len(self.writes))
        self.assertEqual(["apply_intent", "apply_configured"], self.actions())
        self.assertEqual(["apply"], self.points)
        self.assertEqual("recorded", result["restore_point"]["obtained"])
        self.assertEqual("Wardbook-apply-" + parse(path.read_bytes())["transaction"], result["restore_point"]["description"])

    def test_elevation_is_required(self):
        path = self.plan()
        self.admin.windll.shell32.IsUserAnAdmin.return_value = 0
        with self.assertRaisesRegex(Invalid, "elevated administrator"):
            self.run_plan(path)
        self.assertEqual([], self.writes)
        self.code.assert_not_called()

    def test_unprotected_code_refuses_elevated_apply_and_rollback_before_anything_else(self):
        path = self.plan()
        self.run_plan(path)
        self.code.assert_called_once_with()
        refusal = Invalid("the wardbook code at X is not protected from non-administrators (owner); install Wardbook in "
                          "an administrator-owned location such as a folder under Program Files before running an "
                          "elevated apply or rollback")
        self.code.side_effect = refusal
        for command, cfg in (("control-apply", self.config(environment="production")), ("control-rollback", None)):
            with self.subTest(command=command), patch.object(control, "load_plan", side_effect=AssertionError), \
                    self.assertRaisesRegex(Invalid, "^the wardbook code at X is not protected.*Program Files"):
                control.transaction(SimpleNamespace(plan=path, approve=sha(path.read_bytes()), signers=self.signers,
                                                    command=command, evidence=None), cfg)
        self.assertEqual(1, len(self.writes))
        self.assertEqual(["apply_intent", "apply_configured"], self.actions())

    def test_a_signers_file_without_control_namespaces_is_refused_before_verification(self):
        path = self.plan()
        pub = self.key.with_suffix(".pub").read_text()
        for text in ("wardbook-owner " + pub, f'wardbook-owner namespaces="{ALL}" {pub}wardbook-owner {pub}',
                     f'wardbook-owner namespaces="wardbook-control-v1,wardbook-checkpoint-v1" {pub}'):
            with self.subTest(text=text):
                self.signers.write_text(text)
                with patch.object(config, "signature", side_effect=AssertionError), \
                        self.assertRaisesRegex(Invalid, re.escape(NEEDS) + "$"):
                    self.run_plan(path)
        self.assertEqual([], self.writes)

    def test_ssh_keygen_enforces_the_namespaces_option(self):
        path = self.plan()
        self.signers.write_text('wardbook-owner namespaces="wardbook-config-v1" ' + self.key.with_suffix(".pub").read_text())
        with self.assertRaisesRegex(Invalid, "signature or trusted signer"):
            self.run_plan(path)
        self.assertEqual([], self.writes)

    def receipt(self, name, stream, entries, transaction="11111111-1111-4111-8111-111111111111"):
        path = self.tmp / name
        path.write_bytes(canonical({"type": control.RECEIPT, "stream": stream, "transaction": transaction,
                                    "plan_sha256": "a" * 64, "item": "llmnr-off", "entries": entries}) + b"\n")
        Path(str(path) + ".sig").unlink(missing_ok=True)
        self.ssh("-Y", "sign", "-f", self.key, "-n", control.RECEIPT, path)
        return path

    def ingest(self, path, audit):
        with patch.object(control, "protected") as protected:
            result = control.ingest_receipt(SimpleNamespace(journal=audit, receipt=path, signers=self.signers))
        self.assertEqual([self.signers, self.signers.absolute().parent], [c.args[0] for c in protected.call_args_list])
        return result

    def test_ingest_applies_the_signers_checks(self):
        audit = self.tmp / "audit"
        journal.init(audit)
        path = self.receipt("r.json", str(journal.identity(audit)["stream"]),
                            [{"seq": "1", "occurred": "2026-11-29T10:00:00Z", "action": "apply_intent"}])
        with patch.object(control, "protected", side_effect=Invalid("untrusted access to control input or ledger")), \
                self.assertRaisesRegex(Invalid, "^untrusted access to control input or ledger$"):
            control.ingest_receipt(SimpleNamespace(journal=audit, receipt=path, signers=self.signers))
        self.signers.write_text("wardbook-owner " + self.key.with_suffix(".pub").read_text())
        with patch.object(control, "protected"), self.assertRaisesRegex(Invalid, re.escape(NEEDS) + "$"):
            control.ingest_receipt(SimpleNamespace(journal=audit, receipt=path, signers=self.signers))
        self.assertEqual([], journal.inspect(audit, include_events=True).events)

    def test_ingest_deduplicates_by_receipt_digest_and_keeps_both_receipts_that_share_a_sequence(self):
        audit = self.tmp / "audit"
        journal.init(audit)
        stream = "22222222-2222-4222-8222-222222222222"
        genuine = self.receipt("genuine.json", stream, [
            {"seq": "1", "occurred": "2026-11-29T10:00:00Z", "action": "apply_intent"},
            {"seq": "2", "occurred": "2026-11-29T10:01:00Z", "action": "apply_configured"}])
        first = self.ingest(genuine, audit)
        self.assertEqual((2, 0, 0), (first["accepted"], first["duplicates"], first["conflicts"]))
        again = self.ingest(genuine, audit)
        self.assertEqual((0, 2, 0), (again["accepted"], again["duplicates"], again["conflicts"]))
        reused = self.receipt("reused.json", stream, [{"seq": "1", "occurred": "2026-11-29T09:00:00Z",
                                                        "action": "rollback_configured"}],
                              transaction="33333333-3333-4333-8333-333333333333")
        clash = self.ingest(reused, audit)
        self.assertEqual((3, 0, 0), (clash["accepted"], clash["duplicates"], clash["conflicts"]))
        repeat = self.ingest(reused, audit)
        self.assertEqual((0, 3, 0), (repeat["accepted"], repeat["duplicates"], repeat["conflicts"]))
        # The genuine receipt again: its two entries and the two conflict marks it re-derives are all duplicates.
        self.assertEqual((0, 4, 0), tuple(self.ingest(genuine, audit)[k] for k in ("accepted", "duplicates", "conflicts")))
        events = [r["evidence"] for r in journal.inspect(audit, include_events=True).events]
        g, r = sha(genuine.read_bytes()), sha(reused.read_bytes())
        kept = {(e["fields"]["receipt_sha256"], e["fields"]["source_sequence"], e["action"])
                for e in events if e["action"] != "receipt_conflict"}
        self.assertEqual({(g, "1", "apply_intent"), (g, "2", "apply_configured"), (r, "1", "rollback_configured")}, kept)
        self.assertFalse(any("conflict" in e for e in events))
        marks = {(e["record"], e["fields"]["receipt_sha256"], e["fields"]["conflicting_receipt_sha256"],
                  e["fields"]["source_stream"], e["fields"]["source_sequence"]) for e in events if e["action"] == "receipt_conflict"}
        self.assertEqual({("11111111-1111-4111-8111-111111111111", g, r, stream, "1"),
                          ("33333333-3333-4333-8333-333333333333", r, g, stream, "1")}, marks)
        self.assertEqual(5, len(events))

    def test_target_and_selection_guards(self):
        path = self.plan()
        for change, guard in (({"managed": True}, "local policy management"), ({"target_id": "cd" * 32}, "target differs"),
                              ({"edition": "Core"}, "target differs"), ({"build": 19045}, "target differs"),
                              ({"virtual_model": False}, "guest rehearsal"), ({"update": 8}, "runtime, target or signed")):
            with self.subTest(change=change):
                saved = dict(self.machine)
                self.machine.update(change)
                with self.assertRaisesRegex(Invalid, guard):
                    self.run_plan(path)
                self.machine = saved
        with self.assertRaisesRegex(Invalid, "item not selected"):
            self.run_plan(path, cfg=self.config(items={"autorun-off": "harden"}))
        with self.assertRaisesRegex(Invalid, "runtime, target or signed"):
            self.run_plan(path, cfg=config.Config("d" * 64, "windows", frozenset(), 1024, {}, {}, controls=self.cfg.controls))
        self.assertEqual([], self.writes)

    def test_production_needs_signed_guest_evidence(self):
        production = self.config(environment="production")
        self.machine["virtual_model"] = False
        with self.assertRaisesRegex(Invalid, "requires signed guest rollback"):
            self.plan("prod.json", cfg=production)
        self.assertFalse((self.tmp / "prod.json").exists())

    PRODUCTION = "cd" * 32

    def production(self):
        """A genuine signed guest plan from the guest machine, then the production machine and config."""
        guest = self.plan("guest-plan.json")
        self.machine.update(target_id=self.PRODUCTION, virtual_model=False)
        return guest, self.config(environment="production", target=self.PRODUCTION)

    def evidence(self, guest, name, **changes):
        plan = parse(guest.read_bytes())
        seen = {"matches": True, "readback": {}, "provider": dict(self.OBSERVED), "boot": None}
        doc = {"type": "wardbook-control-evidence-v1", "contract": plan["contract"], "outcome": "rollback-observed",
               "provider_before": dict(self.OBSERVED), "guest_transaction": plan["transaction"],
               "guest_plan_sha256": sha(guest.read_bytes()), "ledger_tip": "f" * 64,
               "observations": {"apply": dict(seen), "rollback": dict(seen)},
               "workloads_reviewed": True, "workload_report_sha256": "e" * 64}
        doc.update(changes)
        path = self.tmp / name
        path.write_bytes(canonical(doc))
        Path(str(path) + ".sig").unlink(missing_ok=True)
        self.ssh("-Y", "sign", "-f", self.key, "-n", "wardbook-control-evidence-v1", path)
        return path

    def altered_guest(self, guest, name, edit):
        doc = parse(guest.read_bytes())
        edit(doc)
        path = self.tmp / name
        path.write_bytes(canonical(doc) + b"\n")
        return self.sign(path)

    def refused_production_plan(self, guard, evidence, guest_plan, cfg):
        with self.assertRaisesRegex(Invalid, guard):
            self.plan("refused.json", cfg=cfg, evidence=evidence, guest_plan=guest_plan)
        self.assertFalse((self.tmp / "refused.json").exists())

    def test_evidence_whose_observations_differ_only_in_context_or_same_as_before_is_judged_the_same(self):
        """What control-observe now records beside an observation (context, context_warning, same_as_before) is read
        by nothing: checked_proof reads matches and deviation, so the same production plan is made from either."""
        guest, production = self.production()
        seen = {"matches": True, "readback": {}, "provider": dict(self.OBSERVED), "boot": None}
        more = {"apply": {**seen, "context": {"since": "2026-11-29T10:00:00.000000Z", "counts": {"3033": 2}}},
                "rollback": {**seen, "same_as_before": False, "context": None, "context_warning": "not read"}}
        plain, extended = self.evidence(guest, "plain.json"), self.evidence(guest, "extended.json", observations=more)
        made = []
        for name, evidence in (("plain", plain), ("extended", extended)):
            args = SimpleNamespace(evidence=evidence, guest_plan=guest, signers=self.signers)
            contract = parse(guest.read_bytes())["contract"]
            self.assertEqual((sha(evidence.read_bytes()), []),
                             control.checked_proof(args, contract, dict(self.OBSERVED), dict(self.machine)))
            path = self.plan(name + "-prod.json", cfg=production, evidence=evidence, guest_plan=guest)
            made.append({k: v for k, v in parse(path.read_bytes()).items()
                         if k not in ("transaction", "created", "expires", "restore_proof_sha256")})
        self.assertEqual(made[0], made[1])

    def test_a_rollback_observation_says_whether_the_provider_state_is_the_one_before_and_refuses_on_neither(self):
        path = self.plan()
        self.run_plan(path)
        self.run_plan(path, "control-rollback")
        args = SimpleNamespace(command="control-observe", plan=path, approve=sha(path.read_bytes()),
                               signers=self.signers, phase="rollback")
        self.assertEqual((True, True), tuple(control.report(args)[k] for k in ("matches", "same_as_before")))
        self.observe.side_effect = lambda item: {"basis": "another provider state"}
        seen = control.report(args)
        self.assertEqual((True, False, {"basis": "another provider state"}),
                         (seen["matches"], seen["same_as_before"], seen["provider"]))
        recorded = [r["evidence"] for r in journal.inspect(self.root, include_events=True).events][-2:]
        self.assertEqual([("rollback_observation", True), ("rollback_observation", False)],
                         [(r["action"], r["fields"]["same_as_before"]) for r in recorded])
        # An apply observation has no such field: the provider state after an apply is not the one before it.
        other = self.plan("other.json")
        self.run_plan(other)
        args.plan, args.approve, args.phase = other, sha(other.read_bytes()), "apply"
        self.assertNotIn("same_as_before", control.report(args))

    def test_production_accepts_a_genuine_guest_plan_and_evidence_for_plan_and_apply(self):
        guest, production = self.production()
        good = self.evidence(guest, "good.json")
        path = self.plan("prod.json", cfg=production, evidence=good, guest_plan=guest)
        self.assertEqual(sha(good.read_bytes()), parse(path.read_bytes())["restore_proof_sha256"])
        args = SimpleNamespace(plan=path, approve=sha(path.read_bytes()), signers=self.signers,
                               command="control-apply", evidence=good, guest_plan=guest)
        self.assertEqual("apply_configured", control.transaction(args, production)["status"])

    def test_production_evidence_must_cover_contract_outcome_workloads_and_report(self):
        guest, production = self.production()
        contract = parse(guest.read_bytes())["contract"]
        for name, changes, guard in (("no-rollback.json", {"outcome": "applied"}, "does not cover"),
                                     ("no-workloads.json", {"workloads_reviewed": False}, "does not cover"),
                                     ("other-build.json", {"contract": {**contract, "build": 22631}}, "does not cover"),
                                     ("other-provider.json", {"provider_before": {"basis": "x"}}, "does not cover"),
                                     ("bad-report.json", {"workload_report_sha256": "short"}, "workload report digest")):
            with self.subTest(name=name):
                self.refused_production_plan(guard, self.evidence(guest, name, **changes), guest, production)

    def test_production_refuses_evidence_without_its_guest_plan(self):
        guest, production = self.production()
        self.refused_production_plan(r"^production planning requires the signed guest plan named by the evidence \(--guest-plan\)$",
                                     self.evidence(guest, "e.json"), None, production)

    def test_production_refuses_evidence_without_both_observations(self):
        guest, production = self.production()
        seen = {"matches": True}
        for name, observations in (("none.json", None), ("apply-only.json", {"apply": seen}),
                                   ("rollback-only.json", {"rollback": seen}), ("list.json", [seen, seen])):
            with self.subTest(name=name):
                self.refused_production_plan("^signed evidence lacks the post-apply and post-rollback observations$",
                                             self.evidence(guest, name, observations=observations), guest, production)

    def test_production_refuses_any_observation_that_does_not_match(self):
        guest, production = self.production()
        seen = {"matches": True}
        for name, observations in (("apply.json", {"apply": {"matches": False}, "rollback": seen}),
                                   ("rollback.json", {"apply": seen, "rollback": {"matches": False}}),
                                   ("truthy.json", {"apply": {"matches": 1}, "rollback": seen}),
                                   ("extra.json", {"apply": seen, "rollback": seen, "reboot": {"matches": False}})):
            with self.subTest(name=name):
                self.refused_production_plan("^signed evidence records an observation that does not match its expected state$",
                                             self.evidence(guest, name, observations=observations), guest, production)

    def test_production_refuses_evidence_with_a_deviation_for_a_control_that_has_none(self):
        guest, production = self.production()
        seen = {"matches": True, "readback": {}, "provider": dict(self.OBSERVED), "boot": None}
        odd = {"expected": {}, "found": {}, "statement": "restored"}
        self.refused_production_plan("^signed evidence records a deviation in its rollback observation that this helper "
                                     "does not produce", self.evidence(guest, "d.json", observations={
                                         "apply": seen, "rollback": {**seen, "deviation": odd}}), guest, production)

    def test_production_refuses_an_unsigned_or_untrusted_guest_plan(self):
        guest, production = self.production()
        evidence = self.evidence(guest, "e.json")
        Path(str(guest) + ".sig").unlink()
        self.refused_production_plan("signature or trusted signer", evidence, guest, production)
        other = self.tmp / "intruder"
        self.ssh("-q", "-t", "ed25519", "-N", "", "-f", other)
        self.ssh("-Y", "sign", "-f", other, "-n", "wardbook-control-v1", guest)
        self.refused_production_plan("signature or trusted signer", evidence, guest, production)

    def test_production_refuses_a_guest_plan_the_evidence_does_not_name(self):
        guest, production = self.production()
        self.refused_production_plan("^guest plan digest differs from the evidence's guest_plan_sha256$",
                                     self.evidence(guest, "e.json", guest_plan_sha256="0" * 64), guest, production)
        other = self.altered_guest(guest, "other-guest.json", lambda d: d.update(transaction="0" * 8 + d["transaction"][8:]))
        self.refused_production_plan("^guest plan digest differs from the evidence's guest_plan_sha256$",
                                     self.evidence(guest, "e2.json"), other, production)

    def refused_guest_variant(self, guard, edit, prepared=None):
        guest, production = prepared or self.production()
        altered = self.altered_guest(guest, "altered-guest.json", edit)
        self.refused_production_plan(guard, self.evidence(altered, "altered.json", contract=parse(guest.read_bytes())["contract"]),
                                     altered, production)

    def test_production_refuses_a_guest_plan_not_made_for_the_guest_environment(self):
        self.refused_guest_variant("^guest plan was not prepared for the guest environment$",
                                   lambda d: d.update(environment="production"))

    def test_production_refuses_a_guest_plan_whose_target_is_not_a_virtual_machine(self):
        self.refused_guest_variant("^guest plan target is not an identified virtual machine$",
                                   lambda d: d["target"].update(virtual_model=False))

    def test_production_refuses_a_guest_plan_made_on_the_production_machine(self):
        self.refused_guest_variant("^guest plan was prepared on this production machine, not a disposable guest$",
                                   lambda d: d["target"].update(target_id=self.PRODUCTION))

    def test_production_refuses_a_guest_plan_with_another_contract(self):
        prepared = self.production()
        for field, value in (("control", "autorun-off"), ("mode", "audit"), ("build", 22631), ("update", 8),
                             ("edition", "ProfessionalN"), ("before", {"value": 1, "missing_keys": 0}),
                             ("after", {"value": 1, "missing_keys": 0}), ("helper_sha256", "f" * 64)):
            with self.subTest(field=field):
                self.refused_guest_variant("^guest plan contract differs from the production contract$",
                                           lambda d: d["contract"].update({field: value}), prepared)

    def test_production_apply_also_requires_the_guest_plan(self):
        guest, production = self.production()
        good = self.evidence(guest, "good.json")
        path = self.plan("prod.json", cfg=production, evidence=good, guest_plan=guest)
        other = self.altered_guest(guest, "made-here.json", lambda d: d["target"].update(target_id=self.PRODUCTION))
        for guest_plan, guard in ((None, "requires the signed guest plan"), (other, "guest plan digest differs")):
            with self.subTest(guest_plan=guest_plan):
                args = SimpleNamespace(plan=path, approve=sha(path.read_bytes()), signers=self.signers,
                                       command="control-apply", evidence=good, guest_plan=guest_plan)
                with self.assertRaisesRegex(Invalid, guard):
                    control.transaction(args, production)
        self.assertEqual([], self.writes)

    ACTIVE = {"engine": "1", "platform": "1", "running_mode": "Normal", "real_time": True}

    def asr(self, item, before):
        self.ITEM, self.cfg = item, self.config(items={item: "audit"})
        self.state = dict(before)
        self.observe.side_effect = lambda i: dict(self.ACTIVE)

    def test_hand_written_signed_plan_for_an_absent_lsass_rule_is_refused_at_apply(self):
        self.asr("asr-lsass", {"action": 0})
        path = self.plan("lsass.json")
        doc = parse(path.read_bytes())
        doc["contract"]["before"] = {"action": None}
        doc["rollback_operation"] = win.operation("asr-lsass", {"action": None})
        path.write_bytes(canonical(doc) + b"\n")
        self.state = {"action": None}
        with self.assertRaisesRegex(Invalid, "^absent LSASS rule can inherit block protection.*Add-MpPreference.*new plan"):
            self.run_plan(self.sign(path))
        self.assertEqual([], self.writes)
        self.assertFalse(self.root.exists())

    def test_rollback_of_a_rule_now_owned_by_policy_points_to_the_manual_steps(self):
        self.asr("asr-drivers", {"action": None})
        path = self.plan("drivers.json")
        self.run_plan(path)
        owned = Invalid("Windows provider rejected the operation or its state could not be read: "
                        "the ASR rule has a managed policy value")
        with patch.object(win, "read", side_effect=owned), self.assertRaisesRegex(
                Invalid, r"^the current setting is externally owned or unreadable \(.*managed policy value\), "
                + re.escape(MANUAL) + "$"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(1, len(self.writes))
        self.assertEqual(["apply_intent", "apply_configured"], self.actions())

    def test_rejected_rollback_write_points_to_the_manual_steps(self):
        self.asr("asr-drivers", {"action": None})
        path = self.plan("drivers.json")
        self.run_plan(path)
        self.write.side_effect = Invalid("Windows provider rejected the operation or its state could not be read: denied")
        with self.assertRaisesRegex(Invalid, r"^the provider rejected the rollback write \(Invalid: Windows provider .*denied\), "
                                    "so automatic rollback did not complete; the signed plan's rollback_operation "
                                    "describes the manual steps$"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(["apply_intent", "apply_configured", "rollback_intent", "rollback_write_error"], self.actions())

    def test_asr_block_requires_this_tools_audit_apply_not_merely_an_audit_value(self):
        """Planning refuses first now: a block plan carries a would-block report, whose window starts at this tool's
        audit apply. The order check at apply (win.desired with the ledger) is unchanged and is reached by a plan
        whose audit apply was rolled back after the plan was made."""
        self.asr("asr-drivers", {"action": 2})  # set to audit by someone else
        self.cfg = self.config(items={"asr-drivers": "block"})
        for ledger in ("absent", "empty"):
            if ledger == "empty":
                journal.init(self.root)
            with self.subTest(ledger=ledger), self.assertRaisesRegex(
                    Invalid, "^no would-block report can be built: its window starts at this tool's apply of audit "
                    "for asr-drivers, and the control ledger " + ("does not exist yet" if ledger == "absent" else
                                                              "records none that is not rolled back")
                    + r"\. Apply audit first \(where that mode is already in place, its plan only confirms it\), then "
                    "make this plan$"):
                self.plan("block-1.json")
            self.assertFalse((self.tmp / "block-1.json").exists())
        self.assertEqual(([], [], []), (self.writes, self.points, self.actions()))
        self.cfg = self.config(items={"asr-drivers": "audit"})
        audit = self.plan("audit.json")
        self.assertEqual(("already configured", "apply_confirmed"), tuple(self.run_plan(audit)[k] for k in ("status", "recorded")))
        self.assertEqual("already configured", self.run_plan(audit)["status"])
        self.assertEqual(["apply_confirmed"], self.actions())
        self.cfg = self.config(items={"asr-drivers": "block"})
        block = self.plan("block-2.json")
        self.assertRegex(parse(block.read_bytes())["notice"][0], "^order enforced at apply: this block plan applies only "
                         "if the control ledger records an apply of audit or warn for this rule by this tool, not since "
                         "rolled back; planning reads the ledger only for a plan that carries a would-block report, and "
                         "apply checks the order again$")
        self.assertEqual("apply_configured", self.run_plan(block)["status"])
        self.assertEqual([("asr-drivers", {"action": 1})], self.writes)

    def test_asr_block_is_refused_at_apply_when_the_audit_apply_was_rolled_back_after_the_plan_was_made(self):
        """The order check at apply on its own: the block plan was made while the ledger held this tool's audit apply;
        the audit is rolled back before the block is applied, and the rule is put back to audit by other means."""
        self.asr("asr-drivers", {"action": None})
        audit = self.plan("audit.json")
        self.run_plan(audit)
        self.cfg = self.config(items={"asr-drivers": "block"})
        block = self.plan("block.json")
        self.run_plan(audit, "control-rollback", cfg=self.config(items={"asr-drivers": "audit"}))
        self.state = {"action": 2}  # audit again, set by someone else
        with self.assertRaisesRegex(Invalid, "^ASR block requires an apply of audit for this rule recorded in the control "
                                    "ledger by this tool and not rolled back$"):
            self.run_plan(block)
        self.assertEqual((2, ["apply", "rollback"]), (len(self.writes), self.points))
        self.assertEqual(["apply_intent", "apply_configured", "rollback_intent", "rollback_configured"], self.actions())

    def test_production_asr_rule_already_in_audit_is_confirmed_without_evidence_but_block_needs_it(self):
        self.asr("asr-drivers", {"action": 2})
        self.machine.update(target_id=self.PRODUCTION, virtual_model=False)
        audit = self.plan("audit.json", cfg=self.config(environment="production", target=self.PRODUCTION,
                                                         items={"asr-drivers": "audit"}))
        self.assertIsNone(parse(audit.read_bytes())["restore_proof_sha256"])
        result = self.run_plan(audit, cfg=self.config(environment="production", target=self.PRODUCTION,
                                                      items={"asr-drivers": "audit"}))
        self.assertEqual(("already configured", "apply_confirmed"), (result["status"], result["recorded"]))
        self.refused_production_plan("requires signed guest rollback", None, None,
                                     self.config(environment="production", target=self.PRODUCTION,
                                                 items={"asr-drivers": "block"}))
        self.assertEqual(([], ["apply_confirmed"]), (self.writes, self.actions()))

    def test_a_rollback_observation_of_other_controls_keeps_the_exact_read_and_records_no_deviation(self):
        """Only Defender preference rollback observations are judged by the effective value: registry, SMB, audit
        policy and ASR rollback observations still compare the exact read() state and record the same fields."""
        for item, mode, before, observed in (
                ("llmnr-off", "harden", {"value": None, "missing_keys": 1}, self.OBSERVED),
                ("smb1-server-off", "harden", {"value": 1, "missing_keys": 0}, {"smb1_server_enabled": True}),
                ("audit-process-creation", "harden", {"bits": 0}, {"basis": "audit subsystem policy"}),
                ("asr-drivers", "audit", {"action": None}, self.ACTIVE)):
            with self.subTest(item=item):
                self.ITEM, self.cfg, self.state = item, self.config(items={item: mode}), dict(before)
                self.observe.side_effect = lambda i, o=observed: dict(o)
                path = self.plan(item + ".json")
                self.run_plan(path)
                with patch.object(control, "boot_time", side_effect=AssertionError("boot time read")):
                    self.run_plan(path, "control-rollback")
                made = journal.inspect(self.root, include_events=True).events[-1]["evidence"]
                self.assertEqual(("rollback_configured", False), (made["action"], "boot" in made["fields"]))
                args = SimpleNamespace(command="control-observe", plan=path, approve=sha(path.read_bytes()),
                                       signers=self.signers, phase="rollback")
                log = StartLog()
                log.restart()  # only smb1-server-off needs one, and only it asks: it also records what it read ("start")
                for state, matches in ((dict(before), True), (parse(path.read_bytes())["contract"]["after"], False)):
                    self.state = state
                    with patch.object(win, "rollback_read", side_effect=AssertionError("lenient read used")), \
                            patch.object(win, "powershell", log.powershell):
                        seen = control.report(args)
                    # same_as_before: every rollback observation says whether its provider state is the plan's
                    # provider_before; no context field: none of these controls has an event reading (win.context).
                    self.assertEqual(({"transaction", "plan_sha256", "item", "matches", "readback", "provider", "boot",
                                       "same_as_before"} | ({"start"} if item == "smb1-server-off" else set()),
                                      matches, state, True),
                                     (set(seen), seen["matches"], seen["readback"], seen["same_as_before"]))
                    recorded = [r["evidence"]["fields"] for r in journal.inspect(self.root, include_events=True).events
                                if r["evidence"]["action"] == "rollback_observation"][-1]
                    self.assertNotIn("deviation", recorded)


@unittest.skipUnless(OPENSSH, "Windows OpenSSH required")
class RestartGateTest(TransactionHarness):
    """control-observe for a control that takes effect with a restart: recorded only when Windows' own records show a
    full start after the ledger entry of the observed phase. The boot time Windows reports can only refuse."""
    ITEM = "smb1-server-off"
    OBSERVED = {"smb1_server_enabled": True}
    NONE = (r"^this apply takes effect with a restart, and no full start of Windows is established after the ledger time "
            r"2\d{3}-\S+Z: ")
    THEN = r"; restart Windows \(Restart, not Shut down\), then run control-observe again$"
    START_EVENT = r"operating-system start event \(Microsoft-Windows-Kernel-General, event 12\)"
    TYPE_EVENT = r"boot type event \(Microsoft-Windows-Kernel-Boot, event 27\)"
    MOVED = (r"; the boot time Windows reports \(2999-01-01T08:00:00\.000000Z\) is later, but it is no start: a pause "
             r"moves it \(measured\), and a sleep or a clock correction may \(not observed\)\. If Windows did restart, its "
             r"clock was behind at that start \(a dead clock battery, or a hardware clock kept in UTC\), and another "
             "restart does not help until the clock is right")
    NO_EVENT = "; it was cleared or has rolled over, or is not readable by this account"

    def setUp(self):
        super().setUp()
        self.state = {"value": 1, "missing_keys": 0}
        self.log = StartLog()
        self.path = self.plan()
        self.run_plan(self.path)  # applied in the start the log shows: nothing has restarted yet

    def observe_phase(self, phase="apply"):
        with patch.object(win, "powershell", self.log.powershell):
            return control.report(SimpleNamespace(command="control-observe", plan=self.path, phase=phase,
                                                  approve=sha(self.path.read_bytes()), signers=self.signers))

    def occurred(self, action):
        return [r["evidence"]["occurred"] for r in journal.inspect(self.root, include_events=True).events
                if r["evidence"]["action"] == action][-1]

    def refused(self, reason, phase="apply"):
        with self.assertRaisesRegex(Invalid, self.NONE.replace("apply", phase) + reason + self.THEN):
            self.observe_phase(phase)
        self.assertNotIn(phase + "_observation", self.actions())

    def test_the_controls_that_take_effect_with_a_restart(self):
        self.assertEqual({"smb1-server-off", "uac-enable", "vbs-enable", "hvci-enable", "lsa-protection"},
                         {name for name, entry in win.all_controls().items() if entry["activation"] == "reboot"})

    def test_a_restart_after_the_entry_is_recognised_and_what_was_read_is_recorded(self):
        self.refused("the newest " + self.START_EVENT + r" in the System log is from 2000-01-01T08:00:00\.000000Z")
        self.log.restart()
        seen = self.observe_phase()
        start = {"started": StartLog.STAMP[StartLog.AFTER], "typed": StartLog.STAMP[StartLog.AFTER], "boot_type": 0}
        self.assertEqual((True, StartLog.STAMP[StartLog.AFTER], start), (seen["matches"], seen["boot"], seen["start"]))
        made = journal.inspect(self.root, include_events=True).events[-1]["evidence"]
        self.assertEqual(("apply_observation", start, seen["boot"]),
                         (made["action"], made["fields"]["start"], made["fields"]["boot"]))

    def test_a_clean_restart_as_measured_is_recognised_at_once(self):
        """As measured after Restart-Computer: the start event 3 s before the boot time Windows reports."""
        applied = datetime.fromisoformat(self.occurred("apply_configured"))
        event = applied + timedelta(seconds=40)
        self.log.started = self.log.typed = event.isoformat()
        self.log.boot = (event + timedelta(seconds=3, microseconds=645650)).isoformat()
        seen = self.observe_phase()
        self.assertEqual((True, 0), (seen["matches"], seen["start"]["boot_type"]))
        self.assertLess(self.occurred("apply_configured"), seen["start"]["started"])
        self.assertLess(seen["start"]["started"], seen["boot"])

    def test_a_boot_time_that_moved_without_a_start_event_is_no_restart(self):
        """A paused guest that resumes: LastBootUpTime reads later than the entry (309 s and 31,940 s later were
        measured), the same Windows is still running and its log holds no new start. The same answer is given when
        Windows did restart with its clock behind: the refusal names both, as the two cannot be told apart."""
        self.log.boot = StartLog.AFTER
        self.refused("the newest " + self.START_EVENT + r" in the System log is from 2000-01-01T08:00:00\.000000Z"
                     + self.MOVED)
        self.log.restart()
        self.assertTrue(self.observe_phase()["matches"])

    def test_a_start_event_older_than_the_entry_is_no_restart_whatever_else_is_later(self):
        self.log.boot = self.log.typed = StartLog.AFTER
        self.refused("the newest " + self.START_EVENT + r" in the System log is from 2000-\S+Z" + self.MOVED)
        # The boot type event alone is older: the start event is later than the entry, so a start followed it. Nothing
        # is then said of a pause or of a clock that was behind, and the refusal does not say that a restart is no help.
        self.log.started, self.log.typed = StartLog.AFTER, StartLog.BEFORE
        with self.assertRaises(Invalid) as caught:
            self.observe_phase()
        self.assertRegex(str(caught.exception), "the newest " + self.TYPE_EVENT + r" in the System log is from 2000-\S+Z; "
                         r"the newest operating-system start event is later \(2999-01-01T08:00:00\.000000Z\), but the "
                         "System log holds no boot type event from that start, so it is not known to be a full start; "
                         r"restart Windows \(Restart, not Shut down\), then run control-observe again$")
        for words in ("pause", "clock", "does not help"):
            self.assertNotIn(words, str(caught.exception))
        self.assertNotIn("apply_observation", self.actions())

    def test_a_system_log_that_gives_no_event_is_not_restarted_and_names_every_cause(self):
        """Cleared, rolled over, or a log this account may not read: Get-WinEvent -FilterHashtable answers "no matching
        events" for all three (observed for the third, unelevated, on the Security log), so the helper reads null for
        each and cannot tell them apart. No access error reaches it."""
        self.log.restart()
        self.log.started = None
        self.refused("the System log holds no " + self.START_EVENT + self.NO_EVENT)
        self.log.restart()
        self.log.typed = self.log.boot_type = None
        self.refused("the System log holds no " + self.TYPE_EVENT + self.NO_EVENT)

    def test_an_unreadable_start_is_raised_and_nothing_is_recorded(self):
        self.log.restart()
        self.log.fault = Invalid("Windows provider rejected the operation or its state could not be read: " + NO_PROVIDER)
        with self.assertRaisesRegex(Invalid, r"^how this Windows last started could not be read \(Windows provider "
                                    r"rejected the operation or its state could not be read: Get-WinEvent : There is not "
                                    r'an event provider on the localhost computer that matches "Microsoft-Windows-Kernel-'
                                    r'Boot"\.\)$'):
            self.observe_phase()
        self.log.fault = subprocess.TimeoutExpired("powershell.exe", 180)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.observe_phase()
        self.log.fault, self.log.answer = None, StartLog.AFTER  # the boot time alone, as an earlier helper script gave it
        with self.assertRaisesRegex(Invalid, r"^how this Windows last started could not be read \(the answer does not "
                                    r"hold exactly boot, started, typed, boot_type\)$"):
            self.observe_phase()
        self.assertNotIn("apply_observation", self.actions())
        self.log.answer = None
        self.assertTrue(self.observe_phase()["matches"])

    def test_a_clock_set_back_makes_the_start_events_look_later_and_is_refused_by_the_boot_time(self):
        """No restart. The start events carry the clock of the start; the clock was then set back and the entry
        written, so the events read as later than the entry. The boot time follows the clock and is not later."""
        self.log.started = self.log.typed = StartLog.AFTER
        self.refused(r"the boot time Windows reports \(2000-01-01T08:00:00\.000000Z\) is not later, though its start "
                     "events are; the clock was set back after that start, so the two cannot be put in order")

    def test_a_start_that_was_not_a_full_one_is_refused(self):
        for boot_type in (1, 2):  # from memory: 1 after Shut down with Fast Startup, 2 a wake from hibernation
            with self.subTest(boot_type=boot_type):
                self.log.restart(boot_type=boot_type)
                self.refused(f"Windows last started with boot type {boot_type}, not 0 " + r"\(a full start\); after Shut "
                             "down with Fast Startup, or a wake from hibernation, what ran before keeps running")
        for boot_type in (3, 7, 2 ** 32 - 1):  # no meaning is known for these: Fast Startup and hibernation are not named
            with self.subTest(boot_type=boot_type):
                self.log.restart(boot_type=boot_type)
                self.refused(f"Windows last started with boot type {boot_type}, not 0 " + r"\(a full start\); this value "
                             "is unknown to wardbook")

    def test_a_start_between_the_apply_and_the_rollback_does_not_count_for_the_rollback(self):
        between = (datetime.fromisoformat(self.occurred("apply_configured")) + timedelta(microseconds=1)
                   ).isoformat(timespec="microseconds").replace("+00:00", "Z")  # as the ledger writes its times
        self.log.restart(at=between)
        self.assertTrue(self.observe_phase()["matches"])  # a full start after the apply
        self.run_plan(self.path, "control-rollback")
        self.assertLess(between, self.occurred("rollback_configured"))
        self.refused("the newest " + self.START_EVENT + r" in the System log is from 2\d{3}-\S+Z", phase="rollback")
        self.log.restart()
        self.assertTrue(self.observe_phase("rollback")["matches"])

    def last(self):
        return journal.inspect(self.root, include_events=True).events[-1]["evidence"]

    def test_event_context_is_read_only_after_the_full_start_and_recorded_beside_the_observation(self):
        """The counts are of the start in which the change is in effect, so they are read by control-observe, after
        the full start is established, from the start event's time on. Only memory integrity and LSA protection have
        a reading (ContextTest); every other control answers None and starts no PowerShell for it."""
        with patch.object(win, "powershell", side_effect=AssertionError("no query for a control without a reading")):
            for name in win.all_controls():
                if name not in ("hvci-enable", "lsa-protection"):
                    self.assertIsNone(win.context(name, StartLog.STAMP[StartLog.AFTER]))
        counts = {"3033": 2, "3063": 0}
        read = MagicMock(return_value=counts)
        with patch.object(win, "context", read):
            self.refused("the newest " + self.START_EVENT + r" in the System log is from 2000-01-01T08:00:00\.000000Z")
            read.assert_not_called()
            self.log.restart()
            seen = self.observe_phase()
        read.assert_called_once_with("smb1-server-off", StartLog.STAMP[StartLog.AFTER])
        self.assertEqual({"since": StartLog.STAMP[StartLog.AFTER], "counts": counts}, seen["context"])
        made = self.last()
        self.assertEqual(("apply_observation", seen["context"], False),
                         (made["action"], made["fields"]["context"], "context_warning" in made["fields"]))
        # With None for this control nothing is recorded: no context field, not a null one.
        again = self.observe_phase()
        self.assertEqual((True, False, False), (again["matches"], "context" in again, "context" in self.last()["fields"]))

    def test_event_context_that_cannot_be_read_is_null_with_a_warning_and_the_observation_is_recorded(self):
        self.log.restart()
        for fault in (Invalid("Windows provider rejected the operation or its state could not be read: " + NO_PROVIDER),
                      PermissionError(5, "Access is denied"), subprocess.TimeoutExpired("powershell.exe", 180)):
            with self.subTest(fault=type(fault).__name__), patch.object(win, "context", side_effect=fault):
                seen = self.observe_phase()
                self.assertEqual((True, None), (seen["matches"], seen["context"]))
                self.assertRegex(seen["context_warning"], r"^the event counts of this start could not be read \("
                                 + type(fault).__name__ + r": .+\); the observation is recorded without them\. They are "
                                 "context only: nothing is judged by them$")
                made = self.last()
                self.assertEqual(("apply_observation", True, None, seen["context_warning"]),
                                 (made["action"], made["fields"]["matches"], made["fields"]["context"],
                                  made["fields"]["context_warning"]))
        with patch.object(win, "context", side_effect=KeyError("a defect, not a failed read")), self.assertRaises(KeyError):
            self.observe_phase()

    def test_observations_that_differ_only_in_context_give_the_same_proof_and_the_same_production_plan(self):
        """Two guest transactions of the same contract, one observed with event counts and one without: control-proof
        builds the same evidence from both apart from the counts, and a production plan accepts either the same way."""
        workloads = self.tmp / "workloads.txt"
        workloads.write_text("reviewed")
        self.log.restart()
        documents, plans = [], []
        for name, counts in (("plain", None), ("counted", {"3033": 2})):
            if name == "counted":
                self.path = self.plan("counted.json")
                self.run_plan(self.path)
            with patch.object(win, "context", return_value=counts):
                self.observe_phase()
                self.run_plan(self.path, "control-rollback")
                seen = self.observe_phase("rollback")
            self.assertEqual((True, True, counts is not None), (seen["matches"], seen["same_as_before"], "context" in seen))
            output = self.tmp / (name + "-evidence.json")
            with patch.object(control, "protected"), patch.object(win, "powershell", self.log.powershell):
                control.report(SimpleNamespace(command="control-proof", plan=self.path, signers=self.signers, output=output,
                                               approve=sha(self.path.read_bytes()), workload_report=workloads))
            documents.append(parse(output.read_bytes()))
            plans.append(self.path)
        def judged(doc):  # what the two transactions share: everything but their own identity and the counts
            return ({k: doc[k] for k in ("type", "outcome", "contract", "provider_before", "workloads_reviewed")},
                    {phase: {k: v for k, v in o.items() if k not in ("plan_sha256", "context")}
                     for phase, o in doc["observations"].items()})
        self.assertEqual(judged(documents[0]), judged(documents[1]))
        self.assertEqual(([False, False], [True, True]),
                         (["context" in o for o in documents[0]["observations"].values()],
                          ["context" in o for o in documents[1]["observations"].values()]))
        self.machine.update(target_id="cd" * 32, virtual_model=False)
        production = self.config(environment="production", target="cd" * 32)
        made = []
        for name, doc, guest in zip(("plain", "counted"), documents, plans):
            evidence = self.tmp / (name + "-reviewed.json")
            evidence.write_bytes(canonical({**doc, "workloads_reviewed": True}))
            self.ssh("-Y", "sign", "-f", self.key, "-n", "wardbook-control-evidence-v1", evidence)
            path = self.plan(name + "-production.json", cfg=production, evidence=evidence, guest_plan=guest)
            made.append({k: v for k, v in parse(path.read_bytes()).items()
                         if k not in ("transaction", "created", "expires", "restore_proof_sha256")})
        self.assertEqual(made[0], made[1])


@unittest.skipUnless(OPENSSH, "Windows OpenSSH required")
class RollbackContextTest(TransactionHarness):
    """What a rollback reads after its write and its read-back is context. A read that fails there is recorded as not
    observed, with its reason, and never keeps a rollback that was made from being recorded (it did: the write
    happened, the command failed, and the ledger ended at rollback_intent)."""
    ITEM = "lsa-protection"
    OBSERVED = {"wininit_12_since_boot": False}
    # What win.observation raises for LSA protection when the System log gives no Kernel-General 12 event.
    NO_START = Invalid("Windows provider rejected the operation or its state could not be read: the System log holds no "
                       "operating-system start event (Kernel-General 12): cleared, rolled over or not readable by this "
                       "account At line:9 char:17")
    UNOBSERVED = (r"^the provider state could not be observed at this rollback \({}\); the rollback is complete and "
                  r"recorded: the setting was read back in its rolled-back state\. The provider state is context only and is "
                  "recorded as null, which means not observed: control-observe for the rollback phase makes its own "
                  "observation$")

    def unobservable(self, item):
        raise self.NO_START

    def entry(self):
        return journal.inspect(self.root, include_events=True).events[-1]["evidence"]

    def report(self, path, command, **more):
        with patch.object(control, "protected"), patch.object(win, "powershell", self.log.powershell):
            return control.report(SimpleNamespace(command=command, plan=path, approve=sha(path.read_bytes()),
                                                  signers=self.signers, **more))

    def test_an_lsa_rollback_is_recorded_when_the_system_log_gives_no_start_event(self):
        self.log = StartLog()
        path = self.plan()
        self.assertEqual("apply_configured", self.run_plan(path)["status"])
        applied = dict(self.state)
        self.log.restart()
        self.assertTrue(self.report(path, "control-observe", phase="apply")["matches"])
        self.observe.side_effect = self.unobservable  # the log was cleared, or rolled over, after the apply
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", {"value": None, "missing_keys": 1}), (result["status"], self.state))
        self.assertNotEqual(applied, self.state)
        self.assertEqual(["apply_intent", "apply_configured", "apply_observation", "rollback_intent", "rollback_configured"],
                         self.actions())
        made = self.entry()["fields"]
        self.assertIn("provider", made)
        self.assertIsNone(made["provider"])  # not observed: no value such as false stands in for what was not read
        self.assertRegex(result["provider_warning"], self.UNOBSERVED.format(
            r"Invalid: Windows provider rejected the operation or its state could not be read: the System log holds no "
            r"operating-system start event \(Kernel-General 12\): cleared, rolled over or not readable by this account "
            r"At line:9 char:17"))
        self.assertEqual(result["provider_warning"], made["provider_warning"])
        self.assertNotIn("provider", result)
        # The same command again finds the rollback recorded: nothing more is written or logged.
        self.assertEqual(("rollback_configured", 2, 5), (self.run_plan(path, "control-rollback")["status"],
                                                         len(self.writes), len(self.actions())))
        # The entry's null is no evidence. While the provider state cannot be read, control-observe raises and records
        # nothing, so control-proof has no rollback observation to build from.
        with self.assertRaises(Invalid) as caught:
            self.report(path, "control-observe", phase="rollback")
        self.assertIs(self.NO_START, caught.exception)
        self.assertNotIn("rollback_observation", self.actions())
        workloads = self.tmp / "workloads.txt"
        workloads.write_text("reviewed")
        proof = {"output": self.tmp / "candidate.json", "workload_report": workloads}
        with self.assertRaisesRegex(Invalid, "^both phases require an exact configured readback$"):
            self.report(path, "control-proof", **proof)
        self.assertFalse(proof["output"].exists())
        # Readable again (a restart wrote a new start event): the evidence carries the observation's own provider state.
        self.observe.side_effect = lambda item: dict(self.OBSERVED)
        self.assertTrue(self.report(path, "control-observe", phase="rollback")["matches"])
        self.report(path, "control-proof", **proof)
        evidence = parse(proof["output"].read_bytes())
        self.assertEqual((self.OBSERVED, self.OBSERVED), (evidence["observations"]["rollback"]["provider"],
                                                          evidence["provider_before"]))
        self.assertNotIn("provider_warning", canonical(evidence).decode("utf-8"))
        # The receipt names the rollback as made; it carries actions and times only.
        self.report(path, "control-export", output=self.tmp / "receipt.json")
        receipt = parse((self.tmp / "receipt.json").read_bytes())
        self.assertEqual(["apply_intent", "apply_configured", "apply_observation", "rollback_intent", "rollback_configured",
                          "rollback_observation"], [e["action"] for e in receipt["entries"]])
        self.assertEqual({"seq", "occurred", "action"}, set(receipt["entries"][4]))

    def test_every_kind_of_failed_observation_is_recorded_as_not_observed_and_an_observed_one_as_before(self):
        for index, (fault, reason) in enumerate((
                (None, None), (self.NO_START, "Invalid: Windows provider rejected .*"),
                (OSError("powershell.exe not found"), "OSError: powershell.exe not found"),
                (subprocess.TimeoutExpired("powershell.exe", 180), "TimeoutExpired: .*180 seconds"))):
            with self.subTest(fault=fault):
                self.state = {"value": None, "missing_keys": 1}
                self.observe.side_effect = lambda item: dict(self.OBSERVED)
                path = self.plan(f"plan-{index}.json")
                self.run_plan(path)
                if fault is not None:
                    self.observe.side_effect = fault
                result = self.run_plan(path, "control-rollback")
                made = self.entry()
                self.assertEqual(("rollback_configured", "rollback_configured", {"value": None, "missing_keys": 1}),
                                 (result["status"], made["action"], self.state))
                if fault is None:
                    self.assertEqual((self.OBSERVED, False, False), (made["fields"]["provider"],
                                                                     "provider_warning" in made["fields"],
                                                                     "provider_warning" in result))
                else:
                    self.assertIsNone(made["fields"]["provider"])
                    self.assertRegex(result["provider_warning"], self.UNOBSERVED.format(reason))
                    self.assertEqual(result["provider_warning"], made["fields"]["provider_warning"])

    def test_a_rollback_that_had_nothing_to_write_is_recorded_and_does_not_say_that_it_wrote(self):
        path = self.plan()
        self.run_plan(path)
        self.state = {"value": None, "missing_keys": 1}  # set back by hand: the rollback finds its target and writes nothing
        self.observe.side_effect = self.unobservable
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", 1, "rollback_configured"),
                         (result["status"], len(self.writes), self.entry()["action"]))
        self.assertRegex(result["provider_warning"], self.UNOBSERVED.format(".+"))
        self.assertNotIn("written", result["provider_warning"])

    def test_an_apply_whose_observation_fails_after_the_write_is_raised_and_can_be_rolled_back(self):
        """The error is raised and apply_configured is not recorded, as before; the error says that the change is in
        place and what to run. The change is not stranded: the same rollback undoes and records it while the provider
        state still cannot be read."""
        path = self.plan()
        # The reads before the write are answered (desired() asks twice whether LSASS runs protected without a
        # RunAsPPL value, then the provider check), the read after it is not.
        answers = iter([dict(self.OBSERVED) for _ in range(3)])
        def after_the_write(item):
            answer = next(answers, None)
            if answer is None:
                raise self.NO_START
            return answer
        self.observe.side_effect = after_the_write
        with self.assertRaisesRegex(Invalid, APPLIED_UNOBSERVED.format(
                r"Invalid: Windows provider rejected the operation or its state could not be read: the System log holds no "
                r"operating-system start event \(Kernel-General 12\): cleared, rolled over or not readable by this account "
                "At line:9 char:17")) as caught:
            self.run_plan(path)
        self.assertIs(self.NO_START, caught.exception.__cause__)
        self.assertEqual((["apply_intent"], 1), (self.actions(), len(self.writes)))
        # The same apply again, the provider state still unreadable: no second write, the same error, nothing recorded.
        with self.assertRaisesRegex(Invalid, APPLIED_UNOBSERVED.format(".+")):
            self.run_plan(path)
        self.assertEqual((["apply_intent"], 1), (self.actions(), len(self.writes)))
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", {"value": None, "missing_keys": 1}), (result["status"], self.state))
        self.assertEqual(["apply_intent", "rollback_intent", "rollback_configured"], self.actions())
        self.assertIsNone(self.entry()["fields"]["provider"])

    def test_an_unreadable_firmware_lock_never_fails_a_vbs_or_memory_integrity_rollback(self):
        # No lock is set; VBS is configured, which a memory integrity plan requires.
        unlocked = lambda path, name: {"value": 1 if name == "EnableVirtualizationBasedSecurity" else None, "missing_keys": 0}
        for item in ("vbs-enable", "hvci-enable"):
            for fault in (None, Invalid("existing value is not a DWORD"), PermissionError(5, "Access is denied")):
                with self.subTest(item=item, fault=fault), patch.object(win, "reg_read", unlocked):
                    self.ITEM, self.cfg = item, self.config(items={item: "harden"})
                    self.state = {"value": None, "missing_keys": 1}
                    self.observe.side_effect = lambda i: {"vbs_running": False, "memory_integrity_running": False}
                    path = self.plan(f"{item}-{type(fault).__name__}.json")
                    self.run_plan(path)
                    if fault is None:
                        result = self.run_plan(path, "control-rollback")
                    else:
                        with patch.object(win, "firmware_lock", side_effect=fault):
                            result = self.run_plan(path, "control-rollback")
                    made = self.entry()
                    self.assertEqual(("rollback_configured", "rollback_configured", {"value": None, "missing_keys": 1}),
                                     (result["status"], made["action"], self.state))
                    if fault is None:  # read: as before, the two values and the warning that is null without a lock
                        self.assertEqual(({"device_guard_locked": None, "hvci_locked": None}, None, False),
                                         (result["firmware_lock"], result["warning"], "firmware_lock_warning" in result))
                        continue
                    self.assertIsNone(made["fields"]["firmware_lock"])
                    self.assertNotIn("warning", made["fields"])  # null there would read as "no lock is set"
                    self.assertRegex(result["firmware_lock_warning"], r"^whether a firmware \(UEFI\) lock is set could "
                                     r"not be read at this rollback \(\w+: .+\); the rollback is complete and recorded: "
                                     r"the registry value was read back in its rolled-back state\. If a lock is set, the "
                                     "protection may remain active until the lock is removed; confirm the effective state "
                                     "after a reboot$")
                    self.assertEqual(result["firmware_lock_warning"], made["fields"]["firmware_lock_warning"])

    def test_a_trusted_folder_rollback_is_recorded_when_the_provider_state_cannot_be_read(self):
        """exclusion_steps itself, over stand-ins for Defender's list and its own check: the entry wardbook added is
        removed, both readings confirm it, and the provider observation that follows fails."""
        folder, tx, logged = "C:\\Trusted", "11111111-1111-4111-8111-111111111111", []
        before, after = {"folder": folder, "excluded": False}, {"folder": folder, "excluded": True}
        point = {"sequence": 1, "description": "Wardbook-apply-" + tx, "created": "2026-11-29T10:00:00Z"}
        written = {"source": "control-helper", "record": tx, "action": "apply_written",
                   "fields": {"item": win.TRUSTED_FOLDER, "restore_point": point, "operation": win.operation(win.TRUSTED_FOLDER, after)}}
        rows = [{"source": "control-helper", "record": tx, "action": "apply_intent", "fields": {"restore_point": point}}, written]
        plan = {"transaction": tx, "contract": {"before": before, "after": after}, "item": {"activation": "defender-policy"}}
        listed = [True]
        def remove(item, state):
            listed[0] = False
        self.observe.side_effect = self.unobservable
        with patch.object(win, "exclusion_survey", lambda f: (dict(after if listed[0] else before), [])), \
                patch.object(win, "exclusion_effective", lambda f: {"excluded": listed[0]}), patch.object(win, "write", remove):
            result = control.exclusion_steps(True, plan, rows, {"apply_intent", "apply_written"}, dict(after),
                                             lambda action, fields: logged.append((action, fields)), rows)
        self.assertEqual(["rollback_intent", "rollback_written", "rollback_configured"], [action for action, _ in logged])
        self.assertEqual(("rollback_configured", True, False), (result["status"], result["removed"], listed[0]))
        made = logged[-1][1]
        self.assertIsNone(made["provider"])
        self.assertRegex(result["provider_warning"], self.UNOBSERVED.format("Invalid: Windows provider rejected .*"))
        self.assertEqual(result["provider_warning"], made["provider_warning"])
        self.assertEqual([], result["warnings"])  # the list of what was found about the entry stays what it was

    def test_a_trusted_folder_apply_whose_observation_fails_says_that_the_entry_is_in_place(self):
        """exclusion_steps itself, resumed after apply_written: the entry is listed, Defender's own check says
        "excluded", and the provider observation that follows fails. Nothing is recorded; the error says what to run."""
        folder, tx, logged = "C:\\Trusted", "11111111-1111-4111-8111-111111111111", []
        before, after = {"folder": folder, "excluded": False}, {"folder": folder, "excluded": True}
        point = {"sequence": 1, "description": "Wardbook-apply-" + tx, "created": "2026-11-29T10:00:00Z"}
        rows = [{"source": "control-helper", "record": tx, "action": "apply_intent", "fields": {"restore_point": point}},
                {"source": "control-helper", "record": tx, "action": "apply_written",
                 "fields": {"item": win.TRUSTED_FOLDER, "restore_point": point,
                            "operation": win.operation(win.TRUSTED_FOLDER, after)}}]
        plan = {"transaction": tx, "contract": {"before": before, "after": after}, "item": {"activation": "defender-policy"}}
        self.observe.side_effect = self.unobservable
        with patch.object(win, "exclusion_survey", lambda f: (dict(after), [])), \
                patch.object(win, "exclusion_effective", lambda f: {"excluded": True}), \
                patch.object(win, "write", side_effect=AssertionError("no second write")), \
                self.assertRaisesRegex(Invalid, APPLIED_UNOBSERVED.format("Invalid: Windows provider rejected .+")) as caught:
            control.exclusion_steps(False, plan, rows, {"apply_intent", "apply_written"}, dict(after),
                                    lambda action, fields: logged.append((action, fields)), rows)
        self.assertIs(self.NO_START, caught.exception.__cause__)
        self.assertEqual([], logged)


@unittest.skipUnless(OPENSSH, "Windows OpenSSH required")
class RestartControlsTransactionTest(TransactionHarness):
    """Memory integrity and LSA protection through control-plan, control-apply, control-rollback and control-observe:
    signed plans, the provider calls replaced."""
    ITEM = "lsa-protection"
    OBSERVED = {"wininit_12_since_boot": False}
    LSASS = "\\Device\\HarddiskVolume3\\Windows\\System32\\lsass.exe"

    def observe_phase(self, path, phase, log):
        with patch.object(win, "powershell", log.powershell):
            return control.report(SimpleNamespace(command="control-observe", plan=path, phase=phase,
                                                  approve=sha(path.read_bytes()), signers=self.signers))

    def memory_integrity(self, before):
        self.ITEM, self.cfg = "hvci-enable", self.config(items={"hvci-enable": "harden"})
        self.state = dict(before)
        self.OBSERVED = {"vbs_running": False, "memory_integrity_running": False}

    @staticmethod
    def registry(vbs):
        """reg_read: no firmware lock, and the VBS value as the test holds it."""
        return lambda path, name: {"value": vbs["value"] if (path, name) == (win.DG, "EnableVirtualizationBasedSecurity") else None,
                                   "missing_keys": 0}

    def test_an_lsa_plan_is_refused_and_not_written_when_lsass_runs_protected_without_runasppl(self):
        self.OBSERVED = {"wininit_12_since_boot": True}
        for name, state in (("absent.json", {"value": None, "missing_keys": 1}), ("zero.json", {"value": 0, "missing_keys": 0})):
            self.state = state
            with self.subTest(state=state):
                with self.assertRaises(Invalid) as caught:
                    self.plan(name)
                self.assertEqual(RestartControlsUnitTest.FOREIGN, str(caught.exception))
                self.assertFalse((self.tmp / name).exists())
        self.assertEqual(([], False), (self.writes, self.root.exists()))
        # Protected under this control's own value: a plan is made; it changes nothing and is answered as configured.
        self.state = {"value": 2, "missing_keys": 0}
        self.assertEqual("already configured", self.run_plan(self.plan("own.json"))["status"])

    def test_the_same_lsa_plan_is_answered_as_applied_after_its_restart_and_a_new_plan_waits_for_the_rollbacks(self):
        path = self.plan()
        self.assertEqual(win.notice("lsa-protection", "harden", {}), parse(path.read_bytes())["notice"][:4])
        self.assertEqual(4, len(win.notice("lsa-protection", "harden", {})))
        self.assertNotIn("second attempt", " ".join(parse(path.read_bytes())["notice"]))
        self.assertEqual("apply_configured", self.run_plan(path)["status"])
        self.OBSERVED = {"wininit_12_since_boot": True}  # the restart: LSASS runs protected, under RunAsPPL 2
        self.assertEqual(("apply_configured", 1), (self.run_plan(path)["status"], len(self.writes)))
        # The rollback is never asked whether LSASS runs protected.
        self.assertEqual(("rollback_configured", {"value": None, "missing_keys": 1}),
                         (self.run_plan(path, "control-rollback")["status"], self.state))
        # The value is back and Windows has not restarted: LSASS still runs protected. The two readings cannot tell
        # that from a UEFI variable, so a new plan is refused, and the refusal says what to do.
        with self.assertRaisesRegex(Invalid, r"If RunAsPPL was changed since Windows last started \(a wardbook rollback "
                                             "of this control that still waits for its restart does that\\), restart "
                                             "Windows and plan again$"):
            self.plan("again.json")
        self.assertFalse((self.tmp / "again.json").exists())
        self.OBSERVED = {"wininit_12_since_boot": False}  # restarted
        self.assertEqual("apply_configured", self.run_plan(self.plan("again.json"))["status"])

    def test_control_observe_records_the_lsa_counts_of_the_start_beside_the_observation(self):
        log = StartLog()
        path = self.plan()
        self.run_plan(path)
        log.restart()
        self.OBSERVED = {"wininit_12_since_boot": True}
        log.codeintegrity = [{"id": 3033, "image": self.LSASS}, {"id": 3033, "image": None},
                             {"id": 3063, "image": "\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe"}]
        seen = self.observe_phase(path, "apply", log)
        counts = {"3033": {"count": 2, "at_least": False, "lsass": 1, "other_process": 0, "process_not_named": 1},
                  "3063": {"count": 1, "at_least": False, "lsass": 0, "other_process": 1, "process_not_named": 0}}
        self.assertEqual({"since": StartLog.STAMP[StartLog.AFTER], "counts": counts}, seen["context"])
        self.assertEqual([{"log": "Microsoft-Windows-CodeIntegrity/Operational", "ids": [3033, 3063],
                           "since": StartLog.STAMP[StartLog.AFTER], "cap": 10000, "process": True}], log.asked)
        # The counts are context only: the observation holds what it held before, and nothing is judged by them.
        self.assertEqual(({"wininit_12_since_boot": True}, True, False),
                         (seen["provider"], seen["matches"], "context_warning" in seen))
        made = journal.inspect(self.root, include_events=True).events[-1]["evidence"]
        self.assertEqual(("apply_observation", seen["context"], {"wininit_12_since_boot": True}),
                         (made["action"], made["fields"]["context"], made["fields"]["provider"]))
        # A log that cannot be read: the observation is recorded, the counts are null with the reason.
        log.context_fault = Invalid("Windows provider rejected the operation or its state could not be read: " + NO_PROVIDER)
        again = self.observe_phase(path, "apply", log)
        self.assertEqual((True, None), (again["matches"], again["context"]))
        self.assertRegex(again["context_warning"], r"^the event counts of this start could not be read \(Invalid: ")

    def test_a_memory_integrity_plan_needs_vbs_and_carries_its_notices_and_its_rollback_asks_for_neither(self):
        self.memory_integrity({"value": 0, "missing_keys": 0})
        vbs = {"value": None}
        with patch.object(win, "reg_read", self.registry(vbs)):
            with self.assertRaises(Invalid) as caught:
                self.plan("refused.json")
            self.assertEqual(RestartControlsUnitTest.needs_vbs("absent"), str(caught.exception))
            self.assertEqual((False, [], False), ((self.tmp / "refused.json").exists(), self.writes, self.root.exists()))
            vbs["value"] = 1  # the vbs-enable control was applied: configured, not yet running
            path, other = self.plan(), self.plan("other.json")
            self.assertEqual(win.notice("hvci-enable", "harden", {}), parse(path.read_bytes())["notice"])
            self.assertEqual(5, len(win.notice("hvci-enable", "harden", {})))
            self.assertIn(RestartControlsUnitTest.SECOND_ATTEMPT, parse(path.read_bytes())["notice"])  # on every plan
            self.assertEqual("apply_configured", self.run_plan(path)["status"])
            vbs["value"] = None
            # The rollback of the applied plan is not held up by a VBS value that has since gone.
            self.assertEqual(("rollback_configured", {"value": 0, "missing_keys": 0}),
                             (self.run_plan(path, "control-rollback")["status"], self.state))
            # An apply is asked again: without VBS the other signed plan no longer applies, and nothing is written.
            with self.assertRaises(Invalid) as caught:
                self.run_plan(other)
            self.assertEqual((RestartControlsUnitTest.needs_vbs("absent"), 2, {"value": 0, "missing_keys": 0}),
                             (str(caught.exception), len(self.writes), self.state))

    def test_a_second_apply_of_memory_integrity_over_a_record_of_its_switch_off_needs_the_owners_signed_entry(self):
        unit = RestartControlsUnitTest
        self.memory_integrity({"value": 0, "missing_keys": 0})
        log = StartLog()
        with patch.object(win, "reg_read", self.registry({"value": 1})):
            first = self.plan("first.json")
            self.run_plan(first)
            log.restart()
            self.state = {"value": 0, "missing_keys": 0}  # after the restart the value is 0: not this tool's write
            seen = self.observe_phase(first, "apply", log)
            tx = seen["transaction"]
            self.assertEqual((False, parse(first.read_bytes())["transaction"]), (seen["matches"], tx))
            when = [e["evidence"]["occurred"] for e in journal.inspect(self.root, include_events=True).events
                    if e["evidence"]["action"] == "apply_observation"][0]
            refusal = unit.retry_refused(tx, when, unit.GONE)
            # Planning does not read the record: the plan is written.
            second = self.plan("second.json")
            written, entries = len(self.writes), self.actions()

            def refused(path, text, cfg=None):
                with self.assertRaises(Invalid) as caught:
                    self.run_plan(path, cfg=cfg)
                self.assertEqual(text, str(caught.exception))
                self.assertEqual((written, {"value": 0, "missing_keys": 0}), (len(self.writes), self.state))
            refused(second, refusal)
            self.assertEqual(entries, self.actions())  # and nothing of the refused plan is in the ledger
            self.assertIn(unit.SECOND_ATTEMPT, parse(second.read_bytes())["notice"])  # as the plan's notice said
            # A rollback of that transaction says nothing about the cause and lifts nothing.
            self.assertEqual("rollback_configured", self.run_plan(first, "control-rollback")["status"])
            refused(second, refusal)
            # An entry that names another transaction lifts nothing, and the refusal says that it does not match.
            other = dataclasses.replace(self.cfg, revision="d" * 64,
                                        controls={**self.cfg.controls, "memory_integrity_retry": unit.T3})
            refused(self.plan("other.json", cfg=other), unit.retry_refused(tx, when, unit.GONE, unit.T3), other)
            # An entry that would pass that record over lifts nothing either: this tool can read the record, and the
            # skip is only for a record it cannot read.
            seen_key = [e["evidence"]["key"] for e in journal.inspect(self.root, include_events=True).events
                        if e["evidence"]["action"] == "apply_observation"][0]
            skipping = dataclasses.replace(self.cfg, revision="f" * 64,
                                           controls={**self.cfg.controls, "memory_integrity_skip_through": seen_key})
            refused(self.plan("skipping.json", cfg=skipping),
                    unit.retry_refused(tx, when, unit.GONE) + unit.through_idle(seen_key), skipping)
            # The owner's entry: a new signed configuration, so a new plan; the plan made before it stays refused.
            named = dataclasses.replace(self.cfg, revision="e" * 64,
                                        controls={**self.cfg.controls, "memory_integrity_retry": tx})
            refused(second, "runtime, target or signed configuration differs from the reviewed plan", named)
            third = self.plan("third.json", cfg=named)
            self.assertEqual(win.notice("hvci-enable", "harden", {}) + [unit.retry_notice(tx)],
                             parse(third.read_bytes())["notice"])
            done = self.run_plan(third, cfg=named)
            acknowledged = unit.retry_acknowledged(tx, when, unit.GONE)
            self.assertEqual(("apply_configured", acknowledged["retry_acknowledged"], {"value": 1, "missing_keys": 0}),
                             (done["status"], done["retry_acknowledged"], self.state))
            intent = [e["evidence"] for e in journal.inspect(self.root, include_events=True).events
                      if e["evidence"]["action"] == "apply_intent" and e["evidence"]["record"] == done["transaction"]]
            self.assertEqual([acknowledged["retry_acknowledged"]], [e["fields"]["retry_acknowledged"] for e in intent])
            # The same apply again writes nothing and is answered from its record; with the value in place a plan
            # without the entry changes nothing and is not refused.
            again = self.run_plan(third, cfg=named)
            self.assertEqual(("apply_configured", False, written + 1),
                             (again["status"], "retry_acknowledged" in again, len(self.writes)))
            self.assertEqual("already configured", self.run_plan(self.plan("on.json"))["status"])

    def test_an_unreadable_observation_is_passed_over_only_by_the_owners_signed_entry_and_the_ledger_is_left_whole(self):
        unit = RestartControlsUnitTest
        self.memory_integrity({"value": 0, "missing_keys": 0})
        with patch.object(win, "reg_read", self.registry({"value": 1})):
            first, second = self.plan("first.json"), self.plan("second.json")
            self.run_plan(first)
            tx, key = parse(first.read_bytes())["transaction"], unit.K1
            # A record in the ledger that this tool did not write so: a hand-made observation. Without a key the journal
            # does not store it as a record at all, so no such row can come out of a ledger and reach the check.
            made = {"action": "apply_observation", "record": tx, "class": "controls", "source": "control-helper",
                    "basis": "observed", "occurred": unit.WHEN, "config": "c" * 64,
                    "fields": {"plan_sha256": sha(first.read_bytes()), "item": "hvci-enable", "matches": "yes"}}
            journal.append(self.root, [made])
            self.assertNotIn("apply_observation", self.actions())
            journal.append(self.root, [{**made, "key": key}])
            self.assertEqual("rollback_configured", self.run_plan(first, "control-rollback")["status"])
            before, files, written = self.actions(), sorted(f.name for f in self.root.glob("*.seg")), len(self.writes)
            self.assertEqual(1, before.count("apply_observation"))
            told = ('the record with the key "' + key + '" (it names the transaction id "' + tx
                    + '" and the configuration hash "' + "c" * 64 + '")')
            said = unit.unreadable(1, told, key, 1, str(self.root))

            def refused(path, text, cfg=None):
                with self.assertRaises(Invalid) as caught:
                    self.run_plan(path, cfg=cfg)
                self.assertEqual(text, str(caught.exception))
                # Nothing was written, nothing of the refused plan is in the ledger, and no file left it.
                self.assertEqual((written, {"value": 0, "missing_keys": 0}, before, files),
                                 (len(self.writes), self.state, self.actions(), sorted(f.name for f in self.root.glob("*.seg"))))
            refused(second, said)

            def signed(revision, **entries):
                return dataclasses.replace(self.cfg, revision=revision * 64, controls={**self.cfg.controls, **entries})
            # The entry for a readable record does not lift it, and a skip that names another key lifts nothing.
            retry = signed("d", memory_integrity_retry=tx)
            refused(self.plan("retry.json", cfg=retry), said, retry)
            other = signed("e", memory_integrity_skip_through=unit.K2)
            refused(self.plan("other.json", cfg=other),
                    unit.unreadable(1, told, key, 1, str(self.root), replaces=True) + unit.through_idle(unit.K2), other)
            # The owner's entry: a new signed configuration, so a new plan; the plan made before it stays refused.
            named = signed("f", memory_integrity_skip_through=key)
            refused(second, "runtime, target or signed configuration differs from the reviewed plan", named)
            third = self.plan("third.json", cfg=named)
            self.assertEqual(win.notice("hvci-enable", "harden", {}) + [unit.through_notice(key)],
                             parse(third.read_bytes())["notice"])
            done = self.run_plan(third, cfg=named)
            passed = unit.skipped(1, key)["skipped_records"]
            self.assertEqual(("apply_configured", passed, False, {"value": 1, "missing_keys": 0}),
                             (done["status"], done["skipped_records"], "retry_acknowledged" in done, self.state))
            intent = [e["evidence"] for e in journal.inspect(self.root, include_events=True).events
                      if e["evidence"]["action"] == "apply_intent" and e["evidence"]["record"] == done["transaction"]]
            self.assertEqual([passed], [e["fields"]["skipped_records"] for e in intent])
            # The ledger is whole: every earlier record is still there, in its file, and the new ones follow.
            self.assertEqual(before + ["apply_intent", "apply_configured"], self.actions())
            self.assertEqual(files, sorted(f.name for f in self.root.glob("*.seg"))[:len(files)])
            self.assertEqual("rollback_configured", self.run_plan(third, "control-rollback", cfg=named)["status"])

    def test_the_skip_record_of_an_apply_reaches_the_panel_reader_and_not_after_its_rollback(self):
        unit = RestartControlsUnitTest
        self.memory_integrity({"value": 0, "missing_keys": 0})
        with patch.object(win, "reg_read", self.registry({"value": 1})):
            first = self.plan("first.json")
            self.run_plan(first)
            tx = parse(first.read_bytes())["transaction"]
            journal.append(self.root, [{"action": "apply_observation", "record": tx, "class": "controls",
                                        "source": "control-helper", "basis": "observed", "occurred": unit.WHEN,
                                        "config": "c" * 64, "key": unit.K1,
                                        "fields": {"plan_sha256": sha(first.read_bytes()), "item": "hvci-enable",
                                                   "matches": "yes"}}])
            self.run_plan(first, "control-rollback")
            named = dataclasses.replace(self.cfg, revision="f" * 64,
                                        controls={**self.cfg.controls, "memory_integrity_skip_through": unit.K1})
            third = self.plan("third.json", cfg=named)
            self.assertEqual("apply_configured", self.run_plan(third, cfg=named)["status"])

            def applied():
                return snapshot.ledger_history(journal.inspect(self.root, include_events=True).events)["hvci-enable"]["applied"]
            self.assertEqual(1, applied()["skipped"])
            self.assertIsNone(applied()["would_block"])  # memory integrity has no report
            # Rolled back: no applied transaction, so no skip record is shown for the row.
            self.run_plan(third, "control-rollback", cfg=named)
            self.assertIsNone(applied())

    def test_forty_unreadable_observations_are_passed_over_by_one_signed_key_and_the_plan_stays_small(self):
        """Many such records at once. The refusal gives one key; the configuration with it loads
        (SignedSelectionTest), the plan made under it is written and is small, and the apply passes."""
        unit = RestartControlsUnitTest
        self.memory_integrity({"value": 0, "missing_keys": 0})
        with patch.object(win, "reg_read", self.registry({"value": 1})):
            first, second = self.plan("first.json"), self.plan("second.json")
            self.run_plan(first)
            tx, keys = parse(first.read_bytes())["transaction"], [format(n, "064x") for n in range(1, 41)]
            made = {"action": "apply_observation", "record": tx, "class": "controls", "source": "control-helper",
                    "basis": "observed", "occurred": unit.WHEN, "config": "c" * 64,
                    "fields": {"plan_sha256": sha(first.read_bytes()), "item": "hvci-enable", "matches": "yes"}}
            journal.append(self.root, [{**made, "key": key} for key in keys])
            self.assertEqual("rollback_configured", self.run_plan(first, "control-rollback")["status"])
            before, files, written = self.actions(), sorted(f.name for f in self.root.glob("*.seg")), len(self.writes)
            self.assertEqual(40, before.count("apply_observation"))

            def told(key):
                return ('the record with the key "' + key + '" (it names the transaction id "' + tx
                        + '" and the configuration hash "' + "c" * 64 + '")')

            def refused(path, text, cfg=None):
                with self.assertRaises(Invalid) as caught:
                    self.run_plan(path, cfg=cfg)
                self.assertEqual(text, str(caught.exception))
                self.assertEqual((written, {"value": 0, "missing_keys": 0}, before, files),
                                 (len(self.writes), self.state, self.actions(), sorted(f.name for f in self.root.glob("*.seg"))))

            def signed(revision, **entries):
                return dataclasses.replace(self.cfg, revision=revision * 64, controls={**self.cfg.controls, **entries})
            refused(second, unit.unreadable(
                40, "; ".join(told(key) for key in keys[:3]) + "; and 37 more, the last of them " + told(keys[-1]),
                keys[-1], 40, str(self.root)))
            # A key in the middle passes over the 16 up to it and leaves 24 refusing; the line then gets the last key.
            partial = signed("d", memory_integrity_skip_through=keys[15])
            refused(self.plan("partial.json", cfg=partial), unit.unreadable(
                24, "; ".join(told(key) for key in keys[16:19]) + "; and 21 more, the last of them " + told(keys[-1]),
                keys[-1], 40, str(self.root), kept=16, replaces=True), partial)
            # The owner's entry, beside a retry entry: the most these lines can add to a plan.
            named = signed("e", memory_integrity_retry=unit.T3, memory_integrity_skip_through=keys[-1])
            third = self.plan("third.json", cfg=named)
            self.assertEqual(win.notice("hvci-enable", "harden", {}) + [
                unit.retry_notice(unit.T3), unit.through_notice(keys[-1])], parse(third.read_bytes())["notice"])
            self.assertLess(len(third.read_bytes()), 65536 // 4)
            done = self.run_plan(third, cfg=named)
            passed = unit.skipped(40, keys[-1])["skipped_records"]
            self.assertEqual(("apply_configured", passed, False, {"value": 1, "missing_keys": 0}),
                             (done["status"], done["skipped_records"], "retry_acknowledged" in done, self.state))
            intent = [e["evidence"] for e in journal.inspect(self.root, include_events=True).events
                      if e["evidence"]["action"] == "apply_intent" and e["evidence"]["record"] == done["transaction"]]
            self.assertEqual([passed], [e["fields"]["skipped_records"] for e in intent])
            self.assertEqual(before + ["apply_intent", "apply_configured"], self.actions())
            self.assertEqual(files, sorted(f.name for f in self.root.glob("*.seg"))[:len(files)])

    def test_a_first_apply_and_a_record_that_speaks_against_nothing_carry_no_acknowledgement(self):
        self.memory_integrity({"value": 0, "missing_keys": 0})
        log = StartLog()
        with patch.object(win, "reg_read", self.registry({"value": 1})):
            first = self.plan("first.json")
            done = self.run_plan(first)
            self.assertNotIn("retry_acknowledged", done)
            intent = journal.inspect(self.root, include_events=True).events[0]["evidence"]
            self.assertEqual(("apply_intent", False), (intent["action"], "retry_acknowledged" in intent["fields"]))
            log.restart()  # the value is in place; VBS does not run here, so memory integrity does not either
            self.assertEqual((True, {"vbs_running": False, "memory_integrity_running": False}),
                             tuple(self.observe_phase(first, "apply", log)[k] for k in ("matches", "provider")))
            self.assertEqual("rollback_configured", self.run_plan(first, "control-rollback")["status"])
            again = self.run_plan(self.plan("again.json"))
            self.assertEqual(("apply_configured", False), (again["status"], "retry_acknowledged" in again))

    def test_control_observe_records_the_memory_integrity_count_of_the_start(self):
        self.memory_integrity({"value": 0, "missing_keys": 0})
        log = StartLog()
        with patch.object(win, "reg_read", self.registry({"value": 1})):
            path = self.plan()
            self.run_plan(path)
        log.restart()
        self.OBSERVED = {"vbs_running": True, "memory_integrity_running": True}
        log.codeintegrity = [{"id": 3087, "image": None}, {"id": 3087, "image": None}]
        seen = self.observe_phase(path, "apply", log)
        self.assertEqual({"since": StartLog.STAMP[StartLog.AFTER], "counts": {"3087": {"count": 2, "at_least": False}}},
                         seen["context"])
        self.assertEqual([{"log": "Microsoft-Windows-CodeIntegrity/Operational", "ids": [3087],
                           "since": StartLog.STAMP[StartLog.AFTER], "cap": 10000, "process": False}], log.asked)
        self.assertEqual({"vbs_running": True, "memory_integrity_running": True}, seen["provider"])

    def test_what_the_self_disable_notice_says_of_a_rollback_is_what_the_rollback_does(self):
        """Windows turned memory integrity off by itself after the apply (the value reads 0; that Windows writes it so
        is UNVERIFIED). The notice says: over a value that was 0 before, the rollback records and writes nothing; over
        a value that was absent before, it stops, records nothing, and control-observe has no rollback to observe."""
        notice = win.notice("hvci-enable", "harden", {})[2]
        for name, before in (("was-off", {"value": 0, "missing_keys": 0}), ("was-absent", {"value": None, "missing_keys": 1})):
            with self.subTest(before=before), patch.object(win, "reg_read", self.registry({"value": 1})):
                self.memory_integrity(before)
                self.root = self.tmp / ("ledger-" + name)
                path = self.plan(name + ".json")
                self.run_plan(path)
                self.assertEqual(([("hvci-enable", {"value": 1, "missing_keys": 0})], ["apply_intent", "apply_configured"]),
                                 (self.writes[-1:], self.actions()))
                written = len(self.writes)
                self.state = {"value": 0, "missing_keys": 0}  # turned off by Windows, not by this tool
                if before["value"] == 0:
                    self.assertIn("if that is the value from before the apply, the rollback records it and writes nothing",
                                  notice)
                    self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
                    self.assertEqual((written, ["apply_intent", "apply_configured", "rollback_intent", "rollback_configured"]),
                                     (len(self.writes), self.actions()))
                    continue
                self.assertIn("if not, it stops with 'pre-state changed; automatic overwrite refused', records nothing, "
                              "and control-observe has no rollback to observe", notice)
                for _ in range(2):  # and a second try changes nothing: "do not retry the rollback"
                    with self.assertRaisesRegex(Invalid, "^pre-state changed; automatic overwrite refused$"):
                        self.run_plan(path, "control-rollback")
                    self.assertEqual((written, ["apply_intent", "apply_configured"]), (len(self.writes), self.actions()))
                log = StartLog()
                log.restart()
                with self.assertRaisesRegex(Invalid, "^the selected phase is unavailable for observation$"):
                    self.observe_phase(path, "rollback", log)
                self.assertEqual({"api": "HKLM 64-bit DWORD", "key": win.HVCI, "name": "Enabled", **before},
                                 parse(path.read_bytes())["rollback_operation"])


class WouldBlockBindingUnitTest(unittest.TestCase):
    """The pieces the plan binding of the would-block report adds, each over stand-ins: no PowerShell is started, no
    registry value and no Defender setting is read."""

    def test_weaker_modes_are_what_order_names_for_a_control_that_has_both_modes(self):
        expected = {("asr-drivers", "block"): ("audit", "warn"), ("asr-lsass", "block"): ("audit",),  # no warn: ASR_NO_WARN
                    ("asr-drivers", "warn"): ("audit",), ("mp-pua", "block"): ("audit",),
                    ("mp-network-protection", "block"): ("audit",), ("mp-cfa", "block-disk"): ("audit",),
                    ("mp-cloud-level", "high-plus"): ("high",)}
        for (item, mode), modes in expected.items():
            with self.subTest(item=item, mode=mode):
                self.assertEqual(modes, win.weaker_modes(item, mode))
        for item, mode in (("asr-drivers", "audit"), ("asr-lsass", "warn"), ("asr-office-injection", "warn"),
                           ("mp-pua", "audit"), ("mp-cfa", "block"),
                           ("mp-cloud-level", "high"), ("mp-cloud-level", "block"), ("lsa-protection", "harden"),
                           ("llmnr-off", "harden"), ("hvci-enable", "harden")):
            with self.subTest(item=item, mode=mode):
                self.assertEqual((), win.weaker_modes(item, mode))
        # Every plan that carries a report and is not LSA protection names at least one weaker mode, each one a mode
        # the report module counts from, and each apply writes the read-back that marks it.
        for item, entry in win.all_controls().items():
            for mode in entry["modes"]:
                if wouldblock.required(item, mode) and item != wouldblock.LSA:
                    with self.subTest(item=item, mode=mode):
                        weaker = win.weaker_modes(item, mode)
                        self.assertTrue(weaker)
                        for found in weaker:
                            wouldblock.spec(item, mode, found)
                            before = {"action": 2 if found == "warn" else 0} if item not in win.PREFERENCES else {
                                "value": 0, "stored": "unknown" if win.PREFERENCES[item].local_key is None else True}
                            self.assertTrue(control.holds_mode(item, found, win.desired(item, found, before)))
                            self.assertFalse(control.holds_mode(item, mode, win.desired(item, found, before)))

    def test_weaker_entries_are_this_tools_applies_of_the_weaker_mode_that_prior_apply_accepts_newest_first(self):
        def row(action, record, minute, item="asr-drivers", source="control-helper", **fields):
            return {"source": source, "record": record, "action": action, "occurred": f"2026-11-01T10:{minute:02}:00.000000Z",
                    "fields": {"item": item, **fields}}
        audit, block, unset = {"action": 2}, {"action": 1}, {"action": None}
        rows = [row("apply_intent", "t1", 1, target=audit), row("apply_configured", "t1", 2, readback=audit),
                row("rollback_intent", "t1", 3), row("rollback_configured", "t1", 4, readback=unset),
                row("apply_intent", "t2", 5, target=audit), row("apply_configured", "t2", 6, readback=audit),
                row("apply_confirmed", "t3", 7, readback=audit),
                row("apply_confirmed", "t4", 8, item="asr-lsass", readback=audit),  # another rule
                row("apply_confirmed", "t5", 9, source="control-receipt", readback=audit),  # an imported receipt
                row("apply_intent", "t6", 10, target=block), row("apply_configured", "t6", 11, readback=block),
                row("apply_observation", "t3", 12, readback=audit, matches=True)]
        self.assertEqual([("audit", rows[6]), ("audit", rows[5])], control.weaker_entries("asr-drivers", "block", rows))
        self.assertEqual([("audit", rows[7])], control.weaker_entries("asr-lsass", "block", rows))
        # A later rollback of the first apply of audit leaves nothing: prior_apply counts only what follows the last
        # rollback of any apply of the weaker mode. And a transaction that is rolled back never counts.
        self.assertEqual([], control.weaker_entries("asr-drivers", "block", rows + [row("rollback_intent", "t2", 13)]))
        self.assertEqual([("audit", rows[5])], control.weaker_entries(
            "asr-drivers", "block", rows + [row("rollback_intent", "t3", 13)]))
        # A rollback of the stronger mode's own transaction undoes no apply of audit.
        self.assertEqual([("audit", rows[6]), ("audit", rows[5])], control.weaker_entries(
            "asr-drivers", "block", rows + [row("rollback_intent", "t6", 13)]))
        # prior_apply is the judge of each entry: what it refuses is not found, whatever the entry holds.
        judge = MagicMock(return_value=False)
        with patch.object(win, "prior_apply", judge):
            self.assertEqual([], control.weaker_entries("asr-drivers", "block", rows))
        self.assertEqual({("asr-drivers", "block")}, {call.args[:2] for call in judge.call_args_list})
        self.assertEqual(3, judge.call_count)  # once for each apply of audit of this rule by this tool (t1, t2, t3)
        for item, mode in (("lsa-protection", "harden"), ("asr-drivers", "audit"), ("llmnr-off", "harden")):
            self.assertEqual([], control.weaker_entries(item, mode, rows))
        stored = [row("apply_confirmed", "p1", 1, item="mp-pua", readback={"value": 2, "stored": "unknown"}),
                  row("apply_configured", "p2", 2, item="mp-pua", readback={"value": 1, "stored": "unknown"}),
                  row("apply_confirmed", "p3", 3, item="mp-pua", readback={"value": True, "stored": "unknown"})]
        self.assertEqual([("audit", stored[0])], control.weaker_entries("mp-pua", "block", stored))

    def test_the_exclusion_count_is_of_distinct_path_entries_in_both_lists_and_never_a_guess(self):
        sent = []
        def listing(answer):
            def powershell(script, params=None):
                sent.append((script, params))
                return answer
            return patch.object(win, "powershell", powershell)
        with listing({"entries": ["C:\\Users\\example\\Tools", "c:\\users\\EXAMPLE\\tools\\", "D:\\Build"],
                      "policy": ["C:\\Users\\example\\Tools", "%ProgramData%\\ExampleVendor", "*\\cache"]}):
            self.assertEqual(4, win.exclusion_count())
        self.assertEqual([(win.EXCLUSION_SCRIPT, {"paths": "HKLM:\\" + win.EXCLUSION_PATHS, "limit": win.MAX_EXCLUSIONS})], sent)
        with listing({"entries": [], "policy": []}):
            self.assertEqual(0, win.exclusion_count())
        for answer, why in ((None, "unexpected form"), ({"entries": []}, "unexpected form"),
                            ({"entries": "C:\\Tools", "policy": []}, "unexpected form"),
                            ({"entries": [1], "policy": []}, "unexpected form"),
                            ({"entries": ["x"] * (win.MAX_EXCLUSIONS + 1), "policy": []}, "unexpected form"),
                            ({"entries": ["N/A: Must be an administrator to view exclusions"], "policy": []},
                             "the list may be hidden"),
                            ({"entries": ["C:\\Build", "tools"], "policy": []}, "the list may be hidden")):
            with self.subTest(answer=str(answer)[:40]), listing(answer), self.assertRaisesRegex(Invalid, why):
                win.exclusion_count()
        for word in ("Set-MpPreference", "Add-MpPreference", "Remove-MpPreference", "Set-Item", "New-Item"):
            self.assertNotIn(word, win.EXCLUSION_SCRIPT)

    def test_office_and_smart_app_control_are_read_as_exact_answers_or_refused(self):
        sent = []
        def answered(answer):
            def powershell(script, params=None):
                sent.append((script, params))
                return answer
            return patch.object(win, "powershell", powershell)
        for answer in (True, False):
            with answered({"office": answer}):
                self.assertIs(answer, control.office_installed())
        self.assertEqual((control.OFFICE_SCRIPT, {"programs": list(control.OFFICE_PROGRAMS)}), sent[0])
        for answer in (None, {}, {"office": "True"}, {"office": 1}, {"office": True, "path": "x"}, [True]):
            with self.subTest(answer=answer), answered(answer), self.assertRaisesRegex(
                    Invalid, "^whether Office is installed under Program Files could not be read: the answer has an "
                    "unexpected form$"):
                control.office_installed()
        for word in ("Remove-", "Set-", "New-Item", "Out-File", "Start-Process", "Invoke-"):
            self.assertNotIn(word, control.OFFICE_SCRIPT)  # it only looks at folders and file names
        read = []
        for value, expected in ((None, False), (0, False), (1, True), (2, True), (7, True)):
            with self.subTest(value=value), patch.object(
                    win, "reg_read", lambda path, name, v=value: read.append((path, name)) or {"value": v, "missing_keys": 0}):
                self.assertIs(expected, control.smart_app_control())
        self.assertEqual({win.SAC}, set(read))
        with patch.object(win, "reg_read", side_effect=PermissionError(5, "Access is denied")), self.assertRaisesRegex(
                Invalid, r"^the Smart App Control state could not be read \(PermissionError: .+\)$"):
            control.smart_app_control()

    def test_which_plans_carry_a_report(self):
        for item, mode, needed in (("asr-drivers", "block", True), ("mp-pua", "block", True), ("mp-cfa", "block-disk", True),
                                   ("mp-network-protection", "block", True), ("lsa-protection", "harden", True),
                                   ("asr-drivers", "audit", False), ("mp-pua", "audit", False),
                                   ("mp-cloud-level", "high", False), ("mp-cloud-level", "high-plus", False),
                                   ("hvci-enable", "harden", False), ("llmnr-off", "harden", False)):
            with self.subTest(item=item, mode=mode):
                self.assertIs(needed, control.report_needed(item, mode, {"action": 2}, {"action": 1}))
                self.assertFalse(control.report_needed(item, mode, {"action": 1}, {"action": 1}))  # nothing to change
        self.assertEqual([control.NO_CLOUD_EVIDENCE], control.evidence_notice("mp-cloud-level", 1, 2, None, "guest"))
        self.assertEqual([], control.evidence_notice("mp-cloud-level", 2, 2, None, "guest"))
        self.assertEqual([], control.evidence_notice("mp-pua", 1, 2, None, "guest"))


@unittest.skipUnless(OPENSSH, "Windows OpenSSH required")
class WouldBlockPlanTest(TransactionHarness):
    """The would-block report in a plan: control-plan builds it from the journal and from this tool's apply of the
    weaker mode in the control ledger, the owner signs it with the plan, and a control-apply that is going to write
    builds it again and refuses on a difference. Over an ASR rule, an Office rule, LSA protection and the cloud level;
    the Defender preferences are in tests/test_defender_preferences.py. Every program path is invented. An audit
    apply is given its age by replacing control.utc_now while it is recorded."""
    ITEM = "asr-drivers"
    OBSERVED = {"engine": "1", "platform": "1", "running_mode": "Normal", "real_time": True}
    PRODUCTION = "cd" * 32
    TOOL = "C:\\Users\\example\\Downloads\\exampletool.exe"
    OTHER = "C:\\Program Files\\ExampleVendor\\exampleagent.exe"
    NOT_AS_WRITTEN = r"^the signed plan's would-block report is not as this helper writes it \({}\); make a new plan$"
    DIFFERS = r"^the report built again from the journal differs from the signed one \(in {}\); make a new plan$"
    EXPIRED = "^the journal no longer holds the whole audit window; make a new plan$"

    def setUp(self):
        super().setUp()
        self.state = {"action": None}
        self.number = 0

    def ago(self, **age):
        return (datetime.now(timezone.utc) - timedelta(**age)).isoformat(timespec="microseconds").replace("+00:00", "Z")

    def select(self, mode):
        self.cfg = self.config(items={self.ITEM: mode})

    def audited(self, days=20, name="audit.json"):
        """This tool's apply of audit (a confirmation, where audit is already in place), recorded as made `days` ago;
        block is selected afterwards. Returns the audit plan."""
        self.select("audit")
        path = self.plan(name)
        with patch.object(control, "utc_now", return_value=self.ago(days=days)):
            self.assertIn(self.run_plan(path)["status"], ("apply_configured", "already configured"))
        self.select("block")
        return path

    def ingest(self, *rows, rule=None):
        """rows: (event id, time, program), Defender records of this rule, appended to the journal as `wardbook
        ingest` reads an export."""
        lines = []
        for code, at, image in rows:
            self.number += 1
            lines.append(json.dumps({"os": "windows", "source": "defender", "event": code, "epoch": "defender.1",
                                     "record": str(self.number), "time": at,
                                     "data": {"rule_id": rule or win.ASR[self.ITEM[4:]], "image": image}}))
        path = self.tmp / "export.jsonl"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        result = journal.append(self.journal_for_plan(), list(read_input(path, config.load(BASE / "wardbook.toml"))))
        self.assertEqual(0, result["rejected"])

    def doc(self, path):
        return parse(path.read_bytes())

    def resigned(self, path, name, edit):
        doc = self.doc(path)
        edit(doc)
        other = self.tmp / name
        other.write_bytes(canonical(doc) + b"\n")
        return self.sign(other)

    def said(self, doc):
        """The notice lines about the report: from its statement on."""
        notice = doc["notice"]
        return notice[next(i for i, line in enumerate(notice) if line.startswith("would-block report (")):]

    def block_writes(self):
        return [state for _, state in self.writes if state == {"action": 1}]

    def test_a_plan_that_carries_a_report_is_refused_without_the_journal_or_unelevated(self):
        self.audited()
        what = "^a plan for asr-drivers in block mode carries a would-block report, "
        with self.assertRaisesRegex(Invalid, what + "which control-plan builds from the service journal: name the "
                                    "journal with --journal$"):
            self.plan("block.json", journal=False)
        with self.assertRaisesRegex(Invalid, what + "and the journal and the control ledger it is built from are "
                                    "readable by administrators only: run control-plan from an elevated administrator "
                                    "console$"):
            self.plan("block.json", elevated=False)
        self.assertFalse((self.tmp / "block.json").exists())
        block = self.plan("block.json")
        with self.assertRaisesRegex(Invalid, "^this plan carries a would-block report, which control-apply builds again "
                                    "from the service journal before it writes: name the journal with --journal$"):
            self.run_plan(block, journal=None)
        self.assertEqual(([], ["apply_intent", "apply_configured"]), (self.block_writes(), self.actions()))
        self.assertEqual("apply_configured", self.run_plan(block)["status"])
        # A rollback reads neither the report nor the journal.
        with patch.object(wouldblock, "build", side_effect=AssertionError("a rollback built the report")), \
                patch.object(control, "report_form", side_effect=AssertionError("a rollback read the report")):
            self.assertEqual("rollback_configured", self.run_plan(block, "control-rollback", journal=None)["status"])
        self.assertEqual({"action": 2}, self.state)

    def test_the_window_starts_at_the_newest_apply_of_audit_that_is_not_rolled_back(self):
        first = self.audited(days=40, name="audit-1.json")
        with patch.object(control, "utc_now", return_value=self.ago(days=35)):
            self.run_plan(first, "control-rollback")
        self.audited(days=30, name="audit-2.json")
        applied = [r["evidence"] for r in journal.inspect(self.root, include_events=True).events
                   if r["evidence"]["action"] == "apply_configured"]
        judge = MagicMock(side_effect=win.prior_apply)
        with patch.object(win, "prior_apply", judge):
            report = self.doc(self.plan("block-1.json"))["would_block"]
        self.assertEqual(("audit", applied[1]["occurred"], 30),
                         (report["weaker_mode"], report["window"]["start"], report["window"]["days"]))
        self.assertEqual({("asr-drivers", "block")}, {call.args[:2] for call in judge.call_args_list})
        # A later confirmation of audit is the newest entry: the window starts there.
        self.audited(days=10, name="audit-3.json")
        confirmed = [r["evidence"] for r in journal.inspect(self.root, include_events=True).events
                     if r["evidence"]["action"] == "apply_confirmed"]
        doc = self.doc(self.plan("block-2.json"))
        report = doc["would_block"]
        self.assertEqual((confirmed[0]["occurred"], 10), (report["window"]["start"], report["window"]["days"]))
        self.assertIn("the report's window starts at this tool's apply of audit, the newest that planning found in the "
                      "control ledger and not rolled back (" + confirmed[0]["occurred"] + "), and ends at the report time "
                      + report["created"], doc["notice"])

    def audit_then_warn_then_set_back_outside(self):
        """This tool's audit, then its warn (not rolled back), then the rule moved from 6 back to 2 outside the tool.
        Returns the ledger times of the audit and the warn apply; block is selected."""
        self.state = {"action": None}
        self.select("audit")
        self.assertEqual("apply_configured", self.run_plan(self.plan("audit.json", journal=False, elevated=False),
                                                           journal=None)["status"])
        self.select("warn")
        self.assertEqual("apply_configured", self.run_plan(self.plan("warn.json"))["status"])
        self.state = {"action": 2}
        self.select("block")
        audit, warn = [r["evidence"]["occurred"] for r in journal.inspect(self.root, include_events=True).events
                       if r["evidence"]["action"] == "apply_configured"]
        return audit, warn

    def test_a_block_over_audit_starts_its_report_at_the_audit_entry_though_a_newer_warn_entry_stands(self):
        """The report started at the newer warn entry, with weaker mode warn, over a window in which the rule was
        partly in audit: an audit record of that time went uncounted, and nothing compared the two modes."""
        audit, warn = self.audit_then_warn_then_set_back_outside()
        block = self.plan("block.json")
        doc = self.doc(block)
        report = doc["would_block"]
        self.assertEqual(("audit", audit), (report["weaker_mode"], report["window"]["start"]))
        self.assertLess(audit, warn)
        self.assertIn("the report's window starts at this tool's apply of audit, the newest that planning found in the "
                      "control ledger and not rolled back (" + audit + "), and ends at the report time " + report["created"],
                      doc["notice"])
        self.assertEqual("apply_configured", self.run_plan(block)["status"])
        self.assertEqual({"action": 1}, self.state)

    def test_a_signed_plan_whose_report_starts_at_the_other_weaker_mode_is_refused_at_apply(self):
        audit, warn = self.audit_then_warn_then_set_back_outside()
        # A plan as planning made it before: over a rule in audit, with a report that starts at the warn entry.
        with patch.object(win, "asr_held", lambda item, state: "warn", create=True):
            other = self.plan("other.json")
        report = self.doc(other)["would_block"]
        self.assertEqual(({"action": 2}, "warn", warn),
                         (self.doc(other)["contract"]["before"], report["weaker_mode"], report["window"]["start"]))
        before = (len(self.writes), self.actions())
        with self.assertRaisesRegex(Invalid, "^this plan was made while the rule was in audit mode, and its would-block "
                                             "report starts at an apply of warn: the report does not cover the mode "
                                             "that is in place, so it shows nothing about what this plan would stop; "
                                             "make a new plan$"):
            self.run_plan(other)
        self.assertEqual(before, (len(self.writes), self.actions()))
        self.assertEqual([], self.block_writes())

    def test_a_block_plan_over_a_warn_on_a_rule_without_a_warn_mode_is_refused_and_not_written(self):
        """The rule is in this tool's audit; then someone sets it to 6 outside the tool. Planning wrote the block plan
        and apply refused it for want of "an apply of warn", which this rule can never have."""
        for item in ("asr-lsass", "asr-office-injection"):
            with self.subTest(item=item):
                self.ITEM, self.state = item, {"action": 2}
                self.audited(name=item + "-audit.json")
                self.state = {"action": 6}
                with self.assertRaises(Invalid) as caught:
                    self.plan(item + "-block.json")
                self.assertEqual(AsrWarnUnitTest.FOREIGN_WARN, str(caught.exception))
                self.assertFalse((self.tmp / (item + "-block.json")).exists())
                self.assertEqual([], self.block_writes())

    def test_a_warn_plan_over_warn_is_confirm_only_and_records_apply_confirmed(self):
        self.state = {"action": 6}
        self.select("warn")
        path = self.plan("warn.json", journal=False, elevated=False)  # the states are equal: no report
        doc = self.doc(path)
        self.assertNotIn("would_block", doc)
        self.assertTrue(doc["notice"][0].startswith("confirm-only:"))
        # No order is asked of a confirmation, so the plan does not say one is: the proof is asked of the later block.
        self.assertNotIn("order enforced at apply", " ".join(doc["notice"]))
        self.assertIn("Windows shows its own prompt only for rules that notify (ASR reference); unblocking needs "
                      "administrator approval on current platforms (file 03; row 11.3).", doc["notice"])
        result = self.run_plan(path, journal=None)
        self.assertEqual(("already configured", "apply_confirmed"), (result["status"], result["recorded"]))
        self.assertEqual(([], ["apply_confirmed"]), (self.writes, self.actions()))

    def test_block_over_block_changes_nothing_and_carries_no_report(self):
        self.state = {"action": 1}
        self.select("block")
        path = self.plan("block.json", journal=False, elevated=False)
        self.assertNotIn("would_block", self.doc(path))
        self.assertIn("an apply of audit or warn for this rule by this tool, not since rolled back",
                      " ".join(self.doc(path)["notice"]))
        result = self.run_plan(path, journal=None)
        self.assertEqual(["status", "transaction"], sorted(result))  # no "recorded": no later mode builds on a block
        self.assertEqual("already configured", result["status"])
        self.assertEqual([], self.writes)
        self.assertFalse(self.root.exists())  # the control ledger was not even created

    def test_block_after_warn_starts_its_report_at_the_warn_entry_and_a_warn_rolled_back_refuses_a_later_block(self):
        self.state = {"action": None}
        self.select("audit")
        audit = self.plan("audit.json", journal=False, elevated=False)
        self.assertEqual("apply_configured", self.run_plan(audit, journal=None)["status"])
        self.select("warn")
        warn = self.plan("warn.json")  # a report: the audit apply is the weaker entry
        self.assertEqual({"action": 6}, self.doc(warn)["contract"]["after"])
        self.assertEqual("apply_configured", self.run_plan(warn)["status"])
        # A second warn plan confirms the applied warn and gives block its proof in the ledger.
        confirm = self.plan("warn-confirm.json", journal=False)
        self.assertTrue(self.doc(confirm)["notice"][0].startswith("confirm-only:"))
        self.assertEqual("already configured", self.run_plan(confirm, journal=None)["status"])
        self.select("block")
        block = self.plan("block.json")
        doc = self.doc(block)
        report = doc["would_block"]
        applied = [r["evidence"] for r in journal.inspect(self.root, include_events=True).events
                   if r["evidence"]["action"] in ("apply_configured", "apply_confirmed")]
        self.assertEqual(("warn", applied[-1]["occurred"]), (report["weaker_mode"], report["window"]["start"]))
        self.assertIn("the report's window starts at this tool's apply of warn, the newest that planning found in the "
                      "control ledger and not rolled back (" + applied[-1]["occurred"] + "), and ends at the report time "
                      + report["created"], doc["notice"])
        self.assertEqual("apply_configured", self.run_plan(block)["status"])
        self.assertEqual({"action": 1}, self.state)
        # The rollbacks write the warn 6 and then the audit 2 back.
        self.assertEqual("rollback_configured", self.run_plan(block, "control-rollback")["status"])
        self.assertEqual({"action": 6}, self.state)
        again = self.plan("block-again.json")  # made while the warn stands: the block's own rollback cancels no warn
        self.assertEqual("warn", self.doc(again)["would_block"]["weaker_mode"])
        self.assertEqual("rollback_configured", self.run_plan(warn, "control-rollback")["status"])
        self.assertEqual({"action": 2}, self.state)
        self.assertEqual([{"action": 2}, {"action": 6}, {"action": 1}, {"action": 6}, {"action": 2}],
                         [state for _, state in self.writes])
        # The warn was rolled back: the plan made over it is refused at apply, by the order and before any write, and
        # a new block plan over the audit value finds no apply left to start its report from.
        with self.assertRaisesRegex(Invalid, "^ASR block requires an apply of warn for this rule recorded in the "
                                             "control ledger by this tool and not rolled back$"):
            self.run_plan(again)
        with self.assertRaisesRegex(Invalid, "^no would-block report can be built: its window starts at this tool's "
                                             "apply of audit for asr-drivers, and the control ledger records none "
                                             r"that is not rolled back\. Apply audit first"):
            self.plan("block-over-audit.json")
        self.assertEqual(5, len(self.writes))
        # An audit confirmed again is the proof a block over 2 needs.
        self.select("audit")
        confirmed = self.plan("audit-again.json", journal=False, elevated=False)
        self.assertEqual("already configured", self.run_plan(confirmed, journal=None)["status"])
        self.select("block")
        over_audit = self.plan("block-over-audit.json")
        self.assertEqual("audit", self.doc(over_audit)["would_block"]["weaker_mode"])
        self.assertEqual("apply_configured", self.run_plan(over_audit)["status"])
        self.assertEqual({"action": 1}, self.state)

    def test_a_cloud_rule_needs_cloud_membership_at_planning_and_at_apply(self):
        self.ITEM, self.cfg = "asr-untrusted-executables", None
        self.select("audit")
        membership = {**self.OBSERVED, "cloud_membership": 0}
        with patch.object(win, "observation", lambda i: dict(membership)):
            with self.assertRaisesRegex(Invalid, r"^this ASR rule acts only with Microsoft cloud membership, and Defender "
                                        r"reports MAPSReporting 0 \(not 1 or 2\); use a guest and a machine with "
                                        r"membership, or choose another rule$"):
                self.plan("none.json", journal=False, elevated=False)
            self.assertFalse((self.tmp / "none.json").exists())
            membership["cloud_membership"] = 3
            with self.assertRaisesRegex(Invalid, "reports MAPSReporting 3"):
                self.plan("three.json", journal=False, elevated=False)
            membership["cloud_membership"] = 2
            path = self.plan("yes.json", journal=False, elevated=False)
        self.assertIn("this rule acts only with Microsoft cloud membership (MAPSReporting 1 or 2), which the guest and "
                      "this PC must share; apply refuses when membership is not 1 or 2", self.doc(path)["notice"])
        # A plan whose signed provider state carries 0 matches the observation, and apply refuses on the value itself.
        def zero(doc):
            doc["provider_before"]["cloud_membership"] = 0
        zeroed = self.resigned(path, "zero.json", zero)
        membership["cloud_membership"] = 0
        with patch.object(win, "observation", lambda i: dict(membership)):
            with self.assertRaisesRegex(Invalid, "^this ASR rule acts only with Microsoft cloud membership"):
                self.run_plan(zeroed)
        self.assertEqual(([], []), (self.writes, self.actions()))
        membership["cloud_membership"] = 2
        with patch.object(win, "observation", lambda i: dict(membership)):
            self.assertEqual("apply_configured", self.run_plan(path)["status"])
        self.assertEqual({"action": 2}, self.state)
        # The way back is never closed by the membership: a rollback does not ask for it.
        membership["cloud_membership"] = 0
        with patch.object(win, "observation", lambda i: dict(membership)):
            self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
        self.assertEqual({"action": None}, self.state)

    def test_every_status_is_stated_and_only_counted_records_are_worded_as_a_finding(self):
        self.audited(days=14)
        last = ("control-apply needs --journal: before it writes, it builds this report again from the same journal up to "
                "entry {} and refuses if anything but the exclusion count differs")
        def made(name):
            doc = self.doc(self.plan(name))
            report, lines = doc["would_block"], self.said(doc)
            self.assertEqual((control.GUEST_PLAN, last.format(report["journal_tip"]["sequence"])), tuple(lines[-2:]))
            return report, lines
        # The Defender channel recorded nothing in the window.
        report, lines = made("nothing.json")
        self.assertEqual(("no_evidence", 0), (report["status"], report["events"]))
        self.assertEqual(["would-block report (no_evidence): No evidence: the defender log recorded nothing in this "
                          "window, so this report does not say what would be blocked.", control.NO_FINDING], lines[:2])
        # It recorded something, and nothing of this rule: status evidence with nothing counted is no finding either.
        self.ingest(("1122", self.ago(days=5), self.TOOL), rule=win.ASR["lsass"])
        report, lines = made("uncounted.json")
        self.assertEqual(("evidence", 0, []), (report["status"], report["events"], report["programs"]))
        self.assertEqual(["would-block report (evidence): No record of this kind (asr_audited) in 14 days of audit; this "
                          "does not show that the stronger mode will stop nothing.", control.NO_FINDING], lines[:2])
        # Counted records: the one report that is worded as a finding, and the only one without the line that it is none.
        self.ingest(("1122", self.ago(days=4), self.TOOL), ("1122", self.ago(days=3), self.TOOL),
                    ("1122", self.ago(days=2), self.OTHER))
        report, lines = made("counted.json")
        self.assertEqual(("evidence", 3), (report["status"], report["events"]))
        self.assertEqual("would-block report (evidence): In 14 days of audit, Defender would have stopped 2 programs 3 "
                         "times.", lines[0])
        self.assertNotIn(control.NO_FINDING, lines)
        self.assertNotIn("exampletool", " ".join(lines))  # no line of the notice holds a program's name
        # A journal that starts inside the window cannot show the whole of it.
        self.journal = self.tmp / "new-journal"
        journal.init(self.journal)
        self.ingest(("1122", self.ago(days=4), self.TOOL))
        report, lines = made("incomplete.json")
        self.assertEqual(("incomplete", ["journal_starts_in_window"]),
                         (report["status"], [g["action"] for g in report["coverage"]["gaps"]]))
        self.assertEqual(["would-block report (incomplete): Incomplete: the journal has a gap in the defender records of "
                          "this window, so this report does not say what would be blocked.", control.NO_FINDING], lines[:2])
        self.assertEqual("this report is no finding that the stronger mode will block nothing: it shows nothing about "
                         "that. Whoever signs this plan accepts the stronger mode without that evidence", control.NO_FINDING)
        # No status refuses the apply: the owner has signed what the report says.
        self.assertEqual("apply_configured", self.run_plan(self.tmp / "incomplete.json")["status"])

    def test_a_report_older_than_ten_minutes_or_newer_than_its_plan_is_refused(self):
        self.audited()
        old = (r"^the would-block report was more than 10 minutes old when the plan was made \(report \S+Z\); ")
        with patch.object(control, "utc_now", return_value=self.ago(minutes=11)), \
                self.assertRaisesRegex(Invalid, old + "no plan was written: run control-plan again$"):
            self.plan("old.json")
        self.assertFalse((self.tmp / "old.json").exists())
        # At apply, from the signed times alone: a plan as a helper without the rule at planning would make it.
        with patch.object(control, "utc_now", return_value=self.ago(minutes=11)), \
                patch.object(control, "REPORT_AGE", timedelta(minutes=20)):
            aged = self.plan("old.json")
        with self.assertRaisesRegex(Invalid, old + "make a new plan$"):
            self.run_plan(aged)
        def earlier(doc):
            made = datetime.fromisoformat(doc["would_block"]["created"])
            doc["created"] = (made - timedelta(seconds=1)).isoformat()
        with self.assertRaisesRegex(Invalid, r"^the would-block report is newer than the plan that carries it \(report "
                                    r"\S+Z\); make a new plan$"):
            self.run_plan(self.resigned(self.plan("new.json"), "newer.json", earlier))
        self.assertEqual(([], ["apply_intent", "apply_configured"]), (self.block_writes(), self.actions()))
        with patch.object(control, "utc_now", return_value=self.ago(minutes=9)):
            recent = self.plan("recent.json")
        self.assertEqual("apply_configured", self.run_plan(recent)["status"])

    def test_apply_builds_the_report_again_as_of_the_signed_time_and_only_up_to_the_signed_tip(self):
        self.audited()
        self.ingest(("1122", self.ago(days=5), self.TOOL), ("1122", self.ago(days=4), self.TOOL),
                    ("1122", self.ago(days=3), self.OTHER))
        block = self.plan("block.json")
        report = self.doc(block)["would_block"]
        self.assertEqual(("evidence", 3, 2, 20), (report["status"], report["events"], len(report["programs"]),
                                                  report["window"]["days"]))
        # The journal moves on, with a record inside the window: built up to the signed tip, the report is the same.
        self.ingest(("1122", self.ago(days=2), "C:\\Users\\example\\Downloads\\later.exe"))
        built = MagicMock(side_effect=wouldblock.build)
        with patch.object(wouldblock, "build", built):
            self.assertEqual("apply_configured", self.run_plan(block)["status"])
        built.assert_called_once()
        (root, item, mode, weaker, entry, now), more = built.call_args
        self.assertEqual((self.journal, "asr-drivers", "block", "audit", report["created"], report["journal_tip"]),
                         (root, item, mode, weaker, now, more["tip"]))
        self.assertEqual((report["window"]["start"], "apply_configured"), (entry["occurred"], entry["action"]))
        # Without the tip the later record is counted: the tip is what keeps the two reports equal.
        self.assertEqual(4, wouldblock.build(self.journal, "asr-drivers", "block", "audit", entry, report["created"])["events"])

    def test_a_signed_report_that_the_journal_does_not_give_again_is_refused_before_any_write(self):
        self.audited()
        self.ingest(("1122", self.ago(days=5), self.TOOL), ("1122", self.ago(days=4), self.OTHER))
        block = self.plan("block.json")
        def another_program(doc):
            doc["would_block"]["programs"][0]["image"] = "C:\\Users\\example\\Downloads\\another.exe"
        with self.assertRaisesRegex(Invalid, self.DIFFERS.format("programs")):
            self.run_plan(self.resigned(block, "forged.json", another_program))
        other = seeded_journal(self.tmp / "other-journal")
        with self.assertRaisesRegex(Invalid, r"^the would-block report could not be built again from the journal \(the "
                                    r"journal at the report's journal tip is not the journal the report was built from\); "
                                    "nothing was changed$"):
            self.run_plan(block, journal=other)
        with self.assertRaisesRegex(Invalid, r"^the would-block report could not be built again from the journal \(.+\); "
                                    "nothing was changed$"):
            self.run_plan(block, journal=self.tmp / "no-journal")
        # A Python of another Unicode version can group the same records into other programs: refused in words.
        with patch.object(control, "unicodedata", SimpleNamespace(unidata_version="99.0.0")), self.assertRaisesRegex(
                Invalid, r"^the would-block report was built by a Python with Unicode \d+\.\d+\.\d+ tables and this Python "
                r"has 99\.0\.0, so the same records can group into other programs and the report cannot be built again "
                "here; make a new plan with the Python that applies it$"):
            self.run_plan(block)
        self.assertEqual(([], ["apply"], ["apply_intent", "apply_configured"]),
                         (self.block_writes(), self.points, self.actions()))
        self.assertEqual("apply_configured", self.run_plan(block)["status"])

    def test_a_signed_report_in_another_form_is_refused_in_words(self):
        self.audited()
        self.ingest(("1122", self.ago(days=5), self.TOOL))
        block = self.plan("block.json")
        report = self.doc(block)["would_block"]
        def changed(edit):
            made = json.loads(json.dumps(report))
            edit(made)
            return made
        def drop(key):
            return lambda r: r.pop(key)
        def put(key, value, inside=None):
            return lambda r: (r if inside is None else r[inside]).__setitem__(key, value)
        cases = (
            (drop("unicode"), "its fields"), (put("extra", 1), "its fields"), (put("type", "wardbook-would-block-v2"),
                                                                              "its type, control or mode"),
            (put("control", "asr-lsass"), "its type, control or mode"), (put("mode", "audit"), "its type, control or mode"),
            (put("weaker_mode", "block"), "its weaker mode"), (put("weaker_mode", None), "its weaker mode"),
            # Warn is a weaker mode of block now: a report that names it and counts an audit's records is refused there.
            (put("weaker_mode", "warn"), "its counts, programs or notes"),
            (put("office_under_program_files", True, "inputs"), "asr-drivers takes no Office detection"),
            (put("inputs", None), "its inputs"),
            (put("days", report["window"]["days"] + 1, "window"), "its window or creation time"),
            (put("start", "2999-01-01T00:00:00.000000Z", "window"), "its window or creation time"),
            (put("start", "2026-11-01T00:00:00Z", "window"), "its window or creation time"),
            (put("created", "2026-11-29T00:00:00.000000Z"), "its window or creation time"),
            (put("sequence", 7, "journal_tip"), "its journal tip"), (put("digest", "00", "journal_tip"), "its journal tip"),
            (put("complete", False, "coverage"), "its coverage"), (put("source", "sysmon", "coverage"), "its coverage"),
            (put("gaps", [{"action": "coverage"}], "coverage"), "its coverage"),
            (put("events", -1), "its counts, programs or notes"), (put("events", True), "its counts, programs or notes"),
            (put("counted", ["asr_blocked"]), "its counts, programs or notes"),
            (put("programs", [{"image": self.TOOL}]), "its counts, programs or notes"),
            (put("programs", [{**report["programs"][0], "image": 7}]), "its counts, programs or notes"),
            (put("bribed", 1, "apart"), "its counts, programs or notes"), (put("all_sha256", "0"), "its counts, programs or notes"),
            (put("unicode", ""), "its counts, programs or notes"), (put("unicode", "3"), "its counts, programs or notes"),
            (put("status", "no_evidence"), "its status"), (put("status", "not_measurable"), "its status"),
            (put("status", "incomplete"), "its status"), (put("status", "safe"), "its status"),
            (drop("exclusion_count"), "its exclusion count"), (put("exclusion_count", -1), "its exclusion count"),
            (put("exclusion_count", None), "its exclusion count"), (put("exclusion_count", True), "its exclusion count"),
            (put("exclusion_count_warning", "not read"), "its exclusion count"),
        )
        for edit, why in cases:
            with self.subTest(why=why), self.assertRaisesRegex(Invalid, self.NOT_AS_WRITTEN.format(re.escape(why))):
                control.report_form(changed(edit), "asr-drivers", "block")
        for bad in (None, [], "report"):
            with self.subTest(bad=bad), self.assertRaisesRegex(Invalid, self.NOT_AS_WRITTEN.format("its fields")):
                control.report_form(bad, "asr-drivers", "block")
        self.assertEqual(report, control.report_form(changed(lambda r: None), "asr-drivers", "block"))
        # A rule without a warn mode takes no report that starts from one.
        with self.assertRaisesRegex(Invalid, self.NOT_AS_WRITTEN.format("its weaker mode")):
            control.report_form(changed(lambda r: r.update(control="asr-lsass", weaker_mode="warn")), "asr-lsass", "block")
        # Through control-apply: a signed report with another status is refused in words before the ledger is read; a
        # signed notice that does not say what the signed report says is refused as well.
        with self.assertRaisesRegex(Invalid, self.NOT_AS_WRITTEN.format("its status")):
            self.run_plan(self.resigned(block, "status.json", lambda doc: doc["would_block"].update(status="no_evidence")))
        def fewer(doc):
            doc["would_block"].update(events=0, programs=[], all_sha256=sha(canonical([])))
        with self.assertRaisesRegex(Invalid, "^the signed plan's notice differs from the notice for this control, mode "
                                    "and state; create a new plan$"):
            self.run_plan(self.resigned(block, "fewer.json", fewer))
        def reassuring(doc):
            doc["notice"] = [line for line in doc["notice"] if not line.startswith("would-block report (")]
        with self.assertRaisesRegex(Invalid, "^the signed plan's notice differs"):
            self.run_plan(self.resigned(block, "silent.json", reassuring))
        # An audit plan carries no report, and one that is given one is refused.
        self.select("audit")
        self.state = {"action": None}
        given = self.resigned(self.plan("audit-2.json"), "given.json", lambda doc: doc.update(would_block=report))
        with self.assertRaisesRegex(Invalid, "^this plan carries a would-block report, which a plan for this control, "
                                    "mode and state does not have; make a new plan$"):
            self.run_plan(given)
        self.assertEqual([], self.block_writes())

    def test_an_office_detection_that_changed_between_plan_and_apply_is_refused(self):
        self.ITEM = "asr-office-children"
        self.audited()
        found = self.plan("found.json")
        self.assertEqual(({"office_under_program_files": True, "smart_app_control": None}, "no_evidence"),
                         tuple(self.doc(found)["would_block"][k] for k in ("inputs", "status")))
        self.office = False
        with self.assertRaisesRegex(Invalid, self.DIFFERS.format("inputs, notes, status")):
            self.run_plan(found)
        absent = self.plan("absent.json")
        doc = self.doc(absent)
        self.assertEqual(({"office_under_program_files": False, "smart_app_control": None}, "not_measurable"),
                         tuple(doc["would_block"][k] for k in ("inputs", "status")))
        self.assertEqual(["would-block report (not_measurable): Not measurable: " + wouldblock.OFFICE_LINE + ".",
                          control.NO_FINDING], self.said(doc)[:2])
        self.office = True
        with self.assertRaisesRegex(Invalid, self.DIFFERS.format("inputs, notes, status")):
            self.run_plan(absent)
        self.assertEqual([], self.block_writes())
        self.office = False
        self.assertEqual("apply_configured", self.run_plan(absent)["status"])
        # A rule that is no Office rule is asked nothing about Office.
        self.assertIsNone(wouldblock.inputs_checked("asr-drivers", None, None)["office_under_program_files"])

    def test_a_journal_that_no_longer_holds_the_window_is_refused(self):
        self.audited()
        self.ingest(("1122", self.ago(days=5), self.TOOL))
        block = self.plan("block.json")
        tip = int(self.doc(block)["would_block"]["journal_tip"]["sequence"])
        real = wouldblock.segments
        def retired(root):
            """As after retention removed the first segment: the state says so, its records are not handed out, and the
            first record still held was ingested inside the window."""
            st, parts = real(root)
            def read():
                next(parts)
                st.expired_segments, st.expired_sequence = st.segments, st.sequence
                yield from parts
            return st, read()
        with patch.object(wouldblock, "segments", retired), self.assertRaisesRegex(Invalid, self.EXPIRED):
            self.run_plan(block)
        gone = journal.State(journal.identity(self.journal), sequence=tip + 5, segments=9, expired_segments=9,
                             expired_sequence=tip + 5)  # retention reached past the signed tip
        with patch.object(wouldblock, "segments", lambda root: (gone, iter([]))), \
                self.assertRaisesRegex(Invalid, self.EXPIRED):
            self.run_plan(block)
        self.assertEqual(([], ["apply"]), (self.block_writes(), self.points))
        self.assertEqual("apply_configured", self.run_plan(block)["status"])

    def test_the_exclusion_count_is_read_at_planning_only_and_is_left_out_of_the_comparison(self):
        self.audited()
        self.exclusions.return_value = 3
        block = self.plan("block.json")
        doc = self.doc(block)
        self.assertEqual((3, False), (doc["would_block"]["exclusion_count"], "exclusion_count_warning" in doc["would_block"]))
        self.assertIn("Defender has 3 path exclusions; extension and process exclusions are not counted. "
                      + wouldblock.EXCLUSIONS, doc["notice"])
        self.exclusions.assert_called_once_with()
        self.exclusions.side_effect = AssertionError("the exclusion list was read at apply")
        self.assertEqual("apply_configured", self.run_plan(block)["status"])

    def test_an_exclusion_count_that_cannot_be_read_is_null_with_a_warning_and_never_fails_the_plan(self):
        self.audited()
        for fault in (Invalid("Defender returned a placeholder or an entry that is not a path, so the list may be hidden"),
                      PermissionError(5, "Access is denied"), subprocess.TimeoutExpired("powershell.exe", 180)):
            with self.subTest(fault=type(fault).__name__):
                self.exclusions.side_effect = fault
                unread = self.plan(type(fault).__name__ + ".json")
                doc = self.doc(unread)
                report = doc["would_block"]
                self.assertIsNone(report["exclusion_count"])
                self.assertRegex(report["exclusion_count_warning"], "^" + type(fault).__name__ + ": .+")
                self.assertIn("Defender's path exclusions could not be counted (" + report["exclusion_count_warning"]
                              + "); extension and process exclusions are not counted. " + wouldblock.EXCLUSIONS,
                              doc["notice"])
        self.exclusions.side_effect = None
        self.exclusions.return_value = 5  # readable again at apply: not read, and no part of what is compared
        self.assertEqual("apply_configured", self.run_plan(unread)["status"])
        self.assertEqual(3, self.exclusions.call_count)

    def test_a_guest_window_of_no_days_is_accepted_and_says_what_a_guest_plan_proves(self):
        self.audited(days=0)
        block = self.plan("block.json")
        doc = self.doc(block)
        self.assertEqual((0, "guest"), (doc["would_block"]["window"]["days"], doc["environment"]))
        self.assertIn("guest plan: this proves the mechanics of apply and rollback, not the workload; the production "
                      "plan needs its own audit window", doc["notice"])
        self.assertEqual("apply_configured", self.run_plan(block)["status"])

    def test_a_production_window_shorter_than_the_audit_days_is_refused_at_planning_and_at_apply(self):
        self.audited(days=8)  # the guest plan itself carries a window of 8 days
        guest = self.plan("guest-plan.json")
        # The guest evidence still matches a plan that carries a report: the contract is what it was.
        evidence = TransactionTest.evidence(self, guest, "evidence.json")
        self.machine.update(target_id=self.PRODUCTION, virtual_model=False)
        def production(mode, **more):
            cfg = self.config(environment="production", target=self.PRODUCTION, items={self.ITEM: mode})
            return dataclasses.replace(cfg, controls={**cfg.controls, **more})
        # The confirmation is the newest apply of audit, and it is 10 days old: a production report would be 10 days long.
        with patch.object(control, "utc_now", return_value=self.ago(days=10)):
            self.assertEqual("apply_confirmed", self.run_plan(self.plan("confirm.json", cfg=production("audit")),
                                                              cfg=production("audit"))["recorded"])
        short = (r"^the would-block report's window is 10 days long, and a production plan needs at least 14 "
                 r"\(\[controls\] audit_days\) since the weaker mode was applied: plan again when the window is that long$")
        with self.assertRaisesRegex(Invalid, short):
            self.plan("production.json", cfg=production("block"), evidence=evidence, guest_plan=guest)
        self.assertFalse((self.tmp / "production.json").exists())
        week = production("block", audit_days=7)
        path = self.plan("production.json", cfg=week, evidence=evidence, guest_plan=guest)
        doc = self.doc(path)
        self.assertEqual((10, "production", False, True),  # no journal record, so no evidence and no finding
                         (doc["would_block"]["window"]["days"], doc["environment"],
                          control.GUEST_PLAN in doc["notice"], control.NO_FINDING in doc["notice"]))
        # At apply, from the signed window (a configuration of the same revision that asks for the 14 days).
        proof = {"evidence": evidence, "guest_plan": guest}
        with self.assertRaisesRegex(Invalid, short):
            self.run_plan(path, cfg=production("block"), **proof)
        self.assertEqual([], self.block_writes())
        self.assertEqual("apply_configured", self.run_plan(path, cfg=week, **proof)["status"])

    def test_a_production_block_after_warn_needs_the_audit_days_since_the_warn_was_applied(self):
        """A warn window is a window like an audit's: the same days, counted from this tool's apply of warn."""
        self.state = {"action": 6}
        self.select("warn")
        self.assertEqual("apply_confirmed", self.run_plan(self.plan("guest-warn.json", journal=False), journal=None)["recorded"])
        self.select("block")
        guest = self.plan("guest-plan.json")
        self.assertEqual(("warn", 0), (self.doc(guest)["would_block"]["weaker_mode"],
                                       self.doc(guest)["would_block"]["window"]["days"]))  # a guest window may be empty
        evidence = TransactionTest.evidence(self, guest, "evidence.json")
        self.machine.update(target_id=self.PRODUCTION, virtual_model=False)
        def production(mode, **more):
            cfg = self.config(environment="production", target=self.PRODUCTION, items={self.ITEM: mode})
            return dataclasses.replace(cfg, controls={**cfg.controls, **more})
        with patch.object(control, "utc_now", return_value=self.ago(days=10)):
            confirm = self.plan("confirm.json", cfg=production("warn"), journal=False)
            self.assertEqual("apply_confirmed", self.run_plan(confirm, cfg=production("warn"), journal=None)["recorded"])
        short = (r"^the would-block report's window is 10 days long, and a production plan needs at least 14 "
                 r"\(\[controls\] audit_days\) since the weaker mode was applied: plan again when the window is that long$")
        with self.assertRaisesRegex(Invalid, short):
            self.plan("production.json", cfg=production("block"), evidence=evidence, guest_plan=guest)
        week = production("block", audit_days=7)
        path = self.plan("production.json", cfg=week, evidence=evidence, guest_plan=guest)
        report = self.doc(path)["would_block"]
        self.assertEqual(("warn", 10, ["asr_blocked", "asr_warn_overridden"]),
                         (report["weaker_mode"], report["window"]["days"], report["counted"]))
        proof = {"evidence": evidence, "guest_plan": guest}
        with self.assertRaisesRegex(Invalid, short):
            self.run_plan(path, cfg=production("block"), **proof)
        self.assertEqual([], self.block_writes())
        self.assertEqual("apply_configured", self.run_plan(path, cfg=week, **proof)["status"])
        self.assertEqual({"action": 1}, self.state)

    def test_a_window_whose_ledger_entry_is_no_longer_accepted_is_refused(self):
        """The order holds (audit was applied again by this tool), the signed window does not start there."""
        audit = self.audited()
        block = self.plan("block.json")
        start = self.doc(block)["would_block"]["window"]["start"]
        self.run_plan(audit, "control-rollback")
        self.audited(days=1, name="audit-2.json")
        with self.assertRaisesRegex(Invalid, r"^the would-block report's window starts at " + re.escape(start)
                                    + ", and the control ledger holds no apply of audit for asr-drivers at that time "
                                    "that is not rolled back; make a new plan$"):
            self.run_plan(block)
        self.assertEqual([], self.block_writes())
        self.assertEqual("apply_configured", self.run_plan(self.plan("block-2.json"))["status"])

    def test_a_resumed_apply_whose_change_is_in_place_writes_nothing_and_does_not_build_the_report_again(self):
        """Beside apply_provider: the write and its read-back happened, the provider observation after them failed and
        apply_configured was not recorded. The same command again finds the applied value stored. Conditions (a) to
        (d) are for a run that will write: here the journal is gone and none of them is checked."""
        self.audited()
        block = self.plan("block.json")
        answers = iter([dict(self.OBSERVED)])  # the check before the write is answered, the read after it is not
        def after_the_write(item):
            answer = next(answers, None)
            if answer is None:
                raise OSError("interrupted before the result was read")
            return answer
        self.observe.side_effect = after_the_write
        with self.assertRaisesRegex(Invalid, APPLIED_UNOBSERVED.format("OSError: interrupted before the result was read")):
            self.run_plan(block)
        self.assertEqual((1, "apply_intent"), (len(self.block_writes()), self.actions()[-1]))
        self.assertEqual(["apply_intent", "apply_configured"], self.actions()[:2])  # the audit apply
        shutil.rmtree(self.journal)
        self.observe.side_effect = lambda item: dict(self.OBSERVED)
        with patch.object(control, "report_rechecked", side_effect=AssertionError("checked again")), \
                patch.object(wouldblock, "build", side_effect=AssertionError("built again")):
            result = self.run_plan(block, journal=None)
        self.assertEqual(("apply_configured", 1), (result["status"], len(self.block_writes())))
        self.assertEqual(["apply_intent", "apply_configured"], self.actions()[-2:])

    def test_a_block_plan_signed_without_a_report_is_refused_at_apply_and_still_rolls_back(self):
        self.audited()
        with patch.object(control, "report_needed", return_value=False):  # as the helper planned and applied before
            old = self.plan("old.json", journal=False, elevated=False)
            self.assertNotIn("would_block", self.doc(old))
            self.assertEqual("apply_configured", self.run_plan(old, journal=None)["status"])
        result = self.run_plan(old, "control-rollback", journal=None)
        self.assertEqual(("rollback_configured", {"action": 2}), (result["status"], self.state))
        with patch.object(control, "report_needed", return_value=False):
            bare = self.plan("bare.json", journal=False, elevated=False)
        with self.assertRaisesRegex(Invalid, "^this plan needs a would-block report and carries none; make a new plan$"):
            self.run_plan(bare)
        self.assertEqual(1, len(self.block_writes()))

    def test_a_report_or_a_plan_over_its_size_cap_is_refused_at_planning(self):
        self.audited()
        self.ingest(("1122", self.ago(days=5), self.TOOL))
        report = self.doc(self.plan("fits.json"))["would_block"]
        bare = {k: v for k, v in report.items() if k not in control.UNCOMPARED}
        # A report that fills its cap exactly (the report without the exclusion count) has no room left for it.
        with patch.object(wouldblock, "MAX_BYTES", len(canonical(bare))), self.assertRaisesRegex(
                Invalid, r"^the would-block report exceeds its size cap of \d+ bytes with its exclusion count; no plan was "
                "written$"):
            self.plan("full.json")
        # A plan over the 65536 bytes that a signed control document may have (control.bounded) is never written.
        long = [{"image": "C:\\Users\\example\\Downloads\\" + f"{n:02}" * 1000 + ".exe", "count": 1,
                 "first": report["window"]["start"], "last": report["window"]["start"], "writable_place": "downloads"}
                for n in range(32)]
        with patch.object(control, "report_built", lambda *a, **k: {**bare, "programs": long}), \
                patch.object(wouldblock, "MAX_BYTES", 10 ** 6), self.assertRaisesRegex(
                    Invalid, r"^the plan would be \d+ bytes, more than the 65536 a signed control document may have; no "
                    "plan was written$"):
            self.plan("large.json")
        self.assertEqual([False, False], [(self.tmp / name).exists() for name in ("full.json", "large.json")])

    def test_an_lsa_report_over_its_cap_names_no_exclusion_count_that_it_does_not_carry(self):
        self.ITEM, self.OBSERVED = "lsa-protection", {"wininit_12_since_boot": False}
        self.state = {"value": None, "missing_keys": 1}
        self.select("harden")
        report = self.doc(self.plan("lsa.json"))["would_block"]
        self.assertFalse(set(control.UNCOMPARED) & set(report))
        with patch.object(control, "report_built", lambda *a, **k: report), \
                patch.object(wouldblock, "MAX_BYTES", len(canonical(report)) - 1), self.assertRaisesRegex(
                    Invalid, r"^the would-block report exceeds its size cap of \d+ bytes; no plan was written$"):
            self.plan("too-big.json")
        self.assertFalse((self.tmp / "too-big.json").exists())

    def test_an_lsa_plan_carries_a_report_over_the_configured_audit_days_and_no_ledger_entry(self):
        self.ITEM, self.OBSERVED = "lsa-protection", {"wininit_12_since_boot": False}
        self.state = {"value": None, "missing_keys": 1}
        self.select("harden")
        with patch.object(control, "ledger_rows", side_effect=AssertionError("LSA protection has no ledger entry")):
            plain = self.plan("lsa.json")
        doc = self.doc(plain)
        report = doc["would_block"]
        self.assertEqual((None, 14, "no_evidence", 0, {"office_under_program_files": None, "smart_app_control": False}),
                         tuple(report[k] if k != "days" else report["window"]["days"]
                               for k in ("weaker_mode", "days", "status", "events", "inputs")))
        self.assertFalse(set(control.UNCOMPARED) & set(report))  # no exclusion count: that is for ASR plans
        self.assertEqual(["would-block report (no_evidence): No evidence: " + wouldblock.LSA_UNCOLLECTED + ".",
                          control.NO_FINDING,
                          "window not bound to a ledger entry: Windows audits LSA plug-ins by default; the window is the "
                          "14 days before the report time " + report["created"],
                          control.GUEST_PLAN,
                          "control-apply needs --journal: before it writes, it builds this report again from the same "
                          "journal up to entry " + report["journal_tip"]["sequence"] + " and refuses if anything differs"],
                         self.said(doc))
        month = dataclasses.replace(self.cfg, controls={**self.cfg.controls, "audit_days": 30})
        self.assertEqual(30, self.doc(self.plan("month.json", cfg=month))["would_block"]["window"]["days"])
        # Smart App Control on: Windows writes no such record, and the report says that it shows nothing.
        self.sac = True
        with self.assertRaisesRegex(Invalid, self.DIFFERS.format("inputs, notes, status")):
            self.run_plan(plain)
        doc = self.doc(self.plan("sac.json"))
        self.assertEqual(["would-block report (not_measurable): Not measurable: " + wouldblock.SAC_LINE + ".",
                          control.NO_FINDING], self.said(doc)[:2])
        self.assertEqual([], self.writes)
        self.sac = False
        self.assertEqual("apply_configured", self.run_plan(plain)["status"])

    def intents(self):
        return [r["evidence"]["fields"] for r in journal.inspect(self.root, include_events=True).events
                if r["evidence"]["action"] == "apply_intent"]

    def test_an_apply_keeps_a_short_summary_of_its_report_in_the_intent_and_the_panel_reads_it(self):
        self.audited()
        self.ingest(("1122", self.ago(days=4), self.TOOL), ("1122", self.ago(days=3), self.TOOL),
                    ("1122", self.ago(days=2), self.OTHER))
        block = self.plan("block.json")
        report = self.doc(block)["would_block"]
        self.assertEqual("apply_configured", self.run_plan(block)["status"])
        audit_intent, block_intent = self.intents()
        self.assertNotIn("would_block_summary", audit_intent)  # a plan without a report: its intent is unchanged
        summary = {"status": "evidence", "events": 3, "programs": 2, "window": report["window"], "coverage_complete": True}
        self.assertEqual(summary, block_intent["would_block_summary"])
        self.assertNotIn("would_block_summary_warning", block_intent)
        # Bounded: counts, a status and a window, never a program's text or an event field.
        self.assertEqual({"status", "events", "programs", "window", "coverage_complete"}, set(summary))
        self.assertNotIn("example", canonical(block_intent).decode())
        # The panel's reader takes it from the applied transaction's intent.
        history = snapshot.ledger_history(journal.inspect(self.root, include_events=True).events)
        self.assertEqual({"status": "evidence", "events": 3, "programs": 2, "days": report["window"]["days"],
                          "start": snapshot.seconds(report["window"]["start"]),
                          "end": snapshot.seconds(report["window"]["end"]), "complete": True, "reason": None},
                         history[self.ITEM]["applied"]["would_block"])

    def test_a_summary_that_cannot_be_built_is_recorded_as_such_and_the_apply_goes_on(self):
        self.audited()
        block = self.plan("block.json")
        with patch.object(wouldblock, "summary", side_effect=KeyError("events")):
            result = self.run_plan(block)
        self.assertEqual(("apply_configured", [{"action": 1}]), (result["status"], self.block_writes()))
        intent = self.intents()[-1]
        self.assertEqual((None, "the would-block summary could not be built (KeyError: 'events'); the signed plan holds "
                                "the report"),
                         (intent["would_block_summary"], intent["would_block_summary_warning"]))
        self.assertEqual(["apply_intent", "apply_configured"], self.actions()[-2:])
        history = snapshot.ledger_history(journal.inspect(self.root, include_events=True).events)
        self.assertEqual(("not_recorded", intent["would_block_summary_warning"]),
                         tuple(history[self.ITEM]["applied"]["would_block"][k] for k in ("status", "reason")))

    def test_a_cloud_level_plan_carries_no_report_and_says_that_no_such_evidence_exists(self):
        self.ITEM = "mp-cloud-level"
        self.OBSERVED = {"engine": "1", "platform": "1", "running_mode": "Normal", "real_time": True, "tamper": True,
                         "behavior": True, "cloud_membership": 2}
        self.state = {"value": 0, "stored": "unknown"}
        self.select("high")
        with patch.object(win, "device_management"):
            high = self.plan("high.json", journal=False, elevated=False)
            self.assertEqual("apply_configured", self.run_plan(high, journal=None)["status"])
            self.select("high-plus")
            plus = self.plan("plus.json", journal=False, elevated=False)
            doc = self.doc(plus)
            self.assertNotIn("would_block", doc)
            self.assertEqual("no would-block evidence exists for cloud level: no Defender event says what a higher level "
                             "would have blocked", doc["notice"][-1])
            self.assertIn("order enforced at apply: this high-plus plan applies only if the control ledger records an "
                          "apply of high for this control by this tool, not since rolled back; planning reads the ledger "
                          "only for a plan that carries a would-block report, and apply checks the order again",
                          doc["notice"])
            self.assertEqual("apply_configured", self.run_plan(plus, journal=None)["status"])
        self.assertEqual(({"value": 4, "stored": "unknown"}, False), (self.state, self.journal.exists()))


from wardbook import appcontrol  # noqa: E402

DRIVER_POLICY = {"PolicyID": "d2bda982-ccf6-4344-ac5b-0b44427b6816", "IsSystemPolicy": True, "IsEnforced": True,
                 "IsSignedPolicy": True, "Version": 2814751463178240}


class FakeCiTool:
    """Stands in for CiTool.exe (through windows_controls.child_run), ConvertFrom-CIPolicy (through powershell) and
    the Smart App Control registry value. Nothing here runs CiTool, PowerShell or touches the registry."""

    def __init__(self, store):
        self.store = store
        self.policies = [dict(DRIVER_POLICY)]
        self.calls, self.scripts = [], []
        self.ignore_update = False
        self.powershell_broken = False
        self.sac = 0
        self.deployed = {"IsEnforced": True, "IsSignedPolicy": False,  # what --update-policy lists
                         "PolicyOptions": list(appcontrol.OPTION_NAMES)}
        self.update_output = b'{"OperationResult": 0}'
        self.active = store / "Active"  # models CiTool's byte-for-byte copy (UNVERIFIED)

    def child_run(self, argv, what):
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        if "--list-policies" in argv:
            return json.dumps({"Policies": self.policies, "OperationResult": 0}).encode()
        if "--update-policy" in argv:
            cip = Path(argv[argv.index("--update-policy") + 1])
            assert cip.read_bytes().startswith(b"CIP")
            if not self.ignore_update:
                self.policies = [p for p in self.policies if p["PolicyID"] != appcontrol.POLICY_ID]
                self.policies.append({"PolicyID": appcontrol.POLICY_ID, "IsSystemPolicy": False,
                                      "Version": appcontrol.VERSION_NUMBER, **self.deployed})
                self.active.mkdir(exist_ok=True)
                (self.active / cip.name).write_bytes(cip.read_bytes())
            return self.update_output
        if "--remove-policy" in argv:
            assert Path(argv[0]).name == "cmd.exe" and argv[1:3] == ["/d", "/c"], argv
            pid = argv[argv.index("--remove-policy") + 1]
            self.policies = [p for p in self.policies if p["PolicyID"] != pid]
            (self.active / (pid + ".cip")).unlink(missing_ok=True)
            return b"{}"
        raise AssertionError("unexpected native call: " + " ".join(argv))

    def powershell(self, script, params=None):
        if self.powershell_broken:
            raise AssertionError("PowerShell was invoked while unusable: " + script[:60])
        self.scripts.append((script, dict(params or {})))
        if script.startswith("ConvertFrom-CIPolicy"):
            xml = Path(params["xml"]).read_bytes()
            appcontrol.verify(xml)
            Path(params["cip"]).write_bytes(b"CIP" + sha(xml).encode())
            return None
        raise AssertionError("unexpected provider script: " + script[:80])

    def reg_read(self, path, name):
        if (path, name) == win.SAC:
            return {"value": self.sac, "missing_keys": 0}
        raise AssertionError("unexpected registry read: " + path)

    def install(self, case):
        for name, value in (("child_run", self.child_run), ("powershell", self.powershell), ("reg_read", self.reg_read),
                            ("citool", lambda: Path("C:/Windows/System32/CiTool.exe")),
                            ("system_dir", lambda: Path("C:/Windows/System32")),
                            ("appcontrol_store", lambda: self.store),
                            ("appcontrol_deployed", lambda: self.active / (appcontrol.POLICY_ID + ".cip"))):
            patcher = patch.object(win, name, value)
            patcher.start()
            case.addCleanup(patcher.stop)


class AppControlUnitTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.fake = FakeCiTool(Path(temp.name))
        self.fake.install(self)

    def test_catalog_has_exactly_one_audit_mode_and_no_enforcing_mode(self):
        entry = win.all_controls()[win.APPCONTROL]
        self.assertEqual(["audit"], entry["modes"])
        self.assertNotIn(win.APPCONTROL, win.catalog())
        before = win.read(win.APPCONTROL)
        self.assertEqual({"policy": None, "foreign": [], "smart_app_control": 0}, before)
        for mode in ("block", "enforce", "enforced", "harden"):
            with self.subTest(mode=mode), self.assertRaisesRegex(Invalid, "one mode in this version: audit"):
                win.desired(win.APPCONTROL, mode, before)

    def test_policy_inventory_stops_when_ownership_or_shape_is_unknown(self):
        self.fake.policies = [{**DRIVER_POLICY, "IsSystemPolicy": "true"}]
        with self.assertRaisesRegex(Invalid, "ownership .* unavailable"):
            win.read(win.APPCONTROL)
        self.fake.policies = [{**DRIVER_POLICY, "IsEnforced": "True"}]
        self.assertEqual([], win.read(win.APPCONTROL)["foreign"])
        self.fake.policies = [{**DRIVER_POLICY, "IsEnforced": 1}]
        with self.assertRaisesRegex(Invalid, "IsEnforced as a boolean"):
            win.read(win.APPCONTROL)
        with patch.object(win, "child_run", return_value=b"Operation successful"), \
                self.assertRaisesRegex(Invalid, "did not return JSON"):
            win.read(win.APPCONTROL)

    def test_rule_option_names_this_code_does_not_know_on_other_policies_decide_nothing(self):
        """Observed 2026-12-04 on build 26300 in a Hyper-V guest: 7 of the 14 policies CiTool lists on a fresh Windows
        carry rule-option names outside RULE_OPTIONS (four IDs and their two such names were recorded and are used here;
        their other names, IsSystemPolicy and IsEnforced were not). Such a list reads unknown, never audit and never
        enforced, and only the policy under wardbook's ID keeps a mode: every other policy is judged by its ownership."""
        names = ["Enabled:Developer Mode Dynamic Code Trust", "Enabled:Conditional Windows Lockdown Policy"]
        ids = ("0283ac0f-fff1-49ae-ada1-8a933130cad6", "1283ac0f-fff1-49ae-ada1-8a933130cad6",
               "82443e1e-8a39-4b4a-96a8-f40ddc00b9f3", "5951a96a-e0b5-4d3d-8fb8-3e5b61030784")
        for value in (names, ["Enabled:UMCI", *names], [appcontrol.AUDIT, *names], [*appcontrol.OPTION_NAMES, names[0]],
                      [*appcontrol.OPTION_NAMES, names[1]]):
            with self.subTest(value=value):
                self.assertEqual(("unknown", "unknown"), win.rule_options(value))
        listed = [{"PolicyID": pid, "IsSystemPolicy": True, "IsEnforced": False, "IsSignedPolicy": True, "Version": 0,
                   "PolicyOptions": ["Enabled:UMCI", *names]} for pid in ids]
        self.fake.policies = [dict(DRIVER_POLICY), *listed]
        read = {p["id"]: p for p in win.app_policies()}
        for pid in ids:
            policy = read["{" + pid.upper() + "}"]
            self.assertEqual(("unknown", "unknown", {"PolicyOptions": json.dumps(["Enabled:UMCI", *names],
                                                                                separators=(",", ":"))}),
                             (policy["mode"], policy["options"], policy["unread"]))
        before = win.read(win.APPCONTROL)
        self.assertEqual({"policy": None, "foreign": [], "smart_app_control": 0}, before)  # Windows-managed: left alone
        self.assertEqual(win.APPCONTROL_TARGET, win.desired(win.APPCONTROL, "audit", before)["policy"])
        self.assertEqual(sorted("{" + pid.upper() + "}" for pid in (DRIVER_POLICY["PolicyID"], *ids)),
                         [p["id"] for p in win.observation(win.APPCONTROL)["system_policies"]])
        for entry in listed:  # the same lists on policies Windows does not manage: refused by ownership, as before
            entry["IsSystemPolicy"] = False
        with self.assertRaisesRegex(Invalid, "^an App Control policy that wardbook did not create is installed"):
            win.desired(win.APPCONTROL, "audit", win.read(win.APPCONTROL))

    def test_operations_name_the_policy_hash_options_files_and_exact_commands(self):
        after = win.desired(win.APPCONTROL, "audit", win.read(win.APPCONTROL))
        forward = win.operation(win.APPCONTROL, after)
        self.assertEqual((appcontrol.POLICY_ID, appcontrol.policy_sha256()), (forward["policy_id"], forward["xml_sha256"]))
        self.assertIn("3 Enabled:Audit Mode", forward["rule_options"])
        self.assertIn("11 Disabled:Script Enforcement", forward["rule_options"])
        self.assertIn("4 Disabled:Flight Signing", forward["never_set"])
        self.assertEqual(win.STORE + "\\" + appcontrol.POLICY_ID + ".xml", forward["files"]["xml"])
        self.assertTrue(any(c.startswith("powershell.exe: ConvertFrom-CIPolicy") for c in forward["commands"]))
        self.assertTrue(any(" --update-policy " in c for c in forward["commands"]))
        with patch.object(win, "system_dir", lambda: PureWindowsPath("C:/Windows/System32")):  # its text goes to cmd.exe
            back = win.operation(win.APPCONTROL, {"policy": None, "foreign": [], "smart_app_control": 0})
        self.assertEqual(["cmd.exe", "/d", "/c", "CiTool.exe", "--remove-policy", appcontrol.POLICY_ID, "-json"],
                         [PureWindowsPath(back["argv"][0]).name, *back["argv"][1:3], PureWindowsPath(back["argv"][3]).name,
                          *back["argv"][4:]])
        self.assertNotIn("powershell", json.dumps(back["argv"]).lower())
        self.assertIn("without restart", back["reboot"])
        self.assertIn("Disable Driver Signature Enforcement", " ".join(back["manual"]))


@unittest.skipUnless(OPENSSH, "Windows OpenSSH required")
class AppControlTransactionTest(TransactionHarness):
    """control.transaction for appcontrol-audit, with the real read, write and observation over FakeCiTool."""
    ITEM = "appcontrol-audit"

    def setUp(self):
        super().setUp()
        for name in ("read", "write", "observation"):
            patcher = patch.object(win, name, REAL_APPCONTROL[name])
            patcher.start()
            self.addCleanup(patcher.stop)
        self.cfg = self.config(items={self.ITEM: "audit"})
        (self.tmp / "store").mkdir()
        self.fake = FakeCiTool(self.tmp / "store")
        self.fake.install(self)

    def ours(self):
        return [p for p in self.fake.policies if p["PolicyID"] == appcontrol.POLICY_ID]

    def test_plan_describes_audit_only_and_changes_nothing(self):
        doc = parse(self.plan().read_bytes())
        self.assertEqual({"policy": None, "foreign": [], "smart_app_control": 0}, doc["contract"]["before"])
        self.assertEqual({"version": appcontrol.VERSION_NUMBER, "active": True, "mode": "audit", "options": "wardbook",
                          "signed": False}, doc["contract"]["after"]["policy"])
        self.assertEqual(appcontrol.policy_sha256(), doc["forward_operation"]["xml_sha256"])
        self.assertEqual("remove wardbook's App Control audit policy", doc["rollback_operation"]["action"])
        notice = " ".join(doc["notice"])
        for words in ("blocks nothing", "Constrained Language Mode", "Disabled:Script Enforcement", "cmd.exe",
                      "Disable Driver Signature Enforcement", "no enforcing mode"):
            self.assertIn(words, notice)
        self.assertEqual("immediate", doc["item"]["activation"])
        self.assertEqual([], self.ours())
        self.assertEqual([], self.fake.scripts)
        self.assertEqual([], list((self.tmp / "store").iterdir()))

    def test_apply_repeat_and_rollback(self):
        path = self.plan()
        result = self.run_plan(path)
        self.assertEqual("apply_configured", result["status"])
        self.assertEqual(1, len(self.ours()))
        xml = (self.tmp / "store" / (appcontrol.POLICY_ID + ".xml")).read_bytes()
        self.assertEqual(appcontrol.policy_xml(), xml)
        binary = (self.tmp / "store" / (appcontrol.POLICY_ID + ".cip")).read_bytes()
        last = journal.inspect(self.root, include_events=True).events[-1]["evidence"]["fields"]
        self.assertEqual(sha(binary), last["policy_binary"]["sha256"])
        updates = [c for c in self.fake.calls if "--update-policy" in c]
        self.assertEqual(1, len(updates))
        self.assertEqual("apply_configured", self.run_plan(path)["status"])
        self.assertEqual(1, len([c for c in self.fake.calls if "--update-policy" in c]))
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", None), (result["status"], result["readback"]["policy"]))
        self.assertEqual([], self.ours())
        self.assertEqual([DRIVER_POLICY], self.fake.policies)  # the Windows-managed policy is untouched
        self.assertEqual(["apply_intent", "apply_binary", "apply_configured", "rollback_intent", "rollback_configured"],
                         self.actions())

    def test_the_rollback_removal_step_runs_cmd_and_citool_and_no_powershell(self):
        """Only the removal step: it runs no PowerShell. The rest of a rollback (language-mode probe, code check,
        ledger, restore point) needs PowerShell and is stubbed here; a restricted PowerShell refuses the rollback and
        prints the manual steps, which the restricted-PowerShell tests cover."""
        path = self.plan()
        self.run_plan(path)
        self.fake.powershell_broken = True
        with patch.object(win, "powershell", side_effect=AssertionError("PowerShell invoked")) as ps:
            result = self.run_plan(path, "control-rollback")
            ps.assert_not_called()
        self.assertEqual("rollback_configured", result["status"])
        removal = [c for c in self.fake.calls if "--remove-policy" in c]
        self.assertEqual(1, len(removal))
        self.assertEqual("cmd.exe", Path(removal[0][0]).name)
        self.assertEqual([], self.ours())

    def test_foreign_policy_is_refused(self):
        self.fake.policies.append({"PolicyID": "11111111-2222-4333-8444-555555555555", "IsSystemPolicy": False,
                                   "IsEnforced": False, "Version": 1})
        with self.assertRaisesRegex(Invalid, "^an App Control policy that wardbook did not create is installed"):
            self.plan()
        self.assertFalse((self.tmp / "plan.json").exists())

    def test_active_foreign_or_enforcing_policy_is_refused(self):
        self.fake.policies.append({"PolicyID": "11111111-2222-4333-8444-555555555555", "IsSystemPolicy": False,
                                   "IsEnforced": True, "Version": 1})
        with self.assertRaisesRegex(Invalid, "^an active App Control policy that wardbook did not create"):
            self.plan()
        self.fake.policies.pop()
        self.fake.policies.append({"PolicyID": appcontrol.POLICY_ID, "IsSystemPolicy": False, "IsEnforced": True,
                                   "Version": appcontrol.VERSION_NUMBER + 1})  # wardbook's ID, not this version: may enforce
        with self.assertRaisesRegex(Invalid, "^a foreign policy is using wardbook's App Control policy ID"):
            self.plan()

    def test_a_foreign_policy_appearing_after_review_stops_the_apply(self):
        path = self.plan()
        self.fake.policies.append({"PolicyID": "11111111-2222-4333-8444-555555555555", "IsSystemPolicy": False,
                                   "IsEnforced": True, "IsSignedPolicy": False, "Version": 1})
        with self.assertRaisesRegex(Invalid, "pre-state changed"):
            self.run_plan(path)
        self.assertEqual([], [c for c in self.fake.calls if "--update-policy" in c])

    def test_smart_app_control_and_old_builds_are_refused(self):
        for value, words in ((1, "Smart App Control is on"), (2, "Smart App Control is in evaluation")):
            self.fake.sac = value
            with self.subTest(value=value), self.assertRaisesRegex(Invalid, words):
                self.plan(f"sac-{value}.json")
        self.fake.sac = 0
        self.machine["build"] = 22631
        with self.assertRaisesRegex(Invalid, "24H2"):
            self.plan("old.json")

    def test_readback_mismatch_is_journaled(self):
        path = self.plan()
        self.fake.ignore_update = True
        with self.assertRaisesRegex(Invalid, "configured readback differs"):
            self.run_plan(path)
        self.assertEqual(["apply_intent", "apply_binary", "apply_readback_mismatch"], self.actions())
        self.assertEqual(["apply"], self.points)

    # Findings 1 to 3 of the App Control review.
    OTHER = {"PolicyID": "11111111-2222-4333-8444-555555555555", "IsSystemPolicy": False, "IsEnforced": True,
             "IsSignedPolicy": False, "Version": 1, "PolicyOptions": ["Enabled:UMCI"]}

    def updates(self):
        return len([c for c in self.fake.calls if "--update-policy" in c])

    def fields(self, action):
        return [r["evidence"]["fields"] for r in journal.inspect(self.root, include_events=True).events
                if r["evidence"]["action"] == action]

    def refused(self, path, words, command="control-apply"):
        with self.assertRaises(Invalid) as caught:
            self.run_plan(path, command)
        text = str(caught.exception)
        self.assertRegex(text, words)
        self.assertTrue(text.endswith(control.APPCONTROL_POINTER), text)
        return text

    def test_listed_but_not_active_reports_pending_then_a_retry_completes_and_rollback_removes(self):
        path = self.plan()
        self.fake.deployed["IsEnforced"] = False  # listed, not yet reported active
        self.refused(path, r"^pending: wardbook's policy .* is deployed in audit mode, but CiTool does not report it "
                           r"active yet; run .*--refresh or restart Windows")
        self.assertEqual(["apply_intent", "apply_binary", "apply_pending"], self.actions())
        self.refused(path, "^pending: ")  # still inactive: reported again, nothing written again
        self.assertEqual(1, self.updates())
        self.ours()[0]["IsEnforced"] = True  # a refresh activated it
        result = self.run_plan(path)
        self.assertEqual(("apply_configured", 1), (result["status"], self.updates()))
        self.assertEqual(("recorded", ["apply"]), (result["restore_point"]["obtained"], self.points))
        binary = (self.tmp / "store" / (appcontrol.POLICY_ID + ".cip")).read_bytes()
        configured = self.fields("apply_configured")[0]
        self.assertEqual(sha(binary), configured["policy_binary"]["sha256"])
        self.assertEqual("match", configured["binary_check"]["status"])
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
        self.assertEqual([], self.ours())

    def test_a_pending_apply_can_be_rolled_back(self):
        path = self.plan()
        self.fake.deployed["IsEnforced"] = False
        self.refused(path, "^pending: ")
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
        self.assertEqual(([], [DRIVER_POLICY]), (self.ours(), self.fake.policies))

    def test_an_update_that_did_not_list_the_policy_is_retried_and_completes(self):
        path = self.plan()
        self.fake.ignore_update = True
        self.refused(path, "^configured readback differs")
        self.fake.ignore_update = False
        self.assertEqual("apply_configured", self.run_plan(path)["status"])
        self.assertEqual(2, self.updates())
        self.assertEqual(["apply_intent", "apply_binary", "apply_readback_mismatch", "apply_binary", "apply_configured"],
                         self.actions())

    def test_other_policies_or_smart_app_control_appearing_after_apply_never_block_rollback(self):
        for name, change in (("unrelated", lambda: self.fake.policies.append(dict(self.OTHER))),
                             ("supplemental", lambda: self.fake.policies.append(
                                 {**self.OTHER, "PolicyID": "22222222-3333-4444-8555-666666666666", "IsEnforced": False})),
                             ("smart app control", lambda: setattr(self.fake, "sac", 1))):
            with self.subTest(name=name):
                self.fake.policies, self.fake.sac = [dict(DRIVER_POLICY)], 0
                path = self.plan(name + ".json")
                self.run_plan(path)
                change()
                others = [p for p in self.fake.policies if p["PolicyID"] != appcontrol.POLICY_ID]
                result = self.run_plan(path, "control-rollback")
                self.assertEqual("rollback_configured", result["status"])
                self.assertEqual(([], others), (self.ours(), self.fake.policies))  # only wardbook's ID removed
                self.assertTrue(result["warnings"])
                self.assertRegex(" ".join(result["warnings"]), "wardbook left them alone|Smart App Control changed")

    def test_rollback_removes_an_unsigned_policy_under_our_id_that_is_not_wardbooks_and_says_so(self):
        for name, change, found in (
                ("enforced", {"PolicyOptions": ["Enabled:UMCI"]}, "mode enforced, rule options other, unsigned, active"),
                ("options", {"PolicyOptions": [appcontrol.AUDIT]}, "mode audit, rule options other, unsigned, active"),
                ("version", {"Version": appcontrol.VERSION_NUMBER + 1},
                 "version " + str(appcontrol.VERSION_NUMBER + 1) + ", mode audit, rule options wardbook, unsigned")):
            with self.subTest(name=name):
                path = self.plan(name + ".json")
                self.run_plan(path)
                self.ours()[0].update(change)
                result = self.run_plan(path, "control-rollback")
                self.assertEqual("rollback_configured", result["status"])
                self.assertEqual([], self.ours())
                self.assertIn("the removed policy was NOT the one wardbook deployed: it was ", result["warnings"][0])
                self.assertIn(found, result["warnings"][0])
                recorded = self.fields("rollback_configured")[-1]
                self.assertEqual((result["warnings"], result["removed"]), (recorded["warnings"], recorded["removed"]))
                self.assertIs(False, recorded["removed"]["signed"])
        path = self.plan("own.json")  # wardbook's own policy: removed without that warning
        self.run_plan(path)
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(([], appcontrol.VERSION_NUMBER), (result["warnings"], result["removed"]["version"]))

    UNKNOWN_SIGNED = (("text", {"IsSignedPolicy": "False"}), ("number", {"IsSignedPolicy": 0}),
                      ("null", {"IsSignedPolicy": None}), ("absent", None))

    def listed_as(self, change):
        ours = {**self.ours()[0], "IsSignedPolicy": False, "Version": appcontrol.VERSION_NUMBER}
        if change is None:
            del ours["IsSignedPolicy"]
        else:
            ours.update(change)
        self.fake.policies = [dict(DRIVER_POLICY), ours]

    def no_removal(self):
        self.assertEqual(([], 1), ([c for c in self.fake.calls if "--remove-policy" in c], len(self.ours())))
        self.assertNotIn("rollback_intent", self.actions())

    def test_a_rollback_refused_as_signed_is_recorded_without_a_restore_point(self):
        path = self.plan()
        self.run_plan(path)
        points = list(self.points)
        for n, change in enumerate(({"IsSignedPolicy": True}, {"IsSignedPolicy": True, "Version": 7}), 1):
            with self.subTest(change=change):
                self.listed_as(change)  # the deployed file still matches: signed refuses regardless
                with self.assertRaisesRegex(control.OwnSteps, "^rollback refused, nothing was removed: .*is signed"):
                    self.run_plan(path, "control-rollback")
                with self.assertRaises(control.OwnSteps):
                    self.run_plan(path, "control-rollback")  # the same read again adds no entry
                self.no_removal()
                refused = self.fields("rollback_refused")
                self.assertEqual((n, True, win.read(self.ITEM)), (len(refused), refused[-1]["signed"], refused[-1]["observed"]))
        self.assertEqual(points, self.points)

    def test_signed_then_unknown_is_refused_and_never_removed_on_ledger_proof(self):
        path = self.plan()
        self.run_plan(path)
        self.listed_as({"IsSignedPolicy": True})
        with self.assertRaises(control.OwnSteps):
            self.run_plan(path, "control-rollback")
        occurred = [r["evidence"]["occurred"] for r in journal.inspect(self.root, include_events=True).events
                    if r["evidence"]["action"] == "rollback_refused"][0]
        self.listed_as(None)  # now unreadable, the deployed file still wardbook's
        with self.assertRaisesRegex(control.OwnSteps, re.escape("this transaction's ledger recorded this policy as "
                                                                "signed (rollback_refused at " + occurred + ")")):
            self.run_plan(path, "control-rollback")
        self.no_removal()
        self.fake.policies = [dict(DRIVER_POLICY)]
        other = self.plan("apply-saw-signed.json")  # an apply that read it as signed records that too
        self.fake.deployed["IsSignedPolicy"] = True
        with self.assertRaises(control.OwnSteps):
            self.run_plan(other)
        with self.assertRaises(control.OwnSteps):
            self.run_plan(other)  # the early refusal of a retry: apply_refused
        self.assertIn("apply_refused", self.actions())
        del self.ours()[0]["IsSignedPolicy"]
        with self.assertRaisesRegex(control.OwnSteps, "recorded this policy as signed"):
            self.run_plan(other, "control-rollback")
        self.assertEqual(1, len(self.ours()))

    def test_ledger_proof_is_refused_when_the_listing_contradicts_the_deployed_file(self):
        path = self.plan()
        self.run_plan(path)
        for name, change, fact in (
                ("version", {"Version": appcontrol.VERSION_NUMBER + 1}, "version " + str(appcontrol.VERSION_NUMBER + 1)),
                ("enforced", {"PolicyOptions": [o for o in appcontrol.OPTION_NAMES if o != appcontrol.AUDIT]},
                 "mode enforced"),
                ("other options", {"PolicyOptions": [appcontrol.AUDIT, "Enabled:UMCI"]}, "rule options other than wardbook's")):
            with self.subTest(name=name):
                self.listed_as(None)  # signed state unknown, the deployed file still wardbook's bytes
                self.ours()[0].update(change)
                with self.assertRaises(control.OwnSteps) as caught:
                    self.run_plan(path, "control-rollback")
                text = str(caught.exception)
                self.assertIn("the listing contradicts a deployed file of wardbook's: it reports " + fact, text)
                self.assertIn("no ledger proof is taken", text)
                self.no_removal()
        self.assertNotIn("rollback_refused", self.actions())  # nothing was read as signed

    def test_a_listing_that_changes_right_before_removal_refuses(self):
        path = self.plan()
        self.run_plan(path)
        def changed(state, proof):
            self.ours()[0]["IsEnforced"] = False
            return None
        with patch.object(win, "appcontrol_removal_warning", changed), \
                self.assertRaisesRegex(control.OwnSteps, "listing changed between the removal decision and the removal"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(([], 1), ([c for c in self.fake.calls if "--remove-policy" in c], len(self.ours())))
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])

    def test_ledger_proof_is_checked_again_right_before_removal(self):
        path = self.plan()
        self.run_plan(path)
        self.listed_as(None)  # signed state unknown: removal would rest on ledger proof
        deployed = self.fake.active / (appcontrol.POLICY_ID + ".cip")
        def swapped(state, proof):  # runs between the decision and the final check
            deployed.write_bytes(b"CIP other")
            return None
        with patch.object(win, "appcontrol_removal_warning", swapped), \
                self.assertRaisesRegex(control.OwnSteps, "^rollback refused, nothing was removed: the deployed policy file "
                                                         "no longer has the SHA-256 .* that the ledger proof rested on"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(([], 1), ([c for c in self.fake.calls if "--remove-policy" in c], len(self.ours())))

    def test_a_policy_file_left_on_disk_after_rollback_is_a_warning_never_deleted(self):
        deployed = self.fake.active / (appcontrol.POLICY_ID + ".cip")
        real = self.fake.child_run
        for name, keep, words in (("present", True, "is still on disk although CiTool no longer lists"),
                                  ("absent", False, None), ("unreadable", None, "not checked: whether the policy file")):
            with self.subTest(name=name):
                self.fake.policies = [dict(DRIVER_POLICY)]
                path = self.plan(name + ".json")
                self.run_plan(path)
                genuine = deployed.read_bytes()
                def unlisted_only(argv, what):  # CiTool unlists the ID; with keep, the file stays in Active
                    out = real(argv, what)
                    if keep and "--remove-policy" in [str(a) for a in argv]:
                        deployed.write_bytes(genuine)
                    return out
                folder = MagicMock()
                folder.stat.side_effect = PermissionError(13, "Access is denied")
                with patch.object(win, "child_run", unlisted_only), \
                        patch.object(win, "appcontrol_deployed", (lambda: folder) if keep is None else (lambda: deployed)):
                    result = self.run_plan(path, "control-rollback")
                    again = self.run_plan(path, "control-rollback")  # the ID already unlisted: checked again
                self.assertEqual(("rollback_configured", []), (result["status"], self.ours()))
                left = [w for w in result["warnings"] if "policy file" in w]
                self.assertEqual(left, [w for w in self.fields("rollback_configured")[-1]["warnings"] if "policy file" in w])
                if words is None:
                    self.assertEqual(([], False), (left, "warnings" in again))
                else:
                    self.assertEqual(1, len(left))
                    self.assertIn(words, left[0])
                    self.assertIn("(UNVERIFIED)", left[0])
                    self.assertEqual([left[0]], again["warnings"])
                if keep:
                    self.assertIn("binary check against this plan's apply_binary entry: match", left[0])
                    self.assertIn("step 4 of the signed plan's manual list", left[0])
                    self.assertTrue(deployed.exists())  # never deleted by wardbook
                deployed.unlink(missing_ok=True)

    def test_rollback_refuses_an_unknown_signed_state_without_ledger_proof(self):
        path = self.plan()
        self.run_plan(path)
        before = (self.actions(), list(self.points))
        deployed = self.fake.active / (appcontrol.POLICY_ID + ".cip")
        genuine = deployed.read_bytes()
        cases = []
        for name, change in self.UNKNOWN_SIGNED:
            cases.append((name + ", other file", change, b"CIP other", "does not say whether .* unknown never counts as "
                          "unsigned.*binary check .*: MISMATCH"))
        cases.append(("absent, no file", None, None, "IsSignedPolicy as listed: absent.*binary check .*: not verified: "
                      "the deployed binary could not be re-read"))
        for name, change, content, words in cases:
            with self.subTest(name=name):
                self.listed_as(change)
                if content is None:
                    deployed.unlink(missing_ok=True)
                else:
                    deployed.write_bytes(content)
                with self.assertRaises(control.OwnSteps) as caught:
                    self.run_plan(path, "control-rollback")
                text = str(caught.exception)
                self.assertRegex(text, "^rollback refused, nothing was removed: .*" + words)
                for said in ("can prevent Windows from starting", "it did not deploy a signed one",
                             "Microsoft's documented procedure for signed policies", "--list-policies -json"):
                    self.assertIn(said, text)
                self.assertFalse(text.endswith(control.APPCONTROL_POINTER), text)  # that pointer names --remove-policy
                if "signed" in name.split(","):
                    self.assertNotIn("--remove-policy " + appcontrol.POLICY_ID, text)
                else:  # usable: what was checked, where the signed state can be read instead, then the manual steps
                    for said in ("Checked: the JSON listing (--list-policies -json) gives no boolean IsSignedPolicy field",
                                 r'"%SystemRoot%\System32\CiTool.exe" -lp (without -json)',
                                 '"Policy is Signed" line (this wording is UNVERIFIED)',
                                 "If it is signed, do not remove it this way",
                                 "If it is not signed, remove it with the signed plan's manual steps for wardbook's "
                                 "unsigned policy: 1. Open an elevated Command Prompt",
                                 "--remove-policy " + appcontrol.POLICY_ID + " -json"):
                        self.assertIn(said, text)
                self.assertEqual(([], 1), ([c for c in self.fake.calls if "--remove-policy" in c], len(self.ours())))
                self.assertEqual(before, (self.actions(), self.points))  # no restore point, no rollback_intent
        deployed.write_bytes(genuine)
        self.ours()[0]["IsSignedPolicy"] = False
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])

    def test_rollback_removes_an_unknown_signed_policy_on_ledger_proof(self):
        for name, change in self.UNKNOWN_SIGNED:
            with self.subTest(name=name):
                self.fake.policies = [dict(DRIVER_POLICY)]
                path = self.plan(name + ".json")
                self.run_plan(path)
                recorded = self.fields("apply_binary")[-1]["policy_binary"]
                self.listed_as(change)
                result = self.run_plan(path, "control-rollback")
                self.assertEqual(("rollback_configured", []), (result["status"], self.ours()))
                proof = result["removal_basis"]
                self.assertEqual(("ledger proof", "unreadable", "match", recorded["sha256"]),
                                 (proof["basis"], proof["signed_state"], proof["binary_check"]["status"],
                                  proof["binary_check"]["found"]))
                self.assertTrue(proof["statement"].startswith("removed on ledger proof with the signed state unreadable"))
                self.assertIn(proof["statement"], result["warnings"])
                entry = self.fields("rollback_configured")[-1]
                self.assertEqual((proof, result["warnings"]), (entry["removal_basis"], entry["warnings"]))
                self.assertEqual("unknown", entry["removed"]["signed"])
                self.assertEqual(["apply_intent", "apply_binary", "apply_configured", "rollback_intent",
                                  "rollback_configured"], self.actions()[-5:])
        path = self.plan("listed-unsigned.json")  # a policy listed unsigned needs no proof and records none
        self.run_plan(path)
        self.assertNotIn("removal_basis", self.run_plan(path, "control-rollback"))
        self.assertNotIn("removal_basis", self.fields("rollback_configured")[-1])

    def test_a_policy_that_turns_signed_while_the_restore_point_is_made_is_not_removed(self):
        path = self.plan()
        self.run_plan(path)
        made = self.restore_point
        def slow(*args, **kwargs):
            self.ours()[0]["IsSignedPolicy"] = True  # replaced after the first read
            return made(*args, **kwargs)
        with patch.object(control, "recovery_point", slow), self.assertRaisesRegex(control.OwnSteps, "is signed"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(([], 1), ([c for c in self.fake.calls if "--remove-policy" in c], len(self.ours())))

    def test_planning_and_apply_refuse_a_signed_or_unknown_signed_policy_under_our_id(self):
        ours = {"PolicyID": appcontrol.POLICY_ID, "IsSystemPolicy": False, "IsEnforced": True,
                "Version": appcontrol.VERSION_NUMBER, "PolicyOptions": list(appcontrol.OPTION_NAMES)}
        for name, entry, words in (
                ("signed", {"IsSignedPolicy": True}, "^a foreign policy is using wardbook's App Control policy ID .*"
                 "rule options wardbook, signed, active.*it is signed.*can prevent Windows from starting"),
                ("unknown", {}, "^a policy with wardbook's App Control policy ID .*signed state unknown.*IsSignedPolicy "
                 "as listed: absent.*audit mode cannot be confirmed and it may enforce")):
            with self.subTest(name=name):
                self.fake.policies = [dict(DRIVER_POLICY), {**ours, **entry}]
                with self.assertRaisesRegex(Invalid, words) as caught:
                    self.plan(name + "-refused.json")
                self.assertEqual(name == "unknown", "--remove-policy " + appcontrol.POLICY_ID in str(caught.exception))
                self.fake.policies = [dict(DRIVER_POLICY)]
                path = self.plan(name + ".json")
                self.fake.policies.append({**ours, **entry})  # appears between review and apply
                with self.assertRaisesRegex(Invalid, words) as caught:
                    self.run_plan(path)
                # a signed policy never gets the pointer to the plan's --remove-policy steps
                self.assertEqual(name == "unknown", str(caught.exception).endswith(control.APPCONTROL_POINTER))
                # only the signed read is recorded (apply_refused, from the signed case that runs first); no write
                self.assertEqual((0, ["apply_refused"]), (self.updates(), self.actions()))

    def test_a_listing_that_does_not_report_signed_states_stops_planning_and_apply_before_any_write(self):
        self.fake.policies = [{k: v for k, v in DRIVER_POLICY.items() if k != "IsSignedPolicy"}]
        words = (r"^CiTool's listing does not say whether \{D2BDA982-CCF6-4344-AC5B-0B44427B6816\} is signed .*deploys "
                 "nothing; report the listing format")
        with self.assertRaisesRegex(Invalid, words):
            self.plan("refused.json")
        self.fake.policies = [dict(DRIVER_POLICY)]
        path = self.plan()
        self.fake.policies = [{**DRIVER_POLICY, "IsSignedPolicy": "True"}]  # not a boolean: unknown
        self.refused(path, words)
        self.assertEqual((0, False), (self.updates(), self.root.exists()))

    def test_a_plan_signed_before_the_signed_state_was_read_can_still_be_rolled_back(self):
        old = {k: v for k, v in win.APPCONTROL_TARGET.items() if k != "signed"}
        with patch.object(win, "APPCONTROL_TARGET", old):
            path = self.plan()
            self.assertNotIn("signed", parse(path.read_bytes())["contract"]["after"]["policy"])
            self.run_plan(path)
        with self.assertRaisesRegex(Invalid, "approved operation differs from the allowlisted implementation"):
            self.run_plan(path)  # its apply is refused by the current code
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
        self.assertEqual([], self.ours())

    def test_refusals_on_apply_and_rollback_point_to_the_manual_steps(self):
        path = self.plan()
        self.fake.policies.append(dict(self.OTHER))
        self.refused(path, "^pre-state changed; automatic overwrite refused")
        self.assertEqual(0, self.updates())
        self.fake.policies.pop()
        self.run_plan(path)
        broken = Invalid("CiTool --list-policies failed (exit code 1): busy")
        with patch.object(win, "app_policies", side_effect=broken):
            text = self.refused(path, r"^the current setting is externally owned or unreadable \(CiTool --list-policies "
                                      "failed", "control-rollback")
        self.assertNotIn(control.MANUAL + control.MANUAL, text)
        self.assertEqual(1, len(self.ours()))

    def test_restricted_powershell_on_rollback_verifies_the_plan_and_gives_its_manual_steps(self):
        path = self.plan()
        self.run_plan(path)
        calls = len(self.fake.calls)
        for probe, words in (({"mode": "ConstrainedLanguage", "reason": None}, "runs in ConstrainedLanguage mode"),
                             ({"mode": None, "reason": "Invalid: no output"}, "could not report its language mode")):
            with self.subTest(probe=probe), patch.object(win, "powershell_language", lambda: probe), \
                    patch.object(control, "load_plan", wraps=control.load_plan) as loaded, \
                    self.assertRaises(Invalid) as caught:
                self.run_plan(path, "control-rollback")
            text = str(caught.exception)
            self.assertIn(words, text)
            self.assertIn("The signed plan is verified; remove its App Control policy " + appcontrol.POLICY_ID, text)
            self.assertIn("--remove-policy " + appcontrol.POLICY_ID + " -json", text)
            self.assertIn("if the entry with this ID is signed (IsSignedPolicy true), do not remove it this way", text)
            self.assertTrue(text.endswith("Afterwards, when Windows PowerShell is back in Full Language Mode, run the "
                                          "same command again so the ledger records the rollback"), text)
            loaded.assert_called_once()
        self.code.assert_called_once_with()  # only by the apply: the restricted rollback stops before check_code
        self.assertEqual((calls, 1), (len(self.fake.calls), len(self.ours())))  # nothing listed or removed
        self.assertEqual(["apply_intent", "apply_binary", "apply_configured"], self.actions())
        tampered = Path(str(path) + ".sig")
        tampered.write_bytes(tampered.read_bytes().replace(b"A", b"B", 1))
        with patch.object(win, "powershell_language", lambda: {"mode": "ConstrainedLanguage", "reason": None}), \
                self.assertRaisesRegex(Invalid, "ConstrainedLanguage.*signed plan could not be verified"):
            self.run_plan(path, "control-rollback")
        with patch.object(win, "powershell_language", lambda: {"mode": "RestrictedLanguage", "reason": None}), \
                self.assertRaisesRegex(Invalid, "RestrictedLanguage mode.*nothing was read or changed"):
            self.run_plan(self.plan("other.json"))

    def test_a_policy_with_our_id_that_enforces_or_has_another_version_is_refused_and_reads_as_such(self):
        for name, entry, mode in (
                ("enforced", {"PolicyOptions": [o for o in appcontrol.OPTION_NAMES if o != appcontrol.AUDIT]}, "enforced"),
                ("version", {"Version": appcontrol.VERSION_NUMBER + 1, "PolicyOptions": list(appcontrol.OPTION_NAMES)},
                 "audit")):
            with self.subTest(name=name):
                ours = {"PolicyID": appcontrol.POLICY_ID, "IsSystemPolicy": False, "IsEnforced": True,
                        "IsSignedPolicy": False, "Version": appcontrol.VERSION_NUMBER, **entry}
                self.fake.policies = [dict(DRIVER_POLICY), ours]
                self.assertEqual(mode, win.read(self.ITEM)["policy"]["mode"])
                with self.assertRaisesRegex(Invalid, "^a foreign policy is using wardbook's App Control policy ID .*"
                                                     "inspect and remove it by hand: Inspect it"):
                    self.plan(name + "-refused.json")
                self.fake.policies = [dict(DRIVER_POLICY)]
                path = self.plan(name + ".json")
                self.fake.policies.append(ours)  # appears between review and apply
                self.refused(path, "^a foreign policy is using wardbook's App Control policy ID")
                self.assertEqual(0, self.updates())

    def test_listing_without_rule_options_reads_unknown_never_audit(self):
        self.fake.policies.append({"PolicyID": appcontrol.POLICY_ID, "IsSystemPolicy": False, "IsEnforced": True,
                                   "IsSignedPolicy": False, "Version": appcontrol.VERSION_NUMBER})
        self.assertEqual({"version": appcontrol.VERSION_NUMBER, "active": True, "mode": "unknown", "options": "unknown",
                          "signed": False, "unread": {"PolicyOptions": "absent"}}, win.read(self.ITEM)["policy"])
        # Someone else's policy (no apply intent, no apply_binary for a plan): planning refuses, nothing is written.
        with self.assertRaisesRegex(Invalid, "does not report its rule options or its signed state in a form this code "
                                             "can read, so audit mode cannot be confirmed and it may enforce"):
            self.plan()
        self.fake.policies.pop()
        path = self.plan("clean.json")
        self.fake.policies.append({"PolicyID": appcontrol.POLICY_ID, "IsSystemPolicy": False, "IsEnforced": True,
                                   "IsSignedPolicy": False, "Version": appcontrol.VERSION_NUMBER})
        self.refused(path, "^a policy with wardbook's App Control policy ID .*audit mode cannot be confirmed")
        self.assertEqual((0, []), (self.updates(), self.actions()))  # unknown never counts as audit where a write is decided

    def unconfirmed(self, path):
        """Run an apply that must stop as unconfirmed: its text, which never calls the policy foreign, never asks for
        removal by hand and carries no manual-steps pointer."""
        with self.assertRaises(control.OwnSteps) as caught:
            self.run_plan(path)
        text = str(caught.exception)
        self.assertTrue(text.startswith("unconfirmed: wardbook deployed its verified audit policy "
                                        + appcontrol.POLICY_ID + " under this plan"), text)
        for words in ("but CiTool's listing could not confirm its mode (audit or enforced)", "apply_configured is not "
                      "recorded", "running control-apply again writes nothing", "no observation or guest evidence can be "
                      "recorded", "expected to be found first on a test machine", "report the listing format quoted above "
                      "so the code can be corrected", "control-rollback with this plan removes the policy."):
            self.assertIn(words, text)
        for words in ("foreign", "by hand", "manual", "may enforce", "--remove-policy"):
            self.assertNotIn(words, text)
        return text

    def test_own_policy_whose_mode_the_listing_cannot_give_is_unconfirmed_not_foreign(self):
        long = ["Enabled:Some Future Option " + str(n) for n in range(40)]
        for name, change, listed in (
                ("absent", None, "PolicyOptions as listed: absent"),
                ("misspelled", ["Enabled:UMCI", "Enabled:AuditMode"], 'PolicyOptions as listed: ["Enabled:UMCI","Enabled:AuditMode"]'),
                ("one unknown name", [*appcontrol.OPTION_NAMES, "Enabled:Some Future Option"], "Enabled:Some Future Option"),
                ("wrong type", "Enabled:Audit Mode", 'PolicyOptions as listed: "Enabled:Audit Mode"'),
                ("numbers", [0, 3, 6], "PolicyOptions as listed: [0,3,6]"),
                ("empty", [], "PolicyOptions as listed: []"),
                ("repeated", [*appcontrol.OPTION_NAMES, appcontrol.AUDIT.lower()], "enabled:audit mode"),
                ("long", long, "Enabled:Some Future Option 0")):
            with self.subTest(name=name):
                self.fake.policies, self.fake.calls = [dict(DRIVER_POLICY)], []
                self.fake.deployed = {"IsEnforced": True, "IsSignedPolicy": False}
                if change is not None:
                    self.fake.deployed["PolicyOptions"] = change
                path = self.plan(name + ".json")
                text = self.unconfirmed(path)
                self.assertIn("mode unknown, rule options unknown, unsigned, active", text)
                self.assertIn(listed, text)
                self.assertIn("binary check of the deployed file against the ledger: match: the deployed file", text)
                entry = self.fields("apply_unconfirmed")[-1]
                binary = (self.tmp / "store" / (appcontrol.POLICY_ID + ".cip")).read_bytes()
                self.assertEqual(("match", sha(binary), sha(binary)), (entry["binary_check"]["status"],
                                                                       entry["policy_binary"]["sha256"], entry["binary_check"]["found"]))
                self.assertIn(sha(binary), text)
                self.assertEqual((win.read(self.ITEM), "succeeded"), (entry["observed"], entry["update_result"]))
                self.assertLessEqual(len(entry["observed"]["policy"]["unread"]["PolicyOptions"]), 300)  # bounded
                done = ["apply_intent", "apply_binary", "apply_unconfirmed"]
                self.assertEqual(done, self.actions()[-3:])
                count = len(self.actions())
                self.assertEqual(text, self.unconfirmed(path))  # a retry: the same report, no write, no new entry
                self.assertEqual((1, count, ["apply"]), (self.updates(), len(self.actions()), self.points[-1:]))
                args = SimpleNamespace(command="control-observe", plan=path, approve=sha(path.read_bytes()),
                                       signers=self.signers, phase="apply")
                with patch.object(control, "protected"), \
                        self.assertRaisesRegex(Invalid, "^this apply is unconfirmed: .*no observation or guest evidence"):
                    control.report(args)
                self.assertNotIn("apply_observation", self.actions())
                result = self.run_plan(path, "control-rollback")
                self.assertEqual(("rollback_configured", []), (result["status"], self.ours()))
                self.assertIn("the removed policy could not be confirmed as the one wardbook deployed", result["warnings"][0])
                self.assertNotIn("apply_configured", self.actions())

    def test_an_unconfirmed_policy_is_ours_only_while_its_file_matches_the_recorded_binary(self):
        """F2: apply_unconfirmed ("ours, mode unreadable") only on a binary match; a mismatch or an unreadable file
        after this plan's write is foreign, recorded as apply_readback_mismatch, never "wardbook deployed"."""
        active = self.fake.active / (appcontrol.POLICY_ID + ".cip")
        real = self.fake.child_run
        for name, after_update, status in (("mismatch", lambda: active.write_bytes(b"CIP other"), "MISMATCH"),
                                           ("unreadable", lambda: active.unlink(), "not verified: the deployed binary "
                                                                                   "could not be re-read")):
            with self.subTest(name=name):
                self.fake.policies, self.fake.calls = [dict(DRIVER_POLICY)], []
                self.fake.deployed = {"IsEnforced": True, "IsSignedPolicy": False}  # mode unreadable
                path = self.plan(name + ".json")
                def altered(argv, what):
                    out = real(argv, what)
                    if "--update-policy" in [str(a) for a in argv]:
                        after_update()
                    return out
                with patch.object(win, "child_run", altered):
                    text = self.refused(path, "^configured readback differs; inspect the transaction before retry; a "
                                              "foreign policy is using wardbook's App Control policy ID")
                for words in ("CiTool's listing could not confirm its mode (audit or enforced), and the deployed file does "
                              "not prove it is the policy wardbook deployed (binary check against this plan's apply_binary "
                              "entry: " + status, "control-rollback with this plan removes it"):
                    self.assertIn(words, text)
                self.assertNotIn("wardbook deployed its verified", text)
                self.assertEqual(["apply_intent", "apply_binary", "apply_readback_mismatch"], self.actions()[-3:])
                self.assertEqual(name if name == "mismatch" else "not verified",
                                 self.fields("apply_readback_mismatch")[-1]["binary_check"]["status"])
                count = len(self.actions())
                retry = self.refused(path, "^a foreign policy is using wardbook's App Control policy ID")  # no write
                self.assertNotIn("wardbook deployed its verified", retry)
                self.assertEqual((1, count), (self.updates(), len(self.actions())))
                self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
                self.assertNotIn("apply_unconfirmed", self.actions())

    def test_an_unconfirmed_apply_becomes_foreign_when_its_file_stops_matching(self):
        path = self.plan()
        del self.fake.deployed["PolicyOptions"]
        self.unconfirmed(path)
        self.assertEqual("match", self.fields("apply_unconfirmed")[0]["binary_check"]["status"])
        (self.fake.active / (appcontrol.POLICY_ID + ".cip")).write_bytes(b"CIP other")
        text = self.refused(path, "^a foreign policy is using wardbook's App Control policy ID .*binary check against "
                                  "this plan's apply_binary entry: MISMATCH")
        self.assertNotIn("wardbook deployed its verified", text)
        self.assertEqual((1, ["apply_intent", "apply_binary", "apply_unconfirmed"]), (self.updates(), self.actions()))

    def test_an_unconfirmed_apply_completes_once_the_listing_confirms_it(self):
        path = self.plan()
        del self.fake.deployed["PolicyOptions"]
        self.unconfirmed(path)
        self.ours()[0]["PolicyOptions"] = list(appcontrol.OPTION_NAMES)
        result = self.run_plan(path)
        self.assertEqual(("apply_configured", 1, "match"), (result["status"], self.updates(), result["binary_check"]["status"]))
        self.assertEqual(["apply_intent", "apply_binary", "apply_unconfirmed", "apply_configured"], self.actions())

    def test_option_names_in_another_case_or_padded_still_confirm_audit(self):
        self.fake.deployed["PolicyOptions"] = ["  " + o.upper() + " " if n % 2 else o.lower()
                                               for n, o in enumerate(reversed(appcontrol.OPTION_NAMES))]
        path = self.plan()
        self.assertEqual("apply_configured", self.run_plan(path)["status"])
        self.assertEqual(dict(win.APPCONTROL_TARGET), win.read(self.ITEM)["policy"])

    def test_something_else_under_our_id_after_our_write_is_foreign_and_names_control_rollback(self):
        for name, change, found in (
                ("enforced", {"PolicyOptions": [o.lower() for o in appcontrol.OPTION_NAMES if o != appcontrol.AUDIT]},
                 "mode enforced, rule options other, unsigned"),
                ("other options", {"PolicyOptions": [appcontrol.AUDIT, "Enabled:UMCI"]}, "mode audit, rule options other"),
                ("version", {"Version": appcontrol.VERSION_NUMBER + 1}, "version " + str(appcontrol.VERSION_NUMBER + 1))):
            with self.subTest(name=name):
                self.fake.policies, self.fake.calls = [dict(DRIVER_POLICY)], []
                self.fake.deployed = {"IsEnforced": True, "IsSignedPolicy": False,
                                      "PolicyOptions": list(appcontrol.OPTION_NAMES), **change}
                path = self.plan(name + ".json")
                text = self.refused(path, "^configured readback differs; inspect the transaction before retry; a "
                                          "foreign policy is using wardbook's App Control policy ID")
                self.assertIn(found, text)
                self.assertIn("this plan has an apply intent in the ledger, so control-rollback with this plan "
                              "removes it and records what it removed; or inspect and remove it by hand: ", text)
                self.assertEqual(["apply_intent", "apply_binary", "apply_readback_mismatch"], self.actions()[-3:])
                retry = self.refused(path, "^a foreign policy is using wardbook's App Control policy ID")
                self.assertIn("control-rollback with this plan removes it", retry)
                self.assertEqual(1, self.updates())
                result = self.run_plan(path, "control-rollback")
                self.assertIn("was NOT the one wardbook deployed", result["warnings"][0])
                self.assertEqual([], self.ours())

    def test_a_signed_policy_under_our_id_after_our_write_gets_no_removal_pointer(self):
        path = self.plan()
        self.fake.deployed["IsSignedPolicy"] = True
        with self.assertRaises(control.OwnSteps) as caught:
            self.run_plan(path)
        text = str(caught.exception)
        self.assertRegex(text, "^configured readback differs; .*a foreign policy is using .*it is signed, so the signed "
                               "plan's removal steps do not apply to it and control-rollback with this plan refuses")
        self.assertNotIn("--remove-policy " + appcontrol.POLICY_ID, text)
        with self.assertRaisesRegex(control.OwnSteps, "^rollback refused, nothing was removed"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(1, len(self.ours()))

    def test_own_policy_whose_signed_state_the_listing_omits_is_unconfirmed_and_removed_on_ledger_proof(self):
        path = self.plan()
        del self.fake.deployed["IsSignedPolicy"]
        words = ("^unconfirmed: wardbook deployed its verified audit policy .*ledger: match: .*could not confirm whether it "
                 "is signed .*control-rollback with this plan removes it on ledger proof while the deployed file keeps "
                 "the SHA-256 recorded for this apply, although the listing does not say whether it is signed; if the "
                 "file no longer matches, it refuses, because unknown never counts as unsigned$")
        with self.assertRaisesRegex(control.OwnSteps, words) as caught:  # no pointer: control-rollback removes it
            self.run_plan(path)
        self.assertNotIn("foreign", str(caught.exception))
        self.assertEqual(["apply_intent", "apply_binary", "apply_unconfirmed"], self.actions())
        with self.assertRaisesRegex(control.OwnSteps, "^unconfirmed: "):
            self.run_plan(path)
        self.assertEqual((1, 3), (self.updates(), len(self.actions())))
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", [], "ledger proof"),
                         (result["status"], self.ours(), result["removal_basis"]["basis"]))
        self.assertIn("could not be confirmed as the one wardbook deployed: CiTool's listing did not give whether it is "
                      "signed", result["warnings"][0])

    def test_a_deployed_binary_that_differs_from_the_recorded_hash_is_reported(self):
        path = self.plan()
        real = self.fake.child_run
        def altered(argv, what):
            out = real(argv, what)
            if "--update-policy" in [str(a) for a in argv]:
                (self.fake.active / (appcontrol.POLICY_ID + ".cip")).write_bytes(b"CIP other")
            return out
        with patch.object(win, "child_run", altered):
            result = self.run_plan(path)
        self.assertEqual(("apply_configured", "mismatch"), (result["status"], result["binary_check"]["status"]))
        self.assertIn("differs from the one wardbook converted", " ".join(result["warnings"]))
        (self.fake.active / (appcontrol.POLICY_ID + ".cip")).unlink()
        self.assertEqual("not verified", win.appcontrol_binary(self.fields("apply_binary")[0]["policy_binary"])["status"])

    def test_an_unparseable_update_result_is_unknown_and_the_listing_decides(self):
        path = self.plan()
        self.fake.update_output = b"Operation successful"
        result = self.run_plan(path)
        self.assertEqual("apply_configured", result["status"])
        self.assertIn("unknown: CiTool --update-policy did not return JSON; verify by listing", " ".join(result["warnings"]))
        self.assertEqual(result["warnings"], self.fields("apply_configured")[0]["warnings"])

    def test_the_binary_hash_survives_a_resumed_apply(self):
        path = self.plan()
        real = win.observation
        calls = iter([None, OSError("interrupted before the result was recorded")])
        def flaky(item):
            failure = next(calls, None)
            if failure:
                raise failure
            return real(item)
        with patch.object(win, "observation", flaky), self.assertRaises(Invalid) as caught:
            self.run_plan(path)
        # The policy is deployed and read back as active: the error says that it is in place, then where the manual
        # steps are, as every App Control refusal does.
        said = str(caught.exception)
        self.assertTrue(said.endswith(control.APPCONTROL_POINTER), said)
        self.assertRegex(said.removesuffix(control.APPCONTROL_POINTER), APPLIED_UNOBSERVED.format(
            "OSError: interrupted before the result was recorded"))
        self.assertEqual(["apply_intent", "apply_binary"], self.actions())
        result = self.run_plan(path)
        self.assertEqual(("apply_configured", 1), (result["status"], self.updates()))
        self.assertEqual(self.fields("apply_binary")[0]["policy_binary"], self.fields("apply_configured")[0]["policy_binary"])
        self.assertEqual("match", result["binary_check"]["status"])

    def test_a_rollback_is_recorded_when_the_provider_state_cannot_be_read_after_the_removal(self):
        path = self.plan()
        self.run_plan(path)
        gone = Invalid("Windows provider rejected the operation or its state could not be read: CiTool --list-policies "
                       "did not return a policy inventory")
        with patch.object(win, "observation", side_effect=gone):  # the listing fails after the removal was read back
            result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", None, []), (result["status"], result["readback"]["policy"], self.ours()))
        self.assertEqual(["apply_intent", "apply_binary", "apply_configured", "rollback_intent", "rollback_configured"],
                         self.actions())
        made = self.fields("rollback_configured")[0]
        self.assertIsNone(made["provider"])  # not observed: recorded as null with the reason, never as a state
        self.assertRegex(result["provider_warning"], r"^the provider state could not be observed at this rollback "
                         r"\(Invalid: Windows provider rejected .*did not return a policy inventory\); the rollback is "
                         "complete and recorded: ")
        self.assertEqual(result["provider_warning"], made["provider_warning"])
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])  # and it stays so
        self.assertEqual(5, len(self.actions()))

    def test_the_notice_says_scripts_are_not_audited(self):
        notice = " ".join(parse(self.plan().read_bytes())["notice"])
        self.assertIn("scripts are NOT audited", notice)
        self.assertIn("PowerShell scripts (.ps1), VBScript and JScript", notice)

    def export_and_ingest(self, path, audit):
        receipt = self.tmp / ("receipt-" + path.name)
        with patch.object(control, "protected"):
            control.report(SimpleNamespace(command="control-export", output=receipt, plan=path,
                                           approve=sha(path.read_bytes()), signers=self.signers))
        self.ssh("-Y", "sign", "-f", self.key, "-n", control.RECEIPT, receipt)
        with patch.object(control, "protected"):
            accepted = control.ingest_receipt(SimpleNamespace(journal=audit, receipt=receipt, signers=self.signers))
        return [e["action"] for e in parse(receipt.read_bytes())["entries"]], accepted["accepted"]

    def test_the_receipt_carries_apply_binary_pending_and_unconfirmed_and_an_older_receipt_still_ingests(self):
        audit = self.tmp / "audit"
        journal.init(audit)
        pending = self.plan("pending.json")
        self.fake.deployed["IsEnforced"] = False
        self.refused(pending, "^pending: ")
        self.ours()[0]["IsEnforced"] = True
        self.run_plan(pending)
        done = ["apply_intent", "apply_binary", "apply_pending", "apply_configured"]
        self.assertEqual((done, 4), self.export_and_ingest(pending, audit))
        self.run_plan(pending, "control-rollback")
        self.fake.deployed = {"IsEnforced": True, "IsSignedPolicy": False}
        unconfirmed = self.plan("unconfirmed.json")
        self.unconfirmed(unconfirmed)
        self.assertEqual((["apply_intent", "apply_binary", "apply_unconfirmed"], 3),
                         self.export_and_ingest(unconfirmed, audit))
        ingested = [r["evidence"] for r in journal.inspect(audit, include_events=True).events]
        self.assertEqual(done + ["apply_intent", "apply_binary", "apply_unconfirmed"], [e["action"] for e in ingested])
        self.assertEqual({"control-receipt"}, {e["source"] for e in ingested})
        # A receipt exported before these actions were added carries none of them and ingests as before.
        older = self.tmp / "older.json"
        older.write_bytes(canonical({"type": control.RECEIPT, "stream": "44444444-4444-4444-8444-444444444444",
                                     "transaction": "55555555-5555-4555-8555-555555555555", "plan_sha256": "a" * 64,
                                     "item": self.ITEM, "entries": [
                                         {"seq": "1", "occurred": "2026-11-29T10:00:00Z", "action": "apply_intent"},
                                         {"seq": "3", "occurred": "2026-11-29T10:01:00Z", "action": "apply_configured"}]})
                          + b"\n")
        self.ssh("-Y", "sign", "-f", self.key, "-n", control.RECEIPT, older)
        with patch.object(control, "protected"):
            self.assertEqual(2, control.ingest_receipt(SimpleNamespace(journal=audit, receipt=older,
                                                                       signers=self.signers))["accepted"])

    def test_what_to_do_about_a_refused_listing_is_said_by_the_command_that_met_it(self):
        """windows_controls gives the cause alone; control-plan and control-observe add their own name. Seen on the
        test machine: an unelevated control-plan for this control. The refusal is CiTool's exit code, as
        child_streams attaches it; nothing but the listing is asked of the tool before the command stops."""
        cause = "CiTool --list-policies needs administrator rights on this Windows build (access denied)"
        denied = Invalid('CiTool --list-policies failed (exit code 2147942405): {"OperationResult":-2147024891}')
        denied.exit_code = 2147942405
        with patch.object(win, "child_run", side_effect=denied) as tool, self.assertRaises(Invalid) as caught:
            self.plan("refused.json")
        self.assertEqual((cause + "; run control-plan from an elevated prompt", Invalid),
                         (str(caught.exception), type(caught.exception)))
        self.assertEqual([["--list-policies", "-json"]], [[str(a) for a in call.args[0][1:]] for call in tool.call_args_list])
        self.assertFalse((self.tmp / "refused.json").exists())
        # Any other failure of the listing passes through control-plan as it is.
        busy = Invalid("CiTool --list-policies failed (exit code 1): busy")
        busy.exit_code = 1
        with patch.object(win, "child_run", side_effect=busy), self.assertRaises(Invalid) as caught:
            self.plan("busy.json")
        self.assertEqual(str(busy), str(caught.exception))
        # control-observe: its own name, on the read and on the observation.
        path = self.plan()
        self.run_plan(path)
        args = SimpleNamespace(command="control-observe", plan=path, approve=sha(path.read_bytes()),
                               signers=self.signers, phase="apply")
        with patch.object(win, "child_run", side_effect=denied), self.assertRaises(Invalid) as caught:
            control.report(args)
        self.assertEqual(cause + "; run control-observe from an elevated prompt", str(caught.exception))
        read = win.read
        with patch.object(win, "read", lambda item: read(item)), \
                patch.object(win, "observation", side_effect=win.NeedsAdministrator(cause)), self.assertRaises(Invalid) as caught:
            control.report(args)
        self.assertEqual((cause + "; run control-observe from an elevated prompt", Invalid),
                         (str(caught.exception), type(caught.exception)))
        self.assertNotIn("apply_observation", self.actions())
        # An apply or a rollback, which run elevated or not at all, add nothing: the cause is what they show.
        with patch.object(win, "child_run", side_effect=denied), self.assertRaises(Invalid) as caught:
            self.run_plan(path, "control-rollback")
        self.assertIn(cause, str(caught.exception))
        self.assertNotIn("elevated prompt", str(caught.exception))

    def test_a_rollback_observation_reads_app_control_strictly_and_records_no_deviation(self):
        path = self.plan()
        self.run_plan(path)
        self.run_plan(path, "control-rollback")
        args = SimpleNamespace(command="control-observe", plan=path, approve=sha(path.read_bytes()),
                               signers=self.signers, phase="rollback")
        with patch.object(win, "rollback_read", side_effect=AssertionError("lenient read used")):
            seen = control.report(args)
        self.assertEqual(({"transaction", "plan_sha256", "item", "matches", "readback", "provider", "boot",
                           "same_as_before"}, True), (set(seen), seen["matches"]))


class AppControlParsingTest(unittest.TestCase):
    def test_update_result_is_parsed_strictly(self):
        for raw, expected in ((b'{"OperationResult": 0}', "succeeded"), (b'{"OperationResult": 5}', "failed: "),
                              (b"{}", "unknown: "), (b'{"OperationResult": "0"}', "unknown: "), (b"\xff", "unknown: "),
                              (b"done", "unknown: ")):
            with self.subTest(raw=raw):
                self.assertTrue(win.update_result(raw).startswith(expected))

    def test_rule_options_are_unknown_unless_listed_as_strings(self):
        self.assertEqual(("audit", "wardbook"), win.rule_options(list(appcontrol.OPTION_NAMES)))
        self.assertEqual(("audit", "other"), win.rule_options([appcontrol.AUDIT]))
        self.assertEqual(("enforced", "other"), win.rule_options(["Enabled:UMCI"]))
        for value in (None, "Enabled:Audit Mode", [1], {"a": 1}):
            with self.subTest(value=value):
                self.assertEqual(("unknown", "unknown"), win.rule_options(value))

    def test_rule_option_names_are_compared_without_case_against_the_known_set_only(self):
        self.assertLessEqual(set(appcontrol.OPTION_NAMES) | {n for _, n in appcontrol.NEVER}, set(win.RULE_OPTIONS.values()))
        self.assertEqual(21, len(win.RULE_OPTIONS))  # options 0 to 20
        ours = list(appcontrol.OPTION_NAMES)
        for value, expected in (
                ([o.lower() for o in ours], ("audit", "wardbook")),
                ([" " + o.upper() + "\t" for o in reversed(ours)], ("audit", "wardbook")),
                (["enabled:audit mode", "ENABLED:UMCI"], ("audit", "other")),
                ([*ours, "required:whql"], ("audit", "other")),
                ([o.lower() for o in ours if o != appcontrol.AUDIT], ("enforced", "other")),
                (["enabled:umci", "Enabled:Dynamic Code Security"], ("enforced", "other")),
                # not in the known set: unreadable, never silently enforced and never silently audit
                ([*ours, "Enabled:Something New"], ("unknown", "unknown")),
                (["Enabled:UMCI", "Enabled:AuditMode"], ("unknown", "unknown")),
                (["Enabled: Audit Mode"], ("unknown", "unknown")),
                (["Audit Mode"], ("unknown", "unknown")),
                ([""], ("unknown", "unknown")),
                ([], ("unknown", "unknown")),
                ([*ours, ours[0].lower()], ("unknown", "unknown")),  # a repeated name
                (tuple(ours), ("unknown", "unknown"))):
            with self.subTest(value=value):
                self.assertEqual(expected, win.rule_options(value))

    def test_a_listing_refused_for_want_of_administrator_rights_names_the_cause_and_no_more(self):
        """Unelevated, CiTool --list-policies -json is refused on the test machine's build with access denied: exit
        code 0x80070005 and the body {"OperationResult":-2147024891}. Wardbook said "failed (exit code 2147942405)"
        and the body. It now names the cause, as NeedsAdministrator, for that exit code in its unsigned form (as
        Python gives it) and its signed one; every other exit code, and every other CiTool call, keeps the general
        text and the plain class. What to do is not said here: the same listing serves more than one command."""
        body = b'{"OperationResult":-2147024891}'
        exe = Path("S:/sys/CiTool.exe")

        def listing(code, out, err=b""):
            run = MagicMock(return_value=SimpleNamespace(returncode=code, stdout=out, stderr=err))
            with patch.object(win, "system_dir", lambda: Path("S:/sys")), patch.object(win, "citool", lambda: exe), \
                    patch.object(win, "windows_dir", lambda: Path("S:/")), patch.object(win.subprocess, "run", run):
                with self.assertRaises(Invalid) as caught:
                    win.app_policies()
            self.assertEqual([[str(exe), "--list-policies", "-json"]], [call.args[0] for call in run.call_args_list])
            self.assertIs(win.NeedsAdministrator if code in win.ACCESS_DENIED_EXIT else Invalid, type(caught.exception))
            return str(caught.exception)
        for code in (2147942405, -2147024891):
            with self.subTest(code=code):
                self.assertEqual("CiTool --list-policies needs administrator rights on this Windows build (access denied)",
                                 listing(code, body))
        self.assertTrue(issubclass(win.NeedsAdministrator, Invalid))
        self.assertEqual((0x80070005, -2147024891), win.ACCESS_DENIED_EXIT)
        for code, out, err, shown in ((1, b"busy", b"", "busy"), (5, body, b"", body.decode()), (2147942402, b"", b"not found", "not found"),
                                      (-2147024894, body, b"", body.decode()), (2147942406, body, b"", body.decode())):
            with self.subTest(code=code):
                self.assertEqual(f"CiTool --list-policies failed (exit code {code}): {shown}", listing(code, out, err))
        # The same refusal of another CiTool call is not the listing's: it keeps the general text.
        run = MagicMock(return_value=SimpleNamespace(returncode=2147942405, stdout=body, stderr=b""))
        with patch.object(win, "system_dir", lambda: Path("S:/sys")), patch.object(win, "windows_dir", lambda: Path("S:/")), \
                patch.object(win.subprocess, "run", run):
            with self.assertRaises(Invalid) as caught:
                win.child_run([exe, "--remove-policy", appcontrol.POLICY_ID, "-json"], "CiTool --remove-policy")
        self.assertEqual("CiTool --remove-policy failed (exit code 2147942405): " + body.decode(), str(caught.exception))

    def test_the_listing_read_carries_the_signed_state_and_unknown_is_never_unsigned(self):
        base = {"PolicyID": appcontrol.POLICY_ID, "IsSystemPolicy": False, "IsEnforced": True,
                "Version": appcontrol.VERSION_NUMBER, "PolicyOptions": list(appcontrol.OPTION_NAMES)}
        absent = object()
        for value, signed, listed in ((True, True, None), (False, False, None), (absent, "unknown", "absent"),
                                      (None, "unknown", "null"), ("False", "unknown", '"False"'), ("true", "unknown", '"true"'),
                                      (0, "unknown", "0"), (1, "unknown", "1"), ([], "unknown", "[]")):
            entry = dict(base) if value is absent else {**base, "IsSignedPolicy": value}
            raw = json.dumps({"Policies": [entry]}).encode()
            with self.subTest(value=value), patch.object(win, "child_run", return_value=raw), \
                    patch.object(win, "citool", lambda: Path("CiTool.exe")):
                policy = win.app_policies()[0]
                self.assertIs(type(signed), type(policy["signed"]))
                self.assertEqual(signed, policy["signed"])
                self.assertEqual(None if listed is None else {"IsSignedPolicy": listed}, policy.get("unread"))
                state = {"policy": {k: policy[k] for k in ("version", "active", "mode", "options", "signed", "unread")
                                    if k in policy}, "foreign": [], "smart_app_control": 0}
                self.assertEqual({True: "foreign", False: "deployed", "unknown": "unconfirmed"}[signed],
                                 win.appcontrol_progress(state))
                self.assertEqual(signed is False, win.appcontrol_signed_refusal(state) is None)
        old = {"policy": {"version": appcontrol.VERSION_NUMBER, "active": True, "mode": "audit", "options": "wardbook"},
               "foreign": [], "smart_app_control": 0}  # a state from a plan signed before the signed state was read
        self.assertEqual(("unknown", "unconfirmed"), (win.policy_signed(old["policy"]), win.appcontrol_progress(old)))
        self.assertIn("does not say whether", win.appcontrol_signed_refusal(old))
        proof, refusal = win.appcontrol_removal(old, [])  # no apply_binary entry: no proof
        self.assertIsNone(proof)
        self.assertIn("this plan's ledger holds no apply_binary entry", refusal)
        signed = {**old, "policy": {**old["policy"], "signed": True}}
        with patch.object(win, "appcontrol_binary", side_effect=AssertionError("a signed policy needs no file check")):
            proof, refusal = win.appcontrol_removal(signed, [{"sha256": "0" * 64}])
        self.assertEqual((None, True), (proof, refusal.startswith("rollback refused, nothing was removed: the policy "
                                                                  "that holds wardbook's App Control policy ID")))
        self.assertEqual((None, None), win.appcontrol_removal({**old, "policy": {**old["policy"], "signed": False}}, []))
        with self.assertRaisesRegex(Invalid, "^an apply is unconfirmed only when the deployed file matches"):
            win.appcontrol_unconfirmed(old, {"status": "mismatch", "path": "p", "expected": "a", "found": "b"})
        for bad in ("yes", 1, None):
            with self.subTest(bad=bad), self.assertRaisesRegex(Invalid, "unexpected App Control state"):
                win.appcontrol_state({**old, "policy": {**old["policy"], "signed": bad}})


REAL_APPCONTROL = {"read": win.read, "write": win.write, "observation": win.observation}


if __name__ == "__main__":
    unittest.main()
