"""Defender preference controls exercised entirely through in-memory provider doubles.

Nothing here calls Set-MpPreference, Remove-MpPreference or the registry: FakeDefender stands in for both. Its
Remove-MpPreference model (local value deleted, effective value back to the documented default) is the UNVERIFIED
assumption the code relies on until a Windows test machine runs it.
"""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from wardbook import control, journal, windows_controls as win, wouldblock
from wardbook.__main__ import cli, run
from wardbook.codec import Invalid, canonical, parse, sha

from tests.test_controls import MANUAL, OPENSSH, TransactionHarness, seeded_journal

REAL = {"read": win.read, "write": win.write, "device_management": win.device_management}
NP = r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection"
PROVIDER = {"engine": "fixture", "platform": "fixture", "running_mode": "Normal",
            "real_time": True, "tamper": True, "behavior": True, "cloud_membership": 2}
BOOT, LATER_BOOT = "2000-01-01T08:00:00.0000000Z", "2999-01-01T08:00:00.0000000Z"  # as ToString('o') prints them
STAMP = {BOOT: "2000-01-01T08:00:00.000000Z", LATER_BOOT: "2999-01-01T08:00:00.000000Z"}  # as the helper records them


class FakeDefender:
    """Effective values, the documented local store (network protection only), Group Policy and Policy Manager."""

    def __init__(self, effective, local=None):
        self.effective = {"UnrelatedPreference": 17, **effective}
        self.local = dict(local or {})  # parameter -> stored DWORD under the documented local key
        self.gp, self.mdm = {}, {}
        self.ignore = False
        self.remove_leaves_zero = False  # Remove-MpPreference leaves a stored 0 instead of deleting the local value
        self.set_skips_local = False  # Set-MpPreference changes the effective value but not the documented local value
        self.boot = BOOT  # LastBootUpTime as the helper reads it; restart() moves it past every ledger time
        # What the System log holds of the last start: the newest operating-system start event's time, and the newest
        # boot type event's time and BootType (0: a full start). None: the log holds no such event. Only restart()
        # writes new ones; a pause or a clock correction moves self.boot alone.
        self.started, self.typed, self.boot_type = BOOT, BOOT, 0
        self.scripts = []

    def reg_read(self, path, name):
        if path == win.POLICY_MANAGER:
            return {"value": self.mdm.get(name), "missing_keys": 0}
        if path.startswith(win.DEFENDER_POLICY):
            return {"value": self.gp.get((path, name)), "missing_keys": 0}
        if path == NP:
            return {"value": self.local.get(name), "missing_keys": 0}
        raise AssertionError("unexpected registry read: " + path)

    def powershell(self, script, params=None):
        if "Get-MpPreference" in script:
            return {"value": self.effective[params["parameter"]]}
        if "LastBootUpTime" in script:
            if isinstance(self.boot, Exception):
                raise self.boot
            if "Get-WinEvent" in script:  # win.os_start: the boot time together with the System log's start records
                return {"boot": self.boot, "started": self.started, "typed": self.typed, "boot_type": self.boot_type}
            return self.boot
        self.scripts.append((script, dict(params or {})))
        verb, parameter = re.fullmatch(r"(Set|Remove)-MpPreference -(\w+)(?: \$p\.value)?", script).groups()
        pref = next(p for p in win.PREFERENCES.values() if p.parameter == parameter)
        if self.ignore:
            return None
        if verb == "Set":
            self.effective[parameter] = params["value"]
            if pref.local_key and not self.set_skips_local:
                self.local[parameter] = params["value"]
        else:
            self.effective[parameter] = pref.default
            if self.remove_leaves_zero:
                self.local[parameter] = 0
            else:
                self.local.pop(parameter, None)

    def restart(self):
        self.boot = self.started = self.typed = LATER_BOOT
        self.boot_type = 0

    def install(self, case):
        for name, value in (("reg_read", self.reg_read), ("powershell", self.powershell)):
            patcher = patch.object(win, name, value)
            patcher.start()
            case.addCleanup(patcher.stop)


class PreferenceControls(unittest.TestCase):
    def test_cli_catalog_plan_and_provider_round_trip_for_every_mode(self):
        entries = run(cli().parse_args(["control-catalog"]))
        cases = [
            ("mp-cloud-level", "high", 1, 2), ("mp-cloud-level", "high-plus", 2, 4),
            ("mp-network-protection", "audit", 0, 2), ("mp-network-protection", "block", 2, 1),
            ("mp-pua", "audit", 0, 2), ("mp-pua", "block", 2, 1),
            ("mp-cfa", "audit", 4, 2), ("mp-cfa", "block-disk", 2, 3),
        ]
        machine = {"target_id": "ab"*32, "edition": "Professional", "build": 26100,
                   "update": 1, "managed": False, "virtual_model": True}
        with TemporaryDirectory() as tmp:
            for index, (item, mode, prior, target) in enumerate(cases):
                with self.subTest(item=item, mode=mode):
                    self.assertIn(mode, entries[item]["modes"])
                    pref = win.PREFERENCES[item]
                    fake = FakeDefender({pref.parameter: prior}, {pref.parameter: prior})
                    stored = "unknown" if pref.local_key is None else True
                    cfg = SimpleNamespace(profile="windows", revision="fixture", controls={
                        "items": {item: mode}, "environment": "guest", "target_id": machine["target_id"]})
                    args = SimpleNamespace(item=item, output=Path(tmp) / f"{index}.json", journal=None)
                    # A plan for a stronger mode carries a would-block report: control-plan is then run elevated, with
                    # the service journal, and its window starts at this tool's apply of audit in the control ledger
                    # (here a ledger with one confirmation, written as control.steps logs it).
                    reported, ledger = wouldblock.required(item, mode), Path(tmp) / f"ledger-{index}"
                    if reported:
                        args.journal = seeded_journal(Path(tmp) / f"journal-{index}")
                        journal.init(ledger)
                        journal.append(ledger, [{
                            "key": sha(canonical([item, index])), "record": "00000000-0000-4000-8000-000000000001",
                            "action": "apply_confirmed", "class": "controls", "source": "control-helper",
                            "basis": "observed", "occurred": "2020-01-01T00:00:00.000000Z", "config": "0" * 64,
                            "fields": {"plan_sha256": "0" * 64, "item": item, "provider": dict(PROVIDER),
                                       "readback": {"value": prior, "stored": stored}}}])
                    # Every other plan is planned as from an unelevated console. The code check is replaced either
                    # way: it would send its ACL script to FakeDefender, which models only the Defender cmdlets.
                    with (patch.object(win, "powershell", side_effect=lambda s, p=None: dict(PROVIDER)
                                       if "Get-MpComputerStatus" in s else fake.powershell(s, p)),
                          patch.object(win, "machine", return_value=machine), patch.object(win, "reg_read", fake.reg_read),
                          patch.object(control, "elevated", lambda: reported), patch.object(control, "check_code"),
                          patch.object(control, "ledger", lambda create=False: ledger)):
                        control.preview(args, cfg)
                        plan = parse(args.output.read_bytes())
                        self.assertEqual(reported, "would_block" in plan)
                        if reported:
                            self.assertEqual(("audit", "2020-01-01T00:00:00.000000Z"),
                                             (plan["would_block"]["weaker_mode"], plan["would_block"]["window"]["start"]))
                        self.assertEqual(("Set-MpPreference", prior), (plan["rollback_operation"]["cmdlet"],
                                                                       plan["rollback_operation"][pref.parameter]))
                        self.assertEqual(("Set-MpPreference", target), (plan["forward_operation"]["cmdlet"],
                                                                        plan["forward_operation"][pref.parameter]))
                        self.assertEqual(pref.local_key is None, "stored" in plan["forward_operation"])
                        self.assertIn("tamper protection is on", " ".join(plan["notice"]))
                        win.write(item, plan["contract"]["after"])
                        self.assertEqual({"value": target, "stored": stored}, win.read(item))
                        win.write(item, plan["contract"]["before"])
                        self.assertEqual({"value": prior, "stored": stored}, win.read(item))
                        self.assertEqual(17, fake.effective["UnrelatedPreference"])

    def test_no_downgrade_or_unreviewed_block(self):
        for item, mode, prior in [
            ("mp-cfa", "block", 2), ("mp-cfa", "audit", 1), ("mp-cfa", "audit", 3),
            ("mp-cfa", "block-disk", 0), ("mp-cfa", "block-disk", 1), ("mp-cfa", "block-disk", 4),
            ("mp-cloud-level", "high", 4), ("mp-cloud-level", "high-plus", 6), ("mp-cloud-level", "high-plus", 0),
            ("mp-network-protection", "audit", 1), ("mp-pua", "block", 0),
        ]:
            stored = "unknown" if win.PREFERENCES[item].local_key is None else True
            with self.subTest(item=item, mode=mode, prior=prior), self.assertRaises(Invalid):
                win.desired(item, mode, {"value": prior, "stored": stored})
        self.assertEqual({"value": 3, "stored": "unknown"},
                         win.desired("mp-cfa", "block-disk", {"value": 2, "stored": "unknown"}))
        self.assertEqual({"value": 1, "stored": True},
                         win.desired("mp-network-protection", "block", {"value": 2, "stored": True}))

    def test_the_warn_mode_and_the_order_of_the_rules_leave_the_preferences_as_they_were(self):
        """Warn is a mode of attack-surface rules only: a preference keeps its modes, the one weaker mode ORDER names,
        its order line in the words it had, and a ledger that is read by the preference's value, not by a rule action."""
        order = ("order enforced at apply: this {} plan applies only if the control ledger records an apply of {} for this "
                 "control by this tool, not since rolled back; planning reads the ledger only for a plan that carries a "
                 "would-block report, and apply checks the order again")
        ordered = {("mp-pua", "block"): "audit", ("mp-network-protection", "block"): "audit",
                   ("mp-cfa", "block-disk"): "audit", ("mp-cloud-level", "high-plus"): "high"}
        for item, pref in win.PREFERENCES.items():
            self.assertNotIn("warn", pref.modes)
            self.assertEqual((), win.weaker_modes(item, "warn"))
            self.assertEqual(list(pref.modes), win.all_controls()[item]["modes"])
            for mode in pref.modes:
                with self.subTest(item=item, mode=mode):
                    lines = win.notice(item, mode, PROVIDER)
                    self.assertNotIn("Windows shows its own prompt", " ".join(lines))
                    self.assertNotIn("this rule acts only with Microsoft cloud membership", " ".join(lines))
                    if (item, mode) in ordered:
                        self.assertEqual((ordered[item, mode],), win.weaker_modes(item, mode))
                        self.assertEqual(order.format(mode, ordered[item, mode]), lines[0])
                        self.assertTrue(win.prerequisite(item, ordered[item, mode]))
                    else:
                        self.assertEqual((), win.weaker_modes(item, mode))
                        self.assertNotIn("order enforced at apply", " ".join(lines))
        def row(readback):
            return {"source": "control-helper", "record": "r1", "action": "apply_configured",
                    "fields": {"item": "mp-pua", "readback": readback}}
        self.assertTrue(win.prior_apply("mp-pua", "block", [row({"value": 2, "stored": True})]))
        for other in ({"action": 2}, {"action": 6}, {"value": 6, "stored": True}, {"value": 1, "stored": True}):
            with self.subTest(other=other):  # a rule's audit or warn action is no preference value
                self.assertFalse(win.prior_apply("mp-pua", "block", [row(other)]))
        win.check_cloud_membership("mp-pua", {})  # the membership of the cloud preferences stays with their own check

    def test_block_disk_states_that_it_ends_folder_auditing(self):
        self.assertIn("ENDS protected-folder write auditing", win.all_controls()["mp-cfa"]["effect"])
        self.assertIn("ENDS protected-folder write auditing", win.operation("mp-cfa", {"value": 3, "stored": "unknown"})["warning"])
        self.assertNotIn("warning", win.operation("mp-cfa", {"value": 2, "stored": "unknown"}))
        self.assertIn(win.CFA_BLOCK_DISK, win.notice("mp-cfa", "block-disk", PROVIDER))
        self.assertNotIn(win.CFA_BLOCK_DISK, win.notice("mp-cfa", "audit", PROVIDER))

    def test_operation_names_which_cmdlet_rollback_runs(self):
        unset = win.operation("mp-network-protection", {"value": 0, "stored": False})
        self.assertEqual(("Remove-MpPreference", "EnableNetworkProtection"), (unset["cmdlet"], unset["switch"]))
        self.assertIn("not configured", unset["readback"])
        self.assertEqual({"cmdlet": "Set-MpPreference", "EnableNetworkProtection": 0},
                         win.operation("mp-network-protection", {"value": 0, "stored": True}))
        self.assertIn("explicit value", win.operation("mp-pua", {"value": 2, "stored": "unknown"})["stored"])
        for bad in ({"value": 2, "stored": False}, {"value": 0, "stored": "unknown"}, {"value": 0}):
            with self.subTest(bad=bad), self.assertRaises(Invalid):
                win.operation("mp-network-protection", bad)
        with self.assertRaises(Invalid):
            win.operation("mp-pua", {"value": 2, "stored": True})  # no documented local store: never claimed

    def test_read_distinguishes_stored_from_effective_and_refuses_unknown_owners(self):
        fake = FakeDefender({"EnableNetworkProtection": 0, "PUAProtection": 2})
        fake.install(self)
        self.assertEqual({"value": 0, "stored": False}, win.read("mp-network-protection"))
        fake.local["EnableNetworkProtection"] = 0
        self.assertEqual({"value": 0, "stored": True}, win.read("mp-network-protection"))
        self.assertEqual({"value": 2, "stored": "unknown"}, win.read("mp-pua"))
        fake.local["EnableNetworkProtection"] = 2
        with self.assertRaisesRegex(Invalid, "stored Defender preference differs"):
            win.read("mp-network-protection")
        fake.local.clear()
        fake.effective["EnableNetworkProtection"] = 1
        with self.assertRaisesRegex(Invalid, "non-default value with no stored preference"):
            win.read("mp-network-protection")

    def test_refuses_policy_unknown_values_and_missing_prerequisites(self):
        with patch.object(win, "reg_read", return_value={"value": 0}), patch.object(win, "powershell") as ps:
            with self.assertRaisesRegex(Invalid, "managed by policy: owned by Group Policy"):
                win.read("mp-pua")
            ps.assert_not_called()
        for value in (None, True, 900, "2"):
            with self.subTest(value=value), self.assertRaises(Invalid), patch.object(win, "powershell") as ps:
                win.write("mp-cfa", {"value": value, "stored": "unknown"})
            ps.assert_not_called()
        healthy = {"running_mode": "Normal", "real_time": True, "cloud_membership": 2, "behavior": True}
        for field, value in (("running_mode", "Passive"), ("real_time", False), ("behavior", False), ("cloud_membership", 0)):
            with self.subTest(field=field), self.assertRaises(Invalid):
                win.check_preference_provider("mp-network-protection", {**healthy, field: value})

    def test_evidence_deviation_accepts_only_the_exact_types_and_ranges_of_the_control(self):
        item, before, after = "mp-network-protection", {"value": 0, "stored": True}, {"value": 2, "stored": True}
        found = {"value": 0, "stored": True, "stored_value": 2}
        made = win.rollback_deviation(item, before, found, after)
        self.assertEqual(made, win.evidence_deviation(item, before, after, parse(canonical(made)), dict(found)))
        self.assertEqual(
            "the recorded effective value 0 is restored, but Windows holds a stored value 2 where the recorded prior "
            "state had a stored value (how Remove-MpPreference and Set-MpPreference treat the local store is "
            "UNVERIFIED); check the setting by hand before relying on its stored state. The stored value still holds "
            "the applied value 2: Defender may re-apply it later (UNVERIFIED). After a restart, run control-observe for "
            "the rollback phase again: it records whether the restored effective value still holds, with the "
            "stored-value deviation it then finds", made["statement"])
        self.assertTrue(win.stored_applied(item, found, after))
        for other in ({"value": 0, "stored": True, "stored_value": 1}, {"value": 0, "stored": True}, None,
                      {"value": 0, "stored": True, "stored_value": True}, {"value": 0, "stored": True, "stored_value": 2.0}):
            self.assertFalse(win.stored_applied(item, other, after), other)
        for name, bad in (("string", "2"), ("float", 2.0), ("boolean", True), ("list", [2]), ("out of range", 7),
                          ("over-long text", "2" * 5000), ("over-long integer", 10 ** 40), ("null", None),
                          ("the effective value", 0)):
            with self.subTest(name=name):
                odd = {"value": 0, "stored": True, "stored_value": bad}
                with self.assertRaisesRegex(Invalid, r"^deviation\.found\.stored_value must be one of the integers 0, 1, 2 "
                                            "and differ from value$"):
                    win.evidence_deviation(item, before, after, win.rollback_deviation(item, before, odd, after), odd)
        for name, edit, guard in (
                ("value", lambda d: d["found"].update(value=0.0), r"^deviation\.found\.value must be one of the integers 0, 1, 2$"),
                ("another value", lambda d: d["found"].update(value=1), "^deviation.found is no deviation: its value must "
                 "be the recorded prior effective value 0 and its stored state must differ from the recorded prior one$"),
                ("stored", lambda d: d["found"].update(stored=1), r"^deviation\.found\.stored must be true, or false"),
                ("not stored", lambda d: d["found"].update(stored=False),
                 r"^deviation\.found\.stored_value is not allowed where stored is false \(not configured\)$"),
                ("expected", lambda d: d.update(expected={"value": 0, "stored": 1}), r"^deviation\.expected must equal contract\.before$"),
                ("statement", lambda d: d.update(statement=d["statement"] + "."),
                 r"^deviation\.statement must be the statement rollback_deviation gives for these values$"),
                ("statement type", lambda d: d.update(statement=[d["statement"]]), r"^deviation\.statement must be")):
            with self.subTest(name=name):
                altered = parse(canonical(made))
                edit(altered)
                with self.assertRaisesRegex(Invalid, guard):
                    win.evidence_deviation(item, before, after, altered, dict(altered["found"]))
        with self.assertRaisesRegex(Invalid, r"^readback must equal deviation\.found$"):
            win.evidence_deviation(item, before, after, parse(canonical(made)), {**found, "stored": 1})
        for name, state, guard in (
                ("before", ({"value": 2, "stored": False}, after), r"^contract\.before\.value must be the default 0 where "
                 r"stored is false \(not configured\)$"),
                ("after", (before, {"value": 9, "stored": True}), r"^contract\.after\.value must be one of the integers 0, 1, 2$")):
            with self.subTest(name=name), self.assertRaisesRegex(Invalid, guard):
                win.evidence_deviation(item, *state, parse(canonical(made)), dict(found))
        unknown = {"value": 0, "stored": "unknown"}  # no documented local store: no stored value can be claimed
        for odd, guard in (({"value": 0, "stored": True}, r'^deviation\.found\.stored must be "unknown": this control has no '
                            "documented local store$"),
                           ({**unknown, "stored_value": 2}, r"^deviation\.found\.stored_value is not allowed: this control "
                            "has no documented local store$"),
                           (dict(unknown), r"^deviation\.found is no deviation")):
            with self.subTest(odd=odd), self.assertRaisesRegex(Invalid, guard):
                win.evidence_deviation("mp-pua", unknown, {"value": 2, "stored": "unknown"},
                                       {"expected": unknown, "found": odd, "statement": "restored"}, odd)

    def test_device_management_values_are_refused_and_an_unreadable_key_is_explicit(self):
        fake = FakeDefender({})
        fake.install(self)
        win.device_management("mp-cfa")
        win.device_management("llmnr-off")
        fake.mdm["EnableControlledFolderAccess"] = 2
        with self.assertRaisesRegex(Invalid, r"^Defender preference is owned by device management \(Policy Manager value "
                                    r"EnableControlledFolderAccess\)$"):
            win.device_management("mp-cfa")
        with patch.object(win, "reg_read", side_effect=PermissionError(5, "Access is denied")), \
                self.assertRaisesRegex(Invalid, "^device-management policy \\(Policy Manager\\) is readable only by administrators$"):
            win.device_management("mp-cfa")


@unittest.skipUnless(OPENSSH, "Windows OpenSSH required")
class PreferenceTransactionTest(TransactionHarness):
    """control.transaction for preference controls, with the real read, write and ownership checks over FakeDefender."""

    def setUp(self):
        super().setUp()
        self.observe.side_effect = lambda item: dict(PROVIDER)
        for name, value in REAL.items():
            patcher = patch.object(win, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def use(self, item, mode, effective, local=None):
        self.ITEM, self.cfg = item, self.config(items={item: mode})
        self.defender = FakeDefender({win.PREFERENCES[item].parameter: effective}, local)
        self.defender.install(self)

    def select(self, mode):
        self.cfg = self.config(items={self.ITEM: mode})

    def value(self):
        return self.defender.effective[win.PREFERENCES[self.ITEM].parameter]

    def last_event(self):
        return journal.inspect(self.root, include_events=True).events[-1]["evidence"]

    def test_apply_then_repeat_for_each_preference(self):
        for item, mode, prior, target in (("mp-cloud-level", "high", 0, 2), ("mp-network-protection", "audit", 0, 2),
                                          ("mp-pua", "audit", 0, 2), ("mp-cfa", "audit", 0, 2)):
            with self.subTest(item=item):
                self.use(item, mode, prior)
                path = self.plan(item + ".json")
                result = self.run_plan(path)
                self.assertEqual(("apply_configured", "defender-policy"), (result["status"], result["activation"]))
                self.assertEqual(target, self.value())
                self.assertEqual(1, len(self.defender.scripts))
                self.assertEqual("apply_configured", self.run_plan(path)["status"])
                self.assertEqual(1, len(self.defender.scripts))
        self.assertEqual(["apply_intent", "apply_configured"] * 4, self.actions())

    def test_rollback_restores_an_explicit_prior_value(self):
        for item, stored in (("mp-network-protection", True), ("mp-pua", "unknown")):
            with self.subTest(item=item):
                self.use(item, "audit", 0, {"EnableNetworkProtection": 0})
                path = self.plan(item + ".json")
                self.assertEqual("Set-MpPreference", parse(path.read_bytes())["rollback_operation"]["cmdlet"])
                self.run_plan(path)
                result = self.run_plan(path, "control-rollback")
                self.assertEqual(("rollback_configured", {"value": 0, "stored": stored}), (result["status"], result["readback"]))
                self.assertTrue(self.defender.scripts[-1][0].startswith("Set-MpPreference -"))
                self.assertEqual({"value": 0}, self.defender.scripts[-1][1])

    def test_rollback_restores_not_configured_with_remove_mppreference(self):
        self.use("mp-network-protection", "audit", 0)
        path = self.plan()
        doc = parse(path.read_bytes())
        self.assertEqual({"value": 0, "stored": False}, doc["contract"]["before"])
        self.assertEqual(("Remove-MpPreference", "EnableNetworkProtection"),
                         (doc["rollback_operation"]["cmdlet"], doc["rollback_operation"]["switch"]))
        self.run_plan(path)
        self.assertEqual({"EnableNetworkProtection": 2}, self.defender.local)
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", {"value": 0, "stored": False}), (result["status"], result["readback"]))
        self.assertEqual(("Remove-MpPreference -EnableNetworkProtection", {}), self.defender.scripts[-1])
        self.assertEqual({}, self.defender.local)

    def test_rollback_succeeds_after_the_machine_becomes_managed(self):
        self.use("mp-cfa", "audit", 0)
        path = self.plan()
        self.run_plan(path)
        self.machine["managed"] = True  # domain, MDM enrolment or an unrelated local policy value
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
        self.assertEqual(0, self.value())

    def test_rollback_of_a_setting_now_owned_by_policy_points_to_the_manual_steps(self):
        self.use("mp-network-protection", "audit", 0)
        path = self.plan()
        self.run_plan(path)
        gp = (win.DEFENDER_POLICY + "\\" + win.PREFERENCES[self.ITEM].policy_key, "EnableNetworkProtection")
        for owner, set_owner, clear in (
                (r"managed by policy: owned by Group Policy \(.*EnableNetworkProtection\)",
                 lambda: self.defender.gp.__setitem__(gp, 1), self.defender.gp.clear),
                (r"owned by device management \(Policy Manager value EnableNetworkProtection\)",
                 lambda: self.defender.mdm.__setitem__("EnableNetworkProtection", 1), self.defender.mdm.clear)):
            with self.subTest(owner=owner):
                set_owner()
                with self.assertRaisesRegex(Invalid, r"^the current setting is externally owned or unreadable \(Defender "
                                            r"preference is " + owner + r"\), " + re.escape(MANUAL) + "$"):
                    self.run_plan(path, "control-rollback")
                clear()
        self.assertEqual(1, len(self.defender.scripts))
        self.assertEqual(["apply_intent", "apply_configured"], self.actions())

    def test_a_write_the_provider_silently_ignores_is_journaled_as_a_readback_mismatch(self):
        self.use("mp-pua", "audit", 0)
        path = self.plan()
        self.defender.ignore = True  # e.g. tamper protection discarding the change
        with self.assertRaisesRegex(Invalid, "configured readback differs"):
            self.run_plan(path)
        self.assertEqual(["apply_intent", "apply_readback_mismatch"], self.actions())
        self.assertEqual({"value": 0, "stored": "unknown"}, self.last_event()["fields"]["observed"])
        self.assertEqual(["apply"], self.points)

    def test_block_is_refused_without_this_tools_audit_apply_in_the_ledger(self):
        self.use("mp-pua", "block", 2)  # audit is the Windows default, so the value alone proves nothing
        # Refused at planning: a block plan carries a would-block report, whose window starts at this tool's apply
        # of audit. (The order check at apply, on its own, is the test of the rolled-back audit apply below.)
        with self.assertRaisesRegex(Invalid, "^no would-block report can be built: its window starts at this tool's apply "
                                    r"of audit for mp-pua, and the control ledger does not exist yet\. Apply audit first "
                                    r"\(where that mode is already in place, its plan only confirms it\), then make this "
                                    "plan$"):
            self.plan("block-1.json")
        self.assertEqual(([], [], False, False), (self.defender.scripts, self.points, self.root.exists(),
                                                  (self.tmp / "block-1.json").exists()))
        self.select("audit")
        result = self.run_plan(self.plan("audit.json"))
        self.assertEqual(("already configured", "apply_confirmed"), (result["status"], result["recorded"]))
        self.assertEqual([], self.defender.scripts)
        self.select("block")
        block = self.plan("block-2.json")
        self.assertIn("order enforced at apply: this block plan applies only if the control ledger records an apply of "
                      "audit for this control by this tool, not since rolled back; planning reads the ledger only for a "
                      "plan that carries a would-block report, and apply checks the order again",
                      parse(block.read_bytes())["notice"])
        self.assertEqual("apply_configured", self.run_plan(block)["status"])
        self.assertEqual(1, self.value())

    def test_an_audit_apply_that_was_rolled_back_does_not_permit_the_stronger_mode(self):
        self.use("mp-cloud-level", "high", 0)
        high = self.plan("high.json")
        self.run_plan(high)
        self.run_plan(high, "control-rollback")
        self.defender.effective["CloudBlockLevel"] = 2  # raised again outside this tool
        self.select("high-plus")
        with self.assertRaisesRegex(Invalid, "^high-plus requires an apply of high for this control"):
            self.run_plan(self.plan("plus.json"))
        self.assertEqual(2, len(self.defender.scripts))

    PRODUCTION = "cd" * 32

    def go_production(self, mode):
        self.machine.update(target_id=self.PRODUCTION, virtual_model=False)
        self.cfg = self.config(environment="production", target=self.PRODUCTION, items={self.ITEM: mode})

    def evidence(self, guest):
        plan = parse(guest.read_bytes())
        seen = {"matches": True, "readback": {}, "provider": dict(PROVIDER), "boot": None}
        path = self.tmp / "evidence.json"
        path.write_bytes(canonical({
            "type": "wardbook-control-evidence-v1", "contract": plan["contract"], "outcome": "rollback-observed",
            "provider_before": dict(PROVIDER), "guest_transaction": plan["transaction"],
            "guest_plan_sha256": sha(guest.read_bytes()), "ledger_tip": "f" * 64,
            "observations": {"apply": dict(seen), "rollback": dict(seen)},
            "workloads_reviewed": True, "workload_report_sha256": "e" * 64}))
        self.ssh("-Y", "sign", "-f", self.key, "-n", "wardbook-control-evidence-v1", path)
        return path

    def test_production_confirm_only_plan_needs_no_evidence_and_records_apply_confirmed(self):
        self.use("mp-pua", "audit", 2)  # PUA is in audit by Windows default
        self.go_production("audit")
        path = self.plan("confirm.json")
        doc = parse(path.read_bytes())
        self.assertEqual((None, False), (doc["restore_proof_sha256"], doc["contract"]["before"] != doc["contract"]["after"]))
        self.assertTrue(doc["notice"][0].startswith("confirm-only:"))
        self.assertIn("this plan changes nothing, creates no restore point and records apply_confirmed", doc["notice"][0])
        result = self.run_plan(path)
        self.assertEqual(("already configured", "apply_confirmed"), (result["status"], result["recorded"]))
        self.assertEqual((["apply_confirmed"], [], []), (self.actions(), self.defender.scripts, self.points))
        with self.assertRaisesRegex(Invalid, "approval digest differs"):
            self.run_plan(path, approve="0" * 64)
        self.admin.windll.shell32.IsUserAnAdmin.return_value = 0
        with self.assertRaisesRegex(Invalid, "elevated administrator"):
            self.run_plan(path)

    def test_production_confirm_only_plan_refuses_when_the_state_differs_at_apply(self):
        self.use("mp-pua", "audit", 2)
        self.go_production("audit")
        path = self.plan("confirm.json")
        self.defender.effective["PUAProtection"] = 0
        with self.assertRaisesRegex(Invalid, "^pre-state changed: this confirm-only plan changes nothing and needs no "
                                    r"guest evidence, so it cannot make a change; create a new plan \(in production"):
            self.run_plan(path)
        self.assertEqual(([], [], []), (self.defender.scripts, self.points, self.actions()))
        doc = parse(path.read_bytes())  # the same contract re-signed as a change is no longer confirm-only
        doc["contract"]["before"] = {"value": 0, "stored": "unknown"}
        doc["rollback_operation"] = win.operation("mp-pua", doc["contract"]["before"])
        path.write_bytes(canonical(doc) + b"\n")
        with self.assertRaisesRegex(Invalid, "requires signed guest rollback"):
            self.run_plan(self.sign(path))
        self.assertEqual(([], []), (self.defender.scripts, self.actions()))

    def test_later_production_block_plan_still_requires_evidence(self):
        self.use("mp-pua", "audit", 2)
        self.run_plan(self.plan("guest-confirm.json"))  # on the disposable guest: the block plan's report starts here
        self.select("block")
        guest = self.plan("guest-block.json")
        evidence = self.evidence(guest)
        self.go_production("audit")
        # A production block plan needs the weaker mode in place for the audit days (14): confirmed 20 days ago.
        long_ago = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat(timespec="microseconds").replace("+00:00", "Z")
        with patch.object(control, "utc_now", return_value=long_ago):
            self.run_plan(self.plan("confirm.json"))
        self.go_production("block")
        with self.assertRaisesRegex(Invalid, "requires signed guest rollback"):
            self.plan("block-bare.json")
        self.assertFalse((self.tmp / "block-bare.json").exists())
        path = self.plan("block.json", evidence=evidence, guest_plan=guest)
        self.assertEqual(sha(evidence.read_bytes()), parse(path.read_bytes())["restore_proof_sha256"])
        args = SimpleNamespace(plan=path, approve=sha(path.read_bytes()), signers=self.signers,
                               command="control-apply", evidence=None, journal=self.journal)
        with self.assertRaisesRegex(Invalid, "requires signed guest rollback"):
            control.transaction(args, self.cfg)
        args.evidence, args.guest_plan = evidence, guest
        self.assertEqual("apply_configured", control.transaction(args, self.cfg)["status"])
        self.assertEqual(1, self.value())
        self.assertEqual(["apply_confirmed", "apply_confirmed", "apply_intent", "apply_configured"], self.actions())

    def assert_deviation(self, result, expected, found):
        self.assertEqual(("rollback_configured", found), (result["status"], result["readback"]))
        self.assertEqual((expected, found), (result["deviation"]["expected"], result["deviation"]["found"]))
        self.assertIn("is restored, but Windows holds", result["warning"])
        event = self.last_event()
        self.assertEqual(("rollback_configured", result["deviation"]), (event["action"], event["fields"]["deviation"]))

    def test_rollback_when_remove_mppreference_leaves_a_stored_zero(self):
        self.use("mp-network-protection", "audit", 0)
        path = self.plan()
        self.run_plan(path)
        self.defender.remove_leaves_zero = True
        result = self.run_plan(path, "control-rollback")
        self.assert_deviation(result, {"value": 0, "stored": False}, {"value": 0, "stored": True})
        self.assertIn("a stored value 0 where the recorded prior state had no stored value", result["warning"])
        self.assertNotIn("re-apply", result["warning"])  # the stored value equals the restored one
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
        self.assertEqual(2, len(self.defender.scripts))
        self.assertEqual(["apply_intent", "apply_configured", "rollback_intent", "rollback_configured"], self.actions())

    def test_rollback_when_set_mppreference_does_not_write_the_stored_value(self):
        self.use("mp-network-protection", "audit", 0, {"EnableNetworkProtection": 0})
        path = self.plan()
        self.run_plan(path)
        self.defender.set_skips_local = True
        result = self.run_plan(path, "control-rollback")
        self.assert_deviation(result, {"value": 0, "stored": True}, {"value": 0, "stored": True, "stored_value": 2})
        for words in ("The stored value still holds the applied value 2: Defender may re-apply it later (UNVERIFIED)",
                      "After a restart, run control-observe for the rollback phase again",
                      "it records whether the restored effective value still holds, with the stored-value deviation"):
            self.assertIn(words, result["warning"])
        self.assertEqual(result["warning"], self.last_event()["fields"]["deviation"]["statement"])
        self.assertIn("The stored value is 3, not the restored value: Defender may re-apply it later (UNVERIFIED)",
                      win.rollback_deviation(self.ITEM, {"value": 0, "stored": True},
                                             {"value": 0, "stored": True, "stored_value": 3}, {"value": 2, "stored": True})["statement"])
        with self.assertRaisesRegex(Invalid, "stored Defender preference differs"):
            win.read(self.ITEM)  # the strict read that a rollback does not use
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
        self.assertEqual(2, len(self.defender.scripts))

    def test_apply_keeps_the_strict_stored_value_check_and_its_half_applied_change_can_be_rolled_back(self):
        """Set-MpPreference changes the effective value but not the documented stored value: apply stops on its own
        strict read-back, journals it, and the rollback (judged by the effective value) still restores the setting."""
        for name, local, strict, seen, cmdlet, restored in (
                ("stored before", {"EnableNetworkProtection": 0}, "the stored Defender preference differs from its effective",
                 {"value": 2, "stored": True, "stored_value": 0}, "Set-MpPreference -EnableNetworkProtection $p.value",
                 {"value": 0, "stored": True}),
                ("not configured before", None, "Defender reports a non-default value with no stored preference",
                 {"value": 2, "stored": False}, "Remove-MpPreference -EnableNetworkProtection", {"value": 0, "stored": False})):
            with self.subTest(name=name):
                self.use("mp-network-protection", "audit", 0, local)
                unapplied = self.plan(name + "-unapplied.json")  # reviewed from the same state, never applied
                path = self.plan(name + ".json")
                self.defender.set_skips_local = True
                with self.assertRaisesRegex(Invalid, r"^configured readback differs \(" + strict + ".*the write may have "
                                            "taken effect; control-rollback with this plan restores the recorded "
                                            "effective value$"):
                    self.run_plan(path)
                self.assertEqual(["apply_intent", "apply_readback_mismatch"], self.actions()[-2:])
                journaled = self.last_event()["fields"]
                self.assertEqual(({"value": 2, "stored": True}, seen), (journaled["expected"], journaled["observed"]))
                self.assertTrue(journaled["reason"].startswith(strict) and len(journaled["reason"]) <= 300)
                self.assertEqual((2, 1), (self.value(), len(self.defender.scripts)))  # the effective value did change
                count = len(self.actions())
                with self.assertRaisesRegex(Invalid, "^" + strict):  # a retried apply stays strict and writes nothing
                    self.run_plan(path)
                self.assertEqual((1, count), (len(self.defender.scripts), len(self.actions())))
                # A plan with no apply intent is still refused, whatever the lenient read would show.
                with self.assertRaisesRegex(Invalid, "^no local privileged apply intent exists for this rollback"):
                    self.run_plan(unapplied, "control-rollback")
                self.assertEqual((1, count), (len(self.defender.scripts), len(self.actions())))
                result = self.run_plan(path, "control-rollback")
                self.assertEqual(("rollback_configured", restored), (result["status"], result["readback"]))
                self.assertNotIn("deviation", result)
                self.assertEqual((0, cmdlet), (self.value(), self.defender.scripts[-1][0]))
                self.assertEqual(["apply_intent", "apply_readback_mismatch", "rollback_intent", "rollback_configured"],
                                 self.actions()[-4:])
                events = [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]
                self.assertEqual((seen, restored), (events[-2]["fields"]["before"], events[-1]["fields"]["readback"]))
                self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
                self.assertEqual(2, len(self.defender.scripts))

    def test_rollback_of_a_half_applied_preference_still_refuses_a_value_nobody_recorded(self):
        self.use("mp-network-protection", "audit", 0, {"EnableNetworkProtection": 0})
        path = self.plan()
        self.defender.set_skips_local = True
        with self.assertRaisesRegex(Invalid, "^configured readback differs"):
            self.run_plan(path)
        self.defender.effective["EnableNetworkProtection"] = 1  # block, set by someone else since
        with self.assertRaisesRegex(Invalid, "^pre-state changed; automatic overwrite refused$"):
            self.run_plan(path, "control-rollback")
        self.defender.effective["EnableNetworkProtection"] = 2
        gp = (win.DEFENDER_POLICY + "\\" + win.PREFERENCES[self.ITEM].policy_key, "EnableNetworkProtection")
        self.defender.gp[gp] = 2  # ownership still refuses the lenient read
        with self.assertRaisesRegex(Invalid, "^the current setting is externally owned or unreadable .*Group Policy"):
            self.run_plan(path, "control-rollback")
        self.assertEqual((1, ["apply_intent", "apply_readback_mismatch"]), (len(self.defender.scripts), self.actions()))

    def test_rollback_of_the_audit_apply_invalidates_an_earlier_confirmation(self):
        self.use("mp-pua", "audit", 0)
        t0 = self.plan("t0.json")
        self.run_plan(t0)  # audit applied by this tool
        self.assertEqual("apply_confirmed", self.run_plan(self.plan("t1.json"))["recorded"])  # and confirmed
        self.select("block")
        early = self.plan("block-early.json")  # planned while the ledger holds the audit apply and its confirmation
        self.run_plan(t0, "control-rollback")
        self.assertEqual(0, self.value())
        self.defender.effective["PUAProtection"] = 2  # back to audit by other means
        # At apply: the block plan made before the rollback is refused by the order check, and nothing is written.
        with self.assertRaisesRegex(Invalid, "^block requires an apply of audit for this control recorded in the "
                                    "control ledger by this tool and not rolled back$"):
            self.run_plan(early)
        # At planning: a new block plan finds no apply of audit to start its would-block report from.
        with self.assertRaisesRegex(Invalid, "^no would-block report can be built: its window starts at this tool's apply "
                                    "of audit for mp-pua, and the control ledger records none that is not rolled back"):
            self.plan("block.json")
        self.assertEqual((2, False), (len(self.defender.scripts), (self.tmp / "block.json").exists()))
        self.select("audit")
        self.run_plan(self.plan("t2.json"))  # a confirmation after the rollback counts again
        self.select("block")
        self.assertEqual("apply_configured", self.run_plan(self.plan("block-2.json"))["status"])

    def test_confirm_only_receipt_is_exported_and_imported(self):
        self.use("mp-pua", "audit", 2)
        path = self.plan()
        self.run_plan(path)
        receipt = self.tmp / "receipt.json"
        with patch.object(control, "protected"):
            control.report(SimpleNamespace(command="control-export", output=receipt, plan=path,
                                           approve=sha(path.read_bytes()), signers=self.signers))
        doc = parse(receipt.read_bytes())
        self.assertEqual(["apply_confirmed"], [e["action"] for e in doc["entries"]])
        self.ssh("-Y", "sign", "-f", self.key, "-n", control.RECEIPT, receipt)
        audit = self.tmp / "audit"
        journal.init(audit)
        with patch.object(control, "protected"):
            self.assertEqual(1, control.ingest_receipt(SimpleNamespace(journal=audit, receipt=receipt,
                                                                       signers=self.signers))["accepted"])
        self.assertEqual(["apply_confirmed"], [r["evidence"]["action"] for r in journal.inspect(audit, include_events=True).events])

    def observe_phase(self, path, phase):
        return control.report(SimpleNamespace(command="control-observe", plan=path, approve=sha(path.read_bytes()),
                                              signers=self.signers, phase=phase))

    def observation_fields(self):
        return [r["evidence"]["fields"] for r in journal.inspect(self.root, include_events=True).events
                if r["evidence"]["action"].endswith("_observation")][-1]

    def test_a_rollback_observation_judges_the_effective_value_and_records_the_stored_value_deviation(self):
        for name, local, fault, found in (
                ("set skips the stored value", {"EnableNetworkProtection": 0}, "set_skips_local",
                 {"value": 0, "stored": True, "stored_value": 2}),
                ("remove leaves a stored zero", None, "remove_leaves_zero", {"value": 0, "stored": True})):
            with self.subTest(name=name):
                self.use("mp-network-protection", "audit", 0, local)
                path = self.plan(name + ".json")
                self.run_plan(path)
                applied = self.observe_phase(path, "apply")
                self.assertEqual((True, False), (applied["matches"], "deviation" in applied))
                setattr(self.defender, fault, True)
                rolled_back = self.run_plan(path, "control-rollback")
                made = self.last_event()
                self.assertEqual(("rollback_configured", STAMP[BOOT]), (made["action"], made["fields"]["boot"]))
                seen = self.observe_phase(path, "rollback")
                self.assertEqual((True, found, rolled_back["deviation"]), (seen["matches"], seen["readback"], seen["deviation"]))
                self.assertEqual(seen["deviation"], self.observation_fields()["deviation"])  # recorded in the ledger
                if "stored_value" in found:  # still the applied value: the observation records both boots
                    self.assertEqual((STAMP[BOOT], {"occurred": made["occurred"], "boot": STAMP[BOOT]}),
                                     (seen["boot"], seen["rollback"]))
                    self.assertEqual(seen["rollback"], self.observation_fields()["rollback"])
                else:  # any other deviation: recorded as before
                    self.assertEqual((None, False), (seen["boot"], "rollback" in seen))
                self.defender.effective["EnableNetworkProtection"] = 2  # Defender re-applied the stored value
                if fault == "remove_leaves_zero":
                    self.defender.local["EnableNetworkProtection"] = 2
                again = self.observe_phase(path, "rollback")
                self.assertEqual((False, False), (again["matches"], "deviation" in again))
                self.assertNotIn("deviation", self.observation_fields())

    def test_an_apply_observation_keeps_the_strict_read(self):
        self.use("mp-network-protection", "audit", 0, {"EnableNetworkProtection": 0})
        path = self.plan()
        self.run_plan(path)
        self.defender.local["EnableNetworkProtection"] = 0  # the stored value no longer follows the effective one
        with self.assertRaisesRegex(Invalid, "^the stored Defender preference differs from its effective value"):
            self.observe_phase(path, "apply")
        self.assertNotIn("apply_observation", self.actions())

    def proof(self, guest, name="candidate.json"):
        workloads = self.tmp / "workloads.txt"
        workloads.write_text("reviewed")
        candidate = self.tmp / name
        with patch.object(control, "protected"):
            control.report(SimpleNamespace(command="control-proof", output=candidate, plan=guest, signers=self.signers,
                                           approve=sha(guest.read_bytes()), workload_report=workloads))
        return parse(candidate.read_bytes())

    def guest_evidence_with_a_deviation(self, restart=True, stored=None):
        """On the guest: apply, observe, a rollback whose Set-MpPreference leaves the stored value, a restart, observe,
        proof; the owner then signs the candidate with workloads_reviewed true. Returns (guest plan, evidence document).
        stored: a stored value someone set after the rollback, other than the applied one."""
        self.use("mp-network-protection", "audit", 0, {"EnableNetworkProtection": 0})
        guest = self.plan("guest.json")
        self.run_plan(guest)
        self.observe_phase(guest, "apply")
        self.defender.set_skips_local = True
        self.run_plan(guest, "control-rollback")
        if stored is not None:
            self.defender.local["EnableNetworkProtection"] = stored
        if restart:
            self.defender.restart()
        self.observe_phase(guest, "rollback")
        doc = self.proof(guest)
        doc["workloads_reviewed"] = True
        self.defender.set_skips_local, self.defender.local = False, {"EnableNetworkProtection": 0}  # production state
        return guest, doc

    def signed_evidence(self, doc, name="evidence.json"):
        path = self.tmp / name
        # json.dumps for the values canonical() itself refuses (a float, an integer past 2**53)
        path.write_bytes(canonical(doc) if isinstance(doc, dict) else doc)
        Path(str(path) + ".sig").unlink(missing_ok=True)
        self.ssh("-Y", "sign", "-f", self.key, "-n", "wardbook-control-evidence-v1", path)
        return path

    def test_guest_evidence_with_a_rollback_deviation_is_shown_in_the_signed_notice_and_accepted(self):
        guest, doc = self.guest_evidence_with_a_deviation()
        deviation = doc["observations"]["rollback"]["deviation"]
        self.assertEqual({"value": 0, "stored": True, "stored_value": 2}, deviation["found"])
        self.assertEqual((STAMP[LATER_BOOT], STAMP[BOOT]), (doc["observations"]["rollback"]["boot"],
                                                           doc["observations"]["rollback"]["rollback"]["boot"]))
        self.assertEqual(  # exactly the line a valid deviation produced before its fields were validated
            "the recorded effective value 0 is restored, but Windows holds a stored value 2 where the recorded prior "
            "state had a stored value (how Remove-MpPreference and Set-MpPreference treat the local store is "
            "UNVERIFIED); check the setting by hand before relying on its stored state. The stored value still holds "
            "the applied value 2: Defender may re-apply it later (UNVERIFIED). After a restart, run control-observe for "
            "the rollback phase again: it records whether the restored effective value still holds, with the "
            "stored-value deviation it then finds", deviation["statement"])
        evidence = self.signed_evidence(doc)
        self.go_production("audit")
        path = self.plan("prod.json", evidence=evidence, guest_plan=guest)
        notice = parse(path.read_bytes())["notice"]
        self.assertEqual("guest evidence: the guest rollback observation matched by the effective value but recorded a "
                         "stored-value deviation: " + deviation["statement"] + ". A production rollback of this plan is "
                         "judged the same way and records such a deviation as a warning", notice[-1])
        args = SimpleNamespace(plan=path, approve=sha(path.read_bytes()), signers=self.signers,
                               command="control-apply", evidence=evidence, guest_plan=guest)
        hidden = parse(path.read_bytes())
        hidden["notice"].pop()  # the same plan without the deviation line, signed: apply refuses it
        unshown = self.tmp / "unshown.json"
        unshown.write_bytes(canonical(hidden) + b"\n")
        with self.assertRaisesRegex(Invalid, "^the signed plan's notice differs"):
            control.transaction(SimpleNamespace(**{**vars(args), "plan": self.sign(unshown),
                                                   "approve": sha(unshown.read_bytes())}), self.cfg)
        self.assertEqual("apply_configured", control.transaction(args, self.cfg)["status"])

    def test_guest_evidence_with_a_deviation_this_helper_does_not_produce_is_refused(self):
        guest, doc = self.guest_evidence_with_a_deviation()
        rollback = doc["observations"]["rollback"]
        self.go_production("audit")
        for name, edit in (
                ("statement", lambda o: o["rollback"]["deviation"].update(statement="restored; nothing to check")),
                ("found", lambda o: o["rollback"]["deviation"].update(found={"value": 0, "stored": True})),
                ("apply phase", lambda o: o["apply"].update(deviation=rollback["deviation"])),
                ("not a mapping", lambda o: o["rollback"].update(deviation="none"))):
            with self.subTest(name=name):
                altered = parse(canonical(doc))
                edit(altered["observations"])
                with self.assertRaisesRegex(Invalid, "^signed evidence records a deviation in its (rollback|apply) "
                                            "observation that this helper does not produce"):
                    self.plan(name + ".json", evidence=self.signed_evidence(altered, name + "-evidence.json"),
                              guest_plan=guest)
                self.assertFalse((self.tmp / (name + ".json")).exists())

    PRODUCES = "^signed evidence records a deviation in its rollback observation that this helper does not produce: "

    def test_guest_evidence_whose_deviation_fields_have_another_type_or_range_is_refused(self):
        """The stored_value documents are ones a check without types accepts: found, readback and statement agree."""
        guest, doc = self.guest_evidence_with_a_deviation()
        before, after = doc["contract"]["before"], doc["contract"]["after"]
        self.go_production("audit")

        def stored(value):
            def edit(o):
                found = {"value": 0, "stored": True, "stored_value": value}
                o.update(readback=dict(found), deviation=win.rollback_deviation(self.ITEM, before, found, after))
            return edit
        number = r"deviation\.found\.stored_value must be one of the integers 0, 1, 2 and differ from value$"
        for name, edit, guard in (
                ("string", stored("2"), self.PRODUCES + number),
                ("sentence", stored("2. Nothing else to check"), self.PRODUCES + number),
                ("float", stored(2.5), "^floating point is outside the v1 schema$"),
                ("boolean", stored(True), self.PRODUCES + number),
                ("list", stored([2]), self.PRODUCES + number),
                ("object", stored({"value": 2}), self.PRODUCES + number),
                ("null", stored(None), self.PRODUCES + number),
                ("out-of-range", stored(7), self.PRODUCES + number),
                ("negative", stored(-1), self.PRODUCES + number),
                ("over-long-text", stored("2" * 5000), self.PRODUCES + number),
                ("over-long-integer", stored(10 ** 40), self.PRODUCES + number),
                ("value-boolean", lambda o: o["deviation"]["found"].update(value=False),
                 self.PRODUCES + r"deviation\.found\.value must be one of the integers 0, 1, 2$"),
                ("stored-text", lambda o: o["deviation"]["found"].update(stored="yes"),
                 self.PRODUCES + r"deviation\.found\.stored must be true, or false for not configured$"),
                ("found-extra", lambda o: o["deviation"]["found"].update(note="checked"),
                 self.PRODUCES + r"deviation\.found must be an object holding value and stored, and at most "
                 "stored_value, and nothing else$"),
                ("expected-boolean", lambda o: o["deviation"].update(expected={"value": False, "stored": True}),
                 self.PRODUCES + r"deviation\.expected must equal contract\.before$"),
                ("readback-boolean", lambda o: o.update(readback={"value": False, "stored": True, "stored_value": 2}),
                 self.PRODUCES + r"readback must equal deviation\.found$"),
                ("deviation-extra", lambda o: o["deviation"].update(note="checked"),
                 self.PRODUCES + "deviation must be an object holding exactly expected, found and statement$")):
            with self.subTest(name=name):
                altered = parse(canonical(doc))
                edit(altered["observations"]["rollback"])
                signed = self.signed_evidence(json.dumps(altered).encode(), name + "-evidence.json")
                with self.assertRaisesRegex(Invalid, guard):
                    self.plan(name + ".json", evidence=signed, guest_plan=guest)
                self.assertFalse((self.tmp / (name + ".json")).exists())
        self.plan("prod.json", evidence=self.signed_evidence(doc), guest_plan=guest)  # unaltered: accepted

    RESTART = ("^the guest rollback observation cannot count as evidence: the stored value still holds the value the "
               r"apply wrote, which Defender may re-apply later \(UNVERIFIED\), and ")
    THEN = (r"run control-observe for the rollback phase again \(a second observation, after the restart\), then "
            "control-proof$")
    AGAIN = "restart the guest, " + THEN
    NO_BOOT = (r"the observation records no boot time \(it could not be read, or an earlier helper made the "
               r"observation\); if the guest has not restarted since the rollback, restart it; " + THEN)

    def test_a_stored_value_that_still_holds_the_applied_value_is_evidence_only_after_a_restart(self):
        self.use("mp-network-protection", "audit", 0, {"EnableNetworkProtection": 0})
        guest = self.plan("guest.json")
        self.run_plan(guest)
        self.observe_phase(guest, "apply")
        self.defender.set_skips_local = True
        self.run_plan(guest, "control-rollback")
        early = self.observe_phase(guest, "rollback")  # recorded, and it matches, but it is not evidence
        self.assertEqual((True, STAMP[BOOT], STAMP[BOOT]), (early["matches"], early["boot"], early["rollback"]["boot"]))
        for _ in range(2):  # a restart alone is not enough: the observation must follow it
            with self.assertRaisesRegex(Invalid, self.RESTART + "no restart followed the rollback before the observation "
                                        r"\(observed in the boot of 2000-.*; rolled back at 2\d{3}-.*Z\); "
                                        + self.AGAIN):
                self.proof(guest)
            self.assertFalse((self.tmp / "candidate.json").exists())
            self.defender.restart()
        self.observe_phase(guest, "rollback")
        doc = self.proof(guest)
        seen = doc["observations"]["rollback"]
        self.assertEqual((STAMP[LATER_BOOT], early["rollback"], early["deviation"]),
                         (seen["boot"], seen["rollback"], seen["deviation"]))
        doc["workloads_reviewed"] = True
        self.defender.set_skips_local, self.defender.local = False, {"EnableNetworkProtection": 0}  # production state
        self.go_production("audit")
        for name, edit, why in (
                ("same-boot", lambda o: o.update(boot=o["rollback"]["boot"]), "no restart followed the rollback"),
                # a boot time that moved (a clock correction) but lies before the rollback's ledger time is no restart
                ("before-rollback", lambda o: o.update(boot="2001-01-01T00:00:00.000000Z"), "no restart followed the rollback"),
                ("no-boot", lambda o: o.update(boot=None), self.NO_BOOT),
                ("boot-absent", lambda o: o.pop("boot"), self.NO_BOOT),
                ("no-rollback", lambda o: o.pop("rollback"), "the observation's field rollback does not hold exactly "
                 r"occurred and boot \(when the rollback was made\); " + self.THEN),
                ("rollback-extra", lambda o: o["rollback"].update(note="restarted"), "the observation's field rollback "
                 "does not hold exactly occurred and boot"),
                ("boot-text", lambda o: o.update(boot="after the restart"),
                 "the observation's field boot is not a UTC timestamp as the helper records it$"),
                ("boot-respelled", lambda o: o.update(boot="2999-01-01T08:00:00Z"),
                 "the observation's field boot is not a UTC timestamp as the helper records it$"),
                ("boot-number", lambda o: o.update(boot=29990101), "the observation's field boot is not a UTC timestamp"),
                ("rollback-boot-list", lambda o: o["rollback"].update(boot=[STAMP[BOOT]]),
                 r"the observation's field rollback\.boot is not a UTC timestamp as the helper records it$"),
                ("occurred-true", lambda o: o["rollback"].update(occurred=True),
                 r"the observation's field rollback\.occurred is not a UTC timestamp as the helper records it$")):
            with self.subTest(name=name):
                altered = parse(canonical(doc))
                edit(altered["observations"]["rollback"])
                with self.assertRaisesRegex(Invalid, self.RESTART + why):
                    self.plan(name + ".json", evidence=self.signed_evidence(altered, name + "-evidence.json"),
                              guest_plan=guest)
                self.assertFalse((self.tmp / (name + ".json")).exists())
        # The rollback's own boot time is context: without it (unreadable then, or an earlier helper's entry), or with
        # one that is not earlier, the observation's boot time against the rollback's ledger time still decides.
        for name, context in (("no-rollback-boot", None), ("later-rollback-boot", STAMP[LATER_BOOT])):
            with self.subTest(name=name):
                altered = parse(canonical(doc))
                altered["observations"]["rollback"]["rollback"].update(boot=context)
                self.plan(name + ".json", evidence=self.signed_evidence(altered, name + "-evidence.json"), guest_plan=guest)
        evidence = self.signed_evidence(doc)
        path = self.plan("prod.json", evidence=evidence, guest_plan=guest)
        self.assertIn(seen["deviation"]["statement"], parse(path.read_bytes())["notice"][-1])
        early_only = parse(canonical(doc))  # the observation from before the restart, signed: apply refuses it too
        early_only["observations"]["rollback"].update(boot=STAMP[BOOT])
        args = SimpleNamespace(plan=path, approve=sha(path.read_bytes()), signers=self.signers, command="control-apply",
                               evidence=self.signed_evidence(early_only, "early-evidence.json"), guest_plan=guest)
        with self.assertRaisesRegex(Invalid, self.RESTART + "no restart followed the rollback"):
            control.transaction(args, self.cfg)
        self.assertEqual(2, len(self.defender.scripts))  # the guest's two writes: nothing written in production
        args.evidence = evidence
        self.assertEqual("apply_configured", control.transaction(args, self.cfg)["status"])

    def test_a_stored_value_other_than_the_applied_one_is_evidence_without_a_restart(self):
        guest, doc = self.guest_evidence_with_a_deviation(restart=False, stored=1)  # neither prior (0) nor applied (2)
        seen = doc["observations"]["rollback"]
        self.assertEqual(({"value": 0, "stored": True, "stored_value": 1}, None, False),
                         (seen["readback"], seen["boot"], "rollback" in seen))
        self.assertIn("The stored value is 1, not the restored value", seen["deviation"]["statement"])
        self.go_production("audit")
        path = self.plan("prod.json", evidence=self.signed_evidence(doc), guest_plan=guest)
        self.assertEqual("guest evidence: the guest rollback observation matched by the effective value but recorded a "
                         "stored-value deviation: " + seen["deviation"]["statement"] + ". A production rollback of this "
                         "plan is judged the same way and records such a deviation as a warning",
                         parse(path.read_bytes())["notice"][-1])

    def test_a_stored_zero_left_by_remove_mppreference_is_evidence_without_a_restart(self):
        self.use("mp-network-protection", "audit", 0)
        guest = self.plan("guest.json")
        self.run_plan(guest)
        self.observe_phase(guest, "apply")
        self.defender.remove_leaves_zero = True
        self.run_plan(guest, "control-rollback")
        self.observe_phase(guest, "rollback")
        doc = self.proof(guest)
        seen = doc["observations"]["rollback"]
        self.assertEqual(({"value": 0, "stored": True}, None, False), (seen["readback"], seen["boot"], "rollback" in seen))
        doc["workloads_reviewed"] = True
        self.defender.remove_leaves_zero, self.defender.local = False, {}  # production state
        self.go_production("audit")
        path = self.plan("prod.json", evidence=self.signed_evidence(doc), guest_plan=guest)
        self.assertIn("stored-value deviation: " + seen["deviation"]["statement"] + ". A production rollback",
                      parse(path.read_bytes())["notice"][-1])

    def test_only_a_rollback_of_a_readable_stored_value_reads_the_boot_time_and_an_apply_never_does(self):
        unread = AssertionError("boot time read")
        self.use("mp-pua", "audit", 0)  # no documented local store: nothing to compare, no boot read
        path = self.plan("pua.json")
        with patch.object(control, "boot_time", side_effect=unread):
            self.run_plan(path)
            result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", False, False),
                         (result["status"], "boot_warning" in result, "boot" in self.last_event()["fields"]))
        self.use("mp-network-protection", "audit", 0, {"EnableNetworkProtection": 0})
        path = self.plan("np.json")
        with patch.object(control, "boot_time", side_effect=unread):  # an apply cannot fail on it, before or after its write
            self.assertEqual("apply_configured", self.run_plan(path)["status"])
            self.assertEqual((True, None), tuple(self.observe_phase(path, "apply")[k] for k in ("matches", "boot")))
        result = self.run_plan(path, "control-rollback")
        self.assertEqual((STAMP[BOOT], False), (self.last_event()["fields"]["boot"], "boot_warning" in result))

    def test_an_unreadable_boot_time_never_fails_a_rollback_and_the_ledger_time_rule_decides(self):
        for index, fault in enumerate((None, OSError("powershell.exe not found"),
                                       subprocess.TimeoutExpired("powershell.exe", 180))):
            with self.subTest(fault=fault):
                self.use("mp-network-protection", "audit", 0, {"EnableNetworkProtection": 0})
                guest = self.plan(f"guest-{index}.json")
                self.run_plan(guest)
                self.observe_phase(guest, "apply")
                self.defender.set_skips_local = True
                self.defender.boot = fault
                result = self.run_plan(guest, "control-rollback")  # nothing raised after the write
                made = self.last_event()
                self.assertEqual(("rollback_configured", "rollback_configured", None, 0, 2),
                                 (result["status"], made["action"], made["fields"]["boot"], self.value(),
                                  len(self.defender.scripts)))
                self.assertRegex(result["boot_warning"], r"^the Windows boot time could not be read at this rollback "
                                 r"\(\w+: .+\); the rollback is complete and recorded\. The boot time is context only: a "
                                 "rollback observation that finds the applied value still stored counts as guest evidence "
                                 "after a full start of Windows that followed this entry's ledger time "
                                 r"\(Restart, not Shut down\)$")
                self.assertEqual((result["boot_warning"], result["deviation"]),
                                 (made["fields"]["boot_warning"], made["fields"]["deviation"]))
                self.assertEqual("rollback_configured", self.run_plan(guest, "control-rollback")["status"])
                self.assertEqual("rollback_configured", self.actions()[-1])
        self.defender.boot = BOOT  # readable again, still the boot the rollback ran in
        early = self.observe_phase(guest, "rollback")
        self.assertEqual((True, STAMP[BOOT], None), (early["matches"], early["boot"], early["rollback"]["boot"]))
        with self.assertRaisesRegex(Invalid, self.RESTART + "no restart followed the rollback before the observation"):
            self.proof(guest)
        self.defender.restart()
        self.observe_phase(guest, "rollback")
        doc = self.proof(guest)  # a boot later than the rollback's ledger time: accepted with no rollback boot time
        seen = doc["observations"]["rollback"]
        self.assertEqual((STAMP[LATER_BOOT], {"occurred": made["occurred"], "boot": None}), (seen["boot"], seen["rollback"]))
        doc["workloads_reviewed"] = True
        self.defender.set_skips_local, self.defender.local = False, {"EnableNetworkProtection": 0}  # production state
        self.go_production("audit")
        path = self.plan("prod.json", evidence=self.signed_evidence(doc), guest_plan=guest)
        self.assertIn(seen["deviation"]["statement"], parse(path.read_bytes())["notice"][-1])

    def test_a_boot_time_unreadable_at_the_observation_is_recorded_and_is_not_evidence(self):
        self.use("mp-network-protection", "audit", 0, {"EnableNetworkProtection": 0})
        guest = self.plan("guest.json")
        self.run_plan(guest)
        self.observe_phase(guest, "apply")
        self.defender.set_skips_local = True
        self.run_plan(guest, "control-rollback")
        self.defender.boot = subprocess.TimeoutExpired("powershell.exe", 180)  # restarted, but the read fails
        seen = self.observe_phase(guest, "rollback")
        self.assertEqual((True, None, STAMP[BOOT], {"value": 0, "stored": True, "stored_value": 2}),
                         (seen["matches"], seen["boot"], seen["rollback"]["boot"], seen["readback"]))
        # What is missing is named, the start events and the boot time that one read gives, with that read's own reason;
        # "could not be read" is said once, by the reason, where the read failed with those words.
        self.assertRegex(seen["boot_warning"], r"^this observation holds neither the System log's start events nor the "
                         r"boot time, which one read gives \(TimeoutExpired: .+\); the observation is recorded, but it "
                         "cannot count as guest evidence while the stored value still holds the applied value: run "
                         "control-observe for the rollback phase again$")
        self.assertNotIn("could not be read", seen["boot_warning"])
        self.assertEqual((seen["boot_warning"], seen["deviation"]),
                         tuple(self.observation_fields()[k] for k in ("boot_warning", "deviation")))
        with self.assertRaisesRegex(Invalid, self.RESTART + self.NO_BOOT):
            self.proof(guest)
        self.assertFalse((self.tmp / "candidate.json").exists())
        self.defender.restart()
        self.assertNotIn("boot_warning", self.observe_phase(guest, "rollback"))
        self.assertEqual(STAMP[LATER_BOOT], self.proof(guest)["observations"]["rollback"]["boot"])

    NO_START = r"no full start of Windows is established after the ledger time 2\d{3}-\S+Z: "
    START_EVENT = r"operating-system start event \(Microsoft-Windows-Kernel-General, event 12\)"
    TYPE_EVENT = r"boot type event \(Microsoft-Windows-Kernel-Boot, event 27\)"
    MOVED = (r"; the boot time Windows reports \(2999-01-01T08:00:00\.000000Z\) is later, but it is no start: a pause "
             r"moves it \(measured\), and a sleep or a clock correction may \(not observed\)\. If Windows did restart, its "
             r"clock was behind at that start \(a dead clock battery, or a hardware clock kept in UTC\), and another "
             "restart does not help until the clock is right")
    NO_EVENT = "; it was cleared or has rolled over, or is not readable by this account"
    # The boot type event's own reason: the start event is later than the entry, so nothing is said of a pause or a clock.
    UNTYPED = (r"; the newest operating-system start event is later \(2999-01-01T08:00:00\.000000Z\), but the System log "
               "holds no boot type event from that start, so it is not known to be a full start")
    FULL_RESTART = r"; restart the guest \(Restart, not Shut down\), " + THEN
    STARTED = {"started": STAMP[BOOT], "typed": STAMP[BOOT], "boot_type": 0}  # the start the rollback ran in
    RESTARTED = {"started": STAMP[LATER_BOOT], "typed": STAMP[LATER_BOOT], "boot_type": 0}

    def rolled_back_with_the_applied_value_still_stored(self):
        self.use("mp-network-protection", "audit", 0, {"EnableNetworkProtection": 0})
        guest = self.plan("guest.json")
        self.run_plan(guest)
        self.observe_phase(guest, "apply")
        self.defender.set_skips_local = True
        self.run_plan(guest, "control-rollback")
        return guest

    def not_evidence(self, guest, why):
        with self.assertRaisesRegex(Invalid, self.RESTART + why):
            self.proof(guest)
        self.assertFalse((self.tmp / "candidate.json").exists())

    def test_a_boot_time_that_moved_without_a_start_event_is_not_the_restart_the_evidence_needs(self):
        """A paused guest that resumes: LastBootUpTime then reads later than the rollback, 309 s and 31,940 s later as
        measured, with the same Windows still running. Its System log holds no new start, so the observation is
        recorded and is not evidence. (A sleep or a clock correction is assumed to do the same; neither is observed.)"""
        guest = self.rolled_back_with_the_applied_value_still_stored()
        self.defender.boot = LATER_BOOT
        seen = self.observe_phase(guest, "rollback")
        self.not_evidence(guest, self.NO_START + "the newest " + self.START_EVENT + r" in the System log is from "
                          r"2000-01-01T08:00:00\.000000Z" + self.MOVED + self.FULL_RESTART)
        self.assertEqual((True, STAMP[LATER_BOOT], self.STARTED), (seen["matches"], seen["boot"], seen["start"]))
        self.assertEqual(self.STARTED, self.observation_fields()["start"])
        self.defender.restart()
        self.observe_phase(guest, "rollback")
        proved = self.proof(guest)["observations"]["rollback"]
        self.assertEqual((STAMP[LATER_BOOT], self.RESTARTED), (proved["boot"], proved["start"]))

    def test_what_the_system_log_holds_at_the_observation_decides_and_a_missing_event_is_no_restart(self):
        guest = self.rolled_back_with_the_applied_value_still_stored()
        log = "the System log holds no {}" + self.NO_EVENT + self.FULL_RESTART
        for name, state, why in (
                ("a start event older than the rollback", {"started": BOOT}, "the newest " + self.START_EVENT
                 + r" in the System log is from 2000-\S+Z" + self.MOVED + self.FULL_RESTART),
                ("a boot type event older than the rollback", {"typed": BOOT}, "the newest " + self.TYPE_EVENT
                 + r" in the System log is from 2000-\S+Z" + self.UNTYPED + self.FULL_RESTART),
                ("no start event: the log was cleared", {"started": None}, log.format(self.START_EVENT)),
                ("no boot type event", {"typed": None, "boot_type": None}, log.format(self.TYPE_EVENT)),
                ("a start after Shut down with Fast Startup", {"boot_type": 1}, r"Windows last started with boot type 1, "
                 r"not 0 \(a full start\); after Shut down with Fast Startup, or a wake from hibernation, what ran "
                 "before keeps running" + self.FULL_RESTART)):
            with self.subTest(name=name):
                self.defender.restart()
                for field, value in state.items():
                    setattr(self.defender, field, value)
                seen = self.observe_phase(guest, "rollback")  # recorded as read, and it matches
                self.assertEqual((True, STAMP[LATER_BOOT], False), (seen["matches"], seen["boot"], "boot_warning" in seen))
                self.not_evidence(guest, self.NO_START + why)
        # Start events that read later than the rollback while the boot time does not: the clock was set back between
        # that start and the rollback, and nothing restarted. The boot time refuses, as before.
        self.defender.restart()
        self.defender.boot = BOOT
        self.assertEqual(self.RESTARTED, self.observe_phase(guest, "rollback")["start"])
        self.not_evidence(guest, r"no restart followed the rollback before the observation \(observed in the boot of 2000-")
        self.defender.restart()
        self.observe_phase(guest, "rollback")
        self.assertEqual(self.RESTARTED, self.proof(guest)["observations"]["rollback"]["start"])

    def test_guest_evidence_whose_start_records_show_no_full_start_after_the_rollback_is_refused(self):
        guest, doc = self.guest_evidence_with_a_deviation()
        self.assertEqual(self.RESTARTED, doc["observations"]["rollback"]["start"])
        self.go_production("audit")
        form = r"the observation does not record how Windows last started \(an earlier helper made it\)" + self.FULL_RESTART
        kind = r"the observation's field start\.boot_type is not a boot type as the helper records it" + self.FULL_RESTART
        for name, edit, why in (
                ("paused", lambda o: o["start"].update(started=STAMP[BOOT], typed=STAMP[BOOT]), self.NO_START + "the newest "
                 + self.START_EVENT + r" in the System log is from 2000-\S+Z" + self.MOVED + self.FULL_RESTART),
                ("start-event-older", lambda o: o["start"].update(started=o["rollback"]["occurred"]), self.NO_START
                 + "the newest " + self.START_EVENT + r" in the System log is from 2\d{3}-\S+Z; the boot time"),
                ("type-event-older", lambda o: o["start"].update(typed=STAMP[BOOT]), self.NO_START + "the newest "
                 + self.TYPE_EVENT + r" in the System log is from 2000-\S+Z" + self.UNTYPED + self.FULL_RESTART),
                ("log-cleared", lambda o: o["start"].update(started=None), self.NO_START + "the System log holds no "
                 + self.START_EVENT + self.NO_EVENT + self.FULL_RESTART),
                ("no-type-event", lambda o: o["start"].update(typed=None, boot_type=None), self.NO_START
                 + "the System log holds no " + self.TYPE_EVENT + self.NO_EVENT + self.FULL_RESTART),
                ("unknown-type", lambda o: o["start"].update(boot_type=7), self.NO_START + r"Windows last started with "
                 r"boot type 7, not 0 \(a full start\); this value is unknown to wardbook" + self.FULL_RESTART),
                ("fast-startup", lambda o: o["start"].update(boot_type=1), self.NO_START
                 + r"Windows last started with boot type 1, not 0 \(a full start\)"),
                ("hibernation", lambda o: o["start"].update(boot_type=2), self.NO_START
                 + r"Windows last started with boot type 2, not 0 \(a full start\)"),
                ("earlier-helper", lambda o: o.pop("start"), form),
                ("start-null", lambda o: o.update(start=None), form),
                ("start-text", lambda o: o.update(start="restarted"), form),
                ("start-extra", lambda o: o["start"].update(note="restarted"), form),
                ("start-short", lambda o: o["start"].pop("typed"), form),
                ("started-respelled", lambda o: o["start"].update(started="2999-01-01T08:00:00Z"), r"the observation's "
                 r"field start\.started is not a UTC timestamp as the helper records it" + self.FULL_RESTART),
                ("typed-number", lambda o: o["start"].update(typed=29990101), r"the observation's field start\.typed is "
                 "not a UTC timestamp as the helper records it" + self.FULL_RESTART),
                ("type-text", lambda o: o["start"].update(boot_type="0"), kind),
                ("type-false", lambda o: o["start"].update(boot_type=False), kind),
                ("type-negative", lambda o: o["start"].update(boot_type=-1), kind),
                ("type-without-event", lambda o: o["start"].update(typed=None), kind)):
            with self.subTest(name=name):
                altered = parse(canonical(doc))
                edit(altered["observations"]["rollback"])
                with self.assertRaisesRegex(Invalid, self.RESTART + why):
                    self.plan(name + ".json", evidence=self.signed_evidence(altered, name + "-evidence.json"),
                              guest_plan=guest)
                self.assertFalse((self.tmp / (name + ".json")).exists())
        self.plan("prod.json", evidence=self.signed_evidence(doc), guest_plan=guest)  # unaltered: accepted

    def test_only_an_observation_that_needs_a_restart_reads_the_start_records(self):
        unread = AssertionError("start records read")
        self.use("mp-network-protection", "audit", 0, {"EnableNetworkProtection": 0})
        path = self.plan("np.json")
        with patch.object(win, "os_start", side_effect=unread):  # no apply, apply observation or rollback reads them
            self.run_plan(path)
            self.assertNotIn("start", self.observe_phase(path, "apply"))
            self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
            made = self.last_event()["fields"]  # the rollback entry: the boot time alone, as context
            self.assertEqual((STAMP[BOOT], False), (made["boot"], "start" in made))
            seen = self.observe_phase(path, "rollback")  # restored exactly: no deviation, so no restart is asked for
        self.assertEqual((True, None, False), (seen["matches"], seen["boot"], "start" in seen))

    def test_a_tampered_notice_is_refused(self):
        self.use("mp-cfa", "audit", 0)
        path = self.plan()
        for name, edit in (("changed", lambda n: n.__setitem__(0, n[0].replace("tamper protection is on", "tamper protection is off"))),
                           ("dropped", lambda n: n.pop()), ("added", lambda n: n.append("confirm-only: nothing"))):
            with self.subTest(name=name):
                doc = parse(path.read_bytes())
                edit(doc["notice"])
                altered = self.tmp / (name + ".json")
                altered.write_bytes(canonical(doc) + b"\n")
                with self.assertRaisesRegex(Invalid, "^the signed plan's notice differs"):
                    self.run_plan(self.sign(altered))
        self.assertEqual(([], [], False), (self.defender.scripts, self.points, self.root.exists()))
        self.assertEqual("apply_configured", self.run_plan(path)["status"])


if __name__ == "__main__":
    unittest.main()
