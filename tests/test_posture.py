"""Tests for wardbook.posture. No machine query is made: Windows providers and Linux sysfs reads are replaced."""
import errno
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from wardbook import config, journal, posture
from wardbook.__main__ import cli, run
from wardbook.codec import Invalid

BASE = Path(__file__).resolve().parents[1]
CONF = BASE / "wardbook.toml"


def toml_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return f'"{value}"' if isinstance(value, str) else str(value)


def write_config(directory, profile, settings, jobs=False):
    text = CONF.read_text(encoding="utf-8").replace('profile = "fixture"', f'profile = "{profile}"', 1)
    if settings is not None:
        text += "\n[posture]\n" + "".join(f"{k} = {toml_value(v)}\n" for k, v in settings.items())
    if jobs:
        text += "\n[jobs.native-posture]\nkind = \"posture\"\ninterval_seconds = 86400\ntimeout_seconds = 300\n"
    path = Path(directory) / "wardbook-test.toml"
    path.write_text(text, encoding="utf-8")
    return config.load(path)


class WindowsProvider:
    """Stands in for windows_controls.powershell. A failing group is selected by a substring of its query."""

    def __init__(self, values, failing=None):
        self.values = values
        self.failing = failing or {}
        self.calls = []

    def __call__(self, script, params=None):
        self.calls.append(script)
        for needle, outcome in self.failing.items():
            if needle in script.split("\n", 1)[0]:
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome
        keys = re.findall(r"\$result\['(\w+)'\]", script)
        return {k: self.values[k] for k in keys if k in self.values}


class PostureBase(unittest.TestCase):
    PLATFORM = "Windows"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.root = self.tmp / "journal"
        journal.init(self.root)
        patcher = patch.object(posture.platform, "system", return_value=self.PLATFORM)
        patcher.start()
        self.addCleanup(patcher.stop)

    def events(self):
        return [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]

    def by_setting(self, run_id):
        return {e["fields"]["setting"]: e for e in self.events()
                if e["source"] == "posture" and e["record"] == run_id and "setting" in e["fields"]}

    def segments(self):
        return len(list(self.root.glob("*.seg")))

    def provider(self, values, failing=None):
        provider = WindowsProvider(values, failing)
        patcher = patch.object(posture, "powershell", provider)
        patcher.start()
        self.addCleanup(patcher.stop)
        return provider


class ValidateTest(unittest.TestCase):
    def test_accepts_typed_values_for_each_profile(self):
        self.assertEqual({}, posture.validate({}, "windows"))
        posture.validate({"defender_realtime": True, "defender_mode": "Normal", "vbs_status": 2}, "windows")
        posture.validate({"aslr": 2, "apparmor_enabled": True, "root_dm_luks2": False}, "linux")

    def test_comparison_types_are_strict(self):
        for desired in ({"defender_realtime": 1}, {"vbs_status": True}, {"vbs_status": "2"}, {"defender_mode": 1}):
            with self.assertRaises(Invalid, msg=desired):
                posture.validate(desired, "windows")

    def test_rejects_unknown_foreign_and_out_of_range_settings(self):
        cases = [("windows", {"aslr": 2}), ("linux", {"defender_realtime": True}), ("windows", {"nope": True}),
                 ("windows", {"vbs_status": 70000}), ("windows", {"vbs_status": -1}),
                 ("windows", {"defender_mode": "Normal;calc"}), ("windows", {"defender_mode": ""}),
                 ("windows", {"defender_mode": "x" * 65}), ("fixture", {"aslr": 2}), ("macos", {"aslr": 2})]
        for profile, desired in cases:
            with self.assertRaises(Invalid, msg=(profile, desired)):
                posture.validate(desired, profile)

    def test_rejects_non_table(self):
        for desired in ([], "aslr", None, 3):
            with self.assertRaises(Invalid):
                posture.validate(desired, "linux")

    def test_boundary_integers_are_allowed(self):
        posture.validate({"vbs_status": 0}, "windows")
        posture.validate({"vbs_status": 65535}, "windows")

    def test_signed_configuration_enforces_the_same_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(Invalid):
                write_config(tmp, "fixture", {"aslr": 2})
            with self.assertRaises(Invalid):
                write_config(tmp, "linux", {"defender_realtime": True})
            with self.assertRaisesRegex(Invalid, "posture jobs require"):
                write_config(tmp, "windows", None, jobs=True)
            cfg = write_config(tmp, "windows", {"defender_realtime": True}, jobs=True)
            self.assertEqual({"defender_realtime": True}, cfg.posture)
            self.assertEqual("posture", cfg.jobs["native-posture"]["kind"])


class WindowsPostureTest(PostureBase):
    def cfg(self, **settings):
        return write_config(self.tmp, "windows", settings)

    def test_only_groups_for_selected_settings_are_queried(self):
        provider = self.provider({"tpm_ready": True})
        self.assertEqual({"tpm_ready": True}, posture.sample("windows", ["tpm_ready"]))
        self.assertEqual(1, len(provider.calls))
        self.assertIn("Get-Tpm", provider.calls[0])
        self.assertNotIn("Get-MpComputerStatus", provider.calls[0])

    def test_non_readable_provider_is_unknown_not_false_and_leaves_a_degraded_gap(self):
        for failure in (Invalid("access denied"), OSError("no powershell"),
                        subprocess.TimeoutExpired("powershell", 180)):
            with self.subTest(type(failure).__name__):
                root = self.tmp / f"j-{type(failure).__name__}"
                journal.init(root)
                self.provider({"defender_realtime": True, "tpm_ready": True}, {"Get-MpComputerStatus": failure})
                result = posture.check(root, self.cfg(defender_realtime=True, tpm_ready=True), "run-1")
                self.assertEqual((1, 0, 1), (result["matched"], result["drift"], result["unknown"]))
                events = {e["fields"].get("setting") or e["action"]: e
                          for e in (r["evidence"] for r in journal.inspect(root, include_events=True).events)}
                self.assertEqual("unknown", events["defender_realtime"]["action"])
                self.assertIsNone(events["defender_realtime"]["fields"]["observed"])
                self.assertEqual("matched", events["tpm_ready"]["action"])
                gap = events["provider_unavailable"]
                self.assertEqual(("health", "degraded", 1), (gap["class"], gap["fields"]["state"], gap["fields"]["unknown"]))
                self.assertEqual(gap["fields"]["interval_start"], gap["fields"]["interval_end"])
                self.assertEqual("posture_completed", events["posture_completed"]["action"])

    def test_unreadable_provider_shows_in_the_gaps_view(self):
        self.provider({}, {"Get-Tpm": Invalid("denied")})
        posture.check(self.root, self.cfg(tpm_ready=True), "run-gap")
        gaps = run(cli().parse_args(["query", str(self.root), "gaps"]))
        self.assertEqual(["provider_unavailable"], [r["evidence"]["action"] for r in gaps["records"]])

    def test_complete_observation_has_no_gap(self):
        self.provider({"tpm_ready": True})
        result = posture.check(self.root, self.cfg(tpm_ready=True), "run-complete")
        self.assertEqual(0, result["unknown"])
        self.assertNotIn("provider_unavailable", [e["action"] for e in self.events()])

    def test_empty_or_malformed_provider_answers_are_unknown(self):
        answers = [None, [], "text", {}, {"tpm_ready": 1}, {"tpm_ready": "True"}, {"vbs_status": True}, {"vbs_status": "2"}]
        for answer in answers:
            with self.subTest(answer=answer):
                self.provider({}, {"Get-Tpm": answer, "Get-CimInstance": answer})
                self.assertEqual({"tpm_ready": None, "vbs_status": None},
                                 posture.sample("windows", ["tpm_ready", "vbs_status"]))

    def test_a_real_false_setting_is_drift_and_never_unknown(self):
        self.provider({"defender_realtime": False, "tpm_ready": False})
        cfg = self.cfg(defender_realtime=True, tpm_ready=False)
        result = posture.check(self.root, cfg, "run-false")
        self.assertEqual((1, 1, 0), (result["matched"], result["drift"], result["unknown"]))
        found = self.by_setting("run-false")
        self.assertEqual(("drift", False, True), (found["defender_realtime"]["action"],
                                                  found["defender_realtime"]["fields"]["observed"],
                                                  found["defender_realtime"]["fields"]["expected"]))
        self.assertEqual("matched", found["tpm_ready"]["action"])
        self.assertNotIn("provider_unavailable", [e["action"] for e in self.events()])

    def test_drifted_baseline_counts_each_outcome_and_comparison_is_exact(self):
        self.provider({"defender_realtime": True, "defender_mode": "Passive", "vbs_status": 1,
                       "defender_cloud_block_level": 2})
        cfg = self.cfg(defender_realtime=True, defender_mode="passive", vbs_status=2, defender_cloud_block_level=2)
        result = posture.check(self.root, cfg, "run-drift")
        self.assertEqual((2, 2, 0), (result["matched"], result["drift"], result["unknown"]))
        found = self.by_setting("run-drift")
        self.assertEqual("drift", found["defender_mode"]["action"])  # case-sensitive
        self.assertEqual("drift", found["vbs_status"]["action"])
        self.assertEqual("matched", found["defender_cloud_block_level"]["action"])
        queried = run(cli().parse_args(["query", str(self.root), "posture"]))
        self.assertEqual(4 + 1, queried["count"])  # four settings and the summary
        self.assertTrue(all(r["evidence"]["config"] == cfg.revision for r in queried["records"]))

    def test_repeated_run_id_is_a_completed_no_op_even_if_the_machine_changed(self):
        provider = self.provider({"tpm_ready": True})
        cfg = self.cfg(tpm_ready=True)
        first = posture.check(self.root, cfg, "run-same")
        before = (self.segments(), journal.inspect(self.root).digest)
        provider.values["tpm_ready"] = False
        second = posture.check(self.root, cfg, "run-same")
        self.assertTrue(second["already_completed"])
        self.assertNotIn("matched", second)
        self.assertEqual(first["digest"], second["digest"])
        self.assertEqual(before, (self.segments(), journal.inspect(self.root).digest))
        self.assertEqual("matched", self.by_setting("run-same")["tpm_ready"]["action"])

    def test_fresh_run_id_records_a_new_observation_and_keeps_the_old(self):
        provider = self.provider({"tpm_ready": True})
        cfg = self.cfg(tpm_ready=True)
        posture.check(self.root, cfg, "run-a")
        provider.values["tpm_ready"] = False
        result = posture.check(self.root, cfg, "run-b")
        self.assertEqual(2, result["accepted"])
        self.assertEqual("matched", self.by_setting("run-a")["tpm_ready"]["action"])
        self.assertEqual("drift", self.by_setting("run-b")["tpm_ready"]["action"])

    def test_invalid_run_ids_and_empty_baselines_are_refused_before_any_write(self):
        self.provider({"tpm_ready": True})
        for run_id in ("", "has space", "bad/slash", "x" * 129, "semi;colon"):
            with self.assertRaises(Invalid, msg=run_id):
                posture.check(self.root, self.cfg(tpm_ready=True), run_id)
        with self.assertRaises(Invalid):
            posture.check(self.root, self.cfg(), "run-empty")
        self.assertEqual(0, self.segments())
        posture.check(self.root, self.cfg(tpm_ready=True), "x" * 128)

    def test_bitlocker_transition_is_recorded_per_run(self):
        provider = self.provider({"os_volume_status": "FullyEncrypted", "os_volume_protection": "On"})
        cfg = self.cfg(os_volume_status="FullyEncrypted", os_volume_protection="On")
        steady = posture.check(self.root, cfg, "bl-1")
        self.assertEqual((2, 0), (steady["matched"], steady["drift"]))
        provider.values.update(os_volume_status="DecryptionInProgress", os_volume_protection="Off")
        moving = posture.check(self.root, cfg, "bl-2")
        self.assertEqual((0, 2), (moving["matched"], moving["drift"]))
        provider.values.update(os_volume_status="FullyDecrypted")
        posture.check(self.root, cfg, "bl-3")
        provider.values.update(os_volume_status="FullyEncrypted", os_volume_protection="On")
        posture.check(self.root, cfg, "bl-4")
        history = [(run_id, self.by_setting(run_id)["os_volume_status"]["fields"]["observed"],
                    self.by_setting(run_id)["os_volume_protection"]["fields"]["observed"])
                   for run_id in ("bl-1", "bl-2", "bl-3", "bl-4")]
        self.assertEqual([("bl-1", "FullyEncrypted", "On"), ("bl-2", "DecryptionInProgress", "Off"),
                          ("bl-3", "FullyDecrypted", "Off"), ("bl-4", "FullyEncrypted", "On")], history)

    def test_bitlocker_unreadable_in_the_middle_of_a_transition_is_unknown(self):
        provider = self.provider({"os_volume_status": "FullyEncrypted", "os_volume_protection": "On"},
                                 {"Get-BitLockerVolume": Invalid("not elevated")})
        cfg = self.cfg(os_volume_status="FullyEncrypted", os_volume_protection="On")
        blind = posture.check(self.root, cfg, "bl-blind")
        self.assertEqual((0, 0, 2), (blind["matched"], blind["drift"], blind["unknown"]))
        provider.failing.clear()
        sighted = posture.check(self.root, cfg, "bl-sighted")
        self.assertEqual((2, 0, 0), (sighted["matched"], sighted["drift"], sighted["unknown"]))

    def test_os_profile_mismatch_is_refused_and_writes_nothing(self):
        provider = self.provider({"aslr": 2})
        cfg = write_config(self.tmp, "linux", {"aslr": 2})
        with self.assertRaisesRegex(Invalid, "matching supported OS"):
            posture.check(self.root, cfg, "run-mismatch")
        self.assertEqual(0, self.segments())
        self.assertEqual([], provider.calls)
        with self.assertRaisesRegex(Invalid, "matching supported OS"):
            posture.sample("linux", ["aslr"])

    def test_unsupported_host_is_refused_for_every_profile(self):
        with patch.object(posture.platform, "system", return_value="Darwin"):
            for profile in ("darwin", "windows", "linux"):
                with self.assertRaises(Invalid):
                    posture.sample(profile, ["tpm_ready"])

    def test_protection_ages_are_measured_and_fire_the_stale_rule(self):
        from dataclasses import replace
        from wardbook import alerts
        provider = self.provider({"tpm_ready": True, "defender_intelligence_age_days": 9},
                                 {"Microsoft.Update.AutoUpdate": Invalid("no answer")})
        cfg = replace(self.cfg(tpm_ready=True),
                      alerts={"enabled": True, "intelligence_max_days": 7, "update_max_days": 30})
        result = posture.check(self.root, cfg, "ages-1")
        self.assertEqual((1, 1, 1), (result["matched"], result["measured"], result["unknown"]))
        measured = self.by_setting("ages-1")
        self.assertEqual(("measured", None, 9), (measured["defender_intelligence_age_days"]["action"],
                                                 measured["defender_intelligence_age_days"]["fields"]["expected"],
                                                 measured["defender_intelligence_age_days"]["fields"]["observed"]))
        self.assertEqual(("unknown", None), (measured["windows_update_age_days"]["action"],
                                             measured["windows_update_age_days"]["fields"]["observed"]))
        self.assertTrue(any("AntivirusSignatureAge" in call for call in provider.calls))
        out = alerts.evaluate(journal.inspect(self.root, include_events=True).events, "2026-12-01T00:00:00Z",
                              cfg.alerts)
        stale = [e["fields"] for e in out if e["action"] == "raised" and e["fields"]["rule"] == "protection-stale"]
        self.assertEqual([("medium", "defender_intelligence_age_days")], [(s["severity"], s["subject"]) for s in stale])
        # Out-of-range answers are unknown, and without a threshold nothing is queried.
        self.provider({"tpm_ready": True, "defender_intelligence_age_days": 70000})
        self.assertEqual({"defender_intelligence_age_days": None}, posture.ages(["defender_intelligence_age_days"]))
        quiet = self.provider({"tpm_ready": True})
        posture.check(self.root, self.cfg(tpm_ready=True), "ages-2")
        self.assertFalse(any("AntivirusSignatureAge" in call or "AutoUpdate" in call for call in quiet.calls))

    def test_posture_state_command_reports_all_known_keys(self):
        self.provider({"tpm_ready": True, "secure_boot": False})
        out = run(cli().parse_args(["posture-state"]))
        self.assertEqual("windows", out["profile"])
        self.assertEqual(set(posture.TYPES["windows"]), set(out["observed"]))
        self.assertEqual((True, False, None), (out["observed"]["tpm_ready"], out["observed"]["secure_boot"],
                                               out["observed"]["defender_mode"]))

    def test_check_posture_command_with_a_signed_configuration(self):
        self.provider({"tpm_ready": True})
        path = self.tmp / "wardbook-test.toml"
        write_config(self.tmp, "windows", {"tpm_ready": True})
        key, signers = self.tmp / "cfg-key", self.tmp / "cfg-signers"
        keygen = str(config.ssh_keygen())
        subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True,
                       capture_output=True, timeout=20, stdin=subprocess.DEVNULL)
        signers.write_text("wardbook-owner " + key.with_suffix(".pub").read_text())
        subprocess.run([keygen, "-Y", "sign", "-f", str(key), "-n", "wardbook-config-v1", str(path)], check=True,
                       capture_output=True, timeout=20, stdin=subprocess.DEVNULL)
        args = ["check-posture", str(self.root), "--config", str(path), "--config-signers", str(signers),
                "--run-id", "cmd-1"]
        out = run(cli().parse_args(args))
        self.assertEqual(("cmd-1", 1), (out["run"], out["matched"]))
        self.assertTrue(run(cli().parse_args(args))["already_completed"])
        path.write_text(path.read_text() + "# tampered" + chr(10))
        with self.assertRaises(Invalid):
            run(cli().parse_args(args[:-1] + ["cmd-2"]))
        self.assertEqual(0, len([e for e in self.events() if e["record"] == "cmd-2"]))


class PanelReadersTest(PostureBase):
    """The snapshot writer's readers: answers are typed or refused, never guessed. No machine query is made."""

    def answer(self, value):
        scripts = []

        def provider(script, params=None):
            scripts.append(script)
            if isinstance(value, BaseException):
                raise value
            return value
        patcher = patch.object(posture, "powershell", provider)
        patcher.start()
        self.addCleanup(patcher.stop)
        return scripts

    def test_defender_status_types(self):
        scripts = self.answer({"realtime": True, "tamper": False, "mode": "Normal", "engine": "1.1.2", "platform": "",
                               "quick_scan_end": "2026-11-29T02:14:51Z", "full_scan_end": None, "extra": "x"})
        self.assertEqual({"realtime": True, "tamper": False, "mode": "Normal", "engine": "1.1.2", "platform": None,
                          "quick_scan_end": "2026-11-29T02:14:51Z", "full_scan_end": None}, posture.defender_status())
        self.assertIn("Get-MpComputerStatus", scripts[0])
        self.assertNotIn("Set-", scripts[0])
        self.answer({"realtime": "True", "tamper": 1, "mode": 3})
        self.assertEqual({None}, set(posture.defender_status().values()))  # wrong types are unknown, not coerced
        for bad in (None, [], "text", Invalid("Access denied")):
            with self.subTest(answer=bad):
                self.answer(bad)
                with self.assertRaises(Invalid):
                    posture.defender_status()

    def test_defender_preferences_read_the_mp_preference_group_only(self):
        """Release "Soon" P6a: network protection and PUA join the Get-MpPreference group; the panel reader reads
        exactly that group, typed as integers, read-only."""
        group = dict(posture.WINDOWS_GROUPS)["$d=Get-MpPreference"]
        self.assertEqual((int, "$d.EnableNetworkProtection"), group["defender_network_protection"])
        self.assertEqual((int, "$d.PUAProtection"), group["defender_pua"])
        self.assertIs(int, posture.TYPES["windows"]["defender_pua"])
        keys = {"defender_cloud_block_level", "defender_cloud_membership", "defender_controlled_folders",
                "defender_network_protection", "defender_pua"}
        scripts = self.answer({"defender_cloud_block_level": 2, "defender_cloud_membership": 1,
                               "defender_controlled_folders": 3, "defender_network_protection": 1, "defender_pua": 2,
                               "extra": 5})
        self.assertEqual({"defender_cloud_block_level": 2, "defender_cloud_membership": 1, "defender_controlled_folders": 3,
                          "defender_network_protection": 1, "defender_pua": 2}, posture.defender_preferences())
        self.assertTrue(scripts[0].startswith("$d=Get-MpPreference\n"))
        self.assertEqual(keys, set(re.findall(r"\$result\['(\w+)'\]", scripts[0])))
        for word in ("Set-", "Add-", "Remove-"):
            self.assertNotIn(word, scripts[0])
        self.answer({"defender_cloud_block_level": "2", "defender_cloud_membership": True,
                     "defender_controlled_folders": None, "defender_network_protection": 1.0})
        self.assertEqual(dict.fromkeys(keys), posture.defender_preferences())  # wrong types are None, not coerced

    def test_failing_defender_preference_reader_raises(self):
        for bad in (None, [], "text", Invalid("Access denied"), OSError(5, "Access is denied")):
            with self.subTest(answer=bad):
                self.answer(bad)
                with self.assertRaises((Invalid, OSError)):
                    posture.defender_preferences()

    def test_posture_check_reads_the_two_new_settings_and_a_failing_group_is_unknown(self):
        self.provider({"defender_network_protection": 1, "defender_pua": 0})
        self.assertEqual({"defender_network_protection": 1, "defender_pua": 0},
                         posture.sample("windows", ["defender_network_protection", "defender_pua"]))
        self.provider({"defender_network_protection": 1}, failing={"Get-MpPreference": Invalid("denied")})
        self.assertEqual({"defender_network_protection": None, "defender_pua": None},
                         posture.sample("windows", ["defender_network_protection", "defender_pua"]))

    def test_bitlocker_volumes_are_typed_and_carry_no_identifiers(self):
        good = [{"mount": "C:", "protection": 1, "conversion": 1, "method": 6, "protectors": [1, 3]}]
        scripts = self.answer(good)
        self.assertEqual(good, posture.bitlocker_volumes())
        self.assertIn("GetKeyProtectorType", scripts[0])
        self.assertNotIn("RecoveryPassword", scripts[0])  # protector types only, never keys or their identifiers
        for bad in ({}, [{"mount": "C:"}], [{**good[0], "protectors": ["{id}"]}], [{**good[0], "method": "6"}],
                    Invalid("Get-CimInstance : Access denied")):
            with self.subTest(answer=bad):
                self.answer(bad)
                with self.assertRaises(Invalid):
                    posture.bitlocker_volumes()

    def fake_netapi(self, levels, status=0):
        import ctypes
        kept = []

        class Function:
            def __init__(self, call):
                self.call = call

            def __call__(self, *args):
                return self.call(*args)

        def modals(server, level, out):
            if status:
                return status
            array = (ctypes.c_uint32 * len(levels[level]))(*levels[level])
            kept.append(array)
            out._obj.value = ctypes.addressof(array)
            return 0
        api = type("Api", (), {})()
        api.NetUserModalsGet, api.NetApiBufferFree = Function(modals), Function(lambda buf: 0)
        patcher = patch.object(posture.ctypes, "WinDLL", lambda name: api)
        patcher.start()
        self.addCleanup(patcher.stop)

    @unittest.skipUnless(os.name == "nt", "replaces ctypes.WinDLL, which only Windows has")
    def test_account_policy(self):
        self.fake_netapi({0: [14, 0, 0, 0, 24], 3: [900, 900, 5]})
        self.assertEqual({"min_password_length": 14, "lockout_threshold": 5, "lockout_seconds": 900},
                         posture.account_policy())
        self.fake_netapi({0: [0, 0, 0, 0, 0], 3: [0xFFFFFFFF, 1800, 10]})
        self.assertIsNone(posture.account_policy()["lockout_seconds"])  # until an administrator unlocks
        self.fake_netapi({}, status=5)
        with self.assertRaisesRegex(OSError, "status 5"):
            posture.account_policy()

    def test_account_policy_needs_windows(self):
        with patch.object(posture.platform, "system", return_value="Linux"):
            with self.assertRaises(Invalid):
                posture.account_policy()

    def fake_kernel32(self, mask, kinds, targets):
        class Function:
            def __init__(self, call):
                self.call = call

            def __call__(self, *args):
                return self.call(*args)

        def query(mount, target, size):
            target.value = targets[mount]
            return len(targets[mount]) + 2
        api = type("Api", (), {})()
        api.GetLogicalDrives = Function(lambda: mask)
        api.GetDriveTypeW = Function(lambda root: kinds.get(root[:2], 1))
        api.QueryDosDeviceW = Function(query)
        patcher = patch.object(posture.ctypes, "WinDLL", lambda name, **kw: api)
        patcher.start()
        self.addCleanup(patcher.stop)

    @unittest.skipUnless(os.name == "nt", "replaces ctypes.WinDLL, which only Windows has")
    def test_fixed_volumes_leave_out_other_drive_types_and_subst_letters(self):
        # A and D removable (2), E a CD (5), C and F fixed volumes, X a SUBST of a folder on C: (reported fixed).
        mask = sum(1 << (ord(letter) - 65) for letter in "ACDEFX")  # A: a removable drive
        self.fake_kernel32(mask, {"A:": 2, "C:": 3, "D:": 2, "E:": 5, "F:": 3, "X:": 3},
                           {"C:": "\\Device\\HarddiskVolume3", "F:": "\\Device\\HarddiskVolume7",
                            "X:": "\\??\\C:\\Users\\owner\\work"})
        self.assertEqual(["C:", "F:"], posture.fixed_volumes())
        with patch.object(posture.platform, "system", return_value="Linux"):
            with self.assertRaises(Invalid):
                posture.fixed_volumes()

    def test_bitlocker_shell_values_are_typed_per_fixed_volume(self):
        with patch.object(posture, "fixed_volumes", return_value=["C:", "D:"]), \
                patch.object(posture, "shell_values", return_value={"C:": 1, "D:": None}) as read:
            self.assertEqual([{"mount": "C:", "value": 1}, {"mount": "D:", "value": None}],
                             posture.bitlocker_protection())
        self.assertEqual((["C:", "D:"], "System.Volume.BitLockerProtection"), read.call_args.args)
        for bad in ({"C:": 1}, {"C:": "1", "D:": 2}, {"C:": True, "D:": 2}, {"C:": 2**32, "D:": 1}, [1, 2],
                    {"C:": 1, "D:": 2, "E:": 1}):
            with self.subTest(answer=bad):
                with patch.object(posture, "fixed_volumes", return_value=["C:", "D:"]), \
                        patch.object(posture, "shell_values", return_value=bad):
                    with self.assertRaises(Invalid):
                        posture.bitlocker_protection()
        with patch.object(posture, "fixed_volumes", return_value=["C:"]), \
                patch.object(posture, "shell_values", side_effect=OSError(-2147024891, "Access is denied")):
            with self.assertRaises(OSError):  # raised here; the snapshot turns it into unknown with the reason
                posture.bitlocker_protection()

    def fake_groups(self, groups, status=0, admins="Administrators"):
        import ctypes
        kept = []

        class Function:
            def __init__(self, call):
                self.call = call

            def __call__(self, *args):
                return self.call(*args)

        def local_groups(server, user, level, flags, out, most, read, total):
            kept.append((user, level, flags))
            if status:
                return status
            array = (ctypes.c_wchar_p * max(len(groups), 1))(*groups)
            kept.append(array)
            out._obj.value = ctypes.addressof(array)
            read._obj.value = total._obj.value = len(groups)
            return 0
        api = type("Api", (), {})()
        api.NetUserGetLocalGroups, api.NetApiBufferFree = Function(local_groups), Function(lambda buf: 0)
        for patcher in (patch.object(posture.ctypes, "WinDLL", lambda name, **kw: api),
                        patch.object(posture, "builtin_group_name", return_value=admins)):
            patcher.start()
            self.addCleanup(patcher.stop)
        return kept

    @unittest.skipUnless(os.name == "nt", "replaces ctypes.WinDLL, which only Windows has")
    def test_account_membership(self):
        calls = self.fake_groups(["Users", "administrators"])
        self.assertEqual({"is_admin": True}, posture.account_membership("owner"))
        self.assertEqual(("owner", 0, 1), calls[0])  # level 0, LG_INCLUDE_INDIRECT
        self.fake_groups(["Users", "Remote Desktop Users"])
        self.assertEqual({"is_admin": False}, posture.account_membership("owner"))
        self.fake_groups([])
        self.assertEqual({"is_admin": False}, posture.account_membership("owner"))
        self.fake_groups(["Benutzer", "Administratoren"], admins="Administratoren")  # matched by the SID's local name
        self.assertEqual({"is_admin": True}, posture.account_membership("owner"))
        self.fake_groups([], status=2221)
        with self.assertRaisesRegex(Invalid, "does not exist on this PC"):
            posture.account_membership("owner")
        self.fake_groups([], status=5)
        with self.assertRaisesRegex(OSError, "status 5"):
            posture.account_membership("owner")
        with patch.object(posture.platform, "system", return_value="Linux"):
            with self.assertRaises(Invalid):
                posture.account_membership("owner")


class LinuxPostureTest(PostureBase):
    PLATFORM = "Linux"

    def setUp(self):
        super().setUp()
        self.files = {}
        self.resolved = {}

        def small(path, limit=256):
            data = self.files.get(str(path))
            if data is None:
                raise FileNotFoundError(str(path))
            if isinstance(data, BaseException):
                raise data
            if len(data) > limit:
                raise Invalid("provider output too large")
            return data
        patcher = patch.object(posture, "small", small)
        patcher.start()
        self.addCleanup(patcher.stop)

    def cfg(self, **settings):
        return write_config(self.tmp, "linux", settings)

    def sample(self, *keys):
        return posture.sample("linux", list(keys))

    def test_sysctl_values_are_integers_and_unreadable_ones_are_unknown(self):
        self.files["/proc/sys/kernel/randomize_va_space"] = b"2\n"
        self.files["/proc/sys/kernel/dmesg_restrict"] = b"banana\n"
        self.files["/proc/sys/kernel/kptr_restrict"] = PermissionError("denied")
        out = self.sample("aslr", "dmesg_restrict", "kptr_restrict", "ptrace_scope")
        self.assertEqual({"aslr": 2, "dmesg_restrict": None, "kptr_restrict": None, "ptrace_scope": None}, out)

    def test_oversized_provider_output_is_unknown(self):
        self.files["/proc/sys/kernel/randomize_va_space"] = b"2" * 300
        self.assertEqual({"aslr": None}, self.sample("aslr"))

    def test_a_real_zero_is_drift_not_unknown(self):
        self.files["/proc/sys/kernel/randomize_va_space"] = b"0\n"
        result = posture.check(self.root, self.cfg(aslr=2), "lin-zero")
        self.assertEqual((0, 1, 0), (result["matched"], result["drift"], result["unknown"]))
        self.assertEqual(0, self.by_setting("lin-zero")["aslr"]["fields"]["observed"])

    def test_apparmor_module_enablement_values(self):
        path = "/sys/module/apparmor/parameters/enabled"
        for raw, expected in ((b"Y\n", True), (b"N\n", False), (b"maybe\n", None), (b"", None)):
            self.files[path] = raw
            self.assertEqual({"apparmor_enabled": expected}, self.sample("apparmor_enabled"), raw)
        del self.files[path]
        self.assertEqual({"apparmor_enabled": None}, self.sample("apparmor_enabled"))

    def test_mixed_apparmor_modes_count_only_enforcing_profiles(self):
        path = "/sys/kernel/security/apparmor/profiles"
        cases = [
            (b"/usr/bin/a (complain)\n/usr/bin/b (enforce)\n/usr/bin/c (unconfined)\n", True),
            (b"/usr/bin/a (complain)\n/usr/bin/c (unconfined)\n", False),
            (b"", False),
            (b"/usr/bin/a (enforce)", True),
            (b"/usr/bin/a (enforce)\r\n/usr/bin/b (complain)\r\n", True),
            (b"/usr/bin/a (enforce) extra (complain)\n", False),   # mode is the last token of the line
            (b"/usr/bin/(enforce) (kill)\n", False),
            (b"docker-default (enforce)\nsnap.x (complain)\n", True),
        ]
        for raw, expected in cases:
            self.files[path] = raw
            self.assertEqual({"apparmor_has_enforcing_profile": expected},
                             self.sample("apparmor_has_enforcing_profile"), raw)
        del self.files[path]
        self.assertEqual({"apparmor_has_enforcing_profile": None}, self.sample("apparmor_has_enforcing_profile"))

    def test_apparmor_layers_are_reported_separately(self):
        self.files["/sys/module/apparmor/parameters/enabled"] = b"Y\n"
        self.files["/sys/kernel/security/apparmor/profiles"] = b"/usr/bin/a (complain)\n"
        result = posture.check(self.root, self.cfg(apparmor_enabled=True, apparmor_has_enforcing_profile=True), "lin-aa")
        self.assertEqual((1, 1), (result["matched"], result["drift"]))
        found = self.by_setting("lin-aa")
        self.assertEqual(("matched", "drift"), (found["apparmor_enabled"]["action"],
                                                found["apparmor_has_enforcing_profile"]["action"]))

    def test_secure_boot_variable_decoding(self):
        path = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        for raw, expected in ((b"\x06\x00\x00\x00\x01", True), (b"\x06\x00\x00\x00\x00", False),
                              (b"\x06\x00\x00\x00\x02", None), (b"\x01", None), (b"\x06\x00\x00\x00\x01\x00", None)):
            self.files[path] = raw
            self.assertEqual({"secure_boot": expected}, self.sample("secure_boot"), raw)
        del self.files[path]
        self.assertEqual({"secure_boot": None}, self.sample("secure_boot"))  # legacy BIOS or container

    # root_dm_luks2: the sysfs lookup is replaced; only the immediate device's dm/uuid is read.
    def fake_root(self, node, dm_uuid, *, resolvable=True):
        resolved, files = self.resolved, self.files

        class FakePath:
            def __init__(self, text):
                self.text = str(text)

            def resolve(self, strict=False):
                if not resolvable:
                    raise FileNotFoundError(self.text)
                return FakePath(node)

            def __truediv__(self, other):
                return FakePath(self.text + "/" + other)

            def __str__(self):
                return self.text
        if dm_uuid is not None:
            files[node + "/dm/uuid"] = dm_uuid
        fake_os = type("FakeOs", (), {"stat": staticmethod(lambda p: type("S", (), {"st_dev": 7})()),
                                     "major": staticmethod(lambda dev: 253), "minor": staticmethod(lambda dev: 0)})
        for target, value in (("os", fake_os), ("Path", FakePath)):
            patcher = patch.object(posture, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_plain_luks2_root_is_recognised(self):
        self.fake_root("/sys/devices/virtual/block/dm-0", b"CRYPT-LUKS2-0123456789abcdef-root\n")
        self.assertEqual({"root_dm_luks2": True}, self.sample("root_dm_luks2"))

    def test_lvm_over_luks_reads_false_for_the_immediate_device(self):
        self.fake_root("/sys/devices/virtual/block/dm-1", b"LVM-abcdef0123456789\n")
        self.assertEqual({"root_dm_luks2": False}, self.sample("root_dm_luks2"))
        result = posture.check(self.root, self.cfg(root_dm_luks2=True), "lin-lvm")
        # The design records this as drift (the lower LUKS layer is not inspected); it must not be unknown or matched.
        self.assertEqual(("drift", False), (self.by_setting("lin-lvm")["root_dm_luks2"]["action"],
                                            self.by_setting("lin-lvm")["root_dm_luks2"]["fields"]["observed"]))
        self.assertEqual((0, 1, 0), (result["matched"], result["drift"], result["unknown"]))

    def test_other_dm_and_non_dm_root_devices_are_not_luks2(self):
        self.fake_root("/sys/devices/virtual/block/dm-2", b"CRYPT-LUKS1-0123-root\n")
        self.assertEqual({"root_dm_luks2": False}, self.sample("root_dm_luks2"))
        self.files["/sys/devices/virtual/block/dm-2/dm/uuid"] = b"CRYPT-PLAIN-root\n"
        self.assertEqual({"root_dm_luks2": False}, self.sample("root_dm_luks2"))
        del self.files["/sys/devices/virtual/block/dm-2/dm/uuid"]  # no dm directory: a plain partition
        self.assertEqual({"root_dm_luks2": False}, self.sample("root_dm_luks2"))

    def test_root_without_a_sysfs_block_device_is_unknown(self):
        self.fake_root("/sys/dev/block/x", None, resolvable=False)
        self.assertEqual({"root_dm_luks2": None}, self.sample("root_dm_luks2"))

    def test_full_linux_run_with_mixed_results(self):
        self.files.update({"/proc/sys/kernel/randomize_va_space": b"2\n", "/proc/sys/kernel/dmesg_restrict": b"0\n",
                           "/proc/sys/fs/protected_symlinks": b"1\n"})
        cfg = self.cfg(aslr=2, dmesg_restrict=1, protected_symlinks=1, ptrace_scope=1)
        result = posture.check(self.root, cfg, "lin-full")
        self.assertEqual((2, 1, 1), (result["matched"], result["drift"], result["unknown"]))
        self.assertIn("provider_unavailable", [e["action"] for e in self.events()])
        summary = [e for e in self.events() if e["action"] == "posture_completed"][0]
        self.assertEqual({"matched": 2, "drift": 1, "unknown": 1}, summary["fields"])

    def test_windows_profile_on_a_linux_host_is_refused_and_writes_nothing(self):
        cfg = write_config(self.tmp, "windows", {"tpm_ready": True})
        with self.assertRaisesRegex(Invalid, "matching supported OS"):
            posture.check(self.root, cfg, "lin-mismatch")
        self.assertEqual(0, self.segments())


class RealFilesystemDefensesTest(unittest.TestCase):
    def test_small_refuses_oversized_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f"
            path.write_bytes(b"a" * 10)
            self.assertEqual(b"a" * 10, posture.small(path, 10))
            with self.assertRaisesRegex(Invalid, "too large"):
                posture.small(path, 9)
            with self.assertRaises(FileNotFoundError):
                posture.small(Path(tmp) / "missing")


if __name__ == "__main__":
    unittest.main()
