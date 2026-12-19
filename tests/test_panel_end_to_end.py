"""What the panel shows is what the real writers recorded.

The other panel tests build ledger rows by hand, so a writer and a reader that disagree on a field name would pass
them. Here the ledger is written only by control-plan, control-apply, control-rollback and control-observe (signed
plans, the provider calls replaced) and read as the service reads it: the panel's own ledger provider runs, for an
account that Windows refuses the administrators-only ledger folder. The program records are written only by the decoder the live collectors use, and every assertion on a row is
made on the snapshot.js that snapshot.Writer wrote from them. No ledger or journal record is written by this module.
"""

from dataclasses import replace
import re
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from wardbook import appcontrol, control, journal, snapshot, windows_controls as win
from wardbook.codec import Invalid, canonical, sha
from wardbook.windows_xml import decode_xml

from tests import test_appcontrol, test_outbound, test_trusted_folder as trusted
from tests.test_controls import OPENSSH, REAL_LEDGER, StartLog, TransactionHarness
from tests import test_defender_preferences as preferences
from tests.test_defender_preferences import PROVIDER
from tests.test_snapshot import OFFLINE, ROOT, decode, iso, local_paths, make_cfg, settle, snapshot_check

PAGE = (ROOT / "panel" / "app" / "panel.html").read_text(encoding="utf-8")
# The colour level the page gives each `effective` word; "ok" is green.
LEVEL = dict(re.findall(r'(\w+):\["(\w+)"', re.search(r"const MODE = \{(.*?)\};", PAGE)[1]))
PROTECTED = control.protected
NOT_COMPLETED = "A later change was not completed; no observation is recorded for it."


def written(case, service_journal, out, cfg=None, **providers):
    """One snapshot.js from a new writer, decoded and checked against the panel's schema. Every machine-fact provider
    refuses except those given."""
    state = service_journal / "service-state"
    state.mkdir(exist_ok=True)
    (state / "status.json").write_bytes(canonical({"schema": 1, "phase": "running", "pid": 4242, "started": iso(-3600),
                                                   "updated": iso(), "config": "a" * 64, "components": {}}))
    with patch.dict(snapshot.PROVIDERS, {**OFFLINE, **providers}), patch.dict(snapshot.JOURNALED, clear=True), \
            patch.object(snapshot, "acl_check"), local_paths():
        writer = snapshot.Writer(service_journal, out, cfg or make_cfg())
        writer.cycle()  # starts the fact reads
        settle(writer)
        writer.cycle()  # writes what they returned
    doc = decode((out / "snapshot.js").read_bytes())
    snapshot_check.validate(doc)
    return doc


@unittest.skipUnless(OPENSSH, "Windows OpenSSH required")
class ControlRows(TransactionHarness):
    def setUp(self):
        super().setUp()
        self.root = self.tmp / "WardbookControlLedger"  # where control.ledger_path finds it (as_service)
        self.service_journal = self.tmp / "service-journal"
        journal.init(self.service_journal)
        self.out = self.tmp / "panel"
        self.out.mkdir()
        self.folder = None  # the signed [defender] trusted_folder the service's configuration names

    def use(self, item):
        self.ITEM, self.cfg = item, self.config(items={item: "harden"})

    def observe_phase(self, path, phase):
        return control.report(SimpleNamespace(command="control-observe", plan=path, phase=phase,
                                              approve=sha(path.read_bytes()), signers=self.signers))

    def as_service(self):
        """What the panel's ledger provider meets under NT SERVICE\\WardbookAudit: Program Files is the test's folder,
        and the access list and the records of the ledger folder are refused (stage 11 job 2116 in the test VM)."""
        powershell, inspect = win.powershell, journal.inspect

        def provider(script, params=None):
            if "GetFolderPath('ProgramFiles')" in script:
                return str(self.tmp)
            if "Inspect-Object" in script:
                if Path(params["path"]).is_relative_to(self.root):
                    raise Invalid("Windows provider rejected the operation or its state could not be read: Get-Acl : "
                                  "Attempted to perform an unauthorized operation.")
                return None
            return powershell(script, params)

        def records(root, **kw):
            if Path(root) == self.root:
                raise PermissionError(13, "Access is denied")
            return inspect(root, **kw)
        return (patch.object(win, "powershell", provider), patch.object(journal, "inspect", records),
                patch.object(control, "protected", PROTECTED),  # the trusted-folder double replaces it
                patch.object(control, "ledger", REAL_LEDGER))

    def doc(self):
        def only(provider):  # the row under test is read through the harness's doubles; no other control is read
            def read(item, *subject):
                if item != self.ITEM:
                    raise Invalid("control not read in this test")
                return provider(item, *subject)
            return read
        cfg = make_cfg(defender={"trusted_folder": self.folder} if self.folder else None)
        provider, records, protected, ledger = self.as_service()
        with provider, records, protected, ledger:
            return written(self, self.service_journal, self.out, cfg, ledger=snapshot.PROVIDERS["ledger"],
                           control_read=only(win.read), control_observe=only(win.observation))

    def row(self):
        block = self.doc()["protection"]["controls"]
        self.assertEqual("collected", block["status"], block["reason"])
        (found,) = [c for c in block["items"] if c["id"] == self.ITEM]
        return found

    # -- 1: a matching read-back --------------------------------------------------------------------------------------

    def test_apply_and_observe_with_a_matching_readback_is_green(self):
        path = self.plan()
        self.run_plan(path)
        recorded = self.observe_phase(path, "apply")
        self.assertIs(True, recorded["matches"])
        row = self.row()
        self.assertEqual(("on", "ok", "on", 1, None),
                         (row["effective"], LEVEL[row["effective"]], row["requested"], row["restore_point"],
                          row["rollback_tested"]))
        self.assertRegex(row["verified"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertRegex(row["note"], r"^Applied by a wardbook transaction at \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\. "
                                      r"No rollback is recorded as tested in this ledger;")
        seen = row["observation"]
        self.assertEqual({"phase": "apply", "at": seen["at"], "matches": True, "same_as_before": None,
                          "context": None, "context_note": None}, seen)
        self.assertRegex(seen["at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_rollback_and_observe_with_a_matching_readback_is_same_as_before_and_tested(self):
        path = self.plan()
        self.run_plan(path)
        self.run_plan(path, "control-rollback")
        self.observe_phase(path, "rollback")
        row = self.row()
        seen = row["observation"]
        self.assertEqual(("rollback", True, True), (seen["phase"], seen["matches"], seen["same_as_before"]))
        self.assertIn('o.same_as_before === true && o.matches === true ? okc(true, stale, "After rollback: same as '
                      'before the change")', PAGE)  # the page's condition for the green line
        self.assertEqual(seen["at"], row["rollback_tested"])
        self.assertEqual((None, None), (row["requested"], row["restore_point"]))

    def test_a_summary_that_could_not_be_written_makes_the_rows_unknown_until_the_next_command(self):
        path = self.plan()
        self.run_plan(path)
        self.assertEqual("on", self.row()["requested"])
        with patch.object(snapshot, "write_atomic", side_effect=PermissionError(13, "in use")):
            self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
        block = self.doc()["protection"]["controls"]
        self.assertEqual("unknown", block["status"])
        self.assertIn("the summary of the control ledger is older than the ledger", block["reason"])
        self.observe_phase(path, "rollback")  # any later command of the helper writes it again
        self.assertEqual((None, True), (self.row()["requested"], self.row()["observation"]["matches"]))

    # -- 2: a read-back that does not match, an apply that is not confirmed -------------------------------------------

    def test_an_apply_readback_mismatch_is_not_green_and_the_note_says_why(self):
        path = self.plan()
        self.write.side_effect = lambda item, state: 0  # returns without error, changes nothing
        with self.assertRaises(Invalid):
            self.run_plan(path)
        self.assertEqual("apply_readback_mismatch", self.actions()[-1])
        with self.assertRaisesRegex(Invalid, "^the selected phase is unavailable for observation$"):
            self.observe_phase(path, "apply")
        row = self.row()
        self.assertNotEqual("ok", LEVEL[row["effective"]])
        self.assertEqual(("off", None, None, None, None, NOT_COMPLETED),
                         (row["effective"], row["requested"], row["restore_point"], row["rollback_tested"],
                          row["observation"], row["note"]))

    def test_an_observation_whose_readback_differs_arrives_as_matches_false(self):
        path = self.plan()
        self.run_plan(path)
        self.state = {"value": None, "missing_keys": 1}  # someone undid it
        self.assertIs(False, self.observe_phase(path, "apply")["matches"])
        row = self.row()
        self.assertNotEqual("ok", LEVEL[row["effective"]])
        self.assertEqual(("apply", False), (row["observation"]["phase"], row["observation"]["matches"]))

    def test_same_as_before_without_a_matching_readback_does_not_meet_the_green_condition(self):
        path = self.plan()
        self.run_plan(path)
        self.run_plan(path, "control-rollback")
        self.state = {"value": 0, "missing_keys": 0}  # the value is back at the applied one
        self.observe_phase(path, "rollback")
        row = self.row()
        seen = row["observation"]
        self.assertEqual(("rollback", False, True), (seen["phase"], seen["matches"], seen["same_as_before"]))
        self.assertIsNone(row["rollback_tested"])

    def use_trusted(self):
        """mp-trusted-folder with the real read and write over the trusted-folder module's Defender double."""
        for name, value in trusted.REAL.items():
            patcher = patch.object(win, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        defender = trusted.FakeExclusions(["D:\\other"])
        defender.install(self)
        self.observe.side_effect = lambda item: dict(PROVIDER)
        self.ITEM, self.folder = trusted.ITEM, trusted.FOLDER
        self.cfg = replace(self.config(items={trusted.ITEM: "exclude"}), defender={"trusted_folder": trusted.FOLDER})
        return defender

    def use_preference(self, item, mode, effective):
        """A Defender preference control with the real read and write over the preference module's Defender double."""
        for name, value in preferences.REAL.items():
            patcher = patch.object(win, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.observe.side_effect = lambda item: dict(PROVIDER)
        self.ITEM, self.cfg = item, self.config(items={item: mode})
        defender = preferences.FakeDefender({win.PREFERENCES[item].parameter: effective})
        defender.install(self)
        return defender

    def test_an_unconfirmed_apply_has_no_observation_the_reason_and_an_unknown_row(self):
        # Only the trusted folder and App Control record apply_unconfirmed. App Control has no row (checklist 11.28);
        # the trusted folder's row is not requested and, with the list now hidden, unknown with the reason.
        defender = self.use_trusted()
        path = self.plan()
        defender.after_write = lambda: setattr(defender, "hidden", trusted.PLACEHOLDER)
        with self.assertRaisesRegex(Invalid, "^unconfirmed: "):
            self.run_plan(path)
        self.assertEqual("apply_unconfirmed", self.actions()[-1])
        with self.assertRaisesRegex(Invalid, "^this apply is unconfirmed"):
            self.observe_phase(path, "apply")
        history = snapshot.ledger_history(journal.inspect(self.root, include_events=True).events)
        self.assertEqual({"applied": None, "rollback_tested": None, "observation": None, "unfinished": NOT_COMPLETED},
                         history[trusted.ITEM])
        block = self.doc()["protection"]["controls"]
        self.assertEqual("collected", block["status"], block["reason"])
        self.assertNotIn(win.APPCONTROL, [c["id"] for c in block["items"]])
        row = self.row()
        self.assertEqual(("unknown", "unk", None, None, None, "defender_exclusion"),
                         (row["effective"], LEVEL[row["effective"]], row["requested"], row["verified"],
                          row["observation"], row["kind"]))
        self.assertTrue(row["note"].startswith(NOT_COMPLETED + " Defender's exclusion list could not be read: "),
                        row["note"])

    # -- the trusted folder and the Defender preferences --------------------------------------------------------------

    def test_a_trusted_folder_apply_with_a_matching_readback_is_excluded_and_requested_exclude(self):
        self.use_trusted()
        path = self.plan()
        self.run_plan(path)
        self.assertIs(True, self.observe_phase(path, "apply")["matches"])
        row = self.row()
        self.assertEqual(("defender_exclusion", "exclude", "excluded", "ok", 1),
                         (row["kind"], row["requested"], row["effective"], LEVEL[row["effective"]],
                          row["restore_point"]))
        self.assertRegex(row["verified"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(("apply", True), (row["observation"]["phase"], row["observation"]["matches"]))

    def test_the_trusted_folder_without_a_configured_folder_is_unknown_and_its_list_is_not_read(self):
        defender = self.use_trusted()
        self.folder = None  # the service's signed configuration names no folder
        reads = defender.reads
        row = self.row()
        self.assertEqual(reads, defender.reads)
        self.assertEqual(("unknown", "unk", None, None),
                         (row["effective"], LEVEL[row["effective"]], row["requested"], row["verified"]))
        self.assertIn("no [defender] trusted_folder", row["note"])

    def test_a_preference_apply_shows_the_applied_mode_as_requested_and_the_mode_read_back(self):
        for item, mode, level in (("mp-cloud-level", "high", "ok"), ("mp-pua", "audit", "warn")):
            with self.subTest(item=item):
                self.use_preference(item, mode, 0)
                path = self.plan(item + ".json")
                self.run_plan(path)
                self.assertIs(True, self.observe_phase(path, "apply")["matches"])
                row = self.row()
                self.assertEqual(("defender_preference", mode, mode, level),
                                 (row["kind"], row["requested"], row["effective"], LEVEL[row["effective"]]))
                self.assertRegex(row["verified"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
                self.assertEqual(("apply", True), (row["observation"]["phase"], row["observation"]["matches"]))

    def test_a_preference_whose_read_fails_is_unknown_with_the_cause(self):
        defender = self.use_preference("mp-pua", "audit", 0)
        path = self.plan()
        self.run_plan(path)
        defender.gp[(win.DEFENDER_POLICY, "PUAProtection")] = 1  # Group Policy now owns it: the read refuses
        row = self.row()
        self.assertEqual(("unknown", "unk", "audit", None),
                         (row["effective"], LEVEL[row["effective"]], row["requested"], row["verified"]))
        self.assertRegex(row["note"], r"^The read at .+ failed: Invalid: Defender preference is managed by policy")

    # -- 3: only the newest transaction speaks ------------------------------------------------------------------------

    def test_a_later_failed_transaction_hides_the_earlier_good_observation(self):
        first = self.plan()
        self.run_plan(first)
        self.run_plan(first, "control-rollback")
        self.observe_phase(first, "rollback")
        good = self.row()
        self.assertEqual((True, True), (good["observation"]["matches"], good["observation"]["same_as_before"]))
        second = self.plan("second.json")
        self.write.side_effect = lambda item, state: 0
        with self.assertRaises(Invalid):
            self.run_plan(second)
        row = self.row()
        self.assertIsNone(row["observation"])
        self.assertEqual(NOT_COMPLETED, row["note"])
        self.assertIsNone(row["requested"])
        self.assertEqual(good["rollback_tested"], row["rollback_tested"])  # that the earlier rollback ran stays true

    # -- 4: a state that could not be observed ------------------------------------------------------------------------

    def test_a_control_whose_effect_cannot_be_observed_is_unknown(self):
        self.use("lsa-protection")
        self.OBSERVED = {"wininit_12_since_boot": False}
        path = self.plan()
        self.run_plan(path)
        log = StartLog()
        log.restart()
        self.observe.side_effect = Invalid("fixture provider did not answer")
        with patch.object(win, "powershell", log.powershell), self.assertRaisesRegex(Invalid, "fixture provider"):
            self.observe_phase(path, "apply")
        self.assertNotIn("apply_observation", self.actions())
        row = self.row()
        self.assertEqual(("unknown", "unk", None, None),
                         (row["effective"], LEVEL[row["effective"]], row["verified"], row["observation"]))
        self.assertTrue(row["note"].startswith("Configured in the registry; whether it is in effect could not be read: "),
                        row["note"])
        self.assertIn("fixture provider did not answer", row["note"])

    # -- the fields the page reads ------------------------------------------------------------------------------------

    def lsa_row(self, fault=None):
        self.use("lsa-protection")
        self.OBSERVED = {"wininit_12_since_boot": False}
        path = self.plan()
        self.run_plan(path)
        self.OBSERVED = {"wininit_12_since_boot": True}
        log = StartLog()
        log.restart()
        log.context_fault = fault
        lsass = "\\Device\\HarddiskVolume3\\Windows\\System32\\lsass.exe"
        log.codeintegrity = [{"id": 3033, "image": lsass}, {"id": 3033, "image": None},
                             {"id": 3063, "image": "\\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe"}]
        with patch.object(win, "powershell", log.powershell):
            self.observe_phase(path, "apply")
        return self.row()

    def test_the_event_counts_control_observe_records_arrive_in_the_form_the_page_reads(self):
        seen = self.lsa_row()["observation"]
        self.assertEqual({"since": "2999-01-01T08:00:00Z", "counts": [
            {"id": 3033, "count": 2, "at_least": False, "lsass": 1, "other_process": 0, "process_not_named": 1},
            {"id": 3063, "count": 1, "at_least": False, "lsass": 0, "other_process": 1, "process_not_named": 0},
        ]}, seen["context"])
        self.assertIsNone(seen["context_note"])

    def test_event_counts_that_could_not_be_read_arrive_as_null_with_the_writers_warning(self):
        seen = self.lsa_row(Invalid("fixture log is closed"))["observation"]
        self.assertIsNone(seen["context"])
        self.assertTrue(seen["context_note"].startswith("the event counts of this start could not be read ("),
                        seen["context_note"])
        self.assertIn("fixture log is closed", seen["context_note"])

    def test_every_field_the_page_reads_from_a_control_row_is_produced(self):
        def source(start, end):
            return PAGE[PAGE.index(start):PAGE.index(end, PAGE.index(start))]

        def read(prefix, text):
            return set(re.findall(r"(?<![\w.])" + re.escape(prefix) + r"\.([a-z_][a-z0-9_]*)", text))
        context_js = source("function contextLine(", "function observationLine(")
        observation_js = source("function observationLine(", "function controlCounts(")
        row_js = source("const rows = ct ? ct.items.map(c => {", "}) : null;")
        row = self.lsa_row()
        seen = row["observation"]
        for where, produced, names in (
            ("controls.items[]", row, read("c", row_js) | read("c", observation_js)),
            ("controls.items[].observation", seen, read("o", observation_js) | read("o", context_js)),
            ("controls.items[].observation.context", seen["context"], read("o.context", context_js)),
            ("controls.items[].observation.context.counts[]", seen["context"]["counts"][0], read("c", context_js)),
        ):
            self.assertTrue(names, where)  # the extraction found the page's code
            for name in sorted(names):
                with self.subTest(field=f"{where}.{name}"):
                    self.assertIn(name, produced, f"panel.html reads {where}.{name}; the snapshot does not produce it")


class ProgramPaths(unittest.TestCase):
    """5: path and recorded_path. Control rows carry no path; the page reads the pair from the two programs blocks,
    whose writers are the event decoder and the two learners. Only a live capture takes the drive lookup."""

    def test_the_drive_form_and_the_recorded_device_form_arrive_as_two_fields(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        tmp = Path(temp.name)
        root, out = tmp / "journal", tmp / "panel"
        journal.init(root)
        out.mkdir()
        tool = "\\Device\\HarddiskVolume3\\Users\\owner\\Downloads\\tool.exe"
        app = "\\Device\\HarddiskVolume3\\Users\\owner\\AppData\\Local\\app\\app.exe"
        activity, at = test_appcontrol.activity(1), iso(-120)
        ci, security = test_appcontrol.Xml(), test_outbound.Xml()
        events = []
        for epoch, parts in (("ci.1", [ci.loaded(at), ci.audit(at, tool, activity), ci.signature(at, activity, 0)]),
                             ("sec.1", [security.conn(at, app, "192.0.2.10", 443)])):
            events += decode_xml(("<Events>" + "".join(parts) + "</Events>").encode(), epoch, test_appcontrol.CFG,
                                 "h1", "b1", capture="live-windows-channel")
        self.assertEqual(0, journal.append(root, events)["rejected"])
        doc = written(self, root, out, system_volume=lambda: "C:",
                      drive_devices=lambda: appcontrol.Drives({"c:": "\\device\\harddiskvolume3"}))
        outbound, app_control = doc["programs"]["outbound"], doc["programs"]["app_control"]
        self.assertEqual(("collected", "collected"), (outbound["status"], app_control["status"]))
        for where, entries, recorded in (("programs.app_control.pending", app_control["pending"], tool),
                                         ("programs.app_control.allow_list", app_control["allow_list"], tool),
                                         ("programs.outbound.pending", outbound["pending"], app)):
            with self.subTest(block=where):
                (entry,) = entries
                for name in ("path", "recorded_path"):
                    self.assertIn(name, entry, f"panel.html reads {where}[].{name}; the snapshot does not produce it")
                self.assertRegex(entry["path"], r"(?i)^C:\\Users\\owner\\")
                self.assertEqual(recorded.casefold(), entry["recorded_path"].casefold())
                self.assertNotIn("recorded as", entry["path"])
        self.assertIn("rec:p.recorded_path", PAGE)
        self.assertIn("rec:r.recorded_path", PAGE)


if __name__ == "__main__":
    unittest.main()
