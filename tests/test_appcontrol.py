"""App Control audit: the policy builder, the would-have-been-blocked learner and the panel block.

Nothing here deploys, removes or queries a policy, and nothing runs CiTool or a ConfigCI cmdlet. Two tests read
Microsoft's shipped example template and schema from %WINDIR%\\schemas\\CodeIntegrity when present (read-only files).
"""
import ast
import hashlib
from datetime import datetime, timedelta, timezone
import inspect
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

from wardbook import appcontrol, config, journal, windows_controls as win
from wardbook.appcontrol import Learner, POLICY_ID, programs_app_control
from wardbook.codec import Invalid, canonical
from wardbook.windows_xml import decode_xml

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "panel" / "tools"))
import snapshot_check  # noqa: E402

CFG = config.load(BASE / "wardbook.toml")
NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'
Q = "{urn:schemas-microsoft-com:sipolicy}"
NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
SCHEMAS = Path(r"C:\Windows\schemas\CodeIntegrity")
OTHER = "{11111111-2222-4333-8444-555555555555}"
TOOL = "\\Device\\HarddiskVolume3\\Users\\owner\\Downloads\\tool.exe"
GAME = "\\Device\\HarddiskVolume3\\Program Files\\Game\\game.exe"
BUILD = "\\Device\\HarddiskVolume4\\dev\\app\\target\\debug\\app.exe"


def when(days=0, hours=0, minutes=0):
    return (NOW - timedelta(days=days, hours=hours, minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Xml:
    """Code Integrity events as windows_xml.decode_xml reads an export."""

    def __init__(self):
        self.record = 0

    def event(self, code, at, activity, **values):
        self.record += 1
        data = "".join(f'<Data Name="{k}">{escape(str(v))}</Data>' for k, v in values.items())
        correlation = f'<Correlation ActivityID="{{{activity}}}"/>' if activity else ""
        return (f'<Event {NS}><System><Provider Name="Microsoft-Windows-CodeIntegrity"/><EventID>{code}</EventID>'
                f'<EventRecordID>{self.record}</EventRecordID>{correlation}'
                f'<Channel>Microsoft-Windows-CodeIntegrity/Operational</Channel><TimeCreated SystemTime="{at}"/>'
                f'</System><EventData>{data}</EventData></Event>')

    def audit(self, at, path, activity, policy=POLICY_ID, code=3076, sha="ab" * 32):
        extra = {} if sha is None else {"SHA256 Hash": sha}
        return self.event(code, at, activity, FileNameBuffer=path, ProcessNameBuffer="\\Device\\HarddiskVolume3\\Windows\\explorer.exe",
                          PolicyID=policy, PolicyNameBuffer="Wardbook audit", **extra)

    def signature(self, at, activity, count, publisher=None, issuer=None, error=None, ptbs=None, itbs=None):
        values = {} if publisher is None else {"PublisherName": publisher}
        values.update({} if ptbs is None else {"PublisherTBSHash": ptbs})
        values.update({} if itbs is None else {"IssuerTBSHash": itbs})
        values.update({} if issuer is None else {"IssuerName": issuer})
        values.update({} if error is None else {"VerificationError": error})
        return self.event(3089, at, activity, TotalSignatureCount=count, **values)

    def loaded(self, at, policy=POLICY_ID):
        return self.event(3099, at, None, PolicyID=policy, Options="0x90c18c04")


def decode(parts, epoch="ci.1", host="h1", boot="b1", capture="live-windows-channel"):
    """As collected on this PC (the live capture), unless capture says otherwise (an imported export)."""
    return list(decode_xml(("<Events>" + "".join(parts) + "</Events>").encode(), epoch, CFG, host, boot, capture=capture))


# What production supplies: the system drive as a letter (snapshot.system_volume) and every drive letter's device name
# (snapshot.drive_devices); the events carry device paths.
SYSTEM = "C:"
DEVICES = {"c:": "\\device\\harddiskvolume3", "d:": "\\device\\harddiskvolume4"}
PTBS, ITBS = "aa" * 32, "bb" * 32  # the certificate hashes of the legitimate publisher in these fixtures


def learn(events, clock=NOW.timestamp, system_volume=SYSTEM, devices=DEVICES, problem=None):
    learner = Learner(clock=clock, system_volume=system_volume, devices=devices, devices_problem=problem)
    for seq, ev in enumerate(events, 1):
        learner.add({"seq": str(seq), "evidence": ev})
    return learner


def activity(n):
    return f"00000000-0000-4000-8000-{n:012d}"


def entry(report, path, policy=POLICY_ID):
    return next(e for e in report["entries"] if e["path"] == path and e["policy_id"] == policy)


PUB, ISSUER = "Game Studio Ltd", "Example Code Signing CA"


def path_of(i):
    return f"\\Device\\HarddiskVolume3\\Program Files\\Game\\f{i}.exe"


def signed(x, count=3, publisher=PUB, issuer=ISSUER, error="0", sig_count=1, hashed=True, start=0, ptbs=PTBS, itbs=ITBS):
    """count files, each with its 3089 (signature count, publisher, issuer, verification error), raw XML parts."""
    parts = []
    for i in range(start, start + count):
        parts += [x.audit(when(2), path_of(i), activity(i + 1), sha=f"{i + 1:064x}" if hashed else None),
                  x.signature(when(2), activity(i + 1), sig_count, publisher, issuer, error, ptbs, itbs)]
    return parts



def snapshot(block):
    doc = json.loads((BASE / "panel" / "samples" / "healthy.json").read_text(encoding="utf-8"))
    doc["programs"]["app_control"] = block
    snapshot_check.validate(doc)
    return doc


class BuilderTest(unittest.TestCase):
    def options(self, data):
        return [r.findtext(Q + "Option") for r in ET.fromstring(data).iter(Q + "Rule")]

    def test_policy_bytes_are_deterministic_audit_and_never_enforcing(self):
        first, second = appcontrol.policy_xml(), appcontrol.policy_xml()
        self.assertEqual(first, second)
        self.assertEqual(appcontrol.policy_sha256(), appcontrol.policy_sha256())
        root = ET.fromstring(first)
        options = self.options(first)
        self.assertIn("Enabled:Audit Mode", options)
        self.assertIn("Disabled:Script Enforcement", options)
        self.assertIn("Enabled:Unsigned System Integrity Policy", options)
        for never in ("Disabled:Flight Signing", "Enabled:Dynamic Code Security", "Enabled:Managed Installer",
                      "Enabled:Intelligent Security Graph Authorization", "Disabled:Runtime FilePath Rule Protection"):
            self.assertNotIn(never, options)
        self.assertEqual(("Base Policy", POLICY_ID, POLICY_ID),
                         (root.get("PolicyType"), root.findtext(Q + "PolicyID"), root.findtext(Q + "BasePolicyID")))
        self.assertEqual(0, len(root.find(Q + "UpdatePolicySigners")))
        self.assertEqual(appcontrol.VERSION, root.findtext(Q + "VersionEx"))
        self.assertEqual(len(options), len(set(options)))

    def test_verify_refuses_any_policy_without_audit_or_with_a_forbidden_option(self):
        good = appcontrol.policy_xml()
        audit = b"    <Rule>\n      <Option>Enabled:Audit Mode</Option>\n    </Rule>\n"
        self.assertIn(audit, good)
        cases = {
            "enforcing": good.replace(audit, b""),
            "scripts": good.replace(b"Disabled:Script Enforcement", b"Enabled:UMCI"),
            "flight": good.replace(audit, audit + audit.replace(b"Enabled:Audit Mode", b"Disabled:Flight Signing")),
            "id": good.replace(POLICY_ID.encode(), OTHER.encode()),
            "signed": good.replace(b"<UpdatePolicySigners>\n  </UpdatePolicySigners>",
                                   b'<UpdatePolicySigners><UpdatePolicySigner SignerId="X"/></UpdatePolicySigners>'),
            "entity": b"<!DOCTYPE x [<!ENTITY a 'b'>]>" + good,
        }
        for name, data in cases.items():
            with self.subTest(name=name), self.assertRaises(Invalid):
                appcontrol.verify(data)

    def test_no_code_path_can_produce_a_policy_without_the_audit_option(self):
        """Source-level: the builder takes no argument, only it emits rule options, and it verifies what it emits."""
        self.assertEqual([], list(inspect.signature(appcontrol.policy_xml).parameters))
        self.assertIn(appcontrol.AUDIT, appcontrol.OPTION_NAMES)
        self.assertIsInstance(appcontrol.OPTIONS, tuple)
        self.assertFalse(set(appcontrol.OPTION_NAMES) & {n for _, n in appcontrol.NEVER})
        source = Path(appcontrol.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        emitters = [f.name for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
                    and any(isinstance(c, ast.Constant) and isinstance(c.value, str) and "<Option>" in c.value
                            for c in ast.walk(f))]
        self.assertEqual(["policy_xml"], emitters)
        body = next(f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name == "policy_xml")
        self.assertIn("verify", {c.func.id for c in ast.walk(body) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)})
        # OPTIONS and OPTION_NAMES are bound once and never reassigned or mutated anywhere.
        assigned = [t.id for n in ast.walk(tree) if isinstance(n, (ast.Assign, ast.AugAssign))
                    for t in (n.targets if isinstance(n, ast.Assign) else [n.target]) if isinstance(t, ast.Name)]
        self.assertEqual(1, assigned.count("OPTIONS"))
        self.assertEqual(1, assigned.count("OPTION_NAMES"))
        controls = ast.parse(Path(win.__file__).read_text(encoding="utf-8"))
        strings = [c.value for c in ast.walk(controls) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
        for fragment in ("<SiPolicy", "<Option>", "<Rule>", "Set-RuleOption", "Disabled:Flight Signing", "New-CIPolicy",
                         "Enabled:Audit Mode"):
            with self.subTest(fragment=fragment):
                self.assertFalse([t for t in strings if fragment in t])  # the control module builds no policy text
        named = lambda node, name: (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                                    and node.func.attr == name and isinstance(node.func.value, ast.Name)
                                    and node.func.value.id == "appcontrol")
        self.assertEqual(1, sum(1 for n in ast.walk(controls) if named(n, "policy_xml")))
        write = next(f for f in ast.walk(controls) if isinstance(f, ast.FunctionDef) and f.name == "appcontrol_write")
        built = [n.lineno for n in ast.walk(write) if named(n, "policy_xml")]
        checked = [n.lineno for n in ast.walk(write) if named(n, "verify")]
        convert = [c.lineno for c in ast.walk(write) if isinstance(c, ast.Constant) and isinstance(c.value, str)
                   and "ConvertFrom-CIPolicy" in c.value]
        self.assertTrue(built and checked and convert)
        self.assertLess(built[0], checked[0])
        self.assertLess(checked[0], convert[0])
        self.assertEqual(["audit"], win.all_controls()[win.APPCONTROL]["modes"])

    def test_the_module_imports_and_calls_nothing_that_could_change_windows(self):
        """ast, not words: the whole module (builder and learner) can read and compute, never run, write or enforce."""
        tree = ast.parse(Path(appcontrol.__file__).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported |= {"." * node.level + (node.module or "") + ":" + a.name for a in node.names}
        self.assertEqual({"collections:OrderedDict", "datetime:datetime", "datetime:timezone", "hashlib", "os", "re", "time",
                          "xml.etree.ElementTree", ".:journal", ".codec:Invalid", ".codec:timestamp", ".__main__:malformed",
                          "sqlite3", "tempfile", ".codec:canonical", ".codec:parse", ".retention:load_prefix",
                          ".config:validate_appcontrol"},
                         imported)
        # The only writes: full_report's own temporary folder and SQLite database, nowhere else.
        scratch = {"connect", "TemporaryDirectory"}
        outside = [n for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name != "full_report"
                   for n in ast.walk(f) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in scratch]
        self.assertEqual([], outside)
        report = next(f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name == "full_report")
        self.assertEqual(scratch, {n.func.attr for n in ast.walk(report) if isinstance(n, ast.Call)
                                   and isinstance(n.func, ast.Attribute)} & scratch)
        builtins = {"exec", "eval", "compile", "__import__", "open", "getattr", "setattr", "globals", "vars"}
        methods = {"system", "popen", "startfile", "Popen", "run", "call", "check_call", "check_output", "import_module",
                   "spawnv", "execv", "open", "write_text", "write_bytes", "unlink", "remove", "rename", "mkdir", "rmdir",
                   "kill", "ShellExecuteW", "CreateProcessW", "load_module", "exec_module", "write", "environ", "getenv"}
        calls = [n.func for n in ast.walk(tree) if isinstance(n, ast.Call)]
        self.assertEqual(set(), {f.id for f in calls if isinstance(f, ast.Name)} & builtins)
        self.assertEqual(set(), {f.attr for f in calls if isinstance(f, ast.Attribute)} & methods)
        # the only os calls: the existence test for new journal segments, and full_report's database path
        self.assertEqual({"lexists", "join"},{f.attr for f in calls if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Attribute)
                                       and isinstance(f.value.value, ast.Name) and f.value.value.id == "os"})

    def test_verify_pins_the_exact_policy_and_refuses_each_malformed_variant(self):
        good = appcontrol.policy_xml()
        self.assertEqual("6e29caa70c484264fca60b39a3bbceead649c6ede1425829985f4f4d8c22f728", appcontrol.POLICY_XML_SHA256)
        self.assertEqual(appcontrol.POLICY_XML_SHA256, hashlib.sha256(good).hexdigest())
        self.assertEqual(list(appcontrol.OPTION_NAMES), appcontrol.verify(good))
        audit = b"    <Rule>\n      <Option>Enabled:Audit Mode</Option>\n    </Rule>\n"
        self.assertIn(audit, good)
        cases = {
            "audit nested in an unknown element": good.replace(audit, b"").replace(
                b"  </Rules>", b"    <Extra>\n" + audit + b"    </Extra>\n  </Rules>"),
            "two options in one rule": good.replace(audit, b"    <Rule>\n      <Option>Enabled:Audit Mode</Option>\n"
                                                    b"      <Option>Enabled:Dynamic Code Security</Option>\n    </Rule>\n"),
            "HvciOptions 2": good.replace(b"<HvciOptions>0</HvciOptions>", b"<HvciOptions>2</HvciOptions>"),
            "changed PolicyTypeID": good.replace(b"  <PlatformID>", b"  <PolicyTypeID>{A244370E-44C9-4C06-B551-F6016E563076}"
                                                 b"</PolicyTypeID>\n  <PlatformID>"),
            "supplemental type": good.replace(b'PolicyType="Base Policy"', b'PolicyType="Supplemental Policy"'),
            "a harmless-looking text change": good.replace(b"Wardbook audit (", b"Wardbook Audit ("),
            "trailing byte": good + b"\n",
        }
        for name, data in cases.items():
            with self.subTest(name=name), self.assertRaises(Invalid):
                appcontrol.verify(data)
        with self.assertRaisesRegex(Invalid, "exact"):
            appcontrol.verify(cases["a harmless-looking text change"])

    @unittest.skipUnless((SCHEMAS / "ExamplePolicies" / "AllowMicrosoft.xml").is_file(), "Microsoft template not present")
    def test_policy_is_the_allow_microsoft_template_with_only_the_documented_changes(self):
        template = ET.parse(SCHEMAS / "ExamplePolicies" / "AllowMicrosoft.xml").getroot()
        ours = ET.fromstring(appcontrol.policy_xml())
        def shape(node):
            return (node.tag, sorted(node.attrib.items()), (node.text or "").strip(), [shape(c) for c in node])
        for part in ("EKUs", "FileRules", "Signers", "SigningScenarios", "UpdatePolicySigners", "CiSigners", "HvciOptions", "PlatformID"):
            with self.subTest(part=part):
                self.assertEqual(shape(template.find(Q + part)), shape(ours.find(Q + part)))
        settings = lambda root: [(s.get("Provider"), s.get("ValueName")) for s in root.iter(Q + "Setting")]
        self.assertEqual(settings(template), settings(ours))
        allhost = lambda root: shape(next(s for s in root.iter(Q + "Setting") if s.get("Provider") == "AllHostIds"))
        self.assertEqual(allhost(template), allhost(ours))
        self.assertEqual(appcontrol.TEMPLATE["version"], template.findtext(Q + "VersionEx"))
        theirs = set(self.options(ET.tostring(template)))
        self.assertEqual(set(appcontrol.REMOVED_FROM_TEMPLATE), theirs - set(appcontrol.OPTION_NAMES))
        self.assertEqual(set(appcontrol.ADDED_TO_TEMPLATE), set(appcontrol.OPTION_NAMES) - theirs)

    @unittest.skipUnless((SCHEMAS / "cipolicy.xsd").is_file(), "Microsoft policy schema not present")
    def test_every_option_name_is_one_the_schema_enumerates(self):
        names = set(re.findall(r'<xs:enumeration value="((?:Enabled|Disabled|Required|Allowed):[^"]+)"',
                               (SCHEMAS / "cipolicy.xsd").read_text(encoding="utf-8")))
        for name in appcontrol.OPTION_NAMES + tuple(n for _, n in appcontrol.NEVER):
            with self.subTest(name=name):
                self.assertIn(name, names)

    def test_description_is_what_the_owner_signs(self):
        d = appcontrol.description()
        self.assertEqual(appcontrol.policy_sha256(), d["xml_sha256"])
        self.assertIn("3 Enabled:Audit Mode", d["rule_options"])
        self.assertIn("4 Disabled:Flight Signing", d["never_set"])
        self.assertIn("blocks", d)


class LearnerTest(unittest.TestCase):
    def test_audit_events_are_grouped_and_linked_to_their_signature_details(self):
        x = Xml()
        events = decode([x.loaded(when(5)),
                         x.audit(when(3), TOOL, activity(1)), x.signature(when(3), activity(1), 0),
                         x.signature(when(2), activity(2), 0), x.audit(when(2), TOOL, activity(2)),  # 3089 first
                         x.audit(when(0, hours=1), GAME, activity(3)), x.signature(when(0, hours=1), activity(3), 2),
                         x.audit(when(1), TOOL, activity(4), policy=OTHER)])
        self.assertEqual({"would_block", "signature_information", "policy_loaded"}, {e["action"] for e in events})
        report = learn(events).report(NOW)
        tool = entry(report, TOOL)
        # The hash now flows in: an unsigned file is proposed by hash (never by path); its two events are one file.
        self.assertEqual(("not_signed", "would-allow-with-rule", 2, "ab" * 32),
                         (tool["signer_status"], tool["status"], tool["events"], tool["sha256"]))
        self.assertEqual({"level": "Hash", "sha256": "ab" * 32, "file": "tool.exe"}, tool["proposed_rule"])
        self.assertTrue(tool["user_writable"])
        self.assertIn("never proposed by path", " ".join(tool["reasons"]))
        self.assertEqual((when(3)[:19], when(2)[:19]), (tool["first_seen"][:19], tool["last_seen"][:19]))
        game = entry(report, GAME)
        # signature count 2 but no verification result recorded: not valid, so by hash only
        self.assertEqual(("unknown", False, None), (game["signer_status"], game["admin_only_folder"], game["user_writable"]))
        self.assertIn("Program Files: administrator-only only assumed", " ".join(game["reasons"]))
        self.assertEqual("Hash", game["proposed_rule"]["level"])
        self.assertIn("verification result not recorded", " ".join(game["signature_notes"]))
        other = [e for e in report["entries"] if e["policy_id"] == OTHER]
        self.assertEqual(1, len(other))
        self.assertIn("which wardbook did not create", " ".join(other[0]["reasons"]))
        self.assertIsNone(other[0]["proposed_rule"])
        self.assertEqual(["Hash"], [r["level"] for r in report["proposed_rules"]])  # one hash shared by both files
        self.assertEqual(2, report["proposed_rules"][0]["files"])
        self.assertEqual(when(5)[:19], report["policy"]["last_loaded"][:19])
        self.assertEqual(("audit", "nothing; report only"), (report["mode"], report["blocks"]))
        self.assertEqual(1, report["would_block_24h"])  # GAME, 1 h ago; the event exactly 24 h ago is outside
        self.assertFalse(any(e["approved"] for e in report["entries"]))

    def test_the_names_a_real_3076_carries_reach_the_record_and_the_report(self):
        """A lab export of a real 3076 names its fields "File Name", "Process Name" and PolicyGUID; its PolicyID is not
        a GUID. Made-up values."""
        x = Xml()
        real = x.event(3076, when(1), activity(30), **{
            "FileNameLength": "60", "File Name": TOOL, "ProcessNameLength": "50",
            "Process Name": "\\Device\\HarddiskVolume3\\Windows\\explorer.exe", "SHA256 Hash": "cd" * 32,
            "PolicyName": "Wardbook audit", "PolicyID": "audit-1", "PolicyGUID": POLICY_ID})
        [ev] = decode([real])
        self.assertEqual({"path": TOOL, "image": "\\Device\\HarddiskVolume3\\Windows\\explorer.exe",
                          "policy_id": POLICY_ID.strip("{}").lower(), "sha256": "cd" * 32,
                          "activity_id": activity(30)}, ev["fields"])  # nothing flagged, nothing dropped
        row = entry(learn([ev]).report(NOW), TOOL)
        self.assertEqual((POLICY_ID, True, "cd" * 32, "tool.exe"),
                         (row["policy_id"], row["wardbook_policy"], row["sha256"], row["file"]))
        self.assertEqual("\\Device\\HarddiskVolume3\\Windows\\explorer.exe", row["last_caller"])
        self.assertEqual({"level": "Hash", "sha256": "cd" * 32, "file": "tool.exe"}, row["proposed_rule"])

    def test_a_would_block_event_with_no_file_is_flagged_on_the_record(self):
        x = Xml()
        [ev] = decode([x.event(3076, when(1), activity(31), PolicyGUID=POLICY_ID)])
        self.assertEqual("path_missing", ev["fields"]["abnormal"])
        self.assertEqual("(file not recorded)", learn([ev]).report(NOW)["entries"][0]["file"])

    def test_proposals_by_publisher_or_hash_never_by_path(self):
        x = Xml()
        events = decode(signed(x, 3) + [x.audit(when(2), TOOL, activity(20)), x.signature(when(2), activity(20), 1, PUB, ISSUER, "21", PTBS, ITBS),
                                        x.audit(when(2), BUILD, activity(21), sha=None), x.signature(when(2), activity(21), 0)])
        report = learn(events).report(NOW)
        for i in range(3):
            self.assertEqual({"level": "Publisher", "publisher": PUB, "issuer": ISSUER, "file": f"f{i}.exe",
                              "publisher_tbs": PTBS, "issuer_tbs": ITBS, "files_covered": 3,
                              "min_files": appcontrol.MIN_PUBLISHER_FILES},
                             entry(report, path_of(i))["proposed_rule"])
        tool = entry(report, TOOL)
        self.assertEqual(("would-allow-with-rule", "Hash", "invalid"), (tool["status"], tool["proposed_rule"]["level"],
                                                                         tool["signer_status"]))
        self.assertIn("verification error 21", " ".join(tool["reasons"]))
        self.assertEqual(["Publisher", "Hash"], sorted((r["level"] for r in report["proposed_rules"]), reverse=True))
        self.assertEqual(3, next(r for r in report["proposed_rules"] if r["level"] == "Publisher")["files_covered"])
        self.assertNotIn("Path", json.dumps(report["proposed_rules"]))
        self.assertTrue(all(r["status"] == "proposed" and r["approved"] is False for r in report["proposed_rules"]))
        zone = report["developer_zone"]
        self.assertEqual([{"folder": "D:\\dev\\app", "files": 1, "events": 1}], zone["candidates"])
        self.assertIn("not built", zone["status"])
        self.assertFalse(zone["applied"])
        inside = learn(events).report(NOW, developer_zone="D:\\dev")
        self.assertEqual(1, inside["developer_zone"]["files_inside"])
        self.assertIn("developer zone", " ".join(entry(inside, BUILD)["reasons"]))
        with self.assertRaises(Invalid):
            learn(events).report(NOW, developer_zone="dev")

    def test_floods_hit_caps_that_are_counted(self):
        x = Xml()
        parts = [x.audit(when(0, minutes=i % 50), f"\\Device\\HarddiskVolume3\\Users\\u\\AppData\\Local\\Temp\\f{i}.exe",
                         activity(i)) for i in range(12)]
        parts += [x.signature(when(0), activity(100 + i), 0) for i in range(9)]
        with patch.object(appcontrol, "MAX_ENTRIES", 5), patch.object(appcontrol, "MAX_ACTIVITIES", 4):
            learner = learn(decode(parts))
            report = learner.report(NOW)
        self.assertEqual(5, len(learner.entries))
        # a full table makes room for a new file: the least-evidence entry is evicted and counted, nothing is untracked
        self.assertEqual((7, 7, 0, 0), (learner.limits["entries_evicted"], learner.limits["entries_evicted_events"],
                                        learner.limits["entries_untracked"], learner.limits["entries_untracked_events"]))
        self.assertTrue(any(e.path.endswith("f11.exe") for e in learner.entries.values()))  # the newest file is tracked
        self.assertEqual(8, learner.limits["file_links_evicted"])  # 12 file links, cap 4
        self.assertEqual(5, learner.limits["signature_links_evicted"])  # 9 unmatched signatures, cap 4
        self.assertEqual(12, report["would_block_24h"])  # counted even when the file is not tracked
        self.assertEqual(5, report["limits"]["caps"]["entries"])

    def test_hostile_strings_stay_bounded_data(self):
        x = Xml()
        long = "\\Device\\HarddiskVolume3\\Users\\u\\" + "A" * 3000 + ".exe"
        odd = "\\Device\\HarddiskVolume3\\Users\\u\\\u202egnp.exe<script>alert(1)</script>"
        events = decode([x.audit(when(1), long, activity(1)), x.audit(when(1), odd, activity(2)),
                         x.event(3076, when(1), activity(3), FileNameBuffer="\\Device\\x\x01y.exe", PolicyID="not-a-guid")])
        learner = learn(events)
        report = learner.report(NOW)
        self.assertEqual(3, len(report["entries"]))
        self.assertTrue(all(len(e["path"]) <= appcontrol.TEXT for e in report["entries"] if e["path"]))
        flagged = [e for e in report["entries"] if "escaped on recording" in " ".join(e["reasons"])]
        self.assertGreaterEqual(len(flagged), 1)
        block = programs_app_control(learner, NOW, active=True)
        snapshot(block)
        drive = "C:" + odd[len("\\Device\\HarddiskVolume3"):]  # the drive form, the recorded form apart (P6b)
        self.assertIn((drive[:300], odd[:300]), [(p["path"], p["recorded_path"]) for p in block["pending"]])

    def test_advance_equals_a_fresh_seed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "journal"
            journal.init(root)
            x = Xml()
            journal.append(root, decode([x.loaded(when(4)), x.audit(when(3), TOOL, activity(1))]))
            running = Learner.seed(root, clock=NOW.timestamp)
            journal.append(root, decode([x.signature(when(3), activity(1), 0), x.audit(when(1), GAME, activity(2))]))
            journal.append(root, decode([x.signature(when(1), activity(2), 1), x.audit(when(0, hours=2), TOOL, activity(3)),
                                         x.audit(when(0, hours=1), TOOL, activity(9), code=3077)]))
            running.advance(root)
            fresh = Learner.seed(root, clock=NOW.timestamp)
            self.assertEqual(canonical(fresh.report(NOW)), canonical(running.report(NOW)))
            self.assertEqual(programs_app_control(fresh, NOW), programs_app_control(running, NOW))
            report = fresh.report(NOW)
            self.assertEqual("not_signed", entry(report, TOOL)["signer_status"])
            self.assertEqual(1, report["blocked_24h"])
            self.assertIn("an enforcing policy is active", " ".join(entry(report, TOOL)["reasons"]))


class PublisherRuleTest(unittest.TestCase):
    """A publisher rule would allow everything the publisher signs: strict conditions, otherwise hash, otherwise nothing."""

    def report(self, parts):
        return learn(decode(parts)).report(NOW)

    def levels(self, report):
        return sorted({e["proposed_rule"]["level"] for e in report["entries"] if e["proposed_rule"]})

    def test_valid_signature_and_publisher_gives_a_publisher_proposal_with_issuer_and_file_count(self):
        self.assertEqual(3, appcontrol.MIN_PUBLISHER_FILES)
        report = self.report(signed(Xml(), 4))
        self.assertEqual(4, len(report["entries"]))
        for e in report["entries"]:
            self.assertEqual(("valid", "would-allow-with-rule", [PUB]), (e["signer_status"], e["status"], e["publishers"]))
            self.assertEqual(("Publisher", ISSUER, 4), (e["proposed_rule"]["level"], e["proposed_rule"]["issuer"],
                                                        e["proposed_rule"]["files_covered"]))
            self.assertIn("everything this certificate signs", " ".join(e["reasons"]))
        self.assertEqual(1, len(report["proposed_rules"]))
        self.assertEqual((4, 3), (report["proposed_rules"][0]["files"], report["limits"]["publisher_rule_min_files"]))

    def test_never_from_fewer_than_the_threshold_of_files_even_seen_many_times(self):
        x = Xml()
        report = self.report(signed(x, 2))
        self.assertEqual(["Hash"], self.levels(report))
        self.assertIn("needs at least 3", " ".join(report["entries"][0]["reasons"]))
        again = self.report(signed(x, 1) + signed(x, 1) * 5)  # one file, six events
        self.assertEqual(1, len(again["entries"]))
        self.assertEqual(6, again["entries"][0]["events"])
        self.assertEqual(["Hash"], self.levels(again))
        no_hash = self.report(signed(x, 2, hashed=False))
        self.assertEqual((["would-block"], []), (sorted({e["status"] for e in no_hash["entries"]}), no_hash["proposed_rules"]))
        self.assertIn("no file hash recorded", " ".join(no_hash["entries"][0]["reasons"]))

    def test_publisher_issuer_pairs_are_counted_apart(self):
        x = Xml()
        report = self.report(signed(x, 2) + signed(x, 2, issuer="Other CA", itbs="cc" * 32, start=2))
        self.assertEqual(["Hash"], self.levels(report))

    def test_verification_error_not_zero_is_by_hash_only(self):
        for error in ("21", "00", "1"):
            with self.subTest(error=error):
                report = self.report(signed(Xml(), 3, error=error))
                self.assertEqual({"invalid"},{e["signer_status"] for e in report["entries"]})
                self.assertEqual(["Hash"], self.levels(report))
                self.assertEqual([[]], [e["publishers"] for e in report["entries"]][:1])
        none = self.report(signed(Xml(), 3, error=None))
        self.assertEqual((["unknown"], ["Hash"]), (sorted({e["signer_status"] for e in none["entries"]}), self.levels(none)))

    def test_signature_count_zero_is_not_signed_even_with_a_publisher_and_error_zero(self):
        report = self.report(signed(Xml(), 3, sig_count=0))
        self.assertEqual({"not_signed"}, {e["signer_status"] for e in report["entries"]})
        self.assertEqual(["Hash"], self.levels(report))

    def test_salvaged_or_abnormal_publisher_is_never_a_publisher_rule(self):
        for name in ("A" * 300, "Game​ Studio Ltd"):
            with self.subTest(name=name[:12]):
                report = self.report(signed(Xml(), 3, publisher=name))
                self.assertEqual({"unknown"}, {e["signer_status"] for e in report["entries"]})
                self.assertEqual(["Hash"], self.levels(report))
                self.assertIn("flagged", " ".join(report["entries"][0]["reasons"]))
        report = self.report(signed(Xml(), 3, issuer="C" * 300))
        self.assertEqual(["Hash"], self.levels(report))
        # the same checks in the learner, for a record that names the problem itself
        x = Xml()
        events = decode(signed(x, 3))
        for ev in events:
            if ev["action"] == "signature_information":
                ev["fields"]["abnormal"] = "publisher"
        self.assertEqual(["Hash"], self.levels(learn(events).report(NOW)))

    def test_no_signature_details_at_all_is_a_hash_proposal(self):
        x = Xml()
        report = self.report([x.audit(when(2), path_of(i), activity(i + 1), sha=f"{i + 1:064x}") for i in range(4)])
        self.assertEqual({"unknown"}, {e["signer_status"] for e in report["entries"]})
        self.assertEqual(["Hash"], self.levels(report))
        self.assertEqual(4, len(report["proposed_rules"]))

    def test_no_hash_and_no_valid_signature_stays_would_block_with_the_reason(self):
        x = Xml()
        bad = x.audit(when(2), path_of(1), activity(2), sha="not-a-hash")
        report = self.report([x.audit(when(2), path_of(0), activity(1), sha=None), bad,
                              x.signature(when(2), activity(2), 0)])
        self.assertEqual(["would-block"] * 2, [e["status"] for e in report["entries"]])
        self.assertEqual([None, None], [e["proposed_rule"] for e in report["entries"]])
        self.assertEqual([], report["proposed_rules"])
        self.assertIn("no valid file hash recorded", " ".join(report["entries"][0]["reasons"]))
        dropped = [e for e in report["entries"] if e["path"] == path_of(1)][0]
        self.assertIn("hash was invalid and was dropped", " ".join(dropped["reasons"]))
        self.assertEqual(2, report["counts"]["would-block"])

    def test_same_path_with_two_hashes_is_two_files(self):
        x = Xml()
        report = self.report([x.audit(when(2), TOOL, activity(1), sha="aa" * 32), x.audit(when(1), TOOL, activity(2), sha="bb" * 32),
                              x.audit(when(0, hours=1), TOOL, activity(3), sha="aa" * 32)])
        rows = [e for e in report["entries"] if e["path"] == TOOL]
        self.assertEqual({"aa" * 32: 2, "bb" * 32: 1}, {e["sha256"]: e["events"] for e in rows})
        self.assertEqual({"aa" * 32, "bb" * 32}, {r["sha256"] for r in report["proposed_rules"]})

    def test_look_alike_publisher_names_are_flagged_and_proposed_by_hash_only(self):
        x = Xml()
        fake = PUB.replace("a", "а")  # Cyrillic a: prints like the real name
        for name in (fake, " " + PUB, PUB.replace(" ", "  ")):
            with self.subTest(name=ascii(name)):
                report = self.report(signed(x, 3, publisher=name))
                self.assertEqual(["Hash"], self.levels(report))
                self.assertEqual({"unknown"}, {e["signer_status"] for e in report["entries"]})
                self.assertTrue(all(e["signature_notes"] and e["publishers"] == [] for e in report["entries"]))
                self.assertIn("look-alike", " ".join(report["entries"][0]["reasons"]))
        # look-alikes never count toward the real publisher's coverage
        mixed = self.report(signed(x, 2) + signed(x, 3, publisher=fake, start=2))
        self.assertEqual(["Hash"], self.levels(mixed))
        three = self.report(signed(x, 3) + signed(x, 3, publisher=fake, start=3))
        self.assertEqual(3, len([e for e in three["entries"] if e["proposed_rule"]["level"] == "Publisher"]))
        self.assertEqual(3, three["proposed_rules"][0]["files_covered"])


class CertificateIdentityTest(unittest.TestCase):
    """A publisher is its certificate, not its display name; signature state belongs to a file (its hash)."""

    def report(self, parts, **kw):
        return learn(decode(parts), **kw).report(NOW)

    def test_a_copied_name_with_another_certificate_never_joins_the_publisher(self):
        x = Xml()
        report = self.report(signed(x, 3) + signed(x, 1, start=3, ptbs="ee" * 32))
        imposter = entry(report, path_of(3))
        self.assertEqual(("valid", "Hash", [PUB]), (imposter["signer_status"], imposter["proposed_rule"]["level"],
                                                    imposter["publishers"]))
        self.assertIn("needs at least 3", " ".join(imposter["reasons"]))
        rules = [r for r in report["proposed_rules"] if r["level"] == "Publisher"]
        self.assertEqual([(3, 3, PTBS)], [(r["files"], r["files_covered"], r["publisher_tbs"]) for r in rules])

    def test_without_certificate_hashes_there_is_no_publisher_proposal(self):
        for ptbs, itbs in ((None, None), (PTBS, None), (None, ITBS)):
            with self.subTest(ptbs=ptbs, itbs=itbs):
                report = self.report(signed(Xml(), 3, ptbs=ptbs, itbs=itbs))
                self.assertEqual({"unknown"}, {e["signer_status"] for e in report["entries"]})
                self.assertEqual({"Hash"}, {e["proposed_rule"]["level"] for e in report["entries"]})
                self.assertIn("certificate hashes not recorded", " ".join(report["entries"][0]["signature_notes"]))

    def test_a_file_without_a_hash_is_never_verified(self):
        report = self.report(signed(Xml(), 3, hashed=False))
        self.assertEqual({("unknown", "would-block")}, {(e["signer_status"], e["status"]) for e in report["entries"]})
        self.assertIn("no file hash recorded", " ".join(report["entries"][0]["signature_notes"]))
        self.assertEqual([], report["proposed_rules"])

    def test_signature_state_does_not_carry_from_one_hash_to_another_at_the_same_path(self):
        x = Xml()
        parts = signed(x, 3) + [x.audit(when(1), path_of(0), activity(50), sha="ff" * 32), x.signature(when(1), activity(50), 0),
                                x.audit(when(0, hours=1), path_of(0), activity(51), sha=None)]
        report = self.report(parts)
        rows = {e["sha256"]: e for e in report["entries"] if e["path"] == path_of(0)}
        self.assertEqual({f"{1:064x}", "ff" * 32, None}, set(rows))
        self.assertEqual(("valid", "not_signed", "unknown"), (rows[f"{1:064x}"]["signer_status"], rows["ff" * 32]["signer_status"],
                                                              rows[None]["signer_status"]))
        self.assertEqual(("Publisher", "Hash", None), (rows[f"{1:064x}"]["proposed_rule"]["level"],
                                                       rows["ff" * 32]["proposed_rule"]["level"], rows[None]["proposed_rule"]))
        self.assertEqual([], rows["ff" * 32]["publishers"])


class SlotTest(unittest.TestCase):
    """The file table never lets throwaway files hide real ones, and says what it dropped."""

    def test_a_full_table_evicts_the_least_evidence_and_keeps_protected_entries(self):
        x = Xml()
        parts = signed(x, 3)  # protected: their certificate covers three files
        parts += [x.audit(when(days=d), TOOL, activity(60 + d), sha="dd" * 32) for d in (3, 2, 1)]  # protected: three days
        parts += [x.audit(when(0, minutes=40 - i), f"\\Device\\HarddiskVolume3\\Users\\owner\\AppData\\Local\\Temp\\t{i}.exe",
                          activity(100 + i), sha=f"{0x1000 + i:064x}") for i in range(20)]
        with patch.object(appcontrol, "MAX_ENTRIES", 8):
            learner = learn(decode(parts))
        paths = {e.path for e in learner.entries.values()}
        self.assertEqual(8, len(paths))
        self.assertTrue({path_of(0), path_of(1), path_of(2), TOOL} <= paths)
        self.assertEqual({f"\\Device\\HarddiskVolume3\\Users\\owner\\AppData\\Local\\Temp\\t{i}.exe" for i in range(16, 20)},
                         paths - {path_of(0), path_of(1), path_of(2), TOOL})  # the newest four survive
        self.assertEqual((16, 16, 0, 0), (learner.limits["entries_evicted"], learner.limits["entries_evicted_events"],
                                          learner.limits["entries_untracked"], learner.limits["entries_untracked_events"]))
        report = learner.report(NOW)
        self.assertEqual((16, 0), (report["limits"]["entries_evicted"], report["limits"]["entries_untracked"]))
        self.assertEqual(3, report["limits"]["protected_days"])

    def test_when_every_entry_is_protected_a_new_file_is_counted_not_tracked(self):
        x = Xml()
        with patch.object(appcontrol, "MAX_ENTRIES", 3):
            learner = learn(decode(signed(x, 3) + [x.audit(when(0, minutes=1), TOOL, activity(70)),
                                                   x.audit(when(0, minutes=2), TOOL, activity(71))]))
        self.assertEqual(3, len(learner.entries))
        self.assertEqual((0, 1, 2), (learner.limits["entries_evicted"], learner.limits["entries_untracked"],
                                     learner.limits["entries_untracked_events"]))
        self.assertEqual(2, learner.report(NOW)["would_block_24h"])  # the untracked events are still counted per minute

    def test_report_and_panel_show_the_newest_unreviewed_first_never_alphabetical(self):
        x = Xml()
        old = [x.audit(when(2, minutes=i), f"\\Device\\HarddiskVolume3\\Users\\owner\\aaa\\f{i}.exe", activity(i + 1), sha=None)
               for i in range(10)]
        hashed = x.audit(when(0, minutes=0), "\\Device\\HarddiskVolume3\\Users\\owner\\bbb\\h.exe", activity(98))
        new = x.audit(when(0, minutes=1), "\\Device\\HarddiskVolume3\\Users\\owner\\zzz\\new.exe", activity(99), sha=None)
        with patch.object(appcontrol, "REPORT_ENTRIES", 5):
            learner = learn(decode(old + [hashed, new]))
            report = learner.report(NOW)
            block = programs_app_control(learner, NOW, True)
        self.assertEqual(["new.exe", "f0.exe", "f1.exe", "f2.exe", "f3.exe"], [e["file"] for e in report["entries"]])
        self.assertEqual((7, {"would-block": 6, "would-allow-with-rule": 1}),
                         (report["entries_omitted"], report["entries_omitted_by_status"]))
        snapshot(block)
        self.assertEqual("new.exe", block["pending"][0]["program"])
        self.assertIn("Not shown: 7 files", block["mode_note"])
        self.assertIn("Evicted 0, untracked 0", block["mode_note"])


def journal_of(folder, parts):
    """A real journal holding the events (appended in batches); its root."""
    Path(folder).mkdir(parents=True, exist_ok=True)
    root = Path(folder) / "journal"
    journal.init(root)
    for i in range(0, len(parts), 2000):
        assert journal.append(root, decode(parts[i:i + 2000]))["rejected"] == 0
    return root


PAYLOAD = "\\Device\\HarddiskVolume3\\Users\\owner\\AppData\\Local\\Temp\\payload.exe"


def stripped(rows):
    return [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows]


class HidingByVolumeTest(unittest.TestCase):
    """The reviewer's finding: volume may push a file out of the bounded table, never out of reach."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = temp.name

    def test_a_one_run_payload_evicted_by_2048_newer_files_is_in_the_uncapped_output(self):
        self.assertEqual(2048, appcontrol.MAX_ENTRIES)
        x = Xml()
        parts = [x.audit(when(1), PAYLOAD, activity(1), sha="ee" * 32), x.signature(when(1), activity(1), 0)]
        parts += [x.audit(when(0, minutes=i % 600), f"\\Device\\HarddiskVolume3\\Users\\owner\\Downloads\\n{i}.exe",
                          activity(10 + i), sha=f"{0x10000 + i:064x}") for i in range(2048)]
        root = journal_of(self.tmp, parts)
        learner = Learner.seed(root, clock=NOW.timestamp, system_volume=SYSTEM, devices=DEVICES)
        self.assertNotIn(PAYLOAD, {e.path for e in learner.entries.values()})  # gone from the bounded table
        report = learner.report(NOW)
        self.assertEqual(("partial", 1, appcontrol.SEE_ALL), (report["limits"]["status"], report["limits"]["entries_evicted"],
                                                              report["limits"]["see_all"]))
        self.assertIn("1 file(s) evicted", report["limits"]["reason"])
        self.assertIn(appcontrol.SEE_ALL, report["limits"]["reason"])
        block = programs_app_control(learner, NOW, None)
        snapshot(block)
        self.assertEqual((report["limits"]["reason"], "collected", 1), (block["reason"], block["status"], block["omitted"]["evicted"]))
        rows = list(appcontrol.full_report(root, NOW, system_volume=SYSTEM, devices=DEVICES))
        self.assertEqual(2049, len(rows))
        self.assertEqual(2049, len({(r["path"], r["sha256"]) for r in rows}))
        payload = next(r for r in rows if r["path"] == PAYLOAD)
        self.assertEqual(("ee" * 32, "not_signed", 1, 1, 0, when(1)[:19], when(1)[:19], True, "would-allow-with-rule"),
                         (payload["sha256"], payload["signer_status"], payload["events"], payload["days_seen"],
                          payload["blocked_events"], payload["first_seen"][:19], payload["last_seen"][:19],
                          payload["user_writable"], payload["status"]))

    def test_a_table_full_of_protected_files_is_stated_degraded_and_the_new_file_is_in_the_uncapped_output(self):
        x = Xml()
        parts = [x.audit(when(days=d), f"\\Device\\HarddiskVolume3\\Program Files\\V\\p{i}.exe", activity(i * 3 + d),
                         sha=f"{0x20000 + i:064x}") for i in range(2048) for d in (3, 2, 1)]
        parts.append(x.audit(when(0, hours=1), PAYLOAD, activity(99999), sha="ee" * 32))
        root = journal_of(self.tmp, parts)
        learner = Learner.seed(root, clock=NOW.timestamp, system_volume=SYSTEM, devices=DEVICES)
        self.assertEqual((2048, 0, 1, 1), (len(learner.entries), learner.limits["entries_evicted"],
                                           learner.limits["entries_untracked"], learner.limits["entries_untracked_events"]))
        limits = learner.report(NOW)["limits"]
        self.assertEqual("degraded", limits["status"])
        self.assertIn("full of 2048 protected files", limits["reason"])
        self.assertIn("no new file is tracked", limits["reason"])
        self.assertIn("1 not tracked (1 events)", limits["reason"])
        self.assertIn(appcontrol.SEE_ALL, limits["reason"])
        block = programs_app_control(learner, NOW, None)
        snapshot(block)
        self.assertEqual((limits["reason"], 1), (block["reason"], block["omitted"]["untracked"]))
        self.assertLessEqual(len(block["reason"]), 300)
        rows = list(appcontrol.full_report(root, NOW, system_volume=SYSTEM, devices=DEVICES))
        self.assertEqual(2049, len(rows))
        self.assertEqual(("ee" * 32, 1), next((r["sha256"], r["events"]) for r in rows if r["path"] == PAYLOAD))
        self.assertEqual({3}, {r["days_seen"] for r in rows if r["path"] != PAYLOAD})

    def test_degraded_as_soon_as_every_entry_is_protected_and_complete_otherwise(self):
        x = Xml()
        three_days = [x.audit(when(days=d), TOOL, activity(60 + d), sha="dd" * 32) for d in (3, 2, 1)]
        with patch.object(appcontrol, "MAX_ENTRIES", 4):
            learner = learn(decode(signed(x, 3) + three_days))
            self.assertEqual(("degraded", 0), (learner.report(NOW)["limits"]["status"], learner.limits["entries_untracked"]))
            self.assertIn("Degraded", programs_app_control(learner, NOW, True)["reason"])
            learner = learn(decode(signed(x, 3)))
            self.assertEqual(("complete", None), (learner.report(NOW)["limits"]["status"], learner.report(NOW)["limits"]["reason"]))
            self.assertIsNone(programs_app_control(learner, NOW, True)["reason"])

    def test_eviction_keeps_what_looks_worst_over_routine_signed_system_files(self):
        x = Xml()
        payload = [x.audit(when(3), PAYLOAD, activity(500), sha="ee" * 32), x.signature(when(3), activity(500), 0)]
        routine = []  # newer, each signed with its own verified certificate in Program Files: concern 0, never protected
        for i in range(6):
            routine += signed(x, 1, start=i, ptbs=f"{0xa0 + i:064x}")
        with patch.object(appcontrol, "MAX_ENTRIES", 4):
            learner = learn(decode(payload + routine))
        paths = {e.path for e in learner.entries.values()}
        self.assertIn(PAYLOAD, paths)  # oldest, yet kept: not signed and in a user-writable folder
        self.assertEqual(3, learner.limits["entries_evicted"])
        # Program Files is "not known": one point
        self.assertEqual((1, 2), (Learner.concern(next(e for e in learner.entries.values() if e.path == path_of(5))),
                                  Learner.concern(next(e for e in learner.entries.values() if e.path == PAYLOAD))))
        self.assertIn("looks least concerning", learner.report(NOW)["limits"]["eviction_order"])


class FullReportTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        scratch = self.tmp / "scratch"
        scratch.mkdir()
        self.scratch = scratch
        patcher = patch.object(tempfile, "tempdir", str(scratch))
        patcher.start()
        self.addCleanup(patcher.stop)

    def parts(self, n=40):
        """n files whose 3089 arrives only after ten newer files: with a small table it meets a file on disk."""
        x = Xml()
        parts = []
        for i in range(n):
            parts.append(x.audit(when(0, minutes=n - i), f"\\Device\\HarddiskVolume3\\Users\\owner\\w\\f{i}.exe", activity(i + 1),
                                 sha=f"{i + 1:064x}", code=3077 if i % 7 == 0 else 3076))
            if i >= 10:
                parts.append(x.signature(when(0, minutes=n - i), activity(i - 9), 0))
        parts += signed(x, 3, start=n)  # a publisher proposal across files
        return parts

    def test_the_uncapped_output_equals_the_capped_report_when_nothing_was_dropped(self):
        root = journal_of(self.tmp / "j", self.parts())
        rows = list(appcontrol.full_report(root, NOW, "C:\\Users\\owner\\w", SYSTEM, DEVICES))
        capped = Learner.seed(root, clock=NOW.timestamp, system_volume=SYSTEM, devices=DEVICES)
        self.assertEqual("complete", capped.report(NOW)["limits"]["status"])
        self.assertEqual(stripped(capped.rows("C:\\Users\\owner\\w")), rows)
        self.assertEqual(43, len(rows))
        with self.assertRaises(Invalid):
            list(appcontrol.full_report(root, NOW, "dev"))

    def test_memory_holds_at_most_the_table_cap_and_the_temporary_files_are_removed(self):
        root = journal_of(self.tmp / "j", self.parts())
        expected = stripped(Learner.seed(root, clock=NOW.timestamp, system_volume=SYSTEM, devices=DEVICES).rows(None))
        peaks = []
        original = appcontrol.Spill.flush
        def flush(learner):
            peaks.append(learner.peak)
            original(learner)
        with patch.object(appcontrol, "MAX_ENTRIES", 4), patch.object(appcontrol.Spill, "flush", flush):
            rows = appcontrol.full_report(root, NOW, system_volume=SYSTEM, devices=DEVICES)
            first = next(rows)
            self.assertEqual(1, len(list(self.scratch.iterdir())))  # its own folder while it runs
            rest = list(rows)
        self.assertEqual([4], peaks)
        self.assertEqual(expected, [first] + rest)  # nothing dropped, every 3089 merged, the same order
        self.assertEqual([], list(self.scratch.iterdir()))
        early = appcontrol.full_report(root, NOW, system_volume=SYSTEM, devices=DEVICES)
        next(early)
        early.close()  # abandoned by its reader: still removed
        self.assertEqual([], list(self.scratch.iterdir()))

    def test_hostile_strings_round_trip_as_data(self):
        x = Xml()
        long = "\\Device\\HarddiskVolume3\\Users\\owner\\" + "A" * 3000 + ".exe"
        odd = "\\Device\\HarddiskVolume3\\Users\\owner\\‮gnp.exe<script>alert(1)</script>\"'\\u0000"
        events = decode([x.audit(when(1), long, activity(1)), x.audit(when(1), odd, activity(2)),
                         x.signature(when(1), activity(2), 1, "Evil​ \"Corp\"\n", "<b>CA</b>", "0", PTBS, ITBS),
                         x.event(3076, when(1), activity(3), FileNameBuffer="\\Device\\x\x01y.exe", PolicyID="not-a-guid")])
        root = self.tmp / "j"
        journal.init(root)
        journal.append(root, events)
        rows = list(appcontrol.full_report(root, NOW, system_volume=SYSTEM, devices=DEVICES))
        self.assertEqual(stripped(Learner.seed(root, clock=NOW.timestamp, system_volume=SYSTEM, devices=DEVICES).rows(None)), rows)
        self.assertEqual(3, len(rows))
        self.assertIn(odd, [r["path"] for r in rows])
        self.assertTrue(all(len(r["path"]) <= appcontrol.TEXT for r in rows))
        for r in rows:
            self.assertEqual(r, json.loads(canonical(r)))


class LocationTest(unittest.TestCase):
    def location(self, path, system=SYSTEM, devices=DEVICES):
        learner = learn(decode([Xml().audit(when(1), path, activity(1))]), system_volume=system, devices=devices)
        return learner.location(next(iter(learner.entries.values())))

    def test_production_s_drive_letter_and_the_mapping_recognise_device_paths(self):
        """snapshot.system_volume gives "C:"; real events carry \\Device\\HarddiskVolumeN paths. Without the mapping
        the learner was blind: tree() was always None (reviewer's probe p10/volume.py)."""
        system32 = "\\Device\\HarddiskVolume3\\Windows\\System32\\x.exe"
        self.assertEqual((True, False), self.location(system32, system="C:"))
        self.assertEqual((False, True), self.location("\\Device\\HarddiskVolume3\\Windows\\Temp\\x.exe", system="C:"))
        learner = learn(decode([Xml().audit(when(1), GAME, activity(1), sha=None)]))
        self.assertEqual("program_files", learner.tree(next(iter(learner.entries.values()))))
        self.assertIn(appcontrol.PROGRAM_FILES_ASSUMED, entry(learner.report(NOW), GAME)["reasons"])
        self.assertEqual((False, None), self.location(system32, system="D:"))  # another drive's volume

    def test_without_the_device_names_nothing_is_judged_and_the_report_says_so(self):
        x = Xml()
        parts = [x.audit(when(1), "\\Device\\HarddiskVolume3\\Windows\\System32\\x.exe", activity(1), sha=None),
                 x.audit(when(1), "\\Device\\HarddiskVolume3\\Program Files\\Tool\\bin\\t.exe", activity(2), sha=None),
                 x.audit(when(1), BUILD, activity(3), sha=None)]
        for devices, problem, why in ((None, "OSError: [WinError 5] Access is denied", "OSError: [WinError 5] Access is denied"),
                                      ({"d:": DEVICES["d:"]}, None, "the system drive has no hard-disk volume device name"),
                                      (None, None, "no reader was given")):
            with self.subTest(why=why):
                learner = learn(decode(parts), devices=devices, problem=problem)
                report = learner.report(NOW)
                self.assertEqual({"recognised": False, "reason": appcontrol.UNRECOGNISED.format(why=why),
                                  "letters_not_read": [], "limits": appcontrol.LOOKUP_LIMITS},
                                 report["system_folders"])
                self.assertEqual(([], 0), (report["developer_zone"]["candidates"], report["developer_zone"]["candidates_omitted"]))
                self.assertFalse(any(e["admin_only_folder"] for e in report["entries"]))
                block = programs_app_control(learner, NOW, True)
                self.assertTrue(block["mode_note"].startswith(appcontrol.PANEL_UNRECOGNISED))
        self.assertEqual({"recognised": True, "reason": None, "letters_not_read": [], "limits": appcontrol.LOOKUP_LIMITS},
                         learn(decode(parts)).report(NOW)["system_folders"])

    def test_read_devices_states_a_failure_and_never_hides_it(self):
        def refused():
            raise OSError(5, "Access is denied")
        self.assertEqual((None, "OSError: [Errno 5] Access is denied"), appcontrol.read_devices(refused))
        self.assertEqual((DEVICES, None), appcontrol.read_devices(lambda: DEVICES))
        self.assertEqual((None, "not on Windows"), appcontrol.read_devices(lambda: None))
        self.assertEqual((None, "no reader was given"), appcontrol.read_devices(None))
        with self.assertRaises(Invalid):
            Learner(system_volume="C:", devices={"C:": "\\Device\\HarddiskVolume3"})  # not the case-folded form

    def test_only_files_directly_in_the_allow_listed_windows_folders_of_the_system_volume_are_administrator_only(self):
        for tail in ("Windows\\System32\\cmd.exe", "Windows\\explorer.exe", "WINDOWS\\SysWOW64\\x.dll",
                     "Windows\\System32\\wbem\\WmiPrvSE.exe", "Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"):
            with self.subTest(tail=tail):
                self.assertEqual((True, False), self.location("\\Device\\HarddiskVolume3\\" + tail))
        self.assertEqual((True, False), self.location("C:\\Windows\\System32\\cmd.exe", system="c:"))
        self.assertEqual((False, None), self.location("\\Device\\HarddiskVolume4\\Windows\\System32\\cmd.exe"))  # not the system volume
        self.assertEqual((False, None), self.location("\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe", system=None))
        # Program Files: administrator-only only by its name, never verified: not known
        self.assertEqual((False, None), self.location(GAME))
        self.assertEqual((False, None), self.location("C:\\Program Files\\Game\\game.exe", system="c:"))
        self.assertEqual((False, None), self.location(GAME, system="C:"))   # the same volume through the mapping: Program Files
        with self.assertRaises(Invalid):
            Learner(system_volume="C:\\Windows")

    def test_every_other_folder_inside_the_windows_tree_is_user_writable(self):
        for tail in ("Windows\\Tasks\\x.exe", "Windows\\Temp\\x.exe", "Windows\\tracing\\x.exe", "Windows\\System32\\FxsTmp\\x.exe",
                     "Windows\\System32\\spool\\drivers\\color\\x.dll", "Windows\\System32\\Tasks_Migrated\\x.exe",
                     "windows\\system32\\TASKS\\sub\\x.exe", "Windows\\debug\\WIA\\x.exe", "Windows\\PLA\\x.exe",
                     "Windows\\System32\\Microsoft\\Crypto\\RSA\\MachineKeys\\x.exe", "Windows\\System32\\drivers\\x.sys",
                     "Windows\\System32\\wbem\\sub\\x.exe", "Windows\\\u017fystem32\\x.exe"):  # long s folds to s: not the same folder
            with self.subTest(tail=tail):
                self.assertEqual((False, True), self.location("\\Device\\HarddiskVolume3\\" + tail))

    def test_the_allow_list_is_the_outbound_learners(self):
        from wardbook import outbound
        self.assertEqual(outbound.ADMIN_FOLDERS, appcontrol.ADMIN_FOLDERS)

    def test_outside_the_allow_list_a_verified_file_needs_review_and_directly_in_system32_it_keeps_its_treatment(self):
        x = Xml()
        root = "\\Device\\HarddiskVolume3\\Windows\\System32\\"
        paths = {"migrated": root + "Tasks_Migrated\\x.exe", "deeper": root + "drivers\\etc\\y.exe", "direct": root + "z.exe",
                 "game": GAME}
        parts = []
        for i, path in enumerate(paths.values(), 1):
            parts += [x.audit(when(1), path, activity(i), sha=f"{i:064x}"),
                      x.signature(when(1), activity(i), 1, PUB, ISSUER, "0", f"{0xc0 + i:064x}", ITBS)]
        learner = learn(decode(parts))
        report = learner.report(NOW)
        block = programs_app_control(learner, NOW, True)
        snapshot(block)
        rows = {p["recorded_path"]: p for p in block["pending"]}  # by the recorded form
        for name in ("migrated", "deeper"):
            with self.subTest(name=name):
                e = entry(report, paths[name])
                self.assertEqual((False, True, "valid"), (e["admin_only_folder"], e["user_writable"], e["signer_status"]))
                self.assertIn("not on the administrator-only allow-list", " ".join(e["reasons"]))
                self.assertEqual((["user_writable"], "needs_review"), (rows[paths[name]]["flags"], rows[paths[name]]["status"]))
        direct = entry(report, paths["direct"])
        self.assertEqual((True, False), (direct["admin_only_folder"], direct["user_writable"]))
        self.assertIn("administrator-only assumed", " ".join(direct["reasons"]))
        self.assertEqual(([], "proposed"), (rows[paths["direct"]]["flags"], rows[paths["direct"]]["status"]))
        # Program Files: flagged folder_unknown and stated as assumed; the proposal rests on the verified signature
        self.assertEqual(["folder_unknown"], rows[GAME]["flags"])
        self.assertIn("assumed from the folder name, not verified", " ".join(entry(report, GAME)["reasons"]))

    def test_no_developer_zone_candidate_inside_windows_or_program_files(self):
        x = Xml()
        parts = [x.audit(when(1), "\\Device\\HarddiskVolume3\\Windows\\debug\\WIA\\x.exe", activity(1), sha=None),
                 x.audit(when(1), "\\Device\\HarddiskVolume3\\Program Files\\Tool\\bin\\t.exe", activity(2), sha=None),
                 x.audit(when(1), BUILD, activity(3), sha=None)]
        report = learn(decode(parts)).report(NOW)
        self.assertEqual(["D:\\dev\\app"], [c["folder"] for c in report["developer_zone"]["candidates"]])

    def test_zone_candidates_are_in_the_form_the_configuration_takes(self):
        """Reviewer's probe p11/cand.py: a device path's part 2 is the volume, so the old rule suggested a whole volume,
        ProgramData Vendor folder or a whole profile, and always in the device form the configuration refuses."""
        x = Xml()
        v3 = r"\Device\HarddiskVolume3"
        refused = [v3 + r"\bin\x.exe", v3 + r"\ProgramData\Vendor\bin\x.exe", v3 + r"\Users\example\bin\x.exe",
                   r"\Device\HarddiskVolume9\src\bin\x.exe"]  # a volume with no known letter
        for i, path in enumerate(refused, 1):
            with self.subTest(path=path):
                report = learn(decode([x.audit(when(1), path, activity(i), sha=None)])).report(NOW)
                self.assertEqual([], report["developer_zone"]["candidates"])
        events = decode([x.audit(when(1), v3 + r"\Users\example\src\proj\bin\x.exe", activity(9), sha=None)])
        report = learn(events).report(NOW)
        [candidate] = report["developer_zone"]["candidates"]
        self.assertEqual(r"C:\Users\example\src\proj", candidate["folder"])
        self.assertEqual({"developer_zone": candidate["folder"]},
                         config.validate_appcontrol({"developer_zone": candidate["folder"]}, "windows"))  # pasted as shown
        self.assertEqual(1, learn(events).report(NOW, developer_zone=candidate["folder"])["developer_zone"]["files_inside"])
        block = programs_app_control(learn(events), NOW, True)
        self.assertIn("developer_zone_candidate", block["pending"][0]["flags"])

    def test_an_imported_record_is_never_judged_with_this_pc_s_lookup(self):
        """ingest --format evtx/windows-xml may bring another PC's events: its volumes are not this PC's."""
        x = Xml()
        system32 = r"\Device\HarddiskVolume3\Windows\System32\x.exe"
        build = r"\Device\HarddiskVolume4\dev\app\target\debug\app.exe"
        parts = [x.audit(when(1), system32, activity(1)), x.audit(when(1), build, activity(2), sha=None)]
        foreign = learn(decode(parts, host="other-pc", capture="saved-windows-evtx"))
        report = foreign.report(NOW, developer_zone=r"D:\dev")
        for path in (system32, build):
            e = entry(report, path)
            self.assertEqual((None, False), (e["drive_path"], e["admin_only_folder"]))
        self.assertNotIn(appcontrol.ADMIN_ASSUMED, entry(report, system32)["reasons"])
        self.assertEqual((0, []), (report["developer_zone"]["files_inside"], report["developer_zone"]["candidates"]))
        both = learn(decode(parts) + decode(parts, host="other-pc", capture="saved-windows-evtx"))
        self.assertEqual(4, len(both.report(NOW)["entries"]))  # the same path on two PCs is two files
        local = entry(learn(decode(parts)).report(NOW), system32)
        self.assertEqual((r"C:\Windows\System32\x.exe", True), (local["drive_path"], local["admin_only_folder"]))

    def test_a_short_name_is_never_a_system_folder_the_zone_or_a_candidate(self):
        """Reviewer's probe p12/cand2.py: PROGRA~1\\V\\bin gave the candidate C:\\PROGRA~1\\V, which the configuration
        took (Program Files under its 8.3 name)."""
        x = Xml()
        v3 = r"\Device\HarddiskVolume3"
        short = {"program_files": v3 + r"\PROGRA~1\V\bin\x.exe", "windows": v3 + r"\Windows\SYSTEM~1\x.exe",
                 "zone": v3 + r"\Users\example\src\SUB~1\bin\x.exe"}
        parts = [x.audit(when(1), path, activity(i), sha=None) for i, path in enumerate(short.values(), 1)]
        report = learn(decode(parts)).report(NOW, developer_zone=r"C:\Users\example\src")
        for name, path in short.items():
            with self.subTest(name):
                e = entry(report, path)
                # A user folder stays user-writable; the others are not known (never administrator-only).
                self.assertEqual((False, True if name == "zone" else None), (e["admin_only_folder"], e["user_writable"]))
                self.assertIn(appcontrol.SHORT_TEXT, e["reasons"])
                self.assertNotIn(appcontrol.PROGRAM_FILES_ASSUMED, e["reasons"])
        self.assertEqual((0, []), (report["developer_zone"]["files_inside"], report["developer_zone"]["candidates"]))

    def test_letters_not_read_are_stated(self):
        devices = appcontrol.Drives(DEVICES, ["E:"])
        learner = learn(decode([Xml().audit(when(1), TOOL, activity(1))]), devices=devices)
        self.assertEqual(["E:"], learner.report(NOW)["system_folders"]["letters_not_read"])
        # P6b: and where the owner looks, first in the panel note (cut at 300).
        note = programs_app_control(learner, NOW, True)["mode_note"]
        self.assertTrue(note.startswith("Drive letters not read: E:; their files keep the recorded device path. "), note)
        self.assertNotIn("Drive letters not read", programs_app_control(learn(decode([Xml().audit(
            when(1), TOOL, activity(1))])), NOW, True)["mode_note"])

    def test_the_zone_is_matched_on_its_own_volume_only(self):
        x = Xml()
        other = "\\Device\\HarddiskVolume3\\Dev\\app\\target\\debug\\app.exe"  # C:\Dev on the system volume
        events = decode([x.audit(when(1), BUILD, activity(1), sha=None), x.audit(when(1), other, activity(2), sha=None)])
        learner = learn(events)
        report = learner.report(NOW, developer_zone="D:\\Dev")
        self.assertEqual(1, report["developer_zone"]["files_inside"])  # BUILD on volume 4 (D:), not C:\Dev
        self.assertIn("developer zone", " ".join(entry(report, BUILD)["reasons"]))
        self.assertNotIn("developer zone", " ".join(entry(report, other)["reasons"]))
        self.assertIsNone(report["developer_zone"]["zone_problem"])
        self.assertEqual(1, learner.report(NOW, developer_zone="C:\\Dev")["developer_zone"]["files_inside"])
        unmapped = learner.report(NOW, developer_zone="E:\\Dev")
        self.assertEqual((0, appcontrol.ZONE_UNMAPPED), (unmapped["developer_zone"]["files_inside"],
                                                         unmapped["developer_zone"]["zone_problem"]))
        bare = learn(events, devices=None)
        self.assertEqual(0, bare.report(NOW, developer_zone="D:\\Dev")["developer_zone"]["files_inside"])

    def test_the_owner_sees_the_drive_form_beside_the_recorded_one(self):
        x = Xml()
        learner = learn(decode([x.audit(when(1), TOOL, activity(1)), x.audit(when(1), "\\Device\\HarddiskVolume9\\x.exe", activity(2))]))
        report = learner.report(NOW)
        self.assertEqual(("C:\\Users\\owner\\Downloads\\tool.exe", TOOL), (entry(report, TOOL)["drive_path"], entry(report, TOOL)["path"]))
        self.assertIsNone(entry(report, "\\Device\\HarddiskVolume9\\x.exe")["drive_path"])  # no letter known: recorded form only
        block = programs_app_control(learner, NOW, True)
        snapshot(block)
        pairs = [(p["path"], p["recorded_path"]) for p in block["pending"]]  # apart: the page composes the text
        self.assertIn(("C:\\Users\\owner\\Downloads\\tool.exe", TOOL), pairs)
        self.assertIn(("\\Device\\HarddiskVolume9\\x.exe", None), pairs)


class SnapshotBlockTest(unittest.TestCase):
    def learner(self):
        x = Xml()
        games = []
        for i in range(3):  # newest first; three files of one verified publisher make a publisher proposal
            games += [x.audit(when(0, hours=1, minutes=i), path_of(i), activity(i + 1), sha=f"{i + 1:064x}"),
                      x.signature(when(0, hours=1, minutes=i), activity(i + 1), 1, PUB, "Example CA", "0", PTBS, ITBS)]
        return learn(decode([x.loaded(when(2)), x.audit(when(1), TOOL, activity(9), sha=None),
                             x.signature(when(1), activity(9), 0)] + games))

    def test_block_passes_the_contract_in_every_mode(self):
        learner = self.learner()
        for active, mode in ((True, "audit"), (False, "off"), (None, "audit")):
            with self.subTest(active=active):
                block = programs_app_control(learner, NOW, active)
                snapshot(block)
                self.assertEqual(mode, block["mode"])
                self.assertNotEqual("enforced", block["mode"])
        block = programs_app_control(learner, NOW, None)
        self.assertIn("inferred from the last load event", block["mode_note"])
        self.assertEqual(appcontrol.policy_sha256(), block["digest"])
        self.assertEqual(when(2), block["applied"])
        self.assertEqual([{"rule": "publisher", "subject": "Game Studio Ltd",
                           "scope": f"issuer Example CA; certificate {PTBS[:16]}; covers 3 files seen; proposed, not approved",
                           "added": None,
                           "approval": None, "path": None, "sha256": None, "publisher": "Game Studio Ltd",
                           "issuer": "Example CA", "verified": True, "files": 3, "flags": [], "status": "proposed"}],
                         block["allow_list"])
        self.assertEqual(["tool.exe", "f0.exe", "f1.exe", "f2.exe"], [p["program"] for p in block["pending"]])
        tool = block["pending"][0]
        self.assertEqual((None, "not_signed", None, 1), (tool["signer"], tool["signer_status"], tool["hash"], tool["runs"]))
        self.assertEqual((None, None, None, False, ["user_writable", "no_hash", "unsigned"], "no_rule"),
                         tuple(tool[k] for k in ("proposal", "publisher", "issuer", "verified", "flags", "status")))
        game = block["pending"][1]  # a claimed name with a Windows-verified signature; Program Files: folder not known
        self.assertEqual(("publisher", "Game Studio Ltd", "Example CA", True, ["folder_unknown"], "proposed"),
                         tuple(game[k] for k in ("proposal", "publisher", "issuer", "verified", "flags", "status")))
        omitted = programs_app_control(learner, NOW, None)["omitted"]
        self.assertEqual({"pending": 0, "allow_list": 0, "evicted": 0, "untracked": 0}, omitted)
        off = programs_app_control(learner, NOW, False)
        self.assertEqual((None, None), (off["digest"], off["applied"]))
        empty = programs_app_control(Learner(clock=NOW.timestamp), NOW, None)
        snapshot(empty)
        self.assertEqual(("off", [], []), (empty["mode"], empty["pending"], empty["allow_list"]))
        with self.assertRaises(Invalid):
            programs_app_control(learner, NOW, "yes")

    def test_caps_on_lists(self):
        x = Xml()
        learner = learn(decode([x.audit(when(0, minutes=i), f"\\Device\\HarddiskVolume3\\Program Files\\V\\f{i}.exe", activity(i),
                                        sha=f"{i:064x}") for i in range(80)]))
        block = programs_app_control(learner, NOW, True)
        snapshot(block)
        self.assertEqual((24, 24), (len(block["pending"]), len(block["allow_list"])))
        self.assertEqual("f0.exe", block["pending"][0]["program"])  # newest first
        self.assertIn("Not shown: 56 files, 56 rules", block["mode_note"])
        self.assertEqual({"pending": 56, "allow_list": 56, "evicted": 0, "untracked": 0}, block["omitted"])
        rule = block["allow_list"][0]  # a hash rule names the file it came from; unsigned files need review
        self.assertEqual(("hash", "C:\\Program Files\\V\\f0.exe", "\\Device\\HarddiskVolume3\\Program Files\\V\\f0.exe",
                          f"{0:064x}", None, False, 1,
                          ["folder_unknown", "signer_unknown"], "needs_review"),
                         tuple(rule[k] for k in ("rule", "path", "recorded_path", "sha256", "publisher", "verified", "files",
                                                 "flags", "status")))

    def test_hash_rule_beyond_the_report_entry_limit_still_names_its_file(self):
        x = Xml()
        parts = [x.audit(when(0, minutes=i), f"\\Device\\HarddiskVolume3\\Program Files\\V\\f{i}.exe", activity(i + 1),
                         sha=f"{i + 1:064x}") for i in range(appcontrol.REPORT_ENTRIES + 3)]
        block = programs_app_control(learn(decode(parts)), NOW, None)
        snapshot(block)
        self.assertTrue(all(r["path"].endswith(".exe") and r["recorded_path"].endswith(".exe") and r["sha256"]
                            for r in block["allow_list"]))

    def test_flags_mark_look_alikes_escapes_zones_and_real_blocks(self):
        x = Xml()
        fake = "\\Device\\HarddiskVolume4\\dev\\app\\target\\debug\\аpp.exe"  # Cyrillic a, in a build folder
        parts = [x.audit(when(1), fake, activity(1), sha=None), x.audit(when(1), GAME, activity(2), code=3077)]
        block = programs_app_control(learn(decode(parts)), NOW, None)
        snapshot(block)
        rows = {p["program"]: p for p in block["pending"]}
        self.assertEqual(["folder_unknown", "non_ascii", "no_hash", "signer_unknown", "developer_zone_candidate"],
                         rows["аpp.exe"]["flags"])
        self.assertEqual((None, "no_rule"), (rows["аpp.exe"]["proposal"], rows["аpp.exe"]["status"]))
        self.assertIn("blocked_by_windows", rows["game.exe"]["flags"])
        self.assertEqual("needs_review", rows["game.exe"]["status"])


if __name__ == "__main__":
    unittest.main()
