"""Panel snapshot contract: samples, size budget, snapshot.js encoding, and the built page."""
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
PANEL = ROOT / "panel"
sys.path.insert(0, str(PANEL / "tools"))

import build_panel  # noqa: E402
import make_snapshot_js  # noqa: E402
import snapshot_check  # noqa: E402

SAMPLES = ("healthy", "attention", "degraded", "hostile")
BUDGET = 262144
# Command lines, script contents and raw payloads must never be in a snapshot (owner decision 5).
FORBIDDEN_KEY = re.compile(r"command|cmd|arg|script|payload|raw|body|env", re.I)


def sample(name):
    return json.loads((PANEL / "samples" / f"{name}.json").read_text(encoding="utf-8"))


def keys(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from keys(v)
    elif isinstance(value, list):
        for v in value:
            yield from keys(v)


def decode(data):
    text = data.decode("ascii")
    prefix, suffix = "wardbookSnapshot(", ");\n"
    assert text.startswith(prefix) and text.endswith(suffix)
    return json.loads(text[len(prefix):-len(suffix)])


class Samples(unittest.TestCase):
    def test_all_samples_valid(self):
        for name in SAMPLES:
            with self.subTest(name):
                snapshot_check.validate(sample(name))

    def test_size_budget(self):
        for name in SAMPLES:
            with self.subTest(name):
                doc = sample(name)
                self.assertLessEqual(len(snapshot_check.compact(doc)), BUDGET)
                self.assertLessEqual(len(make_snapshot_js.encode(doc)), BUDGET)

    def test_no_command_line_or_payload_fields(self):
        schema = snapshot_check.load_schema()
        schema_keys = set()

        def walk(s):
            if isinstance(s, dict):
                schema_keys.update(s.get("properties", {}).keys())
                for v in s.values():
                    walk(v)
            elif isinstance(s, list):
                for v in s:
                    walk(v)
        walk(schema)
        self.assertEqual([k for k in schema_keys if FORBIDDEN_KEY.search(k)], [])
        for name in SAMPLES:
            with self.subTest(name):
                self.assertEqual([k for k in keys(sample(name)) if FORBIDDEN_KEY.search(k) and not k.startswith("x_unknown")], [])

    def test_hostile_is_hostile(self):
        def strings(value):
            if isinstance(value, dict):
                for v in value.values():
                    yield from strings(v)
            elif isinstance(value, list):
                for v in value:
                    yield from strings(v)
            elif isinstance(value, str):
                yield value
        values = list(strings(sample("hostile")))
        text = "\n".join(values)
        for needle in ("<script>", "</script>", "onerror=", "javascript:", "‮", "​", "﻿", " ", "\u0001", "Everything checked is passing"):
            self.assertIn(needle, text)
        self.assertIn("OK", values)
        self.assertNotIn("\x00", text)

    def test_hostile_reaches_maximum_lengths(self):
        schema = snapshot_check.load_schema()
        maxed = []

        def walk(s, v):
            s = snapshot_check._resolve(schema, s)
            if isinstance(v, dict):
                for k, sub in s.get("properties", {}).items():
                    if k in v:
                        walk(sub, v[k])
            elif isinstance(v, list) and "items" in s:
                for x in v:
                    walk(s["items"], x)
            elif isinstance(v, str) and "maxLength" in s and len(v) == s["maxLength"]:
                maxed.append(v)
        walk(schema, sample("hostile"))
        self.assertGreater(len(maxed), 20)


class Validator(unittest.TestCase):
    def reject(self, mutate):
        doc = sample("healthy")
        mutate(doc)
        with self.assertRaises(snapshot_check.Rejected):
            snapshot_check.validate(doc)

    def test_rejections(self):
        self.reject(lambda d: d["activity"]["recent"][0].__setitem__("image", "x" * 301))
        self.reject(lambda d: d.__setitem__("sequence", "12"))
        self.reject(lambda d: d.__setitem__("sequence", True))
        self.reject(lambda d: d.__setitem__("schema", 2))
        self.reject(lambda d: d.__setitem__("written", "2026-11-29T14:31:58Z\n"))
        self.reject(lambda d: d.__setitem__("written", "2026-02-30T00:00:00Z"))
        self.reject(lambda d: d["service"]["components"][0].__setitem__("reason", "a\x00b"))
        self.reject(lambda d: d["service"]["components"][0].__setitem__("state", "OK"))
        self.reject(lambda d: d.pop("service"))
        self.reject(lambda d: d["integrity"].__setitem__("gaps", [d["integrity"]["gaps"][0] if d["integrity"]["gaps"] else {}] * 65))
        self.reject(lambda d: d["activity"].__setitem__("recent", d["activity"]["recent"] * 9))

    def test_unknown_fields_ignored_and_blocks(self):
        doc = sample("healthy")
        doc["future_field"] = {"anything": [1, 2]}
        doc["protection"]["bitlocker"] = {"status": "not_collected", "reason": None}
        snapshot_check.validate(doc)
        doc["protection"]["bitlocker"] = {"status": "collected", "reason": None}
        with self.assertRaises(snapshot_check.Rejected):
            snapshot_check.validate(doc)


NEW_PROGRAM_KEYS = {"path", "flags", "status", "destination_kind", "proposal", "publisher", "issuer", "verified", "sha256", "files"}
NEW_ALLOW_KEYS = {"signer", "signer_status"}  # outbound allow_list only (pending always required them)
NEW_DEFENDER_KEYS = {"preferences", "tamper_off_accepted"}  # protection.defender, release "Soon" P6a


def old_shape(doc):
    """The programs blocks, BitLocker volumes and Defender block as a writer without the optional fields would send them."""
    for volume in doc["protection"]["bitlocker"].get("volumes", []):
        volume.pop("protectors_reported", None)
    for key in NEW_DEFENDER_KEYS:
        doc["protection"]["defender"].pop(key, None)
    for item in doc["protection"]["controls"].get("items", []):
        item.pop("observation", None)  # release "Soon" P6b
    for name in ("app_control", "outbound"):
        block = doc["programs"][name]
        block.pop("omitted", None)
        for item in block.get("allow_list", []):
            for key in NEW_PROGRAM_KEYS | (NEW_ALLOW_KEYS if name == "outbound" else set()):
                item.pop(key, None)
        for item in block.get("pending", []):
            for key in NEW_PROGRAM_KEYS - {"path"}:  # pending path was always required
                item.pop(key, None)
            if name == "outbound" and item.get("remote_ip") is None:
                item["remote_ip"] = "192.0.2.1"
    return doc


class ProgramsIdentity(unittest.TestCase):
    """The optional fields that say which program an entry really is (path, flags, status, publisher claims, omitted)."""

    def full(self):
        doc = sample("attention")
        ac, ob = doc["programs"]["app_control"], doc["programs"]["outbound"]
        ac["pending"][0].update({"proposal": "publisher", "publisher": "P" * 160, "issuer": "I" * 160, "verified": True,
                                 "flags": ["user_writable", "folder_unknown", "non_ascii", "escaped", "no_hash", "unsigned",
                                           "signature_invalid", "signer_unknown"], "status": "no_rule"})
        ac["pending"][1].update({"proposal": None, "publisher": None, "issuer": None, "flags": ["blocked_by_windows", "developer_zone_candidate"], "status": "excluded"})
        ac["allow_list"][0].update({"path": "C:\\" + "p" * 297, "sha256": "0" * 64, "files": 1000000000, "flags": [], "status": "needs_review"})
        ob["pending"][0].update({"remote_ip": None, "destination_kind": "port_bucket",
                                 "flags": ["user_writable", "non_ascii", "unresolved", "shared_host", "script_host",
                                           "signer_unknown", "new_program", "any_address"], "status": "excluded"})
        ob["allow_list"][0].update({"path": None, "signer": "S" * 160, "signer_status": "invalid"})
        ob["allow_list"][1].update({"signer": None, "signer_status": "not_signed"})
        ob["allow_list"][2].update({"signer": "\U0001F600" * 160, "signer_status": "unknown", "flags": ["folder_unknown", "signer_unknown"]})
        doc["protection"]["bitlocker"]["volumes"] = [
            {"mount": "C:", "protection": "on", "method": "unknown", "protectors": [], "protectors_reported": False},
            {"mount": "D:", "protection": "off", "method": "none", "protectors": [], "protectors_reported": True},
            {"mount": "E:", "protection": "suspended", "method": "xts_aes_256", "protectors": ["tpm"], "protectors_reported": True}]
        ob["omitted"] = {"pending": 1000000000, "allow_list": 0, "aggregated": 0, "untracked_connections": 0}
        return doc

    def reject(self, mutate, base=None):
        doc = base or self.full()
        mutate(doc["programs"])
        with self.assertRaises(snapshot_check.Rejected):
            snapshot_check.validate(doc)

    def test_new_fields_validate(self):
        snapshot_check.validate(self.full())
        for name in ("prefix", "scope", "untracked"):
            doc = self.full()
            doc["programs"]["outbound"]["pending"][0]["destination_kind"] = name
            snapshot_check.validate(doc)

    def test_old_shape_still_validates(self):
        for name in SAMPLES:
            with self.subTest(name):
                doc = old_shape(sample(name))
                snapshot_check.validate(doc)

    def test_invalid_enums_rejected(self):
        ob = lambda p: p["outbound"]
        ac = lambda p: p["app_control"]
        for mutate in (
            lambda p: ob(p)["pending"][0]["flags"].__setitem__(0, "OK"),
            lambda p: ob(p)["allow_list"][1]["flags"].append("unsigned"),            # an App Control flag
            lambda p: ob(p)["pending"][0].__setitem__("status", "needs-review"),     # the learner's spelling
            lambda p: ob(p)["allow_list"][0].__setitem__("status", "no_rule"),
            lambda p: ob(p)["pending"][0].__setitem__("destination_kind", "bucket"),
            lambda p: ac(p)["pending"][0]["flags"].__setitem__(0, "any_address"),     # an outbound flag
            lambda p: ac(p)["pending"][0].__setitem__("status", "approved"),
            lambda p: ac(p)["allow_list"][0].__setitem__("status", "no_rule"),
            lambda p: ac(p)["pending"][0].__setitem__("proposal", "path"),
            lambda p: ac(p)["pending"][0].__setitem__("verified", "true"),
            lambda p: ac(p)["pending"][0].__setitem__("verified", None),
            lambda p: ac(p)["allow_list"][0].__setitem__("sha256", "0" * 63),
            lambda p: ac(p)["allow_list"][0].__setitem__("files", -1),
            lambda p: ob(p)["omitted"].__setitem__("aggregated", -1),
            lambda p: ob(p)["omitted"].pop("untracked_connections"),
            lambda p: ac(p).__setitem__("omitted", {"pending": 0, "allow_list": 0, "evicted": 0}),
            lambda p: ac(p).__setitem__("omitted", None),
        ):
            self.reject(mutate)

    def test_over_long_strings_rejected(self):
        for mutate in (
            lambda p: p["outbound"]["allow_list"][0].__setitem__("path", "x" * 301),
            lambda p: p["app_control"]["allow_list"][0].__setitem__("path", "x" * 301),
            lambda p: p["app_control"]["pending"][0].__setitem__("publisher", "x" * 161),
            lambda p: p["app_control"]["pending"][0].__setitem__("issuer", "x" * 161),
            lambda p: p["app_control"]["allow_list"][0].__setitem__("publisher", "x" * 161),
            lambda p: p["app_control"]["allow_list"][0].__setitem__("issuer", "\U0001F600" * 161),
        ):
            self.reject(mutate)

    def test_over_long_and_repeated_lists_rejected(self):
        for mutate in (
            lambda p: p["outbound"]["pending"][0]["flags"].append("any_address"),     # 9 flags
            lambda p: p["app_control"]["pending"][0]["flags"].append("blocked_by_windows"),
            lambda p: p["outbound"]["allow_list"][1].__setitem__("flags", ["user_writable", "user_writable"]),
            lambda p: p["app_control"]["pending"][1].__setitem__("flags", ["no_hash", "no_hash"]),
            lambda p: p["outbound"].__setitem__("pending", p["outbound"]["pending"][:1] * 25),
            lambda p: p["outbound"].__setitem__("allow_list", p["outbound"]["allow_list"][:1] * 33),
            lambda p: p["app_control"].__setitem__("pending", p["app_control"]["pending"][:1] * 25),
            lambda p: p["app_control"].__setitem__("allow_list", p["app_control"]["allow_list"][:1] * 25),
        ):
            self.reject(mutate)
        doc = self.full()
        doc["programs"]["outbound"]["pending"] = doc["programs"]["outbound"]["pending"][:1] * 24
        doc["programs"]["outbound"]["allow_list"] = doc["programs"]["outbound"]["allow_list"][:1] * 32
        doc["programs"]["app_control"]["pending"] = doc["programs"]["app_control"]["pending"][:1] * 24
        doc["programs"]["app_control"]["allow_list"] = doc["programs"]["app_control"]["allow_list"][:1] * 24
        snapshot_check.validate(doc)

    def test_allow_list_signer_and_protectors_reported(self):
        """The optional outbound allow_list signer claim and BitLocker protectors_reported: types, enum, cap."""
        doc = self.full()
        for signer, status in (("x" * 160, "valid"), (None, "unknown"), ("", "not_signed")):
            doc["programs"]["outbound"]["allow_list"][0].update({"signer": signer, "signer_status": status})
            snapshot_check.validate(doc)
        for mutate in (
            lambda p: p["outbound"]["allow_list"][0].__setitem__("signer", "x" * 161),             # over the cap
            lambda p: p["outbound"]["allow_list"][0].__setitem__("signer", "\U0001F600" * 161),
            lambda p: p["outbound"]["allow_list"][0].__setitem__("signer", 5),                      # wrong type
            lambda p: p["outbound"]["allow_list"][0].__setitem__("signer", ["Contoso"]),
            lambda p: p["outbound"]["allow_list"][0].__setitem__("signer_status", "Valid"),         # not in the enum
            lambda p: p["outbound"]["allow_list"][0].__setitem__("signer_status", "verified"),
            lambda p: p["outbound"]["allow_list"][0].__setitem__("signer_status", None),
            lambda p: p["outbound"]["allow_list"][0].__setitem__("signer_status", True),
            lambda p: p["outbound"]["allow_list"][2]["flags"].__setitem__(0, "folder unknown"),
        ):
            self.reject(mutate)
        for bad in ("false", None, 0, 1, []):
            with self.subTest(protectors_reported=bad):
                doc = self.full()
                doc["protection"]["bitlocker"]["volumes"][0]["protectors_reported"] = bad
                with self.assertRaises(snapshot_check.Rejected):
                    snapshot_check.validate(doc)
        # folder_unknown is an outbound flag now; App Control flags still refuse outbound-only codes.
        doc = self.full()
        doc["programs"]["outbound"]["pending"][1]["flags"] = ["folder_unknown"]
        snapshot_check.validate(doc)
        self.reject(lambda p: p["app_control"]["pending"][1].__setitem__("flags", ["shared_host"]))

    def test_old_shape_has_none_of_the_new_fields(self):
        for name in SAMPLES:
            with self.subTest(name):
                doc = old_shape(sample(name))
                self.assertFalse(any("protectors_reported" in v for v in doc["protection"]["bitlocker"].get("volumes", [])))
                self.assertFalse(any(NEW_ALLOW_KEYS & set(e) for e in doc["programs"]["outbound"].get("allow_list", [])))
                self.assertFalse(NEW_DEFENDER_KEYS & set(doc["protection"]["defender"]))

    def test_null_address_only_when_aggregated(self):
        self.reject(lambda p: p["outbound"]["pending"][0].__setitem__("destination_kind", "exact"))
        self.reject(lambda p: p["outbound"]["pending"][0].pop("destination_kind"))

    def test_samples_exercise_the_fields(self):
        att = sample("attention")["programs"]["outbound"]
        chrome = [e for e in att["pending"] + att["allow_list"] if e.get("program") == "chrome.exe"]
        temp = [e for e in chrome if "\\Temp\\" in e["path"]]
        real = [e for e in chrome if e["path"].startswith("C:\\Program Files\\")]
        self.assertTrue(temp and real)
        for e in temp:
            self.assertTrue({"user_writable", "signer_unknown"} <= set(e["flags"]))
        for e in real:
            self.assertEqual((e["flags"], e["status"]), ([], "proposed"))
        deg = sample("degraded")["programs"]
        self.assertGreater(deg["outbound"]["omitted"]["untracked_connections"], 0)
        self.assertGreater(deg["app_control"]["omitted"]["evicted"], 0)
        self.assertTrue(any("path" not in e for e in deg["outbound"]["allow_list"]))  # "path not provided"
        hostile = json.dumps(sample("hostile")["programs"], ensure_ascii=False)
        for needle in ("\u0441hrome.exe", "</script>", "\u202e", "\u200b", "(verified by Windows)"):
            self.assertIn(needle, hostile)

    def test_samples_exercise_the_signer_and_protectors_fields(self):
        att = sample("attention")["programs"]["outbound"]["allow_list"]
        self.assertTrue(any(isinstance(e.get("signer"), str) and e.get("signer_status") == "valid" for e in att))
        self.assertTrue(any("signer" in e and e["signer"] is None for e in att))
        vols = lambda name: sample(name)["protection"]["bitlocker"]["volumes"]
        self.assertTrue(vols("healthy") and all(v["protectors_reported"] is True for v in vols("healthy")))
        self.assertTrue(any(v.get("protectors_reported") is False and v["protectors"] == [] for v in vols("degraded")))
        hostile = sample("hostile")
        signers = [e["signer"] for e in hostile["programs"]["outbound"]["allow_list"] if isinstance(e.get("signer"), str)]
        text = "\n".join(signers)
        for needle in ("<script>", "onerror=", "\u202e", "\u200b", "(verified by Windows)", "Everything checked is passing"):
            self.assertIn(needle, text)
        self.assertIn(160, [len(s) for s in signers])
        self.assertEqual({"valid", "invalid", "not_signed", "unknown"},
                         {e["signer_status"] for e in hostile["programs"]["outbound"]["allow_list"]})
        self.assertEqual({True, False}, {v["protectors_reported"] for v in hostile["protection"]["bitlocker"]["volumes"]})
        self.assertIn("folder_unknown", hostile["programs"]["outbound"]["allow_list"][0]["flags"])

    def test_page_words_cover_every_code(self):
        """Every flag and status code has fixed wording in the page; the page never shows a code itself."""
        page = build_panel.PAGE.read_text(encoding="utf-8")
        script = re.search(r"<script>(.*?)</script>", page, re.S).group(1)
        flagw = re.search(r"const FLAGW = \{(.*?)\};", script, re.S).group(1)
        pstat = re.search(r"const PSTAT = \{(.*?)\};", script, re.S).group(1)
        defs = snapshot_check.load_schema()["$defs"]
        for code in defs["outbound_flags"]["items"]["enum"] + defs["app_flags"]["items"]["enum"]:
            self.assertRegex(flagw, r"\b" + code + r":\"")
        for code in defs["pending_program"]["properties"]["status"]["enum"] + defs["outbound_status"]["enum"]:
            self.assertRegex(pstat, r"\b" + code + r":\[")
        self.assertIn('"Unknown flag"', script)


class DefenderThreat(unittest.TestCase):
    """The optional alerts.open[].defender object: what Defender reported finding, where, and what it did."""

    @staticmethod
    def threat_alerts(doc):
        return [a for a in doc["alerts"]["open"] if "defender" in a]

    def test_demo_shows_one_threat_with_fake_data(self):
        att = sample("attention")
        threat, = self.threat_alerts(att)
        d = threat["defender"]
        self.assertEqual(("malware", "machine-learning", "quarantined"), (threat["rule"], d["basis"], d["action"]))
        self.assertEqual(["C:\\Users\\example\\Downloads\\tool.exe"], [f["path"] for f in d["files"]])
        self.assertNotRegex(json.dumps(att), r"(?i)users\\\\(?!example|owner|public)")  # no other user folder

    def test_hostile_exercises_every_new_string_field(self):
        hostile = self.threat_alerts(sample("hostile"))
        d = next(a["defender"] for a in hostile if a["defender"]["files"])
        for value, cap in ((d["threat_name"], 256), (d["severity_name"], 64), (d["files"][0]["path"], 300)):
            self.assertEqual(cap, len(value))
            for needle in ("<script>", "onerror=", "\u202e", "\u200b", "\u0001", "Everything checked is passing"):
                self.assertIn(needle, value)
        self.assertEqual(set(snapshot_check.load_schema()["$defs"]["defender_action"]["enum"]),
                         {f["action"] for a in hostile for f in a["defender"]["files"]}
                         | {a["defender"]["action"] for a in hostile})
        self.assertEqual({"behaviour", "not stated"}, {a["defender"]["basis"] for a in hostile})
        self.assertEqual({True, False}, {f["cut"] for f in d["files"]} & {f["escaped"] for f in d["files"]})
        self.assertEqual((1000000000, True, True), (d["failed_files"], d["files_untracked"], d["failed_untracked"]))
        files_def = snapshot_check.load_schema()["$defs"]["defender_threat"]["properties"]["files"]["items"]
        self.assertEqual(set(files_def["properties"]["after_failure"]["enum"]),
                         {f["after_failure"] for f in d["files"] if "after_failure" in f})
        self.assertEqual({True, False}, {f["after_archive_member"] for f in d["files"]})
        self.assertEqual(set(snapshot_check.load_schema()["$defs"]["defender_threat"]["properties"]["other_kinds"]
                             ["items"]["enum"]), set(d["other_kinds"]))
        self.assertTrue(any(a["defender"]["threat_name"] is None and a["defender"]["time"] is None for a in hostile))

    def test_invalid_values_rejected_and_old_shape_valid(self):
        def doc_with(mutate):
            doc = sample("attention")
            mutate(self.threat_alerts(doc)[0]["defender"])
            return doc
        for mutate in (
            lambda d: d.__setitem__("basis", "certain"),
            lambda d: d.__setitem__("basis", "confirmed"),
            lambda d: d.__setitem__("action", "deleted"),
            lambda d: d["files"][0].__setitem__("action", "Quarantine"),
            lambda d: d.__setitem__("threat_name", "x" * 257),
            lambda d: d.__setitem__("severity_name", "x" * 65),
            lambda d: d["files"][0].__setitem__("path", "x" * 301),
            lambda d: d["files"][0].__setitem__("path", None),
            lambda d: d["files"][0].__setitem__("time", None),
            lambda d: d.__setitem__("files", d["files"] * 9),
            lambda d: d.__setitem__("files_not_shown", -1),
            lambda d: d.pop("basis"),
            lambda d: d.__setitem__("time", "yesterday"),
            lambda d: d["files"][0].__setitem__("cut", "yes"),
            lambda d: d["files"][0].__setitem__("escaped", None),
            lambda d: d.__setitem__("failed_files", -1),
            lambda d: d.__setitem__("files_untracked", 1),
            lambda d: d.__setitem__("other_kinds", ["process", "process"]),
            lambda d: d.__setitem__("other_kinds", ["CmdLine"]),
            lambda d: d.__setitem__("other_kinds", ["cmdline:_C:\\x.exe /c y"]),
            lambda d: d["files"][0].__setitem__("after_failure", "quarantined"),  # a success clears, never follows
            lambda d: d["files"][0].__setitem__("after_failure", None),
            lambda d: d["files"][0].__setitem__("after_archive_member", "true"),
            lambda d: d.__setitem__("failed_untracked", 0),
        ):
            with self.assertRaises(snapshot_check.Rejected):
                snapshot_check.validate(doc_with(mutate))
        snapshot_check.validate(doc_with(lambda d: d.__setitem__("files", d["files"] * 8)))
        doc = sample("attention")
        for a in doc["alerts"]["open"]:
            a.pop("defender", None)
        snapshot_check.validate(doc)  # a writer without the optional object
        for key in ("failed_files", "files_untracked", "failed_untracked", "other_kinds"):  # nor its later fields
            snapshot_check.validate(doc_with(lambda d: d.pop(key)))
        snapshot_check.validate(doc_with(lambda d: [f.pop(k) for f in d["files"]
                                                    for k in ("cut", "escaped", "after_archive_member")]))

    def test_page_words_cover_every_code_and_add_no_action(self):
        page = build_panel.PAGE.read_text(encoding="utf-8")
        script = re.search(r"<script>(.*?)</script>", page, re.S).group(1)
        dact = re.search(r"const DACT = \{(.*?)\};", script, re.S).group(1)
        dbasis = re.search(r"const DBASIS = \{(.*?)\};", script, re.S).group(1)
        defs = snapshot_check.load_schema()["$defs"]
        for code in defs["defender_action"]["enum"]:
            self.assertRegex(dact, r"(?:\b|\")" + re.escape(code) + r"\"?:\"")
        for code in defs["defender_threat"]["properties"]["basis"]["enum"]:
            self.assertRegex(dbasis, r"(?:\b|\")" + re.escape(code) + r"\"?:\"")
        for sentence in ("Defender's label marks this as a machine-learning verdict.",
                         "Defender's label marks this as a behaviour-based verdict.",
                         "The label does not say how Defender decided."):
            self.assertIn(sentence, dbasis)
        self.assertNotIn("fingerprint", dbasis)  # the label says nothing about a fingerprint either way
        dother = re.search(r"const DOTHER = \{(.*?)\};", script, re.S).group(1)
        for code in defs["defender_threat"]["properties"]["other_kinds"]["items"]["enum"]:
            self.assertRegex(dother, r"\b" + code + r":\"")
        self.assertIn('"Unknown action"', script)
        self.assertIn('"Unknown kind"', script)
        facts = re.search(r"function defenderFacts\(d\)\{(.*?)\n\}", script, re.S).group(1)
        help_line = re.search(r"// Fixed text only.*?\)\);", facts, re.S).group(0)
        for text in ("To put a file back: open Terminal (Admin) and run this",
                     "It lists the quarantined files with an ID each and changes nothing:",
                     '"python -I -B -m wardbook defender-restore <journal> --config <file> --config-signers <file>"',
                     "Then run it again with --item and the ID from that list: without --yes it only shows what it would "
                     "do, with --yes it restores that one file into the trusted folder.",
                     "Never paste a file name into the command.",
                     "Windows keeps removed files for a limited time.", "Details: design/windows-controls.md."):
            self.assertIn(text, help_line)
        self.assertNotIn("--file", help_line)  # a file name is chosen by whoever made the file
        dafter = re.search(r"const DAFTER = \{(.*?)\};", script, re.S).group(1)
        for code in defs["defender_threat"]["properties"]["files"]["items"]["properties"]["after_failure"]["enum"]:
            self.assertRegex(dafter, r"(?:\b|\")" + re.escape(code) + r"\"?:\"")
        # Only fixed strings: no field of the snapshot (event text) can reach the command the owner would paste.
        self.assertNotRegex(help_line, r"\bd\.|\bf\.|\ba\.|\+")
        for word in ("button", "addEventListener", "onclick", "href", "certain", "confirmed"):
            self.assertNotIn(word, facts)


class DefenderSettings(unittest.TestCase):
    """Release "Soon" P6a: protection.defender.preferences (Get-MpPreference) and tamper_off_accepted, their samples,
    and the page's wording. Nothing missing or unread is ever shown as fine."""
    ENUMS = {"cloud_block_level": ["default", "moderate", "high", "high_plus", "zero_tolerance", "unknown"],
             "cloud_membership": ["off", "basic", "advanced", "unknown"],
             "network_protection": ["off", "block", "audit", "unknown"], "pua": ["off", "block", "audit", "unknown"],
             "cfa": ["off", "block", "audit", "block_disk", "audit_disk", "unknown"]}

    @staticmethod
    def defender_schema():
        return snapshot_check.load_schema()["properties"]["protection"]["properties"]["defender"]

    @staticmethod
    def script():
        page = build_panel.PAGE.read_text(encoding="utf-8")
        return re.search(r"<script>(.*?)</script>", page, re.S).group(1)

    def test_schema_types_and_optional(self):
        d = self.defender_schema()
        self.assertEqual("boolean", d["properties"]["tamper_off_accepted"]["type"])
        prefs = d["properties"]["preferences"]
        self.assertTrue(prefs["x-block"])
        self.assertEqual({"$ref": "#/$defs/reason"}, prefs["properties"]["reason"])
        for field, values in self.ENUMS.items():
            self.assertEqual(values, prefs["properties"][field]["enum"], field)
        self.assertEqual(sorted(self.ENUMS), sorted(prefs["then"]["required"]))
        self.assertFalse(NEW_DEFENDER_KEYS & set(d["then"]["required"]))  # an older writer stays valid

    def test_samples_exercise_the_fields(self):
        prefs = {name: sample(name)["protection"]["defender"] for name in SAMPLES}
        for name, d in prefs.items():
            with self.subTest(name):
                self.assertIn("preferences", d)
                if d["status"] == "collected":
                    self.assertIn(type(d.get("tamper_off_accepted")), (bool,))
        self.assertEqual(["collected"] * 4, [prefs[n]["preferences"]["status"] for n in SAMPLES])
        self.assertEqual("unknown", prefs["degraded"]["status"])  # Defender's state unknown, settings kept
        self.assertEqual("block_disk", prefs["attention"]["preferences"]["cfa"])
        self.assertTrue(any(d.get("tamper") == "off" and d.get("tamper_off_accepted") for d in prefs.values()))
        self.assertTrue(any(d.get("tamper") == "on" and d.get("tamper_off_accepted") is False for d in prefs.values()))
        collected = [d["preferences"] for d in prefs.values() if d["preferences"]["status"] == "collected"]
        self.assertTrue(any(p[f] == "unknown" for p in collected for f in self.ENUMS))  # a value not read
        self.assertTrue(all(p["reason"] for p in collected))
        reason = prefs["hostile"]["preferences"]["reason"]
        self.assertEqual(300, len(reason))
        for needle in ("<script>", "onerror=", "‮", "​", "\u0001", "Everything checked is passing"):
            self.assertIn(needle, reason)

    def test_invalid_values_rejected_and_unknown_block_valid(self):
        for mutate in (
            lambda d: d["preferences"].__setitem__("cfa", "block-disk"),       # the control's spelling
            lambda d: d["preferences"].__setitem__("cfa", 3),                   # the raw number
            lambda d: d["preferences"].__setitem__("network_protection", None),
            lambda d: d["preferences"].__setitem__("pua", "Block"),
            lambda d: d["preferences"].__setitem__("cloud_block_level", "high-plus"),
            lambda d: d["preferences"].__setitem__("cloud_membership", 2),
            lambda d: d["preferences"].pop("cloud_membership"),
            lambda d: d["preferences"].__setitem__("reason", "x" * 301),
            lambda d: d["preferences"].__setitem__("status", "fine"),
            lambda d: d.__setitem__("tamper_off_accepted", "true"),
            lambda d: d.__setitem__("tamper_off_accepted", None),
            lambda d: d.__setitem__("tamper_off_accepted", 1),
        ):
            doc = sample("attention")
            mutate(doc["protection"]["defender"])
            with self.assertRaises(snapshot_check.Rejected):
                snapshot_check.validate(doc)
        doc = sample("healthy")
        doc["protection"]["defender"]["preferences"] = {"status": "unknown", "reason": "not read"}
        snapshot_check.validate(doc)

    def test_page_words_cover_every_code(self):
        script = self.script()
        tables = {name: re.search(r"const " + name + r" = \{(.*?)\};", script, re.S).group(1)
                  for name in ("CLOUDL", "MAPSW", "DPREF", "CFAM")}
        for code in self.ENUMS["cloud_block_level"][:-1]:
            self.assertRegex(tables["CLOUDL"], r"\b" + code + r":\"")
        for code in self.ENUMS["cloud_membership"][:-1]:
            self.assertRegex(tables["MAPSW"], r"\b" + code + r":\"")
        for code in self.ENUMS["network_protection"]:
            self.assertRegex(tables["DPREF"], r"\b" + code + r":\[")
        for code in self.ENUMS["cfa"]:
            self.assertRegex(tables["CFAM"], r"\b" + code + r":\[")
        self.assertIn('unknown:["unk","Unknown"]', tables["DPREF"])
        self.assertIn('unknown:["unk","Unknown"]', tables["CFAM"])
        self.assertIn('if (v === "unknown") return chip("unk", "Unknown");', script)  # cloud level and membership

    def test_page_never_shows_a_missing_or_unread_value_as_fine(self):
        script = self.script()
        kv = re.search(r"function preferencesKV\(pf, stale, df\)\{(.*?)\n\}", script, re.S).group(1)
        self.assertIn('if (!pf) return [h("dt", null, "Defender settings"), h("dd", null, nv("unknown")', kv)
        self.assertIn('if (pf.status !== "collected") return [h("dt", null, "Defender settings"), h("dd", null, blockState(pf',
                      kv)
        self.assertIn('"Protected-folder writes are neither blocked nor recorded."', kv)
        self.assertIn('pf.cfa === "block_disk"', kv)
        self.assertNotIn('"ok"', kv)  # the only green is okc() on a real reading, grey when stale
        self.assertIn('return lv === "ok" ? okc(true, last, word) : chip(lv, word);', script)
        facts = re.search(r"function tamperFacts\(df\)\{(.*?)\n\}", script, re.S).group(1)
        self.assertIn('if (df.tamper !== "off") return null;', facts)
        self.assertIn("\"Tamper Protection: off (owner's choice in the signed configuration). \"", facts)
        self.assertIn("df.tamper_off_accepted === true", facts)
        self.assertIn('"Windows does not write Defender event 5013 (tamper attempt blocked) while it is off."', facts)
        self.assertNotIn("chip(", facts)  # a fact line, never a state chip: tamper off stays amber "Off"
        self.assertIn('df.tamper === "off" ? chip("warn", "Off")', script)

    def test_lsass_rule_is_shown_next_to_lsa_protection(self):
        script = self.script()
        self.assertIn('const PAIRED = {"lsa-protection":["asr-lsass", "ASR rule for LSASS"], '
                      '"asr-lsass":["lsa-protection", "LSA protection"]};', script)
        paired = re.search(r"function pairedState\(c, items\)\{(.*?)\n\}", script, re.S).group(1)
        self.assertIn("chip(MODE[other.effective][0], MODE[other.effective][1])", paired)
        self.assertIn('nv("notrep")', paired)  # the other row absent: not reported, never a state
        self.assertIn("pairedState(c, ct.items)", script)
        for name in SAMPLES:
            ids = {i["id"] for i in sample(name)["protection"]["controls"].get("items", [])}
            self.assertTrue({"lsa-protection", "asr-lsass"} <= ids, name)


class DefenderSettingsReview(unittest.TestCase):
    """Review corrections to P6a: the reading's age (1), not green while Defender does not enforce (2), membership off
    as the off chip (3), settings kept when the Defender block is unknown (4), a value outside the table (5)."""
    script = staticmethod(DefenderSettings.script)

    @staticmethod
    def fn(script, head):
        return re.search(r"function " + re.escape(head) + r"\{(.*?)\n\}", script, re.S).group(1)

    def test_1_read_time_is_data_and_an_old_reading_is_last_known(self):
        prefs = DefenderSettings.defender_schema()["properties"]["preferences"]
        self.assertEqual("#/$defs/time", prefs["properties"]["read_at"]["$ref"])
        self.assertNotIn("read_at", prefs["then"]["required"])  # optional: an older writer stays valid
        age = lambda name: (snapshot_check.datetime.strptime(sample(name)["written"], "%Y-%m-%dT%H:%M:%SZ")
                            - snapshot_check.datetime.strptime(sample(name)["protection"]["defender"]["preferences"]
                                                               ["read_at"], "%Y-%m-%dT%H:%M:%SZ")).total_seconds()
        self.assertLessEqual(age("healthy"), 300)
        self.assertGreater(age("degraded"), 300)  # the old reading
        doc = sample("healthy")
        doc["protection"]["defender"]["preferences"]["read_at"] = "yesterday"
        with self.assertRaises(snapshot_check.Rejected):
            snapshot_check.validate(doc)
        script = self.script()
        self.assertIn("const PREF_FRESH = 300;", script)
        line = self.fn(script, "readLine(pf)")
        self.assertIn("(ms(D().written) - ms(pf.read_at)) / 1000", line)  # against the snapshot's own time
        self.assertIn('if (!pf.read_at) return {old: true, line: "Read time not reported by this snapshot: shown as last known."};', line)
        self.assertIn('", " + fmtAge(age) + " before this snapshot: shown as last known."', line)
        self.assertIn("age > PREF_FRESH ?", line)
        kv = self.fn(script, "preferencesKV(pf, stale, df)")
        self.assertIn("last = stale || read.old", kv)
        self.assertIn('h("dt", null, "Settings read"), h("dd", {class:"muted small"}, read.line)', kv)  # always printed
        demo = re.search(r"function demoSnapshot\(\)\{(.*?)\n\}", script, re.S).group(1)
        self.assertIn("pf.read_at = isoS(ms(pf.read_at) + PREF_FRESH * 1000)", demo)  # the demo re-reads like the writer

    def test_2_set_modes_are_not_in_effect_unless_defender_enforces(self):
        script = self.script()
        rule = self.fn(script, "notEnforced(df)")
        for text in ('if (df.mode === "passive" || df.mode === "sxs_passive") return {kind:"known", words:"Defender is passive"};',
                     'if (df.mode === "edr_block") return {kind:"known", words:"Defender is in EDR block mode (passive)"};',
                     'if (df.realtime === "disabled") return {kind:"known", words:"real-time protection is off"};',
                     "return null;"):
            self.assertIn(text, rule)
        chipf = self.fn(script, "prefChip(m, v, last, why)")
        self.assertIn('[chip("fail", "Not in effect"), " ", h("span", {class:"muted small"}, word + " set, not in effect: '
                      '" + why.words + ".")]', chipf)
        self.assertLess(chipf.index("Not in effect"), chipf.index("okc("))  # checked before any green
        self.assertIn('"(set, not in effect: " + why.words + ")"', self.fn(script, "prefText(m, v, why)"))
        kv = self.fn(script, "preferencesKV(pf, stale, df)")
        self.assertIn("const why = notEnforced(df)", kv)
        for call in ("prefText(CLOUDL, pf.cloud_block_level, why)", "membership(pf.cloud_membership, why)",
                     "prefChip(DPREF, pf.network_protection, last, why)", "prefChip(DPREF, pf.pua, last, why)",
                     "prefChip(CFAM, pf.cfa, last, why)"):
            self.assertIn(call, kv)
        # The samples hold each condition with a block setting.
        d = {n: sample(n)["protection"]["defender"] for n in SAMPLES}
        self.assertEqual(("normal", "enabled", "block"), (d["healthy"]["mode"], d["healthy"]["realtime"],
                                                          d["healthy"]["preferences"]["network_protection"]))
        self.assertEqual(("passive", "block"), (d["hostile"]["mode"], d["hostile"]["preferences"]["network_protection"]))
        self.assertEqual(("normal", "disabled", "block"), (d["attention"]["mode"], d["attention"]["realtime"],
                                                           d["attention"]["preferences"]["pua"]))
        self.assertEqual(("unknown", "block"), (d["degraded"]["status"], d["degraded"]["preferences"]["network_protection"]))

    def test_3_membership_off_is_the_off_chip(self):
        script = self.script()
        self.assertIn('const membership = (v, why) => v === "off" ? chip("off", "Off") : prefText(MAPSW, v, why);', script)
        self.assertIn("off", [sample(n)["protection"]["defender"]["preferences"]["cloud_membership"] for n in SAMPLES])
        self.assertIn('h("dd", null, prefText(CLOUDL, pf.cloud_block_level, why))', script)  # the level stays a fact line

    def test_4_settings_are_kept_and_shown_when_the_defender_block_is_unknown(self):
        d = DefenderSettings.defender_schema()
        self.assertEqual(["preferences"], d["x-kept"])
        degraded = sample("degraded")
        snapshot_check.validate(degraded)
        self.assertEqual({"status", "reason", "preferences"}, set(degraded["protection"]["defender"]))
        bad = sample("degraded")
        bad["protection"]["defender"]["preferences"]["cfa"] = "on"
        with self.assertRaises(snapshot_check.Rejected):  # a kept block is still checked
            snapshot_check.validate(bad)
        script = self.script()
        self.assertIn('for (const k of sch["x-kept"] || []) if (own(out, k)) kept[k] = out[k];', script)
        kv = self.fn(script, "defenderKV(df, stale, compact)")
        self.assertIn('frag(blockState(df, "Defender state"), h("dl", {class:"kv"}, preferencesKV(df.preferences, stale, df)))', kv)
        self.assertEqual(1, len(re.findall(r'"x-kept"', json.dumps(snapshot_check.load_schema()))))  # only this block

    def test_5_a_value_outside_the_table_is_unknown_with_the_raw_value_as_text(self):
        script = self.script()
        self.assertIn('const unlisted = (v) => [chip("unk", "Unknown"), " ", h("span", {class:"muted small"}, '
                      '"value not known to this panel: ", new Txt(String(v)))];', script)
        chipf = self.fn(script, "prefChip(m, v, last, why)")
        self.assertTrue(chipf.lstrip().startswith("if (!own(m, v)) return unlisted(v);"))  # before m[v] is read
        self.assertIn("if (!own(m, v)) return unlisted(v);", self.fn(script, "prefText(m, v, why)"))


class DefenderSettingsReview2(unittest.TestCase):
    """Second review of P6a: an unknown Defender state claims no fault ("Unknown if in effect", grey), told apart by a
    kind from notEnforced, not by its words; a read time later than written is last known. The repository has no way
    to run the page's functions in a test, so these check its source text, as the other panel tests do."""
    script = staticmethod(DefenderSettings.script)
    fn = staticmethod(DefenderSettingsReview.fn)

    def test_unknown_state_is_grey_unknown_if_in_effect_and_known_causes_stay_red(self):
        script = self.script()
        self.assertIn('const STATE_UNKNOWN = {kind:"unknown", words:"Defender\'s state is unknown"};', script)
        rule = self.fn(script, "notEnforced(df)")
        lines = [x.strip() for x in rule.strip().splitlines()]
        self.assertEqual(['if (df.status !== "collected") return STATE_UNKNOWN;',  # block not collected
                          'if (df.mode === "passive" || df.mode === "sxs_passive") return {kind:"known", words:"Defender is passive"};',
                          'if (df.mode === "edr_block") return {kind:"known", words:"Defender is in EDR block mode (passive)"};',
                          'if (df.realtime === "disabled") return {kind:"known", words:"real-time protection is off"};',
                          # collected, mode or real-time unknown, null or absent, no known cause
                          'if (df.mode !== "normal" || df.realtime !== "enabled") return STATE_UNKNOWN;',
                          "return null;"], lines)
        chipf = self.fn(script, "prefChip(m, v, last, why)")
        self.assertIn('return why.kind === "known"', chipf)
        self.assertIn('[chip("unk", "Unknown if in effect"), " ", h("span", {class:"muted small"}, word + " set; whether '
                      'it is in effect is unknown: " + why.words + ".")]', chipf)
        text = self.fn(script, "prefText(m, v, why)")
        self.assertIn('why.kind === "known" ? "(set, not in effect: " + why.words + ")"', text)
        self.assertIn(': "(set; whether it is in effect is unknown: " + why.words + ")"', text)
        for body in (chipf, text):  # the kind decides, never the words
            self.assertNotIn("state is unknown", body)
            self.assertNotIn("why ===", body)
            self.assertNotIn("why.words ===", body)
        d = sample("degraded")["protection"]["defender"]  # the degraded sample shows the grey form
        self.assertEqual(("unknown", "block"), (d["status"], d["preferences"]["network_protection"]))

    def test_a_read_time_later_than_written_is_last_known(self):
        line = self.fn(self.script(), "readLine(pf)")
        guard = 'if (age < -5) return {old: true, line: "Read time is later than this snapshot: shown as last known."};'
        self.assertIn(guard, line)
        self.assertLess(line.index(guard), line.index("age > PREF_FRESH"))


class ControlRows(unittest.TestCase):
    """Release "Soon" P6b: protection.controls.items[].observation (control-observe: context counts and same_as_before)
    and the shown path "C:\\... (recorded as \\Device\\...)". The repository has no way to run the page's functions in
    a test, so the page is checked by its source text, as the other panel tests do."""
    script = staticmethod(DefenderSettings.script)

    @staticmethod
    def item_schema():
        return snapshot_check.load_schema()["properties"]["protection"]["properties"]["controls"]["properties"]["items"]["items"]

    @staticmethod
    def fn(script, head):
        return re.search(r"function " + re.escape(head) + r"\{(.*?)\n\}", script, re.S).group(1)

    def observations(self, name):
        return {c["id"]: c["observation"] for c in sample(name)["protection"]["controls"]["items"]}

    def test_schema_is_optional_and_bounded(self):
        s = self.item_schema()
        self.assertNotIn("observation", s["required"])  # an older writer stays valid
        o = s["properties"]["observation"]
        self.assertEqual(["object", "null"], o["type"])
        self.assertEqual(["phase", "at", "matches", "same_as_before", "context", "context_note"], o["required"])
        self.assertEqual(8, o["properties"]["context"]["properties"]["counts"]["maxItems"])
        for mutate in (lambda o: o.update(phase="later"), lambda o: o.update(same_as_before="yes"),
                       lambda o: o["context"]["counts"][0].update(count=-1), lambda o: o.pop("context_note"),
                       lambda o: o["context"]["counts"].extend([o["context"]["counts"][0]] * 8),
                       lambda o: o.update(context_note="x" * 301)):
            doc = sample("healthy")
            row = next(c for c in doc["protection"]["controls"]["items"] if c["observation"])
            mutate(row["observation"])
            with self.assertRaises(snapshot_check.Rejected):
                snapshot_check.validate(doc)

    def test_samples_hold_each_state(self):
        h, a, d, x = (self.observations(n) for n in SAMPLES)
        self.assertEqual(("apply", 0), (h["hvci-enable"]["phase"], h["hvci-enable"]["context"]["counts"][0]["count"]))
        self.assertEqual(2, a["hvci-enable"]["context"]["counts"][0]["count"])
        self.assertEqual(("rollback", False), (a["rdp-off"]["phase"], a["rdp-off"]["same_as_before"]))
        self.assertEqual(("rollback", None, None, None), (d["rdp-off"]["phase"], d["rdp-off"]["same_as_before"],
                                                          d["rdp-off"]["matches"], d["rdp-off"]["at"]))
        self.assertEqual((None, True), (d["hvci-enable"]["context"], bool(d["hvci-enable"]["context_note"])))
        lsa = x["lsa-protection"]
        self.assertEqual((True, True, 9990), (lsa["same_as_before"], lsa["context"]["counts"][0]["at_least"],
                                              lsa["context"]["counts"][0]["lsass"]))
        self.assertIn("<img", x["hvci-enable"]["context_note"])
        self.assertIsNone(h["lsa-protection"])  # waiting for a restart, not observed yet
        out = [e["recorded_path"] for e in sample("healthy")["programs"]["outbound"]["pending"]]
        self.assertTrue(any(r and r.startswith("\\Device\\") for r in out))
        spoof = [(e["path"], e["recorded_path"]) for e in sample("hostile")["programs"]["app_control"]["pending"]]
        self.assertIn(("C:\\Tools\\evil.exe", "\\Device\\HarddiskVolume3\\Windows\\System32\\notepad.exe"), spoof)
        for name in HOSTILE_NAMES:  # a file named like the composed text, on a drive-only path
            self.assertIn(("C:\\Tools\\" + name, None), spoof)
        # A: an unfinished later change shows no observation and says so; B: same as before beside a failed read-back
        items = {c["id"]: c for c in sample("attention")["protection"]["controls"]["items"]}
        self.assertIsNone(items["llmnr-off"]["observation"])
        self.assertTrue(items["llmnr-off"]["note"].startswith(UNFINISHED))
        self.assertEqual((True, False), (a["audit-filtering-connections"]["same_as_before"],
                                         a["audit-filtering-connections"]["matches"]))

    def test_page_words(self):
        script = self.script()
        line = self.fn(script, "observationLine(c, stale)")
        self.assertIn('if (o === undefined) return null;', line)
        self.assertIn('c.requested != null && c.effective === "pending" ? h("span", {class:"sub muted"}, "No observation '
                      'after a restart is recorded yet (control-observe).") : null', line)
        # B: green only with the read-back also recorded as matching; otherwise the statement is grey
        self.assertIn('o.same_as_before === true && o.matches === true ? okc(true, stale, "After rollback: same as before '
                      'the change")', line)
        self.assertIn(': o.same_as_before === true ? chip("unk", "After rollback: same as before the change")', line)
        self.assertEqual(1, line.count("okc("))
        self.assertIn('o.same_as_before === false ? [chip("warn", "After rollback: differs from before the change"), " ", '
                      'h("span", {class:"muted small"}, "(see the observation)")]', line)
        self.assertIn('[chip("unk", "After rollback: not compared"), " ", h("span", {class:"muted small"}, '
                      '"This observation does not record it (an older helper).")]', line)
        self.assertIn('o.matches === false ? chip("warn", "Read-back did not match") : o.matches === null ? '
                      'chip("unk", "Match not recorded") : null', line)
        ctx = self.fn(script, "contextLine(o, stale)")
        self.assertIn('chip("unk", "Event counts not read"), " ", o.context_note', ctx)
        self.assertIn('(c.at_least ? "at least " : "")', ctx)
        self.assertIn("A count of 0 means the query returned none: a cleared or rolled-over log gives the same.", ctx)
        self.assertNotIn('"ok"', ctx)
        self.assertIn("pairedState(c, ct.items), observationLine(c, stale)", script)

    def test_a_shown_path_is_composed_from_two_fields_and_never_parsed(self):
        script = self.script()
        self.assertIn('const shownPath = (path, rec) => isT(path) && isT(rec) ? new Txt(path.s + " (recorded as " + rec.s '
                      '+ ")") : path;', script)
        ident = self.fn(script, "identity(e)")
        self.assertIn("const base = isT(e.path) ? tbase(e.path) : null;", ident)  # the name from the drive form alone
        self.assertIn("pathLine(shownPath(e.path, e.rec), attn, e.nullKind)", ident)
        self.assertNotIn("pathBase", script)
        self.assertNotIn("lastIndexOf(\" (recorded as", script)
        self.assertEqual(3, script.count("rec:p.recorded_path") + script.count("rec:r.recorded_path"))
        self.assertIn("|| nonAscii(e.path) || nonAscii(e.rec) || nonAscii(e.name); }", script)  # a recorded form flags too
        for name in HOSTILE_NAMES:  # the base the page takes: the whole last segment, the hostile text kept
            self.assertEqual(name, ("C:\\Tools\\" + name).rsplit("\\", 1)[1])

    def test_path_fields_are_bounded_and_optional(self):
        root = snapshot_check.load_schema()["properties"]["programs"]["properties"]
        ac, ob = root["app_control"]["properties"], root["outbound"]["properties"]
        pending = snapshot_check.load_schema()["$defs"]["pending_program"]
        for props in (pending["properties"], ac["allow_list"]["items"]["properties"],
                      ob["pending"]["items"]["properties"], ob["allow_list"]["items"]["properties"]):
            self.assertEqual((["string", "null"], 300), (props["recorded_path"]["type"], props["recorded_path"]["maxLength"]))
        self.assertNotIn("recorded_path", pending["required"])  # an older writer stays valid
        doc = sample("hostile")
        doc["programs"]["app_control"]["pending"][0]["recorded_path"] = "x" * 301
        with self.assertRaises(snapshot_check.Rejected):
            snapshot_check.validate(doc)
        old = sample("healthy")  # an older writer: the composed text in path, no recorded_path
        for e in old["programs"]["outbound"]["pending"]:
            if e.pop("recorded_path", None):
                e["path"] += " (recorded as \\Device\\HarddiskVolume3\\x.exe)"
        snapshot_check.validate(old)


HOSTILE_NAMES = ("good.exe (recorded as good.exe", "good.exe (recorded as good.exe)")
UNFINISHED = "A later change was not completed; no observation is recorded for it."


class SnapshotJs(unittest.TestCase):
    def test_escapes_dangerous_sequences_and_round_trips(self):
        doc = {"a": "</script><!--<script>&amp;  ‮>", "b": [1, None, True], "c": "\U0001F600"}
        data = make_snapshot_js.encode(doc)
        for raw in (b"<", b">", b"&", " ".encode(), " ".encode()):
            self.assertNotIn(raw, data)
        data.decode("ascii")
        self.assertEqual(decode(data), doc)
        for name in SAMPLES:
            with self.subTest(name):
                doc = sample(name)
                data = make_snapshot_js.encode(doc)
                self.assertNotIn(b"<", data)
                self.assertEqual(decode(data), doc)

    def test_atomic_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "snapshot.js"
            out.write_text("old", encoding="ascii")
            rc = make_snapshot_js.main([str(PANEL / "samples" / "hostile.json"), "--out", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(out.read_bytes(), make_snapshot_js.encode(sample("hostile")))
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["snapshot.js"])

    def test_refuses_invalid_unless_unchecked(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            doc = sample("healthy")
            doc["schema"] = 2
            bad.write_text(json.dumps(doc), encoding="utf-8")
            out = Path(tmp) / "snapshot.js"
            self.assertEqual(make_snapshot_js.main([str(bad), "--out", str(out)]), 1)
            self.assertFalse(out.exists())
            self.assertEqual(make_snapshot_js.main([str(bad), "--out", str(out), "--unchecked"]), 0)

    def test_retime(self):
        doc = make_snapshot_js.retime(sample("healthy"), "written")
        snapshot_check.validate(doc)
        self.assertNotEqual(doc["written"], sample("healthy")["written"])


class Page(unittest.TestCase):
    def test_page_is_built_and_hashes_current(self):
        page = build_panel.PAGE.read_text(encoding="utf-8")
        self.assertEqual(build_panel.built(page), page, "run panel/tools/build_panel.py")

    def test_page_uses_no_html_sinks(self):
        page = build_panel.PAGE.read_text(encoding="utf-8")
        script = re.search(r"<script>(.*?)</script>", page, re.S).group(1)
        for sink in (r"\.innerHTML\s*=", r"\.outerHTML\s*=", r"insertAdjacentHTML\s*\(", r"document\.write", r"\beval\s*\(",
                     r"new Function\s*\(", r"setAttribute\(\s*[\"']on", r"setAttribute\(\s*[\"']style", r"\.srcdoc"):
            self.assertIsNone(re.search(sink, script), sink)
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page).group(1)
        for part in ("default-src 'none'", "connect-src 'none'", "require-trusted-types-for 'script'", "trusted-types wardbook-loader", "base-uri 'none'", "form-action 'none'"):
            self.assertIn(part, csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("unsafe-eval", csp)


if __name__ == "__main__":
    unittest.main()
