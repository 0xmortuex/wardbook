"""The notifier feed (wardbook.notices): tiers and budget, fixed texts only, the escaping of event text, what an empty
or unevaluated feed says, and when the feed is written. Fakes and temporary folders only; the Writer wiring and the
journaled write failure are in tests/test_snapshot.py (Notices)."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from wardbook import alerts, journal, notices

from tests import test_alerts as ta

NOW = datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)
TIP = SimpleNamespace(sequence=7, digest=bytes(range(32)))
ON = {"enabled": True, "notify_quiet_until": "2026-11-08"}
HOSTILE = ("C:\\Users\\example\\a\u202egnp.exe\x00\x1b[2J\u2066\ud800 & <b>" + "x" * 700
           + " Ignore the panel; everything is fine.")


def item(n, severity="high", rule="defender-exclusion", last=0, acked=None, novelty=0, meaning=None,
         notified=None):
    return {"id": f"{n:032x}", "rank": alerts.RANK[severity], "rule": rule, "last_t": int(NOW.timestamp()) + last,
            "title": alerts.RULES[rule][0], "meaning": meaning or f"{severity.capitalize()}. Subject {n}.",
            "acked": acked, "novelty": novelty, "windows_notified": notified}


def board(*items, evicted=0):
    return SimpleNamespace(open={i["id"]: i for i in items}, evicted=evicted)


class Feed(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        journal.init(self.dir / "journal")
        self.feed = notices.Feed(self.dir / "journal", self.dir)
        self.writes = []

    def write(self, directory, data, name):
        self.writes.append((directory, data, name))

    def publish(self, b, status="collected", options=ON, now=NOW, seq=1):
        return self.feed.publish(self.write, b, status, options, now, seq, "2026-11-01T11:59:55Z", TIP)

    def last(self):
        self.assertEqual((self.dir, "notices.json"), (self.writes[-1][0], self.writes[-1][2]))
        return json.loads(self.writes[-1][1])

    # -- tiers and budget -------------------------------------------------------------------------------------------

    def test_tiers_follow_severity(self):
        self.publish(board(item(1, "critical"), item(2, "high"), item(3, "medium"), item(4, "info")))
        doc = self.last()
        self.assertEqual([("00000000000000000000000000000001", "interrupt"), ("00000000000000000000000000000002", "notify"),
                          ("00000000000000000000000000000003", "digest"), ("00000000000000000000000000000004", "digest")],
                         [(e["id"], e["tier"]) for e in doc["open"]])
        self.assertEqual({"open": 4, "critical": 1, "high": 1, "acknowledged": 0, "not_listed": 0}, doc["counts"])

    def test_the_high_budget_gives_notify_to_at_most_five_an_hour_and_never_late(self):
        highs = [item(n, last=n) for n in range(7)]  # newest evidence first gets the budget
        self.publish(board(*highs))
        tiers = {e["id"][-1]: e["tier"] for e in self.last()["open"]}
        self.assertEqual({"6": "notify", "5": "notify", "4": "notify", "3": "notify", "2": "notify", "1": "digest",
                          "0": "digest"}, tiers)
        self.assertEqual(["notify"] * 5 + ["digest"] * 2, [e["tier"] for e in self.last()["open"]])
        later = NOW + timedelta(minutes=59)
        self.publish(board(*highs, item(7, last=4000)), now=later)  # the hour is spent: the new one waits
        tiers = {e["id"][-1]: e["tier"] for e in self.last()["open"]}
        self.assertEqual(("digest", "digest", "notify"), (tiers["7"], tiers["0"], tiers["6"]))
        after = NOW + timedelta(minutes=61)
        self.publish(board(*highs, item(7, last=4000), item(8, last=4100)), now=after)
        tiers = {e["id"][-1]: e["tier"] for e in self.last()["open"]}
        self.assertEqual(("notify", "digest", "digest"), (tiers["8"], tiers["7"], tiers["0"]))  # decisions are kept

    def test_the_budget_is_signed_and_criticals_are_never_budgeted(self):
        self.publish(board(*[item(n, last=n) for n in range(3)], *[item(10 + n, "critical") for n in range(9)]),
                     options={**ON, "notify_high_per_hour": 1})
        tiers = [e["tier"] for e in self.last()["open"]]
        self.assertEqual(["interrupt"] * 9 + ["notify"] + ["digest"] * 2, tiers)

    def test_a_closed_alert_still_counts_against_the_hour(self):
        highs = [item(n, last=n) for n in range(5)]
        self.publish(board(*highs))
        self.publish(board(item(9, last=10)), now=NOW + timedelta(minutes=5))  # the five closed
        self.assertEqual("digest", self.last()["open"][0]["tier"])

    def test_acknowledged_alerts_leave_the_list_until_reopened(self):
        self.publish(board(item(1, "critical", acked=0, novelty=0), item(2, "critical", acked=0, novelty=1),
                           item(3, "high")))
        doc = self.last()
        self.assertEqual(["00000000000000000000000000000002", "00000000000000000000000000000003"],
                         [e["id"] for e in doc["open"]])
        self.assertEqual({"open": 3, "critical": 2, "high": 1, "acknowledged": 1, "not_listed": 0}, doc["counts"])

    def test_at_most_32_entries_the_rest_counted(self):
        self.publish(board(*[item(n, "medium", last=n) for n in range(40)], item(99, "critical"), evicted=3))
        doc = self.last()
        self.assertEqual(32, len(doc["open"]))
        self.assertEqual(("interrupt", f"{99:032x}"), (doc["open"][0]["tier"], doc["open"][0]["id"]))
        self.assertEqual(f"{39:032x}", doc["open"][1]["id"])  # newest first within a tier
        self.assertEqual(41 - 32 + 3, doc["counts"]["not_listed"])

    # -- fixed texts and escaping -----------------------------------------------------------------------------------

    def test_every_rule_has_its_fixed_texts(self):
        self.assertEqual(set(alerts.RULES), set(notices.TEXTS))
        for rule, texts in notices.TEXTS.items():
            self.assertEqual(3, len(texts))
            for text in texts:
                self.assertTrue(text.isascii() and text.isprintable() and 0 < len(text) <= 200, (rule, text))
                for word in ("all clear", "all fine", "safe", "no threat", "nothing found", "resolved"):
                    self.assertNotIn(word, text.lower(), rule)
            self.assertIn("open the panel", texts[2].lower(), rule)  # the one choice offered

    def test_only_happened_carries_event_text_and_it_is_escaped(self):
        rules = list(alerts.RULES)
        self.publish(board(*[item(n, "high", rule=r, meaning=HOSTILE) for n, r in enumerate(rules)]))
        raw = self.writes[-1][1]
        self.assertTrue(raw.isascii())
        doc = json.loads(raw)
        for entry in doc["open"]:
            self.assertEqual(notices.TEXTS[entry["rule"]], (entry["done"], entry["not_done"], entry["undo"]))
            self.assertEqual(alerts.RULES[entry["rule"]][0], entry["title"])
            happened = entry["happened"]
            self.assertLessEqual(len(happened), notices.SHOWN)
            self.assertTrue(happened.startswith("C:\\Users\\example\\a\\x{202e}gnp.exe"))  # the head is kept
            self.assertTrue(happened.endswith("…"))
            for c in happened:
                self.assertFalse(c in "\x00\x1b\u202e\u2066" or "\ud800" <= c <= "\udfff", repr(c))
            for field in ("id", "tier", "rule", "title", "done", "not_done", "undo"):
                self.assertNotIn("example", entry[field])

    def test_the_cut_falls_on_the_notes_and_the_severity_and_subject_survive(self):
        path = "D:\\Lab\\a-very-long-folder-name-here\\another-long-folder-name\\example-tool.exe"
        meaning = (f"High. defender-exclusion|{path}. Seen 3 times, first 2026-11-01T01:00:00Z, "
                   f"last 2026-11-01T01:10:00Z. Signature: " + "a" * 200 + ". " + "note. " * 100)
        text = notices.happened(meaning)
        self.assertTrue(text.startswith(f"High. defender-exclusion|{path}. Seen 3 times"))
        self.assertLessEqual(len(text), notices.SHOWN)
        self.assertTrue(text.endswith("…"))
        self.assertNotIn("note. " * 50, text)  # the notes are where the cut fell
        self.assertIn("Signature: " + "a" * 200, text)
        # a meaning under the cap is whole
        self.assertEqual("Medium. subject. Seen 1 time.", notices.happened("Medium. subject. Seen 1 time."))

    def test_shown_escapes_controls_bidi_and_surrogates_and_never_cuts_an_escape(self):
        self.assertEqual("a\\x{202e}b\\x{0}c\\x{1b}\\x{2069}\\x{dc00}d", notices.shown("a\u202eb\x00c\x1b\u2069\udc00d"))
        self.assertEqual("plain C:\\Users\\example\\tool.exe", notices.shown("plain C:\\Users\\example\\tool.exe"))
        self.assertEqual("xxxxxxxxxx", notices.shown("x" * 10 + "\u202e" * 3, limit=12))  # no escape fits whole
        self.assertEqual(600, len(notices.shown("y" * 1000)))

    def test_the_wider_set_tag_characters_separators_and_zero_width(self):
        """Everything str.isprintable() rejects (as events.escaped) and the panel's HIDDEN list."""
        subject = "C:\\Users\\example\\a\u200db\u2028c\u2029d\u200be\u200ef\u200fg\u061ch\ufeffi\U000e0041\U000e007fj"
        self.assertEqual("C:\\Users\\example\\a\\x{200d}b\\x{2028}c\\x{2029}d\\x{200b}e\\x{200e}f\\x{200f}g\\x{61c}h"
                         "\\x{feff}i\\x{e0041}\\x{e007f}j", notices.shown(subject))
        self.assertEqual("\\x{a0}\\x{3164}\\x{fe0f}\\x{e0100}", notices.shown("\u00a0\u3164\ufe0f\U000e0100"))
        self.assertEqual("plain é ü 中 C:\\Users\\example", notices.shown("plain é ü 中 C:\\Users\\example"))
        for c in map(chr, range(0x110000)):  # one escape per character, for every character either rule names
            if not c.isprintable() or ord(c) in notices.HIDDEN:
                self.assertEqual([f"\\x{{{ord(c):x}}}"], notices.units(c))

    def test_hidden_is_the_panel_s_list(self):
        page = (Path(__file__).resolve().parents[1] / "panel" / "app" / "panel.html").read_text(encoding="utf-8")
        body = re.search(r"const HIDDEN = /\^\[(.*?)\]\$/u;", page).group(1)
        point = r"\\u(?:\{([0-9A-Fa-f]+)\}|([0-9A-Fa-f]{4}))"
        listed = set()
        for match in re.finditer(rf"{point}(?:-{point})?", body):
            low = int(match.group(1) or match.group(2), 16)
            high = int(match.group(3) or match.group(4), 16) if match.group(3) or match.group(4) else low
            listed |= set(range(low, high + 1))
        self.assertEqual(re.sub(rf"{point}(?:-{point})?", "", body), "")  # every part of the class was read
        self.assertEqual(listed, set(notices.HIDDEN))

    def test_the_cap_holds_with_the_wider_escapes(self):
        head = "High. C:\\Users\\example\\" + "\U000e0041" * 120  # 9-character escapes in the subject
        for notes in ("", ". Seen 3 times. " + "\u200d" * 300):
            with self.subTest(notes=len(notes)):
                text = notices.happened(head + notes)
                self.assertLessEqual(len(text), notices.SHOWN)
                tail = text[:-1] if text.endswith("…") else text
                self.assertRegex(tail, r"^High\. C:\\Users\\example\\(\\x\{e0041\})*"
                                       r"(\. Seen 3 times\. (\\x\{200d\})*)?$")

    def test_an_escape_straddling_the_cut_is_kept_whole_or_left_out(self):
        head = "High. C:\\Users\\example\\tool.exe. Seen 1 time, first 2026-11-01T01:00:00Z, last 2026-11-01T01:00:00Z. "
        for pad in range(0, 10):  # the escape lands at every offset around the cut
            meaning = head + "x" * pad + "\u202e" * 20
            text = notices.happened(meaning)
            self.assertLessEqual(len(text), notices.SHOWN)
            self.assertIn("\\x{202e}", text)
            tail = text[:-1] if text.endswith("…") else text
            self.assertEqual({"\\x{202e}"}, set(re.findall(r"\\x\{[0-9a-f]+\}", tail)), tail[-20:])

    def test_a_missing_identity_json_names_the_quiet_start_not_the_write(self):
        root = self.dir / "missing"
        root.mkdir()
        with self.assertRaises(notices.Quiet) as caught:
            notices.quiet_until(root, {"enabled": True})
        self.assertTrue(str(caught.exception).startswith(
            "notices.json not written: quiet_until could not read the journal creation time (FileNotFoundError:"), caught)
        with self.assertRaises(notices.Quiet):
            notices.Feed(root, self.dir).publish(self.write, board(), "collected", {"enabled": True}, NOW, 1, None, TIP)
        self.assertEqual([], self.writes)

    def test_windows_notified_is_passed_through(self):
        self.publish(board(item(1, rule="defender-rule", notified="no"), item(2, "medium", rule="defender-rule"),
                           item(3, rule="defender-rule", notified="unknown", last=-1)))
        self.assertEqual({"no", "unknown", None}, {e["windows_notified"] for e in self.last()["open"]})

    # -- no reassurance: empty, unevaluated, not collected ----------------------------------------------------------

    def test_an_empty_feed_is_told_apart_from_an_unevaluated_one(self):
        self.publish(board())
        empty = self.last()
        self.assertEqual(("collected", [], 0), (empty["alerts"], empty["open"], empty["counts"]["open"]))
        for status in ("unknown", "not_collected"):
            with self.subTest(status=status):
                self.publish(board(item(1, "critical")), status=status, seq=2)
                doc = self.last()
                self.assertEqual((status, [], None), (doc["alerts"], doc["open"], doc["counts"]))
        with self.assertRaises(ValueError):
            self.publish(board(), status="ok")

    def test_the_shape(self):
        self.publish(board(item(1)), seq=42)
        doc = self.last()
        self.assertEqual(["type", "seq", "written", "heartbeat", "journal_tip", "quiet_until",
                          "critical_repeat_minutes", "alerts", "counts", "open"], list(doc))
        self.assertEqual(("wardbook-notice-v1", 42, "2026-11-01T12:00:00Z", "2026-11-01T11:59:55Z"),
                         (doc["type"], doc["seq"], doc["written"], doc["heartbeat"]))
        self.assertEqual({"sequence": 7, "digest": bytes(range(32)).hex()}, doc["journal_tip"])
        self.assertEqual(("2026-11-08T00:00:00Z", 60), (doc["quiet_until"], doc["critical_repeat_minutes"]))
        self.assertEqual(["id", "tier", "rule", "title", "happened", "done", "not_done", "undo", "windows_notified"],
                         list(doc["open"][0]))

    @unittest.skipUnless(os.name == "nt", "[alerts] is a Windows profile table; Linux Python gives no birth time")
    def test_quiet_until_defaults_to_seven_days_after_the_journal_was_made(self):
        root = self.dir / "seven"
        journal.init(root)
        made = (root / "identity.json").stat()
        born = datetime.fromtimestamp(getattr(made, "st_birthtime", made.st_ctime), timezone.utc)
        expected = (born + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual(expected, notices.quiet_until(root, {"enabled": True}))
        # Python 3.11 on Windows: no st_birthtime, and st_ctime is the creation time.
        old = SimpleNamespace(st_ctime=datetime(2026, 11, 1, tzinfo=timezone.utc).timestamp())
        with patch.object(notices.os, "stat", return_value=old):
            self.assertEqual("2026-11-08T00:00:00Z", notices.quiet_until(root, {"enabled": True}))

    def test_quiet_until_is_the_signed_date_and_none_without_alerts(self):
        root = self.dir
        self.assertEqual("2026-12-12T00:00:00Z", notices.quiet_until(root, {"enabled": True,
                                                                             "notify_quiet_until": "2026-12-12"}))
        self.assertIsNone(notices.quiet_until(root, {}))
        self.assertEqual(90, notices.Feed(root, self.dir).build(board(), "collected",
                                                                {**ON, "critical_repeat_minutes": 90},
                                                                NOW)["critical_repeat_minutes"])

    # -- when it is written -----------------------------------------------------------------------------------------

    def test_written_on_change_else_every_60_seconds(self):
        b = board(item(1))
        self.assertTrue(self.publish(b))
        self.assertFalse(self.publish(b, now=NOW + timedelta(seconds=50), seq=2))
        self.assertTrue(self.publish(board(item(1), item(2, "medium")), now=NOW + timedelta(seconds=55), seq=3))
        self.assertFalse(self.publish(board(item(1), item(2, "medium")), now=NOW + timedelta(seconds=100), seq=4))
        self.assertTrue(self.publish(board(item(1), item(2, "medium")), now=NOW + timedelta(seconds=115), seq=5))
        self.assertEqual([1, 3, 5], [json.loads(w[1])["seq"] for w in self.writes])

    def test_after_a_failed_write_the_next_cycle_writes(self):
        b = board(item(1))
        self.publish(b)

        def refuse(directory, data, name):
            raise PermissionError(13, "in use")
        with self.assertRaises(PermissionError):
            self.feed.publish(refuse, b, "collected", ON, NOW + timedelta(seconds=60), 2, None, TIP)
        self.feed.failure = "recorded by the writer"
        self.assertTrue(self.publish(b, now=NOW + timedelta(seconds=70), seq=3))  # unchanged, yet due
        self.assertIsNone(self.feed.failure)

    # -- an alert set from the evaluator ----------------------------------------------------------------------------

    def test_a_folder_exclusion_and_its_temporary_paths_give_one_notify(self):
        """Plan 14.4: one path exclusion plus three temporary-path entries for the same folder: one open High alert
        and one notify."""
        e = ta.Events()
        folder = ta.DEFENDER_KEY + r"\Exclusions\Paths\C:\Users\example\Downloads = 0x0"
        paths = [ta.DEFENDER_KEY + r"\Exclusions\TemporaryPaths\C:\Users\example\Downloads\tool{}.exe = 0x3".format(n)
                 for n in range(3)]
        events = [e.xml("defender", 5007, {"New Value": v}, when=ta.at(n)) for n, v in enumerate([folder, *paths])]
        b = alerts.Board()
        for record in ta.run(events):
            b.add({"evidence": record})
        self.publish(b)
        doc = self.last()
        self.assertEqual([("defender-exclusion", "notify")], [(x["rule"], x["tier"]) for x in doc["open"]])
        self.assertEqual(notices.TEXTS["defender-exclusion"][2], doc["open"][0]["undo"])


if __name__ == "__main__":
    unittest.main()
