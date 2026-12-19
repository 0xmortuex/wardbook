"""defender-restore: one quarantined file back into the trusted folder, on the owner's explicit command.

No test here runs MpCmdRun.exe, a Defender cmdlet or anything elevated. FakeTool stands in for Defender's tool: it
answers the listing with canned bytes and, for a restore, writes a file into the folder it is given. The listing
format it prints is the UNVERIFIED format wardbook/defender_restore.py assumes. The trusted folder is a temporary
folder; the folder check, the exclusion read and Defender's own check are stand-ins (their own tests are in
tests/test_trusted_folder.py).
"""
import hashlib
import io
import json
import os
from pathlib import Path, PureWindowsPath
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from wardbook import __main__ as cli, control, defender_restore as dr, journal, windows_controls as win
from wardbook.codec import Invalid, canonical, sha

WINDOWS = sys.platform == "win32"
ORIGINAL = "C:\\Users\\example\\Downloads\\tool.exe"
EICAR = "C:\\Users\\example\\Desktop\\eicar.com"
THREAT = "Trojan:Win32/Example.A!ml"
OTHER = "Virus:DOS/EICAR_Test_File"
WHEN = "11/30/2026 10:00:00 AM (UTC)"
LATER = "12/1/2026 9:00:00 AM (UTC)"
EXE = Path("X:\\Defender\\MpCmdRun.exe")
PAYLOAD = b"restored bytes, never run"


def listing(*groups, heading="The following items are quarantined:"):
    """Bytes as `MpCmdRun -Restore -ListAll` is assumed to print them: (threat, [(kind, path, time), ...]) groups."""
    lines = [heading, ""]
    for threat, items in groups:
        lines.append("ThreatName = " + threat)
        lines.extend(f"      {kind}:{path} quarantined at {when}" for kind, path, when in items)
        lines.append("")
    return "\r\n".join(lines).encode("utf-8", "surrogatepass")


def ident(path, threat=THREAT, when=WHEN):
    """An entry's ID as the design states it, computed here without the module: the first 16 hex characters of the
    SHA-256 over the original path, the threat name and the quarantine time, each prefixed with its length."""
    text = "".join(f"{len(part)}:{part}" for part in (path, threat, when))
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


ONE = listing((THREAT, [("file", ORIGINAL, WHEN)]),
              (OTHER, [("file", EICAR, WHEN), ("regkey", "HKLM\\SOFTWARE\\Example", WHEN)]))
ID = ident(ORIGINAL)


class FakeTool:
    """Defender's tool as the seam sees it: (argv, what, timeout) in, standard output out."""

    def __init__(self, order, listed=ONE):
        self.listed, self.calls, self.order = listed, [], order
        self.second = None  # what the listing says from its second reading on, before the tool runs; None: the same
        self.after = None  # what the listing says once a restore has run; None: the same as before
        self.lists = 0
        self.error = None  # raised instead of restoring
        self.restores = True  # False: reports success but writes no file
        self.extra = ()  # other names that appear in the folder during the restore
        self.ran = False

    def __call__(self, argv, what, timeout):
        argv = [str(a) for a in argv]
        self.calls.append((argv, timeout))
        if argv[1:] == ["-Restore", "-ListAll"]:
            self.order.append("list")
            self.lists += 1
            listed = (self.after if self.ran and self.after is not None else
                      self.second if self.lists > 1 and self.second is not None else self.listed)
            if isinstance(listed, Exception):
                raise listed
            return listed
        assert argv[1:3] == ["-Restore", "-FilePath"] and argv[4] == "-Path" and len(argv) == 6, argv
        self.order.append("restore")
        self.ran = True
        if self.error:
            raise self.error
        folder = Path(argv[5])
        if self.restores:
            (folder / PureWindowsPath(argv[3]).name).write_bytes(PAYLOAD)
        for name in self.extra:
            (folder / name).write_bytes(b"other")
        return b"Restoring the following quarantined items to " + argv[5].encode() + b":\r\n"

    def restored(self):
        return [argv for argv, _ in self.calls if "-FilePath" in argv]


@unittest.skipUnless(WINDOWS, "the trusted folder is a Windows path")
class Base(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(os.path.realpath(temp.name))
        self.root = self.tmp / "journal"
        journal.init(self.root)
        self.folder = self.tmp / "Trusted"
        self.folder.mkdir()
        self.cfg = SimpleNamespace(defender={"trusted_folder": str(self.folder)})
        self.order = []  # the Windows calls of one command, in the order they were made
        self.tool = FakeTool(self.order)
        self.state = {"folder": str(self.folder), "excluded": True}
        self.answer = {"excluded": True}

        def step(name, value):
            def call(folder):
                self.order.append(name)
                return value()
            return MagicMock(side_effect=call)
        self.ready = step("ready", lambda: None)
        self.read = step("exclusion", lambda: dict(self.state))
        self.check = step("effective", lambda: dict(self.answer))
        never = AssertionError("a unit test reached a real Windows call")
        for target, name, value in (
                (dr, "tool", lambda: EXE), (dr, "run_tool", self.tool), (dr, "exclusion", self.read),
                (dr, "effective", self.check), (dr, "ready", self.ready), (dr, "account", lambda: "owner"),
                # Nothing below the seam may run: not the real tool, not PowerShell, not a write to Defender.
                (win, "child_run", MagicMock(side_effect=never)), (win, "child_code", MagicMock(side_effect=never)),
                (win, "child_streams", MagicMock(side_effect=never)),
                (win, "powershell", MagicMock(side_effect=never)), (win, "write", MagicMock(side_effect=never)),
                (subprocess, "run", MagicMock(side_effect=never))):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def records(self):
        return [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]

    def untouched(self):
        """Nothing was restored, nothing was recorded, nothing is in the trusted folder."""
        self.assertEqual(([], [], []), (self.tool.restored(), self.records(), os.listdir(self.folder)))

    def refused(self, words, item=ID, yes=True, cfg=None, page=1):
        with self.assertRaisesRegex(Invalid, words) as caught:
            dr.restore(self.root, cfg or self.cfg, item, yes, page)
        self.assertEqual(([], []), (self.tool.restored(), self.records()))
        return str(caught.exception)


class Listing(Base):
    def test_without_an_item_it_lists_each_quarantined_file_with_an_id_and_changes_nothing(self):
        result = dr.restore(self.root, self.cfg)
        self.assertEqual([{"id": ident(ORIGINAL), "threat": THREAT, "original_path": ORIGINAL, "quarantined": WHEN,
                           "restorable": True},
                          {"id": ident(EICAR, OTHER), "threat": OTHER, "original_path": EICAR, "quarantined": WHEN,
                           "restorable": True}], result["quarantined_files"])
        self.assertEqual((True, 0, 1, ["The following items are quarantined:"], str(self.folder)),
                         (result["dry_run"], result["not_shown"], result["other_items"], result["tool_heading"],
                          result["trusted_folder"]))
        self.assertEqual((2, 1, 1), (result["listed"], result["page"], result["pages"]))
        self.assertNotIn("--page", result["note"])  # one page: nothing more to ask for
        self.assertIn("run the command again with --item and the id of one entry", result["note"])
        self.assertEqual([([str(EXE), "-Restore", "-ListAll"], dr.LIST_SECONDS)], self.tool.calls)  # the listing only
        self.untouched()
        self.assertEqual("0", str(journal.inspect(self.root).sequence))
        canonical(result)

    def test_the_id_is_sixteen_hex_characters_over_path_threat_and_time_as_listed(self):
        item = {"path": ORIGINAL, "threat": THREAT, "quarantined": WHEN, "kind": "file"}
        self.assertEqual((16, ident(ORIGINAL)), (dr.ID_LENGTH, dr.item_id(item)))
        self.assertRegex(dr.item_id(item), "^[0-9a-f]{16}$")
        self.assertGreaterEqual(dr.ID_LENGTH, 16)  # 64 bits or more: a second entry with a chosen ID is out of reach
        self.assertEqual(dr.item_id(item), dr.item_id(dict(item)))  # the same entry, the same ID, in every listing
        changed = {dr.item_id({**item, key: item[key] + "x"}) for key in ("path", "threat", "quarantined")}
        self.assertEqual(3, len(changed - {dr.item_id(item)}))  # any change to one of the three gives another ID
        self.assertEqual(dr.item_id(item), dr.item_id({**item, "kind": "other"}))
        # Each part is prefixed with its length: text cannot move from one part into the next and keep the ID.
        self.assertNotEqual(dr.item_id({**item, "path": "C:\\q\\ab", "threat": "c"}),
                            dr.item_id({**item, "path": "C:\\q\\a", "threat": "bc"}))
        self.assertNotEqual(dr.item_id(item), dr.item_id({**item, "path": ORIGINAL.upper()}))  # as listed, not folded

    def test_a_long_listing_is_shown_in_pages_so_that_every_entry_can_be_selected(self):
        total = 2 * dr.SHOWN + 5
        self.tool.listed = listing((THREAT, [("file", f"C:\\q\\f{i}.exe", WHEN) for i in range(total)]))
        result = dr.restore(self.root, self.cfg)
        self.assertEqual((200, dr.SHOWN, total - dr.SHOWN, total, 1, 3),
                         (dr.SHOWN, len(result["quarantined_files"]), result["not_shown"], result["listed"],
                          result["page"], result["pages"]))
        self.assertIn("this is page 1 of 3, in the order Defender lists them: --page <number> shows another page",
                      result["note"])
        seen = []
        for page, count in ((1, dr.SHOWN), (2, dr.SHOWN), (3, 5)):
            result = dr.restore(self.root, self.cfg, page=page)
            self.assertEqual((count, page, 3, total - count),
                             (len(result["quarantined_files"]), result["page"], result["pages"], result["not_shown"]))
            seen += [e["original_path"] for e in result["quarantined_files"]]
        self.assertEqual([f"C:\\q\\f{i}.exe" for i in range(total)], seen)  # every entry, once, in the tool's order
        last = dr.restore(self.root, self.cfg, page=3)["quarantined_files"][-1]  # the 405th entry: shown, and selectable
        self.assertEqual(last["id"], dr.restore(self.root, self.cfg, last["id"])["would_restore"]["id"])
        self.untouched()

    def test_a_page_that_does_not_exist_or_a_page_with_an_item_is_refused(self):
        self.refused("^the listing has 1 page \\(2 quarantined files, 200 a page\\); there is no page 2$", item=None,
                     yes=False, page=2)
        for page in (0, -1, True, "2", 1.0, None):
            with self.subTest(page=page):
                self.refused("^--page takes the number of a page of the listing: 1 or higher$", item=None, yes=False,
                             page=page)
        for yes in (False, True):
            self.refused("^--page belongs to the listing: leave it out with --item$", yes=yes, page=2)
        self.untouched()

    def test_entries_with_the_same_path_get_different_ids_and_are_still_not_restorable(self):
        # Defender's tool selects by path only (-FilePath), so an ID cannot tell it which of the two to restore.
        self.tool.listed = listing((THREAT, [("file", ORIGINAL, WHEN)]),
                                   ("Program:Win32/Other.B", [("file", ORIGINAL.upper(), LATER)]),
                                   (OTHER, [("file", EICAR, WHEN), ("regkey", EICAR, WHEN)]),
                                   (THREAT, [("file", "C:\\q\\stra\u00dfe.exe", WHEN), ("file", "C:\\q\\STRASSE.EXE", WHEN),
                                             ("file", "C:\\q\\alone.exe", WHEN)]))
        shown = dr.restore(self.root, self.cfg)["quarantined_files"]
        self.assertEqual(6, len({e["id"] for e in shown}))
        self.assertEqual([False, False, False, False, False, True], [e["restorable"] for e in shown])
        for entry in shown[:5]:  # the reason is next to each of them in the listing
            self.assertEqual(dr.SAME_PATH, entry["not_restorable"])
        self.assertIn("Defender's tool selects by path only", dr.SAME_PATH)
        self.assertNotIn("not_restorable", shown[5])
        for entry in shown[:2]:
            self.refused("^the entry " + entry["id"] + " \\(.*\\) is not restored by this command: another quarantine "
                         "entry has the same original path, .* restore the one you want in Windows Security, Protection "
                         "history\\. Nothing was restored$", item=entry["id"])
            self.refused("is not restored by this command", item=entry["id"], yes=False)  # the dry run says so too

    def test_two_entries_with_the_same_id_are_both_refused_and_listed(self):
        self.tool.listed = listing((THREAT, [("file", ORIGINAL, WHEN), ("file", ORIGINAL, WHEN), ("file", EICAR, WHEN)]))
        shown = dr.restore(self.root, self.cfg)["quarantined_files"]
        self.assertEqual([(ID, False, dr.SAME_ID), (ID, False, dr.SAME_ID), (ident(EICAR), True, None)],
                         [(e["id"], e["restorable"], e.get("not_restorable")) for e in shown])
        for yes in (False, True):
            self.refused("^2 listed entries have the ID " + ID + ": 1\\. C:\\\\Users\\\\example\\\\Downloads\\\\tool\\.exe "
                         "\\(Trojan:Win32/Example\\.A!ml, quarantined 11/30/2026 10:00:00 AM \\(UTC\\)\\); 2\\. .*\\. "
                         "wardbook cannot tell them apart and restores none$", yes=yes)
        self.untouched()

    def test_a_path_with_characters_outside_ascii_is_flagged_and_shown_escaped(self):
        cyrillic = "C:\\q\\t\u043e\u043el.exe"  # two Cyrillic letters that look like Latin o
        self.tool.listed = listing((THREAT, [("file", cyrillic, WHEN), ("file", ORIGINAL, WHEN)]))
        first, second = dr.restore(self.root, self.cfg)["quarantined_files"]
        self.assertEqual((cyrillic, True, "C:\\q\\t<U+043E><U+043E>l.exe", True),
                         (first["original_path"], first["non_ascii"], first["escaped"], first["restorable"]))
        self.assertFalse("non_ascii" in second or "escaped" in second)
        plan = dr.restore(self.root, self.cfg, first["id"])["would_restore"]  # the dry run carries the flag too
        self.assertEqual((True, "C:\\q\\t<U+043E><U+043E>l.exe"), (plan["non_ascii"], plan["escaped"]))

    def test_a_path_that_cannot_be_shown_exactly_or_is_no_plain_file_path_is_not_restorable(self):
        unshown = ["C:\\q\\inv\u202eoice.exe", "C:\\q\\" + "p" * 5000 + ".exe", "C:\\q\\half\udc80.exe",
                   "C:\\q\\tab\there.exe"]
        not_plain = ["C:\\q\\a\"b\\tool.exe",  # a quote in a middle component
                     "C:/q/tool.exe", "\\\\server\\share\\tool.exe", "tool.exe", "C:tool.exe", "C:\\", "C:\\q\\NUL",
                     "C:\\q\\tool.exe:stream", "C:\\q\\tool.exe.", "C:\\q\\\\tool.exe", "C:\\q\\..\\tool.exe",
                     "HKLM\\SOFTWARE\\Example", "C:\\q\\a<b.exe", "C:\\q\\what?.exe"]
        self.tool.listed = listing((THREAT, [("file", path, WHEN) for path in unshown + not_plain]))
        shown = dr.restore(self.root, self.cfg)["quarantined_files"]
        self.assertEqual([dr.UNSHOWN] * len(unshown) + [dr.NOT_PLAIN] * len(not_plain),
                         [e.get("not_restorable") for e in shown])
        self.assertFalse(any(e["restorable"] for e in shown))
        for entry in shown:
            self.refused("^the entry " + entry["id"] + " \\(.*\\) is not restored by this command: its path ",
                         item=entry["id"])
        self.untouched()


class DryRun(Base):
    def test_item_alone_shows_what_would_be_restored_and_changes_nothing(self):
        result = dr.restore(self.root, self.cfg, ID)
        destination = str(self.folder / "tool.exe")
        self.assertEqual({"id": ID, "threat": THREAT, "original_path": ORIGINAL, "quarantined": WHEN,
                          "destination": destination}, result["would_restore"])
        self.assertIs(True, result["dry_run"])
        self.assertEqual([str(EXE), "-Restore", "-FilePath", ORIGINAL, "-Path", str(self.folder)], result["command"])
        self.assertIn("nothing was changed; to restore this file, run the command again with --item " + ID + " --yes",
                      result["note"])
        self.assertEqual([([str(EXE), "-Restore", "-ListAll"], dr.LIST_SECONDS)], self.tool.calls)  # the listing only
        self.assertEqual(["ready", "exclusion", "effective", "list"], self.order)
        self.untouched()
        self.assertEqual("0", str(journal.inspect(self.root).sequence))
        canonical(result)

    def test_the_id_is_accepted_in_either_letter_case(self):
        self.assertEqual(ID, dr.restore(self.root, self.cfg, ID.upper())["would_restore"]["id"])


class Refusals(Base):
    def test_no_trusted_folder_configured(self):
        self.refused(r"^no trusted folder is configured: the signed configuration has no \[defender\] trusted_folder",
                     cfg=SimpleNamespace(defender={}))
        self.assertEqual([], self.order)

    def test_yes_needs_an_item(self):
        self.refused("^--yes restores one file: name it with --item and its ID from the listing$", item=None)
        self.assertEqual([], self.order)

    def test_the_item_is_hexadecimal_only_and_a_file_name_is_never_accepted(self):
        for bad in (ORIGINAL, "tool.exe", "$(calc.exe)", "`calc`", "'; calc; '", ID[:-1], ID + "0", ID[:-1] + "g",
                    " " + ID, ID + "\n", ID[:6] + " " + ID[6:], "", "0x" + ID[2:], "\uff10" * 16, 7, b"0123456789abcdef", ID[:12]):
            for yes in (False, True):
                with self.subTest(bad=bad, yes=yes):
                    self.refused("^--item takes the ID of one listed entry: exactly 16 hexadecimal characters, as "
                                 "defender-restore lists them; nothing else is accepted, and a file name never is$",
                                 item=bad, yes=yes)
        self.assertEqual([], self.order)  # refused before anything is read

    def test_a_missing_or_unreadable_journal_is_refused_before_the_tool_runs(self):
        with self.assertRaisesRegex(Invalid, "^the journal at .* cannot be read, so nothing could be recorded$"):
            dr.restore(self.tmp / "absent", self.cfg, ID, True)
        self.assertEqual([], self.order)

    def test_a_folder_that_is_missing_or_that_others_can_change_is_refused_before_anything_is_listed(self):
        for reason in ("the trusted folder cannot be used: C:\\Trusted does not exist",
                       "the trusted folder C:\\Trusted exists, but it was not made by an administrator the way wardbook "
                       "requires: it has an owner that is not an administrator"):
            for item, yes in ((None, False), (ID, False), (ID, True)):
                with self.subTest(reason=reason[:30], item=item, yes=yes):
                    self.order.clear()
                    self.ready.side_effect = Invalid(reason)
                    with self.assertRaises(Invalid) as caught:
                        dr.restore(self.root, self.cfg, item, yes)
                    self.assertEqual(reason, str(caught.exception))
                    self.assertEqual(([], []), (self.order, self.tool.calls))  # no exclusion read, no listing
                    self.ready.assert_called_with(str(self.folder))
        self.untouched()

    def test_the_folder_must_be_in_defenders_exclusion_list_as_far_as_it_can_be_read(self):
        self.state = {"folder": str(self.folder), "excluded": False}
        self.refused("is not in Defender's exclusion list, so Defender would remove a restored file again; apply the "
                     "control mp-trusted-folder first")
        self.state = {"folder": str(self.folder), "excluded": "unknown", "reason": "the list is hidden by policy (X)"}
        self.refused(r"^Defender's exclusion list cannot be read \(the list is hidden by policy \(X\)\), so it is unknown")
        self.read.side_effect = Invalid("Defender's exclusions are tamper protected")
        self.refused("^Defender's exclusions are tamper protected$")
        self.assertEqual([], self.tool.calls)  # not even the listing
        self.assertNotIn("effective", self.order)
        self.read.assert_called_with(str(self.folder))

    def test_defenders_own_check_must_confirm_the_exclusion(self):
        self.answer = {"excluded": False}
        self.refused("^Defender's exclusion list holds .*Trusted, but Defender's own check \\(MpCmdRun -CheckExclusion\\) "
                     "gives .*, so it is not confirmed that Defender leaves the folder alone; nothing was restored$")
        self.answer = {"excluded": "unknown", "reason": "MpCmdRun -CheckExclusion failed (exit code 2)"}
        said = self.refused("so it is not confirmed that Defender leaves the folder alone; nothing was restored$")
        self.assertIn("exit code 2", said)
        self.assertEqual([], self.tool.calls)  # not even the listing
        self.check.assert_called_with(str(self.folder))
        for item, yes in ((None, False), (ID, False)):  # the listing and the dry run are refused too
            with self.subTest(item=item), self.assertRaisesRegex(Invalid, "it is not confirmed"):
                dr.restore(self.root, self.cfg, item, yes)

    def test_an_id_that_is_not_in_the_listing(self):
        absent = "0123456789abcdef"
        self.refused("^no entry with the ID 0123456789abcdef is in Defender's quarantine listing now \\(2 quarantined files "
                     "listed\\); an entry's ID changes when its path, threat name or quarantine time changes\\. Run "
                     "defender-restore without --item to list the entries again\\. Nothing was restored$", item=absent)
        self.tool.listed = b"No quarantined items were found.\r\n"
        self.refused("\\(0 quarantined files listed; the tool printed: No quarantined items were found\\.\\)")
        self.tool.listed = b""
        self.refused("\\(0 quarantined files listed; the tool printed nothing\\)")

    def test_an_item_that_is_not_a_file_has_no_id_and_is_never_restored(self):
        self.tool.listed = listing((THREAT, [("regkey", ORIGINAL, WHEN), ("containerfile", ORIGINAL, WHEN)]))
        result = dr.restore(self.root, self.cfg)
        self.assertEqual(([], 2), (result["quarantined_files"], result["other_items"]))
        self.refused("^no entry with the ID " + ID + " is in Defender's quarantine listing now \\(0 quarantined files "
                     "listed\\)")

    def test_yes_restores_only_an_entry_that_is_listed_with_exactly_that_id_at_that_moment(self):
        shown = dr.restore(self.root, self.cfg, ID)  # the dry run the owner read
        self.assertEqual(ORIGINAL, shown["would_restore"]["original_path"])
        for changed in ((THREAT, [("file", ORIGINAL, LATER)]),  # quarantined again at another time
                        ("Program:Win32/Other.B", [("file", ORIGINAL, WHEN)]),  # another detection of that path
                        (THREAT, [("file", "C:\\Users\\example\\Downloads\\tool2.exe", WHEN)])):  # another file
            with self.subTest(changed=changed[0] + changed[1][0][1][-9:] + changed[1][0][2][:5]):
                self.tool.listed = listing(changed)
                self.refused("^no entry with the ID " + ID + " is in Defender's quarantine listing now \\(1 quarantined "
                             "files listed\\); an entry's ID changes when its path, threat name or quarantine time "
                             "changes")
        self.untouched()

    def test_an_existing_destination_is_never_overwritten(self):
        mine = self.folder / "tool.exe"
        mine.write_bytes(b"the owner's own file")
        with self.assertRaisesRegex(Invalid, "^a file named tool.exe is already in the trusted folder .*wardbook never "
                                    "overwrites"):
            dr.restore(self.root, self.cfg, ID, True)
        with self.assertRaisesRegex(Invalid, "never overwrites"):
            dr.restore(self.root, self.cfg, ID)
        self.assertEqual(([], [], b"the owner's own file"), (self.tool.restored(), self.records(), mine.read_bytes()))


class Restore(Base):
    def test_restores_the_one_file_and_records_it(self):
        result = dr.restore(self.root, self.cfg, ID, True)
        destination = self.folder / "tool.exe"
        self.assertEqual(PAYLOAD, destination.read_bytes())
        self.assertEqual((True, ID, THREAT, ORIGINAL, str(destination), sha(PAYLOAD), len(PAYLOAD), "owner", []),
                         (result["restored"], result["id"], result["threat"], result["original_path"],
                          result["destination"], result["sha256"], result["bytes"], result["account"], result["warnings"]))
        # Two listings, one restore, one listing: by absolute path, the path as Defender listed it, into the trusted
        # folder. The owner's argument (the ID) is in no command line.
        self.assertEqual([([str(EXE), "-Restore", "-ListAll"], dr.LIST_SECONDS),
                          ([str(EXE), "-Restore", "-ListAll"], dr.LIST_SECONDS),
                          ([str(EXE), "-Restore", "-FilePath", ORIGINAL, "-Path", str(self.folder)], dr.RESTORE_SECONDS),
                          ([str(EXE), "-Restore", "-ListAll"], dr.LIST_SECONDS)], self.tool.calls)
        self.assertFalse(any(ID in argument for argv, _ in self.tool.calls for argument in argv))
        intent, done = self.records()
        self.assertEqual(("quarantine_restore_intent", "quarantine_restored"), (intent["action"], done["action"]))
        self.assertEqual(("defender-restore", "malware", "observed", intent["record"]),
                         (done["source"], done["class"], done["basis"], done["record"]))
        fields = done["fields"]
        self.assertEqual((ID, ORIGINAL, str(destination), THREAT, WHEN, sha(PAYLOAD), len(PAYLOAD), "owner",
                          str(self.folder), str(EXE), []),
                         (fields["id"], fields["original_path"], fields["destination"], fields["threat"],
                          fields["quarantined"], fields["sha256"], fields["bytes"], fields["account"],
                          fields["trusted_folder"], fields["tool"], fields["warnings"]))
        self.assertEqual(ID, intent["fields"]["id"])
        self.assertRegex(done["occurred"], r"^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z$")
        self.assertNotIn("sha256", intent["fields"])
        self.assertEqual(["tool.exe"], os.listdir(self.folder))
        self.read.assert_called_once_with(str(self.folder))  # the exclusion list is read, never changed
        journal.inspect(self.root)
        canonical(result)

    def test_the_folder_is_checked_before_the_listing_and_again_immediately_before_the_tool_runs(self):
        dr.restore(self.root, self.cfg, ID, True)
        # The listing is read again after the second folder check, immediately before the tool: nothing in between.
        self.assertEqual(["ready", "exclusion", "effective", "list", "ready", "list", "restore", "list"], self.order)
        self.assertEqual([((str(self.folder),), {})] * 2, [tuple(c) for c in self.ready.call_args_list])

    def test_the_intent_is_in_the_journal_before_the_folder_is_checked_again_and_the_tool_runs(self):
        seen = []
        real = self.tool.__call__

        def watching(argv, what, timeout):
            if "-FilePath" in [str(a) for a in argv]:
                seen.append([r["action"] for r in self.records()])
            return real(argv, what, timeout)
        with patch.object(dr, "run_tool", watching):
            dr.restore(self.root, self.cfg, ID, True)
        self.assertEqual([["quarantine_restore_intent"]], seen)

    def test_a_journal_that_refuses_the_intent_stops_before_the_tool_runs(self):
        with patch.object(journal, "append", return_value={"accepted": 0, "rejected": 1}), \
                self.assertRaisesRegex(Invalid, "^the journal did not accept the quarantine_restore_intent record$"):
            dr.restore(self.root, self.cfg, ID, True)
        self.untouched()

    def test_a_second_restore_of_the_same_file_is_refused_by_the_existing_destination(self):
        dr.restore(self.root, self.cfg, ID, True)
        with self.assertRaisesRegex(Invalid, "never overwrites"):
            dr.restore(self.root, self.cfg, ID, True)
        self.assertEqual((1, 2), (len(self.tool.restored()), len(self.records())))

    def test_other_new_files_in_the_folder_are_reported_and_left_alone(self):
        self.tool.extra = ("second.dll", "bad\u202ename.exe")
        result = dr.restore(self.root, self.cfg, ID, True)
        warning, = result["warnings"]
        self.assertIn("2 other new entries appeared in the trusted folder during the restore: ", warning)
        self.assertIn("second.dll", warning)
        self.assertTrue(warning.isprintable())
        self.assertEqual(result["warnings"], self.records()[-1]["fields"]["warnings"])
        self.assertEqual(3, len(os.listdir(self.folder)))  # nothing deleted

    def test_the_listing_is_read_again_after_the_restore_and_a_change_is_a_warning(self):
        cases = (
            (listing((OTHER, [("file", EICAR, WHEN)])),
             "^after the restore, Defender's listing holds 0 entries with the ID " + ID + " where it held one: the "
             "quarantine changed during the restore$"),
            (listing((THREAT, [("file", ORIGINAL, WHEN), ("file", ORIGINAL, WHEN)])),
             "^after the restore, Defender's listing holds 2 entries with the ID " + ID + " where it held one: the "
             "quarantine changed during the restore; the restored file may be any one of them$"),
            (Invalid("MpCmdRun -Restore -ListAll failed (exit code 5): Access is denied"),
             "^Defender's quarantine could not be listed again after the restore \\(Invalid: MpCmdRun -Restore -ListAll "
             "failed \\(exit code 5\\): Access is denied\\), so whether the entry changed is unknown$"),
            (subprocess.TimeoutExpired("MpCmdRun.exe", dr.LIST_SECONDS),
             "^Defender's quarantine could not be listed again after the restore \\(Invalid: MpCmdRun -Restore -ListAll "
             "did not finish within"),
            (b"      a line that is no listing line\r\nThreatName = x\r\nnonsense\r\n",
             "^Defender's quarantine could not be listed again after the restore \\(Invalid: Defender's quarantine "
             "listing has a line this command cannot read"))
        for number, (after, words) in enumerate(cases):
            with self.subTest(case=number):
                for name in os.listdir(self.folder):
                    os.remove(self.folder / name)
                self.tool.ran, self.tool.after = False, after
                result = dr.restore(self.root, self.cfg, ID, True)
                warning, = result["warnings"]
                self.assertRegex(warning, words)
                self.assertTrue(result["restored"])  # a warning, not a failure: the file is where it was asked for
                done = self.records()[-1]
                self.assertEqual(("quarantine_restored", [warning]), (done["action"], done["fields"]["warnings"]))
                self.assertEqual(([], []), (result["may_be_another_entry"], done["fields"]["may_be_another_entry"]))

    def test_a_second_file_entry_for_the_same_path_after_the_restore_is_said_plainly_with_its_id(self):
        # Detected again between the last listing and the tool's own look: the tool selects by path only, so the file
        # now in the folder may be the newer entry. Said in the result and in the journal, with that entry's ID.
        other, third = ident(ORIGINAL, THREAT, LATER), ident(ORIGINAL.upper(), OTHER, LATER)
        self.tool.after = listing((THREAT, [("file", ORIGINAL, WHEN), ("file", ORIGINAL, LATER)]),
                                  (OTHER, [("file", ORIGINAL.upper(), LATER), ("file", EICAR, WHEN)]))
        result = dr.restore(self.root, self.cfg, ID, True)
        self.assertEqual((True, sorted([other, third])), (result["restored"], result["may_be_another_entry"]))
        warning, = result["warnings"]
        self.assertEqual("after the restore, Defender lists another quarantined item with the same original path ("
                         + ", ".join("file " + i for i in sorted([other, third])) + "). Defender's tool selects by path "
                         "only, so the restored file MAY be that other item and not the one you chose: compare its SHA-256 "
                         "with what you expect before you use it", warning)
        done = self.records()[-1]
        self.assertEqual(("quarantine_restored", sorted([other, third]), [warning], sha(PAYLOAD)),
                         (done["action"], done["fields"]["may_be_another_entry"], done["fields"]["warnings"],
                          done["fields"]["sha256"]))
        canonical(result)

    def test_an_item_of_any_other_kind_with_the_same_path_after_the_restore_is_named_too(self):
        # Defender's tool selects by path only, whatever kind of item the path belongs to: an item that is not a file
        # is named by its kind and the ID computed the same way, in the result and in the journal.
        key, box = ident(ORIGINAL, THREAT, LATER), ident(ORIGINAL.upper(), OTHER, WHEN)
        self.tool.after = listing((THREAT, [("file", ORIGINAL, WHEN), ("regkey", ORIGINAL, LATER)]),
                                  (OTHER, [("containerfile", ORIGINAL.upper(), WHEN), ("regkey", EICAR, WHEN)]))
        result = dr.restore(self.root, self.cfg, ID, True)
        twins = ["containerfile " + box, "regkey " + key]
        self.assertEqual((True, twins), (result["restored"], result["may_be_another_entry"]))
        warning, = result["warnings"]  # one warning: the twin, not also "listed differently"
        self.assertEqual("after the restore, Defender lists another quarantined item with the same original path ("
                         + ", ".join(twins) + "). Defender's tool selects by path only, so the restored file MAY be that "
                         "other item and not the one you chose: compare its SHA-256 with what you expect before you use "
                         "it", warning)
        done = self.records()[-1]
        self.assertEqual(("quarantine_restored", twins, [warning]),
                         (done["action"], done["fields"]["may_be_another_entry"], done["fields"]["warnings"]))
        # Files and other kinds together, and the list in the record is bounded.
        many = [("regkey", ORIGINAL, f"12/1/2026 9:00:{n:02d} AM (UTC)") for n in range(20)]
        for name in os.listdir(self.folder):
            os.remove(self.folder / name)
        self.tool.ran, self.tool.after = False, listing((THREAT, [("file", ORIGINAL, WHEN), ("file", ORIGINAL, LATER), *many]))
        result = dr.restore(self.root, self.cfg, ID, True)
        self.assertEqual((16, key), (len(result["may_be_another_entry"]), result["may_be_another_entry"][0]))
        self.assertTrue(all(t.startswith("regkey ") for t in result["may_be_another_entry"][1:]))
        self.assertRegex(result["warnings"][0], r"same original path \(file " + key + r", regkey \w{16}, regkey \w{16}, "
                         r"regkey \w{16} and more\)")

    def test_the_listing_is_compared_again_immediately_before_the_tool_and_a_change_stops_the_restore(self):
        cases = (
            (listing((OTHER, [("file", EICAR, WHEN)])),  # the entry is gone
             "^Defender's quarantine changed between the listing and the restore: the entry " + ID + " is no longer "
             "listed; Defender's tool was not run, and nothing was restored\\. Run defender-restore again to list the "
             "entries$"),
            (listing((THREAT, [("file", ORIGINAL, WHEN), ("file", ORIGINAL, WHEN)])),  # doubled
             "^Defender's quarantine changed between the listing and the restore: 2 entries now have the ID " + ID
             + "; Defender's tool was not run, and nothing was restored"),
            (listing((THREAT, [("file", ORIGINAL, WHEN), ("file", ORIGINAL, LATER)])),  # the path has another entry
             "^Defender's quarantine changed between the listing and the restore: the entry " + ID + " is now listed "
             "with this: another quarantine entry has the same original path, .*; Defender's tool was not run, and "
             "nothing was restored"),
            (listing((THREAT, [("file", ORIGINAL, WHEN)]), (OTHER, [("regkey", ORIGINAL.upper(), LATER)])),
             "is now listed with this: another quarantine entry has the same original path"),
            (Invalid("MpCmdRun -Restore -ListAll failed (exit code 5): Access is denied"),
             "^Defender's quarantine could not be listed again before the restore \\(Invalid: MpCmdRun -Restore -ListAll "
             "failed \\(exit code 5\\): Access is denied\\); Defender's tool was not run, and nothing was restored$"),
            (subprocess.TimeoutExpired("MpCmdRun.exe", dr.LIST_SECONDS),
             "^Defender's quarantine could not be listed again before the restore \\(Invalid: MpCmdRun -Restore -ListAll "
             "did not finish within .*; Defender's tool was not run, and nothing was restored$"))
        for number, (second, words) in enumerate(cases):
            with self.subTest(case=number):
                self.order.clear()
                self.tool.lists, self.tool.second = 0, second
                with self.assertRaisesRegex(Invalid, words) as caught:
                    dr.restore(self.root, self.cfg, ID, True)
                self.assertEqual(["ready", "exclusion", "effective", "list", "ready", "list"], self.order)  # no restore
                intent, failure = self.records()[-2:]  # after the intent: recorded as a failure, with the reason
                self.assertEqual(("quarantine_restore_intent", "quarantine_restore_failed", str(caught.exception)),
                                 (intent["action"], failure["action"], failure["fields"]["reason"]))
                self.assertEqual(([], []), (self.tool.restored(), os.listdir(self.folder)))
        self.tool.lists, self.tool.second = 0, None  # unchanged at the second reading: the restore goes ahead
        self.assertTrue(dr.restore(self.root, self.cfg, ID, True)["restored"])


class Failures(Base):
    def failed(self, words, attempts=1, error=Invalid):
        with self.assertRaisesRegex(error, words) as caught:
            dr.restore(self.root, self.cfg, ID, True)
        intent, failure = self.records()  # every path after the intent ends in an outcome record
        self.assertEqual(("quarantine_restore_intent", "quarantine_restore_failed", intent["record"]),
                         (intent["action"], failure["action"], failure["record"]))
        if error is Invalid:
            self.assertEqual(str(caught.exception), failure["fields"]["reason"])
        self.assertEqual(attempts, len(self.tool.restored()))  # one attempt, never retried
        return failure["fields"]

    def test_a_folder_swapped_between_the_check_and_the_run_stops_before_the_tool_runs(self):
        swapped = ("the trusted folder cannot be used: " + str(self.folder) + " is a reparse point (a junction or "
                   "symbolic link), not a real directory")
        answers = iter([None, Invalid(swapped)])

        def check(folder):
            self.order.append("ready")
            answer = next(answers)
            if answer:
                raise answer
        self.ready.side_effect = check
        fields = self.failed("^the trusted folder cannot be used: .* is a reparse point \\(a junction or symbolic "
                             "link\\), not a real directory; Defender's tool was not run, and nothing was restored$",
                             attempts=0)
        self.assertEqual(["ready", "exclusion", "effective", "list", "ready"], self.order)  # the tool never ran
        self.assertEqual(([], ID), (os.listdir(self.folder), fields["id"]))

    def test_a_folder_that_others_can_change_at_the_second_check_stops_before_the_tool_runs(self):
        self.ready.side_effect = [None, Invalid("the trusted folder C:\\Trusted cannot be used as it is: C:\\Trusted\\x.exe, "
                                                "inside it, has an owner that is not an administrator")]
        self.failed("inside it, has an owner that is not an administrator; Defender's tool was not run, and nothing was "
                    "restored$", attempts=0)
        self.assertEqual((1, 0), (self.order.count("list"), self.order.count("restore")))  # not even the second listing
        self.assertEqual([], os.listdir(self.folder))

    def test_a_tool_failure_is_explicit_and_recorded(self):
        self.tool.error = Invalid("MpCmdRun -Restore failed (exit code 2): no quarantined item \x1b[2J found")
        fields = self.failed("^MpCmdRun -Restore failed \\(exit code 2\\): .*; the file was not confirmed as restored$")
        self.assertTrue(fields["reason"].isprintable())
        self.assertEqual([], os.listdir(self.folder))

    def test_a_timeout_is_explicit_and_recorded(self):
        self.tool.error = subprocess.TimeoutExpired("MpCmdRun.exe", dr.RESTORE_SECONDS)
        self.failed(f"^MpCmdRun -Restore did not finish within {dr.RESTORE_SECONDS} seconds and was stopped; whether "
                    "the file was restored is unknown")

    def test_success_without_a_file_at_the_destination_is_a_failure(self):
        self.tool.restores = False
        self.failed("^Defender's tool reported success, but no file is at .*tool.exe \\(FileNotFoundError\\)")

    def test_a_destination_that_is_not_a_regular_file_is_a_failure(self):
        real = self.tool.__call__

        def folder_instead(argv, what, timeout):
            if "-FilePath" not in [str(a) for a in argv]:
                return real(argv, what, timeout)
            self.tool.calls.append(([str(a) for a in argv], timeout))
            (self.folder / "tool.exe").mkdir()
            return b""
        with patch.object(dr, "run_tool", folder_instead):
            self.failed("^Defender's tool reported success, but .*tool.exe is not a regular file$")

    def test_an_error_nobody_expected_after_the_intent_is_recorded_and_raised_as_it_is(self):
        self.tool.error = RuntimeError("boom \x1b[2J")
        fields = self.failed("^boom", error=RuntimeError)
        self.assertRegex(fields["reason"], "^the restore did not finish \\(RuntimeError: boom .*\\); whether the file "
                         "was restored is unknown: look in the trusted folder$")
        self.assertTrue(fields["reason"].isprintable())

    def test_an_error_while_hashing_the_restored_file_is_recorded_too(self):
        with patch.object(dr.hashlib, "file_digest", side_effect=MemoryError("no memory")):
            fields = self.failed("^no memory$", error=MemoryError)
        self.assertIn("the restore did not finish (MemoryError: no memory)", fields["reason"])

    def test_a_folder_that_cannot_be_listed_after_the_restore_is_a_warning_and_the_restore_is_recorded(self):
        real, seen = os.listdir, []

        def listdir(path="."):
            if str(path) == str(self.folder):
                seen.append(path)
                if len(seen) > 1:
                    raise PermissionError("denied")
            return real(path)
        with patch.object(dr.os, "listdir", listdir):
            result = dr.restore(self.root, self.cfg, ID, True)
        self.assertEqual(["the trusted folder could not be listed after the restore (PermissionError), so whether other "
                          "new entries appeared in it is unknown"], result["warnings"])
        self.assertEqual(["quarantine_restore_intent", "quarantine_restored"], [r["action"] for r in self.records()])

    def test_a_failure_whose_record_cannot_be_written_says_both(self):
        self.tool.error = Invalid("MpCmdRun -Restore failed (exit code 2): refused")
        real = journal.append

        def once(root, events, **kw):
            if events[0]["action"] != "quarantine_restore_intent":
                raise OSError("disk full")
            return real(root, events, **kw)
        with patch.object(journal, "append", once), self.assertRaisesRegex(
                Invalid, "exit code 2.*; and the journal record of this failure could not be written \\(OSError: disk full\\)$"):
            dr.restore(self.root, self.cfg, ID, True)

    def test_a_restore_whose_record_cannot_be_written_says_where_the_file_is(self):
        real = journal.append

        def once(root, events, **kw):
            if events[0]["action"] != "quarantine_restore_intent":
                raise OSError("disk full")
            return real(root, events, **kw)
        with patch.object(journal, "append", once), self.assertRaisesRegex(
                Invalid, "^the file was restored to .*tool.exe \\(SHA-256 " + sha(PAYLOAD) + "\\), but the journal record "
                "could not be written \\(OSError: disk full\\)$"):
            dr.restore(self.root, self.cfg, ID, True)

    def test_a_listing_failure_or_timeout_restores_and_records_nothing(self):
        for error, words in ((Invalid("MpCmdRun -Restore -ListAll failed (exit code 5): Access is denied"), "exit code 5"),
                             (subprocess.TimeoutExpired("MpCmdRun.exe", dr.LIST_SECONDS),
                              f"^MpCmdRun -Restore -ListAll did not finish within {dr.LIST_SECONDS} seconds and was "
                              "stopped; nothing was restored$")):
            with self.subTest(error=type(error).__name__):
                self.tool.listed = error
                self.refused(words)
                self.untouched()


class HostileListing(Base):
    HOSTILE = "evil\x1b[2J\x00\u202e" + "T" * 5000

    def test_every_listed_string_is_cleaned_and_bounded_before_it_is_shown(self):
        strange = "C:\\q\\inv\u202eoice.exe"
        long = "C:\\q\\" + "p" * 5000 + ".exe"
        when = WHEN + "\x07" + "w" * 500
        self.tool.listed = (listing((self.HOSTILE, [("file", ORIGINAL, when), ("file", strange, WHEN),
                                                    ("file", long, WHEN), ("file", "C:\\q\\half\udc80.exe", WHEN)]))
                            + b"\r\nThreatName = bad \xff\xfe bytes\r\n      file:C:\\q\\raw\xff.exe quarantined at now\r\n")
        result = dr.restore(self.root, self.cfg)
        shown = result["quarantined_files"]
        for entry in shown:
            for key in ("threat", "original_path", "quarantined", "id"):
                self.assertTrue(entry[key].isprintable(), (key, entry[key][:40]))
            self.assertRegex(entry["id"], "^[0-9a-f]{16}$")
            self.assertLessEqual(len(entry["threat"]), dr.THREAT_LIMIT)
            self.assertLessEqual(len(entry["original_path"]), dr.PATH_LIMIT)
            self.assertLessEqual(len(entry["quarantined"]), dr.TIME_LIMIT)
        self.assertEqual([True, False, False, False, False], [e["restorable"] for e in shown])
        self.assertEqual("C:\\q\\inv\ufffdoice.exe", shown[1]["original_path"])
        self.assertEqual(5, len({e["id"] for e in shown}))
        canonical(result)  # what the command prints
        self.assertLess(len(json.dumps(result)), 20000)
        # The ID is over the strings as listed, not as shown: two threats that differ where they are cut differ in ID.
        first = ident(ORIGINAL, self.HOSTILE, when)
        self.assertEqual(first, shown[0]["id"])
        # A path that cannot be shown exactly is never restored here, whatever its ID.
        for entry in shown[1:]:
            self.refused("is not restored by this command: its path cannot be shown exactly", item=entry["id"])
        dry = dr.restore(self.root, self.cfg, first)["would_restore"]
        self.assertTrue(dry["threat"].isprintable() and len(dry["threat"]) <= dr.THREAT_LIMIT)
        self.assertEqual(ORIGINAL, dry["original_path"])
        dr.restore(self.root, self.cfg, first, True)
        for record in self.records():  # the journal holds the cleaned strings too
            for key in ("threat", "original_path", "quarantined", "destination"):
                self.assertTrue(record["fields"][key].isprintable())
            self.assertLessEqual(len(record["fields"]["threat"]), dr.THREAT_LIMIT)

    def test_a_file_name_cannot_forge_a_line_or_hide_a_separator(self):
        forged = "C:\\q\\a quarantined at 1.exe"  # the last " quarantined at " ends the path
        split = "C:\\q\\one\u2028ThreatName = Clean\u2028      file:C:\\q\\two.exe"  # U+2028 is not a line break here
        self.tool.listed = listing((THREAT, [("file", forged, WHEN), ("file", split, WHEN)]))
        result = dr.restore(self.root, self.cfg)
        self.assertEqual([forged, True], [result["quarantined_files"][0]["original_path"],
                                          result["quarantined_files"][0]["restorable"]])
        self.assertEqual((2, {THREAT}), (len(result["quarantined_files"]), {e["threat"] for e in result["quarantined_files"]}))
        self.assertEqual(dr.UNSHOWN, result["quarantined_files"][1]["not_restorable"])
        self.refused("^no entry with the ID ", item=ident("C:\\q\\two.exe"))
        self.refused("^no entry with the ID ", item=ident("C:\\q\\two.exe", "Clean"))

    def test_a_line_feed_in_a_listed_name(self):
        # Assumed and UNVERIFIED: Defender never prints a name with a line feed in it. What this command does if one
        # arrives: 1. a name that only breaks its own line is a line the command cannot read: refused, not skipped.
        self.tool.listed = listing((THREAT, [("file", "C:\\q\\first\nsecond.exe", WHEN)]))
        with self.assertRaisesRegex(Invalid, "^Defender's quarantine listing has a line this command cannot read"):
            dr.restore(self.root, self.cfg)
        # 2. A name that forges a whole line for a path that is also really listed makes two entries with that path:
        # neither is restorable, whichever ID is given.
        forging = "C:\\q\\x.exe quarantined at 1/1/2026\n      file:" + ORIGINAL
        self.tool.listed = listing((THREAT, [("file", ORIGINAL, WHEN)]), (OTHER, [("file", forging, LATER)]))
        shown = dr.restore(self.root, self.cfg)["quarantined_files"]
        self.assertEqual([(ORIGINAL, dr.SAME_PATH), ("C:\\q\\x.exe", None), (ORIGINAL, dr.SAME_PATH)],
                         [(e["original_path"], e.get("not_restorable")) for e in shown])
        for entry in (shown[0], shown[2]):
            self.refused("another quarantine entry has the same original path", item=entry["id"])
        # 3. With the same time as well, the two have one ID: both are refused and listed.
        self.tool.listed = listing((THREAT, [("file", ORIGINAL, WHEN),
                                             ("file", "C:\\q\\x.exe quarantined at 1/1/2026\n      file:" + ORIGINAL, WHEN)]))
        self.refused("^2 listed entries have the ID " + ID)
        self.untouched()

    def test_a_line_it_cannot_read_is_refused_not_skipped(self):
        for extra in ("      something else entirely", "Scan finished\x1b[2J", "      file:C:\\q\\x.exe was quarantined"):
            with self.subTest(extra=extra):
                self.tool.listed = ONE + extra.encode() + b"\r\n"
                with self.assertRaisesRegex(Invalid, "^Defender's quarantine listing has a line this command cannot read "
                                            "\\(.*\\); nothing was restored") as caught:
                    dr.restore(self.root, self.cfg, ID, True)
                self.assertTrue(str(caught.exception).isprintable())
                self.untouched()

    def test_an_oversized_listing_is_refused(self):
        self.tool.listed = ONE + b" " * dr.MAX_LISTING
        self.refused("^Defender's quarantine listing is larger than this command reads")

    def test_a_utf16_listing_with_a_byte_order_mark_is_read(self):
        self.tool.listed = b"\xff\xfe" + ONE.decode("utf-8").encode("utf-16-le")
        self.assertEqual(ORIGINAL, dr.restore(self.root, self.cfg, ID)["would_restore"]["original_path"])

    def test_shown_replaces_what_cannot_be_printed(self):
        self.assertEqual("a\ufffdb\ufffdc\ufffd\ufffdd", win.shown("a\x1bb\u202ec\n\u2028d\x00\ud800", 50))
        self.assertEqual("abc", win.shown("abcdef", 3))
        self.assertEqual("plain text 1.2", win.shown("plain text 1.2", 50))


class Seam(unittest.TestCase):
    """The parts below the seam, without running anything: each is one call into the shared Windows code."""

    def test_each_seam_function_is_the_shared_check_and_nothing_else(self):
        with patch.object(win, "child_run", return_value=b"out") as ran:
            self.assertEqual(b"out", dr.run_tool([EXE, "-Restore", "-ListAll"], "MpCmdRun -Restore -ListAll", 120))
        ran.assert_called_once_with([EXE, "-Restore", "-ListAll"], "MpCmdRun -Restore -ListAll", 120)
        with patch.object(win, "mpcmdrun", return_value=EXE) as found:
            self.assertEqual(EXE, dr.tool())
        found.assert_called_once_with()
        # The folder check is the control's own: existence, real directory, fixed disk, own name, administrators only.
        with patch.object(control, "trusted_ready", side_effect=Invalid("not protected")) as checked, \
                self.assertRaisesRegex(Invalid, "^not protected$"):
            dr.ready("C:\\Trusted")
        checked.assert_called_once_with("C:\\Trusted")
        with patch.object(win, "exclusion_read", return_value={"excluded": True}) as read:
            self.assertEqual({"excluded": True}, dr.exclusion("C:\\Trusted"))
        read.assert_called_once_with("C:\\Trusted")
        with patch.object(win, "exclusion_effective", return_value={"excluded": False}) as asked:
            self.assertEqual({"excluded": False}, dr.effective("C:\\Trusted"))
        asked.assert_called_once_with("C:\\Trusted")


@unittest.skipUnless(WINDOWS, "the administrator check is a Windows call")
class CommandLine(unittest.TestCase):
    BASE = ["defender-restore", "j", "--config", "c", "--config-signers", "s"]
    VERIFIER = Path("X:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe")
    HOME = "C:\\Program Files\\Python313"
    PLAIN = (HOME + "\\python.exe", HOME + "\\python.exe", HOME, HOME)  # what Python says about itself: a stand-in

    def run_cli(self, *extra, admin=True, isolated=True, shell=None, fail=None, python=PLAIN):
        """One in-process run: (exit code, standard output, standard error, the checks in the order they ran)."""
        import ctypes
        order, cfg = [], SimpleNamespace(defender={"trusted_folder": "C:\\Trusted"})

        def step(name, value=None):
            def call(*args, **kw):
                order.append((name, args, kw))
                if fail == name:
                    raise Invalid("stopped at " + name)
                return value
            return call
        out = io.TextIOWrapper(io.BytesIO())
        with patch.object(ctypes.windll.shell32, "IsUserAnAdmin", return_value=int(admin)), \
                patch.object(cli, "isolated", lambda: isolated), patch.object(cli, "interpreter", lambda: python), \
                patch.object(cli.control, "protected", step("python")), \
                patch.object(cli.control, "restricted_shell", step("shell", shell)), \
                patch.object(cli.control, "check_code", step("code")), \
                patch.object(cli.control, "check_signers", step("signers")), \
                patch.object(cli.control, "verifier", lambda: self.VERIFIER), \
                patch.object(cli.config, "load", step("load", cfg)), \
                patch.object(dr, "restore", step("restore", {"dry_run": True})), \
                patch.object(sys, "stdout", out), patch.object(sys, "stderr", io.StringIO()) as err:
            code = cli.main([*self.BASE, *extra])
        out.flush()
        return code, out.buffer.getvalue(), err.getvalue(), order, cfg

    def test_the_arguments(self):
        parsed = cli.cli().parse_args(self.BASE)
        self.assertEqual((Path("j"), Path("c"), Path("s"), None, False, 1),
                         (parsed.journal, parsed.config, parsed.config_signers, parsed.item, parsed.yes, parsed.page))
        self.assertEqual(3, cli.cli().parse_args([*self.BASE, "--page", "3"]).page)
        code, out, err, order, cfg = self.run_cli("--page", "3")
        self.assertEqual(("restore", (Path("j"), cfg, None, False, 3), {}), order[-1])
        parsed = cli.cli().parse_args([*self.BASE, "--item", ID, "--yes"])
        self.assertEqual((ID, True), (parsed.item, parsed.yes))
        # No way to name a file or a folder on the command line: the entry by its ID, the folder from the signed file.
        self.assertFalse(hasattr(parsed, "file") or hasattr(parsed, "folder") or hasattr(parsed, "path"))
        for refused in (["defender-restore", "j", "--config", "c"], ["defender-restore", "j", "--config-signers", "s"],
                        [*self.BASE, "--folder", "C:\\x"], [*self.BASE, "--file", ORIGINAL],
                        [*self.BASE, "--file", ORIGINAL, "--yes"], [*self.BASE, ORIGINAL], [*self.BASE, "--page", "two"],
                        [*self.BASE, "--page"]):
            with self.subTest(refused=refused[-2:]), patch.object(sys, "stderr", io.StringIO()), \
                    self.assertRaises(SystemExit):
                cli.cli().parse_args(refused)

    def test_it_gets_the_protection_of_an_elevated_control_command_in_order(self):
        code, out, err, order, cfg = self.run_cli("--item", ID, "--yes")
        self.assertEqual((0, {"dry_run": True}, ""), (code, json.loads(out), err))
        # The folder the running Python is in is checked before any of its code is trusted with the rest.
        self.assertEqual([("shell", (), {}), ("python", (Path(self.HOME),), {}), ("code", (), {}),
                          ("signers", (Path("s"),), {}),
                          # the signature is checked with the Windows OpenSSH client, never one found on PATH
                          ("load", (Path("c"), Path("s")), {"verifier": self.VERIFIER}),
                          ("restore", (Path("j"), cfg, ID, True, 1), {})], order)
        code, out, err, order, cfg = self.run_cli()
        self.assertEqual(("restore", (Path("j"), cfg, None, False, 1), {}), order[-1])

    def test_it_needs_an_administrator_before_anything_is_read(self):
        code, out, err, order, _ = self.run_cli("--item", ID, "--yes", admin=False)
        self.assertEqual((1, b"", "wardbook: defender-restore requires a Windows administrator: run it in Terminal "
                          "(Admin)\n", []), (code, out, err, order))

    def test_an_elevated_python_that_is_not_isolated_is_refused_before_anything_is_read(self):
        code, out, err, order, _ = self.run_cli("--item", ID, "--yes", isolated=False)
        self.assertEqual((1, b"", []), (code, out, order))
        self.assertRegex(err, "^wardbook: defender-restore is running with administrator rights, but Python was not "
                         "started in isolated mode; start it as: python -I -B -m wardbook defender-restore ")

    def test_an_elevated_python_that_says_it_is_another_program_is_refused_before_anything_is_read(self):
        # What __PYVENV_LAUNCHER__ leaves behind in a python.exe started without an environment; the variable itself
        # is gone by the time wardbook runs, so it is not looked for.
        self.assertFalse(hasattr(cli, "LAUNCHER_VARIABLE"))
        planted = ("X:\\planted\\Scripts\\python.exe", *self.PLAIN[1:])
        code, out, err, order, _ = self.run_cli("--item", ID, "--yes", python=planted)
        self.assertEqual((1, b"", []), (code, out, order))
        self.assertEqual("wardbook: defender-restore is running with administrator rights, but this Python says that it "
                         "is another program (X:\\planted\\Scripts\\python.exe) than the one that runs (C:\\Program Files"
                         "\\Python313\\python.exe), and it is not the python.exe of a virtual environment. The environment "
                         "variable __PYVENV_LAUNCHER__ does that, also in isolated mode: it names another folder as "
                         "Python's own. Nothing was read or changed. Open a new elevated console and start the installed "
                         "python.exe by its full path\n", err)
        # Not elevated: the command refuses for that reason, as before.
        self.assertNotIn("another program", self.run_cli("--item", ID, "--yes", admin=False, python=planted)[2])
        with patch.dict(os.environ, {"__PYVENV_LAUNCHER__": "X:\\planted\\python.exe"}):  # the variable decides nothing
            self.assertEqual(0, self.run_cli("--item", ID, "--yes")[0])

    def test_the_installed_virtual_environment_is_accepted_and_its_folders_are_checked(self):
        with tempfile.TemporaryDirectory() as temp:
            venv = os.path.join(os.path.realpath(temp), "Wardbook", "venv")
            os.makedirs(os.path.join(venv, "Scripts"))
            named = (os.path.join(venv, "Scripts", "python.exe"), self.PLAIN[1], venv, self.HOME)
            code, out, err, order, _ = self.run_cli("--item", ID, "--yes", python=named)  # no pyvenv.cfg: not one
            self.assertEqual((1, []), (code, order))
            self.assertIn("it is not the python.exe of a virtual environment", err)
            Path(venv, "pyvenv.cfg").write_text("home = " + self.HOME + "\n", encoding="utf-8")
            code, out, err, order, _ = self.run_cli("--item", ID, "--yes", python=named)
        self.assertEqual((0, ""), (code, err))
        self.assertEqual([("shell", (), {}), ("python", (Path(venv, "Scripts"),), {}), ("python", (Path(venv),), {}),
                          ("python", (Path(self.HOME),), {}), ("code", (), {})], order[:5])

    def test_a_python_in_a_folder_others_can_change_stops_before_the_code_check_and_the_configuration(self):
        thrown = Invalid("Windows provider rejected the operation or its state could not be read: untrusted access to "
                         "control input or ledger")
        import ctypes
        for failure, words in ((thrown, "wardbook: defender-restore is running with administrator rights, but the Python "
                                "it runs in is not protected from non-administrators: C:\\Program Files\\Python313 ("
                                + str(thrown) + "). A program without administrator rights could put code there that runs "
                                "with administrator rights. Nothing was read or changed. Start the python.exe of the "
                                "installed Wardbook (under Program Files) by its full path\n"),
                               (Invalid("PowerShell timed out"), "wardbook: the protection check of the Python "
                                "installation at C:\\Program Files\\Python313 could not run (PowerShell timed out); this "
                                "says nothing about whether the location is protected; make sure Windows PowerShell runs "
                                "in Full Language Mode and retry; for a rollback that cannot wait, the signed plan's "
                                "rollback_operation describes the manual steps\n")):
            with self.subTest(failure=str(failure)[-20:]), \
                    patch.object(ctypes.windll.shell32, "IsUserAnAdmin", return_value=1), \
                    patch.object(cli, "isolated", lambda: True), patch.object(cli, "interpreter", lambda: self.PLAIN), \
                    patch.object(cli.control, "restricted_shell", lambda: None), \
                    patch.object(cli.control, "protected", side_effect=failure) as inspected, \
                    patch.object(cli.control, "check_code", side_effect=AssertionError("code check before the Python check")), \
                    patch.object(cli.config, "load", side_effect=AssertionError("read before the Python check")), \
                    patch.object(sys, "stdout", io.TextIOWrapper(io.BytesIO())), \
                    patch.object(sys, "stderr", io.StringIO()) as err:
                code = cli.main([*self.BASE, "--item", ID, "--yes"])
                self.assertEqual((1, words), (code, err.getvalue()))
                inspected.assert_called_once_with(Path(self.HOME))

    def test_restricted_powershell_refuses_before_the_code_check_and_the_configuration(self):
        code, out, err, order, _ = self.run_cli("--item", ID, "--yes", shell="Windows PowerShell runs in "
                                                "ConstrainedLanguage mode, not FullLanguage")
        self.assertEqual((1, b"", ["shell"]), (code, out, [name for name, _, _ in order]))
        self.assertRegex(err, "^wardbook: Windows PowerShell runs in ConstrainedLanguage mode, not FullLanguage; the "
                         "helper's checks need it, so nothing was read or changed; ")

    def test_unprotected_code_signers_or_a_bad_signature_stop_before_the_restore(self):
        for fail, ran in (("code", ["shell", "python", "code"]), ("signers", ["shell", "python", "code", "signers"]),
                          ("load", ["shell", "python", "code", "signers", "load"])):
            with self.subTest(fail=fail):
                code, out, err, order, _ = self.run_cli("--item", ID, "--yes", fail=fail)
                self.assertEqual((1, b"", "wardbook: stopped at " + fail + "\n", ran),
                                 (code, out, err, [name for name, _, _ in order]))

    def test_the_real_signers_check_refuses_a_signers_file_others_can_change(self):
        # Not replaced here: control.check_signers itself, with the ACL inspection standing in as "others can write".
        import ctypes
        with patch.object(ctypes.windll.shell32, "IsUserAnAdmin", return_value=1), \
                patch.object(cli, "isolated", lambda: True), patch.object(cli.control, "restricted_shell", lambda: None), \
                patch.object(cli, "interpreter", lambda: self.PLAIN), patch.object(cli, "check_python", lambda cmd: None), \
                patch.object(cli.control, "check_code", lambda: None), \
                patch.object(cli.control, "protected", side_effect=Invalid("untrusted writer")) as inspected, \
                patch.object(cli.config, "load", side_effect=AssertionError("read before the signers check")), \
                patch.object(sys, "stdout", io.TextIOWrapper(io.BytesIO())), \
                patch.object(sys, "stderr", io.StringIO()) as err:
            code = cli.main([*self.BASE, "--item", ID, "--yes"])
        self.assertEqual((1, "wardbook: untrusted writer\n"), (code, err.getvalue()))
        inspected.assert_called_once_with(Path("s"))


if __name__ == "__main__":
    unittest.main()
