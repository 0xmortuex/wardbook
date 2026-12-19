"""The trusted folder: the signed [defender] trusted_folder and the mp-trusted-folder control.

Nothing here calls Get-MpPreference, Add-MpPreference, Remove-MpPreference, MpCmdRun.exe or the registry:
FakeExclusions stands in for Defender's path exclusion list, its own check, the policy values, the folder checks and
the provider. What it models (the list as a list of strings, a placeholder entry when hidden, Remove-MpPreference
failing on an absent entry, a check that answers "excluded" when any listed entry covers the folder) is what the code
assumes; the parts Microsoft does not document are marked UNVERIFIED in wardbook/windows_controls.py.
"""
from dataclasses import replace
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from wardbook import __main__ as cli, config, control, journal, windows_controls as win
from wardbook.codec import Invalid, parse, sha

from tests.test_controls import MANUAL, OPENSSH, TransactionHarness
from tests.test_defender_preferences import PROVIDER

BASE = Path(__file__).resolve().parents[1]
WINDOWS = sys.platform == "win32"
REAL = {"read": win.read, "write": win.write, "device_management": win.device_management}
REAL_READY = control.trusted_ready
FOLDER = "C:\\Trusted"
ROOT = "C:\\"  # the deepest folder that exists when C:\Trusted is missing
ITEM = win.TRUSTED_FOLDER
ADD = ("Add-MpPreference -ExclusionPath $p.path", {"path": FOLDER})
REMOVE = ("Remove-MpPreference -ExclusionPath $p.path", {"path": FOLDER})
ABSENT, PRESENT = {"folder": FOLDER, "excluded": False}, {"folder": FOLDER, "excluded": True}
PLACEHOLDER = "N/A: Must be an administrator to view exclusions"
STEPS = "the signed plan's rollback_operation describes the manual steps"
INSIDE_WARNING = ("a part of the folder is still excluded from scanning: Defender's list holds C:\\Trusted\\sub (inside the "
                  "folder), which wardbook did not add and does not change")
EXE = Path("X:\\Defender\\MpCmdRun.exe")


class FakeExclusions:
    """Defender's path exclusion list, its own check, the policy values that own or hide the list, and the folder."""

    def __init__(self, entries=()):
        self.entries = list(entries)  # the list as Get-MpPreference returns it to an administrator
        self.policy = []  # value names under the Group Policy Exclusions\Paths key
        self.gp, self.mdm, self.features = {}, {}, {}
        self.admin = True
        self.hidden = None  # the placeholder returned instead of the list
        self.discard = False  # Add-MpPreference returns without error, but Windows discards the change
        self.respell = None  # Defender stores the added entry under this other spelling
        self.fail = None  # raised by the next write, before anything changes
        self.read_error = None  # raised by every read of the list: the provider cannot be asked
        self.after_write = None  # called after a write: someone else acts, or the list becomes hidden
        self.answer = None  # what MpCmdRun -CheckExclusion answers; None: whatever the listed entries imply
        self.problem = None  # what win.folder_problem finds wrong with the folder: (kind, why, deepest existing folder)
        self.above = None  # what the probe of the folders that exist above a missing folder names
        self.access = None  # raised by the access check of the folder (control.protected)
        self.found = None  # what the probe of the folder, the folders above it and everything inside it names
        self.scripts, self.reads, self.checks, self.ready = [], 0, 0, []

    def reg_read(self, path, name):
        if path == win.POLICY_MANAGER:
            if isinstance(self.mdm.get(name), str):
                raise Invalid("existing value is not a DWORD")
            return {"value": self.mdm.get(name), "missing_keys": 0}
        if path == win.DEFENDER_POLICY:
            return {"value": self.gp.get(name), "missing_keys": 0}
        if path == win.TP_EXCLUSIONS[0]:
            return {"value": self.features.get(name), "missing_keys": 0}
        raise AssertionError("unexpected registry read: " + path)

    def powershell(self, script, params=None):
        if script == win.EXCLUSION_SCRIPT:
            assert params == {"paths": "HKLM:\\" + win.EXCLUSION_PATHS, "limit": win.MAX_EXCLUSIONS}
            self.reads += 1
            if self.read_error:
                raise self.read_error
            return {"entries": list(self.entries) if self.hidden is None else [self.hidden], "policy": list(self.policy)}
        if script == control.ACL_INSPECT + control.TRUSTED_PROBE:  # the folder, what is above it and what is inside
            assert params == {"path": FOLDER, "limit": control.TREE_LIMIT}
            self.ready.append("inside")
            return {"problem": self.found}
        if script == control.ACL_INSPECT + control.ABOVE_PROBE:  # a missing folder: the folders that exist above it
            assert self.problem[0] == win.FOLDER_MISSING and params == {"path": self.problem[2]}
            self.ready.append("above")
            return {"problem": self.above}
        self.scripts.append((script, dict(params or {})))
        verb = re.fullmatch(r"(Add|Remove)-MpPreference -ExclusionPath \$p\.path", script)[1]  # never Set-MpPreference
        if self.fail:
            failure, self.fail = self.fail, None
            raise failure
        if verb == "Add":
            if not self.discard and params["path"] not in self.entries:
                self.entries.append(self.respell or params["path"])
        elif params["path"] not in self.entries:  # documented: the cmdlet reports the error
            raise Invalid("Windows provider rejected the operation or its state could not be read: not in the list")
        else:
            self.entries.remove(params["path"])
        if self.after_write:
            self.after_write()

    def effective(self, folder):
        assert folder == FOLDER
        self.checks += 1
        if self.answer is not None:
            return dict(self.answer)
        others, _ = win.exclusion_others(folder, self.entries)
        covered = any(win.entry_key(e) == win.entry_key(folder) for e in self.entries) or any(
            o["kind"] in (win.SPELLING, win.PARENT) for o in others)
        return {"excluded": covered}

    def folder_problem(self, folder):
        assert folder == FOLDER
        self.ready.append("folder")
        return self.problem

    def protected(self, path, tree=False):
        assert (path, tree) == (Path(FOLDER), False)
        self.ready.append("access")
        if self.access:
            raise self.access

    def install(self, case):
        for target, name, value in ((win, "reg_read", self.reg_read), (win, "powershell", self.powershell),
                                    (win, "elevated", lambda: self.admin), (win, "exclusion_effective", self.effective),
                                    (win, "folder_problem", self.folder_problem), (control, "protected", self.protected)):
            patcher = patch.object(target, name, value)
            patcher.start()
            case.addCleanup(patcher.stop)


class TrustedFolderConfig(unittest.TestCase):
    USERS = "inside the Users folder"
    REFUSED = (
        ("C:\\", "drive root"), ("c:", "drive root"), ("D:\\\\", "drive root"),
        ("C:\\Windows", "system or shared folder"), ("c:\\WINDOWS\\System32", "system or shared folder"),
        ("C:\\Program Files", "system or shared folder"), ("C:\\PROGRAM FILES\\Vendor", "system or shared folder"),
        ("C:\\Program Files (x86)", "system or shared folder"), ("D:\\program files (x86)\\a\\b", "system or shared folder"),
        ("C:\\ProgramData", "system or shared folder"), ("C:\\programdata\\x", "system or shared folder"),
        # Everything under Users, on any drive, and under its old name: a profile folder can be swapped by its user.
        ("C:\\Users", USERS), ("D:\\USERS", USERS), ("C:\\Users\\example", USERS), ("c:\\users\\Public", USERS),
        ("C:\\Users\\example\\Downloads", USERS), ("C:\\Users\\example\\DESKTOP", USERS),
        ("C:\\Users\\example\\Documents", USERS), ("C:\\Users\\example\\AppData", USERS),
        ("C:\\Users\\example\\appdata\\Roaming\\Trusted", USERS), ("C:\\Users\\example\\AppData\\Local\\Temp\\x", USERS),
        ("C:\\Users\\example\\Trusted", USERS), ("C:\\Users\\example\\Documents\\Trusted", USERS),
        ("C:\\Users\\Public\\Trusted", USERS), ("C:\\Users\\Default\\Trusted", USERS),
        ("C:\\Users\\Default User\\Trusted", USERS),
        ("C:\\Users\\example\\My Documents", USERS), ("C:\\Users\\example\\Application Data\\x", USERS),
        ("C:\\Users\\example\\OneDrive\\Trusted", USERS), ("C:\\Users\\example\\Pictures", USERS),
        ("C:\\Users\\example\\.ssh", USERS), ("C:\\Users\\example\\Downloads\\Telegram Desktop", USERS),
        ("C:\\Documents and Settings\\example\\Trusted", USERS), ("d:\\DOCUMENTS AND SETTINGS", USERS),
        ("C:\\$Recycle.Bin\\x", "Recycle.Bin, System Volume Information or Windows.old"),
        ("C:\\System Volume Information", "Recycle.Bin, System Volume Information or Windows.old"),
        ("C:\\Windows.old\\Users\\example\\Downloads", "Recycle.Bin, System Volume Information or Windows.old"),
        ("D:\\Downloads", "Downloads, Desktop or Documents component"), ("D:\\data\\desktop\\x", "Downloads, Desktop or Documents"),
        ("E:\\Documents", "Downloads, Desktop or Documents component"),
        ("C:\\Temp", "begins with Temp or Tmp"), ("D:\\work\\TMP\\trusted", "begins with Temp or Tmp"),
        ("C:\\Trusted\\temp", "begins with Temp or Tmp"), ("C:\\Temp1", "begins with Temp or Tmp"),
        ("C:\\x\\tmp_build", "begins with Temp or Tmp"), ("C:\\Templates", "begins with Temp or Tmp"),
        ("\\\\server\\share\\Trusted", "UNC"), ("//server/share", "UNC"),
        ("\\\\?\\C:\\Trusted", "device path"), ("\\\\.\\C:\\Trusted", "device path"), ("\\??\\C:\\Trusted", "device path"),
        ("Trusted", "relative path"), ("..\\Trusted", "relative path"), ("C:Trusted", "relative path"),
        ("\\Trusted", "relative path"),
        ("C:\\Trusted\\*", "wildcard"), ("C:\\Trust?d", "wildcard"),
        ("%USERPROFILE%\\Trusted", "environment variable"), ("C:\\%TEMP%\\x", "environment variable"),
        ("C:\\Trusted.", "trailing dot or space"), ("C:\\Trusted ", "trailing dot or space"),
        ("C:\\Trusted \\x", "trailing dot or space"),
        ("C:\\Trusted:stream", "alternate data stream"), ("C:\\Trusted\\x::$DATA", "alternate data stream"),
        ("C:\\Trusted\\", "end with a backslash"), ("C:\\a\\\\b", "empty component"),
        ("C:\\a\\..\\b", r"\. or \.\. component"), ("C:\\a\\.\\b", r"\. or \.\. component"),
        ("C:/Trusted", "forward slashes"),
        ("C:\\PROGRA~1\\x", "8.3 short name"), ("C:\\Truste~1", "8.3 short name"),
        ("C:\\CON", "reserved device name"), ("C:\\a\\NUL.txt", "reserved device name"), ("C:\\a<b", "reserved device name"),
        ("C:\\It's", "quotation mark"), ("C:\\a`b", "quotation mark"), ("C:\\a\u2019b", "quotation mark"),
        ("C:\\Tru\x00sted", "control or invisible"), ("C:\\Tru\nsted", "control or invisible"),
        ("C:\\Tru\u202ested", "control or invisible"),
        ("", "as a string"), (None, "as a string"), (7, "as a string"), (["C:\\Trusted"], "as a string"),
    )
    # Accepted as text. What a path really is (E: a USB stick, Z: a mapped or substituted drive, a junction, who may
    # write to it) is checked on Windows at plan, apply and restore: FolderProblem and TrustedReady below.
    ACCEPTED = ("C:\\Trusted", "D:\\Trusted", "c:\\trusted", "C:\\Tools\\Trusted Files", "E:\\a\\b\\c", "Z:\\Trusted",
                "C:\\G\u00fcvenli", "C:\\Attempt", "C:\\Userspace\\x")

    def test_every_refusal_names_its_reason(self):
        for value, reason in self.REFUSED:
            with self.subTest(value=value), self.assertRaisesRegex(Invalid, "^defender trusted_folder must .*" + reason):
                config.trusted_folder(value)

    def test_a_refusal_does_not_offer_a_folder_name_as_if_the_name_made_it_safe(self):
        for value in ("Trusted", "C:\\Users\\example\\Trusted"):
            with self.subTest(value=value), self.assertRaises(Invalid) as caught:
                config.trusted_folder(value)
            text = str(caught.exception)
            self.assertNotRegex(text, r"(as in|such as) C:\\Trusted")  # the earlier wording: one fixed name, offered as safe
            self.assertIn("the form is C:\\Trusted; the name is yours to choose", text)
            self.assertRegex(text, "an administrator must create the folder before it is used")
        self.assertIn("The name alone makes nothing safe: an administrator must create the folder before it is used, with "
                      "the line wardbook prints when the folder is missing, and wardbook never adopts a folder that "
                      "already exists", text)

    def test_accepted_paths_are_returned_unchanged(self):
        for value in self.ACCEPTED:
            with self.subTest(value=value):
                self.assertEqual(value, config.trusted_folder(value))
                self.assertEqual({"trusted_folder": value}, config.validate_defender({"trusted_folder": value}, "windows"))

    def test_the_system_folder_list_is_the_developer_zones(self):
        for name in config.SYSTEM_FOLDERS:  # one list for both keys: a folder added there is refused here too
            with self.subTest(name=name), self.assertRaisesRegex(Invalid, "system or shared folder"):
                config.trusted_folder("C:\\" + name + "\\x")

    def test_the_table_takes_one_key_on_the_windows_profile_only(self):
        self.assertEqual({}, config.validate_defender({}, "fixture"))
        for table, profile in (({"trusted_folder": FOLDER}, "fixture"), ({"trusted_folder": FOLDER}, "linux"),
                               ({"folder": FOLDER}, "windows"), ({"trusted_folder": FOLDER, "other": 1}, "windows")):
            with self.subTest(table=table, profile=profile), self.assertRaisesRegex(Invalid, "Windows profile"):
                config.validate_defender(table, profile)
        with self.assertRaisesRegex(Invalid, "invalid defender table"):
            config.validate_defender([FOLDER], "windows")

    def load(self, extra):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "wardbook.toml"
            path.write_text((BASE / "wardbook.toml").read_text().replace('profile = "fixture"', 'profile = "windows"')
                            + extra, encoding="utf-8")
            return config.load(path)

    def test_load_reads_the_table_and_ties_the_control_to_it(self):
        self.assertEqual({}, self.load("").defender)
        self.assertEqual({"trusted_folder": FOLDER}, self.load("\n[defender]\ntrusted_folder = 'C:\\Trusted'\n").defender)
        with self.assertRaisesRegex(Invalid, "drive root"):
            self.load("\n[defender]\ntrusted_folder = 'C:\\'\n")
        selected = ("\n[controls]\nenvironment = 'guest'\ntarget_id = '" + "ab" * 32 + "'\n"
                    "[controls.items]\nmp-trusted-folder = 'exclude'\n")
        with self.assertRaisesRegex(Invalid, r"^control mp-trusted-folder requires \[defender\] trusted_folder$"):
            self.load(selected)
        cfg = self.load(selected + "\n[defender]\ntrusted_folder = 'C:\\Trusted'\n")
        self.assertEqual(({"mp-trusted-folder": "exclude"}, FOLDER), (cfg.controls["items"], cfg.defender["trusted_folder"]))
        with self.assertRaisesRegex(Invalid, "unsupported control or mode"):
            self.load(selected.replace("'exclude'", "'harden'") + "\n[defender]\ntrusted_folder = 'C:\\Trusted'\n")


@unittest.skipUnless(WINDOWS, "the folder checks read Windows paths")
class FolderProblem(unittest.TestCase):
    """win.folder_problem over real temporary folders; the drive type is a stand-in, so no test depends on this disk."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(os.path.realpath(temp.name))
        self.folder = self.tmp / "Trusted"
        self.folder.mkdir()
        self.kind = win.DRIVE_FIXED
        patcher = patch.object(win, "drive_type", lambda root: self.kind)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_real_folder_on_a_fixed_disk_under_its_own_name_has_no_problem(self):
        self.assertIsNone(win.folder_problem(str(self.folder)))
        self.assertIsNone(win.folder_problem(str(self.folder).translate(  # Windows ignores letter case
            str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"))))

    def problem(self, folder, missing=False):
        """The text of the one problem of this kind; anything that exists and cannot be used is never 'missing'."""
        found = win.folder_problem(str(folder))
        self.assertEqual((tuple, 3, win.FOLDER_MISSING if missing else win.FOLDER_UNUSABLE),
                         (type(found), len(found), found[0]))
        # Only "missing" names the deepest folder that exists, for the check of who can change it.
        self.assertEqual(str(self.tmp) if missing else None, found[2])
        return found[1]

    def test_only_a_folder_that_does_not_exist_is_missing_and_nothing_is_created(self):
        self.assertRegex(self.problem(self.tmp / "Missing", missing=True), r"Missing does not exist$")
        self.assertRegex(self.problem(self.tmp / "Missing" / "Trusted", missing=True), r"Missing does not exist$")
        self.assertEqual((win.FOLDER_MISSING, str(self.folder / "New") + " does not exist", str(self.folder)),
                         win.folder_problem(str(self.folder / "New" / "Deeper")))  # the deepest folder that exists
        plain = self.tmp / "file.txt"
        plain.write_bytes(b"x")
        self.assertRegex(self.problem(plain), r"file\.txt is not a directory$")
        self.assertRegex(self.problem(plain / "Trusted"), r"file\.txt is not a directory$")  # a file above it: not missing
        self.assertFalse((self.tmp / "Missing").exists())

    def test_a_drive_root_is_refused_in_words(self):
        """The signed configuration refuses a drive root before this is reached (config.py); called with one all the
        same, it answers as for every folder it cannot use. It raised IndexError: a drive root has no folder above it."""
        for folder in ("C:\\", "Q:\\", "C:"):
            with self.subTest(folder=folder):
                self.assertEqual((win.FOLDER_UNUSABLE, folder + " names no folder below a drive root", None),
                                 win.folder_problem(folder))

    def test_a_drive_that_is_not_present_is_not_a_folder_to_create(self):
        absent = OSError(3, "The system cannot find the path specified")

        def lstat(part):
            raise FileNotFoundError(2, "absent") if str(part) == "Q:\\" else absent
        with patch.object(win.os, "lstat", lstat):
            self.assertEqual((win.FOLDER_UNUSABLE, "the drive Q:\\ is not present", None), win.folder_problem("Q:\\Trusted"))

    def test_a_missing_folder_that_could_never_pass_is_not_missing(self):
        # On a drive that can be exchanged, or under a name that is another name for a folder: no creation line.
        for kind in (0, 1, 2, 4, 5, 6):  # unknown, no root, removable, remote, CD, RAM disk
            self.kind = kind
            with self.subTest(kind=kind):
                for folder in (self.tmp / "Missing", self.tmp / "Missing" / "Trusted"):
                    self.assertRegex(self.problem(folder), r"is not a fixed local disk \(drive type " + str(kind) + r"\)")
        self.kind = win.DRIVE_FIXED
        real = os.path.realpath
        with patch.object(win.os.path, "realpath", lambda path, strict=False: "D:\\elsewhere" if strict else real(path)):
            self.assertRegex(self.problem(self.folder / "Missing"),  # the folder that exists is reached by another name
                             r"Trusted is another name for D:\\elsewhere \(a substituted drive, a junction or an 8\.3 "
                             "short name")
        with patch.object(win.os.path, "realpath", side_effect=OSError(5, "denied")):
            self.assertRegex(self.problem(self.folder / "Missing"),
                             r"Trusted could not be resolved to its real path \(OSError\)$")
        self.assertFalse((self.folder / "Missing").exists())

    def test_a_junction_anywhere_in_the_path_is_a_problem(self):
        import _winapi
        real = self.tmp / "Real"
        (real / "Trusted").mkdir(parents=True)
        link = self.tmp / "Link"
        _winapi.CreateJunction(str(real), str(link))
        self.addCleanup(os.rmdir, link)
        for folder in (link, link / "Trusted"):  # the folder itself, and a folder reached through a junction
            with self.subTest(folder=folder.name):
                self.assertRegex(self.problem(folder),
                                 r"Link is a reparse point \(a junction or symbolic link\), not a real directory$")

    def test_a_removable_network_or_ram_drive_is_a_problem(self):
        for kind in (0, 1, 2, 4, 5, 6):  # unknown, no root, removable, remote, CD, RAM disk
            self.kind = kind
            with self.subTest(kind=kind):
                self.assertRegex(self.problem(self.folder),
                                 r"^[A-Za-z]:\\ is not a fixed local disk \(drive type " + str(kind) + r"\)")

    def test_another_name_for_the_folder_is_a_problem(self):
        # What a substituted drive, a junction above the temporary folder or an 8.3 name resolve to: another path.
        for real in ("C:\\Somewhere\\Else\\Trusted", str(self.folder) + "2", "\\\\?\\Volume{0}\\Trusted"):
            with self.subTest(real=real), patch.object(win.os.path, "realpath", return_value=real) as resolve:
                self.assertRegex(self.problem(self.folder), r"is another name for .* name the real folder")
                resolve.assert_called_once_with(str(self.folder), strict=True)
        with patch.object(win.os.path, "realpath", side_effect=OSError("gone")):
            self.assertRegex(self.problem(self.folder), r"could not be resolved to its real path \(OSError\)$")

    def test_the_drive_type_comes_from_windows(self):
        with patch.object(win, "drive_type", REAL_DRIVE_TYPE):
            self.assertIn(win.drive_type(self.tmp.anchor), range(7))  # reads one number; changes nothing


REAL_DRIVE_TYPE = win.drive_type


THROWN = "Windows provider rejected the operation or its state could not be read: "
# No refusal may tell the owner to take over, repair or re-create something that exists.
TAKEOVER = ("icacls", "takeown", "setowner", "/reset", "/grant", "/inheritance", "Set-Acl", "New-Item", "CreateDirectory",
            "Make it yourself", "run this one line")
CREATE_LINE = ("if (Test-Path -LiteralPath 'C:\\Trusted') { throw 'C:\\Trusted exists now: do not use it' }; "
               "$s = New-Object Security.AccessControl.DirectorySecurity; "
               "$s.SetSecurityDescriptorSddlForm('O:BAG:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)'); "
               "[IO.Directory]::CreateDirectory('C:\\Trusted', $s) | Out-Null")
MISSING_TEXT = (
    "the trusted folder cannot be used: C:\\Trusted does not exist. wardbook never creates or changes the trusted "
    "folder. Make it yourself: open an elevated Windows PowerShell (Run as administrator; Windows PowerShell, not "
    "PowerShell 7) and run this one line: " + CREATE_LINE + " | The line creates the folder together with its owner and "
    "access list (Administrators and SYSTEM: full control; Users: read and run; nothing inherited from the drive), so "
    "that no other program can get into it first, and it changes nothing if something of that name exists by then. "
    "Afterwards, putting a file into the folder asks for an administrator confirmation: copy files into it, do not move "
    "them")
NOT_ACCEPTABLE_TEXT = (
    "the trusted folder C:\\Trusted exists, but it was not made by an administrator the way wardbook requires: it has an "
    "owner that is not an administrator. A program without administrator rights may have made it, may still hold it "
    "open, and could fill it or swap it for another folder. Do not use it, and do not repair it: wardbook never adopts a "
    "folder that already exists and prints no commands that change one. Delete it yourself if you know what is in it, "
    "then run this command again for the line that creates it properly; or name another folder in the signed "
    "configuration ([defender] trusted_folder)")
CHILD_OWNER_TEXT = (
    "the trusted folder C:\\Trusted cannot be used as it is: C:\\Trusted\\tool.exe, inside it, has an owner that is not an "
    "administrator. That happens when a file or folder is MOVED into the trusted folder: a moved item keeps its own "
    "owner and access list, so its old owner could rewrite it where Defender does not look. If you did not put it there "
    "yourself, delete it and do not copy it back: you do not know what it is. If it is yours, remove it from the folder, "
    "then COPY it in again from an administrator window: a copy made there gets an administrator as its owner and the "
    "folder's access list. wardbook changes nothing in the folder and prints no commands that do")


class TrustedReady(unittest.TestCase):
    """control.trusted_ready: existence, then the access check of the folder, every folder above it and everything
    inside it. Three answers for the owner: the folder is missing (the one line that creates it), something of that
    name exists and is not acceptable (no command at all), something inside it is not acceptable (remove it and copy
    it in again). No answer takes over what exists."""

    def setUp(self):
        self.fake = FakeExclusions()
        self.fake.install(self)

    def refusal(self):
        with self.assertRaises(Invalid) as caught:
            control.trusted_ready(FOLDER)
        return str(caught.exception)

    def no_commands(self, text):
        for word in TAKEOVER:
            self.assertNotIn(word.casefold(), text.casefold())

    def test_a_good_folder_passes_three_checks_in_order(self):
        control.trusted_ready(FOLDER)
        self.assertEqual(["folder", "access", "inside"], self.fake.ready)
        self.assertEqual([], self.fake.scripts)

    def test_a_missing_folder_gets_the_one_line_that_creates_it_and_nothing_else(self):
        self.fake.problem = (win.FOLDER_MISSING, FOLDER + " does not exist", ROOT)
        text = self.refusal()
        self.assertEqual(MISSING_TEXT, text)
        # Only the folders that exist above it are asked about; the folder is not there to be checked or created.
        self.assertEqual(["folder", "above"], self.fake.ready)
        for word in ("icacls", "takeown", "setowner", "/reset", "New-Item", "Set-Acl", " /T"):
            self.assertNotIn(word, text)  # nothing that changes an existing folder or walks through one

    def test_a_missing_folder_under_a_folder_others_can_change_gets_no_creation_line(self):
        # C:\Tools\Trusted does not exist, and C:\Tools can be changed by others: the folder could never pass.
        self.fake.problem = (win.FOLDER_MISSING, FOLDER + " does not exist", "C:\\Tools")
        self.fake.above = {"where": "above", "path": "C:\\Tools", "why": "untrusted access to control input or ledger"}
        text = self.refusal()
        self.assertEqual(
            "the trusted folder cannot be used: C:\\Trusted does not exist, and it must not be created where it is named: "
            "C:\\Tools, a folder above it, can be changed by an account that is not an administrator, so a program "
            "without administrator rights could rename it and put another folder in its place. wardbook prints no "
            "commands that change a folder that already exists: in the signed configuration ([defender] trusted_folder), "
            "name a folder whose parent folders only administrators can change, such as one directly on an internal "
            "drive", text)
        self.no_commands(text)
        self.assertEqual(["folder", "above"], self.fake.ready)
        for thrown, phrase in (("untrusted file owner", "has an owner that is not an administrator"),
                               ("redirected control input or ledger", "is a link (a junction or symbolic link)")):
            with self.subTest(thrown=thrown):
                self.fake.above = {"where": "above", "path": "C:\\", "why": thrown}
                text = self.refusal()
                self.assertIn("must not be created where it is named: C:\\, a folder above it, " + phrase + ", so", text)
                self.no_commands(text)

    def test_a_missing_folder_whose_parents_cannot_be_checked_gets_no_creation_line(self):
        start = r"^the protection check of the trusted folder C:\\Trusted could not run \("
        end = r"\); this says nothing about the folder, and nothing was changed$"
        self.fake.problem = (win.FOLDER_MISSING, FOLDER + " does not exist", ROOT)
        self.fake.above = {"where": "above", "path": ROOT, "why": "Access to the path is denied.\x1b[2J"}
        with self.assertRaisesRegex(Invalid, start + r"Access to the path is denied\..*, at C:\\" + end) as caught:
            control.trusted_ready(FOLDER)
        self.no_commands(str(caught.exception))
        for answer in (None, {}, {"problem": {"where": "inside", "path": ROOT, "why": "untrusted file owner"}},
                       {"problem": {"where": "folder", "path": ROOT, "why": "untrusted file owner"}}):
            with self.subTest(answer=str(answer)[:40]), patch.object(win, "powershell", return_value=answer), \
                    self.assertRaisesRegex(Invalid, start + "it returned an answer in an unexpected form" + end):
                control.trusted_ready(FOLDER)
        with patch.object(win, "powershell", side_effect=Invalid(THROWN + "PowerShell timed out")), \
                self.assertRaisesRegex(Invalid, start + ".*PowerShell timed out" + end):
            control.trusted_ready(FOLDER)

    def test_the_probe_of_the_existing_folders_above_starts_at_the_deepest_one_and_changes_nothing(self):
        probe = control.ABOVE_PROBE
        self.assertIn("$parent=$p.path", probe)
        self.assertIn("Probe $parent 0x100D0040 $true 'above'", probe)  # the check the folders above an existing one get
        self.assertNotIn("Get-ChildItem", probe)  # nothing inside is walked
        self.assertNotRegex(probe, r"(?i)set-acl|icacls|takeown|new-item|remove-item|createdirectory|\.Set\w+\(")

    def test_the_creation_line_sets_owner_and_access_in_the_same_call_and_follows_no_wildcard(self):
        self.assertEqual(CREATE_LINE, win.FOLDER_CREATE.format(folder=FOLDER))
        owner, group, dacl = re.fullmatch(r"O:(\w\w)G:(\w\w)D:(.*)", win.FOLDER_SDDL).groups()
        self.assertEqual(("BA", "BA"), (owner, group))  # the Administrators group owns it from the first moment
        self.assertTrue(dacl.startswith("PAI("))  # protected: nothing is inherited from the drive
        aces = re.findall(r"\((\w+);(\w*);(\w+);;;(\w+)\)", dacl)
        self.assertEqual([("A", "OICI", "FA", "BA"), ("A", "OICI", "FA", "SY"), ("A", "OICI", "0x1200a9", "BU")], aces)
        self.assertEqual(0, 0x1200a9 & 0x500D0156)  # Users: read and run, none of the rights the check refuses
        line = win.FOLDER_CREATE
        self.assertLess(line.index("Test-Path -LiteralPath"), line.index("CreateDirectory"))  # an existing folder is loud
        self.assertIn("throw", line)
        # .NET and -LiteralPath take the name as it is: a [ or ] in it is not a wildcard, as it would be for -Path.
        made = win.FOLDER_CREATE.format(folder="C:\\Tools [x]")
        self.assertEqual((2, 0), (made.count("'C:\\Tools [x]'"), made.count(" -Path ")))
        self.assertEqual("C:\\Tools [x]", config.trusted_folder("C:\\Tools [x]"))

    def test_something_that_exists_under_the_name_is_never_adopted_and_gets_no_command(self):
        for why in (FOLDER + " is a reparse point (a junction or symbolic link), not a real directory",
                    FOLDER + " is not a directory", "C:\\ is not a fixed local disk (drive type 2): a removable, network, "
                    "RAM or CD drive can be exchanged for another", FOLDER + " is another name for D:\\x (a substituted "
                    "drive, a junction or an 8.3 short name); name the real folder in the signed configuration"):
            with self.subTest(why=why[:40]):
                self.fake.problem, self.fake.ready = (win.FOLDER_UNUSABLE, why, None), []
                text = self.refusal()
                self.assertEqual("the trusted folder cannot be used: " + why + ". Do not use it. wardbook never adopts "
                                 "something that already exists under this name and prints no commands that change it: "
                                 "name another folder in the signed configuration ([defender] trusted_folder), or remove "
                                 "what is there yourself if you know what it is", text)
                self.no_commands(text)
                self.assertEqual(["folder"], self.fake.ready)

    def test_a_folder_someone_else_made_or_can_change_is_refused_without_any_command(self):
        self.fake.found = {"where": "folder", "path": FOLDER, "why": "untrusted file owner"}
        text = self.refusal()
        self.assertEqual(NOT_ACCEPTABLE_TEXT, text)
        self.no_commands(text)
        self.assertEqual(["folder", "access", "inside"], self.fake.ready)
        for thrown, phrase in (("redirected control input or ledger", "it is a link (a junction or symbolic link)"),
                               ("untrusted access to control input or ledger",
                                "it can be changed by an account that is not an administrator")):
            with self.subTest(thrown=thrown):
                # The access check of the ledger refuses it too; the probe says which object and why.
                self.fake.access = Invalid(THROWN + thrown)
                self.fake.found = {"where": "folder", "path": FOLDER, "why": thrown}
                text = self.refusal()
                self.assertIn("was not made by an administrator the way wardbook requires: " + phrase + ". ", text)
                self.assertIn("wardbook never adopts a folder that already exists", text)
                self.no_commands(text)

    def test_a_folder_above_it_that_others_can_change_is_named_and_gets_no_command(self):
        self.fake.access = Invalid(THROWN + "untrusted access to control input or ledger")
        self.fake.found = {"where": "above", "path": "C:\\Tools", "why": "untrusted access to control input or ledger"}
        text = self.refusal()
        self.assertEqual(
            "the trusted folder C:\\Trusted cannot be used: C:\\Tools, a folder above it, can be changed by an account "
            "that is not an administrator, so a program without administrator rights could rename it and put another "
            "folder in its place. wardbook prints no commands that change a folder that already exists: in the signed "
            "configuration ([defender] trusted_folder), name a folder whose parent folders only administrators can "
            "change, such as one directly on an internal drive", text)
        self.no_commands(text)
        # The first check refused and the second names nothing: said as it is, still without a command.
        self.fake.found = None
        text = self.refusal()
        self.assertIn("is not protected from programs without administrator rights: it, or a folder above it, can be "
                      "changed by an account that is not an administrator. Do not use it.", text)
        self.no_commands(text)

    def test_a_moved_file_inside_is_named_with_remove_and_copy_and_no_command(self):
        self.fake.found = {"where": "inside", "path": FOLDER + "\\tool.exe", "why": "untrusted file owner"}
        text = self.refusal()
        self.assertEqual(CHILD_OWNER_TEXT, text)
        self.no_commands(text)
        self.fake.found = {"where": "inside", "path": FOLDER + "\\sub\\a.dll", "why": "untrusted access to control input or ledger"}
        text = self.refusal()
        self.assertIn("C:\\Trusted\\sub\\a.dll, inside it, can be changed by an account that is not an administrator. "
                      "That happens when a file or folder is MOVED into the trusted folder", text)
        self.assertIn("If you did not put it there yourself, delete it and do not copy it back: you do not know what it "
                      "is. If it is yours, remove it from the folder, then COPY it in again from an administrator window",
                      text)
        self.no_commands(text)
        # The name comes from the disk: cleaned and bounded before it is shown.
        self.fake.found = {"where": "inside", "path": FOLDER + "\\a\x1b[2J\u202e" + "x" * 5000, "why": "untrusted file owner"}
        text = self.refusal()
        self.assertTrue(text.isprintable() and len(text) < 1100, len(text))
        self.assertIn("C:\\Trusted\\a", text)

    def test_a_link_inside_is_named_and_is_to_be_removed_never_walked_through(self):
        self.fake.found = {"where": "inside", "path": FOLDER + "\\link", "why": "redirected control input or ledger"}
        text = self.refusal()
        self.assertEqual(
            "the trusted folder C:\\Trusted cannot be used as it is: C:\\Trusted\\link, inside it, is a link (a junction or "
            "symbolic link), and what a link points to is outside the folder. Remove the link from the folder yourself. "
            "wardbook changes nothing in the folder and prints no commands that do", text)
        self.no_commands(text)

    def test_more_entries_than_the_check_reads_is_said_as_that(self):
        self.fake.found = {"where": "inside", "path": FOLDER, "why": "limit"}
        text = self.refusal()
        self.assertEqual(
            "the trusted folder C:\\Trusted holds more than 10000 files and folders, more than this check reads, so the "
            "check stopped before it had seen them all and the folder is not accepted. Keep the trusted folder small. "
            "Nothing was changed", text)
        self.assertNotIn("could not run", text)
        self.assertNotIn("says nothing about the folder", text)
        self.assertEqual(10000, control.TREE_LIMIT)

    def test_a_check_that_cannot_run_says_so_and_is_not_called_unprotected(self):
        start = r"^the protection check of the trusted folder C:\\Trusted could not run \("
        end = r"\); this says nothing about the folder, and nothing was changed$"
        self.fake.access = Invalid(THROWN + "timeout")
        with self.assertRaisesRegex(Invalid, start + ".*timeout" + end) as caught:
            control.trusted_ready(FOLDER)
        self.assertNotIn("is not protected", str(caught.exception))
        self.assertEqual(["folder", "access"], self.fake.ready)
        self.fake.access = None
        with patch.object(win, "powershell", side_effect=Invalid(THROWN + "PowerShell timed out")), \
                self.assertRaisesRegex(Invalid, start + ".*PowerShell timed out" + end):
            control.trusted_ready(FOLDER)
        for answer in (None, [], "ok", {}, {"problem": "x"}, {"problem": {}}, {"problem": None, "more": 1},
                       {"problem": {"where": "elsewhere", "path": FOLDER, "why": "untrusted file owner"}},
                       {"problem": {"where": "inside", "path": 7, "why": "untrusted file owner"}},
                       {"problem": {"where": "inside", "path": FOLDER, "why": None}}):
            with self.subTest(answer=str(answer)[:50]), patch.object(win, "powershell", return_value=answer), \
                    self.assertRaisesRegex(Invalid, start + "it returned an answer in an unexpected form" + end):
                control.trusted_ready(FOLDER)
        # Something the inspection threw that is not one of its three findings: an error of the check, with its place.
        self.fake.found = {"where": "inside", "path": FOLDER + "\\x", "why": "Access to the path is denied.\x1b[2J"}
        with self.assertRaisesRegex(Invalid, start + r"Access to the path is denied\..*, at C:\\Trusted\\x" + end) as caught:
            control.trusted_ready(FOLDER)
        self.assertTrue(str(caught.exception).isprintable())

    def test_the_probe_uses_the_masks_of_the_ledger_check_and_refuses_reparse_points(self):
        probe = control.TRUSTED_PROBE
        self.assertIn("$mask=0x500D0156", probe)  # write, delete and take-over rights; read and run allowed
        self.assertNotIn("0x21", probe)
        self.assertIn("Probe $p.path $mask $false 'folder'", probe)
        self.assertIn("Probe $parent 0x100D0040 $true 'above'", probe)
        self.assertIn("Probe $child.FullName $mask $false 'inside'", probe)
        self.assertIn("if($child.PSIsContainer){$pending.Push($child.FullName)}", probe)  # after the child was inspected
        self.assertIn("ReparsePoint", control.ACL_INSPECT)
        self.assertNotRegex(probe + control.ACL_INSPECT, r"(?i)set-acl|icacls|takeown|new-item|remove-item|\.Set\w+\(")
        # The ledger's own check is the same inspection followed by the walk up; other modules import it by this name.
        self.assertTrue(control.ACL_PREFLIGHT.startswith(control.ACL_INSPECT))
        self.assertIn("while($parent){Inspect-Object $parent 0x100D0040 $true", control.ACL_PREFLIGHT[len(control.ACL_INSPECT):])
        self.assertEqual(set(control.UNPROTECTED), set(control.NOT_ADMIN_ONLY))  # every finding has its words


@unittest.skipUnless(WINDOWS, "the probe is a PowerShell script over real folders")
class TrustedProbe(unittest.TestCase):
    """control.TRUSTED_PROBE run for real over a temporary folder, with a stand-in for the inspection of one object:
    it reads names only, changes nothing and is not elevated."""
    STUB = r"""
function Inspect-Object($name,$mask,$ancestor) {
    $leaf=[IO.Path]::GetFileName($name)
    if($leaf -like 'owner*'){throw 'untrusted file owner'}
    if($leaf -like 'link*'){throw 'redirected control input or ledger'}
}
"""

    def test_it_names_the_first_object_that_fails_and_stops_at_the_limit(self):
        with TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp)) / "Trusted"
            (root / "sub" / "deep").mkdir(parents=True)
            (root / "a.txt").write_bytes(b"x")

            def ask(limit=100):
                return REAL_POWERSHELL(self.STUB + control.TRUSTED_PROBE, {"path": str(root), "limit": limit})
            self.assertEqual({"problem": None}, ask())
            self.assertEqual({"problem": {"where": "inside", "path": str(root), "why": "limit"}}, ask(limit=2))
            self.assertEqual({"problem": None}, ask(limit=3))  # a.txt, sub and deep: exactly the limit is read
            (root / "sub" / "deep" / "owner.exe").write_bytes(b"x")
            self.assertEqual({"problem": {"where": "inside", "path": str(root / "sub" / "deep" / "owner.exe"),
                                          "why": "untrusted file owner"}}, ask())
            (root / "sub" / "deep" / "owner.exe").unlink()
            (root / "link").mkdir()  # refused where it stands: nothing below it is read
            (root / "link" / "owner.exe").write_bytes(b"x")
            self.assertEqual({"problem": {"where": "inside", "path": str(root / "link"),
                                          "why": "redirected control input or ledger"}}, ask())

    def test_the_probe_for_a_missing_folder_walks_up_from_the_deepest_folder_that_exists(self):
        with TemporaryDirectory() as tmp:
            base = Path(os.path.realpath(tmp))
            (base / "plain" / "deep").mkdir(parents=True)
            (base / "owner" / "deep").mkdir(parents=True)
            (base / "plain" / "owner.exe").write_bytes(b"x")  # what is inside is not this probe's business

            def ask(start):
                return REAL_POWERSHELL(self.STUB + control.ABOVE_PROBE, {"path": str(start)})
            self.assertEqual({"problem": None}, ask(base / "plain" / "deep"))  # up to the drive root, nothing found
            self.assertEqual({"problem": None}, ask(base / "plain"))
            self.assertEqual({"problem": {"where": "above", "path": str(base / "owner"), "why": "untrusted file owner"}},
                             ask(base / "owner" / "deep"))  # a folder further up is named, not the start
            self.assertEqual({"problem": {"where": "above", "path": str(base / "owner"), "why": "untrusted file owner"}},
                             ask(base / "owner"))  # the start itself is inspected too


REAL_POWERSHELL = win.powershell


class ExclusionReadTest(unittest.TestCase):
    def setUp(self):
        self.fake = FakeExclusions()
        self.fake.install(self)

    def test_paths_compare_as_windows_does_and_a_parent_or_child_is_another_entry(self):
        for entry in ("C:\\Trusted", "c:\\trusted", "C:\\TRUSTED", "C:\\Trusted\\", "c:\\TRUSTED\\\\"):
            with self.subTest(same=entry):
                self.fake.entries = ["D:\\other", entry]
                self.assertEqual(PRESENT, win.read(ITEM, FOLDER))
        for entry in ("C:\\", "C:", "C:\\Trusted\\sub", "C:\\Trusted2", "C:\\Truste", "D:\\Trusted", "C:/Trusted",
                      "C:\\Trusted\\*", "C:\\Trust?d", "%SystemDrive%\\Trusted", "\\\\?\\C:\\Trusted", " C:\\Trusted",
                      "C:\\Trusted ", "C:\\TRUSTE~1", "\\\\server\\share"):
            with self.subTest(other=entry):
                self.fake.entries = [entry]
                self.assertEqual(ABSENT, win.read(ITEM, FOLDER))  # never wardbook's own entry, never removed
        self.fake.entries = []
        self.assertEqual((ABSENT, []), win.exclusion_survey(FOLDER))

    def test_other_entries_that_may_cover_the_folder_are_named(self):
        cases = (("\\\\?\\C:\\Trusted", win.SPELLING), ("C:/Trusted/", win.SPELLING), (" c:\\trusted ", win.SPELLING),
                 ("\\??\\C:\\TRUSTED", win.SPELLING), ("C:\\", win.PARENT), ("c:", win.PARENT),
                 ("C:\\Trusted\\*", win.PATTERN), ("C:\\Trust?d", win.PATTERN), ("%SystemDrive%\\Trusted", win.PATTERN),
                 ("C:\\TRUSTE~1", win.PATTERN), ("\\Device\\HarddiskVolume3\\Trusted", win.PATTERN),
                 ("\\\\server\\share", win.PATTERN))
        for entry, kind in cases:
            with self.subTest(entry=entry):
                self.fake.entries = ["D:\\other", entry]
                state, others = win.exclusion_survey(FOLDER)
                self.assertEqual((ABSENT, [{"entry": entry, "kind": kind}]), (state, others))
                self.assertEqual(None if kind == win.PATTERN else True, win.exclusion_expected(state, others))
        for entry in ("C:\\Trusted2", "C:\\Truste", "D:\\Trusted", "D:\\games\\*.tmp", "E:\\x~1\\y"):
            with self.subTest(unrelated=entry):  # a sibling, another drive: they cannot cover the folder
                self.fake.entries = [entry]
                state, others = win.exclusion_survey(FOLDER)
                self.assertEqual((ABSENT, [], False), (state, others, win.exclusion_expected(state, others)))
        for entry in ("C:\\Trusted\\sub", "c:/trusted/Sub/deeper", "\\\\?\\C:\\Trusted\\a.exe"):
            with self.subTest(inside=entry):  # it does not cover the folder, but it leaves a part of it unscanned: named
                self.fake.entries = [entry]
                state, others = win.exclusion_survey(FOLDER)
                self.assertEqual((ABSENT, [{"entry": entry, "kind": win.CHILD}], False),
                                 (state, others, win.exclusion_expected(state, others)))

    def test_an_entry_that_starts_with_a_wildcard_is_not_interpreted_and_a_bare_name_still_hides_the_list(self):
        for entry in ("*\\Trusted", "*.exe", "?:\\Trusted", "*"):
            with self.subTest(entry=entry):
                self.fake.entries = ["D:\\other", entry]
                state, others = win.exclusion_survey(FOLDER)
                self.assertEqual((ABSENT, [{"entry": entry, "kind": win.PATTERN}], None),
                                 (state, others, win.exclusion_expected(state, others)))
                self.assertNotIn("reason", state)  # not taken for the placeholder of a hidden list
        for entry in ("Trusted", "N/A", "sample.test", ""):  # no path and no pattern: the list may be hidden
            with self.subTest(stray=entry):
                self.fake.entries = ["D:\\other", entry]
                self.assertEqual("unknown", win.exclusion_survey(FOLDER)[0]["excluded"])

    def test_the_other_entries_are_judged_in_full_and_cut_only_where_they_are_shown(self):
        wildcards = ["C:\\Trusted\\*" + str(n) for n in range(40)]
        self.fake.entries = wildcards + ["\\\\?\\C:\\Trusted", "C:\\", "C:\\Trusted\\sub"]  # the telling ones come last
        state, others = win.exclusion_survey(FOLDER)
        self.assertEqual((ABSENT, 43), (state, len(others)))  # nothing is dropped before a decision
        self.assertEqual([win.SPELLING], [o["kind"] for o in others if o["kind"] == win.SPELLING])
        self.assertIs(True, win.exclusion_expected(state, others))
        shown = win.others_shown(others)
        self.assertEqual((16, 16), (win.OTHERS_SHOWN, len(shown)))
        self.assertEqual([win.SPELLING, win.PARENT, win.CHILD] + [win.PATTERN] * 13, [o["kind"] for o in shown])
        self.assertEqual("\\\\?\\C:\\Trusted (the same folder in another spelling); C:\\ (a parent folder); C:\\Trusted\\sub "
                         "(inside the folder); C:\\Trusted\\*0 (not interpreted by wardbook) and more", win.others_text(others))
        self.assertEqual([], win.others_shown([]))
        self.fake.entries = [FOLDER, "C:\\"]
        state, others = win.exclusion_survey(FOLDER)
        self.assertEqual((PRESENT, [{"entry": "C:\\", "kind": win.PARENT}], True),
                         (state, others, win.exclusion_expected(state, others)))
        self.fake.entries = ["C:\\\u202e" + "x" * 900 + "\\*"]  # cleaned and bounded before it is named anywhere
        entry = win.exclusion_survey(FOLDER)[1][0]["entry"]
        self.assertTrue(entry.isprintable() and len(entry) <= 260)

    def test_letters_outside_ascii_are_compared_exactly(self):
        for folder, entry in (("C:\\Stra\u00dfe", "C:\\Strasse"), ("C:\\\u00dcnl\u00fc", "C:\\\u00fcnl\u00fc"),
                              ("C:\\Trusted", "C:\\Tru\u017fted"), ("C:\\Kiln", "C:\\\u212ailn")):
            with self.subTest(folder=folder):
                self.fake.entries = [entry]
                self.assertIs(False, win.read(ITEM, folder)["excluded"])
                self.fake.entries = [folder.upper() if folder.isascii() else folder]
                self.assertIs(True, win.read(ITEM, folder)["excluded"])

    def test_a_hidden_or_unelevated_list_is_unknown_never_absent(self):
        self.fake.entries = [FOLDER]
        self.fake.admin = False
        state = win.read(ITEM, FOLDER)
        self.assertEqual(("unknown", 0), (state["excluded"], self.fake.reads))  # not even asked
        self.assertIn("not elevated", state["reason"])
        self.fake.admin = True
        for name in win.EXCLUSION_HIDDEN:
            with self.subTest(policy=name):
                self.fake.gp = {name: 1}
                state = win.read(ITEM, FOLDER)
                self.assertEqual(("unknown", 0), (state["excluded"], self.fake.reads))
                self.assertIn("hidden by policy (" + name, state["reason"])
        self.fake.gp = {name: 0 for name in win.EXCLUSION_HIDDEN}
        # The placeholder in English, in another language, and anything else that is not a path: never "absent".
        for hidden in (PLACEHOLDER, "N/A: Administrators are not allowed to view exclusions", "  n/a",
                       "Yok: d\u0131\u015flamalar\u0131 g\u00f6rmek i\u00e7in y\u00f6netici olmal\u0131s\u0131n\u0131z",
                       "Nicht verf\u00fcgbar?", "Trusted", "sample.test", ""):
            with self.subTest(placeholder=hidden):
                self.fake.hidden = hidden
                state, others = win.exclusion_survey(FOLDER)
                self.assertEqual(("unknown", []), (state["excluded"], others))
                self.assertIn("a placeholder or an entry that is not a path, so the list may be hidden", state["reason"])
                self.assertEqual(state, win.rollback_read(ITEM, FOLDER))
                win.exclusion_state(state, readable=False)
                with self.assertRaisesRegex(Invalid, "unexpected trusted-folder state"):
                    win.exclusion_state(state)
        self.fake.hidden = None
        self.fake.entries = [FOLDER, "N/A"]  # one stray entry among real ones is enough
        self.assertEqual("unknown", win.read(ITEM, FOLDER)["excluded"])
        self.fake.hidden = "N/A\x1b[2J\u202e" + "x" * 5000  # hostile text is cleaned and bounded in the reason
        reason = win.read(ITEM, FOLDER)["reason"]
        self.assertTrue(reason.isprintable() and len(reason) < 300, reason)

    def test_policy_ownership_and_tamper_protected_exclusions_refuse(self):
        self.fake.gp = {win.EXCLUSION_MERGE: 1}
        with self.assertRaisesRegex(Invalid, "managed by policy: owned by Group Policy .*DisableLocalAdminMerge"):
            win.read(ITEM, FOLDER)
        self.fake.gp = {win.EXCLUSION_MERGE: 0}
        for value in (1, 2):
            self.fake.features = {"TPExclusions": value}
            with self.subTest(value=value), self.assertRaisesRegex(Invalid, "tamper protected .*TPExclusions"):
                win.read(ITEM, FOLDER)
        self.fake.features = {"TPExclusions": 0}
        self.fake.policy = ["c:\\trusted\\"]
        self.fake.entries = [FOLDER]  # Defender merges the policy entry into the list it returns
        with self.assertRaisesRegex(Invalid, "managed by policy: the folder is excluded by Group Policy"):
            win.read(ITEM, FOLDER)
        self.fake.policy = ["C:\\other", "C:\\Trusted\\sub"]
        self.assertEqual(PRESENT, win.read(ITEM, FOLDER))
        with patch.object(win, "reg_read", side_effect=PermissionError(5, "Access is denied")), \
                self.assertRaisesRegex(Invalid, "could not be read \\(access denied\\)"):
            win.read(ITEM, FOLDER)

    def test_an_unexpected_listing_is_refused_not_guessed(self):
        for listing in (None, [], "C:\\Trusted", {"entries": [FOLDER]}, {"entries": FOLDER, "policy": []},
                        {"entries": [FOLDER, 7], "policy": []}, {"entries": [], "policy": [None]},
                        {"entries": [FOLDER] * (win.MAX_EXCLUSIONS + 1), "policy": []},
                        {"entries": {"value": [FOLDER], "Count": 1}, "policy": []}):
            with self.subTest(listing=str(listing)[:60]), patch.object(win, "powershell", return_value=listing), \
                    self.assertRaisesRegex(Invalid, "unexpected form; refusing to guess"):
                win.read(ITEM, FOLDER)

    def test_the_folder_is_checked_on_every_read_and_only_this_control_takes_one(self):
        for bad in (None, "C:\\", "C:\\Windows\\x", "Trusted", "C:\\Users\\example\\Trusted"):
            with self.subTest(bad=bad), self.assertRaisesRegex(Invalid, "^defender trusted_folder must"):
                win.read(ITEM, bad)
        with self.assertRaisesRegex(Invalid, "only the trusted folder is read with a subject"):
            win.read("llmnr-off", FOLDER)
        self.assertEqual(0, self.fake.reads)

    def test_device_management_values_refuse(self):
        win.device_management(ITEM)
        self.fake.mdm = {name: 0 for name in win.EXCLUSION_CSP}
        win.device_management(ITEM)
        for name, value in (("ExcludedPaths", "C:\\x|C:\\y"), (win.EXCLUSION_MERGE, 1),
                            ("HideExclusionsFromLocalAdmins", 1), ("HideExclusionsFromLocalUsers", 1)):
            self.fake.mdm = {name: value}
            with self.subTest(name=name), self.assertRaisesRegex(
                    Invalid, r"^Defender's exclusion list is owned by device management \(Policy Manager value " + name + r"\)$"):
                win.device_management(ITEM)
        with patch.object(win, "reg_read", side_effect=PermissionError(5, "Access is denied")), \
                self.assertRaisesRegex(Invalid, "^device-management policy \\(Policy Manager\\) is readable only by administrators$"):
            win.device_management(ITEM)


class EffectiveCheck(unittest.TestCase):
    """win.exclusion_effective over a stand-in for the child runner: MpCmdRun.exe is never started."""

    def ask(self, result):
        if not isinstance(result, Exception):
            result = (*result, b"")[:3]  # (exit code, standard output[, standard error])
        ran = MagicMock(side_effect=result if isinstance(result, Exception) else None, return_value=result)
        with patch.object(win, "mpcmdrun", lambda: EXE), patch.object(win, "child_streams", ran):
            answer = win.exclusion_effective(FOLDER)
        ran.assert_called_once_with([EXE, "-CheckExclusion", "-Path", FOLDER], "MpCmdRun -CheckExclusion", (0, 1),
                                    win.CHECK_SECONDS)
        return answer

    def test_the_documented_exit_code_with_the_documented_words_is_the_answer(self):
        yes, no = "C:\\Trusted [\\Device\\HarddiskVolume3\\Trusted] is excluded.\r\n", "C:\\Trusted [...] is not excluded.\r\n"
        self.assertEqual({"excluded": True}, self.ask((0, yes.encode())))
        self.assertEqual({"excluded": False}, self.ask((1, no.encode())))
        self.assertEqual({"excluded": True}, self.ask((0, b"")))  # no output to read: the code alone, for "excluded" only
        self.assertEqual({"excluded": True}, self.ask((0, b"", yes.encode())))  # the words on the error stream count
        self.assertEqual({"excluded": False}, self.ask((1, b"", no.encode("utf-16"))))
        # A console tool may write wide characters into a pipe: with a byte order mark, or without one.
        for encoding in ("utf-16", "utf-16-le"):
            with self.subTest(encoding=encoding):
                self.assertEqual({"excluded": True}, self.ask((0, yes.encode(encoding))))
                self.assertEqual({"excluded": False}, self.ask((1, no.encode(encoding))))
        self.assertEqual({"excluded": False}, self.ask((1, b"\xfe\xff" + no.encode("utf-16-be"))))

    def test_no_output_is_zero_bytes_on_both_streams_and_nothing_else(self):
        # Exit code 0 alone means "excluded" only for a tool that said nothing whatever. Text on the error stream alone,
        # spaces or line ends alone, and a bare byte order mark are output without the documented words: unknown.
        blank = "printed only spaces, line ends or a byte order mark"
        other = "did not print the words Microsoft documents for that code: "
        for out, err, said in ((b"", b"Access is denied.\r\n", other + "Access is denied."),
                               (b"", "Zugriff verweigert.".encode("utf-16"), other + "Zugriff verweigert."),
                               (b"\r\n", b"", blank), (b"  \t ", b"", blank), (b"\xff\xfe", b"", blank),
                               (b"\xfe\xff", b"", blank), (b"\xef\xbb\xbf", b"", blank), (b"", b"\r\n", blank),
                               (" \r\n".encode("utf-16"), b"", blank)):
            with self.subTest(out=out, err=err[:12]):
                answer = self.ask((0, out, err))
                self.assertEqual("unknown", answer["excluded"])
                self.assertIn("MpCmdRun -CheckExclusion exited with code 0 but " + said, answer["reason"])
        # The opposite words on the other stream are a contradiction, not an answer.
        yes, no = b"C:\\Trusted is excluded.", b"C:\\Trusted is not excluded."
        self.assertIn("printed the opposite", self.ask((0, yes, no))["reason"])
        self.assertIn("printed the opposite", self.ask((1, no, yes))["reason"])

    def test_the_child_runner_hands_over_both_streams(self):
        done = SimpleNamespace(returncode=0, stdout=b"out", stderr=b"err")
        with patch.object(win, "system_dir", return_value=Path("C:\\Windows\\System32")), \
                patch.object(win, "child_env", return_value={}), patch.object(win.subprocess, "run", return_value=done):
            self.assertEqual((0, b"out", b"err"), win.child_streams(["tool.exe"], "tool", (0, 1), 5))
            self.assertEqual((0, b"out"), win.child_code(["tool.exe"], "tool", (0, 1), 5))
            self.assertEqual(b"out", win.child_run(["tool.exe"], "tool"))

    def test_exit_code_1_is_not_excluded_only_with_its_words(self):
        # Exit code 1 is also what a tool gives that failed: it is "not excluded" only when the tool says so.
        for out in (b"", b"\r\n", b"Access is denied.\r\n", b"Usage: MpCmdRun.exe [command] [-options]\r\n",
                    "Nicht ausgeschlossen.".encode(), "Access is denied.".encode("utf-16"), b"\xff\xfe"):
            with self.subTest(out=out[:24]):
                answer = self.ask((1, out))
                self.assertEqual("unknown", answer["excluded"])
                self.assertRegex(answer["reason"], "^MpCmdRun -CheckExclusion exited with code 1 but (printed nothing$|"
                                 "printed only spaces, line ends or a byte order mark|did not print the words Microsoft "
                                 "documents for that code: )")
        answer = self.ask((0, "Ausgeschlossen.".encode()))  # other words with exit code 0: not taken for "excluded"
        self.assertEqual("unknown", answer["excluded"])
        self.assertIn("exited with code 0 but did not print the words Microsoft documents for that code: Ausgeschlossen.",
                      answer["reason"])

    def test_a_tool_that_cannot_answer_or_contradicts_itself_is_unknown(self):
        cases = ((Invalid("MpCmdRun -CheckExclusion failed (exit code 2): unknown \x1b[2J option"), "exit code 2"),
                 (subprocess.TimeoutExpired("MpCmdRun.exe", 60), "TimeoutExpired"),
                 (FileNotFoundError("gone"), "FileNotFoundError"),
                 ((0, b"C:\\Trusted is not excluded."), "exited with code 0 but printed the opposite"),
                 ((0, "C:\\Trusted is not excluded.".encode("utf-16")), "exited with code 0 but printed the opposite"),
                 ((0, "C:\\Trusted is not excluded.".encode("utf-16-le")), "exited with code 0 but printed the opposite"),
                 ((1, "C:\\Trusted is excluded.".encode("utf-16")), "exited with code 1 but printed the opposite"),
                 ((1, b"C:\\Trusted is excluded. C:\\Trusted is not excluded."), "exited with code 1 but printed the opposite"),
                 ((1, b"C:\\Trusted IS EXCLUDED."), "exited with code 1 but printed the opposite"))
        for result, words in cases:
            with self.subTest(words=words):
                answer = self.ask(result)
                self.assertEqual("unknown", answer["excluded"])
                self.assertIn(words, answer["reason"])
                self.assertTrue(answer["reason"].isprintable() and 0 < len(answer["reason"]) <= 300)
        with patch.object(win, "mpcmdrun", side_effect=Invalid("MpCmdRun.exe is in neither place Microsoft documents")):
            self.assertIn("neither place", win.exclusion_effective(FOLDER)["reason"])

    def test_the_words_for_each_answer(self):
        self.assertEqual("that the folder is excluded", win.effective_text({"excluded": True}))
        self.assertEqual("that the folder is not excluded", win.effective_text({"excluded": False}))
        self.assertEqual("no answer (why)", win.effective_text({"excluded": "unknown", "reason": "why"}))


class ToolAndChildRunner(unittest.TestCase):
    """Where Defender's tool is found and how a child is started, without starting one."""

    def test_the_tool_is_the_highest_platform_version_else_the_program_files_copy(self):
        with TemporaryDirectory() as tmp:
            data, files = Path(tmp) / "ProgramData", Path(tmp) / "Program Files"
            platform = data / "Microsoft" / "Windows Defender" / "Platform"
            inbox = files / "Windows Defender"
            inbox.mkdir(parents=True)
            with patch.object(win, "known_folder", lambda name: {"ProgramData": data, "ProgramFiles": files}[name]):
                with self.assertRaisesRegex(Invalid, "MpCmdRun.exe is in neither place Microsoft documents"):
                    win.mpcmdrun()
                (inbox / "MpCmdRun.exe").write_bytes(b"")
                self.assertEqual(inbox / "MpCmdRun.exe", win.mpcmdrun())
                platform.mkdir(parents=True)
                self.assertEqual(inbox / "MpCmdRun.exe", win.mpcmdrun())  # an empty Platform folder holds no tool
                for name, has_tool in (("4.18.9.5-0", True), ("4.18.10.2-0", True), ("4.18.2111.5", True),
                                       ("4.18.99999.1-0", False), ("77.0.0.1-evil", True), ("backup", True)):
                    (platform / name).mkdir()
                    if has_tool:
                        (platform / name / "MpCmdRun.exe").write_bytes(b"")
                self.assertEqual(platform / "4.18.2111.5" / "MpCmdRun.exe", win.mpcmdrun())  # by number, not by name
                self.assertTrue(win.mpcmdrun().is_absolute())
        self.assertEqual(((4, 18, 10, 2, 0), None, None), (win.platform_version("4.18.10.2-0"), win.platform_version("4.18"),
                                                          win.platform_version("4.18.10.2-0\\..\\x")))

    @unittest.skipUnless(WINDOWS, "SHGetKnownFolderPath is a Windows call; it reads two folder names and changes nothing")
    def test_known_folders_come_from_the_windows_directory_api(self):
        for name in ("ProgramData", "ProgramFiles"):
            with self.subTest(name=name):
                path = win.known_folder(name)
                self.assertTrue(path.is_absolute() and path.is_dir())
        with patch.dict(os.environ, {"ProgramData": "Z:\\planted", "ProgramFiles": "Z:\\planted", "PATH": "Z:\\planted"}):
            self.assertNotEqual(Path("Z:\\planted"), win.known_folder("ProgramData"))  # the environment is not asked
        with self.assertRaises(KeyError):
            win.known_folder("Desktop")

    def test_child_run_passes_its_time_limit_and_no_shell(self):
        done = SimpleNamespace(returncode=0, stdout=b"out", stderr=b"")
        with patch.object(win, "system_dir", return_value=Path("C:\\Windows\\System32")), \
                patch.object(win, "child_env", return_value={"PATH": "x"}), \
                patch.object(win.subprocess, "run", return_value=done) as ran:
            self.assertEqual(b"out", win.child_run(["tool.exe", "-a"], "tool", 7))
            win.child_run(["tool.exe"], "tool")
        self.assertEqual(180, ran.call_args.kwargs["timeout"])  # the limit every earlier caller keeps
        (argv,), kwargs = ran.call_args_list[0]
        self.assertEqual((["tool.exe", "-a"], 7, subprocess.DEVNULL, {"PATH": "x"}),
                         (argv, kwargs["timeout"], kwargs["stdin"], kwargs["env"]))
        self.assertNotIn("shell", kwargs)

    def test_only_the_caller_that_names_exit_code_1_gets_it_as_an_answer(self):
        one = SimpleNamespace(returncode=1, stdout=b"is not excluded", stderr=b"")
        with patch.object(win, "system_dir", return_value=Path("C:\\Windows\\System32")), \
                patch.object(win, "child_env", return_value={}), patch.object(win.subprocess, "run", return_value=one):
            self.assertEqual((1, b"is not excluded"), win.child_code(["tool.exe"], "tool", (0, 1), 5))
            with self.assertRaisesRegex(Invalid, r"^tool failed \(exit code 1\): is not excluded$"):
                win.child_run(["tool.exe"], "tool")
            with self.assertRaisesRegex(Invalid, r"^tool failed \(exit code 1\)"):
                win.child_code(["tool.exe"], "tool", (0, 2), 5)


class ExclusionOperationTest(unittest.TestCase):
    def test_catalog_entry_and_cli(self):
        entry = cli.run(cli.cli().parse_args(["control-catalog"]))[ITEM]
        self.assertEqual((["exclude"], "defender-policy"), (entry["modes"], entry["activation"]))
        self.assertIn("everything in it is unchecked", entry["effect"])
        self.assertNotIn(ITEM, win.catalog())  # not a registry, audit or ASR item (the panel lists all_controls() but App Control)
        self.assertTrue(win.defender_setting(ITEM) and win.defender_setting("mp-pua") and not win.defender_setting("llmnr-off"))
        self.assertEqual(ITEM, cli.cli().parse_args(["control-plan", ITEM, "out.json", "--config", "c", "--signers", "s"]).item)

    def test_apply_adds_one_entry_and_rollback_removes_one_entry_never_the_list(self):
        forward, back = win.operation(ITEM, PRESENT), win.operation(ITEM, ABSENT)
        self.assertEqual(("Add-MpPreference", FOLDER), (forward["cmdlet"], forward["ExclusionPath"]))
        self.assertEqual(("Remove-MpPreference", FOLDER), (back["cmdlet"], back["ExclusionPath"]))
        self.assertIn("never replaced", forward["scope"])
        self.assertIn("the folder itself is never created or changed", forward["scope"])
        self.assertIn("only administrators and SYSTEM can change it", forward["before"])
        self.assertIn("only if this transaction's ledger holds apply_written", back["scope"])
        self.assertIn("the folder and everything in it are never deleted or changed", back["scope"])
        self.assertIn("MpCmdRun -CheckExclusion", forward["readback"] + back["readback"])
        self.assertEqual("Remove-MpPreference -ExclusionPath 'C:\\Trusted'", back["manual"][2])
        fake = FakeExclusions(["D:\\other"])
        fake.install(self)
        win.write(ITEM, PRESENT)
        self.assertEqual((["D:\\other", FOLDER], [ADD]), (fake.entries, fake.scripts))
        win.write(ITEM, ABSENT)
        self.assertEqual((["D:\\other"], [ADD, REMOVE]), (fake.entries, fake.scripts))
        self.assertFalse(any("Set-MpPreference" in script for script, _ in fake.scripts))
        with self.assertRaisesRegex(Invalid, "only the App Control write reports an intermediate record"):
            win.write(ITEM, PRESENT, record=lambda made: None)

    def test_states_are_checked_before_anything_is_written(self):
        for bad in (None, {}, {"folder": FOLDER}, {"folder": FOLDER, "excluded": 1}, {"folder": FOLDER, "excluded": "yes"},
                    {"folder": FOLDER, "excluded": True, "extra": 1}, {"folder": FOLDER, "excluded": "unknown", "reason": "r"},
                    {"folder": FOLDER, "excluded": "unknown"}, {"folder": "C:\\", "excluded": True},
                    {"folder": "C:\\Windows\\x", "excluded": False}, {"folder": ["C:\\Trusted"], "excluded": True}):
            with self.subTest(bad=bad), patch.object(win, "powershell") as ps:
                with self.assertRaises(Invalid):
                    win.operation(ITEM, bad)
                with self.assertRaises(Invalid):
                    win.write(ITEM, bad)
                ps.assert_not_called()

    def test_desired_refuses_an_unreadable_list_and_other_modes(self):
        self.assertEqual(PRESENT, win.desired(ITEM, "exclude", ABSENT))
        self.assertEqual(PRESENT, win.desired(ITEM, "exclude", PRESENT))
        with self.assertRaisesRegex(Invalid, "cannot be read \\(because\\).*from an elevated console"):
            win.desired(ITEM, "exclude", {"folder": FOLDER, "excluded": "unknown", "reason": "because"})
        with self.assertRaisesRegex(Invalid, "one mode: exclude"):
            win.desired(ITEM, "audit", ABSENT)

    def test_the_notice_says_what_it_does_and_does_not_do(self):
        text = " | ".join(win.notice(ITEM, "exclude", PROVIDER))
        for words in ("adds exactly one entry", "never replaces the list", "anything put there is unchecked",
                      "does not make Defender ask", "tamper protection is on", "defender-exclusion", "is not suppressed",
                      "only if this transaction's ledger holds apply_written",
                      # Microsoft's own words, and nothing promised beyond them
                      "\"can still generate antivirus behavioral or heuristic detections\"",
                      "may still be stopped; nothing here promises that it will be",
                      "potentially unwanted application (PUA) detection",
                      "some attack surface reduction (ASR) rules, so wardbook's own asr- controls are weaker",
                      # the folder: who may change it, and what follows for the owner
                      "it must exist before this plan is made", "wardbook never creates, changes or deletes it",
                      "only administrators and SYSTEM can change the folder", "cannot be inside a user profile",
                      "asks for an administrator confirmation",
                      # two readings, and the two ends that are not success
                      "MpCmdRun -CheckExclusion", "apply_unconfirmed or rollback_unconfirmed, never in apply_configured",
                      # what the ledger cannot see
                      "refuses while a later wardbook transaction that added the entry again is not rolled back",
                      "added again by hand cannot be told from wardbook's in the ledger",
                      "(another spelling, a parent folder, a wildcard, a folder inside it) is never changed and is named",
                      # the folder is made by an administrator with the printed line, and never adopted
                      "created by an administrator with the one line wardbook prints when the folder is missing",
                      "never adopts a folder that someone else made",
                      "copy files into it, do not move them: a moved file keeps its old owner",
                      # a rollback is judged by Defender's own answer before and after
                      "a rollback before and after it removes the entry",
                      "a rollback also stays unconfirmed while another entry still excludes the folder"):
            self.assertIn(words, text)
        self.assertNotIn("confirm-only", text)
        self.assertNotIn("can still be stopped", text)  # the earlier wording promised more than Microsoft documents
        self.assertIn("tamper protection is off", " ".join(win.notice(ITEM, "exclude", {**PROVIDER, "tamper": False})))
        confirm = win.notice(ITEM, "exclude", PROVIDER, confirm=True)
        self.assertTrue(confirm[0].startswith("confirm-only: the folder is already in Defender's exclusion list"))
        self.assertIn("control-rollback with this plan leaves the entry in place", confirm[0])
        self.assertEqual(win.notice(ITEM, "exclude", PROVIDER), confirm[1:])


@unittest.skipUnless(OPENSSH, "Windows OpenSSH required")
class TrustedFolderTransactionTest(TransactionHarness):
    """control.transaction for mp-trusted-folder, with the real read, write and ownership checks over FakeExclusions."""
    ITEM = ITEM

    def setUp(self):
        super().setUp()
        self.observe.side_effect = lambda item: dict(PROVIDER)
        for name, value in REAL.items():
            patcher = patch.object(win, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.cfg = self.config()
        self.defender = FakeExclusions(["D:\\other", "C:\\Trusted\\sub"])
        self.defender.install(self)

    def config(self, environment="guest", target=None, items=None, folder=FOLDER):
        made = super().config(environment, target or self.machine["target_id"], items or {ITEM: "exclude"})
        return replace(made, defender={"trusted_folder": folder} if folder else {})

    def events(self):
        return [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]

    def last(self, action):
        return [e for e in self.events() if e["action"] == action][-1]["fields"]

    def observe_phase(self, path, phase):
        return control.report(SimpleNamespace(command="control-observe", plan=path, approve=sha(path.read_bytes()),
                                              signers=self.signers, phase=phase))

    def fail_ledger(self, action, error, times=None):
        """Make the ledger refuse entries of one action: always, or the first `times` attempts."""
        real, state = journal.append, {"left": times}

        def append(root, events, **kw):
            if events[0]["action"] == action and state["left"] != 0:
                if state["left"] is not None:
                    state["left"] -= 1
                raise error
            return real(root, events, **kw)
        patcher = patch.object(journal, "append", append)
        patcher.start()
        self.addCleanup(patcher.stop)
        return patcher

    # -- plan --------------------------------------------------------------------------------------------------------

    def test_plan_names_the_folder_of_the_signed_configuration_and_changes_nothing(self):
        path = self.plan()
        doc = parse(path.read_bytes())
        self.assertEqual((ABSENT, PRESENT), (doc["contract"]["before"], doc["contract"]["after"]))
        self.assertEqual(("Add-MpPreference", "Remove-MpPreference", FOLDER),
                         (doc["forward_operation"]["cmdlet"], doc["rollback_operation"]["cmdlet"],
                          doc["forward_operation"]["ExclusionPath"]))
        self.assertEqual(win.notice(ITEM, "exclude", PROVIDER), doc["notice"])
        self.assertEqual(([], False, 0), (self.defender.scripts, self.root.exists(), self.defender.checks))
        self.assertEqual(["folder", "access", "inside"], self.defender.ready)  # the folder is checked before the list is read
        with self.assertRaisesRegex(Invalid, r"requires \[defender\] trusted_folder in the signed configuration"):
            self.plan("none.json", cfg=self.config(folder=None))

    def test_planning_refuses_a_missing_or_unprotected_folder_and_creates_nothing(self):
        self.defender.problem = (win.FOLDER_MISSING, FOLDER + " does not exist", ROOT)
        with self.assertRaises(Invalid) as caught:
            self.plan()
        self.assertEqual(MISSING_TEXT, str(caught.exception))  # the one line that creates it, only because it is missing
        self.defender.problem = None
        # Someone else made the folder first: refused, and no command that would take it over is printed.
        self.defender.found = {"where": "folder", "path": FOLDER, "why": "untrusted file owner"}
        with self.assertRaises(Invalid) as caught:
            self.plan()
        self.assertEqual(NOT_ACCEPTABLE_TEXT, str(caught.exception))
        self.defender.found = {"where": "inside", "path": FOLDER + "\\tool.exe", "why": "untrusted file owner"}
        with self.assertRaises(Invalid) as caught:
            self.plan()
        self.assertEqual(CHILD_OWNER_TEXT, str(caught.exception))
        self.defender.found = None
        self.defender.access = Invalid("Windows provider rejected the operation or its state could not be read: "
                                       "untrusted access to control input or ledger")
        with self.assertRaisesRegex(Invalid, "is not protected from programs without administrator rights: it, or a "
                                    "folder above it, can be changed by an account that is not an administrator"):
            self.plan()
        self.assertEqual((0, [], False), (self.defender.reads, self.defender.scripts, (self.tmp / "plan.json").exists()))

    def test_an_elevated_plan_runs_the_code_check(self):
        self.plan("unelevated.json")
        self.code.assert_not_called()
        self.PLAN_ELEVATED = True
        self.plan("elevated.json")
        self.code.assert_called_once_with()
        self.code.side_effect = Invalid("the wardbook code at X is not protected from non-administrators (untrusted file owner)")
        reads = self.defender.reads
        with self.assertRaisesRegex(Invalid, "the wardbook code at X is not protected"):
            self.plan("refused.json")
        self.assertEqual(reads, self.defender.reads)  # refused before anything is read

    def test_production_needs_signed_guest_evidence_unless_nothing_changes(self):
        production = "cd" * 32
        self.machine.update(target_id=production, virtual_model=False)
        self.cfg = self.config(environment="production", target=production)
        with self.assertRaisesRegex(Invalid, "production planning requires signed guest rollback and workload evidence"):
            self.plan()
        self.defender.entries.append(FOLDER)
        doc = parse(self.plan("confirm.json").read_bytes())
        self.assertEqual((None, PRESENT), (doc["restore_proof_sha256"], doc["contract"]["before"]))

    def test_planning_refuses_a_list_it_cannot_read(self):
        self.defender.admin = False
        with self.assertRaisesRegex(Invalid, "cannot be read \\(this console is not elevated.*nothing can be planned"):
            self.plan()
        self.defender.admin, self.defender.hidden = True, PLACEHOLDER
        with self.assertRaisesRegex(Invalid, "cannot be read \\(Defender returned a placeholder"):
            self.plan()
        self.assertFalse((self.tmp / "plan.json").exists())

    # -- apply and rollback ------------------------------------------------------------------------------------------

    def test_apply_adds_the_entry_in_the_pipeline_order_and_rollback_removes_only_it(self):
        path = self.plan()
        seen = {}
        self.defender.after_write = lambda: seen.setdefault("at_write", (list(self.points), self.actions()))
        result = self.run_plan(path)
        self.assertEqual(("apply_configured", PRESENT, "defender-policy", {"excluded": True}, []),
                         (result["status"], result["readback"], result["activation"], result["effective"], result["warnings"]))
        self.assertEqual((["apply"], ["apply_intent"]), seen["at_write"])  # restore point, intent, then the write
        self.assertEqual(["apply_intent", "apply_written", "apply_configured"], self.actions())
        self.assertEqual((["D:\\other", "C:\\Trusted\\sub", FOLDER], [ADD]), (self.defender.entries, self.defender.scripts))
        intent, written, configured = self.events()
        self.assertEqual((ABSENT, PRESENT, win.operation(ITEM, PRESENT)),
                         (intent["fields"]["before"], intent["fields"]["target"], written["fields"]["operation"]))
        self.assertEqual((PRESENT, {"excluded": True}, []), (configured["fields"]["readback"],
                                                             configured["fields"]["effective"], configured["fields"]["others"]))
        self.assertEqual("apply_configured", self.run_plan(path)["status"])  # a repeat writes nothing more
        self.assertEqual(([ADD], 3), (self.defender.scripts, len(self.actions())))
        seen_apply = self.observe_phase(path, "apply")
        self.assertEqual((True, True, {"excluded": True}), (seen_apply["matches"], seen_apply["confirmed"], seen_apply["effective"]))
        self.defender.after_write = None
        checks = self.defender.checks
        back = self.run_plan(path, "control-rollback")
        # The entry inside the folder stays, as every entry wardbook did not add, and the owner is told that it is there.
        self.assertEqual(("rollback_configured", ABSENT, True, [INSIDE_WARNING], {"excluded": False}),
                         (back["status"], back["readback"], back["removed"], back["warnings"], back["effective"]))
        self.assertIn("left as they are", back["folder"])
        self.assertEqual((["D:\\other", "C:\\Trusted\\sub"], [ADD, REMOVE]), (self.defender.entries, self.defender.scripts))
        self.assertEqual(["apply", "rollback"], self.points)
        self.assertEqual(["rollback_intent", "rollback_written", "rollback_configured"], self.actions()[-3:])
        # Defender's own check was asked before the removal and after it, and both answers are on record.
        self.assertEqual(checks + 2, self.defender.checks)
        self.assertEqual({"excluded": True}, self.last("rollback_written")["effective_before"])
        done = self.last("rollback_configured")
        self.assertEqual(({"excluded": True}, {"excluded": False}, [{"entry": "C:\\Trusted\\sub", "kind": win.CHILD}]),
                         (done["effective_before"], done["effective"], done["others"]))
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
        self.assertEqual(2, len(self.defender.scripts))
        self.assertTrue(self.observe_phase(path, "rollback")["matches"])
        with self.assertRaisesRegex(Invalid, "cannot be reapplied"):
            self.run_plan(path)

    def test_apply_checks_the_folder_before_the_restore_point_and_rollback_never_does(self):
        path = self.plan()
        self.defender.ready.clear()
        # Between the plan and the apply the folder is swapped for a junction, or opened to everyone.
        for swap, words in ((lambda: setattr(self.defender, "problem", (win.FOLDER_UNUSABLE, FOLDER + " is a reparse point "
                                             "(a junction or symbolic link), not a real directory", None)),
                             "cannot be used: .*reparse point.*Do not use it"),
                            (lambda: setattr(self.defender, "found", {"where": "folder", "path": FOLDER,
                                                                      "why": "untrusted access to control input or ledger"}),
                             r"C:\\Trusted exists, but it was not made by an administrator the way wardbook requires"),
                            (lambda: setattr(self.defender, "found", {"where": "inside", "path": FOLDER + "\\tool.exe",
                                                                      "why": "untrusted file owner"}),
                             r"C:\\Trusted cannot be used as it is: C:\\Trusted\\tool\.exe, inside it, has an owner")):
            with self.subTest(words=words):
                swap()
                with self.assertRaisesRegex(Invalid, "^the trusted folder " + words) as caught:
                    self.run_plan(path)
                self.assertNotRegex(str(caught.exception), "(?i)icacls|setowner|takeown|New-Item|CreateDirectory")
                self.assertEqual(([], [], []), (self.points, self.actions(), self.defender.scripts))
                self.defender.problem = self.defender.found = None
        self.defender.ready.clear()
        self.run_plan(path)
        self.assertEqual(["folder", "access", "inside"], self.defender.ready)
        # A rollback only removes: it must work whatever became of the folder, and it never touches the folder.
        self.defender.ready.clear()
        self.defender.problem = (win.FOLDER_MISSING, FOLDER + " does not exist", ROOT)
        self.assertTrue(self.run_plan(path, "control-rollback")["removed"])
        self.assertEqual([], self.defender.ready)

    def test_a_folder_already_excluded_is_recorded_and_rollback_leaves_it_in_place(self):
        self.defender.entries.append("c:\\trusted\\")  # the owner's own entry, in the owner's spelling
        path = self.plan()
        doc = parse(path.read_bytes())
        self.assertEqual((PRESENT, PRESENT), (doc["contract"]["before"], doc["contract"]["after"]))
        self.assertTrue(doc["notice"][0].startswith("confirm-only: the folder is already in Defender's exclusion list"))
        result = self.run_plan(path)
        self.assertEqual(("already configured", "apply_confirmed"), (result["status"], result["recorded"]))
        record, = self.events()
        self.assertEqual(("apply_confirmed", PRESENT, False, None),
                         (record["action"], record["fields"]["readback"], record["fields"]["added_by_wardbook"],
                          record["fields"]["added_by"]))
        self.assertEqual("already configured", self.run_plan(path)["status"])
        self.assertEqual(["apply_confirmed"], self.actions())
        self.assertEqual({"transaction": doc["transaction"], "status": "already configured"},
                         self.run_plan(path, "control-rollback"))
        self.assertEqual((["D:\\other", "C:\\Trusted\\sub", "c:\\trusted\\"], [], []),
                         (self.defender.entries, self.defender.scripts, self.points))
        self.defender.entries.remove("c:\\trusted\\")  # the owner removes it: the confirm-only plan cannot add it back
        self.defender.entries.append(FOLDER)
        again = self.plan("again.json")
        self.defender.entries.remove(FOLDER)
        with self.assertRaisesRegex(Invalid, "^pre-state changed: this confirm-only plan changes nothing"):
            self.run_plan(again)
        self.assertEqual([], self.defender.scripts)

    # -- unreadable lists and the two readings -----------------------------------------------------------------------

    def test_apply_refuses_a_list_that_became_unreadable_and_changes_nothing(self):
        path = self.plan()
        self.defender.hidden = PLACEHOLDER
        with self.assertRaisesRegex(Invalid, "cannot be read .*nothing was changed"):
            self.run_plan(path)
        self.assertEqual(([], [], []), (self.defender.scripts, self.points, self.actions()))

    def test_a_list_unreadable_after_the_write_ends_unconfirmed_never_applied(self):
        path = self.plan()
        self.defender.after_write = lambda: setattr(self.defender, "hidden", PLACEHOLDER)
        with self.assertRaisesRegex(Invalid, "^unconfirmed: wardbook ran Add-MpPreference -ExclusionPath for C:\\\\Trusted "
                                    ".*apply_configured is not recorded") as caught:
            self.run_plan(path)
        self.assertIsInstance(caught.exception, control.OwnSteps)
        self.assertEqual(["apply_intent", "apply_written", "apply_unconfirmed"], self.actions())
        self.assertEqual("unknown", self.events()[-1]["fields"]["observed"]["excluded"])
        with self.assertRaisesRegex(Invalid, "^unconfirmed: "):  # a retry reads again, writes nothing, adds no entry
            self.run_plan(path)
        self.assertEqual(([ADD], 3), (self.defender.scripts, len(self.actions())))
        with self.assertRaisesRegex(Invalid, "^this apply is unconfirmed: Defender's exclusion list and Defender's own check"):
            self.observe_phase(path, "apply")
        with self.assertRaisesRegex(Invalid, r"^Defender's exclusion list cannot be read \(.*\), " + re.escape(MANUAL) + "$"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(([ADD], 3, True), (self.defender.scripts, len(self.actions()), FOLDER in self.defender.entries))
        self.defender.hidden = self.defender.after_write = None  # readable again: the same plan completes or rolls back
        self.assertEqual("apply_configured", self.run_plan(path)["status"])
        self.assertEqual([ADD], self.defender.scripts)
        self.assertEqual("apply_configured", self.actions()[-1])
        self.assertTrue(self.run_plan(path, "control-rollback")["removed"])
        self.assertNotIn(FOLDER, self.defender.entries)

    def test_a_readback_that_fails_or_is_refused_after_the_write_is_unconfirmed_too(self):
        gone = Invalid("Windows provider rejected the operation or its state could not be read: service \x1b[2J stopped")
        cases = (("policy", lambda: self.defender.gp.update({win.EXCLUSION_MERGE: 1}), self.defender.gp.clear,
                  "Defender's exclusion list is managed by policy"),
                 ("provider", lambda: setattr(self.defender, "read_error", gone),
                  lambda: setattr(self.defender, "read_error", None), "Windows provider rejected the operation"),
                 ("timeout", lambda: setattr(self.defender, "read_error", subprocess.TimeoutExpired("powershell", 180)),
                  lambda: setattr(self.defender, "read_error", None), "TimeoutExpired"))
        for name, breaks, mends, words in cases:
            with self.subTest(name=name):
                self.defender.entries, self.defender.scripts = ["D:\\other"], []
                path = self.plan(name + ".json")
                self.defender.after_write = breaks
                with self.assertRaisesRegex(Invalid, "^unconfirmed: .*cannot be read back \\(.*" + words) as caught:
                    self.run_plan(path)
                self.assertTrue(str(caught.exception).isprintable())
                self.assertEqual(["apply_intent", "apply_written", "apply_unconfirmed"], self.actions()[-3:])
                state = self.events()[-1]["fields"]["observed"]
                self.assertEqual((FOLDER, "unknown"), (state["folder"], state["excluded"]))
                win.exclusion_state(state, readable=False)
                self.defender.after_write = None
                mends()
                self.assertEqual("apply_configured", self.run_plan(path)["status"])  # readable again: confirmed, no new write
                self.assertEqual([ADD], self.defender.scripts)
                self.assertTrue(self.run_plan(path, "control-rollback")["removed"])

    def test_a_list_that_holds_the_entry_while_defenders_check_disagrees_is_unconfirmed_with_both_readings(self):
        path = self.plan()
        for answer, words in (({"excluded": False}, "gives that the folder is not excluded"),
                              ({"excluded": "unknown", "reason": "MpCmdRun -CheckExclusion failed (exit code 2): x"},
                               r"gives no answer \(MpCmdRun -CheckExclusion failed")):
            with self.subTest(answer=answer["excluded"]):
                self.defender.answer = answer
                with self.assertRaisesRegex(Invalid, "^unconfirmed: .*the two readings do not agree: Defender's exclusion "
                                            "list holds the entry, and Defender's own check .*" + words) as caught:
                    self.run_plan(path)
                self.assertIsInstance(caught.exception, control.OwnSteps)
                record = self.last("apply_unconfirmed")
                self.assertEqual((PRESENT, answer), (record["observed"], record["effective"]))  # both readings on record
                count = len(self.actions())
                with self.assertRaisesRegex(Invalid, "^unconfirmed: "):
                    self.run_plan(path)
                self.assertEqual((count, [ADD]), (len(self.actions()), self.defender.scripts))  # same readings: no new entry
        self.assertNotIn("apply_configured", self.actions())
        self.assertEqual(2, self.actions().count("apply_unconfirmed"))
        self.defender.answer = None
        self.assertEqual("apply_configured", self.run_plan(path)["status"])
        self.assertEqual([ADD], self.defender.scripts)

    def test_a_rollback_that_defenders_check_contradicts_is_unconfirmed_never_rolled_back(self):
        path = self.plan()
        self.run_plan(path)
        # The entry is gone from the list and nothing listed covers the folder, yet Defender still says "excluded":
        # stored under a spelling the list does not show, or a list that hides entries.
        self.defender.after_write = lambda: setattr(self.defender, "answer", {"excluded": True})
        with self.assertRaisesRegex(Invalid, r"^unconfirmed: wardbook's entry for C:\\Trusted is no longer in Defender's "
                                    r"exclusion list, but Defender's own check \(MpCmdRun -CheckExclusion\) says that the "
                                    r"folder IS still excluded\. The list names no other entry that covers the folder, so "
                                    "an entry in a spelling wardbook does not recognise may hold it") as caught:
            self.run_plan(path, "control-rollback")
        self.assertIsInstance(caught.exception, control.OwnSteps)
        self.assertNotIn("may still be excluded", str(caught.exception))  # Defender says that it IS
        self.assertEqual(["rollback_intent", "rollback_written", "rollback_unconfirmed"], self.actions()[-3:])
        record = self.last("rollback_unconfirmed")
        self.assertEqual((ABSENT, [{"entry": "C:\\Trusted\\sub", "kind": win.CHILD}], {"excluded": True}, {"excluded": True}),
                         (record["observed"], record["others"], record["effective"], record["effective_before"]))
        self.assertNotIn("rollback_configured", self.actions())
        with self.assertRaisesRegex(Invalid, "^unconfirmed: "):  # the same readings again: no second entry, no second write
            self.run_plan(path, "control-rollback")
        self.assertEqual((1, [ADD, REMOVE]), (self.actions().count("rollback_unconfirmed"), self.defender.scripts))
        with self.assertRaisesRegex(Invalid, "the selected phase is unavailable for observation"):
            self.observe_phase(path, "rollback")
        self.defender.answer = {"excluded": "unknown", "reason": "MpCmdRun.exe is in neither place Microsoft documents"}
        with self.assertRaisesRegex(Invalid, r"^unconfirmed: .*gives no answer \(MpCmdRun.exe is in neither place"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(2, self.actions().count("rollback_unconfirmed"))
        self.defender.answer = self.defender.after_write = None
        result = self.run_plan(path, "control-rollback")  # "excluded" before the removal is on record; now "not excluded"
        self.assertEqual(("rollback_configured", True, [INSIDE_WARNING]),
                         (result["status"], result["removed"], result["warnings"]))
        self.assertEqual([ADD, REMOVE], self.defender.scripts)

    def test_a_rollback_counts_only_when_defenders_answer_changes_from_excluded_to_not_excluded(self):
        path = self.plan()
        self.run_plan(path)
        # The tool says "not excluded" while the entry is still listed: it does not see the entry (or it fails in a way
        # that reads so), and the same words after the removal show nothing.
        self.defender.answer = {"excluded": False}
        with self.assertRaisesRegex(Invalid, r"^unconfirmed: wardbook's entry for C:\\Trusted is no longer in Defender's "
                                    "exclusion list, but that alone does not show that Defender scans the folder again: "
                                    r"Defender's own check \(MpCmdRun -CheckExclusion\) says now that the folder is not "
                                    "excluded, yet while the entry was still listed, before wardbook removed it, the same "
                                    "check gave that the folder is not excluded, and a tool that did not see the entry "
                                    r"cannot show that it is gone\. rollback_configured is not recorded; the answer from "
                                    "before the removal is on record and cannot be asked again, so this plan stays "
                                    "unconfirmed") as caught:
            self.run_plan(path, "control-rollback")
        self.assertIsInstance(caught.exception, control.OwnSteps)
        self.assertEqual(["rollback_intent", "rollback_written", "rollback_unconfirmed"], self.actions()[-3:])
        self.assertEqual(([ADD, REMOVE], False), (self.defender.scripts, FOLDER in self.defender.entries))  # it WAS removed
        self.assertEqual({"excluded": False}, self.last("rollback_written")["effective_before"])
        record = self.last("rollback_unconfirmed")
        self.assertEqual((ABSENT, {"excluded": False}, {"excluded": False}),
                         (record["observed"], record["effective_before"], record["effective"]))
        # A later run removes nothing, so it sees no change either: the recorded answer stands.
        self.defender.answer = None
        with self.assertRaisesRegex(Invalid, "^unconfirmed: .*the same check gave that the folder is not excluded"):
            self.run_plan(path, "control-rollback")
        self.assertNotIn("rollback_configured", self.actions())
        self.assertEqual(([ADD, REMOVE], 1), (self.defender.scripts, self.actions().count("rollback_unconfirmed")))

    def test_a_tool_that_gives_no_answer_before_the_removal_is_unconfirmed_until_a_later_run_hears_not_excluded(self):
        path = self.plan()
        self.run_plan(path)
        silent = {"excluded": "unknown", "reason": "MpCmdRun -CheckExclusion exited with code 1 but printed nothing"}
        self.defender.answer = silent
        self.defender.after_write = lambda: setattr(self.defender, "answer", None)  # afterwards it answers "not excluded"
        # The run that removed the entry does not take the one answer: it saw no change.
        with self.assertRaisesRegex(Invalid, r"^unconfirmed: .*the same check gave no answer \(MpCmdRun -CheckExclusion "
                                    r"exited with code 1 but printed nothing\), so this run saw no change from \"excluded\" "
                                    r"to \"not excluded\"\. rollback_configured is not recorded; run control-rollback with "
                                    "this plan again: it removes nothing, asks the check once more, and records the "
                                    "rollback, with a warning that the answer before the removal was unknown, when the "
                                    r"check says \"not excluded\" again\. To check by hand") as caught:
            self.run_plan(path, "control-rollback")
        self.assertNotIn("stays unconfirmed", str(caught.exception))  # that is said only where the tool denied the entry
        self.assertEqual(("rollback_unconfirmed", [ADD, REMOVE]), (self.actions()[-1], self.defender.scripts))
        self.assertEqual((silent, {"excluded": False}), (self.last("rollback_unconfirmed")["effective_before"],
                                                         self.last("rollback_unconfirmed")["effective"]))
        # A later run that hears "excluded" or nothing stays unconfirmed.
        self.defender.after_write = None
        for answer in ({"excluded": True}, silent):
            self.defender.answer = answer
            with self.assertRaisesRegex(Invalid, "^unconfirmed: "):
                self.run_plan(path, "control-rollback")
        self.assertNotIn("rollback_configured", self.actions())
        # The way out: a later run of the same rollback hears "not excluded", in words. Recorded, with the warning.
        self.defender.answer = None
        result = self.run_plan(path, "control-rollback")
        unknown_before = ("Defender's own check gave no answer (MpCmdRun -CheckExclusion exited with code 1 but printed "
                          "nothing) before wardbook removed the entry, so this rollback rests on the answer \"not excluded\" "
                          "that the check gave afterwards, in a later run, and not on a change seen from \"excluded\" to "
                          "\"not excluded\"")
        self.assertEqual(("rollback_configured", True, {"excluded": False}, [unknown_before, INSIDE_WARNING]),
                         (result["status"], result["removed"], result["effective"], result["warnings"]))
        record = self.last("rollback_configured")
        self.assertEqual((silent, {"excluded": False}, [unknown_before, INSIDE_WARNING]),
                         (record["effective_before"], record["effective"], record["warnings"]))
        self.assertEqual([ADD, REMOVE], self.defender.scripts)  # nothing was removed twice

    def test_a_plan_stuck_in_an_unconfirmed_rollback_no_longer_owns_the_entry(self):
        first = self.plan("first.json")
        self.run_plan(first)
        self.defender.answer = {"excluded": False}  # "not excluded" while the entry is listed: this rollback stays unconfirmed
        with self.assertRaisesRegex(Invalid, "^unconfirmed: .*so this plan stays unconfirmed"):
            self.run_plan(first, "control-rollback")
        self.assertEqual((["rollback_written", "rollback_unconfirmed"], False),
                         (self.actions()[-2:], FOLDER in self.defender.entries))
        self.defender.answer = None
        self.defender.entries.append(FOLDER)  # added by hand afterwards
        second = self.plan("second.json")  # the entry is there: confirm-only
        self.run_plan(second)
        record = self.last("apply_confirmed")
        self.assertEqual((False, None), (record["added_by_wardbook"], record["added_by"]))

    def test_a_removal_that_returned_closes_the_writer_and_an_intent_does_not(self):
        def row(record, action):
            return {"source": "control-helper", "record": record, "action": action,
                    "fields": {"item": win.TRUSTED_FOLDER, "operation": {"ExclusionPath": FOLDER}}}
        written = [row("one", "apply_written"), row("two", "apply_written")]
        self.assertEqual([(0, "one"), (1, "two")], control.open_writers(written, FOLDER))
        self.assertEqual([(0, "one"), (1, "two")], control.open_writers(written + [row("one", "rollback_intent")], FOLDER))
        for closing in ("rollback_written", "rollback_configured"):
            with self.subTest(closing=closing):
                self.assertEqual([(1, "two")], control.open_writers(written + [row("one", closing)], FOLDER))
        # Only a removal recorded after the write closes it.
        self.assertEqual([(1, "one")], control.open_writers([row("one", "rollback_written"), row("one", "apply_written")],
                                                            FOLDER))

    def test_an_entry_that_was_already_gone_is_rolled_back_only_when_defender_says_not_excluded(self):
        path = self.plan()
        self.run_plan(path)
        self.defender.entries.remove(FOLDER)  # someone else removed it: wardbook removes nothing and sees no change
        for answer, words in (({"excluded": True}, "says that the folder IS still excluded"),
                              ({"excluded": "unknown", "reason": "MpCmdRun -CheckExclusion exited with code 1 but did not "
                                "print the words Microsoft documents for that code: Access is denied."},
                               r"gives no answer \(MpCmdRun -CheckExclusion exited with code 1")):
            with self.subTest(answer=answer["excluded"]):
                self.defender.answer = answer
                with self.assertRaisesRegex(Invalid, "^unconfirmed: .*" + words):
                    self.run_plan(path, "control-rollback")
                self.assertEqual((None, answer), (self.last("rollback_unconfirmed")["effective_before"],
                                                  self.last("rollback_unconfirmed")["effective"]))
        self.assertNotIn("rollback_configured", self.actions())
        self.assertNotIn("rollback_written", self.actions())
        self.defender.answer = None  # the one answer "not excluded", with its words, is taken: there is no removal to see
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", False, {"excluded": False}),
                         (result["status"], result["removed"], result["effective"]))
        self.assertIsNone(self.last("rollback_configured")["effective_before"])
        self.assertEqual([ADD], self.defender.scripts)

    def test_an_entry_defender_stores_in_another_spelling_is_never_reported_as_applied_or_as_gone(self):
        path = self.plan()
        self.defender.respell = "\\\\?\\C:\\Trusted"
        with self.assertRaisesRegex(Invalid, r"^configured readback differs: .*it lists the folder in another spelling "
                                    r"\(\\\\\?\\C:\\Trusted \(the same folder in another spelling\)\).*remove it by hand"):
            self.run_plan(path)
        self.assertEqual(["apply_intent", "apply_written", "apply_readback_mismatch"], self.actions())
        self.assertEqual([{"entry": "\\\\?\\C:\\Trusted", "kind": win.SPELLING}], self.last("apply_readback_mismatch")["others"])
        # The folder is still excluded. The rollback must not say "rolled back" or "the entry is gone".
        with self.assertRaisesRegex(Invalid, "^rollback not complete, nothing was removed: Defender lists this folder in "
                                    "another spelling .*the folder is still excluded.*" + re.escape(STEPS) + "$"):
            self.run_plan(path, "control-rollback")
        self.assertEqual("rollback_readback_mismatch", self.actions()[-1])
        self.assertNotIn("rollback_configured", self.actions())
        self.assertEqual(([ADD], True), (self.defender.scripts, "\\\\?\\C:\\Trusted" in self.defender.entries))
        self.defender.entries.remove("\\\\?\\C:\\Trusted")  # the owner removes it by hand, as the message says
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", False), (result["status"], result["removed"]))

    def test_a_rollback_stays_unconfirmed_while_another_entry_still_excludes_the_folder(self):
        path = self.plan()
        self.run_plan(path)
        self.defender.entries[:0] = ["C:\\", "C:\\Trusted\\*"]  # someone excludes the whole drive, and a wildcard
        with self.assertRaisesRegex(Invalid, r"^unconfirmed: wardbook's entry for C:\\Trusted is no longer in Defender's "
                                    r"exclusion list, but Defender's own check \(MpCmdRun -CheckExclusion\) says that the "
                                    r"folder IS still excluded\. Defender's list also holds C:\\ \(a parent folder\); "
                                    r"C:\\Trusted\\\* \(not interpreted by wardbook\), which wardbook did not add and does "
                                    "not change; while it is there, the folder is not scanned: remove it yourself") as caught:
            self.run_plan(path, "control-rollback")
        self.assertIsInstance(caught.exception, control.OwnSteps)
        self.assertNotIn("may still be excluded", str(caught.exception))  # Defender's own check says that it IS
        self.assertEqual(["rollback_intent", "rollback_written", "rollback_unconfirmed"], self.actions()[-3:])
        record = self.last("rollback_unconfirmed")
        self.assertEqual(([{"entry": "C:\\", "kind": win.PARENT}, {"entry": "C:\\Trusted\\sub", "kind": win.CHILD},
                           {"entry": "C:\\Trusted\\*", "kind": win.PATTERN}], {"excluded": True}, {"excluded": True}),
                         (record["others"], record["effective"], record["effective_before"]))
        self.assertEqual((["C:\\", "C:\\Trusted\\*", "D:\\other", "C:\\Trusted\\sub"], [ADD, REMOVE]),
                         (self.defender.entries, self.defender.scripts))  # only wardbook's entry was removed
        self.assertNotIn("rollback_configured", self.actions())
        # The owner removes the drive-wide entry: the same plan then records the rollback, and removes nothing again.
        self.defender.entries.remove("C:\\")
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", True, {"excluded": False}),
                         (result["status"], result["removed"], result["effective"]))
        self.assertEqual([INSIDE_WARNING, "Defender's list also holds C:\\Trusted\\* (not interpreted by wardbook), which "
                          "wardbook did not add and does not change; Defender's own check (MpCmdRun -CheckExclusion) says "
                          "that the folder is not excluded"], result["warnings"])
        self.assertEqual([ADD, REMOVE], self.defender.scripts)
        self.assertTrue(self.observe_phase(path, "rollback")["matches"])

    def test_a_rolled_back_folder_is_observed_as_such_only_while_defender_says_not_excluded(self):
        path = self.plan()
        self.run_plan(path)
        self.run_plan(path, "control-rollback")
        self.defender.entries.insert(0, "C:\\")  # afterwards someone excludes the whole drive: the list explains it,
        seen = self.observe_phase(path, "rollback")  # and the folder is excluded all the same
        self.assertEqual((False, False, {"excluded": True}, ABSENT),
                         (seen["matches"], seen["confirmed"], seen["effective"], seen["readback"]))
        self.assertEqual({"entry": "C:\\", "kind": win.PARENT}, seen["others"][0])

    def test_an_observation_does_not_match_when_defenders_check_contradicts_the_list(self):
        path = self.plan()
        self.run_plan(path)
        self.defender.answer = {"excluded": False}
        seen = self.observe_phase(path, "apply")
        self.assertEqual((False, False, PRESENT), (seen["matches"], seen["confirmed"], seen["readback"]))
        self.defender.answer = None
        self.run_plan(path, "control-rollback")
        self.defender.answer = {"excluded": True}
        self.assertFalse(self.observe_phase(path, "rollback")["matches"])
        self.defender.answer = {"excluded": "unknown", "reason": "no tool"}
        self.assertFalse(self.observe_phase(path, "rollback")["matches"])
        self.defender.answer = None
        self.assertTrue(self.observe_phase(path, "rollback")["matches"])

    def test_a_write_that_windows_discards_is_a_readback_mismatch_and_rollback_removes_nothing(self):
        path = self.plan()
        self.defender.discard = True  # for example tamper-protected exclusions
        with self.assertRaisesRegex(Invalid, "^configured readback differs: Add-MpPreference returned without error"):
            self.run_plan(path)
        self.assertEqual(["apply_intent", "apply_written", "apply_readback_mismatch"], self.actions())
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", False), (result["status"], result["removed"]))
        self.assertIn("the entry wardbook added was no longer listed", result["warnings"][0])
        self.assertEqual([ADD], self.defender.scripts)

    # -- what others do to the list ----------------------------------------------------------------------------------

    def test_rollback_after_someone_else_removed_the_entry_removes_nothing(self):
        path = self.plan()
        self.run_plan(path)
        self.defender.entries.remove(FOLDER)
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", False, ABSENT), (result["status"], result["removed"], result["readback"]))
        self.assertIn("wardbook removed nothing", result["warnings"][0])
        self.assertEqual(([ADD], ["D:\\other", "C:\\Trusted\\sub"]), (self.defender.scripts, self.defender.entries))
        self.assertIs(False, self.events()[-1]["fields"]["removed"])
        self.assertNotIn("rollback_written", self.actions())

    def test_rollback_leaves_every_entry_others_added_between_apply_and_rollback(self):
        path = self.plan()
        self.run_plan(path)
        others = ["C:\\Trusted\\deeper", "C:\\Trusted2", "E:\\games"]
        self.defender.entries[1:1] = others[:1]
        self.defender.entries.extend(others[1:])
        result = self.run_plan(path, "control-rollback")
        # Left in place, and the two that leave a part of the folder unscanned are named.
        self.assertEqual((True, ["a part of the folder is still excluded from scanning: Defender's list holds "
                                 "C:\\Trusted\\deeper (inside the folder); C:\\Trusted\\sub (inside the folder), which "
                                 "wardbook did not add and does not change"]), (result["removed"], result["warnings"]))
        self.assertEqual(["D:\\other", "C:\\Trusted\\deeper", "C:\\Trusted\\sub", "C:\\Trusted2", "E:\\games"],
                         self.defender.entries)
        self.assertEqual([ADD, REMOVE], self.defender.scripts)

    def test_an_entry_someone_else_added_before_the_apply_is_never_claimed(self):
        path = self.plan()
        self.defender.entries.append(FOLDER)  # between the plan and the apply
        with self.assertRaisesRegex(Invalid, "^pre-state changed; automatic overwrite refused: .*did not add it"):
            self.run_plan(path)
        self.assertEqual(([], [], []), (self.defender.scripts, self.points, self.actions()))
        with self.assertRaisesRegex(Invalid, "^no local privileged apply intent exists for this rollback"):
            self.run_plan(path, "control-rollback")
        self.assertIn(FOLDER, self.defender.entries)

    def test_an_entry_that_appears_during_restore_point_preparation_stops_the_apply(self):
        path = self.plan()
        real = control.recovery_point

        def slow(*args, **kwargs):
            self.defender.entries.append(FOLDER)
            return real(*args, **kwargs)
        with patch.object(control, "recovery_point", slow), \
                self.assertRaisesRegex(Invalid, "^control changed during restore-point preparation$"):
            self.run_plan(path)
        self.assertEqual((["apply_intent"], []), (self.actions(), self.defender.scripts))
        # The intent alone does not prove wardbook added the entry: rollback removes nothing and says why.
        with self.assertRaisesRegex(Invalid, "^rollback refused, nothing was removed: .*holds no apply_written entry.*"
                                    + re.escape(STEPS) + "$"):
            self.run_plan(path, "control-rollback")
        self.assertEqual((["apply_intent"], [], True), (self.actions(), self.defender.scripts, FOLDER in self.defender.entries))

    def test_a_rollback_of_an_older_plan_is_refused_while_a_newer_plan_owns_the_entry(self):
        first = self.plan("first.json")
        self.run_plan(first)
        self.defender.entries.remove(FOLDER)  # removed by hand
        second = self.plan("second.json")  # absent again: a normal plan, whose apply writes
        self.run_plan(second)
        newer = parse(second.read_bytes())["transaction"]
        with self.assertRaisesRegex(Invalid, "^rollback refused, nothing was removed: wardbook transaction " + newer
                                    + " added this folder's exclusion again after this plan did and has not been rolled "
                                    "back") as caught:
            self.run_plan(first, "control-rollback")
        self.assertIsInstance(caught.exception, control.OwnSteps)
        self.assertEqual(([ADD, ADD], True, 0), (self.defender.scripts, FOLDER in self.defender.entries,
                                                 self.actions().count("rollback_intent")))
        self.assertTrue(self.run_plan(second, "control-rollback")["removed"])  # the newer plan removes its own entry
        result = self.run_plan(first, "control-rollback")  # and the older one then completes without removing anything
        self.assertEqual(("rollback_configured", False), (result["status"], result["removed"]))
        self.assertEqual([ADD, ADD, REMOVE], self.defender.scripts)

    def test_a_confirm_only_plan_records_the_wardbook_transaction_that_added_the_entry(self):
        first = self.plan("first.json")
        self.run_plan(first)
        second = self.plan("second.json")  # the entry is there: confirm-only
        self.run_plan(second)
        record = self.last("apply_confirmed")
        self.assertEqual((True, parse(first.read_bytes())["transaction"]), (record["added_by_wardbook"], record["added_by"]))
        self.assertEqual("already configured", self.run_plan(second, "control-rollback")["status"])
        self.assertIn(FOLDER, self.defender.entries)
        self.assertTrue(self.run_plan(first, "control-rollback")["removed"])  # the writer's own rollback still works
        self.assertEqual([ADD, REMOVE], self.defender.scripts)

    # -- failures around the write -----------------------------------------------------------------------------------

    def test_a_failed_write_is_journaled_and_proves_nothing(self):
        path = self.plan()
        self.defender.fail = Invalid("Windows provider rejected the operation or its state could not be read: denied")
        with self.assertRaisesRegex(Invalid, "provider rejected"):
            self.run_plan(path)
        self.assertEqual(["apply_intent", "apply_write_error"], self.actions())
        self.defender.fail = subprocess.TimeoutExpired("powershell", 180)  # it may or may not have taken effect
        with self.assertRaises(subprocess.TimeoutExpired):
            self.run_plan(path)
        self.assertEqual(["apply_intent", "apply_write_error", "apply_write_error"], self.actions())
        self.assertEqual(["apply", "apply"], self.points)
        self.assertEqual([[], [{"sequence": 1, "description": "Wardbook-apply-" + parse(path.read_bytes())["transaction"],
                                "created": "2026-11-29T10:00:00Z", "obtained": "created"}]], self.recorded)
        result = self.run_plan(path, "control-rollback")  # absent: nothing to remove, and the ledger says why
        self.assertEqual(("rollback_configured", False), (result["status"], result["removed"]))
        self.assertIn("wardbook's write never completed", result["warnings"][0])
        self.assertEqual([ADD, ADD], self.defender.scripts)

    def test_a_ledger_that_is_briefly_in_use_after_the_write_is_tried_again(self):
        path = self.plan()
        busy = PermissionError(13, "The process cannot access the file because it is being used by another process")
        busy.winerror = 32
        self.fail_ledger("apply_written", busy, times=2)
        self.assertEqual("apply_configured", self.run_plan(path)["status"])
        self.assertEqual((["apply_intent", "apply_written", "apply_configured"], [ADD]), (self.actions(), self.defender.scripts))

    def test_a_ledger_failure_after_the_write_says_that_the_exclusion_was_added_and_how_to_remove_it(self):
        path = self.plan()
        patcher = self.fail_ledger("apply_written", OSError("disk full"))
        with self.assertRaisesRegex(Invalid, r"^the exclusion WAS added: Add-MpPreference -ExclusionPath C:\\Trusted "
                                    r"returned without error, but the control ledger could not record apply_written "
                                    r"\(OSError: disk full\)\. .*Remove the entry by hand now: .*3\. Remove-MpPreference "
                                    r"-ExclusionPath 'C:\\Trusted'") as caught:
            self.run_plan(path)
        self.assertIsInstance(caught.exception, control.OwnSteps)
        patcher.stop()
        self.assertEqual((["apply_intent"], [ADD], True), (self.actions(), self.defender.scripts, FOLDER in self.defender.entries))
        # Without the record nothing claims the entry: neither a retry nor the rollback touches it.
        with self.assertRaisesRegex(Invalid, "^pre-state changed; automatic overwrite refused"):
            self.run_plan(path)
        with self.assertRaisesRegex(Invalid, "^rollback refused, nothing was removed: .*holds no apply_written entry"):
            self.run_plan(path, "control-rollback")
        self.assertEqual([ADD], self.defender.scripts)

    def test_a_failed_rollback_write_points_to_the_manual_steps(self):
        path = self.plan()
        self.run_plan(path)
        self.defender.fail = Invalid("Windows provider rejected the operation or its state could not be read: denied")
        with self.assertRaisesRegex(Invalid, "^the provider rejected the rollback write .*" + re.escape(STEPS) + "$"):
            self.run_plan(path, "control-rollback")
        self.assertEqual("rollback_write_error", self.actions()[-1])
        self.assertIn(FOLDER, self.defender.entries)
        self.assertTrue(self.run_plan(path, "control-rollback")["removed"])  # the same command again completes it
        self.assertEqual(1, self.actions().count("rollback_intent"))

    def test_a_rollback_whose_readback_throws_is_recorded_as_wardbooks_removal_on_the_retry(self):
        path = self.plan()
        self.run_plan(path)
        gone = Invalid("Windows provider rejected the operation or its state could not be read: service stopped")
        self.defender.after_write = lambda: setattr(self.defender, "read_error", gone)
        with self.assertRaisesRegex(Invalid, "service stopped"):
            self.run_plan(path, "control-rollback")
        self.assertEqual(["rollback_intent", "rollback_written"], self.actions()[-2:])  # the removal is on record
        self.defender.after_write = self.defender.read_error = None
        result = self.run_plan(path, "control-rollback")
        self.assertEqual(("rollback_configured", True, [INSIDE_WARNING]),
                         (result["status"], result["removed"], result["warnings"]))
        self.assertIs(True, self.last("rollback_configured")["removed"])
        # The answer Defender gave before the removal was recorded with the removal, so the retry can use it.
        self.assertEqual({"excluded": True}, self.last("rollback_configured")["effective_before"])
        self.assertEqual([ADD, REMOVE], self.defender.scripts)  # nothing is removed twice

    def test_a_ledger_that_is_briefly_in_use_after_the_removal_is_tried_again(self):
        path = self.plan()
        self.run_plan(path)
        busy = PermissionError(13, "The process cannot access the file because it is being used by another process")
        busy.winerror = 32
        self.fail_ledger("rollback_written", busy, times=2)
        self.assertEqual("rollback_configured", self.run_plan(path, "control-rollback")["status"])
        self.assertEqual((["rollback_intent", "rollback_written", "rollback_configured"], [ADD, REMOVE]),
                         (self.actions()[-3:], self.defender.scripts))

    def test_a_ledger_failure_after_the_removal_says_that_the_entry_was_removed_and_what_to_do(self):
        path = self.plan()
        self.run_plan(path)
        patcher = self.fail_ledger("rollback_written", OSError("disk full"))
        with self.assertRaisesRegex(Invalid, r"^the exclusion entry WAS removed: Remove-MpPreference -ExclusionPath "
                                    r"C:\\Trusted returned without error, but the control ledger could not record "
                                    r"rollback_written \(OSError: disk full\)\. Nothing has to be undone or removed by "
                                    r"hand\. When the ledger can be written again, run control-rollback with this plan "
                                    "again: it finds the entry gone, removes nothing and records the rollback") as caught:
            self.run_plan(path, "control-rollback")
        self.assertIsInstance(caught.exception, control.OwnSteps)
        patcher.stop()
        self.assertEqual(("rollback_intent", [ADD, REMOVE], False),
                         (self.actions()[-1], self.defender.scripts, FOLDER in self.defender.entries))
        result = self.run_plan(path, "control-rollback")  # as the message says: nothing is removed twice
        self.assertEqual(("rollback_configured", False, [ADD, REMOVE]),
                         (result["status"], result["removed"], self.defender.scripts))
        self.assertIn("wardbook removed nothing", result["warnings"][0])

    def test_an_entry_that_survives_the_removal_is_a_readback_mismatch(self):
        path = self.plan()
        self.run_plan(path)
        self.defender.after_write = lambda: self.defender.entries.append("c:\\TRUSTED")  # put back at once by someone
        with self.assertRaisesRegex(Invalid, "^Defender still lists the folder after Remove-MpPreference"):
            self.run_plan(path, "control-rollback")
        self.assertEqual("rollback_readback_mismatch", self.actions()[-1])

    # -- the shared gates --------------------------------------------------------------------------------------------

    def test_policy_and_device_management_stop_apply_and_send_rollback_to_the_manual_steps(self):
        path = self.plan()
        owners = (("gp", {win.EXCLUSION_MERGE: 1}, "managed by policy: owned by Group Policy"),
                  ("features", {"TPExclusions": 1}, "exclusions are tamper protected"),
                  ("mdm", {"ExcludedPaths": "C:\\x"}, "owned by device management \\(Policy Manager value ExcludedPaths\\)"))
        for attribute, value, words in owners:
            with self.subTest(owner=attribute):
                setattr(self.defender, attribute, value)
                with self.assertRaisesRegex(Invalid, words):
                    self.run_plan(path)
                setattr(self.defender, attribute, {})
        self.assertEqual(([], []), (self.defender.scripts, self.actions()))
        self.run_plan(path)
        for attribute, value, words in owners:
            with self.subTest(owner=attribute, phase="rollback"):
                setattr(self.defender, attribute, value)
                with self.assertRaisesRegex(Invalid, r"^the current setting is externally owned or unreadable \(.*" + words
                                            + r".*\), " + re.escape(MANUAL) + "$"):
                    self.run_plan(path, "control-rollback")
                setattr(self.defender, attribute, {})
        self.assertEqual([ADD], self.defender.scripts)
        self.assertNotIn("rollback_intent", self.actions())

    def test_restricted_powershell_refuses_before_anything_is_read(self):
        path = self.plan()
        reads = self.defender.reads
        with patch.object(win, "powershell_language", lambda: {"mode": "ConstrainedLanguage", "reason": None}):
            with self.assertRaisesRegex(Invalid, "^Windows PowerShell runs in ConstrainedLanguage mode, not FullLanguage: "
                                        ".*nothing was read or changed"):
                self.run_plan(path)
            with self.assertRaisesRegex(Invalid, "ConstrainedLanguage.*automatic rollback is refused.*"
                                        "rollback_operation describes the manual steps$"):
                self.run_plan(path, "control-rollback")
        self.assertEqual((reads, [], False), (self.defender.reads, self.defender.scripts, self.root.exists()))

    def test_apply_needs_an_administrator(self):
        path = self.plan()
        self.admin.windll.shell32.IsUserAnAdmin.return_value = 0
        with self.assertRaisesRegex(Invalid, "explicitly elevated administrator console"):
            self.run_plan(path)
        self.assertEqual([], self.defender.scripts)

    def test_the_plan_is_bound_to_the_configured_folder_and_to_the_provider(self):
        path = self.plan()
        with self.assertRaisesRegex(Invalid, r"plan's folder differs from the signed configuration's \[defender\] trusted_folder"):
            self.run_plan(path, cfg=self.config(folder="D:\\Elsewhere"))
        self.observe.side_effect = lambda item: {**PROVIDER, "tamper": False}
        with self.assertRaisesRegex(Invalid, "^provider state changed since review$"):
            self.run_plan(path)
        self.observe.side_effect = lambda item: {**PROVIDER, "real_time": False}
        with self.assertRaisesRegex(Invalid, "Defender must be active with real-time protection"):
            self.plan("off.json")
        self.assertEqual(([], []), (self.defender.scripts, self.actions()))
        self.observe.side_effect = lambda item: dict(PROVIDER)
        self.run_plan(path)
        self.assertEqual("rollback_configured",  # rollback trusts the signed plan: no configuration is needed
                         self.run_plan(path, "control-rollback", cfg=self.config(folder="D:\\Elsewhere"))["status"])

    def test_export_keeps_the_ledger_proof_in_the_ledger(self):
        self.assertIn("apply_unconfirmed", control.RECEIPT_ACTIONS)
        for internal in ("apply_written", "rollback_written", "rollback_unconfirmed"):
            self.assertNotIn(internal, control.RECEIPT_ACTIONS)


class IsolatedPython(unittest.TestCase):
    """An elevated run of a command that changes Windows must be an isolated Python (-I) that is the program it says
    it is, or the python.exe of a virtual environment, and that runs from folders only administrators can change.
    What Python says about itself and the access check are stand-ins: no test depends on where this Python is."""
    COMMANDS = (["control-apply", "plan.json", "--approve", "0" * 64, "--signers", "s", "--config", "c"],
                ["control-rollback", "plan.json", "--approve", "0" * 64, "--signers", "s"],
                ["control-plan", ITEM, "out.json", "--signers", "s", "--config", "c"],
                ["control-observe", "plan.json", "--approve", "0" * 64, "--signers", "s", "--phase", "apply"])
    HOME = "C:\\Program Files\\Python313"
    PLAIN = (HOME + "\\python.exe", HOME + "\\python.exe", HOME, HOME)  # the installation itself, started by its path

    def setUp(self):
        self.checked = []  # the folders the access check was asked about, in order
        self.unprotected = {}  # folder: what the access check raises for it

    def protected(self, path, tree=False):
        self.checked.append(str(path))
        if str(path) in self.unprotected:
            raise self.unprotected[str(path)]

    def run_as(self, argv, admin, isolated, python=PLAIN):
        import ctypes
        with patch.object(ctypes.windll.shell32, "IsUserAnAdmin", return_value=int(admin)), \
                patch.object(cli, "isolated", lambda: isolated), patch.object(sys, "stderr", io.StringIO()) as err, \
                patch.object(sys, "stdout", io.TextIOWrapper(io.BytesIO())), \
                patch.object(cli, "interpreter", lambda: python), patch.object(cli.control, "protected", self.protected), \
                patch.object(cli.control, "check_signers", side_effect=Invalid("reached the signers check")):
            return cli.main(argv), err.getvalue()

    def environment(self, config=True):
        """A virtual environment as the installer lays it out, in a temporary folder: (what Python says, its folder)."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        venv = os.path.join(os.path.realpath(temp.name), "Wardbook", "venv")
        os.makedirs(os.path.join(venv, "Scripts"))
        if config:
            Path(venv, "pyvenv.cfg").write_text("home = " + self.HOME + "\n", encoding="utf-8")
        return (os.path.join(venv, "Scripts", "python.exe"), self.HOME + "\\python.exe", venv, self.HOME), venv

    @unittest.skipUnless(WINDOWS, "the administrator check is a Windows call")
    def test_elevated_control_commands_refuse_a_python_that_is_not_isolated(self):
        for argv in self.COMMANDS:
            with self.subTest(command=argv[0]):
                self.checked.clear()
                code, err = self.run_as(argv, admin=True, isolated=False)
                self.assertEqual(1, code)
                self.assertRegex(err, "^wardbook: " + argv[0] + " is running with administrator rights, but Python was "
                                 "not started in isolated mode; start it as: python -I -B -m wardbook " + argv[0])
                self.assertEqual([], self.checked)  # refused before anything is asked
                self.assertEqual("wardbook: reached the signers check\n", self.run_as(argv, admin=True, isolated=True)[1])
                # An unelevated run (a plan, a test) is not refused for it.
                self.assertEqual("wardbook: reached the signers check\n", self.run_as(argv, admin=False, isolated=False)[1])

    @unittest.skipUnless(WINDOWS, "the administrator check is a Windows call")
    def test_the_launcher_variable_is_not_looked_for_because_python_removes_it(self):
        # Python deletes __PYVENV_LAUNCHER__ from its environment at start (seen on 3.14), so a check of os.environ does
        # not fire in a real run. What the variable leaves behind is checked instead; the variable itself decides nothing.
        self.assertFalse(hasattr(cli, "LAUNCHER_VARIABLE"))
        with patch.dict(os.environ, {"__PYVENV_LAUNCHER__": "X:\\planted\\python.exe"}):
            for argv in self.COMMANDS:
                with self.subTest(command=argv[0]):
                    self.assertEqual("wardbook: reached the signers check\n", self.run_as(argv, admin=True, isolated=True)[1])

    @unittest.skipUnless(WINDOWS, "the administrator check is a Windows call")
    def test_elevated_commands_refuse_a_python_that_says_it_is_another_program(self):
        # What __PYVENV_LAUNCHER__ does to a python.exe started without an environment: sys.executable names a program
        # in another folder, while the installation (prefix and base prefix) stays the real one.
        planted = ("X:\\planted\\Scripts\\python.exe", self.HOME + "\\python.exe", self.HOME, self.HOME)
        words = (" is running with administrator rights, but this Python says that it is another program "
                 "(X:\\planted\\Scripts\\python.exe) than the one that runs (C:\\Program Files\\Python313\\python.exe), and "
                 "it is not the python.exe of a virtual environment. The environment variable __PYVENV_LAUNCHER__ does "
                 "that, also in isolated mode: it names another folder as Python's own. Nothing was read or changed. "
                 "Open a new elevated console and start the installed python.exe by its full path\n")
        for argv in self.COMMANDS:
            with self.subTest(command=argv[0]):
                self.assertEqual((1, "wardbook: " + argv[0] + words), self.run_as(argv, True, True, planted))
                self.assertEqual([], self.checked)  # refused before anything is asked
                # Not isolated as well: the first refusal is the one about -I. Not elevated: not refused for it.
                self.assertIn("not started in isolated mode", self.run_as(argv, True, False, planted)[1])
                self.assertEqual("wardbook: reached the signers check\n", self.run_as(argv, False, True, planted)[1])
        argv = self.COMMANDS[0]
        named, venv = self.environment()
        outside = (venv + "\\python.exe", named[1], venv, self.HOME)  # not in the environment's Scripts folder
        same_home = (named[0], named[1], self.HOME, self.HOME)  # an environment's program, the installation's folders
        bare, _ = self.environment(config=False)  # the layout without pyvenv.cfg
        for python in (outside, same_home, bare):
            with self.subTest(python=python[0][-24:]):
                self.assertIn("and it is not the python.exe of a virtual environment", self.run_as(argv, True, True, python)[1])
        # A name from the environment is cleaned before it is shown.
        code, err = self.run_as(argv, True, True, ("X:\\a\x1b[2J\u202e\\python.exe", *self.PLAIN[1:]))
        self.assertTrue(err.rstrip("\n").isprintable() and "another program (X:\\a" in err, err)
        for missing in ((None, *self.PLAIN[1:]), (self.PLAIN[0], None, self.HOME, self.HOME), (*self.PLAIN[:2], "", self.HOME)):
            with self.subTest(missing=missing):
                self.assertIn("this Python does not say which program it is and where its installation is",
                              self.run_as(argv, True, True, missing)[1])
        self.assertEqual([], self.checked)

    @unittest.skipUnless(WINDOWS, "the administrator check is a Windows call")
    def test_the_virtual_environment_the_installer_creates_is_not_refused(self):
        named, venv = self.environment()
        for argv in self.COMMANDS:
            with self.subTest(command=argv[0]):
                self.checked.clear()
                self.assertEqual("wardbook: reached the signers check\n", self.run_as(argv, True, True, named)[1])
                # Asked about, in order: the folder of its program, its own folder, the installation behind it.
                self.assertEqual([venv + "\\Scripts", venv, self.HOME], self.checked)
        self.checked.clear()
        self.run_as(self.COMMANDS[0], True, True)  # the installation itself: one folder, asked about once
        self.assertEqual([self.HOME], self.checked)
        self.checked.clear()
        self.run_as(self.COMMANDS[0], False, True, named)  # an unelevated run is not checked
        self.assertEqual([], self.checked)

    @unittest.skipUnless(WINDOWS, "the administrator check is a Windows call")
    def test_elevated_commands_refuse_a_python_in_a_folder_others_can_change(self):
        named, venv = self.environment()
        thrown = Invalid(THROWN + "untrusted access to control input or ledger")
        for place in (venv + "\\Scripts", venv, self.HOME):
            with self.subTest(place=place[-12:]):
                self.unprotected = {place: thrown}
                for argv in self.COMMANDS:
                    code, err = self.run_as(argv, True, True, named)
                    self.assertEqual((1, "wardbook: " + argv[0] + " is running with administrator rights, but the Python it "
                                      "runs in is not protected from non-administrators: " + place + " (" + str(thrown)
                                      + "). A program without administrator rights could put code there that runs with "
                                      "administrator rights. Nothing was read or changed. Start the python.exe of the "
                                      "installed Wardbook (under Program Files) by its full path\n"), (code, err))
        self.unprotected = {self.HOME: Invalid(THROWN + "untrusted file owner")}
        self.assertIn("is not protected from non-administrators: C:\\Program Files\\Python313 (",
                      self.run_as(self.COMMANDS[0], True, True)[1])
        # A check that could not run is said as that, never as "not protected".
        for failure, words in ((Invalid(THROWN + "PowerShell timed out"), "PowerShell timed out); this says nothing about "
                                "whether the location is protected; make sure Windows PowerShell runs in Full Language Mode"),
                               (subprocess.TimeoutExpired("powershell.exe", 60), "TimeoutExpired: "),
                               (OSError(5, "denied"), "OSError: ")):
            with self.subTest(failure=type(failure).__name__):
                self.unprotected = {self.HOME: failure}
                code, err = self.run_as(self.COMMANDS[1], True, True)
                self.assertEqual(1, code)
                self.assertRegex(err, r"^wardbook: the protection check of the Python installation at C:\\Program Files"
                                 r"\\Python313 could not run \(")
                self.assertIn(words, err)
                self.assertNotIn("is not protected", err)
                self.assertIn("the signed plan's rollback_operation describes the manual steps", err)

    def test_this_process_reports_its_own_mode_and_layout(self):
        self.assertEqual(bool(sys.flags.isolated), cli.isolated())
        self.assertEqual((sys.executable, sys._base_executable, sys.prefix, sys.base_prefix), cli.interpreter())


if __name__ == "__main__":
    unittest.main()
