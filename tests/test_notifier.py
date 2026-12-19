"""The desktop notifier (wardbook.notifier, plan 6.3 with the owner's order decision): the shared access-list rules,
the ACL read, reparse points, the strict feed, the order and freshness, tiers, grouping, digest and quiet, "stopped
reporting", the tooltip, "Open panel", the message loop and the entry path. Fakes and temporary folders only: the
cycle shows through a recording tray, the desktop runs against fake user32, shell32, kernel32 and advapi32 objects,
and nothing is shown on this desktop or read from a real object of this PC."""
import ctypes
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

from wardbook import alerts, notices, notifier

NOW = datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)
USERS = "S-1-5-32-545"
OWN = "S-1-5-21-1-2-3-1001"
ROOT = Path(__file__).resolve().parents[1]


def entry(kind=0, sid=notifier.ADMINS, bits=notifier.WRITE_MASK, inherit_only=False):
    return (kind, sid, bits, inherit_only)


def stamp(when):
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def feed_doc(seq=1, alerts_status="collected", open=(), counts=None, quiet_until=None, repeat=60, written=NOW):
    counts = counts or {"open": len(open), "critical": 0, "high": 0, "acknowledged": 0, "not_listed": 0}
    return {"type": "wardbook-notice-v1", "seq": seq, "written": stamp(written), "heartbeat": stamp(written),
            "journal_tip": {"sequence": seq, "digest": "0" * 64},
            "quiet_until": stamp(quiet_until) if quiet_until else None,
            "critical_repeat_minutes": repeat, "alerts": alerts_status,
            "counts": counts if alerts_status == "collected" else None, "open": list(open)}


def entry_doc(n, tier, rule="defender-exclusion", happened="High. D:\\Lab\\tool.exe. Seen 1 time"):
    done, not_done, undo = notices.TEXTS[rule]
    return {"id": f"{n:032x}", "tier": tier, "rule": rule, "title": alerts.RULES[rule][0], "happened": happened,
            "done": done, "not_done": not_done, "undo": undo, "windows_notified": None}


TITLE = alerts.RULES["defender-exclusion"][0]


class Tray:
    """Records what the cycle shows."""

    def __init__(self):
        self.calls, self.code = [], None

    def notify(self, title, text, error=False):
        self.calls.append(("notify", title, text, error))

    def interrupt(self, title, text):
        self.calls.append(("interrupt", title, text))

    def tooltip(self, text):
        self.calls.append(("tooltip", text))

    def open(self, path):
        self.calls.append(("open", str(path)))
        return self.code

    def shown(self, kind):
        return [c for c in self.calls if c[0] == kind]

    def tip(self):
        return self.shown("tooltip")[-1][1]


# -- fake Win32 ------------------------------------------------------------------------------------------------------


class FakeUser32:
    def __init__(self, script=()):
        self.calls, self.script, self.quit, self.cls = [], list(script), None, None
        self.created, self.main, self.popup = [], None, None
        self.timer = None  # SetTimer's result; None: the timer id

    def LoadCursorW(self, instance, name):
        return 0x11

    def LoadIconW(self, instance, name):
        return 0x7FFF00001234  # 64-bit handles throughout

    def RegisterClassW(self, pointer):
        self.cls = pointer._obj
        return 0xC001

    def CreateWindowExW(self, ex, cls, title, style, x, y, w, h, parent, menu, instance, param):
        hwnd = 0x7FFF00000000 + 0x10 * (len(self.created) + 1)
        self.created.append((hwnd, ex, cls, title, parent, menu, instance))
        if self.main is None:
            self.main = hwnd
        elif ex == notifier.WS_EX_TOPMOST:
            self.popup = hwnd
        return hwnd

    def RegisterWindowMessageW(self, name):
        self.calls.append(("register", name))
        return 0xC0DE

    def SetTimer(self, hwnd, ident, ms, proc):
        self.calls.append(("timer", hwnd, ident, ms))
        return ident if self.timer is None else self.timer

    def ShowWindow(self, hwnd, how):
        self.calls.append(("show", hwnd, how))
        return 1

    def SetWindowTextW(self, hwnd, value):
        self.calls.append(("text", hwnd, value))
        return 1

    def DefWindowProcW(self, hwnd, message, wparam, lparam):
        self.calls.append(("default", message))
        return 0

    def PostQuitMessage(self, code):
        self.quit = code

    def GetMessageW(self, pointer, hwnd, low, high):
        if self.quit is not None or not self.script:
            return 0
        target, message, wparam, lparam = self.script.pop(0)
        msg = pointer._obj
        msg.hWnd = {"main": self.main, "popup": self.popup}[target]
        msg.message, msg.wParam, msg.lParam = message, wparam, lparam
        return 1

    def TranslateMessage(self, pointer):
        return 1

    def DispatchMessageW(self, pointer):
        msg = pointer._obj
        return self.cls.lpfnWndProc(msg.hWnd, msg.message, msg.wParam, msg.lParam)  # through the real thunk


class FakeShell32:
    def __init__(self, admin=0, results=(), code=42):
        self.admin, self.results, self.code = admin, list(results), code
        self.ops, self.executed = [], []
        self.refuse = set()  # operations that fail every time (Explorer gone)

    def IsUserAnAdmin(self):
        return self.admin

    def Shell_NotifyIconW(self, operation, pointer):
        d = pointer._obj
        self.ops.append((operation, d.uFlags, d.szTip, d.szInfoTitle, d.szInfo, d.dwInfoFlags, d.uCallbackMessage,
                         d.hWnd))
        if operation in self.refuse:
            return 0
        return self.results.pop(0) if self.results else 1

    def ShellExecuteW(self, hwnd, verb, path, params, folder, show):
        self.executed.append((verb, path, show))
        return self.code

    def balloons(self):
        return [(o[3], o[4], o[5]) for o in self.ops if o[0] == notifier.NIM_MODIFY and o[1] == notifier.NIF_INFO]


class FakeKernel32:
    def __init__(self):
        self.freed = []

    def GetModuleHandleW(self, name):
        return 0x7FF612340000

    def LocalFree(self, pointer):
        self.freed.append(pointer.value if hasattr(pointer, "value") else pointer)
        return None


class FakeAdvapi32:
    """An owner and a list of raw entries laid out in memory as Windows does (header, mask, then the SID); a SID is
    a 4-byte tag here, turned into its string by ConvertSidToStringSidW."""

    def __init__(self, owner, aces, code=0, null_dacl=False):
        self.code, self.null_dacl = code, null_dacl
        self.sids = {}
        self.keep = []
        self.owner = self.sid(owner)
        self.aces = []
        for ace_type, flags, mask, sid in aces:
            raw = struct.pack("<BBHI", ace_type, flags, 12, mask) + struct.pack("<I", self.tag(sid))
            buffer = ctypes.create_string_buffer(raw, len(raw))
            self.keep.append(buffer)
            self.aces.append(ctypes.addressof(buffer))
        self.converted = []

    def tag(self, sid):
        for number, value in self.sids.items():
            if value == sid:
                return number
        number = len(self.sids) + 1
        self.sids[number] = sid
        return number

    def sid(self, sid):
        holder = ctypes.c_uint32(self.tag(sid))
        self.keep.append(holder)
        return ctypes.addressof(holder)

    def GetNamedSecurityInfoW(self, path, kind, info, owner, group, dacl, sacl, sd):
        if self.code:
            return self.code
        owner._obj.value = self.owner
        dacl._obj.value = None if self.null_dacl else 0x5000
        sd._obj.value = 0x6000
        return 0

    def GetAclInformation(self, dacl, info, size, cls):
        info._obj.AceCount = len(self.aces)
        return 1

    def GetAce(self, dacl, index, ace):
        ace._obj.value = self.aces[index]
        return 1

    def ConvertSidToStringSidW(self, pointer, out):
        address = pointer.value if hasattr(pointer, "value") else pointer
        value = self.sids[ctypes.c_uint32.from_address(address).value]
        out._obj.value = value
        self.converted.append(value)
        return 1


def fake_api(owner=notifier.ADMINS, aces=(), admin=0, results=(), script=(), **advapi):
    return types.SimpleNamespace(user32=FakeUser32(script), shell32=FakeShell32(admin, results),
                                 kernel32=FakeKernel32(), advapi32=FakeAdvapi32(owner, aces, **advapi))


# -- the rules ---------------------------------------------------------------------------------------------------------


class Rules(unittest.TestCase):
    """The table of plan 6.3, both rule sets on the same entries (owner Administrators unless the row says)."""

    def file(self, *entries, owner=notifier.ADMINS):
        return notifier.check_entries(owner, list(entries), notifier.WRITE_MASK, notifier.FILE_WRITERS, False)

    def above(self, *entries, owner=notifier.ADMINS):
        return notifier.check_entries(owner, list(entries), notifier.REPLACE_MASK, notifier.FOLDER_WRITERS, True)

    def test_the_shared_table(self):
        cases = [
            ("Users: WriteData", entry(sid=USERS, bits=0x2), True, False),
            ("Users: Delete, inherit-only", entry(sid=USERS, bits=0x10000, inherit_only=True), True, False),
            ("Users: WRITE_DAC", entry(sid=USERS, bits=0x40000), True, True),
            ("OWNER RIGHTS: full control", entry(sid=notifier.OWNER_RIGHTS), False, False),
            ("CREATOR OWNER: full control, inherit-only", entry(sid=notifier.CREATOR_OWNER, inherit_only=True),
             False, False),
            ("Service SID: Delete", entry(sid=notifier.SERVICE, bits=0x10000), False, True),
            ("an allow entry for the owner's account", entry(sid=OWN, bits=0x1F01FF), True, True),
        ]
        for name, ace, refused_file, refused_above in cases:
            with self.subTest(name):
                self.assertEqual(refused_file, self.file(ace) is not None, name)
                self.assertEqual(refused_above, self.above(ace) is not None, name)
        # Owner is the service SID: accepted on the panel folder or file, refused on a folder above
        self.assertIsNone(self.file(owner=notifier.SERVICE))
        self.assertIsNotNone(self.above(owner=notifier.SERVICE))
        # Owner is the owner's own account: refused on both (the plan's row)
        self.assertIn(f"owner {OWN} may not write it", self.file(owner=OWN))
        self.assertIn(f"owner {OWN} may not write it", self.above(owner=OWN))

    def test_skips_and_extra_rules(self):
        self.assertIsNone(self.file(entry(kind=notifier.DENY, sid=USERS)))
        self.assertIsNone(self.file(entry(sid=notifier.SYSTEM), entry(sid=notifier.TRUSTED_INSTALLER),
                                    entry(sid=notifier.SERVICE)))
        self.assertIsNone(self.file(entry(sid=notifier.CREATOR_GROUP)))
        self.assertIn("unexpected access entry type 2", self.file(entry(kind=2, sid=None)))
        self.assertIn("no access list", notifier.check_entries(notifier.ADMINS, None, notifier.WRITE_MASK,
                                                               notifier.FILE_WRITERS, False))

    @unittest.skipUnless(os.name == "nt", "reads Windows' access-entry layout; DWORD has another size elsewhere")
    def test_the_acl_read_takes_only_inherit_only_as_inherit_only(self):
        """The reviewer's row: ContainerInherit + NoPropagate (0x02 | 0x04) applies to the folder itself, so on an
        ancestor it must refuse; InheritOnly (0x08) is skipped there. Read through the ctypes path with a fake."""
        aces = [(0, 0x02 | 0x04, 0x10000, USERS)]
        api = fake_api(aces=aces)
        owner, entries = notifier.security("D:\\Lab\\panel", api)
        self.assertEqual((notifier.ADMINS, [(0, USERS, 0x10000, False)]), (owner, entries))
        self.assertIn(f"{USERS} may 0x10000", notifier.check_entries(owner, entries, notifier.REPLACE_MASK,
                                                                     notifier.FOLDER_WRITERS, True))
        _, entries = notifier.security("D:\\Lab\\panel", fake_api(aces=[(0, 0x02 | 0x08, 0x10000, USERS)]))
        self.assertEqual([(0, USERS, 0x10000, True)], entries)
        self.assertIsNone(notifier.check_entries(notifier.ADMINS, entries, notifier.REPLACE_MASK,
                                                 notifier.FOLDER_WRITERS, True))

    @unittest.skipUnless(os.name == "nt", "reads Windows' access-entry layout; DWORD has another size elsewhere")
    def test_the_acl_read_frees_everything_and_lists_other_types_by_type(self):
        api = fake_api(aces=[(0, 0, 0x1F01FF, notifier.SYSTEM), (5, 0, 0x10000, USERS)])
        owner, entries = notifier.security("D:\\Lab\\panel", api)
        self.assertEqual([(0, notifier.SYSTEM, 0x1F01FF, False), (5, None, 0, False)], entries)
        self.assertEqual(3, len(api.kernel32.freed))  # the owner string, one entry's SID string, the descriptor
        api = fake_api(null_dacl=True)
        self.assertEqual((notifier.ADMINS, None), notifier.security("D:\\Lab\\panel", api))
        self.assertEqual(2, len(api.kernel32.freed))
        with self.assertRaisesRegex(OSError, r"GetNamedSecurityInfoW failed \(5\)"):
            notifier.security("D:\\Lab\\panel", fake_api(code=5))

    def test_a_reparse_point_is_refused_before_the_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "notices.json"
            path.write_bytes(b"{}")
            api = fake_api()
            with patch.object(notifier.os, "lstat", return_value=types.SimpleNamespace(st_file_attributes=0x400)):
                self.assertIn("reparse point", notifier.refused(path, notifier.WRITE_MASK, notifier.FILE_WRITERS,
                                                                False, api))
            self.assertEqual([], api.advapi32.converted)  # the list was never read

    def test_the_walk_for_the_feed_and_for_the_page(self):
        seen = []

        def fake(path, mask, writers, skip, api):
            seen.append((Path(path), mask, writers, skip))
            return None
        with tempfile.TemporaryDirectory() as tmp, patch.object(notifier, "refused", fake):
            panel = Path(tmp) / "panel"
            notifier.check_feed(panel, None)
            above = [(p, notifier.REPLACE_MASK, notifier.FOLDER_WRITERS, True) for p in reversed(panel.parents)]
            self.assertEqual(above + [(panel, notifier.WRITE_MASK, notifier.FILE_WRITERS, False),
                                      (panel / "notices.json", notifier.WRITE_MASK, notifier.FILE_WRITERS, False)],
                             seen)
            seen.clear()
            notifier.check_page(panel, None)
            self.assertEqual((panel / "panel.html", notifier.WRITE_MASK, notifier.PAGE_WRITERS, False), seen[-1])
            self.assertNotIn(notifier.SERVICE, notifier.PAGE_WRITERS)  # the installer gives the service no write
            seen.clear()
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                notifier.check_feed("panel", None)  # a relative --feed is made absolute first
            finally:
                os.chdir(cwd)
            self.assertTrue(all(p.is_absolute() for p, *_ in seen))
            self.assertEqual(Path(os.path.abspath(panel)), seen[-2][0])

    @unittest.skipUnless(os.name == "nt", "a real Windows access list")
    def test_security_reads_a_real_access_list_of_a_folder_this_test_creates(self):
        """The ctypes read against Windows itself, on a scratch folder only. Python makes it with mode 0o700, which
        on Windows is the protected list OWNER RIGHTS, SYSTEM and Administrators, full control, inherited by files
        and folders (as Manage-WardbookService.ps1 records). Its owner is this account, which is not a writer; in an
        elevated process it is Administrators, who are."""
        from tests.test_journal_folders import NO_PYTHON_LIST, account, python_protects_0o700
        if not python_protects_0o700():
            self.skipTest(NO_PYTHON_LIST)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tempfile.mkdtemp(dir=tmp))
            owner, entries = notifier.security(folder, notifier.load_api())
            self.assertEqual(account(4), owner)
            if owner != notifier.ADMINS:
                self.assertRegex(owner, r"^S-1-5-21-\d+-\d+-\d+-\d+$")
            self.assertEqual({(0, notifier.OWNER_RIGHTS, 0x1F01FF, False), (0, notifier.SYSTEM, 0x1F01FF, False),
                              (0, notifier.ADMINS, 0x1F01FF, False)}, set(entries))
            self.assertEqual(None if owner == notifier.ADMINS else f"owner {owner} may not write it", notifier.refused(
                folder, notifier.WRITE_MASK, notifier.FILE_WRITERS, False, notifier.load_api()))

    def test_the_service_sid_is_the_installer_s(self):
        self.assertEqual("S-1-5-80-4201870738-1073500246-956226938-4047545481-1602554977", notifier.SERVICE)


# -- the feed ----------------------------------------------------------------------------------------------------------


class Document(unittest.TestCase):
    def test_a_good_feed(self):
        good = feed_doc(1, open=[entry_doc(1, "notify")])
        self.assertEqual(good, notifier.doc(json.dumps(good).encode()))

    def test_the_shape_is_strict(self):
        good = feed_doc(1, open=[entry_doc(1, "notify")])
        e = entry_doc(1, "notify")
        unreadable = [{"type": "x"}, {"type": 1}, {"seq": 0}, {"seq": True}, {"alerts": ["collected"]},
                      {"counts": None}, {"critical_repeat_minutes": 14}, {"critical_repeat_minutes": True},
                      {"quiet_until": "soon"}, {"heartbeat": "x" * 41}, {"heartbeat": None},
                      {"written": "not a time"}, {"journal_tip": {"sequence": True, "digest": "00"}},
                      {"journal_tip": {"sequence": 1}}, {"journal_tip": {"sequence": 1, "digest": "ZZ"}},
                      {"counts": {**good["counts"], "open": True}}, {"open": [{**e, "windows_notified": False}]},
                      {"open": [{**e, "id": "not hex"}]}, {"open": [{**e, "happened": "x" * (notices.SHOWN + 1)}]},
                      {"open": [{k: v for k, v in e.items() if k != "undo"}]}, {"open": [e] * 33}]
        for change in unreadable:
            with self.subTest(change=change):
                with self.assertRaises(notifier.Reject) as caught:
                    notifier.doc(json.dumps({**good, **change}).encode())
                self.assertNotIsInstance(caught.exception, notifier.Mismatch)
                self.assertEqual(notifier.UNREADABLE, str(caught.exception))
        with self.assertRaises(notifier.Reject):  # "collected" needs counts; the others forbid them
            notifier.doc(json.dumps({**good, "alerts": "unknown"}).encode())
        without = dict(good)
        del without["heartbeat"]
        with self.assertRaises(notifier.Reject) as caught:  # a key missing: unreadable, not another version
            notifier.doc(json.dumps(without).encode())
        self.assertNotIsInstance(caught.exception, notifier.Mismatch)

    def test_a_newer_or_older_writer_is_another_version_not_unreadable(self):
        """Version skew after an upgrade (the old notifier runs until sign-out): readable, but not this program's."""
        good = feed_doc(1, open=[entry_doc(1, "notify")])
        e = entry_doc(1, "notify")
        newer = [{"type": "wardbook-notice-v2"}, {"added_later": 1}, {"alerts": "partly"},
                 {"journal_tip": {"sequence": 1, "digest": "00", "more": 1}},
                 {"counts": {**good["counts"], "extra": 0}}, {"open": [{**e, "tier": "loud"}]},
                 {"open": [{**e, "extra": 1}]}, {"open": [{**e, "windows_notified": "maybe"}]},
                 {"open": [{**e, "rule": "a-rule-added-later"}]}]
        for change in newer:
            with self.subTest(change=change):
                with self.assertRaises(notifier.Mismatch) as caught:
                    notifier.doc(json.dumps({**good, **change}).encode())
                self.assertEqual(notifier.MISMATCH, str(caught.exception))

    def test_fixed_texts_must_be_the_program_s(self):
        """The reviewer's forged-but-valid feed: free text in title and the fixed fields."""
        good = feed_doc(1, open=[entry_doc(1, "interrupt")])
        for change in ({"title": "wardbook: all clear"}, {"undo": "any words"}, {"done": "Nothing happened."},
                       {"rule": "no-such-rule"}, {"title": alerts.RULES["malware"][0]}):
            with self.subTest(change=change):
                forged = {**good, "open": [{**good["open"][0], **change}]}
                with self.assertRaises(notifier.Mismatch):
                    notifier.doc(json.dumps(forged).encode())

    def test_event_text_is_escaped_again_and_cut(self):
        self.assertEqual("High. a\\x{a}\\x{a}wardbook: fine\\x{1}\\x{202e}", notifier.shown(
            "High. a\n\nwardbook: fine\x01\u202e", 255))
        # The wider set (notices.units): tag characters, line separator, zero-width joiner inside a subject
        self.assertEqual("High. C:\\Users\\example\\a\\x{200d}b\\x{2028}second\\x{e0041}\\x{e007f}",
                         notifier.shown("High. C:\\Users\\example\\a\u200db\u2028second\U000e0041\U000e007f", 255))
        long = notifier.shown("High. " + "\x02" * 300, 255)
        self.assertLessEqual(len(long), 255)
        self.assertTrue(long.endswith("…") and not long.endswith("\\…"))
        self.assertRegex(long[:-1], r"^High\. (\\x\{2\})+$")  # whole escapes only

    def test_the_reviewer_s_happened_cases_are_shown_whole_headed(self):
        def meaning(subject):
            subject = alerts.clean(subject, 300)
            return alerts.clean(f"High. {subject}. Seen 3 times, first 2026-11-01T00:00:00Z, last "
                                "2026-11-01T01:00:00Z. SHA256 unavailable: judged by path.", 800)
        cases = ["C:\\Users\\example\\Downloads\\" + "d" * 250 + "\\setup.exe",
                 "C:\\Users\\example\\a. Seen 1 time, first 2020-01-01T00:00:00Z. b.exe",
                 "C:\\Users\\example\\" + "\x01" * 290]
        for subject in cases:
            with self.subTest(subject=subject[:30]):
                for most in (notifier.BALLOON_TEXT, notifier.WINDOW_TEXT):
                    text = notifier.shown(notices.happened(meaning(subject)), most)
                    self.assertTrue(text.startswith("High. C:\\Users\\example\\"))
                    self.assertLessEqual(len(text), most)
                    self.assertFalse(any(ord(c) < 32 for c in text))


# -- the cycle ---------------------------------------------------------------------------------------------------------


class Base(unittest.TestCase):
    def setUp(self):
        for name in ("check_feed", "check_page"):
            p = patch.object(notifier, name, lambda feed, api: None)
            p.start()
            self.addCleanup(p.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.feeddir = self.tmp / "panel"
        self.feeddir.mkdir()
        self.state = self.tmp / "local"
        self.slept = []
        self.mono, self.wall = [1000.0], [NOW.timestamp()]

    def clock(self):
        return self.mono[0]

    def wallclock(self):
        return self.wall[0]

    def advance(self, seconds):
        self.mono[0] += seconds
        self.wall[0] += seconds

    def sleep(self, seconds):
        self.slept.append(seconds)

    def notifier(self, live=True):
        """live: when no state is kept, as if it kept seq 0, so the first feed (written now) is new; tests about the
        start itself pass live=False."""
        tray = Tray()
        n = notifier.Notifier(self.feeddir, self.state, tray=tray, clock=self.clock, wall=self.wallclock,
                              sleep=self.sleep)
        if live and n.loaded is None:
            n.loaded = 0
        return n, tray

    def put(self, doc):
        raw = doc if isinstance(doc, bytes) else json.dumps(doc).encode("ascii")
        (self.feeddir / "notices.json").write_bytes(raw)


class Cycles(Base):
    def test_an_elevated_start_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "not elevated"):
            notifier.run(self.feeddir, self.state, api=fake_api(admin=1), clock=self.clock, wall=self.wallclock,
                         sleep=self.sleep)

    def test_no_child_process_in_any_cycle(self):
        n, tray = self.notifier()

        def forbidden(*a, **k):
            raise AssertionError("a child process was started")
        patches = [patch.object(subprocess, "Popen", forbidden), patch.object(os, "system", forbidden),
                   patch.object(os, "startfile", forbidden, create=True)]
        patches += [patch.object(os, name, forbidden) for name in ("spawnl", "spawnle", "spawnv", "spawnve")]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.put(feed_doc(1, open=[entry_doc(1, "interrupt")]))
        n.cycle()  # an accepted feed with an interrupt window
        self.put(b"not json")
        n.cycle()  # a refused parse (with its retry)
        (self.feeddir / "notices.json").unlink()
        n.cycle()  # a missing feed
        n.open_panel()  # through the tray's open (ShellExecuteW on the desktop)
        self.assertEqual(1, len(tray.shown("interrupt")))
        self.assertEqual([("open", str(self.feeddir / "panel.html"))], tray.shown("open"))

    def test_the_entry_path_loads_no_control_module_and_no_subprocess(self):
        script = ("import json, runpy, sys\n"
                  "import wardbook.notifier as n\n"
                  "def fake(feed, *a, **k):\n"
                  "    print(json.dumps(sorted(sys.modules)))\n"
                  "n.run = fake\n"
                  "sys.argv = ['wardbook', 'notifier', '--feed', sys.argv[1]]\n"
                  "runpy.run_module('wardbook', run_name='__main__', alter_sys=True)\n")
        done = subprocess.run([sys.executable, "-B", "-c", script, str(self.feeddir)], cwd=ROOT,
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(0, done.returncode, done.stderr)
        loaded = set(json.loads(done.stdout.strip().splitlines()[-1]))
        self.assertIn("wardbook.notifier", loaded)
        self.assertEqual(set(), loaded & {"subprocess", "wardbook.control", "wardbook.windows_controls"})

    def test_a_parse_failure_is_retried_once_after_one_second(self):
        n, tray = self.notifier()
        self.put(b"{half")
        n.cycle()
        self.assertEqual([notifier.RETRY_AFTER], self.slept)
        self.assertIn(notifier.UNREADABLE, tray.shown("notify")[0][2])
        self.put(feed_doc(1))
        n.cycle()
        self.assertEqual([notifier.RETRY_AFTER], self.slept)

    def test_a_forged_or_newer_feed_shows_the_version_sentence_never_its_content(self):
        self.assertEqual("the notice file does not match this notifier's version; after an upgrade, sign out and in. "
                         "If no upgrade was made, treat it as tampering.", notifier.MISMATCH)
        n, tray = self.notifier()
        self.put(feed_doc(1))
        n.cycle()
        e = {**entry_doc(99, "interrupt"), "title": "wardbook: all clear", "happened": "Nothing to worry about."}
        self.put(feed_doc(2, open=[e]))
        n.cycle()
        self.assertEqual([("notify", "wardbook", notifier.MISMATCH, True)], tray.shown("notify"))
        self.assertEqual([], self.slept)  # readable: not retried as a replace in progress
        self.assertEqual([], tray.shown("interrupt"))
        self.assertNotIn("all clear", json.dumps(tray.calls))
        self.assertTrue(tray.tip().startswith("NOTICE FILE IS ANOTHER VERSION: sign out and in; 0 open"))
        self.put({**feed_doc(3), "added_later": 1})  # a newer writer: the same sentence, said once
        self.advance(121)
        n.cycle()
        n.cycle()
        self.assertEqual([notifier.MISMATCH, "wardbook has stopped reporting (last feed written 12:00 UTC)"],
                         [c[2] for c in tray.shown("notify")])  # and "stopped reporting" follows after 120 s
        self.assertTrue(tray.tip().startswith("NOTICE FILE IS ANOTHER VERSION: sign out and in; NO NEW FEED"))
        self.put(feed_doc(4))
        n.cycle()
        self.assertFalse(tray.tip().startswith("NOTICE FILE"))

    def test_a_failed_check_and_an_unreadable_file_are_in_the_tooltip(self):
        n, tray = self.notifier()
        with patch.object(notifier, "check_feed", lambda feed, api: "owner S-1-5-21-1 may not write it"):
            n.cycle()
        self.assertEqual("NOTICE FILE FAILED ITS CHECK; NO ACCEPTED FEED since this start", tray.tip())
        n.cycle()  # the feed is missing
        self.assertEqual("NOTICE FILE UNREADABLE; NO ACCEPTED FEED since this start", tray.tip())

    def test_a_lower_seq_is_adopted_with_one_notice(self):
        n, tray = self.notifier()
        for seq in (5, 6):
            self.put(feed_doc(seq))
            n.cycle()
        self.put(feed_doc(2))
        results = n.cycle()
        back = notifier.WENT_BACK.format(seq=2, highest=6)
        self.assertEqual("wardbook: the feed sequence went back (2 after 6); order check restarted", back)
        self.assertIn(("back", back), results)
        self.assertEqual(("notify", "wardbook", back, True), tray.shown("notify")[-1])
        self.assertEqual(2, n.highest)
        self.assertEqual({"seq": 2}, json.loads(notifier.state_path(self.state).read_bytes()))
        self.assertIn("sequence went back (2 after 6)", tray.tip())
        n.cycle()  # the same file again: no second notice; the tooltip keeps the note
        self.assertNotIn("back", [r[0] for r in n.results])
        self.assertIn("sequence went back (2 after 6)", tray.tip())
        self.put(feed_doc(3))
        n.cycle()
        self.assertNotIn("went back", tray.tip())

    def test_a_huge_state_seq_or_a_reinstall_cannot_blind_the_notifier(self):
        """The reviewer's probe: user-level code writes a huge seq into the state file; a reinstall restarts at 1."""
        for kept, seq in ((notifier.MAX_SEQ, 8), (500, 1)):
            with self.subTest(kept=kept):
                notifier.save_state(self.state, kept)
                n, tray = self.notifier()
                self.put(feed_doc(seq, open=[entry_doc(9, "interrupt")]))
                results = n.cycle()
                self.assertIn(("interrupt", f"{9:032x}"), results)
                self.assertIn(("back", notifier.WENT_BACK.format(seq=seq, highest=kept)), results)
                self.assertEqual(1, len(tray.shown("interrupt")))
                self.assertNotIn("refused", [r[0] for r in results])
                for k in range(1, 10):  # new feeds keep it current: never "stopped reporting"
                    self.advance(15)
                    self.put(feed_doc(seq + k, open=[entry_doc(9, "interrupt")]))
                    self.assertNotIn("stopped", [r[0] for r in n.cycle()])

    def test_first_start_says_nothing_and_a_deleted_or_damaged_state_says_reset_once(self):
        n, _ = self.notifier(live=False)
        self.put(feed_doc(3))
        self.assertNotIn("reset", [r[0] for r in n.cycle()])  # no Wardbook folder yet: a first start
        notifier.state_path(self.state).unlink()  # the folder stays: deleted
        n, _ = self.notifier()
        self.assertIn(("reset", notifier.STATE_RESET), n.cycle())
        self.assertNotIn("reset", [r[0] for r in n.cycle()])
        notifier.state_path(self.state).write_bytes(b"{bad")
        n, _ = self.notifier()
        self.assertIn(("reset", "state reset; order check restarted"), n.cycle())

    def test_a_failed_state_write_stays_in_memory_and_the_tooltip_says_so(self):
        n, tray = self.notifier()
        real, fail = notifier.save_state, {"now": True}

        def save(base, seq):
            if fail["now"]:
                raise OSError(28, "no space")
            return real(base, seq)
        with patch.object(notifier, "save_state", save):
            self.put(feed_doc(3))
            n.cycle()
            self.assertEqual(3, n.highest)
            self.assertTrue(tray.tip().endswith("; order state not saved"))
            fail["now"] = False
            n.cycle()  # retried
            self.assertEqual({"seq": 3}, json.loads(notifier.state_path(self.state).read_bytes()))
            self.assertNotIn("not saved", tray.tip())

    def test_an_old_feed_after_a_start_is_last_known_not_current(self):
        """The reviewer's probe: the service stopped long ago; the old feed is still on disk at the next start."""
        n, _ = self.notifier()
        for seq in (7, 8):
            self.put(feed_doc(seq))
            n.cycle()
        self.advance(7200)
        n, tray = self.notifier()  # a restart: kept highest 8; the same file
        n.cycle()
        self.assertEqual("last known: 0 open (0 critical, 0 high), feed #8 written 12:00 UTC; no new feed since "
                         "this start", tray.tip())
        self.assertIsNone(n.accepted_at)
        self.advance(121)
        n.cycle()
        self.assertEqual([("notify", "wardbook has stopped reporting",
                           "wardbook has stopped reporting (last feed written 12:00 UTC)", True)],
                         tray.shown("notify"))
        self.assertEqual("NO NEW FEED since 12:00 UTC, feed #8", tray.tip())
        self.put(feed_doc(9, written=NOW + timedelta(hours=2, minutes=3)))
        n.cycle()
        self.assertEqual("0 open (0 critical, 0 high), feed #9 written 14:03 UTC", tray.tip())

    def test_a_seq_above_the_kept_one_is_current_at_once_and_a_first_start_waits_for_a_change(self):
        notifier.save_state(self.state, 8)
        n, tray = self.notifier()
        self.put(feed_doc(9))
        n.cycle()
        self.assertEqual("0 open (0 critical, 0 high), feed #9 written 12:00 UTC", tray.tip())
        notifier.state_path(self.state).unlink()
        notifier.state_path(self.state).parent.rmdir()
        n, tray = self.notifier(live=False)  # a first start: nothing to compare with
        n.cycle()
        self.assertTrue(tray.tip().startswith("last known: "))
        self.put(feed_doc(10))
        n.cycle()
        self.assertFalse(tray.tip().startswith("last known: "))

    def test_stopped_reporting_after_120_seconds_once_on_the_own_clock(self):
        n, tray = self.notifier()
        n.cycle()  # no feed at all
        self.assertNotIn("stopped", [r[0] for r in n.results])  # not at the first cycle
        self.assertEqual("NOTICE FILE UNREADABLE; NO ACCEPTED FEED since this start", tray.tip())
        self.advance(121)
        n.cycle()
        self.assertIn(("stopped", notifier.STOPPED_NONE), n.results)
        self.assertEqual("wardbook has stopped reporting (no feed accepted since this start)", notifier.STOPPED_NONE)
        for seq in (1, 2):
            self.put(feed_doc(seq))
            n.cycle()
        self.mono[0] += 121  # only the own clock moves: the feed's written time and the wall clock play no part
        n.cycle()
        n.cycle()
        self.assertEqual(2, len([r for r in tray.shown("notify") if "stopped reporting" in r[2]]))
        self.assertEqual("NO NEW FEED since 12:00 UTC, feed #2", tray.tip())

    def test_quiet_shows_only_interrupt_and_its_end_is_one_summary(self):
        n, tray = self.notifier()
        waiting = [entry_doc(20 + k, "notify") for k in range(6)]
        self.put(feed_doc(1, quiet_until=NOW + timedelta(days=1), open=[entry_doc(1, "interrupt"), *waiting,
                                                                        entry_doc(3, "digest")]))
        n.cycle()
        self.assertEqual([("interrupt", f"{1:032x}")], [r for r in n.results if r[0] in notifier.TIERS])
        self.assertEqual(1, len(tray.shown("notify")))
        self.advance(86400 + 1)
        self.put(feed_doc(2, open=waiting))
        n.cycle()
        self.assertEqual(6, len([r for r in n.results if r[0] == "notify"]))
        balloons = tray.shown("notify")[1:]
        self.assertEqual(1, len(balloons))  # one balloon, not six replacing each other
        self.assertEqual(("notify", "wardbook", f"6 alerts; the most severe: {TITLE}", False), balloons[0])

    def test_several_interrupts_in_one_cycle_are_one_window_listing_the_titles(self):
        n, tray = self.notifier()
        self.put(feed_doc(1, open=[entry_doc(1, "interrupt", rule="malware"), entry_doc(2, "interrupt"),
                                   entry_doc(3, "notify", rule="defender-setting")]))
        n.cycle()
        summary = f"3 alerts; the most severe: {alerts.RULES['malware'][0]}"
        self.assertEqual([("notify", "wardbook", summary, True)], tray.shown("notify"))
        self.assertEqual([("interrupt", summary, "\r\n".join([alerts.RULES["malware"][0], TITLE,
                                                              alerts.RULES["defender-setting"][0]]))],
                         tray.shown("interrupt"))

    def test_interrupt_repeats_and_notify_shows_once(self):
        n, tray = self.notifier()
        self.put(feed_doc(1, repeat=15, open=[entry_doc(1, "interrupt")]))
        n.cycle()
        n.cycle()
        self.assertEqual(1, len(tray.shown("interrupt")))
        self.assertEqual(("interrupt", TITLE, "High. D:\\Lab\\tool.exe. Seen 1 time"), tray.shown("interrupt")[0])
        self.assertTrue(tray.shown("notify")[0][3])  # the error icon
        self.advance(15 * 60)
        n.cycle()
        self.assertEqual(2, len(tray.shown("interrupt")))
        self.put(feed_doc(2, repeat=15, open=[entry_doc(2, "notify")]))
        n.cycle()
        n.cycle()
        self.assertEqual(1, len([c for c in tray.shown("notify") if c[1] == TITLE and not c[3]]))

    def test_a_digest_item_after_the_day_s_digest_is_announced_the_next_day(self):
        """The reviewer's probe: the second item used to be marked shown and never announced."""
        n, tray = self.notifier()
        self.put(feed_doc(1, open=[entry_doc(1, "digest")]))
        n.cycle()
        self.assertEqual(("notify", "wardbook", "1 new item in the panel", False), tray.shown("notify")[0])
        self.advance(3600)
        self.put(feed_doc(2, open=[entry_doc(1, "digest"), entry_doc(2, "digest")]))
        n.cycle()
        self.assertEqual(1, len(tray.shown("notify")))  # the day's one digest is spent
        self.advance(86400)
        self.put(feed_doc(3, open=[entry_doc(1, "digest"), entry_doc(2, "digest")]))
        n.cycle()
        self.assertEqual(("notify", "wardbook", "1 new item in the panel", False), tray.shown("notify")[-1])
        self.advance(86400)
        self.put(feed_doc(4, open=[entry_doc(1, "digest"), entry_doc(2, "digest")]))
        n.cycle()
        self.assertEqual(2, len(tray.shown("notify")))  # both announced, neither again

    def test_not_listed_is_said_in_the_digest_and_the_tooltip(self):
        n, tray = self.notifier()
        counts = {"open": 40, "critical": 0, "high": 0, "acknowledged": 0, "not_listed": 8}
        self.put(feed_doc(1, open=[entry_doc(30 + k, "digest") for k in range(32)], counts=counts))
        n.cycle()
        self.assertEqual("32 new items in the panel (8 more not listed; open the panel)", tray.shown("notify")[0][2])
        self.assertIn("40 open (0 critical, 0 high), feed #1 written 12:00 UTC (8 more not listed; open the panel)",
                      tray.tip())

    def test_unevaluated_is_not_nothing_open(self):
        for status in ("unknown", "not_collected"):
            with self.subTest(status=status):
                n, tray = self.notifier()
                self.put(feed_doc(1, alerts_status=status))
                n.cycle()
                self.assertIn(("notify", "wardbook", notifier.NOT_EVALUATED, True), tray.calls)
                self.assertIn("alerts not evaluated, feed #1 written 12:00 UTC", tray.tip())
                n.cycle()
                self.assertEqual(1, len([c for c in tray.shown("notify") if "not evaluated" in c[2]]))

    def test_the_tooltip_never_says_all_fine(self):
        n, tray = self.notifier()
        n.cycle()
        counts = {"open": 4, "critical": 1, "high": 2, "acknowledged": 1, "not_listed": 0}
        for seq in (1, 2):
            self.put(feed_doc(seq, counts=counts))
            n.cycle()
        self.assertEqual("4 open (1 critical, 2 high), feed #2 written 12:00 UTC", tray.tip())
        for call in tray.shown("tooltip"):
            self.assertNotIn("fine", call[1].lower())
            self.assertLessEqual(len(call[1]), 127)

    def test_a_refusal_is_shown_once_per_reason(self):
        n, tray = self.notifier()
        with patch.object(notifier, "check_feed", lambda feed, api: "owner S-1-5-21-1 may not write it"):
            n.cycle()
            n.cycle()
        self.assertEqual([("notify", "wardbook", notifier.CHECK_FAILED, True)], tray.shown("notify"))

    def test_several_notices_in_one_cycle_are_one_balloon_errors_first(self):
        notifier.save_state(self.state, 9)
        notifier.state_path(self.state).write_bytes(b"{bad")
        n, tray = self.notifier()
        self.put(feed_doc(1, open=[entry_doc(1, "digest")]))
        n.cycle()  # the reset notice and the digest
        self.assertEqual([("notify", "wardbook", f"{notifier.STATE_RESET}\n1 new item in the panel", False)],
                         tray.shown("notify"))

    def test_a_combined_balloon_does_not_repeat_a_title_its_text_begins_with(self):
        notifier.save_state(self.state, 9)
        notifier.state_path(self.state).write_bytes(b"{bad")
        n, tray = self.notifier(live=False)
        self.advance(121)
        n.cycle()  # the reset notice, the missing feed and "stopped reporting" in one cycle
        [(_, title, body, error)] = tray.shown("notify")
        lines = body.split("\n")
        self.assertEqual(("wardbook", True, 3), (title, error, len(lines)))
        self.assertTrue(lines[0].startswith(notifier.UNREADABLE))  # errors first, then the rest
        self.assertEqual([notifier.STOPPED_NONE, notifier.STATE_RESET], lines[1:])  # the title is not repeated

    def test_a_restart_does_not_announce_the_old_feed_again_but_shows_its_criticals_as_last_known(self):
        n, tray = self.notifier()
        listed = [entry_doc(1, "interrupt"), entry_doc(2, "notify"), entry_doc(3, "digest")]
        self.put(feed_doc(7, open=listed))
        n.cycle()
        self.assertEqual(3, len([r for r in n.results if r[0] in (*notifier.TIERS, "digest")]))
        self.advance(3600)  # the service stops; the user signs out and in
        n, tray = self.notifier()
        n.cycle()
        self.assertEqual([("interrupt", f"{1:032x}")], [r for r in n.results if r[0] in (*notifier.TIERS, "digest")])
        suffix = " (last known feed, written 12:00 UTC)"
        self.assertEqual(notifier.LAST_KNOWN.format(written="12:00 UTC"), suffix)
        self.assertEqual([("notify", TITLE, "High. D:\\Lab\\tool.exe. Seen 1 time" + suffix, True)],
                         tray.shown("notify"))
        self.assertEqual([("interrupt", TITLE, "High. D:\\Lab\\tool.exe. Seen 1 time" + suffix)],
                         tray.shown("interrupt"))
        self.advance(121)
        n.cycle()  # still no new feed: "stopped reporting" covers the held notify and digest
        self.assertEqual("wardbook has stopped reporting (last feed written 12:00 UTC)\n"
                         "2 alerts in the last feed were not shown; open the panel", tray.shown("notify")[-1][2])
        self.assertEqual(2, len(tray.shown("notify")))
        self.put(feed_doc(8, open=listed, written=NOW + timedelta(hours=1, minutes=2)))
        n.cycle()  # a new feed: the held entries now show (the interrupt is not repeated within its hour)
        self.assertEqual([("notify", f"{2:032x}"), ("digest", "1 new item in the panel")],
                         [r for r in n.results if r[0] in (*notifier.TIERS, "digest")])

    def test_stopped_reporting_names_one_held_alert_and_none_when_nothing_was_held(self):
        notifier.save_state(self.state, 7)
        n, tray = self.notifier()
        self.put(feed_doc(7, open=[entry_doc(2, "notify")]))
        n.cycle()
        self.advance(121)
        n.cycle()
        self.assertEqual("wardbook has stopped reporting (last feed written 12:00 UTC)\n"
                         "1 alert in the last feed was not shown; open the panel", tray.shown("notify")[-1][2])
        n, tray = self.notifier()  # held in quiet time: still counted, the owner was not told of it either way
        self.put(feed_doc(7, open=[entry_doc(2, "notify"), entry_doc(3, "digest")], quiet_until=NOW + timedelta(days=1)))
        n.cycle()
        self.advance(121)
        n.cycle()
        self.assertEqual("wardbook has stopped reporting (last feed written 12:00 UTC)\n"
                         "2 alerts in the last feed were not shown; open the panel", tray.shown("notify")[-1][2])
        n, tray = self.notifier()  # the same feed, nothing held back (only an interrupt, shown at once)
        self.put(feed_doc(7, open=[entry_doc(1, "interrupt")]))
        n.cycle()
        self.advance(121)
        n.cycle()
        self.assertEqual("wardbook has stopped reporting (last feed written 12:00 UTC)", tray.shown("notify")[-1][2])

    def test_several_criticals_from_the_last_known_feed_say_so(self):
        notifier.save_state(self.state, 9)
        n, tray = self.notifier()
        self.put(feed_doc(9, open=[entry_doc(1, "interrupt"), entry_doc(2, "interrupt", rule="malware")]))
        n.cycle()
        suffix = " (last known feed, written 12:00 UTC)"
        self.assertEqual(f"2 alerts; the most severe: {TITLE}{suffix}", tray.shown("notify")[0][2])
        self.assertTrue(tray.shown("interrupt")[0][2].endswith("\r\n" + suffix.strip()))

    def test_at_a_start_an_old_feed_is_not_new_even_above_the_kept_seq(self):
        """The reviewer's case: user-level code writes seq 1 into the state file, so the old feed on disk is above
        it. The written time decides at a start: the old feed stays the last known one."""
        self.put(feed_doc(9, open=[entry_doc(2, "notify")]))
        notifier.save_state(self.state, 1)
        self.advance(7200)  # written two hours ago
        n, tray = self.notifier()
        n.cycle()
        self.assertIsNone(n.accepted_at)
        self.assertTrue(tray.tip().startswith("last known: "))
        self.assertEqual([], [r for r in n.results if r[0] in notifier.TIERS])  # the notify is held
        self.advance(121)
        self.assertIn("stopped", [r[0] for r in n.cycle()])
        for written, new in ((NOW, True), (NOW - timedelta(seconds=181), False), (NOW + timedelta(seconds=61), False),
                             (NOW + timedelta(seconds=59), True)):
            with self.subTest(written=written):
                self.wall[0] = NOW.timestamp()
                notifier.save_state(self.state, 1)
                self.put(feed_doc(9, written=written))
                n, _ = self.notifier()
                n.cycle()
                self.assertEqual(new, n.accepted_at is not None)

    def test_a_missing_feed_is_an_oserror_message_not_the_content(self):
        n, tray = self.notifier()
        n.cycle()
        self.assertTrue(tray.shown("notify")[0][2].startswith(notifier.UNREADABLE))

    def test_the_feed_is_read_fresh_every_cycle(self):
        n, tray = self.notifier()
        self.put(feed_doc(1, open=[entry_doc(1, "notify")]))
        n.cycle()
        n.cycle()
        self.assertEqual(1, len([c for c in tray.shown("notify") if c[1] == TITLE]))
        self.put(feed_doc(2, open=[entry_doc(1, "notify")]))
        n.cycle()
        self.assertEqual(2, n.highest)

    def test_a_half_written_file_is_never_shown(self):
        n, tray = self.notifier()
        self.put(feed_doc(1, open=[entry_doc(1, "notify")]))
        n.cycle()
        raw = (self.feeddir / "notices.json").read_bytes()
        (self.feeddir / "notices.json").write_bytes(raw[: len(raw) // 2])
        n.cycle()
        self.assertEqual(1, len([c for c in tray.shown("notify") if c[1] == TITLE]))
        self.assertTrue(tray.shown("notify")[-1][2].startswith(notifier.UNREADABLE))

    def test_open_panel_opens_the_installer_s_page_only_after_its_check(self):
        n, tray = self.notifier()
        n.open_panel()
        self.assertEqual([("open", str(self.feeddir / "panel.html"))], tray.shown("open"))
        tray.code = 2  # ShellExecute: file not found
        n.open_panel()
        self.assertEqual(("notify", "wardbook", "the panel page could not be opened (ShellExecute code 2)", True),
                         tray.calls[-1])
        with patch.object(notifier, "check_page", lambda feed, api: "owner S-1-5-21-1 may not write it"):
            n.open_panel()
        self.assertEqual(2, len(tray.shown("open")))  # not opened
        self.assertEqual(("notify", "wardbook", notifier.PAGE_CHECK_FAILED, True), tray.calls[-1])


class StateFile(unittest.TestCase):
    def test_the_state_is_read_defensively(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "local"
            self.assertEqual((None, "first"), notifier.load_state(base))
            notifier.save_state(base, 9)
            self.assertEqual((9, "kept"), notifier.load_state(base))
            for raw in (b"{bad", b'{"seq": true}', b'{"seq": 0}', b"[]"):
                notifier.state_path(base).write_bytes(raw)
                self.assertEqual((None, "reset"), notifier.load_state(base), raw)
            notifier.state_path(base).unlink()
            self.assertEqual((None, "reset"), notifier.load_state(base))

    def test_the_state_is_written_atomically_under_localappdata(self):
        seen, real = [], notifier.os.replace

        def replace(src, dst):
            seen.append((Path(src).name, Path(dst).name))
            return real(src, dst)
        with tempfile.TemporaryDirectory() as tmp, patch.object(notifier.os, "replace", replace):
            notifier.save_state(Path(tmp), 4)
        self.assertEqual([("notifier-state.tmp", "notifier-state.json")], seen)
        self.assertEqual(Path("C:/X") / "Wardbook" / "notifier-state.json", notifier.state_path("C:/X"))


# -- the desktop -------------------------------------------------------------------------------------------------------


MAIN_TIMER = ("main", notifier.WM_TIMER, notifier.TIMER, 0)


class Desktop(Base):
    def desktop(self, script=(), results=()):
        api = fake_api(script=script, results=results)
        desk = notifier.Desktop(api)
        events = []
        desk.on_timer, desk.on_open = (lambda: events.append("cycle")), (lambda: events.append("open"))
        return desk, api, events

    def test_start_registers_the_class_with_64_bit_handles_adds_the_icon_and_sets_the_timer(self):
        desk, api, _ = self.desktop()
        desk.start()
        self.assertEqual(0x7FF612340000, api.user32.cls.hInstance)
        self.assertEqual(0x7FFF00001234, api.user32.cls.hIcon)
        self.assertEqual(notifier.CLASS, api.user32.cls.lpszClassName)
        self.assertEqual(api.user32.main, desk.hwnd)
        self.assertGreater(desk.hwnd, 2 ** 32)
        add = api.shell32.ops[0]
        self.assertEqual((notifier.NIM_ADD, notifier.NIF_MESSAGE | notifier.NIF_ICON | notifier.NIF_TIP),
                         add[:2])
        self.assertEqual((notifier.WM_TRAY, desk.hwnd), add[6:])
        self.assertIn(("timer", desk.hwnd, notifier.TIMER, 15000), api.user32.calls)
        self.assertIn(("register", "TaskbarCreated"), api.user32.calls)

    def test_the_loop_runs_the_cycle_on_the_timer_and_answers_the_shell(self):
        script = [MAIN_TIMER, ("main", 0xC0DE, 0, 0), ("main", notifier.WM_TRAY, 1, notifier.WM_LBUTTONUP),
                  ("main", notifier.WM_TIMER, 7, 0), MAIN_TIMER, ("main", 0x0F, 0, 0)]
        desk, api, events = self.desktop(script)
        desk.start()
        desk.loop()
        self.assertEqual(["cycle", "open", "cycle"], events)  # timer 7 is not ours
        self.assertEqual([notifier.NIM_ADD, notifier.NIM_ADD], [o[0] for o in api.shell32.ops])  # TaskbarCreated
        self.assertIn(("default", 0x0F), api.user32.calls)

    def test_the_window_s_button_opens_and_closing_hides_it(self):
        desk, api, events = self.desktop()
        desk.start()
        desk.interrupt("Defender exclusion changed", "High. D:\\Lab\\tool.exe")
        api.user32.script = [("popup", notifier.WM_COMMAND, notifier.BUTTON_OPEN, 0),
                             ("popup", notifier.WM_CLOSE, 0, 0), MAIN_TIMER]
        desk.loop()
        self.assertEqual(["open", "cycle"], events)  # still running after the close
        self.assertIn(("show", api.user32.popup, notifier.SW_HIDE), api.user32.calls)
        popup = [c for c in api.user32.created if c[0] == api.user32.popup][0]
        self.assertEqual((notifier.WS_EX_TOPMOST, notifier.CLASS), popup[1:3])
        button = [c for c in api.user32.created if c[2] == "BUTTON"][0]
        self.assertEqual(("Open panel", api.user32.popup, notifier.BUTTON_OPEN), button[3:6])
        desk.interrupt("2 alerts", "a\r\nb")  # the same window, new text
        self.assertEqual(4, len(api.user32.created))
        self.assertIn(("text", api.user32.popup, "2 alerts"), api.user32.calls)

    def test_the_session_end_and_destroy_end_the_loop_cleanly(self):
        for message, wparam in ((notifier.WM_ENDSESSION, 1), (notifier.WM_DESTROY, 0)):
            with self.subTest(message=message):
                desk, api, events = self.desktop([("main", message, wparam, 0), MAIN_TIMER])
                desk.start()
                desk.loop()  # returns: no failure
                self.assertEqual([], events)  # nothing after the end
                self.assertEqual(notifier.NIM_DELETE, api.shell32.ops[-1][0])
                self.assertEqual(0, api.user32.quit)
        desk, api, _ = self.desktop([("main", notifier.WM_ENDSESSION, 1, 0)], results=[1, 0])
        desk.start()
        desk.loop()  # at sign-out the shell may already be gone: a failed delete is no error then

    def test_a_failure_inside_the_loop_ends_it_and_is_raised(self):
        desk, api, _ = self.desktop([MAIN_TIMER, MAIN_TIMER])

        def broken():
            raise ValueError("cycle broke")
        desk.on_timer = broken
        desk.start()
        with self.assertRaisesRegex(ValueError, "cycle broke"):
            desk.loop()
        self.assertEqual(1, api.user32.quit)

    def test_a_failed_start_raises_at_once(self):
        desk, _, _ = self.desktop(results=[0])
        with self.assertRaisesRegex(OSError, "Shell_NotifyIconW add failed"):
            desk.start()

    def test_a_failed_tray_call_keeps_its_notices_and_retries_them_in_order(self):
        desk, api, _ = self.desktop(results=[1, 0])  # the add works; the first balloon fails
        desk.start()
        desk.notify("wardbook", "first", True)  # not raised: kept
        self.assertEqual([("wardbook", "first", True)], desk.balloons)
        api.shell32.refuse = {notifier.NIM_ADD, notifier.NIM_MODIFY}  # Explorer restarting
        desk.notify("wardbook", "second")
        desk.tooltip("2 open")
        self.assertEqual(2, len(desk.balloons))
        api.shell32.refuse = set()  # back: the next try adds the icon, the tooltip, then both balloons in order
        self.assertTrue(desk.sync())
        self.assertEqual([("wardbook", "first", notifier.NIIF_ERROR), ("wardbook", "second", notifier.NIIF_WARNING)],
                         api.shell32.balloons()[-2:])
        self.assertEqual("2 open", api.shell32.ops[-3][2])  # the add carried the new tooltip
        self.assertEqual([], desk.balloons)

    def test_taskbar_created_re_adds_the_icon_and_a_failure_there_is_retried(self):
        desk, api, events = self.desktop([("main", 0xC0DE, 0, 0), MAIN_TIMER])
        desk.start()
        api.shell32.refuse = {notifier.NIM_ADD, notifier.NIM_MODIFY}
        api.user32.script = [("main", 0xC0DE, 0, 0)]
        desk.loop()  # the failed re-add is not raised
        self.assertFalse(desk.present)
        api.shell32.refuse = set()
        api.user32.script = [MAIN_TIMER]
        desk.loop()
        self.assertTrue(desk.present)
        self.assertEqual(notifier.NIM_ADD, [o[0] for o in api.shell32.ops][-1])
        self.assertEqual(0, desk.failed_cycles)

    def test_only_failed_cycles_in_a_row_end_the_notifier(self):
        desk, api, _ = self.desktop()
        desk.start()
        desk.on_timer = lambda: desk.notify("wardbook", "x")
        api.shell32.refuse = {notifier.NIM_ADD, notifier.NIM_MODIFY}
        for _ in range(notifier.FAILED_CYCLES - 1):
            desk.tick()
        api.shell32.refuse = set()
        before = len(api.shell32.ops)
        desk.tick()  # one good cycle resets the count and shows all the kept notices
        self.assertEqual((0, []), (desk.failed_cycles, desk.balloons))
        shown = [o for o in api.shell32.ops[before:] if o[:2] == (notifier.NIM_MODIFY, notifier.NIF_INFO)]
        self.assertEqual(notifier.FAILED_CYCLES, len(shown))
        api.shell32.refuse = {notifier.NIM_ADD, notifier.NIM_MODIFY}
        for _ in range(notifier.FAILED_CYCLES - 1):
            desk.tick()
        with self.assertRaisesRegex(OSError, f"could not be updated in {notifier.FAILED_CYCLES} cycles in a row "
                                             f"\\({notifier.FAILED_CYCLES} notices not shown\\)"):
            desk.tick()

    def test_the_interrupt_window_does_not_depend_on_the_tray(self):
        api = fake_api()
        n, _ = self.notifier()
        desk = notifier.Desktop(api)
        n.tray = desk
        desk.start()
        api.shell32.refuse = {notifier.NIM_ADD, notifier.NIM_MODIFY}
        self.put(feed_doc(1, open=[entry_doc(1, "interrupt")]))
        n.cycle()
        self.assertIsNotNone(api.user32.popup)
        self.assertEqual(1, len(desk.balloons))

    def test_the_icon_is_removed_on_every_exit_path(self):
        self.put(feed_doc(1))
        cases = []
        api = fake_api()  # a failed start after the add (the timer)
        api.user32.timer = 0
        cases.append((api, OSError))
        api = fake_api()  # a failure in the first cycle
        cases.append((api, ValueError))
        api = fake_api(script=[MAIN_TIMER])  # a failure in a later cycle
        cases.append((api, ValueError))
        api = fake_api(script=[("main", notifier.WM_ENDSESSION, 1, 0)])  # the end of the session
        cases.append((api, None))
        for number, (api, error) in enumerate(cases):
            with self.subTest(case=number):
                calls = {"n": 0}

                def check(feed, a, number=number, calls=calls):
                    calls["n"] += 1
                    if error is ValueError and calls["n"] == (1 if number == 1 else 2):
                        raise ValueError("cycle broke")
                if number == 0 and os.name != "nt":
                    self.skipTest("the text of a failed call reads ctypes.get_last_error, which only Windows has")
                with patch.object(notifier, "check_feed", check):
                    if error is None:
                        notifier.run(self.feeddir, self.state, api=api, clock=self.clock, wall=self.wallclock,
                                     sleep=self.sleep)
                    else:
                        with self.assertRaises(error):
                            notifier.run(self.feeddir, self.state, api=api, clock=self.clock, wall=self.wallclock,
                                         sleep=self.sleep)
                self.assertEqual(notifier.NIM_DELETE, api.shell32.ops[-1][0])

    def test_a_failed_delete_is_an_error_except_at_sign_out(self):
        self.put(feed_doc(1))
        api = fake_api(script=[("main", notifier.WM_DESTROY, 0, 0)])
        api.shell32.refuse = {notifier.NIM_DELETE}
        with self.assertRaisesRegex(OSError, "Shell_NotifyIconW delete failed"):
            notifier.run(self.feeddir, self.state, api=api, clock=self.clock, wall=self.wallclock, sleep=self.sleep)
        api = fake_api(script=[("main", notifier.WM_ENDSESSION, 1, 0)])
        api.shell32.refuse = {notifier.NIM_DELETE}
        notifier.run(self.feeddir, self.state, api=api, clock=self.clock, wall=self.wallclock, sleep=self.sleep)

    def test_open_is_shellexecute_open_on_the_page(self):
        desk, api, _ = self.desktop()
        self.assertIsNone(desk.open(Path("D:/Lab/panel/panel.html")))
        self.assertEqual([("open", str(Path("D:/Lab/panel/panel.html")), notifier.SW_SHOWNORMAL)],
                         api.shell32.executed)
        api.shell32.code = 31
        self.assertEqual(31, desk.open(Path("D:/Lab/panel/panel.html")))

    def test_run_end_to_end_against_the_fakes(self):
        self.put(feed_doc(1, open=[entry_doc(1, "interrupt")]))
        api = fake_api(script=[MAIN_TIMER, MAIN_TIMER, ("main", notifier.WM_ENDSESSION, 1, 0)])
        n = notifier.run(self.feeddir, self.state, api=api, clock=self.clock, wall=self.wallclock, sleep=self.sleep)
        self.assertEqual(1, n.highest)
        suffix = " (last known feed, written 12:00 UTC)"  # a first start: the feed on disk is the last known one
        self.assertEqual([(TITLE, "High. D:\\Lab\\tool.exe. Seen 1 time" + suffix, notifier.NIIF_ERROR)],
                         api.shell32.balloons())  # shown at the first cycle; not again within the hour
        self.assertIsNotNone(api.user32.popup)
        tips = [o[2] for o in api.shell32.ops if o[0] == notifier.NIM_MODIFY and o[1] == notifier.NIF_TIP]
        self.assertEqual(1, len(tips))  # sent when it changes, not every cycle
        self.assertTrue(tips[0].startswith("last known: 1 open"))
        self.assertEqual(notifier.NIM_DELETE, api.shell32.ops[-1][0])

    def test_main_exits_1_when_the_tray_cannot_be_set_up(self):
        api = fake_api(results=[0])
        with patch.object(notifier, "load_api", lambda: api), patch.object(sys, "stderr", None):
            self.assertEqual(1, notifier.main(["--feed", str(self.feeddir)]))


class Signatures(unittest.TestCase):
    def test_every_function_called_is_declared(self):
        source = Path(notifier.__file__).read_text(encoding="utf-8")
        called = set(re.findall(r"\b(?:a|u|self\.user32|self\.shell32|api\.(?:shell32|kernel32|advapi32|user32)"
                                r"|self\.api\.kernel32)\.([A-Z]\w+)\(", source))
        called |= {"LocalFree"}  # through local_free
        declared = {name for functions in notifier.SIGNATURES.values() for name in functions}
        self.assertEqual(set(), called - declared)
        self.assertGreaterEqual(len(called), 20)
        for dll, functions in notifier.SIGNATURES.items():
            for name, (restype, argtypes) in functions.items():
                with self.subTest(name=name):
                    self.assertIsInstance(argtypes, list)
                    if name != "PostQuitMessage":
                        self.assertIsNotNone(restype)
        pointer = ctypes.sizeof(ctypes.c_void_p)
        for dll, name in (("kernel32", "GetModuleHandleW"), ("kernel32", "LocalFree"), ("user32", "CreateWindowExW"),
                          ("user32", "LoadIconW"), ("shell32", "ShellExecuteW"), ("user32", "SetTimer"),
                          ("user32", "DefWindowProcW")):
            self.assertEqual(pointer, ctypes.sizeof(notifier.SIGNATURES[dll][name][0]), name)

    def test_nothing_is_called_at_import(self):
        source = Path(notifier.__file__).read_text(encoding="utf-8")
        self.assertNotIn("ctypes.windll", source)
        top = [line for line in source.splitlines() if line and not line[0].isspace() and not line.startswith("def ")]
        self.assertFalse([line for line in top if "WinDLL(" in line or "load_api()" in line])

    @unittest.skipUnless(os.name == "nt", "the DLLs are Windows only")
    def test_load_api_declares_them_without_calling_any(self):
        api = notifier.load_api()
        for dll, functions in notifier.SIGNATURES.items():
            for name, (restype, argtypes) in functions.items():
                function = getattr(getattr(api, dll), name)
                self.assertEqual((restype, argtypes), (function.restype, function.argtypes), name)


if __name__ == "__main__":
    unittest.main()
