"""The folders wardbook makes inside a journal: journal.subfolder, journal.workspace and every caller.

On Windows the journal of each test is made the way the installer makes one: the folder gets its own protected rule
when it is created (SYSTEM and Administrators full control, NT SERVICE\\WardbookAudit modify, inherited by everything
below; Install-Wardbook.ps1, the Journal rule), then journal.init_files. The account that runs the tests gets an
entry of its own, because without elevation its Administrators group does not count. Each test then makes a folder
through wardbook's own code and reads back its security descriptor: it must inherit the journal's rule (not carry a
protected list of its own), have no OWNER RIGHTS entry, and hold exactly the journal's entries, the service's among
them. Python's own list for a folder made with mode 0o700 fails all three; one test pins that list, because the
decision rests on it. Nothing here needs elevation, and no account but the current one is used.

Python's own list comes only with the fix for CVE-2024-4030 (gh-118486; see wardbook.journal). A Python without it
gives a folder made with mode 0o700 its parent's list like any other folder: there the assertions about Python's list
are skipped, and the assertions about the journal's rule still run and pass, but they cannot tell the old code from
the new, which had no defect there.

Elsewhere the same calls must leave mode 0o700, as before.
"""
import ctypes
import functools
import os
import platform
import re
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from wardbook import alerts, custody, journal, retention, scheduler, service, snapshot
from wardbook.codec import utc_now

WINDOWS = os.name == "nt"
SERVICE = "S-1-5-80-4201870738-1073500246-956226938-4047545481-1602554977"  # NT SERVICE\WardbookAudit
OWNER_RIGHTS = "OW"  # S-1-3-4 as the SDDL form names it
WAIT = 15
NO_PYTHON_LIST = "this Python does not apply an owner-only list for mode 0o700 on Windows"

if WINDOWS:
    from ctypes import wintypes

    _advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
                                              ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                              ctypes.POINTER(ctypes.c_void_p)]
    _advapi.GetNamedSecurityInfoW.restype = wintypes.DWORD
    _advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.c_void_p]
    _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    _advapi.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    _advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    _advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    _advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                            ctypes.POINTER(wintypes.DWORD)]
    _kernel.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]

    class _Attributes(ctypes.Structure):  # SECURITY_ATTRIBUTES
        _fields_ = [("length", wintypes.DWORD), ("descriptor", ctypes.c_void_p), ("inherit", wintypes.BOOL)]

    def _failed(what):
        return ctypes.WinError(ctypes.get_last_error(), what)

    def _descriptor(sddl):
        """The security descriptor an SDDL text names. The caller frees it with LocalFree."""
        made = ctypes.c_void_p()
        if not _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(made), None):
            raise _failed("the security descriptor " + sddl)
        return made

    def account(information=1):
        """The SID of the account the tests run as (TokenUser); with 4 (TokenOwner) the owner Windows gives to what it
        makes: the same, or Administrators in an elevated process."""
        token = wintypes.HANDLE()
        if not _advapi.OpenProcessToken(_kernel.GetCurrentProcess(), 0x8, ctypes.byref(token)):  # TOKEN_QUERY
            raise _failed("OpenProcessToken")
        try:
            size = wintypes.DWORD()
            _advapi.GetTokenInformation(token, information, None, 0, ctypes.byref(size))
            held = ctypes.create_string_buffer(size.value)
            if not _advapi.GetTokenInformation(token, information, held, size, ctypes.byref(size)):
                raise _failed("GetTokenInformation")
            text = wintypes.LPWSTR()
            sid = ctypes.cast(held, ctypes.POINTER(ctypes.c_void_p))[0]  # both begin with the pointer to the SID
            if not _advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
                raise _failed("ConvertSidToStringSidW")
            try:
                return text.value
            finally:
                _kernel.LocalFree(text)
        finally:
            _kernel.CloseHandle(token)

    def journal_rule():
        """The installer's journal rule in SDDL, and one entry for the account that runs the tests."""
        return f"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{SERVICE})(A;OICI;FA;;;{account()})"

    def make_folder(path, sddl):
        """A new folder with this access list from its creation, as the installer makes the journal folder."""
        made = _descriptor(sddl)
        try:
            if not _kernel.CreateDirectoryW(str(path), ctypes.byref(_Attributes(ctypes.sizeof(_Attributes), made, False))):
                raise _failed("CreateDirectoryW " + str(path))
        finally:
            _kernel.LocalFree(made)

    def set_rule(path, sddl):
        """Replace the access list of an existing folder. What is already in it keeps its own list."""
        made = _descriptor(sddl)
        try:
            if not _advapi.SetFileSecurityW(str(path), 4, made):  # DACL_SECURITY_INFORMATION
                raise _failed("SetFileSecurityW " + str(path))
        finally:
            _kernel.LocalFree(made)

    def access_list(path):
        """(the list is protected, i.e. inherits nothing; [(flags, rights, trustee) of each entry]) as
        GetNamedSecurityInfoW reports it, which is what Get-Acl and icacls show."""
        held = ctypes.c_void_p()
        code = _advapi.GetNamedSecurityInfoW(str(path), 1, 4, None, None, None, None, ctypes.byref(held))  # SE_FILE_OBJECT
        if code:
            raise ctypes.WinError(code, "GetNamedSecurityInfoW " + str(path))
        try:
            text = wintypes.LPWSTR()
            if not _advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(held, 1, 4, ctypes.byref(text), None):
                raise _failed("the SDDL form of " + str(path))
            try:
                sddl = text.value
            finally:
                _kernel.LocalFree(text)
        finally:
            _kernel.LocalFree(held)
        match = re.fullmatch(r"D:([A-Z]*)((?:\([^()]*\))+)", sddl)
        if not match:
            raise AssertionError(f"{path} has an access list this test cannot read: {sddl}")
        entries = []
        for entry in re.findall(r"\(([^()]*)\)", match.group(2)):
            kind, flags, rights, _, _, trustee = entry.split(";")
            if kind != "A":
                raise AssertionError(f"{path} has an entry that is not an allow entry: {sddl}")
            entries.append((flags, rights, trustee))
        return "P" in match.group(1), entries

    @functools.cache
    def python_protects_0o700():
        """Whether this Python gives a folder made with mode 0o700 a protected list of its own (the fix for
        CVE-2024-4030) rather than its parent's list: found once, by making one in a folder made without a mode."""
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp) / "parent"
            parent.mkdir()
            os.mkdir(parent / "probe", 0o700)
            return access_list(parent / "probe")[0]


def make_journal(root):
    """A journal as the installer leaves it: the folder with the journal rule, then identity.json and writer.lock."""
    if WINDOWS:
        make_folder(root, journal_rule())
    else:
        root.mkdir(mode=0o700)
    journal.init_files(root)


def give_journal_rule(root):
    """Put the journal rule on a journal folder that exists (a copied test journal). What is already in it keeps its
    own list; what is made in it from now on inherits the rule. Elsewhere than on Windows nothing is done."""
    if WINDOWS:
        set_rule(root, journal_rule())


class JournalRule:
    """The two assertions, for test cases that bring their own journal (tests.test_retention)."""

    def assertJournalRule(self, *paths, root=None):
        """Each path is private to the journal's principals: on Windows it inherits exactly the journal's entries;
        elsewhere a folder has mode 0o700 (a file's mode is not this module's subject)."""
        root = root or self.root
        for path in paths:
            with self.subTest(path=path.relative_to(root).as_posix()):
                if not WINDOWS:
                    if path.is_dir():
                        self.assertEqual(0o700, stat.S_IMODE(path.lstat().st_mode))
                    continue
                protected, entries = access_list(path)
                self.assertFalse(protected, f"a protected list of its own, not the journal's: {entries}")
                self.assertNotIn(OWNER_RIGHTS, [trustee for _, _, trustee in entries], entries)
                self.assertTrue(all("ID" in flags for flags, _, _ in entries), f"an entry that is not inherited: {entries}")
                expected = sorted((rights, trustee) for _, rights, trustee in access_list(root)[1])
                self.assertEqual(expected, sorted((rights, trustee) for _, rights, trustee in entries))
                self.assertIn(("0x1301bf", SERVICE), expected)  # the service's entry is what this is about

    def assertPythonList(self, path):
        """What Python leaves on a folder it makes with mode 0o700: on Windows the protected list of SYSTEM,
        Administrators and the owner, with nothing of the journal's rule; elsewhere mode 0o700."""
        if not WINDOWS:
            self.assertEqual(0o700, stat.S_IMODE(path.lstat().st_mode))
            return
        if not python_protects_0o700():
            with self.subTest("Python's own list"):  # skips this assertion only; the rest of the test runs
                self.skipTest(NO_PYTHON_LIST)
            return
        protected, entries = access_list(path)
        self.assertTrue(protected, entries)
        self.assertEqual([("OICI", "FA", "BA"), ("OICI", "FA", OWNER_RIGHTS), ("OICI", "FA", "SY")], sorted(entries))


class JournalCase(JournalRule, unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name).resolve()
        self.root = self.tmp / "journal"
        make_journal(self.root)


class Helpers(JournalCase):
    def test_subfolder_and_what_is_made_in_it(self):
        folder = self.root / "service-state"
        journal.subfolder(folder)
        (folder / "writer.lock").touch()
        (folder / "inventory").mkdir()
        self.assertJournalRule(folder, folder / "writer.lock")
        if WINDOWS:  # elsewhere nothing is inherited: folder's own 0o700 is what keeps others out
            self.assertJournalRule(folder / "inventory")

    def test_subfolder_leaves_an_existing_folder_as_it_is(self):
        # An installation made before this change: the folder exists with Python's own list. It is not rewritten.
        folder = self.root / "service-state"
        os.mkdir(folder, 0o700)
        self.assertPythonList(folder)
        journal.subfolder(folder, exist_ok=True)
        self.assertPythonList(folder)
        with self.assertRaises(FileExistsError):
            journal.subfolder(folder)
        (self.root / "a-file").write_bytes(b"")
        with self.assertRaises(FileExistsError):
            journal.subfolder(self.root / "a-file", exist_ok=True)
        with self.assertRaises(FileNotFoundError):
            journal.subfolder(self.root / "missing" / "below")

    @unittest.skipUnless(WINDOWS, "the access list Python writes on Windows")
    def test_mode_0o700_is_what_leaves_the_service_out(self):
        # The observation the helpers rest on, on the running Python: with mode 0o700 a folder gets Python's
        # protected list, by every route; without a mode it inherits. A Python that changes either fails here, but for
        # one that never had that list (without the fix for CVE-2024-4030), where there is nothing to pin.
        if not python_protects_0o700():
            self.skipTest(NO_PYTHON_LIST)
        os.mkdir(self.root / "os", 0o700)
        (self.root / "path").mkdir(mode=0o700)
        made = Path(tempfile.mkdtemp(prefix="made-", dir=self.root))
        with tempfile.TemporaryDirectory(prefix="temp-", dir=self.root) as name:
            for folder in (self.root / "os", self.root / "path", made, Path(name)):
                self.assertPythonList(folder)
                self.assertNotIn(SERVICE, [trustee for _, _, trustee in access_list(folder)[1]])
        (self.root / "os" / "file").write_bytes(b"")
        self.assertEqual(["BA", OWNER_RIGHTS, "SY"], sorted(t for _, _, t in access_list(self.root / "os" / "file")[1]))
        os.mkdir(self.root / "plain")
        self.assertJournalRule(self.root / "plain")

    def test_workspace_content_keeps_the_journals_rule_when_renamed_into_the_journal(self):
        with journal.workspace(self.root, "retention-") as name:
            work = Path(name)
            self.assertEqual((self.root, True), (work.parent, work.name.startswith("retention-")))
            self.assertJournalRule(work)
            journal.subfolder(work / "signed")
            (work / "signed" / "manifest.json").write_bytes(b"{}")
            (work / "000000000001.seg").write_bytes(b"segment")
            os.rename(work / "signed", self.root / "000000000001.retired")
            os.rename(work / "000000000001.seg", self.root / "000000000001.seg")
            (work / "left-behind").write_bytes(b"")
        self.assertFalse(work.exists())
        self.assertJournalRule(self.root / "000000000001.retired", self.root / "000000000001.retired" / "manifest.json",
                               self.root / "000000000001.seg")

    def test_workspace_is_removed_when_the_block_fails(self):
        class Crash(BaseException):
            pass
        with self.assertRaises(Crash):
            with journal.workspace(self.root, "rehydrate-") as name:
                (Path(name) / "partial").write_bytes(b"x")
                raise Crash()
        self.assertFalse(Path(name).exists())
        self.assertEqual(["identity.json", "writer.lock"], sorted(p.name for p in self.root.iterdir()))

    @unittest.skipUnless(WINDOWS, "journal.workspace makes and removes the folder itself only on Windows")
    def test_a_failed_removal_never_replaces_the_blocks_exception_and_is_never_silent(self):
        # A file held open in the workspace cannot be deleted on Windows, so the removal fails for real.
        def held(name):
            handle = (Path(name) / "held").open("wb")
            self.addCleanup(handle.close)  # runs before the test folder is removed
            return handle
        with self.assertRaises(KeyError) as raised:
            with journal.workspace(self.root, "retention-") as name:
                held(name)
                raise KeyError("the block failed")
        self.assertEqual(("the block failed",), raised.exception.args)
        notes = getattr(raised.exception, "__notes__", [])
        self.assertEqual(1, len(notes), notes)
        self.assertTrue(notes[0].startswith("removal of the workspace "), notes)
        self.assertIn("PermissionError", notes[0])
        with self.assertRaises(PermissionError):
            with journal.workspace(self.root, "retention-") as name:
                held(name)
        # Gone before its removal: reported, not passed over (TemporaryDirectory says nothing; see journal.workspace).
        with self.assertRaises(FileNotFoundError):
            with journal.workspace(self.root, "retention-") as name:
                os.rmdir(name)
        with self.assertRaises(KeyError) as raised:
            with journal.workspace(self.root, "retention-") as name:
                os.rmdir(name)
                raise KeyError("the block failed")
        self.assertIn("FileNotFoundError", raised.exception.__notes__[0])

    def test_elsewhere_than_on_windows_the_calls_are_the_old_ones(self):
        # Run on Windows too, with the module told that it is not there: the folders then show Python's own list,
        # which only mode 0o700 leaves, so the other platforms still get mode 0o700 from both helpers.
        class Elsewhere:
            name = "posix"

            def __getattr__(self, attribute):
                return getattr(os, attribute)
        with patch.object(journal, "os", Elsewhere()):
            journal.subfolder(self.root / "state")
            journal.subfolder(self.root / "state", exist_ok=True)
            with journal.workspace(self.root, "retention-") as name:
                self.assertIsInstance(name, str)
                self.assertEqual((self.root, True), (Path(name).parent, Path(name).name.startswith("retention-")))
                self.assertPythonList(Path(name))
                (Path(name) / "left-behind").write_bytes(b"")
        self.assertPythonList(self.root / "state")
        self.assertFalse(Path(name).exists())

    def test_two_workspaces_have_different_names(self):
        with journal.workspace(self.root, "retention-") as one, journal.workspace(self.root, "retention-") as two:
            self.assertNotEqual(one, two)


class CallSites(JournalCase):
    """Each state folder, made by the code that makes it in an installation."""

    def test_service_state_made_by_a_recorded_failure(self):
        service.record_failure(self.root, "the coordinator failed")
        state = self.root / "service-state"
        self.assertJournalRule(state, state / "status.json")

    def test_service_state_made_by_the_service(self):
        from tests.test_service import make_cfg
        stop, ready, outcome = threading.Event(), threading.Event(), {}
        args = SimpleNamespace(journal=self.root, config=self.tmp / "c.toml", config_signers=self.tmp / "s")

        def collector(root, name, epoch, cfg, seconds, *, stop=None, **kw):
            stop.wait(WAIT)
            return {"gap_reason": None, "accepted": 0}

        cfg = make_cfg({"security": {"epoch": "e.1", "path": "p", "utc_offset": "+00:00"}})

        def target():
            try:
                with patch("wardbook.service.config.load", return_value=cfg), \
                        patch("wardbook.service.watch_windows", collector), \
                        patch("wardbook.service.watch_dpkg", collector), patch("wardbook.service.watch_audit", collector):
                    outcome["result"] = service.serve(args, stop, ready=ready.set)
            except BaseException as exc:  # reported back to the test thread, never swallowed
                outcome["error"] = exc
        thread = threading.Thread(target=target, daemon=True)
        thread.start()
        try:
            self.assertTrue(ready.wait(WAIT), outcome)
            state = self.root / "service-state"
            self.assertJournalRule(state, state / "writer.lock", state / "status.json")
        finally:
            stop.set()
            thread.join(WAIT)
        self.assertFalse(thread.is_alive(), "service did not stop")
        self.assertNotIn("error", outcome)

    def test_service_state_made_by_write_snapshot(self):
        from tests.test_snapshot import OFFLINE, local_paths, make_cfg
        out = self.tmp / "panel"
        out.mkdir()
        state = self.root / "service-state"
        with patch("wardbook.snapshot.acl_check"), local_paths(), patch.dict(snapshot.PROVIDERS, OFFLINE), \
                patch.dict(snapshot.JOURNALED, clear=True):
            # Before the service ever ran the command refuses (no status), but it has made the folder by then.
            with self.assertRaisesRegex(snapshot.Failed, "status file is missing"):
                snapshot.write_once(self.root, out, make_cfg())
            self.assertJournalRule(state, state / "writer.lock")
            now = utc_now()
            service.write_status(state, {"schema": 1, "phase": "running", "pid": 1, "started": now, "updated": now,
                                         "config": "a" * 64, "components": {}})
            self.assertEqual(1, snapshot.write_once(self.root, out, make_cfg())["sequence"])
        self.assertJournalRule(state, state / "writer.lock", state / "status.json", state / snapshot.STATE)

    def test_alerts_state(self):
        with alerts.alert_lock(self.root):
            pass
        state = self.root / "alerts-state"
        self.assertJournalRule(state, state / "writer.lock")

    def test_jobs_state_and_the_worker_folder_that_stays_on_tempfile(self):
        state = scheduler.scheduler_state(self.root)
        self.assertEqual(self.root / "jobs-state", state)
        self.assertJournalRule(state, state / "writer.lock")
        # The job's own folder is made by tempfile on purpose (scheduler.run_due): it keeps Python's list.
        seen = []

        def dispatch(cfg, spec, name, run, args, state, runner):
            self.assertEqual(state, runner.directory.parent)
            self.assertPythonList(runner.directory)
            seen.append(runner.directory.name)
            return {}, []
        cfg = SimpleNamespace(revision="a" * 64, profile=platform.system().lower(), pins={}, jobs={
            "a": {"kind": "inventory", "interval_seconds": 3600, "timeout_seconds": 60, "scope_id": "s1"}})
        args = SimpleNamespace(journal=self.root, config=self.tmp / "c.toml", config_signers=self.tmp / "s")
        with patch("wardbook.scheduler.dispatch", dispatch):
            result = scheduler.run_due(args, cfg)
        self.assertEqual("completed", result["jobs"][0]["status"], result)
        self.assertEqual(1, len(seen))
        self.assertTrue(seen[0].startswith("worker-"))

    def test_delivery_state(self):
        exchange, vault = self.tmp / "exchange", self.tmp / "vault"
        custody.provision(self.root / journal.META, exchange, vault)
        result = custody.offer(self.root, exchange, self.tmp / "no-receipt-is-read")
        self.assertEqual(0, result["uploaded_segments"])
        state = self.root / "delivery-state"
        self.assertJournalRule(state, state / "writer.lock")

    def test_retention_maintenance(self):
        with retention.maintenance(self.root):
            pass
        state = self.root / "retention-maintenance"
        self.assertJournalRule(state, state / "writer.lock")


if __name__ == "__main__":
    unittest.main()
