"""The desktop notifier: reads notices.json from the panel folder and shows desktop notices (soon-release plan, 6.3).

Started as `pythonw -I -B -m wardbook notifier --feed <panel folder>` (or `-m wardbook.notifier`); wardbook/__main__.py
hands the notifier subcommand over before its own imports, so neither control, windows_controls nor subprocess is
loaded. It starts no child process ever: from pythonw each child console program flashes a window. The owner and
access lists are read through advapi32, reparse points through os.lstat, elevation through shell32.IsUserAnAdmin,
and the tray, the interrupt window, the message loop and "Open panel" through user32 and shell32, all by ctypes with
every signature declared (SIGNATURES) and the API object injected (load_api), so tests run against fakes.

Every cycle (a WM_TIMER every 15 seconds inside the GetMessageW loop of the thread that owns the windows):
1. check every folder above the panel folder, to the drive root, with Assert-Protected's rules and $replaceMask
   (inherit-only entries skipped), then the panel folder and notices.json with $writeMask (inherit-only judged); a
   reparse point, a foreign owner, another entry type, a null list or any other allow entry with a bit of the mask
   refuses;
2. read at most 256 KiB and parse strictly (doc): no unknown key, integers that are not booleans, every string capped,
   and title, done, not_done and undo equal to the fixed texts built into this program (alerts.RULES, notices.TEXTS);
   a parse failure is retried once after 1 second (a replace in progress) before it is a failure;
3. the order: the highest seq seen is kept in %LOCALAPPDATA%\\Wardbook\\notifier-state.json, the only file written
   here. A lower seq is accepted and adopted, with one notice "the feed sequence went back (N after M); order check
   restarted" (owner's decision, a departure from plan 6.3: a lower seq can only come from a writer of the checked
   folders, whom the plan does not defend against, or from a new journal; refusing it protected nothing in scope and
   let user-level code blind the notifier for ever through the state file). A deleted or unreadable state file says
   "state reset; order check restarted" once; a first start (no Wardbook folder yet) says nothing.

Freshness is judged by the notifier's own clock (time.monotonic): a feed is new when its seq differs from the one this
run last accepted, or, for the first feed after a start, when it is above the highest seq kept from before. The same
seq read after a start is the last known feed, not a current one. No new feed for 120 seconds (from the last new feed,
or from the start): one "wardbook has stopped reporting". Times shown are the feed's own `written`, labelled UTC.

What the owner sees: interrupt is a balloon with the error icon and a small always-on-top window with one button,
"Open panel", repeated every critical_repeat_minutes while the id stays open; notify is one balloon; digest gives at
most one "N new items in the panel" a day, and an item is marked only when a digest notice that counts it goes out.
More than one alert due in a cycle is one summary "N alerts; the most severe: <title>" (the window lists the titles),
never balloons replacing each other. During the quiet start only interrupt and "stopped reporting" show. The alerts
status is read first: anything but "collected" is "alerts not evaluated", never "nothing open". not_listed is said in
the digest and the tooltip. "Open panel" (the button, or a click on the tray icon) opens <panel folder>\\panel.html,
where the installer puts it, only after the same checks on the page file with the administrators' writers (the
installer gives the service no write on it); otherwise it shows the fixed check-failed sentence.

A failed start (window class, window, timer, the first tray add) raises: the process ends with exit code 1. A later
failed tray call is kept and retried each cycle with the notices it carries; FAILED_CYCLES cycles in a row out of date
end the process with exit code 1. The icon is removed on every exit path. The sign-in task restarts the notifier when
it exits with code 1.

The feed on disk at a start is the last known feed, not a current one, unless its seq is above the kept one AND it was
written within START_FRESH seconds by the wall clock: then its interrupts still show at once, marked "(last known feed,
written HH:MM UTC)", while notify and digest wait for a new feed ("stopped reporting" covers them if none comes).
A readable feed that is not this program's (another version, or texts that are not the built-in ones) is shown as
MISMATCH, never as the failed ownership check; it stays in the tooltip and "stopped reporting" follows after 120 s.

Limits: Microsoft's NOTIFYICONDATAW page says a new balloon is queued, not replaced, and Windows 11 shows balloons as
transient banners that are not kept in the Notification Center, so a notify shown while the owner is away is lost;
only the interrupt window persists.

UNVERIFIED on a real desktop until the test machine: the window class, the tray, the balloons, the message loop and
the retry of failed tray calls across an Explorer restart (checklist row 11.10), and the owner Windows gives a file
made by the virtual service account (row 11.11).
"""
import argparse
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import functools
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time
import types

from . import alerts, notices

CYCLE = 15
STOPPED_AFTER = 120  # seconds of the notifier's own clock without a new feed before "stopped reporting"
RETRY_AFTER = 1.0  # parse retry delay (a replace in progress)
# The first feed after a start is new only if written within this window of the wall clock (the writer rewrites at
# least every 60 s, so a live feed is younger than 120 + 60 s); a feed from the future by more than START_AHEAD (a
# clock set back) is not. A clock error only delays "new" until the next seq, at most about 60 s.
START_FRESH, START_AHEAD = STOPPED_AFTER + 60, 60
FAILED_CYCLES = 8  # consecutive cycles with a failed tray call before the process ends (8 x 15 s = 2 minutes)
MAX_BYTES = notices.MAX_BYTES
MAX_SEQ = 9007199254740991
STATE_NAME = "notifier-state.json"
PAGE = "panel.html"  # Install-Wardbook.ps1: <PanelDirectory>\panel.html
TIERS = tuple(notices.TIER_ORDER)
NOTIFIED = ("no", "unknown", "yes")
BALLOON_TITLE, BALLOON_TEXT, TIP, WINDOW_TITLE, WINDOW_TEXT = 63, 255, 127, 100, 400

# Assert-Protected (Manage-WardbookService.ps1:89-125): the writers, the masks, and the SIDs skipped by rule.
SYSTEM = "S-1-5-18"
ADMINS = "S-1-5-32-544"
TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
SERVICE = "S-1-5-80-" + "-".join(map(str, struct.unpack(
    "<5I", hashlib.sha1("WARDBOOKAUDIT".encode("utf-16-le")).digest())))  # Install-Wardbook.ps1:268
OWNER_RIGHTS, CREATOR_OWNER, CREATOR_GROUP = "S-1-3-4", "S-1-3-0", "S-1-3-1"
WRITE_MASK, REPLACE_MASK = 0x500D0156, 0x100D0040  # Manage-WardbookService.ps1:82, 84
FILE_WRITERS = frozenset({SYSTEM, ADMINS, TRUSTED_INSTALLER, SERVICE})  # the panel folder and notices.json
FOLDER_WRITERS = frozenset({SYSTEM, ADMINS, TRUSTED_INSTALLER})  # every folder above
PAGE_WRITERS = FOLDER_WRITERS  # panel.html: Install-Wardbook.ps1:277-278 gives the service no write on it
ALLOW, DENY = 0, 1
INHERIT_ONLY_ACE = 0x08  # PropagationFlags.InheritOnly, the only flag Assert-Protected skips (line 110)
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

# The fixed texts.
CHECK_FAILED = "the notice file failed its ownership or access check"
PAGE_CHECK_FAILED = "the panel page failed its ownership or access check; it was not opened"
UNREADABLE = "the notice file could not be read; it is retried"
STATE_RESET = "state reset; order check restarted"
WENT_BACK = "wardbook: the feed sequence went back ({seq} after {highest}); order check restarted"
NOT_EVALUATED = "Alerts not evaluated; the panel shows what was recorded."
STOPPED_TITLE = "wardbook has stopped reporting"
STOPPED = "wardbook has stopped reporting (last feed written {written})"
STOPPED_NONE = "wardbook has stopped reporting (no feed accepted since this start)"
HELD_NOT_SHOWN = "{count} alert{s} in the last feed {were} not shown; open the panel"
GROUP = "{count} alerts; the most severe: {title}"
DIGEST = "{count} new item{s} in the panel"
NOT_LISTED = " ({count} more not listed; open the panel)"
OPEN_FAILED = "the panel page could not be opened (ShellExecute code {code})"
MISMATCH = ("the notice file does not match this notifier's version; after an upgrade, sign out and in. If no "
            "upgrade was made, treat it as tampering.")
LAST_KNOWN = " (last known feed, written {written})"
TIP_REFUSED = {CHECK_FAILED: "NOTICE FILE FAILED ITS CHECK", MISMATCH: "NOTICE FILE IS ANOTHER VERSION: sign out and in"}
TIP_UNREADABLE = "NOTICE FILE UNREADABLE"
TIP_NONE = "NO ACCEPTED FEED since this start"
TIP_STOPPED = "NO NEW FEED since {written}, feed #{seq}"
TIP_COUNTS = "{open} open ({critical} critical, {high} high), feed #{seq} written {written}"
TIP_UNEVALUATED = "alerts not evaluated, feed #{seq} written {written}"
TIP_STALE = "last known: {main}; no new feed since this start"
TIP_BACK = "sequence went back ({seq} after {highest})"
TIP_UNSAVED = "order state not saved"


class Reject(Exception):
    """A cycle's feed was refused; the text is shown once per distinct reason and never quotes the content."""


class Mismatch(Reject):
    """A readable feed that is not this program's (another version, or forged texts): shown as MISMATCH."""


# -- the access-list rules, on raw entries --------------------------------------------------------------------------


def check_entries(owner, entries, mask, writers, inherit_only_skipped):
    """One object's problem per the Assert-Protected rules, or None. entries: (type, sid, access mask, inherit only)
    in ACL order; None means no access list (everyone has full control)."""
    if owner not in writers:
        return f"owner {owner} may not write it"
    if entries is None:
        return "it has no access list, so everyone has full control"
    for kind, sid, bits, inherit_only in entries:
        if kind not in (ALLOW, DENY):
            return f"unexpected access entry type {kind}"
        if kind == DENY or sid in writers or sid in (CREATOR_OWNER, CREATOR_GROUP):
            continue
        if sid == OWNER_RIGHTS and owner in writers:
            continue
        if inherit_only_skipped and inherit_only:
            continue
        if bits & mask:
            return f"{sid} may {bits & mask:#x}"
    return None


# -- the Win32 API, declared and injected ---------------------------------------------------------------------------

DACL_SECURITY_INFORMATION = 4
OWNER_SECURITY_INFORMATION = 1
SE_FILE_OBJECT = 1
ACL_SIZE_INFORMATION = 2

WINFUNCTYPE = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
LRESULT = ctypes.c_ssize_t


class ACL_SIZE_INFORMATION_STRUCT(ctypes.Structure):
    _fields_ = [("AceCount", wintypes.DWORD), ("AclBytesInUse", wintypes.DWORD),
                ("AclBytesFree", wintypes.DWORD)]


class ACE_HEADER(ctypes.Structure):
    _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte), ("AceSize", wintypes.WORD)]


class ACCESS_ACE(ctypes.Structure):
    _fields_ = [("Header", ACE_HEADER), ("Mask", wintypes.DWORD)]  # the SID follows (SidStart)


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8)]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT),
                ("uFlags", wintypes.UINT), ("uCallbackMessage", wintypes.UINT), ("hIcon", wintypes.HICON),
                ("szTip", wintypes.WCHAR * 128), ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD),
                ("szInfo", wintypes.WCHAR * 256), ("uTimeoutOrVersion", wintypes.UINT),
                ("szInfoTitle", wintypes.WCHAR * 64), ("dwInfoFlags", wintypes.DWORD), ("guidItem", GUID),
                ("hBalloonIcon", wintypes.HICON)]


WNDPROC = WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]


class MSG(ctypes.Structure):
    _fields_ = [("hWnd", wintypes.HWND), ("message", wintypes.UINT), ("wParam", wintypes.WPARAM),
                ("lParam", wintypes.LPARAM), ("time", wintypes.DWORD), ("pt", wintypes.POINT),
                ("lPrivate", wintypes.DWORD)]


W = wintypes
# Every function this module calls: (restype, argtypes). Handles are pointer-sized (64-bit), never the default int.
SIGNATURES = {
    "advapi32": {
        "GetNamedSecurityInfoW": (W.DWORD, [W.LPCWSTR, ctypes.c_int, W.DWORD, ctypes.POINTER(ctypes.c_void_p),
                                            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
                                            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p)]),
        "GetAclInformation": (W.BOOL, [ctypes.c_void_p, ctypes.c_void_p, W.DWORD, ctypes.c_int]),
        "GetAce": (W.BOOL, [ctypes.c_void_p, W.DWORD, ctypes.POINTER(ctypes.c_void_p)]),
        "ConvertSidToStringSidW": (W.BOOL, [ctypes.c_void_p, ctypes.POINTER(W.LPWSTR)]),
    },
    "kernel32": {
        "LocalFree": (ctypes.c_void_p, [ctypes.c_void_p]),
        "GetModuleHandleW": (W.HMODULE, [W.LPCWSTR]),
    },
    "shell32": {
        "IsUserAnAdmin": (W.BOOL, []),
        "Shell_NotifyIconW": (W.BOOL, [W.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]),
        "ShellExecuteW": (W.HINSTANCE, [W.HWND, W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, ctypes.c_int]),
    },
    "user32": {
        "RegisterClassW": (W.ATOM, [ctypes.POINTER(WNDCLASSW)]),
        "CreateWindowExW": (W.HWND, [W.DWORD, W.LPCWSTR, W.LPCWSTR, W.DWORD, ctypes.c_int, ctypes.c_int,
                                     ctypes.c_int, ctypes.c_int, W.HWND, W.HMENU, W.HINSTANCE, W.LPVOID]),
        "DefWindowProcW": (LRESULT, [W.HWND, W.UINT, W.WPARAM, W.LPARAM]),
        "ShowWindow": (W.BOOL, [W.HWND, ctypes.c_int]),
        "SetWindowTextW": (W.BOOL, [W.HWND, W.LPCWSTR]),
        "SetTimer": (ctypes.c_size_t, [W.HWND, ctypes.c_size_t, W.UINT, ctypes.c_void_p]),
        "GetMessageW": (W.BOOL, [ctypes.POINTER(MSG), W.HWND, W.UINT, W.UINT]),
        "TranslateMessage": (W.BOOL, [ctypes.POINTER(MSG)]),
        "DispatchMessageW": (LRESULT, [ctypes.POINTER(MSG)]),
        "PostQuitMessage": (None, [ctypes.c_int]),
        "RegisterWindowMessageW": (W.UINT, [W.LPCWSTR]),
        "LoadIconW": (W.HICON, [W.HINSTANCE, W.LPCWSTR]),
        "LoadCursorW": (W.HANDLE, [W.HINSTANCE, W.LPCWSTR]),
    },
}


@functools.cache
def load_api():
    """The four DLLs as private WinDLL instances (not the shared ones), with every signature in SIGNATURES."""
    api = types.SimpleNamespace()
    for dll, functions in SIGNATURES.items():
        library = ctypes.WinDLL(dll, use_last_error=True)
        for name, (restype, argtypes) in functions.items():
            function = getattr(library, name)
            function.restype, function.argtypes = restype, argtypes
        setattr(api, dll, library)
    return api


def security(path, api):
    """(owner SID, [(type, sid, mask, inherit only)] or None) of one object, read without elevation. An entry of
    another type is listed by its type only (its layout differs; check_entries refuses it)."""
    a, local_free = api.advapi32, api.kernel32.LocalFree
    owner_ptr, dacl_ptr, sd = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    code = a.GetNamedSecurityInfoW(str(path), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                   ctypes.byref(owner_ptr), None, ctypes.byref(dacl_ptr), None, ctypes.byref(sd))
    if code:
        raise OSError(f"GetNamedSecurityInfoW failed ({code}) on {Path(path).name}")
    try:
        owner = sid_text(a, local_free, owner_ptr, "the owner's SID could not be read")
        if not dacl_ptr.value:
            return owner, None
        size = ACL_SIZE_INFORMATION_STRUCT()
        if not a.GetAclInformation(dacl_ptr, ctypes.byref(size), ctypes.sizeof(size), ACL_SIZE_INFORMATION):
            raise OSError("GetAclInformation failed")
        entries = []
        for index in range(size.AceCount):
            ace = ctypes.c_void_p()
            if not a.GetAce(dacl_ptr, index, ctypes.byref(ace)):
                raise OSError("GetAce failed")
            header = ACE_HEADER.from_address(ace.value)
            if header.AceType not in (ALLOW, DENY):
                entries.append((header.AceType, None, 0, False))
                continue
            bits = ACCESS_ACE.from_address(ace.value).Mask
            sid = sid_text(a, local_free, ctypes.c_void_p(ace.value + ctypes.sizeof(ACCESS_ACE)),
                           "an access entry's SID could not be read")
            entries.append((header.AceType, sid, bits, bool(header.AceFlags & INHERIT_ONLY_ACE)))
        return owner, entries
    finally:
        local_free(sd)


def sid_text(a, local_free, pointer, failure):
    name = wintypes.LPWSTR()
    if not a.ConvertSidToStringSidW(pointer, ctypes.byref(name)):
        raise OSError(failure)
    try:
        return name.value
    finally:
        local_free(name)


def refused(path, mask, writers, inherit_only_skipped, api):
    """The refusal text of one object, or None. A reparse point refuses before its list is read."""
    try:
        info = os.lstat(path)
    except OSError as exc:
        return f"{path} cannot be read ({exc.strerror or exc})"
    if getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        return f"{path} is a reparse point"
    try:
        owner, entries = security(path, api)
    except OSError as exc:
        return str(exc)
    return check_entries(owner, entries, mask, writers, inherit_only_skipped)


def check_objects(feed, leaf, leaf_writers, api):
    """The first refused object: every folder above the panel folder (drive root first), the panel folder, the leaf."""
    feed = Path(os.path.abspath(feed))  # as Assert-Ancestors does with GetFullPath
    for folder in reversed(feed.parents):
        problem = refused(folder, REPLACE_MASK, FOLDER_WRITERS, True, api)
        if problem:
            return problem
    return (refused(feed, WRITE_MASK, FILE_WRITERS, False, api)
            or refused(feed / leaf, WRITE_MASK, leaf_writers, False, api))


def check_feed(feed, api):
    return check_objects(feed, notices.NAME, FILE_WRITERS, api)


def check_page(feed, api):
    return check_objects(feed, PAGE, PAGE_WRITERS, api)


def elevated(api):
    return bool(api.shell32.IsUserAnAdmin())


# -- the feed -------------------------------------------------------------------------------------------------------

ENTRY_KEYS = frozenset({"id", "tier", "rule", "title", "happened", "done", "not_done", "undo", "windows_notified"})
DOC_KEYS = frozenset({"type", "seq", "written", "heartbeat", "journal_tip", "quiet_until", "critical_repeat_minutes",
                      "alerts", "counts", "open"})
TIP_KEYS = frozenset({"sequence", "digest"})
COUNT_KEYS = frozenset({"open", "critical", "high", "acknowledged", "not_listed"})
HEX = frozenset("0123456789abcdef")


def moment(value):
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else None


def number(value, low, high):
    return type(value) is int and low <= value <= high  # a bool is not an integer here


def text(value, most):
    return isinstance(value, str) and len(value) <= most


def hexa(value, most):
    return text(value, most) and bool(value) and set(value) <= HEX


def doc(raw):
    """The validated feed document. Reject (UNREADABLE) when it is not a readable feed: not JSON, a key missing, a
    value of the wrong type or out of bounds. Mismatch (MISMATCH) when it is readable but not this program's: another
    wardbook-notice type, a key this program does not know, an unknown status, tier, rule or windows_notified value,
    or fixed texts that are not the ones built in. The first is retried as a replace in progress; the second is what
    a newer (or older) writer, or a forger who can write the panel folder, produces."""
    try:
        value = json.loads(raw)
    except ValueError:
        raise Reject(UNREADABLE) from None
    if not isinstance(value, dict) or not isinstance(value.get("type"), str):
        raise Reject(UNREADABLE)
    if value["type"] != notices.TYPE:
        raise (Mismatch(MISMATCH) if value["type"].startswith("wardbook-notice-") else Reject(UNREADABLE))
    if not DOC_KEYS <= set(value):
        raise Reject(UNREADABLE)
    newer = set(value) != DOC_KEYS
    tip, counts, entries, quiet, status = (value["journal_tip"], value["counts"], value["open"], value["quiet_until"],
                                           value["alerts"])
    if not (number(value["seq"], 1, MAX_SEQ) and number(value["critical_repeat_minutes"], 15, 1440)
            and moment(value["written"]) and moment(value["heartbeat"])
            and isinstance(tip, dict) and TIP_KEYS <= set(tip) and number(tip["sequence"], 0, MAX_SEQ)
            and hexa(tip["digest"], 128) and text(status, 40)
            and isinstance(entries, list) and len(entries) <= notices.LISTED and (quiet is None or moment(quiet))):
        raise Reject(UNREADABLE)
    newer |= set(tip) != TIP_KEYS or status not in notices.STATUSES
    if status == "collected":
        if not (isinstance(counts, dict) and COUNT_KEYS <= set(counts)
                and all(number(counts[k], 0, 10**9) for k in COUNT_KEYS)):
            raise Reject(UNREADABLE)
        newer |= set(counts) != COUNT_KEYS
    elif status in notices.STATUSES and (counts is not None or entries):
        raise Reject(UNREADABLE)
    for entry in entries:
        if not (isinstance(entry, dict) and ENTRY_KEYS <= set(entry) and hexa(entry["id"], 64)
                and text(entry["tier"], 40) and text(entry["happened"], notices.SHOWN)
                and all(text(entry[k], 400) for k in ("rule", "title", "done", "not_done", "undo"))
                and (entry["windows_notified"] is None or text(entry["windows_notified"], 40))):
            raise Reject(UNREADABLE)
        rule = entry["rule"]
        newer |= (set(entry) != ENTRY_KEYS or entry["tier"] not in TIERS
                  or (entry["windows_notified"] is not None and entry["windows_notified"] not in NOTIFIED)
                  or rule not in notices.TEXTS or rule not in alerts.RULES or entry["title"] != alerts.RULES[rule][0]
                  or (entry["done"], entry["not_done"], entry["undo"]) != notices.TEXTS[rule])
    if newer:
        raise Mismatch(MISMATCH)
    return value


def read_feed(path, sleep=time.sleep):
    """The parsed feed; one retry after RETRY_AFTER when the parse fails (a replace in progress), then Reject."""
    with open(path, "rb") as src:
        raw = src.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise Reject(f"the notice file is over {MAX_BYTES} bytes")
    try:
        return doc(raw)
    except Mismatch:
        raise  # readable, so not a replace in progress
    except Reject:
        sleep(RETRY_AFTER)
        with open(path, "rb") as src:
            raw = src.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise Reject(f"the notice file is over {MAX_BYTES} bytes") from None
        return doc(raw)


def shown(value, most):
    """Event text as the notifier shows it: escaped again here (notices.units; newlines included, the writer is not
    relied on) and cut to `most` code points, marked "…"; an escape is never cut in half."""
    parts = notices.units(value)
    whole, size = notices.clip(parts, most)
    if size == sum(map(len, parts)):
        return whole
    return notices.clip(parts, most - 1)[0] + "…"


def utc(value):
    return moment(value).strftime("%H:%M UTC")


# -- state ----------------------------------------------------------------------------------------------------------


def state_path(base):
    return Path(base) / "Wardbook" / STATE_NAME


def load_state(base):
    """(highest seq or None, how): "kept"; "first" when there is no Wardbook folder yet (a first start); "reset" when
    the folder is there but the file is missing, unreadable or out of range (deleted or damaged)."""
    path = state_path(base)
    if not path.parent.is_dir():
        return None, "first"
    try:
        value = json.loads(path.read_bytes()).get("seq")
    except (OSError, ValueError, AttributeError):
        return None, "reset"
    return (value, "kept") if number(value, 1, MAX_SEQ) else (None, "reset")


def save_state(base, seq):
    path = state_path(base)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    with temp.open("wb") as out:
        out.write(json.dumps({"seq": seq}).encode("ascii"))
        out.flush()
        os.fsync(out.fileno())
    os.replace(temp, path)


# -- the cycle ------------------------------------------------------------------------------------------------------


class Notifier:
    """The checks, the read and the notices of one cycle; shows through `tray` (Desktop, or a fake in tests)."""

    def __init__(self, feed, state_dir=None, tray=None, api=None, clock=time.monotonic, wall=time.time,
                 sleep=time.sleep):
        self.feed = Path(os.path.abspath(feed))
        self.state_dir = Path(state_dir) if state_dir else Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
        self.tray, self.api, self.clock, self.wall, self.sleep = tray, api, clock, wall, sleep
        self.loaded, how = load_state(self.state_dir)
        self.highest = self.loaded
        self.say_reset = how == "reset"
        self.started = clock()
        self.last_seq = None  # the seq this run last accepted
        self.accepted_at = None  # own clock when this run last saw a new feed
        self.document = None  # the last accepted feed
        self.back = None  # (seq, highest) of the last "went back", in the tooltip until the next new feed
        self.save_error = None  # the last failed state write; the order stays in memory, the tooltip says so
        self.shown = {}  # alert id -> own-clock time last shown ("status": the not-evaluated notice)
        self.digest_day = None  # the UTC date of the last digest notice
        self.held_count = 0  # notify and digest items of the last (not new) feed held and never shown
        self.stopped = False  # "stopped reporting" already shown for this episode
        self.reason = None  # the last refusal shown, not shown again while it stays the same
        self.refusal = None  # this cycle's refusal text, for the tooltip
        self.results, self.pending, self.window = [], [], None

    def cycle(self):
        """One cycle: the checks, the read, the notices, the tooltip. Returns what was shown, as (kind, detail)."""
        self.results, self.pending, self.window = [], [], None
        if self.say_reset:
            self.say_reset = False
            self.note("reset", "wardbook", STATE_RESET)
        problem = check_feed(self.feed, self.api)
        text_shown, document = CHECK_FAILED, None
        if problem is None:
            try:
                document = read_feed(self.feed / notices.NAME, self.sleep)
            except Reject as exc:
                problem = text_shown = str(exc)
            except OSError as exc:
                problem = text_shown = f"{UNREADABLE} ({exc.strerror or type(exc).__name__})"
        self.refusal = text_shown if problem is not None else None  # in the tooltip while it lasts
        if problem is not None:
            self.refuse(problem, text_shown)
        else:
            self.accept(document)
        self.stopped_reporting()
        self.flush()
        self.tray.tooltip(self.tooltip())
        return self.results

    def note(self, kind, title, body, error=False):
        self.pending.append((title, body, error))
        self.results.append((kind, body))

    def refuse(self, reason, body):
        """One notice per distinct reason (a reason never carries a changing number); never the content."""
        if reason != self.reason:
            self.reason = reason
            self.note("refused", "wardbook", body, error=True)

    def accept(self, document):
        self.reason = None
        seq = document["seq"]
        if self.last_seq is None:  # the first feed of this run: new only above the kept seq AND recently written
            age = self.wall() - moment(document["written"]).timestamp()
            new = self.loaded is not None and seq > self.loaded and -START_AHEAD <= age <= START_FRESH
        else:  # later: any change of seq is a write seen live
            new = seq != self.last_seq
        if self.highest is not None and seq < self.highest:
            self.back = (seq, self.highest)
            self.note("back", "wardbook", WENT_BACK.format(seq=seq, highest=self.highest), error=True)
        elif new:
            self.back = None
        if new:
            self.accepted_at, self.stopped = self.clock(), False
        self.last_seq, self.document = seq, document
        if seq != self.highest or self.save_error is not None:
            self.highest = seq
            try:
                save_state(self.state_dir, seq)
                self.save_error = None
            except OSError as exc:  # the order stays in memory; the tooltip says it is not saved; retried next cycle
                self.save_error = exc
        self.alerts(document)

    def alerts(self, document):
        now, wall = self.clock(), self.wall()
        quiet_until = moment(document["quiet_until"])
        quiet = quiet_until is not None and datetime.fromtimestamp(wall, timezone.utc) < quiet_until
        listed = {entry["id"] for entry in document["open"]}
        self.shown = {k: v for k, v in self.shown.items() if k in listed or k == "status"}
        if document["alerts"] != "collected":
            if "status" not in self.shown:
                self.shown["status"] = now
                self.note("unevaluated", "wardbook", NOT_EVALUATED, error=True)
            return
        self.shown.pop("status", None)
        # Not new (the feed on disk at a start, until a new seq arrives): interrupts still show at once, marked as
        # the last known feed; notify and digest wait for a new feed, and "stopped reporting" covers them if none comes.
        held = self.accepted_at is None
        due, waiting = [], []
        for entry in document["open"]:
            last = self.shown.get(entry["id"])
            if entry["tier"] == "interrupt":
                if last is None or now - last >= document["critical_repeat_minutes"] * 60:
                    due.append(entry)
            elif entry["tier"] == "notify":
                if last is None and not quiet and not held:
                    due.append(entry)
            elif last is None:
                waiting.append(entry)
        # What a held feed keeps back (never shown yet, quiet time included: the owner was not told of them either way):
        # told in "stopped reporting" if no new feed comes.
        self.held_count = sum(1 for e in document["open"] if e["tier"] != "interrupt" and e["id"] not in self.shown
                              ) if held else 0
        due.sort(key=lambda e: notices.TIER_ORDER[e["tier"]])  # stable: the feed's own order within a tier
        for entry in due:
            self.shown[entry["id"]] = now
            self.results.append((entry["tier"], entry["id"]))
        self.show_due(due, LAST_KNOWN.format(written=utc(document["written"])) if held else "")
        day = datetime.fromtimestamp(wall, timezone.utc).date()
        if waiting and not quiet and not held and self.digest_day != day:
            self.digest_day = day
            for entry in waiting:  # marked only now, when a notice that counts them goes out
                self.shown[entry["id"]] = now
            not_listed = document["counts"]["not_listed"]
            body = DIGEST.format(count=len(waiting), s="s" if len(waiting) != 1 else "")
            self.note("digest", "wardbook", body + (NOT_LISTED.format(count=not_listed) if not_listed else ""))

    def show_due(self, due, suffix=""):
        """suffix: LAST_KNOWN when the feed is not new; it is kept whole and the event text is cut to make room."""
        if not due:
            return
        urgent = any(entry["tier"] == "interrupt" for entry in due)
        if len(due) == 1:
            entry = due[0]
            self.pending.append((entry["title"], shown(entry["happened"], BALLOON_TEXT - len(suffix)) + suffix,
                                 urgent))
            if urgent:
                self.window = (entry["title"], shown(entry["happened"], WINDOW_TEXT - len(suffix)) + suffix)
            return
        summary = GROUP.format(count=len(due), title=due[0]["title"])
        self.pending.append(("wardbook", summary + suffix, urgent))
        if urgent:
            note = "\r\n" + suffix.strip() if suffix else ""
            titles = notices.clip(list("\r\n".join(e["title"] for e in due)), WINDOW_TEXT - len(note))[0]
            self.window = (summary, titles + note)

    def flush(self):
        """At most one window update and one balloon per cycle: several notices are one balloon, errors first."""
        if self.window is not None:
            self.tray.interrupt(*self.window)
        if not self.pending:
            return
        if len(self.pending) == 1:
            title, body, error = self.pending[0]
        else:
            ordered = sorted(self.pending, key=lambda p: not p[2])
            title, error = "wardbook", any(p[2] for p in ordered)
            body = "\n".join(b if t == "wardbook" or b.startswith(t) else f"{t}: {b}" for t, b, _ in ordered)
        self.tray.notify(title[:BALLOON_TITLE], body[:BALLOON_TEXT], error)

    def stopped_reporting(self):
        since = self.accepted_at if self.accepted_at is not None else self.started
        if self.stopped or self.clock() - since <= STOPPED_AFTER:
            return
        self.stopped = True
        body = (STOPPED.format(written=utc(self.document["written"])) if self.document is not None
                else STOPPED_NONE)
        if self.held_count:
            one = self.held_count == 1
            body += "\n" + HELD_NOT_SHOWN.format(count=self.held_count, s="" if one else "s", were="was" if one else "were")
        self.note("stopped", STOPPED_TITLE, body, error=True)

    def tooltip(self):
        d = self.document
        if d is None:
            main = TIP_NONE
        else:
            written, seq = utc(d["written"]), d["seq"]
            if self.stopped:
                main = TIP_STOPPED.format(written=written, seq=seq)
            elif d["alerts"] != "collected":
                main = TIP_UNEVALUATED.format(seq=seq, written=written)
            else:
                c = d["counts"]
                main = TIP_COUNTS.format(open=c["open"], critical=c["critical"], high=c["high"], seq=seq,
                                         written=written)
                if c["not_listed"]:
                    main += NOT_LISTED.format(count=c["not_listed"])
            if not self.stopped and self.accepted_at is None:
                main = TIP_STALE.format(main=main)
        notes = [TIP_BACK.format(seq=self.back[0], highest=self.back[1])] if self.back else []
        if self.save_error is not None:
            notes.append(TIP_UNSAVED)
        first = [TIP_REFUSED.get(self.refusal, TIP_UNREADABLE)] if self.refusal is not None else []
        return "; ".join([*first, main, *notes])[:TIP]

    def open_panel(self):
        """"Open panel": the page under the panel folder, only after the same checks with the page's writers."""
        if check_page(self.feed, self.api) is not None:
            self.tray.notify("wardbook", PAGE_CHECK_FAILED, True)
            return
        code = self.tray.open(self.feed / PAGE)
        if code is not None:
            self.tray.notify("wardbook", OPEN_FAILED.format(code=code), True)


# -- the desktop: tray, balloons, window and the message loop --------------------------------------------------------

WM_DESTROY, WM_CLOSE, WM_ENDSESSION, WM_COMMAND, WM_TIMER = 0x2, 0x10, 0x16, 0x111, 0x113
WM_LBUTTONUP, WM_APP = 0x202, 0x8000
WM_TRAY = WM_APP + 1
WS_OVERLAPPED, WS_VISIBLE, WS_CAPTION, WS_SYSMENU, WS_CHILD = 0x0, 0x10000000, 0x00C00000, 0x00080000, 0x40000000
WS_EX_TOPMOST, BS_PUSHBUTTON = 0x8, 0x0
SW_HIDE, SW_SHOWNORMAL = 0, 1
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 0x1, 0x2, 0x4, 0x10
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0x0, 0x1, 0x2
NIIF_WARNING, NIIF_ERROR = 0x2, 0x3
IDC_ARROW, IDI_WARNING = 32512, 32515
BUTTON_OPEN, TIMER = 1, 1
CLASS = "WardbookNotifier"
NIM_NAMES = {NIM_ADD: "add", NIM_MODIFY: "modify", NIM_DELETE: "delete"}


def resource(number_):
    return ctypes.cast(ctypes.c_void_p(number_), wintypes.LPCWSTR)  # MAKEINTRESOURCE


class Desktop:
    """The tray icon, its balloons, the interrupt window and the GetMessageW loop on the thread that owns them. The
    cycle runs on WM_TIMER; a failure inside the window procedure ends the loop and is raised by loop().

    A busy or restarting Explorer can fail one Shell_NotifyIconW call: a failed add or modify is not raised; the
    tooltip and every waiting balloon are kept, in order, and sent again on the next cycle (the interrupt window does
    not depend on the tray). Only FAILED_CYCLES consecutive cycles that end with the tray out of date end the process
    (exit code 1), so that the sign-in task can start it again. A failed start raises at once."""

    def __init__(self, api):
        self.api, self.user32, self.shell32 = api, api.user32, api.shell32
        self.on_timer = self.on_open = None
        self.hwnd = self.window = self.body = self.icon = None
        self.taskbar_created = None
        self.failure, self.ending, self.busy = None, False, False
        self.removed = None  # None until removed; then whether the delete succeeded
        self.present = False  # the last add (or a modify) succeeded and nothing failed since
        self.tip, self.tip_sent = "wardbook", None
        self.balloons = []  # (title, body, error) not yet shown, oldest first
        self.failed_cycles = 0
        self.proc = WNDPROC(self.handle)  # kept alive as long as the class

    def start(self):
        u = self.user32
        self.instance = self.api.kernel32.GetModuleHandleW(None)
        self.cls = WNDCLASSW(lpfnWndProc=self.proc, hInstance=self.instance, lpszClassName=CLASS,
                             hCursor=u.LoadCursorW(None, resource(IDC_ARROW)),
                             hIcon=u.LoadIconW(None, resource(IDI_WARNING)))
        if not u.RegisterClassW(ctypes.byref(self.cls)):
            raise OSError(f"RegisterClassW failed ({ctypes.get_last_error()})")
        self.hwnd = u.CreateWindowExW(0, CLASS, "wardbook", WS_OVERLAPPED, 0, 0, 0, 0, None, None, self.instance, None)
        if not self.hwnd:
            raise OSError(f"CreateWindowExW failed ({ctypes.get_last_error()})")
        self.taskbar_created = u.RegisterWindowMessageW("TaskbarCreated")
        if not self.taskbar_created:
            raise OSError(f"RegisterWindowMessageW failed ({ctypes.get_last_error()})")
        self.icon = NOTIFYICONDATAW(cbSize=ctypes.sizeof(NOTIFYICONDATAW), hWnd=self.hwnd, uID=1,
                                    uCallbackMessage=WM_TRAY, hIcon=self.cls.hIcon)
        if not self.add():
            raise OSError("Shell_NotifyIconW add failed: the tray icon could not be shown")
        if not u.SetTimer(self.hwnd, TIMER, CYCLE * 1000, None):
            raise OSError(f"SetTimer failed ({ctypes.get_last_error()})")

    def call(self, operation, flags):
        self.icon.uFlags = flags
        return bool(self.shell32.Shell_NotifyIconW(operation, ctypes.byref(self.icon)))

    def add(self):
        self.icon.szTip = self.tip
        self.present = self.call(NIM_ADD, NIF_MESSAGE | NIF_ICON | NIF_TIP)
        if self.present:
            self.tip_sent = self.tip
        return self.present

    def sync(self):
        """Bring the icon up to date: add it if it may be gone (an add fails when it is still there, so a modify
        then decides), the tooltip if it changed, then each waiting balloon in order. True when nothing is left."""
        if not self.present:
            self.icon.szTip = self.tip
            if not (self.add() or self.call(NIM_MODIFY, NIF_TIP)):
                return False
            self.present, self.tip_sent = True, self.tip
        if self.tip != self.tip_sent:
            self.icon.szTip = self.tip
            if not self.call(NIM_MODIFY, NIF_TIP):
                self.present = False
                return False
            self.tip_sent = self.tip
        while self.balloons:
            title, body, error = self.balloons[0]
            self.icon.szInfoTitle, self.icon.szInfo = title[:BALLOON_TITLE], body[:BALLOON_TEXT]
            self.icon.dwInfoFlags = NIIF_ERROR if error else NIIF_WARNING
            if not self.call(NIM_MODIFY, NIF_INFO):
                self.present = False
                return False
            self.balloons.pop(0)
        return True

    def tooltip(self, value):
        self.tip = value[:TIP]
        self.sync()

    def notify(self, title, body, error=False):
        self.balloons.append((title, body, error))
        self.sync()

    def tick(self):
        """One cycle, then the tray check: FAILED_CYCLES cycles in a row that end with the tray out of date raise."""
        self.on_timer()
        self.failed_cycles = 0 if self.sync() else self.failed_cycles + 1
        if self.failed_cycles >= FAILED_CYCLES:
            raise OSError(f"the tray icon could not be updated in {FAILED_CYCLES} cycles in a row "
                          f"({len(self.balloons)} notices not shown)")

    def interrupt(self, title, body):
        """The always-on-top window with the text and one button, "Open panel"; shown again with new text."""
        u = self.user32
        if self.window is None:
            self.window = u.CreateWindowExW(WS_EX_TOPMOST, CLASS, title[:WINDOW_TITLE],
                                            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU, 40, 40, 520, 190,
                                            None, None, self.instance, None)
            if not self.window:
                raise OSError(f"CreateWindowExW failed for the interrupt window ({ctypes.get_last_error()})")
            self.body = u.CreateWindowExW(0, "STATIC", body[:WINDOW_TEXT], WS_CHILD | WS_VISIBLE, 12, 8, 490, 110,
                                          self.window, None, self.instance, None)
            button = u.CreateWindowExW(0, "BUTTON", "Open panel", BS_PUSHBUTTON | WS_CHILD | WS_VISIBLE,
                                       200, 122, 110, 28, self.window, BUTTON_OPEN, self.instance, None)
            if not self.body or not button:
                raise OSError(f"CreateWindowExW failed for the interrupt window's text or button "
                              f"({ctypes.get_last_error()})")
        else:
            u.SetWindowTextW(self.window, title[:WINDOW_TITLE])
            u.SetWindowTextW(self.body, body[:WINDOW_TEXT])
        u.ShowWindow(self.window, SW_SHOWNORMAL)

    def open(self, path):
        """ShellExecuteW "open" on the page: a shell request, not a child process of this one. None, or the code."""
        code = self.shell32.ShellExecuteW(None, "open", str(path), None, None, SW_SHOWNORMAL) or 0
        return None if code > 32 else code

    def remove_icon(self):
        """Delete the icon once; True when it is gone (or was never added). Never raises: it runs on every exit path,
        also while another failure is on its way out; run() raises a failed delete on the normal path only."""
        if self.icon is None:
            return True
        if self.removed is None:
            self.removed = self.call(NIM_DELETE, 0)
        return self.removed

    def handle(self, hwnd, message, wparam, lparam):
        """The window procedure. An exception cannot cross the ctypes callback, so it is kept, the loop is ended,
        and loop() raises it."""
        try:
            return self.dispatch(hwnd, message, wparam, lparam)
        except Exception as exc:
            if self.failure is None:
                self.failure = exc
            self.user32.PostQuitMessage(1)
            return 0

    def dispatch(self, hwnd, message, wparam, lparam):
        main = hwnd == self.hwnd and hwnd is not None
        popup = hwnd == self.window and hwnd is not None
        if message == WM_TIMER and main and wparam == TIMER:
            if not self.busy:  # a shell call inside a cycle may pump messages: no cycle inside a cycle
                self.busy = True
                try:
                    self.tick()
                finally:
                    self.busy = False
            return 0
        if message == self.taskbar_created and main:
            self.present = False  # Explorer restarted: the icon is added again, now or at the next cycle
            self.sync()
            return 0
        if message == WM_TRAY and main and (lparam & 0xFFFF) == WM_LBUTTONUP:
            self.on_open()
            return 0
        if message == WM_COMMAND and popup and (wparam & 0xFFFF) == BUTTON_OPEN:
            self.on_open()
            return 0
        if message == WM_CLOSE and popup:
            self.user32.ShowWindow(self.window, SW_HIDE)  # closing the window hides it; the notifier runs on
            return 0
        if message == WM_ENDSESSION and main:
            if wparam:  # the session ends: remove the icon and end the loop
                self.ending = True
                self.remove_icon()
                self.user32.PostQuitMessage(0)
            return 0
        if message == WM_DESTROY and main:
            self.remove_icon()
            self.user32.PostQuitMessage(0)
            return 0
        return self.user32.DefWindowProcW(hwnd, message, wparam, lparam)

    def loop(self):
        """GetMessageW until WM_QUIT; then a failure kept by handle() is raised."""
        msg = MSG()
        while True:
            got = self.user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
            if got == 0:
                break
            if got == -1:
                raise OSError(f"GetMessageW failed ({ctypes.get_last_error()})")
            self.user32.TranslateMessage(ctypes.byref(msg))
            self.user32.DispatchMessageW(ctypes.byref(msg))
        if self.failure is not None:
            raise self.failure


def run(feed, state_dir=None, api=None, clock=time.monotonic, wall=time.time, sleep=time.sleep):
    """Refuse an elevated start; set up the desktop (a failure raises); one cycle now, then one per WM_TIMER inside
    the message loop until the session ends or the window is destroyed."""
    api = api if api is not None else load_api()
    if elevated(api):
        raise RuntimeError("the notifier must start at the low run level, not elevated; the installer's logon task "
                           "starts it")
    desktop = Desktop(api)
    notifier = Notifier(feed, state_dir, desktop, api, clock, wall, sleep)
    desktop.on_timer, desktop.on_open = notifier.cycle, notifier.open_panel
    try:
        desktop.start()
        desktop.tick()  # the first cycle now
        desktop.loop()
    finally:  # every exit path: a failed start, a failure in a cycle or the loop, the end of the session
        removed = desktop.remove_icon()
    if not removed and not desktop.ending:  # at sign-out the shell may be gone first: no error then
        raise OSError("Shell_NotifyIconW delete failed: the tray icon may stay until the pointer passes over it")
    return notifier


def main(argv=None):
    parser = argparse.ArgumentParser(prog="wardbook notifier")
    parser.add_argument("--feed", required=True, help="the panel folder that holds notices.json")
    args = parser.parse_args(argv)
    try:
        run(args.feed)
    except (OSError, RuntimeError, ValueError) as exc:
        if sys.stderr is not None:  # pythonw has none; the exit code is what the logon task records
            print(f"wardbook notifier: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
