"""Panel snapshot writer: the one summary file, snapshot.js, that panel/app/panel.html reads (panel/SNAPSHOT.md).

Filled from real state: the service status file (phase, heartbeat, pid, started, configuration digest, components),
the writer's own sequence and recent writes, and rolling summaries of the journal: activity counts and the newest
rows, the per-source record strip, gaps, the newest Defender protection state and scheduled job results. Every block
the service cannot produce yet is written with the status the contract defines for it (not_collected, with a reason).

Machine facts are read off the write path (class Fact): each on its own interval in a short-lived daemon thread that
cycle() starts and never waits for, so a hung or failing provider cannot delay or break the 10-second write. The last
successful reading is kept with its read time and shown while it is younger than its limit; after that, or before the
first answer, the block is unknown with the reason. Refresh plan (every / after a failure / oldest shown):
- service manager state (QueryServiceStatus, query access only): 60 s / 60 s / 5 min;
- Defender status (posture.defender_status, one PowerShell run): 5 min / 2 min / 15 min;
- Defender preferences (posture.defender_preferences, one PowerShell run of Get-MpPreference): 5 min / 2 min / 15 min;
- BitLocker from the Windows shell (posture.bitlocker_protection, System.Volume.BitLockerProtection in process, no
  elevation), account policy (posture.account_policy, NetUserModalsGet in process) and the owner account's
  Administrators membership (posture.account_membership, NetUserGetLocalGroups in process): 15 min / 10 min / 1 h.
  The account reads run only when the signed configuration names the owner account ([panel] owner_account);
- BitLocker from Win32_EncryptableVolume (posture.bitlocker_volumes, one PowerShell run, administrators only): the
  first choice when it answers (it adds method and key protectors), 15 min / 1 h / 1 h, so a service account that is
  refused starts that child process once an hour at most;
  A failed shell BitLocker, policy or membership read is journaled once (panel_read_failed) until it reads again.
  UNVERIFIED: none of these reads has run yet as NT SERVICE\\WardbookAudit in session 0;
- hardening controls (the summary of the control ledger, then windows_controls.read and observation for each catalog
  item, about 20 PowerShell runs): 30 min / 15 min / 2 h; each item keeps its own verified time;
- custody receipts (one signature check per receipt not seen before): 5 min / 2 min / 30 min;
- full chain verify (journal.inspect over every retained segment, with the newest verified receipt as checkpoint):
  first 2 min after start, then every 6 h, 30 min after a failure. Every cycle already checks each new segment against
  the chain tip, so the full run only adds re-reading the older segments; four runs a day keep checked_at well inside
  the panel's 24-hour limit. It reads files only and takes no lock, so collectors are never held up.
Only read-only providers are called; nothing here writes a setting.

The snapshot holds only the summary fields the contract lists. Event fields are copied by an allowlist per row kind,
so command lines, script contents, environment values and other payload fields never reach it. Strings are passed
through as data, cut to the contract's length in code points, with NUL and lone surrogates removed.

Memory does not grow with the journal:
- per-minute counters for the activity counts (5) and the record strip (at most 12 lanes), each kept for the
  window plus 15 minutes and at most one day ahead (about 2,900 keys per counter);
- the newest 100 activity rows, the newest 64 gap entries and the newest Defender state event;
- the latest run of at most 64 scheduled jobs, each with at most 16 findings;
- the programs ever seen making an outbound connection, which defines first_seen (no earlier outbound record from
  that program image in the whole local record): 16-byte digests, at most 65,536 programs. Beyond that a program not
  in the set is unknown (first_seen null) and outbound_first_seen is null until the writer restarts. When retention
  has expired a local prefix, "never seen before" cannot be established: first_seen true becomes null.
- the last 30 writes (recent_writes);
- the alert records, when [alerts] is enabled shown as the alerts block (wardbook.alerts.Board: at most 2,048 open
  alerts, the newest 64 closed and 4,096 closed keys).
- programs.outbound and programs.app_control: wardbook.outbound.Learner and wardbook.appcontrol.Learner (their own
  documented bounds), fed every record the summaries read, from the same full read and the same new segments. A
  learner that raises is dropped and its block is unknown with the reason until the next full read; a block that
  cannot be built is unknown with the reason. Either is journaled once (panel_block_unavailable) until the block is
  collected again, and neither changes another block. Each block is cut to PROGRAM_BYTES and rebuilt only when its
  learner took new records or once a minute (at most once a minute when a build is slow: Summary.program_block); a
  reused block's reason starts with its build time ("As of HH:MM:SS UTC."). The
  App Control policy state is not read (CiTool is never run): the mode is inferred from the last load event (3099).
  The system drive for that learner is read once per full read (GetSystemWindowsDirectoryW, read-only), and so are
  the device names of the drive letters (GetLogicalDrives, QueryDosDeviceW, read-only): App Control writes paths as
  \\Device\\HarddiskVolumeN\\..., so the learner needs both forms to recognise the system folders.
No journal record is kept after it has been folded in.

Cost: one full journal read (journal.inspect with events) when the writer starts, shared by the summaries and both
learners, and again only after a failure, at most once a minute. Each cycle then reads only the segment files
committed since the previous cycle (each checked against the chain tip it continues), journal identity.json, the
status file, and writes one file of at most 262,144 bytes plus the writer's state file.
"""
from collections import Counter, deque
import ctypes
from datetime import datetime, timedelta, timezone
import hashlib
import heapq
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import struct
import tempfile
import threading
import time

from . import alerts, appcontrol, custody, journal, outbound, posture, windows_controls as win
from .codec import Invalid, canonical, parse, publish, sha, while_in_use
from .job_config import plain_path

SCHEMA = 1
INTERVAL = 10
MAX_BYTES = 262144
WINDOW_MINUTES = 24 * 60
STRIP_BUCKETS, BUCKET_MINUTES = 96, 15
RECENT, GAPS, WRITES, JOBS, FINDINGS, PROGRAMS = 100, 64, 30, 64, 16, 65536
NAME = "snapshot.js"
STATE = "snapshot-state.json"
PREFIX, SUFFIX = "wardbookSnapshot(", ");\n"
COMPONENTS = ("security", "sysmon", "defender", "msi", "appx", "codeintegrity", "powershell", "powershellcore",
              "auditd", "dpkg", "scheduler", "delivery")
COMPONENT_STATES = {"reading", "running", "anchored", "awaiting_signature", "degraded", "failed", "stopped", "unknown"}
PHASES = {"running", "stopping", "stopped", "failed"}
BASIS = {"observed", "inferred", "reported", "unknown"}
ROW_STATES = {"enabled", "disabled", "degraded", "unknown", "unavailable", "healthy"}
COUNTED = ("downloads", "installs", "executions", "outbound")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
EVENT = re.compile(r"[A-Za-z0-9_]{1,40}")
IP = re.compile(r"[0-9A-Fa-f:.]{2,45}")
SID = re.compile(r"S-1-[0-9]+(-[0-9]+){1,14}")
HEX = re.compile(r"[0-9a-f]{64}")
# Defender 5000/5001/5010/5012 are journaled as protection_state with these fields (windows_xml.DEFENDER).
DEFENDER_CODES = {("enabled", "realtime"): "5000", ("disabled", "realtime"): "5001",
                  ("disabled", "antispyware"): "5010", ("disabled", "antivirus"): "5012"}
JOB_KINDS = {"backup", "advisories", "integrity", "inventory", "malware"}
TOOLS = {"backup": "restic, pinned release", "advisories": "osv-scanner, pinned offline database",
         "integrity": "wardbook check-files", "inventory": "wardbook snapshot-packages",
         "posture": "wardbook check-posture", "malware": "ClamAV clamscan"}
JOB_ACTIONS = {"started", "finding", "completed", "failed", "acknowledged"}
# Per row kind, the only event fields copied into a snapshot row (contract field, journal field, converter).
ROW_FIELDS = {
    "executions": ("image", "pid", "parent_pid"),
    "outbound": ("image", "pid", "remote_ip", "remote_port", "protocol"),
    "downloads": ("path", "origin_host", "image"),
    "installs": ("package", "version", "writer_sid", "provider_form", "interval_start"),
    "software_changes": ("package", "version", "previous_version", "interval_start"),
    "protection": ("state", "image"),
    "gap": ("state",),
}
NOT_BUILT = {
    "no_delivery": "Checkpoint delivery is not configured.",
    "alerts": "Alerts are turned off in the signed configuration ([alerts] enabled). Defender detections are in "
              "wardbook query detections.",
    "defender": "The Defender channel is not selected in the signed configuration.",
}
# The two learners behind programs.*, folded from the Summary's own read (block name: what the reason calls it).
LEARNERS = {"outbound": "outbound allow-list learner", "app_control": "App Control audit learner"}
PROGRAM_BYTES = 65536  # each programs block's share of the file (the contract's worst case is about 64,000 each);
# entries over it are left out, counted in the block's omitted and reason
BUILD_SECONDS = 0.25  # a programs block that took longer to build is rebuilt at most once a minute
SERVICE_NAME = "WardbookAudit"
# Seconds: (every, after a failure, oldest reading still shown; None: the block carries its own read time).
REFRESH = {"scm": (60, 60, 300), "defender": (300, 120, 900), "defender_preferences": (300, 120, 900),
           "bitlocker": (900, 3600, 3600),
           "bitlocker_shell": (900, 600, 3600), "account": (900, 600, 3600), "membership": (900, 600, 3600),
           "controls": (1800, 900, 7200), "receipts": (300, 120, 1800), "chain": (21600, 1800, None)}
# Fact reads whose failure is journaled once (panel_read_failed) until they read again: fact -> snapshot block.
# The Win32_EncryptableVolume read is not among them: it is refused to every non-administrator, which is expected.
JOURNALED = {"bitlocker_shell": "protection.bitlocker", "account": "protection.account",
             "membership": "protection.account"}
CHAIN_DELAY = 120  # the first full verify waits for the seed read and the first receipt read
SCM_STATES = {1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running", 5: "continue_pending",
              6: "pause_pending", 7: "paused"}
VERSION = re.compile(r"[0-9]{1,6}(\.[0-9]{1,6}){0,4}")
MODES = {"Normal": "normal", "Passive Mode": "passive", "Passive": "passive", "EDR Block Mode": "edr_block",
         "SxS Passive Mode": "sxs_passive"}
# protection.defender.preferences from posture.defender_preferences (Get-MpPreference): contract field -> (posture key,
# words for the reason, documented value -> contract value). The numbers are those of Set-MpPreference
# (https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference) and windows_controls.PREFERENCES.
# Any other value, or none, is unknown, and the reason names it.
DEFENDER_PREFERENCES = {
    "cloud_block_level": ("defender_cloud_block_level", "cloud block level",
                          {0: "default", 1: "moderate", 2: "high", 4: "high_plus", 6: "zero_tolerance"}),
    "cloud_membership": ("defender_cloud_membership", "cloud membership (MAPSReporting)",
                         {0: "off", 1: "basic", 2: "advanced"}),
    "network_protection": ("defender_network_protection", "network protection", {0: "off", 1: "block", 2: "audit"}),
    "pua": ("defender_pua", "PUA protection", {0: "off", 1: "block", 2: "audit"}),
    "cfa": ("defender_controlled_folders", "controlled folder access",
            {0: "off", 1: "block", 2: "audit", 3: "block_disk", 4: "audit_disk"}),
}
# Win32_EncryptableVolume EncryptionMethod and KeyProtectorType numbers. An external key can be a startup or a
# recovery key and is not told apart by the provider: other.
METHODS = {0: "none", 1: "aes_cbc_128", 2: "aes_cbc_256", 3: "aes_cbc_128", 4: "aes_cbc_256", 5: "hardware",
           6: "xts_aes_128", 7: "xts_aes_256"}
PROTECTORS = {1: "tpm", 3: "recovery_password", 4: "tpm_pin", 5: "tpm_startup_key", 8: "password"}
# System.Volume.BitLockerProtection (Microsoft Learn page "System.Volume.BitLockerProtection", Windows Property
# System reference). The value names are the property description's own enumerated list as Windows returns it
# (IPropertyDescription::GetEnumTypeList): 1 On, 2 Off, 3 Encrypting, 4 Decrypting, 5 Suspended, 6 Locked,
# 7 Not encryptable, 8 Waiting for activation. Only On, Off and Suspended map onto the contract's states with
# certainty; every other value, an undocumented one or no value is unknown with the raw value in the reason, never on.
SHELL_LABELS = {1: "On", 2: "Off", 3: "Encrypting", 4: "Decrypting", 5: "Suspended", 6: "Locked",
                7: "Not encryptable", 8: "Waiting for activation"}
SHELL_STATES = {1: "on", 2: "off", 5: "suspended"}
CONTROL_NAMES = {
    "smb1-server-off": "Turn off SMBv1 on the file server", "llmnr-off": "Turn off multicast name resolution",
    "autorun-off": "Turn off AutoPlay on all drives", "winhttp-wpad-off": "Turn off WinHTTP proxy auto-discovery",
    "rdp-off": "Deny Remote Desktop connections", "uac-secure-desktop": "Elevation prompts on the secure desktop",
    "uac-admin-consent": "Administrators confirm elevation on the secure desktop",
    "uac-enable": "User Account Control (admin approval mode)",
    "powershell-script-logging": "Windows PowerShell script block logging",
    "vbs-enable": "Virtualization-based security", "hvci-enable": "Memory integrity",
    "lsa-protection": "Run LSASS as a protected process",
    "audit-process-creation": "Audit process creation (Security 4688)",
    "audit-process-termination": "Audit process termination (Security 4689)",
    "audit-filtering-connections": "Audit filtering platform connections (Security 5156, 5157)",
    "asr-drivers": "Block abuse of exploited vulnerable signed drivers",
    "asr-lsass": "Block credential stealing from LSASS",
    "asr-wmi-subscription": "Block persistence through WMI event subscription",
    "asr-reader-children": "Block Adobe Reader from creating child processes",
    "asr-office-children": "Block Office apps from creating child processes",
    "asr-email-executables": "Block executable content from email and webmail",
    "asr-untrusted-executables": "Block executables unless they meet prevalence, age or trusted list",
    "asr-obfuscated-scripts": "Block potentially obfuscated scripts",
    "asr-downloaded-script-executables": "Block JavaScript or VBScript from launching downloaded executables",
    "asr-office-executables": "Block Office apps from creating executable content",
    "asr-office-injection": "Block Office apps from injecting code into other processes",
    "asr-office-communication-children": "Block Office communication apps from creating child processes",
    "asr-remote-management-children": "Block process creations from PSExec and WMI commands",
    "asr-safe-mode-reboot": "Block rebooting the machine in Safe Mode",
    "asr-untrusted-usb": "Block untrusted, unsigned processes from USB",
    "asr-impersonated-tools": "Block use of copied or impersonated system tools",
    "asr-office-macro-win32": "Block Win32 API calls from Office macros",
    "asr-ransomware": "Use advanced protection against ransomware",
    "mp-cloud-level": "Defender cloud block level", "mp-network-protection": "Defender network protection",
    "mp-pua": "Defender protection against potentially unwanted apps", "mp-cfa": "Defender controlled folder access",
    "mp-trusted-folder": "Defender exclusion of the trusted folder",
}
# The Defender preference controls and the protection.defender.preferences field whose value words their rows use.
PREFERENCE_FIELDS = {"mp-cloud-level": "cloud_block_level", "mp-network-protection": "network_protection",
                     "mp-pua": "pua", "mp-cfa": "cfa"}
NO_FOLDER = ("No trusted folder is configured: the signed configuration has no [defender] trusted_folder, so there is "
             "nothing to read.")
ASR_ACTIONS = {None: "off", 0: "off", 1: "block", 2: "audit", 6: "warn"}
STRONGER = {"lsa-protection": {1}, "uac-admin-consent": {1}}  # RunAsPPL 1 adds a UEFI lock; 1 asks for credentials
ABSENT_OFF = {"llmnr-off", "autorun-off", "winhttp-wpad-off", "powershell-script-logging"}  # unset: Windows default is off
# Controls whose effect needs an activation: (observation key, value when in effect).
RUNNING = {"smb1-server-off": ("smb1_server_enabled", False), "vbs-enable": ("vbs_running", True),
           "hvci-enable": ("memory_integrity_running", True), "lsa-protection": ("wininit_12_since_boot", True)}
# NT SERVICE\WardbookAudit: S-1-5-80- and the SHA-1 of the upper-case service name as five little-endian words.
SERVICE_SID = "S-1-5-80-" + "-".join(map(str, struct.unpack("<5I", hashlib.sha1("WARDBOOKAUDIT".encode("utf-16-le")).digest())))
READERS = ("S-1-5-32-545", "S-1-5-11")  # Users, Authenticated Users
PANEL_CHECK = r"""
$trusted+=$p.service
Inspect-Object $p.path 0x500D0156 $false
$self=$false;$files=$false
foreach($ace in (Get-Acl -LiteralPath $p.path).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
    if($ace.IdentityReference.Value -notin $p.readers){continue}
    if(-not ([int]$ace.FileSystemRights -band (0x1 -bor 0x10000000 -bor [int]::MinValue))){continue}
    if($ace.AccessControlType -ne 'Allow'){throw 'Users are denied reading the panel folder'}
    if(-not ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)){$self=$true}
    if($ace.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ObjectInherit){$files=$true}
}
if(-not ($self -and $files)){throw 'Users cannot read the panel folder and the files created in it'}
"""


class Failed(Invalid):
    """A snapshot that was not written; the previous file stays. kind groups reasons for once-only journaling."""
    def __init__(self, kind, reason):
        super().__init__(reason[:300])
        self.kind = kind


class Void(Invalid):
    """A reading that also ends the one before it: Fact keeps no earlier value to show."""


class Skip(ValueError):
    """A record that cannot become a snapshot row under the contract; it is left out of activity.recent."""


def encode(doc):
    """The exact bytes of snapshot.js, as panel/tools/make_snapshot_js.py encode()."""
    text = json.dumps(doc, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    for raw, safe in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"), (" ", "\\u2028"), (" ", "\\u2029")):
        text = text.replace(raw, safe)
    return (PREFIX + text + SUFFIX).encode("ascii")


def write_atomic(directory, data, name=NAME):
    """Temporary file in the same folder (".<stem>-...tmp", so the temporary files of snapshot.js and notices.json
    cannot be confused), flushed and fsynced, then one atomic replace of `name`, tried again for a moment while a
    reader (the panel's browser, the notifier, the antivirus) holds it (codec.while_in_use). On failure the temporary
    file is removed and the error raised; the previous file stays."""
    fd, temp = tempfile.mkstemp(prefix="." + Path(name).stem + "-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        while_in_use(os.replace, temp, Path(directory) / name)
    except BaseException:
        try:
            while_in_use(os.unlink, temp)
        except FileNotFoundError:
            pass
        raise


def moment(value):
    """UTC datetime of an ISO 8601 time with an offset, or None when absent or unusable."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else None
    except (ValueError, OverflowError):
        return None


def stamp(when):
    return f"{when.year:04d}-{when.month:02d}-{when.day:02d}T{when.hour:02d}:{when.minute:02d}:{when.second:02d}Z"


def seconds(value):
    when = moment(value)
    return stamp(when) if when else None


def minute(when):
    return int(when.timestamp()) // 60


def text(value, limit):
    """Free text as data: NUL and lone surrogates (forbidden by the contract) removed, cut to limit code points."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise Skip("text field is not a string")
    return "".join(c for c in value if c != "\x00" and not "\ud800" <= c <= "\udfff")[:limit]


def ident(value, pattern=IDENT):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise Skip("identifier outside the contract's form")
    return value


def number(value, high):
    if value is None:
        return None
    if type(value) is not int or not 0 <= value <= high:
        raise Skip("number outside the contract's range")
    return value


def choice(value, allowed):
    if value is not None and (not isinstance(value, str) or value not in allowed):
        raise Skip("value outside the contract's enumeration")
    return value


CONVERT = {
    "image": lambda v: text(v, 300), "path": lambda v: text(v, 300), "origin_host": lambda v: text(v, 253),
    "package": lambda v: text(v, 160), "version": lambda v: text(v, 80), "previous_version": lambda v: text(v, 80),
    "pid": lambda v: number(v, 4294967295), "parent_pid": lambda v: number(v, 4294967295),
    "remote_port": lambda v: number(v, 65535), "remote_ip": lambda v: None if v is None else ident(v, IP),
    "protocol": lambda v: choice(v, {"tcp", "udp", "icmp", "other"}),
    "writer_sid": lambda v: None if v is None else ident(v, SID),
    "provider_form": lambda v: choice(v, {"classic", "manifest"}), "state": lambda v: choice(v, ROW_STATES),
    "interval_start": seconds,
}


def kind_of(ev):
    cls, fields = ev["class"], ev["fields"]
    if cls == "health":
        return "gap" if fields.get("state") != "healthy" else None
    if cls == "connections":
        return "outbound" if fields.get("direction") == "outbound" else None
    return cls if cls in {"downloads", "installs", "software_changes", "executions", "protection"} else None


# -- machine facts, read off the write path ---------------------------------------------------------------------------

def when(epoch):
    return stamp(datetime.fromtimestamp(epoch, timezone.utc))


def why(exc):
    """A provider failure as one bounded line. PowerShell's echo of the failing script line (from " At line:") and
    an OSError's directory are left out: no script text and no profile path reaches the snapshot."""
    if isinstance(exc, OSError) and exc.strerror:
        message = exc.strerror + (f" ({PureWindowsPath(str(exc.filename)).name})" if exc.filename else "")
    else:
        message = str(exc)
    message = " ".join("".join(c if c.isprintable() else " " for c in message).split()).split(" At line:")[0]
    return (f"{type(exc).__name__}: {message}" if message else type(exc).__name__)[:200]


def failure_key(exc):
    """What makes a failed write a new episode: the exception types and their winerror/errno codes along the cause
    chain, never the file name (os.replace names the random temporary file, a new one on every attempt)."""
    key = []
    while exc is not None and len(key) < 3:
        key.append((type(exc).__name__, getattr(exc, "winerror", None), getattr(exc, "errno", None)))
        exc = exc.__cause__
    return tuple(key)


class Fact:
    """One slowly changing reading. poll() starts a refresh in a short-lived daemon thread when one is due and none
    is running; it never waits. A failure is recorded with its reason and retried after its own interval; the last
    successful reading and its read time (when the read began) are kept."""

    def __init__(self, name, read, every, retry, oldest, clock, due=0.0):
        self.name, self.read, self.every, self.retry, self.oldest, self.clock = name, read, every, retry, oldest, clock
        self.lock = threading.Lock()
        self.good = self.bad = None  # (read time, value) and (read time, reason): bad only while newer than good
        self.started, self.due, self.thread = None, due, None

    def poll(self, force=False):
        with self.lock:
            began = self.clock()
            if self.started is not None or (began < self.due and not force):
                return
            self.started = began
            self.thread = threading.Thread(target=self.run, args=(began,), name="wardbook-panel-" + self.name,
                                           daemon=True)
        self.thread.start()

    def run(self, began):
        try:
            value, failure = self.read(), None
        except Exception as exc:  # recorded with its reason and shown as unknown; never a value
            value, failure = None, why(exc)
            void = isinstance(exc, Void)
        with self.lock:
            if failure is None:
                self.good, self.bad = (began, value), None
            else:
                if void:
                    self.good = None
                self.bad = (began, failure)
            self.started = None
            self.due = self.clock() + (self.retry if failure else self.every)

    def join(self, timeout):
        thread = self.thread
        if thread is not None:
            thread.join(timeout)

    def view(self):
        with self.lock:
            return self.good, self.bad, self.started

    def current(self, now, what):
        """(value, read time, None) for a reading young enough to show, else (None, None, why it is not shown)."""
        good, bad, started = self.view()
        if good and (self.oldest is None or now - good[0] <= self.oldest):
            return good[1], good[0], None
        if bad:
            reason = f"{what} could not be read at {when(bad[0])}: {bad[1]}"
        elif started is not None:
            reason = f"{what}: a read started at {when(started)} has not answered yet"
        else:
            reason = f"{what} has not been read yet"
        if good:
            reason += f". The last reading, from {when(good[0])}, is too old to show"
        return None, None, reason[:300]

    def read_note(self, at):
        """Reason text of a collected block: its read time, and a later failed read if there is one."""
        _, bad, _ = self.view()
        note = f"Read by the service at {when(at)}."
        return (note + f" A later read at {when(bad[0])} failed: {bad[1]}" if bad else note)[:300]


def service_manager_state(name=SERVICE_NAME):
    """QueryServiceStatus with connect and query-status access only (no elevation). None: not registered."""
    if os.name != "nt":
        raise Invalid("the Windows service manager is read on Windows only")
    from ctypes import wintypes as wt
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    api.OpenSCManagerW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD]
    api.OpenServiceW.argtypes = [ctypes.c_void_p, wt.LPCWSTR, wt.DWORD]
    api.OpenSCManagerW.restype = api.OpenServiceW.restype = ctypes.c_void_p
    api.QueryServiceStatus.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    api.QueryServiceStatus.restype = api.CloseServiceHandle.restype = wt.BOOL
    api.CloseServiceHandle.argtypes = [ctypes.c_void_p]
    manager = api.OpenSCManagerW(None, None, 0x0001)
    if not manager:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        handle = api.OpenServiceW(manager, name, 0x0004)
        if not handle:
            error = ctypes.get_last_error()
            if error == 1060:  # ERROR_SERVICE_DOES_NOT_EXIST
                return None
            raise ctypes.WinError(error)
        try:
            status = (wt.DWORD * 7)()
            if not api.QueryServiceStatus(handle, status):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            api.CloseServiceHandle(handle)
    finally:
        api.CloseServiceHandle(manager)
    if status[1] not in SCM_STATES:
        raise Invalid(f"unexpected service state {status[1]}")
    return SCM_STATES[status[1]]


def system_volume():
    """The system drive ("C:") from GetSystemWindowsDirectoryW (documented, read-only). None off Windows: the App
    Control learner then judges no folder administrator-only (in doubt, not safe)."""
    if os.name != "nt":
        return None
    buf = ctypes.create_unicode_buffer(32768)
    n = ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, len(buf))
    if not 0 < n < len(buf):
        raise ctypes.WinError()
    drive = PureWindowsPath(buf.value).drive
    if not re.fullmatch(r"[A-Za-z]:", drive):
        raise Invalid("the Windows directory is not on a drive letter")
    return drive


def device_api():
    """kernel32's GetLogicalDrives and QueryDosDeviceW (documented, read-only), declared before use. Tests replace it."""
    from ctypes import wintypes as wt
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.GetLogicalDrives.argtypes, k.GetLogicalDrives.restype = [], wt.DWORD
    k.QueryDosDeviceW.argtypes, k.QueryDosDeviceW.restype = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD], wt.DWORD
    return k


def drive_devices(api=None, system=None):
    """Every drive letter that stands for a hard-disk volume, with that volume's device name, as App Control and
    Windows Filtering Platform events write paths: an appcontrol.Drives {"c:": "\\device\\harddiskvolume3", ...},
    case-folded. A letter for anything else (SUBST folder, network share, no volume) is left out: no device path can lie
    on it. A letter whose name cannot be read (a USB disk removed between the two calls) is left out and listed in
    .skipped, except the system drive (system, read with system_volume() when api is None): that raises OSError, as
    does a failure to list the drives. QueryDosDeviceW writes a list of names; the first is the current one. None off
    Windows. Read once per full read: see appcontrol.Learner for what that cannot see."""
    if api is None:
        if os.name != "nt":
            return None
        api, system = device_api(), system_volume()
    system = system.casefold() if system else None
    mask = api.GetLogicalDrives()
    if not mask:
        raise ctypes.WinError(ctypes.get_last_error())
    mapping, skipped = {}, []
    for i in range(26):
        if not mask & (1 << i):
            continue
        letter = chr(ord("A") + i) + ":"
        buf = ctypes.create_unicode_buffer(1024)
        if not api.QueryDosDeviceW(letter, buf, len(buf)):
            error = ctypes.get_last_error()
            if letter.casefold() == system:
                raise ctypes.WinError(error, f"QueryDosDeviceW {letter} (the system drive) failed")
            skipped.append(letter)
            continue
        target = buf.value.casefold()  # the first name of the list
        if appcontrol.VOLUME_DEVICE.fullmatch(target):
            mapping[letter.casefold()] = target
    return appcontrol.Drives(mapping, skipped)


def admin_reading(value):
    """Is value one reading of control.admin_readings: {"at", "read", "observation"}, each of the last two
    {"value": ...} or {"failed": reason}?"""
    return (isinstance(value, dict) and set(value) == {"at", "read", "observation"} and isinstance(value["at"], str)
            and moment(value["at"]) is not None
            and all(isinstance(part, dict) and (set(part) == {"value"} or set(part) == {"failed"}
                                                and isinstance(part["failed"], str))
                    for part in (value["read"], value["observation"])))


def control_history():
    """(history, readings): ledger_history of the control ledger and the readings only an administrator can make
    (control.admin_readings), from the summary the elevated commands leave beside it (control.write_summary): the
    ledger itself is readable by administrators only, and the service is none. None: no
    ledger exists, so no control was ever applied through wardbook on this PC. Void unless the summary exists, only
    administrators can change it (control.protected, which needs no administrator rights here: the service may read
    the folder's list) and it was written after the ledger's last append. Of the ledger only the folder's last-write
    time is read, which Windows gives to anyone who may list the folder above it."""
    from . import control
    root = control.ledger_path()
    path = root.parent / control.SUMMARY_FOLDER / control.SUMMARY_FILE
    try:
        changed = root.stat().st_mtime_ns
    except FileNotFoundError:
        return None
    again = "; the next control-apply, control-rollback or control-observe writes it"
    try:
        path.lstat()
    except FileNotFoundError:
        raise Void("the summary of the control ledger is missing" + again) from None
    for place in (path.parent, path):
        try:
            control.protected(place)
        except Invalid as exc:
            phrase = next((words for thrown, words in control.NOT_ADMIN_ONLY.items() if thrown in str(exc)), None)
            if phrase is None:
                raise  # the check could not run
            raise Void(f"the control summary is not trusted: {place.name}, or a folder above it, {phrase}") from exc
    with path.open("rb") as src:
        raw = src.read(control.SUMMARY_BYTES + 1)
    try:
        doc = parse(raw) if len(raw) <= control.SUMMARY_BYTES else None
    except Invalid:
        doc = None
    if not (isinstance(doc, dict) and set(doc) == {"type", "ledger_changed", "history", "readings"}
            and doc["type"] == control.SUMMARY_TYPE and isinstance(doc["history"], dict)
            and isinstance(doc["readings"], dict) and set(doc["readings"]) <= win.NEEDS_ADMIN
            and all(map(admin_reading, doc["readings"].values()))
            and all(isinstance(h, dict) and set(h) == {"applied", "rollback_tested", "observation", "unfinished"}
                    and (h["applied"] is None or isinstance(h["applied"], dict) and set(h["applied"]) == {
                        "target", "at", "restore_point", "skipped", "would_block"}) for h in doc["history"].values())):
        raise Void("the summary of the control ledger is in a form this version does not read" + again)
    if doc["ledger_changed"] != str(changed):
        raise Void("the summary of the control ledger is older than the ledger" + again)
    # shortcut: a folder time is as coarse as the system clock (up to about 16 ms), so an append in the same tick as
    # the summary's write keeps the time equal. Every append is followed by a summary write under the same lock
    # (control.summarized), so this needs a command killed between the two within one tick of the previous command's
    # summary. Upgrade to a counter the service can read if a writer ever appends without writing the summary.
    # The service does not take the transaction lock: an append between the first look and the summary's read would
    # leave the old summary matching the first look (review of 396e145). So the ledger is looked at again.
    try:
        after = root.stat().st_mtime_ns
    except FileNotFoundError:
        after = None
    if after != changed:
        raise Void("the control ledger changed while its summary was read; the next refresh reads it again")
    return doc["history"], doc["readings"]


def ledger_history(records):
    """Per control from the ledger: the transaction now applied (target state, restore point, apply time), the time
    of the newest rollback observation that matched its expected state, and the newest observation (control-observe)
    of the transaction the row is about: the applied one, else the one rolled back last (observation_of)."""
    items = {}
    for rec in records:
        ev = rec.get("evidence") if isinstance(rec, dict) else None
        fields = ev.get("fields") if isinstance(ev, dict) else None
        if not isinstance(fields, dict) or ev.get("source") != "control-helper" or not isinstance(fields.get("item"), str):
            continue
        h = items.setdefault(fields["item"], {"open": {}, "applied": None, "rollback_tested": None, "newest": None,
                                              "steps": {}, "observed": {}})
        tx, action = ev.get("record"), ev.get("action")
        if action == "apply_intent":
            point = fields.get("restore_point")
            point = point.get("sequence") if isinstance(point, dict) else None
            skipped = fields.get("skipped_records")
            skipped = skipped.get("count") if isinstance(skipped, dict) else None
            h["open"][tx] = {"target": fields.get("target"), "at": None,
                             "restore_point": point if type(point) is int and 0 <= point <= 4294967295 else None,
                             "skipped": skipped if type(skipped) is int and 1 <= skipped <= 1000000000 else None,
                             "would_block": would_block_of(fields)}
            if tx not in h["steps"]:
                h["newest"] = tx  # the newest transaction, in apply_intent order
            h["steps"].setdefault(tx, set())
        elif action == "apply_configured" and tx in h["open"]:
            h["open"][tx]["at"], h["applied"] = seconds(ev.get("occurred")), tx
        elif action == "rollback_intent":
            h["open"].pop(tx, None)
            if h["applied"] == tx:
                h["applied"] = None
        elif action in ("apply_observation", "rollback_observation") and isinstance(tx, str):
            h["observed"][tx] = observation_of(action[:-len("_observation")], ev.get("occurred"), fields)
            if action == "rollback_observation" and fields.get("matches") is True and seconds(ev.get("occurred")):
                h["rollback_tested"] = seconds(ev["occurred"])
        if tx in h["steps"]:
            h["steps"][tx].add(action)
    out = {}
    for item, h in items.items():
        # Only the newest transaction speaks for the current state: an observation of an older one is never shown
        # (an earlier rollback's "same as before" says nothing once a later change was attempted).
        newest = h["newest"]
        steps = h["steps"].get(newest, set())
        seen, unfinished = h["observed"].get(newest) if newest else None, None
        if "rollback_intent" in steps:
            if seen and seen["phase"] != "rollback":
                seen = None  # it describes the change, not the state after its rollback
            if "rollback_configured" not in steps:
                unfinished = "A rollback was started and has no recorded outcome; no observation is recorded for it."
        elif newest and not steps & {"apply_configured", "apply_confirmed"}:
            seen, unfinished = None, "A later change was not completed; no observation is recorded for it."
        out[item] = {"applied": h["open"][h["applied"]] if h["applied"] else None, "rollback_tested": h["rollback_tested"],
                     "observation": seen, "unfinished": unfinished}
    return out


WOULD_BLOCK = ("evidence", "incomplete", "no_evidence", "not_measurable")


def would_block_of(fields):
    """protection.controls.items[].would_block from an apply_intent entry's would_block_summary (control.report_summary):
    None when the entry has none (no report in the plan, or an older helper); status not_recorded, with the reason,
    when it was recorded as not built or is in a form this panel does not read. Counts only, never a program's text."""
    if "would_block_summary" not in fields:
        return None
    raw, empty = fields["would_block_summary"], {"events": None, "programs": None, "days": None, "start": None,
                                                 "end": None, "complete": None}
    if raw is None:
        warning = fields.get("would_block_summary_warning")
        return {"status": "not_recorded", **empty,
                "reason": text(warning, 300) if isinstance(warning, str) and warning else "No summary was recorded."}
    window = raw.get("window") if isinstance(raw, dict) else None
    if not (isinstance(window, dict) and raw.get("status") in WOULD_BLOCK
            and all(type(v) is int and 0 <= v <= 1000000000
                    for v in (raw.get("events"), raw.get("programs"), window.get("days")))
            and seconds(window.get("start")) and seconds(window.get("end"))
            and type(raw.get("coverage_complete")) is bool):
        return {"status": "not_recorded", **empty,
                "reason": "The would-block summary recorded at apply is in a form this panel does not read."}
    return {"status": raw["status"], "events": raw["events"], "programs": raw["programs"], "days": window["days"],
            "start": seconds(window["start"]), "end": seconds(window["end"]), "complete": raw["coverage_complete"],
            "reason": None}


CONTEXT_SPLIT = ("lsass", "other_process", "process_not_named")


def observation_of(phase, occurred, fields):
    """protection.controls.items[].observation from one apply_observation or rollback_observation entry (control-observe,
    control.report): phase, time, matches, same_as_before (rollback only; null when the entry has none: an older
    helper, or the apply phase) and context, the event counts of the start in which the change was in effect or undone
    (windows_controls.context: {id: {count, at_least[, lsass, other_process, process_not_named]}}). context null with
    context_note: the counts could not be read (the entry's context_warning). Neither field is compared by anything
    (control.observed_context); a value of another form is left out (null) and context_note says so, never guessed."""
    same = fields.get("same_as_before")
    context, note = None, None
    raw = fields.get("context", ...)
    if raw is None:
        warning = fields.get("context_warning")
        note = text(warning, 300) if isinstance(warning, str) and warning else "The event counts of this start could not be read."
    elif raw is not ...:
        counts = raw.get("counts") if isinstance(raw, dict) else None
        since = seconds(raw.get("since")) if isinstance(raw, dict) else None
        rows = []
        if isinstance(counts, dict) and since and len(counts) <= 8:
            for code, c in sorted(counts.items()):
                if not (isinstance(code, str) and code.isdigit() and len(code) <= 5 and isinstance(c, dict)
                        and type(c.get("count")) is int and 0 <= c["count"] <= 1000000000
                        and type(c.get("at_least")) is bool):
                    rows = None
                    break
                row = {"id": int(code), "count": c["count"], "at_least": c["at_least"]}
                split = {k: c.get(k) for k in CONTEXT_SPLIT if k in c}
                if split:
                    if set(split) != set(CONTEXT_SPLIT) or any(type(v) is not int or not 0 <= v <= 1000000000
                                                               for v in split.values()):
                        rows = None
                        break
                    row.update(split)
                rows.append(row)
        else:
            rows = None
        if isinstance(raw, dict) and raw.get("since") is None and isinstance(counts, dict):
            rows, note = None, "The start of the count window was not recorded, so the counts are not shown."
        elif rows is None:
            note = "The event counts recorded with this observation are in a form this panel does not read."
        else:
            context = {"since": since, "counts": rows}
    return {"phase": phase, "at": seconds(occurred),
            "matches": fields.get("matches") if type(fields.get("matches")) is bool else None,
            "same_as_before": same if phase == "rollback" and type(same) is bool else None,
            "context": context, "context_note": note}


def panel_controls():
    """The controls with a panel row: every control but App Control, whose listing the service cannot read
    (checklist 11.28)."""
    return {k: v for k, v in win.all_controls().items() if k != win.APPCONTROL}


class Unobserved(Exception):
    """The provider observation that decides a control's effect could not be read."""


def judge(control, state, observed):
    """(effective, note) of one control from its read() state and, where it decides the effect, its observation."""
    if not isinstance(state, dict):
        return "unknown", "The provider answered in an unexpected form."
    if control.startswith("asr-"):
        action = state.get("action")
        if action == 5:
            return "unknown", ("Defender reports action 5 (not configured) for this rule. Microsoft documents that as "
                               "equivalent to off, but a rule that is not configured can be on by default (the LSASS "
                               "rule), so its effect is not known.")
        if action not in ASR_ACTIONS:
            return "unknown", f"Defender reports action {action!r} for this rule, which the panel does not know."[:400]
        if action is None and control == "asr-lsass":
            return "unknown", "Not configured; Windows can apply this rule in block mode by default."
        effective = ASR_ACTIONS[action]
        if effective == "off":
            return "off", None
        try:
            defender = observed(control)
        except Unobserved as exc:
            return "unknown", f"Set to {effective}; whether Defender applies it could not be read: {exc}"[:400]
        if defender.get("running_mode") != "Normal" or defender.get("real_time") is not True:
            return "not_in_effect", "Defender real-time protection is off or Defender is not in normal mode, so this rule is not being applied."
        return effective, None
    if control == win.TRUSTED_FOLDER:
        excluded = state.get("excluded")
        if excluded == "unknown":
            return "unknown", text("Defender's exclusion list could not be read: " + str(state.get("reason")), 400)
        if type(excluded) is not bool:
            return "unknown", "The provider answered in an unexpected form."
        if not excluded:
            return "not_excluded", None
        try:  # as the preferences: green only while Defender applies its exclusions (review of 1895b18)
            defender = observed(control)
        except Unobserved as exc:
            return "unknown", f"Excluded; whether Defender applies it could not be read: {exc}"[:400]
        if defender.get("running_mode") != "Normal" or defender.get("real_time") is not True:
            return "not_in_effect", "Defender real-time protection is off or Defender is not in normal mode, so this exclusion is not being applied."
        return "excluded", None
    if control in win.PREFERENCES:
        raw = state.get("value")
        effective = DEFENDER_PREFERENCES[PREFERENCE_FIELDS[control]][2].get(raw) if type(raw) is int else None
        if effective is None:
            return "unknown", f"Defender reports {raw!r} for this setting, which the panel does not know."[:400]
        if effective in ("off", "default"):
            return effective, None
        try:
            defender = observed(control)
        except Unobserved as exc:
            return "unknown", f"Set to {effective}; whether Defender applies it could not be read: {exc}"[:400]
        if defender.get("running_mode") != "Normal" or defender.get("real_time") is not True:
            return "not_in_effect", "Defender real-time protection is off or Defender is not in normal mode, so this setting is not being applied."
        return effective, None
    if control in win.AUDIT:
        bits = state.get("bits")
        if type(bits) is not int:
            return "unknown", "The audit subsystem answered in an unexpected form."
        want = win.AUDIT[control][1]
        return ("on" if bits & want == want else "off"), None
    value = state.get("value")
    configured = value == win.REGISTRY[control][2] or value in STRONGER.get(control, ())
    if control in RUNNING:
        key, active = RUNNING[control]
        try:
            running = observed(control).get(key)
        except Unobserved as exc:
            return "unknown", (("Configured" if configured else "Not configured") + " in the registry; whether it is "
                               f"in effect could not be read: {exc}")[:400]
        if type(running) is not bool:
            return "unknown", "The provider did not report whether it is in effect."
        if running == active:
            return "on", None
        return ("pending", "Configured; takes effect after a restart.") if configured else ("off", None)
    if configured:
        return "on", None
    if value is None and control not in ABSENT_OFF:
        return "unknown", "Not set in the registry; the Windows default applies and is not read here."
    return "off", None


NOT_RECORDED = ("No reading by an administrator is recorded: control-observe (or control-apply, control-rollback), "
                "run as administrator, records one for the panel.")


class Controls:
    """The summary of the control ledger, then every panel control's read() and, where it decides the effect,
    observation(): one observation per provider group per refresh. A control whose read fails keeps its last successful reading (with
    that reading's verified time) and says so; one never read is unknown. A control whose own read or observation
    Windows refuses to this account for want of administrator rights (win.NeedsAdministrator; the trusted folder:
    win.LIST_NEEDS_ADMIN) is judged from the summary's reading by an administrator, as of that reading's time
    (by_admin). Only then: a reading the service makes itself is never replaced."""

    def __init__(self, ledger, read, observe, clock, folder=None):
        self.ledger, self.read, self.observe, self.clock = ledger, read, observe, clock
        self.folder = folder  # the signed [defender] trusted_folder, which the trusted folder's read names
        self.last = {}

    def __call__(self):
        try:
            summary = self.ledger()
        except Void:
            raise
        except Exception as exc:
            raise Invalid("the summary of the control ledger could not be read: " + why(exc)) from exc
        history, readings = summary if summary is not None else (None, {})
        groups, refused = {}, set()

        def observed(control):
            group = ("asr" if control.startswith("asr-") else "deviceguard" if control in {"vbs-enable", "hvci-enable"}
                     else "defender" if win.defender_setting(control) else control)
            if group not in groups:
                try:
                    groups[group] = (True, self.observe(control))
                except Exception as exc:
                    groups[group] = (False, exc)
            ok, value = groups[group]
            if not ok:
                if isinstance(value, win.NeedsAdministrator):
                    refused.add(control)
                raise Unobserved(why(value))
            if not isinstance(value, dict):
                raise Unobserved("unexpected observation answer")
            return value
        items = {}
        for control in panel_controls():
            at = self.clock()
            if control == win.TRUSTED_FOLDER and not self.folder:
                items[control] = ("unknown", None, NO_FOLDER)
                continue
            try:
                state = self.read(control, self.folder) if control == win.TRUSTED_FOLDER else self.read(control)
                if (control == win.TRUSTED_FOLDER and isinstance(state, dict)
                        and state.get("reason") == win.LIST_NEEDS_ADMIN):
                    refused.add(control)
                effective, note = judge(control, state, observed)
            except Exception as exc:
                if isinstance(exc, win.NeedsAdministrator) and control in win.NEEDS_ADMIN:
                    note = f"The read at {when(at)} was refused: {text(str(exc), 300)}".rstrip(".") + "."
                    items[control] = self.by_admin(control, None, readings.get(control), note)
                    continue
                failed = f"The read at {when(at)} failed: {why(exc)}".rstrip(".") + "."
                prior = self.last.get(control)
                items[control] = ((prior[0], prior[1], failed + f" Shown: the reading from {when(prior[1])}.")
                                  if prior else ("unknown", None, failed))
                continue
            if control in refused and control in win.NEEDS_ADMIN and effective == "unknown":
                own = None if control == win.TRUSTED_FOLDER else state  # the trusted folder's own read was the refusal
                items[control] = self.by_admin(control, own, readings.get(control), note)
                continue
            items[control] = (effective, None if effective == "unknown" else at, note)
        self.last = {k: v for k, v in items.items() if v[1] is not None}
        return {"ledger": history is not None, "history": history or {}, "items": items}

    def by_admin(self, control, own, reading, refusal):
        """(effective, verified, note) of a control the service may not read, from the summary's reading by an
        administrator (control.admin_readings): judged as the service judges its own, verified at that reading's time.
        own: the service's read() state where it could make one (the registry value of the SMB server and Device
        Guard controls), else None; a reading whose state differs from it is out of date and not used."""
        refusal = (refusal or "The service may not read it.") + " "
        if reading is None:
            return "unknown", None, refusal + NOT_RECORDED
        at = moment(reading["at"]).timestamp()
        by = f"The reading by an administrator at {when(at)}"
        if "failed" in reading["read"]:
            return "unknown", None, refusal + by + " failed: " + reading["read"]["failed"]
        state = reading["read"]["value"]
        if control == win.TRUSTED_FOLDER and (not isinstance(state, dict) or state.get("folder") != self.folder):
            return "unknown", None, refusal + by + " is of another folder than the configured one. " + NOT_RECORDED
        if own is not None and own != state:
            return "unknown", None, refusal + by + " found another setting than the one in place now. " + NOT_RECORDED

        def observed(_):
            part = reading["observation"]
            if "failed" in part:
                raise Unobserved(part["failed"])
            if not isinstance(part["value"], dict):
                raise Unobserved("unexpected observation answer")
            return part["value"]
        effective, note = judge(control, state, observed)
        shown = by + " (the service may not read this control)."
        return effective, None if effective == "unknown" else at, shown + (" " + note if note else "")


class Receipts:
    """Signed custody receipts in the exchange: the newest, and the times of those from the last 24 hours (at most
    200), newest first until older. Each receipt's signature is checked once (custody.signed_receipt) and kept by
    its exact bytes; identity, position and the previous-digest succession are checked on every read."""

    def __init__(self, root, delivery, signed, clock):
        self.root, self.delivery, self.signed, self.clock = root, delivery, signed, clock
        self.cache = {}

    def __call__(self):
        exchange, signers = Path(self.delivery["exchange"]), Path(self.delivery["signers"])
        identity = journal.identity(self.root)
        custody.check_location(exchange, identity, ("incoming", "receipts"))
        folder = exchange / "receipts"
        names = sorted(p.name for p in folder.glob("*.receipt"))
        if names != [f"{n:012}.receipt" for n in range(1, len(names) + 1)]:
            raise Invalid("custody receipt sequence is incomplete")
        since, cache, times, newest, later = self.clock() - 86400, {}, [], None, None
        for n in range(len(names), 0, -1):
            with (folder / names[n - 1] / "checkpoint.json").open("rb") as src:
                raw = src.read(8193)
            doc = self.cache.get((n, sha(raw)))
            if doc is None:
                doc, raw = self.signed(folder / names[n - 1], signers)
            if any(doc.get(k) != v for k, v in identity.items()) or doc.get("segments") != n or (
                    later is not None and later.get("previous") != sha(raw)):
                raise Invalid("custody receipt identity or succession mismatch")
            signed_at = moment(doc.get("time"))
            if signed_at is None:
                raise Invalid("custody receipt time is unusable")
            cache[(n, sha(raw))] = doc
            newest = newest or doc
            if signed_at.timestamp() < since or len(times) == 200:
                break
            times.append(stamp(signed_at))
            later = doc
        self.cache = cache
        return {"newest": newest, "times": times[::-1]}


def unknown(reason):
    return {"status": "unknown", "reason": reason[:300]}


def scm_block(fact, now):
    value, at, reason = fact.current(now, "The service manager state of " + SERVICE_NAME)
    if reason:
        return unknown(reason)
    if value is None:
        return {"status": "not_applicable", "reason": f"{SERVICE_NAME} is not registered with the Windows service "
                "manager on this PC (the service runs in the foreground or is not installed)."}
    return {"status": "collected", "reason": fact.read_note(at), "state": value}


def bitlocker_block(wmi, shell, now):
    """Win32_EncryptableVolume when it answers (administrators only; adds method and key protectors), otherwise the
    Windows shell's System.Volume.BitLockerProtection (no elevation; protection state only: method unknown and no
    protectors listed, as the reason says). Each volume's protectors_reported says which: true for the first, false
    for the shell property. Unknown with both reasons when neither has a reading to show."""
    value, at, reason = wmi.current(now, "Win32_EncryptableVolume (administrators only)")
    if not reason:
        volumes = []
        for v in value:
            if not re.fullmatch(r"[A-Z]:", v["mount"]):
                continue  # a volume without a drive letter has no place in the contract
            protection = ("on" if v["protection"] == 1 else "unknown" if v["protection"] != 0
                          else {0: "off", 1: "suspended"}.get(v["conversion"], "unknown"))
            volumes.append({"mount": v["mount"], "protection": protection, "method": METHODS.get(v["method"], "unknown"),
                            "protectors": list(dict.fromkeys(PROTECTORS.get(p, "other") for p in v["protectors"]))[:8],
                            "protectors_reported": True})
        return {"status": "collected", "reason": wmi.read_note(at), "volumes": volumes[:8]}
    found, read_at, failed = shell.current(now, "BitLocker (shell property System.Volume.BitLockerProtection)")
    if failed:
        return unknown(failed + " " + reason)
    volumes, odd = [], []
    for v in found:
        if not re.fullmatch(r"[A-Z]:", v["mount"]):
            continue
        state = SHELL_STATES.get(v["value"], "unknown")
        if state == "unknown":
            odd.append(f"{v['mount']} " + ("no value" if v["value"] is None else
                                           f"{v['value']} ({SHELL_LABELS.get(v['value'], 'undocumented')})"))
        volumes.append({"mount": v["mount"], "protection": state, "method": "unknown", "protectors": [],
                        "protectors_reported": False})
    parts = [f"Read by the service at {when(read_at)} from the Windows shell property System.Volume.BitLockerProtection"
             ", which gives no encryption method or key protectors (method unknown, protectors not listed)."]
    if odd:
        parts.append("Not mapped: " + ", ".join(odd) + ".")
    _, bad, _ = shell.view()
    if bad:
        parts.append(f"A later read at {when(bad[0])} failed: {bad[1]}")
    return {"status": "collected", "reason": " ".join(parts)[:300], "volumes": volumes[:8]}


def bounded_int(value, high):
    return value if type(value) is int and 0 <= value <= high else None


def account_block(cfg, policy, membership, now):
    """The owner account named in the signed configuration ([panel] owner_account): whether it is a local
    administrator (membership) and this PC's password and lockout policy. A read that failed leaves its fields null
    (unknown) with the reason; unknown when neither has a reading. Windows Hello state is not read: unknown."""
    owner = cfg.panel.get("owner_account")
    if not owner:
        return {"status": "not_collected", "reason": "Owner account not configured: the signed configuration has no "
                "[panel] owner_account."}
    rules, rules_at, rules_failed = policy.current(now, "Account policy (NetUserModalsGet)")
    member, member_at, member_failed = membership.current(now, "Administrators membership (NetUserGetLocalGroups)")
    if rules_failed and member_failed:
        return unknown(rules_failed + " " + member_failed)
    notes = []
    for fact, at, failed, what in ((membership, member_at, member_failed, "Membership"),
                                   (policy, rules_at, rules_failed, "Policy")):
        if failed:
            notes.append(failed.rstrip(".") + ".")
            continue
        _, bad, _ = fact.view()
        notes.append(f"{what} read by the service at {when(at)}."
                     + (f" A later read at {when(bad[0])} failed: {bad[1]}".rstrip(".") + "." if bad else ""))
    block = {"status": "collected", "reason": None, "name": text(owner, 64),
             "is_admin": member["is_admin"] if member and type(member.get("is_admin")) is bool else None,
             "min_password_length": None, "lockout_threshold": None, "lockout_minutes": None, "hello": "unknown"}
    if rules:
        held = rules["lockout_seconds"]
        block.update(min_password_length=bounded_int(rules["min_password_length"], 256),
                     lockout_threshold=bounded_int(rules["lockout_threshold"], 999),
                     lockout_minutes=bounded_int(held // 60, 99999) if type(held) is int else None)
        if held is None:
            notes.append("A locked account stays locked until an administrator unlocks it.")
    notes.append("Windows Hello state is not read.")
    block["reason"] = " ".join(notes)[:300]
    return block


def preferences_block(fact, now):
    """protection.defender.preferences from Get-MpPreference: each setting mapped by DEFENDER_PREFERENCES, and read_at,
    when the shown reading was taken (the panel shows a reading older than one refresh as last known). A value the
    provider did not report, or one outside the documented set, is unknown and the reason names it (first, so the cut
    to 300 keeps it); unknown as a block when there is no reading to show."""
    value, at, reason = fact.current(now, "Defender preferences (Get-MpPreference)")
    if reason:
        return unknown(reason)
    block, odd = {"status": "collected", "reason": None, "read_at": when(at)}, []
    for field, (key, words, names) in DEFENDER_PREFERENCES.items():
        raw = value.get(key) if isinstance(value, dict) else None
        raw = raw if type(raw) is int else None  # never a bool: True would read as 1
        block[field] = names.get(raw, "unknown")
        if block[field] == "unknown":
            odd.append(words + (" not reported" if raw is None else f" {raw}, not a documented value"))
    note = fact.read_note(at)
    block["reason"] = (("Unknown: " + "; ".join(odd) + ". " if odd else "") + note)[:300]
    return block


def controls_block(fact, now):
    value, at, reason = fact.current(now, "The control ledger and control states")
    if reason:
        return unknown(reason)
    items = []
    for control, spec in panel_controls().items():
        effective, verified, note = value["items"][control]
        applied = (value["history"].get(control) or {}).get("applied")
        tested = (value["history"].get(control) or {}).get("rollback_tested")
        observation = (value["history"].get(control) or {}).get("observation")
        unfinished = (value["history"].get(control) or {}).get("unfinished")
        requested = None
        if applied:
            target = applied["target"] if isinstance(applied["target"], dict) else {}
            if control.startswith("asr-"):
                requested = {1: "block", 2: "audit", 6: "warn"}.get(target.get("action"))
            elif control in win.PREFERENCES:  # the mode whose value the plan wrote: high-plus is high_plus
                modes = {v: m.replace("-", "_") for m, v in win.PREFERENCES[control].modes.items()}
                requested = modes.get(target.get("value")) if type(target.get("value")) is int else None
            elif control == win.TRUSTED_FOLDER:
                requested = "exclude" if target.get("excluded") is True else None
            else:
                requested = "on"
            note = " ".join(filter(None, (note, "Applied by a wardbook transaction"
                                          + (f" at {applied['at']}." if applied["at"] else "."),
                                          None if tested else "No rollback is recorded as tested in this ledger; "
                                          "a rehearsal in a guest is recorded only in the guest's ledger.")))
        if unfinished:  # first: the note is cut at 400
            note = unfinished + (" " + note if note else "")
        kind = ("asr_rule" if control.startswith("asr-") else "audit_policy" if control in win.AUDIT
                else "defender_preference" if control in win.PREFERENCES
                else "defender_exclusion" if control == win.TRUSTED_FOLDER else "registry_policy")
        items.append({"id": control, "name": CONTROL_NAMES.get(control, spec["effect"])[:160], "kind": kind,
                      "requested": requested, "effective": effective, "verified": when(verified) if verified else None,
                      "restore_point": applied["restore_point"] if applied else None, "rollback_tested": tested,
                      "note": text(note, 400), "observation": observation,
                      # what the newest apply recorded in its intent; context only, it decides no state
                      "skipped_observations": applied.get("skipped") if applied else None,
                      "would_block": applied.get("would_block") if applied else None})
    note = fact.read_note(at)
    if not value["ledger"]:
        note = (note + " No control ledger exists on this PC: no control was applied through wardbook.")[:300]
    return {"status": "collected", "reason": note, "items": items[:64]}


def checkpoints_block(cfg, fact, now):
    if not cfg.delivery:
        return {"status": "not_collected", "reason": NOT_BUILT["no_delivery"]}
    value, at, reason = fact.current(now, "Custody receipts in the exchange")
    if reason:
        return unknown(reason)
    since = when(now - 86400)
    every = cfg.delivery.get("interval_seconds")
    return {"status": "collected", "reason": fact.read_note(at),
            "last_receipt": seconds(value["newest"]["time"]) if value["newest"] else None,
            "receipts_24h": [t for t in value["times"] if t >= since],
            "expected_every_seconds": every if type(every) is int and 1 <= every <= 86400 else None}


def chain_block(fact, tip, now):
    """The newest full verify. A failed verify is a collected failure: the tip fields are then the writer's own
    tip (every record it folded in was checked against the chain), as the reason says."""
    good, bad, started = fact.view()
    if good is None:
        if bad:
            return unknown(f"The full chain verify could not run at {when(bad[0])}: {bad[1]}")
        if started is not None:
            return unknown(f"The first full chain verify started at {when(started)} and has not finished.")
        return unknown(f"The first full chain verify runs within {CHAIN_DELAY // 60} minutes of the writer starting.")
    at, v = good
    receipt = v["receipt"] if v["result"] == "ok" else None
    if v["result"] == "ok":
        reason = None
    else:
        v = {**v, "sequence": tip.sequence, "segments": tip.segments, "digest": tip.digest.hex()}
        reason = (f"Full verify failed ({v['reason']}). Sequence, segments and digest are the writer's own verified "
                  "tip.")[:300]
    return {"status": "collected", "reason": reason, "result": v["result"], "checked_at": when(at),
            "sequence": v["sequence"], "segments": v["segments"], "pending": v["pending"], "digest": v["digest"],
            "assurance": "signed prefix verified" if receipt else "local chain only",
            "verified_prefix": int(receipt["sequence"]) if receipt else None,
            "verified_prefix_time": seconds(receipt["time"]) if receipt else None}


class Summary:
    """Rolling summaries, folded in record by record in journal order. See the module docstring for the bounds."""

    def __init__(self, identity, expired, clock=time.time, volume=None, devices=None):
        from .__main__ import malformed  # The query views' own test; imported late (the CLI imports the service).
        self.malformed, self.clock = malformed, clock
        self.identity, self.expired = identity, expired
        # programs.*: the two learners fold the same records as the summaries. One that fails is dropped with its
        # reason (failures) and rebuilt only by the next full read; problems holds every block now shown unknown.
        self.learners, self.failures, self.problems = {}, {}, {}
        # records each learner took; kind -> (folded, at, cost, block, (producer's reason, size sentence))
        self.folded, self.built = Counter(), {}
        # Both learners take the one reading of the system drive and of this PC's drive lookup. A failed system-drive
        # read stops the App Control learner (shown unknown with the reason); the outbound learner keeps its table
        # without it: no folder is judged and nothing is proposed, and its block says so.
        reading = {}

        def drives():
            if not reading:
                try:
                    reading["system"], reading["failed"] = (volume() if volume else None), None
                except (OSError, Invalid) as exc:
                    reading["system"], reading["failed"] = None, exc
                reading["devices"] = appcontrol.read_devices(devices)
            return reading["system"], reading["failed"], reading["devices"]

        def outbound_learner():
            system, failed, lookup = drives()
            return outbound.Learner(identity, expired, clock, system, *lookup,
                                    system_problem=why(failed) if failed else None)

        def app_control_learner():
            system, failed, lookup = drives()
            if failed:
                raise failed
            return appcontrol.Learner(identity, expired, clock, system, *lookup)
        makers = {"outbound": outbound_learner, "app_control": app_control_learner}
        for kind, make in makers.items():
            try:
                self.learners[kind] = make()
            except Exception as exc:  # shown as unknown with the reason, journaled once; never a value
                self.failures[kind] = f"The {LEARNERS[kind]} could not start: {why(exc)}"
        self.state = None
        self.counts = {k: Counter() for k in (*COUNTED, "outbound_first_seen")}
        self.strip = {lane: Counter() for lane in COMPONENTS}
        self.recent = []  # heap of (time, seq, row): the newest RECENT rows
        self.gaps = deque(maxlen=GAPS)
        self.programs, self.programs_full = set(), False
        self.defender = None
        self.jobs = {}
        self.appended = 0  # event records committed since the previous snapshot write
        self.skipped = 0  # records that could not become rows under the contract
        self.lanes = set()  # record strip lanes always shown: the configured collectors, scheduler and delivery
        self.alerts = alerts.Board()  # the alert records, folded in (bounds in wardbook.alerts)
        self.horizon()

    @classmethod
    def seed(cls, root, since=0, clock=time.time, volume=None, devices=None):
        """The one full read: every retained record, folded in; records after seq `since` count as appended.
        volume, devices: the read-only system-drive and drive-device providers for the App Control learner."""
        summary = None

        def consumer(st):
            nonlocal summary
            summary = cls(st.identity, st.expired_sequence, clock, volume, devices)
            return lambda record: summary.add(record, int(record["seq"]) > since)
        st = journal.inspect(root, include_events=True, consumer=consumer)
        st.keys = {}
        summary.state = st
        return summary

    def advance(self, root):
        """Fold in the segments committed since the last call; each continues the verified chain tip."""
        if journal.identity(root) != self.identity:
            raise Failed("journal", "the journal identity changed while the writer was running")
        st = self.state
        while os.path.lexists(part := root / f"{st.segments + 1:012}.seg"):
            journal.consume_segment(st, part, include_events=True)
            records, st.events, st.keys = st.events, [], {}
            for record in records:
                self.add(record)

    def horizon(self):
        now = int(self.clock()) // 60
        self.low, self.high = now - WINDOW_MINUTES - BUCKET_MINUTES, now + WINDOW_MINUTES
        for counter in (*self.counts.values(), *self.strip.values()):
            for key in [k for k in counter if not self.low <= k <= self.high]:
                del counter[key]

    def tally(self, counter, when):
        if when is not None and self.low <= (m := minute(when)) <= self.high:
            counter[m] += 1

    def gap(self, entry):
        self.gaps.append(entry)

    def first_seen(self, image):
        if not isinstance(image, str):
            return None
        key = hashlib.blake2b(image.casefold().encode("utf-8", "surrogatepass"), digest_size=16).digest()
        if key in self.programs:
            return False
        if len(self.programs) >= PROGRAMS:
            self.programs_full = True
            return None
        self.programs.add(key)
        return None if self.expired else True

    def learn(self, record):
        """Fold one record into each live learner (each applies its own expiry and malformed checks)."""
        for kind, learner in list(self.learners.items()):
            try:
                learner.add(record)
                self.folded[kind] += 1
            except Exception as exc:  # the learner's state is no longer trustworthy: dropped, shown unknown
                del self.learners[kind]
                seq = record.get("seq") if isinstance(record.get("seq"), str) else "?"
                self.failures[kind] = (f"The {LEARNERS[kind]} failed on record {seq[:20]}: {why(exc)}. It is rebuilt "
                                       "with the next full journal read (writer restart or a journal read failure).")

    def add(self, record, appended=True):
        self.learn(record)
        seq = int(record["seq"])
        self.appended += appended
        if seq <= self.expired:
            return
        ev = record["evidence"]
        problem = self.malformed(ev)
        if problem:
            source = ev.get("source") if isinstance(ev.get("source"), str) and IDENT.fullmatch(ev["source"]) else "unknown"
            self.gap({"seq": seq, "source": source, "action": "malformed_record", "start": None, "end": None,
                      "reason": problem})
            return
        if ev["source"] == alerts.SOURCE:
            self.alerts.add(record)
        fields, occurred = ev["fields"], moment(ev.get("occurred"))
        at = occurred or moment(record.get("ingested"))
        lane = ev["source"] if ev["source"] in COMPONENTS else fields.get("source") if ev["source"] == "service" else None
        if isinstance(lane, str) and lane in self.strip:
            self.tally(self.strip[lane], at)
        kind = kind_of(ev)
        if kind == "gap":
            self.health_gap(seq, ev, fields, at)
        first = self.first_seen(fields.get("image")) if kind == "outbound" else None
        if kind in COUNTED:
            self.tally(self.counts[kind], occurred)
            if first:
                self.tally(self.counts["outbound_first_seen"], occurred)
        if kind:
            try:
                row = self.row(seq, ev, fields, kind, at, first)
            except Skip:
                self.skipped += 1
            else:
                item = (at.timestamp(), seq, row)
                if len(self.recent) < RECENT:
                    heapq.heappush(self.recent, item)
                elif item[:2] > self.recent[0][:2]:
                    heapq.heapreplace(self.recent, item)
        if ev["source"] == "defender" and ev.get("event") == "protection_state" and occurred:
            if self.defender is None or (occurred, seq) > self.defender[:2]:
                pair = tuple(v if isinstance(v, str) else None for v in (fields.get("state"), fields.get("component")))
                code = DEFENDER_CODES.get(pair, ev["event"])
                self.defender = (occurred, seq, fields.get("state"), code)
        if ev["source"] == "scheduler":
            self.job(seq, ev, fields)

    def health_gap(self, seq, ev, fields, at):
        source = fields.get("source", ev["source"])
        source = source if isinstance(source, str) and IDENT.fullmatch(source) else ev["source"]
        if not IDENT.fullmatch(ev["action"]) or not IDENT.fullmatch(source):
            self.skipped += 1
            return
        interval = "interval_start" in fields or "interval_end" in fields
        start = seconds(fields.get("interval_start")) if interval else (stamp(at) if at else None)
        end = seconds(fields.get("interval_end")) if interval else (stamp(at) if at else None)
        reason = fields.get("reason") if isinstance(fields.get("reason"), str) else None
        self.gap({"seq": seq, "source": source, "action": ev["action"], "start": start, "end": end,
                  "reason": text(reason, 400)})

    def row(self, seq, ev, fields, kind, at, first):
        if at is None:
            raise Skip("record has no usable time")
        event = ev.get("event")
        if event is not None:
            ident(event, EVENT)
        source = fields.get("source") if kind == "gap" and isinstance(fields.get("source"), str) else ev["source"]
        row = {"seq": seq, "time": stamp(at), "kind": kind, "action": ident(ev["action"]), "source": ident(source),
               "event": event, "basis": ev.get("basis") if ev.get("basis") in BASIS else "unknown"}
        for key in ROW_FIELDS[kind]:
            row[key] = CONVERT[key](fields.get(key))
        if kind == "outbound":
            row["first_seen"] = first
            row["process_link"] = None
        if kind == "executions":
            row["signer"] = row["signer_status"] = None
        if kind == "gap":
            row["text"] = text(fields.get("reason") if isinstance(fields.get("reason"), str) else None, 400)
        return row

    def job(self, seq, ev, fields):
        name, action, run = fields.get("job"), ev["action"], ev.get("record")
        if not isinstance(name, str) or action not in JOB_ACTIONS:
            return
        current = self.jobs.get(name)
        if action == "started" or current is None or current["run"] != run:
            if action == "finding":
                return
            if len(self.jobs) >= JOBS and name not in self.jobs:
                del self.jobs[min(self.jobs, key=lambda k: self.jobs[k]["seq"])]
            kind = fields.get("kind") if isinstance(fields.get("kind"), str) else None
            current = self.jobs[name] = {"kind": kind, "run": run, "seq": seq, "status": "running",
                                         "started": ev.get("occurred") if action == "started" else None,
                                         "finished": None, "interval": fields.get("interval_seconds"),
                                         "summary": None, "findings": []}
            if action == "started":
                return
        current["seq"] = seq
        if action == "finding":
            if current["kind"] == "advisories" and len(current["findings"]) < FINDINGS:
                package = " ".join(v for v in (fields.get("package"), fields.get("version")) if isinstance(v, str))
                advisory = fields.get("advisory")
                if isinstance(advisory, str):
                    current["findings"].append({"id": text(advisory, 64), "package": text(package, 160),
                                                "severity": "unknown"})
            return
        current["status"], current["finished"] = action, ev.get("occurred")
        if isinstance(fields.get("interval_seconds"), int):
            current["interval"] = fields["interval_seconds"]
        if action == "completed":
            parts = [f"{k.replace('_', ' ')} {v}" for k, v in sorted(fields.items())
                     if type(v) is int and k not in {"scheduled_epoch", "interval_seconds"}]
            current["summary"] = ", ".join(parts) or None
        elif action == "failed":
            current["summary"] = fields.get("reason") if isinstance(fields.get("reason"), str) else None
        else:
            current["summary"] = "Interrupted run acknowledged; its outcome is unknown."

    # -- building -------------------------------------------------------------------------------------------------

    def activity(self, end):
        window = range(end - WINDOW_MINUTES, end)
        counts = {k: sum(c[m] for m in window if m in c) for k, c in self.counts.items()}
        if self.programs_full or self.expired:
            counts["outbound_first_seen"] = None
        recent = [row for _, _, row in sorted(self.recent, key=lambda item: item[:2], reverse=True)]
        return {"status": "collected", "reason": None, "window_hours": WINDOW_MINUTES // 60, "counts": counts,
                "omitted": 0, "recent": recent}

    def record_strip(self, end):
        lanes = []
        for lane in COMPONENTS:
            counter = self.strip[lane]
            if not counter and lane not in self.lanes:
                continue
            start = end - STRIP_BUCKETS * BUCKET_MINUTES
            counts = [sum(counter[m] for m in range(start + i * BUCKET_MINUTES, start + (i + 1) * BUCKET_MINUTES)
                          if m in counter) for i in range(STRIP_BUCKETS)]
            if any(counts) or lane in self.lanes:
                lanes.append({"source": lane, "counts": counts})
        return {"status": "collected", "reason": None, "end": stamp(datetime.fromtimestamp(end * 60, timezone.utc)),
                "lanes": lanes}

    def gap_list(self, now):
        since, entries = stamp(now - timedelta(hours=24)), []
        if self.expired:
            entries.append({"seq": None, "source": "retention", "action": "local_history_expired", "start": None,
                            "end": None, "reason": f"Records 1 to {self.expired} are only in the independent archive."})
        stamp_now = stamp(now)
        entries += [g for g in self.gaps if (g["end"] is None or g["end"] >= since)
                    and (g["start"] is None or g["start"] <= stamp_now)]
        return entries[-GAPS:]

    def defender_block(self, cfg, fact, preferences, now):
        """realtime_event from the journal (when the channel is selected); tamper, mode, versions and scan ends from
        the status provider. realtime is the newer of the two. A provider that failed gives unknown, one that has not
        answered yet gives null (not collected yet). preferences is its own block (Get-MpPreference, a separate read),
        sent also when the Defender block itself is unknown; tamper_off_accepted is the signed configuration's
        [defender] tamper_off_accepted."""
        status, at, reason = fact.current(now, "Defender status (Get-MpComputerStatus)")
        channel = "defender" in cfg.channels
        settings = preferences_block(preferences, now)
        if status is None and not channel:
            # The block is unknown, but a preferences reading is kept (the contract's x-kept): Defender's settings are
            # still facts, and the panel shows them as not in effect because Defender's state is unknown.
            return {**unknown(NOT_BUILT["defender"] + " " + reason), "preferences": settings}
        realtime, event, event_time = "unknown", None, None
        if channel and self.defender:
            occurred, seq, state, code = self.defender
            realtime = state if state in {"enabled", "disabled"} else "unknown"
            event = {"event": code if EVENT.fullmatch(code) else "protection_state", "time": stamp(occurred), "seq": seq}
            event_time = occurred.timestamp()
        added = {"tamper_off_accepted": cfg.defender.get("tamper_off_accepted") is True,
                 "preferences": settings}
        if status is None:
            failed = fact.view()[1] is not None
            flag = "unknown" if failed else None
            return {"status": "collected", "reason": reason, "realtime": realtime, "realtime_event": event,
                    "tamper": flag, "mode": flag, "engine": None, "platform": None, "quick_scan_end": None,
                    "full_scan_end": None, **added}
        if isinstance(status["realtime"], bool) and (event_time is None or at >= event_time):
            realtime = "enabled" if status["realtime"] else "disabled"
        version = lambda v: v if isinstance(v, str) and VERSION.fullmatch(v) else None
        return {"status": "collected", "reason": fact.read_note(at), "realtime": realtime, "realtime_event": event,
                "tamper": {True: "on", False: "off"}.get(status["tamper"], "unknown"),
                "mode": MODES.get(status["mode"], "unknown"), "engine": version(status["engine"]),
                "platform": version(status["platform"]), "quick_scan_end": seconds(status["quick_scan_end"]),
                "full_scan_end": seconds(status["full_scan_end"]), **added}

    def job_items(self, status):
        scheduler = status["components"].get("scheduler") or {}
        held = set((scheduler.get("reason") or "").split(", "))
        newest = sorted(self.jobs.items(), key=lambda kv: kv[1]["seq"], reverse=True)[:16]
        items = []
        for name, j in sorted(newest):
            if not IDENT.fullmatch(name) or not (isinstance(j["run"], str) and IDENT.fullmatch(j["run"])):
                continue  # Not representable as a job item (the scheduler writes neither).
            state = j["status"]
            if state == "running" and (status["phase"] != "running" or name in held):
                state = "interrupted"
            interval = j["interval"] if type(j["interval"]) is int and 1 <= j["interval"] <= 31536000 else None
            findings = j["findings"] if j["kind"] == "advisories" and state == "completed" else None
            items.append({"job": name, "kind": j["kind"] if j["kind"] in JOB_KINDS else "other",
                          "tool": TOOLS.get(j["kind"], "unknown"), "status": state, "run_id": j["run"],
                          "started": seconds(j["started"]), "finished": seconds(j["finished"]),
                          "interval_seconds": interval, "summary": text(j["summary"], 400), "findings": findings})
        return items

    def program_block(self, kind, now):
        """programs.<kind> from its learner, within PROGRAM_BYTES; unknown with the reason when the learner failed
        or the block could not be built. App Control's policy state is not read here (CiTool is never run): None,
        so the producer infers the mode from the last load event and says so.
        Rebuilt when the learner took new records or the last build is a minute old; a build that took longer than
        BUILD_SECONDS is reused for up to a minute, so full tables (about 2 s for both) do not slow every write. A
        reused block built in an earlier second says so: its reason starts "As of HH:MM:SS UTC." (the build time; the
        contract has no per-block time), so it never looks as fresh as `written`."""
        learner = self.learners.get(kind)
        if learner is None:
            reason = self.failures[kind]
        else:
            held, at = self.built.get(kind), now.timestamp()
            if held and 0 <= at - held[1] < 60 and (held[0] == self.folded[kind] or held[2] > BUILD_SECONDS):
                if int(at) == int(held[1]):
                    return held[3]
                built = datetime.fromtimestamp(held[1], timezone.utc).strftime("%H:%M:%S")
                return {**held[3], "reason": reasoned(f"As of {built} UTC.", *held[4])}  # never fresher than it is
            began = time.monotonic()
            try:
                block = outbound.programs_outbound(learner, now) if kind == "outbound" \
                    else appcontrol.programs_app_control(learner, now, None)
                parts = (block["reason"], cut(block))
                block["reason"] = reasoned("", *parts)
                self.problems.pop(kind, None)
                self.built[kind] = (self.folded[kind], at, time.monotonic() - began, block, parts)
                return block
            except Exception as exc:  # shown as unknown with the reason, journaled once; the learner is kept
                reason = f"The {LEARNERS[kind]} could not build its block at {stamp(now)}: {why(exc)}"
        self.problems[kind] = reason
        return unknown(reason)


def bounded(block):
    """A collected programs block cut to PROGRAM_BYTES of the file: entries dropped from the end of its larger list
    (both lists are ordered most significant first), counted in omitted and in a sentence appended to the producer's
    own reason, which is kept (reasoned)."""
    block["reason"] = reasoned("", block["reason"], cut(block))
    return block


def cut(block):
    """Drop entries until the block fits PROGRAM_BYTES; counted in omitted. The sentence saying so, or None."""
    size = lambda value: len(encode(value)) - len(PREFIX) - len(SUFFIX)
    total, dropped = size(block), {"pending": 0, "allow_list": 0}
    while total > PROGRAM_BYTES and (block["pending"] or block["allow_list"]):
        key = max((k for k in dropped if block[k]), key=lambda k: size(block[k]))
        total -= size(block[key].pop()) + 1
        dropped[key] += 1
    if not any(dropped.values()):
        return None
    for key, n in dropped.items():
        if "omitted" in block:
            block["omitted"][key] = min(block["omitted"][key] + n, 1000000000)
    return (f"Left out to keep the snapshot within its size limit: {dropped['pending']} pending and "
            f"{dropped['allow_list']} allow-list entries.")


def reasoned(lead, own, appended, limit=300):
    """lead, the producer's own reason and an appended sentence as one reason within limit code points: the appended
    part is cut first, then the middle of the producer's reason (its start and its end, such as a command, stay).
    None when all are empty."""
    lead, own, appended = lead or "", own or "", appended or ""
    gap = " " if lead and own else ""
    head = lead + gap + own
    if len(head) > limit:
        room = limit - len(lead) - len(gap) - 3
        own = own[:room // 2] + "..." + own[len(own) - (room - room // 2):]
        head = lead + gap + own
    if appended:
        extra = (" " if head else "") + appended
        room = limit - len(head)
        head += extra if len(extra) <= room else extra[:room - 3] + "..." if room > 3 else ""
    return head or None


def service_block(status, scm):
    """service.* from the parsed status file. A status the contract cannot represent is a failure, never guessed."""
    if status.get("heartbeat_age_seconds") is None:
        raise Failed("status", "service status unavailable: " + str(status.get("reason")))
    phase, heartbeat = status["phase"], seconds(status["updated"])
    if phase not in PHASES or heartbeat is None:
        raise Failed("status", "service status phase or heartbeat is outside the snapshot contract")
    pid = status.get("pid")
    config_revision = status.get("config")
    components = []
    for name, c in status["components"].items():
        if name not in COMPONENTS:
            continue  # The contract names only collectors, the scheduler and delivery (not this writer).
        failure = c.get("last_failure")
        if failure is not None:
            if not isinstance(failure, dict) or seconds(failure.get("at")) is None:
                raise Failed("status", f"service status component {name} has an unreadable last failure")
            failure = {"reason": text(failure.get("reason") if isinstance(failure.get("reason"), str) else None, 300),
                       "at": seconds(failure["at"])}
        components.append({"name": name, "state": c["state"] if c["state"] in COMPONENT_STATES else "unknown",
                           "updated": seconds(c.get("updated")), "reason": text(c.get("reason"), 300),
                           "last_failure": failure})
    return {"phase": phase, "heartbeat": heartbeat,
            "pid": pid if type(pid) is int and 0 <= pid <= 4294967295 else None,
            "started": seconds(status.get("started")),
            "config_revision": config_revision if isinstance(config_revision, str) and HEX.fullmatch(config_revision) else None,
            "scm": scm, "components": components[:16]}


def alerts_block(summary, status, cfg, now):
    """The evaluator's journaled result when [alerts] is enabled; not_collected when it is off, unknown when the
    service reports the evaluator failing or no evaluation has completed yet."""
    if not cfg.alerts.get("enabled"):
        return {"status": "not_collected", "reason": NOT_BUILT["alerts"]}
    component = status["components"].get("alerts")
    if isinstance(component, dict) and component.get("state") in {"failed", "degraded"}:
        reason = component.get("reason") if isinstance(component.get("reason"), str) else "no reason recorded"
        return unknown("The alert evaluator is failing; alert records are in wardbook query all. " + text(reason, 200))
    return summary.alerts.block(now, bool(summary.expired))


def build(summary, status, cfg, now, sequence, writes, facts, interval=INTERVAL):
    end = minute(now)
    summary.horizon()
    summary.lanes = {lane for lane in (*cfg.service.get("sources", {}), *(("scheduler",) if cfg.jobs else ()),
                                       *(("delivery",) if cfg.delivery else ())) if lane in COMPONENTS}
    clock = now.timestamp()
    return {
        "schema": SCHEMA, "written": stamp(now), "sequence": sequence, "interval_seconds": interval,
        "service": service_block(status, scm_block(facts["scm"], clock)),
        "recent_writes": writes,
        "integrity": {"chain": chain_block(facts["chain"], summary.state, clock),
                      "checkpoints": checkpoints_block(cfg, facts.get("receipts"), clock),
                      "gaps": summary.gap_list(now)},
        "record_strip": summary.record_strip(end),
        "activity": summary.activity(end),
        "alerts": alerts_block(summary, status, cfg, now),
        "protection": {"defender": summary.defender_block(cfg, facts["defender"], facts["defender_preferences"], clock),
                       "bitlocker": bitlocker_block(facts["bitlocker"], facts["bitlocker_shell"], clock),
                       "account": account_block(cfg, facts.get("account"), facts.get("membership"), clock),
                       "controls": controls_block(facts["controls"], clock)},
        "programs": {"app_control": summary.program_block("app_control", now),
                     "outbound": summary.program_block("outbound", now)},
        "jobs": {"status": "collected", "reason": None, "items": summary.job_items(status)},
    }


def audit(value):
    """Defence in depth over the builders: no NUL, no lone surrogate, safe integers only, plain JSON values."""
    if isinstance(value, dict):
        for item in value.values():
            audit(item)
    elif isinstance(value, list):
        for item in value:
            audit(item)
    elif isinstance(value, str):
        if "\x00" in value or any("\ud800" <= c <= "\udfff" for c in value):
            raise Failed("build", "snapshot string holds a character the contract forbids")
    elif isinstance(value, int) and not isinstance(value, bool):
        if abs(value) > 2**53 - 1:
            raise Failed("build", "snapshot integer exceeds the safe range")
    elif value is not None and not isinstance(value, bool):
        raise Failed("build", "snapshot holds a value that is not plain JSON")


def fit(doc):
    """Encode within MAX_BYTES, dropping the oldest activity rows (counted in activity.omitted) only if needed."""
    audit(doc)
    data = encode(doc)
    recent = doc["activity"]["recent"]
    while len(data) > MAX_BYTES and recent:
        excess = len(data) - MAX_BYTES
        while excess > 0 and recent:
            excess -= len(encode(recent.pop())) - len(PREFIX) - len(SUFFIX) + 1
            doc["activity"]["omitted"] += 1
        data = encode(doc)
    if len(data) > MAX_BYTES:
        raise Failed("build", f"snapshot is {len(data)} bytes without activity rows; the limit is {MAX_BYTES}")
    return data


def existing_sequence(path):
    """Sequence of the snapshot.js already in the folder: 0 if absent, None if it cannot be read as one."""
    try:
        with path.open("rb") as src:
            raw = src.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return 0
    try:
        body = raw.decode("ascii")
        doc = json.loads(body[len(PREFIX):-len(SUFFIX)]) if body.startswith(PREFIX) and body.endswith(SUFFIX) else None
    except (UnicodeError, ValueError):
        return None
    value = doc.get("sequence") if isinstance(doc, dict) else None
    return value if type(value) is int and value >= 0 else None


def check_output(directory, root):
    """The panel folder must exist as a plain local directory outside the journal and pass acl_check."""
    directory = Path(directory)
    if not plain_path(str(directory), "windows") or len(PureWindowsPath(str(directory)).parts) < 2:
        raise Failed("check", f"panel folder {directory} is not a plain absolute local path below a drive root")
    try:
        info = directory.lstat()
    except FileNotFoundError:
        raise Failed("check", f"panel folder {directory} does not exist; an administrator creates it") from None
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise Failed("check", f"panel folder {directory} is not a plain directory (a file, link or junction)")
    real, journal_root = directory.resolve(), Path(root).resolve()
    if real.is_relative_to(journal_root) or journal_root.is_relative_to(real):
        raise Failed("check", "the panel folder and the journal must be separate directories")
    try:
        acl_check(directory)
    except Invalid as exc:
        raise Failed("check", f"panel folder {directory} refused: {exc}") from exc


def acl_check(directory):
    """control.protected() for the folder itself, with NT SERVICE\\WardbookAudit as an allowed writer, plus a read
    check: Users (or Authenticated Users) may read the folder and the files created in it. Reads ACLs only."""
    if os.name != "nt":
        raise Invalid("the panel folder check needs Windows")
    from .control import ACL_PREFLIGHT
    from .windows_controls import powershell
    powershell(ACL_PREFLIGHT + PANEL_CHECK, {"path": str(Path(directory).absolute()), "service": SERVICE_SID,
                                            "readers": list(READERS)})


# The read-only providers behind the facts; a Writer takes a copy when it is made (tests replace entries).
PROVIDERS = {"scm": service_manager_state, "defender": posture.defender_status,
             "defender_preferences": posture.defender_preferences, "bitlocker": posture.bitlocker_volumes,
             "bitlocker_shell": posture.bitlocker_protection, "account": posture.account_policy,
             "membership": posture.account_membership, "ledger": control_history, "control_read": win.read,
             "control_observe": win.observation, "receipt": custody.signed_receipt, "inspect": journal.inspect,
             "system_volume": system_volume, "drive_devices": drive_devices}
PRIME_SECONDS = 300  # write-snapshot waits this long, at most, for the first readings


class Writer:
    """One snapshot per cycle(). A refused or failed write raises Failed and leaves the previous file in place."""

    def __init__(self, root, directory, cfg, *, interval=INTERVAL, clock=time.time):
        self.root, self.directory, self.cfg = Path(root), Path(directory), cfg
        self.interval, self.clock = interval, clock
        self.state_dir = self.root / "service-state"
        self.summary = self.saved = None
        self.checked = False
        self.check_failure, self.check_at = None, 0.0
        self.retry_at = 0.0
        self.replace_failures = 0
        self.journaled = set()  # programs blocks whose current failure is already in the journal
        p = self.providers = dict(PROVIDERS)
        reads = {"scm": p["scm"], "defender": p["defender"], "defender_preferences": p["defender_preferences"],
                 "bitlocker": p["bitlocker"],
                 "bitlocker_shell": p["bitlocker_shell"],
                 "controls": Controls(p["ledger"], p["control_read"], p["control_observe"], clock,
                                      cfg.defender.get("trusted_folder")),
                 "chain": self.verify}
        owner = cfg.panel.get("owner_account")
        if owner:  # without it the account block is not_collected and nothing is read
            reads["account"], reads["membership"] = p["account"], (lambda read=p["membership"]: read(owner))
        if cfg.delivery:
            reads["receipts"] = Receipts(self.root, cfg.delivery, p["receipt"], clock)
        self.facts = {name: Fact(name, read, *REFRESH[name], clock,
                                 due=clock() + CHAIN_DELAY if name == "chain" else 0.0) for name, read in reads.items()}

    def verify(self):
        """The periodic full verify, with the newest verified custody receipt as checkpoint when there is one. Any
        exception is a failed verify (the contract's rule), recorded with its reason. Reads files only, no lock."""
        held = self.facts["receipts"].view()[0] if "receipts" in self.facts else None
        receipt = held[1]["newest"] if held else None
        pending = sum(1 for _ in self.root.glob("*.pending"))
        try:
            st = self.providers["inspect"](self.root, checkpoint=receipt)
        except Exception as exc:
            return {"result": "failed", "reason": why(exc), "pending": pending, "receipt": None}
        return {"result": "ok", "reason": None, "pending": pending, "receipt": receipt, "sequence": st.sequence,
                "segments": st.segments, "digest": st.digest.hex()}

    def prime(self, timeout=PRIME_SECONDS):
        """Read every fact once now and wait for the answers, up to timeout: the write-snapshot command. The chain
        verify runs last, after the receipts. The service never calls this."""
        deadline = time.monotonic() + timeout
        rest = [f for name, f in self.facts.items() if name != "chain"]
        for group in (rest, [self.facts["chain"]]):
            for fact in group:
                fact.poll(force=True)
            for fact in group:
                fact.join(max(0.0, deadline - time.monotonic()))

    def check(self):
        """The folder check before the first write; after a refusal it is repeated at most once a minute."""
        if self.check_failure is not None and self.clock() < self.check_at:
            raise self.check_failure
        try:
            check_output(self.directory, self.root)
        except Failed as exc:
            self.check_failure, self.check_at = exc, self.clock() + 60
            raise
        self.checked = True

    def load(self):
        path = self.state_dir / STATE
        saved = {"sequence": 0, "stream": None, "journal_sequence": 0, "recent_writes": []}
        if path.exists():
            with path.open("rb") as src:
                raw = src.read(65537)
            doc = parse(raw) if len(raw) <= 65536 else None
            if (not isinstance(doc, dict) or set(doc) != set(saved) or type(doc["sequence"]) is not int
                    or not 0 <= doc["sequence"] <= 2**53 - 1 or type(doc["journal_sequence"]) is not int
                    or not isinstance(doc["recent_writes"], list) or not all(
                        isinstance(w, dict) and set(w) == {"written", "rows"} and isinstance(w["written"], str)
                        and type(w["rows"]) is int for w in doc["recent_writes"])):
                raise Failed("state", f"writer state {path} is malformed; refusing to guess the sequence")
            saved = doc
        found = existing_sequence(self.directory / NAME)
        if found is None and not path.exists():
            raise Failed("state", f"{self.directory / NAME} exists but its sequence cannot be read, and no saved "
                         "sequence exists; refusing to restart the sequence")
        saved["sequence"] = max(saved["sequence"], found or 0)
        return saved

    def save(self, sequence, writes):
        doc = {"sequence": sequence, "stream": self.summary.identity["stream"],
               "journal_sequence": self.summary.state.sequence, "recent_writes": writes}
        temp = self.state_dir / (STATE + ".tmp")
        with temp.open("wb") as f:
            f.write(canonical(doc))
            f.flush()
            os.fsync(f.fileno())
        publish(temp, self.state_dir / STATE)

    def refresh(self):
        if self.summary is not None:
            try:
                self.summary.advance(self.root)
                return
            except (OSError, Invalid) as exc:
                self.summary, self.retry_at = None, self.clock() + 60
                raise Failed("journal", f"new journal segments could not be read ({type(exc).__name__}: {exc}); "
                             "summaries are rebuilt from a full read within a minute") from exc
        if self.clock() < self.retry_at:
            raise Failed("journal", "waiting to rebuild the summaries after a journal read failure")
        same = self.saved["stream"] == journal.identity(self.root)["stream"]
        try:
            self.summary = Summary.seed(self.root, self.saved["journal_sequence"] if same else 0, self.clock,
                                        self.providers["system_volume"], self.providers["drive_devices"])
        except (OSError, Invalid) as exc:
            self.retry_at = self.clock() + 60
            raise Failed("journal", f"the journal could not be read ({type(exc).__name__}: {exc})") from exc

    def journal_problems(self):
        """Each programs block that turned unknown is journaled once (a health note, shown among the gaps), after
        the write; again only after it was shown collected in between. Each fact read in JOURNALED that failed is
        journaled the same way (panel_read_failed), again only after it read successfully in between. A failed
        notices.json write likewise (notices_write_failed), again only after a write succeeded in between. A failed
        append is a Failed of kind journal and is retried next cycle; the snapshot is already written."""
        from .service import health
        notes = {kind: ("panel_block_unavailable", f"programs.{kind}", reason)
                 for kind, reason in self.summary.problems.items()}
        if self.notices.failure is not None:
            notes["notices"] = ("notices_write_failed", "notices", self.notices.failure)
            key = getattr(self, "notice_key", None)
            if key != getattr(self, "notice_reason", None):
                self.journaled.discard("notices")  # a changed reason (a new episode) is reported again
            self.notice_reason = key
        for name, block in JOURNALED.items():  # a failed fact read (JOURNALED), once until it reads again
            bad = self.facts[name].view()[1] if name in self.facts else None
            if bad:
                notes["fact:" + name] = ("panel_read_failed", block, f"the {name} read at {when(bad[0])} failed: {bad[1]}")
        self.journaled &= set(notes)
        for kind in sorted(set(notes) - self.journaled):
            action, block, reason = notes[kind]
            try:
                health(self.root, self.cfg, "panel", action, "degraded", f"{block}: {reason}"[:300])
            except (OSError, Invalid) as exc:
                raise Failed("journal", f"{block}: {action} could not be journaled "
                             f"({type(exc).__name__}: {exc})") from exc
            self.journaled.add(kind)

    def cycle(self, now=None):
        from . import notices
        from .service import read_status
        if "notices" not in vars(self):  # the feed's state: budget decisions, last content, failure (wardbook.notices)
            self.notices = notices.Feed(self.root, self.directory)
        if not self.checked:
            self.check()
        if self.saved is None:
            self.saved = self.load()
        for fact in self.facts.values():
            fact.poll()
        self.refresh()
        now = (now or datetime.fromtimestamp(self.clock(), timezone.utc)).replace(microsecond=0)
        sequence = self.saved["sequence"] + 1
        if sequence > 9007199254740991:
            raise Failed("state", "snapshot sequence exhausted")
        writes = [*self.saved["recent_writes"], {"written": stamp(now), "rows": min(self.summary.appended, 10**9)}]
        writes = writes[-WRITES:]
        doc = build(self.summary, read_status(self.root), self.cfg, now, sequence, writes, self.facts, self.interval)
        data = fit(doc)
        try:
            write_atomic(self.directory, data)
        except PermissionError as exc:
            self.replace_failures += 1
            raise Failed("replace", f"snapshot.js could not be replaced ({type(exc).__name__}: {exc}); the previous "
                         f"file stays, retried next cycle ({self.replace_failures} in a row)") from exc
        self.replace_failures = 0
        self.save(sequence, writes)
        self.saved = {**self.saved, "sequence": sequence, "recent_writes": writes}
        self.summary.appended = 0
        try:  # snapshot.js is written: a failed feed write is recorded, journaled once below, and retried next cycle
            self.notices.publish(write_atomic, self.summary.alerts, doc["alerts"]["status"], self.cfg.alerts, now,
                                 sequence, doc["service"]["heartbeat"], self.summary.state)
        except OSError as exc:
            self.notice_key = failure_key(exc)  # the episode; the text below is for display only
            self.notices.failure = (str(exc) if isinstance(exc, notices.Quiet) else
                                    f"{notices.NAME} could not be written ({why(exc)}); the previous file stays, "
                                    "retried next cycle")
        self.journal_problems()
        return {"output": str(self.directory / NAME), "sequence": sequence, "written": doc["written"],
                "bytes": len(data), "rows": len(doc["activity"]["recent"]), "omitted": doc["activity"]["omitted"],
                "skipped_records": self.summary.skipped}


def write_once(journal_dir, directory, cfg):
    """The write-snapshot command: one cycle through the service's code path, under the service-state lock."""
    root = Path(journal_dir).resolve(strict=True)
    journal.identity(root)
    state = root / "service-state"
    journal.subfolder(state, exist_ok=True)
    (state / "writer.lock").touch(exist_ok=True)
    with journal.writer(state):
        writer = Writer(root, directory, cfg)
        writer.prime()
        return writer.cycle()
