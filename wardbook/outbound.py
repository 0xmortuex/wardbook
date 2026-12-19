"""Outbound allow-list, learning mode only (version 0.1; design/outbound-learning.md).

Folds verified journal records into a bounded per-program summary of outbound connections (Security 5156 permitted,
5157 blocked), proposes a candidate allow-list and reports what such a list would have blocked. It never creates a
rule, changes a setting or blocks anything; approval is the owner's, through the signed-list flow of version 0.2.

Identity. A connection names its program by device path (\\device\\harddiskvolumeN\\...). Each distinct path is one
identity. Paths are compared as NTFS does as far as the standard library allows: each character upper-cased on its
own when that gives one character, no full case folding, no normalisation; paths that still differ in any code point
are different programs, and a salvaged path is also keyed by its native digest. A path with any character outside
printable ASCII always needs review. A program of this PC's own records (LIVE) takes its letter from this PC's drive
lookup when it could be read (votes are not consulted for it). Any other volume is shown with a drive letter only from
repeated, consistent evidence:
each process record (4688, 4689, Sysmon 1 or 5) whose pid and path after the drive match a connection's pid and path
after the volume, in the same host and boot (or the same source and epoch), is one vote; one vote per process, at most
VOTES_PER_BOOT per boot for one volume and letter; votes older than VOTE_DAYS before the report time are ignored. The
leading letter needs at least MIN_VOTES votes and more than twice all other letters' votes for that volume, and the
volume likewise for that letter; otherwise the program is unresolved. Conflicting votes are counted. Grouping of
versioned folders, the same path on another volume or the same SHA-256 is only ever a suggestion. A shared host such
as svchost.exe is one identity: the events do not name the service.

Signer. Taken only from Sysmon's process-start report (event 1, when Sysmon is configured to record it; its field
names for that event are UNVERIFIED, see windows_xml.py): Sysmon checked the signature, wardbook did not, and every
name is a claim. A drive path counts as signed and valid only when a start of that same path carries signature_status
"Valid" and signed_claimed "true", and no observation of the path disagrees: a start reported not valid or unsigned,
a different claimed signer, a new file hash in a start that is not valid, or a recorded file hash that no valid start
reported makes it a conflict for good, with the reason. A new file hash in a valid start with the same claimed signer
is an update: both hashes are kept (at most MAX_HASHES) and the path needs review ("file changed; same signer
(claimed)") until NEW_HOURS after the change. The conflict lives in memory only (this module never writes the
journal), so when the journal's earlier records have expired (`expired`) no path counts as signed and valid: an
earlier start that disagreed may be gone. A signature is information: it never makes an entry `proposed`; a valid
one removes only the "signer not recorded" review reason. A signer is "known" when Sysmon reported it valid, without
conflict, for a file directly in ADMIN_FOLDERS (the name is compared: the event carries no certificate hash); a
signer seen first elsewhere adds a review reason. A Program Files location on the system drive is assumed
administrator-only from
its name only for the report's note: folder permissions are not in the events.

Proposals (window W, default 14 days, ending at the report time; counts and periods are within the window):
`proposed` needs the window complete (an observation at or before its start), at least MIN_COUNT permitted
connections in whole UTC days inside the window, at least MIN_PERIODS separate 24-hour periods (a permitted event
more than 24 hours from every earlier period start begins a new period; measured on the events' own times), a common
port, a program of this PC's own records resolved to a file directly in one of ADMIN_FOLDERS on this PC's system
drive (an allow-list, judged by admin_folder; an import's folders are never judged, so it is never proposed; every
other folder, inside
\\Windows or not, needs review), not a shared or script host, and first seen more than NEW_HOURS ago. Nothing
outside ADMIN_FOLDERS is ever proposed automatically in this version: the owner reviews it.
Events dated more than FUTURE_SECONDS after the learner's clock are refused and counted.

Memory does not grow with the journal: at most MAX_PROGRAMS programs, MAX_PORTS (protocol, port) pairs per program
(then one bucket per protocol), MAX_EXACT exact addresses and MAX_PREFIXES /24 or /48 prefixes per pair, then fixed
scope buckets, MAX_ADDRESSES exact and prefix entries in all, MAX_DAYS day buckets and period starts per pair,
bounded pid, vote, volume, hash and signature tables, and three days of per-minute block counts. When the program table is
full, a new program takes the slot of the tracked program with the least evidence (fewest periods, then fewest
permitted connections, then the oldest last connection); a program with MIN_PERIODS periods and MIN_COUNT permitted
connections on one port is never evicted. An evicted program's counts, and those of a program that found no slot,
move into one untracked aggregate that stays in the totals and the reports. Every eviction, refusal and aggregation
is counted in `limits`. Cost: seed reads each segment once and holds at most one segment's records; advance reads
only segments committed since and leaves the state unchanged if a segment fails; each record is O(1) except an
eviction, which scans the table (O(MAX_PROGRAMS x MAX_PORTS)).
"""
from collections import OrderedDict
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
from ipaddress import ip_address, ip_network
import os
import re
import time

from . import journal
from .codec import Invalid, timestamp

MAX_PROGRAMS, MAX_PORTS, MAX_EXACT, MAX_PREFIXES, MAX_ADDRESSES = 512, 32, 16, 16, 32768
MAX_DAYS, MAX_PIDS, MAX_VOLUMES, MAX_HASHED, MAX_HASHES, MAX_UNTRACKED = 64, 4096, 64, 4096, 4, 4096
MAX_VOTE_KEYS, VOTES_PER_BOOT, VOTE_DAYS, MIN_VOTES = 4096, 4, 30, 2
FUTURE_SECONDS, DAY, TEXT = 300, 86400, 2048  # TEXT: the adapter's own field cap, so a file name is never cut off
WINDOW_DAYS, MAX_WINDOW_DAYS = 14, 60  # design 3.3: collect at least 14 days
MIN_PERIODS, MIN_COUNT, NEW_HOURS, MAX_LISTED_ADDRESSES = 3, 5, 24, 4
REPORT_ROWS = 64  # would-have-been-blocked rows per program
MAX_SIGNED = 4096  # drive paths with a recorded signature report
PANEL_PENDING, PANEL_ALLOW = 24, 32  # the snapshot contract's list maxima
# Reason texts naming the system drive's folders: always through say(), which fills in {windows} and {program_files}.
NO_SIGNER = "signer not recorded: outside {windows} every program needs review until signer data exists"
EXPIRED = ("signer not verifiable: earlier journal records have expired, so an earlier start of this path that "
           "disagreed cannot be ruled out (signature claimed by Sysmon)")
UPDATED = "file changed; same signer (claimed)"
FIRST_SIGNER = ("first program from this signer (claimed by Sysmon): no program in the administrator-only Windows "
                "folders was reported signed by it")
NO_NAME = "signer name not recorded (signature claimed valid by Sysmon)"
ASSUMED = "location assumed administrator-only from its folder name ({program_files}); folder permissions not verified"
OUTSIDE = ("outside the administrator-only Windows folders: in this version only the owner's review can allow it "
           "(a signature is information only)")
WINDOWS_OTHER = "folder inside {windows} not on the administrator-only list: a normal user may be able to write to it"
WRITABLE = "location a normal user can write to (outside {windows} and {program_files})"
SVCHOST_OUTSIDE = "svchost.exe outside {windows}\\System32 or SysWOW64"
# A program whose folders are not judged: an import (its own PC's system drive is not in the events), or any program
# while this PC's system drive is not known. Its location is unknown and it is never proposed.
NOT_RECOGNISED = "folder not recognised: {why}"
IMPORTED = "an imported record's own PC and system drive are not known"


def say(template, system):
    """A reason text with the system drive's folders named: C:\\Windows for system "C"; in words when not known."""
    drive = f"{system}:" if system else None
    return template.format(windows=f"{drive}\\Windows" if drive else "the system drive's Windows folder",
                           program_files=f"{drive}\\Program Files" if drive else "the system drive's Program Files")
COMMON_PORTS = {20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 3478, 5353, 8080, 8443}
SHARED_HOSTS = {"SVCHOST.EXE", "DLLHOST.EXE", "RUNDLL32.EXE", "TASKHOSTW.EXE", "WMIPRVSE.EXE", "BACKGROUNDTASKHOST.EXE"}
SCRIPT_HOSTS = {"NODE.EXE", "PYTHON.EXE", "PYTHONW.EXE", "POWERSHELL.EXE", "PWSH.EXE", "CMD.EXE", "WSCRIPT.EXE",
                "CSCRIPT.EXE", "MSHTA.EXE", "JAVA.EXE", "JAVAW.EXE"}
DEVICE = re.compile(r"\\device\\harddiskvolume([0-9]{1,5})(\\.+)", re.I | re.S)
DRIVE = re.compile(r"([A-Za-z]):(\\.+)", re.S)
VERSION = re.compile(r"(?:APP-|V)?[0-9]+(?:[._-][0-9]+)+[A-Z0-9._-]*")
WINDOWS = "\\WINDOWS\\"
PROGRAM_FILES = ("\\PROGRAM FILES\\", "\\PROGRAM FILES (X86)\\")
# An ALLOW-LIST on purpose: the only folders whose files count as "Windows, administrator-only", for a file DIRECTLY
# in one of them (no deeper subfolder). A list of writable folders to exclude can never be shown complete (some builds
# let users create files in System32\Tasks_Migrated, FxsTmp, debug\WIA, PLA, MachineKeys, spool and tracing folders).
# Folder permissions are never read from events, so even these are assumptions (default Windows permissions: users
# may read and run, not create files). SystemApps and WinSxS subfolders are left out: not justified, so in doubt out.
ADMIN_FOLDERS = frozenset(("\\WINDOWS", "\\WINDOWS\\SYSTEM32", "\\WINDOWS\\SYSWOW64", "\\WINDOWS\\SYSTEM32\\WBEM",
                           "\\WINDOWS\\SYSTEM32\\WINDOWSPOWERSHELL\\V1.0"))


def admin_folder(letter, tail, system):
    """Whether the drive path (tail upper-cased by path_key) is a file directly in one of ADMIN_FOLDERS on the system
    drive `system` (an upper-case letter; None when it is not known, and then no folder counts)."""
    return system is not None and letter == system and tail.rpartition("\\")[0] in ADMIN_FOLDERS


# This PC's own records (the live winevt collector). Their volumes are mapped with this PC's drive lookup when it could
# be read; imported exports (saved-*) keep the votes. Not fixed: the lookup is read once per full read and applied to
# older retained records, so a volume number later reused by another disk gets the wrong letter; letters of other logon
# sessions and network drives are not seen.
LIVE = "live-windows-channel"
SCOPES = ("loopback", "link_local", "multicast", "private", "global", "other", "unknown")
LOCAL = {"loopback", "link_local", "private"}
PRIVATE = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))  # documentation ranges are "other"
STATUS_ORDER = {"proposed": 0, "needs-review": 1, "excluded": 2}
IP = re.compile(r"[0-9A-Fa-f:.]{2,45}")
NOTE = "Learning only: nothing blocked or approved. Proposed only from admin-only Windows folders; rest needs review."


def malformed(ev):
    """Why a verified record cannot be classified, else None: the query views' own test (wardbook.__main__),
    restated here so that this module imports nothing beyond the journal reader."""
    fields = ev.get("fields")
    text = lambda value: value is None or isinstance(value, str)
    if not isinstance(fields, dict):
        return "fields is not an object"
    if not all(isinstance(ev.get(k), str) for k in ("class", "source", "action")):
        return "class, source or action is not a string"
    if not text(ev.get("record")) or not text(ev.get("occurred")):
        return "record or occurred has the wrong type"
    if not all(text(fields.get(k)) for k in ("interval_start", "interval_end", "process_guid")) or not (
            fields.get("pid") is None or type(fields["pid"]) is int):
        return "interval, process or pid field has the wrong type"
    if ev["source"] == "sysmon" or ev["class"] in {"downloads", "files", "connections"}:
        if not isinstance(ev.get("os"), str) or not isinstance(ev.get("occurred"), str) or not (
                text(ev.get("host")) and text(ev.get("boot"))) or not (
                (ev.get("host") and ev.get("boot")) or isinstance(ev.get("epoch"), str)):
            return "correlation identity has the wrong type"
    return None


def clean(value, limit):
    """Attacker-influenced text as data: NUL and lone surrogates removed, cut to limit code points."""
    return "".join(c for c in value if c != "\x00" and not "\ud800" <= c <= "\udfff")[:limit]


def path_key(value):
    """NTFS-like comparison form: each character upper-cased alone when that yields one character."""
    return "".join(u if len(u := c.upper()) == 1 else c for c in value)


def visible(value):
    """Printable ASCII kept; every other character shown as <U+XXXX>, so look-alikes cannot pass as plain text."""
    return "".join(c if " " <= c <= "~" else f"<U+{ord(c):04X}>" for c in value)


def fit_end(value, limit):
    """Keep the end (the file name) when a path must be cut."""
    return value if len(value) <= limit else "..." + value[-(limit - 3):]


def digest(*parts):
    return hashlib.blake2b("\x00".join(parts).encode("utf-8", "surrogatepass"), digest_size=16).digest()


def stamp(seconds):
    if seconds is None:
        return None
    when = datetime.fromtimestamp(seconds, timezone.utc)
    return f"{when.year:04d}-{when.month:02d}-{when.day:02d}T{when.hour:02d}:{when.minute:02d}:{when.second:02d}Z"


def epoch(moment):
    if not isinstance(moment, datetime) or moment.tzinfo is None:
        raise Invalid("time must be an aware datetime")
    return int(moment.timestamp())


def scope_of(addr):
    if addr is None:
        return "unknown"
    try:
        ip = ip_address(addr.split("%", 1)[0].split("/", 1)[0])
    except ValueError:
        return "unknown"
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    for name, test in (("loopback", ip.is_loopback), ("link_local", ip.is_link_local),
                       ("multicast", ip.is_multicast), ("private", any(ip in n for n in PRIVATE if n.version == ip.version)),
                       ("global", ip.is_global)):
        if test:
            return name
    return "other"


def prefix_of(addr):
    ip = ip_address(addr.split("%", 1)[0])
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    bits = 24 if ip.version == 4 else 48
    net = int(ip) >> (ip.max_prefixlen - bits) << (ip.max_prefixlen - bits)
    return f"{ip_address(net) if ip.version == 4 else ip_address(net.to_bytes(16, 'big'))}/{bits}"


def new_stat():
    return [0, 0, 0, None, None, None]  # count, permitted, blocked, first, last (epoch seconds), seq of the first


def bump(stat, permit, when, seq, n=1):
    stat[0] += n
    stat[1 if permit else 2] += n
    if stat[3] is None or when < stat[3]:
        stat[3], stat[5] = when, seq
    if stat[4] is None or when > stat[4]:
        stat[4] = when


def merge(dst, src):
    if src[0]:
        dst[0], dst[1], dst[2] = dst[0] + src[0], dst[1] + src[1], dst[2] + src[2]
        if dst[3] is None or src[3] < dst[3]:
            dst[3], dst[5] = src[3], src[5]
        dst[4] = src[4] if dst[4] is None else max(dst[4], src[4])


def retained(stat):
    return {"count": stat[0], "permitted": stat[1], "blocked": stat[2], "first_seen": stamp(stat[3]),
            "last_seen": stamp(stat[4]), "first_seq": stat[5]}


class Port:
    __slots__ = ("stat", "days", "periods", "exact", "prefixes", "scopes")

    def __init__(self):
        self.stat, self.days, self.periods = new_stat(), {}, []
        self.exact, self.prefixes, self.scopes = {}, {}, {}


class Program:
    __slots__ = ("key", "image", "volume", "tail", "letter_tail", "abnormal", "stat", "ports", "other_ports", "local")

    def __init__(self, key, image, abnormal):
        self.key, self.image, self.abnormal = key, image, abnormal
        self.local = None  # True while every connection of it is this PC's own record (LIVE); False after any import
        self.volume = self.tail = self.letter_tail = None
        self.stat, self.ports, self.other_ports = new_stat(), {}, {}
        if image is not None and (m := DEVICE.fullmatch(image)):
            self.volume, self.tail = int(m[1]), m[2]
        elif image is not None and (m := DRIVE.fullmatch(image)):
            self.letter_tail = (m[1].upper(), m[2])

    def name(self):
        if self.image is None:
            return "(program not recorded)"
        return self.image.rsplit("\\", 1)[-1] or self.image

    def entries(self):
        return (*self.ports.values(), *self.other_ports.values())


class Learner:
    """Rolling outbound summary, folded in record by record in journal order. seed once, then advance."""

    def __init__(self, identity=None, expired=0, clock=time.time, system=None, devices=None, devices_problem=None,
                 system_problem=None):
        """system: this PC's system drive ("C:", snapshot.system_volume), or None with system_problem saying why: then
        no folder is judged and nothing is proposed. devices: this PC's drive lookup ({"c:":
        "\\device\\harddiskvolume3"}, snapshot.drive_devices; its .skipped letters could not be read) or None with
        devices_problem saying why (None: no reader was given); see LIVE. A device that two letters name is left out,
        as in appcontrol: its letter is ambiguous."""
        self.clock, self.identity, self.expired, self.state = clock, identity, expired, None
        self.system = system[0].upper() if system else None
        self.system_problem = None if system else system_problem
        self.drives = self.letters_not_read = None
        if devices is not None:
            back = {}
            for k, v in devices.items():
                if m := re.fullmatch(r"\\device\\harddiskvolume([0-9]{1,5})", v):
                    back.setdefault(int(m[1]), []).append(k[0].upper())
            self.drives = {volume: letters[0] for volume, letters in back.items() if len(letters) == 1}
            self.letters_not_read = list(devices.skipped)  # an appcontrol.Drives
        self.drives_problem = None if devices is not None else devices_problem
        self.programs, self.untracked_keys, self.untracked = {}, set(), Port()
        self.addresses, self.earliest = 0, None
        self.processes, self.connections = OrderedDict(), OrderedDict()
        self.votes = {}  # (volume, letter) -> [votes, last vote time]
        self.voters, self.boot_votes = OrderedDict(), OrderedDict()  # (scope, pid, volume, letter); (scope, volume, letter)
        self.hashes = {}  # digest of a drive path -> set of SHA-256
        self.signed = {}  # digest of a drive path -> Sysmon's signature report (see signature())
        self.blocked_minutes, self.pruned = {}, None
        self.limits = dict.fromkeys((
            "programs_evicted", "programs_untracked", "programs_untracked_events", "ports_aggregated_events",
            "addresses_to_prefix_events", "addresses_to_scope_events", "address_budget_exhausted_events",
            "days_trimmed", "periods_trimmed", "pid_cache_evictions", "vote_cache_evictions", "votes_over_boot_cap",
            "volume_conflicting_votes", "volumes_untracked", "hashed_paths_untracked", "hashes_untracked",
            "signed_paths_untracked"), 0)
        self.skipped = dict.fromkeys(("inbound", "unknown_direction", "malformed_records", "no_time", "future_dated",
                                      "not_windows_connections"), 0)
        self.caveats = dict.fromkeys(("security_gaps", "audit_policy_changes"), 0)

    @classmethod
    def seed(cls, root, clock=time.time, system=None, devices=None, devices_problem=None):
        """One pass over the retained journal, one segment's records in memory at a time (as journal.inspect)."""
        for attempt in range(3):
            bundles = sorted(root.glob("*.retired"))
            try:
                return cls._seed(root, bundles, clock, system, devices, devices_problem)
            except (FileNotFoundError, Invalid):
                if attempt == 2 or bundles == sorted(root.glob("*.retired")):
                    raise

    @classmethod
    def _seed(cls, root, bundles, clock, system, devices, devices_problem):
        st = journal.State(journal.identity(root))
        if bundles:
            from .retention import load_prefix
            load_prefix(st, bundles, False, None)
        learner = cls(st.identity, st.expired_sequence, clock, system, devices, devices_problem)
        learner.state = replace(st, keys={}, events=[], prefix={})
        for part in sorted(root.glob("*.seg")):
            if st.expired_segments and re.fullmatch(r"[0-9]{12}\.seg", part.name) and int(part.stem) <= st.expired_segments:
                continue
            learner.fold_segment(part)
        if st.expired_segments and learner.state.segments == st.expired_segments:
            raise Invalid("missing live successor to the retired prefix")
        return learner

    def fold_segment(self, part):
        """Verify one segment against the tip, then fold it in; a failure leaves the state as it was."""
        trial = replace(self.state, keys={}, events=[], prefix={})
        journal.consume_segment(trial, part, include_events=True)
        records, trial.events = trial.events, []
        for record in records:
            self.add(record)
        self.state = trial

    def advance(self, root):
        """Fold in the segments committed since the last call; each continues the verified chain tip."""
        if journal.identity(root) != self.identity:
            raise Invalid("the journal identity changed while the learner was running")
        while os.path.lexists(part := root / f"{self.state.segments + 1:012}.seg"):
            self.fold_segment(part)

    # -- folding --------------------------------------------------------------------------------------------------

    def add(self, record):
        seq = int(record["seq"])
        if seq <= self.expired:
            return
        ev = record.get("evidence")
        if not isinstance(ev, dict) or malformed(ev):
            self.skipped["malformed_records"] += 1
            return
        cls, fields = ev["class"], ev["fields"]
        if cls in {"executions", "process_lifecycle"}:
            self.process(ev, fields)
        elif cls == "connections":
            self.connection(ev, fields, seq)
        elif cls == "health" and fields.get("state") != "healthy" and fields.get("source", ev["source"]) == "security":
            self.caveats["security_gaps"] += 1
        elif cls == "policy" and ev["action"] == "audit_policy_changed":
            self.caveats["audit_policy_changes"] += 1

    def when(self, ev):
        try:
            when = int(datetime.fromisoformat(timestamp(ev.get("occurred"))).timestamp())
        except (Invalid, ValueError, OverflowError):
            self.skipped["no_time"] += 1
            return None
        if when > self.clock() + FUTURE_SECONDS:
            self.skipped["future_dated"] += 1
            return None
        return when

    @staticmethod
    def scope(ev):
        host, boot = ev.get("host"), ev.get("boot")
        return ("host", host, boot) if host and boot else ("epoch", ev["source"], str(ev.get("epoch")))

    def remember(self, cache, key, value, counter):
        cache[key] = value
        cache.move_to_end(key)
        if len(cache) > (MAX_VOTE_KEYS if cache is self.voters or cache is self.boot_votes else MAX_PIDS):
            cache.popitem(last=False)
            self.limits[counter] += 1

    def process(self, ev, fields):
        image, pid = fields.get("image"), fields.get("pid")
        if not isinstance(image, str) or "image" in str(fields.get("abnormal", "")).split(",") or not (m := DRIVE.fullmatch(image)):
            return
        letter, tail = m[1].upper(), path_key(m[2])
        sha = fields.get("sha256")
        sha = sha if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha) else None
        path = digest(letter, tail)
        when = self.when(ev)
        if ev["source"] == "sysmon" and ev["action"] == "process_start":
            self.signature(path, fields, sha, when, admin_folder(letter, tail, self.system_of(ev.get("capture") == LIVE)))
        if sha:
            if path not in self.hashes and len(self.hashes) >= MAX_HASHED:
                self.limits["hashed_paths_untracked"] += 1
            else:
                seen = self.hashes.setdefault(path, set())
                if sha not in seen and len(seen) >= MAX_HASHES:
                    self.limits["hashes_untracked"] += 1
                else:
                    seen.add(sha)
        if type(pid) is not int or when is None:
            return
        key = (self.scope(ev), pid)
        self.remember(self.processes, key, (letter, digest(tail)), "pid_cache_evictions")
        if (other := self.connections.get(key)) and other[1] == digest(tail):
            self.vote(key, other[0], letter, when)

    def signature(self, path, fields, sha, when, windows):
        """Fold Sysmon's signature report of one start of the drive path (digest; windows: directly in one of
        ADMIN_FOLDERS). Valid only with status "Valid" and signed "true". A new file hash in a valid start with
        the same claimed signer is an update (hashes kept, change time recorded); any other disagreement (validity,
        claimed signer, file hash of a start that is not valid, too many versions, a change at no known time) is a
        conflict for good."""
        status, signed, signer = (fields.get(k) if isinstance(fields.get(k), str) else None
                                  for k in ("signature_status", "signed_claimed", "signer_claimed"))
        if status is None and signed is None and signer is None:
            return  # no signature report: Sysmon is not configured to record it, or another source
        valid = status == "Valid" and signed == "true"
        held = self.signed.get(path)
        if held is None:
            if len(self.signed) >= MAX_SIGNED:
                self.limits["signed_paths_untracked"] += 1
                return
            self.signed[path] = {"valid": valid, "signed": signed, "signer": signer, "sha256": sha,
                                 "hashes": [sha] if sha else [], "changed": None, "conflict": None, "windows": windows}
        elif held["conflict"] is None:
            if valid != held["valid"]:
                held["conflict"] = "signature conflict: Sysmon reported this path both signed and valid and not"
            elif signer != held["signer"]:
                held["conflict"] = "signature conflict: a different signer was claimed for this path"
            elif sha and held["sha256"] and sha != held["sha256"]:
                if not valid:
                    held["conflict"] = "signature conflict: a different file hash was recorded for this path"
                elif when is None:
                    held["conflict"] = "signature conflict: the file changed at a time that was not recorded"
                elif sha not in held["hashes"] and len(held["hashes"]) >= MAX_HASHES:
                    held["conflict"] = f"signature conflict: more than {MAX_HASHES} file versions were recorded for this path"
                else:
                    if sha not in held["hashes"]:
                        held["hashes"].append(sha)
                    held["sha256"], held["changed"] = sha, when if held["changed"] is None else max(held["changed"], when)
            elif sha:
                held["sha256"] = sha
                if sha not in held["hashes"]:
                    held["hashes"].append(sha)

    def signature_of(self, letter, tail, now):
        """(state, the held report or None, review reason or None) of a drive path; see signature_state."""
        return self.signature_state(digest(letter, tail) if letter is not None else None, now)

    def signature_state(self, path, now):
        """State of a drive path (digest): not_recorded, conflict, not_valid, history_incomplete (valid, but earlier
        records have expired), updated (valid; the file changed within NEW_HOURS) or valid. A recorded file hash that
        no valid start reported is a conflict."""
        held = self.signed.get(path)
        if held is None:
            return "not_recorded", None, None
        if held["conflict"]:
            return "conflict", held, held["conflict"]
        recorded = self.hashes.get(path, set())
        if held["valid"] and (recorded - set(held["hashes"]) if held["hashes"] else len(recorded) > 1):
            return "conflict", held, "signature conflict: more than one file hash was recorded for this path"
        if not held["valid"]:
            return "not_valid", held, "signer not verified: Sysmon did not report this program's signature as valid"
        if self.expired:
            return "history_incomplete", held, EXPIRED
        if held["changed"] is not None and now - held["changed"] < NEW_HOURS * 3600:
            return "updated", held, UPDATED
        return "valid", held, None

    def known_signers(self, now):
        """Signer claims (names: the event carries no certificate hash) Sysmon reported valid, without conflict, for a
        file directly in one of ADMIN_FOLDERS. Shown as information: outside those folders nothing is proposed in this
        version. O(MAX_SIGNED)."""
        return {held["signer"] for path, held in self.signed.items() if held["windows"] and held["signer"]
                and self.signature_state(path, now)[0] in {"valid", "updated"}}

    def vote(self, key, volume, letter, when):
        """One vote per process instance; at most VOTES_PER_BOOT per boot (or export) for one volume and letter."""
        scope, pid = key
        if (scope, pid, volume, letter) in self.voters:
            return
        self.remember(self.voters, (scope, pid, volume, letter), True, "vote_cache_evictions")
        count = self.boot_votes.get((scope, volume, letter), 0)
        if count >= VOTES_PER_BOOT:
            self.limits["votes_over_boot_cap"] += 1
            return
        if (volume, letter) not in self.votes and volume not in {v for v, _ in self.votes} and len(
                {v for v, _ in self.votes}) >= MAX_VOLUMES:
            self.limits["volumes_untracked"] += 1
            return
        self.remember(self.boot_votes, (scope, volume, letter), count + 1, "vote_cache_evictions")
        rivals = [w for (v, l), (w, _) in self.votes.items() if v == volume and l != letter]
        mine = self.votes.get((volume, letter), [0, when])
        if rivals and max(rivals) > mine[0]:
            self.limits["volume_conflicting_votes"] += 1
        mine[0] += 1
        mine[1] = max(mine[1], when)
        self.votes[volume, letter] = mine

    def slot(self, key, image, abnormal):
        """The program's slot, a slot freed by evicting the program with the least evidence, or None."""
        prog = self.programs.get(key)
        if prog is not None:
            return prog
        if len(self.programs) >= MAX_PROGRAMS:
            victim, rank = None, None
            for other in self.programs.values():
                if any(len(p.periods) >= MIN_PERIODS and p.stat[1] >= MIN_COUNT for p in other.entries()):
                    continue  # sustained activity is never evicted
                mine = (max((len(p.periods) for p in other.entries()), default=0), other.stat[1], other.stat[4] or 0,
                        other.key)
                if rank is None or mine < rank:
                    victim, rank = other, mine
            if victim is None:
                return None
            self.evict(victim)
        prog = self.programs[key] = Program(key, None if image is None else clean(image, TEXT), abnormal)
        return prog

    def evict(self, prog):
        self.limits["programs_evicted"] += 1
        for entry in prog.entries():
            merge(self.untracked.stat, entry.stat)
            for day, (permit, block) in entry.days.items():
                for allowed, n in ((True, permit), (False, block)):
                    if n:
                        self.add_day(self.untracked, day, allowed, n)
            self.addresses -= len(entry.exact) + len(entry.prefixes)
        del self.programs[prog.key]

    def add_day(self, entry, day, permit, n=1):
        bucket = entry.days.get(day)
        if bucket is None:
            if len(entry.days) >= MAX_DAYS:
                oldest = min(entry.days)
                self.limits["days_trimmed"] += 1
                if day < oldest:
                    return  # older than every kept day: outside any window
                del entry.days[oldest]
            bucket = entry.days[day] = [0, 0]
        bucket[0 if permit else 1] += n

    def add_period(self, entry, when):
        if any(abs(when - start) < DAY for start in entry.periods):
            return
        entry.periods.append(when)
        entry.periods.sort()
        if len(entry.periods) > MAX_DAYS:
            del entry.periods[0]
            self.limits["periods_trimmed"] += 1

    def connection(self, ev, fields, seq):
        if ev["source"] != "security":
            self.skipped["not_windows_connections"] += 1
            return
        direction = fields.get("direction")
        if direction != "outbound":
            self.skipped["inbound" if direction == "inbound" else "unknown_direction"] += 1
            return
        when = self.when(ev)
        if when is None:
            return
        permit = ev["action"] == "permit"
        self.earliest = when if self.earliest is None else min(self.earliest, when)
        if not permit:
            self.block_minute(when)
        image = fields.get("image") if isinstance(fields.get("image"), str) else None
        abnormal = image is not None and "image" in str(fields.get("abnormal", "")).split(",")
        native = fields.get("image_sha256") if abnormal and isinstance(fields.get("image_sha256"), str) else ""
        key = digest("none") if image is None else digest("path", image if abnormal else path_key(image), native[:64])
        prog = self.slot(key, image, abnormal)
        if prog is None:
            self.limits["programs_untracked_events"] += 1
            if key not in self.untracked_keys and len(self.untracked_keys) < MAX_UNTRACKED:
                self.untracked_keys.add(key)
                self.limits["programs_untracked"] += 1
            bump(self.untracked.stat, permit, when, seq)
            self.add_day(self.untracked, when // DAY, permit)
            return
        local = ev.get("capture") == LIVE
        prog.local = local if prog.local is None else prog.local and local
        pid = fields.get("pid")
        if prog.tail is not None and type(pid) is int and not (local and self.drives is not None):  # votes: imports only
            ckey, tail = (self.scope(ev), pid), digest(path_key(prog.tail))
            self.remember(self.connections, ckey, (prog.volume, tail), "pid_cache_evictions")
            if (other := self.processes.get(ckey)) and other[1] == tail:
                self.vote(ckey, prog.volume, other[0], when)
        protocol = fields.get("protocol") if fields.get("protocol") in {"tcp", "udp", "icmp"} else "other"
        port = fields.get("remote_port") if type(fields.get("remote_port")) is int and 0 <= fields["remote_port"] <= 65535 else None
        addr = fields.get("remote_ip") if isinstance(fields.get("remote_ip"), str) else None
        bump(prog.stat, permit, when, seq)
        entry = prog.ports.get((protocol, port))
        if entry is None and len(prog.ports) >= MAX_PORTS:
            self.limits["ports_aggregated_events"] += 1
            entry = prog.other_ports.setdefault(protocol, Port())
            addr = False  # a port bucket keeps no addresses
        elif entry is None:
            entry = prog.ports[protocol, port] = Port()
        bump(entry.stat, permit, when, seq)
        self.add_day(entry, when // DAY, permit)
        if permit:
            self.add_period(entry, when)
        if addr is not False:
            self.place(entry, None if addr is None else addr[:64], permit, when, seq)

    def place(self, entry, addr, permit, when, seq):
        where = entry.exact if addr in entry.exact else None
        if where is None and addr is not None and scope_of(addr) != "unknown":
            if len(entry.exact) < MAX_EXACT and self.addresses < MAX_ADDRESSES:
                where, self.addresses = entry.exact, self.addresses + 1
            else:
                prefix = prefix_of(addr)
                if prefix in entry.prefixes or (len(entry.prefixes) < MAX_PREFIXES and self.addresses < MAX_ADDRESSES):
                    if prefix not in entry.prefixes:
                        self.addresses += 1
                    self.limits["addresses_to_prefix_events"] += 1
                    where, addr = entry.prefixes, prefix
                else:
                    self.limits["addresses_to_scope_events"] += 1
                    if self.addresses >= MAX_ADDRESSES:
                        self.limits["address_budget_exhausted_events"] += 1
        if where is None:
            where, addr = entry.scopes, scope_of(addr)
        bump(where.setdefault(addr, new_stat()), permit, when, seq)

    def block_minute(self, when):
        """Windows blocks per minute, kept from three days before the clock to one day after it."""
        minute, now = when // 60, int(self.clock()) // 60
        if now != self.pruned:
            self.pruned = now
            for old in [m for m in self.blocked_minutes if not now - 3 * 1440 <= m <= now + 1440]:
                del self.blocked_minutes[old]
        if now - 3 * 1440 <= minute <= now + 1440:
            self.blocked_minutes[minute] = self.blocked_minutes.get(minute, 0) + 1

    # -- reading --------------------------------------------------------------------------------------------------

    def letter_of(self, volume, now):
        live = {}
        for (v, letter), (weight, last) in self.votes.items():
            if v == volume and now - VOTE_DAYS * DAY <= last <= now + FUTURE_SECONDS:
                live[letter] = weight
        if not live:
            return None, "no recorded process matched this volume"
        top = max(sorted(live), key=live.get)
        if live[top] < MIN_VOTES:
            return None, f"only {live[top]} recorded process matched this volume; needs {MIN_VOTES}"
        if live[top] <= 2 * (sum(live.values()) - live[top]):
            return None, "conflicting drive letters recorded for this volume"
        back = {v: w for (v, letter), (w, last) in self.votes.items()
                if letter == top and now - VOTE_DAYS * DAY <= last <= now + FUTURE_SECONDS}
        if back[volume] <= 2 * (sum(back.values()) - back[volume]):
            return None, "that drive letter is recorded for more than one volume"
        return top, None

    def system_of(self, local):
        """The system drive a record's folders are judged on: this PC's for its own records; None (not judged) for an
        import, whose own PC is not known."""
        return self.system if local else None

    def resolve(self, prog, now):
        """(shown path, letter or None, resolution, why). A program of this PC's own records takes its letter from
        the drive lookup when it was read (votes are not consulted); otherwise from the votes."""
        if prog.image is None:
            return "(program not recorded)", None, "not_recorded", "the connection record names no program"
        if prog.letter_tail:
            return prog.image, prog.letter_tail[0], "drive_path", None
        if prog.volume is None:
            if path_key(prog.image) == "SYSTEM":
                return prog.image, None, "other_path", "the kernel (System) made the connection"
            return prog.image, None, "unresolved", "not a hard-disk volume path"
        if prog.local and self.drives is not None:
            letter = self.drives.get(prog.volume)
            if letter is None:
                unread = f" (letters not read: {', '.join(self.letters_not_read)})" if self.letters_not_read else ""
                return prog.image, None, "unresolved", ("this volume had no single drive letter when this PC's drives "
                                                        "were read" + unread)
            return clean(f"{letter}:{prog.tail}", TEXT), letter, "resolved", None
        letter, why = self.letter_of(prog.volume, now)
        if letter is None:
            if prog.local and self.drives_problem:
                why += f"; this PC's drive letters could not be read ({clean(self.drives_problem, 200)})"
            return prog.image, None, "unresolved", why
        return clean(f"{letter}:{prog.tail}", TEXT), letter, "resolved", None

    def program_reasons(self, prog, letter, resolution, why, now, known):
        """(location, reasons that need review, flags (notes), signature). Names only ever make a status stricter.
        known: known_signers(now)."""
        reasons, flags = [], []
        system = self.system_of(bool(prog.local))
        base = path_key(prog.name())
        tail = path_key(prog.tail or (prog.letter_tail[1] if prog.letter_tail else ""))
        if resolution in {"unresolved", "not_recorded", "other_path"}:
            reasons.append(f"identity {resolution.replace('_', ' ')}: {why}")
        if prog.image is not None and any(not " " <= c <= "~" for c in prog.image):
            reasons.append("path has characters outside printable ASCII (possible look-alike or invisible characters)")
        if prog.abnormal:
            reasons.append("path holds characters that were escaped on recording")
        if prog.stat[3] is not None and prog.stat[3] > now - NEW_HOURS * 3600:
            reasons.append(f"program first seen within the last {NEW_HOURS} hours")
        if base in SHARED_HOSTS:
            reasons.append("shared service host: the connection records do not name the service inside it")
            # Only where folders are judged: an import, or any program while the system drive is unknown, has no
            # judged location (its "folder not recognised" reason says so), so "outside" would claim what is not known.
            if base == "SVCHOST.EXE" and system and not (letter == system and re.fullmatch(
                    r"\\WINDOWS\\(SYSTEM32|SYSWOW64)\\SVCHOST\.EXE", tail)):
                reasons.append(say(SVCHOST_OUTSIDE, system))
        if base in SCRIPT_HOSTS:
            reasons.append("script host: a rule would cover every script it runs")
        if letter is None:
            location = "unknown"
        elif system is None:
            location = "unknown"
            reasons.append(NOT_RECOGNISED.format(why=IMPORTED if not prog.local else "this PC's system drive " + (
                f"could not be read ({clean(self.system_problem, 200)})" if self.system_problem else "is not known")))
        elif admin_folder(letter, tail, system):
            location = "windows"
        elif letter == system and tail.startswith(WINDOWS):
            location = "user_writable"  # not on the allow-list: treated like any other folder
            reasons.append(say(WINDOWS_OTHER, system))
        elif letter == system and tail.startswith(PROGRAM_FILES):
            location = "program_files"
            reasons.append(OUTSIDE)
        else:
            location = "user_writable"
            reasons.append(say(WRITABLE, system))
        state, held, review = self.signature_of(letter, tail, now)
        if state == "conflict" or location != "windows" and state != "valid":
            reasons.append(review or say(NO_SIGNER, system))
        elif location != "windows" and held["signer"] not in known:
            reasons.append(FIRST_SIGNER if held["signer"] else NO_NAME)
        if location == "program_files":
            flags.append(say(ASSUMED, system))
        if letter is not None and prog.volume is not None:
            hashes = self.hashes.get(digest(letter, tail))
            if hashes and len(hashes) > 1:
                flags.append("more than one SHA-256 recorded for this path")
        signer = held["signer"] if held and state != "conflict" else None
        signature = {"state": state, "signer_claimed": None if signer is None else clean(signer, 160),
                     "signed_claimed": held["signed"] if held else None,
                     "sha256_claimed": list(held["hashes"]) if held else [],
                     "changed": stamp(held["changed"]) if held else None}
        return location, reasons, flags, signature

    @staticmethod
    def window(entry, start, now, strict):
        """(permitted, blocked) in whole UTC days inside [start, now] (strict) or in days touching it."""
        permit = block = 0
        for day, (p, b) in entry.days.items():
            low = day * DAY
            if low <= now and (low >= start if strict else low + DAY > start):
                permit, block = permit + p, block + b
        return permit, block

    @staticmethod
    def live(stat, start, now):
        return stat[4] is not None and stat[4] >= start and stat[3] <= now

    def destinations(self, entry, start, now):
        """Remote addresses a proposal would name, as narrow as the window's data supports."""
        permitted = [a for a, s in entry.exact.items() if s[1] and self.live(s, start, now)]
        spread = any(s[1] and self.live(s, start, now) for s in (*entry.prefixes.values(), *entry.scopes.values()))
        scopes = {scope_of(a) for a in permitted}
        if not spread and scopes == {"loopback"}:
            return ["loopback"], []
        if not spread and scopes and scopes <= LOCAL:
            return ["LocalSubnet"], ["LocalSubnet approximated as private and link-local addresses"]
        if not spread and 0 < len(permitted) <= MAX_LISTED_ADDRESSES:
            return sorted(permitted), []
        return ["any"], ["any address"]

    def rule_status(self, protocol, port, entry, bucket, base, start, now, complete):
        excluded, reasons = [], list(base)
        permit, _ = self.window(entry, start, now, True)
        seen, blocked = self.window(entry, start, now, False)
        periods = sum(1 for p in entry.periods if start <= p <= now)
        if not seen and not blocked:
            excluded.append("not seen in the learning window")
        elif not seen:
            excluded.append("every attempt in the window was blocked by Windows")
        if protocol == "udp" and port == 443:
            excluded.append("UDP 443 (QUIC) is not proposed at first (design decision 10)")
        if not complete:
            reasons.append("learning window incomplete: no observation at or before its start")
        if bucket:
            reasons.append(f"more than {MAX_PORTS} distinct ports: aggregated per protocol")
        elif port is None:
            reasons.append("no remote port recorded (ICMP or another protocol)")
        elif port not in COMMON_PORTS:
            reasons.append("unusual remote port")
        if protocol == "other":
            reasons.append("protocol other than TCP, UDP or ICMP")
        if permit <= 1:
            reasons.append("seen only once in the window" if permit else "no permitted connection in whole days of the window")
        elif permit < MIN_COUNT:
            reasons.append(f"permitted {permit} times in the window; needs {MIN_COUNT}")
        if periods < MIN_PERIODS:
            reasons.append(f"seen in {periods} separate 24-hour period(s) in the window; needs {MIN_PERIODS}")
        status = "excluded" if excluded else "needs-review" if reasons else "proposed"
        return status, excluded + reasons, {"permitted": seen, "blocked": blocked, "permitted_whole_days": permit,
                                            "periods": periods}

    def proposals(self, now, window_days=WINDOW_DAYS):
        """Per program, one candidate rule per (protocol, remote port) with evidence and status. Nothing is approved."""
        if type(window_days) is not int or not 1 <= window_days <= MAX_WINDOW_DAYS:
            raise Invalid(f"window must be 1 to {MAX_WINDOW_DAYS} days")
        now_s = epoch(now)
        start = now_s - window_days * DAY
        complete = self.earliest is not None and self.earliest <= start
        known = self.known_signers(now_s)
        out = []
        for prog in self.programs.values():
            path, letter, resolution, why = self.resolve(prog, now_s)
            location, base, flags, signature = self.program_reasons(prog, letter, resolution, why, now_s, known)
            rules = []
            items = [((protocol, port), entry, False) for (protocol, port), entry in prog.ports.items()]
            items += [((protocol, None), entry, True) for protocol, entry in prog.other_ports.items()]
            items.sort(key=lambda i: (i[0][0], -1 if i[0][1] is None else i[0][1], i[2]))
            for (protocol, port), entry, bucket in items:
                status, reasons, window = self.rule_status(protocol, port, entry, bucket, base, start, now_s, complete)
                addresses, weak = (["any"], ["any port"]) if bucket else self.destinations(entry, start, now_s)
                rules.append({"protocol": protocol, "remote_port": port, "port_bucket": bucket,
                              "remote_addresses": addresses, "status": status, "reasons": reasons, "weak": weak,
                              "window": window, "retained": retained(entry.stat), "_entry": entry})
            statuses = {s: sum(1 for r in rules if r["status"] == s) for s in STATUS_ORDER}
            out.append({"program": clean(prog.name(), 160), "path": path, "identity": resolution, "identity_note": why,
                        "device_path": prog.image, "location": location, "reasons": base, "flags": flags,
                        "signature": signature, "retained": retained(prog.stat),
                        "status": min((r["status"] for r in rules), key=STATUS_ORDER.get, default="excluded"),
                        "rule_statuses": statuses, "rules": rules, "_key": prog.key})
        out.sort(key=lambda p: (path_key(p["path"]), p["path"], p["_key"]))
        return out

    def suggestions(self, programs):
        """Groupings the owner may choose to apply later. Never applied here."""
        groups = {}
        for p in programs:
            prog = self.programs[p["_key"]]
            if prog.tail is None and prog.letter_tail is None:
                continue
            tail = path_key(prog.tail or prog.letter_tail[1])
            generic = "\\".join("<version>" if VERSION.fullmatch(s) else s for s in tail.split("\\"))
            if generic != tail:
                groups.setdefault(("path differs only in a version folder", generic), set()).add(p["path"])
            groups.setdefault(("same path on another volume", tail), set()).add(p["path"])
            if p["identity"] == "resolved":
                for sha in self.hashes.get(digest(p["path"][0].upper(), tail), ()):
                    groups.setdefault(("same SHA-256 recorded at both paths", sha), set()).add(p["path"])
        out = [{"basis": basis, "paths": sorted(paths), "applied": False}
               for (basis, _), paths in sorted(groups.items()) if len(paths) > 1]
        return out[:64], max(0, len(out) - 64)

    @staticmethod
    def covers(rule, kind, addr):
        allowed = rule["remote_addresses"]
        if "any" in allowed:
            return True
        scope = addr if kind == "scope" else scope_of(addr)
        if "loopback" in allowed and scope == "loopback" or "LocalSubnet" in allowed and scope in {"private", "link_local"}:
            return True
        return kind == "exact" and addr in allowed

    def would_block(self, programs, now, window_days=WINDOW_DAYS, allow=None):
        """Permitted connections in the window that the hypothetical allow-list (by default the current `proposed`
        rules) would not cover, by program. A port is covered when one rule for its protocol and port covers every
        destination it used in the window; otherwise all its window connections count. Connections of programs
        without a slot are one untracked item. Connections Windows itself blocked are counted apart."""
        now_s = epoch(now)
        start = now_s - window_days * DAY
        allow = allow if allow is not None else {
            p["_key"]: [r for r in p["rules"] if r["status"] == "proposed"] for p in programs}
        out, totals = [], {"connections": 0, "would_block": 0, "blocked_by_windows": 0, "untracked_would_block": 0}
        for p in programs:
            rows, sum_blocked = [], 0
            for r in p["rules"]:
                entry, window = r["_entry"], r["window"]
                totals["connections"] += window["permitted"] + window["blocked"]
                totals["blocked_by_windows"] += window["blocked"]
                if not window["permitted"]:
                    continue
                pieces = [("bucket", None, entry.stat)] if r["port_bucket"] else [
                    (kind, addr, stat) for kind, table in (("exact", entry.exact), ("prefix", entry.prefixes),
                                                           ("scope", entry.scopes)) for addr, stat in table.items()
                    if stat[1] and self.live(stat, start, now_s)]
                rules = [x for x in allow.get(p["_key"], []) if x["protocol"] == r["protocol"]
                         and x["remote_port"] == r["remote_port"] and not r["port_bucket"]]
                if any(all(self.covers(x, kind, addr) for kind, addr, _ in pieces) for x in rules):
                    continue
                totals["would_block"] += window["permitted"]
                sum_blocked += window["permitted"]
                for kind, addr, stat in pieces:
                    rows.append({"protocol": r["protocol"], "remote_port": r["remote_port"], "destination_kind": kind,
                                 "destination": {"exact": addr, "prefix": addr, "scope": f"{addr} addresses",
                                                 "bucket": "many ports"}[kind],
                                 "rule_status": r["status"], "reasons": r["reasons"],
                                 "port_window_permitted": window["permitted"], "retained": retained(stat)})
            if rows:
                rows.sort(key=lambda x: (-x["retained"]["permitted"], x["protocol"], x["remote_port"] or 0, x["destination"]))
                out.append({"program": p["program"], "path": p["path"], "identity": p["identity"],
                            "would_block": sum_blocked, "rows": rows[:REPORT_ROWS],
                            "rows_omitted": max(0, len(rows) - REPORT_ROWS)})
        seen, blocked = self.window(self.untracked, start, now_s, False)
        totals["connections"] += seen + blocked
        totals["blocked_by_windows"] += blocked
        if seen:
            totals["would_block"] += seen
            totals["untracked_would_block"] = seen
            out.append({"program": "(programs without a slot)", "path": None, "identity": "untracked",
                        "would_block": seen, "rows": [], "rows_omitted": 0,
                        "programs_evicted": self.limits["programs_evicted"],
                        "programs_untracked": self.limits["programs_untracked"]})
        return out, totals

    def blocked_24h(self, now):
        end = epoch(now) // 60
        return sum(n for m, n in self.blocked_minutes.items() if end - 1440 < m <= end)

    def report(self, now, window_days=WINDOW_DAYS):
        """The proposals, the would-have-been-blocked report and every limit, as one JSON-ready object."""
        programs = self.proposals(now, window_days)
        blocked, totals = self.would_block(programs, now, window_days)
        suggestions, omitted = self.suggestions(programs)
        now_s = epoch(now)
        start = now_s - window_days * DAY
        strip = lambda p: {**{k: v for k, v in p.items() if not k.startswith("_")},
                           "rules": [{k: v for k, v in r.items() if k != "_entry"} for r in p["rules"]]}
        volumes = {}
        for (volume, letter), (weight, last) in sorted(self.votes.items()):
            volumes.setdefault(str(volume), {})[letter] = {"votes": weight, "last": stamp(last)}
        return {
            "mode": "learning", "blocks": "nothing; report only", "approval": "none; approval is the owner's, later",
            "window": {"days": window_days, "start": stamp(start), "end": stamp(now_s),
                       "earliest_observation": stamp(self.earliest),
                       "complete": self.earliest is not None and self.earliest <= start,
                       "history_expired": bool(self.expired)},
            "thresholds": {"min_periods_24h": MIN_PERIODS, "min_permitted_in_window": MIN_COUNT,
                           "new_program_hours": NEW_HOURS, "max_listed_addresses": MAX_LISTED_ADDRESSES,
                           "common_ports": sorted(COMMON_PORTS), "min_volume_votes": MIN_VOTES,
                           "vote_days": VOTE_DAYS, "votes_per_boot": VOTES_PER_BOOT},
            "signer": "from Sysmon's process-start report only (Sysmon checked it, wardbook did not; Sysmon must be "
                      "configured to record it): a path is signed and valid only when a start reports status Valid "
                      "and signed true, no observation disagrees and no earlier record has expired; signer names are "
                      "claims. A new file hash with the same claimed signer needs review for "
                      f"{NEW_HOURS} hours. A signature never makes a rule proposed: it removes only the signer-not-"
                      "recorded reason. Only files directly in the allow-listed Windows folders (admin_folders, "
                      "assumed administrator-only: permissions are not read) are ever proposed; everything else "
                      "needs the owner's review. A signer is known by name only (no certificate hash in the event)",
            "admin_folders": sorted(self.system + ":" + f for f in ADMIN_FOLDERS) if self.system else [],
            "drive_lookup": {"read": self.drives is not None, "reason": self.drives_problem,
                             "letters_not_read": self.letters_not_read or [],
                             "system_drive": self.system + ":" if self.system else None,
                             "system_drive_reason": self.system_problem},
            "rules": {s: sum(p["rule_statuses"][s] for p in programs) for s in STATUS_ORDER}, "totals": totals,
            "programs": [strip(p) for p in programs],
            "would_have_been_blocked": blocked,
            "suggestions": suggestions, "suggestions_omitted": omitted, "volume_votes": volumes,
            "untracked": retained(self.untracked.stat),
            "limits": {**self.limits, "caps": {"programs": MAX_PROGRAMS, "ports_per_program": MAX_PORTS,
                                               "exact_per_port": MAX_EXACT, "prefixes_per_port": MAX_PREFIXES,
                                               "address_entries": MAX_ADDRESSES, "days_per_port": MAX_DAYS,
                                               "pid_cache": MAX_PIDS}},
            "skipped": self.skipped, "caveats": {
                **self.caveats,
                "unknowable": ["connections before recording started or in an expired prefix",
                               "the service inside a shared host such as svchost.exe",
                               "anything while connection auditing was off",
                               "traffic through a local proxy, attributed to the proxy"]},
        }


def panel_flags(p, r):
    """The contract's outbound flags of program p and rule r, in its order, each once. folder_unknown: Program Files
    on the system drive, assumed administrator-only from its name only (ASSUMED). signer_unknown: as the contract's
    mapping says, whenever the location is not the system drive's administrator-only Windows folders (a signer name is
    Sysmon's claim, never verified by wardbook)."""
    reasons, flags = p["reasons"], []
    marks = (("user_writable", p["location"] == "user_writable"),
             ("folder_unknown", p["location"] == "program_files"),
             ("non_ascii", any("printable ASCII" in x for x in reasons)),
             ("unresolved", p["identity"] in {"unresolved", "not_recorded", "other_path"}),
             ("shared_host", any("shared service host" in x for x in reasons)),
             ("script_host", any("script host" in x for x in reasons)),
             ("signer_unknown", p["location"] != "windows"),
             ("new_program", any("first seen within" in x for x in reasons)),
             ("any_address", "any" in r["remote_addresses"] or r["port_bucket"]))
    for flag, present in marks:
        if present:
            flags.append(flag)
    return flags


def signer_status(signature):
    """The contract's signer_status from Sysmon's report: valid for the valid and updated states (Sysmon reported
    every start valid); a report Sysmon did not find valid is not_signed (signed false) or invalid (signed true);
    otherwise (not recorded, a conflict, expired history) unknown."""
    if signature["state"] in {"valid", "updated"}:
        return "valid"
    if signature["state"] == "not_valid":
        return {"false": "not_signed", "true": "invalid"}.get(signature["signed_claimed"], "unknown")
    return "unknown"


def described(p, dest, limit=200):
    """An allow-list destination with the assumed folder: '<dest>; folder assumed admin-only, not verified' for a
    program in the allow-listed Windows folders. The destination is cut first. The signer claim and its status have
    their own fields (signer, signer_status), never this text."""
    tail = "; folder assumed admin-only, not verified" if p["location"] == "windows" else ""
    head = visible(dest)
    if len(head) + len(tail) > limit:
        head = head[:limit - len(tail) - 3] + "..."
    return head + tail


def programs_outbound(learner, now):
    """The snapshot's programs.outbound block (panel/SNAPSHOT.md, "Mapping from the producers"). Learning mode: mode
    audit, applied null (not applied: no rule exists). allow_list: `proposed` rules only, approval null (not approved),
    added null (no rule). pending: exact addresses used in the window by rules that need review, newest first. program
    is the file name, path the full path cut at the start (raw text: the panel marks non-ASCII itself); signer is
    Sysmon's claimed name and signer_status Sysmon's report, on pending and allow-list entries alike (a claim, never
    verified by wardbook). Everything else observed (aggregated prefixes, scopes, port buckets, untracked programs,
    items over the list maxima) is counted in omitted and mode_note. The allow-list destination text carries the
    assumed folder (described)."""
    programs = learner.proposals(now)
    now_s = epoch(now)
    start = now_s - WINDOW_DAYS * DAY
    pending, allow = [], []
    hidden = {"form": 0, "aggregated": 0, "aggregated_connections": 0}
    for p in programs:
        name = clean(p["program"], 160)
        path = fit_end(clean(p["path"], TEXT), 300)
        # A path resolved from a device path: the device form the record holds, apart (the page composes the text).
        recorded = (fit_end(clean(p["device_path"], TEXT), 300) if p["identity"] == "resolved" and p.get("device_path")
                    else None)
        for r in p["rules"]:
            entry = r["_entry"]
            if r["status"] == "proposed":
                dest = f"{r['protocol']} {r['remote_port']} to {', '.join(r['remote_addresses'])}; " \
                       f"no rule; {r['window']['permitted']} in {r['window']['periods']} periods"
                allow.append((r["retained"]["last_seen"] or "", {
                    "program": name, "destination": described(p, dest), "added": None, "approval": None,
                    "path": None if p["identity"] == "not_recorded" else path,
                    "recorded_path": None if p["identity"] == "not_recorded" else recorded,
                    "signer": p["signature"]["signer_claimed"], "signer_status": signer_status(p["signature"]),
                    "flags": panel_flags(p, r), "status": "proposed"}))
                continue
            if r["status"] != "needs-review":
                continue
            aggregated = [entry.stat] if r["port_bucket"] else [
                s for s in (*entry.prefixes.values(), *entry.scopes.values()) if learner.live(s, start, now_s)]
            hidden["aggregated"] += len(aggregated)
            hidden["aggregated_connections"] += sum(s[0] for s in aggregated)
            if r["port_bucket"]:
                continue
            for addr, stat in entry.exact.items():
                if not learner.live(stat, start, now_s):
                    continue
                if not IP.fullmatch(addr):
                    hidden["form"] += 1
                    continue
                pending.append((stat[4], stat[5] or 0, {
                    "program": name, "path": path, "recorded_path": recorded, "signer": p["signature"]["signer_claimed"],
                    "signer_status": signer_status(p["signature"]), "remote_ip": addr,
                    "remote_port": 0 if r["remote_port"] is None else r["remote_port"], "protocol": r["protocol"],
                    "attempts": min(stat[0], 1000000000), "first_seen": stamp(stat[3]),
                    "seq": stat[5] if stat[5] and 1 <= stat[5] <= 9007199254740991 else None,
                    "destination_kind": "exact", "flags": panel_flags(p, r), "status": "needs_review"}))
    pending.sort(key=lambda x: (x[0], x[1]), reverse=True)
    allow.sort(key=lambda x: x[0], reverse=True)
    counts = {s: sum(p["rule_statuses"][s] for p in programs) for s in STATUS_ORDER}
    untracked, _ = learner.window(learner.untracked, start, now_s, False)
    omitted = {"pending": max(0, len(pending) - PANEL_PENDING) + hidden["form"],
               "allow_list": max(0, len(allow) - PANEL_ALLOW), "aggregated": hidden["aggregated"],
               "untracked_connections": untracked}
    # What the program identities rest on, first: the note is cut at 300 characters.
    lead = "".join((
        "" if learner.system else "System drive unknown: no folder is judged, nothing proposed. ",
        "Drive letters unread: paths mapped by process records only. " if learner.drives_problem else "",
        f"Drive letters not read: {', '.join(learner.letters_not_read)}. " if learner.letters_not_read else ""))
    note = (f"{lead}{NOTE} Rules: {counts['proposed']} proposed, {counts['needs-review']} need review, "
            f"{counts['excluded']} excluded. Not listed: {omitted['allow_list']} proposals, "
            f"{omitted['pending']} addresses, {hidden['aggregated']} aggregated destinations "
            f"({hidden['aggregated_connections']} connections), {untracked} connections of "
            f"{learner.limits['programs_evicted'] + learner.limits['programs_untracked']} evicted or untracked programs.")
    return {"status": "collected", "reason": None, "mode": "audit", "mode_note": note[:300], "applied": None,
            "blocked_24h": min(learner.blocked_24h(now), 1000000000),
            "pending": [row for *_, row in pending[:PANEL_PENDING]], "allow_list": [row for _, row in allow[:PANEL_ALLOW]],
            "omitted": {k: min(v, 1000000000) for k, v in omitted.items()}}
