"""Report-only alert rules over the verified journal, their lifecycle records, and the panel's alerts block.

Nothing here changes a setting, blocks anything or runs a command. Alerts are journal records of class alerts
(raised, updated, repeated, acknowledged, closed, rule_status), so they are hash-chained and replayable.

Identity: an alert is one rule, host and subject (a program path below its volume, a setting digest, a component).
Its key is the hash of those and of the first evidence record that opened it; severity is not part of it, so a new
severity (another configuration, later evidence) updates the open alert. Repeats of an open alert add to its count
and move its last time. Closing it (owner, or the service when a condition clears) ends it; the next occurrence opens
a new alert. Condition alerts (a component failing in the service status, an overdue or unreadable receipt chain) are
evaluated from current state, never from the absence of a later record.

An acknowledgement covers the facts recorded when it was made. A program alert keeps its distinguishing facts apart
from its evidence sample: each distinct SHA256 (newest HASHES, older ones counted), signature states and volumes
(STATES each), App Control certificate hashes (publisher and issuer TBS, STATES each) and whether it connected out.
Something materially new (another SHA256, another signature state from the same reporter, another publisher or issuer
certificate hash, another resolved volume, a first outbound connection, or a start after ABSENT seconds without one)
raises the alert's novelty: the evidence that brought it goes first and an acknowledged alert is unacknowledged again.
A Defender threat alert (rule malware) is one threat (its ID, else its name): a detection (1116) and the report of the
action taken (1117) or failed (1118, 1119) fold into it. Its threat table keeps the name, what the name says about how
Defender decided (label_basis: never a certainty), Defender's severity name, the newest action and its time, and FILES
files with the state reported for each: failed ones first, then the newest (the rest counted). A failure stays shown
until a later report for that file. Another file, a new state for a file, or a file detected again after an action is
materially new; a plain repeat is not. Each new file is also written as a member record (see learn_threat).

Floods: each rule holds at most BUDGET open alerts and all rules OPEN. A program-shaped rule counts the new alerts
each shape (one folder, one SHA256) opened in the last FLOOD_WINDOW seconds; past FLOOD_AT, further new subjects of
that shape are counted in one flood alert per shape. A parent process is not a shape: any program can start others, so
a shared parent alone would let an attacker fold a program of another folder and hash into a flood. A new subject
beyond its rule's budget goes into the rule's overflow alert. At the overall limit, room is made only by closing a
flood, info or acknowledged alert no more severe than the new one, oldest first (for a high alert, the oldest
unacknowledged medium flood first); when none can be closed the new alert is not opened and is counted in the
alert-limit alert. A critical alert always opens: beyond the limits it takes one of RESERVE places above OPEN, and
only when that reserve is full is it counted in the alert-limit alert instead. Condition alerts open regardless. Every close and refusal is counted in the alert-limit alert.
Alerts that count many subjects (flood, overflow, limit) keep the first EVIDENCE // 2 they counted and the newest as
their evidence. Every subject they count is written as a member record (one per joining source record), so that
members() (wardbook alert-members) lists all of them from the journal, with every SHA256 seen at each path.

Evaluation is incremental. Runner reads the journal once (journal.inspect with events) and folds every record into an
Evaluator; each later pass folds in only the segments committed since the previous one (journal.consume_segment from
the verified chain tip, as snapshot.Summary does) and derives the additions. The service keeps one Runner for its
lifetime and reads in full again only after a read failure; alerts-evaluate seeds one for a single pass.

Memory does not grow with the journal:
- first-seen indexes of 16-byte digests: (host, program path below the volume, SHA256) for program starts and
  (host, program path) for outbound connections, at most PROGRAMS each. When one is full, a program not in it is
  treated as never seen (it alerts) and the rule status says so;
- programs reported unknown and first outbound alerts of the last 24 hours, at most RECENT each, oldest dropped;
- program starts of the last SAME_START seconds (one Sysmon start and its App Control event are one start), App
  Control activities awaiting their signature event, the last four starts per Sysmon process ID and Sysmon stops
  awaiting an explanation: at most RECENT_STARTS each; volume votes: VOTERS processes for each of at most VOLUMES
  device volumes; the last 64 Sysmon starts and wardbook service starts and stops; health state and rejected-record
  times per source: at most SOURCES;
- flood shape counters at most RECENT_STARTS, flood members at most RECENT, Sysmon restarts the last 64;
- member records not yet seen back in the journal: those derived since the previous pass (a full read cancels each
  against its record as it reaches it);
- per Defender threat alert, the state of at most KNOWN_FILES files (a 16-byte key and a short shared string each,
  about 85 bytes with the dict entry, measured: about 13 MB for BUDGET plus RESERVE open malware alerts); a new file
  beyond that is not tracked or counted, and the alert says so once;
- open alerts: at most OPEN (BUDGET per rule) and RESERVE critical ones above that, plus one overflow alert per rule
  and the alert-limit alert, each with
  at most EVIDENCE evidence items; the keys of the last CLOSED_KEYS closed alerts;
- hash presence of the last 100 Sysmon starts and the newest status per rule.
No source record is kept after it has been folded in.

Cost per pass: the segments committed since the previous pass, the signed receipt chain when delivery is configured,
one append and one small index file (alerts-state/index.json, which alert-ack and alert-close read).
"""
from collections import Counter, OrderedDict, deque
from datetime import date, datetime, timedelta, timezone
from fnmatch import fnmatchcase
import hashlib
import os
from pathlib import Path, PureWindowsPath
import re
from uuid import UUID

from . import journal
from .codec import Invalid, canonical, parse, publish, sha, timestamp, utc_now
from .events import ENUMS, FILE_KINDS, RESOURCE_KINDS, split_resources

SOURCE = "wardbook-alerts"
# This PC's own records (the live winevt collector). Their device volumes are mapped with the drive lookup the Runner
# reads (snapshot.drive_devices) when it could be read; imported exports (saved-*) keep the vote mapping below.
LIVE = "live-windows-channel"
# A volume of this PC that the lookup does not hold: kept unresolved and apart from every vote mapping.
UNMAPPED = "\\device\\not-in-drive-lookup"
# A rule status note, as the snapshot contract bounds alerts.rules[].note: above the longest note coverage() writes
# (about 1050 characters with every sentence, all 26 drive letters unread and "Open alerts"), so nothing it says about what was not read is cut.
NOTE_LIMIT = 1200
REVISION = 2  # alert identity: rule, host, subject and the first evidence record (revision 1 also hashed severity)
RULES = {
    "unknown-program": ("Previously unknown program", ("codeintegrity", "sysmon")),
    "first-outbound": ("New program connected out", ("security",)),
    "defender-off": ("Defender protection is off", ("defender", "posture")),
    "defender-exclusion": ("Defender exclusion changed", ("defender",)),
    "defender-setting": ("Defender setting changed", ("defender",)),
    "tamper-blocked": ("Defender blocked a tampering attempt", ("defender",)),
    "malware": ("Defender reported a threat, its action or an action failure", ("defender",)),
    "log-cleared": ("Log cleared or bookmark lost", ("security", "sysmon", "defender", "codeintegrity", "appx", "msi")),
    "audit-policy": ("Windows audit policy changed", ("security",)),
    "collector-gap": ("Collector unhealthy or recording gap", ()),
    "service-overdue": ("Service has stopped reporting", ()),
    "checkpoint-overdue": ("Signed checkpoint overdue", ()),
    "receipt-chain": ("Signed receipts unreadable or invalid", ()),
    "app-block": ("Application control blocked an item", ("codeintegrity", "applocker")),
    "app-policy": ("Unlisted application policy observed", ("codeintegrity",)),
    "firewall-block": ("Firewall denied outbound access", ("security",)),
    "firewall-change": ("Firewall policy changed", ("security",)),
    "defender-rule": ("Defender rule fired", ("defender",)),
    "protection-stale": ("Protection data is stale", ("posture",)),
    "alert-limit": ("Open-alert limit reached", ()),
}
RANK = {"critical": 0, "high": 1, "medium": 2, "info": 3}
PANEL_SEVERITY = {"critical": "high", "high": "high", "medium": "medium", "info": "low"}
HEALTHY = {"reading", "running", "anchored", "awaiting_signature"}  # service.HEALTHY
BASES = {"observed", "reported", "inferred"}
STATUSES = {"evaluated", "reduced", "unevaluable", "stale"}
PROGRAMS, RECENT, RECENT_STARTS, VOLUMES, SOURCES = 65536, 16384, 4096, 64, 64
OPEN, BUDGET, EVIDENCE, CLOSED_KEYS, SHOWN, SHOWN_CLOSED = 2048, 512, 8, 4096, 32, 16
RESERVE = 64  # critical alerts that may open above OPEN (and their rule's BUDGET) when no room can be made
SAME_START, DAY, GAP_AFTER, REPEAT_EVERY = 120, 86400, 300, 600
FLOOD_AT, FLOOD_WINDOW = 8, 3600
HASHES, STATES, ABSENT = 8, 4, 30 * 86400
MIN_VOTES, VOTERS = 2, 32
RESTART_WITHIN, SHUTDOWN_NEAR, STOP_GRACE = 60, 120, 900
REJECT_BURST, REJECT_SUSTAINED = 10, 100
UNAUTHENTICATED = {"msi"}  # sources read from a Windows log any user can write (Application)
BULK, INDEX_SUBJECT, SHOWN_BULK = 256, 200, 20
INDEX_BYTES = 4 * 1024 * 1024
OVERFLOW, FLOOD, LIMIT = "\x00overflow", "\x00flood", "\x00limit"  # subject keys no record can produce
KINDS = {"overflow", "flood", "limit"}  # alerts that count many subjects
REFUSED = object()  # Evaluator.slot: no alert of its own and no room; the alert-limit alert counts the subject
FLAGS = ("hash_status", "volume_status", "signature", "after_unknown", "novel", "novelty", "facts", "kind", "flood",
         "limit", "threat", "windows_notified")
HIGH_PLACES = {"downloads", "temp", "tmp"}
SHORT = re.compile(r"[^~\\]{1,6}~[0-9]{1,6}(?:\.[^.\\]{0,3})?")  # an 8.3 name hides the long name it stands for
DEVICE = re.compile(r"(\\device\\[^\\]+)(\\.*)?")
DRIVE = re.compile(r"([a-z]:)(\\.*)?")
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
KEY = re.compile(r"[a-f0-9]{64}")
TBS = re.compile(r"[a-f0-9]{40,128}")  # a certificate's to-be-signed hash (SHA-1 to SHA-512), as events.py checks it
LISTED = "wardbook alert-members <journal> --alert {}"  # lists every subject an alert counts, from the journal
DEFENDER_RULES = {"1121", "1123", "1126", "1127", "1129"}
# ASR rules whose block Windows shows no notice for, from Microsoft's ASR reference, "Alerts and notifications from ASR
# rule actions" (https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference, read
# 2026-12-05): rule ID -> the lowest posture defender_cloud_block_level at which Windows does notify (High, 2), or None
# when it never does. The same footnote covers warn mode. The IDs are windows_controls.ASR's.
SILENT_ASR = {
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": None,  # lsass
    "33ddedf1-c6e0-47cb-833e-de6133960387": None,  # safe-mode-reboot
    "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b": None,  # office-macro-win32
    "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c": 2,  # reader-children
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": 2,  # email-executables
    "d3e037e1-3eb8-44c8-a917-57927947596d": 2,  # downloaded-script-executables
}
NOTIFIED = ("no", "unknown", "yes")  # the windows_notified flag of a SILENT_ASR block, most severe first; kept (fold)
# Rules whose every finding is one change Windows recorded (a Defender configuration write), not a repeated observation of
# one state: a high finding of one of them after an acknowledgement reopens the alert (Evaluator.reopen). Not the
# observation rules: a program started again, a threat reported again, a posture reading taken again, a block repeated
# or a gap entry repeated is not materially new (see the module docstring); a more severe finding reopens any rule.
CHANGES = {"defender-exclusion", "defender-setting"}
# Defender 5007 classes (windows_xml.DEFENDER_SETTINGS, UNVERIFIED until real samples): a protection switched off, and
# the ASR actions that leave a rule off (0 disabled; 5 "not configured", which Microsoft's ASR overview calls
# functionally equivalent to disabled).
SWITCHES = {"realtime", "behavior", "ioav", "script_scan", "cloud"}
RULE_OFF = {0, 5}
# Mode values by strength, from the Defender Policy CSP's meanings (plan section 14.2 decision 3): a lower rank is the
# weaker mode. network protection and PUA: 0 off < 2 audit < 1 block. Controlled folder access: 0 off, 2 audit = 4
# audit disk only < 3 block disk only < 1 block.
MODE_RANK = {"network_protection": {0: 0, 2: 1, 1: 2}, "pua": {0: 0, 2: 1, 1: 2},
             "cfa": {0: 0, 2: 1, 4: 1, 3: 2, 1: 3}}
MALWARE = {"1006", "1015", "1116", "1117", "1160", "1008", "1118", "1119"}
FAILED_ACTION = {"1008", "1118", "1119"}
# Defender's action names (1117 "Action Name"; documented values, compared case-folded) in the alert's words. "User
# defined" and any other name are "other"; a detection event (1116, 1006, 1015, 1160) reports no action: "not reported".
ACTIONS = {"quarantine": "quarantined", "remove": "removed", "clean": "cleaned", "block": "blocked",
           "allow": "allowed", "no action": "none", "none": "none"}
# The same by "Action ID", which Windows does not translate as it does the name ("Quarantaine" in French):
# https://learn.microsoft.com/windows/win32/lwef/mpthreat-action. Any other number: the name decides.
ACTION_IDS = {"1": "cleaned", "2": "quarantined", "3": "removed", "6": "allowed", "9": "none", "10": "blocked"}
ACTION_STATES = {"quarantined", "removed", "cleaned", "blocked", "allowed", "none", "failed", "other", "not reported"}
SUCCESS = {"quarantined", "removed", "cleaned", "blocked"}  # only these clear a failure recorded for the same file
AFTER_FAILURE = {"not reported", "allowed", "none", "other"}  # what can follow a failure without clearing it
# How the label says Defender decided, from the threat name only. Never a certainty: wardbook cannot know that.
LABEL_BASES = ("machine-learning", "behaviour", "not stated")
FILES = 8  # files shown per threat alert: failed ones first, then the newest; the rest are counted
KNOWN_FILES = 256  # files tracked per threat alert (state per file); beyond it new files are untracked, flagged once
MEMBERS_PER_EVENT = 64  # member records per Defender event; the rest of its new files are counted in one more record
UNTRACKED_MEMBERS = 256  # member records per threat alert for files beyond KNOWN_FILES (they may repeat: not tracked)
UNTRACKED_FAILED_MEMBERS = 64  # further member records per threat alert, only for untracked files reported failed
SHOWN_PATH = 300  # a longer path is shown by its tail (the file name), marked as cut
CLEARED = {"log_cleared", "source_log_cleared", "windows_bookmark_lost"}
STALE = {"defender_intelligence_age_days": "intelligence_max_days", "windows_update_age_days": "update_max_days"}


def stamp(when):
    when = when if isinstance(when, datetime) else datetime.fromtimestamp(when, timezone.utc)
    return f"{when.year:04d}-{when.month:02d}-{when.day:02d}T{when.hour:02d}:{when.minute:02d}:{when.second:02d}Z"


def moment(value):
    """UTC datetime of a journal time, or None when absent or unusable."""
    try:
        return datetime.fromisoformat(timestamp(value))
    except (Invalid, ValueError, OverflowError):
        return None


def clean(value, limit):
    """Text as data: NUL and lone surrogates (forbidden by the panel contract) removed, cut to limit code points."""
    return "".join(c for c in str(value) if c != "\x00" and not "\ud800" <= c <= "\udfff")[:limit]


def event(action, at, identity, fields):
    return {"source": SOURCE, "class": "alerts", "action": action, "basis": "inferred",
            "key": sha(canonical(["alerts", REVISION, action, identity])), "record": str(identity[0])[:128],
            "occurred": at, "fields": fields}


def digest(*parts):
    return hashlib.blake2b(canonical(list(parts)), digest_size=16).digest()


def locate(value):
    """(volume, tail) of a path in one normalised form: case folded, / as \\, the \\\\?\\ and \\??\\ prefixes removed,
    . and .. resolved, trailing dots and spaces dropped. volume is a drive (c:), a device (\\device\\harddiskvolume3)
    or "" when the form is not recognised; tail is the path below it. None when there is no path."""
    if not isinstance(value, str) or not value.strip():
        return None
    p = value.replace("/", "\\").casefold()
    for prefix in ("\\\\?\\", "\\??\\", "\\\\.\\"):
        if p.startswith(prefix):
            p = p[len(prefix):]
            break
    m = DRIVE.fullmatch(p) or DEVICE.fullmatch(p)
    volume, rest = (m[1], m[2] or "") if m else ("", p)
    parts = []
    for part in rest.split("\\"):
        part = part.rstrip(" .") if part not in (".", "..") else part
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return volume, "\\" + "\\".join(parts)


def device(volume):
    return volume.startswith("\\device\\")


def basis(ev):
    return ev.get("basis") if ev.get("basis") in BASES else "unknown"


def text_field(value, limit=400):
    return clean(value, limit) if isinstance(value, str) else None


def policy_id(value):
    """A policy ID in the form the signed list uses, or None when it is missing or does not parse."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1]
    try:
        return str(UUID(text))
    except ValueError:
        return None


def strings(value, cap):
    return [v for v in value if isinstance(v, str)][:cap] if isinstance(value, list) else []


def counted(value):
    return value if type(value) is int and value >= 0 else 0


def facts_of(value):
    """A recorded facts table, normalised; None when it is not one."""
    if not isinstance(value, dict):
        return None
    return {"hashes": [h for h in strings(value.get("hashes"), HASHES) if KEY.fullmatch(h)],
            "more": counted(value.get("more")),
            "authenticode": [h for h in strings(value.get("authenticode"), STATES) if KEY.fullmatch(h)],
            "signatures": strings(value.get("signatures"), STATES),
            "publisher_tbs": [h for h in strings(value.get("publisher_tbs"), STATES) if TBS.fullmatch(h)],
            "issuer_tbs": [h for h in strings(value.get("issuer_tbs"), STATES) if TBS.fullmatch(h)],
            "volumes": strings(value.get("volumes"), STATES), "outbound": value.get("outbound") is True}


def label_basis(name):
    """What a Defender threat name says about how Defender decided: machine-learning (the name ends in !ml, any case),
    behaviour (its type is Behavior:, any case) or not stated. A label, never proof: no value means certain."""
    if not isinstance(name, str):
        return "not stated"
    if name.casefold().endswith("!ml"):
        return "machine-learning"
    if ":" in name and name.partition(":")[0].casefold() == "behavior":
        return "behaviour"
    return "not stated"


def abnormal(f):
    """The fields events.normalize kept only as an escaped stand-in (see events.salvage)."""
    return set(f["abnormal"].split(",")) if isinstance(f.get("abnormal"), str) else set()


def threat_action(code, f):
    """The action a Defender event reports, in the alert's words (see ACTIONS)."""
    if code in FAILED_ACTION:
        return "failed"
    name = f.get("action_name")
    if code == "1117" and f.get("action_id") in ACTION_IDS:
        return ACTION_IDS[f["action_id"]]
    if code != "1117" or not isinstance(name, str):
        return "not reported"
    if "action_name" in abnormal(f):
        return "other"
    return ACTIONS.get(name.strip().casefold(), "other")


def shown_path(text):
    """(text as shown, cut): at most SHOWN_PATH characters, keeping the tail (the file name) when longer."""
    return (text, False) if len(text) <= SHOWN_PATH else ("…" + text[-(SHOWN_PATH - 1):], True)


def file_key(path):
    """One file's identity within a threat alert: its whole normalised path (see locate), never a cut form."""
    where = locate(path)
    return where[0] + where[1] if where else path


def resources(f):
    """(files, other kinds) of a Defender event. files: (shown, cut, escaped, key, after an archive member) for each file
    resource, in its order, each once; other kinds: the kinds of the other resources it named
    (windows_xml.defender_resources keeps only their kind). A path kept only as an escaped stand-in (events.salvage) is
    one entry, neither split nor normalised: its key is the digest of the native text. Split by
    events.split_resources, the adapter's own rule (UNVERIFIED form)."""
    other = sorted({k for k in re.findall(r"([a-z]{1,32}):[0-9]{1,4}", f["threat_other"])
                    if k in RESOURCE_KINDS})[:16] if isinstance(f.get("threat_other"), str) else []
    value = f.get("threat_path")
    if not isinstance(value, str) or not value:
        return [], other
    if "threat_path" in abnormal(f):
        native = f.get("threat_path_sha256")
        key = "escaped|" + (native if isinstance(native, str) and KEY.fullmatch(native) else sha(value.encode()))
        return [(*shown_path(clean(value, 4096)), True, key, False)], other
    out, keys = [], set()
    for part, after_member in split_resources(value):
        kind, sep, rest = part.strip().partition(":_")
        full = clean(rest.strip(), 4096)
        if not sep or kind.casefold() not in FILE_KINDS or not full:
            continue  # only file resources: windows_xml never journals another kind's text, and none is shown
        key = file_key(full)
        if key not in keys:
            keys.add(key)
            out.append((*shown_path(full), False, key, after_member))
    return out, other


def shown_files(entries):
    """The FILES files a threat alert shows: failed ones first, newest first, then the others, newest first. With more
    failures than FILES, the FILES - 1 newest and the oldest: newer failures never push the first one out."""
    order = sorted(entries, key=lambda e: (e["at"], e["id"]), reverse=True)
    failed = [e for e in order if e["action"] == "failed"]
    if len(failed) > FILES:
        return failed[:FILES - 1] + failed[-1:]
    return (failed + [e for e in order if e["action"] != "failed"])[:FILES]


def memory_key(sid):
    """A file's key in Evaluator.threat_files: the first 16 bytes of its member subject ID."""
    return bytes.fromhex(sid[:32])


def file_state(entry):
    """A shown file's state as the evaluator keeps it: its action, or failed+<what followed the failure>."""
    return "failed+" + entry["after"] if entry["action"] == "failed" and entry["after"] else entry["action"]


def next_state(prev, action):
    """A file's state after a report. A failure is cleared only by a successful action (SUCCESS) for that same file;
    a detection or another report after it is kept as what followed the failure. A file known only from a member
    record ("seen") takes the reported state."""
    if prev is not None and prev.startswith("failed"):
        return action if action in SUCCESS else "failed" if action == "failed" else "failed+" + action
    if action == "not reported" and prev in ("not reported", "seen"):
        return prev if prev == "not reported" else action
    return action


def threat_of(value):
    """A recorded threat table (a Defender threat alert's facts), normalised; None when it is not one."""
    if not isinstance(value, dict):
        return None
    time = lambda v: v if isinstance(v, str) and TIME.fullmatch(v) else None  # noqa: E731
    files = []
    for e in value.get("files") if isinstance(value.get("files"), list) else []:
        if (isinstance(e, dict) and isinstance(e.get("id"), str) and KEY.fullmatch(e["id"])
                and isinstance(e.get("path"), str) and e.get("action") in ACTION_STATES and time(e.get("at"))):
            files.append({"id": e["id"], "path": clean(e["path"], SHOWN_PATH), "action": e["action"], "at": e["at"],
                          "cut": e.get("cut") is True, "escaped": e.get("escaped") is True,
                          "after": e["after"] if e["action"] == "failed" and e.get("after") in AFTER_FAILURE else None,
                          "member": e.get("member") is True})
    other = value.get("other") if isinstance(value.get("other"), list) else []
    return {"name": text_field(value.get("name"), 256),
            "basis": value["basis"] if value.get("basis") in LABEL_BASES else "not stated",
            "severity": text_field(value.get("severity"), 64),
            "action": value["action"] if value.get("action") in ACTION_STATES else "not reported",
            "at": time(value.get("at")), "files": files[:FILES], "tracked": counted(value.get("tracked")),
            "failed": counted(value.get("failed")), "bare": value.get("bare") is True,
            "untracked": value.get("untracked") is True, "untracked_failed": value.get("untracked_failed") is True,
            "untracked_listed": counted(value.get("untracked_listed")),
            "untracked_failed_listed": counted(value.get("untracked_failed_listed")),
            "other": sorted({k for k in other if k in RESOURCE_KINDS})[:16]}


def threat_shown(threat):
    """The action shown for a threat: failed while any file's newest report is a failure (or a failure named no file,
    or a failure of a file beyond those tracked), else the newest action Defender reported."""
    return "failed" if threat["failed"] or threat["bare"] or threat["untracked_failed"] else threat["action"]


def flags_of(f):
    """The derived flags carried by a recorded alert, each checked for its form."""
    out = {}
    for k in FLAGS:
        if k not in f:
            continue
        v = f[k]
        if k == "novelty":
            v = counted(v)
        elif k == "facts":
            v = facts_of(v)
        elif k == "threat":
            v = threat_of(v)
        elif k == "kind":
            v = v if v in KINDS else None
        elif k == "windows_notified":
            v = v if v in NOTIFIED else None
        elif k == "flood":
            v = ({"kind": clean(v["kind"], 16), "subjects": counted(v.get("subjects"))}
                 if isinstance(v, dict) and isinstance(v.get("kind"), str) else None)
        elif k == "limit":
            v = ({"overflowed": counted(v.get("overflowed")), "evicted": counted(v.get("evicted"))}
                 if isinstance(v, dict) else None)
        elif not isinstance(v, str):
            v = None
        if v is not None:
            out[k] = v
    return out


class Group:
    """One alert: derived from the evidence folded in so far, and as last recorded in the journal."""
    __slots__ = ("key", "rule", "host", "subject", "sid", "severity", "count", "first", "last", "evidence", "flags",
                 "condition", "closed", "note", "by", "recorded", "acked", "acked_severity", "warned", "sourced")

    def __init__(self, key, rule, host, subject, sid, severity, first, condition=False):
        self.key, self.rule, self.host, self.subject, self.sid = key, rule, host, subject, sid
        self.severity, self.count, self.first, self.last = severity, 0, first, first
        self.evidence, self.flags, self.condition = [], {}, condition
        self.closed, self.note, self.by, self.recorded, self.acked = False, None, "service", None, None
        self.acked_severity = None  # the recorded severity the owner acknowledged
        self.warned = False  # an "allowed through" (1129) folded since the acknowledgement
        self.sourced = False  # a source record was folded into it (else it is built from its alert records only)

    def acknowledged(self):
        """The owner acknowledged the novelty last recorded and nothing materially new has been recorded since."""
        return self.acked is not None and self.recorded is not None and self.acked >= self.recorded[5].get("novelty", 0)

    def fields(self):
        return {"alert": self.key, "rule": self.rule, "revision": REVISION, "severity": self.severity,
                "host": self.host, "subject": clean(self.subject, 400), "subject_id": self.sid, "count": self.count,
                "first": stamp(self.first), "last": stamp(self.last), "evidence": list(self.evidence),
                "condition": self.condition, **self.flags}


class Evaluator:
    """Rolling rule state, folded in record by record in journal order. See the module docstring for the bounds."""

    def __init__(self, options, devices=None, devices_problem=None):
        """devices: this PC's drive lookup (an appcontrol.Drives {"c:": "\\device\\harddiskvolume3"} from
        snapshot.drive_devices; .skipped: letters that could not be read), read once per full read; None with
        devices_problem saying why it could not be read (None: no reader was given). A device that two letters name
        is left out, as in appcontrol: its letter is ambiguous. See here() for what the lookup cannot see."""
        self.options = options
        self.drives = self.letters_not_read = None
        if devices is not None:
            back = {}
            for k, v in devices.items():
                back.setdefault(v.casefold(), []).append(k.casefold())
            self.drives = {v: letters[0] for v, letters in back.items() if len(letters) == 1}
            self.letters_not_read = list(devices.skipped)
        self.drives_problem = None if devices is not None else devices_problem
        self.disabled = set(options.get("disabled_rules", ()))
        self.zone = locate(options["developer_zone"]) if options.get("developer_zone") else None
        policies = options.get("policy_ids")
        self.policies = None if policies is None else {p.casefold() for p in policies}
        # [defender] tamper_off_accepted of the signed configuration (Runner.seed puts it here): Tamper Protection off
        # raises nothing while it stays off; a change from on to off is a high defender-setting alert.
        self.tamper_accepted = options.get("tamper_off_accepted") is True
        # defender_tamper of the newest posture reading with a value (True or False); None before the first such reading.
        # tamper_newest: whether the newest reading had a value. No state file: Runner.seed rebuilds both by replaying
        # the journal.
        self.tamper_last, self.tamper_newest = None, False
        # The last known on (True) or off (False) state of one defender-off subject: "posture:<key>" from a posture
        # reading, "event:<component>" from a Defender 5000/5001. Off again after on reopens the alert (fold, again).
        self.off_last = {}
        self.cloud_level = None  # defender_cloud_block_level of the newest posture reading; None when not read
        self.seen, self.seen_full = set(), False
        self.outbound, self.outbound_full = set(), False
        self.unknown_at, self.first_out = OrderedDict(), OrderedDict()
        self.starts, self.activities, self.signatures, self.pid_starts = (OrderedDict() for _ in range(4))
        self.voters, self.pid_devices, self.mapping = OrderedDict(), OrderedDict(), {}
        self.hashes = deque(maxlen=100)
        self.unnamed = False  # a program event without a usable path was seen
        self.groups, self.index, self.dirty = {}, {}, set()
        self.live = Counter()  # open (not closed) alerts per rule
        self.shapes, self.members = OrderedDict(), OrderedDict()
        self.joined = {}  # member records derived and not yet seen in the journal, by record key
        self.joined_from = {}  # the source record key of each of them (rekey_members)
        self.threat_files = {}  # threat alert key -> {member subject ID: newest state}, at most KNOWN_FILES each
        self.overflowed = self.evicted = 0
        self.stops, self.rejections = OrderedDict(), OrderedDict()
        self.sysmon_up, self.service_up, self.service_down, self.restarts = (deque(maxlen=64) for _ in range(4))
        self.closed = OrderedDict()
        self.statuses = {}
        self.observed, self.health = set(), OrderedDict()
        self.age_facts = set()
        self.unreadable = 0
        self.failing = {}  # component -> first pass that found it failing
        self.context = {"components": None, "delivery": False, "receipt": None, "receipt_error": None}

    # -- bounded maps -----------------------------------------------------------------------------------------------

    @staticmethod
    def put(mapping, key, value, limit):
        mapping[key] = value
        mapping.move_to_end(key)
        while len(mapping) > limit:
            mapping.popitem(last=False)

    def here(self, ev, where):
        """(volume, tail) of a program path, with a device volume of THIS PC's records (capture LIVE) replaced by its
        drive from the lookup, which is then authoritative: votes are not consulted for these records, and a volume
        the lookup does not hold stays unresolved. Imported records (other hosts, or this PC's own export) and every
        record when the lookup could not be read keep the device volume and the vote mapping, as before. Not fixed:
        the lookup is read once per full read and applied to older retained records, so a volume number later reused
        by another disk gets the wrong drive; letters of other logon sessions and network drives are not seen."""
        if where is None or self.drives is None or ev.get("capture") != LIVE or not device(where[0]):
            return where
        letter = self.drives.get(where[0])
        return (letter, where[1]) if letter else (UNMAPPED + where[0], where[1])

    def voted(self, ev):
        """Whether a record's connections may vote: not this PC's own records once the lookup was read."""
        return self.drives is None or ev.get("capture") != LIVE

    def resolve(self, host, volume):
        """The drive a device volume stands for once it is established; else the volume itself (unresolved)."""
        return self.mapping.get((host, volume), volume) if device(volume) else volume

    # A device volume's drive is learned from connections (device paths) by processes whose Sysmon start (drive path)
    # is the latest start of that process ID at or before the connection, in event time and the same boot when both
    # records name one. Each distinct process is one vote. A mapping holds with at least MIN_VOTES votes for one drive
    # and fewer than half as many for all others together: a single conflicting process cannot replace it, and a
    # conflict leaves the volume unresolved (the more severe reading). Votes are recomputed when a start arrives late.

    def started(self, host, pid, t, where, boot):
        starts = sorted([*self.pid_starts.get((host, pid), []), (t, where[0], where[1], boot)], key=lambda s: s[0])
        self.put(self.pid_starts, (host, pid), starts[-4:], RECENT_STARTS)
        for volume in self.pid_devices.get((host, pid), ()):
            self.remap(host, volume)

    def vote(self, host, volume, tail, pid, t, boot):
        voters = self.voters.get((host, volume)) or OrderedDict()
        self.put(voters, (pid, t, tail, boot), None, VOTERS)
        self.put(self.voters, (host, volume), voters, VOLUMES)
        devices = self.pid_devices.get((host, pid)) or set()
        if len(devices) < VOLUMES:
            devices.add(volume)
        self.put(self.pid_devices, (host, pid), devices, RECENT_STARTS)
        for stale in [k for k in self.mapping if k not in self.voters]:
            del self.mapping[stale]
        self.remap(host, volume)

    def remap(self, host, volume):
        votes, voted = Counter(), set()
        for pid, t, tail, boot in self.voters.get((host, volume), ()):
            before = [s for s in self.pid_starts.get((host, pid), ())
                      if s[0] <= t and (boot is None or s[3] is None or s[3] == boot)]
            start = max(before, key=lambda s: s[0]) if before else None
            if start and start[2] == tail and DRIVE.fullmatch(start[1]) and (pid, start[0]) not in voted:
                voted.add((pid, start[0]))
                votes[start[1]] += 1
        top = votes.most_common(1)
        if top and top[0][1] >= MIN_VOTES and 2 * (sum(votes.values()) - top[0][1]) < top[0][1]:
            self.mapping[(host, volume)] = top[0][0]
        else:
            self.mapping.pop((host, volume), None)

    def same_file(self, host, a, a_hash, b, b_hash):
        """Two starts at one path below the volume are provably one file: equal hashes of one kind (file SHA256 from
        Sysmon, Authenticode SHA256 from App Control), or else the same full path including its volume."""
        if a_hash and b_hash and a_hash[0] == b_hash[0]:
            return a_hash == b_hash
        a, b = self.resolve(host, a), self.resolve(host, b)
        return bool(a) and a == b

    def compatible(self, host, a, b):
        """(same program, volume unresolved) for two volumes of one path below the volume."""
        a, b = self.resolve(host, a), self.resolve(host, b)
        if a == b:
            return True, False
        if not a or not b or device(a) or device(b):
            return True, True
        return False, False

    # -- open alerts ------------------------------------------------------------------------------------------------

    def live_group(self, sid):
        g = self.groups.get(self.index.get(sid))
        return g if g is not None and not g.closed else None

    def group_of(self, rule, host, subject):
        """The open alert a subject's evidence folds into: its own, or the flood alert it was counted in."""
        sid = sha(canonical([rule, host, subject]))
        return self.live_group(sid) or (self.live_group(self.members[sid]) if sid in self.members else None)

    def open_group(self, key, rule, host, display, sid, severity, t, kind=None, condition=False):
        g = self.groups[key] = Group(key, rule, host, display, sid, severity, t, condition)
        g.sourced = True  # derived here (evidence or current state), not from its alert records
        if kind:
            g.flags["kind"] = kind
        self.live[rule] += 1
        self.index[sid] = key
        return g

    def close_group(self, g, note, by="service"):
        if not g.closed:
            g.closed, g.note, g.by = True, clean(note, 400), by
            self.live[g.rule] -= 1
            self.dirty.add(g.key)

    def drop_group(self, key):
        g = self.groups.pop(key, None)
        self.threat_files.pop(key, None)
        if g is not None:
            if not g.closed:
                self.live[g.rule] -= 1
            if self.index.get(g.sid) == key:
                del self.index[g.sid]
            self.dirty.discard(key)
        return g

    # -- folding ----------------------------------------------------------------------------------------------------

    def add(self, record):
        ev = record.get("evidence") if isinstance(record, dict) else None
        if (not isinstance(ev, dict) or not isinstance(ev.get("fields"), dict) or not isinstance(ev.get("source"), str)
                or not isinstance(ev.get("action"), str) or not isinstance(ev.get("key"), str)):
            self.unreadable += 1
            return
        if ev["source"] == SOURCE:
            self.recorded(ev)
            return
        at = moment(ev.get("occurred")) or moment(record.get("ingested"))
        try:
            seq = int(record["seq"])
        except (KeyError, TypeError, ValueError):
            seq = None
        if at is None or seq is None:
            self.unreadable += 1
            return
        f, t = ev["fields"], int(at.timestamp())
        if ev.get("class") == "health":
            component = f.get("source") if isinstance(f.get("source"), str) else ev["source"]
            self.put(self.health, component[:128], f.get("state") == "healthy", SOURCES)
        elif len(self.observed) < SOURCES:
            self.observed.add(ev["source"][:128])
        if ev["source"] == "posture" and isinstance(f.get("setting"), str) and type(f.get("observed")) is int:
            if f["setting"] in STALE:
                self.age_facts.add(f["setting"])
        for finding in self.match(ev, f, t, seq):
            self.fold(ev, seq, t, *finding)

    @staticmethod
    def item(ev, seq, text):
        return {"seq": seq, "source": clean(ev["source"], 80), "basis": basis(ev), "text": clean(text, 400)}

    def fold(self, ev, seq, t, rule, severity, subject, display, text, flags=None, start=None, facts=None,
             shapes=None, bypass=False, again=None, once=False):
        """One finding into its open alert, or a new one; None when no alert takes it (its rule is disabled, or the
        limit refused it and the alert-limit alert counts it). start: (host, tail, volume, SHA256) of a program start;
        facts: the distinguishing facts it carries; shapes: (kind, value, shown) it can flood by. again: the reason an
        acknowledged alert it folds into is reopened (reopen); once: at most once per acknowledgement."""
        if rule in self.disabled:
            return None
        host = ev.get("host") if isinstance(ev.get("host"), str) else None
        g = self.group_of(rule, host, subject)
        joined = g is None
        if joined:
            g = self.place(ev, seq, t, rule, severity, subject, display, host, shapes or (), bypass)
            if g is None:
                return None
        g.sourced = True
        same = False
        if start is not None:
            prior = self.starts.get(start[:2])
            if prior is not None and prior[1] != ev["source"] and abs(t - prior[0]) <= SAME_START:
                same = self.same_file(start[0], start[2], start[3], prior[2], prior[3])
            self.put(self.starts, start[:2], (t, ev["source"], start[2], start[3]), RECENT_STARTS)
        if facts is None or (rule == "malware" and g.flags.get("kind") in KINDS):  # a counting alert keeps no threat
            reasons = []
        elif rule == "malware":
            reasons = self.learn_threat(g, ev, seq, t, host, subject, **facts)
        else:
            reasons = self.learn(g, t, **facts)
        if not same:
            g.count += 1
        g.first, g.last = min(g.first, t), max(g.last, t)
        reasons = [*reasons, *self.reopen(g, rule, severity, again, once)]
        if RANK[severity] < RANK[g.severity]:
            g.severity = severity
        many = g.flags.get("kind") in KINDS
        member = many and (joined or g.flags["kind"] != "flood")  # a flood shows each subject once, when it joins
        if reasons:
            self.mark_novel(g, ev, seq, t, reasons, text, member)
        elif many:
            if member:
                self.sample(g, {**self.item(ev, seq, text), "member": True})
        elif len(g.evidence) < EVIDENCE and (not same or all(e["source"] != ev["source"] for e in g.evidence)):
            g.evidence.append(self.item(ev, seq, text))
        if flags:
            if flags.get("windows_notified") in NOTIFIED and g.flags.get("windows_notified") in NOTIFIED:
                # The most severe answer any of its events gave stays: one later notice does not cover a silent block.
                flags = {**flags, "windows_notified": min(flags["windows_notified"], g.flags["windows_notified"],
                                                          key=NOTIFIED.index)}
            g.flags = {**g.flags, **flags}
        self.dirty.add(g.key)
        return g

    @staticmethod
    def reopen(g, rule, severity, again=None, once=False):
        """Why a finding folded into an alert the owner has acknowledged (as derived so far) is materially new: it is
        more severe than the severity acknowledged, or it is a high or critical finding of a CHANGES rule. Folded in
        journal order after the acknowledgement record, so a replay derives the same. again: a reason of the caller's
        (a condition ended and began again, an allowed-through warning) reopens on its own, at most once per
        acknowledgement when once is set. Empty otherwise."""
        if g.acked is None or g.acked < g.flags.get("novelty", 0):
            return []
        if again is not None:
            if once and g.warned:
                return []
            g.warned = True
            return [again]
        if RANK[severity] < RANK[g.acked_severity]:
            return [f"{severity}, more severe than the {g.acked_severity} acknowledged"]
        if rule in CHANGES and RANK[severity] <= RANK["high"]:
            return [f"a {severity} change after the acknowledgement"]
        return []

    @staticmethod
    def sample(g, item):
        """Evidence of an alert that counts many subjects: the first EVIDENCE // 2 members it counted stay, so that a
        later burst cannot push them out; the newest items fill the rest."""
        first = [e for e in g.evidence if e.get("first")]
        rest = [e for e in g.evidence if not e.get("first")]
        if item.get("member") and len(first) < EVIDENCE // 2:
            first.append({**item, "first": True})
        else:
            rest.append(item)
        g.evidence = first + rest[max(0, len(rest) - (EVIDENCE - len(first))):]

    def member(self, g, ev, seq, t, rule, host, subject, display):
        """A member record: alert g counts this subject, from this source record (members() lists them)."""
        sid = sha(canonical([rule, host, subject]))
        entry = event("member", stamp(t), [g.key, sid, ev["key"]],
                      {"alert": g.key, "rule": rule, "host": host, "subject": clean(subject, 400), "subject_id": sid,
                       "path": clean(display, 400) if isinstance(display, str) else None, "seq": seq,
                       "first": stamp(t)})
        self.joined[entry["key"]] = entry
        self.joined_from[entry["key"]] = ev["key"]

    def rekey_members(self, old, new):
        """Pending member records of a group whose key is adopted from its record: under the adopted key, so that each
        matches (and is cancelled by) the member record its first pass wrote."""
        for key, entry in [(k, e) for k, e in self.joined.items() if e["fields"].get("alert") == old]:
            source = self.joined_from.pop(key)
            del self.joined[key]
            fields = {**entry["fields"], "alert": new}
            moved = event("member", entry["occurred"], [new, fields["subject_id"], source], fields)
            self.joined[moved["key"]] = moved
            self.joined_from[moved["key"]] = source

    def place(self, ev, seq, t, rule, severity, subject, display, host, shapes, bypass):
        """A new subject: its own alert, a flood alert of a shape that floods, its rule's overflow alert, or None when
        the limit refused it. A subject a flood or overflow alert counts is written as a member."""
        sid = sha(canonical([rule, host, subject]))
        if bypass:
            return self.open_group(sha(canonical(["alert", REVISION, rule, host, subject, ev["key"]])), rule, host,
                                   display, sid, severity, t, "limit")
        flooding = None
        for kind, value, shown in shapes:
            k = (rule, host, kind, value)
            c = self.shapes.get(k)
            if c is None or abs(t - c[1]) > FLOOD_WINDOW:
                c = [0, t]
            c[0] += 1
            self.put(self.shapes, k, c, RECENT_STARTS)
            if flooding is None and c[0] > FLOOD_AT:
                flooding = (kind, value, shown)
        if flooding:
            kind, value, shown = flooding
            fsubject = FLOOD + "|" + kind + "|" + value
            fsid = sha(canonical([rule, host, fsubject]))
            g = self.live_group(fsid)
            if g is None:
                g = self.slot(ev, seq, t, rule, severity, host, subject, display)
                if g is REFUSED:
                    return None
                if g is None:
                    key = sha(canonical(["alert", REVISION, rule, host, fsubject, ev["key"]]))
                    g = self.open_group(key, rule, host, f"New {rule} subjects sharing one {kind}, each listed by "
                                                         f"{LISTED.format(key[:32])}: {clean(shown, 300)}",
                                        fsid, severity, t, "flood")
            if g.flags.get("kind") == "flood":
                flood = g.flags.get("flood") or {"kind": kind, "subjects": 0}
                g.flags = {**g.flags, "flood": {**flood, "subjects": flood["subjects"] + 1}}
            self.put(self.members, sid, g.sid, RECENT)
            self.member(g, ev, seq, t, rule, host, subject, display)
            return g
        g = self.slot(ev, seq, t, rule, severity, host, subject, display)
        if g is REFUSED:
            return None
        if g is not None:  # the overflow alert: its repeats fold into it, as a flood member's do
            self.put(self.members, sid, g.sid, RECENT)
            self.member(g, ev, seq, t, rule, host, subject, display)
            return g
        return self.open_group(sha(canonical(["alert", REVISION, rule, host, subject, ev["key"]])), rule, host, display,
                               sid, severity, t)

    def slot(self, ev, seq, t, rule, severity, host, subject, display):
        """None when a new alert of this rule may open. Else, counted and reported: its rule's overflow alert (the
        rule's budget is full), or REFUSED (no room at the overall limit: the alert-limit alert counts it as a member;
        when that rule is disabled, the overflow alert does)."""
        budget = self.live[rule] >= BUDGET
        if not budget and (sum(self.live.values()) < OPEN or self.evict(ev, seq, t, rule, severity)):
            return None
        full = ""
        if severity == "critical":  # always its own alert, within a fixed reserve above the limits
            used = self.beyond()
            if used < RESERVE:
                self.limit(ev, seq, t, f"A critical {rule} alert was opened from the reserve of {RESERVE} critical "
                                       f"alerts above the open-alert limits: {used + 1} of {RESERVE} in use.")
                return None
            full = f" The reserve of {RESERVE} critical alerts above the limits is full."
        self.overflowed += 1
        if not budget:
            why = (f"all rules hold {OPEN} open alerts and no flood, info or acknowledged alert as or less severe "
                   f"could be closed")
            g = self.limit(ev, seq, t, f"A new {severity} {rule} alert was not opened ({why}): "
                                       f"{clean(display if isinstance(display, str) else subject, 200)}.{full}",
                           severity)
            if g is not None:
                self.member(g, ev, seq, t, rule, host, subject, display)
                return REFUSED
            return self.overflow(ev, t, rule, host, severity)
        self.limit(ev, seq, t, f"A new {rule} subject was counted in the rule's overflow alert: the rule holds its "
                               f"budget of {BUDGET} open alerts.{full}")
        return self.overflow(ev, t, rule, host, severity)

    def beyond(self):
        """Open alerts beyond OPEN, not counting the overflow and limit alerts: the critical reserve in use."""
        return max(0, sum(not g.closed and g.flags.get("kind") not in ("overflow", "limit")
                          for g in self.groups.values()) - OPEN)

    def overflow(self, ev, t, rule, host, severity):
        sid = sha(canonical([rule, host, OVERFLOW]))
        return self.live_group(sid) or self.open_group(
            sha(canonical(["alert", REVISION, rule, host, OVERFLOW, ev["key"]])), rule, host,
            f"More {rule} subjects than the evaluator tracks ({BUDGET} per rule, {OPEN} in all); see the journal",
            sid, severity, t, "overflow")

    def evict(self, ev, seq, t, rule, severity):
        """Make room by closing the oldest open alert that is a flood, info or acknowledged alert and no more severe
        than the new one; for a high alert, the oldest unacknowledged medium flood first. Never a condition, overflow
        or limit alert, nor an unacknowledged medium, high or critical alert that is not a flood."""
        candidates = [g for g in self.groups.values()
                      if not (g.closed or g.condition or g.flags.get("kind") in ("overflow", "limit")
                              or RANK[g.severity] < RANK[severity])
                      and (g.flags.get("kind") == "flood" or g.severity == "info" or g.acknowledged())]
        if severity == "high":
            candidates = [g for g in candidates if g.flags.get("kind") == "flood" and g.severity == "medium"
                          and not g.acknowledged()] or candidates
        if not candidates:
            return False
        g = min(candidates, key=lambda g: (g.last, g.key))
        why = "a flood" if g.flags.get("kind") == "flood" else "info" if g.severity == "info" else "acknowledged"
        self.evicted += 1
        self.close_group(g, f"Closed at {stamp(t)} to make room for a {severity} {rule} alert: the open-alert limit "
                            f"({OPEN}) was reached and this alert was the oldest flood, info or acknowledged one. Its "
                            f"evidence stays in the journal; {LISTED.format(g.key[:32])} lists what it counted.",
                         by="limit")
        self.limit(ev, seq, t, f"A {g.severity} {g.rule} alert ({why}, {g.key[:32]}) was closed to make room for a "
                               f"{severity} {rule} alert.")
        return True

    def limit(self, ev, seq, t, text, severity="high"):
        """Count in the alert-limit alert (high, or the severity of a more severe alert it refused); the group."""
        severity = severity if RANK[severity] < RANK["high"] else "high"
        g = self.fold(ev, seq, t, "alert-limit", severity, LIMIT, "Open-alert limit", text, bypass=True)
        if g is not None:
            g.flags = {**g.flags, "limit": {"overflowed": self.overflowed, "evicted": self.evicted}}
        return g

    def learn(self, g, t, sha256=None, authenticode=None, signature=None, volume=None, outbound=False, start=True,
              publisher_tbs=None, issuer_tbs=None):
        """Add a finding's facts to its alert; the reasons it is materially new (empty: a repeat)."""
        old = g.flags.get("facts") or facts_of({})
        new, reasons = dict(old), []
        if sha256 and sha256 not in old["hashes"]:
            if old["hashes"]:
                reasons.append(f"another SHA256 {sha256}")
            hashes = [sha256, *old["hashes"]]
            new["hashes"], new["more"] = hashes[:HASHES], old["more"] + len(hashes[HASHES:])
        if authenticode and authenticode not in old["authenticode"]:
            if old["authenticode"]:
                reasons.append(f"another Authenticode SHA256 {authenticode}")
            new["authenticode"] = [authenticode, *old["authenticode"]][:STATES]
        if signature and signature not in old["signatures"]:
            reporter = signature.partition(":")[0]
            if any(s.partition(":")[0] == reporter for s in old["signatures"]):
                reasons.append(f"another signature state ({signature})")
            new["signatures"] = [signature, *old["signatures"]][:STATES]
        # A re-signed file can keep its publisher and issuer names: the certificate hashes tell the certificates apart.
        for name, value in (("publisher", publisher_tbs), ("issuer", issuer_tbs)):
            if value and value not in old[name + "_tbs"]:
                if old[name + "_tbs"]:
                    reasons.append(f"another {name} certificate (TBS hash {value})")
                new[name + "_tbs"] = [value, *old[name + "_tbs"]][:STATES]
        if volume and volume not in old["volumes"]:
            if old["volumes"]:
                reasons.append(f"the same path on volume {volume}")
            new["volumes"] = [volume, *old["volumes"]][:STATES]
        if outbound and not old["outbound"]:
            reasons.append("a first outbound connection")
            new["outbound"] = True
        if start and g.count and t - g.last > ABSENT:
            reasons.append(f"a start after {(t - g.last) // DAY} days without one")
        if new != old:
            g.flags = {**g.flags, "facts": new}
        return reasons

    def learn_threat(self, g, ev, seq, t, host, subject, name=None, severity=None, action="not reported", files=(),
                     other=(), name_abnormal=False):
        """Add a Defender finding to its threat alert; the reasons it is materially new (empty: a repeat). One alert per
        threat: a detection (1116) and its action report (1117) fold together.

        Each file is tracked by its member subject ID (memory_key) with its state (next_state), in self.threat_files:
        at most KNOWN_FILES per alert, derived again identically on a re-read, and taken from the alert's newest record
        when its source records are gone (adopt). Materially new: another file; a new state for a file (an action not
        reported before, a detection after an action, a failure); a failure naming no file. A plain repeat changes
        nothing. A failure is cleared only by a later successful action (SUCCESS) for that same file; what follows it
        otherwise (a detection, "allowed") is kept beside it. Failed files are shown first, never pushed out by others.
        Each new file is a member record, at most MEMBERS_PER_EVENT per event (the rest counted in one more record).
        A file beyond KNOWN_FILES is untracked: its failure stays shown until the alert is closed, and it is still a
        member record (at most UNTRACKED_MEMBERS per alert, as it may repeat; a failed one from UNTRACKED_FAILED_MEMBERS
        slots of its own). At most KNOWN_FILES + UNTRACKED_MEMBERS + UNTRACKED_FAILED_MEMBERS + 4 member records per
        alert, each part capped by a recorded counter. More than FILES failures: the FILES - 1 newest and the oldest."""
        old = g.flags.get("threat")
        fresh = old is None
        new = threat_of(old) or threat_of({})
        kept = {e["id"]: dict(e) for e in new["files"]}
        known = self.threat_files.setdefault(g.key, {})
        had, reasons, when, changed = bool(known) or new["untracked"], [], stamp(t), fresh
        if name and not new["name"]:
            new["name"] = clean(name, 256)
            new["basis"] = "not stated" if name_abnormal else label_basis(name)
        if severity and not new["severity"]:
            new["severity"] = clean(severity, 64)
        new["other"] = sorted(set(new["other"]) | set(other))[:16]
        if not files and action == "failed" and not new["bare"]:
            new["bare"], changed = True, True
            if not fresh:
                reasons.append("Defender reported a failed action naming no file")
        elif not files and action not in ("not reported", "failed") and (new["bare"] or action != new["action"]):
            new["bare"], changed = False, True
            if not fresh:
                reasons.append(f"Defender reported the action {action}")
        if action != "not reported" and action != new["action"]:
            new["action"], changed = action, True
        listed, beyond = 0, 0
        for shown, cut, escaped, key, after_member in files:
            sid = sha(canonical(["malware", host, subject + "|" + key]))
            mkey = memory_key(sid)
            state = known.get(mkey)
            if state is None:
                if len(known) >= KNOWN_FILES:  # untracked: no state, so a repeat cannot be told from a new file
                    if not new["untracked"]:
                        new["untracked"], changed = True, True
                        reasons.append(f"more than {KNOWN_FILES} files for one threat")
                    if action == "failed" and not new["untracked_failed"]:  # stays until the alert is closed
                        new["untracked_failed"], changed = True, True
                        reasons.append(f"Defender reported failed for {shown}, a file beyond those tracked")
                    if action == "failed" and new["untracked_failed_listed"] < UNTRACKED_FAILED_MEMBERS:
                        new["untracked_failed_listed"] += 1  # its own slots: decoys cannot use them up
                        changed = True
                        self.member(g, ev, seq, t, "malware", host, subject + "|" + key, shown)
                    elif listed < MEMBERS_PER_EVENT and new["untracked_listed"] < UNTRACKED_MEMBERS:
                        listed += 1
                        new["untracked_listed"] += 1
                        changed = True
                        self.member(g, ev, seq, t, "malware", host, subject + "|" + key, shown)
                    continue
                known[mkey] = next_state(None, action)
                if had:
                    reasons.append(f"another file {shown}")
                if listed < MEMBERS_PER_EVENT:
                    listed += 1
                    self.member(g, ev, seq, t, "malware", host, subject + "|" + key, shown)
                else:
                    beyond += 1
            else:
                after = next_state(state, action)
                if after == state:
                    continue  # a repeat
                known[mkey] = after
                if state == "seen" and not after.startswith("failed"):
                    continue  # known only from a member record (its source expired): its state now, nothing new
                if state.startswith("failed") and action == "not reported":
                    reasons.append(f"{shown} detected again after Defender's action failed")
                elif action == "not reported":
                    reasons.append(f"{shown} detected again after Defender reported {state}")
                else:
                    reasons.append(f"Defender reported {action} for {shown}")
            now_state = known[mkey]
            kept[sid] = {"id": sid, "path": shown, "action": "failed" if now_state.startswith("failed") else now_state,
                         "at": when, "cut": cut, "escaped": escaped, "after": now_state.partition("+")[2] or None,
                         "member": after_member}
            changed = True
        if beyond:
            self.member(g, ev, seq, t, "malware", host, subject + "|more|" + ev["key"],
                        f"{beyond} more new files named by one Defender event, tracked but not listed one by one")
        new.update(files=shown_files(kept.values()), tracked=len(known),
                   failed=sum(s.startswith("failed") for s in known.values()))
        if changed:
            new["at"] = when
        new = threat_of(new)
        if g.flags.get("threat") != new:
            g.flags = {**g.flags, "threat": new}
        return reasons

    def mark_novel(self, g, ev, seq, t, reasons, text, member=False):
        """Something materially new: novelty up (an acknowledgement no longer covers it), its evidence first (in an
        alert that counts many subjects: sampled with the newest)."""
        g.flags = {**g.flags, "novelty": g.flags.get("novelty", 0) + 1,
                   "novel": clean("; ".join(reasons) + f", at {stamp(t)}", 300)}
        item = {**self.item(ev, seq, "New: " + text), "novel": True}
        if g.flags.get("kind") in KINDS:
            self.sample(g, {**item, "member": True} if member else item)
        else:
            g.evidence.insert(0, item)
            while len(g.evidence) > EVIDENCE:
                routine = [i for i, e in enumerate(g.evidence) if not e.get("novel")]
                del g.evidence[routine[-1] if routine else -1]
        self.dirty.add(g.key)

    def severity_of(self, host, volume, tail):
        """High from Downloads or Temp, or when an 8.3 folder name hides the location; info inside the developer
        zone; else medium. The zone applies only on the zone's own resolved volume."""
        folders = tail.split("\\")[1:-1]
        if any(p in HIGH_PLACES or SHORT.fullmatch(p) for p in folders):
            return "high"
        if self.zone and self.resolve(host, volume) == self.zone[0] and (
                tail == self.zone[1] or tail.startswith(self.zone[1] + "\\")):
            return "info"
        return "medium"

    @staticmethod
    def folder(volume, tail):
        """The flood shape of a path's folder: its value (volume-agnostic) and how it is shown."""
        parent = tail.rpartition("\\")[0] or "\\"
        return "folder", parent, (volume if DRIVE.fullmatch(volume or "") else "") + parent

    def program(self, ev, f, t, where, source_text, flags, sha256=None, signature=None, authenticode=None,
                certificates=(None, None)):
        """The unknown-program finding for one program start or App Control audit event. It floods by SHA256 and by
        folder, never by parent process alone (see the module docstring)."""
        host = ev.get("host") if isinstance(ev.get("host"), str) else None
        volume, tail = where
        resolved = self.resolve(host, volume)
        if device(resolved):
            flags["volume_status"] = "unresolved"
        previous = None
        if "unknown-program" not in self.disabled:  # "high if alert 1 fired": not when that rule is off
            self.put(self.unknown_at, (host, tail), (t, volume), RECENT)
            previous = self.first_out.get((host, tail))
        if previous is not None and abs(previous[0] - t) <= DAY:
            same, unresolved = self.compatible(host, volume, previous[1])
            g = self.groups.get(previous[2])
            if same and g is not None and not g.closed and RANK[g.severity] > RANK["high"]:
                g.severity = "high"
                g.flags = {**g.flags, "after_unknown": f"reported unknown at {stamp(t)}"}
                if unresolved:
                    g.flags["volume_status"] = "unresolved"
                self.dirty.add(g.key)
        display = f.get("image") if ev["source"] == "sysmon" else f.get("path")  # as recorded
        hashed = ("file", sha256) if sha256 else ("authenticode", authenticode) if authenticode else None
        shapes = [("hash", hashed[1], hashed[1])] if hashed else []
        shapes.append(self.folder(resolved, tail))
        facts = {"sha256": sha256, "authenticode": authenticode, "signature": signature,
                 "volume": resolved if DRIVE.fullmatch(resolved or "") else None,
                 "publisher_tbs": certificates[0], "issuer_tbs": certificates[1]}
        return ("unknown-program", self.severity_of(host, volume, tail), tail, display, source_text, flags,
                (host, tail, volume, hashed), facts, shapes)

    @staticmethod
    def sysmon_signature(f):
        """Sysmon's signature claims of a start, as one state; None when it reports none. A claim, not proof."""
        status, signed, signer = (text_field(f.get(k), 80) for k in ("signature_status", "signed_claimed",
                                                                         "signer_claimed"))
        if status is None and signed is None and signer is None:
            return None
        return (f"Sysmon: status {status or 'not reported'}, signed {signed or 'not reported'}, signer claim "
                f"{signer or 'none'}")

    def match(self, ev, f, t, seq):
        source, action = ev["source"], ev["action"]
        code = str(ev.get("native_event_id") or ev.get("event") or "")
        host = ev.get("host") if isinstance(ev.get("host"), str) else None
        if source == "sysmon" and action == "process_start":
            where = locate(f.get("image"))
            hashed = isinstance(f.get("sha256"), str) and KEY.fullmatch(f["sha256"])
            self.hashes.append(bool(hashed))
            if where is None:
                self.unnamed = True
                return
            if type(f.get("pid")) is int:
                self.started(host, f["pid"], t, where, ev.get("boot"))
            sha256 = f["sha256"] if hashed else None
            seen = digest(host, where[1], sha256 or "")
            known = seen in self.seen
            if not known:
                if len(self.seen) < PROGRAMS:
                    self.seen.add(seen)
                else:
                    self.seen_full = True
            if known and self.group_of("unknown-program", host, where[1]) is None:
                self.put(self.starts, (host, where[1]), (t, source, where[0], ("file", sha256) if sha256 else None),
                         RECENT_STARTS)
                return
            flags = {"hash_status": "recorded" if hashed else "unavailable"}
            text = f"Sysmon process start of {clean(f['image'], 300)}: " + (
                f"SHA256 {sha256}." if hashed else "SHA256 unavailable (not recorded by Sysmon).")
            yield self.program(ev, f, t, where, text, flags, sha256, self.sysmon_signature(f))
        elif source == "codeintegrity" and code == "3076":
            where = self.here(ev, locate(f.get("path")))
            if where is None:
                self.unnamed = True
                return
            scope = (host, ev.get("boot"), ev.get("epoch"), f.get("activity_id"))
            flags = {}
            signed = self.signatures.get(scope) if f.get("activity_id") else None  # (state, certificates)
            if signed:
                flags["signature"] = signed[0]
            # App Control's SHA256 is the Authenticode hash: never compared with Sysmon's file SHA256.
            authenticode = f["sha256"] if isinstance(f.get("sha256"), str) and KEY.fullmatch(f["sha256"]) else None
            policy = text_field(f.get("policy_id"), 64) or "unknown"
            text = (f"App Control audit: {clean(f['path'], 300)} would be blocked by policy {policy}"
                    + (f", Authenticode SHA256 {authenticode}" if authenticode else "")
                    + f" (signature: {flags.get('signature', 'not reported yet')}).")
            yield self.program(ev, f, t, where, text, flags, None, flags.get("signature"), authenticode,
                               signed[1] if signed else (None, None))
            # add() has folded the finding when the generator resumes: the alert, if any, is open now.
            if f.get("activity_id") and "unknown-program" not in self.disabled:
                g = self.group_of("unknown-program", host, where[1])
                if g is not None:
                    self.put(self.activities, scope, g.key, RECENT_STARTS)
        elif source == "codeintegrity" and code == "3089" and f.get("activity_id"):
            if type(f.get("signature_count")) is not int:
                return
            scope = (host, ev.get("boot"), ev.get("epoch"), f["activity_id"])
            state, certificates = self.signature(f), self.certificates(f)
            key = self.activities.get(scope)
            g = self.groups.get(key) if key else None
            if g is not None and not g.closed:
                g.flags = {**g.flags, "signature": state}
                reasons = self.learn(g, t, signature=state, start=False, publisher_tbs=certificates[0],
                                     issuer_tbs=certificates[1])
                if reasons:
                    self.mark_novel(g, ev, seq, t, reasons, f"App Control signature details: {state}.")
                self.dirty.add(g.key)
            else:
                self.put(self.signatures, scope, (state, certificates), RECENT_STARTS)
        if source == "security" and f.get("direction") == "outbound":
            where = self.here(ev, locate(f.get("image")))
            if action == "permit":
                if where is None:
                    self.unnamed = True
                    return
                volume, tail = where
                if device(volume) and type(f.get("pid")) is int and self.voted(ev):
                    self.vote(host, volume, tail, f["pid"], t, ev.get("boot"))
                seen = digest(host, tail)
                if seen in self.outbound:
                    return
                if len(self.outbound) < PROGRAMS:
                    self.outbound.add(seen)
                else:
                    self.outbound_full = True
                flags, high = {}, False
                unknown = self.unknown_at.get((host, tail))
                if unknown is not None and abs(t - unknown[0]) <= DAY:
                    high, unresolved = self.compatible(host, volume, unknown[1])
                    if high:
                        flags["after_unknown"] = f"reported unknown at {stamp(unknown[0])}"
                    if high and unresolved:
                        flags["volume_status"] = "unresolved"
                resolved = self.resolve(host, volume)
                if device(resolved):
                    flags["volume_status"] = "unresolved"
                display = resolved + tail if resolved and not device(resolved) else f["image"]
                text = f"First outbound connection recorded for {clean(f['image'], 300)}."
                yield ("first-outbound", "high" if high else "medium", tail, display, text, flags, None, None,
                       [self.folder(resolved, tail)])
                g = self.group_of("first-outbound", host, tail)
                if g is not None:
                    self.put(self.first_out, (host, tail), (t, volume, g.key), RECENT)
                program = self.group_of("unknown-program", host, tail)
                if program is not None:
                    reasons = self.learn(program, t, outbound=True, start=False)
                    if reasons:
                        self.mark_novel(program, ev, seq, t, reasons, text)
            elif action == "deny":
                origin = text_field(f.get("filter_origin"), 80) or "unknown filter"
                program = where[1] if where else "unknown program"
                yield ("firewall-block", "medium", program + "|" + origin,
                       f"{f.get('image') or 'unknown program'} ({origin})",
                       f"Outbound connection denied by {origin}.", None)
        if source == "defender":
            if action == "state_observed" and f.get("state") in ("enabled", "disabled"):
                component = text_field(f.get("component"), 40) or "Defender"
                if f["state"] == "disabled":
                    # Enabled again (5000) after the acknowledgement, then disabled (5001): the condition ended and
                    # began again, so the open alert is reopened rather than covered by the acknowledgement.
                    previous, self.off_last["event:" + component] = self.off_last.get("event:" + component), False
                    again = "disabled again after it was reported enabled since the acknowledgement" \
                        if previous is True else None
                    yield ("defender-off", "critical", component, f"Defender {component} protection",
                           f"Defender reported {component} protection disabled (event {clean(code, 16)}).", None,
                           None, None, None, False, again)
                else:
                    self.off_last["event:" + component] = True
            elif action == "config_changed":
                if f.get("setting_class") == "cloud_level":
                    # The newest level written by a 5007 answers for the silent rules until a posture reading comes. A
                    # removal or an unreadable number leaves no level rather than an old one that may be stale.
                    self.cloud_level = f["new_number"] if type(f.get("new_number")) is int else None
                yield self.setting_change(code, f, host)
            elif action == "tamper_blocked" or code == "5013":
                yield "tamper-blocked", "high", "Defender", "Defender", "Defender blocked a tampering attempt.", None
            elif code in MALWARE:
                # One alert per threat: its ID, else its name. A detection and its action report join on it.
                tid, name = text_field(f.get("threat_id"), 40), text_field(f.get("threat_name"), 256)
                threat = tid or ("name|" + name.casefold() if name else code)
                action, (files, other) = threat_action(code, f), resources(f)
                display = f"Threat {name} (ID {tid})" if name and tid else f"Threat {name or tid or code}"
                said = {"not reported": "no action reported yet", "failed": "the action failed",
                        "other": "another action"}.get(action, f"action {action}")
                text = (f"Defender event {code} for {name or 'threat ' + (tid or 'without an ID')}: {said}"
                        + (f", {len(files)} file(s), first {files[0][0]}" if files else ", no file named")
                        + (f"; also other items ({', '.join(other)})." if other else "."))
                facts = {"name": name, "severity": text_field(f.get("severity_name"), 64), "action": action,
                         "files": files, "other": other, "name_abnormal": "threat_name" in abnormal(f)}
                yield ("malware", "critical" if code in FAILED_ACTION else "high", threat, display, text, None, None,
                       facts)
            elif code in DEFENDER_RULES:
                rule = text_field(f.get("rule_id"), 64) or code
                image = text_field(f.get("image"), 300)
                notified = self.notified(f.get("rule_id")) if code == "1121" else None
                said = {"no": " Windows shows no notice for this rule's blocks.",
                        "unknown": " Whether Windows showed a notice is unknown: "
                                   + ("the event names no rule." if rule == code else
                                      "the cloud block level this rule's notice depends on was not read."),
                        "yes": " Windows shows its own notice at the cloud block level last read."}.get(notified, "")
                warned = None
                if code == "1129":  # the blocked program then ran: one reopening per acknowledgement
                    said, warned = " Allowed through by the person at the keyboard.", "allowed through at the keyboard"
                yield ("defender-rule", "high" if notified in ("no", "unknown") else "medium",
                       rule + "|" + (image or "").casefold(), rule + (f" ({image})" if image else ""),
                       f"Defender event {code} for rule {rule}.{said}",
                       {"windows_notified": notified} if notified else None, None, None, None, False, warned,
                       code == "1129")
        if source == "security" and code == "4719":
            yield "audit-policy", "high", "Windows audit policy", "Windows audit policy", "Security event 4719.", None
        if source == "security" and code in {"4946", "4947", "4948", "4949", "4950", "4954"}:
            rule = text_field(f.get("rule_id"), 64) or code
            yield "firewall-change", "high", rule, f"Firewall rule {rule}", f"Security event {code}.", None
        if source in ("codeintegrity", "applocker") and code in {"3077", "8029", "8036", "8040", "3004"}:
            item = text_field(f.get("path"), 300) or text_field(f.get("image"), 300) or code
            where = self.here(ev, locate(item))
            yield ("app-block", "high" if code == "3004" else "medium", where[1] if where else item, item,
                   f"{source} event {code} for {item}.", None, None, None,
                   [self.folder(self.resolve(host, where[0]), where[1])] if where else None)
        if source == "codeintegrity" and code == "3099" and self.policies is not None:
            policy = policy_id(f.get("policy_id"))
            if policy is None:  # missing, or dropped by the event mapping because it did not parse
                yield ("app-policy", "high", "unreadable policy ID", "Policy with an unreadable ID",
                       "App Control reported a policy change without a readable policy ID: an unknown policy.", None)
            elif policy not in self.policies:
                yield ("app-policy", "high", policy, f"Policy {policy}",
                       f"App Control loaded policy {policy}, which is not in the signed list.", None)
        if ev.get("class") == "health":
            component = text_field(f.get("source"), 64) or clean(source, 64)
            state = f.get("state")
            if action in CLEARED:
                yield ("log-cleared", "critical", component, component,
                       f"{clean(action, 40)} for {component}.", None)
            elif source == "service":
                if action == "service_started":
                    self.service_up.append(t)
                elif action == "service_stopped":
                    self.service_down.append(t)
            elif source == "sysmon" and action == "collector_state_changed":
                if state == "healthy":
                    self.sysmon_up.append((host, t, ev.get("boot")))
                else:  # judged when evaluate() settles it: see settle()
                    if len(self.stops) >= RECENT_STARTS:
                        self.stopped(self.stops.popitem(last=False)[1], "the table of stops awaiting an explanation "
                                                                        "was full")
                    self.stops[ev["key"]] = ({"key": ev["key"], "host": host, "source": source,
                                              "basis": ev.get("basis")}, seq, t, ev.get("boot"))
            elif action == "input_rejected" and (source in UNAUTHENTICATED or f.get("channel") == "Application"):
                # Any user can write the Application log: one rejected record proves nothing about the collector.
                name = clean(source, 40)
                times = self.rejections.get(name) or deque(maxlen=REJECT_BURST)
                times.append(t)
                self.put(self.rejections, name, times, SOURCES)
                g = self.group_of("collector-gap", host, "rejected|" + name)
                burst = len(times) == REJECT_BURST and max(times) - min(times) <= 3600
                sustained = g is not None and g.count + 1 >= REJECT_SUSTAINED
                yield ("collector-gap", "high" if burst or sustained else "medium", "rejected|" + name,
                       f"Rejected {name} records (a log any user can write)",
                       f"A {name} record could not be decoded ({text_field(f.get('reason'), 100) or 'no reason'}). "
                       f"Any user can write this log, so one rejected record is medium; {REJECT_BURST} within an hour "
                       f"or {REJECT_SUSTAINED} in one alert are high.", None)
            elif state != "healthy":
                # Service records name a component's failure; the condition rule reads its current state instead.
                yield ("collector-gap", "high", component, component,
                       f"Gap entry {clean(action, 40)} from {clean(source, 40)}: {component} is "
                       f"{clean(state, 20) if isinstance(state, str) else 'not healthy'}.", None)
        if source == "posture":
            key, actual, again = f.get("setting"), f.get("observed"), None
            if key == "defender_cloud_block_level":
                self.cloud_level = actual if type(actual) is int else None
            if key in ("defender_tamper", "defender_realtime"):
                # Whether the state went off again after on: the condition the critical alert describes ended and began.
                known = isinstance(actual, bool)
                before, self.off_last["posture:" + key] = self.off_last.get("posture:" + key), actual if known else None
                again = ("off again after being on since the acknowledgement"
                         if actual is False and before is True else None)
            if key == "defender_tamper":
                previous, self.tamper_newest = self.tamper_last, type(actual) is bool
                if type(actual) is bool:
                    self.tamper_last = actual
            if key == "defender_tamper" and self.tamper_accepted:
                # Off by the owner's choice: quiet while it stays off. The first reading with a value is the baseline; a
                # reading without one changes nothing; a change to off from the last reading that said on is not the
                # recorded state.
                if actual is False and previous is True:
                    yield ("defender-setting", "high", "tamper|off", "Defender Tamper Protection turned off",
                           "Posture check: defender_tamper changed from on to off. The signed configuration accepts "
                           "Tamper Protection off only while it stays off.", None)
            elif ((key == "defender_mode" and isinstance(actual, str) and actual != "Normal")
                    or key in ("defender_tamper", "defender_realtime") and actual is False):
                yield ("defender-off", "critical", key, key,
                       f"Posture check: {key} is {clean(actual, 40)}.", None, None, None, None, False, again)
            threshold = STALE.get(key) if isinstance(key, str) else None
            if threshold in self.options and type(actual) is int and actual > self.options[threshold]:
                yield ("protection-stale", "medium", key, key,
                       f"Posture check: {key} is {actual}, above the signed threshold {self.options[threshold]}.", None)

    def notified(self, rule_id):
        """Whether Windows shows its own notice for a block by this ASR rule (SILENT_ASR): "no", "yes", or "unknown"
        when the event names no rule or the cloud block level the rule's notice depends on was not read; None for a
        rule that is not in SILENT_ASR."""
        if not isinstance(rule_id, str):
            return "unknown"
        if rule_id.casefold() not in SILENT_ASR:
            return None
        level = SILENT_ASR[rule_id.casefold()]
        if level is None:
            return "no"
        if self.cloud_level is None:
            return "unknown"
        return "yes" if self.cloud_level >= level else "no"

    def subject_for(self, rule, host, subject, *old, setting=None):
        """(rule, subject) for a new finding: `subject` under `rule`; else the first open alert of an older subject
        `old` (opened before the subject digest existed, or by a subject-less journal); else, with `setting`, an open
        defender-setting alert under the bare setting digest (an exclusion dcc478f called a setting). So the record folds
        into the open alert instead of standing beside it, and an upgrade raises nothing again. Not while defender-setting
        is a disabled rule: its group, rebuilt from the journal, still stands, but fold drops the record, and the
        exclusion must raise under its own rule instead."""
        if self.group_of(rule, host, subject) is not None:
            return rule, subject
        for candidate in old:
            if self.live_group(sha(canonical([rule, host, candidate]))) is not None:
                return rule, candidate
        if (setting is not None and "defender-setting" not in self.disabled
                and self.live_group(sha(canonical(["defender-setting", host, setting]))) is not None):
            return "defender-setting", setting
        return rule, subject

    def setting_change(self, code, f, host):
        """The finding of a Defender configuration change (5007, 5004). Never less severe than before the 5007 classes.
        Grouped by class and the adapter's subject_digest (the folder for an exclusion or temporary path, the value
        name otherwise; windows_xml.subject_text), which is not path text. Without one, by class and the digest of the
        setting text; without a class too (journaled before the classes existed, a 5004, a class this code does not
        know), by that digest alone, and an open alert under an older subject is joined (subject_for). That fallback
        also covers a journal written by the first adapter commit alone (4e732be): its 5007s carry no digest, so an
        alert they opened is joined rather than raised beside."""
        cls = f.get("setting_class") if f.get("setting_class") in ENUMS["setting_class"] else None
        # Behaviour change in this release: a class-only exclusion (a Policy Manager exclusion list, whose text has no
        # "\exclusions\") moves from defender-setting to defender-exclusion. An owner who disabled defender-exclusion in
        # [alerts] disabled_rules no longer sees those changes at all.
        exclusion = f.get("exclusion") == "yes" or cls == "exclusion"
        rule = "defender-exclusion" if exclusion else "defender-setting"
        # Registry values can include private paths: grouped and shown by their digest.
        setting = sha(canonical(f.get("setting")))[:16]
        change = f.get("change") if f.get("change") in ENUMS["change"] else None
        digest = f.get("subject_digest") if isinstance(f.get("subject_digest"), str) and \
            re.fullmatch("[0-9a-f]{16}", f["subject_digest"]) else None
        if cls is not None:
            subject = cls + "|" + (digest or setting)
            rule, subject = self.subject_for(rule, host, subject, cls + "|" + setting, setting,
                                             setting=setting if exclusion else None)
        else:
            subject = setting
        action = f.get("new_action") if type(f.get("new_action")) is int else None
        if exclusion:
            severity, what = "high", (f" ({cls}, kind {text_field(f.get('exclusion_kind'), 16) or 'not named'}, shape "
                                      f"{text_field(f.get('exclusion_shape'), 16) or 'not named'}"
                                      + ("; an entry under Defender's undocumented TemporaryPaths key, treated as an "
                                         "exclusion until checklist row 11.20 settles what it is"
                                         if f.get("exclusion_kind") == "temporary_path" else "") + ")"
                                      if cls else "")
        elif cls == "asr_rule":
            off = action in RULE_OFF or change in ("removed", "default")
            severity = "high" if off else "medium"
            what = (f" (asr_rule {text_field(f.get('rule_id'), 64) or 'not named'}, "
                    + ("removed" if change == "removed" else "back to its default"
                       if change == "default" else f"action {action}" if action is not None else "action not read")
                    + (", the rule is off)" if off else ")"))
        elif cls in SWITCHES:
            switched = f.get("switched_off") if f.get("switched_off") in ("yes", "no") else "unknown"
            severity, what = "high" if switched == "yes" else "medium", f" ({cls}, switched off: {switched})"
        elif cls in MODE_RANK:
            severity, what = self.mode_change(cls, f, change)
        elif cls == "cloud_level":
            severity, what = self.cloud_change(f, change)
        elif cls == "tamper":
            # The numbers of Features\TamperProtection are not documented: posture defender_tamper decides on or off.
            severity, what = "medium", (" (tamper; whether it is on or off is decided by the posture check, not by "
                                        "these numbers)")
        else:
            severity, what = "medium", f" ({cls})" if cls else ""
        noun = "exclusion" if exclusion else "setting"
        return (rule, severity, subject,
                f"Defender {noun} {subject}",
                f"Defender reported a {noun} change{what} (event {clean(code, 16)}, value digest {setting}).", None)

    @staticmethod
    def mode_change(cls, f, change):
        """(severity, text) of a network protection, PUA or controlled folder access 5007: high when the mode rank falls,
        when the new mode is off, when the value is removed, or when a set or default has no readable number (a
        malformed reading is never fine); medium otherwise, and for a row that carries no numbers by design."""
        old, new = f.get("old_number"), f.get("new_number")
        numbers = type(old) is int or type(new) is int or \
            {"old_number", "new_number"} & abnormal(f)  # a flagged number: the row has numbers, one was unreadable
        if not numbers:  # a value under the key that carries no mode: removing it changed no mode
            return "medium", f" ({cls}, " + ("removed, a value that carries no mode number)"
                             if change == "removed" else "a value that carries no mode number)")
        if change == "removed":
            return "high", f" ({cls}, removed)"
        if type(old) is int and type(new) is int:
            if MODE_RANK[cls].get(new, -1) < MODE_RANK[cls].get(old, -1):
                return "high", f" ({cls}, {old} to {new}: a weaker mode)"
            return "medium", f" ({cls}, {old} to {new})"
        if type(new) is int and new == 0:
            return "high", f" ({cls}, off)"
        if type(new) is not int and change in ("set", "default"):
            return "high", f" ({cls}, the new mode could not be read)"
        return "medium", f" ({cls}, new mode " + ("not read" if type(new) is not int else str(new)) + ")"

    @staticmethod
    def cloud_change(f, change):
        """(severity, text) of a cloud block level 5007: high when the level falls, when it goes to 0 with no old level,
        when the value is removed, or when a set or default has no readable number; medium otherwise or without a
        number."""
        old, new = f.get("old_number"), f.get("new_number")
        if change == "removed":
            return "high", " (cloud_level, removed)"
        if type(old) is int and type(new) is int:
            if new < old:
                return "high", f" (cloud_level, {old} to {new}: weaker)"
            return "medium", f" (cloud_level, {old} to {new})"
        if type(new) is int:
            return ("high", " (cloud_level, off)") if new == 0 else ("medium", f" (cloud_level, {new})")
        if change in ("set", "default") or "new_number" in abnormal(f):
            return "high", " (cloud_level, the new level could not be read)"
        return "medium", " (cloud_level, new level not read)"

    @staticmethod
    def signature(f):
        """App Control's signature details of one activity, as one state. Publisher and issuer are claims."""
        count = f["signature_count"]
        if count == 0:
            return "App Control: unsigned"
        error = f.get("verification_error")
        verified = "verified" if error == "0" else f"verification error {error}" if error else "verification not reported"
        return clean(f"App Control: {count} signature(s), {verified}, publisher claim "
                     f"{text_field(f.get('publisher'), 80) or 'none'}, issuer claim "
                     f"{text_field(f.get('issuer'), 80) or 'none'}, not allowed by the audit policy", 300)

    @staticmethod
    def certificates(f):
        """(publisher, issuer) certificate TBS hashes of a 3089 event, each None when absent or not a hash."""
        return tuple(f[k].casefold() if isinstance(f.get(k), str) and TBS.fullmatch(f[k].casefold()) else None
                     for k in ("publisher_tbs", "issuer_tbs"))

    # -- journal records of alerts -----------------------------------------------------------------------------------

    def recorded(self, ev):
        f, action = ev["fields"], ev["action"]
        if action == "rule_status":
            if f.get("rule") in RULES and f.get("status") in STATUSES and isinstance(f.get("note"), str):
                self.statuses[f["rule"]] = (f["status"], f["note"], ev["key"])
            return
        if action == "member":  # written: no longer pending
            self.joined.pop(ev["key"], None)
            self.joined_from.pop(ev["key"], None)
            # A threat file recorded before (its source record may have expired): known, its state not retained.
            known = self.threat_files.get(f.get("alert")) if f.get("rule") == "malware" else None
            sid = f.get("subject_id")
            if (known is not None and isinstance(sid, str) and KEY.fullmatch(sid) and memory_key(sid) not in known
                    and len(known) < KNOWN_FILES and "|more|" not in str(f.get("subject"))):
                known[memory_key(sid)] = "seen"
            return
        alert = f.get("alert")
        if not isinstance(alert, str) or alert in self.closed:
            return
        if action in ("raised", "updated", "repeated"):
            if (f.get("rule") not in RULES or f.get("severity") not in RANK or type(f.get("count")) is not int
                    or moment(f.get("first")) is None or moment(f.get("last")) is None):
                self.unreadable += 1  # a revision 1 record, or not an alert this evaluator wrote
                return
            g, sid = self.groups.get(alert), f.get("subject_id")
            carried = None
            if g is None and isinstance(sid, str):
                other = self.groups.get(self.index.get(sid))
                if other is not None and other.recorded is None:  # derived first from earlier evidence: adopt the key
                    del self.groups[other.key]
                    self.dirty.discard(other.key)
                    if other.key in self.threat_files:
                        self.threat_files[alert] = self.threat_files.pop(other.key)
                    self.rekey_members(other.key, alert)
                    other.key, g = alert, other
                    self.groups[alert] = g
                    # The keys differ only when the evidence that opened it has expired. The record holds what its pass
                    # folded, which is more than the evidence retained here: it is adopted. A source committed after
                    # that pass read the journal but before it wrote the record is folded here and missing from the
                    # record: its failure and severity are carried over (carry), never erased.
                    carried = (g.severity, dict(self.threat_files.get(alert, {})), threat_of(g.flags.get("threat")))
                    g.sourced = False
            first, last = int(moment(f["first"]).timestamp()), int(moment(f["last"]).timestamp())
            flags = flags_of(f)
            if g is None:
                g = self.groups[alert] = Group(alert, f["rule"], f.get("host"), str(f.get("subject", "")),
                                               sid if isinstance(sid, str) else alert, f["severity"], first,
                                               f.get("condition") is True)
                self.live[g.rule] += 1
                g.count, g.last = f["count"], last
                self.adopt(g, f, flags)
            else:
                g.count, g.first, g.last = max(g.count, f["count"]), min(g.first, first), max(g.last, last)
                if not g.sourced:  # built from records only (its source records are gone): the newest record holds
                    g.severity = f["severity"]
                    self.adopt(g, f, flags)
                if carried is not None:
                    self.carry(g, *carried)
            if isinstance(sid, str):
                self.index[sid] = alert
            if "limit" in flags:
                self.overflowed = max(self.overflowed, flags["limit"]["overflowed"])
                self.evicted = max(self.evicted, flags["limit"]["evicted"])
            at = moment(ev.get("occurred"))
            g.recorded = (f["severity"], f["count"], len(f.get("evidence", [])), int(at.timestamp()) if at else 0,
                          ev["key"], flags)
            self.dirty.add(alert)
        elif action == "acknowledged" and alert in self.groups:
            g = self.groups[alert]
            g.acked = g.recorded[5].get("novelty", 0) if g.recorded else 0  # what the owner could have seen
            g.acked_severity = g.recorded[0] if g.recorded else g.severity
            g.warned = False  # an allowed-through warning before this point is covered by the acknowledgement
            if RANK[g.severity] < RANK[g.acked_severity]:
                # Folded before this record but not recorded yet: the owner acknowledged the lower severity only.
                at = moment(ev.get("occurred"))
                g.flags = {**g.flags, "novelty": g.flags.get("novelty", 0) + 1,
                           "novel": clean(f"{g.severity}, more severe than the {g.acked_severity} acknowledged"
                                          + (f", at {stamp(at)}" if at else ""), 300)}
                self.dirty.add(alert)
        elif action == "closed":
            self.drop_group(alert)
            self.put(self.closed, alert, True, CLOSED_KEYS)

    def carry(self, g, severity, known_before, threat_before):
        """After adopting a record's state: a failure, and a severity, that the group had already folded stay."""
        if RANK[severity] < RANK[g.severity]:
            g.severity = severity
        threat = threat_of(g.flags.get("threat"))
        if threat is None or threat_before is None:
            return
        known = self.threat_files.setdefault(g.key, {})
        for k, state in known_before.items():
            if state.startswith("failed") and not known.get(k, "").startswith("failed"):
                if k in known or len(known) < KNOWN_FILES:
                    known[k] = state
        entries = {e["id"]: e for e in threat["files"]}
        for e in threat_before["files"]:
            if e["action"] == "failed" and entries.get(e["id"], {}).get("action") != "failed":
                entries[e["id"]] = e
        threat.update(files=shown_files(entries.values()), tracked=max(threat["tracked"], len(known)),
                      failed=max(threat["failed"], sum(s.startswith("failed") for s in known.values())),
                      bare=threat["bare"] or threat_before["bare"],
                      untracked_failed=threat["untracked_failed"] or threat_before["untracked_failed"])
        threat = threat_of(threat)
        if threat != g.flags.get("threat"):
            g.flags = {**g.flags, "threat": threat}

    def adopt(self, g, f, flags):
        """An alert record's state for a group that has folded no source record: its evidence and flags (program facts,
        the threat table) replace the group's, and the files its threat table shows are known with their state. Files
        known only from member records keep "seen"."""
        g.evidence = [e for e in f.get("evidence", []) if isinstance(e, dict)][:EVIDENCE]
        g.flags = dict(flags)
        if "threat" in flags:
            known = self.threat_files.setdefault(g.key, {})
            for e in flags["threat"]["files"]:
                if memory_key(e["id"]) in known or len(known) < KNOWN_FILES:
                    known[memory_key(e["id"])] = file_state(e)

    # -- conditions -------------------------------------------------------------------------------------------------

    def condition(self, rule, subject, display, severity, first, text, flags=None):
        """Open (or keep open) a condition alert; returns it. Its key is the interval it starts at."""
        sid = sha(canonical([rule, None, subject]))
        g = self.live_group(sid)
        if g is None:
            if rule in self.disabled:
                return None
            key = sha(canonical(["alert", REVISION, rule, None, subject, stamp(first)]))
            if key in self.closed:
                return None  # the owner closed this interval's alert while the condition lasted
            g = self.open_group(key, rule, None, display, sid, severity, first, condition=True)
            g.count = 1
        if RANK[severity] < RANK[g.severity]:
            g.severity = severity
        if len(g.evidence) < EVIDENCE and all(e["text"] != clean(text, 400) for e in g.evidence):
            g.evidence.append({"seq": None, "source": "service status" if rule == "collector-gap" else "custody receipts",
                               "basis": "observed", "text": clean(text, 400)})
        if flags:
            g.flags = {**g.flags, **flags}
        self.dirty.add(g.key)
        return g

    def clear(self, rule, keep, note):
        for g in [g for g in self.groups.values() if g.condition and g.rule == rule and not g.closed]:
            if keep is None or not keep(g):
                self.close_group(g, note)

    def conditions(self, t, components, delivery, receipt, receipt_error):
        if components is not None:
            for name, c in sorted(components.items()):
                if name == "alerts" or not isinstance(c, dict) or not isinstance(name, str):
                    continue  # the evaluator is running now; its own failures are component_failed gap entries
                failure = c.get("last_failure") if isinstance(c.get("last_failure"), dict) else {}
                failed_at = moment(failure.get("at"))
                state = c.get("state") if isinstance(c.get("state"), str) else "unknown"
                bad = state not in HEALTHY or (failed_at is not None and t - failed_at.timestamp() < GAP_AFTER)
                sid = sha(canonical(["collector-gap", None, "status:" + name]))
                if bad:
                    since = self.failing.setdefault(name, t)
                    if t - since > GAP_AFTER or sid in self.index:
                        reason = text_field(c.get("reason"), 200) or text_field(failure.get("reason"), 200)
                        self.condition("collector-gap", "status:" + name, f"{clean(name, 64)} (service status)",
                                       "high", since,
                                       f"{clean(name, 64)} has been {clean(state, 20)} or failing in the service "
                                       f"status since {stamp(since)}" + (f": {reason}" if reason else "."))
                else:
                    self.failing.pop(name, None)
                    if sid in self.index:
                        self.clear("collector-gap", lambda g, sid=sid: g.sid != sid,
                                   f"Condition cleared: {clean(name, 64)} reported {clean(state, 20)} at {stamp(t)}.")
        if not delivery:
            return
        if receipt_error:
            self.condition("receipt-chain", "receipt-chain", "Signed receipt chain", "high",
                           self.failing.setdefault("\x00receipts", t),
                           "The signed receipt chain could not be read or verified: " + clean(receipt_error, 300))
            return
        self.failing.pop("\x00receipts", None)
        self.clear("receipt-chain", None, f"Condition cleared: the signed receipt chain verified at {stamp(t)}.")
        signed = moment(receipt.get("time")) if receipt else None
        if signed is None:
            return
        subject = "receipt:" + stamp(signed)
        self.clear("checkpoint-overdue", lambda g: g.sid == sha(canonical(["checkpoint-overdue", None, subject])),
                   f"Condition cleared: a newer signed receipt from {stamp(signed)}.")
        age = t - signed.timestamp()
        if age > 3600:
            high = age > DAY
            self.condition("checkpoint-overdue", subject, "Signed receipt " + stamp(signed), "high" if high else "medium",
                           int(signed.timestamp()) + 3600,
                           f"The newest signed receipt is from {stamp(signed)}: older than "
                           + ("24 hours." if high else "one hour."))

    # -- Sysmon stops ------------------------------------------------------------------------------------------------
    # A Sysmon "Stopped" state record is expected when the journal explains it, in event time: a later Sysmon start
    # that names another boot, or a wardbook service stop within SHUTDOWN_NEAR seconds of it, followed by a wardbook
    # service start and a Sysmon start after it (a shutdown and the next boot, or a wardbook service restart). The
    # journal holds no Windows shutdown or boot event: those are what it records. A Sysmon start within RESTART_WITHIN
    # seconds otherwise (a restart or update, or someone stopping it briefly) is a grouped collector-restarted alert,
    # info, medium when Sysmon restarted more than once within a day; it is judged SHUTDOWN_NEAR seconds after the stop,
    # so that a wardbook service stop recorded later can still explain it. Any other stop alerts high STOP_GRACE
    # seconds after it, or after the wardbook service came back.

    def explain(self, host, t, boot):
        """(why the stop is expected, or "restarted", or None; when to judge it (None: keep waiting); the Sysmon start
        within RESTART_WITHIN seconds or None)."""
        ups = [(u, b) for h, u, b in self.sysmon_up if h == host and u >= t]
        if boot is not None and any(b is not None and b != boot for _, b in ups):
            return "new boot", None, None
        if any(abs(s - t) <= SHUTDOWN_NEAR for s in self.service_down):
            back = [b for b in self.service_up if b > t]
            if back and ups:
                return "shutdown", None, None
            return None, (min(back) + STOP_GRACE if back else None), None
        up = min((u for u, _ in ups if u - t <= RESTART_WITHIN), default=None)
        if up is not None:
            return "restarted", t + SHUTDOWN_NEAR, up
        return None, t + STOP_GRACE, None

    def settle(self, now):
        for key, entry in list(self.stops.items()):
            why, deadline, up = self.explain(entry[0]["host"], entry[2], entry[3])
            if why == "restarted":
                if now >= deadline:
                    del self.stops[key]
                    self.restarted(entry, up)
            elif why:
                del self.stops[key]
            elif deadline is not None and now >= deadline:
                del self.stops[key]
                self.stopped(entry, None)

    def restarted(self, entry, up):
        ev, seq, t, _ = entry
        self.restarts.append((ev["host"], t))
        recent = sum(1 for h, s in self.restarts if h == ev["host"] and abs(t - s) <= DAY)
        self.fold(ev, seq, t, "collector-gap", "medium" if recent > 1 else "info", "restart|sysmon",
                  "Sysmon collector restarted",
                  f"Sysmon stopped at {stamp(t)} and started again at {stamp(up)}, {up - t} s later: nothing was "
                  f"recorded by Sysmon in between." + (f" Restarts within a day: {recent}." if recent > 1 else ""))

    def stopped(self, entry, why):
        ev, seq, t, _ = entry
        self.fold(ev, seq, t, "collector-gap", "high", "sysmon", "sysmon",
                  f"Sysmon reported its service stopped at {stamp(t)}. "
                  + (f"Alerted unjudged: {why}." if why else
                     f"No Sysmon start within {RESTART_WITHIN} s, no start in a new boot, and no wardbook service stop "
                     f"within {SHUTDOWN_NEAR} s followed by its restart explains it."))

    # -- a pass ------------------------------------------------------------------------------------------------------

    def evaluate(self, now, *, components=None, delivery=False, receipt=None, receipt_error=None):
        """The journal additions for this pass: alert changes, then rule statuses that changed."""
        t = int(datetime.fromisoformat(timestamp(now)).timestamp())
        self.context = {"components": components, "delivery": delivery, "receipt": receipt,
                        "receipt_error": receipt_error}
        self.settle(t)
        self.conditions(t, components, delivery, receipt, receipt_error)
        if self.tamper_accepted and self.tamper_newest and self.tamper_last is False:
            # A critical defender-off for Tamper Protection (from before the key was signed) ends with its condition,
            # once the newest reading says off. A reading that says on leaves it open, as without the key: it is not
            # closed by a recovery either, only by the owner.
            g = self.live_group(sha(canonical(["defender-off", None, "defender_tamper"])))
            if g is not None:
                self.close_group(g, f"Condition ended at {stamp(t)}: the signed configuration accepts Tamper "
                                    f"Protection off ([defender] tamper_off_accepted) while it stays off. A change from "
                                    f"on to off raises a high defender-setting alert.")
        out = []
        for key in sorted(self.dirty):
            g = self.groups.get(key)
            entry, pending = self.change(g, t) if g is not None else (None, False)
            if entry is not None:
                out.append(entry)
            elif not pending:
                self.dirty.discard(key)
        out += self.joined.values()  # pending until each is read back from the journal
        kinds ={(g.rule, g.flags.get("kind")) for g in self.groups.values() if not g.closed}
        for rule in RULES:
            status, note = self.coverage(rule, kinds)
            previous = self.statuses.get(rule)
            if previous is None or previous[:2] != (status, note):
                out.append(event("rule_status", stamp(t), [rule, status, note, previous[2] if previous else None],
                                 {"rule": rule, "status": status, "note": note}))
        return out

    def change(self, g, t):
        """(journal record or None, still pending) for one alert whose derived state may differ from its record."""
        if g.closed:
            if g.recorded is None and g.by == "limit":  # closed to make room before it was written: raise it first
                return event("raised", stamp(g.first), [g.key], g.fields()), True
            if g.recorded is None:
                self.drop_group(g.key)
                return None, False
            return event("closed", stamp(t), [g.key, "closed", g.recorded[4]],
                         {"alert": g.key, "note": g.note, "by": g.by}), True
        if g.recorded is None:
            return event("raised", stamp(g.first), [g.key], g.fields()), True
        severity, count, evidence, at, last, flags = g.recorded
        if (g.severity, len(g.evidence), g.flags) != (severity, evidence, flags):
            return event("updated", stamp(t), [g.key, last, g.count, g.severity, g.flags.get("novelty", 0)],
                         g.fields()), True
        if g.count > count:
            if t - at >= REPEAT_EVERY:
                return event("repeated", stamp(t), [g.key, last, g.count], g.fields()), True
            return None, True
        return None, False

    def coverage(self, rule, kinds=frozenset()):
        c = self.context
        components = c["components"]
        unavailable = {name for name, healthy in self.health.items() if not healthy}
        if components is not None:
            for name, state in components.items():
                if isinstance(state, dict):
                    (unavailable.discard if state.get("state") in HEALTHY else unavailable.add)(name)
        available = (self.observed | {n for n, h in self.health.items() if h}) - unavailable
        if rule in self.disabled:
            return "unevaluable", "Disabled by signed configuration."
        if rule == "alert-limit":
            return "evaluated", (f"Each rule holds at most {BUDGET} open alerts and all rules {OPEN}. After {FLOOD_AT} "
                                 f"new subjects of one folder or one SHA256 within an hour, the rest are counted in "
                                 f"one flood alert per shape. At the limit only flood, info or acknowledged alerts are "
                                 f"closed to make room; else the new alert is counted here. wardbook alert-members "
                                 f"lists what an alert counts."
                                 + (" The limit has been reached: see this rule's alert."
                                    if self.overflowed or self.evicted else ""))
        if rule == "service-overdue":
            return "unevaluable", "Evaluated by the user-session notifier from snapshot age."
        if rule == "collector-gap":
            judged = (f" A Sysmon stop alerts unless a start in a new boot or a wardbook service stop within "
                      f"{SHUTDOWN_NEAR} s followed by its restart explains it; a Sysmon start within {RESTART_WITHIN} s "
                      f"makes it a low collector-restarted alert, medium when repeated within a day. One rejected "
                      f"record from a log any user can write is medium.")
            if components is None:
                return "reduced", ("Gap entries only: the service's current component states were not available."
                                   + judged)
            note = "Gap entries and the service's current component states." + judged
            return "evaluated", note + (" Some records could not be evaluated." if self.unreadable else "")
        if rule in ("checkpoint-overdue", "receipt-chain"):
            if not c["delivery"]:
                return "unevaluable", "Checkpoint delivery is not configured."
            if rule == "receipt-chain":
                return "evaluated", "Read and verified the signed receipt chain in the exchange."
            if c["receipt_error"]:
                return "unevaluable", "The signed receipt chain could not be read; see the receipt-chain alert."
            if not c["receipt"]:
                return "unevaluable", "No signed receipt exists yet."
            return "evaluated", "Compared the independently signed receipt time with the evaluation time."
        if rule == "app-policy" and self.policies is None:
            return "unevaluable", "A signed list of expected policy IDs is required."
        if rule == "protection-stale":
            if not any(k in self.options for k in STALE.values()):
                return "unevaluable", "Choose an age threshold in the signed configuration."
            if not self.age_facts:
                return "unevaluable", "No protection age measurement is available."
        if not available.intersection(RULES[rule][1]):
            return "unevaluable", "No applicable evidence in the retained journal."
        note = "Evaluated available records. Continuous coverage is unconfirmed."
        # What was not read comes first, so no cut of the note (alerts.Board, the panel) can lose it.
        if rule in ("unknown-program", "first-outbound") and self.drives_problem:
            note += (f" This PC's drive letters could not be read ({clean(self.drives_problem, 120)}): device paths "
                     "are mapped by matching process records only.")
        if rule in ("unknown-program", "first-outbound") and self.letters_not_read:
            note += (f" Drive letters {', '.join(self.letters_not_read)} could not be read: their device paths stay "
                     "unresolved.")
        if (rule, "overflow") in kinds or self.live[rule] >= BUDGET:
            note += f" Budget full ({BUDGET} open alerts): new subjects are counted in this rule's overflow alert."
        if (rule, "flood") in kinds:
            note += " Flood collapse active: new subjects of one shape are counted in one flood alert."
        if rule == "unknown-program":
            if len(self.hashes) >= 20 and sum(self.hashes) * 2 < len(self.hashes):
                note += (" Sysmon records no SHA256 for most process starts: they alert on path, and a changed "
                         "program at a known path is not noticed. Add SHA256 to the Sysmon hash algorithms.")
            if self.seen_full:
                note += f" The first-seen index is full ({PROGRAMS} programs): programs not in it alert as new."
            if self.unnamed:
                note += " Some program events had no usable path and could not be evaluated."
            note += " Removable media is not recorded by any collector, so its higher severity is not evaluated."
        if rule == "first-outbound" and self.outbound_full:
            note += f" The outbound index is full ({PROGRAMS} programs): programs not in it alert as new."
        return "reduced", note


def evaluate(rows, now, config, receipt_time=None, *, components=None, receipt_error=None, devices=None,
             devices_problem=None):
    """Journal additions from ordered verified rows, in one pass (tests and replays). devices: see Evaluator."""
    ev = Evaluator(config, devices, devices_problem)
    for row in rows:
        ev.add(row)
    delivery = receipt_time is not None or receipt_error is not None
    return ev.evaluate(now, components=components, delivery=delivery, receipt_error=receipt_error,
                       receipt={"time": receipt_time} if receipt_time else None)


# -- the panel's alerts block ------------------------------------------------------------------------------------------

# Board item keys the panel block leaves out; windows_notified is kept for the notifier feed (wardbook.notices).
INTERNAL = {"rank", "last_t", "acked", "novelty", "novel", "kind", "flood", "limit", "windows_notified"}


class Board:
    """The alert records folded in journal order, for the snapshot's alerts block. Memory: at most OPEN open alerts
    and the RESERVE of critical ones, plus one overflow alert per rule and the limit alert (the lowest-ranked, oldest are left out first and counted),
    the newest 64 closed and CLOSED_KEYS closed keys."""

    def __init__(self):
        self.open, self.closed, self.gone = {}, deque(maxlen=64), OrderedDict()
        self.statuses = {}
        self.evicted = self.unreadable = self.made_room = 0

    def add(self, record):
        ev = record.get("evidence") if isinstance(record, dict) else None
        if not isinstance(ev, dict) or ev.get("source") != SOURCE or ev.get("class") != "alerts":
            return
        f, action = ev.get("fields"), ev.get("action")
        if not isinstance(f, dict):
            self.unreadable += 1
            return
        if action == "rule_status":
            if f.get("rule") in RULES and f.get("status") in STATUSES and isinstance(f.get("note"), str):
                self.statuses[f["rule"]] = {"id": f["rule"], "status": f["status"], "note": clean(f["note"], NOTE_LIMIT)}
            return
        alert = f.get("alert")
        if not isinstance(alert, str) or not KEY.fullmatch(alert) or alert in self.gone:
            return
        if action in ("raised", "updated", "repeated"):
            item = self.item(alert, f)
            if item is None:
                self.unreadable += 1
                return
            item["acked"] = self.open.get(alert, {}).get("acked")
            self.open[alert] = item
            if len(self.open) > OPEN + RESERVE + len(RULES) + 1:
                worst = max(self.open, key=lambda k: (self.open[k]["rank"], -self.open[k]["last_t"], k))
                del self.open[worst]
                self.evicted += 1
        elif action == "acknowledged" and alert in self.open:
            self.open[alert]["acked"] = self.open[alert]["novelty"]
        elif action == "closed":
            if f.get("by") == "limit":
                self.made_room += 1
            item = self.open.pop(alert, None)
            Evaluator.put(self.gone, alert, True, CLOSED_KEYS)
            when = moment(ev.get("occurred"))
            if item is not None and when is not None:
                note = f.get("note") if isinstance(f.get("note"), str) else None
                self.closed.append({"id": item["id"], "rule": item["rule"], "title": item["title"],
                                    "closed": stamp(when), "outcome": None if note is None else clean(note, 400)})

    @staticmethod
    def item(alert, f):
        rule, severity = f.get("rule"), f.get("severity")
        first, last, count = moment(f.get("first")), moment(f.get("last")), f.get("count")
        if rule not in RULES or severity not in RANK or first is None or last is None or type(count) is not int:
            return None
        flags = flags_of(f)
        facts = flags.get("facts") or facts_of({})
        evidence = []
        hashes, more = facts["hashes"], facts["more"]
        for i in range(0, len(hashes), 4):
            part = hashes[i:i + 4]
            text = (f"Distinct SHA256 seen, newest first ({i + 1}-{i + len(part)} of {len(hashes) + more}): "
                    + ", ".join(part) + ".")
            if i + 4 >= len(hashes) and more:
                text += f" {more} more not retained here: wardbook alert-members lists all."
            evidence.append({"seq": None, "source": SOURCE, "basis": "inferred", "text": text})
        if facts["authenticode"]:
            evidence.append({"seq": None, "source": SOURCE, "basis": "inferred",
                             "text": "Distinct App Control Authenticode SHA256 seen, newest first: "
                                     + ", ".join(facts["authenticode"]) + "."})
        for e in f.get("evidence") if isinstance(f.get("evidence"), list) else []:
            if not isinstance(e, dict) or not isinstance(e.get("text"), str) or not isinstance(e.get("source"), str):
                continue
            seq = e.get("seq") if type(e.get("seq")) is int and 1 <= e["seq"] <= 2**53 - 1 else None
            evidence.append({"seq": seq, "source": clean(e["source"], 80),
                             "basis": e.get("basis") if e.get("basis") in BASES else "unknown",
                             "text": clean(e["text"], 400)})
        notes = []
        raw = [e for e in f.get("evidence") if isinstance(e, dict)] if isinstance(f.get("evidence"), list) else []
        pinned = sum(e.get("member") is True and e.get("first") is True for e in raw)
        shown = sum(e.get("member") is True for e in raw)
        if "flood" in flags:
            subjects = flags["flood"]["subjects"]
            notes.append(f"Flood: {subjects} new subjects sharing one {flags['flood']['kind']} are counted here; the "
                         f"evidence shows the first {pinned} and the newest {shown - pinned}, "
                         f"{max(0, subjects - shown)} not shown.")
        if flags.get("kind") == "overflow":
            notes.append("Overflow: new subjects beyond the rule's open-alert budget are counted here.")
        if "limit" in flags:
            notes.append(f"{flags['limit']['overflowed']} new subjects got no alert of their own (counted in an "
                         f"overflow alert or here) and {flags['limit']['evicted']} flood, info or acknowledged alerts "
                         f"were closed to make room.")
        if f.get("hash_status") == "unavailable":
            notes.append("SHA256 unavailable: judged by path.")
        if f.get("volume_status") == "unresolved":
            notes.append("Volume not resolved: matched on the path below the volume.")
        if isinstance(f.get("signature"), str):
            notes.append("Signature: " + clean(f["signature"], 160) + ".")
        if facts["volumes"]:
            notes.append("Volumes seen: " + ", ".join(clean(v, 40) for v in facts["volumes"]) + ".")
        if facts["outbound"]:
            notes.append("It has connected out.")
        if isinstance(f.get("after_unknown"), str):
            notes.append("The program was " + clean(f["after_unknown"], 60) + ".")
        subject = clean(f.get("subject") if isinstance(f.get("subject"), str) else "", 300)
        meaning = (f"{severity.capitalize()}. {subject}. Seen {count} time{'s' if count != 1 else ''}, first "
                   f"{stamp(first)}, last {stamp(last)}. " + " ".join(notes))
        advice = ["Review the source evidence, then record the outcome with wardbook alert-close."]
        if f.get("condition") is True:
            advice.append("The service closes this alert when the condition clears.")
        if flags.get("kind") in KINDS or more:
            advice.append(f"List every subject and SHA256 it counts, with first and last seen and parent, from the "
                          f"journal: {LISTED.format(alert[:32])}")
        threat = flags.get("threat") if rule == "malware" else None
        if threat is not None and (threat["files"] or threat["tracked"]):
            advice.append(f"List every file Defender named for this threat, from the journal: "
                          f"{LISTED.format(alert[:32])}")
        extra = {} if threat is None else {"defender": {
            "threat_name": threat["name"], "basis": threat["basis"], "severity_name": threat["severity"],
            "action": threat_shown(threat), "time": threat["at"],
            "files": [{"path": e["path"], "action": e["action"], "time": e["at"], "cut": e["cut"],
                       "escaped": e["escaped"], "after_archive_member": e["member"],
                       **({"after_failure": e["after"]} if e["after"] else {})} for e in threat["files"]],
            "files_not_shown": max(0, threat["tracked"] - len(threat["files"])), "failed_files": threat["failed"],
            "files_untracked": threat["untracked"], "failed_untracked": threat["untracked_failed"],
            "other_kinds": threat["other"]}}
        return {**extra, "rank": RANK[severity], "last_t": int(last.timestamp()), "id": alert[:32],
                "severity": PANEL_SEVERITY[severity], "title": RULES[rule][0], "rule": rule, "opened": stamp(first),
                "meaning": clean(meaning.strip(), 800), "evidence": evidence[:12], "advice": advice,
                "novelty": flags.get("novelty", 0), "novel": flags.get("novel"), "kind": flags.get("kind"),
                "flood": flags["flood"]["subjects"] if "flood" in flags else 0,
                "limit": (flags["limit"]["overflowed"], flags["limit"]["evicted"]) if "limit" in flags else None,
                "windows_notified": flags.get("windows_notified")}

    def reason(self, shown, hidden, expired):
        """At most 300 characters, most important first: totals, the limit and floods, then per-rule detail."""
        ranks = Counter(i["rank"] for i in self.open.values())
        if self.open:
            first = (f"{len(self.open)} open: " + ", ".join(f"{ranks[r]} {n}" for n, r in RANK.items() if ranks[r])
                     + f". {len(shown)} shown, {sum(hidden.values())} not shown.")
        else:
            first = "No open alerts."
        sentences = [first]
        limits = [i["limit"] for i in self.open.values() if i["limit"]]
        if limits or self.made_room:
            sentences.append(f"Alert limit reached: {max((o for o, _ in limits), default=0)} new subjects got no alert "
                             f"of their own, {max([e for _, e in limits] + [self.made_room])} alerts were closed "
                             f"to make room.")
        floods = [i["flood"] for i in self.open.values() if i["kind"] == "flood"]
        if floods:
            sentences.append(f"{len(floods)} flood alerts count {sum(floods)} similar new subjects.")
        if self.evicted:
            sentences.append(f"{self.evicted} older open alerts are only in the journal (wardbook query all).")
        if expired:
            sentences.append("Alerts recorded before the retained local history are only in the archive.")
        if self.unreadable:
            sentences.append(f"{self.unreadable} alert records could not be read.")
        reason = ""
        for s in sentences:
            if len(reason) + len(s) + 1 <= 300:
                reason = f"{reason} {s}" if reason else s
        names = sorted(hidden.items())
        for k in range(len(names), -1, -1):  # as many rules as fit, then an explicit count of the rest
            listed = ", ".join(f"{r} {n}" for r, n in names[:k])
            detail = (f" Not shown: {listed}." if k == len(names) else
                      f" Not shown: {listed} and {len(names) - k} more rules." if k else
                      f" Not shown: alerts of {len(names)} rules.")
            if names and len(reason) + len(detail) <= 300:
                return reason + detail
        return reason

    def block(self, now, expired=False):
        """The contract's alerts block. Open alerts: highest severity first; within a severity one per rule in turn
        (newest first), so one rule cannot push another rule's alerts out of the 32 shown."""
        now = datetime.fromisoformat(timestamp(now)) if isinstance(now, str) else now
        if not self.statuses:
            return {"status": "unknown", "reason": "No alert rule evaluation has completed in this journal yet."}
        tiers = {}
        for item in self.open.values():
            tiers.setdefault(item["rank"], {}).setdefault(item["rule"], []).append(item)
        shown = []
        for rank in sorted(tiers):
            queues = [sorted(items, key=lambda i: (i["last_t"], i["id"]), reverse=True)
                      for _, items in sorted(tiers[rank].items())]
            for i in range(max(map(len, queues))):
                shown += [q[i] for q in queues if i < len(q)]
        shown = shown[:SHOWN]
        totals = Counter(i["rule"] for i in self.open.values())
        hidden = totals - Counter(i["rule"] for i in shown)
        since = now - timedelta(days=7)
        recent = sorted((c for c in self.closed if stamp(since) <= c["closed"] <= stamp(now)),
                        key=lambda c: c["closed"], reverse=True)[:SHOWN_CLOSED]
        rules = []
        for rule in RULES:
            status = dict(self.statuses.get(rule) or {"id": rule, "status": "unevaluable",
                                                       "note": "No evaluation recorded."})
            if totals[rule]:
                # First, so the cut at the contract's limit can never take it.
                status["note"] = clean(f"Open alerts: {totals[rule]}. {status['note'] or ''}".strip(), NOTE_LIMIT)
            rules.append(status)
        visible = []
        for source in shown:
            item = {k: v for k, v in source.items() if k not in INTERNAL}
            if source["acked"] is not None and source["acked"] >= source["novelty"]:
                item["advice"] = ["Acknowledged. Close it after review with wardbook alert-close.",
                                  *(a for a in source["advice"] if a.startswith(("List every subject",
                                                                                  "List every file")))]
            elif source["acked"] is not None and source["novel"]:
                item["meaning"] = clean(f"Reopened: materially new since the acknowledgement: {source['novel']}. "
                                        + item["meaning"], 800)
            visible.append(item)
        return {"status": "collected", "reason": clean(self.reason(shown, hidden, expired), 300), "open": visible,
                "closed": recent, "rules": rules[:32]}


def panel_alerts(rows, now):
    """Pure snapshot alerts block from ordered, verified journal rows and an explicit UTC time."""
    board = Board()
    for row in rows:
        board.add(row)
    return board.block(now)


# -- configuration ---------------------------------------------------------------------------------------------------

PROTECTED = ({"downloads", "desktop"}, ("appdata", "local", "temp"))


def covers_user_folder(zone):
    """Whether a developer zone contains or lies inside a user's Downloads, Desktop or Temp, or a system Temp."""
    parts = [p.casefold() for p in PureWindowsPath(zone).parts[1:]]
    if any(p in HIGH_PLACES or p in PROTECTED[0] for p in parts):
        return True
    if parts[:1] == ["users"]:
        rest = parts[2:]
        return len(parts) <= 2 or list(PROTECTED[1][:len(rest)]) == rest[:3]
    return parts == ["windows"]


def validate_config(options, profile):
    from .job_config import plain_path
    if not isinstance(options, dict):
        raise Invalid("expected alerts table")
    if not options:
        return {}
    if (profile != "windows" or type(options.get("enabled")) is not bool or set(options) - {
            "enabled", "disabled_rules", "policy_ids", "developer_zone", "update_max_days", "intelligence_max_days",
            "notify_quiet_until", "notify_high_per_hour", "critical_repeat_minutes"}):
        raise Invalid("invalid Windows alerts configuration")
    result = dict(options)
    rules = options.get("disabled_rules", [])
    if not isinstance(rules, list) or any(not isinstance(r, str) or r not in RULES for r in rules):
        raise Invalid("unknown disabled alert rule")
    if "developer_zone" in options:
        zone = options["developer_zone"]
        if (not isinstance(zone, str) or not plain_path(zone, profile) or len(PureWindowsPath(zone).parts) < 2
                or any(SHORT.fullmatch(p) for p in PureWindowsPath(zone).parts[1:])):
            raise Invalid("invalid developer zone")
        if covers_user_folder(zone):
            raise Invalid("a developer zone must not cover a user's Downloads, Desktop or Temp folder")
    if "policy_ids" in options:
        ids = options["policy_ids"]
        if not isinstance(ids, list) or any(not isinstance(item, str) for item in ids):
            raise Invalid("expected list of policy IDs")
        try:
            result["policy_ids"] = [str(UUID(item)) for item in ids]
        except ValueError as exc:
            raise Invalid("invalid policy ID") from exc
    for key in ("intelligence_max_days", "update_max_days"):
        if key in options and (type(options[key]) is not int or not 1 <= options[key] <= 3650):
            raise Invalid("invalid protection age threshold")
    # The desktop notifier's budget (notices.py applies the defaults: quiet until install + 7 days, 5, 60).
    if "notify_quiet_until" in options:
        quiet = options["notify_quiet_until"]
        if type(quiet) is date:  # a TOML date
            quiet = quiet.isoformat()
        if not isinstance(quiet, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", quiet):
            raise Invalid("notify_quiet_until must be a UTC date (YYYY-MM-DD)")
        try:
            date.fromisoformat(quiet)
        except ValueError:
            raise Invalid("notify_quiet_until must be a UTC date (YYYY-MM-DD)") from None
        result["notify_quiet_until"] = quiet
    if "notify_high_per_hour" in options and (type(options["notify_high_per_hour"]) is not int
                                              or not 1 <= options["notify_high_per_hour"] <= 20):
        raise Invalid("notify_high_per_hour must be an integer from 1 to 20")
    if "critical_repeat_minutes" in options and (type(options["critical_repeat_minutes"]) is not int
                                                 or not 15 <= options["critical_repeat_minutes"] <= 1440):
        raise Invalid("critical_repeat_minutes must be an integer from 15 to 1440")
    return result


# -- running ---------------------------------------------------------------------------------------------------------

def alert_lock(root):
    directory = root / "alerts-state"
    journal.subfolder(directory, exist_ok=True)
    return journal.writer(directory, timeout=3, create=True)


def describe(exc):
    text = " ".join("".join(c if c.isprintable() else " " for c in str(exc)).split())
    return (f"{type(exc).__name__}: {text}" if text else type(exc).__name__)[:300]


class Runner:
    """An Evaluator and its verified journal position: one full read when made, then only new segments."""

    def __init__(self, root, cfg, *, clock=utc_now, devices=None):
        """devices: the drive-lookup reader (snapshot.drive_devices; the service and alerts-evaluate pass it), read
        once per full read. None: no lookup, device volumes are mapped by votes only (tests and replays)."""
        if not cfg.alerts.get("enabled"):
            raise Invalid("alerts are disabled")
        self.root, self.cfg, self.clock, self.devices = Path(root), cfg, clock, devices
        self.evaluator = self.state = None
        self.seed()

    def seed(self):
        # config.Config always has a defender table; a configuration object without one accepts nothing, so Tamper
        # Protection off stays critical.
        accepted = getattr(self.cfg, "defender", {}).get("tamper_off_accepted") is True
        lookup = (None, None)
        if self.devices is not None:
            from .appcontrol import read_devices
            lookup = read_devices(self.devices)
        evaluator = None

        def consumer(_):
            nonlocal evaluator
            evaluator = Evaluator({**self.cfg.alerts, "tamper_off_accepted": accepted}, *lookup)
            return evaluator.add
        st = journal.inspect(self.root, include_events=True, consumer=consumer)
        st.keys = {}
        self.evaluator, self.state = evaluator, st

    def advance(self):
        """Fold in the segments committed since the last call. A failed read drops the state: the next call
        reads the journal in full again."""
        if self.state is None:
            self.seed()
            return
        st = self.state
        try:
            if journal.identity(self.root) != st.identity:
                raise Invalid("the journal identity changed while the alert evaluator was running")
            while os.path.lexists(part := self.root / f"{st.segments + 1:012}.seg"):
                journal.consume_segment(st, part, include_events=True)
                records, st.events, st.keys = st.events, [], {}
                for record in records:
                    self.evaluator.add(record)
        except (OSError, Invalid):
            self.evaluator = self.state = None
            raise

    def receipts(self):
        """(newest signed receipt or None, why the chain could not be read or None)."""
        from .custody import receipt_chain
        if not self.cfg.delivery:
            return None, None
        try:
            receipt, _ = receipt_chain(Path(self.cfg.delivery["exchange"]) / "receipts",
                                       Path(self.cfg.delivery["signers"]), journal.identity(self.root))
        except (OSError, ValueError, RuntimeError) as exc:
            return None, describe(exc)
        return receipt, None

    def update(self, components=None):
        """One pass: new records, conditions, additions appended, index written. Returns the number appended."""
        receipt, error = self.receipts()
        with alert_lock(self.root):
            self.advance()
            pending = self.evaluator.evaluate(self.clock(), components=components, delivery=bool(self.cfg.delivery),
                                              receipt=receipt, receipt_error=error)
            if pending:
                journal.append(self.root, pending)
                self.advance()
            self.write_index()
        return len(pending)

    def write_index(self):
        """alerts-state/index.json: the open alerts (rule, acknowledged, subject cut to INDEX_SUBJECT) and recently
        closed keys, for alert-ack and alert-close."""
        ev = self.evaluator
        doc = {"stream": self.state.identity["stream"], "sequence": self.state.sequence,
               "open": {g.key: {"rule": g.rule, "acknowledged": g.acknowledged(),
                                "subject": clean(g.subject, INDEX_SUBJECT),
                                "cut": len(clean(g.subject, INDEX_SUBJECT + 1)) > INDEX_SUBJECT}
                        for g in ev.groups.values() if g.recorded is not None and not g.closed},
               "closed": list(ev.closed)[-256:]}
        directory = self.root / "alerts-state"
        temp = directory / "index.tmp"
        with temp.open("wb") as out:
            out.write(canonical(doc))
            out.flush()
            os.fsync(out.fileno())
        publish(temp, directory / "index.json")


def update(root, cfg, components=None, devices=None):
    """One evaluation pass (alerts-evaluate). The full read happens before the alert lock is taken. Without
    components, the service status file supplies them when its heartbeat is current. devices: see Runner."""
    runner = Runner(root, cfg, devices=devices)
    if components is None:
        from .service import read_status
        status = read_status(Path(root))
        age = status.get("heartbeat_age_seconds")
        if age is not None and 0 <= age <= 45 and status.get("phase") == "running":
            components = status["components"]
    return runner.update(components)


def read_index(root):
    """The index the evaluator writes, checked against this journal. One bounded read, no lock."""
    path = Path(root) / "alerts-state" / "index.json"
    try:
        with path.open("rb") as src:
            raw = src.read(INDEX_BYTES + 1)
    except FileNotFoundError:
        raise Invalid("no alert index yet: the alert evaluator has not run (wardbook alerts-evaluate)") from None
    if len(raw) > INDEX_BYTES:
        raise Invalid("alert index exceeds its size limit")
    doc = parse(raw)
    if (not isinstance(doc, dict) or not isinstance(doc.get("open"), dict) or not isinstance(doc.get("closed"), list)
            or doc.get("stream") != journal.identity(root)["stream"]):
        raise Invalid("alert index is malformed or belongs to another journal")
    return doc


def checked_note(note):
    if note and (not isinstance(note, str) or len(note) > 400 or not note.isprintable()):
        raise Invalid("use a printable note of at most 400 characters")
    return note


def disposition(root, short_id, action, note):
    """Record an owner's acknowledgement or close. One bounded read (the index the evaluator writes), no lock."""
    if action not in ("acknowledged", "closed") or not isinstance(short_id, str) or not re.fullmatch("[a-f0-9]{32}", short_id):
        raise Invalid("invalid alert disposition")
    checked_note(note)
    root = Path(root)
    doc = read_index(root)
    keys = {k for k in [*doc["open"], *doc["closed"]] if isinstance(k, str) and k.startswith(short_id)}
    if len(keys) != 1:
        raise Invalid("alert ID is missing or ambiguous")
    key = keys.pop()
    entry = doc["open"].get(key)
    if entry is None or (action == "acknowledged" and isinstance(entry, dict) and entry.get("acknowledged") is True):
        return {"changed": False}
    at = utc_now()  # part of the identity: an alert reopened by new evidence can be acknowledged again
    return journal.append(root, [event(action, at, [key, action, note, at],
                                       {"alert": key, "note": note, "account": account()})])


def account():
    """The Windows account name of the caller (GetUserNameW, not the environment), recorded with an owner's
    disposition; None off Windows. Optional in the record: older dispositions have none."""
    if os.name != "nt":
        return None
    import ctypes
    size = ctypes.c_ulong(257)
    buffer = ctypes.create_unicode_buffer(size.value)
    if not ctypes.windll.advapi32.GetUserNameW(buffer, ctypes.byref(size)):
        raise OSError(ctypes.GetLastError(), "GetUserNameW failed: the caller's account name is unknown")
    return clean(buffer.value, 256)


def close_matching(root, rule=None, pattern=None, note=None, yes=False):
    """Close in one step the open alerts of a rule, or whose subject matches a case-insensitive pattern (* any text,
    ? one character, [set]), or both. At most BULK per call, in key order. Without yes nothing is closed: it returns
    what would be (the count per rule and the first SHOWN_BULK). A subject longer than the INDEX_SUBJECT characters
    the index holds is never matched by a pattern (a planted path could match on its first characters): close it
    singly with alert-close; such alerts are counted as skipped_long. Each closure records that it was a bulk close,
    the rule and pattern used and the caller's account. Returns the counts and how many matching alerts remain; run
    again after the next evaluation pass for the rest."""
    if rule is None and pattern is None:
        raise Invalid("name an alert rule, a subject pattern, or both")
    if rule is not None and rule not in RULES:
        raise Invalid("unknown alert rule")
    if pattern is not None and (not isinstance(pattern, str) or not 1 <= len(pattern) <= INDEX_SUBJECT
                                or not pattern.isprintable()):
        raise Invalid(f"use a printable subject pattern of 1 to {INDEX_SUBJECT} characters")
    checked_note(note)
    root = Path(root)
    doc = read_index(root)
    keys, long = [], 0
    for k, e in sorted(doc["open"].items()):
        if not (isinstance(k, str) and KEY.fullmatch(k) and isinstance(e, dict)) or rule not in (None, e.get("rule")):
            continue
        if pattern is not None:
            subject = e.get("subject")
            if not isinstance(subject, str) or not fnmatchcase(subject.casefold(), pattern.casefold()):
                continue
            # An index written before "cut" existed: a subject of the full indexed length may have been cut.
            if e["cut"] if isinstance(e.get("cut"), bool) else len(subject) >= INDEX_SUBJECT:
                long += 1
                continue
        keys.append(k)
    chosen = keys[:BULK]
    counts = {"per_rule": dict(sorted(Counter(doc["open"][k].get("rule") for k in chosen).items())),
              "skipped_long": long, "remaining": len(keys) - len(chosen)}
    if not yes:
        return {"dry_run": True, "would_close": len(chosen), **counts,
                "subjects": [{"id": k[:32], "rule": doc["open"][k].get("rule"), "subject": doc["open"][k]["subject"]
                              if isinstance(doc["open"][k].get("subject"), str) else None} for k in chosen[:SHOWN_BULK]]}
    if chosen:
        at, who = utc_now(), account()
        journal.append(root, [event("closed", at, [key, "closed", note, at],
                                    {"alert": key, "note": note, "bulk": True, "rule": rule, "pattern": pattern,
                                     "account": who})
                              for key in chosen])
    return {"closed": len(chosen), **counts}


# -- members ---------------------------------------------------------------------------------------------------------

BLOCKS = {"3077", "8029", "8036", "8040", "3004"}  # Evaluator.match: app-block


def observed(record):
    """(rule, host, subject, time, facts) of each program-shaped finding a source record can make, derived without
    evaluator state as Evaluator.match derives them: what members() looks subjects up by."""
    ev = record.get("evidence") if isinstance(record, dict) else None
    if (not isinstance(ev, dict) or not isinstance(ev.get("fields"), dict) or not isinstance(ev.get("source"), str)
            or not isinstance(ev.get("action"), str) or ev["source"] == SOURCE):
        return
    at = moment(ev.get("occurred")) or moment(record.get("ingested"))
    if at is None:
        return
    f, source, action, t = ev["fields"], ev["source"], ev["action"], int(at.timestamp())
    code = str(ev.get("native_event_id") or ev.get("event") or "")
    host = ev.get("host") if isinstance(ev.get("host"), str) else None
    hashed = lambda k: f[k] if isinstance(f.get(k), str) and KEY.fullmatch(f[k]) else None  # noqa: E731
    facts = {"path": None, "sha256": None, "authenticode": None, "parent": text_field(f.get("parent_guid"), 80)}
    rule = None
    if source == "sysmon" and action == "process_start":
        rule, path = "unknown-program", f.get("image")
        facts["sha256"] = hashed("sha256")
    elif source == "codeintegrity" and code == "3076":
        rule, path = "unknown-program", f.get("path")
        facts["authenticode"] = hashed("sha256")
    elif source == "security" and f.get("direction") == "outbound" and action == "permit":
        rule, path = "first-outbound", f.get("image")
    where = locate(path) if rule else None
    if where is not None:
        yield rule, host, where[1], t, {**facts, "path": path}
    if source in ("codeintegrity", "applocker") and code in BLOCKS:
        item = text_field(f.get("path"), 300) or text_field(f.get("image"), 300) or code
        where = locate(item)
        yield "app-block", host, where[1] if where else item, t, {**facts, "path": item}


def members(root, alert_id, limit=1000):
    """Every subject an alert counts, read from the journal (wardbook alert-members): its own subject, unless it is a
    flood, overflow or limit alert, and every subject a member record names for it. Each with every path, SHA256 and
    App Control Authenticode SHA256 seen, first and last seen, parent process GUIDs, the number of records and the
    other alerts of that subject. Returns a header and at most limit subjects, in the order first seen."""
    if not isinstance(alert_id, str) or not re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{64}", alert_id):
        raise Invalid("use an alert ID of 32 or 64 lowercase hex characters")
    if type(limit) is not int or not 1 <= limit <= 1000000:
        raise Invalid("use a limit of 1 to 1000000")
    st = journal.inspect(Path(root), include_events=True)
    rows = [r for r in st.events if int(r["seq"]) > st.expired_sequence] if st.expired_sequence else st.events
    latest, joined, own, closed = {}, {}, {}, set()
    for r in rows:
        ev = r["evidence"]
        if not isinstance(ev, dict) or ev.get("source") != SOURCE or not isinstance(ev.get("fields"), dict):
            continue
        f, action = ev["fields"], ev.get("action")
        alert = f.get("alert")
        if not isinstance(alert, str) or not KEY.fullmatch(alert):
            continue
        if action in ("raised", "updated", "repeated") and f.get("rule") in RULES:
            latest[alert] = f
            if isinstance(f.get("subject_id"), str):
                own.setdefault(f["subject_id"], set()).add(alert)
        elif action == "member" and isinstance(f.get("subject_id"), str):
            joined.setdefault(alert, []).append(f)
        elif action == "closed":
            closed.add(alert)
    keys = [k for k in latest if k.startswith(alert_id)]
    if len(keys) != 1:
        raise Invalid("alert ID is missing or ambiguous")
    key = keys[0]
    alert = latest[key]
    kind = alert.get("kind") if alert.get("kind") in KINDS else None
    wanted = {}
    if kind is None and isinstance(alert.get("subject_id"), str):
        wanted[alert["subject_id"]] = {"rule": alert["rule"], "host": alert.get("host"),
                                       "subject": clean(alert.get("subject", ""), 400), "counted": 0}
    for m in joined.get(key, []):
        entry = wanted.setdefault(m["subject_id"], {"rule": m.get("rule"), "host": m.get("host"),
                                                    "subject": clean(m.get("subject", ""), 400), "counted": 0})
        entry["counted"] += 1
        entry.setdefault("member_seqs", []).append(m.get("seq"))
        if moment(m.get("first")) is not None:
            entry["first"] = min(entry.get("first", m["first"]), m["first"])
            entry["last"] = max(entry.get("last", m["first"]), m["first"])
        if isinstance(m.get("path"), str):
            entry.setdefault("paths", []).append(m["path"])
    for r in rows:
        for rule, host, subject, t, facts in observed(r):
            entry = wanted.get(sha(canonical([rule, host, subject])))
            if entry is None:
                continue
            for name, value in (("paths", facts["path"]), ("sha256", facts["sha256"]),
                                ("authenticode", facts["authenticode"]), ("parents", facts["parent"])):
                if value is not None and value not in entry.setdefault(name, []):
                    entry[name].append(value)
            entry["records"] = entry.get("records", 0) + 1
            entry["first"] = min(entry.get("first", stamp(t)), stamp(t))
            entry["last"] = max(entry.get("last", stamp(t)), stamp(t))
    items = []
    for sid, entry in wanted.items():
        seqs = [s for s in entry.pop("member_seqs", []) if type(s) is int]
        items.append({"subject_id": sid, "rule": entry["rule"], "host": entry["host"], "subject": entry["subject"],
                      "paths": list(dict.fromkeys(entry.get("paths", []))), "sha256": entry.get("sha256", []),
                      "authenticode": entry.get("authenticode", []), "parents": entry.get("parents", []),
                      "first": entry.get("first"), "last": entry.get("last"), "records": entry.get("records", 0),
                      "counted": entry["counted"], "counted_from_seq": min(seqs) if seqs else None,
                      "other_alerts": sorted(k[:32] for k in own.get(sid, ()) if k != key)})
    items.sort(key=lambda i: (i["first"] or "", i["subject"]))
    header = {"alert": key, "id": key[:32], "rule": alert["rule"], "kind": kind,
              "subject": clean(alert.get("subject", ""), 400), "state": "closed" if key in closed else "open",
              "subjects": len(items), "listed": min(limit, len(items)), "not_listed": max(0, len(items) - limit),
              "history": f"records through sequence {st.expired_sequence} are only in the archive"
                         if st.expired_sequence else "complete"}
    return [header, *items[:limit]]
