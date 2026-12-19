"""Offline configuration and detached OpenSSH signature verification."""
import json
import os
import platform
import re
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath

from .codec import Invalid, sha
from .planner import validate_profiles
from .job_config import plain_path, validate_jobs
from .posture import validate as validate_posture
from .windows_xml import CHANNELS as WINDOWS_CHANNELS

CHANNELS = {
    "sysmon", "security", "msi", "appx", "inventory", "auditd", "nftables",
    "dpkg", "health", "browser", "defender",
}
CHANNELS.update(WINDOWS_CHANNELS)


LINUX_KEYGEN = ("/usr/bin/ssh-keygen", "/bin/ssh-keygen")


def ssh_keygen(executable=None):
    """Trusted OpenSSH client at a fixed system path; never the current directory or PATH."""
    if executable is not None:
        exe = Path(executable)
        if not exe.is_absolute() or not exe.is_file():
            raise Invalid("verifier executable must be an absolute path to an existing file")
        return exe
    if os.name == "nt":
        import ctypes
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
        if not 0 < n < len(buf):
            raise Invalid("Windows system directory unavailable")
        candidates = [Path(buf.value) / "OpenSSH" / "ssh-keygen.exe"]
    else:
        candidates = [Path(p) for p in LINUX_KEYGEN]
    for exe in candidates:
        if exe.is_file():
            return exe
    raise Invalid("OpenSSH ssh-keygen is required at its system location")


SIGNER_OPTION = r'(?:cert-authority|(?:namespaces|valid-after|valid-before)="[^"]*")'
SIGNER_LINE = re.compile(r'[^\s"#][^\s"]*(?:[ \t]+(' + SIGNER_OPTION + r'(?:,' + SIGNER_OPTION + r')*))?[ \t]+'
                         r'[A-Za-z0-9@.-]+[ \t]+[A-Za-z0-9+/]+={0,2}(?:[ \t]+[ -~]*)?')


def restricted_signers(path, namespaces):
    """Refuse an allowed-signers file unless every entry restricts itself to a subset of namespaces."""
    with Path(path).open("rb") as src:
        raw = src.read(65537)
    if len(raw) > 65536:
        raise Invalid("allowed-signers file exceeds size budget")
    try:
        lines = raw.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise Invalid("allowed-signers file " + str(path) + " is not plain ASCII") from exc
    wanted = ",".join(sorted(namespaces))
    entries = 0
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = SIGNER_LINE.fullmatch(line)
        if not match:
            raise Invalid(f"allowed-signers file {path} line {number} is not a recognised principal, options, key entry")
        found = [v for k, v in re.findall(r'([a-z-]+)(?:="([^"]*)")?,?', match.group(1) or "") if k == "namespaces"]
        names = found[0].split(",") if len(found) == 1 else []
        if not names or not set(names) <= set(namespaces) or "" in names:
            raise Invalid(f'allowed-signers file {path} line {number} must carry one namespaces="..." option '
                          f"listing only {wanted}")
        entries += 1
    if not entries:
        raise Invalid("allowed-signers file " + str(path) + " has no entries")


# ssh-keygen -Y verify is milliseconds on an idle PC but was seen to pass 15 s on a loaded one. A refusal there is an
# outage (a valid signed configuration refused); a run past this limit still fails closed (TimeoutExpired).
SIGNATURE_SECONDS = 60


def signature(data, signature_file, signers, namespace, *, executable=None, principal="wardbook-owner"):
    exe = ssh_keygen(executable)
    proc = subprocess.run(
        [exe, "-Y", "verify", "-f", str(Path(signers).resolve()), "-I", principal,
         "-n", namespace, "-s", str(Path(signature_file).resolve())],
        input=data, capture_output=True, timeout=SIGNATURE_SECONDS, check=False,
    )
    if proc.returncode:
        raise Invalid("signature or trusted signer verification failed")


@dataclass(frozen=True)
class Config:
    revision: str
    profile: str
    channels: frozenset
    limit: int
    pins: dict
    profiles: dict
    jobs: dict = field(default_factory=dict)
    service: dict = field(default_factory=dict)
    delivery: dict = field(default_factory=dict)
    controls: dict = field(default_factory=dict)
    posture: dict = field(default_factory=dict)
    panel: dict = field(default_factory=dict)
    alerts: dict = field(default_factory=dict)
    appcontrol: dict = field(default_factory=dict)
    defender: dict = field(default_factory=dict)


SYSTEM_FOLDERS = {"windows", "program files", "program files (x86)", "programdata"}
# A path part with "~" and a digit may be an 8.3 short name (PROGRA~1 for Program Files): the long name it stands for
# cannot be told from the text, so such a part is never accepted where a system folder must be ruled out.
SHORT_NAME = re.compile(r"~[0-9]")
# Refused for the trusted folder. The check is on the path text; what the path really is (a junction, a removable or
# substituted drive, who may write to it) is checked on Windows at plan, apply and restore, not here.
PROFILE_ROOTS = {"users", "documents and settings"}  # first component: everything under them, on any drive
VOLUME_FOLDERS = {"$recycle.bin", "system volume information", "windows.old"}  # any component
DROP_FOLDERS = {"downloads", "desktop", "documents"}  # any component
TEMP_PREFIXES = ("temp", "tmp")  # the start of any component
QUOTES = "\"'`\u2018\u2019\u201a\u201b"  # PowerShell reads the last four as single quotes too


def trusted_folder(value):
    """The one folder Microsoft Defender is told not to scan: one absolute local Windows path in one spelling, so
    that it can be compared exactly with Defender's exclusion list. Returns the path; Invalid says why it is refused."""
    what = "defender trusted_folder must "
    if not isinstance(value, str) or not value:
        raise Invalid(what + "be one absolute local Windows path, as a string")
    if not value.isprintable():
        raise Invalid(what + "not contain control or invisible formatting characters")
    if value.startswith(("\\\\?\\", "\\\\.\\", "\\??\\")):
        raise Invalid(what + "not be a device path (\\\\?\\, \\\\.\\ or \\??\\): name the folder by its drive letter")
    if value.startswith(("\\\\", "//")):
        raise Invalid(what + "not be a UNC (network) path: only a folder on a local drive can be the trusted folder")
    if "/" in value:
        raise Invalid(what + "use backslashes, not forward slashes: one spelling only")
    if "%" in value:
        raise Invalid(what + "not contain an environment variable (%): Defender expands it as the SYSTEM account, so "
                      "it can name another folder than you expect")
    if "*" in value or "?" in value:
        raise Invalid(what + "not contain a wildcard (* or ?): it would cover more than one folder")
    if re.fullmatch(r"[A-Za-z]:\\*", value):
        raise Invalid(what + "not be a drive root: that would leave the whole drive unscanned")
    if not re.match(r"[A-Za-z]:\\", value):
        raise Invalid(what + "not be a relative path: start with a drive letter (the form is C:\\Trusted; the name "
                      "is yours to choose, and an administrator must create the folder before it is used)")
    if ":" in value[2:]:
        raise Invalid(what + "not name an alternate data stream (a colon after the drive letter)")
    if any(c in value for c in QUOTES):
        raise Invalid(what + "not contain a quotation mark or backtick: the path is shown inside the commands of the "
                      "signed plan")
    parts = value[3:].split("\\")
    if "" in parts:
        raise Invalid(what + "not end with a backslash or contain an empty component: one spelling only")
    if any(p in (".", "..") for p in parts):
        raise Invalid(what + "not contain a . or .. component")
    if any(p.endswith((" ", ".")) for p in parts):
        raise Invalid(what + "not have a component with a trailing dot or space: Windows drops them, so the path "
                      "would name another folder")
    from .alerts import SHORT
    if any(SHORT.fullmatch(p) for p in parts):
        raise Invalid(what + "not contain an 8.3 short name (such as PROGRA~1): it hides the folder it stands for")
    if not plain_path(value, "windows"):
        raise Invalid(what + "not contain a reserved device name (such as CON or NUL) or a character Windows forbids "
                      "in names (< > |)")
    rest = [p.casefold() for p in parts]
    if rest[0] in SYSTEM_FOLDERS:
        raise Invalid(what + "not be or lie inside a system or shared folder (Windows, Program Files, "
                      "Program Files (x86), ProgramData)")
    if rest[0] in PROFILE_ROOTS:
        raise Invalid(what + "not be or lie inside the Users folder (or Documents and Settings, its old name): a "
                      "program running as a user can change, rename or replace a folder inside a profile without an "
                      "administrator; name a folder of its own outside the profiles (the form is C:\\Trusted; the "
                      "name is yours to choose). The name alone makes nothing safe: an administrator must create the "
                      "folder before it is used, with the line wardbook prints when the folder is missing, and "
                      "wardbook never adopts a folder that already exists")
    if any(p in VOLUME_FOLDERS for p in rest):
        raise Invalid(what + "not contain $Recycle.Bin, System Volume Information or Windows.old: Windows fills and "
                      "empties those folders itself")
    if any(p in DROP_FOLDERS for p in rest):
        raise Invalid(what + "not contain a Downloads, Desktop or Documents component: new files arrive in such "
                      "folders every day; name a folder made for this purpose")
    if any(p.startswith(TEMP_PREFIXES) for p in rest):
        raise Invalid(what + "not contain a component that begins with Temp or Tmp: any program writes to temporary "
                      "folders")
    return value


def validate_defender(table, profile):
    """Optional [defender]: trusted_folder, the one folder the mp-trusted-folder control adds to Microsoft Defender's
    path exclusions and the only place defender-restore puts a quarantined file; tamper_off_accepted (true or false),
    the owner's choice to run with Tamper Protection off: while it stays off no alert is raised, and a change from on to
    off is still a high alert (alerts.Evaluator). Windows profile only."""
    if not isinstance(table, dict):
        raise Invalid("invalid defender table")
    if not table:
        return {}
    if profile != "windows" or not set(table) <= {"trusted_folder", "tamper_off_accepted"}:
        raise Invalid("defender requires the Windows profile and takes only trusted_folder and tamper_off_accepted")
    out = {}
    if "trusted_folder" in table:
        out["trusted_folder"] = trusted_folder(table["trusted_folder"])
    if "tamper_off_accepted" in table:
        if type(table["tamper_off_accepted"]) is not bool:
            raise Invalid("defender tamper_off_accepted must be true or false")
        out["tamper_off_accepted"] = table["tamper_off_accepted"]
    return out


def validate_appcontrol(table, profile):
    """Optional [appcontrol]: developer_zone, the folder the App Control report proposes as the developer zone (a
    proposal only; nothing is deployed). A plain absolute local path below a drive root, Windows profile only."""
    if not isinstance(table, dict):
        raise Invalid("invalid appcontrol table")
    if not table:
        return {}
    if profile != "windows" or set(table) != {"developer_zone"}:
        raise Invalid("appcontrol requires the Windows profile and takes only developer_zone")
    zone = table["developer_zone"]
    if not isinstance(zone, str) or not plain_path(zone, "windows") or len(PureWindowsPath(zone).parts) < 2:
        raise Invalid("appcontrol developer_zone must be a plain absolute local path below a drive root")
    rest = [p.casefold() for p in PureWindowsPath(zone).parts[1:]]
    if any(SHORT_NAME.search(p) for p in rest):
        raise Invalid("appcontrol developer_zone must not use a short (8.3) folder name such as PROGRA~1, which can "
                      "stand for a system folder: write the folder's long name, or choose a folder whose name has no ~ "
                      "followed by a digit")
    if rest[0] in SYSTEM_FOLDERS:
        raise Invalid("appcontrol developer_zone must not be, contain or lie inside a system or shared folder "
                      "(Windows, Program Files, Program Files (x86), ProgramData)")
    if rest[0] == "users" and len(rest) <= 2:
        raise Invalid("appcontrol developer_zone must not be the Users folder or a whole user profile; "
                      "name a folder inside the profile")
    return {"developer_zone": zone}


PANEL_INTERVAL = 10  # panel/SNAPSHOT.md: the writer cadence the panel's late and stale thresholds assume
# A plain local account name (the SAM account name, not DOMAIN\name, not an e-mail address): 1-20 letters, digits,
# underscores, hyphens, periods and inner spaces; none of the characters Windows forbids ("/\[]:;|=,+*?<>@); it
# does not end with a period or a space. Letters may be non-ASCII.
OWNER_ACCOUNT = re.compile(r"[^\W][\w .-]{0,18}[\w-]|[^\W]")


def validate_panel(panel, profile):
    if not isinstance(panel, dict):
        raise Invalid("invalid panel table")
    if not panel:
        return {}
    if profile != "windows" or not {"directory", "interval_seconds"} <= set(panel) <= {"directory", "interval_seconds",
                                                                                         "owner_account"}:
        raise Invalid("panel requires the Windows profile, directory and interval_seconds (owner_account optional)")
    directory = panel["directory"]
    if not isinstance(directory, str) or not plain_path(directory, "windows") or len(PureWindowsPath(directory).parts) < 2:
        raise Invalid("panel directory must be a plain absolute local path below a drive root")
    if type(panel["interval_seconds"]) is not int or panel["interval_seconds"] != PANEL_INTERVAL:
        raise Invalid(f"panel interval_seconds must be {PANEL_INTERVAL}, the snapshot contract's cadence")
    out = {"directory": directory, "interval_seconds": PANEL_INTERVAL}
    if "owner_account" in panel:
        owner = panel["owner_account"]
        if not isinstance(owner, str) or not OWNER_ACCOUNT.fullmatch(owner) or not owner.isprintable():
            raise Invalid("panel owner_account must be a plain local account name (1-20 letters, digits, _ - . "
                          "or inner spaces)")
        out["owner_account"] = owner
    return out


def validate_service(spec, profile, channels):
    if not isinstance(spec, dict) or set(spec) - {"poll_seconds", "sources"}:
        raise Invalid("unexpected service options")
    if not spec:
        return {}
    poll = spec.get("poll_seconds", 30)
    if type(poll) is not int or not 5 <= poll <= 300 or profile not in {"windows", "linux"}:
        raise Invalid("service requires a production profile and a 5–300 second polling interval")
    sources = spec.get("sources", {})
    allowed = set(WINDOWS_CHANNELS) if profile == "windows" else {"dpkg", "auditd"}
    if not isinstance(sources, dict) or set(sources) - (allowed & set(channels)):
        raise Invalid("unsupported or disabled service source")
    for name, options in sources.items():
        fields = {"epoch"} if profile == "windows" else {"epoch", "path"}
        if name == "dpkg":
            fields.add("utc_offset")
        if not isinstance(options, dict) or set(options) != fields:
            raise Invalid("unexpected or missing collector option")
        if not isinstance(options["epoch"], str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", options["epoch"]):
            raise Invalid("invalid service source epoch")
        if "path" in fields:
            location = options["path"]
            if not isinstance(location, str) or not PurePosixPath(location).is_absolute() or ".." in PurePosixPath(location).parts:
                raise Invalid("collector needs an absolute Linux log path")
        if name == "dpkg" and not re.fullmatch(r"[+-](?:[01][0-9]|2[0-3]):[0-5][0-9]", str(options["utc_offset"])):
            raise Invalid("invalid dpkg source UTC offset")
    return {"poll_seconds": poll, "sources": sources}


def load(path, signers=None, *, verifier=None):
    with Path(path).open("rb") as src:
        raw = src.read(65537)
    if len(raw) > 65536:
        raise Invalid("configuration is too large")
    if signers:
        signature(raw, str(path) + ".sig", signers, "wardbook-config-v1", executable=verifier)
    doc = tomllib.loads(raw.decode("utf-8"))
    if set(doc) - {"jobs", "service", "delivery", "controls", "posture", "panel", "alerts", "appcontrol", "defender"} != {"version", "mode", "profile", "sources", "max_input_bytes", "profiles", "pins"}:
        raise Invalid("unexpected or missing configuration fields")
    if type(doc["version"]) is not int or doc["version"] != 1 or doc["mode"] != "offline":
        raise Invalid("expected v1 offline configuration")
    if doc["profile"] not in ("windows", "linux", "fixture"):
        raise Invalid("unsupported profile")
    sources = doc["sources"]
    if not isinstance(sources, list) or not sources or any(type(x) is not str or x not in CHANNELS for x in sources):
        raise Invalid("invalid source list")
    if len(sources) != len(set(sources)):
        raise Invalid("duplicate source owner")
    limit = doc["max_input_bytes"]
    if type(limit) is not int or not 1024 <= limit <= 1048576:
        raise Invalid("invalid record limit")
    if not isinstance(doc["pins"], dict) or not doc["pins"]:
        raise Invalid("expected artifact pins")
    for name, digest in doc["pins"].items():
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", name) or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise Invalid("invalid artifact pin")
    validate_profiles(doc["profiles"])
    jobs = validate_jobs(doc.get("jobs", {}), doc["profiles"], doc["profile"])
    service = validate_service(doc.get("service", {}), doc["profile"], sources)
    delivery = doc.get("delivery", {})
    if not isinstance(delivery, dict):
        raise Invalid("invalid delivery table")
    if delivery:
        if set(delivery) != {"exchange", "signers", "interval_seconds"} or doc["profile"] == "fixture":
            raise Invalid("delivery requires production profile, exchange, signers and interval_seconds")
        path_type = PureWindowsPath if doc["profile"] == "windows" else PurePosixPath
        for k in ("exchange", "signers"):
            if not isinstance(delivery[k], str) or not path_type(delivery[k]).is_absolute():
                raise Invalid("delivery paths must be absolute")
        interval = delivery["interval_seconds"]
        if type(interval) is not int or not 5 <= interval <= 86400:
            raise Invalid("delivery interval must be between five seconds and one day")
    controls = doc.get("controls", {})
    if not isinstance(controls, dict):
        raise Invalid("invalid controls table")
    if controls:
        from .windows_controls import RETRY_FORM, RETRY_KEY, SKIP_FORM, THROUGH_KEY, all_controls
        entries = all_controls()
        needed = {"environment", "target_id", "items"}
        if doc["profile"] != "windows" or not needed <= set(controls):
            raise Invalid("invalid Windows control selection")
        # An entry this table does not take is refused by name, so that a misspelt entry or one of another release is
        # seen at once (json.dumps: the name is text from the file). The file sets no limit on a name or on their
        # number, so the refusal does: the first three names, each cut to 64 characters, and a count of the rest.
        # The list that an unreleased form of this table took is named first and with the entry that replaced it.
        gone = "memory_integrity_skip_record"
        unknown = sorted(set(controls) - needed - {"audit_days", RETRY_KEY, THROUGH_KEY}, key=lambda name: (name != gone, name))
        if unknown:
            told = [json.dumps(name[:64]) + (f" (cut: {len(name)} characters)" if len(name) > 64 else "")
                    + (f" (use {THROUGH_KEY})" if name == gone else "") for name in unknown[:3]]
            raise Invalid("invalid Windows control selection: [controls] does not take " + ", ".join(told)
                          + (f" and {len(unknown) - 3} more" if len(unknown) > 3 else ""))
        # Optional: the owner's recorded decision to apply memory integrity again over this tool's record of an earlier
        # attempt (windows_controls.second_attempt). Only a transaction id as this tool writes one is taken; whether it
        # names the right transaction is judged at apply, from the control ledger.
        if RETRY_KEY in controls and (type(controls[RETRY_KEY]) is not str or not re.fullmatch(RETRY_FORM, controls[RETRY_KEY])):
            raise Invalid("[controls] " + RETRY_KEY + " must be the transaction id that a wardbook refusal named, in "
                          "quotes and as this tool writes it: 36 characters, lowercase hexadecimal digits in groups of "
                          "8, 4, 4, 4 and 12 with hyphens between")
        # Optional: the owner's recorded decision to pass over observations of memory integrity that this tool cannot
        # read (windows_controls.second_attempt): every one the control ledger holds up to and including the record
        # with this key. Only one record key as the journal writes one is taken (windows_controls.THROUGH_KEY says
        # why it is one key and not a list); whether it is the key of such a record is judged at apply, from the
        # control ledger.
        if THROUGH_KEY in controls and (type(controls[THROUGH_KEY]) is not str
                                        or not re.fullmatch(SKIP_FORM, controls[THROUGH_KEY])):
            raise Invalid("[controls] " + THROUGH_KEY + " must be the record key that a wardbook refusal named, in "
                          "quotes and as this tool writes it: 64 lowercase hexadecimal digits")
        # Optional: the days a weaker mode must have been in place before a production plan for the stronger one
        # (control.AUDIT_DAYS when absent).
        if "audit_days" in controls and (type(controls["audit_days"]) is not int or not 7 <= controls["audit_days"] <= 90):
            raise Invalid("[controls] audit_days must be a whole number from 7 to 90")
        if controls["environment"] not in ("guest", "production") or not re.fullmatch(r"[0-9a-f]{64}", str(controls["target_id"])):
            raise Invalid("invalid control environment or machine fingerprint")
        if not isinstance(controls["items"], dict) or not controls["items"]:
            raise Invalid("expected one or more individually selected controls")
        for name, mode in controls["items"].items():
            if name not in entries or mode not in entries[name]["modes"]:
                raise Invalid("unsupported control or mode")
    posture = validate_posture(doc.get("posture", {}), doc["profile"])
    if not posture and any(job["kind"] == "posture" for job in jobs.values()):
        raise Invalid("posture jobs require at least one expected setting")
    panel = validate_panel(doc.get("panel", {}), doc["profile"])
    from .alerts import validate_config
    alerts = validate_config(doc.get("alerts", {}), doc["profile"])
    appcontrol = validate_appcontrol(doc.get("appcontrol", {}), doc["profile"])
    defender = validate_defender(doc.get("defender", {}), doc["profile"])
    if controls:
        from .windows_controls import TRUSTED_FOLDER
        if TRUSTED_FOLDER in controls["items"] and not defender.get("trusted_folder"):
            raise Invalid("control " + TRUSTED_FOLDER + " requires [defender] trusted_folder")
    return Config(sha(raw), doc["profile"], frozenset(sources), limit, doc["pins"], doc["profiles"], jobs, service,
                  delivery, controls, posture, panel, alerts, appcontrol, defender)


def plan(cfg, signed):
    return {"os": platform.system(), "release": platform.release(), "arch": platform.machine(),
            "profile": cfg.profile, "configuration_sha256": cfg.revision,
            "authority": "verified signer" if signed else "unsigned offline fixture",
            "sources": sorted(cfg.channels), "scheduled_jobs": sorted(cfg.jobs),
            "selected_controls": cfg.controls.get("items", {}),
            "posture_baseline": cfg.posture,
            "resident_sources": sorted(cfg.service.get("sources", {})), "host_operations": [], "elevation_required": False}
