"""Read an exported Windows Event XML document (one Event or an Events root)."""
from collections import Counter
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from .codec import Invalid, canonical, sha, timestamp
from .events import FILE_KINDS, RESOURCE_KINDS, ident, normalize, split_resources

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
EVENTLOG = "Microsoft-Windows-Eventlog"
# source: (provider, channel, event IDs, further (provider, channel, event IDs) selections)
# Clearing the Security log writes 1102 to Security; clearing any other log writes 104 to System.
CLEARED = ((EVENTLOG, "System", (104,)),)
CHANNELS = {
    "sysmon": ("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational", (1, 4, 5, 11, 15, 16, 255), CLEARED),
    "security": ("Microsoft-Windows-Security-Auditing", "Security", (4688, 4689, 4719, 4946, 4947, 4948, 4949, 4950, 4954, 5156, 5157), ((EVENTLOG, "Security", (1102,)),)),
    "defender": ("Microsoft-Windows-Windows Defender", "Microsoft-Windows-Windows Defender/Operational",
                 (1006, 1008, 1015, 1116, 1117, 1118, 1119, 1121, 1122, 1123, 1124, 1125, 1126, 1127, 1128, 1129, 1160, 5000, 5001, 5004, 5007, 5010, 5012, 5013), CLEARED),
    "appx": ("Microsoft-Windows-AppXDeployment-Server", "Microsoft-Windows-AppXDeploymentServer/Operational", (400, 401), CLEARED),
    "codeintegrity": ("Microsoft-Windows-CodeIntegrity", "Microsoft-Windows-CodeIntegrity/Operational",
                      (3004, 3033, 3063, 3065, 3066, 3076, 3077, 3087, 3089, 3099), CLEARED),
    "applocker": ("Microsoft-Windows-AppLocker", "Microsoft-Windows-AppLocker/MSI and Script", (8029, 8036, 8040), ()),
    "powershell": ("Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational", (4104,), CLEARED),
    "powershellcore": ("PowerShellCore", "PowerShellCore/Operational", (4104,), CLEARED),
    "msi": ("MsiInstaller", "Application", (1033,), CLEARED),
}
PROVIDERS = {(provider, channel): source for source, (provider, channel, _, _) in CHANNELS.items()}
PROVIDERS[(EVENTLOG, "Security")] = "security"
OWNER = {channel: source for source, (_, channel, _, _) in CHANNELS.items()}
DEFENDER = {"5000": ("enabled", "realtime"), "5001": ("disabled", "realtime"),
            "5010": ("disabled", "antispyware"), "5012": ("disabled", "antivirus")}
# Defender 5007: which setting changed, from its value text "<registry key path>\<value name> = <data>".
# Confirmed on a test machine (build 26300), 5 December 2026: the data names Old Value and New Value; this value form and
# the split at the last " = "; DWORD data as "0x" and hex digits (the only form read as old_number or new_number); a new
# value with an empty Old Value and a removed value with an empty New Value; the Default\ and N/A\ prefixes; rows
# exclusions\paths\, exclusions\, the ASR rules key, the two exploit guard rows, tamper and cloud_level (local key only);
# the shape of the TemporaryPaths entries.
# Still UNVERIFIED: the other rows; every Policies and Policy Manager form; the meaning of the Tamper Protection numbers;
# what TemporaryPaths does (treated as an exclusion until it is understood); what Defender does with decimal or other
# string data in a numeric setting (string-typed registry data: flagged, never read as a number).
# Sources: Defender's registry layout as this repository names it (windows_controls.py: DEFENDER_LOCAL, DEFENDER_POLICY,
# EXPLOIT_GUARD, EXCLUSION_PATHS, the ASR policy key in read, the PREFERENCES table); the Policy Manager value names are
# the Defender Policy CSP node names (https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender),
# documented under Policy Manager only for EnableNetworkProtection.
# The lower-cased name loses one DEFENDER_PREFIXES entry; with none, the class is "other" and nothing else is read.
# (fragment, setting_class, exclusion_kind, how): the first row that matches what remains wins. A fragment ending in "\"
# is a key and must be a prefix of it; any other fragment is a value and must equal it. how: "name" = exclusion shape
# from the value name; "folder" = from the folder before the last "\" of the value name; "list" = from the data, a list
# separated by "|"; "rule" = ASR rule id and action; "disable", "allow", "spynet" = how the data says switched_off;
# "number" = old_number and new_number.
DEFENDER_PREFIXES = ("hklm\\software\\microsoft\\windows defender\\", "hklm\\software\\policies\\microsoft\\windows defender\\",
                     "default\\", "n/a\\")
DEFENDER_SETTINGS = (
    ("exclusions\\paths\\", "exclusion", "path", "name"),
    ("exclusions\\extensions\\", "exclusion", "extension", "name"),
    ("exclusions\\processes\\", "exclusion", "process", None),
    ("exclusions\\ipaddresses\\", "exclusion", "ip", None),
    ("policy manager\\excludedpaths", "exclusion", "path", "list"),
    ("policy manager\\excludedextensions", "exclusion", "extension", "list"),
    ("policy manager\\excludedprocesses", "exclusion", "process", None),
    ("exclusions\\temporarypaths\\", "exclusion", "temporary_path", "folder"),
    ("exclusions\\", "exclusion", None, None),
    ("windows defender exploit guard\\asr\\rules\\", "asr_rule", None, "rule"),
    ("policy manager\\attacksurfacereductionrules", "asr_rule", None, None),
    ("real-time protection\\disablerealtimemonitoring", "realtime", None, "disable"),
    ("policy manager\\allowrealtimemonitoring", "realtime", None, "allow"),
    ("real-time protection\\disablebehaviormonitoring", "behavior", None, "disable"),
    ("policy manager\\allowbehaviormonitoring", "behavior", None, "allow"),
    ("real-time protection\\disableioavprotection", "ioav", None, "disable"),
    ("policy manager\\allowioavprotection", "ioav", None, "allow"),
    ("real-time protection\\disablescriptscanning", "script_scan", None, "disable"),
    ("policy manager\\allowscriptscanning", "script_scan", None, "allow"),
    ("spynet\\spynetreporting", "cloud", None, "spynet"),
    ("policy manager\\allowcloudprotection", "cloud", None, "allow"),
    ("features\\tamperprotection", "tamper", None, "number"),
    ("features\\tamperprotectionsource", "tamper", None, "number"),
    ("mpengine\\mpcloudblocklevel", "cloud_level", None, "number"),
    ("windows defender exploit guard\\network protection\\enablenetworkprotection", "network_protection", None, "number"),
    ("windows defender exploit guard\\controlled folder access\\enablecontrolledfolderaccess", "cfa", None, "number"),
    ("windows defender exploit guard\\network protection\\", "network_protection", None, None),
    ("windows defender exploit guard\\controlled folder access\\", "cfa", None, None),
    ("puaprotection", "pua", None, "number"),
    ("mpengine\\mpenablepus", "pua", None, "number"),
)
SHAPES = ("drive_root", "user_folder", "risky_extension", "other")  # most severe first
RISKY = {"exe", "dll", "scr", "ps1", "js", "vbs", "bat", "cmd", "msi"}
NATIVE = (("record", r"<EventRecordID>([0-9]{1,20})</EventRecordID>"),
          ("event_id", r"<EventID\b[^<>]{0,64}>([0-9]{1,5})</EventID>"),
          ("time", r"""<TimeCreated\s+SystemTime=["']([0-9T:.+\-Z]{1,40})["']"""),
          ("channel", r"<Channel>([^<>]{1,256})</Channel>"))


# Characters XML 1.0 cannot carry are shielded before parsing and restored in field values,
# so one odd value is salvaged by normalize instead of failing the whole event. MARK itself is shielded too.
MARK = ""
UNFIT = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")
SHIELDED = re.compile(MARK + "([0-9a-f]{4})")


def shield(text):
    return UNFIT.sub(lambda m: f"{MARK}{ord(m[0]):04x}", text)


def restore(value):
    return value if value is None or MARK not in value else SHIELDED.sub(lambda m: chr(int(m[1], 16)), value)


def claimed(fields, name, value):
    """An optional field: an absent or empty native value adds nothing; normalize validates the rest."""
    if value:
        fields[name] = value


def defender_resources(value):
    """(the file resources of a Defender Path as "<kind>:_<path>" joined by ";", the other resources as "kind:count,..."),
    each None when there is none. A resource other than a file (a process, a web file with its URL, a command line) is
    reduced to its kind before anything is journalled: its text never leaves this function. UNVERIFIED form: a value
    without any kind prefix is taken as one file path, as Microsoft Learn describes Path ("File path")."""
    if not value:
        return None, None
    files, other, kept = [], Counter(), False
    for number, (part, _) in enumerate(split_resources(value)):
        part = part.strip()
        m = re.match(r"([A-Za-z]{1,32}):_", part)
        if m is None:
            if number == 0 and part:  # only the first part can lack a prefix: the split is before a prefix
                files.append("file:_" + part)
                kept = True
            continue
        kind, rest = m[1].lower(), part[m.end():].strip()
        if kind in FILE_KINDS:
            if rest:
                files.append(kind + ":_" + rest)
                kept = True
            continue
        local = rest.partition("|")[0].strip() if kind == "webfile" else ""
        if re.fullmatch(r"[A-Za-z]:\\[^|<>\"*?]*", local) and "://" not in local:
            # UNVERIFIED form "webfile:_<local file>|<URL>|pid:...": the downloaded file's local path is kept as a
            # file; the URL and the process are dropped.
            files.append("file:_" + local)
            kept = True
        else:
            # The kind alone, no text: it keeps the boundary, so that alerts.resources splits this list exactly as here.
            files.append((kind if kind in RESOURCE_KINDS else "other") + ":_")
        other[kind if kind in RESOURCE_KINDS else "other"] += 1
    return (";".join(files) if kept else None,
            ",".join(f"{kind}:{min(count, 9999)}" for kind, count in sorted(other.items())) or None)


def exclusion_shape(kind, text):
    """The shape of one lower-cased exclusion text: drive_root, user_folder, risky_extension or other. The text itself is
    never stored by the caller."""
    text = text.replace("/", "\\")
    if kind == "path":
        if re.match(r"\\\\\?\\[a-z]:", text):  # the \\?\ prefix before a drive path names the same path
            text = text[4:]
        bare = text.rstrip("\\")
        bare = bare[:-2] if bare.endswith("\\*") else bare
        # A "." or ".." component can resolve anywhere, so it counts as the most severe shape; %systemdrive% is "c:".
        if (bare in {"", "\\", "*", "%systemdrive%"} or re.fullmatch(r"[a-z]:", bare)
                or {".", ".."} & set(bare.split("\\"))):
            return "drive_root"
        if (re.fullmatch(r"[a-z]:\\users(?:\\[^\\]+){0,2}", bare)
                or re.fullmatch(r"%(?:userprofile|appdata|localappdata|temp|tmp)%(?:\\[^\\]+)?", bare)):
            return "user_folder"
    if kind == "extension":
        bare = text[1:] if text.startswith("*") else text
        if (bare[1:] if bare.startswith(".") else bare) in RISKY:
            return "risky_extension"
    return "other"


def value_data(text):
    """(name, data) of a 5007 value text, split at its last " = "; data is None without one."""
    name, equals, data = (text or "").rpartition(" = ")
    return (name, data) if equals else (text or "", None)


def setting_name(text):
    """The lower-cased value name of a 5007 value text below its DEFENDER_PREFIXES entry; None without a known prefix."""
    name = value_data(text)[0].lower()
    prefix = next((p for p in DEFENDER_PREFIXES if name.startswith(p)), None)
    return None if prefix is None else name[len(prefix):]


def subject_text(kind, how, name, rest):
    """The text subject_digest is taken over, tagged so that two kinds never share it. "folder:" and the folder (with "/"
    read as "\\" and no trailing "\\") for a path exclusion and for a temporary path's folder, so that both join; "file:"
    and the name for a temporary path with no folder; "name:" and the value name below the Defender root otherwise."""
    if kind == "path" and how == "name":
        return "folder:" + rest.replace("/", "\\").rstrip("\\")
    if how == "folder":
        folder, separator, _ = rest.replace("/", "\\").rpartition("\\")
        return "folder:" + folder.rstrip("\\") if separator else "file:" + rest
    return "name:" + name


def defender_setting(new, old, setting):
    """The classification fields of a Defender 5007 (DEFENDER_SETTINGS); the caller keeps setting and exclusion as they
    were. Fixed values only, except rule_id (a GUID), new_action, old_number and new_number (numbers) and subject_digest
    (16 hex digits), which normalize validates."""
    if (new or "").lower().startswith("default\\"):
        change = "default"  # the value went away and Defender shows its default: the data is the value now in effect
    else:
        change = "removed" if not new and old else "set"
    fields = {"change": change}
    data = value_data(setting)[1]
    name = setting_name(setting)
    if name is None:
        fields["setting_class"] = "other"
        return fields
    for fragment, setting_class, kind, how in DEFENDER_SETTINGS:
        if name.startswith(fragment) if fragment.endswith("\\") else name == fragment:
            break
    else:
        fields.update(setting_class="other", subject_digest=sha(("name:" + name).encode())[:16])
        return fields
    fields["setting_class"] = setting_class
    claimed(fields, "exclusion_kind", kind)
    rest = name[len(fragment):]
    # What changed, for grouping: a path exclusion and the temporary paths in it share their folder's digest.
    fields["subject_digest"] = sha(subject_text(kind, how, name, rest).encode())[:16]
    if setting_class == "exclusion":
        if how == "name":
            fields["exclusion_shape"] = exclusion_shape(kind, rest)
        elif how == "folder":
            fields["exclusion_shape"] = exclusion_shape("path", rest.replace("/", "\\").rpartition("\\")[0])
        elif how == "list":
            shapes = {exclusion_shape(kind, part.strip()) for part in (data or "").lower().split("|") if part.strip()}
            fields["exclusion_shape"] = min(shapes, key=SHAPES.index, default="other")
        else:
            fields["exclusion_shape"] = "other"
    elif how == "rule":
        claimed(fields, "rule_id", rest)
        if change == "set":
            claimed(fields, "new_action", data)
    elif how == "number":
        if not (new or "").lower().startswith("n/a\\"):
            claimed(fields, "new_number", value_data(new)[1])
        if old and not old.lower().startswith("n/a\\"):
            if setting_name(old) == name:
                claimed(fields, "old_number", value_data(old)[1])
            else:  # the old text is about another setting: its number is no old value of this one
                fields["old_number"] = "another setting"  # a text events.field refuses, so normalize flags old_number
    elif how:
        number = None
        if change in {"set", "default"} and data and re.fullmatch(r"(?:[0-9]{1,20}|0[xX][0-9a-fA-F]{1,16})", data):
            number = int(data, 16 if data[:2].lower() == "0x" else 10)
        if number is None:
            fields["switched_off"] = "unknown"
        elif how == "spynet":
            fields["switched_off"] = "yes" if number == 0 else "no"
        else:  # a number other than 0 or 1 says neither
            fields["switched_off"] = {"disable": {1: "yes", 0: "no"}, "allow": {0: "yes", 1: "no"}}[how].get(number, "unknown")
    return fields


def scan(text):
    """System values of one event that may not parse; each is validated before use."""
    return {name: m.group(1) for name, pattern in NATIVE if (m := re.search(pattern, text))}


def rejected(data, reason, cfg, key, native, number, *, source=None, epoch=None, capture=None, size=None):
    """An undecodable event as a gap entry: locator, time, length and digest, never the raw text."""
    fields = {"state": "degraded", "reason": reason[:200]}
    if data or size is not None:
        fields["bytes"] = len(data) if size is None else size
    if data:
        fields["sha256"] = sha(data)
    if source:
        fields["source"] = source
    for name in ("record", "event_id"):
        if re.fullmatch(r"[0-9]{1,20}", native.get(name) or ""):
            fields["native_" + name] = native[name]
    if native.get("channel") in OWNER or native.get("channel") == "System":
        fields["channel"] = native["channel"]
    try:
        occurred = timestamp(native["time"]) if native.get("time") else None
    except Invalid:
        occurred = None  # The time is optional evidence; the entry still records the event.
    ev = {"key": key, "class": "health", "action": "input_rejected", "basis": "unknown",
          "source": source or "import", "record": fields.get("native_record", str(number)), "occurred": occurred,
          "config": cfg.revision, "fields": fields}
    if epoch:
        ev["epoch"] = epoch
    if capture:
        ev["capture"] = capture
    return ev


def read_xml(path: Path, epoch, cfg, host=None, boot=None):
    ident(epoch)
    # Only UTF-8 exports are accepted; bound resource use before parsing.
    with path.open("rb") as stream:
        data = stream.read(8 * 1024 * 1024 + 1)
    if len(data) > 8 * 1024 * 1024:
        raise Invalid("XML export exceeds 8 MiB")
    yield from decode_xml(data, epoch, cfg, host, boot)


def reason_of(exc):
    # Invalid messages are fixed text; other messages can quote the rejected value.
    return str(exc) if isinstance(exc, Invalid) else type(exc).__name__


def decode_xml(data, epoch, cfg, host=None, boot=None, *, capture="saved-windows-xml", owner=None):
    try:
        text = data.decode("utf-8-sig", "surrogatepass")  # A live rendering carries lone UTF-16 surrogates this way.
    except UnicodeDecodeError:
        text = data.decode("utf-8-sig", "surrogateescape")  # A saved file that is not UTF-8 keeps its bytes.
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise Invalid("unsupported XML declaration")
    try:
        root = ET.fromstring(shield(text))
    except ET.ParseError as exc:
        raise Invalid("invalid Windows event XML") from exc
    if root.tag == NS + "Event":
        nodes = [root]
    elif root.tag in ("Events", NS + "Events"):
        nodes = list(root)
    else:
        raise Invalid("unexpected Windows XML root")
    file_id = sha(data)
    for number, node in enumerate(nodes, 1):
        system = None
        try:
            if node.tag != NS + "Event":
                raise Invalid("unexpected XML child")
            system = node.find(NS + "System")
            if system is None:
                raise Invalid("missing event system")
            provider = system.find(NS + "Provider")
            created = system.find(NS + "TimeCreated")
            if provider is None or created is None:
                raise Invalid("missing event identity")
            code = system.findtext(NS + "EventID")
            source = PROVIDERS.get((provider.get("Name"), system.findtext(NS + "Channel")))
            if (provider.get("Name"), system.findtext(NS + "Channel"), code) == (EVENTLOG, "System", "104"):
                cleared = [e.text for e in node.iter() if e.tag.rpartition("}")[2] == "Channel" and e.text
                           and e.text != "System"]
                source = OWNER.get(cleared[0]) if len(cleared) == 1 else None
                if source is None or (owner and source != owner):
                    continue  # Another channel's clear: its own subscription records it.
            values = {}
            positional = []
            for item in node.findall(NS + "EventData/" + NS + "Data"):
                key = item.get("Name")
                if key is None:
                    positional.append(restore(item.text))
                    continue
                if key in values:
                    raise Invalid("duplicate event field")
                values[key] = restore(item.text)
            fields = {}
            if source == "appx" and code in {"400", "401"}:
                op = values.get("DeploymentOperation")
                fields.update(package=values.get("PackageFullName"), deployment_operation=op)
                if code == "401":
                    fields["error_code"] = values.get("ErrorCode")
                    code = "operation_failed"
                else:
                    code = "add_completed" if op == "1" else "operation_completed"
            if source == "codeintegrity":
                # The names a real 3076 carries first (seen in a lab export: "File Name", "Process Name", and the
                # policy's GUID as PolicyGUID; its PolicyID is not a GUID); the "...Buffer" spellings and PolicyID stay
                # as a fallback for other builds and older exports (UNVERIFIED).
                fields.update(path=values.get("File Name") or values.get("FileNameBuffer"),
                              image=values.get("Process Name") or values.get("ProcessNameBuffer"),
                              policy_id=values.get("PolicyGUID") or values.get("PolicyIdBuffer") or values.get("PolicyID"))
                correlation = system.find(NS + "Correlation")
                if correlation is not None:
                    fields["activity_id"] = correlation.get("ActivityID")
                fields["signature_count"] = values.get("TotalSignatureCount")
                # Microsoft Learn documents the events and tags but not the raw data names.
                # https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations
                # https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-tag-explanations
                # Seen in a lab export: 3076 carries "File Name", "Process Name", "SHA256 Hash" (the file's Authenticode
                # hash) and PolicyGUID; 3089 carries TotalSignatureCount, PublisherName, IssuerName (the names in the
                # signature's certificate: claims by the signer), VerificationError (tag page: 0 = signature verified),
                # PublisherTBSHash and IssuerTBSHash. TotalSignatureCount is a 3089 field only. Seen in real 3099 events:
                # PolicyGUID as a braced lower-case GUID, PolicyIdBuffer not a GUID. UNVERIFIED: 3077 (assumed as 3076),
                # and that PolicyGUID in events after wardbook's own policy is applied equals wardbook's policy id. A
                # "...Buffer" spelling is accepted as a fallback.
                if code in {"3076", "3077"}:
                    claimed(fields, "sha256", values.get("SHA256 Hash"))
                if code == "3089":
                    claimed(fields, "publisher", values.get("PublisherName") or values.get("PublisherNameBuffer"))
                    claimed(fields, "issuer", values.get("IssuerName") or values.get("IssuerNameBuffer"))
                    claimed(fields, "verification_error", values.get("VerificationError"))
                    # The certificates themselves: the hash of each certificate's to-be-signed part, which a copied name
                    # cannot fake. Data names seen in the lab export above.
                    claimed(fields, "publisher_tbs", values.get("PublisherTBSHash") or values.get("PublisherTbsHash"))
                    claimed(fields, "issuer_tbs", values.get("IssuerTBSHash") or values.get("IssuerTbsHash"))
            if source == "applocker":
                fields["path"] = values.get("FilePath") or values.get("FileName")
            if source == "sysmon" and code == "1":
                digest = re.search(r"(?:^|,)SHA256=([a-f0-9]{64})(?:,|$)", values.get("Hashes") or "", re.I)
                if digest:
                    fields["sha256"] = digest[1]
                # Signature of the image, present only when Sysmon is configured to report it. UNVERIFIED: the Sysmon page
                # (https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) documents Signed/Signature/SignatureStatus
                # for events 6 and 7 only, and shows no signature data for event 1; the names are taken from those events.
                # Sysmon's text, never proof of identity: only signature_status == "Valid" says Sysmon found it valid.
                claimed(fields, "signer_claimed", values.get("Signature"))
                claimed(fields, "signature_status", values.get("SignatureStatus"))
                claimed(fields, "signed_claimed", values.get("Signed"))
            if source == "security":
                fields["filter_origin"] = values.get("FilterOrigin")
                fields["rule_id"] = values.get("RuleId")
                if code == "4719":  # data names seen on the test machine (job 1946): no RuleId; these two say what changed
                    fields.update(subcategory_guid=values.get("SubcategoryGuid"),
                                  audit_policy_changes=values.get("AuditPolicyChanges"))
            if source in {"powershell", "powershellcore"} and code == "4104":
                fields.update(script_id=values.get("ScriptBlockId"), part=values.get("MessageNumber"),
                              parts=values.get("MessageTotal"))
                writer = system.find(NS + "Execution")
                if writer is not None and (writer.get("ProcessID") or "").isdigit():
                    fields["pid"] = int(writer.get("ProcessID"))
            if source == "defender" and code in {"1006", "1008", "1015", "1116", "1117", "1118", "1119", "1160"}:
                fields.update(threat_id=values.get("Threat ID"), action_id=values.get("Action ID"),
                              error_code=values.get("Error Code"))
                # What Defender says it found, where, and what it did: text Defender writes from the file it judged, so
                # hostile (normalize bounds it and keeps anything abnormal only as an escaped stand-in).
                # Documented (https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus):
                # 1116 and 1117 carry Name (threat name), ID, Severity (Low, Moderate, High, Severe), Path (file path) and,
                # for 1117, Action (Clean, Quarantine, Remove, Allow, User defined, No action, Block). The page documents
                # these message labels only. Data names UNVERIFIED: "Threat Name", "Severity Name", "Action Name" and
                # "Path" are taken from exported events, as "Threat ID", "Action ID" and "Error Code" above are; so is the
                # Path form (see events.RESOURCE). Only file resources reach the journal: see defender_resources.
                claimed(fields, "threat_name", values.get("Threat Name"))
                claimed(fields, "severity_name", values.get("Severity Name"))
                claimed(fields, "action_name", values.get("Action Name"))
                files, other = defender_resources(values.get("Path"))
                claimed(fields, "threat_path", files)
                claimed(fields, "threat_other", other)
            if source == "defender" and code in {"1121", "1122", "1123", "1124", "1125", "1126", "1127", "1128", "1129"}:
                fields["image"] = values.get("Process Name")
                if code in {"1121", "1122", "1129"}:
                    fields["rule_id"] = values.get("ID")
            if source == "msi" and code == "1033":
                if len(positional) < 4 or positional[3] is None or not positional[3].isdigit():
                    raise Invalid("missing MSI installation status")
                fields.update(package=positional[0], version=positional[1])
                code = "install_completed" if int(positional[3]) in {0, 1641, 3010} else "install_failed"
                # What the record says about its writer. None of it authenticates the writer.
                security, execution = system.find(NS + "Security"), system.find(NS + "Execution")
                fields["writer_sid"] = security.get("UserID") if security is not None else None
                if execution is not None and (execution.get("ProcessID") or "").isdigit():
                    fields["writer_pid"] = int(execution.get("ProcessID"))
                fields["provider_form"] = "manifest" if provider.get("Guid") else "classic"
            if source == "defender" and code in DEFENDER:
                fields["state"], fields["component"] = DEFENDER[code]
                code = "protection_state"
            elif source == "defender" and code in {"5007", "5013"}:
                fields["setting"] = values.get("New Value") or values.get("Old Value") or values.get("Value")
                if code == "5007":
                    fields["exclusion"] = "yes" if "\\exclusions\\" in (fields["setting"] or "").lower() else "no"
                    fields.update(defender_setting(values.get("New Value"), values.get("Old Value"), fields["setting"]))
                code = "config_changed" if code == "5007" else "tamper_blocked"
            if (source, code) in {("security", "1102"), ("sysmon", "16"), ("sysmon", "255")} or (
                    provider.get("Name") == EVENTLOG and code == "104" and source in CHANNELS):
                fields.update(source=source, state="unknown" if code == "16" else "degraded")
            elif (source, code) == ("sysmon", "4"):
                fields.update(source=source, state="healthy" if values.get("State") == "Started" else "degraded")
            for old, new in (("Image", "image"), ("Application", "image"), ("NewProcessName", "image"),
                             ("ProcessGuid", "process_guid"), ("ParentProcessGuid", "parent_guid"),
                             ("TargetFilename", "path"), ("DestAddress", "remote_ip")):
                if values.get(old):
                    fields[new] = values[old]
            if source == "security" and code == "4688":
                pid = values.get("NewProcessId")
                parent = values.get("ProcessId")
                if parent:
                    fields["parent_pid"] = int(parent, 16 if parent.lower().startswith("0x") else 10)
            else:
                pid = values.get("ProcessId") or values.get("ProcessID")
            if source == "security" and code == "4689":
                fields["image"] = values.get("ProcessName")
            if pid is not None:
                fields["pid"] = int(pid, 16 if pid.lower().startswith("0x") else 10)
            if source == "sysmon" and code == "15" and fields.get("path", "").lower().endswith(":zone.identifier"):
                for line in (values.get("Contents") or "").splitlines():
                    if line.startswith("HostUrl="):
                        fields["origin_url"] = line[len("HostUrl="):]
                        break
            if code in {"5156", "5157"}:
                fields["direction"] = {"%%14593": "outbound", "%%14592": "inbound",
                                       "Outbound": "outbound", "Inbound": "inbound"}.get(values.get("Direction"), "unknown")
                fields["protocol"] = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmp"}.get(values.get("Protocol"), "other")
                if values.get("DestPort") and values["DestPort"] != "-":
                    fields["remote_port"] = int(values["DestPort"])
            record = system.findtext(NS + "EventRecordID")
            if source in CHANNELS and system.findtext(NS + "Channel") != CHANNELS[source][1]:
                record = f"{system.findtext(NS + 'Channel')}.{record}"  # Another channel numbers its own records.
            ev = normalize({"os": "windows", "source": source, "epoch": epoch,
                            "record": record, "event": code, "host": host, "boot": boot,
                            "time": created.get("SystemTime"), "data": fields}, cfg)
            ev["capture"] = capture
            if source in {"msi", "defender", "appx", "codeintegrity", "powershell", "powershellcore"} or ev["class"] == "health":
                ev["native_event_id"] = system.findtext(NS + "EventID")
            yield ev
        except (ValueError, UnicodeError, OverflowError) as exc:
            native = {} if system is None else {
                "record": system.findtext(NS + "EventRecordID"), "event_id": system.findtext(NS + "EventID"),
                "channel": system.findtext(NS + "Channel"),
                "time": (system.find(NS + "TimeCreated").get("SystemTime")
                         if system.find(NS + "TimeCreated") is not None else None)}
            yield rejected(data if len(nodes) == 1 else b"", reason_of(exc), cfg, sha(canonical(["xml-rejected", file_id, number, cfg.revision])),
                           native, number, epoch=epoch if owner else None, capture=capture if owner else None,
                           source=owner)
