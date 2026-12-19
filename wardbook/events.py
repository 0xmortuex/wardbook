"""Adapters for saved source envelopes, with explicit field and event allowlists."""
from ipaddress import ip_address
import re
import uuid
from urllib.parse import urlsplit

from .codec import Invalid, canonical, parse, sha, timestamp

# Each entry names the question that this native evidence can answer.
MAP = {
    ("sysmon", "1"): ("executions", "process_start", "observed", ("image", "pid", "process_guid", "parent_guid", "sha256",
                                                                         "signer_claimed", "signature_status", "signed_claimed")),
    ("sysmon", "5"): ("process_lifecycle", "process_end", "observed", ("image", "pid", "process_guid")),
    ("security", "4688"): ("executions", "process_start", "observed", ("image", "pid", "parent_pid")),
    ("security", "4689"): ("process_lifecycle", "process_end", "observed", ("image", "pid")),
    ("auditd", "EXECVE"): ("executions", "process_start", "observed", ("image", "pid", "parent_pid")),
    ("sysmon", "11"): ("files", "file_created", "observed", ("path", "image", "process_guid")),
    ("sysmon", "15"): ("files", "stream_created", "observed", ("path", "image", "process_guid", "origin_url")),
    ("browser", "download_completed"): ("downloads", "download_completed", "observed", ("path", "origin_url")),
    ("security", "5156"): ("connections", "permit", "observed", ("direction", "remote_ip", "remote_port", "protocol", "image", "pid", "filter_origin")),
    ("security", "5157"): ("connections", "deny", "observed", ("direction", "remote_ip", "remote_port", "protocol", "image", "pid", "filter_origin")),
    ("nftables", "decision"): ("connections", "filter_decision", "observed", ("direction", "decision", "remote_ip", "remote_port", "protocol")),
    ("msi", "11707"): ("installs", "install_success", "observed", ("package", "version")),
    ("msi", "install_completed"): ("installs", "install_success", "observed", ("package", "version")),
    ("msi", "install_failed"): ("installer_failures", "install_failed", "observed", ("package", "version")),
    ("appx", "deployment_success"): ("installs", "install_success", "observed", ("package", "version")),
    ("appx", "add_completed"): ("installs", "package_add_completed", "reported", ("package", "deployment_operation")),
    ("appx", "operation_completed"): ("software_changes", "deployment_completed", "reported", ("package", "deployment_operation")),
    ("appx", "operation_failed"): ("installer_failures", "deployment_failed", "reported", ("package", "deployment_operation", "error_code")),
    ("codeintegrity", "3076"): ("application_control", "would_block", "observed", ("path", "image", "policy_id", "activity_id", "sha256")),
    ("codeintegrity", "3089"): ("application_control", "signature_information", "reported",
                                ("activity_id", "signature_count", "publisher", "issuer", "verification_error",
                                 "publisher_tbs", "issuer_tbs")),
    ("codeintegrity", "3004"): ("application_control", "driver_integrity_failure", "observed", ("path",)),
    ("codeintegrity", "3077"): ("application_control", "blocked", "observed", ("path", "image", "policy_id", "activity_id", "sha256")),
    ("codeintegrity", "3099"): ("application_control", "policy_loaded", "observed", ("policy_id",)),
    # Data names UNVERIFIED for 3033/3063/3065/3066/3087: assumed as for 3004/3076/3077; rows 11.8 and 11.9 export real events.
    # https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection
    # https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement
    ("codeintegrity", "3033"): ("application_control", "signing_level_blocked", "observed", ("path", "image")),
    ("codeintegrity", "3063"): ("application_control", "shared_section_blocked", "observed", ("path", "image")),
    ("codeintegrity", "3065"): ("application_control", "shared_section_would_block", "observed", ("path", "image")),
    ("codeintegrity", "3066"): ("application_control", "signing_level_would_block", "observed", ("path", "image")),
    ("codeintegrity", "3087"): ("application_control", "memory_integrity_incompatible", "observed", ("path",)),
    ("dpkg", "installed"): ("installs", "install_success", "observed", ("package", "version")),
    ("inventory", "appeared"): ("installs", "package_appeared", "inferred", ("package", "version", "interval_start", "scope")),
    ("inventory", "changed"): ("software_changes", "package_changed", "inferred",
                               ("package", "version", "previous_version", "interval_start", "scope")),
    ("inventory", "disappeared"): ("software_changes", "package_disappeared", "inferred",
                                   ("package", "version", "interval_start", "scope")),
    ("health", "coverage"): ("health", "coverage", "observed", ("source", "state", "interval_start", "interval_end")),
    ("defender", "protection_state"): ("protection", "state_observed", "observed", ("state", "component")),
    ("defender", "config_changed"): ("protection", "config_changed", "observed",
                                     ("setting", "exclusion", "change", "setting_class", "exclusion_kind", "exclusion_shape",
                                      "rule_id", "new_action", "switched_off", "old_number", "new_number", "subject_digest")),
    ("defender", "tamper_blocked"): ("protection", "tamper_blocked", "observed", ("setting",)),
}
for _source in ("powershell", "powershellcore"):
    MAP[_source, "4104"] = ("scripts", "script_block_recorded", "observed", ("script_id", "part", "parts", "pid"))
for _code in ("8029", "8036", "8040"):
    MAP["applocker", _code] = ("application_control", "blocked", "observed", ("path",))
MAP["security", "4719"] = ("policy", "audit_policy_changed", "observed", ("subcategory_guid", "audit_policy_changes"))
for _code in ("4946", "4947", "4948", "4949", "4950", "4954"):
    MAP["security", _code] = ("policy", "firewall_changed", "observed", ("rule_id",))
MAP["defender", "5004"] = ("protection", "config_changed", "observed", ("setting",))
for _code, _action in {
    "1116": "threat_detected", "1117": "threat_action_reported", "1118": "threat_action_failed",
    "1119": "threat_action_critically_failed",
    "1006": "threat_detected", "1008": "threat_action_failed", "1015": "suspicious_behavior", "1160": "pua_reported",
}.items():
    MAP["defender", _code] = ("malware", _action, "reported", ("threat_id", "action_id", "error_code", "threat_name",
                                                                "severity_name", "action_name", "threat_path",
                                                                "threat_other"))
for _code, _action in {
    "1121": "asr_blocked", "1122": "asr_audited", "1129": "asr_warn_overridden",
    "1123": "controlled_folder_blocked", "1124": "controlled_folder_audited",
    "1127": "disk_sector_blocked", "1128": "disk_sector_audited",
    "1125": "network_protection_audited", "1126": "network_protection_blocked",
}.items():
    MAP["defender", _code] = ("protection", _action, "observed", ("rule_id", "image"))
# Evidence that a source was cleared, stopped or reconfigured. Each is a gap in the coverage views.
TAMPER = {("security", "1102"): "log_cleared", ("sysmon", "104"): "log_cleared", ("msi", "104"): "log_cleared",
          ("defender", "104"): "log_cleared", ("sysmon", "4"): "collector_state_changed",
          ("sysmon", "16"): "collector_config_changed", ("sysmon", "255"): "collector_error",
          ("auditd", "CONFIG_CHANGE"): "collector_config_changed", ("auditd", "DAEMON_END"): "collector_stopped"}
TAMPER.update({(source, "104"): "log_cleared" for source in ("appx", "codeintegrity", "powershell", "powershellcore")})
MAP.update({key: ("health", action, "observed", ("source", "state")) for key, action in TAMPER.items()})
# The Application log accepts classic events from ordinary writers. MSI outcomes are claims, not observations.
PROVENANCE = ("writer_sid", "writer_pid", "provider_form")
for _key in (("msi", "install_completed"), ("msi", "install_failed")):
    _kind, _action, _, _allowed = MAP[_key]
    MAP[_key] = (_kind, _action, "reported", _allowed + PROVENANCE)
NATIVE_OS = {"sysmon": "windows", "security": "windows", "msi": "windows", "appx": "windows",
             "defender": "windows", "auditd": "linux", "nftables": "linux", "dpkg": "linux"}
NATIVE_OS.update(dict.fromkeys(("codeintegrity", "applocker", "powershell", "powershellcore"), "windows"))
ENUMS = {"direction": {"outbound", "inbound", "unknown"}, "decision": {"permit", "deny"},
         "protocol": {"tcp", "udp", "icmp", "other"},
         "state": {"healthy", "disabled", "degraded", "unknown", "unavailable", "enabled"},
         "provider_form": {"classic", "manifest"}, "component": {"realtime", "antispyware", "antivirus"},
         "exclusion": {"yes", "no"}, "change": {"set", "removed", "default"},
         "setting_class": {"exclusion", "asr_rule", "realtime", "behavior", "ioav", "script_scan", "cloud",
                           "network_protection", "cfa", "pua", "tamper", "cloud_level", "other"},
         "exclusion_kind": {"path", "extension", "process", "ip", "temporary_path"},
         "exclusion_shape": {"drive_root", "user_folder", "risky_extension", "other"},
         "switched_off": {"yes", "no", "unknown"}}
REQUIRED = {"connections": {"direction"}, "installs": {"package"}, "downloads": {"path"},
            "files": {"path"}, "health": {"source", "state"}}
SALVAGE = {"image", "path", "setting", "package", "version",
           "signer_claimed", "signature_status", "publisher", "issuer",
           "threat_name", "severity_name", "action_name", "threat_path"}  # Text an attacker can shape; kept escaped, never dropped.
# Signature text comes from the program's author (certificate names) or from a local Sysmon configuration. It is a claim.
# Longer than its cap, or not printable: salvaged (escaped, cut at CAP, native length and digest kept, field flagged).
CLAIM_CAP = {"signer_claimed": 256, "publisher": 256, "issuer": 256, "signature_status": 64}
# Defender's threat text (windows_xml.py): the same treatment. A path is a whole resource list (several files), so longer.
DEFENDER_CAP = {"threat_name": 256, "severity_name": 64, "action_name": 64, "threat_path": 2048}
# Defender's resource list (the 1116/1117 Path). UNVERIFIED form: resources separated by ";", each "<kind>:_<value>".
# Only a ";" followed by a kind prefix separates resources: ":" cannot occur in an NTFS name component, so a ";" inside a
# file name never does. Only file and containerfile resources are kept (threat_path); every other resource (a process, a
# web file with its URL, a command line, a registry key) is reduced to its kind and counted (threat_other), never its text.
RESOURCE = re.compile(r";\s*(?=[A-Za-z]{1,32}:_)")
FILE_KINDS = ("file", "containerfile")
RESOURCE_KINDS = ("process", "webfile", "regkey", "regkeyvalue", "service", "startup", "behavior", "cmdline", "amsi",
                  "wmi", "other")  # UNVERIFIED names; any other kind is counted as "other"


def split_resources(value):
    """[(resource text, after an archive member)] of a Defender resource list, in order. The one split rule, shared by
    windows_xml.defender_resources and alerts.resources so that both always agree.

    Split at every events.RESOURCE, never merged back: a resource of a kind that is not a file never joins a file's
    text, whatever its kind is called (the kind names are UNVERIFIED). A file inside an archive ("->") has a name from
    the archive, which can hold ";" and ":", so a name holding ";<letters>:_" is cut there (accepted). Every resource
    after the first archive member in the list is marked: it may be part of that member's name, not a separate file."""
    out, member = [], False
    for text in RESOURCE.split(value):
        out.append((text, member))
        member = member or "->" in text
    return out
CAP = 1024


def ident(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise Invalid("invalid source identifier")
    return value


def generation(epoch, number):
    """The epoch for an automatically detected source generation (rotation, truncation, clear)."""
    ident(epoch)
    if number == 0:
        return epoch
    base = epoch if len(epoch) <= 100 else sha(epoch.encode())[:40]
    return ident(f"{base}:g{number}")


def native_bytes(value):
    try:
        return value.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return value.encode("utf-8", "surrogatepass")


def flag(fields, key):
    fields["abnormal"] = ",".join(sorted(set(filter(None, fields.get("abnormal", "").split(","))) | {key}))


def escaped(value):
    """Printable text, \\\\ for a backslash and \\x{HEX} for any other character: distinct inputs never share a form.
    Cut at the cap on a whole escape, so the stored text is the exact escape of a prefix."""
    out, size = [], 0
    for c in value:
        piece = "\\\\" if c == "\\" else c if c.isprintable() else f"\\x{{{ord(c):x}}}"
        if size + len(piece) > CAP:
            break
        out.append(piece)
        size += len(piece)
    return "".join(out)


def salvage(key, value, fields):
    """Keep an abnormal value as an escaped, bounded stand-in with its native length and digest."""
    raw = native_bytes(value)
    fields[key] = escaped(value)
    fields[key + "_bytes"] = len(raw)
    fields[key + "_sha256"] = sha(raw)
    flag(fields, key)


def field(key, value):
    if key == "sha256":
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            raise Invalid("invalid process hash")
        return value.lower()
    if key in {"publisher_tbs", "issuer_tbs"}:  # hash of the certificate's to-be-signed part: SHA-1/256/384/512, hex
        if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{96}|[0-9a-fA-F]{128})", value):
            raise Invalid("invalid certificate hash")
        return value.lower()
    if key == "signature_count":
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,5}", value):
            raise Invalid("invalid signature count")
        return int(value)
    if key == "verification_error":
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,5}", value):
            raise Invalid("invalid verification error")
        return value
    if key == "signed_claimed":
        if not isinstance(value, str) or value.lower() not in {"true", "false"}:
            raise Invalid("invalid signed claim")
        return value.lower()
    if key in {"threat_id", "action_id", "part", "parts", "deployment_operation", "error_code"}:
        if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9]{1,20}|0[xX][0-9a-fA-F]{1,16})", value):
            raise Invalid("invalid native numeric identifier")
        return value.lower()
    if key == "new_action":  # an ASR rule's action from a Defender 5007 value (windows_xml.DEFENDER_SETTINGS): 0 to 6
        if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9]{1,20}|0[xX][0-9a-fA-F]{1,16})", value):
            raise Invalid("invalid rule action")
        action = int(value, 16 if value[:2].lower() == "0x" else 10)
        if not 0 <= action <= 6:
            raise Invalid("invalid rule action")
        return action
    if key in {"old_number", "new_number"}:  # a Defender 5007 DWORD (windows_xml.defender_setting): 0 to 4294967295
        # Only "0x" and 1 to 8 hex digits, the DWORD form; decimal text is string data, never read as a number.
        if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]{1,8}", value):
            raise Invalid("invalid setting number")
        return int(value, 16)
    if key == "subject_digest":  # what a Defender 5007 changed, as a digest (windows_xml.defender_setting); not a path
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{16}", value):
            raise Invalid("invalid subject digest")
        return value
    if key == "threat_other":  # kinds and counts only, as windows_xml.defender_resources writes them
        kind = "(?:" + "|".join(RESOURCE_KINDS) + ")"
        if not isinstance(value, str) or not re.fullmatch(rf"{kind}:[0-9]{{1,4}}(?:,{kind}:[0-9]{{1,4}}){{0,15}}", value):
            raise Invalid("invalid resource kinds")
        return value
    if key in {"script_id", "policy_id", "rule_id", "activity_id", "subcategory_guid"}:
        if not isinstance(value, str):
            raise Invalid("expected a native GUID")
        return str(uuid.UUID(value))
    if key in {"pid", "parent_pid", "remote_port", "writer_pid"}:
        maximum = 65535 if key == "remote_port" else 2**32 - 1
        if type(value) is not int or not 0 <= value <= maximum:
            raise Invalid("invalid numeric field")
        return value
    if not isinstance(value, str) or not 0 < len(value) <= 2048 or any(ord(c) < 32 for c in value):
        raise Invalid("invalid text field")
    value.encode("utf-8", errors="strict")
    if key in CLAIM_CAP and (len(value) > CLAIM_CAP[key] or not value.isprintable()):
        raise Invalid("signature text out of bounds")
    if key in DEFENDER_CAP and (len(value) > DEFENDER_CAP[key] or not value.isprintable()):
        raise Invalid("Defender text out of bounds")
    if key == "origin_url":
        url = urlsplit(value)
        if url.scheme not in ("https", "http") or not url.hostname:
            raise Invalid("unsupported origin")
        return url.hostname.lower()
    if key in ENUMS and value not in ENUMS[key]:
        raise Invalid("unknown enumeration")
    if key == "remote_ip":
        return str(ip_address(value))
    if key.startswith("interval_"):
        return timestamp(value)
    if key in {"process_guid", "parent_guid", "source"}:
        return ident(value.strip("{}"))
    if key == "writer_sid" and not re.fullmatch(r"S-1-[0-9]+(?:-[0-9]+){1,14}", value):
        raise Invalid("invalid security identifier")
    if key in {"image", "path"} and ("?" in value or "://" in value):
        raise Invalid("expected a file path")
    return value


def normalize(doc, cfg):
    if not isinstance(doc, dict):
        raise Invalid("expected a source envelope")
    os_name, source, epoch, locator, code = (ident(doc.get(k)) for k in ("os", "source", "epoch", "record", "event"))
    if os_name not in ("windows", "linux") or cfg.profile not in ("fixture", os_name):
        raise Invalid("foreign OS profile")
    if source not in cfg.channels or NATIVE_OS.get(source, os_name) != os_name:
        raise Invalid("source unavailable in profile")
    spec = MAP.get((source, code))
    if not spec:
        raise Invalid("unsupported source event")
    kind, action, basis, allowed = spec
    body = doc.get("data")
    if not isinstance(body, dict):
        raise Invalid("expected event fields")
    fields = {}
    for key in allowed:
        if body.get(key) is not None:
            try:
                fields["origin_host" if key == "origin_url" else key] = field(key, body[key])
            except ValueError:
                if key in {"script_id", "policy_id", "rule_id", "subcategory_guid", "threat_id", "action_id", "error_code", "part", "parts",
                           "deployment_operation", "sha256", "activity_id", "signature_count", "verification_error", "signed_claimed",
                           "publisher_tbs", "issuer_tbs", "threat_other", "new_action", "old_number", "new_number",
                           "subject_digest"}:
                    flag(fields, key)
                    continue
                if key not in SALVAGE or not isinstance(body[key], str) or not body[key]:
                    raise
                salvage(key, body[key], fields)
    if not REQUIRED.get(kind, set()) <= fields.keys():
        raise Invalid("missing required evidence")
    if (source, code) in {("codeintegrity", "3076"), ("codeintegrity", "3077")} and "path" not in fields:
        flag(fields, "path_missing")  # kept, but marked: a would-block or block with no file named is a gap to see
    if kind == "executions" and not ({"image", "pid", "process_guid"} & fields.keys()):
        raise Invalid("missing process identity")
    if kind == "health":
        if fields["source"] not in cfg.channels or (source == "health" and (
                {"interval_start", "interval_end"} - fields.keys() or fields["interval_start"] > fields["interval_end"])):
            raise Invalid("invalid coverage interval")
        if fields["state"] == "enabled":
            raise Invalid("expected coverage state")
    original_time = doc.get("time")
    occurred = timestamp(original_time)
    if source == "inventory" and ("interval_start" not in fields or fields["interval_start"] > occurred):
        raise Invalid("invalid inventory interval")
    if source == "nftables" and "decision" not in fields:
        raise Invalid("missing network decision")
    if source == "sysmon" and code == "15" and "origin_host" in fields and fields["path"].lower().endswith(":zone.identifier"):
        kind, action, basis = "downloads", "possible_download", "inferred"
    host, boot = doc.get("host"), doc.get("boot")
    if host is not None or boot is not None:
        ident(host)
        ident(boot)
    locator_key = [os_name, source, epoch, locator]
    if host is not None:
        locator_key.extend([host, boot])
    return {"key": sha(canonical(locator_key)), "os": os_name, "source": source, "epoch": epoch,
            "host": host, "boot": boot,
            "record": locator, "event": code, "occurred": occurred, "original_time": original_time,
            "class": kind, "action": action, "basis": basis, "fields": fields, "capture": "saved-envelope",
            "config": cfg.revision, "adapter": "1", "redaction": "1", "raw": "not-retained"}


def read_input(path, cfg):
    import hashlib
    with path.open("rb") as stream:
        number = 0
        while line := stream.readline(cfg.limit + 1):
            number += 1
            try:
                if len(line) > cfg.limit:
                    digest = hashlib.sha256(line)
                    while not line.endswith(b"\n"):
                        line = stream.readline(cfg.limit + 1)
                        if not line:
                            break
                        digest.update(line)
                    fingerprint = digest.hexdigest()
                    raise Invalid("line exceeds configured limit")
                fingerprint = sha(line)
                yield normalize(parse(line), cfg)
            except (ValueError, UnicodeError, RecursionError, OverflowError):
                # Never persist raw rejected text or exceptions containing it.
                yield {"key": sha(canonical(["reject", fingerprint, str(number), cfg.revision])),
                       "class": "health", "action": "input_rejected", "basis": "unknown",
                       "source": "import", "record": str(number), "occurred": None,
                       "config": cfg.revision, "fields": {"state": "degraded"}}


DEFENDER_RULES = {"protection_state": "defender-state-v1", "config_changed": "defender-config-v1",
                  "tamper_blocked": "defender-tamper-v1"}


NATIVE_SIGNALS = {
    ("codeintegrity", "3077"): "app-control-block-v1",
    ("defender", "1116"): "defender-threat-v1",
    ("defender", "1118"): "defender-action-failure-v1",
    ("defender", "1119"): "defender-action-failure-v1",
    ("defender", "1121"): "asr-block-v1",
    ("defender", "1123"): "controlled-folder-block-v1",
    ("defender", "1127"): "controlled-folder-block-v1",
    ("defender", "1129"): "asr-override-v1",
}


def rule_result(event):
    rule = DEFENDER_RULES.get(event.get("event")) if event["source"] == "defender" else None
    rule = rule or NATIVE_SIGNALS.get((event["source"], event.get("event")))
    if not rule:
        return None
    if event["event"] == "protection_state":
        verdict = {"disabled": "match", "enabled": "no_match"}.get(event["fields"].get("state"), "unevaluable")
    else:
        verdict = "match"
    return {"key": sha(canonical([rule, event["key"]])), "class": "detections",
            "action": verdict, "basis": "inferred", "source": "wardbook", "record": event["key"],
            "occurred": event["occurred"], "config": event["config"],
            "fields": {"rule": rule, "evidence": event["key"]}}
