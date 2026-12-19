"""Typed schedules in the same signed TOML document as the component pins."""
import re

from .codec import Invalid, timestamp

SPEC = {
    "backup": {"release_dir", "receipt_sha256", "repository", "repository_id", "password_file", "inputs"},
    "advisories": {"release_dir", "receipt_sha256", "inputs", "database_dir", "database_files", "database_as_of",
                   "max_database_age_hours"},
    "malware": {"scanner_sha256", "inputs", "database_dir", "database_files", "database_as_of", "max_database_age_hours"},
    "inventory": {"scope_id"},
    "integrity": {"root", "manifest", "signers"},
    "posture": set(),
}


def reserved_name(name):
    # Recognize Windows reserved components on every supported Python, including pre-3.13.
    device = name.split(".", 1)[0].rstrip(" ").upper()
    return (name.endswith((" ", ".")) or any(ord(c) < 32 or c in '<>:"/\\|?*' for c in name)
            or device in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
            or re.fullmatch(r"(?:COM|LPT)[0-9¹²³]", device) is not None)


def plain_path(value, profile):
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        return False
    if profile == "windows":
        # Drive-letter only: no UNC or device namespace, streams, trailing dots or spaces, or reserved device names.
        if not re.fullmatch(r"[A-Za-z]:\\[^/]*", value):
            return False
        parts = value[3:].split("\\") if value[3:] else []
        if any(reserved_name(p) for p in parts):
            return False
    else:
        if not value.startswith("/") or re.match(r"/(?:dev|proc|sys)(?:/|$)", value):
            return False
        parts = value[1:].split("/") if value[1:] else []
    return not any(p in {"", ".", ".."} for p in parts)


def validate_jobs(jobs, profiles, profile):
    if not isinstance(jobs, dict) or len(jobs) > 32:
        raise Invalid("expected at most 32 named jobs")
    for name, spec in jobs.items():
        if not re.fullmatch("[a-z][a-z0-9-]{0,47}", name) or not isinstance(spec, dict):
            raise Invalid("invalid job name or table")
        kind = spec.get("kind")
        if not isinstance(kind, str) or kind not in SPEC:
            raise Invalid("unknown job kind")
        if set(spec) != SPEC[kind] | {"kind", "interval_seconds", "timeout_seconds"}:
            raise Invalid(f"missing or unexpected options for job {name}")
        if profile not in {"windows", "linux"} or kind == "malware" and profile != "linux":
            raise Invalid("job requires a matching production profile")
        for key, low, high in (("interval_seconds", 60, 2678400), ("timeout_seconds", 1, 86400)):
            if type(spec[key]) is not int or not low <= spec[key] <= high:
                raise Invalid(f"invalid {key} for job {name}")
        if spec["timeout_seconds"] > spec["interval_seconds"]:
            raise Invalid("job timeout must fit its interval")
        if kind in {"backup", "advisories", "malware", "integrity"}:
            owner = {"backup": "restic-scheduled", "advisories": "osv-offline",
                     "malware": "clamav-scheduled", "integrity": "wardbook"}[kind]
            if not isinstance(profiles, dict) or not isinstance(profiles.get(profile), dict) or profiles[profile].get(kind) != owner:
                raise Invalid("job conflicts with the configured capability owner")
        if "inputs" in spec:
            inputs = spec["inputs"]
            if not isinstance(inputs, list) or not 1 <= len(inputs) <= 64 or not all(isinstance(p, str) for p in inputs):
                raise Invalid("expected between 1 and 64 input paths")
            if len(inputs) != len(set(inputs)):
                raise Invalid("duplicate job input path")
        paths = [spec[k] for k in ("release_dir", "repository", "password_file", "database_dir", "root", "manifest", "signers") if k in spec]
        for value in paths + spec.get("inputs", []):
            if not isinstance(value, str) or not plain_path(value, profile):
                raise Invalid(f"job {name} requires plain absolute local paths")
        digests = [spec[k] for k in ("receipt_sha256", "repository_id", "scanner_sha256") if k in spec]
        if "scope_id" in spec and not (isinstance(spec["scope_id"], str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", spec["scope_id"])):
            raise Invalid("invalid inventory scope ID")
        if "database_files" in spec:
            db = spec["database_files"]
            if not isinstance(db, dict) or not 1 <= len(db) <= 64:
                raise Invalid("expected a nonempty database pin map")
            pattern = r"osv-scalibr/[A-Za-z0-9_-]+/all\.zip" if kind == "advisories" else r"(?:main|daily|bytecode)\.(?:cvd|cld)"
            if not all(re.fullmatch(pattern, k) for k in db):
                raise Invalid("invalid database snapshot member")
            digests.extend(db.values())
            timestamp(spec["database_as_of"])
            age = spec["max_database_age_hours"]
            if type(age) is not int or not 1 <= age <= 8760:
                raise Invalid("invalid database freshness window")
        if any(not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v) for v in digests):
            raise Invalid("invalid SHA-256 or restic repository identity")
    return jobs
