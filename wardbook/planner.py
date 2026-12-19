"""Compare proposed owners and a saved guest state. No setting mutators."""
from pathlib import Path

from .codec import Invalid, parse, timestamp

SLOTS = {"process", "firewall", "dns", "malware", "integrity", "execution", "backup",
         "advisories", "audit", "disk"}
OWNERS = {
    "windows": {"process": "sysmon", "firewall": "windows-firewall", "dns": "windows-dns",
                "malware": "defender", "execution": "app-control", "disk": "bitlocker"},
    "linux": {"process": "auditd", "firewall": "nftables", "dns": "systemd-resolved",
              "malware": "clamav-scheduled", "execution": "apparmor", "disk": "luks2"},
}
SHARED = {"integrity": "wardbook", "backup": "restic-scheduled", "advisories": "osv-offline", "audit": "wardbook"}


def validate_profiles(profiles):
    if not isinstance(profiles, dict) or set(profiles) != set(OWNERS):
        raise Invalid("both supported OS profiles are required")
    for name, required in OWNERS.items():
        if profiles[name] != {**required, **SHARED}:
            raise Invalid("unknown, missing or conflicting capability owner")


def compare(path: Path, cfg):
    with path.open("rb") as src:
        raw = src.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise Invalid("snapshot exceeds 1 MiB")
    doc = parse(raw)
    if not isinstance(doc, dict) or set(doc) != {"os", "build", "captured", "owners"}:
        raise Invalid("invalid saved snapshot envelope")
    os_name = doc["os"]
    if not isinstance(os_name, str) or os_name not in OWNERS or cfg.profile not in {"fixture", os_name}:
        raise Invalid("snapshot OS is outside profile")
    captured = timestamp(doc["captured"])
    if not isinstance(doc["build"], str) or not doc["build"] or len(doc["build"]) > 80:
        raise Invalid("invalid snapshot build")
    observed = doc["owners"]
    if not isinstance(observed, dict) or not observed.keys() <= SLOTS:
        raise Invalid("unknown snapshot capability")
    rows = []
    for slot, target in sorted(cfg.profiles[os_name].items()):
        owners = observed.get(slot)
        if owners is None:
            state = "unknown"
        elif (not isinstance(owners, list) or not all(isinstance(x, str) and x and len(x) <= 80
                                                      for x in owners) or len(set(owners)) != len(owners)):
            raise Invalid("invalid owner evidence")
        elif not owners:
            state = "absent"
        elif owners == [target]:
            state = "expected"
        elif len(owners) > 1:
            state = "conflict"
        else:
            state = "different"
        rows.append({"slot": slot, "expected": target, "observed": owners, "state": state})
    return {"source": "saved snapshot", "os": os_name, "build": doc["build"], "captured": captured,
            "capabilities": rows, "ready_for_live_apply": False}
