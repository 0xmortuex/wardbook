"""Read native software registrations and reconcile two scoped observations."""
import os
from pathlib import Path
import platform
import subprocess
import tempfile

from . import journal
from .codec import Invalid, canonical, parse, sha, timestamp, utc_now
from .events import field, ident, normalize
from .windows_controls import powershell

MAX_SNAPSHOT = 32 * 1024 * 1024


def registry_packages(hive, view):
    import winreg
    path = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
    try:
        root = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | view)
    except FileNotFoundError:
        return {}
    entries = {}
    with root:
        for index in range(winreg.QueryInfoKey(root)[0]):
            key = winreg.EnumKey(root, index)
            with winreg.OpenKey(root, key, 0, winreg.KEY_READ | view) as entry:
                try:
                    name = winreg.QueryValueEx(entry, "DisplayName")[0]
                except FileNotFoundError:
                    continue
                try:
                    version = winreg.QueryValueEx(entry, "DisplayVersion")[0]
                except FileNotFoundError:
                    version = None
                entries[key.casefold()] = {"package": name, "version": version}
    return entries


def appx_packages():
    rows = powershell("$p=@(Get-AppxPackage | Select-Object PackageFamilyName,ResourceId,Name,@{n='Version';e={$_.Version.ToString()}},Architecture); "
                      "ConvertTo-Json -InputObject $p -Compress")
    found = {}
    for row in rows:
        key = "/".join([row["PackageFamilyName"], str(row["Architecture"]), row.get("ResourceId") or ""])
        name, versions = found.setdefault(key, (row["Name"], []))
        if name != row["Name"] or row["Version"] in versions:
            raise Invalid("ambiguous AppX registration")
        versions.append(row["Version"])
    # Windows keeps several versions of one framework package side by side. One entry lists them all, so that a version
    # that comes or goes is a change of that package and its key stays the one earlier snapshots used.
    return {key: {"package": name, "version": ", ".join(sorted(versions, key=lambda v: [int(n) for n in v.split(".")]))}
            for key, (name, versions) in found.items()}


def debian_packages():
    proc = subprocess.run(["/usr/bin/dpkg-query", "-W", "-f",
                           "${db:Status-Status}\t${binary:Package}\t${Version}\n"],
                          capture_output=True, check=True, timeout=60)
    entries = {}
    for line in proc.stdout.decode("utf-8").splitlines():
        status, package, version = line.split("\t")
        if status == "installed":
            entries[package] = {"package": package, "version": version}
    return entries


def validate_entries(entries):
    if not isinstance(entries, dict):
        raise Invalid("expected a map of software registrations")
    for key, row in entries.items():
        field("registration", key)
        if not isinstance(row, dict) or set(row) != {"package", "version"}:
            raise Invalid("invalid software registration")
        field("package", row["package"])
        if row["version"] is not None:
            field("version", row["version"])
    return entries


def snapshot_packages(output, scope_id):
    ident(scope_id)
    system = platform.system().lower()
    if system == "windows":
        import winreg
        readers = {"appx-current-user": appx_packages}
        for label, hive in (("machine", winreg.HKEY_LOCAL_MACHINE), ("current-user", winreg.HKEY_CURRENT_USER)):
            for arch, view in (("32", winreg.KEY_WOW64_32KEY), ("64", winreg.KEY_WOW64_64KEY)):
                readers[f"uninstall-{label}-{arch}"] = lambda h=hive, v=view: registry_packages(h, v)
    elif system == "linux":
        readers = {"dpkg": debian_packages}
    else:
        raise Invalid("package snapshots support Windows and dpkg-based Linux")
    doc = {"schema": "wardbook-packages-v1", "os": system, "scope_id": scope_id, "started": utc_now(), "sources": {}}
    for name, reader in readers.items():
        try:
            entries = validate_entries(reader())
            doc["sources"][name] = {"state": "observed", "entries": entries}
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
            doc["sources"][name] = {"state": "unavailable", "reason": type(exc).__name__}
    doc["finished"] = utc_now()
    raw = canonical(doc)
    if len(raw) > MAX_SNAPSHOT:
        raise Invalid("software snapshot exceeds size budget")
    # Publish a complete new file exclusively. Concurrent snapshots cannot replace one another.
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as temp:
        stage = Path(temp.name)
    try:
        with stage.open("wb") as data:
            data.write(raw)
            data.flush()
            os.fsync(data.fileno())
        os.link(stage, output)
    finally:
        stage.unlink(missing_ok=True)
    return {"output": str(output), "sha256": sha(raw),
            "sources": {name: value["state"] for name, value in doc["sources"].items()}}


def load_snapshot(path):
    with path.open("rb") as f:
        raw = f.read(MAX_SNAPSHOT + 1)
    if len(raw) > MAX_SNAPSHOT:
        raise Invalid("software snapshot exceeds size budget")
    doc = parse(raw)
    if not isinstance(doc, dict) or doc.get("schema") != "wardbook-packages-v1" or doc.get("os") not in {"windows","linux"}:
        raise Invalid("unsupported package snapshot")
    ident(doc.get("scope_id"))
    if timestamp(doc.get("started")) > timestamp(doc.get("finished")) or not isinstance(doc.get("sources"), dict):
        raise Invalid("invalid snapshot interval or sources")
    for name, source in doc["sources"].items():
        ident(name)
        if not isinstance(source, dict) or source.get("state") not in {"observed","unavailable"}:
            raise Invalid("invalid inventory source state")
        if source["state"] == "observed":
            validate_entries(source.get("entries"))
    return doc, sha(raw)


def reconcile_packages(root, previous, current, cfg):
    old, old_hash = load_snapshot(previous)
    new, new_hash = load_snapshot(current)
    if (old["scope_id"], old["os"]) != (new["scope_id"], new["os"]):
        raise Invalid("inventory snapshots must share their machine/account scope and OS")
    if timestamp(old["finished"]) > timestamp(new["started"]):
        raise Invalid("inventory snapshots overlap or are out of order")
    if "inventory" not in cfg.channels or cfg.profile not in {"fixture", new["os"]}:
        raise Invalid("inventory source unavailable in profile")
    epoch = new["scope_id"]
    def changes():
        for name in sorted(old["sources"].keys() | new["sources"].keys()):
            before, after = old["sources"].get(name, {}), new["sources"].get(name, {})
            if before.get("state") != "observed" or after.get("state") != "observed":
                yield {"key": sha(canonical(["inventory-gap", old_hash, new_hash, name])), "source": "inventory",
                       "record": name, "epoch": epoch, "class": "health", "action": "inventory_source_unavailable",
                       "basis": "observed", "occurred": new["finished"], "config": cfg.revision,
                       "fields": {"state": "degraded", "source": "inventory", "scope": name,
                                  "interval_start": old["started"], "interval_end": new["finished"]}}
                continue
            for key in sorted(after["entries"].keys() | before["entries"].keys()):
                prior, entry = before["entries"].get(key), after["entries"].get(key)
                if prior == entry:
                    continue
                action = "appeared" if prior is None else ("disappeared" if entry is None else "changed")
                fields = {**(entry or prior), "interval_start": old["started"], "scope": name}
                if prior and entry:
                    fields["previous_version"] = prior["version"]
                event = normalize({"os": new["os"], "source": "inventory", "epoch": epoch,
                                   "record": sha(canonical([old_hash, new_hash, name, key])), "event": action,
                                   "time": new["finished"], "data": fields}, cfg)
                event["capture"] = "package-snapshot-difference"
                yield event
    return journal.append(root, changes())
