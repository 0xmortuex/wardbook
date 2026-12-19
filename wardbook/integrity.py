"""Owner-signed baselines for explicitly selected files under one directory."""
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat

from . import config, journal
from .codec import Invalid, canonical, parse, sha, utc_now
from .events import ident

NAMESPACE = "wardbook-integrity-v1"
MAX_FILES = 4096
MAX_MANIFEST = 2 * 1024 * 1024


def relative_name(name):
    if not isinstance(name, str) or not name or len(name) > 2048:
        raise Invalid("invalid baseline file name")
    parts = name.split("/")
    if any(p in {"", ".", ".."} or p.endswith((" ", ".")) for p in parts):
        raise Invalid("use normalized relative file names")
    if any(c in name for c in '\\:*?"<>|') or any(ord(c) < 32 for c in name):
        raise Invalid("invalid character in baseline path")
    return PurePosixPath(name)


def measure(root, name):
    path = root
    for part in relative_name(name).parts:
        path = path / part
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise Invalid("link or reparse point in baseline path")
    if not stat.S_ISREG(info.st_mode):
        raise Invalid("baseline entry must be a regular file")
    # O_NONBLOCK prevents a racing FIFO replacement from blocking the reader on Unix.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        first = os.fstat(f.fileno())
        if not os.path.samestat(info, first) or not stat.S_ISREG(first.st_mode):
            raise Invalid("file replaced while opening")
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        last = os.fstat(f.fileno())
    if (first.st_size, first.st_mtime_ns, first.st_ctime_ns) != (last.st_size, last.st_mtime_ns, last.st_ctime_ns):
        raise Invalid("file changed while hashing")
    if not os.path.samestat(last, path.lstat()) or not path.resolve(strict=True).is_relative_to(root):
        raise Invalid("file replaced while hashing")
    return digest


def make_baseline(root, names, output, scope):
    root = root.resolve(strict=True)
    ident(scope)
    if not 1 <= len(names) <= MAX_FILES or len(set(names)) != len(names):
        raise Invalid("select between 1 and 4096 distinct files")
    files = {name: measure(root, name) for name in sorted(names)}
    raw = canonical({"schema": "wardbook-integrity-v1", "scope": scope, "files": files}) + b"\n"
    if len(raw) > MAX_MANIFEST:
        raise Invalid("baseline exceeds manifest size budget")
    with output.open("xb") as dst:
        dst.write(raw)
        dst.flush()
        os.fsync(dst.fileno())
    return {"manifest": str(output), "sha256": sha(raw), "files": len(files), "authority": "unsigned candidate"}


def check_baseline(journal_dir, root, manifest, signers, run_id, cfg):
    ident(run_id)
    root = root.resolve(strict=True)
    with manifest.open("rb") as f:
        raw = f.read(MAX_MANIFEST + 1)
    if len(raw) > MAX_MANIFEST:
        raise Invalid("baseline exceeds manifest size budget")
    config.signature(raw, str(manifest) + ".sig", signers, NAMESPACE)
    doc = parse(raw)
    if not isinstance(doc, dict) or doc.get("schema") != "wardbook-integrity-v1":
        raise Invalid("invalid integrity manifest")
    scope = ident(doc.get("scope"))
    files = doc.get("files")
    if not isinstance(files, dict) or not 1 <= len(files) <= MAX_FILES:
        raise Invalid("invalid baseline file list")
    for name, expected in files.items():
        relative_name(name)
        if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):
            raise Invalid("invalid baseline SHA-256")
    baseline = sha(raw)
    epoch_key = sha(canonical(["integrity", scope, run_id, baseline]))
    # A completed invocation is idempotent. An interrupted one starts a new observation
    # and leaves its partial findings in the journal under their original observation time.
    state = journal.inspect(journal_dir)
    if epoch_key in state.keys:
        return {"run": run_id, "status": "already recorded", "baseline_sha256": baseline}
    started = utc_now()
    counts = {key: 0 for key in ("matched", "changed", "missing", "unavailable")}
    def observations():
        for name, expected in sorted(files.items()):
            actual = None
            try:
                actual = measure(root, name)
                status = "matched" if actual == expected else "changed"
            except FileNotFoundError:
                status = "missing"
            except (OSError, Invalid):
                status = "unavailable"
            counts[status] += 1
            if status == "matched":
                continue
            yield {"key": sha(canonical([epoch_key, started, name])), "source": "integrity", "class": "integrity",
                   "action": status, "basis": "observed", "record": run_id, "occurred": started, "config": cfg.revision,
                   "fields": {"path": name, "scope": scope, "baseline_sha256": baseline,
                              "expected_sha256": expected, "observed_sha256": actual}}
        yield {"key": epoch_key, "source": "integrity", "class": "integrity", "action": "scan_completed",
               "basis": "observed", "record": run_id, "occurred": utc_now(), "config": cfg.revision,
               "fields": {"scope": scope, "baseline_sha256": baseline, "interval_start": started, **counts}}
    # Hash the selected files before acquiring the journal writer lock.
    result = journal.append(journal_dir, list(observations()), completed_key=epoch_key)
    if result.get("already_completed"):
        return {"run": run_id, "status": "already recorded", "baseline_sha256": baseline}
    return {"run": run_id, "baseline_sha256": baseline, **counts}
