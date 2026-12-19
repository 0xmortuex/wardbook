#!/usr/bin/env python3
"""Build a clean, publishable copy of this repository (standard library only).

Only git-tracked files that match ALLOW below are copied. Every exported file is
then scanned for private details. If anything is found, nothing is written and
the exit status is 1. The export is deterministic: same commit, same bytes.

Usage:
    python -B tools/make_public_export.py --dest <new-or-empty-folder> [--source <repo>]

Exit status: 0 = exported, 1 = scan findings (nothing written), 2 = bad usage or error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import posixpath
import subprocess
import sys
import urllib.parse
from pathlib import Path

# ---------------------------------------------------------------------------
# ALLOW-LIST. The one place that decides what may be published.
# An entry ending in "/" means "everything tracked under that folder".
# Any other entry means exactly that one file.
# ---------------------------------------------------------------------------
ALLOW = (
    "wardbook/",
    "tests/",
    "fixtures/",
    "panel/app/panel.html",
    "panel/app/Open-WardbookPanel.cmd",
    "panel/snapshot.schema.json",
    "panel/SNAPSHOT.md",
    "panel/samples/",
    "panel/tools/",
    "deploy/",
    "tools/",
    ".github/",
    "pyproject.toml",
    "MANIFEST.in",
    "wardbook.toml",
    ".gitattributes",
    # root documents
    "README.md",
    "THREAT-MODEL.md",
    "LIMITS.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "THIRD_PARTY.md",
    "LICENSE",
    "NOTICE",
    # design documents judged publishable after the privacy review and clean-up
    "design/app-control-audit.md",
    "design/checkpoint-delivery.md",
    "design/component-pairs.csv",
    "design/control-and-dependencies.md",
    "design/events-and-audit.md",
    "design/install.md",
    "design/phase-2-design.md",
    "design/posture.md",
    "design/resident-service.md",
    "design/retention.md",
    "design/scheduled-workers.md",
    "design/verification.md",
    "design/windows-controls.md",
)

# EXCLUDE always wins over ALLOW (belt and braces). Same entry convention,
# plus: a folder named "shots" at any depth is excluded.
EXCLUDE = (
    "recon/",
    "research/",
    ".local/",
    "fort" "ress-log.md",  # written in two pieces so this file does not match rule R5
    "STATUS-for-owner.md",
    "design/codex-handoff.md",
    "design/claude-handoff.md",
    "design/host-coexistence.md",
    "design/windows-test-vm.md",
    "design/protection-layers.md",
    "design/protection-layers-summary.md",
    "integration/",
    "panel/mock/",
)
EXCLUDED_DIR_NAMES = ("shots",)

# Optional private deny-list: one literal string per line, case-insensitive.
DENYLIST_RELPATH = "recon/publish-denylist.txt"

MANIFEST_NAME = "EXPORT-MANIFEST.json"

PUBLIC_GITIGNORE = """\
# Python
__pycache__/
*.py[cod]
*.egg-info/
build/
dist/
.pytest_cache/
.venv/
venv/

# wardbook runtime data
.wardbook*/
*.seg
*.pending
*.orphan
*.evtx
*.key
"""

# ---------------------------------------------------------------------------
# Built-in scan rules. Patterns are written so this file does not match them.
# ---------------------------------------------------------------------------
PLACEHOLDER_NAMES = {
    "owner", "u", "a", "b", "alice", "bob", "name", "you", "example", "public",
    "default", "all users", "someone", "me",
}
_NAME = r"([^\\/\s\"'|:*?<>]+|<[^>\s]*>)"
RE_WIN_PROFILE = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+" + _NAME, re.I)
RE_POSIX_HOME = re.compile(r"(?<![\w.])/(?:home|Users)/" + _NAME)
RE_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
EMAIL_OK_DOMAINS = ("example.com", "example.org", "example.net", "example.invalid")
RE_SESSION = re.compile(
    r"claude[.]ai|chatgpt[.]com/(?:share|c)/|chat[.]openai[.]com|Claude-Sess[i]on|session_[0-9A-Za-z]{16,}",
    re.I,
)
RE_FOLDER_PATH = re.compile(r"[\\/]fort(?:ress)\b|\bfort(?:ress)[\\/]|fort(?:ress)-log", re.I)
RE_FOLDER_NAME = re.compile(r"\bfort(?:ress)\b", re.I)

RULES = {
    "R1": "absolute user-profile path (Windows)",
    "R2": "absolute user-profile path (Linux/macOS)",
    "R3": "e-mail address",
    "R4": "session or chat link",
    "R5": "working-folder name used as a path",
    "R6": "old working-folder/project name",
    "L1": "relative Markdown link to a file that is not in the export (or leaves it)",
}

# Markdown links: inline [text](target "title"), and reference definitions [id]: target
RE_MD_INLINE = re.compile(r"\]\(\s*(<[^>]*>|[^)\s]*)(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)")
RE_MD_REFDEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(<[^>]*>|\S+)")
RE_FENCE = re.compile(r"^\s{0,3}(```|~~~)")
RE_URL_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*:")


class ExportError(Exception):
    pass


def git(source: Path, *args: str) -> bytes:
    try:
        r = subprocess.run(["git", "-C", str(source), *args], capture_output=True, check=False)
    except FileNotFoundError as e:
        raise ExportError("git was not found on PATH") from e
    if r.returncode != 0:
        raise ExportError(f"git {args[0]} failed: {r.stderr.decode('utf-8', 'replace').strip()}")
    return r.stdout


def matches(rel: str, entries) -> bool:
    return any(rel.startswith(e) if e.endswith("/") else rel == e for e in entries)


def is_allowed(rel: str) -> bool:
    if matches(rel, EXCLUDE):
        return False
    if any(part in EXCLUDED_DIR_NAMES for part in rel.split("/")[:-1]):
        return False
    return matches(rel, ALLOW)


def load_denylist(source: Path) -> list[tuple[int, str]]:
    path = source / DENYLIST_RELPATH
    if not path.is_file():
        return []
    out = []
    for text in path.read_text(encoding="utf-8").splitlines():
        text = text.strip()
        if text:
            out.append((len(out) + 1, text.lower()))
    return out


def scan_text(rel: str, data: bytes, deny) -> list[tuple[str, int, str]]:
    """Return (file, line, rule). Never returns matched text."""
    findings = []
    text = data.decode("utf-8", "replace")
    for n, line in enumerate(text.splitlines(), 1):
        hit = set()
        for m in RE_WIN_PROFILE.finditer(line):
            if m.group(1).lower() not in PLACEHOLDER_NAMES and not m.group(1).startswith("<"):
                hit.add("R1")
        for m in RE_POSIX_HOME.finditer(line):
            if m.group(1).lower() not in PLACEHOLDER_NAMES and not m.group(1).startswith("<"):
                hit.add("R2")
        for m in RE_EMAIL.finditer(line):
            local, _, domain = m.group(0).rpartition("@")
            if local.lower() == "noreply" or domain.lower() in EMAIL_OK_DOMAINS:
                continue
            hit.add("R3")
        if RE_SESSION.search(line):
            hit.add("R4")
        if RE_FOLDER_PATH.search(line):
            hit.add("R5")
        elif RE_FOLDER_NAME.search(line):
            hit.add("R6")
        low = line.lower()
        for num, needle in deny:
            if needle in low:
                hit.add(f"D{num}")
        for rule in sorted(hit):
            findings.append((rel, n, rule))
    # file names are scanned against the deny-list too
    low_rel = rel.lower()
    for num, needle in deny:
        if needle in low_rel:
            findings.append((rel, 0, f"D{num}"))
    return findings


def check_links(rel: str, data: bytes, exported) -> list[tuple[str, int, str]]:
    """Return (file, line, "L1") for each relative Markdown link in an exported .md file
    that points outside the export or at a file the export does not contain.
    Links with a scheme (https:, mailto:) and pure #anchors are not checked.
    Fenced code blocks are skipped. Never returns the link text."""
    if not rel.lower().endswith(".md"):
        return []
    findings = []
    base = posixpath.dirname(rel)
    fence = None
    for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
        m = RE_FENCE.match(line)
        if m:
            if fence is None:
                fence = m.group(1)
            elif m.group(1) == fence:
                fence = None
            continue
        if fence is not None:
            continue
        targets = [t.group(1) for t in RE_MD_INLINE.finditer(line)]
        ref = RE_MD_REFDEF.match(line)
        if ref:
            targets.append(ref.group(1))
        for target in targets:
            target = target.strip("<>")
            if not target or target.startswith("#") or RE_URL_SCHEME.match(target) or target.startswith("//"):
                continue
            path = urllib.parse.unquote(re.split(r"[#?]", target, maxsplit=1)[0]).replace("\\", "/")
            if not path:
                continue
            if path.startswith("/"):
                findings.append((rel, n, "L1"))
                continue
            resolved = posixpath.normpath(posixpath.join(base, path))
            if resolved == ".." or resolved.startswith("../"):
                findings.append((rel, n, "L1"))
            elif resolved in exported:
                continue
            elif path.endswith("/") and any(f.startswith(resolved + "/") for f in exported):
                continue
            else:
                findings.append((rel, n, "L1"))
    return findings


def blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def build_export(source: Path, dest: Path, include_untracked: bool = False) -> int:
    source = source.resolve()
    dest = dest.resolve()
    if dest == source or source in dest.parents:
        raise ExportError("--dest must not be inside --source")
    if dest.exists() and (not dest.is_dir() or any(dest.iterdir())):
        raise ExportError("--dest must not exist or must be an empty folder")

    commit = git(source, "rev-parse", "HEAD").decode().strip()
    commit_time = int(git(source, "show", "-s", "--format=%ct", "HEAD").decode().strip())
    head_blobs = {}
    for entry in git(source, "ls-tree", "-r", "-z", "HEAD").split(b"\0"):
        if entry:
            meta, _, name = entry.partition(b"\t")
            head_blobs[name.decode("utf-8")] = meta.split()[2].decode()

    tracked = [p.decode("utf-8") for p in git(source, "ls-files", "-z").split(b"\0") if p]
    if include_untracked:
        # Also take allow-listed files that exist but are not tracked yet (for a pre-commit check).
        untracked = git(source, "ls-files", "-z", "--others", "--exclude-standard")
        tracked += [p.decode("utf-8") for p in untracked.split(b"\0") if p]
    files: dict[str, bytes] = {}
    modified = []
    for rel in sorted(tracked):
        if not is_allowed(rel):
            continue
        data = (source / rel).read_bytes()
        files[rel] = data
        if head_blobs.get(rel) != blob_sha1(data):
            modified.append(rel)
    if ".gitignore" in files:
        raise ExportError(".gitignore must not be allow-listed; the export gets a fresh one")
    files[".gitignore"] = PUBLIC_GITIGNORE.encode("utf-8")

    # The deny-list is private and is never exported. Its absence means two different things:
    # in the private working repository (which has a recon/ folder) it is an error, because a
    # scan without it would silently pass; in a public checkout (no recon/ folder at all) it
    # is expected, and only the fixed rules apply, which the output says.
    deny_present = (source / DENYLIST_RELPATH).is_file()
    if not deny_present and (source / DENYLIST_RELPATH).parent.is_dir():
        raise ExportError(
            f"{DENYLIST_RELPATH} is missing although its folder exists; refusing to scan without it"
        )
    deny = load_denylist(source)
    findings = []
    for rel in sorted(files):
        findings.extend(scan_text(rel, files[rel], deny))
        findings.extend(check_links(rel, files[rel], files))
    if findings:
        print(f"EXPORT REFUSED: {len(findings)} finding(s). Nothing was written.", file=sys.stderr)
        for rel, line, rule in findings:
            print(f"  {rel}:{line}: rule {rule} ({RULES.get(rule, 'deny-list entry')})", file=sys.stderr)
        return 1

    manifest = {
        "source_commit": commit,
        "commit_time_utc": dt.datetime.fromtimestamp(commit_time, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "modified_since_commit": modified,
        "files": [
            {"path": rel, "sha256": hashlib.sha256(files[rel]).hexdigest(), "bytes": len(files[rel])}
            for rel in sorted(files)
        ],
    }
    created = not dest.exists()
    try:
        for rel, data in files.items():
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        (dest / MANIFEST_NAME).write_bytes(
            (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        )
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        if not created:
            dest.mkdir(exist_ok=True)
        raise
    print(f"Exported {len(files)} files from commit {commit[:12]} to {dest}")
    if modified:
        print(f"WARNING: {len(modified)} exported file(s) differ in bytes from that commit (see modified_since_commit in the manifest).", file=sys.stderr)
    if not deny_present:
        print(f"note: the private deny-list was absent (no recon folder, public checkout); "
              f"only the fixed rules R1-R6 and L1 were applied.", file=sys.stderr)
    return 0


def main(argv=None) -> int:
    default_source = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", type=Path, default=default_source, help="repository root (default: this repository)")
    ap.add_argument("--include-untracked-allowlisted", action="store_true",
                    help="also take allow-listed files that exist but are untracked (default: off)")
    ap.add_argument("--dest", type=Path, required=True, help="new or empty output folder")
    args = ap.parse_args(argv)
    try:
        return build_export(args.source, args.dest, args.include_untracked_allowlisted)
    except ExportError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
