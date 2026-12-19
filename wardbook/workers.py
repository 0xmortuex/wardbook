"""Fixed-operation backup, advisory and on-demand AV workers."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time

from .codec import Invalid, canonical, sha
from .events import field
from .job_config import reserved_name
from .releases import approved_binary, digest, tool_env


class WorkerError(RuntimeError):
    pass


class WorkerInterrupted(WorkerError):
    pass


class Runner:
    def __init__(self, directory, timeout, stop=None):
        self.directory = directory
        self.deadline = time.monotonic() + timeout
        self.stop = stop
        self.env = tool_env(directory)

    def remaining(self):
        if self.stop is not None and self.stop.is_set():
            raise WorkerInterrupted("service is stopping")
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise WorkerError("job time budget expired")
        return left

    def run(self, arguments, codes=(0,), limit=16 * 1024 * 1024):
        # Bound captured bytes while the child runs. Worker stderr can contain secrets or private paths.
        self.remaining()
        data = bytearray()
        with subprocess.Popen(arguments, cwd=self.directory, env=self.env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
            def drain():
                while chunk := proc.stdout.read(65536):
                    data.extend(chunk)
                    if len(data) > limit:
                        proc.kill()
                        return
            reader = threading.Thread(target=drain, daemon=True)
            reader.start()
            try:
                while True:
                    remaining = self.remaining()
                    try:
                        code = proc.wait(timeout=min(0.5, remaining))
                        break
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
                reader.join()
        if len(data) > limit:
            raise WorkerError("worker output exceeded byte budget")
        if code not in codes:
            raise WorkerError(f"worker exit code {code}")
        return code, bytes(data)


def overlap(left, right):
    return left.is_relative_to(right) or right.is_relative_to(left)


def shaped(value, kind, message):
    # Tool output is untrusted: valid JSON of the wrong shape is a refusal, not an AttributeError.
    if not isinstance(value, kind):
        raise Invalid(message)
    return value


def repository_args(exe, job, runner):
    repo = Path(job["repository"]).resolve(strict=True)
    password = Path(job["password_file"]).resolve(strict=True)
    if not repo.is_dir() or not password.is_file() or password.is_relative_to(repo):
        raise WorkerError("invalid backup credential or repository layout")
    args = [exe, "--repo", repo, "--password-file", password, "--no-cache"]
    _, raw = runner.run([*args, "cat", "config"], limit=65536)
    if shaped(json.loads(raw), dict, "restic repository config is not a JSON object").get("id") != job["repository_id"]:
        raise WorkerError("opened repository differs from signed repository identity")
    return args


def backup(job, cfg, run_id, runner, journal_dir):
    with approved_binary(job, cfg, runner.directory) as exe:
        args = repository_args(exe, job, runner)
        inputs = [Path(p).resolve(strict=True) for p in job["inputs"]]
        private = [Path(job["repository"]).resolve(), Path(job["password_file"]).resolve(),
                   journal_dir.resolve(), runner.directory.resolve()]
        if any(overlap(p, q) for p in inputs for q in private):
            raise WorkerError("backup sources overlap repository, credential or working state")
        _, raw = runner.run([*args, "--json", "backup", "--tag", "wardbook-" + run_id, "--", *inputs])
    summaries = []
    for line in raw.splitlines():
        item = shaped(json.loads(line), dict, "restic backup output line is not a JSON object")
        if item.get("message_type") == "summary":
            summaries.append(item)
    if len(summaries) != 1 or not re.fullmatch("[0-9a-f]{64}", shaped(summaries[0].get("snapshot_id", ""), str,
                                                                        "restic snapshot ID is not a string")):
        raise WorkerError("backup completed without an identifiable snapshot summary")
    result = summaries[0]
    counts = [result["total_files_processed"], result["total_bytes_processed"]]
    if any(type(n) is not int or n < 0 for n in counts):
        raise Invalid("restic summary counts are not non-negative integers")
    return {"snapshot": result["snapshot_id"], "repository_id": job["repository_id"],
            "files_processed": counts[0], "bytes_processed": counts[1]}, []


def restore(job, cfg, runner, snapshot, target, journal_dir, trust=()):
    if not re.fullmatch(r"[0-9a-f]{64}", snapshot):
        raise Invalid("restore requires the full snapshot ID")
    target = target.parent.resolve(strict=True) / target.name
    # Windows drops trailing dots and spaces and reads ':' as a stream, so 'Documents.' is the live 'Documents'.
    if target.name in {"", ".", ".."} or os.name == "nt" and reserved_name(target.name):
        raise Invalid("restore target name is not a plain directory name")
    protected = [Path(job["repository"]), Path(job["password_file"]), journal_dir, Path(job["release_dir"]),
                 *map(Path, trust), *map(Path, job["inputs"])]
    if any(overlap(target, p.resolve()) for p in protected):
        raise Invalid("choose a new restore directory outside the monitored sources and state")
    with approved_binary(job, cfg, runner.directory) as exe:
        args = repository_args(exe, job, runner)
        target.mkdir(mode=0o700, exist_ok=False)
        if target.resolve(strict=True) != target:
            target.rmdir()
            raise Invalid("restore target moved while it was being created")
        runner.run([*args, "restore", snapshot, "--verify", "--target", target])
    return {"snapshot": snapshot, "repository_id": job["repository_id"], "restore_verified": True}


def stage_database(job, runner):
    acquired = datetime.fromisoformat(job["database_as_of"])
    age = (datetime.now(timezone.utc) - acquired).total_seconds()
    if not 0 <= age <= job["max_database_age_hours"] * 3600:
        raise WorkerError("database snapshot is stale or future-dated")
    source = Path(job["database_dir"]).resolve(strict=True)
    target = runner.directory / "db"
    total = 0
    for name, expected in job["database_files"].items():
        member = (source / name).resolve(strict=True)
        if not member.is_relative_to(source) or not member.is_file():
            raise WorkerError("database member is outside the approved directory")
        destination = target / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        hasher = hashlib.sha256()
        with member.open("rb") as src, destination.open("xb") as out:
            while chunk := src.read(1024 * 1024):
                runner.remaining()
                total += len(chunk)
                if total > 4 * 1024**3:
                    raise WorkerError("database staging exceeds 4 GiB")
                hasher.update(chunk)
                out.write(chunk)
        if hasher.hexdigest() != expected:
            raise WorkerError("database digest mismatch")
    return target


def advisories(job, cfg, runner):
    with approved_binary(job, cfg, runner.directory) as exe:
        return scan_advisories(exe, job, runner)


def scan_advisories(exe, job, runner):
    runner.env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(stage_database(job, runner))
    override = runner.directory / "osv-config.toml"
    override.write_bytes(b"# Wardbook scan with no project-supplied exceptions\n")
    findings = []
    packages_scanned = 0
    for index, name in enumerate(job["inputs"]):
        source = Path(name).resolve(strict=True)
        if not source.is_file():
            raise WorkerError("advisory input must be an explicit lockfile")
        staging = runner.directory / f"input-{index}"
        staging.mkdir()
        with source.open("rb") as src:
            data = src.read(32 * 1024 * 1024 + 1)
        if len(data) > 32 * 1024 * 1024:
            raise WorkerError("lockfile exceeds size budget")
        isolated = staging / source.name
        isolated.write_bytes(data)
        code, raw = runner.run([exe, "scan", "source", "--offline", "--all-packages", "--format=json",
                                "--config", override, "--lockfile", isolated], codes=(0, 1))
        reported = shaped(json.loads(raw), dict, "OSV output is not a JSON object")["results"]
        matched = set()
        count = 0
        for group in shaped(reported or [], list, "OSV results are not a list"):
            group = shaped(group, dict, "OSV result group is not an object")
            for pkg in shaped(group["packages"], list, "OSV package list is not a list"):
                pkg = shaped(pkg, dict, "OSV package entry is not an object")
                package = shaped(pkg["package"], dict, "OSV package identity is not an object")
                ecosystem = field("ecosystem", package["ecosystem"])
                if f"osv-scalibr/{ecosystem}/all.zip" not in job["database_files"]:
                    raise WorkerError("no pinned local database for a detected ecosystem")
                count += 1
                for issue in shaped(pkg.get("vulnerabilities") or [], list, "OSV vulnerabilities are not a list"):
                    issue = shaped(issue, dict, "OSV vulnerability entry is not an object")
                    matched.add((field("package", package["name"]), field("version", package["version"]),
                                 ecosystem, field("advisory", issue["id"])))
        if not count or bool(code) != bool(matched):
            raise WorkerError("scan outcome or package coverage is indeterminate")
        packages_scanned += count
        ref = sha(data)
        for package, version, ecosystem, advisory in sorted(matched):
            findings.append({"package": package, "version": version, "ecosystem": ecosystem,
                             "advisory": advisory, "input_index": index, "manifest_sha256": ref})
            if len(findings) > 8192:
                raise WorkerError("advisory finding count exceeds budget")
    return {"packages_scanned": packages_scanned, "advisory_matches": len(findings),
            "database_as_of": job["database_as_of"], "database_manifest_sha256": sha(canonical(job["database_files"]))}, findings


def malware(job, runner):
    binary = Path("/usr/bin/clamscan")
    if digest(binary) != job["scanner_sha256"]:
        raise WorkerError("ClamAV executable differs from signed distro pin")
    db = stage_database(job, runner)
    alerts = []
    for index, value in enumerate(job["inputs"]):
        path = Path(value).resolve(strict=True)
        if overlap(path, runner.directory.resolve()):
            raise WorkerError("scanner input overlaps its temporary workspace")
        code, _ = runner.run([binary, "--database=" + str(db), "--recursive", "--infected", "--no-summary",
                              "--follow-dir-symlinks=0", "--follow-file-symlinks=0", "--cross-fs=no",
                              "--max-filesize=64M", "--max-scansize=256M", "--alert-exceeds-max=yes", "--", path],
                             codes=(0, 1))
        if code:
            alerts.append({"input_index": index, "disposition": "scanner_alert"})
    return {"scopes": len(job["inputs"]), "scopes_with_alerts": len(alerts), "database_as_of": job["database_as_of"],
            "database_manifest_sha256": sha(canonical(job["database_files"]))}, alerts
