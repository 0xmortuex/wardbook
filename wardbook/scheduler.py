"""Serialized, journal-backed scheduling for a fixed set of local operations."""
import json
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time

from . import journal
from .codec import Invalid, canonical, sha, utc_now
from .workers import Runner, WorkerError, WorkerInterrupted, advisories, backup, malware, restore
from .releases import digest


def scheduler_state(root):
    journal.identity(root)
    directory = root / "jobs-state"
    journal.subfolder(directory, exist_ok=True)
    (directory / "writer.lock").touch(exist_ok=True)
    return directory


def history(root):
    latest = {}
    for row in journal.inspect(root, include_events=True).events:
        ev = row["evidence"]
        if ev["source"] == "scheduler" and ev["action"] in {"started", "completed", "failed", "acknowledged"}:
            latest[ev["fields"]["job"]] = ev
    return latest


def job_event(cfg, name, run, action, fields, *, cls="jobs", discriminator=None):
    return {"key": sha(canonical(["scheduler-v1", name, run, action, discriminator])), "source": "scheduler",
            "record": run, "action": action, "class": cls, "basis": "observed", "occurred": utc_now(),
            "config": cfg.revision, "fields": {"job": name, **fields}}


def internal_cli(runner, *args):
    # Works from both a checkout and an installed wheel, independent of cwd and PYTHONPATH.
    # -B alone still loads existing __pycache__ files; an empty run-private prefix makes the child compile the source.
    # Sourceless .pyc and extension modules beside the source still load: the code directory must not be user-writable.
    start = ("import sys; sys.path.insert(0,sys.argv.pop(1)); "
             "from wardbook.__main__ import main; sys.exit(main())")
    cache = runner.directory / "pycache"
    _, raw = runner.run([sys.executable, "-I", "-B", "-X", f"pycache_prefix={cache}", "-c", start,
                         str(Path(__file__).resolve().parents[1]), *args])
    return json.loads(raw)


def dispatch(cfg, spec, name, run, args, state, runner):
    kind = spec["kind"]
    if kind == "backup":
        return backup(spec, cfg, run, runner, args.journal)
    if kind == "advisories":
        return advisories(spec, cfg, runner)
    if kind == "malware":
        return malware(spec, runner)
    shared = ["--config", args.config.resolve(), "--config-signers", args.config_signers.resolve()]
    root = args.journal.resolve()
    if kind == "posture":
        return internal_cli(runner, "check-posture", root, "--run-id", run, *shared), []
    if kind == "integrity":
        result = internal_cli(runner, "check-files", root, spec["root"], spec["manifest"], "--signers", spec["signers"],
                              "--run-id", run, *shared)
        return result, []
    if kind != "inventory":
        raise Invalid("unrecognized worker kind")
    identity = sha(canonical([name, cfg.profile, spec["scope_id"]]))
    snapshots = state / "inventory" / identity
    snapshots.mkdir(parents=True, exist_ok=True)
    current = snapshots / (run + ".json")
    result = internal_cli(runner, "snapshot-packages", current, "--scope-id", spec["scope_id"])
    # Only an inventory with a completed journal transaction becomes a reference.
    previous = None
    for row in reversed(journal.inspect(root, include_events=True).events):
        ev = row["evidence"]
        fields = ev["fields"]
        if ev["source"] == "scheduler" and ev["action"] == "completed" and fields.get("inventory_scope") == identity:
            previous = snapshots / (ev["record"] + ".json")
            if digest(previous) != fields["snapshot_sha256"]:
                raise WorkerError("prior inventory digest differs from completed observation")
            break
    stats = {"inventory_scope": identity, "snapshot_sha256": result["sha256"], "sources": result["sources"],
             "previous_snapshot": previous is not None}
    if previous:
        replay = internal_cli(runner, "reconcile-packages", root, previous, current, *shared)
        stats["journal_entries_added"] = replay["accepted"]
    return stats, []


def run_due(args, cfg, *, stop=None):
    if platform.system().lower() != cfg.profile:
        raise Invalid("scheduler needs a signed configuration matching this host OS")
    root = args.journal.resolve()
    state = scheduler_state(root)
    result = []
    with journal.writer(state):
        latest = history(root)
        stream = journal.identity(root)["stream"]
        for name, spec in sorted(cfg.jobs.items()):
            if stop is not None and stop.is_set():
                break
            interval = spec["interval_seconds"]
            slot = (int(time.time()) // interval) * interval
            run = sha(canonical([stream, name, slot]))
            prev = latest.get(name)
            if prev and prev["action"] == "started":
                result.append({"job": name, "status": "interrupted", "run": prev["record"]})
                continue
            if prev and prev["fields"]["scheduled_epoch"] >= slot:
                result.append({"job": name, "status": "already handled", "last_outcome": prev["action"]})
                continue
            shared = {"kind": spec["kind"], "scheduled_epoch": slot, "interval_seconds": interval}
            if prev and prev["fields"].get("interval_seconds") == interval:
                shared["missed_slots"] = max(0, (slot - prev["fields"]["scheduled_epoch"]) // interval - 1)
            started = job_event(cfg, name, run, "started", shared)
            journal.append(root, [started])
            try:
                # tempfile on purpose (on Windows: only the owner, SYSTEM and Administrators, see journal.subfolder):
                # the job's executable and bytecode are run from here, only this process and its children use the
                # folder, and nothing in it is renamed into the journal.
                with tempfile.TemporaryDirectory(prefix="worker-", dir=state) as work:
                    runner = Runner(Path(work), spec["timeout_seconds"], stop)
                    summary, findings = dispatch(cfg, spec, name, run, args, state, runner)
            except WorkerInterrupted:
                result.append({"job": name, "status": "interrupted", "run": run})
                break
            except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, RuntimeError) as exc:
                # Preserve controlled worker diagnostics. Other exceptions can contain local paths or input.
                reason = str(exc) if isinstance(exc, WorkerError) else type(exc).__name__
                terminal = job_event(cfg, name, run, "failed", {**shared, "reason": reason, "state": "degraded",
                                     "interval_start": started["occurred"], "interval_end": utc_now()}, cls="health")
                journal.append(root, [terminal])
                result.append({"job": name, "status": "failed", "run": run, "reason": reason})
                continue
            records = [job_event(cfg, name, run, "finding", detail, cls=spec["kind"], discriminator=i)
                       for i, detail in enumerate(findings)]
            records.append(job_event(cfg, name, run, "completed", {**shared, **summary}))
            journal.append(root, records)
            result.append({"job": name, "status": "completed", "run": run, **summary})
    return {"jobs": result}


def acknowledge(args, cfg):
    root = args.journal.resolve()
    with journal.writer(scheduler_state(root)):
        prior = history(root).get(args.job)
        if not prior or prior["action"] != "started" or prior["record"] != args.run_id:
            raise Invalid("expected the exact interrupted job and run ID")
        journal.append(root, [job_event(cfg, args.job, args.run_id, "acknowledged",
                             {**prior["fields"], "state": "degraded", "outcome": "unknown",
                              "interval_start": prior["occurred"], "interval_end": utc_now()}, cls="health")])
    return {"job": args.job, "run": args.run_id, "status": "acknowledged", "outcome": "unknown"}


def restore_backup(args, cfg):
    spec = cfg.jobs.get(args.job)
    if not spec or spec["kind"] != "backup" or cfg.profile != platform.system().lower():
        raise Invalid("select an approved backup job for this platform")
    if not re.fullmatch(r"[0-9a-f]{64}", args.snapshot):
        raise Invalid("restore requires the full snapshot ID")
    root = args.journal.resolve()
    state = scheduler_state(root)
    trust = [args.config.resolve().parent, args.config_signers.resolve().parent]
    # tempfile on purpose, as for the worker folder in run_due.
    with journal.writer(state), tempfile.TemporaryDirectory(prefix="restore-", dir=state) as work:
        if not any(ev["source"] == "scheduler" and ev["action"] == "completed" and ev["fields"].get("job") == args.job
                   and ev["fields"].get("snapshot") == args.snapshot
                   and ev["fields"].get("repository_id") == spec["repository_id"]
                   for ev in (row["evidence"] for row in journal.inspect(root, include_events=True).events)):
            raise Invalid("snapshot is not one this job completed in this journal")
        run = journal.new_id()
        journal.append(root, [job_event(cfg, args.job, run, "restore_started", {"snapshot": args.snapshot})])
        try:
            summary = restore(spec, cfg, Runner(Path(work), spec["timeout_seconds"]), args.snapshot, args.target, root,
                              trust)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
            journal.append(root, [job_event(cfg, args.job, run, "restore_failed", {"state": "degraded"}, cls="health")])
            raise
        journal.append(root, [job_event(cfg, args.job, run, "restore_completed", summary)])
    return {"target": str(args.target), **summary}
