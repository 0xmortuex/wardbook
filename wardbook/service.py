"""One local coordinator for signed collector and worker selections."""
from contextlib import ExitStack
from datetime import datetime, timezone
import os
from pathlib import Path
import platform
import signal
import threading
import time

from . import config, journal, snapshot
from .codec import IN_USE, IN_USE_DELAYS, Invalid, canonical, parse, publish, sha, utc_now
from .dpkg import watch_dpkg
from .custody import offer
from .linux_events import watch_audit
from .scheduler import run_due
from .winevt import watch_windows

HEALTHY = {"reading", "running", "anchored", "awaiting_signature"}
JOIN_SECONDS = 20  # Stop and shutdown wait this long for components, then report a forced stop.
ALERT_SECONDS = 60  # One alert evaluation pass a minute when [alerts] enabled = true.
STATUS_SECONDS = 10  # The heartbeat: status.json is rewritten this often while running.
# A status write that Windows keeps refusing as in use (a reader, the antivirus or the indexer holding status.json,
# after codec's own short retries) is tolerated this long, about six heartbeats. Readers already call a heartbeat
# older than 45 s stale, so by then the owner sees it; past a minute the refusal is no longer a scan or a read but a
# lasting condition, and a service that cannot prove it is alive stops and says why instead of running blind.
STATUS_REFUSAL_SECONDS = 60
STOP_JOURNAL_SECONDS = 3  # While stopping, an append waits this long behind the other threads' appends.


def describe(exc):
    """Exception type and message, single-line and bounded, for gap entries and status."""
    text = " ".join("".join(c if c.isprintable() else " " for c in str(exc)).split())
    return (f"{type(exc).__name__}: {text}" if text else type(exc).__name__)[:300]


def write_status(state, doc):
    temp = state / "status.tmp"
    with temp.open("wb") as f:
        f.write(canonical(doc))
        f.flush()
        os.fsync(f.fileno())
    publish(temp, state / "status.json")


def record_failure(root, reason):
    """Final status when the coordinator itself failed or did not stop in time (SCM host)."""
    state = Path(root) / "service-state"
    journal.subfolder(state, exist_ok=True)
    now = utc_now()
    previous = parse((state / "status.json").read_bytes()) if (state / "status.json").exists() else {}
    write_status(state, {"schema": 1, "pid": os.getpid(), "started": now, "config": None, "components": {},
                         **previous, "phase": "failed", "updated": now, "reason": reason[:300]})


def health_entry(cfg, source, action, state, detail=None):
    now = utc_now()
    data = {"source": source, "state": state, "interval_start": now, "interval_end": now}
    if detail:
        data["reason"] = detail
    return {"key": sha(canonical(["resident-v1", source, action, now])), "record": source,
            "source": "service", "action": action, "class": "health", "basis": "observed",
            "occurred": now, "config": cfg.revision, "fields": data}


def health(root, cfg, source, action, state, detail=None):
    journal.append(root, [health_entry(cfg, source, action, state, detail)])


# Required: what the heartbeat verdict depends on. The others are checked when present.
STATUS_FIELDS = {"phase": (str,), "updated": (str,), "components": (dict,)}
OPTIONAL_FIELDS = {"schema": (int,), "pid": (int,), "started": (str,), "config": (str, type(None))}


def status_problem(status):
    """Why a parsed status document cannot be trusted, or None. Checked field by field."""
    if not isinstance(status, dict):
        return "status is not a JSON object"
    for key, types in {**STATUS_FIELDS, **OPTIONAL_FIELDS}.items():
        if key not in status:
            if key in STATUS_FIELDS:
                return f"status field {key} is missing"
            continue
        if type(status[key]) not in types:
            return f"status field {key} has the wrong type"
    for name, component in status["components"].items():
        if not isinstance(component, dict):
            return f"status component {name} is not an object"
        if type(component.get("state")) is not str or type(component.get("reason")) not in (str, type(None)):
            return f"status component {name} has a missing or wrong-typed state or reason"
    try:
        updated = datetime.fromisoformat(status["updated"])
    except ValueError:
        return "status field updated is not an ISO 8601 time"
    if updated.tzinfo is None:
        return "status field updated has no UTC offset"
    return None


def status_bytes(path):
    """The status file, up to one byte over its size limit. While the service replaces the file, Windows refuses to
    open it for a moment; open() gives no winerror for that, only a PermissionError. Tried again after each of codec's
    short delays, like the write; the last refusal is raised."""
    for delay in (*IN_USE_DELAYS, None):
        try:
            with path.open("rb") as f:
                return f.read(65537)
        except PermissionError:
            if os.name != "nt" or delay is None:
                raise
        time.sleep(delay)


def read_status(root):
    """The heartbeat. A missing, unreadable or malformed file is reported as not current, never trusted."""
    path = root / "service-state" / "status.json"

    def not_current(reason, status=None):
        return {**(status if isinstance(status, dict) else {}), "heartbeat_age_seconds": None,
                "unhealthy_components": {}, "heartbeat_current": False, "reason": reason}
    try:
        raw = status_bytes(path)
    except FileNotFoundError:
        return not_current("status file is missing")
    except OSError as exc:
        return not_current("status file is unreadable: " + describe(exc))
    if len(raw) > 65536:
        return not_current("service status exceeds size limit")
    try:
        status = parse(raw)
    except Invalid as exc:
        return not_current(f"status file is not valid JSON ({exc})")
    problem = status_problem(status)
    if problem:
        return not_current(problem, status)
    updated = datetime.fromisoformat(status["updated"])
    age = int((datetime.now(timezone.utc) - updated).total_seconds())
    unhealthy = {name: {"state": c.get("state"), "reason": c.get("reason")}
                 for name, c in status["components"].items() if c.get("state") not in HEALTHY}
    return {**status, "heartbeat_age_seconds": age, "unhealthy_components": unhealthy,
            "heartbeat_current": 0 <= age <= 45 and status["phase"] == "running" and not unhealthy}


def serve(args, stop, *, ready=None):
    cfg = config.load(args.config, args.config_signers)
    if platform.system().lower() != cfg.profile or not cfg.service:
        raise Invalid("service needs a signed service section for this host profile")
    root = args.journal.resolve(strict=True)
    journal.inspect(root)
    state = root / "service-state"
    journal.subfolder(state, exist_ok=True)
    (state / "writer.lock").touch(exist_ok=True)
    sources = cfg.service["sources"]
    tick = cfg.service["poll_seconds"]
    if not (sources or cfg.jobs or cfg.delivery):
        raise Invalid("service needs at least one collector or scheduled job")
    statuses = {}
    lock = threading.RLock()
    started = utc_now()
    def mark(source, value, reason=None, failure=None):
        with lock:
            last = failure or statuses.get(source, {}).get("last_failure")
            statuses[source] = {"state": value, "updated": utc_now(), "reason": reason, "last_failure": last}

    # Entries about failures that the journal has not taken yet, oldest first. A refusal never ends a component: the
    # entries stay here, the status file says so (component "journal"), and every later report and retry_journal try
    # again. Each keeps the time it was made, and its key, so one that was committed after all is not added twice.
    # shortcut: not bounded (back-off keeps it to one entry per component in 5 min); cap it if entries grow.
    unjournaled = []

    def settle(wait=journal.QUEUE_SECONDS):
        """Journal what is waiting; whether nothing is left."""
        with lock:
            waiting = list(unjournaled)
        if not waiting:
            return True
        try:
            journal.append(root, waiting, wait=wait)
        except Exception as exc:
            with lock:
                if unjournaled:  # unless another thread has journaled them since
                    reason = (f"{len(unjournaled)} service entries not journaled yet, first {waiting[0]['record']} "
                              f"{waiting[0]['action']}: {describe(exc)}")[:300]
                    mark("journal", "degraded", reason, {"reason": reason, "at": utc_now()})
            return False
        with lock:
            taken = {e["key"] for e in waiting}
            unjournaled[:] = [e for e in unjournaled if e["key"] not in taken]
            if not unjournaled and "journal" in statuses:
                mark("journal", "running")
            return not unjournaled

    def enqueue(source, action, state_name, detail=None):
        with lock:
            unjournaled.append(health_entry(cfg, source, action, state_name, detail))

    def retry_journal():
        delay = 1
        while not stop.wait(delay):
            delay = 1 if settle() else min(300, 2 * delay)

    refused = {"since": None, "count": 0}  # the current episode of in-use refusals of the status write

    def persist(phase, forced=()):
        # Runs in the main thread, so it only queues its entries (retry_journal appends them): neither a refused nor a
        # slow journal can end the service or hold up the heartbeat.
        # An in-use refusal keeps the last written status (readers see its age), is journaled once per episode and
        # tried again at the next heartbeat; the first write that succeeds journals the recovery. One that lasts
        # STATUS_REFUSAL_SECONDS while running ends the service. While stopping, every refusal is journaled and the
        # stop goes on. Any other error is raised at once.
        with lock:
            doc = {"schema": 1, "phase": phase, "pid": os.getpid(), "started": started,
                   "updated": utc_now(), "config": cfg.revision, "components": dict(statuses)}
        if forced:
            doc["forced_stop"] = sorted(forced)
        try:
            write_status(state, doc)
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in IN_USE:
                raise
            now = time.monotonic()
            first = refused["since"] is None
            if first:
                refused["since"] = now
            refused["count"] += 1
            lasted = now - refused["since"]
            if first or phase != "running":
                enqueue("service", "status_unwritable", "degraded",
                        f"the {phase} status was not written: {describe(exc)}; the last written status stays"[:300])
            if phase == "running" and lasted >= STATUS_REFUSAL_SECONDS:
                raise RuntimeError(f"the service status file could not be written for {lasted:.0f} s "
                                   f"({refused['count']} attempts, last: {describe(exc)}); stopping rather than "
                                   "running without a heartbeat") from exc
            return
        if refused["since"] is not None:
            enqueue("service", "status_written", "healthy",
                    f"status written again after {refused['count']} refused attempts over "
                    f"{time.monotonic() - refused['since']:.0f} s")
            refused.update(since=None, count=0)

    def report(source, action, state_name, detail=None):
        mark(source, state_name, detail, {"reason": detail, "at": utc_now()} if detail else None)
        enqueue(source, action, state_name, detail)
        settle()

    def backoff(delay):
        return stop.wait(delay), min(300, 2 * delay)

    def collect(name, spec):
        delay = 1
        while not stop.is_set():
            mark(name, "reading")
            try:
                if cfg.profile == "windows":
                    outcome = watch_windows(root, name, spec["epoch"], cfg, 86400, stop=stop)
                elif name == "dpkg":
                    outcome = watch_dpkg(root, Path(spec["path"]), spec["epoch"], spec["utc_offset"],
                                         cfg, 86400, stop=stop, checkpoint=True)
                else:
                    outcome = watch_audit(root, Path(spec["path"]), spec["epoch"], cfg, 86400,
                                          stop=stop, checkpoint=True)
                if not outcome.get("interrupted"):
                    delay = 1
                    continue
                # The collector journaled the gap (e.g. the file disappeared). Retry; a new file is a new generation.
                mark(name, "degraded", outcome["interrupted"])
            except (OSError, RuntimeError, ValueError) as exc:
                report(name, "collector_unavailable", "degraded", describe(exc))
            done, delay = backoff(delay)
            if done:
                return

    def schedule():
        mark("scheduler", "running", "reading the job history")  # also clears "failed" when it is started again
        while not stop.is_set():
            result = run_due(args, cfg, stop=stop)
            bad = [r["job"] for r in result["jobs"] if r["status"] in {"failed", "interrupted"}
                   or r.get("last_outcome") in {"failed", "acknowledged"}]
            mark("scheduler", "degraded" if bad else "running", ", ".join(bad) or None)
            stop.wait(tick)

    def deliver():
        options = cfg.delivery
        previous = None
        while not stop.is_set():
            try:
                health(root, cfg, "delivery", "checkpoint_heartbeat", "healthy")
                result = offer(root, Path(options["exchange"]), Path(options["signers"]))
                status = "awaiting_signature" if result["unanchored_segments"] else "anchored"
                mark("delivery", status, f"{result['signed_segments']} segments acknowledged")
                previous = None
            except (OSError, RuntimeError, ValueError) as exc:
                reason = describe(exc)
                if reason != previous:
                    report("delivery", "custody_unavailable", "degraded", reason)
                previous = reason
            stop.wait(options["interval_seconds"])

    def panel():
        # A refused or failed write keeps the previous snapshot.js (its age shows the panel it is stale) and is
        # journaled once per kind of failure; the component stays degraded with the reason until a write succeeds.
        interval = cfg.panel["interval_seconds"]
        mark("panel", "reading", "reading the journal once to seed the snapshot summaries")
        writer = snapshot.Writer(root, Path(cfg.panel["directory"]), cfg, interval=interval)
        previous = None
        while not stop.is_set():
            began = time.monotonic()
            try:
                writer.cycle()
                mark("panel", "running")
                previous = None
            except snapshot.Failed as exc:
                if exc.kind != previous:
                    report("panel", "panel_unavailable", "degraded", str(exc))
                else:
                    mark("panel", "degraded", str(exc))
                previous = exc.kind
            stop.wait(max(0, interval - (time.monotonic() - began)))

    def evaluate_alerts():
        # One full journal read to seed the evaluator, then each pass folds in only new segments. A busy lock or an
        # unreadable segment is journaled once per reason and retried next pass (a read failure re-seeds); the
        # condition rules read the components' current states from here, not from the journal.
        from .alerts import Runner
        mark("alerts", "reading", "reading the journal once to seed the alert evaluator")
        runner = Runner(root, cfg, devices=lambda: snapshot.PROVIDERS["drive_devices"]())
        previous = None
        while not stop.is_set():
            began = time.monotonic()
            with lock:
                components = {name: dict(c) for name, c in statuses.items()}
            try:
                runner.update(components)
                mark("alerts", "running")
                previous = None
            except (OSError, Invalid) as exc:
                reason = describe(exc)
                if reason != previous:
                    report("alerts", "alerts_unavailable", "degraded", reason)
                else:
                    mark("alerts", "degraded", reason)
                previous = reason
            stop.wait(max(0, ALERT_SECONDS - (time.monotonic() - began)))

    def supervise(name, target, *params):
        # Any other exception is recorded with its message and retried; the other components keep running. report does
        # not raise when the journal refuses the entry, so no exception of a component ends its thread.
        delay = 1
        while not stop.is_set():
            try:
                return target(*params)
            except Exception as exc:
                report(name, "component_failed", "failed", describe(exc))
            done, delay = backoff(delay)
            if done:
                return

    with journal.writer(state):
        health(root, cfg, "service", "service_started", "healthy")
        threads = [threading.Thread(name="wardbook-" + name, target=supervise, args=(name, collect, name, spec),
                                    daemon=True) for name, spec in sources.items()]
        if cfg.jobs:
            threads.append(threading.Thread(name="wardbook-scheduler", target=supervise, args=("scheduler", schedule),
                                            daemon=True))
        if cfg.alerts.get("enabled"):
            threads.append(threading.Thread(name="wardbook-alerts", target=supervise,
                                            args=("alerts", evaluate_alerts), daemon=True))
        if cfg.delivery:
            threads.append(threading.Thread(name="wardbook-delivery", target=supervise, args=("delivery", deliver),
                                            daemon=True))
        threads.append(threading.Thread(name="wardbook-journal", target=retry_journal, daemon=True))
        active = []
        try:
            for thread in threads:
                thread.start()
                active.append(thread)
            persist("running")
            if cfg.panel:  # After the first status write: the snapshot reports that status.
                thread = threading.Thread(name="wardbook-panel", target=supervise, args=("panel", panel), daemon=True)
                thread.start()
                active.append(thread)
            if ready:
                ready()
            while not stop.wait(STATUS_SECONDS):
                persist("running")
        finally:
            stop.set()
            # Windows gives services about 5 s at shutdown: record the stop before waiting for components.
            persist("stopping")
            settle(STOP_JOURNAL_SECONDS)
            limit = time.monotonic() + JOIN_SECONDS
            for thread in active:
                thread.join(max(0, limit - time.monotonic()))
            forced = [t.name.removeprefix("wardbook-") for t in active if t.is_alive()]
            persist("stopped", forced)
            enqueue("service", "service_stopped", "degraded" if forced else "unknown",
                    f"forced stop after {JOIN_SECONDS} s: " + ", ".join(forced) if forced else None)
            if not settle(STOP_JOURNAL_SECONDS):
                persist("stopped", forced)  # The status file is then the only trace of what was not journaled.
    return {"phase": "stopped", "config": cfg.revision, **({"forced_stop": forced} if forced else {}),
            **({"unjournaled": len(unjournaled)} if unjournaled else {})}


def foreground(args):
    stop = threading.Event()
    with ExitStack() as cleanup:
        for sig in (signal.SIGTERM, signal.SIGINT):
            old = signal.signal(sig, lambda *_: stop.set())
            cleanup.callback(signal.signal, sig, old)
        return serve(args, stop)
