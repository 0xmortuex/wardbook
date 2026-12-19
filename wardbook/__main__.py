"""Wardbook command line for local sources, journal queries and checkpoint custody."""
import sys

if __name__ == "__main__" and sys.argv[1:2] == ["notifier"]:
    # Handed over before the imports below: the desktop notifier must not load control, windows_controls or
    # subprocess (plan 6.3). `python -m wardbook.notifier` is the same entry.
    from .notifier import main as notifier_main
    raise SystemExit(notifier_main(sys.argv[2:]))

import argparse
import hashlib
import os
from pathlib import Path
from subprocess import SubprocessError, TimeoutExpired

from . import config, control, journal, posture, retention, windows_controls
from .anchor import anchor
from .codec import Invalid, canonical, parse, timestamp, utc_now
from .correlation import ProcessIndex
from .dpkg import read_dpkg, watch_dpkg
from .inventory import reconcile_packages, snapshot_packages
from .integrity import check_baseline, make_baseline
from .linux_events import read_linux, watch_audit
from .planner import compare
from .events import read_input, rule_result
from .windows_xml import CHANNELS, read_xml
from .winevt import read_evtx, watch_windows
from .releases import stage_release
from .scheduler import acknowledge, restore_backup, run_due
from .service import foreground, read_status
from .snapshot import write_once
from .custody import custody_status, offer, provision, receive
from .windows_service import dispatch as dispatch_scm


def cli():
    p = argparse.ArgumentParser(prog="wardbook")
    cmds = p.add_subparsers(dest="command", required=True)
    evaluate = cmds.add_parser("alerts-evaluate", help="evaluate signed alert settings against the local journal")
    evaluate.add_argument("journal", type=Path)
    evaluate.add_argument("--config", required=True, type=Path)
    evaluate.add_argument("--config-signers", required=True, type=Path)
    outbound = cmds.add_parser("outbound-report", help="outbound allow-list proposals in learning mode; read-only, blocks nothing")
    outbound.add_argument("journal", type=Path)
    outbound.add_argument("--config", required=True, type=Path)
    outbound.add_argument("--config-signers", required=True, type=Path)
    outbound.add_argument("--window-days", type=int, default=14, help="learning window ending at --now (1 to 60)")
    outbound.add_argument("--now", type=timestamp, help="end of the window (default: the current time)")
    outbound.add_argument("--format", choices=("json",), default="json")
    app = cmds.add_parser("appcontrol-report", help="App Control would-have-been-blocked report in audit mode; read-only")
    app.add_argument("journal", type=Path)
    app.add_argument("--config", required=True, type=Path)
    app.add_argument("--config-signers", required=True, type=Path)
    app.add_argument("--developer-zone", help="absolute folder proposed as the developer zone (default: [appcontrol])")
    app.add_argument("--now", type=timestamp, help="report time (default: the current time)")
    app.add_argument("--all", action="store_true",
                     help="every file ever reported, uncapped: one JSON line per file, then a summary line")
    for name in ("alert-ack", "alert-close"):
        entry = cmds.add_parser(name)
        entry.add_argument("journal", type=Path)
        entry.add_argument("id")
        entry.add_argument("--note")
    listing = cmds.add_parser("alert-members", help="list every subject and SHA256 an alert counts, from the journal; "
                                                    "read-only, JSON lines")
    listing.add_argument("journal", type=Path)
    listing.add_argument("--alert", required=True, help="alert ID as the panel shows it (32 hex) or in full (64)")
    listing.add_argument("--limit", type=int, default=1000, help="most subjects listed (1 to 1000000)")
    many = cmds.add_parser("alert-close-many", help="close the open alerts of one rule, optionally by subject pattern")
    many.add_argument("journal", type=Path)
    many.add_argument("--rule", required=True, help="alert rule; required so that a typo cannot close everything")
    many.add_argument("--subject", help="case-insensitive subject pattern: * any text, ? one character, [set]")
    many.add_argument("--note")
    many.add_argument("--yes", action="store_true", help="close them; without it, list what would be closed")
    back = cmds.add_parser("defender-restore", help="put one file Microsoft Defender quarantined back, into the signed "
                                                    "trusted folder; without --yes it changes nothing")
    back.add_argument("journal", type=Path)
    back.add_argument("--config", required=True, type=Path)
    back.add_argument("--config-signers", required=True, type=Path)
    back.add_argument("--item", help="ID of one quarantined file, from this command's own listing (16 hex characters); "
                                     "without it, the quarantined files are listed with their IDs")
    back.add_argument("--page", type=int, default=1, help="which page of the listing to show (200 files a page); the "
                                                          "listing says how many pages there are")
    back.add_argument("--yes", action="store_true", help="restore the entry named by --item; without it, show what "
                                                         "would be restored")
    prepare = cmds.add_parser("retention-prepare", help="prepare an unsigned expiry manifest on the independent verifier")
    prepare.add_argument("vault", type=Path)
    prepare.add_argument("output", type=Path)
    prepare.add_argument("--first", type=int, required=True)
    prepare.add_argument("--limit", type=int, default=64)
    prepare.add_argument("--days", type=int, default=30)
    prepare.add_argument("--checkpoint-signers", required=True, type=Path)
    for action in ("retention-apply", "retention-restore", "retention-reindex"):
        command = cmds.add_parser(action)
        command.add_argument("journal", type=Path)
        command.add_argument("--approve", required=True, help="SHA-256 of the signed retention manifest")
        if action == "retention-apply":
            command.add_argument("package", type=Path)
        else:
            command.add_argument("vault", type=Path)
            command.add_argument("--first", required=True, type=int)
    cmds.add_parser("posture-state", help="read native posture settings for this OS")
    baseline_check = cmds.add_parser("check-posture")
    baseline_check.add_argument("journal", type=Path)
    baseline_check.add_argument("--config", required=True, type=Path)
    baseline_check.add_argument("--config-signers", required=True, type=Path)
    baseline_check.add_argument("--run-id", required=True)
    cmds.add_parser("control-catalog", help="list supported Windows controls and activation requirements")
    cmds.add_parser("control-target", help="read the Windows target fingerprint and management status")
    would = cmds.add_parser("control-report", help="build a plan's would-block report again from the journal, over the "
                                                   "plan's own window and up to its journal tip; read-only")
    would.add_argument("plan", type=Path)
    would.add_argument("--journal", type=Path, required=True)
    would.add_argument("--all", action="store_true",
                       help="every program, uncapped: one JSON line per program, its text escaped, then a summary line; "
                            "its all_sha256 is over the stored, unescaped text, as in the plan's report")
    for name in ("control-plan", "control-apply", "control-rollback", "control-observe", "control-proof", "control-export"):
        command = cmds.add_parser(name)
        command.add_argument("--signers", type=Path, required=True)
        if name in {"control-plan", "control-apply"}:
            command.add_argument("--config", type=Path, required=True)
            command.add_argument("--evidence", type=Path, help="signed guest evidence required for production")
            command.add_argument("--guest-plan", type=Path, help="signed guest plan named by the evidence, required for production")
            command.add_argument("--journal", type=Path,
                                 help="the service journal, required for a plan that carries a would-block report (a "
                                      "stronger Defender mode, LSA protection): control-plan builds the report from it, "
                                      "control-apply builds it again and refuses if it differs")
        if name == "control-plan":
            command.add_argument("item", choices=sorted(windows_controls.all_controls()))
        else:
            command.add_argument("plan", type=Path)
            command.add_argument("--approve", required=True, help="SHA-256 of the reviewed plan bytes")
        if name in {"control-plan", "control-proof", "control-export"}:
            command.add_argument("output", type=Path, help="new output file")
        if name == "control-observe":
            command.add_argument("--phase", choices=("apply", "rollback"), required=True)
        if name == "control-proof":
            command.add_argument("--workload-report", type=Path, required=True)
    receipts = cmds.add_parser("ingest-control")
    receipts.add_argument("journal", type=Path)
    receipts.add_argument("receipt", type=Path)
    receipts.add_argument("--signers", type=Path, required=True)
    enrollment = cmds.add_parser("custody-enroll")
    enrollment.add_argument("identity_file", type=Path)
    enrollment.add_argument("exchange", type=Path)
    enrollment.add_argument("vault", type=Path)
    receiver = cmds.add_parser("custody-receive")
    receiver.add_argument("exchange", type=Path)
    receiver.add_argument("vault", type=Path)
    receiver.add_argument("--key", type=Path, required=True)
    receiver.add_argument("--signers", type=Path, required=True)
    custody = cmds.add_parser("custody-status")
    custody.add_argument("vault", type=Path)
    custody.add_argument("--signers", type=Path, required=True)
    custody.add_argument("--max-age-seconds", type=int, default=1800)
    delivery = cmds.add_parser("deliver")
    delivery.add_argument("journal", type=Path)
    delivery.add_argument("--config", type=Path, required=True)
    delivery.add_argument("--config-signers", type=Path, required=True)
    for name in ("serve", "windows-service", "service-status"):
        command = cmds.add_parser(name)
        command.add_argument("journal", type=Path)
        if name != "service-status":
            command.add_argument("--config", type=Path, required=True)
            command.add_argument("--config-signers", type=Path, required=True)
    notifier = cmds.add_parser("notifier", help="show the panel's notice feed on the desktop; runs in the owner's "
                                                "session at the low run level")
    notifier.add_argument("--feed", type=Path, required=True, help="the panel folder that holds notices.json")
    panel = cmds.add_parser("write-snapshot", help="write one panel snapshot.js through the service's writer and exit")
    panel.add_argument("journal", type=Path)
    panel.add_argument("--config", type=Path, required=True)
    panel.add_argument("--config-signers", type=Path, required=True)
    panel.add_argument("--output", type=Path, required=True, help="existing, checked panel folder")
    for name in ("stage-worker", "run-due", "acknowledge-job", "restore-backup"):
        command = cmds.add_parser(name)
        command.add_argument("--config", type=Path, default=Path("wardbook.toml"))
        command.add_argument("--config-signers", type=Path, required=True)
        if name == "stage-worker":
            command.add_argument("kind", choices=("backup", "advisories"))
            command.add_argument("artifact", type=Path)
            command.add_argument("destination", type=Path)
            command.add_argument("--verifier", type=Path, required=True, help="trusted gpgv or gh executable")
            for option in ("keyring", "checksums", "signature", "bundle"):
                command.add_argument("--" + option, type=Path)
            command.add_argument("--workflow")
            command.add_argument("--source-commit")
        else:
            command.add_argument("journal", type=Path)
        if name in {"acknowledge-job", "restore-backup"}:
            command.add_argument("job")
        if name == "acknowledge-job":
            command.add_argument("run_id")
        if name == "restore-backup":
            command.add_argument("snapshot")
            command.add_argument("target", type=Path)
    inventory = cmds.add_parser("snapshot-packages")
    inventory.add_argument("output", type=Path)
    inventory.add_argument("--scope-id", required=True, help="stable pseudonym for this machine and account")
    baseline = cmds.add_parser("baseline-files")
    baseline.add_argument("root", type=Path)
    baseline.add_argument("output", type=Path)
    baseline.add_argument("files", nargs="+", help="relative file names with forward slashes")
    baseline.add_argument("--scope-id", required=True)
    for name in ("plan", "init", "ingest", "watch-dpkg", "watch-audit", "watch-windows", "reconcile-packages", "check-files", "query",
                 "verify", "checkpoint", "anchor", "check-artifact"):
        c = cmds.add_parser(name)
        if name in ("plan", "ingest", "watch-dpkg", "watch-audit", "watch-windows", "reconcile-packages", "check-files", "check-artifact"):
            c.add_argument("--config", type=Path, default=Path("wardbook.toml"))
            c.add_argument("--config-signers", type=Path, help="require a detached trusted signature")
        if name not in ("plan", "check-artifact"):
            c.add_argument("journal", type=Path)
        if name == "plan":
            c.add_argument("--snapshot", type=Path, help="compare a saved guest owner inventory")
        if name in {"watch-dpkg", "watch-audit"}:
            c.add_argument("input", type=Path)
            c.add_argument("--epoch", required=True)
            if name == "watch-dpkg":
                c.add_argument("--utc-offset", required=True)
            c.add_argument("--seconds", type=int, required=True)
        if name == "watch-windows":
            c.add_argument("source", choices=sorted(CHANNELS))
            c.add_argument("--epoch", required=True, help="stable ID for this host and channel generation")
            c.add_argument("--seconds", type=int, required=True)
        if name == "reconcile-packages":
            c.add_argument("previous", type=Path)
            c.add_argument("current", type=Path)
        if name == "check-files":
            c.add_argument("root", type=Path)
            c.add_argument("manifest", type=Path)
            c.add_argument("--signers", type=Path, required=True)
            c.add_argument("--run-id", required=True, help="unique scheduled observation ID, stable across retries")
        if name == "ingest":
            c.add_argument("input", type=Path)
            c.add_argument("--format", choices=("jsonl", "windows-xml", "evtx", "dpkg", "auditd", "nftables"), default="jsonl")
            c.add_argument("--epoch", help="stable host and source generation for the export")
            c.add_argument("--utc-offset", help="original dpkg log UTC offset, e.g. +00:00")
            c.add_argument("--host", help="pseudonymous host for cross-channel XML correlation")
            c.add_argument("--boot", help="boot identifier paired with --host")
        if name == "query":
            c.add_argument("view", choices=("all", "downloads", "installs", "software_changes", "installer_failures",
                                            "executions", "outbound", "files", "integrity", "jobs", "advisories", "malware",
                                            "controls", "posture", "protection", "application_control", "scripts",
                                            "retention", "gaps", "detections", "alerts"))
            c.add_argument("--since", type=timestamp)
            c.add_argument("--until", type=timestamp)
            c.add_argument("--pid", type=int)
            for key in ("image", "process-guid", "path", "package", "remote-ip", "rule"):
                c.add_argument("--" + key)
        if name == "verify":
            c.add_argument("--checkpoint", type=Path)
            c.add_argument("--signers", type=Path)
        if name == "checkpoint":
            c.add_argument("--previous", help="SHA-256 of the previous independently retained receipt")
            c.add_argument("--output", type=Path, help="write exact unsigned receipt bytes to a new file")
        if name == "check-artifact":
            c.add_argument("artifact", type=Path)
        if name == "anchor":
            c.add_argument("--store", required=True, type=Path)
            c.add_argument("--key", required=True, type=Path)
            c.add_argument("--signers", required=True, type=Path)
    return p


def in_range(t, start, end):
    return t is not None and (not start or t >= start) and (not end or t <= end)


def malformed(ev):
    """Why a verified record cannot be classified by the views (or correlated), else None."""
    fields = ev.get("fields")
    text = lambda value: value is None or isinstance(value, str)
    if not isinstance(fields, dict):
        return "fields is not an object"
    if not all(isinstance(ev.get(k), str) for k in ("class", "source", "action")):
        return "class, source or action is not a string"
    if not text(ev.get("record")) or not text(ev.get("occurred")):
        return "record or occurred has the wrong type"
    if not all(text(fields.get(k)) for k in ("interval_start", "interval_end", "process_guid")) or not (
            fields.get("pid") is None or type(fields["pid"]) is int):
        return "interval, process or pid field has the wrong type"
    if ev["source"] == "inventory" and "interval_start" in fields and not isinstance(ev.get("occurred"), str):
        return "inventory interval without an occurrence time"
    if ev["source"] == "sysmon" or ev["class"] in {"downloads", "files", "connections"}:
        if not isinstance(ev.get("os"), str) or not isinstance(ev.get("occurred"), str) or not (
                text(ev.get("host")) and text(ev.get("boot"))) or not (
                (ev.get("host") and ev.get("boot")) or isinstance(ev.get("epoch"), str)):
            return "correlation identity has the wrong type"
    return None


def query(args, state):
    if args.since and args.until and args.since > args.until:
        raise Invalid("start is later than end")
    results, gaps = [], []
    rows = state.events
    if state.expired_sequence:
        rows = [record for record in rows if int(record["seq"]) > state.expired_sequence]
        gaps.append({"source": "retention", "action": "local_history_expired", "record": None, "interval": [None, None],
                     "from_seq": "1", "through_seq": str(state.expired_sequence),
                     "reason": "original event details are available from the independent archive"})
    problems = [malformed(record["evidence"]) for record in rows]
    processes = ProcessIndex([r for r, p in zip(rows, problems) if p is None])
    for record, problem in zip(rows, problems):
        ev = record["evidence"]
        if problem:
            # Never dropped: listed in every view's gaps and returned, flagged, by the all view.
            gaps.append({"seq": record["seq"], "source": ev.get("source") if isinstance(ev.get("source"), str) else None,
                         "action": "malformed_record", "record": None, "interval": [None, None], "reason": problem})
            if args.view == "all":
                results.append({**record, "malformed": problem})
            continue
        fields = ev["fields"]
        is_gap = ev["class"] == "health" and fields.get("state") != "healthy"
        overlaps = (not args.since or not fields.get("interval_end") or fields["interval_end"] >= args.since) and (
            not args.until or not fields.get("interval_start") or fields["interval_start"] <= args.until)
        if is_gap and overlaps:
            gaps.append({"seq": record["seq"], "source": fields.get("source", ev["source"]),
                         "action": ev["action"], "record": ev.get("record"), "interval": [fields.get("interval_start"), fields.get("interval_end")]})
        if args.view == "gaps":
            if not is_gap or not overlaps:
                continue
        elif args.since or args.until:
            if ev["source"] == "inventory" and "interval_start" in fields:
                if (args.since and ev["occurred"] < args.since) or (args.until and fields["interval_start"] > args.until):
                    continue
            elif not in_range(ev.get("occurred"), args.since, args.until):
                continue
        if args.view == "outbound":
            if ev["class"] != "connections" or fields.get("direction") != "outbound":
                continue
        elif args.view == "jobs":
            if ev["source"] != "scheduler":
                continue
        elif args.view not in {"all", "gaps"} and ev["class"] != args.view:
            continue
        if any(getattr(args, col) is not None and fields.get(col) != getattr(args, col)
               for col in ("pid", "image", "process_guid", "path", "package", "remote_ip", "rule")):
            continue
        link = processes.link(ev)
        results.append({**record, "related_process": link} if link else record)
    return {"coverage": "known gaps" if gaps else "saved records only; completeness unknown",
            "gaps": gaps, "count": len(results), "records": results}


def isolated():
    """Was Python started in isolated mode (-I)?"""
    return bool(sys.flags.isolated)


def interpreter():
    """What the running Python says about itself: (the program it says it is, the program that runs, the folder it
    takes for its own, the folder of the installation behind it)."""
    return sys.executable, getattr(sys, "_base_executable", None), sys.prefix, sys.base_prefix


def same_path(one, other):
    return os.path.normcase(os.path.abspath(one)) == os.path.normcase(os.path.abspath(other))


def elevated():
    import ctypes
    return os.name == "nt" and bool(ctypes.windll.shell32.IsUserAnAdmin())


def require_isolated(cmd):
    """Refuse an elevated run of a command that changes Windows unless Python is isolated: without -I, Python also
    loads code from the current folder and from PYTHONPATH, here with administrator rights. An unelevated run (a plan,
    a test) is not refused.

    Refuse it, too, when Python says that it is another program than the one that runs, unless it is the python.exe
    of a virtual environment, which is what the installer creates. The environment variable __PYVENV_LAUNCHER__ does
    that, also in isolated mode: it names another folder as Python's own. Python removes the variable itself at start
    (seen on 3.14), so it cannot be looked for; what stays is that sys.executable and sys._base_executable differ. Not a
    guarantee: code loaded from such a folder runs before any line of wardbook and could falsify what is read here.
    The protection is how Python is started: the installed python.exe, by its full path."""
    if not elevated():
        return
    if not isolated():
        raise Invalid(cmd + " is running with administrator rights, but Python was not started in isolated mode; "
                      "start it as: python -I -B -m wardbook " + cmd + " ... (without -I, Python also loads code "
                      "from the current folder and from PYTHONPATH, with administrator rights)")
    exe, base, prefix, base_prefix = interpreter()
    if not all(isinstance(place, str) and place for place in (exe, base, prefix, base_prefix)):
        raise Invalid(cmd + " is running with administrator rights, but this Python does not say which program it is "
                      "and where its installation is, so neither can be checked. Nothing was read or changed. Start "
                      "the installed python.exe by its full path")
    if not same_path(exe, base):
        # A virtual environment: its own folder, which holds pyvenv.cfg, and its python.exe in the Scripts folder.
        environment = (not same_path(prefix, base_prefix) and same_path(os.path.dirname(exe), os.path.join(prefix, "Scripts"))
                       and os.path.isfile(os.path.join(prefix, "pyvenv.cfg")))
        if not environment:
            raise Invalid(cmd + " is running with administrator rights, but this Python says that it is another "
                          "program (" + windows_controls.shown(exe, 300) + ") than the one that runs ("
                          + windows_controls.shown(base, 300) + "), and it is not the python.exe of a virtual "
                          "environment. The environment variable __PYVENV_LAUNCHER__ does that, also in isolated mode: "
                          "it names another folder as Python's own. Nothing was read or changed. Open a new elevated "
                          "console and start the installed python.exe by its full path")


def check_python(cmd):
    """Refuse an elevated run unless the folders the running Python says it runs from can be changed by administrators
    only: the folder of its program, the folder it takes for its own (the virtual environment), and the same two of
    the installation behind it, which is the program that really runs. control.protected for each: the folder and
    every folder above it. Run after require_isolated; an unelevated run is not checked. Like every check made from
    inside the program it checks, it shows that the installation is where it should be, not that nothing ran first."""
    if not elevated():
        return
    exe, base, prefix, base_prefix = interpreter()
    places = []
    for place in (os.path.dirname(exe), prefix, os.path.dirname(base), base_prefix):
        if not any(same_path(place, seen) for seen in places):
            places.append(place)
    for place in places:
        named = windows_controls.shown(place, 300)
        try:
            control.protected(Path(place))
        except Invalid as exc:
            if not any(words in str(exc) for words in control.UNPROTECTED):
                raise Invalid("the protection check of the Python installation at " + named + " could not run ("
                              + str(exc) + "); this says nothing about whether the location is protected; make sure "
                              "Windows PowerShell runs in Full Language Mode and retry; for a rollback that cannot "
                              "wait, the signed plan's rollback_operation describes the manual steps") from exc
            raise Invalid(cmd + " is running with administrator rights, but the Python it runs in is not protected "
                          "from non-administrators: " + named + " (" + str(exc) + "). A program without administrator "
                          "rights could put code there that runs with administrator rights. Nothing was read or "
                          "changed. Start the python.exe of the installed Wardbook (under Program Files) by its full "
                          "path") from exc
        except (OSError, ValueError, SubprocessError) as exc:
            raise Invalid("the protection check of the Python installation at " + named + " could not run ("
                          + type(exc).__name__ + ": " + str(exc) + "); this says nothing about whether the location is "
                          "protected; retry; for a rollback that cannot wait, the signed plan's rollback_operation "
                          "describes the manual steps") from exc


def run(args):
    cmd = args.command
    if cmd == "notifier":  # in-process callers of main(); `python -m wardbook notifier` is handed over at the top
        from . import notifier
        notifier.run(args.feed)
        return {"feed": str(args.feed)}
    if cmd == "alerts-evaluate":
        from .alerts import update
        from .snapshot import drive_devices
        return {"added": update(args.journal, config.load(args.config, args.config_signers), devices=drive_devices)}
    if cmd == "outbound-report":
        from datetime import datetime
        from .appcontrol import read_devices
        from .outbound import Learner
        from .snapshot import drive_devices, system_volume
        config.load(args.config, args.config_signers)
        now = datetime.fromisoformat(args.now or utc_now())
        return Learner.seed(args.journal, now.timestamp, system_volume(), *read_devices(drive_devices)).report(
            now, args.window_days)
    if cmd == "appcontrol-report":
        from datetime import datetime
        import re
        from .appcontrol import Learner, full_report, read_devices
        from .snapshot import drive_devices, system_volume
        cfg = config.load(args.config, args.config_signers)
        if args.developer_zone is not None:  # the checks the signed [appcontrol] developer_zone gets, and no drive root
            if re.fullmatch(r"[A-Za-z]:\\*", args.developer_zone):
                raise Invalid("the developer zone must not be a drive root")
            try:
                config.validate_appcontrol({"developer_zone": args.developer_zone}, "windows")
            except Invalid as exc:
                raise Invalid(f"invalid developer zone: {exc}") from None
        zone = args.developer_zone if args.developer_zone is not None else cfg.appcontrol.get("developer_zone")
        now = datetime.fromisoformat(args.now or utc_now())
        if args.all:
            if sys.stdout is None:
                raise Invalid("appcontrol-report --all needs standard output")
            files = 0
            for row in full_report(args.journal, now, zone, system_volume(), *read_devices(drive_devices)):
                sys.stdout.buffer.write(canonical(row) + b"\n")
                files += 1
            return {"complete": True, "files": files}
        return Learner.seed(args.journal, now.timestamp, system_volume(), *read_devices(drive_devices)).report(now, zone)
    if cmd == "alert-members":
        from .alerts import members
        return members(args.journal, args.alert, args.limit)
    if cmd in ("alert-ack", "alert-close", "alert-close-many"):
        from .alerts import close_matching, disposition
        import ctypes
        if os.name != "nt" or not ctypes.windll.shell32.IsUserAnAdmin():
            raise Invalid("recording an owner disposition requires a Windows administrator")
        if cmd == "alert-close-many":
            return close_matching(args.journal, args.rule, args.subject, args.note, args.yes)
        return disposition(args.journal, args.id, "closed" if cmd == "alert-close" else "acknowledged", args.note)
    if cmd == "defender-restore":
        import ctypes
        if os.name != "nt" or not ctypes.windll.shell32.IsUserAnAdmin():
            raise Invalid("defender-restore requires a Windows administrator: run it in Terminal (Admin)")
        # It runs this package with administrator rights, so it gets what control-apply gets: an isolated Python,
        # unrestricted PowerShell for the checks, code and signers that non-administrators cannot replace, and the
        # Windows OpenSSH client for the signature.
        require_isolated(cmd)
        restricted = control.restricted_shell()
        if restricted:
            control.refuse_restricted(args, restricted)
        check_python(cmd)
        control.check_code()
        control.check_signers(args.config_signers)
        from .defender_restore import restore
        # The trusted folder comes only from the verified signed configuration, never from the command line.
        cfg = config.load(args.config, args.config_signers, verifier=control.verifier())
        return restore(args.journal, cfg, args.item, args.yes, args.page)
    if cmd == "retention-prepare":
        return retention.prepare(args)
    if cmd == "retention-apply":
        return retention.apply(args)
    if cmd in {"retention-restore", "retention-reindex"}:
        return retention.recover(args)
    if cmd == "posture-state":
        import platform
        profile = platform.system().lower()
        return {"profile": profile, "observed": posture.sample(profile, posture.TYPES.get(profile, {}))}
    if cmd == "check-posture":
        return posture.check(args.journal, config.load(args.config, args.config_signers), args.run_id)
    if cmd == "control-catalog":
        return windows_controls.all_controls()
    if cmd == "control-target":
        return windows_controls.machine()
    if cmd == "control-report":  # read-only: no signers, no ledger; run elevated, it gets the control commands' checks
        from . import wouldblock
        require_isolated(cmd)
        check_python(cmd)
        report, programs = wouldblock.recompute(args.journal, wouldblock.from_plan(parse(control.bounded(args.plan))))
        if args.all:
            if sys.stdout is None:
                raise Invalid("control-report --all needs standard output")
            for program in programs:
                sys.stdout.buffer.write(canonical(wouldblock.shown_program(program)) + b"\n")
            return {"complete": True, "programs": len(programs), "all_sha256": report["all_sha256"],
                    "statement": wouldblock.statement(report)}
        return wouldblock.shown_report(report)
    if cmd.startswith("control-"):
        require_isolated(cmd)
        check_python(cmd)
        control.check_signers(args.signers)
        if cmd == "control-plan":
            control.check_destination(args.output)
    if cmd in {"control-plan", "control-apply"}:
        cfg = config.load(args.config, args.signers, verifier=control.verifier())
        return control.preview(args, cfg) if cmd == "control-plan" else control.transaction(args, cfg)
    if cmd == "control-rollback":
        return control.transaction(args, None)
    if cmd in {"control-observe", "control-proof", "control-export"}:
        return control.report(args)
    if cmd == "ingest-control":
        return control.ingest_receipt(args)
    if cmd == "custody-enroll":
        return provision(args.identity_file, args.exchange, args.vault)
    if cmd == "custody-receive":
        return receive(args.exchange, args.vault, args.key, args.signers)
    if cmd == "custody-status":
        return custody_status(args.vault, args.signers, args.max_age_seconds)
    if cmd == "deliver":
        cfg = config.load(args.config, args.config_signers)
        if not cfg.delivery:
            raise Invalid("signed configuration must select the checkpoint exchange")
        return offer(args.journal, Path(cfg.delivery["exchange"]), Path(cfg.delivery["signers"]))
    if cmd == "serve":
        return foreground(args)
    if cmd == "windows-service":
        return dispatch_scm(args)
    if cmd == "service-status":
        return read_status(args.journal)
    if cmd == "write-snapshot":
        return write_once(args.journal, args.output, config.load(args.config, args.config_signers))
    workers = {"stage-worker": stage_release, "run-due": run_due, "acknowledge-job": acknowledge,
               "restore-backup": restore_backup}
    if cmd in workers:
        return workers[cmd](args, config.load(args.config, args.config_signers))
    if cmd == "snapshot-packages":
        return snapshot_packages(args.output, args.scope_id)
    if cmd == "baseline-files":
        return make_baseline(args.root, args.files, args.output, args.scope_id)
    if cmd in ("plan", "ingest", "watch-dpkg", "watch-audit", "watch-windows", "reconcile-packages", "check-files", "check-artifact"):
        cfg = config.load(args.config, args.config_signers)
        if cmd == "check-files":
            return check_baseline(args.journal, args.root, args.manifest, args.signers, args.run_id, cfg)
        if cmd == "reconcile-packages":
            return reconcile_packages(args.journal, args.previous, args.current, cfg)
        if cmd == "watch-windows":
            return watch_windows(args.journal, args.source, args.epoch, cfg, args.seconds)
        if cmd == "watch-audit":
            return watch_audit(args.journal, args.input, args.epoch, cfg, args.seconds)
        if cmd == "watch-dpkg":
            return watch_dpkg(args.journal, args.input, args.epoch, args.utc_offset, cfg, args.seconds,
                              ready=lambda: print("wardbook: following dpkg log", file=sys.stderr, flush=True))
        if cmd == "plan":
            result = config.plan(cfg, args.config_signers is not None)
            if args.snapshot:
                result["comparison"] = compare(args.snapshot, cfg)
            return result
        if cmd == "check-artifact":
            expected = cfg.pins.get(args.artifact.name)
            if not expected:
                raise Invalid("artifact has no configured pin")
            with args.artifact.open("rb") as src:
                got = hashlib.file_digest(src, "sha256").hexdigest()
            if got != expected:
                raise Invalid("artifact digest mismatch")
            return {"sha256": got, "verification": "digest matched; publisher verification pending"}
        if args.format != "jsonl" and not args.epoch:
            raise Invalid("native export requires a stable --epoch")
        if args.format in {"windows-xml", "evtx"}:
            if bool(args.host) != bool(args.boot):
                raise Invalid("cross-channel XML correlation needs both --host and --boot")
            reader = read_evtx if args.format == "evtx" else read_xml
            events = reader(args.input, args.epoch, cfg, args.host, args.boot)
        elif args.format == "dpkg":
            events = read_dpkg(args.input, args.epoch, args.utc_offset, cfg)
        elif args.format in {"auditd", "nftables"}:
            events = read_linux(args.input, args.epoch, cfg, args.format)
        else:
            events = read_input(args.input, cfg)
        def classified():
            for event in events:
                yield event
                result = rule_result(event)
                if result:
                    yield result
        return journal.append(args.journal, classified())
    if cmd == "init":
        journal.init(args.journal)
        return {"journal": str(args.journal), "state": "initialized"}
    if cmd == "query":
        return query(args, journal.inspect(args.journal, include_events=True))
    if cmd == "anchor":
        return anchor(args.journal, args.store, args.key, args.signers)
    receipt = None
    if cmd == "verify" and (args.checkpoint or args.signers):
        if not args.checkpoint or not args.signers:
            raise Invalid("checkpoint and independent trusted signers are both required")
        raw = args.checkpoint.read_bytes()
        config.signature(raw, str(args.checkpoint) + ".sig", args.signers, "wardbook-checkpoint-v1")
        receipt = parse(raw)
        if not isinstance(receipt, dict) or receipt.get("type") != "checkpoint-v1":
            raise Invalid("invalid checkpoint")
    state = journal.inspect(args.journal, checkpoint=receipt)
    tip = {**state.identity, "sequence": str(state.sequence), "digest": state.digest.hex()}
    if cmd == "checkpoint":
        import re
        if not state.sequence or (args.previous and not re.fullmatch("[0-9a-f]{64}", args.previous)):
            raise Invalid("checkpoint requires a nonempty stream and valid previous receipt ID")
        candidate = {**tip, "type": "checkpoint-v1", "time": utc_now(), "previous": args.previous}
        if args.output:
            with args.output.open("xb") as out:
                out.write(canonical(candidate) + b"\n")
                out.flush()
                os.fsync(out.fileno())
        return candidate
    return {**tip, "events": len(state.keys), "segments": state.segments,
            "expired_segments": state.expired_segments, "expired_through_sequence": str(state.expired_sequence),
            "pending": len(list(args.journal.glob("*.pending"))),
            "assurance": "signed prefix verified" if receipt else "local chain only",
            "verified_prefix": receipt.get("sequence") if receipt else None,
            "verified_prefix_time": receipt.get("time") if receipt else None}


def main(argv=None):
    args = cli().parse_args(argv)
    try:
        result = run(args)
        if sys.stdout is not None:
            lines = result if args.command == "alert-members" else [result]  # JSON lines: a header, then one per subject
            sys.stdout.buffer.write(b"".join(canonical(line) + b"\n" for line in lines))
        if args.command == "run-due" and any(item["status"] in {"failed", "interrupted"} for item in result["jobs"]):
            return 2
        if args.command == "custody-status" and not result["current"]:
            return 2
        if args.command == "service-status" and not result["heartbeat_current"]:
            return 2
        return 0
    except (ValueError, OSError, RuntimeError, TimeoutExpired) as exc:
        print(f"wardbook: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
