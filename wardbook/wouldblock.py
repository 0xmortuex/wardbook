"""The would-block report: what a stronger Defender or LSA protection mode would have stopped, counted from the journal
over the time the weaker mode was in place (design: the "Soon" release plan, sections 2.1 to 2.3).

Read-only, and it reads the journal only. It never reads the control ledger and never calls
windows_controls.prior_apply: the caller (the planning command) picks the ledger entry of the weaker mode and hands it
in, with the weaker mode's name. The entry's time starts the window; the report time ends it. lsa-protection has no
weaker mode in the ledger (Windows audits LSA plug-ins by itself): its window starts audit_days before the report time.

What is counted, by control and weaker mode (events.MAP names; the event ids in brackets):
- an ASR rule after audit: asr_audited (1122) with the rule's GUID;
- an ASR rule after warn: asr_blocked (1121) and asr_warn_overridden (1129) with the rule's GUID; the 1129 records are
  also counted apart, as allowed through by the person at the keyboard;
- mp-network-protection block after audit: network_protection_audited (1125);
- mp-pua block after audit: pua_reported (1160), by the file Defender reported (threat_path);
- mp-cfa block-disk after audit: nothing (not measurable); controlled_folder_audited (1124) is counted apart;
- lsa-protection: shared_section_would_block (3065) and signing_level_would_block (3066) whose process is lsass.exe, by
  the plug-in file (path); records that name no process are counted apart, never as lsass.exe; other processes are not
  counted.
https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender
https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection

Status, in this order: not_measurable (block-disk; an Office rule with no Office under Program Files; LSA with Smart App
Control on), incomplete (a gap overlaps the window: a health gap of the source channel or one that names no source, a
malformed record, the journal or its retained part starting after the window start, or, for Defender, the control's own
setting changed (5007) or a protection state other than enabled), no_evidence (the channel has no record of any kind in
the window; for lsa-protection also no counted record at all), else evidence. Only evidence with counted records is
worded as a finding (statement).

The report stores each program's text as the event wrote it. It is shown to the owner only through shown()."""
from datetime import datetime, timedelta
import unicodedata

from . import windows_controls as win
from .alerts import HIGH_PLACES, locate
from .appcontrol import segments
from .codec import Invalid, canonical, sha, timestamp


def malformed(ev):
    """Why a verified record cannot be classified, else None: the query views' own test (wardbook.__main__),
    restated here, as outbound.py does, so that this module does not import the command line."""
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

TYPE = "wardbook-would-block-v1"
STATUSES = ("evidence", "incomplete", "no_evidence", "not_measurable")
MAX_PROGRAMS, MAX_GAPS, MAX_BYTES, SHOWN, MAX_AUDIT_DAYS = 32, 16, 48 * 1024, 300, 90
LSA = "lsa-protection"
OFFICE_RULES = {"asr-office-children", "asr-office-injection", "asr-office-communication-children"}
ASR_WEAKER = {"warn": ("audit",), "block": ("audit", "warn")}  # target mode: the weaker modes a report may start from
PREFERENCE_WEAKER = {("mp-network-protection", "block"): "audit", ("mp-pua", "block"): "audit",
                     ("mp-cfa", "block-disk"): "audit"}
ASR_COUNTED = {"audit": ("asr_audited",), "warn": ("asr_blocked", "asr_warn_overridden")}
# control: (source channel, actions counted, the event field that names the program)
COUNTED = {"mp-network-protection": ("defender", ("network_protection_audited",), "image"),
           "mp-pua": ("defender", ("pua_reported",), "threat_path"),
           "mp-cfa": ("defender", (), None),
           LSA: ("codeintegrity", ("shared_section_would_block", "signing_level_would_block"), "path")}
# Counts shown apart, each with its fixed words.
APART = {"allowed_through": "allowed through by the person at the keyboard (1129), also counted above",
         "process_not_named": "records that name no process (3065 or 3066), not counted as lsass.exe",
         "folder_writes_recorded": "folder writes recorded today (1124), which block-disk stops recording"}
CFA_LINE = ("disk-sector evidence cannot be measured from the audit records; this report shows nothing about what "
            "block-disk will block")
OFFICE_LINE = ("Office was not found under Program Files, and Microsoft enforces this rule only for Office installed "
               "there (ASR reference); this report shows nothing about what the rule will block")
SAC_LINE = ("Smart App Control is on, and Windows writes no LSA plug-in audit record while it is on (LSA protection "
            "page); this report shows nothing about what LSA protection will block")
LSA_WINDOW = "window not bound to a ledger entry: Windows audits LSA plug-ins by default"
LSA_UNCOLLECTED = ("no 3065 or 3066 record of lsass.exe in this window, and the journal cannot show whether these "
                   "events were being collected for the whole window (they are collected only since this release, and "
                   "an upgraded collector does not read back past its bookmark); this report shows nothing about what "
                   "LSA protection will block")
ORDER = ("programs are listed in a place users can write first (Downloads, Temp, Tmp, AppData, ProgramData, "
         "Users\\Public), then by number of records, most first, then by their text")
# The Defender 5007 setting class (windows_xml.DEFENDER_SETTINGS) that names each control's own setting.
SETTING_CLASS = {"mp-network-protection": "network_protection", "mp-pua": "pua", "mp-cfa": "cfa"}
# The ASR rule action that each weaker mode writes: audit 2, as windows_controls.desired writes it and prior_apply
# reads it; warn 6, which the plan (2.4) gives to the ASR package and windows_controls does not write yet. The
# preferences take theirs from windows_controls.PREFERENCES[control].modes.
ASR_VALUE = {"audit": 2, "warn": 6}
# Health records that name no source but can stand for a lost event: a line `wardbook ingest` rejected (events.py,
# windows_xml.rejected) and the journal's own notes (rejected or conflicting evidence, a recovered batch).
UNNAMED = {"import", "journal"}
EXCLUSIONS = ("Defender writes no audit event for a program in an excluded folder for the rules that honour antivirus "
              "exclusions, so this report may under-count. Microsoft lists the ASR rules that ignore those exclusions on "
              "its ASR overview page (https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-"
              "overview).")
# Shown escaped: control characters, bidirectional overrides and isolates, lone surrogates.
BIDI = frozenset((*range(0x202A, 0x202F), *range(0x2066, 0x206A)))


def required(control, mode):
    """Does a plan for this control and target mode need a would-block report (plan 2.1)?"""
    if control == LSA:
        return True
    if control.startswith("asr-") and control[4:] in win.ASR:
        return mode in ASR_WEAKER
    return (control, mode) in PREFERENCE_WEAKER


def spec(control, mode, weaker_mode):
    """(source channel, actions counted, program field, ASR rule GUID or None) for a report; raises for any other."""
    if not isinstance(control, str) or not isinstance(mode, str) or not required(control, mode):
        raise Invalid(f"no would-block report exists for control {control!r} in mode {mode!r}")
    if control == LSA:
        if weaker_mode is not None:
            raise Invalid("lsa-protection has no weaker mode in the ledger; a report for it takes none")
        return (*COUNTED[LSA], None)
    if control.startswith("asr-"):
        if weaker_mode not in ASR_WEAKER[mode]:
            raise Invalid(f"a {mode} report for {control} starts from one of {', '.join(ASR_WEAKER[mode])}, "
                          f"not {weaker_mode!r}")
        return "defender", ASR_COUNTED[weaker_mode], "image", win.ASR[control[4:]]
    if weaker_mode != PREFERENCE_WEAKER[control, mode]:
        raise Invalid(f"a {mode} report for {control} starts from {PREFERENCE_WEAKER[control, mode]}, not {weaker_mode!r}")
    return (*COUNTED[control], None)


def inputs_checked(control, office, smart_app_control):
    """The facts the caller read and handed in: Office under Program Files (the three Office rules only) and Smart App
    Control on (lsa-protection only). Anything else is refused, so a recompute cannot silently differ."""
    if control in OFFICE_RULES:
        if type(office) is not bool:
            raise Invalid(f"{control} needs whether Office is installed under Program Files (true or false)")
    elif office is not None:
        raise Invalid(f"{control} takes no Office detection")
    if control == LSA:
        if type(smart_app_control) is not bool:
            raise Invalid("lsa-protection needs whether Smart App Control is on (true or false)")
    elif smart_app_control is not None:
        raise Invalid(f"{control} takes no Smart App Control state")
    return {"office_under_program_files": office, "smart_app_control": smart_app_control}


def unmeasurable(control, mode, inputs):
    """The fixed line of a not_measurable report, or None when the report can be measured."""
    if control == "mp-cfa" and mode == "block-disk":
        return CFA_LINE
    if control in OFFICE_RULES and inputs["office_under_program_files"] is False:
        return OFFICE_LINE
    if control == LSA and inputs["smart_app_control"] is True:
        return SAC_LINE
    return None


def entry_time(control, entry):
    """The time of the weaker-mode ledger entry the caller picked: a control-helper apply_configured or apply_confirmed
    of this control, as the ledger holds it. Whether prior_apply accepts it is the caller's check, not this one."""
    if (not isinstance(entry, dict) or entry.get("source") != "control-helper"
            or entry.get("action") not in ("apply_configured", "apply_confirmed")
            or not isinstance(entry.get("fields"), dict) or entry["fields"].get("item") != control):
        raise Invalid(f"the weaker-mode entry is not a control-helper apply_configured or apply_confirmed of {control}")
    return timestamp(entry.get("occurred"))


def build(root, control, mode, weaker_mode, entry, now, *, audit_days=None, office=None, smart_app_control=None,
          tip=None):
    """The report for a plan of control in mode, made at now (an ISO 8601 time with offset).

    entry: the weaker-mode ledger entry (an evidence object of the control ledger) the caller picked; its time starts
    the window. For lsa-protection entry is None and audit_days (0 to 90) sets the start before now.
    office, smart_app_control: see inputs_checked. tip: {"sequence", "digest"} to read the journal only up to that
    entry (a recompute), or None to read all of it."""
    end = timestamp(now)
    if control == LSA:
        if entry is not None:
            raise Invalid("lsa-protection has no weaker mode in the ledger; a report for it takes no ledger entry")
        if type(audit_days) is not int or not 0 <= audit_days <= MAX_AUDIT_DAYS:
            raise Invalid(f"audit_days must be an integer from 0 to {MAX_AUDIT_DAYS}")
        start = timestamp((datetime.fromisoformat(end) - timedelta(days=audit_days)).isoformat())
    else:
        if audit_days is not None:
            raise Invalid("audit_days sets the window of lsa-protection only; other windows start at the ledger entry")
        start = entry_time(control, entry)
    return compute(root, control, mode, weaker_mode, start, end, tip, office, smart_app_control)[0]


def recompute(root, report):
    """(report, every program) built again from a report's own control, modes, window, journal tip and inputs."""
    if not isinstance(report, dict) or report.get("type") != TYPE:
        raise Invalid("not a would-block report")
    window, tip, inputs = report.get("window"), report.get("journal_tip"), report.get("inputs")
    if not isinstance(window, dict) or not isinstance(tip, dict) or not isinstance(inputs, dict):
        raise Invalid("the would-block report lacks its window, journal tip or inputs")
    if window.get("end") != report.get("created"):
        raise Invalid("the would-block report's window does not end at its creation time")
    return compute(root, report.get("control"), report.get("mode"), report.get("weaker_mode"), window.get("start"),
                   report.get("created"), tip, inputs.get("office_under_program_files"), inputs.get("smart_app_control"))


def compute(root, control, mode, weaker_mode, start, end, tip, office, smart_app_control):
    channel, actions, field, rule = spec(control, mode, weaker_mode)
    inputs = inputs_checked(control, office, smart_app_control)
    start, end = timestamp(start), timestamp(end)
    if start > end:
        raise Invalid("the window starts after the report time")
    if tip is not None:
        if (not isinstance(tip, dict) or set(tip) != {"sequence", "digest"} or not isinstance(tip["sequence"], str)
                or not tip["sequence"].isdigit() or not isinstance(tip["digest"], str) or len(tip["digest"]) != 64):
            raise Invalid("invalid journal tip")
        stop = int(tip["sequence"])
    setting = "asr_rule" if rule is not None else SETTING_CLASS.get(control)
    if setting is None:
        assumed = None
    elif rule is not None:
        assumed = ASR_VALUE[weaker_mode]
    else:
        assumed = win.PREFERENCES[control].modes[weaker_mode]

    def restates(fields):
        """A 5007 that only sets the mode the window assumes (the weaker mode's own apply writes one): no gap. A
        missing rule id or number, any change but set, or any other value is a gap. Fields are read as data."""
        if fields.get("change") != "set":
            return False
        if rule is not None:
            return fields.get("rule_id") == rule and type(fields.get("new_action")) is int and fields["new_action"] == assumed
        return type(fields.get("new_number")) is int and fields["new_number"] == assumed

    before = {}  # component: (time, seq, state) of the newest Defender protection state before the window
    programs, apart, gaps = {}, {}, []
    events = channel_records = 0
    first_ingested = None
    st, parts = segments(root)
    if tip is not None and st.sequence > stop:
        raise Invalid("retention has removed the journal up to and past the report's journal tip; the report cannot "
                      "be built again")
    # With a tip, no segment is read once the tip is reached: the next segment is not even opened.
    while tip is None or st.sequence < stop:
        records = next(parts, None)
        if records is None:
            break
        for record in records:
            if tip is not None and int(record["seq"]) > stop:
                break  # a tip inside a segment: refused below, as the digest there cannot be checked
            ingested = timestamp(record.get("ingested"))
            if first_ingested is None:
                first_ingested = ingested
            ev = record["evidence"]
            if malformed(ev):
                if not isinstance(ev.get("source"), str) or ev["source"] == channel:
                    gaps.append({"seq": record["seq"], "source": channel, "action": "malformed_record",
                                 "interval": [None, None]})
                continue
            fields = ev["fields"]
            if ev["class"] == "health":
                named = fields.get("source")
                if fields.get("state") == "healthy" or not (
                        named == channel or named is None and (ev["source"] == channel or ev["source"] in UNNAMED)):
                    continue
                if fields.get("interval_start") or fields.get("interval_end"):
                    if (not fields.get("interval_end") or fields["interval_end"] >= start) and (
                            not fields.get("interval_start") or fields["interval_start"] <= end):
                        gaps.append({"seq": record["seq"], "source": channel, "action": ev["action"],
                                     "interval": [fields.get("interval_start"), fields.get("interval_end")]})
                    continue
                # No interval (a log clear, a rejected line, a journal note). Unlike `wardbook query gaps`, which lists
                # such a record in every window, it is a gap only from its time on: a clear at T cannot remove events
                # after T, and a lost event occurred no later than the record standing for it was ingested. So the
                # time is `occurred`, or, when the record has none, the time it was ingested.
                try:
                    at = timestamp(ev.get("occurred"))
                except Invalid:
                    at = ingested
                if at >= start:
                    gaps.append({"seq": record["seq"], "source": channel, "action": ev["action"], "interval": [None, at]})
                continue
            if ev["source"] != channel:
                continue
            try:
                when = timestamp(ev.get("occurred"))
            except Invalid:
                gaps.append({"seq": record["seq"], "source": channel, "action": "record_without_time",
                             "interval": [None, None]})
                continue
            if channel == "defender" and ev["class"] == "protection" and ev["action"] == "state_observed" and when < start:
                component = fields.get("component")
                if component not in before or when >= before[component][0]:
                    before[component] = (when, record["seq"], fields.get("state"))
            if not start <= when <= end:
                continue
            channel_records += 1
            action = ev["action"]
            if channel == "defender" and ev["class"] == "protection":
                # The protection itself switched off or changed inside the window: what was not recorded then is
                # unknown. Any matching 5007 counts, whatever its values.
                if action == "config_changed" and fields.get("setting_class") == setting and (
                        rule is None or fields.get("rule_id") in (None, rule)) and not restates(fields):
                    gaps.append({"seq": record["seq"], "source": channel, "action": "protection_setting_changed",
                                 "interval": [when, when]})
                elif action == "state_observed" and fields.get("state") != "enabled":
                    gaps.append({"seq": record["seq"], "source": channel, "action": "protection_off",
                                 "interval": [when, when]})
            if control == "mp-cfa" and action == "controlled_folder_audited":
                apart["folder_writes_recorded"] = apart.get("folder_writes_recorded", 0) + 1
            if action not in actions or (rule is not None and fields.get("rule_id") != rule):
                continue
            if control == LSA:
                process = fields.get("image")
                if not isinstance(process, str):
                    apart["process_not_named"] = apart.get("process_not_named", 0) + 1
                    continue
                process = process.casefold()
                if process != "lsass.exe" and not process.endswith("\\lsass.exe"):
                    continue
            if action == "asr_warn_overridden":
                apart["allowed_through"] = apart.get("allowed_through", 0) + 1
            name = fields.get(field) if isinstance(fields.get(field), str) else None
            key = grouping(name)
            entry = programs.get(key)
            if entry is None:  # the first spelling seen is kept
                entry = programs[key] = {"image": name, "count": 0, "first": when, "last": when,
                                         "writable_place": writable_place(name)}
            entry["count"] += 1
            entry["first"], entry["last"] = min(entry["first"], when), max(entry["last"], when)
            events += 1
    if tip is not None and (st.sequence != stop or st.digest.hex() != tip["digest"]):
        raise Invalid("the journal at the report's journal tip is not the journal the report was built from")
    for component, (_, seq, state) in sorted(before.items(), key=lambda item: str(item[0])):
        if state != "enabled":  # switched off before the window and not seen on again before it starts
            gaps.append({"seq": seq, "source": channel, "action": "protection_off", "interval": [start, start]})
    if first_ingested is None or first_ingested >= start:
        # Records are ingested after they occur: when the first record held (after retention, or the journal's very
        # first) was ingested before the window, nothing in the window can be missing from the journal's start.
        gaps.insert(0, {"seq": str(st.expired_sequence), "source": "retention" if st.expired_sequence else "journal",
                        "action": "local_history_expired" if st.expired_sequence else "journal_starts_in_window",
                        "interval": [None, first_ingested]})
    full = sorted(programs.values(), key=lambda p: (p["writable_place"] is None, -p["count"], p["image"] is None,
                                                    p["image"] or ""))
    line = unmeasurable(control, mode, inputs)
    if line is None and control == LSA and not gaps and not events:
        line = LSA_UNCOLLECTED  # never "evidence, 0": the journal cannot show the window was collected
        status = "no_evidence"
    else:
        status = ("not_measurable" if line else "incomplete" if gaps else "no_evidence" if not channel_records
                  else "evidence")
    notes = [line] if line else []
    if control == LSA:
        notes.append(LSA_WINDOW)
    notes.append(ORDER)
    if control.startswith("asr-"):
        notes.append(EXCLUSIONS)
    days = int((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds() // 86400)
    report = {"type": TYPE, "control": control, "mode": mode, "weaker_mode": weaker_mode, "created": end,
              "window": {"start": start, "end": end, "days": days},
              "journal_tip": {"sequence": str(st.sequence), "digest": st.digest.hex()},
              "coverage": {"source": channel, "complete": not gaps, "gaps": gaps[:MAX_GAPS],
                           "gaps_not_shown": max(0, len(gaps) - MAX_GAPS)},
              "status": status, "counted": list(actions), "events": events,
              "programs": full[:MAX_PROGRAMS], "programs_not_shown": max(0, len(full) - MAX_PROGRAMS),
              "all_sha256": sha(canonical(full)), "apart": apart, "inputs": inputs, "notes": notes,
              "unicode": unicodedata.unidata_version}
    while len(canonical(report)) > MAX_BYTES:
        if not report["programs"]:
            raise Invalid("the would-block report exceeds its size cap even without programs")
        report["programs"].pop()
        report["programs_not_shown"] += 1
    return report, full


def grouping(name):
    """The key that groups one program's records: alerts.locate (case folded, separators and prefixes normalised)
    of the NFC form, then NFC again; None for no name. Both casefold() and NFC follow the Unicode version of the Python
    that runs (unicodedata.unidata_version), so the same records can group differently under another version. No
    grouping that ignores case can avoid a case table of some version, so the report records the version it used
    ("unicode"), and a recompute under another version differs from the signed report instead of silently matching."""
    if name is None:
        return None
    text = unicodedata.normalize("NFC", name)
    where = locate(text)
    return unicodedata.normalize("NFC", where[0] + where[1] if where else text.casefold())


def writable_place(path):
    """The place class of a program's folder that users can write: a folder named as in alerts.HIGH_PLACES (downloads,
    temp, tmp), AppData, ProgramData or Users\\Public; None for any other place or no path."""
    where = locate(path)
    if where is None:
        return None
    tail = where[1]
    folders = tail.split("\\")[1:-1]
    for folder in folders:
        if folder in HIGH_PLACES:
            return folder
    if "appdata" in folders:
        return "appdata"
    if tail.startswith("\\programdata\\"):
        return "programdata"
    if tail.startswith("\\users\\public\\"):
        return "users_public"
    return None


def shown(text):
    """Text from an event as it may be shown to the owner: control characters, bidirectional overrides and isolates
    (U+202A-U+202E, U+2066-U+2069) and lone surrogates become \\x{HEX}; at most SHOWN code points, keeping the tail
    (the file name) after "…" when longer, cut on whole escapes."""
    pieces = [f"\\x{{{ord(c):x}}}" if unicodedata.category(c) == "Cc" or ord(c) in BIDI or "\ud800" <= c <= "\udfff"
              else c for c in str(text)]
    if sum(map(len, pieces)) <= SHOWN:
        return "".join(pieces)
    kept, size = [], 1
    for piece in reversed(pieces):
        if size + len(piece) > SHOWN:
            break
        kept.append(piece)
        size += len(piece)
    return "…" + "".join(reversed(kept))


def shown_program(program):
    return {**program, "image": None if program["image"] is None else shown(program["image"])}


def shown_report(report):
    """The report with every program's text escaped by shown(), and its statement, for printing."""
    return {**report, "programs": [shown_program(p) for p in report["programs"]], "statement": statement(report)}


def summary(report):
    """The short record of a checked report that an apply keeps in its apply_intent entry (would_block_summary) and the
    panel shows: status, counts and window only, never a program's text or an event field's value."""
    window = report["window"]
    return {"status": report["status"], "events": report["events"],
            "programs": len(report["programs"]) + report["programs_not_shown"],
            "window": {"start": window["start"], "end": window["end"], "days": window["days"]},
            "coverage_complete": report["coverage"]["complete"]}


def plural(count, word):
    return f"{count} {word}" + ("" if count == 1 else "s")


def statement(report):
    """The fixed words for a report's status, then every count shown apart. Only evidence with counted records is
    worded as a finding; evidence with none says only that no record of this kind exists, never "would have stopped
    0"."""
    status, days = report.get("status"), plural(report["window"]["days"], "day")
    if status == "evidence" and report["events"]:
        programs = len(report["programs"]) + report["programs_not_shown"]
        times = plural(report["events"], "time")
        if report["control"] == LSA:
            text = (f"In {days} of Windows' own audit, LSA protection would have stopped at least "
                    f"{plural(programs, 'plug-in')} from loading, at least {times}.")
        else:
            text = (f"In {days} of {report['weaker_mode']}, Defender would have stopped {plural(programs, 'program')} "
                    f"{times}.")
    elif status == "evidence":
        text = (f"No record of this kind ({', '.join(report['counted'])}) in {days} of {report['weaker_mode']}; this "
                "does not show that the stronger mode will stop nothing.")
    elif status == "incomplete":
        text = (f"Incomplete: the journal has a gap in the {report['coverage']['source']} records of this window, so "
                "this report does not say what would be blocked.")
    elif status == "no_evidence" and report["control"] == LSA:
        text = "No evidence: " + LSA_UNCOLLECTED + "."
    elif status == "no_evidence":
        text = (f"No evidence: the {report['coverage']['source']} log recorded nothing in this window, so this report "
                "does not say what would be blocked.")
    elif status == "not_measurable":
        text = "Not measurable: " + unmeasurable(report["control"], report["mode"], report["inputs"]) + "."
    else:
        raise Invalid("unknown would-block report status")
    apart = [f"{words}: {report['apart'][key]}" for key, words in APART.items() if report["apart"].get(key)]
    return text + (" Shown apart: " + "; ".join(apart) + "." if apart else "")


def from_plan(plan):
    """The would-block report a change plan carries (its would_block field), checked against the plan's control and
    mode. The plan's signature is not checked here: control-report only reads and prints."""
    if not isinstance(plan, dict) or plan.get("type") != "wardbook-control-v1":
        raise Invalid("invalid change plan")
    report = plan.get("would_block")
    if report is None:
        raise Invalid("this plan carries no would-block report")
    contract = plan.get("contract")
    if (not isinstance(report, dict) or not isinstance(contract, dict) or report.get("control") != contract.get("control")
            or report.get("mode") != contract.get("mode")):
        raise Invalid("the plan's would-block report names another control or mode than the plan")
    return report
