"""defender-restore: put ONE file that Microsoft Defender quarantined back, into the signed trusted folder.

Only on the owner's explicit command, only with Defender's own tool, only into the folder the signed configuration
names ([defender] trusted_folder), that only administrators can change and that Defender's exclusion list holds. The
entry is chosen by a short ID from this command's own listing (--item), never by a pasted file name: a quarantined
file's name is chosen by whoever made the file, and NTFS allows $( ), ' and ` in names. Without --yes it is a dry run.
It never runs the restored file, never changes the exclusion list or the folder's access rights, never names another
quarantine entry and never deletes anything.

Sources (read 2026-12-01):
  MpCmdRun.exe must run elevated; it is in %ProgramFiles%\\Windows Defender and, "always" the latest, in
  %ProgramData%\\Microsoft\\Windows Defender\\Platform\\<antimalware platform version>; "-Restore -ListAll: Lists all
  quarantined items"; "-FilePath <QuarantinedFilePath>: Restores a quarantined item based on the file path of the
  quarantined item"; "-Path <path>: Specifies where to restore the quarantined items. If you use -Path, the item is
  restored to the specified path, but the item isn't removed from quarantine"; "-Output <filename>: Writes all
  quarantined item names to the specified file with UTF-8 encoding" (not used here: see design/windows-controls.md):
  https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus
  "MpCmdRun.exe -Restore -ListAll" in an elevated Command Prompt shows all quarantined files:
  https://learn.microsoft.com/en-us/defender-endpoint/restore-quarantined-files-microsoft-defender-antivirus
Microsoft documents none of these (seen or still UNVERIFIED: design/windows-controls.md):
  the text -Restore -ListAll prints (assumed: a line "ThreatName = <name>", then indented lines
  "<kind>:<path> quarantined at <time>"), its language on a non-English Windows and its encoding when redirected;
  that a listed name never contains a line feed (a name with one could forge listing lines: such an entry then shows
  up as a second entry with the same path, or as a line this command refuses);
  that -Restore -ListAll changes nothing and exits 0, also when nothing is quarantined;
  that -FilePath takes the path as listed and matches it as this command compares paths; the tool may match more
  loosely, so entries of any kind whose paths are equal after Unicode case folding count as duplicates here;
  what the tool does when several items have that path (refused here: it selects by path only; the listing is read
  again immediately before the tool runs, and once more after it, because a second detection of the same path in
  between would make that choice the tool's, not the owner's);
  that -FilePath restores that one file and no other file of the same detection;
  that the file lands directly in the -Path folder under its original name, and what the tool does if a file of that
  name is already there (refused here before the tool runs);
  that the tool exits 0 only when it restored the file, and that it can restore while tamper protection is on;
  that Defender's service can write into a folder only administrators and SYSTEM can change;
  that Defender does not detect the restored file again inside the excluded folder.
"""
import hashlib
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import subprocess
import uuid

from . import control, journal, windows_controls as win
from .codec import Invalid, canonical, sha, utc_now
from .job_config import plain_path, reserved_name

SOURCE = "defender-restore"
LIST_SECONDS, RESTORE_SECONDS = 120, 300
MAX_LISTING = 4 * 1024 * 1024  # bytes of listing output read
SHOWN = 200  # quarantined files on one page of the listing
PATH_LIMIT, THREAT_LIMIT, TIME_LIMIT = 1024, 200, 80
ID_LENGTH = 16  # hex characters of an entry's ID: 64 bits of a SHA-256
ITEM_ID = re.compile(r"[0-9a-fA-F]{%d}" % ID_LENGTH)
THREAT = re.compile(r"ThreatName\s*=\s*(\S.*)")
ENTRY = re.compile(r"\s+([A-Za-z]{1,32}):(.*) quarantined at (.*)")
SAME_PATH = ("another quarantine entry has the same original path, and Defender's tool selects by path only, so "
             "wardbook cannot tell it which one to restore; restore the one you want in Windows Security, Protection "
             "history")
SAME_ID = "another listed entry has the same ID"
UNSHOWN = "its path cannot be shown exactly (it is too long, or holds characters that cannot be printed)"
NOT_PLAIN = "its path is not a plain file path on a drive letter"


# -- the seam: every Windows call of this module; the unit tests replace these and never run the real tool ----------

def tool():
    """MpCmdRun.exe by absolute path from the Windows known-folder API (win.mpcmdrun), never from PATH."""
    return win.mpcmdrun()


def run_tool(argv, what, timeout):
    """One run of Defender's tool: an argument list (no shell), an allow-listed environment, closed standard input and
    a time limit. Invalid on a non-zero exit code; subprocess.TimeoutExpired when the limit passes. Never retried."""
    return win.child_run(argv, what, timeout)


def account():
    """The Windows account running the command, as owner dispositions record it."""
    from .alerts import account as caller
    return caller()


def ready(folder):
    """control.trusted_ready: the folder exists, is a real directory on a fixed disk under its own name, and only
    administrators can change it, anything in it or any folder above it. Invalid otherwise."""
    control.trusted_ready(folder)


def exclusion(folder):
    """Defender's exclusion list as far as it can be read: windows_controls.exclusion_read's state for this folder."""
    return win.exclusion_read(folder)


def effective(folder):
    """Defender's own answer (MpCmdRun -CheckExclusion) to whether the folder is excluded: win.exclusion_effective."""
    return win.exclusion_effective(folder)


# -- the listing -----------------------------------------------------------------------------------------------------

def parse_listing(raw):
    """(items, heading) of `MpCmdRun -Restore -ListAll` output. items: the quarantined items as listed, [{"threat",
    "kind", "path", "quarantined"}]. The format is UNVERIFIED and every string in it is hostile: nothing of an item is
    shown or journaled without win.shown. heading: the first three lines before the first threat line, cleaned (a
    heading, or all the tool said when it listed nothing this code can read). After the first threat line, a line that
    is neither a threat line nor an item line is refused, never skipped."""
    if len(raw) > MAX_LISTING:
        raise Invalid("Defender's quarantine listing is larger than this command reads; nothing was restored")
    text = raw.decode("utf-16", "replace") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "replace")
    items, heading, threat = [], [], None
    for line in text.split("\n"):  # not splitlines: a file name may hold U+2028, which must not start a new line
        line = line.rstrip("\r")
        if not line.strip():
            continue
        named = THREAT.fullmatch(line.strip())
        if named:
            threat = named[1].strip()
            continue
        if threat is None:
            heading.append(line.strip())
            continue
        item = ENTRY.fullmatch(line)
        if not item:
            raise Invalid("Defender's quarantine listing has a line this command cannot read (" + win.shown(line, 200)
                          + "); nothing was restored. Report the listing format so the code can be corrected")
        items.append({"threat": threat, "kind": item[1].casefold(), "path": item[2], "quarantined": item[3].strip()})
    return items, [win.shown(line, 200) for line in heading[:3]]


def item_id(item):
    """The ID of one listed entry: the first ID_LENGTH hex characters of the SHA-256 over its original path, threat name
    and quarantine time, exactly as listed (each prefixed with its length). The same entry gets the same ID in every
    listing; any change to one of the three gives another ID, which is what binds a dry run to the restore after it."""
    parts = (item["path"], item["threat"], item["quarantined"])
    return sha("".join(f"{len(p)}:{p}" for p in parts).encode("utf-8", "surrogatepass"))[:ID_LENGTH]


def entries(items):
    """The quarantined files of a listing, each with its ID, its strings cleaned and bounded for the owner, and
    whether this command can restore it. An entry is not restorable, with the reason next to it, when: its path
    cannot be shown exactly or is not a plain drive-letter file path; another entry has the same ID; or another item
    of any kind has the same path (compared after Unicode case folding, wider than Windows compares, because the
    tool's own matching is not documented). non_ascii marks a path with characters outside printable ASCII, which can
    look like other characters; escaped then shows each of them as <U+XXXX>."""
    from .outbound import visible
    paths = [i["path"].casefold() for i in items]
    files = [i for i in items if i["kind"] == "file"]
    ids = [item_id(i) for i in files]
    out = []
    for item, ident in zip(files, ids):
        path = win.shown(item["path"], PATH_LIMIT)
        exact = path == item["path"] and "\ufffd" not in path
        plain = (plain_path(item["path"], "windows") and len(PureWindowsPath(item["path"]).parts) >= 2
                 and not reserved_name(PureWindowsPath(item["path"]).name))
        why = (UNSHOWN if not exact else NOT_PLAIN if not plain else SAME_ID if ids.count(ident) > 1
               else SAME_PATH if paths.count(item["path"].casefold()) > 1 else None)
        entry = {"id": ident, "threat": win.shown(item["threat"], THREAT_LIMIT), "original_path": path,
                 "quarantined": win.shown(item["quarantined"], TIME_LIMIT), "restorable": why is None}
        if why:
            entry["not_restorable"] = why
        if not path.isascii():
            entry.update(non_ascii=True, escaped=visible(path))
        out.append((entry, item))
    return out


def listing(exe):
    try:
        raw = run_tool([exe, "-Restore", "-ListAll"], "MpCmdRun -Restore -ListAll", LIST_SECONDS)
    except subprocess.TimeoutExpired as exc:
        raise Invalid(f"MpCmdRun -Restore -ListAll did not finish within {LIST_SECONDS} seconds and was stopped; "
                      "nothing was restored") from exc
    return parse_listing(raw)


def event(action, restore_id, fields):
    return {"source": SOURCE, "class": "malware", "action": action, "basis": "observed",
            "key": sha(canonical([SOURCE, action, restore_id])), "record": restore_id, "occurred": utc_now(),
            "fields": fields}


def record(root, action, restore_id, fields):
    result = journal.append(root, [event(action, restore_id, fields)])
    if result["accepted"] != 1:
        raise Invalid("the journal did not accept the " + action + " record")


class Stop(Exception):
    """A stated failure after the intent was recorded: its text becomes the quarantine_restore_failed reason."""


# -- the command -----------------------------------------------------------------------------------------------------

def restore(root, cfg, item=None, yes=False, page=1):
    """List Defender's quarantine with an ID per file (no item; SHOWN files a page, any page can be asked for, so
    every entry's ID can be seen), show what one restore would do (item, no yes) or restore that one file into the
    trusted folder (item and yes). The caller has checked that the process is elevated and that cfg is the verified
    signed configuration. --yes restores only if an entry with exactly that ID is listed at that moment. Order when
    restoring: every refusal, the intent in the journal, the folder checked again, the listing read again and compared,
    one run of the tool, the file checked and hashed, the listing read a third time, the result in the journal. Every
    path after the intent ends in an outcome record."""
    root = Path(root)
    folder = cfg.defender.get("trusted_folder")
    if not folder:
        raise Invalid("no trusted folder is configured: the signed configuration has no [defender] trusted_folder, "
                      "and defender-restore puts a file nowhere else")
    if item is None and yes:
        raise Invalid("--yes restores one file: name it with --item and its ID from the listing")
    if type(page) is not int or page < 1:
        raise Invalid("--page takes the number of a page of the listing: 1 or higher")
    if item is not None and page != 1:
        raise Invalid("--page belongs to the listing: leave it out with --item")
    if item is not None:
        if not isinstance(item, str) or not ITEM_ID.fullmatch(item):
            raise Invalid(f"--item takes the ID of one listed entry: exactly {ID_LENGTH} hexadecimal characters, as "
                          "defender-restore lists them; nothing else is accepted, and a file name never is")
        item = item.lower()
    try:
        journal.identity(root)
    except (OSError, ValueError) as exc:
        raise Invalid("the journal at " + str(root) + " cannot be read, so nothing could be recorded") from exc
    ready(folder)
    state = exclusion(folder)
    if state["excluded"] == "unknown":
        raise Invalid("Defender's exclusion list cannot be read (" + state["reason"] + "), so it is unknown whether "
                      "Defender leaves " + folder + " alone; nothing was restored")
    if state["excluded"] is not True:
        raise Invalid(folder + " is not in Defender's exclusion list, so Defender would remove a restored file again; "
                      "apply the control " + win.TRUSTED_FOLDER + " first. Nothing was restored")
    answer = effective(folder)
    if answer["excluded"] is not True:
        raise Invalid("Defender's exclusion list holds " + folder + ", but Defender's own check (MpCmdRun "
                      "-CheckExclusion) gives " + win.effective_text(answer) + ", so it is not confirmed that Defender "
                      "leaves the folder alone; nothing was restored")
    exe = tool()
    items, heading = listing(exe)
    listed = entries(items)
    if item is None:
        pages = max(-(-len(listed) // SHOWN), 1)
        if page > pages:
            raise Invalid("the listing has " + str(pages) + (" page" if pages == 1 else " pages") + " (" + str(len(listed))
                          + " quarantined files, " + str(SHOWN) + " a page); there is no page " + str(page))
        shown = [e for e, _ in listed[(page - 1) * SHOWN:page * SHOWN]]
        return {"dry_run": True, "quarantined_files": shown, "listed": len(listed), "page": page, "pages": pages,
                "not_shown": len(listed) - len(shown), "other_items": len(items) - len(listed),
                "tool_heading": heading, "trusted_folder": folder,
                "note": "nothing was changed; to see what one restore would do, run the command again with --item and "
                        "the id of one entry" + ("" if pages == 1 else "; this is page " + str(page) + " of "
                                                 + str(pages) + ", in the order Defender lists them: --page <number> "
                                                 "shows another page")}
    matches = [(e, raw) for e, raw in listed if e["id"] == item]
    if not matches:
        raise Invalid("no entry with the ID " + item + " is in Defender's quarantine listing now (" + str(len(listed))
                      + " quarantined files listed" + ("" if items else "; the tool printed: " + " | ".join(heading)
                                                       if heading else "; the tool printed nothing")
                      + "); an entry's ID changes when its path, threat name or quarantine time changes. Run "
                      "defender-restore without --item to list the entries again. Nothing was restored")
    if len(matches) > 1:
        raise Invalid(str(len(matches)) + " listed entries have the ID " + item + ": "
                      + "; ".join(f"{n}. {e['original_path']} ({e['threat']}, quarantined {e['quarantined']})"
                                  for n, (e, _) in enumerate(matches[:4], 1))
                      + ". wardbook cannot tell them apart and restores none")
    chosen, raw = matches[0]
    if not chosen["restorable"]:
        raise Invalid("the entry " + item + " (" + chosen["original_path"] + ") is not restored by this command: "
                      + chosen["not_restorable"] + ". Nothing was restored")
    name = PureWindowsPath(raw["path"]).name
    destination = Path(folder) / name
    if os.path.lexists(destination):
        raise Invalid("a file named " + name + " is already in the trusted folder (" + str(destination) + "); "
                      "wardbook never overwrites: move or rename it yourself, then run the command again. Nothing "
                      "was restored")
    argv = [str(exe), "-Restore", "-FilePath", raw["path"], "-Path", folder]
    plan = {**{k: v for k, v in chosen.items() if k != "restorable"}, "destination": str(destination)}
    if not yes:
        return {"dry_run": True, "would_restore": plan, "command": argv,
                "note": "nothing was changed; to restore this file, run the command again with --item " + item
                        + " --yes. Anything in the trusted folder is not checked by Defender"}
    who = account()
    restore_id = str(uuid.uuid4())
    fields = {**plan, "trusted_folder": folder, "account": who, "tool": str(exe)}
    present = {n.casefold() for n in os.listdir(folder)}
    record(root, "quarantine_restore_intent", restore_id, fields)  # before the tool runs: no unrecorded restore

    def failed(reason, cause):
        try:
            record(root, "quarantine_restore_failed", restore_id, {**fields, "reason": reason})
        except (OSError, ValueError) as exc:
            raise Invalid(reason + "; and the journal record of this failure could not be written ("
                          + type(exc).__name__ + ": " + str(exc) + ")") from cause
    try:
        done = restored(exe, argv, folder, destination, name, present, item, raw["path"])
    except Stop as stop:
        failed(str(stop), stop.__cause__)
        raise Invalid(str(stop)) from stop.__cause__
    except Exception as exc:  # recorded, then raised as it is: no path after the intent ends without an outcome
        failed("the restore did not finish (" + type(exc).__name__ + ": " + win.shown(str(exc), 300) + "); whether the "
               "file was restored is unknown: look in the trusted folder", exc)
        raise
    try:
        record(root, "quarantine_restored", restore_id, {**fields, **done})
    except (OSError, ValueError) as exc:
        raise Invalid("the file was restored to " + str(destination) + " (SHA-256 " + done["sha256"] + "), but the "
                      "journal record could not be written (" + type(exc).__name__ + ": " + str(exc) + ")") from exc
    return {"restored": True, **plan, "sha256": done["sha256"], "bytes": done["bytes"], "account": who,
            "may_be_another_entry": done["may_be_another_entry"], "warnings": done["warnings"],
            "note": "the file is in the trusted folder, where Defender does not check it; it was not run. Microsoft "
                    "documents that a file restored with -Path also stays in quarantine"}


def restored(exe, argv, folder, destination, name, present, item, path):
    """The part of a restore after the intent: the folder checked again, the listing read again and compared, the one
    run of Defender's tool, the file checked and hashed, the folder and the listing looked at again. Returns the
    outcome fields; Stop says why not. path: the entry's original path as listed."""
    unrun = "; Defender's tool was not run, and nothing was restored"
    try:
        ready(folder)  # again, immediately before the tool: the folder must still be what was checked
    except Invalid as exc:
        raise Stop(str(exc) + unrun) from exc
    # The listing again, after the folder check (which takes time) and immediately before the tool: Defender's tool
    # selects by path only, so a second detection of this path since the first listing could be restored in place of
    # the entry the owner chose. What is left is the moment between this listing and the tool's own look.
    try:
        now = [e for e, _ in entries(listing(exe)[0]) if e["id"] == item]
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise Stop("Defender's quarantine could not be listed again before the restore (" + type(exc).__name__ + ": "
                   + win.shown(str(exc), 300) + ")" + unrun) from exc
    if len(now) != 1 or not now[0]["restorable"]:
        raise Stop("Defender's quarantine changed between the listing and the restore: "
                   + ("the entry " + item + " is no longer listed" if not now else
                      str(len(now)) + " entries now have the ID " + item if len(now) > 1 else
                      "the entry " + item + " is now listed with this: " + now[0]["not_restorable"])
                   + unrun + ". Run defender-restore again to list the entries")
    try:
        output = run_tool(argv, "MpCmdRun -Restore", RESTORE_SECONDS)
    except subprocess.TimeoutExpired as exc:
        raise Stop(f"MpCmdRun -Restore did not finish within {RESTORE_SECONDS} seconds and was stopped; whether the "
                   "file was restored is unknown: look in the trusted folder") from exc
    except Invalid as exc:
        raise Stop(win.shown(str(exc), 600) + "; the file was not confirmed as restored") from exc
    try:
        info = os.lstat(destination)
    except OSError as exc:
        raise Stop("Defender's tool reported success, but no file is at " + str(destination) + " ("
                   + type(exc).__name__ + "); look in the trusted folder for what it restored") from exc
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise Stop("Defender's tool reported success, but " + str(destination) + " is not a regular file")
    try:
        with destination.open("rb") as src:  # read to hash it; never run
            digest = hashlib.file_digest(src, "sha256").hexdigest()
    except OSError as exc:
        raise Stop("Defender's tool put a file at " + str(destination) + ", but it could not be read to compute its "
                   "SHA-256 (" + type(exc).__name__ + ")") from exc
    warnings = []
    try:
        extra = sorted(n for n in os.listdir(folder) if n.casefold() not in present and n.casefold() != name.casefold())
    except OSError as exc:
        extra = []
        warnings.append("the trusted folder could not be listed after the restore (" + type(exc).__name__ + "), so "
                        "whether other new entries appeared in it is unknown")
    if extra:
        warnings.append(str(len(extra)) + " other new entries appeared in the trusted folder during the restore: "
                        + ", ".join(win.shown(n, 260) for n in extra[:8]) + (" and more" if len(extra) > 8 else "")
                        + "; wardbook asked for one file and removed nothing: inspect them")
    # The listing a third time: Microsoft documents that the entry stays in quarantine, so the same ID should be
    # listed once, still restorable. Anything else is said; it cannot undo the restore. Another listed item with the
    # same path, of any kind, means that the tool, which selects by path only, may have restored that one: a file is
    # named by its ID, an item of another kind (it has no ID in the listing shown to the owner) by its kind and the ID
    # computed the same way.
    twins = []
    try:
        items = listing(exe)[0]
        after = [e for e, _ in entries(items) if e["id"] == item]
        twins = sorted({ident if kind == "file" else kind + " " + ident
                        for kind, ident in ((i["kind"], item_id(i)) for i in items if i["path"].casefold() == path.casefold())
                        if (kind, ident) != ("file", item)})
        if twins:
            warnings.append("after the restore, Defender lists another quarantined item with the same original path ("
                            + ", ".join(t if " " in t else "file " + t for t in twins[:4])
                            + (" and more" if len(twins) > 4 else "") + "). Defender's tool selects by path only, so the "
                            "restored file MAY be that other item and not the one you chose: compare its SHA-256 with "
                            "what you expect before you use it")
        if len(after) != 1:
            warnings.append("after the restore, Defender's listing holds " + str(len(after)) + " entries with the ID "
                            + item + " where it held one: the quarantine changed during the restore"
                            + ("; the restored file may be any one of them" if after else ""))
        elif not after[0]["restorable"] and not twins:  # no case is known: the reasons are a doubled ID or a twin
            warnings.append("after the restore, the entry " + item + " is listed differently: " + after[0]["not_restorable"])
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        warnings.append("Defender's quarantine could not be listed again after the restore (" + type(exc).__name__ + ": "
                        + win.shown(str(exc), 200) + "), so whether the entry changed is unknown")
    return {"sha256": digest, "bytes": info.st_size, "tool_output": win.shown(output.decode("utf-8", "replace"), 600),
            "may_be_another_entry": twins[:16], "warnings": warnings}
