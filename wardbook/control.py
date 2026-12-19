"""Item-level approval, recovery-point custody and durable change/rollback transactions."""
from contextlib import contextmanager
import ctypes
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import re
import subprocess
import unicodedata
import uuid

from . import appcontrol, config, journal, windows_controls as win, wouldblock
from .codec import Invalid, canonical, parse, sha, timestamp, utc_now, while_in_use
from .job_config import plain_path


def bounded(path):
    with path.open("rb") as src:
        raw = src.read(65537)
    if len(raw) > 65536:
        raise Invalid("control document exceeds size budget")
    return raw


def verifier():
    exe = win.system_dir() / "OpenSSH/ssh-keygen.exe"
    if not exe.is_file():
        raise Invalid("the control helper requires the trusted Windows OpenSSH client")
    return exe


ACL_INSPECT = r"""
$trusted=@('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
function Inspect-Object($name,$mask,$ancestor) {
    $obj=Get-Item -LiteralPath $name -Force
    if($obj.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'redirected control input or ledger'}
    $acl=Get-Acl -LiteralPath $obj.FullName
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'untrusted file owner'}
    foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($ace.AccessControlType -ne 'Allow' -or $ace.IdentityReference.Value -in $trusted){continue}
        if($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly){
            if($ancestor -or $ace.IdentityReference.Value -in @('S-1-3-0','S-1-3-1')){continue}
        }
        if([int]$ace.FileSystemRights -band $mask){throw 'untrusted access to control input or ledger'}
    }
}
"""
# Inspect-Object, then every folder above $p.path inspected: nobody else may delete, rename or take them over.
ACL_PREFLIGHT = ACL_INSPECT + r"""$parent=[IO.Path]::GetDirectoryName($p.path)
while($parent){Inspect-Object $parent 0x100D0040 $true; $parent=[IO.Path]::GetDirectoryName($parent)}
"""


def protected(path, tree=False):
    path = Path(path).absolute()
    if not plain_path(str(path), "windows"):
        raise Invalid("control custody requires a native local path")
    win.powershell(ACL_PREFLIGHT + r"""
$mask=0x500D0156
if($p.tree){$mask=$mask -bor 0x21 -bor [int]::MinValue -bor 0x20000000}
Inspect-Object $p.path $mask $false
if($p.tree){
    $pending=[Collections.Generic.Stack[string]]::new()
    $pending.Push($p.path)
    while($pending.Count){
        foreach($child in Get-ChildItem -LiteralPath ($pending.Pop()) -Force){
            Inspect-Object $child.FullName $mask $false
            if($child.PSIsContainer){$pending.Push($child.FullName)}
        }
    }
}
""", {"path": str(path), "tree": tree})


RECEIPT = "wardbook-control-receipt-v1"
NAMESPACES = ("wardbook-config-v1", "wardbook-control-v1", "wardbook-control-evidence-v1", RECEIPT)


def check_signers(path):
    protected(path)
    protected(path.absolute().parent)
    config.restricted_signers(path, NAMESPACES)


def verified(raw, signature_file, signers, namespace, **kw):
    config.restricted_signers(signers, NAMESPACES)
    config.signature(raw, signature_file, signers, namespace, **kw)


# What the ACL inspection itself throws (ACL_PREFLIGHT) or protected() refuses: the location is not protected.
# Any other failure means the check could not run, which says nothing about the location.
UNPROTECTED = ("redirected control input or ledger", "untrusted file owner", "untrusted access to control input or ledger",
               "control custody requires a native local path")
MANUAL = "; the signed plan's rollback_operation describes the manual steps"


def check_code():
    """Elevated runs execute this package: it, its files and its parents must resist non-administrators."""
    here = Path(__file__).resolve().parent
    for path in [here, *sorted(here.glob("*.py")), *sorted(here.glob("__pycache__")), *sorted(here.glob("__pycache__/*"))]:
        try:
            protected(path)
        except Invalid as exc:
            if not any(words in str(exc) for words in UNPROTECTED):
                raise Invalid("the protection check of the wardbook code at " + str(path) + " could not run (" + str(exc)
                              + "); this says nothing about whether the location is protected; make sure Windows "
                              "PowerShell runs in Full Language Mode and retry; for a rollback that cannot wait, "
                              "the signed plan's rollback_operation describes the manual steps") from exc
            raise Invalid("the wardbook code at " + str(path) + " is not protected from non-administrators (" + str(exc)
                          + "); install Wardbook in an administrator-owned location such as a folder under "
                          "Program Files before running an elevated apply or rollback") from exc
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise Invalid("the protection check of the wardbook code at " + str(path) + " could not run ("
                          + type(exc).__name__ + ": " + str(exc) + "); this says nothing about whether the location is "
                          "protected; retry; for a rollback that cannot wait, the signed plan's rollback_operation "
                          "describes the manual steps") from exc


def restricted_shell():
    """None when the helper's Windows PowerShell runs in Full Language Mode; otherwise the plain reason it is restricted."""
    probe = win.powershell_language()
    if probe["mode"] == "FullLanguage":
        return None
    if probe["mode"] is None:
        return ("Windows PowerShell could not report its language mode (" + str(probe["reason"]) + "), which counts as "
                "restricted")
    return ("Windows PowerShell runs in " + probe["mode"] + " mode, not FullLanguage: an App Control or AppLocker "
            "policy, or a system setting, restricts it")


def refuse_restricted(args, reason):
    """PowerShell is restricted: the helper's checks cannot run. For an App Control rollback, verify the signed plan
    (ssh-keygen, no PowerShell) and give its exact manual removal steps; never remove anything unlogged."""
    again = "when Windows PowerShell is back in Full Language Mode, run the same command again"
    if args.command != "control-rollback":
        raise Invalid(reason + "; the helper's checks need it, so nothing was read or changed; " + again)
    try:
        plan, _ = load_plan(args)
    except Invalid as exc:
        raise Invalid(reason + ", and the signed plan could not be verified (" + str(exc) + "); nothing was changed; "
                      "the manual steps are in the signed plan's rollback_operation") from exc
    if plan["contract"]["control"] != win.APPCONTROL:
        raise Invalid(reason + "; the helper's checks need it, so automatic rollback is refused; " + again + MANUAL)
    back = plan["rollback_operation"]
    by_hand = back.get("manual") if isinstance(back, dict) else None
    if (back.get("policy_id") if isinstance(back, dict) else None) != appcontrol.POLICY_ID or not isinstance(by_hand, list) \
            or not by_hand or any(not isinstance(s, str) for s in by_hand):
        raise Invalid(reason + "; the signed plan's rollback_operation does not carry wardbook's policy ID and manual "
                      "steps, so nothing was changed")
    raise Invalid(reason + "; the helper's checks (code protection, machine, ledger, restore point) need it, so "
                  "wardbook removes nothing. The signed plan is verified; remove its App Control policy "
                  + back["policy_id"] + " by hand: " + " | ".join(f"{n}. {s}" for n, s in enumerate(by_hand, 1))
                  + " | Before step 2, list the policies: if the entry with this ID is signed (IsSignedPolicy true), do "
                  "not remove it this way; wardbook deployed an unsigned policy. Afterwards, " + again
                  + " so the ledger records the rollback")


def check_destination(path):
    if not plain_path(str(path.absolute()), "windows") or not path.name:
        raise Invalid("control output needs a new plain local file")
    protected(path.absolute().parent)


def release_digest():
    here = Path(__file__).resolve().parent
    return sha(canonical({p.name: sha(p.read_bytes()) for p in sorted(here.glob("*.py"))}))


def selection(args, cfg, machine, item):
    approved = cfg.controls
    if cfg.profile != "windows" or item not in approved.get("items", {}):
        raise Invalid("item not selected by signed Windows configuration")
    if machine["target_id"] != approved["target_id"] or machine["edition"] not in ("Professional", "ProfessionalN") or machine["build"] < 22000:
        raise Invalid("target differs from the selected Windows 11 Pro machine")
    if machine["managed"]:
        raise Invalid("domain, enrollment or local policy management requires administrator reconciliation")
    if approved["environment"] == "guest" and not machine["virtual_model"]:
        raise Invalid("guest rehearsal requires an identified virtual machine")
    if item == "lsa-protection" and machine["build"] < 22621:
        raise Invalid("LSA no-lock setting requires Windows 11 22H2 or later")
    if item == win.APPCONTROL and machine["build"] < 26100:  # restart-free removal of an unsigned policy: 2024 update
        raise Invalid("App Control audit requires Windows 11 24H2 (build 26100) or later")
    return approved["items"][item]


def evidence_contract(machine, item, mode, before, after, version):
    return {"helper_sha256": version, "control": item, "mode": mode, "build": machine["build"],
            "update": machine["update"], "edition": machine["edition"], "before": before, "after": after}


def boot_time():
    """The boot time this Windows reports at this moment (UTC): the time now less the time it has been running. It is
    context and can only refuse: it moves without a restart when the clock is corrected (win.BOOT_TIME; start_seen)."""
    try:
        return timestamp(win.powershell(win.BOOT_TIME + " | ConvertTo-Json -Compress"))
    except Invalid as exc:
        raise Invalid("the Windows boot time could not be read (" + str(exc) + ")") from exc


def boot_context(read):
    """(what read returns, None), or (None, why it could not be read), for a read that is context only: the boot time,
    the firmware lock and the provider state for a rollback entry, start_seen for a rollback observation. The caller
    records a failed read as null with a warning. Other exceptions than the three kinds named here are raised."""
    try:
        return read(), None
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return None, type(exc).__name__ + ": " + str(exc)[:300]


def rollback_provider(item):
    """(fields for the rollback_configured entry, what the command's output adds), from the provider observation a
    rollback makes after its read-back found the rolled-back state (with a write in this run, or with none: the state
    was already there). There it is context only and never fails the rollback (a change must not be stranded): what
    could not be read is recorded as "provider": null, which means not observed and is no state, with a
    provider_warning in the entry and in the output. No evidence is built from this entry's provider: control-observe
    makes its own observation, raises when it cannot, and control-proof reads only that one."""
    seen, unread = boot_context(lambda: win.observation(item))
    if unread is None:
        return {"provider": seen}, {}
    warning = {"provider_warning": (
        "the provider state could not be observed at this rollback (" + unread + "); the rollback is complete and "
        "recorded: the setting was read back in its rolled-back state. The provider state is context only and is "
        "recorded as null, which means not observed: control-observe for the rollback phase makes its own observation")}
    return {"provider": None, **warning}, warning


def apply_provider(item):
    """The provider observation an apply makes after its read-back found the applied state (with a write in this run,
    or with none: an earlier run of the same apply wrote it). A failure is raised and nothing is recorded as
    configured, as before; the error now says what the provider's own error does not: the change is already in place."""
    try:
        return win.observation(item)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise Invalid("the change of this plan is in place: it was written and read back in its applied state. But the "
                      "provider state could not be observed after that (" + type(exc).__name__ + ": " + str(exc)[:300]
                      + "), so apply_configured is not recorded. Run the same control-apply again: it writes nothing "
                      "more and records the apply once the provider state can be observed. Or run control-rollback "
                      "with this plan to undo the change") from exc


def after_restart(o):
    """A rollback observation whose stored value still holds the value the apply wrote counts as guest evidence only
    if it was taken after a restart that followed the rollback. Two conditions, both on what the helper read at the
    observation against the rollback entry's ledger time, which every entry has: the boot time must be later, and
    Windows' own record of a full start must be later (full_start_after: a later boot time alone is no restart).
    The rollback's own boot time is context, not a condition."""
    why = ("the guest rollback observation cannot count as evidence: the stored value still holds the value the apply "
           "wrote, which Defender may re-apply later (UNVERIFIED), and ")
    then = "run control-observe for the rollback phase again (a second observation, after the restart), then control-proof"
    boot, since = o.get("boot"), o.get("rollback")
    if boot is None:
        raise Invalid(why + "the observation records no boot time (it could not be read, or an earlier helper made the "
                      "observation); if the guest has not restarted since the rollback, restart it; " + then)
    if type(since) is not dict or set(since) != {"occurred", "boot"}:
        raise Invalid(why + "the observation's field rollback does not hold exactly occurred and boot (when the "
                      "rollback was made); " + then)
    for name, value in (("boot", boot), ("rollback.occurred", since["occurred"]), ("rollback.boot", since["boot"])):
        if name == "rollback.boot" and value is None:  # unreadable at the rollback, or an earlier helper's entry
            continue
        try:
            if timestamp(value) != value:  # exactly as timestamp() and utc_now() write it: text order is time order
                raise Invalid("another spelling of the time")
        except Invalid as exc:
            raise Invalid(why + "the observation's field " + name + " is not a UTC timestamp as the helper records "
                          "it") from exc
    if boot <= since["occurred"]:
        raise Invalid(why + "no restart followed the rollback before the observation (observed in the boot of " + boot
                      + "; rolled back at " + since["occurred"] + "); restart the guest, " + then)
    full_start_after(since["occurred"], boot, o.get("start"), why, "; restart the guest (Restart, not Shut down), " + then)


def checked_proof(args, contract, observation, machine):
    if not args.evidence:
        raise Invalid("production planning requires signed guest rollback and workload evidence")
    if not getattr(args, "guest_plan", None):
        raise Invalid("production planning requires the signed guest plan named by the evidence (--guest-plan)")
    raw = bounded(args.evidence)
    verified(raw, str(args.evidence) + ".sig", args.signers, "wardbook-control-evidence-v1", executable=verifier())
    doc = parse(raw)
    if (not isinstance(doc, dict) or doc.get("type") != "wardbook-control-evidence-v1"
            or doc.get("contract") != contract or doc.get("outcome") != "rollback-observed"
            or doc.get("provider_before") != observation or doc.get("workloads_reviewed") is not True):
        raise Invalid("signed evidence does not cover this control, build, provider and pre-state")
    report = doc.get("workload_report_sha256")
    if not isinstance(report, str) or len(report) != 64 or any(c not in "0123456789abcdef" for c in report):
        raise Invalid("signed evidence needs a retained workload report digest")
    observed = doc.get("observations")
    if not isinstance(observed, dict) or not {"apply", "rollback"} <= observed.keys():
        raise Invalid("signed evidence lacks the post-apply and post-rollback observations")
    if any(not isinstance(o, dict) or o.get("matches") is not True for o in observed.values()):
        raise Invalid("signed evidence records an observation that does not match its expected state")
    shown = []  # a guest rollback judged by its effective value: its stored-value deviation goes into the signed notice
    for phase, o in sorted(observed.items()):
        if "deviation" not in o:
            continue
        refused = "signed evidence records a deviation in its " + phase + " observation that this helper does not produce: "
        if phase != "rollback" or contract["control"] not in win.PREFERENCES:
            raise Invalid(refused + "only a Defender preference rollback observation records one, as "
                          "rollback_deviation states it for the contract's prior state")
        try:  # every field of the exact type and range the control allows; the line below uses only the rebuilt values
            made = win.evidence_deviation(contract["control"], contract["before"], contract["after"], o["deviation"],
                                          o.get("readback"))
        except Invalid as exc:
            raise Invalid(refused + str(exc)) from exc
        if win.stored_applied(contract["control"], made["found"], contract["after"]):
            after_restart(o)
        shown.append("guest evidence: the guest rollback observation matched by the effective value but recorded a "
                     "stored-value deviation: " + made["statement"] + ". A production rollback of this plan "
                     "is judged the same way and records such a deviation as a warning")
    guest_raw = bounded(args.guest_plan)
    verified(guest_raw, str(args.guest_plan) + ".sig", args.signers, "wardbook-control-v1", executable=verifier())
    if sha(guest_raw) != doc.get("guest_plan_sha256"):
        raise Invalid("guest plan digest differs from the evidence's guest_plan_sha256")
    guest = parse(guest_raw)
    if not isinstance(guest, dict) or guest.get("type") != "wardbook-control-v1" or not isinstance(guest.get("target"), dict):
        raise Invalid("invalid guest plan")
    if guest.get("environment") != "guest":
        raise Invalid("guest plan was not prepared for the guest environment")
    if guest["target"].get("virtual_model") is not True:
        raise Invalid("guest plan target is not an identified virtual machine")
    if guest["target"].get("target_id") == machine["target_id"]:
        raise Invalid("guest plan was prepared on this production machine, not a disposable guest")
    if guest.get("contract") != contract:
        raise Invalid("guest plan contract differs from the production contract")
    return sha(raw), shown


def exclusive(path, data):
    import os
    with path.open("xb") as dst:
        dst.write(data)
        dst.flush()
        os.fsync(dst.fileno())


def confirm_only(item, mode, before, after):
    """A plan that changes nothing but records apply_confirmed: a weaker mode that is already in place, or the trusted
    folder already in Defender's exclusion list (on record as not added by wardbook; a rollback leaves it in place)."""
    return before == after and (win.prerequisite(item, mode) or item == win.TRUSTED_FOLDER)


def elevated():
    """Is this process running with administrator rights (Windows)?"""
    return os.name == "nt" and bool(ctypes.windll.shell32.IsUserAnAdmin())


def from_elevated(exc, command):
    """win.NeedsAdministrator, which gives the cause alone, with what to do for the command that met it. Said here and
    not in windows_controls: the same read serves commands for which this advice would be wrong."""
    return Invalid(str(exc) + "; run " + command + " from an elevated prompt")


TREE_LIMIT = 10000
# After ACL_INSPECT: the trusted folder, every folder above it and everything inside it, with the masks protected()
# uses (the folder and its content: the write mask; the folders above: delete, rename and take-over rights). Read and
# run access for other accounts is allowed; a reparse point is not. Unlike protected(), it names the first object that
# fails and why, as {"problem": null | {"where": "folder" | "above" | "inside", "path", "why"}}; why is what
# Inspect-Object threw, or "limit" when the folder holds more entries than are read.
TRUSTED_PROBE = r"""
function Probe($name,$mask,$ancestor,$where){
    try{Inspect-Object $name $mask $ancestor}
    catch{return [ordered]@{where=$where;path=[string]$name;why=[string]$_.Exception.Message}}
}
$mask=0x500D0156
$found=Probe $p.path $mask $false 'folder'
$parent=[IO.Path]::GetDirectoryName($p.path)
while(-not $found -and $parent){$found=Probe $parent 0x100D0040 $true 'above'; $parent=[IO.Path]::GetDirectoryName($parent)}
$seen=0
$pending=[Collections.Generic.Stack[string]]::new()
if(-not $found){$pending.Push($p.path)}
while(-not $found -and $pending.Count){
    foreach($child in Get-ChildItem -LiteralPath ($pending.Pop()) -Force){
        $seen++
        if($seen -gt $p.limit){$found=[ordered]@{where='inside';path=[string]$p.path;why='limit'}; break}
        $found=Probe $child.FullName $mask $false 'inside'
        if($found){break}
        if($child.PSIsContainer){$pending.Push($child.FullName)}
    }
}
if(-not $found){$found=$null}
[ordered]@{problem=$found} | ConvertTo-Json -Compress
"""
# After ACL_INSPECT, for a trusted folder that does not exist yet: $p.path is the deepest folder that exists. It and
# every folder above it get the check the folders above an existing trusted folder get, with the same answer form.
ABOVE_PROBE = r"""
function Probe($name,$mask,$ancestor,$where){
    try{Inspect-Object $name $mask $ancestor}
    catch{return [ordered]@{where=$where;path=[string]$name;why=[string]$_.Exception.Message}}
}
$found=$null
$parent=$p.path
while(-not $found -and $parent){$found=Probe $parent 0x100D0040 $true 'above'; $parent=[IO.Path]::GetDirectoryName($parent)}
if(-not $found){$found=$null}
[ordered]@{problem=$found} | ConvertTo-Json -Compress
"""
# What Inspect-Object throws, in the owner's words (each continues a sentence whose subject is the object).
NOT_ADMIN_ONLY = {"redirected control input or ledger": "is a link (a junction or symbolic link)",
                  "untrusted file owner": "has an owner that is not an administrator",
                  "untrusted access to control input or ledger": "can be changed by an account that is not an administrator",
                  "control custody requires a native local path": "is not a plain path on a local drive"}


def trusted_ready(folder):
    """Refuse (Invalid) unless the trusted folder can be the place Defender does not scan: it exists as a real
    directory on a fixed disk under its own name (win.folder_problem), and only administrators, SYSTEM and
    TrustedInstaller own or can change it, every folder above it (protected, the check the ledger and the signers file
    get) and everything inside it (TRUSTED_PROBE, which also names what fails). Otherwise a program without
    administrator rights could put a file where Defender does not look, or swap the folder for a junction.

    Never creates or changes anything, and never tells the owner to take over something that exists: a folder a
    program without administrator rights made first may still be held open by it, and a command that repairs it would
    also follow a junction planted inside. Only for a folder that does not exist, and that can pass once it is made
    (a fixed disk, real directories above it, and no folder above it that others can change: ABOVE_PROBE), does the
    refusal give the one line that creates it (win.folder_create). Called at plan, at apply before the restore point,
    and by defender-restore before the listing and again immediately before Defender's tool runs."""

    def unrun(detail):
        return Invalid("the protection check of the trusted folder " + folder + " could not run (" + detail
                       + "); this says nothing about the folder, and nothing was changed")

    def words(text):
        return next((phrase for thrown, phrase in NOT_ADMIN_ONLY.items() if thrown in text), None)

    def probe(script, params, places):
        """The one problem the script names, or None. Only the exact form is an answer: a script that printed nothing
        has not said that the folder is in order."""
        try:
            answer = win.powershell(ACL_INSPECT + script, params)
        except Invalid as exc:
            raise unrun(str(exc)) from exc
        found = answer.get("problem") if isinstance(answer, dict) and set(answer) == {"problem"} else answer is None or answer
        if found is not None and not (
                isinstance(found, dict) and set(found) == {"where", "path", "why"} and found["where"] in places
                and isinstance(found["path"], str) and isinstance(found["why"], str)):
            raise unrun("it returned an answer in an unexpected form")
        return found

    def above(lead, named, phrase):
        return Invalid(lead + named + ", a folder above it, " + phrase + ", so a program without administrator rights "
                       "could rename it and put another folder in its place. wardbook prints no commands that change a "
                       "folder that already exists: in the signed configuration ([defender] trusted_folder), name a "
                       "folder whose parent folders only administrators can change, such as one directly on an internal "
                       "drive")
    problem = win.folder_problem(folder)
    if problem:
        kind, text, existing = problem
        if kind != win.FOLDER_MISSING:
            raise Invalid("the trusted folder cannot be used: " + text + ". " + win.FOLDER_NO_ADOPT)
        # The creation line is only for a folder that can pass once it is made: the folders that exist above it get,
        # before anything is printed, the check they would get afterwards.
        found = probe(ABOVE_PROBE, {"path": existing}, ("above",))
        if found is not None:
            phrase = words(found["why"])
            if phrase is None:
                raise unrun(win.shown(found["why"], 300) + ", at " + win.shown(found["path"], 300))
            raise above("the trusted folder cannot be used: " + text + ", and it must not be created where it is named: ",
                        win.shown(found["path"], 300), phrase)
        raise Invalid("the trusted folder cannot be used: " + text + ". " + win.folder_create(folder))
    refused = None  # what protected() found wrong with the folder or a folder above it; it does not say which
    try:
        protected(Path(folder))
    except Invalid as exc:
        refused = words(str(exc))
        if refused is None:
            raise unrun(str(exc)) from exc
    found = probe(TRUSTED_PROBE, {"path": folder, "limit": TREE_LIMIT}, ("folder", "above", "inside"))
    if found is None:
        if refused is None:
            return
        # protected() refused and the second look found nothing: said as it is, without naming the object.
        raise Invalid("the trusted folder " + folder + " is not protected from programs without administrator rights: "
                      "it, or a folder above it, " + refused + ". " + win.FOLDER_NO_ADOPT)
    where, named = found["where"], win.shown(found["path"], 300)
    if where == "inside" and found["why"] == "limit":
        raise Invalid("the trusted folder " + folder + " holds more than " + str(TREE_LIMIT) + " files and folders, more "
                      "than this check reads, so the check stopped before it had seen them all and the folder is not "
                      "accepted. Keep the trusted folder small. Nothing was changed")
    phrase = words(found["why"])
    if phrase is None:
        raise unrun(win.shown(found["why"], 300) + ", at " + named)
    if where == "folder":
        raise Invalid("the trusted folder " + folder + " exists, but it was not made by an administrator the way "
                      "wardbook requires: it " + phrase + ". A program without administrator rights may have made it, "
                      "may still hold it open, and could fill it or swap it for another folder. Do not use it, and do "
                      "not repair it: wardbook never adopts a folder that already exists and prints no commands that "
                      "change one. Delete it yourself if you know what is in it, then run this command again for the "
                      "line that creates it properly; or name another folder in the signed configuration ([defender] "
                      "trusted_folder)")
    if where == "above":
        raise above("the trusted folder " + folder + " cannot be used: ", named, phrase)
    if phrase.startswith("is a link"):
        raise Invalid("the trusted folder " + folder + " cannot be used as it is: " + named + ", inside it, is a link (a "
                      "junction or symbolic link), and what a link points to is outside the folder. Remove the link "
                      "from the folder yourself. wardbook changes nothing in the folder and prints no commands that do")
    raise Invalid("the trusted folder " + folder + " cannot be used as it is: " + named + ", inside it, " + phrase
                  + ". That happens when a file or folder is MOVED into the trusted folder: a moved item keeps its own "
                  "owner and access list, so its old owner could rewrite it where Defender does not look. If you did not "
                  "put it there yourself, delete it and do not copy it back: you do not know what it is. If it is yours, "
                  "remove it from the folder, then COPY it in again from an administrator window: a copy made there gets "
                  "an administrator as its owner and the folder's access list. wardbook changes nothing in the folder "
                  "and prints no commands that do")


def open_writers(ledger_rows, folder):
    """[(position, transaction)] of the apply_written entries for this folder, in ledger order, whose transaction has
    recorded neither rollback_written nor rollback_configured afterwards: the wardbook transactions that added the
    entry and still own it. rollback_written closes it too: wardbook's Remove-MpPreference returned, so an entry listed
    after that is someone else's, also where that rollback never got past rollback_unconfirmed."""
    key, found = win.entry_key(folder), []
    for i, row in enumerate(ledger_rows):
        fields = row.get("fields")
        if (row.get("source") != "control-helper" or row.get("action") != "apply_written" or not isinstance(fields, dict)
                or fields.get("item") != win.TRUSTED_FOLDER or not isinstance(fields.get("operation"), dict)):
            continue
        path = fields["operation"].get("ExclusionPath")
        if not isinstance(path, str) or win.entry_key(path) != key:
            continue
        if not any(later.get("record") == row.get("record")
                   and later.get("action") in ("rollback_written", "rollback_configured") for later in ledger_rows[i + 1:]):
            found.append((i, row.get("record")))
    return found


def trusted_subject(before, after, cfg=None):
    """The folder of an mp-trusted-folder plan, as the extra argument of win.read. Both signed states name the same
    folder; at apply (cfg given) it is the signed configuration's [defender] trusted_folder."""
    if win.exclusion_state(before)["folder"] != win.exclusion_state(after)["folder"]:
        raise Invalid("the signed plan's two states name different folders")
    if cfg is not None and after["folder"] != cfg.defender.get("trusted_folder"):
        raise Invalid("the plan's folder differs from the signed configuration's [defender] trusted_folder")
    return (after["folder"],)


# The would-block report in a plan (design: the "Soon" release plan, 2.1 to 2.3). A plan that makes a Defender mode
# stronger, or turns LSA protection on, carries what the journal shows the stronger mode would have stopped
# (wardbook/wouldblock.py), as the field would_block. control-plan builds it itself, elevated, from --journal and from
# the control ledger; the owner signs it with the plan; a control-apply that is going to write builds it again and
# refuses if it differs. The report's status never permits or refuses anything by itself: it is what the owner reads
# and signs. Only evidence with counted records is a finding; every other report, also evidence with nothing counted,
# says in the notice that it is none.
# Beside apply_provider and rollback_provider: those two act AFTER a write and its read-back (apply_provider raises and
# says the change is in place; rollback_provider records "not observed"). Everything here acts BEFORE a write. So a
# control-apply that resumes after apply_provider raised finds the applied value stored, writes nothing and does not
# build the report again: a journal that changed after the write must not strand a change that is in place. A rollback
# never reads would_block.
AUDIT_DAYS = 14  # [controls] audit_days when the signed configuration names none
REPORT_AGE = timedelta(minutes=10)  # a plan's report is at most this much older than the plan
NEW_PLAN = "; make a new plan"
EXPIRED = "the journal no longer holds the whole audit window" + NEW_PLAN
UNCOMPARED = ("exclusion_count", "exclusion_count_warning")  # read at planning, no journal content: not built again
REPORT_KEYS = {"type", "control", "mode", "weaker_mode", "created", "window", "journal_tip", "coverage", "status",
               "counted", "events", "programs", "programs_not_shown", "all_sha256", "apart", "inputs", "notes", "unicode"}
NO_FINDING = ("this report is no finding that the stronger mode will block nothing: it shows nothing about that. Whoever "
              "signs this plan accepts the stronger mode without that evidence")
GUEST_PLAN = ("guest plan: this proves the mechanics of apply and rollback, not the workload; the production plan needs "
              "its own audit window")
NO_CLOUD_EVIDENCE = ("no would-block evidence exists for cloud level: no Defender event says what a higher level would "
                     "have blocked")
# Office, for the three ASR rules Microsoft enforces only for an Office installed under Program Files (plan 3.1, from
# the ASR reference, https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference; not
# read again for this code). The check is a lead, not Microsoft's own test, and UNVERIFIED on Windows: one of these
# programs in a folder named Office<number> under "Microsoft Office" or "Microsoft Office\root", in either Program
# Files folder. The folder layout is FROM MEMORY. An Office from the Microsoft Store is not found there.
OFFICE_PROGRAMS = ("WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE", "ONENOTE.EXE", "MSACCESS.EXE", "OUTLOOK.EXE")
OFFICE_SCRIPT = r"""
$found=$false
$bases=@(@([Environment]::GetFolderPath('ProgramFiles'),[Environment]::GetFolderPath('ProgramFilesX86')) | Where-Object {$_} | Select-Object -Unique)
foreach($base in $bases){
    foreach($suite in @((Join-Path $base 'Microsoft Office'),(Join-Path $base 'Microsoft Office\root'))){
        if(-not (Test-Path -LiteralPath $suite -PathType Container)){continue}
        foreach($folder in @(Get-ChildItem -LiteralPath $suite -Directory -Force | Where-Object {$_.Name -match '^Office[0-9]{1,3}$'})){
            foreach($name in $p.programs){
                if(Test-Path -LiteralPath (Join-Path $folder.FullName $name) -PathType Leaf){$found=$true}
            }
        }
    }
}
[ordered]@{office=$found} | ConvertTo-Json -Compress
"""


def office_installed():
    """Is an Office program installed under Program Files (OFFICE_SCRIPT)? Read at planning and again at apply: a
    change in between changes the report, and the apply refuses. Only the exact answer form is an answer."""
    answer = win.powershell(OFFICE_SCRIPT, {"programs": list(OFFICE_PROGRAMS)})
    if not isinstance(answer, dict) or set(answer) != {"office"} or type(answer["office"]) is not bool:
        raise Invalid("whether Office is installed under Program Files could not be read: the answer has an unexpected form")
    return answer["office"]


def smart_app_control():
    """Is Smart App Control on? Its stored state (win.SAC) other than absent or 0: enforcing, and also evaluating,
    for which it is UNVERIFIED whether Windows writes LSA plug-in audit records; counted as on, the report then says
    that it shows nothing."""
    try:
        return win.reg_read(*win.SAC)["value"] not in (None, 0)
    except OSError as exc:
        raise Invalid("the Smart App Control state could not be read (" + type(exc).__name__ + ": " + str(exc)[:300]
                      + ")") from exc


def audit_days(cfg):
    return cfg.controls.get("audit_days", AUDIT_DAYS)


def report_needed(item, mode, before, after):
    """Does a plan carry a would-block report (plan 2.1)? One for a stronger Defender mode or for LSA protection that
    changes something. A plan whose states are equal writes nothing ("already configured"), so it carries none."""
    return before != after and wouldblock.required(item, mode)


def holds_mode(item, mode, state):
    """Is state, a read-back as the ledger records it, this control in this mode? By the value wouldblock.compute
    expects the mode's own Defender 5007 to carry (ASR_VALUE; PREFERENCES[...].modes), which is the value
    win.desired writes for the mode."""
    if item in win.PREFERENCES:
        return isinstance(state, dict) and type(state.get("value")) is int \
            and state["value"] == win.PREFERENCES[item].modes.get(mode)
    return mode in wouldblock.ASR_VALUE and state == {"action": wouldblock.ASR_VALUE[mode]}


def weaker_entries(item, mode, rows):
    """[(weaker mode, ledger entry)], newest first: every apply_configured or apply_confirmed of this control in the
    control ledger (rows: its evidence objects in ledger order) whose read-back is one of the weaker modes of mode
    (win.weaker_modes) and that win.prior_apply accepts. prior_apply answers for a whole ledger, so each candidate is
    put to it with the control's other finished applies left out: what remains decides for this entry alone (not
    rolled back, and later than the last rollback of an apply of the weaker mode)."""
    def finished(row):
        return (row.get("source") == "control-helper" and isinstance(row.get("fields"), dict)
                and row["fields"].get("item") == item and row.get("action") in ("apply_configured", "apply_confirmed"))
    weaker, found = win.weaker_modes(item, mode), []
    for position in range(len(rows) - 1, -1, -1):
        row = rows[position]
        if not finished(row):
            continue
        modes = [m for m in weaker if holds_mode(item, m, row["fields"].get("readback"))]
        if len(modes) == 1 and win.prior_apply(item, mode, [r for i, r in enumerate(rows) if i == position or not finished(r)]):
            found.append((modes[0], row))
    return found


def ledger_rows():
    """The control ledger's evidence objects in ledger order, for planning: read only, nothing is created."""
    return [r["evidence"] for r in journal.inspect(ledger(), include_events=True).events]


def report_built(root, cfg, item, mode, weaker, entry, now, tip=None):
    """wouldblock.build for this control, with what the helper itself reads for it at this moment: Office under
    Program Files (the three Office rules), Smart App Control (LSA protection), and for LSA protection, which has no
    ledger entry, the configured audit days as its window."""
    lsa = item == wouldblock.LSA
    office = office_installed() if item in wouldblock.OFFICE_RULES else None
    try:
        return wouldblock.build(Path(root), item, mode, weaker, entry, now, audit_days=audit_days(cfg) if lsa else None,
                                office=office, smart_app_control=smart_app_control() if lsa else None, tip=tip)
    except OSError as exc:
        raise Invalid("the journal " + str(root) + " could not be read for the would-block report ("
                      + type(exc).__name__ + ": " + str(exc)[:300] + ")") from exc


def report_form(report, item, mode):
    """Refuse (Invalid) a signed plan's would_block that is not in the form wouldblock.build writes, as far as this
    module and wouldblock.statement read it: the notice is worded from these fields, also on a run that writes nothing.
    A run that will write then builds the report again and compares all of it (report_rechecked).
    This is a whitelist by design: it makes the fields safe for the notice wordings, and the only run whose
    agreement matters, the one about to write, compares every key but UNCOMPARED against a fresh build."""
    def refused(what):
        return Invalid("the signed plan's would-block report is not as this helper writes it (" + what + ")" + NEW_PLAN)

    def written(value):  # a time exactly as timestamp() writes it: text order is time order
        try:
            return isinstance(value, str) and timestamp(value) == value
        except Invalid:
            return False

    def count(value):
        return type(value) is int and value >= 0
    if not isinstance(report, dict) or set(report) - set(UNCOMPARED) != REPORT_KEYS:
        raise refused("its fields")
    weaker, inputs = report["weaker_mode"], report["inputs"]
    if (report["type"], report["control"], report["mode"]) != (wouldblock.TYPE, item, mode):
        raise refused("its type, control or mode")
    if not (weaker is None if item == wouldblock.LSA else isinstance(weaker, str) and weaker in win.weaker_modes(item, mode)):
        raise refused("its weaker mode")
    try:
        channel, actions = wouldblock.spec(item, mode, weaker)[:2]
        if not isinstance(inputs, dict) or wouldblock.inputs_checked(
                item, inputs.get("office_under_program_files"), inputs.get("smart_app_control")) != inputs:
            raise Invalid("its inputs")
    except Invalid as exc:
        raise refused(str(exc)) from exc
    window, tip, coverage = report["window"], report["journal_tip"], report["coverage"]
    if (not isinstance(window, dict) or set(window) != {"start", "end", "days"} or not written(window["start"])
            or not written(window["end"]) or window["start"] > window["end"] or window["end"] != report["created"]
            or type(window["days"]) is not int or window["days"] != int((
                datetime.fromisoformat(window["end"]) - datetime.fromisoformat(window["start"])).total_seconds() // 86400)):
        raise refused("its window or creation time")
    if (not isinstance(tip, dict) or set(tip) != {"sequence", "digest"}
            or not isinstance(tip["sequence"], str) or not re.fullmatch("[0-9]{1,20}", tip["sequence"])
            or not isinstance(tip["digest"], str) or not re.fullmatch("[0-9a-f]{64}", tip["digest"])):
        raise refused("its journal tip")
    if (not isinstance(coverage, dict) or set(coverage) != {"source", "complete", "gaps", "gaps_not_shown"}
            or coverage["source"] != channel or type(coverage["complete"]) is not bool
            or not isinstance(coverage["gaps"], list) or any(not isinstance(g, dict) for g in coverage["gaps"])
            or not count(coverage["gaps_not_shown"])
            or coverage["complete"] != (not coverage["gaps"] and not coverage["gaps_not_shown"])):
        raise refused("its coverage")
    status, events, programs, apart = report["status"], report["events"], report["programs"], report["apart"]
    if (not count(events) or not count(report["programs_not_shown"]) or report["counted"] != list(actions)
            or not isinstance(programs, list) or len(programs) > wouldblock.MAX_PROGRAMS
            or any(not isinstance(p, dict) or set(p) != {"image", "count", "first", "last", "writable_place"}
                   or not count(p["count"]) or not (p["image"] is None or isinstance(p["image"], str)) for p in programs)
            or not isinstance(apart, dict) or any(k not in wouldblock.APART or not count(v) for k, v in apart.items())
            or not isinstance(report["notes"], list) or any(not isinstance(n, str) for n in report["notes"])
            or not isinstance(report["unicode"], str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", report["unicode"])
            or not isinstance(report["all_sha256"], str) or not re.fullmatch("[0-9a-f]{64}", report["all_sha256"])):
        raise refused("its counts, programs or notes")
    # The status as wouldblock.compute decides it from the same fields.
    if wouldblock.unmeasurable(item, mode, inputs) is not None:
        expected = ("not_measurable",)
    elif not coverage["complete"]:
        expected = ("incomplete",)
    else:
        expected = ("evidence",) if events else ("no_evidence",) if item == wouldblock.LSA else ("evidence", "no_evidence")
    if status not in expected:
        raise refused("its status")
    # An ASR report carries the number of path exclusions, or null with the reason it was not counted; no other does.
    number, warning = report.get("exclusion_count", False), report.get("exclusion_count_warning")
    if not item.startswith("asr-"):
        known = not any(k in report for k in UNCOMPARED)
    elif number is None:
        known = isinstance(warning, str) and 0 < len(warning) <= 600
    else:
        known = count(number) and "exclusion_count_warning" not in report
    if not known:
        raise refused("its exclusion count")
    return report


def report_notice(report, environment):
    """The notice lines of a plan about its would-block report, from the checked report alone, so that apply builds the
    same lines from the signed plan. No line holds a program's name. Only evidence with counted records is worded as a
    finding (wouldblock.statement); every other report is followed by NO_FINDING."""
    window = report["window"]
    lines = ["would-block report (" + report["status"] + "): " + wouldblock.statement(report)]
    if not (report["status"] == "evidence" and report["events"]):
        lines.append(NO_FINDING)
    if report["control"] == wouldblock.LSA:
        lines.append(wouldblock.LSA_WINDOW + "; the window is the " + wouldblock.plural(window["days"], "day")
                     + " before the report time " + window["end"])
    else:
        lines.append("the report's window starts at this tool's apply of " + report["weaker_mode"] + ", the newest "
                     "that planning found in the control ledger and not rolled back (" + window["start"] + "), and "
                     "ends at the report time " + window["end"])
    if "exclusion_count" in report:
        number = report["exclusion_count"]
        lines.append(("Defender's path exclusions could not be counted (" + report["exclusion_count_warning"] + ")"
                      if number is None else "Defender has " + wouldblock.plural(number, "path exclusion"))
                     + "; extension and process exclusions are not counted. " + wouldblock.EXCLUSIONS)
    if environment == "guest":
        lines.append(GUEST_PLAN)
    lines.append("control-apply needs --journal: before it writes, it builds this report again from the same journal "
                 "up to entry " + report["journal_tip"]["sequence"] + " and refuses if anything "
                 + ("but the exclusion count " if "exclusion_count" in report else "") + "differs")
    return lines


def evidence_notice(item, before, after, report, environment):
    """The notice lines about would-block evidence: those of the report, or for a cloud level change that there is
    none to be had."""
    if report is not None:
        return report_notice(report, environment)
    return [NO_CLOUD_EVIDENCE] if item == "mp-cloud-level" and before != after else []


def window_refusal(report, cfg):
    """Condition (b), in production only: the weaker mode was in place for at least the configured days. None in a
    guest, where any window is accepted (GUEST_PLAN says what a guest plan proves)."""
    if cfg.controls["environment"] != "production" or report["window"]["days"] >= audit_days(cfg):
        return None
    return ("the would-block report's window is " + wouldblock.plural(report["window"]["days"], "day")
            + " long, and a production plan needs at least " + str(audit_days(cfg)) + " ([controls] audit_days) since "
            "the weaker mode was applied: plan again when the window is that long")


def age_refusal(report, planned):
    """Condition (c): the report was made no later than the plan (planned: its creation time) and at most REPORT_AGE
    before it."""
    made = datetime.fromisoformat(report["created"])
    if made > planned:
        return "the would-block report is newer than the plan that carries it (report " + report["created"] + ")"
    if planned - made > REPORT_AGE:
        return ("the would-block report was more than 10 minutes old when the plan was made (report "
                + report["created"] + ")")
    return None


def planned_report(args, cfg, item, mode, before):
    """The would-block report for a new plan: built here, in an elevated control-plan, from the journal named with
    --journal and, for the window's start, from the control ledger's newest apply of a weaker mode that
    win.prior_apply accepts. For a rule that is the mode the rule is in now (before: the state the plan is made over;
    win.asr_held), never the other weaker mode: this tool's audit, then its warn, then a 6 set back to 2 outside it
    leaves a newer warn entry in the ledger, and a report that started there would count warn records over a window in
    which the rule was partly in audit: an audit record of that time would go uncounted. Refuses (Invalid) when it
    cannot be built; nothing is written."""
    what = "a plan for " + item + " in " + mode + " mode carries a would-block report, "
    root = getattr(args, "journal", None)
    if root is None:
        raise Invalid(what + "which control-plan builds from the service journal: name the journal with --journal")
    if not elevated():
        raise Invalid(what + "and the journal and the control ledger it is built from are readable by administrators "
                      "only: run control-plan from an elevated administrator console")
    weaker = entry = None
    if item != wouldblock.LSA:
        modes = win.weaker_modes(item, mode)
        held = win.asr_held(item, before)
        if held is not None:
            modes = tuple(m for m in modes if m == held)
        if not modes:
            raise Invalid("no weaker mode is defined for " + item + " in " + mode + " mode, so its would-block report has "
                          "no window")
        none = ("no would-block report can be built: its window starts at this tool's apply of " + " or ".join(modes)
                + " for " + item + ", and the control ledger ")
        then = (". Apply " + modes[0] + " first (where that mode is already in place, its plan only confirms it), then "
                "make this plan")
        try:
            rows = ledger_rows()
        except Invalid as exc:
            if str(exc) != "control ledger directory is absent":
                raise
            raise Invalid(none + "does not exist yet" + then) from exc
        found = [(weaker, entry) for weaker, entry in weaker_entries(item, mode, rows) if weaker in modes]
        if not found:
            raise Invalid(none + "records none that is not rolled back" + then)
        weaker, entry = found[0]
    report = report_built(root, cfg, item, mode, weaker, entry, utc_now())
    if item.startswith("asr-"):
        number, unread = boot_context(win.exclusion_count)  # context: a failed count never fails the plan
        report["exclusion_count"] = number
        if unread:
            report["exclusion_count_warning"] = unread
    refused = window_refusal(report, cfg)
    if refused:
        raise Invalid(refused)
    if len(canonical(report)) > wouldblock.MAX_BYTES:
        raise Invalid("the would-block report exceeds its size cap of " + str(wouldblock.MAX_BYTES) + " bytes"
                      + (" with its exclusion count" if item.startswith("asr-") else "") + "; no plan was written")
    return report_form(report, item, mode)


def report_rechecked(args, cfg, plan, report, rows):
    """Conditions (a) to (d) of a signed plan's would-block report, for a control-apply that is about to write; rows:
    the control ledger's evidence objects. Refuses (Invalid), naming the condition, or returns nothing.
    (c) age and (b) window, from the signed values; then the Python that built it; then (a) the window starts at a
    ledger entry of the report's weaker mode that win.prior_apply still accepts (LSA protection has none: its window
    is the configured audit days); then (d) the report built again with that entry, the signed creation time as now
    and the journal only up to the signed tip equals the signed one, all of it but UNCOMPARED.

    Only this writing path compares content. The settled apply paths (a resume whose value is in place, a transaction
    whose apply_configured is already in the ledger) check the report's form and notice alone and write nothing, so a
    journal that moved after the write must not strand a change that is in place; a rollback checks neither and trusts
    the plan. What the owner signed is what ran when it mattered: on the write.
    Nothing anchors journal_tip to the plan's creation time: a signer (or a crash between build and signing) can name
    an earlier segment seal, and the rebuild then honestly reproduces a shorter journal, so records near the plan time
    go uncounted without a mismatch. Each journal.append commits one segment, so a tip is always a seal."""
    item, mode = plan["contract"]["control"], plan["contract"]["mode"]
    root = getattr(args, "journal", None)
    if root is None:
        raise Invalid("this plan carries a would-block report, which control-apply builds again from the service journal "
                      "before it writes: name the journal with --journal")
    refused = age_refusal(report, datetime.fromisoformat(plan["created"]))
    if refused:
        raise Invalid(refused + NEW_PLAN)
    refused = window_refusal(report, cfg)
    if refused:
        raise Invalid(refused)
    if report["unicode"] != unicodedata.unidata_version:
        raise Invalid("the would-block report was built by a Python with Unicode " + (report["unicode"][:20] or "(none)")
                      + " tables and this Python has " + unicodedata.unidata_version
                      + ", so the same records can group into other "
                      "programs and the report cannot be built again here; make a new plan with the Python that applies it")
    weaker = entry = None
    if item != wouldblock.LSA:
        weaker = report["weaker_mode"]
        entry = next((e for m, e in weaker_entries(item, mode, rows)
                      if m == weaker and timestamp(e.get("occurred")) == report["window"]["start"]), None)
        if entry is None:
            raise Invalid("the would-block report's window starts at " + report["window"]["start"] + ", and the control "
                          "ledger holds no apply of " + weaker + " for " + item + " at that time that is not rolled "
                          "back" + NEW_PLAN)
    try:
        again = report_built(root, cfg, item, mode, weaker, entry, report["created"], report["journal_tip"])
    except Invalid as exc:
        if "retention has removed the journal" in str(exc):  # wouldblock.compute: retention reached past the tip
            raise Invalid(EXPIRED) from exc
        raise Invalid("the would-block report could not be built again from the journal (" + str(exc) + "); nothing "
                      "was changed") from exc
    signed = {k: v for k, v in report.items() if k not in UNCOMPARED}
    if again != signed:
        def expired(made):
            return any(g.get("action") == "local_history_expired" for g in made["coverage"]["gaps"])
        if expired(again) and not expired(signed):
            raise Invalid(EXPIRED)
        raise Invalid("the report built again from the journal differs from the signed one (in "
                      + ", ".join(sorted(k for k in REPORT_KEYS if again.get(k) != signed.get(k))) + ")" + NEW_PLAN)


def report_summary(report):
    """{"would_block_summary": ...} for the apply intent of a plan that carries a would-block report: context only.
    Whatever goes wrong while it is built is recorded as null with the reason, and never changes whether or how the
    setting is applied."""
    try:
        return {"would_block_summary": wouldblock.summary(report)}
    except Exception as exc:  # any failure: the summary must not decide the apply
        return {"would_block_summary": None, "would_block_summary_warning": (
            "the would-block summary could not be built (" + type(exc).__name__ + ": " + str(exc)[:300] + "); the "
            "signed plan holds the report")}


def preview(args, cfg):
    if elevated():  # an elevated plan runs this package with administrator rights, like an apply
        check_code()
    target = win.machine()
    mode = selection(args, cfg, target, args.item)
    subject = ()
    if args.item == win.TRUSTED_FOLDER:  # the folder comes from the signed configuration, never from the command line
        if not cfg.defender.get("trusted_folder"):
            raise Invalid("control " + win.TRUSTED_FOLDER + " requires [defender] trusted_folder in the signed configuration")
        subject = (cfg.defender["trusted_folder"],)
        trusted_ready(*subject)
    try:
        before = win.read(args.item, *subject)
        after = win.desired(args.item, mode, before)
        provider = win.observation(args.item)
    except win.NeedsAdministrator as exc:
        raise from_elevated(exc, "control-plan") from exc
    if win.defender_setting(args.item):
        win.check_preference_provider(args.item, provider)
    if args.item.startswith("asr-") and (provider["running_mode"] != "Normal" or not provider["real_time"]):
        raise Invalid("Defender must be active with real-time protection for this ASR change")
    win.check_cloud_membership(args.item, provider)
    helper = release_digest()
    contract = evidence_contract(target, args.item, mode, before, after, helper)
    confirm = confirm_only(args.item, mode, before, after)
    # A confirm-only plan changes nothing, so it can have no guest apply and rollback to prove: none is required.
    proof, shown = (checked_proof(args, contract, provider, target)
                    if cfg.controls["environment"] == "production" and not confirm else (None, []))
    report = planned_report(args, cfg, args.item, mode, before) if report_needed(args.item, mode, before, after) else None
    now = datetime.now(timezone.utc)
    if report is not None and age_refusal(report, now):  # condition (c), which apply checks from the signed times
        raise Invalid(age_refusal(report, now) + "; no plan was written: run control-plan again")
    plan = {"type": "wardbook-control-v1", "transaction": str(uuid.uuid4()), "config_sha256": cfg.revision,
            "target": target, "environment": cfg.controls["environment"], "contract": contract,
            "provider_before": provider, "restore_proof_sha256": proof, "created": now.isoformat(),
            "expires": (now + timedelta(hours=2)).isoformat(), "item": win.all_controls()[args.item],
            "forward_operation": win.operation(args.item, after), "rollback_operation": win.operation(args.item, before)}
    if report is not None:
        plan["would_block"] = report
    notice = (win.notice(args.item, mode, provider, confirm, cfg.controls.get(win.RETRY_KEY),
                         cfg.controls.get(win.THROUGH_KEY)) + shown
              + evidence_notice(args.item, before, after, report, cfg.controls["environment"]))
    if notice:
        plan["notice"] = notice
    raw = canonical(plan) + b"\n"
    if len(raw) > 65536:  # bounded() reads no more: such a plan could be signed and then never loaded
        raise Invalid("the plan would be " + str(len(raw)) + " bytes, more than the 65536 a signed control document may "
                      "have; no plan was written")
    exclusive(args.output, raw)
    # The plan file holds each program's text as the event wrote it; what is printed shows it escaped, with the
    # report's statement (wouldblock.shown_report).
    return {"plan": str(args.output), "plan_sha256": sha(raw), "change_needed": before != after, **plan,
            **({"would_block": wouldblock.shown_report(report)} if report is not None else {})}


def ledger_path():
    """Where the control ledger is, whether it exists or not."""
    try:
        base = win.powershell("[Environment]::GetFolderPath('ProgramFiles') | ConvertTo-Json -Compress")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise Invalid("the provider call that locates the control ledger failed (" + str(exc) + ")") from exc
    if not isinstance(base, str) or not base:
        raise Invalid("the provider call that locates the control ledger returned no folder")
    return Path(base) / "WardbookControlLedger"


def make_folder(path, reader=None):
    """Create a folder that only administrators and SYSTEM can change, under its own protected list; reader: the SID
    of one account that may also read it and its list."""
    win.powershell(r"""
$admins=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$acl.SetOwner($admins)
foreach($who in @($admins,$system)){
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $who,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
if($p.reader){
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($p.reader),'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow'))
}
[IO.DirectoryInfo]::new($p.path).Create($acl)
""", {"path": str(path), "reader": reader})


def ledger(create=False):
    path = ledger_path()
    if path.is_symlink() or (path.exists() and getattr(path.lstat(), "st_file_attributes", 0) & 0x400):
        raise Invalid("control ledger cannot be redirected")
    if not path.exists():
        if not create:
            raise Invalid("control ledger directory is absent")
        protected(path.parent)
        make_folder(path)
        protected(path, tree=True)
        journal.init_files(path)
    protected(path, tree=True)
    try:
        journal.identity(path)
    except (OSError, ValueError) as exc:
        raise Invalid("control ledger is present but unreadable or fails verification") from exc
    return path


def restore_points():
    doc = win.powershell(r"""
$key='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
$f=if(Test-Path $key){(Get-ItemProperty $key).SystemRestorePointCreationFrequency}else{$null}
$points=@(Get-ComputerRestorePoint | ForEach-Object {
$t=[Management.ManagementDateTimeConverter]::ToDateTime($_.CreationTime).ToUniversalTime()
[ordered]@{sequence=[int]$_.SequenceNumber;description=[string]$_.Description;
created=$t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'",[Globalization.CultureInfo]::InvariantCulture)}})
[ordered]@{window=$(if($null -eq $f){1440}else{[int]$f});points=$points} | ConvertTo-Json -Compress -Depth 4
""")
    if (not isinstance(doc, dict) or type(doc.get("window")) is not int or doc["window"] < 0
            or not isinstance(doc.get("points"), list)):
        raise Invalid("unexpected restore point listing")
    for point in doc["points"]:
        if (not isinstance(point, dict) or set(point) != {"sequence", "description", "created"}
                or type(point["sequence"]) is not int or not isinstance(point["description"], str)):
            raise Invalid("unexpected restore point record")
        timestamp(point["created"])
    return doc


def create_restore_point(description):
    win.powershell("Checkpoint-Computer -Description $p.description -RestorePointType MODIFY_SETTINGS",
                   {"description": description})


def restore_choice(points, now, window, recorded=()):
    """Pure decision: the point to reuse, or None when a new one must be created.

    recorded lists points from the ledger in order of preference; the first that still exists wins, at any age."""
    for wanted in recorded:
        for point in points:
            if point == {k: wanted.get(k) for k in point}:
                return point
    fresh = [p for p in points if timedelta(0) <= now - datetime.fromisoformat(p["created"]) < timedelta(minutes=window)]
    ours = [p for p in fresh if p["description"].startswith("Wardbook-")]
    return max(ours or fresh, key=lambda p: (datetime.fromisoformat(p["created"]), p["sequence"]), default=None)


def recovery_point(plan_id, direction, recorded=()):
    listing = restore_points()
    chosen = restore_choice(listing["points"], datetime.now(timezone.utc), listing["window"], recorded)
    if chosen is not None:
        return {**chosen, "obtained": "reused"}
    description = "Wardbook-" + direction + "-" + plan_id
    newest = max((p["sequence"] for p in listing["points"]), default=0)
    create_restore_point(description)
    after = restore_points()
    made = [p for p in after["points"] if p["description"] == description and p["sequence"] > newest]
    if not made:
        # Creation times are whole seconds, so Windows may still throttle a point judged just expired: one minute of grace.
        chosen = restore_choice(after["points"], datetime.now(timezone.utc), after["window"] + 1)
        if chosen is not None:
            return {**chosen, "obtained": "reused"}
    if len(made) != 1:
        raise Invalid(("the recorded restore point no longer exists, and " if recorded else "")
                      + "no restore point from the last " + str(listing["window"]) + " minutes can be reused and Windows "
                      "created none (System Restore is off, or SystemRestorePointCreationFrequency throttled it); "
                      "refusing to change settings")
    return {**made[0], "obtained": "created"}


def load_plan(args):
    raw = bounded(args.plan)
    digest = sha(raw)
    if digest != args.approve:
        raise Invalid("the supplied approval digest differs from the plan")
    verified(raw, str(args.plan) + ".sig", args.signers, "wardbook-control-v1", executable=verifier())
    doc = parse(raw)
    if not isinstance(doc, dict) or doc.get("type") != "wardbook-control-v1":
        raise Invalid("invalid change plan")
    tx = doc.get("transaction")
    if not isinstance(tx, str) or str(uuid.UUID(tx)) != tx:
        raise Invalid("invalid transaction identifier")
    contract, target = doc.get("contract"), doc.get("target")
    if (not isinstance(contract, dict) or not isinstance(target, dict)
            or not isinstance(contract.get("control"), str) or contract["control"] not in win.all_controls()
            or not {"mode", "before", "after", "helper_sha256", "edition", "build", "update"} <= contract.keys()
            or not {"config_sha256", "environment", "provider_before", "created", "expires", "item",
                    "forward_operation", "rollback_operation", "restore_proof_sha256"} <= doc.keys()
            or not {"target_id", "virtual_model"} <= target.keys()):
        raise Invalid("signed plan is missing required control or target fields")
    return doc, digest


APPCONTROL_POINTER = (MANUAL + " (its \"manual\" list: an elevated cmd.exe running CiTool.exe --remove-policy "
                      + appcontrol.POLICY_ID + " -json, no PowerShell)")


class OwnSteps(Invalid):
    """An App Control stop that states its own next steps. transaction() adds no manual-removal pointer to it: the
    pointer would be wrong for a signed policy and unwanted for wardbook's own policy that control-rollback removes."""


def transaction(args, cfg):
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise Invalid("run the reviewed item helper from an explicitly elevated administrator console")
    restricted = restricted_shell()
    if restricted:
        refuse_restricted(args, restricted)
    check_code()
    plan, digest = load_plan(args)
    told = {}  # filled when the summary for the panel could not be written (summarized)
    if plan["contract"]["control"] != win.APPCONTROL:
        return {**steps(args, cfg, plan, digest, told), **told}
    try:  # every other App Control refusal ends with the way to remove the policy by hand
        return {**steps(args, cfg, plan, digest, told), **told}
    except Invalid as exc:
        text = str(exc)
        if isinstance(exc, OwnSteps) or text.endswith(APPCONTROL_POINTER):
            raise
        raise Invalid(text.removesuffix(MANUAL) + APPCONTROL_POINTER) from exc


def steps(args, cfg, plan, digest, told):
    rollback = args.command == "control-rollback"
    machine = win.machine()
    c = plan["contract"]
    item = c["control"]
    shown = []  # notice lines from signed guest evidence
    if rollback:
        # Rollback trusts the signed plan: later updates, config or helper edits must not strand a change.
        mode = c["mode"]
        if machine["target_id"] != plan["target"]["target_id"]:
            raise Invalid("rollback must run on the machine the plan was reviewed for")
        if not isinstance(item, str) or mode not in win.all_controls().get(item, {}).get("modes", ()):
            raise Invalid("signed plan names a control or mode outside the allowlist")
    else:
        mode = selection(args, cfg, machine, item)
        if (plan["config_sha256"] != cfg.revision or plan["target"] != machine
                or plan["environment"] != cfg.controls["environment"] or c["mode"] != mode
                or c["helper_sha256"] != release_digest()):
            raise Invalid("runtime, target or signed configuration differs from the reviewed plan")
        now = datetime.now(timezone.utc)
        if not datetime.fromisoformat(plan["created"]) <= now <= datetime.fromisoformat(plan["expires"]):
            raise Invalid("change approval is outside its validity interval")
        # Confirm-only needs no evidence: below, it writes nothing and refuses unless the state is still the desired one.
        if cfg.controls["environment"] == "production" and not confirm_only(item, mode, c["before"], c["after"]):
            proof, shown = checked_proof(args, c, plan["provider_before"], machine)
            if proof != plan["restore_proof_sha256"]:
                raise Invalid("rollback evidence differs from the approved plan")
    transaction_id = plan["transaction"]
    before, after = c["before"], c["after"]
    if ((not rollback and after != win.desired(item, mode, before)) or plan["forward_operation"] != win.operation(item, after)
            or plan["rollback_operation"] != win.operation(item, before)):
        raise Invalid("approved operation differs from the allowlisted implementation")
    # The signed plan's would-block report, checked for its form only. A rollback never reads it: a plan signed
    # without one, or with one this helper would not write, still rolls back.
    report = None
    if not rollback and report_needed(item, mode, before, after):
        if "would_block" not in plan:
            raise Invalid("this plan needs a would-block report and carries none" + NEW_PLAN)
        report = report_form(plan["would_block"], item, mode)
        # A rule's report starts at this tool's apply of the mode the plan was made over (planned_report). Nothing
        # else compares the two, and both are signed, so this is the same answer on every run of the plan.
        held = win.asr_held(item, before)
        if held is not None and report["weaker_mode"] != held:
            raise Invalid("this plan was made while the rule was in " + held + " mode, and its would-block report starts "
                          "at an apply of " + report["weaker_mode"] + ": the report does not cover the mode that is in "
                          "place, so it shows nothing about what this plan would stop" + NEW_PLAN)
    elif not rollback and "would_block" in plan:
        raise Invalid("this plan carries a would-block report, which a plan for this control, mode and state does not "
                      "have" + NEW_PLAN)
    # Recomputed from the signed provider_before, which apply compares with the current observation before any write
    # or confirmation, from the signed evidence the plan names and from the signed would-block report. notice has no
    # informational or time-varying field, so the lists must be equal.
    if not rollback and plan.get("notice", []) != win.notice(
            item, mode, plan["provider_before"], confirm_only(item, mode, before, after),
            cfg.controls.get(win.RETRY_KEY), cfg.controls.get(win.THROUGH_KEY)) + shown + evidence_notice(
                item, before, after, report, plan["environment"]):
        raise Invalid("the signed plan's notice differs from the notice for this control, mode and state; "
                      "create a new plan")
    # The trusted folder's read needs the folder: the signed states name it (checked by win.operation above).
    subject = trusted_subject(before, after, None if rollback else cfg) if item == win.TRUSTED_FOLDER else ()
    # An already configured audit is still recorded, because a later block plan needs this tool's apply in the ledger;
    # so is a trusted folder that was already excluded, which a rollback then leaves in place.
    if before == after and (rollback or not confirm_only(item, mode, before, after)):
        return {"transaction": transaction_id, "status": "already configured"}
    manual = MANUAL
    try:
        root = ledger(create=not rollback)
    except Invalid as exc:
        if rollback:
            raise Invalid(str(exc) + ", so automatic rollback is refused" + manual) from exc
        raise
    direction = "rollback" if rollback else "apply"
    origin, target = (after, before) if rollback else (before, after)
    def reached(state):  # a rollback is judged by the effective value; a stored-state difference is a deviation
        return state == target or (rollback and (win.retained_keys(item, target, state) is not None
                                                 or win.rollback_deviation(item, target, state) is not None))
    def log(action, fields):
        now = utc_now()
        journal.append(root, [{"key": sha(canonical([digest, action, now])), "record": transaction_id,
                               "action": action, "class": "controls", "source": "control-helper", "basis": "observed",
                               "occurred": now, "config": plan["config_sha256"], "fields": {"plan_sha256": digest, "item": item, **fields}}])
    lock = root / "transaction-lock"
    lock.mkdir(exist_ok=True)
    (lock / "writer.lock").touch(exist_ok=True)
    known = subject[0] if subject else cfg.defender.get("trusted_folder") if cfg else None
    with journal.writer(lock), summarized(root, told, known):
        try:
            events = journal.inspect(root, include_events=True).events
        except (OSError, Invalid) as exc:
            if rollback:
                raise Invalid("control ledger is present but unreadable or fails verification, "
                              "so automatic rollback is refused" + manual) from exc
            raise
        rows = [r["evidence"] for r in events if r["evidence"]["record"] == transaction_id]
        recorded = sorted({str(r["fields"]["plan_sha256"]) for r in rows} - {digest})
        if recorded:
            # A plan file changed and signed again under the same transaction id (an editor that rewrote its line
            # endings is enough). A receipt cannot cause it: those rows are in the service journal, not here.
            raise Invalid("transaction identity was reused: the control ledger recorded transaction " + transaction_id
                          + " for a plan file with SHA-256 " + " and ".join(recorded) + ", and this plan file has SHA-256 "
                          + digest + ". For an apply, make a new plan. For a rollback, use the plan file whose SHA-256 "
                          "the ledger recorded for that transaction (" + " or ".join(recorded) + "), or undo the change "
                          "by hand from the signed plan's rollback_operation")
        actions = {r["action"] for r in rows}
        if rollback and "apply_intent" not in actions:
            raise Invalid("no local privileged apply intent exists for this rollback" + manual)
        if not rollback and "rollback_intent" in actions:
            raise Invalid("rolled-back transaction cannot be reapplied")
        # A rollback (its apply intent is in the ledger, checked above) is judged by the effective value from the start:
        # the stored-versus-unset bookkeeping must not block undoing an apply that stopped half-way. Apply stays strict.
        reader = win.rollback_read if rollback else win.read
        try:
            win.device_management(item)
            current = reader(item, *subject)
        except Invalid as exc:
            if rollback:
                raise Invalid("the current setting is externally owned or unreadable (" + str(exc)
                              + "), so automatic rollback is refused" + manual) from exc
            raise
        if item == win.APPCONTROL:
            return appcontrol_steps(rollback, plan, rows, actions, current, log)
        if item == win.TRUSTED_FOLDER:
            return exclusion_steps(rollback, plan, rows, actions, current, log, [r["evidence"] for r in events])
        if before == after:
            if current != after:
                raise Invalid("pre-state changed: this confirm-only plan changes nothing and needs no guest evidence, "
                              "so it cannot make a change; create a new plan (in production, with signed guest evidence)")
            observation = win.observation(item)
            if item in win.PREFERENCES:
                win.check_preference_provider(item, observation)
            win.check_cloud_membership(item, observation)
            if observation != plan["provider_before"]:
                raise Invalid("provider state changed since review")
            if "apply_confirmed" not in actions:
                log("apply_confirmed", {"readback": current, "provider": observation})
            return {"transaction": transaction_id, "status": "already configured", "recorded": "apply_confirmed"}
        finished = direction + "_configured"
        if finished in actions:
            if not reached(current):
                raise Invalid("configuration changed after the recorded operation")
            return {"status": finished, "transaction": transaction_id, "readback": current}
        if not rollback:  # audit before block: this tool's own earlier apply, not merely the current value
            win.desired(item, mode, before, [r["evidence"] for r in events])
        intent = direction + "_intent"
        if (current != origin and not (reached(current) and (intent in actions or rollback))
                and not (rollback and win.applied_effective(item, origin, current))):
            raise Invalid("pre-state changed; automatic overwrite refused")
        # A resume (this transaction's intent is in the ledger) makes no provider check, except for a preference that
        # is still to be written. The cloud-membership check belongs to the provider check and is skipped with it, by
        # the same reasoning as on the other settled paths: the first run made both before it recorded the intent.
        if not rollback and (intent not in actions or item in win.PREFERENCES and current != target):
            observation = win.observation(item)
            if item in win.PREFERENCES:
                win.check_preference_provider(item, observation)
            win.check_cloud_membership(item, observation)
            if observation != plan["provider_before"]:
                raise Invalid("provider state changed since review")
        # The would-block report is built again only by a run that is going to write, before the restore point, the
        # intent and the write. A run that finds the applied value stored (the resume after apply_provider raised, or
        # after a stop between write and record) writes nothing and is not held up by a journal that changed since.
        if report is not None and current != target:
            report_rechecked(args, cfg, plan, report, [r["evidence"] for r in events])
        # A second apply of memory integrity over this tool's record of an earlier attempt is judged like the report:
        # only by a run that is going to write, and before the restore point, the intent and the write. It is refused
        # unless the signed configuration names that record; what it named goes into the intent and the output. So
        # does what the signed configuration passed over (an observation this tool cannot read).
        allowed = (win.second_attempt(item, [r["evidence"] for r in events], cfg.controls.get(win.RETRY_KEY), str(root),
                                      cfg.controls.get(win.THROUGH_KEY))
                   if not rollback and current != target else {})
        own = [r["fields"]["restore_point"] for r in rows if r["action"] == intent]
        if own and reached(current):
            point = {**own[0], "obtained": "recorded"}  # the write already happened under this point
        else:
            applied = [r["fields"]["restore_point"] for r in rows if r["action"] == "apply_intent"]
            point = recovery_point(transaction_id, direction, own + (applied if rollback else []))
        if intent not in actions:
            log(intent, {"restore_point": point, "before": current, "target": target, "operation": win.operation(item, target),
                         **allowed, **({} if report is None else report_summary(report))})
        kept = 0
        if current != target:  # idempotent: a rollback also clears empty keys left by a partial apply
            if reader(item) != current:
                raise Invalid("control changed during restore-point preparation")
            try:
                kept = win.write(item, target)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                log(direction + "_write_error", {"reason": type(exc).__name__})
                if rollback:
                    raise Invalid("the provider rejected the rollback write (" + type(exc).__name__ + ": " + str(exc)
                                  + "), so automatic rollback did not complete" + manual) from exc
                raise
        try:
            actual = win.rollback_read(item) if rollback else win.read(item)
        except Invalid as exc:
            if rollback:
                raise
            # An apply whose own strict read-back refuses (a preference whose stored value did not follow the
            # effective one): journaled like any read-back mismatch, with what the lenient read finds.
            seen = {"expected": target, "reason": str(exc)[:300]}
            if item in win.PREFERENCES:
                try:
                    seen["observed"] = win.rollback_read(item)
                except Invalid as again:
                    seen["observed_unreadable"] = str(again)[:300]
            log("apply_readback_mismatch", seen)
            raise Invalid("configured readback differs (" + str(exc) + "); the write may have taken effect; "
                          + ("control-rollback with this plan restores the recorded effective value"
                             if item in win.PREFERENCES else "inspect the transaction before retry")) from exc
        if not reached(actual):
            log(direction + "_readback_mismatch", {"observed": actual})
            raise Invalid("configured readback differs; inspect the transaction before retry")
        extra, lock, stated = {}, {}, {}
        deviation = win.rollback_deviation(item, target, actual, origin) if rollback else None
        if deviation:
            stated = {"deviation": deviation, "warning": deviation["statement"]}
        if rollback and item in win.REGISTRY:
            extra = {"retained_keys": kept, "key_already_absent": actual["missing_keys"] > target["missing_keys"]}
        # From here on a rollback reads context only: its read-back found the rolled-back state, so it is recorded
        # whatever these reads do. What cannot be read is recorded as null with a warning, never as a value not read.
        if rollback and item in {"vbs-enable", "hvci-enable"}:
            lock, unread = boot_context(win.firmware_lock)
            if unread:
                lock = {"firmware_lock": None, "firmware_lock_warning": (
                    "whether a firmware (UEFI) lock is set could not be read at this rollback (" + unread + "); the "
                    "rollback is complete and recorded: the registry value was read back in its rolled-back state. If a "
                    "lock is set, the protection may remain active until the lock is removed; confirm the effective "
                    "state after a reboot")}
        # A rollback of a preference whose stored value is readable records the boot it ran in, as context for a later
        # observation (after_restart judges by this entry's ledger time). An unreadable boot time never fails the
        # rollback: it is recorded as null with a warning. An apply never reads the boot time.
        booted = {}
        if rollback and win.stored_readable(item):
            boot, unread = boot_context(boot_time)
            booted = {"boot": boot}
            if unread:
                booted["boot_warning"] = stated["boot_warning"] = (
                    "the Windows boot time could not be read at this rollback (" + unread + "); the rollback is complete "
                    "and recorded. The boot time is context only: a rollback observation that finds the applied value "
                    "still stored counts as guest evidence after a full start of Windows that followed this entry's "
                    "ledger time (Restart, not Shut down)")
        # An apply's observation after its write is raised when it fails: nothing is recorded as configured, the same
        # control-apply resumes without a second write once the provider answers, and control-rollback undoes it.
        seen, told = rollback_provider(item) if rollback else ({"provider": apply_provider(item)}, {})
        log(finished, {"readback": actual, "restore_point": point, **seen, **extra, **lock,
                       **({"deviation": deviation} if deviation else {}), **booted})
    return {"transaction": transaction_id, "status": finished, "readback": actual,
            "activation": plan["item"]["activation"], "restore_point": point, **lock, **stated, **told, **allowed}


def appcontrol_steps(rollback, plan, rows, actions, current, log):
    """appcontrol-audit inside the transaction lock, after the shared gates and the intent checks.

    An apply whose intent is recorded is always recoverable. A retry accepts wardbook's own policy (its ID, this
    version, audit mode, exactly its rule options, unsigned), active or not, and completes or reports what is pending.
    Its own policy whose mode the listing cannot confirm is recorded as apply_unconfirmed, never called foreign and
    never written twice; only while the deployed file matches the binary this plan recorded, otherwise it is foreign.
    A rollback removes the policy that holds wardbook's ID if the listing reports it unsigned, or, with its signed state
    unreadable (never listed as signed), on ledger proof: the deployed file has the SHA-256 of a binary this plan
    recorded. Whatever else changed, it says so when it was not the policy wardbook deployed, and succeeds when CiTool
    no longer lists the ID; other changes are warnings. Refusals get the manual-removal pointer from transaction(),
    except OwnSteps."""
    item, tx, contract = win.APPCONTROL, plan["transaction"], plan["contract"]
    before, after = contract["before"], contract["after"]
    binary = [r["fields"]["policy_binary"] for r in rows if r["action"] == "apply_binary"]
    intent = "apply_intent" in actions

    def point_for(direction, done):
        own = [r["fields"]["restore_point"] for r in rows if r["action"] == direction + "_intent"]
        if own and done:
            return {**own[0], "obtained": "recorded"}  # the write already happened under this point
        applied = [r["fields"]["restore_point"] for r in rows if r["action"] == "apply_intent"] if direction == "rollback" else []
        return recovery_point(tx, direction, own + applied)

    def is_signed(state):
        return state["policy"] is not None and win.policy_signed(state["policy"]) is True

    def refused_signed(direction, state):
        """A read that shows the policy under wardbook's ID as signed is recorded (no restore point: a refusal changes
        nothing), so a later unreadable signed state never gets ledger proof. An unchanged read adds no entry."""
        if not is_signed(state):
            return
        seen = [r["fields"]["observed"] for r in rows if r["action"] == direction + "_refused"]
        if not seen or seen[-1] != state:
            log(direction + "_refused", {"signed": True, "observed": state})

    def signed_seen():  # the first entry of this transaction that recorded the policy under wardbook's ID as signed
        for r in rows:
            f = r["fields"]
            listed = [f.get(k, {}).get("policy") for k in ("observed", "before", "readback") if isinstance(f.get(k), dict)]
            if f.get("signed") is True or any(isinstance(p, dict) and p.get("signed") is True
                                              for p in [*listed, f.get("removed")]):
                return r
        return None

    def removal(state):  # refuses a signed policy, or an unreadable signed state without ledger proof
        proof, refusal = win.appcontrol_removal(state, binary if intent else [], signed_seen())
        if refusal:
            refused_signed("rollback", state)
            raise OwnSteps(refusal)
        return proof

    if rollback:
        listed = current["policy"] is not None
        if "rollback_configured" in actions and not listed:
            left = win.appcontrol_leftover(binary)  # the file may still be on disk; the ledger entry already exists
            return {"status": "rollback_configured", "transaction": tx, "readback": current,
                    **({"warnings": [left]} if left else {})}
        removal(current)  # before the restore point and the intent: nothing removed, nothing recorded as rolled back
        point = point_for("rollback", not listed)
        if "rollback_intent" not in actions:
            log("rollback_intent", {"restore_point": point, "before": current, "target": before,
                                    "operation": win.operation(item, before)})
        removed = note = proof = None
        if listed:
            # Read again after the restore point: what is removed is what was just read. The plan's apply intent
            # makes an unsigned policy under this ID wardbook's to remove, whatever its version, mode or state; one whose
            # signed state is unreadable only while the deployed file is a binary this plan recorded.
            fresh = win.read(item)
            proof = removal(fresh)
            removed, note = fresh["policy"], win.appcontrol_removal_warning(fresh, proof)
            again = win.read(item)  # the listing again, right before CiTool runs: what is removed was decided on
            if again != fresh:
                refused_signed("rollback", again)
                raise OwnSteps("rollback refused, nothing was removed: CiTool's listing changed between the removal "
                               "decision and the removal; run control-rollback with this plan again")
            if proof and win.appcontrol_binary({"sha256": proof["binary_check"]["expected"]})["status"] != "match":
                raise OwnSteps("rollback refused, nothing was removed: the deployed policy file no longer has the "
                               "SHA-256 " + proof["binary_check"]["expected"] + " that the ledger proof rested on, so "
                               "the signed state stays unknown; run control-rollback with this plan again")
        if removed is not None:
            try:
                win.write(item, before)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                log("rollback_write_error", {"reason": type(exc).__name__})
                raise Invalid("the provider rejected the rollback write (" + type(exc).__name__ + ": " + str(exc)
                              + "), so automatic rollback did not complete" + MANUAL) from exc
        actual = win.read(item)
        if actual["policy"] is not None:
            log("rollback_readback_mismatch", {"observed": actual})
            raise Invalid("CiTool still lists wardbook's policy " + appcontrol.POLICY_ID + " after --remove-policy; "
                          "inspect the transaction before retry")
        left = win.appcontrol_leftover(binary)  # done by listing; a file still on disk is a warning, never deleted here
        warnings = [*([note] if note else []), *([proof["statement"]] if proof else []),
                    *win.appcontrol_changes(before, actual), *([left] if left else [])]
        basis = {"removal_basis": proof} if proof else {}
        seen, told = rollback_provider(item)  # context only, after the read-back found no policy: never fails it
        log("rollback_configured", {"readback": actual, "restore_point": point, **seen,
                                    "removed": removed, "warnings": warnings, **basis})
        return {"transaction": tx, "status": "rollback_configured", "readback": actual, "removed": removed,
                "activation": plan["item"]["activation"], "restore_point": point, "warnings": warnings, **basis, **told}

    progress = win.appcontrol_progress(current)
    if "apply_configured" in actions:
        if progress != "deployed":
            raise Invalid("configuration changed after the recorded operation (wardbook's policy is now " + progress + ")")
        return {"status": "apply_configured", "transaction": tx, "readback": current}
    # This plan's own write: the binary entry is logged just before CiTool runs. Its policy, listed with this version
    # but an unreadable mode, and its deployed file matching that binary, is not refused as someone else's; it is
    # reported as unconfirmed below, with no new write. Without that match it is foreign.
    check = win.appcontrol_binary(binary[-1] if binary else None) if intent and progress == "unconfirmed" else None
    if not (check and check["status"] == "match"):
        refusal = win.appcontrol_refusal(current, intent, check)
        if refusal:
            refused_signed("apply", current)
            raise (OwnSteps if is_signed(current) else Invalid)(refusal)
    update = None
    if progress == "absent":
        if current != before:
            raise Invalid("pre-state changed; automatic overwrite refused")
        if not intent:
            if win.observation(item) != plan["provider_before"]:
                raise Invalid("provider state changed since review")
        point = point_for("apply", False)
        if not intent:
            log("apply_intent", {"restore_point": point, "before": current, "target": after,
                                 "operation": win.operation(item, after)})
        if win.read(item) != current:
            raise Invalid("control changed during restore-point preparation")

        def record(made):  # the intent's follow-up entry, before CiTool runs: a resumed apply keeps the hash
            binary.append(made)
            log("apply_binary", {"policy_binary": made})
        try:
            update = win.write(item, after, record=record)["update_result"]
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            log("apply_write_error", {"reason": type(exc).__name__})
            raise
    elif not intent:
        raise Invalid("pre-state changed: wardbook's policy is already deployed, but this transaction recorded no apply "
                      "intent; create a new plan")
    else:  # deployed or inactive under this transaction's intent: the write already happened
        point = point_for("apply", True)
    actual = win.read(item)
    progress = win.appcontrol_progress(actual)
    if progress == "inactive":
        log("apply_pending", {"observed": actual, "update_result": update})
        raise Invalid("pending: wardbook's policy " + appcontrol.POLICY_ID + " is deployed in audit mode, but CiTool does "
                      "not report it active yet; run \"%SystemRoot%\\System32\\CiTool.exe\" --refresh or restart Windows, "
                      "then run the same control-apply again to record it; control-rollback removes it at any time")
    recorded = binary[-1] if binary else None
    check = win.appcontrol_binary(recorded) if progress == "unconfirmed" else None
    if check and check["status"] == "match":  # wardbook's own write, which the listing cannot confirm
        seen = [r["fields"]["observed"] for r in rows if r["action"] == "apply_unconfirmed"]
        if not seen or seen[-1] != actual:  # a retry that reads the same state adds no entry
            log("apply_unconfirmed", {"observed": actual, "restore_point": point, "policy_binary": recorded,
                                      "binary_check": check, "update_result": update})
        # control-rollback removes it: listed unsigned, or on ledger proof while the file still matches
        raise OwnSteps(win.appcontrol_unconfirmed(actual, check))
    if progress != "deployed":  # an unconfirmed policy whose file does not match is foreign
        log("apply_readback_mismatch", {"observed": actual, "update_result": update,
                                        **({"binary_check": check} if check else {})})
        refusal = win.appcontrol_refusal(actual, True, check)
        raise (OwnSteps if is_signed(actual) else Invalid)("configured readback differs; inspect the transaction before "
                                                          "retry" + ("; " + refusal if refusal else ""))
    check = win.appcontrol_binary(recorded)
    warnings = win.appcontrol_changes(before, actual)
    if update not in (None, "succeeded"):
        warnings.append("CiTool --update-policy result: " + update)
    if "warning" in check:
        warnings.append(check["warning"])
    log("apply_configured", {"readback": actual, "restore_point": point, "provider": apply_provider(item),
                             "policy_binary": recorded, "binary_check": check, "update_result": update,
                             "warnings": warnings})
    return {"transaction": tx, "status": "apply_configured", "readback": actual, "activation": plan["item"]["activation"],
            "restore_point": point, "binary_check": check, "warnings": warnings}


def exclusion_steps(rollback, plan, rows, actions, current, log, ledger_rows):
    """mp-trusted-folder inside the transaction lock, after the shared gates and the intent checks, in the order of
    every control: restore point, intent, write, read-back.

    Defender's exclusion list is shared with the owner and with other software, so this transaction owns one entry
    only, and only on ledger proof. apply_written is logged the moment wardbook's own Add-MpPreference returns without
    error, after a read that showed the entry absent. A rollback removes the entry only if that record exists and no
    later wardbook transaction added the entry again; without the record (the apply stopped before its write returned,
    or someone else added the entry) it removes nothing and says so. rollback_written is logged the moment
    Remove-MpPreference returns, so a retry knows that wardbook removed the entry. An entry that was there when the
    plan was made is a confirm-only plan: apply records apply_confirmed, and a rollback never reaches this function.

    Two readings decide the end state. The list (win.exclusion_survey) says whether wardbook's exact entry is there
    and names other entries that may cover the folder; Defender's own check (win.exclusion_effective) says whether
    the folder is excluded. A list that cannot be read is "unknown": never absent, never present. An apply ends in
    apply_configured only when the entry is listed and the check says "excluded"; a rollback ends in
    rollback_configured only when the entry is not listed and the check says "not excluded", and, where wardbook
    removed the entry, said "excluded" before the removal (exit code 1 is also what a failed tool gives). Where it gave
    no answer before the removal, a later run of the same rollback takes the one "not excluded", with a warning; where
    it said "not excluded" while the entry was listed, no run does. While another entry still excludes the folder, a
    rollback is not recorded as done. Everything else is apply_unconfirmed or
    rollback_unconfirmed. The other entries are judged on the full list and cut only where they are recorded or
    shown. ledger_rows: every entry of the control ledger, in order."""
    item, tx, contract = win.TRUSTED_FOLDER, plan["transaction"], plan["contract"]
    before, after = contract["before"], contract["after"]
    folder = after["folder"]
    written = "apply_written" in actions

    def unread(state):
        return state["excluded"] == "unknown"

    def survey():
        return win.exclusion_survey(folder)

    def point_for(direction, done):
        own = [r["fields"]["restore_point"] for r in rows if r["action"] == direction + "_intent"]
        if own and done:
            return {**own[0], "obtained": "recorded"}  # the write already happened under this point
        applied = [r["fields"]["restore_point"] for r in rows if r["action"] == "apply_intent"] if direction == "rollback" else []
        return recovery_point(tx, direction, own + applied)

    def provider():
        observation = win.observation(item)
        win.check_preference_provider(item, observation)
        if observation != plan["provider_before"]:
            raise Invalid("provider state changed since review")
        return observation

    def unconfirmed(direction, record, statement):
        """The explicit unconfirmed end: recorded once per distinct pair of readings, then the statement."""
        seen = [{k: r["fields"].get(k) for k in ("observed", "others", "effective")}
                for r in rows if r["action"] == direction + "_unconfirmed"]
        if not seen or seen[-1] != {k: record.get(k) for k in ("observed", "others", "effective")}:
            log(direction + "_unconfirmed", record)
        raise OwnSteps(statement)

    def by_hand():
        return " | ".join(f"{n}. {s}" for n, s in enumerate(win.operation(item, {"folder": folder, "excluded": False})["manual"], 1))

    if before == after:  # already excluded when the plan was made: recorded, never claimed (apply only)
        if unread(current):
            raise Invalid("Defender's exclusion list cannot be read (" + current["reason"] + "); this confirm-only plan "
                          "changes nothing, and nothing was recorded")
        if current != after:
            raise Invalid("pre-state changed: this confirm-only plan changes nothing and needs no guest evidence, "
                          "so it cannot make a change; create a new plan (in production, with signed guest evidence)")
        trusted_ready(folder)
        observation = provider()
        if "apply_confirmed" not in actions:
            owners = open_writers(ledger_rows, folder)
            log("apply_confirmed", {"readback": current, "provider": observation, "added_by_wardbook": bool(owners),
                                    "added_by": owners[-1][1] if owners else None})
        return {"transaction": tx, "status": "already configured", "recorded": "apply_confirmed"}

    if rollback:
        if "rollback_configured" in actions:
            if current != before:
                raise Invalid("configuration changed after the recorded operation")
            return {"status": "rollback_configured", "transaction": tx, "readback": current}
        if unread(current):
            raise Invalid("Defender's exclusion list cannot be read (" + current["reason"] + "), so automatic rollback "
                          "is refused" + MANUAL)
        listed = current["excluded"]
        removed = "rollback_written" in actions  # wardbook's Remove-MpPreference already returned under this plan
        if listed and not written:
            raise Invalid("rollback refused, nothing was removed: the folder is in Defender's exclusion list, but this "
                          "transaction's ledger holds no apply_written entry, so it does not prove that wardbook added "
                          "the entry (the apply stopped before its write returned, or someone else added the entry); "
                          "wardbook removes only an entry it added" + MANUAL)
        if listed:
            mine = max(i for i, r in enumerate(ledger_rows) if r.get("record") == tx and r.get("action") == "apply_written")
            later = [other for i, other in open_writers(ledger_rows, folder) if other != tx and i > mine]
            if later:
                raise OwnSteps("rollback refused, nothing was removed: wardbook transaction " + str(later[-1]) + " added "
                               "this folder's exclusion again after this plan did and has not been rolled back, so the "
                               "entry now listed is that transaction's. Roll that transaction back with its own plan; "
                               "this rollback then completes without removing anything")
        point = point_for("rollback", not listed)
        if "rollback_intent" not in actions:
            log("rollback_intent", {"restore_point": point, "before": current, "target": before,
                                    "operation": win.operation(item, before)})
        asked = None  # Defender's own check before wardbook's Remove-MpPreference, while the entry was listed
        earlier = removed  # the removal was an earlier run's: this run removes nothing
        if listed:
            if survey()[0] != current:
                raise Invalid("control changed during restore-point preparation")
            # Asked before the removal as well: only a tool that saw the entry can show afterwards that it is gone.
            asked = win.exclusion_effective(folder)
            try:
                win.write(item, before)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                log("rollback_write_error", {"reason": type(exc).__name__})
                raise Invalid("the provider rejected the rollback write (" + type(exc).__name__ + ": " + str(exc)
                              + "), so automatic rollback did not complete" + MANUAL) from exc
            # Before the read-back, so that a read-back that throws cannot make a retry say "someone else removed it";
            # tried again while Windows reports the ledger file as in use.
            try:
                while_in_use(log, "rollback_written", {"restore_point": point, "operation": win.operation(item, before),
                                                       "effective_before": asked})
            except (OSError, ValueError) as exc:
                raise OwnSteps("the exclusion entry WAS removed: Remove-MpPreference -ExclusionPath " + folder
                               + " returned without error, but the control ledger could not record rollback_written ("
                               + type(exc).__name__ + ": " + str(exc) + "). Nothing has to be undone or removed by hand. "
                               "When the ledger can be written again, run control-rollback with this plan again: it "
                               "finds the entry gone, removes nothing and records the rollback with the note that that "
                               "run removed nothing; the removal was the one reported here") from exc
            removed, earlier = True, False
        elif removed:
            asked = next((r["fields"].get("effective_before") for r in reversed(rows) if r["action"] == "rollback_written"),
                         None)
        state, others = survey()
        if state != before:
            log("rollback_readback_mismatch", {"observed": state})
            raise Invalid(("Defender's exclusion list cannot be read back (" + state["reason"] + "), so the removal is "
                           "not confirmed" if unread(state) else "Defender still lists the folder after "
                           "Remove-MpPreference; inspect the transaction before retry") + MANUAL)
        respelled = [o for o in others if o["kind"] == win.SPELLING]
        noted = win.others_shown(others)
        if written and not removed and respelled:
            # wardbook's write is on record, its exact entry is not listed and this plan removed nothing, yet the same
            # folder is listed in another spelling: Defender may have stored wardbook's entry that way.
            log("rollback_readback_mismatch", {"observed": state, "others": noted})
            raise Invalid("rollback not complete, nothing was removed: Defender lists this folder in another spelling ("
                          + win.others_text(respelled) + "), which may be how it stored the entry wardbook added; "
                          "wardbook removes only the exact entry it wrote, so the folder is still excluded. Remove that "
                          "entry by hand, as it is listed" + MANUAL)
        effective = win.exclusion_effective(folder)
        # Rolled back means that Defender itself says the folder is no longer excluded. Where wardbook removed the
        # entry, the tool must also have said "excluded" before the removal: exit code 1 is what a tool gives that
        # failed, too. Where the entry was already gone and nothing was removed, there is no change to see, and the
        # one answer "not excluded" is taken. While another entry still excludes the folder, it is not rolled back.
        # Where the tool gave no answer before the removal, the run that removed the entry stays unconfirmed, and a
        # later run of the same rollback takes the one answer "not excluded", as the already-absent case does, with a
        # warning. Where it said "not excluded" while the entry was still listed, it has shown that it does not see
        # the entry, and no later answer is taken.
        saw = isinstance(asked, dict) and asked.get("excluded") is True
        denied = isinstance(asked, dict) and asked.get("excluded") is False
        blind = removed and not saw and not denied  # no answer before the removal
        if effective["excluded"] is not False or (removed and not saw and not (blind and earlier)):
            unconfirmed("rollback", {"observed": state, "others": noted, "effective": effective,
                                     "effective_before": asked, "restore_point": point},
                        win.rollback_unconfirmed(folder, effective, asked, others))
        warnings = []
        if blind:
            on_record = (isinstance(asked, dict) and asked.get("excluded") == "unknown"
                         and isinstance(asked.get("reason"), str))
            warnings.append(
                "Defender's own check gave " + (win.effective_text(asked) if on_record else "no answer (none is on record)")
                + " before wardbook removed the entry, so this rollback rests on the answer \"not excluded\" that the "
                "check gave afterwards, in a later run, and not on a change seen from \"excluded\" to \"not excluded\"")
        if not removed:
            warnings.append(
                "the folder was not in Defender's exclusion list when this rollback ran, so wardbook removed nothing: "
                + ("the entry wardbook added was no longer listed (someone removed it, or Windows discarded the change)"
                   if written else "this transaction's ledger holds no apply_written entry, so wardbook's write never "
                   "completed"))
        inside = [o for o in others if o["kind"] == win.CHILD]
        if inside:
            warnings.append("a part of the folder is still excluded from scanning: Defender's list holds "
                            + win.others_text(inside) + ", which wardbook did not add and does not change")
        rest = [o for o in others if o["kind"] != win.CHILD]
        if rest:
            warnings.append("Defender's list also holds " + win.others_text(rest) + ", which wardbook did not add and "
                            "does not change; Defender's own check (MpCmdRun -CheckExclusion) says that the folder is "
                            "not excluded")
        seen, told = rollback_provider(item)  # context only, after both readings confirmed it: never fails it
        log("rollback_configured", {"readback": state, "restore_point": point, **seen,
                                    "removed": removed, "others": noted, "effective": effective,
                                    "effective_before": asked, "warnings": warnings})
        return {"transaction": tx, "status": "rollback_configured", "readback": state, "removed": removed,
                "activation": plan["item"]["activation"], "restore_point": point, "effective": effective,
                "warnings": warnings, "folder": "the folder and everything in it were left as they are", **told}

    if "apply_configured" in actions:
        if current != after:
            raise Invalid("configuration changed after the recorded operation")
        return {"status": "apply_configured", "transaction": tx, "readback": current}
    if written:  # the write already happened under the recorded point: read back again, write nothing
        point = point_for("apply", True)
    else:
        if unread(current):
            raise Invalid("Defender's exclusion list cannot be read (" + current["reason"] + "), so nothing was "
                          "changed; run control-apply again from an elevated console once the list can be read")
        if current != before:
            raise Invalid("pre-state changed; automatic overwrite refused: the folder is now in Defender's exclusion "
                          "list, and this transaction did not add it; create a new plan, which records the existing "
                          "entry and leaves it in place on rollback")
        trusted_ready(folder)  # before the restore point: nothing is prepared for a folder that anyone can fill or swap
        provider()
        point = point_for("apply", False)
        if "apply_intent" not in actions:
            log("apply_intent", {"restore_point": point, "before": current, "target": after,
                                 "operation": win.operation(item, after)})
        if survey()[0] != current:
            raise Invalid("control changed during restore-point preparation")
        try:
            win.write(item, after)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            log("apply_write_error", {"reason": type(exc).__name__})
            raise
        # The ledger proof a rollback needs: Add-MpPreference returned without error after a read that showed the
        # entry absent. Logged before the read-back, so an unreadable list afterwards cannot lose it; tried again
        # while Windows reports the ledger file as in use. If it still fails, the exclusion exists without its proof.
        try:
            while_in_use(log, "apply_written", {"restore_point": point, "operation": win.operation(item, after)})
        except (OSError, ValueError) as exc:
            raise OwnSteps("the exclusion WAS added: Add-MpPreference -ExclusionPath " + folder + " returned without "
                           "error, but the control ledger could not record apply_written (" + type(exc).__name__ + ": "
                           + str(exc) + "). Without that record control-rollback with this plan refuses to remove the "
                           "entry, and control-apply refuses to continue. Remove the entry by hand now: " + by_hand()
                           + " | Then create a new plan") from exc
    try:
        state, others = survey()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        # After wardbook's write, a read that fails or that policy now refuses is an unreadable list like any other.
        why = str(exc) if isinstance(exc, Invalid) else type(exc).__name__ + ": " + str(exc)
        state, others = {"folder": folder, "excluded": "unknown", "reason": win.shown(why, 300) or type(exc).__name__}, []
    if unread(state):
        unconfirmed("apply", {"observed": state, "restore_point": point}, win.exclusion_unconfirmed(state))
    # An entry inside the folder adds nothing while the folder itself is excluded: a rollback names it, an apply does not.
    covering = [o for o in others if o["kind"] != win.CHILD]
    if state != after:
        log("apply_readback_mismatch", {"observed": state, "others": win.others_shown(covering)})
        respelled = [o for o in others if o["kind"] == win.SPELLING]
        raise Invalid("configured readback differs: Add-MpPreference returned without error, but Defender does not list "
                      "the folder as wardbook wrote it (tamper protection or a policy may have discarded the change, or "
                      "someone removed the entry)"
                      + ("; it lists the folder in another spelling (" + win.others_text(respelled) + "), which may be "
                         "how it stored wardbook's entry: control-rollback with this plan refuses to remove that entry, "
                         "so remove it by hand, as it is listed" if respelled else
                         "; control-rollback with this plan then removes nothing and records the rollback"))
    effective = win.exclusion_effective(folder)
    if effective["excluded"] is not True:
        unconfirmed("apply", {"observed": state, "effective": effective, "restore_point": point},
                    win.exclusion_unconfirmed(state, effective))
    warnings = ["Defender's list also holds " + win.others_text(covering) + ", which may cover this folder too; wardbook "
                "did not add it, and a rollback of this plan does not remove it"] if covering else []
    log("apply_configured", {"readback": state, "restore_point": point, "provider": apply_provider(item),
                             "others": win.others_shown(covering), "effective": effective, "warnings": warnings})
    return {"transaction": tx, "status": "apply_configured", "readback": state,
            "activation": plan["item"]["activation"], "restore_point": point, "effective": effective,
            "warnings": warnings}


# What a restart is. The boot time Windows reports is the time now less the time it has been running, so it moves when
# the clock is corrected while Windows stood still: 309 s later after a paused guest resumed, with a process from before
# still running, and 31,940 s later after a pause and a clock correction (observed 2026-12-04 and 2026-12-03, Windows 11
# build 26300, Hyper-V). A boot time later than a ledger entry is therefore no start after it. The authority is what
# Windows wrote into its System log when it started (win.os_start), judged against the entry's ledger time by
# full_start_after. No tolerance is used: each time is compared with the ledger time, never with another reading.
START = ("started", "typed", "boot_type")


def start_seen():
    """{"boot": the boot time Windows reports, "start": {started, typed, boot_type}}, as win.os_start reads them at this
    moment and with the times as timestamp() writes them. A null started or typed (the System log holds no such event)
    is an answer and is kept; a read that fails, or an answer of another form, is raised."""
    try:
        seen = win.os_start()
        if type(seen) is not dict or set(seen) != {"boot", *START}:
            raise Invalid("the answer does not hold exactly boot, " + ", ".join(START))
        started, typed, kind = (seen[name] for name in START)
        if (typed is None) != (kind is None) or not (kind is None or (type(kind) is int and 0 <= kind < 2 ** 32)):
            raise Invalid("boot_type is not a 32-bit number read together with its event")
        return {"boot": timestamp(seen["boot"]),
                "start": {"started": started if started is None else timestamp(started),
                          "typed": typed if typed is None else timestamp(typed), "boot_type": kind}}
    except Invalid as exc:
        raise Invalid("how this Windows last started could not be read (" + str(exc) + ")") from exc


def full_start_after(since, boot, start, why, then):
    """Raises Invalid(why + the reason + then) unless a full start of Windows after the ledger time since is established.
    boot and start are what start_seen read, at once or as an observation recorded them. Whatever is missing, unreadable
    or of another form is "not restarted", with the reason. All of this must hold:
    - the newest operating-system start event is later than since. It is the authority that a start happened. MEASURED
      in the guest: a pause did not rewrite it, and moved the boot time by the pause's length. OBSERVED on one
      Windows 11 build (not the guest), for small corrections only: a clock change is recorded as another event
      (Kernel-General 1) and wrote neither this event nor the boot type event. ASSUMED, not observed: a sleep, or a
      large clock correction, writes neither.
    - the newest boot type event is later than since and says 0, a full start. FROM MEMORY, not observed: 1 is the start
      after Shut down with Fast Startup and 2 a wake from hibernation, and both keep the kernel and the services that
      ran before, so neither renews what a control that needs a restart, or Defender's stored value, waits for.
      NOTHING about this event is observed in the guest yet.
    - the boot time is later than since. It can only refuse: with start events later than since and a boot time that is
      not, the clock was set back between that start and the entry, and the entry cannot be placed before the start.
    The two events are each the newest of their kind and are not tied to one start. That cannot accept a start that was
    not full (the newest boot type must say 0), but it refuses "entry, Restart, then a Fast Startup start or a wake from
    hibernation": the newest boot type is then not 0, though a full start followed the entry.
    NOT covered: an entry written while the clock read earlier than the start of the Windows it ran in, the clock then
    corrected forward and no restart, passes all three. And a real restart is refused when the clock was behind at the
    start by more than the time from the entry to that start (a dead clock battery; a hardware clock kept in UTC on a
    dual-boot PC east of UTC): the start events then read earlier than the entry, and another restart does not help."""
    if type(start) is not dict or set(start) != set(START):
        raise Invalid(why + "the observation does not record how Windows last started (an earlier helper made it)" + then)
    started, typed, kind = (start[name] for name in START)
    for name, value in (("started", started), ("typed", typed)):
        try:
            if value is not None and timestamp(value) != value:  # as in after_restart: text order is time order
                raise Invalid("another spelling of the time")
        except Invalid as exc:
            raise Invalid(why + "the observation's field start." + name + " is not a UTC timestamp as the helper records "
                          "it" + then) from exc
    if (typed is None) != (kind is None) or not (kind is None or (type(kind) is int and 0 <= kind < 2 ** 32)):
        raise Invalid(why + "the observation's field start.boot_type is not a boot type as the helper records it" + then)
    why += "no full start of Windows is established after the ledger time " + since + ": "
    # Why an event that is not later than the entry is no start after it. For the start event: the boot time may read
    # later all the same. For the boot type event, reached only when the start event IS later than the entry: the log
    # then shows a start after the entry, but no boot type that belongs to it, and the next restart writes a new one.
    untyped = ("; the newest operating-system start event is later (" + str(started) + "), but the System log holds no "
               "boot type event from that start, so it is not known to be a full start")
    moved = ("; the boot time Windows reports (" + boot + ") is later, but it is no start: a pause moves it (measured), "
             "and a sleep or a clock correction may (not observed). If Windows did restart, its clock was behind at that "
             "start (a dead clock battery, or a hardware clock kept in UTC), and another restart does not help until the "
             "clock is right" if boot > since else "")
    for event, when, older in (("operating-system start event (Microsoft-Windows-Kernel-General, event 12)", started, moved),
                               ("boot type event (Microsoft-Windows-Kernel-Boot, event 27)", typed, untyped)):
        if when is None:  # Get-WinEvent answers "no matching events" for a log this account may not read, too
            raise Invalid(why + "the System log holds no " + event + "; it was cleared or has rolled over, or is not "
                          "readable by this account" + then)
        if when <= since:
            raise Invalid(why + "the newest " + event + " in the System log is from " + when + older + then)
    if kind not in (0, 1, 2):  # 1 and 2 are from memory; any other value is not known here at all
        raise Invalid(why + "Windows last started with boot type " + str(kind) + ", not 0 (a full start); this value is "
                      "unknown to wardbook" + then)
    if kind != 0:
        raise Invalid(why + "Windows last started with boot type " + str(kind) + ", not 0 (a full start); after Shut down "
                      "with Fast Startup, or a wake from hibernation, what ran before keeps running" + then)
    if boot <= since:
        raise Invalid(why + "the boot time Windows reports (" + boot + ") is not later, though its start events are; "
                      "the clock was set back after that start, so the two cannot be put in order" + then)


def observed_context(item, since):
    """The optional context field of an apply_observation or rollback_observation: what win.context counts in the
    event logs from since on, for a control that takes effect with a restart. Read by control-observe only, after
    full_start_after has established a full start that followed the entry, so the counts describe the start in which
    the change is in effect or undone; apply_configured and rollback_configured are logged before that restart and
    carry none (apply_provider and rollback_provider are unchanged). since is the time of the newest
    operating-system start event, which full_start_after has just judged, not the boot time: the boot time moves
    with a pause or a clock correction and is no point to count from (win.BOOT_TIME).
    Nothing compares it: checked_proof reads matches and deviation of an observation and control-proof its provider,
    so two observations that differ only here give the same evidence. Returns the fields to record: none when the
    control has no such reading (win.context answers None); {"context": {"since", "counts"}}; or, when the read
    fails, {"context": None, "context_warning"}: context only, so it never fails the observation (boot_context)."""
    counts, unread = boot_context(lambda: win.context(item, since))
    if unread:
        return {"context": None, "context_warning": (
            "the event counts of this start could not be read (" + unread + "); the observation is recorded without "
            "them. They are context only: nothing is judged by them")}
    return {} if counts is None else {"context": {"since": since, "counts": counts}}


# Exported as action and time only (an observation adds matches); a receipt from before an action was added still ingests.
RECEIPT_ACTIONS = {phase + "_" + action for phase in ("apply", "rollback")
                   for action in ("intent", "configured", "readback_mismatch", "write_error", "observation")
                   } | {"apply_confirmed", "apply_binary", "apply_pending", "apply_unconfirmed"}


def report(args):
    if args.command in {"control-proof", "control-export"}:
        check_destination(args.output)
    plan, digest = load_plan(args)
    machine = win.machine()
    if plan["target"]["target_id"] != machine["target_id"]:
        raise Invalid("report must use the original machine")
    tx = plan["transaction"]
    contract = plan["contract"]
    item = contract["control"]
    root = ledger()
    with journal.writer(root / "transaction-lock"):
        state = journal.inspect(root, include_events=True)
        records = [r for r in state.events if r["evidence"].get("source") == "control-helper"
                   and r["evidence"]["record"] == tx]
        if not records or any(r["evidence"]["fields"]["plan_sha256"] != digest for r in records):
            raise Invalid("no matching local transaction history")
        rows = {r["evidence"]["action"]: r["evidence"] for r in records}
        if args.command == "control-export":
            entries = []
            for record in records:
                ev = record["evidence"]
                if ev["action"] in RECEIPT_ACTIONS:
                    entry = {"seq": record["seq"], "occurred": ev["occurred"], "action": ev["action"]}
                    if ev["action"].endswith("_observation"):
                        entry["matches"] = ev["fields"]["matches"]
                    entries.append(entry)
            document = {"type": RECEIPT, "stream": state.identity["stream"], "transaction": tx,
                        "plan_sha256": digest, "item": item, "entries": entries}
        elif args.command == "control-observe":
            phase = args.phase
            changed = rows.get(phase + "_configured")
            if not changed or (phase == "apply" and "rollback_intent" in rows):
                if phase == "apply" and "apply_unconfirmed" in rows and "rollback_intent" not in rows:
                    if item == win.TRUSTED_FOLDER:
                        raise Invalid("this apply is unconfirmed: Defender's exclusion list and Defender's own check did "
                                      "not confirm wardbook's write, so no observation or guest evidence is recorded "
                                      "from it; run control-apply with this plan again, which writes nothing and reads "
                                      "both again")
                    raise Invalid("this apply is unconfirmed: CiTool's listing could not confirm the mode of the policy "
                                  "wardbook deployed, so no observation or guest evidence is recorded from it; report "
                                  "the listing format so the code can be corrected")
                raise Invalid("the selected phase is unavailable for observation")
            expected = contract["after" if phase == "apply" else "before"]
            deviation = None
            effect = {}
            if phase == "rollback" and item in win.PREFERENCES:
                # Judged as the rollback was: the effective value against the recorded prior one, lenient read; a
                # stored-value difference is recorded as a deviation. The apply phase keeps the strict read.
                current = win.rollback_read(item)
                deviation = win.rollback_deviation(item, expected, current, contract["after"])
            elif item == win.TRUSTED_FOLDER:
                # Both readings, as apply and rollback judge them. An unreadable list is recorded as read and matches
                # neither state; a check that cannot answer, or that contradicts the list, does not match either.
                current, others = win.exclusion_survey(*trusted_subject(contract["before"], contract["after"]))
                effective = win.exclusion_effective(contract["after"]["folder"])
                effect = {"effective": effective, "others": win.others_shown(others), "confirmed": (
                    effective["excluded"] is True if phase == "apply" else effective["excluded"] is False)}
            else:
                try:
                    current = win.read(item)
                except win.NeedsAdministrator as exc:
                    raise from_elevated(exc, args.command) from exc
            boot, since, context = None, {}, {}
            if plan["item"]["activation"] == "reboot":
                # Recorded only after a full start of Windows that followed the entry; a read that fails is raised.
                seen = start_seen()
                boot, since = seen["boot"], {"start": seen["start"]}
                full_start_after(timestamp(changed["occurred"]), boot, seen["start"],
                                 "this " + phase + " takes effect with a restart, and ",
                                 "; restart Windows (Restart, not Shut down), then run control-observe again")
                context = observed_context(item, seen["start"]["started"])
            if deviation and win.stored_applied(item, current, contract["after"]):
                # Recorded either way; it counts as guest evidence only after a restart that followed the rollback.
                seen, unread = boot_context(start_seen)
                boot, start = (seen["boot"], seen["start"]) if seen else (None, None)
                since = {"rollback": {"occurred": timestamp(changed["occurred"]), "boot": changed["fields"].get("boot")},
                         "start": start}
                if unread:
                    since["boot_warning"] = (  # one read gives the start events and the boot time: unread says what failed
                        "this observation holds neither the System log's start events nor the boot time, which one read "
                        "gives (" + unread + "); the observation is recorded, but it cannot count as guest evidence "
                        "while the stored value still holds the applied value: run control-observe for the rollback "
                        "phase again")
            try:
                provider = win.observation(item)
            except win.NeedsAdministrator as exc:
                raise from_elevated(exc, args.command) from exc
            # A rollback observation also says whether the provider state is the one the plan recorded before the
            # apply. Only control-proof, in the guest, requires that; here nothing refuses on it, and nothing reads it.
            same = {"same_as_before": provider == plan["provider_before"]} if phase == "rollback" else {}
            now = utc_now()
            fields = {"plan_sha256": digest, "item": item,
                      "matches": (expected == current or deviation is not None) and effect.get("confirmed", True),
                      "readback": current, "provider": provider, "boot": boot,
                      **({"deviation": deviation} if deviation else {}), **since, **effect, **context, **same}
            action = phase + "_observation"
            journal.append(root, [{"key": sha(canonical([digest, action, now])), "action": action, "record": tx,
                                   "class": "controls", "source": "control-helper", "basis": "observed",
                                   "occurred": now, "config": plan["config_sha256"], "fields": fields}])
            known = contract["after"]["folder"] if item == win.TRUSTED_FOLDER else None
            return {"transaction": tx, **fields, **write_summary(root, known)}
        else:
            if (plan["environment"] != "guest" or machine != plan["target"] or not machine["virtual_model"]
                    or contract["helper_sha256"] != release_digest()):
                raise Invalid("proof requires the original guest, configuration build and helper")
            for phase in ("apply", "rollback"):
                observed = rows.get(phase + "_observation", {}).get("fields", {})
                if observed.get("matches") is not True:
                    raise Invalid("both phases require an exact configured readback")
            if rows["rollback_observation"]["fields"]["provider"] != plan["provider_before"]:
                raise Invalid("rollback provider observation differs from its original state")
            # The checks a production plan makes of a recorded deviation, here while the guest can still be restarted.
            observed = rows["rollback_observation"]["fields"]
            if "deviation" in observed and item in win.PREFERENCES:
                try:
                    made = win.evidence_deviation(item, contract["before"], contract["after"], observed["deviation"],
                                                  observed.get("readback"))
                except Invalid as exc:
                    raise Invalid("the guest rollback observation cannot count as evidence: " + str(exc)) from exc
                if win.stored_applied(item, made["found"], contract["after"]):
                    after_restart(observed)
            with args.workload_report.open("rb") as src:
                if not src.read(1):
                    raise Invalid("the workload report is empty")
                src.seek(0)
                workload = hashlib.file_digest(src, "sha256").hexdigest()
            document = {"type": "wardbook-control-evidence-v1", "outcome": "rollback-observed",
                        "contract": contract, "provider_before": plan["provider_before"],
                        "guest_transaction": tx, "guest_plan_sha256": digest, "ledger_tip": state.digest.hex(),
                        "observations": {p: rows[p + "_observation"]["fields"] for p in ("apply", "rollback")},
                        "workload_report_sha256": workload, "workloads_reviewed": False}
    data = canonical(document) + b"\n"
    if len(data) > 65536:
        raise Invalid("transaction report exceeds signed document size budget")
    exclusive(args.output, data)
    return {"output": str(args.output), "sha256": sha(data), "type": document["type"], "signed": False}


def ingest_receipt(args):
    check_signers(args.signers)
    raw = bounded(args.receipt)
    verified(raw, str(args.receipt) + ".sig", args.signers, RECEIPT)
    receipt = sha(raw)
    doc = parse(raw)
    if (not isinstance(doc, dict) or doc.get("type") != RECEIPT or not isinstance(doc.get("entries"), list)
            or not doc["entries"] or not isinstance(doc.get("item"), str) or doc["item"] not in win.all_controls()
            or not re.fullmatch("[0-9a-f]{64}", str(doc.get("plan_sha256")))):
        raise Invalid("malformed control receipt")
    for name in ("stream", "transaction"):
        value = doc.get(name)
        if not isinstance(value, str) or str(uuid.UUID(value)) != value:
            raise Invalid("invalid control receipt identifier")
    # Identity is the signed receipt's digest: a different receipt reusing (stream, sequence) is kept, never deduplicated.
    seen = {}
    for rec in journal.inspect(args.journal, include_events=True).events:
        ev = rec["evidence"]
        f = ev.get("fields")
        if ev.get("source") == "control-receipt" and ev.get("action") in RECEIPT_ACTIONS and isinstance(f, dict):
            seen.setdefault((f.get("source_stream"), f.get("source_sequence")), {})[f.get("receipt_sha256")] = ev.get("record")
    events = []
    previous = 0
    for row in doc["entries"]:
        if (not isinstance(row, dict) or not isinstance(row.get("action"), str) or row["action"] not in RECEIPT_ACTIONS
                or not re.fullmatch("[1-9][0-9]{0,19}", str(row.get("seq"))) or int(row["seq"]) <= previous):
            raise Invalid("invalid control receipt entry")
        previous = int(row["seq"])
        observation = {}
        if row["action"].endswith("_observation"):
            if type(row.get("matches")) is not bool:
                raise Invalid("observation receipt requires a boolean comparison")
            observation["matches"] = row["matches"]
        position = {"source_stream": doc["stream"], "source_sequence": str(previous)}
        events.append({"key": sha(canonical([RECEIPT, receipt, previous])), "action": row["action"],
                       "record": doc["transaction"], "class": "controls", "source": "control-receipt",
                       "basis": "signed ledger export", "occurred": timestamp(row.get("occurred")),
                       "fields": {"plan_sha256": doc["plan_sha256"], "item": doc["item"], **position,
                                  "receipt_sha256": receipt, **observation}})
        for other, record in sorted(seen.get((doc["stream"], str(previous)), {}).items(), key=lambda kv: str(kv[0])):
            if other == receipt:
                continue
            for marked, by, tx in ((receipt, other, doc["transaction"]), (other, receipt, record)):
                events.append({"key": sha(canonical([RECEIPT + "-conflict", marked, by, previous])),
                               "action": "receipt_conflict", "record": tx, "class": "controls",
                               "source": "control-receipt", "basis": "signed ledger export", "occurred": None,
                               "fields": {**position, "receipt_sha256": marked, "conflicting_receipt_sha256": by}})
    return journal.append(args.journal, events)


# The summary for the panel. The ledger is readable by administrators only and the service is none, so the commands
# that append to it leave what the panel shows of it (snapshot.ledger_history) in a folder beside it, which only
# administrators and SYSTEM can change and the service can read (snapshot.control_history). Under Program Files, where
# nobody else can make the folder first.
SUMMARY_FOLDER, SUMMARY_FILE = "WardbookControlSummary", "summary.json"
SUMMARY_TYPE = "wardbook-control-summary-v2"
SUMMARY_BYTES = 262144


def summary_folder(root):
    """The summary's folder beside the ledger, created when absent and checked on every write."""
    from .snapshot import SERVICE_SID
    path = root.parent / SUMMARY_FOLDER
    if not os.path.lexists(path):
        make_folder(path, SERVICE_SID)
    protected(path)
    return path


def attempt(call, *args):
    """{"value": what call answers} or {"failed": its error}: a reading that fails is recorded so, never invented."""
    try:
        return {"value": call(*args)}
    except Exception as exc:  # of any kind: it is what the reading gave
        return {"failed": (type(exc).__name__ + ": " + str(exc))[:300]}


def admin_readings(folder, earlier):
    """Each win.NEEDS_ADMIN control's read() and observation() as this administrator console gives them now, with the
    time, for the service, which may not read them (snapshot.Controls). folder: the trusted folder this command knows
    (the signed configuration at apply, the plan for a trusted-folder plan), else None: the trusted folder's reading
    in the earlier summary (earlier) is then kept with its own time."""
    from .snapshot import admin_reading
    readings = {}
    for control in sorted(win.NEEDS_ADMIN):
        if control == win.TRUSTED_FOLDER and not folder:
            kept = earlier.get(control) if isinstance(earlier, dict) else None
            if admin_reading(kept):
                readings[control] = kept
            continue
        subject = (folder,) if control == win.TRUSTED_FOLDER else ()
        at = utc_now()
        readings[control] = {"at": at, "read": attempt(win.read, control, *subject),
                             "observation": attempt(win.observation, control)}
    return readings


def write_summary(root, folder=None):
    """Replace the summary with one of the whole ledger and the readings only an administrator can make
    (admin_readings, folder as there). Called under the transaction lock, after the last append.

    Never raises: the ledger and the setting are what they are, and a missing summary must not change what a command
    reports about them. A failure is recorded in the ledger and returned as summary_warning for the output. The panel
    sees it without either: ledger_changed is the last-write time of the ledger folder, which every append changes and
    which the service can read, so a summary left behind no longer matches (also after a stop between the two)."""
    try:
        from .snapshot import ledger_history, write_atomic
        place = summary_folder(root)
        try:
            earlier = parse((place / SUMMARY_FILE).read_bytes()).get("readings")
        except (OSError, Invalid, AttributeError):
            earlier = None
        readings = admin_readings(folder, earlier)
        data = canonical({"type": SUMMARY_TYPE, "ledger_changed": str(root.stat().st_mtime_ns),
                          "history": ledger_history(journal.inspect(root, include_events=True).events),
                          "readings": readings})
        if len(data) > SUMMARY_BYTES:
            raise Invalid("the control summary exceeds its size budget")
        write_atomic(place, data, SUMMARY_FILE)
        return {}
    except Exception as exc:  # of any kind: an apply must not stop between its intent and its record over this
        reason, now = type(exc).__name__ + ": " + str(exc)[:300], utc_now()
    warning = ("the control summary for the panel could not be written (" + reason + "); the ledger is complete, and "
               "the panel shows the control rows as unknown until a later control command writes the summary")
    try:
        journal.append(root, [{"key": sha(canonical(["summary_write_error", now])), "record": "control-summary",
                               "action": "summary_write_error", "class": "controls", "source": "control-summary",
                               "basis": "observed", "occurred": now, "fields": {"reason": reason}}])
    except Exception as exc:
        warning += "; the ledger could not record this either (" + type(exc).__name__ + ": " + str(exc)[:300] + ")"
    return {"summary_warning": warning}


@contextmanager
def summarized(root, told, folder=None):
    """Write the summary when the block ends, however it ends; what write_summary returns goes into told."""
    try:
        yield
    finally:
        told.update(write_summary(root, folder))
