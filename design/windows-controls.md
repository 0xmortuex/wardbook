# Windows control transactions

Wardbook can plan and reverse one Windows 11 Pro control at a time. The resident collector never invokes the writer. Guest execution and verification are required before any production use. In the project's own test machine every control has been applied, read back and rolled back; that does not replace the run in yours. An owner signature on a guest result and separate approval of the exact production plan are required for the production workflow.

## Catalog and target

Run these read-only commands with the installed Python, `& "$env:ProgramFiles\Wardbook\venv\Scripts\python.exe"` in place of `python`. From a repository folder, leave out `-I` and use a normal, unelevated console. The catalog works on either platform. The target command requires native 64-bit Windows Python and returns the edition, build, update revision, management indicators and a pseudonymous machine identifier.

~~~powershell
python -I -B -m wardbook control-catalog
python -I -B -m wardbook control-target
~~~

| Controls | Coverage and activation |
|---|---|
| LLMNR, WinHTTP WPAD, AutoPlay, RDP, SMBv1 server | Each targets one machine setting. Review DNS, proxy, remote access and legacy share dependencies. The SMB item leaves client components and optional-feature servicing under Windows ownership. |
| UAC, VBS, memory integrity and LSA protection | Secure desktop, admin consent and EnableLUA are separate items. The catalog identifies reboot-dependent settings. Device Guard and Wininit provide additional observations. Firmware locks need an independent recovery procedure. |
| Windows PowerShell script-block logging and three audit subcategories | Logging can capture secrets in the native channel. The audit controls add process creation, termination or filtering-platform auditing while preserving existing success/failure bits. Measure Security-log volume in the guest. |
| 18 client ASR rules | Each audit, warn or block plan names one Defender rule GUID. Warn requires the rule to be in audit; block requires it to be in audit or warn. Each needs an apply of that weaker mode recorded by Wardbook in the control ledger and not rolled back. Two rules, `asr-lsass` and `asr-office-injection`, have no warn mode. Review supported applications, prerequisites and rule-specific behavior in the Microsoft reference. |
| Four Defender preferences | Cloud block level, network protection, potentially unwanted applications (PUA) and controlled folder access. Each changes one Set-MpPreference value, described in the next section. |
| **mp-trusted-folder** | One mode, exclude. Adds the one folder named by the signed `[defender] trusted_folder` to Defender's path exclusions with Add-MpPreference. Defender then scans nothing in that folder. The folder must exist and be changeable only by administrators; Wardbook never creates it. Rollback removes only that entry, and only if the ledger proves Wardbook added it. See "Trusted folder and defender-restore" below. |
| **appcontrol-audit** | One mode, audit. Deploys Wardbook's unsigned App Control audit policy with CiTool. It blocks nothing. Requires Windows 11 24H2. Planning stops on any policy Wardbook did not create, on a policy with Wardbook's ID that enforces, is signed, has another version, an unreadable mode or an unknown signed state, and on Smart App Control on or evaluating. A retry of an apply with a recorded intent accepts Wardbook's own policy, active or not. If the listing can't confirm the mode of the policy Wardbook just deployed, the apply records **apply_unconfirmed** and says so, but only if the deployed file matches the binary hash the plan recorded. Otherwise the policy is treated as foreign. Rollback removes the policy under Wardbook's ID if the listing reports it unsigned. With the signed state unknown, it removes it only on ledger proof (the deployed file matches a recorded apply_binary hash) and records that as **removal_basis**. It warns if the policy was not Wardbook's and is judged by the ID no longer being listed. It refuses a signed policy, and an unknown signed state without that proof. It's `cmd.exe` running `CiTool --remove-policy`, with no PowerShell and no restart. See `design/app-control-audit.md`. |

Microsoft documents SMB server and client policy separately. Defender rule behavior depends on the rule, platform and enabled protection features. [SMB protocol configuration](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3) · [Defender ASR reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)

## Defender preference controls

| Control | Modes (value) | What it changes |
|---|---|---|
| **mp-cloud-level** | high (2), high-plus (4) | CloudBlockLevel: how aggressively unknown files are blocked. Requires active cloud protection. |
| **mp-network-protection** | audit (2), block (1) | EnableNetworkProtection: records, or blocks, connections to low-reputation destinations. Requires cloud protection and behavior monitoring. |
| **mp-pua** | audit (2), block (1) | PUAProtection: records, or quarantines, potentially unwanted applications. |
| **mp-cfa** | audit (2), block-disk (3) | EnableControlledFolderAccess. Audit records untrusted changes to protected folders and disk sectors. **block-disk blocks only disk-sector writes and ends protected-folder write auditing**: untrusted folder changes are then neither blocked nor recorded. The catalog effect, the signed operation and the plan notice all say so. Full block (1) is not offered. |

Every control needs Defender in normal mode with real-time protection. The stronger mode needs more than the owner's signature. The current value must be the weaker mode, and the control ledger must record an apply of the weaker mode for this control by Wardbook that was not rolled back. The weaker mode is audit, or high for cloud level. A matching current value set some other way is not enough. For example, PUA is in audit by default on current Windows, so a first plan can't be block. Planning reads the ledger only for a plan that carries the report below; apply checks this order for every plan, and the plan's **notice** says so. If the weaker mode is already in place, applying its plan writes nothing and records **apply_confirmed** in the ledger. Only an apply or confirmation recorded after the last rollback of an apply of the weaker mode counts. Rolling back the audit apply therefore cancels earlier confirmations for that control. The same rule now applies to ASR block. A current value of block or block-disk is never weakened.

**The report and the waiting time.** A plan that sets one of these controls or an ASR rule to warn or block also carries a "would block" report from the journal: run `control-plan` with `--journal` in an elevated console, and give `--journal` again to `control-apply`. On a real PC at least 14 days must have passed since Wardbook's newest apply or confirmation of the weaker mode; confirming it again starts the count anew. `audit_days` under `[controls]` in the signed configuration changes the 14 days, from 7 to 90. LSA protection needs `--journal` and the report too; it has no weaker mode, so there `audit_days` is the period the report looks at, not a wait. Cloud level is the exception: no Defender event says what a higher level would block, so it has neither the report nor the waiting time.

**Confirm-only plans.** A plan is confirm-only when its signed prior state equals its desired state and its mode is the weaker mode of a stronger one. The plan notice says so. It changes nothing and creates no restore point, and the notice you sign says both. No guest apply or rollback can be proved for it. In production it is planned and applied without guest evidence. It still needs the owner's signature, the approval digest, elevation, the same machine and a ledger entry. Apply reads the setting again. If the current state differs from the desired state, apply refuses and writes nothing. A change then needs a normal plan, with guest evidence in production. The later block (or high-plus) plan always needs full guest evidence.

The plan records each prior state as `{"value": effective, "stored": ...}`. The effective value comes from Get-MpPreference. **stored** says whether a local preference value exists:

- **Network protection**: Microsoft documents the local value `HKLM\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection\EnableNetworkProtection`, and Wardbook reads it there. stored is true or false. A non-default effective value with no stored value is refused, because its owner is unknown.
- **The other three**: no documented read-only source tells a stored value from the effective one. stored is **"unknown"**, and the plan notice says so.

The exact rollback, as the signed **rollback_operation** states it:

- **stored false** (not configured): `Remove-MpPreference -EnableNetworkProtection`. A readback with no stored value and the documented default (0) counts as restored.
- **stored true or "unknown"**: `Set-MpPreference -<parameter> <recorded value>`. With "unknown", this writes an explicit value even if the setting was not configured before.

Rollback succeeds when the effective value equals the recorded prior effective value. Two cases are possible, and nobody has observed either on Windows yet. Remove-MpPreference might leave a stored value. Set-MpPreference might not write the local value. In either case the stored state differs from the record. Rollback still ends as **rollback_configured**, and the entry records a **deviation** with the expected and found states. The owner gets the same deviation as a warning. If the stored value still holds the applied value (for example effective 0, stored 2), the warning says so plainly: Defender may re-apply it later, so run `control-observe` for the rollback phase again after a restart.

A network protection rollback also records **boot** in its rollback_configured entry. That is the boot time Windows reports (`Win32_OperatingSystem.LastBootUpTime`, the time now less the time Windows has been running), read by the helper at that moment. Network protection is the only preference whose stored value Wardbook can read, so the other three record no boot time. The boot time here is context only, and reading it can't fail a rollback. If it can't be read, the rollback still completes and records rollback_configured, with **boot** set to null and a **boot_warning** in the entry and in the command's output. An apply never reads the boot time.

**Observing a rollback.** `control-observe --phase rollback` judges a preference the way the rollback did. It uses the lenient read: ownership and unknown values still refuse, but a stored value that differs from the effective one doesn't. The observation matches when the effective value equals the recorded prior effective value. Any stored-value difference is recorded as **deviation** in the rollback_observation entry and in the command's output. If the stored value still holds the applied value, the entry also records **boot** (the boot time the helper reads at the observation), **start** (what the System log holds of the last start, read at the same moment: **started**, the time of the newest operating-system start event; **typed**, the time of the newest boot type event; and **boot_type**) and **rollback** (the rollback entry's ledger time and boot time). If they can't be read then, the observation is still written, with **boot** and **start** set to null and a **boot_warning**. It is a true record of what was read, but it can't count as evidence in this case, so observe again. If Defender has re-applied the stored value, the observation records no match. The apply phase keeps the strict read, and every other control (registry, SMB, audit policy, ASR, App Control) still compares the exact state.

**Guest evidence with a deviation.** `control-proof` copies the observations, deviation included, into the candidate evidence. A production `control-plan` with that evidence accepts it only by showing the deviation. It adds one **notice** line per deviation ("guest evidence: ... recorded a stored-value deviation: ..."), so the deviation is in the plan you review and sign. `control-apply` recomputes that line from the same evidence and refuses a plan whose notice differs. Evidence whose deviation this helper wouldn't produce is refused, naming the observation. That covers a deviation on an apply observation or on a control other than a Defender preference, and one that doesn't equal what rollback_deviation states for the contract's prior state and the observed readback.

**Deviation fields are checked strictly.** Wherever evidence is checked, every field of a deviation must have the exact type and range the control allows:

- **value** and **stored_value** are integers the control can report (0, 1 or 2 for network protection). stored_value must differ from value.
- **stored** is true or false (false means not configured). For the three controls with no documented local store it is "unknown", and they can't carry a stored_value.
- **expected** equals the contract's prior state, **readback** equals **found**, and **statement** equals what the helper states for those values. JSON types must match too: true is not 1.

Anything else refuses the evidence and names the field: a string, a boolean, a list, a number outside the set, an extra field. The notice line is built from the validated values with a fixed wording, never from text in the evidence. `control-proof` makes the same check in the guest.

**A stored value that still holds the applied value needs a restart.** In that one case, the rollback observation counts as guest evidence only if it was taken after a restart that followed the rollback. Nobody's word is taken for the restart, and neither is the boot time's. See "What counts as a restart" below: the observation's **start** and **boot** must show a full start of Windows after the rollback entry's ledger time, which every ledger entry has. The rollback's own boot time is not part of the decision. It stays in the records as context, so a rollback entry without one (unreadable then, or made by an earlier helper) passes or fails by the same rule.

The observation is recorded either way, and it still matches. But without a full start after the rollback, `control-proof` refuses to build evidence from it, gives the reason and says what to do: restart the guest (Restart, not Shut down), run `control-observe --phase rollback` again, then `control-proof`. A production `control-plan` and `control-apply` make the same check on the signed evidence. An observation with no boot time or no **start** (unreadable then, or made by an earlier helper) is refused with the same instruction: observe again, after a restart that followed the rollback.

**What counts as a restart.** Two things ask whether Windows restarted after a ledger entry: the rollback observation above, and `control-observe` for a control that takes effect with a restart (SMB1 server off, EnableLUA, VBS, memory integrity, LSA protection), which records nothing until it has. The answer is "yes" only if all of this holds, each time compared with the entry's ledger time and with nothing else, so no tolerance is involved:

- The newest operating-system start event in the System log (Microsoft-Windows-Kernel-General, event 12) is later than the entry. This is the authority that a start happened. Measured in the guest: a pause didn't rewrite this event, and it moved the boot time by the length of the pause. Observed on one Windows 11 build (not the guest), for small corrections only: a clock change is recorded as another event (Kernel-General, event 1) and wrote neither this event nor the boot type event. Assumed, not observed: a sleep, or a large clock correction, writes neither.
- The newest boot type event (Microsoft-Windows-Kernel-Boot, event 27) is later than the entry and its boot type is 0, a full start. The boot type is the event's field named BootType, read by that name among the event's data fields; an event that doesn't name each of its values, or has no such field, is an error. Nothing about this event is observed in the guest yet. From memory, not observed: boot type 1 is the start after Shut down with Fast Startup and 2 a wake from hibernation, and in both the kernel and the services from before keep running, so nothing that waits for a restart is renewed. Any other value is refused as unknown to Wardbook.
- The boot time Windows reports (`LastBootUpTime`) is later than the entry. The boot time can only refuse. If the start events read later than the entry and the boot time doesn't, the clock was set back between that start and the entry, and the two can't be put in order.

Anything else is "not restarted", with the reason in the refusal: an event that the System log doesn't give (the log was cleared or has rolled over, and the next restart writes new events; or the account can't read the log, which Windows PowerShell reports in the same way as "no such event", observed unelevated on the Security log; the helper runs elevated), an event older than the entry, a boot type other than 0. A read that fails is never answered as "restarted", and is never hidden: `control-observe` for a control that takes effect with a restart raises the error and records nothing, and the rollback observation above is recorded with its **boot_warning** and is not evidence. Use Restart, not Shut down: with Fast Startup, Shut down and power on is not a full start.

Why not the boot time alone, as before: it is the time now less the time Windows has been running, so it moves when the clock is corrected while Windows stood still. Observed 2026-12-04 on build 26300 in a Hyper-V guest: after a clean restart the start event was 3 s before the boot time; after the guest was paused for about five minutes and resumed, with no restart and a process from before still running, the boot time read 309 s later. On 2026-12-03 it read 31,940 s later than the start event after a pause and a clock correction. The earlier rule took such a move for a restart.

Not covered: an entry written while the clock read earlier than the start of the Windows it ran in, with the clock corrected forward afterwards and no restart, passes all three conditions. Recording at every entry which start it ran in would close that; it is not done. Also not covered, in the other direction: a real restart is refused when the clock was behind at the start of Windows by more than the time from the entry to that start. That happens with a dead clock battery, and on a dual-boot PC east of UTC whose hardware clock is kept in UTC. The start events then read earlier than the entry while the boot time reads later, so the refusal names a pause or a sleep and adds that the clock may have been behind; restarting again doesn't help until the clock is right at the start. And the helper doesn't tie the two events to one start: each is the newest of its kind. That can't accept a start that wasn't full, because the newest boot type must be 0. But it refuses the sequence "entry, Restart, then a start after Shut down with Fast Startup or a wake from hibernation": a full start did follow the entry, and the newest boot type is no longer 0. Restart again.

Other deviations need no restart, as before: a stored value that is neither the prior nor the applied one, or a stored value where the prior state had none. The new fields are optional. Ledger entries without them still read, export and roll back.

Plans and evidence signed with an earlier helper are bound to that helper, as with every helper change, because the contract carries the helper's digest. This helper doesn't apply an earlier plan and doesn't accept earlier guest evidence for a production plan, so rehearse in the guest again. An earlier plan that was applied can still be rolled back, observed and exported.

A rollback reads the setting without the stored-versus-effective consistency refusals from its start, not only after its own write. It needs the plan's apply intent in the ledger, as before, and a plan that was never applied is still refused. Ownership and unknown-value refusals still apply. Apply keeps every strict check. So an apply can stop on its own strict read-back after Set-MpPreference changed the effective value but not the stored one. It then records **apply_readback_mismatch** with the expected state, the refusal and what the lenient read found. `control-rollback` with the same plan restores the recorded effective value, provided the effective value is still the applied one or already the recorded one; any other value is refused as a changed pre-state.

Ownership is checked on each read:

- **Group Policy**: a value under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` refuses the control.
- **Device management**: a value of the same name as the Policy CSP node under `...\Windows Defender\Policy Manager` refuses it. Only administrators can read that key, so apply and rollback check it, and planning doesn't.

Rollback has the same gates as for the other controls. It doesn't refuse because the machine has since become domain-joined, enrolled or locally managed. If the setting itself is now owned by Group Policy or device management, rollback stops and points to the signed rollback_operation for the manual steps.

The plan notice also states the tamper protection state. Nothing confirms that tamper protection guards these four, so Wardbook doesn't refuse because of it. If Windows ignores a write, the readback mismatch is journaled. That happens after the restore point and the intent entry, and apply stops.

Every control has since been applied and rolled back in the project's test machine (Windows 11, English). A point that ends in "Seen" was observed there; every other point is UNVERIFIED:

- That `Remove-MpPreference -EnableNetworkProtection` deletes the local value and leaves the effective value at 0.
- That Set-MpPreference writes that documented local value. Seen.
- Whether Defender re-applies a stored value that still holds the applied value after a rollback restored the effective value.
- The restart rule ("What counts as a restart" above). Measured in the guest: the start event (Kernel-General 12) after a clean restart, that a pause doesn't rewrite it, and that a pause moves `LastBootUpTime` by its length without a restart. Observed on one Windows 11 build (not the guest), for small corrections only: a clock change writes neither event. Assumed, not observed: a sleep, or a large clock correction, writes neither. Seen in the guest since: after Restart the boot type event (Kernel-Boot 27) is written within a thousandth of a second of the start event and reads 0. On a PC where it doesn't, every observation that needs a restart is refused (row 5.9). From memory, not observed: boot type 1 for the start after Shut down with Fast Startup and 2 for a wake from hibernation, and that Restart always makes a full start. Unknown: which events and which boot time a Fast Startup start gives (the guest's firmware supports no hibernation), and whether a sleep on a physical PC moves `LastBootUpTime` as the pause did.
- That the Wininit event 12 which shows LSASS started protected carries a time not earlier than the operating-system start event of the same start. The LSA observation counts it from that event (it counted from `LastBootUpTime` before, which moves), and refuses to answer when the System log gives no start event: planning, apply and `control-observe` stop on that, and a rollback is recorded with the provider state as not observed ("Export, recovery and limits"). Seen: after the restart that followed the apply there was one such event since the start event; after the rollback and a restart, none.
- What Get-MpPreference returns for a PUA value nobody set. Seen on one fresh installation: 2.
- That the Policy Manager value names equal the CSP node names (Microsoft documents this only for EnableNetworkProtection).
- That none of the four is tamper-protected. Seen for network protection, cloud block level and controlled folder access: rolled back with tamper protection on.

[Settings sources and precedence](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-settings) · [Network protection](https://learn.microsoft.com/en-us/defender-endpoint/enable-network-protection) · [Policy CSP - Defender](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender) · [Controlled folder access modes](https://learn.microsoft.com/en-us/defender-endpoint/controlled-folder-access-overview) · [PUA defaults](https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus) · [Remove-MpPreference](https://learn.microsoft.com/en-us/powershell/module/defender/remove-mppreference)

## Trusted folder and defender-restore

Microsoft Defender removes a file the moment it detects it. No setting makes it ask first, and no software can make it certain. Wardbook does not change that. It offers two smaller things:

- **One trusted folder** that Defender does not scan. Wardbook adds it as a control, with a tested rollback.
- **`defender-restore`**, a command that puts one quarantined file back, into that folder, when the owner says so.

### What they cannot do

- They do not make Defender ask before it removes a file. Detection and removal stay as they are everywhere else.
- **Anything in the trusted folder is unchecked.** Defender does not scan it, whoever or whatever puts it there. Keep the folder small. Put in it only what you have decided to trust.
- The exclusion is wider than "no scan". Microsoft documents that exclusions apply to real-time protection, scheduled scans, on-demand scans and potentially unwanted application (PUA) detection, and to some attack surface reduction (ASR) rules. So Wardbook's own `asr-` controls are weaker for files in this folder.
- A program started from the folder can still be stopped. Microsoft's words: excluded files "can still generate antivirus behavioral or heuristic detections". Nothing here promises that it will be stopped.
- `defender-restore` does not judge the file. It never runs it. It records its SHA-256 so that you can compare it with the publisher's.
- Wardbook adds and removes only its own entry. Another exclusion that also covers the folder or a part of it (another spelling, a parent folder, a wildcard, a folder inside it) is never changed. It is named.

### The folder: only administrators can change it

**The trusted folder must be writable only by administrators.** Otherwise a program running as you could put a file where Defender does not look, or swap the folder for a link to another place. The consequences for you:

- Putting a file into the folder asks for an administrator confirmation (the UAC prompt). That is intended.
- The folder cannot be inside a user profile. Everything under `C:\Users` is refused.
- Everyone can still read and start what is in it. A restored program runs without elevation.
- **Copy files into it. Do not move them.** A moved file keeps its old owner and access list. The folder is then refused until that file is removed.

**Wardbook never creates, changes or deletes the folder or anything in it.** Not at apply, not at rollback. It also prints no command that changes a folder that exists. Plan, apply and `defender-restore` check the folder and give one of three answers.

**1. The folder does not exist, and nothing that exists stands in its way.** Before the line is printed, the part of the path that exists is checked: the drive is a fixed disk, every folder above is a real directory under its own name, and only administrators can change those folders. If one of these fails, the answer is answer 2, with no line: a folder on a USB stick, or under a folder others can change, could never pass, so Wardbook does not tell you to create it. Otherwise the refusal prints one line, with your folder filled in. Run it once, in an elevated Windows PowerShell (Windows PowerShell, not PowerShell 7):

~~~powershell
if (Test-Path -LiteralPath 'C:\Trusted') { throw 'C:\Trusted exists now: do not use it' }; $s = New-Object Security.AccessControl.DirectorySecurity; $s.SetSecurityDescriptorSddlForm('O:BAG:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)'); [IO.Directory]::CreateDirectory('C:\Trusted', $s) | Out-Null
~~~

What the line does:

- It creates the folder together with its owner and access list, in one call: owner Administrators; full control for Administrators and SYSTEM; read and run for Users; nothing inherited from the drive. Microsoft documents this call (`Directory.CreateDirectory(String, DirectorySecurity)`, .NET Framework) as made "so there is no chance the directory can be accessed before security is applied".
- It changes nothing if something of that name exists. Microsoft documents: "If the directory already exists, this method does not create a new directory". The `Test-Path` at the start makes that case an error you see. If a program creates the folder in the moment between the two, the line ends without an error and without changing that folder. The next plan then refuses it, as in answer 2.
- It takes the name as it is. `-LiteralPath` and .NET do not read `[` or `]` as wildcards, so the configuration does not refuse those characters.

`New-Item` and `icacls` are not used. `New-Item` would create the folder with the access list it inherits from the drive, and on a drive with the usual Windows defaults that list lets signed-in users write to the new folder until a second command has run. Microsoft's documentation of `New-Item` also does not state that it fails for a folder that exists.

**2. Something of that name exists and is not acceptable, or the folder is missing in a place where it could never be acceptable.** Its owner is not an administrator, another account can change it, it is a link, it is not on an internal disk, or a folder above it can be changed by others. The refusal says which, names the folder, and prints no command. It says: do not use it. Delete it yourself if you know what is in it, then run the command again for the line of answer 1. Or name another folder in the signed configuration.

**Why a folder that already exists is never adopted:** the drive root lets any signed-in user create a folder, so a program without administrator rights can make the folder first, put a program or a junction into it and keep it open; commands that take such a folder over would make the planted file administrator-owned, and a recursive repair would follow the junction and change owners and access lists outside the folder.

**3. Something inside the folder is not acceptable.** The refusal names the first such file or folder, cleaned and cut to a fixed length.

- *Its owner is not an administrator, or another account can change it.* That happens when a file is moved in. **If you did not put it there yourself, delete it and do not copy it back:** you do not know what it is, and its old owner could have rewritten it. If it is yours, remove it from the folder. Then copy it in again from an administrator window: a copy made there gets an administrator as its owner and the folder's access list.
- *It is a link.* Remove the link yourself.

No command is printed for either. An earlier version printed `icacls ... /setowner /T` and `/reset /T` for this case. They are gone: they walk through junctions.

Why Wardbook refuses and does not create the folder itself:

- Every stage of a control compares states for equality: the plan, the pre-state, the read-back, the observation, the guest evidence. A folder that apply creates and rollback never deletes would need an exception in each of them.
- Creating it would be a second write, outside the restore point and outside the signed operation.

**What is checked**, at plan, at apply before the restore point, and by `defender-restore` before the listing and again immediately before Defender's tool runs:

1. The folder and every folder above it exist and are real directories. A junction or symbolic link anywhere in the path is refused.
2. The drive reports as a fixed disk (`GetDriveTypeW` returns 3). A removable, network, RAM or CD drive is refused. **This does not tell an internal disk from an external one:** an external USB hard disk commonly reports type 3 too, and is then accepted by this step. Checks 4 and 5 still apply to it. Use a folder on an internal disk: an external disk can be connected to another computer, where its access lists do not protect it.
3. The path is the folder's own name: `os.path.realpath` returns the same path, ignoring ASCII letter case. A substituted drive (`subst`), a junction alias or an 8.3 short name is refused.
4. Only Administrators, SYSTEM and TrustedInstaller own the folder or can change it. Every folder above it gets the same check. It is the check the control ledger and the signers file get.
5. Everything inside the folder gets the check too, up to 10,000 entries. A reparse point inside is refused. A folder with more entries is refused, and the message says that: the check stopped before it had seen them all.

Rollback does not run these checks. It must work when the folder is gone.

If the check itself can't run, the message says "could not run". That says nothing about the folder.

### The signed folder

The folder is named in the signed configuration, never on a command line:

~~~toml
[defender]
trusted_folder = 'C:\Trusted'
~~~

`C:\Trusted` shows the form. The name is yours to choose, and the name alone makes nothing safe: an administrator must create the folder before it is used, with the line of the section above. A folder that already exists is not adopted.

To apply the control, also select `mp-trusted-folder = "exclude"` under `[controls.items]`, as "Prepare a guest plan" shows for another item. A configuration that selects the control without `[defender] trusted_folder` is refused. `defender-restore` needs only the `[defender]` table.

The path must be one absolute local path in one spelling. Each refusal states its reason. Refused by the path text alone are:

- a drive root;
- the Windows folder, Program Files, Program Files (x86), ProgramData, and anything under them;
- **the Users folder and everything under it**, and Documents and Settings (its old name) with everything under it, on any drive;
- any path with a `$Recycle.Bin`, `System Volume Information` or `Windows.old` component;
- any path with a Downloads, Desktop or Documents component;
- any path with a component that begins with Temp or Tmp. That also refuses a harmless name such as Templates;
- UNC and device paths, relative paths, forward slashes, wildcards, environment variables;
- a trailing dot, space or backslash, an empty component, `.` and `..`, an alternate data stream, an 8.3 short name, a reserved device name, a quotation mark or backtick, control and invisible characters.

The text check can't know what the path really is. The checks in the section above look at the real folder.

### The control mp-trusted-folder

It runs through the same pipeline as every control: plan, owner signature, approval by SHA-256, restore point, intent in the ledger, write, read-back. In production it needs signed guest evidence, with the same folder path in the guest. Restricted PowerShell refuses it, as for every control.

The exact commands:

| Step | Command |
|---|---|
| Read the list | `(Get-MpPreference).ExclusionPath`, and the value names under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths` |
| Ask Defender | `MpCmdRun.exe -CheckExclusion -Path <folder>` |
| Apply | `Add-MpPreference -ExclusionPath <folder>` |
| Rollback | `Remove-MpPreference -ExclusionPath <folder>` |

`Set-MpPreference -ExclusionPath` is never used. It replaces the whole list, and the list is shared with you and with other software.

**Plan from an elevated console, started with `-I`.** Defender shows its exclusion list only to administrators. An unelevated `control-plan` for this control stops and says so. An elevated plan runs Wardbook with administrator rights, so it gets the code check that apply gets.

**Two readings decide the result.**

- *The list.* Is exactly this folder an entry? Paths are compared as Windows compares them: letter case is ignored for ASCII letters, and a trailing backslash is ignored. Nothing else counts as equal. Letters outside ASCII are compared exactly. This strict comparison alone decides "is this Wardbook's entry, may it be removed". It errs towards a stated mismatch, never towards removing someone else's entry.
- *Defender's own check.* `MpCmdRun.exe -CheckExclusion -Path <folder>`. Microsoft documents exit code 0 for excluded and 1 for not excluded, and the words the tool prints. It also answers "excluded" when another entry covers the folder. An answer needs the exit code **and** the words:
  - exit code 0 with "is excluded", or with no output at all: excluded;
  - exit code 1 with "is not excluded": not excluded;
  - everything else is "no answer": exit code 1 with other words or with no output (a tool that failed also exits with 1), exit code 0 with other words, the opposite words, any other exit code, a timeout (60 seconds), a missing tool.

  The output is both streams of the tool, standard output and standard error; the words count on either. **"No output at all" means zero bytes on both.** Text on the error stream alone, spaces or line ends alone, or a bare byte order mark are output without the documented words, so they are "no answer". That is a decision: only the documented words, or a tool that says nothing whatever, are an answer.

  Each stream is read as UTF-16 when it starts with a byte order mark or holds NUL bytes, otherwise as UTF-8.

The list alone can't show that the folder is **not** excluded. So Wardbook also looks through the other entries and names those that touch the folder:

- the same folder in another spelling (a forward slash, a `\\?\` prefix, surrounding spaces);
- a parent folder;
- an entry Wardbook does not interpret: a wildcard anywhere in it, also at its start (`*\Trusted`) or inside the folder (`C:\Trusted\*`), an environment variable, an 8.3 name, a network or device path. It is left out only if it names another drive letter;
- an entry inside the folder (`C:\Trusted\sub`). It does not cover the folder, but it leaves a part of it unscanned after a rollback.

These entries are never changed. An entry that is no path and no pattern (a bare name, or text such as "N/A") makes the whole list "unknown", because it may be the placeholder of a hidden list.

Every decision uses the full list of these entries. Only what is recorded or printed is cut: at most 16, other spellings and parent folders first.

**The folder was already excluded.** The plan is then confirm-only. Its notice says so. Apply checks the folder, writes nothing, creates no restore point and records **apply_confirmed**. That record carries `added_by_wardbook` and `added_by`: the Wardbook transaction that added the entry and has not removed it again, if the ledger holds one. A transaction whose rollback removed the entry (rollback_written) no longer counts, also when that rollback ended unconfirmed: an entry listed after that was added by someone else. Rollback with a confirm-only plan changes nothing and leaves the entry in place.

**Wardbook adds it.** The order:

1. The folder checks. A refusal here comes before the restore point.
2. Restore point, then **apply_intent**.
3. `Add-MpPreference`. When it returns without error, apply records **apply_written**. That entry is the proof that Wardbook added the entry. If the ledger file is briefly in use, the record is tried again.
4. Both readings. The entry is listed and Defender's check says "excluded": **apply_configured**, with the other entries and the check's answer.

**apply_unconfirmed.** Apply ends here, and never in apply_configured, when after the write:

- the list can't be read back (hidden, unreadable, or the read fails); or
- the list holds the entry but Defender's check says "not excluded" or gives no answer.

Both readings are recorded. Running the same apply again writes nothing and reads both again. No observation or guest evidence can be recorded from an unconfirmed apply.

**The ledger can't record apply_written.** The message then says plainly that the exclusion **was added**, and gives the manual removal steps. Without that record, rollback refuses to remove the entry and apply refuses to continue. Remove the entry by hand, then create a new plan.

**Defender stores the entry in another spelling.** Apply stops on the read-back mismatch and names the other spelling. Rollback refuses to remove it, says that the folder is still excluded, and points to the manual steps.

**Rollback.** It removes only this one entry, and only on ledger proof. The cases:

- The entry is listed and this transaction holds apply_written: rollback asks Defender's check first, then `Remove-MpPreference` runs. When it returns, rollback records **rollback_written**, with the answer from before the removal. Then both readings.
- The entry is no longer listed: nothing is removed. The rollback is recorded with a warning, if Defender's check says "not excluded".
- The entry is listed but apply_written is missing: rollback refuses and removes nothing. Either the apply stopped before its write returned, or someone else added the entry.
- **A later Wardbook transaction added the entry again and has not removed it:** rollback refuses and removes nothing. The entry now listed belongs to that transaction. Roll it back with its own plan. The older rollback then completes without removing anything.
- The list can't be read: rollback refuses.
- Entries others added between apply and rollback are never touched.

A rollback is recorded as **rollback_configured** only when the entry is not listed and Defender itself says that the folder is no longer excluded:

- *Wardbook removed the entry.* Defender's check must have said "excluded" before the removal and "not excluded" after it. One answer "not excluded" is not enough here: exit code 1 is also what a tool gives that failed, and a tool that did not see the entry can't show that it is gone.
- *The entry was already gone and nothing was removed.* There is no change to see. The one answer "not excluded", with its words, is taken.
- *Wardbook removed the entry in an earlier run, and the check gave no answer before the removal.* The run that removed the entry stays unconfirmed. A later run of the same rollback takes the one answer "not excluded", with its words, as in the case above. The record carries a warning: the answer before the removal was unknown, so the rollback rests on the later answer alone.

Everything else ends in **rollback_unconfirmed**, with both answers and the other entries on record:

- The check still says "excluded". The message says that the folder **is** still excluded, and names the other entries that cover it (a parent folder, another spelling, a pattern). Wardbook does not remove them. Remove such an entry yourself and run the rollback again: it removes nothing more and then records the rollback.
- The check gives no answer after the removal. Run the rollback again when the tool answers.
- The check gave no answer before the removal, and this is the run that removed the entry. Run the rollback again.
- The check said "not excluded" before the removal, while the entry was still listed. That answer is on record and can't be asked again, so this plan stays unconfirmed. The entry is gone from the list. Check by hand, as the message says.

**The one way out of rollback_unconfirmed** is to run `control-rollback` with the same plan again. It removes nothing: the entry is already gone. It asks both readings again and records rollback_configured when the entry is not listed and the check says "not excluded", in every case but the last one above. In that last case no later run records the rollback, because the tool has shown that it does not see the entry. The plan stays at rollback_unconfirmed in the ledger. That has no further effect: the entry is removed, the plan no longer counts as the owner of an entry (`added_by_wardbook`), and it does not block the rollback of another plan. What is left for you is the check by hand the message gives.

An entry inside the folder (`C:\Trusted\sub`) does not stop the rollback. The result names it in a warning: a part of the folder is still excluded.

rollback_written is recorded before the read-back. A read-back that fails can't make the next run say "someone else removed it". If the ledger file is briefly in use, the record is tried again.

**The ledger can't record rollback_written.** The message then says plainly that the entry **was removed** and that nothing has to be undone. Run the rollback again when the ledger can be written: it finds the entry gone, removes nothing and records the rollback.

A refused rollback points to the signed plan's **rollback_operation**. Its `manual` list gives the steps: an elevated PowerShell, `(Get-MpPreference).ExclusionPath`, `Remove-MpPreference -ExclusionPath '<folder>'`, then the list again.

**What the ledger can't tell.** If someone removes the entry and adds it again by hand, the ledger looks the same as before. Rollback then removes the entry. The plan notice says so.

**An observation** (`control-observe`) for this control uses both readings too. After an apply it matches only when the entry is listed and Defender's check says "excluded". After a rollback it matches only when the entry is not listed and the check says "not excluded".

**Policy and tamper protection.** Each read refuses when:

- Group Policy stops merging local entries (`DisableLocalAdminMerge`), or lists this folder itself under `Exclusions\Paths`;
- `TPExclusions` under `HKLM\SOFTWARE\Microsoft\Windows Defender\Features` is not 0. Microsoft documents that value as 1 when exclusions are tamper protected, which needs a device managed by Intune or Configuration Manager. On an unmanaged PC, tamper protection does not protect exclusions;
- device management (Policy Manager) owns, hides or stops merging the list. Apply and rollback check this.

A list hidden by `HideExclusionsFromLocalAdmins` or `HideExclusionsFromLocalUsers` is "unknown". The plan notice states the tamper protection state. If Windows ignores the write, apply stops on the read-back mismatch, after the restore point and the intent are recorded.

**The alert is expected.** Wardbook's alert rule `defender-exclusion` raises an alert when Defender reports the new exclusion. Nothing suppresses it. Acknowledge or close it yourself.

### The command defender-restore

Run it in Terminal (Admin). The folder comes from the signed configuration. The file is chosen by a short ID from the command's own listing, never by a typed or pasted file name.

~~~powershell
# 1. List what Defender has quarantined, with an ID for each file. Changes nothing.
python -I -B -m wardbook defender-restore $Journal --config wardbook.toml --config-signers allowed_signers

# 2. Show what one restore would do: threat name, original path, destination, the exact command. Changes nothing.
python -I -B -m wardbook defender-restore $Journal --config wardbook.toml --config-signers allowed_signers --item <ID>

# 3. Restore that one file.
python -I -B -m wardbook defender-restore $Journal --config wardbook.toml --config-signers allowed_signers --item <ID> --yes
~~~

The three forms, as the panel names them:

~~~text
python -I -B -m wardbook defender-restore <journal> --config <file> --config-signers <file>
python -I -B -m wardbook defender-restore <journal> --config <file> --config-signers <file> --item <ID>
python -I -B -m wardbook defender-restore <journal> --config <file> --config-signers <file> --item <ID> --yes
~~~

**Why an ID.** A quarantined file's name was chosen by whoever made the file. NTFS allows `$( )`, `'` and a backtick in names. Pasted inside double quotes into an administrator PowerShell, such a name runs code. So the command takes no file name at all. There is no `--file` option.

**The ID** is 16 hexadecimal characters: the first 64 bits of the SHA-256 over the original path, the threat name and the quarantine time, each exactly as Defender lists it. The same entry has the same ID in every listing. `--item` accepts exactly 16 hexadecimal characters and nothing else. Whoever makes a file chooses its name, and so a part of what the ID is computed from. With 64 bits, making a second entry whose ID equals a chosen one is out of practical reach. Two entries that do share an ID are both refused in any case.

**Pages.** The listing shows 200 files a page, in the order Defender lists them. The result states `listed` (all quarantined files), `page` and `pages`. `--page <number>` shows another page, so every entry's ID can be seen and selected, however many there are. `--item` looks through the whole listing, not one page. `--page` together with `--item` is refused, and so is a page that does not exist. The bound is the size of the listing itself: more than 4 MiB of tool output is refused.

**The ID binds the dry run to the restore.** `--item <ID> --yes` restores only if an entry with exactly that ID is listed at that moment. If the path, the threat name or the quarantine time changed since you looked, the ID is no longer listed, and the command refuses.

**Two listed entries with the same ID:** both are refused, and both are listed.

**Two entries with the same original path** have different IDs, but neither is restorable. Defender's tool selects by path only (`-FilePath`), so Wardbook can't tell it which one to restore. The listing says so next to each of them (`restorable: false`, with the reason). Restore the one you want in Windows Security, Protection history. Paths are compared more widely here than Windows compares them (after Unicode case folding, across all kinds of quarantine items), because the tool's own matching is not documented.

Each listed file carries: `id`, `threat`, `original_path`, `quarantined`, `restorable`, and `not_restorable` with the reason when it is not. A path with characters outside printable ASCII carries `non_ascii: true` and `escaped`, the path with each such character shown as `<U+XXXX>`. Such characters can look like others.

It is protected like an elevated control command. In order, it refuses unless:

1. the console is elevated;
2. Python was started in isolated mode (`-I`), and it is the program it says it is, or the `python.exe` of a virtual environment (see "Isolated Python"). Without `-I`, Python also loads code from the current folder and from `PYTHONPATH`, with administrator rights;
3. Windows PowerShell runs in Full Language Mode;
4. the folders the running Python says it runs from are protected from non-administrators (see "Isolated Python");
5. the Wardbook code is protected from non-administrators (the check apply runs);
6. the `--config-signers` file and its folder are protected from non-administrators, and every entry in it is restricted to the control namespaces, as "Prepare a guest plan" describes. It is the same file the control commands take;
7. the configuration signature verifies, with the Windows OpenSSH client.

Then, for the listing, the dry run and the restore alike:

1. A trusted folder is configured, `--item` is well formed, and the journal can be read.
2. The folder checks of "The folder: only administrators can change it".
3. Defender's exclusion list holds the folder, and `MpCmdRun -CheckExclusion` says "excluded". An unreadable list or no answer refuses.
4. Defender's listing: `MpCmdRun.exe -Restore -ListAll`, a time limit of 120 seconds.

With `--item <ID> --yes` it then does this, in order:

1. The entry with that ID is listed once, is restorable, and no file of that name is in the trusted folder. It never overwrites.
2. It writes **quarantine_restore_intent** to the journal. If the journal can't take it, nothing runs.
3. It runs the folder checks again. If the folder changed since step 2 of the list above, Defender's tool is not run.
4. It reads the listing a second time, immediately before the tool, and compares. The folder checks take time, and Defender's tool selects by path only: a second detection of the same path in that time could be restored in place of the entry you chose. The tool is not run, and **quarantine_restore_failed** is recorded, if the ID is no longer listed, is listed twice, or its path now has another entry, or if the listing fails.
5. It runs Defender's own tool once: `MpCmdRun.exe -Restore -FilePath "<original path as listed>" -Path "<trusted folder>"`. No shell, no retry, a time limit of 300 seconds. Your `--item` argument is in no command line.
6. It checks that the file is at the destination and is a regular file. It computes its SHA-256.
7. It reads the listing a third time. Microsoft documents that the entry stays in quarantine, so the same ID should be listed once. If the entry is gone or changed, the result carries a warning. So does a listing that fails now. **If another quarantined item with the same original path is now listed, of any kind**, the result and the journal say plainly that the restored file **may be that other item**, and name it in `may_be_another_entry` (at most 16): a file by its ID, an item of another kind by its kind and the ID computed the same way, such as `regkey 0123456789abcdef`. Compare the SHA-256 with what you expect before you use the file.
8. It writes **quarantine_restored**: the ID, original path, destination, threat name as listed, quarantine time as listed, SHA-256, size, the account that ran it, `may_be_another_entry`, the warnings, the time.

What is left open: the moment between the second listing and the tool's own look at the quarantine. Wardbook can't close it, because the tool takes a path and nothing else. Step 7 is how a detection in that moment is seen afterwards.

**Every path after the intent ends in an outcome record.** A stated failure writes **quarantine_restore_failed** with the reason. An error nobody expected writes it too, then is raised as it is.

The records have class `malware` and source `defender-restore`. `wardbook query $Journal malware` shows them next to Defender's detections.

It also refuses when:

- `--yes` is given without `--item`;
- Defender's listing fails, times out, is too large or has a line the command can't read;
- no entry with that ID is listed;
- the entry's path can't be shown exactly (too long, or characters that can't be printed), or is not a plain file path on a drive letter.

It never runs the restored file. It never changes the exclusion list or the folder's access rights. It never names another quarantine entry and never deletes anything. If other new files appear in the folder during the restore, it reports them and leaves them.

Microsoft documents that a file restored with `-Path` also stays in quarantine. So the same file can be listed and restored again later.

MpCmdRun.exe is started by absolute path. The path comes from the Windows known-folder API, never from PATH: the highest version under `%ProgramData%\Microsoft\Windows Defender\Platform`, otherwise `%ProgramFiles%\Windows Defender`. Those are the two places Microsoft documents.

Every string from Defender's listing or from the tool is treated as hostile. It is cut to a fixed length, and every character that is not printable is replaced, before it is printed or journaled.

**The listing is read from the tool's standard output.** Its format and encoding are not documented. Microsoft does document `MpCmdRun.exe -Restore -ListAll -Output <filename>`: it "writes all quarantined item names to the specified file with UTF-8 encoding". Wardbook does not use it. It would be a file written by an elevated tool to a path Wardbook has to choose and protect, and its format is not documented either. If the test machine shows that the console output loses characters, `-Output` is the alternative to build.

**A line feed in a file name.** Wardbook assumes Defender never prints a listed name with a line feed in it. A name with one could forge listing lines. What happens then: a name that only breaks its own line makes a line the command can't read, and it refuses. A name that forges a line for a path that is really listed makes two entries with that path, and neither is restorable. A forged line for a path that is not quarantined would be listed as an entry of its own. Choosing it would ask Defender's tool for a file it does not hold.

### Isolated Python

An elevated `control-plan`, `control-apply`, `control-rollback`, `control-observe`, `control-proof`, `control-export` and `defender-restore` refuse to run unless Python was started with `-I`. Every command line in this document uses it. Without `-I`, Python also loads code from the current folder and from `PYTHONPATH`. An unelevated run is not refused for it.

`-I` is not all of it. One thing is yours to do in an elevated console:

- **Start the installed interpreter by its full path, from a location only administrators can change.** That is the `python.exe` of the installed virtual environment (`design/install.md`: `%ProgramFiles%\Wardbook\venv\Scripts\python.exe`), or an all-users installation under Program Files: `& 'C:\Program Files\Python313\python.exe' -I -B -m wardbook ...`. A bare `python` is looked up on `PATH`, and a per-user installation or a virtual environment inside your profile can be rewritten by any program running as you.

**Why the full path matters: `__PYVENV_LAUNCHER__`.** `-I` does not make Python ignore this environment variable. Tested on Python 3.14, unelevated, in a scratch folder:

- A base `python.exe` started with the variable set takes the folder the variable names as a virtual environment and runs code from that folder's `site-packages` (a `.pth` file) at startup, before any line of Wardbook.
- The `python.exe` of a virtual environment sets the variable itself when it starts, so a value set before is overwritten and the planted folder is not used.
- Python removes the variable from its environment at startup. A program can't find it there. An earlier version of this document described a check for the variable; that check could never fire and is gone.

**What Wardbook checks, in the same elevated commands.** Two checks, both made from what the running Python says about itself:

1. *It is the program it says it is.* `sys.executable` and `sys._base_executable` name the same file. If they differ, the run is refused, unless it is a virtual environment: Python's own folder (`sys.prefix`) is not the installation's folder, holds `pyvenv.cfg`, and `sys.executable` is in its `Scripts` folder. That is the layout the installer creates, and it is not refused. A base `python.exe` that the variable pointed at a folder without `pyvenv.cfg` is refused here.
2. *It runs from folders only administrators can change.* The folder of `sys.executable`, `sys.prefix`, the folder of `sys._base_executable` and `sys.base_prefix` get the check the signers file gets: the folder and every folder above it. A base `python.exe` that the variable pointed at a planted virtual environment in a folder you can write to is refused here.

**What these checks do not guarantee.** They run inside the Python they check. Code that Python loaded before Wardbook (from a planted folder, a `.pth` file, a replaced standard library) has already run with administrator rights when they start, and it could change what they read. So they catch a wrong or careless start; they do not stop a program that already controls the interpreter. They also do not check the files inside those folders, such as the standard library or `python.exe` itself. The protection is the point above: the installed `python.exe`, by its full path, from an installation only administrators can change.

**The code check covers the package folder.** `check_code`, which every elevated command runs, checks that only administrators can change the `wardbook` package folder, its `.py` files, its `__pycache__` and the folders above it.

### UNVERIFIED

The exclusion and one restore have since worked in the project's test machine (Windows 11, English). A point that ends in "Seen" was observed there; every other point is UNVERIFIED.

**Test this first in the display language the target PC uses** (seen in English only: both sentences, exit codes 0 and 1): run `MpCmdRun.exe -CheckExclusion -Path` for an excluded folder and for a folder that is not excluded, and note the exit code and the exact text on both streams. Wardbook needs the English words "is excluded" and "is not excluded". A Defender tool that prints them in another language makes every answer "no answer". Then every apply ends in apply_unconfirmed, every rollback in rollback_unconfirmed, and `defender-restore` refuses every time, so the whole feature is unusable on that PC. Nothing wrong is recorded in that case; it just never completes. Microsoft's documentation gives the English words and does not say whether they are translated.

The control:

- The JSON the read script prints, for no entry, one entry and several. Seen.
- What Get-MpPreference returns when the list is hidden (assumed: an entry that is no path, such as one that starts with "N/A"), and what a non-administrator gets. Seen: "N/A: Administrators are not allowed to view exclusions", and for a non-administrator "N/A: Must be an administrator to view exclusions".
- That Add-MpPreference stores the entry spelled as given, and that Remove-MpPreference with the same spelling removes it. Seen.
- That Defender compares exclusion paths ignoring letter case and a trailing backslash. Seen.
- The Group Policy value names `DisableLocalAdminMerge`, `HideExclusionsFromLocalAdmins`, `HideExclusionsFromLocalUsers`, and the Policy Manager value names. Seen: the three Group Policy names. Not the Policy Manager names.
- That `TPExclusions` is absent or 0 on an unmanaged PC with tamper protection on, and that the exclusion then takes effect without a restart. Seen.
- That the `defender-exclusion` alert fires after the apply. Seen: the apply was counted into an alert that was already open; a first raise was not shown.
- That `MpCmdRun -CheckExclusion -Path` exits 0 for excluded and 1 for not excluded, answers within 60 seconds, changes nothing, and gives the new answer at once after Add-MpPreference and Remove-MpPreference. If it behaves differently, every apply and rollback ends unconfirmed. That is the safe direction. Seen, with one difference: with tamper protection on, the tool once still said "not excluded" right after Add-MpPreference and "excluded" when asked again about 4 minutes later; an apply then ends unconfirmed.
- That the tool prints the English words "is excluded" and "is not excluded" on every Windows display language (the first test, above). The words are required. On a Windows where the tool prints other words, every answer is "no answer": an apply ends in apply_unconfirmed and a rollback in rollback_unconfirmed, never in a wrong record.
- The encoding of that output, and which stream it is written to. UTF-8 and UTF-16 (with a byte order mark, or recognised by NUL bytes) are read, from standard output and standard error. Seen: one of the forms read here.
- That exit code 0 with no output at all (zero bytes on both streams) means "excluded". It is taken so; exit code 1 with no output is not taken as "not excluded". A tool that prints only a line end or a byte order mark with exit code 0 gives "no answer".
- That the tool, asked before `Remove-MpPreference` while the entry is listed, says "excluded". If it gives no answer then, the rollback needs a second run; if it says "not excluded" then, the rollback stays unconfirmed. Seen.
- That, with a parent-folder exclusion in place, the tool says "excluded" for the folder. A rollback then stays unconfirmed until that entry is gone. Seen: the tool's answer; no rollback was run in that state.
- That the Platform folder names order as version numbers.

The folder:

- That `GetDriveTypeW` returns 3 for an internal disk and another value for USB sticks, network, RAM and CD drives. An external USB hard disk commonly reports 3 as well and is not told apart; the access checks still apply to it. Seen: 3 for the internal disk, 4 for a network drive. A substituted drive also gives 3; the next check refuses it.
- That `os.path.realpath` returns the path unchanged for a real folder, and another path for a junction, a substituted drive and an 8.3 name. Seen.
- That the creation line runs in an elevated Windows PowerShell 5.1 and produces a folder the checks accept: that an elevated administrator may name the Administrators group as owner at creation, and that the access list is applied in the same call. Seen: the folder gets that owner and the three entries, protected, and the check accepts it.
- That the creation line fails with a clear error in PowerShell 7, where the .NET overload does not exist.
- That, when a folder above the trusted folder is missing too, the line creates each of them with the same owner and access list. Seen.
- That the drive root of an internal disk with the usual Windows defaults passes the check of the folders above (owner TrustedInstaller or SYSTEM; signed-in users may create folders in it but not delete, rename or take it over). If it does not pass, no creation line is ever printed for a folder directly on the drive. Seen.
- That `New-Item -Path` reads `[` and `]` in a name as wildcard characters. The printed line does not use it, so the configuration accepts these characters.
- That a file copied into the folder from an elevated window gets the Administrators group as its owner and the folder's access list, and passes the check. With User Account Control switched off, or under the built-in Administrator account, the owner may be the account itself; the check would then refuse the file, and no command is printed for that. Seen for an elevated window; not with User Account Control off.
- That the walk through the folder's content finishes in acceptable time for a folder of ordinary size. Seen: 300 files in 2 seconds, 10,000 files in 17 seconds; the limit is 180 seconds.
- That Defender's service can restore a file into a folder only administrators and SYSTEM can change. Seen.

The command:

- The text `MpCmdRun -Restore -ListAll` prints (assumed: `ThreatName = <name>`, then indented `file:<path> quarantined at <time>` lines), its language on a non-English Windows, and its encoding. Seen in English. The tool doesn't print other letters as UTF-8 (some are replaced, one was printed in the Windows code page), so any path with a letter outside plain English (ASCII) is listed as not restorable.
- That a listed name never contains a line feed.
- That the listing changes nothing and exits 0, also with an empty quarantine. Seen with entries; not with an empty quarantine.
- That the same entry is listed with the same path, threat name and time every time, and in the same order. The ID and the pages depend on it. If the order changes between two listings, an entry can move to another page; `--item` is not affected. Seen.
- That the tool restores the entry the second listing showed. A detection of the same path between that listing and the tool's own look is not prevented, only reported afterwards (`may_be_another_entry`, for an item of any kind with that path).
- That `-FilePath` takes the path as listed and restores only that file. Seen.
- How the tool matches the path, and what it does when several entries have the same path. Wardbook refuses that case, with a wider comparison than Windows uses.
- That the file lands directly in the `-Path` folder under its original name. Seen.
- That exit code 0 means the file was restored, and that restoring works with tamper protection on. Seen with it off. With it on, seen with Defender's own tool, not through `defender-restore`.
- That the entry is still listed after the restore, as Microsoft documents. Seen.
- That Defender does not detect the restored file again inside the excluded folder. Seen for 2 minutes.

Isolated Python:

- Tested on Python 3.14 only, unelevated, in a scratch folder: with `-I`, a set `__PYVENV_LAUNCHER__` makes a base `python.exe` process a `.pth` file from the folder it names; the `python.exe` of a virtual environment overwrites a value set before; and no Python has the variable in its environment once it runs. Other Python versions are not tested.
- That the installed virtual environment reports itself as the check expects, on the Python version the installer is given: `sys.executable` is `...\venv\Scripts\python.exe`, `sys._base_executable` is the base `python.exe`, `sys.prefix` is the `venv` folder, and `pyvenv.cfg` is in it. If one of these differs, every elevated command refuses to run from the installed environment. Seen.
- That the four folders pass the access check on a real installation: `...\Wardbook\venv\Scripts`, `...\Wardbook\venv`, and the base installation's folder under Program Files, each with every folder above it. Seen on one test machine, with elevated commands; other installations are not tested.
- That no other environment variable or file changes what an isolated Python loads before Wardbook's own checks run. Seen for `PYTHONPATH`, `PYTHONHOME` and `PYTHONUSERBASE`: no effect.

[Configure custom exclusions](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-exclusions-configure) · [Exclusions overview](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-exclusions-overview) · [Add-MpPreference](https://learn.microsoft.com/en-us/powershell/module/defender/add-mppreference) · [Remove-MpPreference](https://learn.microsoft.com/en-us/powershell/module/defender/remove-mppreference) · [Tamper protection and exclusions](https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-antivirus-exclusions) · [Defender CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp) · [MpCmdRun](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus) · [Restore quarantined files](https://learn.microsoft.com/en-us/defender-endpoint/restore-quarantined-files-microsoft-defender-antivirus) · [Directory.CreateDirectory](https://learn.microsoft.com/en-us/dotnet/api/system.io.directory.createdirectory?view=netframework-4.8.1) · [New-Item](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/new-item?view=powershell-5.1)

## Prepare a guest plan

Use an administrator-controlled runtime with Wardbook installed and a private work directory created by the guest administrator. The protected inputs, their parent directories and the installed code must resist replacement by ordinary users. The examples below assume the console is in that work directory and the trusted interpreter is on the administrator's PATH. Use Windows OpenSSH and an allowed-signers file provisioned independently for the **wardbook-owner** identity. The signing key belongs to the reviewer and may stay on a separate workstation.

The control commands refuse the allowed-signers file unless every entry carries a **namespaces** option listing only control namespaces: **wardbook-config-v1**, **wardbook-control-v1**, **wardbook-control-evidence-v1** and **wardbook-control-receipt-v1**. Use one entry per line in the form principal, options, key type, key and optional comment. Comment lines that start with **#** and blank lines are allowed. The file must be ASCII, and the helper refuses any line it cannot parse. Write it as one line, for example:

~~~text
wardbook-owner namespaces="wardbook-config-v1,wardbook-control-v1,wardbook-control-evidence-v1,wardbook-control-receipt-v1" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... owner@review
~~~

Keep the unattended custody verifier key out of this file. It uses its own signers file restricted to **wardbook-checkpoint-v1**, as described in the checkpoint delivery guide. A file shared between both purposes is refused here.

Elevated apply and rollback, an elevated `control-plan` and `defender-restore` first check that the running **wardbook** package directory, each of its **.py** files, any **\_\_pycache\_\_** content and every parent directory are protected from non-administrators. The check uses the same rule as the signers and ledger checks. If the check fails, the command names the failing path and stops. Install Wardbook in an administrator-owned location, such as a folder under Program Files. A checkout in a user profile is refused. A plan made from a console that is not elevated, and the other non-elevated commands, skip this check. A plan for `mp-trusted-folder` must be made elevated, so it always gets it.

The message says which failure happened. "Is not protected" means the folder or a file is open to non-administrators, so move Wardbook. "Could not run" means the check itself failed and says nothing about the folder. Fix PowerShell and retry.

Before that check, apply and rollback ask Windows PowerShell for its language mode. If the mode isn't FullLanguage, or the probe fails, PowerShell is restricted, and the command stops with the mode named. Nothing is read or changed, for every control: the helper's checks can't run, so it fails closed. The message says to run the same command again once PowerShell is back in Full Language Mode. A rollback also points to the signed plan's rollback_operation. For **appcontrol-audit**, the rollback first verifies the signed plan and prints its exact manual removal steps (see `design/app-control-audit.md`). Follow those steps, find and remove what restricts PowerShell, then run the rollback again so the ledger records it.

Start with the normal Wardbook configuration, select the Windows profile, then append the following tables. Replace the target with the digest returned by the guest. The example selects just LLMNR.

~~~toml
[controls]
environment = "guest"
target_id = "<64 lowercase hex characters from control-target>"

[controls.items]
llmnr-off = "harden"
~~~

~~~powershell
ssh-keygen -Y sign -f $OwnerKey -n wardbook-config-v1 guest.toml
python -I -B -m wardbook control-plan llmnr-off llmnr-plan.json --config guest.toml --signers allowed_signers
Get-Content -Raw llmnr-plan.json
$digest = (Get-FileHash llmnr-plan.json -Algorithm SHA256).Hash.ToLowerInvariant()
ssh-keygen -Y sign -f $OwnerKey -n wardbook-control-v1 llmnr-plan.json
~~~

Review the target, activation requirement, exact operation and rollback value before signing. Apply recomputes the plan's **notice** from the control, the mode and the signed provider state, and refuses a plan whose notice differs. No notice line is exempt. A newly generated plan expires for application after two hours. A no-op reports the current state and creates no apply transaction or rollback proof. Preserve the exact signed plan off the guest along with its digest.

## Apply and reverse in the guest

Use an elevated guest console for these commands. Wardbook serializes transactions and records its intent and configured readback in the protected WardbookControlLedger directory under Program Files. It selects or creates a Windows restore point under the owner-approved reuse policy and records its sequence and creation time. An unavailable restore point stops the write. A boot-dependent item requires a reboot after each change before recording the observation.

~~~powershell
python -I -B -m wardbook control-apply llmnr-plan.json --approve $digest --signers allowed_signers --config guest.toml
python -I -B -m wardbook control-observe llmnr-plan.json --approve $digest --signers allowed_signers --phase apply
python -I -B -m wardbook control-rollback llmnr-plan.json --approve $digest --signers allowed_signers
python -I -B -m wardbook control-observe llmnr-plan.json --approve $digest --signers allowed_signers --phase rollback
python -I -B -m wardbook control-proof llmnr-plan.json candidate.json --approve $digest --signers allowed_signers --workload-report guest-workloads.txt
~~~

The operator should exercise normal workloads and record effective behavior after the apply and the rollback in the workload report. Check reboot or session requirements from the plan. A value read from the registry alone gives configured state. Validate each control using its relevant provider or behavior, including recovery console access, driver loading, proxy resolution, SMB compatibility or process events as applicable.

Proof creation requires matching apply and rollback readbacks and the original provider state on rollback. The candidate includes the report digest and sets **workloads_reviewed** to false. The owner independently checks the workload report, its digest, the effective-state observations and the ledger evidence. Only on acceptance, set that JSON boolean to true and sign the resulting exact bytes with namespace **wardbook-control-evidence-v1**. Preserve the report and signed evidence together. This is an owner attestation, with no automatic assessment of the report contents.

For a separately approved production proposal, use the physical machine's target ID, select **production** in a new signed config and pass **--evidence candidate.json --guest-plan llmnr-plan.json** to both control-plan and control-apply. Keep the guest plan's **.sig** file beside it. The evidence contract includes the item, mode, OS build and revision, helper digest, exact prior and desired state and matching prior provider observation. Wardbook also checks the guest plan's signature against the same signers. Its digest must equal the evidence's **guest_plan_sha256**. Its environment must be **guest** and its target must be a virtual machine other than the production machine. Its contract must equal the production contract. Every observation in the evidence must have **matches** set to true, and the post-apply and post-rollback observations must both be present. Sign the newly generated production plan and review its own digest. A guest plan is bound to the guest.

An absent LSASS credential-theft rule (**asr-lsass**) is refused for audit, because the absent rule can inherit block protection. To proceed, review the effective policy. An administrator then sets that rule's action explicitly with Add-MpPreference, and a new plan is created from that visible state.

## The summary for the panel

The ledger stays readable by administrators only. The panel's service runs as `NT SERVICE\WardbookAudit`, which is no administrator and can't read even the ledger's access list. So each elevated command that can append to the ledger (`control-apply`, `control-rollback`, `control-observe`) also writes a summary: per control the applied target and its time, the restore point, whether a rollback was tested, the newest observation, an unfinished change, the count of observations passed over and the would-block counts. It holds no plan, no prior value and no provider state.

**Where.** `summary.json` in **WardbookControlSummary** under Program Files, beside the ledger. The first such command creates the folder, as it creates the ledger: owner Administrators, a protected list, full control for SYSTEM and Administrators, read for the service and nobody else. A normal user can't make a folder under Program Files first. The installer and the uninstaller neither make nor remove it, as with the ledger.

**When.** Under the same transaction lock as the ledger entry, when the command ends, also when it ends with an error. The file is written beside the old one and put in its place in one step. A run that adds nothing to the ledger, such as the same `control-apply` again, writes it too.

**A failed write changes nothing else.** The command's result stays what it was. Its output gets a **summary_warning**, and the ledger gets a **summary_write_error** entry that belongs to no transaction.

**When the service trusts it.** Three checks, none of which needs administrator rights:

1. The folder, the file and every folder above them pass the check the signers file gets: only administrators, SYSTEM and TrustedInstaller own or can change them.
2. The form is the one this version writes.
3. The summary names the last-write time of the ledger folder. Every append changes that time, and Windows gives it to any account that may list Program Files. A summary left behind by a failed write, by a stop between the entry and the summary, or by an earlier release that wrote none, doesn't match.

If one fails, every control row is unknown with the reason, and no earlier reading is shown. The next control command puts it right. If the folder's access list was changed by hand, an administrator deletes the summary folder and runs the command again: the ledger is the record, and the summary holds nothing of its own.

### What the panel's service can read

The service reads each control's state itself. The last column says what its account got in the project's test machine (Windows 11, English); another Windows build may answer differently.

| Controls | What is read | Without administrator rights |
|---|---|---|
| llmnr-off, autorun-off, winhttp-wpad-off, rdp-off, uac-secure-desktop, uac-admin-consent, uac-enable, powershell-script-logging | One registry value under HKLM | Read |
| lsa-protection | The registry value, and the System log's start events | Read |
| vbs-enable, hvci-enable | The registry value, and Win32_DeviceGuard | Read. If Win32_DeviceGuard is refused, the row is unknown and says what is configured |
| smb1-server-off | The registry value, and Get-SmbServerConfiguration | Read. If Get-SmbServerConfiguration is refused, the row is unknown and says what is configured |
| audit-process-creation, audit-process-termination, audit-filtering-connections | AuditQuerySystemPolicy | Refused: unknown |
| The 18 ASR rules | Get-MpPreference, Get-MpComputerStatus, the policy key | Read; one of the 18 rows (asr-lsass) still showed unknown, for another reason than a refused read |
| mp-cloud-level, mp-network-protection, mp-pua, mp-cfa | The same, and Defender's local key | As above |
| mp-trusted-folder | Defender's exclusion list | Never: Defender shows it only to administrators |

A read that is refused never removes a row. For the trusted folder, the three audit controls, the SMB server and the two Device Guard controls, a refused read is answered from the summary: `control-apply`, `control-rollback` and `control-observe`, run as administrator, record each one's reading there, with its time, and a reading that failed as failed. The row then shows that reading, judged as the service judges its own, with "The reading by an administrator at" and the time; without one it is unknown, and its note gives the cause and names control-observe. A reading the service makes itself always wins, and an administrator's reading of another setting than the one the service now reads (the registry value of the SMB server and Device Guard controls) is not used.

## Export, recovery and limits

The administrator can export a limited transaction receipt for the normal audit journal. The import applies the same signers-file protection and namespace checks as the other control commands. Imports deduplicate by the SHA-256 of the exact signed receipt bytes, so re-importing an identical receipt is a silent duplicate. Two different receipts can name the same source ledger and sequence. In that case, both are kept, and each gets a **receipt_conflict** entry that names the other receipt's digest. Exports omit raw registry values, native machine identifiers and workload contents. The export contains recorded actions and comparison results, including **apply_confirmed** from a confirm-only plan, and, for App Control, **apply_binary**, **apply_pending** and **apply_unconfirmed** (action and time only; the hash stays in the ledger). A receipt exported before those actions were added still ingests. The full detail stays in the protected ledger.

~~~powershell
python -I -B -m wardbook control-export llmnr-plan.json receipt.json --approve $digest --signers allowed_signers
ssh-keygen -Y sign -f $OwnerKey -n wardbook-control-receipt-v1 receipt.json
python -I -B -m wardbook ingest-control $Journal receipt.json --signers allowed_signers
python -I -B -m wardbook query $Journal controls
~~~

Rollback uses the original signed plan, digest, target identifier and local apply intent. Its authorization survives ordinary config changes and plan expiry. Conflicting current state requires reconciliation. If the ledger is lost, preserve the plan, restore-point details and independent backup. Use the signed rollback operation for administrator-led recovery or restore the guest snapshot. Never discard a live ledger to clear a failed transaction. A rollback also stops and points to the signed rollback operation when the current setting is unreadable or owned by policy, such as a Group Policy ASR rule value added after the apply, or when the provider rejects the rollback write. Once a rollback's read-back (for the trusted folder: both readings) has found the rolled-back state, whether this run wrote it or it was there already, no later read keeps it from being recorded as **rollback_configured**. What it reads after that is context only and can't fail it: the provider state (every control), the firmware lock (VBS and memory integrity) and the boot time (network protection). If one of them can't be read, the entry records **provider**, **firmware_lock** or **boot** as null, which means not observed and is never a state, with a **provider_warning**, **firmware_lock_warning** or **boot_warning** that gives the reason, in the entry and in the command's output. No evidence is built from the rollback entry's provider state: `control-observe` makes its own observation and records nothing when it can't, and `control-proof` reads only that one. An apply is different: if its provider observation fails after the write and the read-back, an error is raised that says the change is already in place, and **apply_configured** isn't recorded. The same `control-apply` finishes without a second write once the provider answers, while the plan is still valid: inside its validity interval, and with the target, the signed configuration and the helper digest unchanged. `control-rollback` with the same plan undoes it, also after the plan has expired.

An existing ledger with insecure ownership, a link or broad access must be secured by an administrator before the helper will use it. Preserve all files during that migration. Domain, MDM and local-policy indications gate new plans. Those checks cannot identify every other tool writing policy concurrently. Duty separation, trusted installed code, a verified recovery route and independent evidence custody remain deployment prerequisites.
