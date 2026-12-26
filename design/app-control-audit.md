# App Control in audit mode (version 0.1)

**Nothing here blocks anything.** Wardbook deploys one App Control for Business policy in audit mode: Windows runs every program and logs what the policy would have blocked. Enforcement (version 0.2) is not built: no enforcing mode, switch or setting exists.

## What is deployed, and where

- **Control** `appcontrol-audit`, one mode, `audit`, through the usual signed plan and ledger (`design/windows-controls.md`). Needs Windows 11 24H2 (build 26100).
- **Policy**: Microsoft's `AllowMicrosoft.xml` example base policy, unsigned, multiple-policy format, policy ID `{862ED6E9-3F81-4CCA-8100-5F6D707E4821}`, version 1.0.0.0. `wardbook/appcontrol.py` builds the exact bytes, and the plan carries their SHA-256.
- **Rule options**: 0 Enabled:UMCI, 3 Enabled:Audit Mode, 6 Enabled:Unsigned System Integrity Policy, 9 Enabled:Advanced Boot Options Menu, 10 Enabled:Boot Audit On Failure, 11 Disabled:Script Enforcement, 16 Enabled:Update Policy No Reboot, 17 Enabled:Allow Supplemental Policies.
- **Never set**: 4 (distrusts Insider builds); 19 (no audit mode; removed from the template); 13, 14, 18.
- **Why option 11**: script enforcement puts PowerShell into Constrained Language Mode even in audit mode, and the helper needs PowerShell.
- **Files**: `%ProgramFiles%\WardbookControlLedger\appcontrol\{ID}.xml`, and the `.cip` that `ConvertFrom-CIPolicy` makes at apply. `CiTool.exe --update-policy <cip> -json` deploys it. No Group Policy, no MDM.
- **Binary hash**: the `.cip`'s SHA-256 is recorded as `policy_binary` in an **apply_binary** ledger entry before CiTool runs, so a resumed apply keeps it. The bytes are read again just before and just after `--update-policy`, and a change stops the apply. This isn't a file lock. After the apply, the copy in `%SystemRoot%\System32\CodeIntegrity\CiPolicies\Active\{ID}.cip` is hashed and compared: **match**, **mismatch** (a warning) or **not verified** (it couldn't be re-read). CiTool's listing gives no file path. That folder is the one Microsoft's removal page names.
- **Update result**: the `--update-policy` JSON is parsed strictly. If there's no JSON object with an integer `OperationResult`, the result is "unknown, verify by listing". The listing always decides.
- **Scripts are not audited**: with option 11, `.ps1`, VBScript and JScript run without any App Control check, and the plan notice says so.
- **Windows 11 Pro**: policies work on all editions; the cmdlets are missing only on Home; CiTool ships from 22H2.

Planning and apply refuse if any App Control policy Wardbook did not create is installed, or if Smart App Control is on or evaluating. Windows-managed policies (`IsSystemPolicy` true) are never touched.

**A policy with Wardbook's ID** counts as Wardbook's only with this version, audit mode, exactly Wardbook's rule options and **unsigned**. Each fact is read from the listing, and each can be unknown:

- **Mode** comes from the listing's rule options: **audit**, **enforced** or **unknown**. Names are compared ignoring case and surrounding spaces, against a fixed set: Microsoft's options 0 to 20. A missing field, a wrong type, an empty list, a repeated name or a name outside that set makes the mode unknown. Unknown is never audit and never enforced.
- **Signed** comes from the listing's `IsSignedPolicy`: true, false or **unknown** (missing, or not a boolean). Unknown is never unsigned.

Planning and apply refuse a policy under Wardbook's ID that enforces, has another version or other options, is signed, or has an unknown mode or unknown signed state. The message says what was read. For a signed policy it gives no removal command: it names Microsoft's procedure for signed policies. Planning and apply also stop, before any write, if the listing gives no boolean `IsSignedPolicy` for some other listed policy. Rollback removes a policy whose signed state the listing doesn't give only on ledger proof (below), which rests on an unverified file copy, so Wardbook could deploy a policy it couldn't remove.

## Apply and retry

An apply whose intent is in the ledger can always be recovered. A retry accepts Wardbook's own policy (its ID, this version, audit, its options, unsigned) whether it's active or not:

- **active**: the retry records **apply_configured**. It writes nothing again.
- **listed, not active**: the retry records **apply_pending** and says to run `CiTool.exe --refresh` or restart, then retry.
- **not listed**: the retry writes again, if the rest of the state still matches the reviewed one.

After Wardbook's own write (the plan has an apply intent and an **apply_binary** entry), the listing decides between three results:

- **Confirmed**: this version, audit, exactly Wardbook's options, unsigned. The apply records **apply_configured**, or apply_pending if it isn't active yet.
- **Unconfirmed**: this version, the mode or the signed state can't be read, and the deployed file **matches** the binary hash this plan recorded. The apply records **apply_unconfirmed** and stops. The message says the deployed policy is Wardbook's verified audit policy, gives the binary match, quotes the listing field as read (at most 300 characters) and asks you to report the listing format so the code can be corrected. It doesn't call the policy foreign and doesn't ask for removal by hand. A retry writes nothing and reports the same; an unchanged read adds no ledger entry. `control-observe` refuses, so no guest evidence comes from an unconfirmed apply. `control-rollback` with the plan removes the policy: directly if the listing says it's unsigned, otherwise on ledger proof while the file still matches (see below).
- **Foreign**: the listing positively shows something else under the ID: another version, enforced, other readable options, or signed. An unreadable mode or signed state also counts as foreign when the deployed file doesn't match the recorded hash or can't be read. Then nothing proves the policy is Wardbook's. The apply records apply_readback_mismatch (with the binary check, if one was made) and refuses. The message never says Wardbook's verified policy is deployed. With an apply intent in the ledger, the message also says what `control-rollback` with the plan does. It removes an unsigned policy. It refuses a signed one. With the signed state unknown, it refuses unless the deployed file then has the recorded hash. A retry refuses the same way, with no new write and no new entry.

Other policies or a Smart App Control change that appear after the deployment are warnings. Every refusal of this control's apply or rollback ends with a pointer to the signed plan's `rollback_operation` manual steps. Three messages don't get that pointer, which names `--remove-policy`: one about a signed policy, a rollback refused over an unknown signed state (it gives its own steps), and an unconfirmed apply, which `control-rollback` removes.

## Reading the report

The learner turns the journal's Code Integrity events (3076 would block, 3077 blocked, 3089 signature details) into one row per file: policy, signature state, first and last seen, counts.

- **would-allow-with-rule** means a rule is **proposed**. Path rules are never proposed. A file is identified by path **and** hash: the same path with two hashes is two files, and a signature state is never carried from one hash to another. A file without a hash is never "verified".
- **By publisher** only when all of these hold: the file has a hash; the linked 3089 (same activity ID) has a signature count above 0 and verification error exactly `0` (Windows verified the signature); the event carries the publisher and issuer certificate hashes (TBS hashes); the publisher name is printable ASCII, not salvaged and not named in `abnormal`, and the issuer is not salvaged; and at least `MIN_PUBLISHER_FILES` (3) distinct files with the **same certificate pair** are in the observed data. The rule is keyed on the certificates, not the names: a file that merely copies a publisher's name does not join it. A publisher rule would allow everything that certificate signs, so each proposal shows issuer, certificate and file count. Without the certificate hashes there is no publisher proposal. (The data names `PublisherTBSHash` and `IssuerTBSHash` were read from a real event on the test machine.)
- **Otherwise by hash** if the event carried a valid `sha256`. A hash rule breaks on every update of the file.
- **would-block** means no safe rule is possible. The row states why.
- **Order and limits**: rows and the panel list show files Windows blocked first, then would-block files with no rule, then the rest, newest first (never alphabetical), with counts of what is not shown. The learner keeps at most 2,048 files in memory, so the panel snapshot stays bounded and incremental.
- **Eviction order** (when the table is full and a new file arrives):
  1. **Never evicted**: a file that is part of a publisher proposal, or was seen on 3 different days.
  2. Among the rest, the victim is the file with the **fewest days seen**.
  3. Then the **fewest events**.
  4. Then the **least concerning**. A routine file, signed and verified in an administrator-only folder, goes before a file that Windows blocked, that is unsigned or unverified, or that sits in a folder a normal user can write (or one not known to be administrator-only).
  5. Then the **oldest last-seen** time.
- **If every file in the table is protected**, a new file is not tracked. That never changes, because protection is permanent. The report then says **degraded**.
- **What the report says** in `limits`: `status` is `complete`, `partial` (files were evicted or not tracked) or `degraded` (the table is full of protected files). `reason` says how many files were evicted and how many were not tracked, and names the command that lists them all. The panel block keeps `status` `collected` and carries the same sentence in `reason`, with the counts in `omitted.evicted` and `omitted.untracked`.
- **Every file, uncapped**: `wardbook appcontrol-report <journal> --config ... --config-signers ... --all` (`full_report` in `wardbook/appcontrol.py`) lists every distinct file any audit event (3076, 3077) in the retained journal ever reported. It prints one JSON line per file, with the same facts and order as the report entries (plus `days_seen`, counted up to 3), then a summary line `{"complete": true, "files": N}`. If that last line is missing, the list is incomplete. Publisher coverage is counted over every file, so a proposal there can differ from the bounded report.
  - **Memory**: it reads the journal one segment at a time. It holds at most 2,048 files in memory and an 8 MiB SQLite cache.
  - **Disk**: everything else goes into an SQLite database in a new temporary folder in the user's temp directory. Python creates that folder private to the user. The folder is removed when the listing ends or is abandoned. Disk use grows with the number of distinct files.
  - **Duplicate check**: like the running learner, it checks evidence keys for duplicates within each segment only.
- **Administrator-only folders** come from an allow-list, on purpose. A list of writable folders to exclude can never be complete: `System32\Tasks_Migrated` is writable on current builds, and `FxsTmp`, `debug\WIA`, `PLA`, `MachineKeys`, spool and tracing folders are on some builds.
  - **Administrator-only**: only a file directly in the Windows folder, `System32`, `SysWOW64`, `System32\wbem` or `System32\WindowsPowerShell\v1.0` on the system volume. This is the same list as the outbound learner's `ADMIN_FOLDERS`.
  - **Every other folder inside Windows** counts as one a normal user can write. Its rules need review.
  - **Program Files** and every other location are "not known".
  - **Folder permissions are never read from events.** Even the listed folders are only assumed administrator-only, and the reason on each entry says so.
  - **Location never makes a rule `proposed`.** That needs a hash and a signature Windows verified.
  - **Developer-zone candidates** are never inside the Windows or Program Files trees.
- The policy checker `verify()` accepts only the exact bytes `policy_xml()` builds (pinned SHA-256) after a structural check.
- Nothing is approved; you approve.

Unsigned build output is listed apart as **developer-zone candidates** (decision 4: a removable supplemental policy), a proposal only. The panel block's mode is `audit` or `off`, never `enforced`.

## Rollback, exactly

`cmd.exe /d /c %SystemRoot%\System32\CiTool.exe --remove-policy {ID} -json`. It runs no PowerShell. No restart is needed on 24H2 or later. Afterwards `--list-policies` no longer lists the ID, before and after a restart.

A rollback of a plan with an apply intent removes the policy that holds Wardbook's ID if the listing reports it **unsigned**, or, with the signed state unknown, on **ledger proof**. It never removes a policy the listing reports as signed. It reads the listing again, and re-checks the proof, just before removing.

- **Unsigned and Wardbook's own**: removed.
- **Unsigned but not Wardbook's** (another version, mode or options): removed, as before. The result and the **rollback_configured** entry carry `removed` (the policy as read) and a warning that the removed policy was not the one Wardbook deployed, with its version, mode, options and state. If the mode or the signed state couldn't be read, the warning says the policy couldn't be confirmed as Wardbook's and names what couldn't be read.
- **Signed state unknown, with ledger proof**: removed. All of these must hold:
  - The plan's ledger has apply_intent and at least one **apply_binary** entry.
  - The deployed file `CiPolicies\Active\{ID}.cip` has the SHA-256 of one of those recorded binaries. A file converted from Wardbook's verified XML is unsigned by construction.
  - The listing does not say the policy is signed.
  - Everything else the listing does report fits Wardbook's policy: this version, a mode of audit or unreadable (never enforced), and options that are Wardbook's set or unreadable (never a readable different set). Otherwise the file on disk may not be what is active, and the refusal names the listed fact that contradicts it.
  - No entry of this transaction ever recorded the policy as signed. Any **apply_refused** or **rollback_refused** entry (`signed` true and `observed`, the state as read) counts, as does any other entry whose recorded state shows it signed. The refusal names that entry and its time. An apply or rollback that reads the policy as signed writes that entry. It makes no restore point, because a refusal changes nothing. It runs under the same ledger lock and integrity checks as other entries. An unchanged read adds no entry. Nothing pairs these entries with intents.

  Just before CiTool runs, the listing is read again, and the rollback refuses if it changed since the decision. On ledger proof, the deployed file is also hashed again, and the rollback refuses if it no longer matches.

**A policy file left on disk.** A rollback is done when CiTool no longer lists the ID. Afterwards, and also when a rollback finds the ID already unlisted, Wardbook checks whether `CiPolicies\Active\{ID}.cip` is still there. If it is, the result and the rollback_configured entry carry a warning among `warnings`. The warning gives the file's binary check against the recorded hash and says Windows may load the file at the next start (UNVERIFIED). It also gives the manual step to delete only that file, then restart and confirm the file is gone and the ID isn't listed. If the folder can't be read, the warning says "not checked". Wardbook never deletes the file itself: it removes policies only through CiTool. A rollback that finds the ID already unlisted doesn't add a new ledger entry; the warning appears in its result only. The result and the rollback_configured entry carry **removal_basis** (`basis` "ledger proof", `signed_state` "unreadable", the matching `binary_check` and a `statement`), and the statement is also among the warnings.
- **Signed**: refused. Nothing is removed, no restore point is made and no rollback_intent is recorded. Microsoft documents that removing a signed policy this way can stop Windows from starting. Wardbook deploys only an unsigned policy, so a signed one isn't Wardbook's. **What you do**: remove it with Microsoft's documented procedure for signed policies, on the removal page linked below. The message gives no commands for that.
- **Signed state unknown, without ledger proof** (no apply_binary entry, or the deployed file doesn't match or can't be read): refused the same way. The message says what was checked: the JSON listing gives no boolean `IsSignedPolicy`, and the result of each binary check. **What you do**: in an elevated Command Prompt run `CiTool.exe -lp` (without `-json`) and read the "Policy is Signed" line of the entry with Wardbook's ID (seen on an English Windows). If it's signed, follow Microsoft's signed-policy procedure. If it isn't, the message lists the plan's manual steps for Wardbook's unsigned policy. Report the listing format.

**Plans signed earlier.** The rollback rules are code, not plan content. The signed `forward_operation`, `rollback_operation` and contract are unchanged, so a plan signed before this change still rolls back. Ledger proof needs its apply_binary entry.

It succeeds when CiTool no longer lists the ID. Other policies that appeared and Smart App Control changes are warnings, never refusals. Wardbook never touches them. A plan signed before the signed state was read can still be rolled back; its apply is refused, like any plan made by other code.

**When PowerShell is restricted.** The helper's own checks need Windows PowerShell in Full Language Mode: code protection, machine identity, ledger location and restore point. Every apply and rollback first asks PowerShell for its language mode. Any mode other than FullLanguage, or a failed probe, counts as restricted, and the message names the mode. For this control's rollback, the helper then verifies the signed plan (with `ssh-keygen`, no PowerShell), prints that plan's manual removal steps for its policy ID, and refuses. It never removes anything without a ledger entry. **What you do**: follow the printed steps in an elevated Command Prompt. List the policies first: if the entry with Wardbook's ID is signed, don't remove it this way. Then find what restricts PowerShell: another App Control or AppLocker policy, or a system setting. When PowerShell is back in Full Language Mode, run `control-rollback` again so the ledger records the result. A failed code check reports either "is not protected" (move Wardbook to an administrator-owned folder) or "could not run" (the check said nothing about the folder; fix PowerShell and retry).

## Manual removal (when the helper cannot run)

1. Open an elevated Command Prompt.
2. Run `"%SystemRoot%\System32\CiTool.exe" --remove-policy {862ED6E9-3F81-4CCA-8100-5F6D707E4821} -json`.
3. Run `--list-policies -json` and confirm the ID is gone. Remove nothing else.
4. If Windows does not start:
   1. At Advanced Boot Options, choose **Disable Driver Signature Enforcement** (it lasts one start). Sign in.
   2. Delete only `{ID}.cip` from `%SystemRoot%\System32\CodeIntegrity\CiPolicies\Active\`.
   3. Run `mountvol S: /s`, delete `S:\EFI\Microsoft\Boot\CiPolicies\Active\{ID}.cip` if it is there, then run `mountvol S: /d`.
   4. Restart. Never delete by wildcard. Keep the BitLocker recovery password away from the PC.

## UNVERIFIED

`appcontrol-audit` has since been applied and rolled back in the project's test machine (Windows 11, English). A point that ends in "Seen" was observed there; every other point is UNVERIFIED.

- **Check first**: that CiTool copies the `.cip` byte for byte to `CiPolicies\Active\{ID}.cip`. If it doesn't, what you'd see depends on the listing. Where the listing can't give the mode, Wardbook's own policy is called foreign after its apply: apply_readback_mismatch, with a binary check "MISMATCH". Where it can't give the signed state, `control-rollback` refuses unless the policy is listed unsigned. Its message shows the MISMATCH and the manual steps. Seen: the copy is byte for byte.
- CiTool's JSON field names and types (`PolicyID`, `IsSystemPolicy`, `IsEnforced`, `Version`, `IsSignedPolicy`). Seen.
- A `PolicyOptions` listing field with the rule-option names as in the policy XML (compared ignoring case and surrounding spaces). Microsoft documents no field for audit versus enforced. Without it, apply can't confirm audit mode: it records apply_unconfirmed, never apply_configured; rollback still works. Seen; apply confirmed audit mode. Three of Windows' own policies have an empty field there, which Wardbook doesn't use.
- An `IsSignedPolicy` listing field that is a JSON boolean, false for Wardbook's policy. Without it for another policy, planning and apply stop before any write. Without it for Wardbook's own, apply records apply_unconfirmed, and rollback removes the policy only on ledger proof. Seen.
- That the text listing (`CiTool.exe -lp` without `-json`) shows a "Policy is Signed" line per policy. The refusal message tells you to read it. Seen.
- The **unconfirmed** state itself: nothing has produced it on Windows. It is the expected first result on a test machine if either field differs.
- **Ledger proof** rests on the byte-for-byte copy below. If CiTool doesn't copy byte for byte, the hashes never match. An unreadable signed state then always refuses rollback, and an unreadable mode after an apply always reads as foreign. The copy was seen; a rollback on ledger proof was not needed.
- The names of rule options 1, 2, 7, 8, 15 and 20 in the fixed set. A wrong name there only makes a listing unreadable.
- Microsoft's procedure for removing a signed policy. Wardbook never runs it and only names it.
- The `--update-policy -json` result (`OperationResult`, 0 for success). Seen only in effect: the apply gave no warning, which it does for anything but 0.
- That CiTool copies the `.cip` byte for byte to `CiPolicies\Active\{ID}.cip`. Seen.
- Whether Windows loads a policy file that is still in `CiPolicies\Active` after CiTool no longer lists its ID, at the next start.
- That `-json` with closed stdin never waits for a key. Seen.
- Whether listing works unelevated at planning on other builds. On the test machine (Windows 11 build 26300.9457) it doesn't: unelevated, `CiTool.exe --list-policies -json` is refused with access denied (`0x80070005`). Wardbook names that cause, and `control-plan` adds that it must run from an elevated prompt.
- That `ConvertFrom-CIPolicy` gives identical bytes for identical XML. Seen.
- Immediate activation with no 3095 event, and immediate removal. Seen: listed and active right after the apply, gone right after the rollback and after a restart. Nobody looked for event 3095.
- Whether audit mode changes COM object behaviour.
- The native 3076/3077 and 3089 data names for hash, publisher, issuer and verification error. Seen for 3076 and 3089; not for 3077.

Sources: [rule options](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create) · [example policies](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/example-appcontrol-base-policies) · [script enforcement](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/script-enforcement) · [CiTool](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/citool-commands) · [deploy](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/deployment/deploy-appcontrol-policies-with-script) · [remove](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/deployment/disable-appcontrol-policies) · [editions](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/feature-availability) · [events](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations)
