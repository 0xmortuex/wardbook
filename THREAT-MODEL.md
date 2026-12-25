# wardbook threat model

This describes the design. Parts of it have run in Windows 11 test virtual machines ([README](README.md) status box); no attack was tried against it.

## The user

One person who administers their own Windows 11 PC, uses a normal account day to day, and may keep a second machine as the verifier. No security team.

## Assets

1. The record of downloads, installs, program runs and outbound connections, with its gaps.
2. The PC's protective settings, and the ability to undo a change exactly.
3. The owner's signing key.
4. The verifier's signing key and its copy of the record.
5. The user's files, through backups.

## Attackers

"Prevented": the design stops it. "Detected": a flag or a report-only alert marks it. "Recorded": it appears in the journal. "Proposed": a learning-mode report suggests an allow rule; the owner decides.

### (a) A program the user ran, with the user's rights

A trojanised download, package or browser extension.

- **Prevented:** writing to the journal, panel folder, configuration, trust files, installed code and control ledger, if permissions are set as the guides describe. wardbook blocks nothing the program does; that is left to Defender and settings wardbook can apply, such as attack surface reduction rules. The allow-lists do not enforce.
- **Detected:** Defender threat reports, failed actions and tamper blocks, attack surface reduction and App Control blocks, if those sources are selected. Alerts mark a program first seen running or connecting. The audit report lists what an allow-list would have stopped.
- **Recorded:** process starts and ends, outbound connections allowed or blocked, created files and download-origin tags (with Sysmon), installer events, inventory changes.
- **Not addressed:** stopping it; data it sends through allowed connections. It can forge installer events and forge or omit download-origin tags; the design treats both as claims. It can flood alerts into counts, and a script escapes the audit policy while script enforcement is off.

### (b) An attacker with administrator rights on the PC

- **Prevented:** nothing on the PC. An administrator can stop the service, replace the code, edit or delete the journal, clear logs and undo settings.
- **Detected:** on the verifier, `custody-status` fails when receipts or the signed heartbeat are overdue. A rewrite of history covered by a signed checkpoint fails verification. While the service still runs, log clears, lost bookmarks and Defender being turned off or reconfigured become gaps, flags or alerts.
- **Recorded:** only what came before the attack.
- **Not addressed:** records newer than the last signed checkpoint, which can be rewritten undetected; a faked panel snapshot; kernel-level falsification of logs.

### (c) Someone with physical possession of the PC

- **Prevented:** nothing by wardbook. Disk encryption is BitLocker's job; if the service account cannot read its state, the panel shows unknown.
- **Detected:** offline edits to checkpointed history.
- **Not addressed:** use of the owner's sign-in, firmware tampering.

### (d) Someone who controls the network

- **Prevented:** wardbook opens no listener; the panel makes no requests; scans run offline. A forged checkpoint receipt fails verification.
- **Detected:** blocked or delayed checkpoint delivery shows as overdue on the verifier.
- **Not addressed:** securing the share, which the operator must make authenticated and encrypted.

### (e) A tampered third-party tool or update

- **Prevented:** `stage-worker` refuses a release whose signature or attestation does not verify. The scheduler runs a hashed private copy; advisory databases are pinned by SHA-256.
- **Not addressed:** a malicious release genuinely signed by its publisher; a compromised Windows, Python, Sysmon or wardbook release.

## What the new features do not establish

- **A signer name is a claim**, read from event data. A publisher proposal needs Windows to have reported the signature as verified, and names certificates by hash; a copied name proves nothing.
- **A proposal is not an approval.** Proposals can be wrong.
- **An audit policy blocks nothing.**
- **An acknowledgement covers only the evidence seen.** New evidence reopens the alert.
- **Unknown stays unknown:** a value the service account cannot read is shown as unknown, never as healthy. This can include BitLocker and account policy.

## What the trusted folder changes

The trusted folder is a deliberate hole in antivirus coverage. Defender does not scan it, so anything placed there is unchecked. The owner names one folder in the signed configuration; wardbook adds it to Defender's path exclusions through the normal control pipeline, and `defender-restore` can put one quarantined file back into it.

- **Prevented:** a program running as the user placing a file there or swapping the folder for a link. The folder and every folder above it must be real directories on a fixed drive, changeable only by administrators, SYSTEM and TrustedInstaller; the same holds for everything inside it. It cannot be under `Users`. wardbook never creates, repairs or adopts a folder, so one made in advance by an ordinary program is refused. The checks run at plan, at apply and around each restore, including immediately before Defender's tool runs. A restore selects one file by its 16-character ID from the command's own listing, never by a typed file name, and never overwrites. Rollback removes only wardbook's own entry, on ledger proof, and counts as done only when Defender's own check says the folder is no longer excluded.
- **Detected:** an exclusion that appears raises the `defender-exclusion` alert; it is not suppressed. Every restore is recorded in the journal with the file's SHA-256. Defender may still raise behaviour or heuristic detections for a program started from the folder; nothing promises it will.
- **Not addressed:** an attacker with administrator rights, who can add exclusions, change the folder or fake Defender's answers. A file the owner chose to trust that is in fact malicious. The moment between the last listing and the tool's own lookup, which wardbook cannot close because Defender's tool selects a file by path only; a detection of the same path in that moment can be restored in place of the chosen one, and is reported afterwards. A folder on an external disk that reports as fixed. Another exclusion that also covers the folder, which wardbook names and never changes.
- **Not established:** that any detection is right or wrong. The alert's "basis" is read from the threat label alone and is not a measure of certainty.

## Trust assumptions

| Trusted | Why | If it fails |
|---|---|---|
| The verifier machine and its key | It holds the independent copy. | Its key holder can sign a rewritten history. |
| The owner's signing key | It authorises configuration, setting plans and test-VM evidence. | A thief could choose sources and jobs and sign fake test evidence. |
| The test-VM evidence | The owner signs it after reviewing a workload report. | A careless sign-off lets an untested change through. |
| Windows Event Log, Sysmon and Defender | They are the only sources; alerts and learners read the journal built from them. | False or missing records; only some failures show as gaps. |
| NTFS permissions and the service account | They keep normal users out of the journal, code and trust files. | A user-rights program could alter recording. The installer checks them; it has run in two test machines. |
| The service account | It is in the group Event Log Readers, so that it can read the Security log. | Whoever takes over the service can read sign-ins and, where that auditing is on, the command lines of programs. |
| The OpenSSH client at its system path | It does all signing and verification. | A replaced `ssh-keygen` could accept anything. |
| System Restore and the control ledger | They support rollback. | A lost ledger leaves the plan and restore point. |
| Python and the installed code | Everything runs in them. | A modified runtime has the service's rights. |
