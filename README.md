# wardbook

> **Status: 0.1, the first release, for experienced users. It records and reports; it blocks nothing by itself and is not an antivirus. Keep Microsoft Defender on.**
>
> - **Tested:** about 1,800 unit tests, run on Windows and Ubuntu with Python 3.11, 3.12 and 3.13, using synthetic data. Tests that need the other system, or files that are not published here, are skipped: about 40 on Windows and 470 on Ubuntu.
> - **Run in one Windows 11 test virtual machine:** the installer, update and uninstaller; the service with the Security, Defender, installer and Code Integrity logs; the panel; the notifier; all 39 controls, each applied, read back from Windows and rolled back; one `defender-restore`. This shows that a setting changes and returns, not that it stops an attack.
> - **The install guide, followed on a second, freshly installed Windows 11 in German:** a script ran the guide's commands from the hash check to the uninstall, with the update (to the same version) and the notifier. Both are virtual machines with the same Windows version, not proof for yours.
> - **Experimental:** some parts have never run on real Windows, or slow the service down. They are listed under [Experimental in 0.1](#experimental-in-01).
> - **Report-only:** alerts, App Control audit mode and the outbound allow-list in learning mode. They observe and propose; they block nothing. Real blocking is not built.
> - **The journal only grows:** no command deletes old records. An earlier one was removed after a review found design weaknesses.

wardbook keeps a tamper-evident, append-only record of what Microsoft Defender reports, what is installed and which security settings change on one person's own Windows 11 PC, built from the operating system's event logs. Recording program starts, connections and downloads is experimental. It can apply Windows hardening settings one at a time from a signed plan with a recorded rollback, and has a read-only local panel.

## What it does

- **Records** Windows event logs (Security, Sysmon, Defender, installer, AppX, Code Integrity, PowerShell metadata) and, on Linux, the dpkg log, Audit and firewall messages. Records are hash-chained; a separate verifier can sign checkpoints. Queries report coverage and gaps.
- **Alerts (report-only):** `alerts-evaluate` raises alerts from journal records (Defender reports and tamper blocks, first-seen programs, blocked connections, failing components), grouped by rule and subject; floods collapse into counts. `alert-ack` covers only the evidence seen so far; new evidence reopens it.
- **Hardens** one of 39 catalogued controls at a time: SMBv1 server, LLMNR, WPAD, AutoPlay, Remote Desktop, three UAC settings, VBS, memory integrity, LSA protection, PowerShell script-block logging, three audit subcategories, 18 Defender attack surface reduction rules, four Defender preferences, one trusted-folder exclusion (below) and `appcontrol-audit`, each through the signed-plan transaction with a recorded rollback.
- **Shows what Defender removed (report-only):** when Defender detects or removes a file, the alert names the threat label, the file paths, what Defender did to each file, Defender's severity name and a "basis" read from the label alone (machine-learning verdict, behaviour-based verdict, or not stated). It never says a detection is certain. A failed removal stays shown until Defender later succeeds on that same file. Command lines, web addresses and other non-file items are not recorded; only their kind is counted.
- **A trusted folder, and `defender-restore`:** one folder named in the signed configuration can be added to Defender's path exclusions as the control `mp-trusted-folder`. It must be a real directory on a fixed drive that only administrators and SYSTEM can change, and not under `Users`. wardbook never creates, repairs or adopts it; when the folder does not exist it prints one creation command. The command `defender-restore`, run in an administrator terminal with Python's isolated mode, lists what Defender holds in quarantine with a 16-character ID for each and changes nothing; with `--item <ID> --yes` it restores that one file into the trusted folder. A file name is never typed or pasted. The panel stays read-only. Files in the folder are not scanned by Defender: see [Limits](LIMITS.md).
- **App Control, audit mode only:** `appcontrol-audit` deploys one unsigned audit policy and removes it by policy ID. `appcontrol-report` turns audit events into a "would have been blocked" report with proposed rules. Scripts are not audited.
- **Outbound allow-list, learning mode only:** `outbound-report` observes connections and proposes entries. No firewall rule is created or changed.
- **Reads posture** and compares it to a signed baseline, changing nothing.
- **Schedules** backups, offline vulnerability matching, scans (Linux only), package inventory and signed file-integrity checks, with tools pinned by SHA-256.

Proposals are for you to review. A signer name in an event is a claim read from event data. A publisher-based proposal needs Windows to have reported the signature as verified, and identifies the publisher by certificate hash.

## Experimental in 0.1

These parts are in the release, but do not depend on them:

- **Recording every program start and end, or every connection** (`audit-process-creation`, `audit-process-termination`, `audit-filtering-connections`). It works, but a busy PC can write hundreds of thousands of records within a day, and the service then takes many minutes to start. The plan for each of these settings says so before you sign it.
- **Sources other than the Security, Defender, installer and Code Integrity logs:** Sysmon, AppX, AppLocker and both PowerShell logs. The service has never run with them in our test machines. Without Sysmon the service has no source for the `downloads` view.
- **Scheduled jobs of every kind:** backup, vulnerability matching, scans, package inventory, file integrity and posture. None has run in our test machines.
- **The inventory of Store apps.** Known fault: when Windows holds one shared package in two versions, which is normal, the whole list of Store apps is `unavailable`, and later comparisons report a gap instead of changes. Desktop programs are read from the registry and are not affected.
- **Checkpoint delivery between two machines.** Never run on real Windows by wardbook. Without a verifier's signed checkpoint, someone with administrator rights can rewrite the journal unnoticed.

Some Windows behaviours wardbook relies on are not documented by Microsoft; the design documents mark them UNVERIFIED.

## What it deliberately does not do

- It does not replace Microsoft Defender and ships no kernel driver.
- wardbook itself never deletes, quarantines or blocks files, and never terminates programs (only its own overrunning workers). Some settings it can apply through a signed plan do make Windows or Defender block or quarantine, for example an attack surface reduction rule in block mode.
- It opens no network listener. It writes only where you configure and, when you change a setting, to two fixed folders under `%ProgramFiles%`: `WardbookControlLedger` and `WardbookControlSummary`. The notifier keeps one small file, `%LOCALAPPDATA%\Wardbook\notifier-state.json`, and some commands use a temporary folder while they run.
- Real blocking (an enforcing application allow-list or outbound allow-list) is **planned**, not built.

## Requirements

Windows 11 (controls target Pro; App Control audit needs 24H2); 64-bit Python, best a fresh 3.12 or 3.13; the built-in OpenSSH client. Python 3.11 works too, but the installer refuses any Python that has the `setuptools` package, and 3.11 comes with it ([how to remove it](design/install.md#order-test-vm-first)). Optional: Sysmon. No third-party Python packages.

## Quick start

Synthetic data; touches only the folder you name. Run these from the root of a copy of this repository (**Code > Download ZIP**, or `git clone`). The release file `wardbook-0.1.0.tar.gz` holds the program and its install scripts, without `fixtures`, `tests` and these documents.

```powershell
python -B -m wardbook init .wardbook-demo
python -B -m wardbook ingest .wardbook-demo fixtures/events.jsonl
python -B -m wardbook verify .wardbook-demo
python -B -m wardbook query .wardbook-demo downloads
python -B -m wardbook query .wardbook-demo gaps
python -B -m unittest discover -s tests
```

The import accepts 18 entries; a repeat, none. `verify` reports `local chain only`: no signed checkpoint exists.

An installer and uninstaller exist in `deploy\windows` ([install guide](design/install.md)). Try them in a test virtual machine first. Setup is for experienced users for now: you still create an owner key with `ssh-keygen`, write and sign a configuration, and may add a verifier ([checkpoint delivery](design/checkpoint-delivery.md)).

## The panel

The panel is one page that runs in your normal account, unelevated and offline. After an install, open it like this: press **Win+R**, paste `%ProgramFiles%\Wardbook\scripts\Open-WardbookPanel.cmd` and press Enter. The installer adds a Start Menu entry, **Wardbook Panel**, only when no normal user can change the Start Menu folder. In both test machines Windows allowed that, so there was no entry. The copy in the release folder, `panel\app\panel.html`, has no data. It opens on a plain start page: Protection, Programs, Recording and Backups, each marked **Good**, **Check**, **Fix now**, **Can't tell** or **Not set up**. Below them: the last 24 hours, what to do first and the newest events. Each area opens a page that says what happened and what to do, in this PC's local time. **Technical details** holds the eight full views, in UTC; **Settings** changes the text font. The panel reads only `snapshot.js`, written every 10 seconds by the service into a folder only it and administrators can write. The snapshot carries alerts, Defender state, control states, integrity checks and the two allow-list views. A value the service could not read shows as **Unknown**; this can include BitLocker and account policy, because the service runs under a restricted account. Alerts, checkpoint delivery and account facts show as **Not collected** until you configure them ([how to turn on alerts](design/resident-service.md#alerts-windows)); a bad or late snapshot gets its own state. None is shown as healthy. Format: [panel/SNAPSHOT.md](panel/SNAPSHOT.md).

## Safety model for changing settings

- One setting per plan. You sign its exact bytes. It expires after two hours.
- An elevated command applies it after selecting or creating a restore point, and records intent and prior value in an administrator-only ledger.
- Rollback uses the same signed plan and restores the exact prior value. For three Defender preferences (cloud level, unwanted applications, controlled folder access) Windows does not show whether a value was ever set; rollback then writes the old value explicitly. Rollback stops if the value has since changed or a policy now owns it.
- **Memory integrity and LSA protection can go wrong at the restart.** Memory integrity can, in rare cases, leave a Windows that no longer starts; LSA protection can stop sign-in plug-ins. Read [Limits](LIMITS.md) and print the [recovery card](deploy/windows/RECOVERY-CARD.txt) before you apply either one.
- **On a real PC** a plan is refused without signed evidence that the same change was applied and rolled back in a test virtual machine, with matching readings and your sign-off on a workload report. The test machine must run the same Windows build, update and edition as the PC.
- The service never changes settings. Plans are refused where domain, device or policy management is detected.

[Threat model](THREAT-MODEL.md) · [Limits](LIMITS.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Third-party components](THIRD_PARTY.md) · [Licence: Apache-2.0](LICENSE)

## Command reference

After an install, run commands from an elevated prompt with the installed Python, for example:

```powershell
& "$env:ProgramFiles\Wardbook\venv\Scripts\python.exe" -I -B -m wardbook service-status "$env:ProgramData\Wardbook\journal"
```

The short form `python -B -m wardbook <command>` works only in a folder that holds `wardbook\`, such as a copy of this repository; do not use it in an elevated prompt.

Output is JSON. Every option takes a value, also where none is shown, except `--all` and `--yes`. A bracketed `[--config]` defaults to `wardbook.toml`. Signers options name OpenSSH allowed-signers files.

### Journal

| Command | Arguments | Does |
|---|---|---|
| `init` | `journal` | Create an empty journal. |
| `ingest` | `journal input [--format jsonl\|windows-xml\|evtx\|dpkg\|auditd\|nftables] [--epoch E] [--utc-offset +HH:MM] [--host H --boot B] [--config] [--config-signers]` | Import saved records. Native formats need `--epoch`. |
| `watch-windows` | `journal source --epoch E --seconds N [--config] [--config-signers]` | Follow one Windows channel for N seconds. Sources: `appx`, `applocker`, `codeintegrity`, `defender`, `msi`, `powershell`, `powershellcore`, `security`, `sysmon`. |
| `watch-dpkg` | `journal input --epoch E --utc-offset +HH:MM --seconds N [--config] [--config-signers]` | Follow a dpkg log. |
| `watch-audit` | `journal input --epoch E --seconds N [--config] [--config-signers]` | Follow a Linux Audit log. |
| `query` | `journal view [--since T] [--until T] [--pid N] [--image] [--process-guid] [--path] [--package] [--remote-ip] [--rule]` | Views: `all`, `downloads`, `installs`, `software_changes`, `installer_failures`, `executions`, `outbound`, `files`, `integrity`, `jobs`, `advisories`, `malware`, `controls`, `posture`, `protection`, `application_control`, `scripts`, `gaps`, `detections`, `alerts`. |
| `verify` | `journal [--checkpoint receipt.json --signers file]` | Check the chain, and optionally a signed checkpoint. |
| `checkpoint` | `journal [--previous SHA256] [--output file]` | Emit an unsigned checkpoint candidate. |
| `anchor` | `journal --store dir --key file --signers file` | On the verifier: check a copied journal and sign a new checkpoint. |

### Inventory, integrity and posture

| Command | Arguments | Does |
|---|---|---|
| `snapshot-packages` | `output --scope-id ID` | Save installed-package inventory. |
| `reconcile-packages` | `journal previous current [--config] [--config-signers]` | Record differences between two inventories. |
| `baseline-files` | `root output files... --scope-id ID` | Write an unsigned file-hash baseline. |
| `check-files` | `journal root manifest --signers file --run-id ID [--config] [--config-signers]` | Check files against a signed baseline. |
| `posture-state` | | Read posture settings for this OS. |
| `check-posture` | `journal --config file --config-signers file --run-id ID` | Compare posture with the signed baseline. |
| `plan` | `[--snapshot file] [--config] [--config-signers]` | Validate a configuration; optionally compare a saved inventory. |
| `check-artifact` | `artifact [--config] [--config-signers]` | Match a file to its configured SHA-256 pin. |

### Windows settings

| Command | Arguments | Does |
|---|---|---|
| `control-catalog` | | List supported settings (including `appcontrol-audit`). |
| `control-target` | | Read this machine's fingerprint and management status. |
| `control-plan` | `item output --signers file --config file [--evidence file --guest-plan file] [--journal file]` | Write a plan for one setting. A plan that sets a Defender control to warn or block, or turns on LSA protection, needs `--journal` and an elevated terminal. |
| `control-report` | `plan --journal file [--all]` | Rebuild a plan's "would block" report from the journal; read-only. `--all` lists every program, one JSON line each, then a summary line. |
| `control-apply` | `plan --approve SHA256 --signers file --config file [--evidence file --guest-plan file] [--journal file]` | Apply a signed plan (elevated). Give `--journal` again if the plan was made with it. |
| `control-rollback` | `plan --approve SHA256 --signers file` | Restore the prior value (elevated). |
| `control-observe` | `plan --approve SHA256 --signers file --phase apply\|rollback` | Record the effective state. |
| `control-proof` | `plan output --approve SHA256 --signers file --workload-report file` | Write a test-VM evidence candidate. |
| `control-export` | `plan output --approve SHA256 --signers file` | Export a limited receipt. |
| `ingest-control` | `journal receipt --signers file` | Import a signed receipt into the journal. |
| `defender-restore` | `journal --config file --config-signers file [--item ID [--yes]] [--page N]` | Elevated, `-I` only. No `--item`: list quarantined files with IDs, change nothing. `--item ID`: show what a restore would do. `--item ID --yes`: restore that one file into the trusted folder. |

### Service, panel and delivery

| Command | Arguments | Does |
|---|---|---|
| `serve` | `journal --config file --config-signers file` | Run the coordinator in the foreground. |
| `windows-service` | `journal --config file --config-signers file` | Entry point used by the Windows service manager. |
| `service-status` | `journal` | Read the heartbeat. Exit code 2 if not current. |
| `write-snapshot` | `journal --config file --config-signers file --output folder` | Write one panel snapshot and exit. |
| `notifier` | `--feed folder` | Show the panel's notice feed (`notices.json`) as desktop notices; run in your own session, not elevated. |
| `deliver` | `journal --config file --config-signers file` | Submit sealed segments to the checkpoint exchange. |
| `custody-enroll` | `identity_file exchange vault` | On the verifier: enrol an endpoint. |
| `custody-receive` | `exchange vault --key file --signers file` | On the verifier: verify and sign new segments. |
| `custody-status` | `vault --signers file [--max-age-seconds N]` | On the verifier: exit code 2 if receipts or heartbeat are overdue. |

### Alerts and allow-list reports (report-only)

| Command | Arguments | Does |
|---|---|---|
| `alerts-evaluate` | `journal --config file --config-signers file` | Evaluate alert rules over the journal and record new alerts. Blocks nothing. |
| `alert-ack` | `journal id [--note]` | Acknowledge one alert; covers only the evidence seen so far. Windows administrator only. |
| `alert-close` | `journal id [--note]` | Close one alert. Windows administrator only. |
| `alert-members` | `journal --alert ID [--limit N]` | List every subject folded into a flood, overflow or limit alert, as JSON lines. Read-only. |
| `alert-close-many` | `journal --rule R [--subject PATTERN] [--note] [--yes]` | Close the open alerts of one rule. Without `--yes`, list what would be closed and close nothing. Windows administrator only. |
| `appcontrol-report` | `journal --config file --config-signers file [--developer-zone folder] [--now T] [--all]` | "Would have been blocked" report from App Control audit events, with proposed rules to review. `--all` lists every audited file, uncapped, one JSON line per file, then a summary line. |
| `outbound-report` | `journal --config file --config-signers file [--window-days N] [--now T] [--format json]` | Outbound allow-list proposals in learning mode. Creates no firewall rule. |

### Scheduled tools

| Command | Arguments | Does |
|---|---|---|
| `stage-worker` | `backup\|advisories artifact destination --verifier exe --config-signers file [--config] [--keyring] [--checksums] [--signature] [--bundle] [--workflow] [--source-commit]` | Verify and stage a tool release. |
| `run-due` | `journal --config-signers file [--config]` | Run jobs whose interval has started. |
| `acknowledge-job` | `journal job run_id --config-signers file [--config]` | Release a job held after an interruption. |
| `restore-backup` | `journal job snapshot target --config-signers file [--config]` | Restore a backup recorded by this journal into a new folder. |
