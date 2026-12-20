# wardbook

> **Status: pre-release. Do not rely on it to protect a computer.**
>
> - **Tested:** about 1,900 unit tests, run on Windows and Ubuntu with Python 3.11, 3.12 and 3.13, using synthetic data. Tests that need the other system, or files that are not published here, are skipped: about 40 on Windows and 470 on Ubuntu.
> - **Run in one Windows 11 test virtual machine:** the installer, update and uninstaller; the service with the Security, Defender, installer and Code Integrity logs; the panel; the notifier; eleven of the 39 controls, each applied and rolled back (LLMNR, process-creation auditing, one attack surface reduction rule, three Defender preferences, the trusted folder, VBS, memory integrity, LSA protection, the App Control audit policy); one `defender-restore`. That is one machine and one Windows version, not proof for yours.
> - **Not run on real Windows by wardbook:** the other 28 controls through the whole apply and rollback, the scheduled backup and scanner jobs, and checkpoint delivery between two machines. Many Windows behaviours it relies on are still marked UNVERIFIED.
> - **Report-only:** alerts, App Control audit mode and the outbound allow-list in learning mode. They observe and propose; they block nothing. Real blocking is not built.
> - **Experimental, not for use:** log expiry (`retention-*`); a review found design weaknesses.

wardbook keeps a tamper-evident, append-only record of what is downloaded, installed, run and connects out on one person's own Windows 11 PC, built from the operating system's event logs. It can apply Windows hardening settings one at a time from a signed plan with a recorded rollback, and has a read-only local panel.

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

## What it deliberately does not do

- It does not replace Microsoft Defender and ships no kernel driver.
- It never deletes, quarantines or blocks files, and never terminates programs (only its own overrunning workers).
- It opens no network listener and writes only where you configure.
- Real blocking (an enforcing application allow-list or outbound allow-list) is **planned**, not built.

## Requirements

Windows 11 (controls target Pro; App Control audit needs 24H2); 64-bit Python 3.11 or later; the built-in OpenSSH client. Optional: Sysmon. No third-party Python packages.

## Quick start

Synthetic data; touches only the folder you name:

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

`panel\app\panel.html` runs in your normal account, unelevated and offline. It opens on a plain start page: Protection, Programs, Recording and Backups, each marked **Good**, **Check**, **Fix now**, **Can't tell** or **Not set up**. Below them: the last 24 hours, what to do first and the newest events. Each area opens a page that says what happened and what to do, in this PC's local time. **Technical details** holds the eight full views, in UTC; **Settings** changes the text font. The panel reads only `snapshot.js`, written every 10 seconds by the service into a folder only it and administrators can write. The snapshot carries alerts, Defender state, control states, integrity checks and the two allow-list views. A value the service could not read shows as **Unknown** (BitLocker and account policy, which the restricted service account cannot read), an unbuilt feature as **Not collected**; a bad or late snapshot gets its own state. None is shown as healthy. Format: [panel/SNAPSHOT.md](panel/SNAPSHOT.md).

## Safety model for changing settings

- One setting per plan. You sign its exact bytes. It expires after two hours.
- An elevated command applies it after selecting or creating a restore point, and records intent and prior value in an administrator-only ledger.
- Rollback uses the same signed plan and restores the exact prior value. It stops if the value has since changed or a policy now owns it.
- **On a real PC** a plan is refused without signed evidence that the same change was applied and rolled back in a test virtual machine, with matching readings and your sign-off on a workload report. The test machine must run the same Windows build, update and edition as the PC.
- The service never changes settings. Plans are refused where domain, device or policy management is detected.

[Threat model](THREAT-MODEL.md) · [Limits](LIMITS.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Third-party components](THIRD_PARTY.md) · [Licence: Apache-2.0](LICENSE)

## Command reference

Run as `python -B -m wardbook <command>` (use `-I -B` for elevated commands). Output is JSON. A bracketed `[--config]` defaults to `wardbook.toml`. Signers options name OpenSSH allowed-signers files.

### Journal

| Command | Arguments | Does |
|---|---|---|
| `init` | `journal` | Create an empty journal. |
| `ingest` | `journal input [--format jsonl\|windows-xml\|evtx\|dpkg\|auditd\|nftables] [--epoch E] [--utc-offset +HH:MM] [--host H --boot B] [--config] [--config-signers]` | Import saved records. Native formats need `--epoch`. |
| `watch-windows` | `journal source --epoch E --seconds N [--config] [--config-signers]` | Follow one Windows channel for N seconds. Sources: `appx`, `codeintegrity`, `defender`, `msi`, `powershell`, `powershellcore`, `security`, `sysmon`. |
| `watch-dpkg` | `journal input --epoch E --utc-offset +HH:MM --seconds N [--config] [--config-signers]` | Follow a dpkg log. |
| `watch-audit` | `journal input --epoch E --seconds N [--config] [--config-signers]` | Follow a Linux Audit log. |
| `query` | `journal view [--since T] [--until T] [--pid N] [--image] [--process-guid] [--path] [--package] [--remote-ip] [--rule]` | Views: `all`, `downloads`, `installs`, `software_changes`, `installer_failures`, `executions`, `outbound`, `files`, `integrity`, `jobs`, `advisories`, `malware`, `controls`, `posture`, `protection`, `application_control`, `scripts`, `retention`, `gaps`, `detections`, `alerts`. |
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
| `control-plan` | `item output --signers file --config file [--evidence file --guest-plan file]` | Write a plan for one setting. |
| `control-apply` | `plan --approve SHA256 --signers file --config file [--evidence file --guest-plan file]` | Apply a signed plan (elevated). |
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

### Log expiry (experimental, not for use)

`retention-prepare vault output --first N --checkpoint-signers file [--limit N] [--days N]`, `retention-apply journal package --approve SHA256`, `retention-restore journal vault --first N --approve SHA256`, `retention-reindex journal vault --first N --approve SHA256`.
