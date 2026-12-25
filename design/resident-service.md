# Local service operation

The resident process runs one thread for each selected native source and one scheduler thread when jobs are configured. The journal serializes publications. Each source can catch up from its own committed position. The service opens no network listener. The journal directory is readable only by administrators, SYSTEM and the service identity (root and `wardbook` on Linux), because any account that can open `writer.lock` or a segment can hold it and freeze recording and verification. The owner therefore runs the query and status commands from an elevated prompt (`sudo` on Linux).

## Signed selection

Start from the example `wardbook.toml` in the repository. Change `profile = "fixture"` to `profile = "windows"` (or `"linux"`), leave the other lines as they are, and add the tables below at the end. On Windows also add the `[panel]` table ([below](#panel-output-directory-windows)); without it the panel has no data. For alerts add the `[alerts]` table ([below](#alerts-windows)). Sign the complete document. Install its allowed-signers file under separate administrative control. Source names must also be present in the top-level source allowlist. The service loads one revision at startup. Stop and restart it to select a newly signed revision.

```toml
[service]
poll_seconds = 30

[service.sources.security]
epoch = "endpoint-a.security.1"

[service.sources.defender]
epoch = "endpoint-a.defender.1"

[service.sources.msi]
epoch = "endpoint-a.application.1"

[service.sources.codeintegrity]
epoch = "endpoint-a.codeintegrity.1"
```

Add `[service.sources.sysmon]` only if Sysmon is installed; a source that is missing keeps the service status unhealthy.

Use the following source tables on Linux with its profile instead. Supply the actual log offset, including changes across daylight-saving intervals.

```toml
[service.sources.auditd]
epoch = "endpoint-b.audit.1"
path = "/var/log/audit/audit.log"

[service.sources.dpkg]
epoch = "endpoint-b.dpkg.1"
path = "/var/log/dpkg.log"
utc_offset = "+00:00"
```

Windows subscriptions resume from sealed native bookmarks. Linux file cursors contain file identity, byte offset, complete-line count, the source generation and a digest of the last consumed line suffix. A replacement, shrink or rewritten tail produces a gap entry naming what was detected, and collection continues in the current file without operator action. A file that was renamed or unlinked is first read to its end through the open handle. The collector then lists the numbered copies (`audit.log.1`, `audit.log.2`, …, `dpkg.log.1`), finds the file it was reading among them by device and inode, and reads every newer copy, oldest first, before the current file; a restart does the same from the cursor's file. Each switch is a gap entry with `continuity` `established`, or `unknown` with the number of `candidates` seen when the file read is not among the copies (for example compressed). Compressed copies are not read. The continuation uses an automatically derived generation of the signed epoch (`EPOCH:g1`, `EPOCH:g2`, …), so its native keys cannot collide with the previous file's line numbers. Replay a retained older file under the signed epoch (generation 0) or under the derived generation it was collected in. An edit farther back in a file can escape this check. A file that disappears is a gap; the collector retries with back-off and treats the next file at that path as a new generation.

On Windows a log clear is detected four ways: the clear event itself (Security 1102 in Security; System 104 naming the cleared channel, read through a second selection on the System channel), a saved bookmark that the channel refuses (Windows errors 1168, 15011, 15012), a record ID that does not increase, and at start a bookmarked record that no longer holds the same event. Each bookmark entry stores the last record read on the source's own channel (`record`), its creation time (`record_time`) and the SHA-256 of its rendering (`record_sha256`). At start the collector reads that record again; if it is gone, unreadable or different, the log was cleared or replaced while the collector was not running (possibly regrown past the saved ID). That is a `source_log_cleared` gap, and the channel is read from its oldest retained record, so a retained 1102 or 104 is collected. A bookmark saved before this check existed has no time or digest and so produces one such gap at the first start. Each records a gap and continues under the next derived generation. Sysmon service state (4), configuration change (16) and error (255), and auditd `CONFIG_CHANGE` and `DAEMON_END` records are journaled as coverage gaps. A subscription that loses its bookmark restarts from the oldest retained record, so records retained across that point appear again under the new generation.

A Windows event with a raw control character, a NUL or a lone UTF-16 surrogate is still decoded: those characters are shielded from the XML parser and restored in the field values. A rendering above `max_input_bytes` (but under the 4 MiB memory cap) is still decoded too; it carries `input_bytes`, `input_sha256` and `input` in `abnormal`. An `image`, `path`, Defender `setting` or MSI `package`/`version` that contains `?` or `://` (paths only), exceeds 2048 characters, contains control characters or is not valid UTF-8 is kept under its normal class: it is stored escaped, with `\\` for a backslash and `\x{HEX}` for any other non-printable character, cut on a whole escape at 1024 characters, with `<field>_bytes`, `<field>_sha256` and `abnormal` naming the field. Two different values can share the stored text only when they differ after the cut; the digest tells them apart, and a correlated `related_process` carries `image_sha256`, `image_bytes` and `abnormal` with the image. Only an event that still cannot be decoded (malformed XML, a rendering over the 4 MiB cap, a missing required field, an oversized log line) becomes an `input_rejected` gap entry. It keeps the channel, native record ID, time and event ID where they can be read, plus the byte length, the SHA-256 of the raw bytes and the reason. Collection continues and the bookmark or cursor advances past it.

Each component runs independently. An exception in one component is recorded with its type and message as a `component_failed` (or `collector_unavailable`) gap entry and in the status file, and that component alone retries with back-off of up to five minutes. If the journal refuses the entry, the component still retries: the status file shows its failure, a component named `journal` is `degraded` there with the number of entries not journaled and the reason, and the entries are journaled, with their original times, once the journal accepts writes again. Entries still refused at a stop are lost; the last status file gives their number. A stop writes phase `stopping` to the status file first, because Windows gives services only about 5 seconds at shutdown. Stop and shutdown wait at most 20 seconds for components; any still running are named in `forced_stop` in the status file and the `service_stopped` entry. Stop requests let a current journal publication finish. An interrupted external worker can leave an open intent for reconciliation.

## Alerts (Windows)

Alerts are off until the signed configuration turns them on:

```toml
[alerts]
enabled = true
```

The service then evaluates the rules once a minute, over the sources you selected. Alerts only report. Optional keys in the same table:

- `disabled_rules`: a list of rule names to leave out, spelled as the alerts show them.
- `developer_zone`: one folder with programs you build yourself, not Downloads, Desktop or Temp.
- `policy_ids`: a list of App Control policy IDs.
- `intelligence_max_days`, `update_max_days`: how many days old Defender's signatures and the last Windows update may be, 1 to 3650. They need a posture job or `check-posture` ([posture.md](posture.md)), which measures the age.
- `notify_quiet_until` (a date, `YYYY-MM-DD`), `notify_high_per_hour` (1 to 20), `critical_repeat_minutes` (15 to 1440): how often the desktop notifier speaks up. In the first 7 days after the journal is made it shows only critical alerts and components that stopped reporting; `notify_quiet_until` changes that date. The installer sets the notifier up only when `[panel]` names an `owner_account`; on an existing install run it again with `-Upgrade`.

## Evidence limits

- **MSI outcomes are claims.** The Application log accepts classic events from ordinary local writers, so anyone can write an event that names the `MsiInstaller` source. Installer evidence therefore has basis `reported`, not `observed`. The record keeps what the event XML says about its writer: `writer_sid` (Security UserID, supplied by the writer through `ReportEvent`), `writer_pid` (Execution ProcessID, where Windows records it) and `provider_form` (`classic` without a provider GUID, the expected form for the genuine source; `manifest` when a GUID is present). None of these authenticates the writer. Corroborate installs with inventory snapshots or Security 4688 process starts of `msiexec.exe`.
- **Download origins are written by the downloader.** The Sysmon 15 `origin_host` comes from the `HostUrl` line of a Zone.Identifier stream, which the downloading program writes itself. Any program can omit it, forge it or write it for a file it did not download. The view marks these `possible_download` with basis `inferred`.
- Defender 5001, 5010 and 5012 (protection disabled), 5007 (configuration changed, including exclusions; `exclusion` is set when the new value is under `Exclusions`) and 5013 (tamper protection blocked a change) each produce a detection verdict.

## Entry points

If you used `Install-Wardbook.ps1`, skip the installation in this section: it is for an installation by hand. The installer makes no `wardbook` command. Wherever this page writes `wardbook`, use `& "$env:ProgramFiles\Wardbook\venv\Scripts\python.exe" -I -B -m wardbook` from an elevated prompt.

Install the project in a protected virtual environment using `python -m pip install .` from its root (not an editable install). Use an initialized private journal directory. Keep the runtime, local TOML, trust file and release directories outside locations writable by the service identity. Grant that identity journal write access, read access to selected sources and only the repository/credential access required for its jobs.

```text
wardbook serve JOURNAL --config CONFIG --config-signers ALLOWED_SIGNERS
wardbook service-status JOURNAL
wardbook query JOURNAL gaps
```

The status command reads a local heartbeat file containing the process ID, signed configuration digest and per-component state with the last failure. `heartbeat_current` is true only when the heartbeat is under 45 seconds old, the phase is `running` and every component is in a working state (`reading`, `running`, `anchored` or `awaiting_signature`). Any other component is listed in `unhealthy_components`. Heartbeat age comes from wall-clock time. A stale file can survive a crash. Use the OS service manager to establish whether the process is actually running. The journal records service start/stop and gap events. Prolonged source failures back off to one retry per five minutes. A corrupted or unwritable journal can also prevent that diagnostic from being committed; the status file then says so.

The service reads and verifies the whole journal when it starts and keeps the verified chain tip, every evidence key and the size and modification time of each segment in memory. An append after that lists the journal folder and reads only segments other processes added. A segment that is missing or whose size or time changed, or a changed journal identity, causes a full read before anything is written, and a broken chain is refused. An edit of an old segment that keeps both size and time, or on Windows one made through another hard link or a handle still open, is not noticed by an append. The full chain check of the panel (first two minutes after the start, then every six hours) and the next service start find it. Without `[panel]` only the next start, a delivery pass or `wardbook verify` does. The kept keys take memory that grows with the journal.

## Windows 11 Pro

The registration script targets the native Service Control Manager with the fixed service name `WardbookAudit` and virtual identity `NT SERVICE\WardbookAudit`. The executable is the chosen protected environment's `python.exe` with isolated mode. The SCM entry point implements start, stop, shutdown and pending-state reporting. Supply read access to the chosen Event Log channels through their administrator-managed permissions. The runtime grants no channel privileges. [SCM service entry point](https://learn.microsoft.com/en-us/windows/win32/services/service-servicemain-function) · [Registration and removal script](../deploy/windows/Manage-WardbookService.ps1)

Do not install under a new folder directly below `C:\`. A default `C:\` lets Authenticated Users create folders and gives every new subfolder an inherited Modify entry for them. A normal user could then alter `pyvenv.cfg` or site-packages and run code as the service, or replace `allowed_signers` and sign their own configuration. Put code under `%ProgramFiles%`, which inherits administrator-only write access. Put configuration and the journal under `%ProgramData%\Wardbook` with inheritance removed. `Install-Wardbook.ps1` does all of this ([install.md](install.md)). By hand, the order is: make the folders administrator-only, register, then grant the service. `icacls` resolves `*S-1-5-80-…` only once the service is registered and fails with error 1332 before. The commands below give exactly the entries the installer sets, so a later installer run accepts the folders. For example, from an elevated prompt:

```powershell
# 1. Before registration: administrator-only folders and an initialized journal.
$data = "$env:ProgramData\Wardbook"
New-Item -ItemType Directory $data, "$data\config", "$data\journal"
foreach ($dir in $data, "$data\config", "$data\journal") {
    icacls $dir /inheritancelevel:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
}
& "$env:ProgramFiles\Wardbook\venv\Scripts\python.exe" -I -B -c 'import sys,pathlib;from wardbook import journal;journal.init_files(pathlib.Path(sys.argv[1]))' "$data\journal"
# Copy (do not move) wardbook.toml, wardbook.toml.sig and allowed_signers into "$data\config".
```

2. Register (registration checks permissions only and accepts administrator-only folders):

```powershell
$servicePaths = @{
    Python = "$env:ProgramFiles\Wardbook\venv\Scripts\python.exe"
    Journal = "$env:ProgramData\Wardbook\journal"
    Config = "$env:ProgramData\Wardbook\config\wardbook.toml"
    ConfigSigners = "$env:ProgramData\Wardbook\config\allowed_signers"
    # PanelDirectory = "$env:ProgramData\WardbookPanel"  # only with a [panel] table; see Panel output directory
}
.\deploy\windows\Manage-WardbookService.ps1 -Action Register @servicePaths -WhatIf
.\deploy\windows\Manage-WardbookService.ps1 -Action Register @servicePaths -RestorePointSequence $preChangePoint
```

3. After registration: grant `NT SERVICE\WardbookAudit` (by SID) what it needs, add it to Event Log Readers, switch the start type, then start it.

```powershell
$svc = '*S-1-5-80-4201870738-1073500246-956226938-4047545481-1602554977'
# no entry on $data itself: the service opens config and journal by full path
icacls "$data\config" /grant "${svc}:(OI)(CI)RX"     # read the configuration, its signature and the signers
icacls "$data\journal" /grant "${svc}:(OI)(CI)M"     # the only folder it writes
Add-LocalGroupMember -SID 'S-1-5-32-573' -Member $svc.TrimStart('*')   # Event Log Readers: read access to the Security log
Set-Service -Name WardbookAudit -StartupType Automatic   # registered Manual; switched only after the membership
Start-Service WardbookAudit
Get-Service WardbookAudit
```

Registration first checks permissions and refuses with the failing path, the principal and its rights. It changes no ACL. The interpreter's virtual environment, the base installation named by `pyvenv.cfg`, the installed package and every file and folder inside them must be owned by and writable only by SYSTEM, Administrators or TrustedInstaller. The same applies to the configuration, its signature, the signers file and their folder. Each `.pth` line in site-packages is read as Python's `site` module reads it: `#` and blank lines are skipped; a line starting `import ` or `import<TAB>` is code run at every start and is refused; any other line is joined to site-packages, so an absolute line stays absolute. Every directory or file a line adds must pass the same check wherever it is, and a line naming a missing path, a drive-relative path (`D:foo`) or a network path is refused. Each parent of these paths up to the drive root must not let anyone else delete, rename or re-permission entries, and none may be a link or junction. The journal tree may additionally be written by `NT SERVICE\WardbookAudit`, and no one else may read, list, execute or write anything in it. Inherited entries count; `CREATOR OWNER` entries are ignored because only an allowed writer can create objects there, and an `OWNER RIGHTS` entry is ignored because it reaches only the object's owner, who must already be an allowed one (Python gives a folder it makes with mode `0o700` a protected list of `OWNER RIGHTS`, SYSTEM and Administrators, which has no entry for the service. Wardbook therefore makes the folders that belong to the journal, such as `journal\service-state`, without a mode, so that they inherit the journal's rule. The list remains on the scheduler's temporary `worker-` and `restore-` folders in `journal\jobs-state`, which only their creator uses, and on folders an earlier version made, which are not changed). Registration then sets SCM failure actions: restart after one minute, one minute, then five minutes, reset after a day. It also enables failure actions for a nonzero exit, so a failed coordinator (exit code 1064) restarts. A requested stop that had to be forced exits 0 and is reported in the status file instead.

Registration sets the start type Manual and leaves the newly created service stopped: Windows must not start it at a restart before it is a member of Event Log Readers. Step 3 above switches it to Automatic after the membership. On removal, supply the same paths and an available pre-change restore point. The script compares the registered command and account before stopping and deleting the definition. Existing unrelated definitions are refused. The data directory, evidence, trust files, operator-provisioned ACLs and repositories remain under their respective owners.

```powershell
.\deploy\windows\Manage-WardbookService.ps1 -Action Remove @servicePaths -RestorePointSequence $preRemovalPoint
```

Seen on the Windows test machine:
- **Channel access.** Service logons may read every channel the service reads except Security, whose access list names only SYSTEM, Administrators and Event Log Readers. That is why the installer adds the service to Event Log Readers. The Sysmon and PowerShell 7 channels were not installed there, so their lists are unverified.
- **A held status file.** When another program holds `status.json` open, Windows refuses the service's replace with error 5 (access denied), not only with 32 (sharing violation). The service treats both as in use (`codec.IN_USE = (5, 32)`), retries, and tolerates the refusal for 60 seconds while it runs.
- **Service control manager events.** The service control manager logs 7023 and 7031 when the service stops itself, and 7039 at every start. It logged no 7036 on the build tested.

## Panel output directory (Windows)

The control panel (`panel.html`) runs as the owner's normal account and cannot read the journal. When the signed configuration has a `[panel]` table, the service writes a summary, `snapshot.js`, into that folder every 10 seconds, in the form `panel/SNAPSHOT.md` defines. The table is accepted only with the Windows profile; the directory must be a plain absolute local path below a drive root, and `interval_seconds` must be 10, the cadence the panel's thresholds assume.

```toml
[panel]
directory = 'C:\ProgramData\WardbookPanel'
interval_seconds = 10
```

To show account facts too, add `owner_account = 'your-account-name'` to this table. Every local account can read what the panel shows.

An administrator creates the folder before starting the service. Keep it outside the journal and outside `%ProgramData%\Wardbook` (whose closed ACL would stop the owner browsing to it), and remove inherited entries. Its permissions, in words:

- Owner: Administrators or SYSTEM.
- SYSTEM and Administrators: full control. The service and registration also accept TrustedInstaller here, but `Install-Wardbook.ps1` accepts an existing folder only with exactly the entries it sets itself.
- `NT SERVICE\WardbookAudit`: on the folder itself only read and execute plus create files (`0x1200AB`), with no delete, delete-child, add-subfolder, write-attributes or permission right, so it cannot rename or replace the folder. On files, through an inherit-only entry (`(OI)(IO)`), modify (`0x1301BF`). The files it creates are its own to write, rename and delete: it creates a temporary `.snapshot-*.tmp`, writes it, and replaces `snapshot.js` with it. `panel.html` carries its own protected entries without the service, so it cannot change it.
- Users: read and execute, on the folder and inherited by files, so the owner's account can read `snapshot.js` and open the page.
- No one else: no write, append, delete, delete-child, change-permissions or take-ownership right on the folder or inherited by its files. `CREATOR OWNER` entries are ignored, as elsewhere.
- Each parent up to the drive root must not let anyone else delete, rename or re-permission entries, and neither the folder nor a parent may be a link or junction.

```powershell
# Before registration (normal users can create folders in %ProgramData%: if WardbookPanel already exists, find out who made it, do not reuse it).
$panel = "$env:ProgramData\WardbookPanel"
New-Item -ItemType Directory $panel
icacls $panel /inheritancelevel:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'
# After registration (icacls cannot resolve the service SID before): the folder entry, then the inherit-only file entry.
$svc = '*S-1-5-80-4201870738-1073500246-956226938-4047545481-1602554977'
icacls $panel /grant "${svc}:(RD,REA,X,RA,RC,S,WD)"
icacls $panel /grant "${svc}:(OI)(IO)M"
```

The administrator then copies `panel.html` into the folder from the installed release (`panel\app`), with protected entries that leave out the service (SYSTEM and Administrators full, Users read and execute). The page stays in this folder because it loads `snapshot.js` as its sibling. The launcher does NOT go here: the service may create files of any name in this folder, so the owner must not be sent here to pick a file to run. `Install-Wardbook.ps1` writes the launcher to `%ProgramFiles%\Wardbook\scripts\Open-WardbookPanel.cmd`, generated from `panel\app\Open-WardbookPanel.cmd` so that it opens this folder's `panel.html` by absolute path, and points the Start Menu shortcut there. By hand, put the same edited copy in an administrator-only folder. The Python package does not carry these files yet. The launcher needs no elevation, network or server.

The folder is checked, never modified. Before its first write the service verifies the points above: the folder exists, is a plain directory outside the journal, has a trusted owner, gives no non-administrative principal other than the service identity a write-type right (inherited entries count), has parents that resist replacement, and lets Users read the folder and the files created in it. This is the control helper's `protected()` check with the service identity added as an allowed writer, plus the read check. If any point fails, the service writes nothing. It reports the reason in `service-status` as the unhealthy component `panel`, journals one `panel_unavailable` gap entry, and repeats the check at most once a minute until it passes. The service never creates the folder and never changes a permission. Registration runs the same check when given `-PanelDirectory`, and refuses when the configuration has a `[panel]` table but the parameter is missing.

Each write goes to a temporary `.snapshot-*.tmp` file in the folder, is flushed, and then atomically replaces `snapshot.js`. If a browser holds the old file open and the replace fails, the previous file stays. The failure is counted in the `panel` component's reason and retried on the next cycle; the panel sees the snapshot's age grow. The snapshot `sequence` and the last 30 writes are kept in `service-state\snapshot-state.json` in the journal. The writer reads the whole journal once when it starts, and after that only the segments committed since its previous cycle. A failing writer never stops the collectors.

To test on a guest without the service, write one snapshot through the same code path and the same folder check:

```text
wardbook write-snapshot JOURNAL --config CONFIG --config-signers ALLOWED_SIGNERS --output PANEL_FOLDER
```

It needs the service status file, and it refuses while the service runs, because the service holds the service-state lock.

## Ubuntu

Unpack the release as a normal user, not as root. The 0.1.0 file was built on Windows and marks its files as writable by everyone; `tar` run by root keeps that. If you must unpack as root, use `tar --no-same-permissions` with `umask 022`.

The unit expects a dedicated existing `wardbook` account, an environment under `/opt/wardbook/venv`, configuration and signers under `/etc/wardbook` and an initialized journal under `/var/lib/wardbook/journal`. It restricts filesystem writes to the working state and private temporary directory. Add an administrator-owned unit drop-in with specific `ReadWritePaths=` entries for approved mounted backup repositories. Provision source read permissions separately. auditd writes `/var/log/audit/audit.log` readable by root only unless `log_group` is set: put `log_group = wardbook` in `/etc/audit/auditd.conf` and restart auditd before registering. Take the volume/configuration snapshot required by the deployment plan before registering the unit. [Unit definition](../deploy/linux/wardbook-audit.service) · [Registration and removal script](../deploy/linux/manage-service.sh)

Registration names the sources it will read and refuses unless these checks pass:
- The `wardbook` user can read each named source's default log.
- The environment, the resolved interpreter and its standard library, the package, `/etc/wardbook` and its files are owned by root and are not writable by group (unless the group is root) or others, with no extended ACLs. The standard library is located from the interpreter path and checked before the interpreter is first run; the interpreter must then report the same location.
- Each `.pth` line in site-packages is read as Python reads it; an `import` line, or a line naming a missing path, is refused, and every path a line adds passes the checks above.
- `/var/lib/wardbook` and the journal tree are owned by root or `wardbook` and closed to other writers. Nothing in the journal tree grants any group or other permission (mode `go=`), so only root and `wardbook` can read it.
- Every parent directory up to `/` passes the same check.

The script checks only; it changes no ownership or mode.

```sh
sudo sh deploy/linux/manage-service.sh register auditd dpkg
sudo systemctl start wardbook-audit.service
systemctl status wardbook-audit.service
sudo sh deploy/linux/manage-service.sh remove
```

Removal checks the installed unit against the supplied release, disables and stops it, removes the matching unit and reloads systemd. Keep the release used for installation. Review and reverse separately owned account, ACL and drop-in changes from their saved prior states.
