# Installing wardbook on Windows

Two scripts in `deploy\windows`, run from an elevated **Windows PowerShell 5.1** (64-bit). Each prints every change before making it. `-WhatIf` runs every check for real and changes nothing; every refusal is decided in the checks phase, identically with and without `-WhatIf`. The release folder is an extracted source distribution, which carries the files listed in `MANIFEST.in`, or a copy of this repository. Copy it to an administrator-only folder first, for example a new folder under `%ProgramFiles%` (copy, do not move). The installer refuses a release folder that a normal user could change, or whose parents one could change, and prints the commands to copy it.

## Order: test VM first

1. In the VM, install Python 3.11+ (64-bit, for all users, under `C:\Program Files`). Turn on System Protection. Take a VM snapshot.
2. `Checkpoint-Computer -Description 'Before wardbook install'`, then `Get-ComputerRestorePoint` gives the sequence number `N`.
3. `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$release\deploy\windows\Install-Wardbook.ps1" -Source $release -Python 'C:\Program Files\Python313\python.exe' -WhatIf`
4. Run the same command again without `-WhatIf` and with `-RestorePointSequence N`.
5. Make the configuration, its signature and the signers file (below), then register: run the `Manage-WardbookService.ps1` command the installer printed, with `-WhatIf` first. Or rerun the installer with `-Upgrade -RestorePointSequence N -Start`.
6. Test the undo: `...\Uninstall-Wardbook.ps1 -WhatIf`, then with `-RestorePointSequence N`. Check that the journal and configuration are still there, then that the code, service, shortcut and panel folder are gone. Run a fresh install again: it must keep the journal and configuration and say so. Restore the snapshot and repeat with `-RemoveData`.

## Then the real PC

Repeat steps 2 to 5 with the same release, after it has passed in the VM. Make a new restore point for each run. Keep the release folder, because the uninstaller in it, or the copy under `%ProgramFiles%\Wardbook\scripts`, is the undo.

## Before anything changes

- Release folder: the folder, `wardbook\` (whole tree), `panel\app`, `deploy\windows`, every file copied from them, and every parent folder must not be modifiable by a non-administrator. Each source file's SHA-256 is taken then, stored in `install-record.json` (`source_files`), and compared with every installed copy at the end.
- Base Python: the whole installation tree and its parents, before it is first run, and every `.pth` file in its `Lib\site-packages`, read as Python's `site` reads it: an `import` line or a missing path is refused, and every folder or file a line adds must pass the same check wherever it is. The installer also runs the base interpreter only with `-I -S -B`. Both are needed: `-S` keeps `site` (and so any `.pth` or `sitecustomize.py`) out of the installer's own elevated runs, and the `.pth` check refuses an installation whose ordinary start, in any later elevated use, would load code from outside the checked trees.
- Parents of the code, data and panel folders: no one but SYSTEM, Administrators and TrustedInstaller may delete, rename or re-permission entries in them.
- Existing targets: a fresh install stops if the code folder, the panel folder or the shortcut already exists. A normal user can create folders in `%ProgramData%`, so nothing is ever adopted. Existing data, config and journal folders from an earlier install are kept only if each is a plain folder (not a link or junction) owned by Administrators or SYSTEM, with exactly the entries below, and with parents a non-administrator cannot modify. Their contents are never changed, and their permissions only in one place: the entry earlier versions gave the service on the data folder is removed (asked first under -Confirm), and the output says the data was kept. `-Upgrade` applies the same check to every existing folder.
- Shortcut location: the all-users Start Menu `Programs` folder, what a new file there inherits, and its parents must not be modifiable by a non-administrator. If they are, the shortcut is skipped, not the install, and the output gives the reason and the launcher's path (`%ProgramFiles%\Wardbook\scripts\Open-WardbookPanel.cmd`).
- Child processes (`python`, `sc.exe`) run by full path with a minimal environment that inherits nothing from the caller. `PSModulePath` is set to the system module folders before any module loads.

## What is created

| Path | Permissions (owner Administrators, nothing inherited) |
|---|---|
| `%ProgramFiles%\Wardbook` and its `scripts` folder (venv, scripts, the launcher `Open-WardbookPanel.cmd`, `install-record.json`) | SYSTEM, Administrators full; Users and `NT SERVICE\WardbookAudit` read and execute |
| `%ProgramData%\Wardbook` | SYSTEM, Administrators full; no entry for the service (it opens config and journal by full path); the read-and-list entry earlier versions wrote is removed by the next install or upgrade |
| `...\Wardbook\config` | SYSTEM, Administrators full; the service reads |
| `...\Wardbook\journal` (initialized: `identity.json`, `writer.lock`) | SYSTEM, Administrators full; the service modifies |
| `%ProgramData%\WardbookPanel` | SYSTEM, Administrators full; Users read and execute; the service: read and execute plus create files on the folder itself (no delete, no delete-child), and modify on files through an inherit-only entry |
| `panel.html` in that folder (it loads `snapshot.js` as its sibling) | SYSTEM, Administrators full; Users read and execute. The service cannot change it. |
| All-users Start Menu `Wardbook Panel.lnk`, pointing to the launcher in `scripts` | inherited from the Start Menu, created only where no normal user can modify it |

The launcher is not put in the panel folder. The service may create files of any name there (it must, to write `snapshot.js`), so the owner is never sent to that folder to choose a file to run. The installed launcher is generated from `panel\app\Open-WardbookPanel.cmd`: three exact lines are replaced so that it opens `panel.html` in the panel folder by the absolute path fixed at install time. A panel folder path containing `%` or a non-ASCII character is refused. The release copy is unchanged and, in a development tree, still opens the page next to itself.

Each folder is created with its access list already set, then read back and compared before it is recorded. A folder that is not the one just created is neither used nor recorded. The code is a `--without-pip` virtual environment (no `.pth` files) holding the package's `.py` files, no bytecode; the service runs `python -I -B`. The service's entries are written by SID through .NET, which needs no name lookup and so works before the service is registered (`icacls` does not: see `resident-service.md`). The service is registered only when `wardbook.toml`, `wardbook.toml.sig` and `allowed_signers` are all present, and started only with `-Start`.

## The notifier's sign-in task

When the signed configuration names `[panel] owner_account`, the installer registers one task, `\Wardbook Notifier`, for that local account. It reads the configuration, signature included, with the release's own code. The task runs `venv\Scripts\pythonw.exe -I -B -m wardbook notifier --feed "<panel folder>"` with the account's own limited token, only while that account is signed in. No password is stored.

- **Start and restart:** at sign-in, and from the moment of registration. Both triggers repeat every minute without an end, and a start is dropped while the notifier runs. So a notifier that ended, with exit code 1 or any other way, is back within about a minute. To keep it off, disable the task in Task Scheduler; an upgrade keeps it disabled.
- **Read back:** account, run level, triggers, action and settings are compared with what was written. If they differ, the task is removed again and the run stops with the differences.
- **Name taken:** a task of that name that is not in the install record, or that differs from wardbook's own definition, is refused by name before anything is changed.
- **Upgrade:** the notifier is stopped and the task removed before the environment is replaced, and the task is made again at the end. If the run fails in between, the output says that the task is missing; the next `-Upgrade` makes it.
- **Undo:** the uninstaller first stops the notifier, removes the task and reads back that it is gone.

Limit: with User Account Control off, or for the built-in Administrator account, Windows ignores the run level. The notifier then refuses to start, once a minute.

## Install record

`install-record.json` is written as soon as the code folder exists, before any other change, with `state` `in-progress` and every path the run means to create marked `planned`. Each step then updates it, and the last one sets `state` to `complete`. After a run that stopped part-way, the uninstaller removes what the record lists. A planned path outside the code folder that exists is removed only if Administrators, SYSTEM or TrustedInstaller own it. `-Upgrade` accepts an in-progress record, checks what exists like any other target, initializes an empty journal folder that run created, and finishes. The one step before the record exists is creating the code folder itself; if that read-back or the first record write fails, the output says to remove the folder by hand.

## Undo

`Uninstall-Wardbook.ps1` follows `install-record.json`: it removes the notifier's sign-in task, the service (through `Manage-WardbookService.ps1`), the shortcut, the panel folder and the code. It keeps the journal, configuration and signers, and prints where they are; a later fresh install checks and keeps them. `-RemoveData` removes them after you type the journal path. It refuses unrecorded files, unknown files in those folders, and links. After a failed install, the printed command undoes what the record lists.

## Upgrade

`-Upgrade`, with the service stopped, builds a new environment beside the old one, swaps them, and replaces the scripts, panel files and shortcut. All three environment paths are recorded before anything moves. If the swap fails after the first move, the old environment is moved back. If that fails too, the output lists what exists and gives the `Rename-Item` commands to restore it. The next `-Upgrade` recognises `venv.staging` and `venv.previous`, checks that they are recorded, link-free and administrator-only, and then removes or restores them. It never replaces or deletes the journal, configuration, signature, signers, folder permissions or service registration. Registration (`Manage-WardbookService.ps1 -Action Register`) runs every permission check even when the service is already registered.

## Not automated, on purpose

The configuration, its signing and the keys belong to the owner (`resident-service.md`, `windows-controls.md`). A script that wrote or signed them would let whoever runs it choose what the service trusts. Copy (do not move) the three files into `config` from an elevated prompt. Keep private keys off the PC.

## UNVERIFIED (not confirmed in Microsoft documentation)

- `Get-ScheduledTask` reports a missing task with the error category `ObjectNotFound` (any other failure stops the run).
- `Export-ScheduledTask` gives a definition back as it was registered, apart from registration facts, defaults and the form of the account name (the read-back refuses anything else).
- An administrator may register an `InteractiveToken` task for another local account without its password.
- The repetition of the registration trigger runs until the next restart of Windows, and a start without a signed-in account has no effect.
- Ending the environment's `pythonw.exe` also ends the base interpreter it started, and passes its exit code on.
- The virtual account is in Users (not relied on: it is granted by SID).
- The service needs no entry on the data folder: seen on the test machine, also for a start by Windows at boot. UNVERIFIED: a journal rotation, and a machine whose policy takes "Bypass traverse checking" from services.
- An elevated administrator may set Administrators as owner at creation (read-back catches a refusal).
- Files made by the elevated `venv` step are owned by Administrators (checked afterwards).
- `WScript.Shell` `CreateShortcut` is documented only on legacy pages.
- Copied files take the folder's inherited permissions; moved files keep their own.
- The uninstaller can delete its own copy while running.
- Importing modules with `$WhatIfPreference = $false` in a child scope keeps them loaded and silences "Set Alias".
- Setting `$env:PSModulePath` inside the running script governs later module discovery in that session (the modules are also imported by full path, so the cmdlets used come from the system folders either way).
- Replacing `snapshot.js` (`os.replace`) needs only create-files on the folder and delete on the two files, not delete-child. This was tested unelevated with an ordinary account holding the panel entries; not yet run as the service.
- The `venv` step and journal initialization need no environment variable beyond `SystemRoot`, `windir`, `SystemDrive`, `ComSpec` and `PATH` (the `venv` step was tested unelevated with that environment).
- `python -I -S -B -m venv` makes a working environment (reported working by the reviewer; the environment it makes is checked afterwards either way).
- `[project] license = "Apache-2.0"` and `[project] license-files` need setuptools 77 or newer, so that is the declared minimum. Not confirmed with a real build here (setuptools is not installed).
- `CreateDirectory(path, security)` returns without error when the folder already exists, which is why every new folder is read back before it is recorded.
