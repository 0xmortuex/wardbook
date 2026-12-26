# Changelog

## 0.1.1

- **Store apps are listed again.** Two versions of one shared package, which is normal on Windows, made the whole list `unavailable`. They are now one entry that names every version.
- The package inventory starts Windows PowerShell from the Windows system folder, with a reduced environment and only Windows' own modules. Before, a module planted in the user's own folders could have run in it, with administrator rights if the command was started with them.
- The uninstaller refuses to start from inside a folder it is going to remove. Before, it stopped half-way.
- The recovery card gives its commands with the full path of the installed Python, and says that wardbook's rollback of both settings has been run in a test machine.
- The files in the package are no longer marked as writable by everyone. This matters when `tar` runs as root on Linux.

## 0.1.0

First release, for experienced users. What has been tried and what is experimental: see the [README](README.md).

- Hash-chained journal of Windows security, Defender, installer and Code Integrity events, with a separate verifier that can sign checkpoints (experimental between two machines).
- Windows service, installer, update and uninstaller.
- Local, read-only panel and a sign-in notifier.
- Report-only alerts, App Control audit report and outbound allow-list proposals.
- 39 Windows settings, each changed by a signed plan with a recorded rollback.
- `defender-restore`: put one quarantined file back into a trusted folder.

Removed before this release: the four `retention-*` commands. A review found design weaknesses in them. A journal that holds an expired range is now refused, and no command deletes old records.
