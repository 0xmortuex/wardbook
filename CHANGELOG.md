# Changelog

## 0.1.0

First release, for experienced users. What has been tried and what is experimental: see the [README](README.md).

- Hash-chained journal of Windows security, Defender, installer and Code Integrity events, with a separate verifier that can sign checkpoints (experimental between two machines).
- Windows service, installer, update and uninstaller.
- Local, read-only panel and a sign-in notifier.
- Report-only alerts, App Control audit report and outbound allow-list proposals.
- 39 Windows settings, each changed by a signed plan with a recorded rollback.
- `defender-restore`: put one quarantined file back into a trusted folder.

Removed before this release: the four `retention-*` commands. A review found design weaknesses in them. A journal that holds an expired range is now refused, and no command deletes old records.
