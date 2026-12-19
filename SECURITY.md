# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1 (pre-release) | Yes. This is the only version, and it is not a stable release. |

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub: open this repository's **Security** tab and choose **Report a vulnerability**. Only the maintainers can read such a report.

Include the version or commit, the platform (Windows or Linux), the steps to reproduce, and what you expected to happen. You will get an acknowledgement; this is a volunteer project, so no response time is promised yet.

## What is in scope

wardbook can run with high privileges (administrator on Windows, root on Linux) and can change machine settings. Treat these as in scope:

- Any way for unprivileged or untrusted input to make wardbook run code, write or delete files, or change settings it was not asked to change. Untrusted input includes event payloads, log lines, file names, configuration files, snapshots read by the panel, and output of external tools.
- Path handling mistakes: traversal, links or junctions followed into protected locations, writes outside the intended folders.
- Weaknesses in how wardbook verifies files, digests, signatures or its own evidence records (for example, a way to alter stored evidence without detection).
- A control change that cannot be rolled back, or a rollback that leaves the machine less protected than before.
- Collecting data from events beyond the documented fields.
- Weak permissions on files, services or scheduled tasks that wardbook creates.
- The panel (`panel/app/panel.html`) executing or leaking data from a hostile snapshot.

## What is out of scope

- Attacks that need the attacker to already have the privileges wardbook runs with, unless wardbook makes them easier to hide or persist.
- Vulnerabilities in the external tools wardbook can call (see `THIRD_PARTY.md`); report those upstream.
- Limits that are already documented in `LIMITS.md` and `THREAT-MODEL.md`.
- Findings that only apply to unsupported or modified copies.
