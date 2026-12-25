# Scheduled workers

`run-due` reads the signed Wardbook configuration, takes the journal's scheduler lock, and dispatches jobs whose UTC interval has started. It runs jobs serially. A completed or failed attempt consumes its interval. After a long outage, it handles the current interval and records how many intermediate intervals were missed since the last recorded attempt. Each journal has its own schedule. The shipped fixture configuration selects no jobs.

## Provision a worker

The paths in the examples are placeholders. Use folders that only administrators can change, and do not create them directly under `C:\`, where a normal user can write. After `Install-Wardbook.ps1` there is no `wardbook` command: see [resident-service.md](resident-service.md#entry-points). Use a private copy of the configuration with `profile = "windows"` or `profile = "linux"`. Keep the distributed artifact SHA-256 pins in its `[pins]` table. Sign the exact TOML bytes with the configuration owner key in the `wardbook-config-v1` namespace. The trusted OpenSSH allowed-signers principal is `wardbook-owner`. Place the signature alongside the config as `<config>.sig`. Keep verifier tools, trusted signer files and version directories under independent operator control. The service account needs read access to the approved version directory and write access to its job state. On Windows a staged version directory inherits only the staging account's access, so a separate service account cannot read it until the operator grants it, for example `icacls <version-dir> /grant "<service account>:(OI)(CI)RX"`. Remove write access for everyday accounts where the deployment allows. The code directory that holds the `wardbook` package must not be writable by unprivileged users: the scheduler's child interpreter ignores bytecode caches there, but a planted sourceless `.pyc` or extension module would still load.

Run staging on the destination OS and architecture with a trusted local publisher verifier. Use a new version directory under an existing parent. For restic, obtain the platform archive, publisher checksum list, detached signature and trusted restic public keyring. For OSV-Scanner, obtain the binary, attestation bundle, reviewed signing workflow identity and expected source commit. The verifier must match the selected tool (`gpgv` for restic, `gh` for OSV). Pin the verifier executable's SHA-256 in `[pins]` under its file name, for example `"gpgv.exe" = "<digest>"`. Staging refuses an unpinned or mismatched verifier before running it, holds it against replacement on Windows while it runs, and runs it with a minimal environment whose home, `GNUPGHOME` and `GH_CONFIG_DIR` are an empty temporary directory. Proxy, `GH_*` and profile settings are not inherited. Only the verifier executable is pinned, not DLLs loaded from its directory. The restic signature must be detached: an attached signed message is refused. Stage the signed selection before adding the returned receipt digest to a job. [restic release verification](https://restic.readthedocs.io/en/stable/020_installation.html) · [GitHub attestation verification](https://cli.github.com/manual/gh_attestation_verify)

```powershell
$trust = @('--config', 'C:\Wardbook\local.toml', '--config-signers', 'C:\Trust\allowed_signers')
wardbook stage-worker backup C:\Incoming\restic_0.20.0_windows_amd64.zip C:\Wardbook\Versions\restic-0.20.0 --verifier C:\Trust\gpgv.exe --keyring C:\Trust\restic.gpg --checksums C:\Incoming\SHA256SUMS --signature C:\Incoming\SHA256SUMS.asc @trust
wardbook stage-worker advisories C:\Incoming\osv-scanner_windows_amd64.exe C:\Wardbook\Versions\osv-2.7.1 --verifier C:\Trust\gh.exe --bundle C:\Incoming\osv.bundle --workflow $reviewedWorkflow --source-commit $reviewedCommit @trust
```

Staging verifies the publisher evidence against the distributed artifact and records the executable digest separately. For restic the pinned primary key fingerprint is `CF8F18F2844575973F79D4E191A6868BD3F7A907`. The scheduler authenticates the receipt against the signed configuration, copies the executable into the job's private workspace, hashes that copy, runs that copy and removes it afterwards. On Windows the copy stays open with a handle that denies writers, renames and deletes from the hash until the job ends. On Linux the copy is protected only by its private directory. Protect the version directory from modification by ordinary users and the worker identity. Stage updates in a different directory, select their receipt in a newly signed configuration, and retain the old executable and signed configuration for rollback.

## Select jobs

These TOML examples show the fields for each job. Replace paths, identifiers, timestamps and digest placeholders with reviewed local values, then sign the final configuration. Each job needs a distinct name, an interval of at least 60 seconds and a timeout at most equal to its interval. Keep private jobs, snapshots and credentials outside public source control. Job paths must be plain absolute local paths. On Windows that means drive-letter paths only: UNC and device paths, alternate data streams, trailing dots or spaces, `.`, `..` or `...` components and reserved names such as `NUL` are refused. On Linux, paths under `/dev`, `/proc` and `/sys`, empty, `.` or `..` components and a trailing `/` are refused.

```toml
[jobs.documents]
kind = "backup"
interval_seconds = 86400
timeout_seconds = 7200
release_dir = 'C:\Wardbook\Versions\restic-0.20.0'
receipt_sha256 = "<stage-worker receipt digest>"
repository = 'R:\Backups\Wardbook'
repository_id = "<full ID of the provisioned restic repository>"
password_file = 'C:\WardbookSecrets\repository-password'
inputs = ['C:\Work\Documents']

[jobs.dependencies]
kind = "advisories"
interval_seconds = 86400
timeout_seconds = 900
release_dir = 'C:\Wardbook\Versions\osv-2.7.1'
receipt_sha256 = "<stage-worker receipt digest>"
inputs = ['C:\Work\Project\package-lock.json']
database_dir = 'C:\Wardbook\Databases\osv-release-1'
database_as_of = "<RFC3339 acquisition timestamp, with offset>"
max_database_age_hours = 168
database_files = { "osv-scalibr/npm/all.zip" = "<approved database digest>" }

[jobs.packages]
kind = "inventory"
interval_seconds = 86400
timeout_seconds = 300
scope_id = "workstation.service-account"

[jobs.policy-files]
kind = "integrity"
interval_seconds = 3600
timeout_seconds = 300
root = 'C:\Wardbook\Runtime'
manifest = 'C:\Trust\baseline.json'
signers = 'C:\Trust\integrity_allowed_signers'
```

- **Backups.** Provision a local or mounted repository separately. Bind its full ID to the job to avoid writing to a different mounted repository. Put the repository password in a restricted file outside the selected source trees. Schedule only the directories the worker needs to read. The worker tags the snapshot with the journal's run ID. It records the full snapshot ID, file count and byte count after a successful summary. A single repository covers one backup destination. Configure independent jobs and destinations for the intended copy topology. [restic scripting output](https://restic.readthedocs.io/en/stable/075_scripting.html)
- **Advisories.** Acquire a separate dated database snapshot under the documented OSV directory layout. Authenticate and pin every selected ecosystem archive before signing the job. The worker copies and verifies those exact files, isolates each input lockfile, uses an empty override configuration and passes `--offline`. Journal findings identify the input by index and content digest, with the dependency, version, ecosystem and advisory ID. No packages or a missing ecosystem is an incomplete job. Offline OSV coverage depends on the supported lockfile and ecosystem. [OSV offline mode](https://google.github.io/osv-scanner/usage/offline-mode/) · [OSV return codes](https://google.github.io/osv-scanner/output/)
- **Inventory.** The first completed snapshot establishes the reference. Later runs authenticate the previous snapshot against its completion entry and compare observations from the same scope. Current-user registrations reflect the worker account. Snapshots are private files in the journal's `jobs-state/inventory` directory.
- **Integrity.** Make the baseline with `baseline-files`, check it, and sign it with the owner key: `ssh-keygen -Y sign -f wardbook-owner -n wardbook-integrity-v1 baseline.json`. The job's `signers` file is an allowed-signers file with the name `wardbook-owner` and that namespace; the one from the [install guide](install.md#the-key-the-signers-file-and-the-signature) does not list it. The job checks the signed file set and appends per-file findings and completion counts.
- **Linux ClamAV.** Use `kind = "malware"`, absolute `inputs`, `database_dir`, `database_as_of`, `max_database_age_hours`, and `database_files` as above. Use `scanner_sha256` for the distro-authenticated `/usr/bin/clamscan` executable. Pin selected `main`, `daily` and `bytecode` CVD/CLD files by basename. The scan follows no symlinks, stays on one filesystem, sets archive-size limits and reports scopes with alerts. A size-limit alert also needs review. No automatic quarantine or removal is configured. [ClamAV scan controls](https://docs.clamav.net/manual/Usage/Scanning.html)

## Operation and recovery

```powershell
wardbook run-due C:\WardbookData\journal @trust
wardbook query C:\WardbookData\journal jobs
wardbook query C:\WardbookData\journal advisories
wardbook query C:\WardbookData\journal gaps
wardbook restore-backup C:\WardbookData\journal documents $fullSnapshotId D:\Recovery\new-target @trust
```

The scheduler seals an intent before it launches a worker. Storage failure before completion can leave that intent open even when the external operation succeeded. An interrupted job remains held while other jobs can run. This includes a job cut short by stopping the service: by design it stays held, and is not retried, until the operator acknowledges it. Inspect the external process and outcome, including restic snapshots tagged `wardbook-<run-id>`, before acknowledging. `acknowledge-job <journal> <job> <run-id>` with the trust arguments records an unknown outcome and releases later intervals. The affected interval stays consumed. A failed backup can have written partial data to its repository. Inspect it using restic.

A restore requires the full ID of a snapshot that this job's completed backup recorded in this journal, for its current repository identity. Restore other snapshots with restic directly. The target must be a new directory with a plain name, outside the sources, repository, password file, journal, release directory and the directories holding the configuration and its signers file. Keep those two files in dedicated directories. It requests restic's restored-content verification. If interrupted, keep the partial destination and select a new target on retry. Removing a job from a newly signed config disables future runs. Existing snapshots and journal records are retained. Separate repository maintenance authority controls deletion.

The prototype runs workers with the invoking account's OS permissions. Use an independently provisioned low-privilege identity, trusted runtime directories and restricted repository credentials. The command and environment allowlists limit what Wardbook requests. OS-level sandboxing, host ACLs and independent backup custody require deployment configuration and validation.
