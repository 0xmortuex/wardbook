# Configuration, dependency and privilege contract

> Planning document from November 2026, kept for its reasons. Some of it was built differently or not at all; the [README](../README.md) and the guides say what exists.

## One configuration authority

The proposed signed `wardbook.toml` contains the profile, supported OS/build/architecture, capability owners, component identities, desired modes, schedules, resource budgets, allowed source channels and fields, rule/config references and hashes, update policy, retention, checkpoint destination, secret-store references and rollback revision. This is a design for a file to be implemented in Phase 3. Keep personal exceptions in the local approved configuration and out of public examples. Hash imported content into the signed configuration revision. The signed release manifest is evidence about available artifacts; the local configuration alone selects what may run.

A read-only **plan** validates schema and signature, detects the actual OS/edition/architecture, compares effective state to desired state, shows itemized changes and exact commands, and reports unsupported or externally managed settings. Conflicting owners, missing pins, incompatible builds, expired metadata, unavailable restore protection and missing rollback evidence block the affected change. Bind approval to the plan digest, target identity, prior state, component versions and expiry. Re-check before applying. A changed precondition requires a new plan. Document operator decisions even when the desired state is to keep the existing setting.

**Execution model.** The steady-state service uses a dedicated low-privilege identity, a protected local IPC endpoint and no public listener. A single serialized scheduler holds persistent job IDs and bounded queues. Report generation can read the derived index without write credentials. An isolated, short-lived update process has egress but cannot change host policy. OSV receives read-only input and offline advisory data. The restic worker receives only selected source access and its own repository credentials. Separate destructive repository maintenance credentials from routine backups when the backend supports it. Local administrator consent is required for a one-shot, fixed-operation helper executing an approved change. Never load untrusted plugins, scripts or arbitrary commands from a configuration field.

**Transaction.** Stage a verified version in a new directory, capture typed prior state and a verified restore-point ID, then run preflight and serialize affected operations. For each approved item, journal intent, result, reboot requirements and effective readback. Re-entry resumes from the journal or rolls back the applied subset in reverse dependency order. After failed health checks, restore the previous approved version/configuration, retain both records and stop that rollout. One tool delegates OS-managed updates to the OS and records their resulting identity; it does not replace the vendor servicing stack.

## Candidate artifact pins for the first amd64 VM builds

The two upstream release checksum lists matched the release API asset digests when reviewed on 28 November 2026. These are pins for the named distributed bytes. No package was fetched or executed. Before use, verify publisher authenticity and the downloaded bytes, and record the extracted executable's digest separately for compressed archives.

| Tool and upstream artifact | SHA-256 |
|---|---|
| restic 0.20.0 · restic_0.20.0_windows_amd64.zip | `bba9061c3dce081701ab353ec8cb73a78be73b71a538aad560f2d1067602b7fe` |
| restic 0.20.0 · restic_0.20.0_linux_amd64.bz2 | `0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7` |
| OSV-Scanner 2.7.1 · osv-scanner_windows_amd64.exe | `7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800` |
| OSV-Scanner 2.7.1 · osv-scanner_linux_amd64 | `fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8` |

For restic verify the detached signature over SHA256SUMS using an independently trusted upstream key fingerprint. For OSV-Scanner verify the release provenance against the authorized build workflow/repository, revision and exact subject digest. Record verification tool version, trusted identity, result and time. The checksum list and release API can share a compromise boundary. A matching digest alone cannot clear the authenticity gate. [restic release](https://github.com/restic/restic/releases/tag/v0.20.0) · [restic verification](https://restic.readthedocs.io/en/stable/020_installation.html) · [OSV-Scanner release](https://github.com/google/osv-scanner/releases/tag/v2.7.1) · [OSV-Scanner installation](https://google.github.io/osv-scanner/installation/)

| Component class | Pin and update policy |
|---|---|
| Wardbook, original detector rules, reviewed Sysmon configuration and policy templates | Build and hash artifacts from a reviewed commit. Sign a manifest identifying platform, version, digest, signer and minimum compatible schema. Bind each curated rule or exclusion to its source and test fixture. The first implementation uses original rules and configuration. Third-party packs require separate content pins and license checks. |
| Native Windows components | Record the exact tested OS build, servicing package, feature identity, signature/catalog and measurable binary/config hashes in a generated profile lock. Compare the effective HVCI, Defender, firewall, DNS, App Control, Event Log, BitLocker and Sysmon states. Receipt of a newer OS update marks that profile awaiting validation; allow security servicing and report drift. A missing optional Sysmon feature leaves a declared evidence gap. Standalone substitution requires a new pin and conflict review. |
| Linux distribution components | Lock the VM image digest, distro release, architecture, repository identity, exact package versions and signed repository metadata/hash chain for audit userspace, nftables, resolved, AppArmor, cryptsetup and ClamAV. Generate the lock from the selected guest before integration. A foreign distribution or kernel reports unsupported until validated. |
| Defender intelligence, ClamAV signatures and OSV advisory database | Track publisher metadata, freshness, snapshot version, retrieval time, digest and verification method. Allow vendor-managed AV intelligence updates on their normal cadence, recording every observed revision; keep the advisory snapshot used for each report. Reject untrusted imports and show stale status. A binary rollback must not silently revert threat intelligence. |

**Health contract.** At service start, after a policy event and at least every five minutes, reconcile service/driver state, signatures and content digests, effective policy, source accessibility, bookmark lag, event-drop counters where available, last successful job, free space, latest independent checkpoint and protection-data age. A quiet channel alone is inconclusive. Correlate service state and subscription health with a benign periodic test where appropriate. Emit healthy, degraded, unavailable, unsupported or unknown with reason and last-good time. Alert a separate verifier on missed service heartbeats. Recovery means restoring the observation path and declaring the affected interval; automatic host policy edits require their own approval.

## Why these components are worth their surface area

| Selected component | Access or cost accepted for its capability |
|---|---|
| Wardbook | One persistent local reader/writer plus short-lived jobs. Schema parsing, storage and IPC are new attack surface. Limit message size, client identity, worker file access and queue depth. |
| restic | Needs read access to selected private files and a repository credential. Limit job lifetime, mount identity and credentials. Costs include disk, bandwidth and restoration time. |
| OSV-Scanner | Parses project inputs and an advisory database. Run unprivileged, offline and with bounded workspaces, memory and time. |
| Windows Event Log and audit | OS logging services own privileged records; an ACL-limited reader sees sensitive process and network evidence. Cost is channel space and rollover pressure. |
| Sysmon | Adds a privileged monitoring driver and service for process identity and file evidence. Bound hashing and event filters and review effective configuration. |
| Defender Antivirus | Existing privileged filters and cloud path provide active protection. Costs include file I/O and possible content submission. Track active state and effective exclusions. |
| Windows Firewall and WFP | Existing kernel filtering and service decisions provide egress control. Restrictive rules can cut off updates or VPN access; permitted-flow auditing can dominate the Security log. |
| Windows DNS Client | Native resolver avoids a new proxy. The selected upstream receives queried names; DNS encryption and split routing introduce availability dependencies. |
| App Control for Business | Code admission affects kernel and user-mode execution. Incorrect policy can prevent boot or development work. Require audited versioned policies and a recovery console. |
| BitLocker | Native volume protection adds recovery-key custody, boot dependencies and encryption I/O. Keep key access independent of the monitored machine. |
| Windows platform | OS servicing and local policy already own boot, authentication and feature configuration. Version, edition and driver changes can invalidate previous test results. |
| Linux telemetry | auditd owns a privileged kernel interface; the journal holds sensitive records. Bound event volume, monitor drops and avoid duplicate ingestion. |
| nftables | Privileged packet rules determine connectivity. One policy owner and a local rollback path are essential; rule logs alone have limited executable attribution. |
| systemd-resolved | Existing per-link resolver provides DNS routing. Cache state and VPN-selected resolvers complicate evidence and uptime. |
| Linux policy and AppArmor | Distro profiles mediate covered applications. Too-broad permissions or uncovered programs weaken confinement; narrow profiles can interrupt workers. |
| ClamAV | Scheduled parser of untrusted files and archives. Run with read-only scope and explicit archive, size and time limits; record skips and definition age. |
| LUKS2 | Kernel storage encryption and header/key management protect offline volumes. Device identity, unlock ordering and independently recoverable keys determine availability. |

The resident collectors add a service, local parser and protected storage. Process and stream provenance justify a single Sysmon driver subject to VM measurements. Windows security controls reuse serviced OS privileges. The two scheduled external tools introduce parsers and backup credentials without new inbound ports. Linux uses distro-maintained services and a scheduled scanner; resource and data-access costs are recorded per pair. Defer remote management agents, packet capture, third-party filtering, additional AV drivers and a query web server until a measurable missing capability outweighs their access and maintenance costs. The detailed component comparisons behind this summary are not part of the public repository.
