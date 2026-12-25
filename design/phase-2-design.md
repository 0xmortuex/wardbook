# Wardbook architecture for approval

> Planning document from November 2026, kept for its reasons. Some of it was built differently or not at all; the [README](../README.md) and the guides say what exists.

**28 November 2026 · Phase 2 design · Windows 11 Pro first.** Keep Defender, Windows Firewall and the OS resolver responsible for enforcement. Give one local Wardbook service responsibility for collection, correlation, scheduled checks and health reporting. Use the native Sysmon feature if the exact Windows image offers it. Add two scheduled external programs for capabilities the selected Windows components cannot supply: independently encrypted versioned file backups and advisory matching against project dependencies.

The initial build target is an offline, fixture-driven collector and verifier. The Windows pilot targets a disposable VM matching the target edition, language and build as closely as available. Ubuntu 24.04 LTS amd64 is the proposed Linux reference guest. Linux results require their own tests. No compatibility, recovery or throughput result is asserted by this design.

| Review artifact | Decision it contains |
|---|---|
| [Component conflict matrix](component-pairs.csv) | One row per unordered pair across both profiles, with a resource or interaction, a resolution and a VM check |
| [Event and audit contract](events-and-audit.md) | Evidence for the four user questions, query behavior, recovery after interruption and independent audit checkpoints |
| [Dependency and control policy](control-and-dependencies.md) | One configuration authority, candidate pins, signer checks, update and privilege boundaries |
| [VM verification and rollback](verification.md) | Evidence to collect, acceptance thresholds, failure handling and prerequisites for any later host proposal |

## Capability owners

A slot has one accountable owner per active OS profile. A source can supply evidence to several slots. Periodic slots use the Wardbook scheduler as their single resident owner. Their named worker exits after each run. The Windows driver and service inside a Windows feature remain vendor-managed parts of that feature.

| Capability | Windows owner and evidence | Linux owner and evidence |
|---|---|---|
| Inventory, installs and changes | Wardbook reads native software registrations, Appx, services, tasks, drivers, browser/editor manifests and MSI/AppX event results. Daily snapshot plus event-triggered reconciliation. | Wardbook reads dpkg inventory and apt/dpkg transaction records. Distinguish user, container and host scope. |
| Process starts and file/download evidence | Sysmon supplies process GUIDs and scoped file/stream events. Wardbook correlates zone metadata and installer evidence. Windows audit is corroboration and the explicit degraded source if Sysmon is unavailable. | Linux Audit supplies selected execution and file records via auditd. Package records and file evidence supplement it. A download origin frequently remains unknown. |
| Network decisions and outbound enforcement | Windows Firewall owns policy. Its WFP permits/denials enter the Security log. Keep Sysmon network event 3 off initially. Correlate WFP PID with process lifetime. | nftables owns filter decisions. Bounded logging/counters give flow evidence. Reliable arbitrary per-process egress attribution remains a Linux coverage gap. |
| DNS | Windows DNS Client owns system resolution. Specify a chosen DoH endpoint and fallback policy per network profile. Compare browser effective settings and VPN split DNS. | systemd-resolved owns system resolution on the reference guest. Validate per-link routes and DNS-over-TLS support. |
| Execution policy | App Control for Business starts in audit mode. One Wardbook-owned policy family. AppLocker and Smart App Control remain alternatives requiring a separate comparison. | Distro AppArmor owns supported application confinement. Unprofiled programs lack equivalent execution restrictions. |
| Malware and behavior protection | Defender Antivirus owns real-time scanning, ASR and controlled folder access. Review any path exclusions privately. | Wardbook schedules ClamAV for selected inputs. Signature age and scan limits are recorded. This profile offers on-demand coverage. |
| Log sources, collection and audit | Windows Event Log supplies Security, Defender, Code Integrity, Sysmon, Application, AppX and both available PowerShell channels. Wardbook alone writes the normalized log. | auditd and distro journal supply native records. Wardbook reads them through persisted cursors and owns normalized storage. |
| Detections and reporting | Wardbook evaluates a versioned, bounded set of original rules and reports local results. Start with collector gaps, process creation and known protection-state changes. | Same engine with explicit source prerequisites. An unsupported rule reports unevaluable. |
| Integrity and advisory checks | Wardbook checks selected policy, executable and manifest digests against an approved baseline. Its scheduled OSV-Scanner job reads supported project manifests and a versioned advisory snapshot. | Same owners with distro package provenance and Linux paths. A missing advisory result leaves applicability unknown. |
| Hardening and platform status | Wardbook compares native effective policy with a reviewed baseline. Windows manages UAC, HVCI, LSA protection, SMB features and servicing. Credential Guard is outside the supported Pro profile. | Wardbook compares the guest's distro baseline and AppArmor status. Distro packages own kernel and service updates. |
| Storage and recovery | BitLocker owns volume protection. Wardbook schedules restic for selected file backups. Existing system-image recovery must pass a separate bootable restore test. | LUKS2 owns volume protection. The same restic worker covers files. Test header and independent key recovery in a guest. |
| Health and dependency lifecycle | Wardbook compares desired and observed state, verifies pins, and reports drift. Its coordinator is the sole owner of scheduling. | Same contract; distro ownership and repository signatures replace Windows catalog servicing. |

**Scope of adoption.** The matrix separates the three shared components, eight Windows components and six Linux components. “Windows platform” groups OS-managed hardening and servicing. “Linux policy” groups distro configuration and AppArmor. Windows Event Log and Linux telemetry include the named native event providers. Browser policy, benchmark documents, original rule data and release metadata are inputs rather than additional services. No second rule daemon, DNS proxy, cloud dashboard, packet capture driver or HTTP listener is required. Offline analysis with Hayabusa or YARA-X remains a future option, subject to its own pin, license and matrix entry. The benchmark import keeps upstream attribution and references. It does not redistribute restricted benchmark text. The Phase 1 comparisons behind this matrix are not part of the public repository.

## Order of work if approved

1. Build the configuration validator, event reader for saved fixtures, audit writer, verifier and local query interface. Prove crash recovery and gap handling first.
2. In a disposable guest, collect the baseline and demonstrate independent file and volume recovery. Establish native event coverage before evaluating extra providers or enforcement.
3. Compare process, download, install and connection evidence under workload. Only after audit review, propose specific policy transitions in the VM. Measure each component alone and with its intended neighbors.
4. Deliver VM evidence, limitations and individually reversible proposals at the next applicable gate. Host findings (for example any enabled remote-access service or broad extension grant) set the review priority. The operator decides the business need for each one.

**Approval requested:** build the repository implementation and fixture tests for this design. Installation, live-system policy changes and release publication have separate gates.
