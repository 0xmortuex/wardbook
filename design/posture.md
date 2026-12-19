# Native posture baselines

Wardbook can collect a one-time posture snapshot or compare selected settings with values in the signed configuration. On Windows it reads Defender, Device Guard, Secure Boot, TPM, SMB and the OS volume's BitLocker status. On Linux it reads kernel sysctls, AppArmor state, the EFI Secure Boot variable and the device-mapper identifier for the root filesystem's immediate block device. A missing, inaccessible or unrecognized value is recorded as unknown. No probe reads recovery secrets or changes policy.

~~~text
python -B -m wardbook posture-state
python -B -m wardbook check-posture JOURNAL --config wardbook.toml --config-signers allowed_signers --run-id change-review-01
python -B -m wardbook query JOURNAL posture
python -B -m wardbook query JOURNAL gaps
~~~

Use the JSON keys returned by posture-state as baseline keys. Review the desired values independently. A captured value can already represent misconfiguration. Comparisons are exact and type-sensitive. For a Windows profile an example selection is:

~~~toml
[posture]
defender_realtime = true
defender_tamper = true
defender_mode = "Normal"
vbs_status = 2
memory_integrity_running = true
os_volume_status = "FullyEncrypted"
os_volume_protection = "On"
~~~

For the Ubuntu reference profile an example selection is:

~~~toml
[posture]
aslr = 2
dmesg_restrict = 1
protected_symlinks = 1
apparmor_enabled = true
apparmor_has_enforcing_profile = true
~~~

Add this optional schedule to either configuration, then sign the file under **wardbook-config-v1**. Use a fresh run ID for each manual observation and reuse that ID for a retry. A scheduled observation uses the scheduler's run ID. One journal batch holds every setting, a summary, and a gap when any selected provider is unreadable.

~~~toml
[jobs.native-posture]
kind = "posture"
interval_seconds = 86400
timeout_seconds = 300
~~~

**Interpretation.** AppArmor module enablement and the presence of an enforcing profile describe different layers. To establish coverage of an application, inspect its specific confinement. A false **root_dm_luks2** reading means the immediate root device lacks a LUKS2 mapping identifier. A lower device in an LVM or RAID stack may still provide encryption. Containers and some filesystems have no corresponding sysfs block device. The Secure Boot indication is scoped to the running guest. The BitLocker observations refer only to the OS volume and provide no evidence about backup custody or recovery-key usability. Match the runtime account when interpreting gaps. [Linux kernel sysctls](https://docs.kernel.org/admin-guide/sysctl/kernel.html) · [Ubuntu AppArmor](https://ubuntu.com/server/docs/how-to/security/apparmor/) · [Defender status](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus) · [BitLocker volume status](https://learn.microsoft.com/en-us/powershell/module/bitlocker/get-bitlockervolume)

**Recovery.** Remove the posture schedule and sign the revised configuration to stop future jobs. Existing observations stay in the journal. The baseline reader has no remediation or rollback action on OS settings.
