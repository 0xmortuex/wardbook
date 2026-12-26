# What wardbook does not protect against

wardbook keeps a record and helps you configure Windows' own protection. It is not an antivirus or a firewall. Each limit says what you can do about it.

**It has been tried in two Windows 11 test virtual machines, not proven.** The installer, the service, the panel, all 39 controls (each applied and rolled back) and one restore from quarantine have run in the first. On a second one, a fresh German Windows 11, only the install guide was followed. The [README](README.md#experimental-in-01) lists the parts that have not run. Your hardware, Windows version, language and policies can behave differently. *What you can do:* try it in a test machine first, and do not depend on it for protection yet.

**It does not stop or remove malware.** Defender does that. wardbook records what Defender reports and marks when it is turned off or reconfigured. *What you can do:* keep Defender on, with tamper protection.

**Anything in the trusted folder is unchecked.** Defender does not scan that folder, whoever or whatever puts a file there. Microsoft says such files can still produce behaviour or heuristic detections, and that exclusions also apply to detection of potentially unwanted applications and to some attack surface reduction rules, so wardbook's own `asr-` controls are weaker for files there. *What you can do:* keep the folder small, put in it only what you have decided to trust, and compare a restored file's SHA-256 with the publisher's.

**wardbook cannot make Defender ask before it acts, and cannot know that a detection is right or wrong.** Defender removes a file the moment it detects it. The alert shows what Defender named and did and what the label says about how it decided; it never says a detection is certain. `defender-restore` puts one quarantined file back into the trusted folder when you say so, and does not judge the file. *What you can do:* check the label and the file yourself before you restore anything.

**Every account on this PC can read the panel's data file.** It holds recent activity: programs that ran, network addresses, downloads and where they came from, installed packages, the file paths Defender named, the protection state and, if you name your account in the configuration, its name, its role and the lockout policy. What it holds depends on the sources you turn on. The journal itself is open only to administrators, SYSTEM and the service; its records travel with checkpoint copies. *What you can do:* do not use the PC with accounts you do not trust, and remember that a path can reveal a name or a project.

**The trusted-folder feature has been tried on one test machine only.** The exclusion was applied and removed there, and one quarantined test file was restored. With tamper protection on, Defender's own answer to "is this folder excluded?" changed only after minutes. If that answer cannot be read, for example on a non-English Windows, a restore is refused and an apply or rollback ends in an explicit "unconfirmed" state rather than a guess. *What you can do:* try it in a test machine first. `defender-restore` also refuses any file whose path has a letter outside plain English (such as é, ü or ş), because Defender's tool does not print such a path in a form wardbook can read exactly; restore that file in Windows Security instead.

**A program you choose to run and allow is recorded, not blocked.** If you run a trojanised installer, wardbook writes down what it did and does not undo it. Application and outbound allow-lists exist only as report-only audit and learning modes; real blocking is not built. *What you can do:* install from trusted sources; review `query executions` and `query outbound`.

**Alerts are report-only and can be flooded.** They block nothing. They appear in the panel and, if the notifier is set up, as notices on the desktop of the account named in the configuration. A flood of new programs collapses into counts with a bounded sample, by design, so single events can vanish from the alert view. Memory limits can make an old program look new. *What you can do:* read counts, list members with `alert-members`, and query the journal.

**Proposals can be wrong and must be reviewed.** The reports suggest allow rules from observed behaviour. A signer name is a claim from event data, a hash rule breaks on every update, and a publisher rule allows everything that certificate signs. *What you can do:* read each proposal; treat "would have been blocked" as a hint.

**Imported records keep their device paths.** App Control never judges their folders or puts them in the developer zone, but may propose a hash or publisher rule for them. Outbound never judges their folders or proposes them. Alerts map their volumes by matching process records, and a volume resolved that way counts for the developer zone. *What you can do:* check the folder of an imported program yourself before you allow it.

**A short name hides a folder from outbound.** For outbound, a path with a short (8.3) name is judged a folder a normal user can write to, because the allow-list of administrator-only folders is matched exactly. Such a program is never proposed automatically. *What you can do:* review it like any other program outside those folders.

**The audit report does not cover scripts.** The audit policy disables script enforcement, so `.ps1`, VBScript and JScript run without any check and appear in no report. *What you can do:* nothing in this version.

**Facts the service account cannot read show as unknown.** BitLocker and account policy can be in that group. So are some control rows: the trusted folder and the three audit policies, until a control command run as administrator records a reading. Unknown is not healthy. *What you can do:* check them yourself in Windows.

**The service relies on Windows' default "Bypass traverse checking" right.** It passes through a data folder it cannot list to reach its configuration and journal. A policy that removes that right from services stops the service from reading either. *What you can do:* keep the right at its Windows default.

**An administrator-level attacker can turn it off.** Anyone with administrator rights can stop the service, delete the journal or change its settings. The design promises one thing only: history that a separate verifier has sealed with a signed checkpoint cannot be rewritten without that being detected. Records newer than the last checkpoint are not protected. *What you can do:* use a normal account, run a verifier elsewhere, deliver checkpoints often.

**Records can have gaps.** A cleared log, a stopped service, a full disk, a lost bookmark or a source never turned on leave holes. wardbook shows the gaps it can detect; some cannot be detected, such as anything that happened while a source was off. *What you can do:* run `query gaps` and read the coverage field of every answer. An empty result does not mean nothing happened.

**A journal that grows fast makes the service start slowly.** The service verifies the whole journal several times when it starts. In one test with 300,000 records these reads took over 13 minutes. Recording every program start and end, or every network connection, can produce that many records within a day on a busy PC. The journal also takes disk space without a limit, and no command in this version shortens it. *What you can do:* turn on process or connection auditing only if you need it, and watch how fast the journal grows. The only way to start over is to uninstall with `-RemoveData` and install again. That deletes the whole record, the configuration and the signers file. First roll back the settings you applied, stop the service, and copy the folder `%ProgramData%\Wardbook` to a place only administrators can open.

**Signed setting changes need a matching test machine.** On a real PC a plan is refused unless the same change was tested in a virtual machine with the same Windows build, update and edition. After a Windows update the evidence no longer fits. *What you can do:* keep the test machine at the same update as the PC.

**Two settings can go wrong at the restart.** Memory integrity (`hvci-enable`) can make an incompatible driver fail; Microsoft says that in rare cases Windows then stops with a blue screen while starting. LSA protection (`lsa-protection`) stops sign-in plug-ins that Microsoft has not signed, for example for some smart cards; Microsoft does not say whether it can stop Windows from starting. A virtual machine does not show this, because it has other drivers than your PC. `control-rollback` needs a Windows that starts. If it does not start: for memory integrity Microsoft describes steps in the Windows Recovery Environment, which this project has not tried; for LSA protection Microsoft gives no such step. *What you can do:* before you apply either setting, print the [recovery card](deploy/windows/RECOVERY-CARD.txt) and have your BitLocker recovery key at hand.

**A failing event source keeps writing to the journal.** While a source fails, the service writes one `windows_source_error` and one `collector_unavailable` about every 300 seconds: about 288 pairs a day. *What you can do:* run `service-status`, then fix the source or remove it from the signed configuration.

**Download origin can be missing or forged.** The origin tag is written by the downloading program, which can omit or falsify it. wardbook marks these records as inferred. *What you can do:* treat origin as a hint, not proof.

**Installer events can be forged.** Ordinary programs can write installer messages, so wardbook marks them as reported claims. *What you can do:* compare with the package inventory and process-start records.

**Firmware, zero-day and kernel-level attacks are out of reach.** wardbook trusts what Windows tells it. Malware in firmware or the kernel can hide from it or feed it false records. *What you can do:* keep Windows and firmware updated, and turn on Secure Boot, memory integrity and VBS where your hardware supports them.

**Your online accounts and phone are not covered.** wardbook watches one PC. *What you can do:* use unique passwords and multi-factor sign-in.

**Physical access with a forced sign-in defeats it.** That person has your rights, so everything about administrators applies. *What you can do:* keep the verifier and its key elsewhere.

**It trusts Windows, Python and itself.** A compromised Windows, Python, Sysmon or wardbook release would be trusted. A genuinely signed bad third-party release would pass its checks. *What you can do:* install from official sources, and keep backups that the PC itself cannot delete.
