"""Closed set of Windows 11 Pro operations for the separately invoked policy helper."""
import ctypes
import json
import os
from pathlib import Path, PureWindowsPath
import platform
import re
import stat
import subprocess
import unicodedata
import uuid
from dataclasses import dataclass

from . import appcontrol
from .codec import Invalid, canonical, sha, timestamp

POLICY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies"
SYSTEM = r"SYSTEM\CurrentControlSet\Control"
DG = SYSTEM + r"\DeviceGuard"
HVCI = DG + r"\Scenarios\HypervisorEnforcedCodeIntegrity"
REGISTRY = {
    "smb1-server-off": (r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", 0,
                        "Disable SMBv1 on the local file server. Check legacy share clients.", "reboot"),
    "llmnr-off": (r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", 0,
                  "Disable multicast name resolution. Local names may need DNS.", "policy-refresh"),
    "autorun-off": (POLICY + r"\Explorer", "NoDriveTypeAutoRun", 255,
                    "Disable AutoPlay on all drive types.", "new-session"),
    "winhttp-wpad-off": (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp", "DisableWpad", 1,
                         "Disable WinHTTP automatic proxy discovery. Check managed proxy dependencies.", "new-process"),
    "rdp-off": (SYSTEM + r"\Terminal Server", "fDenyTSConnections", 1,
                "Deny RDP connections. Apply from a local console.", "new-connection"),
    "uac-secure-desktop": (POLICY + r"\System", "PromptOnSecureDesktop", 1,
                           "Use the secure desktop for elevation prompts.", "next-prompt"),
    "uac-admin-consent": (POLICY + r"\System", "ConsentPromptBehaviorAdmin", 2,
                          "Prompt administrators for consent on the secure desktop.", "next-prompt"),
    "uac-enable": (POLICY + r"\System", "EnableLUA", 1, "Enable UAC admin approval mode.", "reboot"),
    "powershell-script-logging": (r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                                  "EnableScriptBlockLogging", 1,
                                  "Log Windows PowerShell script blocks. Native logs can contain secrets.", "new-process"),
    "vbs-enable": (DG, "EnableVirtualizationBasedSecurity", 1,
                   "Enable virtualization-based security. Requires compatible virtualization hardware.", "reboot"),
    "hvci-enable": (HVCI, "Enabled", 1, "Enable memory integrity. Incompatible drivers can fail to load.", "reboot"),
    "lsa-protection": (SYSTEM + r"\Lsa", "RunAsPPL", 2,
                       "Configure protected LSASS without adding a UEFI lock.", "reboot"),
}
AUDIT = {
    "audit-process-creation": ("0cce922b-69ae-11d9-bed3-505054503030", 1),
    "audit-process-termination": ("0cce922c-69ae-11d9-bed3-505054503030", 1),
    "audit-filtering-connections": ("0cce9226-69ae-11d9-bed3-505054503030", 3),
}
AUDIT_VOLUME = ("volume: Windows then writes an event for every program start, program end or network connection, whichever "
                "this setting records. On a busy PC that can be thousands an hour: older events in the Security log are "
                "overwritten sooner, and the wardbook journal, which no command shortens, grows with them. In one test a "
                "journal of 300,000 records made the service take over 13 minutes to start. The rollback of this plan "
                "puts the setting back as it was; what is already in the journal stays")
ASR = {
    "drivers": "56a863a9-875e-4185-98a7-b882c64b5ce5",
    "lsass": "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
    "wmi-subscription": "e6db77e5-3df2-4cf1-b95a-636979351e5b",
    "reader-children": "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c",
    "office-children": "d4f940ab-401b-4efc-aadc-ad5f3c50688a",
    "email-executables": "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",
    "untrusted-executables": "01443614-cd74-433a-b99e-2ecdc07bfc25",
    "obfuscated-scripts": "5beb7efe-fd9a-4556-801d-275e5ffc04cc",
    "downloaded-script-executables": "d3e037e1-3eb8-44c8-a917-57927947596d",
    "office-executables": "3b576869-a4ec-4529-8536-b80a7769e899",
    "office-injection": "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84",
    "office-communication-children": "26190899-1602-49e8-8b27-eb1d0a1ce869",
    "remote-management-children": "d1e49aac-8f56-4280-b9ba-993a6d77406c",
    "safe-mode-reboot": "33ddedf1-c6e0-47cb-833e-de6133960387",
    "untrusted-usb": "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4",
    "impersonated-tools": "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb",
    "office-macro-win32": "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b",
    "ransomware": "c1db55ab-c21a-4637-bb3f-a12568109d35",
}


@dataclass(frozen=True)
class Preference:
    parameter: str
    modes: dict
    readable: tuple
    policy_key: str
    policy_value: str
    effect: str
    local_key: str | None  # documented local store under DEFENDER_LOCAL, or None: stored state is unknown
    csp: str  # Policy CSP node name, looked up under POLICY_MANAGER
    default: int  # documented effective value when nothing is configured


# Sources (read 2026-11-30):
# precedence and the policy, MDM (Policy Manager) and local-setting roots:
#   https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-settings
# local and Policy Manager EnableNetworkProtection values: https://learn.microsoft.com/en-us/defender-endpoint/enable-network-protection
# CSP node names, values and defaults, CFA mode 3 leaves folder writes unrecorded:
#   https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender
# CFA modes: https://learn.microsoft.com/en-us/defender-endpoint/controlled-folder-access-overview
# PUA default audit (2) from security intelligence 1.329.495.0:
#   https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus
# Remove-MpPreference lists a switch for each of the four but documents no resulting value:
#   https://learn.microsoft.com/en-us/powershell/module/defender/remove-mppreference
# Not documented (seen or still UNVERIFIED: design/windows-controls.md): that Remove-MpPreference -EnableNetworkProtection deletes the
# documented local value and leaves the effective value at 0; that Set-MpPreference writes that local value; what
# Get-MpPreference returns for a PUA value nobody set; that the Policy Manager value names equal the CSP node names
# (documented only for EnableNetworkProtection); that none of the four is tamper-protected.
DEFENDER_POLICY = r"SOFTWARE\Policies\Microsoft\Windows Defender"
POLICY_MANAGER = DEFENDER_POLICY + r"\Policy Manager"
DEFENDER_LOCAL = r"SOFTWARE\Microsoft\Windows Defender"
EXPLOIT_GUARD = "Windows Defender Exploit Guard\\"
CFA_BLOCK_DISK = ("block-disk (3) blocks only disk-sector writes and ENDS protected-folder write auditing: untrusted "
                  "changes to protected folders are then neither blocked nor recorded")
PREFERENCES = {
    "mp-cloud-level": Preference("CloudBlockLevel", {"high": 2, "high-plus": 4}, (0, 1, 2, 4, 6),
                                 "MpEngine", "MpCloudBlockLevel", "Raise cloud blocking sensitivity; high comes before high-plus.",
                                 None, "CloudBlockLevel", 0),
    "mp-network-protection": Preference("EnableNetworkProtection", {"audit": 2, "block": 1}, (0, 1, 2),
                                        EXPLOIT_GUARD + "Network Protection", "EnableNetworkProtection",
                                        "Audit or block connections to low-reputation destinations.",
                                        EXPLOIT_GUARD + "Network Protection", "EnableNetworkProtection", 0),
    "mp-pua": Preference("PUAProtection", {"audit": 2, "block": 1}, (0, 1, 2),
                         "", "PUAProtection", "Audit or quarantine potentially unwanted applications.",
                         None, "PUAProtection", 2),
    "mp-cfa": Preference("EnableControlledFolderAccess", {"audit": 2, "block-disk": 3}, (0, 1, 2, 3, 4),
                         EXPLOIT_GUARD + "Controlled Folder Access", "EnableControlledFolderAccess",
                         "Audit protected folders and disk sectors, or block disk-sector writes only. " + CFA_BLOCK_DISK + ".",
                         None, "EnableControlledFolderAccess", 0),
}
ORDER = {"block": "audit", "block-disk": "audit", "high-plus": "high"}  # mode: the mode this tool must have applied first
# ASR modes: the rule action each mode writes and the ledger's read-backs are read by (audit and warn as
# wouldblock.ASR_VALUE has them). Microsoft gives two rules no warn mode (ASR reference). ASR_ORDER is ORDER's
# counterpart for rules, a tuple: a warn may follow an audit, a block an audit or a warn. The cloud rules act only
# with Microsoft cloud membership (MAPSReporting 1 or 2), which the guest and the PC must then share.
ASR_ACTION = {"audit": 2, "warn": 6, "block": 1}
ASR_NO_WARN = {"lsass", "office-injection"}
ASR_ORDER = {"warn": ("audit",), "block": ("audit", "warn")}
CLOUD_RULES = {"untrusted-executables", "obfuscated-scripts", "ransomware"}
# A block plan over a stored 6 for one of the two rules without a warn mode. Someone else set it; what Windows does
# with a 6 on such a rule is UNVERIFIED, and the refusal says no more than that it is not known here.
ASR_FOREIGN_WARN = ("this rule's stored action is 6 (warn), a mode this tool does not have for this rule (Microsoft "
                    "gives the rule no warn mode) and so never applied: it cannot prove a warn it did not set, a block "
                    "plan would have no apply to follow and no would-block report to carry, and what Windows does with a "
                    "6 on this rule is not known to this tool. An administrator can set the rule's action explicitly "
                    "with Add-MpPreference: to audit (then apply this tool's audit plan, which confirms it, and plan "
                    "block from there) or to block; then create a new plan from that visible state")

# Memory integrity (hvci-enable) and LSA protection (lsa-protection): the two changes that take effect at a restart and
# can change how Windows starts. The texts below go into the signed plan; each claim about Windows is Microsoft's, from
# the page named, and none of it is observed by this project yet (checklist rows 11.8 and 11.9).
HVCI_PAGE = ("https://learn.microsoft.com/en-us/windows/security/hardware-security/"
             "enable-virtualization-based-protection-of-code-integrity")
HVCI_ENABLEMENT_PAGE = "https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement"
LSA_PAGE = ("https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/"
            "configuring-additional-lsa-protection")
# The card's path inside a release folder (MANIFEST.in ships it), and where a text tells the owner to find it. A plan's
# notices are signed text and are written the same on every PC, so one wording has to be true for an owner who has
# only the unpacked release and for an installed PC: it names both places. Install-Wardbook.ps1 copies the card into
# its scripts folder ($DocFiles; tests/test_packaging.py pins that), and its default code folder is the one named.
RECOVERY_CARD = "deploy/windows/RECOVERY-CARD.txt"
CARD_WHERE = ("the file RECOVERY-CARD.txt, which is in the folder deploy\\windows of the release folder and which the "
              "installer copies into the scripts folder of the installed code folder, %ProgramFiles%\\Wardbook\\scripts "
              "unless another code folder was chosen")
CARD_PLACE = "The recovery card is " + CARD_WHERE + ": print it before you apply this plan"
VBS_VALUE = "EnableVirtualizationBasedSecurity"  # under DG; the value the vbs-enable control writes
# [controls] memory_integrity_retry in the signed configuration, optional: the owner's recorded decision to apply memory
# integrity again over this tool's record of an earlier attempt (second_attempt). Its value is a transaction id as
# control.preview writes one, str(uuid.uuid4()), and nothing else (config.validate).
RETRY_KEY = "memory_integrity_retry"
RETRY_FORM = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
# [controls] memory_integrity_skip_through in the signed configuration, optional: the owner's recorded decision to pass
# over observations of memory integrity in the control ledger that this tool cannot read (second_attempt). Its value
# is one record key as the journal writes one, and nothing else (config.validate): the key of the last such
# observation. Every such observation the ledger holds up to and including that record is passed over.
# One key and not a list of keys: a control ledger has no limit on its records and a configuration is at most 65536
# bytes (config.load), so a list could not name every number of them, and a refusal whose line does not load has no
# way out. A ledger is only ever added to, so "up to and including that record" is the same set of records that a
# list of all their keys would name on the day the line is written. One key whatever the number: the line always
# loads, and the notice, the refusal and the apply intent stay of a bounded size (SKIP_SHOWN records are told in
# full, the rest are counted). An earlier form of this release had a list beside it (memory_integrity_skip_record);
# nothing was released with it, and config.validate refuses it like any entry it does not know.
THROUGH_KEY = "memory_integrity_skip_through"
SKIP_FORM = r"[0-9a-f]{64}"
SKIP_SHOWN = 3
# Microsoft's registry recipe for memory integrity also sets RequirePlatformSecurityFeatures, which no control writes:
# whether Windows needs it is UNVERIFIED (row 11.8 (c)).


def vbs_refusal(value):
    """The refusal of a memory integrity plan without proof of VBS, saying what was read (value: what VBS_VALUE under
    DG read) and no cause that was not seen. This tool reads one registry value and whether VBS runs. UNVERIFIED, and
    no checklist row yet for either: VBS that a policy configures and that has not started (the policy's own value is
    not read here), and Windows Security's own memory integrity switch, which is believed to write only the memory
    integrity value. Both reach this refusal; neither is named as the cause."""
    return ("memory integrity runs inside virtualization-based security (VBS), and this tool found no proof of it. It "
            "read two things: the value " + VBS_VALUE + " under HKLM\\" + DG + ", which is "
            + ("absent" if value is None else str(value)) + " and not 1, and whether VBS runs now, which Windows reports "
            "as no. VBS that is set somewhere else (a policy, or a switch in Windows Security) and has not started is not "
            "accepted as proof by this tool, and this tool has not looked for it. Apply the vbs-enable control, or, if "
            "VBS is set elsewhere, restart Windows and plan again once it runs")


# Wininit 12 since the start says LSASS runs protected; with RunAsPPL absent or 0 the setting that did it is not one
# this control writes. The first sentence is the plan's; the second covers the case in which the value was another
# when Windows started, which the two readings cannot tell from a UEFI variable or a default.
LSA_FOREIGN = ("LSASS already runs protected by a setting wardbook did not make (UEFI variable or Windows default); a "
               "wardbook plan would change nothing it could own or roll back. If RunAsPPL was changed since Windows "
               "last started (a wardbook rollback of this control that still waits for its restart does that), restart "
               "Windows and plan again")
# notice() is not told whether the plan changes anything (a plan over a value that is already the target is answered
# "already configured"), so every line is worded to be true of such a plan as well.
RESTART_NOTICE = ("restart: a change made by this plan takes effect at the next full start (Restart, not Shut down); "
                  "control-observe records nothing until Windows has logged one")
# The self-disable line says what control.steps does with a value Windows changed (its "pre-state changed" refusal),
# not what Windows writes when it turns memory integrity off, which is UNVERIFIED. The plan for this release worded
# it "run control-observe --phase rollback to record the state"; a rollback that stopped has recorded nothing, and
# control-observe then answers "the selected phase is unavailable for observation", so the line says that.
# The second-attempt line: HVCI_ENABLEMENT_PAGE says of WasEnabledBy and EnabledBootId that "This auto-disablement
# feature is only available while BootId is less than EnabledBootId + 3", and that "In some versions of Windows, the
# auto-disable functionality is designed to revert if the boot failures continue even after memory integrity was
# turned off". Whether Windows sets EnabledBootId again when the value is written a second time is UNVERIFIED (no
# checklist row yet), so the line says "not known to work a second time", not that it cannot.
# The refusal that line announces is second_attempt; planning cannot make it (it may run unelevated, and the control
# ledger is readable by administrators only).
# The plan for this release had the LSA line end "the panel shows both states". The panel has a row for each control
# and no place that shows the two together, so the line says where each state is today.
HVCI_SECOND_ATTEMPT = (
    "second attempt: if Windows turned memory integrity off by itself after an earlier apply (control-observe then shows "
    "the value as no longer applied, or memory integrity as not running), or control-observe counted compatibility "
    "events (CodeIntegrity 3087), do not apply this plan before the driver that Windows names in those events is "
    "updated or removed. The safeguard that turned it off is not known to work a second time: Microsoft says it is "
    "available only while BootId is less than EnabledBootId + 3, and wardbook never sets EnabledBootId, so a second "
    "apply over the same driver can end in a Windows that does not start. This tool refuses an apply that would write "
    "when its own record of an earlier apply shows one of these after the restart: the value no longer applied, memory "
    "integrity not running while virtualization-based security ran, or such events counted; it then stays refused "
    "until the signed configuration names that record's transaction ([controls] " + RETRY_KEY + "). A record in which "
    "virtualization-based security did not run either is not refused: judge that one yourself. Planning does not read "
    "the record, so this plan is written either way")
RESTART_NOTICES = {
    "hvci-enable": (
        RESTART_NOTICE,
        "drivers: with memory integrity on, incompatible drivers fail to load; rarely Windows stops with a blue screen. "
        "Compatibility events are CodeIntegrity 3087 (" + HVCI_ENABLEMENT_PAGE + ")",
        "self-disable: if WasEnabledBy and EnabledBootId are set (wardbook never sets them; Microsoft says high-security "
        "systems should not), Windows may turn memory integrity off by itself after crashes during boot, and Microsoft "
        "says some versions of Windows turn it on again if the boot failures continue. A rollback then may find "
        "a value it did not write: if that is the value from before the apply, the rollback records it and writes "
        "nothing; if not, it stops with 'pre-state changed; automatic overwrite refused', records nothing, and "
        "control-observe has no rollback to observe. That is not a fault: do not retry the rollback; the signed plan's "
        "rollback_operation names the value from before the apply",
        HVCI_SECOND_ATTEMPT,
        "recovery: memory integrity cannot be turned off from inside a Windows that does not start; the way back is then "
        "the Windows Recovery Environment step on Microsoft's page: set the memory integrity value to 0, then restart ("
        + HVCI_PAGE + "); it is on the recovery card, and this project has not run it. " + CARD_PLACE,
    ),
    "lsa-protection": (
        RESTART_NOTICE,
        "plug-ins: with LSA protection on, LSA plug-ins that are not signed by Microsoft stop loading (Microsoft names "
        "smart card drivers, cryptographic plug-ins and password filters); the would-block report of a plan that changes "
        "the setting lists the ones the journal recorded, and a report that lists none does not show that there are "
        "none (" + LSA_PAGE + ")",
        "ASR rule for LSASS: this plan does not change it (asr-lsass); it stays as it is. The rule and LSA protection are "
        "two controls, each with its own row among the controls in the panel; control-observe for this plan records LSA "
        "protection only",
        "recovery: this control writes RunAsPPL 2, which Microsoft documents as protection without a UEFI variable, and "
        "its rollback writes the value from before back; a UEFI variable from an earlier RunAsPPL 1 is not removed by any "
        "registry value: that needs Microsoft's opt-out tool, which the recovery card names, and this project has not "
        "run it. " + CARD_PLACE,
    ),
}
# What control-observe counts after the restart, as context beside its observation (context()). The ids are the
# CodeIntegrity ones the event adapter also reads (windows_xml, events): 3087 is the memory integrity compatibility
# event (HVCI_ENABLEMENT_PAGE: "Generally, memory integrity compatibility events have EventID=3087"); 3033 and 3063 are
# what Windows writes when a process, "usually LSASS.exe", is refused a load under LSA protection (LSA_PAGE).
# UNVERIFIED on real Windows: that these ids are written as documented, and the data name ProcessNameBuffer, which is
# assumed as the adapter assumes it (rows 11.8 (d) and 11.9 (b)).
CODEINTEGRITY_LOG = "Microsoft-Windows-CodeIntegrity/Operational"
CONTEXT_IDS = {"hvci-enable": (3087,), "lsa-protection": (3033, 3063)}
CONTEXT_CAP = 10000
CONTEXT_SCRIPT = r"""
$since=$p.since
if($since -isnot [datetime]){$since=[datetime]::Parse($since,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind)}
$filter=@{LogName=$p.log;Id=@($p.ids | ForEach-Object {[int]$_});StartTime=$since.ToUniversalTime()}
$events=@()
try{$events=@(Get-WinEvent -FilterHashtable $filter -MaxEvents ([int]$p.cap))}
catch{if([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}
$rows=@(foreach($e in $events){
    $image=$null
    if($p.process){
        $node=([xml]$e.ToXml()).SelectSingleNode('/*[local-name()=''Event'']/*[local-name()=''EventData'']/*[local-name()=''Data''][@Name=''ProcessNameBuffer'']')
        if($null -ne $node){$image=[string]$node.InnerText}
    }
    [ordered]@{id=[int]$e.Id;image=$image}
})
[ordered]@{read=$rows.Count;rows=$rows} | ConvertTo-Json -Compress -Depth 3
"""

# One trusted folder in Defender's path exclusion list (design/windows-controls.md, "Trusted folder and
# defender-restore"). One mode, exclude. The folder comes only from the signed [defender] trusted_folder; the plan's
# states carry it as {"folder", "excluded"}. Apply adds that one entry, rollback removes that one entry, and only when
# this transaction's ledger holds apply_written, the record that wardbook's own Add-MpPreference returned without error.
# Sources (read 2026-12-01):
#   Set-MpPreference "overwrites any existing exclusions of the specified type" (never used for exclusions here);
#   Add-MpPreference adds "without affecting any existing values"; Remove-MpPreference removes "the specified exclusions
#   without affecting other existing values"; HideExclusionsFromLocalAdmins: "Exclusions aren't visible in
#   Get-MpPreference or Registry Editor"; Group Policy path exclusions, each path a value name; MpCmdRun -CheckExclusion:
#   https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-exclusions-configure
#   -ExclusionPath, "You can specify a folder to exclude all the files under the folder":
#   https://learn.microsoft.com/en-us/powershell/module/defender/add-mppreference
#   "If you attempt to remove an exclusion that is not in the list, this cmdlet reports the error":
#   https://learn.microsoft.com/en-us/powershell/module/defender/remove-mppreference
#   a folder exclusion covers every file and subfolder except reparse point subfolders; exclusions apply to scheduled,
#   on-demand and real-time scans; excluded files "can still generate antivirus behavioral or heuristic detections";
#   paths "follow normal Windows path rules and aren't case sensitive"; local changes merge with policy lists by default:
#   https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-exclusions-overview
#   exclusions are tamper protected only on a device managed by Intune or Configuration Manager with
#   DisableLocalAdminMerge; HKLM\SOFTWARE\Microsoft\Windows Defender\Features TPExclusions is then 1, otherwise 0:
#   https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-antivirus-exclusions
#   HideExclusionsFromLocalAdmins, HideExclusionsFromLocalUsers, DisableLocalAdminMerge (Defender CSP):
#   https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp
#   disabling local list merging, "only lists from management policies are used":
#   https://learn.microsoft.com/en-us/defender-endpoint/configure-local-policy-overrides-microsoft-defender-antivirus
# Not documented (seen or still UNVERIFIED: design/windows-controls.md): the JSON EXCLUSION_SCRIPT prints (entries as a list of strings, also
# for one entry and for none); what Get-MpPreference returns in ExclusionPath when the list is hidden (assumed: an
# entry that starts with "N/A") and what a non-administrator gets; that Add-MpPreference stores the entry spelled as
# given, that Get-MpPreference returns it so and that Remove-MpPreference with the same spelling removes it; that
# Defender compares exclusion paths ignoring letter case and a trailing backslash (entry_key folds ASCII letters only);
# the Group Policy value names DisableLocalAdminMerge, HideExclusionsFromLocalAdmins and HideExclusionsFromLocalUsers
# directly under DEFENDER_POLICY and the path as value name under Exclusions\Paths; the Policy Manager value names in
# EXCLUSION_CSP; that the Features key is readable and TPExclusions is absent or 0 on an unmanaged PC with tamper
# protection on, and that Add-MpPreference -ExclusionPath then takes effect, without a restart.
#
# The list is one reading; Defender's own answer is the other. Microsoft documents `MpCmdRun.exe -CheckExclusion -Path
# <folder>` (platform 4.18.2111-5.0 or later, elevated): "is excluded. Exit code is 0." or "is not excluded. Exit code
# is 1.", and that it also answers "excluded" when a parent folder is (exclusions-configure page above). MpCmdRun.exe is
# in %ProgramFiles%\Windows Defender and, "always" the latest, in %ProgramData%\Microsoft\Windows Defender\Platform\
# <version>: https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus
# Seen in English only (design/windows-controls.md): that the process exit code is 0 or 1 as that sentence reads; that the tool prints those English words on
# every Windows language (they are required: exit code 1 is also what a tool gives that failed for another reason, so
# "not excluded" counts only with its words, and on a Windows where the tool prints other words every answer is
# "unknown", which ends in unconfirmed, never in a wrong record: THE FIRST THING TO TEST, in the display language of
# the target PC); its output encoding and stream (UTF-8 and UTF-16 are read, from standard output and standard error);
# that it answers within 60 seconds and changes nothing; that the Platform folder names order as version numbers; and
# that the answer changes at once after Add-MpPreference and Remove-MpPreference.
#
# The folder itself: a folder exclusion does not cover reparse point subfolders, and "a reparse point folder created
# after the Microsoft Defender Antivirus service starts isn't recognized as a valid exclusion target until you restart
# Windows" (exclusions-overview page above): so a folder that a non-administrator can rename, replace or write to is
# refused (folder_problem here, control.trusted_ready for the access rights).
# Not documented (seen or still UNVERIFIED: design/windows-controls.md): that GetDriveTypeW reports 3 (fixed) for an internal disk and another value for network, RAM and CD
# drives and for USB sticks (an external USB hard disk commonly reports 3 as well, so the drive type does not tell an
# internal disk from one that can be unplugged; the access check applies to it all the same); that os.path.realpath
# returns the path unchanged for a real folder and another path for a junction, a substituted drive and an 8.3 name;
# that FOLDER_CREATE produces a folder the access check accepts.
TRUSTED_FOLDER = "mp-trusted-folder"
DRIVE_FIXED = 3  # GetDriveTypeW
FOLDER_IDS = {"ProgramData": "62ab5d82-fdc1-4dc3-a9dd-070d1d495d97", "ProgramFiles": "905e63b6-c1bf-494e-b29c-65b732d3d21a"}
PLATFORM_VERSION = re.compile(r"([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})(?:-([0-9]{1,9}))?")
CHECK_SECONDS = 60
# The one line the owner runs, in an elevated Windows PowerShell, when the trusted folder does not exist. No command
# is ever printed for a folder that exists: a program without administrator rights may have made it first (any
# signed-in user can create a folder on a drive root) and may hold it open, and a command that changes owner or access
# rights below it follows a junction planted inside. So the line creates the folder together with its owner and
# access list, and changes nothing if the name is taken. Sources (read 2026-12-02):
#   .NET Framework Directory.CreateDirectory(String, DirectorySecurity): "Use this method overload to create a
#   directory with access control, so there is no chance the directory can be accessed before security is applied";
#   "If the directory already exists, this method does not create a new directory, but it returns a DirectoryInfo
#   object for the existing directory"; .NET Framework only, which is what Windows PowerShell 5.1 runs on:
#   https://learn.microsoft.com/en-us/dotnet/api/system.io.directory.createdirectory?view=netframework-4.8.1
#   New-Item is not used: Microsoft does not document that it fails on an existing folder, and with it the folder
#   would carry the drive's inherited access list until a second command replaced it:
#   https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/new-item?view=powershell-5.1
# The access list (SDDL): owner Administrators; nothing inherited (P); Administrators and SYSTEM full control; Users
# read and run (0x1200a9), so a restored program can be started without elevation.
# Seen on the test machine: an elevated administrator may name Administrators as the owner at creation; the folder then
# passes the access check. UNVERIFIED: that the line fails clearly in PowerShell 7, which lacks the overload. Checked here without
# touching a disk: Windows PowerShell 5.1 has the overload and reads the SDDL as written; a throw stops the line.
FOLDER_SDDL = "O:BAG:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"
FOLDER_CREATE = ("if (Test-Path -LiteralPath '{folder}') {{ throw '{folder} exists now: do not use it' }}; "
                 "$s = New-Object Security.AccessControl.DirectorySecurity; "
                 "$s.SetSecurityDescriptorSddlForm('" + FOLDER_SDDL + "'); "
                 "[IO.Directory]::CreateDirectory('{folder}', $s) | Out-Null")
FOLDER_MISSING, FOLDER_UNUSABLE = "missing", "unusable"  # folder_problem's two kinds
FOLDER_NO_ADOPT = ("Do not use it. wardbook never adopts something that already exists under this name and prints no "
                   "commands that change it: name another folder in the signed configuration ([defender] "
                   "trusted_folder), or remove what is there yourself if you know what it is")
LIST_NEEDS_ADMIN = "this console is not elevated, and Defender shows its exclusion list only to administrators"
EXCLUSION_HIDDEN = ("HideExclusionsFromLocalAdmins", "HideExclusionsFromLocalUsers")  # under DEFENDER_POLICY
EXCLUSION_MERGE = "DisableLocalAdminMerge"  # under DEFENDER_POLICY: local entries are then not used
EXCLUSION_CSP = ("ExcludedPaths", EXCLUSION_MERGE, *EXCLUSION_HIDDEN)  # under POLICY_MANAGER
EXCLUSION_PATHS = DEFENDER_POLICY + r"\Exclusions\Paths"
TP_EXCLUSIONS = (DEFENDER_LOCAL + r"\Features", "TPExclusions")
MAX_EXCLUSIONS = 4096
EXCLUSION_SCRIPT = r"""
$policy=@()
if(Test-Path -LiteralPath $p.paths){$policy=@((Get-Item -LiteralPath $p.paths).GetValueNames() | ForEach-Object {[string]$_})}
$prop=(Get-MpPreference).PSObject.Properties['ExclusionPath']
if($null -eq $prop){throw 'Defender did not return the ExclusionPath property'}
$entries=@($prop.Value | Where-Object {$null -ne $_} | ForEach-Object {[string]$_})
if($entries.Count -gt $p.limit -or $policy.Count -gt $p.limit){throw 'the exclusion list is longer than this helper reads'}
[ordered]@{entries=$entries;policy=$policy} | ConvertTo-Json -Compress
"""
EXCLUSION_MANUAL = (
    "Open an elevated Windows PowerShell (Run as administrator).",
    "(Get-MpPreference).ExclusionPath, and check that {folder} is listed.",
    "Remove-MpPreference -ExclusionPath '{folder}'",
    "(Get-MpPreference).ExclusionPath again: {folder} is no longer listed. Never use Set-MpPreference -ExclusionPath: "
    "it replaces the whole list.",
)

# App Control for Business, AUDIT MODE ONLY (wardbook/appcontrol.py, design/app-control-audit.md). One mode, audit;
# no enforcing mode exists. No Group Policy, no MDM: the local multiple-policy deployment with CiTool, by policy ID.
# Sources (read 2026-11-30):
#   CiTool ships with Windows 11 22H2 and later; --update-policy, --remove-policy, --list-policies, -json; IsSystemPolicy
#   marks Windows-managed policies, never touched; "Is Currently Enforced" (IsEnforced) means active, not enforcing:
#   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/citool-commands
#   deployment with CiTool --update-policy of {PolicyId}.cip, Windows 11 22H2 and later:
#   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/deployment/deploy-appcontrol-policies-with-script
#   removal: "Beginning with the Windows 11 2024 update, unsigned policies can be removed using CiTool.exe without
#   requiring a restart"; the two Active folders; never delete by wildcard; boot-failure steps:
#   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/deployment/disable-appcontrol-policies
#   cmd.exe is not controlled by App Control; script enforcement puts interactive PowerShell into Constrained Language
#   Mode even in audit mode unless option 11 is set in every policy:
#   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/script-enforcement
#   ConvertFrom-CIPolicy -XmlFilePath -BinaryFilePath: https://learn.microsoft.com/en-us/powershell/module/configci/convertfrom-cipolicy
#   Windows 11 Pro: App Control policies are effective on all editions; its PowerShell cmdlets are unavailable only on
#   Home; CiTool is inbox from 22H2: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/feature-availability
# Not documented, seen on the test machine (design/app-control-audit.md): the exact JSON CiTool prints (Policies[].PolicyID, IsSystemPolicy,
# IsEnforced as bool or "True"/"False", Version as the VersionEx number); that CiTool needs no keypress with -json and
# stdin closed; that ConvertFrom-CIPolicy output is byte-identical for identical XML; that the policy is active right
# after --update-policy (that no event 3095 comes is UNVERIFIED: it was not looked for); that removal is immediate.
# --list-policies does NOT run unelevated on the test machine (Windows 11 build 26300.9457, 8 December 2026): from a
# prompt at medium integrity it is refused with access denied (ACCESS_DENIED_EXIT below), so there a plan for this
# control is made from an elevated prompt: app_policies names the cause (NeedsAdministrator) and control-plan adds
# what to do. UNVERIFIED: whether other builds list unelevated.
# Microsoft documents no listing field for audit versus enforced and no policy file location (citool-commands, read
# 2026-11-30). Seen there too: a PolicyOptions list of rule-option names as in the policy XML; without it the mode is
# "unknown", never audit. Seen in effect: --update-policy -json prints an object with an integer OperationResult (0 success);
# CiTool copies the .cip byte for byte to CiPolicies\Active\{ID}.cip, the folder the removal page names.
# Seen: a boolean IsSignedPolicy per listed policy; absent or not a boolean is "unknown", never unsigned. A rollback
# removes a policy the listing reports as unsigned, or one whose signed state is unknown (never one listed as signed) only
# on ledger proof: the deployed file has the SHA-256 of a binary this plan recorded (apply_binary), which rests on the
# undocumented byte-for-byte copy (seen). Seen: that the text listing (CiTool -lp, no -json) has a "Policy is Signed" line.
# Seen for wardbook's own policy: that PolicyOptions spells the names as RULE_OPTIONS does (compared ignoring case and surrounding
# whitespace); any other name makes the mode "unknown".
APPCONTROL = "appcontrol-audit"
SAC = (SYSTEM + r"\CI\Policy", "VerifiedAndReputablePolicyState")  # Smart App Control: 0 off, 1 enforce, 2 evaluation
STORE = r"%ProgramFiles%\WardbookControlLedger\appcontrol"
APPCONTROL_MANUAL = [
    "Open an elevated Command Prompt (cmd.exe, Run as administrator). PowerShell is not needed.",
    r'"%SystemRoot%\System32\CiTool.exe" --remove-policy ' + appcontrol.POLICY_ID + " -json",
    r'"%SystemRoot%\System32\CiTool.exe" --list-policies -json, and check that ' + appcontrol.POLICY_ID
    + " is no longer listed. Do not remove any other policy; never one with IsSystemPolicy true.",
    "If Windows does not start: Advanced Boot Options, Disable Driver Signature Enforcement (one start only); sign in; "
    "in an elevated Command Prompt delete only %SystemRoot%\\System32\\CodeIntegrity\\CiPolicies\\Active\\"
    + appcontrol.POLICY_ID + ".cip; run mountvol S: /s, delete only S:\\EFI\\Microsoft\\Boot\\CiPolicies\\Active\\"
    + appcontrol.POLICY_ID + ".cip if it exists, run mountvol S: /d; restart. Never delete by wildcard: Windows' own "
    "policies live in the same folders. BitLocker may ask for its recovery password.",
]
INSPECT = (r'Inspect it from an elevated Command Prompt: "%SystemRoot%\System32\CiTool.exe" --list-policies -json, the entry '
           "with PolicyID " + appcontrol.POLICY_ID + " (FriendlyName, Version, IsSignedPolicy, IsEnforced).")
FOREIGN_MANUAL = [
    INSPECT + " If it is signed, the signed-policy removal steps on Microsoft's page apply instead of the ones below.",
    *APPCONTROL_MANUAL,
]
# Words only, no commands: this code has never removed a signed policy and must not invent the steps.
SIGNED_REMOVAL = ("removing a signed App Control policy with CiTool --remove-policy, or by deleting its file, can prevent "
                  "Windows from starting; wardbook deploys only an unsigned policy, so it did not deploy a signed one; "
                  "the policy's owner removes it with Microsoft's documented procedure for signed policies (the page on "
                  "removing App Control policies: in outline, a signed replacement that allows unsigned policies is "
                  "deployed and Windows restarted before anything is removed; follow that page, not this summary)")


def catalog():
    """Original registry, auditing and ASR catalog retained for baseline inventory callers."""
    result = {key: {"modes": ["harden"], "target": "HKLM\\" + path + "\\" + name,
                    "effect": desc, "activation": activation}
              for key, (path, name, _, desc, activation) in REGISTRY.items()}
    for key, (guid, bits) in AUDIT.items():
        result[key] = {"modes": ["harden"], "target": guid, "activation": "next-event",
                       "effect": "Add success and failure auditing. Security log volume may increase substantially."
                       if bits == 3 else "Add successful process lifecycle auditing."}
    for name, guid in ASR.items():
        result["asr-" + name] = {"modes": ["audit", "block"] if name in ASR_NO_WARN else ["audit", "warn", "block"],
                                 "target": guid, "activation": "defender-policy",
                                 "effect": "Change only this Defender ASR rule. Block mode can interrupt applications."}
    return result


def all_controls():
    entries = catalog()
    for name, pref in PREFERENCES.items():
        entries[name] = {"modes": list(pref.modes), "target": pref.parameter,
                         "effect": pref.effect, "activation": "defender-policy"}
    entries[APPCONTROL] = {"modes": ["audit"], "target": "App Control policy " + appcontrol.POLICY_ID,
                           "effect": "Deploy one unsigned App Control policy in audit mode: it blocks nothing and logs "
                                     "what it would block. Audit only; this version has no enforcing mode.",
                           "activation": "immediate"}
    entries[TRUSTED_FOLDER] = {"modes": ["exclude"], "target": "ExclusionPath: the signed [defender] trusted_folder",
                               "effect": "Add the one folder named by the signed [defender] trusted_folder to Defender's "
                                         "path exclusions. Defender then scans nothing in that folder: everything in it is "
                                         "unchecked. No other exclusion is changed.",
                               "activation": "defender-policy"}
    return entries


def defender_setting(control):
    """A control that changes a Defender setting through its cmdlets: it needs Defender active with real-time protection."""
    return control in PREFERENCES or control == TRUSTED_FOLDER


def preference_value(pref, state):
    """state is {"value": effective, "stored": True | False | "unknown"}; False means not configured locally."""
    if (not isinstance(state, dict) or set(state) != {"value", "stored"} or type(state["value"]) is not int
            or state["value"] not in pref.readable
            or not (state["stored"] == "unknown" if pref.local_key is None else type(state["stored"]) is bool)
            or state["stored"] is False and state["value"] != pref.default):
        raise Invalid("Defender returned an unknown preference value; exact rollback is unavailable")
    return state["value"]


def control_modes(control):
    if control in PREFERENCES:
        return tuple(PREFERENCES[control].modes)
    if control.startswith("asr-"):
        return ("audit", "block") if control[4:] in ASR_NO_WARN else ("audit", "warn", "block")
    return ()


def prerequisite(control, mode):
    """True for a mode that a later, stronger mode of the same control requires this tool to have applied."""
    return any(mode in weaker_modes(control, m) for m in control_modes(control))


def weaker_modes(control, mode):
    """The modes of this control whose apply by this tool must precede a plan for mode, and from whose ledger entry a
    would-block report for that plan may start: ORDER's for a preference, ASR_ORDER's tuple for a rule, limited to the
    modes the control has. Empty for every other control and mode. The caller picks the ledger entry
    (control.weaker_entries); prior_apply decides whether an entry counts."""
    modes = control_modes(control)
    if control.startswith("asr-"):
        return tuple(m for m in ASR_ORDER.get(mode, ()) if m in modes) if mode in modes else ()
    return (ORDER[mode],) if mode in ORDER and mode in modes and ORDER[mode] in modes else ()


def asr_held(control, state):
    """The weaker mode an attack-surface rule is in by its stored action: audit under a 2, warn under a 6; None under
    any other action and for every control that is not a rule. It is the mode whose apply by this tool a stronger
    plan must follow (desired), and at whose ledger entry that plan's would-block report starts (control.planned_report,
    control.steps): never the other weaker mode, although both may precede a block."""
    if not control.startswith("asr-") or not isinstance(state, dict) or type(state.get("action")) is not int:
        return None
    return {ASR_ACTION["audit"]: "audit", ASR_ACTION["warn"]: "warn"}.get(state["action"])


def prior_apply(control, mode, ledger, held=None):
    """Does the control ledger (in ledger order) hold an apply or confirmation by this tool of any mode that must
    precede mode (weaker_modes: for a rule an audit before a warn, an audit or a warn before a block), not since rolled
    back and later than the last rollback of any apply of such a weaker mode? A rule's read-backs are read by
    ASR_ACTION: 2 as audit, 6 as warn, and only the weaker modes of mode count. held, for a rule: the one weaker mode
    whose apply must be found (the mode the rule is in now); the rollback of an apply of any weaker mode still cancels
    what came before it."""
    weaker_list = weaker_modes(control, mode)
    rows = [e for e in ledger if e.get("source") == "control-helper" and isinstance(e.get("fields"), dict)
            and e["fields"].get("item") == control]
    undone = {e["record"] for e in rows if e["action"] == "rollback_intent"}
    def done(state, modes=weaker_list):
        if control in PREFERENCES:
            return isinstance(state, dict) and state.get("value") == PREFERENCES[control].modes[weaker_list[0]]
        return any(state == {"action": ASR_ACTION[m]} for m in modes)
    counted = weaker_list if held is None else tuple(m for m in weaker_list if m == held)
    weaker = {e["record"] for e in rows if e["action"] == "apply_intent" and done(e["fields"].get("target"))}
    last = max((i for i, e in enumerate(rows) if e["action"] == "rollback_intent" and e["record"] in weaker), default=-1)
    return any(i > last and e["action"] in ("apply_configured", "apply_confirmed") and e["record"] not in undone
               and done(e["fields"].get("readback"), counted) for i, e in enumerate(rows))


def through_unmatched(key):
    """What a text says of a THROUGH_KEY value that is the key of no observation this tool cannot read; empty when
    there is no such value (key None). Such a value may be the key of a record this tool can read: that is the attempt
    the last clause answers."""
    if key is None:
        return ""
    return ('. The signed configuration names the record key "' + key + '" as the last to be passed over ([controls] '
            + THROUGH_KEY + "), which matches no record this tool cannot read, so it lifts nothing: a record this tool "
            "can read is never passed over")


# A row of this kind without a key cannot come out of a control ledger: journal.inspect refuses a ledger that holds
# a record without a 64-hex key ("invalid or duplicate evidence key") before control.steps has any row to hand over,
# and journal.append stores no such record (tests/test_controls.py shows both). second_attempt is still a function
# that takes any list, so the case has its own message, and nothing in the signed configuration lifts it.
KEYLESS = ("an observation of memory integrity in a form this tool does not write has no record key as the journal "
           "writes one (64 lowercase hexadecimal digits). A control ledger cannot hold such a record: reading the "
           'ledger refuses it first, with "invalid or duplicate evidence key". No entry in the signed configuration '
           "lifts it")


def unreadable_observation(refusing, folder, every, through=None):
    """The refusal of apply_observations of memory integrity that are not in the form this tool writes, with the way
    out. refusing: the evidence rows, each with a key (KEYLESS is the other case); folder: the control ledger's path
    for the message (None: named in words); every: the keys of all such rows in the ledger, in ledger order, those the
    signed configuration already passes over included, because the line this refusal gives replaces the one that is
    there; through: the configuration's THROUGH_KEY value (None when absent).
    The line this refusal gives always loads, whatever the number of such records a ledger holds: it is THROUGH_KEY
    with the key of the last of them, one key of SKIP_FORM (a ledger holds no key twice: journal.inspect refuses
    that, "invalid or duplicate evidence key"). The refusal tells the first SKIP_SHOWN refusing records and the last
    and counts the rest, so its length does not grow with the ledger.
    The way out is a signed entry and never a change to the ledger: the row was read and only its form is
    foreign, so passing it over always works. An earlier release named moving files out of the ledger here. A probe
    on a scratch ledger showed what that does: the next write uses the sequence numbers of the moved files again, so
    they can never be put back (broken journal chain); receipts exported before then conflict with the ledger; and
    "that file and every higher one" takes real records of a switch-off with it. So the text says to remove nothing.
    A row that came in through a signed receipt is not judged at all (second_attempt reads this tool's own rows only),
    so this refusal means a row written by hand, by a fault, or by a later release in another form."""
    one, kept = len(refusing) == 1, len(every) - len(refusing)
    def told(entry):
        names = [what + ' "' + entry[k] + '"' for k, what in (("record", "the transaction id"),
                                                             ("config", "the configuration hash"))
                 if isinstance(entry.get(k), str)]
        return 'the record with the key "' + entry["key"] + '"' + (" (it names " + " and ".join(names) + ")" if names else "")
    if len(refusing) > SKIP_SHOWN + 1:
        records = ("; ".join(told(entry) for entry in refusing[:SKIP_SHOWN]) + "; and "
                   + str(len(refusing) - SKIP_SHOWN) + " more, the last of them " + told(refusing[-1]))
    else:
        records = "; ".join(told(entry) for entry in refusing)
    return ("the control ledger holds " + ("an observation" if one else str(len(refusing)) + " observations") + " of "
            "memory integrity in a form this tool does not write, and this tool refuses to judge a second apply by a "
            "record it cannot read: " + records + ". The control ledger is "
            + (folder or "WardbookControlLedger under Program Files") + "; leave it as it is. The entry [controls] "
            + RETRY_KEY + " does not lift this. The way out is your "
            "decision, recorded in the signed configuration, to pass " + ("that record" if one else "those records")
            + " over: in the table [controls] set " + THROUGH_KEY + ' = "' + every[-1] + '"'
            + ("" if through is None else " in place of the key that line names now")
            + ", sign the configuration and make a new plan. That is the key of the last such observation. The line "
            "passes over every such observation that the ledger holds up to and including that record ("
            + str(len(every)) + " now"
            + ("" if not kept else ", of which the signed configuration already passes over " + str(kept))
            + ") as if it were absent: what those records recorded is judged by no one. A record this tool can read is "
            "never passed over, and a record this tool cannot read that the ledger receives after that one still refuses")


def foreign_observation(entry):
    """Is this apply_observation of hvci-enable (a control ledger evidence row) in a form this tool does not write?
    Such a row is neither judged nor silently skipped: second_attempt refuses it, or passes it over when the signed
    configuration names it or a later such row as the last to be passed over (THROUGH_KEY)."""
    fields = entry["fields"]
    seen, context = fields.get("provider"), fields.get("context")
    counts = context.get("counts") if isinstance(context, dict) else None
    counts = counts.get("3087") if isinstance(counts, dict) else None
    return (not isinstance(entry.get("record"), str) or not isinstance(entry.get("occurred"), str)
            or type(fields.get("matches")) is not bool or not isinstance(seen, dict)
            or any(type(seen.get(k)) is not bool for k in ("vbs_running", "memory_integrity_running"))
            or (context is not None and (not isinstance(counts, dict) or type(counts.get("count")) is not int
                                         or counts["count"] < 0 or type(counts.get("at_least")) is not bool)))


def off_after_apply(entry):
    """What one apply_observation of hvci-enable (a control ledger evidence row) recorded that speaks against applying
    memory integrity again, as a list of statements; empty when it recorded none. control-observe makes such a row
    only after a full start of Windows that followed the apply (control.full_start_after). A row in a form this tool
    does not write is not judged here: second_attempt refuses it, or passes it over when the signed configuration
    says so (foreign_observation, THROUGH_KEY). Each of these is enough alone:
    - matches false: the value this tool applied was not in place after that start. It is the only trace this tool
      can have of Windows turning memory integrity off by writing the value (what Windows writes then is UNVERIFIED,
      no checklist row yet). A person who changed the value leaves the same record: the refusal says it cannot tell.
    - memory integrity not running while VBS ran: memory integrity itself did not start though the thing it runs in
      did. With the value in place that is what a switch-off that does not write the value would look like; with the
      value gone it is the first case again.
    - a 3087 count above zero: Windows itself named a driver in that start. The count's window begins at the
      operating-system start that followed this transaction's apply (control.observed_context), so it holds no event
      from before the apply. Counts that could not be read (context null) are no evidence either way.
    Not enough alone: memory integrity not running while VBS did not run either, with the value in place. Memory
    integrity cannot run without VBS, so that record shows that VBS did not start (virtualization switched off in the
    firmware, a virtual machine without it, another hypervisor: none observed by this project), and says nothing
    about a driver. A second apply then writes what the first did, with what the first risked. UNVERIFIED: that
    Windows never turns VBS off with memory integrity; if it does, this case hides a switch-off (same missing row)."""
    if foreign_observation(entry):
        raise Invalid("an observation of memory integrity in a form this tool does not write cannot be judged")
    fields, said = entry["fields"], []
    seen, context = fields["provider"], fields.get("context")
    counts = context["counts"]["3087"] if context is not None else None
    if not fields["matches"]:
        said.append("the value this tool had applied was no longer in place")
    if seen["vbs_running"] and not seen["memory_integrity_running"]:
        said.append("memory integrity was not running while virtualization-based security was")
    if counts is not None and counts["count"]:
        said.append(("at least " if counts["at_least"] else "") + str(counts["count"]) + (
            " compatibility event (CodeIntegrity 3087) was counted" if counts["count"] == 1
            else " compatibility events (CodeIntegrity 3087) were counted"))
    return said


def second_attempt(control, ledger, retry, folder=None, through=None):
    """Refuse a second apply of memory integrity that this tool's own record speaks against, unless the signed
    configuration names that record; and refuse to judge one at all while the ledger holds an observation this tool
    cannot read, unless the signed configuration names that record to be passed over. control.steps asks only on a run
    that is going to write, with the control ledger's evidence rows (in ledger order), the configuration's RETRY_KEY
    and THROUGH_KEY values (None when absent) and the ledger folder for the message (None: the usual one).
    Observations this tool cannot read (foreign_observation) are settled first. Every one up to and including the one
    whose key THROUGH_KEY names is passed over, which means judged as if absent, when that is the key of one of them;
    every later one refuses, and so does every one when the key is that of none of them. The refusal gives the line
    that passes all of them over (unreadable_observation). The key reaches nothing else: a row this tool can read is
    judged whatever the line names and wherever the row stands, so the skip cannot get an apply past a record of a
    switch-off.
    Then the record is the newest readable apply_observation of hvci-enable for which off_after_apply finds something,
    of any transaction; older ones are not looked at, so a record the configuration has already named does not refuse
    again once a newer one exists, and the newer one needs its own entry. Nothing else lifts the refusal: no later
    observation, no rollback of that transaction (it says nothing about the cause), no lapse of time.
    Returns {} when nothing was passed over and there is no such record; "skipped_records": {...} when THROUGH_KEY
    passed a record over; "retry_acknowledged": {...} when retry names the record's transaction. control.steps keeps
    what is returned in the apply intent and in the output. Every other control: {}."""
    if control != "hvci-enable":
        return {}
    rows = [entry for entry in ledger
            if entry.get("source") == "control-helper" and entry.get("action") == "apply_observation"
            and isinstance(entry.get("fields"), dict) and entry["fields"].get("item") == control]
    foreign = [entry for entry in rows if foreign_observation(entry)]
    if any(not isinstance(entry.get("key"), str) or not re.fullmatch(SKIP_FORM, entry["key"]) for entry in foreign):
        raise Invalid(KEYLESS)
    # The position of the THROUGH_KEY record among the unreadable ones, -1 when it is the key of none of them.
    last = max((i for i, entry in enumerate(foreign) if entry["key"] == through), default=-1)
    passed, refusing = foreign[:last + 1], foreign[last + 1:]
    # Said in every refusal below when the line is there and lifts nothing. When it passed a record over it is "".
    idle = through_unmatched(through if last < 0 else None)
    if refusing:
        raise Invalid(unreadable_observation(refusing, folder, [entry["key"] for entry in foreign], through) + idle)
    result = {}
    if passed:
        one = len(passed) == 1
        # Bounded whatever the number of records: they are told by the one key and the count.
        result["skipped_records"] = {"count": len(passed), "through": through, "statement": (
            'the signed configuration names the record key "' + through + '" as the last to be passed over ([controls] '
            + THROUGH_KEY + "), which passes over every observation of memory integrity this tool cannot read that the "
            "control ledger holds up to and including that record: this apply was judged without "
            + ("an observation" if one else str(len(passed)) + " observations")
            + " of memory integrity in the control ledger that this tool cannot read. What "
            + ("that record" if one else "those records") + " recorded was judged by no one")}
    found = None
    for entry in rows:
        if not foreign_observation(entry):
            said = off_after_apply(entry)
            if said:
                found = (entry, said)
    if found is None:
        return result
    (entry, said), key = found, "[controls] " + RETRY_KEY
    record = ("control-observe for transaction " + entry["record"] + " recorded at " + entry["occurred"] + ", after the "
              "restart that followed its apply, that " + "; ".join(said))
    if retry == entry["record"]:
        return {**result, "retry_acknowledged": {"transaction": entry["record"], "observed": entry["occurred"], "statement": (
            "the signed configuration names transaction " + entry["record"] + " as acknowledged (" + key + "): this "
            "apply writes memory integrity again although " + record + ". This tool has not checked that the cause "
            "was removed")}}
    unmatched = "" if retry is None else (
        ". The signed configuration names transaction " + retry + " there, which does not match: it is not the "
        "transaction of the newest such record (it is older, of another control, or unknown to this record), so it "
        "lifts nothing")
    raise Invalid(
        "this tool's own record speaks against applying memory integrity again: " + record + ". This tool cannot tell "
        "why from that record. If Windows turned memory integrity off by itself, the safeguard that did it is not "
        "known to work a second time (Microsoft: it is available only while BootId is less than EnabledBootId + 3), "
        "and a second apply over the same driver can end in a Windows that does not start. First update or remove the "
        "driver that Windows names (events 3087 in Event Viewer > Applications and Service Logs > Microsoft > Windows > "
        "CodeIntegrity > Operational; the recovery card names the driver steps: it is " + CARD_WHERE + "), or find the other cause; "
        "this tool cannot check that you did. Then record your decision in the signed configuration: in the table [controls] "
        "set " + RETRY_KEY + ' = "' + entry["record"] + '", sign the configuration and make a new plan. Nothing else '
        "lifts this refusal: not a rollback of that transaction, and no lapse of time" + unmatched + idle)


def notice(control, mode, provider, confirm=False, retry=None, through=None):
    """Plain statements for the signed plan about checks that planning cannot make or that the owner must accept.
    retry, through: the signed configuration's RETRY_KEY and THROUGH_KEY values, None when absent; read for memory
    integrity only.

    No line is informational or time-varying: apply recomputes the list and requires it to equal the signed one."""
    lines = []
    if control == TRUSTED_FOLDER:
        return exclusion_notice(provider, confirm)
    if confirm:
        lines.append(f"confirm-only: the setting is already in {mode} mode, so this plan changes nothing, creates no "
                     "restore point and records apply_confirmed in the control ledger; it needs no guest evidence, also "
                     "in production; apply "
                     "refuses it if the current state differs from the reviewed state, and a later stronger mode needs "
                     "its own plan with evidence")
    # A warn that is already in place is only confirmed, and no order is asked of that: the line would be untrue.
    weaker = () if confirm else weaker_modes(control, mode)
    if weaker:
        lines.append(f"order enforced at apply: this {mode} plan applies only if the control ledger records an apply of "
                     + " or ".join(weaker) + (" for this rule" if control.startswith("asr-") else " for this control")
                     + " by this tool, not since rolled back; planning reads the ledger only for a plan that carries a "
                     "would-block report, and apply checks the order again")
    if control.startswith("asr-") and mode == "warn":
        lines.append("Windows shows its own prompt only for rules that notify (ASR reference); unblocking needs "
                     "administrator approval on current platforms (file 03; row 11.3).")
    if cloud_rule(control):
        lines.append("this rule acts only with Microsoft cloud membership (MAPSReporting 1 or 2), which the guest and "
                     "this PC must share; apply refuses when membership is not 1 or 2")
    if control in AUDIT:
        lines.append(AUDIT_VOLUME)
    lines.extend(RESTART_NOTICES.get(control, ()))
    if control == "hvci-enable" and retry is not None:
        # A fact of the signed configuration, which the plan binds (config_sha256). Whether it matches this tool's
        # record is not known at planning: second_attempt answers that at apply.
        lines.append("acknowledged: the signed configuration names transaction " + retry + " as acknowledged ([controls] "
                     + RETRY_KEY + "). That lifts this tool's refusal of a second apply only if it is the transaction "
                     "the refusal names, which is the one of the newest record that speaks against the apply; this "
                     "tool has not checked that the driver Windows named was updated or removed")
    if control == "hvci-enable" and through is not None:
        # Also a fact of the signed configuration. Whether the key is that of a record this tool cannot read is not
        # known at planning: second_attempt answers that at apply. The one key stands for any number of such
        # records: the line is of one length however many it passes over, so the plan's size does not depend on the
        # ledger.
        lines.append('passed over: the signed configuration names the record key "' + through + '" as the last to be '
                     "passed over ([controls] " + THROUGH_KEY + "). That lifts this tool's refusal to judge a second "
                     "apply only if it is the key of an observation of memory integrity in the control ledger that this "
                     "tool cannot read, and then for that record and for every such observation the ledger holds before "
                     "it; what those records recorded is then judged by no one, and this plan does not say how many "
                     "they are. A key that matches no such record lifts nothing, a record this tool can read is never "
                     "passed over, and such an observation that the ledger holds after that record still refuses")
    if control in PREFERENCES:
        pref = PREFERENCES[control]
        lines.append("tamper protection is " + ("on" if provider.get("tamper") else "off") + "; Microsoft is not known to "
                     "protect this preference (UNVERIFIED); if Windows ignores the write, apply stops on the readback "
                     "mismatch after the restore point and the intent entry are recorded")
        lines.append("device-management (Policy Manager) ownership is readable only by administrators and is checked "
                     "at apply and rollback, not at planning")
        if pref.local_key is None:
            lines.append("no documented read-only source tells whether a local value is stored, so rollback writes the "
                         "recorded value explicitly with Set-MpPreference, even if the setting was not configured before")
        if control == "mp-cfa" and mode == "block-disk":
            lines.append(CFA_BLOCK_DISK)
    if control == APPCONTROL:
        lines.extend(appcontrol_notice(provider))
    return lines


def appcontrol_notice(provider):
    pid = appcontrol.POLICY_ID
    system = provider.get("system_policies") if isinstance(provider, dict) else None
    return [
        "what it does: deploys one unsigned App Control policy, " + pid + ", in audit mode. It blocks nothing: for every "
        "program, library or driver the policy would block if it enforced, Windows runs it and logs event 3076, and "
        "wardbook turns those events into a would-have-been-blocked report with proposed rules for you to review",
        "what it does not do: it blocks, quarantines and deletes nothing, approves no program and adds no rule; it does "
        "not judge scripts run by cmd.exe, Node or Python; this version has no enforcing mode at all",
        "scripts are NOT audited: with script enforcement disabled (option 11), PowerShell scripts (.ps1), VBScript and "
        "JScript run without any App Control check, so the report never lists them",
        "script-language risk: Microsoft documents that an App Control policy that enforces scripts puts interactive "
        "PowerShell into Constrained Language Mode and blocks MSHTA and MSXML even when the policy is only in audit mode; "
        "the wardbook helper itself runs PowerShell. This policy carries rule option 11 Disabled:Script Enforcement, so "
        "PowerShell keeps Full Language Mode. Option 11 does not cover COM object checks (whether an audit policy changes "
        "COM behaviour is UNVERIFIED)",
        "the policy is Microsoft's AllowMicrosoft.xml example with its options replaced; its exact content is fixed by "
        "the code and its SHA-256 is in forward_operation; the template's option 19 (Dynamic Code Security) is "
        "removed because it has no audit mode, and option 4 (which distrusts Windows Insider builds) is never set",
        "apply reads the policy list again with CiTool and refuses if any App Control policy that wardbook did not "
        "create is present (Windows-managed policies with IsSystemPolicy true are left alone: "
        + ("none listed" if not system else str(len(system)) + " listed") + "), or if Smart App Control is on or "
        "evaluating",
        "rollback runs cmd.exe, not PowerShell: CiTool.exe --remove-policy " + pid + " -json. No restart is needed on "
        "Windows 11 24H2 or later (this control requires it); CiTool --list-policies then no longer lists the policy, "
        "before and after any restart",
        "the helper's own checks (code protection, ledger location, restore point) use PowerShell; if PowerShell or the "
        "helper cannot run, remove the policy by hand: " + " | ".join(APPCONTROL_MANUAL),
    ]


def powershell_language():
    """{"mode", "reason"}: the language mode of the helper's PowerShell. mode None means the probe itself failed, which
    the caller treats as restricted, like any mode other than FullLanguage."""
    try:
        mode = powershell("$ExecutionContext.SessionState.LanguageMode.ToString() | ConvertTo-Json -Compress")
    except (Invalid, OSError, ValueError, subprocess.SubprocessError) as exc:  # the failure is the answer, reported
        return {"mode": None, "reason": type(exc).__name__ + ": " + str(exc)[:300]}
    if not isinstance(mode, str) or not mode:
        return {"mode": None, "reason": "the probe returned no language mode"}
    return {"mode": mode, "reason": None}


def device_management(control):
    """Refuse a preference that device management owns; elevated only, as non-administrators cannot read the key."""
    if control == TRUSTED_FOLDER:
        return exclusion_management()
    if control not in PREFERENCES:
        return
    name = PREFERENCES[control].csp
    try:
        value = reg_read(POLICY_MANAGER, name)["value"]
    except PermissionError as exc:
        raise Invalid("device-management policy (Policy Manager) is readable only by administrators") from exc
    if value is not None:
        raise Invalid("Defender preference is owned by device management (Policy Manager value " + name + ")")


def exclusion_management():
    """Refuse the trusted folder when device management owns, hides or stops merging Defender's exclusion list."""
    for name in EXCLUSION_CSP:
        try:
            value = reg_read(POLICY_MANAGER, name)["value"]
        except PermissionError as exc:
            raise Invalid("device-management policy (Policy Manager) is readable only by administrators") from exc
        except Invalid:  # present, but not a number: a list of paths
            value = True
        if value not in (None, 0):
            raise Invalid("Defender's exclusion list is owned by device management (Policy Manager value " + name + ")")


def check_preference_provider(control, provider):
    if not isinstance(provider, dict) or provider.get("running_mode") != "Normal" or provider.get("real_time") is not True:
        raise Invalid("Defender must be active with real-time protection")
    if control in ("mp-cloud-level", "mp-network-protection") and provider.get("cloud_membership") not in (1, 2):
        raise Invalid("cloud protection must be active for this preference")
    if control == "mp-network-protection" and provider.get("behavior") is not True:
        raise Invalid("network protection requires behavior monitoring")


def cloud_rule(control):
    return control.startswith("asr-") and control[4:] in CLOUD_RULES


def check_cloud_membership(control, observation):
    """The three cloud rules act only with Microsoft cloud membership: refuse when Defender's MAPSReporting, carried by
    observation for these rules only, is not 1 or 2. Checked at planning and at apply; guest and PC must share it."""
    if cloud_rule(control) and observation.get("cloud_membership") not in (1, 2):
        raise Invalid("this ASR rule acts only with Microsoft cloud membership, and Defender reports MAPSReporting "
                      + str(observation.get("cloud_membership")) + " (not 1 or 2); use a guest and a machine with "
                      "membership, or choose another rule")


def system_dir():
    if platform.system() != "Windows" or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise Invalid("Windows controls require native 64-bit Windows Python")
    buf = ctypes.create_unicode_buffer(32768)
    n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    if not 0 < n < len(buf):
        raise Invalid("Windows system directory unavailable")
    return Path(buf.value)


def windows_dir():
    system_dir()
    buf = ctypes.create_unicode_buffer(32768)
    n = ctypes.windll.kernel32.GetSystemWindowsDirectoryW(buf, len(buf))
    if not 0 < n < len(buf):
        raise Invalid("Windows directory unavailable")
    return Path(buf.value)


def child_env(sysdir, psdir):
    """Allow-list only, from the OS: nothing inherited can redirect .NET, PowerShell or command lookup."""
    windir = windows_dir()
    return {"SystemRoot": str(windir), "WINDIR": str(windir), "SystemDrive": windir.drive,
            "PATH": os.pathsep.join(map(str, (sysdir, psdir, sysdir / "Wbem"))), "PSModulePath": str(psdir / "Modules")}


def powershell(script, params=None):
    sysdir = system_dir()
    psdir = sysdir / "WindowsPowerShell/v1.0"
    exe = psdir / "powershell.exe"
    prefix = ("$ErrorActionPreference='Stop';$WarningPreference='SilentlyContinue';"
              "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
              "$p=([Console]::In.ReadToEnd() | ConvertFrom-Json);")
    env = child_env(sysdir, psdir)
    proc = subprocess.run([exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", prefix + script],
                          cwd=sysdir, env=env, input=canonical(params or {}), capture_output=True, timeout=180)
    if proc.returncode:
        detail = " ".join("".join(" " if unicodedata.category(c) == "Cc" else c
                                  for c in proc.stderr.decode("utf-8", "replace")).split())[:500]
        raise Invalid("Windows provider rejected the operation or its state could not be read: " + detail)
    return json.loads(proc.stdout.decode("utf-8-sig")) if proc.stdout.strip() else None


MAX_POLICY = 1 << 20


def policy_entries(raw):
    """Parse Registry.pol bytes into (key, value, type, data) entries; Invalid unless clean to the end."""
    if len(raw) > MAX_POLICY or raw[:8] != b"PReg\x01\x00\x00\x00":
        raise Invalid("Registry.pol header or size is invalid")
    def mark(i, char):
        if raw[i:i+2] != char.encode("utf-16-le"):
            raise Invalid("malformed Registry.pol entry")
        return i + 2
    def text(i):
        j = i
        while raw[j:j+2] != b"\0\0":
            if j + 2 > len(raw):
                raise Invalid("unterminated Registry.pol string")
            j += 2
        try:
            return raw[i:j].decode("utf-16-le"), j + 2
        except UnicodeDecodeError as exc:
            raise Invalid("invalid Registry.pol string") from exc
    def number(i):
        if i + 4 > len(raw):
            raise Invalid("truncated Registry.pol entry")
        return int.from_bytes(raw[i:i+4], "little"), i + 4
    entries, i = [], 8
    while i < len(raw):
        key, i = text(mark(i, "["))
        value, i = text(mark(i, ";"))
        typ, i = number(mark(i, ";"))
        size, i = number(mark(i, ";"))
        i = mark(i, ";")
        if i + size > len(raw):
            raise Invalid("truncated Registry.pol data")
        entries.append((key, value, typ, raw[i:i+size]))
        i = mark(i + size, "]")
    return entries


def policy_managed(raw):
    """Fail closed: a file that does not parse cleanly counts as managed."""
    try:
        entries = policy_entries(raw)
    except Invalid:
        return True
    return any(value or data for _, value, _, data in entries)


def policy_file_managed(path):
    try:
        with path.open("rb") as src:
            raw = src.read(MAX_POLICY + 1)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return policy_managed(raw)


def machine():
    sysdir = system_dir()
    item = powershell(r"""
$pc=Get-CimInstance Win32_ComputerSystem
$bios=Get-CimInstance Win32_ComputerSystemProduct
$os=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$id=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
$accountPath='HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts'
$mdm=if(Test-Path $accountPath){@(Get-ChildItem $accountPath).Count}else{0}
$joinPath='HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo'
$joined=if(Test-Path $joinPath){@(Get-ChildItem $joinPath).Count}else{0}
$pol=Join-Path ([Environment]::SystemDirectory) 'GroupPolicy\Machine'
[ordered]@{machine=$id;firmware=[string]$bios.UUID;edition=$os.EditionID;build=[int]$os.CurrentBuildNumber;
update=[int]$os.UBR;maker=$pc.Manufacturer;model=$pc.Model;managed=[bool]($pc.PartOfDomain -or $mdm -or $joined -or
(Test-Path (Join-Path $pol 'Microsoft\Windows NT\Audit\audit.csv')))} | ConvertTo-Json -Compress
""")
    item["managed"] = item["managed"] or policy_file_managed(sysdir / "GroupPolicy/Machine/Registry.pol")
    identity = sha(canonical([str(uuid.UUID(item.pop("machine"))), str(uuid.UUID(item.pop("firmware")))]))
    model = (item.pop("maker") + " " + item.pop("model")).casefold()
    vm = any(s in model for s in ("microsoft corporation virtual machine", "qemu", "vmware virtual platform",
                                  "innotek gmbh virtualbox", "oracle corporation virtualbox", "kvm "))
    return {**item, "target_id": identity, "virtual_model": vm}


def reg_read(path, name):
    import winreg as wr
    components = path.split("\\")
    for i in range(1, len(components) + 1):
        try:
            key = wr.OpenKey(wr.HKEY_LOCAL_MACHINE, "\\".join(components[:i]), 0, wr.KEY_READ | wr.KEY_WOW64_64KEY)
        except FileNotFoundError:
            return {"value": None, "missing_keys": len(components) - i + 1}
        with key:
            if i == len(components):
                try:
                    value, typ = wr.QueryValueEx(key, name)
                except FileNotFoundError:
                    return {"value": None, "missing_keys": 0}
                if typ != wr.REG_DWORD:
                    raise Invalid("existing value is not a DWORD")
                return {"value": value, "missing_keys": 0}


def reg_write(path, name, state):
    import winreg as wr
    if state["value"] is not None:
        with wr.CreateKeyEx(wr.HKEY_LOCAL_MACHINE, path, 0, wr.KEY_SET_VALUE | wr.KEY_WOW64_64KEY) as key:
            wr.SetValueEx(key, name, 0, wr.REG_DWORD, state["value"])
            wr.FlushKey(key)
        return 0
    try:
        with wr.OpenKey(wr.HKEY_LOCAL_MACHINE, path, 0, wr.KEY_SET_VALUE | wr.KEY_WOW64_64KEY) as key:
            wr.DeleteValue(key, name)
            wr.FlushKey(key)
    except FileNotFoundError:
        pass
    parts = path.split("\\")
    for i in range(state["missing_keys"]):
        candidate = "\\".join(parts[:len(parts)-i])
        try:
            with wr.OpenKey(wr.HKEY_LOCAL_MACHINE, candidate, 0, wr.KEY_READ | wr.KEY_WOW64_64KEY) as key:
                if wr.QueryInfoKey(key)[:2] != (0, 0):
                    return state["missing_keys"] - i  # now shared: it and its parents are retained
            wr.DeleteKeyEx(wr.HKEY_LOCAL_MACHINE, candidate, wr.KEY_WOW64_64KEY)
        except FileNotFoundError:
            continue
    return 0


def retained_keys(control, target, actual):
    """Keys still present beyond a rollback to an absent value (0 when as many or more are already gone);
    None if target not reached."""
    if actual == target:
        return 0
    if (control in REGISTRY and target["value"] is None and actual["value"] is None
            and actual["missing_keys"] >= 0):
        return max(target["missing_keys"] - actual["missing_keys"], 0)
    return None


def firmware_lock():
    """Rollback readout for VBS/HVCI: a UEFI lock keeps the protection on whatever the registry now says."""
    locked = {"device_guard_locked": reg_read(DG, "Locked")["value"], "hvci_locked": reg_read(HVCI, "Locked")["value"]}
    warning = None
    if any(locked.values()):
        warning = ("a firmware (UEFI) lock is set: the registry value was restored, but the protection may remain "
                   "active until the lock is removed; confirm the effective state after a reboot")
    return {"firmware_lock": locked, "warning": warning}


# AuditQuerySystemPolicy: "the caller must have SeSecurityPrivilege or have AUDIT_QUERY_SYSTEM_POLICY access on the
# Audit security object" (learn.microsoft.com/en-us/windows/win32/api/ntsecapi/nf-ntsecapi-auditquerysystempolicy).
# Which of the two codes a service account gets is UNVERIFIED (checklist row 11.33): both are taken.
AUDIT_REFUSED = (5, 1314)  # ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD
AUDIT_NEEDS_ADMIN = "AuditQuerySystemPolicy needs administrator rights (SeSecurityPrivilege)"


def audit_bits(guid):
    from ctypes import wintypes as wt
    class Policy(ctypes.Structure):
        _fields_ = [("subcategory", ctypes.c_ubyte * 16), ("bits", wt.DWORD), ("category", ctypes.c_ubyte * 16)]
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    get = api.AuditQuerySystemPolicy
    get.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.POINTER(ctypes.POINTER(Policy))]
    get.restype = wt.BOOLEAN
    api.AuditFree.argtypes = [ctypes.c_void_p]
    raw = uuid.UUID(guid).bytes_le
    storage = (ctypes.c_ubyte * 16).from_buffer_copy(raw)
    answer = ctypes.POINTER(Policy)()
    if not get(storage, 1, ctypes.byref(answer)):
        code = ctypes.get_last_error()
        if code in AUDIT_REFUSED:
            raise NeedsAdministrator(AUDIT_NEEDS_ADMIN + " (" + ctypes.FormatError(code).strip() + ")")
        raise ctypes.WinError(code)
    try:
        if bytes(answer.contents.subcategory) != raw:
            raise Invalid("unexpected audit subcategory readback")
        return answer.contents.bits & 3
    finally:
        api.AuditFree(answer)


def child_streams(argv, what, accept, timeout=180):
    """A native Windows tool, never PowerShell: allow-listed environment, closed stdin, bounded time. Returns (exit
    code, standard output, standard error) for an exit code in accept; any other exit code is Invalid."""
    sysdir = system_dir()
    proc = subprocess.run([str(a) for a in argv], cwd=sysdir, env=child_env(sysdir, sysdir / "WindowsPowerShell/v1.0"),
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    if proc.returncode not in accept:
        text = (proc.stderr or proc.stdout).decode("utf-8", "replace")
        detail = " ".join("".join(" " if unicodedata.category(c) == "Cc" else c for c in text).split())[:500]
        failed = Invalid(what + " failed (exit code " + str(proc.returncode) + "): " + detail)
        failed.exit_code = proc.returncode  # for a caller that knows what one exit code of its tool means
        raise failed
    return proc.returncode, proc.stdout, proc.stderr


def child_code(argv, what, accept, timeout=180):
    """child_streams without the error stream: (exit code, standard output)."""
    return child_streams(argv, what, accept, timeout)[:2]


def child_run(argv, what, timeout=180):
    """child_code for a tool that succeeds only with exit code 0: its standard output."""
    return child_code(argv, what, (0,), timeout)[1]


def citool():
    exe = system_dir() / "CiTool.exe"
    if not exe.is_file():
        raise Invalid("CiTool.exe is absent: App Control deployment needs Windows 11 22H2 or later")
    return exe


# E_ACCESSDENIED (0x80070005) as an exit code of CiTool. Seen on the test machine (Windows 11 build 26300.9457, 8 December
# 2026, the owner's prompt at medium integrity): --list-policies -json ended with it and printed
# {"OperationResult":-2147024891}, and wardbook said only "CiTool --list-policies failed (exit code 2147942405): ...".
# Python gave the exit code unsigned, 2147942405; the same 32 bits read as a signed number are -2147024891, which is
# how the tool's own JSON gives it. Both forms are taken, so the check does not rest on which one arrives.
# Only the exit code is read: a body that says access denied under another exit code has not been seen and keeps
# the general text, which shows the body.
ACCESS_DENIED_EXIT = (0x80070005, 0x80070005 - 0x100000000)
LISTING_NEEDS_ADMIN = "CiTool --list-policies needs administrator rights on this Windows build (access denied)"


class NeedsAdministrator(Invalid):
    """A read that Windows refused for want of administrator rights. The message is the cause and nothing else: what
    to do about it depends on which command asked, and that command adds it (control.preview, control.report). A
    caller that does not know the class shows the cause alone."""


def flag(value, what):
    if type(value) is bool:
        return value
    if isinstance(value, str) and value.casefold() in ("true", "false"):
        return value.casefold() == "true"
    raise Invalid("CiTool did not report " + what + " as a boolean; refusing to guess")


# The fixed known set, keyed case-folded: rule options 0 to 20 as Microsoft's rule-options table names them. The 8 this
# code deploys and the 7 it never sets come from appcontrol.py; options 1, 2, 7, 8, 15 and 20 are named here (not re-read
# online for this list). Only for reading a listing. An incomplete list fails closed: a name outside it is unreadable.
RULE_OPTIONS = {name.casefold(): name for name in (
    *appcontrol.OPTION_NAMES, *(name for _, name in appcontrol.NEVER), "Enabled:Boot Menu Protection", "Required:WHQL",
    "Allowed:Debug Policy Augmented", "Required:EV Signers", "Enabled:Invalidate EAs on Reboot",
    "Enabled:Revoked Expired As Unsigned")}


def rule_options(value):
    """(mode, options) from a listing's PolicyOptions (field name UNVERIFIED): mode "audit" | "enforced" | "unknown",
    options "wardbook" (exactly this code's rule options) | "other" | "unknown". Names are compared ignoring case and
    surrounding whitespace, against RULE_OPTIONS only. Absent, not a list of strings, empty, a repeated name or a name
    outside that set is unreadable: unknown, never audit and never enforced."""
    if not isinstance(value, list) or not value or any(not isinstance(o, str) for o in value):
        return "unknown", "unknown"
    names = [RULE_OPTIONS.get(o.strip().casefold()) for o in value]
    if None in names or len(set(names)) != len(names):
        return "unknown", "unknown"
    return ("audit" if appcontrol.AUDIT in names else "enforced",
            "wardbook" if set(names) == set(appcontrol.OPTION_NAMES) else "other")


def as_listed(entry, name):
    """One listing field as CiTool gave it, for a message or the ledger: compact ASCII JSON, bounded."""
    if name not in entry:
        return "absent"
    return json.dumps(entry[name], separators=(",", ":"))[:300]


def app_policies():
    """Every App Control policy CiTool lists: [{"id", "system", "active", "version", "mode", "options", "signed"}].
    signed is IsSignedPolicy (field name UNVERIFIED) when it is a boolean, otherwise "unknown", which never counts as
    unsigned. "unread" is added for an entry whose rule options or signed state could not be read: those fields as
    listed, bounded. Stops if ownership is unknown. A listing refused for want of administrator rights is
    NeedsAdministrator (LISTING_NEEDS_ADMIN); every other failure of the tool keeps child_run's text."""
    try:
        raw = child_run([citool(), "--list-policies", "-json"], "CiTool --list-policies")
    except Invalid as exc:
        if getattr(exc, "exit_code", None) in ACCESS_DENIED_EXIT:
            raise NeedsAdministrator(LISTING_NEEDS_ADMIN) from exc
        raise
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise Invalid("CiTool --list-policies did not return JSON") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("Policies"), list):
        raise Invalid("CiTool --list-policies returned no policy inventory")
    out = []
    for p in doc["Policies"]:
        if not isinstance(p, dict) or not isinstance(p.get("PolicyID"), str):
            raise Invalid("CiTool listed a policy without an ID")
        try:
            pid = "{" + str(uuid.UUID(p["PolicyID"])).upper() + "}"
        except ValueError as exc:
            raise Invalid("CiTool listed a policy ID that is not a GUID") from exc
        if type(p.get("IsSystemPolicy")) is not bool:
            raise Invalid("ownership (IsSystemPolicy) of policy " + pid + " is unavailable; stopping as Microsoft advises")
        version = p.get("Version")
        if isinstance(version, str) and version.isdigit():
            version = int(version)
        if type(version) is not int or version < 0:
            raise Invalid("CiTool did not report a numeric version for policy " + pid)
        mode, options = rule_options(p.get("PolicyOptions"))
        signed = p["IsSignedPolicy"] if type(p.get("IsSignedPolicy")) is bool else "unknown"
        entry = {"id": pid, "system": p["IsSystemPolicy"], "active": flag(p.get("IsEnforced"), "IsEnforced"),
                 "version": version, "mode": mode, "options": options, "signed": signed}
        unread = {name: as_listed(p, name) for name, bad in (("PolicyOptions", mode == "unknown"),
                                                             ("IsSignedPolicy", signed == "unknown")) if bad}
        if unread:
            entry["unread"] = unread
        out.append(entry)
    if len({p["id"] for p in out}) != len(out):
        raise Invalid("CiTool listed one policy ID twice")
    return out


POLICY_KEYS = ("version", "active", "mode", "options")


def appcontrol_read():
    policies = app_policies()
    ours = [p for p in policies if p["id"] == appcontrol.POLICY_ID]
    if ours and ours[0]["system"]:
        raise Invalid("a Windows-managed policy uses wardbook's audit policy ID; refusing to touch it")
    foreign = sorted(({"id": p["id"], "active": p["active"]} for p in policies
                      if not p["system"] and p["id"] != appcontrol.POLICY_ID), key=lambda p: p["id"])
    return {"policy": {k: ours[0][k] for k in (*POLICY_KEYS, "signed", "unread") if k in ours[0]} if ours else None,
            "foreign": foreign, "smart_app_control": reg_read(*SAC)["value"]}


def policy_signed(policy):
    """True, False or "unknown". A read always carries it; only a plan signed before the listing's signed state was
    read has none, and that is unknown, never unsigned."""
    return policy.get("signed", "unknown")


def appcontrol_state(state):
    policy = state.get("policy") if isinstance(state, dict) else None
    if (not isinstance(state, dict) or set(state) != {"policy", "foreign", "smart_app_control"}
            or not isinstance(state["foreign"], list)
            or not (policy is None or isinstance(policy, dict)
                    and set(POLICY_KEYS) <= set(policy) <= {*POLICY_KEYS, "signed", "unread"}
                    and type(policy["version"]) is int and type(policy["active"]) is bool
                    and policy["mode"] in ("audit", "enforced", "unknown")
                    and policy["options"] in ("wardbook", "other", "unknown")
                    and (type(policy_signed(policy)) is bool or policy_signed(policy) == "unknown")
                    and ("unread" not in policy or isinstance(policy["unread"], dict) and policy["unread"]
                         and all(isinstance(v, str) and len(v) <= 300 for v in policy["unread"].values())))):
        raise Invalid("unexpected App Control state")
    return state


APPCONTROL_TARGET = {"version": appcontrol.VERSION_NUMBER, "active": True, "mode": "audit", "options": "wardbook",
                     "signed": False}


def appcontrol_progress(state):
    """Where wardbook's policy ID stands in a read state: "absent"; "deployed" (this version, audit, wardbook's rule
    options, unsigned, active); "inactive" (the same, not yet active); "foreign" (the listing positively shows
    something this code does not deploy: another version, enforced, other readable options, or signed);
    "unconfirmed" (this version and nothing foreign, but the mode or the signed state could not be read)."""
    policy = appcontrol_state(state)["policy"]
    if policy is None:
        return "absent"
    if (policy["version"] != appcontrol.VERSION_NUMBER or policy["mode"] == "enforced" or policy["options"] == "other"
            or policy_signed(policy) is True):
        return "foreign"
    if (policy["mode"], policy["options"]) != ("audit", "wardbook") or policy_signed(policy) is not False:
        return "unconfirmed"
    return "deployed" if policy["active"] else "inactive"


def appcontrol_found(policy):
    """A policy under wardbook's ID as read, for a message: version, mode, rule options, signed state, active, and
    each listing field that could not be read, as CiTool gave it (bounded)."""
    signed = policy_signed(policy)
    return ", ".join(["version " + str(policy["version"]), "mode " + policy["mode"], "rule options " + policy["options"],
                      "signed state unknown" if signed == "unknown" else "signed" if signed else "unsigned",
                      "active" if policy["active"] else "not active",
                      *(name + " as listed: " + raw for name, raw in sorted(policy.get("unread", {}).items()))])


def binary_text(check):
    """appcontrol_binary()'s result in words, for a message."""
    if check["status"] == "match":
        return ("match: the deployed file " + check["path"] + " has the SHA-256 the ledger recorded for this apply, "
                + check["found"])
    if check["status"] == "mismatch":
        return ("MISMATCH: the deployed file " + check["path"] + " has SHA-256 " + check["found"] + ", the ledger "
                "recorded " + check["expected"] + " (whether CiTool copies the file byte for byte is UNVERIFIED)")
    return "not verified: " + check["reason"]


def unreadable(policy):
    """What the listing did not give in a form this code can read, in words."""
    return " or ".join(what for what, bad in (("its mode (audit or enforced)", policy["mode"] == "unknown"),
                                              ("its rule options", policy["mode"] != "unknown"
                                               and policy["options"] == "unknown"),
                                              ("whether it is signed", policy_signed(policy) == "unknown")) if bad)


def appcontrol_refusal(state, intent=False, check=None):
    """The refusal for a policy with wardbook's ID that this code cannot recognise as its own, or None. intent: the
    plan has an apply intent in the ledger, so the message also says what control-rollback with it does. check: after
    this plan's write, appcontrol_binary()'s result that did not match; an unconfirmed policy is then foreign."""
    progress = appcontrol_progress(state)
    if progress not in ("foreign", "unconfirmed"):
        return None
    p = state["policy"]
    signed = policy_signed(p)
    if progress == "unconfirmed" and check is None:
        head = ("a policy with wardbook's App Control policy ID " + appcontrol.POLICY_ID + " is listed ("
                + appcontrol_found(p) + "), but CiTool's listing does not report its rule options or its signed state in "
                "a form this code can read, so audit mode cannot be confirmed and it may enforce; ")
    else:
        head = ("a foreign policy is using wardbook's App Control policy ID " + appcontrol.POLICY_ID + " ("
                + appcontrol_found(p) + "; this code deploys version " + str(appcontrol.VERSION_NUMBER) + ", unsigned, in "
                "audit mode with its own rule options); it may enforce; ")
        if progress == "unconfirmed":
            head += ("CiTool's listing could not confirm " + unreadable(p) + ", and the deployed file does not prove it "
                     "is the policy wardbook deployed (binary check against this plan's apply_binary entry: "
                     + binary_text(check) + "); ")
    if signed is True:
        return (head + "it is signed, so the signed plan's removal steps do not apply to it"
                + (" and control-rollback with this plan refuses to remove it" if intent else "") + ": "
                + SIGNED_REMOVAL + ". " + INSPECT)
    if intent and signed is False:
        head += ("this plan has an apply intent in the ledger, so control-rollback with this plan removes it and records "
                 "what it removed; or ")
    elif intent:
        head += ("control-rollback with this plan refuses to remove it while its signed state is unknown, unless the "
                 "deployed file then has the SHA-256 recorded in this plan's apply_binary entry; ")
    return head + "inspect and remove it by hand: " + " | ".join(FOREIGN_MANUAL)


def appcontrol_unconfirmed(state, check):
    """The statement for wardbook's own just-deployed policy (the plan has an apply intent and an apply_binary entry,
    and the deployed file matches it) that the listing shows with this version but cannot confirm. Never "foreign"."""
    if check["status"] != "match":
        raise Invalid("an apply is unconfirmed only when the deployed file matches the binary this plan recorded")
    p = state["policy"]
    return ("unconfirmed: wardbook deployed its verified audit policy " + appcontrol.POLICY_ID + " under this plan (the "
            "policy XML is checked before conversion; binary check of the deployed file against the ledger: "
            + binary_text(check) + "), but CiTool's listing could not confirm " + unreadable(p) + " ("
            + appcontrol_found(p) + "). apply_configured "
            "is not recorded; running control-apply again writes nothing and reports this again; no observation or "
            "guest evidence can be recorded from an unconfirmed apply. This is expected to be found first on a test "
            "machine: report the listing format quoted above so the code can be corrected. "
            + ("control-rollback with this plan removes the policy." if policy_signed(p) is False else
               "control-rollback with this plan removes it on ledger proof while the deployed file keeps the SHA-256 "
               "recorded for this apply, although the listing does not say whether it is signed; if the file no longer "
               "matches, it refuses, because unknown never counts as unsigned"))


def appcontrol_signed_refusal(state, checks=(), reason=None):
    """Why a rollback must not remove the policy that holds wardbook's ID: it is signed, or the listing does not say,
    which never counts as unsigned, and no ledger proof was found. checks: appcontrol_binary()'s results for this plan's
    apply_binary entries, none a match; reason: why no ledger proof was taken, in place of checks. None when no policy
    holds the ID or the listing reports it unsigned."""
    p = appcontrol_state(state)["policy"]
    if p is None or policy_signed(p) is False:
        return None
    if policy_signed(p) is True:
        return ("rollback refused, nothing was removed: the policy that holds wardbook's App Control policy ID "
                + appcontrol.POLICY_ID + " is signed (" + appcontrol_found(p) + "); " + SIGNED_REMOVAL + ". " + INSPECT)
    tried = (reason if reason else
             "; ".join("binary check of the deployed file against this plan's apply_binary entry: " + binary_text(c)
                       for c in checks) if checks else
             "this plan's ledger holds no apply_binary entry, so no recorded hash can show the deployed file is wardbook's")
    return ("rollback refused, nothing was removed: CiTool's listing does not say whether the policy that holds "
            "wardbook's App Control policy ID " + appcontrol.POLICY_ID + " is signed (" + appcontrol_found(p) + "), and "
            "unknown never counts as unsigned. Checked: the JSON listing (--list-policies -json) gives no boolean "
            "IsSignedPolicy field for it; " + tried + ". Only a deployed file with the recorded hash would prove it is "
            "wardbook's unsigned policy. Read the signed state from the text listing instead: in an elevated Command "
            "Prompt run \"%SystemRoot%\\System32\\CiTool.exe\" -lp (without -json) and find the entry with Policy ID "
            + appcontrol.POLICY_ID + "; its \"Policy is Signed\" line (this wording is UNVERIFIED) says whether it is "
            "signed. If it is signed, do not remove it this way: " + SIGNED_REMOVAL + ". If it is not signed, remove it "
            "with the signed plan's manual steps for wardbook's unsigned policy: "
            + " | ".join(f"{n}. {s}" for n, s in enumerate(APPCONTROL_MANUAL, 1))
            + ". Report the listing format so the code can be corrected")


def appcontrol_contradictions(policy):
    """What the listing positively reports about the policy under wardbook's ID that wardbook's policy is not."""
    return [fact for fact, bad in (
        ("version " + str(policy["version"]) + " (wardbook deploys " + str(appcontrol.VERSION_NUMBER) + ")",
         policy["version"] != appcontrol.VERSION_NUMBER),
        ("mode enforced (wardbook deploys audit)", policy["mode"] == "enforced"),
        ("rule options other than wardbook's", policy["options"] == "other"),
        ("signed", policy_signed(policy) is True)) if bad]


def appcontrol_removal(state, recorded, signed_seen=None):
    """For a rollback: (proof, refusal). Both None when no policy holds wardbook's ID or the listing reports it unsigned.
    A policy whose signed state the listing does not give (never one listed as signed) may be removed on ledger proof:
    the deployed file has the SHA-256 of a binary this plan recorded (recorded: its apply_binary policy_binary entries),
    converted from wardbook's verified XML and so unsigned. Only while everything the listing does report is wardbook's
    (this version, mode audit or unreadable, wardbook's rule options or unreadable): a contradiction means the file on
    disk may not be what is active. Never when signed_seen, this transaction's ledger entry that recorded the policy as
    signed. proof then says so; otherwise refusal says what was checked."""
    p = appcontrol_state(state)["policy"]
    if p is None or policy_signed(p) is False:
        return None, None
    if policy_signed(p) is True:
        return None, appcontrol_signed_refusal(state)
    contradicted = appcontrol_contradictions(p)
    if contradicted:
        return None, appcontrol_signed_refusal(state, reason="the listing contradicts a deployed file of wardbook's: it "
                                               "reports " + ", ".join(contradicted) + ", so the file on disk may not "
                                               "be what is active, and no ledger proof is taken")
    if signed_seen is not None:
        return None, appcontrol_signed_refusal(state, reason="this transaction's ledger recorded this policy as signed ("
                                               + signed_seen["action"] + " at " + signed_seen["occurred"] + "), so no "
                                               "ledger proof is taken")
    checks = [appcontrol_binary(r) for r in reversed(recorded)]
    match = next((c for c in checks if c["status"] == "match"), None)
    if match is None:
        return None, appcontrol_signed_refusal(state, checks)
    return {"basis": "ledger proof", "signed_state": "unreadable", "binary_check": match,
            "statement": "removed on ledger proof with the signed state unreadable: CiTool's listing does not say "
                         "whether the policy is signed (" + appcontrol_found(p) + "), and the deployed file "
                         + match["path"] + " has the SHA-256 " + match["found"] + " that this plan's apply_binary entry "
                         "recorded for the binary wardbook converted from its verified unsigned policy XML (whether "
                         "CiTool copies the file byte for byte is UNVERIFIED)"}, None


def appcontrol_removal_warning(state, proof=None):
    """For a rollback that removes a policy under wardbook's ID (listed unsigned, or proof: ledger proof with the signed
    state unreadable): None when it reads as the policy this code deploys, otherwise the warning that says what it was."""
    progress = appcontrol_progress(state)
    if progress in ("absent", "deployed", "inactive"):
        return None
    found = appcontrol_found(state["policy"])
    if progress == "unconfirmed":
        return ("the removed policy could not be confirmed as the one wardbook deployed: CiTool's listing did not "
                "give " + unreadable(state["policy"]) + " in a form this code can read (" + found + ")")
    return ("the removed policy was NOT the one wardbook deployed: it was " + found + ", where wardbook deploys version "
            + str(appcontrol.VERSION_NUMBER) + ", unsigned, audit mode, its own rule options; it was removed because it "
            + ("held the binary this plan recorded while the listing did not say whether it is signed (ledger proof)"
               if proof else "was unsigned") + " and held wardbook's policy ID under this plan's apply intent")


def appcontrol_changes(before, after):
    """Warnings for what changed around wardbook's policy between two read states; never a reason to refuse a rollback."""
    out = []
    added = sorted({p["id"] for p in after["foreign"]} - {p["id"] for p in before["foreign"]})
    if added:
        out.append("App Control policies that wardbook did not create are now listed (" + ", ".join(added) + "); "
                   "wardbook left them alone; review them")
    if after["smart_app_control"] != before["smart_app_control"]:
        out.append("Smart App Control changed from " + str(before["smart_app_control"]) + " to "
                   + str(after["smart_app_control"]))
    return out


def appcontrol_deployed():
    """Where Microsoft's removal page says an active multiple-format policy lives. CiTool's listing reports no path."""
    return system_dir() / "CodeIntegrity" / "CiPolicies" / "Active" / (appcontrol.POLICY_ID + ".cip")


def appcontrol_binary(recorded):
    """Compare the deployed binary with policy_binary from the ledger: "match", "mismatch" or "not verified"."""
    path = appcontrol_deployed()
    expected = recorded.get("sha256") if isinstance(recorded, dict) else None
    if not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected):
        return {"status": "not verified", "path": str(path), "reason": "the ledger holds no binary hash for this apply"}
    try:
        with path.open("rb") as src:
            data = src.read(MAX_POLICY + 1)
    except OSError as exc:
        return {"status": "not verified", "path": str(path),
                "reason": "the deployed binary could not be re-read (" + type(exc).__name__ + ")"}
    found = sha(data)
    result = {"status": "match" if found == expected else "mismatch", "path": str(path), "expected": expected,
              "found": found}
    if found != expected:
        result["warning"] = ("the deployed policy binary differs from the one wardbook converted and recorded "
                             "(policy_binary); whether CiTool copies it byte for byte is UNVERIFIED; inspect it")
    return result


def appcontrol_leftover(recorded):
    """After a rollback, with wardbook's ID no longer listed: None when the policy file is absent from
    CiPolicies\\Active; otherwise the warning that it is still on disk, or that its presence was not checked. Never
    deletes it: wardbook removes policies only through CiTool. recorded: this plan's apply_binary entries."""
    path = appcontrol_deployed()
    try:
        path.stat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return ("not checked: whether the policy file " + str(path) + " is still on disk could not be determined ("
                + type(exc).__name__ + "); Windows may load such a file at the next start (UNVERIFIED); see step 4 of "
                "the signed plan's manual list")
    checks = [appcontrol_binary(r) for r in reversed(recorded)] or [appcontrol_binary(None)]
    check = next((c for c in checks if c["status"] == "match"), checks[0])
    return ("the policy file " + str(path) + " is still on disk although CiTool no longer lists " + appcontrol.POLICY_ID
            + " (binary check against this plan's apply_binary entry: " + binary_text(check) + "); Windows may load "
            "it again at the next start (UNVERIFIED). wardbook does not delete it. Remove it by hand as step 4 of the "
            "signed plan's manual list describes: in an elevated Command Prompt delete only that file (never by "
            "wildcard), restart, then confirm that the file is gone and that \"%SystemRoot%\\System32\\CiTool.exe\" "
            "--list-policies -json does not list " + appcontrol.POLICY_ID)


def update_result(raw):
    """CiTool --update-policy -json, parsed strictly. Anything but a JSON object with an integer OperationResult is
    unknown; the listing then decides."""
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        return "unknown: CiTool --update-policy did not return JSON; verify by listing"
    if not isinstance(doc, dict) or type(doc.get("OperationResult")) is not int:
        return "unknown: CiTool --update-policy returned no integer OperationResult; verify by listing"
    if doc["OperationResult"]:
        return "failed: OperationResult " + str(doc["OperationResult"]) + "; verify by listing"
    return "succeeded"


def appcontrol_desired(mode, before):
    appcontrol_state(before)
    if mode != "audit":
        raise Invalid("App Control has one mode in this version: audit")
    refusal = appcontrol_refusal(before)
    if refusal:
        raise Invalid(refusal)
    active = [p["id"] for p in before["foreign"] if p.get("active")]
    if active:
        raise Invalid("an active App Control policy that wardbook did not create is present (" + ", ".join(active)
                      + "); CiTool does not say whether it audits or enforces, and policies combine, so planning stops")
    if before["foreign"]:
        raise Invalid("an App Control policy that wardbook did not create is installed ("
                      + ", ".join(p["id"] for p in before["foreign"]) + "); planning stops until the owner reviews it")
    sac = before["smart_app_control"]
    if sac in (1, 2):
        raise Invalid("Smart App Control is " + ("on" if sac == 1 else "in evaluation") + "; the owner decides first")
    if sac not in (None, 0):
        raise Invalid("Smart App Control reports an unknown state")
    # Read now, at planning and at apply (never at rollback): a rollback removes a policy whose signed state the listing
    # does not report only on ledger proof, which rests on CiTool's UNVERIFIED byte-for-byte copy, so a listing that does
    # not report the signed state could leave wardbook's own policy for manual removal.
    # Wardbook's own ID is judged by appcontrol_progress, above and in the transaction.
    unreported = sorted(p["id"] for p in app_policies() if p["signed"] == "unknown" and p["id"] != appcontrol.POLICY_ID)
    if unreported:
        raise Invalid("CiTool's listing does not say whether " + ", ".join(unreported[:4])
                      + (" and others are" if len(unreported) > 4 else " are" if len(unreported) > 1 else " is")
                      + " signed (IsSignedPolicy absent or not a boolean; the field name is UNVERIFIED); wardbook's "
                      "rollback removes a policy whose signed state the listing does not give only on ledger proof (the "
                      "deployed file's SHA-256 equal to the recorded binary's, an UNVERIFIED file copy), so it could "
                      "leave its own policy for manual removal and deploys nothing; report the listing format so the "
                      "code can be corrected")
    return {"policy": dict(APPCONTROL_TARGET), "foreign": [], "smart_app_control": sac}


def appcontrol_operation(state):
    appcontrol_state(state)
    pid = appcontrol.POLICY_ID
    tool = str(system_dir() / "CiTool.exe")
    if state["policy"] is None:
        shell = system_dir() / "cmd.exe"
        if not re.fullmatch(r"[A-Za-z]:\\[A-Za-z0-9\\._-]+", tool):
            raise Invalid("the Windows system folder path cannot be passed safely to cmd.exe")
        return {"action": "remove wardbook's App Control audit policy", "policy_id": pid,
                "argv": [str(shell), "/d", "/c", tool, "--remove-policy", pid, "-json"],
                "shell": "cmd.exe, not PowerShell: App Control does not control cmd.exe",
                "reboot": "none: an unsigned policy is removed without restart on Windows 11 24H2 (the 2024 update) "
                          "or later, which this control requires",
                "readback": "CiTool --list-policies -json no longer lists " + pid + ", before and after any restart",
                "files_kept": STORE + "\\" + pid + ".xml and .cip stay as the record of what was deployed",
                "manual": APPCONTROL_MANUAL}
    xml, cip = STORE + "\\" + pid + ".xml", STORE + "\\" + pid + ".cip"
    return {"action": "deploy wardbook's App Control audit policy", **appcontrol.description(),
            "files": {"xml": xml, "binary": cip,
                      "folder": "%ProgramFiles% as [Environment]::GetFolderPath('ProgramFiles') returns it: the folder "
                                "that holds the control ledger, writable by administrators and SYSTEM only"},
            "commands": ["write the policy XML to " + xml + " (refused if it exists with other bytes); its SHA-256 "
                         "must equal xml_sha256",
                         "powershell.exe: ConvertFrom-CIPolicy -XmlFilePath " + xml + " -BinaryFilePath " + cip,
                         tool + " --update-policy " + cip + " -json",
                         tool + " --list-policies -json: " + pid + " active with version " + str(state["policy"]["version"])
                         + ", audit mode and exactly the rule options above (PolicyOptions; without it, audit mode is "
                         "not confirmed and apply does not record apply_configured)"],
            "binary_sha256": "computed at apply from ConvertFrom-CIPolicy's output, recorded as policy_binary in an "
                             "apply_binary ledger entry before CiTool runs, re-checked immediately before and after "
                             "--update-policy, and compared with the deployed copy in "
                             "%SystemRoot%\\System32\\CodeIntegrity\\CiPolicies\\Active (reported, not a refusal)",
            "reboot": "none expected: an unsigned policy deployed with CiTool activates without restart (UNVERIFIED "
                      "until a Windows test machine runs it)",
            "readback": state["policy"]}


def appcontrol_store():
    """The staging folder inside the control ledger, which the transaction has already created and inspected."""
    base = powershell("[Environment]::GetFolderPath('ProgramFiles') | ConvertTo-Json -Compress")
    if not isinstance(base, str) or not base:
        raise Invalid("the provider call that locates the control ledger returned no folder")
    root = Path(base) / "WardbookControlLedger"
    folder = root / "appcontrol"
    for path in (root, folder):
        if path.is_symlink() or (path.exists() and getattr(path.lstat(), "st_file_attributes", 0) & 0x400):
            raise Invalid("the App Control staging folder cannot be redirected")
    if not root.is_dir():
        raise Invalid("control ledger directory is absent")
    folder.mkdir(exist_ok=True)  # inherits the ledger's administrators-and-SYSTEM-only access
    return folder


def appcontrol_write(state, record=None):
    """record(policy_binary) is called once the binary is hashed, before CiTool runs, so the ledger keeps it."""
    op = appcontrol_operation(state)
    if state["policy"] is None:
        child_run(op["argv"], "CiTool --remove-policy")  # cmd.exe and CiTool only: works without PowerShell
        return None
    data = appcontrol.policy_xml()
    appcontrol.verify(data)
    if sha(data) != op["xml_sha256"]:
        raise Invalid("policy bytes differ from the signed description")
    folder = appcontrol_store()
    xml, cip = folder / (appcontrol.POLICY_ID + ".xml"), folder / (appcontrol.POLICY_ID + ".cip")
    if xml.exists():
        if xml.read_bytes() != data:
            raise Invalid("a different policy file already exists at " + str(xml))
    else:
        with xml.open("xb") as dst:
            dst.write(data)
            dst.flush()
            os.fsync(dst.fileno())
    powershell("ConvertFrom-CIPolicy -XmlFilePath $p.xml -BinaryFilePath $p.cip | Out-Null", {"xml": str(xml), "cip": str(cip)})
    binary = cip.read_bytes()
    if not binary:
        raise Invalid("ConvertFrom-CIPolicy wrote an empty policy binary")
    made = {"sha256": sha(binary), "bytes": len(binary), "xml_sha256": op["xml_sha256"]}
    if record is not None:
        record(made)
    # Not a lock: the bytes are re-read right before and right after CiTool reads the file (an administrators-only
    # folder), so a change between hashing and deployment is detected unless it is undone within the call.
    if cip.read_bytes() != binary:
        raise Invalid("the policy binary changed after it was hashed; nothing was deployed")
    out = child_run([citool(), "--update-policy", cip, "-json"], "CiTool --update-policy")
    if cip.read_bytes() != binary:
        raise Invalid("the policy binary changed while CiTool --update-policy ran; what was deployed is unknown")
    return {**made, "update_result": update_result(out)}


def elevated():
    """Is this process running with administrator rights? Defender shows its exclusion list only to administrators."""
    system_dir()
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def shown(value, limit):
    """Text from Defender or one of its tools, safe to print and to journal: alerts.clean (NUL and lone surrogates
    removed, cut to limit code points), then every character that is not printable (control, format such as a
    right-to-left override, line and non-ASCII space separators, unassigned) replaced by U+FFFD."""
    from .alerts import clean
    return "".join(c if c.isprintable() else "\ufffd" for c in clean(value, limit))


def known_folder(name):
    """A Windows known folder from SHGetKnownFolderPath: the directory API, never the environment or PATH."""
    system_dir()
    from ctypes import wintypes
    shell32, ole32 = ctypes.WinDLL("shell32"), ctypes.WinDLL("ole32")
    shell32.SHGetKnownFolderPath.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE,
                                             ctypes.POINTER(ctypes.c_void_p)]
    shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    ole32.CoTaskMemFree.restype = None
    folder_id = (ctypes.c_ubyte * 16).from_buffer_copy(uuid.UUID(FOLDER_IDS[name]).bytes_le)
    out = ctypes.c_void_p()
    code = shell32.SHGetKnownFolderPath(folder_id, 0, None, ctypes.byref(out))
    try:
        if code != 0 or not out.value:
            raise Invalid("Windows did not return the " + name + " folder")
        path = Path(ctypes.wstring_at(out.value))
    finally:
        ole32.CoTaskMemFree(out)
    if not path.is_absolute():
        raise Invalid("Windows returned a " + name + " folder that is not an absolute path")
    return path


def platform_version(name):
    match = PLATFORM_VERSION.fullmatch(name)
    return tuple(int(part or 0) for part in match.groups()) if match else None


def mpcmdrun():
    """MpCmdRun.exe by absolute path, where Microsoft documents it: the highest version under the Platform folder if
    that folder holds one, otherwise the copy in Program Files. Decided once, before anything runs."""
    platform_dir = known_folder("ProgramData") / "Microsoft" / "Windows Defender" / "Platform"
    found = []
    if platform_dir.is_dir():
        for entry in platform_dir.iterdir():
            key = platform_version(entry.name)
            if key is not None and (entry / "MpCmdRun.exe").is_file():
                found.append((key, entry / "MpCmdRun.exe"))
    if found:
        return max(found)[1]
    exe = known_folder("ProgramFiles") / "Windows Defender" / "MpCmdRun.exe"
    if not exe.is_file():
        raise Invalid("MpCmdRun.exe is in neither place Microsoft documents (the Defender Platform folder under "
                      "ProgramData, Windows Defender under Program Files)")
    return exe


def drive_type(root):
    """GetDriveTypeW for a drive root such as C:\\ (3 is a fixed disk)."""
    system_dir()
    return ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root))


def folder_problem(folder):
    """None when the trusted folder is a real directory on a fixed local drive, reached through real directories only
    and under its own name; otherwise (kind, why, above). FOLDER_UNUSABLE: something is there that cannot be the
    trusted folder: a drive root (the path names no folder below one), a junction or symbolic link anywhere in the
    path, a file, a substituted, removable or absent drive, or an 8.3 name, which would make the path name another
    place than it reads; above is None. FOLDER_MISSING:
    the folder, or a folder above it, does not exist yet, and the part of the path that exists has passed the same
    checks (real directories, a fixed disk, its own name), so "missing" is never said of a folder that could not pass
    once it is made; above is the deepest folder that exists, the drive root at least, and the caller checks who can
    change it and the folders above it before it tells anyone how to create the folder. Never creates anything."""
    path = PureWindowsPath(folder)
    if not path.parents:  # a drive root, or no folder at all: the signed configuration refuses it; here it is said too
        return FOLDER_UNUSABLE, str(folder) + " names no folder below a drive root", None
    missing, here = None, folder  # here: the deepest part of the path that exists
    for part in [*reversed(path.parents), path]:
        try:
            info = os.lstat(part)
        except FileNotFoundError:
            if part == path.parents[-1]:
                return FOLDER_UNUSABLE, "the drive " + str(part) + " is not present", None
            missing, here = str(part), str(part.parent)
            break
        except OSError as exc:
            return FOLDER_UNUSABLE, str(part) + " could not be inspected (" + type(exc).__name__ + ")", None
        if part == path.parents[-1]:
            continue  # the drive root itself: present
        if getattr(info, "st_file_attributes", 0) & 0x400 or stat.S_ISLNK(info.st_mode):
            return FOLDER_UNUSABLE, (str(part) + " is a reparse point (a junction or symbolic link), not a real "
                                     "directory"), None
        if not stat.S_ISDIR(info.st_mode):
            return FOLDER_UNUSABLE, str(part) + " is not a directory", None
    kind = drive_type(path.anchor)
    if kind != DRIVE_FIXED:
        return FOLDER_UNUSABLE, (path.anchor + " is not a fixed local disk (drive type " + str(kind) + "): a removable, "
                                 "network, RAM or CD drive can be exchanged for another"), None
    try:
        real = os.path.realpath(here, strict=True)
    except OSError as exc:
        return FOLDER_UNUSABLE, here + " could not be resolved to its real path (" + type(exc).__name__ + ")", None
    if real.translate(ASCII_FOLD) != here.translate(ASCII_FOLD):
        return FOLDER_UNUSABLE, (here + " is another name for " + shown(real, 300) + " (a substituted drive, a "
                                 "junction or an 8.3 short name); name the real folder in the signed configuration"), None
    return (FOLDER_MISSING, missing + " does not exist", here) if missing else None


def folder_create(folder):
    """What the owner is told when the trusted folder does not exist: the one line that creates it, and what the line
    does. wardbook never runs it. Printed for a folder that does not exist only: see FOLDER_CREATE."""
    return ("wardbook never creates or changes the trusted folder. Make it yourself: open an elevated Windows "
            "PowerShell (Run as administrator; Windows PowerShell, not PowerShell 7) and run this one line: "
            + FOLDER_CREATE.format(folder=folder)
            + " | The line creates the folder together with its owner and access list (Administrators and SYSTEM: "
            "full control; Users: read and run; nothing inherited from the drive), so that no other program can get "
            "into it first, and it changes nothing if something of that name exists by then. Afterwards, putting a "
            "file into the folder asks for an administrator confirmation: copy files into it, do not move them")


ASCII_FOLD = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def entry_key(path):
    """One exclusion entry in the strict form that decides "is this wardbook's entry, may it be removed": trailing
    backslashes dropped, ASCII letters folded. Nothing else is treated as equal: not a parent or child folder, a
    wildcard, an environment variable, a forward slash, an 8.3 name or a \\\\?\\ prefix. Letters outside ASCII are
    compared exactly, because Python's case folding differs from that of Windows (it equates ss with a sharp s). So two
    entries equal here are the same folder to Windows. Whether the folder is NOT excluded is never decided by this key
    alone: see exclusion_survey and exclusion_effective."""
    return path.rstrip("\\").translate(ASCII_FOLD)


def loose_key(entry):
    """An entry in the loose form used only to warn that the folder may still be excluded, never to remove anything:
    surrounding spaces and a \\\\?\\ or \\??\\ prefix before a drive letter dropped, / read as \\, then entry_key."""
    text = entry.strip().replace("/", "\\")
    for prefix in ("\\\\?\\", "\\??\\"):
        if text.startswith(prefix) and re.match(r"[A-Za-z]:", text[len(prefix):]):
            text = text[len(prefix):]
    return entry_key(text)


def exclusion_state(state, readable=True):
    """A trusted-folder state, checked: {"folder", "excluded": true | false}. With readable False also the state of a
    list that could not be read: {"folder", "excluded": "unknown", "reason"}. The folder passes the checks of the
    signed [defender] trusted_folder."""
    from .config import trusted_folder
    hidden = isinstance(state, dict) and isinstance(state.get("excluded"), str) and state["excluded"] == "unknown"
    if (not isinstance(state, dict) or set(state) != {"folder", "excluded", *(("reason",) if hidden else ())}
            or not (type(state["excluded"]) is bool or hidden and not readable)
            or hidden and not (isinstance(state["reason"], str) and 0 < len(state["reason"]) <= 300)):
        raise Invalid("unexpected trusted-folder state")
    trusted_folder(state["folder"])
    return state


def policy_number(path, name):
    try:
        return reg_read(path, name)["value"]
    except PermissionError as exc:
        raise Invalid("the registry value HKLM\\" + path + "\\" + name + " could not be read (access denied), so who "
                      "owns Defender's exclusion list is unknown") from exc


SPELLING, PARENT, PATTERN = "the same folder in another spelling", "a parent folder", "not interpreted by wardbook"
CHILD = "inside the folder"
OTHERS_SHOWN = 16


def exclusion_others(folder, entries):
    """(others, stray) of a listing, apart from the folder's own entry. others: every entry that touches the folder,
    [{"entry", "kind"}] with the entry cleaned and bounded, never cut short: the same folder in another spelling, a
    parent folder, an entry this code does not interpret (a wildcard, also at its start, an environment variable, an
    8.3 name, a network or device path) unless it names another drive letter, and an entry inside the folder, which
    leaves a part of it unscanned. Decisions are taken on this full list; others_shown cuts it for a record or a
    message. stray: the first entry that is no path at all (it starts with neither a drive letter, a backslash, % nor
    a wildcard), cleaned: a placeholder for a hidden list, in any language, or a bare name."""
    key, others = entry_key(folder), []
    for entry in entries:
        if entry_key(entry) == key:
            continue
        loose = loose_key(entry)
        if not re.match(r"[a-z]:|\\|%|[*?]", loose):
            return others, shown(entry, 120)
        if loose == key:
            kind = SPELLING
        elif key.startswith(loose + "\\"):
            kind = PARENT
        elif (any(c in loose for c in "%*?~") or loose.startswith("\\")) and not (
                re.match(r"[a-z]:", loose) and loose[:2] != key[:2]):
            kind = PATTERN  # also a wildcard inside the folder: it may cover all of it
        elif loose.startswith(key + "\\"):
            kind = CHILD
        else:
            continue
        others.append({"entry": shown(entry, 260), "kind": kind})
    return others, None


def others_shown(others):
    """The other entries of a survey as a record or a message carries them: at most OTHERS_SHOWN, other spellings and
    parent folders first, then entries inside the folder, then those not interpreted. Never used to decide anything."""
    order = (SPELLING, PARENT, CHILD, PATTERN)
    return sorted(others, key=lambda o: order.index(o["kind"]))[:OTHERS_SHOWN]


def exclusion_survey(folder):
    """(state, others). state: is exactly this folder an entry of Defender's path exclusion list? {"folder",
    "excluded": true | false}, or {"folder", "excluded": "unknown", "reason"} when the list is hidden, holds an entry
    that is no path, or this console is not elevated: unknown is never absent and never present. others: see
    exclusion_others; with them, "excluded": false means only that wardbook's own entry is not listed, not that
    Defender scans the folder. Refuses (Invalid) when policy owns the list or the entry, or when exclusions are tamper
    protected: a local change would then be ignored."""
    from .config import trusted_folder
    trusted_folder(folder)
    if policy_number(DEFENDER_POLICY, EXCLUSION_MERGE) not in (None, 0):
        raise Invalid("Defender's exclusion list is managed by policy: owned by Group Policy (" + DEFENDER_POLICY + "\\"
                      + EXCLUSION_MERGE + "), so local entries are not used")
    if policy_number(*TP_EXCLUSIONS) not in (None, 0):
        raise Invalid("Defender's exclusions are tamper protected (" + TP_EXCLUSIONS[1] + " under HKLM\\"
                      + TP_EXCLUSIONS[0] + " is not 0): Windows ignores local changes to them")

    def unknown(reason):
        return {"folder": folder, "excluded": "unknown", "reason": reason}, []
    if not elevated():
        return unknown(LIST_NEEDS_ADMIN)
    for name in EXCLUSION_HIDDEN:
        if policy_number(DEFENDER_POLICY, name) not in (None, 0):
            return unknown("the list is hidden by policy (" + name + " under HKLM\\" + DEFENDER_POLICY + ")")
    listing = powershell(EXCLUSION_SCRIPT, {"paths": "HKLM:\\" + EXCLUSION_PATHS, "limit": MAX_EXCLUSIONS})
    lists = [listing.get(k) for k in ("entries", "policy")] if isinstance(listing, dict) else [None]
    if any(not isinstance(v, list) or len(v) > MAX_EXCLUSIONS or any(not isinstance(e, str) for e in v) for v in lists):
        raise Invalid("Defender's exclusion list was returned in an unexpected form; refusing to guess")
    entries, policy = lists
    others, stray = exclusion_others(folder, entries)
    if stray is not None:
        return unknown("Defender returned a placeholder or an entry that is not a path, so the list may be hidden: "
                       + stray)
    key = entry_key(folder)
    if any(entry_key(e) == key for e in policy):
        raise Invalid("Defender's exclusion list is managed by policy: the folder is excluded by Group Policy ("
                      + EXCLUSION_PATHS + "), an entry wardbook neither adds nor removes")
    return {"folder": folder, "excluded": any(entry_key(e) == key for e in entries)}, others


def exclusion_read(folder):
    """exclusion_survey's state alone: the form the signed plan and the ledger compare."""
    return exclusion_survey(folder)[0]


def exclusion_count():
    """How many path exclusions Defender has, for the would-block report of an ASR plan (Defender writes no audit
    event for a program in an excluded folder, for the rules that honour exclusions). The entries of Defender's own
    list and the value names of the Group Policy path key, as EXCLUSION_SCRIPT reads them for exclusion_survey,
    counted once per entry_key (trailing backslashes dropped, ASCII letters folded). Extension and process exclusions
    are not counted. Run elevated: Defender shows the list only to administrators. A listing of another form, or one
    that holds an entry that is no path (what a hidden list shows, exclusion_others), is raised and never counted: the
    caller records "not counted" with the reason, never a wrong number. Deliberately stricter than exclusion_survey,
    which strays only on the local list (exclusion_others finds an owner for a policy entry): here a placeholder in
    the policy key alone also gives no count. Nothing is changed."""
    listing = powershell(EXCLUSION_SCRIPT, {"paths": "HKLM:\\" + EXCLUSION_PATHS, "limit": MAX_EXCLUSIONS})
    lists = [listing.get(k) for k in ("entries", "policy")] if isinstance(listing, dict) else [None]
    if any(not isinstance(v, list) or len(v) > MAX_EXCLUSIONS or any(not isinstance(e, str) for e in v) for v in lists):
        raise Invalid("Defender's exclusion list was returned in an unexpected form; refusing to guess")
    entries = [*lists[0], *lists[1]]
    if any(not re.match(r"[a-z]:|\\|%|[*?]", loose_key(e)) for e in entries):
        raise Invalid("Defender returned a placeholder or an entry that is not a path, so the list may be hidden")
    return len({entry_key(e) for e in entries})


def context(item, since):
    """What the event logs hold about the boot in which a change is in effect (after an apply) or undone (after a
    rollback), as counts by event id from the time since on, for control-observe to record beside its observation
    (control.report). It is context: nothing compares it, and it is never part of observation(). None for every
    control but memory integrity and LSA protection, which control-observe records as no context field at all.

    For those two, one read-only query of the CodeIntegrity operational log (CONTEXT_SCRIPT) for the control's ids
    (CONTEXT_IDS) from since on, the newest CONTEXT_CAP events at most. The answer is {id: {"count", "at_least"}}, each
    id present also with a count of 0. at_least is true for every id when the query returned CONTEXT_CAP events: the
    log may hold more of either id, so each count is a lower bound. For LSA protection each id's count is also split
    by the process the event names, as the would-block report splits 3065 and 3066 (wouldblock): "lsass" (the name is
    lsass.exe or ends in \\lsass.exe, letter case ignored), "other_process" (Microsoft says "usually LSASS.exe", so
    another process can write these ids), and "process_not_named" (no such data, or an empty one: never counted as
    lsass.exe, never dropped).
    A count of 0 is no finding. It says that the query returned no such event: Get-WinEvent answers the same when the
    log was cleared or has rolled over, and when this account may not read it (NEWEST_EVENT). An answer of another
    form is raised and never counted; the caller records the context as not read, with the reason."""
    if item not in CONTEXT_IDS:
        return None
    ids, split = CONTEXT_IDS[item], item == "lsa-protection"
    found = powershell(CONTEXT_SCRIPT, {"log": CODEINTEGRITY_LOG, "ids": list(ids), "since": timestamp(since),
                                        "cap": CONTEXT_CAP, "process": split})
    rows = found.get("rows") if isinstance(found, dict) else None
    if (not isinstance(rows, list) or set(found) != {"read", "rows"} or type(found["read"]) is not int
            or found["read"] != len(rows) or len(rows) > CONTEXT_CAP
            or any(not isinstance(r, dict) or set(r) != {"id", "image"} or type(r["id"]) is not int or r["id"] not in ids
                   or not (r["image"] is None or isinstance(r["image"], str)) for r in rows)):
        raise Invalid("the CodeIntegrity log query returned its events in an unexpected form; refusing to count them")
    counts = {str(code): {"count": 0, "at_least": len(rows) == CONTEXT_CAP,
                          **({"lsass": 0, "other_process": 0, "process_not_named": 0} if split else {})} for code in ids}
    for row in rows:
        entry = counts[str(row["id"])]
        entry["count"] += 1
        if split:
            process = (row["image"] or "").strip().casefold()
            entry["process_not_named" if not process else "lsass" if process == "lsass.exe"
                  or process.endswith("\\lsass.exe") else "other_process"] += 1
    return counts


def tool_text(raw):
    """Output of one of Defender's tools as text: UTF-16 when it starts with a byte order mark or holds NUL bytes (a
    console tool writing wide characters into a pipe), otherwise UTF-8; bytes that are neither are replaced."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-16-le" if b"\x00" in raw else "utf-8", "replace")


def exclusion_effective(folder):
    """Defender's own answer to "is this folder excluded from scanning?", from `MpCmdRun.exe -CheckExclusion -Path`:
    {"excluded": true | false}, or {"excluded": "unknown", "reason"}. An answer needs the documented exit code and,
    in what the tool prints, the documented words and not the opposite ones: exit code 0 with "is excluded" (or with
    no output at all) is true; exit code 1 with "is not excluded" is false. What the tool prints is both of its
    streams, standard output and standard error, and "no output at all" is zero bytes on both: text on the error
    stream alone, spaces or line ends alone, or a bare byte order mark is output without the documented words, so the
    answer is unknown (a decision: only the documented words, or a tool that says nothing whatever, are an answer).
    Exit code 1 for any other reason (a usage text, "Access is denied", no output), other words, the opposite words,
    another exit code, a tool that cannot be found or run: unknown. The failure is the answer, reported; the caller
    decides. It also answers true when another entry covers the folder."""
    try:
        code, out, err = child_streams([mpcmdrun(), "-CheckExclusion", "-Path", folder], "MpCmdRun -CheckExclusion",
                                       (0, 1), CHECK_SECONDS)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        why = str(exc) if isinstance(exc, Invalid) else type(exc).__name__ + ": " + str(exc)
        return {"excluded": "unknown", "reason": shown(why, 300) or type(exc).__name__}
    silent = not out and not err  # zero bytes on both streams: the only "no output at all"
    text = " ".join(part for part in (tool_text(out).strip("﻿ \t\r\n"), tool_text(err).strip("﻿ \t\r\n"))
                    if part)
    no = "is not excluded" in text.casefold()
    yes = "is excluded" in text.casefold()
    if code == 0 and not no and (yes or silent):
        return {"excluded": True}
    if code == 1 and no and not yes:
        return {"excluded": False}
    if silent:
        said = "printed nothing"
    elif not text:
        said = "printed only spaces, line ends or a byte order mark, which is not the answer Microsoft documents"
    elif (code == 0 and no) or (code == 1 and yes):
        said = "printed the opposite: " + shown(text, 200)
    else:
        said = "did not print the words Microsoft documents for that code: " + shown(text, 200)
    return {"excluded": "unknown", "reason": "MpCmdRun -CheckExclusion exited with code " + str(code) + " but " + said}


def exclusion_expected(state, others):
    """What the listing says about the effect on the folder: True (its own entry, another spelling or a parent folder
    is listed), None (only entries this code does not interpret could cover it) or False (nothing listed covers it; an
    entry inside the folder covers a part, not the folder)."""
    if state["excluded"] is True or any(o["kind"] in (SPELLING, PARENT) for o in others):
        return True
    return None if any(o["kind"] == PATTERN for o in others) else False


def others_text(others):
    """The other entries of a survey, for a message: the first four of others_shown."""
    listed = others_shown(others)
    return "; ".join(o["entry"] + " (" + o["kind"] + ")" for o in listed[:4]) + (" and more" if len(others) > 4 else "")


def exclusion_desired(mode, before):
    exclusion_state(before, readable=False)
    if mode != "exclude":
        raise Invalid("the trusted folder has one mode: exclude")
    if before["excluded"] == "unknown":
        raise Invalid("Defender's exclusion list cannot be read (" + before["reason"] + "), so whether the folder is "
                      "already excluded is unknown and nothing can be planned; run control-plan for "
                      + TRUSTED_FOLDER + " from an elevated console on a PC whose exclusion list is not hidden")
    return {"folder": before["folder"], "excluded": True}


def exclusion_operation(state):
    folder = exclusion_state(state)["folder"]
    if state["excluded"]:
        return {"cmdlet": "Add-MpPreference", "ExclusionPath": folder,
                "scope": "adds this one entry to Defender's path exclusion list; the list is never replaced "
                         "(Set-MpPreference -ExclusionPath is never used) and no other entry is changed; the folder "
                         "itself is never created or changed",
                "before": "the folder exists as a real directory on a fixed disk under this exact name, and only "
                          "administrators and SYSTEM can change it, anything in it or any folder above it; "
                          "otherwise apply refuses",
                "readback": "Get-MpPreference lists the entry, compared ignoring ASCII letter case and a trailing "
                            "backslash (a parent or child folder is another entry), and MpCmdRun -CheckExclusion "
                            "answers that the folder is excluded; a list that cannot be read, or two readings that do "
                            "not agree, are recorded as apply_unconfirmed, never as applied"}
    return {"cmdlet": "Remove-MpPreference", "ExclusionPath": folder,
            "scope": "removes this one entry, and only if this transaction's ledger holds apply_written (wardbook's own "
                     "Add-MpPreference returned without error) and no later wardbook transaction added the entry "
                     "again; an entry that was there before is left in place; no other entry is changed; the folder "
                     "and everything in it are never deleted or changed",
            "readback": "Get-MpPreference no longer lists the entry, and MpCmdRun -CheckExclusion, asked before and "
                        "after the removal, answers that the folder was excluded and now is not; while the folder is "
                        "still excluded (by another entry), or the tool gives no such pair of answers, the rollback is "
                        "recorded as rollback_unconfirmed, never as rolled back",
            "manual": [step.format(folder=folder) for step in EXCLUSION_MANUAL]}


def exclusion_notice(provider, confirm=False):
    lines = []
    if confirm:
        lines.append("confirm-only: the folder is already in Defender's exclusion list; this plan changes nothing, "
                     "creates no restore point and records apply_confirmed in the control ledger, with the wardbook "
                     "transaction that added the entry if the ledger holds one; control-rollback with this plan "
                     "leaves the entry in place; it needs no guest evidence, also in production; apply refuses it if "
                     "the current state differs from the reviewed state")
    return lines + [
        "what it does: adds exactly one entry, the folder in forward_operation, to Defender's path exclusion list with "
        "Add-MpPreference; it never replaces the list and changes no other entry",
        "what it means: Defender does not scan files in this folder or its subfolders: Microsoft documents that "
        "exclusions apply to real-time protection, scheduled scans, on-demand scans and potentially unwanted "
        "application (PUA) detection, and to some attack surface reduction (ASR) rules, so wardbook's own asr- "
        "controls are weaker for files in this folder; anything put there is unchecked",
        "what it does not do: it does not make Defender ask before it removes a file anywhere else; Microsoft "
        "documents that excluded files \"can still generate antivirus behavioral or heuristic detections\", so a "
        "program started from this folder may still be stopped; nothing here promises that it will be",
        "the folder: it must exist before this plan is made, as a real directory on a fixed disk, created by an "
        "administrator with the one line wardbook prints when the folder is missing; wardbook never creates, changes "
        "or deletes it or anything in it, and never adopts a folder that someone else made; plan and apply refuse "
        "unless only administrators and SYSTEM can change the folder, anything in it and every folder above it, so it "
        "cannot be inside a user profile, and putting a file into it asks for an administrator confirmation; copy "
        "files into it, do not move them: a moved file keeps its old owner, and the folder is then refused",
        "tamper protection is " + ("on" if provider.get("tamper") else "off") + "; Microsoft documents that it protects "
        "exclusions only on a device managed by Intune or Configuration Manager (registry value TPExclusions 1), and "
        "plan, apply and rollback refuse when that value is not 0; if Windows ignores the write, apply stops on the "
        "readback mismatch after the restore point and the intent entry are recorded",
        "two readings: Defender shows its exclusion list only to administrators, and policy can hide it, so plan, apply "
        "and rollback read it from an elevated console; apply and rollback also ask Defender's own tool (MpCmdRun "
        "-CheckExclusion) whether the folder is excluded, a rollback before and after it removes the entry; a list "
        "that cannot be read back, a tool that cannot answer or two readings that do not agree end in "
        "apply_unconfirmed or rollback_unconfirmed, never in apply_configured or rollback_configured; a rollback also "
        "stays unconfirmed while another entry still excludes the folder",
        "device-management (Policy Manager) ownership is checked at apply and rollback, not at planning",
        "wardbook's alert rule defender-exclusion raises an alert when Defender's event log reports the new exclusion; "
        "that alert is expected, and it is not suppressed",
        "rollback removes only this entry, and only if this transaction's ledger holds apply_written, the record that "
        "wardbook's own Add-MpPreference returned without error; it refuses while a later wardbook transaction that "
        "added the entry again is not rolled back; an entry that someone removed and added again by hand cannot be "
        "told from wardbook's in the ledger, and rollback removes it; another exclusion that also covers this folder "
        "or a part of it (another spelling, a parent folder, a wildcard, a folder inside it) is never changed and is "
        "named",
    ]


def effective_text(effective):
    """exclusion_effective's answer in words."""
    if effective["excluded"] == "unknown":
        return "no answer (" + effective["reason"] + ")"
    return "that the folder is excluded" if effective["excluded"] else "that the folder is not excluded"


def exclusion_unconfirmed(state, effective=None):
    """The statement for an apply whose Add-MpPreference returned without error but which the two readings do not
    confirm: the exclusion list cannot be read back, or it holds the entry while Defender's own check does not say
    "excluded". Never "applied"."""
    if state["excluded"] == "unknown":
        why = "Defender's exclusion list cannot be read back (" + state["reason"] + ")"
    else:
        why = ("the two readings do not agree: Defender's exclusion list holds the entry, and Defender's own check "
               "(MpCmdRun -CheckExclusion) gives " + effective_text(effective))
    return ("unconfirmed: wardbook ran Add-MpPreference -ExclusionPath for " + state["folder"] + " under this plan and "
            "it returned without error (apply_written is recorded), but " + why + ". apply_configured is not recorded; "
            "running control-apply again writes nothing and reads both again; no observation or guest evidence can be "
            "recorded from an unconfirmed apply. control-rollback with this plan removes the entry once the list can "
            "be read; while it cannot, rollback refuses and the signed plan's rollback_operation describes the manual "
            "steps")


def rollback_unconfirmed(folder, effective, before=None, others=()):
    """The statement for a rollback after which wardbook's entry is no longer listed, but Defender's own check does
    not show the removal: it still says "excluded", it gives no answer, or (before: what it said before wardbook's
    Remove-MpPreference) it did not say "excluded" while the entry was listed, so its "not excluded" afterwards shows
    nothing. Where it said "not excluded" while the entry was listed, the plan stays unconfirmed; where it gave no
    answer then, the run that removed the entry does not take the one answer, and a later run of the same rollback
    does. others: the listed entries that touch the folder. Never "rolled back"."""
    again = "running control-rollback again removes nothing and reads both again"
    covering = [o for o in others if o["kind"] != CHILD]
    if effective["excluded"] is True:
        why = ("Defender's own check (MpCmdRun -CheckExclusion) says that the folder IS still excluded. "
               + ("Defender's list also holds " + others_text(covering) + ", which wardbook did not add and does not "
                  "change; while it is there, the folder is not scanned: remove it yourself if you want Defender to "
                  "scan the folder" if covering else
                  "The list names no other entry that covers the folder, so an entry in a spelling wardbook does not "
                  "recognise may hold it: look at the list yourself"))
    elif effective["excluded"] == "unknown":
        why = "Defender's own check (MpCmdRun -CheckExclusion) gives " + effective_text(effective)
    elif isinstance(before, dict) and before.get("excluded") is False:
        why = ("that alone does not show that Defender scans the folder again: Defender's own check (MpCmdRun "
               "-CheckExclusion) says now that the folder is not excluded, yet while the entry was still listed, before "
               "wardbook removed it, the same check gave " + effective_text(before) + ", and a tool that did not see "
               "the entry cannot show that it is gone")
        again = ("the answer from before the removal is on record and cannot be asked again, so this plan stays "
                 "unconfirmed; " + again)
    else:
        why = ("that alone does not show that Defender scans the folder again: Defender's own check (MpCmdRun "
               "-CheckExclusion) says now that the folder is not excluded, yet while the entry was still listed, before "
               "wardbook removed it, the same check gave " + effective_text(before or {
                   "excluded": "unknown", "reason": "it was not asked"}) + ", so this run saw no change from "
               "\"excluded\" to \"not excluded\"")
        again = ("run control-rollback with this plan again: it removes nothing, asks the check once more, and records "
                 "the rollback, with a warning that the answer before the removal was unknown, when the check says "
                 "\"not excluded\" again")
    return ("unconfirmed: wardbook's entry for " + folder + " is no longer in Defender's exclusion list, but " + why
            + ". rollback_configured is not recorded; " + again + ". To check by hand, in an elevated console: "
            "(Get-MpPreference).ExclusionPath, and MpCmdRun.exe -CheckExclusion -Path '" + folder + "' from Defender's "
            "Platform folder")


def preference_read(control, strict=True):
    pref = PREFERENCES[control]
    policy = DEFENDER_POLICY + ("\\" + pref.policy_key if pref.policy_key else "")
    if reg_read(policy, pref.policy_value)["value"] is not None:
        raise Invalid("Defender preference is managed by policy: owned by Group Policy (" + policy + "\\"
                      + pref.policy_value + ")")
    local = None
    if pref.local_key:  # the documented local store; absent means not configured locally
        local = reg_read(DEFENDER_LOCAL + "\\" + pref.local_key, pref.parameter)["value"]
    effective = powershell("""
$value=(Get-MpPreference).PSObject.Properties[$p.parameter]
if($null -eq $value -or $null -eq $value.Value){throw 'Defender preference is unavailable'}
@{value=[int]$value.Value} | ConvertTo-Json -Compress
""", {"parameter": pref.parameter})
    if (not isinstance(effective, dict) or set(effective) != {"value"} or type(effective["value"]) is not int
            or effective["value"] not in pref.readable):
        raise Invalid("Defender returned an unknown preference value; exact rollback is unavailable")
    state = {**effective, "stored": "unknown" if pref.local_key is None else local is not None}
    if not strict:  # rollback after its write: what Windows holds; the transaction judges the effective value
        if local is not None and local != state["value"]:
            state["stored_value"] = local
        return state
    if local is not None and local != state["value"]:
        raise Invalid("the stored Defender preference differs from its effective value; its owner is unknown")
    if local is None and pref.local_key and state["value"] != pref.default:
        raise Invalid("Defender reports a non-default value with no stored preference; its owner is unknown")
    preference_value(pref, state)
    return state


def rollback_read(control, subject=None):
    """read for a rollback whose write may have happened: a Defender preference is read without the stored-versus-
    effective consistency refusals (ownership and unknown values still refuse); other controls read as usual."""
    if control in PREFERENCES:
        return preference_read(control, strict=False)
    if control == TRUSTED_FOLDER:  # one read for both directions: an unreadable list is "unknown" in either
        return exclusion_read(subject)
    return read(control)


def applied_effective(control, applied, state):
    """For a rollback's pre-state check: a Defender preference whose effective value is the applied one, whatever the
    stored-versus-unset bookkeeping says (an apply that stopped on its own strict read-back). Other controls: False."""
    return control in PREFERENCES and isinstance(state, dict) and state.get("value") == applied["value"]


def rollback_deviation(control, target, actual, applied=None):
    """A preference rollback that restored the recorded effective value but not the stored-versus-unset bookkeeping:
    the stated deviation (expected, found); None when actual is the target or the effective value differs.
    applied: the state the apply aimed at, so the statement can say when the stored value is still that one."""
    if (control not in PREFERENCES or actual == target or not isinstance(actual, dict)
            or actual.get("value") != target["value"]):
        return None
    found = ("a stored value " + str(actual.get("stored_value", actual["value"])) if actual["stored"] is True
             else "no stored value" if actual["stored"] is False else "stored state unknown")
    expected = ("a stored value" if target["stored"] is True else "no stored value" if target["stored"] is False
                else "stored state unknown")
    statement = ("the recorded effective value " + str(target["value"]) + " is restored, but Windows holds "
                 + found + " where the recorded prior state had " + expected + " (how Remove-MpPreference and "
                 "Set-MpPreference treat the local store is UNVERIFIED); check the setting by hand before "
                 "relying on its stored state")
    left = actual.get("stored_value")
    if left is not None:  # the stored value differs from the restored effective one
        statement += (". The stored value " + ("still holds the applied value " + str(left) if isinstance(applied, dict)
                                               and applied.get("value") == left else "is " + str(left) + ", not the "
                                               "restored value")
                      + ": Defender may re-apply it later (UNVERIFIED). After a restart, run control-observe for the "
                      "rollback phase again: it records whether the restored effective value still holds, with the "
                      "stored-value deviation it then finds")
    return {"expected": target, "found": actual, "statement": statement}


def stored_readable(control):
    """Can a stored value be read apart from the effective one? Only where Microsoft documents the local store."""
    return control in PREFERENCES and PREFERENCES[control].local_key is not None


def stored_applied(control, found, applied):
    """Does a preference rollback read still hold, as its stored value, the value the apply wrote? Defender may
    re-apply it later (UNVERIFIED), so only an observation after a restart that followed the rollback is evidence."""
    return (control in PREFERENCES and isinstance(found, dict) and isinstance(applied, dict)
            and type(found.get("stored_value")) is int and type(applied.get("value")) is int
            and found["stored_value"] == applied["value"])


def identical(a, b):
    """Equal with the same JSON types throughout: True is not 1."""
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(identical(a[k], b[k]) for k in a)
    if type(a) is list:
        return len(a) == len(b) and all(identical(x, y) for x, y in zip(a, b))
    return a == b


def evidence_state(pref, state, name, lenient=False):
    """A preference state inside signed evidence: exact types and ranges, or Invalid naming the field. lenient: as
    rollback_read returns it, where stored_value is a stored value that differs from the effective one."""
    allowed = {"value", "stored", "stored_value"} if lenient else {"value", "stored"}
    if type(state) is not dict or not {"value", "stored"} <= state.keys() <= allowed:
        raise Invalid(name + " must be an object holding value and stored" + (", and at most stored_value" if lenient else "")
                      + ", and nothing else")
    numbers = "one of the integers " + ", ".join(str(n) for n in pref.readable)
    if type(state["value"]) is not int or state["value"] not in pref.readable:
        raise Invalid(name + ".value must be " + numbers)
    if pref.local_key is None:
        if state["stored"] != "unknown":
            raise Invalid(name + ".stored must be \"unknown\": this control has no documented local store")
        if "stored_value" in state:
            raise Invalid(name + ".stored_value is not allowed: this control has no documented local store")
        return
    if type(state["stored"]) is not bool:
        raise Invalid(name + ".stored must be true, or false for not configured")
    if "stored_value" in state:
        if state["stored"] is not True:
            raise Invalid(name + ".stored_value is not allowed where stored is false (not configured)")
        if (type(state["stored_value"]) is not int or state["stored_value"] not in pref.readable
                or state["stored_value"] == state["value"]):
            raise Invalid(name + ".stored_value must be " + numbers + " and differ from value")
    if not lenient and state["stored"] is False and state["value"] != pref.default:
        raise Invalid(name + ".value must be the default " + str(pref.default) + " where stored is false (not configured)")


def evidence_deviation(control, target, applied, deviation, readback):
    """Signed guest evidence: the deviation of a preference rollback observation. Every field must have the exact
    type and range the control allows and equal what rollback_deviation states for the contract (target: its prior
    state; applied: the state the apply aimed at). Returns the deviation rebuilt from the validated values; Invalid
    names the field that is not allowed."""
    pref = PREFERENCES[control]
    evidence_state(pref, target, "contract.before")
    evidence_state(pref, applied, "contract.after")
    if type(deviation) is not dict or set(deviation) != {"expected", "found", "statement"}:
        raise Invalid("deviation must be an object holding exactly expected, found and statement")
    found = deviation["found"]
    evidence_state(pref, found, "deviation.found", lenient=True)
    made = rollback_deviation(control, target, found, applied)
    if made is None:
        raise Invalid("deviation.found is no deviation: its value must be the recorded prior effective value "
                      + str(target["value"]) + " and its stored state must differ from the recorded prior one")
    if not identical(deviation["expected"], target):
        raise Invalid("deviation.expected must equal contract.before")
    if not identical(readback, found):
        raise Invalid("readback must equal deviation.found")
    if not identical(deviation["statement"], made["statement"]):
        raise Invalid("deviation.statement must be the statement rollback_deviation gives for these values")
    return made


def read(control, subject=None):
    """The control's current state. subject: for the trusted folder only, the folder, which the signed configuration
    (planning) or the signed plan (apply, rollback, observation) names; every other control reads a fixed setting."""
    if control == TRUSTED_FOLDER:
        return exclusion_read(subject)
    if subject is not None:
        raise Invalid("only the trusted folder is read with a subject")
    if control == APPCONTROL:
        return appcontrol_read()
    if control in PREFERENCES:
        return preference_read(control)
    if control in REGISTRY:
        return reg_read(*REGISTRY[control][:2])
    if control in AUDIT:
        return {"bits": audit_bits(AUDIT[control][0])}
    guid = ASR[control.removeprefix("asr-")]
    return powershell(r"""
$gpo='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
if((Test-Path $gpo) -and ((Get-Item $gpo).GetValueNames() -contains $p.guid)){
    throw 'the ASR rule has a managed policy value'
}
$mp=Get-MpPreference
$ids=@($mp.AttackSurfaceReductionRules_Ids | Where-Object {$_})
$actions=@($mp.AttackSurfaceReductionRules_Actions | Where-Object {$null -ne $_})
if($ids.Count -ne $actions.Count){throw 'inconsistent ASR collection'}
$v=$null
for($i=0;$i -lt $ids.Count;$i++){if($ids[$i] -ieq $p.guid){$v=[int]$actions[$i]}}
@{action=$v} | ConvertTo-Json -Compress
""", {"guid": guid})


def desired(control, mode, before, ledger=None):
    """ledger: the control ledger's evidence rows, given at apply; None when planning, which cannot read it."""
    if control == APPCONTROL:
        return appcontrol_desired(mode, before)
    if control == TRUSTED_FOLDER:
        return exclusion_desired(mode, before)
    if control in PREFERENCES:
        pref = PREFERENCES[control]
        current = preference_value(pref, before)
        if mode not in pref.modes:
            raise Invalid("unsupported Defender preference mode")
        target = pref.modes[mode]
        if control == "mp-cloud-level":
            if current > target:
                raise Invalid("existing cloud blocking level takes precedence")
        elif current != target and (current == 1 or control == "mp-cfa" and current == 3):
            raise Invalid("existing enforcement takes precedence")
        if current != target and mode in ORDER:
            if current != pref.modes[ORDER[mode]]:
                raise Invalid(("blocking" if control != "mp-cloud-level" else "high-plus") + " requires prior "
                              + ORDER[mode] + " mode")
            if ledger is not None and not prior_apply(control, mode, ledger):
                raise Invalid(mode + " requires an apply of " + ORDER[mode] + " for this control recorded in the "
                              "control ledger by this tool and not rolled back")
        return {"value": target, "stored": "unknown" if pref.local_key is None else True}
    if control in REGISTRY:
        current = before["value"]
        if control == "lsa-protection" and current == 1:
            raise Invalid("existing firmware-lock configuration takes precedence")
        if control == "uac-admin-consent" and current in (1, 3):
            raise Invalid("existing credential prompt requires a separate identity-policy decision")
        if control in {"hvci-enable", "vbs-enable"} and any(reg_read(p, "Locked")["value"] for p in (DG, HVCI)):
            raise Invalid("firmware-locked virtualization policy requires a separate recovery workflow")
        # Asked only of a plan that would write. Memory integrity that is already on is left as it is found
        # ("already configured"), and LSASS that runs protected under a RunAsPPL of 2 is this control's own state.
        if control == "hvci-enable" and current != REGISTRY[control][2]:
            vbs_required()
        if control == "lsa-protection" and current in (None, 0) and lsa_foreign():
            raise Invalid(LSA_FOREIGN)
        return {"value": REGISTRY[control][2], "missing_keys": 0}
    if control in AUDIT:
        return {"bits": before["bits"] | AUDIT[control][1]}
    current = before["action"]
    if mode not in control_modes(control):  # warn for a rule that has none: the signed configuration refuses it first
        raise Invalid("unsupported control or mode")
    # Value 5 ("not configured") counts as absent for the LSASS audit refusal; everywhere else it is refused, until
    # checklist row 11.2 settles what it is.
    if control == "asr-lsass" and current in (None, 5) and mode == "audit":
        raise Invalid("absent LSASS rule can inherit block protection, so an audit plan could weaken it; review the "
                      "effective policy, have an administrator set this rule's action explicitly with Add-MpPreference, "
                      "then create a new plan from that visible state")
    if current == 5:
        raise Invalid("unsupported ASR mode 5 (not configured): Microsoft's ASR overview calls 5 functionally "
                      "equivalent to disabled, while the Policy CSP page says \"the rule is enabled with default "
                      "values\", so neither exact rollback nor the effective state is known")
    if current not in (None, 0, 1, 2, 6):
        raise Invalid("unsupported ASR mode")
    if mode == "audit":
        if current in (1, 6):
            raise Invalid("existing enforcement takes precedence over audit")
        return {"action": ASR_ACTION["audit"]}
    if mode == "warn":
        if current == 1:
            raise Invalid("existing block enforcement takes precedence over warn")
        if current not in (2, 6):
            raise Invalid("ASR warn requires a prior audit deployment")
    elif current not in (1, 2, 6):
        raise Invalid("ASR block requires a prior audit deployment")
    # The mode the rule is in now is the one this tool must have applied: audit under a 2, warn under a 6. A rule that
    # is already in the target mode needs none (warn over 6 only confirms; block over 1 changes nothing).
    held = asr_held(control, before)
    # A 6 on one of the two rules without a warn mode: no apply of warn by this tool can exist, so the order below
    # could never be met. Refused here, at planning too, so that no plan is written for it.
    if held is not None and held not in control_modes(control):
        raise Invalid(ASR_FOREIGN_WARN)
    if held != mode and held is not None and ledger is not None and not prior_apply(control, mode, ledger, held):
        raise Invalid(f"ASR {mode} requires an apply of {held} for this rule recorded in the control ledger by this "
                      "tool and not rolled back")
    return {"action": ASR_ACTION[mode]}


def vbs_required():
    """Refuse (vbs_refusal) unless virtualization-based security is configured (the value the vbs-enable control
    writes reads 1; it then starts at the next restart, with memory integrity) or runs now. The registry value is read
    first; Windows is asked whether VBS runs only when the value is not 1."""
    value = reg_read(DG, VBS_VALUE)["value"]
    if value == 1:
        return
    seen = observation("hvci-enable")
    if not isinstance(seen, dict) or type(seen.get("vbs_running")) is not bool:
        raise Invalid("whether virtualization-based security runs could not be read; refusing to guess")
    if not seen["vbs_running"]:
        raise Invalid(vbs_refusal(value))


def lsa_foreign():
    """Does LSASS run protected now while the RunAsPPL value read now is absent or 0? Then something this control does
    not write protects it: a UEFI variable, or a Windows default. Both are read at this moment, not taken from a signed
    plan, because desired() also runs at apply: after this control's own apply and restart LSASS runs protected under
    its RunAsPPL of 2, and the same plan must still be answered as applied. One case is refused that no UEFI variable
    or default made: the value was changed since Windows started, as by this control's rollback before its restart
    (LSA_FOREIGN says so, and what to do)."""
    if read("lsa-protection")["value"] not in (None, 0):
        return False
    seen = observation("lsa-protection")
    if not isinstance(seen, dict) or type(seen.get("wininit_12_since_boot")) is not bool:
        raise Invalid("whether LSASS runs protected could not be read; refusing to guess")
    return seen["wininit_12_since_boot"]


def operation(control, state):
    if control == APPCONTROL:
        return appcontrol_operation(state)
    if control == TRUSTED_FOLDER:
        return exclusion_operation(state)
    if control in PREFERENCES:
        pref = PREFERENCES[control]
        value = preference_value(pref, state)
        if state["stored"] is False:
            return {"cmdlet": "Remove-MpPreference", "switch": pref.parameter,
                    "readback": f"not configured: no stored value and effective value {pref.default}, the documented "
                                "default (UNVERIFIED until a Windows test machine runs it)"}
        op = {"cmdlet": "Set-MpPreference", pref.parameter: value}
        if state["stored"] == "unknown":
            op["stored"] = ("unknown: no documented read-only source; this writes an explicit value even if the "
                            "setting was not configured")
        if control == "mp-cfa" and value == 3:
            op["warning"] = CFA_BLOCK_DISK
        return op
    if control in REGISTRY:
        path, name = REGISTRY[control][:2]
        return {"api": "HKLM 64-bit DWORD", "key": path, "name": name, **state}
    if control in AUDIT:
        bits = state["bits"]
        return {"argv": [str(system_dir() / "auditpol.exe"), "/set", "/subcategory:{" + AUDIT[control][0] + "}",
                         "/success:" + ("enable" if bits & 1 else "disable"),
                         "/failure:" + ("enable" if bits & 2 else "disable")]}
    return {"cmdlet": "Remove-MpPreference" if state["action"] is None else "Add-MpPreference",
            "AttackSurfaceReductionRules_Ids": ASR[control.removeprefix("asr-")],
            "AttackSurfaceReductionRules_Actions": state["action"]}


def write(control, state, record=None):
    if control == APPCONTROL:
        return appcontrol_write(state, record)
    if record is not None:
        raise Invalid("only the App Control write reports an intermediate record")
    op = operation(control, state)
    if control == TRUSTED_FOLDER:  # one entry added or removed; Set-MpPreference would replace the whole list
        powershell(op["cmdlet"] + " -ExclusionPath $p.path", {"path": op["ExclusionPath"]})
        return
    if control in PREFERENCES:
        parameter = PREFERENCES[control].parameter
        if op["cmdlet"] == "Remove-MpPreference":
            powershell("Remove-MpPreference -" + parameter)
        else:
            powershell("Set-MpPreference -" + parameter + " $p.value", {"value": op[parameter]})
        return
    if control in REGISTRY:
        return reg_write(*REGISTRY[control][:2], state)
    if control in AUDIT:
        proc = subprocess.run(op["argv"], capture_output=True, timeout=60)
        if proc.returncode:
            raise Invalid("audit policy write failed")
    else:
        command = ("Remove-MpPreference -AttackSurfaceReductionRules_Ids $p.guid" if state["action"] is None else
                   "Add-MpPreference -AttackSurfaceReductionRules_Ids $p.guid -AttackSurfaceReductionRules_Actions $p.mode")
        powershell(command, {"guid": op["AttackSurfaceReductionRules_Ids"], "mode": state["action"]})


# The boot time Windows reports: the time now less the time it has been running. It moves without a restart when the
# clock is corrected (observed 2026-12-04, build 26300, Hyper-V: 309 s later after a paused guest resumed), so it
# proves no start and is no point to count events from.
BOOT_TIME = "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')"
# The newest System-log record of one provider and event ID, from $since on when given. Nothing when Get-WinEvent
# answers NoMatchingEventsFound. That answer does not tell three cases apart: the log holds none (cleared, or rolled
# over), or this account may not read the log (observed with Windows PowerShell 5.1, unelevated, on the Security log:
# -FilterHashtable gives NoMatchingEventsFound there, not an access error). The helper runs elevated and reads the
# System log. Every other failure is raised (observed: NoMatchingProvidersFound for a provider that does not exist).
NEWEST_EVENT = """
function Get-Newest($provider,$id,$since){
    $filter=@{LogName='System';ProviderName=$provider;Id=$id}
    if($since){$filter.StartTime=$since}
    try{@(Get-WinEvent -FilterHashtable $filter -MaxEvents 1)[0]}
    catch{if([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}
}
"""


def os_start():
    """What this Windows wrote into its System log when it last started, with the boot time it reports, read at this
    moment: {"boot", "started", "typed", "boot_type"}. started is the time of the newest operating-system start event
    (Microsoft-Windows-Kernel-General 12; measured in the guest: 3 s before the boot time after a clean restart, and
    not rewritten by a pause that moved the boot time by the pause's length), typed that of the newest boot type event
    (Microsoft-Windows-Kernel-Boot 27; nothing about it is observed in the guest yet) and boot_type its field named
    BootType. started, or typed with boot_type, is null when Get-Newest gives no such event (NEWEST_EVENT).
    BootType is read by its name among the Data elements of the event's EventData and taken, typed, from the property
    at that position; an event whose names are not as many as its properties (the positions then do not correspond),
    without that name, or with another type there, is raised. Seen in the provider's manifest on one Windows 11 build:
    version 0 of event 27 has the one field BootType, version 1 has BootType and LoadOptions, both a 32-bit number.
    FROM MEMORY, not observed: BootType is 0 for a full start, 1 after Shut down with Fast Startup, 2 for a wake from
    hibernation; and Restart always makes a full start."""
    return powershell(NEWEST_EVENT + """
$start=Get-Newest 'Microsoft-Windows-Kernel-General' 12
$type=Get-Newest 'Microsoft-Windows-Kernel-Boot' 27
$found=@{boot=""" + BOOT_TIME + """;started=$null;typed=$null;boot_type=$null}
if($start){$found.started=$start.TimeCreated.ToUniversalTime().ToString('o')}
if($type){
    $names=@(([xml]$type.ToXml()).SelectNodes('/*[local-name()=''Event'']/*[local-name()=''EventData'']/*[local-name()=''Data'']') | ForEach-Object {$_.GetAttribute('Name')})
    if($names.Count -ne $type.Properties.Count){throw 'the boot type event (Kernel-Boot 27) does not name each of its values: the fields cannot be matched to their names'}
    $at=[array]::IndexOf($names,'BootType')
    if($at -lt 0){throw 'the boot type event (Kernel-Boot 27) has no field named BootType'}
    $value=$type.Properties[$at].Value
    if($value -isnot [uint32]){throw 'the boot type event (Kernel-Boot 27) holds no 32-bit number in its field BootType'}
    $found.typed=$type.TimeCreated.ToUniversalTime().ToString('o')
    $found.boot_type=$value
}
$found | ConvertTo-Json -Compress
""")


# The controls whose current state Windows shows only to administrators: in their read (the trusted folder's
# exclusion list, the audit policy) or in the observation that decides their effect (SMB server, Device Guard). The
# panel's service is no administrator, so the elevated control commands record these readings for it
# (control.admin_readings, snapshot.Controls). On the test machine Get-SmbServerConfiguration and Win32_DeviceGuard did
# answer the service account (checklist row 11.33); another build may refuse it.
NEEDS_ADMIN = frozenset({TRUSTED_FOLDER, *AUDIT, "smb1-server-off", "vbs-enable", "hvci-enable"})
REFUSED_MARK = "wardbook: refused for want of administrator rights"


def refusable(script, what):
    """powershell(script), with a refused CIM call (error category PermissionDenied, an enumeration name that no
    display language translates) raised as NeedsAdministrator; every other failure as powershell raises it."""
    try:
        return powershell("try{" + script + "}catch{if($_.CategoryInfo.Category -eq 'PermissionDenied'){throw '"
                          + REFUSED_MARK + "'};throw}")
    except Invalid as exc:
        if REFUSED_MARK in str(exc):
            raise NeedsAdministrator(what + " needs administrator rights (access denied)") from exc
        raise


def observation(control):
    if control == APPCONTROL:
        # Windows-managed policies (never touched); a change between review and apply stops the apply.
        return {"system_policies": sorted(({"id": p["id"], "active": p["active"], "version": p["version"]}
                                           for p in app_policies() if p["system"]), key=lambda p: p["id"])}
    if defender_setting(control):
        return powershell("""
$d=Get-MpComputerStatus
$mp=Get-MpPreference
foreach($key in 'AMEngineVersion','AMProductVersion','AMRunningMode','RealTimeProtectionEnabled','BehaviorMonitorEnabled','IsTamperProtected'){
    if($null -eq $d.$key){throw 'Defender status is incomplete'}
}
if($null -eq $mp.MAPSReporting){throw 'cloud membership is unavailable'}
@{engine=[string]$d.AMEngineVersion;platform=[string]$d.AMProductVersion;running_mode=[string]$d.AMRunningMode;
real_time=[bool]$d.RealTimeProtectionEnabled;behavior=[bool]$d.BehaviorMonitorEnabled;
tamper=[bool]$d.IsTamperProtected;cloud_membership=[int]$mp.MAPSReporting} | ConvertTo-Json -Compress
""")
    if control == "smb1-server-off":
        return refusable("""
$s=Get-SmbServerConfiguration
if($null -eq $s.EnableSMB1Protocol){throw 'SMB server protocol state unavailable'}
@{smb1_server_enabled=[bool]$s.EnableSMB1Protocol} | ConvertTo-Json -Compress
""", "Get-SmbServerConfiguration")
    if control in {"vbs-enable", "hvci-enable"}:
        return refusable(r"""
$d=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
@{vbs_running=($d.VirtualizationBasedSecurityStatus -eq 2);
memory_integrity_running=($d.SecurityServicesRunning -contains 2)} | ConvertTo-Json -Compress
""", "Win32_DeviceGuard")
    if control == "lsa-protection":
        # Counted from the newest operating-system start event, not from the boot time (BOOT_TIME says why). With no
        # start event in the log there is no point to count from: that is raised, not answered as "not protected".
        # Planning, apply and control-observe stop on it; a rollback records it as not observed (control.rollback_provider).
        return powershell(NEWEST_EVENT + """
$start=Get-Newest 'Microsoft-Windows-Kernel-General' 12
if(-not $start){throw 'the System log holds no operating-system start event (Kernel-General 12): cleared, rolled over or not readable by this account'}
$seen=Get-Newest 'Microsoft-Windows-Wininit' 12 $start.TimeCreated
@{wininit_12_since_boot=($null -ne $seen)} | ConvertTo-Json -Compress
""")
    if control.startswith("asr-"):
        if cloud_rule(control):
            # Cloud membership decides whether the rule acts at all: the plan and the apply refuse without 1 or 2.
            return powershell("""
$d=Get-MpComputerStatus
$mp=Get-MpPreference
if($null -eq $mp.MAPSReporting){throw 'cloud membership is unavailable'}
@{engine=[string]$d.AMEngineVersion;platform=[string]$d.AMProductVersion;
running_mode=[string]$d.AMRunningMode;real_time=[bool]$d.RealTimeProtectionEnabled;
cloud_membership=[int]$mp.MAPSReporting} | ConvertTo-Json -Compress
""")
        return powershell("""
$d=Get-MpComputerStatus
@{engine=[string]$d.AMEngineVersion;platform=[string]$d.AMProductVersion;
running_mode=[string]$d.AMRunningMode;real_time=[bool]$d.RealTimeProtectionEnabled} | ConvertTo-Json -Compress
""")
    return {"basis": "configured registry value" if control in REGISTRY else "audit subsystem policy"}
