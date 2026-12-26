#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
Installs wardbook on Windows 11 Pro: protected code, private data folders, the panel folder, a Start Menu
shortcut and (only when the owner's signed configuration is present) the WardbookAudit service registration and, when
that configuration names [panel] owner_account, the sign-in task of the desktop notifier for that account.

.DESCRIPTION
Every change is printed before it is made, and -WhatIf prints the changes without making them while running every
check for real: every refusal below is decided in the checks phase, identically with and without -WhatIf.

The release folder (-Source) must be administrator-only: the folder, its ancestors and every file used from it are
checked before anything is read from it, and each file's SHA-256 is recorded and compared with the installed copy.

A fresh install never uses a folder it did not create, except the data folders (data, config, journal) left by an
earlier install that the uninstaller kept: those are used only when they pass the full check (plain folder, owner
Administrators or SYSTEM, exactly the entries this script sets, ancestors administrator-only) and their contents are
never changed. Of their permissions one entry is removed where it is found: see "Data folder" below.

Layout (defaults):
  CodeRoot        %ProgramFiles%\Wardbook               protected virtual environment, scripts, install record
  DataRoot        %ProgramData%\Wardbook                config\ and journal\ (private)
  PanelDirectory  %ProgramData%\WardbookPanel           panel.html, and snapshot.js written by the service
  Launcher        <CodeRoot>\scripts\Open-WardbookPanel.cmd  generated: opens panel.html by absolute path
  Recovery card   <CodeRoot>\scripts\RECOVERY-CARD.txt       for the owner to print (copied from deploy\windows)
  Shortcut        <all users Start Menu>\Programs\Wardbook Panel.lnk   (skipped, with the reason, when a normal
                  user could modify that location)

An upgrade REPLACES: the virtual environment and package (built beside the old one, then swapped; an interrupted swap
is undone, or recognised and recovered by the next -Upgrade), the copied scripts and recovery card, panel.html, the
launcher and the shortcut. It KEEPS, and never replaces or deletes: the journal, the configuration and its signature, the allowed
signers file, the data and panel folders and their permissions, the service registration and snapshot.js. Of the
service registration it changes one thing, and only in the one case given under "Start type" below: the start type.
Of the permissions it changes one thing, and only in the one case given under "Data folder" below.
The notifier is stopped and its sign-in task removed before the environment is replaced; the task is made again at the end.

The configuration, its signature and the signers file are the owner's and are never created here.

Group membership: when the service WardbookAudit is registered, by this run or by an earlier one, its account
NT SERVICE\WardbookAudit is added to the built-in group Event Log Readers (S-1-5-32-573) if it is not a member
already: after the registration and before any start, on a fresh install and on an upgrade. A run that registers no
service (no signed configuration) and finds none changes no group.
The service needs this membership to read the Security log, whose access list grants read to Event Log Readers and
not to services. Other logs are already readable by every service: the Application and System logs,
Microsoft-Windows-PowerShell/Operational, and every log with Microsoft's default access list grant read to service
logons. The membership adds read access only to logs whose own access list names Event Log Readers and not service
logons; the Security log is the one known to this project. The Security log holds logons and, where that auditing is
on, the command lines of processes: whoever takes over the service process can read it.
The install record names the membership only when this script added it, and the uninstaller removes only a membership
the record names: one that existed before the install is left as it was. If the membership is declined under
-Confirm, the service stays registered and this script does not start it.

Start type: the service is registered Manual, so that Windows does not start it at a restart before it is a member of
that group, and the install record notes that this installer has yet to switch it to Automatic. The switch is made
once the account is a member, before any start, and the note removed. A run that stopped before the switch leaves the
note, and the next run switches. A switch declined under -Confirm removes the note: no later run switches. Without
the note the start type is left as it is: a service registered by hand, or set to Manual by the owner later, stays so.
A registration declined under -Confirm leaves no service: the install is finished without one; -Upgrade registers it.

Data folder: the data folder is made with entries for SYSTEM and Administrators and none for the service, which
opens its configuration and its journal by full path under those two folders' own entries. Versions of this script
before this one also gave the service read and list on the data folder itself. A data folder that carries exactly
that entry (the service's own allow entry, not inherited, those rights, that folder only), once, passes the full
check, and the run, a fresh install over kept data or an upgrade, removes that one entry and reads the list back.
Any other entry of the service on the data folder is outside the rule: the run refuses before it changes anything
and names the entry.

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Program Files\WardbookRelease\deploy\windows\Install-Wardbook.ps1' -Python 'C:\Program Files\Python313\python.exe' -WhatIf
#>
# References (checked on Microsoft Learn):
#   #Requires                https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_requires?view=powershell-5.1
#   PSModulePath             https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_psmodulepath?view=powershell-5.1
#   ShouldProcess / -WhatIf  https://learn.microsoft.com/powershell/scripting/learn/deep-dives/everything-about-shouldprocess
#   Set-StrictMode           https://learn.microsoft.com/powershell/module/microsoft.powershell.core/set-strictmode?view=powershell-5.1
#   Get-Acl                  https://learn.microsoft.com/powershell/module/microsoft.powershell.security/get-acl?view=powershell-5.1
#   Get-ComputerRestorePoint https://learn.microsoft.com/powershell/module/microsoft.powershell.management/get-computerrestorepoint?view=powershell-5.1
#   Get-CimInstance          https://learn.microsoft.com/powershell/module/cimcmdlets/get-ciminstance?view=powershell-5.1
#   Start-Service            https://learn.microsoft.com/powershell/module/microsoft.powershell.management/start-service?view=powershell-5.1
#   Set-Service -StartupType https://learn.microsoft.com/powershell/module/microsoft.powershell.management/set-service?view=powershell-5.1
#   Win32_Service.StartMode  (read as Auto, Manual, Disabled)  https://learn.microsoft.com/windows/win32/cimwin32prov/win32-service
#   Start types at system startup  https://learn.microsoft.com/windows/win32/services/automatically-starting-services
#   Add-LocalGroupMember     https://learn.microsoft.com/powershell/module/microsoft.powershell.localaccounts/add-localgroupmember?view=powershell-5.1
#   Well-known SIDs (S-1-5-32-573, Event Log Readers)  https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers
#   IADsGroup::Members       https://learn.microsoft.com/windows/win32/api/iads/nf-iads-iadsgroup-members
#   Default access lists of event logs (the isolation attribute of a channel; each names S-1-5-32-573 with read)
#                            https://learn.microsoft.com/windows/win32/wes/eventmanifestschema-channeltype-complextype
#   Script block logging (what Microsoft-Windows-PowerShell/Operational can hold)
#                            https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1
#   Directory.CreateDirectory(String, DirectorySecurity)  (applies the ACL at creation; .NET Framework only)
#                            https://learn.microsoft.com/dotnet/api/system.io.directory.createdirectory?view=netframework-4.8
#   FileStream(String, FileMode, FileSystemRights, FileShare, Int32, FileOptions, FileSecurity)  (ACL at creation)
#                            https://learn.microsoft.com/dotnet/api/system.io.filestream.-ctor?view=netframework-4.8
#   ProcessStartInfo.EnvironmentVariables  https://learn.microsoft.com/dotnet/api/system.diagnostics.processstartinfo.environmentvariables?view=netframework-4.8
#   Environment.SpecialFolder https://learn.microsoft.com/dotnet/api/system.environment.specialfolder?view=netframework-4.8
#   StringComparison         https://learn.microsoft.com/dotnet/api/system.stringcomparison?view=netframework-4.8
#   RegexOptions.CultureInvariant https://learn.microsoft.com/dotnet/standard/base-types/regular-expression-options#compare-using-the-invariant-culture
#   File access rights       https://learn.microsoft.com/windows/win32/fileio/file-access-rights-constants
#   WshShell.CreateShortcut  https://learn.microsoft.com/previous-versions/windows/internet-explorer/ie-developer/windows-scripting/xsy6k3ys(v=vs.84)
#   Python venv              https://docs.python.org/3/library/venv.html
[CmdletBinding(SupportsShouldProcess)]
param(
    # A wardbook release folder (an extracted source distribution) in an administrator-only folder. Default: the folder
    # two levels above this script. Either way it is permission-checked before anything is read from it.
    [string]$Source = '',
    # The BASE interpreter (not a virtual environment), installed for all users in an administrator-only folder.
    [Parameter(Mandatory)][string]$Python,
    # Defaults use .NET only: a cmdlet here would load a module before PSModulePath is fixed below.
    [string]$CodeRoot = [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), 'Wardbook'),
    [string]$DataRoot = [IO.Path]::Combine([Environment]::GetFolderPath('CommonApplicationData'), 'Wardbook'),
    [string]$PanelDirectory = [IO.Path]::Combine([Environment]::GetFolderPath('CommonApplicationData'), 'WardbookPanel'),
    # Sequence number of the restore point the owner made before this run (Checkpoint-Computer). Required unless -WhatIf.
    [int]$RestorePointSequence = -1,
    [switch]$Upgrade,
    [switch]$Start
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Modules come only from the machine-wide folders, built from the OS rather than the inherited value: an unelevated
# process of this account could otherwise put a same-named module first (Documents\WindowsPowerShell\Modules).
$System32 = [Environment]::GetFolderPath('System')
$WindowsDir = [Environment]::GetFolderPath('Windows')
$SystemModules = [IO.Path]::Combine($System32, 'WindowsPowerShell\v1.0\Modules')
$env:PSModulePath = $SystemModules + ';' + [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), 'WindowsPowerShell\Modules')
# Load them now, by full path, with -WhatIf off: under -WhatIf, Windows PowerShell 5.1 prints "Set Alias" noise when a
# module loads, and some read-only cmdlets honour -WhatIf (Get-FileHash returns nothing). Reads below use .NET or Get-Acl.
& { $WhatIfPreference = $false
    Import-Module -Name @(foreach ($module in @('Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Security', 'Microsoft.PowerShell.Utility',
                                                'Microsoft.PowerShell.LocalAccounts', 'CimCmdlets', 'ScheduledTasks')) {
        [IO.Path]::Combine($SystemModules, $module) }) }
$Preview = [bool]$WhatIfPreference

# ---------------------------------------------------------------------------------------------------------------
# String comparison. Paths, SIDs, keys and record fields are compared ordinally (never by the current culture: under
# tr-TR a case-insensitive match of 'i' and 'I' fails), and patterns use RegexOptions.CultureInvariant.
# ---------------------------------------------------------------------------------------------------------------
function Test-Same([string]$A, [string]$B) { [string]::Equals($A, $B, [StringComparison]::OrdinalIgnoreCase) }
function Test-Exact([string]$A, [string]$B) { [string]::Equals($A, $B, [StringComparison]::Ordinal) }
function Test-AnyOf([string]$Value, [string[]]$Set) {
    foreach ($item in $Set) { if ([string]::Equals($Value, $item, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}
# Case-sensitive unless the pattern says (?i); culture-invariant either way.
function Test-Pattern([string]$Text, [string]$Pattern) { [regex]::IsMatch($Text, $Pattern, [Text.RegularExpressions.RegexOptions]::CultureInvariant) }

# ---------------------------------------------------------------------------------------------------------------
# Child processes: an explicit, minimal environment that inherits nothing from the caller (no __PYVENV_LAUNCHER__,
# no PYTHON*, PATH only system folders), System32 as working folder, and a full path to the program.
# ---------------------------------------------------------------------------------------------------------------
$ChildEnvironment = [ordered]@{
    SystemRoot = $WindowsDir; windir = $WindowsDir; SystemDrive = $WindowsDir.Substring(0, 2)
    ComSpec = [IO.Path]::Combine($System32, 'cmd.exe'); PATH = "$System32;$WindowsDir"
    # Windows' ssh-keygen -Y verify exits 255 without a word when ProgramData is not set (stage 11 job 2002).
    ProgramData = [Environment]::GetFolderPath('CommonApplicationData')
}
function ConvertTo-CommandLine([string[]]$Arguments) {
    # Every argument quoted; inside quotes only backslashes before the closing quote need doubling (CommandLineToArgvW).
    $quoted = foreach ($argument in $Arguments) {
        if ($argument.IndexOf([char]34) -ge 0) { throw "Internal error: an argument contains a double quote: $argument" }
        $trailing = $argument.Length - $argument.TrimEnd([char]92).Length
        '"' + $argument + ('\' * $trailing) + '"'
    }
    $quoted -join ' '
}
function Invoke-Native([string]$FilePath, [string[]]$Arguments) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $FilePath
    $info.Arguments = ConvertTo-CommandLine $Arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.WorkingDirectory = $System32
    $info.EnvironmentVariables.Clear()
    foreach ($key in $ChildEnvironment.Keys) { $info.EnvironmentVariables[$key] = $ChildEnvironment[$key] }
    $process = [Diagnostics.Process]::Start($info)
    try {
        $out = $process.StandardOutput.ReadToEndAsync()
        $err = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        [pscustomobject]@{ ExitCode = $process.ExitCode; Output = $out.Result; Errors = $err.Result }
    } finally { $process.Dispose() }
}

# ---------------------------------------------------------------------------------------------------------------
# Fixed identities and rights. SIDs only: group names are localized.
# ---------------------------------------------------------------------------------------------------------------
$SidSystem = 'S-1-5-18'
$SidAdmins = 'S-1-5-32-544'
$SidUsers = 'S-1-5-32-545'
$SidTrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$SidCreatorOwner = 'S-1-3-0'
$AdminSids = @($SidSystem, $SidAdmins, $SidTrustedInstaller)
$ServiceName = 'WardbookAudit'
function Get-ServiceSid([string]$Name) {
    # Same derivation as Manage-WardbookService.ps1: S-1-5-80- and the SHA-1 of the upper-case name as five words.
    $sha1 = [Security.Cryptography.SHA1]::Create()
    try { $hash = $sha1.ComputeHash([Text.Encoding]::Unicode.GetBytes($Name.ToUpperInvariant())) } finally { $sha1.Dispose() }
    'S-1-5-80-' + ((0..4 | ForEach-Object { [BitConverter]::ToUInt32($hash, $_ * 4) }) -join '-')
}
$SidService = Get-ServiceSid $ServiceName
if (-not (Test-Exact $SidService 'S-1-5-80-4201870738-1073500246-956226938-4047545481-1602554977')) {
    throw "Internal error: computed service SID $SidService differs from the documented one."
}
# The built-in group Event Log Readers. The service reads the Security log as its member: that log's access list
# grants read (0x1) to this group, to SYSTEM and to Administrators, and to no service. Observed on the test machine
# (Windows 11 build 26300): without the membership the service's security source failed with "EvtSubscribe failed
# (Windows error 5)"; with it, after a service restart, the source read.
# What the membership adds, which this script tells the owner. Read on the test machine (Windows 11 build
# 26300.9457, the whole channelAccess string of wevtutil gl <log>):
#   Application, System, Microsoft-Windows-PowerShell/Operational: service logons (SU) have 0x3, read and write, and
#     this group has read (0x1). Every service reads these logs already; the membership adds nothing there.
#   Security: SYSTEM, Administrators and this group, and no entry for service logons. The membership adds this log.
# For other logs Microsoft documents the default access lists (the isolation attribute of a channel, URL above): the
# lists for Application, System and Custom isolation each hold (A;;0x3;;;SU) and (A;;0x1;;;S-1-5-32-573), so on a log
# that keeps a default list a service gains nothing from the group either. What the membership adds beyond the
# Security log is therefore any log whose own list names the group and not service logons; this project knows of none
# and has not listed the logs of a PC to look for one. Another build is checked by the same four strings (stage 11,
# row 12).
$SidLogReaders = 'S-1-5-32-573'
# The install record's item for that membership, in the one form Uninstall-Wardbook.ps1 accepts.
$LogReaderItem = "group-member:${SidLogReaders}:$SidService"
# The install record's note that this installer registered the service with the start type Manual and has yet to
# switch it to Automatic (Set-AutomaticStart). Uninstall-Wardbook.ps1 accepts this one form and removes the note with
# the registration.
$StartTypeItem = "service-start:${ServiceName}:manual"
# WriteData, AppendData, WriteEA, DeleteChild, WriteAttributes, Delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE
$WriteMask = 0x500D0156
# An ancestor only needs to resist replacement: DeleteChild, Delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL (as in
# Manage-WardbookService.ps1). Creating new entries in %ProgramData% is open to Users by design and is not counted.
$ReplaceMask = 0x100D0040
$Full = [Security.AccessControl.FileSystemRights]::FullControl
$Modify = [Security.AccessControl.FileSystemRights]::Modify
$ReadExecute = [Security.AccessControl.FileSystemRights]::ReadAndExecute
$CreateFiles = [Security.AccessControl.FileSystemRights]::CreateFiles                 # FILE_ADD_FILE (0x2) on a folder
$Tree = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'   # (OI)(CI)
$Here = [Security.AccessControl.InheritanceFlags]::None                              # this object only
$Files = [Security.AccessControl.InheritanceFlags]::ObjectInherit                    # (OI)
$NoPropagation = [Security.AccessControl.PropagationFlags]::None
$InheritOnly = [Security.AccessControl.PropagationFlags]::InheritOnly                 # (IO)
function New-Ace([string]$Sid, [Security.AccessControl.FileSystemRights]$Rights, [Security.AccessControl.InheritanceFlags]$Inherit,
                 [Security.AccessControl.PropagationFlags]$Propagate = $NoPropagation) {
    [pscustomobject]@{ Sid = $Sid; Rights = $Rights; Inherit = $Inherit; Propagate = $Propagate }
}
# The access rules. Each is the complete DACL, not inherited from the parent. Owner: Administrators.
$Rules = @{
    # Code (also the scripts folder): only administrators and SYSTEM write; Users and the service read and execute.
    Code      = @((New-Ace $SidSystem $Full $Tree), (New-Ace $SidAdmins $Full $Tree), (New-Ace $SidUsers $ReadExecute $Tree),
                  (New-Ace $SidService $ReadExecute $Tree))
    # Data root: private, and without an entry for the service. The service opens its configuration and its journal
    # by full path (Manage-WardbookService.ps1 registers full paths; wardbook/service.py serve), each of those two
    # folders carries its own protected list (below), and passing through this folder to them takes only the
    # privilege to bypass traverse checking (SeChangeNotifyPrivilege), which Windows gives every account by default.
    # Seen on the test machine (Windows 11 build 26300.9457, 8 December 2026): with the entry of $EarlierRootAce
    # removed the folder read D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA); the service was stopped and started, ran 90 s
    # with a current heartbeat, wrote status.tmp about every 10 s and new journal records; with the entry put back
    # it ran the same, and so did a start by Windows at boot. UNVERIFIED: a rotation of the journal segment, and a
    # machine whose policy takes that privilege away from services (there the service could not pass this folder).
    DataRoot  = @((New-Ace $SidSystem $Full $Tree), (New-Ace $SidAdmins $Full $Tree))
    # Configuration: private; the service reads it and cannot change it.
    Config    = @((New-Ace $SidSystem $Full $Tree), (New-Ace $SidAdmins $Full $Tree), (New-Ace $SidService $ReadExecute $Tree))
    # Journal: private; the service is its only non-administrative writer and reader.
    Journal   = @((New-Ace $SidSystem $Full $Tree), (New-Ace $SidAdmins $Full $Tree), (New-Ace $SidService $Modify $Tree))
    # Panel folder. Read back as (SYNCHRONIZE 0x100000 included):
    #   S-1-5-18      0x001F01FF (OI)(CI)      full control
    #   S-1-5-32-544  0x001F01FF (OI)(CI)      full control
    #   S-1-5-32-545  0x001200A9 (OI)(CI)      read and execute
    #   S-1-5-80-4201870738-1073500246-956226938-4047545481-1602554977 (NT SERVICE\WardbookAudit):
    #                 0x001200AB this folder only   read and execute + create files; no Delete, DeleteChild, add
    #                                               subfolder, write attributes or permissions on the folder itself
    #                 0x001301BF (OI)(IO)      modify, inherited by files only: the files it creates (.snapshot-*.tmp,
    #                                          then snapshot.js by replace) are its to write, rename and delete
    # snapshot.py write_atomic (mkstemp in the folder, write, fsync, os.replace onto snapshot.js, unlink on failure)
    # needs exactly this; panel.html carries its own protected DACL without the service (the launcher is in the code folder).
    Panel     = @((New-Ace $SidSystem $Full $Tree), (New-Ace $SidAdmins $Full $Tree), (New-Ace $SidUsers $ReadExecute $Tree),
                  (New-Ace $SidService ($ReadExecute -bor $CreateFiles) $Here), (New-Ace $SidService $Modify $Files $InheritOnly))
    # panel.html: the service must NOT be able to change what the owner's account opens.
    PanelFile = @((New-Ace $SidSystem $Full $Here), (New-Ace $SidAdmins $Full $Here), (New-Ace $SidUsers $ReadExecute $Here))
}
# What versions of this script before this one also wrote on the data root: read and list for the service, on that
# folder only (read back as rights 0x001200A9 without an inheritance or propagation flag), "to reach config and
# journal". It was not needed for that (see DataRoot above). An existing data folder may still carry it:
# Assert-ExistingDataRoot accepts exactly this entry, once, and Remove-EarlierRootEntry then removes it.
$EarlierRootAce = New-Ace $SidService $ReadExecute $Here
# That entry, as the owner is told of it.
$EarlierRootEntry = "the entry of NT SERVICE\$ServiceName on this folder alone (read and list, 0x001200A9) that an earlier installer wrote"

# ---------------------------------------------------------------------------------------------------------------
# Helpers. Read-only helpers never change anything; every change below sits inside ShouldProcess.
# ---------------------------------------------------------------------------------------------------------------
function Write-Step([string]$Text) { Write-Host "[wardbook] $Text" }

# The SIDs of a local group's members. Read-only. The group is given by SID: its name is localized, so Windows is
# asked for the name here. Read through ADSI (the WinNT provider's IADsGroup::Members), not Get-LocalGroupMember: that
# cmdlet is reported to fail on a group that holds a member Windows cannot resolve to a name ("Failed to compare two
# elements in the array", https://github.com/PowerShell/PowerShell/issues/2996). The failure depends on the build: on
# the test machine (Windows 11 build 26300.9457) the cmdlet listed such a member without an error. This installer makes
# no such member (it adds the service after the registration, and the uninstaller removes it before the registration
# goes), but one can be in the group already: a deleted account, or this service's SID added by hand while the service
# is not registered.
# Verified on that test machine, in Windows PowerShell 5.1 under strict mode, for the reading lines of this function
# (bind, Members, ADsPath, objectSid; the texts of its two errors were changed since): it listed a member without a
# name by its SID, beside the registered service's SID. It also ran on a German Windows 11. UNVERIFIED (row 11.21): a
# member that is a domain or a Microsoft account. A member whose SID cannot be read is an error here, never skipped,
# and the message says where the owner sees the group's members; that Computer Management shows a member of that kind
# is UNVERIFIED too.
function Get-GroupMemberSids([string]$GroupSid) {
    $account = (New-Object Security.Principal.SecurityIdentifier -ArgumentList $GroupSid).Translate([Security.Principal.NTAccount]).Value
    $short = $account.Substring($account.IndexOf([char]92) + 1)
    $group = New-Object DirectoryServices.DirectoryEntry -ArgumentList ('WinNT://./' + $short + ',group')
    $repair = "This script does not go on with a group that it cannot read in full. Repair the group by hand (the member named here is the one to look at), then run the script again: the group's members are shown in Computer Management (compmgmt.msc) > Local Users and Groups > Groups > $short."
    try {
        foreach ($member in @($group.psbase.Invoke('Members'))) {
            $type = $member.GetType()
            $path = [string]$type.InvokeMember('ADsPath', [Reflection.BindingFlags]::GetProperty, $null, $member, $null)
            try { $bytes = [byte[]]$type.InvokeMember('objectSid', [Reflection.BindingFlags]::GetProperty, $null, $member, $null) }
            catch { throw "The SID of the member $path of the group $account ($GroupSid) could not be read ($($_.Exception.Message)). $repair" }
            if ($null -eq $bytes -or $bytes.Length -eq 0) { throw "The member $path of the group $account ($GroupSid) has no SID. $repair" }
            (New-Object Security.Principal.SecurityIdentifier -ArgumentList $bytes, 0).Value
        }
    } finally { $group.psbase.Dispose() }
}
# Is the service account a member of Event Log Readers? Read for real in the checks phase, also under -WhatIf.
function Read-LogReaderMember {
    try { Test-AnyOf $SidService @(Get-GroupMemberSids $SidLogReaders) }
    catch { throw "Refusing: the members of the group Event Log Readers ($SidLogReaders) could not be read, so it is not known whether NT SERVICE\$ServiceName ($SidService) is one: $($_.Exception.Message)" }
}
# What the checks phase says will happen to the group. Member: the read above; Recorded: the install record names the
# membership; ServiceExpected: a service is registered, or this run registers one (a signed configuration is there).
function Write-LogReaderPlan([bool]$Member, [bool]$Recorded, [bool]$ServiceExpected) {
    if ($Member -and $Recorded) {
        Write-Step "NT SERVICE\$ServiceName is a member of the group Event Log Readers ($SidLogReaders), and the install record says an earlier run of this installer added it. Nothing to change."
    } elseif ($Member) {
        Write-Step "NT SERVICE\$ServiceName is already a member of the group Event Log Readers ($SidLogReaders), and this installer did not add it: it is left as it is, it is NOT recorded, and the uninstaller will not remove it."
    } elseif ($ServiceExpected) {
        Write-Step "NT SERVICE\$ServiceName ($SidService) is not a member of the group Event Log Readers ($SidLogReaders). It will be added after the service is registered and before any start, and the install record will name the membership so that the uninstaller removes it."
        Write-Step "  Why: The service needs this membership to read the Security log, whose access list grants read to Event Log Readers and not to services. Other logs are already readable by every service: the Application and System logs, Microsoft-Windows-PowerShell/Operational, and every log with Microsoft's default access list grant read to service logons. The membership adds read access only to logs whose own access list names Event Log Readers and not service logons; the Security log is the one known to this project. The Security log holds logons and, where that auditing is on, the command lines of processes: whoever takes over the service process can read it."
    } else {
        Write-Step "NT SERVICE\$ServiceName ($SidService) is not a member of the group Event Log Readers ($SidLogReaders), and this run does not add it: no service is registered and this run registers none, so no group is changed. A later run that registers the service adds it."
    }
}

function Resolve-LocalPath([string]$Path, [string]$Name) {
    if (-not (Test-Pattern $Path '^[A-Za-z]:\\.') -or (Test-Pattern $Path '["*?<>|\x00-\x1F]') -or $Path.Substring(2).IndexOf([char]':') -ge 0) {
        throw "$Name must be an absolute local drive path such as C:\Folder (got '$Path')."
    }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($full.Length -lt 4) { throw "$Name must not be a drive root (got '$Path')." }
    $full
}
function Test-Inside([string]$Child, [string]$Parent) {
    (Test-Same $Child $Parent) -or $Child.StartsWith($Parent + '\', [StringComparison]::OrdinalIgnoreCase)
}
# Present as anything, including a link or junction whose target is missing (GetAttributes does not follow it).
function Test-PathPresent([string]$Path) {
    try { $null = [IO.File]::GetAttributes($Path); $true }
    catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { $false }
}
function Assert-NotLink([string]$Path) {
    if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing: $Path is a link or junction, so its target can change."
    }
}
function Get-Sha256([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
}
function Format-Ace([string]$Sid, [int]$Rights, [int]$Inherit, [int]$Propagate) {
    '{0} rights=0x{1:X8} inherit={2} propagate={3}' -f $Sid, $Rights, $Inherit, $Propagate
}

# Every file and folder below Root, never following a link: a link anywhere is refused before anything is used.
function Get-TreeEntries([string]$Root) {
    Assert-NotLink $Root
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($Root)
    $entries = New-Object 'System.Collections.Generic.List[System.IO.FileSystemInfo]'
    while ($pending.Count -gt 0) {
        foreach ($entry in (New-Object IO.DirectoryInfo -ArgumentList $pending.Pop()).EnumerateFileSystemInfos()) {
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing: $($entry.FullName) is a link or junction inside $Root."
            }
            $entries.Add($entry)
            if ($entry -is [IO.DirectoryInfo]) { $pending.Push($entry.FullName) }
        }
    }
    $entries.ToArray()   # enumerated: callers wrap in @() for a count, and an empty tree yields an empty array
}

# The rule as stated: exactly these entries, no inherited entries, a trusted owner (Administrators for a folder this
# run creates; Administrators or SYSTEM for one that already existed). No other entry is tolerated.
function Assert-ExactAcl([string]$Path, [object[]]$Expected, [string]$Role, [switch]$Existing) {
    Assert-NotLink $Path
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $owners = if ($Existing) { @($SidAdmins, $SidSystem) } else { @($SidAdmins) }
    if (-not (Test-AnyOf $owner $owners)) { throw "Refusing ${Role}: $Path is owned by $owner, not by $(if ($Existing) { 'Administrators or SYSTEM' } else { 'Administrators' })." }
    if (-not $acl.AreAccessRulesProtected) { throw "Refusing ${Role}: $Path inherits permissions from its parent." }
    # .NET adds SYNCHRONIZE (0x100000) to every Allow rule it writes, so the expected rights include it.
    $want = @($Expected | ForEach-Object { Format-Ace $_.Sid ([int]$_.Rights -bor 0x100000) ([int]$_.Inherit) ([int]$_.Propagate) })
    $have = @()
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $text = Format-Ace $rule.IdentityReference.Value ([int]$rule.FileSystemRights) ([int]$rule.InheritanceFlags) ([int]$rule.PropagationFlags)
        if ($rule.IsInherited) { throw "Refusing ${Role}: $Path has an inherited entry ($text)." }
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { throw "Refusing ${Role}: $Path has a deny entry ($text)." }
        if (-not (Test-AnyOf $text $want)) {
            throw "Refusing ${Role}: $Path has an entry outside the rule ($text). Expected exactly: $($want -join '; ')."
        }
        if (Test-AnyOf $text $have) { throw "Refusing ${Role}: $Path holds the entry $text twice." }
        $have += $text
    }
    foreach ($text in $want) {
        if (-not (Test-AnyOf $text $have)) { throw "Refusing ${Role}: $Path lacks the entry $text." }
    }
}

# No one but SYSTEM, Administrators and TrustedInstaller owns or can write this object.
function Assert-AdminOnlyWrite([string]$Path, [string]$Role, [int]$Mask = $WriteMask) {
    Assert-NotLink $Path
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (-not (Test-AnyOf $owner $AdminSids)) { throw "Refusing ${Role}: $Path is owned by $owner." }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $sid = $rule.IdentityReference.Value
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or (Test-AnyOf $sid $AdminSids) -or (Test-Exact $sid $SidCreatorOwner)) { continue }
        if ($rule.PropagationFlags -band $InheritOnly) { continue }  # children are checked themselves
        $rights = [int]$rule.FileSystemRights -band $Mask
        if ($rights) { throw ("Refusing ${Role}: {0} has write-type access 0x{1:X8} to {2}." -f $sid, $rights, $Path) }
    }
}
function Assert-TreeAdminOnly([string]$Root, [string]$Role) {
    Assert-AdminOnlyWrite $Root $Role
    foreach ($entry in (Get-TreeEntries $Root)) { Assert-AdminOnlyWrite $entry.FullName $Role }
}
# Every parent up to the drive root: not a link, trusted owner, and no one else may delete, rename or re-permission
# entries in it (the same rule as Manage-WardbookService.ps1 Assert-Ancestors).
function Assert-Ancestors([string]$Path, [string]$Role) {
    $parent = [IO.Path]::GetDirectoryName($Path)
    while ($parent) {
        Assert-AdminOnlyWrite $parent "$Role (parent folder)" $ReplaceMask
        $parent = [IO.Path]::GetDirectoryName($parent)
    }
}
# An existing folder is used only after the full check: a plain folder, owner Administrators or SYSTEM, exactly the
# entries this script sets, and ancestors that a non-administrator cannot modify.
function Assert-ExistingDirectory([string]$Path, [object[]]$Aces, [string]$Role) {
    if (-not [IO.Directory]::Exists($Path)) { throw "Refusing ${Role}: $Path exists but is not a folder." }
    Assert-ExactAcl $Path $Aces $Role -Existing
    Assert-Ancestors $Path $Role
    $script:Verified.Add($Path)
}
# The entries of an access list that are the one earlier versions wrote on the data folder ($EarlierRootAce): an allow
# entry of the service itself, not inherited, with exactly those rights (SYNCHRONIZE included, as .NET writes an
# allow entry) and no inheritance or propagation flag. Compared as Assert-ExactAcl compares: SID, type, rights, flags.
function Get-EarlierRootEntries([object]$Acl) {
    $want = Format-Ace $EarlierRootAce.Sid ([int]$EarlierRootAce.Rights -bor 0x100000) ([int]$EarlierRootAce.Inherit) ([int]$EarlierRootAce.Propagate)
    foreach ($rule in $Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.IsInherited -or $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        if (Test-Exact (Format-Ace $rule.IdentityReference.Value ([int]$rule.FileSystemRights) ([int]$rule.InheritanceFlags) ([int]$rule.PropagationFlags)) $want) { $rule }
    }
}
# The full check of an existing data folder, and what is said of it. Gives $true when the folder carries that earlier
# entry besides the entries of the rule: the changes phase then removes it. The check itself is Assert-ExactAcl's, so
# every other entry of the service on the folder (other rights, an inheritance flag, inherited, the same entry twice)
# is refused by name like any entry outside the rule, before anything is changed, and it stays where it is.
function Assert-ExistingDataRoot {
    Assert-NotLink $DataRoot
    $earlier = @(Get-EarlierRootEntries (Get-Acl -LiteralPath $DataRoot)).Count -gt 0
    Assert-ExistingDirectory $DataRoot $(if ($earlier) { @($Rules.DataRoot) + $EarlierRootAce } else { $Rules.DataRoot }) 'the data folder'
    if (-not $earlier) { Write-Step "Existing the data folder passed the full check and is KEPT as it is: $DataRoot"; return $false }
    Write-Step "Existing the data folder passed the full check and is KEPT: $DataRoot  It carries $EarlierRootEntry; $(if ($Preview) { 'a run without -WhatIf removes' } else { 'this run removes' }) that one entry and nothing else of the folder's permissions."
    $true
}
# The one write of an access list to a folder that exists. Only the access rules are written, not the owner, the
# group or the audit rules: .NET Framework persists the sections of a security object that were modified, and of
# the object Get-Acl gave, the caller modified the access rules alone.
# A write of an access list by path makes Windows pass the folder's inheritable entries down again to what is in it.
# Here that stops at once: config and journal are protected and take nothing from their parent, and the two
# inheritable entries (SYSTEM, Administrators) are not changed by the caller. No access changes below the folder.
function Set-FolderAccess([string]$Path, [object]$Security) { [IO.Directory]::SetAccessControl($Path, $Security) }
# Removes from the data folder the one entry earlier versions wrote for the service, and nothing else: the list is
# read again, exactly that entry is taken out of it (RemoveAccessRuleSpecific: the same SID, type, rights and flags),
# the list is written, and the folder is read back against the rule (owner, protection, exactly the two entries).
# This is the script's only write to a folder that existed before the run, and it comes minutes after the checks:
# the folder is looked at again first, and a link or junction in its place is refused before anything is read.
# The service is not stopped for it: it does not use the entry (see DataRoot in $Rules).
# A run that stops between the write and the read-back leaves the folder without the entry; the next run finds the
# folder as the rule wants it and has nothing to remove.
# Seen on the test machine (row 11.26): the entry is gone after an upgrade, and owner, protection and the other
# entries are as they were. The read-back refuses if they are not.
function Remove-EarlierRootEntry {
    if (-not $PSCmdlet.ShouldProcess($DataRoot, "Remove $EarlierRootEntry")) {
        if (-not $Preview) { Write-Step "The data folder $DataRoot keeps $EarlierRootEntry (declined). The service does not use it. The next run of this installer removes it, asking first only under -Confirm." }
        return
    }
    Write-Step "Remove from the data folder $DataRoot $EarlierRootEntry"
    Assert-NotLink $DataRoot
    $acl = Get-Acl -LiteralPath $DataRoot
    $found = @(Get-EarlierRootEntries $acl)
    if ($found.Count -ne 1) { throw "Refusing: the permissions of $DataRoot changed after the checks of this run (that entry is there $($found.Count) times now). Nothing was changed on the folder; inspect it, then run again." }
    $null = $acl.RemoveAccessRuleSpecific($found[0])
    Set-FolderAccess $DataRoot $acl
    try { Assert-ExactAcl $DataRoot $Rules.DataRoot 'the data folder' -Existing }
    catch { throw "The permissions of $DataRoot were written without that entry, but the folder does not read back as the rule requires ($($_.Exception.Message)). Inspect it." }
    Write-Step "  Read back: SYSTEM and Administrators, full control, and no other entry; not inherited; owner Administrators or SYSTEM. The service opens $ConfigDir and $JournalDir by full path, under those folders' own entries."
}

function New-Security([object[]]$Aces, [switch]$File) {
    $security = if ($File) { New-Object Security.AccessControl.FileSecurity } else { New-Object Security.AccessControl.DirectorySecurity }
    $security.SetOwner((New-Object Security.Principal.SecurityIdentifier -ArgumentList $SidAdmins))
    $security.SetAccessRuleProtection($true, $false)
    foreach ($ace in $Aces) {
        $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule -ArgumentList @(
            (New-Object Security.Principal.SecurityIdentifier -ArgumentList $ace.Sid), $ace.Rights, $ace.Inherit,
            $ace.Propagate, [Security.AccessControl.AccessControlType]::Allow)))
    }
    $security
}

# Writes a new file (never overwrites). With Aces, its DACL is set at creation; without, it inherits the folder's.
function New-FileFromBytes([string]$Destination, [byte[]]$Bytes, [object[]]$Aces = @()) {
    if ($Aces.Count -gt 0) {
        $stream = [IO.FileStream]::new($Destination, [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::Write,
                                       [IO.FileShare]::None, 4096, [IO.FileOptions]::None, (New-Security $Aces -File))
    } else {
        $stream = [IO.FileStream]::new($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    }
    try { $stream.Write($Bytes, 0, $Bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    $copied = Get-Sha256 ([IO.File]::ReadAllBytes($Destination))
    if (-not (Test-Exact $copied (Get-Sha256 $Bytes))) { throw "The copy at $Destination does not match its source." }
    $copied
}

# Deletes a tree this script created, deepest entries first, after refusing any link inside it.
function Remove-OwnTree([string]$Root) {
    $entries = Get-TreeEntries $Root
    foreach ($entry in ($entries | Sort-Object -Property { $_.FullName.Length } -Descending)) {
        if ($entry -is [IO.DirectoryInfo]) { [IO.Directory]::Delete($entry.FullName, $false) }
        else { [IO.File]::SetAttributes($entry.FullName, [IO.FileAttributes]::Normal); [IO.File]::Delete($entry.FullName) }
    }
    [IO.Directory]::Delete($Root, $false)
}

# pyvenv.cfg as Python's site module reads it: lines with '=', key stripped and lower-cased, value stripped. Keys must
# be plain ASCII, so lower-casing them here gives exactly what Python compares.
function Read-PyvenvConfig([string]$Path) {
    $values = New-Object 'System.Collections.Generic.Dictionary[string,string]' -ArgumentList ([StringComparer]::Ordinal)
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        $at = $line.IndexOf([char]'=')
        if ($at -lt 0) { continue }
        $key = $line.Substring(0, $at).Trim()
        if (-not (Test-Pattern $key '^[A-Za-z0-9_.-]+$')) { throw "Refusing: $Path has a key that is not plain ASCII ('$key')." }
        $key = $key.ToLowerInvariant()
        if ($values.ContainsKey($key)) { throw "Refusing: $Path names $key more than once." }
        $values[$key] = $line.Substring($at + 1).Trim()
    }
    , $values
}

# ---------------------------------------------------------------------------------------------------------------
# Install record: written after every change, so a failed run can still be undone exactly.
# ---------------------------------------------------------------------------------------------------------------
$Now = { [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
$Created = New-Object 'System.Collections.Generic.List[string]'
$Verified = New-Object 'System.Collections.Generic.List[string]'   # existing folders that passed the full check
$Record = $null
function Add-RecordItem([string]$Kind, [string]$Path, [string]$Sha256 = '') {
    $existing = @($script:Record.items | Where-Object { Test-Same $_.path $Path })
    if ($existing.Count -gt 0) {
        $item = $existing[0]
        $item.kind = $Kind; $item.sha256 = $Sha256
        if ($item.PSObject.Properties['planned'] -and $item.planned) { $item.planned = ''; $item.created = (& $Now) }  # planned, now made
        else { $item.replaced = (& $Now) }
    } else {
        $script:Record.items += [pscustomobject]@{ kind = $Kind; path = $Path; created = (& $Now); replaced = ''; sha256 = $Sha256 }
    }
    $script:Created.Add("$Kind $Path")
    Save-Record
}
# A path this run intends to create, recorded before any of the later changes (state in-progress), so that a failure
# at any later step, including a failed record write right after a move, leaves a record naming it. The uninstaller
# treats a planned item that exists as this installer's only after checking its owner.
function Add-PlannedRecordItem([string]$Kind, [string]$Path) {
    if (@($script:Record.items | Where-Object { Test-Same $_.path $Path }).Count -gt 0) { return }
    $script:Record.items += [pscustomobject]@{ kind = $Kind; path = $Path; created = ''; planned = (& $Now); replaced = ''; sha256 = '' }
}
# A data folder left by an earlier install and kept: recorded (so -RemoveData can still remove it) but not as created.
function Add-KeptRecordItem([string]$Kind, [string]$Path) {
    if (@($script:Record.items | Where-Object { Test-Same $_.path $Path }).Count -gt 0) { return }
    $script:Record.items += [pscustomobject]@{ kind = $Kind; path = $Path; created = ''; kept = (& $Now); replaced = ''; sha256 = '' }
    Save-Record
}
function Set-RecordHash([string]$Path, [string]$Sha256) {
    foreach ($item in @($script:Record.items | Where-Object { Test-Same $_.path $Path })) { $item.sha256 = $Sha256 }
    Save-Record
}
function Remove-RecordItem([string]$Path) {
    $script:Record.items = @($script:Record.items | Where-Object { -not (Test-Same $_.path $Path) })
    Save-Record
}
function Save-Record {
    if ($Preview -or -not [IO.Directory]::Exists($CodeRoot)) { return }
    $json = $script:Record | ConvertTo-Json -Depth 6
    $temp = $RecordPath + '.tmp'
    if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }  # our own leftover; the folder is administrator-only
    [IO.File]::WriteAllText($temp, $json, (New-Object Text.UTF8Encoding -ArgumentList $false))
    # [NullString]::Value, not $null: PowerShell passes $null to a string parameter as '', which File.Replace rejects.
    if ([IO.File]::Exists($RecordPath)) { [IO.File]::Replace($temp, $RecordPath, [NullString]::Value) } else { [IO.File]::Move($temp, $RecordPath) }
}
function Test-Recorded([string]$Path) {
    $null -ne $script:Record -and @($script:Record.items | Where-Object { Test-Same $_.path $Path }).Count -gt 0
}

# ---------------------------------------------------------------------------------------------------------------
# The desktop notifier's sign-in task. From here to the end marker the text is the same in Install-Wardbook.ps1 and
# Uninstall-Wardbook.ps1 (each script stands alone; tests/test_notifier_task.py compares the two).
# One task in the root folder of Task Scheduler, for one account, with that account's own limited token in its own
# session: no stored password, no elevation. Restart: RestartOnFailure is documented only as "if the task fails for
# any reason", without a word on exit codes, so it is not relied on. Instead each trigger repeats every minute without
# an end and IgnoreNew drops a start while the notifier runs: a notifier that ended, with exit code 1 or any other way,
# is started again within a minute. The registration trigger does the same from the moment of registration, so that an
# upgrade brings the notifier back in a session that is already open; the sign-in trigger does it from then on.
#   https://learn.microsoft.com/windows/win32/taskschd/taskschedulerschema-restartonfailure-settingstype-element
#   https://learn.microsoft.com/windows/win32/taskschd/taskschedulerschema-repetitiontype-complextype
#   https://learn.microsoft.com/windows/win32/taskschd/taskschedulerschema-multipleinstancespolicy-settingstype-element
#   https://learn.microsoft.com/windows/win32/taskschd/taskschedulerschema-registrationtrigger-triggergroup-element
#   https://learn.microsoft.com/windows/win32/taskschd/logontrigger-userid                      (user name or SID)
#   https://learn.microsoft.com/windows/win32/taskschd/taskschedulerschema-logontype-simpletype (InteractiveToken)
#   https://learn.microsoft.com/windows/win32/taskschd/taskschedulerschema-runlevel-principaltype-element
#   https://learn.microsoft.com/windows/win32/taskschd/taskschedulerschema-executiontimelimit-settingstype-element
#   https://learn.microsoft.com/powershell/module/scheduledtasks/register-scheduledtask?view=windowsserver2022-ps
# ---------------------------------------------------------------------------------------------------------------
$TaskName = 'Wardbook Notifier'
$TaskItem = 'scheduled-task:\Wardbook Notifier'   # its name in the install record
$TaskArgumentsStart = '-I -B -m wardbook notifier --feed '
# What the schema says an absent element means, so that an export which leaves a default out, or spells one out, reads
# the same. https://learn.microsoft.com/windows/win32/taskschd/taskschedulerschema-settingstype-complextype
# https://learn.microsoft.com/windows/win32/taskschd/taskschedulerschema-idlesettingstype-complextype
$TaskDefaults = @{
    '/Principals/Principal/RunLevel' = 'LeastPrivilege'
    '/Triggers/LogonTrigger/Enabled' = 'true'; '/Triggers/LogonTrigger/Repetition/StopAtDurationEnd' = 'false'
    '/Triggers/RegistrationTrigger/Enabled' = 'true'; '/Triggers/RegistrationTrigger/Repetition/StopAtDurationEnd' = 'false'
    '/Settings/AllowStartOnDemand' = 'true'; '/Settings/MultipleInstancesPolicy' = 'IgnoreNew'
    '/Settings/DisallowStartIfOnBatteries' = 'true'; '/Settings/StopIfGoingOnBatteries' = 'true'
    '/Settings/AllowHardTerminate' = 'true'; '/Settings/StartWhenAvailable' = 'false'
    '/Settings/RunOnlyIfNetworkAvailable' = 'false'; '/Settings/WakeToRun' = 'false'; '/Settings/Enabled' = 'true'
    '/Settings/Hidden' = 'false'; '/Settings/Priority' = '7'; '/Settings/RunOnlyIfIdle' = 'false'
    '/Settings/UseUnifiedSchedulingEngine' = 'false'; '/Settings/DisallowStartOnRemoteAppSession' = 'false'
    '/Settings/IdleSettings/Duration' = 'PT10M'; '/Settings/IdleSettings/WaitTimeout' = 'PT1H'
    '/Settings/IdleSettings/StopOnIdleEnd' = 'true'; '/Settings/IdleSettings/RestartOnIdle' = 'false'
}
function New-NotifierTaskXml([string]$Sid, [bool]$Enabled) {
    $repeat = '<Enabled>true</Enabled><Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>'
    @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Starts the wardbook desktop notifier when its user signs in. Made by Install-Wardbook.ps1; Uninstall-Wardbook.ps1 removes it.</Description></RegistrationInfo>
  <Triggers>
    <RegistrationTrigger>$repeat</RegistrationTrigger>
    <LogonTrigger>$repeat<UserId>$Sid</UserId></LogonTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>$Sid</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <Enabled>$(if ($Enabled) { 'true' } else { 'false' })</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author"><Exec><Command>$([Security.SecurityElement]::Escape($NotifierExe))</Command><Arguments>$([Security.SecurityElement]::Escape($TaskArgumentsStart + '"' + $PanelDirectory + '"'))</Arguments></Exec></Actions>
</Task>
"@
}
# A definition as {element path: text}. A second element of one name becomes name[2]. Left out: RegistrationInfo (who
# registered it, when and the description; nothing that runs) and attributes (schema version and ids).
function Add-TaskFacts([Xml.XmlNode]$Node, [string]$Path, [hashtable]$Facts) {
    $children = @($Node.ChildNodes | Where-Object { $_.NodeType -eq [Xml.XmlNodeType]::Element })
    if ($children.Count -eq 0) { $Facts[$Path] = $Node.InnerText; return }
    $seen = New-Object Collections.Hashtable -ArgumentList ([StringComparer]::Ordinal)
    foreach ($child in $children) {
        $name = $child.LocalName
        if (-not $Path -and (Test-Exact $name 'RegistrationInfo')) { continue }
        $seen[$name] = 1 + [int]$seen[$name]
        Add-TaskFacts $child ($Path + '/' + $name + $(if ($seen[$name] -gt 1) { "[$($seen[$name])]" })) $Facts
    }
}
function ConvertTo-TaskFacts([string]$Xml) {
    $document = New-Object Xml.XmlDocument
    $document.XmlResolver = $null
    $document.LoadXml($Xml)
    $facts = New-Object Collections.Hashtable -ArgumentList ([StringComparer]::Ordinal)
    Add-TaskFacts $document.DocumentElement '' $facts
    $facts
}
function Get-TaskFact([hashtable]$Facts, [string]$Key) {
    if ($Facts.ContainsKey($Key)) { $Facts[$Key] } elseif ($TaskDefaults.ContainsKey($Key)) { $TaskDefaults[$Key] } else { '(absent)' }
}
# Windows may give an account back by name where a SID was written. A name Windows does not know stays as it is.
function Resolve-AccountSid([string]$Account) {
    if (Test-Pattern $Account '^S-1-[0-9-]+$') { return $Account }
    try { (New-Object Security.Principal.NTAccount -ArgumentList $Account).Translate([Security.Principal.SecurityIdentifier]).Value }
    catch [Security.Principal.IdentityNotMappedException] { $Account }
}
# Every element in which a definition is not the one this version writes for that account. Any user can make a task
# under a free name, so a value found in one is shown as plain ASCII and cut.
function Get-TaskDifferences([hashtable]$Have, [string]$Sid, [bool]$Enabled) {
    $want = ConvertTo-TaskFacts (New-NotifierTaskXml $Sid $Enabled)
    foreach ($key in @($want.Keys) + @($Have.Keys | Where-Object { -not $want.ContainsKey($_) })) {
        $expected = Get-TaskFact $want $key
        $found = Get-TaskFact $Have $key
        if ($key.EndsWith('/UserId', [StringComparison]::Ordinal)) { $same = Test-Same (Resolve-AccountSid $found) $expected }
        elseif (Test-Exact $key '/Actions/Exec/Command') { $same = Test-Same $found $expected }
        elseif (Test-Exact $key '/Actions/Exec/Arguments') { $same = (Test-Same $found $expected) -and $found.StartsWith($TaskArgumentsStart, [StringComparison]::Ordinal) }
        else { $same = Test-Exact $found $expected }
        if ($same) { continue }
        $shown = [regex]::Replace($found, '[^\x20-\x7E]', '?')
        "$key is '$($shown.Substring(0, [Math]::Min(120, $shown.Length)))', not '$expected'"
    }
}
# The task of that name, or nothing. Only "not found" means nothing; every other failure is thrown.
function Find-NotifierTask {
    try { $found = @(Get-ScheduledTask -TaskPath '\' -TaskName $TaskName -ErrorAction Stop) }
    catch { if (Test-Exact ([string]$_.CategoryInfo.Category) 'ObjectNotFound') { return }; throw }
    if ($found.Count -ne 1) { throw "Task Scheduler gave $($found.Count) answers for the task \$TaskName." }
    $found[0]
}
# What is registered, or nothing: its account, whether it is enabled, and where it is not wardbook's own definition.
# Which account, and a task its owner disabled, are not differences: both are read, and the caller decides.
function Read-NotifierTask {
    if (-not (Find-NotifierTask)) { return }
    $facts = ConvertTo-TaskFacts ([string](Export-ScheduledTask -TaskPath '\' -TaskName $TaskName -ErrorAction Stop))
    $sid = Resolve-AccountSid (Get-TaskFact $facts '/Principals/Principal/UserId')
    $enabled = -not (Test-Exact (Get-TaskFact $facts '/Settings/Enabled') 'false')
    $differences = if (Test-Pattern $sid '^S-1-5-21(-[0-9]+){4}$') { @(Get-TaskDifferences $facts $sid $enabled) } else { @('/Principals/Principal/UserId is not a local user account') }
    [pscustomobject]@{ Sid = $sid; Enabled = $enabled; Differences = @($differences) }
}
function Assert-OwnNotifierTask([object]$Task) {
    if ($Task.Differences.Count -eq 0) { return }
    throw "Refusing: the scheduled task \$TaskName is not as wardbook made it: $(@($Task.Differences | Select-Object -First 10) -join '; '). The task was not changed. Look at it in Task Scheduler; delete it there if it is not needed, then run again."
}
# Disables, stops and removes the task, reads back that it is gone, and waits until no notifier runs from the
# installed environment (Windows refuses to move or delete a program that is running).
function Unregister-NotifierTask {
    $task = Find-NotifierTask
    if ($task) {
        # Disabled first and stopped whatever its state: its triggers repeat every minute, so an instance may start
        # between a read of the state and the removal, and a removed task leaves its running instance running.
        $wasEnabled = -not (Test-Exact ([string]$task.State) 'Disabled')
        $null = Disable-ScheduledTask -TaskPath '\' -TaskName $TaskName -ErrorAction Stop
        try {
            $null = Stop-ScheduledTask -TaskPath '\' -TaskName $TaskName -ErrorAction Stop
            $null = Unregister-ScheduledTask -TaskPath '\' -TaskName $TaskName -Confirm:$false -ErrorAction Stop
            if (Find-NotifierTask) { throw "The scheduled task \$TaskName is still there after its removal." }
        } catch {
            # A task that stays is left as enabled as it was: an -Upgrade run again keeps the state it reads.
            $failure = $_.Exception.Message
            if ($wasEnabled) {
                try { $null = Enable-ScheduledTask -TaskPath '\' -TaskName $TaskName -ErrorAction Stop }
                catch { throw "$failure Enabling the task again failed too: $($_.Exception.Message) It stays disabled; enable it in Task Scheduler." }
            }
            throw
        }
        Write-Step "Read back: the scheduled task \$TaskName is gone."
    }
    $until = [DateTime]::UtcNow.AddSeconds(30)
    while ($true) {
        $running = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='pythonw.exe'" | Where-Object { Test-Same ([string]$_.ExecutablePath) $NotifierExe } | ForEach-Object { $_.ProcessId })
        if ($running.Count -eq 0) { return }
        if ([DateTime]::UtcNow -ge $until) { throw "The notifier still runs from $NotifierExe (process $($running -join ', ')). End it, then run again." }
        Start-Sleep -Milliseconds 500
    }
}
# $true when the task is gone (or, under -WhatIf, would be); $false when the question was declined under -Confirm.
function Remove-NotifierTask {
    if (-not $PSCmdlet.ShouldProcess("\$TaskName", 'Stop the desktop notifier and remove its sign-in task')) { return [bool]$Preview }
    $task = Read-NotifierTask   # read again: it may have changed since the checks
    if ($task) { Assert-OwnNotifierTask $task }
    Write-Step "Stop the notifier and remove its sign-in task: \$TaskName"
    Unregister-NotifierTask
    $true
}
# End of the part that is the same in both scripts.

# ---------------------------------------------------------------------------------------------------------------
# 1. Checks. All of these run for real, also under -WhatIf, and every refusal of this script is decided here.
# ---------------------------------------------------------------------------------------------------------------
if (-not (Test-Exact ([string]$PSVersionTable.PSEdition) 'Desktop')) { throw 'Run this script in Windows PowerShell 5.1 (powershell.exe), not PowerShell 7.' }
if (-not [Environment]::Is64BitProcess) { throw 'Run this script in 64-bit Windows PowerShell.' }
if (-not $Source) { $Source = [IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($PSScriptRoot)) }
$Source = Resolve-LocalPath $Source 'Source'
$Python = Resolve-LocalPath $Python 'Python'
$CodeRoot = Resolve-LocalPath $CodeRoot 'CodeRoot'
$DataRoot = Resolve-LocalPath $DataRoot 'DataRoot'
$PanelDirectory = Resolve-LocalPath $PanelDirectory 'PanelDirectory'
$ConfigDir = [IO.Path]::Combine($DataRoot, 'config')
$JournalDir = [IO.Path]::Combine($DataRoot, 'journal')
$ConfigFile = [IO.Path]::Combine($ConfigDir, 'wardbook.toml')
$SignersFile = [IO.Path]::Combine($ConfigDir, 'allowed_signers')
$VenvDir = [IO.Path]::Combine($CodeRoot, 'venv')
$StagingDir = [IO.Path]::Combine($CodeRoot, 'venv.staging')
$PreviousDir = [IO.Path]::Combine($CodeRoot, 'venv.previous')
$VenvPython = [IO.Path]::Combine($VenvDir, 'Scripts\python.exe')
$NotifierExe = [IO.Path]::Combine($VenvDir, 'Scripts\pythonw.exe')
$ScriptsDir = [IO.Path]::Combine($CodeRoot, 'scripts')
$RecordPath = [IO.Path]::Combine($CodeRoot, 'install-record.json')
$Shortcut = [IO.Path]::Combine([Environment]::GetFolderPath('CommonPrograms'), 'Wardbook Panel.lnk')
# The launcher is installed in the protected scripts folder, not in the panel folder: the service may create files of
# any name in the panel folder (it must, for snapshot.js), so the owner must not be sent there to pick a file to run.
# The installed copy is generated from panel\app\Open-WardbookPanel.cmd with panel.html's absolute path fixed in it.
$Launcher = [IO.Path]::Combine($ScriptsDir, 'Open-WardbookPanel.cmd')
$PanelPage = [IO.Path]::Combine($PanelDirectory, 'panel.html')
# Source files from panel\app (the page goes to the panel folder, the launcher to the scripts folder).
$PanelFiles = @('panel.html', 'Open-WardbookPanel.cmd')
$ScriptFiles = @('Install-Wardbook.ps1', 'Uninstall-Wardbook.ps1', 'Manage-WardbookService.ps1')
# The recovery card, copied beside the scripts for the owner to print: the plan's notices name it by this place
# (wardbook\windows_controls.py CARD_WHERE). Handled as the scripts are: checked, hashed, recorded, replaced by an upgrade.
$DocFiles = @('RECOVERY-CARD.txt')
$CodeFiles = @($ScriptFiles + $DocFiles)
$RecoveryCard = [IO.Path]::Combine($ScriptsDir, 'RECOVERY-CARD.txt')
$UninstallCommand = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$([IO.Path]::Combine($PSScriptRoot, 'Uninstall-Wardbook.ps1'))`" -CodeRoot `"$CodeRoot`" -RestorePointSequence <n>   (try -WhatIf first)"
# A later run of this installer over this install: it registers the service when the signed configuration is there,
# and adds and records the group membership when a service is registered.
$UpgradeCommand = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Source `"$Source`" -Python `"$Python`" -CodeRoot `"$CodeRoot`" -DataRoot `"$DataRoot`" -PanelDirectory `"$PanelDirectory`" -Upgrade -RestorePointSequence <n>   (try -WhatIf first; add -Start to start the service)"

foreach ($pair in @(@($CodeRoot, $DataRoot), @($CodeRoot, $PanelDirectory), @($DataRoot, $PanelDirectory), @($Source, $CodeRoot))) {
    if ((Test-Inside $pair[0] $pair[1]) -or (Test-Inside $pair[1] $pair[0])) { throw "Refusing: $($pair[0]) and $($pair[1]) must be separate, not nested." }
}
foreach ($root in @($CodeRoot, $DataRoot, $PanelDirectory)) {
    # CreateDirectory would also create missing parents, with the same permissions; only one level is ever created.
    if (-not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($root))) { throw "Refusing: the parent of $root does not exist." }
    foreach ($system in @([Environment]::GetFolderPath('ProgramFiles'), [Environment]::GetFolderPath('CommonApplicationData'), $WindowsDir)) {
        if (Test-Same $root $system.TrimEnd('\')) { throw "Refusing: $root is a system folder; name a folder below it." }
    }
}
# Every configurable location: its parents must not let a non-administrator rename, delete or re-permission entries.
Assert-Ancestors $CodeRoot 'the code folder'
Assert-Ancestors $DataRoot 'the data folder'
Assert-Ancestors $PanelDirectory 'the panel folder'

# The release folder. Checked before anything is read from it: whatever a normal user could write there would be run
# elevated by this script and then as the service.
Write-Step "Source: $Source"
$SourceAdvice = @"
Copy the release into an administrator-only folder first, then run the installer from there. From an elevated
Windows PowerShell (a new folder under Program Files inherits administrator-only write access; COPY, do not move,
so the files take that folder's permissions):
    `$release = [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), 'WardbookRelease')
    New-Item -ItemType Directory -Path `$release
    Copy-Item -LiteralPath '$([IO.Path]::Combine($Source, 'wardbook'))', '$([IO.Path]::Combine($Source, 'panel'))', '$([IO.Path]::Combine($Source, 'deploy'))' -Destination `$release -Recurse
    & ([IO.Path]::Combine(`$release, 'deploy\windows\Install-Wardbook.ps1')) -Source `$release -Python '<base python.exe>' -WhatIf
"@
$PackageDir = [IO.Path]::Combine($Source, 'wardbook')
$SourceDirs = @($Source, $PackageDir, [IO.Path]::Combine($Source, 'panel'), [IO.Path]::Combine($Source, 'panel\app'),
                [IO.Path]::Combine($Source, 'deploy'), [IO.Path]::Combine($Source, 'deploy\windows'))
$SourceOthers = @(@($PanelFiles | ForEach-Object { "panel\app\$_" }) + @($CodeFiles | ForEach-Object { "deploy\windows\$_" }))
foreach ($dir in $SourceDirs) { if (-not [IO.Directory]::Exists($dir)) { throw "Refusing: $dir is missing; -Source must be a wardbook release folder." } }
foreach ($required in @('wardbook\__init__.py', 'wardbook\__main__.py') + $SourceOthers) {
    if (-not [IO.File]::Exists([IO.Path]::Combine($Source, $required))) { throw "Refusing: $required is missing from $Source." }
}
try {
    Assert-Ancestors $Source 'the release folder'
    foreach ($dir in $SourceDirs) { Assert-AdminOnlyWrite $dir 'the release folder' }
    Assert-TreeAdminOnly $PackageDir 'the release folder'
    foreach ($relative in $SourceOthers) { Assert-AdminOnlyWrite ([IO.Path]::Combine($Source, $relative)) 'the release folder' }
} catch {
    throw "Refusing the release folder $Source, because a non-administrator could change what this script installs and runs: $($_.Exception.Message)`n$SourceAdvice"
}
Write-Step "Release folder is administrator-only: $Source"
# The package is copied as its .py files only. __pycache__ is never copied; anything else is unexpected.
$PackageFiles = @()
foreach ($entry in (Get-TreeEntries $PackageDir)) {
    if ($entry -is [IO.DirectoryInfo] -and (Test-Exact $entry.Name '__pycache__')) { continue }
    if ($entry.FullName.StartsWith([IO.Path]::Combine($PackageDir, '__pycache__') + '\', [StringComparison]::OrdinalIgnoreCase)) { continue }
    if ($entry -is [IO.FileInfo] -and (Test-Exact $entry.Extension '.py') -and (Test-Same $entry.DirectoryName $PackageDir)) { $PackageFiles += $entry.Name; continue }
    throw "Refusing: $($entry.FullName) is not a top-level .py file of the package; this installer copies only those."
}
[string[]]$PackageFiles = $PackageFiles
[Array]::Sort($PackageFiles, [StringComparer]::Ordinal)
Write-Step "Package files to copy ($($PackageFiles.Count)): $($PackageFiles -join ', ')"
# Read once, hashed now; every copy is written from these bytes and compared with these hashes.
$SourceFiles = [ordered]@{}
function Read-SourceFile([string]$Relative, [string]$Installed) {
    $bytes = [IO.File]::ReadAllBytes([IO.Path]::Combine($Source, $Relative))
    $script:SourceFiles[$Relative] = [pscustomobject]@{ Bytes = $bytes; Sha256 = (Get-Sha256 $bytes); Installed = $Installed }
}
foreach ($name in $PackageFiles) { Read-SourceFile "wardbook\$name" ([IO.Path]::Combine($VenvDir, "Lib\site-packages\wardbook\$name")) }
Read-SourceFile 'panel\app\panel.html' $PanelPage
Read-SourceFile 'panel\app\Open-WardbookPanel.cmd' $Launcher
foreach ($name in $CodeFiles) { Read-SourceFile "deploy\windows\$name" ([IO.Path]::Combine($ScriptsDir, $name)) }
# The installed launcher: three exact lines of the release's launcher replaced, so it opens $PanelPage by absolute
# path instead of the page next to itself. The release copy stays as it is (in a development tree it opens its sibling).
# cmd expands % even inside quotes, and reads the file in the OEM code page: such a path is refused, not escaped.
if ((Test-Pattern $PanelPage '%') -or (Test-Pattern $PanelPage '[^\x20-\x7E]')) {
    throw "Refusing: the panel folder path $PanelDirectory contains % or a non-ASCII character, which the generated launcher cannot carry safely."
}
$launcherText = [Text.Encoding]::ASCII.GetString($SourceFiles['panel\app\Open-WardbookPanel.cmd'].Bytes)
if (Test-Pattern $launcherText '[^\x00-\x7F]') { throw 'Refusing: panel\app\Open-WardbookPanel.cmd is not plain ASCII.' }
foreach ($pair in @(
        @('rem Open the wardbook control panel (panel.html next to this script) in its own window.', "rem Open the wardbook control panel ($PanelPage) in its own window. Generated by Install-Wardbook.ps1."),
        @('set "PAGE=%~dp0panel.html"', "set `"PAGE=$PanelPage`""),
        @('echo wardbook: panel.html not found next to this script: "%PAGE%" 1>&2', 'echo wardbook: panel.html not found: "%PAGE%" 1>&2'))) {
    $at = $launcherText.IndexOf($pair[0], [StringComparison]::Ordinal)
    if ($at -lt 0 -or $launcherText.IndexOf($pair[0], $at + 1, [StringComparison]::Ordinal) -ge 0) {
        throw "Refusing: panel\app\Open-WardbookPanel.cmd does not hold exactly one line '$($pair[0])'; the installer generates its launcher from that line."
    }
    $launcherText = $launcherText.Substring(0, $at) + $pair[1] + $launcherText.Substring($at + $pair[0].Length)
}
$launcherSource = $SourceFiles['panel\app\Open-WardbookPanel.cmd']
$launcherSource | Add-Member -NotePropertyName SourceSha256 -NotePropertyValue $launcherSource.Sha256
$launcherSource.Bytes = [Text.Encoding]::ASCII.GetBytes($launcherText)
$launcherSource.Sha256 = Get-Sha256 $launcherSource.Bytes
$SourceHashes = @($SourceFiles.Keys | ForEach-Object {
    $file = $SourceFiles[$_]
    $original = if ($file.PSObject.Properties['SourceSha256']) { $file.SourceSha256 } else { $file.Sha256 }
    [pscustomobject]@{ source = $_; sha256 = $original; installed = $file.Installed; installed_sha256 = $file.Sha256 } })
Write-Step "SHA-256 taken of $($SourceHashes.Count) source files."

# The base interpreter: its whole tree and its parents are checked before it is run; then it is asked about itself.
Write-Step "Base interpreter: $Python"
if (-not (Test-Same ([IO.Path]::GetFileName($Python)) 'python.exe') -or -not [IO.File]::Exists($Python)) { throw "Refusing: $Python is not an existing python.exe." }
$BaseDir = [IO.Path]::GetDirectoryName($Python)
if ([IO.File]::Exists([IO.Path]::Combine($BaseDir, 'pyvenv.cfg')) -or [IO.File]::Exists([IO.Path]::Combine([IO.Path]::GetDirectoryName($BaseDir), 'pyvenv.cfg'))) {
    throw "Refusing: $Python belongs to a virtual environment. Give the base interpreter installed for all users."
}
Assert-Ancestors $BaseDir 'the base Python installation'
Write-Step "Checking the permissions of every file of the base Python installation (this can take a minute): $BaseDir"
Assert-TreeAdminOnly $BaseDir 'the base Python installation'
# Its .pth files, read as Python's site module reads them. The tree check above does not cover them: a .pth line in
# the administrator-only site-packages can name a folder anywhere, and site would then import sitecustomize.py (or
# usercustomize.py) from it. Both defences are needed: -S (below and at -m venv) keeps site out of this script's own
# elevated runs of the base interpreter, and this check refuses an installation whose normal start (any later
# elevated use of the base interpreter, which -S does not reach) would run code from outside the checked trees.
$BaseSite = [IO.Path]::Combine($BaseDir, 'Lib\site-packages')
if ([IO.Directory]::Exists($BaseSite)) {
    foreach ($pth in (New-Object IO.DirectoryInfo -ArgumentList $BaseSite).EnumerateFiles('*.pth')) {
        foreach ($line in [IO.File]::ReadAllLines($pth.FullName)) {
            if ($line.StartsWith('#', [StringComparison]::Ordinal) -or -not $line.Trim()) { continue }
            if ($line.StartsWith('import ', [StringComparison]::Ordinal) -or $line.StartsWith("import`t", [StringComparison]::Ordinal)) {
                throw "Refusing: $($pth.FullName) contains an import line, which runs code whenever the base interpreter starts."
            }
            $entry = $line.TrimEnd()
            if (Test-Pattern $entry '^[A-Za-z]:(?![\\/])') { throw "Refusing: $($pth.FullName) names a drive-relative path ($entry)." }
            if (Test-Pattern $entry '^[\\/](?![\\/])') { $entry = $BaseSite.Substring(0, 2) + $entry }  # rooted on the same drive
            $target = [IO.Path]::GetFullPath([IO.Path]::Combine($BaseSite, $entry)).TrimEnd('\')
            if (-not (Test-Pattern $target '^[A-Za-z]:\\.')) { throw "Refusing: $($pth.FullName) adds $target, which is not a local drive path." }
            if (Test-Inside $target $BaseDir) { continue }   # inside the tree checked above, which holds no links
            $role = "the import path $target added by $($pth.FullName)"
            if ([IO.Directory]::Exists($target)) { Assert-TreeAdminOnly $target $role; Assert-Ancestors $target $role }
            elseif ([IO.File]::Exists($target)) { Assert-AdminOnlyWrite $target $role; Assert-Ancestors $target $role }
            else { throw "Refusing: $($pth.FullName) adds $target, which does not exist; whoever can create it later would add code. Remove the stale entry." }
        }
    }
}
$probe = Invoke-Native $Python @('-I', '-S', '-B', '-c', "import sys,struct;print(sys.version_info[0],sys.version_info[1],struct.calcsize('P')*8,int(sys.prefix==sys.base_prefix),sep='|')")
$probeLines = @($probe.Output.Split([char[]]"`r`n", [StringSplitOptions]::RemoveEmptyEntries))
if ($probe.ExitCode -ne 0 -or $probeLines.Count -ne 1) { throw "Refusing: $Python did not answer the version probe (exit code $($probe.ExitCode)): $($probe.Errors)" }
$fields = $probeLines[0].Trim().Split([char]'|')
if ($fields.Count -ne 4 -or @($fields | Where-Object { -not (Test-Pattern $_ '^[0-9]+$') }).Count -ne 0) { throw "Refusing: unexpected version probe answer '$($probeLines[0])'." }
$major, $minor, $bits, $isBase = $fields
if ([int]$major -ne 3 -or [int]$minor -lt 11) { throw "Refusing: wardbook needs Python 3.11 or later; $Python is $major.$minor." }
if (-not (Test-Exact $bits '64')) { throw 'Refusing: wardbook needs 64-bit Python (its Windows helpers refuse 32-bit).' }
if (-not (Test-Exact $isBase '1')) { throw "Refusing: $Python runs inside a virtual environment." }
Write-Step "Base interpreter is Python $major.$minor, 64-bit; its installation is administrator-only."

# What already exists. Nothing is ever adopted: an existing folder is either refused or passes the full check.
$KeptData = @()
$SwapRecovery = @()
$PreviousRunUnfinished = $false
if (-not $Upgrade) {
    foreach ($pair in @(@($CodeRoot, 'code folder'), @($PanelDirectory, 'panel folder'), @($Shortcut, 'Start Menu shortcut'))) {
        if (Test-PathPresent $pair[0]) {
            throw "Refusing: the $($pair[1]) $($pair[0]) already exists, and a fresh install never uses what it did not create (a normal user can create folders in %ProgramData%). Nothing was changed. If it is from an earlier install, use -Upgrade; otherwise inspect it and remove it by hand."
        }
    }
    $Record = [pscustomobject]@{
        schema = 1; product = 'wardbook'; state = 'in-progress'; installed = (& $Now); upgrades = @(); source = $Source; base_python = $Python
        paths = [pscustomobject]@{ CodeRoot = $CodeRoot; DataRoot = $DataRoot; Config = $ConfigDir; Journal = $JournalDir
                                   PanelDirectory = $PanelDirectory; Shortcut = $Shortcut; Python = $VenvPython }
        source_files = $SourceHashes
        items = @()
    }
} else {
    if (-not [IO.File]::Exists($RecordPath)) {
        throw "Refusing -Upgrade: no install record at $RecordPath, so what was installed is unknown. After an uninstall that kept the data, run a fresh install (without -Upgrade): it checks and keeps the existing journal and configuration."
    }
    Assert-ExistingDirectory $CodeRoot $Rules.Code 'the code folder'
    Assert-AdminOnlyWrite $RecordPath 'the install record'
    $Record = [IO.File]::ReadAllText($RecordPath) | ConvertFrom-Json
    if ($Record.schema -ne 1 -or -not (Test-Exact ([string]$Record.product) 'wardbook')) { throw "Refusing -Upgrade: $RecordPath is not a wardbook install record (schema 1)." }
    foreach ($key in @('CodeRoot', 'DataRoot', 'PanelDirectory')) {
        if (-not (Test-Same ([string]$Record.paths.$key) (Get-Variable -Name $key -ValueOnly))) { throw "Refusing -Upgrade: the record names $key $($Record.paths.$key), not $(Get-Variable -Name $key -ValueOnly)." }
    }
    $Record.items = @($Record.items)
    # A run that stopped part-way leaves state 'in-progress' and the paths it meant to create (planned, maybe absent).
    # Those are this installer's own locations, so this upgrade checks what exists of them like any other and finishes.
    $PreviousRunUnfinished = $Record.PSObject.Properties['state'] -and (Test-Exact ([string]$Record.state) 'in-progress')
    if ($PreviousRunUnfinished) { Write-Step "The install record says the last run did not finish (state in-progress); this upgrade checks what it left and completes it." }
    if ($Record.PSObject.Properties['state']) { $Record.state = 'in-progress' } else { $Record | Add-Member -NotePropertyName state -NotePropertyValue 'in-progress' }
    if ($Record.PSObject.Properties['source_files']) { $Record.source_files = $SourceHashes }
    else { $Record | Add-Member -NotePropertyName source_files -NotePropertyValue $SourceHashes }
    if (Test-PathPresent $ScriptsDir) {
        if (-not (Test-Recorded $ScriptsDir)) { throw "Refusing: $ScriptsDir is not in the install record." }
        Assert-ExistingDirectory $ScriptsDir $Rules.Code 'the scripts folder'
    }
    foreach ($name in $CodeFiles) {
        $target = [IO.Path]::Combine($ScriptsDir, $name)
        if ((Test-PathPresent $target) -and -not (Test-Recorded $target)) { throw "Refusing: $target is not in the install record." }
    }
    if (Test-PathPresent $VenvDir) {
        if (-not (Test-Recorded $VenvDir)) { throw "Refusing: $VenvDir is not in the install record." }
        if (-not [IO.Directory]::Exists($VenvDir)) { throw "Refusing: $VenvDir is not a folder." }
        Assert-TreeAdminOnly $VenvDir 'the installed virtual environment'
    }
    # Leftovers of an interrupted swap: recognised, verified, and recovered in the changes phase.
    foreach ($leftover in @($StagingDir, $PreviousDir)) {
        if (-not (Test-PathPresent $leftover)) { continue }
        if (-not (Test-Recorded $leftover)) { throw "Refusing -Upgrade: $leftover is not in the install record. Inspect it and remove it by hand." }
        if (-not [IO.Directory]::Exists($leftover)) { throw "Refusing -Upgrade: $leftover is not a folder." }
        Assert-TreeAdminOnly $leftover 'an environment left by an interrupted upgrade'
    }
    if ([IO.Directory]::Exists($StagingDir)) { $SwapRecovery += "remove the unfinished new environment $StagingDir" }
    if ([IO.Directory]::Exists($PreviousDir)) {
        if ([IO.Directory]::Exists($VenvDir)) { $SwapRecovery += "remove the previous environment $PreviousDir (the new one is in place)" }
        else { $SwapRecovery += "move the previous environment $PreviousDir back to $VenvDir" }
    }
    foreach ($line in $SwapRecovery) { Write-Step "An interrupted upgrade left folders behind; verified; this run will $line." }
    if (Test-PathPresent $PanelDirectory) { Assert-ExistingDirectory $PanelDirectory $Rules.Panel 'the panel folder'; Write-Step "Permissions as required: $PanelDirectory" }
    Write-Step 'Upgrade replaces: the virtual environment and package, the copied scripts and recovery card, panel.html, the launcher and the shortcut.'
    Write-Step "Upgrade keeps, untouched: $JournalDir, $ConfigDir (configuration, signature, signers), the folders' permissions and snapshot.js. Of the permissions one entry is removed if it is there, said below: the one an earlier installer wrote on $DataRoot for the service."
    Write-Step "Upgrade keeps the service registration and never replaces or deletes it. Its start type is switched from Manual to Automatic only when the install record says this installer registered the service and has yet to make that switch$(if (Test-Recorded $StartTypeItem) { ' (it says so now)' } else { ' (it does not say so now)' })."
}
# Data folders, fresh install or upgrade: an existing one is kept, only after the full check, and never changed, but
# for the one entry of earlier versions on the data folder ($EarlierRootAce), which the changes phase removes.
$RootEntryEarlier = $false
if (Test-PathPresent $DataRoot) {
    $RootEntryEarlier = Assert-ExistingDataRoot
    if ($RootEntryEarlier -isnot [bool]) { throw 'Internal error: the check of the data folder gave no yes or no.' }
    if (-not $Upgrade) { $KeptData += , @('directory', $DataRoot) }
}
foreach ($entry in @(@($ConfigDir, $Rules.Config, 'the configuration folder', 'directory-tree'),
                     @($JournalDir, $Rules.Journal, 'the journal folder', 'directory-tree'))) {
    if (-not (Test-PathPresent $entry[0])) { continue }
    Assert-ExistingDirectory $entry[0] $entry[1] $entry[2]
    Write-Step "Existing $($entry[2]) passed the full check and is KEPT as it is: $($entry[0])"
    if (-not $Upgrade) { $KeptData += , @($entry[3], $entry[0]) }
}
foreach ($path in @($PanelPage, $Launcher)) {
    if ((Test-PathPresent $path) -and -not (Test-Recorded $path)) { throw "Refusing: $path exists but is not in the install record; it was not installed by this script." }
}
if ((Test-PathPresent $Shortcut) -and -not (Test-Recorded $Shortcut)) { throw "Refusing: $Shortcut exists but is not in the install record." }
$JournalInitialized = [IO.File]::Exists([IO.Path]::Combine($JournalDir, 'identity.json'))
$JournalNeedsInit = $false
if ([IO.Directory]::Exists($JournalDir) -and -not $JournalInitialized) {
    # Only an empty journal folder that this installer created in a run that did not finish is initialized now.
    $createdHere = $Upgrade -and $PreviousRunUnfinished -and @($Record.items | Where-Object { (Test-Same $_.path $JournalDir) -and -not [string]::IsNullOrEmpty([string]$_.created) }).Count -gt 0
    if (-not $createdHere -or @(Get-TreeEntries $JournalDir).Count -ne 0) {
        throw "Refusing: $JournalDir exists without identity.json. This script initializes only a journal folder it creates. Inspect the folder."
    }
    Write-Step "The journal folder $JournalDir was created by the unfinished run and is empty; it will be initialized."
    $JournalNeedsInit = $true
}

# The shortcut location: a normal user must not be able to modify the folder, what a new file in it inherits, or its
# parents. If it fails, the shortcut is skipped (not the install) and the launcher's path is printed instead.
function Get-ShortcutRefusal {
    $folder = [IO.Path]::GetDirectoryName($Shortcut)
    try {
        if (-not [IO.Directory]::Exists($folder)) { throw "the folder $folder does not exist." }
        Assert-AdminOnlyWrite $folder 'the Start Menu folder'
        foreach ($rule in (Get-Acl -LiteralPath $folder).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            $sid = $rule.IdentityReference.Value
            if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or (Test-AnyOf $sid $AdminSids) -or (Test-Exact $sid $SidCreatorOwner)) { continue }
            if (-not ($rule.InheritanceFlags -band $Files)) { continue }
            $rights = [int]$rule.FileSystemRights -band $WriteMask
            if ($rights) { throw ("{0} would get write-type access 0x{1:X8} to a shortcut created in {2}." -f $sid, $rights, $folder) }
        }
        Assert-Ancestors $folder 'the Start Menu folder'
        if (Test-PathPresent $Shortcut) { Assert-AdminOnlyWrite $Shortcut 'the existing Start Menu shortcut' }
        ''
    } catch { $_.Exception.Message }
}
$ShortcutRefusal = Get-ShortcutRefusal
if ($ShortcutRefusal) {
    Write-Step "Start Menu shortcut will be SKIPPED: a normal user could modify its location. $ShortcutRefusal"
    Write-Step "  The owner starts the panel by opening the launcher instead: $Launcher"
    if (Test-PathPresent $Shortcut) { Write-Step "  The recorded shortcut $Shortcut is left as it is; the uninstaller removes it." }
} else {
    Write-Step "Start Menu location is administrator-only: $([IO.Path]::GetDirectoryName($Shortcut))"
}

$service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
if ($service) {
    Write-Step "Service $ServiceName is registered; state $($service.State)."
    if (-not $Upgrade) { throw "Refusing: a service named $ServiceName already exists." }
    if (-not (Test-Exact ([string]$service.State) 'Stopped')) { throw "Refusing -Upgrade while $ServiceName is $($service.State). Stop it first: Stop-Service -Name $ServiceName" }
}
$ConfigPresent = [IO.File]::Exists($ConfigFile) -and [IO.File]::Exists($ConfigFile + '.sig') -and [IO.File]::Exists($SignersFile)
$panelSelected = $false
if ($ConfigPresent) {
    Write-Step "Signed configuration and signers found in $ConfigDir; the service will be registered."
    # TOML keys are case-sensitive: the table is [panel] exactly (Manage-WardbookService.ps1 uses the same pattern).
    $panelSelected = @([IO.File]::ReadAllLines($ConfigFile) | Where-Object { Test-Pattern $_ '^\s*(\[\s*panel\s*\]|panel\s*=)' }).Count -gt 0
} else {
    Write-Step "No complete signed configuration in $ConfigDir; the file layout will be made and the service NOT registered."
}
# The group Event Log Readers: its members are read here for real, also under -WhatIf, and what will happen is said;
# the change is made below, after the registration.
$LogReaderMember = Read-LogReaderMember
Write-LogReaderPlan $LogReaderMember (Test-Recorded $LogReaderItem) ([bool]$service -or $ConfigPresent)

# The notifier's sign-in task: whose it is (the signed configuration says, read and verified by this release's own code
# with the base interpreter checked above), and what is registered under its name now.
# -S as above; the release folder comes last on the import path, so nothing in it stands in for a standard module.
function Read-NotifierAccount {
    $code = "import sys,json;sys.path.append(sys.argv[1]);from wardbook import config;p=config.load(sys.argv[2],sys.argv[3]).panel;print(json.dumps({'owner':p.get('owner_account',''),'directory':p.get('directory','')}))"
    $read = Invoke-Native $Python @('-I', '-S', '-B', '-c', $code, $Source, $ConfigFile, $SignersFile)
    if ($read.ExitCode -ne 0) { throw "Refusing: the signed configuration $ConfigFile was not accepted (exit code $($read.ExitCode)), so the account of the notifier is unknown: $($read.Errors)" }
    $configured = $read.Output | ConvertFrom-Json
    if (-not $configured.owner) { return '' }
    if (-not (Test-Same ([string]$configured.directory).TrimEnd('\') $PanelDirectory)) { throw "Refusing: the signed configuration names the panel folder $($configured.directory), but this install uses $PanelDirectory; the notifier would read the wrong folder." }
    # Task Scheduler expands %variables% and $(variables) in an action.
    if ((Test-Pattern $NotifierExe '%|\$\(') -or (Test-Pattern $PanelDirectory '%|\$\(')) { throw "Refusing: $NotifierExe or $PanelDirectory contains % or `$(, which a scheduled task cannot carry safely." }
    # The name passed config.py's rule for a plain local account name, so it holds no quote or backslash.
    # https://learn.microsoft.com/windows/win32/cimwin32prov/win32-useraccount
    $accounts = @(Get-CimInstance -ClassName Win32_UserAccount -Filter "LocalAccount=TRUE AND Name='$($configured.owner)'")
    if ($accounts.Count -ne 1) { throw "Refusing: [panel] owner_account '$($configured.owner)' is not a local user account of this computer." }
    [string]$accounts[0].SID
}
$TaskNow = Read-NotifierTask
$TaskRemoved = $false
if ($TaskNow) {
    if (-not (Test-Recorded $TaskItem)) { throw "Refusing: a scheduled task \$TaskName already exists and is not in an install record of wardbook. Nothing was changed. Look at it in Task Scheduler; delete it there if it is not needed, then run again." }
    Assert-OwnNotifierTask $TaskNow
}
$TaskSid = if ($ConfigPresent) { Read-NotifierAccount } else { '' }
if (-not $TaskSid -and $TaskNow) {
    $TaskSid = $TaskNow.Sid
    Write-Step "No signed configuration names [panel] owner_account now; the notifier's sign-in task stays for its account $TaskSid."
}
$TaskEnabled = if ($TaskNow) { $TaskNow.Enabled } else { $true }
if ($TaskSid) { Write-Step "Notifier: the sign-in task \$TaskName will be $(if ($TaskNow) { 'removed before the environment is replaced and made again' } else { 'made' }) for the account $TaskSid$(if (-not $TaskEnabled) { ', disabled as it is now' })." }
else { Write-Step "Notifier: no sign-in task, because no signed configuration names [panel] owner_account." }

if ($RestorePointSequence -ge 0) {
    $point = @(Get-ComputerRestorePoint | Where-Object { $_.SequenceNumber -eq $RestorePointSequence })
    if ($point.Count -ne 1) { throw "Refusing: restore point $RestorePointSequence is not available." }
    Write-Step "Restore point $RestorePointSequence found: $($point[0].Description)"
} elseif (-not $Preview) {
    throw 'Refusing: make a restore point first (Checkpoint-Computer -Description "Before wardbook install") and pass its number as -RestorePointSequence. In a test VM, also take a VM snapshot.'
} else {
    Write-Step 'Preview: no -RestorePointSequence given; a real run requires one.'
}
Write-Step 'All checks passed.'

# ---------------------------------------------------------------------------------------------------------------
# 2. Changes. Each is printed, then made, then read back. What remains to refuse here is only what this run itself
# produced (the new environment, read-backs) or what changed after the checks above.
# ---------------------------------------------------------------------------------------------------------------
function New-ProtectedDirectory([string]$Path, [object[]]$Aces, [string]$Kind, [string]$Role) {
    if (Test-PathPresent $Path) {
        if (Test-AnyOf $Path $script:Verified.ToArray()) { return }   # an existing folder that passed the full check above
        throw "Refusing: $Path appeared after the checks of this run. It is not used and not recorded; inspect it."
    }
    if ($PSCmdlet.ShouldProcess($Path, "Create $Role with its own permissions")) {
        Write-Step "Create ${Role}: $Path"
        $null = [IO.Directory]::CreateDirectory($Path, (New-Security $Aces))
        # Read back BEFORE recording: CreateDirectory also returns without error when someone else created the folder
        # (or a junction) in between, and such a folder must neither be used nor be removed later by the uninstaller.
        try {
            Assert-ExactAcl $Path $Aces $Role
            if (@(Get-TreeEntries $Path).Count -ne 0) { throw "$Path is not empty right after creation." }
        } catch {
            throw "Refusing ${Role}: the folder at $Path is not the one this run created ($($_.Exception.Message)). It was NOT recorded and is left as it is; inspect it."
        }
        Add-RecordItem $Kind $Path
    }
}
# Adds the service to the group Event Log Readers when the checks found it absent, by SID on both sides. It is called
# after the registration and before any start: Windows then has a name for the SID for as long as it is in the group
# (Get-LocalGroupMember is reported to fail, on some builds, on a group with a member it cannot name), and a service's
# groups are fixed when it starts. Verified on the test machine (build 26300.9457): with the service registered,
# Get-LocalGroupMember shows the member as NT SERVICE\WardbookAudit.
# The record item is written before the change, as for every other item, and only here: a membership that existed
# before this install never enters the record, so the uninstaller never removes it. Then the group is read again.
# A failed add: the group is read again and the item is withdrawn, because this run then made no membership. If the
# member is there all the same, someone else added it after this run's checks (Add-LocalGroupMember refuses a member
# that exists): it stays, unrecorded, as a membership made before the install does.
# Declined under -Confirm: nothing is recorded or added, and the owner is told what that leaves and how to finish.
function Add-LogReaderMembership {
    if ($script:LogReaderMember) { return }
    if (-not $PSCmdlet.ShouldProcess("NT SERVICE\$ServiceName ($SidService)", "Add to the group Event Log Readers ($SidLogReaders), after the registration and before any start: read access to the Security log, which no service has without it, and to any other event log whose access list names that group and not service logons")) {
        if (-not $Preview) {
            Write-Step "$ServiceName is registered and not started: the membership was declined; without it the service cannot read the Security log."
            $declined = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
            $mode = if ($declined) { [string]$declined.StartMode } else { '' }
            if ((Test-Exact $mode 'Manual') -and (Test-Recorded $StartTypeItem)) {
                Write-Step "  Its start type stays Manual: Windows does not start it at a restart, and this installer switches it to Automatic only after the membership."
            } elseif (Test-Exact $mode 'Manual') {
                Write-Step "  Its start type is Manual and is left as it is (the install record does not say that this installer registered the service): Windows does not start it at a restart."
            } elseif (Test-Exact $mode 'Auto') {
                Write-Step "  Its start type is Automatic, set before this run and left as it is: Windows starts it at the next restart all the same, and its Security log source then fails. To prevent that: Set-Service -Name $ServiceName -StartupType Manual"
            } else {
                Write-Step "  Its start type is '$mode', set before this run and left as it is."
            }
            Write-Step "  To finish later, run this installer again and accept the membership: $UpgradeCommand"
            Write-Step "  Or do it by hand, from an elevated Windows PowerShell: Add-LocalGroupMember -SID '$SidLogReaders' -Member '$SidService'; Set-Service -Name $ServiceName -StartupType Automatic; Start-Service -Name $ServiceName   (a membership added by hand is not in the install record, and the uninstaller leaves it)"
        }
        return
    }
    Write-Step "Add NT SERVICE\$ServiceName ($SidService) to the group Event Log Readers ($SidLogReaders)"
    Add-RecordItem 'group-member' $LogReaderItem
    try { Add-LocalGroupMember -SID $SidLogReaders -Member $SidService -Confirm:$false }
    catch {
        $why = $_.Exception.Message
        try { $there = Test-AnyOf $SidService @(Get-GroupMemberSids $SidLogReaders) }
        catch { throw "Add-LocalGroupMember failed ($why), and the group Event Log Readers ($SidLogReaders) could not be read afterwards ($($_.Exception.Message)). The install record names the membership; the uninstaller reads the group again." }
        Remove-RecordItem $LogReaderItem
        if (-not $there) { throw "NT SERVICE\$ServiceName ($SidService) was not added to the group Event Log Readers ($SidLogReaders): Add-LocalGroupMember failed ($why). It is not a member, and the install record does not name the membership." }
        $script:LogReaderMember = $true
        Write-Step "  Add-LocalGroupMember failed ($why), and NT SERVICE\$ServiceName is a member now: someone else added it after this run's checks. This installer did not add it, so the record item was withdrawn: the membership is NOT recorded, and the uninstaller will not remove it."
        return
    }
    if (-not (Test-AnyOf $SidService @(Get-GroupMemberSids $SidLogReaders))) {
        throw "NT SERVICE\$ServiceName ($SidService) is not a member of the group Event Log Readers ($SidLogReaders) after Add-LocalGroupMember. The install record names the membership; the uninstaller reads the group again."
    }
    $script:LogReaderMember = $true
    Write-Step '  Read back: it is a member. The install record names the membership, so the uninstaller removes it.'
    # The checks refuse an upgrade while the service runs and a registration does not start it, so this is only a
    # service started since then.
    $running = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
    if ($running -and -not (Test-Exact ([string]$running.State) 'Stopped')) {
        Write-Step "  $ServiceName is $($running.State): it has the membership only after a restart (a service's groups are fixed when it starts). Restart it: Restart-Service -Name $ServiceName"
    }
}
# The start type. Manage-WardbookService.ps1 registers the service as Manual, so that Windows does not start a service
# that is not a member yet at a restart (Microsoft: the service control manager starts auto-start services during
# system startup, and a manual one when a process calls StartService). When this installer's run made the
# registration, the install record gets a note ($StartTypeItem, written by Complete-ServiceSetup): the switch to
# Automatic is this installer's to make. Only a service with that note is switched, once the account is a member, with
# its own question under -Confirm and a read-back; the note is removed after the read-back.
#   The note and Manual: switched. A run that stopped between the membership and the switch left the note, so the
#     next run makes the switch; so does a switch whose read-back failed. A switch declined under -Confirm is the
#     owner's answer: the note is removed, and no later run switches or asks again.
#   The note and Automatic: a run that stopped between the switch and the removal of the note, or a switch by hand.
#     Nothing to switch; the note is removed.
#   The note and any other start type (Disabled): changed by someone since. Left, said, and the note is removed, so
#     that a start type the owner sets later is not switched either.
#   No note: the registration was made by hand through Manage-WardbookService.ps1, or by an install from before the
#     note, or the switch was made and the owner set Manual since. Left as it is, whatever it is; said, with the
#     command, unless it is Automatic.
# Not a member in a real run (the membership was declined): nothing is switched and the note stays;
# Add-LogReaderMembership said what that leaves. The uninstaller removes the note with the registration.
# Win32_Service gives the start type as Auto, Manual or Disabled (URL above); Set-Service takes Automatic.
# Seen on the test machine (rows 11.21, 11.22) and on a German Windows 11: a registration made with StartMode Manual reads
# back as Manual, and after Set-Service it reads back as Auto.
function Set-AutomaticStart {
    if (-not $Preview -and -not $script:LogReaderMember) { return }
    $ask = 'Set the start type from Manual to Automatic, after the membership in Event Log Readers and before any start: Windows then starts the service at every restart'
    $now = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
    if (-not $now) {
        if (-not $Preview) { throw "$ServiceName is not registered any more, so its start type cannot be set." }
        # Under -WhatIf with no service: this run would register it, note it and switch it. Said in words.
        $null = $PSCmdlet.ShouldProcess($ServiceName, $ask)
        return
    }
    $mode = [string]$now.StartMode
    $noted = Test-Recorded $StartTypeItem
    if (Test-Exact $mode 'Auto') {
        if ($noted -and -not $Preview) { Remove-RecordItem $StartTypeItem }
        return
    }
    if (-not $noted) {
        Write-Step "The start type of $ServiceName is '$mode', and the install record does not say that this installer registered the service and has yet to switch it (it was registered by hand, or its start type was set since): it is left as it is. To have Windows start the service at every restart: Set-Service -Name $ServiceName -StartupType Automatic"
        return
    }
    if (-not (Test-Exact $mode 'Manual')) {
        if (-not $Preview) { Remove-RecordItem $StartTypeItem }
        Write-Step "The start type of $ServiceName is '$mode', changed since this installer registered the service as Manual: it is left as it is, and this installer no longer switches it. To have Windows start the service at every restart: Set-Service -Name $ServiceName -StartupType Automatic"
        return
    }
    if (-not $PSCmdlet.ShouldProcess($ServiceName, $ask)) {
        if (-not $Preview) {
            Remove-RecordItem $StartTypeItem
            Write-Step "The start type of $ServiceName stays Manual (declined); this installer will not switch it again. To switch it: Set-Service -Name $ServiceName -StartupType Automatic"
        }
        return
    }
    Write-Step "Set the start type of $ServiceName to Automatic"
    Set-Service -Name $ServiceName -StartupType Automatic
    $after = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
    $mode = if ($after) { [string]$after.StartMode } else { 'not registered' }
    if (-not (Test-Exact $mode 'Auto')) { throw "The start type of $ServiceName reads '$mode' after Set-Service -StartupType Automatic; expected Auto. The install record still says that this installer has the switch to make." }
    Remove-RecordItem $StartTypeItem
    Write-Step '  Read back: Automatic. Windows starts the service at every restart.'
}
# -Start. Registered: a service is registered by now (under -WhatIf: or would be). A service that is not a member of
# Event Log Readers is not started by this script: in a real run that is only the declined membership, said above.
function Start-RegisteredService([bool]$Registered) {
    if (-not $Registered) { Write-Step "-Start ignored: $ServiceName is not registered."; return }
    if (-not $Preview -and -not $script:LogReaderMember) {
        Write-Step "-Start ignored: NT SERVICE\$ServiceName is not a member of the group Event Log Readers ($SidLogReaders), and this installer does not start a service that cannot read the Security log."
        return
    }
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Start service')) {
        Write-Step "Start service: $ServiceName"
        Start-Service -Name $ServiceName
        Write-Step "Service state: $((Get-Service -Name $ServiceName).Status)"
    }
}
# The registration, through the protected copy of the service script, which asks its own question under -Confirm.
# The answer: $true when a service is registered now (by this call, or before it and found matching), $false when none
# is and that is no failure: under -WhatIf, and when the question was declined.
# A declined question cannot be seen from here: the service script then returns without a word and without an error,
# and this script finds no service after a call that did not fail. Its other paths register the service, report a
# matching one, or throw. So when a question can have been asked ($ConfirmPreference is Low, as -Confirm sets it, or
# Medium: the service script's impact is the default, Medium; that a script called like this sees the caller's
# preference was verified with stand-in scripts on PowerShell 5.1, and the real-machine row stays: stage 11, row 11)
# a service that is not there is taken as declined: said, and the install goes on and is recorded as complete
# without a service. No note is written, no group is changed and nothing is started, because Complete-ServiceSetup
# does all three only for a service that is there; a later run with -Upgrade registers. When no question can have been
# asked, or the checks had found a service, a missing service is an error, as before.
function Register-WardbookService {
    Write-Step "Register $ServiceName through $manage"
    # Manage-WardbookService.ps1 is not written for strict mode; run it in a child scope with strict mode off.
    $output = & { Set-StrictMode -Off; & $manage @manageArgs -WhatIf:$WhatIfPreference }
    foreach ($line in @($output)) { Write-Step "  $line" }
    if ($Preview) { return $false }
    if (-not (Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'")) {
        if ($service -or -not (Test-AnyOf ([string]$ConfirmPreference) @('Low', 'Medium'))) { throw "$ServiceName is not registered after Manage-WardbookService.ps1." }
        Write-Step "registration declined; the service is not registered; run again with -Upgrade to register: $UpgradeCommand"
        return $false
    }
    if (-not (Test-Recorded "service:$ServiceName")) { Add-RecordItem 'service' "service:$ServiceName" }
    $true
}
# What is left to do for the service when the registration step is over, in this order: the note for the start type,
# the membership, the start type, the start. RegisteredNow: this run made the registration (the checks found no
# service, and one is there now); only then is the note written that the switch to Automatic is this installer's to
# make. A service is there when this run registered it or the checks found one; under -WhatIf also when this run would
# register one (a signed configuration is there). The same answer decides the other three: with no service no group is
# changed, as the checks said, and -Start says that the service is not registered; with a service that an earlier run
# registered, -Start starts it also when this run found no complete configuration and registered nothing.
# A run that dies between the registration and the note leaves a Manual service without a note: the next run leaves
# it Manual and says so, with the command.
function Complete-ServiceSetup([bool]$RegisteredNow) {
    if ($RegisteredNow) { Add-RecordItem 'service-start' $StartTypeItem }
    $there = $RegisteredNow -or [bool]$service -or ($Preview -and $ConfigPresent)
    if ($there) {
        Add-LogReaderMembership
        Set-AutomaticStart
    }
    if ($Start) { Start-RegisteredService $there }
}
# After the first move of a swap: put the old environment back. If that fails too, say exactly what exists and how.
function Restore-PreviousEnvironment([bool]$NewInPlace) {
    try {
        if ($NewInPlace) { Write-Step "Undo: $VenvDir -> $StagingDir"; [IO.Directory]::Move($VenvDir, $StagingDir) }
        Write-Step "Undo: $PreviousDir -> $VenvDir"
        [IO.Directory]::Move($PreviousDir, $VenvDir)
        Write-Host "[wardbook] The swap was undone: $VenvDir is the previous environment again." -ForegroundColor Yellow
    } catch {
        Write-Host "[wardbook] The swap could NOT be undone: $($_.Exception.Message)" -ForegroundColor Red
        foreach ($path in @($VenvDir, $StagingDir, $PreviousDir)) { Write-Host "  $path : $(if ([IO.Directory]::Exists($path)) { 'exists' } else { 'absent' })" }
        Write-Host "  The previous, working environment is $PreviousDir. To restore it by hand, from an elevated prompt:"
        if ([IO.Directory]::Exists($VenvDir)) { Write-Host "    Rename-Item -LiteralPath '$VenvDir' -NewName 'venv.staging'" }
        Write-Host "    Rename-Item -LiteralPath '$PreviousDir' -NewName 'venv'"
        Write-Host '  Or run the installer again with -Upgrade: it recognises these folders, verifies them, and restores or removes them.'
    }
}

# Makes the task and reads it back. A task that reads back differently is removed again and the run stops.
function Add-NotifierTask([string]$Sid, [bool]$Enabled) {
    if (-not $PSCmdlet.ShouldProcess("\$TaskName", "Register the notifier's sign-in task for the account $Sid (limited, only while signed in): $NotifierExe $TaskArgumentsStart`"$PanelDirectory`"")) {
        if (-not $Preview) { Write-Step "The notifier's sign-in task was NOT registered (declined)." }
        return
    }
    if (-not [IO.File]::Exists($NotifierExe)) { throw "$NotifierExe is missing, so the notifier's sign-in task is not registered." }
    if (Find-NotifierTask) { throw "Refusing: a scheduled task \$TaskName appeared after the checks of this run. It was not changed." }
    Write-Step "Register the notifier's sign-in task: \$TaskName for $Sid"
    Add-RecordItem 'scheduled-task' $TaskItem
    $made = $false
    try {
        # Without -Force: a task that appeared in between is an error, not replaced.
        $null = Register-ScheduledTask -TaskPath '\' -TaskName $TaskName -Xml (New-NotifierTaskXml $Sid $Enabled) -ErrorAction Stop
        $made = $true
        $task = Read-NotifierTask
        if (-not $task) { throw "The scheduled task \$TaskName is not there after its registration." }
        $wrong = @($task.Differences)
        if (-not (Test-Same $task.Sid $Sid)) { $wrong += "its account is $($task.Sid), not $Sid" }
        if ($task.Enabled -ne $Enabled) { $wrong += "enabled is $($task.Enabled), not $Enabled" }
        if ($wrong.Count -gt 0) { throw "The scheduled task \$TaskName reads back differently from what was written: $($wrong -join '; ')." }
    } catch {
        $failure = $_.Exception.Message
        if (-not $made) {
            # An error does not prove that nothing was made: a task exactly as this run wrote it is this run's.
            try { $task = Read-NotifierTask } catch { throw "$failure Whether a task was made could not be read: $($_.Exception.Message) The install record still names it." }
            $made = $task -and $task.Differences.Count -eq 0 -and (Test-Same $task.Sid $Sid) -and $task.Enabled -eq $Enabled
        }
        if ($made) {
            try { Unregister-NotifierTask } catch { throw "$failure Removing it again failed too: $($_.Exception.Message)" }
        }
        Remove-RecordItem $TaskItem
        throw "$failure $(if ($made) { 'The task was removed again.' } else { 'This run made no task.' })"
    }
    Write-Step "Read back: \$TaskName has the account, run level, triggers, action and settings that were written."
}

try {
    # Code folder (the install record is written once it exists), and the kept data folders into the record.
    New-ProtectedDirectory $CodeRoot $Rules.Code 'directory' 'the code folder'
    foreach ($kept in $KeptData) { Add-KeptRecordItem $kept[0] $kept[1] }
    if ($Upgrade) {
        $Record.upgrades = @($Record.upgrades) + (& $Now)
        $Record.source = $Source
        $Record.base_python = $Python
    }
    # Before any further change: the record, state in-progress, names every final path this run means to create.
    $planned = @(@('directory', $ScriptsDir), @('directory-tree', $StagingDir), @('directory-tree', $VenvDir),
                 @('directory', $DataRoot), @('directory-tree', $ConfigDir), @('directory-tree', $JournalDir),
                 @('directory', $PanelDirectory), @('file', $PanelPage), @('file', $Launcher))
    $planned += @($CodeFiles | ForEach-Object { , @('file', [IO.Path]::Combine($ScriptsDir, $_)) })
    if ([IO.Directory]::Exists($VenvDir)) { $planned += , @('directory-tree', $PreviousDir) }
    if (-not $ShortcutRefusal) { $planned += , @('shortcut', $Shortcut) }
    foreach ($item in $planned) { if (-not (Test-PathPresent $item[1])) { Add-PlannedRecordItem $item[0] $item[1] } }
    Write-Step "Install record (state in-progress) names every path this run means to create: $RecordPath"
    Save-Record

    # Before anything is replaced: the notifier runs from the environment, and its task would start it again.
    if ($TaskNow) {
        if (-not (Remove-NotifierTask)) { throw "The removal of the notifier's sign-in task was declined; the environment cannot be replaced while the task starts programs from it." }
        if (-not $Preview) { $TaskRemoved = $true; Remove-RecordItem $TaskItem }
    }

    # Copies of the three scripts, so the protected copy of Manage-WardbookService.ps1 is the one that runs, and of
    # the recovery card (the folder's permissions: Users read, only administrators and SYSTEM write).
    New-ProtectedDirectory $ScriptsDir $Rules.Code 'directory' 'the scripts folder'
    foreach ($name in $CodeFiles) {
        $target = [IO.Path]::Combine($ScriptsDir, $name)
        $what = if (Test-AnyOf $name $DocFiles) { 'recovery card' } else { 'script' }
        if ((Test-PathPresent $target) -and $PSCmdlet.ShouldProcess($target, "Replace $what (upgrade)")) {
            Write-Step "Remove old ${what}: $target"
            Assert-NotLink $target
            [IO.File]::Delete($target)
        }
        if ($PSCmdlet.ShouldProcess($target, "Copy $what")) {
            Write-Step "Copy ${what}: $target"
            Add-RecordItem 'file' $target
            Set-RecordHash $target (New-FileFromBytes $target $SourceFiles["deploy\windows\$name"].Bytes)
        }
    }
    # The generated launcher, in the protected scripts folder (inherits: Users and the service read, only
    # administrators and SYSTEM write). It opens $PanelPage by absolute path.
    if ((Test-PathPresent $Launcher) -and $PSCmdlet.ShouldProcess($Launcher, 'Replace launcher (upgrade)')) {
        Write-Step "Remove old launcher: $Launcher"
        Assert-NotLink $Launcher
        [IO.File]::Delete($Launcher)
    }
    if ($PSCmdlet.ShouldProcess($Launcher, "Write the launcher, which opens $PanelPage")) {
        Write-Step "Write launcher: $Launcher"
        Add-RecordItem 'file' $Launcher
        Set-RecordHash $Launcher (New-FileFromBytes $Launcher $SourceFiles['panel\app\Open-WardbookPanel.cmd'].Bytes)
        Assert-AdminOnlyWrite $Launcher 'the launcher'
    }

    # Recover what an interrupted upgrade left (verified in the checks).
    if ([IO.Directory]::Exists($StagingDir) -and $PSCmdlet.ShouldProcess($StagingDir, 'Remove the unfinished environment of an interrupted upgrade')) {
        Write-Step "Remove the unfinished environment of an interrupted upgrade: $StagingDir"
        Remove-OwnTree $StagingDir
        Remove-RecordItem $StagingDir
    }
    if ([IO.Directory]::Exists($PreviousDir)) {
        if ([IO.Directory]::Exists($VenvDir)) {
            if ($PSCmdlet.ShouldProcess($PreviousDir, 'Remove the previous environment of an interrupted upgrade (the new one is in place)')) {
                Write-Step "Remove the previous environment of an interrupted upgrade: $PreviousDir"
                Remove-OwnTree $PreviousDir
                Remove-RecordItem $PreviousDir
            }
        } elseif ($PSCmdlet.ShouldProcess($PreviousDir, "Move the previous environment back to $VenvDir")) {
            Write-Step "Restore the previous environment of an interrupted upgrade: $PreviousDir -> $VenvDir"
            [IO.Directory]::Move($PreviousDir, $VenvDir)
            Add-RecordItem 'directory-tree' $VenvDir
            Remove-RecordItem $PreviousDir
        }
    }

    # Virtual environment, built beside the live one and swapped in only after every check passes.
    if ($PSCmdlet.ShouldProcess($StagingDir, "Create a virtual environment without pip from $Python")) {
        Write-Step "Create virtual environment: $StagingDir"
        Add-RecordItem 'directory-tree' $StagingDir
        # -S: no site, so no .pth or sitecustomize of the base installation runs here (see the .pth check above).
        $venv = Invoke-Native $Python @('-I', '-S', '-B', '-m', 'venv', '--without-pip', $StagingDir)
        if ($venv.ExitCode -ne 0) { throw "python -m venv exited with $($venv.ExitCode): $($venv.Errors)" }
        $site = [IO.Path]::Combine($StagingDir, 'Lib\site-packages')
        $cfg = Read-PyvenvConfig ([IO.Path]::Combine($StagingDir, 'pyvenv.cfg'))
        if (-not $cfg.ContainsKey('home') -or -not (Test-Same $cfg['home'].TrimEnd('\') $BaseDir)) { throw "pyvenv.cfg does not name $BaseDir as its home." }
        if (-not $cfg.ContainsKey('include-system-site-packages') -or -not (Test-Same $cfg['include-system-site-packages'] 'false')) { throw 'pyvenv.cfg does not exclude system site-packages.' }
        if (@((New-Object IO.DirectoryInfo -ArgumentList $site).EnumerateFileSystemInfos()).Count -ne 0) { throw "$site is not empty after creation (expected no pip, no .pth files)." }
        $packageTarget = [IO.Path]::Combine($site, 'wardbook')
        Write-Step "Copy the wardbook package ($($PackageFiles.Count) .py files, no bytecode): $packageTarget"
        $null = [IO.Directory]::CreateDirectory($packageTarget)
        foreach ($name in $PackageFiles) {
            $null = New-FileFromBytes ([IO.Path]::Combine($packageTarget, $name)) $SourceFiles["wardbook\$name"].Bytes
        }
        # Nothing a normal user can write, no bytecode, no .pth file, no link: what the service imports is only this.
        foreach ($entry in (Get-TreeEntries $StagingDir)) {
            if ((Test-Exact $entry.Name '__pycache__') -or (Test-AnyOf $entry.Extension @('.pyc', '.pth'))) { throw "Unexpected $($entry.FullName) in the new environment." }
        }
        Assert-TreeAdminOnly $StagingDir 'the new virtual environment'

        # The swap. Every path is in the record before anything moves, so the uninstaller and a later -Upgrade know
        # all three whatever happens; any failure after the first move puts the old environment back.
        $hadEnvironment = [IO.Directory]::Exists($VenvDir)
        if ($hadEnvironment) { Add-RecordItem 'directory-tree' $PreviousDir }
        $oldMoved = $false
        $newInPlace = $false
        try {
            if ($hadEnvironment) {
                Write-Step "Swap: $VenvDir -> $PreviousDir, then $StagingDir -> $VenvDir"
                [IO.Directory]::Move($VenvDir, $PreviousDir)
                $oldMoved = $true
            } else {
                Write-Step "Move into place: $StagingDir -> $VenvDir"
            }
            [IO.Directory]::Move($StagingDir, $VenvDir)
            $newInPlace = $true
            Add-RecordItem 'directory-tree' $VenvDir
            Remove-RecordItem $StagingDir
        } catch {
            $swapError = $_
            if ($oldMoved) { Restore-PreviousEnvironment $newInPlace }
            throw $swapError
        }
        if ($hadEnvironment) {
            Write-Step "Remove the previous environment: $PreviousDir"
            Remove-OwnTree $PreviousDir
            Remove-RecordItem $PreviousDir
        }
    }

    # Data folders. Existing ones passed the full check above and are never changed, but for that one entry.
    New-ProtectedDirectory $DataRoot $Rules.DataRoot 'directory' 'the data folder'
    if ($RootEntryEarlier) { Remove-EarlierRootEntry }
    # Recorded as trees: the uninstaller removes them, with their contents, only under -RemoveData.
    New-ProtectedDirectory $ConfigDir $Rules.Config 'directory-tree' 'the configuration folder'
    $journalIsNew = $JournalNeedsInit -or -not (Test-PathPresent $JournalDir)
    New-ProtectedDirectory $JournalDir $Rules.Journal 'directory-tree' 'the journal folder'
    if ($journalIsNew -and $PSCmdlet.ShouldProcess($JournalDir, 'Initialize the journal (identity.json, writer.lock)')) {
        Write-Step "Initialize the journal: $JournalDir"
        $init = Invoke-Native $VenvPython @('-I', '-B', '-c', 'import sys,pathlib;from wardbook import journal;journal.init_files(pathlib.Path(sys.argv[1]))', $JournalDir)
        if ($init.ExitCode -ne 0) { throw "Journal initialization exited with $($init.ExitCode): $($init.Errors)" }
        if (-not [IO.File]::Exists([IO.Path]::Combine($JournalDir, 'identity.json'))) { throw 'Journal initialization did not create identity.json.' }
        Assert-ExactAcl $JournalDir $Rules.Journal 'the journal folder'
        $JournalInitialized = $true
    }

    # Panel folder and the page, which loads snapshot.js as its sibling. The launcher is in the scripts folder.
    New-ProtectedDirectory $PanelDirectory $Rules.Panel 'directory' 'the panel folder'
    if ((Test-PathPresent $PanelPage) -and $PSCmdlet.ShouldProcess($PanelPage, 'Replace the panel page (upgrade)')) {
        Write-Step "Remove old panel page: $PanelPage"
        Assert-NotLink $PanelPage
        [IO.File]::Delete($PanelPage)
    }
    if ($PSCmdlet.ShouldProcess($PanelPage, 'Copy the panel page, readable by Users and not writable by the service')) {
        Write-Step "Copy panel page: $PanelPage"
        Add-RecordItem 'file' $PanelPage
        Set-RecordHash $PanelPage (New-FileFromBytes $PanelPage $SourceFiles['panel\app\panel.html'].Bytes $Rules.PanelFile)
        Assert-ExactAcl $PanelPage $Rules.PanelFile 'the panel page'
    }

    # Start Menu shortcut for all users, only in a location that passed the check.
    if ($ShortcutRefusal) {
        Write-Step "Skipped the Start Menu shortcut (see the checks above). Launcher: $Launcher"
    } else {
        if ((Test-PathPresent $Shortcut) -and $PSCmdlet.ShouldProcess($Shortcut, 'Replace shortcut (upgrade)')) {
            Write-Step "Remove old shortcut: $Shortcut"
            Assert-NotLink $Shortcut
            [IO.File]::Delete($Shortcut)
        }
        if ($PSCmdlet.ShouldProcess($Shortcut, "Create Start Menu shortcut for all users to $Launcher")) {
            Write-Step "Create shortcut: $Shortcut"
            $shell = New-Object -ComObject WScript.Shell
            $link = $shell.CreateShortcut($Shortcut)
            $link.TargetPath = $Launcher
            $link.WorkingDirectory = $ScriptsDir
            $link.Description = 'Open the wardbook panel'
            Add-RecordItem 'shortcut' $Shortcut
            $link.Save()
            if (-not (Test-Same $shell.CreateShortcut($Shortcut).TargetPath $Launcher)) { throw "The shortcut at $Shortcut does not point to $Launcher." }
            Assert-AdminOnlyWrite $Shortcut 'the Start Menu shortcut'
        }
    }

    # Every installed copy against the SHA-256 its source had when it was checked.
    if (-not $Preview) {
        foreach ($relative in $SourceFiles.Keys) {
            $copy = $SourceFiles[$relative]
            $installed = Get-Sha256 ([IO.File]::ReadAllBytes($copy.Installed))
            if (-not (Test-Exact $installed $copy.Sha256)) { throw "The installed $($copy.Installed) does not match the SHA-256 of $relative ($($copy.Sha256))." }
        }
        Write-Step "All $($SourceFiles.Count) installed copies match the SHA-256 of their source files (recorded in $RecordPath)."
    }

    # Service registration through the protected copy of the existing script, only with the owner's signed
    # configuration present. It grants nothing: the service's entries were set by SID when each folder was created.
    # .NET writes the SID without a name lookup, so unlike icacls '*S-1-5-80-...' (error 1332 before registration)
    # this works before the service exists; tested on a scratch folder with the unregistered SID.
    $manage = [IO.Path]::Combine($ScriptsDir, 'Manage-WardbookService.ps1')
    $manageArgs = @{ Action = 'Register'; Python = $VenvPython; Journal = $JournalDir; Config = $ConfigFile; ConfigSigners = $SignersFile
                     RestorePointSequence = $RestorePointSequence }
    if ($panelSelected) { $manageArgs.PanelDirectory = $PanelDirectory }  # Manage-WardbookService.ps1 requires it exactly then
    $registered = $false
    if ($ConfigPresent) {
        if ($Preview -and -not ([IO.File]::Exists($manage) -and [IO.File]::Exists($VenvPython))) {
            Write-Step "Preview: would register $ServiceName with $manage (its permission checks run in the real run, once the code exists)."
        } else {
            $registered = Register-WardbookService
            if ($registered -isnot [bool]) { throw 'Internal error: the registration gave no yes or no.' }
        }
    }
    # After the registration: the membership in Event Log Readers, the start type, and the start under -Start.
    # $registered is also true for a registration that was there before; this run made it only when the checks found none.
    Complete-ServiceSetup ($registered -and -not $service)
    # Last, so that the notifier finds the service as this run leaves it.
    # No task without the service: the notifier only shows what the service writes (review of 2acc93c).
    # A service registered before this run counts too: an upgrade without a configuration keeps it (review of 1895b18).
    $ServiceThere = $registered -or [bool]$service
    if ($TaskSid -and -not $ServiceThere -and -not $Preview) { Write-Step "The notifier's sign-in task was NOT registered: the service is not registered." }
    elseif ($TaskSid) { Add-NotifierTask $TaskSid $TaskEnabled; if (Test-Recorded $TaskItem) { $TaskRemoved = $false } }
    elseif (-not $Preview) { Remove-RecordItem $TaskItem }   # recorded by an earlier run and deleted by hand since
    # Planned paths this run did not create (a skipped step under -Confirm) leave the record; then it is complete.
    $Record.items = @($Record.items | Where-Object { -not ($_.PSObject.Properties['planned'] -and $_.planned -and -not (Test-PathPresent $_.path)) })
    $Record.state = 'complete'
    Save-Record
} catch {
    Write-Host ''
    Write-Host "[wardbook] FAILED: $($_.Exception.Message)" -ForegroundColor Red
    if ($Created.Count -gt 0) {
        Write-Host '[wardbook] Created or replaced so far in this run (also in the install record):'
        foreach ($line in $Created) { Write-Host "  $line" }
    } else {
        Write-Host '[wardbook] Nothing was created in this run.'
    }
    foreach ($path in @($VenvDir, $StagingDir, $PreviousDir)) { if ([IO.Directory]::Exists($path)) { Write-Host "[wardbook] Exists now: $path" } }
    if ($TaskRemoved) { Write-Host "[wardbook] This run removed the notifier's sign-in task \$TaskName and did not make it again. When the cause is fixed, run the installer with -Upgrade." }
    if ([IO.File]::Exists($RecordPath)) { Write-Host "[wardbook] To undo, run elevated: $UninstallCommand" }
    elseif ([IO.Directory]::Exists($CodeRoot) -and -not $Upgrade) { Write-Host "[wardbook] No install record was written; inspect and remove the folder by hand if this run created it: $CodeRoot" }
    throw
}

# ---------------------------------------------------------------------------------------------------------------
# 3. Summary and what the owner does next.
# ---------------------------------------------------------------------------------------------------------------
Write-Host ''
foreach ($kept in $KeptData) {
    if ($RootEntryEarlier -and (Test-Same $kept[1] $DataRoot)) { Write-Step "Existing data was KEPT, its contents unchanged: $($kept[1])  For the one entry of its permissions that an earlier installer wrote, see above." }
    else { Write-Step "Existing data was KEPT, unchanged: $($kept[1])" }
}
if ($ShortcutRefusal) { Write-Step "No Start Menu shortcut ($ShortcutRefusal). Start the panel by opening: $Launcher" }
if ($Preview) { Write-Step 'Preview finished. Nothing was changed.'; return }
Write-Step "Done. Install record: $RecordPath"
# With a configuration, a run that gets here registered the service, found it registered, or was told no (any other
# outcome threw above; -WhatIf returned above).
if ($ConfigPresent -and -not $registered) { Write-Step "The service was NOT registered (declined under -Confirm). To register it, run again: $UpgradeCommand" }
if ($TaskSid -and -not (Test-Recorded $TaskItem)) { Write-Step "The notifier's sign-in task \$TaskName is NOT registered ($(if ($ServiceThere) { 'declined' } else { 'the service is not registered' }))$(if ($TaskRemoved) { '; this run removed the earlier one' }), so the notifier does not start. To make it, run the installer again with -Upgrade." }
Write-Step "Undo: $UninstallCommand"
Write-Step "Recovery card: $RecoveryCard  Print it before you apply a plan for memory integrity or LSA protection; it is for a Windows that no longer starts."
if ($JournalInitialized) { Write-Step "Copy $JournalDir\identity.json off this machine now and keep it with the owner's records (custody checks need an independent copy)." }
if (-not $ConfigPresent) {
    Write-Host @"

[wardbook] The service was NOT registered: the signed configuration is missing. Next, by hand:
  1. On the reviewer workstation, write wardbook.toml for the Windows profile with a [service] section
     (design\resident-service.md). For the panel add:
         [panel]
         directory = '$PanelDirectory'
         interval_seconds = 10
         owner_account = '<your local account name>'   (optional: the panel's account checks and the desktop notifier)
  2. Sign it there:  ssh-keygen -Y sign -f <owner key> -n wardbook-config-v1 wardbook.toml   (gives wardbook.toml.sig)
  3. Prepare allowed_signers (design\windows-controls.md: one line, namespaces option). Keep private keys off this PC.
  4. From an elevated prompt COPY (do not move) the three files into $ConfigDir
     so they take that folder's permissions: wardbook.toml, wardbook.toml.sig, allowed_signers.
  5. Make a restore point (Checkpoint-Computer) and run this installer again:
     $UpgradeCommand
     It registers the service (through $manage) with the start type Manual, then adds
     NT SERVICE\$ServiceName to the group Event Log Readers ($SidLogReaders) and records both, then switches the
     start type to Automatic. Without that membership the service cannot read the Security log.
     When [panel] owner_account is set it also registers the notifier's sign-in task \$TaskName for that account.
  6. Start the service: with -Start in that run, or afterwards  Start-Service -Name $ServiceName
"@
}
