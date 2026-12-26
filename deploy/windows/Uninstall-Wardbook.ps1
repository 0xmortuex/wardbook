#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
Removes what Install-Wardbook.ps1 installed, using its install record: the notifier's sign-in task, the WardbookAudit
service (through Manage-WardbookService.ps1), the service's membership in the group Event Log Readers when the
installer added it, the code, the Start Menu shortcut and the panel folder.

.DESCRIPTION
By default the journal, the configuration, its signature and the signers file are KEPT: evidence must not vanish
with an uninstall. -RemoveData removes them too, after a second confirmation in which the journal path is typed.
The data folder itself is removed only when it then holds nothing else: with -RemoveData, what it holds that the
install record does not name is listed by name and the run refuses before it changes anything (-WhatIf lists it).

Nothing is removed that the install record does not name, and only at the locations the record ties together.
Links and junctions are never followed: one found inside anything to be removed stops the run before it starts.
Every removal is printed before it is made; -WhatIf prints them and makes none, while still running every check.

The membership of NT SERVICE\WardbookAudit in the built-in group Event Log Readers (S-1-5-32-573) is removed only
when the install record names it, which it does only when the installer added it. A membership that existed before
the install, or one added by hand, is not in the record and is left as it is.

Order: the notifier's sign-in task goes first; if its removal is declined under -Confirm, the run ends there and
nothing is removed. Then the service is stopped, then the recorded membership is removed, then the service
registration. The account leaves the group while Windows still has a name for it. If the removal of the membership is
declined under -Confirm, the run ends there: the service stays registered and stopped, nothing but the notifier's
task is removed, and a later run removes both.
If the removal of the registration is declined, the run ends there too: the membership is gone by then, the service
stays registered and stopped, no file is removed, and a later run removes the registration.
When the account is a member and the install record does not name the membership, the plan says so and gives the
command that removes it.

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\Program Files\Wardbook\scripts\Uninstall-Wardbook.ps1' -WhatIf
#>
# References (checked on Microsoft Learn):
#   ShouldProcess/ShouldContinue https://learn.microsoft.com/powershell/scripting/learn/deep-dives/everything-about-shouldprocess
#   Read-Host               https://learn.microsoft.com/powershell/module/microsoft.powershell.utility/read-host?view=powershell-5.1
#   Get-Acl                 https://learn.microsoft.com/powershell/module/microsoft.powershell.security/get-acl?view=powershell-5.1
#   Get-CimInstance         https://learn.microsoft.com/powershell/module/cimcmdlets/get-ciminstance?view=powershell-5.1
#   Remove-LocalGroupMember https://learn.microsoft.com/powershell/module/microsoft.powershell.localaccounts/remove-localgroupmember?view=powershell-5.1
#   IADsGroup::Members      https://learn.microsoft.com/windows/win32/api/iads/nf-iads-iadsgroup-members
#   Get-ComputerRestorePoint https://learn.microsoft.com/powershell/module/microsoft.powershell.management/get-computerrestorepoint?view=powershell-5.1
#   DirectoryInfo.EnumerateFileSystemInfos https://learn.microsoft.com/dotnet/api/system.io.directoryinfo.enumeratefilesysteminfos?view=netframework-4.8
#   Directory.Delete(String, Boolean)      https://learn.microsoft.com/dotnet/api/system.io.directory.delete?view=netframework-4.8
#   File access rights      https://learn.microsoft.com/windows/win32/fileio/file-access-rights-constants
[CmdletBinding(SupportsShouldProcess)]
param(
    # .NET only: a cmdlet here would load a module before PSModulePath is fixed below.
    [string]$CodeRoot = [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), 'Wardbook'),
    # Sequence number of the restore point the owner made before this run (Checkpoint-Computer). Required unless -WhatIf.
    [int]$RestorePointSequence = -1,
    [switch]$RemoveData
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Modules only from the machine-wide folders, built from the OS rather than the inherited value (an unelevated process
# of this account can put a same-named module first in its Documents module folder). Loaded by full path, -WhatIf off.
# https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_psmodulepath?view=powershell-5.1
$SystemModules = [IO.Path]::Combine([Environment]::GetFolderPath('System'), 'WindowsPowerShell\v1.0\Modules')
$env:PSModulePath = $SystemModules + ';' + [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), 'WindowsPowerShell\Modules')
& { $WhatIfPreference = $false
    Import-Module -Name @(foreach ($module in @('Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Security', 'Microsoft.PowerShell.Utility',
                                                'Microsoft.PowerShell.LocalAccounts', 'CimCmdlets', 'ScheduledTasks')) {
        [IO.Path]::Combine($SystemModules, $module) }) }
$Preview = [bool]$WhatIfPreference

# Paths, SIDs, kinds and names are compared ordinally, never by the current culture (tr-TR: 'i' and 'I').
# https://learn.microsoft.com/dotnet/api/system.stringcomparison?view=netframework-4.8
function Test-Same([string]$A, [string]$B) { [string]::Equals($A, $B, [StringComparison]::OrdinalIgnoreCase) }
function Test-Exact([string]$A, [string]$B) { [string]::Equals($A, $B, [StringComparison]::Ordinal) }
function Test-AnyOf([string]$Value, [string[]]$Set) {
    foreach ($item in $Set) { if ([string]::Equals($Value, $item, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}
function Test-Pattern([string]$Text, [string]$Pattern) { [regex]::IsMatch($Text, $Pattern, [Text.RegularExpressions.RegexOptions]::CultureInvariant) }
# What the service writes in the panel folder: snapshot.js, notices.json and mkstemp's .snapshot- and .notices-XXXXXXXX.tmp.
function Test-ServiceFile([string]$Name) {
    (Test-Exact $Name 'snapshot.js') -or (Test-Exact $Name 'notices.json') -or (Test-Pattern $Name '^\.(snapshot|notices)-.*\.tmp\z')
}

$SidSystem = 'S-1-5-18'
$SidAdmins = 'S-1-5-32-544'
$SidTrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$SidCreatorOwner = 'S-1-3-0'
$AdminSids = @($SidSystem, $SidAdmins, $SidTrustedInstaller)
$WriteMask = 0x500D0156   # same write-type rights as Manage-WardbookService.ps1
$ServiceName = 'WardbookAudit'
# NT SERVICE\WardbookAudit, the SID Install-Wardbook.ps1 computes from the service name and checks; the built-in group
# Event Log Readers; and the one form of the install record's item for that membership. SIDs only: names are localized.
$SidService = 'S-1-5-80-4201870738-1073500246-956226938-4047545481-1602554977'
$SidLogReaders = 'S-1-5-32-573'
$LogReaderItem = "group-member:${SidLogReaders}:$SidService"
# The installer's note that it has yet to switch the service's start type from Manual to Automatic. It says nothing
# that this script acts on: it leaves the record with the registration.
$StartTypeItem = "service-start:${ServiceName}:manual"
$PanelFiles = @('panel.html', 'Open-WardbookPanel.cmd')

function Write-Step([string]$Text) { Write-Host "[wardbook] $Text" }
# The SIDs of a local group's members, as in Install-Wardbook.ps1 (the reasons for ADSI are given there): the group is
# given by SID and Windows is asked for its localized name. The group can hold a member Windows cannot name (a deleted
# account). Verified on the test machine (Windows 11 build 26300.9457) for a member without a name and for the
# registered service, and on a German Windows 11 for the registered service; UNVERIFIED (row 11.21): a member that is
# a domain or a Microsoft account. A member whose SID cannot be read is an error.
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
# What the plan says of the group. Recorded: the install record's item for the membership, or $null when it names
# none; Present: is the account a member now ($null: the group could not be read, and Problem is why; only without a
# recorded item, because with one the checks refuse).
# The record is what this script knows: it cannot tell a membership the installer made from one that was removed and
# put back by hand since, so the first line says where the claim comes from and when the record was written. A member
# the record does not name was made before the install or by hand: it stays, and because the account loses its name
# when the registration is removed, the owner is given the command that removes it by SID.
function Write-MembershipPlan([object]$Recorded, [object]$Present, [string]$Problem = '') {
    if ($Recorded) {
        Write-Step "  membership of NT SERVICE\$ServiceName ($SidService) in the group Event Log Readers ($SidLogReaders), named in the install record (added by the installer at $(Get-RecordedTime $Recorded))$(if (-not $Present) { ' (already absent now)' })"
    } elseif ($null -eq $Present) {
        Write-Step "  no group membership: the install record names none, so the group Event Log Readers ($SidLogReaders) is not changed. Its members could not be read, so it is not known whether NT SERVICE\$ServiceName ($SidService) is one ($Problem); if it is one, remove it by SID before the registration goes: Remove-LocalGroupMember -SID '$SidLogReaders' -Member '$SidService'"
    } elseif ($Present) {
        Write-Step "  NT SERVICE\$ServiceName is a member of Event Log Readers, but the install record does not name it (made before the install or by hand): it stays. To remove it: Remove-LocalGroupMember -SID '$SidLogReaders' -Member '$SidService'"
    } else {
        Write-Step "  no group membership: the install record names none, so the group Event Log Readers ($SidLogReaders) is not changed"
    }
}
# When the install record says the installer wrote an item: the later of created and replaced (a run that stopped
# after writing the item and a later run that added the member both write it).
function Get-RecordedTime([object]$Item) {
    $times = @(foreach ($field in @('replaced', 'created')) { if ($Item.PSObject.Properties[$field] -and [string]$Item.$field) { [string]$Item.$field } })
    if ($times.Count -eq 0) { return 'a time the record does not give' }
    $times[0]
}
# The only group membership the installer makes, so the only one this script removes: this group, this service.
function Assert-MembershipItem([string]$Path) {
    if (-not (Test-Exact $Path $LogReaderItem)) {
        throw "Refusing: the record names the group membership $Path. The installer makes only $LogReaderItem (NT SERVICE\$ServiceName in Event Log Readers), so nothing else is removed from a group."
    }
}
function Resolve-LocalPath([string]$Path, [string]$Name) {
    if (-not (Test-Pattern $Path '^[A-Za-z]:\\.') -or (Test-Pattern $Path '["*?<>|\x00-\x1F]') -or $Path.Substring(2).IndexOf([char]':') -ge 0) {
        throw "$Name must be an absolute local drive path (got '$Path')."
    }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($full.Length -lt 4) { throw "$Name must not be a drive root (got '$Path')." }
    $full
}
function Test-Inside([string]$Child, [string]$Parent) {
    (Test-Same $Child $Parent) -or $Child.StartsWith($Parent + '\', [StringComparison]::OrdinalIgnoreCase)
}
function Test-PathPresent([string]$Path) { [IO.File]::Exists($Path) -or [IO.Directory]::Exists($Path) }
function Assert-NotLink([string]$Path) {
    if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing: $Path is a link or junction; it is not followed or removed."
    }
}
function Get-TreeEntries([string]$Root) {
    Assert-NotLink $Root
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($Root)
    $entries = New-Object 'System.Collections.Generic.List[System.IO.FileSystemInfo]'
    while ($pending.Count -gt 0) {
        foreach ($entry in (New-Object IO.DirectoryInfo -ArgumentList $pending.Pop()).EnumerateFileSystemInfos()) {
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing: $($entry.FullName) is a link or junction inside $Root. Nothing was removed; inspect it by hand."
            }
            $entries.Add($entry)
            if ($entry -is [IO.DirectoryInfo]) { $pending.Push($entry.FullName) }
        }
    }
    $entries.ToArray()   # enumerated: callers wrap in @() for a count, and an empty tree yields an empty array
}
function Assert-AdminOnlyWrite([string]$Path, [string]$Role) {
    Assert-NotLink $Path
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (-not (Test-AnyOf $owner $AdminSids)) { throw "Refusing ${Role}: $Path is owned by $owner, so its content may not be what was installed." }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $sid = $rule.IdentityReference.Value
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or (Test-AnyOf $sid $AdminSids) -or (Test-Exact $sid $SidCreatorOwner)) { continue }
        if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if ([int]$rule.FileSystemRights -band $WriteMask) { throw "Refusing ${Role}: $sid can write $Path, so its content may not be what was installed." }
    }
}
# Deletes a tree deepest entries first. Links were refused when the tree was listed.
function Remove-Tree([string]$Root) {
    foreach ($entry in ((Get-TreeEntries $Root) | Sort-Object -Property { $_.FullName.Length } -Descending)) {
        if ($entry -is [IO.DirectoryInfo]) { [IO.Directory]::Delete($entry.FullName, $false) }
        else { [IO.File]::SetAttributes($entry.FullName, [IO.FileAttributes]::Normal); [IO.File]::Delete($entry.FullName) }
    }
    [IO.Directory]::Delete($Root, $false)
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
# 1. Checks, all run for real (also under -WhatIf).
# ---------------------------------------------------------------------------------------------------------------
if (-not (Test-Exact ([string]$PSVersionTable.PSEdition) 'Desktop')) { throw 'Run this script in Windows PowerShell 5.1 (powershell.exe), not PowerShell 7.' }
if (-not [Environment]::Is64BitProcess) { throw 'Run this script in 64-bit Windows PowerShell.' }
$CodeRoot = Resolve-LocalPath $CodeRoot 'CodeRoot'
$RecordPath = [IO.Path]::Combine($CodeRoot, 'install-record.json')
if (-not [IO.File]::Exists($RecordPath)) { throw "Refusing: no install record at $RecordPath. Without it nothing can be tied to an install, so nothing is removed." }
Assert-AdminOnlyWrite $CodeRoot 'the code folder'
Assert-AdminOnlyWrite $RecordPath 'the install record'
$Record = [IO.File]::ReadAllText($RecordPath) | ConvertFrom-Json
if ($Record.schema -ne 1 -or -not (Test-Exact ([string]$Record.product) 'wardbook')) { throw "Refusing: $RecordPath is not a wardbook install record (schema 1)." }
$paths = $Record.paths
if (-not (Test-Same (Resolve-LocalPath $paths.CodeRoot 'record CodeRoot') $CodeRoot)) { throw "Refusing: the record names the code folder $($paths.CodeRoot), not $CodeRoot." }
$DataRoot = Resolve-LocalPath $paths.DataRoot 'record DataRoot'
$PanelDirectory = Resolve-LocalPath $paths.PanelDirectory 'record PanelDirectory'
# These are derived, not read, so a record cannot point the removal elsewhere.
$ConfigDir = [IO.Path]::Combine($DataRoot, 'config')
$JournalDir = [IO.Path]::Combine($DataRoot, 'journal')
$VenvPython = [IO.Path]::Combine($CodeRoot, 'venv\Scripts\python.exe')
$NotifierExe = [IO.Path]::Combine($CodeRoot, 'venv\Scripts\pythonw.exe')
$Shortcut = [IO.Path]::Combine([Environment]::GetFolderPath('CommonPrograms'), 'Wardbook Panel.lnk')
foreach ($pair in @(@($paths.Config, $ConfigDir), @($paths.Journal, $JournalDir), @($paths.Python, $VenvPython), @($paths.Shortcut, $Shortcut))) {
    if (-not (Test-Same (Resolve-LocalPath $pair[0] 'record path') $pair[1])) { throw "Refusing: the record names $($pair[0]) where the installer uses $($pair[1])." }
}
foreach ($pair in @(@($CodeRoot, $DataRoot), @($CodeRoot, $PanelDirectory), @($DataRoot, $PanelDirectory))) {
    if ((Test-Inside $pair[0] $pair[1]) -or (Test-Inside $pair[1] $pair[0])) { throw "Refusing: the record's folders $($pair[0]) and $($pair[1]) overlap." }
}

# Tie every recorded item to one place, or stop.
$items = @($Record.items)
$code = @(); $panel = @(); $shortcutItems = @(); $data = @(); $serviceItems = @(); $membershipItems = @(); $taskItems = @()
foreach ($item in $items) {
    $path = [string]$item.path
    if (Test-Exact ([string]$item.kind) 'service') {
        if (-not (Test-Exact $path "service:$ServiceName")) { throw "Refusing: the record names an unknown service $path." }
        $serviceItems += $item; continue
    }
    if (Test-Exact ([string]$item.kind) 'service-start') {
        if (-not (Test-Exact $path $StartTypeItem)) { throw "Refusing: the record names the start type note $path. The installer makes only $StartTypeItem." }
        $serviceItems += $item; continue
    }
    if (Test-Exact ([string]$item.kind) 'group-member') {
        Assert-MembershipItem $path
        $membershipItems += $item; continue
    }
    if (Test-Exact ([string]$item.kind) 'scheduled-task') {
        if (-not (Test-Exact $path $TaskItem)) { throw "Refusing: the record names an unknown scheduled task $path." }
        $taskItems += $item; continue
    }
    $path = Resolve-LocalPath $path 'record item'
    if (Test-Inside $path $CodeRoot) { $code += $item }
    elseif ((Test-Same $path $PanelDirectory) -or ((Test-Same ([IO.Path]::GetDirectoryName($path)) $PanelDirectory) -and (Test-AnyOf ([IO.Path]::GetFileName($path)) $PanelFiles))) { $panel += $item }
    elseif ((Test-Same $path $Shortcut) -and (Test-Exact ([string]$item.kind) 'shortcut')) { $shortcutItems += $item }
    elseif (Test-AnyOf $path @($DataRoot, $ConfigDir, $JournalDir)) { $data += $item }
    else { throw "Refusing: the record names $path, which is not at a location the installer uses." }
}
function Test-ItemRecorded([object[]]$Group, [string]$Path) { @($Group | Where-Object { Test-Same $_.path $Path }).Count -gt 0 }

# An install that stopped part-way leaves state 'in-progress' and items marked planned: paths it meant to create, which
# may be absent (removed from the record as "already absent") or present. A planned item outside the administrator-only
# code folder that exists is treated as the installer's only if Administrators, SYSTEM or TrustedInstaller own it:
# a normal user can create folders in %ProgramData% but cannot make one owned by Administrators.
if ($Record.PSObject.Properties['state'] -and (Test-Exact ([string]$Record.state) 'in-progress')) {
    Write-Step 'The install record says the last install or upgrade did not finish (state in-progress); removing what it lists.'
}
foreach ($item in @($panel + $shortcutItems + $data)) {
    $path = [string]$item.path
    if (-not ($item.PSObject.Properties['planned'] -and $item.planned) -or -not (Test-PathPresent $path)) { continue }
    Assert-NotLink $path
    $owner = (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (-not (Test-AnyOf $owner $AdminSids)) {
        throw "Refusing: $path is recorded only as planned by an unfinished install and is owned by $owner, so the installer did not create it. Nothing was removed; inspect it."
    }
}

# The panel folder may hold only the installed files and what the service writes there.
$panelDirRecorded = Test-ItemRecorded $panel $PanelDirectory
$panelExtra = @()
if ([IO.Directory]::Exists($PanelDirectory)) {
    foreach ($entry in (Get-TreeEntries $PanelDirectory)) {
        $known = $entry -is [IO.FileInfo] -and ((Test-AnyOf $entry.Name $PanelFiles) -or (Test-ServiceFile $entry.Name))
        if (-not $known) { $panelExtra += $entry.FullName }
    }
    if ($panelDirRecorded -and $panelExtra.Count -gt 0) {
        throw "Refusing: the panel folder holds files the installer and the service did not create: $($panelExtra -join ', '). Move them away, then run again."
    }
}
# The code folder: every entry must lie inside a recorded item.
$codeTrees = @($code | Where-Object { Test-Exact ([string]$_.kind) 'directory-tree' } | ForEach-Object { [string]$_.path })
$codeOthers = @($code | ForEach-Object { [string]$_.path }) + @($RecordPath, ($RecordPath + '.tmp'))
foreach ($tree in $codeTrees) { if ([IO.Directory]::Exists($tree)) { $null = Get-TreeEntries $tree } }  # refuses links
foreach ($entry in (Get-TreeEntries $CodeRoot)) {
    $inTree = @($codeTrees | Where-Object { Test-Inside $entry.FullName $_ }).Count -gt 0
    if (-not $inTree -and -not (Test-AnyOf $entry.FullName $codeOthers)) {
        throw "Refusing: $($entry.FullName) is in the code folder but not in the install record. Move it away, then run again."
    }
}
if ($RemoveData) {
    foreach ($dir in @($JournalDir, $ConfigDir)) { if ([IO.Directory]::Exists($dir)) { $null = Get-TreeEntries $dir } }  # refuses links
}

# Windows does not delete a folder that is the current folder of a program. Started from a console inside a folder this
# run removes, the uninstall used to stop at the end, half done, so that is refused here, before anything is changed.
# Only this run is looked at (a console hands its folder on to the script it starts); another window is not seen.
function Assert-OutsideRemovedFolders([string[]]$Current, [string[]]$Removed) {
    foreach ($place in $Current) {
        foreach ($folder in $Removed) {
            if (Test-Inside ([IO.Path]::GetFullPath($place).TrimEnd('\')) $folder) {
                throw "Refusing: this console is in $place, and this run removes $folder. Windows does not delete a folder that is in use. Nothing was changed. Type cd \ and press Enter, then run the same command again."
            }
        }
    }
}
$removedFolders = @($CodeRoot) + @($panel + $(if ($RemoveData) { $data }) | Where-Object { $_ } | ForEach-Object { [string]$_.path })
Assert-OutsideRemovedFolders @([Environment]::CurrentDirectory, (Get-Location -PSProvider FileSystem).ProviderPath) $removedFolders

$service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
$manage = [IO.Path]::Combine($PSScriptRoot, 'Manage-WardbookService.ps1')
if ($service) {
    Write-Step "Service $ServiceName is registered; state $($service.State)."
    if (-not [IO.File]::Exists($manage)) { throw "Refusing: $manage is missing; it removes the service." }
}
# The group is read now. With a recorded membership an unreadable group stops the run before anything is removed or
# stopped; the group is read again when the membership is removed, after the stop and before the registration goes.
# Without one this script changes no group, so an unreadable group does not stop it: the plan says that the group
# could not be read ($membershipPresent is then $null, and $membershipProblem is why).
$membershipPresent = $false
$membershipProblem = ''
try { $membershipPresent = Test-AnyOf $SidService @(Get-GroupMemberSids $SidLogReaders) }
catch {
    if ($membershipItems.Count -gt 0) { throw "Refusing: the members of the group Event Log Readers ($SidLogReaders) could not be read, so the recorded membership of NT SERVICE\$ServiceName ($SidService) cannot be checked: $($_.Exception.Message)" }
    $membershipPresent = $null
    $membershipProblem = $_.Exception.Message
}
# The notifier's sign-in task: a recorded one is removed only while it is as wardbook made it; any other is only named.
$TaskNow = if ($taskItems.Count -gt 0) { Read-NotifierTask } else { Find-NotifierTask }
if ($TaskNow -and $taskItems.Count -gt 0) { Assert-OwnNotifierTask $TaskNow }
if ($RestorePointSequence -ge 0) {
    $point = @(Get-ComputerRestorePoint | Where-Object { $_.SequenceNumber -eq $RestorePointSequence })
    if ($point.Count -ne 1) { throw "Refusing: restore point $RestorePointSequence is not available." }
    Write-Step "Restore point $RestorePointSequence found: $($point[0].Description)"
} elseif (-not $Preview) {
    throw 'Refusing: make a restore point first (Checkpoint-Computer -Description "Before wardbook uninstall") and pass its number as -RestorePointSequence.'
}

# ---------------------------------------------------------------------------------------------------------------
# 2. The plan, and confirmation.
# ---------------------------------------------------------------------------------------------------------------
# -RemoveData removes the recorded journal and configuration folders with everything in them, and the data folder
# itself only if it is empty then: Remove-RecordedItem refuses a 'directory' that still holds something. That refusal
# comes last, after the service, its membership, the shortcut, the panel, the code and the two data trees are gone.
# Seen on the test machine (6 December 2026): a data folder that also held service-state.old ended an uninstall
# with -RemoveData there, half done. So what the data folder holds besides the recorded items is found here, before
# anything is changed; the later refusal stays as the backstop for what appears in between.
function Get-EntryNames([string]$Path) {
    foreach ($entry in (New-Object IO.DirectoryInfo -ArgumentList $Path).EnumerateFileSystemInfos()) { $entry.Name }
}
# The names of what is directly in the data folder and is not a recorded data item (a recorded journal or
# configuration folder goes with everything in it, so nothing below them is looked at). None when the record does not
# name the data folder, or the folder is not there: then this script does not try to remove it. A data folder that is
# itself a link or junction is refused here, as Remove-RecordedItem would refuse it when its turn came.
function Get-UnnamedDataEntries {
    if (-not (Test-ItemRecorded $data $DataRoot) -or -not (Test-PathPresent $DataRoot)) { return }
    Assert-NotLink $DataRoot
    foreach ($name in (Get-EntryNames $DataRoot)) {
        if (-not (Test-ItemRecorded $data ([IO.Path]::Combine($DataRoot, $name)))) { $name }
    }
}
# One name as it is shown, in double quotes (no file name holds one). The bound and the form are those config.py gives
# an unknown [controls] entry: cut to 64 characters, with the full length said when cut. A file name is text someone
# else chose, so every character that could change how the line reads is written as \uXXXX: control and format
# characters (Unicode Cc and Cf, among them the marks and overrides for writing direction), line and paragraph
# separators (Zl, Zp), and surrogates (Cs), so that half of a pair left by the cut shows as what it is.
function Format-ShownName([string]$Name) {
    $text = New-Object Text.StringBuilder
    foreach ($char in $Name.Substring(0, [Math]::Min(64, $Name.Length)).ToCharArray()) {
        $category = [string][Globalization.CharUnicodeInfo]::GetUnicodeCategory($char)
        if (Test-AnyOf $category @('Control', 'Format', 'LineSeparator', 'ParagraphSeparator', 'Surrogate')) { $null = $text.Append('\u' + ([int]$char).ToString('x4')) }
        else { $null = $text.Append($char) }
    }
    '"' + $text.ToString() + '"' + $(if ($Name.Length -gt 64) { " (cut: $($Name.Length) characters)" } else { '' })
}
# Names only, in ordinal order; at most ten, then how many more.
function Format-NameList([string[]]$Names) {
    $sorted = @($Names)
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    $shown = @($sorted | Select-Object -First 10 | ForEach-Object { Format-ShownName $_ }) -join ', '
    if ($sorted.Count -gt 10) { $shown += " and $($sorted.Count - 10) more" }
    $shown
}
# With -RemoveData: refuses, before the first change, a data folder that would not be empty at the end. Under
# -WhatIf the same list is shown and nothing is refused.
function Assert-DataFolderRemovable {
    $unnamed = @(Get-UnnamedDataEntries)
    if ($unnamed.Count -eq 0) { return }
    $holds = "the data folder $DataRoot holds what the install record does not name: $(Format-NameList $unnamed)"
    if ($Preview) { Write-Step "A run with -RemoveData and without -WhatIf refuses before it changes anything: $holds. Move them away first, or run without -RemoveData."; return }
    throw "Refusing -RemoveData: $holds. Nothing was changed. Move them away, then run again; or run without -RemoveData, which keeps the data folder, the journal and the configuration."
}
if ($RemoveData) { Assert-DataFolderRemovable }
Write-Step 'Will remove:'
if ($taskItems.Count -gt 0) { Write-Step "  scheduled task \$TaskName $(if ($TaskNow) { "for the account $($TaskNow.Sid) (the notifier is stopped first)" } else { '(already absent)' })" }
elseif ($TaskNow) { Write-Step "  (not the scheduled task \${TaskName}: the install record does not name it, so it is left as it is)" }
if ($service) { Write-Step "  service ${ServiceName}: stopped first; its registration is removed after the group membership (both through $manage)" }
Write-MembershipPlan $(if ($membershipItems.Count -gt 0) { $membershipItems[0] } else { $null }) $membershipPresent $membershipProblem
foreach ($item in ($shortcutItems + $panel + $code)) { Write-Step "  $($item.kind) $($item.path)" }
if ($panelDirRecorded) { Write-Step "  snapshot.js, notices.json and their .tmp files in $PanelDirectory (written by the service)" }
if ($RemoveData) {
    foreach ($item in $data) { Write-Step "  $($item.kind) $($item.path)  (DATA)" }
} else {
    Write-Step 'Will KEEP (evidence and trust files):'
    Write-Step "  journal        $JournalDir"
    Write-Step "  configuration  $ConfigDir (wardbook.toml, wardbook.toml.sig, allowed_signers)"
    Write-Step "  data folder    $DataRoot"
}
if (-not $panelDirRecorded -and [IO.Directory]::Exists($PanelDirectory)) { Write-Step "Will keep ${PanelDirectory}: the record does not say it was created by the installer." }

if (-not $Preview) {
    if (-not $PSCmdlet.ShouldContinue("Remove wardbook as listed above from this computer?", 'Uninstall wardbook')) { Write-Step 'Cancelled. Nothing was changed.'; return }
    if ($RemoveData) {
        Write-Host "[wardbook] -RemoveData deletes the journal (the evidence) and the configuration and signers. This cannot be undone."
        Write-Host "[wardbook] Archive the journal first if it may be needed. To confirm, type the journal path exactly: $JournalDir"
        $typed = Read-Host -Prompt 'Journal path'
        if (-not (Test-Exact $typed $JournalDir)) { Write-Step 'The typed path does not match. Nothing was changed.'; return }
    }
}

# ---------------------------------------------------------------------------------------------------------------
# 3. Removal. The record is updated after each step, so an interrupted run can be resumed.
# ---------------------------------------------------------------------------------------------------------------
function Save-Record {
    $json = $script:Record | ConvertTo-Json -Depth 6
    $temp = $RecordPath + '.tmp'
    if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    [IO.File]::WriteAllText($temp, $json, (New-Object Text.UTF8Encoding -ArgumentList $false))
    # [NullString]::Value, not $null: PowerShell passes $null to a string parameter as '', which File.Replace rejects.
    [IO.File]::Replace($temp, $RecordPath, [NullString]::Value)
}
function Remove-FromRecord([string]$Path) {
    if ($Preview) { return }
    $script:Record.items = @($script:Record.items | Where-Object { -not (Test-Same $_.path $Path) })
    Save-Record
}
function Remove-RecordedItem([object]$Item) {
    $path = [string]$Item.path
    if (-not (Test-PathPresent $path)) { Write-Step "Already absent: $path"; Remove-FromRecord $path; return }
    Assert-NotLink $path
    $kind = [string]$Item.kind   # kinds are written by the installer; compared ordinally (a switch compares by culture)
    if (Test-Exact $kind 'directory-tree') {
        if ($PSCmdlet.ShouldProcess($path, 'Remove folder and everything in it')) { Write-Step "Remove folder tree: $path"; Remove-Tree $path; Remove-FromRecord $path }
    } elseif (Test-Exact $kind 'directory') {
        if ($PSCmdlet.ShouldProcess($path, 'Remove folder (only if empty)')) {
            Write-Step "Remove folder: $path"
            $left = @(Get-TreeEntries $path)
            if ($left.Count -gt 0) { throw "Refusing: $path still holds $($left[0].FullName); it is kept." }
            [IO.Directory]::Delete($path, $false); Remove-FromRecord $path
        }
    } elseif ((Test-Exact $kind 'file') -or (Test-Exact $kind 'shortcut')) {
        if ($PSCmdlet.ShouldProcess($path, 'Remove file')) {
            Write-Step "Remove file: $path"
            [IO.File]::SetAttributes($path, [IO.FileAttributes]::Normal); [IO.File]::Delete($path); Remove-FromRecord $path
        }
    } else {
        throw "Refusing: unknown record kind $kind for $path."
    }
}
# The membership the install record names (the checks accepted only that one), removed after the service is stopped
# and before its registration is removed: Windows then still has a name for the account, so no member without a name
# is left in the group at any moment (Get-LocalGroupMember is reported to fail, on some builds, on a group that holds
# one). When the service is no longer registered (removed by hand) the member is removed by its SID all the same:
# verified on the test machine (build 26300.9457) for the SID of a service that is not registered. "Already absent"
# is reported as for a file.
# The answer: $true when the membership is gone (or, under -WhatIf, would be), $false when the owner declined the
# removal under -Confirm. Then the member is still there and the record still names it.
function Remove-LogReaderMembership {
    if (-not (Test-AnyOf $SidService @(Get-GroupMemberSids $SidLogReaders))) {
        Write-Step "Already absent: membership of NT SERVICE\$ServiceName ($SidService) in the group Event Log Readers ($SidLogReaders)"
        Remove-FromRecord $LogReaderItem
        return $true
    }
    if (-not $PSCmdlet.ShouldProcess("NT SERVICE\$ServiceName ($SidService)", "Remove from the group Event Log Readers ($SidLogReaders)")) { return [bool]$Preview }
    Write-Step "Remove group membership: NT SERVICE\$ServiceName ($SidService) from the group Event Log Readers ($SidLogReaders)"
    Remove-LocalGroupMember -SID $SidLogReaders -Member $SidService -Confirm:$false
    if (Test-AnyOf $SidService @(Get-GroupMemberSids $SidLogReaders)) {
        throw "NT SERVICE\$ServiceName ($SidService) is still a member of the group Event Log Readers ($SidLogReaders) after Remove-LocalGroupMember."
    }
    Remove-FromRecord $LogReaderItem
    $true
}
# Stop, then the recorded membership, then the registration. Each step is finished before the next, and a run that
# stops between two of them is finished by running this script again: the record still names what is left.
# The answer: $true when the run goes on to the files; $false when the owner declined the removal of the membership.
# Then the registration is NOT removed: without it Windows would have no name for a member that is still in the group
# and still in the record. The run ends there, before any file is removed, because the next run needs the scripts and
# the environment that the registration points to. What such a run leaves: the service registered and stopped (its
# start type is not changed), the membership, both record items, and every file, shortcut and folder. The next run
# finds the service stopped, asks for the membership again and, when that is accepted, removes it, then the
# registration, then everything else.
# $false also when the removal of the registration was declined. Manage-WardbookService.ps1 asks that question itself
# and, when the answer is no, returns without a word and without an error, so this script cannot see the answer: it
# sees a service that is still registered after a run that did not fail. Every other path of the service script
# removes the registration or throws (it says "Service is absent." and returns only when there is none). So when a
# question can have been asked ($ConfirmPreference is Low, as -Confirm sets it, or Medium: the service script's
# impact is the default, Medium) a registration that is still there is taken as declined. The
# membership is gone by then and stays gone; the run ends before any file is removed, and the next run removes the
# registration. When no question can have been asked, a registration that is still there is an error, as before.
# That the service script, run from here, sees this script's -Confirm: verified with stand-in scripts on PowerShell
# 5.1 ($ConfirmPreference there is High with no switch, Low under -Confirm, None under -Confirm:$false); the
# real-machine row stays (stage 11, row 11).
function Remove-ServiceAndMembership {
    $manageArgs = @{ Python = $VenvPython; Journal = $JournalDir; Config = [IO.Path]::Combine($ConfigDir, 'wardbook.toml')
                     ConfigSigners = [IO.Path]::Combine($ConfigDir, 'allowed_signers'); RestorePointSequence = $RestorePointSequence }
    if ($service) {
        Write-Step "Stop $ServiceName through $manage"
        # Manage-WardbookService.ps1 compares the registered command and account with these paths before it acts.
        $output = & { Set-StrictMode -Off; & $manage @manageArgs -Action Stop -WhatIf:$WhatIfPreference }
        foreach ($line in @($output)) { Write-Step "  $line" }
        $stopped = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
        if (-not $Preview -and $stopped -and -not (Test-Exact ([string]$stopped.State) 'Stopped')) { throw "$ServiceName is $($stopped.State) after the stop." }
    }
    $gone = $true
    if ($membershipItems.Count -gt 0) { $gone = Remove-LogReaderMembership }
    if ($gone -isnot [bool]) { throw 'Internal error: the removal of the membership gave no yes or no.' }
    if (-not $gone) {
        if ($service) {
            Write-Step 'membership kept (declined); the service stays registered and stopped; run again to remove both'
            Write-Step "  Its start type is not changed: if that is Automatic, Windows starts $ServiceName again at the next restart."
        } else {
            Write-Step "membership kept (declined); $ServiceName is not registered; run again to remove the membership"
        }
        Write-Step "  Nothing else was removed: every file, the shortcut and the install record at $RecordPath are as they were, and the record still names the membership$(if ($service) { ' and the service' })."
        return $false
    }
    if ($service) {
        Write-Step "Remove the registration of $ServiceName through $manage"
        $output = & { Set-StrictMode -Off; & $manage @manageArgs -Action Remove -WhatIf:$WhatIfPreference }
        foreach ($line in @($output)) { Write-Step "  $line" }
        if (-not $Preview -and (Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'")) {
            if (-not (Test-AnyOf ([string]$ConfirmPreference) @('Low', 'Medium'))) { throw "$ServiceName is still registered." }
            if ($membershipItems.Count -gt 0) {
                Write-Step "registration kept (declined); membership already removed; run again to remove the registration. Its start type is not changed: if that is Automatic, Windows starts $ServiceName at the next restart and its Security source fails."
            } else {
                Write-Step "registration kept (declined); the install record names no membership, so none was removed; run again to remove the registration. Its start type is not changed: if that is Automatic, Windows starts $ServiceName at the next restart."
            }
            Write-Step "  Nothing else was removed: every file, the shortcut and the install record at $RecordPath are as they were, and the record still names the service."
            return $false
        }
    }
    foreach ($item in $serviceItems) { Remove-FromRecord ([string]$item.path) }
    $true
}

try {
    # First: while the task is there it starts programs from the code this script removes. Declined, the run ends here.
    if ($taskItems.Count -gt 0) {
        if (-not (Remove-NotifierTask)) {
            Write-Step "The removal of the scheduled task \$TaskName was declined. Uninstall NOT finished: nothing was removed."
            return
        }
        Remove-FromRecord $TaskItem
    }
    $goOn = Remove-ServiceAndMembership
    if ($goOn -isnot [bool]) { throw 'Internal error: the removal of the service gave no yes or no.' }
    if (-not $goOn) {
        if ($TaskNow -and $taskItems.Count -gt 0) { Write-Step "  Removed before that, in this run: the notifier's sign-in task \$TaskName, which the record no longer names. The notifier does not start until the installer has run again with -Upgrade." }
        Write-Host ''
        Write-Step 'Uninstall NOT finished: wardbook is still installed. Run this script again to finish.'
        return
    }

    foreach ($item in $shortcutItems) { Remove-RecordedItem $item }

    foreach ($item in @($panel | Where-Object { Test-Exact ([string]$_.kind) 'file' })) { Remove-RecordedItem $item }
    if ($panelDirRecorded -and [IO.Directory]::Exists($PanelDirectory)) {
        foreach ($entry in (Get-TreeEntries $PanelDirectory)) {
            if (Test-ServiceFile $entry.Name) {
                if ($PSCmdlet.ShouldProcess($entry.FullName, 'Remove file written by the service')) {
                    Write-Step "Remove file: $($entry.FullName)"
                    [IO.File]::SetAttributes($entry.FullName, [IO.FileAttributes]::Normal); [IO.File]::Delete($entry.FullName)
                }
            }
        }
    }
    foreach ($item in @($panel | Where-Object { -not (Test-Exact ([string]$_.kind) 'file') })) { Remove-RecordedItem $item }

    # Code: trees and files first, then folders (deepest first); the code folder itself and the record last.
    $codeItems = @($code | Where-Object { -not (Test-Same ([string]$_.path) $CodeRoot) })
    foreach ($item in @($codeItems | Where-Object { -not (Test-Exact ([string]$_.kind) 'directory') })) { Remove-RecordedItem $item }
    foreach ($item in @($codeItems | Where-Object { Test-Exact ([string]$_.kind) 'directory' } | Sort-Object -Property { ([string]$_.path).Length } -Descending)) { Remove-RecordedItem $item }

    if ($RemoveData) {
        foreach ($item in @($data | Sort-Object -Property { ([string]$_.path).Length } -Descending)) { Remove-RecordedItem $item }
    }

    if ($PSCmdlet.ShouldProcess($RecordPath, 'Remove the install record')) { Write-Step "Remove file: $RecordPath"; [IO.File]::Delete($RecordPath) }
    if ($PSCmdlet.ShouldProcess($CodeRoot, 'Remove the code folder (only if empty)')) {
        Write-Step "Remove folder: $CodeRoot"
        $left = @(Get-TreeEntries $CodeRoot)
        if ($left.Count -gt 0) { throw "Refusing: $CodeRoot still holds $($left[0].FullName); it is kept." }
        [IO.Directory]::Delete($CodeRoot, $false)
    }
} catch {
    Write-Host "[wardbook] FAILED: $($_.Exception.Message)" -ForegroundColor Red
    if ([IO.File]::Exists($RecordPath)) { Write-Host "[wardbook] The install record at $RecordPath lists what is still installed; run this script again after fixing the cause." }
    throw
}

Write-Host ''
if ($Preview) { Write-Step 'Preview finished. Nothing was changed.'; return }
Write-Step 'Uninstall finished.'
if (-not $RemoveData) {
    Write-Step "Kept: journal $JournalDir, configuration and signers $ConfigDir. They are readable only from an elevated prompt."
    Write-Step 'The install record is gone, so removing them later is a manual decision for the owner.'
}
