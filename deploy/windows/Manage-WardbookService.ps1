[CmdletBinding(SupportsShouldProcess)]
param(
    # Register: check everything, then create the registration with the start type Manual (it is not started, and
    # Windows does not start it at a restart). Stop: stop the service and keep the registration. Remove: stop it if it
    # runs, then delete the registration.
    [Parameter(Mandatory)][ValidateSet('Register','Stop','Remove')][string]$Action,
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$Journal,
    [Parameter(Mandatory)][string]$Config,
    [Parameter(Mandatory)][string]$ConfigSigners,
    [string]$PanelDirectory = '',
    [int]$RestorePointSequence = -1
)
$ErrorActionPreference = 'Stop'
# Modules only from the machine-wide folders, built from the OS (not the inherited value, which an unelevated process
# of this account can prefix with its own Documents module folder). Loaded by full path with -WhatIf off (under
# -WhatIf, Windows PowerShell 5.1 prints "Set Alias" noise when a module loads).
# https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_psmodulepath?view=powershell-5.1
$system32 = [Environment]::GetFolderPath('System')
$windowsDir = [Environment]::GetFolderPath('Windows')
$systemModules = [IO.Path]::Combine($system32, 'WindowsPowerShell\v1.0\Modules')
$env:PSModulePath = $systemModules + ';' + [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'), 'WindowsPowerShell\Modules')
& { $WhatIfPreference = $false
    Import-Module -Name @(foreach ($module in @('Microsoft.PowerShell.Management', 'Microsoft.PowerShell.Security', 'Microsoft.PowerShell.Utility', 'CimCmdlets')) {
        [IO.Path]::Combine($systemModules, $module) }) }

# Comparisons of paths, SIDs, names and keys are ordinal; patterns are culture-invariant (under tr-TR a
# case-insensitive culture match of 'i' and 'I' fails). https://learn.microsoft.com/dotnet/api/system.stringcomparison
function Test-Same([string]$a, [string]$b) { [string]::Equals($a, $b, [StringComparison]::OrdinalIgnoreCase) }
function Test-AnyOf([string]$value, [string[]]$set) {
    foreach ($item in $set) { if ([string]::Equals($value, $item, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}
function Test-Pattern([string]$text, [string]$pattern) { [regex]::IsMatch($text, $pattern, [Text.RegularExpressions.RegexOptions]::CultureInvariant) }
if (Test-Same $Action 'Register') { $Action = 'Register' } elseif (Test-Same $Action 'Stop') { $Action = 'Stop' }
elseif (Test-Same $Action 'Remove') { $Action = 'Remove' } else { throw "Unknown action $Action." }

# Child processes get a full program path and an explicit minimal environment that inherits nothing from the caller.
# https://learn.microsoft.com/dotnet/api/system.diagnostics.processstartinfo.environmentvariables?view=netframework-4.8
function Invoke-Native([string]$filePath, [string[]]$arguments) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $filePath
    # sc.exe arguments here hold no spaces or quotes; each is passed as it is.
    foreach ($argument in $arguments) { if (Test-Pattern $argument '[\s"]') { throw "Internal error: unexpected argument $argument" } }
    $info.Arguments = $arguments -join ' '
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.WorkingDirectory = $system32
    $info.EnvironmentVariables.Clear()
    foreach ($pair in @(@('SystemRoot', $windowsDir), @('windir', $windowsDir), @('SystemDrive', $windowsDir.Substring(0, 2)),
                        @('ComSpec', [IO.Path]::Combine($system32, 'cmd.exe')), @('PATH', "$system32;$windowsDir"))) {
        $info.EnvironmentVariables[$pair[0]] = $pair[1]
    }
    $process = [Diagnostics.Process]::Start($info)
    try {
        $out = $process.StandardOutput.ReadToEndAsync()
        $err = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        [pscustomobject]@{ ExitCode = $process.ExitCode; Output = $out.Result; Errors = $err.Result }
    } finally { $process.Dispose() }
}

$name = 'WardbookAudit'
$identity = 'NT SERVICE\WardbookAudit'
function Quote-LocalPath([string]$path) {
    if (-not [IO.Path]::IsPathRooted($path) -or -not (Test-Pattern $path '^[A-Za-z]:[\\/]')) {
        throw 'Service paths must be absolute local drive paths.'
    }
    $full = [IO.Path]::GetFullPath($path).TrimEnd('\')
    if ((Test-Pattern $full '["\x00-\x1F]') -or $full.Length -lt 4) { throw 'Invalid service path.' }
    return '"' + $full + '"'
}

# Permission checks. This script only reads ACLs; it never changes them.
function Get-ServiceSid([string]$serviceName) {
    # Virtual service account SID: S-1-5-80- followed by the SHA-1 of the upper-case name as five little-endian words.
    $hash = [Security.Cryptography.SHA1]::Create().ComputeHash([Text.Encoding]::Unicode.GetBytes($serviceName.ToUpperInvariant()))
    'S-1-5-80-' + ((0..4 | ForEach-Object { [BitConverter]::ToUInt32($hash, $_ * 4) }) -join '-')
}
# SYSTEM, Administrators, TrustedInstaller
$adminSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$serviceSid = Get-ServiceSid $name
# WriteData, AppendData, WriteEA, DeleteChild, WriteAttributes, Delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE
$writeMask = 0x500D0156
# An ancestor only needs to resist replacement: DeleteChild, Delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL.
$replaceMask = 0x100D0040
# The journal is also closed to readers: any handle with ReadData/ListDirectory or Execute/Traverse (or GENERIC_READ,
# GENERIC_EXECUTE) can deny sharing or lock a range, and so freeze recording and verification.
$privateMask = $writeMask -bor 0x1 -bor 0x20 -bor [int]::MinValue -bor 0x20000000  # MinValue is GENERIC_READ, 0x80000000
$trustWhy = 'Only SYSTEM, Administrators and TrustedInstaller may change what the service executes or trusts.'
function Assert-Protected([string]$path, [string[]]$writers, [int]$mask, [string]$role, [string]$why = $trustWhy) {
    $item = Get-Item -LiteralPath $path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing ${role}: $path is a link or junction, so its target can change."
    }
    $acl = Get-Acl -LiteralPath $path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (-not (Test-AnyOf $owner $writers)) {
        throw "Refusing ${role}: $path is owned by $owner, who can change its permissions."
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $sid = $rule.IdentityReference.Value
        # CREATOR OWNER and CREATOR GROUP only reach objects created by a principal that can already write here.
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or (Test-AnyOf $sid $writers) -or (Test-AnyOf $sid @('S-1-3-0', 'S-1-3-1'))) { continue }
        # OWNER RIGHTS (S-1-3-4) reaches only the object's owner, checked above to be one of $writers, so the entry gives
        # no one else anything; an object that inherits it is judged by its own owner when the walk reaches it. Python
        # writes it: a folder made with mode 0o700 (mkdir, tempfile) does not inherit from its parent on Windows but
        # gets the protected list D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA). Observed on Windows 11 build
        # 26300 with Python 3.14: journal\service-state, made by the service and owned by it, was refused for this entry.
        if ((Test-Same $sid 'S-1-3-4') -and (Test-AnyOf $owner $writers)) { continue }
        # An ancestor is judged by the entries that apply to itself; a trusted object also by what its children inherit.
        if ($mask -eq $replaceMask -and ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        $rights = [int]$rule.FileSystemRights -band $mask
        if ($rights) {
            $who = $sid
            try { $who = $rule.IdentityReference.Translate([Security.Principal.NTAccount]).Value } catch { }  # name is cosmetic; the SID is reported either way
            throw "Refusing ${role}: $who ($sid) has access ($('0x{0:X8}' -f $rights)) to $path. $why"
        }
    }
}
function Assert-Ancestors([string]$path, [string]$role) {
    $parent = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($path).TrimEnd('\'))
    while ($parent) {
        Assert-Protected $parent $adminSids $replaceMask "$role (parent directory)"
        $parent = [IO.Path]::GetDirectoryName($parent)
    }
}
function Assert-Tree([string]$root, [string[]]$writers, [string]$role, [int]$mask = $writeMask, [string]$why = $trustWhy) {
    Assert-Protected $root $writers $mask $role $why
    foreach ($child in Get-ChildItem -LiteralPath $root -Recurse -Force -Attributes !ReparsePoint) {
        Assert-Protected $child.FullName $writers $mask $role $why
    }
    $link = Get-ChildItem -LiteralPath $root -Recurse -Force -Attributes ReparsePoint | Select-Object -First 1
    if ($link) { throw "Refusing ${role}: $($link.FullName) is a link or junction inside a trusted tree." }
    Assert-Ancestors $root $role
}
function Assert-ServiceInputs {
    $exe = [IO.Path]::GetFullPath($Python)
    $scripts = Split-Path $exe
    $venv = Split-Path $scripts
    $trees = @()
    $venvConfig = Join-Path $venv 'pyvenv.cfg'
    if (Test-Path -LiteralPath $venvConfig -PathType Leaf) {
        # Read as Python's site module reads it: lines with '=', key stripped and lower-cased. Keys must be plain ASCII,
        # so ToLowerInvariant gives exactly the key Python compares.
        $homes = @()
        foreach ($line in [IO.File]::ReadAllLines($venvConfig)) {
            $at = $line.IndexOf([char]'=')
            if ($at -lt 0) { continue }
            $key = $line.Substring(0, $at).Trim()
            if (-not (Test-Pattern $key '^[A-Za-z0-9_.-]+$')) { throw "Refusing: $venvConfig has a key that is not plain ASCII ('$key')." }
            if ([string]::Equals($key.ToLowerInvariant(), 'home', [StringComparison]::Ordinal)) { $homes += $line.Substring($at + 1).Trim() }
        }
        if ($homes.Count -ne 1) { throw "Refusing: $venvConfig does not name exactly one base interpreter (home)." }
        $base = $homes[0]
        if (-not [IO.Path]::IsPathRooted($base)) { throw "Refusing: $venvConfig names a relative base interpreter." }
        $trees += $venv, $base
        $sitePackages = Join-Path $venv 'Lib\site-packages'
    } else {
        $trees += $scripts
        $sitePackages = Join-Path $scripts 'Lib\site-packages'
    }
    # The package must be installed into the environment, not linked to an editable source tree.
    if (-not (Test-Path -LiteralPath (Join-Path $sitePackages 'wardbook\__init__.py') -PathType Leaf)) {
        throw "Refusing: wardbook is not installed in $sitePackages (editable installs are not accepted)."
    }
    foreach ($tree in $trees) { Assert-Tree ([IO.Path]::GetFullPath($tree)) $adminSids 'the Python runtime and package code' }
    # Each .pth line is read as Python's site module reads it: '#' lines and blank lines are skipped, a line that
    # starts with 'import ' or 'import<TAB>' is code run at every start, and any other line, right-trimmed, is
    # os.path.join(site-packages, line): an absolute line stays absolute. Every path it adds must be protected.
    foreach ($pth in Get-ChildItem -LiteralPath $sitePackages -Filter '*.pth' -Force) {
        foreach ($line in Get-Content -LiteralPath $pth.FullName) {
            if ($line.StartsWith('#', [StringComparison]::Ordinal) -or -not $line.Trim()) { continue }
            if ($line.StartsWith('import ', [StringComparison]::Ordinal) -or $line.StartsWith("import`t", [StringComparison]::Ordinal)) {
                throw "Refusing: $($pth.FullName) contains an import line, which runs code in the service at every start."
            }
            $entry = $line.TrimEnd()
            if (Test-Pattern $entry '^[A-Za-z]:(?![\\/])') { throw "Refusing: $($pth.FullName) names a drive-relative path ($entry)." }
            if (Test-Pattern $entry '^[\\/](?![\\/])') { $entry = $sitePackages.Substring(0, 2) + $entry }  # rooted on the same drive
            $target = [IO.Path]::GetFullPath([IO.Path]::Combine($sitePackages, $entry)).TrimEnd('\')
            if (-not (Test-Pattern $target '^[A-Za-z]:\\')) { throw "Refusing: $($pth.FullName) adds $target, which is not a local drive path." }
            if ($trees | Where-Object { $target.StartsWith([IO.Path]::GetFullPath($_).TrimEnd('\') + '\', 'OrdinalIgnoreCase') }) {
                continue  # Inside a tree checked above, which holds no links.
            }
            if (Test-Path -LiteralPath $target -PathType Container) {
                Assert-Tree $target $adminSids "the import path $target added by $($pth.FullName)"
            } elseif (Test-Path -LiteralPath $target -PathType Leaf) {
                Assert-Protected $target $adminSids $writeMask "the import path $target added by $($pth.FullName)"
                Assert-Ancestors $target "the import path $target added by $($pth.FullName)"
            } else {
                # Python skips a missing path today, but whoever can create it later would add code to the service.
                throw "Refusing: $($pth.FullName) adds $target, which does not exist. Remove the stale entry."
            }
        }
    }
    foreach ($file in @($Config, ($Config + '.sig'), $ConfigSigners)) {
        Assert-Protected $file $adminSids $writeMask 'the signed configuration and its trusted signers'
        Assert-Protected (Split-Path ([IO.Path]::GetFullPath($file))) $adminSids $writeMask 'the configuration directory'
        Assert-Ancestors (Split-Path ([IO.Path]::GetFullPath($file))) 'the configuration directory'
    }
    # The journal is the only location the service writes. No other non-administrative principal may write it, or read
    # it: an open reader handle can hold writer.lock or a segment and freeze recording and verification.
    Assert-Tree ([IO.Path]::GetFullPath($Journal)) ($adminSids + $serviceSid) 'the journal directory' $privateMask `
        'Only SYSTEM, Administrators, TrustedInstaller and NT SERVICE\WardbookAudit may read or write the journal; run queries from an elevated prompt.'
}
# The service reads the Security log as a member of the built-in group Event Log Readers (S-1-5-32-573): that log's
# access list grants read to the group, to SYSTEM and to Administrators, and to no service. Without the membership the
# service's security source fails with "EvtSubscribe failed (Windows error 5)" and the service is never healthy.
# The other logs the service reads grant read to service logons themselves (Install-Wardbook.ps1 gives the lists read
# on the test machine), so the membership adds the Security log and nothing else that this project knows of.
# This script only reads the group; it never adds or removes a member, for any action. Install-Wardbook.ps1 adds the
# member after the registration, when Windows has a name for the account, and Uninstall-Wardbook.ps1 removes it
# between Stop and Remove, while Windows still has one.
$logReadersSid = 'S-1-5-32-573'
# The SIDs of a local group's members, as in Install-Wardbook.ps1 (the reasons for ADSI are given there): the group is
# given by SID and Windows is asked for its localized name. Verified on the test machine (Windows 11 build 26300.9457)
# for a member without a name and for the registered service, and on a German Windows 11 for the registered service;
# UNVERIFIED (row 11.21): a member that is a domain or a Microsoft account.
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
# Is the service account a member? Register says which, and does not refuse a service that is not: the installer adds
# the membership after the registration, so at the registration of a fresh install the account is never a member yet.
# A group that cannot be read stays an error.
function Test-LogReader {
    try { $members = @(Get-GroupMemberSids $logReadersSid) }
    catch { throw "Refusing: the members of the group Event Log Readers ($logReadersSid) could not be read, so it is not known whether $identity ($serviceSid) is one: $($_.Exception.Message)" }
    Test-AnyOf $serviceSid $members
}
# What Register says of the membership, and what it says last. A registration is never started here, and it is made
# with the start type Manual: a service that is not a member yet must not be started by Windows at the next restart
# either (Microsoft: an auto-start service is started by the service control manager during system startup, a manual
# one when a process calls StartService; https://learn.microsoft.com/windows/win32/cimwin32prov/win32-service).
# Install-Wardbook.ps1 switches a registration that its own run made to Automatic after the membership, and no other;
# a registration made by hand stays Manual, and the last line says so, with the command, and says not to start a
# service that is not a member.
function Get-LogReaderStatement([bool]$member) {
    if ($member) { return "$identity is a member of the group Event Log Readers ($logReadersSid)." }
    "$identity ($serviceSid) is not yet a member of Event Log Readers ($logReadersSid): the installer adds the membership after registration; until then the service cannot read the Security log. If you register by hand, run Install-Wardbook.ps1 with -Upgrade afterwards and do not start the service before. Other logs are already readable by every service: the Application and System logs, Microsoft-Windows-PowerShell/Operational, and every log with Microsoft's default access list grant read to service logons. The membership adds read access only to logs whose own access list names Event Log Readers and not service logons; the Security log is the one known to this project. The Security log holds logons and, where that auditing is on, the command lines of processes: whoever takes over the service process can read it."
}
function Get-RegisteredStatement([bool]$member) {
    $manual = 'Registered with restart-on-failure actions and the start type Manual: Windows does not start it at a restart.'
    $rule = 'Install-Wardbook.ps1 switches the start type to Automatic only for a registration that its own run made; one made by hand stays Manual until you switch it'
    if ($member) { return "$manual ${rule}: Set-Service -Name WardbookAudit -StartupType Automatic. Start WardbookAudit when ready." }
    "$manual Do not start WardbookAudit yet: it is not a member of Event Log Readers (see above). $rule, after the membership: Set-Service -Name WardbookAudit -StartupType Automatic."
}
# The panel folder named by the signed [panel] table: the service writes snapshot.js there and the owner's normal
# account reads it. Checked only, like everything above; the service also checks it before its first write.
function Assert-PanelDirectory {
    # TOML keys are case-sensitive: the table is [panel] exactly (the installer uses the same pattern).
    $selected = @([IO.File]::ReadAllLines($Config) | Where-Object { Test-Pattern $_ '^\s*(\[\s*panel\s*\]|panel\s*=)' }).Count -gt 0
    if (-not $PanelDirectory) {
        if ($selected) { throw "Refusing: $Config selects a [panel] table; supply -PanelDirectory with its directory." }
        return
    }
    if (-not $selected) { throw "Refusing: -PanelDirectory was given but $Config has no [panel] table." }
    if (-not (Test-Pattern $PanelDirectory '^[A-Za-z]:\\.')) { throw 'Refusing: the panel directory must be an absolute local drive path.' }
    $panel = [IO.Path]::GetFullPath($PanelDirectory).TrimEnd('\')
    if (-not (Test-Path -LiteralPath $panel -PathType Container)) {
        throw "Refusing: the panel directory $panel does not exist. An administrator creates it; the service never does."
    }
    $journalPath = [IO.Path]::GetFullPath($Journal).TrimEnd('\')
    if ($panel.StartsWith($journalPath + '\', 'OrdinalIgnoreCase') -or $journalPath.StartsWith($panel + '\', 'OrdinalIgnoreCase') -or
        (Test-Same $panel $journalPath)) {
        throw 'Refusing: the panel directory and the journal must be separate directories.'
    }
    Assert-Tree $panel ($adminSids + $serviceSid) 'the panel directory' $writeMask `
        'Only SYSTEM, Administrators, TrustedInstaller and NT SERVICE\WardbookAudit may write the panel directory; the panel shows what it finds there.'
    # Users must be able to read the folder and the snapshot.js the service creates in it (inherited to files).
    $self = $false
    $files = $false
    foreach ($rule in (Get-Acl -LiteralPath $panel).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if (-not (Test-AnyOf $rule.IdentityReference.Value @('S-1-5-32-545', 'S-1-5-11'))) { continue }  # Users, Authenticated Users
        if (-not ([int]$rule.FileSystemRights -band (0x1 -bor 0x10000000 -bor [int]::MinValue))) { continue }  # ReadData, GENERIC_ALL, GENERIC_READ
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { throw "Refusing the panel directory: $panel denies Users read access." }
        if (-not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { $self = $true }
        if ($rule.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ObjectInherit) { $files = $true }
    }
    if (-not ($self -and $files)) {
        throw "Refusing the panel directory: Users cannot read $panel and the files created in it. Grant Users (OI)(CI)RX."
    }
}

$command = "$(Quote-LocalPath $Python) -I -B -m wardbook windows-service $(Quote-LocalPath $Journal) --config $(Quote-LocalPath $Config) --config-signers $(Quote-LocalPath $ConfigSigners)"
$service = Get-CimInstance Win32_Service -Filter "Name='WardbookAudit'"
if ($service -and (-not [string]::Equals([string]$service.PathName, $command, [StringComparison]::Ordinal) -or -not (Test-Same ([string]$service.StartName) $identity))) {
    throw 'The registered name belongs to a different service definition.'
}
if (-not (Test-Same $Action 'Register') -and -not $service) { Write-Output 'Service is absent.'; return }
if (Test-Same $Action 'Register') {
    foreach ($file in @($Python, $Config, ($Config + '.sig'), $ConfigSigners, [IO.Path]::Combine($Journal, 'identity.json'))) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing service input: $file" }
    }
    if (-not (Test-Same ([IO.Path]::GetFileName($Python)) 'python.exe')) { throw 'Expected a protected Python installation.' }
    Assert-ServiceInputs
    Write-Output 'Permission checks passed for the runtime, package, configuration, signers and journal.'
    Assert-PanelDirectory
    if ($PanelDirectory) { Write-Output 'Permission checks passed for the panel directory.' }
    $logReader = Test-LogReader
    Write-Output (Get-LogReaderStatement $logReader)
    # Only after the checks: an existing registration (for example after an upgrade onto a new base Python) is still
    # checked in full before it is reported as matching.
    if ($service) { Write-Output 'Matching service already registered.'; return }
}
if (-not $PSCmdlet.ShouldProcess($command, "$Action $name")) { return }
if ($RestorePointSequence -lt 0) { throw 'Supply the pre-change Windows restore point sequence.' }
$point = @(Get-ComputerRestorePoint | Where-Object { $_.SequenceNumber -eq $RestorePointSequence })
if ($point.Count -ne 1) { throw 'Named restore point is unavailable.' }
if (Test-Same $Action 'Register') {
    $result = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments @{
        Name=$name; DisplayName='Wardbook Audit'; PathName=$command; ServiceType=[byte]16
        ErrorControl=[byte]1; StartMode='Manual'; DesktopInteract=$false; StartName=$identity
    }
    if ($result.ReturnValue -ne 0) { throw "SCM registration returned $($result.ReturnValue)." }
    # Restart after a crash or a failed exit (nonzero exit code): 1 min, 1 min, then 5 min; reset after a day.
    # https://learn.microsoft.com/windows-server/administration/windows-commands/sc-failure
    $sc = [IO.Path]::Combine($system32, 'sc.exe')
    $result = Invoke-Native $sc @('failure', $name, 'reset=', '86400', 'actions=', 'restart/60000/restart/60000/restart/300000')
    if ($result.ExitCode -ne 0) { throw "sc.exe failure returned $($result.ExitCode); the service is registered without restart actions. $($result.Output)" }
    $result = Invoke-Native $sc @('failureflag', $name, '1')
    if ($result.ExitCode -ne 0) { throw "sc.exe failureflag returned $($result.ExitCode); restart applies to crashes only. $($result.Output)" }
    Write-Output (Get-RegisteredStatement $logReader)
} else {
    if (-not [string]::Equals([string]$service.State, 'Stopped', [StringComparison]::Ordinal)) {
        Stop-Service -Name $name -ErrorAction Stop
        (Get-Service -Name $name).WaitForStatus('Stopped', [TimeSpan]::FromMinutes(2))
    }
    if (Test-Same $Action 'Stop') { Write-Output 'WardbookAudit is stopped. Its registration is kept.'; return }
    $result = Invoke-CimMethod -InputObject $service -MethodName Delete
    if ($result.ReturnValue -ne 0) { throw "SCM removal returned $($result.ReturnValue)." }
    Write-Output 'Removed WardbookAudit registration. Journal and private data retained.'
}
