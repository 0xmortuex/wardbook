"""The desktop notifier's sign-in task (package P8b): how the installer makes, checks and replaces it and how both
scripts remove it.

No test here reaches Task Scheduler, WMI or a process: the functions are taken from the scripts' parsed text and run
beside stand-ins for every command that would (STAND_INS), and the harness stops if one of them is not a stand-in.
What only real Windows can show (the form of an exported definition, the sign-in, the restart) is in
integration/windows-vm/VM-CHECKLIST.md, stage 11.
"""
import functools
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ElementTree

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = ROOT / "deploy" / "windows"
INSTALLER, UNINSTALLER = WINDOWS / "Install-Wardbook.ps1", WINDOWS / "Uninstall-Wardbook.ps1"
SYSTEM_KEYGEN = Path(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe")
SID, OTHER = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
ITEM = "scheduled-task:\\Wardbook Notifier"


def shared(path):
    """The part about the task that both scripts carry."""
    found = re.search(r"^\$TaskName = .*?^# End of the part that is the same in both scripts\.$",
                      path.read_text(encoding="utf-8"), re.MULTILINE | re.DOTALL)
    return found.group(0) if found else ""


def one(text, pattern):
    found = re.findall(pattern, text, re.MULTILINE | re.DOTALL)
    if len(found) != 1:
        raise AssertionError(f"{len(found)} matches for {pattern}")
    return found[0]


STAND_INS = r"""
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$log = New-Object 'System.Collections.Generic.List[string]'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:WARDBOOK_SCRIPT, [ref]$null, [ref]$null)
$start = $ast.Extent.Text.IndexOf('$TaskName = ')
$end = $ast.Extent.Text.IndexOf('# End of the part that is the same in both scripts.')
if ($start -lt 0 -or $end -lt $start) { throw 'the shared part is missing' }
. ([scriptblock]::Create($ast.Extent.Text.Substring($start, $end - $start)))
foreach ($wanted in $env:WARDBOOK_FUNCTIONS.Split(',')) {
    $f = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $wanted }, $true))
    if ($f.Count -ne 1) { throw $wanted + ' found ' + $f.Count + ' times' }
    . ([scriptblock]::Create($f[0].Extent.Text)) }
$NotifierExe = 'D:\Lab & Co\code\venv\Scripts\pythonw.exe'
$PanelDirectory = 'D:\Lab & Co\panel'
$sid = 'S-1-5-21-1-2-3-1001'
function Write-Step([string]$Text) { $log.Add('step ' + $Text) }
function Add-RecordItem([string]$Kind, [string]$Path) { $log.Add('record ' + $Kind + ' ' + $Path) }
function Remove-RecordItem([string]$Path) { $log.Add('unrecord ' + $Path) }
function Get-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName)
    if ($script:broken) { throw 'stand-in: Task Scheduler does not answer' }
    if ($null -eq $script:xml) {
        $e = New-Object Management.Automation.ErrorRecord -ArgumentList (New-Object Exception -ArgumentList 'stand-in: none'), 'x', 'ObjectNotFound', $null
        $PSCmdlet.ThrowTerminatingError($e) }
    [pscustomobject]@{ TaskPath = $TaskPath; TaskName = $TaskName; State = $script:state } }
function Export-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName) $script:xml }
function Register-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName, [string]$Xml)
    $log.Add('register ' + $TaskPath + $TaskName)
    if ($script:refuse) { throw 'stand-in: access is denied' }
    $script:xml = & $script:rewrite $Xml
    if ($script:late) { if ($script:late -eq 'blind') { $script:broken = $true }; throw 'stand-in: the answer was lost' }
    'an object' }
function Disable-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName)
    $log.Add('disable ' + $TaskPath + $TaskName); 'an object' }
function Enable-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName)
    $log.Add('enable ' + $TaskPath + $TaskName); 'an object' }
# Stops what runs, as Windows does, also an instance started after the state was read; one that lingers ends later.
function Stop-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName)
    $log.Add('stop ' + $TaskPath + $TaskName)
    if ($script:stopRefused) { throw 'stand-in: the stop was refused' }
    if (-not $script:linger) { $script:processes = @() }; 'an object' }
function Unregister-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName, [switch]$Confirm)
    $log.Add('unregister ' + $TaskPath + $TaskName + ' confirm=' + [bool]$Confirm)
    if (-not $script:stuck) { $script:xml = $null } }
function Get-CimInstance { param([string]$ClassName, [string]$Filter) $log.Add('query ' + $ClassName); $script:processes }
function Start-Sleep { param([int]$Milliseconds) if ($script:linger) { $script:processes = @() } }
foreach ($wanted in @('Get-ScheduledTask', 'Export-ScheduledTask', 'Register-ScheduledTask', 'Stop-ScheduledTask', 'Disable-ScheduledTask',
                      'Enable-ScheduledTask', 'Unregister-ScheduledTask', 'Get-CimInstance', 'Start-Sleep')) {
    if ([string](Get-Command $wanted).CommandType -ne 'Function') { throw $wanted + ' is not a stand-in' } }
$own = New-NotifierTaskXml $sid $true
function Invoke-Case { [CmdletBinding(SupportsShouldProcess)] param([string]$Run) & $Run }
function Show([string]$Title, [string]$Run, $Xml = $null, [string]$State = 'Ready', [scriptblock]$Rewrite = { param($x) $x }, [switch]$Refuse,
              [switch]$Stuck, [switch]$Broken, [switch]$WhatIf, [switch]$Decline, [object[]]$Processes = @(), [string]$Late = '', [switch]$Linger, [switch]$StopRefused) {
    $script:late = $Late; $script:linger = [bool]$Linger; $script:stopRefused = [bool]$StopRefused
    $script:xml = $Xml; $script:state = $State; $script:rewrite = $Rewrite; $script:refuse = [bool]$Refuse; $script:stuck = [bool]$Stuck
    $script:broken = [bool]$Broken; $script:processes = $Processes; $script:Preview = [bool]$WhatIf
    $log.Clear()
    try { $out = $(if ($WhatIf -or $Decline) { Invoke-Case -Run $Run -WhatIf } else { Invoke-Case -Run $Run }); $end = 'ok ' + (@($out) -join '|') } catch { $end = 'threw ' + $_.Exception.Message }
    Write-Host ('== ' + $Title)
    foreach ($line in $log) { Write-Host $line }
    Write-Host ('there ' + ($null -ne $script:xml))
    Write-Host ('end ' + $end.Replace("`n", ' ')) }
"""
CASES = STAND_INS + r"""
$notifier = [pscustomobject]@{ ProcessId = 77; ExecutablePath = $NotifierExe }
$other = [pscustomobject]@{ ProcessId = 78; ExecutablePath = 'D:\Elsewhere\pythonw.exe' }
Show 'remove running' 'Remove-NotifierTask' $own 'Running' -Processes @($notifier, $other)
Show 'remove lingering' 'Remove-NotifierTask' $own -Processes @($notifier) -Linger
# The task was read as Ready, and its one-minute repeat started the notifier before the removal (job 2230).
Show 'remove starting' 'Remove-NotifierTask' $own -Processes @($notifier)
Show 'remove stop refused' 'Remove-NotifierTask' $own -StopRefused
Show 'remove disabled, stop refused' 'Remove-NotifierTask' (New-NotifierTaskXml $sid $false) 'Disabled' -StopRefused
Show 'remove ready' 'Remove-NotifierTask' $own
Show 'remove absent' 'Remove-NotifierTask'
Show 'remove disabled' 'Remove-NotifierTask' (New-NotifierTaskXml $sid $false) 'Disabled'
Show 'remove preview' 'Remove-NotifierTask' $own -WhatIf
Show 'remove declined' 'Remove-NotifierTask' $own -Decline
Show 'remove stuck' 'Remove-NotifierTask' $own -Stuck
Show 'remove broken' 'Remove-NotifierTask' $own -Broken
function Judge { $t = Read-NotifierTask; $log.Add('sid ' + $t.Sid + ' enabled ' + $t.Enabled); foreach ($d in $t.Differences) { $log.Add('differs ' + $d) }; Assert-OwnNotifierTask $t }
# What Windows may do to a definition: more registration facts, defaults spelled out or left out, names for SIDs.
$windows = { param($x) $x.Replace('<RegistrationInfo>', '<RegistrationInfo><Author>LAB\admin</Author><URI>\Wardbook Notifier</URI>').Replace(
    '<Settings>', '<Settings><Hidden>false</Hidden><Priority>7</Priority><IdleSettings><StopOnIdleEnd>true</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>').Replace(
    '<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>', '').Replace('<RunLevel>LeastPrivilege</RunLevel>', '').Replace(
    '<StopAtDurationEnd>false</StopAtDurationEnd>', '').Replace('LogonTrigger><Enabled>true</Enabled>', 'LogonTrigger>') }
Show 'judge as Windows gives it' 'Judge' (& $windows $own)
Show 'judge disabled' 'Judge' (New-NotifierTaskXml $sid $false)
$changes = [ordered]@{
    'command' = @('pythonw.exe</Command>', 'python.exe</Command>')
    'argument' = @('-I -B', '-i -B')
    'feed' = @('Co\panel', 'Co\other')
    'highest' = @('LeastPrivilege', 'HighestAvailable')
    'password' = @('InteractiveToken', 'Password')
    'battery' = @('<StopIfGoingOnBatteries>false', '<StopIfGoingOnBatteries>true')
    'limit' = @('PT0S', 'PT72H')
    'second action' = @('</Exec></Actions>', '</Exec><Exec><Command>D:\x.exe</Command></Exec></Actions>')
    'second trigger' = @('</Triggers>', '<BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>')
    'workdir' = @('</Exec></Actions>', '<WorkingDirectory>D:\x</WorkingDirectory></Exec></Actions>')
    'system' = @('S-1-5-21-1-2-3-1001', 'S-1-5-18')
    'trigger of another' = @('</Repetition><UserId>S-1-5-21-1-2-3-1001', '</Repetition><UserId>S-1-5-21-1-2-3-1002')
    'any user' = @('<UserId>S-1-5-21-1-2-3-1001</UserId></LogonTrigger>', '</LogonTrigger>')
    'odd text' = @('Co\panel', ('Co\' + [char]0x202E + 'x')) }
foreach ($name in $changes.Keys) {
    $changed = $own.Replace($changes[$name][0], $changes[$name][1])
    if ($changed -ceq $own) { throw 'nothing changed in ' + $name }
    Show ('judge ' + $name) 'Judge' $changed
    Show ('remove ' + $name) 'Remove-NotifierTask' $changed 'Running' }
"""
INSTALL_CASES = STAND_INS + r"""
$NotifierExe = $env:WARDBOOK_SCRIPT   # any file that exists stands in for the program
function Add-It { Add-NotifierTask $sid $true }
function Add-Disabled { Add-NotifierTask $sid $false; $log.Add('enabled ' + (Read-NotifierTask).Enabled) }
Show 'add' 'Add-It'
Show 'add disabled' 'Add-Disabled'
Show 'add preview' 'Add-It' -WhatIf
Show 'add declined' 'Add-It' -Decline
Show 'add over another' 'Add-It' '<Task/>'
Show 'add refused' 'Add-It' -Refuse
Show 'add elevated' 'Add-It' -Rewrite { param($x) $x.Replace('LeastPrivilege', 'HighestAvailable') }
Show 'add other account' 'Add-It' -Rewrite { param($x) $x.Replace('-1001', '-1002') }
Show 'add came back disabled' 'Add-It' -Rewrite { New-NotifierTaskXml $sid $false }
Show 'add late error' 'Add-It' -Late 'yes'
Show 'add late error, another task' 'Add-It' -Late 'yes' -Rewrite { param($x) $x.Replace('-1001', '-1002') }
Show 'add late error, unreadable' 'Add-It' -Late 'blind'
Show 'add stuck' 'Add-It' -Stuck -Rewrite { param($x) $x.Replace('LeastPrivilege', 'HighestAvailable') }
$NotifierExe = 'D:\Lab\missing\pythonw.exe'
Show 'add without program' 'Add-It'
"""
ACCOUNT_CASES = STAND_INS + r"""
$Python = 'P'; $Source = 'S'; $ConfigFile = 'C'; $SignersFile = 'K'
function Invoke-Native([string]$FilePath, [string[]]$Arguments) { $script:answer }
function Get-CimInstance { param([string]$ClassName, [string]$Filter) $log.Add('query ' + $ClassName + ' ' + $Filter); $script:accounts }
function Ask([string]$Title, [string]$Output, [int]$Exit = 0, [object[]]$Accounts = @([pscustomobject]@{ SID = 'S-1-5-21-1-2-3-1001' })) {
    $script:answer = [pscustomobject]@{ ExitCode = $Exit; Output = $Output; Errors = 'stand-in: bad signature' }; $script:accounts = $Accounts
    Show $Title 'Read-NotifierAccount' }
$good = '{"owner": "owner", "directory": "d:\\lab & co\\panel\\"}'
Ask 'account' $good
Ask 'account not named' '{"owner": "", "directory": ""}'
Ask 'account bad signature' '' 1
Ask 'account other folder' '{"owner": "owner", "directory": "D:\\other"}'
Ask 'account unknown' $good 0 @()
$NotifierExe = 'D:\100%\pythonw.exe'
Ask 'account percent' $good
"""


@functools.lru_cache(maxsize=None)
def run(script, command, functions):
    powershell = shutil.which("powershell")
    if powershell is None:
        raise AssertionError("powershell.exe not found on PATH")
    # PSModulePath is not passed on: one from PowerShell 7 breaks module loading in Windows PowerShell 5.1.
    env = {key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}
    env.update(WARDBOOK_SCRIPT=str(script), WARDBOOK_FUNCTIONS=functions)
    with tempfile.TemporaryDirectory() as temp:
        harness = Path(temp, "cases.ps1")  # longer than a command line may be
        harness.write_text(command, encoding="utf-8-sig")
        result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(harness)],
                                capture_output=True, text=True, env=env, timeout=180)
    if result.returncode != 0 or result.stderr.strip():
        raise AssertionError(result.stdout + result.stderr)
    found, title = {}, None
    for line in result.stdout.splitlines():
        if line.startswith("== "):
            title = line[3:]
            found[title] = []
        elif title is not None and line.strip() and not line.startswith("What if:"):
            found[title].append(line.strip())
    return found


HELPERS = "Test-Same,Test-Exact,Test-Pattern"


@unittest.skipUnless(os.name == "nt", "Windows PowerShell 5.1 is only available on Windows")
class SignInTask(unittest.TestCase):
    maxDiff = None

    def removal(self, title):
        """The case in both scripts, which must agree."""
        first, second = (run(script, CASES, HELPERS)[title] for script in (INSTALLER, UNINSTALLER))
        self.assertEqual(first, second)
        return first

    def install(self, title):
        return run(INSTALLER, INSTALL_CASES, HELPERS + ",Add-NotifierTask")[title]

    def untouched(self, lines):
        self.assertFalse([line for line in lines if line.startswith(("stop", "unregister", "register"))], lines)
        self.assertIn("there True", lines)

    def test_the_running_notifier_is_stopped_then_the_task_removed_and_read_back(self):
        lines = self.removal("remove running")
        self.assertEqual(lines, ["step Stop the notifier and remove its sign-in task: \\Wardbook Notifier",
                                 "disable \\Wardbook Notifier", "stop \\Wardbook Notifier",
                                 "unregister \\Wardbook Notifier confirm=False",
                                 "step Read back: the scheduled task \\Wardbook Notifier is gone.",
                                 "query Win32_Process", "there False", "end ok True"])
        # Whatever state was read: it is disabled first and stopped, so no instance starts or stays after the removal.
        for title in ("remove ready", "remove disabled", "remove starting"):
            with self.subTest(title):
                lines = self.removal(title)
                self.assertEqual(lines[1:3], ["disable \\Wardbook Notifier", "stop \\Wardbook Notifier"])
                self.assertEqual(lines[-3:], ["query Win32_Process", "there False", "end ok True"])
        self.assertEqual(self.removal("remove absent")[-1], "end ok True")
        # One that still runs after the task is gone is waited for.
        self.assertEqual(self.removal("remove lingering")[-4:], ["query Win32_Process"] * 2 + ["there False", "end ok True"])

    def test_preview_and_a_declined_question_remove_nothing(self):
        self.assertEqual(self.removal("remove preview"), ["there True", "end ok True"])
        self.assertEqual(self.removal("remove declined"), ["there True", "end ok False"])

    def test_a_task_that_stays_and_a_scheduler_that_fails_are_errors(self):
        lines = self.removal("remove stuck")
        self.assertIn("enable \\Wardbook Notifier", lines)  # it stays, as enabled as it was
        self.assertEqual(lines[-1], "end threw The scheduled task \\Wardbook Notifier is still there after its removal.")
        lines = self.removal("remove stop refused")
        self.assertEqual(lines[1:], ["disable \\Wardbook Notifier", "stop \\Wardbook Notifier", "enable \\Wardbook Notifier",
                                     "there True", "end threw stand-in: the stop was refused"])
        lines = self.removal("remove disabled, stop refused")  # disabled by its owner: stays disabled
        self.assertEqual(lines[1:], ["disable \\Wardbook Notifier", "stop \\Wardbook Notifier",
                                     "there True", "end threw stand-in: the stop was refused"])
        lines = self.removal("remove broken")
        self.untouched(lines)
        self.assertEqual(lines[-1], "end threw stand-in: Task Scheduler does not answer")  # never taken for "absent"

    def test_the_definition_as_windows_may_give_it_back_is_the_own_one(self):
        self.assertEqual(self.removal("judge as Windows gives it"), [f"sid {SID} enabled True", "there True", "end ok"])
        self.assertEqual(self.removal("judge disabled"), [f"sid {SID} enabled False", "there True", "end ok"])

    def test_a_task_that_is_not_the_own_one_is_named_and_left_alone(self):
        for title, part in (("command", "/Actions/Exec/Command is '"), ("argument", "/Actions/Exec/Arguments is '-i -B"),
                            ("feed", "/Actions/Exec/Arguments is '"), ("highest", "/Principals/Principal/RunLevel is 'HighestAvailable'"),
                            ("password", "/Principals/Principal/LogonType is 'Password'"),
                            ("battery", "/Settings/StopIfGoingOnBatteries is 'true'"), ("limit", "/Settings/ExecutionTimeLimit is 'PT72H'"),
                            ("second action", "/Actions/Exec[2]/Command is 'D:\\x.exe', not '(absent)'"),
                            ("second trigger", "/Triggers/BootTrigger/Enabled is 'true'"),
                            ("workdir", "/Actions/Exec/WorkingDirectory is 'D:\\x'"), ("system", "/Principals/Principal/UserId is not a local user account"),
                            ("trigger of another", f"/Triggers/LogonTrigger/UserId is '{OTHER}', not '{SID}'"),
                            ("any user", "/Triggers/LogonTrigger/UserId is '(absent)'"), ("odd text", "Co\\?x")):
            with self.subTest(title):
                judged = [line for line in self.removal("judge " + title) if line.startswith("differs ")]
                self.assertEqual(len(judged), 1, judged)
                self.assertIn(part, judged[0])
                lines = self.removal("remove " + title)
                self.untouched(lines)
                self.assertTrue(lines[-1].startswith("end threw Refusing: the scheduled task \\Wardbook Notifier is not as wardbook made it: "), lines)
                self.assertIn(judged[0].removeprefix("differs "), lines[-1])

    def test_the_task_is_recorded_registered_and_read_back(self):
        lines = self.install("add")
        self.assertEqual([line.split(" ", 1)[0] for line in lines], ["step", "record", "register", "step", "there", "end"])
        self.assertEqual(lines[1], "record scheduled-task " + ITEM)
        self.assertTrue(lines[3].startswith("step Read back: "), lines)
        self.assertIn("enabled False", self.install("add disabled"))

    def test_preview_and_a_declined_question_register_nothing(self):
        self.assertEqual(self.install("add preview"), ["there False", "end ok"])
        self.assertEqual(self.install("add declined"), ["step The notifier's sign-in task was NOT registered (declined).", "there False", "end ok"])

    def test_a_task_that_appeared_meanwhile_is_not_replaced(self):
        lines = self.install("add over another")
        self.untouched(lines)
        self.assertEqual(lines[-1], "end threw Refusing: a scheduled task \\Wardbook Notifier appeared after the checks of this run. It was not changed.")

    def test_a_failed_registration_leaves_no_record(self):
        lines = self.install("add refused")
        self.assertIn("unrecord " + ITEM, lines)
        self.assertFalse([line for line in lines if line.startswith("unregister")], lines)
        self.assertEqual(lines[-2:], ["there False", "end threw stand-in: access is denied This run made no task."])

    def test_an_error_after_the_task_was_made_leaves_no_task_without_a_record(self):
        lines = self.install("add late error")
        self.assertIn("unregister \\Wardbook Notifier confirm=False", lines)
        self.assertIn("unrecord " + ITEM, lines)
        self.assertEqual(lines[-2:], ["there False", "end threw stand-in: the answer was lost The task was removed again."])
        lines = self.install("add late error, another task")  # not what this run wrote: left alone, not recorded
        self.assertFalse([line for line in lines if line.startswith("unregister")], lines)
        self.assertIn("unrecord " + ITEM, lines)
        self.assertEqual(lines[-2], "there True")
        lines = self.install("add late error, unreadable")  # not known: the record keeps naming it
        self.assertNotIn("unrecord " + ITEM, lines)
        self.assertIn("could not be read: stand-in: Task Scheduler does not answer The install record still names it.", lines[-1])

    def test_a_task_that_reads_back_differently_is_removed_again_and_reported(self):
        for title, part in (("add elevated", "/Principals/Principal/RunLevel is 'HighestAvailable', not 'LeastPrivilege'"),
                            ("add other account", f"its account is {OTHER}, not {SID}"), ("add came back disabled", "enabled is False, not True")):
            with self.subTest(title):
                lines = self.install(title)
                self.assertIn("unregister \\Wardbook Notifier confirm=False", lines)
                self.assertIn("unrecord " + ITEM, lines)
                self.assertEqual(lines[-2], "there False")
                self.assertIn(part, lines[-1])
                self.assertTrue(lines[-1].endswith("The task was removed again."), lines)
        lines = self.install("add stuck")  # the removal fails too: both are said, and the record keeps the task
        self.assertNotIn("unrecord " + ITEM, lines)
        self.assertIn("reads back differently", lines[-1])
        self.assertIn("Removing it again failed too: ", lines[-1])

    def test_no_task_without_the_program(self):
        lines = self.install("add without program")
        self.assertEqual(lines, ["there False", "end threw D:\\Lab\\missing\\pythonw.exe is missing, so the notifier's sign-in task is not registered."])

    def test_the_account_comes_from_the_configuration_and_must_be_a_local_one(self):
        found = run(INSTALLER, ACCOUNT_CASES, HELPERS + ",Read-NotifierAccount")
        self.assertEqual(found["account"], ["query Win32_UserAccount LocalAccount=TRUE AND Name='owner'", "there False", "end ok " + SID])
        self.assertEqual(found["account not named"][-1], "end ok")
        for title, part in (("bad signature", "was not accepted (exit code 1)"), ("other folder", "the notifier would read the wrong folder"),
                            ("unknown", "is not a local user account of this computer"), ("percent", "cannot carry safely")):
            with self.subTest(title):
                self.assertTrue(found["account " + title][-1].startswith("end threw Refusing: "), found["account " + title])
                self.assertIn(part, found["account " + title][-1])

    def test_the_definition_is_the_intended_one(self):
        # Read from the script's own function, by another XML reader.
        text = run_xml()
        task = ElementTree.fromstring(text.split("?>", 1)[1])
        principal = task.find(f"{NS}Principals/{NS}Principal")
        self.assertEqual({child.tag.removeprefix(NS): child.text for child in principal},
                         {"UserId": SID, "LogonType": "InteractiveToken", "RunLevel": "LeastPrivilege"})
        triggers = list(task.find(f"{NS}Triggers"))
        self.assertEqual([trigger.tag.removeprefix(NS) for trigger in triggers], ["RegistrationTrigger", "LogonTrigger"])
        self.assertEqual(triggers[1].findtext(f"{NS}UserId"), SID)
        for trigger in triggers:  # the restart: every minute, without an end
            self.assertEqual(trigger.findtext(f"{NS}Repetition/{NS}Interval"), "PT1M")
            self.assertIsNone(trigger.find(f"{NS}Repetition/{NS}Duration"))
        self.assertEqual({child.tag.removeprefix(NS): child.text for child in task.find(f"{NS}Settings")},
                         {"MultipleInstancesPolicy": "IgnoreNew", "DisallowStartIfOnBatteries": "false",
                          "StopIfGoingOnBatteries": "false", "Enabled": "true", "ExecutionTimeLimit": "PT0S"})
        actions = list(task.find(f"{NS}Actions"))
        self.assertEqual([[child.text for child in action] for action in actions],
                         [["D:\\Lab & Co\\code\\venv\\Scripts\\pythonw.exe", '-I -B -m wardbook notifier --feed "D:\\Lab & Co\\panel"']])


@functools.lru_cache(maxsize=None)
def run_xml():
    command = STAND_INS + "function Write-Own { $log.Add($own.Replace(\"`r\", '').Replace(\"`n\", ' ')) }\nShow 'xml' 'Write-Own'\n"
    return run(INSTALLER, command, HELPERS)["xml"][0]


class ScriptText(unittest.TestCase):
    def setUp(self):
        self.installer, self.uninstaller = (path.read_text(encoding="utf-8") for path in (INSTALLER, UNINSTALLER))

    def test_both_scripts_carry_the_same_part(self):
        self.assertTrue(shared(INSTALLER))
        self.assertEqual(shared(INSTALLER), shared(UNINSTALLER))

    def test_the_scheduler_is_reached_only_by_these_cmdlets_and_never_with_force(self):
        for text in (self.installer, self.uninstaller):
            self.assertIn("'CimCmdlets', 'ScheduledTasks')", text)  # loaded by full path with the others
            self.assertNotRegex(text, r"(?i)schtasks|Schedule\.Service")
            calls = [line for line in text.splitlines() if re.search(r"\b(Register|Set|Enable|Disable|Start)-ScheduledTask\b", line)
                     and not line.lstrip().startswith("#")]
            # Disable and Enable only in the shared removal (disabled before it, enabled again if the task stays).
            self.assertEqual(len(calls), 3 if text is self.installer else 2, calls)
            self.assertFalse([call for call in calls if "-Force" in call], calls)

    def test_installer_order(self):
        marks = ["Assert-OwnNotifierTask $TaskNow", "Write-Step 'All checks passed.'", "    if ($TaskNow) {\n        if (-not (Remove-NotifierTask))",
                 "    # Virtual environment, built beside the live one", "    Complete-ServiceSetup (", "    elseif ($TaskSid) { Add-NotifierTask $TaskSid $TaskEnabled",
                 "$Record.state = 'complete'"]
        places = [self.installer.index(mark) for mark in marks]
        self.assertEqual(places, sorted(places))
        self.assertIn("is not in an install record of wardbook. Nothing was changed.", self.installer)

    def test_a_declined_registration_is_said_at_the_end(self):
        # Only a recorded task counts as made; the closing lines, after "Done", name a missing one and how to get it.
        self.assertIn("$TaskEnabled; if (Test-Recorded $TaskItem) { $TaskRemoved = $false } }", self.installer)
        end = self.installer[self.installer.index('Write-Step "Done. Install record:'):]
        self.assertRegex(end, r"if \(\$TaskSid -and -not \(Test-Recorded \$TaskItem\)\) \{ Write-Step .*NOT registered \(\$\(if \(\$ServiceThere\) \{ 'declined' \} else \{ 'the service is not registered' \}\)\).*-Upgrade")

    def test_no_task_without_the_service(self):
        # The notifier shows only what the service writes: a declined registration makes no task (preview aside).
        self.assertIn("    $ServiceThere = $registered -or [bool]$service\n    if ($TaskSid -and -not $ServiceThere -and -not $Preview) { Write-Step \"The notifier's sign-in task was NOT "
                      "registered: the service is not registered.\" }\n    elseif ($TaskSid) { Add-NotifierTask", self.installer)

    def test_uninstaller_order(self):
        marks = ["Assert-OwnNotifierTask $TaskNow", "Write-Step 'Will remove:'", "if (-not (Remove-NotifierTask))",
                 "Remove-FromRecord $TaskItem", "$goOn = Remove-ServiceAndMembership", "foreach ($item in $shortcutItems)"]
        places = [self.uninstaller.index(mark) for mark in marks]
        self.assertEqual(places, sorted(places))
        self.assertIn("the record names an unknown scheduled task", self.uninstaller)
        # A removal declined after that, of the membership or the registration, ends the run: it says the task is gone.
        ended = one(self.uninstaller, r"^    if \(-not \$goOn\) \{\n.*?^    \}$")
        self.assertIn("if ($TaskNow -and $taskItems.Count -gt 0) { Write-Step \"  Removed before that, in this run: the notifier's sign-in task", ended)

    def test_the_uninstaller_knows_the_files_the_service_writes(self):
        from wardbook import notices, snapshot
        body = one(self.uninstaller, r"^function Test-ServiceFile.*?^\}")
        for name in (notices.NAME, snapshot.NAME):
            self.assertIn(f"'{name}'", body)
            self.assertIn(Path(name).stem, one(body, r"\\\.\(([^)]*)\)-").split("|"))

    @unittest.skipUnless(SYSTEM_KEYGEN.is_file(), "Windows' own OpenSSH required")
    def test_the_configuration_is_read_as_the_installer_reads_it(self):
        code = one(self.installer, r'\$code = "([^"\n]*)"')
        with tempfile.TemporaryDirectory() as temp:
            cfg, key, signers = (Path(temp, name) for name in ("wardbook.toml", "key", "allowed_signers"))
            base = (ROOT / "wardbook.toml").read_bytes()
            self.assertIn(b'profile = "fixture"', base)
            cfg.write_bytes(base.replace(b'profile = "fixture"', b'profile = "windows"')
                            + b"\n[panel]\ndirectory = 'D:\\Lab\\panel'\ninterval_seconds = 10\nowner_account = 'J\xc3\xb6rg'\n")
            subprocess.run([SYSTEM_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", key], check=True, capture_output=True)
            signers.write_text("wardbook-owner " + key.with_suffix(".pub").read_text(), encoding="ascii")
            subprocess.run([SYSTEM_KEYGEN, "-Y", "sign", "-f", key, "-n", "wardbook-config-v1", cfg], check=True, capture_output=True)
            command = [sys.executable, "-I", "-S", "-B", "-c", code, str(ROOT), str(cfg), str(signers)]
            # The environment the installer gives its children (Invoke-Native), not this test's own.
            block = one(self.installer, r"^\$ChildEnvironment = \[ordered\]@\{\n(.*?)^\}")
            known = {"SystemRoot": os.environ["SystemRoot"], "windir": os.environ["SystemRoot"],
                     "SystemDrive": os.environ["SystemRoot"][:2], "ComSpec": os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe"),
                     "PATH": os.path.join(os.environ["SystemRoot"], "System32") + ";" + os.environ["SystemRoot"],
                     "ProgramData": os.environ["ProgramData"]}
            names = re.findall(r"(\w+) = ", block)
            # The values given below are the installer's own expressions; ProgramData from Windows, not the caller.
            self.assertIn("ProgramData = [Environment]::GetFolderPath('CommonApplicationData')\n", block)
            self.assertIn('PATH = "$System32;$WindowsDir"', block)
            self.assertTrue(set(names) <= set(known), names)
            child = {name: known[name] for name in names}
            result = subprocess.run(command, capture_output=True, text=True, timeout=60, env=child)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stdout.isascii())
            self.assertEqual(json.loads(result.stdout), {"owner": "J\xf6rg", "directory": "D:\\Lab\\panel"})
            cfg.write_bytes(cfg.read_bytes().replace(b"Lab", b"Lax"))
            self.assertNotEqual(subprocess.run(command, capture_output=True, text=True, timeout=60, env=child).returncode, 0)


if __name__ == "__main__":
    unittest.main()
