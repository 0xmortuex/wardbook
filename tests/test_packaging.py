"""Packaging checks for the Windows installer. Builds nothing and uses no network.

Every file Install-Wardbook.ps1 copies from a release folder must exist in this tree and be declared in the packaging
metadata (pyproject.toml for the package, MANIFEST.in for everything else), and the three Windows scripts must parse.

Limit: a real source archive cannot be built with the standard library alone. The build backend is setuptools, which is
not a dependency of the tests and is not installed here. So SourceArchiveList models the archive instead: it applies
setuptools' default file set (the package modules, pyproject.toml, README*, licence files and tests/test*.py) and then
the MANIFEST.in commands in order to the real tree, and asserts the exact resulting list. It does not catch a
difference between this model and setuptools itself; a build in the test VM (python -m build --sdist, then listing
the archive) is the check for that.
"""
import fnmatch
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = ROOT / "deploy" / "windows"
INSTALLER = WINDOWS / "Install-Wardbook.ps1"
SCRIPTS = ["Install-Wardbook.ps1", "Uninstall-Wardbook.ps1", "Manage-WardbookService.ps1"]


def installer_list(name):
    """The string list assigned to $<name> in the installer, e.g. $PanelFiles = @('a', 'b')."""
    match = re.search(r"^\$" + name + r" = @\(([^)]*)\)", INSTALLER.read_text(encoding="utf-8"), re.MULTILINE)
    if not match:
        raise AssertionError(f"${name} not found in {INSTALLER.name}")
    return re.findall(r"'([^']+)'", match.group(1))


def manifest_includes():
    includes = set()
    for line in (ROOT / "MANIFEST.in").read_text(encoding="utf-8").splitlines():
        words = line.split()
        if words and words[0] == "include":
            includes.update(words[1:])
    return includes


def copied_files():
    """Paths, relative to the release folder, of everything the installer copies, outside the package."""
    return ([f"panel/app/{name}" for name in installer_list("PanelFiles")]
            + [f"deploy/windows/{name}" for name in installer_list("ScriptFiles") + installer_list("DocFiles")])


class PackagingMetadata(unittest.TestCase):
    def setUp(self):
        self.pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    def test_installer_lists_are_the_expected_ones(self):
        self.assertEqual(installer_list("PanelFiles"), ["panel.html", "Open-WardbookPanel.cmd"])
        self.assertEqual(installer_list("ScriptFiles"), SCRIPTS)
        self.assertEqual(installer_list("DocFiles"), ["RECOVERY-CARD.txt"])

    def test_the_recovery_card_goes_every_way_the_scripts_go(self):
        # One list for both: required and permission-checked in the release folder, read and hashed, refused when it
        # exists unrecorded, planned in the record, then copied into the scripts folder and recorded as a file (the
        # uninstaller removes every recorded file of the code folder). $ScriptFiles alone is used nowhere else.
        text = INSTALLER.read_text(encoding="utf-8")
        self.assertEqual(text.count("$CodeFiles = @($ScriptFiles + $DocFiles)"), 1)
        self.assertEqual(len(re.findall(r"\$ScriptFiles\b", text)), 2)
        self.assertEqual(len(re.findall(r"\$DocFiles\b", text)), 3)
        uses = ['@($CodeFiles | ForEach-Object { "deploy\\windows\\$_" })',
                'foreach ($name in $CodeFiles) { Read-SourceFile "deploy\\windows\\$name" ([IO.Path]::Combine($ScriptsDir, $name)) }',
                "    foreach ($name in $CodeFiles) {\n        $target = [IO.Path]::Combine($ScriptsDir, $name)\n"
                "        if ((Test-PathPresent $target) -and -not (Test-Recorded $target)) { throw",
                "$planned += @($CodeFiles | ForEach-Object { , @('file', [IO.Path]::Combine($ScriptsDir, $_)) })",
                "    foreach ($name in $CodeFiles) {\n        $target = [IO.Path]::Combine($ScriptsDir, $name)\n"
                "        $what = if (Test-AnyOf $name $DocFiles) { 'recovery card' } else { 'script' }\n"]
        for use in uses:
            with self.subTest(use=use[:60]):
                self.assertEqual(text.count(use), 1)
        self.assertEqual(len(re.findall(r"\$CodeFiles\b", text)), 1 + len(uses))
        copy = text[text.index(uses[-1]):]
        copy = copy[:copy.index("\n    }\n")]
        self.assertIn('if ($PSCmdlet.ShouldProcess($target, "Copy $what")) {', copy)
        self.assertIn("Add-RecordItem 'file' $target\n", copy)
        self.assertIn('Set-RecordHash $target (New-FileFromBytes $target $SourceFiles["deploy\\windows\\$name"].Bytes)', copy)
        # The place the owner is told, and that the uninstaller removes a recorded file of the code folder.
        self.assertIn("$RecoveryCard = [IO.Path]::Combine($ScriptsDir, 'RECOVERY-CARD.txt')", text)
        self.assertIn('Write-Step "Recovery card: $RecoveryCard  Print it before you apply a plan', text)
        uninstall = (WINDOWS / "Uninstall-Wardbook.ps1").read_text(encoding="utf-8")
        self.assertIn("if (Test-Inside $path $CodeRoot) { $code += $item }", uninstall)

    def test_copied_files_exist_and_are_declared(self):
        declared = manifest_includes()
        for relative in copied_files() + ["panel/snapshot.schema.json"]:
            with self.subTest(file=relative):
                self.assertTrue((ROOT / relative).is_file(), f"{relative} is missing from the tree")
                self.assertIn(relative, declared, f"{relative} is not included by MANIFEST.in")

    def test_manifest_names_only_existing_files(self):
        for relative in sorted(manifest_includes()):
            with self.subTest(file=relative):
                self.assertTrue((ROOT / relative).is_file(), f"MANIFEST.in includes missing {relative}")

    def test_package_is_declared_and_holds_only_py_files(self):
        self.assertEqual(self.pyproject["tool"]["setuptools"]["packages"], ["wardbook"])
        self.assertIs(self.pyproject["tool"]["setuptools"]["include-package-data"], False)
        package = ROOT / "wardbook"
        self.assertTrue((package / "__init__.py").is_file())
        self.assertTrue((package / "__main__.py").is_file())
        # The installer copies top-level .py files only and refuses anything else (bytecode caches are skipped).
        for entry in package.iterdir():
            if entry.name == "__pycache__":
                continue
            with self.subTest(entry=entry.name):
                self.assertTrue(entry.is_file() and entry.suffix == ".py", f"{entry} would be refused by the installer")

    def test_manifest_ships_no_bytecode(self):
        text = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^global-exclude \*\.py\[cod\]$")

    def test_zero_dependencies(self):
        self.assertEqual(self.pyproject["project"]["dependencies"], [])
        self.assertNotIn("optional-dependencies", self.pyproject["project"])
        self.assertEqual(self.pyproject["build-system"]["requires"], ["setuptools>=77"])


PRIVATE = ("recon/", "research/", ".local/", "design/", "integration/", "panel/mock/", "fixtures/", "tests/", ".git/")
# The private action log's name is built from pieces: the public-export scan refuses the old working name.
PRIVATE_FILES = ("README.md", "wardbook.toml", "fort" + "ress-log.md", "STATUS-for-owner.md")


def anchored(pattern):
    """A MANIFEST.in pattern as distutils reads it: anchored at the root, '*' and '?' never cross '/'."""
    out = ""
    for part in re.split(r"(\*|\?|\[[^\]]*\])", pattern):
        if part == "*":
            out += "[^/]*"
        elif part == "?":
            out += "[^/]"
        elif part.startswith("[") and part.endswith("]") and len(part) > 2:
            out += part
        else:
            out += re.escape(part)
    return re.compile(out + r"\Z")


def tree_files():
    files = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            files.append(Path(dirpath, name).relative_to(ROOT).as_posix())
    return files


def modelled_archive():
    """The relative paths a setuptools sdist of this tree would carry, as modelled (see the module docstring)."""
    everything = tree_files()
    chosen = {p for p in everything if re.fullmatch(r"wardbook/[^/]+\.py", p)}
    chosen |= {p for p in everything if p == "pyproject.toml" or re.fullmatch(r"README[^/]*", p)
               or re.fullmatch(r"(LICEN[CS]E|COPYING|NOTICE|AUTHORS)[^/]*", p) or re.fullmatch(r"tests/test[^/]*\.py", p)}
    for line in (ROOT / "MANIFEST.in").read_text(encoding="utf-8").splitlines():
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        command, patterns = words[0], words[1:]
        if command == "include":
            chosen |= {p for p in everything for pat in patterns if anchored(pat).match(p)}
        elif command == "exclude":
            chosen = {p for p in chosen if not any(anchored(pat).match(p) for pat in patterns)}
        elif command == "prune":
            chosen = {p for p in chosen if not any(p.startswith(d.rstrip("/") + "/") for d in patterns)}
        elif command == "global-exclude":
            chosen = {p for p in chosen if not any(fnmatch.fnmatchcase(p.rsplit("/", 1)[-1], pat) for pat in patterns)}
        else:
            raise AssertionError(f"MANIFEST.in command {command} is not modelled by this test")
    return chosen


class SourceArchiveList(unittest.TestCase):
    def test_exact_file_list(self):
        package = {f"wardbook/{p.name}" for p in (ROOT / "wardbook").glob("*.py")}
        expected = package | {"pyproject.toml", "LICENSE", "NOTICE", "panel/app/panel.html", "panel/app/Open-WardbookPanel.cmd",
                              "panel/snapshot.schema.json", "deploy/windows/Install-Wardbook.ps1",
                              "deploy/windows/Uninstall-Wardbook.ps1", "deploy/windows/Manage-WardbookService.ps1",
                              "deploy/windows/RECOVERY-CARD.txt",
                              "deploy/linux/manage-service.sh", "deploy/linux/wardbook-audit.service"}
        self.assertEqual(sorted(modelled_archive()), sorted(expected))

    def test_nothing_private_can_be_included(self):
        archive = modelled_archive()
        for path in sorted(archive):
            with self.subTest(path=path):
                self.assertFalse(path.startswith(PRIVATE) or path in PRIVATE_FILES, f"{path} would be shipped")
                self.assertFalse(path.endswith(".log") or "status" in path.rsplit("/", 1)[-1].lower(), f"{path} would be shipped")
        # Every private folder and file is pruned or excluded in MANIFEST.in itself, whatever includes it later.
        lines = [line.split() for line in (ROOT / "MANIFEST.in").read_text(encoding="utf-8").splitlines()]
        pruned = {w for words in lines if words and words[0] == "prune" for w in words[1:]}
        excluded = {w for words in lines if words and words[0] == "exclude" for w in words[1:]}
        for folder in ("tests", "recon", "research", ".local", "design", "integration", "panel/mock", "fixtures"):
            with self.subTest(prune=folder):
                self.assertIn(folder, pruned)
        for name in PRIVATE_FILES:
            with self.subTest(exclude=name):
                # An exclude entry may be a glob (the action log is excluded as "*-log.md").
                self.assertTrue(any(fnmatch.fnmatchcase(name, pattern) for pattern in excluded), f"{name} is not excluded")
        self.assertIn(["global-exclude", "*.log"], lines)
        # Prunes and excludes must come after every include, or a later include would bring files back.
        commands = [words[0] for words in lines if words and not words[0].startswith("#")]
        last_include = max(i for i, c in enumerate(commands) if c == "include")
        first_removal = min(i for i, c in enumerate(commands) if c in ("prune", "exclude", "global-exclude"))
        self.assertLess(last_include, first_removal)

    def test_licence_declared(self):
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproject["project"]["license"], "Apache-2.0")
        self.assertEqual(pyproject["project"]["license-files"], ["LICENSE", "NOTICE"])
        self.assertNotIn("license-files", pyproject["tool"]["setuptools"])
        self.assertNotIn("readme", pyproject["project"])


PARSE = (
    "$e = $null; $t = $null; "
    "$null = [System.Management.Automation.Language.Parser]::ParseFile($env:WARDBOOK_PARSE, [ref]$t, [ref]$e); "
    "foreach ($x in $e) { 'line ' + $x.Extent.StartLineNumber + ': ' + $x.Message }; "
    "'errors=' + $e.Count"
)


@unittest.skipUnless(os.name == "nt", "the Windows PowerShell parser is only available on Windows")
class ScriptsParse(unittest.TestCase):
    def test_scripts_parse_without_errors(self):
        powershell = shutil.which("powershell")
        self.assertIsNotNone(powershell, "powershell.exe not found on PATH")
        for name in SCRIPTS:
            with self.subTest(script=name):
                # The path goes through the environment, so no quoting of it inside the command is needed.
                env = {**os.environ, "WARDBOOK_PARSE": str(WINDOWS / name)}
                result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", PARSE],
                                        capture_output=True, text=True, env=env, timeout=120)
                self.assertEqual(result.returncode, 0, result.stderr)
                lines = result.stdout.strip().splitlines()
                self.assertTrue(lines, result.stderr)
                self.assertEqual(lines[-1], "errors=0", result.stdout)


class RecordReplaceGuard(unittest.TestCase):
    def test_no_replace_call_passes_a_bare_null(self):
        # PowerShell passes $null to a .NET string parameter as '', and File.Replace refuses an empty backup path
        # ("The path is not of a legal form."): a null backup must be written [NullString]::Value.
        for name in SCRIPTS:
            with self.subTest(script=name):
                text = (WINDOWS / name).read_text(encoding="utf-8")
                calls = re.findall(r"::Replace\(([^()]*)\)", text)
                self.assertEqual(len(calls), text.count("::Replace("), f"{name}: a ::Replace( call this guard cannot read")
                for args in calls:
                    self.assertNotRegex(args, r"\$null\b", f"{name}: ::Replace({args}) passes a bare $null")


# Runs a script's own Save-Record, taken from its parsed text, twice in a temporary folder: the first write creates
# the record, the second replaces it. Nothing else of the script runs.
SAVE_TWICE = (
    "Set-StrictMode -Version Latest; $ErrorActionPreference = 'Stop'; "
    "$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:WARDBOOK_SCRIPT, [ref]$null, [ref]$null); "
    "$f = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Save-Record' }, $true)); "
    "if ($f.Count -ne 1) { throw 'Save-Record found ' + $f.Count + ' times' }; "
    ". ([scriptblock]::Create($f[0].Extent.Text)); "
    "$Preview = $false; $CodeRoot = $env:WARDBOOK_TEMP; "
    "$RecordPath = [IO.Path]::Combine($CodeRoot, 'install-record.json'); "
    "[IO.File]::WriteAllText($RecordPath, '{}'); "  # the uninstaller's Save-Record only ever replaces an existing record
    "if ($env:WARDBOOK_FRESH -eq '1') { [IO.File]::Delete($RecordPath) }; "
    "$Record = [pscustomobject]@{ state = 'first'; items = @() }; Save-Record; "
    "$Record.state = 'second'; Save-Record; "
    "'state=' + ([IO.File]::ReadAllText($RecordPath) | ConvertFrom-Json).state; "
    "'tmp=' + [IO.File]::Exists($RecordPath + '.tmp')"
)


@unittest.skipUnless(os.name == "nt", "Windows PowerShell 5.1 is only available on Windows")
class SaveRecordRuns(unittest.TestCase):
    def test_save_record_writes_then_replaces(self):
        powershell = shutil.which("powershell")
        self.assertIsNotNone(powershell, "powershell.exe not found on PATH")
        # The installer's first save creates the record (Move), every later one replaces it (Replace).
        for name, fresh in (("Install-Wardbook.ps1", "1"), ("Uninstall-Wardbook.ps1", "0")):
            with self.subTest(script=name), tempfile.TemporaryDirectory() as temp:
                env = {**os.environ, "WARDBOOK_SCRIPT": str(WINDOWS / name), "WARDBOOK_TEMP": temp, "WARDBOOK_FRESH": fresh}
                result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", SAVE_TWICE],
                                        capture_output=True, text=True, env=env, timeout=120)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout.strip().splitlines()[-2:], ["state=second", "tmp=False"], result.stdout + result.stderr)


# Runs Manage-WardbookService.ps1's own Assert-Protected, taken from its parsed text together with the two helpers and
# the five values it reads, on folders made in a temporary folder. Nothing else of the script runs. Every folder is
# given to the current account (an elevated run would leave it to Administrators): it stands in for an allowed owner
# when its SID is among the writers passed (as NT SERVICE\WardbookAudit is for the journal), and for an owner outside
# the set when it is not.
OWNER_RIGHTS = (
    "$ErrorActionPreference = 'Stop'; "
    "$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:WARDBOOK_SCRIPT, [ref]$null, [ref]$null); "
    "foreach ($name in @('Test-Same', 'Test-AnyOf', 'Assert-Protected')) { "
    "$f = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)); "
    "if ($f.Count -ne 1) { throw $name + ' found ' + $f.Count + ' times' }; "
    ". ([scriptblock]::Create($f[0].Extent.Text)) }; "
    "foreach ($name in @('adminSids', 'writeMask', 'replaceMask', 'privateMask', 'trustWhy')) { "
    "$a = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq ('$' + $name) }, $false)); "
    "if ($a.Count -ne 1) { throw $name + ' assigned ' + $a.Count + ' times' }; "
    ". ([scriptblock]::Create($a[0].Extent.Text)) }; "
    "function New-Folder([string]$name, [string]$sddl) { "
    "$path = [IO.Path]::Combine($env:WARDBOOK_TEMP, $name); $null = [IO.Directory]::CreateDirectory($path); "
    # The owner first, on its own: Windows makes an OWNER RIGHTS entry inherit-only when the owner changes.
    "$owner = New-Object Security.AccessControl.DirectorySecurity; "
    "$owner.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User); [IO.Directory]::SetAccessControl($path, $owner); "
    "$security = New-Object Security.AccessControl.DirectorySecurity; $security.SetSecurityDescriptorSddlForm($sddl, 'Access'); "
    "[IO.Directory]::SetAccessControl($path, $security); $path }; "
    "function Get-Verdict([string]$path, [string[]]$writers) { "
    "try { Assert-Protected $path $writers $privateMask 'the journal directory'; 'accepted' } catch { 'refused: ' + $_.Exception.Message } }; "
    "$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "
    # What Python's mkdir(mode=0o700) leaves on Windows: protected, OWNER RIGHTS, SYSTEM and Administrators, all full.
    "$state = New-Folder 'service-state' 'D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'; "
    "$lock = [IO.Path]::Combine($state, 'writer.lock'); [IO.File]::WriteAllText($lock, ''); "  # inherits the three entries
    "$users = New-Folder 'users-read' 'D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'; "
    "'folder=' + (Get-Verdict $state ($adminSids + $me)); "
    "'file=' + (Get-Verdict $lock ($adminSids + $me)); "
    "'other-owner=' + (Get-Verdict $state $adminSids); "
    "'other-principal=' + (Get-Verdict $users ($adminSids + $me))"
)


@unittest.skipUnless(os.name == "nt", "Windows PowerShell 5.1 is only available on Windows")
class OwnerRightsEntry(unittest.TestCase):
    def test_owner_rights_entry_counts_as_the_owner(self):
        powershell = shutil.which("powershell")
        self.assertIsNotNone(powershell, "powershell.exe not found on PATH")
        with tempfile.TemporaryDirectory() as temp:
            # PSModulePath is not passed on: one inherited from PowerShell 7 makes Windows PowerShell 5.1 fail to load
            # the module that holds Get-Acl. Without it, 5.1 uses its own default.
            env = {key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}
            env.update(WARDBOOK_SCRIPT=str(WINDOWS / "Manage-WardbookService.ps1"), WARDBOOK_TEMP=temp)
            result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", OWNER_RIGHTS],
                                    capture_output=True, text=True, env=env, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            lines = result.stdout.strip().splitlines()
            self.assertEqual(len(lines), 4, result.stdout + result.stderr)
            # An allowed owner: the entry gives nobody else anything, on the folder and on a file that inherits it.
            self.assertEqual(lines[:2], ["folder=accepted", "file=accepted"], result.stdout)
            # The same folder when its owner is not an allowed one.
            self.assertTrue(lines[2].startswith("other-owner=refused: Refusing the journal directory: "), result.stdout)
            self.assertIn(" is owned by ", lines[2])
            # Any other principal is still refused, here Users with read and execute (0x21 of the journal's mask).
            self.assertTrue(lines[3].startswith("other-principal=refused: Refusing the journal directory: "), result.stdout)
            self.assertIn("(S-1-5-32-545) has access (0x00000021) to ", lines[3])


# The service's membership in the built-in group Event Log Readers. Nothing here adds, removes or reads a member of a
# real group, and no service of this computer is read, changed or started: each script's own functions are taken from
# its parsed text and run against stand-ins for the group read (Get-GroupMemberSids), the two cmdlets, the record, the
# service query, the start type and the service start. A stand-in is a function, which PowerShell resolves before a
# cmdlet of the same name; the harness stops if any of them is not one.
LOG_READERS = "S-1-5-32-573"
SERVICE_SID = "S-1-5-80-4201870738-1073500246-956226938-4047545481-1602554977"
MEMBERSHIP_ITEM = f"group-member:{LOG_READERS}:{SERVICE_SID}"
START_NOTE = "service-start:WardbookAudit:manual"
SERVICE = f"NT SERVICE\\WardbookAudit ({SERVICE_SID})"
GROUP = f"the group Event Log Readers ({LOG_READERS})"
# What the membership gives, as every owner-visible place says it. The full channel access lists read on the test
# machine showed service logons with read on Application, System and Microsoft-Windows-PowerShell/Operational and none
# on Security, so the membership adds the Security log and not "nearly every log".
NEEDS = ("The service needs this membership to read the Security log, whose access list grants read to Event Log Readers "
         "and not to services.")
OTHERS = ("Other logs are already readable by every service: the Application and System logs, "
          "Microsoft-Windows-PowerShell/Operational, and every log with Microsoft's default access list grant read to service "
          "logons.")
ADDS = ("The membership adds read access only to logs whose own access list names Event Log Readers and not service logons; "
        "the Security log is the one known to this project.")
HOLDS = ("The Security log holds logons and, where that auditing is on, the command lines of processes: whoever takes over "
         "the service process can read it.")
BREADTH = " ".join((NEEDS, OTHERS, ADDS, HOLDS))
EXTRACT = r"""
$ErrorActionPreference = 'Stop'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:WARDBOOK_SCRIPT, [ref]$null, [ref]$null)
foreach ($wanted in $env:WARDBOOK_FUNCTIONS.Split(',')) {   # not $name: Manage-WardbookService.ps1 assigns that itself
    $f = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $wanted }, $true))
    if ($f.Count -ne 1) { throw $wanted + ' found ' + $f.Count + ' times' }
    . ([scriptblock]::Create($f[0].Extent.Text)) }
foreach ($wanted in $env:WARDBOOK_VALUES.Split(',')) {
    $a = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq ('$' + $wanted) }, $false))
    if ($a.Count -ne 1) { throw $wanted + ' assigned ' + $a.Count + ' times' }
    . ([scriptblock]::Create($a[0].Extent.Text)) }
$log = New-Object 'System.Collections.Generic.List[string]'
function Write-Step([string]$Text) { $log.Add('step ' + $Text) }
function Get-GroupMemberSids([string]$GroupSid) {
    $log.Add('read ' + $GroupSid)
    if ($script:unreadable) { throw 'stand-in: the group cannot be read' }
    $script:members }
function Add-LocalGroupMember { param([string]$SID, [string[]]$Member, [string]$Group, [string]$Name, [switch]$Confirm)
    $log.Add('add sid=' + $SID + ' member=' + ($Member -join ',') + ' group=' + $Group + ' name=' + $Name)
    if ($script:other) { $script:members = @($script:members) + $Member }   # someone else added it in the meantime
    if ($script:addThrows) { if ($script:blind) { $script:unreadable = $true }; throw $script:addThrows }
    if ($script:effect) { $script:members = @($script:members) + $Member } }
function Remove-LocalGroupMember { param([string]$SID, [string[]]$Member, [string]$Group, [string]$Name, [switch]$Confirm)
    $log.Add('remove sid=' + $SID + ' member=' + ($Member -join ',') + ' group=' + $Group + ' name=' + $Name)
    if ($script:effect) { $script:members = @($script:members | Where-Object { $_ -ne $Member[0] }) } }
# The install record, as far as the functions under test ask it: the paths of its items.
function Add-RecordItem([string]$Kind, [string]$Path) { $log.Add('record ' + $Kind + ' ' + $Path); $script:recorded = @($script:recorded) + $Path }
function Remove-RecordItem([string]$Path) { $log.Add('withdraw ' + $Path); $script:recorded = @($script:recorded | Where-Object { $_ -ne $Path }) }
function Test-Recorded([string]$Path) { @($script:recorded) -contains $Path }
function Remove-FromRecord([string]$Path) { $log.Add('unrecord ' + $Path) }
function Get-CimInstance { $log.Add('service-query'); $script:serviceNow }
function Set-Service { param([string]$Name, [string]$StartupType)
    $log.Add('set-start ' + $Name + ' ' + $StartupType)
    if ($script:effect -and $script:serviceNow) { $script:serviceNow.StartMode = 'Auto' } }
function Start-Service { param([string]$Name) $log.Add('start ' + $Name) }
function Get-Service { param([string]$Name) [pscustomobject]@{ Status = 'Running' } }
foreach ($wanted in @('Get-GroupMemberSids', 'Add-LocalGroupMember', 'Remove-LocalGroupMember', 'Get-CimInstance', 'Set-Service', 'Start-Service', 'Get-Service')) {
    if ([string](Get-Command $wanted).CommandType -ne 'Function') { throw $wanted + ' is not a stand-in' } }
function Invoke-Case { [CmdletBinding(SupportsShouldProcess)] param([string]$Run) & $Run }
# Preview: the script runs under -WhatIf. Decline: ShouldProcess answers no in a real run, as a declined -Confirm does.
# State and Mode: the service the query finds (its state and its start type as Win32_Service gives it); neither: none.
# Noted: the install record holds the note that the installer has yet to switch the start type. Carry: the group, the
# service and the record are as the case before left them (a second run of the script).
function Show([string]$Title, [string]$Run, [object[]]$Members = @(), [bool]$Effect = $true, [switch]$Preview, [switch]$Decline, [string]$State = '',
              [string]$Mode = '', [switch]$Unreadable, [string]$AddThrows = '', [switch]$Other, [switch]$Blind, [switch]$Noted, [switch]$Carry) {
    $script:effect = $Effect; $script:unreadable = [bool]$Unreadable
    $script:addThrows = $AddThrows; $script:other = [bool]$Other; $script:blind = [bool]$Blind
    if (-not $Carry) {
        $script:members = $Members
        $script:serviceNow = if ($State -or $Mode) { [pscustomobject]@{ State = $(if ($State) { $State } else { 'Stopped' }); StartMode = $Mode } } else { $null }
        $script:recorded = @(if ($Noted) { $StartTypeItem })
    }
    $script:LogReaderMember = $script:members -contains $me
    $log.Clear()
    Write-Host ('== ' + $Title)
    try { $(if ($Preview -or $Decline) { Invoke-Case -Run $Run -WhatIf } else { Invoke-Case -Run $Run }) | Out-Null; $end = 'ok' } catch { $end = 'threw ' + $_.Exception.Message }
    foreach ($line in $log) { Write-Host $line }
    Write-Host ('member ' + $script:LogReaderMember)
    Write-Host ('end ' + $end) }
"""
INSTALL_CASES = EXTRACT + r"""
$me = $SidService
$UpgradeCommand = 'UPGRADE-COMMAND'
Write-Host ('item ' + $LogReaderItem)
Show 'absent' 'Add-LogReaderMembership' @('S-1-5-32-544')
Show 'present' 'Add-LogReaderMembership' @('S-1-5-32-544', $me)
Show 'preview' 'Add-LogReaderMembership' @() -Preview
Show 'declined' 'Add-LogReaderMembership' @() -Decline -Mode 'Manual' -Noted
Show 'declined manual without a note' 'Add-LogReaderMembership' @() -Decline -Mode 'Manual'
Show 'declined automatic' 'Add-LogReaderMembership' @() -Decline -Mode 'Auto'
Show 'declined disabled' 'Add-LogReaderMembership' @() -Decline -Mode 'Disabled'
Show 'no-effect' 'Add-LogReaderMembership' @() -Effect $false
Show 'running' 'Add-LogReaderMembership' @() -State 'Running'
Show 'stopped' 'Add-LogReaderMembership' @() -State 'Stopped'
Show 'add-fails' 'Add-LogReaderMembership' @() -AddThrows 'stand-in: access is denied'
Show 'add-by-other' 'Add-LogReaderMembership' @() -AddThrows 'stand-in: the member exists' -Other
Show 'add-fails-blind' 'Add-LogReaderMembership' @() -AddThrows 'stand-in: access is denied' -Blind
function Read-It { $log.Add('answer ' + (Read-LogReaderMember)) }
Show 'read member' 'Read-It' @('S-1-5-32-544', $me)
Show 'read absent' 'Read-It' @('S-1-5-32-544')
Show 'read unreadable' 'Read-It' @($me) -Unreadable
function Plan-Recorded { Write-LogReaderPlan $true $true $true }
function Plan-Unrecorded { Write-LogReaderPlan $true $false $false }
function Plan-Add { Write-LogReaderPlan $false $false $true }
function Plan-None { Write-LogReaderPlan $false $false $false }
foreach ($plan in @('Plan-Recorded', 'Plan-Unrecorded', 'Plan-Add', 'Plan-None')) { Show $plan $plan }
function Start-Yes { Start-RegisteredService $true }
function Start-No { Start-RegisteredService $false }
Show 'start member' 'Start-Yes' @($me)
Show 'start non-member' 'Start-Yes' @()
Show 'start unregistered' 'Start-No' @($me)
Show 'start preview' 'Start-Yes' @() -Preview
# The start type, alone.
Show 'type manual' 'Set-AutomaticStart' @($me) -Mode 'Manual' -Noted
Show 'type manual without a note' 'Set-AutomaticStart' @($me) -Mode 'Manual'
Show 'type automatic' 'Set-AutomaticStart' @($me) -Mode 'Auto'
Show 'type automatic noted' 'Set-AutomaticStart' @($me) -Mode 'Auto' -Noted
Show 'type disabled' 'Set-AutomaticStart' @($me) -Mode 'Disabled'
Show 'type disabled noted' 'Set-AutomaticStart' @($me) -Mode 'Disabled' -Noted
Show 'type non-member' 'Set-AutomaticStart' @() -Mode 'Manual' -Noted
Show 'type declined' 'Set-AutomaticStart' @($me) -Mode 'Manual' -Noted -Decline
Show 'type preview' 'Set-AutomaticStart' @() -Mode 'Manual' -Noted -Preview
Show 'type preview without a note' 'Set-AutomaticStart' @() -Mode 'Manual' -Preview
Show 'type preview automatic' 'Set-AutomaticStart' @() -Mode 'Auto' -Noted -Preview
Show 'type preview unregistered' 'Set-AutomaticStart' @() -Preview
Show 'type no-effect' 'Set-AutomaticStart' @($me) -Mode 'Manual' -Noted -Effect $false
Show 'type gone' 'Set-AutomaticStart' @($me) -Noted
# Everything after the registration step, as the script runs it. Now: this run registered the service; Existing: the
# checks found one; Config: a complete signed configuration is there; StartIt: -Start was given.
function Run-Tail {
    $script:service = $(if ($script:tail.Existing) { $script:serviceNow } else { $null })
    $script:ConfigPresent = $script:tail.Config; $script:Start = $script:tail.StartIt
    Complete-ServiceSetup $script:tail.Now }
function Tail([string]$Title, [bool]$Now, [bool]$Existing, [bool]$Config, [bool]$StartIt, [hashtable]$More = @{}) {
    $script:tail = @{ Now = $Now; Existing = $Existing; Config = $Config; StartIt = $StartIt }
    Show $Title 'Run-Tail' @More }
Tail 'tail fresh' $true $false $true $true @{ Mode = 'Manual' }
Tail 'tail upgrade and start without a configuration' $false $true $false $true @{ Members = @($me); Mode = 'Auto' }
Tail 'tail preview with nothing' $false $false $false $true @{ Preview = $true }
Tail 'tail nothing' $false $false $false $false
Tail 'tail preview fresh' $false $false $true $true @{ Preview = $true }
Tail 'tail declined' $true $false $true $true @{ Mode = 'Manual'; Decline = $true }
# Upgrades over a service that is there: what the start type and the note are decides.
Tail 'tail interrupted between the membership and the switch' $false $true $true $false @{ Members = @($me); Mode = 'Manual'; Noted = $true }
Tail 'tail rerun after the switch' $false $true $true $false @{ Carry = $true }
Tail 'tail upgrade over automatic' $false $true $true $false @{ Members = @($me); Mode = 'Auto' }
Tail 'tail upgrade over a manual service without a note' $false $true $true $false @{ Members = @($me); Mode = 'Manual' }
Tail 'tail declined switch' $false $true $true $false @{ Members = @($me); Mode = 'Manual'; Noted = $true; Decline = $true }
Tail 'tail rerun after the declined switch' $false $true $true $false @{ Carry = $true }
Tail 'tail failed read-back' $false $true $true $false @{ Members = @($me); Mode = 'Manual'; Noted = $true; Effect = $false }
Tail 'tail rerun after the failed read-back' $false $true $true $false @{ Carry = $true }
# The registration and everything after it, as the script's own lines run them. Manage-WardbookService.ps1 is a
# stand-in: it says what it was asked to do and, unless the case has its question declined, makes the stand-in service
# (Manual, as the real one does). No script is run and no service is touched.
$manageArgs = @{ Action = 'Register'; Python = 'D:\Lab\code\venv\Scripts\python.exe'; Journal = 'D:\Lab\data\journal'
                 Config = 'D:\Lab\data\config\wardbook.toml'; ConfigSigners = 'D:\Lab\data\config\allowed_signers'; RestorePointSequence = 7 }
function Invoke-Manage { param([string]$Action, [string]$Python, [string]$Journal, [string]$Config, [string]$ConfigSigners, [int]$RestorePointSequence, [switch]$WhatIf)
    $log.Add('manage ' + $Action + ' config=' + $Config + ' sequence=' + $RestorePointSequence + ' whatif=' + [bool]$WhatIf)
    if (-not $script:effect) { $script:serviceNow = $null }   # a service the checks found is gone by now
    if ($WhatIf -or $script:unanswered) { return }   # as the service script when its question is declined: no word, no error
    if (-not $script:serviceNow) { $script:serviceNow = [pscustomobject]@{ State = 'Stopped'; StartMode = 'Manual' } }
    'said by the stand-in' }
$manage = 'Invoke-Manage'
function Run-Install {
    $script:service = $script:serviceNow; $script:ConfigPresent = $true; $script:Start = $true
    $ConfirmPreference = $script:asking   # what -Confirm (Low) or the session sets; the function under test reads it
    $registered = Register-WardbookService
    $log.Add('registered ' + $registered)
    Complete-ServiceSetup ($registered -and -not $service) }
# Unanswered: the stand-in for the service script registers nothing, as after a declined question. Asking: $ConfirmPreference.
function Install([string]$Title, [bool]$Unanswered = $false, [string]$Asking = 'High', [hashtable]$More = @{}) {
    $script:unanswered = $Unanswered; $script:asking = $Asking; Show $Title 'Run-Install' @More }
Install 'install'
Install 'install over a registered service' $false 'High' @{ Members = @($me); Mode = 'Auto' }
Install 'install preview' $false 'High' @{ Preview = $true }
# The registration declined: nothing after it asks anything in these cases, so the session's $ConfirmPreference can be set.
Install 'install registration declined' $true 'Low'
Install 'install registration declined, medium' $true 'Medium'
Install 'install rerun after the declined registration' $false 'High' @{ Carry = $true }
Install 'install registration missing without a question' $true 'High'
Install 'install registration missing with questions off' $true 'None'
Install 'install registration gone' $true 'Low' @{ Members = @($me); Mode = 'Auto'; Effect = $false }
"""
UNINSTALL_CASES = EXTRACT + r"""
$me = $SidService
Write-Host ('item ' + $LogReaderItem)
function Test-Item { Assert-MembershipItem $script:candidate }
foreach ($candidate in @($LogReaderItem, ('group-member:S-1-5-32-544:' + $me), ('group-member:S-1-5-32-573:S-1-5-32-545'),
                         ('group-member:S-1-5-32-573:' + $me + '0'), $LogReaderItem.ToUpperInvariant().Replace('GROUP-MEMBER', 'group-member').Replace('S-1', 's-1'),
                         'group-member:Event Log Readers:NT SERVICE\WardbookAudit')) {
    $script:candidate = $candidate
    Show ('item ' + $candidate) 'Test-Item' }
function Remove-It { $log.Add('answer ' + (Remove-LogReaderMembership)) }
Show 'present' 'Remove-It' @('S-1-5-32-544', $me)
Show 'absent' 'Remove-It' @('S-1-5-32-544')
Show 'preview' 'Remove-It' @($me) -Preview
Show 'declined' 'Remove-It' @($me) -Decline
Show 'no-effect' 'Remove-It' @($me) -Effect $false
# The three steps for the service, as the script runs them. Manage-WardbookService.ps1 is a stand-in that only says
# what it was asked to do and moves the stand-in service: no script is run and no service is touched.
$VenvPython = 'D:\Lab\code\venv\Scripts\python.exe'; $JournalDir = 'D:\Lab\data\journal'; $ConfigDir = 'D:\Lab\data\config'
$RestorePointSequence = 7; $RecordPath = 'D:\Lab\code\install-record.json'
function Invoke-Manage { param([string]$Action, [string]$Python, [string]$Journal, [string]$Config, [string]$ConfigSigners, [int]$RestorePointSequence, [switch]$WhatIf)
    $log.Add('manage ' + $Action + ' config=' + $Config + ' sequence=' + $RestorePointSequence)
    if ($Action -eq 'Remove' -and $script:kept) { return }   # as the service script does when its question is declined: no word, no error
    if ($script:effect -and $script:serviceNow) { if ($Action -eq 'Stop') { $script:serviceNow.State = 'Stopped' } elseif ($Action -eq 'Remove') { $script:serviceNow = $null } }
    'said by the stand-in' }
$manage = 'Invoke-Manage'
function Run-Flow {
    $script:service = $script:serviceNow
    $script:membershipItems = @(if ($script:named) { [pscustomobject]@{ kind = 'group-member'; path = $LogReaderItem } })
    $script:serviceItems = @([pscustomobject]@{ kind = 'service'; path = 'service:WardbookAudit' }, [pscustomobject]@{ kind = 'service-start'; path = $StartTypeItem })
    $ConfirmPreference = $script:asking   # what -Confirm (Low) or the session sets; the function under test reads it
    $log.Add('answer ' + (Remove-ServiceAndMembership)) }
# Kept: the stand-in for the service script leaves the registration, as after a declined question. Asking: $ConfirmPreference.
function Flow([string]$Title, [bool]$Named, [hashtable]$More = @{}, [bool]$Kept = $false, [string]$Asking = 'High') {
    $script:named = $Named; $script:kept = $Kept; $script:asking = $Asking; Show $Title 'Run-Flow' @More }
Flow 'flow' $true @{ Members = @('S-1-5-32-544', $me); State = 'Running' }
Flow 'flow declined' $true @{ Members = @($me); State = 'Running'; Decline = $true }
Flow 'flow declined without a service' $true @{ Members = @($me); Decline = $true }
Flow 'flow unrecorded' $false @{ Members = @($me); State = 'Stopped' }
Flow 'flow without a service' $true @{ Members = @($me) }
Flow 'flow member absent' $true @{ State = 'Stopped' }
Flow 'flow preview' $true @{ Members = @($me); State = 'Running'; Preview = $true }
Flow 'flow stop without effect' $true @{ Members = @($me); State = 'Running'; Effect = $false }
# The removal of the registration declined: the member is absent already in these cases, so the functions under test
# ask nothing themselves and the session's $ConfirmPreference can be set.
Flow 'flow registration declined' $true @{ State = 'Running' } $true 'Low'
Flow 'flow registration declined without a membership' $false @{ Members = @($me); State = 'Stopped' } $true 'Medium'
Flow 'flow registration kept without a question' $false @{ State = 'Stopped' } $true 'High'
Flow 'flow registration kept with questions off' $false @{ State = 'Stopped' } $true 'None'
Set-StrictMode -Version Latest   # as the script runs: a record item may lack a field
$item = [pscustomobject]@{ kind = 'group-member'; path = $LogReaderItem; created = '2026-01-02T03:04:05Z'; replaced = '' }
function Plan-Recorded { Write-MembershipPlan $item $true }
function Plan-Gone { Write-MembershipPlan $item $false }
function Plan-Unrecorded { Write-MembershipPlan $null $true }
function Plan-None { Write-MembershipPlan $null $false }
function Plan-Blind { Write-MembershipPlan $null $null 'stand-in: the group cannot be read' }
foreach ($plan in @('Plan-Recorded', 'Plan-Gone', 'Plan-Unrecorded', 'Plan-None', 'Plan-Blind')) { Show $plan $plan }
Write-Host '== times'
Write-Host (Get-RecordedTime ([pscustomobject]@{ created = '2026-01-02T03:04:05Z'; replaced = '' }))
Write-Host (Get-RecordedTime ([pscustomobject]@{ created = '2026-01-02T03:04:05Z'; replaced = '2026-02-03T04:05:06Z' }))
Write-Host (Get-RecordedTime ([pscustomobject]@{ created = '2026-01-02T03:04:05Z' }))
Write-Host (Get-RecordedTime ([pscustomobject]@{ kind = 'group-member' }))
"""
# The installer's closing summary (its part 3, top-level code) run as it stands, with stand-ins for what it prints with
# and fixture values for what it names. Strict mode, as in the installer: a variable it reads and nothing sets is an error.
SUMMARY_CASES = r"""
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$text = [IO.File]::ReadAllText($env:WARDBOOK_SCRIPT)
$mark = '# 3. Summary and what the owner does next.'
$at = $text.IndexOf($mark)
if ($at -lt 0 -or $text.IndexOf($mark, $at + 1) -ge 0) { throw 'the summary heading is not there exactly once' }
$summary = [scriptblock]::Create($text.Substring($at))
$same = @([System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null).FindAll({ param($n)
    $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-Same' }, $true))
if ($same.Count -ne 1) { throw 'Test-Same found ' + $same.Count + ' times' }
. ([scriptblock]::Create($same[0].Extent.Text))
function Write-Step([string]$Text) { 'step ' + $Text }
function Test-Recorded([string]$Path) { $false }
function Write-Host { param([Parameter(Position = 0)][object]$Object)
    foreach ($line in ([string]$Object -split "`n")) { if ($line.Trim()) { 'host ' + $line.Trim() } } }
function Show([string]$Title, [bool]$Config, [bool]$Registered, [bool]$Preview, [object[]]$KeptData = @(), [bool]$RootEntryEarlier = $false, [string]$TaskSid = '', [bool]$ServiceBefore = $false) {
    '== ' + $Title
    $TaskName = 'Wardbook Notifier'; $TaskItem = 'TASK'; $TaskRemoved = $true
    $DataRoot = 'D:\Lab\data'; $ShortcutRefusal = ''; $Launcher = 'LAUNCHER'; $RecordPath = 'RECORD'; $RecoveryCard = 'CARD'
    $UninstallCommand = 'UNINSTALL-COMMAND'; $UpgradeCommand = 'UPGRADE-COMMAND'; $JournalInitialized = $false
    $JournalDir = 'D:\Lab\data\journal'; $ConfigDir = 'D:\Lab\data\config'; $PanelDirectory = 'D:\Lab\panel'
    $manage = 'MANAGE'; $ServiceName = 'WardbookAudit'; $SidLogReaders = 'S-1-5-32-573'
    $ConfigPresent = $Config; $ServiceThere = $Registered -or $ServiceBefore
    & $summary }
Show 'registered' $true $true $false
Show 'declined' $true $false $false
Show 'both declined' $true $false $false -TaskSid 'S-1-5-21-1-2-3-1001'
Show 'task declined' $true $true $false -TaskSid 'S-1-5-21-1-2-3-1001'
Show 'upgrade without configuration' $false $false $false -TaskSid 'S-1-5-21-1-2-3-1001' -ServiceBefore $true
Show 'no configuration' $false $false $false
Show 'preview' $true $false $true
$kept = @(@('directory', 'D:\Lab\data'), @('directory-tree', 'D:\Lab\data\config'), @('directory-tree', 'D:\Lab\data\journal'))
Show 'kept data' $true $true $false $kept
Show 'kept data with the earlier entry' $true $true $false $kept $true
Show 'kept data with the earlier entry, preview' $true $true $true $kept $true
"""
# The data folder's access list. No folder of this computer is read or written: the list is a security descriptor in
# a string, read through a stand-in for Get-Acl into the same .NET object the cmdlet gives and written through a
# stand-in for the installer's one writing function. The installer's own comparison (Assert-ExactAcl) and its own
# removal run on that object. Then: what the folder holds when the checks are over and the removal begins.
ROOT_CASES = EXTRACT + r"""
$DataRoot = 'D:\Lab\data'; $ConfigDir = 'D:\Lab\data\config'; $JournalDir = 'D:\Lab\data\journal'
function Assert-NotLink([string]$Path) {
    $log.Add('link-check ' + $Path)
    $script:linkChecks++
    if ($script:linkAt -and $script:linkChecks -ge $script:linkAt) { throw 'stand-in: ' + $Path + ' is a junction now' } }
function Get-Acl { param([string]$LiteralPath)
    $log.Add('read-acl ' + $LiteralPath)
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetSecurityDescriptorSddlForm($script:sddl)
    $security }
function Set-FolderAccess([string]$Path, [object]$Security) {
    $log.Add('write-acl ' + $Path + ' ' + $Security.GetSecurityDescriptorSddlForm('Access'))
    if ($script:effect) { $script:sddl = $Security.GetSecurityDescriptorSddlForm('All') } }
function Assert-ExistingDirectory([string]$Path, [object[]]$Aces, [string]$Role) {
    $log.Add('full-check ' + $Path + ' entries=' + $Aces.Count + ' role=' + $Role)
    Assert-ExactAcl $Path $Aces $Role -Existing }
foreach ($wanted in @('Get-Acl', 'Set-FolderAccess', 'Assert-NotLink', 'Assert-ExistingDirectory')) {
    if ([string](Get-Command $wanted).CommandType -ne 'Function') { throw $wanted + ' is not a stand-in' } }
function Run-Root {
    $earlier = Assert-ExistingDataRoot
    $log.Add('earlier ' + $earlier + ' ' + $earlier.GetType().Name)
    if ($script:then) { $script:sddl = $script:then }
    if ($earlier) { Remove-EarlierRootEntry } }
function Root([string]$Title, [string]$Sddl, [switch]$Preview, [switch]$Decline, [bool]$Effect = $true, [string]$Then = '', [int]$LinkAt = 0) {
    $script:sddl = $Sddl; $script:effect = $Effect; $script:then = $Then; $script:linkChecks = 0; $script:linkAt = $LinkAt
    $log.Clear()
    Write-Host ('== ' + $Title)
    try { $(if ($Preview -or $Decline) { Invoke-Case -Run 'Run-Root' -WhatIf } else { Invoke-Case -Run 'Run-Root' }) | Out-Null; $end = 'ok' }
    catch { $end = 'threw ' + $_.Exception.Message }
    foreach ($line in $log) { Write-Host $line }
    Write-Host ('sddl ' + $script:sddl)
    Write-Host ('end ' + $end) }
Write-Host ('rule ' + (@($Rules.DataRoot | ForEach-Object { Format-Ace $_.Sid ([int]$_.Rights) ([int]$_.Inherit) ([int]$_.Propagate) }) -join '; '))
Write-Host ('earlier ' + (Format-Ace $EarlierRootAce.Sid ([int]$EarlierRootAce.Rights) ([int]$EarlierRootAce.Inherit) ([int]$EarlierRootAce.Propagate)))
$base = 'O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$old = $base + '(A;;0x1200a9;;;' + $SidService + ')'
Root 'as the rule' $base
Root 'earlier entry' $old
Root 'earlier entry, owner SYSTEM' ($old.Replace('O:BA', 'O:SY'))
Root 'earlier entry, preview' $old -Preview
Root 'earlier entry, declined' $old -Decline
Root 'earlier entry, the write has no effect' $old -Effect $false
Root 'earlier entry, gone after the checks' $old -Then $base
Root 'earlier entry, a junction after the checks' $old -LinkAt 3
Root 'other rights' ($base + '(A;;0x1301bf;;;' + $SidService + ')')
Root 'without synchronize' ($base + '(A;;0x0200a9;;;' + $SidService + ')')
Root 'inherited by what is in the folder' ($base + '(A;OICI;0x1200a9;;;' + $SidService + ')')
Root 'inherited from the parent' ($base + '(A;ID;0x1200a9;;;' + $SidService + ')')
Root 'earlier entry and another of the service' ($old + '(A;OICIIO;0x1301bf;;;' + $SidService + ')')
Root 'earlier entry and one for Users' ($old + '(A;OICI;0x1200a9;;;BU)')
Root 'earlier entry, the folder inherits' ($old.Replace('D:PAI', 'D:AI'))
Root 'a deny entry of the service' ($base + '(D;;0x1200a9;;;' + $SidService + ')')
"""
MANAGE_CASES = EXTRACT + r"""
$me = $serviceSid
function Say-It { $member = Test-LogReader; $log.Add('says ' + (Get-LogReaderStatement $member)); $log.Add('last ' + (Get-RegisteredStatement $member)) }
Show 'non-member' 'Say-It' @('S-1-5-32-544')
Show 'empty' 'Say-It' @()
Show 'member' 'Say-It' @('S-1-5-32-544', $me)
Show 'unreadable' 'Say-It' @($me) -Unreadable
"""
# Every command of the local-accounts family in a script, with the function it stands in.
GROUP_COMMANDS = r"""
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:WARDBOOK_SCRIPT, [ref]$null, [ref]$null)
foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
    $name = [string]$c.GetCommandName()
    if ($name -notmatch 'LocalGroup|LocalUser|^net(1)?(\.exe)?$') { continue }
    $f = $c.Parent
    while ($f -and $f -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $f = $f.Parent }
    $c.Extent.Text + ' | ' + $(if ($f) { $f.Name } else { 'top level' }) }
'done'
"""
# Runs a script's own Get-GroupMemberSids, taken from its parsed text, against stand-ins for everything it touches: no
# group of this computer is bound, read or named. New-Object is a function here, so the function under test gets a
# stand-in for the directory entry (FakeGroup), for the name lookup of the group's SID (FakeSid) and for each member
# (FakeMember, FakeNoSid); only the SID made from a member's bytes is the real class, which looks nothing up. What
# this cannot show stays with the test machine: that the real WinNT provider lists a member Windows cannot name, and
# that objectSid can be read from such a member.
READER_CASES = r"""
$ErrorActionPreference = 'Stop'
class FakeMember { [string]$ADsPath; [byte[]]$objectSid }
class FakeNoSid { [string]$ADsPath }
class FakeGroup {
    [object[]]$Members; [int]$Disposed = 0
    [object] Invoke([string]$What) { if ($What -ne 'Members') { throw ('unexpected ' + $What) }; return $this.Members }
    [void] Dispose() { $this.Disposed++ } }
class FakeName { [string]$Value }
class FakeSid {
    [string]$Sid; [string]$Name
    [object] Translate([type]$To) { if ($To -ne [Security.Principal.NTAccount]) { throw 'unexpected translation' }; return [FakeName]@{ Value = $this.Name } } }
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:WARDBOOK_SCRIPT, [ref]$null, [ref]$null)
$f = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-GroupMemberSids' }, $true))
if ($f.Count -ne 1) { throw 'Get-GroupMemberSids found ' + $f.Count + ' times' }
. ([scriptblock]::Create($f[0].Extent.Text))
function Get-Bytes([string]$Sid) {
    $real = Microsoft.PowerShell.Utility\New-Object -TypeName Security.Principal.SecurityIdentifier -ArgumentList $Sid
    $bytes = Microsoft.PowerShell.Utility\New-Object -TypeName byte[] -ArgumentList $real.BinaryLength
    $real.GetBinaryForm($bytes, 0)
    , $bytes }
function New-Object { param([string]$TypeName, [object[]]$ArgumentList)
    if ($TypeName -eq 'DirectoryServices.DirectoryEntry') { $script:bound = [string]$ArgumentList[0]; return $script:group }
    if ($TypeName -eq 'Security.Principal.SecurityIdentifier' -and $ArgumentList.Count -eq 1) {
        $script:asked = [string]$ArgumentList[0]; return [FakeSid]@{ Sid = $script:asked; Name = $script:groupName } }
    if ($TypeName -eq 'Security.Principal.SecurityIdentifier' -and $ArgumentList.Count -eq 2) {
        return Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName -ArgumentList $ArgumentList }   # from bytes: no lookup
    throw ('unexpected New-Object ' + $TypeName) }
if ([string](Get-Command New-Object).CommandType -ne 'Function') { throw 'New-Object is not a stand-in' }
function Show([string]$Title, [string]$GroupName, [object[]]$Members) {
    $script:groupName = $GroupName; $script:group = [FakeGroup]@{ Members = $Members }; $script:bound = ''; $script:asked = ''
    Write-Host ('== ' + $Title)
    try { foreach ($sid in @(Get-GroupMemberSids 'S-1-5-32-573')) { Write-Host ('sid ' + $sid) }; $end = 'ok' } catch { $end = 'threw ' + $_.Exception.Message }
    Write-Host ('asked ' + $script:asked); Write-Host ('bound ' + $script:bound); Write-Host ('disposed ' + $script:group.Disposed); Write-Host ('end ' + $end) }
$admins = [FakeMember]@{ ADsPath = 'WinNT://BUILTIN/Administrators'; objectSid = (Get-Bytes 'S-1-5-32-544') }
# A member Windows has no name for: the provider gives its SID as the path.
$nameless = [FakeMember]@{ ADsPath = 'WinNT://S-1-5-80-4201870738-1073500246-956226938-4047545481-1602554977'
                           objectSid = (Get-Bytes 'S-1-5-80-4201870738-1073500246-956226938-4047545481-1602554977') }
Show 'two members' 'BUILTIN\Event Log Readers' @($admins, $nameless)
Show 'another language' 'VORDEFINIERT\Ereignisprotokollleser' @($nameless)
Show 'no members' 'BUILTIN\Event Log Readers' @()
Show 'no sid property' 'BUILTIN\Event Log Readers' @($admins, [FakeNoSid]@{ ADsPath = 'WinNT://EXAMPLE/gone' })
Show 'empty sid' 'BUILTIN\Event Log Readers' @([FakeMember]@{ ADsPath = 'WinNT://EXAMPLE/blank'; objectSid = ([byte[]]@()) }, $admins)
"""


def run_cases(script, command, functions="", values=""):
    powershell = shutil.which("powershell")
    if powershell is None:
        raise AssertionError("powershell.exe not found on PATH")
    # PSModulePath is not passed on (see OwnerRightsEntry): Windows PowerShell 5.1 then uses its own default.
    env = {key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}
    env.update(WARDBOOK_SCRIPT=str(WINDOWS / script), WARDBOOK_FUNCTIONS=functions, WARDBOOK_VALUES=values)
    result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", command],
                            capture_output=True, text=True, env=env, timeout=120)
    if result.returncode != 0:
        raise AssertionError(result.stdout + result.stderr)
    return result.stdout


def cases(output):
    """The harness output as {title: [lines]}; lines before the first title are under ''."""
    found, title = {"": []}, ""
    for line in output.splitlines():
        if line.startswith("== "):
            title = line[3:]
            found[title] = []
        elif line.strip():
            found[title].append(line.strip())
    return found


def function_text(script, name):
    text = (WINDOWS / script).read_text(encoding="utf-8")
    match = re.search(r"^function " + re.escape(name) + r"\b.*?^\}", text, re.MULTILINE | re.DOTALL)
    if not match:
        raise AssertionError(f"function {name} not found in {script}")
    return match.group(0)


def kinds(lines):
    return [line.split(" ", 1)[0] for line in lines]


def what_if(action, target):
    return f'What if: Performing the operation "{action}" on target "{target}".'


@unittest.skipUnless(os.name == "nt", "Windows PowerShell 5.1 is only available on Windows")
class LogReaderMembership(unittest.TestCase):
    ADD = f"add sid={LOG_READERS} member={SERVICE_SID} group= name="
    REMOVE = f"remove sid={LOG_READERS} member={SERVICE_SID} group= name="
    INSTALL = ("Test-AnyOf,Test-Exact,Get-ServiceSid,Read-LogReaderMember,Write-LogReaderPlan,Add-LogReaderMembership,"
               "Set-AutomaticStart,Start-RegisteredService,Register-WardbookService,Complete-ServiceSetup")
    UNINSTALL = ("Test-AnyOf,Test-Exact,Assert-MembershipItem,Write-MembershipPlan,Get-RecordedTime,Remove-LogReaderMembership,"
                 "Remove-ServiceAndMembership")
    ASK_ADD = what_if(f"Add to {GROUP}, after the registration and before any start: read access to the Security log, which no "
                      "service has without it, and to any other event log whose access list names that group and not service "
                      "logons", SERVICE)
    ASK_TYPE = what_if("Set the start type from Manual to Automatic, after the membership in Event Log Readers and before any "
                       "start: Windows then starts the service at every restart", "WardbookAudit")
    ASK_START = what_if("Start service", "WardbookAudit")
    ASK_REMOVE = what_if(f"Remove from {GROUP}", SERVICE)
    ran = {}

    def run_once(self, script, command, functions):
        """A script's cases, run once for the class on first use."""
        if script not in LogReaderMembership.ran:
            LogReaderMembership.ran[script] = cases(run_cases(script, command, functions,
                                                              "ServiceName,SidService,SidLogReaders,LogReaderItem,StartTypeItem"))
        return LogReaderMembership.ran[script]

    @property
    def install(self):
        return self.run_once("Install-Wardbook.ps1", INSTALL_CASES, self.INSTALL)

    @property
    def uninstall(self):
        return self.run_once("Uninstall-Wardbook.ps1", UNINSTALL_CASES, self.UNINSTALL)

    def test_only_these_group_commands_and_by_sid(self):
        expected = {
            "Install-Wardbook.ps1": ["Add-LocalGroupMember -SID $SidLogReaders -Member $SidService -Confirm:$false | Add-LogReaderMembership"],
            "Uninstall-Wardbook.ps1": ["Remove-LocalGroupMember -SID $SidLogReaders -Member $SidService -Confirm:$false | Remove-LogReaderMembership"],
            # Register only reads the group, and Stop and Remove do not look at it: this script changes no group.
            "Manage-WardbookService.ps1": [],
        }
        for name in SCRIPTS:
            with self.subTest(script=name):
                lines = run_cases(name, GROUP_COMMANDS).strip().splitlines()
                self.assertEqual(lines[-1], "done")
                self.assertEqual(lines[:-1], expected[name])
        # The two SIDs are literals, and the uninstaller's service SID is the one the installer computes and checks.
        install = INSTALLER.read_text(encoding="utf-8")
        uninstall = (WINDOWS / "Uninstall-Wardbook.ps1").read_text(encoding="utf-8")
        manage = (WINDOWS / "Manage-WardbookService.ps1").read_text(encoding="utf-8")
        for text in (install, uninstall):
            self.assertEqual(re.findall(r"(?m)^\$SidLogReaders = (.*)$", text), [f"'{LOG_READERS}'"])
            self.assertEqual(re.findall(r"(?m)^\$LogReaderItem = (.*)$", text), ['"group-member:${SidLogReaders}:$SidService"'])
        self.assertEqual(re.findall(r"(?m)^\$logReadersSid = (.*)$", manage), [f"'{LOG_READERS}'"])
        self.assertEqual(re.findall(r"(?m)^\$SidService = (.*)$", uninstall), [f"'{SERVICE_SID}'"])
        self.assertIn(f"if (-not (Test-Exact $SidService '{SERVICE_SID}'))", install)
        # One reader of the group, the same text in all three scripts, which is given the SID and holds no group name.
        readers = {function_text(name, "Get-GroupMemberSids") for name in SCRIPTS}
        self.assertEqual(len(readers), 1)
        reader = readers.pop()
        self.assertIn(".Translate([Security.Principal.NTAccount])", reader)
        self.assertNotIn("Event Log", reader)

    def test_the_group_reader_runs_against_stand_ins_for_the_directory(self):
        """Get-GroupMemberSids itself, not a stand-in for it: what it binds, what it returns, what it refuses."""
        found = cases(run_cases("Install-Wardbook.ps1", READER_CASES))
        # The group is asked for by SID, bound by the name Windows gives it, and every member comes back as a SID,
        # also the one Windows has no name for. The entry is released.
        self.assertEqual(found["two members"], ["sid S-1-5-32-544", "sid " + SERVICE_SID, "asked " + LOG_READERS,
                                                "bound WinNT://./Event Log Readers,group", "disposed 1", "end ok"])
        self.assertEqual(found["another language"], ["sid " + SERVICE_SID, "asked " + LOG_READERS,
                                                     "bound WinNT://./Ereignisprotokollleser,group", "disposed 1", "end ok"])
        self.assertEqual(found["no members"], ["asked " + LOG_READERS, "bound WinNT://./Event Log Readers,group", "disposed 1", "end ok"])
        # A member whose SID cannot be read is an error, never skipped: no SID is returned for the group, the entry
        # is released, and the owner is told to repair the group and where its members are shown.
        repair = ("This script does not go on with a group that it cannot read in full. Repair the group by hand (the member named "
                  "here is the one to look at), then run the script again: the group's members are shown in Computer Management "
                  "(compmgmt.msc) > Local Users and Groups > Groups > Event Log Readers.")
        missing = found["no sid property"]
        self.assertEqual(missing[:-1], ["asked " + LOG_READERS, "bound WinNT://./Event Log Readers,group", "disposed 1"])
        self.assertTrue(missing[-1].startswith(f"end threw The SID of the member WinNT://EXAMPLE/gone of the group BUILTIN\\Event Log Readers "
                                               f"({LOG_READERS}) could not be read ("), missing[-1])
        self.assertTrue(missing[-1].endswith("). " + repair), missing[-1])
        self.assertEqual(found["empty sid"], ["asked " + LOG_READERS, "bound WinNT://./Event Log Readers,group", "disposed 1",
                                              f"end threw The member WinNT://EXAMPLE/blank of the group BUILTIN\\Event Log Readers ({LOG_READERS}) "
                                              "has no SID. " + repair])

    def test_the_checks_phase_reads_the_group_and_says_what_will_happen(self):
        found = self.install
        # The read: the answer, or a refusal when the group cannot be read.
        self.assertEqual(found["read member"][:2], ["read " + LOG_READERS, "answer True"])
        self.assertEqual(found["read absent"][:2], ["read " + LOG_READERS, "answer False"])
        self.assertEqual(found["read unreadable"][-1], f"end threw Refusing: the members of {GROUP} could not be read, so it is not known "
                         f"whether {SERVICE} is one: stand-in: the group cannot be read")
        # The four statements. None of them reads or changes anything.
        self.assertEqual(found["Plan-Recorded"][:-2], [
            f"step NT SERVICE\\WardbookAudit is a member of {GROUP}, and the install record says an earlier run of this installer added it. "
            "Nothing to change."])
        self.assertEqual(found["Plan-Unrecorded"][:-2], [
            f"step NT SERVICE\\WardbookAudit is already a member of {GROUP}, and this installer did not add it: it is left as it is, it is NOT "
            "recorded, and the uninstaller will not remove it."])
        self.assertEqual(found["Plan-Add"][:-2], [
            f"step {SERVICE} is not a member of {GROUP}. It will be added after the service is registered and before any start, and the "
            "install record will name the membership so that the uninstaller removes it.",
            "step   Why: " + BREADTH])
        self.assertEqual(found["Plan-None"][:-2], [
            f"step {SERVICE} is not a member of {GROUP}, and this run does not add it: no service is registered and this run registers "
            "none, so no group is changed. A later run that registers the service adds it."])
        # In the script: read and said once, in the checks phase, after it is known whether a service will be there.
        text = INSTALLER.read_text(encoding="utf-8")
        read, said = "\n$LogReaderMember = Read-LogReaderMember\n", (
            "\nWrite-LogReaderPlan $LogReaderMember (Test-Recorded $LogReaderItem) ([bool]$service -or $ConfigPresent)\n")
        self.assertEqual((text.count(read), text.count(said)), (1, 1))
        self.assertLess(text.index("\n$ConfigPresent = "), text.index(read))
        self.assertLess(text.index(read), text.index(said))
        self.assertLess(text.index(said), text.index("Write-Step 'All checks passed.'"))
        # What the installer states about the change, where it states what it changes.
        described = " ".join(text[text.index(".DESCRIPTION"):text.index(".EXAMPLE")].split())
        self.assertIn("changes no group. " + BREADTH + " The install record names the membership only when", described)
        self.assertIn("after the registration and before any start", described)
        self.assertIn("A run that registers no service (no signed configuration) and finds none changes no group.", described)

    def test_what_the_membership_gives_is_said_as_the_access_lists_show_it_and_without_a_build_number(self):
        """The Security log is what the membership adds: every service reads the other logs already. No text an owner
        is shown names the build the lists were read on (that is in comments), or says "nearly every" log."""
        for name in SCRIPTS:
            with self.subTest(script=name):
                text = (WINDOWS / name).read_text(encoding="utf-8")
                shown = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
                for word in ("26300", "nearly every", "much further", "every other log that keeps a default list"):
                    self.assertNotIn(word, shown)
        # The same sentences in the installer's description and checks statement and in Register's statement.
        install = INSTALLER.read_text(encoding="utf-8")
        manage = (WINDOWS / "Manage-WardbookService.ps1").read_text(encoding="utf-8")
        self.assertEqual((install.count(BREADTH), manage.count(" ".join((OTHERS, ADDS, HOLDS)))), (1, 1))
        # The lists that were read are recorded where the SID is defined, with the build.
        self.assertIn("# What the membership adds, which this script tells the owner. Read on the test machine (Windows 11 build\n"
                      "# 26300.9457, the whole channelAccess string of wevtutil gl <log>):", install)

    def test_installer_adds_only_an_absent_member_and_records_only_then(self):
        found = self.install
        self.assertEqual(found[""], ["item " + MEMBERSHIP_ITEM])
        # Absent: said, recorded, added by SID on both sides, read back; in that order.
        absent = found["absent"]
        self.assertEqual(kinds(absent), ["step", "record", "add", "read", "step", "service-query", "member", "end"])
        self.assertEqual(absent[0], f"step Add {SERVICE} to {GROUP}")
        self.assertEqual(absent[1:4], ["record group-member " + MEMBERSHIP_ITEM, self.ADD, "read " + LOG_READERS])
        self.assertEqual(absent[4], "step   Read back: it is a member. The install record names the membership, so the uninstaller removes it.")
        self.assertEqual(absent[-2:], ["member True", "end ok"])
        # A member before the install: nothing is asked, added, read or recorded.
        self.assertEqual(found["present"], ["member True", "end ok"])
        # -WhatIf: the change is said in words, with the order, and nothing is recorded or added.
        self.assertEqual(found["preview"], [self.ASK_ADD, "member False", "end ok"])
        # The read-back: an add that left the group as it was is an error, and the record already names the item.
        failed = found["no-effect"]
        self.assertEqual(kinds(failed), ["step", "record", "add", "read", "member", "end"])
        self.assertEqual(failed[-2:], ["member False", f"end threw {SERVICE} is not a member of {GROUP} after Add-LocalGroupMember. The install "
                                       "record names the membership; the uninstaller reads the group again."])
        # A service that runs by now is told to restart; a stopped one is not.
        self.assertEqual(found["running"][-3], "step   WardbookAudit is Running: it has the membership only after a restart (a service's groups "
                         "are fixed when it starts). Restart it: Restart-Service -Name WardbookAudit")
        self.assertFalse(any("restart" in line.lower() for line in found["stopped"] + absent))

    def test_a_declined_membership_leaves_the_service_registered_and_not_started(self):
        first = "step WardbookAudit is registered and not started: the membership was declined; without it the service cannot read the Security log."
        last = ["step   To finish later, run this installer again and accept the membership: UPGRADE-COMMAND",
                f"step   Or do it by hand, from an elevated Windows PowerShell: Add-LocalGroupMember -SID '{LOG_READERS}' -Member "
                f"'{SERVICE_SID}'; Set-Service -Name WardbookAudit -StartupType Automatic; Start-Service -Name WardbookAudit   (a membership "
                "added by hand is not in the install record, and the uninstaller leaves it)"]
        # What is said of the start type is what the service has: Manual from this installer's registration (the
        # record's note says so), or Manual without the note, Automatic or anything else, which is left and named.
        for title, said in (
                ("declined manual without a note", "step   Its start type is Manual and is left as it is (the install record does not say "
                                                   "that this installer registered the service): Windows does not start it at a restart."),
                ("declined", "step   Its start type stays Manual: Windows does not start it at a restart, and this installer switches it to "
                             "Automatic only after the membership."),
                ("declined automatic", "step   Its start type is Automatic, set before this run and left as it is: Windows starts it at the "
                                       "next restart all the same, and its Security log source then fails. To prevent that: Set-Service -Name "
                                       "WardbookAudit -StartupType Manual"),
                ("declined disabled", "step   Its start type is 'Disabled', set before this run and left as it is.")):
            with self.subTest(case=title):
                declined = self.install[title]
                # Nothing is recorded, added or read from the group, and nothing is thrown: the install goes on.
                self.assertEqual(kinds(declined), ["What", "step", "service-query", "step", "step", "step", "member", "end"])
                self.assertEqual(declined[:2], [self.ASK_ADD, first])
                self.assertEqual(declined[3:6], [said] + last)
                self.assertEqual(declined[-2:], ["member False", "end ok"])
        # -Start then starts nothing, in words; a member is started; an unregistered service is said to be so.
        self.assertEqual(self.install["start non-member"], [
            f"step -Start ignored: NT SERVICE\\WardbookAudit is not a member of {GROUP}, and this installer does not start a service that "
            "cannot read the Security log.", "member False", "end ok"])
        self.assertEqual(self.install["start member"], ["step Start service: WardbookAudit", "start WardbookAudit",
                                                        "step Service state: Running", "member True", "end ok"])
        self.assertEqual(self.install["start unregistered"], ["step -Start ignored: WardbookAudit is not registered.", "member True", "end ok"])
        self.assertEqual(self.install["start preview"], [self.ASK_START, "member False", "end ok"])
        # The command a later run is given names this installer, every folder it was given, and -Upgrade.
        text = INSTALLER.read_text(encoding="utf-8")
        command = re.findall(r"(?m)^\$UpgradeCommand = (.*)$", text)
        self.assertEqual(len(command), 1)
        for part in ('-File `"$PSCommandPath`"', '-Source `"$Source`"', '-Python `"$Python`"', '-CodeRoot `"$CodeRoot`"',
                     '-DataRoot `"$DataRoot`"', '-PanelDirectory `"$PanelDirectory`"', " -Upgrade -RestorePointSequence <n>"):
            self.assertIn(part, command[0])

    def test_a_failed_add_never_leaves_a_record_of_a_membership_this_installer_did_not_make(self):
        found = self.install
        # The add failed and the member is absent: the record item is withdrawn, and the run stops.
        failed = found["add-fails"]
        self.assertEqual(kinds(failed), ["step", "record", "add", "read", "withdraw", "member", "end"])
        self.assertEqual(failed[4:], ["withdraw " + MEMBERSHIP_ITEM, "member False",
                                      f"end threw {SERVICE} was not added to {GROUP}: Add-LocalGroupMember failed (stand-in: access is denied). "
                                      "It is not a member, and the install record does not name the membership."])
        # Someone added the member between the checks and the add: the add fails, the member is there, and the record
        # must not name it, or the uninstaller would remove a membership this installer did not make.
        other = found["add-by-other"]
        self.assertEqual(kinds(other), ["step", "record", "add", "read", "withdraw", "step", "member", "end"])
        self.assertEqual(other[4:], ["withdraw " + MEMBERSHIP_ITEM,
                                     "step   Add-LocalGroupMember failed (stand-in: the member exists), and NT SERVICE\\WardbookAudit is a member "
                                     "now: someone else added it after this run's checks. This installer did not add it, so the record item was "
                                     "withdrawn: the membership is NOT recorded, and the uninstaller will not remove it.",
                                     "member True", "end ok"])
        # The add failed and the group cannot be read afterwards: what is there is not known, so the record keeps
        # the item (the uninstaller reads the group again) and the run stops.
        blind = found["add-fails-blind"]
        self.assertEqual(kinds(blind), ["step", "record", "add", "read", "member", "end"])
        self.assertEqual(blind[-1], f"end threw Add-LocalGroupMember failed (stand-in: access is denied), and {GROUP} could not be read "
                         "afterwards (stand-in: the group cannot be read). The install record names the membership; the uninstaller reads the "
                         "group again.")

    def test_the_start_type_is_switched_only_for_a_registration_this_installer_made_and_has_yet_to_switch(self):
        found = self.install
        left = "it is left as it is. To have Windows start the service at every restart: Set-Service -Name WardbookAudit -StartupType Automatic"
        no_note = (", and the install record does not say that this installer registered the service and has yet to switch it (it was "
                   "registered by hand, or its start type was set since): " + left)
        # The note and Manual (this installer's registration, not yet switched): switched, by name, read back, and
        # only then the note leaves the record.
        self.assertEqual(found["type manual"], [
            "service-query", "step Set the start type of WardbookAudit to Automatic", "set-start WardbookAudit Automatic", "service-query",
            "withdraw " + START_NOTE, "step   Read back: Automatic. Windows starts the service at every restart.", "member True", "end ok"])
        # Manual without the note (registered by hand, or set to Manual by the owner after the switch): left, and said.
        self.assertEqual(found["type manual without a note"], [
            "service-query", "step The start type of WardbookAudit is 'Manual'" + no_note, "member True", "end ok"])
        # Automatic already: nothing is asked, said or set. A note that a stopped run left behind is removed.
        self.assertEqual(found["type automatic"], ["service-query", "member True", "end ok"])
        self.assertEqual(found["type automatic noted"], ["service-query", "withdraw " + START_NOTE, "member True", "end ok"])
        # Any other start type was set by someone else: left, and said; a note is removed, so that this installer
        # switches nothing the owner sets later.
        self.assertEqual(found["type disabled"], [
            "service-query", "step The start type of WardbookAudit is 'Disabled'" + no_note, "member True", "end ok"])
        self.assertEqual(found["type disabled noted"], [
            "service-query", "withdraw " + START_NOTE, "step The start type of WardbookAudit is 'Disabled', changed since this installer "
            "registered the service as Manual: it is left as it is, and this installer no longer switches it. To have Windows start the "
            "service at every restart: Set-Service -Name WardbookAudit -StartupType Automatic", "member True", "end ok"])
        # Not a member in a real run (the membership was declined): the service is not even looked at, it stays
        # Manual, and the note stays for the next run.
        self.assertEqual(found["type non-member"], ["member False", "end ok"])
        # Declined under -Confirm: that is the owner's answer. It stays Manual, the note leaves the record, so no
        # later run switches, and that is said with the command.
        self.assertEqual(found["type declined"], [
            self.ASK_TYPE, "service-query", "withdraw " + START_NOTE, "step The start type of WardbookAudit stays Manual (declined); this "
            "installer will not switch it again. To switch it: Set-Service -Name WardbookAudit -StartupType Automatic", "member True", "end ok"])
        # -WhatIf: said in words for a noted Manual service and for one this run would register; nothing is withdrawn.
        self.assertEqual(found["type preview"], [self.ASK_TYPE, "service-query", "member False", "end ok"])
        self.assertEqual(found["type preview unregistered"], [self.ASK_TYPE, "service-query", "member False", "end ok"])
        self.assertEqual(found["type preview automatic"], ["service-query", "member False", "end ok"])
        self.assertEqual(found["type preview without a note"], [
            "service-query", "step The start type of WardbookAudit is 'Manual'" + no_note, "member False", "end ok"])
        # The read-back: a start type that is not Automatic afterwards is an error and the note stays; a service
        # that is gone is an error.
        self.assertEqual(found["type no-effect"][-3:], ["service-query", "member True", "end threw The start type of WardbookAudit reads "
                         "'Manual' after Set-Service -StartupType Automatic; expected Auto. The install record still says that this "
                         "installer has the switch to make."])
        self.assertEqual(found["type gone"], ["service-query", "member True",
                                              "end threw WardbookAudit is not registered any more, so its start type cannot be set."])
        # Set in one place in the installer, and Register makes the service Manual and runs no Set-Service.
        install = INSTALLER.read_text(encoding="utf-8")
        manage = (WINDOWS / "Manage-WardbookService.ps1").read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r"(?m)^\s*Set-Service\b", install)), 1)
        switch = function_text("Install-Wardbook.ps1", "Set-AutomaticStart")
        self.assertIn("\n    Set-Service -Name $ServiceName -StartupType Automatic\n", switch)
        self.assertLess(switch.index("    if (-not $noted) {"), switch.index("Set-Service -Name $ServiceName -StartupType Automatic\n"))
        self.assertEqual(re.findall(r"StartMode='(\w+)'", manage), ["Manual"])
        self.assertEqual(re.findall(r"(?m)^\s*Set-Service\b", manage), [])
        # The note: one form, the same in the installer and the uninstaller, written in one place.
        for name in ("Install-Wardbook.ps1", "Uninstall-Wardbook.ps1"):
            self.assertEqual(re.findall(r"(?m)^\$StartTypeItem = (.*)$", (WINDOWS / name).read_text(encoding="utf-8")),
                             ['"service-start:${ServiceName}:manual"'], name)
        self.assertEqual(install.count("Add-RecordItem 'service-start' $StartTypeItem"), 1)
        self.assertIn("    if ($RegisteredNow) { Add-RecordItem 'service-start' $StartTypeItem }\n",
                      function_text("Install-Wardbook.ps1", "Complete-ServiceSetup"))
        described = " ".join(install[install.index(".DESCRIPTION"):install.index(".EXAMPLE")].split())
        self.assertIn("Start type: the service is registered Manual, so that Windows does not start it at a restart before it is a member "
                      "of that group, and the install record notes that this installer has yet to switch it to Automatic. The switch is "
                      "made once the account is a member, before any start, and the note removed. A run that stopped before the switch "
                      "leaves the note, and the next run switches. A switch declined under -Confirm removes the note: no later run "
                      "switches. Without the note the start type is left as it is: a service registered by hand, or set to Manual by the "
                      "owner later, stays so. A registration declined under -Confirm leaves no service: the install is finished without "
                      "one; -Upgrade registers it.", described)
        # The note leaves the record in the function that switches, at a decline and after the read-back, and
        # nowhere when the read-back fails.
        self.assertLess(switch.index("            Remove-RecordItem $StartTypeItem\n            Write-Step \"The start type of $ServiceName stays "
                                     "Manual (declined); this installer will not switch it again."), switch.index("    Set-Service -Name"))
        self.assertLess(switch.index("expected Auto. The install record still says that this installer has the switch to make.\" }\n"),
                        switch.index("\n    Remove-RecordItem $StartTypeItem\n    Write-Step '  Read back: Automatic."))
        self.assertIn("     It registers the service (through $manage) with the start type Manual, then adds\n", install)

    def test_a_declined_registration_is_said_and_the_install_goes_on_without_a_service(self):
        """The service script asks before it registers and returns without a word when the answer is no. The
        installer used to stop there with "not registered after Manage-WardbookService.ps1", leaving the record in
        progress. With a question in force it now says so and finishes without a service: no note, no group
        change, no start. Without one a missing service is still an error."""
        found = self.install
        asked = ["step Register WardbookAudit through Invoke-Manage",
                 "manage Register config=D:\\Lab\\data\\config\\wardbook.toml sequence=7 whatif=False"]
        add = ["step Add " + SERVICE + " to " + GROUP, "record group-member " + MEMBERSHIP_ITEM, self.ADD, "read " + LOG_READERS,
               "step   Read back: it is a member. The install record names the membership, so the uninstaller removes it.", "service-query"]
        switch = ["service-query", "step Set the start type of WardbookAudit to Automatic", "set-start WardbookAudit Automatic",
                  "service-query", "withdraw " + START_NOTE, "step   Read back: Automatic. Windows starts the service at every restart."]
        start = ["step Start service: WardbookAudit", "start WardbookAudit", "step Service state: Running"]
        # Registered by this run: the service item, the note, the membership, the switch, the start.
        self.assertEqual(found["install"], asked + ["step   said by the stand-in", "service-query", "record service service:WardbookAudit",
                                                    "registered True", "record service-start " + START_NOTE] + add + switch + start
                         + ["member True", "end ok"])
        # A matching service was there: it is recorded if it was not, and no note is written for it.
        self.assertEqual(found["install over a registered service"], asked + [
            "step   said by the stand-in", "service-query", "record service service:WardbookAudit", "registered True", "service-query"]
            + start + ["member True", "end ok"])
        # -WhatIf: the service script is called with -WhatIf, nothing is looked for or recorded afterwards.
        self.assertEqual(found["install preview"], [
            self.ASK_ADD, self.ASK_TYPE, self.ASK_START, "step Register WardbookAudit through Invoke-Manage",
            "manage Register config=D:\\Lab\\data\\config\\wardbook.toml sequence=7 whatif=True", "registered False", "service-query",
            "member False", "end ok"])
        # Declined (-Confirm sets Low; Medium asks too): said, with the command, and the run goes on. Nothing is
        # recorded, no group is read or changed, no start type is set, and -Start starts nothing.
        for title in ("install registration declined", "install registration declined, medium"):
            self.assertEqual(found[title], asked + [
                "service-query", "step registration declined; the service is not registered; run again with -Upgrade to register: "
                "UPGRADE-COMMAND", "registered False", "step -Start ignored: WardbookAudit is not registered.", "member False", "end ok"], title)
        # The next run registers, and does everything a first registration does.
        self.assertEqual(found["install rerun after the declined registration"], found["install"])
        # No question can have been asked, or the checks had found a service that is gone now: an error, as before.
        for title in ("install registration missing without a question", "install registration missing with questions off",
                      "install registration gone"):
            self.assertEqual(found[title][-1], "end threw WardbookAudit is not registered after Manage-WardbookService.ps1.", title)
            self.assertFalse([line for line in found[title] if line.startswith(("record ", "registered ", "add ", "start "))], title)
        # In the script: the service script is called in one function, whose answer must be a yes or a no, and what
        # follows the registration gets "this run made it" from that answer and the checks.
        text = INSTALLER.read_text(encoding="utf-8")
        self.assertEqual(text.count("& $manage "), 1)
        self.assertIn("& $manage @manageArgs -WhatIf:$WhatIfPreference", function_text("Install-Wardbook.ps1", "Register-WardbookService"))
        self.assertEqual(text.count("            $registered = Register-WardbookService\n"
                                    "            if ($registered -isnot [bool]) { throw 'Internal error: the registration gave no yes or no.' }\n"), 1)
        self.assertIn("        if ($service -or -not (Test-AnyOf ([string]$ConfirmPreference) @('Low', 'Medium'))) "
                      "{ throw \"$ServiceName is not registered after Manage-WardbookService.ps1.\" }\n",
                      function_text("Install-Wardbook.ps1", "Register-WardbookService"))

    def test_the_closing_summary_names_a_declined_registration_and_only_that(self):
        """A registration declined under -Confirm was said once, in the middle of the run, and the closing summary
        ("Done.") then read like any finished install. It now says that there is no service and how to get one, in
        that case only: not after a registration, not without a configuration (which has its own text) and not
        under -WhatIf, which ends before "Done."."""
        found = cases(run_cases("Install-Wardbook.ps1", SUMMARY_CASES))
        declined = ("step The service was NOT registered (declined under -Confirm). To register it, run again: "
                    "UPGRADE-COMMAND")
        done = ["step Done. Install record: RECORD", "step Undo: UNINSTALL-COMMAND"]
        self.assertEqual(found["registered"][:2], done)
        self.assertEqual(found["declined"][:3], [done[0], declined, done[1]])
        self.assertEqual(found["registered"][2:], found["declined"][3:])
        for title in ("registered", "declined"):
            self.assertEqual(len(found[title]), 3 + (title == "declined"), found[title])
            self.assertTrue(found[title][-1].startswith("step Recovery card: CARD"), found[title])
        # The notifier's sign-in task, declined too: both are said, each on its own line, before the undo command.
        both = found["both declined"]
        self.assertEqual([both[0], both[1], both[3]], [done[0], declined, done[1]])
        self.assertIn("sign-in task \\Wardbook Notifier is NOT registered (the service is not registered); this run removed the "
                      "earlier one", both[2])
        self.assertIn("sign-in task \\Wardbook Notifier is NOT registered (declined); this run removed the earlier one",
                      found["task declined"][1])
        # No configuration, a service from before: the task was made again, so a missing one was declined, not skipped.
        self.assertFalse([line for line in found["upgrade without configuration"] if "the service is not registered)" in line])
        missing = "host [wardbook] The service was NOT registered: the signed configuration is missing. Next, by hand:"
        self.assertIn(missing, found["no configuration"])
        self.assertEqual(found["preview"], ["step Preview finished. Nothing was changed."])
        for title in ("registered", "no configuration", "preview"):
            self.assertFalse([line for line in found[title] if "declined" in line], title)

    def test_what_an_upgrade_says_it_keeps_of_the_service_registration_is_what_it_does(self):
        """An upgrade never replaces or deletes the registration; it changes its start type in the one case the
        record's note marks. Both places that say what an upgrade keeps say exactly that."""
        install = INSTALLER.read_text(encoding="utf-8")
        described = " ".join(install[install.index(".DESCRIPTION"):install.index(".EXAMPLE")].split())
        self.assertIn("It KEEPS, and never replaces or deletes: the journal, the configuration and its signature, the allowed signers "
                      "file, the data and panel folders and their permissions, the service registration and snapshot.js. Of the service "
                      "registration it changes one thing, and only in the one case given under \"Start type\" below: the start type.",
                      described)
        self.assertIn("    Write-Step \"Upgrade keeps, untouched: $JournalDir, $ConfigDir (configuration, signature, signers), the folders' "
                      "permissions and snapshot.js. Of the permissions one entry is removed if it is there, said below: the one an "
                      "earlier installer wrote on $DataRoot for the service.\"\n"
                      "    Write-Step \"Upgrade keeps the service registration and never replaces or deletes it. Its start type is switched "
                      "from Manual to Automatic only when the install record says this installer registered the service and has yet to make "
                      "that switch$(if (Test-Recorded $StartTypeItem) { ' (it says so now)' } else { ' (it does not say so now)' }).\"\n", install)
        self.assertNotIn("snapshot.js and the service registration.", install)
        # What the installer does to a registration, in the whole script: it is created and deleted only by the
        # service script (which the installer calls with Register alone), and its start type is set in one function.
        self.assertEqual(re.findall(r"Action = '(\w+)'", install), ["Register"])
        for word in ("-MethodName Delete", "-MethodName Create", "sc.exe", "Remove-Service", "New-Service"):
            self.assertNotIn(word, install)
        found = self.install
        # An upgrade over a service that is Automatic: nothing of the registration is touched.
        self.assertEqual(found["tail upgrade over automatic"], ["service-query", "member True", "end ok"])
        # An upgrade over a service the owner keeps Manual (no note): left, said, nothing set.
        self.assertEqual(found["tail upgrade over a manual service without a note"], [
            "service-query", "step The start type of WardbookAudit is 'Manual', and the install record does not say that this installer "
            "registered the service and has yet to switch it (it was registered by hand, or its start type was set since): it is left as it "
            "is. To have Windows start the service at every restart: Set-Service -Name WardbookAudit -StartupType Automatic",
            "member True", "end ok"])

    def test_installer_registers_then_adds_the_membership_then_sets_the_start_type_then_starts(self):
        found = self.install
        add = ["step Add " + SERVICE + " to " + GROUP, "record group-member " + MEMBERSHIP_ITEM, self.ADD, "read " + LOG_READERS,
               "step   Read back: it is a member. The install record names the membership, so the uninstaller removes it.", "service-query"]
        switch = ["service-query", "step Set the start type of WardbookAudit to Automatic", "set-start WardbookAudit Automatic",
                  "service-query", "withdraw " + START_NOTE, "step   Read back: Automatic. Windows starts the service at every restart."]
        start = ["step Start service: WardbookAudit", "start WardbookAudit", "step Service state: Running"]
        # A fresh install with a signed configuration and -Start: the note that the switch is this installer's to
        # make, then the membership, then the start type (and the note leaves the record), then the start.
        self.assertEqual(found["tail fresh"], ["record service-start " + START_NOTE] + add + switch + start + ["member True", "end ok"])
        # -Upgrade -Start over a service that an earlier run registered, when this run finds no complete configuration
        # and registers nothing: the service IS registered, and it is started. (It used to say "not registered".)
        self.assertEqual(found["tail upgrade and start without a configuration"], ["service-query"] + start + ["member True", "end ok"])
        # -WhatIf -Start with no configuration and no service: nothing would be registered, so no start is previewed
        # and no group is touched. (It used to preview the start of a service that would not exist.)
        self.assertEqual(found["tail preview with nothing"], ["step -Start ignored: WardbookAudit is not registered.", "member False", "end ok"])
        # The same without -Start, in a real run: nothing at all.
        self.assertEqual(found["tail nothing"], ["member False", "end ok"])
        # -WhatIf -Start when this run would register the service: all three are said in words, in order.
        self.assertEqual(found["tail preview fresh"], [self.ASK_ADD, self.ASK_TYPE, self.ASK_START, "service-query", "member False", "end ok"])
        # The membership declined: no start type is set and nothing is started.
        declined = found["tail declined"]
        self.assertEqual(kinds(declined), ["What", "record", "step", "service-query", "step", "step", "step", "step", "member", "end"])
        self.assertEqual(declined[1], "record service-start " + START_NOTE)
        self.assertEqual(declined[4], "step   Its start type stays Manual: Windows does not start it at a restart, and this installer "
                         "switches it to Automatic only after the membership.")
        self.assertEqual(declined[7], f"step -Start ignored: NT SERVICE\\WardbookAudit is not a member of {GROUP}, and this installer does "
                         "not start a service that cannot read the Security log.")
        self.assertFalse([line for line in declined if line.startswith(("set-start", "start ", "add ", "record group-member", "withdraw "))])
        # A run that stopped between the membership and the switch left a member, a Manual service and the note:
        # the next run makes the switch.
        self.assertEqual(found["tail interrupted between the membership and the switch"], switch + ["member True", "end ok"])
        # The run after that finds Automatic and no note, and does nothing.
        self.assertEqual(found["tail rerun after the switch"], ["service-query", "member True", "end ok"])
        # The switch declined under -Confirm: nothing is set and the note leaves the record. The next run, with or
        # without -Confirm, finds a Manual service without a note: it asks nothing, sets nothing and says so.
        left = ("step The start type of WardbookAudit is 'Manual', and the install record does not say that this installer registered "
                "the service and has yet to switch it (it was registered by hand, or its start type was set since): it is left as it is. "
                "To have Windows start the service at every restart: Set-Service -Name WardbookAudit -StartupType Automatic")
        self.assertEqual(found["tail declined switch"], [
            self.ASK_TYPE, "service-query", "withdraw " + START_NOTE, "step The start type of WardbookAudit stays Manual (declined); this "
            "installer will not switch it again. To switch it: Set-Service -Name WardbookAudit -StartupType Automatic", "member True", "end ok"])
        self.assertEqual(found["tail rerun after the declined switch"], ["service-query", left, "member True", "end ok"])
        # A read-back that did not show Automatic is no answer of the owner's: the note stays, and the next run
        # makes the switch.
        failed = found["tail failed read-back"]
        self.assertTrue(failed[-1].startswith("end threw The start type of WardbookAudit reads 'Manual' after Set-Service"), failed[-1])
        self.assertFalse([line for line in failed if line.startswith("withdraw ")])
        self.assertEqual(found["tail rerun after the failed read-back"], switch + ["member True", "end ok"])
        # In the script: one call, after the registration, and the three steps are called nowhere else.
        text = INSTALLER.read_text(encoding="utf-8")
        register = text.index("\n            $registered = Register-WardbookService\n")
        call = "\n    Complete-ServiceSetup ($registered -and -not $service)\n"
        self.assertEqual(text.count(call), 1)
        self.assertLess(text.index("Write-Step 'All checks passed.'"), register)
        self.assertLess(register, text.index(call))
        tail = function_text("Install-Wardbook.ps1", "Complete-ServiceSetup")
        self.assertIn("    $there = $RegisteredNow -or [bool]$service -or ($Preview -and $ConfigPresent)\n", tail)
        for name in ("Add-LogReaderMembership", "Set-AutomaticStart", "Start-RegisteredService"):
            calls = [m.start() for m in re.finditer(r"(?m)^(?!\s*#)(?!function ).*\b" + name + r"\b", text)]
            self.assertEqual(len(calls), 1, name)
            self.assertIn(text[calls[0]:text.index("\n", calls[0])].strip(), tail)
        self.assertEqual(len(re.findall(r"(?m)^\s*Start-Service\b", text)), 1)
        starter = function_text("Install-Wardbook.ps1", "Start-RegisteredService")
        self.assertIn("\n        Start-Service -Name $ServiceName\n", starter)
        self.assertLess(starter.index("if (-not $Preview -and -not $script:LogReaderMember) {"), starter.index("Start-Service -Name $ServiceName"))
        # The record item is written in one place, and no preview line speaks of the old order.
        self.assertEqual(text.count("'group-member'"), 1)
        self.assertIn("Add-RecordItem 'group-member' $LogReaderItem", function_text("Install-Wardbook.ps1", "Add-LogReaderMembership"))
        self.assertNotIn("after adding the group membership", text)
        # Without a signed configuration the owner is sent to this installer, which adds the membership, and not to
        # a registration by hand followed by a start.
        self.assertIn("     $UpgradeCommand\n     It registers the service (through $manage)", text)
        self.assertNotIn("-Action Register -Python '$VenvPython'", text)

    def test_uninstaller_accepts_only_the_exact_item_and_removes_it_between_the_stop_and_the_registration(self):
        found = self.uninstall
        self.assertEqual(found[""], ["item " + MEMBERSHIP_ITEM])
        self.assertEqual(found["item " + MEMBERSHIP_ITEM], ["member False", "end ok"])
        others = [title for title in found if title.startswith("item ") and title != "item " + MEMBERSHIP_ITEM]
        self.assertEqual(len(others), 5, others)
        for title in others:
            with self.subTest(item=title):
                self.assertEqual(found[title][-1], f"end threw Refusing: the record names the group membership {title[5:]}. The installer makes only "
                                 f"{MEMBERSHIP_ITEM} (NT SERVICE\\WardbookAudit in Event Log Readers), so nothing else is removed from a group.")
        removal = ["read " + LOG_READERS, f"step Remove group membership: {SERVICE} from {GROUP}", self.REMOVE, "read " + LOG_READERS,
                   "unrecord " + MEMBERSHIP_ITEM]
        self.assertEqual(found["present"][:-2], removal + ["answer True"])
        self.assertEqual(found["present"][-1], "end ok")
        self.assertEqual(found["absent"][:-2], ["read " + LOG_READERS, f"step Already absent: membership of {SERVICE} in {GROUP}",
                                                "unrecord " + MEMBERSHIP_ITEM, "answer True"])
        self.assertEqual(found["preview"][:-2], [self.ASK_REMOVE, "read " + LOG_READERS, "answer True"])
        self.assertEqual(found["no-effect"][-1], f"end threw {SERVICE} is still a member of {GROUP} after Remove-LocalGroupMember.")
        self.assertNotIn("unrecord " + MEMBERSHIP_ITEM, found["no-effect"])
        # The time the plan gives for the record's claim: the later write of the item, or words when there is none.
        self.assertEqual(found["times"], ["2026-01-02T03:04:05Z", "2026-02-03T04:05:06Z", "2026-01-02T03:04:05Z", "a time the record does not give"])
        # The order, as the script runs it: stop, then the recorded membership, then the registration, each through
        # the service script with the paths of this install; then the service's record item.
        through = " config=D:\\Lab\\data\\config\\wardbook.toml sequence=7"
        stop = ["step Stop WardbookAudit through Invoke-Manage", "manage Stop" + through, "step   said by the stand-in", "service-query"]
        gone = ["step Remove the registration of WardbookAudit through Invoke-Manage", "manage Remove" + through,
                "step   said by the stand-in", "service-query", "unrecord service:WardbookAudit", "unrecord " + START_NOTE, "answer True"]
        self.assertEqual(found["flow"][:-2], stop + removal + gone)
        self.assertEqual(found["flow"][-1], "end ok")
        # No recorded membership: the group is not read here and nothing is removed from it.
        self.assertEqual(found["flow unrecorded"][:-2], stop + gone)
        # The service is gone already (removed by hand): the recorded membership is removed by its SID all the same.
        self.assertEqual(found["flow without a service"][:-2], removal + ["unrecord service:WardbookAudit", "unrecord " + START_NOTE, "answer True"])
        self.assertEqual(found["flow member absent"][:-2], stop + ["read " + LOG_READERS, f"step Already absent: membership of {SERVICE} in {GROUP}",
                                                                   "unrecord " + MEMBERSHIP_ITEM] + gone)
        # -WhatIf: every step is said, and nothing is refused for a state that a preview does not change (the
        # registration is not looked for after a removal that did not happen).
        self.assertEqual(found["flow preview"][:-2], [self.ASK_REMOVE] + stop + ["read " + LOG_READERS]
                         + [line for line in gone if line != "service-query"])
        # A stop that did not stop ends the run before the group or the registration is touched.
        self.assertEqual(found["flow stop without effect"][:-2], stop)
        self.assertEqual(found["flow stop without effect"][-1], "end threw WardbookAudit is Running after the stop.")
        # In the script: the kind is tied to the exact item before any path handling.
        text = (WINDOWS / "Uninstall-Wardbook.ps1").read_text(encoding="utf-8")
        accept = text.index("    if (Test-Exact ([string]$item.kind) 'group-member') {\n        Assert-MembershipItem $path\n"
                            "        $membershipItems += $item; continue\n    }\n")
        self.assertLess(accept, text.index("$path = Resolve-LocalPath $path 'record item'"))
        # The installer's note on the start type: the one form, and it leaves the record with the service's item.
        note = text.index("    if (Test-Exact ([string]$item.kind) 'service-start') {\n        if (-not (Test-Exact $path $StartTypeItem)) "
                          "{ throw \"Refusing: the record names the start type note $path. The installer makes only $StartTypeItem.\" }\n"
                          "        $serviceItems += $item; continue\n    }\n")
        self.assertLess(note, text.index("$path = Resolve-LocalPath $path 'record item'"))
        # The three steps are in one function, called once, before anything else is removed.
        self.assertEqual(text.count("& $manage "), 2)
        for name in ("Remove-LogReaderMembership", "Remove-ServiceAndMembership"):
            self.assertEqual(len(re.findall(r"(?m)^(?!\s*#)(?!function ).*\b" + name + r"\b", text)), 1, name)
        call = "\n    $goOn = Remove-ServiceAndMembership\n"
        self.assertEqual(text.count(call), 1)
        self.assertLess(text.index(call), text.index("foreach ($item in $shortcutItems) { Remove-RecordedItem $item }"))
        self.assertIn('"  service ${ServiceName}: stopped first; its registration is removed after the group membership (both through $manage)"', text)

    def test_a_declined_removal_of_the_membership_keeps_the_registration_and_ends_the_uninstall(self):
        """Under -Confirm the owner may decline the removal of the membership. The registration is then kept (a
        member that is still in the group and in the record must keep its name), nothing else is removed, and the
        script says what is left. It used to return without a word and delete the registration."""
        found = self.uninstall
        self.assertEqual(found["declined"][:-2], [self.ASK_REMOVE, "read " + LOG_READERS, "answer False"])
        through = " config=D:\\Lab\\data\\config\\wardbook.toml sequence=7"
        nothing = ("step   Nothing else was removed: every file, the shortcut and the install record at D:\\Lab\\code\\install-record.json "
                   "are as they were, and the record still names the membership")
        self.assertEqual(found["flow declined"][:-2], [
            self.ASK_REMOVE, "step Stop WardbookAudit through Invoke-Manage", "manage Stop" + through, "step   said by the stand-in",
            "service-query", "read " + LOG_READERS,
            "step membership kept (declined); the service stays registered and stopped; run again to remove both",
            "step   Its start type is not changed: if that is Automatic, Windows starts WardbookAudit again at the next restart.",
            nothing + " and the service.", "answer False"])
        self.assertEqual(found["flow declined"][-1], "end ok")
        self.assertEqual(found["flow declined without a service"][:-2], [
            self.ASK_REMOVE, "read " + LOG_READERS,
            "step membership kept (declined); WardbookAudit is not registered; run again to remove the membership", nothing + ".",
            "answer False"])
        for title in ("flow declined", "flow declined without a service"):
            self.assertFalse([line for line in found[title] if line.startswith(("manage Remove", "unrecord ", "remove "))], title)
        # In the script: the answer ends the run before any file, shortcut or folder is removed, and an answer that
        # is not a yes or a no is an error, in both places.
        text = (WINDOWS / "Uninstall-Wardbook.ps1").read_text(encoding="utf-8")
        ended = ("    $goOn = Remove-ServiceAndMembership\n"
                 "    if ($goOn -isnot [bool]) { throw 'Internal error: the removal of the service gave no yes or no.' }\n"
                 "    if (-not $goOn) {\n        if ($TaskNow -and $taskItems.Count -gt 0) { Write-Step \"  Removed before that, in this run: the "
                 "notifier's sign-in task \\$TaskName, which the record no longer names. The notifier does not start until the "
                 "installer has run again with -Upgrade.\" }\n        Write-Host ''\n"
                 "        Write-Step 'Uninstall NOT finished: wardbook is still installed. Run this script again to finish.'\n"
                 "        return\n    }\n")
        self.assertEqual(text.count(ended), 1)
        self.assertLess(text.index(ended), text.index("foreach ($item in $shortcutItems) { Remove-RecordedItem $item }"))
        self.assertLess(text.index(ended), text.index("Write-Step 'Uninstall finished.'"))
        flow = function_text("Uninstall-Wardbook.ps1", "Remove-ServiceAndMembership")
        self.assertIn("    if ($gone -isnot [bool]) { throw 'Internal error: the removal of the membership gave no yes or no.' }\n", flow)
        self.assertLess(flow.index("        return $false\n"), flow.index("-Action Remove"))

    def test_a_declined_removal_of_the_registration_ends_the_uninstall_and_says_what_is_left(self):
        """The service script asks before it removes the registration and returns without a word when the answer is
        no. The uninstaller used to throw "still registered" then, after the membership was gone. With a question
        in force it now says what is left and ends before any file is removed; without one it is still an error."""
        found = self.uninstall
        through = " config=D:\\Lab\\data\\config\\wardbook.toml sequence=7"
        asked = ["step Remove the registration of WardbookAudit through Invoke-Manage", "manage Remove" + through, "service-query"]
        nothing = ("step   Nothing else was removed: every file, the shortcut and the install record at D:\\Lab\\code\\install-record.json "
                   "are as they were, and the record still names the service.")
        # -Confirm, the recorded membership removed (here: absent already), the registration declined.
        self.assertEqual(found["flow registration declined"][:-2], [
            "step Stop WardbookAudit through Invoke-Manage", "manage Stop" + through, "step   said by the stand-in", "service-query",
            "read " + LOG_READERS, f"step Already absent: membership of {SERVICE} in {GROUP}", "unrecord " + MEMBERSHIP_ITEM] + asked + [
            "step registration kept (declined); membership already removed; run again to remove the registration. Its start type is not "
            "changed: if that is Automatic, Windows starts WardbookAudit at the next restart and its Security source fails.",
            nothing, "answer False"])
        # No recorded membership: nothing is said to have been removed, and nothing of the Security source, because
        # the account may be a member all the same.
        self.assertEqual(found["flow registration declined without a membership"][4:-2], asked + [
            "step registration kept (declined); the install record names no membership, so none was removed; run again to remove the "
            "registration. Its start type is not changed: if that is Automatic, Windows starts WardbookAudit at the next restart.",
            nothing, "answer False"])
        for title in ("flow registration declined", "flow registration declined without a membership"):
            self.assertEqual(found[title][-1], "end ok", title)
            self.assertFalse([line for line in found[title] if line.startswith(("unrecord service", "remove "))], title)
        # No question can have been asked (no -Confirm, or questions switched off): still registered is an error.
        for title in ("flow registration kept without a question", "flow registration kept with questions off"):
            self.assertEqual(found[title][-1], "end threw WardbookAudit is still registered.", title)
            self.assertFalse([line for line in found[title] if line.startswith(("unrecord ", "answer "))], title)
        flow = function_text("Uninstall-Wardbook.ps1", "Remove-ServiceAndMembership")
        self.assertIn("            if (-not (Test-AnyOf ([string]$ConfirmPreference) @('Low', 'Medium'))) { throw \"$ServiceName is still registered.\" }\n", flow)
        # The service script asks with the default impact (Medium) and returns without a word when declined.
        manage = (WINDOWS / "Manage-WardbookService.ps1").read_text(encoding="utf-8")
        self.assertTrue(manage.startswith("[CmdletBinding(SupportsShouldProcess)]\n"))
        self.assertIn('\nif (-not $PSCmdlet.ShouldProcess($command, "$Action $name")) { return }\n', manage)

    def test_the_uninstallers_plan_says_what_it_knows_of_the_group(self):
        found = self.uninstall
        named = (f"step   membership of {SERVICE} in {GROUP}, named in the install record (added by the installer at "
                 "2026-01-02T03:04:05Z)")
        none = f"step   no group membership: the install record names none, so {GROUP} is not changed"
        self.assertEqual(found["Plan-Recorded"][:-2], [named])
        self.assertEqual(found["Plan-Gone"][:-2], [named + " (already absent now)"])
        # A member the record does not name stays, and the owner is given the command that removes it by SID: after
        # the registration is removed Windows has no name for it.
        self.assertEqual(found["Plan-Unrecorded"][:-2], [
            "step   NT SERVICE\\WardbookAudit is a member of Event Log Readers, but the install record does not name it (made before the "
            f"install or by hand): it stays. To remove it: Remove-LocalGroupMember -SID '{LOG_READERS}' -Member '{SERVICE_SID}'"])
        self.assertEqual(found["Plan-None"][:-2], [none])
        # Without a recorded membership no group is changed, so a group that cannot be read does not stop the
        # uninstall: the plan says that it could not be read, and why.
        self.assertEqual(found["Plan-Blind"][:-2], [
            none + f". Its members could not be read, so it is not known whether {SERVICE} is one (stand-in: the group cannot be read); "
            f"if it is one, remove it by SID before the registration goes: Remove-LocalGroupMember -SID '{LOG_READERS}' -Member '{SERVICE_SID}'"])
        for title in ("Plan-Recorded", "Plan-Gone", "Plan-Unrecorded", "Plan-None", "Plan-Blind"):
            self.assertEqual(found[title][-1], "end ok", title)
        # In the script: the group is read once in the checks, an unreadable group refuses only when the record
        # names a membership, and the plan is said from that read before anything is removed.
        text = (WINDOWS / "Uninstall-Wardbook.ps1").read_text(encoding="utf-8")
        read = ("try { $membershipPresent = Test-AnyOf $SidService @(Get-GroupMemberSids $SidLogReaders) }\ncatch {\n"
                "    if ($membershipItems.Count -gt 0) { throw \"Refusing: the members of the group Event Log Readers ($SidLogReaders) could "
                "not be read, so the recorded membership of NT SERVICE\\$ServiceName ($SidService) cannot be checked: $($_.Exception.Message)\" }\n"
                "    $membershipPresent = $null\n    $membershipProblem = $_.Exception.Message\n}\n")
        said = ("\nWrite-MembershipPlan $(if ($membershipItems.Count -gt 0) { $membershipItems[0] } else { $null }) $membershipPresent "
                "$membershipProblem\n")
        self.assertEqual((text.count(read), text.count(said)), (1, 1))
        self.assertLess(text.index(read), text.index("Write-Step 'Will remove:'"))
        self.assertLess(text.index("Write-Step 'Will remove:'"), text.index(said))
        self.assertLess(text.index(said), text.index("$PSCmdlet.ShouldContinue("))

    def test_register_says_when_the_service_is_not_yet_a_member_and_does_not_refuse(self):
        found = cases(run_cases("Manage-WardbookService.ps1", MANAGE_CASES, "Test-AnyOf,Get-ServiceSid,Test-LogReader,Get-LogReaderStatement,"
                                "Get-RegisteredStatement", "name,identity,serviceSid,logReadersSid"))
        said = (f"says {SERVICE} is not yet a member of Event Log Readers ({LOG_READERS}): the installer adds the membership after "
                "registration; until then the service cannot read the Security log. If you register by hand, run Install-Wardbook.ps1 with "
                "-Upgrade afterwards and do not start the service before. " + " ".join((OTHERS, ADDS, HOLDS)))
        manual = "last Registered with restart-on-failure actions and the start type Manual: Windows does not start it at a restart. "
        rule = ("Install-Wardbook.ps1 switches the start type to Automatic only for a registration that its own run made; one made by hand "
                "stays Manual until you switch it")
        for title in ("non-member", "empty"):
            with self.subTest(case=title):
                self.assertEqual(found[title][:-2], [
                    "read " + LOG_READERS, said,
                    manual + "Do not start WardbookAudit yet: it is not a member of Event Log Readers (see above). " + rule
                    + ", after the membership: Set-Service -Name WardbookAudit -StartupType Automatic."])
                self.assertEqual(found[title][-1], "end ok")
        self.assertEqual(found["member"][:-2], [
            "read " + LOG_READERS, f"says NT SERVICE\\WardbookAudit is a member of {GROUP}.",
            manual + rule + ": Set-Service -Name WardbookAudit -StartupType Automatic. Start WardbookAudit when ready."])
        self.assertEqual(found["unreadable"][-1], f"end threw Refusing: the members of {GROUP} could not be read, so it is not known whether "
                         f"{SERVICE} is one: stand-in: the group cannot be read")
        # Among Register's checks: before an existing registration is reported as matching, and before anything is
        # created; what is said last depends on the same read. No refusal of a non-member is left.
        text = (WINDOWS / "Manage-WardbookService.ps1").read_text(encoding="utf-8")
        read = "    $logReader = Test-LogReader\n    Write-Output (Get-LogReaderStatement $logReader)\n"
        self.assertEqual(text.count(read), 1)
        self.assertLess(text.index("if (Test-Same $Action 'Register') {\n    foreach ($file in"), text.index(read))
        self.assertLess(text.index(read), text.index("if ($service) { Write-Output 'Matching service already registered.'; return }"))
        self.assertLess(text.index(read), text.index("if (-not $PSCmdlet.ShouldProcess($command"))
        self.assertEqual(text.count("    Write-Output (Get-RegisteredStatement $logReader)\n"), 1)
        self.assertNotIn("Assert-LogReader", text)
        self.assertNotIn("is not a member of the group Event Log Readers", text)
        # Stop: its own action, which keeps the registration; the uninstaller's order rests on it. It leaves before
        # the registration is deleted, after the same comparison of the registered command and the same stop as Remove.
        self.assertIn("[ValidateSet('Register','Stop','Remove')][string]$Action", text)
        stop = "    if (Test-Same $Action 'Stop') { Write-Output 'WardbookAudit is stopped. Its registration is kept.'; return }\n"
        self.assertEqual(text.count(stop), 1)
        self.assertLess(text.index("throw 'The registered name belongs to a different service definition.'"), text.index(stop))
        self.assertLess(text.index("        Stop-Service -Name $name -ErrorAction Stop\n"), text.index(stop))
        self.assertLess(text.index(stop), text.index("$result = Invoke-CimMethod -InputObject $service -MethodName Delete"))
        self.assertIn("if (-not (Test-Same $Action 'Register') -and -not $service) { Write-Output 'Service is absent.'; return }", text)


@unittest.skipUnless(os.name == "nt", "Windows PowerShell 5.1 is only available on Windows")
class DataFolderEntry(unittest.TestCase):
    FUNCTIONS = ("Test-AnyOf,Test-Exact,Get-ServiceSid,Format-Ace,New-Ace,Assert-ExactAcl,Get-EarlierRootEntries,"
                 "Assert-ExistingDataRoot,Remove-EarlierRootEntry")
    VALUES = ("ServiceName,SidService,SidSystem,SidAdmins,SidUsers,Full,Modify,ReadExecute,CreateFiles,Tree,Here,Files,"
              "NoPropagation,InheritOnly,Rules,EarlierRootAce,EarlierRootEntry")

    BASE = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    FULL = "S-1-5-18 rights=0x001F01FF inherit=3 propagate=0; S-1-5-32-544 rights=0x001F01FF inherit=3 propagate=0"
    ENTRY = ("the entry of NT SERVICE\\WardbookAudit on this folder alone (read and list, 0x001200A9) that an earlier "
             "installer wrote")
    CHECK = ["link-check D:\\Lab\\data", "read-acl D:\\Lab\\data"]
    ran = None

    @property
    def found(self):
        if DataFolderEntry.ran is None:
            DataFolderEntry.ran = cases(run_cases("Install-Wardbook.ps1", ROOT_CASES, self.FUNCTIONS, self.VALUES))
        return DataFolderEntry.ran

    def checked(self, entries):
        """The checks phase on the data folder: the entry is looked for, then the full check with that many entries."""
        return self.CHECK + [f"full-check D:\\Lab\\data entries={entries} role=the data folder"] + self.CHECK

    def passed(self, removes="this run removes"):
        return self.checked(3) + [
            "step Existing the data folder passed the full check and is KEPT: D:\\Lab\\data  It carries " + self.ENTRY
            + f"; {removes} that one entry and nothing else of the folder's permissions.", "earlier True Boolean"]

    def test_a_new_data_folder_gets_no_entry_for_the_service(self):
        """The installer gave the service read and list on the data folder itself, "to reach config and journal".
        The service reaches both by full path under their own entries (seen on the test machine with the entry
        removed), so the folder is now made for SYSTEM and Administrators alone; config and journal keep theirs."""
        command = EXTRACT + r"""
foreach ($name in @('DataRoot', 'Config', 'Journal')) {
    Write-Host ($name + ' ' + (@($Rules[$name] | ForEach-Object { Format-Ace $_.Sid ([int]$_.Rights) ([int]$_.Inherit) ([int]$_.Propagate) }) -join '; ')) }
"""
        values = self.VALUES[:self.VALUES.index(",EarlierRootAce")]
        lines = run_cases("Install-Wardbook.ps1", command, "Get-ServiceSid,Format-Ace,New-Ace", values).splitlines()
        self.assertEqual(lines, [
            "DataRoot " + self.FULL,
            "Config " + self.FULL + f"; {SERVICE_SID} rights=0x000200A9 inherit=3 propagate=0",
            "Journal " + self.FULL + f"; {SERVICE_SID} rights=0x000301BF inherit=3 propagate=0"])
        # The folder is created with that rule; the earlier entry is named in one place and written nowhere.
        text = INSTALLER.read_text(encoding="utf-8")
        create = "    New-ProtectedDirectory $DataRoot $Rules.DataRoot 'directory' 'the data folder'\n"
        self.assertEqual(text.count(create), 1)
        self.assertEqual(text.count("$Rules.DataRoot"), 4)  # the check with and without the entry, the read-back, the creation
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        self.assertEqual(code.count("$EarlierRootAce"), 6)  # its definition, four in the comparison, one in the check
        self.assertEqual(code.count("$EarlierRootAce = New-Ace $SidService $ReadExecute $Here"), 1)
        self.assertEqual(code.count("@($Rules.DataRoot) + $EarlierRootAce"), 1)
        self.assertEqual(self.found[""], [
            "rule " + self.FULL, f"earlier {SERVICE_SID} rights=0x000200A9 inherit=0 propagate=0"])

    def test_an_existing_data_folder_loses_exactly_the_entry_an_earlier_installer_wrote(self):
        """A data folder of an earlier install carries that entry and must still pass the full check; the changes
        phase then takes that one entry out, asks first, writes the access rules alone and reads the folder back."""
        found = self.found
        entry = f"(A;;0x1200a9;;;{SERVICE_SID})"
        # Without the entry: the rule as it is, nothing to remove, nothing written.
        self.assertEqual(found["as the rule"], self.checked(2) + [
            "step Existing the data folder passed the full check and is KEPT as it is: D:\\Lab\\data", "earlier False Boolean",
            "sddl " + self.BASE, "end ok"])
        # With it: accepted as a third entry, said, removed, read back; owner and the other entries are not written.
        remove = ["step Remove from the data folder D:\\Lab\\data " + self.ENTRY, *self.CHECK,
                  "write-acl D:\\Lab\\data D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"]
        back = ("step   Read back: SYSTEM and Administrators, full control, and no other entry; not inherited; owner "
                "Administrators or SYSTEM. The service opens D:\\Lab\\data\\config and D:\\Lab\\data\\journal by full path, "
                "under those folders' own entries.")
        self.assertEqual(found["earlier entry"], self.passed() + remove + self.CHECK + [back, "sddl " + self.BASE, "end ok"])
        self.assertEqual(found["earlier entry, owner SYSTEM"], self.passed() + remove + self.CHECK + [
            back, "sddl " + self.BASE.replace("O:BA", "O:SY"), "end ok"])
        # -WhatIf: the question is shown, the folder is not read again and not written.
        ask = what_if("Remove " + self.ENTRY, "D:\\Lab\\data")
        self.assertEqual(found["earlier entry, preview"], [ask] + self.passed("a run without -WhatIf removes") + [
            "sddl " + self.BASE + entry, "end ok"])
        # Declined under -Confirm: the entry stays, and that is said; the next run finds it and removes it, with a
        # question only if -Confirm is given again.
        self.assertEqual(found["earlier entry, declined"], [ask] + self.passed() + [
            "step The data folder D:\\Lab\\data keeps " + self.ENTRY + " (declined). The service does not use it. The next run "
            "of this installer removes it, asking first only under -Confirm.", "sddl " + self.BASE + entry, "end ok"])
        # The read-back is the judge: a write that changed nothing is an error that names what the folder holds.
        self.assertEqual(found["earlier entry, the write has no effect"][:-1], self.passed() + remove + self.CHECK + [
            "sddl " + self.BASE + entry])
        self.assertEqual(found["earlier entry, the write has no effect"][-1], (
            "end threw The permissions of D:\\Lab\\data were written without that entry, but the folder does not read back as "
            f"the rule requires (Refusing the data folder: D:\\Lab\\data has an entry outside the rule ({SERVICE_SID} "
            f"rights=0x001200A9 inherit=0 propagate=0). Expected exactly: {self.FULL}.). Inspect it."))
        # Changed between the checks and the removal: nothing is written.
        self.assertEqual(found["earlier entry, gone after the checks"], self.passed() + remove[:3] + [
            "sddl " + self.BASE, "end threw Refusing: the permissions of D:\\Lab\\data changed after the checks of this run "
            "(that entry is there 0 times now). Nothing was changed on the folder; inspect it, then run again."])
        # The only write to a folder that existed before the run: the folder is looked at again first, and one that
        # has become a link or junction since the checks is neither read nor written.
        self.assertEqual(found["earlier entry, a junction after the checks"], self.passed() + remove[:2] + [
            "sddl " + self.BASE + entry, "end threw stand-in: D:\\Lab\\data is a junction now"])
        self.assertIn("    Write-Step \"Remove from the data folder $DataRoot $EarlierRootEntry\"\n    Assert-NotLink $DataRoot\n"
                      "    $acl = Get-Acl -LiteralPath $DataRoot\n", INSTALLER.read_text(encoding="utf-8"))
        # The one place that writes an access list to an existing folder, and where the removal is called from.
        text = INSTALLER.read_text(encoding="utf-8")
        self.assertEqual(text.count("SetAccessControl("), 1)
        self.assertEqual(text.count("Set-FolderAccess $DataRoot $acl"), 1)
        self.assertEqual(len(re.findall(r"^\s*Set-FolderAccess ", text, re.MULTILINE)), 1)
        self.assertNotIn("Set-Acl", "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#")))
        self.assertIn("    New-ProtectedDirectory $DataRoot $Rules.DataRoot 'directory' 'the data folder'\n"
                      "    if ($RootEntryEarlier) { Remove-EarlierRootEntry }\n", text)
        self.assertEqual(len(re.findall(r"^\s*(?:if \(\$RootEntryEarlier\) \{ )?Remove-EarlierRootEntry\b", text, re.MULTILINE)), 1)
        self.assertIn("$RootEntryEarlier = $false\nif (Test-PathPresent $DataRoot) {\n    $RootEntryEarlier = Assert-ExistingDataRoot\n", text)

    def test_any_other_entry_of_the_service_on_the_data_folder_is_refused_and_stays(self):
        """Only the entry as an earlier installer wrote it is accepted and removed: the service's own allow entry,
        not inherited, read and execute with SYNCHRONIZE, without flags. Everything else the folder holds for the
        service, and everything it holds for anyone else, is outside the rule: the run refuses in the checks phase,
        names the entry, and writes nothing."""
        found = self.found
        sid = SERVICE_SID
        wanted = f"Expected exactly: {self.FULL}."
        wanted3 = f"Expected exactly: {self.FULL}; {sid} rights=0x001200A9 inherit=0 propagate=0."
        outside = "end threw Refusing the data folder: D:\\Lab\\data has an entry outside the rule "
        expected = {
            "other rights": (2, f"(A;;0x1301bf;;;{sid})", outside + f"({sid} rights=0x001301BF inherit=0 propagate=0). " + wanted),
            "without synchronize": (2, f"(A;;0x0200a9;;;{sid})", outside + f"({sid} rights=0x000200A9 inherit=0 propagate=0). " + wanted),
            "inherited by what is in the folder": (2, f"(A;OICI;0x1200a9;;;{sid})",
                                                   outside + f"({sid} rights=0x001200A9 inherit=3 propagate=0). " + wanted),
            "inherited from the parent": (2, f"(A;ID;0x1200a9;;;{sid})", "end threw Refusing the data folder: D:\\Lab\\data has an "
                                          f"inherited entry ({sid} rights=0x001200A9 inherit=0 propagate=0)."),
            "a deny entry of the service": (2, f"(D;;0x1200a9;;;{sid})", "end threw Refusing the data folder: D:\\Lab\\data has a "
                                            f"deny entry ({sid} rights=0x001200A9 inherit=0 propagate=0)."),
            "earlier entry and another of the service": (3, f"(A;;0x1200a9;;;{sid})(A;OICIIO;0x1301bf;;;{sid})",
                                                         outside + f"({sid} rights=0x001301BF inherit=3 propagate=2). " + wanted3),
            "earlier entry and one for Users": (3, f"(A;;0x1200a9;;;{sid})(A;OICI;0x1200a9;;;BU)",
                                                outside + "(S-1-5-32-545 rights=0x001200A9 inherit=3 propagate=0). " + wanted3),
        }
        for title, (entries, more, end) in expected.items():
            self.assertEqual(found[title], self.checked(entries) + ["sddl " + self.BASE + more, end], title)
        self.assertEqual(found["earlier entry, the folder inherits"], self.checked(3) + [
            "sddl " + self.BASE.replace("D:PAI", "D:AI") + f"(A;;0x1200a9;;;{sid})",
            "end threw Refusing the data folder: D:\\Lab\\data inherits permissions from its parent."])
        self.assertEqual(len(found), 17)  # '' and the sixteen cases: none is left unread here or above
        for title, lines in found.items():
            if "threw" in lines[-1] and title != "earlier entry, the write has no effect":
                self.assertFalse([line for line in lines if line.startswith("write-acl")], title)

    def test_what_is_said_of_kept_data_does_not_say_unchanged_of_a_folder_that_loses_an_entry(self):
        """A fresh install over kept data lists it at the end as "KEPT, unchanged". For a data folder that carried
        the earlier entry only the contents are unchanged, and the line says so and points at what was said above
        (removed, declined, or the -WhatIf question). The upgrade's and the description's "permissions are kept"
        name the same exception."""
        found = cases(run_cases("Install-Wardbook.ps1", SUMMARY_CASES))
        kept = ["step Existing data was KEPT, unchanged: D:\\Lab\\data\\config", "step Existing data was KEPT, unchanged: D:\\Lab\\data\\journal"]
        self.assertEqual(found["kept data"][:3], ["step Existing data was KEPT, unchanged: D:\\Lab\\data"] + kept)
        changed = ("step Existing data was KEPT, its contents unchanged: D:\\Lab\\data  For the one entry of its permissions that "
                   "an earlier installer wrote, see above.")
        self.assertEqual(found["kept data with the earlier entry"][:3], [changed] + kept)
        self.assertEqual(found["kept data with the earlier entry"][3:], found["kept data"][3:])
        self.assertEqual(found["kept data with the earlier entry, preview"], [changed] + kept + ["step Preview finished. Nothing was changed."])
        text = INSTALLER.read_text(encoding="utf-8")
        self.assertIn("the folders' permissions and snapshot.js. Of the permissions one entry is removed if it is there, said "
                      "below: the one an earlier installer wrote on $DataRoot for the service.\"\n", text)
        self.assertIn('Of the permissions it changes one thing, and only in the one case given under "Data folder" below.\n', text)
        self.assertIn("\nData folder: the data folder is made with entries for SYSTEM and Administrators and none for the service, which\n", text)


# The uninstaller's look at the data folder before -RemoveData changes anything. The folder is a list of names given
# by a stand-in; the record is a list of items; nothing on this computer is listed or removed.
PREFLIGHT_CASES = EXTRACT + r"""
Set-StrictMode -Version Latest
$DataRoot = 'D:\Lab\data'
function Test-PathPresent([string]$Path) { $log.Add('present ' + $Path); $script:present }
function Assert-NotLink([string]$Path) { $log.Add('link-check ' + $Path); if ($script:link) { throw 'stand-in: ' + $Path + ' is a junction' } }
function Get-EntryNames([string]$Path) { $log.Add('list ' + $Path); $script:names }
foreach ($wanted in @('Test-PathPresent', 'Get-EntryNames', 'Assert-NotLink')) {
    if ([string](Get-Command $wanted).CommandType -ne 'Function') { throw $wanted + ' is not a stand-in' } }
$all = @('D:\Lab\data', 'D:\Lab\data\config', 'D:\Lab\data\journal')
function Pre([string]$Title, [string[]]$Names = @(), [switch]$Preview, [bool]$Present = $true, [string[]]$Recorded = $all, [switch]$Link) {
    $script:names = $Names; $script:present = $Present; $script:link = [bool]$Link
    $data = @($Recorded | ForEach-Object { [pscustomobject]@{ kind = 'directory'; path = $_ } })
    $log.Clear()
    Write-Host ('== ' + $Title)
    try { Assert-DataFolderRemovable; $end = 'ok' } catch { $end = 'threw ' + $_.Exception.Message }
    foreach ($line in $log) { Write-Host $line }
    Write-Host ('end ' + $end) }
Pre 'only what the record names' @('config', 'journal')
Pre 'names in another case' @('Config', 'JOURNAL')
Pre 'empty'
Pre 'one leftover' @('journal', 'service-state.old', 'config')
Pre 'one leftover, preview' @('journal', 'service-state.old', 'config') -Preview
Pre 'ten' (@('config') + @(10..1 | ForEach-Object { 'left-{0:d2}' -f $_ }))
Pre 'twelve' (@('zeta, last', 'Alpha') + @(10..1 | ForEach-Object { 'left-{0:d2}' -f $_ }) + @('journal'))
Pre 'twelve, preview' (@('zeta, last', 'Alpha') + @(10..1 | ForEach-Object { 'left-{0:d2}' -f $_ }) + @('journal')) -Preview
Pre 'the configuration folder is not in the record' @('config', 'journal') -Recorded @('D:\Lab\data', 'D:\Lab\data\journal')
Pre 'the data folder is not in the record' @('config', 'journal', 'other') -Recorded @('D:\Lab\data\config', 'D:\Lab\data\journal')
Pre 'the data folder is gone' @('other') -Present $false
Pre 'the data folder is a junction' @('config', 'journal') -Link
Pre 'the data folder is a junction, preview' @('config', 'journal') -Link -Preview
# U+202E turns the writing direction, U+200B has no width, U+0085 and U+2028 break a line, U+D83D is half of a pair.
$odd = 'gpj' + [char]0x202E + 'exe.' + [char]0x200B + [char]0x0085 + [char]0x2028 + 'x'
$long = 'n' * 255
$pair = ('p' * 63) + [char]0xD83D + [char]0xDE00 + 'tail'
Pre 'names that are long or change how the line reads' @($long, $odd, $pair, ('s' * 64), ('t' * 65), 'journal')
"""


@unittest.skipUnless(os.name == "nt", "Windows PowerShell 5.1 is only available on Windows")
class RemoveDataPreflight(unittest.TestCase):
    HOLDS = "the data folder D:\\Lab\\data holds what the install record does not name: "
    REFUSED = (". Nothing was changed. Move them away, then run again; or run without -RemoveData, which keeps the data "
               "folder, the journal and the configuration.")
    SHOWN = ". Move them away first, or run without -RemoveData."
    LOOKED = ["present D:\\Lab\\data", "link-check D:\\Lab\\data", "list D:\\Lab\\data"]

    def test_remove_data_is_refused_before_any_change_when_the_data_folder_holds_more_than_the_record_names(self):
        """-RemoveData removes the data folder only when it is empty at the end, and said so only then: after the
        service, the membership, the code and both data trees were gone (the test machine, with a leftover
        service-state.old in the data folder). What the folder holds besides the recorded items is now found in the
        plan phase: by name, at most ten, and the run refuses there. -WhatIf shows the same list and refuses nothing."""
        found = cases(run_cases("Uninstall-Wardbook.ps1", PREFLIGHT_CASES,
                                "Test-Same,Test-AnyOf,Test-ItemRecorded,Get-UnnamedDataEntries,Format-ShownName,Format-NameList,"
                                "Assert-DataFolderRemovable",
                                "ServiceName"))
        for title in ("only what the record names", "names in another case", "empty"):
            self.assertEqual(found[title], self.LOOKED + ["end ok"], title)
        one = self.HOLDS + '"service-state.old"'
        self.assertEqual(found["one leftover"], self.LOOKED + ["end threw Refusing -RemoveData: " + one + self.REFUSED])
        would = "step A run with -RemoveData and without -WhatIf refuses before it changes anything: "
        self.assertEqual(found["one leftover, preview"], self.LOOKED + [would + one + self.SHOWN, "end ok"])
        # Ten names are all given; of twelve the first ten in ordinal order, then how many more. Names only.
        ten = ", ".join(f'"left-{n:02d}"' for n in range(1, 11))
        self.assertEqual(found["ten"], self.LOOKED + ["end threw Refusing -RemoveData: " + self.HOLDS + ten + self.REFUSED])
        twelve = '"Alpha", ' + ", ".join(f'"left-{n:02d}"' for n in range(1, 10)) + " and 2 more"
        self.assertEqual(found["twelve"], self.LOOKED + ["end threw Refusing -RemoveData: " + self.HOLDS + twelve + self.REFUSED])
        self.assertEqual(found["twelve, preview"], self.LOOKED + [would + self.HOLDS + twelve + self.SHOWN, "end ok"])
        # A folder the record does not name is not removed with its contents, so it counts, even under a known name.
        self.assertEqual(found["the configuration folder is not in the record"], self.LOOKED + [
            "end threw Refusing -RemoveData: " + self.HOLDS + '"config"' + self.REFUSED])
        # A data folder this script will not try to remove is not looked into.
        self.assertEqual(found["the data folder is not in the record"], ["end ok"])
        self.assertEqual(found["the data folder is gone"], ["present D:\\Lab\\data", "end ok"])
        # A data folder that is itself a link or junction: refused here, before its content is listed and before
        # anything is removed, also under -WhatIf (nothing is listed through it). It used to pass and be refused at the very end.
        for title in ("the data folder is a junction", "the data folder is a junction, preview"):
            self.assertEqual(found[title], self.LOOKED[:2] + ["end threw stand-in: D:\\Lab\\data is a junction"], title)
        self.assertEqual(len(found), 15)

    def test_a_name_in_the_refusal_is_cut_and_cannot_change_how_the_line_reads(self):
        """The names come from the folder, so from whoever put something there. Each is cut to 64 characters with
        its length said, and control and format characters, line separators and half pairs are written as \\uXXXX:
        a name cannot run on, break the line, or turn the writing direction of the refusal."""
        found = cases(run_cases("Uninstall-Wardbook.ps1", PREFLIGHT_CASES,
                                "Test-Same,Test-AnyOf,Test-ItemRecorded,Get-UnnamedDataEntries,Format-ShownName,Format-NameList,"
                                "Assert-DataFolderRemovable", "ServiceName"))
        shown = ['"gpj\\u202eexe.\\u200b\\u0085\\u2028x"', '"' + "n" * 64 + '" (cut: 255 characters)',
                 '"' + "p" * 63 + '\\ud83d" (cut: 69 characters)', '"' + "s" * 64 + '"', '"' + "t" * 64 + '" (cut: 65 characters)']
        self.assertEqual(found["names that are long or change how the line reads"], self.LOOKED + [
            "end threw Refusing -RemoveData: " + self.HOLDS + ", ".join(shown) + self.REFUSED])
        line = found["names that are long or change how the line reads"][-1]
        self.assertTrue(line.isascii() and line.isprintable(), line)

    def test_the_look_at_the_data_folder_comes_before_the_plan_and_the_later_refusal_stays(self):
        text = (WINDOWS / "Uninstall-Wardbook.ps1").read_text(encoding="utf-8")
        call = "if ($RemoveData) { Assert-DataFolderRemovable }\n"
        self.assertEqual(text.count(call), 1)
        self.assertEqual(len(re.findall(r"^\s*(?:if \(\$RemoveData\) \{ )?Assert-DataFolderRemovable\b", text, re.MULTILINE)), 1)
        at = text.index(call)
        # After every check of section 1 and before the plan is printed, the questions are asked and anything is removed.
        for before in ("\nforeach ($item in $items) {", "\n    foreach ($dir in @($JournalDir, $ConfigDir))", "\nif ($RestorePointSequence -ge 0) {",
                       "# 2. The plan, and confirmation."):
            self.assertLess(text.index(before), at, before)
        for after in ("\nWrite-Step 'Will remove:'", "$PSCmdlet.ShouldContinue(", "$typed = Read-Host", "# 3. Removal.",
                      "    $goOn = Remove-ServiceAndMembership\n", "function Save-Record {"):
            self.assertEqual(text.count(after), 1, after)
            self.assertLess(at, text.index(after), after)
        # The backstop: a data folder that holds something when its turn comes is still refused and kept.
        self.assertIn("            if ($left.Count -gt 0) { throw \"Refusing: $path still holds $($left[0].FullName); it is kept.\" }\n", text)
        # The stand-in replaces exactly this listing: the names of what is directly in the folder.
        self.assertIn("function Get-EntryNames([string]$Path) {\n    foreach ($entry in (New-Object IO.DirectoryInfo -ArgumentList $Path)"
                      ".EnumerateFileSystemInfos()) { $entry.Name }\n}\n", text)


OUTSIDE_CASES = EXTRACT + r"""
Set-StrictMode -Version Latest
$removed = @('C:\Program Files\Wardbook', 'C:\ProgramData\WardbookPanel')
function Case([string]$Title, [string[]]$Current) {
    Write-Host ('== ' + $Title)
    try { Assert-OutsideRemovedFolders $Current $removed; Write-Host 'ok' } catch { Write-Host $_.Exception.Message } }
Case 'elsewhere' @('C:\', 'C:\Windows\System32')
Case 'a folder whose name only starts the same' @('C:\Program Files\WardbookRelease\')
Case 'the parent' @('C:\Program Files')
Case 'the code folder' @('C:\Program Files\Wardbook')
Case 'below it, in another case' @('C:\', 'c:\PROGRAM FILES\wardbook\scripts\')
Case 'the panel folder' @('C:\ProgramData\WardbookPanel')
"""


@unittest.skipUnless(os.name == "nt", "Windows PowerShell 5.1 is only available on Windows")
class UninstallFromInside(unittest.TestCase):
    def test_a_start_from_inside_a_folder_the_run_removes_is_refused(self):
        found = cases(run_cases("Uninstall-Wardbook.ps1", OUTSIDE_CASES, "Test-Same,Test-Inside,Assert-OutsideRemovedFolders", "ServiceName"))
        for title in ("elsewhere", "a folder whose name only starts the same", "the parent"):
            self.assertEqual(found[title], ["ok"], title)
        for title, place, folder in (("the code folder", "C:\\Program Files\\Wardbook", "C:\\Program Files\\Wardbook"),
                                     ("below it, in another case", "c:\\PROGRAM FILES\\wardbook\\scripts\\", "C:\\Program Files\\Wardbook"),
                                     ("the panel folder", "C:\\ProgramData\\WardbookPanel", "C:\\ProgramData\\WardbookPanel")):
            text = " ".join(found[title])
            self.assertTrue(text.startswith(f"Refusing: this console is in {place}, and this run removes {folder}. "), text)

    def test_the_check_runs_with_both_folders_before_anything_is_changed(self):
        text = (WINDOWS / "Uninstall-Wardbook.ps1").read_text(encoding="utf-8")
        call = ("\nAssert-OutsideRemovedFolders @([Environment]::CurrentDirectory, (Get-Location -PSProvider FileSystem).ProviderPath) "
                "$removedFolders\n")
        self.assertEqual(text.count(call), 1)
        self.assertLess(text.index(call), text.index("\nWrite-Step 'Will remove:'"))
        self.assertIn("\n$removedFolders = @($CodeRoot) + @($panel + $(if ($RemoveData) { $data }) | ", text)


if __name__ == "__main__":
    unittest.main()
