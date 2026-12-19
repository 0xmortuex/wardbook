"""Checks for the read-only VM check scripts in integration/windows-vm/checks (standard library only).

(a) Every script parses without errors in Windows PowerShell (the parser approach of test_packaging.ScriptsParse).
(b) A tripwire on every script's tokens, built as ALLOW-lists where practical:
    - every command must be one of the read-only cmdlets below or a function defined in these scripts; aliases,
      programs and paths are not commands here (native programs run only through Read-WbListing, whose own runtime
      guard allows three exact read-only argument lists);
    - every method call must be on the method allow-list; no member named by a string or a variable; the
      properties InvokeCommand and InvokeProvider are refused;
    - no redirection operator; no dot-sourcing except the one literal line that loads WardbookCheckCommon.ps1;
    - known state-changing arguments and text (CiTool --update-policy, auditpol /set, Checkpoint-Computer, ...) are
      refused in strings and bare words; file-opening words (Create, Write, Append, ReadWrite, ...) as static members
      or enum strings are refused;
    - each exception is per LINE: a comment "# guard-allow: <name>[, <name>] -- <reason>" on that line.
    What it cannot prove: it is a tripwire, not a proof. It reads tokens, not meaning: it cannot follow values
    computed at run time (a path or argument built from variables, a COM or WMI object's behaviour behind an allowed
    method name, what an allowed cmdlet does with its parameters). The scripts are read-only by construction and by
    review; this test catches the obvious ways to break that.
(c) Every checklist row a script records exists in VM-CHECKLIST.md, and every row there that names a script names
    one that exists and records that row, with the functions it names defined in it.
(d) Every "file:line" cited in the scripts and in VM-CHECKLIST.md names an existing file and lines within it.
(e) Invoke-WardbookGuestRun.ps1 parses, and its guest install step keeps its order: digest and signature checks, then
    Unblock-File on the guest copy only, then the stream and digest re-checks, then the installer started without the
    shell (no Start-Process) and waited for with a time limit. Text checks only; nothing here reaches a VM.
(f) The row 5.9 check (Test-BootTime) reads what the control helper relies on to decide that Windows restarted: the
    same two System-log events and the boot time, through the same expressions, and it judges a restart only in the
    phase after one. Text checks only.

The checks folder is private (integration/ is neither shipped nor exported), so in a public export it is absent and
every test here skips with that reason. Nothing here runs a check script; PowerShell is used only to parse them.
"""
import base64
import functools
import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
VM = ROOT / "integration" / "windows-vm"
CHECKS = VM / "checks"
CHECKLIST = VM / "VM-CHECKLIST.md"
COMMON = "WardbookCheckCommon.ps1"
ALL = "Check-All-ReadOnly.ps1"
ABSENT = "integration/windows-vm/checks is absent (as in the public export): no VM check scripts to test"

# Read-only cmdlets the scripts may call (lower case). Anything else, including every alias, fails.
ALLOWED_COMMANDS = {
    "set-strictmode", "new-object", "write-host", "get-localuser", "get-localgroupmember", "get-authenticodesignature",
    "get-childitem", "confirm-securebootuefi", "get-tpm", "get-computerrestorepoint", "get-acl", "get-ciminstance",
    "get-winevent", "get-item", "get-itemproperty", "get-mppreference", "get-mpcomputerstatus", "get-filehash",
    "test-path", "convertfrom-json", "convertto-json", "foreach-object", "where-object", "select-object",
    "format-table", "out-string",
}
# Methods the scripts may call (lower case): string, path, date, XML, ACL and stream READING, and process waiting.
ALLOWED_METHODS = {
    "abs", "add", "addnamespace", "append", "close", "combine", "contains", "containskey", "copytoasync", "dispose",
    "endswith", "equals", "exists", "getaccessrules", "getattribute", "getbytes", "getcurrent", "getfolderpath",
    "getfilename", "getfullpath", "getnameinfo", "getowner", "getstring", "gettype", "getvalue", "getvaluenames",
    "indexof", "isinrole", "match", "matches", "min", "parse", "read", "readallbytes", "readtoendasync", "selectnodes", "selectsinglenode",
    "sleep", "split", "startswith", "substring", "todatetime", "tolocaltime", "tolowerinvariant", "toarray",
    "tostring", "touint32", "touniversaltime", "toupperinvariant", "toxml", "trim", "trimend", "trimstart",
    "tryparse", "wait", "waitforexit",
}
FORBIDDEN_PROPERTIES = {"invokecommand", "invokeprovider"}
# Words that open a file for change, refused as static members (after ::) and in enum-like strings ('A, B').
FILE_MODE_WORDS = {"create", "createnew", "openorcreate", "append", "truncate", "write", "readwrite", "delete"}
# Arguments that change state, for CiTool, auditpol, wevtutil and sc: forbidden as a whole string or bare word.
FORBIDDEN_ARGUMENTS = {
    "--update-policy", "-up", "--remove-policy", "-rp", "--refresh", "-r", "/set", "/clear", "/remove", "/restore",
    "/backup", "cl", "clear-log", "sl", "set-log", "im", "install-manifest", "um", "uninstall-manifest", "epl",
    "export-log", "al", "archive-log",
}
# Forbidden anywhere inside a string (comments are not scanned).
FORBIDDEN_TEXT = (
    "--update-policy", "--remove-policy", "checkpoint-computer", "set-mppreference", "add-mppreference",
    "remove-mppreference", "convertfrom-cipolicy", "invoke-expression", "invokescript", "bcdedit", "vssadmin",
    "takeown", "icacls", "netsh", "schtasks", "mountvol", "diskpart", "msiexec", "reg add", "reg delete", "sc.exe",
    "shutdown",
)
STRING_KINDS = {"StringLiteral", "StringExpandable", "HereStringLiteral", "HereStringExpandable"}
INCLUDE_LINE = ". ([IO.Path]::Combine($PSScriptRoot, 'WardbookCheckCommon.ps1'))"
GUARD_ALLOW = re.compile(r"#\s*guard-allow:\s*(.+?)\s+--\s+(\S.*)$")

# Dumps every token (with tokens nested in expandable strings), then the parse errors. Single quotes only, so the
# command survives the command line unchanged; the path goes through the environment.
DUMP = (
    "$e = $null; $t = $null; "
    "$null = [System.Management.Automation.Language.Parser]::ParseFile($env:WARDBOOK_SCAN, [ref]$t, [ref]$e); "
    "$tab = [string][char]9; "
    "function Out-Tok($list) { foreach ($k in $list) { "
    "if ($k -is [System.Management.Automation.Language.StringToken]) { $v = $k.Value } else { $v = $k.Text }; "
    "'T' + $tab + $k.Kind + $tab + $k.TokenFlags + $tab + $k.Extent.StartLineNumber + $tab + $k.Extent.StartOffset + "
    "$tab + $k.Extent.EndOffset + $tab + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$v)); "
    "if ($k -is [System.Management.Automation.Language.StringExpandableToken] -and $k.NestedTokens) { Out-Tok $k.NestedTokens } } }; "
    "Out-Tok $t; "
    "foreach ($x in $e) { 'E' + $tab + $x.Extent.StartLineNumber + $tab + $x.Message }; "
    "'errors=' + $e.Count"
)


def scripts():
    return sorted(CHECKS.glob("*.ps1"))


@functools.lru_cache(maxsize=None)
def dump(path):
    """(tokens [(kind, flags, line, start, end, text)], errors [(line, message)], last line) for one script."""
    powershell = shutil.which("powershell")
    if powershell is None:
        raise AssertionError("powershell.exe not found on PATH")
    env = {**os.environ, "WARDBOOK_SCAN": str(path)}
    result = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", DUMP],
                            capture_output=True, env=env, timeout=120)
    out = result.stdout.decode("utf-8", "replace").splitlines()
    if result.returncode != 0 or not out:
        raise AssertionError(f"{path.name}: the parser run failed: {result.stderr.decode('utf-8', 'replace')}")
    tokens, errors = [], []
    for line in out:
        parts = line.split("\t")
        if parts[0] == "T" and len(parts) == 7:
            tokens.append((parts[1], parts[2], int(parts[3]), int(parts[4]), int(parts[5]),
                           base64.b64decode(parts[6]).decode("utf-8")))
        elif parts[0] == "E" and len(parts) >= 3:
            errors.append((int(parts[1]), parts[2]))
    return tokens, errors, out[-1].strip()


def defined_functions():
    names = set()
    for path in scripts():
        names |= {n.lower() for n in re.findall(r"(?mi)^\s*function\s+([A-Za-z][\w-]*)", path.read_text(encoding="utf-8"))}
    return names


def line_exceptions(text):
    """{line number: set of allowed names} from guard-allow comments; a comment without a reason allows nothing."""
    allowed = {}
    for number, line in enumerate(text.splitlines(), 1):
        m = GUARD_ALLOW.search(line)
        if m and m.group(2).strip():
            allowed[number] = {n.strip().lower() for n in m.group(1).split(",") if n.strip()}
    return allowed


def findings(name, tokens, text, functions):
    """Every token the guard refuses in one script, as 'file:line: reason'. text is the script as parsed."""
    bad = []
    lines = text.splitlines()
    exceptions = line_exceptions(text)

    def ok(line, word):
        return word in exceptions.get(line, set())

    for i, (kind, flags, line, start, end, value) in enumerate(tokens):
        where = f"{name}:{line}: "
        low = value.strip().lower()
        previous = tokens[i - 1] if i else None
        following = tokens[i + 1] if i + 1 < len(tokens) else None
        if "Redirect" in kind:
            bad.append(where + f"redirection {value}")
        elif kind == "Ampersand":
            if not ok(line, "call-operator"):
                bad.append(where + "call operator & without a guard-allow: call-operator comment")
        elif kind == "Dot" and start + 1 < len(text) and text[start + 1].isspace():
            if name == COMMON or lines[line - 1].strip() != INCLUDE_LINE:
                bad.append(where + "dot-sourcing anything but the literal WardbookCheckCommon.ps1 include")
        elif kind in ("Dot", "ColonColon"):
            if following is None or following[3] != end or "MemberName" not in following[1]:
                bad.append(where + "member named by a string, a variable or an expression")
        elif "CommandName" in flags:
            if low not in ALLOWED_COMMANDS and low not in functions and not ok(line, low):
                bad.append(where + f"command {value} is not on the read-only allow-list")
        elif "MemberName" in flags:
            is_call = following is not None and following[0] == "LParen" and following[3] == end
            static = previous is not None and previous[0] == "ColonColon"
            if low in FORBIDDEN_PROPERTIES:
                bad.append(where + f"forbidden member {value}")
            elif is_call and low not in ALLOWED_METHODS and not ok(line, low):
                bad.append(where + f"method {value} is not on the allow-list")
            elif static and low in FILE_MODE_WORDS and not ok(line, low):
                bad.append(where + f"file-opening member {value}")
        elif kind in STRING_KINDS or kind == "Generic":
            if low in FORBIDDEN_ARGUMENTS:
                bad.append(where + f"forbidden argument {value}")
            for part in FORBIDDEN_TEXT:
                if part in low:
                    bad.append(where + f"forbidden text {part!r}")
            if kind in STRING_KINDS and re.fullmatch(r"\s*[A-Za-z]+(\s*,\s*[A-Za-z]+)*\s*", value):
                for word in re.findall(r"[A-Za-z]+", low):
                    if word in FILE_MODE_WORDS and not ok(line, word):
                        bad.append(where + f"file-opening word {word} in {value!r}")
    return bad


@unittest.skipUnless(CHECKS.is_dir(), ABSENT)
@unittest.skipUnless(os.name == "nt", "the Windows PowerShell parser is only available on Windows")
class ScriptsParse(unittest.TestCase):
    def test_folder_has_scripts(self):
        names = {p.name for p in scripts()}
        self.assertIn(COMMON, names)
        self.assertIn(ALL, names)
        self.assertTrue(any(n.startswith("Check-Stage") for n in names))

    def test_scripts_parse_without_errors(self):
        for path in scripts():
            with self.subTest(script=path.name):
                _, errors, last = dump(path)
                self.assertEqual(errors, [], f"{path.name}: " + "; ".join(f"line {n}: {m}" for n, m in errors))
                self.assertEqual(last, "errors=0")


@unittest.skipUnless(CHECKS.is_dir(), ABSENT)
@unittest.skipUnless(os.name == "nt", "the Windows PowerShell tokenizer is only available on Windows")
class ScriptsOnlyRead(unittest.TestCase):
    def test_no_forbidden_tokens(self):
        functions = defined_functions()
        bad = []
        for path in scripts():
            tokens, _, _ = dump(path)
            with open(path, encoding="utf-8", newline="") as f:  # offsets as the parser counts them
                text = f.read()
            bad.extend(findings(path.name, tokens, text, functions))
        self.assertEqual(bad, [], "\n".join(bad))

    def test_scanner_catches_changes(self):
        """The guard itself, on small made-up scripts: each must be refused."""
        cases = {
            "Set-MpPreference -PUAProtection 0": "command",
            "sp HKLM:\\X -Name a -Value 1": "command",
            "ii C:\\x.lnk": "command",
            "iwmi -Class Win32_Process -Name Create": "command",
            "Start-Sleep 1": "command",
            "Get-Item x > C:\\out.txt": "redirection",
            "Get-Item x >> C:\\out.txt": "redirection",
            "$s = 'C:\\x.ps1'\n. $s": "dot-sourcing",
            "$ExecutionContext.InvokeCommand.InvokeScript('x')": "member",
            "$k = Get-Item x\n$k.'SetValue'('a', 1)": "member named",
            "$r = Get-CimInstance -ClassName SystemRestore\n$r.CreateRestorePoint('a', 0, 100)": "method",
            "$x.Enable()": "method",
            "$s = New-Object IO.FileStream -ArgumentList 'C:\\a', 'Create'": "file-opening word",
            "$s.WriteByte(1)": "method",
            "[IO.File]::Open('C:\\a', [IO.FileMode]::OpenOrCreate)": "method",
            "$m = [IO.FileMode]::Create": "file-opening member",
            "& $x": "call operator",
            "$a = '--update-policy'": "forbidden",
        }
        powershell = shutil.which("powershell")
        self.assertIsNotNone(powershell)
        tmp = Path(os.environ.get("TEMP", ".")) / f"wbguard-{os.getpid()}"
        tmp.mkdir(exist_ok=True)
        try:
            for n, (source, reason) in enumerate(cases.items()):
                path = tmp / f"case{n}.ps1"
                path.write_text(source + "\n", encoding="utf-8")
                with self.subTest(source=source):
                    tokens, _, _ = dump(path)
                    with open(path, encoding="utf-8", newline="") as f:
                        text = f.read()
                    bad = findings("Check-StageX.ps1", tokens, text, set())
                    self.assertTrue(any(reason.split()[0] in b for b in bad), f"{source!r} passed the guard: {bad}")
        finally:
            for f in tmp.glob("case*.ps1"):
                f.unlink()
            tmp.rmdir()

    def test_every_script_states_read_only_and_elevation(self):
        for path in scripts():
            with self.subTest(script=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertIn("READ-ONLY", text[:4000])
                if path.name != COMMON:
                    self.assertRegex(text[:4000], r"(?i)elevat")
                    self.assertIn("Set-StrictMode -Version Latest", text)
                    self.assertIn("$ErrorActionPreference = 'Stop'", text)
                    self.assertIn("Resolve-WbResultFolder $ResultFolder", text)
                    self.assertIn("[string]$Phase", text)


ROW_IN_SCRIPT = re.compile(r"(?:-Row\s+|\bRow\s*=\s*)'([^']+)'")
ROW_IN_CHECKLIST = re.compile(r"^\|\s*([0-9F]+\.[0-9]+)\s*\|", re.MULTILINE)
SCRIPT_NAME = re.compile(r"Check-[A-Za-z0-9-]+\.ps1")
FUNCTION_NAME = re.compile(r"\bTest-[A-Za-z]+")


def checklist_rows():
    """{row id: the row's line} from VM-CHECKLIST.md."""
    text = CHECKLIST.read_text(encoding="utf-8")
    return {m.group(1): text[m.start():text.find("\n", m.start())] for m in ROW_IN_CHECKLIST.finditer(text)}


@unittest.skipUnless(CHECKS.is_dir(), ABSENT)
class ChecklistRows(unittest.TestCase):
    def setUp(self):
        self.rows = checklist_rows()
        self.recorded = {p.name: set(ROW_IN_SCRIPT.findall(p.read_text(encoding="utf-8"))) for p in scripts()}
        self.functions = {p.name: set(re.findall(r"(?m)^function\s+(Test-[A-Za-z]+)", p.read_text(encoding="utf-8")))
                          for p in scripts()}

    def test_rows_recorded_by_scripts_exist(self):
        for name, rows in sorted(self.recorded.items()):
            for row in sorted(rows):
                with self.subTest(script=name, row=row):
                    self.assertIn(row, self.rows, f"{name} records row {row}, which VM-CHECKLIST.md does not have")

    def test_scripted_rows_name_existing_scripts_that_record_them(self):
        named_any = False
        for row, line in sorted(self.rows.items()):
            for name in SCRIPT_NAME.findall(line):
                named_any = True
                with self.subTest(row=row, script=name):
                    self.assertTrue((CHECKS / name).is_file(), f"row {row} names {name}, which does not exist")
                    if name != ALL:
                        self.assertIn(row, self.recorded.get(name, set()), f"row {row} names {name}, which does not record it")
            for function in FUNCTION_NAME.findall(line):
                owners = [n for n in SCRIPT_NAME.findall(line) if function in self.functions.get(n, set())]
                with self.subTest(row=row, function=function):
                    self.assertTrue(owners, f"row {row} names {function}, defined in none of the scripts it names")
        self.assertTrue(named_any, "VM-CHECKLIST.md names no check script")

    def test_every_recorded_row_names_its_script(self):
        for name, rows in sorted(self.recorded.items()):
            for row in sorted(rows):
                if row in self.rows:
                    with self.subTest(script=name, row=row):
                        self.assertIn(name, self.rows[row], f"row {row} in VM-CHECKLIST.md does not name {name}")

    def test_readme_names_every_script(self):
        readme = (CHECKS / "README.md").read_text(encoding="utf-8")
        for path in scripts():
            with self.subTest(script=path.name):
                self.assertIn(path.name, readme)


CITATION = re.compile(r"((?:[\w.-]+/)*[\w.-]+\.(?:py|ps1|md|toml|json|cmd)):([0-9]+(?:-[0-9]+)?(?:,\s*[0-9]+(?:-[0-9]+)?)*)"
                      r"|`:([0-9]+(?:-[0-9]+)?(?:,\s*[0-9]+(?:-[0-9]+)?)*)`")
SEARCH = ("", "wardbook", "deploy/windows", "integration/windows-vm", "design", "tests")


def resolve(cited):
    """The cited file: as written from the repository root, else by its name in the usual folders."""
    for base in SEARCH:
        candidate = ROOT / base / cited
        if candidate.is_file():
            return candidate
    return None


def citations():
    """[(where, file as cited, path or None, [line numbers])] from the scripts and the checklist. A bare `:N` in the
    checklist belongs to the file cited last before it in the same line."""
    found = []
    for source in [*scripts(), CHECKLIST]:
        for number, line in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
            last = None
            for m in CITATION.finditer(line):
                cited, spans = (m.group(1), m.group(2)) if m.group(1) else (last, m.group(3))
                if cited is None:
                    continue
                last = cited
                numbers = [int(n) for n in re.findall(r"[0-9]+", spans)]
                found.append((f"{source.name}:{number}", cited, resolve(cited), numbers))
    return found


@unittest.skipUnless(CHECKS.is_dir(), ABSENT)
class Citations(unittest.TestCase):
    def test_every_cited_line_exists(self):
        found = citations()
        self.assertTrue(found)
        sizes = {}
        for where, cited, path, numbers in found:
            with self.subTest(at=where, cited=cited):
                self.assertIsNotNone(path, f"{where} cites {cited}, which is not in the tree")
                if path not in sizes:
                    sizes[path] = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
                self.assertTrue(all(1 <= n <= sizes[path] for n in numbers),
                                f"{where} cites {cited}:{numbers}; the file has {sizes[path]} lines")


STAGE5 = CHECKS / "Check-Stage5-Controls.ps1"


@unittest.skipUnless(CHECKS.is_dir(), ABSENT)
class RestartCheck(unittest.TestCase):
    """Row 5.9. wardbook/control.py takes a restart from the System log's start records (the newest Kernel-General 12
    and Kernel-Boot 27 events, boot type 0) and lets the boot time only refuse; Test-BootTime must read the same."""

    def setUp(self):
        text = STAGE5.read_text(encoding="utf-8")
        start = text.index("function Test-BootTime {")
        self.body = text[start:text.index("\n$records = @(", start)]
        start = text.index("function Get-WbNewestRecord(")
        self.reader = text[start:text.index("function Test-BootTime {", start)]

    def helper_script(self):
        """The PowerShell the helper sends for win.os_start, captured without running it."""
        from unittest.mock import MagicMock, patch
        from wardbook import windows_controls as win
        with patch.object(win, "powershell", MagicMock(return_value=None)) as ps:
            win.os_start()
        return win, ps.call_args.args[0]

    def test_it_reads_the_start_events_and_the_boot_time_through_the_helpers_expressions(self):
        win, script = self.helper_script()
        events = re.findall(r"Get-Newest '([\w-]+)' ([0-9]+)\n", script)
        self.assertEqual([("Microsoft-Windows-Kernel-General", "12"), ("Microsoft-Windows-Kernel-Boot", "27")], events)
        for provider, event in events:
            self.assertEqual(1, self.body.count(f"Get-WbNewestRecord '{provider}' {event}\n"))
        for expression in (win.BOOT_TIME, "$start.TimeCreated.ToUniversalTime().ToString('o')",
                           "$type.TimeCreated.ToUniversalTime().ToString('o')", "@(([xml]$type.ToXml())." + self.NAMES
                           + " | ForEach-Object {$_.GetAttribute('Name')})", "$names.Count -ne $type.Properties.Count",
                           "[array]::IndexOf($names,'BootType')", "$type.Properties[$at].Value",
                           "$value -isnot [uint32]"):
            with self.subTest(expression=expression):
                self.assertIn(expression, script)
                self.assertIn(expression, self.body)
        self.assertIn(win.BOOT_TIME + " | ConvertTo-Json -Compress\n", self.body)  # as control.boot_time sends it
        # BootType by its name in both: no first-field read is left; the names are the Data elements of EventData only,
        # and they are counted against the properties before a position is taken from them. Names that are not as
        # many as the properties, or a missing name, are an error in the helper and a difference in the check.
        self.assertNotIn("Properties[0]", script + self.body)
        self.assertNotIn("GetElementsByTagName", script + self.body)
        for text, counted, absent in (
                (script, "if($names.Count -ne $type.Properties.Count){throw ", "if($at -lt 0){throw "),
                (self.body, "if ($names.Count -ne $type.Properties.Count) { return (Get-WbResult 'differs' ($text + '; the "
                            "event does not name each of its values",
                 "if ($at -lt 0) { return (Get-WbResult 'differs' ($text + '; no field named BootType")):
            self.assertLess(text.index(counted), text.index("[array]::IndexOf($names,'BootType')"))
            self.assertLess(text.index("[array]::IndexOf($names,'BootType')"), text.index(absent))
            self.assertLess(text.index(absent), text.index("$type.Properties[$at].Value"))

    # The Data elements that are children of the event's EventData, whatever namespace the event's XML declares.
    NAMES = "SelectNodes('/*[local-name()=''Event'']/*[local-name()=''EventData'']/*[local-name()=''Data'']')"
    EVENT = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">{}</Event>'
    COUNT = ("the boot type event (Kernel-Boot 27) does not name each of its values: the fields cannot be matched to their "
             "names")
    # name: (the event's XML below Event, its property values in order, the value read or the error raised)
    SHAPES = {
        "version 0": ('<System/><EventData><Data Name="BootType">0</Data></EventData>', "[uint32]0", 0),
        "version 1": ('<EventData><Data Name="BootType">2</Data><Data Name="LoadOptions">7</Data></EventData>',
                      "[uint32]2, [uint32]7", 2),
        "BootType second": ('<EventData><Data Name="Other">9</Data><Data Name="BootType">1</Data></EventData>',
                            "[uint32]9, [uint32]1", 1),
        # Read over every Data element of the document, these two gave the value of another field without an error.
        "a Data element outside EventData": ('<System><Data Name="Stray">5</Data></System><EventData><Data Name="BootType">'
                                             '1</Data><Data Name="Other">9</Data></EventData>', "[uint32]1, [uint32]9", 1),
        "more values than names": ('<EventData><Data Name="BootType">1</Data></EventData>', "[uint32]9, [uint32]1", COUNT),
        "more names than values": ('<EventData><Data Name="Other">9</Data><Data Name="BootType">1</Data></EventData>',
                                   "[uint32]1", COUNT),
        "the names in UserData": ('<UserData><Data Name="BootType">0</Data></UserData>', "[uint32]0", COUNT),
        "no field named BootType": ('<EventData><Data Name="Other">9</Data></EventData>', "[uint32]9",
                                    "the boot type event (Kernel-Boot 27) has no field named BootType"),
        "no fields at all": ("<System/>", "", "the boot type event (Kernel-Boot 27) has no field named BootType"),
        "BootType is text": ('<EventData><Data Name="BootType">x</Data></EventData>', "'x'",
                             "the boot type event (Kernel-Boot 27) holds no 32-bit number in its field BootType"),
    }

    @unittest.skipUnless(os.name == "nt", "the helper's PowerShell runs in Windows PowerShell only")
    def test_the_helpers_lines_take_boot_type_by_its_name_or_raise(self):
        """The lines the helper sends, run in Windows PowerShell over stand-ins for an event record (ToXml and
        Properties); no event log is read. A value comes from the property whose position its name has among the
        Data elements of EventData; where names and properties cannot be matched, the lines raise."""
        import base64
        _, script = self.helper_script()
        lines = script[script.index("if($type){\n") + len("if($type){\n"):script.index("    $found.typed=")]
        self.assertNotIn("\n'@", lines)
        program = ["$ErrorActionPreference='Stop'", "$lines=[scriptblock]::Create(@'", lines.rstrip("\n"), "'@)"]
        for number, (xml, values, _) in enumerate(self.SHAPES.values()):
            program += [
                "$type=New-Object psobject -Property @{Properties=(New-Object 'System.Collections.Generic.List[object]')}",
                "foreach($v in @(" + values + ")){$type.Properties.Add((New-Object psobject -Property @{Value=$v}))}",
                "$type | Add-Member -MemberType ScriptMethod -Name ToXml -Value {'" + self.EVENT.format(xml) + "'}",
                "$names=$null;$at=$null;$value=$null",
                "try{. $lines; '" + str(number) + "|value|' + $value + '|' + $value.GetType().Name}"
                "catch{'" + str(number) + "|raised|' + $_.Exception.Message}"]
        powershell = shutil.which("powershell")
        self.assertIsNotNone(powershell)
        done = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-EncodedCommand",
                               base64.b64encode("\n".join(program).encode("utf-16-le")).decode("ascii")],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(0, done.returncode, done.stderr)
        answers = [line.split("|", 3) for line in done.stdout.splitlines() if line.strip()]
        self.assertEqual([str(n) for n in range(len(self.SHAPES))], [a[0] for a in answers])
        for (name, (_, _, expected)), answer in zip(self.SHAPES.items(), answers):
            with self.subTest(shape=name):
                self.assertEqual(["raised", expected] if isinstance(expected, str) else ["value", str(expected), "UInt32"],
                                 answer[1:])

    def test_its_record_reader_takes_only_no_matching_events_as_none(self):
        _, script = self.helper_script()
        self.assertIn("@{LogName='System';ProviderName=$provider;Id=$id}", script)
        self.assertIn("-notlike 'NoMatchingEventsFound*'){throw}", script)
        self.assertIn("-FilterHashtable @{ LogName = 'System'; ProviderName = $Provider; Id = $Id } -MaxEvents 1 "
                      "-ErrorAction Stop)", self.reader)
        self.assertIn("if ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return $null }\n"
                      "        throw\n", self.reader)
        self.assertNotIn("SilentlyContinue", self.reader + self.body)

    def test_no_text_says_that_only_an_empty_log_gives_no_event(self):
        """Get-WinEvent -FilterHashtable answers NoMatchingEventsFound for a log the account may not read, too (observed
        unelevated on the Security log). The helper, its refusals and the check name that third cause."""
        from wardbook import control
        from wardbook.codec import Invalid
        start = "# The newest System-log record of one provider"
        helper = (ROOT / "wardbook" / "windows_controls.py").read_text(encoding="utf-8")
        check = STAGE5.read_text(encoding="utf-8")
        for name, comment in (("helper", helper[helper.index(start):helper.index('NEWEST_EVENT = """')]),
                              ("check", check[check.index(start):check.index("function Get-WbNewestRecord(")])):
            for part in ("NoMatchingEventsFound", "this account may not read", "NoMatchingProvidersFound"):
                with self.subTest(text=name, part=part):
                    self.assertIn(part, comment)
        self.assertNotIn("only that answer of Get-WinEvent means none", helper)
        self.assertIn("cleared, rolled over or not readable by this account'}", helper)  # the LSA observation's throw
        self.assertIn("(cleared, rolled over, or not readable by this account)", self.body)
        with self.assertRaisesRegex(Invalid, r": the System log holds no operating-system start event \(Microsoft-Windows-"
                                    r"Kernel-General, event 12\); it was cleared or has rolled over, or is not readable "
                                    "by this account$"):
            control.full_start_after("", "2026-12-04T09:00:00.000000Z", {"started": None, "typed": None, "boot_type": None},
                                     "", "")

    def test_it_judges_a_restart_only_in_the_phase_after_one_and_never_takes_the_boot_time_for_a_start(self):
        judged = self.body[self.body.index("if ($Phase -eq 'AfterRestart') {"):]
        self.assertIn("if ($value -ne 0) { return (Get-WbResult 'differs'", judged)
        self.assertIn("if ([Math]::Abs($late) -gt 120) { return (Get-WbResult 'differs'", judged)
        before = self.body[:self.body.index("if ($Phase -eq 'AfterRestart') {")]
        self.assertNotIn("$late -", before)  # outside that phase the boot time's distance is recorded, not judged
        for missing in ("the System log holds no Kernel-General 12 event", "the System log holds no Kernel-Boot 27 event"):
            self.assertIn("return (Get-WbResult 'blocked' ($text + '; " + missing, self.body)

    def test_row_5_9_names_what_the_code_relies_on(self):
        row = checklist_rows()["5.9"]
        for part in ("Microsoft-Windows-Kernel-General 12", "Microsoft-Windows-Kernel-Boot 27", "boot type must be 0",
                     "`Win32_OperatingSystem.LastBootUpTime`", "can only refuse", "`Test-BootTime`",
                     "wardbook/control.py:", "wardbook/windows_controls.py:", "Restart"):
            with self.subTest(part=part):
                self.assertIn(part, row)


def function_text(script, name):
    """One function of a check script, from its line to the next function's."""
    text = (CHECKS / script).read_text(encoding="utf-8")
    start = text.index(f"function {name} {{")
    end = text.find("\nfunction ", start + 1)
    return text[start:end if end > 0 else len(text)]


@unittest.skipUnless(CHECKS.is_dir(), ABSENT)
class TestMachineFindings(unittest.TestCase):
    """What the test VM showed the checks judged wrongly. Text checks only."""

    @unittest.skipUnless((VM / "Invoke-WardbookGuestRun.ps1").is_file(), "Invoke-WardbookGuestRun.ps1 is absent")
    def test_python_signature_finds_the_python_the_guest_run_installs(self):
        """Row 1.2 was 'blocked' in every run: -Stage prepare installs Python where the check did not look."""
        guest = (VM / "Invoke-WardbookGuestRun.ps1").read_text(encoding="utf-8")
        folder = re.search(r"^\$GuestPythonDir = '([^']+)'", guest, re.M)[1].rsplit("\\", 1)[1]
        body = function_text("Check-Stage1-Baseline.ps1", "Test-PythonSignature")
        pattern = re.search(r"\$_\.Name -match '([^']+)'", body)[1]
        self.assertRegex(folder, re.compile(pattern, re.I))  # -match ignores case

    def test_policy_options_records_any_other_policy_it_cannot_read(self):
        """Row 6.2: three of Windows' own policies list PolicyOptions null; the code keeps no other policy's mode."""
        body = function_text("Check-Stage6-AppControl.ps1", "Test-PolicyOptions")
        self.assertIn("if ((Get-WbPolicyId $p) -cne $script:WbPolicyId) { $unknownNames += $line;", body)
        self.assertNotIn("$r.Why -like 'names outside RULE_OPTIONS:*'", body)

    def test_firewall_check_does_not_ask_5156_for_a_rule_id(self):
        """Row 4.2: a real 5156 carries FilterOrigin and FilterRTID, no RuleId; the collector keeps filter_origin."""
        body = function_text("Check-Stage4-Events.ps1", "Test-FirewallRuleNames")
        self.assertIn("Compare-WbNames $names @(@('FilterOrigin'))\n", body.replace("\r\n", "\n"))

    def test_block_event_check_asks_for_the_names_the_collector_reads_first(self):
        """Row 6.11: a real 3076 carries "File Name", "Process Name", PolicyGUID and "SHA256 Hash"."""
        body = function_text("Check-Stage6-AppControl.ps1", "Test-CiBlockEventNames")
        compare = re.search(r"Compare-WbNames \$names (.*)", body)[1]
        for name in ("'File Name'", "'Process Name'", "'PolicyGUID'", "'SHA256 Hash'"):
            with self.subTest(name=name):
                self.assertIn(name, compare)
        for name in ("'PolicyID'", "'TotalSignatureCount'"):
            with self.subTest(name=name):
                self.assertNotIn(name, compare)

    def test_rows_say_what_the_test_machine_showed(self):
        rows = checklist_rows()
        for row, parts in {
                "1.2": ("`%ProgramFiles%\\WardbookTestPython`", "Invoke-WardbookGuestRun.ps1:124-130"),
                "2.7": ("`ModuleBase`, not its `Path`", "job 1928"),
                "3.7": ("job 1937", "7023", "7031", "failure actions", "error 5"),
                "4.2": ("carry no `RuleId`", "job 1918", "`filter_origin`"),
                "4.3": ("job 1918", "identity `unresolved`", "Not shown: a blocked connection"),
                "4.4": ("job 1919", "one health `log_cleared`", "one `source_log_cleared` gap"),
                "4.5": ("Not shown on the test machine", "job 1919", "cannot provide one"),
                "6.2": ("absent, not a list", "`PolicyOptions` null"),
                "6.4": ("only when it is not the integer 0", "job 1502"),
                "6.7": ("windows_controls.py:1185-1193, 1240-1245", "control.py:348-351, 932-937"),
                "6.11": ("`File Name`", "`Process Name`", "`PolicyGUID`", "job 1941", "3089 field"),
        }.items():
            for part in parts:
                with self.subTest(row=row, part=part):
                    self.assertIn(part, rows[row])
        self.assertNotIn("`RuleId`) and `FilterOrigin`", rows["4.2"])
        self.assertNotIn("Command to be written", rows["3.7"])
        self.assertNotIn("the collector reports it as `source_log_cleared`", rows["4.4"])


GUEST_RUN = VM / "Invoke-WardbookGuestRun.ps1"
GUEST_RUN_ABSENT = "integration/windows-vm/Invoke-WardbookGuestRun.ps1 is absent (as in the public export)"
INSTALL_START = "$python = Invoke-Command -Session $session"
INSTALL_END = "Write-Json ([ordered]@{ stage = 'prepare'"


def install_block():
    """The text of the prepare stage's guest install script block."""
    text = GUEST_RUN.read_text(encoding="utf-8")
    start = text.index(INSTALL_START)
    return text[start:text.index(INSTALL_END, start)]


@unittest.skipUnless(GUEST_RUN.is_file(), GUEST_RUN_ABSENT)
class GuestRunInstall(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "the Windows PowerShell parser is only available on Windows")
    def test_parses_without_errors(self):
        _, errors, last = dump(GUEST_RUN)
        self.assertEqual(errors, [], "; ".join(f"line {n}: {m}" for n, m in errors))
        self.assertEqual(last, "errors=0")

    def test_mark_removed_only_after_both_checks_and_rechecked(self):
        block = install_block()
        order = [
            "Get-FileHash -LiteralPath $inst -Algorithm SHA256).Hash.ToLowerInvariant() -ne $instSha) { throw 'Installer digest differs from the host copy.' }",
            "$sig = Get-AuthenticodeSignature -LiteralPath $inst",
            "if ($sig.Status -ne 'Valid') { throw",
            "Unblock-File -LiteralPath $inst",
            "Get-Item -LiteralPath $inst -Stream * | Where-Object { $_.Stream -eq 'Zone.Identifier' }).Count -ne 0) {",
            "throw \"The Zone.Identifier stream is still on",
            "-ne $instSha) { throw 'Installer digest differs from the host copy after Unblock-File.' }",
            "[System.Diagnostics.Process]::Start($psi)",
        ]
        positions = []
        for needle in order:
            with self.subTest(needle=needle):
                self.assertEqual(block.count(needle), 1, f"expected exactly one {needle!r} in the install block")
            positions.append(block.find(needle))
        self.assertEqual(positions, sorted(positions), "the install block's steps are out of order")

    def test_unblock_only_on_the_guest_copy(self):
        text = GUEST_RUN.read_text(encoding="utf-8")
        # Every use as a command: at the start of a statement, or after a pipe or a semicolon.
        calls = re.findall(r"(?im)(?:^|[|;{])\s*Unblock-File\b[^\r\n]*", text)
        self.assertEqual([c.strip(" \t|;{") for c in calls], ["Unblock-File -LiteralPath $inst"])
        self.assertIn("Unblock-File -LiteralPath $inst", install_block())

    def test_installer_started_without_the_shell(self):
        block = install_block()
        self.assertNotRegex(block, r"(?i)\bStart-Process\b")
        self.assertIn("$psi.FileName = $inst", block)
        self.assertIn("$psi.UseShellExecute = $false", block)
        self.assertNotRegex(block, r"(?i)UseShellExecute\s*=\s*\$true")

    def test_install_wait_has_a_time_limit(self):
        text = GUEST_RUN.read_text(encoding="utf-8")
        self.assertIn("[ValidateRange(1, 120)][int]$InstallTimeoutMinutes = 20", text)
        block = install_block()
        self.assertIn("$InstallTimeoutMinutes -ScriptBlock {", block)
        self.assertIn("if (-not $proc.WaitForExit($timeoutMinutes * 60 * 1000)) {", block)
        timeout = block[block.index("if (-not $proc.WaitForExit("):]
        self.assertLess(timeout.index("$proc.Kill()"), timeout.index("throw \"Step 'install Python' timed out"))
        self.assertIn("See $log", timeout[:timeout.index("if ($proc.ExitCode -ne 0)")])
        # The existing exit-code and python.exe checks stay.
        self.assertIn("if ($proc.ExitCode -ne 0) { throw", block)
        self.assertIn("if (-not (Test-Path -LiteralPath $py -PathType Leaf)) { throw", block)

    def test_progress_line_before_each_long_prepare_step(self):
        text = GUEST_RUN.read_text(encoding="utf-8")
        for line, step in (
            ("Write-Output \"Copying $($tracked.Files.Count) files into the guest", "Copy-Item -ToSession $session -Path $stageProject"),
            ("Write-Output \"Copying the Python installer into the guest", "Copy-Item -ToSession $session -LiteralPath $installer.Path"),
            ("Write-Output 'Verifying the copied files and the installer in the guest...'", INSTALL_START),
            ("Write-Host \"Installing Python in the guest", "[System.Diagnostics.Process]::Start($psi)"),
        ):
            with self.subTest(step=step):
                self.assertIn(line, text)
                self.assertIn(step, text)
                self.assertLess(text.index(line), text.index(step))


if __name__ == "__main__":
    unittest.main()
