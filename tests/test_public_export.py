"""Tests for tools/make_public_export.py (standard library only).

Findings are reported as file, line and rule number only; matched text is never printed.
"""
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "make_public_export.py"
# The Windows test guest is sent no tools/ folder (Invoke-WardbookGuestRun.ps1 allow-list): every test here skips.
TOOL_ABSENT = "tools/make_public_export.py is absent (as in the Windows test guest): no export tool to test"

tool = None
if TOOL.is_file():
    spec = importlib.util.spec_from_file_location("make_public_export", TOOL)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)

# Independent copy of what must never be exported.
FORBIDDEN_PREFIXES = (
    "recon/", "research/", ".local/", "integration/", "panel/mock/",
    "design/codex-handoff.md", "design/claude-handoff.md", "design/host-coexistence.md",
    "design/windows-test-vm.md", "design/protection-layers.md",
    "design/protection-layers-summary.md", "fort" "ress-log.md", "STATUS-for-owner.md",
)

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "noreply@example.com",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "noreply@example.com",
    "GIT_AUTHOR_DATE": "2020-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2020-01-01T00:00:00Z",
}


def run_tool(source, dest):
    return subprocess.run(
        [sys.executable, "-B", str(TOOL), "--source", str(source), "--dest", str(dest)],
        capture_output=True, text=True,
    )


def make_repo(root: Path, files: dict, force: tuple = ()):
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))
    env = {**os.environ, **GIT_ENV}
    subprocess.run(["git", "-C", str(root), "add", "-f", "."], check=True, env=env)
    subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "x"], check=True, env=env)


def tree(root: Path):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def _is_own_work_tree():
    r = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    return r.returncode == 0 and Path(r.stdout.strip()).resolve() == ROOT


# Three situations for the real-tree tests:
#  (a) private repository: a git work tree with a recon/ folder; the export runs fully and a
#      missing deny-list is an error (see the tool).
#  (b) an exported folder that is not a git work tree: the real tree cannot be exported, so skip.
#  (c) public git checkout: a work tree with no recon/ folder at all; the export runs with the
#      fixed rules only and says the private deny-list was absent.
@unittest.skipUnless(TOOL.is_file(), TOOL_ABSENT)
@unittest.skipUnless(
    TOOL.is_file() and _is_own_work_tree(),  # git is not asked where the tool is absent: it may not be installed
    "not a git work tree (an exported folder): exporting the real tree is impossible here",
)
class RealTreeExport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.out1 = cls.tmp / "one"
        cls.out2 = cls.tmp / "two"
        cls.r1 = run_tool(ROOT, cls.out1)
        cls.r2 = run_tool(ROOT, cls.out2)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def require_export(self):
        if self.r1.returncode != 0:
            self.fail(
                "export of the real tree failed (rc=%d). File, line, rule:\n%s"
                % (self.r1.returncode, self.r1.stderr)
            )

    def test_real_tree_scan_passes(self):
        self.require_export()
        self.assertEqual(self.r2.returncode, 0)

    def test_only_allowed_paths_present(self):
        self.require_export()
        for rel in tree(self.out1):
            if rel in (".gitignore", tool.MANIFEST_NAME):
                continue
            self.assertTrue(tool.is_allowed(rel), rel)

    def test_excluded_paths_absent(self):
        self.require_export()
        for rel in tree(self.out1):
            self.assertFalse(rel.startswith(FORBIDDEN_PREFIXES), rel)
            self.assertNotIn("shots", rel.split("/")[:-1], rel)

    def test_manifest_lists_every_file_with_correct_hash(self):
        self.require_export()
        files = tree(self.out1)
        manifest = json.loads(files.pop(tool.MANIFEST_NAME))
        listed = {e["path"]: e for e in manifest["files"]}
        self.assertEqual(set(listed), set(files))
        for rel, data in files.items():
            self.assertEqual(listed[rel]["sha256"], hashlib.sha256(data).hexdigest(), rel)
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        self.assertEqual(manifest["source_commit"], head)

    def test_two_runs_identical(self):
        self.require_export()
        self.assertEqual(tree(self.out1), tree(self.out2))

    def test_fresh_gitignore_is_public(self):
        self.require_export()
        self.assertEqual((self.out1 / ".gitignore").read_text(), tool.PUBLIC_GITIGNORE)


@unittest.skipUnless(TOOL.is_file(), TOOL_ABSENT)
class SyntheticTree(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.src = self.tmp / "src"
        self.dest = self.tmp / "dest"

    def test_planted_leaks_are_rejected(self):
        marker = "zzq" + "-planted-" + "marker"
        win = "C:" + "\\Users\\" + "jdoe" + "\\Desktop"
        mail = "jdoe" + "@" + "corp.test"
        make_repo(self.src, {
            "wardbook/a.py": f"# {win}\n# {mail}\nx = 1\n# {marker.upper()}\n",
            "recon/publish-denylist.txt": marker + "\n",
        })
        r = run_tool(self.src, self.dest)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertFalse(self.dest.exists())
        for rule in ("R1", "R3", "D1"):
            self.assertIn(rule, r.stderr)
        self.assertIn("wardbook/a.py:1:", r.stderr)
        for secret in (marker, "jdoe", "corp.test"):
            self.assertNotIn(secret, r.stderr + r.stdout)

    def test_session_link_and_folder_name_rejected(self):
        link = "https://" + "claude" + ".ai/code/session_x"
        folder = "C:/dev/" + "fort" + "ress/app"
        make_repo(self.src, {"README.md": f"{link}\n{folder}\n"})
        r = run_tool(self.src, self.dest)
        self.assertEqual(r.returncode, 1)
        self.assertIn("README.md:1: rule R4", r.stderr)
        self.assertIn("README.md:2: rule R5", r.stderr)
        self.assertFalse(self.dest.exists())

    def test_clean_tree_exports_with_denylist_and_filters(self):
        make_repo(self.src, {
            "wardbook/a.py": "x = 1  # C:\\Users\\owner\\x, noreply@example.com\n",
            "recon/secret.md": "private\n",
            "design/codex-handoff.md": "private\n",
            "panel/app/shots/a.txt": "shot\n",
            "unlisted.txt": "not allowed\n",
            "recon/publish-denylist.txt": "zzq-unused-entry\n",
            ".gitignore": "/recon/\n",
        })
        r = run_tool(self.src, self.dest)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = set(tree(self.dest))
        self.assertEqual(got, {"wardbook/a.py", ".gitignore", tool.MANIFEST_NAME})
        self.assertEqual((self.dest / ".gitignore").read_text(), tool.PUBLIC_GITIGNORE)

    def test_dead_and_escaping_links_rejected(self):
        make_repo(self.src, {
            "README.md": "[ok](design/posture.md)\n[gone](design/missing.md)\n",
            "design/posture.md": "[up](../README.md#top)\n[priv](../research/x.md)\n[esc](../../x.md)\n",
        })
        r = run_tool(self.src, self.dest)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertFalse(self.dest.exists())
        self.assertIn("README.md:2: rule L1", r.stderr)
        self.assertIn("design/posture.md:2: rule L1", r.stderr)
        self.assertIn("design/posture.md:3: rule L1", r.stderr)
        self.assertNotIn("README.md:1:", r.stderr)
        self.assertNotIn("design/posture.md:1:", r.stderr)
        self.assertNotIn("missing", r.stderr)

    def test_link_to_unlisted_or_excluded_file_rejected(self):
        make_repo(self.src, {
            "README.md": "[a](unlisted.txt)\n[b](design/codex-handoff.md)\n",
            "unlisted.txt": "x\n",
            "design/codex-handoff.md": "x\n",
        })
        r = run_tool(self.src, self.dest)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("README.md:1: rule L1", r.stderr)
        self.assertIn("README.md:2: rule L1", r.stderr)

    def test_valid_links_pass_and_unchecked_forms_are_skipped(self):
        make_repo(self.src, {
            "README.md": (
                "[a](design/posture.md) [b](<design/posture.md#x>) [c](https://example.com/x.md)\n"
                "[d](#anchor) [e](mailto:noreply@example.com) [f](wardbook/)\n"
                "[ref]: design/posture.md\n"
                "```\n[fenced](nowhere.md)\n```\n"
            ),
            "design/posture.md": "[home](../README.md)\n",
            "wardbook/a.py": "x = 1\n",
        })
        r = run_tool(self.src, self.dest)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_reference_definition_to_missing_file_rejected(self):
        make_repo(self.src, {"README.md": "see [x]\n\n[x]: nowhere.md\n"})
        r = run_tool(self.src, self.dest)
        self.assertEqual(r.returncode, 1)
        self.assertIn("README.md:3: rule L1", r.stderr)

    def test_public_checkout_without_denylist_exports_and_says_so(self):
        make_repo(self.src, {"wardbook/a.py": "x = 1\n"})
        r = run_tool(self.src, self.dest)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("private deny-list was absent", r.stderr)

    def test_missing_denylist_in_private_repo_is_an_error(self):
        make_repo(self.src, {"wardbook/a.py": "x = 1\n", "recon/notes.md": "private\n"})
        r = run_tool(self.src, self.dest)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("is missing although its folder exists", r.stderr)
        self.assertFalse(self.dest.exists())

    def test_working_file_differing_from_commit_is_listed_as_modified(self):
        # A working file whose bytes differ from the committed blob (here CRLF vs LF, which
        # git does not rewrite under "* -text") is exported as it is and reported.
        make_repo(self.src, {"wardbook/a.py": "x = 1\ny = 2\n", "wardbook/b.py": "z = 3\n"})
        (self.src / "wardbook" / "a.py").write_bytes(b"x = 1\r\ny = 2\r\n")
        r = run_tool(self.src, self.dest)
        self.assertEqual(r.returncode, 0, r.stderr)
        manifest = json.loads((self.dest / tool.MANIFEST_NAME).read_text())
        self.assertEqual(manifest["modified_since_commit"], ["wardbook/a.py"])
        self.assertEqual((self.dest / "wardbook" / "a.py").read_bytes(), b"x = 1\r\ny = 2\r\n")
        self.assertIn("1 exported file(s) differ in bytes from that commit", r.stderr)

    def test_dest_rules(self):
        make_repo(self.src, {"wardbook/a.py": "x = 1\n"})
        self.assertEqual(run_tool(self.src, self.src / "out").returncode, 2)
        busy = self.tmp / "busy"
        busy.mkdir()
        (busy / "f").write_text("x")
        self.assertEqual(run_tool(self.src, busy).returncode, 2)
        empty = self.tmp / "empty"
        empty.mkdir()
        self.assertEqual(run_tool(self.src, empty).returncode, 0)


if __name__ == "__main__":
    unittest.main()
