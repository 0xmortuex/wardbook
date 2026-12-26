import dataclasses
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import types
import unittest
from unittest.mock import MagicMock, patch

from wardbook import config, integrity, inventory, journal, windows_controls
from wardbook.codec import Invalid, canonical, parse, sha

BASE = Path(__file__).resolve().parents[1]
CONF = BASE / "wardbook.toml"
SSH_KEYGEN = shutil.which("ssh-keygen")

T0 = "2026-01-01T00:00:00Z"
T1 = "2026-01-01T00:05:00Z"
T2 = "2026-01-01T01:00:00Z"
T3 = "2026-01-01T01:05:00Z"


def events_of(root):
    return [r["evidence"] for r in journal.inspect(root, include_events=True).events]


class SigningMixin:
    """Throwaway OpenSSH keys, as in tests/test_wardbook.py."""

    def make_key(self, name):
        key = self.tmp / name
        subprocess.run([SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                       check=True, capture_output=True, timeout=20)
        signers = self.tmp / (name + "-signers")
        signers.write_text("wardbook-owner " + Path(str(key) + ".pub").read_text())
        return key, signers

    def sign(self, key, path, namespace=integrity.NAMESPACE):
        subprocess.run([SSH_KEYGEN, "-Y", "sign", "-f", str(key), "-n", namespace, str(path)],
                       check=True, capture_output=True, timeout=20)


class RelativeNameTest(unittest.TestCase):
    def test_accepts_normalized_names(self):
        for name in ("a", "dir/file.txt", "a/b/c.d", ".hidden"):
            self.assertEqual(name, str(integrity.relative_name(name)))

    def test_rejects_unsafe_names(self):
        bad = ["", None, 5, "/abs", "a//b", "a/./b", "../x", "a/..", "a/b/", ".", "x ", "x.", "a./b",
               "a\\b", "c:x", "a*b", "a?b", 'a"b', "a<b", "a>b", "a|b", "a\x01b", "a\nb", "n" * 2049]
        for name in bad:
            with self.subTest(name=name), self.assertRaises(Invalid):
                integrity.relative_name(name)


class IntegrityTest(SigningMixin, unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name).resolve()
        self.root = self.tmp / "target"
        (self.root / "sub").mkdir(parents=True)
        (self.root / "a.txt").write_bytes(b"alpha")
        (self.root / "sub" / "b.txt").write_bytes(b"beta")
        self.journal = self.tmp / "journal"
        journal.init(self.journal)
        self.cfg = config.load(CONF)

    def baseline(self, names=("a.txt", "sub/b.txt"), scope="host.one", name="baseline.json"):
        out = self.tmp / name
        result = integrity.make_baseline(self.root, list(names), out, scope)
        return out, result

    def signed(self, name="baseline.json", **kw):
        out, _ = self.baseline(name=name, **kw)
        key, signers = self.make_key("owner-" + name)
        self.sign(key, out)
        return out, key, signers

    def check(self, manifest, signers, run="run1"):
        return integrity.check_baseline(self.journal, self.root, manifest, signers, run, self.cfg)

    # measure -----------------------------------------------------------

    def test_measure_hashes_a_regular_file(self):
        self.assertEqual(sha(b"alpha"), integrity.measure(self.root, "a.txt"))
        self.assertEqual(sha(b"beta"), integrity.measure(self.root, "sub/b.txt"))

    def test_measure_missing_file_is_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            integrity.measure(self.root, "nope.txt")

    def test_measure_rejects_directory_and_bad_names(self):
        with self.assertRaises(Invalid):
            integrity.measure(self.root, "sub")
        with self.assertRaises(Invalid):
            integrity.measure(self.root, "../target/a.txt")

    def test_measure_rejects_symlink(self):
        link = self.root / "link.txt"
        try:
            os.symlink(self.root / "a.txt", link)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"cannot create symlinks here: {exc}")
        with self.assertRaisesRegex(Invalid, "link or reparse"):
            integrity.measure(self.root, "link.txt")

    def test_measure_rejects_symlinked_parent_directory(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "x.txt").write_bytes(b"x")
        link = self.root / "dirlink"
        try:
            os.symlink(outside, link, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"cannot create symlinks here: {exc}")
        with self.assertRaisesRegex(Invalid, "link or reparse"):
            integrity.measure(self.root, "dirlink/x.txt")

    def test_measure_detects_change_while_hashing(self):
        real = integrity.hashlib.file_digest
        def racing(f, algo):
            digest = real(f, algo)
            with (self.root / "a.txt").open("ab") as w:
                w.write(b"more")
            return digest
        with patch("wardbook.integrity.hashlib.file_digest", side_effect=racing):
            with self.assertRaisesRegex(Invalid, "changed while hashing"):
                integrity.measure(self.root, "a.txt")

    def test_measure_detects_replacement_while_opening(self):
        with patch("wardbook.integrity.os.path.samestat", return_value=False):
            with self.assertRaisesRegex(Invalid, "replaced"):
                integrity.measure(self.root, "a.txt")

    # make_baseline -----------------------------------------------------

    def test_make_baseline_writes_canonical_unsigned_manifest(self):
        out, result = self.baseline(names=["sub/b.txt", "a.txt"])
        raw = out.read_bytes()
        self.assertEqual(result["sha256"], sha(raw))
        self.assertEqual("unsigned candidate", result["authority"])
        self.assertEqual(2, result["files"])
        doc = parse(raw)
        self.assertEqual({"schema": "wardbook-integrity-v1", "scope": "host.one",
                          "files": {"a.txt": sha(b"alpha"), "sub/b.txt": sha(b"beta")}}, doc)
        self.assertEqual(canonical(doc) + b"\n", raw)

    def test_make_baseline_never_overwrites_output(self):
        out, _ = self.baseline()
        before = out.read_bytes()
        (self.root / "a.txt").write_bytes(b"different")
        with self.assertRaises(FileExistsError):
            integrity.make_baseline(self.root, ["a.txt"], out, "host.one")
        self.assertEqual(before, out.read_bytes())

    def test_make_baseline_rejects_bad_selection(self):
        out = self.tmp / "x.json"
        cases = [([], "host.one"), (["a.txt", "a.txt"], "host.one"), (["a.txt"], "bad scope"),
                 (["a.txt"], ""), ([f"f{i}" for i in range(4097)], "host.one")]
        for names, scope in cases:
            with self.subTest(names=len(names), scope=scope), self.assertRaises(Invalid):
                integrity.make_baseline(self.root, names, out, scope)
        self.assertFalse(out.exists())

    def test_make_baseline_missing_file_and_missing_root(self):
        with self.assertRaises(FileNotFoundError):
            integrity.make_baseline(self.root, ["ghost.txt"], self.tmp / "x.json", "host.one")
        with self.assertRaises(FileNotFoundError):
            integrity.make_baseline(self.tmp / "no-root", ["a.txt"], self.tmp / "x.json", "host.one")

    def test_make_baseline_enforces_manifest_size_budget(self):
        with patch("wardbook.integrity.MAX_MANIFEST", 50):
            with self.assertRaisesRegex(Invalid, "size budget"):
                integrity.make_baseline(self.root, ["a.txt"], self.tmp / "x.json", "host.one")
        self.assertFalse((self.tmp / "x.json").exists())

    # check_baseline ----------------------------------------------------

    @unittest.skipUnless(SSH_KEYGEN, "OpenSSH required")
    def test_check_all_matched_records_only_completion(self):
        manifest, key, signers = self.signed()
        result = self.check(manifest, signers)
        self.assertEqual({"matched": 2, "changed": 0, "missing": 0, "unavailable": 0},
                         {k: result[k] for k in ("matched", "changed", "missing", "unavailable")})
        self.assertEqual(sha(manifest.read_bytes()), result["baseline_sha256"])
        evs = events_of(self.journal)
        self.assertEqual(["scan_completed"], [e["action"] for e in evs])
        self.assertEqual(2, evs[0]["fields"]["matched"])
        self.assertEqual("host.one", evs[0]["fields"]["scope"])

    @unittest.skipUnless(SSH_KEYGEN, "OpenSSH required")
    def test_check_reports_changed_missing_and_unavailable(self):
        (self.root / "c.txt").write_bytes(b"gamma")
        (self.root / "d.txt").write_bytes(b"delta")
        manifest, key, signers = self.signed(names=["a.txt", "c.txt", "d.txt", "sub/b.txt"])
        (self.root / "a.txt").write_bytes(b"tampered")
        (self.root / "c.txt").unlink()
        (self.root / "d.txt").unlink()
        (self.root / "d.txt").mkdir()          # a directory where a file was approved
        result = self.check(manifest, signers)
        self.assertEqual((1, 1, 1, 1), (result["matched"], result["changed"], result["missing"], result["unavailable"]))
        evs = events_of(self.journal)
        by_path = {e["fields"]["path"]: e for e in evs if "path" in e["fields"]}
        self.assertEqual(("changed", "missing", "unavailable"),
                         (by_path["a.txt"]["action"], by_path["c.txt"]["action"], by_path["d.txt"]["action"]))
        changed = by_path["a.txt"]["fields"]
        self.assertEqual(sha(b"alpha"), changed["expected_sha256"])
        self.assertEqual(sha(b"tampered"), changed["observed_sha256"])
        self.assertIsNone(by_path["c.txt"]["fields"]["observed_sha256"])
        self.assertEqual("scan_completed", evs[-1]["action"])
        self.assertEqual(4, sum(evs[-1]["fields"][k] for k in ("matched", "changed", "missing", "unavailable")))

    @unittest.skipUnless(SSH_KEYGEN, "OpenSSH required")
    def test_check_permission_error_is_unavailable_not_a_crash(self):
        manifest, key, signers = self.signed()
        real = os.open
        def deny(path, *a, **k):
            if str(path).endswith("a.txt"):
                raise PermissionError("denied")
            return real(path, *a, **k)
        with patch("wardbook.integrity.os.open", side_effect=deny):
            result = self.check(manifest, signers)
        self.assertEqual((1, 1), (result["matched"], result["unavailable"]))
        self.assertIn("unavailable", [e["action"] for e in events_of(self.journal)])

    @unittest.skipUnless(SSH_KEYGEN, "OpenSSH required")
    def test_check_requires_a_valid_signature(self):
        manifest, key, signers = self.signed()
        # Missing signature file.
        Path(str(manifest) + ".sig").unlink()
        with self.assertRaises(Invalid):
            self.check(manifest, signers)
        self.assertEqual([], events_of(self.journal))

    @unittest.skipUnless(SSH_KEYGEN, "OpenSSH required")
    def test_check_rejects_modified_manifest_wrong_signer_and_namespace(self):
        manifest, key, signers = self.signed()
        _, other_signers = self.make_key("intruder")
        with self.assertRaises(Invalid):
            self.check(manifest, other_signers)
        # Signed under a different namespace.
        wrong = self.tmp / "wrong-ns.json"
        wrong.write_bytes(manifest.read_bytes())
        self.sign(key, wrong, "wardbook-config-v1")
        with self.assertRaises(Invalid):
            self.check(wrong, signers)
        # Modified after signing: the stored digest is changed to match the attacker's file.
        (self.root / "a.txt").write_bytes(b"evil")
        forged = parse(manifest.read_bytes())
        forged["files"]["a.txt"] = sha(b"evil")
        manifest.write_bytes(canonical(forged) + b"\n")
        with self.assertRaises(Invalid):
            self.check(manifest, signers)
        self.assertEqual([], events_of(self.journal))

    @unittest.skipUnless(SSH_KEYGEN, "OpenSSH required")
    def test_check_rejects_oversized_manifest_before_verifying(self):
        manifest, key, signers = self.signed()
        with patch("wardbook.integrity.MAX_MANIFEST", 20), patch("wardbook.integrity.config.signature") as verify:
            with self.assertRaisesRegex(Invalid, "size budget"):
                self.check(manifest, signers)
        verify.assert_not_called()

    @unittest.skipUnless(SSH_KEYGEN, "OpenSSH required")
    def test_check_rejects_signed_but_malformed_manifests(self):
        key, signers = self.make_key("owner-bad")
        good = sha(b"alpha")
        bad_docs = {
            "not-json": b"not json",
            "list": b"[]",
            "schema": canonical({"schema": "v2", "scope": "s", "files": {"a.txt": good}}),
            "scope": canonical({"schema": "wardbook-integrity-v1", "scope": "bad scope", "files": {"a.txt": good}}),
            "no-files": canonical({"schema": "wardbook-integrity-v1", "scope": "s", "files": {}}),
            "files-list": canonical({"schema": "wardbook-integrity-v1", "scope": "s", "files": []}),
            "bad-name": canonical({"schema": "wardbook-integrity-v1", "scope": "s", "files": {"../a.txt": good}}),
            "short-digest": canonical({"schema": "wardbook-integrity-v1", "scope": "s", "files": {"a.txt": "abc"}}),
            "upper-digest": canonical({"schema": "wardbook-integrity-v1", "scope": "s", "files": {"a.txt": good.upper()}}),
            "int-digest": canonical({"schema": "wardbook-integrity-v1", "scope": "s", "files": {"a.txt": 7}}),
        }
        for label, raw in bad_docs.items():
            path = self.tmp / f"bad-{label}.json"
            path.write_bytes(raw)
            self.sign(key, path)
            with self.subTest(label), self.assertRaises(Invalid):
                self.check(path, signers)
        self.assertEqual([], events_of(self.journal))

    @unittest.skipUnless(SSH_KEYGEN, "OpenSSH required")
    def test_check_rejects_bad_run_id_and_missing_root(self):
        manifest, key, signers = self.signed()
        with self.assertRaises(Invalid):
            self.check(manifest, signers, run="bad run")
        with self.assertRaises(FileNotFoundError):
            integrity.check_baseline(self.journal, self.tmp / "gone", manifest, signers, "r", self.cfg)

    @unittest.skipUnless(SSH_KEYGEN, "OpenSSH required")
    def test_same_run_id_is_idempotent_but_new_run_observes_again(self):
        manifest, key, signers = self.signed()
        (self.root / "a.txt").write_bytes(b"tampered")
        first = self.check(manifest, signers, "run1")
        count = len(events_of(self.journal))
        again = self.check(manifest, signers, "run1")
        self.assertEqual("already recorded", again["status"])
        self.assertEqual(first["baseline_sha256"], again["baseline_sha256"])
        self.assertEqual(count, len(events_of(self.journal)))
        second = self.check(manifest, signers, "run2")
        self.assertEqual(1, second["changed"])
        self.assertEqual(2, [e["action"] for e in events_of(self.journal)].count("scan_completed"))
        journal.inspect(self.journal)

    @unittest.skipUnless(SSH_KEYGEN, "OpenSSH required")
    def test_interrupted_run_leaves_findings_and_is_retried(self):
        manifest, key, signers = self.signed()
        (self.root / "a.txt").write_bytes(b"tampered")
        with patch("wardbook.integrity.journal.append", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.check(manifest, signers, "run1")
        self.assertEqual([], events_of(self.journal))
        result = self.check(manifest, signers, "run1")
        self.assertEqual(1, result["changed"])
        self.assertEqual(["changed", "scan_completed"], [e["action"] for e in events_of(self.journal)])


class InventoryReadersTest(unittest.TestCase):
    def test_debian_packages_keeps_only_installed(self):
        out = (b"installed\tbash\t5.2-1\nconfig-files\told\t1.0\nnot-installed\tghost\t1\n"
               b"installed\tlibc6:amd64\t2.39-0ubuntu1\n")
        with patch("wardbook.inventory.subprocess.run",
                   return_value=subprocess.CompletedProcess([], 0, out, b"")) as run:
            entries = inventory.debian_packages()
        self.assertEqual({"bash": {"package": "bash", "version": "5.2-1"},
                          "libc6:amd64": {"package": "libc6:amd64", "version": "2.39-0ubuntu1"}}, entries)
        self.assertTrue(run.call_args.kwargs["check"])
        self.assertEqual("/usr/bin/dpkg-query", run.call_args.args[0][0])

    def test_debian_packages_failures_propagate(self):
        with patch("wardbook.inventory.subprocess.run", side_effect=subprocess.CalledProcessError(2, "dpkg-query")):
            with self.assertRaises(subprocess.CalledProcessError):
                inventory.debian_packages()
        malformed = subprocess.CompletedProcess([], 0, b"installed\tonly-two-fields\n", b"")
        with patch("wardbook.inventory.subprocess.run", return_value=malformed):
            with self.assertRaises(ValueError):
                inventory.debian_packages()

    def test_appx_packages_builds_unique_keys(self):
        rows = (b'[{"PackageFamilyName":"Fam_1","ResourceId":"","Name":"App","Version":"1.2.3.4","Architecture":9},'
                b'{"PackageFamilyName":"Fam_1","ResourceId":"fr","Name":"App","Version":"1.2.3.4","Architecture":9}]')
        with patch("wardbook.inventory.powershell", return_value=json.loads(rows)):
            entries = inventory.appx_packages()
        self.assertEqual({"Fam_1/9/", "Fam_1/9/fr"}, set(entries))
        self.assertEqual({"package": "App", "version": "1.2.3.4"}, entries["Fam_1/9/"])

    def test_appx_versions_of_one_framework_side_by_side_are_one_entry(self):
        def row(version, name="Runtime"):
            return {"PackageFamilyName": "Runtime_1", "ResourceId": "", "Name": name, "Version": version, "Architecture": 9}
        with patch("wardbook.inventory.powershell", return_value=[row("14.0.10.0"), row("14.0.9.0")]):
            entries = inventory.validate_entries(inventory.appx_packages())
        self.assertEqual({"Runtime_1/9/": {"package": "Runtime", "version": "14.0.9.0, 14.0.10.0"}}, entries)
        with patch("wardbook.inventory.powershell", return_value=[row("14.0.10.0"), row("14.0.9.0", "Other")]):
            with self.assertRaisesRegex(Invalid, "ambiguous"):
                inventory.appx_packages()

    def test_appx_reader_starts_powershell_from_the_system_folder_without_the_callers_module_path(self):
        run = MagicMock(return_value=types.SimpleNamespace(returncode=0, stdout=b"[]", stderr=b""))
        with patch.object(windows_controls, "system_dir", lambda: Path("S:/Win/System32")), \
             patch.object(windows_controls, "windows_dir", lambda: Path("S:/Win")), \
             patch.object(windows_controls.subprocess, "run", run), \
             patch.dict(os.environ, {"SystemRoot": r"U:\planted", "PSModulePath": r"U:\planted"}):
            self.assertEqual({}, inventory.appx_packages())
        modules = Path("S:/Win/System32/WindowsPowerShell/v1.0")
        self.assertEqual(modules / "powershell.exe", run.call_args.args[0][0])
        self.assertEqual(str(modules / "Modules"), run.call_args.kwargs["env"]["PSModulePath"])
        self.assertNotIn("planted", str(run.call_args))

    def test_appx_ambiguous_registration_is_rejected(self):
        row = {"PackageFamilyName": "F", "ResourceId": None, "Name": "A", "Version": "1", "Architecture": 9}
        with patch("wardbook.inventory.powershell", return_value=[row, row]):
            with self.assertRaisesRegex(Invalid, "ambiguous"):
                inventory.appx_packages()

    def test_appx_powershell_failure_propagates(self):
        with patch("wardbook.inventory.powershell", side_effect=subprocess.TimeoutExpired("powershell", 180)):
            with self.assertRaises(subprocess.SubprocessError):
                inventory.appx_packages()

    def fake_winreg(self, tree, missing_root=False):
        """tree: {subkey: {value_name: value}} under the Uninstall key."""
        names = list(tree)
        class Key:
            def __init__(self, sub=None):
                self.sub = sub
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        def open_key(parent, path, reserved=0, access=0):
            if getattr(parent, "sub", None) is None and path in tree:
                return Key(path)
            if missing_root:
                raise FileNotFoundError(path)
            return Key()
        def query_info(key):
            return (len(names), 0, 0)
        def enum_key(key, index):
            return names[index]
        def query_value(key, name):
            values = tree[key.sub]
            if name not in values:
                raise FileNotFoundError(name)
            return values[name], 1
        return types.SimpleNamespace(OpenKey=open_key, QueryInfoKey=query_info, EnumKey=enum_key,
                                     QueryValueEx=query_value, KEY_READ=0x20019)

    def test_registry_packages_reads_name_and_optional_version(self):
        tree = {"{GUID-A}": {"DisplayName": "Alpha", "DisplayVersion": "1.0"},
                "NoVersion": {"DisplayName": "Beta"},
                "SystemComponent": {"Other": "x"}}
        fake = self.fake_winreg(tree)
        with patch.dict("sys.modules", {"winreg": fake}):
            entries = inventory.registry_packages(object(), 0x100)
        self.assertEqual({"{guid-a}": {"package": "Alpha", "version": "1.0"},
                          "noversion": {"package": "Beta", "version": None}}, entries)

    def test_registry_packages_missing_uninstall_key_is_empty(self):
        fake = self.fake_winreg({}, missing_root=True)
        with patch.dict("sys.modules", {"winreg": fake}):
            self.assertEqual({}, inventory.registry_packages(object(), 0x100))

    @unittest.skipUnless(os.name == "nt", "Windows registry only")
    def test_registry_packages_real_read_only_scope_validates(self):
        import winreg
        entries = inventory.registry_packages(winreg.HKEY_CURRENT_USER, winreg.KEY_WOW64_64KEY)
        inventory.validate_entries(entries)


class ValidateEntriesTest(unittest.TestCase):
    def test_valid(self):
        entries = {"k": {"package": "p", "version": "1"}, "j": {"package": "q", "version": None}}
        self.assertIs(entries, inventory.validate_entries(entries))

    def test_invalid(self):
        bad = [[], None, {"k": []}, {"k": {"package": "p"}}, {"k": {"package": "p", "version": "1", "x": 1}},
               {"k": {"package": "", "version": "1"}}, {"k": {"package": "p", "version": ""}},
               {"k": {"package": 5, "version": "1"}}, {"k": {"package": "a\nb", "version": "1"}},
               {"": {"package": "p", "version": "1"}}, {"k": {"package": "x" * 2049, "version": "1"}},
               {"k": {"package": "p", "version": 3}}]
        for entries in bad:
            with self.subTest(entries=entries), self.assertRaises(Invalid):
                inventory.validate_entries(entries)


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)

    def linux_snapshot(self, out, reader, scope="host.acct"):
        with patch("wardbook.inventory.platform.system", return_value="Linux"), \
             patch("wardbook.inventory.debian_packages", reader):
            return inventory.snapshot_packages(out, scope)

    def test_linux_snapshot_is_complete_and_loadable(self):
        out = self.tmp / "snap.json"
        result = self.linux_snapshot(out, lambda: {"bash": {"package": "bash", "version": "5"}})
        self.assertEqual({"dpkg": "observed"}, result["sources"])
        raw = out.read_bytes()
        self.assertEqual(sha(raw), result["sha256"])
        doc, digest = inventory.load_snapshot(out)
        self.assertEqual(sha(raw), digest)
        self.assertEqual(("linux", "host.acct"), (doc["os"], doc["scope_id"]))
        self.assertEqual(["snap.json"], [p.name for p in self.tmp.iterdir()])

    def test_failed_scope_is_recorded_as_unavailable_not_dropped(self):
        def broken():
            raise subprocess.CalledProcessError(1, "dpkg-query")
        out = self.tmp / "snap.json"
        result = self.linux_snapshot(out, broken)
        self.assertEqual({"dpkg": "unavailable"}, result["sources"])
        doc, _ = inventory.load_snapshot(out)
        self.assertEqual({"state": "unavailable", "reason": "CalledProcessError"}, doc["sources"]["dpkg"])

    def test_invalid_reader_output_marks_scope_unavailable(self):
        out = self.tmp / "snap.json"
        self.linux_snapshot(out, lambda: {"k": {"package": "p"}})
        doc, _ = inventory.load_snapshot(out)
        self.assertEqual("unavailable", doc["sources"]["dpkg"]["state"])
        self.assertEqual("Invalid", doc["sources"]["dpkg"]["reason"])

    def test_windows_scopes_fail_independently(self):
        fake = types.SimpleNamespace(HKEY_LOCAL_MACHINE="HKLM", HKEY_CURRENT_USER="HKCU",
                                     KEY_WOW64_32KEY=0x200, KEY_WOW64_64KEY=0x100)
        def registry(hive, view):
            if (hive, view) == ("HKLM", 0x200):
                raise PermissionError("denied")
            return {"k": {"package": f"{hive}-{view}", "version": "1"}}
        out = self.tmp / "snap.json"
        with patch.dict("sys.modules", {"winreg": fake}), \
             patch("wardbook.inventory.platform.system", return_value="Windows"), \
             patch("wardbook.inventory.registry_packages", registry), \
             patch("wardbook.inventory.appx_packages", return_value={}):
            result = inventory.snapshot_packages(out, "pc.user")
        self.assertEqual({"appx-current-user", "uninstall-machine-32", "uninstall-machine-64",
                          "uninstall-current-user-32", "uninstall-current-user-64"}, set(result["sources"]))
        states = result["sources"]
        self.assertEqual("unavailable", states["uninstall-machine-32"])
        self.assertEqual(4, list(states.values()).count("observed"))
        doc, _ = inventory.load_snapshot(out)
        self.assertEqual("HKCU-256", doc["sources"]["uninstall-current-user-64"]["entries"]["k"]["package"])

    def test_unsupported_platform_and_bad_scope(self):
        with patch("wardbook.inventory.platform.system", return_value="Darwin"):
            with self.assertRaises(Invalid):
                inventory.snapshot_packages(self.tmp / "x.json", "host.acct")
        with self.assertRaises(Invalid):
            inventory.snapshot_packages(self.tmp / "x.json", "bad scope")
        self.assertEqual([], list(self.tmp.iterdir()))

    def test_existing_output_is_never_replaced_and_no_temp_left(self):
        out = self.tmp / "snap.json"
        out.write_bytes(b"precious")
        with self.assertRaises(FileExistsError):
            self.linux_snapshot(out, lambda: {})
        self.assertEqual(b"precious", out.read_bytes())
        self.assertEqual(["snap.json"], [p.name for p in self.tmp.iterdir()])

    def test_oversized_snapshot_is_refused(self):
        with patch("wardbook.inventory.MAX_SNAPSHOT", 10):
            with self.assertRaisesRegex(Invalid, "size budget"):
                self.linux_snapshot(self.tmp / "x.json", lambda: {})
        self.assertFalse((self.tmp / "x.json").exists())


class LoadSnapshotTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)

    def doc(self, **override):
        doc = {"schema": "wardbook-packages-v1", "os": "linux", "scope_id": "host.acct", "started": T0,
               "finished": T1, "sources": {"dpkg": {"state": "observed", "entries": {}}}}
        doc.update(override)
        return doc

    def load(self, doc):
        path = self.tmp / "s.json"
        path.write_bytes(canonical(doc) if not isinstance(doc, bytes) else doc)
        return inventory.load_snapshot(path)

    def test_valid_snapshot(self):
        doc, digest = self.load(self.doc())
        self.assertEqual("host.acct", doc["scope_id"])
        self.assertEqual(64, len(digest))

    def test_rejects_malformed_snapshots(self):
        bad = [b"junk", b"[]", self.doc(schema="x"), self.doc(os="darwin"), self.doc(scope_id="a b"),
               self.doc(started=T1, finished=T0), self.doc(finished=None), self.doc(started="2026-01-01T00:00:00"),
               self.doc(sources=[]), self.doc(sources={"dpkg": {"state": "weird"}}),
               self.doc(sources={"dpkg": []}), self.doc(sources={"bad name": {"state": "unavailable"}}),
               self.doc(sources={"dpkg": {"state": "observed"}}),
               self.doc(sources={"dpkg": {"state": "observed", "entries": {"k": {"package": "p"}}}})]
        for doc in bad:
            with self.subTest(doc=doc), self.assertRaises((Invalid, ValueError)) as ctx:
                self.load(doc)
            self.assertIsInstance(ctx.exception, ValueError)

    def test_rejects_oversized_file(self):
        (self.tmp / "s.json").write_bytes(canonical(self.doc()))
        with patch("wardbook.inventory.MAX_SNAPSHOT", 10):
            with self.assertRaisesRegex(Invalid, "size budget"):
                inventory.load_snapshot(self.tmp / "s.json")

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            inventory.load_snapshot(self.tmp / "absent.json")


class ReconcileTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.root = self.tmp / "journal"
        journal.init(self.root)
        self.cfg = config.load(CONF)
        self.n = 0

    def snap(self, sources, started, finished, scope="host.acct", os_name="linux"):
        self.n += 1
        path = self.tmp / f"snap{self.n}.json"
        path.write_bytes(canonical({"schema": "wardbook-packages-v1", "os": os_name, "scope_id": scope,
                                    "started": started, "finished": finished, "sources": sources}))
        return path

    @staticmethod
    def observed(**entries):
        return {"state": "observed", "entries": {k: {"package": k, "version": v} for k, v in entries.items()}}

    def reconcile(self, old, new, cfg=None):
        return inventory.reconcile_packages(self.root, old, new, cfg or self.cfg)

    def test_appeared_changed_and_disappeared(self):
        old = self.snap({"dpkg": self.observed(keep="1", up="1", gone="3")}, T0, T1)
        new = self.snap({"dpkg": self.observed(keep="1", up="2", fresh="9")}, T2, T3)
        result = self.reconcile(old, new)
        self.assertEqual(3, result["accepted"])
        evs = {e["fields"]["package"]: e for e in events_of(self.root)}
        self.assertEqual({"fresh", "up", "gone"}, set(evs))
        self.assertEqual("package_appeared", evs["fresh"]["action"])
        self.assertEqual("package_changed", evs["up"]["action"])
        self.assertEqual("package_disappeared", evs["gone"]["action"])
        self.assertEqual("1", evs["up"]["fields"]["previous_version"])
        self.assertEqual("2", evs["up"]["fields"]["version"])
        self.assertEqual("3", evs["gone"]["fields"]["version"])
        for e in evs.values():
            self.assertEqual("inferred", e["basis"])
            self.assertEqual("package-snapshot-difference", e["capture"])
            self.assertEqual("dpkg", e["fields"]["scope"])
            self.assertEqual("host.acct", e["epoch"])
            self.assertEqual(T3.replace("Z", ".000000Z"), e["occurred"])
            self.assertEqual("2026-01-01T00:00:00.000000Z", e["fields"]["interval_start"])

    def test_identical_snapshots_record_nothing(self):
        same = {"dpkg": self.observed(a="1", b="2")}
        result = self.reconcile(self.snap(same, T0, T1), self.snap(same, T2, T3))
        self.assertEqual(0, result["accepted"])
        self.assertEqual([], events_of(self.root))

    def test_reconcile_is_replayable(self):
        old = self.snap({"dpkg": self.observed(a="1")}, T0, T1)
        new = self.snap({"dpkg": self.observed(a="2")}, T2, T3)
        self.assertEqual(1, self.reconcile(old, new)["accepted"])
        again = self.reconcile(old, new)
        self.assertEqual((0, 1), (again["accepted"], again["duplicates"]))

    def test_failed_scope_in_either_snapshot_produces_a_gap_not_removals(self):
        bad = {"state": "unavailable", "reason": "PermissionError"}
        old = self.snap({"dpkg": self.observed(a="1"), "extra": self.observed(x="1")}, T0, T1)
        new = self.snap({"dpkg": bad, "extra": self.observed(x="1")}, T2, T3)
        self.assertEqual(1, self.reconcile(old, new)["accepted"])
        (gap,) = events_of(self.root)
        self.assertEqual(("health", "inventory_source_unavailable"), (gap["class"], gap["action"]))
        self.assertEqual({"state": "degraded", "source": "inventory", "scope": "dpkg"},
                         {k: gap["fields"][k] for k in ("state", "source", "scope")})
        self.assertEqual("2026-01-01T00:00:00Z", gap["fields"]["interval_start"])
        self.assertEqual(T3, gap["fields"]["interval_end"])

    def test_gap_when_previous_scope_failed_or_scope_absent(self):
        old = self.snap({"dpkg": {"state": "unavailable", "reason": "OSError"}}, T0, T1)
        new = self.snap({"dpkg": self.observed(a="1"), "newscope": self.observed(b="1")}, T2, T3)
        self.assertEqual(2, self.reconcile(old, new)["accepted"])
        self.assertEqual({"dpkg", "newscope"}, {e["fields"]["scope"] for e in events_of(self.root)})
        self.assertEqual({"inventory_source_unavailable"}, {e["action"] for e in events_of(self.root)})

    def test_rejects_scope_or_os_mismatch(self):
        sources = {"dpkg": self.observed(a="1")}
        old = self.snap(sources, T0, T1)
        for new in (self.snap(sources, T2, T3, scope="other.acct"), self.snap(sources, T2, T3, os_name="windows")):
            with self.assertRaisesRegex(Invalid, "share their"):
                self.reconcile(old, new)
        self.assertEqual([], events_of(self.root))

    def test_rejects_overlap_and_reversed_order(self):
        sources = {"dpkg": self.observed(a="1")}
        first = self.snap(sources, T0, T2)
        overlapping = self.snap(sources, T1, T3)
        with self.assertRaisesRegex(Invalid, "overlap"):
            self.reconcile(first, overlapping)
        later = self.snap(sources, T2, T3)
        earlier = self.snap(sources, T0, T1)
        with self.assertRaisesRegex(Invalid, "out of order"):
            self.reconcile(later, earlier)

    def test_adjacent_intervals_are_allowed(self):
        sources = {"dpkg": self.observed(a="1")}
        self.assertEqual(0, self.reconcile(self.snap(sources, T0, T1), self.snap(sources, T1, T3))["accepted"])

    def test_rejects_profile_and_channel_mismatch(self):
        sources = {"dpkg": self.observed(a="1")}
        old, new = self.snap(sources, T0, T1), self.snap(sources, T2, T3)
        windows_cfg = dataclasses.replace(self.cfg, profile="windows")
        with self.assertRaisesRegex(Invalid, "profile"):
            self.reconcile(old, new, windows_cfg)
        no_inventory = dataclasses.replace(self.cfg, channels=self.cfg.channels - {"inventory"})
        with self.assertRaisesRegex(Invalid, "profile"):
            self.reconcile(old, new, no_inventory)

    def test_rejects_unreadable_or_invalid_inputs(self):
        good = self.snap({"dpkg": self.observed(a="1")}, T0, T1)
        junk = self.tmp / "junk.json"
        junk.write_bytes(b"{")
        with self.assertRaises(Invalid):
            self.reconcile(good, junk)
        with self.assertRaises(FileNotFoundError):
            self.reconcile(good, self.tmp / "missing.json")
        self.assertEqual([], events_of(self.root))

    def test_event_uses_config_revision(self):
        old = self.snap({"dpkg": self.observed()}, T0, T1)
        new = self.snap({"dpkg": self.observed(a="1")}, T2, T3)
        self.reconcile(old, new)
        self.assertEqual(self.cfg.revision, events_of(self.root)[0]["config"])


if __name__ == "__main__":
    unittest.main()
