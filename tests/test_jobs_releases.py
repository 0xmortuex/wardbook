import bz2
import copy
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch
import zipfile

from wardbook import config, job_config, releases
from wardbook.codec import Invalid, canonical, parse, sha

BASE = Path(__file__).resolve().parents[1]
CONF = BASE / "wardbook.toml"

H1 = "a" * 64
H2 = "b" * 64
H3 = "c" * 64

LINUX_PROFILES = {"linux": {"integrity": "wardbook", "backup": "restic-scheduled",
                            "advisories": "osv-offline", "malware": "clamav-scheduled"},
                  "windows": {"integrity": "wardbook", "backup": "restic-scheduled",
                              "advisories": "osv-offline", "malware": "defender"}}


def timing():
    return {"interval_seconds": 3600, "timeout_seconds": 600}


def linux_jobs():
    return {
        "docs": {"kind": "backup", "release_dir": "/opt/wardbook/restic", "receipt_sha256": H1,
                 "repository": "/srv/repo", "repository_id": H2, "password_file": "/etc/wardbook/pw",
                 "inputs": ["/home/a", "/home/b"], **timing()},
        "deps": {"kind": "advisories", "release_dir": "/opt/wardbook/osv", "receipt_sha256": H1,
                 "inputs": ["/srv/app"], "database_dir": "/var/osv",
                 "database_files": {"osv-scalibr/npm/all.zip": H2}, "database_as_of": "2026-01-01T00:00:00Z",
                 "max_database_age_hours": 72, **timing()},
        "av": {"kind": "malware", "scanner_sha256": H3, "inputs": ["/home/a"], "database_dir": "/var/clamav",
               "database_files": {"main.cvd": H1, "daily.cld": H2}, "database_as_of": "2026-01-01T00:00:00+00:00",
               "max_database_age_hours": 48, **timing()},
        "inv": {"kind": "inventory", "scope_id": "host.one:main", **timing()},
        "integ": {"kind": "integrity", "root": "/srv/data", "manifest": "/etc/f/manifest.json",
                  "signers": "/etc/f/signers", **timing()},
    }


def windows_jobs():
    return {
        "docs": {"kind": "backup", "release_dir": "C:\\Wardbook\\Versions\\restic", "receipt_sha256": H1,
                 "repository": "D:\\repo", "repository_id": H2, "password_file": "C:\\Wardbook\\pw",
                 "inputs": ["C:\\Users\\a"], **timing()},
        "inv": {"kind": "inventory", "scope_id": "pc", **timing()},
    }


def validate(jobs, profile="linux", profiles=None):
    return job_config.validate_jobs(jobs, profiles or LINUX_PROFILES, profile)


class ValidateJobsTest(unittest.TestCase):
    def test_accepts_every_kind_on_linux(self):
        jobs = linux_jobs()
        self.assertIs(jobs, validate(jobs))

    def test_accepts_windows_jobs(self):
        jobs = windows_jobs()
        self.assertIs(jobs, validate(jobs, "windows"))

    def test_empty_jobs_pass_on_any_profile(self):
        for profile in ("fixture", "windows", "linux"):
            self.assertEqual({}, validate({}, profile))

    def test_rejects_non_dict_and_too_many_jobs(self):
        for bad in (None, [], "x"):
            with self.subTest(bad=bad), self.assertRaises(Invalid):
                validate(bad)
        many = {f"j{i}": {"kind": "inventory", "scope_id": "s", **timing()} for i in range(33)}
        with self.assertRaises(Invalid):
            validate(many)
        validate(dict(list(many.items())[:32]))

    def test_rejects_bad_job_names_and_tables(self):
        spec = {"kind": "inventory", "scope_id": "s", **timing()}
        for name in ("Upper", "1abc", "", "a_b", "a b", "a" * 49, "-a"):
            with self.subTest(name=name), self.assertRaises(Invalid):
                validate({name: dict(spec)})
        validate({"a" * 48: dict(spec)})
        with self.assertRaises(Invalid):
            validate({"ok": "not a table"})

    def test_rejects_unknown_or_missing_kind(self):
        for kind in ("shell", None, 5, ["backup"]):
            spec = {"kind": kind, "scope_id": "s", **timing()}
            with self.subTest(kind=kind), self.assertRaises(Invalid):
                validate({"j": spec})
        with self.assertRaises(Invalid):
            validate({"j": {"scope_id": "s", **timing()}})

    def test_rejects_unknown_extra_field(self):
        jobs = linux_jobs()
        jobs["inv"]["command"] = "rm -rf /"
        with self.assertRaises(Invalid):
            validate(jobs)

    def test_rejects_missing_field_for_every_kind(self):
        for name in linux_jobs():
            fields = [k for k in linux_jobs()[name] if k != "kind"]
            for field in fields:
                jobs = linux_jobs()
                del jobs[name][field]
                with self.subTest(job=name, missing=field), self.assertRaises(Invalid):
                    validate(jobs)

    def test_rejects_fields_belonging_to_other_kind(self):
        jobs = linux_jobs()
        jobs["inv"]["root"] = "/srv"
        with self.assertRaises(Invalid):
            validate(jobs)

    def test_interval_and_timeout_bounds(self):
        cases = [(60, 60, True), (59, 1, False), (2678400, 86400, True), (2678401, 60, False),
                 (3600, 0, False), (3600, 86401, False), (100, 101, False), (100, 100, True),
                 (86401, 86401, False)]
        for interval, timeout, ok in cases:
            spec = {"kind": "inventory", "scope_id": "s", "interval_seconds": interval, "timeout_seconds": timeout}
            with self.subTest(interval=interval, timeout=timeout):
                if ok:
                    validate({"j": spec})
                else:
                    with self.assertRaises(Invalid):
                        validate({"j": spec})

    def test_interval_requires_real_integers(self):
        for bad in (True, 3600.0, "3600", None):
            for key in ("interval_seconds", "timeout_seconds"):
                spec = {"kind": "inventory", "scope_id": "s", **timing()}
                spec[key] = bad
                with self.subTest(key=key, value=bad), self.assertRaises(Invalid):
                    validate({"j": spec})

    def test_profile_restrictions(self):
        jobs = {"j": {"kind": "inventory", "scope_id": "s", **timing()}}
        with self.assertRaises(Invalid):
            validate(jobs, "fixture")
        with self.assertRaises(Invalid):
            validate(jobs, "macos")
        av = {"av": linux_jobs()["av"]}
        with self.assertRaises(Invalid):
            validate(av, "windows")

    def test_job_referencing_missing_profile_mapping_is_invalid(self):
        # The configured profile has no entry in the capability map.
        profiles = {"windows": LINUX_PROFILES["windows"]}
        with self.assertRaises(Invalid):
            validate({"docs": linux_jobs()["docs"]}, "linux", profiles)

    def test_job_referencing_missing_capability_slot_is_invalid(self):
        profiles = copy.deepcopy(LINUX_PROFILES)
        del profiles["linux"]["backup"]
        with self.assertRaises(Invalid):
            validate({"docs": linux_jobs()["docs"]}, "linux", profiles)

    def test_capability_owner_conflict(self):
        for kind, name in (("backup", "docs"), ("advisories", "deps"), ("malware", "av"), ("integrity", "integ")):
            profiles = copy.deepcopy(LINUX_PROFILES)
            profiles["linux"][kind] = "someone-else"
            with self.subTest(kind=kind), self.assertRaises(Invalid):
                validate({name: linux_jobs()[name]}, "linux", profiles)

    def test_inputs_bounds_type_and_duplicates(self):
        for bad in ([], ["/a", "/a"], "/a", [1], ["/a", None], [f"/p{i}" for i in range(65)]):
            jobs = linux_jobs()
            jobs["docs"]["inputs"] = bad
            with self.subTest(inputs=bad), self.assertRaises(Invalid):
                validate({"docs": jobs["docs"]})
        jobs = linux_jobs()
        jobs["docs"]["inputs"] = [f"/p{i}" for i in range(64)]
        validate({"docs": jobs["docs"]})

    def test_paths_must_be_absolute_and_clean_posix(self):
        bad = ["relative/x", "./x", "/a/../b", "/a/\x01b", "/a/\nb", "", "C:\\x"]
        for value in bad:
            for key in ("release_dir", "repository", "password_file"):
                jobs = linux_jobs()
                jobs["docs"][key] = value
                with self.subTest(key=key, value=value), self.assertRaises(Invalid):
                    validate({"docs": jobs["docs"]})
        jobs = linux_jobs()
        jobs["docs"]["inputs"] = ["/ok", "rel"]
        with self.assertRaises(Invalid):
            validate({"docs": jobs["docs"]})

    def test_paths_must_be_absolute_on_windows(self):
        for value in ("relative", "\\rooted", "C:drive-relative", "C:\\a\\..\\b", "/posix/path", "C:\\a\x01"):
            jobs = windows_jobs()
            jobs["docs"]["release_dir"] = value
            with self.subTest(value=value), self.assertRaises(Invalid):
                validate({"docs": jobs["docs"]}, "windows")

    def test_windows_paths_must_be_plain_drive_letter_paths(self):
        bad = ["\\\\host\\share\\x", "\\\\.\\PhysicalDrive0", "\\\\?\\GLOBALROOT\\Device\\x", "\\\\?\\C:\\x",
               "C:\\a\\file:stream", "C:\\a\\dir.", "C:\\a\\dir ", "C:\\a\\...", "C:\\NUL", "C:\\a\\nul.txt",
               "C:\\a\\COM1", "C:\\a\\CONIN$", "C:/a", "C:\\a\\\\b", "C:\\a\\.\\b", "C:\\a\\", "1:\\a"]
        for value in bad:
            for key in ("release_dir", "inputs"):
                jobs = windows_jobs()
                jobs["docs"][key] = [value] if key == "inputs" else value
                with self.subTest(key=key, value=value), self.assertRaisesRegex(Invalid, "plain absolute local paths"):
                    validate({"docs": jobs["docs"]}, "windows")
        for value in ("C:\\", "d:\\repo", "C:\\a.b\\c d", "C:\\Wardbook\\nulls"):
            jobs = windows_jobs()
            jobs["docs"]["release_dir"] = value
            validate({"docs": jobs["docs"]}, "windows")

    def test_linux_paths_reject_device_trees_and_unclean_forms(self):
        for value in ("/dev/sda", "/dev", "/proc/self/environ", "/sys/kernel", "//host/x", "/a//b", "/a/./b",
                      "/a/", "/a\x7f"):
            jobs = linux_jobs()
            jobs["docs"]["inputs"] = [value]
            with self.subTest(value=value), self.assertRaisesRegex(Invalid, "plain absolute local paths"):
                validate({"docs": jobs["docs"]})
        for value in ("/", "/device", "/home/a b", "/srv/proc"):
            jobs = linux_jobs()
            jobs["docs"]["inputs"] = [value]
            validate({"docs": jobs["docs"]})

    def test_non_string_path_is_invalid(self):
        jobs = linux_jobs()
        jobs["integ"]["root"] = 7
        with self.assertRaises(Invalid):
            validate({"integ": jobs["integ"]})

    def test_digest_fields(self):
        for key, name in (("receipt_sha256", "docs"), ("repository_id", "docs"), ("scanner_sha256", "av")):
            for bad in ("A" * 64, "a" * 63, "a" * 65, "g" * 64, 5, None, ""):
                jobs = linux_jobs()
                jobs[name][key] = bad
                with self.subTest(key=key, value=bad), self.assertRaises(Invalid):
                    validate({name: jobs[name]})

    def test_scope_id(self):
        for bad in ("", "a b", "a/b", "x" * 129, 5, None):
            spec = {"kind": "inventory", "scope_id": bad, **timing()}
            with self.subTest(scope=bad), self.assertRaises(Invalid):
                validate({"j": spec})
        validate({"j": {"kind": "inventory", "scope_id": "x" * 128, **timing()}})

    def test_database_files_rules(self):
        cases = {
            "deps": ["../osv-scalibr/npm/all.zip", "osv-scalibr/npm/other.zip", "main.cvd", "osv-scalibr//all.zip"],
            "av": ["osv-scalibr/npm/all.zip", "main.zip", "evil/main.cvd", "main.cvd.exe"],
        }
        for name, keys in cases.items():
            for key in keys:
                jobs = linux_jobs()
                jobs[name]["database_files"] = {key: H1}
                with self.subTest(job=name, key=key), self.assertRaises(Invalid):
                    validate({name: jobs[name]})
        for bad in ({}, [], None, {"main.cvd": "xyz"}, {"main.cvd": 5}):
            jobs = linux_jobs()
            jobs["av"]["database_files"] = bad
            with self.subTest(files=bad), self.assertRaises(Invalid):
                validate({"av": jobs["av"]})
        jobs = linux_jobs()
        jobs["av"]["database_files"] = {f"{n}.cvd": H1 for n in ("main", "daily", "bytecode")}
        jobs["av"]["database_files"].update({f"{n}.cld": H1 for n in ("main", "daily", "bytecode")})
        validate({"av": jobs["av"]})

    def test_database_freshness_window(self):
        for bad in (0, 8761, -1, True, 1.5, "24", None):
            jobs = linux_jobs()
            jobs["av"]["max_database_age_hours"] = bad
            with self.subTest(age=bad), self.assertRaises(Invalid):
                validate({"av": jobs["av"]})
        for good in (1, 8760):
            jobs = linux_jobs()
            jobs["av"]["max_database_age_hours"] = good
            validate({"av": jobs["av"]})

    def test_database_as_of_needs_utc_offset(self):
        for bad in ("2026-01-01T00:00:00", 5, None):
            jobs = linux_jobs()
            jobs["av"]["database_as_of"] = bad
            with self.subTest(as_of=bad), self.assertRaises(Invalid):
                validate({"av": jobs["av"]})

    def test_database_as_of_garbage_is_invalid(self):
        jobs = linux_jobs()
        jobs["av"]["database_as_of"] = "not a time"
        with self.assertRaises(Invalid):
            validate({"av": jobs["av"]})


class ConfigLoadJobsTest(unittest.TestCase):
    def write(self, tmp, profile, extra):
        text = CONF.read_text(encoding="utf-8").replace('profile = "fixture"', f'profile = "{profile}"', 1)
        path = Path(tmp) / "wardbook.toml"
        path.write_text(text + "\n" + extra, encoding="utf-8")
        return path

    def test_signed_document_jobs_load_and_are_typed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "linux", '[jobs.inv]\nkind = "inventory"\nscope_id = "s"\n'
                                            'interval_seconds = 3600\ntimeout_seconds = 60\n')
            cfg = config.load(path)
            self.assertEqual(["inv"], sorted(cfg.jobs))

    def test_unknown_job_field_in_document_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "linux", '[jobs.inv]\nkind = "inventory"\nscope_id = "s"\nextra = 1\n'
                                            'interval_seconds = 3600\ntimeout_seconds = 60\n')
            with self.assertRaises(Invalid):
                config.load(path)

    def test_fixture_profile_rejects_jobs(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "fixture", '[jobs.inv]\nkind = "inventory"\nscope_id = "s"\n'
                                              'interval_seconds = 3600\ntimeout_seconds = 60\n')
            with self.assertRaises(Invalid):
                config.load(path)


# ---------------------------------------------------------------------------
# Releases
# ---------------------------------------------------------------------------

RESTIC_LINUX = "restic_0.20.0_linux_amd64.bz2"
RESTIC_WIN = "restic_0.20.0_windows_amd64.zip"
OSV_LINUX = "osv-scanner_linux_amd64"
OSV_WIN = "osv-scanner_windows_amd64.exe"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
WORKFLOW = "google/osv-scanner/.github/workflows/release.yml"


def good_sig(key=releases.RESTIC_KEY, primary=None):
    line = f"[GNUPG:] VALIDSIG {key} 2026-01-01 1767225600 0 4 0 1 10 00 {primary or key}\n"
    return types.SimpleNamespace(returncode=0, stdout=line.encode("ascii"), stderr=b"")


class ReleaseBase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name).resolve()
        self.inbox = self.tmp / "inbox"
        self.inbox.mkdir()
        self.versions = self.tmp / "versions"
        self.versions.mkdir()
        self.verifier = self.inbox / "verifier.exe"
        self.verifier.write_bytes(b"fake verifier")
        self.keyring = self.inbox / "keyring.gpg"
        self.keyring.write_bytes(b"keyring")
        self.signature = self.inbox / "SHA256SUMS.sig"
        self.signature.write_bytes(b"sig")
        self.bundle = self.inbox / "bundle.json"
        self.bundle.write_bytes(b"{}")
        self.pins = {"verifier.exe": sha(b"fake verifier")}

    def cfg(self):
        return types.SimpleNamespace(pins=dict(self.pins))

    def artifact(self, name, data):
        path = self.inbox / name
        path.write_bytes(data)
        self.pins[name] = sha(data)
        return path

    def args(self, kind, artifact, destination="v1", **kw):
        values = dict(kind=kind, artifact=artifact, destination=self.versions / destination, verifier=self.verifier,
                      keyring=self.keyring, checksums=None, signature=self.signature, bundle=self.bundle,
                      workflow=WORKFLOW, source_commit=COMMIT)
        values.update(kw)
        return types.SimpleNamespace(**values)

    def sums(self, asset, digest=None, extra=""):
        path = self.inbox / "SHA256SUMS"
        path.write_text(f"{digest or self.pins[asset]}  {asset}\n{extra}", encoding="utf-8")
        return path

    def stage(self, args, system="linux", run=None):
        run = run or good_sig()
        with patch("wardbook.releases.platform_name", return_value=system), \
                patch("wardbook.releases.subprocess.run", return_value=run) as mocked:
            self.run_mock = mocked
            return releases.stage_release(args, self.cfg())

    def stage_fails(self, args, system="linux", run=None, message=None):
        before = sorted(p.name for p in self.versions.iterdir())
        with self.assertRaises(Invalid) as ctx:
            self.stage(args, system, run)
        self.assertEqual(before, sorted(p.name for p in self.versions.iterdir()), "stage directory leaked")
        if message:
            self.assertIn(message, str(ctx.exception))

    def restic_linux(self, payload=b"restic-binary"):
        art = self.artifact(RESTIC_LINUX, bz2.compress(payload))
        return self.args("backup", art, checksums=self.sums(RESTIC_LINUX))

    def restic_windows(self, entries=None):
        path = self.inbox / RESTIC_WIN
        with zipfile.ZipFile(path, "w") as bundle:
            for name, data in (entries or {"restic_0.20.0_windows_amd64.exe": b"win-restic"}).items():
                bundle.writestr(name, data)
        self.pins[RESTIC_WIN] = sha(path.read_bytes())
        return self.args("backup", path, checksums=self.sums(RESTIC_WIN))

    def osv(self, name=OSV_LINUX, data=b"osv-binary"):
        return self.args("advisories", self.artifact(name, data))


class HelpersTest(ReleaseBase):
    def test_digest_matches_sha(self):
        path = self.inbox / "f"
        path.write_bytes(b"hello")
        self.assertEqual(sha(b"hello"), releases.digest(path))

    def test_engine_names(self):
        self.assertTrue(releases.engine_name("backup").startswith("restic"))
        self.assertTrue(releases.engine_name("advisories").startswith("osv-scanner"))
        with self.assertRaises(KeyError):
            releases.engine_name("malware")

    def test_platform_name_rejects_unsupported(self):
        with patch("wardbook.releases.platform.system", return_value="Darwin"), \
                patch("wardbook.releases.platform.machine", return_value="x86_64"):
            with self.assertRaises(Invalid):
                releases.platform_name()
        with patch("wardbook.releases.platform.system", return_value="Linux"), \
                patch("wardbook.releases.platform.machine", return_value="aarch64"):
            with self.assertRaises(Invalid):
                releases.platform_name()
        with patch("wardbook.releases.platform.system", return_value="Linux"), \
                patch("wardbook.releases.platform.machine", return_value="x86_64"):
            self.assertEqual("linux", releases.platform_name())
        with patch("wardbook.releases.platform.system", return_value="Windows"), \
                patch("wardbook.releases.platform.machine", return_value="AMD64"):
            self.assertEqual("windows", releases.platform_name())

    def test_copy_limited_rejects_empty_and_oversize(self):
        import io
        with self.assertRaises(Invalid):
            releases.copy_limited(io.BytesIO(b""), self.tmp / "empty")
        with patch("wardbook.releases.MAX_BINARY", 10):
            with self.assertRaises(Invalid):
                releases.copy_limited(io.BytesIO(b"x" * 11), self.tmp / "big")
            releases.copy_limited(io.BytesIO(b"x" * 10), self.tmp / "exact")
        self.assertEqual(b"x" * 10, (self.tmp / "exact").read_bytes())

    def test_copy_limited_refuses_existing_destination(self):
        import io
        target = self.tmp / "exists"
        target.write_bytes(b"old")
        with self.assertRaises(FileExistsError):
            releases.copy_limited(io.BytesIO(b"new"), target)
        self.assertEqual(b"old", target.read_bytes())


class StageBackupTest(ReleaseBase):
    def test_linux_success_publishes_verified_directory(self):
        args = self.restic_linux(b"restic-binary")
        result = self.stage(args)
        dest = self.versions / "v1"
        self.assertEqual(str(dest), result["directory"])
        self.assertEqual(sorted(["release.json", releases.engine_name("backup")]),
                         sorted(p.name for p in dest.iterdir()))
        self.assertEqual(b"restic-binary", (dest / releases.engine_name("backup")).read_bytes())
        raw = (dest / "release.json").read_bytes()
        self.assertEqual(sha(raw), result["receipt_sha256"])
        receipt = parse(raw)
        self.assertEqual(raw, canonical(receipt))
        self.assertEqual(1, receipt["schema"])
        self.assertEqual("backup", receipt["kind"])
        self.assertEqual("linux", receipt["platform"])
        self.assertEqual(self.pins[RESTIC_LINUX], receipt["archive_sha256"])
        self.assertEqual(sha(b"restic-binary"), receipt["binary_sha256"])
        self.assertEqual(sha(b"fake verifier"), receipt["verifier_sha256"])
        self.assertEqual(releases.RESTIC_KEY, receipt["provenance"]["publisher_key"])
        self.assertEqual(sha((self.inbox / "SHA256SUMS").read_bytes()), receipt["provenance"]["signed_list_sha256"])
        self.assertEqual([p.name for p in self.versions.iterdir()], ["v1"])

    def test_verifier_called_with_keyring_signature_and_copied_list(self):
        self.stage(self.restic_linux())
        command = self.run_mock.call_args.args[0]
        self.assertEqual(self.verifier, command[0])
        self.assertIn("--keyring", command)
        self.assertEqual(self.keyring, command[command.index("--keyring") + 1])
        self.assertEqual(self.signature, command[-2])
        self.assertEqual("SHA256SUMS", Path(command[-1]).name)
        self.assertNotEqual(self.inbox / "SHA256SUMS", Path(command[-1]))
        self.assertIs(False, self.run_mock.call_args.kwargs.get("shell", False))

    def test_subkey_signature_accepted_when_primary_is_publisher(self):
        self.stage(self.restic_linux(), run=good_sig("1" * 40, primary=releases.RESTIC_KEY))

    def test_wrong_publisher_identity_rejected(self):
        self.stage_fails(self.restic_linux(), run=good_sig("1" * 40), message="publisher signature")

    def test_publisher_key_only_in_other_field_rejected(self):
        line = f"[GNUPG:] GOODSIG {releases.RESTIC_KEY} someone\n"
        run = types.SimpleNamespace(returncode=0, stdout=line.encode(), stderr=b"")
        self.stage_fails(self.restic_linux(), run=run)

    def test_nonzero_verifier_exit_rejected_even_with_validsig(self):
        run = good_sig()
        run.returncode = 1
        self.stage_fails(self.restic_linux(), run=run)

    def test_verifier_output_without_validsig_rejected(self):
        run = types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        self.stage_fails(self.restic_linux(), run=run)

    def test_attached_signature_with_validsig_is_rejected(self):
        # gpgv verifies the embedded message, warns that SHA256SUMS was not verified and still exits 0.
        run = good_sig()
        run.stdout = b"[GNUPG:] NEWSIG\n[GNUPG:] PLAINTEXT 62 1767225600 SHA256SUMS\n" + run.stdout
        self.stage_fails(self.restic_linux(), run=run, message="not a detached signature over the checksum list")

    def test_unpinned_verifier_is_refused_before_it_runs(self):
        args = self.restic_linux()
        del self.pins["verifier.exe"]
        self.stage_fails(args, message="verifier executable has no configured pin")
        self.run_mock.assert_not_called()

    def test_verifier_with_wrong_digest_is_refused_before_it_runs(self):
        args = self.restic_linux()
        self.pins["verifier.exe"] = H3
        self.stage_fails(args, message="verifier executable differs from its configured pin")
        self.run_mock.assert_not_called()

    def test_verifier_runs_with_allowlisted_environment_outside_the_stage(self):
        leak = {"GH_HOST": "evil.example", "GH_CONFIG_DIR": "C:\\evil", "GNUPGHOME": "C:\\evil",
                "HTTPS_PROXY": "http://proxy", "WARDBOOK_SECRET_PROBE": "x"}
        with patch.dict("os.environ", leak):
            self.stage(self.restic_linux())
        kw = self.run_mock.call_args.kwargs
        for key in ("GH_HOST", "HTTPS_PROXY", "WARDBOOK_SECRET_PROBE"):
            self.assertNotIn(key, kw["env"])
        self.assertEqual(kw["cwd"], kw["env"]["GNUPGHOME"])
        self.assertEqual(kw["cwd"], kw["env"]["GH_CONFIG_DIR"])
        self.assertEqual(kw["cwd"], kw["env"]["HOME"])
        self.assertFalse(Path(kw["cwd"]).is_relative_to(self.versions))
        self.assertFalse(Path(kw["cwd"]).exists())
        self.assertEqual(subprocess.DEVNULL, kw["stdin"])

    @unittest.skipUnless(os.name == "nt", "Windows share-mode protection")
    def test_verifier_cannot_be_replaced_while_it_runs(self):
        def run(*a, **kw):
            other = self.verifier.with_name("other.bin")
            other.write_bytes(b"replacement")
            for action in (lambda: self.verifier.open("r+b"), lambda: self.verifier.rename(self.verifier.with_name("x")),
                           self.verifier.unlink, lambda: os.replace(other, self.verifier)):
                with self.assertRaises(PermissionError):
                    action()
            other.unlink()
            return good_sig()
        with patch("wardbook.releases.platform_name", return_value="linux"), \
                patch("wardbook.releases.subprocess.run", side_effect=run) as mocked:
            releases.stage_release(self.restic_linux(), self.cfg())
        self.assertEqual(1, mocked.call_count)
        self.verifier.write_bytes(b"replaceable again after the run")

    def test_archive_digest_mismatch(self):
        args = self.restic_linux()
        self.pins[RESTIC_LINUX] = H3
        self.stage_fails(args, message="digest mismatch")

    def test_artifact_changed_after_pin_is_rejected(self):
        args = self.restic_linux()
        args.artifact.write_bytes(bz2.compress(b"substituted"))
        self.stage_fails(args, message="digest mismatch")

    def test_publisher_checksum_entry_mismatch(self):
        args = self.restic_linux()
        args.checksums = self.sums(RESTIC_LINUX, digest=H3)
        self.stage_fails(args, message="checksum entry")

    def test_publisher_checksum_entry_missing(self):
        args = self.restic_linux()
        args.checksums.write_text(f"{H3}  some_other_file\n", encoding="utf-8")
        self.stage_fails(args, message="checksum entry")

    def test_publisher_checksum_entry_ambiguous(self):
        args = self.restic_linux()
        args.checksums = self.sums(RESTIC_LINUX, extra=f"{self.pins[RESTIC_LINUX]}  {RESTIC_LINUX}\n")
        self.stage_fails(args, message="ambiguous")

    def test_oversized_checksum_list(self):
        args = self.restic_linux()
        args.checksums.write_bytes(b"#" * (1024 * 1024 + 1))
        self.stage_fails(args, message="size limit")

    def test_missing_verification_inputs(self):
        for missing in ("keyring", "checksums", "signature"):
            args = self.restic_linux()
            setattr(args, missing, None)
            with self.subTest(missing=missing):
                self.stage_fails(args, message="trusted keyring")

    def test_missing_keyring_file_fails(self):
        args = self.restic_linux()
        args.keyring = self.inbox / "nope.gpg"
        before = sorted(p.name for p in self.versions.iterdir())
        with self.assertRaises(FileNotFoundError):
            self.stage(args)
        self.assertEqual(before, sorted(p.name for p in self.versions.iterdir()))

    def test_decompressed_size_limit(self):
        args = self.restic_linux(b"x" * 100)
        with patch("wardbook.releases.MAX_BINARY", 50):
            self.stage_fails(args, message="size limit")

    def test_empty_decompressed_binary_rejected(self):
        self.stage_fails(self.restic_linux(b""))

    def test_windows_zip_success(self):
        result = self.stage(self.restic_windows(), system="windows")
        dest = self.versions / "v1"
        self.assertEqual(b"win-restic", (dest / releases.engine_name("backup")).read_bytes())
        self.assertEqual("windows", result["platform"])
        self.assertEqual(sha(b"win-restic"), result["binary_sha256"])

    def test_windows_zip_plain_restic_exe_name(self):
        self.stage(self.restic_windows({"restic.exe": b"plain"}), system="windows")
        self.assertEqual(b"plain", (self.versions / "v1" / releases.engine_name("backup")).read_bytes())

    def test_windows_zip_needs_exactly_one_executable(self):
        for entries in ({"readme.txt": b"hi"},
                        {"restic.exe": b"a", "restic_0.20.0_windows_amd64.exe": b"b"},
                        {"sub/restic.exe": b"a"}):
            with self.subTest(entries=sorted(entries)):
                self.stage_fails(self.restic_windows(entries), system="windows", message="one restic executable")

    def test_corrupt_bz2_archive_fails_cleanly(self):
        art = self.artifact(RESTIC_LINUX, b"not bzip2 data")
        args = self.args("backup", art, checksums=self.sums(RESTIC_LINUX))
        before = sorted(p.name for p in self.versions.iterdir())
        with self.assertRaises((OSError, ValueError)):
            self.stage(args)
        self.assertEqual(before, sorted(p.name for p in self.versions.iterdir()))


class StageNameAndDestinationTest(ReleaseBase):
    def test_existing_destination_refused_and_untouched(self):
        args = self.restic_linux()
        dest = args.destination
        dest.mkdir()
        (dest / "keep.txt").write_bytes(b"old")
        self.stage_fails(args, message="new version directory")
        self.assertEqual(b"old", (dest / "keep.txt").read_bytes())
        self.run_mock.assert_not_called()

    def test_staging_twice_to_same_destination_fails(self):
        args = self.restic_linux()
        self.stage(args)
        before = (args.destination / "release.json").read_bytes()
        self.stage_fails(args, message="new version directory")
        self.assertEqual(before, (args.destination / "release.json").read_bytes())

    def test_artifact_name_must_match_pattern_and_pin(self):
        for name in ("restic_0.20.0_linux_amd64.bz2.exe", "restic_x.20.0_linux_amd64.bz2", "evil.bz2",
                     "restic_0.20_linux_amd64.bz2", "prefix_restic_0.20.0_linux_amd64.bz2"):
            art = self.artifact(name, bz2.compress(b"x"))
            with self.subTest(name=name):
                self.stage_fails(self.args("backup", art, checksums=self.sums(name)), message="name, platform")

    def test_unpinned_artifact_rejected(self):
        args = self.restic_linux()
        del self.pins[RESTIC_LINUX]
        self.stage_fails(args, message="pin mismatch")

    def test_wrong_platform_asset_rejected(self):
        self.stage_fails(self.restic_windows(), system="linux", message="platform")
        self.stage_fails(self.restic_linux(), system="windows", message="platform")

    def test_wrong_kind_for_artifact_rejected(self):
        art = self.artifact(OSV_LINUX, b"x")
        self.stage_fails(self.args("backup", art, checksums=self.sums(OSV_LINUX)))
        args = self.restic_linux()
        args.kind = "advisories"
        self.stage_fails(args)

    def test_missing_verifier_executable(self):
        args = self.restic_linux()
        args.verifier = self.inbox / "absent"
        before = sorted(p.name for p in self.versions.iterdir())
        with self.assertRaises(FileNotFoundError):
            self.stage(args)
        self.assertEqual(before, sorted(p.name for p in self.versions.iterdir()))

    def test_missing_artifact_file_leaves_no_stage(self):
        args = self.restic_linux()
        args.artifact.unlink()
        before = sorted(p.name for p in self.versions.iterdir())
        with self.assertRaises(FileNotFoundError):
            self.stage(args)
        self.assertEqual(before, sorted(p.name for p in self.versions.iterdir()))


class StageOsvTest(ReleaseBase):
    def ok(self):
        return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    def test_linux_success(self):
        result = self.stage(self.osv(), run=self.ok())
        dest = self.versions / "v1"
        self.assertEqual(b"osv-binary", (dest / releases.engine_name("advisories")).read_bytes())
        self.assertEqual(sorted(["release.json", releases.engine_name("advisories")]),
                         sorted(p.name for p in dest.iterdir()))
        self.assertEqual({"source_commit": COMMIT, "workflow": WORKFLOW, "repo": "google/osv-scanner"},
                         result["provenance"])
        self.assertEqual(sha(b"osv-binary"), result["binary_sha256"])
        self.assertEqual(self.pins[OSV_LINUX], result["archive_sha256"])

    def test_windows_success(self):
        self.stage(self.osv(OSV_WIN), system="windows", run=self.ok())
        self.assertTrue((self.versions / "v1" / releases.engine_name("advisories")).is_file())

    def test_verifier_command_pins_repo_commit_and_workflow(self):
        self.stage(self.osv(), run=self.ok())
        command = [str(c) for c in self.run_mock.call_args.args[0]]
        self.assertEqual(["attestation", "verify"], command[1:3])
        self.assertEqual("google/osv-scanner", command[command.index("--repo") + 1])
        self.assertEqual(COMMIT, command[command.index("--source-digest") + 1])
        self.assertEqual(WORKFLOW, command[command.index("--signer-workflow") + 1])
        self.assertEqual(str(self.bundle), command[command.index("--bundle") + 1])

    def test_unpinned_gh_verifier_is_refused(self):
        args = self.osv()
        del self.pins["verifier.exe"]
        self.stage_fails(args, run=self.ok(), message="verifier executable has no configured pin")
        self.run_mock.assert_not_called()

    def test_provenance_failure_rejected(self):
        run = self.ok()
        run.returncode = 1
        self.stage_fails(self.osv(), run=run, message="provenance")

    def test_digest_mismatch_rejected_before_verifier(self):
        args = self.osv()
        self.pins[OSV_LINUX] = H3
        self.stage_fails(args, run=self.ok(), message="digest mismatch")
        self.run_mock.assert_not_called()

    def test_missing_bundle_or_bad_commit(self):
        for key, value in (("bundle", None), ("source_commit", None), ("source_commit", "abc"),
                           ("source_commit", "G" * 40), ("source_commit", "A" * 40), ("source_commit", COMMIT + "0")):
            args = self.osv()
            setattr(args, key, value)
            with self.subTest(key=key, value=value):
                self.stage_fails(args, run=self.ok(), message="provenance bundle")

    def test_workflow_identity_must_be_reviewed_form(self):
        for value in (None, "", "release.yml", "google/osv-scanner/release.yml",
                      "google/osv-scanner/.github/workflows/x.txt", "a/b/.github/workflows/../x.yml",
                      "a/b/.github/workflows/x.yml\n--extra"):
            args = self.osv()
            args.workflow = value
            with self.subTest(workflow=value):
                self.stage_fails(args, run=self.ok(), message="workflow identity")


class ApprovedBinaryTest(ReleaseBase):
    def setUp(self):
        super().setUp()
        self.staged = self.stage(self.restic_linux(b"restic-binary"))
        self.dir = Path(self.staged["directory"])
        self.job = {"kind": "backup", "release_dir": str(self.dir), "receipt_sha256": self.staged["receipt_sha256"]}

    def approve(self, job=None, system="linux", during=None):
        work = self.tmp / "work"
        work.mkdir(exist_ok=True)
        with patch("wardbook.releases.platform_name", return_value=system), \
                releases.approved_binary(job or self.job, self.cfg(), work) as binary:
            self.seen = binary.read_bytes()
            if during:
                during(binary)
        return binary

    def reseal(self, receipt):
        raw = canonical(receipt)
        (self.dir / "release.json").write_bytes(raw)
        self.job["receipt_sha256"] = sha(raw)

    def receipt(self):
        return parse((self.dir / "release.json").read_bytes())

    def test_yields_verified_private_copy_and_removes_it(self):
        binary = self.approve()
        self.assertEqual(self.tmp / "work" / releases.engine_name("backup"), binary)
        self.assertEqual(b"restic-binary", self.seen)
        self.assertFalse(binary.exists())
        self.assertTrue((self.dir / releases.engine_name("backup")).exists())

    def test_release_swapped_after_hash_does_not_change_the_executed_copy(self):
        source = self.dir / releases.engine_name("backup")

        def swap(binary):
            source.chmod(0o755)
            source.write_bytes(b"trojan")
            self.assertEqual(b"restic-binary", binary.read_bytes())
        self.approve(during=swap)

    @unittest.skipUnless(os.name == "nt", "Windows share-mode protection")
    def test_private_copy_cannot_be_replaced_while_held(self):
        def tamper(binary):
            for action in (lambda: binary.open("r+b"), binary.unlink, lambda: binary.rename(binary.with_name("x"))):
                with self.assertRaises(PermissionError):
                    action()
        self.approve(during=tamper)

    def test_copy_is_removed_when_the_body_raises(self):
        with self.assertRaisesRegex(RuntimeError, "body failed"):
            self.approve(during=lambda binary: (_ for _ in ()).throw(RuntimeError("body failed")))
        self.assertEqual([], list((self.tmp / "work").iterdir()))

    def test_cleanup_failure_never_masks_the_body_exception(self):
        real = Path.unlink

        def broken(path, *a, **kw):
            if path.name == releases.engine_name("backup") and path.parent == self.tmp / "work":
                raise PermissionError("cleanup refused")
            return real(path, *a, **kw)
        with patch.object(Path, "unlink", broken):
            with self.assertRaisesRegex(RuntimeError, "body failed") as caught:
                self.approve(during=lambda binary: (_ for _ in ()).throw(RuntimeError("body failed")))
            self.assertTrue(any("cleanup refused" in n for n in caught.exception.__notes__))
            real(self.tmp / "work" / releases.engine_name("backup"))
            with self.assertRaisesRegex(PermissionError, "cleanup refused"):
                self.approve()

    def test_copy_is_removed_when_digest_mismatches(self):
        binary = self.dir / releases.engine_name("backup")
        binary.chmod(0o755)
        binary.write_bytes(b"trojan")
        with self.assertRaisesRegex(Invalid, "executable digest mismatch"):
            self.approve()
        self.assertEqual([], list((self.tmp / "work").iterdir()))

    def test_altered_receipt_rejected(self):
        raw = (self.dir / "release.json").read_bytes()
        (self.dir / "release.json").write_bytes(raw.replace(b'"schema":1', b'"schema":2'))
        with self.assertRaisesRegex(Invalid, "differs from signed selection"):
            self.approve()

    def test_receipt_with_trailing_data_rejected(self):
        with (self.dir / "release.json").open("ab") as out:
            out.write(b"\n")
        with self.assertRaises(Invalid):
            self.approve()

    def test_missing_receipt(self):
        (self.dir / "release.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.approve()

    def test_missing_release_directory(self):
        self.job["release_dir"] = str(self.tmp / "nope")
        with self.assertRaises(FileNotFoundError):
            self.approve()

    def test_oversized_receipt_rejected(self):
        raw = b" " * 9000
        (self.dir / "release.json").write_bytes(raw)
        self.job["receipt_sha256"] = sha(raw)
        with self.assertRaisesRegex(Invalid, "differs from signed selection"):
            self.approve()

    def test_wrong_selection_digest(self):
        self.job["receipt_sha256"] = H3
        with self.assertRaises(Invalid):
            self.approve()

    def test_substituted_binary_rejected(self):
        binary = self.dir / releases.engine_name("backup")
        binary.chmod(0o755)
        binary.write_bytes(b"trojan")
        with self.assertRaisesRegex(Invalid, "executable digest mismatch"):
            self.approve()

    def test_appended_byte_in_binary_rejected(self):
        binary = self.dir / releases.engine_name("backup")
        binary.chmod(0o755)
        with binary.open("ab") as out:
            out.write(b"\0")
        with self.assertRaises(Invalid):
            self.approve()

    def test_missing_binary(self):
        binary = self.dir / releases.engine_name("backup")
        binary.chmod(0o755)
        binary.unlink()
        with self.assertRaises(FileNotFoundError):
            self.approve()

    def test_pin_changed_since_staging(self):
        self.pins[RESTIC_LINUX] = H3
        with self.assertRaisesRegex(Invalid, "pin changed"):
            self.approve()

    def test_pin_removed_since_staging(self):
        del self.pins[RESTIC_LINUX]
        with self.assertRaisesRegex(Invalid, "pin changed"):
            self.approve()

    def test_job_kind_mismatch(self):
        job = dict(self.job, kind="advisories")
        with self.assertRaisesRegex(Invalid, "does not match"):
            self.approve(job)

    def test_platform_mismatch(self):
        with self.assertRaisesRegex(Invalid, "does not match"):
            self.approve(system="windows")

    def test_receipt_schema_arch_mismatch(self):
        for key, value in (("schema", 2), ("arch", "arm64"), ("platform", "windows")):
            receipt = self.receipt()
            receipt[key] = value
            self.reseal(receipt)
            with self.subTest(key=key), self.assertRaisesRegex(Invalid, "does not match"):
                self.approve()
            receipt[key] = self.staged[key]
            self.reseal(receipt)

    def test_resealed_receipt_with_new_binary_digest_fails_signed_selection(self):
        # An attacker who swaps the binary and rewrites the receipt still cannot match the signed digest.
        binary = self.dir / releases.engine_name("backup")
        binary.chmod(0o755)
        binary.write_bytes(b"trojan")
        receipt = self.receipt()
        receipt["binary_sha256"] = sha(b"trojan")
        (self.dir / "release.json").write_bytes(canonical(receipt))
        with self.assertRaisesRegex(Invalid, "differs from signed selection"):
            self.approve()

    def test_receipt_missing_required_key_is_invalid(self):
        receipt = self.receipt()
        del receipt["schema"]
        self.reseal(receipt)
        with self.assertRaises(Invalid):
            self.approve()

    def test_receipt_missing_binary_digest_is_invalid(self):
        receipt = self.receipt()
        del receipt["binary_sha256"]
        self.reseal(receipt)
        with self.assertRaises(Invalid):
            self.approve()

    def test_receipt_not_a_json_object_is_invalid(self):
        self.reseal([1, 2])
        with self.assertRaises(Invalid):
            self.approve()

    def test_receipt_not_json_is_invalid(self):
        raw = b"\xff\xfe not json"
        (self.dir / "release.json").write_bytes(raw)
        self.job["receipt_sha256"] = sha(raw)
        with self.assertRaises(Invalid):
            self.approve()


if __name__ == "__main__":
    unittest.main()
