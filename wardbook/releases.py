"""Authenticate an operator-supplied worker release and publish a version directory."""
import bz2
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import zipfile

from .codec import Invalid, canonical, parse, sha, sync_dir, utc_now

RESTIC_KEY = "CF8F18F2844575973F79D4E191A6868BD3F7A907"
MAX_BINARY = 256 * 1024 * 1024


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def held(path):
    """Open for reading; on Windows the handle denies other writers, renames and deletes until closed."""
    if os.name != "nt":
        return path.open("rb")
    import ctypes
    import msvcrt
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = ctypes.c_void_p
    kernel.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                                   ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    # GENERIC_READ, FILE_SHARE_READ only, OPEN_EXISTING. CreateProcess still opens the image for execution.
    handle = kernel.CreateFileW(str(path), 0x80000000, 0x1, None, 3, 0x80, None)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    return open(msvcrt.open_osfhandle(handle, os.O_RDONLY), "rb")


@contextmanager
def pinned(path, expected, message):
    # The bytes hashed are the bytes later opened for execution while this handle is held.
    with held(path) as src:
        if hashlib.file_digest(src, "sha256").hexdigest() != expected:
            raise Invalid(message)
        yield path


def tool_env(directory):
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "SystemDrive") if k in os.environ}
    if os.name == "nt":
        system = Path(env["SystemRoot"]) / "System32"
        env["PATH"] = os.pathsep.join(str(p) for p in (system, system / "OpenSSH"))
    else:
        env["PATH"] = "/usr/bin:/bin"
    env.update(TMP=str(directory), TEMP=str(directory), TMPDIR=str(directory), HOME=str(directory),
               USERPROFILE=str(directory), LC_ALL="C")
    return env


def engine_name(kind):
    name = {"backup": "restic", "advisories": "osv-scanner"}[kind]
    return name + (".exe" if os.name == "nt" else "")


def platform_name():
    system = platform.system().lower()
    if platform.machine().lower() not in {"amd64", "x86_64"} or system not in {"windows", "linux"}:
        raise Invalid("no trusted worker release mapping for this platform")
    return system


def copy_limited(src, dest):
    total = 0
    with dest.open("xb") as out:
        while block := src.read(1024 * 1024):
            total += len(block)
            if total > MAX_BINARY:
                raise Invalid("worker exceeds executable size limit")
            out.write(block)
        if not total:
            raise Invalid("empty worker file")
        out.flush()
        os.fsync(out.fileno())


def run_verifier(verifier, pin, command, timeout, **kw):
    # Pinned by file name in the signed config; hashed and held before launch; no inherited profile or proxy settings.
    with pinned(verifier, pin, "verifier executable differs from its configured pin"), \
            tempfile.TemporaryDirectory(prefix="wardbook-verifier-") as home:
        env = {**tool_env(home), "GNUPGHOME": home, "GH_CONFIG_DIR": home}
        return subprocess.run([verifier, *command], cwd=home, env=env, timeout=timeout,
                              stdin=subprocess.DEVNULL, **kw)


def stage_release(args, cfg):
    system = platform_name()
    kind, asset = args.kind, args.artifact.name
    suffix = "windows_amd64.zip" if system == "windows" else "linux_amd64.bz2"
    if kind == "backup":
        valid = re.fullmatch(r"restic_[0-9]+\.[0-9]+\.[0-9]+_" + re.escape(suffix), asset)
    else:
        valid = asset == ("osv-scanner_windows_amd64.exe" if system == "windows" else "osv-scanner_linux_amd64")
    if not valid or asset not in cfg.pins:
        raise Invalid("worker artifact name, platform or configured pin mismatch")
    destination = args.destination.absolute()
    if destination.exists():
        raise Invalid("choose a new version directory")
    verifier = args.verifier.resolve(strict=True)
    verifier_pin = cfg.pins.get(verifier.name)
    if verifier_pin is None:
        raise Invalid("verifier executable has no configured pin")
    stage = Path(tempfile.mkdtemp(prefix=".wardbook-stage-", dir=destination.parent))
    try:
        archive = stage / asset
        with args.artifact.open("rb") as src:
            copy_limited(src, archive)
        if digest(archive) != cfg.pins[asset]:
            raise Invalid("worker archive digest mismatch")
        binary = stage / engine_name(kind)
        if kind == "backup":
            if not all((args.keyring, args.checksums, args.signature)):
                raise Invalid("restic verification needs a trusted keyring and the signed checksum list")
            sums = stage / "SHA256SUMS"
            with args.checksums.open("rb") as src:
                raw = src.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise Invalid("checksum list exceeds size limit")
            sums.write_bytes(raw)
            proc = run_verifier(verifier, verifier_pin, ["--status-fd", "1", "--keyring", args.keyring.resolve(strict=True),
                                args.signature.resolve(strict=True), sums], 60, capture_output=True)
            status = proc.stdout.decode("ascii", errors="replace").splitlines()
            # An attached signature verifies its embedded data, not SHA256SUMS, and still reports VALIDSIG.
            if any(line.startswith("[GNUPG:] PLAINTEXT") for line in status):
                raise Invalid("restic signature is not a detached signature over the checksum list")
            signatures = [line.split() for line in status if line.startswith("[GNUPG:] VALIDSIG ")]
            if proc.returncode or not any(RESTIC_KEY in (line[2], line[-1]) for line in signatures if len(line) >= 3):
                raise Invalid("restic publisher signature verification failed")
            matches = [m[1] for line in raw.decode("utf-8").splitlines()
                       if (m := re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)) and m[2] == asset]
            if matches != [cfg.pins[asset]]:
                raise Invalid("publisher checksum entry missing, ambiguous or mismatched")
            identity = {"publisher_key": RESTIC_KEY, "signed_list_sha256": sha(raw)}
            if system == "linux":
                with bz2.open(archive, "rb") as src:
                    copy_limited(src, binary)
            else:
                with zipfile.ZipFile(archive) as bundle:
                    choices = [entry for entry in bundle.infolist()
                               if entry.filename in {"restic.exe", asset[:-4] + ".exe"}]
                    if len(choices) != 1:
                        raise Invalid("expected one restic executable in ZIP")
                    with bundle.open(choices[0]) as src:
                        copy_limited(src, binary)
            sums.unlink()
        else:
            if not args.bundle or not re.fullmatch(r"[0-9a-f]{40}", args.source_commit or ""):
                raise Invalid("OSV needs a provenance bundle and the expected source commit")
            if not re.fullmatch(r"[\w.-]+/[\w.-]+/\.github/workflows/[\w.-]+\.ya?ml", args.workflow or ""):
                raise Invalid("provide the reviewed publisher workflow identity")
            proc = run_verifier(verifier, verifier_pin, ["attestation", "verify", archive, "--bundle",
                                args.bundle.resolve(strict=True), "--repo", "google/osv-scanner", "--source-digest",
                                args.source_commit, "--signer-workflow", args.workflow], 120,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if proc.returncode:
                raise Invalid("OSV release provenance verification failed")
            identity = {"source_commit": args.source_commit, "workflow": args.workflow, "repo": "google/osv-scanner"}
            archive.rename(binary)
        archive.unlink(missing_ok=True)
        binary.chmod(0o555)
        receipt = {"schema": 1, "kind": kind, "platform": system, "arch": "amd64", "asset": asset,
                   "archive_sha256": cfg.pins[asset], "binary_sha256": digest(binary),
                   "verified_at": utc_now(), "verifier_sha256": verifier_pin, "provenance": identity}
        raw_receipt = canonical(receipt)
        with (stage / "release.json").open("xb") as out:
            out.write(raw_receipt)
            out.flush()
            os.fsync(out.fileno())
        sync_dir(stage)
        stage.rename(destination)
        sync_dir(destination.parent)
        return {"directory": str(destination), "receipt_sha256": sha(raw_receipt), **receipt}
    finally:
        if stage.exists():
            shutil.rmtree(stage)


@contextmanager
def approved_binary(job, cfg, workspace):
    """Copy the selected executable into the job's private workspace and yield that copy, hashed and held."""
    kind = job["kind"]
    directory = Path(job["release_dir"]).resolve(strict=True)
    with (directory / "release.json").open("rb") as src:
        raw = src.read(8193)
    if len(raw) > 8192 or sha(raw) != job["receipt_sha256"]:
        raise Invalid("release receipt differs from signed selection")
    receipt = parse(raw)
    required = {"schema", "kind", "platform", "arch", "asset", "archive_sha256", "binary_sha256"}
    if not isinstance(receipt, dict) or required - set(receipt):
        raise Invalid("release receipt is incomplete or malformed")
    if (receipt["schema"], receipt["kind"], receipt["platform"], receipt["arch"]) != (1, kind, platform_name(), "amd64"):
        raise Invalid("release receipt does not match the worker and platform")
    if cfg.pins.get(receipt["asset"]) != receipt["archive_sha256"]:
        raise Invalid("release pin changed")
    # The release directory may stay writable by the staging account; only the private copy is executed.
    binary = workspace / engine_name(kind)
    with (directory / engine_name(kind)).open("rb") as src:
        copy_limited(src, binary)
    failure = None
    try:
        binary.chmod(0o500)
        with pinned(binary, receipt["binary_sha256"], "staged worker executable digest mismatch"):
            yield binary
    except BaseException as error:
        failure = error
        raise
    finally:
        # The body's exception stays the one that propagates; a cleanup failure is attached to it, never lost.
        try:
            binary.chmod(0o700)
            binary.unlink()
        except Exception as cleanup:
            if failure is None:
                raise
            failure.add_note(f"cleanup of the private worker copy also failed: {cleanup!r}")
