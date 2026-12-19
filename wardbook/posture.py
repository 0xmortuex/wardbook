"""Read-only observations for individually selected native baseline settings, and the panel's posture readers."""
import ctypes
import os
from pathlib import Path
import platform
import re
import subprocess

from . import journal
from .codec import Invalid, canonical, sha, utc_now
from .windows_controls import powershell


LINUX_FILES = {
    "aslr": "/proc/sys/kernel/randomize_va_space",
    "kptr_restrict": "/proc/sys/kernel/kptr_restrict",
    "dmesg_restrict": "/proc/sys/kernel/dmesg_restrict",
    "ptrace_scope": "/proc/sys/kernel/yama/ptrace_scope",
    "unprivileged_bpf_disabled": "/proc/sys/kernel/unprivileged_bpf_disabled",
    "protected_hardlinks": "/proc/sys/fs/protected_hardlinks",
    "protected_symlinks": "/proc/sys/fs/protected_symlinks",
    "ipv4_forwarding": "/proc/sys/net/ipv4/ip_forward",
}

# Provider calls and property names are fixed in code. Only selected groups are queried.
WINDOWS_GROUPS = (
    ("$d=Get-MpComputerStatus", {
        "defender_realtime": (bool, "$d.RealTimeProtectionEnabled"),
        "defender_tamper": (bool, "$d.IsTamperProtected"),
        "defender_behavior_monitor": (bool, "$d.BehaviorMonitorEnabled"),
        "defender_mode": (str, "$d.AMRunningMode"),
    }),
    ("$d=Get-MpPreference", {
        "defender_cloud_block_level": (int, "$d.CloudBlockLevel"),
        "defender_cloud_membership": (int, "$d.MAPSReporting"),
        "defender_controlled_folders": (int, "$d.EnableControlledFolderAccess"),
        "defender_network_protection": (int, "$d.EnableNetworkProtection"),
        "defender_pua": (int, "$d.PUAProtection"),
    }),
    ("$d=Get-Tpm", {"tpm_ready": (bool, "$d.TpmReady")}),
    ("$d=Confirm-SecureBootUEFI", {"secure_boot": (bool, "$d")}),
    (r"$d=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard", {
        "vbs_status": (int, "$d.VirtualizationBasedSecurityStatus"),
        "memory_integrity_running": (bool, "$(if($null -ne $d.SecurityServicesRunning){$d.SecurityServicesRunning -contains 2})"),
        "code_integrity_enforcement": (int, "$d.CodeIntegrityPolicyEnforcementStatus"),
        "user_code_integrity_enforcement": (int, "$d.UsermodeCodeIntegrityPolicyEnforcementStatus"),
    }),
    ("$d=Get-BitLockerVolume -MountPoint ([IO.Path]::GetPathRoot([Environment]::SystemDirectory).TrimEnd('\\'))", {
        "os_volume_status": (str, "$d.VolumeStatus"), "os_volume_protection": (str, "$d.ProtectionStatus"),
    }),
    ("$d=Get-SmbServerConfiguration", {"smb1_server": (bool, "$d.EnableSMB1Protocol")}),
)

# Protection ages in whole days, read when the signed alerts configuration sets their threshold (alerts.STALE). They are
# measurements for the protection-stale rule, not baseline settings: recorded with action "measured", no expected value.
# Windows Update: IAutomaticUpdatesResults.LastInstallationSuccessDate (Windows Update Agent API, documented as UTC).
AGES = {
    "defender_intelligence_age_days": ("$d=Get-MpComputerStatus", "$d.AntivirusSignatureAge"),
    "windows_update_age_days": ("$d=(New-Object -ComObject Microsoft.Update.AutoUpdate).Results",
                                "$(if($d.LastInstallationSuccessDate -gt [datetime]'1601-01-02'){"
                                "[Math]::Floor(([datetime]::UtcNow - $d.LastInstallationSuccessDate).TotalDays)})"),
}
MAX_AGE_DAYS = 36500

TYPES = {
    "linux": {**dict.fromkeys(LINUX_FILES, int), "apparmor_enabled": bool, "apparmor_has_enforcing_profile": bool,
              "secure_boot": bool, "root_dm_luks2": bool},
    "windows": {key: spec[0] for _, fields in WINDOWS_GROUPS for key, spec in fields.items()},
}


def validate(desired, profile):
    if not isinstance(desired, dict):
        raise Invalid("posture must be a table of expected values")
    for key, value in desired.items():
        if (type(value) is not TYPES.get(profile, {}).get(key)
                or type(value) is int and not 0 <= value <= 65535
                or type(value) is str and not re.fullmatch(r"[A-Za-z0-9 _-]{1,64}", value)):
            raise Invalid("unsupported posture setting or value for this profile")
    return desired


def small(path, limit=256):
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise Invalid("provider output too large")
    return data


def linux_value(key):
    if key in LINUX_FILES:
        return int(small(LINUX_FILES[key]).strip())
    if key == "apparmor_enabled":
        return {b"Y": True, b"N": False}[small("/sys/module/apparmor/parameters/enabled").strip()]
    if key == "apparmor_has_enforcing_profile":
        profiles = small("/sys/kernel/security/apparmor/profiles", 2 * 1024 * 1024)
        return any(line.endswith(b" (enforce)") for line in profiles.splitlines())
    if key == "secure_boot":
        data = small("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", 5)
        if len(data) != 5 or data[-1] not in (0, 1):
            raise Invalid("unsupported EFI variable encoding")
        return bool(data[-1])
    # This concerns the filesystem's immediate device only. LVM/RAID layered over LUKS needs separate inspection.
    dev = os.stat("/").st_dev
    node = Path(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}").resolve(strict=True)
    try:
        return small(node / "dm/uuid").startswith(b"CRYPT-LUKS2-")
    except FileNotFoundError:
        return False


def group_script(query, fields, selected):
    """One WINDOWS_GROUPS query that reads the selected fields, each cast to its type, into one JSON object."""
    casts = {int: "int", str: "string", bool: "bool"}
    lines = [query, "$result=@{}"]
    for key in sorted(selected):
        typ, expr = fields[key]
        lines.append(f"$v={expr}; if($null -ne $v){{$result['{key}']=[{casts[typ]}]$v}}")
    lines.append("$result | ConvertTo-Json -Compress")
    return "\n".join(lines)


def sample(profile, keys):
    if profile != platform.system().lower() or profile not in TYPES:
        raise Invalid("posture observations require a matching supported OS")
    observations = dict.fromkeys(keys)
    if profile == "linux":
        for key in observations:
            try:
                observations[key] = linux_value(key)
            except (OSError, KeyError, ValueError):
                pass
        return observations
    for query, fields in WINDOWS_GROUPS:
        selected = fields.keys() & observations.keys()
        if not selected:
            continue
        try:
            result = powershell(group_script(query, fields, selected))
        except (ValueError, OSError, subprocess.SubprocessError):
            continue
        if isinstance(result, dict):
            for key in selected:
                if type(result.get(key)) is fields[key][0]:
                    observations[key] = result[key]
    return observations


def ages(keys):
    """Protection ages in days on Windows, one fixed read-only query each; None when the provider gives none."""
    out = dict.fromkeys(keys)
    for key in out:
        query, expr = AGES[key]
        try:
            result = powershell(f"{query}\n$result=@{{}}\n$v={expr}; if($null -ne $v){{$result['{key}']=[int]$v}}\n"
                                "$result | ConvertTo-Json -Compress")
        except (ValueError, OSError, subprocess.SubprocessError):
            continue
        value = result.get(key) if isinstance(result, dict) else None
        if type(value) is int and 0 <= value <= MAX_AGE_DAYS:
            out[key] = value
    return out


# Panel readers (snapshot.py): fixed queries, typed answers, an exception when the provider cannot be read. A value the
# provider leaves empty is None. Nothing here reads recovery secrets, key protector identifiers or account names.
UTC = "\"yyyy-MM-dd'T'HH:mm:ss'Z'\",[Globalization.CultureInfo]::InvariantCulture"
DEFENDER_STATUS = r"""
$d=Get-MpComputerStatus
function U($t){if($null -ne $t -and $t -gt [datetime]'1601-01-02'){$t.ToUniversalTime().ToString(%s)}}
[ordered]@{realtime=$d.RealTimeProtectionEnabled;tamper=$d.IsTamperProtected;mode=[string]$d.AMRunningMode;
engine=[string]$d.AMEngineVersion;platform=[string]$d.AMProductVersion;quick_scan_end=(U $d.QuickScanEndTime);
full_scan_end=(U $d.FullScanEndTime)} | ConvertTo-Json -Compress
""" % UTC
BITLOCKER = r"""
$out=@(foreach($v in @(Get-CimInstance -Namespace root\cimv2\Security\MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume)){
    $types=@(foreach($id in @(($v | Invoke-CimMethod -MethodName GetKeyProtectors -Arguments @{KeyProtectorType=[uint32]0}).VolumeKeyProtectorID)){
        if($id){[int]($v | Invoke-CimMethod -MethodName GetKeyProtectorType -Arguments @{VolumeKeyProtectorID=$id}).KeyProtectorType}})
    [ordered]@{mount=[string]$v.DriveLetter;protection=[int]$v.ProtectionStatus;conversion=[int]$v.ConversionStatus;
    method=[int]$v.EncryptionMethod;protectors=$types}})
ConvertTo-Json -Compress -Depth 3 -InputObject $out
"""


def defender_status():
    """Get-MpComputerStatus: real-time and tamper protection, running mode, versions and last scan ends (UTC)."""
    doc = powershell(DEFENDER_STATUS)
    if not isinstance(doc, dict):
        raise Invalid("unexpected Defender status answer")
    kinds = {"realtime": bool, "tamper": bool, "mode": str, "engine": str, "platform": str, "quick_scan_end": str,
             "full_scan_end": str}
    return {key: doc.get(key) if type(doc.get(key)) is typ and doc.get(key) != "" else None for key, typ in kinds.items()}


MP_PREFERENCE = "$d=Get-MpPreference"


def defender_preferences():
    """Get-MpPreference, the WINDOWS_GROUPS fields of that group: cloud block level, cloud membership (MAPSReporting),
    controlled folder access, network protection and PUA protection, as integers. A value the provider leaves empty,
    or gives as something other than an integer, is None. Raises when the provider cannot be read."""
    fields = dict(WINDOWS_GROUPS)[MP_PREFERENCE]
    doc = powershell(group_script(MP_PREFERENCE, fields, fields))
    if not isinstance(doc, dict):
        raise Invalid("unexpected Defender preference answer")
    return {key: doc[key] if type(doc.get(key)) is int else None for key in fields}


def bitlocker_volumes():
    """Win32_EncryptableVolume per volume: drive letter, ProtectionStatus, ConversionStatus, EncryptionMethod and the
    key protector types (numbers only). Needs administrator rights; otherwise the provider refuses."""
    doc = powershell(BITLOCKER)
    if not isinstance(doc, list) or not all(
            isinstance(v, dict) and isinstance(v.get("mount"), str) and isinstance(v.get("protectors"), list)
            and all(type(v.get(k)) is int for k in ("protection", "conversion", "method"))
            and all(type(p) is int for p in v["protectors"]) for v in doc):
        raise Invalid("unexpected BitLocker volume answer")
    return doc


BITLOCKER_PROPERTY = "System.Volume.BitLockerProtection"
IID_PROPERTY_STORE = "886d8eeb-8cf2-4446-8d02-cdba1dbdcf99"  # IPropertyStore
VT_EMPTY, VT_I4, VT_UI4 = 0, 3, 19


def fixed_volumes():
    """Drive letters ("C:") of local fixed volumes: GetLogicalDrives, GetDriveTypeW (DRIVE_FIXED) and QueryDosDeviceW,
    which leaves out SUBST letters (their target is a folder, \\??\\..., not a \\Device\\ volume). Reads only."""
    if platform.system() != "Windows":
        raise Invalid("volumes are read on Windows only")
    from ctypes import wintypes as wt
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GetLogicalDrives.restype = wt.DWORD
    k32.GetDriveTypeW.argtypes, k32.GetDriveTypeW.restype = [wt.LPCWSTR], wt.UINT
    k32.QueryDosDeviceW.argtypes, k32.QueryDosDeviceW.restype = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD], wt.DWORD
    mask = k32.GetLogicalDrives()
    if not mask:
        raise ctypes.WinError(ctypes.get_last_error())
    out = []
    for i in range(26):
        mount = chr(65 + i) + ":"
        if not mask >> i & 1 or k32.GetDriveTypeW(mount + "\\") != 3:  # 3: DRIVE_FIXED
            continue
        target = ctypes.create_unicode_buffer(1024)
        if not k32.QueryDosDeviceW(mount, target, len(target)):
            raise ctypes.WinError(ctypes.get_last_error())
        if target.value.startswith("\\Device\\"):
            out.append(mount)
    return out


def shell_values(mounts, name):
    """The Windows shell's value of the integer property `name` for each volume ("C:"), read in process through
    SHGetPropertyStoreFromParsingName and IPropertyStore::GetValue (documented shell APIs; read-only, no child
    process). None where the shell gives no value (VT_EMPTY). Runs in the caller's thread, which must not have COM
    initialised in another mode (a Fact read thread is new each time)."""
    import uuid
    from ctypes import wintypes as wt

    class GUID(ctypes.Structure):
        _fields_ = [("data", ctypes.c_ubyte * 16)]

    class PROPERTYKEY(ctypes.Structure):
        _fields_ = [("fmtid", GUID), ("pid", wt.DWORD)]
    ole, propsys, shell = ctypes.WinDLL("ole32"), ctypes.WinDLL("propsys"), ctypes.WinDLL("shell32")
    ole.CoInitializeEx.argtypes, ole.CoInitializeEx.restype = [ctypes.c_void_p, wt.DWORD], ctypes.HRESULT
    ole.PropVariantClear.argtypes, ole.PropVariantClear.restype = [ctypes.c_void_p], ctypes.HRESULT
    propsys.PSGetPropertyKeyFromName.argtypes = [wt.LPCWSTR, ctypes.POINTER(PROPERTYKEY)]
    propsys.PSGetPropertyKeyFromName.restype = ctypes.HRESULT
    shell.SHGetPropertyStoreFromParsingName.argtypes = [wt.LPCWSTR, ctypes.c_void_p, ctypes.c_int,
                                                        ctypes.POINTER(GUID), ctypes.POINTER(ctypes.c_void_p)]
    shell.SHGetPropertyStoreFromParsingName.restype = ctypes.HRESULT
    get_value = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.POINTER(PROPERTYKEY), ctypes.c_void_p)
    release = ctypes.WINFUNCTYPE(wt.ULONG, ctypes.c_void_p)
    iid = GUID((ctypes.c_ubyte * 16)(*uuid.UUID(IID_PROPERTY_STORE).bytes_le))
    ole.CoInitializeEx(None, 0x2 | 0x4)  # apartment-threaded, no OLE1 DDE; a failure raises OSError
    try:
        key = PROPERTYKEY()
        propsys.PSGetPropertyKeyFromName(name, ctypes.byref(key))
        values = {}
        for mount in mounts:
            store = ctypes.c_void_p()
            shell.SHGetPropertyStoreFromParsingName(mount + "\\", None, 0, ctypes.byref(iid), ctypes.byref(store))
            vtable = ctypes.cast(ctypes.cast(store, ctypes.POINTER(ctypes.c_void_p))[0], ctypes.POINTER(ctypes.c_void_p))
            try:
                variant = (ctypes.c_ubyte * 24)()  # PROPVARIANT: 16 bytes on 32-bit, 24 on 64-bit Windows
                get_value(vtable[5])(store, ctypes.byref(key), variant)  # IPropertyStore::GetValue
                try:
                    vt = variant[0] | variant[1] << 8
                    if vt == VT_EMPTY:
                        values[mount] = None
                    elif vt in (VT_I4, VT_UI4):
                        values[mount] = int.from_bytes(bytes(variant[8:12]), "little", signed=vt == VT_I4)
                    else:
                        raise Invalid(f"the shell gave {name} as variant type {vt}, not an integer")
                finally:
                    ole.PropVariantClear(variant)
            finally:
                release(vtable[2])(store)  # IUnknown::Release
        return values
    finally:
        ole.CoUninitialize()


def bitlocker_protection():
    """Per fixed volume, the raw System.Volume.BitLockerProtection value the Windows shell shows (Explorer's
    BitLocker column): readable by an ordinary user, no elevation, nothing changed. Encryption method and key
    protectors are not part of it. The snapshot maps the value (snapshot.BITLOCKER_SHELL).
    UNVERIFIED for the service: whether the shell answers in session 0 for NT SERVICE\\WardbookAudit (a virtual
    service account without a loaded user profile) has not been tried; a refusal or an empty value is shown unknown."""
    mounts = fixed_volumes()
    values = shell_values(mounts, BITLOCKER_PROPERTY)
    if not isinstance(values, dict) or set(values) != set(mounts) or not all(
            v is None or type(v) is int and -2**31 <= v < 2**32 for v in values.values()):
        raise Invalid("unexpected BitLocker shell property answer")
    return [{"mount": m, "value": values[m]} for m in mounts]


ADMINISTRATORS = "S-1-5-32-544"  # BUILTIN\Administrators, well-known; its name is localised


def builtin_group_name(sid):
    """The local name of a well-known BUILTIN group (ConvertStringSidToSidW, LookupAccountSidW; read-only)."""
    from ctypes import wintypes as wt
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32")
    api.ConvertStringSidToSidW.argtypes = [wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    api.ConvertStringSidToSidW.restype = wt.BOOL
    api.LookupAccountSidW.argtypes = [wt.LPCWSTR, ctypes.c_void_p, wt.LPWSTR, ctypes.POINTER(wt.DWORD), wt.LPWSTR,
                                      ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD)]
    api.LookupAccountSidW.restype = wt.BOOL
    k32.LocalFree.argtypes, k32.LocalFree.restype = [ctypes.c_void_p], ctypes.c_void_p
    psid = ctypes.c_void_p()
    if not api.ConvertStringSidToSidW(sid, ctypes.byref(psid)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        name, domain = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
        n, d, use = wt.DWORD(256), wt.DWORD(256), wt.DWORD()
        if not api.LookupAccountSidW(None, psid, name, ctypes.byref(n), domain, ctypes.byref(d), ctypes.byref(use)):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        k32.LocalFree(psid)
    return name.value


def account_membership(name):
    """Whether local account `name` (from the signed configuration) is in BUILTIN\\Administrators, directly or
    through a group: NetUserGetLocalGroups level 0 with LG_INCLUDE_INDIRECT on this PC, which an ordinary user may
    call. The group is matched by its well-known SID's local name. The account name itself is not returned.
    UNVERIFIED for the service: whether NT SERVICE\\WardbookAudit may query the local SAM this way."""
    if platform.system() != "Windows":
        raise Invalid("account membership is read on Windows only")
    from ctypes import wintypes as wt
    api = ctypes.WinDLL("netapi32")
    api.NetUserGetLocalGroups.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.POINTER(ctypes.c_void_p),
                                          wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD)]
    api.NetUserGetLocalGroups.restype = wt.DWORD
    api.NetApiBufferFree.argtypes = [ctypes.c_void_p]
    buf, read, total = ctypes.c_void_p(), wt.DWORD(), wt.DWORD()
    # Level 0, LG_INCLUDE_INDIRECT (1), MAX_PREFERRED_LENGTH: every group in one buffer.
    status = api.NetUserGetLocalGroups(None, name, 0, 1, ctypes.byref(buf), 0xFFFFFFFF, ctypes.byref(read),
                                       ctypes.byref(total))
    try:
        if status == 2221:  # NERR_UserNotFound
            raise Invalid("the owner account named in the signed configuration does not exist on this PC")
        if status:
            raise OSError(f"NetUserGetLocalGroups failed with status {status}")
        if read.value != total.value:
            raise Invalid("NetUserGetLocalGroups returned an incomplete group list")
        groups = list(ctypes.cast(buf, ctypes.POINTER(ctypes.c_wchar_p * read.value)).contents) if read.value else []
    finally:
        if buf:
            api.NetApiBufferFree(buf)
    if not all(isinstance(g, str) for g in groups):
        raise Invalid("unexpected NetUserGetLocalGroups answer")
    admins = builtin_group_name(ADMINISTRATORS).casefold()
    return {"is_admin": any(g.casefold() == admins for g in groups)}


def account_policy():
    """NetUserModalsGet levels 0 and 3 on this PC: minimum password length, lockout threshold and lockout duration in
    seconds (None: locked until an administrator unlocks)."""
    if platform.system() != "Windows":
        raise Invalid("account policy is read on Windows only")
    from ctypes import wintypes as wt
    api = ctypes.WinDLL("netapi32")
    api.NetUserModalsGet.argtypes = [wt.LPCWSTR, wt.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    api.NetUserModalsGet.restype = wt.DWORD
    api.NetApiBufferFree.argtypes = [ctypes.c_void_p]

    def level(n, count):
        buf = ctypes.c_void_p()
        status = api.NetUserModalsGet(None, n, ctypes.byref(buf))
        if status:
            raise OSError(f"NetUserModalsGet level {n} failed with status {status}")
        try:
            return list(ctypes.cast(buf, ctypes.POINTER(wt.DWORD * count)).contents)
        finally:
            api.NetApiBufferFree(buf)
    min_length = level(0, 5)[0]
    duration, _, threshold = level(3, 3)
    return {"min_password_length": min_length, "lockout_threshold": threshold,
            "lockout_seconds": None if duration == 0xFFFFFFFF else duration}


def check(root, cfg, run):
    if not cfg.posture or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", run):
        raise Invalid("a signed posture baseline and a stable run ID are required")
    observed = sample(cfg.profile, cfg.posture)
    at = utc_now()
    base = ["posture-v1", cfg.profile, cfg.revision, run]
    def event(label, action, fields, cls):
        return {"key": sha(canonical([*base, label])), "source": "posture", "record": run, "class": cls,
                "action": action, "occurred": at, "basis": "native observation", "config": cfg.revision, "fields": fields}
    stats = {"matched": 0, "drift": 0, "unknown": 0}
    batch = []
    for key, expected in sorted(cfg.posture.items()):
        actual = observed[key]
        outcome = "unknown" if actual is None else "matched" if actual == expected else "drift"
        stats[outcome] += 1
        batch.append(event(key, outcome, {"setting": key, "expected": expected, "observed": actual}, "posture"))
    from .alerts import STALE
    wanted = sorted(k for k, limit in STALE.items() if limit in cfg.alerts) if cfg.profile == "windows" else []
    if wanted:
        stats["measured"] = 0
        for key, actual in sorted(ages(wanted).items()):
            outcome = "unknown" if actual is None else "measured"
            stats[outcome] += 1
            batch.append(event(key, outcome, {"setting": key, "expected": None, "observed": actual}, "posture"))
    if stats["unknown"]:
        batch.append(event("coverage", "provider_unavailable", {"state": "degraded", "unknown": stats["unknown"],
                           "interval_start": at, "interval_end": at}, "health"))
    done = event("summary", "posture_completed", stats, "posture")
    result = journal.append(root, [*batch, done], completed_key=done["key"])
    if result.get("already_completed"):
        return {"run": run, **result}
    return {"run": run, **stats, **result}
