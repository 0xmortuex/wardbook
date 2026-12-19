"""App Control for Business in AUDIT MODE ONLY (version 0.1; design/protection-layers.md section 2, design/app-control-audit.md).

Two pure parts and no machine query:

1. The policy builder. policy_xml() returns the exact bytes of the one policy this version can deploy: Microsoft's
   AllowMicrosoft.xml example base policy (template pinned below, transcribed from the copy Windows ships in
   %OSDrive%\\Windows\\schemas\\CodeIntegrity\\ExamplePolicies\\, VersionEx 10.0.3.0, Settings Id 022422), with its policy
   ID, version and name replaced and its rule options replaced by OPTIONS. It takes no argument: nothing can ask it for
   a policy without Enabled:Audit Mode, and verify() refuses any bytes that differ in options from OPTIONS. There is no
   enforcing variant, switch or configuration value: enforcement is version 0.2 and is not built.
   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/example-appcontrol-base-policies
   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create

2. The "would have been blocked" learner. Folds the Code Integrity events already in the journal (3076 would-block in
   audit, 3077 blocked, 3089 signature details linked by correlation activity ID, 3099 policy loaded) into a bounded
   per-file summary and PROPOSES allow rules for the owner to review: by publisher only when the file has a hash, Windows
   verified its signature (3089 with signature count above 0 and verification error "0"), the event carries the
   certificate hashes (publisher and issuer TBS hash: a name alone is a claim and identifies nothing) and at least
   MIN_PUBLISHER_FILES distinct files with that same certificate pair were seen; otherwise by hash where a valid hash is
   recorded; never by path. Signature state belongs to a file, identified by its hash. Nothing is approved here;
   approval is the owner's.
   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations
   https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-tag-explanations

What the collector records (windows_xml.py, events.py): 3076 and 3077 carry path, image, policy_id, activity_id and
sha256; 3089 carries activity_id, signature_count, publisher, issuer and verification_error. All are optional, and
publisher_tbs and issuer_tbs (hashes of the certificates). Names are text from the event: a claim, not proof
(UNVERIFIED: the native data names).

Memory does not grow with the journal: at most MAX_ENTRIES files, MAX_ACTIVITIES pending activity links each way,
MAX_PUBLISHERS publishers per file, MAX_POLICIES other policy IDs, per-minute counts for three days. When the file table is
full a new file takes the slot of the unprotected entry with the least evidence (see Learner.slot). Nothing is evicted
silently: every refusal or eviction is counted in `limits`, and the report says how to see every file: full_report (the
CLI's `appcontrol-report --all`) streams the journal and lists every distinct file ever reported, holding at most
MAX_ENTRIES files in memory and the rest in a temporary on-disk SQLite database. Cost: seed is one full journal read;
advance reads only segments committed since; each record is O(1) except a new file in a full table (one scan of
MAX_ENTRIES).
"""
from collections import OrderedDict
from datetime import datetime, timezone
import hashlib
import os
import re
import sqlite3
import tempfile
import time
import xml.etree.ElementTree as ET

from . import journal
from .codec import Invalid, canonical, parse, timestamp

# -- the policy -----------------------------------------------------------------------------------------------------

POLICY_ID = "{862ED6E9-3F81-4CCA-8100-5F6D707E4821}"  # fixed: identifies wardbook's audit policy on any machine
POLICY_NAME = "Wardbook audit (AllowMicrosoft example, audit mode)"
POLICY_SETTING_ID = "wardbook-audit-1"
VERSION = "1.0.0.0"
VERSION_NUMBER = 1 << 48  # VersionEx a.b.c.d as CiTool reports it: (a<<48)|(b<<32)|(c<<16)|d (UNVERIFIED encoding)
PLATFORM_ID = "{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}"  # as in the template
TEMPLATE = {"file": "AllowMicrosoft.xml", "version": "10.0.3.0", "settings_id": "022422",
            "location": r"%OSDrive%\Windows\schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml"}
NS = "urn:schemas-microsoft-com:sipolicy"
AUDIT = "Enabled:Audit Mode"
NO_SCRIPTS = "Disabled:Script Enforcement"
# Rule options, by number and the exact name Microsoft's policy schema (cipolicy.xsd) enumerates.
OPTIONS = (
    (0, "Enabled:UMCI"),                              # cover user-mode code, so programs produce audit events
    (3, AUDIT),                                       # log instead of block; deleting it would enforce: never here
    (6, "Enabled:Unsigned System Integrity Policy"),  # decision 6: unsigned, so removal never needs a key
    (9, "Enabled:Advanced Boot Options Menu"),        # keeps the F8 menu for recovery
    (10, "Enabled:Boot Audit On Failure"),            # recovery aid; only acts on enforcing policies
    (11, NO_SCRIPTS),                                 # PowerShell stays in Full Language Mode (script enforcement page)
    (16, "Enabled:Update Policy No Reboot"),
    (17, "Enabled:Allow Supplemental Policies"),
)
OPTION_NAMES = tuple(name for _, name in OPTIONS)
# Never emitted. 4 blocks Windows Insider (flight-signed) binaries: the design says never on an Insider PC.
# 19 has no audit mode: it is enforced whenever any UMCI policy enables it, and the template carries it, so it is removed.
# 5 is reserved and has no effect (removed from the template's list). 13, 14 and 18 are later, separate decisions.
NEVER = ((4, "Disabled:Flight Signing"), (19, "Enabled:Dynamic Code Security"), (5, "Enabled:Inherit Default Policy"),
         (13, "Enabled:Managed Installer"), (14, "Enabled:Intelligent Security Graph Authorization"),
         (18, "Disabled:Runtime FilePath Rule Protection"), (12, "Required:Enforce Store Applications"))
REMOVED_FROM_TEMPLATE = ("Enabled:Inherit Default Policy", "Enabled:Dynamic Code Security")
ADDED_TO_TEMPLATE = (AUDIT, "Enabled:Boot Audit On Failure", NO_SCRIPTS)

# The template's signers, verbatim: Microsoft well-known roots for kernel and user mode, the Store PCA, RefreshPolicy.
_ROOTS = (("MICROSOFT_PRODUCT_1997", "MincryptKnownRootMicrosoftProductRoot1997", "04"),
          ("MICROSOFT_PRODUCT_2001", "MincryptKnownRootMicrosoftProductRoot2001", "05"),
          ("MICROSOFT_PRODUCT_2010", "MincryptKnownRootMicrosoftProductRoot2010", "06"),
          ("MICROSOFT_STANDARD_2011", "MincryptKnownRootMicrosoftStandardRoot2011", "07"),
          ("MICROSOFT_CODEVERIFICATION_2006", "MincryptKnownRootMicrosoftCodeVerificationRoot2006", "08"),
          ("TEST2010", "MincryptKnownRootMicrosoftTestRoot2010", "0A"),
          ("DRM", "MincryptKnownRootMicrosoftDMDRoot2005", "0C"),
          ("MICROSOFT_FLIGHT_2014", "MincryptKnownRootMicrosoftFlightRoot2014", "0E"))
_KMCI_ORDER = ("MICROSOFT_PRODUCT_1997", "MICROSOFT_PRODUCT_2001", "MICROSOFT_PRODUCT_2010", "MICROSOFT_STANDARD_2011",
               "MICROSOFT_CODEVERIFICATION_2006", "DRM", "MICROSOFT_FLIGHT_2014", "TEST2010")


def policy_xml():
    """The exact policy bytes. No argument: the only policy this version builds is the audit one."""
    rules = "".join(f"    <Rule>\n      <Option>{name}</Option>\n    </Rule>\n" for name in OPTION_NAMES)
    signer = '    <Signer ID="ID_SIGNER_{0}{3}" Name="{1}">\n      <CertRoot Type="Wellknown" Value="{2}" />\n    </Signer>\n'
    kernel = "".join(signer.format(i, n, v, "") for i, n, v in _ROOTS)
    user = "".join(signer.format(i, n, v, "_UMCI") for i, n, v in _ROOTS)
    allowed = lambda ids, suffix: "".join(f'          <AllowedSigner SignerId="ID_SIGNER_{i}{suffix}" />\n' for i in ids)
    text = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        f'<SiPolicy xmlns="{NS}" PolicyType="Base Policy">\n'
        f"  <VersionEx>{VERSION}</VersionEx>\n"
        f"  <PolicyID>{POLICY_ID}</PolicyID>\n"
        f"  <BasePolicyID>{POLICY_ID}</BasePolicyID>\n"
        f"  <PlatformID>{PLATFORM_ID}</PlatformID>\n"
        f"  <Rules>\n{rules}  </Rules>\n"
        "  <EKUs>\n"
        '    <EKU ID="ID_EKU_STORE" FriendlyName="Windows Store EKU - 1.3.6.1.4.1.311.76.3.1 Windows Store" '
        'Value="010a2b0601040182374c0301" />\n'
        "  </EKUs>\n"
        "  <FileRules>\n"
        '    <FileAttrib ID="ID_FILEATTRIB_REFRESH_POLICY" FriendlyName="RefreshPolicy.exe FileAttribute" '
        'FileName="RefreshPolicy.exe" MinimumFileVersion="10.0.19042.0" />\n'
        "  </FileRules>\n"
        f"  <Signers>\n{kernel}{user}"
        '    <Signer ID="ID_SIGNER_STORE" Name="Microsoft MarketPlace PCA 2011">\n'
        '      <CertRoot Type="TBS" Value="FC9EDE3DCCA09186B2D3BF9B738A2050CB1A554DA2DCADB55F3F72EE17721378" />\n'
        '      <CertEKU ID="ID_EKU_STORE" />\n'
        "    </Signer>\n"
        '    <Signer ID="ID_SIGNER_MICROSOFT_REFRESH_POLICY" Name="Microsoft Code Signing PCA 2011">\n'
        '      <CertRoot Type="TBS" Value="F6F717A43AD9ABDDC8CEFDDE1C505462535E7D1307E630F9544A2D14FE8BF26E" />\n'
        '      <CertPublisher Value="Microsoft Corporation" />\n'
        '      <FileAttribRef RuleID="ID_FILEATTRIB_REFRESH_POLICY" />\n'
        "    </Signer>\n"
        "  </Signers>\n"
        "  <SigningScenarios>\n"
        '    <SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_KMCI" FriendlyName="Kernel Mode Signing Scenario">\n'
        f"      <ProductSigners>\n        <AllowedSigners>\n{allowed(_KMCI_ORDER, '')}"
        "        </AllowedSigners>\n      </ProductSigners>\n"
        "    </SigningScenario>\n"
        '    <SigningScenario Value="12" ID="ID_SIGNINGSCENARIO_UMCI" FriendlyName="User Mode Signing Scenario">\n'
        f"      <ProductSigners>\n        <AllowedSigners>\n{allowed(_KMCI_ORDER[:-1], '_UMCI')}"
        '          <AllowedSigner SignerId="ID_SIGNER_STORE" />\n'
        '          <AllowedSigner SignerId="ID_SIGNER_MICROSOFT_REFRESH_POLICY" />\n'
        '          <AllowedSigner SignerId="ID_SIGNER_TEST2010_UMCI" />\n'
        "        </AllowedSigners>\n      </ProductSigners>\n"
        "    </SigningScenario>\n"
        "  </SigningScenarios>\n"
        "  <UpdatePolicySigners>\n  </UpdatePolicySigners>\n"
        '  <CiSigners>\n    <CiSigner SignerId="ID_SIGNER_STORE" />\n  </CiSigners>\n'
        "  <HvciOptions>0</HvciOptions>\n"
        "  <Settings>\n"
        '    <Setting Provider="AllHostIds" Key="{0468C085-CA5B-11D0-AF08-00609797F0E0}" ValueName="EnterpriseDefinedClsId">\n'
        "      <Value>\n        <Boolean>true</Boolean>\n      </Value>\n    </Setting>\n"
        '    <Setting Provider="PolicyInfo" Key="Information" ValueName="Name">\n'
        f"      <Value>\n        <String>{POLICY_NAME}</String>\n      </Value>\n    </Setting>\n"
        '    <Setting Provider="PolicyInfo" Key="Information" ValueName="Id">\n'
        f"      <Value>\n        <String>{POLICY_SETTING_ID}</String>\n      </Value>\n    </Setting>\n"
        "  </Settings>\n"
        "</SiPolicy>\n")
    data = text.encode("utf-8")
    verify(data)
    return data


def policy_sha256():
    return hashlib.sha256(policy_xml()).hexdigest()


POLICY_XML_SHA256 = "6e29caa70c484264fca60b39a3bbceead649c6ede1425829985f4f4d8c22f728"  # the exact bytes policy_xml() emits
# Every element name the document may contain; any other is refused, wherever it is nested.
KNOWN_TAGS = frozenset((
    "SiPolicy", "VersionEx", "PolicyID", "BasePolicyID", "PlatformID", "Rules", "Rule", "Option", "EKUs", "EKU", "FileRules",
    "FileAttrib", "Signers", "Signer", "CertRoot", "CertEKU", "CertPublisher", "FileAttribRef", "SigningScenarios",
    "SigningScenario", "ProductSigners", "AllowedSigners", "AllowedSigner", "UpdatePolicySigners", "CiSigners", "CiSigner",
    "HvciOptions", "Settings", "Setting", "Value", "Boolean", "String"))
TOP_LEVEL = ("VersionEx", "PolicyID", "BasePolicyID", "PlatformID", "Rules", "EKUs", "FileRules", "Signers",
             "SigningScenarios", "UpdatePolicySigners", "CiSigners", "HvciOptions", "Settings")


def verify(data):
    """Accept ONLY the exact audit policy: structure first (clear reasons), then the pinned digest of the exact bytes.
    Returns the options."""
    if not isinstance(data, bytes) or b"<!DOCTYPE" in data or b"<!ENTITY" in data or len(data) > 65536:
        raise Invalid("App Control policy bytes are malformed")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise Invalid("App Control policy XML does not parse") from exc
    q = lambda name: f"{{{NS}}}{name}"
    if root.tag != q("SiPolicy") or root.attrib != {"PolicyType": "Base Policy"}:
        raise Invalid("App Control policy is not a base policy in the multiple-policy format")
    if any(not isinstance(el.tag, str) or el.tag.removeprefix(f"{{{NS}}}") not in KNOWN_TAGS or not el.tag.startswith(f"{{{NS}}}")
           for el in root.iter()):
        raise Invalid("App Control policy contains an element wardbook does not emit")
    if [child.tag for child in root] != [q(name) for name in TOP_LEVEL]:
        raise Invalid("App Control policy top-level elements differ from the fixed set")
    if root.findtext(q("PolicyID")) != POLICY_ID or root.findtext(q("BasePolicyID")) != POLICY_ID:
        raise Invalid("App Control policy does not carry wardbook's audit policy ID")
    if root.findtext(q("HvciOptions")) != "0":
        raise Invalid("App Control policy HvciOptions must be 0")
    rules = root.find(q("Rules"))
    if any(r.tag != q("Rule") or r.attrib or len(r) != 1 or r[0].tag != q("Option") or r[0].attrib or len(r[0])
           or (r.text or "").strip() or (r[0].tail or "").strip() for r in rules):
        raise Invalid("every App Control rule must hold exactly one option")
    options = [r[0].text for r in rules]
    if AUDIT not in options:
        raise Invalid("App Control policy lacks Enabled:Audit Mode; wardbook never deploys an enforcing policy")
    if NO_SCRIPTS not in options:
        raise Invalid("App Control policy lacks Disabled:Script Enforcement; PowerShell would lose Full Language Mode")
    if any(name in options for _, name in NEVER):
        raise Invalid("App Control policy carries a rule option wardbook never sets")
    if tuple(options) != OPTION_NAMES:
        raise Invalid("App Control policy rule options differ from the fixed audit set")
    if len(root.find(q("UpdatePolicySigners"))):
        raise Invalid("App Control policy must stay unsigned, with no update signers")
    if hashlib.sha256(data).hexdigest() != POLICY_XML_SHA256:
        raise Invalid("App Control policy bytes are not the exact audit policy wardbook builds")
    return options


def description():
    """Everything the owner signs about the policy content (paths and commands are added by windows_controls)."""
    return {"policy_id": POLICY_ID, "policy_name": POLICY_NAME, "version": VERSION, "policy_type": "Base Policy",
            "format": "multiple-policy format, unsigned", "xml_sha256": policy_sha256(), "xml_bytes": len(policy_xml()),
            "template": {**TEMPLATE, "rule_options_removed": list(REMOVED_FROM_TEMPLATE),
                         "rule_options_added": list(ADDED_TO_TEMPLATE),
                         "other_changes": "policy ID, base policy ID, version and the PolicyInfo name and id settings"},
            "rule_options": [f"{n} {name}" for n, name in OPTIONS],
            "never_set": [f"{n} {name}" for n, name in NEVER],
            "blocks": "nothing: Enabled:Audit Mode makes Windows log what it would block (event 3076) and run it"}


# -- the would-have-been-blocked learner -------------------------------------------------------------------------------

MAX_ENTRIES, MAX_ACTIVITIES, MAX_PUBLISHERS, MAX_POLICIES, MAX_ZONES, MAX_UNTRACKED = 2048, 4096, 4, 64, 16, 4096
TEXT = 512
# A publisher rule would later allow EVERYTHING that publisher signs. It is therefore never proposed from fewer than
# this many distinct files (same publisher and issuer) in the observed data. A proposal, never an approval.
MIN_PUBLISHER_FILES = 3
MIN_DAYS = 3  # an entry seen on this many different days is never evicted for a newcomer
PUBLISHER_CAP = 256  # events.py CLAIM_CAP: a longer name arrives salvaged
REPORT_ENTRIES = 512
# An ALLOW-LIST on purpose, identical to outbound.ADMIN_FOLDERS (a test keeps them equal): the only folders, on the
# system volume, whose files count as administrator-only, for a file DIRECTLY in one of them (no deeper subfolder). A
# list of writable folders to exclude can never be shown complete (some builds let users create files in
# System32\Tasks_Migrated, FxsTmp, debug\WIA, PLA, MachineKeys, spool and tracing folders). Folder permissions are never
# read from events, so even these are assumptions (default Windows permissions). Every other folder under the Windows
# folder is treated as one a normal user can write.
ADMIN_FOLDERS = frozenset(("\\WINDOWS", "\\WINDOWS\\SYSTEM32", "\\WINDOWS\\SYSWOW64", "\\WINDOWS\\SYSTEM32\\WBEM",
                           "\\WINDOWS\\SYSTEM32\\WINDOWSPOWERSHELL\\V1.0"))
WINDOWS_TREE, PROGRAM_FILES = "\\windows\\", ("\\program files\\", "\\program files (x86)\\")
ADMIN_ASSUMED = ("directly in an allow-listed Windows folder (administrator-only assumed from default Windows "
                 "permissions; folder permissions are not read from events)")
WINDOWS_OTHER = "folder inside the Windows folder not on the administrator-only allow-list: a normal user may be able to write to it"
PROGRAM_FILES_ASSUMED = ("Program Files: administrator-only only assumed from the folder name, not verified, so treated "
                         "as not known")
SYSTEM_VOLUME = re.compile(r"[a-z]:|\\device\\harddiskvolume[0-9]{1,5}")
# What the drive lookup cannot see (not fixed): it is read once per full read and applied to every retained record,
# so a volume number later reused by another disk gets that disk's letter on older records; a letter mapped only in
# another logon session (per-session mappings, network drives) is not seen; records imported from another PC are
# never judged with it.
LOOKUP_LIMITS = ("the drive lookup is read once per full read and applied to old retained records: a volume number "
                 "later reused by another disk gets the wrong letter; letters of other logon sessions and network "
                 "drives are not seen; imported records are not judged with it")
LOCAL = "live-windows-channel"  # the capture of records collected on this PC (winevt); imports are "saved-..."
# "~" and a digit in a path part: possibly an 8.3 short name (PROGRA~1), whose long name the text cannot tell. Such a
# path is never judged inside a system folder or the developer zone (config.SHORT_NAME refuses it as a zone).
SHORT_NAME = re.compile(r"~[0-9]")
SHORT_TEXT = "the path holds a short (8.3) folder name: the folder it stands for is not known, so it is not judged"
VOLUME_DEVICE = re.compile(r"\\device\\harddiskvolume[0-9]{1,5}")  # a drive letter's target, case-folded
UNRECOGNISED = ("system folders could not be recognised: the device names of the drives were not read ({why}); no "
                "file is judged to be in the Windows or Program Files folders and no developer-zone candidate is proposed")
ZONE_UNMAPPED = "the developer zone's drive has no known device name: the zone matches no file"
TBS = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})")
DEVICE = re.compile(r"\\device\\harddiskvolume[0-9]{1,5}(\\.*)", re.I | re.S)
DRIVE = re.compile(r"[A-Za-z]:(\\.*)", re.S)
USER_WRITABLE = ("\\users\\", "\\programdata\\", "\\appdata\\", "\\temp\\", "\\tmp\\")
BUILD_OUTPUT = {"bin", "obj", "target", "build", "out", "dist", "debug", "release", "x64", "node_modules", ".venv",
                "venv", "_build", "cmake-build-debug", "cmake-build-release"}
STATUS = {"valid": 3, "invalid": 2, "not_signed": 1, "unknown": 0}
NOTE = "Audit only: nothing blocked; rules are proposals, none approved."
SEE_ALL = "wardbook appcontrol-report <journal> --config ... --all"
EVICTION_ORDER = ("protected files are never evicted (in a publisher proposal, or seen on 3 days); among the others the "
                  "victim has the fewest days seen, then the fewest events, then looks least concerning (not blocked by "
                  "Windows, signature verified, directly in an allow-listed administrator-only Windows folder), then the "
                  "oldest last-seen time")
FULL_CACHE_KIB = 8192  # SQLite page cache of full_report, KiB; its sorts spill to temporary files beyond it
ZONE_NOTE = ("Proposal only (design decision 4): a separate, removable supplemental App Control policy that allows one "
             "developer folder by path with option 18 Disabled:Runtime FilePath Rule Protection. It is not built in this "
             "version and nothing here deploys it. Anything placed in that folder would run once App Control enforces.")


def clean(value, limit):
    """Attacker-influenced text as data: NUL and lone surrogates removed, cut to limit code points."""
    return "".join(c for c in value if c != "\x00" and not "\ud800" <= c <= "\udfff")[:limit]


def digest(*parts):
    return hashlib.blake2b("\x00".join(parts).encode("utf-8", "surrogatepass"), digest_size=16).digest()


def stamp(value):
    return value[:19] + "Z" if value else None


class Drives(dict):
    """snapshot.drive_devices' answer: the mapping, and the letters whose device name could not be read (skipped)."""

    def __init__(self, mapping=(), skipped=()):
        super().__init__(mapping)
        self.skipped = tuple(skipped)


def read_devices(provider):
    """(devices, problem) for Learner from a drive-device provider (snapshot.drive_devices): the mapping and None, or
    None and why it is not known. A failed read is stated, never a silent None."""
    if provider is None:
        return None, "no reader was given"
    try:
        devices = provider()
    except (OSError, Invalid) as exc:
        return None, f"{type(exc).__name__}: {exc}"
    return (None, "not on Windows") if devices is None else (devices, None)


def tail_of(path):
    """The path after its volume or drive, case-folded, or None when it has neither."""
    m = DEVICE.fullmatch(path) or DRIVE.fullmatch(path)
    return m[1].casefold() if m else None


class Entry:
    __slots__ = ("key", "path", "abnormal", "sha256", "policy_id", "image", "count", "would_block", "blocked", "first",
                 "last", "first_seq", "signature", "publishers", "issuers", "errors", "notes", "hash_dropped", "days",
                 "admin", "local")

    def __init__(self, key, path, abnormal, sha256, policy_id, hash_dropped=False, local=True):
        self.key, self.path, self.abnormal, self.sha256, self.policy_id = key, path, abnormal, sha256, policy_id
        self.local = local                # recorded on THIS PC (LOCAL capture): only then does the drive lookup apply
        self.hash_dropped = hash_dropped  # the event carried a hash that was invalid and dropped on recording
        self.admin = False                # Learner.location()[0], set once by Learner.make (the path never changes)
        self.notes = set()                # fixed phrases: why a publisher could not be trusted for a rule
        self.days = set()                 # up to MIN_DAYS distinct days (UTC date) the file was seen
        self.image = None
        self.count = self.would_block = self.blocked = 0
        self.first = self.last = self.first_seq = None
        self.signature = "unknown"
        self.publishers, self.issuers, self.errors = {}, set(), set()  # publishers: (publisher TBS, issuer TBS) -> names

    def name(self):
        if self.path is None:
            return "(file not recorded)"
        return self.path.rsplit("\\", 1)[-1] or self.path

    def dump(self):
        """The entry as canonical JSON bytes (full_report's on-disk store); load() reverses it."""
        return canonical({"path": self.path, "abnormal": self.abnormal, "sha256": self.sha256, "policy_id": self.policy_id,
                          "hash_dropped": self.hash_dropped, "admin": self.admin, "image": self.image, "count": self.count,
                          "would_block": self.would_block, "blocked": self.blocked, "first": self.first, "last": self.last,
                          "first_seq": self.first_seq, "signature": self.signature, "errors": sorted(self.errors),
                          "notes": sorted(self.notes), "days": sorted(self.days),
                          "publishers": [[a, b, n, i] for (a, b), (n, i) in self.publishers.items()],
                          "local": self.local})

    @classmethod
    def load(cls, key, data):
        d = parse(data)
        entry = cls(key, d["path"], d["abnormal"], d["sha256"], d["policy_id"], d["hash_dropped"], d["local"])
        entry.admin, entry.image, entry.signature = d["admin"], d["image"], d["signature"]
        entry.count, entry.would_block, entry.blocked = d["count"], d["would_block"], d["blocked"]
        entry.first, entry.last, entry.first_seq = d["first"], d["last"], d["first_seq"]
        entry.errors, entry.notes, entry.days = set(d["errors"]), set(d["notes"]), set(d["days"])
        entry.publishers = {(a, b): (n, i) for a, b, n, i in d["publishers"]}
        return entry


class Learner:
    """Rolling would-block summary, folded in record by record in journal order. seed once, then advance."""

    def __init__(self, identity=None, expired=0, clock=time.time, system_volume=None, devices=None, devices_problem=None):
        """system_volume: the system drive as "C:" (snapshot.system_volume) or "\\Device\\HarddiskVolumeN", when the
        caller knows it. devices: every drive letter's device name ({"c:": "\\device\\harddiskvolume3"},
        snapshot.drive_devices), or None with devices_problem saying why it is not known. App Control writes paths in
        the device form, so the system folders are recognised only when the system drive is known in both forms;
        otherwise no location is judged administrator-only or Windows or Program Files (in doubt, not safe), the report
        says so (UNRECOGNISED) and no developer-zone candidate is proposed."""
        if system_volume is not None:
            system_volume = system_volume.casefold().rstrip("\\") if isinstance(system_volume, str) else None
            if system_volume is None or not SYSTEM_VOLUME.fullmatch(system_volume):
                raise Invalid("system volume must be a drive letter or a Device\\HarddiskVolumeN path")
        if devices is not None:
            if not isinstance(devices, dict) or not all(
                    isinstance(k, str) and re.fullmatch(r"[a-z]:", k) and isinstance(v, str) and VOLUME_DEVICE.fullmatch(v)
                    for k, v in devices.items()):
                raise Invalid("drive devices must map lower-case drive letters to \\device\\harddiskvolumeN names")
        self.system_volume, self.devices = system_volume, devices
        self.letters_not_read = list(devices.skipped) if isinstance(devices, Drives) else []  # stated beside UNRECOGNISED in the report
        back = {}
        for letter, device in (devices or {}).items():
            back.setdefault(device, []).append(letter)
        self.letters = {device: letters[0] for device, letters in back.items() if len(letters) == 1}  # one letter only
        self.system_forms = set() if system_volume is None else {system_volume}
        if system_volume is not None and devices is not None:
            self.system_forms |= {devices[system_volume]} if system_volume in devices else set(back.get(system_volume, ()))
        if system_volume is None:
            why = "the system drive is not known"
        elif devices is None:
            why = devices_problem or "no reader was given"
        elif len(self.system_forms) < 2:
            why = "the system drive has no hard-disk volume device name"
        else:
            why = None
        self.unrecognised = None if why is None else UNRECOGNISED.format(why=why)
        from .__main__ import malformed  # the query views' own test; imported late (the CLI may import this module)
        self.malformed, self.clock = malformed, clock
        self.identity, self.expired, self.state = identity, expired, None
        self.entries = {}
        self.untracked = set()
        self.signatures = OrderedDict()  # activity scope -> list of signature facts, waiting for or merged into a file
        self.files = OrderedDict()       # activity scope -> entry key, waiting for a later 3089
        self.loads = {}                  # policy id -> last 3099 time, ours and at most MAX_POLICIES others
        self.minutes = {"would_block": {}, "blocked": {}}
        self.pruned = None
        self.limits = dict.fromkeys(("entries_untracked", "entries_untracked_events", "entries_evicted",
                                     "entries_evicted_events", "signature_links_evicted",
                                     "file_links_evicted", "publishers_untracked", "policies_untracked"), 0)
        self.skipped = dict.fromkeys(("malformed_records", "no_time", "signature_without_activity"), 0)

    @classmethod
    def seed(cls, root, clock=time.time, system_volume=None, devices=None, devices_problem=None):
        """The one full read: every retained record, folded in."""
        st = journal.inspect(root, include_events=True)
        learner = cls(st.identity, st.expired_sequence, clock, system_volume, devices, devices_problem)
        for record in st.events:
            learner.add(record)
        st.events, st.keys = [], {}
        learner.state = st
        return learner

    def advance(self, root):
        """Fold in the segments committed since the last call; each continues the verified chain tip."""
        if journal.identity(root) != self.identity:
            raise Invalid("the journal identity changed while the learner was running")
        st = self.state
        while os.path.lexists(part := root / f"{st.segments + 1:012}.seg"):
            journal.consume_segment(st, part, include_events=True)
            records, st.events, st.keys = st.events, [], {}
            for record in records:
                self.add(record)

    # -- folding --------------------------------------------------------------------------------------------------

    def add(self, record):
        seq = int(record["seq"])
        if seq <= self.expired:
            return
        ev = record.get("evidence")
        if not isinstance(ev, dict) or self.malformed(ev):
            self.skipped["malformed_records"] += 1
            return
        if ev["source"] != "codeintegrity":
            return
        code = str(ev.get("event") or "")
        if code not in {"3076", "3077", "3089", "3099"}:
            return
        try:
            when = timestamp(ev.get("occurred"))
            moment = datetime.fromisoformat(when)
        except (Invalid, ValueError):
            self.skipped["no_time"] += 1
            return
        fields = ev["fields"]
        if code == "3089":
            self.signature(ev, fields)
        elif code == "3099":
            self.load(fields, when)
        else:
            self.file(ev, fields, seq, when, moment, code == "3077")

    @staticmethod
    def scope(ev):
        return ev.get("host"), ev.get("boot"), ev.get("epoch"), ev["fields"].get("activity_id")

    def remember(self, cache, key, value, counter):
        cache[key] = value
        cache.move_to_end(key)
        if len(cache) > MAX_ACTIVITIES:
            cache.popitem(last=False)
            self.limits[counter] += 1

    def load(self, fields, when):
        policy = fields.get("policy_id")
        if not isinstance(policy, str):
            return
        policy = "{" + policy.upper() + "}"
        if policy not in self.loads and policy != POLICY_ID and len(self.loads) >= MAX_POLICIES:
            self.limits["policies_untracked"] += 1
            return
        self.loads[policy] = max(self.loads.get(policy) or when, when)

    def signature(self, ev, fields):
        if not isinstance(fields.get("activity_id"), str):
            self.skipped["signature_without_activity"] += 1
            return
        marked = set(str(fields.get("abnormal", "")).split(","))
        publisher, issuer = fields.get("publisher"), fields.get("issuer")
        publisher = publisher if isinstance(publisher, str) and publisher else None
        issuer = issuer if isinstance(issuer, str) and issuer else None
        error = fields.get("verification_error")
        fact = {"count": fields.get("signature_count") if type(fields.get("signature_count")) is int else None,
                "error": error if isinstance(error, str) and re.fullmatch(r"[0-9]{1,5}", error) else None,
                "publisher": publisher, "issuer": issuer, "problem": self.problem(fields, marked, publisher, issuer),
                "publisher_tbs": self.tbs(fields.get("publisher_tbs")), "issuer_tbs": self.tbs(fields.get("issuer_tbs"))}
        key = self.scope(ev)
        target = self.files.get(key)
        if target is not None:
            entry = self.find(target)
            if entry is not None:
                self.merge(entry, fact)
            return
        facts = self.signatures.get(key, [])
        if len(facts) < MAX_PUBLISHERS:
            facts.append(fact)
        self.remember(self.signatures, key, facts, "signature_links_evicted")

    @staticmethod
    def tbs(value):
        return value if isinstance(value, str) and TBS.fullmatch(value) else None

    @staticmethod
    def problem(fields, marked, publisher, issuer):
        """Why the publisher or issuer text cannot back a rule (a fixed phrase), or None. The name is a claim."""
        if publisher is None:
            return "publisher not recorded"
        if marked & {"publisher", "issuer"} or any(k in fields for k in ("publisher_bytes", "publisher_sha256",
                                                                          "issuer_bytes", "issuer_sha256")):
            return "publisher or issuer name was salvaged (escaped) on recording"
        for text in (publisher, issuer or ""):
            if len(text) > PUBLISHER_CAP or not text.isascii() or not text.isprintable():
                return "publisher or issuer name has non-ASCII, invisible or over-long characters (possible look-alike)"
        if publisher != publisher.strip() or "  " in publisher:
            return "publisher name has odd spacing (possible look-alike)"
        return None

    def merge(self, entry, fact):
        """Valid only when Windows verified the signature (count above 0, error "0") and the name is clean."""
        if fact["count"] == 0:
            state = "not_signed"
        elif fact["count"] is None:
            state = "unknown"
            entry.notes.add("signature count not recorded")
        elif fact["error"] is None:
            state = "unknown"
            entry.notes.add("verification result not recorded")
        elif fact["error"] != "0":
            state = "invalid"
            entry.errors.add(int(fact["error"]))
        elif entry.sha256 is None:
            state = "unknown"  # signature state belongs to a file, and a file is identified by its hash
            entry.notes.add("no file hash recorded: a signature cannot be tied to this file")
        elif fact["publisher_tbs"] is None or fact["issuer_tbs"] is None:
            state = "unknown"
            entry.notes.add("certificate hashes not recorded: a name alone does not identify a publisher")
        elif fact["problem"]:
            state = "unknown"
            entry.notes.add(fact["problem"])
        else:
            state = "valid"
        if STATUS[state] > STATUS[entry.signature]:
            entry.signature = state
        if state == "valid":
            pair = (fact["publisher_tbs"], fact["issuer_tbs"])
            if pair not in entry.publishers and len(entry.publishers) >= MAX_PUBLISHERS:
                self.limits["publishers_untracked"] += 1
            else:
                entry.publishers.setdefault(pair, (fact["publisher"], fact["issuer"]))

    def file(self, ev, fields, seq, when, moment, blocked):
        path = fields.get("path") if isinstance(fields.get("path"), str) else None
        abnormal = path is not None and "path" in str(fields.get("abnormal", "")).split(",")
        native = fields.get("path_sha256") if abnormal and isinstance(fields.get("path_sha256"), str) else ""
        sha256 = fields.get("sha256") if isinstance(fields.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", fields["sha256"]) else None
        policy = "{" + fields["policy_id"].upper() + "}" if isinstance(fields.get("policy_id"), str) else None
        dropped = sha256 is None and "sha256" in str(fields.get("abnormal", "")).split(",")
        # Only a record collected live on this PC is judged with this PC's drive lookup; an imported export (ingest
        # --format evtx/windows-xml) may come from another PC, so its device paths stay unmapped and unjudged.
        local = ev.get("capture") == LOCAL
        key = digest("none" if path is None else path if abnormal else path.casefold(), native[:64], sha256 or "", policy or "",
                     "" if local else "imported:" + str(ev.get("host")))
        self.minute("blocked" if blocked else "would_block", moment)
        entry = self.slot(key, path, abnormal, sha256, policy, dropped, local)
        if entry is None:
            return
        entry.count += 1
        if len(entry.days) < MIN_DAYS:
            entry.days.add(when[:10])
        if blocked:
            entry.blocked += 1
        else:
            entry.would_block += 1
        if entry.first is None or when < entry.first:
            entry.first, entry.first_seq = when, seq
        if entry.last is None or when > entry.last:
            entry.last = when
        if isinstance(fields.get("image"), str):
            entry.image = clean(fields["image"], TEXT)
        if isinstance(fields.get("activity_id"), str):
            scope = self.scope(ev)
            for fact in self.signatures.pop(scope, []):
                self.merge(entry, fact)
            self.remember(self.files, scope, key, "file_links_evicted")

    def coverage(self):
        """(publisher TBS, issuer TBS) -> number of distinct files of wardbook's policy with that certificate pair."""
        out = {}
        for entry in self.entries.values():
            if entry.policy_id == POLICY_ID:
                for pair in entry.publishers:
                    out[pair] = out.get(pair, 0) + 1
        return out

    def find(self, key):
        return self.entries.get(key)

    def make(self, key, path, abnormal, sha256, policy, dropped, local=True):
        entry = Entry(key, None if path is None else clean(path, TEXT), abnormal, sha256, policy, dropped, local)
        entry.admin = self.location(entry)[0]
        return entry

    @staticmethod
    def protected(entry, cover):
        """Never evicted: part of a publisher proposal (its certificate pair covers MIN_PUBLISHER_FILES files) or seen on
        MIN_DAYS different days. Permanent: days only grow, and a covering file is itself protected."""
        return len(entry.days) >= MIN_DAYS or any(cover.get(pair, 0) >= MIN_PUBLISHER_FILES for pair in entry.publishers)

    @staticmethod
    def concern(entry):
        """0 to 3, how bad the entry looks to a reviewer: blocked by Windows, signature not verified, not directly in
        an allow-listed administrator-only Windows folder (Program Files counts as not known, so it scores here). A full
        table evicts the least concerning of otherwise equal candidates first."""
        return (entry.blocked > 0) + (entry.signature != "valid") + (not entry.admin)

    def slot(self, key, path, abnormal, sha256, policy, dropped, local=True):
        """The file's entry; for a new file when the table is full, the slot of the entry with the LEAST evidence, or None.

        Eviction rule (EVICTION_ORDER): protected entries are never evicted. Among the others the victim has the fewest
        days seen, then the fewest events, then the lowest concern() (routine signed files in administrator-only
        folders go before blocked, unsigned or user-writable ones), then the oldest last-seen time. When every entry is
        protected the new file gets no slot and report() states the table degraded. Every eviction (and its events) and
        every file that finds no slot is counted in `limits`; full_report lists them all."""
        entry = self.entries.get(key)
        if entry is not None:
            return entry
        if len(self.entries) >= MAX_ENTRIES:
            cover = self.coverage()
            victim, rank = None, None
            for other in self.entries.values():
                if self.protected(other, cover):
                    continue
                mine = (len(other.days), other.count, self.concern(other), other.last or "", other.key)
                if rank is None or mine < rank:
                    victim, rank = other, mine
            if victim is None:
                self.limits["entries_untracked_events"] += 1
                if key not in self.untracked and len(self.untracked) < MAX_UNTRACKED:
                    self.untracked.add(key)
                    self.limits["entries_untracked"] += 1
                return None
            self.limits["entries_evicted"] += 1
            self.limits["entries_evicted_events"] += victim.count
            del self.entries[victim.key]
        entry = self.entries[key] = self.make(key, path, abnormal, sha256, policy, dropped, local)
        return entry

    def table(self):
        """(status, reason) of the bounded file table: complete; partial when files were evicted or not tracked;
        degraded when it is full of protected entries, so no new file will ever be tracked. reason names SEE_ALL."""
        lim, cover = self.limits, self.coverage()
        protected = sum(1 for e in self.entries.values() if self.protected(e, cover))
        lower = "at least " if len(self.untracked) >= MAX_UNTRACKED else ""
        gone = (f"{lim['entries_evicted']} file(s) evicted, {lower}{lim['entries_untracked']} not tracked "
                f"({lim['entries_untracked_events']} events). List every file: {SEE_ALL}")
        if len(self.entries) >= MAX_ENTRIES and protected == len(self.entries):
            return "degraded", (f"Degraded: the file table is full of {protected} protected files (seen on {MIN_DAYS} days "
                                f"or in a publisher proposal), so no new file is tracked. {gone}")
        if lim["entries_evicted"] or lim["entries_untracked"]:
            return "partial", f"Not every file is listed: the file table holds {MAX_ENTRIES}. {gone}"
        return "complete", None

    def minute(self, kind, moment):
        """Events per minute, kept from three days before the clock to one day after it."""
        m = int(moment.timestamp()) // 60
        now = int(self.clock()) // 60
        if now != self.pruned:
            self.pruned = now
            for table in self.minutes.values():
                for old in [k for k in table if not now - 3 * 1440 <= k <= now + 1440]:
                    del table[old]
        if now - 3 * 1440 <= m <= now + 1440:
            self.minutes[kind][m] = self.minutes[kind].get(m, 0) + 1

    def last_24h(self, kind, now):
        end = int(now.timestamp()) // 60
        return sum(n for m, n in self.minutes[kind].items() if end - 1440 < m <= end)

    # -- reading --------------------------------------------------------------------------------------------------

    def tree(self, entry):
        """"windows" or "program_files" when the path, in either form, lies under that tree of the SYSTEM volume, else
        None. None for every path while the system drive is not known in both forms (self.unrecognised)."""
        if not entry.path or entry.abnormal or self.unrecognised or not entry.local or SHORT_NAME.search(entry.path):
            return None  # an imported record's volumes are another PC's: not judged with this PC's lookup
        match = DEVICE.fullmatch(entry.path) or DRIVE.fullmatch(entry.path)
        if match is None or entry.path[:match.start(1)].casefold() not in self.system_forms:
            return None
        tail = match[1].casefold()
        return "windows" if tail.startswith(WINDOWS_TREE) else "program_files" if tail.startswith(PROGRAM_FILES) else None

    def location(self, entry):
        """(admin_only, user_writable): from the path text only; folder permissions are never read from events.
        Administrator-only (an assumption) ONLY for a file directly in one of ADMIN_FOLDERS on the system volume, its
        path plain ASCII. Any other folder of the Windows tree: user-writable. Known user folders: user-writable.
        Anything else, Program Files included, is not known (None): in doubt, never treated as safe."""
        tail = tail_of(entry.path) if entry.path and not entry.abnormal else None
        if tail is None:
            return False, None
        if self.tree(entry) == "windows":
            raw = (DEVICE.fullmatch(entry.path) or DRIVE.fullmatch(entry.path))[1]
            return (True, False) if raw.isascii() and raw.rpartition("\\")[0].upper() in ADMIN_FOLDERS else (False, True)
        if any(p in tail + "\\" for p in USER_WRITABLE):
            return False, True
        return False, None

    def forms(self, path):
        """The path case-folded, plus its other form (drive or device) where the drive mapping knows it."""
        path = path.casefold().rstrip("\\")
        out = {path}
        if (m := DRIVE.fullmatch(path)) and self.devices and path[:2] in self.devices:
            out.add(self.devices[path[:2]] + m[1])
        elif (m := DEVICE.fullmatch(path)) and path[:m.start(1)] in self.letters:
            out.add(self.letters[path[:m.start(1)]] + m[1])
        return out

    def zone_mapped(self, zone):
        """Whether a zone's volume is known in the form App Control writes: a device path, or a mapped drive letter."""
        return zone is not None and (DEVICE.fullmatch(zone) is not None or bool(self.devices) and zone[:2].casefold() in self.devices)

    def drive_path(self, path):
        """The drive form of a device path where the mapping knows its letter, else None (the record keeps its form)."""
        m = DEVICE.fullmatch(path) if isinstance(path, str) else None
        letter = self.letters.get(path[:m.start(1)].casefold()) if m else None
        return None if letter is None else letter.upper() + m[1]

    def in_zone(self, entry, zone):
        """Inside the zone on the zone's OWN volume: the volume is compared too, through the drive mapping. A zone whose
        drive has no known device name matches nothing (ZONE_UNMAPPED in the report)."""
        if zone is None or entry.path is None or entry.abnormal or not entry.local or not self.zone_mapped(zone):
            return False  # the zone is a folder of THIS PC
        if SHORT_NAME.search(entry.path):
            return False
        zones = self.forms(zone)
        return any(p.startswith(z + "\\") for p in self.forms(entry.path) for z in zones)

    def proposal(self, entry, zone, coverage):
        """(status, rule or None, reasons). Never a path rule. coverage: (publisher, issuer) -> distinct files seen."""
        reasons = []
        admin, writable = self.location(entry)
        tree = self.tree(entry)
        if admin:
            reasons.append(ADMIN_ASSUMED)
        elif writable:
            reasons.append("in a location a normal user can write: never proposed by path")
            if tree == "windows":
                reasons.append(WINDOWS_OTHER)
        elif writable is None:
            reasons.append("folder writability not known from the path: never proposed by path")
            if tree == "program_files":
                reasons.append(PROGRAM_FILES_ASSUMED)
        if entry.abnormal:
            reasons.append("path holds characters that were escaped on recording")
        if entry.path and SHORT_NAME.search(entry.path):
            reasons.append(SHORT_TEXT)
        if entry.blocked:
            reasons.append(f"Windows blocked it {entry.blocked} time(s) (3077): an enforcing policy is active")
        if entry.policy_id != POLICY_ID:
            reasons.append("reported by " + (entry.policy_id or "an unrecorded policy") + ", which wardbook did not create")
            return "would-block", None, reasons + ["no rule proposed for another policy"]
        if self.in_zone(entry, zone):
            return "would-block", None, reasons + ["inside the proposed developer zone: see developer_zone, no file rule"]
        for note in sorted(entry.notes):
            reasons.append("flagged, not proposed by publisher: " + note)
        if entry.signature == "valid":
            enough = [k for k in sorted(entry.publishers) if coverage[k] >= MIN_PUBLISHER_FILES]
            if enough:
                pair = enough[0]
                name, issuer = entry.publishers[pair]
                if len(entry.publishers) > 1:
                    reasons.append("more than one valid certificate recorded; the first by hash is proposed")
                reasons.append(f"a publisher rule would allow everything this certificate signs: {coverage[pair]} distinct file(s) "
                               "seen; Windows verified the signature, the names are claims in the event")
                return "would-allow-with-rule", {"level": "Publisher", "publisher": name, "issuer": issuer,
                                                 "publisher_tbs": pair[0], "issuer_tbs": pair[1], "file": entry.name(),
                                                 "files_covered": coverage[pair], "min_files": MIN_PUBLISHER_FILES}, reasons
            seen = max(coverage[k] for k in entry.publishers)
            reasons.append(f"verified signature, but its certificate was seen on {seen} distinct file(s); "
                           f"a publisher rule needs at least {MIN_PUBLISHER_FILES}")
        if entry.sha256:
            if entry.signature == "invalid":
                reasons.append("signature present but invalid (verification error " + ",".join(map(str, sorted(entry.errors))) + ")")
            reasons.append("hash rule: breaks on every update of this file")
            return "would-allow-with-rule", {"level": "Hash", "sha256": entry.sha256, "file": entry.name()}, reasons
        if entry.hash_dropped:
            reasons.append("the recorded file hash was invalid and was dropped")
        reasons.append("no publisher proposal possible and no valid file hash recorded: no safe rule can be proposed")
        return "would-block", None, reasons

    def zone_candidates(self, rows):
        """Folders above build-output folders holding unsigned or unknown-signer would-block files. Suggestions only.
        None at all while the system folders cannot be recognised: a candidate could lie in Windows or Program Files."""
        if self.unrecognised:
            return [], 0
        groups = {}
        for row in rows:
            entry = self.entries[row["_key"]]
            if row["status"] != "would-block" or entry.signature == "valid" or entry.path is None or entry.abnormal:
                continue
            if self.tree(entry) is not None or entry.policy_id != POLICY_ID:  # no developer zone in Windows or Program Files
                continue
            # In the form the configuration takes ([appcontrol] developer_zone): the drive form, this PC's records
            # only, and only a folder config.validate_appcontrol accepts (never a volume root, a system or shared
            # folder, the Users folder or a whole profile).
            if not entry.local:
                continue
            shown = entry.path if DRIVE.fullmatch(entry.path) else self.drive_path(entry.path)
            if shown is None:
                continue
            parts = shown.split("\\")
            cut = next((i for i, p in enumerate(parts[:-1]) if i >= 1 and p.casefold() in BUILD_OUTPUT), None)
            if cut is None:
                continue
            folder = "\\".join(parts[:cut])
            try:
                from .config import validate_appcontrol  # late: the configuration loader is not needed to fold records
                validate_appcontrol({"developer_zone": folder}, "windows")
            except Invalid:
                continue
            stat = groups.setdefault(folder.casefold(), [folder, 0, 0])
            stat[1] += 1
            stat[2] += entry.count
        ranked = sorted(groups.values(), key=lambda g: (-g[2], g[0].casefold(), g[0]))
        return [{"folder": f, "files": n, "events": c} for f, n, c in ranked[:MAX_ZONES]], max(0, len(ranked) - MAX_ZONES)

    def row(self, entry, zone, coverage):
        """One report entry: the per-file facts (names are claims) and the proposal. _key is internal."""
        status, rule, reasons = self.proposal(entry, zone, coverage)
        admin, writable = self.location(entry)
        return {"file": clean(entry.name(), 160), "path": entry.path,
                "drive_path": None if entry.abnormal or not entry.local else self.drive_path(entry.path),
                "sha256": entry.sha256,
                "policy_id": entry.policy_id, "wardbook_policy": entry.policy_id == POLICY_ID,
                "signer_status": entry.signature, "publishers": sorted(name for name, _ in entry.publishers.values()),
                "certificates": [{"publisher_tbs": a, "issuer_tbs": b} for a, b in sorted(entry.publishers)],
                "verification_errors": sorted(entry.errors), "signature_notes": sorted(entry.notes),
                "last_caller": entry.image,
                "admin_only_folder": admin, "user_writable": writable,
                "first_seen": entry.first, "last_seen": entry.last, "first_seq": entry.first_seq,
                "days_seen": len(entry.days),  # counted up to MIN_DAYS
                "events": entry.count, "would_block_events": entry.would_block, "blocked_events": entry.blocked,
                "status": status, "proposed_rule": rule, "approved": False, "reasons": reasons,
                "_key": entry.key}

    def rows(self, zone):
        coverage = self.coverage()
        out = [self.row(entry, zone, coverage) for entry in self.entries.values()]
        # Most significant first, never alphabetical: files Windows really blocked, then would-block files with no rule
        # (the ones the owner has not reviewed), then the rest; newest first inside each group (stable sorts).
        out.sort(key=lambda r: (r["path"] or "", r["_key"]))
        out.sort(key=lambda r: r["last_seen"], reverse=True)
        out.sort(key=lambda r: (r["blocked_events"] == 0, r["status"] != "would-block"))
        return out

    def report(self, now, developer_zone=None):
        """The would-have-been-blocked report, proposed rules and every limit, as one JSON-ready object."""
        zone_checked(developer_zone)
        rows = self.rows(developer_zone)
        table, why = self.table()
        candidates, omitted = self.zone_candidates(rows)
        inside = [r for r in rows if r["wardbook_policy"] and self.in_zone(self.entries[r["_key"]], developer_zone)]
        rules, seen = [], set()
        for r in rows:
            rule = r["proposed_rule"]
            if rule is None:
                continue
            ident = (rule["level"], rule.get("publisher_tbs"), rule.get("issuer_tbs"), rule.get("sha256"))
            if ident not in seen:
                seen.add(ident)
                rules.append({**rule, "status": "proposed", "approved": False,
                              "files": sum(1 for x in rows if x["proposed_rule"] and
                                           (x["proposed_rule"]["level"], x["proposed_rule"].get("publisher_tbs"),
                                            x["proposed_rule"].get("issuer_tbs"), x["proposed_rule"].get("sha256")) == ident)})
        strip = lambda r: {k: v for k, v in r.items() if not k.startswith("_")}
        counts = {s: sum(1 for r in rows if r["status"] == s) for s in ("would-block", "would-allow-with-rule")}
        return {
            "mode": "audit", "blocks": "nothing; report only", "approval": "none; approval is the owner's, later",
            "policy": {"policy_id": POLICY_ID, "version": VERSION, "xml_sha256": policy_sha256(),
                       "last_loaded": self.loads.get(POLICY_ID)},
            "other_policies_loaded": sorted(k for k in self.loads if k != POLICY_ID),
            "generated": now.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "counts": counts, "would_block_24h": self.last_24h("would_block", now), "blocked_24h": self.last_24h("blocked", now),
            "entries": [strip(r) for r in rows[:REPORT_ENTRIES]], "entries_omitted": max(0, len(rows) - REPORT_ENTRIES),
            "entries_omitted_by_status": {st: sum(1 for r in rows[REPORT_ENTRIES:] if r["status"] == st)
                                          for st in ("would-block", "would-allow-with-rule")},
            "entries_order": "files Windows blocked, then would-block files with no rule, then the rest; newest first",
            "wardbook_files": sum(1 for r in rows if r["wardbook_policy"] and r["first_seen"] is not None),
            "proposed_rules": rules,
            "system_folders": {"recognised": self.unrecognised is None, "reason": self.unrecognised,
                               "letters_not_read": self.letters_not_read, "limits": LOOKUP_LIMITS},
            "developer_zone": {"status": "proposal only; not built, not deployed", "note": ZONE_NOTE,
                               "zone": developer_zone, "files_inside": len(inside),
                               "zone_problem": ZONE_UNMAPPED if developer_zone and not self.zone_mapped(developer_zone) else None,
                               "candidates": candidates, "candidates_omitted": omitted,
                               "applied": False},
            "limits": {**self.limits, "caps": {"entries": MAX_ENTRIES, "activity_links": MAX_ACTIVITIES,
                                               "publishers_per_file": MAX_PUBLISHERS, "other_policies": MAX_POLICIES},
                       "publisher_rule_min_files": MIN_PUBLISHER_FILES, "protected_days": MIN_DAYS,
                       "status": table, "reason": why, "see_all": SEE_ALL, "eviction_order": EVICTION_ORDER},
            "skipped": self.skipped,
            "caveats": ["path rules are never proposed; folder writability is judged from the path text only, never read "
                        "from events: administrator-only means directly in an allow-listed Windows folder (assumed); "
                        "Program Files is not known",
                        "a publisher rule is proposed only for a hashed file with a Windows-verified signature, a clean name, the "
                        f"certificate hashes and at least {MIN_PUBLISHER_FILES} distinct files with that certificate; "
                        "it would allow everything that certificate signs",
                        "publisher and issuer names are text from the event: a claim; the certificate hashes identify",
                        "when the file table is full the least-evidence unprotected file is evicted, or a new file is not "
                        "tracked when every entry is protected (counted in limits); every file: " + SEE_ALL,
                        "scripts run by Node, Python or cmd.exe are not seen by App Control",
                        "files that ran before the policy was deployed, or while the log was full, are not listed"],
        }


def zone_checked(zone):
    if zone is not None and (not isinstance(zone, str) or not (DRIVE.fullmatch(zone) or DEVICE.fullmatch(zone))):
        raise Invalid("developer zone must be an absolute drive or device path")
    return zone


def segments(root):
    """(state, generator of record lists): every retained segment in journal order, one segment in memory at a time,
    with journal.inspect's chain checks. Like Learner.advance, evidence keys are checked for duplicates within a
    segment only (journal.inspect keeps every key of the journal in memory)."""
    st = journal.State(journal.identity(root))
    bundles = sorted(root.glob("*.retired"))
    if bundles:
        from .retention import load_prefix
        load_prefix(st, bundles, False, None)
        st.keys = {}

    def read():
        for part in sorted(root.glob("*.seg")):
            if st.expired_segments and re.fullmatch(r"[0-9]{12}\.seg", part.name) and int(part.stem) <= st.expired_segments:
                continue
            journal.consume_segment(st, part, include_events=True)
            records, st.events, st.keys = st.events, [], {}
            yield records
        if st.expired_segments and st.segments == st.expired_segments:
            raise Invalid("missing live successor to the retired prefix")
    return st, read()


class Spill(Learner):
    """The Learner with no file limit: at most MAX_ENTRIES files in memory (least recently used out), the rest in the
    on-disk table `files`. Folding is the Learner's own, so every fact is the same; nothing is evicted or untracked."""

    def __init__(self, db, *args):
        super().__init__(*args)
        self.db, self.entries, self.peak = db, OrderedDict(), 0

    def keep(self, entry):
        self.entries[entry.key] = entry
        while len(self.entries) > MAX_ENTRIES:
            _, old = self.entries.popitem(last=False)
            self.db.execute("INSERT OR REPLACE INTO files VALUES (?, ?, ?)", (old.key, old.policy_id == POLICY_ID, old.dump()))
        self.peak = max(self.peak, len(self.entries))

    def find(self, key):
        entry = self.entries.get(key)
        if entry is not None:
            self.entries.move_to_end(key)
            return entry
        got = self.db.execute("SELECT data FROM files WHERE key = ?", (key,)).fetchone()
        if got is None:
            return None
        entry = Entry.load(key, got[0])
        self.keep(entry)
        return entry

    def slot(self, key, path, abnormal, sha256, policy, dropped, local=True):
        entry = self.find(key)
        if entry is None:
            entry = self.make(key, path, abnormal, sha256, policy, dropped, local)
            self.keep(entry)
        return entry

    def flush(self):
        for entry in self.entries.values():
            self.db.execute("INSERT OR REPLACE INTO files VALUES (?, ?, ?)",
                            (entry.key, entry.policy_id == POLICY_ID, entry.dump()))
        self.entries.clear()


class Coverage:
    """Learner.coverage() over the on-disk table: (publisher TBS, issuer TBS) -> distinct files of wardbook's policy."""

    def __init__(self, db):
        self.db = db

    def __getitem__(self, pair):
        return self.db.execute("SELECT COUNT(*) FROM certs WHERE ptbs = ? AND itbs = ?", pair).fetchone()[0]


def full_report(root, now, developer_zone=None, system_volume=None, devices=None, devices_problem=None):
    """Yield EVERY distinct file ever reported by an audit event (3076, 3077) in the retained journal, uncapped, as
    report entries (the capped report's per-file facts and proposals, in its order), then remove its temporary files.

    Memory is bounded: one journal segment, at most MAX_ENTRIES files and MAX_ACTIVITIES links each way, and SQLite's
    page cache (FULL_CACHE_KIB). Everything else is in an SQLite database in a new temporary folder (tempfile: the
    current user's temp directory, created private to the user), removed when the generator ends or is closed.
    Disk use grows with the number of distinct files. Proposals count publisher coverage over every file."""
    zone_checked(developer_zone)
    folder = tempfile.TemporaryDirectory(prefix="wardbook-appcontrol-")
    db = reader = None
    try:
        db = sqlite3.connect(os.path.join(folder.name, "files.sqlite"), isolation_level=None)
        reader = db.cursor()
        for pragma in ("journal_mode = OFF", "synchronous = OFF", "temp_store = FILE", f"cache_size = -{FULL_CACHE_KIB}"):
            db.execute("PRAGMA " + pragma)
        db.execute("CREATE TABLE files (key BLOB PRIMARY KEY, ours INTEGER NOT NULL, data BLOB NOT NULL)")
        db.execute("CREATE TABLE certs (key BLOB NOT NULL, ptbs TEXT NOT NULL, itbs TEXT NOT NULL)")
        db.execute("CREATE TABLE out (blocked0 INTEGER, ruled INTEGER, last TEXT, path TEXT, key BLOB, row BLOB)")
        db.execute("BEGIN")
        st, parts = segments(root)
        learner = Spill(db, st.identity, st.expired_sequence, now.timestamp, system_volume, devices, devices_problem)
        for records in parts:
            for record in records:
                learner.add(record)
        learner.flush()
        for key, data in reader.execute("SELECT key, data FROM files WHERE ours = 1"):
            for pair in Entry.load(key, data).publishers:
                db.execute("INSERT INTO certs VALUES (?, ?, ?)", (key, *pair))
        db.execute("CREATE INDEX certs_pair ON certs (ptbs, itbs)")
        coverage = Coverage(db)
        for key, data in reader.execute("SELECT key, data FROM files"):
            row = learner.row(Entry.load(key, data), developer_zone, coverage)
            del row["_key"]
            db.execute("INSERT INTO out VALUES (?, ?, ?, ?, ?, ?)",
                       (row["blocked_events"] == 0, row["status"] != "would-block", row["last_seen"] or "",
                        row["path"] or "", key, canonical(row)))
        db.execute("COMMIT")
        # The order of Learner.rows: blocked first, then would-block, then the rest; newest first; then path and key.
        for (data,) in reader.execute("SELECT row FROM out ORDER BY blocked0, ruled, last DESC, path, key"):
            yield parse(data)
    finally:
        if reader is not None:
            reader.close()  # an unfinished statement would keep the file open past db.close() (Windows cannot delete it)
        if db is not None:
            db.close()
        folder.cleanup()


PANEL_UNRECOGNISED = "System folders could not be recognised: no file judged in Windows or Program Files, no zone candidate."


def shown_path(row):
    """The path for the owner: the drive form first where the mapping knows it, then the form the event recorded (the
    record itself is never rewritten)."""
    if row["path"] is None:
        return "(file not recorded)"
    return row["path"] if not row.get("drive_path") else f"{row['drive_path']} (recorded as {row['path']})"


def panel_paths(row):
    """The panel's path fields of one entry, apart (the page composes "X (recorded as Y)" itself and never parses it):
    path, the drive form where the mapping knows it, else the form the event recorded; recorded_path, the recorded
    form when path is the drive form, else None."""
    if row["path"] is None:
        return {"path": "(file not recorded)", "recorded_path": None}
    if row.get("drive_path"):
        return {"path": clean(row["drive_path"], 300), "recorded_path": clean(row["path"], 300)}
    return {"path": clean(row["path"], 300), "recorded_path": None}


def programs_app_control(learner, now, active=None):
    """The snapshot's programs.app_control block (panel/SNAPSHOT.md), exactly. Never mode "enforced": this version
    cannot enforce. active: True or False when the writer read the policy state (windows_controls.read), None when it
    did not; then the mode is inferred from the last policy-load event (3099) and mode_note says so. Each entry also
    carries the contract's optional proposal, publisher, issuer, verified, flags and status, and the block omitted."""
    report = learner.report(now)
    loaded = report["policy"]["last_loaded"]
    if active is None:
        mode = "audit" if loaded else "off"
        how = ("inferred from the last load event (3099) of wardbook's audit policy; not read from Windows" if loaded
               else "no load event of wardbook's audit policy recorded; policy state not read from Windows")
    elif active is True or active is False:
        mode = "audit" if active else "off"
        how = "read from Windows"
    else:
        raise Invalid("active must be True, False or None")
    PANEL_PENDING = PANEL_ALLOW = 24  # the snapshot contract's list maxima
    folders = [c["folder"].casefold() + "\\" for c in report["developer_zone"]["candidates"]]
    plain = lambda value: value is None or all(" " <= c <= "~" for c in value)

    def details(r):
        """The contract's optional fields of one report entry (panel/SNAPSHOT.md, "Mapping from the producers")."""
        rule = r["proposed_rule"]
        publisher = rule["publisher"] if rule and rule["level"] == "Publisher" else (r["publishers"][0] if r["publishers"] else None)
        issuer = rule["issuer"] if rule and rule["level"] == "Publisher" else None
        marks = (("user_writable", r["user_writable"] is True), ("folder_unknown", r["user_writable"] is None),
                 ("non_ascii", not all(plain(v) for v in (r["path"], *r["publishers"], issuer))),
                 ("escaped", any("escaped on recording" in x for x in r["reasons"])), ("no_hash", r["sha256"] is None),
                 ("unsigned", r["signer_status"] == "not_signed"), ("signature_invalid", r["signer_status"] == "invalid"),
                 ("signer_unknown", r["signer_status"] == "unknown"), ("blocked_by_windows", r["blocked_events"] > 0),
                 ("developer_zone_candidate", r["path"] is not None and
                  (r["drive_path"] or r["path"]).casefold().startswith(tuple(folders))))
        flags = [flag for flag, present in marks if present]
        if r["status"] == "would-allow-with-rule":
            status = "needs_review" if set(flags) - {"folder_unknown", "developer_zone_candidate"} else "proposed"
        else:
            status = "excluded" if any("inside the proposed developer zone" in x for x in r["reasons"]) else "no_rule"
        return {"proposal": {"Publisher": "publisher", "Hash": "hash"}[rule["level"]] if rule else None,
                "publisher": None if publisher is None else clean(publisher, 160),
                "issuer": None if issuer is None else clean(issuer, 160),
                "verified": r["signer_status"] == "valid", "flags": flags, "status": status}
    pending, by_hash = [], {}
    for r in report["entries"]:  # already ordered: blocked first, then would-block without a rule, newest first
        if r["first_seen"] is None or not r["wardbook_policy"]:
            continue
        signer = r["publishers"][0] if r["publishers"] else None
        extra = details(r)
        if r["sha256"]:
            by_hash.setdefault(r["sha256"], (r, extra))
        pending.append({
            "program": clean(r["file"], 160), **panel_paths(r),
            "signer": None if signer is None else clean(signer, 160), "signer_status": r["signer_status"],
            "hash": r["sha256"], "first_seen": stamp(r["first_seen"]), "runs": min(r["events"], 1000000000),
            "seq": r["first_seq"] if r["first_seq"] and 1 <= r["first_seq"] <= 9007199254740991 else None, **extra})
    allow = []
    for rule in report["proposed_rules"]:
        if rule["level"] == "Publisher":
            allow.append({"rule": "publisher", "subject": clean(rule["publisher"], 160),
                          "scope": clean("issuer " + (rule["issuer"] or "not recorded") + f"; certificate {rule['publisher_tbs'][:16]}; "
                                         f"covers {rule['files_covered']} files seen; proposed, not approved", 300),
                          "added": None, "approval": None, "path": None, "sha256": None,
                          "publisher": clean(rule["publisher"], 160),
                          "issuer": None if rule["issuer"] is None else clean(rule["issuer"], 160), "verified": True,
                          "files": min(rule["files_covered"], 1000000000), "flags": [], "status": "proposed"})
        else:
            # The first entry with that hash; one beyond the report's entry limit is found in the learner's full rows.
            if rule["sha256"] not in by_hash:
                for x in learner.rows(None):
                    if x["sha256"] and x["sha256"] not in by_hash:
                        by_hash[x["sha256"]] = (x, details(x))
            entry, extra = by_hash[rule["sha256"]]
            allow.append({"rule": "hash", "subject": clean(rule["file"], 160),
                          "scope": "sha256 " + rule["sha256"] + "; proposed, not approved", "added": None, "approval": None,
                          **(panel_paths(entry) if entry["path"] is not None else {"path": None, "recorded_path": None}),
                          "sha256": rule["sha256"],
                          "publisher": extra["publisher"], "issuer": None, "verified": extra["verified"],
                          "files": min(rule["files"], 1000000000), "flags": extra["flags"], "status": extra["status"]})
    c, lim = report["counts"], learner.limits
    omitted = {"pending": max(0, report["wardbook_files"] - len(pending[:PANEL_PENDING])),
               "allow_list": max(0, len(allow) - PANEL_ALLOW), "evicted": lim["entries_evicted"],
               "untracked": lim["entries_untracked"]}
    note = (f"{c['would-allow-with-rule']} files have a proposed rule, {c['would-block']} none. Not shown: "
            f"{omitted['pending']} files, {omitted['allow_list']} rules. Evicted {lim['entries_evicted']}, "
            f"untracked {lim['entries_untracked']}. {NOTE} Mode {how}.")
    # What the paths rest on, first (the note is cut at 300): letters whose device name was not read keep their
    # recorded \Device\ form, and the system folders are judged only with the system drive known in both forms.
    unread = report["system_folders"]["letters_not_read"]
    if unread:
        note = f"Drive letters not read: {', '.join(unread)}; their files keep the recorded device path. " + note
    if not report["system_folders"]["recognised"]:
        note = PANEL_UNRECOGNISED + " " + note
    reason = report["limits"]["reason"]  # partial or degraded file table: how many, and the command that lists them all
    if reason is not None and len(reason) > 300:
        raise Invalid("App Control table reason exceeds the panel's 300 characters")
    return {"status": "collected", "reason": reason, "mode": mode, "mode_note": clean(note, 300),
            "policy": clean(f"wardbook audit policy {POLICY_ID} version {VERSION}", 160),
            "digest": report["policy"]["xml_sha256"] if mode == "audit" else None,
            "applied": stamp(loaded) if mode == "audit" and loaded else None,
            "blocked_24h": min(report["blocked_24h"], 1000000000),
            "would_block_24h": min(report["would_block_24h"], 1000000000),
            "pending": pending[:PANEL_PENDING], "allow_list": allow[:PANEL_ALLOW],
            "omitted": {k: min(v, 1000000000) for k, v in omitted.items()}}
