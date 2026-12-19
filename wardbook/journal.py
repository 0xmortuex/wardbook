"""Immutable batch segments. One rename publishes the entire durable batch."""
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import threading
import time
import uuid

from .codec import Invalid, canonical, parse, sha, sync_dir, utc_now
from .codec import publish_new as publish  # Segments and orphans are never replaced.

DOMAIN = b"wardbook.audit.v1\x00"
ZERO = bytes(32)
MAX_PAYLOAD = 2 * 1024 * 1024
MAX_BATCH = 128
META = "identity.json"
QUEUE_SECONDS = 600  # how long an append waits behind other threads of this process: well above one full read


def new_id():
    return str(uuid.uuid4())


def init(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    init_files(root)


def init_files(root):
    """Initialize a newly created private directory using exclusive file creation."""
    with (root / META).open("xb") as out:
        out.write(canonical({"installation": new_id(), "stream": new_id(), "version": 1}))
        out.flush()
        os.fsync(out.fileno())
    (root / "writer.lock").touch(exist_ok=False)
    sync_dir(root)


# Folders inside a journal. A journal is shared by the service and by the commands an administrator runs on it, so a
# folder in it must be private to both, as the journal's own segments are. Mode 0o700 says that everywhere but on
# Windows. There it depends on the Python release. Observed on Windows 11 with CPython 3.10.20, 3.11.15 (both
# python-build-standalone builds), 3.12.10, 3.14.3 and 3.14.4: a folder made with mode 0o700 (os.mkdir, Path.mkdir,
# tempfile.mkdtemp, tempfile.TemporaryDirectory) does not take its parent's access list but the protected list
# D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW): SYSTEM, Administrators and the folder's owner, inherited by
# everything made in it and kept when the folder is renamed. This is the fix for CVE-2024-4030 (gh-118486). From
# memory, not checked here: it is in 3.12.4 and later, in 3.13, and in the source-only releases 3.11.10 and later, so
# the last Windows installer of 3.11 from python.org (3.11.9) does not have it, and there a folder made with mode
# 0o700 inherits its parent's list like any other. Made with any other mode, or with none, a folder inherits its
# parent's list (all the versions above), as os.mkdir's documentation describes. Under the installer's journal rule
# (SYSTEM and Administrators full control, NT SERVICE\WardbookAudit modify) the protected list leaves the service
# out: a folder an administrator's command made was closed to the service, and so was a file an administrator wrote
# into a folder the service had made. The first was seen on scratch folders, with a second, restricted token of the
# same account in the service's place: access denied in the 0o700 folder, granted in the plain one. Both were computed
# for the service's own SID with AuthzAccessCheck. Neither has been seen in a real installation yet.
def subfolder(path, *, exist_ok=False):
    """Make one folder that belongs to a journal (a state folder, a staged pack), private to wardbook.

    Elsewhere than on Windows: mode 0o700, as before. On Windows: made without a mode, so it takes what a folder made
    in the journal inherits from it. Under the installer's rule, and in a journal init() made on a Python that gives
    mode 0o700 its own list (above), that is what the journal's segments carry too, because those roots hold only
    entries that files and folders both inherit: under the installer's rule SYSTEM, Administrators and the service; in
    a journal init() made, SYSTEM, Administrators and each object's owner. A root made any other way holds what its own
    parent passes down, and there a folder can inherit entries a file does not: in a root made by hand under
    C:\\ProgramData, Users have an entry to create files and folders that folders inherit and files do not, so a folder
    made here is open to them and the segments are not (made with mode 0o700 it was private). The service registration
    refuses such a root: it refuses a journal folder with any entry, inherited or not, that opens it to anyone but
    SYSTEM, Administrators and the service. A folder that exists is left as it is."""
    if os.name == "nt":
        path.mkdir(exist_ok=exist_ok)
    else:
        path.mkdir(mode=0o700, exist_ok=exist_ok)


@contextmanager
def workspace(root, prefix):
    """A temporary folder in a journal for what is then renamed into the journal (a retired pack, restored segments):
    a rename keeps the access list an object was made with. Yields its name, as tempfile.TemporaryDirectory does, and
    removes it with what is left in it. A failed removal is never silent: it is raised, or, when the block raised,
    attached to the block's exception as a note, and the block's exception propagates.

    Elsewhere than on Windows it is tempfile.TemporaryDirectory, as before. On Windows tempfile makes its folders with
    mode 0o700 (above), so the folder is made here, without a mode: what is made in it carries the journal's list.
    A workspace that is gone when it is removed is a failed removal here (FileNotFoundError), where TemporaryDirectory
    says nothing: no caller removes or renames the workspace itself, only what is in it, so something else did."""
    if os.name != "nt":
        with tempfile.TemporaryDirectory(prefix=prefix, dir=root) as name:
            yield name
        return
    path = Path(root) / (prefix + new_id())
    path.mkdir()
    failure = None
    try:
        yield str(path)
    except BaseException as error:
        failure = error
        raise
    finally:
        # The block's exception stays the one that propagates; a removal failure is attached to it, never lost.
        try:
            shutil.rmtree(path)
        except Exception as cleanup:
            if failure is None:
                raise
            failure.add_note(f"removal of the workspace {path} also failed: {cleanup!r}")


def _lock(handle, acquire):
    handle.seek(0)
    if sys.platform == "win32":
        import msvcrt
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK if acquire else msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB if acquire else fcntl.LOCK_UN)


@contextmanager
def writer(root, *, timeout=0, create=False):
    """Exclusive writer lock. With create, a missing lock file is recreated; yields whether it was."""
    path = root / "writer.lock"
    deadline = time.monotonic() + timeout
    created = False
    while True:
        try:
            lock = path.open("r+b")
        except FileNotFoundError:
            if not create:
                raise
            try:
                lock = path.open("xb")
            except FileExistsError:
                continue
            created = True
        locked = False
        try:
            while True:
                try:
                    _lock(lock, True)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise Invalid("journal writer busy") from None
                    time.sleep(0.05)
            # A lock file deleted or replaced (possible on POSIX) no longer excludes other writers.
            try:
                same = os.path.samestat(os.fstat(lock.fileno()), os.stat(path))
            except FileNotFoundError:
                same = False
            if not same:
                raise Invalid("writer.lock no longer refers to the locked file; refusing to write")
            yield created
            return
        finally:
            if locked:
                _lock(lock, False)
            lock.close()


def frame(previous, payload):
    data = canonical(payload)
    if not 1 <= len(data) <= MAX_PAYLOAD:
        raise Invalid("frame length out of bounds")
    length = len(data).to_bytes(8, "big")
    digest = hashlib.sha256(DOMAIN + previous + length + data).digest()
    return length + previous + data + digest, digest


@dataclass
class State:
    identity: dict
    sequence: int = 0
    digest: bytes = ZERO
    segments: int = 0
    keys: dict = field(default_factory=dict)
    events: list = field(default_factory=list)
    prefix: dict = field(default_factory=dict)
    expired_segments: int = 0
    expired_sequence: int = 0


def identity(root):
    raw = (root / META).read_bytes()
    doc = parse(raw)
    if not isinstance(doc, dict) or set(doc) != {"stream", "installation", "version"} or doc["version"] != 1:
        raise Invalid("invalid journal identity")
    for name in ("stream", "installation"):
        if not isinstance(doc[name], str) or str(uuid.UUID(doc[name])) != doc[name]:
            raise Invalid("invalid journal UUID")
    return doc


def evidence_hash(event):
    value = {k: v for k, v in event.items() if k != "config"}
    if value.get("source") == "dpkg" and value.get("capture") in {"live-dpkg-log", "saved-dpkg-log"}:
        value["capture"] = "native-dpkg-log"
    if value.get("source") == "auditd" and value.get("capture") in {"saved-auditd", "live-auditd"}:
        value["capture"] = "native-auditd"
    if value.get("source") in {"security", "sysmon", "msi", "defender", "appx", "codeintegrity", "powershell", "powershellcore"} and value.get("capture") in {
        "saved-windows-xml", "live-windows-channel", "saved-windows-evtx"
    }:
        value["capture"] = "native-windows-event"
    return sha(canonical(value))


def consume_segment(st, part, *, include_events=False, checkpoint=None, visit=None):
    st.segments += 1
    if part.name != f"{st.segments:012}.seg" or not regular(part):
        raise Invalid("missing or unexpected segment")
    sealed = False
    start = st.sequence
    with part.open("rb") as src:
        while length := src.read(8):
            size = int.from_bytes(length, "big")
            if sealed or len(length) != 8 or not 1 <= size <= MAX_PAYLOAD:
                raise Invalid("invalid length or data beyond seal")
            prev, data, digest = src.read(32), src.read(size), src.read(32)
            expected = hashlib.sha256(DOMAIN + prev + length + data).digest()
            if len(data) != size or prev != st.digest or expected != digest:
                raise Invalid("broken journal chain")
            rec = parse(data)
            if not isinstance(rec, dict) or canonical(rec) != data:
                raise Invalid("noncanonical journal record")
            if any(rec.get(k) != v for k, v in st.identity.items()) or rec.get("seq") != str(st.sequence + 1) or rec.get("segment") != part.name:
                raise Invalid("record identity or position mismatch")
            st.sequence += 1
            st.digest = digest
            if checkpoint is not None and checkpoint.get("sequence") == str(st.sequence):
                st.prefix[st.sequence] = digest.hex()
            if rec.get("kind") == "seal":
                sealed = True
                if st.sequence == start + 1 or rec.get("records") != st.sequence - start - 1:
                    raise Invalid("invalid segment seal")
            elif rec.get("kind") == "event":
                ev = rec.get("evidence")
                if not isinstance(ev, dict) or not re.fullmatch(r"[a-f0-9]{64}", str(ev.get("key", ""))) or ev["key"] in st.keys:
                    raise Invalid("invalid or duplicate evidence key")
                st.keys[ev["key"]] = evidence_hash(ev)
                if include_events:
                    st.events.append(rec)
            else:
                raise Invalid("invalid frame kind")
            if visit is not None:
                visit(rec, prev, data, digest)
    if not sealed:
        raise Invalid("unsealed committed segment; preserve evidence")


def inspect(root, *, include_events=False, checkpoint=None, successor=None, consumer=None):
    """Verify the whole journal and return its State. With include_events the records are in State.events, or, with
    consumer, are handed over one verified segment at a time and not kept. consumer(state) is called once per attempt,
    after the identity and the retired prefix are verified, and returns the function that takes each record: it must
    start from nothing each time. What it gathered is valid only if this returns: an exception means the chain did
    not verify."""
    # A retention transaction publishes its signed index before unlinking hot copies.
    # If it publishes during enumeration, retry against the new layout.
    for attempt in range(3):
        bundles = sorted(root.glob("*.retired"))
        try:
            return _inspect(root, bundles, include_events, checkpoint, successor, consumer)
        except (FileNotFoundError, Invalid):
            if attempt == 2 or bundles == sorted(root.glob("*.retired")):
                raise


def newest(root, match):
    """The newest record match(record) accepts, or None: one full verified read that keeps one record."""
    found = None

    def consumer(_):
        nonlocal found
        found = None

        def take(record):
            nonlocal found
            if match(record):
                found = record
        return take
    inspect(root, include_events=True, consumer=consumer)
    return found


def expired(st, name):
    """Whether a segment name lies in the retired prefix (a hot copy retention has not removed yet)."""
    return bool(st.expired_segments and re.fullmatch(r"[0-9]{12}\.seg", name) and int(name[:12]) <= st.expired_segments)


def _inspect(root, bundles, include_events, checkpoint, successor, consumer):
    st = State(identity(root))
    if bundles:
        from .retention import load_prefix
        load_prefix(st, bundles, include_events, checkpoint)
    take = consumer(st) if consumer else None

    def deliver():
        if take:
            records, st.events = st.events, []
            for record in records:
                take(record)
    deliver()  # shortcut: the operational rows of a retired prefix are held at once; stream read_index if they grow
    for part in sorted(root.glob("*.seg")):
        if expired(st, part.name):
            continue
        consume_segment(st, part, include_events=include_events, checkpoint=checkpoint)
        deliver()
    if st.expired_segments and st.segments == st.expired_segments:
        raise Invalid("missing live successor to the retired prefix")
    if successor is not None:
        consume_segment(st, successor, include_events=include_events, checkpoint=checkpoint)
        deliver()
    if checkpoint is not None:
        if any(checkpoint.get(k) != st.identity[k] for k in ("installation", "stream")):
            raise Invalid("checkpoint belongs to another stream")
        seq = str(checkpoint.get("sequence", ""))
        if not re.fullmatch(r"[1-9][0-9]{0,19}", seq) or st.prefix.get(int(seq)) != checkpoint.get("digest") or not checkpoint.get("digest"):
            raise Invalid("trusted checkpoint absent or inconsistent")
    return st


def commit(root, state, events):
    name = f"{state.segments + 1:012}.seg"
    dest = root / name
    if dest.exists():
        raise Invalid("segment already exists")
    pending = root / (new_id() + ".pending")
    digest, seq = state.digest, state.sequence
    with pending.open("xb") as out:
        def emit(fields):
            nonlocal digest, seq
            seq += 1
            payload = {**state.identity, "seq": str(seq), "segment": name,
                       "ingested": utc_now(), **fields}
            raw, digest = frame(digest, payload)
            out.write(raw)
        for event in events:
            emit({"kind": "event", "evidence": event})
        emit({"kind": "seal", "records": len(events)})
        out.flush()
        os.fsync(out.fileno())
    try:
        publish(pending, dest)
    except FileExistsError:
        raise Invalid("segment already exists; staged batch left for recovery") from None
    state.segments += 1
    state.sequence, state.digest = seq, digest


def regular(path):
    info = path.lstat()
    return stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400


def journal_health(ident, action, record, fields):
    return {"key": sha(canonical(ident)), "class": "health", "action": action, "source": "journal",
            "record": record, "occurred": None, "basis": "observed", "fields": {"state": "degraded", **fields}}


def unexpected(path, reason):
    # Left in place and recorded once per distinct entry; never part of the chain.
    raw = os.fsencode(path.name)
    shown = raw.decode("utf-8", "backslashreplace")
    return journal_health(["unexpected-journal-entry-v1", raw.hex(), reason], "journal_entry_unexpected",
                          shown, {"reason": reason, "entry": shown})


def recover(root, state, notes, names):
    """names: the entries of the folder, read under the writer lock (listing)."""
    notes = list(notes)
    orphans = {root / name for name in names if fold(name).endswith(".orphan")}
    for pending in sorted(root / name for name in names if fold(name).endswith(".pending")):
        dest = pending.with_suffix(".orphan")
        if not re.fullmatch(r"[0-9a-f-]{36}\.pending", pending.name) or not regular(pending):
            notes.append(unexpected(pending, "unexpected pending entry left in place"))
        elif os.path.lexists(dest):
            notes.append(unexpected(pending, "pending batch collides with an existing orphan; left in place"))
        else:
            publish(pending, dest)
            orphans.add(dest)
    for orphan in sorted(orphans):
        if not regular(orphan):
            notes.append(unexpected(orphan, "orphan entry is not a regular file; left in place"))
            continue
        ident = ["staged-batch-recovery", orphan.name]
        if sha(canonical(ident)) in state.keys:
            continue
        with orphan.open("rb") as src:
            digest = hashlib.file_digest(src, "sha256").hexdigest()
        notes.append(journal_health(ident, "staged_batch_recovered", orphan.name,
                                    {"sha256": digest, "bytes": str(orphan.stat().st_size)}))
    notes = [note for note in notes if note["key"] not in state.keys]
    for i in range(0, len(notes), MAX_BATCH):
        commit(root, state, notes[i:i + MAX_BATCH])
        state.keys.update((note["key"], evidence_hash(note)) for note in notes[i:i + MAX_BATCH])


def bounded(value):
    try:
        return value if isinstance(value, str) and len(value) <= 128 and canonical(value) else None
    except Invalid:
        return None


def stable(value):
    """Deterministic bytes for input with no canonical JSON form: tag, 8-byte big-endian length, body.
    Object entries are sorted by their encoding; strings are UTF-8 with surrogates passed through; any
    other value is its type name and repr (stable for JSON-like scalars, not for objects whose repr is not).
    The NUL bytes in the length never occur in canonical JSON, so the two forms cannot coincide."""
    if isinstance(value, dict):
        tag, body = b"d", b"".join(sorted(stable(k) + stable(v) for k, v in value.items()))
    elif isinstance(value, (list, tuple)):
        tag, body = b"l", b"".join(map(stable, value))
    elif isinstance(value, str):
        tag, body = b"s", value.encode("utf-8", "surrogatepass")
    else:
        kind = type(value)
        tag, body = b"v", f"{kind.__module__}.{kind.__qualname__}:{value!r}".encode("utf-8", "backslashreplace")
    return tag + len(body).to_bytes(8, "big") + body


def rejection(ev, reason, data=None):
    """Explicit gap entry standing in for an event that cannot be recorded. Identical input replays as a duplicate."""
    key = bounded(ev.get("key")) if isinstance(ev, dict) else None
    source = bounded(ev.get("source")) if isinstance(ev, dict) else None
    form = "canonical-json"
    if data is None:
        try:
            data = canonical(ev)
        except Invalid:
            data, form = stable(ev), "wardbook-stable-v1"
    digest = sha(data)
    return journal_health(["event-rejected-v1", reason, key, digest], "event_rejected", key, {
        "reason": reason, "key": key, "source": source, "sha256": digest, "bytes": str(len(data)), "digest_of": form})


COLLISION = "source identity reused with different evidence; check source epoch"


def screen(state, ev, position):
    """Validate one event before anything is written. Returns ([(entry, evidence hash)], outcome) where outcome
    is accepted, conflict (event kept under a derived key, followed by its health note) or rejected."""
    if not isinstance(ev, dict) or not isinstance(ev.get("key"), str) or not re.fullmatch(r"[a-f0-9]{64}", ev["key"]):
        entry = rejection(ev, "invalid event key")
        return [(entry, evidence_hash(entry))], "rejected"
    try:
        data = canonical(ev)
    except Invalid:
        entry = rejection(ev, "evidence is not canonical JSON")
        return [(entry, evidence_hash(entry))], "rejected"
    value = evidence_hash(ev)
    # A key already holding different evidence keeps both: the newcomer moves to a key derived from the
    # occupied key and its own evidence hash, so a replay lands on the same derived key as a duplicate.
    entry, mark = ev, {"original_key": ev["key"], "reason": COLLISION}
    if "conflict" in ev:
        mark["replaced"] = ev["conflict"]
    while entry["key"] in state.keys and state.keys[entry["key"]] != evidence_hash(entry):
        entry = {**ev, "key": sha(canonical(["conflicting-evidence-v1", entry["key"], value])), "conflict": mark}
    # Exact frame payload size: field lengths are fixed by the position the event would take.
    frame_fields = {**state.identity, "seq": str(state.sequence + position + 1),
                    "segment": f"{state.segments + 1:012}.seg", "ingested": utc_now(), "kind": "event", "evidence": None}
    if len(canonical(frame_fields)) - len(b"null") + len(canonical(entry)) > MAX_PAYLOAD:
        entry = rejection(ev, "evidence too large for a journal frame", data)
        return [(entry, evidence_hash(entry))], "rejected"
    if entry is ev:
        return [(ev, value)], "accepted"
    note = journal_health(["evidence-conflict-v1", ev["key"], value], "evidence_conflict", ev["key"], {
        "reason": COLLISION, "key": ev["key"], "stored_as": entry["key"], "source": bounded(ev.get("source")),
        "sha256": sha(data), "bytes": str(len(data))})
    return [(entry, evidence_hash(entry)), (note, evidence_hash(note))], "conflict"


# An append needs the verified state of the whole journal: the chain tip and every key. Each process keeps the last one
# per journal, with what the folder's listing said of each segment it was read from, so that an append re-reads only
# what is new. The listing is one pass over the directory (measured on NTFS: 47 ms at 20,000 segments, where a stat of
# each file took 274 ms), and for a segment published by rename it agrees with the file. It does not show an edit that
# restores size and modification time, nor, on Windows, one made through another hard link or a handle still open.
# Those are found by the next full read (the panel's periodic chain verify, or a restart), no longer by every append.
fold = str.lower if os.name == "nt" else str  # as Path.glob compares names


def seen(info):
    return stat.S_IFMT(info.st_mode), getattr(info, "st_file_attributes", 0) & 0x400, info.st_size, info.st_mtime_ns


def listing(root):
    """{name: what the listing says of it} for the segments, retired packs, pending and orphan files of a journal."""
    with os.scandir(root) as entries:
        return {e.name: seen(e.stat(follow_symlinks=False)) for e in entries
                if fold(e.name).endswith((".seg", ".retired", ".pending", ".orphan"))}


def packs(root, names):
    """{retired pack: what the listing says of each file in it}."""
    found = {}
    for name in names:
        if fold(name).endswith(".retired"):
            found[name] = names[name][:2]
            if found[name] == (stat.S_IFDIR, 0):
                with os.scandir(root / name) as entries:
                    found[name] = {e.name: seen(e.stat(follow_symlinks=False)) for e in entries}
    return found


@dataclass
class View:
    """A verified State and the folder it was read from."""
    state: State
    files: dict  # live segment -> seen()
    packs: dict


class Held:
    """What this process keeps of one journal. view is None while an append is using it and after one that failed."""
    def __init__(self):
        self.lock, self.view = threading.Lock(), None


HELD = {}  # real path of a journal -> Held


def current(root, view):
    """(View of the folder as it is now, its listing): the given one plus the segments other processes added, when the
    folder still holds what it was read from; otherwise from a full read. view is used up."""
    names = listing(root)  # Before any read: a change made during the read then shows as a difference next time.
    live = lambda st: {n: s for n, s in names.items() if fold(n).endswith(".seg") and not expired(st, n)}  # noqa: E731
    held = packs(root, names)
    if view is not None:
        st, files = view.state, live(view.state)
        try:
            if (identity(root) == st.identity and held == view.packs
                    and all(files.get(name) == info for name, info in view.files.items())):
                for name in sorted(files.keys() - view.files.keys()):
                    consume_segment(st, root / name)
                return View(st, files, held), names
        except (OSError, Invalid):
            pass  # The full read decides, and raises what it finds.
    st = inspect(root)
    return View(st, live(st), held), names


def append(root, events, *, completed_key=None, wait=QUEUE_SECONDS):
    """Commit events in order, each key once. Threads of this process queue for up to wait seconds; another process
    holding the writer lock is waited for 3 seconds. After the first call in a process the cost does not include
    re-reading the journal (see above)."""
    held = HELD.setdefault(os.path.realpath(root), Held())
    if not held.lock.acquire(timeout=wait):
        raise Invalid("journal writer busy")
    try:
        if held.view is None:
            try:  # The long first read is made before the writer lock is taken, so other processes are not refused.
                held.view, _ = current(root, None)
            except FileNotFoundError:
                pass  # Decided under the lock.
        with writer(root, timeout=3, create=True) as recreated:
            view, held.view = held.view, None  # Kept again only after every commit succeeded: never ahead of the disk.
            view, names = current(root, view)
            first = view.state.segments + 1
            result = _append(root, view.state, names, events, completed_key, recreated)
            try:
                for n in range(first, view.state.segments + 1):
                    view.files[f"{n:012}.seg"] = seen((root / f"{n:012}.seg").lstat())
            except OSError:
                return result  # Committed, but gone or unreadable already: the next append reads in full and says so.
            held.view = view
            return result
    finally:
        held.lock.release()


def _append(root, state, names, events, completed_key, recreated):
    accepted = duplicates = rejected = conflicts = 0
    notes = [journal_health(["writer-lock-recreated", new_id()], "writer_lock_recreated", "writer.lock",
                            {"reason": "writer.lock was missing and has been recreated"})] if recreated else []
    recover(root, state, notes, names)
    if completed_key is not None and completed_key in state.keys:
        return {"accepted": 0, "duplicates": 0, "rejected": 0, "conflicts": 0, "already_completed": True,
                "sequence": str(state.sequence), "digest": state.digest.hex()}
    batch = []
    batch_bytes = 0
    batch_day = utc_now()[:10]
    for ev in events:
        entries, outcome = screen(state, ev, len(batch))
        rejected += outcome == "rejected"
        if entries[0][0]["key"] in state.keys:
            duplicates += outcome != "rejected"
        else:
            accepted += outcome != "rejected"
            conflicts += outcome == "conflict"
        for entry, value in entries:
            if entry["key"] in state.keys:
                continue
            # Reserve 1 KiB per frame and for the seal, covering identity, timestamps and framing.
            estimate = len(canonical(entry)) + 1024
            today = utc_now()[:10]
            if batch and (batch_bytes + estimate + 1024 > 128 * 1024**2 or today != batch_day):
                commit(root, state, batch)
                batch, batch_bytes = [], 0
            batch_day = today
            batch_bytes += estimate
            batch.append(entry)
            state.keys[entry["key"]] = value
            if len(batch) == MAX_BATCH:
                commit(root, state, batch)
                batch, batch_bytes = [], 0
    if batch:
        commit(root, state, batch)
    return {"accepted": accepted, "duplicates": duplicates, "rejected": rejected, "conflicts": conflicts,
            "sequence": str(state.sequence), "digest": state.digest.hex()}
