"""Signed expiry of checkpointed journal prefixes and recovery from independent custody."""
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile

from . import config, custody, journal
from .codec import Invalid, canonical, parse, publish_new, sha, sync_dir, timestamp, utc_now

NAMESPACE = "wardbook-retention-v1"
MANIFEST = "manifest.json"
INDEX = "continuity.bin"
ATTACHMENTS = (MANIFEST, MANIFEST + ".sig", "checkpoint.json", "checkpoint.json.sig")
MAX_SEGMENTS = 128
MIN_DAYS = 30


def trust():
    if os.name != "nt":
        path = Path("/etc/wardbook/trust")
        for p in (path, *path.parents):
            directory(p)
            st = p.lstat()
            if st.st_uid != 0 or st.st_mode & 0o022:
                raise Invalid("retention trust directory must be protected by root")
        for name in ("checkpoint_allowed_signers", "retention_allowed_signers"):
            file = path / name
            st = file.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                raise Invalid("retention signers must be regular root-protected files")
        return path
    import ctypes
    from .control import protected
    buf = ctypes.create_unicode_buffer(260)
    # CSIDL_PROGRAM_FILES, independent of environment variables and the inspected journal.
    if ctypes.windll.shell32.SHGetFolderPathW(None, 38, None, 0, buf) != 0:
        raise Invalid("cannot locate system retention trust directory")
    path = Path(buf.value) / "Wardbook/trust"
    protected(path)
    for name in ("checkpoint_allowed_signers", "retention_allowed_signers"):
        protected(path / name)
    return path


def directory(path):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
        raise Invalid("expected a plain retention directory")


def move_directory(source, destination):
    if destination.exists():
        raise Invalid("retention destination already exists")
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        move = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
        move.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        move.restype = wintypes.BOOL
        if not move(str(source.absolute()), str(destination.absolute()), 8):
            raise ctypes.WinError(ctypes.get_last_error())
    else:
        source.rename(destination)
        sync_dir(destination.parent)
        if source.parent != destination.parent:
            sync_dir(source.parent)


def read_small(path):
    if not journal.regular(path):
        raise Invalid("expected a regular retention document")
    with path.open("rb") as f:
        data = f.read(65537)
    if len(data) > 65536:
        raise Invalid("retention document exceeds 64 KiB")
    return data


def keep_operational(ev):
    # Consumers use these original rows for restart, restore authorization and policy rollback.
    return (ev.get("source") in ("control-helper", "retention")
            or ev.get("source") == "scheduler" and ev.get("action") in ("started", "completed", "failed", "acknowledged")
            or ev.get("source") == "wardbook" and ev.get("action") in ("file_cursor", "windows_bookmark"))


def compact_segment(state, part, emit):
    original = hashlib.sha256()
    latest = ""
    first_seq = state.sequence + 1
    def visit(rec, prev, data, digest):
        nonlocal latest
        original.update(len(data).to_bytes(8, "big"))
        original.update(prev)
        original.update(data)
        original.update(digest)
        latest = max(latest, timestamp(rec["ingested"]))
        emit(digest)
        if rec["kind"] == "event":
            ev = rec["evidence"]
            emit(bytes.fromhex(ev["key"]))
            emit(bytes.fromhex(state.keys[ev["key"]]))
            payload = data if keep_operational(ev) else b""
            emit(len(payload).to_bytes(4, "big"))
            if payload:
                emit(payload)
    journal.consume_segment(state, part, visit=visit)
    return {"segment": state.segments, "first_seq": first_seq, "last_seq": state.sequence,
            "seal": state.digest.hex(), "original_sha256": original.hexdigest(), "latest_ingestion": latest}


def receipt(vault, n, signers):
    path = vault / "receipts" / f"{n:012}.receipt"
    directory(path)
    doc, raw = custody.signed_receipt(path, signers)
    return doc, raw, path


def prepare(args):
    if not MIN_DAYS <= args.days <= 36500 or not 1 <= args.limit <= MAX_SEGMENTS or args.first < 1:
        raise Invalid("invalid retention interval or segment range")
    vault = args.vault.resolve(strict=True)
    custody.separate(vault, args.output)
    mirror = vault / "mirror"
    identity = journal.identity(mirror)
    custody.check_location(vault, identity, ("mirror", "receipts"))
    cutoff = timestamp((datetime.now(timezone.utc) - timedelta(days=args.days)).isoformat())
    with journal.writer(vault):
        tip, _ = custody.receipt_chain(vault / "receipts", args.checkpoint_signers, identity)
        if not tip:
            raise Invalid("independent vault has no signed segments")
        state = journal.State(identity, segments=args.first - 1)
        if args.first > 1:
            prior, _, _ = receipt(vault, args.first - 1, args.checkpoint_signers)
            state.sequence, state.digest = int(prior["sequence"]), bytes.fromhex(prior["digest"])
        start = {"sequence": state.sequence, "digest": state.digest.hex()}
        members = []
        index = hashlib.sha256()
        for n in range(args.first, min(args.first + args.limit, tip["segments"])):
            # Keep the newest signed segment in the hot chain. The verifier's time is an independent age bound.
            end, raw, source = receipt(vault, n, args.checkpoint_signers)
            if timestamp(end["time"]) > cutoff:
                break
            candidate = index.copy()
            member = compact_segment(state, mirror / f"{n:012}.seg", candidate.update)
            if (end["segments"] != n or end["sequence"] != str(state.sequence) or end["digest"] != state.digest.hex()):
                raise Invalid("archived segment differs from its signed receipt")
            if member["latest_ingestion"] > cutoff:
                break
            members.append(member)
            index = candidate
            checkpoint, signature_path = raw, source / "checkpoint.json.sig"
        if not members:
            return {"eligible": 0, "first_segment": args.first, "cutoff": cutoff}
        manifest = {"type": NAMESPACE, "identity": identity, "start": start, "first": args.first,
                    "days": args.days, "cutoff": cutoff, "members": members, "index_sha256": index.hexdigest(),
                    "checkpoint_sha256": sha(checkpoint)}
        write_pack(args.output, {MANIFEST: canonical(manifest) + b"\n", "checkpoint.json": checkpoint,
                                 "checkpoint.json.sig": read_small(signature_path)})
    return {"eligible": len(members), "output": str(args.output), "last_segment": members[-1]["segment"],
            "manifest_sha256": sha(canonical(manifest) + b"\n"), "signed_by_retention": False}


def write_pack(output, files):
    with tempfile.TemporaryDirectory(prefix="retention-", dir=output.parent) as tmp:
        stage = Path(tmp) / "package"
        stage.mkdir(mode=0o700)
        for name, data in files.items():
            custody.durable_file(stage / name, data)
        sync_dir(stage)
        if output.exists():
            raise Invalid("choose a new retention package directory")
        move_directory(stage, output)


def verified(pack, identity, keys=None):
    directory(pack)
    files = {name: read_small(pack / name) for name in ATTACHMENTS}
    keys = keys or trust()
    config.signature(files[MANIFEST], pack / (MANIFEST + ".sig"), keys / "retention_allowed_signers",
                     NAMESPACE, principal="wardbook-retention")
    manifest = parse(files[MANIFEST])
    end, raw = custody.signed_receipt(pack, keys / "checkpoint_allowed_signers")
    if (not isinstance(manifest, dict) or manifest.get("type") != NAMESPACE or manifest.get("identity") != identity
            or any(end.get(k) != v for k, v in identity.items()) or sha(raw) != manifest.get("checkpoint_sha256")):
        raise Invalid("retention manifest, journal and signed checkpoint disagree")
    members, start, first = manifest.get("members"), manifest.get("start"), manifest.get("first")
    if (not isinstance(members, list) or not 1 <= len(members) <= MAX_SEGMENTS
            or not isinstance(start, dict) or type(start.get("sequence")) is not int or start["sequence"] < 0
            or type(first) is not int or first < 1 or not digest_text(start.get("digest"))
            or not digest_text(manifest.get("index_sha256")) or type(manifest.get("days")) is not int
            or not MIN_DAYS <= manifest["days"] <= 36500):
        raise Invalid("malformed retention range")
    cutoff = timestamp(manifest.get("cutoff"))
    seq = start["sequence"]
    for n, member in enumerate(members, first):
        if (not isinstance(member, dict) or type(member.get("segment")) is not int or member["segment"] != n
                or type(member.get("first_seq")) is not int or member["first_seq"] != seq + 1
                or type(member.get("last_seq")) is not int or not 2 <= member["last_seq"] - seq <= journal.MAX_BATCH + 1
                or not digest_text(member.get("original_sha256")) or not digest_text(member.get("seal"))
                or timestamp(member.get("latest_ingestion")) > cutoff):
            raise Invalid("invalid retired segment boundary")
        seq = member["last_seq"]
    if (end["segments"] != members[-1]["segment"] or end["sequence"] != str(seq)
            or end.get("digest") != members[-1]["seal"] or timestamp(end["time"]) > cutoff):
        raise Invalid("independent checkpoint differs from the expiry boundary")
    return manifest, end, sha(files[MANIFEST])


def digest_text(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def read_index(state, pack, manifest, include_events, checkpoint):
    path = pack / INDEX
    if not journal.regular(path):
        raise Invalid("missing or redirected continuity index")
    index_hash = hashlib.sha256()
    with path.open("rb") as f:
        def take(n):
            data = f.read(n)
            if len(data) != n:
                raise Invalid("truncated continuity index")
            index_hash.update(data)
            return data
        for member in manifest["members"]:
            state.segments += 1
            while state.sequence < member["last_seq"]:
                state.sequence += 1
                state.digest = take(32)
                if checkpoint and str(state.sequence) == checkpoint.get("sequence"):
                    state.prefix[state.sequence] = state.digest.hex()
                if state.sequence == member["last_seq"]:
                    if state.digest.hex() != member["seal"]:
                        raise Invalid("continuity index seal differs from manifest")
                    break
                key, value = take(32).hex(), take(32).hex()
                if key in state.keys:
                    raise Invalid("duplicate expired source key")
                state.keys[key] = value
                size = int.from_bytes(take(4), "big")
                if size > journal.MAX_PAYLOAD:
                    raise Invalid("invalid retained operational record length")
                if size:
                    raw = take(size)
                    if include_events:
                        rec = parse(raw)
                        ev = rec.get("evidence") if isinstance(rec, dict) else None
                        if (not isinstance(ev, dict) or rec.get("seq") != str(state.sequence) or ev.get("key") != key
                                or not keep_operational(ev) or journal.evidence_hash(ev) != value):
                            raise Invalid("invalid retained operational record")
                        state.events.append(rec)
        if f.read(1) or index_hash.hexdigest() != manifest["index_sha256"]:
            raise Invalid("continuity index differs from signed manifest")


def load_prefix(state, bundles, include_events, checkpoint):
    if not bundles:
        return
    keys = trust()
    for pack in bundles:
        manifest, _, _ = verified(pack, state.identity, keys)
        if (pack.name != f"{state.segments + 1:012}.retired" or manifest["first"] != state.segments + 1
                or manifest["start"] != {"sequence": state.sequence, "digest": state.digest.hex()}):
            raise Invalid("discontinuous signed retention history")
        read_index(state, pack, manifest, include_events, checkpoint)
    state.expired_sequence, state.expired_segments = state.sequence, state.segments


def approved(pack, identity, digest):
    manifest, end, actual = verified(pack, identity)
    if actual != digest:
        raise Invalid("approval digest differs from the signed expiry manifest")
    return manifest, end


def write_index(source, path, manifest):
    start = manifest["start"]
    state = journal.State(manifest["identity"], sequence=start["sequence"], digest=bytes.fromhex(start["digest"]),
                          segments=manifest["first"] - 1)
    index = hashlib.sha256()
    with path.open("xb") as out:
        def emit(data):
            index.update(data)
            out.write(data)
        for expected in manifest["members"]:
            part = source / f"{expected['segment']:012}.seg"
            if compact_segment(state, part, emit) != expected:
                raise Invalid("original differs from the signed segment manifest")
        out.flush()
        os.fsync(out.fileno())
    if index.hexdigest() != manifest["index_sha256"]:
        raise Invalid("derived continuity index differs from custodian approval")


def maintenance(root):
    if root.name == "mirror" and (root.parent / custody.MARKER).exists():
        raise Invalid("the independently retained custody mirror must remain complete")
    journal.identity(root)
    directory(root)
    path = root / "retention-maintenance"
    journal.subfolder(path, exist_ok=True)
    directory(path)
    return journal.writer(path, create=True)


def archive_event(root, action, manifest, digest):
    fields = {"manifest_sha256": digest, "first_segment": manifest["first"],
              "last_segment": manifest["members"][-1]["segment"], "checkpoint_sha256": manifest["checkpoint_sha256"],
              "cutoff": manifest["cutoff"], "days": manifest["days"]}
    # A new transition is a distinct observation, including after rehydration and a later re-application.
    latest = next((r["evidence"] for r in reversed(journal.inspect(root, include_events=True).events)
                   if r["evidence"].get("source") == "retention" and r["evidence"].get("record") == digest), None)
    if latest and latest["action"] == action:
        return
    now = utc_now()
    journal.append(root, [{"key": sha(canonical([NAMESPACE, digest, action, now])), "record": digest,
                           "source": "retention", "action": action, "class": "retention", "basis": "observed",
                           "occurred": now, "fields": fields}])


def apply(args):
    root = args.journal.resolve(strict=True)
    custody.separate(root, args.package)
    identity = journal.identity(root)
    # The pack staged here is renamed into the journal, where every journal read opens it: it must carry the journal's
    # access list, so neither it nor the folder it is made in is created with tempfile or with a mode on Windows.
    with maintenance(root), journal.workspace(root, "retention-") as tmp:
        stage = Path(tmp) / "signed"
        journal.subfolder(stage)
        directory(args.package)
        for name in ATTACHMENTS:
            custody.durable_file(stage / name, read_small(args.package / name))
        manifest, end = approved(stage, identity, args.approve)
        if datetime.fromisoformat(timestamp(manifest["cutoff"])) > datetime.now(timezone.utc) - timedelta(days=manifest["days"]):
            raise Invalid("expiry would shorten the signed retention window")
        first = manifest["first"]
        destination = root / f"{first:012}.retired"
        state = journal.inspect(root, checkpoint=end)
        if manifest["members"][-1]["segment"] >= state.segments:
            raise Invalid("the current hot journal tip cannot be expired")
        if destination.exists():
            approved(destination, identity, args.approve)
        else:
            if first != state.expired_segments + 1 or manifest["start"]["sequence"] != state.expired_sequence:
                raise Invalid("only the next contiguous hot prefix can be retired")
            prefix = journal.State(identity)
            load_prefix(prefix, sorted(root.glob("*.retired")), False, None)
            if prefix.digest.hex() != manifest["start"]["digest"]:
                raise Invalid("expiry predecessor differs from the local checkpoint")
            write_index(root, stage / INDEX, manifest)
            sync_dir(stage)
            with journal.writer(root, timeout=3):
                if destination.exists() or journal.identity(root) != identity:
                    raise Invalid("journal changed before publishing retention manifest")
                move_directory(stage, destination)
        # Re-read the published package before removing hot files, including on interrupted retries.
        journal.inspect(root, checkpoint=end)
        released = 0
        for member in manifest["members"]:
            path = root / f"{member['segment']:012}.seg"
            with journal.writer(root, timeout=3):
                try:
                    st = path.lstat()
                except FileNotFoundError:
                    continue
                if custody.file_sha(path) != member["original_sha256"] or not os.path.samestat(st, path.lstat()):
                    raise Invalid("unrecognized hot copy retained for investigation")
                path.unlink()
                sync_dir(root)
                released += st.st_size
        archive_event(root, "local_prefix_expired", manifest, args.approve)
        return {"manifest_sha256": args.approve, "released_hot_bytes": released,
                "continuity_bytes": (destination / INDEX).stat().st_size, "through_sequence": end["sequence"]}


def recover(args):
    root, vault = args.journal.resolve(strict=True), args.vault.resolve(strict=True)
    custody.separate(root, vault)
    identity = journal.identity(root)
    custody.check_location(vault, identity, ("mirror", "receipts"))
    if journal.identity(vault / "mirror") != identity:
        raise Invalid("archive belongs to another stream")
    if not 1 <= args.first < 10**12:
        raise Invalid("invalid first segment")
    pack = root / f"{args.first:012}.retired"
    # The segments and the index staged here are renamed into the journal: see apply.
    with maintenance(root), journal.workspace(root, "rehydrate-") as tmp:
        # Moving the manifest to history commits the switch to the originals atomically.
        # A retry after the move can finish the journal event.
        history = root / f"{args.first:012}.{args.approve}.restored" if digest_text(args.approve) else None
        if history is None:
            raise Invalid("invalid approval digest")
        if not pack.exists() and args.command == "retention-restore":
            manifest, end = approved(history, identity, args.approve)
            journal.inspect(root, checkpoint=end)
            archive_event(root, "local_prefix_rehydrated", manifest, args.approve)
            return {"status": "already rehydrated", "manifest_sha256": args.approve}
        manifest, end = approved(pack, identity, args.approve)
        _, archive_raw, _ = receipt(vault, manifest["members"][-1]["segment"], trust() / "checkpoint_allowed_signers")
        if sha(archive_raw) != manifest["checkpoint_sha256"]:
            raise Invalid("recovery archive has a different checkpoint")
        if args.command == "retention-reindex":
            replacement = Path(tmp) / INDEX
            write_index(vault / "mirror", replacement, manifest)
            with journal.writer(root, timeout=3):
                os.replace(replacement, pack / INDEX)
                sync_dir(pack)
            return {"status": "index rebuilt from archived originals", "index_sha256": manifest["index_sha256"]}
        bundles = sorted(root.glob("*.retired"))
        if pack != bundles[-1]:
            raise Invalid("rehydrate the most recently expired range first")
        for member in manifest["members"]:
            name = f"{member['segment']:012}.seg"
            dest = root / name
            if dest.exists():
                if custody.file_sha(dest) != member["original_sha256"]:
                    raise Invalid("existing recovery destination conflicts with archive")
                continue
            stage = Path(tmp) / name
            if custody.copy_segment(vault / "mirror" / name, stage) != member["original_sha256"]:
                raise Invalid("archived original differs from expiry manifest")
            with journal.writer(root, timeout=3):
                publish_new(stage, dest)
        # Check the actual restored frames against the independent receipt before switching readers.
        prefix = journal.State(identity)
        load_prefix(prefix, bundles[:-1], False, None)
        for member in manifest["members"]:
            journal.consume_segment(prefix, root / f"{member['segment']:012}.seg")
        if prefix.digest.hex() != end["digest"] or str(prefix.sequence) != end["sequence"]:
            raise Invalid("rehydrated history differs from the signed checkpoint")
        with journal.writer(root, timeout=3):
            if history.exists():
                # Keep the earlier signed history from a previous retire/restore cycle.
                archive = root / (history.name + "." + journal.new_id())
                move_directory(history, archive)
            move_directory(pack, history)
        archive_event(root, "local_prefix_rehydrated", manifest, args.approve)
    return {"status": "rehydrated", "manifest_sha256": args.approve, "through_sequence": end["sequence"]}
