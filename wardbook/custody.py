"""Append-only segment delivery over an operator-authenticated filesystem share."""
import hashlib
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import stat
import tempfile

from . import journal
from .anchor import anchor
from .codec import Invalid, canonical, parse, sha, sync_dir, timestamp
from .config import signature

MAX_SEGMENT = (journal.MAX_BATCH + 1) * (journal.MAX_PAYLOAD + 72)
MARKER = "wardbook-exchange.json"


def durable_file(path, data):
    with path.open("xb") as dst:
        dst.write(data)
        dst.flush()
        os.fsync(dst.fileno())


def separate(*paths):
    actual = [p.resolve() for p in paths]
    for i, path in enumerate(actual):
        if any(path.is_relative_to(other) or other.is_relative_to(path) for other in actual[:i]):
            raise Invalid("journal, custody vault and exchange must be separate directories")


def provision(identity_file, exchange, vault):
    """Verifier-side enrollment. The identity must arrive by an independent trusted path."""
    if identity_file.name != journal.META:
        raise Invalid("supply the independently obtained journal identity.json")
    identity = journal.identity(identity_file.parent)
    separate(identity_file.parent, exchange, vault)
    if exchange.exists() or vault.exists():
        raise Invalid("enrollment requires new exchange and custody directories")
    marker = canonical({"protocol": 1, **identity})
    for root in (vault, exchange):
        root.mkdir(mode=0o700)
        durable_file(root / MARKER, marker)
        (root / "receipts").mkdir(mode=0o700)
        sync_dir(root)
    (exchange / "incoming").mkdir(mode=0o700)
    mirror = vault / "mirror"
    mirror.mkdir(mode=0o700)
    durable_file(mirror / journal.META, canonical(identity))
    (vault / "writer.lock").touch(exist_ok=False)
    sync_dir(mirror)
    sync_dir(vault)
    sync_dir(exchange)
    return {"stream": identity["stream"], "exchange_sha256": sha(marker)}


def check_location(path, identity, required):
    expected = canonical({"protocol": 1, **identity})
    with (path / MARKER).open("rb") as src:
        if src.read(len(expected) + 1) != expected:
            raise Invalid("custody location identity mismatch")
    if not all((path / subdir).is_dir() for subdir in required):
        raise Invalid("custody location is incomplete")


def copy_segment(src_path, dest_path):
    h = hashlib.sha256()
    total = 0
    info = src_path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise Invalid("expected a regular custody segment")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(src_path, flags), "rb") as src, dest_path.open("xb") as dst:
        if not os.path.samestat(info, os.fstat(src.fileno())):
            raise Invalid("submitted segment changed while opening")
        while block := src.read(1024 * 1024):
            total += len(block)
            if total > MAX_SEGMENT:
                raise Invalid("custody segment exceeds size budget")
            dst.write(block)
            h.update(block)
        dst.flush()
        os.fsync(dst.fileno())
    return h.hexdigest()


def file_sha(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400 or info.st_size > MAX_SEGMENT:
        raise Invalid("custody segment exceeds size budget")
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def signed_receipt(directory, signers):
    with (directory / "checkpoint.json").open("rb") as src:
        raw = src.read(8193)
    if len(raw) > 8192:
        raise Invalid("oversized checkpoint receipt")
    signature(raw, directory / "checkpoint.json.sig", signers, "wardbook-checkpoint-v1")
    doc = parse(raw)
    if not isinstance(doc, dict) or doc.get("type") != "checkpoint-v1" or type(doc.get("segments")) is not int or doc["segments"] < 1:
        raise Invalid("invalid custody receipt")
    if not isinstance(doc.get("sequence"), str) or not re.fullmatch(r"[1-9][0-9]{0,19}", doc["sequence"]):
        raise Invalid("invalid custody receipt sequence")
    timestamp(doc.get("time"))
    return doc, raw


def receipt_chain(directory, signers, identity):
    previous = None
    last = None
    for n, row in enumerate(sorted(directory.glob("*.receipt")), 1):
        if row.name != f"{n:012}.receipt" or row.is_symlink():
            raise Invalid("custody receipt sequence is incomplete")
        doc, raw = signed_receipt(row, signers)
        if any(doc.get(k) != v for k, v in identity.items()) or doc.get("previous") != previous or doc["segments"] != n:
            raise Invalid("custody receipt identity or succession mismatch")
        if last and int(doc["sequence"]) <= int(last["sequence"]):
            raise Invalid("custody sequence regressed")
        last, previous = doc, sha(raw)
    return last, previous


def offer(root, exchange, signers, *, limit=64):
    separate(root, exchange)
    identity = journal.identity(root)
    check_location(exchange, identity, ("incoming", "receipts"))
    receipt, receipt_hash = receipt_chain(exchange / "receipts", signers, identity)
    local = journal.inspect(root, checkpoint=receipt)
    acknowledged = receipt["segments"] if receipt else 0
    if acknowledged < local.expired_segments:
        raise Invalid("custody receipts regressed behind the signed local retention boundary")
    if acknowledged > local.segments:
        raise Invalid("receipt acknowledges segments beyond the local journal")
    # Cache the highest independently signed acknowledgment. The share may disappear or regress.
    cache = root / "delivery-state"
    journal.subfolder(cache, exist_ok=True)
    (cache / "writer.lock").touch(exist_ok=True)
    with journal.writer(cache):
        prior = cache / "ack.json"
        if prior.exists():
            saved = parse(prior.read_bytes())
            if (not isinstance(saved, dict) or type(saved.get("segments")) is not int or saved["segments"] < 1
                    or not isinstance(saved.get("receipt_sha256"), str)):
                raise Invalid("invalid cached custody acknowledgment")
            if acknowledged < saved["segments"]:
                raise Invalid("custody acknowledgment disappeared or regressed")
            directory = exchange / "receipts" / f"{saved['segments']:012}.receipt"
            _, historical = signed_receipt(directory, signers)
            if sha(historical) != saved["receipt_sha256"]:
                raise Invalid("previously observed custody receipt changed")
        if receipt:
            tmp = cache / "ack.tmp"
            tmp.unlink(missing_ok=True)
            durable_file(tmp, canonical({"segments": acknowledged, "receipt_sha256": receipt_hash,
                                         "sequence": receipt["sequence"], "signed_at": receipt["time"]}))
            os.replace(tmp, prior)
            sync_dir(cache)
        uploaded = 0
        incoming = exchange / "incoming"
        stop = min(acknowledged + limit, local.segments)
        for n in range(acknowledged + 1, stop + 1):
            name = f"{n:012}.seg"
            dest = incoming / name
            if dest.exists():
                if file_sha(dest) != file_sha(root / name):
                    raise Invalid("submitted segment conflicts with local journal")
                continue
            # Stage and link without replacing an existing submission. Exchange must support hard links.
            with tempfile.TemporaryDirectory(dir=incoming, prefix="upload-") as folder:
                stage = Path(folder) / name
                copy_segment(root / name, stage)
                try:
                    os.link(stage, dest)
                except FileExistsError:
                    if file_sha(dest) != file_sha(stage):
                        raise Invalid("concurrent submission conflicts")
                sync_dir(incoming)
            uploaded += 1
    return {"uploaded_segments": uploaded, "local_segments": local.segments, "signed_segments": acknowledged,
            "unanchored_segments": local.segments - acknowledged, "signed_at": receipt["time"] if receipt else None}


def publish_receipt(private, public, signers):
    doc, raw = signed_receipt(private, signers)
    if public.exists():
        if raw != signed_receipt(public, signers)[1]:
            raise Invalid("published receipt conflicts with private custody")
        return
    with tempfile.TemporaryDirectory(dir=public.parent, prefix="publishing-") as tmp:
        stage = Path(tmp) / "receipt"
        stage.mkdir()
        durable_file(stage / "checkpoint.json", raw)
        with (private / "checkpoint.json.sig").open("rb") as sig:
            signature_data = sig.read(65537)
        if len(signature_data) > 65536:
            raise Invalid("oversized receipt signature")
        durable_file(stage / "checkpoint.json.sig", signature_data)
        sync_dir(stage)
        stage.rename(public)
        sync_dir(public.parent)


def receive(exchange, vault, key, signers, *, limit=64):
    separate(exchange, vault)
    mirror = vault / "mirror"
    identity = journal.identity(mirror)
    check_location(vault, identity, ("mirror", "receipts"))
    check_location(exchange, identity, ("incoming", "receipts"))
    private, public = vault / "receipts", exchange / "receipts"
    with journal.writer(vault):
        latest, _ = receipt_chain(private, signers, identity)
        signed = latest["segments"] if latest else 0
        state = journal.inspect(mirror, checkpoint=latest)
        if not signed <= state.segments <= signed + 1:
            raise Invalid("custody mirror and retained receipt set disagree")
        public_tip, _ = receipt_chain(public, signers, identity)
        exposed = public_tip["segments"] if public_tip else 0
        if exposed > signed:
            raise Invalid("public receipts exceed private custody history")
        if exposed:
            name = f"{exposed:012}.receipt"
            if signed_receipt(public / name, signers)[1] != signed_receipt(private / name, signers)[1]:
                raise Invalid("published and retained receipt chains differ")
        for n in range(exposed + 1, signed + 1):
            name = f"{n:012}.receipt"
            publish_receipt(private / name, public / name, signers)
        completed = 0
        for n in range(signed + 1, signed + limit + 1):
            name = f"{n:012}.seg"
            dest = mirror / name
            if not dest.exists():
                src = exchange / "incoming" / name
                if not src.is_file():
                    break
                with tempfile.TemporaryDirectory(prefix="incoming-", dir=vault) as stage:
                    candidate = Path(stage) / name
                    copy_segment(src, candidate)
                    journal.inspect(mirror, successor=candidate)
                    candidate.rename(dest)
                    sync_dir(mirror)
            result = anchor(mirror, private, key, signers)
            folder = Path(result["receipt"]).parent
            if folder.name != f"{n:012}.receipt":
                raise Invalid("custody receipt does not identify the expected segment")
            publish_receipt(folder, public / folder.name, signers)
            completed += 1
    return {"signed_this_pass": completed, "signed_segments": signed + completed, "stream": identity["stream"]}


def custody_status(vault, signers, max_age):
    if not 5 <= max_age <= 604800:
        raise Invalid("receipt age threshold must be 5 seconds to one week")
    mirror = vault / "mirror"
    identity = journal.identity(mirror)
    check_location(vault, identity, ("mirror", "receipts"))
    with journal.writer(vault):
        latest, _ = receipt_chain(vault / "receipts", signers, identity)
        state = journal.inspect(mirror, checkpoint=latest, include_events=True)
    now = datetime.now(timezone.utc)
    age = None if latest is None else int((now - datetime.fromisoformat(timestamp(latest["time"]))).total_seconds())
    through = int(latest["sequence"]) if latest else 0
    # Endpoint-supplied fields: the newest signed heartbeat, or a newer malformed entry, decides freshness.
    beat_age = problem = None
    for row in reversed(state.events):
        if int(row["seq"]) > through:
            continue
        ev = row["evidence"]
        if not isinstance(ev.get("source"), str) or not isinstance(ev.get("action"), str):
            problem = f"signed endpoint record {row['seq']} lacks a source or action"
            break
        if ev["source"] == "service" and ev["action"] == "checkpoint_heartbeat":
            try:
                beat = datetime.fromisoformat(timestamp(row.get("ingested")))
            except Invalid as exc:
                problem = f"signed heartbeat {row['seq']} has an unusable ingestion time: {exc}"
            else:
                beat_age = int((now - beat).total_seconds())
            break
    current = problem is None and all(value is not None and 0 <= value <= max_age for value in (age, beat_age))
    if current:
        reason = None
    elif problem:
        reason = problem
    elif latest is None:
        reason = "no signed receipt"
    elif beat_age is None:
        reason = "no signed endpoint heartbeat"
    else:
        reason = "receipt or heartbeat age outside the threshold"
    return {"stream": identity["stream"], "signed_at": latest["time"] if latest else None,
            "signed_segments": latest["segments"] if latest else 0, "mirror_segments": state.segments,
            "receipt_age_seconds": age, "endpoint_heartbeat_age_seconds": beat_age,
            "current": current, "reason": reason}
