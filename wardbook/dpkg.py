"""Adapters for saved and bounded live dpkg.log collection."""
from datetime import datetime
import hashlib
import os
import re
import stat
import time

from . import journal
from .codec import Invalid, canonical, sha, utc_now
from .events import generation, ident, normalize


def validate_source(epoch, offset, cfg):
    ident(epoch)
    if not offset or not re.fullmatch(r"[+-](?:0\d|1\d|2[0-3]):[0-5]\d", offset):
        raise Invalid("dpkg input needs its UTC offset, e.g. +00:00")
    if cfg.profile not in ("fixture", "linux") or "dpkg" not in cfg.channels:
        raise Invalid("dpkg source is unavailable in profile")


def parse_line(raw, number, epoch, offset, cfg, capture):
    try:
        words = raw.decode("utf-8").split()
        if len(words) < 3:
            raise Invalid("incomplete dpkg record")
        day, clock, action = words[:3]
        local_time = datetime.fromisoformat(day + "T" + clock + offset)
        if action != "status" or words[3:4] != ["installed"]:
            return None
        if len(words) != 6:
            raise Invalid("invalid installed status")
        event = normalize({"os": "linux", "source": "dpkg", "record": str(number),
                           "epoch": epoch, "event": "installed", "time": local_time.isoformat(),
                           "data": {"package": words[4], "version": words[5]}}, cfg)
        event["capture"] = capture
        event["action"] = "installed_state"
        return event
    except (UnicodeError, ValueError) as exc:
        return line_rejected("dpkg", epoch, number, sha(raw), len(raw), reason_of(exc), cfg)


def reason_of(exc):
    # Invalid messages are fixed text; other messages can quote the rejected value.
    return str(exc) if isinstance(exc, Invalid) else type(exc).__name__


def line_rejected(source, epoch, number, digest, size, reason, cfg):
    """A line that cannot be decoded: its locator, length, digest and reason, never its text."""
    return {"key": sha(canonical([source, "rejected", epoch, number, digest])), "source": source, "epoch": epoch,
            "record": str(number), "class": "health", "action": "input_rejected", "basis": "unknown",
            "occurred": None, "config": cfg.revision,
            "fields": {"source": source, "state": "degraded", "reason": reason[:200], "bytes": size, "sha256": digest}}


def read_dpkg(path, epoch, offset, cfg):
    validate_source(epoch, offset, cfg)
    with path.open("rb") as reader:
        number = 0
        while raw := reader.readline(cfg.limit + 1):
            number += 1
            if len(raw) > cfg.limit:
                raise Invalid("dpkg line exceeds size budget")
            event = parse_line(raw, number, epoch, offset, cfg, "saved-dpkg-log")
            if event is not None:
                yield event


def source_change(path, reader, original, marker):
    """Check the named generation and the last consumed line at a poll boundary."""
    pos = reader.tell()
    try:
        current = path.stat()
    except FileNotFoundError:
        return "source_disappeared"
    if not os.path.samestat(original, current) or current.st_size < pos:
        return "source_generation_changed"
    if marker:
        # Bypass read-ahead when checking for in-place truncation followed by regrowth.
        raw = reader.raw
        saved = raw.tell()
        try:
            raw.seek(pos - len(marker))
            if raw.read(len(marker)) != marker:
                return "source_prefix_changed"
        finally:
            raw.seek(saved)
    return None


def rotated(path):
    """Uncompressed numbered copies (audit.log.1 newest, audit.log.2, ...) as (number, path, stat), by number."""
    found = []
    for sibling in path.parent.iterdir():
        suffix = sibling.name[len(path.name) + 1:]
        if sibling.name.startswith(path.name + ".") and re.fullmatch(r"[1-9][0-9]{0,5}", suffix):
            try:
                st = sibling.lstat()
            except FileNotFoundError:
                continue  # Rotated away while listing.
            if stat.S_ISREG(st.st_mode):
                found.append((int(suffix), sibling, st))
    return sorted(found, key=lambda c: c[0])


def successor(path, identity):
    """After the file identified was rotated: (next reader, continuity, copies seen). The next file is the oldest
    rotated copy newer than it, else the current file. The current file is opened before the copies are listed,
    so a copy rotated in between is listed too. Continuity is "unknown" when the file is not among the copies."""
    current = path.open("rb")
    try:
        now = os.fstat(current.fileno())
        copies = rotated(path)
        found = [n for n, _, st in copies if os.path.samestat(identity, st)]
        if not found:
            return current, "unknown", len(copies)
        newer = [c for c in copies if c[0] < found[0]]
        if not newer or os.path.samestat(newer[-1][2], now):
            return current, "established", len(copies)
        try:
            reader = newer[-1][1].open("rb")
        except FileNotFoundError:
            return current, "unknown", len(copies)
        if not os.path.samestat(newer[-1][2], os.fstat(reader.fileno())):
            reader.close()
            return current, "unknown", len(copies)
        current.close()
        return reader, "established", len(copies)
    except BaseException:
        current.close()
        raise


def watch_dpkg(root, path, epoch, offset, cfg, seconds, *, ready=None, stop=None, checkpoint=False):
    """Replay the named file, then collect completed lines until deadline."""
    validate_source(epoch, offset, cfg)
    def decode(raw, number, saved, current=epoch):
        capture = "saved-dpkg-log" if saved else "live-dpkg-log"
        return parse_line(raw, number, current, offset, cfg, capture)
    return watch_lines(root, path, epoch, cfg, seconds, "dpkg", decode, ready=ready, stop=stop, checkpoint=checkpoint)


def watch_lines(root, path, epoch, cfg, seconds, source, decode, *, ready=None, stop=None, checkpoint=False):
    """Follow one named log. With checkpoint, a rotation, truncation or rewrite is recorded as a gap and
    collection continues in the current file under the next automatically derived generation of the epoch."""
    if not 0 < seconds <= 86400 or not stat.S_ISREG(path.stat().st_mode):
        raise Invalid("expected a regular log file and a duration of at most one day")
    cursor = None
    since = utc_now()
    if checkpoint:
        def cursor_of(row):
            ev = row["evidence"]
            return (ev["source"], ev["action"], ev.get("epoch")) == ("wardbook", "file_cursor", epoch) and (
                ev["record"] == source)
        row = journal.newest(root, cursor_of)
        if row:
            cursor, since = row["evidence"]["fields"], row["ingested"]
    count = int(cursor.get("generation", "0")) if cursor else 0
    number = accepted = duplicates = 0
    marker = b""
    reasons = []
    announced = fresh = False
    deadline = time.monotonic() + seconds

    def stopped():
        return time.monotonic() >= deadline or (stop is not None and stop.is_set())

    def commit(batch):
        nonlocal accepted, duplicates
        if batch:
            result = journal.append(root, batch)
            accepted += result["accepted"]
            duplicates += result["duplicates"]

    def gap(reason, **detail):
        nonlocal since
        ended = utc_now()
        reasons.append(reason)
        journal.append(root, [{"key": sha(canonical([source + "-watch-gap", epoch, reason, since, ended])),
                 "class": "health", "action": reason, "basis": "observed", "source": source,
                 "record": str(number), "occurred": ended, "config": cfg.revision,
                 "fields": {"source": source, "state": "degraded", "interval_start": since,
                            "interval_end": ended, **detail}}])
        since = ended

    def advance(reason, detected, **detail):
        nonlocal count, number, marker
        gap(reason, detected=detected, previous_generation=str(count), generation=str(count + 1), **detail)
        count, number, marker = count + 1, 0, b""

    def take(reader, original, file_id):
        """Read at most one batch of completed lines; True at the end of the file."""
        nonlocal number, marker
        batch, at_end, begin = [], False, number
        current = generation(epoch, count)
        for _ in range(127 if checkpoint else 128):
            start = reader.tell()
            raw = reader.readline(cfg.limit + 1)
            if len(raw) > cfg.limit:
                # Record an oversized line by length and digest and move past it.
                digest, size, tail, chunk = hashlib.sha256(raw), len(raw), raw[-128:], raw
                while chunk and not chunk.endswith(b"\n"):
                    chunk = reader.readline(cfg.limit + 1)
                    digest.update(chunk)
                    size, tail = size + len(chunk), (tail + chunk)[-128:]
                if not chunk.endswith(b"\n"):
                    reader.seek(start)
                    at_end = True
                    break
                number, marker = number + 1, tail
                batch.append(line_rejected(source, current, number, digest.hexdigest(), size,
                                           "line exceeds configured limit", cfg))
                continue
            if not raw.endswith(b"\n"):
                reader.seek(start)
                at_end = True
                break
            number += 1
            marker = raw[-128:]
            event = decode(raw, number, reader.tell() <= original.st_size, current)
            if event is not None:
                batch.append(event)
        if checkpoint and (number > begin or fresh):
            fields = {"source": source, "state": "healthy", "file_id": file_id, "lines": str(number),
                      "offset": str(reader.tell()), "tail_size": len(marker), "tail_sha256": sha(marker),
                      "generation": str(count)}
            batch.append({"key": sha(canonical(["file_cursor", source, epoch, fields])),
                          "source": "wardbook", "epoch": epoch, "record": source, "class": "health",
                          "action": "file_cursor", "occurred": None, "basis": "observed",
                          "config": cfg.revision, "fields": fields})
        commit(batch)
        return at_end

    interrupted = None
    # The next file when it is not simply the one at path: a rotated copy still to be read, or the current file.
    upcoming = None
    if cursor is not None:
        # Restarted after a rotation: finish the rotated copy that holds the cursor's file first.
        upcoming = next((name.open("rb") for _, name, st in rotated(path)
                         if [str(st.st_dev), str(st.st_ino)] == cursor["file_id"]), None)
    while True:
        with upcoming or path.open("rb") as reader:
            upcoming = None
            original = os.fstat(reader.fileno())
            file_id = [str(original.st_dev), str(original.st_ino)]
            if cursor is not None:
                number, pos, size = int(cursor["lines"]), int(cursor["offset"]), cursor["tail_size"]
                change, detail = None, {}
                if cursor["file_id"] != file_id:
                    change, detail = "source_generation_changed", {"continuity": "unknown",
                                                                   "candidates": len(rotated(path))}
                elif original.st_size < pos:
                    change = "source_generation_changed"
                else:
                    reader.seek(pos - size)
                    marker = reader.read(size)
                    if sha(marker) != cursor["tail_sha256"]:
                        change = "source_prefix_changed"
                cursor = None
                if change:
                    advance(change, "at collector start", **detail)
                    reader.seek(0)
                    fresh = True
            reason = None
            while not stopped():
                reason = source_change(path, reader, original, marker)
                if reason:
                    break
                at_end = take(reader, original, file_id)
                fresh = False
                if at_end:
                    if not announced and ready:
                        ready()
                    announced = True
                    time.sleep(min(0.15, max(0, deadline - time.monotonic())))
            if reason is None:
                if not checkpoint:
                    reason = source_change(path, reader, original, marker)
                    if reason is None and reader.read(1):
                        reason = "unconsumed_at_deadline"
                    if reason:
                        gap(reason)
                        interrupted = reason
                break
            if not checkpoint:
                gap(reason)
                interrupted = reason
                break
            try:
                replaced = not os.path.samestat(original, path.stat())
            except FileNotFoundError:
                replaced = True
            # A renamed or unlinked file stays readable through this handle: finish it first.
            while replaced and not take(reader, original, file_id) and not (stop is not None and stop.is_set()):
                pass
        if reason == "source_disappeared":
            gap(reason)
            interrupted = reason
            break
        detail = {}
        if replaced:
            # Several rotations while lagging: read every newer rotated copy, oldest first, before the current file.
            upcoming, continuity, copies = successor(path, original)
            detail = {"continuity": continuity, "candidates": copies}
        advance(reason, "while following", **detail)
        fresh = True
    return {"accepted": accepted, "duplicates": duplicates, "completed_lines": number, "generation": count,
            "coverage": "known gap" if reasons else "named source observed",
            "gap_reason": reasons[-1] if reasons else None, "interrupted": interrupted}
