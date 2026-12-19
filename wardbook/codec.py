"""The Wardbook v1 JSON subset uses safe integers and excludes floating point."""
import hashlib
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path


class Invalid(ValueError):
    pass


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Invalid("duplicate JSON key")
        result[key] = value
    return result


def _reject(_):
    raise Invalid("floating point is outside the v1 schema")


def parse(data):
    try:
        if isinstance(data, bytes):
            data = data.decode("utf-8")
        return json.loads(data, object_pairs_hook=_pairs, parse_float=_reject,
                          parse_constant=_reject)
    except (UnicodeError, RecursionError, json.JSONDecodeError) as exc:
        raise Invalid("invalid UTF-8 JSON") from exc


def _ordered(value):
    if isinstance(value, dict):
        if any(not isinstance(k, str) for k in value):
            raise Invalid("object keys must be strings")
        keys = sorted(value, key=lambda k: k.encode("utf-16be"))
        return {key: _ordered(value[key]) for key in keys}
    if isinstance(value, list):
        return [_ordered(v) for v in value]
    if isinstance(value, int) and abs(value) > 2**53 - 1:
        raise Invalid("integer exceeds the interoperable range")
    if value is None or isinstance(value, (str, int)):
        return value
    raise Invalid("unsupported value type")


def canonical(value):
    try:
        return json.dumps(_ordered(value), ensure_ascii=False, allow_nan=False,
                          separators=(",", ":")).encode("utf-8")
    except (UnicodeError, RecursionError) as exc:
        raise Invalid("invalid canonical string or nesting") from exc


def sha(data):
    return hashlib.sha256(data).hexdigest()


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def timestamp(value):
    if not isinstance(value, str):
        raise Invalid("timestamp required")
    try:
        value.encode("utf-8", errors="strict")
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise Invalid("timestamp is not ISO 8601") from exc
    if parsed.tzinfo is None:
        raise Invalid("timestamp requires a UTC offset")
    try:
        return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (OverflowError, ValueError) as exc:
        raise Invalid("timestamp outside the representable UTC range") from exc


def sync_dir(directory):
    if os.name != "nt":
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


# Windows refuses to replace or delete a file another process has open without delete sharing (a reader such as
# the status command, a browser, the antivirus or the indexer): ERROR_ACCESS_DENIED or ERROR_SHARING_VIOLATION.
IN_USE = (5, 32)
IN_USE_DELAYS = (0.02, 0.05, 0.1, 0.2)  # five attempts within 0.37 s


def while_in_use(action, *args):
    """action(*args), tried again after each of IN_USE_DELAYS while Windows refuses it as in use; the last refusal
    is raised. Any other error, including another PermissionError, is raised at once."""
    for delay in IN_USE_DELAYS:
        try:
            return action(*args)
        except PermissionError as exc:
            if getattr(exc, "winerror", None) not in IN_USE:
                raise
        time.sleep(delay)
    return action(*args)


def publish(source: Path, destination: Path):
    # Same-directory atomic publication. Caller holds the journal writer lock.
    while_in_use(os.replace, source, destination)
    sync_dir(destination.parent)


def publish_new(source: Path, destination: Path):
    """Atomic same-directory publication of a file that never replaces one: FileExistsError if destination exists."""
    if os.name == "nt":
        os.rename(source, destination)  # MoveFileExW without REPLACE_EXISTING fails on an existing destination.
    else:
        os.link(source, destination)  # link(2) fails with EEXIST; a crash before the unlink leaves both names.
        os.unlink(source)
    sync_dir(destination.parent)
