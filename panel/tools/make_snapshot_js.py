"""Write snapshot.js for the panel from a snapshot JSON file, atomically.

Standard library only. For development and tests; the service's writer must produce the same bytes
(see panel/SNAPSHOT.md, "File encoding").

    python panel/tools/make_snapshot_js.py SNAPSHOT.json [--out PATH] [--retime REF|written] [--unchecked]

--out      destination (default: panel/app/snapshot.js, next to panel.html)
--retime   shift every UTC time in the snapshot by the same amount so that REF (an ISO time such as
           2026-11-29T14:32:00Z, or the word "written") becomes the current time. Development only:
           it lets the fixed sample days be viewed as if they were happening now.
--unchecked  skip schema validation (tests use it to produce snapshots the panel must reject)
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from snapshot_check import Rejected, validate  # noqa: E402

DEFAULT_OUT = Path(__file__).resolve().parent.parent / "app" / "snapshot.js"
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def encode(doc):
    """The exact bytes of snapshot.js: one wardbookSnapshot(...) call holding the JSON.

    JSON with every non-ASCII character as \\uXXXX (so U+2028 and U+2029 are escaped), then <, > and &
    as \\u003c, \\u003e and \\u0026. Those three can occur only inside JSON strings, so the replacement
    keeps the value identical while no sequence such as </script> or <!-- can appear in the file.
    """
    text = json.dumps(doc, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    for raw, safe in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"),
                      (" ", "\\u2028"), (" ", "\\u2029")):
        text = text.replace(raw, safe)
    return ("wardbookSnapshot(" + text + ");\n").encode("ascii")


def write_atomic(data, out):
    out = Path(out)
    fd, temp = tempfile.mkstemp(prefix=".snapshot-", suffix=".tmp", dir=out.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, out)
    except BaseException:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass
        raise


def retime(doc, ref, now=None):
    if ref == "written":
        ref = doc["written"]
    delta = (now or datetime.now(timezone.utc)).replace(microsecond=0, tzinfo=None) - datetime.strptime(ref, FORMAT)
    whole = timedelta(seconds=round(delta.total_seconds()))

    def shift(value):
        if isinstance(value, dict):
            return {k: shift(v) for k, v in value.items()}
        if isinstance(value, list):
            return [shift(v) for v in value]
        if isinstance(value, str) and TIME.fullmatch(value):
            return (datetime.strptime(value, FORMAT) + whole).strftime(FORMAT)
        return value
    return shift(doc)


def main(argv=None):
    p = argparse.ArgumentParser(prog="make_snapshot_js", description="Write snapshot.js next to panel.html.")
    p.add_argument("snapshot", type=Path)
    p.add_argument("--out", type=Path, default=DEFAULT_OUT)
    p.add_argument("--retime")
    p.add_argument("--unchecked", action="store_true")
    args = p.parse_args(argv)
    doc = json.loads(args.snapshot.read_text(encoding="utf-8"))
    if args.retime:
        doc = retime(doc, args.retime)
    if not args.unchecked:
        try:
            validate(doc)
        except Rejected as exc:
            print(f"make_snapshot_js: snapshot rejected: {exc}", file=sys.stderr)
            return 1
    write_atomic(encode(doc), args.out)
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
