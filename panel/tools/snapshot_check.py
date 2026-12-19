"""Validate a wardbook panel snapshot against panel/snapshot.schema.json.

Standard library only. Implements the schema subset the panel page implements, with the same
meaning: type, enum, const, pattern, format date-time, minLength/maxLength (in code points),
minimum/maximum, minItems/maxItems, uniqueItems (for lists of plain values), properties, required,
items, $ref (local), if/then.
Keys the schema does not list are ignored. Every string must be valid Unicode without NUL.
The re-serialized document must stay within MAX_JSON_CHARS.

    python panel/tools/snapshot_check.py SNAPSHOT.json
"""
from datetime import datetime
import json
from pathlib import Path
import re
import sys

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "snapshot.schema.json"
SUPPORTED = 1
MAX_JSON_CHARS = 262144
MAX_DEPTH = 12


class Rejected(ValueError):
    pass


def load_schema(path=SCHEMA_PATH):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def compact(doc):
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":"))


def _type_ok(value, name):
    if name == "null":
        return value is None
    if name == "boolean":
        return type(value) is bool
    if name == "integer":
        return type(value) is int
    if name == "number":
        return type(value) in (int, float)
    if name == "string":
        return type(value) is str
    if name == "array":
        return type(value) is list
    if name == "object":
        return type(value) is dict
    raise Rejected(f"schema uses unsupported type {name}")


def _resolve(root, schema):
    seen = 0
    while "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            raise Rejected("schema uses a non-local $ref")
        merged = dict(root["$defs"][ref[len("#/$defs/"):]])
        merged.update({k: v for k, v in schema.items() if k != "$ref"})
        schema = merged
        seen += 1
        if seen > 20:
            raise Rejected("schema $ref loop")
    return schema


def _check(root, schema, value, where, depth):
    if depth > MAX_DEPTH:
        raise Rejected(f"{where}: nested too deeply")
    schema = _resolve(root, schema)
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(value, t) for t in types):
            raise Rejected(f"{where}: expected {' or '.join(types)}")
    if "enum" in schema and not any(value == e and type(value) is type(e) for e in schema["enum"]):
        raise Rejected(f"{where}: value not allowed")
    if "const" in schema and not (value == schema["const"] and type(value) is type(schema["const"])):
        raise Rejected(f"{where}: value not allowed")
    if type(value) is str:
        if "\x00" in value:
            raise Rejected(f"{where}: contains NUL")
        try:
            value.encode("utf-8", "strict")
        except UnicodeEncodeError:
            raise Rejected(f"{where}: not valid Unicode") from None
        if len(value) > schema.get("maxLength", 10**9) or len(value) < schema.get("minLength", 0):
            raise Rejected(f"{where}: length {len(value)} outside the limit")
        # fullmatch: Python's $ would otherwise accept a trailing newline that JavaScript rejects.
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            raise Rejected(f"{where}: does not match the required form")
        if schema.get("format") == "date-time":
            try:
                datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                raise Rejected(f"{where}: not a real UTC time") from None
    if type(value) in (int, float) and type(value) is not bool:
        if "minimum" in schema and value < schema["minimum"]:
            raise Rejected(f"{where}: below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            raise Rejected(f"{where}: above maximum")
    if type(value) is list:
        if len(value) > schema.get("maxItems", 10**9) or len(value) < schema.get("minItems", 0):
            raise Rejected(f"{where}: {len(value)} items outside the limit")
        if schema.get("uniqueItems"):
            seen = set()
            for item in value:
                if type(item) in (dict, list):
                    raise Rejected(f"{where}: uniqueItems is supported for plain values only")
                key = (type(item).__name__, item)
                if key in seen:
                    raise Rejected(f"{where}: repeated item")
                seen.add(key)
        if "items" in schema:
            for i, item in enumerate(value):
                _check(root, schema["items"], item, f"{where}[{i}]", depth + 1)
    if type(value) is dict:
        for key in schema.get("required", []):
            if key not in value:
                raise Rejected(f"{where}.{key}: missing")
        for key, sub in schema.get("properties", {}).items():
            if key in value:
                _check(root, sub, value[key], f"{where}.{key}", depth + 1)
        if "if" in schema:
            try:
                _check(root, schema["if"], value, where, depth + 1)
                matched = True
            except Rejected:
                matched = False
            if matched and "then" in schema:
                _check(root, schema["then"], value, where, depth + 1)


def validate(doc, schema=None):
    """Return None if doc is a renderable version-1 snapshot; raise Rejected with the reason otherwise."""
    schema = schema or load_schema()
    if type(doc) is not dict:
        raise Rejected("snapshot is not an object")
    version = doc.get("schema")
    if type(version) is not int:
        raise Rejected("snapshot.schema: missing or not an integer")
    if version > SUPPORTED:
        raise Rejected(f"snapshot.schema: version {version} is newer than this panel ({SUPPORTED})")
    if version != SUPPORTED:
        raise Rejected(f"snapshot.schema: version {version} is not supported")
    if len(compact(doc)) > MAX_JSON_CHARS:
        raise Rejected("snapshot exceeds the size limit")
    _check(schema, schema, doc, "snapshot", 0)
    return None


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-1].strip(), file=sys.stderr)
        return 2
    try:
        validate(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    except (Rejected, ValueError) as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 1
    print("valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
