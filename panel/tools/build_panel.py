"""Embed the schema and demo samples into panel/app/panel.html and refresh its CSP hashes.

Standard library only. The page's Content-Security-Policy allows exactly one inline script and one
inline style block by SHA-256, so any edit to either must be followed by this tool.

    python panel/tools/build_panel.py           rewrite panel.html in place
    python panel/tools/build_panel.py --check   exit 1 if panel.html is out of date
"""
import base64
import hashlib
import json
from pathlib import Path
import re
import sys

PANEL = Path(__file__).resolve().parent.parent
PAGE = PANEL / "app" / "panel.html"
DEMOS = ("healthy", "attention", "degraded")

BLOCK = r'(<script type="application/json" id="{id}">)(.*?)(</script>)'
MAIN = re.compile(r"(<script>)(.*?)(</script>)", re.S)
STYLE = re.compile(r"(<style>)(.*?)(</style>)", re.S)


def safe_json(doc):
    """Same escaping as snapshot.js: no <, > or & survives, so </script> cannot occur."""
    text = json.dumps(doc, ensure_ascii=True, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def digest(text):
    # The HTML parser turns CRLF into LF before the browser hashes an inline block.
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).digest()).decode() + "'"


def built(page):
    schema = json.loads((PANEL / "snapshot.schema.json").read_text(encoding="utf-8"))
    demo = {name: json.loads((PANEL / "samples" / f"{name}.json").read_text(encoding="utf-8")) for name in DEMOS}
    for block_id, doc in (("wb-schema", schema), ("wb-demo", demo)):
        pattern = re.compile(BLOCK.format(id=block_id), re.S)
        if len(pattern.findall(page)) != 1:
            raise SystemExit(f"build_panel: expected one {block_id} block")
        page = pattern.sub(lambda m: m.group(1) + safe_json(doc) + m.group(3), page)
    mains, styles = MAIN.findall(page), STYLE.findall(page)
    if len(mains) != 1 or len(styles) != 1:
        raise SystemExit("build_panel: expected exactly one inline script and one style block")
    script_hash, style_hash = digest(mains[0][1]), digest(styles[0][1])
    csp = re.compile(r"(script-src )'sha256-[A-Za-z0-9+/=]+'( 'self'; style-src )'sha256-[A-Za-z0-9+/=]+'")
    if len(csp.findall(page)) != 1:
        raise SystemExit("build_panel: CSP meta not in the expected form")
    return csp.sub(lambda m: m.group(1) + script_hash + m.group(2) + style_hash, page)


def main(argv):
    page = PAGE.read_text(encoding="utf-8")
    new = built(page)
    if "--check" in argv:
        if new != page:
            print("panel.html is out of date: run panel/tools/build_panel.py", file=sys.stderr)
            return 1
        print("panel.html is current")
        return 0
    PAGE.write_bytes(new.encode("utf-8"))
    print(f"wrote {PAGE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
