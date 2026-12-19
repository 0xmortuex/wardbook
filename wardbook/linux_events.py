"""Linux Audit execution and tagged Netfilter journal adapters."""
from datetime import datetime, timedelta, timezone
import re

from .codec import Invalid, parse, sha
from .dpkg import line_rejected, reason_of, watch_lines
from .events import ident, normalize

AUDIT = re.compile(r'^(?:node=\S+ )?type=(\w+) msg=audit\((\d+)\.(\d{1,6}):(\d+)\):\s*(.*)$')
TOKEN = re.compile(r'(?:^|\s)([a-zA-Z0-9_]+)=("[^"]*"|[^\s]+)')
EXEC = {"c000003e": {"59", "322"}, "40000003": {"11", "358"}, "c00000b7": {"221", "281"}}
UNIX = datetime(1970, 1, 1, tzinfo=timezone.utc)


def audit_event(raw, epoch, cfg):
    text = raw.decode("utf-8").rstrip("\r\n")
    record = AUDIT.fullmatch(text)
    if not record:
        raise Invalid("invalid raw Linux Audit record")
    kind, seconds, fraction, sequence, message = record.groups()
    occurred = UNIX + timedelta(seconds=int(seconds), microseconds=int(fraction.ljust(6, "0")))
    if kind in {"CONFIG_CHANGE", "DAEMON_END"}:
        # Audit rules changed or the daemon stopped: coverage after this point is unknown or absent.
        return normalize({"os": "linux", "source": "auditd", "epoch": epoch, "record": f"{seconds}.{fraction}:{sequence}",
                          "event": kind, "time": occurred.isoformat(),
                          "data": {"source": "auditd", "state": "unknown" if kind == "CONFIG_CHANGE" else "degraded"}}, cfg)
    if kind != "SYSCALL":
        return None
    # Enriched audit records attach a second interpreted field set after the unit separator.
    data = dict(TOKEN.findall(message.partition("\x1d")[0]))
    arch = data.get("arch")
    if arch not in EXEC:
        raise Invalid("unsupported audit syscall architecture")
    if data.get("syscall") not in EXEC[arch] or data.get("success") == "no":
        return None
    if data.get("success") != "yes":
        raise Invalid("missing execution outcome")
    exe = data["exe"]
    if exe.startswith('"') and exe.endswith('"'):
        exe = exe[1:-1]
    else:
        # A name that is not UTF-8 keeps its bytes; normalize records it as an abnormal image.
        exe = bytes.fromhex(exe).decode("utf-8", "surrogateescape")
    return normalize({"os": "linux", "source": "auditd", "epoch": epoch, "record": f"{seconds}.{fraction}:{sequence}",
                      "event": "EXECVE", "time": occurred.isoformat(),
                      "data": {"image": exe, "pid": int(data["pid"]), "parent_pid": int(data["ppid"])}}, cfg)


def nft_event(raw, epoch, cfg):
    row = parse(raw)
    if not isinstance(row, dict):
        raise Invalid("expected journal JSON object")
    if row.get("_TRANSPORT") != "kernel":
        return None
    msg = row.get("MESSAGE")
    if not isinstance(msg, str) or not msg.startswith(("WARDBOOK_OUT_PERMIT ", "WARDBOOK_OUT_DENY ")):
        return None
    prefix, _, rest = msg.partition(" ")
    fields = dict(TOKEN.findall(rest))
    if fields.get("IN") or not fields.get("OUT"):
        raise Invalid("unexpected output chain interfaces")
    data = {"direction": "outbound", "decision": "permit" if prefix == "WARDBOOK_OUT_PERMIT" else "deny",
            "remote_ip": fields["DST"], "protocol": {"TCP": "tcp", "UDP": "udp", "ICMP": "icmp",
            "ICMPv6": "icmp", "ICMPV6": "icmp"}.get(fields.get("PROTO"), "other")}
    if "DPT" in fields:
        data["remote_port"] = int(fields["DPT"])
    cursor = row["__CURSOR"]
    if not isinstance(cursor, str) or not cursor:
        raise Invalid("missing journal cursor")
    occurred = UNIX + timedelta(microseconds=int(row["__REALTIME_TIMESTAMP"]))
    return normalize({"os": "linux", "source": "nftables", "epoch": epoch, "record": sha(cursor.encode()),
                      "event": "decision", "time": occurred.isoformat(), "data": data}, cfg)


def decoder(source, epoch, cfg):
    ident(epoch)
    if source not in {"auditd", "nftables"} or source not in cfg.channels or cfg.profile not in {"fixture", "linux"}:
        raise Invalid("Linux event source unavailable in profile")
    parser = audit_event if source == "auditd" else nft_event
    def decode(raw, number, saved, current=epoch):
        try:
            event = parser(raw, current, cfg)
            if event:
                event["capture"] = ("saved-" if saved else "live-") + source
            return event
        except (ValueError, KeyError, TypeError, OverflowError) as exc:
            return line_rejected(source, current, number, sha(raw), len(raw), reason_of(exc), cfg)
    return decode


def read_linux(path, epoch, cfg, source):
    decode = decoder(source, epoch, cfg)
    with path.open("rb") as handle:
        number = 0
        while raw := handle.readline(cfg.limit + 1):
            number += 1
            if len(raw) > cfg.limit or not raw.endswith(b"\n"):
                raise Invalid("oversized or unfinished native source line")
            event = decode(raw, number, True)
            if event:
                yield event


def watch_audit(root, path, epoch, cfg, seconds, *, stop=None, checkpoint=False):
    return watch_lines(root, path, epoch, cfg, seconds, "auditd", decoder("auditd", epoch, cfg),
                       stop=stop, checkpoint=checkpoint)
