"""The desktop notifier's feed: notices.json in the panel folder (soon-release plan, section 6.2).

snapshot.Writer.cycle calls Feed.publish after snapshot.js was written and saved. The feed is built from the
alert board the writer already holds (alerts.Board, folded from the journal); nothing here reads the journal or a
setting.

Shape (one JSON object, ASCII only, at most MAX_BYTES):
- type "wardbook-notice-v1"; seq: the snapshot sequence of the cycle that wrote it (rising, kept across restarts by
  the writer's state); written: when this feed was written; heartbeat: the service status heartbeat the same cycle
  read; journal_tip: sequence and digest of the newest journal record folded in;
- quiet_until: the end of the quiet start ([alerts] notify_quiet_until at 00:00 UTC, by default the journal's
  creation plus 7 days), null when [alerts] is off; critical_repeat_minutes: how often the notifier repeats an
  interrupt ([alerts] critical_repeat_minutes, default 60);
- alerts: "collected", "unknown" (the evaluator is failing or has not completed a pass) or "not_collected" ([alerts]
  off). Only "collected" means the open list is the evaluator's result; with the other two it is empty and the count
  is null, so an empty list never stands for "nothing found";
- counts: open alerts on the board, of them critical and high, acknowledged (left out of open) and not_listed (beyond
  the 32 listed, or left off the board for room);
- open: at most 32 entries, interrupt first, then notify, then digest; within a tier by severity, newest last
  evidence first, then id. Each: id, tier, rule, title, happened, done, not_done, undo, windows_notified.

Text: title is the rule's fixed title; done, not_done and undo come from TEXTS, fixed per rule; the one choice they
offer is to open the panel. Event text reaches the feed only in happened, cut by happened(): the severity word and the
subject always survive, the cut falls on the notes at the tail, and every escape is atomic. windows_notified is "no",
"unknown" or "yes" as the alert recorded it (only Defender rule blocks of event 1121 carry it), else null.

Tiers: critical is interrupt; high is notify within the budget, else digest; medium and info are digest. Budget: at
most [alerts] notify_high_per_hour (default 5) high alerts are newly given notify in any 60 minutes of the feed's
clock, newest evidence first; the rest get digest and keep it while they stay listed. The decisions live in memory:
after a restart at most one more budget's worth is given notify.

Written when the content (alerts, counts, open, quiet_until, critical_repeat_minutes) changed, when the last write is
60 seconds old, and every cycle while writes fail. A failed write raises OSError; the writer records it.
"""
from collections import deque
from datetime import datetime, timedelta, timezone
import json
import os

from . import alerts

NAME = "notices.json"
TYPE = "wardbook-notice-v1"
LISTED = 32
EVERY = 60  # seconds between writes when nothing changed
HOUR = 3600
SHOWN = 600  # hard cap of happened, after escaping; the severity word and the subject fit inside it by their bounds
MAX_BYTES = 262144  # the notifier's read cap (plan 6.3)
QUIET_DAYS = 7
DEFAULT_HIGH_PER_HOUR, DEFAULT_REPEAT_MINUTES = 5, 60
TIER_ORDER = {"interrupt": 0, "notify": 1, "digest": 2}
# The panel's HIDDEN list (panel/app/panel.html, kept equal by tests/test_notices.py): controls, bidirectional marks,
# overrides and isolates, zero-width, line and paragraph separators, fillers, variation selectors, tag characters.
HIDDEN = frozenset([*range(0x0000, 0x0020), *range(0x007F, 0x00A0), 0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4,
                    0x17B5, *range(0x180B, 0x1810), *range(0x200B, 0x2010), *range(0x2028, 0x202F),
                    *range(0x2060, 0x2070), 0x3164, *range(0xFE00, 0xFE10), 0xFEFF, 0xFFA0, *range(0xFFF0, 0xFFFC),
                    *range(0xE0000, 0xE1000)])
STATUSES = {"collected", "unknown", "not_collected"}

RECORDED = "Recorded in the wardbook journal and shown in the panel."
CHANGED_NOTHING = "wardbook did not block, remove or change anything."
# Per rule: (done, not_done, undo). Fixed text; never built from event text.
TEXTS = {
    "unknown-program": (RECORDED, CHANGED_NOTHING,
                        "Nothing was changed, so there is nothing to undo. If you did not start this program, open "
                        "the panel to see its path and hash."),
    "first-outbound": (RECORDED, "wardbook did not block the connection or change anything.",
                       "Nothing was changed, so there is nothing to undo. If the connection is unexpected, open the "
                       "panel to see the program and the address."),
    "defender-off": (RECORDED, "wardbook did not turn the protection back on.",
                     "An administrator turns the protection back on in Windows Security. Open the panel to see "
                     "which part is off."),
    "defender-exclusion": (RECORDED, "wardbook did not remove or undo the exclusion.",
                           "If you did not make this change, an administrator reverses it in Windows Security. Open "
                           "the panel to see the change."),
    "defender-setting": (RECORDED, "wardbook did not undo the setting change.",
                         "If you did not make this change, an administrator reverses it in Windows Security. Open "
                         "the panel to see the change."),
    "tamper-blocked": (RECORDED, CHANGED_NOTHING,
                       "Defender reported that it blocked the attempt; wardbook has nothing to undo. Open the panel "
                       "to see the event."),
    "malware": (RECORDED, "wardbook did not quarantine, remove or restore any file.",
                "Open the panel to see whether Defender's action succeeded. A failed action needs an administrator "
                "in Windows Security."),
    "log-cleared": (RECORDED, "wardbook cannot restore what was cleared and did not try.",
                    "A cleared log cannot be restored. Open the panel to see the recording gap."),
    "audit-policy": (RECORDED, "wardbook did not restore the audit policy.",
                     "If you did not change it, an administrator restores the audit policy. Open the panel to see "
                     "the event."),
    "collector-gap": (RECORDED, "wardbook did not restart or repair the collector.",
                      "Nothing was changed, so there is nothing to undo. Open the panel to see which part is "
                      "unhealthy and since when."),
    "service-overdue": (RECORDED, "wardbook did not restart the service.",
                        "An administrator starts the wardbook service. Open the panel to see its last report."),
    "checkpoint-overdue": (RECORDED, "wardbook did not sign a checkpoint; only the owner can.",
                           "Nothing was changed, so there is nothing to undo. Open the panel to see the newest "
                           "checkpoint."),
    "receipt-chain": (RECORDED, "wardbook did not repair or replace any receipt.",
                      "Nothing was changed, so there is nothing to undo. Open the panel to see which receipt "
                      "failed."),
    "app-block": (RECORDED, "wardbook did not allow or block the item; application control did.",
                  "To allow the item, an administrator changes the application control policy. Open the panel to "
                  "see the item."),
    "app-policy": (RECORDED, "wardbook did not remove the policy.",
                   "If you did not deploy this policy, an administrator removes it. Open the panel to see the "
                   "policy."),
    "firewall-block": (RECORDED, "wardbook did not allow or block the connection; the firewall did.",
                       "Nothing was changed by wardbook, so there is nothing to undo. Open the panel to see the "
                       "program."),
    "firewall-change": (RECORDED, "wardbook did not restore the firewall policy.",
                        "If you did not change it, an administrator restores the firewall policy. Open the panel to "
                        "see the change."),
    "defender-rule": (RECORDED, "wardbook did not block or allow the program; Defender's rule did.",
                      "Nothing was changed by wardbook, so there is nothing to undo. Open the panel to see the rule "
                      "and the program."),
    "protection-stale": (RECORDED, "wardbook did not update Defender.",
                         "Defender updates itself. If it stays stale, an administrator updates it in Windows "
                         "Security. Open the panel to see the ages."),
    "alert-limit": (RECORDED, "wardbook did not open an alert of its own for every new subject.",
                    "Nothing was changed, so there is nothing to undo. Open the panel to review and close alerts."),
}


def units(text):
    """Event text as the feed shows it: every character str.isprintable() rejects (as events.escaped does: controls,
    format characters such as bidirectional marks and tag characters, separators, lone surrogates, unassigned) and
    every character of the panel's HIDDEN list becomes \\x{...}, one escape per character."""
    return [f"\\x{{{ord(c):x}}}" if not c.isprintable() or ord(c) in HIDDEN else c for c in text]


def clip(parts, limit):
    """The longest prefix of escaped units within `limit` code points; an escape is never cut in half."""
    out, size = [], 0
    for unit in parts:
        if size + len(unit) > limit:
            break
        out.append(unit)
        size += len(unit)
    return "".join(out), size


def shown(text, limit=SHOWN):
    """One piece of event text escaped, at most `limit` code points, the head kept."""
    return clip(units(text), limit)[0]


def happened(meaning):
    """The alert's meaning cut for the feed: "<severity>. <subject>. Seen N times, first ..., last ... <notes>" keeps
    its head (the severity word and the subject, which is the outside text the notice exists to show) and the cut
    falls on the notes at the tail, marked "…"; an escape is never cut in half. Plan 2.2's tail rule was written for
    lists of paths; here the head is the useful part. A head alone over the hard cap is itself cut at the tail."""
    head, seen, notes = meaning.partition(". Seen ")
    head_parts = units(head)
    head_text, size = clip(head_parts, SHOWN - 1)
    if size < sum(map(len, head_parts)):
        return head_text + "…"
    body = units(". Seen " + notes) if seen else []
    text, used = clip(body, SHOWN - 1 - size)
    return head_text + text + ("…" if used < sum(map(len, body)) else "")


def stamp(when):
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Quiet(OSError):
    """The quiet start could not be read; the feed is then not written (the writer's OSError path records it)."""


def quiet_until(root, options):
    """The end of the quiet start as a UTC time: the signed date at 00:00, else the journal's creation (the birth
    time of its identity.json, written once by journal.init) plus QUIET_DAYS. None when [alerts] is off. A missing
    identity.json raises Quiet (an OSError) whose text names this, not the write."""
    if not options.get("enabled"):
        return None
    if "notify_quiet_until" in options:
        day = datetime.fromisoformat(str(options["notify_quiet_until"]))
        return stamp(day.replace(tzinfo=timezone.utc))
    try:
        made = os.stat(root / "identity.json")
    except OSError as exc:
        raise Quiet(f"{NAME} not written: quiet_until could not read the journal creation time "
                    f"({type(exc).__name__}: {exc.strerror or exc})") from exc
    # Windows Python 3.11 has no st_birthtime; its st_ctime is the creation time. Elsewhere st_ctime is not.
    born = made.st_ctime if os.name == "nt" and not hasattr(made, "st_birthtime") else made.st_birthtime
    return stamp(datetime.fromtimestamp(born, timezone.utc) + timedelta(days=QUIET_DAYS))


def acknowledged(item):
    """Acknowledged and not reopened since (as Board.block words it)."""
    return item["acked"] is not None and item["acked"] >= item["novelty"]


class Feed:
    """Builds and publishes notices.json; holds the budget decisions and the last content written."""

    def __init__(self, root, directory):
        self.root, self.directory = root, directory
        self.decided = {}  # alert id -> tier, for the high alerts listed
        self.spent = deque()  # feed times (epoch seconds) at which a high alert was given notify
        self.content = None  # the content of the last successful write
        self.at = None  # its time (epoch seconds)
        self.failure = None  # the reason of the last failed write, until one succeeds

    def tiers(self, items, now, per_hour):
        """Tier of each listed item; budget decisions for new high alerts, newest evidence first."""
        clock = now.timestamp()
        while self.spent and self.spent[0] <= clock - HOUR:
            self.spent.popleft()
        listed = {i["id"] for i in items}
        self.decided = {k: v for k, v in self.decided.items() if k in listed}
        for item in sorted((i for i in items if i["rank"] == alerts.RANK["high"] and i["id"] not in self.decided),
                           key=lambda i: (-i["last_t"], i["id"])):
            if len(self.spent) < per_hour:
                self.decided[item["id"]] = "notify"
                self.spent.append(clock)
            else:
                self.decided[item["id"]] = "digest"
        return {i["id"]: "interrupt" if i["rank"] == alerts.RANK["critical"] else
                self.decided[i["id"]] if i["rank"] == alerts.RANK["high"] else "digest" for i in items}

    def build(self, board, status, options, now):
        """The content: everything but seq, written, heartbeat and journal_tip."""
        if status not in STATUSES:
            raise ValueError(f"unknown alerts status {status!r}")
        base = {"quiet_until": quiet_until(self.root, options),
                "critical_repeat_minutes": options.get("critical_repeat_minutes", DEFAULT_REPEAT_MINUTES),
                "alerts": status}
        if status != "collected":
            return {**base, "counts": None, "open": []}
        items = list(board.open.values())
        waiting = [i for i in items if not acknowledged(i)]
        tier = self.tiers(waiting, now, options.get("notify_high_per_hour", DEFAULT_HIGH_PER_HOUR))
        waiting.sort(key=lambda i: (TIER_ORDER[tier[i["id"]]], i["rank"], -i["last_t"], i["id"]))
        entries = []
        for item in waiting[:LISTED]:
            done, not_done, undo = TEXTS[item["rule"]]
            entries.append({"id": item["id"], "tier": tier[item["id"]], "rule": item["rule"],
                            "title": alerts.RULES[item["rule"]][0], "happened": happened(item["meaning"]),
                            "done": done, "not_done": not_done, "undo": undo,
                            "windows_notified": item.get("windows_notified")})
        counts = {"open": len(items), "critical": sum(i["rank"] == alerts.RANK["critical"] for i in items),
                  "high": sum(i["rank"] == alerts.RANK["high"] for i in items),
                  "acknowledged": len(items) - len(waiting),
                  "not_listed": max(0, len(waiting) - LISTED) + board.evicted}
        return {**base, "counts": counts, "open": entries}

    def publish(self, write, board, status, options, now, seq, heartbeat, tip):
        """Write notices.json through write(directory, data, name) when due; True when written. An OSError from the
        write is raised; the caller records it in self.failure, which makes the next call write again."""
        content = self.build(board, status, options, now)
        clock = now.timestamp()
        if self.failure is None and content == self.content and self.at is not None and clock - self.at < EVERY:
            return False
        doc = {"type": TYPE, "seq": seq, "written": stamp(now), "heartbeat": heartbeat,
               "journal_tip": {"sequence": tip.sequence, "digest": tip.digest.hex()}, **content}
        data = (json.dumps(doc, ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
        if len(data) > MAX_BYTES:  # 32 entries of ~400-byte texts against 244 KiB: not reachable today, so uncaught
            raise ValueError(f"notices.json would be {len(data)} bytes; the limit is {MAX_BYTES}")
        write(self.directory, data, NAME)
        self.failure, self.content, self.at = None, content, clock
        return True
