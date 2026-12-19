"""Read local Windows Event Log channels and EVTX archives through wevtapi."""
from contextlib import ExitStack, contextmanager
import ctypes as ct
from ctypes import wintypes as win
import os
import re
import time
from xml.sax.saxutils import escape

from . import journal
from .codec import Invalid, canonical, sha, utc_now
from .events import flag, generation, ident, rule_result
from .windows_xml import CHANNELS, decode_xml, reason_of, rejected, scan

RENDER_CAP = 4 * 1024 * 1024  # Hard memory bound for one rendering; the configured limit applies afterwards.
STALE = {1168, 15011, 15012}  # ERROR_NOT_FOUND, EVT_QUERY_RESULT_STALE, EVT_QUERY_RESULT_INVALID_POSITION


class SourceError(RuntimeError):
    """An event-source failure, distinct from a journal I/O error."""

    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


class Oversize(SourceError):
    """One rendering exceeds the hard cap. The event is recorded as a rejection, not a source failure."""

    def __init__(self, size):
        super().__init__("rendered event exceeds its configured size")
        self.size = size


# What a refused read of the Security log means for the resident service, said where the failure is recorded: the
# journal's windows_source_error entry, the service's health statement and the panel all carry this text, and the last
# two keep 300 characters of "SourceError: " and the message (service.describe, snapshot.text), so the whole of it
# has to fit (tests/test_event_adapters.py measures it). The Security log's access list grants read to SYSTEM, to
# Administrators and to the group Event Log Readers, and to no service: read on the test machine (Windows 11 build
# 26300.9457), where the subscription of a service that was not a member was refused with error 5. A service's groups
# are fixed when it starts, hence the restart. A watch-windows run by hand reads the log when it is elevated
# (Administrators) or when its user is a member of that group, which an unelevated session keeps; the text names both
# (not tried on the test machine).
SECURITY_DENIED = ("access denied to the Security log: NT SERVICE\\WardbookAudit must be a member of Event Log Readers "
                   "(S-1-5-32-573), then the service restarted; Install-Wardbook.ps1 -Upgrade adds it. By hand: run elevated, "
                   "or as a member of that group")


def checked(value, operation):
    if not value:
        code = ct.get_last_error()
        raise SourceError(f"{operation} failed (Windows error {code})", code)
    return value


def selections(source):
    provider, channel, codes, extra = CHANNELS[source]
    return ((provider, channel, codes),) + extra


def xpath(pairs):
    terms = [f"Provider[@Name='{provider}'] and ({' or '.join(f'EventID={c}' for c in codes)})" for provider, codes in pairs]
    return "*[System[" + (terms[0] if len(terms) == 1 else " or ".join(f"({t})" for t in terms)) + "]]"


def query_for(source, *, archive=False):
    """XPath over the source's own channel; an archive query also selects the other channels' IDs."""
    own = CHANNELS[source][1]
    return xpath([(provider, codes) for provider, channel, codes in selections(source) if archive or channel == own])


def query_list(source):
    """A structured query when the source also reads another channel (log-clear events in System)."""
    paths = {}
    for provider, channel, codes in selections(source):
        paths.setdefault(channel, []).append((provider, codes))
    if len(paths) == 1:
        return None
    clauses = []
    for channel, pairs in paths.items():
        for provider, codes in pairs:
            for start in range(0, len(codes), 8):
                query = xpath([(provider, codes[start:start + 8])])
                clauses.append(f'<Select Path="{escape(channel)}">{escape(query)}</Select>')
    return '<QueryList><Query Id="0">' + "".join(clauses) + "</Query></QueryList>"


class EventLog:
    def __init__(self):
        if os.name != "nt":
            raise Invalid("native Event Log reading requires Windows")
        self.events = ct.WinDLL("wevtapi", use_last_error=True)
        self.kernel = ct.WinDLL("kernel32", use_last_error=True)
        handle, number, text = win.HANDLE, win.DWORD, win.LPCWSTR
        pointer = ct.POINTER(number)
        for dll, name, returns, args in (
            (self.events, "EvtQuery", handle, [handle, text, text, number]),
            (self.events, "EvtSubscribe", handle, [handle, handle, text, text, handle, handle, handle, number]),
            (self.events, "EvtNext", win.BOOL, [handle, number, ct.POINTER(handle), number, number, pointer]),
            (self.events, "EvtRender", win.BOOL, [handle, handle, number, number, handle, pointer, pointer]),
            (self.events, "EvtCreateBookmark", handle, [text]),
            (self.events, "EvtUpdateBookmark", win.BOOL, [handle, handle]),
            (self.events, "EvtClose", win.BOOL, [handle]),
            (self.kernel, "CreateEventW", handle, [handle, win.BOOL, win.BOOL, text]),
            (self.kernel, "WaitForSingleObject", number, [handle, number]),
            (self.kernel, "CloseHandle", win.BOOL, [handle]),
        ):
            function = getattr(dll, name)
            function.restype, function.argtypes = returns, args

    def render(self, handle, flag, limit):
        used, count = win.DWORD(), win.DWORD()
        render = self.events.EvtRender
        ok = render(None, handle, flag, 0, None, ct.byref(used), ct.byref(count))
        if ok or ct.get_last_error() != 122:  # ERROR_INSUFFICIENT_BUFFER
            raise SourceError(f"unable to size rendered event (Windows error {ct.get_last_error()})")
        if used.value < 2 or used.value % 2:
            raise SourceError("rendered event has invalid length")
        if used.value > limit:
            raise Oversize(used.value)
        buffer = ct.create_unicode_buffer(used.value // 2)
        checked(render(None, handle, flag, ct.sizeof(buffer), buffer, ct.byref(used), ct.byref(count)), "EvtRender")
        return buffer[:used.value // 2].removesuffix("\x00")  # Keep an embedded NUL; .value would stop at it.

    def lookup(self, channel, record):
        """The current rendering of one record of a live channel, or None when the channel no longer holds it."""
        query = checked(self.events.EvtQuery(None, channel, f"*[System[EventRecordID={record}]]", 0x101), "EvtQuery")
        try:
            with self.batch(query, 0xFFFFFFFF) as handles:
                return self.render(handles[0], 1, RENDER_CAP) if handles else None
        finally:
            self.events.EvtClose(query)

    @contextmanager
    def batch(self, subscription, timeout_ms):
        handles = (win.HANDLE * 16)()
        count = win.DWORD()
        ok = self.events.EvtNext(subscription, len(handles), handles, timeout_ms, 0, ct.byref(count))
        if not ok:
            error = ct.get_last_error()
            if error not in (259, 1460):  # ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT
                raise SourceError(f"EvtNext failed (Windows error {error})", error)
        active = handles[:count.value] if ok else []
        try:
            yield active
        finally:
            for handle in active:
                self.events.EvtClose(handle)

    @contextmanager
    def subscribe(self, source, prior):
        with ExitStack() as stack:
            signal = checked(self.kernel.CreateEventW(None, False, False, None), "CreateEventW")
            stack.callback(self.kernel.CloseHandle, signal)
            bookmark = checked(self.events.EvtCreateBookmark(prior), "EvtCreateBookmark")
            stack.callback(self.events.EvtClose, bookmark)
            flags = 0x10000 | (3 if prior else 2)  # Strict resume or oldest retained record
            structured = query_list(source)
            channel, query = (None, structured) if structured else (CHANNELS[source][1], query_for(source))
            try:
                sub = checked(self.events.EvtSubscribe(None, signal, channel, query,
                                                       bookmark if prior else None, None, None, flags), "EvtSubscribe")
            except SourceError as exc:
                # ERROR_ACCESS_DENIED on the Security log: the cause and the remedy, with the call and the Windows
                # error number kept in front. Every other channel and every other error: as they were.
                if exc.code == 5 and any(channel == "Security" for _, channel, _ in selections(source)):
                    raise SourceError(str(exc) + ": " + SECURITY_DENIED, exc.code) from exc
                raise
            stack.callback(self.events.EvtClose, sub)
            yield sub, bookmark, signal

    def wait(self, signal, timeout_ms):
        """Whether the subscription's signal event was set (new matching events) within timeout_ms.

        Pull model: once EvtNext has returned ERROR_NO_MORE_ITEMS, the next EvtNext on that subscription fails with
        ERROR_INVALID_OPERATION (4317) until the signal event is set; so the drained subscription is waited on here."""
        result = self.kernel.WaitForSingleObject(signal, timeout_ms)
        if result == 0:  # WAIT_OBJECT_0
            return True
        if result == 258:  # WAIT_TIMEOUT
            return False
        code = ct.get_last_error()
        raise SourceError(f"WaitForSingleObject failed (result {result}, Windows error {code})", code)

    def records(self, handles, cfg, epoch, capture, host=None, boot=None, source=None):
        """Decode each event alone. One that cannot be decoded becomes a rejection entry; the rest continue.
        A rendering over the configured input limit is still decoded (mapped fields are capped and salvaged),
        and flagged with its length and digest, so a long command line cannot hide the event.

        epoch is a string or a callable that receives the event's scanned System values and returns one."""
        for handle in handles:
            size = None
            try:
                text = self.render(handle, 1, RENDER_CAP)
            except Oversize as exc:
                text, size = None, exc.size
            native = scan(text or "")
            raw = b"" if text is None else text.encode("utf-8", "surrogatepass")
            if raw:
                native["sha256"] = sha(raw)
            current = epoch(native) if callable(epoch) else epoch
            reason = "rendering exceeds hard cap" if text is None else None
            if reason is None:
                try:
                    for ev in decode_xml(raw, current, cfg, host, boot, capture=capture, owner=source):
                        if len(raw) > cfg.limit and ev["action"] != "input_rejected":
                            ev["fields"].update(input_bytes=len(raw), input_sha256=native["sha256"])
                            flag(ev["fields"], "input")
                        yield ev
                    continue
                except ValueError as exc:  # Raised before the event's first yield: the whole rendering failed.
                    reason = reason_of(exc)
            locator = (native.get("record") or sha(raw)) if raw else [size, utc_now()]
            key = sha(canonical(["windows-rejected", source, current, native.get("channel"), locator]))
            yield rejected(raw, reason, cfg, key, native, 1, source=source, epoch=current, capture=capture, size=size)


def read_evtx(path, epoch, cfg, host=None, boot=None):
    ident(epoch)
    api = EventLog()
    sources = sorted(cfg.channels.intersection(CHANNELS))
    if not sources or cfg.profile not in {"windows", "fixture"}:
        raise Invalid("configuration has no Windows event sources")
    filename = str(path.resolve(strict=True))
    for source in sources:
        queries = [query_for(source, archive=True)]
        if any(len(codes) > 8 for _, _, codes in selections(source)):
            queries = [xpath([(provider, codes[start:start + 8])]) for provider, _, codes in selections(source)
                       for start in range(0, len(codes), 8)]
        for expression in queries:
            query = checked(api.events.EvtQuery(None, filename, expression, 0x102), "EvtQuery")
            try:
                while True:
                    with api.batch(query, 0xFFFFFFFF) as handles:
                        if not handles:
                            break
                        yield from api.records(handles, cfg, epoch, "saved-windows-evtx", host, boot, source)
            finally:
                api.events.EvtClose(query)


def watch_windows(root, source, epoch, cfg, seconds, *, stop=None):
    ident(epoch)
    if source not in CHANNELS or source not in cfg.channels or cfg.profile not in {"fixture", "windows"}:
        raise Invalid("Windows source unavailable in profile")
    if not 0 < seconds <= 86400:
        raise Invalid("collection duration must be between 1 and 86400 seconds")
    api = EventLog()
    prior = last = mark = None
    number = 0
    since = utc_now()

    def bookmark_of(row):
        ev = row["evidence"]
        return (ev["source"], ev["action"], ev.get("epoch")) == ("wardbook", "windows_bookmark", epoch) and (
            ev["fields"].get("source") == source)
    row = journal.newest(root, bookmark_of)
    if row:
        saved = row["evidence"]["fields"]
        prior, since = saved["bookmark"], row["ingested"]
        number = int(saved.get("generation", "0"))
        last = int(saved["record"]) if "record" in saved else None
        mark = (saved.get("record_time"), saved.get("record_sha256"))
    resumed = prior is not None
    channel = CHANNELS[source][1]
    seen = written = 0
    batch = []

    def gap(action, detected):
        # The channel restarted its numbering or lost our position: continue under the next generation.
        nonlocal number, last, since
        end = utc_now()
        batch.append({"source": "wardbook", "action": action, "class": "health", "epoch": epoch, "record": source,
                      "occurred": end, "basis": "observed", "config": cfg.revision,
                      "key": sha(canonical([action, source, epoch, number, since, end])),
                      "fields": {"source": source, "state": "degraded", "interval_start": since, "interval_end": end,
                                 "detected": detected, "previous_generation": str(number),
                                 "generation": str(number + 1)}})
        number, last, since = number + 1, None, end

    def epoch_for(native):
        nonlocal last, mark
        if native.get("channel") == channel and re.fullmatch(r"[0-9]{1,20}", native.get("record") or ""):
            record = int(native["record"])
            if last is not None and record <= last:
                gap("source_log_cleared", f"record ID {record} after {last}")
            last, mark = record, (native.get("time"), native.get("sha256"))
        return generation(epoch, number)

    def changed():
        """Why the last bookmarked record is no longer the event that was read there, or None."""
        try:
            text = api.lookup(channel, last)
        except SourceError as exc:
            return f"bookmarked record {last} is unreadable ({exc})"
        if text is None:
            return f"bookmarked record {last} is no longer retained"
        if (scan(text).get("time"), sha(text.encode("utf-8", "surrogatepass"))) != mark:
            return f"bookmarked record {last} holds a different event"
        return None

    deadline = time.monotonic() + seconds
    try:
        with ExitStack() as stack:
            if prior is not None and last is not None and (problem := changed()):
                # Cleared or replaced while stopped, then regrown past the saved ID: read from the oldest retained
                # record so a retained clear event (1102/104) is collected, under the next generation.
                gap("source_log_cleared", problem + "; the log was cleared or replaced while the collector was not running")
                written += journal.append(root, batch)["accepted"]
                batch, prior = [], None
            try:
                subscription, bookmark, signal = stack.enter_context(api.subscribe(source, prior))
            except SourceError as exc:
                if prior is None or exc.code not in STALE:
                    raise
                gap("windows_bookmark_lost", f"saved bookmark refused (Windows error {exc.code})")
                written += journal.append(root, batch)["accepted"]
                batch, prior = [], None
                subscription, bookmark, signal = stack.enter_context(api.subscribe(source, None))
            drained = False  # EvtNext returned no events: call it again only after the signal event (see wait).
            while (remaining := deadline - time.monotonic()) > 0:
                if stop is not None and stop.is_set():
                    break
                if drained:
                    drained = not api.wait(signal, min(500, int(remaining * 1000)))
                    continue
                with api.batch(subscription, min(500, int(remaining * 1000))) as handles:
                    if not handles:
                        drained = True
                        continue
                    batch = []
                    for event in api.records(handles, cfg, epoch_for, "live-windows-channel", source=source):
                        batch.append(event)
                        verdict = rule_result(event)
                        if verdict:
                            batch.append(verdict)
                    checked(api.events.EvtUpdateBookmark(bookmark, handles[-1]), "EvtUpdateBookmark")
                    xml = api.render(bookmark, 2, 8192)
                    fields = {"source": source, "state": "healthy", "bookmark": xml, "generation": str(number)}
                    if last is not None:
                        # Enough about the last record read to recognise it again at the next start.
                        fields.update(record=str(last), record_time=mark[0], record_sha256=mark[1])
                    # At most 16 events, 16 verdicts, two gaps and one cursor fit in one sealed journal batch.
                    batch.append({"source": "wardbook", "action": "windows_bookmark", "class": "health",
                                  "epoch": epoch, "record": source, "occurred": None, "basis": "observed",
                                  "key": sha(canonical(["windows_bookmark", source, epoch, number, xml])),
                                  "config": cfg.revision, "fields": fields})
                    written += journal.append(root, batch)["accepted"]
                    seen += len(handles)
                    since = utc_now()
    except SourceError as exc:
        end = utc_now()
        journal.append(root, [{"source": "wardbook", "action": "windows_source_error", "class": "health",
                               "epoch": epoch, "record": source, "occurred": end, "basis": "observed",
                               "key": sha(canonical(["windows_source_error", source, epoch, since, end])),
                               "config": cfg.revision, "fields": {"source": source, "state": "degraded",
                               "interval_start": since, "interval_end": end, "error": str(exc)}}])
        raise
    return {"source": source, "native_records_read": seen, "journal_entries_added": written,
            "resumed": resumed, "generation": number,
            "coverage": "selected events retained by the named Windows channel"}
