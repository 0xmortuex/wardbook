"""Read-time projections over verified evidence. Preserve ambiguous identities."""
from collections import defaultdict


class ProcessIndex:
    def __init__(self, records):
        self.starts = defaultdict(list)
        self.ends = defaultdict(list)
        self.by_pid = defaultdict(list)
        for rec in records:
            ev = rec["evidence"]
            if ev["source"] != "sysmon":
                continue
            fields = ev["fields"]
            guid = fields.get("process_guid")
            if not guid:
                continue
            key = (self.scope(ev), guid.lower())
            if ev["action"] == "process_start":
                self.starts[key].append(ev)
                # A PID also needs a shared, explicit cross-channel scope.
                if ev.get("host") and ev.get("boot") and fields.get("pid") is not None:
                    self.by_pid[(key[0], fields["pid"])].append(ev)
            elif ev["action"] == "process_end":
                self.ends[key].append(ev)

    @staticmethod
    def scope(ev):
        if ev.get("host") and ev.get("boot"):
            return (ev["os"], ev["host"], ev["boot"])
        return (ev["os"], ev["source"], ev["epoch"], "native")

    def link(self, ev):
        fields = ev["fields"]
        if ev["class"] not in {"downloads", "files", "connections"}:
            return None
        scope = self.scope(ev)
        moment = ev["occurred"]
        guid = fields.get("process_guid")
        if guid:
            candidates = [s for s in self.starts.get((scope, guid.lower()), []) if s["occurred"] <= moment]
            method = "native process GUID"
        elif fields.get("pid") is not None and ev.get("host") and ev.get("boot"):
            candidates = []
            for start in self.by_pid.get((scope, fields["pid"]), []):
                if start["occurred"] > moment:
                    continue
                key = (scope, start["fields"]["process_guid"].lower())
                ends = self.ends.get(key, [])
                if len(ends) != 1 or ends[0]["occurred"] < start["occurred"]:
                    return None
                if moment in (start["occurred"], ends[0]["occurred"]):
                    return None
                if moment < ends[0]["occurred"]:
                    candidates.append(start)
            method = "PID within observed lifetime"
        else:
            return None
        if len(candidates) != 1:
            return None
        # A salvaged image is an escaped, capped stand-in: its length, digest and marker go with it.
        start = candidates[0]["fields"]
        return {"basis": "inferred", "method": method, "source_key": candidates[0]["key"], "image": start.get("image"),
                **{k: start[k] for k in ("image_bytes", "image_sha256", "abnormal") if k in start}}
