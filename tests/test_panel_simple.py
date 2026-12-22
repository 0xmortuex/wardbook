"""The panel's simple pages: the page's own code runs under Node with a stub document, on changed sample snapshots.

What is checked: every fact and every alert ends up in exactly one of the four areas, nothing is Good without a current
snapshot that says so, every alert rule has its plain words, and times are the PC's local time.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest

from wardbook import alerts

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "panel" / "app" / "panel.html").read_text(encoding="utf-8")
NODE = shutil.which("node")
END = "startTimers();\n})();"

# A document that accepts everything and does nothing; only the two data blocks are real. The page's functions are handed
# out at the end of its own closure, so what runs is the shipped code.
STUB = r"""
"use strict";
const vm = require("node:vm"), {script, schema, demo, calls} = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const any = new Proxy(function(){}, {get:(t, k) => k === Symbol.iterator ? function*(){} : k === Symbol.toPrimitive ? () => "" : k === "length" ? 0 : any,
  apply:() => any, construct:() => any, set:() => true});
const data = {"#wb-schema":{textContent:schema}, "#wb-demo":{textContent:demo}};
const document = new Proxy({querySelector:(s) => data[s] || any, querySelectorAll:() => [], hidden:false, title:""}, {get:(t, k) => k in t ? t[k] : any, set:() => true});
class Node {} Object.defineProperty(Node, Symbol.hasInstance, {value:() => true});
const store = {}, out = {};
const box = {document, Node, URLSearchParams, console, setInterval:() => 0, clearInterval(){}, setTimeout:() => 0, clearTimeout(){}, matchMedia:() => ({matches:false, addEventListener(){}}),
  location:{search:"", hash:"", replace(){}}, trustedTypes:{createPolicy:(n, p) => p}, CSS:{escape:(s) => s}, addEventListener(){}, scrollTo(){},
  localStorage:{getItem:(k) => k in store ? store[k] : null, setItem:(k, v) => { store[k] = v; }}, store, out, calls};
box.window = box; vm.createContext(box);
vm.runInContext(script, box);
process.stdout.write(JSON.stringify(out));
"""
# Plain form of a model for Python: text only. Snapshot text is marked, so a test can see it is not the page's own.
HOOK = r"""
startTimers();
const flat = (v) => [].concat(v).map(k => isT(k) ? "{" + k.s + "}" : String(k)).join("");
for (const [name, snap, ahead, answers] of calls){
  Object.assign(st, {phase:"waiting", reason:"", snap:null, maxSeq:0, lastWritten:null, booted:true});
  let restore = null;
  if (ahead != null){ const real = Date.now, t0 = Date.parse(snap.written) + ahead * 1000; Date.now = () => t0; restore = () => { Date.now = real; }; }
  snap === "missing" ? accept("missing") : accept("ok", JSON.parse(JSON.stringify(snap)));
  const r = {phase:st.phase};
  if (ok()){
    const m = simple(), f = facts(), a = allAlerts(), gs = m.areas.flatMap(x => [...x.look, ...x.notes, ...x.known]);
    r.facts = f.length; r.alerts = a.length; r.sameFacts = f.every((x, i) => flat(x.t) === flat(m.facts[i].t));
    r.factPlaces = m.facts.map(x => gs.filter(g => x.key === "alert" ? g.alerts.includes(x.ref) : g.facts.includes(x)).length);
    r.wordless = f.filter(x => x.key !== "alert" && !own(SAY, x.key)).map(x => flat(x.t));
    r.alertPlaces = m.alerts.map(x => gs.filter(g => g.alerts.includes(x)).length);
    r.areas = Object.fromEntries(m.areas.map(x => [x.id, {lv:x.lv, text:flat(x.text), parts:x.parts.map(p => [p.lv, p.t]), notes:x.notes.map(g => flat(g.title)), known:x.known.map(g => g.id),
      look:x.look.map(g => ({id:g.id, lv:g.lv, title:flat(g.title), why:flat(g.why || ""), when:g.when, n:g.n, extra:g.extra, todo:g.todo.length, ask:g.ask, done:g.done}))}]));
    if (!m.stale){ const x = headline(m); r.head = x.head; r.sub = flat(x.sub.filter(y => typeof y === "string")); }
    else r.head = troubleOf().head;
    const day = dayParts(), first = firstArea(m);
    r.cards = Object.fromEntries(m.areas.map(x => [x.id, x.facts])); r.counts = dayCounts(); r.marks = dayMarks().map(x => [x.lv, x.t]);
    r.day = day && day.reduce((c, x) => ({...c, [x.k || "seen"]:(c[x.k || "seen"] || 0) + 1}), {}); r.dayLength = day && day.length;
    r.events = happened() && happened().map(e => [localDay(e.time).day, localDay(e.time).time, e.lv, flat(e.t)]); r.first = first && first.id;
  } else r.head = PLAIN[st.phase].head;
  // Answers given on this snapshot, then read again from what was saved: "id" is known, "!id" is asked again.
  (answers || []).forEach(x => setKnown(x.replace("!", ""), x[0] === "!" ? null : simple().areas.flatMap(y => y.look).find(g => g.id === x)));
  if (answers){ r.note = known.note; known.m = {}; readKnown(); }
  viewStart();   // builds without an error in every state
  r.todo1 = (ok() ? PLAIN.stale : PLAIN[st.phase]).todo[0];
  out[name] = r; if (restore) restore();
}
out.say = Object.fromEntries(Object.entries(SAY).map(([k, v]) => [k, {area:v.area, lv:typeof v.lv === "function" ? "fn" : v.lv, t:!!v.t, todo:typeof v.todo === "function" || !!(v.todo && v.todo.length)}]));
out.states = Object.keys(STATES); out.plain = Object.keys(PLAIN); out.areaNames = AREAS.map(x => x.id); out.tabs = TABS.map(t => t.id);
out.routes = Object.fromEntries(["", "#start", "#alerts", "#overview/noboot", "#area/backups", "#area/nope", "#settings", "#<img>"].map(x => { location.hash = x; return [x, route()]; }));
location.hash = "";
out.fonts = {first:font.id};
loadFont(); store["wardbook.font"] = "sitka"; loadFont(); out.fonts.saved = font.id; font.id = "candara";
store["wardbook.font"] = "comic"; loadFont(); out.fonts.bad = [font.id, font.note];
render = () => {}; pickFont("verdana"); out.fonts.picked = [font.id, store["wardbook.font"], font.note];
const bad = (v) => { store["wardbook.known"] = v; known.note = ""; readKnown(); return [Object.keys(known.m), known.note]; };
out.badAnswers = ["{", "[1]", "7", '{"malware":1,"nope":{"t":"2026-11-29T14:00:00Z","n":1,"ids":{}},"log-cleared":{"t":"soon","n":1,"ids":{}},"disk":{"t":"2026-11-29T14:00:00Z","n":0,"more":0,"ids":{}}}'].map(bad);
localStorage.setItem = () => { throw new Error("refused"); }; pickFont("segoe"); out.fonts.refused = [font.id, font.note];
setKnown("disk", null); out.answerRefused = known.note;
out.opens = {addr:OPENS.map(o => o[2]), labels:OPENS.map(o => o[1]),
  pick:[OPEN_VTP, "If not: " + low1(FULL_SCAN), "Choose Manage settings, then Add or remove exclusions.", "Choose Protection history and open the newest entry.",
    KNOW_IT[1], "If not, someone with administrator rights may have used this PC. Change your Windows password.", RESTART, TECH].map(openOf),
  snapshotText:openOf(new Txt("Choose Manage settings"))};
})();"""


def sample(name="healthy"):
    return json.loads((ROOT / "panel" / "samples" / f"{name}.json").read_text(encoding="utf-8"))


def changed(edit, name="healthy"):
    doc = sample(name)
    edit(doc)
    return doc


def alert(rule, severity="high", subject="C:\\Users\\example\\tool.exe", count=1, last="2026-11-29T14:28:00Z", **more):
    return {"id": "a" * 32, "severity": severity, "title": "Title of " + rule, "rule": rule, "opened": "2026-11-29T10:00:00Z",
            "meaning": f"{severity.capitalize()}. {subject}. Seen {count} time{'s' * (count != 1)}, first 2026-11-29T10:00:00Z, "
                       f"last {last}.", "evidence": [], "advice": [], **more}


def opened(*items, rules=None):
    def edit(doc):
        doc["alerts"]["open"] = list(items)
        for rule, note in (rules or {}).items():
            doc["alerts"]["rules"].append({"id": rule, "status": "reduced", "note": note})
    return changed(edit)


def run(calls, zone="UTC"):
    script = re.search(r"<script>(.*?)</script>", PAGE, re.S)[1]
    assert script.count(END) == 1
    blocks = {k: re.search(rf'id="wb-{k}">(.*?)</script>', PAGE, re.S)[1] for k in ("schema", "demo")}
    # ahead is the PC's clock against `written`, so that a sample of a fixed date is current.
    rows = [[name, doc, *(rest or [2])] for name, doc, *rest in calls]
    done = subprocess.run([NODE, "-e", STUB], input=json.dumps({"script": script.replace(END, HOOK), **blocks, "calls": rows}),
                          capture_output=True, encoding="utf-8", timeout=60, env={**os.environ, "TZ": zone})
    if done.returncode:
        raise AssertionError(done.stderr[-3000:])
    return json.loads(done.stdout)


def block(path, value):
    def edit(doc):
        *way, last = path.split(".")
        for key in way:
            doc = doc[key]
        doc[last] = value
    return edit


UNKNOWN, UNSET = {"status": "unknown", "reason": "fixture"}, {"status": "not_collected", "reason": "fixture"}


@unittest.skipUnless(NODE, "Node is not installed")
class SimplePages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def backup(**fields):
            return changed(lambda d: next(j for j in d["jobs"]["items"] if j["kind"] == "backup").update(fields))

        def never(doc):
            doc["integrity"]["checkpoints"].update(last_receipt=None, receipts_24h=[])

        def stopped(doc):
            doc["integrity"]["checkpoints"].update(last_receipt="2026-11-29T10:00:00Z")

        def watching(doc):
            for part in ("app_control", "outbound"):
                doc["programs"][part]["mode"] = "audit"

        def blind(name):
            def edit(doc):
                next(c for c in doc["service"]["components"] if c["name"] == name).update(state="degraded", reason="fixture")
            return edit

        def short_gap(doc):
            doc["integrity"]["gaps"] = [{"seq": 1, "source": "security", "action": "other", "start": "2026-11-29T02:00:05Z",
                                         "end": "2026-11-29T02:00:40Z", "reason": "fixture"}]

        def all_unset(doc):
            for path in ("protection.defender", "protection.bitlocker", "alerts", "jobs"):
                block(path, UNSET)(doc)
            doc["service"]["components"] = []

        def wrecked(doc):
            """Every branch of facts() at once."""
            doc["service"].update(phase="stopping", heartbeat="2026-11-29T14:00:00Z")
            doc["service"]["scm"]["state"] = "stopped"
            for c in doc["service"]["components"]:
                c.update(state="degraded", reason="fixture")
            doc["integrity"]["chain"]["result"] = "failed"
            stopped(doc)
            doc["integrity"]["gaps"] = [{"seq": 1, "source": "security", "action": a, "start": "2026-11-29T02:00:00Z",
                                         "end": "2026-11-29T03:00:00Z", "reason": "fixture"} for a in ("log_cleared", "other")]
            doc["protection"]["defender"]["realtime"] = "disabled"
            watching(doc)
            for c in doc["protection"]["controls"]["items"]:
                c["verified"] = "2026-11-01T00:00:00Z"
            doc["jobs"]["items"] = [{**doc["jobs"]["items"][0], "kind": k, "job": k, "status": s}
                                    for k in ("backup", "advisories", "integrity", "inventory", "malware", "other")
                                    for s in ("failed", "interrupted")]
            doc["protection"]["bitlocker"]["volumes"] = [
                {"mount": m, "protection": p, "method": "unknown", "protectors": []}
                for m, p in (("C:", "off"), ("D:", "unknown"), ("E:", "suspended"))]
            doc["alerts"]["open"] = [{**alert(r, s), "id": f"{i:032x}"} for i, (r, s) in enumerate(
                [(r, "high") for r in alerts.RULES] + [("invented-rule", s) for s in ("high", "medium", "low", "unknown")])]

        def unread(doc):
            for path in ("protection.defender", "protection.bitlocker", "alerts", "jobs", "integrity.chain",
                         "integrity.checkpoints"):
                block(path, UNKNOWN)(doc)

        def passive(doc):
            doc["protection"]["defender"]["mode"] = "passive"

        def quiet(doc):
            """A PC without Sysmon whose connections are not recorded."""
            doc["service"]["components"] = [c for c in doc["service"]["components"] if c["name"] != "sysmon"]
            doc["activity"]["counts"] = {"downloads": 0, "installs": 0, "executions": 1, "outbound": 0, "outbound_first_seen": 0}

        def uncounted(doc):
            doc["activity"]["counts"] = dict.fromkeys(doc["activity"]["counts"])

        def busy(doc):
            row = next(a for a in doc["activity"]["recent"] if a["kind"] == "executions")
            doc["activity"]["recent"] = [{**row, "time": t} for t in ("2026-11-29T14:00:00Z", "2026-11-29T13:00:00Z", "2026-11-28T20:00:00Z")]

        def no_activity(doc):
            block("activity", UNKNOWN)(doc)
            block("record_strip", UNKNOWN)(doc)

        def threat_left(doc):
            next(a for a in doc["alerts"]["open"] if a["rule"] == "malware")["defender"]["action"] = "allowed"

        crowd = [{**alert("first-outbound", "medium", f"C:\\Apps\\p{i}.exe"), "id": f"{i:032x}"} for i in range(32)]
        forged = alert("unknown-program", subject="C:\\a. Seen 9 times, first 2026-11-01T00:00:00Z, last 2026-11-01T00:00:00Z.exe")
        hostile = sample("hostile")
        cls.out = run([
            *((n, sample(n)) for n in ("healthy", "attention", "degraded", "hostile")),
            ("attention-threat", changed(threat_left, "attention")), ("wrecked", changed(wrecked)), ("unread", changed(unread)), ("unset", changed(all_unset)),
            ("rules", opened(*({**alert(r), "id": f"{i:032x}"} for i, r in enumerate(alerts.RULES)))),
            ("invented", opened(alert("invented-rule", "low"))), ("low", opened(alert("collector-gap", "low"))),
            ("again", opened(alert("log-cleared", count=12))), ("forged", opened(forged)),
            ("crowd", opened(*crowd, rules={"first-outbound": "Open alerts: 40. Evaluated.",
                                            "invented-rule": "Open alerts: 2. Evaluated."})),
            ("bitlocker", changed(block("protection.bitlocker", UNKNOWN))), ("passive", changed(passive)),
            ("was-off", opened(alert("defender-off", subject="Defender real-time protection"))),
            ("backup-unset", changed(block("jobs", UNSET))), ("backup-old", backup(finished="2026-11-20T03:00:00Z")),
            ("backup-running", backup(status="running", finished=None)), ("backup-failed", backup(status="failed")),
            ("never", changed(never)), ("stopped", changed(stopped)), ("watching", changed(watching)),
            ("short-gap", changed(short_gap)), ("quiet", changed(quiet)), ("uncounted", changed(uncounted)), ("busy", changed(busy)),
            ("no-activity", changed(no_activity)), ("backup-late", backup(started="2026-11-27T03:00:00Z", finished="2026-11-27T03:06:00Z")), *((f"blind-{n}", changed(blind(n))) for n in ("sysmon", "security", "defender")), ("missing", "missing", None), ("stale", sample(), 61), ("stale-hostile", hostile, 3600),
            ("future", sample(), -120), ("newer", changed(block("schema", 2))), ("rejected", changed(block("sequence", "x")))])

    def area(self, name, area):
        return self.out[name]["areas"][area]

    def levels(self, name):
        return [a["lv"] for a in self.out[name]["areas"].values()]

    def test_every_fact_and_every_alert_is_in_exactly_one_area(self):
        for name, got in self.out.items():
            if not isinstance(got, dict) or "areas" not in got:
                continue
            with self.subTest(snapshot=name):
                self.assertTrue(got["sameFacts"])
                self.assertEqual([1] * got["facts"], got["factPlaces"])
                self.assertEqual([1] * got["alerts"], got["alertPlaces"])
        self.assertGreater(self.out["wrecked"]["facts"], 40)  # the snapshot really reaches every branch
        self.assertGreater(self.out["unread"]["facts"], 3)

    def test_every_fact_has_plain_words(self):
        for name, got in self.out.items():
            if isinstance(got, dict) and "areas" in got:
                self.assertEqual([], got["wordless"], name)

    def test_every_alert_rule_has_a_title_and_what_to_do(self):
        for rule in alerts.RULES:
            with self.subTest(rule=rule):
                words = self.out["say"][rule]
                self.assertTrue(words["t"] and words["todo"])
                self.assertIn(words["area"], self.out["areaNames"])
        shown = [i for a in self.out["rules"]["areas"].values() for i in a["look"]]
        self.assertEqual(set(alerts.RULES), {i["id"] for i in shown})
        for item in shown:
            self.assertNotRegex(item["title"] + item["why"], r"(?i)\b(ASR|collector|chain|seq|checkpoint|snapshot|audit)\b")

    def test_an_unknown_rule_keeps_its_own_words_and_is_never_good(self):
        area = self.area("invented", "protection")
        self.assertEqual("warn", area["lv"])  # even when the service calls it low
        (item,) = area["look"]
        self.assertEqual("{Title of invented-rule}", item["title"])
        self.assertIn("C:\\Users\\example\\tool.exe", item["why"])

    def test_nothing_is_good_without_a_current_snapshot(self):
        for name in ("missing", "future", "newer", "rejected"):
            self.assertNotIn("areas", self.out[name], name)
        self.assertEqual(["nodata", "future", "newer", "rejected"],
                         [self.out[n]["phase"] for n in ("missing", "future", "newer", "rejected")])
        self.assertEqual(set(self.out["states"]) | {"stale"}, set(self.out["plain"]))  # each state has plain words
        for name in ("stale", "stale-hostile"):
            self.assertEqual(["unk"] * 4, self.levels(name))
            self.assertEqual("wardbook has stopped reporting", self.out[name]["head"])
        # Without a model the start page gives each area "unk"; there is no other way to a level.
        self.assertIn('AREAS.map(a => ({...a, lv:"unk", text:"Nothing is known right now."}))', PAGE)

    def test_healthy_is_good_and_unread_is_not(self):
        self.assertEqual((["ok"] * 4, "All 4 areas look good"), (self.levels("healthy"), self.out["healthy"]["head"]))
        self.assertEqual("Defender is on and your disk is encrypted.", self.area("healthy", "protection")["text"])
        self.assertEqual(["unk"] * 4, self.levels("unread"))
        self.assertEqual("wardbook can't tell right now", self.out["unread"]["head"])
        for name in ("bitlocker", "passive"):
            self.assertEqual(["unk", "ok", "ok", "ok"], self.levels(name))
            self.assertEqual("wardbook can't check 1 of 4 areas", self.out[name]["head"])

    def test_not_set_up_is_neither_good_nor_a_problem(self):
        got = self.out["backup-unset"]
        self.assertEqual(["ok", "ok", "ok", "nc"], self.levels("backup-unset"))
        self.assertEqual("Nothing needs your attention", got["head"])
        self.assertIn("1 area is not set up: Backups.", got["sub"])
        self.assertEqual((["nc"] * 4, "Nothing is set up yet"), (self.levels("unset"), self.out["unset"]["head"]))

    def test_states_by_design_are_notes_and_a_checkpoint_that_stopped_is_a_problem(self):
        for name, area, words in (("watching", "programs", "It does not block them."), ("never", "recording", "optional")):
            self.assertEqual("All 4 areas look good", self.out[name]["head"])
            self.assertIn(words, self.area(name, area)["notes"][0])
        self.assertEqual("warn", self.area("stopped", "recording")["lv"])
        self.assertEqual(["checkpoint-overdue"], [i["id"] for i in self.area("stopped", "recording")["look"]])
        self.assertEqual("ok", self.area("low", "recording")["lv"])  # a low alert is told, as facts() leaves it out
        self.assertEqual(1, len(self.area("low", "recording")["notes"]))

    def test_backups(self):
        self.assertEqual({"backup-old": "unk", "backup-running": "unk", "backup-failed": "warn"},
                         {n: self.area(n, "backups")["lv"] for n in ("backup-old", "backup-running", "backup-failed")})

    def test_defender_that_is_on_again_is_not_called_off(self):
        (item,) = self.area("was-off", "protection")["look"]
        self.assertEqual(("warn", "Defender was switched off for a time. It is on now."), (item["lv"], item["title"]))
        self.assertEqual("Defender is off since 14:28.", self.area("attention", "protection")["text"])  # its threat is dealt with
        self.assertEqual("Defender is off since 14:28. It also found a possible threat.", self.area("attention-threat", "protection")["text"])
        self.assertEqual("fail", self.area("attention", "protection")["lv"])

    def test_many_alerts_of_one_kind_are_one_entry_with_the_whole_count(self):
        (item,) = self.area("crowd", "programs")["look"]
        self.assertEqual((40, 8), (item["n"], item["extra"]))
        self.assertTrue(item["title"].startswith("40 programs "))
        self.assertEqual("At least 40 times, last today at 14:28", item["when"])
        (unlisted,) = self.area("crowd", "protection")["look"]  # open, but in no list: told by its rule's note
        self.assertEqual((2, "warn"), (unlisted["extra"], unlisted["lv"]))
        (item,) = self.area("again", "recording")["look"]
        self.assertEqual("12 times, last today at 14:28", item["when"])

    def test_a_name_that_imitates_the_count_is_not_read_as_one(self):
        (item,) = self.area("forged", "programs")["look"]
        self.assertEqual("Today at 10:00", item["when"])  # the time the alert was opened
        self.assertEqual("A program is new, and its maker can't be confirmed.", item["title"])

    def test_times_are_local_and_name_another_day(self):
        calls = [("now", opened(alert("log-cleared"))), ("later", opened(alert("log-cleared")), 2),
                 ("older", opened(alert("log-cleared", last="2026-11-20T23:30:00Z")))]
        item = lambda out, name: out[name]["areas"]["recording"]["look"][0]["when"]
        out = run(calls, "Asia/Tokyo")  # 14:32 UTC is 23:32 there
        self.assertEqual("Today at 23:28", item(out, "now"))
        self.assertEqual("21 November at 08:30", item(out, "older"))
        out = run([("now", opened(alert("log-cleared", last="2026-11-28T14:28:00Z")))])
        self.assertEqual("Yesterday at 14:28", item(out, "now"))

    def test_an_area_is_not_good_while_its_source_is_not_read(self):
        for source, area in (("sysmon", "programs"), ("security", "programs"), ("defender", "protection")):
            with self.subTest(source=source):
                self.assertEqual("unk", self.area(f"blind-{source}", area)["lv"])
                self.assertEqual("warn", self.area(f"blind-{source}", "recording")["lv"])

    def test_a_gap_within_one_minute_has_one_time(self):
        self.assertEqual("Today at 02:00", self.area("short-gap", "recording")["look"][0]["when"])

    def test_the_cards_say_what_is_known_and_never_a_zero_for_unknown(self):
        cards = self.out["attention"]["cards"]
        self.assertEqual([["Real-time scanning", "Off", "fail"], ["Tamper protection", "On", "ok"], ["Last scan", "02:14", ""]], cards["protection"])
        self.assertEqual([["New, to check", "Can't tell", "unk"], ["New online, to check", "1", "warn"], ["Blocked in 24 hours", "0", ""]],
                         cards["programs"])
        self.assertEqual([["Last backup", "03:06", "ok"], ["It took", "6 minutes", ""], ["Next backup", "tomorrow 03:00", ""]], cards["backups"])
        for name in ("unread", "unset"):
            for area, rows in self.out[name]["cards"].items():
                for what, value, level in rows if area != "recording" else ():  # its sources are read in both samples
                    with self.subTest(snapshot=name, area=area, what=what):
                        self.assertNotEqual("ok", level)
                        if area in ("protection", "backups"):
                            self.assertNotRegex(value, r"^\d")
        self.assertEqual("Can't tell", self.out["unread"]["cards"]["programs"][0][1])
        self.assertEqual(["Stepped back", "unk"], self.out["passive"]["cards"]["protection"][0][1:])
        self.assertEqual("40", self.out["crowd"]["cards"]["programs"][1][1])
        self.assertEqual(["Next backup", "Was due yesterday 03:00"], self.out["backup-late"]["cards"]["backups"][2][:2])
        self.assertEqual("None", self.out["backup-unset"]["cards"]["backups"][0][1])

    def test_a_zero_is_only_counted_when_something_would_have_seen_it(self):
        self.assertEqual([["–", "downloads are not recorded"], ["0", "installs"], ["1", "program start"], ["–", "no connections were recorded"]],
                         [row[1:] for row in self.out["quiet"]["counts"]])
        self.assertEqual(["New online, to check", "Not recorded", "nc"], self.out["quiet"]["cards"]["programs"][1])
        self.assertEqual("note", self.out["quiet"]["areas"]["programs"]["parts"][1][0])
        self.assertEqual(["?"] * 4, [row[1] for row in self.out["uncounted"]["counts"]])
        self.assertIsNone(self.out["no-activity"]["counts"])

    def test_the_day_has_its_marks_and_says_what_is_not_known(self):
        self.assertEqual([["fail", "Defender off 14:28"], ["ok", "Backup finished 03:06"]], self.out["attention"]["marks"])
        self.assertEqual({"seen": 95, "off": 1}, self.out["attention"]["day"])
        self.assertEqual({"seen": 96}, self.out["healthy"]["day"])
        self.assertEqual(4, self.out["stale-hostile"]["day"]["none"])  # an hour without a report
        self.assertIsNone(self.out["no-activity"]["day"])

    def test_neighbouring_events_are_one_line_without_a_number_and_days_are_kept_apart(self):
        self.assertEqual([["", "14:00", "", "Several programs started"]], self.out["busy"]["events"][:1])
        self.assertEqual(["yesterday", "20:00"], self.out["busy"]["events"][1][:2])
        self.assertEqual(2, len(self.out["busy"]["events"]))
        self.assertEqual(["", "14:28", "fail", "Defender was switched off"], self.out["attention"]["events"][0])
        self.assertEqual(["", "14:27", "warn", "{pixeltool.exe} went online for the first time"], self.out["attention"]["events"][1])

    def test_the_start_page_names_the_worst_area_first(self):
        self.assertEqual(("protection", None), (self.out["attention"]["first"], self.out["healthy"]["first"]))
        self.assertEqual("backups", self.out["backup-failed"]["first"])

    def test_a_pc_that_has_just_started_is_not_told_to_restart_first(self):
        for name in ("missing", "stale"):
            self.assertIn("Then wait.", self.out[name]["todo1"])

    def test_addresses(self):
        self.assertEqual({"": "start", "#start": "start", "#alerts": "alerts", "#overview/noboot": "overview",
                          "#area/backups": "area/backups", "#area/nope": "start", "#settings": "settings", "#<img>": "start"},
                         self.out["routes"])

    def test_a_step_that_names_a_windows_page_gets_a_button_with_a_fixed_address(self):
        o = self.out["opens"]
        self.assertEqual(o["addr"], ["windowsdefender://threatsettings", "windowsdefender://history", "windowsdefender://threat",
                                     "ms-settings:appsfeatures", "ms-settings:signinoptions"])
        self.assertEqual(o["pick"], [2, 2, 0, 1, 3, 4, -1, -1])
        self.assertEqual(o["snapshotText"], -1)   # text from the snapshot never gets a button
        script = re.search(r"<script>(.*?)</script>", PAGE, re.S)[1]
        # The only navigation away from the page, and it takes the address from the fixed table.
        self.assertEqual(re.findall(r"location\.href\s*=[^;\n]*", script), ["location.href = OPENS[Number(b.dataset.open)][2]"])
        self.assertNotRegex(script, r"window\.open|location\.assign\(")

    def test_an_answer_holds_until_something_new_happens(self):
        def seen(name, *items, answers=(), n=None):
            return name, opened(*items, rules={"defender-exclusion": f"Open alerts: {n}. Evaluated."} if n else None), 2, list(answers)
        one, two = alert("defender-exclusion"), {**alert("defender-exclusion", last="2026-11-29T14:29:00Z"), "id": "b" * 32}
        early = {**alert("defender-exclusion", last="2026-11-29T09:00:00Z"), "id": "c" * 32}
        kind = "defender-exclusion"
        out = run([seen("first", one, answers=[kind]), seen("same", one), seen("again", alert(kind, count=2, last="2026-11-29T14:30:00Z")),
                   seen("replaced", early), seen("worse", {**one, "severity": "medium", "meaning": one["meaning"].replace("High", "Medium")}),
                   seen("more", one, two), seen("unlisted", one, n=2), seen("late", one, early),
                   seen("both", one, n=2, answers=["!" + kind]), seen("asked", one, n=2, answers=[kind]),
                   seen("was-unlisted", {**early}, n=2), seen("new-for-closed", {**two, "meaning": two["meaning"].replace("14:29", "14:45")}, n=2)])
        known = {name: out[name]["areas"]["protection"]["known"] == [kind] for name in out if isinstance(out[name], dict) and "areas" in out[name]}
        self.assertEqual({"first": False, "same": True, "again": False, "replaced": False, "worse": False, "more": False, "unlisted": False, "late": False,
                          "both": False, "asked": False, "was-unlisted": True, "new-for-closed": False}, known)
        for name, hidden in known.items():
            area = out[name]["areas"]["protection"]
            self.assertEqual("ok" if hidden else "warn", area["lv"], name)
            self.assertEqual([1] * out[name]["alerts"], out[name]["alertPlaces"], name)
        self.assertNotIn("No warning about", str(out["same"]["areas"]["protection"]["known"]))

    def test_a_setting_that_defender_changes_by_itself_stays_known_and_a_protection_does_not(self):
        def change(subject, count, severity="medium"):
            return opened(alert("defender-setting", severity, "Defender setting " + subject, count, f"2026-11-29T14:2{count}:00Z"))
        for subject, severity, stays in (("other|" + "1" * 16, "medium", True), ("realtime|" + "1" * 16, "medium", False),
                                         ("other|" + "1" * 16, "high", False)):
            with self.subTest(subject=subject, severity=severity):
                out = run([("a", change(subject, 1), 2, ["defender-setting"]), ("b", change(subject, 2, severity))])
                self.assertEqual(["defender-setting"] if stays else [], out["b"]["areas"]["protection"]["known"])

    def test_what_is_wrong_right_now_has_no_button(self):
        items = {i["id"]: i for a in self.out["wrecked"]["areas"].values() for i in a["look"]}
        now = {"stale", "service-stopped", "service-slow", "chain-failed", "scheduler", "delivery", "defender-off", "collector-gap",
               "checkpoint-overdue", "receipt-chain", "protection-stale", "controls-old", "job-backup"}
        self.assertEqual({}, {k: i for k, i in items.items() if k in now and (i["ask"] or i["done"])})
        self.assertEqual("Did you do this?", self.area("was-off", "protection")["look"][0]["ask"])
        self.assertTrue(items["malware"]["done"] and not items["malware"]["ask"])

    def test_a_disk_that_is_known_is_never_called_encrypted(self):
        def disk(state):
            return changed(lambda d: d["protection"]["bitlocker"]["volumes"][0].update(protection=state))
        out = run([("a", disk("off"), 2, ["disk"]), ("b", disk("off")), ("c", disk("suspended"))])
        area = out["b"]["areas"]["protection"]
        self.assertEqual((["disk"], "ok", "Defender is on."), (area["known"], area["lv"], area["text"]))
        self.assertNotIn("ncrypted", str(area["parts"]))
        self.assertEqual([], out["c"]["areas"]["protection"]["known"])

    def test_a_threat_is_only_called_dealt_with_when_nothing_is_left(self):
        base = next(a for n in ("attention", "hostile") for a in sample(n)["alerts"]["open"] if a.get("defender"))
        file = {**base["defender"]["files"][0], "action": "quarantined"} if base["defender"]["files"] else None
        self.assertIsNotNone(file)
        clean = {**base["defender"], "action": "quarantined", "files": [file], "files_not_shown": 0, "failed_files": 0,
                 "files_untracked": False, "failed_untracked": False}
        cases = {"dealt": {}, "allowed": {"action": "allowed"}, "failed": {"action": "failed"}, "file": {"files": [file, {**file, "action": "not reported"}]},
                 "failed-file": {"failed_files": 1}, "hidden": {"files_not_shown": 1}, "untracked": {"files_untracked": True}}
        out = run([(k, opened({**alert("malware"), "defender": {**clean, **v}})) for k, v in cases.items()])
        for name in cases:
            with self.subTest(case=name):
                area = out[name]["areas"]["protection"]
                self.assertEqual([] if name == "dealt" else ["malware"], [i["id"] for i in area["look"]])
                self.assertEqual(["Defender dealt with a threat by itself."] if name == "dealt" else [], area["notes"])
                self.assertNotIn("No warning about a threat is open.", str(area["parts"]))

    def test_damaged_answers_are_dropped_and_a_refusal_is_said(self):
        broken, listed, number, mixed = self.out["badAnswers"]
        self.assertEqual([], broken[0])
        self.assertIn("damaged", broken[1])
        self.assertEqual(([], [], ["disk"]), (listed[0], number[0], mixed[0]))
        self.assertIn("could not be saved", self.out["answerRefused"])

    def test_the_font_choice_is_checked_saved_and_a_refusal_is_said(self):
        fonts = self.out["fonts"]
        self.assertEqual(("candara", "sitka"), (fonts["first"], fonts["saved"]))
        self.assertEqual("candara", fonts["bad"][0])
        self.assertIn("not on this list", fonts["bad"][1])
        self.assertEqual(["verdana", "verdana", "Saved on this PC."], fonts["picked"])
        self.assertEqual("segoe", fonts["refused"][0])
        self.assertIn("could not be saved", fonts["refused"][1])


if __name__ == "__main__":
    unittest.main()
