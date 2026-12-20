# wardbook panel snapshot, version 1

The contract between the wardbook service (writer) and `panel/app/panel.html` (reader). The machine-readable form is `snapshot.schema.json`; the field table below is generated from it. Where this text and the schema disagree, the schema wins and this file must be regenerated.

## What it is

- The service (restricted account `NT SERVICE\WardbookAudit`) writes one file, `snapshot.js`, every `interval_seconds` (10) into the folder that holds `panel.html`. That folder is readable by the owner's normal account and writable only by the service and administrators.
- The panel reads only that file. It never reads the journal, never runs elevated, opens no listener and makes no network request.
- A snapshot is a summary. It may hold program paths, file names, package names, host names and network addresses. It must not hold command-line arguments, script contents, environment values, URL queries, or any event payload field beyond the summary fields listed here. Unknown keys are ignored by the panel, so a key added by mistake is not shown, but the writer must still not add one.

## File encoding (the writer must produce exactly this)

1. Serialize the snapshot object as JSON: UTF-8, no NaN or Infinity, `ensure_ascii` (every non-ASCII character as `\uXXXX`, so U+2028 and U+2029 are escaped), separators `,` and `:`.
2. Replace every `<` with the six characters `<`, every `>` with `>`, and every `&` with `&`. These characters occur only inside JSON strings, so the value is unchanged, and no `</script>`, `<!--` or HTML entity can appear in the file.
3. The file is `wardbookSnapshot(` + that JSON + `);` + newline, ASCII only, nothing else.
4. Write it to a temporary file in the same folder, flush and fsync, then replace `snapshot.js` atomically (`os.replace` / `MoveFileEx` with replace). Never write `snapshot.js` in place.
5. The finished file must not exceed **262,144 bytes**. If it would, drop the oldest `activity.recent` rows (count them in `activity.omitted`) until it fits. If it still does not fit, drop entries from the end of the `programs` lists (`allow_list` before `pending`, outbound before App Control) and add each to that block's `omitted` count. The panel re-serializes what it receives and rejects anything over 262,144 UTF-16 units; because of step 1, a file within the byte limit always passes. With every programs list full and every string at its maximum (ASCII), the `programs` object is about 134,500 bytes (about 6,400 of them added by `signer` and `signer_status` on the 32 outbound `allow_list` entries).

`panel/tools/make_snapshot_js.py` implements steps 1 to 4 (`encode`, `write_atomic`) and is the reference for the service's writer.

## How the panel reads it

- It re-injects `<script src="snapshot.js?t=TIMESTAMP">` every 10 s. The page's Trusted Types policy accepts no other script URL. A load error or no load within 5 s is the **no data** state. A file that loads but does not call `wardbookSnapshot` (truncated, syntax error, other content) is **rejected**.
- `schema` is checked first: an integer above 1 is the **newer** state; anything else that is not 1 is rejected.
- Then every rule in the schema: types, enumerations, patterns, real UTC times, lengths in code points, numeric ranges, list counts, no repeated value where a list says so (`uniqueItems`), required keys, the block rule below, no NUL, well-formed Unicode, plain JSON objects only. Any failure rejects the whole snapshot and nothing of it is shown. The reason is shown.
- Free-text strings (those without an enumeration, pattern or time format) are treated as attacker-influenced. They are shown only as text, with control, bidirectional-override, isolate and zero-width characters shown escaped as `U+XXXX`, and never inside the panel's own verdicts, chips or check results.

## Thresholds the panel uses

| Name | Value | Effect |
|---|---|---|
| Poll interval | 10 s | `snapshot.js` is re-read |
| Load timeout | 5 s | a read not finished by then is "no data" |
| Late | `written` older than 25 s | inner ring amber, "Late" |
| Stale | `written` older than 60 s | frozen look, every value "last known", verdict "Can't confirm", panel alert "Service has not reported" |
| From the future | `written` more than 60 s ahead of this PC's clock | "Clock problem" state, nothing shown |
| Sequence | lower than the highest seen since the page opened, or equal with a different `written` | "Sequence went backwards" state, nothing shown; reload the panel after a reinstall |
| Heartbeat | `service.heartbeat` older than 45 s | not current (as `service-status`) |
| Receipt | `integrity.checkpoints.last_receipt` older than 1800 s | checkpoint overdue (as `custody-status`) |
| Verify | `chain.checked_at` or a control's `verified` older than 86,400 s | stale |
| Defender settings | `protection.defender.preferences.read_at` more than 300 s before `written`, more than 5 s after it, or absent | shown as last known (grey, "(last known)"), with the read time and its age |
| Defender not enforcing | `mode` passive, side-by-side passive or EDR block mode, or `realtime` `disabled` | each set Defender setting is "Not in effect", with the reason in words; cloud level and membership carry "(set, not in effect: ...)" |
| Defender state unknown | `protection.defender` not collected, or (no known cause above) `mode` not `normal` or `realtime` not `enabled` | each set Defender setting is grey "Unknown if in effect"; cloud level and membership carry "(set; whether it is in effect is unknown: Defender's state is unknown)" |
| Size | re-serialized snapshot over 262,144 units | rejected |

## Panel states that are not data

None is green; each has its own colour, icon and pattern.

- **No data**: no `snapshot.js`, or it could not be read: "the wardbook service is not installed or not running".
- **Snapshot rejected**: the file is broken, truncated, or fails validation; the reason is shown.
- **Stale**: the data is shown frozen, as last known.
- **Clock problem**: written in the future.
- **Sequence went backwards**: an older snapshot replaced a newer one.
- **Panel too old**: schema version newer than 1.

## The start page

The panel opens on four areas: Protection, Programs, Recording and Backups. They add no data: each is derived from the same facts and open alerts as the technical views, in local time. The plain words for every alert rule and fact are in one table in the page, `SAY`.

- **Can't tell**: the snapshot is missing, rejected or stale, or a part of the area is unknown and nothing known is wrong.
- **Fix now**, **Check**: the worst open problem of the area. A problem outranks an unknown part.
- **Good**, **Not set up**: no problem and nothing unknown; the area's main part is collected, or is not.

Below the areas: `record_strip` (all sources together, square-root scale), `activity.counts`, the steps for the worst problem, and `activity.recent`. A count of 0 is shown only while a source that would have seen it is read; otherwise the page says that it is not recorded. Neighbouring events of one kind are one line without a number, because the list holds only the newest rows of each kind.

An alert rule the page does not know is shown as at least **Check**, under Protection. `alerts.open` is cut to its maximum length, so the page counts the rest from the words `Open alerts: N.` in the `note` of `alerts.rules`; a writer that changes these words loses that count.

## Blocks and null

An object marked *block* has `status`:

- `collected`: its facts are from this write; its other fields are required.
- `unknown`: the writer tried and could not read them; `reason` says why. Shown violet, "Unknown".
- `not_collected`: the writer does not collect them (turned off or not configured). Shown grey and dashed, "Not collected".
- `not_applicable`: they do not exist on this PC. Shown grey, "Not applicable".

When `status` is not `collected`, the panel ignores every other field of the block, except a key the schema lists in the block's `x-kept`. Only `protection.defender` has one, `preferences`: the Get-MpPreference reading is its own read and stays a fact when the status read failed; the panel shows it under the block's unknown words, never as in effect. A field that may be null has one documented meaning for null (column "Null means"); the panel shows each meaning with its own wording and style ("unknown", "never", "none", "not applicable", "not collected").

## What the service produces today

Column "Built": `exists` means the writer fills the value today, `needed` means the source exists but the writer must add it, and `planned` means it depends on a feature not built yet. A `needed` or `planned` value that the writer does not fill is sent as null, or as a block with `status` `unknown` (with the reason) or `not_collected`.

The writer exists: `wardbook/snapshot.py` (`write-snapshot`). It fills `schema`, `written`, `sequence`, `interval_seconds`, `recent_writes`, the service block (phase, heartbeat, pid, start time, configuration digest, components, and the Windows service manager state), `integrity.chain` (a full verify about 2 minutes after it starts, then every 6 hours), `integrity.checkpoints` (when delivery is configured), the gaps, `record_strip`, `activity` (counts, `outbound_first_seen` and each outbound row's `first_seen`), `alerts` (when `[alerts]` is enabled in the signed configuration), Defender (journal state plus Get-MpComputerStatus: tamper, mode, versions, scan times; Get-MpPreference in its own read: cloud block level, cloud membership, network protection, PUA and controlled folder access, in `protection.defender.preferences`; and `tamper_off_accepted` from the signed configuration), BitLocker (from Win32_EncryptableVolume when it answers, which needs administrator rights, otherwise from the Windows shell property System.Volume.BitLockerProtection, readable without elevation: protection state only, method `unknown` and no protectors listed; each volume says which with `protectors_reported`: true from Win32_EncryptableVolume, false from the shell property), `protection.account` (when the signed configuration names the owner account in `[panel] owner_account`: Administrators membership from NetUserGetLocalGroups and the password and lockout policy from NetUserModalsGet; `hello` is always `unknown`), the hardening controls (with `rollback_tested` from the control ledger), `programs.outbound` (`wardbook.outbound.programs_outbound`, learning mode: nothing is blocked and no firewall rule is created), `programs.app_control` (`wardbook.appcontrol.programs_app_control`, audit mode: nothing is blocked) and `jobs`. A programs block is `unknown`, with the reason, when its learner failed or the block could not be built. Still missing: the `signer` and `signer_status` of program-run rows (always null) and the Windows Hello state. UNVERIFIED: the BitLocker shell read and the two account reads work for an ordinary signed-in user without elevation, but have not yet run as `NT SERVICE\WardbookAudit` in session 0 (whether the shell answers there without a loaded user profile, and whether that account may query the local account database). Until that is tried, each may be `unknown`, with the reason; a failed read is journaled once (`panel_read_failed`) until it reads again. Real blocking of programs or connections is not built.

**Where `protection.controls` gets its history.** The control ledger is readable by administrators only, and the service is no administrator. The elevated commands (`control-apply`, `control-rollback`, `control-observe`) therefore leave a summary of what the rows show of the ledger in `%ProgramFiles%\WardbookControlSummary\summary.json`, and the service reads that. `requested`, `restore_point`, `rollback_tested`, `observation`, `skipped_observations` and `would_block` come from it; where the tables below name the control ledger as the source, they mean the ledger as that summary gives it. `effective` and `verified` never do: they are the service's own read.

- No ledger folder: the block is `collected`, and its reason says that no control was applied through wardbook.
- The whole block is `unknown`, with the reason, when the summary is missing, is older than the ledger, has a form this version does not read, or can be changed by an account that is not an administrator. In these cases no earlier reading is shown either. It is read again after 15 minutes.
- When the check or the read itself fails, the earlier reading is shown with its time until it is 2 hours old, as for every other fact.
- The rows are refreshed every 30 minutes, so a change made by a control command can take that long to appear. A refresh that falls inside a running command finds the summary older than the ledger.

A control whose own read needs administrator rights stays in the list as `unknown`, with the reason in `note` (`design/windows-controls.md`, "What the panel's service can read").

## Programs: which program an entry really is

A file name alone identifies nothing: `chrome.exe` in a Temp folder and the browser under Program Files have the same name. Every `programs` entry may therefore carry optional fields (older writers that leave them out are still valid):

- `path`: the full path. The panel shows the file name large and the folder directly beneath it, cut in the middle when long; the full value is shown on keyboard focus and pointer hover. Without `path` the panel says "path not provided".
- `flags`: fixed codes, each at most once. The panel shows each as a chip with its own English label; a code it does not know is shown as "unknown flag", never as a known one. Every character outside printable ASCII in a name or path is marked in the panel even without the `non_ascii` flag.
- `status`: `proposed` (routine), `needs_review`, `excluded`, and for App Control also `no_rule`. Shown as a word and an icon, never by colour alone.
- App Control only: `proposal` (`publisher`, `hash`, or null for no safe rule), `publisher` and `issuer` (names as the event wrote them: a claim) and `verified` (true only when Windows verified the signature). The panel labels the name "publisher (claimed)" unless `verified` is true, then "publisher (verified by Windows)".
- Outbound `pending` and `allow_list`: `signer` and `signer_status`, the name and validity Sysmon's process-start report claimed (wardbook never verifies them). The panel labels the name "Signer (claimed)" and shows "Not signed" or "Signature invalid" for those statuses.
- `omitted`: counts of what the lists leave out (over the list maximum, aggregated, evicted, untracked), shown as one sentence.

An entry with status `needs_review` or `no_rule`, or with any of the flags `user_writable`, `non_ascii`, `unresolved`, `signer_unknown`, `no_hash`, `unsigned`, `signature_invalid`, `escaped` or `blocked_by_windows`, is drawn differently from a routine entry (thick amber edge, warning icon before the folder). For outbound, `applied` null now means "not applied (learning)": the learning mode creates no rule.

The list maxima were lowered when these fields were added (App Control `pending` 32 to 24, `allow_list` 64 to 24; outbound `pending` 32 to 24, `allow_list` 64 to 32) so that the worst case of `programs` stays near what it was (about 127,800 against 125,200 bytes).

### Mapping from the producers

`programs.outbound` from `programs_outbound(learner, now)`, per program `p` of `learner.proposals(now)` and rule `r` of `p["rules"]`:

| Field | Value |
|---|---|
| `allow_list[]` | one per rule with `r["status"] == "proposed"`, newest `last_seen` first, at most 32 |
| `.program` | `clean(p["program"], 160)`: the file name only, without the `[proposal, not approved]` label or the path |
| `.destination` | `"<protocol> <port> to <addresses>; no rule; <permitted> in <periods> periods"` (`visible()`), then `"; folder assumed admin-only, not verified"` when `p["location"] == "windows"` (always, since only those are proposed); the destination is cut first (ending `...`) so that the whole stays within 200. No signer text: it has its own fields |
| `.added`, `.approval` | null, null |
| `.signer` | `p["signature"]["signer_claimed"]`, as for `pending[]`: Sysmon's claimed name cut to 160, null when not recorded or in conflict. A claim, never verified by wardbook |
| `.signer_status` | `signer_status(p["signature"])`, as for `pending[]`: `valid` for the Sysmon states valid and updated, `not_signed` or `invalid` for not_valid (signed false or true), else `unknown` |
| `.path` | null when `p["identity"] == "not_recorded"`, else `p["path"]` cleaned and cut to 300 keeping the end (`fit_end`); the raw text, not `visible()`: the panel marks non-ASCII itself |
| `.flags` | in this order, each once: `user_writable` if `p["location"] == "user_writable"`; `folder_unknown` if `p["location"] == "program_files"` (the learner's "assumed administrator-only from its folder name; folder permissions not verified" note); `non_ascii` if a reason contains "printable ASCII"; `unresolved` if `p["identity"]` is `unresolved`, `not_recorded` or `other_path`; `shared_host`, `script_host`, `new_program` from the reasons "shared service host", "script host", "first seen within"; `signer_unknown` if `p["location"] != "windows"`; `any_address` if `"any" in r["remote_addresses"]` or `r["port_bucket"]` |
| `.status` | `proposed` |
| `pending[]` | one per exact address of a rule with status `needs-review`, as today, newest first, at most 24 |
| `.program`, `.path` | as for `allow_list` (`path` stays required: `"(program not recorded)"` when there is none) |
| `.signer`, `.signer_status`, `.remote_ip`, `.remote_port`, `.protocol`, `.attempts`, `.first_seen`, `.seq` | as today |
| `.destination_kind` | `exact` (a writer that also lists aggregated rows sends `prefix`, `scope` or `port_bucket` with `remote_ip` null) |
| `.flags`, `.status` | flags as above; status `needs_review` (`excluded` for an excluded rule, if ever listed) |
| `applied` | null: "not applied (learning)" |
| `omitted.pending` | `max(0, len(pending) - 24) + hidden["form"]` |
| `omitted.allow_list` | `max(0, len(allow) - 32)` |
| `omitted.aggregated` | `hidden["aggregated"]` |
| `omitted.untracked_connections` | `learner.window(learner.untracked, start, now_s, False)[0]` |

`programs.app_control` from `programs_app_control(learner, now, active)`, `report = learner.report(now)`, per entry `e` of `report["entries"]` with `e["first_seen"]` and `e["wardbook_policy"]`, `rule = e["proposed_rule"]`:

| Field | Value |
|---|---|
| `pending[]` | as today, at most 24; `program`, `path`, `signer`, `signer_status`, `hash`, `first_seen`, `runs`, `seq` unchanged |
| `.proposal` | `{"Publisher": "publisher", "Hash": "hash"}[rule["level"]]`, or null when `rule` is None |
| `.publisher` | `rule["publisher"]` for a publisher rule, else `e["publishers"][0]` if any, else null; cut to 160 |
| `.issuer` | `rule["issuer"]` for a publisher rule, else null; cut to 160 |
| `.verified` | `e["signer_status"] == "valid"` |
| `.flags` | in this order, each once: `user_writable` if `e["user_writable"] is True`; `folder_unknown` if it is None; `non_ascii` if the path or a name has a character outside `" "`..`"~"`; `escaped` if a reason contains "escaped on recording"; `no_hash` if `e["sha256"]` is None; `unsigned`, `signature_invalid`, `signer_unknown` for `signer_status` `not_signed`, `invalid`, `unknown`; `blocked_by_windows` if `e["blocked_events"] > 0`; `developer_zone_candidate` if the path is inside a `report["developer_zone"]["candidates"][].folder` |
| `.status` | `e["status"] == "would-allow-with-rule"`: `needs_review` if any flag except `folder_unknown` and `developer_zone_candidate` is set, else `proposed`. `would-block`: `excluded` if a reason contains "inside the proposed developer zone", else `no_rule` |
| `allow_list[]` | one per `report["proposed_rules"]` item `q`, at most 24; `rule`, `subject`, `scope`, `added`, `approval` as today |
| `.path`, `.sha256` | hash rule: path of the first entry with that SHA-256 (cut to 300) and `q["sha256"]`; publisher rule: both null |
| `.publisher`, `.issuer` | publisher rule: `q["publisher"]`, `q["issuer"]`; hash rule: the entry's `.publisher`, null |
| `.verified` | publisher rule: true (proposed only from Windows-verified signatures); hash rule: the entry's `.verified` |
| `.files` | `q["files_covered"]` for a publisher rule, `q["files"]` for a hash rule |
| `.flags`, `.status` | hash rule: the entry's flags, status as for `pending`; publisher rule: `[]`, `proposed` |
| `omitted.pending` | `max(0, report["wardbook_files"] - len(pending[:24]))` |
| `omitted.allow_list` | `max(0, len(allow) - 24)` |
| `omitted.evicted`, `omitted.untracked` | `learner.limits["entries_evicted"]`, `learner.limits["entries_untracked"]` |

`protection.bitlocker.volumes[]` from `bitlocker_block(wmi, shell, now)` in `wardbook/snapshot.py`, per volume `v` with a drive letter, at most 8:

| Field | Win32_EncryptableVolume answered | Otherwise the shell property System.Volume.BitLockerProtection |
|---|---|---|
| `.mount`, `.protection` | `v["mount"]`; `on`, `off`, `suspended` or `unknown` from ProtectionStatus and ConversionStatus | `v["mount"]`; `SHELL_STATES` of the raw value, else `unknown` |
| `.method` | `METHODS` of EncryptionMethod, else `unknown` | `unknown` |
| `.protectors` | `PROTECTORS` of each KeyProtectorType (else `other`), each once, at most 8 | `[]` |
| `.protectors_reported` | `true` | `false` |

## Fields

| Field | Type and limit | Null means | Source | Built | Notes |
|---|---|---|---|---|---|
| `schema` | integer 1..1000 | never null | constant 1 for this contract | exists | Snapshot contract version. The panel renders only 1; a larger integer shows the 'newer than this panel' state. |
| `written` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null | writer clock (UTC) when the snapshot was produced | exists | unit: UTC, seconds; When the writer produced this snapshot. |
| `sequence` | integer 1..9007199254740991 | never null | writer counter, persisted in the writer's state file, +1 per write, never reused | exists | unit: count; Writer sequence number. |
| `interval_seconds` | integer 1..3600 | never null | writer cadence (10) | exists | unit: s; How often the writer intends to write. |
| `service` | object | never null |  |  |  |
| `service.phase` | one of `running`, `stopping`, `stopped`, `failed` | never null | service-status phase | exists |  |
| `service.heartbeat` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null | service-status updated | exists | unit: UTC, seconds; Last status write of the coordinator. |
| `service.pid` | integer 0..4294967295 | unknown (status file lacked it) | service-status pid | exists |  |
| `service.started` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | unknown | service-status started | exists | unit: UTC, seconds |
| `service.config_revision` | string matching `^[0-9a-f]{64}$` | no signed configuration loaded | service-status config (signed config revision digest) | exists |  |
| `service.scm` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null |  | exists | Windows service manager state of WardbookAudit, read every 60 s; not_applicable when the service is not registered. |
| `service.scm.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `service.scm.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `service.scm.state` | one of `running`, `stopped`, `start_pending`, `stop_pending`, `paused`, `pause_pending`, `continue_pending` | never null | QueryServiceStatus on WardbookAudit | exists |  |
| `service.components` | list, at most 16 items | never null | service-status components | exists |  |
| `service.components[].name` | one of `security`, `sysmon`, `defender`, `msi`, `appx`, `codeintegrity`, `powershell`, `powershellcore`, `auditd`, `dpkg`, `scheduler`, `delivery` | never null |  |  |  |
| `service.components[].state` | one of `reading`, `running`, `anchored`, `awaiting_signature`, `degraded`, `failed`, `stopped`, `unknown` | never null | service-status components[].state | exists |  |
| `service.components[].updated` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | unknown | service-status components[].updated | exists | unit: UTC, seconds |
| `service.components[].reason` | text, at most 300 characters (code points) | none recorded | service-status components[].reason | exists |  |
| `service.components[].last_failure` | object | no failure recorded since the service started | service-status components[].last_failure | exists |  |
| `service.components[].last_failure.reason` | text, at most 300 characters (code points) | none recorded |  |  |  |
| `service.components[].last_failure.at` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null |  |  | unit: UTC, seconds |
| `recent_writes` | list, at most 30 items | never null; empty means no history kept | writer memory of its own last writes, oldest first, including this one | exists | Drives the heartbeat trace. |
| `recent_writes[].written` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null |  |  | unit: UTC, seconds |
| `recent_writes[].rows` | integer 0..1000000000 | never null |  |  | unit: journal entries appended since the previous write |
| `integrity` | object | never null |  |  |  |
| `integrity.chain` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null |  | exists | Full verify run by the snapshot writer: first about 2 min after it starts, then every 6 h, 30 min after a failure. |
| `integrity.chain.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `integrity.chain.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `integrity.chain.result` | one of `ok`, `failed` | never null | verify outcome (an exception is failed) | exists |  |
| `integrity.chain.checked_at` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null | time of the last full verify run | exists | unit: UTC, seconds |
| `integrity.chain.sequence` | integer 0..9007199254740991 | never null | verify sequence (journal tip) | exists |  |
| `integrity.chain.segments` | integer 0..1000000000 | never null | verify segments | exists |  |
| `integrity.chain.pending` | integer 0..1000000000 | never null | verify pending | exists |  |
| `integrity.chain.digest` | string matching `^[0-9a-f]{64}$` | never null | verify digest (tip) | exists |  |
| `integrity.chain.assurance` | one of `signed prefix verified`, `local chain only` | never null | verify assurance | exists |  |
| `integrity.chain.verified_prefix` | integer 0..9007199254740991 | no signed receipt has been checked | verify verified_prefix | exists |  |
| `integrity.chain.verified_prefix_time` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | no signed receipt has been checked | verify verified_prefix_time | exists | unit: UTC, seconds |
| `integrity.checkpoints` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null |  | exists | not_collected when checkpoint delivery is not configured. |
| `integrity.checkpoints.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `integrity.checkpoints.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `integrity.checkpoints.last_receipt` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | no signed receipt ever received | time of the newest signed receipt seen by deliver/offer | exists | unit: UTC, seconds |
| `integrity.checkpoints.receipts_24h` | list, at most 200 items | never null | receipt times in the last 24 h, oldest first | exists |  |
| `integrity.checkpoints.expected_every_seconds` | integer 1..86400 | delivery not configured | signed config delivery interval | exists | unit: s |
| `integrity.gaps` | list, at most 64 items | never null | query gaps over the last 24 h, newest last | exists |  |
| `integrity.gaps[].seq` | integer 1..9007199254740991 | derived from status, not a journal entry |  |  |  |
| `integrity.gaps[].source` | string matching `^[A-Za-z0-9_.:-]{1,64}$` | never null |  |  |  |
| `integrity.gaps[].action` | string matching `^[A-Za-z0-9_.:-]{1,64}$` | never null |  |  |  |
| `integrity.gaps[].start` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | start unknown |  |  | unit: UTC, seconds |
| `integrity.gaps[].end` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | ongoing |  |  | unit: UTC, seconds |
| `integrity.gaps[].reason` | text, at most 400 characters (code points) | none recorded |  |  |  |
| `record_strip` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null | count of query all entries per source per 15 min | exists |  |
| `record_strip.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `record_strip.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `record_strip.end` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null | end of the last 15-minute bucket (normally = written) |  | unit: UTC, seconds |
| `record_strip.lanes` | list, at most 16 items | never null |  |  |  |
| `record_strip.lanes[].source` | one of `security`, `sysmon`, `defender`, `msi`, `appx`, `codeintegrity`, `powershell`, `powershellcore`, `auditd`, `dpkg`, `scheduler`, `delivery` | never null |  |  |  |
| `record_strip.lanes[].counts` | list, at most 96 items, exactly 96 | no data for that bucket (source not configured or not yet installed) |  |  | unit: journal entries per 15 min, oldest first |
| `activity` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null |  | exists |  |
| `activity.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `activity.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `activity.window_hours` | integer 1..168 | never null |  |  | unit: h |
| `activity.counts` | object | unknown (that query failed) | query downloads, installs, executions, outbound count |  | unit: records in the window |
| `activity.counts.downloads` | integer 0..1000000000 | may be null |  |  |  |
| `activity.counts.installs` | integer 0..1000000000 | may be null |  |  |  |
| `activity.counts.executions` | integer 0..1000000000 | may be null |  |  |  |
| `activity.counts.outbound` | integer 0..1000000000 | may be null |  |  |  |
| `activity.counts.outbound_first_seen` | integer 0..1000000000 | unknown (the writer's program set is full, or local history has expired) |  | exists |  |
| `activity.omitted` | integer 0..1000000000 | never null |  |  | unit: rows left out of recent to keep the size limit |
| `activity.recent` | list, at most 100 items | never null | newest rows of the views, newest first |  |  |
| `activity.recent[].seq` | integer 1..9007199254740991 | summary row, no single journal entry |  |  |  |
| `activity.recent[].time` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null | record occurred |  | unit: UTC, seconds |
| `activity.recent[].kind` | one of `downloads`, `installs`, `software_changes`, `executions`, `outbound`, `protection`, `gap` | never null |  |  |  |
| `activity.recent[].action` | string matching `^[A-Za-z0-9_.:-]{1,64}$` | never null |  |  |  |
| `activity.recent[].source` | string matching `^[A-Za-z0-9_.:-]{1,64}$` | never null |  |  |  |
| `activity.recent[].event` | string matching `^[A-Za-z0-9_]{1,40}$` | no native event (service-generated) |  |  |  |
| `activity.recent[].basis` | one of `observed`, `inferred`, `reported`, `unknown` | never null |  |  |  |
| `activity.recent[].image` | text, at most 300 characters (code points) | not applicable or not recorded |  |  |  |
| `activity.recent[].pid` | integer 0..4294967295 | not recorded |  |  |  |
| `activity.recent[].parent_pid` | integer 0..4294967295 | not recorded |  |  |  |
| `activity.recent[].path` | text, at most 300 characters (code points) | not applicable |  |  |  |
| `activity.recent[].origin_host` | text, at most 253 characters (code points) | not recorded |  |  |  |
| `activity.recent[].package` | text, at most 160 characters (code points) | not applicable |  |  |  |
| `activity.recent[].version` | text, at most 80 characters (code points) | not recorded |  |  |  |
| `activity.recent[].previous_version` | text, at most 80 characters (code points) | not applicable |  |  |  |
| `activity.recent[].interval_start` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | not an interval record |  |  | unit: UTC, seconds |
| `activity.recent[].remote_ip` | string matching `^[0-9A-Fa-f:.]{2,45}$` | not applicable |  |  |  |
| `activity.recent[].remote_port` | integer 0..65535 | not applicable |  |  |  |
| `activity.recent[].protocol` | one of `tcp`, `udp`, `icmp`, `other` | not applicable |  |  |  |
| `activity.recent[].first_seen` | true or false | unknown (not an outbound row, the writer's program set is full, or local history has expired) |  | exists |  |
| `activity.recent[].process_link` | text, at most 160 characters (code points) | no link attempted |  |  |  |
| `activity.recent[].signer` | text, at most 160 characters (code points) | not recorded by this source |  | needed |  |
| `activity.recent[].signer_status` | one of `valid`, `not_signed`, `invalid`, `unknown` | not recorded by this source |  | needed |  |
| `activity.recent[].writer_sid` | string matching `^S-1-[0-9]+(-[0-9]+){1,14}$` | not applicable |  |  |  |
| `activity.recent[].provider_form` | one of `classic`, `manifest` | not applicable |  |  |  |
| `activity.recent[].state` | one of `enabled`, `disabled`, `degraded`, `unknown`, `unavailable`, `healthy` | not applicable |  |  |  |
| `activity.recent[].count` | integer 0..1000000000 | not a summary row |  |  |  |
| `activity.recent[].text` | text, at most 400 characters (code points) | none |  |  |  |
| `alerts` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null |  | exists | The alert store (wardbook.alerts) with its lifecycle; not_collected when [alerts] is turned off in the signed configuration. |
| `alerts.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `alerts.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `alerts.open` | list, at most 32 items | never null | alert store, highest severity first |  |  |
| `alerts.open[].id` | string matching `^[A-Za-z0-9-]{1,32}$` | never null |  |  |  |
| `alerts.open[].severity` | one of `high`, `medium`, `low`, `unknown` | never null |  |  |  |
| `alerts.open[].title` | text, at most 160 characters (code points) | never null |  |  |  |
| `alerts.open[].rule` | string matching `^[a-z0-9][a-z0-9._-]{0,63}$` | never null |  |  |  |
| `alerts.open[].opened` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null |  |  | unit: UTC, seconds |
| `alerts.open[].meaning` | text, at most 800 characters (code points) | never null |  |  |  |
| `alerts.open[].evidence` | list, at most 12 items | never null |  |  |  |
| `alerts.open[].evidence[].seq` | integer 1..9007199254740991 | status fact, not a journal entry |  |  |  |
| `alerts.open[].evidence[].source` | text, at most 80 characters (code points) | never null |  |  |  |
| `alerts.open[].evidence[].basis` | one of `observed`, `inferred`, `reported`, `unknown` | never null |  |  |  |
| `alerts.open[].evidence[].text` | text, at most 400 characters (code points) | never null |  |  |  |
| `alerts.open[].advice` | list, at most 4 items | never null |  |  |  |
| `alerts.open[].defender` | object | never null; absent when not a Defender threat alert | wardbook.alerts threat table of a malware alert (Defender 1116 to 1119, 1006, 1008, 1015, 1160) |  | Optional, malware alerts only. What Defender reported finding, where, and what it did. The panel shows it read-only, with one fixed help line naming `wardbook defender-restore`; it offers no button or action. |
| `alerts.open[].defender.threat_name` | text, at most 256 characters (code points) | not recorded |  |  | Defender's threat name as the event wrote it, for example Trojan:Win32/Sabsik.FL.A!ml. Text from the event: shown as text only. |
| `alerts.open[].defender.basis` | one of `machine-learning`, `behaviour`, `not stated` | never null |  |  | What the threat name says about how Defender decided, from the name only: machine-learning (the name ends in !ml, any case), behaviour (its type is Behavior:), not stated (anything else, or a name kept only as an escaped stand-in). Never a certainty: no value means "confirmed" or "known virus". Panel wording: "Defender's label marks this as a machine-learning verdict." / "Defender's label marks this as a behaviour-based verdict." / "The label does not say how Defender decided." |
| `alerts.open[].defender.severity_name` | text, at most 64 characters (code points) | not recorded |  |  | Defender's own severity name (Low, Moderate, High, Severe), as written in the event. Not the alert's severity. |
| `alerts.open[].defender.action` | one of `quarantined`, `removed`, `cleaned`, `blocked`, `allowed`, `none`, `failed`, `other`, `not reported` | never null |  |  | `failed` while any file's failure is not cleared, or a failure named no file (until a later report naming no file), or a file beyond those tracked failed (until the alert is closed); otherwise the newest action Defender reported for this threat. Only a later quarantined, removed, cleaned or blocked report for the same file clears its failure. removed: deleted. allowed: left in place. none: Defender's "No action". failed: 1118, 1119 or 1008. other: "User defined" or a name the writer does not know. not reported: a detection without an action report yet. |
| `alerts.open[].defender.time` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | not recorded |  |  | When the threat's facts last changed: a new file, a new action, a file detected again. A plain repeat of the same report does not move it (the alert's own last time does). unit: UTC, seconds |
| `alerts.open[].defender.files` | list, at most 8 items | never null | the alert's threat table: failed files first, then the most recently changed |  | A failed file is never pushed out by a file that did not fail. |
| `alerts.open[].defender.files[].path` | text, at most 300 characters (code points) | never null |  |  | A file the event named, as written (the `file:_` prefix removed). Text from the event. When longer than 300 characters, its end (the file name) is kept after an ellipsis and `cut` is true. Only file resources are recorded: other items (a process, a web file and its URL, a command line) are reduced to their kind before journalling (see `other_kinds`). |
| `alerts.open[].defender.files[].action` | one of `quarantined`, `removed`, `cleaned`, `blocked`, `allowed`, `none`, `failed`, `other`, `not reported` | never null |  |  | The newest state Defender reported for this file. not reported: detected (again), no action reported since. |
| `alerts.open[].defender.files[].time` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null |  |  | When that state was reported. unit: UTC, seconds |
| `alerts.open[].defender.files[].cut` | true or false | absent: not cut |  |  | Optional. true: only the end of a path longer than 300 characters is shown. |
| `alerts.open[].defender.files[].escaped` | true or false | absent: not escaped |  |  | Optional. true: Defender's file list held characters that are not printable, or was longer than 2,048 characters, so it is one escaped stand-in (`\x{...}` per such character), never split into files. |
| `alerts.open[].defender.files[].after_failure` | one of `not reported`, `allowed`, `none`, `other` | absent: nothing after the failure |  |  | Optional, only when `action` is `failed`: what Defender reported for this file after the failure, which did not clear it. `not reported`: detected again. |
| `alerts.open[].defender.files[].after_archive_member` | true or false | absent: false |  |  | Optional. true: in Defender's list this entry came after a file inside an archive (`->`), whose name can hold `;` and `:`, so it may be part of that file's name rather than a separate file. |
| `alerts.open[].defender.files_not_shown` | integer 0..1000000000 | never null |  |  | unit: files tracked for this threat (at most 256) that are not in `files`. `wardbook alert-members` lists each file the alert recorded (at most 64 per Defender event by name; the rest of that event counted in one entry). |
| `alerts.open[].defender.failed_files` | integer 0..1000000000 | absent: not reported |  |  | Optional. Files whose newest report is a failed action. |
| `alerts.open[].defender.files_untracked` | true or false | absent: false |  |  | Optional. true: Defender named more than 256 files for this threat; further new files are not tracked or counted (`wardbook alert-members` still lists up to 256 of them). |
| `alerts.open[].defender.failed_untracked` | true or false | absent: false |  |  | Optional. true: Defender reported a failed action for a file beyond those tracked; the threat shows `failed` until the alert is closed. |
| `alerts.open[].defender.other_kinds` | list, at most 16 items, each once, of `process`, `webfile`, `regkey`, `regkeyvalue`, `service`, `startup`, `behavior`, `cmdline`, `amsi`, `wmi`, `other` | absent: none | |  | Optional. Kinds of the other items Defender named besides files. Only the kind is recorded, never the item's text. |
| `alerts.closed` | list, at most 16 items | never null | alert store, closed in the last 7 days |  |  |
| `alerts.closed[].id` | string matching `^[A-Za-z0-9-]{1,32}$` | never null |  |  |  |
| `alerts.closed[].title` | text, at most 160 characters (code points) | never null |  |  |  |
| `alerts.closed[].rule` | string matching `^[a-z0-9][a-z0-9._-]{0,63}$` | never null |  |  |  |
| `alerts.closed[].closed` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null |  |  | unit: UTC, seconds |
| `alerts.closed[].outcome` | text, at most 400 characters (code points) | none recorded |  |  |  |
| `alerts.rules` | list, at most 32 items | never null | rule catalogue status |  |  |
| `alerts.rules[].id` | string matching `^[a-z0-9][a-z0-9._-]{0,63}$` | never null |  |  |  |
| `alerts.rules[].status` | one of `evaluated`, `reduced`, `unevaluable`, `stale` | never null |  |  |  |
| `alerts.rules[].note` | text, at most 1200 characters (code points) | none |  |  | Raised from 400 (release "Soon" P6b) so that no sentence on what was not read is cut. "Open alerts: N." comes first. |
| `protection` | object | never null |  |  |  |
| `protection.defender` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null |  | exists |  |
| `protection.defender.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `protection.defender.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `protection.defender.realtime` | one of `enabled`, `disabled`, `unknown` | never null | newest Defender 5000/5001/5010/5012 (query protection) | exists |  |
| `protection.defender.realtime_event` | object | no state event in the record |  | exists |  |
| `protection.defender.realtime_event.event` | string matching `^[A-Za-z0-9_]{1,40}$` | never null |  |  |  |
| `protection.defender.realtime_event.time` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null |  |  | unit: UTC, seconds |
| `protection.defender.realtime_event.seq` | integer 1..9007199254740991 | not a journal entry |  |  |  |
| `protection.defender.tamper` | one of `on`, `off`, `unknown` | not collected yet | Get-MpComputerStatus IsTamperProtected | exists |  |
| `protection.defender.mode` | one of `normal`, `passive`, `edr_block`, `sxs_passive`, `unknown` | not collected yet | Get-MpComputerStatus AMRunningMode | exists |  |
| `protection.defender.engine` | string matching `^[0-9]{1,6}(\.[0-9]{1,6}){0,4}$` | not collected yet | Get-MpComputerStatus AMEngineVersion | exists |  |
| `protection.defender.platform` | string matching `^[0-9]{1,6}(\.[0-9]{1,6}){0,4}$` | not collected yet | Get-MpComputerStatus AMProductVersion | exists |  |
| `protection.defender.quick_scan_end` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never, or not collected yet | Get-MpComputerStatus QuickScanEndTime | exists | unit: UTC, seconds |
| `protection.defender.full_scan_end` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never, or not collected yet | Get-MpComputerStatus FullScanEndTime | exists | unit: UTC, seconds |
| `protection.defender.tamper_off_accepted` | true or false | never null; absent means an older writer that does not report it | signed configuration [defender] tamper_off_accepted (absent: false) | exists | Optional. true: the owner accepted Tamper Protection off in the signed configuration. The panel then adds the fact line "Tamper Protection: off (owner's choice in the signed configuration)" while tamper is off; the state itself is still shown as off, never as fine. |
| `protection.defender.preferences` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null; absent means an older writer that does not report it | Get-MpPreference (posture.defender_preferences), read by the service every 5 min | exists | Optional. Defender settings read with Get-MpPreference, in their own read: unknown, with the reason, when that read failed or has not answered, whatever the rest of the Defender block shows. Kept (x-kept) when the Defender block itself is unknown. |
| `protection.defender.preferences.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `protection.defender.preferences.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `protection.defender.preferences.read_at` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null; absent means an older writer that does not report it | time the shown Get-MpPreference reading was taken | exists | Optional. unit: UTC, seconds. The panel always prints it, and shows the settings as last known when it is more than 300 s before written, or absent. |
| `protection.defender.preferences.cloud_block_level` | one of `default`, `moderate`, `high`, `high_plus`, `zero_tolerance`, `unknown` | never null | Get-MpPreference CloudBlockLevel (0, 1, 2, 4, 6) | exists | unknown: not reported, or a value outside the documented set (the reason names it). |
| `protection.defender.preferences.cloud_membership` | one of `off`, `basic`, `advanced`, `unknown` | never null | Get-MpPreference MAPSReporting (0, 1, 2) | exists | unknown: not reported, or a value outside the documented set (the reason names it). |
| `protection.defender.preferences.network_protection` | one of `off`, `block`, `audit`, `unknown` | never null | Get-MpPreference EnableNetworkProtection (0, 1, 2) | exists | unknown: not reported, or a value outside the documented set (the reason names it). |
| `protection.defender.preferences.pua` | one of `off`, `block`, `audit`, `unknown` | never null | Get-MpPreference PUAProtection (0, 1, 2) | exists | Potentially unwanted application protection. unknown: not reported, or a value outside the documented set (the reason names it). |
| `protection.defender.preferences.cfa` | one of `off`, `block`, `audit`, `block_disk`, `audit_disk`, `unknown` | never null | Get-MpPreference EnableControlledFolderAccess (0, 1, 2, 3, 4) | exists | Controlled folder access. block_disk (3) blocks disk-sector writes only: protected-folder writes are then neither blocked nor recorded. audit_disk (4) audits disk-sector writes only. unknown: not reported, or a value outside the documented set (the reason names it). |
| `protection.bitlocker` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null | Win32_EncryptableVolume (administrators only), otherwise the Windows shell property System.Volume.BitLockerProtection (no elevation), read by the service | exists | Filled when readable: from Win32_EncryptableVolume when it answers, otherwise from the shell property, which gives the protection state only (method unknown, protectors empty with protectors_reported false, as the reason says; a state it cannot map with certainty is unknown with the raw value in the reason). unknown, with the reason, when neither can be read. Not yet verified under the restricted service account. |
| `protection.bitlocker.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `protection.bitlocker.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `protection.bitlocker.volumes` | list, at most 8 items | never null |  |  |  |
| `protection.bitlocker.volumes[].mount` | string matching `^[A-Z]:$` | never null |  |  |  |
| `protection.bitlocker.volumes[].protection` | one of `on`, `off`, `suspended`, `unknown` | never null |  |  |  |
| `protection.bitlocker.volumes[].method` | one of `xts_aes_128`, `xts_aes_256`, `aes_cbc_128`, `aes_cbc_256`, `hardware`, `none`, `unknown` | never null |  |  |  |
| `protection.bitlocker.volumes[].protectors` | list, at most 8 items | never null |  |  |  |
| `protection.bitlocker.volumes[].protectors_reported` | true or false | never null; absent means not known whether the read could report protectors (an older writer): the panel then reads an empty list as none when protection is off and as not reported otherwise | the read used: true for Win32_EncryptableVolume (lists key protectors), false for the shell property System.Volume.BitLockerProtection (cannot) | exists | Optional. Whether the read that produced this volume can report key protectors. false: it cannot, so protectors is empty and says nothing (shown as not reported by this read, whatever the protection state). true: protectors is the full list as read, and an empty list means none. |
| `protection.account` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null | NetUserGetLocalGroups (Administrators membership of the owner account named in the signed config) and NetUserModalsGet, read by the service | exists | not_collected until the signed configuration names the owner account (`[panel] owner_account`). Filled when readable; a read that fails leaves its fields null with the reason, and the block is unknown, with the reason, when neither read answers. `hello` is always `unknown`: Windows Hello state is not read. Not yet verified under the restricted service account. |
| `protection.account.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `protection.account.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `protection.account.name` | text, at most 64 characters (code points) | never null | owner account name from the signed config |  |  |
| `protection.account.is_admin` | true or false | unknown |  |  |  |
| `protection.account.min_password_length` | integer 0..256 | unknown |  |  | unit: characters |
| `protection.account.lockout_threshold` | integer 0..999 | unknown |  |  | unit: failed attempts (0 = never locks) |
| `protection.account.lockout_minutes` | integer 0..99999 | unknown |  |  | unit: min |
| `protection.account.hello` | one of `pin_set`, `not_set`, `unknown` | never null |  |  |  |
| `protection.controls` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null | policy helper read() and observation(), control ledger | exists |  |
| `protection.controls.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `protection.controls.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `protection.controls.items` | list, at most 64 items | never null |  |  |  |
| `protection.controls.items[].id` | string matching `^[A-Za-z0-9_.:-]{1,64}$` | never null |  |  |  |
| `protection.controls.items[].name` | text, at most 160 characters (code points) | never null |  |  |  |
| `protection.controls.items[].kind` | one of `asr_rule`, `audit_policy`, `registry_policy`, `defender_preference`, `defender_exclusion`, `other` | never null |  |  |  |
| `protection.controls.items[].requested` | one of `block`, `audit`, `warn`, `on`, `off`, `high`, `high_plus`, `block_disk`, `exclude` | not requested through wardbook |  |  |  |
| `protection.controls.items[].effective` | one of `block`, `audit`, `warn`, `on`, `off`, `default`, `moderate`, `high`, `high_plus`, `zero_tolerance`, `block_disk`, `audit_disk`, `excluded`, `not_excluded`, `pending`, `not_in_effect`, `unknown` | never null |  |  |  |
| `protection.controls.items[].verified` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never verified |  |  | unit: UTC, seconds |
| `protection.controls.items[].restore_point` | integer 0..4294967295 | not managed by wardbook |  |  |  |
| `protection.controls.items[].rollback_tested` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | rollback never tested | control ledger history | exists | unit: UTC, seconds |
| `protection.controls.items[].note` | text, at most 400 characters (code points) | none |  |  |  |
| `protection.controls.items[].observation` | object | no observation recorded for the transaction the row is about (absent: an older writer) | control ledger: the newest apply_observation or rollback_observation (control-observe) of the applied transaction, else of the one rolled back last | exists | Optional. Recorded by control-observe; nothing compares context or same_as_before. An apply observation of a transaction since rolled back is not sent. |
| `protection.controls.items[].observation.phase` | one of `apply`, `rollback` | never null |  |  |  |
| `protection.controls.items[].observation.at` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | time not readable in the entry |  |  | unit: UTC, seconds |
| `protection.controls.items[].observation.matches` | true or false | not recorded in the entry |  |  | Whether the read-back was the state expected for the phase. |
| `protection.controls.items[].observation.same_as_before` | true or false | not compared: the apply phase, or a rollback observation from a helper that does not record it |  |  | Rollback phase: whether the provider observation equals the plan's provider_before. Only control-proof in a guest enforces it. |
| `protection.controls.items[].observation.context` | object | no event counts: none recorded for this control, or not read (context_note says which) |  |  |  |
| `protection.controls.items[].observation.context.since` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null |  |  | Start of the count: the operating-system start that followed the change. unit: UTC, seconds |
| `protection.controls.items[].observation.context.counts` | list, at most 8 items | never null |  |  |  |
| `protection.controls.items[].observation.context.counts[].id` | integer 0..99999 | never null |  |  | Event id in the CodeIntegrity operational log. |
| `protection.controls.items[].observation.context.counts[].count` | integer 0..1000000000 | never null |  |  |  |
| `protection.controls.items[].observation.context.counts[].at_least` | true or false | never null |  |  | true: the query hit its cap; the count is a lower bound. |
| `protection.controls.items[].observation.context.counts[].lsass` | integer 0..1000000000 | never null |  |  | Optional (LSA protection). Events naming lsass.exe. |
| `protection.controls.items[].observation.context.counts[].other_process` | integer 0..1000000000 | never null |  |  | Optional (LSA protection). Events naming another process. |
| `protection.controls.items[].observation.context.counts[].process_not_named` | integer 0..1000000000 | never null |  |  | Optional (LSA protection). Events naming no process. |

`lsass`, `other_process` and `process_not_named` come all three or none; the schema cannot say that, so only the writer enforces it (a split that is not whole is left out, with `context_note`). `context_note` also says when the start of the count window was not recorded.

| `protection.controls.items[].observation.context_note` | text, at most 300 characters (code points) | none |  |  | Why context is null when the counts were recorded as not read, or are in a form the writer does not read. |
| `protection.controls.items[].skipped_observations` | integer 1..1000000000 | the applied transaction passed over no observation (absent: an older writer) | control ledger: skipped_records.count in the apply_intent of the applied transaction (memory integrity) | exists | Optional. How many memory-integrity observations this tool could not read the newest apply passed over (memory_integrity_skip_through in the signed configuration). Context only: it never makes the row pass. |
| `protection.controls.items[].would_block` | object | the applied transaction's plan carried no would-block report, or an older helper applied it (absent: an older writer) | control ledger: would_block_summary in the apply_intent of the applied transaction | exists | Optional. The counts of the signed would-block report the newest apply was made with. Only evidence with events above 0 is a finding. Never a program's text. |
| `protection.controls.items[].would_block.status` | one of `evidence`, `incomplete`, `no_evidence`, `not_measurable`, `not_recorded` | never null |  |  | not_recorded: the apply recorded that it could not build the summary, or recorded it in a form the writer does not read (reason says which). |
| `protection.controls.items[].would_block.events` | integer 0..1000000000 | not_recorded |  |  | Records counted in the window. |
| `protection.controls.items[].would_block.programs` | integer 0..1000000000 | not_recorded |  |  | Programs (or plug-ins) counted, shown and not shown in the report. |
| `protection.controls.items[].would_block.days` | integer 0..1000000000 | not_recorded |  |  | Whole days of the report window. |
| `protection.controls.items[].would_block.start` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | not_recorded |  |  | unit: UTC, seconds |
| `protection.controls.items[].would_block.end` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | not_recorded |  |  | unit: UTC, seconds |
| `protection.controls.items[].would_block.complete` | true or false | not_recorded |  |  | Whether the journal covered the source channel for the whole window. |
| `protection.controls.items[].would_block.reason` | text, at most 300 characters (code points) | a summary was recorded |  |  | Why status is not_recorded. |

Both fields come from the `apply_intent` entry of the applied transaction only (the newest apply that is configured and not rolled back), so an older apply's record is never shown. The panel shows the skip count as an amber line and the would-block summary as a grey line; neither changes the row's state chip.
| `programs` | object | never null |  |  |  |
| `programs.app_control` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null | wardbook.appcontrol.programs_app_control (audit mode only); CodeIntegrity 3076/3077/3089/3099 | exists | Filled by the writer from the App Control learner. Audit mode: nothing is blocked, the counts are would-have-been-blocked reports and the rules are proposals. unknown, with the reason, when the learner failed or its block could not be built. |
| `programs.app_control.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `programs.app_control.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `programs.app_control.mode` | one of `enforced`, `audit`, `off` | never null |  |  |  |
| `programs.app_control.mode_note` | text, at most 300 characters (code points) | none |  |  |  |
| `programs.app_control.policy` | text, at most 160 characters (code points) | never null |  |  |  |
| `programs.app_control.digest` | string matching `^[0-9a-f]{64}$` | unknown |  |  |  |
| `programs.app_control.applied` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | unknown |  |  | unit: UTC, seconds |
| `programs.app_control.blocked_24h` | integer 0..1000000000 | unknown |  |  |  |
| `programs.app_control.would_block_24h` | integer 0..1000000000 | unknown |  |  |  |
| `programs.app_control.pending` | list, at most 24 items | never null | appcontrol programs_app_control: report entries of wardbook's policy, blocked first, then would-block without a rule, newest first |  | Lowered from 32 to 24 items when the optional fields were added (size budget). |
| `programs.app_control.pending[].program` | text, at most 160 characters (code points) | never null |  |  | File name. |
| `programs.app_control.pending[].path` | text, at most 300 characters (code points) | never null |  |  | Full path of the file: its drive form when `recorded_path` is set, else the form the event recorded. Older writers: the drive form, then "(recorded as ...)", in this one field. |
| `programs.app_control.pending[].recorded_path` | text, at most 300 characters (code points) | path is the form the event recorded (absent: an older writer) |  |  | Optional. The `\Device\HarddiskVolumeN\...` path the event recorded, when path is its drive form. The panel shows "path (recorded as recorded_path)" and takes the file name from path alone. |
| `programs.app_control.pending[].signer` | text, at most 160 characters (code points) | not recorded |  |  | Kept for older writers. A name is a claim; new writers also send publisher and verified. |
| `programs.app_control.pending[].signer_status` | one of `valid`, `not_signed`, `invalid`, `unknown` | never null |  |  |  |
| `programs.app_control.pending[].hash` | string matching `^[0-9a-f]{64}$` | unknown |  |  | SHA-256 of the file (the identity a hash rule would use). |
| `programs.app_control.pending[].first_seen` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null |  |  | unit: UTC, seconds |
| `programs.app_control.pending[].runs` | integer 0..1000000000 | never null |  |  |  |
| `programs.app_control.pending[].seq` | integer 1..9007199254740991 | no journal entry |  |  |  |
| `programs.app_control.pending[].proposal` | one of `publisher`, `hash` | no safe rule can be proposed | report entries[].proposed_rule.level |  | Optional. How a rule for this file would be made: publisher (allows everything that certificate signs) or hash (this exact file only). Never by path. |
| `programs.app_control.pending[].publisher` | text, at most 160 characters (code points) | not recorded | report entries[].publishers[0] |  | Optional. Publisher name as written in the Code Integrity event (3089). A name is a claim, not proof: anyone can put any name in a certificate. Only verified says whether Windows verified the signature. |
| `programs.app_control.pending[].issuer` | text, at most 160 characters (code points) | not recorded | proposed_rule.issuer when the proposal is publisher |  | Optional. Certificate issuer name as written in the event. A name is a claim, not proof: see verified. |
| `programs.app_control.pending[].verified` | true or false | never null | report entries[].signer_status == valid |  | Optional. true only when Windows verified the file's signature (3089: signature count above 0, verification error 0) and the file hash and both certificate hashes are recorded and the names are clean ASCII. false otherwise. Absent: treated as not verified. |
| `programs.app_control.pending[].flags` | list, at most 8 items | never null; empty means nothing noted | report entries[]: user_writable, sha256, signer_status, reasons, blocked_events; zone candidates |  | Optional. Each value at most once. user_writable: in a folder a normal user can write to. folder_unknown: whether a normal user can write to the folder is not known from the path. non_ascii: the path or a name holds characters outside printable ASCII (possible look-alike). escaped: the path held characters that were escaped on recording. no_hash: no valid file hash is recorded. unsigned: Windows reported no signature. signature_invalid: Windows reported the signature invalid. signer_unknown: the signature could not be verified (count, result or certificate hashes not recorded, or a name not clean). blocked_by_windows: an enforcing policy really blocked it (3077). developer_zone_candidate: inside a build-output folder proposed as a developer folder. |
| `programs.app_control.pending[].status` | one of `proposed`, `needs_review`, `no_rule`, `excluded` | never null | report entries[].status and reasons |  | Optional. proposed: a publisher or hash rule is proposed and nothing else needs review. needs_review: a rule is proposed but a reason needs the owner's review (see flags). no_rule: no safe rule can be proposed; the file would be blocked once App Control enforces. excluded: not proposed here (inside the proposed developer folder, or reported by another policy). |
| `programs.app_control.allow_list` | list, at most 24 items | never null | appcontrol programs_app_control: report proposed_rules, deduplicated |  | Lowered from 64 to 24 items when the optional fields were added (size budget). |
| `programs.app_control.allow_list[].rule` | one of `publisher`, `hash`, `path` | never null |  |  |  |
| `programs.app_control.allow_list[].subject` | text, at most 160 characters (code points) | never null |  |  |  |
| `programs.app_control.allow_list[].scope` | text, at most 300 characters (code points) | never null |  |  |  |
| `programs.app_control.allow_list[].added` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | unknown |  |  | unit: UTC, seconds |
| `programs.app_control.allow_list[].approval` | string matching `^#[0-9]{1,9}$` | not approved |  |  |  |
| `programs.app_control.allow_list[].path` | text, at most 300 characters (code points) | no single file: a publisher rule covers every file its certificate signs | hash rule: path of the report entry with that sha256 |  | Optional. Full path of the file a hash rule was proposed from: its drive form when recorded_path is set. |
| `programs.app_control.allow_list[].recorded_path` | text, at most 300 characters (code points) | path is the form the event recorded, or there is no path (absent: an older writer) |  |  | Optional. The `\Device\HarddiskVolumeN\...` path the event recorded, when path is its drive form. |
| `programs.app_control.allow_list[].sha256` | string matching `^[0-9a-f]{64}$` | not a hash rule | proposed_rules[].sha256 |  | Optional. SHA-256 of the file a hash rule allows. |
| `programs.app_control.allow_list[].publisher` | text, at most 160 characters (code points) | not recorded | proposed_rules[].publisher |  | Optional. Publisher name as written in the Code Integrity event (3089). A name is a claim, not proof: anyone can put any name in a certificate. Only verified says whether Windows verified the signature. |
| `programs.app_control.allow_list[].issuer` | text, at most 160 characters (code points) | not recorded, or not a publisher rule | proposed_rules[].issuer |  | Optional. Certificate issuer name as written in the event. A name is a claim, not proof: see verified. |
| `programs.app_control.allow_list[].verified` | true or false | never null | report entries[].signer_status == valid |  | Optional. true only when Windows verified the file's signature (3089: signature count above 0, verification error 0) and the file hash and both certificate hashes are recorded and the names are clean ASCII. false otherwise. Absent: treated as not verified. |
| `programs.app_control.allow_list[].files` | integer 0..1000000000 | never null | proposed_rules[].files_covered (publisher) or files (hash) |  | unit: distinct files seen that the rule would allow; Optional. |
| `programs.app_control.allow_list[].flags` | list, at most 8 items | never null; empty means nothing noted | report entries[]: user_writable, sha256, signer_status, reasons, blocked_events; zone candidates |  | Optional. Each value at most once. user_writable: in a folder a normal user can write to. folder_unknown: whether a normal user can write to the folder is not known from the path. non_ascii: the path or a name holds characters outside printable ASCII (possible look-alike). escaped: the path held characters that were escaped on recording. no_hash: no valid file hash is recorded. unsigned: Windows reported no signature. signature_invalid: Windows reported the signature invalid. signer_unknown: the signature could not be verified (count, result or certificate hashes not recorded, or a name not clean). blocked_by_windows: an enforcing policy really blocked it (3077). developer_zone_candidate: inside a build-output folder proposed as a developer folder. |
| `programs.app_control.allow_list[].status` | one of `proposed`, `needs_review` | never null | needs_review when any flag in the review set is present |  | Optional. proposed: a routine rule, nothing needs review (approval is shown separately). needs_review: a reason needs the owner's review (see flags). |
| `programs.app_control.omitted` | object | never null; absent means the writer did not report it | programs_app_control counts (today folded into mode_note) |  | Optional. What the lists leave out. |
| `programs.app_control.omitted.pending` | integer 0..1000000000 | never null |  |  | unit: files of wardbook's policy not listed (over the list maximum or the report's entry limit) |
| `programs.app_control.omitted.allow_list` | integer 0..1000000000 | never null |  |  | unit: proposed rules not listed (over the list maximum) |
| `programs.app_control.omitted.evicted` | integer 0..1000000000 | never null |  |  | unit: files evicted from the learner's table (limits.entries_evicted) |
| `programs.app_control.omitted.untracked` | integer 0..1000000000 | never null |  |  | unit: files that found no slot in the learner's table (limits.entries_untracked) |
| `programs.outbound` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null | wardbook.outbound.programs_outbound (learning mode only); Security 5156/5157 | exists | Filled by the writer from the outbound learner. Learning mode: nothing is blocked, no firewall rule is created, the list is proposals. unknown, with the reason, when the learner failed or its block could not be built. |
| `programs.outbound.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `programs.outbound.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `programs.outbound.mode` | one of `enforced`, `audit`, `off` | never null |  |  |  |
| `programs.outbound.mode_note` | text, at most 300 characters (code points) | none |  |  |  |
| `programs.outbound.applied` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | not applied (learning): no firewall rule exists | time the approved list was applied; outbound learning mode always null |  | unit: UTC, seconds |
| `programs.outbound.blocked_24h` | integer 0..1000000000 | unknown |  |  |  |
| `programs.outbound.pending` | list, at most 24 items | never null |  |  | Lowered from 32 to 24 items when the optional fields were added (size budget). |
| `programs.outbound.pending[].program` | text, at most 160 characters (code points) | never null |  |  | File name of the program. |
| `programs.outbound.pending[].path` | text, at most 300 characters (code points) | never null |  |  | Full program path (drive path when resolved, else the device path). |
| `programs.outbound.pending[].recorded_path` | text, at most 300 characters (code points) | path is the form the connection record holds (absent: an older writer) |  |  | Optional. The `\Device\HarddiskVolumeN\...` path the record holds, when path is the drive path it was resolved to; its end kept when longer. |
| `programs.outbound.pending[].signer` | text, at most 160 characters (code points) | not recorded |  |  |  |
| `programs.outbound.pending[].signer_status` | one of `valid`, `not_signed`, `invalid`, `unknown` | never null |  |  |  |
| `programs.outbound.pending[].remote_ip` | string matching `^[0-9A-Fa-f:.]{2,45}$` | aggregated: no single address (destination_kind says how; null is allowed only when destination_kind is present and not exact) |  |  |  |
| `programs.outbound.pending[].remote_port` | integer 0..65535 | never null |  |  |  |
| `programs.outbound.pending[].protocol` | one of `tcp`, `udp`, `icmp`, `other` | never null |  |  |  |
| `programs.outbound.pending[].attempts` | integer 0..1000000000 | never null |  |  |  |
| `programs.outbound.pending[].first_seen` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never null |  |  | unit: UTC, seconds |
| `programs.outbound.pending[].seq` | integer 1..9007199254740991 | no journal entry |  |  |  |
| `programs.outbound.pending[].destination_kind` | one of `exact`, `prefix`, `scope`, `port_bucket`, `untracked` | never null | would_have_been_blocked rows[].destination_kind (bucket = port_bucket) |  | Optional. exact: remote_ip is the one address. prefix: an aggregated /24 or /48 range. scope: an aggregated address scope (private, global, ...). port_bucket: more than 32 ports, aggregated per protocol (remote_port is then 0). untracked: connections of programs without a slot. |
| `programs.outbound.pending[].flags` | list, at most 8 items | never null; empty means nothing noted | proposals[].location, proposals[].reasons and the rule's remote_addresses |  | Optional. Each value at most once. user_writable: a folder a normal user can write to (outside C:\Windows and C:\Program Files, or a writable folder inside C:\Windows). folder_unknown: whether a normal user can write to the folder is not known: C:\Program Files, assumed administrator-only from its name only, folder permissions not verified (user_writable and folder_unknown never both). non_ascii: the path holds characters outside printable ASCII (possible look-alike or invisible characters). unresolved: the device path is not tied to a drive letter, or no program was recorded. shared_host: a shared service host such as svchost.exe; the records do not name the service inside it. script_host: a script host such as python.exe; a rule would cover every script it runs. signer_unknown: no signer is recorded. new_program: first seen in the last 24 hours. any_address: the rule would allow any address or any port. |
| `programs.outbound.pending[].status` | one of `proposed`, `needs_review`, `excluded` | never null | proposals[].rules[].status (needs-review becomes needs_review) |  | Optional. proposed: nothing needs review (a routine entry; approval is shown separately). needs_review: at least one reason needs the owner's review (see flags). excluded: never proposed (not seen in the window, every attempt blocked by Windows, or UDP 443). |
| `programs.outbound.allow_list` | list, at most 32 items | never null |  |  | Lowered from 64 to 32 items when the optional fields were added (size budget). |
| `programs.outbound.allow_list[].program` | text, at most 160 characters (code points) | never null |  |  | File name of the program (older writers: free text). |
| `programs.outbound.allow_list[].destination` | text, at most 200 characters (code points) | never null |  |  |  |
| `programs.outbound.allow_list[].added` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | no rule |  |  | unit: UTC, seconds |
| `programs.outbound.allow_list[].approval` | string matching `^#[0-9]{1,9}$` | not approved |  |  |  |
| `programs.outbound.allow_list[].path` | text, at most 300 characters (code points) | the connection records name no program | proposals[].path |  | Optional. Full program path (drive path when resolved, else the device path); cut at the start, keeping the file name, when longer. |
| `programs.outbound.allow_list[].recorded_path` | text, at most 300 characters (code points) | path is the form the connection record holds, or there is no path (absent: an older writer) |  |  | Optional. The `\Device\HarddiskVolumeN\...` path the record holds, when path is the drive path it was resolved to; its end kept when longer. |
| `programs.outbound.allow_list[].signer` | text, at most 160 characters (code points) | not recorded | proposals[].signature.signer_claimed (Sysmon process-start report) | exists | Optional; absent: an older writer that does not report it. The signer name as Sysmon's process-start report claimed it: a CLAIM, never verified by wardbook (Sysmon checked the signature, wardbook did not, and the event carries no certificate hash). Same meaning as pending[].signer. |
| `programs.outbound.allow_list[].signer_status` | one of `valid`, `not_signed`, `invalid`, `unknown` | never null | proposals[].signature.state as Sysmon reported it | exists | Optional; absent: an older writer that does not report it. Whether Sysmon reported the signature valid (valid), not signed (not_signed), signed but not valid (invalid), or nothing usable (unknown: not recorded, a conflict, or expired history). Sysmon's report, not wardbook's check. Same meaning as pending[].signer_status. |
| `programs.outbound.allow_list[].flags` | list, at most 8 items | never null; empty means nothing noted | proposals[].location, proposals[].reasons and the rule's remote_addresses |  | Optional. Each value at most once. user_writable: a folder a normal user can write to (outside C:\Windows and C:\Program Files, or a writable folder inside C:\Windows). folder_unknown: whether a normal user can write to the folder is not known: C:\Program Files, assumed administrator-only from its name only, folder permissions not verified (user_writable and folder_unknown never both). non_ascii: the path holds characters outside printable ASCII (possible look-alike or invisible characters). unresolved: the device path is not tied to a drive letter, or no program was recorded. shared_host: a shared service host such as svchost.exe; the records do not name the service inside it. script_host: a script host such as python.exe; a rule would cover every script it runs. signer_unknown: no signer is recorded. new_program: first seen in the last 24 hours. any_address: the rule would allow any address or any port. |
| `programs.outbound.allow_list[].status` | one of `proposed`, `needs_review`, `excluded` | never null | proposals[].rules[].status (needs-review becomes needs_review) |  | Optional. proposed: nothing needs review (a routine entry; approval is shown separately). needs_review: at least one reason needs the owner's review (see flags). excluded: never proposed (not seen in the window, every attempt blocked by Windows, or UDP 443). |
| `programs.outbound.omitted` | object | never null; absent means the writer did not report it | programs_outbound counts (today folded into mode_note) |  | Optional. What the lists leave out. |
| `programs.outbound.omitted.pending` | integer 0..1000000000 | never null |  |  | unit: addresses needing review that are not listed (over the list maximum or not an address) |
| `programs.outbound.omitted.allow_list` | integer 0..1000000000 | never null |  |  | unit: proposals not listed (over the list maximum) |
| `programs.outbound.omitted.aggregated` | integer 0..1000000000 | never null |  |  | unit: destinations aggregated into a prefix, scope or port bucket, not listed |
| `programs.outbound.omitted.untracked_connections` | integer 0..1000000000 | never null |  |  | unit: connections in the window of programs without a slot (evicted or untracked) |
| `jobs` | block (`status` + `reason`; other fields only when `status` is `collected`) | never null | query jobs, advisories, integrity; interval_seconds from job events | exists |  |
| `jobs.status` | one of `collected`, `unknown`, `not_collected`, `not_applicable` | never null |  |  | collected: facts below are from this write. unknown: the writer tried and could not read them (reason says why). not_collected: the writer does not collect them (turned off or not configured). not_applicable: they do not exist on this PC. |
| `jobs.reason` | text, at most 300 characters (code points) | no reason given |  |  |  |
| `jobs.items` | list, at most 16 items | never null |  |  |  |
| `jobs.items[].job` | string matching `^[A-Za-z0-9_.:-]{1,64}$` | never null |  |  |  |
| `jobs.items[].kind` | one of `backup`, `advisories`, `integrity`, `inventory`, `malware`, `other` | never null |  |  |  |
| `jobs.items[].tool` | text, at most 160 characters (code points) | never null |  |  |  |
| `jobs.items[].status` | one of `completed`, `failed`, `interrupted`, `not_configured`, `acknowledged`, `running` | never null |  |  |  |
| `jobs.items[].run_id` | string matching `^[A-Za-z0-9_.:-]{1,64}$` | never run |  |  |  |
| `jobs.items[].started` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | never run |  |  | unit: UTC, seconds |
| `jobs.items[].finished` | UTC time `YYYY-MM-DDTHH:MM:SSZ` | no completion record |  |  | unit: UTC, seconds |
| `jobs.items[].interval_seconds` | integer 1..31536000 | not scheduled |  |  | unit: s |
| `jobs.items[].summary` | text, at most 400 characters (code points) | none |  |  |  |
| `jobs.items[].findings` | list, at most 16 items | not applicable to this job, or the run did not finish |  |  |  |
| `jobs.items[].findings[].id` | text, at most 64 characters (code points) | never null |  |  |  |
| `jobs.items[].findings[].package` | text, at most 160 characters (code points) | never null |  |  |  |
| `jobs.items[].findings[].severity` | one of `critical`, `high`, `medium`, `low`, `unknown` | never null |  |  |  |
