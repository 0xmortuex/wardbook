"""Linux audit/nftables parsers and the Windows event adapter, on literal sample text and fake native handles."""
from contextlib import contextmanager
from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from wardbook import config, dpkg, journal, linux_events, winevt
from wardbook.__main__ import cli, run
from wardbook.codec import Invalid, canonical, sha
from wardbook.dpkg import watch_dpkg as linux_watch_dpkg
from wardbook.events import normalize, rule_result
from wardbook.linux_events import audit_event, decoder, nft_event, read_linux, watch_audit
from wardbook.windows_xml import CHANNELS, decode_xml, read_xml

BASE = Path(__file__).resolve().parents[1]
CONF = BASE / "wardbook.toml"
NS = "http://schemas.microsoft.com/win/2004/08/events/event"
SEC = "Microsoft-Windows-Security-Auditing"
EPOCH = "host1.boot1"


def audit_line(extra="", *, arch="c000003e", syscall="59", success="yes", exe='"/usr/bin/curl"', kind="SYSCALL",
               prefix=""):
    return (f'{prefix}type={kind} msg=audit(1767261600.123:4567): arch={arch} syscall={syscall} success={success} '
            f'exit=0 a0=55d0 a1=7ffd a2=7ffe a3=0 items=2 ppid=100 pid=200 auid=1000 uid=1000 comm="curl" '
            f'exe={exe}{extra}').encode()


def nft_line(message, **over):
    row = {"_TRANSPORT": "kernel", "MESSAGE": message, "__CURSOR": "s=abc;i=1", "__REALTIME_TIMESTAMP": "1767261600000123"}
    row.update(over)
    return json.dumps(row).encode()


def xml_event(provider, channel, code, record="7", data="", when="2026-01-01T12:00:00Z"):
    return (f'<Event xmlns="{NS}"><System><Provider Name="{provider}"/><EventID>{code}</EventID>'
            f'<EventRecordID>{record}</EventRecordID><Channel>{channel}</Channel>'
            f'<TimeCreated SystemTime="{when}"/></System><EventData>{data}</EventData></Event>')


def named(**values):
    return "".join(f'<Data Name="{k}">{v}</Data>' for k, v in values.items())


def positional(*values):
    return "".join(f"<Data>{v}</Data>" for v in values)


def msi_event(status, record="9", package="Sample Tool", version="1.2.3"):
    return xml_event("MsiInstaller", "Application", 1033, record, positional(package, version, "1033", status, "0"))


def defender_event(code, record="11"):
    return xml_event("Microsoft-Windows-Windows Defender", "Microsoft-Windows-Windows Defender/Operational", code, record)


class LinuxAuditTest(unittest.TestCase):
    def setUp(self):
        self.cfg = config.load(CONF)

    def test_exec_record_becomes_process_start_with_microsecond_time(self):
        ev = audit_event(audit_line(), "guest.audit-1", self.cfg)
        self.assertEqual(("executions", "process_start", "observed", "auditd", "EXECVE"),
                         (ev["class"], ev["action"], ev["basis"], ev["source"], ev["event"]))
        self.assertEqual({"image": "/usr/bin/curl", "pid": 200, "parent_pid": 100}, ev["fields"])
        self.assertEqual("1767261600.123:4567", ev["record"])
        self.assertEqual("2026-01-01T10:00:00.123000+00:00", ev["original_time"])
        self.assertEqual("2026-01-01T10:00:00.123000Z", ev["occurred"])

    def test_arguments_are_dropped(self):
        ev = audit_event(audit_line(' a4=deadbeef cwd="/secret/dir" proctitle=736563726574'), "guest.audit-1", self.cfg)
        self.assertEqual({"image", "pid", "parent_pid"}, set(ev["fields"]))
        stored = canonical(ev)
        for leaked in (b"55d0", b"7ffd", b"deadbeef", b"secret", b"736563726574", b"a0"):
            self.assertNotIn(leaked, stored)

    def test_execve_argument_record_is_not_an_event(self):
        raw = b'type=EXECVE msg=audit(1767261600.123:4567): argc=2 a0="curl" a1="https://secret.example/token"'
        self.assertIsNone(audit_event(raw, "guest.audit-1", self.cfg))

    def test_enriched_interpreted_fields_after_separator_are_ignored(self):
        ev = audit_event(audit_line("\x1dARCH=x86_64 SYSCALL=execve AUID=attacker pid=999"), "guest.audit-1", self.cfg)
        self.assertEqual(200, ev["fields"]["pid"])

    def test_node_prefix_and_hex_encoded_executable(self):
        hexed = "/opt/my tool".encode().hex().upper()
        ev = audit_event(audit_line(exe=hexed, prefix="node=web01 "), "guest.audit-1", self.cfg)
        self.assertEqual("/opt/my tool", ev["fields"]["image"])

    def test_supported_architectures_and_their_execve_numbers(self):
        for arch, numbers in (("c000003e", ("59", "322")), ("40000003", ("11", "358")), ("c00000b7", ("221", "281"))):
            for number in numbers:
                with self.subTest(arch=arch, syscall=number):
                    ev = audit_event(audit_line(arch=arch, syscall=number), "guest.audit-1", self.cfg)
                    self.assertEqual("process_start", ev["action"])

    def test_syscall_number_is_interpreted_per_architecture(self):
        # 59 is execve on x86-64 but not on 32-bit x86, where 11 is.
        self.assertIsNone(audit_event(audit_line(arch="40000003", syscall="59"), "guest.audit-1", self.cfg))
        self.assertIsNone(audit_event(audit_line(arch="c000003e", syscall="11"), "guest.audit-1", self.cfg))

    def test_unsupported_architecture_is_rejected_not_guessed(self):
        for arch in ("deadbeef", "80000016", None):
            raw = audit_line(arch=arch) if arch else audit_line().replace(b"arch=c000003e ", b"")
            with self.subTest(arch=arch), self.assertRaisesRegex(Invalid, "unsupported audit syscall architecture"):
                audit_event(raw, "guest.audit-1", self.cfg)

    def test_unsupported_architecture_becomes_a_rejection_gap_without_raw_text(self):
        event = decoder("auditd", "guest.audit-1", self.cfg)(audit_line(arch="deadbeef"), 3, True)
        self.assertEqual(("health", "input_rejected", "unknown", "auditd", "3"),
                         (event["class"], event["action"], event["basis"], event["source"], event["record"]))
        self.assertEqual(("degraded", "unsupported audit syscall architecture", sha(audit_line(arch="deadbeef"))),
                         (event["fields"]["state"], event["fields"]["reason"], event["fields"]["sha256"]))
        self.assertNotIn(b"curl", canonical(event))

    def test_failed_and_non_exec_syscalls_are_skipped_and_unknown_outcome_rejected(self):
        self.assertIsNone(audit_event(audit_line(success="no"), "guest.audit-1", self.cfg))
        self.assertIsNone(audit_event(audit_line(syscall="2"), "guest.audit-1", self.cfg))
        with self.assertRaisesRegex(Invalid, "missing execution outcome"):
            audit_event(audit_line(success="maybe"), "guest.audit-1", self.cfg)

    def test_malformed_records_are_rejected(self):
        for raw in (b"hello", b"type=SYSCALL msg=audit(1.2:3) arch=c000003e", b"\xff\xfe"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                audit_event(raw, "guest.audit-1", self.cfg)

    def test_missing_pid_field_is_a_rejection_gap(self):
        raw = audit_line().replace(b" pid=200", b"")
        with self.assertRaises(KeyError):
            audit_event(raw, "guest.audit-1", self.cfg)
        self.assertEqual("input_rejected", decoder("auditd", "guest.audit-1", self.cfg)(raw, 1, True)["action"])

    def test_decoder_labels_capture_and_checks_profile(self):
        decode = decoder("auditd", "guest.audit-1", self.cfg)
        self.assertEqual("saved-auditd", decode(audit_line(), 1, True)["capture"])
        self.assertEqual("live-auditd", decode(audit_line(), 1, False)["capture"])
        self.assertIsNone(decode(audit_line(kind="EXECVE"), 1, True))
        for source, epoch in (("dpkg", "guest.audit-1"), ("sysmon", "guest.audit-1"), ("auditd", "bad epoch")):
            with self.subTest(source=source, epoch=epoch), self.assertRaises(Invalid):
                decoder(source, epoch, self.cfg)

    def test_decoder_refuses_a_source_the_profile_does_not_own(self):
        trimmed = self.cfg._replace(channels=self.cfg.channels - {"auditd"}) if hasattr(self.cfg, "_replace") \
            else replace(self.cfg, channels=self.cfg.channels - {"auditd"})
        with self.assertRaisesRegex(Invalid, "unavailable in profile"):
            decoder("auditd", "guest.audit-1", trimmed)


class NftablesTest(unittest.TestCase):
    def setUp(self):
        self.cfg = config.load(CONF)

    def decode(self, raw, source="nftables"):
        return decoder(source, "guest.nft-1", self.cfg)(raw, 1, True)

    def test_tagged_permit_with_destination_port(self):
        ev = nft_event(nft_line("WARDBOOK_OUT_PERMIT IN= OUT=eth0 SRC=10.0.0.5 DST=192.0.2.9 PROTO=TCP SPT=40000 DPT=443"),
                       "guest.nft-1", self.cfg)
        self.assertEqual(("connections", "filter_decision", "nftables"), (ev["class"], ev["action"], ev["source"]))
        self.assertEqual({"direction": "outbound", "decision": "permit", "remote_ip": "192.0.2.9", "protocol": "tcp",
                          "remote_port": 443}, ev["fields"])
        self.assertEqual(sha(b"s=abc;i=1"), ev["record"])
        self.assertEqual("2026-01-01T10:00:00.000123Z", ev["occurred"])

    def test_deny_record_and_protocol_mapping(self):
        for proto, expected in (("UDP", "udp"), ("ICMP", "icmp"), ("ICMPv6", "icmp"), ("GRE", "other")):
            raw = nft_line(f"WARDBOOK_OUT_DENY IN= OUT=eth0 DST=2001:db8::1 PROTO={proto} DPT=53")
            with self.subTest(proto=proto):
                fields = nft_event(raw, "guest.nft-1", self.cfg)["fields"]
                self.assertEqual(("deny", expected), (fields["decision"], fields["protocol"]))
        self.assertEqual("2001:db8::1", fields["remote_ip"])

    def test_record_without_destination_port_is_kept_without_a_port(self):
        for proto in ("ICMP", "TCP"):
            raw = nft_line(f"WARDBOOK_OUT_DENY IN= OUT=eth0 SRC=10.0.0.5 DST=192.0.2.9 PROTO={proto}")
            with self.subTest(proto=proto):
                ev = nft_event(raw, "guest.nft-1", self.cfg)
                self.assertNotIn("remote_port", ev["fields"])
                self.assertEqual("192.0.2.9", ev["fields"]["remote_ip"])

    def test_missing_destination_address_is_a_rejection_gap(self):
        raw = nft_line("WARDBOOK_OUT_PERMIT IN= OUT=eth0 PROTO=TCP DPT=80")
        with self.assertRaises(KeyError):
            nft_event(raw, "guest.nft-1", self.cfg)
        self.assertEqual("input_rejected", self.decode(raw)["action"])

    def test_untagged_or_non_kernel_rows_are_ignored(self):
        self.assertIsNone(nft_event(nft_line("IN= OUT=eth0 DST=192.0.2.9 PROTO=TCP DPT=80"), "guest.nft-1", self.cfg))
        self.assertIsNone(nft_event(nft_line("WARDBOOK_OUT_PERMIT OUT=eth0 DST=192.0.2.9", _TRANSPORT="syslog"),
                                    "guest.nft-1", self.cfg))
        self.assertIsNone(nft_event(nft_line(12), "guest.nft-1", self.cfg))
        self.assertIsNone(nft_event(nft_line("WARDBOOK_IN_PERMIT OUT=eth0 DST=192.0.2.9"), "guest.nft-1", self.cfg))

    def test_inbound_interface_or_missing_output_interface_is_rejected(self):
        for message in ("WARDBOOK_OUT_PERMIT IN=eth1 OUT=eth0 DST=192.0.2.9 PROTO=TCP DPT=80",
                        "WARDBOOK_OUT_PERMIT IN= OUT= DST=192.0.2.9 PROTO=TCP DPT=80"):
            with self.subTest(message=message), self.assertRaisesRegex(Invalid, "output chain"):
                nft_event(nft_line(message), "guest.nft-1", self.cfg)

    def test_cursor_and_json_shape_errors(self):
        message = "WARDBOOK_OUT_PERMIT IN= OUT=eth0 DST=192.0.2.9 PROTO=TCP DPT=80"
        with self.assertRaisesRegex(Invalid, "missing journal cursor"):
            nft_event(nft_line(message, __CURSOR=""), "guest.nft-1", self.cfg)
        with self.assertRaisesRegex(Invalid, "expected journal JSON object"):
            nft_event(b"[1]", "guest.nft-1", self.cfg)
        with self.assertRaises(Invalid):
            nft_event(b'{"a":1,"a":2}', "guest.nft-1", self.cfg)
        self.assertEqual("input_rejected", self.decode(b"not json")["action"])

    def test_port_out_of_range_is_rejected(self):
        raw = nft_line("WARDBOOK_OUT_PERMIT IN= OUT=eth0 DST=192.0.2.9 PROTO=TCP DPT=70000")
        self.assertEqual("input_rejected", self.decode(raw)["action"])


class LinuxFileTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.cfg = config.load(CONF)
        self.root = self.tmp / "journal"
        journal.init(self.root)
        self.log = self.tmp / "audit.log"

    def write(self, *lines, path=None):
        (path or self.log).write_bytes(b"".join(line + b"\n" for line in lines))

    def gaps(self):
        return [r["evidence"] for r in journal.inspect(self.root, include_events=True).events
                if r["evidence"]["class"] == "health" and r["evidence"]["fields"].get("state") == "degraded"]

    def test_read_linux_yields_events_and_skips_non_exec_lines(self):
        self.write(audit_line(), audit_line(kind="EXECVE"), audit_line(success="no"), audit_line().replace(b":4567", b":4568"))
        events = list(read_linux(self.log, "guest.audit-1", self.cfg, "auditd"))
        self.assertEqual(["1767261600.123:4567", "1767261600.123:4568"], [e["record"] for e in events])
        self.assertEqual({"saved-auditd"}, {e["capture"] for e in events})

    def test_read_linux_numbers_rejections_by_line(self):
        self.write(audit_line(), audit_line(arch="deadbeef"))
        events = list(read_linux(self.log, "guest.audit-1", self.cfg, "auditd"))
        self.assertEqual(("input_rejected", "2"), (events[1]["action"], events[1]["record"]))

    def test_read_linux_refuses_unfinished_or_oversized_lines(self):
        self.log.write_bytes(audit_line())
        with self.assertRaisesRegex(Invalid, "oversized or unfinished"):
            list(read_linux(self.log, "guest.audit-1", self.cfg, "auditd"))
        self.log.write_bytes(b"x" * (self.cfg.limit + 10) + b"\n")
        with self.assertRaisesRegex(Invalid, "oversized or unfinished"):
            list(read_linux(self.log, "guest.audit-1", self.cfg, "auditd"))

    def test_read_nftables_file(self):
        path = self.tmp / "nft.jsonl"
        self.write(nft_line("WARDBOOK_OUT_PERMIT IN= OUT=eth0 DST=192.0.2.9 PROTO=TCP DPT=443"), path=path)
        (event,) = read_linux(path, "guest.nft-1", self.cfg, "nftables")
        self.assertEqual(("saved-nftables", 443), (event["capture"], event["fields"]["remote_port"]))

    def test_watch_checkpoints_then_resumes_without_duplicates(self):
        self.write(audit_line())
        first = watch_audit(self.root, self.log, "guest.audit-1", self.cfg, 0.3, checkpoint=True)
        self.assertEqual((1, "named source observed", None), (first["completed_lines"], first["coverage"], first["gap_reason"]))
        with self.log.open("ab") as handle:
            handle.write(audit_line().replace(b":4567", b":4568") + b"\n")
        second = watch_audit(self.root, self.log, "guest.audit-1", self.cfg, 0.3, checkpoint=True)
        self.assertEqual((1, None), (second["accepted"] - 1, second["gap_reason"]))
        self.assertEqual([], self.gaps())

    def test_rotation_by_replacement_is_a_known_gap(self):
        self.write(audit_line())
        watch_audit(self.root, self.log, "guest.audit-1", self.cfg, 0.3, checkpoint=True)
        replacement = self.tmp / "audit.log.new"
        self.write(audit_line().replace(b":4567", b":9999"), path=replacement)
        replacement.replace(self.log)
        result = watch_audit(self.root, self.log, "guest.audit-1", self.cfg, 0.3, checkpoint=True)
        self.assertEqual(("known gap", "source_generation_changed"), (result["coverage"], result["gap_reason"]))
        (gap,) = self.gaps()
        self.assertEqual(("source_generation_changed", "auditd"), (gap["action"], gap["fields"]["source"]))
        self.assertLessEqual(gap["fields"]["interval_start"], gap["fields"]["interval_end"])

    def test_truncation_is_a_known_gap(self):
        self.write(audit_line(), audit_line().replace(b":4567", b":4568"))
        watch_audit(self.root, self.log, "guest.audit-1", self.cfg, 0.3, checkpoint=True)
        self.write(audit_line())
        result = watch_audit(self.root, self.log, "guest.audit-1", self.cfg, 0.3, checkpoint=True)
        self.assertEqual("source_generation_changed", result["gap_reason"])

    def test_rewritten_prefix_in_place_is_a_known_gap(self):
        self.write(audit_line(), audit_line().replace(b":4567", b":4568"))
        watch_audit(self.root, self.log, "guest.audit-1", self.cfg, 0.3, checkpoint=True)
        data = bytearray(self.log.read_bytes())
        data[-20:-1] = b"X" * 19
        self.log.write_bytes(bytes(data) + audit_line() + b"\n")
        result = watch_audit(self.root, self.log, "guest.audit-1", self.cfg, 0.3, checkpoint=True)
        self.assertEqual(("known gap", "source_prefix_changed"), (result["coverage"], result["gap_reason"]))

    def test_gap_is_visible_in_the_gaps_view(self):
        self.write(audit_line())
        watch_audit(self.root, self.log, "guest.audit-1", self.cfg, 0.3, checkpoint=True)
        replacement = self.tmp / "audit.log.new"
        self.write(audit_line().replace(b":4567", b":9999"), path=replacement)
        replacement.replace(self.log)
        watch_audit(self.root, self.log, "guest.audit-1", self.cfg, 0.3, checkpoint=True)
        view = run(cli().parse_args(["query", str(self.root), "gaps"]))
        self.assertEqual(("known gaps", 1), (view["coverage"], view["count"]))

    def test_oversized_line_is_a_rejection_and_reading_continues(self):
        big = b"x" * (self.cfg.limit + 5)
        self.write(audit_line(), big, audit_line().replace(b":4567", b":4568"))
        result = watch_audit(self.root, self.log, "guest.audit-1", self.cfg, 0.3, checkpoint=True)
        self.assertEqual((3, None), (result["completed_lines"], result["gap_reason"]))
        rows = [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]
        (rejected,) = [r for r in rows if r["action"] == "input_rejected"]
        self.assertEqual(("2", len(big) + 1, sha(big + b"\n"), "line exceeds configured limit"),
                         (rejected["record"], rejected["fields"]["bytes"], rejected["fields"]["sha256"],
                          rejected["fields"]["reason"]))
        self.assertEqual(2, len([r for r in rows if r["action"] == "process_start"]))

    def test_watch_duration_and_file_type_are_validated(self):
        self.write(audit_line())
        for seconds in (0, 86401):
            with self.subTest(seconds=seconds), self.assertRaises(Invalid):
                watch_audit(self.root, self.log, "guest.audit-1", self.cfg, seconds)
        with self.assertRaises(Invalid):
            watch_audit(self.root, self.tmp, "guest.audit-1", self.cfg, 1)


class WindowsXmlTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.cfg = config.load(CONF)
        self.root = self.tmp / "journal"
        journal.init(self.root)

    def decode(self, *events, **kw):
        return list(decode_xml(f"<Events>{''.join(events)}</Events>".encode(), EPOCH, self.cfg, **kw))

    def ingest(self, *events):
        path = self.tmp / "export.xml"
        path.write_text(f"<Events>{''.join(events)}</Events>", encoding="utf-8")
        return run(cli().parse_args(["ingest", str(self.root), str(path), "--config", str(CONF),
                                     "--format", "windows-xml", "--epoch", EPOCH]))

    def view(self, name):
        return run(cli().parse_args(["query", str(self.root), name]))

    # MSI
    def test_successful_msi_transactions_reach_the_installs_view(self):
        for status in ("0", "1641", "3010"):
            with self.subTest(status=status):
                (ev,) = self.decode(msi_event(status))
                self.assertEqual(("installs", "install_success", "install_completed", "1033", "reported"),
                                 (ev["class"], ev["action"], ev["event"], ev["native_event_id"], ev["basis"]))
                self.assertEqual({"package": "Sample Tool", "version": "1.2.3", "provider_form": "classic"}, ev["fields"])

    def test_failed_msi_transactions_stay_out_of_the_installs_view(self):
        for status in ("1603", "1602", "1618", "1"):
            with self.subTest(status=status):
                (ev,) = self.decode(msi_event(status))
                self.assertEqual(("installer_failures", "install_failed"), (ev["class"], ev["action"]))
        self.ingest(msi_event("0", "1", "Good"), msi_event("1603", "2", "Bad"), msi_event("1602", "3", "Cancelled"))
        self.assertEqual(["Good"], [r["evidence"]["fields"]["package"] for r in self.view("installs")["records"]])
        self.assertEqual(["Bad", "Cancelled"],
                         [r["evidence"]["fields"]["package"] for r in self.view("installer_failures")["records"]])

    def test_msi_event_without_usable_status_is_a_rejection_gap_not_a_success(self):
        for data in (positional("Tool", "1.0"), positional("Tool", "1.0", "1033", "x", "0"),
                     positional("Tool", "1.0", "1033", "-1", "0")):
            with self.subTest(data=data):
                (ev,) = self.decode(xml_event("MsiInstaller", "Application", 1033, "5", data))
                self.assertEqual(("health", "input_rejected"), (ev["class"], ev["action"]))
        self.ingest(xml_event("MsiInstaller", "Application", 1033, "5", positional("Tool", "1.0")))
        self.assertEqual(0, self.view("installs")["count"])
        self.assertEqual(1, self.view("gaps")["count"])

    def test_msi_event_with_wrong_channel_is_not_attributed_to_msi(self):
        (ev,) = self.decode(xml_event("MsiInstaller", "System", 1033, "5", positional("T", "1", "1033", "0", "0")))
        self.assertEqual("input_rejected", ev["action"])

    # Defender
    def test_defender_protection_changes_feed_the_passive_rule(self):
        off, on = self.decode(defender_event(5001, "1"), defender_event(5000, "2"))
        self.assertEqual(("protection", "state_observed", "disabled", "5001"),
                         (off["class"], off["action"], off["fields"]["state"], off["native_event_id"]))
        self.assertEqual("enabled", on["fields"]["state"])
        self.assertEqual("match", rule_result(off)["action"])
        self.assertEqual("no_match", rule_result(on)["action"])
        self.assertEqual("defender-state-v1", rule_result(off)["fields"]["rule"])
        self.assertEqual(off["key"], rule_result(off)["fields"]["evidence"])

    def test_defender_ingest_produces_detection_verdicts(self):
        self.assertEqual(4, self.ingest(defender_event(5001, "1"), defender_event(5000, "2"))["accepted"])
        self.assertEqual(["match", "no_match"], [r["evidence"]["action"] for r in self.view("detections")["records"]])
        self.assertEqual(["protection", "protection", "detections", "detections"],
                         sorted((r["evidence"]["class"] for r in self.view("all")["records"]), key=lambda c: c != "protection"))

    def test_other_defender_ids_and_other_events_produce_no_verdict(self):
        self.assertIsNone(rule_result(self.decode(msi_event("0"))[0]))
        for unmapped in (1000, 1005, 1007, 1009, 1014, 1016, 1115, 1120, 1130, 1159, 1161, 2000, 5002, 5003, 5005, 5008):
            with self.subTest(event=unmapped):
                self.assertEqual("input_rejected", self.decode(defender_event(unmapped))[0]["action"])
        # Mapped detection events other than the documented ones are recorded but still yield no verdict.
        # 1125 and 1126 (network protection audit and block) became mapped events in the alerts merge.
        for recorded in (1117, 1122, 1124, 1125, 1126, 1128):
            with self.subTest(event=recorded):
                (ev,) = self.decode(defender_event(recorded))
                self.assertNotEqual("input_rejected", ev["action"])
                self.assertIsNone(rule_result(ev))
        (threat,) = self.decode(defender_event(1116))
        self.assertEqual("threat_detected", threat["action"])
        self.assertEqual("defender-threat-v1", rule_result(threat)["fields"]["rule"])

    # security, sysmon and structural rejection
    def test_security_process_and_firewall_fields(self):
        proc, drop = self.decode(
            xml_event(SEC, "Security", 4688, "1", named(NewProcessId="0x1f4", NewProcessName=r"C:\Windows\x.exe")),
            xml_event(SEC, "Security", 5157, "2", named(Direction="Inbound", ProcessID="12", Application=r"C:\a.exe",
                                                       DestAddress="192.0.2.1", DestPort="-", Protocol="17")))
        self.assertEqual((500, r"C:\Windows\x.exe"), (proc["fields"]["pid"], proc["fields"]["image"]))
        self.assertEqual(("deny", "inbound", "udp"), (drop["action"], drop["fields"]["direction"], drop["fields"]["protocol"]))
        self.assertNotIn("remote_port", drop["fields"])

    def test_sysmon_zone_identifier_stream_is_an_inferred_download(self):
        data = named(TargetFilename=r"C:\Users\u\Downloads\a.exe:Zone.Identifier", Image=r"C:\b.exe",
                     Contents="[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://Files.Example.COM/a.exe?token=secret")
        (ev,) = self.decode(xml_event("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational", 15, "3", data))
        self.assertEqual(("downloads", "possible_download", "inferred", "files.example.com"),
                         (ev["class"], ev["action"], ev["basis"], ev["fields"]["origin_host"]))
        self.assertNotIn(b"secret", canonical(ev))

    def test_host_and_boot_extend_the_native_key(self):
        event = defender_event(5001)
        (plain,) = self.decode(event)
        (located,) = self.decode(event, host="h1", boot="b1")
        self.assertNotEqual(plain["key"], located["key"])
        (half,) = self.decode(event, host="h1", boot=None)
        self.assertEqual("input_rejected", half["action"])

    def test_structural_problems(self):
        for text, message in ((b"<!DOCTYPE Events><Events/>", "unsupported XML"), (b"<Events", "invalid Windows event XML"),
                              (b"<Other/>", "unexpected Windows XML root"),
                              (b'<Events><!ENTITY x "y"/></Events>', "unsupported XML")):
            with self.subTest(text=text), self.assertRaisesRegex(Invalid, message):
                list(decode_xml(text, EPOCH, self.cfg))
        path = self.tmp / "e.xml"
        path.write_text("<Events/>")
        with self.assertRaises(Invalid):
            list(read_xml(path, "bad epoch!", self.cfg))

    def test_bad_children_are_rejected_one_by_one(self):
        good = defender_event(5001, "1")
        bad_child = "<Stray/>"
        no_system = f'<Event xmlns="{NS}"/>'
        duplicate = xml_event(SEC, "Security", 5156, "4", named(Direction="Inbound") + named(Direction="Outbound"))
        unknown = xml_event("Some-Other", "Security", 4688, "5", named(NewProcessId="1"))
        events = self.decode(good, bad_child, no_system, duplicate, unknown)
        self.assertEqual(["state_observed"] + ["input_rejected"] * 4, [e["action"] for e in events])
        self.assertEqual(["2", "3", "4", "5"], [e["record"] for e in events[1:]])

    def test_read_xml_enforces_the_size_limit(self):
        path = self.tmp / "big.xml"
        path.write_bytes(b"<Events>" + b" " * (8 * 1024 * 1024) + b"</Events>")
        with self.assertRaisesRegex(Invalid, "exceeds 8 MiB"):
            list(read_xml(path, EPOCH, self.cfg))

    def test_replay_under_same_epoch_deduplicates(self):
        self.assertEqual(2, self.ingest(defender_event(5001))["accepted"])
        again = self.ingest(defender_event(5001))
        self.assertEqual((0, 2), (again["accepted"], again["duplicates"]))

    def test_cli_requires_epoch_and_paired_host_boot(self):
        path = self.tmp / "e.xml"
        path.write_text(f"<Events>{defender_event(5001)}</Events>")
        base = ["ingest", str(self.root), str(path), "--config", str(CONF), "--format", "windows-xml"]
        with self.assertRaisesRegex(Invalid, "epoch"):
            run(cli().parse_args(base))
        with self.assertRaisesRegex(Invalid, "host"):
            run(cli().parse_args(base + ["--epoch", EPOCH, "--host", "h1"]))

    def test_channel_query_text(self):
        self.assertEqual("*[System[Provider[@Name='MsiInstaller'] and (EventID=1033)]]", winevt.query_for("msi"))
        self.assertEqual("*[System[Provider[@Name='Microsoft-Windows-Windows Defender'] and "
                         "(EventID=1006 or EventID=1008 or EventID=1015 or EventID=1116 or EventID=1117 or EventID=1118 or "
                         "EventID=1119 or EventID=1121 or EventID=1122 or EventID=1123 or EventID=1124 or EventID=1125 or "
                         "EventID=1126 or EventID=1127 or EventID=1128 or EventID=1129 or EventID=1160 or EventID=5000 or "
                         "EventID=5001 or EventID=5004 or EventID=5007 or EventID=5010 or EventID=5012 or EventID=5013)]]",
                         winevt.query_for("defender"))
        self.assertEqual("*[System[(Provider[@Name='Microsoft-Windows-Security-Auditing'] and (EventID=4688 or "
                         "EventID=4689 or EventID=4719 or EventID=4946 or EventID=4947 or EventID=4948 or EventID=4949 or "
                         "EventID=4950 or EventID=4954 or EventID=5156 or EventID=5157)) or "
                         "(Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=1102))]]", winevt.query_for("security"))
        self.assertEqual("*[System[Provider[@Name='Microsoft-Windows-AppLocker'] and "
                         "(EventID=8029 or EventID=8036 or EventID=8040)]]", winevt.query_for("applocker"))
        self.assertEqual(winevt.query_for("applocker"), winevt.query_for("applocker", archive=True))  # no clear event to add
        self.assertIsNone(winevt.query_list("applocker"))
        # chunks: the structured query selects at most eight IDs at a time.
        for source, provider, chunks in (("appx", "Microsoft-Windows-AppXDeployment-Server", ("EventID=400 or EventID=401",)),
                                         ("codeintegrity", "Microsoft-Windows-CodeIntegrity",
                                          ("EventID=3004 or EventID=3033 or EventID=3063 or EventID=3065 or EventID=3066 or "
                                           "EventID=3076 or EventID=3077 or EventID=3087", "EventID=3089 or EventID=3099")),
                                         ("powershell", "Microsoft-Windows-PowerShell", ("EventID=4104",)),
                                         ("powershellcore", "PowerShellCore", ("EventID=4104",))):
            with self.subTest(source=source):
                codes = " or ".join(chunks)
                self.assertEqual(f"*[System[Provider[@Name='{provider}'] and ({codes})]]", winevt.query_for(source))
                channel = CHANNELS[source][1]
                self.assertEqual('<QueryList><Query Id="0">'
                                 + "".join(f'<Select Path="{channel}">'
                                           f"*[System[Provider[@Name='{provider}'] and ({ids})]]</Select>" for ids in chunks)
                                 + '<Select Path="System">'
                                 "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=104)]]</Select>"
                                 "</Query></QueryList>", winevt.query_list(source))
                self.assertIn("EventID=104", winevt.query_for(source, archive=True))
        self.assertIsNone(winevt.query_list("security"))
        self.assertEqual('<QueryList><Query Id="0"><Select Path="Application">'
                         "*[System[Provider[@Name='MsiInstaller'] and (EventID=1033)]]</Select>"
                         '<Select Path="System">'
                         "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=104)]]</Select>"
                         "</Query></QueryList>", winevt.query_list("msi"))
        self.assertIn("EventID=104", winevt.query_for("msi", archive=True))
        for source in CHANNELS:
            self.assertIn("EventID=", winevt.query_for(source))
        with self.assertRaises(KeyError):
            winevt.query_for("nonsense")
        self.assertEqual({"sysmon", "security", "defender", "appx", "codeintegrity", "applocker", "powershell",
                          "powershellcore", "msi"}, set(CHANNELS))


class FakeLog(winevt.EventLog):
    """Stands in for wevtapi. Nothing here opens a real channel or a real log file."""

    def __init__(self, batches=(), *, subscribe_error=None, next_error=None, stop=None):
        self.batches = [list(b) for b in batches]
        self.subscribe_error, self.next_error, self.stop = subscribe_error, next_error, stop
        self.subscribed = []
        self.drained, self.waits = False, []
        self.queries = []
        self.closed = []
        self.xml = {}
        self.retained = {}  # record ID -> what the channel holds there now (text, or an exception to raise)
        self.looked_up = []
        self.events = MagicMock()
        self.events.EvtQuery.side_effect = lambda *a: self.queries.append(a[2]) or len(self.queries)
        self.last = None
        self.events.EvtUpdateBookmark.side_effect = lambda bookmark, handle: setattr(self, "last", handle) or 1

    def render(self, handle, flag, limit):
        if flag == 1:
            if isinstance(self.xml[handle], Exception):
                raise self.xml[handle]
            return self.xml[handle]
        return f"<BookmarkList><Bookmark Channel='x' RecordId='{self.last}'/></BookmarkList>"

    def lookup(self, channel, record):
        self.looked_up.append((channel, record))
        found = self.retained.get(record)
        if isinstance(found, Exception):
            raise found
        return found

    @contextmanager
    def batch(self, subscription, timeout_ms):
        if self.next_error:
            raise self.next_error
        if subscription == "subscription" and self.drained:
            # As wevtapi does: a pull subscription that returned ERROR_NO_MORE_ITEMS refuses EvtNext with
            # ERROR_INVALID_OPERATION until its signal event is set.
            raise winevt.SourceError("EvtNext failed (Windows error 4317)", 4317)
        handles = self.batches.pop(0) if self.batches else []
        if subscription == "subscription" and not handles:
            self.drained = True
        if not self.batches and self.stop is not None:
            self.stop.set()
        yield handles

    def wait(self, signal, timeout_ms):
        """The signal event is set when further batches are queued (new events arrived)."""
        self.waits.append(signal)
        if self.batches:
            self.drained = False
            return True
        return False

    @contextmanager
    def subscribe(self, source, prior):
        self.subscribed.append((source, prior))
        if self.subscribe_error and prior is not None:  # a refused saved bookmark
            raise self.subscribe_error
        self.drained = False
        yield "subscription", "bookmark", "signal"


class WindowsWatchTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.cfg = config.load(CONF)
        self.root = self.tmp / "journal"
        journal.init(self.root)

    def fake(self, **kw):
        stop = threading.Event()
        fake = FakeLog(stop=stop, **kw)
        return fake, stop

    def watch(self, fake, stop, source="defender", epoch=EPOCH):
        with patch.object(winevt, "EventLog", return_value=fake):
            return winevt.watch_windows(self.root, source, epoch, self.cfg, 30, stop=stop)

    def evidence(self):
        return [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]

    def test_batch_commits_events_verdicts_and_bookmark_together(self):
        fake, stop = self.fake(batches=[[1, 2]])
        fake.xml = {1: defender_event(5001, "1"), 2: defender_event(5000, "2")}
        result = self.watch(fake, stop)
        self.assertEqual((2, 5, False), (result["native_records_read"], result["journal_entries_added"], result["resumed"]))
        rows = self.evidence()
        self.assertEqual(["state_observed", "match", "state_observed", "no_match", "windows_bookmark"],
                         [r["action"] for r in rows])
        self.assertEqual({"live-windows-channel"}, {r["capture"] for r in rows if r.get("capture")})
        self.assertEqual((None, EPOCH), (rows[-1]["occurred"], rows[-1]["epoch"]))
        fake.events.EvtUpdateBookmark.assert_called_once_with("bookmark", 2)

    def test_restart_resumes_from_the_sealed_bookmark(self):
        fake, stop = self.fake(batches=[[1]])
        fake.xml = {1: defender_event(5001, "1")}
        self.watch(fake, stop)
        saved = self.evidence()[-1]["fields"]
        bookmark = saved["bookmark"]
        self.assertEqual(("1", "2026-01-01T12:00:00Z", sha(fake.xml[1].encode())),
                         (saved["record"], saved["record_time"], saved["record_sha256"]))
        again, stop = self.fake(batches=[[3]])
        again.xml = {3: defender_event(5000, "3")}
        again.retained = {1: fake.xml[1]}  # The bookmarked record is still the event that was read.
        result = self.watch(again, stop)
        self.assertEqual([("Microsoft-Windows-Windows Defender/Operational", 1)], again.looked_up)
        self.assertEqual([("defender", bookmark)], again.subscribed)
        self.assertTrue(result["resumed"])
        self.assertEqual("<BookmarkList><Bookmark Channel='x' RecordId='3'/></BookmarkList>", self.evidence()[-1]["fields"]["bookmark"])

    def test_bookmark_from_another_epoch_or_source_is_not_used(self):
        fake, stop = self.fake(batches=[[1]])
        fake.xml = {1: defender_event(5001, "1")}
        self.watch(fake, stop)
        for source, epoch in (("defender", "host1.boot2"), ("msi", EPOCH)):
            other, stop = self.fake(batches=[])
            self.watch(other, stop, source, epoch)
            self.assertEqual([(source, None)], other.subscribed)

    def test_refused_bookmark_is_a_gap_and_collection_restarts_under_a_new_generation(self):
        fake, stop = self.fake(batches=[[1]])
        fake.xml = {1: defender_event(5001, "1")}
        self.watch(fake, stop)
        stale, stop = self.fake(batches=[[2]], subscribe_error=winevt.SourceError("EvtSubscribe failed", 15011))
        stale.xml = {2: defender_event(5001, "1")}  # the cleared log numbers from 1 again
        stale.retained = {1: fake.xml[1]}
        result = self.watch(stale, stop)
        self.assertEqual((1, None), (len(stale.subscribed) - 1, stale.subscribed[-1][1]))
        rows = self.evidence()
        gap = next(r for r in rows if r["action"] == "windows_bookmark_lost")
        self.assertEqual(("degraded", "0", "1"), (gap["fields"]["state"], gap["fields"]["previous_generation"],
                                                  gap["fields"]["generation"]))
        self.assertIn("15011", gap["fields"]["detected"])
        self.assertLessEqual(gap["fields"]["interval_start"], gap["fields"]["interval_end"])
        events = [r for r in rows if r["action"] == "state_observed"]
        self.assertEqual([EPOCH, EPOCH + ":g1"], [e["epoch"] for e in events])
        self.assertNotEqual(events[0]["key"], events[1]["key"])
        self.assertEqual((1, "1"), (result["generation"], rows[-1]["fields"]["generation"]))
        view = run(cli().parse_args(["query", str(self.root), "gaps"]))
        self.assertEqual("known gaps", view["coverage"])
        self.assertEqual(1, view["count"])

    def test_gap_starts_at_the_last_bookmark_commit(self):
        fake, stop = self.fake(batches=[[1]])
        fake.xml = {1: defender_event(5001, "1")}
        self.watch(fake, stop)
        committed = journal.inspect(self.root, include_events=True).events[-1]["ingested"]
        stale, stop = self.fake(subscribe_error=winevt.SourceError("log cleared"))
        stale.retained = {1: fake.xml[1]}
        with self.assertRaises(winevt.SourceError):
            self.watch(stale, stop)
        self.assertEqual(committed, self.evidence()[-1]["fields"]["interval_start"])

    def test_read_failure_mid_collection_is_journaled_as_a_gap_and_reraised(self):
        fake, stop = self.fake(next_error=winevt.SourceError("EvtNext failed (Windows error 1717)"))
        with self.assertRaisesRegex(winevt.SourceError, "1717"):
            self.watch(fake, stop)
        (gap,) = self.evidence()
        self.assertEqual("windows_source_error", gap["action"])

    def test_no_events_yet_waits_for_the_signal_instead_of_failing(self):
        # A fresh machine: the first read finds nothing. Calling EvtNext again before the signal is set fails with
        # 4317 on real Windows; the collector waits on the signal, then reads the event that arrived.
        fake, stop = self.fake(batches=[[], [1]])
        fake.xml = {1: msi_event("0", "1")}
        result = self.watch(fake, stop, "msi")
        self.assertEqual((1, ["signal"]), (result["native_records_read"], fake.waits))
        rows = self.evidence()
        self.assertNotIn("windows_source_error", [r["action"] for r in rows])
        self.assertEqual("windows_bookmark", rows[-1]["action"])

    def test_source_error_is_not_a_journal_error(self):
        self.assertFalse(issubclass(winevt.SourceError, Invalid))
        self.assertFalse(issubclass(winevt.SourceError, OSError))

    def test_odd_characters_no_longer_reject_the_event_and_the_bookmark_advances(self):
        control = defender_event(5001, "3").replace("<EventData>", "<EventData>\x01")
        surrogate = defender_event(5001, "4").replace("<EventData>", "<EventData><Data Name='x'>\ud800</Data>")
        fake, stop = self.fake(batches=[[1, 2, 3, 4, 5]])
        fake.xml = {1: "<Event", 2: defender_event(5001, "2"), 3: control, 4: surrogate,
                    5: winevt.Oversize(9_000_000)}
        self.watch(fake, stop)
        rows = self.evidence()
        self.assertEqual(["input_rejected"] + ["state_observed", "match"] * 3 + ["input_rejected", "windows_bookmark"],
                         [r["action"] for r in rows])
        self.assertEqual(["2", "3", "4"], [r["record"] for r in rows if r["action"] == "state_observed"])
        bad = [r for r in rows if r["action"] == "input_rejected"]
        self.assertEqual([None, None], [r["fields"].get("native_record") for r in bad])
        self.assertEqual((9_000_000, None), (bad[1]["fields"]["bytes"], bad[1]["fields"].get("sha256")))
        fake.events.EvtUpdateBookmark.assert_called_once_with("bookmark", 5)
        self.assertEqual(2, len(self.view_gaps()))

    def test_unparseable_rendering_keeps_its_scanned_locator(self):
        broken = defender_event(5001, "8").replace("</EventData>", "<EventData>")
        fake, stop = self.fake(batches=[[1]])
        fake.xml = {1: broken}
        self.watch(fake, stop)
        (bad,) = [r for r in self.evidence() if r["action"] == "input_rejected"]
        self.assertEqual(("8", sha(broken.encode()), "invalid Windows event XML", "2026-01-01T12:00:00.000000Z"),
                         (bad["fields"]["native_record"], bad["fields"]["sha256"], bad["fields"]["reason"], bad["occurred"]))

    def regrown(self, now):
        """First run reads records 1 and 2; the second start finds `now` at record 2."""
        fake, stop = self.fake(batches=[[1, 2]])
        fake.xml = {1: xml_event(SEC, "Security", 4688, "1", named(NewProcessId="0x10", NewProcessName=r"C:\a.exe")),
                    2: xml_event(SEC, "Security", 4688, "2", named(NewProcessId="0x11", NewProcessName=r"C:\b.exe"))}
        self.watch(fake, stop, "security")
        again, stop = self.fake(batches=[[3, 4, 5]])
        # Cleared while stopped, then regrown: 1102 is record 1 and the IDs pass the saved one.
        again.xml = {3: xml_event(EVENTLOG, "Security", 1102, "1"),
                     4: xml_event(SEC, "Security", 4688, "2", named(NewProcessId="0x99", NewProcessName=r"C:\evil.exe")),
                     5: xml_event(SEC, "Security", 4688, "3", named(NewProcessId="0x9a", NewProcessName=r"C:\c.exe"))}
        again.retained = {2: now(again.xml[4]) if callable(now) else now}
        return again, self.watch(again, stop, "security")

    def test_log_cleared_and_regrown_while_stopped_is_a_gap_and_the_clear_event_is_read(self):
        again, result = self.regrown(lambda text: text)
        self.assertEqual([("security", None)], again.subscribed)  # From the oldest retained record, not the bookmark.
        rows = self.evidence()
        (gap,) = [r for r in rows if r["action"] == "source_log_cleared"]
        self.assertEqual(("degraded", "0", "1"), (gap["fields"]["state"], gap["fields"]["previous_generation"],
                                                  gap["fields"]["generation"]))
        self.assertIn("bookmarked record 2 holds a different event", gap["fields"]["detected"])
        self.assertIn("cleared or replaced while the collector was not running", gap["fields"]["detected"])
        cleared = next(r for r in rows if r["action"] == "log_cleared")
        self.assertEqual(("security", EPOCH + ":g1", "1"), (cleared["source"], cleared["epoch"], cleared["record"]))
        later = [r for r in rows if r["action"] == "process_start"][2:]
        self.assertEqual([(EPOCH + ":g1", "2", r"C:\evil.exe"), (EPOCH + ":g1", "3", r"C:\c.exe")],
                         [(r["epoch"], r["record"], r["fields"]["image"]) for r in later])
        self.assertEqual((1, "3"), (result["generation"], rows[-1]["fields"]["record"]))
        view = run(cli().parse_args(["query", str(self.root), "gaps"]))
        self.assertIn("source_log_cleared", [g["action"] for g in view["gaps"]])

    def test_missing_or_unreadable_bookmarked_record_is_a_gap(self):
        for now, detected in ((None, "is no longer retained"),
                              (winevt.SourceError("EvtQuery failed (Windows error 5)", 5), "is unreadable")):
            with self.subTest(detected=detected):
                self.setUp()
                again, result = self.regrown(now)
                self.assertEqual([("security", None)], again.subscribed)
                (gap,) = [r for r in self.evidence() if r["action"] == "source_log_cleared"]
                self.assertIn(detected, gap["fields"]["detected"])
                self.assertEqual(1, result["generation"])

    def test_matching_bookmarked_record_resumes_without_a_gap(self):
        fake, stop = self.fake(batches=[[1, 2]])
        fake.xml = {1: defender_event(5001, "1"), 2: defender_event(5000, "2")}
        self.watch(fake, stop)
        again, stop = self.fake(batches=[[3]])
        again.xml = {3: defender_event(5001, "3")}
        again.retained = {2: fake.xml[2]}
        result = self.watch(again, stop)
        self.assertEqual((0, [("Microsoft-Windows-Windows Defender/Operational", 2)]), (result["generation"], again.looked_up))
        self.assertEqual([], [r for r in self.evidence() if r["fields"].get("state") == "degraded"])

    def view_gaps(self):
        return [g for g in run(cli().parse_args(["query", str(self.root), "gaps"]))["gaps"]
                if g["action"] == "input_rejected"]

    def test_record_id_regression_is_a_log_clear_and_a_new_generation(self):
        fake, stop = self.fake(batches=[[1, 2], [3]])
        fake.xml = {1: defender_event(5001, "5"), 2: defender_event(5000, "6"), 3: defender_event(5001, "6")}
        result = self.watch(fake, stop)
        rows = self.evidence()
        gap = next(r for r in rows if r["action"] == "source_log_cleared")
        self.assertEqual(("record ID 6 after 6", "1"), (gap["fields"]["detected"], gap["fields"]["generation"]))
        later = [r for r in rows if r["action"] == "state_observed"][-1]
        self.assertEqual((EPOCH + ":g1", "6"), (later["epoch"], later["record"]))
        self.assertEqual((1, "1", "6"), (result["generation"], rows[-1]["fields"]["generation"], rows[-1]["fields"]["record"]))
        # A restart resumes in the derived generation without a new gap.
        again, stop = self.fake(batches=[[4]])
        again.xml = {4: defender_event(5000, "7")}
        again.retained = {6: fake.xml[3]}
        self.assertEqual(1, self.watch(again, stop)["generation"])
        self.assertEqual(1, len([r for r in self.evidence() if r["action"] == "source_log_cleared"]))

    def test_unavailable_source_or_duration_is_refused_before_touching_the_api(self):
        with patch.object(winevt, "EventLog") as api:
            for args in (("nonsense", EPOCH, 5), ("msi", "bad epoch", 5),
                         ("msi", EPOCH, 0), ("msi", EPOCH, 86401)):
                with self.subTest(args=args), self.assertRaises(Invalid):
                    winevt.watch_windows(self.root, args[0], args[1], self.cfg, args[2])
            for source in CHANNELS:
                with self.subTest(source=source, trimmed=True), self.assertRaises(Invalid):
                    winevt.watch_windows(self.root, source, EPOCH, replace(self.cfg, channels=self.cfg.channels - {source}), 5)
            with self.assertRaises(Invalid):
                winevt.watch_windows(self.root, "msi", EPOCH, replace(self.cfg, profile="linux"), 5)
            api.assert_not_called()

    def test_stop_event_ends_collection_before_reading(self):
        fake, stop = self.fake(batches=[[1]])
        stop.set()
        result = self.watch(fake, stop)
        self.assertEqual(0, result["native_records_read"])
        self.assertEqual([], self.evidence())

    def test_read_evtx_reads_each_configured_source_from_a_saved_archive(self):
        archive = self.tmp / "saved.evtx"
        archive.write_bytes(b"ElfFile\x00")
        # One query per source, except that a source with more than eight IDs in one selection is split into
        # chunks of eight (CodeIntegrity: two chunks, plus its own selection for the System log-clear event;
        # Defender: three chunks, plus the same; Security: two chunks, plus its own selection for the 1102 log-clear event).
        # Each query is answered by one batch holding records, then an empty batch.
        fake = FakeLog(batches=[[], [], [], [], [1], [], [], [], [], [2], [], [], [], [], [], [], []])
        fake.xml = {1: defender_event(5001, "1"), 2: msi_event("1603", "2")}
        with patch.object(winevt, "EventLog", return_value=fake):
            events = list(winevt.read_evtx(archive, EPOCH, self.cfg, "h1", "b1"))
        self.assertEqual(["Microsoft-Windows-AppXDeployment-Server", "Microsoft-Windows-CodeIntegrity",
                          "Microsoft-Windows-CodeIntegrity", "Microsoft-Windows-Eventlog",
                          "Microsoft-Windows-Windows Defender", "Microsoft-Windows-Windows Defender",
                          "Microsoft-Windows-Windows Defender", "Microsoft-Windows-Eventlog", "MsiInstaller",
                          "Microsoft-Windows-PowerShell", "PowerShellCore", "Microsoft-Windows-Security-Auditing",
                          "Microsoft-Windows-Security-Auditing", "Microsoft-Windows-Eventlog",
                          "Microsoft-Windows-Sysmon"],
                         [q.split("@Name='")[1].split("'")[0] for q in fake.queries])
        defender, security = "Microsoft-Windows-Windows Defender", "Microsoft-Windows-Security-Auditing"
        self.assertEqual([f"*[System[Provider[@Name='Microsoft-Windows-CodeIntegrity'] and ({ids})]]" for ids in (
            "EventID=3004 or EventID=3033 or EventID=3063 or EventID=3065 or EventID=3066 or EventID=3076 or "
            "EventID=3077 or EventID=3087", "EventID=3089 or EventID=3099")], fake.queries[1:3])
        self.assertEqual([f"*[System[Provider[@Name='{defender}'] and ({ids})]]" for ids in (
            "EventID=1006 or EventID=1008 or EventID=1015 or EventID=1116 or EventID=1117 or EventID=1118 or "
            "EventID=1119 or EventID=1121",
            "EventID=1122 or EventID=1123 or EventID=1124 or EventID=1125 or EventID=1126 or EventID=1127 or "
            "EventID=1128 or EventID=1129",
            "EventID=1160 or EventID=5000 or EventID=5001 or EventID=5004 or EventID=5007 or EventID=5010 or "
            "EventID=5012 or EventID=5013")], fake.queries[4:7])
        self.assertEqual([f"*[System[Provider[@Name='{security}'] and ({ids})]]" for ids in (
            "EventID=4688 or EventID=4689 or EventID=4719 or EventID=4946 or EventID=4947 or EventID=4948 or "
            "EventID=4949 or EventID=4950", "EventID=4954 or EventID=5156 or EventID=5157")]
                         + ["*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=1102)]]"], fake.queries[11:14])
        for index in (3, 7):  # the log-clear selection after CodeIntegrity and after Defender
            self.assertEqual("*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=104)]]", fake.queries[index])
        self.assertEqual(["protection", "installer_failures"], [e["class"] for e in events])
        self.assertEqual({"saved-windows-evtx"}, {e["capture"] for e in events})
        self.assertEqual({("h1", "b1")}, {(e["host"], e["boot"]) for e in events})

    def test_read_evtx_validates_before_opening_anything(self):
        with patch.object(winevt, "EventLog") as api:
            with self.assertRaises(Invalid):
                list(winevt.read_evtx(self.tmp / "x.evtx", "bad epoch", self.cfg))
            with self.assertRaises(FileNotFoundError):
                list(winevt.read_evtx(self.tmp / "missing.evtx", EPOCH, self.cfg))
            api.return_value.events.EvtQuery.assert_not_called()


class NativeWrapperTest(unittest.TestCase):
    """The real EventLog methods, driven through mock handles so no event channel is opened."""

    def api(self):
        api = winevt.EventLog.__new__(winevt.EventLog)
        api.events, api.kernel = MagicMock(), MagicMock()
        return api

    @unittest.skipUnless(os.name == "nt", "reads ctypes.get_last_error, which only Windows has")
    def test_checked_raises_source_error_with_the_windows_code(self):
        with patch.object(winevt.ct, "get_last_error", return_value=5):
            with self.assertRaisesRegex(winevt.SourceError, r"EvtNext failed \(Windows error 5\)"):
                winevt.checked(0, "EvtNext")
        self.assertEqual(7, winevt.checked(7, "x"))

    def test_subscribe_resumes_strictly_with_a_prior_bookmark(self):
        api = self.api()
        with api.subscribe("msi", "<bookmark/>") as (subscription, bookmark, signal):
            pass
        self.assertIs(api.kernel.CreateEventW.return_value, signal)
        self.assertIs(signal, api.events.EvtSubscribe.call_args.args[1])
        api.events.EvtCreateBookmark.assert_called_once_with("<bookmark/>")
        args = api.events.EvtSubscribe.call_args.args
        self.assertEqual((None, winevt.query_list("msi"), 0x10000 | 3), (args[2], args[3], args[7]))
        self.assertIs(bookmark, args[4])

        api.events.EvtClose.assert_any_call(subscription)
        api.kernel.CloseHandle.assert_called_once()

    def test_single_channel_source_subscribes_by_channel_path(self):
        api = self.api()
        with api.subscribe("security", "<bookmark/>"):
            pass
        args = api.events.EvtSubscribe.call_args.args
        self.assertEqual(("Security", winevt.query_for("security")), (args[2], args[3]))

    def test_subscribe_without_a_bookmark_starts_at_the_oldest_retained_record(self):
        api = self.api()
        with api.subscribe("defender", None):
            pass
        args = api.events.EvtSubscribe.call_args.args
        self.assertEqual((0x10000 | 2, None), (args[7], args[4]))

    @unittest.skipUnless(os.name == "nt", "reads ctypes.get_last_error, which only Windows has")
    def test_failed_subscription_closes_what_was_opened_and_names_the_call(self):
        api = self.api()
        api.events.EvtSubscribe.return_value = 0
        with patch.object(winevt.ct, "get_last_error", return_value=15011):
            with self.assertRaisesRegex(winevt.SourceError, r"EvtSubscribe failed \(Windows error 15011\)"):
                with api.subscribe("msi", "<stale/>"):
                    self.fail("must not be entered")
        api.kernel.CloseHandle.assert_called_once()
        api.events.EvtClose.assert_called_once_with(api.events.EvtCreateBookmark.return_value)

    @unittest.skipUnless(os.name == "nt", "reads ctypes.get_last_error, which only Windows has")
    def test_access_denied_to_the_security_log_names_the_cause_and_the_remedy_and_nothing_else_changes(self):
        """A stand-in for Windows: no event log is opened. The Security log refuses a service that is not a member
        of Event Log Readers with error 5; that refusal names the cause and the remedy, and it reaches the health
        statement and the panel whole. Other logs and other errors keep the plain text."""
        from wardbook import service, snapshot
        said = ("EvtSubscribe failed (Windows error 5): access denied to the Security log: NT SERVICE\\WardbookAudit must be a "
                "member of Event Log Readers (S-1-5-32-573), then the service restarted; Install-Wardbook.ps1 -Upgrade adds it. "
                "By hand: run elevated, or as a member of that group")
        self.assertEqual(["security"], [name for name in CHANNELS if any(channel == "Security" for _, channel, _ in winevt.selections(name))])

        def refused(source, code):
            api = self.api()
            api.events.EvtSubscribe.return_value = 0
            with patch.object(winevt.ct, "get_last_error", return_value=code):
                with self.assertRaises(winevt.SourceError) as caught:
                    with api.subscribe(source, None):
                        self.fail("must not be entered")
            # What was opened for the subscription is closed, whatever the text.
            api.kernel.CloseHandle.assert_called_once()
            api.events.EvtClose.assert_called_once_with(api.events.EvtCreateBookmark.return_value)
            return caught.exception

        denied = refused("security", 5)
        self.assertEqual((said, 5), (str(denied), denied.code))
        # The health statement and the panel keep 300 characters of the type and the text: nothing is cut.
        described = service.describe(denied)
        self.assertEqual("SourceError: " + said, described)
        self.assertLessEqual(len(described), 300)
        self.assertEqual(described, snapshot.text(described, 300))
        # Every other log with the same error, and the Security log with another error: as before.
        for source in sorted(set(CHANNELS) - {"security"}):
            with self.subTest(source=source):
                other = refused(source, 5)
                self.assertEqual(("EvtSubscribe failed (Windows error 5)", 5), (str(other), other.code))
        other = refused("security", 15011)
        self.assertEqual(("EvtSubscribe failed (Windows error 15011)", 15011), (str(other), other.code))

    @unittest.skipUnless(os.name == "nt", "reads ctypes.get_last_error, which only Windows has")
    def test_batch_treats_end_of_data_as_empty_and_other_errors_as_failures(self):
        api = self.api()
        api.events.EvtNext.return_value = 0
        for code in (259, 1460):
            with self.subTest(code=code), patch.object(winevt.ct, "get_last_error", return_value=code):
                with api.batch("sub", 10) as handles:
                    self.assertEqual([], handles)
        with patch.object(winevt.ct, "get_last_error", return_value=1717):
            with self.assertRaisesRegex(winevt.SourceError, "EvtNext failed"):
                with api.batch("sub", 10):
                    self.fail("must not be entered")

    @unittest.skipUnless(os.name == "nt", "reads ctypes.get_last_error, which only Windows has")
    def test_wait_reports_the_signal_a_timeout_or_a_failure(self):
        api = self.api()
        for result, expected in ((0, True), (258, False)):
            api.kernel.WaitForSingleObject.return_value = result
            self.assertIs(expected, api.wait("signal", 10))
        api.kernel.WaitForSingleObject.assert_called_with("signal", 10)
        api.kernel.WaitForSingleObject.return_value = 0xFFFFFFFF  # WAIT_FAILED
        with patch.object(winevt.ct, "get_last_error", return_value=6):
            with self.assertRaisesRegex(winevt.SourceError, r"WaitForSingleObject failed .*Windows error 6"):
                api.wait("signal", 10)

    @unittest.skipUnless(os.name == "nt", "reads ctypes.get_last_error, which only Windows has")
    def test_zero_length_rendering_is_refused(self):
        api = self.api()
        api.events.EvtRender.return_value = 0  # The sizing call reports no length at all.
        with patch.object(winevt.ct, "get_last_error", return_value=122):
            with self.assertRaisesRegex(winevt.SourceError, "invalid length"):
                api.render(1, 1, 1000)

    def fill(self, api, text):
        """EvtRender that sizes, then writes text and its terminator into the caller's buffer."""
        def render(context, handle, flag, size, buffer, used, count):
            used._obj.value = 2 * (len(text) + 1)
            if buffer is None:
                return 0
            buffer[:len(text) + 1] = text + "\x00"
            return 1
        api.events.EvtRender.side_effect = render

    @unittest.skipUnless(os.name == "nt", "reads ctypes.get_last_error, which only Windows has")
    def test_rendering_keeps_an_embedded_nul(self):
        api = self.api()
        self.fill(api, "<Event>a\x00b</Event>")
        with patch.object(winevt.ct, "get_last_error", return_value=122):
            self.assertEqual("<Event>a\x00b</Event>", api.render(1, 1, 1000))

    def test_rendering_over_the_input_limit_is_decoded_and_flagged(self):
        api = self.api()
        text = defender_event(5001, "42").replace("<EventData>", "<EventData>" + " " * 5000)
        api.render = lambda *a: text
        small = replace(config.load(CONF), limit=1024)
        (ev,) = api.records([1], small, EPOCH, "live-windows-channel", source="defender")
        self.assertEqual(("state_observed", "42", "disabled", "input"),
                         (ev["action"], ev["record"], ev["fields"]["state"], ev["fields"]["abnormal"]))
        self.assertEqual((len(text), sha(text.encode())), (ev["fields"]["input_bytes"], ev["fields"]["input_sha256"]))
        self.assertEqual("match", rule_result(ev)["action"])

    @unittest.skipUnless(os.name == "nt", "reads ctypes.get_last_error, which only Windows has")
    def test_lookup_reads_one_record_by_id_and_closes_the_query(self):
        api = self.api()
        api.events.EvtQuery.return_value = "query"
        api.events.EvtNext.side_effect = lambda q, n, handles, t, f, count: setattr(count._obj, "value", 1) or 1
        api.render = MagicMock(return_value="<Event/>")
        self.assertEqual("<Event/>", api.lookup("Security", 7))
        self.assertEqual((None, "Security", "*[System[EventRecordID=7]]", 0x101), api.events.EvtQuery.call_args.args)
        api.events.EvtClose.assert_any_call("query")
        api.events.EvtNext.side_effect = None
        api.events.EvtNext.return_value = 0
        with patch.object(winevt.ct, "get_last_error", return_value=259):
            self.assertIsNone(api.lookup("Security", 8))

    @unittest.skipUnless(os.name == "nt", "reads ctypes.get_last_error, which only Windows has")
    def test_oversized_rendering_size_is_reported_not_rendered(self):
        api = self.api()
        api.events.EvtRender.return_value = 0
        api.events.EvtRender.side_effect = lambda *a: setattr(a[5]._obj, "value", 5000) or 0
        with patch.object(winevt.ct, "get_last_error", return_value=122):
            with self.assertRaises(winevt.Oversize) as caught:
                api.render(1, 1, 1000)
        self.assertEqual(5000, caught.exception.size)


@unittest.skipUnless(os.name == "nt", "needs the Windows Event Log API (wevtapi)")
class RealEventLogTest(unittest.TestCase):
    """The real wevtapi, read-only: subscribes to the msi selection (Application and System, readable by any user),
    counts handles and renders nothing. It pins the behaviour FakeLog imitates."""

    def test_drained_pull_subscription_refuses_evtnext_until_signalled(self):
        api = winevt.EventLog()
        with api.subscribe("msi", None) as (subscription, bookmark, signal):
            for _ in range(100_000):
                with api.batch(subscription, 0) as handles:
                    if not handles:
                        break
            else:
                self.fail("the subscription did not drain")
            if api.wait(signal, 0):
                self.skipTest("a matching event arrived while the test ran")
            with self.assertRaises(winevt.SourceError) as caught:
                with api.batch(subscription, 0):
                    pass
            self.assertEqual(4317, caught.exception.code)  # ERROR_INVALID_OPERATION, as on the guest
            self.assertFalse(api.wait(signal, 50))


EVENTLOG = "Microsoft-Windows-Eventlog"
SYSMON = ("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational")


def cleared(channel, record="31"):
    body = (f'<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">'
            f'<SubjectUserName>admin</SubjectUserName><Channel>{channel}</Channel></LogFileCleared></UserData>')
    return xml_event(EVENTLOG, "System", 104, record).replace("<EventData></EventData>", body)


class TamperAndProvenanceTest(unittest.TestCase):
    def setUp(self):
        self.cfg = config.load(CONF)

    def decode(self, *events, **kw):
        return list(decode_xml(f"<Events>{''.join(events)}</Events>".encode(), EPOCH, self.cfg, **kw))

    def test_log_clear_and_collector_tamper_events_are_gaps(self):
        events = self.decode(xml_event(EVENTLOG, "Security", 1102, "1"), cleared("Application"),
                             xml_event(*SYSMON, 4, "2", named(State="Stopped")),
                             xml_event(*SYSMON, 4, "3", named(State="Started")),
                             xml_event(*SYSMON, 16, "4"), xml_event(*SYSMON, 255, "5"))
        self.assertEqual([("security", "log_cleared", "degraded"), ("msi", "log_cleared", "degraded"),
                          ("sysmon", "collector_state_changed", "degraded"),
                          ("sysmon", "collector_state_changed", "healthy"),
                          ("sysmon", "collector_config_changed", "unknown"), ("sysmon", "collector_error", "degraded")],
                         [(e["source"], e["action"], e["fields"]["state"]) for e in events])
        self.assertEqual({"health"}, {e["class"] for e in events})
        # System numbers its own records: the locator cannot collide with an Application record ID.
        self.assertEqual("System.31", events[1]["record"])

    def test_clear_of_another_or_unmonitored_channel_is_left_to_its_owner(self):
        self.assertEqual([], self.decode(cleared("Windows PowerShell")))
        self.assertEqual([], self.decode(cleared("Application"), owner="sysmon"))
        (ev,) = self.decode(cleared("Microsoft-Windows-Sysmon/Operational"), owner="sysmon")
        self.assertEqual(("sysmon", "log_cleared"), (ev["source"], ev["action"]))

    def test_defender_configuration_and_tamper_events_are_detections(self):
        exclusion = named(**{"Old Value": "", "New Value": r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\x = 0x0"})
        evs = self.decode(defender_event(5007, "1").replace("<EventData></EventData>", f"<EventData>{exclusion}</EventData>"),
                          defender_event(5010, "2"), defender_event(5012, "3"), defender_event(5013, "4"))
        self.assertEqual(["config_changed", "protection_state", "protection_state", "tamper_blocked"],
                         [e["event"] for e in evs])
        self.assertEqual("yes", evs[0]["fields"]["exclusion"])
        self.assertEqual([("disabled", "antispyware"), ("disabled", "antivirus")],
                         [(e["fields"]["state"], e["fields"]["component"]) for e in evs[1:3]])
        verdicts = [rule_result(e) for e in evs]
        self.assertEqual(["match"] * 4, [v["action"] for v in verdicts])
        self.assertEqual(["defender-config-v1", "defender-state-v1", "defender-state-v1", "defender-tamper-v1"],
                         [v["fields"]["rule"] for v in verdicts])

    def test_msi_records_writer_provenance_with_a_reported_basis(self):
        event = msi_event("0").replace("</Channel>", '</Channel><Execution ProcessID="4242" ThreadID="1"/>'
                                       '<Security UserID="S-1-5-21-1-2-3-1001"/>')
        (ev,) = self.decode(event)
        self.assertEqual(("reported", "S-1-5-21-1-2-3-1001", 4242, "classic"),
                         (ev["basis"], ev["fields"]["writer_sid"], ev["fields"]["writer_pid"], ev["fields"]["provider_form"]))
        (manifest,) = self.decode(event.replace('<Provider Name="MsiInstaller"/>',
                                                '<Provider Name="MsiInstaller" Guid="{00000000-0000-0000-0000-000000000001}"/>'))
        self.assertEqual("manifest", manifest["fields"]["provider_form"])

    def test_abnormal_image_paths_are_kept_as_flagged_executions(self):
        long_path = "C:\\" + "a" * 3000 + ".exe"
        for image in (r"C:\tools\run?.exe", long_path, r"C:\a://b.exe"):
            with self.subTest(image=image[:20]):
                (ev,) = self.decode(xml_event(SEC, "Security", 4688, "9", named(NewProcessId="0x10", NewProcessName=image)))
                self.assertEqual(("executions", "process_start", "image", 16, "9"),
                                 (ev["class"], ev["action"], ev["fields"]["abnormal"], ev["fields"]["pid"], ev["record"]))
                self.assertEqual((len(image.encode()), sha(image.encode())),
                                 (ev["fields"]["image_bytes"], ev["fields"]["image_sha256"]))
                self.assertLessEqual(len(ev["fields"]["image"]), 1024)
                self.assertTrue(all(c.isprintable() for c in ev["fields"]["image"]))

    def sysmon_start(self, image=r"C:\Tools\run.exe", command="run.exe", record="21"):
        return xml_event(*SYSMON, 1, record, named(ProcessGuid="{11111111-2222-3333-4444-555555555555}", ProcessId="4321",
                                                    Image=image, CommandLine=command, User=r"HOST\someone",
                                                    ParentProcessGuid="{66666666-2222-3333-4444-555555555555}"))

    def test_long_command_line_over_the_input_limit_keeps_the_execution(self):
        # The reviewer's case: 32,000 CJK characters make the rendering about 96 KB, over the shipped 64 KiB limit.
        text = self.sysmon_start(command="\u4e2d" * 32000)
        raw = text.encode()
        self.assertGreater(len(raw), self.cfg.limit)
        api = winevt.EventLog.__new__(winevt.EventLog)
        api.render = lambda *a: text
        (ev,) = api.records([1], self.cfg, EPOCH, "live-windows-channel", source="sysmon")
        self.assertEqual(("executions", "process_start", "21", "2026-01-01T12:00:00.000000Z"),
                         (ev["class"], ev["action"], ev["record"], ev["occurred"]))
        self.assertEqual({"image": r"C:\Tools\run.exe", "pid": 4321, "process_guid": "11111111-2222-3333-4444-555555555555",
                          "parent_guid": "66666666-2222-3333-4444-555555555555", "abnormal": "input",
                          "input_bytes": len(raw), "input_sha256": sha(raw)}, ev["fields"])
        self.assertNotIn("\u4e2d".encode(), canonical(ev))  # The command line itself is still never stored.

    def test_control_characters_and_lone_surrogates_are_salvaged_not_rejected(self):
        for image in ("C:\\Tools\\bell\x07.exe", "C:\\Tools\\nul\x00.exe", "C:\\Tools\\sur\ud800.exe", "C:\\Tools\\\ue000.exe"):
            with self.subTest(image=ascii(image)):
                raw = self.sysmon_start(image=image, command="a\x01b").encode("utf-8", "surrogatepass")
                (ev,) = decode_xml(raw, EPOCH, self.cfg, capture="live-windows-channel", owner="sysmon")
                native = image.encode("utf-8", "surrogatepass")
                if "" in image:  # The shield marker itself must round-trip untouched (it is ordinary text).
                    self.assertEqual((image, None), (ev["fields"]["image"], ev["fields"].get("abnormal")))
                    continue
                self.assertEqual(("process_start", 4321, "image", len(native), sha(native)),
                                 (ev["action"], ev["fields"]["pid"], ev["fields"]["abnormal"],
                                  ev["fields"]["image_bytes"], ev["fields"]["image_sha256"]))
                self.assertTrue(ev["fields"]["image"].isprintable())

    def image_fields(self, image):
        (ev,) = decode_xml(self.sysmon_start(image=image).encode("utf-8", "surrogatepass"), EPOCH, self.cfg)
        return ev["fields"]

    def test_salvaged_text_cannot_impersonate_another_value(self):
        # A real BEL then "?", and the literal text \x{7}? : escaping the backslash keeps the stored forms apart.
        bell, literal = self.image_fields("C:\\a\x07?.exe"), self.image_fields("C:\\a\\x{7}?.exe")
        self.assertEqual((r"C:\\a\x{7}?.exe", r"C:\\a\\x{7}?.exe"), (bell["image"], literal["image"]))
        self.assertNotEqual(bell["image_sha256"], literal["image_sha256"])
        # Two long paths that differ after the cap share the stored text; the digest still tells them apart.
        a, b = (self.image_fields("C:\\" + "a" * 3000 + end + ".exe") for end in ("1", "2"))
        self.assertEqual(a["image"], b["image"])
        self.assertNotEqual(a["image_sha256"], b["image_sha256"])
        # The cap never cuts an escape in half.
        self.assertEqual("C:" + "\\\\" * 511, self.image_fields("C:" + "\\" * 2100)["image"])

    def test_defender_setting_that_is_long_or_odd_still_fires_the_detection(self):
        for value in ("HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\" + "x" * 3000,
                      "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\x\x1b[2J = 0x0"):
            with self.subTest(size=len(value)):
                data = named(**{"Old Value": "", "New Value": value})
                (ev,) = self.decode(defender_event(5007, "1").replace("<EventData></EventData>", f"<EventData>{data}</EventData>"))
                self.assertEqual(("config_changed", "yes", "setting", sha(value.encode())),
                                 (ev["event"], ev["fields"]["exclusion"], ev["fields"]["abnormal"], ev["fields"]["setting_sha256"]))
                self.assertLessEqual(len(ev["fields"]["setting"]), 1024)
                self.assertEqual(("match", "defender-config-v1"),
                                 (rule_result(ev)["action"], rule_result(ev)["fields"]["rule"]))

    def test_msi_package_with_a_control_character_is_kept(self):
        (ev,) = self.decode(msi_event("0", package="Tool\x1b"))
        self.assertEqual(("installs", "Tool\\x{1b}", "package"), (ev["class"], ev["fields"]["package"], ev["fields"]["abnormal"]))

    def test_audit_execution_with_a_non_utf8_name_is_kept_and_flagged(self):
        raw_name = b"/tmp/\xff\xfehide"
        ev = audit_event(audit_line(exe=raw_name.hex().upper()), "guest.audit-1", self.cfg)
        self.assertEqual(("process_start", 200, "image"), (ev["action"], ev["fields"]["pid"], ev["fields"]["abnormal"]))
        self.assertEqual((len(raw_name), sha(raw_name)), (ev["fields"]["image_bytes"], ev["fields"]["image_sha256"]))
        self.assertEqual(r"/tmp/\x{dcff}\x{dcfe}hide", ev["fields"]["image"])

    def test_audit_configuration_change_and_daemon_end_are_gaps(self):
        change = b'type=CONFIG_CHANGE msg=audit(1767261600.123:4570): auid=1000 ses=1 op=remove_rule key="exec" list=4 res=1'
        end = b"type=DAEMON_END msg=audit(1767261601.000:4571): op=terminate auid=0 pid=1 res=success"
        evs = [audit_event(raw, "guest.audit-1", self.cfg) for raw in (change, end)]
        self.assertEqual([("health", "collector_config_changed", "unknown"), ("health", "collector_stopped", "degraded")],
                         [(e["class"], e["action"], e["fields"]["state"]) for e in evs])


APPX = ("Microsoft-Windows-AppXDeployment-Server", "Microsoft-Windows-AppXDeploymentServer/Operational")
CODE_INTEGRITY = ("Microsoft-Windows-CodeIntegrity", "Microsoft-Windows-CodeIntegrity/Operational")
POWERSHELL = ("Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational")
POWERSHELL_CORE = ("PowerShellCore", "PowerShellCore/Operational")
DEFENDER = ("Microsoft-Windows-Windows Defender", "Microsoft-Windows-Windows Defender/Operational")
SCRIPT_ID = "11111111-2222-3333-4444-555555555555"
POLICY_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
RULE_ID = "56a863a9-875e-4185-98a7-b882c64b5ce5"
MARKER = "PRIVACY-MARKER-do-not-store"


def name_digest(text):
    """A Defender 5007 subject_digest of a setting: the first 16 hex digits of SHA-256 over "name:" and the lower-cased
    value name below the Defender root."""
    return sha(("name:" + text.lower()).encode())[:16]


def folder_digest(text):
    """The subject_digest of a path exclusion or of a temporary path's folder: "folder:" and the lower-cased folder."""
    return sha(("folder:" + text.lower()).encode())[:16]


def script_block(provider, part, total, record, text, pid="4321", script_id=SCRIPT_ID):
    event = xml_event(*provider, 4104, record, named(MessageNumber=part, MessageTotal=total, ScriptBlockText=text,
                                                     ScriptBlockId=script_id, Path=r"C:\Users\u\secret-script.ps1"))
    return event.replace("</Channel>", f'</Channel><Execution ProcessID="{pid}" ThreadID="7"/>') if pid else event


class NewProviderTest(unittest.TestCase):
    """AppX, Code Integrity, both PowerShell channels, the extended Defender set and Security 4688/4689."""

    def setUp(self):
        self.cfg = config.load(CONF)

    def decode(self, *events, **kw):
        return list(decode_xml(f"<Events>{''.join(events)}</Events>".encode(), EPOCH, self.cfg, **kw))

    def one(self, event):
        (ev,) = self.decode(event)
        return ev

    # AppX
    def test_appx_add_is_a_reported_package_add_and_other_operations_are_not_installs(self):
        package = "Contoso.App_1.2.3.0_x64__8wekyb3d8bbwe"
        add = self.one(xml_event(*APPX, 400, "1", named(DeploymentOperation="1", PackageFullName=package)))
        self.assertEqual(("installs", "package_add_completed", "reported", "add_completed", "400"),
                         (add["class"], add["action"], add["basis"], add["event"], add["native_event_id"]))
        self.assertEqual({"package": package, "deployment_operation": "1"}, add["fields"])
        for operation in ("0", "2", "3", "5", "9"):
            with self.subTest(operation=operation):
                other = self.one(xml_event(*APPX, 400, "2", named(DeploymentOperation=operation, PackageFullName=package)))
                self.assertEqual(("software_changes", "deployment_completed", "reported"),
                                 (other["class"], other["action"], other["basis"]))
                self.assertEqual(operation, other["fields"]["deployment_operation"])
        missing = self.one(xml_event(*APPX, 400, "3", named(PackageFullName=package)))
        self.assertEqual("deployment_completed", missing["action"])  # No operation code is never read as an Add.
        for ev in (add, missing):
            self.assertIsNone(rule_result(ev))

    def test_appx_failure_keeps_the_native_failure_code_and_stays_out_of_the_installs_view(self):
        failed = self.one(xml_event(*APPX, 401, "4", named(DeploymentOperation="1", ErrorCode="0x80073CF9",
                                                           PackageFullName="Contoso.App_1.2.3.0_x64__8wekyb3d8bbwe")))
        self.assertEqual(("installer_failures", "deployment_failed", "reported", "401"),
                         (failed["class"], failed["action"], failed["basis"], failed["native_event_id"]))
        self.assertEqual({"package": "Contoso.App_1.2.3.0_x64__8wekyb3d8bbwe", "deployment_operation": "1",
                          "error_code": "0x80073cf9"}, failed["fields"])
        decimal = self.one(xml_event(*APPX, 401, "5", named(DeploymentOperation="1", ErrorCode="2147954681")))
        self.assertEqual("2147954681", decimal["fields"]["error_code"])
        odd = self.one(xml_event(*APPX, 401, "6", named(DeploymentOperation="1", ErrorCode="not a code")))
        self.assertEqual(("deployment_failed", "error_code"), (odd["action"], odd["fields"]["abnormal"]))
        self.assertNotIn("error_code", odd["fields"])  # a malformed code is flagged, never stored as evidence

    def test_appx_events_from_the_wrong_provider_or_channel_are_rejection_gaps(self):
        for provider, channel in ((APPX[0], "Application"), ("Some-Other", APPX[1])):
            with self.subTest(provider=provider, channel=channel):
                self.assertEqual("input_rejected", self.one(xml_event(provider, channel, 400, "7")).get("action"))
        self.assertEqual("input_rejected", self.one(xml_event(*APPX, 402, "8")).get("action"))

    # Code Integrity
    def test_code_integrity_audit_is_not_a_verdict_and_a_block_is(self):
        data = named(FileNameBuffer=r"C:\Users\u\Downloads\tool.exe", ProcessNameBuffer=r"C:\Windows\explorer.exe",
                     PolicyID=POLICY_ID)
        audit, block = self.one(xml_event(*CODE_INTEGRITY, 3076, "1", data)), self.one(xml_event(*CODE_INTEGRITY, 3077, "2", data))
        self.assertEqual(("application_control", "would_block", "observed", "3076"),
                         (audit["class"], audit["action"], audit["basis"], audit["native_event_id"]))
        self.assertEqual(("application_control", "blocked", "observed", "3077"),
                         (block["class"], block["action"], block["basis"], block["native_event_id"]))
        expected = {"path": r"C:\Users\u\Downloads\tool.exe", "image": r"C:\Windows\explorer.exe", "policy_id": POLICY_ID}
        self.assertEqual(expected, audit["fields"])
        self.assertEqual(expected, block["fields"])
        self.assertIsNone(rule_result(audit))
        verdict = rule_result(block)
        self.assertEqual(("match", "detections", "app-control-block-v1"),
                         (verdict["action"], verdict["class"], verdict["fields"]["rule"]))
        self.assertEqual(block["key"], verdict["fields"]["evidence"])

    def test_code_integrity_policy_load_and_policy_id_spellings(self):
        loaded = self.one(xml_event(*CODE_INTEGRITY, 3099, "3", named(PolicyID=POLICY_ID, FileNameBuffer=r"C:\x.exe")))
        self.assertEqual(("application_control", "policy_loaded", {"policy_id": POLICY_ID}),
                         (loaded["class"], loaded["action"], loaded["fields"]))
        self.assertIsNone(rule_result(loaded))
        other = self.one(xml_event(*CODE_INTEGRITY, 3077, "4", named(FileNameBuffer=r"C:\x.exe", PolicyIdBuffer=POLICY_ID)))
        self.assertEqual(POLICY_ID, other["fields"]["policy_id"])
        bad = self.one(xml_event(*CODE_INTEGRITY, 3077, "5", named(FileNameBuffer=r"C:\x.exe", PolicyID="not-a-guid")))
        self.assertEqual(("blocked", "policy_id"), (bad["action"], bad["fields"]["abnormal"]))
        self.assertNotIn("policy_id", bad["fields"])
        self.assertEqual("match", rule_result(bad)["action"])  # a block is still reported with a damaged policy ID

    # PowerShell
    def test_multi_fragment_script_block_keeps_ordering_fields_and_drops_the_body(self):
        first = script_block(POWERSHELL, "1", "3", "10", "Write-Output '" + MARKER + " part one'")
        second = script_block(POWERSHELL, "2", "3", "11", MARKER + " part two")
        third = script_block(POWERSHELL, "3", "3", "12", "part three " + MARKER)
        events = self.decode(first, second, third)
        self.assertEqual([("scripts", "script_block_recorded", "observed", "4104", r) for r in ("10", "11", "12")],
                         [(e["class"], e["action"], e["basis"], e["native_event_id"], e["record"]) for e in events])
        self.assertEqual([("1", "3"), ("2", "3"), ("3", "3")], [(e["fields"]["part"], e["fields"]["parts"]) for e in events])
        for ev in events:
            self.assertEqual({"script_id": SCRIPT_ID, "part": ev["fields"]["part"], "parts": "3", "pid": 4321}, ev["fields"])
            stored = canonical(ev)
            for leaked in (MARKER.encode(), b"Write-Output", b"secret-script", b"part one"):
                self.assertNotIn(leaked, stored)
            self.assertIsNone(rule_result(ev))
        self.assertEqual(3, len({e["key"] for e in events}))

    def test_windows_powershell_and_core_are_separate_sources_with_their_own_channels(self):
        classic = self.one(script_block(POWERSHELL, "1", "1", "1", "x"))
        core = self.one(script_block(POWERSHELL_CORE, "1", "1", "1", "x"))
        self.assertEqual(("powershell", "powershellcore"), (classic["source"], core["source"]))
        self.assertNotEqual(classic["key"], core["key"])
        self.assertEqual("input_rejected", self.one(script_block(POWERSHELL_CORE[:1] + POWERSHELL[1:], "1", "1", "1", "x"))["action"])
        self.assertEqual("input_rejected", self.one(script_block(POWERSHELL[:1] + POWERSHELL_CORE[1:], "1", "1", "1", "x"))["action"])

    def test_script_block_without_a_writer_pid_or_with_bad_ordering_fields_keeps_what_is_valid(self):
        nopid = self.one(script_block(POWERSHELL, "1", "2", "1", "x", pid=None))
        self.assertNotIn("pid", nopid["fields"])
        junk = self.one(script_block(POWERSHELL, "first", "2", "2", "x", pid="abc", script_id="not-a-guid"))
        self.assertEqual("script_block_recorded", junk["action"])
        self.assertEqual({"parts": "2", "abnormal": "part,script_id"}, junk["fields"])

    def test_live_watch_of_powershell_fragments_never_stores_the_script_text(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "journal"
            journal.init(root)
            stop = threading.Event()
            fake = FakeLog(batches=[[1, 2]], stop=stop)
            fake.xml = {1: script_block(POWERSHELL, "1", "2", "1", MARKER), 2: script_block(POWERSHELL, "2", "2", "2", MARKER)}
            with patch.object(winevt, "EventLog", return_value=fake):
                winevt.watch_windows(root, "powershell", EPOCH, self.cfg, 30, stop=stop)
            rows = [r["evidence"] for r in journal.inspect(root, include_events=True).events]
            self.assertEqual(["script_block_recorded", "script_block_recorded", "windows_bookmark"], [r["action"] for r in rows])
            self.assertNotIn(MARKER.encode(), canonical(rows))
            self.assertEqual([("powershell", None)], fake.subscribed)

    # Defender detections
    def test_defender_threat_and_action_events(self):
        # The threat name, Defender's severity name, its action name and the resources it named are kept (bounded, see
        # test_defender_threat_text_is_bounded_and_hostile_text_is_kept_escaped): the owner is shown what was removed.
        # Anything else the event carries (user, process, detection origin) is not.
        threat = self.one(xml_event(*DEFENDER, 1116, "1", named(**{
            "Threat ID": "2147735503", "Threat Name": "Virus:Test/Marker", "Severity Name": "Severe",
            "Action Name": "Not Applicable", "Path": r"file:_C:\Users\example\Downloads\tool.exe",
            "Detection User": "EXAMPLE\\" + MARKER, "Process Name": MARKER})))
        self.assertEqual(("malware", "threat_detected", "reported", "1116",
                          {"threat_id": "2147735503", "threat_name": "Virus:Test/Marker", "severity_name": "Severe",
                           "action_name": "Not Applicable", "threat_path": r"file:_C:\Users\example\Downloads\tool.exe"}),
                         (threat["class"], threat["action"], threat["basis"], threat["native_event_id"], threat["fields"]))
        self.assertNotIn(MARKER.encode(), canonical(threat))
        verdict = rule_result(threat)
        self.assertEqual(("match", "defender-threat-v1"), (verdict["action"], verdict["fields"]["rule"]))
        for code, action, rule in ((1117, "threat_action_reported", None), (1118, "threat_action_failed", "defender-action-failure-v1"),
                                   (1119, "threat_action_critically_failed", "defender-action-failure-v1")):
            with self.subTest(event=code):
                ev = self.one(xml_event(*DEFENDER, code, "2", named(**{"Threat ID": "42", "Action ID": "2",
                                                                       "Error Code": "0x80508023"})))
                self.assertEqual(("malware", action, {"threat_id": "42", "action_id": "2", "error_code": "0x80508023"}),
                                 (ev["class"], ev["action"], ev["fields"]))
                result = rule_result(ev)
                self.assertEqual(rule, result and result["fields"]["rule"])

    def test_defender_threat_text_is_bounded_and_hostile_text_is_kept_escaped(self):
        from xml.sax.saxutils import escape
        hostile = "<script>x</script>\u202e\u200b\u2066"
        cases = {"Threat Name": ("threat_name", 256), "Severity Name": ("severity_name", 64),
                 "Action Name": ("action_name", 64), "Path": ("threat_path", 2048)}
        for native, (key, cap) in cases.items():
            # A Path is a resource list: its file resources are journalled as "file:_<path>" (see the next test).
            pre = "file:_" if native == "Path" else ""
            with self.subTest(field=key):
                full = pre + "a" * (cap - len(pre))
                at_cap = self.one(xml_event(*DEFENDER, 1117, "5", named(**{"Threat ID": "42", native: full})))
                self.assertEqual((full, None), (at_cap["fields"][key], at_cap["fields"].get("abnormal")))
                for value, why in ((full + "a", "too long"), (pre + hostile, "bidi and zero-width marks"),
                                   (pre + "C:\\a\x01b\x1b[31m", "control characters")):
                    ev = self.one(xml_event(*DEFENDER, 1117, "6", named(**{"Threat ID": "42", native: escape(value)})))
                    f = ev["fields"]
                    self.assertEqual(("threat_action_reported", key), (ev["action"], f["abnormal"]), why)
                    self.assertTrue(f[key].isprintable() and len(f[key]) <= 1024, why)  # escaped stand-in, bounded
                    self.assertEqual((len(value.encode()), "42"), (f[key + "_bytes"], f["threat_id"]), why)
                markup = self.one(xml_event(*DEFENDER, 1116, "7", named(**{"Threat ID": "42", native: escape(pre + "<b>&amp;</b>")})))
                self.assertEqual(pre + "<b>&amp;</b>", markup["fields"][key])  # printable markup is plain text, kept as is
        empty = self.one(xml_event(*DEFENDER, 1116, "8", named(**{"Threat ID": "42", "Threat Name": "", "Path": ""})))
        self.assertEqual({"threat_id": "42"}, empty["fields"])

    def test_defender_resources_other_than_files_never_reach_the_journal(self):
        from xml.sax.saxutils import escape
        path = (r"file:_C:\Users\example\Downloads\a;b.exe; containerfile:_C:\Users\example\Downloads\x.zip; "
                rf"CmdLine:_C:\Windows\System32\cmd.exe /c {MARKER}; "
                rf"webfile:_C:\Users\example\Downloads\x.zip|https://example.invalid/d?token={MARKER}|pid:42,ProcessStart:1; "
                rf"process:_pid:42,ProcessStart:{MARKER}; regkey:_HKLM\{MARKER}; Zzzunknown:_{MARKER}; file:_C:\tool.exe")
        ev = self.one(xml_event(*DEFENDER, 1116, "9", named(**{"Threat ID": "42", "Path": escape(path)})))
        self.assertNotIn(MARKER.encode(), canonical(ev))
        self.assertNotIn(b"example.invalid", canonical(ev))
        # The ";" inside a name kept (one file); the web file's local path kept as a file, its URL and process dropped.
        # Every other resource is its kind alone ("cmdline:_"), so that the alerts split the list exactly as here.
        self.assertEqual(r"file:_C:\Users\example\Downloads\a;b.exe;containerfile:_C:\Users\example\Downloads\x.zip;"
                         r"cmdline:_;file:_C:\Users\example\Downloads\x.zip;process:_;regkey:_;other:_;file:_C:\tool.exe",
                         ev["fields"]["threat_path"])
        self.assertEqual("cmdline:1,other:1,process:1,regkey:1,webfile:1", ev["fields"]["threat_other"])
        only = self.one(xml_event(*DEFENDER, 1117, "10", named(**{"Threat ID": "42", "Path": escape(f"process:_{MARKER}")})))
        self.assertEqual(({"threat_id": "42", "threat_other": "process:1"}), only["fields"])
        url = self.one(xml_event(*DEFENDER, 1117, "12", named(**{"Threat ID": "42", "Path": escape(
            f"webfile:_https://example.invalid/{MARKER}|pid:1")})))
        self.assertEqual(({"threat_id": "42", "threat_other": "webfile:1"}), url["fields"])  # no local file: nothing
        bare = self.one(xml_event(*DEFENDER, 1117, "11", named(**{"Threat ID": "42", "Path": r"C:\a;b.exe"})))
        self.assertEqual(r"file:_C:\a;b.exe", bare["fields"]["threat_path"])  # no prefix: one file path (UNVERIFIED)

    def test_archive_members_are_split_by_one_rule_shared_with_the_alerts(self):
        from xml.sax.saxutils import escape
        from wardbook import alerts
        from wardbook.events import split_resources
        cases = (
            # a forged entry after an archive member: split, and marked
            r"containerfile:_C:\u\a.zip;file:_C:\u\a.zip->x;file:_C:\Windows\System32\kernel32.dll",
            # an unknown kind, or the literal kind "other", after a member is split off: its text never joins the name
            rf"file:_C:\u\a.zip->in.exe;taskx:_{MARKER};file:_C:\u\b.exe",
            rf"file:_C:\u\a.zip->x;other:_{MARKER}",
            # a known kind after a member is split off and never journalled, even if it may be part of the name
            rf"file:_C:\u\a.zip->real.exe;cmdline:_cmd /c {MARKER};file:_\\server\share\c.exe",
        )
        for number, path in enumerate(cases):
            with self.subTest(path=path):
                ev = self.one(xml_event(*DEFENDER, 1117, str(20 + number), named(**{"Threat ID": "42", "Path": escape(path)})))
                self.assertNotIn(MARKER.encode(), canonical(ev))
                expected = [(p.partition(":_")[2].strip(), member) for p, member in split_resources(path)
                            if p.strip().partition(":_")[0].lower() in ("file", "containerfile")]
                files, _ = alerts.resources(ev["fields"])
                self.assertEqual(expected, [(shown, member) for shown, _, _, _, member in files])
        files, _ = alerts.resources(self.one(xml_event(*DEFENDER, 1117, "30", named(**{"Threat ID": "42", "Path": escape(cases[0])})))["fields"])
        self.assertEqual([False, False, True], [member for *_, member in files])
        self.assertEqual(r"C:\u\a.zip->in.exe", split_resources(cases[1])[0][0].partition(":_")[2])  # cut: accepted
        self.assertEqual(r"C:\u\a.zip->x", split_resources(cases[2])[0][0].partition(":_")[2])
        self.assertEqual(r"C:\u\a.zip->real.exe", split_resources(cases[3])[0][0].partition(":_")[2])
        self.assertTrue(split_resources(cases[3])[2][1])  # the UNC file after the member is marked
        self.assertTrue(split_resources(cases[1])[2][1])

    def test_defender_action_allow_is_recorded_as_the_native_action_and_is_not_a_verdict(self):
        # Defender's "Allow" threat action has native ID 6. The adapter keeps the number and never decides on it.
        ev = self.one(xml_event(*DEFENDER, 1117, "3", named(**{"Threat ID": "42", "Action ID": "6", "Error Code": "0x0"})))
        self.assertEqual(("threat_action_reported", "6"), (ev["action"], ev["fields"]["action_id"]))
        self.assertIsNone(rule_result(ev))
        odd = self.one(xml_event(*DEFENDER, 1117, "4", named(**{"Threat ID": "42", "Action ID": "allow"})))
        self.assertEqual(("threat_action_reported", "action_id", {"threat_id": "42"}),
                         (odd["action"], odd["fields"]["abnormal"], {"threat_id": odd["fields"]["threat_id"]}))

    def test_asr_audit_versus_block_and_override(self):
        data = named(**{"ID": RULE_ID.upper(), "Process Name": r"C:\Users\u\a.exe", "Path": r"C:\secret\file.docx",
                        "Detection Time": "2026-01-01T12:00:00Z"})
        block, audit, override = (self.one(xml_event(*DEFENDER, code, str(code), data)) for code in (1121, 1122, 1129))
        for ev, action in ((block, "asr_blocked"), (audit, "asr_audited"), (override, "asr_warn_overridden")):
            self.assertEqual(("protection", action, "observed", {"rule_id": RULE_ID, "image": r"C:\Users\u\a.exe"}),
                             (ev["class"], ev["action"], ev["basis"], ev["fields"]))
            self.assertNotIn(b"secret", canonical(ev))
        self.assertEqual(["asr-block-v1", None, "asr-override-v1"],
                         [(rule_result(e) or {"fields": {"rule": None}})["fields"]["rule"] for e in (block, audit, override)])

    def test_controlled_folder_and_disk_sector_audit_versus_block(self):
        data = named(**{"Process Name": r"C:\Users\u\a.exe", "Path": r"C:\Users\u\Documents\secret.docx"})
        expected = {1123: ("controlled_folder_blocked", "controlled-folder-block-v1"), 1124: ("controlled_folder_audited", None),
                    1127: ("disk_sector_blocked", "controlled-folder-block-v1"), 1128: ("disk_sector_audited", None)}
        for code, (action, rule) in expected.items():
            with self.subTest(event=code):
                ev = self.one(xml_event(*DEFENDER, code, str(code), data))
                self.assertEqual(("protection", action, {"image": r"C:\Users\u\a.exe"}), (ev["class"], ev["action"], ev["fields"]))
                self.assertNotIn(b"secret", canonical(ev))
                result = rule_result(ev)
                self.assertEqual(rule, result and result["fields"]["rule"])
                self.assertEqual("match" if rule else None, result and result["action"])

    def test_defender_rule_id_that_is_not_a_guid_is_flagged_not_dropped(self):
        ev = self.one(xml_event(*DEFENDER, 1121, "9", named(ID="not-a-guid", **{"Process Name": r"C:\a.exe"})))
        self.assertEqual(("asr_blocked", "rule_id", {"image": r"C:\a.exe", "abnormal": "rule_id"}),
                         (ev["action"], "rule_id", ev["fields"]))
        self.assertEqual("match", rule_result(ev)["action"])

    # Security process lifecycle
    def test_process_end_4689_is_a_lifecycle_event_with_image_and_pid(self):
        end = self.one(xml_event(SEC, "Security", 4689, "1", named(ProcessName=r"C:\Windows\x.exe", ProcessId="0x1f4",
                                                                     Status="0x0", SubjectUserName="admin")))
        self.assertEqual(("process_lifecycle", "process_end", "observed", {"image": r"C:\Windows\x.exe", "pid": 500}),
                         (end["class"], end["action"], end["basis"], end["fields"]))
        self.assertNotIn(b"admin", canonical(end))
        self.assertIsNone(rule_result(end))
        decimal = self.one(xml_event(SEC, "Security", 4689, "2", named(ProcessName=r"C:\x.exe", ProcessId="500")))
        self.assertEqual(500, decimal["fields"]["pid"])
        bare = self.one(xml_event(SEC, "Security", 4689, "3", named(ProcessId="0x10")))
        self.assertEqual({"pid": 16}, bare["fields"])

    def test_process_start_4688_with_and_without_a_parent_pid(self):
        with_parent = self.one(xml_event(SEC, "Security", 4688, "1", named(NewProcessId="0x1f4", ProcessId="0x10",
                                                                            NewProcessName=r"C:\Windows\x.exe")))
        self.assertEqual(("executions", "process_start", {"image": r"C:\Windows\x.exe", "pid": 500, "parent_pid": 16}),
                         (with_parent["class"], with_parent["action"], with_parent["fields"]))
        decimal = self.one(xml_event(SEC, "Security", 4688, "2", named(NewProcessId="500", ProcessId="16",
                                                                        NewProcessName=r"C:\x.exe")))
        self.assertEqual((500, 16), (decimal["fields"]["pid"], decimal["fields"]["parent_pid"]))
        without = self.one(xml_event(SEC, "Security", 4688, "3", named(NewProcessId="0x1f4", NewProcessName=r"C:\x.exe")))
        self.assertEqual({"image": r"C:\x.exe", "pid": 500}, without["fields"])  # the pre-parent schema still decodes
        self.assertNotEqual(with_parent["key"], without["key"])
        self.assertNotEqual(with_parent["fields"], without["fields"])

    def test_unreadable_parent_pid_is_a_rejection_gap_not_a_guess(self):
        for parent in ("zz", "-1", "0x", "4294967296"):
            with self.subTest(parent=parent):
                ev = self.one(xml_event(SEC, "Security", 4688, "4", named(NewProcessId="0x1f4", ProcessId=parent,
                                                                           NewProcessName=r"C:\x.exe")))
                self.assertEqual(("health", "input_rejected"), (ev["class"], ev["action"]))

    def test_clear_of_each_new_channel_is_a_gap_for_its_own_source_only(self):
        for source in ("appx", "codeintegrity", "powershell", "powershellcore"):
            with self.subTest(source=source):
                (ev,) = self.decode(cleared(CHANNELS[source][1]), owner=source)
                self.assertEqual((source, "health", "log_cleared", "degraded"),
                                 (ev["source"], ev["class"], ev["action"], ev["fields"]["state"]))
                self.assertEqual("104", ev["native_event_id"])
                self.assertEqual([], self.decode(cleared(CHANNELS[source][1]), owner="sysmon"))


ACTIVITY_ID = "0f5d4c3b-2a19-48e7-9b6d-5e7a1c2d3f40"
DIGEST = "ab" * 32
APPLOCKER = ("Microsoft-Windows-AppLocker", "Microsoft-Windows-AppLocker/MSI and Script")


def with_activity(event, value):
    return event.replace("</Channel>", f'</Channel><Correlation ActivityID="{value}"/>')


class AlertsMergeEventIdTest(unittest.TestCase):
    """Event IDs the alerts merge added to the collected lists: each maps to exactly what the source defines,
    and the ID next to it is still refused."""

    def setUp(self):
        self.cfg = config.load(CONF)

    def one(self, event, cfg=None):
        (ev,) = decode_xml(f"<Events>{event}</Events>".encode(), EPOCH, cfg or self.cfg)
        return ev

    def refused(self, event, cfg=None):
        ev = self.one(event, cfg)
        self.assertEqual(("health", "input_rejected", "unsupported source event"), (ev["class"], ev["action"], ev["fields"]["reason"]))

    # Security audit policy and firewall
    def test_security_audit_policy_change_4719(self):
        data = named(SubjectUserSid="S-1-5-18", SubjectUserName="HOST$", CategoryId="%%8274", SubcategoryId="%%12803",
                     SubcategoryGuid="{0CCE9215-69AE-11D9-BED3-505054503030}", AuditPolicyChanges="%%8448, %%8450")
        ev = self.one(xml_event(SEC, "Security", 4719, "1", data))
        self.assertEqual(("policy", "audit_policy_changed", "observed",
                          {"subcategory_guid": "0cce9215-69ae-11d9-bed3-505054503030", "audit_policy_changes": "%%8448, %%8450"}),
                         (ev["class"], ev["action"], ev["basis"], ev["fields"]))
        self.assertNotIn(b"HOST$", canonical(ev))
        self.assertIsNone(rule_result(ev))
        self.refused(xml_event(SEC, "Security", 4718, "2", data))
        odd = self.one(xml_event(SEC, "Security", 4719, "3", named(SubcategoryGuid="not a guid", AuditPolicyChanges="%%8448")))
        self.assertEqual(("audit_policy_changed", {"abnormal": "subcategory_guid", "audit_policy_changes": "%%8448"}),
                         (odd["action"], odd["fields"]))  # a malformed GUID is flagged, never stored as evidence

    def test_security_firewall_rule_changes_carry_the_rule_id(self):
        for code, neighbour in ((4946, 4945), (4947, 4951), (4948, 4953)):
            with self.subTest(event=code):
                data = named(ProfileChanged="Public", RuleId="{B2D4E5F6-0A1B-4C2D-8E3F-9A0B1C2D3E4F}", RuleName="Test Rule",
                             SubjectUserName="admin")
                ev = self.one(xml_event(SEC, "Security", code, "1", data))
                self.assertEqual(("policy", "firewall_changed", "observed", {"rule_id": "b2d4e5f6-0a1b-4c2d-8e3f-9a0b1c2d3e4f"}),
                                 (ev["class"], ev["action"], ev["basis"], ev["fields"]))
                for leaked in (b"Test Rule", b"admin", b"Public"):
                    self.assertNotIn(leaked, canonical(ev))
                self.assertIsNone(rule_result(ev))
                self.refused(xml_event(SEC, "Security", neighbour, "2", data))

    def test_a_permit_5156_keeps_its_filter_origin_and_has_no_rule_id(self):
        data = named(ProcessId="1234", Application=r"\device\harddiskvolume3\windows\system32\svchost.exe",
                     Direction="%%14593", DestAddress="192.0.2.10", DestPort="443", Protocol="6",
                     FilterOrigin="Allow Outbound Rule", RuleId="{B2D4E5F6-0A1B-4C2D-8E3F-9A0B1C2D3E4F}")
        ev = self.one(xml_event(SEC, "Security", 5156, "1", data))
        self.assertEqual(("connections", "permit"), (ev["class"], ev["action"]))
        self.assertEqual(("Allow Outbound Rule", 1234), (ev["fields"]["filter_origin"], ev["fields"]["pid"]))
        self.assertNotIn("rule_id", ev["fields"])  # a firewall change's field only (4946-4948 above)
        old = self.one(xml_event(SEC, "Security", 5156, "2", data.replace('Name="ProcessId"', 'Name="ProcessID"')))
        self.assertEqual(1234, old["fields"]["pid"])  # the other spelling is still read

    def test_code_integrity_real_field_names_come_first(self):
        data = named(**{"File Name": r"C:\Users\example\new.exe", "FileNameBuffer": r"C:\Users\example\old.exe",
                        "Process Name": r"C:\Windows\explorer.exe", "PolicyID": "not-a-guid", "PolicyGUID": POLICY_ID})
        ev = self.one(xml_event(*CODE_INTEGRITY, 3076, "1", data))
        self.assertEqual({"path": r"C:\Users\example\new.exe", "image": r"C:\Windows\explorer.exe",
                          "policy_id": POLICY_ID}, ev["fields"])  # PolicyID is not read when PolicyGUID is there

    def test_a_real_shaped_3099_takes_policy_guid_not_policy_id_buffer(self):
        data = named(PolicyNameBuffer="Example policy", PolicyIdBuffer="example-policy-1", PolicyGUID="{" + POLICY_ID + "}")
        ev = self.one(xml_event(*CODE_INTEGRITY, 3099, "1", data))
        self.assertEqual({"policy_id": POLICY_ID}, ev["fields"])  # nothing flagged

    def test_security_firewall_settings_changes_have_no_rule(self):
        for code, neighbour in ((4949, 4952), (4950, 4951), (4954, 4955)):
            with self.subTest(event=code):
                data = named(Profile="Domain", SettingType="Enable Windows Firewall", SettingValue="No",
                             SubjectUserName="admin")
                ev = self.one(xml_event(SEC, "Security", code, "1", data))
                self.assertEqual(("policy", "firewall_changed", "observed", {}), (ev["class"], ev["action"], ev["basis"], ev["fields"]))
                self.assertNotIn(b"admin", canonical(ev))
                self.assertIsNone(rule_result(ev))
                self.refused(xml_event(SEC, "Security", neighbour, "2", data))

    # Defender
    def test_defender_legacy_and_extra_threat_events(self):
        data = named(**{"Threat ID": "2147735503", "Action ID": "9", "Error Code": "0x80508023", "Threat Name": "Virus:Test/Marker",
                        "Path": r"C:\secret\sample.exe"})
        for code, action, neighbour in ((1006, "threat_detected", 1005), (1008, "threat_action_failed", 1007),
                                        (1015, "suspicious_behavior", 1014), (1160, "pua_reported", 1159)):
            with self.subTest(event=code):
                ev = self.one(xml_event(*DEFENDER, code, "1", data))
                # The threat name and the named resources are kept, as for 1116 to 1119 (shown to the owner).
                self.assertEqual(("malware", action, "reported", str(code),
                                  {"threat_id": "2147735503", "action_id": "9", "error_code": "0x80508023",
                                   "threat_name": "Virus:Test/Marker", "threat_path": r"file:_C:\secret\sample.exe"}),
                                 (ev["class"], ev["action"], ev["basis"], ev["native_event_id"], ev["fields"]))
                self.assertIsNone(rule_result(ev))
                self.refused(xml_event(*DEFENDER, neighbour, "2", data))
        self.refused(xml_event(*DEFENDER, 1161, "3", data))

    def test_defender_network_protection_audit_and_block(self):
        data = named(**{"Process Name": r"C:\Users\u\a.exe", "Path": r"C:\secret\file.docx", "Remote Address": "203.0.113.9"})
        for code, action, neighbour in ((1125, "network_protection_audited", 1124), (1126, "network_protection_blocked", 1127)):
            with self.subTest(event=code):
                ev = self.one(xml_event(*DEFENDER, code, "1", data))
                self.assertEqual(("protection", action, "observed", str(code), {"image": r"C:\Users\u\a.exe"}),
                                 (ev["class"], ev["action"], ev["basis"], ev["native_event_id"], ev["fields"]))
                for leaked in (b"secret", b"203.0.113.9"):
                    self.assertNotIn(leaked, canonical(ev))
                self.assertIsNone(rule_result(ev))
                self.assertNotEqual(action, self.one(xml_event(*DEFENDER, neighbour, "2", data))["action"])
        self.refused(xml_event(*DEFENDER, 1130, "3", data))

    def test_defender_real_time_protection_configuration_change_5004(self):
        ev = self.one(xml_event(*DEFENDER, 5004, "1", named(Feature="Real-Time Protection", Configuration="Behavior monitoring")))
        self.assertEqual(("protection", "config_changed", "observed", "5004", "5004", {}),
                         (ev["class"], ev["action"], ev["basis"], ev["event"], ev["native_event_id"], ev["fields"]))
        self.assertIsNone(rule_result(ev))
        for neighbour in (5003, 5005):
            self.refused(xml_event(*DEFENDER, neighbour, "2"))

    # Code Integrity
    def test_code_integrity_unverifiable_image_3004(self):
        ev = self.one(xml_event(*CODE_INTEGRITY, 3004, "1", named(FileNameBuffer=r"C:\Windows\System32\drivers\x.sys",
                                                                   ProcessNameBuffer=r"C:\Windows\System32\ntoskrnl.exe",
                                                                   PolicyID=POLICY_ID)))
        self.assertEqual(("application_control", "driver_integrity_failure", "observed", "3004",
                          {"path": r"C:\Windows\System32\drivers\x.sys"}),
                         (ev["class"], ev["action"], ev["basis"], ev["native_event_id"], ev["fields"]))
        self.assertIsNone(rule_result(ev))
        for neighbour in (3003, 3005):
            self.refused(xml_event(*CODE_INTEGRITY, neighbour, "2", named(FileNameBuffer=r"C:\x.sys")))

    def test_code_integrity_signature_information_3089_joins_on_the_activity_id(self):
        event = with_activity(xml_event(*CODE_INTEGRITY, 3089, "1", named(FileNameBuffer=r"C:\x.exe", TotalSignatureCount="2",
                                                                          Signature="1", Hash="AA")), "{" + ACTIVITY_ID.upper() + "}")
        ev = self.one(event)
        self.assertEqual(("application_control", "signature_information", "reported", "3089",
                          {"activity_id": ACTIVITY_ID, "signature_count": 2}),
                         (ev["class"], ev["action"], ev["basis"], ev["native_event_id"], ev["fields"]))
        self.assertIsNone(rule_result(ev))
        bare = self.one(xml_event(*CODE_INTEGRITY, 3089, "2", named(TotalSignatureCount="1")))
        self.assertEqual({"signature_count": 1}, bare["fields"])
        for neighbour in (3088, 3090):
            self.refused(xml_event(*CODE_INTEGRITY, neighbour, "3", named(TotalSignatureCount="1")))

    def test_code_integrity_audit_event_now_carries_its_activity_id(self):
        data = named(FileNameBuffer=r"C:\x.exe", ProcessNameBuffer=r"C:\y.exe", PolicyID=POLICY_ID)
        audit = self.one(with_activity(xml_event(*CODE_INTEGRITY, 3076, "1", data), "{" + ACTIVITY_ID.upper() + "}"))
        self.assertEqual({"path": r"C:\x.exe", "image": r"C:\y.exe", "policy_id": POLICY_ID, "activity_id": ACTIVITY_ID},
                         audit["fields"])
        # The block event carries its activity ID too, so the 3089 signature events can be joined to it.
        block = self.one(with_activity(xml_event(*CODE_INTEGRITY, 3077, "2", data), "{" + ACTIVITY_ID + "}"))
        self.assertEqual({"path": r"C:\x.exe", "image": r"C:\y.exe", "policy_id": POLICY_ID, "activity_id": ACTIVITY_ID},
                         block["fields"])

    def test_code_integrity_lsa_protection_and_memory_integrity_events(self):
        lsass, plugin = r"C:\Windows\System32\lsass.exe", r"C:\Program Files\ExampleVendor\exampleplugin.dll"
        section, driver = r"C:\Program Files\ExampleVendor\examplesection.dll", r"C:\Windows\System32\drivers\exampledrv.sys"
        for code, action, path, image, fields in (
                (3033, "signing_level_blocked", plugin, lsass, {"path": plugin, "image": lsass}),
                (3063, "shared_section_blocked", section, lsass, {"path": section, "image": lsass}),
                (3065, "shared_section_would_block", section, lsass, {"path": section, "image": lsass}),
                (3066, "signing_level_would_block", plugin, lsass, {"path": plugin, "image": lsass}),
                (3087, "memory_integrity_incompatible", driver, r"C:\Windows\System32\ntoskrnl.exe", {"path": driver})):
            with self.subTest(event=code):
                ev = self.one(xml_event(*CODE_INTEGRITY, code, "1", named(FileNameBuffer=path, ProcessNameBuffer=image)))
                self.assertEqual(("application_control", action, "observed", str(code), fields),
                                 (ev["class"], ev["action"], ev["basis"], ev["native_event_id"], ev["fields"]))
                self.assertIsNone(rule_result(ev))
        # A data name that is absent leaves its field out; the event is kept, and nothing is read from the message.
        bare = self.one(xml_event(*CODE_INTEGRITY, 3066, "2"))
        self.assertEqual(("signing_level_would_block", {}), (bare["action"], bare["fields"]))
        self.assertEqual({"path": plugin}, self.one(xml_event(*CODE_INTEGRITY, 3033, "3", named(FileNameBuffer=plugin)))["fields"])
        for neighbour in (3032, 3034, 3062, 3064, 3067, 3086, 3088):
            with self.subTest(neighbour=neighbour):
                self.refused(xml_event(*CODE_INTEGRITY, neighbour, "4", named(FileNameBuffer=r"C:\x.dll")))

    # Defender 5007: the setting class, from the value text; every value below is invented. As in the real events, both
    # Old Value and New Value are always sent, empty when there is no value.
    def defender_setting(self, new="", old=""):
        ev = self.one(xml_event(*DEFENDER, 5007, "1", named(**{"Old Value": old, "New Value": new})))
        self.assertEqual(("protection", "config_changed", "5007"), (ev["class"], ev["action"], ev["native_event_id"]))
        setting = new or old  # setting and exclusion stay exactly as before the classification
        self.assertEqual((setting, "yes" if "\\exclusions\\" in setting.lower() else "no"),
                         (ev["fields"]["setting"], ev["fields"]["exclusion"]))
        return {k: v for k, v in ev["fields"].items() if k not in {"setting", "exclusion"}}

    LOCAL = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\"
    POLICY = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\"
    ASR_RULE = "d1e49aac-8f56-4280-b9ba-993a6d77406c"

    def test_defender_5007_classification(self):
        local, policy, rule = self.LOCAL, self.POLICY, self.ASR_RULE
        asr = local + "Windows Defender Exploit Guard\\ASR\\Rules\\"
        asr_subject = name_digest("windows defender exploit guard\\asr\\rules\\" + rule)
        excluded = {"change": "set", "setting_class": "exclusion"}
        for name, new, old, expected in (
                ("drive root", local + r"Exclusions\Paths\C:\ = 0x0", "",
                 {**excluded, "exclusion_kind": "path", "exclusion_shape": "drive_root", "subject_digest": folder_digest("c:")}),
                ("user folder", local + r"Exclusions\Paths\C:\Users\example\Downloads = 0x0", "",
                 {**excluded, "exclusion_kind": "path", "exclusion_shape": "user_folder",
                  "subject_digest": folder_digest(r"c:\users\example\downloads")}),
                ("deeper folder", local + r"Exclusions\Paths\C:\Users\example\Projects\Build\Out = 0x0", "",
                 {**excluded, "exclusion_kind": "path", "exclusion_shape": "other",
                  "subject_digest": folder_digest(r"c:\users\example\projects\build\out")}),
                ("environment folder", local + r"Exclusions\Paths\%LOCALAPPDATA%\ExampleApp = 0x0", "",
                 {**excluded, "exclusion_kind": "path", "exclusion_shape": "user_folder",
                  "subject_digest": folder_digest(r"%localappdata%\exampleapp")}),
                ("risky extension", local + r"Exclusions\Extensions\.PS1 = 0x0", "",
                 {**excluded, "exclusion_kind": "extension", "exclusion_shape": "risky_extension",
                  "subject_digest": name_digest(r"exclusions\extensions\.ps1")}),
                ("plain extension", local + r"Exclusions\Extensions\examplelog = 0x0", "",
                 {**excluded, "exclusion_kind": "extension", "exclusion_shape": "other",
                  "subject_digest": name_digest(r"exclusions\extensions\examplelog")}),
                ("process", local + r"Exclusions\Processes\exampletool.exe = 0x0", "",
                 {**excluded, "exclusion_kind": "process", "exclusion_shape": "other",
                  "subject_digest": name_digest(r"exclusions\processes\exampletool.exe")}),
                ("policy path", policy + r"Exclusions\Paths\D:\ = 0x0", "",
                 {**excluded, "exclusion_kind": "path", "exclusion_shape": "drive_root", "subject_digest": folder_digest("d:")}),
                ("Policy Manager list", policy + r"Policy Manager\ExcludedPaths = D:\Data|C:" + "\\", "",
                 {**excluded, "exclusion_kind": "path", "exclusion_shape": "drive_root",
                  "subject_digest": name_digest(r"policy manager\excludedpaths")}),
                ("exclusion removed", "", local + r"Exclusions\Paths\D:\Data = 0x0",
                 {"change": "removed", "setting_class": "exclusion", "exclusion_kind": "path", "exclusion_shape": "other",
                  "subject_digest": folder_digest(r"d:\data")}),
                ("other exclusion key", local + r"Exclusions\ExampleList\Example = 0x0", "",
                 {**excluded, "exclusion_shape": "other", "subject_digest": name_digest(r"exclusions\examplelist\example")}),
                ("ASR rule off", asr + rule + " = 0", "",
                 {"change": "set", "setting_class": "asr_rule", "rule_id": rule, "new_action": 0, "subject_digest": asr_subject}),
                ("ASR rule, hex action", asr + rule + " = 0x6", "",
                 {"change": "set", "setting_class": "asr_rule", "rule_id": rule, "new_action": 6, "subject_digest": asr_subject}),
                ("ASR rule removed", "", asr + rule + " = 2",
                 {"change": "removed", "setting_class": "asr_rule", "rule_id": rule, "subject_digest": asr_subject}),
                ("ASR bad id", asr + "not-a-guid = 1", "",
                 {"change": "set", "setting_class": "asr_rule", "new_action": 1, "abnormal": "rule_id",
                  "subject_digest": name_digest("windows defender exploit guard\\asr\\rules\\not-a-guid")}),
                ("ASR action out of range", asr + rule + " = 7", "",
                 {"change": "set", "setting_class": "asr_rule", "rule_id": rule, "abnormal": "new_action",
                  "subject_digest": asr_subject}),
                ("ASR action not a number", asr + rule + " = on", "",
                 {"change": "set", "setting_class": "asr_rule", "rule_id": rule, "abnormal": "new_action",
                  "subject_digest": asr_subject}),
                ("real-time off", local + r"Real-Time Protection\DisableRealtimeMonitoring = 0x1", "",
                 {"change": "set", "setting_class": "realtime", "switched_off": "yes",
                  "subject_digest": name_digest(r"real-time protection\disablerealtimemonitoring")}),
                ("real-time on", local + r"Real-Time Protection\DisableRealtimeMonitoring = 0x0", "",
                 {"change": "set", "setting_class": "realtime", "switched_off": "no",
                  "subject_digest": name_digest(r"real-time protection\disablerealtimemonitoring")}),
                ("behavior off", local + r"Real-Time Protection\DisableBehaviorMonitoring = 0x1", "",
                 {"change": "set", "setting_class": "behavior", "switched_off": "yes",
                  "subject_digest": name_digest(r"real-time protection\disablebehaviormonitoring")}),
                ("CSP allow off", policy + r"Policy Manager\AllowBehaviorMonitoring = 0", "",
                 {"change": "set", "setting_class": "behavior", "switched_off": "yes",
                  "subject_digest": name_digest(r"policy manager\allowbehaviormonitoring")}),
                ("cloud off", local + r"Spynet\SpynetReporting = 0x0", "",
                 {"change": "set", "setting_class": "cloud", "switched_off": "yes",
                  "subject_digest": name_digest(r"spynet\spynetreporting")}),
                ("no data", local + r"Real-Time Protection\DisableScriptScanning", "",
                 {"change": "set", "setting_class": "script_scan", "switched_off": "unknown",
                  "subject_digest": name_digest(r"real-time protection\disablescriptscanning")}),
                ("other", local + r"Signature Updates\ExampleValue = 0x1", "",
                 {"change": "set", "setting_class": "other", "subject_digest": name_digest(r"signature updates\examplevalue")})):
            with self.subTest(name):
                self.assertEqual(expected, self.defender_setting(new, old))

    def test_defender_5007_real_event_forms(self):
        # The forms real events showed (plan section 14): prefixes Default\ and N/A\, empty elements, TemporaryPaths,
        # anchored rows, and mode numbers. Every value is invented.
        local, policy, rule = self.LOCAL, self.POLICY, self.ASR_RULE
        guard = local + "Windows Defender Exploit Guard\\"
        cfa = r"Controlled Folder Access\EnableControlledFolderAccess"
        lab, excluded = folder_digest(r"d:\lab"),{"change": "set", "setting_class": "exclusion"}
        for name, old, new, expected in (
                ("path added", "", local + r"Exclusions\Paths\D:\Lab = 0x0",
                 {**excluded, "exclusion_kind": "path", "exclusion_shape": "other", "subject_digest": lab}),
                ("path removed", local + r"Exclusions\Paths\D:\Lab = 0x0", "",
                 {"change": "removed", "setting_class": "exclusion", "exclusion_kind": "path", "exclusion_shape": "other",
                  "subject_digest": lab}),
                ("temporary path", "", local + r"Exclusions\TemporaryPaths\D:\Lab\note.txt.0001 = 0x3",
                 {**excluded, "exclusion_kind": "temporary_path", "exclusion_shape": "other", "subject_digest": lab}),
                ("temporary path, root", "", local + r"Exclusions\TemporaryPaths\D:\note.txt = 0x3",
                 {**excluded, "exclusion_kind": "temporary_path", "exclusion_shape": "drive_root", "subject_digest": folder_digest("d:")}),
                ("process named like a path key", "", local + r"Exclusions\Processes\D:\Exclusions\Paths\tool.exe = 0x0",
                 {**excluded, "exclusion_kind": "process", "exclusion_shape": "other",
                  "subject_digest": name_digest(r"exclusions\processes\d:\exclusions\paths\tool.exe")}),
                ("dot-dot path", "", local + r"Exclusions\Paths\D:\Lab\..\.. = 0x0",
                 {**excluded, "exclusion_kind": "path", "exclusion_shape": "drive_root",
                  "subject_digest": folder_digest(r"d:\lab\..\..")}),
                ("forward slashes", "", local + r"Exclusions\Paths\C:/ = 0x0",
                 {**excluded, "exclusion_kind": "path", "exclusion_shape": "drive_root", "subject_digest": folder_digest("c:")}),
                ("extension with star", "", local + r"Exclusions\Extensions\*.exe = 0x0",
                 {**excluded, "exclusion_kind": "extension", "exclusion_shape": "risky_extension",
                  "subject_digest": name_digest(r"exclusions\extensions\*.exe")}),
                ("extension in capitals", "", local + r"Exclusions\Extensions\EXE = 0x0",
                 {**excluded, "exclusion_kind": "extension", "exclusion_shape": "risky_extension",
                  "subject_digest": name_digest(r"exclusions\extensions\exe")}),
                ("plain extension with dot", "", local + r"Exclusions\Extensions\.txt = 0x0",
                 {**excluded, "exclusion_kind": "extension", "exclusion_shape": "other",
                  "subject_digest": name_digest(r"exclusions\extensions\.txt")}),
                ("empty policy list", "", policy + r"Policy Manager\ExcludedPaths = ",
                 {**excluded, "exclusion_kind": "path", "exclusion_shape": "other",
                  "subject_digest": name_digest(r"policy manager\excludedpaths")}),
                ("row 4", "", local + r"Exclusions\IpAddresses\192.0.2.10 = 0x0",
                 {**excluded, "exclusion_kind": "ip", "exclusion_shape": "other",
                  "subject_digest": name_digest(r"exclusions\ipaddresses\192.0.2.10")}),
                ("row 6", "", policy + r"Policy Manager\ExcludedExtensions = txt|.exe",
                 {**excluded, "exclusion_kind": "extension", "exclusion_shape": "risky_extension",
                  "subject_digest": name_digest(r"policy manager\excludedextensions")}),
                ("row 7", "", policy + r"Policy Manager\ExcludedProcesses = tool.exe",
                 {**excluded, "exclusion_kind": "process", "exclusion_shape": "other",
                  "subject_digest": name_digest(r"policy manager\excludedprocesses")}),
                ("row 10", "", policy + r"Policy Manager\AttackSurfaceReductionRules = " + rule + "=1",
                 {"change": "set", "setting_class": "asr_rule",
                  "subject_digest": name_digest(r"policy manager\attacksurfacereductionrules")}),
                ("row 11, CSP", "", policy + r"Policy Manager\AllowRealtimeMonitoring = 0",
                 {"change": "set", "setting_class": "realtime", "switched_off": "yes",
                  "subject_digest": name_digest(r"policy manager\allowrealtimemonitoring")}),
                ("row 12, CSP", "", policy + r"Policy Manager\AllowBehaviorMonitoring = 1",
                 {"change": "set", "setting_class": "behavior", "switched_off": "no",
                  "subject_digest": name_digest(r"policy manager\allowbehaviormonitoring")}),
                ("row 14, CSP", "", policy + r"Policy Manager\AllowScriptScanning = 0",
                 {"change": "set", "setting_class": "script_scan", "switched_off": "yes",
                  "subject_digest": name_digest(r"policy manager\allowscriptscanning")}),
                ("row 15, CSP", "", policy + r"Policy Manager\AllowCloudProtection = 0",
                 {"change": "set", "setting_class": "cloud", "switched_off": "yes",
                  "subject_digest": name_digest(r"policy manager\allowcloudprotection")}),
                ("row 13, local", "", local + r"Real-Time Protection\DisableIOAVProtection = 0x1",
                 {"change": "set", "setting_class": "ioav", "switched_off": "yes",
                  "subject_digest": name_digest(r"real-time protection\disableioavprotection")}),
                ("row 13, CSP", "", policy + r"Policy Manager\AllowIOAVProtection = 0x1",
                 {"change": "set", "setting_class": "ioav", "switched_off": "no",
                  "subject_digest": name_digest(r"policy manager\allowioavprotection")}),
                ("switched_off odd number", "", local + r"Real-Time Protection\DisableRealtimeMonitoring = 0x2",
                 {"change": "set", "setting_class": "realtime", "switched_off": "unknown",
                  "subject_digest": name_digest(r"real-time protection\disablerealtimemonitoring")}),
                ("name that only ends in a row", "", local + r"Example\Real-Time Protection\DisableRealtimeMonitoring = 0x1",
                 {"change": "set", "setting_class": "other",
                  "subject_digest": name_digest(r"example\real-time protection\disablerealtimemonitoring")}),
                ("default fallback", local + r"Real-Time Protection\DisableRealtimeMonitoring = 0x1",
                 r"Default\Real-Time Protection\DisableRealtimeMonitoring = 0x0",
                 {"change": "default", "setting_class": "realtime", "switched_off": "no",
                  "subject_digest": name_digest(r"real-time protection\disablerealtimemonitoring")}),
                ("set from default", "Default\\Windows Defender Exploit Guard\\" + cfa + " = 0x0", guard + cfa + " = 0x2",
                 {"change": "set", "setting_class": "cfa", "old_number": 0, "new_number": 2,
                  "subject_digest": name_digest("windows defender exploit guard\\" + cfa.lower())}),
                ("CFA off", guard + cfa + " = 0x2", guard + cfa + " = 0x0",
                 {"change": "set", "setting_class": "cfa", "old_number": 2, "new_number": 0,
                  "subject_digest": name_digest("windows defender exploit guard\\" + cfa.lower())}),
                ("network protection off", guard + r"Network Protection\EnableNetworkProtection = 0x1",
                 guard + r"Network Protection\EnableNetworkProtection = 0x0",
                 {"change": "set", "setting_class": "network_protection", "old_number": 1, "new_number": 0,
                  "subject_digest": name_digest(r"windows defender exploit guard\network protection\enablenetworkprotection")}),
                ("network protection, other value", "", guard + r"Network Protection\ExampleValue = 0x1",
                 {"change": "set", "setting_class": "network_protection",
                  "subject_digest": name_digest(r"windows defender exploit guard\network protection\examplevalue")}),
                ("CFA folder list value", "", guard + r"Controlled Folder Access\ProtectedFolders\D:\Lab = 0x0",
                 {"change": "set", "setting_class": "cfa",
                  "subject_digest": name_digest(r"windows defender exploit guard\controlled folder access\protectedfolders\d:\lab")}),
                ("no old value", r"N/A\MpEngine\MpCloudBlockLevel = ", local + r"MpEngine\MpCloudBlockLevel = 0x2",
                 {"change": "set", "setting_class": "cloud_level", "new_number": 2,
                  "subject_digest": name_digest(r"mpengine\mpcloudblocklevel")}),
                ("cloud level lowered", local + r"MpEngine\MpCloudBlockLevel = 0x4", local + r"MpEngine\MpCloudBlockLevel = 0x0",
                 {"change": "set", "setting_class": "cloud_level", "old_number": 4, "new_number": 0,
                  "subject_digest": name_digest(r"mpengine\mpcloudblocklevel")}),
                ("tamper", local + r"Features\TamperProtection = 0x1", local + r"Features\TamperProtection = 0x7",
                 {"change": "set", "setting_class": "tamper", "old_number": 1, "new_number": 7,
                  "subject_digest": name_digest(r"features\tamperprotection")}),
                ("tamper source", local + r"Features\TamperProtectionSource = 0x2", local + r"Features\TamperProtectionSource = 0x5",
                 {"change": "set", "setting_class": "tamper", "old_number": 2, "new_number": 5,
                  "subject_digest": name_digest(r"features\tamperprotectionsource")}),
                ("PUA", local + r"PUAProtection = 0x1", local + r"PUAProtection = 0x2",
                 {"change": "set", "setting_class": "pua", "old_number": 1, "new_number": 2,
                  "subject_digest": name_digest("puaprotection")}),
                ("PUA, engine value", "", local + r"MpEngine\MpEnablePus = 0x1",
                 {"change": "set", "setting_class": "pua", "new_number": 1, "subject_digest": name_digest(r"mpengine\mpenablepus")}),
                ("ASR to default", guard + r"ASR\Rules" + "\\" + rule + " = 0x1",
                 r"Default\Windows Defender Exploit Guard\ASR\Rules" + "\\" + rule + " = 0x0",
                 {"change": "default", "setting_class": "asr_rule", "rule_id": rule,
                  "subject_digest": name_digest("windows defender exploit guard\\asr\\rules\\" + rule)}),
                ("diagnostic value", local + r"SpyNet\ExampleTimeString = 2026-01-01T00:00:00Z",
                 local + r"SpyNet\ExampleTimeString = 2026-01-01T00:00:01Z",
                 {"change": "set", "setting_class": "other", "subject_digest": name_digest(r"spynet\exampletimestring")}),
                ("diagnostic value again", local + r"SpyNet\ExampleTimeString = 2026-01-01T00:00:01Z",
                 local + r"SpyNet\ExampleTimeString = 2026-01-01T00:00:02Z",
                 {"change": "set", "setting_class": "other", "subject_digest": name_digest(r"spynet\exampletimestring")}),
                ("unknown prefix", "", r"HKCU\Example\Exclusions\Paths\D:\Lab = 0x0", {"change": "set", "setting_class": "other"}),
                ("number too big", local + r"MpEngine\MpCloudBlockLevel = 0x2", local + r"MpEngine\MpCloudBlockLevel = 0x123456789",
                 {"change": "set", "setting_class": "cloud_level", "old_number": 2, "abnormal": "new_number",
                  "subject_digest": name_digest(r"mpengine\mpcloudblocklevel")}),
                ("number not a number", "", local + r"MpEngine\MpCloudBlockLevel = high",
                 {"change": "set", "setting_class": "cloud_level", "abnormal": "new_number",
                  "subject_digest": name_digest(r"mpengine\mpcloudblocklevel")})):
            with self.subTest(name):
                self.assertEqual(expected, self.defender_setting(new, old))

    def test_defender_5007_digests_numbers_and_shapes_after_review(self):
        local, policy = self.LOCAL, self.POLICY
        guard = r"Windows Defender Exploit Guard" + "\\"
        level, excluded = name_digest(r"mpengine\mpcloudblocklevel"), {"change": "set", "setting_class": "exclusion"}
        path = {**excluded, "exclusion_kind": "path"}
        temporary = {**excluded, "exclusion_kind": "temporary_path"}
        for name, old, new, expected in (
                # DWORD data is "0x" and hex; decimal text is string data, so it is no number.
                ("decimal number", "", local + r"MpEngine\MpCloudBlockLevel = 2",
                 {"change": "set", "setting_class": "cloud_level", "abnormal": "new_number", "subject_digest": level}),
                ("leading zero", "", local + r"MpEngine\MpCloudBlockLevel = 02",
                 {"change": "set", "setting_class": "cloud_level", "abnormal": "new_number", "subject_digest": level}),
                ("capital hex prefix", "", local + r"MpEngine\MpCloudBlockLevel = 0X2",
                 {"change": "set", "setting_class": "cloud_level", "abnormal": "new_number", "subject_digest": level}),
                # Policies forms of the mode values: UNVERIFIED (no sample), read as the local form is.
                ("policy network protection", "", policy + guard + r"Network Protection\EnableNetworkProtection = 0x1",
                 {"change": "set", "setting_class": "network_protection", "new_number": 1,
                  "subject_digest": name_digest(r"windows defender exploit guard\network protection\enablenetworkprotection")}),
                ("policy controlled folder access", "", policy + guard + r"Controlled Folder Access\EnableControlledFolderAccess = 0x2",
                 {"change": "set", "setting_class": "cfa", "new_number": 2,
                  "subject_digest": name_digest(r"windows defender exploit guard\controlled folder access\enablecontrolledfolderaccess")}),
                ("old value names another setting", local + r"MpEngine\MpCloudBlockLevel = 0x4", local + r"PUAProtection = 0x1",
                 {"change": "set", "setting_class": "pua", "new_number": 1, "abnormal": "old_number",
                  "subject_digest": name_digest("puaprotection")}),
                ("old value from the policy key", policy + r"PUAProtection = 0x2", local + r"PUAProtection = 0x1",
                 {"change": "set", "setting_class": "pua", "old_number": 2, "new_number": 1,
                  "subject_digest": name_digest("puaprotection")}),
                ("number removed", local + r"PUAProtection = 0x1", "",
                 {"change": "removed", "setting_class": "pua", "old_number": 1, "subject_digest": name_digest("puaprotection")}),
                ("path with forward slashes", "", local + r"Exclusions\Paths\D:/Lab = 0x0",
                 {**path, "exclusion_shape": "other", "subject_digest": folder_digest(r"d:\lab")}),
                ("path with a trailing backslash", "", local + r"Exclusions\Paths\D:\Lab\ = 0x0",
                 {**path, "exclusion_shape": "other", "subject_digest": folder_digest(r"d:\lab")}),
                ("path named like a row", "", local + r"Exclusions\Paths\Exclusions\Extensions\.PS1 = 0x0",
                 {**path, "exclusion_shape": "other", "subject_digest": folder_digest(r"exclusions\extensions\.ps1")}),
                ("temporary path, forward slashes", "", local + r"Exclusions\TemporaryPaths\D:/Lab/note.txt = 0x3",
                 {**temporary, "exclusion_shape": "other", "subject_digest": folder_digest(r"d:\lab")}),
                # A temporary path keys on the folder that holds the file, here the subfolder, not D:\Lab.
                ("temporary path, subfolder", "", local + r"Exclusions\TemporaryPaths\D:\Lab\Sub\note.txt = 0x3",
                 {**temporary, "exclusion_shape": "other", "subject_digest": folder_digest(r"d:\lab\sub")}),
                # No folder at all: its own subject, "file:" and the name, never a folder's.
                ("temporary path, no folder", "", local + r"Exclusions\TemporaryPaths\note.txt = 0x3",
                 {**temporary, "exclusion_shape": "drive_root", "subject_digest": sha(b"file:note.txt")[:16]}),
                ("long path prefix, drive root", "", local + r"Exclusions\Paths\\\?\D:\ = 0x0",
                 {**path, "exclusion_shape": "drive_root", "subject_digest": folder_digest(r"\\?\d:")}),
                ("long path prefix, folder", "", local + r"Exclusions\Paths\\\?\D:\Lab = 0x0",
                 {**path, "exclusion_shape": "other", "subject_digest": folder_digest(r"\\?\d:\lab")}),
                ("system drive variable", "", local + r"Exclusions\Paths\%SystemDrive% = 0x0",
                 {**path, "exclusion_shape": "drive_root", "subject_digest": folder_digest("%systemdrive%")}),
                ("system drive variable with a backslash", "", local + r"Exclusions\Paths\%SystemDrive%\ = 0x0",
                 {**path, "exclusion_shape": "drive_root", "subject_digest": folder_digest("%systemdrive%")}),
                ("folder on the system drive variable", "", local + r"Exclusions\Paths\%SystemDrive%\Lab = 0x0",
                 {**path, "exclusion_shape": "other", "subject_digest": folder_digest(r"%systemdrive%\lab")})):
            with self.subTest(name):
                self.assertEqual(expected, self.defender_setting(new, old))
        # A path exclusion whose text is a row's name is a different subject from that row's own entry.
        self.assertNotEqual(self.defender_setting(local + r"Exclusions\Paths\Exclusions\Extensions\.PS1 = 0x0")["subject_digest"],
                            self.defender_setting(local + r"Exclusions\Extensions\.PS1 = 0x0")["subject_digest"])
        # A temporary entry with no folder never shares the digest of a path exclusion of "\".
        self.assertNotEqual(self.defender_setting(local + r"Exclusions\Paths\\ = 0x0")["subject_digest"],
                            self.defender_setting(local + r"Exclusions\TemporaryPaths\note.txt = 0x3")["subject_digest"])

    def test_defender_5007_exclusion_text_stays_in_setting_only(self):
        for new in (self.LOCAL + r"Exclusions\Paths\C:\Users\example" + "\\" + MARKER + " = 0x0",
                    self.LOCAL + r"Exclusions\TemporaryPaths\D:" + "\\" + MARKER + r"\a.txt = 0x3"):
            with self.subTest(new=new[-30:]):
                ev = self.one(xml_event(*DEFENDER, 5007, "1", named(**{"Old Value": "", "New Value": new})))
                self.assertIn(MARKER, ev["fields"]["setting"])
                for name, value in ev["fields"].items():
                    if name != "setting":
                        self.assertNotIn(MARKER.lower(), str(value).lower(), name)

    # AppLocker
    def test_applocker_blocks_are_recorded_with_the_file_path(self):
        cfg = replace(self.cfg, channels=self.cfg.channels | {"applocker"})
        for code, neighbour in ((8029, 8028), (8036, 8035), (8040, 8041)):
            with self.subTest(event=code):
                ev = self.one(xml_event(*APPLOCKER, code, "1", named(FilePath=r"C:\Users\u\run.ps1", PolicyName="SCRIPT",
                                                                      UserName="u")), cfg)
                self.assertEqual(("application_control", "blocked", "observed", {"path": r"C:\Users\u\run.ps1"}),
                                 (ev["class"], ev["action"], ev["basis"], ev["fields"]))
                self.assertNotIn(b"SCRIPT", canonical(ev))
                self.assertIsNone(rule_result(ev))
                self.refused(xml_event(*APPLOCKER, neighbour, "2", named(FilePath=r"C:\x.ps1")), cfg)
        self.assertEqual({"path": r"C:\a.msi"},
                         self.one(xml_event(*APPLOCKER, 8029, "3", named(FileName=r"C:\a.msi")), cfg)["fields"])
        # The channel is attributed by provider and channel together.
        wrong = self.one(xml_event(APPLOCKER[0], "Application", 8029, "4", named(FilePath=r"C:\x.ps1")), cfg)
        self.assertEqual("input_rejected", wrong["action"])

    # Sysmon process hash
    def sysmon_start(self, hashes):
        return xml_event(*SYSMON, 1, "5", named(ProcessGuid="{11111111-2222-3333-4444-555555555555}", ProcessId="4321",
                                                 Image=r"C:\Tools\run.exe", Hashes=hashes))

    def test_sysmon_process_start_keeps_the_sha256_in_lower_case(self):
        ev = self.one(self.sysmon_start(f"MD5={'c' * 32},SHA256={DIGEST.upper()},IMPHASH={'d' * 32}"))
        self.assertEqual(("executions", "process_start", DIGEST), (ev["class"], ev["action"], ev["fields"]["sha256"]))
        for hashes in ("", f"SHA1={'a' * 40}", f"SHA256={'a' * 63}", f"SHA256={'g' * 64}", f"XSHA256={DIGEST}"):
            with self.subTest(hashes=hashes):
                plain = self.one(self.sysmon_start(hashes))
                self.assertEqual("process_start", plain["action"])
                self.assertNotIn("sha256", plain["fields"])
                self.assertNotIn("abnormal", plain["fields"])

    # An invalid hash or activity ID must not make the execution disappear
    def envelope(self, source, code, **data):
        return {"os": "windows", "source": source, "epoch": EPOCH, "record": "1", "event": code,
                "time": "2026-01-01T12:00:00Z", "data": data}

    def test_invalid_sha256_keeps_the_execution_and_is_flagged_not_stored(self):
        for bad in ("not-a-hash", "g" * 64, "ab" * 31, DIGEST + "0", "", 1234, ["x"]):
            with self.subTest(sha256=bad):
                ev = normalize(self.envelope("sysmon", "1", image=r"C:\Tools\run.exe", pid=4321, sha256=bad), self.cfg)
                self.assertEqual(("executions", "process_start", "observed"), (ev["class"], ev["action"], ev["basis"]))
                self.assertEqual({"image": r"C:\Tools\run.exe", "pid": 4321, "abnormal": "sha256"}, ev["fields"])
                self.assertNotIn(b"not-a-hash", canonical(ev))
        good = normalize(self.envelope("sysmon", "1", image=r"C:\Tools\run.exe", pid=4321, sha256=DIGEST), self.cfg)
        self.assertEqual({"image": r"C:\Tools\run.exe", "pid": 4321, "sha256": DIGEST}, good["fields"])

    def test_sha256_flag_joins_the_other_abnormal_fields(self):
        ev = normalize(self.envelope("sysmon", "1", image="C:\\a?.exe", pid=4321, sha256="nope",
                                     process_guid="11111111-2222-3333-4444-555555555555"), self.cfg)
        self.assertEqual("image,sha256", ev["fields"]["abnormal"])
        self.assertNotIn("sha256", ev["fields"])
        self.assertEqual(("executions", "process_start", 4321), (ev["class"], ev["action"], ev["fields"]["pid"]))

    def test_invalid_activity_id_keeps_the_event_and_is_flagged_not_stored(self):
        for bad in ("not-a-guid", "{1234}", "", 42):
            with self.subTest(activity_id=bad):
                ev = normalize(self.envelope("codeintegrity", "3076", path=r"C:\x.exe", image=r"C:\y.exe", activity_id=bad),
                               self.cfg)
                self.assertEqual(("application_control", "would_block"), (ev["class"], ev["action"]))
                self.assertEqual({"path": r"C:\x.exe", "image": r"C:\y.exe", "abnormal": "activity_id"}, ev["fields"])
        for bad in ("not-a-guid", "{1234}", "xyz"):
            with self.subTest(xml_activity_id=bad):
                data = named(FileNameBuffer=r"C:\x.exe", ProcessNameBuffer=r"C:\y.exe", PolicyID="also-bad")
                ev = self.one(with_activity(xml_event(*CODE_INTEGRITY, 3076, "1", data), bad))
                self.assertEqual(("application_control", "would_block", "observed"), (ev["class"], ev["action"], ev["basis"]))
                self.assertEqual({"path": r"C:\x.exe", "image": r"C:\y.exe", "abnormal": "activity_id,policy_id"}, ev["fields"])
                signature = self.one(with_activity(xml_event(*CODE_INTEGRITY, 3089, "2", named(TotalSignatureCount="3")), bad))
                self.assertEqual(("signature_information", {"signature_count": 3, "abnormal": "activity_id"}),
                                 (signature["action"], signature["fields"]))
                self.assertNotIn(bad.encode(), canonical(ev))

    def test_invalid_signature_count_is_unknown_not_zero_and_keeps_the_event(self):
        for bad in ("many", "-1", "123456", "1" * 40, "", "1.5", 7, None):
            with self.subTest(envelope=bad):
                ev = normalize(self.envelope("codeintegrity", "3089", activity_id=ACTIVITY_ID, signature_count=bad), self.cfg)
                self.assertEqual(("application_control", "signature_information"), (ev["class"], ev["action"]))
                if bad is None:  # absent, not invalid: nothing to flag
                    self.assertEqual({"activity_id": ACTIVITY_ID}, ev["fields"])
                    continue
                self.assertEqual({"activity_id": ACTIVITY_ID, "abnormal": "signature_count"}, ev["fields"])
                self.assertNotIn("signature_count", ev["fields"])  # neither 0 (unsigned) nor any positive (signed)
        for bad in ("many", "-1", "99999999999", "0x2"):
            with self.subTest(xml=bad):
                ev = self.one(with_activity(xml_event(*CODE_INTEGRITY, 3089, "1", named(TotalSignatureCount=bad)),
                                            "{" + ACTIVITY_ID + "}"))
                self.assertEqual(("signature_information", {"activity_id": ACTIVITY_ID, "abnormal": "signature_count"}),
                                 (ev["action"], ev["fields"]))
        zero = self.one(xml_event(*CODE_INTEGRITY, 3089, "2", named(TotalSignatureCount="0")))
        self.assertEqual({"signature_count": 0}, zero["fields"])  # a real zero stays distinguishable from unknown

    # Signature claims: App Control 3076/3077/3089 and Sysmon process creation
    def test_code_integrity_file_hash_on_3076_and_3077(self):
        data = named(FileNameBuffer=r"C:\x.exe", **{"SHA256 Hash": DIGEST.upper(), "SHA1 Hash": "ab" * 20})
        for code in (3076, 3077):
            with self.subTest(code=code):
                ev = self.one(xml_event(*CODE_INTEGRITY, code, "1", data))
                self.assertEqual({"path": r"C:\x.exe", "sha256": DIGEST}, ev["fields"])  # lower case, SHA1 never stored
                bare = self.one(xml_event(*CODE_INTEGRITY, code, "2", named(FileNameBuffer=r"C:\x.exe")))
                self.assertEqual({"path": r"C:\x.exe"}, bare["fields"])
                bad = self.one(xml_event(*CODE_INTEGRITY, code, "3", named(FileNameBuffer=r"C:\x.exe", **{"SHA256 Hash": "zz"})))
                self.assertEqual(({"path": r"C:\x.exe", "abnormal": "sha256"}, "would_block" if code == 3076 else "blocked"),
                                 (bad["fields"], bad["action"]))
        # An empty value is absent, not invalid.
        empty = self.one(xml_event(*CODE_INTEGRITY, 3076, "4", named(FileNameBuffer=r"C:\x.exe", **{"SHA256 Hash": ""})))
        self.assertEqual({"path": r"C:\x.exe"}, empty["fields"])

    def signature_event(self, record="1", **values):
        return with_activity(xml_event(*CODE_INTEGRITY, 3089, record, named(TotalSignatureCount="1", **values)), "{" + ACTIVITY_ID + "}")

    def test_code_integrity_signature_details_on_3089(self):
        ev = self.one(self.signature_event(PublisherName="Contoso Ltd", IssuerName="Contoso Code Signing CA",
                                           VerificationError="0"))
        self.assertEqual({"activity_id": ACTIVITY_ID, "signature_count": 1, "publisher": "Contoso Ltd",
                          "issuer": "Contoso Code Signing CA", "verification_error": "0"}, ev["fields"])
        failed = self.one(self.signature_event(PublisherName="Contoso Ltd", VerificationError="5"))
        self.assertEqual(("5", None), (failed["fields"]["verification_error"], failed["fields"].get("issuer")))
        plain = self.one(self.signature_event())
        self.assertEqual({"activity_id": ACTIVITY_ID, "signature_count": 1}, plain["fields"])

    def test_certificate_hashes_on_3089_are_validated_lower_cased_and_bad_ones_flagged_and_dropped(self):
        # Data names PublisherTBSHash / IssuerTBSHash are UNVERIFIED; the mapping validates whatever they carry.
        ev = self.one(self.signature_event(PublisherName="Contoso Ltd", PublisherTBSHash=DIGEST.upper(), IssuerTBSHash="ab" * 20))
        self.assertEqual((DIGEST, "ab" * 20, None), (ev["fields"]["publisher_tbs"], ev["fields"]["issuer_tbs"],
                                                     ev["fields"].get("abnormal")))
        for bad in ("zz", "ab" * 19, "ab" * 33, "0x" + "ab" * 20, " " + "ab" * 20):
            with self.subTest(bad=bad):
                ev = self.one(self.signature_event(PublisherName="Contoso Ltd", PublisherTBSHash=bad, IssuerTBSHash=DIGEST))
                self.assertEqual(("signature_information", "Contoso Ltd", DIGEST, "publisher_tbs"),
                                 (ev["action"], ev["fields"]["publisher"], ev["fields"]["issuer_tbs"], ev["fields"]["abnormal"]))
                self.assertNotIn("publisher_tbs", ev["fields"])
        absent = self.one(self.signature_event(PublisherTBSHash=""))
        self.assertEqual({"activity_id": ACTIVITY_ID, "signature_count": 1}, absent["fields"])

    def test_invalid_verification_error_is_flagged_dropped_and_the_event_kept(self):
        for bad in ("many", "-1", "123456", "0x5", "1.5", " 5"):
            with self.subTest(bad=bad):
                ev = self.one(self.signature_event(PublisherName="Contoso Ltd", VerificationError=bad))
                self.assertEqual(("signature_information", "Contoso Ltd", "verification_error"),
                                 (ev["action"], ev["fields"]["publisher"], ev["fields"]["abnormal"]))
                self.assertNotIn("verification_error", ev["fields"])
        for bad in ("many", 7, ["x"]):
            ev = normalize(self.envelope("codeintegrity", "3089", activity_id=ACTIVITY_ID, verification_error=bad), self.cfg)
            self.assertEqual({"activity_id": ACTIVITY_ID, "abnormal": "verification_error"}, ev["fields"])

    def test_hostile_publisher_and_issuer_are_capped_or_escaped_and_the_event_is_kept(self):
        long_name = "Contoso " + "A" * 600
        ev = self.one(self.signature_event(PublisherName=long_name, IssuerName="CA\x07\x1b[2J" + "\u202e" + "x"))
        fields = ev["fields"]
        self.assertEqual("signature_information", ev["action"])
        self.assertEqual("issuer,publisher", fields["abnormal"])
        self.assertLessEqual(len(fields["publisher"]), 1024)
        self.assertEqual((len(long_name), sha(long_name.encode())), (fields["publisher_bytes"], fields["publisher_sha256"]))
        self.assertTrue(fields["issuer"].isprintable())
        self.assertIn("\\x{7}", fields["issuer"])
        self.assertIn("\\x{202e}", fields["issuer"])
        # Just inside the cap is stored whole and unflagged.
        exact = self.one(self.signature_event(PublisherName="P" * 256))
        self.assertEqual(("P" * 256, None), (exact["fields"]["publisher"], exact["fields"].get("abnormal")))
        # An empty native value is absent, not a blank claim.
        blank = self.one(self.signature_event(PublisherName="", IssuerName=""))
        self.assertEqual({"activity_id": ACTIVITY_ID, "signature_count": 1}, blank["fields"])

    SIGNED = {"Signed": "true", "Signature": "Contoso Ltd", "SignatureStatus": "Valid"}

    def sysmon_signed(self, **over):
        values = dict(ProcessGuid="{11111111-2222-3333-4444-555555555555}", ProcessId="4321", Image=r"C:\Tools\run.exe",
                      Hashes=f"SHA256={DIGEST}", **{**self.SIGNED, **over})
        return xml_event(*SYSMON, 1, "6", named(**values))

    def test_sysmon_process_start_signature_claims(self):
        ev = self.one(self.sysmon_signed())
        self.assertEqual(("process_start", "Contoso Ltd", "Valid", "true", DIGEST),
                         (ev["action"], ev["fields"]["signer_claimed"], ev["fields"]["signature_status"],
                          ev["fields"]["signed_claimed"], ev["fields"]["sha256"]))
        self.assertNotIn("abnormal", ev["fields"])
        unsigned = self.one(self.sysmon_signed(Signed="False", Signature="", SignatureStatus="Unsigned"))
        self.assertEqual(("false", "Unsigned", False), (unsigned["fields"]["signed_claimed"],
                                                        unsigned["fields"]["signature_status"],
                                                        "signer_claimed" in unsigned["fields"]))

    def test_sysmon_process_start_without_signature_data_is_unchanged(self):
        ev = self.one(self.sysmon_start(f"SHA256={DIGEST}"))
        self.assertEqual({"image": r"C:\Tools\run.exe", "pid": 4321, "process_guid": "11111111-2222-3333-4444-555555555555",
                          "sha256": DIGEST}, ev["fields"])

    def test_sysmon_hostile_signature_values_keep_the_execution(self):
        ev = self.one(self.sysmon_signed(Signature="Evil" + "B" * 400, SignatureStatus="Valid\x1b[2J", Signed="maybe"))
        fields = ev["fields"]
        self.assertEqual(("executions", "process_start", 4321), (ev["class"], ev["action"], fields["pid"]))
        self.assertEqual("signature_status,signed_claimed,signer_claimed", fields["abnormal"])
        self.assertNotIn("signed_claimed", fields)  # invalid enumeration: dropped, never stored
        self.assertEqual("Valid\\x{1b}[2J", fields["signature_status"])
        self.assertLessEqual(len(fields["signer_claimed"]), 1024)
        self.assertEqual(sha(("Evil" + "B" * 400).encode()), fields["signer_claimed_sha256"])
        self.assertNotIn(b"\x1b", canonical(ev))


class LinuxGenerationTest(unittest.TestCase):
    WAIT = 30

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.cfg = config.load(CONF)
        self.root = self.tmp / "journal"
        journal.init(self.root)
        self.log = self.tmp / "dpkg.log"

    def line(self, name):
        return f"2026-01-01 01:02:03 status installed {name}:all 1\n".encode()

    def watch(self, last, seconds=0.3, ready=None):
        """Follow for at least seconds and until the package last is journaled, however slow the machine is; with
        last=None until the collector ends by itself. At most WAIT."""
        end = time.monotonic() + seconds
        stop = SimpleNamespace(is_set=lambda: last is not None and time.monotonic() >= end and
                               f"{last}:all" in [package for package, _ in self.installed()])
        return linux_watch_dpkg(self.root, self.log, "vm.dpkg-1", "+00:00", self.cfg, self.WAIT, ready=ready, stop=stop,
                                checkpoint=True)

    def rows(self):
        return [r["evidence"] for r in journal.inspect(self.root, include_events=True).events]

    def test_replacement_continues_under_a_derived_generation(self):
        self.log.write_bytes(self.line("first"))
        self.watch("first")
        replacement = self.tmp / "new.log"
        replacement.write_bytes(self.line("second"))
        replacement.replace(self.log)
        result = self.watch("second")
        self.assertEqual(("source_generation_changed", None, 1), (result["gap_reason"], result["interrupted"], result["generation"]))
        installs = [r for r in self.rows() if r["action"] == "installed_state"]
        self.assertEqual([("first:all", "vm.dpkg-1", "1"), ("second:all", "vm.dpkg-1:g1", "1")],
                         [(r["fields"]["package"], r["epoch"], r["record"]) for r in installs])
        gap = next(r for r in self.rows() if r["action"] == "source_generation_changed")
        self.assertEqual(("0", "1", "at collector start"), (gap["fields"]["previous_generation"],
                                                            gap["fields"]["generation"], gap["fields"]["detected"]))
        # The next start resumes the derived generation without a further gap.
        with self.log.open("ab") as out:
            out.write(self.line("third"))
        again = self.watch("third")
        self.assertEqual((None, 1, 1), (again["gap_reason"], again["generation"], again["accepted"] - 1))

    def test_truncation_while_following_is_a_gap_and_reading_continues(self):
        self.log.write_bytes(self.line("first-package-long-name"))
        truncated = []

        def truncate():
            self.log.write_bytes(self.line("next"))
            truncated.append(1)
        result = self.watch("next", 0.6, truncate)
        self.assertEqual((1, "source_generation_changed", None), (result["generation"], result["gap_reason"], result["interrupted"]))
        names = [r["fields"]["package"] for r in self.rows() if r["action"] == "installed_state"]
        self.assertEqual(["first-package-long-name:all", "next:all"], names)

    @unittest.skipIf(os.name == "nt", "deleting an open file needs POSIX semantics")
    def test_disappearance_interrupts_with_a_gap(self):
        self.log.write_bytes(self.line("first"))
        result = self.watch(None, ready=lambda: self.log.unlink())
        self.assertEqual(("source_disappeared", "source_disappeared"), (result["gap_reason"], result["interrupted"]))

    @unittest.skipIf(os.name == "nt", "renaming an open file needs POSIX semantics")
    def test_rotated_file_is_drained_before_switching(self):
        self.log.write_bytes(self.line("first"))
        rotated = self.tmp / "dpkg.log.1"

        def rotate():
            with self.log.open("ab") as out:
                out.write(b"")
            os.rename(self.log, rotated)
            with rotated.open("ab") as out:
                out.write(self.line("late"))
            self.log.write_bytes(self.line("second"))
        self.watch("second", 0.6, rotate)
        names = [r["fields"]["package"] for r in self.rows() if r["action"] == "installed_state"]
        self.assertEqual(["first:all", "late:all", "second:all"], names)

    def rotate(self, line):
        """One logrotate step: shift the numbered copies, move the log to .1, start a new log holding line."""
        for n in sorted((int(p.name.rsplit(".", 1)[1]) for p in self.tmp.glob("dpkg.log.*")), reverse=True):
            os.rename(self.tmp / f"dpkg.log.{n}", self.tmp / f"dpkg.log.{n + 1}")
        os.rename(self.log, self.tmp / "dpkg.log.1")
        self.log.write_bytes(self.line(line))

    def installed(self):
        return [(r["fields"]["package"], r["epoch"]) for r in self.rows() if r["action"] == "installed_state"]

    def test_several_rotations_while_stopped_are_read_in_order(self):
        self.log.write_bytes(self.line("first"))
        self.watch("first")
        with self.log.open("ab") as out:
            out.write(self.line("late"))  # Written after the last cursor, before the first rotation.
        self.rotate("second")
        self.rotate("third")
        result = self.watch("third")
        self.assertEqual([("first:all", "vm.dpkg-1"), ("late:all", "vm.dpkg-1"), ("second:all", "vm.dpkg-1:g1"),
                          ("third:all", "vm.dpkg-1:g2")], self.installed())
        gaps = [r["fields"] for r in self.rows() if r["action"] == "source_generation_changed"]
        self.assertEqual([("established", 2, "1"), ("established", 2, "2")],
                         [(g["continuity"], g["candidates"], g["generation"]) for g in gaps])
        self.assertEqual(2, result["generation"])

    def test_continuity_is_unknown_when_the_file_read_is_not_among_the_copies(self):
        self.log.write_bytes(self.line("first"))
        self.watch("first")
        # The file read is gone, e.g. compressed to dpkg.log.1.gz. The other two are made before it is removed:
        # Linux may give a new file the inode of one just deleted, and then it could be identified.
        (self.tmp / "dpkg.log.1").write_bytes(self.line("unrelated"))
        (self.tmp / "new.log").write_bytes(self.line("current"))
        os.replace(self.tmp / "new.log", self.log)
        self.watch("current")
        (gap,) = [r["fields"] for r in self.rows() if r["action"] == "source_generation_changed"]
        self.assertEqual(("unknown", 1, "at collector start"), (gap["continuity"], gap["candidates"], gap["detected"]))
        self.assertEqual([("first:all", "vm.dpkg-1"), ("current:all", "vm.dpkg-1:g1")], self.installed())

    def test_successor_is_the_oldest_newer_copy_then_the_current_file(self):
        self.log.write_bytes(self.line("a"))
        a = self.log.stat()
        self.rotate("b")
        b = self.log.stat()
        self.rotate("c")
        reader, continuity, copies = dpkg.successor(self.log, a)
        with reader:
            self.assertEqual((True, "established", 2), (os.path.samestat(b, os.fstat(reader.fileno())), continuity, copies))
        reader, continuity, _ = dpkg.successor(self.log, b)
        with reader:
            self.assertEqual((self.line("c"), "established"), (reader.read(), continuity))
        reader, continuity, copies = dpkg.successor(self.log, self.log.stat())
        with reader:
            self.assertEqual(("unknown", 2), (continuity, copies))
        self.assertEqual([1, 2], [n for n, _, _ in dpkg.rotated(self.log)])

    @unittest.skipIf(os.name == "nt", "renaming an open file needs POSIX semantics")
    def test_several_rotations_while_lagging_are_all_read(self):
        self.log.write_bytes(self.line("first"))

        def lag():  # Two rotations happen before the collector looks again.
            with self.log.open("ab") as out:
                out.write(self.line("late"))
            self.rotate("second")
            self.rotate("third")
        result = self.watch("third", ready=lag)
        self.assertEqual(["first:all", "late:all", "second:all", "third:all"], [p for p, _ in self.installed()])
        gaps = [r["fields"] for r in self.rows() if r["action"] == "source_generation_changed"]
        self.assertEqual([("established", "while following")] * 2, [(g["continuity"], g["detected"]) for g in gaps])
        self.assertEqual(2, result["generation"])

if __name__ == "__main__":
    unittest.main()
