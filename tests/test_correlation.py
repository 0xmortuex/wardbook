from pathlib import Path
import unittest

from wardbook.config import load
from wardbook.correlation import ProcessIndex
from wardbook.events import normalize


class CorrelationTest(unittest.TestCase):
    cfg = load(Path(__file__).resolve().parents[1] / "wardbook.toml")

    def make(self, code, second, boot="boot1", guid="abc", image="hello.exe"):
        source = "security" if code == "5156" else "sysmon"
        return normalize({"host": "fixture", "boot": boot, "epoch": source + "-generation1",
                          "os": "windows", "source": source, "event": code, "record": str(second),
                          "time": f"2026-01-01T00:00:{second:02}Z",
                          "data": {"pid": 2, "process_guid": guid, "image": image,
                                   "direction": "outbound", "path": "local.txt"}}, self.cfg)

    def test_pid_requires_unique_closed_lifetime(self):
        start, end, network = self.make("1", 1), self.make("5", 5), self.make("5156", 3)
        def link(*records):
            return ProcessIndex([{"evidence": r} for r in records]).link(network)
        self.assertEqual(start["key"], link(end, start)["source_key"])
        self.assertIsNone(link(start))
        self.assertIsNone(link(start, self.make("5", 2)))
        self.assertIsNone(link(start, self.make("5", 5, boot="other")))
        self.assertIsNone(link(start, end, self.make("1", 2, guid="other")))
        self.assertIsNone(link(start, self.make("5", 3)))

    def test_link_carries_the_digest_and_marker_of_a_salvaged_image(self):
        start, network = self.make("1", 1, image="C:\\" + "a" * 3000 + ".exe"), self.make("5156", 3)
        link = ProcessIndex([{"evidence": start}, {"evidence": self.make("5", 5)}]).link(network)
        fields = start["fields"]
        self.assertEqual((fields["image"], fields["image_sha256"], fields["image_bytes"], "image"),
                         (link["image"], link["image_sha256"], link["image_bytes"], link["abnormal"]))
        plain = ProcessIndex([{"evidence": self.make("1", 1)}]).link(self.make("11", 3))
        self.assertEqual({"basis", "method", "source_key", "image"}, set(plain))

    def test_guid_does_not_cross_boot(self):
        start = self.make("1", 1)
        index = ProcessIndex([{"evidence": start}])
        self.assertEqual("native process GUID", index.link(self.make("11", 3))["method"])
        self.assertIsNone(index.link(self.make("11", 3, boot="other")))
