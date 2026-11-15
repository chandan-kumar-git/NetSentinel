import unittest
from tests import _setup  # noqa
from datasets.make_demo_pcap import DEFECTS, frame
from packet_guard import GuardRunner, inspect_packet, RULE

OK = lambda d=None, **k: frame("10.0.0.5", "10.0.1.10", 40000, k.get("dp", 80), 0x18, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", defect=d)
EXPECT = {"ttl0": "ttl", "land": "land", "sqli": "sqli", "traversal": "traversal", "log4j": "log4j", "cmdinj": "cmdinj", "trailer": "trailer", "xmas": "tcp-flags", "null-scan": "tcp-flags",
          "bad-ip-checksum": "ip-checksum", "bad-tcp-checksum": "tcp-checksum", "truncated": "truncated"}


class T(unittest.TestCase):
    def test_clean_frames_pass(self):
        self.assertEqual(inspect_packet(OK())["findings"], [])
        udp = frame("10.0.0.5", "10.0.1.10", 5000, 53, 0, b"\x00\x01\x01\x00\x00\x01" + b"\x00" * 10, proto=17); self.assertEqual(inspect_packet(udp)["findings"], [])

    def test_each_fault_is_detected_by_its_rule(self):
        for d in DEFECTS:
            r = inspect_packet(OK(d)); self.assertIn(EXPECT[d], [f["id"] for f in r["findings"]], d); self.assertTrue(r["drop"], d)

    def test_garbage_and_short_frames_do_not_crash(self):
        for b in (b"", b"\x00" * 10, b"\xff" * 60, bytes(range(256))): inspect_packet(b)
        self.assertEqual(inspect_packet(b"\x00" * 20)["findings"][0]["id"], "short")

    def test_checksum_switch_and_snap(self):
        bad = OK("bad-tcp-checksum"); self.assertFalse(inspect_packet(bad, checksums=False)["drop"]); self.assertIn("truncated", [f["id"] for f in inspect_packet(OK("truncated"))["findings"]]); self.assertNotIn("truncated", [f["id"] for f in inspect_packet(OK("truncated"), snap=True)["findings"]])

    def test_protocol_mismatch_only_on_first_data_packet(self):
        g = GuardRunner("drop"); junk = frame("10.0.0.5", "10.0.1.10", 41000, 80, 0x18, b"\x01\x02\x03\x04\x05\x06")
        self.assertEqual(g.check(junk, 1.0)[0], True); self.assertEqual(g.stats["flagged"], 1); g.check(junk, 2.0); self.assertEqual(g.stats["flagged"], 1)   # warn once, then flow is "not first"

    def test_modes(self):
        bad = OK("sqli")
        g = GuardRunner("drop"); ok, e = g.check(bad, 1.0); self.assertFalse(ok); self.assertEqual(e["action"], "Rejected"); self.assertEqual(g.stats["rejected"], 1)
        g = GuardRunner("alert"); ok, e = g.check(bad, 1.0); self.assertTrue(ok); self.assertEqual(e["action"], "Alert only"); self.assertEqual(g.stats["rejected"], 0)
        g = GuardRunner("block"); g.check(bad, 1.0); ok, e = g.check(OK(), 5.0); self.assertFalse(ok); self.assertEqual(g.stats["blocked"], 1); self.assertTrue(g.check(OK(), 40.0)[0])
        g = GuardRunner("halt"); g.check(bad, 1.0); self.assertIsNotNone(g.halted)
        g = GuardRunner("off"); self.assertEqual(g.check(bad, 1.0), (True, None)); self.assertEqual(g.stats["inspected"], 0)
        for r in RULE.values(): self.assertIn(r["part"], ("Header", "Payload", "Tail"))


if __name__ == "__main__": unittest.main()
