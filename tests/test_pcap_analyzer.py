import struct, tempfile, unittest, threading
from pathlib import Path
from tests import _setup  # noqa
from datasets.make_demo_pcap import demo, frame, write_pcap
from pcap_analyzer import PcapError, analyze_file

TMP = Path(tempfile.mkdtemp())


def run(path, **kw):
    out = []; st = analyze_file(path, out.extend, **kw); return st, out


def pad4(b): return b + b"\x00" * (-len(b) % 4)


def write_pcapng(path, frames):
    shb = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    idb = struct.pack("<IIHHII", 1, 20, 1, 0, 65535, 20)
    body = b""
    for ts, fr in frames:
        us = int(ts * 1e6); d = pad4(fr); ln = 32 + len(d)
        body += struct.pack("<IIIIIII", 6, ln, 0, us >> 32, us & 0xFFFFFFFF, len(fr), len(fr)) + d + struct.pack("<I", ln)
    Path(path).write_bytes(shb + idb + body)


class T(unittest.TestCase):
    def test_pcap_counts_come_from_file(self):
        p = TMP / "a.pcap"; n = demo(str(p), sessions=12); st, flows = run(p)
        self.assertEqual(st["packets_read"], n); self.assertEqual(st["packets_decoded"], n); self.assertEqual(st["flows"], 12); self.assertEqual(len(flows), 12)
        self.assertEqual(sum(f["total_packets"] for f in flows), n); self.assertTrue(all(f["syn_count"] >= 1 for f in flows))

    def test_truncated_file_reported_not_fabricated(self):
        p = TMP / "b.pcap"; demo(str(p), sessions=3); p.write_bytes(p.read_bytes()[:-30]); st, flows = run(p)
        self.assertTrue(st["truncated_file"]); self.assertLess(st["packets_read"], 100)

    def test_garbage_and_empty_rejected(self):
        (TMP / "c.pcap").write_bytes(b"hello world"); (TMP / "e.pcap").write_bytes(b"")
        for n in ("c.pcap", "e.pcap"):
            with self.assertRaises(PcapError): run(TMP / n)

    def test_non_ip_and_malformed_counted(self):
        arp = b"\xff" * 6 + b"\x22" * 6 + b"\x08\x06" + b"\x00" * 28
        bad = b"\x00" * 12 + b"\x08\x00" + b"\x45\x00\x00"       # truncated IPv4
        ok = frame("10.0.0.1", "10.0.0.2", 1000, 80, 0x02)
        p = TMP / "d.pcap"; write_pcap(p, [(1.0, arp), (2.0, bad), (3.0, ok)]); st, flows = run(p)
        self.assertEqual((st["non_ip"], st["malformed"], st["packets_decoded"], len(flows)), (1, 1, 1, 1)); self.assertTrue(st["errors"])

    def test_pcapng(self):
        p = TMP / "e.pcapng"; frs = [(10.0 + i * .1, frame("10.0.0.1", "10.0.0.2", 4000, 443, 0x02 if i == 0 else 0x10, b"abc")) for i in range(5)]
        write_pcapng(p, frs); st, flows = run(p)
        self.assertEqual(st["format"], "pcapng"); self.assertEqual(st["packets_decoded"], 5); self.assertEqual(flows[0]["total_packets"], 5); self.assertAlmostEqual(flows[0]["duration"], 0.4, places=3)

    def test_packet_guard_rejects_faulty_packets_before_flow_building(self):
        from packet_guard import GuardRunner
        p = TMP / "g.pcap"; demo(str(p), sessions=10, defects=True); g = GuardRunner("drop"); ents = []; out = []
        st = analyze_file(p, out.extend, guard=g, on_guard=ents.append)
        self.assertEqual(g.stats["rejected"], 12); self.assertEqual(st["guard_rejected"], 12); self.assertEqual(len(ents), 12); self.assertEqual(st["flows"], 10)   # defect sources never became flows
        clean = TMP / "gc.pcap"; demo(str(clean), sessions=10); g2 = GuardRunner("drop"); analyze_file(clean, lambda f: None, guard=g2); self.assertEqual((g2.stats["rejected"], g2.stats["flagged"]), (0, 0))
        g3 = GuardRunner("alert"); st3 = analyze_file(p, lambda f: None, guard=g3); self.assertEqual(st3["guard_rejected"], 0); self.assertEqual(g3.stats["flagged"], 12)
        g4 = GuardRunner("halt"); st4 = analyze_file(p, lambda f: None, guard=g4); self.assertTrue(st4["halted"])

    def test_cancel(self):
        p = TMP / "f.pcap"; demo(str(p), sessions=30); ev = threading.Event(); ev.set(); st, _ = run(p, cancel=ev)
        self.assertTrue(st["cancelled"]); self.assertEqual(st["packets_read"], 0)


if __name__ == "__main__": unittest.main()
