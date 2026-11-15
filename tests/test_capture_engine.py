import threading, time, unittest
from tests import _setup
import capture_engine as ce
from datasets.make_demo_pcap import frame


class T(unittest.TestCase):
    def test_unavailable_interface_or_scapy_reports_exact_reason(self):
        e = ce.CaptureEngine(_setup.pipeline()); s = e.start("definitely-not-an-interface")
        self.assertEqual(s["state"], "UNAVAILABLE"); self.assertTrue(s["error"]); self.assertEqual(e.stop()["state"], "UNAVAILABLE")

    def test_lifecycle_pause_resume_are_noops_when_not_running(self):
        e = ce.CaptureEngine(_setup.pipeline()); self.assertEqual(e.pause()["state"], "STOPPED"); self.assertEqual(e.resume()["state"], "STOPPED")

    def test_worker_turns_ingested_packets_into_live_events_through_the_real_pipeline(self):
        pl = _setup.pipeline(); got = []; pl.listeners.append(got.append); e = ce.CaptureEngine(pl); e.sid = "live-test"
        t0 = time.time()
        for i in range(30):   # a SYN-heavy burst from one source to one port, then FINs: synthetic packet RECORDS fed into the queue (a real sniffer would call ingest the same way)
            e.ingest({"ts": t0 + i * 0.01, "src": "10.0.0.9", "dst": "10.0.1.10", "sport": 5000, "dport": 80, "proto": 6, "length": 60, "caplen": 60, "flags": 0x02})
        e.stop_ev.set(); th = threading.Thread(target=e._worker); th.start(); th.join(10)
        flows = [g for g in got if g.get("kind") == "flow"]
        self.assertEqual(len(flows), 1); self.assertEqual(flows[0]["source"], "LIVE_CAPTURE"); self.assertEqual(flows[0]["pkts"], 30); self.assertEqual(e.stats["flows_emitted"], 1)

    def test_bounded_queue_counts_drops_instead_of_growing(self):
        e = ce.CaptureEngine(_setup.pipeline()); rec = {"ts": 1.0, "src": "a", "dst": "b", "sport": 1, "dport": 2, "proto": 6, "length": 1, "caplen": 1, "flags": 0}
        for _ in range(e.q.maxsize + 50): e.ingest(rec)
        self.assertEqual(e.stats["dropped_queue_full"], 50); self.assertEqual(e.q.qsize(), e.q.maxsize)


if __name__ == "__main__": unittest.main()
