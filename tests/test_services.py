import tempfile, threading, unittest
from pathlib import Path
from tests import _setup
from config import settings
import database as db, services as sv, data_engine as de
from datasets.make_demo_pcap import demo


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _setup.trained_model(); cls.hub = sv.Hub.__new__(sv.Hub); cls.hub.model = _setup.trained_model(); cls.hub.pipeline = _setup.pipeline(); cls.hub.jobs = {}
        from capture_engine import CaptureEngine; cls.hub.capture = CaptureEngine(cls.hub.pipeline)
        from packet_guard import GuardRunner; cls.hub.pipeline.guard = GuardRunner("drop", True)

    def test_simulator_is_labeled_synthetic_and_scored_by_the_model(self):
        r = sv.simulate(self.hub, {"kind": "port_scan", "n": 20, "seed": 5}); self.assertEqual(r["label"], "SYNTHETIC SIMULATION")
        self.assertTrue(all(e["source"] == "SYNTHETIC_SIMULATION" and e["synthetic"] for e in r["events"])); self.assertGreater(sum(v for k, v in r["decisions"].items() if k != "NORMAL"), 10)
        r2 = sv.simulate(self.hub, {"kind": "malformed", "n": 6}); self.assertTrue(r2["guard_entries"]); self.assertTrue(all(e["findings"] for e in r2["guard_entries"]))

    def test_pcap_job_reports_file_contents_not_constants(self):
        p = Path(tempfile.mkdtemp()) / "a.pcap"; n = demo(str(p), sessions=15, defects=True); job = {"id": "jt1", "progress": 0}
        r = sv.run_pcap_job(self.hub, p, "a.pcap", job, threading.Event()); self.assertEqual(r["parse_stats"]["packets_read"], n); self.assertEqual(r["guard"]["rejected"], 12); self.assertEqual(r["flows_total"], 15)
        self.assertEqual(sum(r["counts"].values()), 15); self.assertFalse(p.exists())                        # temp upload removed
        self.assertTrue(all(f["source"] == "PCAP_ANALYSIS" for f in r["flows"]))

    def test_csv_job_labeled_evaluation_and_prediction_only_are_distinguished(self):
        d = Path(tempfile.mkdtemp()); df = de.generate_synthetic(300, 21); df.to_csv(d / "l.csv", index=False); df.drop(columns=["label"]).to_csv(d / "u.csv", index=False)
        a = sv.run_csv_job(self.hub, d / "l.csv", {"id": "jc1", "progress": 0}, threading.Event()); b = sv.run_csv_job(self.hub, d / "u.csv", {"id": "jc2", "progress": 0}, threading.Event())
        self.assertEqual(a["mode"], "LABELED EVALUATION"); self.assertEqual(b["mode"], "PREDICTION ONLY"); self.assertIsNone(b["evaluation"]); e = a["evaluation"]
        self.assertEqual(e["tp"] + e["fp"] + e["fn"] + e["tn"], e["rows"]); self.assertGreater(e["accuracy"], 0.9); self.assertIn("NOT a held-out test", a["evaluation_note"])

    def test_csv_with_incompatible_columns_is_rejected_with_reason(self):
        d = Path(tempfile.mkdtemp()); (d / "x.csv").write_text("a,b,label\n1,2,x\n")
        with self.assertRaises(ValueError) as c: sv.run_csv_job(self.hub, d / "x.csv", {"id": "jc3", "progress": 0}, threading.Event())
        self.assertIn("maps only", str(c.exception))

    def test_evaluate_rows_math(self):
        e = sv.evaluate_rows([("normal", False), ("normal", True), ("dos", True), ("dos", True), ("dos", False)])
        self.assertEqual((e["tp"], e["fp"], e["fn"], e["tn"]), (2, 1, 1, 1)); self.assertAlmostEqual(e["precision"], 2 / 3); self.assertAlmostEqual(e["false_positive_rate"], 0.5); self.assertAlmostEqual(e["per_class_recall"]["dos"], 2 / 3)

    def test_guard_lab_and_hex_parsing(self):
        for k, exp in (("sqli", "sqli"), ("ttl0", "ttl"), ("trailer", "trailer")): self.assertIn(exp, [f["id"] for f in sv.guard_inspect(sv.lab_frame(k), False, True)["findings"]])
        self.assertEqual(sv.guard_inspect(sv.lab_frame("clean"), False, True)["action"], "Passed")
        with self.assertRaises(ValueError): sv.parse_hex("zz")
        self.assertEqual(sv.parse_hex("0x0a 0B " + "00" * 14)[:2], b"\x0a\x0b")

    def test_settings_apply_and_validate(self):
        s = sv.apply_settings(self.hub, {"threshold": 0.4, "guard_mode": "alert", "rules_enabled": False, "response_mode": "MONITOR_ONLY"})
        self.assertEqual((s["threshold"], s["guard_mode"], s["rules_enabled"], s["response_mode"]), (0.4, "alert", False, "MONITOR_ONLY"))
        s = sv.apply_settings(self.hub, {"reset_threshold": True, "guard_mode": "drop", "rules_enabled": True, "response_mode": "ALERT_ONLY"}); self.assertFalse(s["threshold_overridden"])
        with self.assertRaises(ValueError): sv.apply_settings(self.hub, {"family": "NoSuchModel"})

    def test_reports_are_csv_injection_safe_and_tokens_verify(self):
        self.assertEqual(sv.csv_safe("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0"); self.assertIn("id,time,source", sv.events_csv(10).splitlines()[0])
        t = sv.make_token("admin"); self.assertEqual(sv.verify_token(t), "admin"); self.assertIsNone(sv.verify_token(t[:-2] + "00")); self.assertIsNone(sv.verify_token("garbage"))
        old = settings.token_ttl_s; settings.token_ttl_s = -5
        try: self.assertIsNone(sv.verify_token(sv.make_token("a")))
        finally: settings.token_ttl_s = old


if __name__ == "__main__": unittest.main()
