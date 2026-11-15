import json, tempfile, unittest
from unittest import mock
from tests import _setup
from config import settings
import database as db, inspection_core as ic, payload_validator as pv, threat_intel as ti
from inspection_core import decide
from model_engine import ModelEngine

SECRET = bytes.fromhex("cd" * 16)


def pred(p, cat="port_scan", thr=0.5, lo=0.25, anomaly=False):
    return {"p_nonnormal": p, "threshold": thr, "category": cat, "likely_class": cat, "risk_score": p, "requires_validation": p >= lo or anomaly, "anomaly": anomaly}
def V(s): return {"validation_status": s}
def signed(valid=True):
    body = {"cmd": "ping"}; return json.dumps({"key_id": "k", "body": body if valid else {"cmd": "x"}, "sig": pv.sign(body, SECRET)}).encode()


class Decisions(unittest.TestCase):
    def test_policy_table(self):
        self.assertEqual(decide(pred(0.05, "normal"), None)[0], "NORMAL")
        self.assertEqual(decide(pred(0.7), V("VALID"))[0], "VALIDATED_LEGITIMATE")                       # authorized validation overrides a moderate flag
        self.assertEqual(decide(pred(0.98, "dos"), V("VALID"))[0], "SUSPICIOUS")                          # ...but not very strong behavioural evidence
        self.assertEqual(decide(pred(0.98, "dos"), V("INVALID"))[0], "MALICIOUS")
        self.assertEqual(decide(pred(0.7), V("INVALID"))[0], "SUSPICIOUS")                                # failed validation alone is not maliciousness
        self.assertEqual(decide(pred(0.7), V("INCONCLUSIVE"))[0], "REQUIRES_VALIDATION")                  # inconclusive is reported honestly
        self.assertEqual(decide(pred(0.7), V("UNAVAILABLE"))[0], "SUSPICIOUS")
        self.assertEqual(decide(pred(0.98, "dos"), V("UNAVAILABLE"))[0], "MALICIOUS")
        self.assertEqual(decide(pred(0.3), V("UNAVAILABLE"))[0], "LOG_ONLY")                              # uncertain -> conservative
        self.assertEqual(decide(pred(0.3), V("VALID"))[0], "VALIDATED_LEGITIMATE")
        self.assertEqual(decide(pred(0.02, "anomaly", anomaly=True), V("UNAVAILABLE"))[0], "SUSPICIOUS")   # unseen pattern flagged by Isolation Forest
        self.assertEqual(decide(pred(0.02, "normal"), None, rule={"guess": "Port scan", "text": "x"})[0], "SUSPICIOUS")   # signature raises concern
        self.assertEqual(decide(pred(0.7), V("UNAVAILABLE"), intel={"kind": "malicious", "origin": "USER", "reason": "r"})[0], "MALICIOUS")
        self.assertEqual(decide(pred(0.7), V("UNAVAILABLE"), intel={"kind": "allow", "origin": "USER", "reason": "r"})[0], "SUSPICIOUS")   # allow-list never suppresses


class PipelineTests(unittest.TestCase):
    def setUp(self): settings.hmac_keys = "k:" + SECRET.hex(); settings.response_mode = "ALERT_ONLY"
    def tearDown(self): settings.hmac_keys = ""; settings.response_mode = "ALERT_ONLY"

    def test_normal_does_not_trigger_payload_inspection(self):
        pl = _setup.pipeline()
        with mock.patch.object(ic, "validate_payload") as v:
            ev = pl.process(_setup.flow_of_class("normal"), "SYNTHETIC_SIMULATION", payload=signed(), protocol="ns-signed-json")
        v.assert_not_called(); self.assertEqual(ev["decision"], "NORMAL"); self.assertEqual(ev["validation"]["validation_status"], "NOT_REQUIRED")

    def test_behavior_first_order_and_conditional_validation(self):
        pl, calls = _setup.pipeline(), []; orig = pl.model.predict
        with mock.patch.object(pl.model, "predict", side_effect=lambda f: (calls.append("ml"), orig(f))[1]), \
             mock.patch.object(ic, "validate_payload", side_effect=lambda *a, **k: (calls.append("validation"), pv.validate_payload(*a, **k))[1]):
            pl.process(_setup.flow_of_class("exfiltration"), "SYNTHETIC_SIMULATION", payload=signed(), protocol="ns-signed-json")
        self.assertEqual(calls, ["ml", "validation"])

    def test_authorized_validation_overrides_a_behavioural_flag(self):
        ev = _setup.pipeline().process(_setup.flow_of_class("exfiltration"), "SYNTHETIC_SIMULATION", payload=signed(True), protocol="ns-signed-json")
        self.assertEqual(ev["validation"]["validation_status"], "VALID"); self.assertEqual(ev["decision"], "VALIDATED_LEGITIMATE"); self.assertEqual(ev["ui"]["status"], "Normal")

    def test_failed_validation_is_not_automatically_malicious(self):
        ev = _setup.pipeline().process(_setup.flow_of_class("exfiltration", 1), "SYNTHETIC_SIMULATION", payload=signed(False), protocol="ns-signed-json")
        self.assertEqual(ev["validation"]["validation_status"], "INVALID"); self.assertEqual(ev["decision"], "SUSPICIOUS")

    def test_flow_without_payload_is_unavailable_not_fake_success(self):
        ev = _setup.pipeline().process(_setup.flow_of_class("exfiltration", 2), "SYNTHETIC_SIMULATION")
        self.assertEqual(ev["validation"]["validation_status"], "UNAVAILABLE"); self.assertNotEqual(ev["decision"], "VALIDATED_LEGITIMATE")

    def test_attack_classes_and_ui_payload(self):
        pl = _setup.pipeline(); ev = pl.process({**_setup.flow_of_class("dos"), "src_ip": "192.0.2.17", "dst_ip": "10.0.1.10", "sport": 4000, "start_ts": 5.0, "end_ts": 6.0}, "SYNTHETIC_SIMULATION", label="dos")
        self.assertEqual(ev["decision"], "MALICIOUS"); u = ev["ui"]
        self.assertEqual((u["status"], u["guess"], u["source"], u["synthetic"]), ("Attack", "SYN flood", "SYNTHETIC_SIMULATION", True)); self.assertIn("explanation", u); self.assertEqual(u["id"], ev["event_id"])

    def test_malformed_input_is_not_malicious(self):
        ev = _setup.pipeline().process({"duration": -5, "total_packets": 0, "total_bytes": 1, "fwd_packets": 1, "bwd_packets": 1, "mean_pkt_len": 1, "pkt_rate": 1, "byte_rate": 1, "dst_port": 99999}, "API_INPUT")
        self.assertEqual(ev["decision"], "MALFORMED"); self.assertNotIn("behavior", ev); self.assertNotIn("ui", ev)

    def test_untrained_model_reports_unavailable(self):
        from inspection_core import Pipeline
        ev = Pipeline(ModelEngine(tempfile.mkdtemp())).process(_setup.flow_of_class("normal"), "API_INPUT")
        self.assertEqual(ev["decision"], "INSPECTION_UNAVAILABLE"); self.assertIn("NOT TRAINED", ev["reason"])

    def test_duplicates_suppressed_and_persisted_once(self):
        pl = _setup.pipeline(); f = {**_setup.flow_of_class("dos"), "src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "start_ts": 1.0, "end_ts": 2.0}
        a, b = pl.process(f, "PCAP_ANALYSIS", session_id="s1"), pl.process(f, "PCAP_ANALYSIS", session_id="s1")
        self.assertFalse(a["duplicate"]); self.assertTrue(b["duplicate"]); self.assertEqual(pl.counters["duplicates"], 1); self.assertEqual(db.get_event(a["event_id"])["decision"], a["decision"])

    def test_streaming_listener_receives_flow_and_guard_events(self):
        pl, got = _setup.pipeline(), []; pl.listeners.append(got.append)
        pl.process_batch([_setup.flow_of_class("dos", i) for i in range(3)], "SYNTHETIC_SIMULATION")
        pl.emit_guard({"findings": [{"id": "ttl", "part": "Header", "sev": "drop", "name": "TTL is zero", "msg": "m"}], "src": "1.2.3.4", "dst": "5.6.7.8", "port": 80, "proto": "TCP", "t": 1.0, "action": "Rejected", "severity": "High"}, "LIVE_CAPTURE", "s")
        self.assertEqual([g["kind"] for g in got], ["flow"] * 3 + ["guard"]); self.assertEqual(got[0]["source"], "SYNTHETIC_SIMULATION")

    def test_signature_rule_fires_on_port_scan_window_and_intel_is_reported(self):
        pl = _setup.pipeline(); last = None
        for i in range(14):
            f = {**_setup.flow_of_class("normal"), "total_packets": 1, "syn_count": 1, "dst_port": 1000 + i, "src_ip": "192.0.2.66", "dst_ip": "10.0.1.10", "start_ts": 100 + i * .1, "end_ts": 100.1 + i * .1}; last = pl.process(f, "SYNTHETIC_SIMULATION")
        self.assertIsNotNone(last["rule"]); self.assertEqual(last["ui"]["guess"], "Port scan"); self.assertEqual(last["intel"]["origin"], "SYNTHETIC"); self.assertIn("synthetic", last["reason"].lower())

    def test_pipeline_uses_input_values_not_constants(self):
        pl = _setup.pipeline(); a = pl.process(_setup.flow_of_class("normal"), "API_INPUT"); b = pl.process(_setup.flow_of_class("dos"), "API_INPUT")
        self.assertGreater(b["p_nonnormal"], a["p_nonnormal"] + 0.3); self.assertEqual(a["decision"], "NORMAL"); self.assertIn(b["decision"], ("MALICIOUS", "SUSPICIOUS"))


class IntelTests(unittest.TestCase):
    def test_add_lookup_remove_and_validation(self):
        ti.add("203.0.113.250", "malicious", "unit test", "USER"); self.assertEqual(ti.lookup("203.0.113.250")["origin"], "USER"); self.assertTrue(ti.remove("203.0.113.250")); self.assertIsNone(ti.lookup("203.0.113.250"))
        with self.assertRaises(ValueError): ti.add("1.1.1.1", "bogus", "x")
        self.assertTrue(all(r["origin"] == "SYNTHETIC" for r in db.intel_list() if r["ip"].startswith(("203.0.113.9", "198.51.100.23", "192.0.2.66"))))


if __name__ == "__main__": unittest.main()
