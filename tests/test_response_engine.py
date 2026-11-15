import unittest
from tests import _setup
from config import settings
import response_engine as re_
from inspection_core import Pipeline


class T(unittest.TestCase):
    def tearDown(self): settings.enforcement_enabled = False; settings.response_mode = "ALERT_ONLY"; re_.ENFORCERS.clear()

    def test_monitor_and_alert_never_affect_traffic(self):
        for i, m in enumerate(("MONITOR_ONLY", "ALERT_ONLY")): self.assertFalse(re_.decide_response(f"k{i}", "MALICIOUS", 0.99, m)["real_action_executed"])

    def test_simulated_quarantine_is_labeled_and_registered_as_simulated(self):
        import database as db
        settings.response_mode = "SIMULATED_QUARANTINE"; pl = _setup.pipeline()
        ev = pl.process({**_setup.flow_of_class("dos", 3), "src_ip": "192.0.2.201", "dst_ip": "10.0.1.10", "start_ts": 9.0, "end_ts": 10.0}, "SYNTHETIC_SIMULATION")
        self.assertEqual(ev["decision"], "QUARANTINED"); self.assertFalse(ev["response_real"]); self.assertIn("SIMULATION", ev["response"]["reason"])
        q = next(x for x in db.quarantine_list() if x["src_ip"] == "192.0.2.201"); self.assertEqual(q["simulated"], 1)

    def test_enforcement_needs_enable_mechanism_and_confirmation(self):
        self.assertEqual(re_.decide_response("e1", "MALICIOUS", 0.99, "AUTHORIZED_ENFORCEMENT")["status"], "ENFORCEMENT_DISABLED")
        settings.enforcement_enabled = True
        r = re_.decide_response("e2", "MALICIOUS", 0.99, "AUTHORIZED_ENFORCEMENT"); self.assertEqual(r["status"], "FAILED_NO_MECHANISM"); self.assertFalse(r["real_action_executed"])
        re_.ENFORCERS["t"] = lambda ev: True
        self.assertEqual(re_.decide_response("e3", "MALICIOUS", 0.99, "AUTHORIZED_ENFORCEMENT")["status"], "PENDING_CONFIRMATION")
        self.assertTrue(re_.decide_response("e4", "MALICIOUS", 0.99, "AUTHORIZED_ENFORCEMENT", confirmed=True)["real_action_executed"])
        re_.ENFORCERS["bad"] = lambda ev: 1 / 0
        r = re_.decide_response("e5", "MALICIOUS", 0.99, "AUTHORIZED_ENFORCEMENT", confirmed=True); self.assertFalse(r["real_action_executed"]); self.assertEqual(r["status"], "FAILED")

    def test_duplicate_response_suppressed_and_ineligible_ignored(self):
        re_.decide_response("dup", "SUSPICIOUS", 0.6, "ALERT_ONLY"); self.assertTrue(re_.decide_response("dup", "SUSPICIOUS", 0.6, "ALERT_ONLY").get("duplicate_suppressed"))
        self.assertEqual(re_.decide_response("n1", "NORMAL", 0.0)["status"], "NOT_ELIGIBLE")


if __name__ == "__main__": unittest.main()
