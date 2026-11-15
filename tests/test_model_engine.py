import tempfile, unittest
from tests import _setup
from config import settings
from model_engine import ModelEngine, list_profiles
import data_engine as de


class T(unittest.TestCase):
    def test_no_model_reports_not_trained(self):
        m = ModelEngine(tempfile.mkdtemp()); self.assertFalse(m.ready)
        self.assertEqual(m.info()["status"], "MODEL NOT TRAINED"); self.assertEqual(m.predict({})["status"], "MODEL_NOT_TRAINED")

    def test_metrics_are_measured_and_consistent(self):
        meta = _setup.trained_model().meta; m = meta["metrics"]
        self.assertEqual(sum(map(sum, m["confusion_matrix"])), m["test_rows"]); self.assertEqual(meta["split_sizes"]["test"], m["test_rows"])
        self.assertIn("false_positive_rate", m["binary_at_threshold"]); self.assertFalse(meta["probability_calibrated"]); self.assertEqual(set(meta["families"]), {"RandomForest", "ExtraTrees", "HistGradientBoosting", "LogisticRegression"})

    def test_prediction_structure_and_classes(self):
        mod = _setup.trained_model()
        for k in ("dos", "port_scan", "brute_force", "botnet"):
            p = mod.predict(_setup.flow_of_class(k)); self.assertEqual(p["status"], "OK"); self.assertEqual(p["category"], k, k); self.assertGreaterEqual(p["p_nonnormal"], p["threshold"])
        for key in ("risk_score", "model_version", "threshold", "explanation", "requires_validation", "if_score", "class_probabilities"): self.assertIn(key, p)
        n = mod.predict(_setup.flow_of_class("normal")); self.assertEqual(n["category"], "normal"); self.assertFalse(n["requires_validation"])
        ps = mod.predict(_setup.flow_of_class("port_scan")); self.assertLess(ps["risk_score"], ps["p_nonnormal"])   # risk score (severity-weighted) and probability are different quantities

    def test_unseen_class_is_caught_by_anomaly_detector_not_mislabeled(self):
        p = _setup.trained_model().predict(_setup.flow_of_class("exfiltration"))
        self.assertTrue(p["anomaly"]); self.assertEqual(p["category"], "anomaly"); self.assertTrue(p["requires_validation"])

    def test_missing_unexpected_and_bad_fields(self):
        mod = _setup.trained_model(); f = _setup.flow_of_class("normal"); f.pop("mean_iat"); f["weird"] = 1
        p = mod.predict(f); self.assertEqual(p["status"], "OK"); self.assertEqual(p["missing_features"], ["mean_iat"]); self.assertEqual(p["unexpected_fields"], ["weird"])
        self.assertEqual(mod.predict({"duration": 1.0})["status"], "INSUFFICIENT_FEATURES"); self.assertEqual(mod.predict(dict(f, duration="abc"))["status"], "INSUFFICIENT_FEATURES")

    def test_threshold_override_and_family_switch_and_compare(self):
        mod = _setup.trained_model(); f = _setup.flow_of_class("dos"); base = mod.predict(f)["threshold"]
        try:
            settings.threshold_override = 0.99; self.assertEqual(mod.predict(f)["threshold"], 0.99)
        finally: settings.threshold_override = None
        self.assertEqual(mod.predict(f)["threshold"], base)
        self.assertTrue(mod.set_family("RandomForest")); self.assertEqual(mod.predict(f)["model_family"], "RandomForest"); self.assertFalse(mod.set_family("nope"))
        c = mod.compare(f); self.assertEqual({x["family"] for x in c}, set(mod.meta["families"])); self.assertTrue(all(0 <= x["p_nonnormal"] <= 1 for x in c))

    def test_profiles_listing_and_reproducibility(self):
        self.assertEqual([p["profile"] for p in list_profiles()], ["synthetic", "cicids2017", "unsw-nb15"])
        self.assertEqual(next(p for p in list_profiles() if p["profile"] == "cicids2017")["status"], "MODEL NOT TRAINED")
        import model_engine
        a = model_engine.train(de.generate_synthetic(900, 8), seed=8, out_dir=tempfile.mkdtemp()); b = model_engine.train(de.generate_synthetic(900, 8), seed=8, out_dir=tempfile.mkdtemp())
        self.assertEqual(a["metrics"]["confusion_matrix"], b["metrics"]["confusion_matrix"]); self.assertEqual(a["threshold"], b["threshold"])


if __name__ == "__main__": unittest.main()
