"""Adapters are tested on tiny FIXTURES that mimic the official column layouts. They are not real benchmark data and no benchmark result is claimed."""
import unittest, tempfile, pathlib
import pandas as pd
from tests import _setup  # noqa
from datasets.dataset_adapters import ADAPTERS, detect_adapter, load_benchmark, dataset_info
import data_engine as de

CIC = pd.DataFrame({" Flow Duration": [2e6, 5e5, 1e6, 3e6], " Total Fwd Packets": [4, 2, 9, 5], " Total Backward Packets": [3, 0, 1, 4], "Total Length of Fwd Packets": [400, 120, 900, 500], " Total Length of Bwd Packets": [300, 0, 50, 400],
                    " Packet Length Mean": [100, 60, 119, 100], " Flow IAT Mean": [3e5, 1e5, 1e5, 2e5], " SYN Flag Count": [1, 2, 0, 1], " FIN Flag Count": [0, 0, 1, 1], " RST Flag Count": [0, 1, 0, 0], " PSH Flag Count": [1, 0, 1, 1],
                    " ACK Flag Count": [1, 0, 1, 1], " Destination Port": [80, 22, 21, 443], " Label": ["BENIGN", "PortScan", "FTP-Patator", "DDoS"]})
UNSW = pd.DataFrame({"dur": [.5, .1, 2.0], "spkts": [4, 2, 30], "dpkts": [3, 0, 2], "sbytes": [400, 100, 9000], "dbytes": [300, 0, 80], "proto": ["tcp", "udp", "tcp"], "sinpkt": [10, 5, 1], "attack_cat": ["Normal", "Generic", "DoS"], "label": [0, 1, 1]})


class T(unittest.TestCase):
    def test_detection_is_by_schema(self):
        self.assertEqual(detect_adapter(list(CIC.columns)).name, "cicids2017"); self.assertEqual(detect_adapter(list(UNSW.columns)).name, "unsw-nb15")
        self.assertIsNone(detect_adapter(["a", "b", "label"]))

    def test_cicids_units_labels_and_unmapped_features(self):
        o, r = ADAPTERS["cicids2017"].to_canonical(CIC)
        self.assertEqual(list(o.label), ["normal", "port_scan", "brute_force", "dos"]); self.assertAlmostEqual(o.duration.iloc[0], 2.0); self.assertAlmostEqual(o.mean_iat.iloc[0], 0.3); self.assertEqual(o.total_packets.iloc[0], 7)
        self.assertIn("protocol_num", r["unusable_features"]); self.assertTrue(o.protocol_num.isna().all())    # absent in the source: stays NaN, never invented

    def test_unsw_marks_missing_ports_and_flags_unusable(self):
        o, r = ADAPTERS["unsw-nb15"].to_canonical(UNSW)
        self.assertEqual(list(o.label), ["normal", "generic", "dos"]); self.assertEqual(list(o.protocol_num), [6, 17, 6]); self.assertAlmostEqual(o.mean_iat.iloc[0], 0.01)
        for f in ("dst_port", "syn_count", "ack_count"): self.assertIn(f, r["unusable_features"])

    def test_benchmark_profile_trains_only_on_usable_features_and_keeps_provenance(self):
        d = pathlib.Path(tempfile.mkdtemp()); big = pd.concat([UNSW] * 60, ignore_index=True); big["spkts"] = big["spkts"] + range(len(big)); big.to_csv(d / "u.csv", index=False)
        df, rep = load_benchmark(d / "u.csv", "unsw-nb15"); self.assertEqual(rep["provenance"]["origin"], "ORGANIC:unsw-nb15"); self.assertEqual(rep["rows_used"], len(big))
        import model_engine
        m = model_engine.train(df, seed=1, out_dir=str(d / "m"), target_fpr=0.1)
        self.assertNotIn("dst_port", m["features"]); self.assertEqual(m["data_origin"], ["ORGANIC:unsw-nb15"]); self.assertEqual(m["split_sizes"]["train"] + m["split_sizes"]["val"] + m["split_sizes"]["test"], len(df.drop_duplicates(subset=de.FEATURES + ["label"])))

    def test_mixed_schema_directory_is_refused_and_missing_data_is_explicit(self):
        d = pathlib.Path(tempfile.mkdtemp()); CIC.to_csv(d / "a.csv", index=False); UNSW.to_csv(d / "b.csv", index=False)
        with self.assertRaises(ValueError): load_benchmark(d)
        with self.assertRaises(FileNotFoundError): load_benchmark(d / "nothing")
        info = dataset_info(d); self.assertEqual(info["cicids2017"]["status"], "FILES FOUND"); self.assertEqual(dataset_info(tempfile.mkdtemp())["unsw-nb15"]["status"], "NOT PROVIDED")


if __name__ == "__main__": unittest.main()
