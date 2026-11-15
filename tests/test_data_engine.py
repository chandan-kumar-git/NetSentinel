import unittest, io
import numpy as np, pandas as pd
from tests import _setup  # noqa
import data_engine as de


class T(unittest.TestCase):
    def test_synthetic_deterministic_and_labeled(self):
        a, b = de.generate_synthetic(200, 5), de.generate_synthetic(200, 5)
        pd.testing.assert_frame_equal(a, b)
        self.assertEqual(set(a.data_origin), {"SYNTHETIC"}); self.assertEqual(set(a.label), {"normal", "dos", "port_scan", "brute_force", "botnet"})
        self.assertNotIn("exfiltration", set(a.label))   # unseen class is excluded from training data by default

    def test_clean_handles_inf_dups_missing(self):
        df = de.generate_synthetic(50, 1); df.loc[0, "pkt_rate"] = np.inf; df = pd.concat([df, df.iloc[[3]]])
        out, rep = de.clean(df)
        self.assertEqual(rep["duplicates_dropped"], 1); self.assertTrue(np.isfinite(out[de.FEATURES].fillna(0).to_numpy()).all())

    def test_cicids_style_mapping(self):
        raw = pd.DataFrame({" Flow Duration": [2_000_000, 500_000], " Total Fwd Packets": [4, 2], " Total Backward Packets": [3, 0],
                            "Total Length of Fwd Packets": [400, 120], "Total Length of Bwd Packets": [300, 0], " SYN Flag Count": [1, 2],
                            " ACK Flag Count": [1, 0], " Destination Port": [80, 22], " Protocol": [6, 6], " Label": ["BENIGN", "PortScan"]})
        df, rep = de.load_csv(io.StringIO(raw.to_csv(index=False)))
        self.assertEqual(list(df.label), ["normal", "malicious"]); self.assertAlmostEqual(df.duration.iloc[0], 2.0)
        self.assertEqual(df.total_packets.iloc[0], 7); self.assertTrue(df.mean_pkt_len.isna().all())  # unmapped stays NaN, not invented

    def test_unusable_csv_rejected_with_message(self):
        with self.assertRaises(ValueError): de.load_csv(io.StringIO("a,b,label\n1,2,x\n"))

    def test_split_is_stratified_and_leak_free(self):
        tr, va, te = de.split_data(de.clean(de.generate_synthetic(600, 2))[0])
        keys = lambda d: set(map(tuple, d[de.FEATURES].round(6).to_numpy()))
        self.assertFalse(keys(tr) & keys(te)); self.assertFalse(keys(tr) & keys(va)); self.assertFalse(keys(va) & keys(te))
        self.assertEqual(set(te.label), {"normal", "dos", "port_scan", "brute_force", "botnet"})


if __name__ == "__main__": unittest.main()
