"""python -m datasets.generate_synthetic_data [--n 5000] [--seed 42] [--out datasets/synthetic_flows.csv]
Writes labeled SYNTHETIC flow-feature records. No packets are generated or sent."""
import argparse, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from data_engine import generate_synthetic

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5000); ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default=str(Path(__file__).parent / "synthetic_flows.csv"))
    a = ap.parse_args()
    df = generate_synthetic(a.n, a.seed)
    df.to_csv(a.out, index=False)
    print(f"Wrote {len(df)} SYNTHETIC records to {a.out}\n{df['label'].value_counts().to_string()}")
