"""Hybrid data pipeline: synthetic flows, labeled CSV (CICIDS / UNSW-NB15 style) ingestion, cleaning, leakage-safe splitting.

Synthetic data is *statistical flow records only* - no attack traffic is ever generated or transmitted.
"""
from __future__ import annotations
import hashlib, logging
from typing import Any
import numpy as np
import pandas as pd

log = logging.getLogger(__name__)

FEATURES: list[str] = ["duration", "total_packets", "total_bytes", "fwd_packets", "bwd_packets", "mean_pkt_len", "pkt_rate",
                       "byte_rate", "mean_iat", "syn_count", "fin_count", "rst_count", "psh_count", "ack_count", "dst_port", "protocol_num"]
PROTO_NUM = {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58}
MIN_FEATURE_COVERAGE = 8  # a CSV must map at least this many canonical features

# canonical name -> candidate source column names (lower-case, stripped)
ALIASES: dict[str, list[str]] = {
    "duration": ["duration", "flow duration", "dur"],
    "fwd_packets": ["total fwd packets", "tot fwd pkts", "spkts", "fwd_packets"],
    "bwd_packets": ["total backward packets", "tot bwd pkts", "dpkts", "bwd_packets"],
    "fwd_bytes": ["total length of fwd packets", "totlen fwd pkts", "sbytes"],
    "bwd_bytes": ["total length of bwd packets", "totlen bwd pkts", "dbytes"],
    "total_packets": ["total_packets"], "total_bytes": ["total_bytes"],
    "mean_pkt_len": ["average packet size", "pkt len mean", "packet length mean", "mean_pkt_len"],
    "mean_iat": ["flow iat mean", "mean_iat", "sinpkt"],
    "syn_count": ["syn flag count", "syn_count"], "fin_count": ["fin flag count", "fin_count"],
    "rst_count": ["rst flag count", "rst_count"], "psh_count": ["psh flag count", "psh_count"],
    "ack_count": ["ack flag count", "ack_count"],
    "dst_port": ["destination port", "dst port", "dst_port", "dport"],
    "protocol_num": ["protocol", "proto", "protocol_num"],
    "label": ["label", "attack_cat", "class", "category"],
}
BENIGN_LABELS = {"benign", "normal", "0", "none", "-", "nan", ""}


# ----------------------------------------------------------------------------- synthetic
TRAIN_KINDS = ("normal", "dos", "port_scan", "brute_force", "botnet")
DEFAULT_MIX = {"normal": 0.62, "dos": 0.10, "port_scan": 0.10, "brute_force": 0.09, "botnet": 0.09, "exfiltration": 0.0}
PRETTY = {"dos": "SYN flood", "port_scan": "Port scan", "brute_force": "SSH brute force", "botnet": "Botnet beacon", "exfiltration": "Data exfiltration", "normal": "Normal"}


def pretty(cat: str) -> str:
    return PRETTY.get(cat, cat.replace("_", " ").title() if cat.islower() else cat)


def generate_synthetic(n: int = 3000, seed: int = 42, mix: dict[str, float] | None = None) -> pd.DataFrame:
    """Labeled synthetic *flow feature records* (statistics only, no packets). Deterministic per seed.
    `exfiltration` has weight 0 by default so it stays an UNSEEN class for training (used by the simulator)."""
    rng = np.random.default_rng(seed); mix = mix or DEFAULT_MIX
    kinds = [k for k, w in mix.items() if w > 0]
    counts = rng.multinomial(n, np.array([mix[k] for k in kinds]) / sum(mix[k] for k in kinds))
    ln = lambda m, s: float(rng.lognormal(m, s))

    def flow(kind: str) -> dict[str, Any]:
        syn, rst, fin, psh, ackf, proto = 1, int(rng.random() < 0.05), int(rng.random() < 0.6), 0.0, 0.0, int(rng.choice([6, 6, 6, 17]))
        if kind == "normal":
            pk = int(ln(3.0, 0.9)) + 2; dur = ln(0.8, 1.2) + 0.01; mpl = float(rng.normal(550, 220)); fwd = max(1, int(pk * rng.uniform(0.35, 0.6)))
            port = int(rng.choice([80, 443, 53, 22, 8080, 3306, 993])); psh, ackf = rng.uniform(0, .5), rng.uniform(.7, 1)
        elif kind == "dos":
            pk = int(ln(6.0, 0.8)) + 20; dur = ln(0.2, 0.8) + 0.05; mpl = float(rng.normal(60, 25)); syn = int(pk * rng.uniform(.6, 1)); rst = int(pk * rng.uniform(0, .1))
            fwd = max(1, int(pk * rng.uniform(.9, 1))); port = int(rng.choice([80, 443, 53, 22, 25])); fin = 0; proto = 6; psh, ackf = rng.uniform(0, .1), rng.uniform(0, .4)
        elif kind == "port_scan":
            pk = int(rng.integers(1, 4)); dur = ln(-3.0, 0.9) + 0.0005; mpl = float(rng.normal(52, 8)); syn = max(1, min(pk, 2)); rst = int(rng.random() < .6)
            fwd = max(1, pk - rst); port = int(rng.integers(1, 65535)); fin = 0; proto = 6; psh, ackf = 0, rng.uniform(0, .3)
        elif kind == "brute_force":
            pk = int(rng.integers(6, 26)); dur = float(rng.uniform(.5, 4)); mpl = float(rng.normal(150, 40)); fwd = max(1, int(pk * rng.uniform(.45, .6)))
            port = int(rng.choice([22, 22, 22, 21, 3389])); fin = 1; proto = 6; psh, ackf = rng.uniform(.3, .6), rng.uniform(.8, 1)
        elif kind == "botnet":
            pk = int(rng.integers(4, 9)); dur = float(rng.uniform(.2, 1.0)); mpl = float(rng.normal(115, 20)); fwd = max(1, int(pk * .5))
            port = int(rng.choice([4444, 6667, 8443, 1337, 9001])); fin = 1; proto = 6; psh, ackf = rng.uniform(.2, .4), rng.uniform(.8, 1)
        else:  # exfiltration (unseen): long, large, one-directional
            pk = int(rng.integers(200, 800)); dur = float(rng.uniform(20, 60)); mpl = float(rng.normal(1350, 60)); fwd = max(1, int(pk * rng.uniform(.9, .98)))
            port = int(rng.choice([443, 21, 22])); fin = 1; proto = 6; psh, ackf = rng.uniform(.1, .3), rng.uniform(.8, 1)
        mpl = max(20.0, mpl); tb = pk * mpl
        return dict(duration=dur, total_packets=pk, total_bytes=tb, fwd_packets=fwd, bwd_packets=max(pk - fwd, 0), mean_pkt_len=mpl, pkt_rate=pk / dur, byte_rate=tb / dur,
                    mean_iat=dur / max(pk - 1, 1), syn_count=syn, fin_count=fin, rst_count=rst, psh_count=int(pk * psh), ack_count=int(pk * ackf), dst_port=port, protocol_num=proto, label=kind)

    rows = [flow(k) for k, c in zip(kinds, counts) for _ in range(int(c))]
    df = pd.DataFrame(rows).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    df["data_origin"] = "SYNTHETIC"
    return df


# ----------------------------------------------------------------------------- CSV ingestion
def inspect_schema(df: pd.DataFrame) -> dict[str, Any]:
    """Report which canonical features can be mapped from the supplied columns."""
    cols = {c.strip().lower(): c for c in df.columns}
    mapping = {canon: next((cols[a] for a in al if a in cols), None) for canon, al in ALIASES.items()}
    derivable = {"total_packets": ("fwd_packets", "bwd_packets"), "total_bytes": ("fwd_bytes", "bwd_bytes")}
    mapped_features = [f for f in FEATURES if mapping.get(f) or (f in derivable and all(mapping.get(x) for x in derivable[f]))
                       or f in ("pkt_rate", "byte_rate")]
    return {"mapping": mapping, "n_rows": len(df), "n_cols": len(df.columns),
            "unmapped_columns": [c for c in df.columns if c not in mapping.values()][:50],
            "mapped_features": mapped_features, "has_label": mapping.get("label") is not None}


def normalize_label(v: Any, label_map: dict[str, str] | None = None) -> str:
    s = str(v).strip().lower()
    if label_map and s in label_map: return label_map[s]
    if s in ("suspicious", "malicious"): return s
    return "normal" if s in BENIGN_LABELS else "malicious"


def map_dataframe(raw: pd.DataFrame, duration_unit: str = "auto", label_map: dict[str, str] | None = None,
                  require_label: bool = True) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Map a vendor CSV onto canonical FEATURES. Missing features stay NaN (imputed later, *inside* the train pipeline)."""
    rep = inspect_schema(raw)
    if len(rep["mapped_features"]) < MIN_FEATURE_COVERAGE:
        raise ValueError(f"CSV maps only {len(rep['mapped_features'])} of {len(FEATURES)} features (need >= {MIN_FEATURE_COVERAGE}). "
                         f"Mapped: {rep['mapped_features']}. Add aliases in data_engine.ALIASES.")
    if require_label and not rep["has_label"]:
        raise ValueError("No label column found (looked for: label, attack_cat, class, category).")
    m = rep["mapping"]
    out = pd.DataFrame(index=raw.index)
    num = lambda col: pd.to_numeric(raw[col], errors="coerce") if col else pd.Series(np.nan, index=raw.index)
    for f in FEATURES:
        if f == "protocol_num" and m.get(f):
            s = raw[m[f]]
            conv = pd.to_numeric(s, errors="coerce")
            if conv.isna().mean() > 0.5:  # string protocol names (UNSW-NB15)
                conv = s.astype(str).str.lower().map(PROTO_NUM)
            out[f] = conv
        elif f == "total_packets" and not m.get(f): out[f] = num(m["fwd_packets"]) + num(m["bwd_packets"])
        elif f == "total_bytes" and not m.get(f): out[f] = num(m["fwd_bytes"]) + num(m["bwd_bytes"])
        elif f not in ("pkt_rate", "byte_rate"): out[f] = num(m.get(f))
    if m.get("fwd_packets") and "fwd_packets" not in out: out["fwd_packets"] = num(m["fwd_packets"])
    dur = out["duration"].copy()
    unit = duration_unit
    if unit == "auto":  # CICIDS stores microseconds; UNSW stores seconds. Heuristic only - override via argument.
        unit = "us" if (m.get("duration") or "").strip().lower() == "flow duration" else "s"
    if unit == "us": dur = dur / 1e6
    out["duration"] = dur
    safe = dur.clip(lower=1e-6)
    out["pkt_rate"] = out["total_packets"] / safe
    out["byte_rate"] = out["total_bytes"] / safe
    if out["mean_iat"].notna().any() and unit == "us" and m.get("mean_iat", "").strip().lower() == "flow iat mean":
        out["mean_iat"] = out["mean_iat"] / 1e6
    if m.get("label"):
        out["label"] = raw[m["label"]].map(lambda v: normalize_label(v, label_map))
    out["data_origin"] = "ORGANIC_CSV"
    rep["duration_unit_assumed"] = unit
    return out[FEATURES + (["label"] if "label" in out else []) + ["data_origin"]], rep


def clean(df: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, int]]:
    """Inf -> NaN, drop rows with all-NaN features, drop exact duplicates (BEFORE splitting so duplicates cannot leak)."""
    rep = {"rows_in": len(df)}
    d = df.copy()
    d[FEATURES] = d[FEATURES].replace([np.inf, -np.inf], np.nan).astype(float)
    rep["inf_values_replaced"] = int(np.isinf(df[FEATURES].to_numpy(dtype=float, na_value=np.nan)).sum())
    d = d.dropna(subset=FEATURES, how="all")
    before = len(d)
    d = d.drop_duplicates(subset=FEATURES + (["label"] if "label" in d else []))
    rep["duplicates_dropped"] = before - len(d)
    rep["rows_out"] = len(d)
    rep["missing_cells_remaining"] = int(d[FEATURES].isna().sum().sum())
    return d.reset_index(drop=True), rep


def split_data(df: pd.DataFrame, seed: int = 42, val: float = 0.2, test: float = 0.2):
    """Stratified train/validation/test split. Any resampling (SMOTE) or scaling must be fitted on train only."""
    from sklearn.model_selection import train_test_split
    strat = df["label"] if df["label"].value_counts().min() >= 3 else None
    trainval, te = train_test_split(df, test_size=test, random_state=seed, stratify=strat)
    strat2 = trainval["label"] if strat is not None and trainval["label"].value_counts().min() >= 2 else None
    tr, va = train_test_split(trainval, test_size=val / (1 - test), random_state=seed, stratify=strat2)
    return tr.reset_index(drop=True), va.reset_index(drop=True), te.reset_index(drop=True)


def load_csv(path_or_buf, **kw) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Read, map, clean and report. Raises ValueError with an actionable message if the CSV is unusable."""
    raw = pd.read_csv(path_or_buf, low_memory=False, **{k: v for k, v in kw.items() if k in ("nrows",)})
    raw.columns = [str(c).strip() for c in raw.columns]
    mapped, rep = map_dataframe(raw, **{k: v for k, v in kw.items() if k in ("duration_unit", "label_map", "require_label")})
    cleaned, crep = clean(mapped)
    rep["cleaning"] = crep
    rep["class_counts"] = cleaned["label"].value_counts().to_dict() if "label" in cleaned else {}
    rep["provenance"] = {"origin": "ORGANIC_CSV", "rows": len(cleaned),
                         "sha256_of_mapped_head": hashlib.sha256(cleaned.head(1000).to_csv(index=False).encode()).hexdigest()}
    return cleaned, rep


def flow_to_features(flow: dict[str, Any]) -> dict[str, float]:
    """Select canonical features from a flow dict; unknown keys ignored, missing -> NaN (reported by model_engine)."""
    return {f: flow.get(f, float("nan")) for f in FEATURES}
