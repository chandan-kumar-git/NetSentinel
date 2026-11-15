"""Dataset adapters: one per benchmark, each with its own documented column mapping, unit handling and label taxonomy.
Datasets are NOT bundled (licences). Download them yourself from the official pages and put the CSV files in datasets/.
  CIC-IDS2017  https://www.unb.ca/cic/datasets/ids-2017.html          (flow CSVs, 'MachineLearningCVE' or 'TrafficLabelling')
  UNSW-NB15    https://research.unsw.edu.au/projects/unsw-nb15-dataset (UNSW-NB15_training-set.csv / testing-set.csv)
An adapter never invents columns: features it cannot map stay NaN and are excluded from that profile's feature list when coverage is low."""
from __future__ import annotations
import glob, hashlib, os, re
from pathlib import Path
from typing import Any
import numpy as np
import pandas as pd

FEATURES = ["duration", "total_packets", "total_bytes", "fwd_packets", "bwd_packets", "mean_pkt_len", "pkt_rate", "byte_rate", "mean_iat",
            "syn_count", "fin_count", "rst_count", "psh_count", "ack_count", "dst_port", "protocol_num"]
PROTO_NUM = {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58}
MIN_COVERAGE = 0.5   # a canonical feature is used for a profile only if >=50% of its values are present


def _norm(c: Any) -> str: return re.sub(r"\s+", " ", str(c).strip().lower())


class Adapter:
    name = "generic"; official_url = ""; note = ""
    signature: set[str] = set()      # lower-case column names whose presence identifies the dataset

    def detect(self, cols: list[str]) -> float:
        c = {_norm(x) for x in cols}; return len(self.signature & c) / max(len(self.signature), 1)

    def label_map(self, raw: str) -> str: raise NotImplementedError
    def map_features(self, d: pd.DataFrame) -> pd.DataFrame: raise NotImplementedError
    def label_column(self, d: pd.DataFrame) -> pd.Series: raise NotImplementedError

    def to_canonical(self, raw: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, Any]]:
        d = raw.copy(); d.columns = [_norm(c) for c in d.columns]
        out = self.map_features(d)
        for f in FEATURES:
            if f not in out: out[f] = np.nan
        dur = out["duration"].clip(lower=1e-6)
        if out["pkt_rate"].isna().all(): out["pkt_rate"] = out["total_packets"] / dur
        if out["byte_rate"].isna().all(): out["byte_rate"] = out["total_bytes"] / dur
        out = out[FEATURES].replace([np.inf, -np.inf], np.nan).astype(float)
        out["label"] = self.label_column(d).map(self.label_map)
        out["data_origin"] = f"ORGANIC:{self.name}"
        cov = {f: float(out[f].notna().mean()) for f in FEATURES}
        rep = {"adapter": self.name, "official_url": self.official_url, "note": self.note, "rows": len(out), "feature_coverage": cov,
               "usable_features": [f for f in FEATURES if cov[f] >= MIN_COVERAGE], "unusable_features": [f for f in FEATURES if cov[f] < MIN_COVERAGE]}
        return out, rep


def _num(d: pd.DataFrame, col: str) -> pd.Series:
    return pd.to_numeric(d[col], errors="coerce") if col in d else pd.Series(np.nan, index=d.index)


class CICIDS2017(Adapter):
    name = "cicids2017"; official_url = "https://www.unb.ca/cic/datasets/ids-2017.html"
    note = "Flow Duration and Flow IAT Mean are microseconds in the source and converted to seconds. The MachineLearningCVE CSVs have no Protocol column."
    signature = {"flow duration", "total fwd packets", "total backward packets", "flow iat mean", "syn flag count", "destination port", "label"}

    def label_column(self, d): return d["label"]

    def label_map(self, raw: str) -> str:
        s = re.sub(r"[^a-z0-9 ]+", " ", str(raw).lower()).strip()
        if s in ("benign", "normal"): return "normal"
        if "ddos" in s or "dos" in s: return "dos"
        if "portscan" in s or "port scan" in s: return "port_scan"
        if "patator" in s or ("brute force" in s and "web" not in s): return "brute_force"
        if s.startswith("bot"): return "botnet"
        if "web attack" in s or "sql" in s or "xss" in s: return "web_attack"
        if "infiltration" in s: return "infiltration"
        if "heartbleed" in s: return "heartbleed"
        return re.sub(r"\s+", "_", s)

    def map_features(self, d):
        o = pd.DataFrame(index=d.index)
        o["duration"] = _num(d, "flow duration") / 1e6
        o["fwd_packets"], o["bwd_packets"] = _num(d, "total fwd packets"), _num(d, "total backward packets")
        o["total_packets"] = o["fwd_packets"] + o["bwd_packets"]
        o["total_bytes"] = _num(d, "total length of fwd packets") + _num(d, "total length of bwd packets")
        o["mean_pkt_len"] = _num(d, "packet length mean") if "packet length mean" in d else _num(d, "average packet size")
        o["mean_iat"] = _num(d, "flow iat mean") / 1e6
        for f, c in (("syn_count", "syn flag count"), ("fin_count", "fin flag count"), ("rst_count", "rst flag count"), ("psh_count", "psh flag count"), ("ack_count", "ack flag count")):
            o[f] = _num(d, c)
        o["dst_port"] = _num(d, "destination port"); o["protocol_num"] = _num(d, "protocol")
        o["pkt_rate"], o["byte_rate"] = np.nan, np.nan
        return o


class UNSWNB15(Adapter):
    name = "unsw-nb15"; official_url = "https://research.unsw.edu.au/projects/unsw-nb15-dataset"
    note = "The training/testing CSV partitions contain no ports and no TCP flag counts, so those features are unavailable (NaN) for this profile. `dur` is seconds; `sinpkt` is milliseconds."
    signature = {"dur", "spkts", "dpkts", "sbytes", "dbytes", "proto", "attack_cat"}

    def label_column(self, d):
        if "attack_cat" in d:
            cat = d["attack_cat"].astype(str).str.strip()
            if "label" in d: cat = cat.where(~((cat.str.lower().isin(["", "nan", "-"])) & (pd.to_numeric(d["label"], errors="coerce") == 1)), "attack")
            return cat
        return d["label"].map(lambda v: "normal" if str(v) in ("0", "0.0") else "attack")

    def label_map(self, raw: str) -> str:
        s = str(raw).strip().lower()
        return "normal" if s in ("normal", "", "nan", "-", "none") else re.sub(r"\s+", "_", s)

    def map_features(self, d):
        o = pd.DataFrame(index=d.index)
        o["duration"] = _num(d, "dur"); o["fwd_packets"], o["bwd_packets"] = _num(d, "spkts"), _num(d, "dpkts")
        o["total_packets"] = o["fwd_packets"] + o["bwd_packets"]; o["total_bytes"] = _num(d, "sbytes") + _num(d, "dbytes")
        o["mean_pkt_len"] = o["total_bytes"] / o["total_packets"].replace(0, np.nan); o["mean_iat"] = _num(d, "sinpkt") / 1000.0
        p = d["proto"].astype(str).str.lower() if "proto" in d else pd.Series("", index=d.index)
        o["protocol_num"] = p.map(PROTO_NUM)
        o["pkt_rate"], o["byte_rate"] = np.nan, np.nan
        return o


ADAPTERS: dict[str, Adapter] = {"cicids2017": CICIDS2017(), "unsw-nb15": UNSWNB15()}


def detect_adapter(cols: list[str]) -> Adapter | None:
    best = max(ADAPTERS.values(), key=lambda a: a.detect(cols)); return best if best.detect(cols) >= 0.7 else None


def csv_files(path: str | Path) -> list[Path]:
    p = Path(path)
    return sorted(Path(x) for x in glob.glob(str(p / "*.csv"))) if p.is_dir() else [p]


def load_benchmark(path: str | Path, adapter: str | None = None, max_rows: int | None = 300_000, seed: int = 42) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load one CSV or every CSV in a directory with ONE adapter (files of different schemas are rejected, never merged)."""
    files, frames, ad = csv_files(path), [], None
    if not files or not all(f.is_file() for f in files): raise FileNotFoundError(f"No CSV found at {path}. See datasets/README.md for download instructions.")
    for f in files:
        raw = pd.read_csv(f, low_memory=False, encoding_errors="replace")
        a = ADAPTERS[adapter] if adapter else detect_adapter(list(raw.columns))
        if a is None: raise ValueError(f"{f.name}: columns do not match CICIDS2017 or UNSW-NB15 (pass adapter= or use the generic CSV path).")
        if ad is not None and a.name != ad.name: raise ValueError("Directory mixes datasets with different schemas; refusing to merge.")
        ad = a; d, rep = a.to_canonical(raw); d["source_file"] = f.name; frames.append(d)
    df = pd.concat(frames, ignore_index=True)
    total = len(df)
    if max_rows and total > max_rows:       # sampling is recorded in provenance; it happens BEFORE the train/val/test split
        df = df.sample(n=max_rows, random_state=seed).reset_index(drop=True)
    rep["rows_total_in_files"], rep["rows_used"], rep["files"] = total, len(df), [f.name for f in files]
    rep["class_counts"] = df["label"].value_counts().to_dict()
    rep["provenance"] = {"origin": f"ORGANIC:{ad.name}", "files": rep["files"], "rows_in_files": total, "rows_sampled": len(df), "adapter_note": ad.note,
                         "sha256_of_first_file": hashlib.sha256(files[0].read_bytes()[:1_000_000]).hexdigest()}
    return df, rep


def dataset_info(datasets_dir: str | Path) -> dict[str, Any]:
    out = {}
    for k, a in ADAPTERS.items():
        out[k] = {"official_url": a.official_url, "note": a.note, "files_found": [], "status": "NOT PROVIDED"}
    for f in sorted(Path(datasets_dir).rglob("*.csv")):
        try: cols = list(pd.read_csv(f, nrows=0).columns)
        except Exception: continue
        a = detect_adapter(cols)
        if a: out[a.name]["files_found"].append(str(f.relative_to(datasets_dir))); out[a.name]["status"] = "FILES FOUND"
    return out
