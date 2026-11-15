"""Model training, evaluation and inference for tabular flow classification.

CLI:  python model_engine.py --train --dataset datasets/synthetic_flows.csv [--target-fpr 0.02] [--smote]
      python model_engine.py --info
All reported metrics are measured on a held-out test split. Nothing is hard-coded.
"""
from __future__ import annotations
import argparse, hashlib, json, logging, time
from pathlib import Path
from typing import Any
import joblib, numpy as np, pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, classification_report, confusion_matrix, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from config import settings
from data_engine import FEATURES, clean, load_csv, split_data

log = logging.getLogger(__name__)
def severity(cls: str) -> float:
    """Per-category severity weight used ONLY for the risk score (a different quantity from the model probability)."""
    c = cls.lower()
    if c == "normal": return 0.0
    if any(k in c for k in ("dos", "bot", "heartbleed", "backdoor", "shellcode", "worm", "exfil")): return 1.0
    if any(k in c for k in ("brute", "web", "exploit", "infiltr")): return 0.9
    if any(k in c for k in ("scan", "recon", "fuzz", "analysis")): return 0.6
    return 0.8


def profile_dir(profile: str) -> Path: return Path(settings.model_dir) / profile
def active_profile() -> str:
    f = Path(settings.model_dir) / "active_profile.txt"
    return f.read_text().strip() if f.exists() else "synthetic"
def set_active_profile(p: str) -> None:
    Path(settings.model_dir).mkdir(parents=True, exist_ok=True); (Path(settings.model_dir) / "active_profile.txt").write_text(p)
def effective_threshold(meta_thr: float) -> float:
    return float(settings.threshold_override) if getattr(settings, "threshold_override", None) else float(meta_thr)
LIMITATIONS = ("Metrics describe the held-out split of the supplied dataset only. Dataset shift, new attack types and "
               "encrypted traffic can degrade real-world performance. Probabilities are uncalibrated model scores.")


def _candidates(seed: int) -> dict[str, list[Pipeline]]:
    imp = lambda: SimpleImputer(strategy="median")
    out: dict[str, list[Pipeline]] = {"RandomForest": [], "ExtraTrees": [], "HistGradientBoosting": [], "LogisticRegression": []}
    for d in (None, 14):
        out["RandomForest"].append(Pipeline([("imp", imp()), ("clf", RandomForestClassifier(
            n_estimators=150, max_depth=d, class_weight="balanced_subsample", random_state=seed, n_jobs=-1))]))
        out["ExtraTrees"].append(Pipeline([("imp", imp()), ("clf", ExtraTreesClassifier(
            n_estimators=150, max_depth=d, class_weight="balanced_subsample", random_state=seed, n_jobs=-1))]))
    for lr in (0.05, 0.15):
        out["HistGradientBoosting"].append(Pipeline([("imp", imp()), ("clf", HistGradientBoostingClassifier(
            learning_rate=lr, max_iter=150, class_weight="balanced", random_state=seed))]))
    out["LogisticRegression"].append(Pipeline([("imp", imp()), ("sc", StandardScaler()), ("clf", LogisticRegression(
        max_iter=1000, class_weight="balanced", random_state=seed))]))
    return out


def _p_nonnormal(model, X: pd.DataFrame) -> np.ndarray:
    classes = list(model.classes_)
    return 1.0 - model.predict_proba(X)[:, classes.index("normal")]


def _fpr_fnr(y_true_nonnormal: np.ndarray, p: np.ndarray, thr: float) -> tuple[float, float]:
    pred = p >= thr
    neg, pos = ~y_true_nonnormal, y_true_nonnormal
    fpr = float((pred & neg).sum() / max(neg.sum(), 1)); fnr = float((~pred & pos).sum() / max(pos.sum(), 1))
    return fpr, fnr


def _calibrate_threshold(y_nn: np.ndarray, p: np.ndarray, target_fpr: float) -> float:
    """Lowest threshold (=highest recall) whose validation FPR <= target_fpr."""
    for thr in np.round(np.arange(0.05, 0.96, 0.01), 2):
        if _fpr_fnr(y_nn, p, float(thr))[0] <= target_fpr:
            return float(thr)
    return 0.95


def train(df: pd.DataFrame, seed: int = 42, target_fpr: float = 0.02, use_smote: bool = False, provenance: dict | None = None,
          out_dir: str | None = None, profile: str | None = None, test_size: float = 0.2, features: list[str] | None = None) -> dict[str, Any]:
    out = Path(out_dir) if out_dir else profile_dir(profile or "synthetic"); out.mkdir(parents=True, exist_ok=True)
    df, clean_rep = clean(df)
    FEATS = features or [f for f in FEATURES if df[f].notna().mean() >= 0.5]      # per-profile feature list (never invented)
    if len(FEATS) < 6: raise ValueError(f"Only {len(FEATS)} usable features: {FEATS}")
    if "normal" not in set(df["label"]) or df["label"].nunique() < 2:
        raise ValueError("Training needs the label 'normal' plus at least one other class.")
    tr, va, te = split_data(df, seed, test=test_size)
    Xtr, ytr, Xva, yva, Xte, yte = tr[FEATS], tr["label"], va[FEATS], va["label"], te[FEATS], te["label"]
    smote_note = "not used"
    if use_smote:
        try:
            from imblearn.over_sampling import SMOTE  # noqa
            smote_note = "applied to the TRAIN split only, after imputation"
        except ImportError:
            use_smote = False; smote_note = "requested but imbalanced-learn not installed; class_weight used instead"

    def fit(pipe: Pipeline) -> Pipeline:
        if not use_smote:
            return pipe.fit(Xtr, ytr)
        from imblearn.over_sampling import SMOTE
        pre = Pipeline(pipe.steps[:-1]).fit(Xtr, ytr)
        Xr, yr = SMOTE(random_state=seed, k_neighbors=max(1, min(5, int(ytr.value_counts().min()) - 1))).fit_resample(pre.transform(Xtr), ytr)
        clf = pipe.steps[-1][1].fit(Xr, yr)
        return Pipeline([*pipe.steps[:-1], ("clf", clf)])

    table, best, best_key, fam_best = [], None, None, {}
    yva_nn = (yva != "normal").to_numpy()
    for fam, variants in _candidates(seed).items():
        for i, pipe in enumerate(variants):
            t0 = time.time(); m = fit(pipe); p = _p_nonnormal(m, Xva)
            thr = _calibrate_threshold(yva_nn, p, target_fpr)
            fpr, fnr = _fpr_fnr(yva_nn, p, thr)
            rep = classification_report(yva, m.predict(Xva), output_dict=True, zero_division=0)
            row = {"model": fam, "variant": i, "val_macro_f1": round(rep["macro avg"]["f1-score"], 4), "val_fpr_at_threshold": round(fpr, 4),
                   "val_fnr_at_threshold": round(fnr, 4), "threshold": thr, "fit_seconds": round(time.time() - t0, 2)}
            table.append(row)
            key = (fpr <= target_fpr, -fnr, row["val_macro_f1"])  # prefer meeting FPR target, then low FNR, then macro-F1
            if fam not in fam_best or key > fam_best[fam][0]: fam_best[fam] = (key, m, row)
            if best_key is None or key > best_key: best, best_key, best_row = m, key, row
    thr = best_row["threshold"]

    # ---- held-out test evaluation (never used for selection)
    p_te = _p_nonnormal(best, Xte); yte_nn = (yte != "normal").to_numpy()
    classes = list(best.classes_)
    fpr, fnr = _fpr_fnr(yte_nn, p_te, thr)
    adj = np.where(p_te >= thr, [classes[int(np.argmax(r))] if classes[int(np.argmax(r))] != "normal" else
                                 sorted([(r[j], classes[j]) for j in range(len(classes)) if classes[j] != "normal"])[-1][1]
                                 for r in best.predict_proba(Xte)], "normal")
    metrics: dict[str, Any] = {
        "per_class": classification_report(yte, adj, output_dict=True, zero_division=0),
        "labels": classes, "confusion_matrix": confusion_matrix(yte, adj, labels=classes).tolist(),
        "binary_at_threshold": {"threshold": thr, "false_positive_rate": fpr, "false_negative_rate": fnr},
        "threshold_comparison": [{"threshold": float(t), **dict(zip(("fpr", "fnr"), _fpr_fnr(yte_nn, p_te, float(t))))}
                                 for t in (0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8)],
        "test_rows": len(te),
    }
    if yte_nn.any() and (~yte_nn).any():
        metrics["roc_auc_nonnormal"] = float(roc_auc_score(yte_nn, p_te)); metrics["pr_auc_nonnormal"] = float(average_precision_score(yte_nn, p_te))
    med = Xtr.median()
    iso = IsolationForest(n_estimators=150, random_state=seed).fit(Xtr[ytr == "normal"].fillna(med))
    nsc = -iso.score_samples(Xtr[ytr == "normal"].fillna(med)); if_norm = [float(np.percentile(nsc, 5)), float(np.percentile(nsc, 95))]
    if yte_nn.any() and (~yte_nn).any():
        metrics["isolation_forest_roc_auc_nonnormal"] = float(roc_auc_score(yte_nn, -iso.score_samples(Xte.fillna(med))))
    fam_meta = {}
    for fam, (_k, m, row) in fam_best.items():
        pt = _p_nonnormal(m, Xte); f_, n_ = _fpr_fnr(yte_nn, pt, row["threshold"])
        fam_meta[fam] = {**row, "test_fpr": f_, "test_fnr": n_, "test_roc_auc": float(roc_auc_score(yte_nn, pt)) if yte_nn.any() and (~yte_nn).any() else None}
        joblib.dump(m, out / f"family_{fam}.joblib")
    joblib.dump({"iso": iso, "median": med.to_dict()}, out / "iso.joblib")

    # ---- explanation baseline + importances
    normals = Xtr[ytr == "normal"]
    clf = best.steps[-1][1]
    imp = getattr(clf, "feature_importances_", None)
    if imp is None and hasattr(clf, "coef_"): imp = np.abs(clf.coef_).mean(axis=0)
    if imp is None:  # HistGradientBoosting has no impurity importances; use a model-agnostic permutation proxy on val
        from sklearn.inspection import permutation_importance
        imp = permutation_importance(best, Xva, yva, n_repeats=3, random_state=seed).importances_mean
    imp = np.clip(np.asarray(imp, dtype=float), 0, None); imp = imp / (imp.sum() or 1)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    sig = hashlib.sha256(pd.util.hash_pandas_object(df[FEATS], index=False).values.tobytes()).hexdigest()[:8]
    meta = {"model_version": f"{best_row['model']}-{stamp}-{sig}", "algorithm": best_row["model"], "trained_at": stamp, "profile": profile or out.name, "features": FEATS, "families": fam_meta, "active_family": best_row["model"], "if_norm": if_norm, "test_size": test_size,
            "classes": classes, "threshold": thr, "target_fpr": target_fpr, "uncertain_low": round(thr * 0.5, 4),  # uncertain band = [thr/2, thr)
            "candidates": table, "selected": best_row, "metrics": metrics, "cleaning": clean_rep, "smote": smote_note,
            "feature_importance": dict(zip(FEATS, map(float, imp))),
            "normal_baseline": {"mean": normals.mean().fillna(0).to_dict(), "std": normals.std().fillna(1).replace(0, 1).to_dict()},
            "data_origin": sorted(set(df.get("data_origin", pd.Series(["UNKNOWN"])))), "provenance": provenance or {},
            "split_sizes": {"train": len(tr), "val": len(va), "test": len(te)}, "probability_calibrated": False, "limitations": LIMITATIONS}
    joblib.dump(best, out / "model.joblib"); (out / "meta.json").write_text(json.dumps(meta, indent=2))
    log.info("model trained: %s", meta["model_version"])
    return meta


class ModelEngine:
    """Loads a profile's artifacts and serves predictions. Never fabricates output when no model is trained."""
    def __init__(self, model_dir: str | None = None, profile: str | None = None):
        self.fixed_dir = Path(model_dir) if model_dir else None
        self.profile = profile or ("custom" if model_dir else active_profile())
        self.dir = self.fixed_dir or profile_dir(self.profile)
        self.model = None; self.iso = None; self.meta: dict[str, Any] = {}; self.family = ""; self.threshold = 0.5
        self.load()

    @property
    def ready(self) -> bool: return self.model is not None

    def load(self, family: str | None = None) -> bool:
        try:
            self.meta = json.loads((self.dir / "meta.json").read_text()); self.family = family or self.meta.get("active_family", "")
            fam_file = self.dir / f"family_{self.family}.joblib"
            self.model = joblib.load(fam_file if fam_file.exists() else self.dir / "model.joblib")
            self.threshold = float((self.meta.get("families", {}).get(self.family) or {}).get("threshold", self.meta["threshold"]))
            try: self.iso = joblib.load(self.dir / "iso.joblib")
            except Exception: self.iso = None
            return True
        except Exception as e:  # missing or corrupt artifacts
            log.warning("model artifacts unavailable (%s): %s", self.dir, type(e).__name__); self.model, self.iso, self.meta = None, None, {}; return False

    def switch_profile(self, profile: str) -> bool:
        self.fixed_dir = None; self.profile = profile; self.dir = profile_dir(profile); return self.load()

    def set_family(self, family: str) -> bool:
        if family not in self.meta.get("families", {}): return False
        return self.load(family)

    @property
    def thr(self) -> float: return effective_threshold(self.threshold)

    def info(self) -> dict[str, Any]:
        if not self.ready:
            return {"status": "MODEL NOT TRAINED", "profile": self.profile, "howto": "Settings > Train model, or: python model_engine.py --train --dataset datasets/synthetic_flows.csv --profile synthetic"}
        keys = ("model_version", "algorithm", "trained_at", "profile", "threshold", "target_fpr", "classes", "candidates", "selected", "metrics", "cleaning", "smote", "data_origin",
                "split_sizes", "probability_calibrated", "limitations", "feature_importance", "features", "families", "provenance", "test_size")
        return {"status": "READY", **{k: self.meta.get(k) for k in keys}, "active_family": self.family, "active_threshold": self.thr}

    def compat(self, columns: list[str]) -> dict[str, Any]:
        feats = self.meta.get("features", []); miss = [f for f in feats if f not in columns]
        return {"model_features": feats, "missing": miss, "compatible": self.ready and len(miss) <= len(feats) // 2}

    def predict_many(self, flows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not self.ready: return [{"status": "MODEL_NOT_TRAINED", "message": "MODEL NOT TRAINED"} for _ in flows]
        feats = self.meta["features"]; rows, issues = [], []
        for f in flows:
            miss = [k for k in feats if k not in f or f[k] is None or (isinstance(f[k], float) and np.isnan(f[k]))]
            extra = [k for k in f if k not in FEATURES and k not in ("src_ip", "dst_ip", "sport", "ts", "start_ts", "end_ts", "proto", "data_origin", "label", "caplen", "length")]
            try: rows.append([float(f[k]) if k not in miss else np.nan for k in feats]); bad = None
            except (TypeError, ValueError): rows.append([np.nan] * len(feats)); bad = "non-numeric feature value"
            issues.append((miss, extra, bad))
        X = pd.DataFrame(rows, columns=feats).replace([np.inf, -np.inf], np.nan)
        probs = self.model.predict_proba(X); classes = list(self.model.classes_); ni = classes.index("normal")
        thr = self.thr; lo_u = thr * 0.5; base = self.meta["normal_baseline"]; imp = self.meta["feature_importance"]
        ifn = [None] * len(flows)
        if self.iso is not None:
            lo, hi = self.meta.get("if_norm", [0, 1]); raw = -self.iso["iso"].score_samples(X.fillna(pd.Series(self.iso["median"])))
            ifn = [float(np.clip((v - lo) / max(hi - lo, 1e-9) * 0.5 + 0.0, 0, 1)) for v in raw]   # 0.5 ~ the 95th percentile of normal training flows
        sev = [severity(c) for c in classes]; out = []
        for i, (miss, extra, bad) in enumerate(issues):
            if bad or len(miss) > len(feats) // 2:
                out.append({"status": "INSUFFICIENT_FEATURES", "message": bad or f"{len(miss)} of {len(feats)} features missing", "missing_features": miss}); continue
            p = probs[i]; pnn = float(1 - p[ni])
            nn = sorted([(p[j], classes[j]) for j in range(len(classes)) if j != ni], reverse=True)
            cat = "normal" if pnn < thr else nn[0][1]
            anom = ifn[i] is not None and ifn[i] >= settings.anomaly_threshold and pnn < thr      # unseen-pattern anomaly the supervised model calls normal
            if anom: cat = "anomaly"
            risk = float(sum(p[j] * sev[j] for j in range(len(classes))))
            z = {k: (None if np.isnan(X.iloc[i][k]) else float((X.iloc[i][k] - base["mean"][k]) / base["std"][k])) for k in feats}
            contrib = sorted(feats, key=lambda k: -(imp[k] * abs(z[k] or 0.0)))[:5]
            out.append({"status": "OK", "category": cat, "likely_class": nn[0][1], "p_nonnormal": pnn, "risk_score": risk, "threshold": thr, "if_score": ifn[i],
                        "class_probabilities": {classes[j]: float(p[j]) for j in range(len(classes))}, "requires_validation": pnn >= lo_u or anom, "uncertain": (lo_u <= pnn < thr) or anom, "anomaly": anom,
                        "model_version": self.meta["model_version"], "model_family": self.family, "profile": self.profile, "probability_calibrated": False,
                        "explanation": [{"feature": k, "value": None if np.isnan(X.iloc[i][k]) else float(X.iloc[i][k]), "normal_mean": float(base["mean"][k]), "z": z[k], "weight": float(imp[k])} for k in contrib],
                        "missing_features": miss, "unexpected_fields": extra})
        return out

    def predict(self, flow: dict[str, Any]) -> dict[str, Any]: return self.predict_many([flow])[0]

    def compare(self, flow: dict[str, Any]) -> list[dict[str, Any]]:
        """Score ONE flow with every trained candidate family (real per-model probabilities, each at its own calibrated threshold)."""
        if not self.ready: return []
        feats = self.meta["features"]; X = pd.DataFrame([[float(flow.get(k)) if flow.get(k) is not None else np.nan for k in feats]], columns=feats)
        res = []
        for fam, fm in self.meta.get("families", {}).items():
            try:
                m = joblib.load(self.dir / f"family_{fam}.joblib"); p = float(_p_nonnormal(m, X)[0])
                res.append({"family": fam, "p_nonnormal": p, "threshold": fm["threshold"], "flagged": p >= fm["threshold"], "val_macro_f1": fm["val_macro_f1"], "test_fpr": fm.get("test_fpr"), "test_fnr": fm.get("test_fnr")})
            except Exception: continue
        return res


def list_profiles() -> list[dict[str, Any]]:
    out = []
    base = Path(settings.model_dir)
    for name in ("synthetic", "cicids2017", "unsw-nb15"):
        mf = base / name / "meta.json"
        if mf.exists():
            m = json.loads(mf.read_text()); out.append({"profile": name, "status": "READY", "model_version": m["model_version"], "algorithm": m["algorithm"], "data_origin": m.get("data_origin"), "trained_at": m["trained_at"]})
        else: out.append({"profile": name, "status": "MODEL NOT TRAINED"})
    return out


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    ap = argparse.ArgumentParser(); ap.add_argument("--train", action="store_true"); ap.add_argument("--info", action="store_true")
    ap.add_argument("--dataset", help="CSV file or directory of CSVs"); ap.add_argument("--profile", default="synthetic", choices=["synthetic", "cicids2017", "unsw-nb15", "custom"])
    ap.add_argument("--seed", type=int, default=42); ap.add_argument("--target-fpr", type=float, default=0.02); ap.add_argument("--test-size", type=float, default=0.2)
    ap.add_argument("--max-rows", type=int, default=300_000); ap.add_argument("--smote", action="store_true"); a = ap.parse_args()
    if a.train:
        from data_engine import generate_synthetic
        if a.dataset in (None, "synthetic"):
            if a.profile != "synthetic": ap.error("--dataset is required for a benchmark profile")
            df, prov = generate_synthetic(6000, a.seed), {"origin": "SYNTHETIC", "seed": a.seed}
        elif a.profile in ("cicids2017", "unsw-nb15"):
            from datasets.dataset_adapters import load_benchmark
            df, rep = load_benchmark(a.dataset, a.profile, a.max_rows, a.seed); prov = rep["provenance"]
        else:
            df = pd.read_csv(a.dataset); prov = {"origin": "canonical CSV", "file": a.dataset}
        m = train(df, a.seed, a.target_fpr, a.smote, prov, profile=a.profile, test_size=a.test_size); set_active_profile(a.profile)
        print(json.dumps({k: m[k] for k in ("model_version", "profile", "threshold", "selected", "split_sizes", "features")}, indent=2))
        print("held-out test:", json.dumps(m["metrics"]["binary_at_threshold"]))
    else: print(json.dumps(ModelEngine().info(), indent=2)[:3500])
