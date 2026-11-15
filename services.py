"""Application services (no web-framework dependency, so they are unit-testable): simulator, upload jobs, evaluation, guard lab, settings, reports."""
from __future__ import annotations
import base64, collections, csv, hashlib, heapq, hmac, io, json, logging, os, random, re, secrets, tempfile, threading, time, uuid
from pathlib import Path
from typing import Any, Callable
import database as db
import threat_intel as ti
from capture_engine import CaptureEngine
from config import BASE_DIR, settings
from data_engine import FEATURES, generate_synthetic, pretty
from datasets.dataset_adapters import ADAPTERS, dataset_info, detect_adapter, load_benchmark
from datasets.make_demo_pcap import DEFECTS, demo, frame
from inspection_core import Pipeline
from model_engine import ModelEngine, list_profiles, set_active_profile, train as train_model
from packet_guard import GuardRunner, entry_for, inspect_packet
from pcap_analyzer import analyze_file

EXT = [f"192.0.2.{10 + i * 7}" for i in range(14)]           # TEST-NET-1 documentation addresses: never real hosts
CLIENTS = [f"10.0.0.{10 + i}" for i in range(40)]
SERVERS = ["10.0.1.10", "10.0.1.33", "10.0.1.25", "10.0.1.53"]
LAB = {"clean": ("Clean packet (no fault)", None), "ttl0": ("TTL is zero", "Header"), "land": ("Source equals destination", "Header"), "xmas": ("Xmas-scan TCP flags", "Header"),
       "null-scan": ("NULL-scan TCP flags", "Header"), "bad-ip-checksum": ("Wrong IP checksum", "Header"), "bad-tcp-checksum": ("Wrong TCP checksum", "Header"),
       "sqli": ("SQL injection in payload", "Payload"), "traversal": ("Path traversal in payload", "Payload"), "log4j": ("JNDI lookup in payload", "Payload"),
       "cmdinj": ("Shell command in payload", "Payload"), "trailer": ("Hidden bytes after the packet", "Tail"), "truncated": ("Packet cut short", "Tail")}


class Hub:
    """Shared application state."""
    def __init__(self):
        self.model = ModelEngine(); self.pipeline = Pipeline(self.model); self.capture = CaptureEngine(self.pipeline)
        self.jobs: dict[str, dict] = {}; self.pipeline.guard = GuardRunner(settings.guard_mode, settings.guard_checksums)


# ------------------------------------------------------------------ simulator (SYNTHETIC_SIMULATION only)
def simulate(hub: Hub, req: dict[str, Any]) -> dict[str, Any]:
    kind, n = req.get("kind", "normal"), int(req.get("n", 10)); seed = req.get("seed") if req.get("seed") is not None else random.randrange(1 << 30)
    sid = "sim-" + uuid.uuid4().hex[:8]; rng = random.Random(seed)
    if kind == "malformed":   # synthetic faulty frames through the real Packet Guard (they are never put on a network)
        out = []
        for _ in range(max(1, min(n, 20))):
            d = rng.choice(DEFECTS); src = rng.choice(["198.51.100.200", "203.0.113.77", "198.51.100.131"])
            raw = frame(src, rng.choice(SERVERS), rng.randint(1024, 60000), rng.choice([80, 8080]), 0x18, b"GET /a HTTP/1.1\r\n\r\n", defect=d)
            ok, ent = hub.pipeline.guard.check(raw, time.time())
            if ent: ent["truth"] = d; ent["lab"] = False; hub.pipeline.emit_guard(ent, "SYNTHETIC_SIMULATION", sid); out.append(ent)
        return {"session_id": sid, "label": "SYNTHETIC SIMULATION", "kind": kind, "guard_entries": out, "events": []}
    df = generate_synthetic(n, int(seed), {kind: 1.0}); attacker = req.get("src") or rng.choice(EXT); dst = req.get("dst") or rng.choice(SERVERS)
    t0, evs = time.time(), []
    for i, (_, r) in enumerate(df.iterrows()):
        f = {k: float(r[k]) for k in FEATURES}
        spread = kind in ("dos", "port_scan", "brute_force", "botnet", "exfiltration")
        f.update(src_ip=attacker if spread else rng.choice(CLIENTS), dst_ip=dst, sport=rng.randint(1024, 65000), start_ts=t0 + i * (1.0 if kind == "botnet" else 0.04), end_ts=t0 + i * 0.04 + f["duration"])
        if req.get("port") is not None: f["dst_port"] = float(req["port"])
        if req.get("proto"): f["protocol_num"] = 6.0 if req["proto"] == "TCP" else 17.0
        f["proto"] = "TCP" if f["protocol_num"] == 6 else "UDP" if f["protocol_num"] == 17 else "IP"
        evs.append(hub.pipeline.process(f, "SYNTHETIC_SIMULATION", session_id=sid, label=kind))
    ui = [e["ui"] for e in evs if e.get("ui")]
    return {"session_id": sid, "label": "SYNTHETIC SIMULATION", "kind": kind, "note": req.get("note"), "events": ui[-50:], "decisions": dict(collections.Counter(e["decision"] for e in evs))}


# ------------------------------------------------------------------ PCAP job
def run_pcap_job(hub: Hub, path: Path, label: str, job: dict, cancel: threading.Event, generated: bool = False) -> dict[str, Any]:
    jid, counts, top, tick = job["id"], collections.Counter(), [], [0]
    guard = GuardRunner(settings.guard_mode, settings.guard_checksums); persisted = [0]; t_min, t_max = [1e18], [0.0]

    def on_flows(fl: list[dict]) -> None:
        for e in hub.pipeline.process_batch(fl, "PCAP_ANALYSIS", session_id=jid):
            if e.get("duplicate"): continue
            counts[e["decision"]] += 1
            u = e.get("ui")
            if u:
                t_min[0] = min(t_min[0], e["detail"]["identity"]["start_ts"] or 1e18); t_max[0] = max(t_max[0], e["detail"]["identity"]["end_ts"] or 0)
                tick[0] += 1; heapq.heappush(top, (u["r"]["fused"], tick[0], u))
                if len(top) > 200: heapq.heappop(top)

    def on_guard(ent: dict) -> None:
        if persisted[0] < 300: hub.pipeline.emit_guard(ent, "PCAP_ANALYSIS", jid); persisted[0] += 1

    def prog(p: dict) -> None: job["progress"] = p["bytes_read"] / max(p["total_bytes"], 1)
    try: stats = analyze_file(path, on_flows, prog, cancel, guard=guard, on_guard=on_guard)
    finally: path.unlink(missing_ok=True)
    flows = sorted((x[2] for x in top), key=lambda u: -u["r"]["fused"])
    st = collections.Counter(u["status"] for u in flows)
    return {"label": "PCAP ANALYSIS" + (" (generated sample)" if generated else ""), "name": label, "parse_stats": stats, "decisions": dict(counts), "model": "READY" if hub.model.ready else "MODEL NOT TRAINED",
            "flows_total": stats["flows"], "counts": {"Normal": sum(v for k, v in counts.items() if k in ("NORMAL", "VALIDATED_LEGITIMATE")), "Suspicious": sum(v for k, v in counts.items() if k in ("SUSPICIOUS", "LOG_ONLY", "REQUIRES_VALIDATION")),
            "Attack": sum(v for k, v in counts.items() if k in ("MALICIOUS", "QUARANTINED", "BEHAVIOR_TERMINATED"))}, "flows": flows, "duration": max(0.0, t_max[0] - t_min[0]) if t_min[0] < 1e17 else 0.0,
            "guard": {"mode": guard.mode, **guard.stats, "log": guard.log[:150]}, "persisted_guard_entries": persisted[0]}


def make_sample_pcap() -> Path:
    fd = Path(tempfile.mkdtemp()) / "sample-capture.pcap"; demo(str(fd), sessions=40, seed=3, defects=True); return fd


# ------------------------------------------------------------------ CSV job (prediction-only or labeled evaluation)
def evaluate_rows(rows: list[tuple]) -> dict[str, Any]:
    """rows: (true_label, predicted_flagged). Real metrics from the supplied labels; nothing assumed."""
    tp = sum(1 for t, f in rows if t != "normal" and f); fn = sum(1 for t, f in rows if t != "normal" and not f)
    fp = sum(1 for t, f in rows if t == "normal" and f); tn = sum(1 for t, f in rows if t == "normal" and not f)
    d = lambda a, b: a / b if b else None
    prec, rec = d(tp, tp + fp), d(tp, tp + fn)
    return {"rows": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "accuracy": d(tp + tn, len(rows)), "precision": prec, "recall": rec,
            "f1": d(2 * prec * rec, prec + rec) if prec and rec else None, "false_positive_rate": d(fp, fp + tn), "false_negative_rate": d(fn, fn + tp),
            "per_class_recall": {c: d(sum(1 for t, f in rows if t == c and f), sum(1 for t, _ in rows if t == c)) for c in sorted({t for t, _ in rows if t != "normal"})}}


def run_csv_job(hub: Hub, path: Path, job: dict, cancel: threading.Event) -> dict[str, Any]:
    import pandas as pd
    from data_engine import load_csv
    try:
        head = pd.read_csv(path, nrows=5, encoding_errors="replace"); cols = list(head.columns)
        ad = detect_adapter(cols)
        if ad is not None: df, rep = load_benchmark(path, ad.name, max_rows=200_000); schema_name = ad.name; unit_note = ad.note
        else: df, rep = load_csv(path, require_label=False); schema_name = "generic (alias mapping)"; unit_note = f"duration unit assumed: {rep.get('duration_unit_assumed')}"
    finally: pass
    path.unlink(missing_ok=True)
    comp = hub.model.compat(list(df.columns)); has_label = "label" in df and df["label"].notna().any()
    if not hub.model.ready: raise ValueError("MODEL NOT TRAINED: train a model first (Settings).")
    unusable = [f for f in hub.model.meta["features"] if df[f].notna().mean() < 0.5]
    if unusable: raise ValueError(f"CSV is not compatible with model profile '{hub.model.profile}': no usable values for {unusable}. Train/select a profile whose features this dataset provides (Settings).")
    counts, eval_rows, export, persisted = collections.Counter(), [], [], 0; n = len(df); cat_counts = collections.Counter()
    for i in range(0, n, 500):
        if cancel.is_set(): break
        chunk = df.iloc[i:i + 500]
        evs = hub.pipeline.process_batch([{k: (None if pd.isna(r[k]) else float(r[k])) for k in FEATURES} for _, r in chunk.iterrows()], "CSV_ANALYSIS", session_id=job["id"],
                                         persist=(i < 2000))   # only the first 2000 rows become stored events; all rows are counted/exported
        persisted += len(chunk) if i < 2000 else 0
        for e, lab in zip(evs, chunk["label"] if has_label else [None] * len(chunk)):
            counts[e["decision"]] += 1; flagged = e["decision"] in ("MALICIOUS", "SUSPICIOUS", "REQUIRES_VALIDATION", "QUARANTINED", "LOG_ONLY")
            cat = e.get("category") or ""; cat_counts[cat] += 1
            if lab is not None and e["decision"] not in ("MALFORMED", "INSPECTION_UNAVAILABLE"): eval_rows.append((lab, flagged and e["decision"] != "LOG_ONLY"))
            if len(export) < 200_000: export.append((i + len(export) - i, lab, e["decision"], cat, round(float(e.get("p_nonnormal") or 0), 4), round(float(e.get("risk_score") or 0), 4)))
        job["progress"] = min(1.0, (i + 500) / max(n, 1))
    job["export"] = export
    return {"label": "CSV ANALYSIS (offline file)", "rows": n, "adapter": schema_name, "adapter_note": unit_note, "compatibility": comp, "feature_coverage": rep.get("feature_coverage"),
            "usable_features": rep.get("usable_features"), "class_counts": rep.get("class_counts"), "model_profile": hub.model.profile, "decisions": dict(counts), "predicted_categories": dict(cat_counts),
            "events_stored": persisted, "mode": "LABELED EVALUATION" if has_label else "PREDICTION ONLY",
            "evaluation": evaluate_rows(eval_rows) if has_label else None,
            "evaluation_note": "Metrics treat 'flagged' = MALICIOUS/SUSPICIOUS/REQUIRES_VALIDATION vs label != normal. If this file was part of the training data the numbers are NOT a held-out test."}


def export_csv(job: dict) -> str:
    out = io.StringIO(); w = csv.writer(out); w.writerow(["row", "true_label", "decision", "predicted_category", "p_nonnormal", "risk_score"]); w.writerows(job.get("export", []))
    return out.getvalue()


def csv_safe(v: Any) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s


def events_csv(limit: int = 5000) -> str:
    out = io.StringIO(); w = csv.writer(out); cols = ["id", "time", "source", "src_ip", "dst_ip", "dst_port", "decision", "category", "p_nonnormal", "risk_score", "validation_status", "response_action", "response_real", "model_version"]
    w.writerow(cols)
    for r in db.list_events(limit=min(limit, 500))["items"] if limit <= 500 else _all_events(limit):
        w.writerow([csv_safe(r["id"]), time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r["ts"]))] + [csv_safe(r.get(c)) for c in cols[2:] if c != "time"])
    return out.getvalue()


def _all_events(limit: int) -> list[dict]:
    rows, off = [], 0
    while len(rows) < limit:
        page = db.list_events(limit=500, offset=off)["items"]
        if not page: break
        rows += page; off += 500
    return rows[:limit]


# ------------------------------------------------------------------ guard lab
def lab_kinds() -> list[dict]: return [{"kind": k, "name": v[0], "part": v[1]} for k, v in LAB.items()]


def lab_frame(kind: str) -> bytes:
    if kind not in LAB: raise KeyError(kind)
    return frame("198.51.100.150", "10.0.1.10", 43210, 80, 0x18, b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n", defect=None if kind == "clean" else kind)


def guard_inspect(raw: bytes, fcs: bool, checksums: bool, truth: str | None = None) -> dict[str, Any]:
    rep = inspect_packet(raw, fcs=fcs, checksums=checksums)
    e = entry_for(raw, rep, fcs); e.update(action="Would be rejected" if rep["drop"] else "Warned" if rep["warn"] else "Passed", lab=True, truth=truth or "", part=e["part"])
    return e


def parse_hex(s: str) -> bytes:
    t = re.sub(r"0x", "", s, flags=re.I); t = re.sub(r"[^0-9a-fA-F]", "", t)
    if len(t) < 28 or len(t) % 2: raise ValueError("Paste at least 14 bytes of hex with an even number of digits.")
    return bytes.fromhex(t)


# ------------------------------------------------------------------ settings, bootstrap, training
def settings_snapshot(hub: Hub) -> dict[str, Any]:
    m = hub.model
    return {"threshold": m.thr if m.ready else None, "calibrated_threshold": m.threshold if m.ready else None, "threshold_overridden": settings.threshold_override is not None,
            "guard_mode": hub.pipeline.guard.mode, "guard_checksums": hub.pipeline.guard.checksums, "rules_enabled": settings.rules_enabled, "response_mode": settings.response_mode,
            "enforcement_enabled": settings.enforcement_enabled, "profile": m.profile, "family": m.family, "families": list(m.meta.get("families", {})) if m.ready else [],
            "profiles": list_profiles(), "strong_probability": settings.strong_probability, "anomaly_threshold": settings.anomaly_threshold}


def apply_settings(hub: Hub, u: dict[str, Any]) -> dict[str, Any]:
    if u.get("reset_threshold"): settings.threshold_override = None
    elif u.get("threshold") is not None: settings.threshold_override = float(u["threshold"])
    if u.get("guard_mode"): settings.guard_mode = hub.pipeline.guard.mode = u["guard_mode"]; hub.pipeline.guard.halted = None
    if u.get("guard_checksums") is not None: settings.guard_checksums = hub.pipeline.guard.checksums = bool(u["guard_checksums"])
    if u.get("rules_enabled") is not None: settings.rules_enabled = bool(u["rules_enabled"])
    if u.get("response_mode"): settings.response_mode = u["response_mode"]
    if u.get("family") and not hub.model.set_family(u["family"]): raise ValueError("unknown model family for the active profile")
    db.audit("operator", "settings_changed", {k: v for k, v in u.items() if v is not None})
    return settings_snapshot(hub)


def bootstrap(hub: Hub) -> dict[str, Any]:
    return {"events": db.ui_events(300), "summary": summary(hub), "guard": {"stats": hub.pipeline.guard.stats, "log": db.list_guard(150, "LIVE_CAPTURE") + db.list_guard(50, "SYNTHETIC_SIMULATION")},
            "settings": settings_snapshot(hub), "capture": hub.capture.status(), "intel": db.intel_list(), "quarantine": db.quarantine_list()}


def summary(hub: Hub) -> dict[str, Any]:
    s = db.summary(); cats = collections.Counter()
    for c, n in s.pop("byCatRaw"):
        c = (c or "").lower(); b = "DoS" if any(k in c for k in ("dos", "flood")) else "Port Scan" if any(k in c for k in ("scan", "recon")) else "Brute Force" if "brute" in c else "Other"; cats[b] += n
    s["byCat"] = {k: cats.get(k, 0) for k in ("DoS", "Port Scan", "Brute Force", "Malformed", "Other")}
    s["guard"] = {**hub.pipeline.guard.stats, "mode": hub.pipeline.guard.mode}; s["guard_total_logged"] = s.pop("guard_entries")
    return s


def train_job(hub: Hub, req: dict[str, Any], job: dict, cancel: threading.Event) -> dict[str, Any]:
    prof = req["profile"]
    if req["dataset"] == "synthetic":
        if prof != "synthetic": raise ValueError("Benchmark profiles need a real dataset path inside datasets/ (see datasets/README.md).")
        df, prov = generate_synthetic(6000, req["seed"]), {"origin": "SYNTHETIC", "seed": req["seed"]}
    else:
        p = (BASE_DIR / "datasets" / req["dataset"]).resolve()
        if not str(p).startswith(str((BASE_DIR / "datasets").resolve())) or not p.exists(): raise ValueError("dataset must be an existing file or folder inside datasets/")
        if prof in ("cicids2017", "unsw-nb15"): df, rep = load_benchmark(p, prof, req["max_rows"], req["seed"]); prov = rep["provenance"]
        else:
            import pandas as pd
            df = pd.read_csv(p); prov = {"origin": "canonical CSV", "file": str(p.name)}
    meta = train_model(df, req["seed"], req["target_fpr"], req["smote"], prov, profile=prof, test_size=req["test_size"])
    set_active_profile(prof); hub.model.switch_profile(prof); db.audit("operator", "model_trained", {"profile": prof, "version": meta["model_version"]})
    return {"profile": prof, "model_version": meta["model_version"], "threshold": meta["threshold"], "binary_at_threshold": meta["metrics"]["binary_at_threshold"], "algorithm": meta["algorithm"]}


# ------------------------------------------------------------------ auth tokens + background jobs (shared by app.py and the test harness)
log = logging.getLogger("netsentinel.services")
_SECRET = os.getenv("NETSENTINEL_SECRET", "").encode() or secrets.token_bytes(32)
def _sign(payload: str) -> str: return hmac.new(_SECRET, payload.encode(), hashlib.sha256).hexdigest()
def make_token(user: str) -> str:
    p = base64.urlsafe_b64encode(json.dumps({"u": user, "exp": int(time.time()) + settings.token_ttl_s}).encode()).decode(); return p + "." + _sign(p)
def verify_token(t: str) -> str | None:
    try:
        p, sig = t.rsplit(".", 1)
        if not hmac.compare_digest(sig, _sign(p)): return None
        d = json.loads(base64.urlsafe_b64decode(p.encode())); return d["u"] if d["exp"] > time.time() else None
    except Exception: return None


def start_job(hub: Hub, kind: str, label: str, fn: Callable[[dict, threading.Event], Any]) -> str:
    from pcap_analyzer import PcapError
    jid = uuid.uuid4().hex[:12]; cancel = threading.Event()
    job = {"id": jid, "kind": kind, "label": label, "status": "RUNNING", "progress": 0.0, "result": None, "error": None, "cancel": cancel, "started": time.time()}
    hub.jobs[jid] = job

    def run() -> None:
        try: job["result"] = fn(job, cancel); job["status"] = "CANCELLED" if cancel.is_set() else "COMPLETE"
        except Exception as e:
            job["status"] = "PARSE_ERROR" if isinstance(e, (PcapError, ValueError, FileNotFoundError)) else "FAILED"; job["error"] = str(e) if job["status"] == "PARSE_ERROR" else type(e).__name__
            if job["status"] == "FAILED": log.exception("job failed")
        if job["status"] == "COMPLETE": job["progress"] = 1.0
        if kind == "pcap": db.save_session("pcap_sessions", jid, label, job["status"], {"error": job["error"], "stats": (job["result"] or {}).get("parse_stats"), "counts": (job["result"] or {}).get("counts")})
        db.audit("operator", f"job_{kind}", {"id": jid, "label": label, "status": job["status"]})
    threading.Thread(target=run, daemon=True).start(); return jid
