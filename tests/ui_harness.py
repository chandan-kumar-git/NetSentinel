"""Stand-in HTTP server for browser testing when FastAPI is not installed. It exposes the SAME API paths as app.py, backed by the SAME services/pipeline/database code
(only the thin web layer differs). Used by tests/ui_e2e.mjs. Run: python tests/ui_harness.py [port]"""
import json, os, queue, sys, tempfile, threading, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from flask import Flask, Response, abort, jsonify, request, send_file
from config import BASE_DIR, settings
import database as db, services as sv, threat_intel as ti
from capture_engine import list_interfaces
from datasets.dataset_adapters import dataset_info
from model_engine import list_profiles, set_active_profile
from url_analyzer import analyze_url

app = Flask(__name__, static_folder=None); H: sv.Hub; subs: set = set()
PW = os.getenv("NETSENTINEL_ADMIN_PASSWORD", "test-pass-123")


def auth():
    h = request.headers.get("Authorization", ""); t = h[7:] if h.lower().startswith("bearer ") else request.args.get("token", "")
    if not t or not sv.verify_token(t): abort(jsonify(detail="authentication required") and Response(json.dumps({"detail": "authentication required"}), 401, mimetype="application/json"))


@app.before_request
def gate():
    if request.path in ("/", "/health", "/auth/login") or request.path.startswith("/static/"): return
    auth()


@app.route("/")
def index(): return send_file(BASE_DIR / "templates" / "index.html")
@app.route("/static/<path:p>")
def static_files(p): return send_file(BASE_DIR / "static" / p)
@app.route("/health")
def health(): return {"status": "ok"}
@app.route("/auth/login", methods=["POST"])
def login():
    b = request.get_json(); 
    if b["username"] == "admin" and b["password"] == PW: return {"token": sv.make_token("admin"), "user": "admin", "expires_in": 3600}
    return Response(json.dumps({"detail": "wrong username or password"}), 401, mimetype="application/json")
@app.route("/auth/me")
def me(): return {"user": "admin"}
@app.route("/ui/bootstrap")
def bootstrap(): return jsonify(sv.bootstrap(H))
@app.route("/ui/summary")
def summ(): return jsonify({**sv.summary(H), "capture": H.capture.status()})
@app.route("/status")
def status(): return {"model": "READY" if H.model.ready else "MODEL NOT TRAINED", "pipeline": H.pipeline.counters, "capture": H.capture.status()}
@app.route("/simulate", methods=["POST"])
def simulate(): return jsonify(sv.simulate(H, request.get_json()))
@app.route("/analyze-url", methods=["POST"])
def aurl():
    r = analyze_url(request.get_json()["url"]); r["intel"] = ti.lookup(r.get("ascii_host") or r.get("host")); db.save_url_result(request.get_json()["url"], r["verdict"], r); return jsonify(r)
def save_upload(suffixes):
    f = request.files["file"]
    if not f.filename.lower().endswith(suffixes): abort(Response(json.dumps({"detail": "unsupported file type"}), 415, mimetype="application/json"))
    p = Path(tempfile.mkdtemp()) / f.filename; f.save(p)
    if p.stat().st_size == 0: abort(Response(json.dumps({"detail": "file is empty"}), 422, mimetype="application/json"))
    return p
@app.route("/upload/pcap", methods=["POST"])
def up_pcap():
    p = save_upload((".pcap", ".pcapng", ".cap")); size = p.stat().st_size; name = request.files["file"].filename
    return {"job_id": sv.start_job(H, "pcap", name, lambda j, c: {**sv.run_pcap_job(H, p, name, j, c), "size": size})}
@app.route("/sample/pcap", methods=["POST"])
def sample():
    p = sv.make_sample_pcap(); size = p.stat().st_size
    return {"job_id": sv.start_job(H, "pcap", "sample-capture (generated)", lambda j, c: {**sv.run_pcap_job(H, p, "sample-capture (generated)", j, c, generated=True), "size": size})}
@app.route("/upload/csv", methods=["POST"])
def up_csv():
    p = save_upload((".csv",)); return {"job_id": sv.start_job(H, "csv", "csv", lambda j, c: sv.run_csv_job(H, p, j, c))}
@app.route("/jobs/<jid>")
def job(jid):
    j = H.jobs.get(jid) or abort(404); return jsonify({k: v for k, v in j.items() if k not in ("cancel", "export")})
@app.route("/jobs/<jid>/cancel", methods=["POST"])
def jcancel(jid): H.jobs[jid]["cancel"].set(); return {"ok": True}
@app.route("/jobs/<jid>/export.csv")
def jexport(jid): return Response(sv.export_csv(H.jobs[jid]), mimetype="text/csv")
@app.route("/capture/interfaces")
def ifs(): return jsonify(list_interfaces())
@app.route("/capture/status")
def cstat(): return jsonify(H.capture.status())
@app.route("/capture/<act>", methods=["POST"])
def cap(act):
    if act == "start": H.pipeline.guard.halted = None; return jsonify(H.capture.start(request.get_json()["interface"]))
    return jsonify(getattr(H.capture, act)())
@app.route("/events")
def events(): return jsonify(db.list_events(int(request.args.get("limit", 100)), int(request.args.get("offset", 0)), request.args.get("decision"), request.args.get("source")))
@app.route("/events", methods=["DELETE"])
def clear(): db.reset_events(); return {"ok": True}
@app.route("/events/<int:eid>")
def event(eid): return jsonify(db.get_event(eid) or abort(404))
@app.route("/logs")
def logs(): return jsonify(db.list_audit(int(request.args.get("limit", 100))))
@app.route("/metrics")
def metrics(): return jsonify(db.metrics())
@app.route("/reports/events.csv")
def rcsv(): return Response(sv.events_csv(int(request.args.get("limit", 5000))), mimetype="text/csv")
@app.route("/reports/summary")
def rsum():
    import collections
    return jsonify({"summary": sv.summary(H), "metrics": db.metrics(), "model": H.model.info(), "settings": sv.settings_snapshot(H), "quarantine": db.quarantine_list(), "intel_counts": collections.Counter(r["origin"] for r in db.intel_list())})
@app.route("/model/info")
def minfo(): return jsonify(H.model.info())
@app.route("/model/profiles")
def mprof(): return jsonify(list_profiles())
@app.route("/datasets/info")
def dsi(): return jsonify(dataset_info(BASE_DIR / "datasets"))
@app.route("/model/profile", methods=["POST"])
def setprof():
    p = request.get_json()["profile"]; ok = H.model.switch_profile(p); 
    if ok: set_active_profile(p)
    return jsonify(H.model.info())
@app.route("/model/compare", methods=["POST"])
def mcmp(): return jsonify(H.model.compare(request.get_json()["features"]))
@app.route("/model/train", methods=["POST"])
def train():
    b = {"profile": "synthetic", "dataset": "synthetic", "target_fpr": 0.02, "smote": False, "seed": 42, "test_size": 0.2, "max_rows": 300000, **request.get_json()}
    return {"job_id": sv.start_job(H, "train", b["profile"], lambda j, c: sv.train_job(H, b, j, c))}
@app.route("/settings")
def gset(): return jsonify(sv.settings_snapshot(H))
@app.route("/settings", methods=["POST"])
def sset():
    try: return jsonify(sv.apply_settings(H, request.get_json()))
    except ValueError as e: return Response(json.dumps({"detail": str(e)}), 422, mimetype="application/json")
@app.route("/guard/lab")
def glab(): return jsonify(sv.lab_kinds())
@app.route("/guard/lab/<kind>", methods=["POST"])
def glab_send(kind): return jsonify(sv.guard_inspect(sv.lab_frame(kind), False, H.pipeline.guard.checksums, kind if kind != "clean" else ""))
@app.route("/guard/inspect", methods=["POST"])
def ginsp():
    b = request.get_json()
    try: raw = sv.parse_hex(b["hex"])
    except ValueError as e: return Response(json.dumps({"detail": str(e)}), 422, mimetype="application/json")
    if raw[12:14] != b"\x08\x00": return Response(json.dumps({"detail": "That frame is not IPv4 over Ethernet, so it cannot be checked."}), 422, mimetype="application/json")
    return jsonify(sv.guard_inspect(raw, b.get("fcs", False), b.get("checksums", True)))
@app.route("/intel")
def intel(): return jsonify(db.intel_list())
@app.route("/intel", methods=["POST"])
def intel_add(): b = request.get_json(); ti.add(b["ip"], b["kind"], b["reason"], b.get("origin", "USER")); return jsonify(db.intel_list())
@app.route("/intel/<ip>", methods=["DELETE"])
def intel_del(ip): ti.remove(ip); return jsonify(db.intel_list())
@app.route("/quarantine")
def quar(): return jsonify(db.quarantine_list())
@app.route("/response/manual", methods=["POST"])
def manual():
    b = request.get_json(); db.quarantine_set(b["ip"], b.get("reason", "manual"), True, "RELEASED" if b["action"] == "RELEASE" else "QUARANTINED", b.get("event_id")); return {"ok": True, "simulated": True}


@app.route("/stream")
def stream():
    q: queue.Queue = queue.Queue(); subs.add(q)
    def gen():
        try:
            yield "retry: 3000\n\n"
            while True:
                try: yield f"data: {json.dumps(q.get(timeout=15), default=str)}\n\n"
                except queue.Empty: yield ": keepalive\n\n"
        finally: subs.discard(q)
    return Response(gen(), mimetype="text/event-stream")


def main(port: int = 8765, model_dir: str | None = None):
    global H
    d = Path(tempfile.mkdtemp(prefix="ns_ui_")); settings.db_path = str(d / "ui.db"); settings.model_dir = model_dir or str(d / "models")
    db.init_db(); ti.seed_defaults()
    if not (Path(settings.model_dir) / "synthetic" / "meta.json").exists():
        from data_engine import generate_synthetic; from model_engine import train; train(generate_synthetic(3000, 5), seed=5, profile="synthetic")
    H = sv.Hub(); H.pipeline.listeners.append(lambda ev: [q.put(ev) for q in list(subs)])
    app.run(host="127.0.0.1", port=port, threaded=True)


if __name__ == "__main__": main(int(sys.argv[1]) if len(sys.argv) > 1 else 8765)
