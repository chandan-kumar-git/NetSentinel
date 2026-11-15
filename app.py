"""NetSentinel AI - FastAPI backend.  Run:  uvicorn app:app --host 127.0.0.1 --port 8000     Docs: /docs
Auth: POST /auth/login -> bearer token (admin credentials from NETSENTINEL_ADMIN_USER/PASSWORD; if no password is set a random one is printed at startup).
Scripts may use X-API-Key (NETSENTINEL_API_KEY). Capture, training, settings and response endpoints are never reachable without authentication."""
from __future__ import annotations
import asyncio, base64, collections, hashlib, hmac, json, logging, os, secrets, tempfile, threading, time, uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
import database as db
import services as sv
import threat_intel as ti
from capture_engine import list_interfaces
from config import BASE_DIR, settings
from datasets.dataset_adapters import dataset_info
from logging_config import setup_logging
from model_engine import list_profiles
from payload_validator import validate_payload
from schemas import *  # noqa
from url_analyzer import analyze_url

log = logging.getLogger("netsentinel")
state: dict[str, Any] = {"subs": set(), "loop": None}


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging(); db.init_db(); ti.seed_defaults(); db.purge_old(); state["loop"] = asyncio.get_running_loop()
    if not settings.admin_password:
        settings.admin_password = secrets.token_urlsafe(9)
        print(f"\n  NetSentinel admin login for this run ->  user: {settings.admin_user}   password: {settings.admin_password}\n  (set NETSENTINEL_ADMIN_PASSWORD in .env to choose your own)\n", flush=True)
    state["hub"] = sv.Hub(); state["hub"].pipeline.listeners.append(_broadcast)
    yield
    state["hub"].capture.stop()


app = FastAPI(title="NetSentinel AI", version="2.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=settings.allowed_origins, allow_methods=["GET", "POST", "DELETE"], allow_headers=["Authorization", "X-API-Key", "Content-Type"])
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
hub = lambda: state["hub"]


# ---------------------------------------------------------------- auth + rate limit
make_token, verify_token = sv.make_token, sv.verify_token


_hits: dict[str, collections.deque] = collections.defaultdict(collections.deque)
def guard(request: Request, authorization: str | None = Header(None), x_api_key: str | None = Header(None), token: str | None = Query(None)) -> str:
    ip = request.client.host if request.client else "?"; q = _hits[ip]; now = time.time()
    while q and now - q[0] > 60: q.popleft()
    q.append(now)
    if len(q) > settings.rate_limit_per_min: raise HTTPException(429, "rate limit exceeded")
    tok = (authorization[7:] if authorization and authorization.lower().startswith("bearer ") else None) or token
    if tok and (u := verify_token(tok)): return u
    if settings.api_key and x_api_key and hmac.compare_digest(x_api_key, settings.api_key): return "api-key"
    raise HTTPException(401, "authentication required (sign in, or send X-API-Key)")


def _broadcast(ev: dict) -> None:
    loop = state.get("loop")
    if loop is None: return
    for q in list(state["subs"]): loop.call_soon_threadsafe(lambda q=q: q.put_nowait(ev) if q.qsize() < 2000 else None)


# ---------------------------------------------------------------- public
@app.get("/", include_in_schema=False)
def index() -> FileResponse: return FileResponse(BASE_DIR / "templates" / "index.html")


@app.get("/health")
def health() -> dict: return {"status": "ok", "time": time.time()}


_fails: dict[str, list[float]] = collections.defaultdict(list)
@app.post("/auth/login")
def login(req: LoginRequest, request: Request) -> dict:
    ip = request.client.host if request.client else "?"; _fails[ip] = [t for t in _fails[ip] if time.time() - t < 300]
    if len(_fails[ip]) >= 8: raise HTTPException(429, "too many failed sign-ins; wait a few minutes")
    ok = hmac.compare_digest(req.username, settings.admin_user) & hmac.compare_digest(req.password, settings.admin_password)
    if not ok:
        _fails[ip].append(time.time()); db.audit(req.username[:32], "login_failed", {"ip": ip}); raise HTTPException(401, "wrong username or password")
    db.audit(req.username, "login", {"ip": ip}); return {"token": make_token(req.username), "user": req.username, "expires_in": settings.token_ttl_s}


@app.get("/auth/me")
def me(user: str = Depends(guard)) -> dict: return {"user": user}


# ---------------------------------------------------------------- status / UI feeds
@app.get("/status", dependencies=[Depends(guard)])
def status() -> dict:
    h = hub(); return {"model": "READY" if h.model.ready else "MODEL NOT TRAINED", "model_version": h.model.meta.get("model_version"), "profile": h.model.profile, "threshold": h.model.thr if h.model.ready else None,
                       "response_mode": settings.response_mode, "enforcement_enabled": settings.enforcement_enabled, "capture": h.capture.status(), "pipeline": h.pipeline.counters,
                       "modes": ["LIVE CAPTURE", "PCAP ANALYSIS", "SYNTHETIC SIMULATION"], "guard": {"mode": h.pipeline.guard.mode}}


@app.get("/ui/bootstrap", dependencies=[Depends(guard)])
def bootstrap() -> dict: return sv.bootstrap(hub())


@app.get("/ui/summary", dependencies=[Depends(guard)])
def ui_summary() -> dict: return {**sv.summary(hub()), "capture": hub().capture.status()}


# ---------------------------------------------------------------- detection
@app.post("/predict", dependencies=[Depends(guard)])
async def predict(req: PredictRequest) -> dict:
    ev = await asyncio.to_thread(hub().pipeline.process, dict(req.features), "API_INPUT")
    return json.loads(json.dumps({k: v for k, v in ev.items() if k not in ("detail", "ui")}, default=str)) | {"ui": ev.get("ui")}


@app.post("/inspect-payload", dependencies=[Depends(guard)])
async def inspect_payload(req: PayloadRequest) -> dict:
    try: raw = base64.b64decode(req.payload_b64, validate=True) if req.payload_b64 else None
    except Exception: raise HTTPException(422, "payload_b64 is not valid base64")
    return validate_payload(raw, req.protocol, {"encrypted": req.encrypted})


@app.post("/analyze-url", dependencies=[Depends(guard)])
async def analyze(req: URLRequest) -> dict:
    res = analyze_url(req.url); res["intel"] = ti.lookup(res.get("ascii_host") or res.get("host")); db.save_url_result(req.url, res["verdict"], res); return res


@app.post("/simulate", dependencies=[Depends(guard)])
async def simulate(req: SimulateRequest) -> dict: return await asyncio.to_thread(sv.simulate, hub(), req.model_dump())


# ---------------------------------------------------------------- jobs
_jobs = lambda: hub().jobs
async def _save_upload(f: UploadFile, suffixes: tuple[str, ...]) -> Path:
    name = (f.filename or "").lower()
    if not name.endswith(suffixes): raise HTTPException(415, f"unsupported file type; expected {', '.join(suffixes)}")
    fd, path = tempfile.mkstemp(suffix=Path(name).suffix); size = 0
    with os.fdopen(fd, "wb") as out:
        while chunk := await f.read(1 << 20):
            size += len(chunk)
            if size > settings.max_upload_bytes: out.close(); os.unlink(path); raise HTTPException(413, f"file exceeds the {settings.max_upload_bytes // (1 << 20)} MB upload limit")
            out.write(chunk)
    if size == 0: os.unlink(path); raise HTTPException(422, "file is empty")
    return Path(path)


def _start_job(kind: str, label: str, fn) -> str: return sv.start_job(hub(), kind, label, fn)


@app.post("/upload/pcap", dependencies=[Depends(guard)])
async def upload_pcap(file: UploadFile = File(...)) -> dict:
    path = await _save_upload(file, (".pcap", ".pcapng", ".cap")); size = path.stat().st_size
    return {"job_id": _start_job("pcap", file.filename or "upload", lambda j, c: {**sv.run_pcap_job(hub(), path, file.filename or "upload", j, c), "size": size}), "size": size}


@app.post("/sample/pcap", dependencies=[Depends(guard)])
async def sample_pcap() -> dict:
    p = sv.make_sample_pcap(); size = p.stat().st_size
    return {"job_id": _start_job("pcap", "sample-capture (generated)", lambda j, c: {**sv.run_pcap_job(hub(), p, "sample-capture (generated)", j, c, generated=True), "size": size})}


@app.post("/upload/csv", dependencies=[Depends(guard)])
async def upload_csv(file: UploadFile = File(...)) -> dict:
    path = await _save_upload(file, (".csv",)); return {"job_id": _start_job("csv", file.filename or "upload", lambda j, c: sv.run_csv_job(hub(), path, j, c))}


@app.get("/jobs/{jid}", dependencies=[Depends(guard)])
def job(jid: str) -> dict:
    j = _jobs().get(jid)
    if not j: raise HTTPException(404, "unknown job")
    return {k: v for k, v in j.items() if k not in ("cancel", "export")}


@app.post("/jobs/{jid}/cancel", dependencies=[Depends(guard)])
def cancel_job(jid: str) -> dict:
    j = _jobs().get(jid)
    if not j: raise HTTPException(404, "unknown job")
    j["cancel"].set(); return {"ok": True}


@app.get("/jobs/{jid}/export.csv", dependencies=[Depends(guard)])
def export_job(jid: str) -> Response:
    j = _jobs().get(jid)
    if not j or "export" not in j: raise HTTPException(404, "no exportable predictions for this job")
    return Response(sv.export_csv(j), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename=predictions_{jid}.csv"})


# ---------------------------------------------------------------- capture
@app.get("/capture/interfaces", dependencies=[Depends(guard)])
def interfaces() -> dict: return list_interfaces()
@app.get("/capture/status", dependencies=[Depends(guard)])
def capture_status() -> dict: return hub().capture.status()
@app.post("/capture/start", dependencies=[Depends(guard)])
async def capture_start(req: CaptureStart) -> dict:
    hub().pipeline.guard.halted = None; return await asyncio.to_thread(hub().capture.start, req.interface)
@app.post("/capture/stop", dependencies=[Depends(guard)])
async def capture_stop() -> dict: return await asyncio.to_thread(hub().capture.stop)
@app.post("/capture/pause", dependencies=[Depends(guard)])
def capture_pause() -> dict: return hub().capture.pause()
@app.post("/capture/resume", dependencies=[Depends(guard)])
def capture_resume() -> dict: hub().pipeline.guard.halted = None; return hub().capture.resume()


# ---------------------------------------------------------------- records / reports
@app.get("/events", dependencies=[Depends(guard)])
def events(limit: int = 100, offset: int = 0, decision: str | None = None, source: str | None = None) -> dict: return db.list_events(limit, offset, decision, source)
@app.get("/events/{eid}", dependencies=[Depends(guard)])
def event(eid: int) -> dict:
    e = db.get_event(eid)
    if not e: raise HTTPException(404, "event not found")
    return e
@app.get("/incidents", dependencies=[Depends(guard)])
def incidents(limit: int = 100, offset: int = 0) -> dict: return db.list_incidents(limit, offset)
@app.get("/logs", dependencies=[Depends(guard)])
def logs(limit: int = 100, offset: int = 0) -> dict: return db.list_audit(limit, offset)
@app.get("/metrics", dependencies=[Depends(guard)])
def metrics() -> dict: return db.metrics()
@app.get("/reports/events.csv", dependencies=[Depends(guard)])
def report_csv(limit: int = 5000) -> Response: return Response(sv.events_csv(limit), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=netsentinel_events.csv"})
@app.get("/reports/summary", dependencies=[Depends(guard)])
def report_summary() -> dict:
    h = hub(); return {"generated": time.time(), "summary": sv.summary(h), "metrics": db.metrics(), "model": h.model.info(), "settings": sv.settings_snapshot(h), "quarantine": db.quarantine_list(),
                       "intel_counts": collections.Counter(r["origin"] for r in db.intel_list()), "note": "Counts come from the stored event database; synthetic events are included and identified by source."}
@app.delete("/events", dependencies=[Depends(guard)])
def clear_events() -> dict: db.reset_events(); db.audit("operator", "events_cleared"); return {"ok": True}


# ---------------------------------------------------------------- model
@app.get("/model/info", dependencies=[Depends(guard)])
def model_info() -> dict: return hub().model.info()
@app.get("/model/profiles", dependencies=[Depends(guard)])
def model_profiles() -> list: return list_profiles()
@app.get("/datasets/info", dependencies=[Depends(guard)])
def datasets_info() -> dict: return dataset_info(BASE_DIR / "datasets")
@app.post("/model/profile", dependencies=[Depends(guard)])
def model_profile(req: ProfileRequest) -> dict:
    from model_engine import set_active_profile
    ok = hub().model.switch_profile(req.profile)
    if ok: set_active_profile(req.profile)
    db.audit("operator", "profile_selected", {"profile": req.profile, "ready": ok}); return hub().model.info()
@app.post("/model/compare", dependencies=[Depends(guard)])
async def model_compare(req: CompareRequest) -> list: return await asyncio.to_thread(hub().model.compare, dict(req.features))
@app.post("/model/train", dependencies=[Depends(guard)])
async def model_train(req: TrainRequest) -> dict:
    d = req.model_dump(); return {"job_id": _start_job("train", f"{req.profile} / {req.dataset}", lambda j, c: sv.train_job(hub(), d, j, c))}


# ---------------------------------------------------------------- settings, guard, intel, response
@app.get("/settings", dependencies=[Depends(guard)])
def get_settings() -> dict: return sv.settings_snapshot(hub())
@app.post("/settings", dependencies=[Depends(guard)])
def set_settings(req: SettingsUpdate) -> dict:
    try: return sv.apply_settings(hub(), req.model_dump())
    except ValueError as e: raise HTTPException(422, str(e))
@app.get("/guard/lab", dependencies=[Depends(guard)])
def guard_lab() -> list: return sv.lab_kinds()
@app.post("/guard/lab/{kind}", dependencies=[Depends(guard)])
def guard_lab_send(kind: str) -> dict:
    try: raw = sv.lab_frame(kind)
    except KeyError: raise HTTPException(404, "unknown lab fault")
    return sv.guard_inspect(raw, False, hub().pipeline.guard.checksums, kind if kind != "clean" else "")
@app.post("/guard/inspect", dependencies=[Depends(guard)])
def guard_inspect(req: GuardInspect) -> dict:
    try: raw = sv.parse_hex(req.hex)
    except ValueError as e: raise HTTPException(422, str(e))
    if raw[12:14] != b"\x08\x00": raise HTTPException(422, "That frame is not IPv4 over Ethernet, so it cannot be checked.")
    return sv.guard_inspect(raw, req.fcs, req.checksums)
@app.get("/guard/log", dependencies=[Depends(guard)])
def guard_log(source: str | None = None) -> dict: return {"stats": hub().pipeline.guard.stats, "mode": hub().pipeline.guard.mode, "log": db.list_guard(150, source)}
@app.get("/intel", dependencies=[Depends(guard)])
def intel_list() -> list: return db.intel_list()
@app.post("/intel", dependencies=[Depends(guard)])
def intel_add(req: IntelEntry) -> list:
    ti.add(req.ip, req.kind, req.reason, req.origin); db.audit("operator", "intel_added", {"ip": req.ip, "kind": req.kind}); return db.intel_list()
@app.delete("/intel/{ip}", dependencies=[Depends(guard)])
def intel_remove(ip: str) -> list:
    ti.remove(ip); db.audit("operator", "intel_removed", {"ip": ip}); return db.intel_list()
@app.get("/quarantine", dependencies=[Depends(guard)])
def quarantine() -> list: return db.quarantine_list()
@app.post("/response/manual", dependencies=[Depends(guard)])
def manual_response(req: ManualResponse) -> dict:
    """Analyst action. SIMULATED_QUARANTINE only updates the registry (no traffic is affected); there is no manual real-enforcement path here."""
    if req.action == "RELEASE": db.quarantine_set(req.ip, req.reason, True, "RELEASED", req.event_id)
    else: db.quarantine_set(req.ip, req.reason, True, "QUARANTINED", req.event_id)
    db.audit("operator", "manual_response", {"ip": req.ip, "action": req.action, "simulated": True}); return {"ok": True, "simulated": True, "registry": db.quarantine_list()}


# ---------------------------------------------------------------- live stream (SSE)
@app.get("/stream", dependencies=[Depends(guard)])
async def stream(request: Request) -> StreamingResponse:
    q: asyncio.Queue = asyncio.Queue(); state["subs"].add(q)

    async def gen():
        try:
            yield "retry: 3000\n\n"
            while not await request.is_disconnected():
                try: yield f"data: {json.dumps(await asyncio.wait_for(q.get(), 15), default=str)}\n\n"
                except asyncio.TimeoutError: yield ": keepalive\n\n"
        finally: state["subs"].discard(q)
    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})
