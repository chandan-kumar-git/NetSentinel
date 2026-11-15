"""SQLite persistence: events, incidents, URL results, PCAP sessions, capture sessions, audit log.
All SQL is parameterized. No secrets or payload bytes are stored."""
from __future__ import annotations
import json, sqlite3, threading, time
from contextlib import contextmanager
from typing import Any, Iterator
from config import settings

_lock = threading.Lock()
SCHEMA_VERSION = 2
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, event_key TEXT UNIQUE, ts REAL NOT NULL, source TEXT NOT NULL,
  src_ip TEXT, dst_ip TEXT, dst_port INTEGER, protocol TEXT, decision TEXT NOT NULL, category TEXT,
  risk_score REAL, p_nonnormal REAL, model_version TEXT, validation_status TEXT, response_action TEXT,
  response_real INTEGER DEFAULT 0, detail TEXT, session_id TEXT);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_decision ON events(decision);
CREATE INDEX IF NOT EXISTS ix_events_source ON events(source);
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY AUTOINCREMENT, event_id INTEGER, ts REAL, severity TEXT, status TEXT DEFAULT 'OPEN', summary TEXT);
CREATE INDEX IF NOT EXISTS ix_inc_ts ON incidents(ts);
CREATE TABLE IF NOT EXISTS url_results(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, url TEXT, verdict TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS pcap_sessions(id TEXT PRIMARY KEY, ts REAL, filename TEXT, status TEXT, stats TEXT);
CREATE TABLE IF NOT EXISTS capture_sessions(id TEXT PRIMARY KEY, ts REAL, interface TEXT, status TEXT, stats TEXT);
CREATE TABLE IF NOT EXISTS reputation(ip TEXT PRIMARY KEY, kind TEXT NOT NULL, reason TEXT, origin TEXT NOT NULL, ts REAL);
CREATE TABLE IF NOT EXISTS guard_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, source TEXT, session_id TEXT, src_ip TEXT, dst_ip TEXT, dst_port INTEGER, proto TEXT,
  part TEXT, rule TEXT, action TEXT, severity TEXT, entry TEXT);
CREATE INDEX IF NOT EXISTS ix_guard_ts ON guard_log(ts);
CREATE TABLE IF NOT EXISTS quarantine(src_ip TEXT PRIMARY KEY, ts REAL, reason TEXT, simulated INTEGER NOT NULL, status TEXT NOT NULL, event_id INTEGER);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit(ts);
"""


@contextmanager
def conn() -> Iterator[sqlite3.Connection]:
    with _lock:
        c = sqlite3.connect(settings.db_path, timeout=10)
        c.row_factory = sqlite3.Row
        try:
            yield c
            c.commit()
        except Exception:
            c.rollback(); raise
        finally:
            c.close()


def init_db() -> None:
    with conn() as c:
        c.executescript(SCHEMA)
        cols = {r[1] for r in c.execute("PRAGMA table_info(events)")}
        for col, typ in (("pkts", "INTEGER"), ("bytes", "REAL"), ("status", "TEXT"), ("ui", "TEXT")):   # migration from schema v1
            if col not in cols: c.execute(f"ALTER TABLE events ADD COLUMN {col} {typ}")
        c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('schema_version',?)", (str(SCHEMA_VERSION),))


def audit(actor: str, action: str, detail: dict | str = "") -> None:
    with conn() as c:
        c.execute("INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
                  (time.time(), actor, action, detail if isinstance(detail, str) else json.dumps(detail)))


def insert_event(e: dict[str, Any]) -> int | None:
    """Insert event; returns row id, or None if an identical event_key already exists (duplicate prevention)."""
    with conn() as c:
        try:
            cur = c.execute(
                """INSERT INTO events(event_key,ts,source,src_ip,dst_ip,dst_port,protocol,decision,category,risk_score,p_nonnormal,
                   model_version,validation_status,response_action,response_real,detail,session_id,pkts,bytes,status,ui) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (e["event_key"], e["ts"], e["source"], e.get("src_ip"), e.get("dst_ip"), e.get("dst_port"), e.get("protocol"),
                 e["decision"], e.get("category"), e.get("risk_score"), e.get("p_nonnormal"), e.get("model_version"),
                 e.get("validation_status"), e.get("response_action"), int(bool(e.get("response_real"))),
                 json.dumps(e.get("detail", {})), e.get("session_id"), e.get("pkts"), e.get("bytes"), e.get("status"), json.dumps(e.get("ui")) if e.get("ui") else None))
        except sqlite3.IntegrityError:
            return None
        eid = cur.lastrowid
        if e["decision"] in ("MALICIOUS", "QUARANTINED", "BEHAVIOR_TERMINATED", "SUSPICIOUS", "REQUIRES_VALIDATION"):
            sev = "HIGH" if e["decision"] in ("MALICIOUS", "QUARANTINED", "BEHAVIOR_TERMINATED") else "MEDIUM"
            c.execute("INSERT INTO incidents(event_id,ts,severity,summary) VALUES(?,?,?,?)",
                      (eid, e["ts"], sev, f'{e["decision"]}: {e.get("src_ip")} -> {e.get("dst_ip")}:{e.get("dst_port")}'))
        return eid


def _page(table: str, where: str, params: list, limit: int, offset: int, order: str = "id DESC") -> dict:
    limit = max(1, min(int(limit), 500)); offset = max(0, int(offset))
    with conn() as c:
        total = c.execute(f"SELECT COUNT(*) FROM {table} {where}", params).fetchone()[0]  # table/where are internal constants
        rows = [dict(r) for r in c.execute(f"SELECT * FROM {table} {where} ORDER BY {order} LIMIT ? OFFSET ?", [*params, limit, offset])]
    return {"total": total, "limit": limit, "offset": offset, "items": rows}


def list_events(limit=100, offset=0, decision: str | None = None, source: str | None = None) -> dict:
    cl, p = [], []
    if decision: cl.append("decision=?"); p.append(decision)
    if source: cl.append("source=?"); p.append(source)
    return _page("events", ("WHERE " + " AND ".join(cl)) if cl else "", p, limit, offset)


def list_incidents(limit=100, offset=0) -> dict: return _page("incidents", "", [], limit, offset)
def list_audit(limit=100, offset=0) -> dict: return _page("audit", "", [], limit, offset)


def save_url_result(url: str, verdict: str, detail: dict) -> None:
    with conn() as c:
        c.execute("INSERT INTO url_results(ts,url,verdict,detail) VALUES(?,?,?,?)", (time.time(), url[:2048], verdict, json.dumps(detail)))


def save_session(table: str, sid: str, label: str, status: str, stats: dict) -> None:
    assert table in ("pcap_sessions", "capture_sessions")
    col = "filename" if table == "pcap_sessions" else "interface"
    with conn() as c:
        c.execute(f"INSERT OR REPLACE INTO {table}(id,ts,{col},status,stats) VALUES(?,?,?,?,?)", (sid, time.time(), label, status, json.dumps(stats)))


def metrics() -> dict:
    with conn() as c:
        by_dec = {r[0]: r[1] for r in c.execute("SELECT decision,COUNT(*) FROM events GROUP BY decision")}
        by_src = {r[0]: r[1] for r in c.execute("SELECT source,COUNT(*) FROM events GROUP BY source")}
        talkers = [dict(r) for r in c.execute(
            "SELECT src_ip,dst_ip,COUNT(*) n FROM events WHERE src_ip IS NOT NULL GROUP BY src_ip,dst_ip ORDER BY n DESC LIMIT 8")]
        total = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        inc = c.execute("SELECT COUNT(*) FROM incidents WHERE status='OPEN'").fetchone()[0]
        validated = c.execute("SELECT COUNT(*) FROM events WHERE validation_status IS NOT NULL AND validation_status!='NOT_REQUIRED'").fetchone()[0]
    return {"total_events": total, "by_decision": by_dec, "by_source": by_src, "open_incidents": inc,
            "validated_events": validated, "top_talkers": talkers}


def purge_old() -> int:
    cutoff = time.time() - settings.retention_days * 86400
    with conn() as c:
        n = c.execute("DELETE FROM events WHERE ts<?", (cutoff,)).rowcount
        c.execute("DELETE FROM incidents WHERE ts<?", (cutoff,))
    return n


def get_event(eid: int) -> dict | None:
    with conn() as c:
        r = c.execute("SELECT * FROM events WHERE id=?", (eid,)).fetchone()
    if not r: return None
    d = dict(r); d["detail"] = json.loads(d["detail"] or "{}"); return d


# ---------------------------------------------------------------- UI feeds, guard log, intel, quarantine
def ui_events(limit: int = 300, source: str | None = None) -> list[dict]:
    """Stored events as UI flow objects (oldest first). The UI object is built by inspection_core at decision time."""
    with conn() as c:
        q = "SELECT id, ui FROM events WHERE ui IS NOT NULL" + (" AND source=?" if source else "") + " ORDER BY id DESC LIMIT ?"
        rows = list(c.execute(q, ([source] if source else []) + [max(1, min(limit, 1000))]))
    out = []
    for r in reversed(rows):
        u = json.loads(r["ui"]); u["id"] = r["id"]; out.append(u)
    return out


def summary(window_s: int = 190) -> dict:
    now = time.time()
    with conn() as c:
        row = c.execute("SELECT COUNT(*), COALESCE(SUM(pkts),0) FROM events WHERE status IN ('Normal','Suspicious','Attack')").fetchone()
        st = {r[0]: r[1] for r in c.execute("SELECT status, COUNT(*) FROM events WHERE status IS NOT NULL GROUP BY status")}
        cats = [(r[0], r[1]) for r in c.execute("SELECT category, COUNT(*) FROM events WHERE status='Attack' GROUP BY category")]
        hist = [(r[0], r[1], r[2]) for r in c.execute("SELECT CAST(ts/5 AS INTEGER) b, status, COUNT(*) FROM events WHERE ts>? AND status IS NOT NULL GROUP BY b, status", (now - window_s,))]
        alerts = c.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        unscored = c.execute("SELECT COUNT(*) FROM events WHERE decision IN ('MALFORMED','INSPECTION_UNAVAILABLE')").fetchone()[0]
        g = c.execute("SELECT COUNT(*) FROM guard_log").fetchone()[0]
        last = c.execute("SELECT source, ts FROM events ORDER BY id DESC LIMIT 1").fetchone()
    return {"flows": row[0], "packets": int(row[1]), "Normal": st.get("Normal", 0), "Suspicious": st.get("Suspicious", 0), "Attack": st.get("Attack", 0), "alerts": alerts,
            "unscored": unscored, "guard_entries": g, "byCatRaw": cats, "hist": hist, "last_source": last["source"] if last else None, "last_ts": last["ts"] if last else None, "now": now}


def add_guard(e: dict, source: str, session_id: str | None) -> int:
    with conn() as c:
        w = next((f for f in e["findings"] if f["sev"] == "drop"), e["findings"][0])
        cur = c.execute("INSERT INTO guard_log(ts,source,session_id,src_ip,dst_ip,dst_port,proto,part,rule,action,severity,entry) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        (e["t"], source, session_id, e["src"], e["dst"], e["port"], e["proto"], w["part"], w["id"], e["action"], e["severity"], json.dumps(e)))
        if e["action"] != "Warned":
            c.execute("INSERT INTO incidents(event_id,ts,severity,summary) VALUES(NULL,?,?,?)", (e["t"], e["severity"], f'Packet Guard {w["name"]}: {e["src"]} -> {e["dst"]}:{e["port"]} [{source}]'))
        return cur.lastrowid


def list_guard(limit: int = 150, source: str | None = None) -> list[dict]:
    with conn() as c:
        rows = list(c.execute("SELECT id, entry, source FROM guard_log" + (" WHERE source=?" if source else "") + " ORDER BY id DESC LIMIT ?", ([source] if source else []) + [limit]))
    return [{**json.loads(r["entry"]), "db_id": r["id"], "source": r["source"]} for r in rows]


def intel_list() -> list[dict]:
    with conn() as c: return [dict(r) for r in c.execute("SELECT * FROM reputation ORDER BY ts DESC")]


def intel_set(ip: str, kind: str, reason: str, origin: str) -> None:
    with conn() as c: c.execute("INSERT OR REPLACE INTO reputation(ip,kind,reason,origin,ts) VALUES(?,?,?,?,?)", (ip, kind, reason[:200], origin, time.time()))


def intel_del(ip: str) -> int:
    with conn() as c: return c.execute("DELETE FROM reputation WHERE ip=?", (ip,)).rowcount


def src_history(ip: str) -> dict:
    with conn() as c:
        r = c.execute("SELECT COUNT(*) n, SUM(status='Attack') a, SUM(status='Suspicious') s, MIN(ts) f, MAX(ts) l FROM events WHERE src_ip=?", (ip,)).fetchone()
    return {"events": r["n"] or 0, "attack": r["a"] or 0, "suspicious": r["s"] or 0, "first_seen": r["f"], "last_seen": r["l"]}


def quarantine_set(ip: str, reason: str, simulated: bool, status: str = "QUARANTINED", event_id: int | None = None) -> None:
    with conn() as c: c.execute("INSERT OR REPLACE INTO quarantine(src_ip,ts,reason,simulated,status,event_id) VALUES(?,?,?,?,?,?)", (ip, time.time(), reason[:200], int(simulated), status, event_id))


def quarantine_list() -> list[dict]:
    with conn() as c: return [dict(r) for r in c.execute("SELECT * FROM quarantine ORDER BY ts DESC")]


def reset_events() -> None:
    with conn() as c:
        for t in ("events", "incidents", "guard_log"): c.execute(f"DELETE FROM {t}")
