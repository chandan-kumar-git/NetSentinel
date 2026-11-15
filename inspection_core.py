"""Central behavior-first pipeline:
validate -> header/flow(+tail) analysis -> behavioral ML -> risk evaluation -> conditional payload validation -> decision -> response -> audit/persist.
Each stage is a pure, separately testable function."""
from __future__ import annotations
import hashlib, logging, math, threading, time, uuid
from collections import OrderedDict
from typing import Any, Callable
import database as db
import threat_intel as ti
from config import settings
from data_engine import FEATURES, pretty
from model_engine import ModelEngine
from payload_validator import INCONCLUSIVE, INVALID, UNAVAILABLE, VALID, validate_payload
from packet_guard import GuardRunner
from response_engine import decide_response

log = logging.getLogger(__name__)
SOURCES = ("LIVE_CAPTURE", "PCAP_ANALYSIS", "CSV_ANALYSIS", "SYNTHETIC_SIMULATION", "API_INPUT")
KNOWN_PROTO = {1, 6, 17, 58}
PIPELINE_ORDER = ["input_validation", "header_flow_analysis", "behavioral_ml", "risk_evaluation", "payload_validation", "final_decision", "response_policy", "audit_log"]


# ---- Stage 1
def validate_input(flow: dict[str, Any]) -> list[str]:
    errs = []
    if not isinstance(flow, dict): return ["input is not a mapping"]
    present = [f for f in FEATURES if flow.get(f) is not None]
    if len(present) < len(FEATURES) // 2: errs.append(f"only {len(present)} of {len(FEATURES)} features present")
    for f in present:
        try: v = float(flow[f])
        except (TypeError, ValueError): errs.append(f"{f} is not numeric"); continue
        if math.isnan(v) or math.isinf(v): errs.append(f"{f} is NaN/inf")
        elif v < 0: errs.append(f"{f} is negative")
    if not errs:
        if flow.get("total_packets") is not None and float(flow["total_packets"]) < 1: errs.append("total_packets < 1")
        if flow.get("dst_port") is not None and not 0 <= float(flow["dst_port"]) <= 65535: errs.append("dst_port out of range")
        if flow.get("start_ts") is not None and flow.get("end_ts") is not None and flow["end_ts"] < flow["start_ts"]: errs.append("end_ts before start_ts")
        if flow.get("caplen") is not None and flow.get("length") is not None and flow["caplen"] > flow["length"]: errs.append("captured length exceeds original length")
    return errs


# ---- Stage 2
def structural_analysis(flow: dict[str, Any], payload: bytes | None, protocol: str | None) -> dict[str, Any]:
    notes, p = [], flow.get("protocol_num")
    supported = p is None or int(p) in KNOWN_PROTO
    if not supported: notes.append(f"protocol {int(p)} not modelled; behavioural result may be unreliable")
    tail = {"applicable": False, "note": "Flow records have no protocol trailer; tail analysis is defined only for payloads of supported protocols."}
    if payload is not None and protocol == "http1-request":
        tail = {"applicable": True, "terminated": payload.find(b"\r\n\r\n") != -1,
                "trailing_bytes_after_headers": max(0, len(payload) - payload.find(b"\r\n\r\n") - 4) if payload.find(b"\r\n\r\n") != -1 else None}
    if flow.get("syn_count") is not None and flow.get("total_packets"):
        notes.append(f"SYN ratio {float(flow['syn_count']) / float(flow['total_packets']):.2f}")
    return {"protocol_supported": supported, "tail": tail, "notes": notes}


# ---- Stage 5
STATUS = {"NORMAL": "Normal", "VALIDATED_LEGITIMATE": "Normal", "LOG_ONLY": "Suspicious", "SUSPICIOUS": "Suspicious", "REQUIRES_VALIDATION": "Suspicious",
          "MALICIOUS": "Attack", "QUARANTINED": "Attack", "BEHAVIOR_TERMINATED": "Attack"}


def decide(pred: dict[str, Any], validation: dict[str, Any] | None, rule: dict | None = None, intel: dict | None = None) -> tuple[str, str]:
    """Conservative policy (see README table). Returns (decision, reason). Signature/intel evidence can raise concern, never lower it."""
    p, thr, risk, cat = pred["p_nonnormal"], pred["threshold"], pred["risk_score"], pred["category"]
    flagged = p >= thr
    bad_intel = bool(intel and intel["kind"] == "malicious")
    strong = flagged and cat not in ("normal", "anomaly") and (p >= settings.strong_probability or rule is not None or bad_intel)
    if not pred["requires_validation"] and rule is None:
        return "NORMAL", f"P(non-normal)={p:.3f} below the uncertain band; behaviour normal, payload inspection not needed."
    v = validation["validation_status"] if validation else UNAVAILABLE
    extra = (" Signature: " + rule["text"] + ".") if rule else ""
    extra += (" Source on local reputation list (" + intel["origin"].lower() + ").") if intel and intel["kind"] != "allow" else ""
    if not flagged:  # uncertain band, anomaly, or signature-only
        if v == VALID: return "VALIDATED_LEGITIMATE", "Uncertain behaviour; authorized integrity validation succeeded." + extra
        if v == INVALID: return "SUSPICIOUS", "Uncertain behaviour and payload validation failed." + extra
        if rule or pred.get("anomaly"): return "SUSPICIOUS", ("Unusual flow pattern not matching any trained class (Isolation Forest). " if pred.get("anomaly") else "") + "Validation " + v.lower() + "." + extra
        return "LOG_ONLY", "Uncertain behaviour; validation " + v.lower() + ". Logged, no action (conservative)." + extra
    if v == VALID:
        if strong: return "SUSPICIOUS", f"Validation succeeded but behavioural evidence is very strong (P={p:.2f}); override refused." + extra
        return "VALIDATED_LEGITIMATE", "Behaviour flagged; authorized validation confirmed legitimacy (override recorded)." + extra
    if v == INVALID:
        return ("MALICIOUS", "Strong behavioural evidence and failed payload validation." + extra) if strong else ("SUSPICIOUS", "Behaviour flagged and validation failed; evidence not strong enough for MALICIOUS." + extra)
    if strong: return "MALICIOUS", f"Strong behavioural evidence (P={p:.2f}); payload validation {v.lower()}, so the decision rests on behaviour alone." + extra
    if v == INCONCLUSIVE: return "REQUIRES_VALIDATION", "Behaviour flagged; payload validation inconclusive." + extra
    return "SUSPICIOUS", "Behaviour flagged; payload validation unavailable (encrypted, unsupported, or no payload)." + extra


def event_key(flow: dict, source: str, session_id: str | None) -> str:
    parts = [source, session_id or "", *(str(flow.get(k)) for k in ("src_ip", "dst_ip", "sport", "dst_port", "protocol_num", "start_ts", "end_ts", "total_packets", "total_bytes"))]
    if flow.get("start_ts") is None: parts.append(uuid.uuid4().hex)  # manual inputs carry no identity -> never deduped
    return hashlib.sha1("|".join(parts).encode()).hexdigest()


def _guess(pred: dict, rule: dict | None, status: str) -> str:
    if rule: return rule["guess"]
    c = pred["category"]
    if c == "anomaly": return "Unknown anomaly"
    if c != "normal": return pretty(c)
    return f"Suspicious (possibly {pretty(pred['likely_class'])})" if status == "Suspicious" else "Normal"


def build_ui(ev: dict, flow: dict, pred: dict, rule: dict | None, intel: dict | None, hist: dict | None) -> dict:
    status = STATUS.get(ev["decision"], "Suspicious"); p = pred["p_nonnormal"]
    z = {e["feature"]: e["z"] for e in pred["explanation"]}
    return {"kind": "flow", "event_key": ev["event_key"], "ts": ev["ts"], "source": ev["source"], "decision": ev["decision"], "status": status, "reason": ev["reason"],
            "guess": _guess(pred, rule, status), "sev": "High" if p >= max(settings.strong_probability, pred["threshold"]) else "Medium" if p >= pred["threshold"] else "Low",
            "src": flow.get("src_ip") or "(dataset row)", "dst": flow.get("dst_ip") or "(dataset row)", "sport": _int(flow.get("sport")) or 0, "port": _int(flow.get("dst_port")) or 0,
            "proto": flow.get("proto") or {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(_int(flow.get("protocol_num")) or 0, "IP"),
            "pkts": float(flow.get("total_packets") or 0), "bytes": float(flow.get("total_bytes") or 0), "dur": float(flow.get("duration") or 0),
            "syn": float(flow.get("syn_count") or 0), "rst": float(flow.get("rst_count") or 0), "label": flow.get("label"), "synthetic": ev["source"] == "SYNTHETIC_SIMULATION",
            "r": {"p": p, "ifN": pred.get("if_score"), "risk": pred["risk_score"], "fused": max(p, 0.9 if rule else 0.0), "thr": pred["threshold"], "rule": rule,
                  "classProbs": pred["class_probabilities"], "likely": pred["likely_class"]},
            "explanation": pred["explanation"], "validation": ev.get("validation"), "response": ev.get("response"), "intel": intel, "history": hist,
            "model": {"version": pred["model_version"], "family": pred["model_family"], "profile": pred["profile"], "calibrated": False}}


class Pipeline:
    def __init__(self, model: ModelEngine):
        self.model = model; self.listeners: list[Callable[[dict], None]] = []
        self._seen: "OrderedDict[str, bool]" = OrderedDict(); self._lock = threading.Lock()
        self.counters = {"processed": 0, "duplicates": 0, "payload_validations_invoked": 0}
        self.signatures = ti.Signatures(); self.guard = GuardRunner(settings.guard_mode, settings.guard_checksums)

    def _duplicate(self, key: str) -> bool:
        with self._lock:
            if key in self._seen: return True
            self._seen[key] = True
            while len(self._seen) > 100_000: self._seen.popitem(last=False)
            return False

    def process(self, flow: dict[str, Any], source: str = "API_INPUT", payload: bytes | None = None, protocol: str | None = None,
                context: dict | None = None, session_id: str | None = None, prediction: dict | None = None, persist: bool = True,
                confirmed: bool = False, label: str | None = None) -> dict[str, Any]:
        assert source in SOURCES
        if label: flow = {**flow, "label": label}
        key = event_key(flow, source, session_id)
        if self._duplicate(key):
            self.counters["duplicates"] += 1; return {"duplicate": True, "event_key": key}
        ev: dict[str, Any] = {"event_key": key, "ts": time.time(), "source": source, "session_id": session_id, "pipeline": PIPELINE_ORDER,
                              "src_ip": flow.get("src_ip"), "dst_ip": flow.get("dst_ip"), "dst_port": _int(flow.get("dst_port")),
                              "protocol": flow.get("proto") or flow.get("protocol_num"), "is_synthetic": source == "SYNTHETIC_SIMULATION"}
        errs = validate_input(flow)
        if errs:
            ev.update(decision="MALFORMED", reason="Input validation failed (recorded as a parsing error, not an attack): " + "; ".join(errs[:4]), detail={"errors": errs})
            return self._finish(ev, persist, confirmed)
        ev["structure"] = structural_analysis(flow, payload, protocol)
        pred = prediction or self.model.predict(flow)
        if pred.get("status") != "OK":
            ev.update(decision="INSPECTION_UNAVAILABLE", reason=pred.get("message", "model unavailable"), behavior=pred, detail={})
            return self._finish(ev, persist, confirmed)
        ev["behavior"] = pred; ev.update(category=pred["category"], risk_score=pred["risk_score"], p_nonnormal=pred["p_nonnormal"], model_version=pred["model_version"])
        validation = None
        if pred["requires_validation"]:
            self.counters["payload_validations_invoked"] += 1
            validation = validate_payload(payload, protocol, context)
        ev["validation"] = validation or {"validation_status": "NOT_REQUIRED", "reason": "Behaviour normal; secondary validation not invoked."}
        t = float(flow.get("start_ts") or ev["ts"])
        rule = self.signatures.check(flow, t) if settings.rules_enabled else None
        intel = ti.lookup(flow.get("src_ip")); hist = ti.correlate(flow.get("src_ip"))
        ev["decision"], ev["reason"] = decide(pred, validation, rule, intel)
        ev["rule"], ev["intel"] = rule, intel
        ev["detail"] = {"explanation": pred["explanation"], "structure": ev["structure"], "features": {k: flow.get(k) for k in FEATURES},
                        "identity": {k: flow.get(k) for k in ("src_ip", "dst_ip", "sport", "proto", "start_ts", "end_ts")}, "rule": rule, "intel": intel, "history": hist}
        ev["_ctx"] = (flow, pred, rule, intel, hist)
        return self._finish(ev, persist, confirmed)

    def _finish(self, ev: dict, persist: bool, confirmed: bool) -> dict:
        risk = float(ev.get("risk_score") or 0.0)
        ev["response"] = decide_response(ev["event_key"], ev["decision"], risk, confirmed=confirmed, event=ev)
        ev["response_action"], ev["response_real"] = ev["response"]["action"], ev["response"]["real_action_executed"]
        if ev["response"]["action"] == "SIMULATED_QUARANTINE": ev["decision"] = "QUARANTINED"   # simulated; response_real stays False
        if ev["response"]["action"] == "ENFORCED": ev["decision"] = "BEHAVIOR_TERMINATED"
        ev["validation_status"] = (ev.get("validation") or {}).get("validation_status")
        ev["duplicate"] = False; self.counters["processed"] += 1
        ctx = ev.pop("_ctx", None)
        if ctx:
            ev["ui"] = build_ui(ev, *ctx); ev["status"] = ev["ui"]["status"]; ev["pkts"] = ev["ui"]["pkts"]; ev["bytes"] = ev["ui"]["bytes"]
        if persist:
            try:
                ev["event_id"] = db.insert_event({**ev, "detail": {**ev.get("detail", {}), "reason": ev["reason"], "response": ev["response"],
                                                                   "validation": ev.get("validation")}})
                if ev.get("ui"): ev["ui"]["id"] = ev["event_id"]
                if ev["response"]["action"] in ("SIMULATED_QUARANTINE", "ENFORCED") and ev.get("src_ip"):
                    db.quarantine_set(ev["src_ip"], ev["reason"], simulated=not ev["response_real"], event_id=ev["event_id"])
                db.audit("system", "event_decision", {"event_key": ev["event_key"], "decision": ev["decision"], "source": ev["source"], "response": ev["response_action"]})
            except Exception:
                log.exception("persist failed")
        if ev.get("ui"): self._notify(ev["ui"])
        return ev

    def _notify(self, payload: dict) -> None:
        for fn in list(self.listeners):
            try: fn(payload)
            except Exception: log.exception("listener failed")

    def emit_guard(self, entry: dict, source: str, session_id: str | None = None, persist: bool = True) -> None:
        """Persist a Packet Guard finding and push it to live listeners."""
        if persist: entry["db_id"] = db.add_guard(entry, source, session_id)
        self._notify({"kind": "guard", "source": source, **entry})

    def process_batch(self, flows: list[dict], source: str, session_id: str | None = None, **kw) -> list[dict]:
        preds = self.model.predict_many(flows) if self.model.ready else [None] * len(flows)
        return [self.process(f, source, session_id=session_id, prediction=p, **kw) for f, p in zip(flows, preds)]


def _int(v: Any) -> int | None:
    try: return int(v)
    except (TypeError, ValueError): return None


def _public(ev: dict) -> dict:
    keep = ("event_id", "event_key", "ts", "source", "src_ip", "dst_ip", "dst_port", "protocol", "decision", "category", "risk_score", "p_nonnormal",
            "model_version", "validation_status", "response_action", "response_real", "reason", "is_synthetic")
    return {k: ev.get(k) for k in keep}
