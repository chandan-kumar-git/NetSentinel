"""Conservative response policy. Real enforcement is OFF by default and impossible without (a) NETSENTINEL_ENFORCEMENT_ENABLED=true,
(b) mode AUTHORIZED_ENFORCEMENT, (c) a registered enforcement mechanism, and (d) explicit confirmation.
No mechanism ships with NetSentinel, so no packet is ever dropped by this code unless you add one deliberately."""
from __future__ import annotations
import logging, threading
from collections import OrderedDict
from typing import Any, Callable
from config import settings

log = logging.getLogger(__name__)
MODES = ("MONITOR_ONLY", "ALERT_ONLY", "SIMULATED_QUARANTINE", "AUTHORIZED_ENFORCEMENT")
ENFORCERS: dict[str, Callable[[dict], bool]] = {}   # e.g. {"firewall": my_block_fn}; empty by default
_done: "OrderedDict[str, dict]" = OrderedDict(); _lock = threading.Lock()


def _res(action: str, mode: str, real: bool, status: str, reason: str) -> dict[str, Any]:
    return {"action": action, "mode": mode, "real_action_executed": real, "status": status, "reason": reason}


def decide_response(event_key: str, decision: str, risk: float, mode: str | None = None, confirmed: bool = False, event: dict | None = None) -> dict[str, Any]:
    mode = mode or settings.response_mode
    if mode not in MODES: mode = "ALERT_ONLY"
    with _lock:
        if event_key in _done: return {**_done[event_key], "duplicate_suppressed": True}
    eligible = decision in ("MALICIOUS", "SUSPICIOUS", "REQUIRES_VALIDATION")
    if not eligible:
        out = _res("NONE", mode, False, "NOT_ELIGIBLE", f"Decision {decision} requires no response.")
    elif mode == "MONITOR_ONLY":
        out = _res("LOG_ONLY", mode, False, "LOGGED", "Monitor-only mode: recorded, no alert raised.")
    elif mode == "ALERT_ONLY" or decision != "MALICIOUS":
        out = _res("ALERT", mode, False, "ALERT_RAISED", "Alert raised for analyst review; no traffic affected.")
    elif mode == "SIMULATED_QUARANTINE":
        if risk >= settings.quarantine_risk: out = _res("SIMULATED_QUARANTINE", mode, False, "SIMULATED", "SIMULATION: host would be quarantined. No traffic was affected.")
        else: out = _res("ALERT", mode, False, "ALERT_RAISED", f"Risk {risk:.2f} below quarantine threshold {settings.quarantine_risk}.")
    else:  # AUTHORIZED_ENFORCEMENT
        if not settings.enforcement_enabled: out = _res("ALERT", mode, False, "ENFORCEMENT_DISABLED", "Enforcement not enabled in configuration; alert only.")
        elif not ENFORCERS: out = _res("ALERT", mode, False, "FAILED_NO_MECHANISM", "No enforcement mechanism registered; nothing was blocked.")
        elif not confirmed: out = _res("PENDING", mode, False, "PENDING_CONFIRMATION", "Manual confirmation required before enforcement.")
        else:
            try:
                ok = all(fn(event or {}) for fn in ENFORCERS.values())
                out = _res("ENFORCED" if ok else "ALERT", mode, ok, "EXECUTED" if ok else "FAILED", "Enforcement executed." if ok else "Enforcer reported failure.")
            except Exception as e:  # never let a failing enforcer break the pipeline
                log.error("enforcer failed: %s", type(e).__name__); out = _res("ALERT", mode, False, "FAILED", "Enforcer raised an error.")
    with _lock:
        _done[event_key] = out
        while len(_done) > 20000: _done.popitem(last=False)
    return out
