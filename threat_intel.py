"""Layer 4: threat intelligence and IP reputation. Everything here is LOCAL: user-managed records, labeled synthetic seed records,
rule-based signatures over a sliding window, and correlation with stored history. Nothing is claimed to be externally verified:
`EXTERNAL` records exist only if you add them yourself, and no external feed is configured by default."""
from __future__ import annotations
import threading
from collections import defaultdict, deque
from typing import Any
import database as db

SEED = [("203.0.113.9", "suspicious", "Synthetic watchlist entry: beacon-like repeat contact (TEST-NET-3 documentation address)"),
        ("198.51.100.23", "suspicious", "Synthetic watchlist entry: scanning history (TEST-NET-2 documentation address)"),
        ("192.0.2.66", "malicious", "Synthetic watchlist entry: brute-force history (TEST-NET-1 documentation address)")]
_cache: dict[str, dict] = {}; _lock = threading.Lock()


def seed_defaults() -> None:
    if not db.intel_list():
        for ip, k, r in SEED: db.intel_set(ip, k, r, "SYNTHETIC")
    reload()


def reload() -> None:
    with _lock: _cache.clear(); _cache.update({r["ip"]: r for r in db.intel_list()})


def lookup(ip: str | None) -> dict[str, Any] | None:
    if not ip: return None
    r = _cache.get(ip)
    return {"ip": ip, "kind": r["kind"], "reason": r["reason"], "origin": r["origin"],
            "origin_note": {"USER": "added by a local user", "SYNTHETIC": "synthetic demonstration record", "EXTERNAL": "imported by the operator; not verified by NetSentinel"}.get(r["origin"], "")} if r else None


def add(ip: str, kind: str, reason: str, origin: str = "USER") -> None:
    if kind not in ("suspicious", "malicious", "allow"): raise ValueError("kind must be suspicious, malicious or allow")
    if origin not in ("USER", "SYNTHETIC", "EXTERNAL"): raise ValueError("bad origin")
    db.intel_set(ip, kind, reason, origin); reload()


def remove(ip: str) -> bool:
    n = db.intel_del(ip); reload(); return bool(n)


class Signatures:
    """Sliding-window signature rules (per source): SYN flood, port scan, SSH brute force."""
    def __init__(self): self.win: dict[str, deque] = defaultdict(deque); self.lock = threading.Lock()

    def check(self, f: dict[str, Any], t: float) -> dict[str, str] | None:
        src = f.get("src_ip")
        if not src: return None
        pk, syn, dur, port = float(f.get("total_packets") or 0), float(f.get("syn_count") or 0), float(f.get("duration") or 0), int(f.get("dst_port") or 0)
        with self.lock:
            w = self.win[src]; w.append((t, port, pk <= 2 and syn <= 2, port == 22 and 6 <= pk <= 25 and dur < 4))
            while w and w[0][0] < t - 10: w.popleft()
            if len(self.win) > 5000: self.win.clear()
            if syn >= 20 and pk >= 100: return {"guess": "SYN flood", "text": f"SYN flood signature: {int(syn)} SYNs in one flow"}
            ports = {e[1] for e in w if e[2] and e[0] > t - 5}
            if pk <= 2 and syn <= 2 and len(ports) >= 12: return {"guess": "Port scan", "text": f"Port scan signature: {len(ports)} ports in 5 s"}
            sh = sum(1 for e in w if e[3])
            if port == 22 and 6 <= pk <= 25 and dur < 4 and sh >= 5: return {"guess": "SSH brute force", "text": f"SSH brute-force signature: {sh} short logins in 10 s"}
        return None


def correlate(ip: str | None) -> dict[str, Any] | None:
    """Historical event correlation from this system's own stored events."""
    if not ip: return None
    h = db.src_history(ip)
    return h if h["events"] else None
