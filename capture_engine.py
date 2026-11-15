"""Authorized live capture via Scapy (optional dependency). Capture only runs on an interface the operator explicitly selects.
Packets -> bounded queue -> worker aggregates flows -> pipeline (source=LIVE_CAPTURE). Needs admin/root (or CAP_NET_RAW) and, on Windows, Npcap."""
from __future__ import annotations
import logging, queue, threading, time, uuid
from typing import Any
import database as db
from config import settings
from inspection_core import Pipeline
from pcap_analyzer import FlowTable, flow_features

log = logging.getLogger(__name__)


def list_interfaces() -> dict[str, Any]:
    try:
        from scapy.all import get_if_list
        return {"available": True, "interfaces": list(get_if_list())}
    except Exception as e:
        return {"available": False, "interfaces": [], "error": f"Scapy unavailable ({type(e).__name__}). Install scapy (+Npcap on Windows) and run with capture privileges."}


class CaptureEngine:
    def __init__(self, pipeline: Pipeline):
        self.pipeline = pipeline; self.q: queue.Queue = queue.Queue(maxsize=settings.capture_queue_size)
        self.stop_ev, self.paused = threading.Event(), False
        self.threads: list[threading.Thread] = []; self.state = "STOPPED"; self.error: str | None = None
        self.stats = {"packets_seen": 0, "dropped_queue_full": 0, "flows_emitted": 0}; self.sid = ""; self.iface = ""

    def status(self) -> dict[str, Any]:
        return {"state": self.state, "interface": self.iface, "session_id": self.sid, "error": self.error, "mode_label": "LIVE CAPTURE", **self.stats, "queue_depth": self.q.qsize()}

    def start(self, interface: str) -> dict[str, Any]:
        if self.state in ("RUNNING", "PAUSED"): return {**self.status(), "error": "capture already running"}
        ifs = list_interfaces()
        if not ifs["available"]: self.state, self.error = "UNAVAILABLE", ifs["error"]; return self.status()
        if interface not in ifs["interfaces"]: self.state, self.error = "UNAVAILABLE", f"unknown interface '{interface}'"; return self.status()
        self.stop_ev.clear(); self.paused = False; self.error = None; self.iface = interface; self.sid = uuid.uuid4().hex[:12]
        self.stats = {"packets_seen": 0, "dropped_queue_full": 0, "flows_emitted": 0}; self.state = "RUNNING"
        self.threads = [threading.Thread(target=self._sniff, daemon=True), threading.Thread(target=self._worker, daemon=True)]
        for t in self.threads: t.start()
        db.save_session("capture_sessions", self.sid, interface, "RUNNING", self.stats); db.audit("operator", "capture_start", {"interface": interface})
        return self.status()

    def pause(self) -> dict: 
        if self.state == "RUNNING": self.paused, self.state = True, "PAUSED"
        return self.status()

    def resume(self) -> dict:
        if self.state == "PAUSED": self.paused, self.state = False, "RUNNING"
        return self.status()

    def stop(self) -> dict:
        if self.state in ("STOPPED", "UNAVAILABLE"): return self.status()
        self.stop_ev.set()
        for t in self.threads: t.join(timeout=5)
        self.state = "STOPPED"; db.save_session("capture_sessions", self.sid, self.iface, "STOPPED", self.stats); db.audit("operator", "capture_stop", {"session": self.sid})
        return self.status()

    # -- internals
    def _sniff(self) -> None:
        try:
            from scapy.all import sniff
            sniff(iface=self.iface, prn=self._on_packet, store=False, stop_filter=lambda _p: self.stop_ev.is_set(), timeout=None)
        except Exception as e:  # PermissionError, OSError, missing Npcap ...
            self.error = f"capture failed: {type(e).__name__}: {e}. Run with administrator/root privileges (or CAP_NET_RAW)."; self.state = "ERROR"; self.stop_ev.set()

    def _on_packet(self, pkt) -> None:
        if self.paused: return
        g = self.pipeline.guard
        if g.mode != "off":
            try:
                raw = bytes(pkt); ok, ent = g.check(raw, float(pkt.time), snap=False, ip=14 if pkt.haslayer("Ether") else 0)
            except Exception: ok, ent = True, None
            if ent: self.pipeline.emit_guard(ent, "LIVE_CAPTURE", self.sid)
            if g.halted and self.state == "RUNNING":
                self.state = "HALTED"; self.error = f"Packet Guard halted the capture: {g.halted['findings'][0]['name']} from {g.halted['src']}"; self.stop_ev.set()
            if not ok: return
        rec = scapy_to_record(pkt)
        if rec: self.ingest(rec)

    def ingest(self, rec: dict) -> None:
        """Thread-safe entry for decoded packet records (also used by tests)."""
        self.stats["packets_seen"] += 1
        try: self.q.put_nowait(rec)
        except queue.Full: self.stats["dropped_queue_full"] += 1

    def _worker(self) -> None:
        table, last_flush = FlowTable(), time.time()
        while not (self.stop_ev.is_set() and self.q.empty()):
            try: table.add(self.q.get(timeout=0.5))
            except queue.Empty: pass
            if time.time() - last_flush > 2:
                self._emit(table.pop_ready(time.time())); last_flush = time.time()
        self._emit(table.pop_ready(0, force=True))

    def _emit(self, flows: list[dict]) -> None:
        if flows:
            self.stats["flows_emitted"] += len(flows)
            self.pipeline.process_batch([flow_features(f) for f in flows], "LIVE_CAPTURE", session_id=self.sid)


def scapy_to_record(pkt) -> dict | None:
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if ip is None: return None
    proto, sport, dport, flags = 0, 0, 0, 0
    if pkt.haslayer(TCP): t = pkt[TCP]; proto, sport, dport, flags = 6, t.sport, t.dport, int(t.flags)
    elif pkt.haslayer(UDP): u = pkt[UDP]; proto, sport, dport = 17, u.sport, u.dport
    elif pkt.haslayer(ICMP): proto = 1
    else: proto = int(getattr(ip, "proto", getattr(ip, "nh", 0)))
    return {"ts": float(pkt.time), "src": ip.src, "dst": ip.dst, "sport": sport, "dport": dport, "proto": proto, "length": len(pkt), "caplen": len(pkt), "flags": flags}
