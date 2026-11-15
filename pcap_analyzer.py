"""Offline capture analysis: streaming parser for classic PCAP (either byte order, us/ns) and PCAPNG (SHB/IDB/EPB/SPB),
Ethernet/VLAN, raw IP and Linux-SLL link layers, IPv4/IPv6, TCP/UDP/ICMP, and bidirectional flow aggregation.
Malformed or unsupported records are COUNTED and reported - never turned into fake packets or malicious verdicts.
Also provides FlowTable, shared with live capture."""
from __future__ import annotations
import ipaddress, struct, threading
from collections import OrderedDict
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator
from config import settings

PCAP_MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", "us"), b"\xa1\xb2\xc3\xd4": (">", "us"), b"\x4d\x3c\xb2\xa1": ("<", "ns"), b"\xa1\xb2\x3c\x4d": (">", "ns")}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
LINK_ETHERNET, LINK_RAW, LINK_RAW2, LINK_SLL = 1, 101, 12, 113
MAX_CAPLEN = 1 << 20
PROTO_NAME = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}


class PcapError(ValueError):
    """Raised for files that are not parseable captures at all."""


# ------------------------------------------------------------------ flow aggregation (shared with live capture)
class FlowTable:
    def __init__(self, idle_timeout: float | None = None, max_flows: int | None = None):
        self.idle = idle_timeout or settings.flow_idle_timeout_s; self.max = max_flows or settings.max_flows_in_memory
        self.flows: "OrderedDict[tuple, dict]" = OrderedDict(); self.evicted: list[dict] = []

    def add(self, p: dict[str, Any]) -> None:
        a, b = (p["src"], p["sport"]), (p["dst"], p["dport"])
        key = (p["proto"], *sorted([a, b]))
        f = self.flows.get(key)
        if f is None:
            f = self.flows[key] = dict(src=p["src"], dst=p["dst"], sport=p["sport"], dport=p["dport"], proto=p["proto"], start=p["ts"], last=p["ts"],
                                       fwd_p=0, bwd_p=0, fwd_b=0, bwd_b=0, iat=0.0, syn=0, fin=0, rst=0, psh=0, ack=0)
            if len(self.flows) > self.max:
                self.evicted.append(self.flows.popitem(last=False)[1])
        else:
            f["iat"] += max(0.0, p["ts"] - f["last"]); f["last"] = max(f["last"], p["ts"])
            self.flows.move_to_end(key)
        d = "fwd" if p["src"] == f["src"] and p["sport"] == f["sport"] else "bwd"
        f[d + "_p"] += 1; f[d + "_b"] += p["length"]
        fl = p.get("flags", 0)
        f["syn"] += bool(fl & 0x02); f["fin"] += bool(fl & 0x01); f["rst"] += bool(fl & 0x04); f["psh"] += bool(fl & 0x08); f["ack"] += bool(fl & 0x10)

    def pop_ready(self, now: float, force: bool = False) -> list[dict]:
        done, self.evicted = self.evicted, []
        for k in [k for k, f in self.flows.items() if force or now - f["last"] > self.idle]:
            done.append(self.flows.pop(k))
        return done


def flow_features(f: dict[str, Any]) -> dict[str, Any]:
    """Convert a finished flow to the canonical feature dict (+ identity fields that the model ignores)."""
    n = f["fwd_p"] + f["bwd_p"]; tb = f["fwd_b"] + f["bwd_b"]; dur = max(f["last"] - f["start"], 1e-6)
    return {"duration": dur, "total_packets": n, "total_bytes": tb, "fwd_packets": f["fwd_p"], "bwd_packets": f["bwd_p"], "mean_pkt_len": tb / max(n, 1),
            "pkt_rate": n / dur, "byte_rate": tb / dur, "mean_iat": f["iat"] / max(n - 1, 1), "syn_count": f["syn"], "fin_count": f["fin"],
            "rst_count": f["rst"], "psh_count": f["psh"], "ack_count": f["ack"], "dst_port": f["dport"], "protocol_num": f["proto"],
            "src_ip": f["src"], "dst_ip": f["dst"], "sport": f["sport"], "start_ts": f["start"], "end_ts": f["last"], "proto": PROTO_NAME.get(f["proto"], str(f["proto"]))}


# ------------------------------------------------------------------ packet decoding
def decode_packet(ts: float, link: int, data: bytes, origlen: int, stats: dict) -> dict[str, Any] | None:
    try:
        off = 0
        if link == LINK_ETHERNET:
            if len(data) < 14: raise ValueError("short ethernet")
            et = struct.unpack("!H", data[12:14])[0]; off = 14
            if et == 0x8100:
                if len(data) < 18: raise ValueError("short vlan")
                et = struct.unpack("!H", data[16:18])[0]; off = 18
        elif link == LINK_SLL:
            if len(data) < 16: raise ValueError("short sll")
            et = struct.unpack("!H", data[14:16])[0]; off = 16
        elif link in (LINK_RAW, LINK_RAW2):
            et = 0x0800 if data[:1] and data[0] >> 4 == 4 else 0x86DD if data[:1] and data[0] >> 4 == 6 else 0
        else:
            stats["unsupported_linktype"] += 1; return None
        if et not in (0x0800, 0x86DD):
            stats["non_ip"] += 1; return None
        ip = data[off:]
        if et == 0x0800:
            if len(ip) < 20 or ip[0] >> 4 != 4: raise ValueError("bad ipv4 header")
            ihl = (ip[0] & 0xF) * 4; tot = struct.unpack("!H", ip[2:4])[0]
            if ihl < 20 or len(ip) < ihl or (tot and tot < ihl): raise ValueError("inconsistent ipv4 lengths")
            fragf = struct.unpack("!H", ip[6:8])[0]; proto = ip[9]
            src, dst = str(ipaddress.IPv4Address(ip[12:16])), str(ipaddress.IPv4Address(ip[16:20])); l4 = ip[ihl:]; frag = bool(fragf & 0x3FFF)
            later_frag = bool(fragf & 0x1FFF)
        else:
            if len(ip) < 40 or ip[0] >> 4 != 6: raise ValueError("bad ipv6 header")
            proto = ip[6]; src, dst = str(ipaddress.IPv6Address(ip[8:24])), str(ipaddress.IPv6Address(ip[24:40])); l4 = ip[40:]; frag = later_frag = False
            for _ in range(8):  # skip extension headers
                if proto in (0, 43, 60) and len(l4) >= 8: proto, l4 = l4[0], l4[(l4[1] + 1) * 8:]
                elif proto == 44 and len(l4) >= 8: frag = True; later_frag = bool(struct.unpack("!H", l4[2:4])[0] >> 3); proto, l4 = l4[0], l4[8:]
                else: break
        if frag: stats["fragments"] += 1
        sport = dport = flags = 0
        if later_frag:
            pass  # no transport header in non-first fragments
        elif proto == 6:
            if len(l4) < 20: raise ValueError("truncated tcp")
            sport, dport = struct.unpack("!HH", l4[:4]); flags = l4[13]
        elif proto == 17:
            if len(l4) < 8: raise ValueError("truncated udp")
            sport, dport = struct.unpack("!HH", l4[:4])
        elif proto not in (1, 58):
            stats["other_l4"] += 1
        return {"ts": ts, "src": src, "dst": dst, "sport": sport, "dport": dport, "proto": proto, "length": origlen or len(data),
                "caplen": len(data), "flags": flags, "fragment": frag}
    except (ValueError, struct.error, ipaddress.AddressValueError) as e:
        stats["malformed"] += 1
        if len(stats["errors"]) < 10: stats["errors"].append(f"packet {stats['packets_read']}: {e}")
        return None


# ------------------------------------------------------------------ container readers
def _iter_pcap(f: BinaryIO, stats: dict) -> Iterator[tuple]:
    magic = f.read(4); bo, prec = PCAP_MAGICS[magic]
    hdr = f.read(20)
    if len(hdr) < 20: raise PcapError("truncated pcap global header")
    link = struct.unpack(bo + "I", hdr[16:20])[0]; stats.update(format="pcap", byte_order="little" if bo == "<" else "big", ts_precision=prec, linktype=link)
    div = 1e9 if prec == "ns" else 1e6
    while True:
        rh = f.read(16)
        if not rh: return
        if len(rh) < 16: stats["truncated_file"] = True; return
        s, frac, cap, orig = struct.unpack(bo + "IIII", rh)
        if cap > MAX_CAPLEN: stats["errors"].append("record length implausible; stopping"); stats["malformed"] += 1; return
        data = f.read(cap)
        if len(data) < cap: stats["truncated_file"] = True; return
        yield s + frac / div, link, data, orig


def _iter_pcapng(f: BinaryIO, stats: dict) -> Iterator[tuple]:
    bo, ifaces = "<", []
    stats.update(format="pcapng")
    last_ts = 0.0
    while True:
        h = f.read(8)
        if not h: return
        if len(h) < 8: stats["truncated_file"] = True; return
        if h[:4] == PCAPNG_MAGIC:
            bom = f.read(4)
            if bom == b"\x4d\x3c\x2b\x1a": bo = "<"
            elif bom == b"\x1a\x2b\x3c\x4d": bo = ">"
            else: raise PcapError("invalid pcapng byte-order magic")
            btype, blen = 0x0A0D0D0A, struct.unpack(bo + "I", h[4:8])[0]; body = bom + f.read(max(blen - 12, 0)); ifaces = []
            stats["byte_order"] = "little" if bo == "<" else "big"
            if len(body) < blen - 8: stats["truncated_file"] = True; return
            continue
        btype, blen = struct.unpack(bo + "II", h)
        if blen < 12 or blen > MAX_CAPLEN + 64 or blen % 4: stats["errors"].append("invalid pcapng block length; stopping"); stats["malformed"] += 1; return
        body = f.read(blen - 8)
        if len(body) < blen - 8: stats["truncated_file"] = True; return
        body = body[:-4]
        if btype == 1 and len(body) >= 8:  # IDB
            link = struct.unpack(bo + "H", body[:2])[0]; res, o = 1e6, 8
            while o + 4 <= len(body):
                code, ln = struct.unpack(bo + "HH", body[o:o + 4])
                if code == 0: break
                if code == 9 and ln >= 1:
                    v = body[o + 4]; res = float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** v)
                o += 4 + ((ln + 3) & ~3)
            ifaces.append((link, res)); stats["linktype"] = link
        elif btype == 6 and len(body) >= 20:  # EPB
            iid, th, tl, cap, orig = struct.unpack(bo + "IIIII", body[:20])
            if iid >= len(ifaces) or 20 + cap > len(body): stats["malformed"] += 1; continue
            link, res = ifaces[iid]; last_ts = ((th << 32) | tl) / res
            yield last_ts, link, body[20:20 + cap], orig
        elif btype == 3 and len(body) >= 4 and ifaces:  # SPB (no timestamp)
            orig = struct.unpack(bo + "I", body[:4])[0]; yield last_ts, ifaces[0][0], body[4:4 + orig], orig


def new_stats() -> dict[str, Any]:
    return {"format": None, "packets_read": 0, "packets_decoded": 0, "non_ip": 0, "unsupported_linktype": 0, "malformed": 0, "fragments": 0,
            "other_l4": 0, "truncated_file": False, "flows": 0, "errors": [], "cancelled": False, "protocols": {}, "guard_rejected": 0, "halted": False}


def analyze_file(path: str | Path, on_flows: Callable[[list[dict]], None], progress: Callable[[dict], None] | None = None,
                 cancel: threading.Event | None = None, batch: int = 256, guard=None, on_guard: Callable[[dict], None] | None = None) -> dict[str, Any]:
    """Stream-parse `path`; call on_flows(list_of_feature_dicts) per batch. Memory is bounded by FlowTable.max and `batch`."""
    p = Path(path); size = p.stat().st_size
    if size == 0: raise PcapError("empty file")
    if size > settings.max_upload_bytes: raise PcapError("file exceeds upload limit")
    stats, table, pending = new_stats(), FlowTable(), []

    def emit(flows: list[dict]) -> None:
        for fl in flows:
            pending.append(flow_features(fl)); stats["flows"] += 1
            if len(pending) >= batch: on_flows(pending[:]); pending.clear()

    with p.open("rb") as f:
        magic = f.read(4); f.seek(0)
        if magic in PCAP_MAGICS: it = _iter_pcap(f, stats)
        elif magic == PCAPNG_MAGIC: it = _iter_pcapng(f, stats)
        else: raise PcapError("not a PCAP/PCAPNG file (unrecognized magic number)")
        for ts, link, data, orig in it:
            if cancel is not None and cancel.is_set(): stats["cancelled"] = True; break
            stats["packets_read"] += 1
            if guard is not None and link in (LINK_ETHERNET, LINK_RAW, LINK_RAW2):
                ok, ent = guard.check(data, ts, snap=len(data) < orig, ip=14 if link == LINK_ETHERNET else 0)
                if ent and on_guard: on_guard(ent)
                if not ok:
                    stats["guard_rejected"] += 1
                    if guard.halted: stats["halted"] = True; break
                    continue
            rec = decode_packet(ts, link, data, orig, stats)
            if rec:
                stats["packets_decoded"] += 1; table.add(rec)
                n = PROTO_NAME.get(rec["proto"], str(rec["proto"])); stats["protocols"][n] = stats["protocols"].get(n, 0) + 1
            if stats["packets_read"] % 1000 == 0:
                emit(table.pop_ready(ts))
                if progress: progress({"packets_read": stats["packets_read"], "bytes_read": f.tell(), "total_bytes": size})
        emit(table.pop_ready(0, force=True))
    if pending: on_flows(pending[:])
    if progress: progress({"packets_read": stats["packets_read"], "bytes_read": size, "total_bytes": size})
    return stats
