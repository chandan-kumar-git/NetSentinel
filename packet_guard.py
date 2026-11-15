"""Packet Guard: header / payload / tail inspection of raw Ethernet frames (Layer 1 DPI).
Python port of the UI's original checks, so they run on real captured bytes. Findings are evidence; a rejected packet is
*excluded from flow building / ML*, it is NOT dropped from the network (this system is passive unless an enforcer is registered)."""
from __future__ import annotations
import math, re, zlib
from typing import Any

RULES: list[tuple[str, str, str, str]] = [
 ("short", "Header", "drop", "Frame too short"), ("ip-version", "Header", "drop", "Not IPv4"), ("ip-ihl", "Header", "drop", "Bad IP header length"),
 ("ip-len", "Header", "drop", "Bad IP total length"), ("ip-checksum", "Header", "drop", "IP header checksum wrong"), ("ttl", "Header", "drop", "TTL is zero"),
 ("bad-src", "Header", "drop", "Impossible source address"), ("land", "Header", "drop", "Source equals destination"), ("ip-flags", "Header", "drop", "Reserved IP flag set"),
 ("frag-size", "Header", "drop", "Oversized fragment (ping of death)"), ("frag-tiny", "Header", "drop", "Tiny TCP fragment"), ("port-zero", "Header", "drop", "Port 0 used"),
 ("tcp-short", "Header", "drop", "TCP header cut short"), ("tcp-offset", "Header", "drop", "Bad TCP data offset"), ("tcp-flags", "Header", "drop", "Illegal TCP flag combination"),
 ("tcp-checksum", "Header", "drop", "TCP checksum wrong"), ("udp-len", "Header", "drop", "UDP length mismatch"), ("udp-checksum", "Header", "drop", "UDP checksum wrong"),
 ("icmp-checksum", "Header", "drop", "ICMP checksum wrong"), ("proto", "Header", "warn", "Unusual IP protocol"),
 ("sqli", "Payload", "drop", "SQL injection pattern"), ("traversal", "Payload", "drop", "Path traversal pattern"), ("xss", "Payload", "drop", "Script injection pattern"),
 ("cmdinj", "Payload", "drop", "Shell command injection"), ("log4j", "Payload", "drop", "JNDI lookup string"), ("nopsled", "Payload", "drop", "NOP sled (shellcode)"),
 ("dns-malformed", "Payload", "drop", "Malformed DNS message"), ("proto-mismatch", "Payload", "warn", "Data does not match the port"),
 ("high-entropy", "Payload", "warn", "Encrypted-looking data on a plaintext port"),
 ("truncated", "Tail", "drop", "Packet cut short"), ("trailer", "Tail", "drop", "Extra bytes after the packet"), ("pad-leak", "Tail", "warn", "Non-zero frame padding"),
 ("fcs", "Tail", "drop", "Frame check sequence wrong")]
RULE = {r[0]: {"part": r[1], "sev": r[2], "name": r[3]} for r in RULES}
RX = {"sqli": re.compile(r"union\s+(all\s+)?select|'\s*or\s*'?\d+'?\s*=\s*'?\d+|;\s*drop\s+table|xp_cmdshell", re.I),
      "traversal": re.compile(r"(\.\.[/\\]){2,}|%2e%2e%2f", re.I), "xss": re.compile(r"<script[\s>]|javascript:|onerror\s*=", re.I),
      "cmdinj": re.compile(r";\s*(cat|wget|curl|nc|bash|sh)\s|/bin/(ba)?sh|cmd\.exe|powershell\s+-enc", re.I), "log4j": re.compile(r"\$\{jndi:", re.I),
      "nopsled": re.compile(r"\x90{16,}")}
PAY_TEXT = {"sqli": "Looks like a SQL injection attempt", "traversal": "Tries to climb out of the web root with ../", "xss": "Contains a script injection",
            "cmdinj": "Contains a shell command to run on the server", "log4j": "Contains a ${jndi:} lookup (Log4Shell style)", "nopsled": "Contains a long run of 0x90 bytes (shellcode landing pad)"}


def sum16(b: bytes, s: int, n: int, acc: int = 0) -> int:
    e, i = s + n, s
    while i + 1 < e: acc += (b[i] << 8) | b[i + 1]; i += 2
    if i < e: acc += b[i] << 8
    return acc


def fold16(a: int) -> int:
    while a >> 16: a = (a & 0xFFFF) + (a >> 16)
    return a


def _entropy(b: bytes) -> float:
    if not b: return 0.0
    c = [0] * 256
    for v in b: c[v] += 1
    return -sum(k / len(b) * math.log2(k / len(b)) for k in c if k)


def _dotted(b: bytes, o: int) -> str: return ".".join(str(x) for x in b[o:o + 4])
def _u16(b: bytes, o: int) -> int: return (b[o] << 8) | b[o + 1]


def inspect_packet(b: bytes, fcs: bool = False, checksums: bool = True, snap: bool = False, first=True, ip: int = 14) -> dict[str, Any]:
    """Inspect one Ethernet frame (ip=14) or raw IP packet (ip=0). Returns {findings, info, drop, warn}."""
    F: list[dict] = []
    info = {"proto": "?", "src": "?", "dst": "?", "sport": 0, "dport": 0, "len": len(b)}

    def add(i: str, msg: str) -> None: F.append({"id": i, **RULE[i], "msg": msg})
    def res() -> dict: return {"findings": F, "info": info, "drop": any(f["sev"] == "drop" for f in F), "warn": any(f["sev"] == "warn" for f in F)}
    eth, n = ip == 14, len(b)
    if fcs:
        if n < 18: add("short", f"Frame is only {n} bytes"); return res()
        got, want = int.from_bytes(b[n - 4:n], "little"), zlib.crc32(b[:n - 4]) & 0xFFFFFFFF
        if got != want: add("fcs", f"Stored check value 0x{got:08x} does not match the computed 0x{want:08x}")
        n -= 4
    if n < ip + 20: add("short", f"Frame has {n} bytes, an IPv4 header needs {ip + 20}"); return res()
    ver, ihl = b[ip] >> 4, (b[ip] & 15) * 4
    if ver != 4: add("ip-version", f"Version field is {ver}"); return res()
    if ihl < 20 or ip + ihl > n: add("ip-ihl", f"Header length field says {ihl} bytes"); return res()
    tl, ttl, proto, fl = _u16(b, ip + 2), b[ip + 8], b[ip + 9], _u16(b, ip + 6)
    off, mf = (fl & 0x1FFF) * 8, bool(fl & 0x2000)
    info["src"], info["dst"] = _dotted(b, ip + 12), _dotted(b, ip + 16)
    info["proto"] = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, f"IP/{proto}")
    if checksums and fold16(sum16(b, ip, ihl)) != 0xFFFF: add("ip-checksum", "Header checksum does not verify")
    if tl < ihl: add("ip-len", f"Total length {tl} is smaller than the header ({ihl})")
    if ttl == 0: add("ttl", "TTL is 0, a router should have discarded this")
    if b[ip + 12] == 0 or b[ip + 12] >= 224: add("bad-src", f"Source {info['src']} cannot be a host address")
    if info["src"] == info["dst"]: add("land", f"Source and destination are both {info['src']}")
    if fl & 0x8000: add("ip-flags", "The reserved flag bit is set")
    if off and off + max(tl - ihl, 0) > 65535: add("frag-size", f"Fragment ends at byte {off + tl - ihl}, past the 65535 limit")
    if 0 < off < 16 and proto == 6: add("frag-tiny", f"Fragment at offset {off} can overwrite the TCP header")
    if tl >= ihl and tl > n - ip and not snap: add("truncated", f"IP header says {tl} bytes but only {n - ip} arrived")
    l4, seg = ip + ihl, min(tl, n - ip) - ihl
    whole, ps = (not mf and off == 0 and tl - ihl == seg and seg >= 0), -1
    if off == 0 and tl >= ihl:
        if proto == 6:
            if seg < 20: add("tcp-short", f"Only {seg} bytes left for the TCP header")
            else:
                sp, dp, doff, f = _u16(b, l4), _u16(b, l4 + 2), (b[l4 + 12] >> 4) * 4, b[l4 + 13] & 0x3F
                info["sport"], info["dport"] = sp, dp
                if doff < 20 or doff > tl - ihl: add("tcp-offset", f"Data offset says {doff} bytes of TCP header")
                else: ps = l4 + doff
                if sp == 0 or dp == 0: add("port-zero", "Port 0 is reserved and never used by real traffic")
                why = ("NULL scan: no flags set" if f == 0 else "SYN and FIN set together" if f & 3 == 3 else "SYN and RST set together" if f & 6 == 6 else
                       "FIN, PSH and URG set together (Xmas scan)" if f & 0x29 == 0x29 else "FIN without ACK" if f == 1 else "")
                if why: add("tcp-flags", why)
                if checksums and whole and fold16(sum16(b, ip + 12, 8) + 6 + (tl - ihl) + sum16(b, l4, tl - ihl)) != 0xFFFF: add("tcp-checksum", "Checksum does not verify")
        elif proto == 17:
            if seg < 8: add("udp-len", f"Only {seg} bytes left for the UDP header")
            else:
                ul = _u16(b, l4 + 4); info["sport"], info["dport"] = _u16(b, l4), _u16(b, l4 + 2); ps = l4 + 8
                if ul != tl - ihl: add("udp-len", f"UDP says {ul} bytes, IP says {tl - ihl}")
                elif checksums and whole and _u16(b, l4 + 6) != 0 and fold16(sum16(b, ip + 12, 8) + 17 + ul + sum16(b, l4, ul)) != 0xFFFF: add("udp-checksum", "Checksum does not verify")
        elif proto == 1:
            if seg >= 8:
                ps = l4 + 8
                if checksums and whole and fold16(sum16(b, l4, tl - ihl)) != 0xFFFF: add("icmp-checksum", "Checksum does not verify")
        else: add("proto", f"IP protocol {proto} is not TCP, UDP or ICMP")
    pe = ip + min(tl, n - ip)
    if 0 <= ps < pe: _check_payload(b[ps:pe], info, add, first(info) if callable(first) else first)
    end = ip + tl
    if tl >= ihl and n > end and any(b[end:n]):
        if eth and n <= 60: add("pad-leak", f"{n - end} padding bytes after the packet are not zero (can leak memory)")
        else: add("trailer", f"{n - end} unexpected bytes follow the end of the IP packet")
    return res()


def _check_payload(pl: bytes, info: dict, add, first: bool) -> None:
    ln, s = len(pl), pl[:2000].decode("latin-1")
    for k in ("sqli", "traversal", "xss", "cmdinj", "log4j", "nopsled"):
        if RX[k].search(s): add(k, PAY_TEXT[k])
    tcp, dp = info["proto"] == "TCP", info["dport"]
    if first and tcp and dp in (80, 8080) and ln >= 4 and not re.match(r"(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT|HTTP/1)", s):
        add("proto-mismatch", f"Port {dp} carries data that does not start like HTTP")
    if first and tcp and dp in (443, 8443) and ln >= 5:
        t, v = pl[0], _u16(pl, 1)
        if t < 20 or t > 23 or v < 0x0301 or v > 0x0304: add("proto-mismatch", f"Port {dp} carries data that is not a TLS record")
    if info["proto"] == "UDP" and dp == 53:
        if ln < 12: add("dns-malformed", f"DNS message is only {ln} bytes")
        else:
            qd = _u16(pl, 4)
            if qd == 0 or qd > 8: add("dns-malformed", f"Question count {qd} is not plausible")
            elif ln > 512: add("proto-mismatch", f"DNS query of {ln} bytes (possible tunnelling)")
    if ln >= 512 and dp in (80, 8080, 25, 53, 21, 23) and _entropy(pl) > 7.4: add("high-entropy", f"Entropy {_entropy(pl):.1f} of 8 on a plaintext port")


def part_bounds(b: bytes, fcs: bool = False) -> tuple[int, int]:
    """Header end / payload end offsets (for the header | payload | tail display)."""
    n = len(b) - (4 if fcs else 0)
    if n < 34: return n, n
    ihl = (b[14] & 15) * 4
    if ihl < 20 or 14 + ihl > n: ihl = 20
    pr = b[23]; l4 = (b[14 + ihl + 12] >> 4) * 4 if pr == 6 and 14 + ihl + 12 < n else 8
    if not 8 <= l4 <= 60: l4 = 20 if pr == 6 else 8
    he = min(14 + ihl + l4, n); tl = (b[16] << 8) | b[17]
    return he, max(he, min(14 + tl, n))


def entry_for(b: bytes, rep: dict, fcs: bool = False) -> dict[str, Any]:
    """Serializable log entry (first 256 bytes kept as hex, nothing else about the payload)."""
    w = next((f for f in rep["findings"] if f["sev"] == "drop"), rep["findings"][0] if rep["findings"] else None)
    he, pe = part_bounds(b, fcs)
    return {"src": rep["info"]["src"], "dst": rep["info"]["dst"], "port": rep["info"]["dport"], "proto": rep["info"]["proto"], "len": len(b),
            "part": w["part"] if w else None, "findings": rep["findings"], "drop": rep["drop"], "warn": rep["warn"], "fcs": fcs, "he": he, "pe": pe, "pkt_hex": b[:256].hex()}


class GuardRunner:
    """Stateful guard for one capture/upload session. Modes: drop (reject from analysis + alert), block (also reject that source for 30 s of capture time),
    halt (reject and stop), alert (record only, packet still analysed), off. 'Reject' means excluded from flow building - nothing is removed from any network."""
    TITLE = {"Header": "Malformed header", "Payload": "Malicious payload", "Tail": "Corrupt tail"}

    def __init__(self, mode: str = "drop", checksums: bool = True):
        self.mode, self.checksums = mode, checksums
        self.stats = {"inspected": 0, "passed": 0, "rejected": 0, "flagged": 0, "blocked": 0, "byPart": {"Header": 0, "Payload": 0, "Tail": 0}, "byRule": {}}
        self.seen: set = set(); self.log: list[dict] = []; self.blocklist: dict[str, float] = {}; self.halted: dict | None = None; self.seq = 0

    def _first(self, info: dict) -> bool:
        """True only for the first payload-bearing packet of a flow (protocol-mismatch checks apply to the opening data only)."""
        k = (info["src"], info["dst"], info["sport"], info["dport"], info["proto"])
        if k in self.seen: return False
        if len(self.seen) > 200_000: self.seen.clear()
        self.seen.add(k); return True

    def check(self, b: bytes, ts: float, snap: bool = False, fcs: bool = False, ip: int = 14) -> tuple[bool, dict | None]:
        """Returns (accepted_for_analysis, log_entry_or_None)."""
        if self.mode == "off": return True, None
        S = self.stats; S["inspected"] += 1
        src = ".".join(str(x) for x in b[ip + 12:ip + 16]) if len(b) >= ip + 16 else "?"
        if self.blocklist.get(src, 0) > ts: S["rejected"] += 1; S["blocked"] += 1; return False, None
        rep = inspect_packet(b, fcs=fcs, checksums=self.checksums, snap=snap, ip=ip, first=self._first)
        if not rep["findings"]: S["passed"] += 1; return True, None
        e = entry_for(b, rep, fcs); w = next((f for f in rep["findings"] if f["sev"] == "drop"), rep["findings"][0])
        S["byPart"][w["part"]] += 1
        for f in rep["findings"]: S["byRule"][f["id"]] = S["byRule"].get(f["id"], 0) + 1
        enforce = rep["drop"] and self.mode != "alert"
        e["action"] = ("Warned" if not rep["drop"] else "Alert only" if self.mode == "alert" else "Rejected, source blocked" if self.mode == "block" else
                       "Rejected, capture halted" if self.mode == "halt" else "Rejected")
        self.seq += 1; e.update(id=self.seq, t=ts, title=self.TITLE[w["part"]], severity="High" if rep["drop"] else "Medium")
        self.log.insert(0, e); del self.log[150:]
        if enforce:
            S["rejected"] += 1
            if self.mode == "block": self.blocklist[src] = ts + 30
            if self.mode == "halt": self.halted = e
            return False, e
        S["flagged"] += 1; return True, e
