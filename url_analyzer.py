"""Local, static URL analysis. The server NEVER fetches the URL (no SSRF surface). Verdicts are pattern-based, never 'safe'."""
from __future__ import annotations
import ipaddress, re
from typing import Any
from urllib.parse import unquote, urlsplit

MAX_LEN = 2048
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "work", "loan"}
KEYWORDS = ("login", "verify", "update", "secure", "account", "banking", "password", "confirm", "wallet", "signin")
METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254"}
LOCAL_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost"}


def is_blocked_target(host: str) -> str | None:
    """Return reason if host is loopback/private/link-local/metadata (what a fetcher must never contact)."""
    h = host.strip("[]").lower().rstrip(".")
    if h in METADATA_HOSTS: return "cloud metadata endpoint"
    if h in LOCAL_NAMES or h.endswith(".localhost") or h.endswith(".internal") or h.endswith(".local"): return "local/internal hostname"
    ip = _parse_ip(h)
    if ip and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
        return f"non-public IP address ({ip})"
    return None


def _parse_ip(h: str):
    try: return ipaddress.ip_address(h)
    except ValueError: pass
    try:  # decimal / hex / octal single-integer forms (e.g. 2130706433, 0x7f000001) used to evade filters
        if re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", h): return ipaddress.ip_address(int(h, 0))
    except ValueError: pass
    return None


def analyze_url(raw: str) -> dict[str, Any]:
    url = (raw or "").strip()
    res: dict[str, Any] = {"input": url[:MAX_LEN], "mode": "LOCAL ANALYSIS ONLY", "fetched": False, "indicators": [], "score": 0,
                           "reputation": {"status": "NOT_CONFIGURED", "note": "No external reputation provider configured."}}
    if not url or len(url) > MAX_LEN or re.search(r"[\x00-\x20\x7f]", url):
        return {**res, "verdict": "INVALID_URL", "explanation": "Empty, over-long, or contains whitespace/control characters."}
    try:
        p = urlsplit(url); host = (p.hostname or "").lower(); port = p.port
    except ValueError as e:
        return {**res, "verdict": "INVALID_URL", "explanation": f"Unparseable URL: {e}"}
    if p.scheme not in ("http", "https") or not host:
        return {**res, "verdict": "INVALID_URL", "explanation": "Only absolute http(s) URLs with a hostname are analyzed."}
    try: ascii_host = host.encode("idna").decode()
    except UnicodeError: return {**res, "verdict": "INVALID_URL", "explanation": "Hostname is not valid IDNA."}
    res.update(scheme=p.scheme, host=host, ascii_host=ascii_host, port=port, path=p.path[:200])
    ind: list[tuple[str, int]] = []
    blocked = is_blocked_target(ascii_host)
    if blocked:
        ind.append((f"targets {blocked}: server-side fetching is refused (SSRF protection)", 0))
    if _parse_ip(ascii_host) and not blocked: ind.append(("hostname is an IP literal", 2))
    if ascii_host != host or "xn--" in ascii_host: ind.append(("internationalized/punycode hostname (possible homograph)", 2))
    if p.username or p.password or "@" in p.netloc: ind.append(("credentials/userinfo in URL (hostname spoofing technique)", 3))
    if ascii_host.count(".") >= 4: ind.append(("many subdomain levels", 1))
    if ascii_host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS: ind.append(("TLD frequently abused", 1))
    if port not in (None, 80, 443): ind.append((f"non-standard port {port}", 1))
    if p.scheme == "http": ind.append(("unencrypted http", 1))
    if len(url) > 120: ind.append(("very long URL", 1))
    dec = unquote(url).lower()
    if sum(k in dec for k in KEYWORDS) >= 2: ind.append(("multiple credential-lure keywords", 2))
    if url.count("%") > 6: ind.append(("heavy percent-encoding", 1))
    if "//" in p.path or ".." in p.path: ind.append(("path traversal / double-slash pattern", 1))
    if ascii_host.count("-") >= 3: ind.append(("many hyphens in hostname", 1))
    res["indicators"] = [i for i, _ in ind]; res["score"] = sum(w for _, w in ind)
    if blocked: res["verdict"], res["explanation"] = "BLOCKED_TARGET", f"URL points to {blocked}. It was analyzed statically only and will never be fetched."
    elif res["score"] >= 3: res["verdict"], res["explanation"] = "SUSPICIOUS_PATTERNS", "Several suspicious static patterns matched."
    else: res["verdict"], res["explanation"] = "NO_PATTERNS_MATCHED", "No suspicious static patterns matched. This does NOT mean the URL is safe; no reputation or content check was performed."
    return res
