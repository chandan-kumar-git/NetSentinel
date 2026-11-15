"""Secondary, authorized payload validation. Only runs for supported protocols with defined integrity material.

It never decrypts arbitrary traffic, never extracts credentials, never logs payload bytes or keys.
Supported:
  ns-signed-json   JSON {"key_id": str, "body": object, "sig": hex}; sig = HMAC-SHA256(secret[key_id], canonical_json(body)).
                   Secrets come from NETSENTINEL_HMAC_KEYS (registered by the sender/verifier pair = authorization context).
  http1-request    Request-line / header syntax and boundary check only (no integrity material -> INCONCLUSIVE at best).
"""
from __future__ import annotations
import hashlib, hmac, json, re
from typing import Any
from config import settings

VALID, INVALID, UNAVAILABLE, INCONCLUSIVE = "VALID", "INVALID", "UNAVAILABLE", "INCONCLUSIVE"
SUPPORTED = ("ns-signed-json", "http1-request")
_REQ = re.compile(rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S{1,2048}) HTTP/1\.[01]$")


def _result(status: str, protocol: str, reason: str, performed=False, result: bool | None = None, auth=False) -> dict[str, Any]:
    return {"validation_status": status, "protocol": protocol, "integrity_check_performed": performed,
            "integrity_check_result": result, "authorization_context_available": auth, "reason": reason}


def key_registry() -> dict[str, bytes]:
    reg = {}
    for item in filter(None, (settings.hmac_keys or "").split(",")):
        if ":" in item:
            kid, hexsecret = item.split(":", 1)
            try: reg[kid.strip()] = bytes.fromhex(hexsecret.strip())
            except ValueError: continue
    return reg


def canonical(body: Any) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign(body: Any, secret: bytes) -> str:
    """Helper for senders/tests: produce the signature the verifier expects."""
    return hmac.new(secret, canonical(body), hashlib.sha256).hexdigest()


def validate_payload(payload: bytes | None, protocol: str | None, context: dict[str, Any] | None = None) -> dict[str, Any]:
    ctx, proto = context or {}, (protocol or "unknown")
    if ctx.get("encrypted"):
        return _result(UNAVAILABLE, proto, "Traffic is encrypted and no authorized decryption integration is configured; metadata-only analysis.")
    if payload is None or proto == "unknown":
        return _result(UNAVAILABLE, proto, "No payload or protocol hint available (flow records carry no payload).")
    if proto not in SUPPORTED:
        return _result(UNAVAILABLE, proto, f"Protocol not supported by validator (supported: {', '.join(SUPPORTED)}).")
    if len(payload) > settings.max_payload_bytes:
        return _result(INCONCLUSIVE, proto, f"Payload exceeds {settings.max_payload_bytes} byte limit; not inspected.")
    if proto == "ns-signed-json":
        try:
            msg = json.loads(payload.decode("utf-8"))   # json only: no pickle/yaml/eval
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _result(INVALID, proto, "Malformed JSON structure.")
        if not (isinstance(msg, dict) and {"key_id", "body", "sig"} <= set(msg) and isinstance(msg["key_id"], str) and isinstance(msg["sig"], str)):
            return _result(INVALID, proto, "Schema violation: expected object with key_id, body, sig.")
        secret = key_registry().get(msg["key_id"])
        if secret is None:
            return _result(UNAVAILABLE, proto, "No authorized key registered for this key_id; integrity cannot be verified.")
        ok = hmac.compare_digest(sign(msg["body"], secret), msg["sig"].lower())
        return _result(VALID if ok else INVALID, proto, "HMAC verified." if ok else "HMAC mismatch: content altered or wrong key.", True, ok, True)
    # http1-request: structural only
    head, sep, _ = payload.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if not _REQ.match(lines[0]):
        return _result(INVALID, proto, "Request line is not valid HTTP/1.x syntax.")
    if any(b":" not in h or len(h) > 8192 for h in lines[1:]):
        return _result(INVALID, proto, "Malformed header line.")
    return _result(INCONCLUSIVE, proto, "Syntax is valid but the protocol defines no integrity token; legitimacy not established." +
                   ("" if sep else " Header block is not terminated (truncated?)."))
