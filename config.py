"""Central configuration. Values come from environment variables (or a .env file) at import time.
`settings` is a mutable singleton so tests can override fields."""
from __future__ import annotations
import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv() -> None:
    env = BASE_DIR / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


_load_dotenv()


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes")


@dataclass
class Settings:
    api_key: str = os.getenv("NETSENTINEL_API_KEY", "")
    allowed_origins: list[str] = field(default_factory=lambda: [
        o.strip() for o in os.getenv("NETSENTINEL_ALLOWED_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000").split(",") if o.strip()])
    db_path: str = os.getenv("NETSENTINEL_DB", str(BASE_DIR / "netsentinel.db"))
    model_dir: str = os.getenv("NETSENTINEL_MODEL_DIR", str(BASE_DIR / "models"))
    response_mode: str = os.getenv("NETSENTINEL_RESPONSE_MODE", "ALERT_ONLY")
    enforcement_enabled: bool = _bool("NETSENTINEL_ENFORCEMENT_ENABLED", False)
    max_upload_bytes: int = int(float(os.getenv("NETSENTINEL_MAX_UPLOAD_MB", "50")) * 1024 * 1024)
    retention_days: int = int(os.getenv("NETSENTINEL_RETENTION_DAYS", "30"))
    max_payload_bytes: int = 64 * 1024
    max_flows_in_memory: int = 50_000
    capture_queue_size: int = 5_000
    flow_idle_timeout_s: float = 15.0
    # Decision thresholds. `alert_threshold` is overwritten by the calibrated value stored with the model.
    alert_threshold: float = 0.50     # P(non-normal) at/above which behaviour is "suspicious"
    uncertain_low: float = 0.25       # P(non-normal) in [uncertain_low, alert_threshold) is "uncertain"
    malicious_risk: float = 0.85      # risk score needed (with failed/unavailable validation) to say MALICIOUS
    quarantine_risk: float = 0.90
    rate_limit_per_min: int = 600
    strong_probability: float = 0.80   # P(non-normal) at/above which behavioural evidence alone is "strong"
    anomaly_threshold: float = 0.80    # Isolation-Forest score (0.5 = 95th pct of normal training flows) treated as a strong anomaly
    threshold_override: float | None = None   # runtime alert-threshold set from Settings; None = calibrated value
    guard_mode: str = "drop"           # drop|block|halt|alert|off  (see packet_guard: "drop" = reject from analysis)
    guard_checksums: bool = True
    rules_enabled: bool = True
    admin_user: str = os.getenv("NETSENTINEL_ADMIN_USER", "admin")
    admin_password: str = os.getenv("NETSENTINEL_ADMIN_PASSWORD", "")
    token_ttl_s: int = 8 * 3600
    hmac_keys: str = os.getenv("NETSENTINEL_HMAC_KEYS", "")


settings = Settings()
