"""Pydantic request models for the API."""
from __future__ import annotations
from typing import Literal
from pydantic import BaseModel, Field

Kind = Literal["normal", "dos", "port_scan", "brute_force", "botnet", "exfiltration", "malformed"]


class LoginRequest(BaseModel):
    username: str = Field(..., max_length=64)
    password: str = Field(..., max_length=256)


class PredictRequest(BaseModel):
    features: dict[str, float | None] = Field(..., description="Canonical flow features (data_engine.FEATURES). Extra keys are reported, not used.")


class PayloadRequest(BaseModel):
    payload_b64: str | None = Field(None, max_length=200_000)
    protocol: str = Field("unknown", max_length=40)
    encrypted: bool = False


class URLRequest(BaseModel):
    url: str = Field(..., max_length=2048)


class CaptureStart(BaseModel):
    interface: str = Field(..., min_length=1, max_length=200)


class SimulateRequest(BaseModel):
    kind: Kind = "normal"
    n: int = Field(10, ge=1, le=2000)
    seed: int | None = None
    src: str | None = Field(None, pattern=r"^\d{1,3}(\.\d{1,3}){3}$")
    dst: str | None = Field(None, pattern=r"^\d{1,3}(\.\d{1,3}){3}$")
    port: int | None = Field(None, ge=0, le=65535)
    proto: Literal["TCP", "UDP"] | None = None
    note: str | None = Field(None, max_length=120)


class GuardInspect(BaseModel):
    hex: str = Field(..., max_length=20_000)
    fcs: bool = False
    checksums: bool = True


class IntelEntry(BaseModel):
    ip: str = Field(..., pattern=r"^\d{1,3}(\.\d{1,3}){3}$")
    kind: Literal["suspicious", "malicious", "allow"] = "suspicious"
    reason: str = Field(..., min_length=1, max_length=200)
    origin: Literal["USER", "EXTERNAL"] = "USER"


class SettingsUpdate(BaseModel):
    threshold: float | None = Field(None, ge=0.05, le=0.95)
    reset_threshold: bool = False
    guard_mode: Literal["drop", "block", "halt", "alert", "off"] | None = None
    guard_checksums: bool | None = None
    rules_enabled: bool | None = None
    response_mode: Literal["MONITOR_ONLY", "ALERT_ONLY", "SIMULATED_QUARANTINE", "AUTHORIZED_ENFORCEMENT"] | None = None
    family: str | None = None


class ManualResponse(BaseModel):
    ip: str = Field(..., pattern=r"^\d{1,3}(\.\d{1,3}){3}$")
    action: Literal["SIMULATED_QUARANTINE", "RELEASE"]
    reason: str = Field("manual analyst action", max_length=200)
    event_id: int | None = None


class ProfileRequest(BaseModel):
    profile: Literal["synthetic", "cicids2017", "unsw-nb15", "custom"]


class CompareRequest(BaseModel):
    features: dict[str, float | None]


class TrainRequest(BaseModel):
    profile: Literal["synthetic", "cicids2017", "unsw-nb15", "custom"] = "synthetic"
    dataset: str = Field("synthetic", description="'synthetic', or a CSV file / directory inside datasets/")
    target_fpr: float = Field(0.02, gt=0, le=0.5)
    smote: bool = False
    seed: int = 42
    test_size: float = Field(0.2, ge=0.1, le=0.5)
    max_rows: int = Field(300_000, ge=1000, le=3_000_000)
