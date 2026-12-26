"""Pydantic v2 models and cryptographic/time helpers matching schemas/*.json."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from ulid import ULID

GENESIS_HASH: str = "0" * 64
ULID_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
EVENT_TYPE_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")
TEST_ID_RE = re.compile(r"^W-(0[1-9]|1[0-2])$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_utc_iso(dt: datetime) -> str:
    dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def utc_now_iso() -> str:
    return format_utc_iso(utc_now())


def parse_utc_iso(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def epoch_to_utc_iso(ts_epoch: float) -> str:
    return format_utc_iso(datetime.fromtimestamp(ts_epoch, tz=timezone.utc))


def new_ulid() -> str:
    return str(ULID())


def normalize_mac(mac: str) -> str:
    cleaned = re.sub(r"[:\-.\s]", "", mac.strip().lower())
    if len(cleaned) != 12 or not re.fullmatch(r"[0-9a-f]{12}", cleaned):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def canonical_json(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_chain_hash(prev_hash: str, payload_without_hash: dict[str, Any]) -> str:
    if not SHA256_RE.fullmatch(prev_hash):
        raise ValueError(f"Invalid prev_hash: {prev_hash!r}")
    digest = hashlib.sha256(prev_hash.encode("ascii") + canonical_json(payload_without_hash)).hexdigest()
    return digest


class EventSource(str, Enum):
    DOT11 = "dot11"
    RADIUS = "radius"
    PFSENSE = "pfsense"
    DHCP = "dhcp"
    HOSTAPD = "hostapd"
    SYSTEM = "system"


class AlertType(str, Enum):
    ROGUE_AP = "ROGUE_AP"
    EVIL_TWIN = "EVIL_TWIN"
    AP_IDENTITY_ANOMALY = "AP_IDENTITY_ANOMALY"
    RSN_DOWNGRADE = "RSN_DOWNGRADE"
    UNPROTECTED_MGMT_ON_PMF_BSS = "UNPROTECTED_MGMT_ON_PMF_BSS"
    DEAUTH_RATE_ANOMALY = "DEAUTH_RATE_ANOMALY"
    UNAUTH_STATION = "UNAUTH_STATION"
    AUTH_FAIL_BURST = "AUTH_FAIL_BURST"
    CERT_REJECTED = "CERT_REJECTED"
    CERT_REVOKED_USE = "CERT_REVOKED_USE"
    RADIUS_UNAVAILABLE = "RADIUS_UNAVAILABLE"
    GUEST_LATERAL_ATTEMPT = "GUEST_LATERAL_ATTEMPT"
    QUARANTINE_EGRESS_ATTEMPT = "QUARANTINE_EGRESS_ATTEMPT"
    PIPELINE_FAULT = "PIPELINE_FAULT"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class VerdictKind(str, Enum):
    AUTHORIZED = "AUTHORIZED"
    UNKNOWN_BSSID = "UNKNOWN_BSSID"
    EVIL_TWIN_CANDIDATE = "EVIL_TWIN_CANDIDATE"
    PROFILE_MISMATCH = "PROFILE_MISMATCH"
    UNVERIFIED_INVENTORY = "UNVERIFIED_INVENTORY"


class EventInput(BaseModel):
    """Normalized event prior to hash-chaining by the store."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    event_id: str = Field(default_factory=new_ulid)
    ts_utc: str
    ingest_ts_utc: str = Field(default_factory=utc_now_iso)
    source: EventSource
    type: str
    sta_mac: str | None = None
    bssid: str | None = None
    ssid: str | None = None
    channel: int | None = None
    vlan: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    test_id: str | None = None
    detail: dict[str, Any] = Field(default_factory=dict)
    raw_ref: dict[str, Any] | None = None

    @field_validator("event_id")
    @classmethod
    def _val_ulid(cls, v: str) -> str:
        if not ULID_RE.fullmatch(v):
            raise ValueError("event_id must be a 26-char Crockford ULID")
        return v

    @field_validator("ts_utc", "ingest_ts_utc")
    @classmethod
    def _val_dt(cls, v: str) -> str:
        parse_utc_iso(v)
        return v

    @field_validator("type")
    @classmethod
    def _val_type(cls, v: str) -> str:
        if not EVENT_TYPE_RE.fullmatch(v):
            raise ValueError("type must match ^[a-z0-9_]+\\.[a-z0-9_]+$")
        return v

    @field_validator("sta_mac", "bssid")
    @classmethod
    def _val_mac(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return normalize_mac(v)

    @field_validator("test_id")
    @classmethod
    def _val_test_id(cls, v: str | None) -> str | None:
        if v is not None and not TEST_ID_RE.fullmatch(v):
            raise ValueError("test_id must match ^W-(0[1-9]|1[0-2])$")
        return v


class Event(EventInput):
    """Hash-chained normalized event matching schemas/event.schema.json."""

    model_config = ConfigDict(extra="forbid")

    prev_hash: str
    hash: str

    @field_validator("prev_hash", "hash")
    @classmethod
    def _val_hash(cls, v: str) -> str:
        if not SHA256_RE.fullmatch(v):
            raise ValueError("hash must be 64 lowercase hex chars")
        return v

    def verify_hash(self) -> bool:
        data = self.model_dump(mode="json")
        expected = str(data.pop("hash"))
        prev = str(data.pop("prev_hash"))
        return compute_chain_hash(prev, data) == expected


class RawAlert(BaseModel):
    """Alert emitted by M5/M6 before M7 policy severity/action enrichment."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(default_factory=new_ulid)
    ts_utc: str = Field(default_factory=utc_now_iso)
    type: AlertType
    suggested_severity: Severity = Severity.MEDIUM
    summary: str
    bssid: str | None = None
    ssid: str | None = None
    channel: int | None = None
    sta_mac: str | None = None
    first_seen: str | None = None
    last_seen: str | None = None
    count: int = Field(default=1, ge=1)
    incident_id: str | None = None
    test_id: str | None = None
    event_ids: list[str] = Field(default_factory=list)
    detail: dict[str, Any] = Field(default_factory=dict)
    request_pcap_slice: bool = False
    slice_center_ts: str | None = None


class Alert(BaseModel):
    """Final policy-evaluated alert matching schemas/alert.schema.json."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    alert_id: str = Field(default_factory=new_ulid)
    ts_utc: str = Field(default_factory=utc_now_iso)
    type: AlertType
    severity: Severity
    summary: str
    bssid: str | None = None
    ssid: str | None = None
    channel: int | None = None
    sta_mac: str | None = None
    first_seen: str = Field(default_factory=utc_now_iso)
    last_seen: str = Field(default_factory=utc_now_iso)
    count: int = Field(default=1, ge=1)
    incident_id: str | None = None
    test_id: str | None = None
    event_ids: list[str] = Field(default_factory=list)
    recommended_action: str | None = None
    detail: dict[str, Any] = Field(default_factory=dict)

    @field_validator("ts_utc", "first_seen", "last_seen")
    @classmethod
    def _val_dt(cls, v: str) -> str:
        parse_utc_iso(v)
        return v

    @field_validator("bssid", "sta_mac")
    @classmethod
    def _val_mac(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return normalize_mac(v)


class EvidenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    type: str
    bytes: int = Field(ge=0)
    sha256: str

    @field_validator("sha256")
    @classmethod
    def _val_sha(cls, v: str) -> str:
        if not SHA256_RE.fullmatch(v):
            raise ValueError("sha256 must be 64 lowercase hex chars")
        return v


class EventChainSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    first_hash: str
    last_hash: str
    count: int = Field(ge=0)


class EvidenceBundle(BaseModel):
    """Evidence bundle manifest matching schemas/evidence_bundle.schema.json."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    bundle_id: str
    test_id: str | None = None
    incident_id: str | None = None
    created_utc: str = Field(default_factory=utc_now_iso)
    tool_versions: dict[str, Any] = Field(default_factory=dict)
    clock_offsets_ms: dict[str, Any] = Field(default_factory=dict)
    items: list[EvidenceItem]
    event_chain: EventChainSummary
    prev_bundle_hash: str
    bundle_hash: str

    @field_validator("prev_bundle_hash", "bundle_hash")
    @classmethod
    def _val_hash(cls, v: str) -> str:
        if not SHA256_RE.fullmatch(v):
            raise ValueError("hash must be 64 lowercase hex chars")
        return v


class RsnInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    group_cipher: str | None = None
    pairwise: list[str] = Field(default_factory=list)
    akm: list[str] = Field(default_factory=list)
    group_mgmt: str | None = None
    mfpr: bool = False
    mfpc: bool = False


class Dot11Observation(BaseModel):
    """Parsed 802.11 observation produced by M1."""

    model_config = ConfigDict(extra="forbid")

    ts_utc: str
    frame_type: str  # mgmt, ctrl, data, eapol
    subtype: str  # beacon, probe_resp, probe_req, deauth, disassoc, auth, assoc_req, assoc_resp, eapol, data
    addr1: str | None = None
    addr2: str | None = None
    addr3: str | None = None
    bssid: str | None = None
    sta_mac: str | None = None
    ssid: str | None = None
    channel: int | None = None
    rssi: int | None = None
    beacon_interval: int | None = None
    capability: int | None = None
    tsf: int | None = None
    protected_frame: bool = False
    reason_code: int | None = None
    auth_algo: int | None = None
    auth_seq: int | None = None
    auth_status: int | None = None
    eapol_type: str | None = None  # start, eap, key
    eapol_key_msg: int | None = None  # 1..4
    rsn: RsnInfo | None = None
    raw_ref: dict[str, Any] | None = None


class BssidVerdict(BaseModel):
    """Validation verdict produced by M3."""

    model_config = ConfigDict(extra="forbid")

    ts_utc: str
    bssid: str
    ssid: str | None = None
    channel: int | None = None
    verdict: VerdictKind
    diffs: list[str] = Field(default_factory=list)
    expected_name: str | None = None
    expected_role: str | None = None
    rsn: RsnInfo | None = None
    raw_ref: dict[str, Any] | None = None


class TimelineEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ts_utc: str
    source: str
    type: str
    event_id: str
    summary: str


class Incident(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(default_factory=new_ulid)
    opened_utc: str
    updated_utc: str
    closed_utc: str | None = None
    status: Literal["open", "closed"] = "open"
    severity: Severity = Severity.MEDIUM
    sta_mac: str | None = None
    bssid: str | None = None
    src_ip: str | None = None
    test_id: str | None = None
    trigger_types: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)
    alert_ids: list[str] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)


class ModuleHealth(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    status: Literal["ok", "degraded", "fault"] = "ok"
    detail: str = ""
    counters: dict[str, int] = Field(default_factory=dict)


class TestRun(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(default_factory=new_ulid)
    test_id: str
    status: Literal["running", "completed"] = "running"
    started_utc: str = Field(default_factory=utc_now_iso)
    ended_utc: str | None = None
    bundle_id: str | None = None
