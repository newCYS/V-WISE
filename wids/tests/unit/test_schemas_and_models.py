"""Round-trip tests verifying Pydantic models strictly satisfy schemas/*.json."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from pydantic import ValidationError
from vwise_wids.models import (
    GENESIS_HASH,
    Alert,
    AlertType,
    Event,
    EventChainSummary,
    EventInput,
    EventSource,
    EvidenceBundle,
    EvidenceItem,
    Severity,
    compute_chain_hash,
    new_ulid,
    normalize_mac,
    utc_now_iso,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_DIR = REPO_ROOT / "schemas"


def _load_validator(name: str) -> Draft202012Validator:
    schema = json.loads((SCHEMAS_DIR / name).read_text(encoding="utf-8"))
    return Draft202012Validator(schema, format_checker=FormatChecker())


def test_event_schema_round_trip() -> None:
    validator = _load_validator("event.schema.json")
    ev_in = EventInput(
        ts_utc=utc_now_iso(),
        source=EventSource.DOT11,
        type="dot11.beacon",
        sta_mac="02:00:00:00:30:01",
        bssid="02:00:00:00:10:01",
        ssid="VWISE-CORPORATE",
        channel=36,
        vlan=30,
        test_id="W-01",
        detail={"pmf": True},
        raw_ref={"batch_id": "b1", "index": 0},
    )
    payload = ev_in.model_dump(mode="json")
    h = compute_chain_hash(GENESIS_HASH, payload)
    ev = Event(**payload, prev_hash=GENESIS_HASH, hash=h)
    dumped = ev.model_dump(mode="json")
    validator.validate(dumped)
    assert ev.verify_hash() is True


def test_alert_schema_round_trip_all_types() -> None:
    validator = _load_validator("alert.schema.json")
    now = utc_now_iso()
    for alert_type in AlertType:
        alert = Alert(
            ts_utc=now,
            type=alert_type,
            severity=Severity.HIGH,
            summary=f"Test alert {alert_type.value}",
            bssid="02:00:00:00:99:01",
            ssid="VWISE-CORPORATE",
            channel=36,
            sta_mac="02:00:00:00:50:01",
            first_seen=now,
            last_seen=now,
            count=1,
            incident_id=new_ulid(),
            test_id="W-07",
            event_ids=[new_ulid()],
            recommended_action="Investigate",
            detail={"source": "unit"},
        )
        validator.validate(alert.model_dump(mode="json"))


def test_evidence_bundle_schema_round_trip() -> None:
    validator = _load_validator("evidence_bundle.schema.json")
    item_sha = "a" * 64
    bundle = EvidenceBundle(
        bundle_id="W-01-test",
        test_id="W-01",
        incident_id=None,
        created_utc=utc_now_iso(),
        tool_versions={"vwise_wids": "0.1.0"},
        clock_offsets_ms={"vm-wids-mon": 1.2},
        items=[EvidenceItem(name="events.jsonl", type="application/x-ndjson", bytes=128, sha256=item_sha)],
        event_chain=EventChainSummary(first_hash=GENESIS_HASH, last_hash="b" * 64, count=2),
        prev_bundle_hash=GENESIS_HASH,
        bundle_hash="c" * 64,
    )
    validator.validate(bundle.model_dump(mode="json"))


def test_invalid_inputs_rejected() -> None:
    assert normalize_mac("02-00-00-00-10-01") == "02:00:00:00:10:01"
    with pytest.raises(ValidationError):
        EventInput(
            event_id="invalid-ulid",
            ts_utc=utc_now_iso(),
            source=EventSource.DOT11,
            type="dot11.beacon",
        )
    with pytest.raises(ValidationError):
        EventInput(
            ts_utc=utc_now_iso(),
            source=EventSource.DOT11,
            type="BadType",
        )
    with pytest.raises(ValidationError):
        EventInput(
            ts_utc=utc_now_iso(),
            source=EventSource.DOT11,
            type="dot11.beacon",
            test_id="W-99",
        )
    with pytest.raises(ValidationError):
        EventInput(
            ts_utc=utc_now_iso(),
            source=EventSource.DOT11,
            type="dot11.beacon",
            extra_field="nope",  # type: ignore[call-arg]
        )
