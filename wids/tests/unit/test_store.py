"""Tests for SQLite store hash-chain, restart durability, views, and tamper detection."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

from vwise_wids.models import (
    GENESIS_HASH,
    Alert,
    AlertType,
    EventInput,
    EventSource,
    Severity,
    utc_now_iso,
)
from vwise_wids.store import WidsStore


def test_event_hash_chain_and_restart_durability(tmp_path: Path) -> None:
    db_path = tmp_path / "wids.db"
    store = WidsStore(db_path)
    ev1 = store.append_event(
        EventInput(
            ts_utc="2026-12-14T00:00:01.000Z",
            ingest_ts_utc="2026-12-14T00:00:01.100Z",
            source=EventSource.RADIUS,
            type="radius.accept",
            sta_mac="02:00:00:00:30:01",
            test_id="W-01",
        )
    )
    ev2 = store.append_event(
        EventInput(
            ts_utc="2026-12-14T00:00:02.000Z",
            ingest_ts_utc="2026-12-14T00:00:02.050Z",
            source=EventSource.PFSENSE,
            type="pfsense.fw_block",
            vlan=40,
            src_ip="10.20.40.100",
            dst_ip="10.20.30.100",
            test_id="W-05",
        )
    )
    assert ev1.prev_hash == GENESIS_HASH
    assert ev2.prev_hash == ev1.hash
    store.close()

    # Re-open from disk and append another event
    reopened = WidsStore(db_path)
    ev3 = reopened.append_event(
        EventInput(
            ts_utc="2026-12-14T00:00:03.000Z",
            ingest_ts_utc="2026-12-14T00:00:03.050Z",
            source=EventSource.DOT11,
            type="dot11.beacon",
            bssid="02:00:00:00:10:01",
            ssid="VWISE-CORPORATE",
            channel=36,
        )
    )
    assert ev3.prev_hash == ev2.hash
    res = reopened.verify_integrity()
    assert res["ok"] is True
    assert res["events_checked"] == 3

    views = reopened.list_views()
    assert set(views) >= {
        "v_auth_1m",
        "v_alerts_open",
        "v_fw_blocks_1m",
        "v_ingest_latency",
        "v_ap_observed",
        "v_test_runs",
    }
    assert len(reopened.query_view("v_auth_1m")) == 1
    assert len(reopened.query_view("v_fw_blocks_1m")) == 1
    assert len(reopened.query_view("v_ap_observed")) == 1
    reopened.close()


def test_tamper_event_column_and_json_detected(tmp_path: Path) -> None:
    db_path = tmp_path / "tamper.db"
    store = WidsStore(db_path)
    store.append_event(
        EventInput(
            ts_utc=utc_now_iso(),
            source=EventSource.RADIUS,
            type="radius.reject",
            sta_mac="02:00:00:00:50:01",
        )
    )
    store.append_event(
        EventInput(
            ts_utc=utc_now_iso(),
            source=EventSource.RADIUS,
            type="radius.accept",
            sta_mac="02:00:00:00:30:01",
        )
    )
    store.close()

    # Tamper relational column directly via sqlite3
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE events SET type = 'radius.accept' WHERE seq = 1")
    conn.commit()
    conn.close()

    store2 = WidsStore(db_path)
    res = store2.verify_integrity()
    assert res["ok"] is False
    assert res["chain"] == "events"
    assert res["seq"] == 1
    store2.close()


def test_tamper_evidence_bundle_file_detected(tmp_path: Path) -> None:
    db_path = tmp_path / "bundle.db"
    store = WidsStore(db_path)
    store.append_alert(
        Alert(
            ts_utc=utc_now_iso(),
            type=AlertType.ROGUE_AP,
            severity=Severity.HIGH,
            summary="rogue",
        )
    )
    bdir = tmp_path / "ev1"
    bdir.mkdir()
    f = bdir / "events.jsonl"
    f.write_bytes(b'{"a":1}\n')
    sha = hashlib.sha256(f.read_bytes()).hexdigest()
    bundle = store.append_evidence_bundle(
        {
            "schema_version": 1,
            "bundle_id": "W-07-001",
            "test_id": "W-07",
            "incident_id": None,
            "created_utc": utc_now_iso(),
            "tool_versions": {"vwise_wids": "0.1.0"},
            "clock_offsets_ms": {},
            "items": [{"name": "events.jsonl", "type": "application/x-ndjson", "bytes": 8, "sha256": sha}],
            "event_chain": {"first_hash": GENESIS_HASH, "last_hash": GENESIS_HASH, "count": 0},
        },
        bdir,
    )
    assert bundle.bundle_id == "W-07-001"
    assert store.verify_integrity()["ok"] is True

    # Tamper file on disk
    f.write_bytes(b'{"a":2}\n')
    res = store.verify_integrity()
    assert res["ok"] is False
    assert res["chain"] == "bundles"
    assert "sha256 mismatch" in res["reason"]
    store.close()
