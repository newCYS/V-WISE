"""SQLite WAL store with WORM hash-chained events, evidence bundles, and Grafana views."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from vwise_wids.models import (
    GENESIS_HASH,
    Alert,
    Event,
    EventInput,
    EvidenceBundle,
    Incident,
    TestRun,
    compute_chain_hash,
    parse_utc_iso,
    utc_now_iso,
)

SCHEMA_VERSION = 1


class IntegrityReport(dict[str, Any]):
    """Structured integrity verification result."""


class WidsStore:
    """Thread-safe SQLite WAL store for V-WISE events, alerts, incidents, and evidence."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_db(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    ts_utc TEXT NOT NULL,
                    ingest_ts_utc TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    source TEXT NOT NULL,
                    type TEXT NOT NULL,
                    sta_mac TEXT,
                    bssid TEXT,
                    ssid TEXT,
                    channel INTEGER,
                    vlan INTEGER,
                    src_ip TEXT,
                    dst_ip TEXT,
                    test_id TEXT,
                    prev_hash TEXT NOT NULL,
                    hash TEXT NOT NULL,
                    event_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_utc);
                CREATE INDEX IF NOT EXISTS idx_events_type_ts ON events(type, ts_utc);
                CREATE INDEX IF NOT EXISTS idx_events_mac_ts ON events(sta_mac, ts_utc);
                CREATE INDEX IF NOT EXISTS idx_events_test ON events(test_id);

                CREATE TABLE IF NOT EXISTS alerts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT UNIQUE NOT NULL,
                    ts_utc TEXT NOT NULL,
                    type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    bssid TEXT,
                    ssid TEXT,
                    channel INTEGER,
                    sta_mac TEXT,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    incident_id TEXT,
                    test_id TEXT,
                    alert_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts_utc);
                CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(type, ts_utc);
                CREATE INDEX IF NOT EXISTS idx_alerts_test ON alerts(test_id);

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    opened_utc TEXT NOT NULL,
                    updated_utc TEXT NOT NULL,
                    closed_utc TEXT,
                    status TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    sta_mac TEXT,
                    bssid TEXT,
                    src_ip TEXT,
                    test_id TEXT,
                    incident_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, updated_utc);

                CREATE TABLE IF NOT EXISTS pcap_batches (
                    batch_id TEXT PRIMARY KEY,
                    received_utc TEXT NOT NULL,
                    first_frame_ts TEXT,
                    last_frame_ts TEXT,
                    frame_count INTEGER NOT NULL,
                    bytes INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    test_id TEXT,
                    pinned INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_pcap_batches_ts ON pcap_batches(received_utc);

                CREATE TABLE IF NOT EXISTS evidence_bundles (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    bundle_id TEXT UNIQUE NOT NULL,
                    test_id TEXT,
                    incident_id TEXT,
                    created_utc TEXT NOT NULL,
                    prev_bundle_hash TEXT NOT NULL,
                    bundle_hash TEXT NOT NULL,
                    manifest_json TEXT NOT NULL,
                    bundle_dir TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS test_runs (
                    run_id TEXT PRIMARY KEY,
                    test_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_utc TEXT NOT NULL,
                    ended_utc TEXT,
                    bundle_id TEXT
                );

                CREATE TABLE IF NOT EXISTS inventory_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    loaded_utc TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    verified INTEGER NOT NULL,
                    ap_count INTEGER NOT NULL,
                    snapshot_json TEXT NOT NULL
                );

                CREATE VIEW IF NOT EXISTS v_auth_1m AS
                SELECT
                    substr(ts_utc, 1, 16) || ':00.000Z' AS minute_utc,
                    SUM(CASE WHEN type = 'radius.accept' THEN 1 ELSE 0 END) AS accept_count,
                    SUM(CASE WHEN type = 'radius.reject' THEN 1 ELSE 0 END) AS reject_count,
                    COUNT(*) AS total_auth
                FROM events
                WHERE source = 'radius' AND type IN ('radius.accept', 'radius.reject')
                GROUP BY substr(ts_utc, 1, 16)
                ORDER BY minute_utc DESC;

                CREATE VIEW IF NOT EXISTS v_alerts_open AS
                SELECT
                    alert_id, ts_utc, type, severity, summary,
                    bssid, ssid, channel, sta_mac, count, incident_id, test_id
                FROM alerts
                ORDER BY ts_utc DESC;

                CREATE VIEW IF NOT EXISTS v_fw_blocks_1m AS
                SELECT
                    substr(ts_utc, 1, 16) || ':00.000Z' AS minute_utc,
                    COALESCE(vlan, -1) AS vlan,
                    COUNT(*) AS block_count
                FROM events
                WHERE source = 'pfsense' AND type = 'pfsense.fw_block'
                GROUP BY substr(ts_utc, 1, 16), COALESCE(vlan, -1)
                ORDER BY minute_utc DESC;

                CREATE VIEW IF NOT EXISTS v_ingest_latency AS
                SELECT
                    event_id, ts_utc, ingest_ts_utc, source, type, latency_ms, test_id
                FROM events
                ORDER BY seq DESC;

                CREATE VIEW IF NOT EXISTS v_ap_observed AS
                SELECT
                    bssid,
                    MAX(ssid) AS ssid,
                    MAX(channel) AS channel,
                    MIN(ts_utc) AS first_seen,
                    MAX(ts_utc) AS last_seen,
                    COUNT(*) AS frame_count
                FROM events
                WHERE source = 'dot11' AND bssid IS NOT NULL
                GROUP BY bssid;

                CREATE VIEW IF NOT EXISTS v_test_runs AS
                SELECT
                    t.run_id, t.test_id, t.status, t.started_utc, t.ended_utc,
                    t.bundle_id, e.bundle_hash
                FROM test_runs t
                LEFT JOIN evidence_bundles e ON t.bundle_id = e.bundle_id
                ORDER BY t.started_utc DESC;
                """
            )
            cur = self._conn.execute(
                "SELECT version FROM schema_migrations WHERE version = ?", (SCHEMA_VERSION,)
            )
            if cur.fetchone() is None:
                self._conn.execute(
                    "INSERT INTO schema_migrations(version, applied_utc) VALUES (?, ?)",
                    (SCHEMA_VERSION, utc_now_iso()),
                )

    def _last_event_hash(self) -> str:
        row = self._conn.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return str(row["hash"]) if row else GENESIS_HASH

    def _last_bundle_hash(self) -> str:
        row = self._conn.execute(
            "SELECT bundle_hash FROM evidence_bundles ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return str(row["bundle_hash"]) if row else GENESIS_HASH

    def append_event(self, ev_in: EventInput) -> Event:
        """Append a normalized event to the WORM hash-chained log."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                prev_hash = self._last_event_hash()
                payload = ev_in.model_dump(mode="json")
                digest = compute_chain_hash(prev_hash, payload)
                ev = Event(**payload, prev_hash=prev_hash, hash=digest)
                latency_ms = max(
                    0.0,
                    (parse_utc_iso(ev.ingest_ts_utc) - parse_utc_iso(ev.ts_utc)).total_seconds() * 1000.0,
                )
                ev_json = json.dumps(ev.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
                self._conn.execute(
                    """
                    INSERT INTO events(
                        event_id, ts_utc, ingest_ts_utc, latency_ms, source, type,
                        sta_mac, bssid, ssid, channel, vlan, src_ip, dst_ip, test_id,
                        prev_hash, hash, event_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ev.event_id,
                        ev.ts_utc,
                        ev.ingest_ts_utc,
                        latency_ms,
                        ev.source.value,
                        ev.type,
                        ev.sta_mac,
                        ev.bssid,
                        ev.ssid,
                        ev.channel,
                        ev.vlan,
                        ev.src_ip,
                        ev.dst_ip,
                        ev.test_id,
                        ev.prev_hash,
                        ev.hash,
                        ev_json,
                    ),
                )
                self._conn.execute("COMMIT")
                return ev
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def append_events(self, items: list[EventInput]) -> list[Event]:
        return [self.append_event(item) for item in items]

    def query_events(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        event_type: str | None = None,
        source: str | None = None,
        sta_mac: str | None = None,
        test_id: str | None = None,
        limit: int = 200,
    ) -> list[Event]:
        clauses: list[str] = []
        params: list[Any] = []
        if since:
            clauses.append("ts_utc >= ?")
            params.append(since)
        if until:
            clauses.append("ts_utc <= ?")
            params.append(until)
        if event_type:
            clauses.append("type = ?")
            params.append(event_type)
        if source:
            clauses.append("source = ?")
            params.append(source)
        if sta_mac:
            clauses.append("sta_mac = ?")
            params.append(sta_mac.lower())
        if test_id:
            clauses.append("test_id = ?")
            params.append(test_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT event_json FROM events {where} ORDER BY seq ASC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [Event.model_validate_json(r["event_json"]) for r in rows]

    def append_alert(self, alert: Alert) -> Alert:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                alert_json = json.dumps(alert.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
                self._conn.execute(
                    """
                    INSERT INTO alerts(
                        alert_id, ts_utc, type, severity, summary, bssid, ssid, channel,
                        sta_mac, first_seen, last_seen, count, incident_id, test_id, alert_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert.alert_id,
                        alert.ts_utc,
                        alert.type.value,
                        alert.severity.value,
                        alert.summary,
                        alert.bssid,
                        alert.ssid,
                        alert.channel,
                        alert.sta_mac,
                        alert.first_seen,
                        alert.last_seen,
                        alert.count,
                        alert.incident_id,
                        alert.test_id,
                        alert_json,
                    ),
                )
                self._conn.execute("COMMIT")
                return alert
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def query_alerts(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        alert_type: str | None = None,
        severity: str | None = None,
        sta_mac: str | None = None,
        test_id: str | None = None,
        limit: int = 200,
    ) -> list[Alert]:
        clauses: list[str] = []
        params: list[Any] = []
        if since:
            clauses.append("ts_utc >= ?")
            params.append(since)
        if until:
            clauses.append("ts_utc <= ?")
            params.append(until)
        if alert_type:
            clauses.append("type = ?")
            params.append(alert_type)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if sta_mac:
            clauses.append("sta_mac = ?")
            params.append(sta_mac.lower())
        if test_id:
            clauses.append("test_id = ?")
            params.append(test_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT alert_json FROM alerts {where} ORDER BY seq DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [Alert.model_validate_json(r["alert_json"]) for r in rows]

    def get_alert(self, alert_id: str) -> Alert | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT alert_json FROM alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
        return Alert.model_validate_json(row["alert_json"]) if row else None

    def upsert_incident(self, incident: Incident) -> Incident:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                inc_json = json.dumps(incident.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
                self._conn.execute(
                    """
                    INSERT INTO incidents(
                        incident_id, opened_utc, updated_utc, closed_utc, status, severity,
                        sta_mac, bssid, src_ip, test_id, incident_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(incident_id) DO UPDATE SET
                        updated_utc=excluded.updated_utc,
                        closed_utc=excluded.closed_utc,
                        status=excluded.status,
                        severity=excluded.severity,
                        sta_mac=excluded.sta_mac,
                        bssid=excluded.bssid,
                        src_ip=excluded.src_ip,
                        test_id=excluded.test_id,
                        incident_json=excluded.incident_json
                    """,
                    (
                        incident.incident_id,
                        incident.opened_utc,
                        incident.updated_utc,
                        incident.closed_utc,
                        incident.status,
                        incident.severity.value,
                        incident.sta_mac,
                        incident.bssid,
                        incident.src_ip,
                        incident.test_id,
                        inc_json,
                    ),
                )
                self._conn.execute("COMMIT")
                return incident
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def query_incidents(
        self, *, test_id: str | None = None, status: str | None = None, limit: int = 200
    ) -> list[Incident]:
        clauses: list[str] = []
        params: list[Any] = []
        if test_id:
            clauses.append("test_id = ?")
            params.append(test_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT incident_json FROM incidents {where} ORDER BY updated_utc DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [Incident.model_validate_json(r["incident_json"]) for r in rows]

    def get_incident(self, incident_id: str) -> Incident | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT incident_json FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
        return Incident.model_validate_json(row["incident_json"]) if row else None

    def record_pcap_batch(
        self,
        *,
        batch_id: str,
        received_utc: str,
        first_frame_ts: str | None,
        last_frame_ts: str | None,
        frame_count: int,
        size_bytes: int,
        sha256: str,
        file_path: str,
        test_id: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO pcap_batches(
                        batch_id, received_utc, first_frame_ts, last_frame_ts,
                        frame_count, bytes, sha256, file_path, test_id, pinned
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        batch_id,
                        received_utc,
                        first_frame_ts,
                        last_frame_ts,
                        frame_count,
                        size_bytes,
                        sha256,
                        file_path,
                        test_id,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def query_pcap_batches(
        self, *, start_ts: str | None = None, end_ts: str | None = None, test_id: str | None = None
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if test_id:
            clauses.append("test_id = ?")
            params.append(test_id)
        if start_ts:
            clauses.append("(last_frame_ts IS NULL OR last_frame_ts >= ?)")
            params.append(start_ts)
        if end_ts:
            clauses.append("(first_frame_ts IS NULL OR first_frame_ts <= ?)")
            params.append(end_ts)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM pcap_batches {where} ORDER BY received_utc ASC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def enforce_pcap_ring_limit(self, max_bytes: int) -> list[str]:
        """Delete oldest unpinned batches if total size exceeds max_bytes."""
        removed: list[str] = []
        with self._lock:
            rows = self._conn.execute(
                "SELECT batch_id, bytes, file_path, pinned FROM pcap_batches ORDER BY received_utc ASC"
            ).fetchall()
            total = sum(int(r["bytes"]) for r in rows)
            for r in rows:
                if total <= max_bytes:
                    break
                if int(r["pinned"]) == 1:
                    continue
                p = Path(str(r["file_path"]))
                if p.exists():
                    p.unlink()
                self._conn.execute("DELETE FROM pcap_batches WHERE batch_id = ?", (r["batch_id"],))
                total -= int(r["bytes"])
                removed.append(str(r["batch_id"]))
        return removed

    def begin_test_run(self, test_id: str) -> TestRun:
        run = TestRun(test_id=test_id)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO test_runs(run_id, test_id, status, started_utc, ended_utc, bundle_id)
                    VALUES (?, ?, ?, ?, NULL, NULL)
                    """,
                    (run.run_id, run.test_id, run.status, run.started_utc),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return run

    def complete_test_run(self, run_id: str, bundle_id: str, ended_utc: str) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    UPDATE test_runs SET status = 'completed', ended_utc = ?, bundle_id = ?
                    WHERE run_id = ?
                    """,
                    (ended_utc, bundle_id, run_id),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def append_evidence_bundle(
        self, bundle_without_hashes: dict[str, Any], bundle_dir: Path
    ) -> EvidenceBundle:
        """Persist a hash-chained evidence bundle manifest."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                prev_hash = self._last_bundle_hash()
                payload = dict(bundle_without_hashes)
                payload.pop("prev_bundle_hash", None)
                payload.pop("bundle_hash", None)
                bundle_hash = compute_chain_hash(prev_hash, payload)
                bundle = EvidenceBundle(
                    **payload,
                    prev_bundle_hash=prev_hash,
                    bundle_hash=bundle_hash,
                )
                manifest_json = json.dumps(
                    bundle.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
                )
                self._conn.execute(
                    """
                    INSERT INTO evidence_bundles(
                        bundle_id, test_id, incident_id, created_utc,
                        prev_bundle_hash, bundle_hash, manifest_json, bundle_dir
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        bundle.bundle_id,
                        bundle.test_id,
                        bundle.incident_id,
                        bundle.created_utc,
                        bundle.prev_bundle_hash,
                        bundle.bundle_hash,
                        manifest_json,
                        str(bundle_dir),
                    ),
                )
                self._conn.execute("COMMIT")
                return bundle
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_evidence_bundle(self, ref_id: str) -> tuple[EvidenceBundle, Path] | None:
        """Lookup by bundle_id, test_id (latest), or incident_id (latest)."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT manifest_json, bundle_dir FROM evidence_bundles
                WHERE bundle_id = ? OR test_id = ? OR incident_id = ?
                ORDER BY seq DESC LIMIT 1
                """,
                (ref_id, ref_id, ref_id),
            ).fetchone()
        if not row:
            return None
        return EvidenceBundle.model_validate_json(row["manifest_json"]), Path(str(row["bundle_dir"]))

    def record_inventory_snapshot(
        self, *, sha256: str, verified: bool, ap_count: int, snapshot_json: str
    ) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO inventory_snapshots(loaded_utc, sha256, verified, ap_count, snapshot_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (utc_now_iso(), sha256, 1 if verified else 0, ap_count, snapshot_json),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def list_views(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='view' ORDER BY name"
            ).fetchall()
        return [str(r["name"]) for r in rows]

    def query_view(self, view_name: str, limit: int = 100) -> list[dict[str, Any]]:
        allowed = {
            "v_auth_1m",
            "v_alerts_open",
            "v_fw_blocks_1m",
            "v_ingest_latency",
            "v_ap_observed",
            "v_test_runs",
        }
        if view_name not in allowed:
            raise ValueError(f"Unknown view: {view_name}")
        with self._lock:
            rows = self._conn.execute(f"SELECT * FROM {view_name} LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def event_chain_summary(
        self, *, since: str | None = None, until: str | None = None, test_id: str | None = None
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if test_id:
            clauses.append("test_id = ?")
            params.append(test_id)
        if since:
            clauses.append("ts_utc >= ?")
            params.append(since)
        if until:
            clauses.append("ts_utc <= ?")
            params.append(until)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(f"SELECT hash FROM events {where} ORDER BY seq ASC", params).fetchall()
        if not rows:
            return {"first_hash": GENESIS_HASH, "last_hash": GENESIS_HASH, "count": 0}
        return {
            "first_hash": str(rows[0]["hash"]),
            "last_hash": str(rows[-1]["hash"]),
            "count": len(rows),
        }

    def verify_integrity(self) -> dict[str, Any]:
        """Walk the entire event chain, bundle chain, and on-disk bundle files."""
        with self._lock:
            event_rows = self._conn.execute(
                """
                SELECT seq, event_id, ts_utc, ingest_ts_utc, source, type,
                       sta_mac, bssid, test_id, prev_hash, hash, event_json
                FROM events ORDER BY seq ASC
                """
            ).fetchall()
            bundle_rows = self._conn.execute(
                """
                SELECT seq, bundle_id, prev_bundle_hash, bundle_hash, manifest_json, bundle_dir
                FROM evidence_bundles ORDER BY seq ASC
                """
            ).fetchall()

        expected_prev = GENESIS_HASH
        for row in event_rows:
            try:
                ev_dict = json.loads(row["event_json"])
            except json.JSONDecodeError as exc:
                return {
                    "ok": False,
                    "chain": "events",
                    "seq": int(row["seq"]),
                    "event_id": row["event_id"],
                    "reason": f"corrupt event_json: {exc}",
                }
            # Verify relational columns were not tampered independently of event_json
            for col in (
                "event_id",
                "ts_utc",
                "ingest_ts_utc",
                "source",
                "type",
                "sta_mac",
                "bssid",
                "test_id",
            ):
                if row[col] != ev_dict.get(col):
                    return {
                        "ok": False,
                        "chain": "events",
                        "seq": int(row["seq"]),
                        "event_id": row["event_id"],
                        "reason": f"column mismatch on {col}",
                    }
            if row["prev_hash"] != expected_prev or ev_dict.get("prev_hash") != expected_prev:
                return {
                    "ok": False,
                    "chain": "events",
                    "seq": int(row["seq"]),
                    "event_id": row["event_id"],
                    "reason": "prev_hash mismatch",
                }
            payload = dict(ev_dict)
            stored_hash = payload.pop("hash", None)
            prev_in_json = payload.pop("prev_hash", None)
            if prev_in_json != expected_prev or stored_hash != row["hash"]:
                return {
                    "ok": False,
                    "chain": "events",
                    "seq": int(row["seq"]),
                    "event_id": row["event_id"],
                    "reason": "hash column mismatch",
                }
            recomputed = compute_chain_hash(expected_prev, payload)
            if recomputed != row["hash"]:
                return {
                    "ok": False,
                    "chain": "events",
                    "seq": int(row["seq"]),
                    "event_id": row["event_id"],
                    "reason": "event hash mismatch (tampered payload)",
                }
            expected_prev = str(row["hash"])

        expected_b_prev = GENESIS_HASH
        for brow in bundle_rows:
            try:
                man = json.loads(brow["manifest_json"])
            except json.JSONDecodeError as exc:
                return {
                    "ok": False,
                    "chain": "bundles",
                    "seq": int(brow["seq"]),
                    "bundle_id": brow["bundle_id"],
                    "reason": f"corrupt manifest_json: {exc}",
                }
            if brow["prev_bundle_hash"] != expected_b_prev or man.get("prev_bundle_hash") != expected_b_prev:
                return {
                    "ok": False,
                    "chain": "bundles",
                    "seq": int(brow["seq"]),
                    "bundle_id": brow["bundle_id"],
                    "reason": "prev_bundle_hash mismatch",
                }
            payload = dict(man)
            stored_b_hash = payload.pop("bundle_hash", None)
            payload.pop("prev_bundle_hash", None)
            recomputed_b = compute_chain_hash(expected_b_prev, payload)
            if stored_b_hash != brow["bundle_hash"] or recomputed_b != brow["bundle_hash"]:
                return {
                    "ok": False,
                    "chain": "bundles",
                    "seq": int(brow["seq"]),
                    "bundle_id": brow["bundle_id"],
                    "reason": "bundle_hash mismatch",
                }
            bdir = Path(str(brow["bundle_dir"]))
            if bdir.exists():
                for item in man.get("items", []):
                    fpath = bdir / item["name"]
                    if not fpath.exists():
                        return {
                            "ok": False,
                            "chain": "bundles",
                            "bundle_id": brow["bundle_id"],
                            "reason": f"missing evidence item {item['name']}",
                        }
                    actual_sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
                    if actual_sha != item["sha256"]:
                        return {
                            "ok": False,
                            "chain": "bundles",
                            "bundle_id": brow["bundle_id"],
                            "reason": f"sha256 mismatch on {item['name']}",
                        }
            expected_b_prev = str(brow["bundle_hash"])

        return {
            "ok": True,
            "events_checked": len(event_rows),
            "bundles_checked": len(bundle_rows),
            "last_event_hash": expected_prev,
            "last_bundle_hash": expected_b_prev,
        }
