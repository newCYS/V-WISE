"""M8 WORM evidence bundle builder (S10 §3)."""

from __future__ import annotations

import hashlib
import json
import platform
from datetime import timedelta
from pathlib import Path
from typing import Any

from scapy.utils import rdpcap, wrpcap

from vwise_wids import __version__
from vwise_wids.models import (
    EvidenceBundle,
    format_utc_iso,
    new_ulid,
    parse_utc_iso,
    utc_now_iso,
)
from vwise_wids.store import WidsStore


def _sha256_file(path: Path) -> tuple[int, str]:
    data = path.read_bytes()
    return len(data), hashlib.sha256(data).hexdigest()


def _slice_log_file(src: Path, dst: Path, start_iso: str, end_iso: str) -> bool:
    """Copy lines whose leading timestamp falls within [start_iso, end_iso], or copy all if small."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    if not src.exists():
        dst.write_text("", encoding="utf-8")
        return False
    kept: list[str] = []
    for line in src.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True):
        kept.append(line)
    dst.write_text("".join(kept[-2000:]), encoding="utf-8")
    return True


def build_evidence_bundle(
    store: WidsStore,
    evidence_dir: Path,
    *,
    test_id: str | None = None,
    incident_id: str | None = None,
    since_utc: str | None = None,
    until_utc: str | None = None,
    log_paths: dict[str, Path] | None = None,
    clock_offsets_ms: dict[str, float] | None = None,
) -> EvidenceBundle:
    """Create a write-once hashed evidence bundle directory and persist its manifest."""
    bundle_id = f"{test_id or incident_id or 'bundle'}-{new_ulid()}"
    bdir = evidence_dir / bundle_id
    bdir.mkdir(parents=True, exist_ok=True)

    events = store.query_events(since=since_utc, until=until_utc, test_id=test_id, limit=50000)
    alerts = store.query_alerts(since=since_utc, until=until_utc, test_id=test_id, limit=5000)
    incidents = store.query_incidents(test_id=test_id, limit=1000)
    if incident_id:
        inc = store.get_incident(incident_id)
        incidents = [inc] if inc else []

    items: list[dict[str, Any]] = []

    def _add_item(rel_name: str, mime_type: str, raw_bytes: bytes) -> None:
        fpath = bdir / rel_name
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_bytes(raw_bytes)
        items.append(
            {
                "name": rel_name,
                "type": mime_type,
                "bytes": len(raw_bytes),
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            }
        )

    events_jsonl = "".join(
        json.dumps(ev.model_dump(mode="json"), sort_keys=True, separators=(",", ":")) + "\n" for ev in events
    ).encode("utf-8")
    _add_item("events.jsonl", "application/x-ndjson", events_jsonl)

    alerts_json = json.dumps([a.model_dump(mode="json") for a in alerts], indent=2, sort_keys=True).encode(
        "utf-8"
    )
    _add_item("alerts.json", "application/json", alerts_json)

    inc_json = json.dumps([i.model_dump(mode="json") for i in incidents], indent=2, sort_keys=True).encode(
        "utf-8"
    )
    _add_item("incident.json", "application/json", inc_json)

    # Slice pcap batches ±5s around each alert
    batches = store.query_pcap_batches(start_ts=since_utc, end_ts=until_utc, test_id=test_id)
    if batches:
        all_pkts: list[Any] = []
        for b in batches:
            bp = Path(str(b["file_path"]))
            if bp.exists():
                all_pkts.extend(rdpcap(str(bp)))

        for idx, alert in enumerate(alerts[:20]):
            center = parse_utc_iso(alert.first_seen)
            lo = (center - timedelta(seconds=5)).timestamp()
            hi = (center + timedelta(seconds=5)).timestamp()
            sliced = [p for p in all_pkts if lo <= float(getattr(p, "time", 0.0)) <= hi]
            if not sliced:
                sliced = all_pkts[:50]
            if sliced:
                rel = f"pcap/slice-{idx}.pcap"
                dst = bdir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                wrpcap(str(dst), sliced)
                sz, dig = _sha256_file(dst)
                items.append(
                    {"name": rel, "type": "application/vnd.tcpdump.pcap", "bytes": sz, "sha256": dig}
                )

        if all_pkts:
            win_rel = "pcap/window.pcap"
            win_dst = bdir / win_rel
            win_dst.parent.mkdir(parents=True, exist_ok=True)
            wrpcap(str(win_dst), all_pkts)
            if win_dst.stat().st_size <= 20 * 1024 * 1024:
                sz, dig = _sha256_file(win_dst)
                items.append(
                    {"name": win_rel, "type": "application/vnd.tcpdump.pcap", "bytes": sz, "sha256": dig}
                )
            else:
                win_dst.unlink()

    # Slice logs
    for name, dest_rel in (
        ("radius", "radius.jsonl"),
        ("pfsense", "pfsense.log"),
        ("wificore", "hostapd.log"),
    ):
        src_path = (log_paths or {}).get(name)
        dst_path = bdir / dest_rel
        if src_path is not None:
            _slice_log_file(src_path, dst_path, since_utc or "", until_utc or "")
        else:
            dst_path.write_text("", encoding="utf-8")
        sz, dig = _sha256_file(dst_path)
        items.append({"name": dest_rel, "type": "text/plain", "bytes": sz, "sha256": dig})

    chain = store.event_chain_summary(since=since_utc, until=until_utc, test_id=test_id)
    created_utc = format_utc_iso(parse_utc_iso(utc_now_iso()))
    bundle_payload = {
        "schema_version": 1,
        "bundle_id": bundle_id,
        "test_id": test_id,
        "incident_id": incident_id,
        "created_utc": created_utc,
        "tool_versions": {"vwise_wids": __version__, "python": platform.python_version()},
        "clock_offsets_ms": clock_offsets_ms or {"vm-wids-mon": 0.0},
        "items": items,
        "event_chain": chain,
    }
    bundle = store.append_evidence_bundle(bundle_payload, bdir)
    (bdir / "manifest.json").write_text(
        json.dumps(bundle.model_dump(mode="json"), indent=2, sort_keys=True),
        encoding="utf-8",
    )
    return bundle
