"""Tests for Grafana dashboard JSON provisioning and M9 SQL views."""

from __future__ import annotations

import json
import re
from pathlib import Path

from vwise_wids.models import EventInput, EventSource, utc_now_iso
from vwise_wids.store import WidsStore

REPO_ROOT = Path(__file__).resolve().parents[3]
DASHBOARDS_DIR = REPO_ROOT / "monitoring" / "grafana" / "dashboards"
ALLOWED_VIEWS = {
    "v_auth_1m",
    "v_alerts_open",
    "v_fw_blocks_1m",
    "v_ingest_latency",
    "v_ap_observed",
    "v_test_runs",
}
FROM_RE = re.compile(r"\bFROM\s+([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)


def test_grafana_dashboards_valid_json_and_view_only(tmp_path: Path) -> None:
    dashboards = sorted(DASHBOARDS_DIR.glob("*.json"))
    assert len(dashboards) == 5

    store = WidsStore(tmp_path / "wids.db")
    store.append_event(
        EventInput(
            ts_utc=utc_now_iso(),
            source=EventSource.RADIUS,
            type="radius.accept",
            sta_mac="02:00:00:00:30:01",
        )
    )

    for dash_path in dashboards:
        data = json.loads(dash_path.read_text(encoding="utf-8"))
        assert data["refresh"] == "5s"
        assert data["style"] == "dark"
        var_names = {v["name"] for v in data["templating"]["list"]}
        assert {"test_id", "sta_mac"} <= var_names
        for panel in data["panels"]:
            for target in panel["targets"]:
                sql = target["rawQueryText"]
                tables = set(FROM_RE.findall(sql))
                assert tables, f"No FROM table in {dash_path.name}: {sql}"
                assert tables <= ALLOWED_VIEWS, f"Non-view query in {dash_path.name}: {tables}"
                # Execute query against SQLite store to ensure syntax & columns are valid
                rows = store._conn.execute(sql).fetchall()
                assert isinstance(rows, list)
    store.close()
