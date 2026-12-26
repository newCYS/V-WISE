"""SYNTHETIC TEST DATA — Replay test for wifi-core/sensor/hwsim_sensor.py -> live M8 TLS FastAPI server."""

from __future__ import annotations

import shutil
import socket
import sys
import threading
import time
from pathlib import Path

import uvicorn
from tests.fixtures.gen_pcaps import generate_all_fixtures
from tests.unit.test_m8_api import _create_ephemeral_ca_and_server_cert, _setup_cfg
from vwise_wids.main import build_runtime
from vwise_wids.models import AlertType

REPO_ROOT = Path(__file__).resolve().parents[3]
SENSOR_DIR = str(REPO_ROOT / "wifi-core" / "sensor")
if SENSOR_DIR not in sys.path:
    sys.path.insert(0, SENSOR_DIR)

from hwsim_sensor import HwsimSensor  # noqa: E402


def test_sensor_replays_pcap_into_live_tls_api(tmp_path: Path) -> None:
    ca_path, srv_cert, srv_key = _create_ephemeral_ca_and_server_cert(tmp_path)
    cfg, auth = _setup_cfg(tmp_path)
    cfg.max_frames_batch_bytes = 5 * 1024 * 1024
    app, ctx, _ = build_runtime(cfg, auth_manager=auth, start_tailers=False)

    fixtures = generate_all_fixtures(tmp_path / "pcaps")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    uv_cfg = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        ssl_certfile=str(srv_cert),
        ssl_keyfile=str(srv_key),
        log_level="error",
    )
    server = uvicorn.Server(uv_cfg)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    try:
        for _ in range(50):
            if server.started:
                break
            time.sleep(0.05)

        sensor = HwsimSensor(
            api_url=f"https://127.0.0.1:{port}",
            ca_file=ca_path,
            token="tok-ingest-1",
            ring_dir=tmp_path / "sensor_ring",
        )
        replayed = sensor.replay_pcap(fixtures["evil_twin.pcap"])
        assert replayed == 1
        assert sensor.frames_sent == 1

        # Wait briefly for async pipeline M1->M3->M6->M7 to persist EVIL_TWIN alert
        deadline = time.time() + 3.0
        alerts = []
        while time.time() < deadline:
            alerts = ctx.store.query_alerts(limit=50)
            if any(a.type == AlertType.EVIL_TWIN for a in alerts):
                break
            time.sleep(0.05)
        assert any(a.type == AlertType.EVIL_TWIN for a in alerts)
    finally:
        server.should_exit = True
        t.join(timeout=3.0)
        shutil.rmtree(tmp_path / "sensor_ring", ignore_errors=True)
