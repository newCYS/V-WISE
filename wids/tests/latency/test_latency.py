"""Realtime-paced replay latency test asserting p95 detection latency < 2.0 s (S08 §8)."""

from __future__ import annotations

import asyncio
import shutil
import statistics
import time
from pathlib import Path

from scapy.utils import wrpcap
from tests.fixtures.gen_pcaps import build_beacon, corp_rsn, guest_rsn
from vwise_wids.bus import Context, TopicBus
from vwise_wids.config import WidsConfig
from vwise_wids.m1_capture.module import CaptureModule
from vwise_wids.m1_capture.sources import PcapFileSource
from vwise_wids.m2_inventory.module import InventoryModule
from vwise_wids.m2_inventory.sign import generate_keypair, sign_file
from vwise_wids.m3_bssid.module import BssidValidationModule
from vwise_wids.m4_collector.module import CollectorModule
from vwise_wids.m5_correlator.module import CorrelatorModule
from vwise_wids.m6_rogue.module import RogueDetectionModule
from vwise_wids.m7_policy.module import PolicyEngineModule
from vwise_wids.models import Alert, Dot11Observation
from vwise_wids.store import WidsStore

REPO_ROOT = Path(__file__).resolve().parents[3]
BASE_INV = REPO_ROOT / "wids" / "config" / "ap_inventory.yaml"
BASE_POL = REPO_ROOT / "wids" / "config" / "policy.yaml"


async def test_realtime_replay_p95_latency_under_2s(tmp_path: Path) -> None:
    inv = tmp_path / "ap_inventory.yaml"
    shutil.copy(BASE_INV, inv)
    generate_keypair(tmp_path / "inv.key", tmp_path / "inventory.pub")
    sign_file(inv, tmp_path / "inv.key", tmp_path / "ap_inventory.yaml.sig")

    base_t = time.time()
    pkts = [
        build_beacon(
            bssid=f"02:00:00:00:99:{i:02x}",
            ssid="VWISE-CORPORATE",
            channel=36,
            rsn_bytes=corp_rsn() if i % 2 == 0 else guest_rsn(),
            ts=base_t + i * 0.02,
        )
        for i in range(20)
    ]
    pcap_path = tmp_path / "latency.pcap"
    wrpcap(str(pcap_path), pkts)

    bus = TopicBus()
    q_obs = bus.subscribe("obs.dot11")
    q_final = bus.subscribe("alerts.final")
    store = WidsStore(tmp_path / "lat.db")
    cfg = WidsConfig(
        db_path=str(tmp_path / "lat.db"),
        inventory_path=str(inv),
        inventory_sig_path=str(tmp_path / "ap_inventory.yaml.sig"),
        inventory_pub_path=str(tmp_path / "inventory.pub"),
        policy_path=str(BASE_POL),
    )
    ctx = Context(bus=bus, store=store, config=cfg)

    m2 = InventoryModule()
    m3 = BssidValidationModule(debounce_s=30.0)
    m4 = CollectorModule(start_tailers=False)
    m5 = CorrelatorModule(reorder_hold_s=0.05)
    m6 = RogueDetectionModule(alert_cooldown_s=30.0)
    m7 = PolicyEngineModule()
    m1 = CaptureModule(PcapFileSource(pcap_path, realtime=True))

    for mod in (m2, m3, m4, m5, m6, m7):
        await mod.start(ctx)

    obs_times: dict[str, float] = {}
    detect_latencies: list[float] = []

    async def _track_obs() -> None:
        while True:
            o = await q_obs.get()
            if isinstance(o, Dot11Observation) and o.bssid:
                obs_times[o.bssid] = time.perf_counter()

    async def _track_alerts() -> None:
        while True:
            a = await q_final.get()
            if isinstance(a, Alert) and a.bssid and a.bssid in obs_times:
                detect_latencies.append(time.perf_counter() - obs_times[a.bssid])

    t_obs = asyncio.create_task(_track_obs())
    t_al = asyncio.create_task(_track_alerts())

    await m1.start(ctx)
    assert m1._task is not None
    await m1._task
    await bus.wait_idle(timeout_s=2.0)
    await asyncio.sleep(0.05)

    t_obs.cancel()
    t_al.cancel()

    assert len(detect_latencies) == 20
    p95 = statistics.quantiles(detect_latencies, n=20)[18]
    assert p95 < 2.0, f"p95 latency {p95:.3f}s exceeded 2.0s budget"

    for mod in (m1, m7, m6, m5, m4, m3, m2):
        await mod.stop()
    store.close()
