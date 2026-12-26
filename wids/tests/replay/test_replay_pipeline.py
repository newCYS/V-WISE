"""End-to-end M1->M7 pcap replay tests for all 802.11 alert types + 10-min negative control."""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

from tests.fixtures.gen_pcaps import generate_all_fixtures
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
from vwise_wids.models import AlertType
from vwise_wids.store import WidsStore

REPO_ROOT = Path(__file__).resolve().parents[3]
BASE_INV = REPO_ROOT / "wids" / "config" / "ap_inventory.yaml"
BASE_POL = REPO_ROOT / "wids" / "config" / "policy.yaml"


async def _run_pcap_through_pipeline(pcap_path: Path, tmp_path: Path) -> tuple[list[AlertType], int]:
    inv = tmp_path / "ap_inventory.yaml"
    if not inv.exists():
        shutil.copy(BASE_INV, inv)
        generate_keypair(tmp_path / "inv.key", tmp_path / "inventory.pub")
        sign_file(inv, tmp_path / "inv.key", tmp_path / "ap_inventory.yaml.sig")

    bus = TopicBus()
    store = WidsStore(tmp_path / f"{pcap_path.stem}.db")
    cfg = WidsConfig(
        db_path=str(tmp_path / f"{pcap_path.stem}.db"),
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
    m6 = RogueDetectionModule(deauth_per_10s=20, alert_cooldown_s=30.0)
    m7 = PolicyEngineModule()
    m1 = CaptureModule(PcapFileSource(pcap_path))

    for mod in (m2, m3, m4, m5, m6, m7):
        await mod.start(ctx)
    await m1.start(ctx)

    # Wait for CaptureModule to finish reading the pcap
    assert m1._task is not None
    await m1._task
    await bus.wait_idle(timeout_s=2.0)
    await asyncio.sleep(0.1)

    alerts = store.query_alerts(limit=500)
    slice_reqs = len(ctx.pcap_slice_requests)

    for mod in (m1, m7, m6, m5, m4, m3, m2):
        await mod.stop()
    store.close()
    return [a.type for a in alerts], slice_reqs


async def test_replay_10min_authorized_has_zero_alerts(tmp_path: Path) -> None:
    fixtures = generate_all_fixtures(tmp_path / "pcaps")
    types, _ = await _run_pcap_through_pipeline(fixtures["authorized_10min.pcap"], tmp_path)
    assert types == []


async def test_replay_all_dot11_alert_pcaps(tmp_path: Path) -> None:
    fixtures = generate_all_fixtures(tmp_path / "pcaps")

    t_et, reqs_et = await _run_pcap_through_pipeline(fixtures["evil_twin.pcap"], tmp_path)
    assert AlertType.EVIL_TWIN in t_et
    assert reqs_et >= 1

    t_rogue, _ = await _run_pcap_through_pipeline(fixtures["rogue_ap.pcap"], tmp_path)
    assert AlertType.ROGUE_AP in t_rogue

    t_ch, _ = await _run_pcap_through_pipeline(fixtures["ap_drift_channel.pcap"], tmp_path)
    assert AlertType.AP_IDENTITY_ANOMALY in t_ch

    t_pmf, _ = await _run_pcap_through_pipeline(fixtures["ap_drift_nopmf.pcap"], tmp_path)
    assert {AlertType.AP_IDENTITY_ANOMALY, AlertType.RSN_DOWNGRADE} <= set(t_pmf)

    t_psk, _ = await _run_pcap_through_pipeline(fixtures["ap_drift_psk.pcap"], tmp_path)
    assert {AlertType.AP_IDENTITY_ANOMALY, AlertType.RSN_DOWNGRADE} <= set(t_psk)

    t_unprot, _ = await _run_pcap_through_pipeline(fixtures["deauth_unprotected_pmf.pcap"], tmp_path)
    assert AlertType.UNPROTECTED_MGMT_ON_PMF_BSS in t_unprot

    t_prot, _ = await _run_pcap_through_pipeline(fixtures["deauth_protected_pmf.pcap"], tmp_path)
    assert t_prot == []

    t_burst, _ = await _run_pcap_through_pipeline(fixtures["deauth_burst.pcap"], tmp_path)
    assert AlertType.DEAUTH_RATE_ANOMALY in t_burst
