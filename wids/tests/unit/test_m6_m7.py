"""Unit tests for M6 Rogue AP & 802.11 Anomaly Detector and M7 Policy Engine."""

from __future__ import annotations

import shutil
from pathlib import Path

from vwise_wids.bus import Context, TopicBus
from vwise_wids.config import WidsConfig
from vwise_wids.m2_inventory.module import InventoryModule
from vwise_wids.m2_inventory.sign import generate_keypair, sign_file
from vwise_wids.m6_rogue.module import RogueDetectionModule
from vwise_wids.m7_policy.module import PolicyEngineModule
from vwise_wids.models import (
    AlertType,
    BssidVerdict,
    Dot11Observation,
    RawAlert,
    RsnInfo,
    Severity,
    VerdictKind,
)
from vwise_wids.store import WidsStore

REPO_ROOT = Path(__file__).resolve().parents[3]
BASE_INV = REPO_ROOT / "wids" / "config" / "ap_inventory.yaml"
BASE_POL = REPO_ROOT / "wids" / "config" / "policy.yaml"


def _make_inv(tmp_path: Path) -> InventoryModule:
    inv = tmp_path / "ap_inventory.yaml"
    shutil.copy(BASE_INV, inv)
    priv = tmp_path / "inv.key"
    pub = tmp_path / "inventory.pub"
    sig = tmp_path / "ap_inventory.yaml.sig"
    generate_keypair(priv, pub)
    sign_file(inv, priv, sig)
    mod = InventoryModule(inv, sig, pub)
    assert mod.load_and_verify() is True
    return mod


def test_m6_verdict_and_deauth_rules(tmp_path: Path) -> None:
    inv = _make_inv(tmp_path)
    bus = TopicBus()
    store = WidsStore(tmp_path / "wids.db")
    ctx = Context(bus=bus, store=store, config=WidsConfig(), inventory=inv)
    m6 = RogueDetectionModule(deauth_per_10s=20, alert_cooldown_s=30.0)

    et = m6.evaluate_verdict(
        BssidVerdict(
            ts_utc="2026-12-14T00:00:01.000Z",
            bssid="02:00:00:00:99:01",
            ssid="VWISE-CORPORATE",
            channel=36,
            verdict=VerdictKind.EVIL_TWIN_CANDIDATE,
            rsn=RsnInfo(),
        )
    )
    assert [a.type for a in et] == [AlertType.EVIL_TWIN]

    rogue = m6.evaluate_verdict(
        BssidVerdict(
            ts_utc="2026-12-14T00:00:02.000Z",
            bssid="02:00:00:00:99:01",
            ssid="VWISE-FREE-WIFI",
            channel=6,
            verdict=VerdictKind.UNKNOWN_BSSID,
        )
    )
    assert [a.type for a in rogue] == [AlertType.ROGUE_AP]

    mm = m6.evaluate_verdict(
        BssidVerdict(
            ts_utc="2026-12-14T00:00:03.000Z",
            bssid="02:00:00:00:10:01",
            ssid="VWISE-CORPORATE",
            channel=36,
            verdict=VerdictKind.PROFILE_MISMATCH,
            diffs=["pmf"],
        )
    )
    assert {a.type for a in mm} == {AlertType.AP_IDENTITY_ANOMALY, AlertType.RSN_DOWNGRADE}

    unprot = m6.evaluate_obs(
        Dot11Observation(
            ts_utc="2026-12-14T00:00:04.000Z",
            frame_type="mgmt",
            subtype="deauth",
            addr1="02:00:00:00:30:01",
            addr2="02:00:00:00:10:01",
            bssid="02:00:00:00:10:01",
            sta_mac="02:00:00:00:30:01",
            protected_frame=False,
        ),
        ctx,
    )
    assert any(a.type == AlertType.UNPROTECTED_MGMT_ON_PMF_BSS for a in unprot)

    # Protected deauth does not alert UNPROTECTED_MGMT_ON_PMF_BSS
    prot = m6.evaluate_obs(
        Dot11Observation(
            ts_utc="2026-12-14T00:00:05.000Z",
            frame_type="mgmt",
            subtype="deauth",
            addr1="02:00:00:00:30:01",
            addr2="02:00:00:00:10:01",
            bssid="02:00:00:00:10:01",
            sta_mac="02:00:00:00:30:01",
            protected_frame=True,
        ),
        ctx,
    )
    assert prot == []

    # Burst > 20 in 10s
    burst_alerts = []
    for i in range(21):
        burst_alerts.extend(
            m6.evaluate_obs(
                Dot11Observation(
                    ts_utc=f"2026-12-14T00:01:{i:02d}.000Z"
                    if i < 10
                    else f"2026-12-14T00:01:0{i % 10}.{i:03d}Z",
                    frame_type="mgmt",
                    subtype="deauth",
                    addr1="02:00:00:00:40:01",
                    addr2="02:00:00:00:10:02",
                    bssid="02:00:00:00:10:02",
                    protected_frame=False,
                ),
                ctx,
            )
        )
    assert any(a.type == AlertType.DEAUTH_RATE_ANOMALY for a in burst_alerts)
    store.close()


async def test_m7_policy_escalation_and_fail_closed(tmp_path: Path) -> None:
    m7 = PolicyEngineModule(BASE_POL)
    assert m7.load_policy(BASE_POL) is True

    et = m7.evaluate(
        RawAlert(
            ts_utc="2026-12-14T00:00:01.000Z",
            type=AlertType.EVIL_TWIN,
            suggested_severity=Severity.HIGH,
            summary="evil twin",
            sta_mac="02:00:00:00:30:01",
        )
    )
    assert et.severity == Severity.CRITICAL
    assert et.detail["victim_mac"] == "02:00:00:00:30:01"
    assert et.recommended_action is not None

    # Invalid policy fails closed to HIGH + emits PIPELINE_FAULT
    bad_pol = tmp_path / "bad_policy.yaml"
    bad_pol.write_text("severity: { UNKNOWN_TYPE: HIGH }\n", encoding="utf-8")
    bus = TopicBus()
    q_final = bus.subscribe("alerts.final")
    store = WidsStore(tmp_path / "wids.db")
    ctx = Context(bus=bus, store=store, config=WidsConfig(policy_path=str(bad_pol)))
    m7_bad = PolicyEngineModule(bad_pol)
    await m7_bad.start(ctx)
    assert m7_bad.policy_valid is False
    assert m7_bad.health().status == "fault"
    fault = q_final.get_nowait()
    assert fault.type == AlertType.PIPELINE_FAULT
    assert fault.severity == Severity.HIGH

    forced = m7_bad.evaluate(
        RawAlert(
            ts_utc="2026-12-14T00:00:01.000Z",
            type=AlertType.CERT_REJECTED,
            suggested_severity=Severity.LOW,
            summary="cert",
        )
    )
    assert forced.severity == Severity.HIGH
    await m7_bad.stop()
    store.close()
