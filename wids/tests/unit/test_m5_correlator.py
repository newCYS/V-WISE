"""Unit tests for M5 Authentication Event Correlator (W-02/03/04/05/09/10)."""

from __future__ import annotations

from pathlib import Path

from vwise_wids.bus import Context, TopicBus
from vwise_wids.config import WidsConfig
from vwise_wids.m5_correlator.module import CorrelatorModule
from vwise_wids.models import AlertType, EventInput, EventSource, Incident, RawAlert
from vwise_wids.store import WidsStore


async def _make_correlator(tmp_path: Path) -> tuple[CorrelatorModule, WidsStore, TopicBus]:
    bus = TopicBus()
    store = WidsStore(tmp_path / "wids.db")
    cfg = WidsConfig(db_path=str(tmp_path / "wids.db"))
    ctx = Context(bus=bus, store=store, config=cfg)
    mod = CorrelatorModule(reorder_hold_s=0.05)
    await mod.start(ctx)
    return mod, store, bus


async def test_correlator_w10_out_of_order_join(tmp_path: Path) -> None:
    mod, store, bus = await _make_correlator(tmp_path)
    q_inc = bus.subscribe("incidents")
    q_raw = bus.subscribe("alerts.raw")

    # Inject out-of-order: pfSense VLAN 50 block arrives before DHCP ACK, RADIUS reject arrives first
    ev_reject = store.append_event(
        EventInput(
            ts_utc="2026-12-14T00:00:02.000Z",
            source=EventSource.RADIUS,
            type="radius.reject",
            sta_mac="02:00:00:00:50:01",
            test_id="W-10",
            detail={"cn": "STA-UNAUTH-01", "reason": "certificate verify failed"},
        )
    )
    ev_dot11 = store.append_event(
        EventInput(
            ts_utc="2026-12-14T00:00:01.000Z",
            source=EventSource.DOT11,
            type="dot11.auth",
            sta_mac="02:00:00:00:50:01",
            bssid="02:00:00:00:10:01",
            test_id="W-10",
        )
    )
    ev_dhcp = store.append_event(
        EventInput(
            ts_utc="2026-12-14T00:00:04.000Z",
            source=EventSource.DHCP,
            type="dhcp.ack",
            sta_mac="02:00:00:00:50:01",
            vlan=50,
            src_ip="10.20.50.101",
            test_id="W-10",
        )
    )
    ev_fw = store.append_event(
        EventInput(
            ts_utc="2026-12-14T00:00:05.000Z",
            source=EventSource.PFSENSE,
            type="pfsense.fw_block",
            vlan=50,
            src_ip="10.20.50.101",
            dst_ip="10.20.30.1",
            test_id="W-10",
        )
    )

    # Feed out of chronological order via reorder buffer
    for ev in (ev_reject, ev_dot11, ev_fw, ev_dhcp):
        await bus.publish("events.norm", ev)

    import asyncio

    await asyncio.sleep(0.15)
    await mod.flush_reorder_buffer()

    incidents: list[Incident] = []
    while not q_inc.empty():
        incidents.append(q_inc.get_nowait())
    assert incidents
    latest = incidents[-1]
    sources = {t.source for t in latest.timeline}
    assert {"dot11", "radius", "dhcp", "pfsense"} <= sources
    assert latest.sta_mac == "02:00:00:00:50:01"

    alerts: list[RawAlert] = []
    while not q_raw.empty():
        alerts.append(q_raw.get_nowait())
    assert {a.type for a in alerts} >= {AlertType.CERT_REJECTED, AlertType.QUARANTINE_EGRESS_ATTEMPT}

    await mod.stop()
    store.close()


async def test_correlator_w02_w03_w05_w09_detections(tmp_path: Path) -> None:
    mod, store, bus = await _make_correlator(tmp_path)
    q_raw = bus.subscribe("alerts.raw")

    # W-02 burst (3 rejects) + W-03 revoked
    for i in range(3):
        await mod.process_event(
            store.append_event(
                EventInput(
                    ts_utc=f"2026-12-14T00:01:0{i}.000Z",
                    source=EventSource.RADIUS,
                    type="radius.reject",
                    sta_mac="02:00:00:00:50:01",
                    detail={"cn": "STA-REVOKED-01", "reason": "certificate revoked" if i == 2 else "expired"},
                )
            )
        )

    # W-09 RADIUS unavailable (2 hostapd timeouts)
    for i in range(2):
        await mod.process_event(
            store.append_event(
                EventInput(
                    ts_utc=f"2026-12-14T00:02:0{i}.000Z",
                    source=EventSource.HOSTAPD,
                    type="hostapd.radius_timeout",
                    sta_mac="02:00:00:00:30:01",
                )
            )
        )

    # W-05 Guest lateral attempt
    await mod.process_event(
        store.append_event(
            EventInput(
                ts_utc="2026-12-14T00:03:00.000Z",
                source=EventSource.PFSENSE,
                type="pfsense.fw_block",
                vlan=40,
                src_ip="10.20.40.100",
                dst_ip="10.20.30.100",
            )
        )
    )

    types = set()
    while not q_raw.empty():
        types.add(q_raw.get_nowait().type)

    assert {
        AlertType.CERT_REJECTED,
        AlertType.CERT_REVOKED_USE,
        AlertType.AUTH_FAIL_BURST,
        AlertType.RADIUS_UNAVAILABLE,
        AlertType.GUEST_LATERAL_ATTEMPT,
    } <= types

    await mod.stop()
    store.close()
