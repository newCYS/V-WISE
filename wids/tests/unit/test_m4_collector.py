"""Unit tests for M4 collector parsers, log rotation tailer, and clock skew detection."""

from __future__ import annotations

from pathlib import Path

from vwise_wids.bus import Context, TopicBus
from vwise_wids.config import WidsConfig
from vwise_wids.m4_collector.module import CollectorModule
from vwise_wids.m4_collector.parsers import (
    parse_hostapd_line,
    parse_pfsense_line,
    parse_radius_line,
)
from vwise_wids.m4_collector.tailer import FileTailer
from vwise_wids.models import EventInput, EventSource
from vwise_wids.store import WidsStore


def test_parse_radius_jsonl_with_and_without_syslog_prefix() -> None:
    raw = (
        '{"ts_epoch":1765670400,"event":"radius.accept","nas":"AP-CORP-01",'
        '"sta_mac":"02-00-00-00-30-01","cn":"STA-EMP-01","serial":"02","reason":""}'
    )
    ev = parse_radius_line(raw, test_id="W-01")
    assert ev is not None
    assert ev.source == EventSource.RADIUS
    assert ev.type == "radius.accept"
    assert ev.sta_mac == "02:00:00:00:30:01"
    assert ev.detail["cn"] == "STA-EMP-01"

    prefixed = (
        "<134>1 2026-12-14T00:00:05.000Z radius vwise-auth - - - "
        '{"ts_epoch":1765670405,"event":"radius.reject","nas":"AP-CORP-01",'
        '"sta_mac":"02:00:00:00:50:01","cn":"STA-REVOKED-01","serial":"05","reason":"certificate revoked"}'
    )
    ev2 = parse_radius_line(prefixed, test_id="W-03")
    assert ev2 is not None
    assert ev2.type == "radius.reject"
    assert ev2.detail["reason"] == "certificate revoked"


def test_parse_pfsense_filterlog_and_dhcp_isc_kea() -> None:
    fl_line = (
        "<134>1 2026-12-14T00:01:00.000Z pfSense filterlog 123 - - "
        "5,,,1000000103,vtnet1.40,match,block,in,4,0x0,,64,1234,0,DF,6,tcp,60,"
        "10.20.40.100,10.20.30.100,51234,80,0,S,1,,64240,,mss"
    )
    ev = parse_pfsense_line(fl_line, test_id="W-05")
    assert ev is not None
    assert ev.source == EventSource.PFSENSE
    assert ev.type == "pfsense.fw_block"
    assert ev.vlan == 40
    assert ev.src_ip == "10.20.40.100"
    assert ev.dst_ip == "10.20.30.100"
    assert ev.detail["proto"] == "tcp"

    isc_line = (
        "<134>1 2026-12-14T00:01:01.000Z pfSense dhcpd 456 - - "
        "DHCPACK on 10.20.50.101 to 02:00:00:00:50:01 via vtnet1.50"
    )
    ev_isc = parse_pfsense_line(isc_line, test_id="W-10")
    assert ev_isc is not None
    assert ev_isc.source == EventSource.DHCP
    assert ev_isc.type == "dhcp.ack"
    assert ev_isc.src_ip == "10.20.50.101"
    assert ev_isc.sta_mac == "02:00:00:00:50:01"
    assert ev_isc.vlan == 50

    kea_line = (
        "<134>1 2026-12-14T00:01:02.000Z pfSense kea-dhcp4 789 - - "
        "DHCP4_LEASE_ALLOC address=10.20.30.100 hwaddr=02:00:00:00:30:01 iface=vtnet1.30"
    )
    ev_kea = parse_pfsense_line(kea_line, test_id="W-01")
    assert ev_kea is not None
    assert ev_kea.type == "dhcp.ack"
    assert ev_kea.src_ip == "10.20.30.100"
    assert ev_kea.vlan == 30


def test_parse_hostapd_and_unknown_line_never_crashes() -> None:
    h1 = parse_hostapd_line(
        "2026-12-14T00:02:00.000Z ap1 hostapd: RADIUS: No response from Authentication server 10.20.20.10:1812"
    )
    assert h1 is not None
    assert h1.type == "hostapd.radius_timeout"

    h2 = parse_hostapd_line(
        "2026-12-14T00:02:01.000Z ap1 hostapd: STA 02:00:00:00:50:01 IEEE 802.1X: authentication failed"
    )
    assert h2 is not None
    assert h2.type == "hostapd.auth_failed"
    assert h2.sta_mac == "02:00:00:00:50:01"

    unk = parse_pfsense_line("gibberish completely unparseable line")
    assert unk is not None
    assert unk.type == "system.unparsed"


def test_file_tailer_handles_append_and_rotation(tmp_path: Path) -> None:
    log = tmp_path / "radius.log"
    log.write_text("line1\n", encoding="utf-8")
    seen: list[str] = []
    tailer = FileTailer(log, seen.append)
    assert tailer.poll_once() == 1
    assert seen == ["line1\n"]

    with log.open("a", encoding="utf-8") as fh:
        fh.write("line2\n")
    assert tailer.poll_once() == 1
    assert seen == ["line1\n", "line2\n"]

    # Simulate truncation/rotation
    log.write_text("rotated1\n", encoding="utf-8")
    assert tailer.poll_once() == 1
    assert seen[-1] == "rotated1\n"


async def test_collector_clock_skew_detection(tmp_path: Path) -> None:
    bus = TopicBus()
    q_norm = bus.subscribe("events.norm")
    store = WidsStore(tmp_path / "wids.db")
    cfg = WidsConfig(db_path=str(tmp_path / "wids.db"))
    ctx = Context(bus=bus, store=store, config=cfg)
    mod = CollectorModule(start_tailers=False)
    await mod.start(ctx)

    for _ in range(3):
        mod.ingest_event_input(
            EventInput(
                ts_utc="2026-12-14T00:00:00.000Z",
                ingest_ts_utc="2026-12-14T00:00:10.000Z",
                source=EventSource.RADIUS,
                type="radius.accept",
                sta_mac="02:00:00:00:30:01",
            )
        )

    emitted = []
    while not q_norm.empty():
        emitted.append(q_norm.get_nowait())
    assert any(e.type == "system.clock_skew" for e in emitted)
    await mod.stop()
    store.close()
