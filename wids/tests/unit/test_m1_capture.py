"""Unit tests for M1 802.11 frame parser and FrameSource."""

from __future__ import annotations

import gzip
from pathlib import Path

from scapy.utils import wrpcap
from tests.fixtures.gen_pcaps import (
    build_auth,
    build_beacon,
    build_deauth,
    build_eapol_key,
    build_rsn_ie_bytes,
    corp_rsn,
)
from vwise_wids.m1_capture.parser import parse_dot11_packet
from vwise_wids.m1_capture.sources import ApiBatchSource, PcapFileSource


def test_parse_beacon_rsn_pmf_fields() -> None:
    pkt = build_beacon(
        bssid="02:00:00:00:10:01",
        ssid="VWISE-CORPORATE",
        channel=36,
        rsn_bytes=corp_rsn(),
        rssi=-38,
    )
    obs = parse_dot11_packet(pkt, batch_id="b1", index=0)
    assert obs.frame_type == "mgmt"
    assert obs.subtype == "beacon"
    assert obs.bssid == "02:00:00:00:10:01"
    assert obs.ssid == "VWISE-CORPORATE"
    assert obs.channel == 36
    assert obs.rssi == -38
    assert obs.rsn is not None
    assert obs.rsn.akm == ["WPA-EAP-SHA256"]
    assert obs.rsn.pairwise == ["CCMP"]
    assert obs.rsn.group_mgmt == "BIP-CMAC-128"
    assert obs.rsn.mfpr is True
    assert obs.rsn.mfpc is True


def test_parse_suiteb_192_rsn() -> None:
    rsn = build_rsn_ie_bytes(
        group_cipher="GCMP-256",
        pairwise=["GCMP-256"],
        akm=["WPA-EAP-SUITE-B-192"],
        mfpr=True,
        mfpc=True,
        group_mgmt="BIP-GMAC-256",
    )
    pkt = build_beacon(bssid="02:00:00:00:10:01", ssid="VWISE-CORPORATE", channel=36, rsn_bytes=rsn)
    obs = parse_dot11_packet(pkt)
    assert obs.rsn is not None
    assert obs.rsn.pairwise == ["GCMP-256"]
    assert obs.rsn.akm == ["WPA-EAP-SUITE-B-192"]
    assert obs.rsn.group_mgmt == "BIP-GMAC-256"


def test_parse_deauth_protected_and_unprotected() -> None:
    unprot = parse_dot11_packet(
        build_deauth(
            addr1="02:00:00:00:30:01",
            addr2="02:00:00:00:10:01",
            bssid="02:00:00:00:10:01",
            reason=7,
            protected=False,
        )
    )
    assert unprot.subtype == "deauth"
    assert unprot.protected_frame is False
    assert unprot.reason_code == 7

    prot = parse_dot11_packet(
        build_deauth(
            addr1="02:00:00:00:30:01",
            addr2="02:00:00:00:10:01",
            bssid="02:00:00:00:10:01",
            reason=3,
            protected=True,
        )
    )
    assert prot.protected_frame is True
    assert prot.reason_code == 3


def test_parse_auth_and_eapol_4way() -> None:
    auth_obs = parse_dot11_packet(build_auth(sta_mac="02:00:00:00:30:01", bssid="02:00:00:00:10:01"))
    assert auth_obs.subtype == "auth"
    assert auth_obs.auth_seq == 1
    assert auth_obs.sta_mac == "02:00:00:00:30:01"

    for msg_num in (1, 2, 3, 4):
        src = "02:00:00:00:10:01" if msg_num in (1, 3) else "02:00:00:00:30:01"
        dst = "02:00:00:00:30:01" if msg_num in (1, 3) else "02:00:00:00:10:01"
        obs = parse_dot11_packet(
            build_eapol_key(src_mac=src, dst_mac=dst, bssid="02:00:00:00:10:01", msg_num=msg_num)
        )
        assert obs.frame_type == "eapol"
        assert obs.eapol_type == "key"
        assert obs.eapol_key_msg == msg_num


async def test_pcap_and_api_batch_sources(tmp_path: Path) -> None:
    pcap_path = tmp_path / "test.pcap"
    pkts = [
        build_beacon(bssid="02:00:00:00:10:01", ssid="VWISE-CORPORATE", channel=36, rsn_bytes=corp_rsn()),
        build_beacon(bssid="02:00:00:00:10:02", ssid="VWISE-GUEST", channel=11, rsn_bytes=corp_rsn()),
    ]
    wrpcap(str(pcap_path), pkts)

    src = PcapFileSource(pcap_path)
    items = [obs async for obs, err in src.observations() if err is None and obs is not None]
    assert len(items) == 2

    gz = gzip.compress(pcap_path.read_bytes())
    batch_src = ApiBatchSource()
    await batch_src.enqueue_batch("batch-1", gz)
    await batch_src.close()
    batch_items = [obs async for obs, err in batch_src.observations() if err is None and obs is not None]
    assert len(batch_items) == 2
    assert batch_items[0].raw_ref == {"batch_id": "batch-1", "index": 0}
