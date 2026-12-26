"""SYNTHETIC TEST DATA — NOT REAL LAB CAPTURE.

Synthetic 802.11 PCAP fixture generator for offline WIDS unit and replay tests."""

from __future__ import annotations

import argparse
import struct
from collections.abc import Iterable
from pathlib import Path

from scapy.layers.dot11 import (
    Dot11,
    Dot11AssoReq,
    Dot11Auth,
    Dot11Beacon,
    Dot11Deauth,
    Dot11Elt,
    Dot11ProbeResp,
    RadioTap,
)
from scapy.layers.eap import EAP, EAPOL
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

RSN_OUI = b"\x00\x0f\xac"

CIPHER_SUITE_CODES: dict[str, bytes] = {
    "TKIP": RSN_OUI + b"\x02",
    "CCMP": RSN_OUI + b"\x04",
    "BIP-CMAC-128": RSN_OUI + b"\x06",
    "GCMP-256": RSN_OUI + b"\x09",
    "BIP-GMAC-256": RSN_OUI + b"\x0c",
}

AKM_SUITE_CODES: dict[str, bytes] = {
    "WPA-EAP": RSN_OUI + b"\x01",
    "WPA-PSK": RSN_OUI + b"\x02",
    "WPA-EAP-SHA256": RSN_OUI + b"\x05",
    "WPA-PSK-SHA256": RSN_OUI + b"\x06",
    "SAE": RSN_OUI + b"\x08",
    "WPA-EAP-SUITE-B-192": RSN_OUI + b"\x0c",
}


def channel_to_freq(channel: int) -> int:
    if 1 <= channel <= 13:
        return 2407 + channel * 5
    if channel == 14:
        return 2484
    if 36 <= channel <= 177:
        return 5000 + channel * 5
    return 5180


def build_rsn_ie_bytes(
    *,
    group_cipher: str = "CCMP",
    pairwise: list[str] | None = None,
    akm: list[str] | None = None,
    mfpr: bool = True,
    mfpc: bool = True,
    group_mgmt: str | None = "BIP-CMAC-128",
) -> bytes:
    """Build IEEE 802.11-2020 RSN IE payload (without tag ID=48 and length byte)."""
    pw = pairwise or ["CCMP"]
    akms = akm or ["WPA-EAP-SHA256"]
    caps = 0
    if mfpr:
        caps |= 0x0040  # bit 6
    if mfpc:
        caps |= 0x0080  # bit 7

    buf = bytearray()
    buf.extend(struct.pack("<H", 1))  # Version = 1
    buf.extend(CIPHER_SUITE_CODES[group_cipher])
    buf.extend(struct.pack("<H", len(pw)))
    for c in pw:
        buf.extend(CIPHER_SUITE_CODES[c])
    buf.extend(struct.pack("<H", len(akms)))
    for a in akms:
        buf.extend(AKM_SUITE_CODES[a])
    buf.extend(struct.pack("<H", caps))
    if group_mgmt:
        buf.extend(struct.pack("<H", 0))  # PMKID count = 0
        buf.extend(CIPHER_SUITE_CODES[group_mgmt])
    return bytes(buf)


def build_beacon(
    *,
    bssid: str,
    ssid: str,
    channel: int,
    rsn_bytes: bytes | None = None,
    ts: float = 1765670400.0,
    beacon_tsf: int = 1000,
    rssi: int = -42,
    probe_resp: bool = False,
) -> Packet:
    rt = RadioTap(
        present="TSFT+Flags+Rate+Channel+dBm_AntSignal",
        ChannelFrequency=channel_to_freq(channel),
        dBm_AntSignal=rssi,
    )
    dot11 = Dot11(type=0, subtype=5 if probe_resp else 8, addr1="ff:ff:ff:ff:ff:ff", addr2=bssid, addr3=bssid)
    mgmt = (
        Dot11ProbeResp(timestamp=beacon_tsf, beacon_interval=100, cap=0x1111)
        if probe_resp
        else Dot11Beacon(timestamp=beacon_tsf, beacon_interval=100, cap=0x1111)
    )
    pkt: Packet = rt / dot11 / mgmt / Dot11Elt(ID="SSID", info=ssid.encode("utf-8"))
    if channel <= 14:
        pkt = pkt / Dot11Elt(ID="DSset", info=bytes([channel]))
    if rsn_bytes is not None:
        pkt = pkt / Dot11Elt(ID=48, info=rsn_bytes)
    pkt.time = ts
    return pkt


def build_deauth(
    *,
    addr1: str,
    addr2: str,
    bssid: str,
    channel: int = 36,
    reason: int = 7,
    protected: bool = False,
    ts: float = 1765670400.0,
) -> Packet:
    rt = RadioTap(
        present="Channel+dBm_AntSignal", ChannelFrequency=channel_to_freq(channel), dBm_AntSignal=-45
    )
    fc = 0x40 if protected else 0x00  # Dot11 FCfield protected bit = 0x40
    dot11 = Dot11(type=0, subtype=12, FCfield=fc, addr1=addr1, addr2=addr2, addr3=bssid)
    pkt: Packet = rt / dot11 / Dot11Deauth(reason=reason)
    pkt.time = ts
    return pkt


def build_auth(
    *,
    sta_mac: str,
    bssid: str,
    channel: int = 36,
    seq: int = 1,
    status: int = 0,
    ts: float = 1765670400.0,
) -> Packet:
    rt = RadioTap(
        present="Channel+dBm_AntSignal", ChannelFrequency=channel_to_freq(channel), dBm_AntSignal=-40
    )
    dot11 = Dot11(type=0, subtype=11, addr1=bssid, addr2=sta_mac, addr3=bssid)
    pkt: Packet = rt / dot11 / Dot11Auth(algo=0, seqnum=seq, status=status)
    pkt.time = ts
    return pkt


def build_assoc_req(
    *,
    sta_mac: str,
    bssid: str,
    ssid: str,
    channel: int = 36,
    ts: float = 1765670400.0,
) -> Packet:
    rt = RadioTap(
        present="Channel+dBm_AntSignal", ChannelFrequency=channel_to_freq(channel), dBm_AntSignal=-40
    )
    dot11 = Dot11(type=0, subtype=0, addr1=bssid, addr2=sta_mac, addr3=bssid)
    pkt: Packet = (
        rt
        / dot11
        / Dot11AssoReq(cap=0x1111, listen_interval=10)
        / Dot11Elt(ID="SSID", info=ssid.encode("utf-8"))
    )
    pkt.time = ts
    return pkt


def build_eapol_key(
    *,
    src_mac: str,
    dst_mac: str,
    bssid: str,
    msg_num: int,
    channel: int = 36,
    ts: float = 1765670400.0,
) -> Packet:
    """Build EAPOL-Key frame M1..M4 over RadioTap/Dot11/LLC/SNAP."""
    from scapy.layers.l2 import LLC, SNAP

    # Key Info bits (big-endian uint16):
    # M1: Pairwise(0x0008) | Ack(0x0080) | KeyDescVer=2(0x0002) -> 0x008a
    # M2: Pairwise(0x0008) | MIC(0x0100) | KeyDescVer=2(0x0002) -> 0x010a
    # M3: Pairwise(0x0008) | Install(0x0040) | Ack(0x0080) | MIC(0x0100) | Secure(0x0200) | Encrypted(0x1000) | 2 -> 0x13ca
    # M4: Pairwise(0x0008) | MIC(0x0100) | Secure(0x0200) | 2 -> 0x030a
    key_info_map = {1: 0x008A, 2: 0x010A, 3: 0x13CA, 4: 0x030A}
    key_info = key_info_map[msg_num]
    # EAPOL-Key body (95 bytes minimal): desc_type(1)=2, key_info(2), key_len(2)=16, replay(8), nonce(32), iv(16), rsc(8), id(8), mic(16), data_len(2)=0
    body = (
        struct.pack(">BHHQ", 2, key_info, 16, msg_num)
        + (b"\x00" * (32 + 16 + 8 + 8 + 16))
        + struct.pack(">H", 0)
    )
    to_ds = src_mac != bssid
    fc = 0x01 if to_ds else 0x02
    addr1 = bssid if to_ds else dst_mac
    addr2 = src_mac
    addr3 = dst_mac if to_ds else bssid
    rt = RadioTap(
        present="Channel+dBm_AntSignal", ChannelFrequency=channel_to_freq(channel), dBm_AntSignal=-40
    )
    pkt: Packet = (
        rt
        / Dot11(type=2, subtype=0, FCfield=fc, addr1=addr1, addr2=addr2, addr3=addr3)
        / LLC(dsap=0xAA, ssap=0xAA, ctrl=3)
        / SNAP(OUI=0x000000, code=0x888E)
        / EAPOL(version=2, type=3, len=len(body))
        / Raw(load=body)
    )
    pkt.time = ts
    return pkt


def build_eap_frame(
    *,
    src_mac: str,
    dst_mac: str,
    bssid: str,
    eap_code: int = 1,
    eap_type: int = 13,
    channel: int = 36,
    ts: float = 1765670400.0,
) -> Packet:
    from scapy.layers.l2 import LLC, SNAP

    to_ds = src_mac != bssid
    fc = 0x01 if to_ds else 0x02
    addr1 = bssid if to_ds else dst_mac
    addr2 = src_mac
    addr3 = dst_mac if to_ds else bssid
    rt = RadioTap(
        present="Channel+dBm_AntSignal", ChannelFrequency=channel_to_freq(channel), dBm_AntSignal=-40
    )
    pkt: Packet = (
        rt
        / Dot11(type=2, subtype=0, FCfield=fc, addr1=addr1, addr2=addr2, addr3=addr3)
        / LLC(dsap=0xAA, ssap=0xAA, ctrl=3)
        / SNAP(OUI=0x000000, code=0x888E)
        / EAPOL(version=2, type=0)
        / EAP(code=eap_code, id=1, type=eap_type)
    )
    pkt.time = ts
    return pkt


def corp_rsn() -> bytes:
    return build_rsn_ie_bytes(
        group_cipher="CCMP",
        pairwise=["CCMP"],
        akm=["WPA-EAP-SHA256"],
        mfpr=True,
        mfpc=True,
        group_mgmt="BIP-CMAC-128",
    )


def guest_rsn() -> bytes:
    return build_rsn_ie_bytes(
        group_cipher="CCMP",
        pairwise=["CCMP"],
        akm=["SAE"],
        mfpr=True,
        mfpc=True,
        group_mgmt="BIP-CMAC-128",
    )


def write_packets(path: Path, packets: Iterable[Packet]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(path), list(packets))
    return path


def generate_all_fixtures(out_dir: Path) -> dict[str, Path]:
    """Generate the complete Stage 0 synthetic pcap fixture suite."""
    base_ts = 1765670400.0
    out_dir.mkdir(parents=True, exist_ok=True)
    files: dict[str, Path] = {}

    files["authorized_baseline.pcap"] = write_packets(
        out_dir / "authorized_baseline.pcap",
        [
            build_beacon(
                bssid="02:00:00:00:10:01",
                ssid="VWISE-CORPORATE",
                channel=36,
                rsn_bytes=corp_rsn(),
                ts=base_ts,
            ),
            build_beacon(
                bssid="02:00:00:00:10:02",
                ssid="VWISE-GUEST",
                channel=11,
                rsn_bytes=guest_rsn(),
                ts=base_ts + 0.1,
            ),
        ],
    )

    # 10-minute simulated baseline (600s spaced at 10s intervals = 120 beacons)
    auth_10m: list[Packet] = []
    for i in range(60):
        t = base_ts + i * 10.0
        auth_10m.append(
            build_beacon(
                bssid="02:00:00:00:10:01",
                ssid="VWISE-CORPORATE",
                channel=36,
                rsn_bytes=corp_rsn(),
                ts=t,
                beacon_tsf=1000 + i * 10000,
            )
        )
        auth_10m.append(
            build_beacon(
                bssid="02:00:00:00:10:02",
                ssid="VWISE-GUEST",
                channel=11,
                rsn_bytes=guest_rsn(),
                ts=t + 0.05,
                beacon_tsf=1000 + i * 10000,
            )
        )
    files["authorized_10min.pcap"] = write_packets(out_dir / "authorized_10min.pcap", auth_10m)

    files["evil_twin.pcap"] = write_packets(
        out_dir / "evil_twin.pcap",
        [
            build_beacon(
                bssid="02:00:00:00:99:01",
                ssid="VWISE-CORPORATE",
                channel=36,
                rsn_bytes=corp_rsn(),
                ts=base_ts + 1.0,
            )
        ],
    )

    files["rogue_ap.pcap"] = write_packets(
        out_dir / "rogue_ap.pcap",
        [
            build_beacon(
                bssid="02:00:00:00:99:01",
                ssid="VWISE-FREE-WIFI",
                channel=6,
                rsn_bytes=guest_rsn(),
                ts=base_ts + 2.0,
            )
        ],
    )

    files["ap_drift_channel.pcap"] = write_packets(
        out_dir / "ap_drift_channel.pcap",
        [
            build_beacon(
                bssid="02:00:00:00:10:01",
                ssid="VWISE-CORPORATE",
                channel=44,
                rsn_bytes=corp_rsn(),
                ts=base_ts + 3.0,
            )
        ],
    )

    files["ap_drift_nopmf.pcap"] = write_packets(
        out_dir / "ap_drift_nopmf.pcap",
        [
            build_beacon(
                bssid="02:00:00:00:10:01",
                ssid="VWISE-CORPORATE",
                channel=36,
                rsn_bytes=build_rsn_ie_bytes(
                    pairwise=["CCMP"], akm=["WPA-EAP-SHA256"], mfpr=False, mfpc=False, group_mgmt=None
                ),
                ts=base_ts + 4.0,
            )
        ],
    )

    files["ap_drift_psk.pcap"] = write_packets(
        out_dir / "ap_drift_psk.pcap",
        [
            build_beacon(
                bssid="02:00:00:00:10:01",
                ssid="VWISE-CORPORATE",
                channel=36,
                rsn_bytes=guest_rsn(),
                ts=base_ts + 5.0,
            )
        ],
    )

    files["deauth_unprotected_pmf.pcap"] = write_packets(
        out_dir / "deauth_unprotected_pmf.pcap",
        [
            build_deauth(
                addr1="02:00:00:00:30:01",
                addr2="02:00:00:00:10:01",
                bssid="02:00:00:00:10:01",
                protected=False,
                ts=base_ts + 6.0,
            )
        ],
    )

    files["deauth_protected_pmf.pcap"] = write_packets(
        out_dir / "deauth_protected_pmf.pcap",
        [
            build_deauth(
                addr1="02:00:00:00:30:01",
                addr2="02:00:00:00:10:01",
                bssid="02:00:00:00:10:01",
                protected=True,
                ts=base_ts + 6.5,
            )
        ],
    )

    files["deauth_burst.pcap"] = write_packets(
        out_dir / "deauth_burst.pcap",
        [
            build_deauth(
                addr1="02:00:00:00:40:01",
                addr2="02:00:00:00:10:02",
                bssid="02:00:00:00:10:02",
                channel=11,
                protected=False,
                ts=base_ts + 7.0 + i * 0.1,
            )
            for i in range(25)
        ],
    )

    files["eapol_4way.pcap"] = write_packets(
        out_dir / "eapol_4way.pcap",
        [
            build_auth(sta_mac="02:00:00:00:30:01", bssid="02:00:00:00:10:01", ts=base_ts + 8.0),
            build_assoc_req(
                sta_mac="02:00:00:00:30:01",
                bssid="02:00:00:00:10:01",
                ssid="VWISE-CORPORATE",
                ts=base_ts + 8.05,
            ),
            build_eap_frame(
                src_mac="02:00:00:00:30:01",
                dst_mac="02:00:00:00:10:01",
                bssid="02:00:00:00:10:01",
                ts=base_ts + 8.1,
            ),
            build_eapol_key(
                src_mac="02:00:00:00:10:01",
                dst_mac="02:00:00:00:30:01",
                bssid="02:00:00:00:10:01",
                msg_num=1,
                ts=base_ts + 8.2,
            ),
            build_eapol_key(
                src_mac="02:00:00:00:30:01",
                dst_mac="02:00:00:00:10:01",
                bssid="02:00:00:00:10:01",
                msg_num=2,
                ts=base_ts + 8.25,
            ),
            build_eapol_key(
                src_mac="02:00:00:00:10:01",
                dst_mac="02:00:00:00:30:01",
                bssid="02:00:00:00:10:01",
                msg_num=3,
                ts=base_ts + 8.3,
            ),
            build_eapol_key(
                src_mac="02:00:00:00:30:01",
                dst_mac="02:00:00:00:10:01",
                bssid="02:00:00:00:10:01",
                msg_num=4,
                ts=base_ts + 8.35,
            ),
        ],
    )

    # Malformed frame (truncated RadioTap/Raw)
    bad = RadioTap() / Raw(load=b"\x01\x02\x03")
    bad.time = base_ts + 9.0
    files["malformed.pcap"] = write_packets(out_dir / "malformed.pcap", [bad])

    return files


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic 802.11 pcap fixtures")
    parser.add_argument(
        "--out",
        default=str(Path(__file__).resolve().parent / "pcaps"),
        help="Output directory for generated pcaps",
    )
    args = parser.parse_args()
    generated = generate_all_fixtures(Path(args.out))
    for name, path in sorted(generated.items()):
        print(f"generated {name} -> {path}")


if __name__ == "__main__":
    main()
