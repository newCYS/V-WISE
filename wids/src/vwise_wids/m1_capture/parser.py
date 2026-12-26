"""M1 802.11 RadioTap/Dot11/RSN/EAPOL parser (S09 M1)."""

from __future__ import annotations

import struct
from typing import Any

from scapy.layers.dot11 import (
    Dot11,
    Dot11AssoReq,
    Dot11AssoResp,
    Dot11Auth,
    Dot11Beacon,
    Dot11Deauth,
    Dot11Disas,
    Dot11Elt,
    Dot11ProbeReq,
    Dot11ProbeResp,
    RadioTap,
)
from scapy.layers.eap import EAPOL
from scapy.packet import Packet, Raw

from vwise_wids.models import Dot11Observation, RsnInfo, epoch_to_utc_iso, normalize_mac, utc_now_iso

CIPHER_BY_CODE: dict[bytes, str] = {
    b"\x00\x0f\xac\x01": "WEP-40",
    b"\x00\x0f\xac\x02": "TKIP",
    b"\x00\x0f\xac\x04": "CCMP",
    b"\x00\x0f\xac\x05": "WEP-104",
    b"\x00\x0f\xac\x06": "BIP-CMAC-128",
    b"\x00\x0f\xac\x08": "GCMP-128",
    b"\x00\x0f\xac\x09": "GCMP-256",
    b"\x00\x0f\xac\x0a": "CCMP-256",
    b"\x00\x0f\xac\x0b": "BIP-GMAC-128",
    b"\x00\x0f\xac\x0c": "BIP-GMAC-256",
}

AKM_BY_CODE: dict[bytes, str] = {
    b"\x00\x0f\xac\x01": "WPA-EAP",
    b"\x00\x0f\xac\x02": "WPA-PSK",
    b"\x00\x0f\xac\x03": "FT-EAP",
    b"\x00\x0f\xac\x04": "FT-PSK",
    b"\x00\x0f\xac\x05": "WPA-EAP-SHA256",
    b"\x00\x0f\xac\x06": "WPA-PSK-SHA256",
    b"\x00\x0f\xac\x08": "SAE",
    b"\x00\x0f\xac\x0c": "WPA-EAP-SUITE-B-192",
}


def freq_to_channel(freq: int | None) -> int | None:
    if freq is None:
        return None
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if freq == 2484:
        return 14
    if 5180 <= freq <= 5885:
        return (freq - 5000) // 5
    return None


def parse_rsn_ie(info: bytes) -> RsnInfo:
    """Parse raw IEEE 802.11 RSN Information Element (tag 48) payload."""
    if len(info) < 2:
        raise ValueError("RSN IE too short")
    offset = 0
    (version,) = struct.unpack_from("<H", info, offset)
    if version != 1:
        raise ValueError(f"Unsupported RSN version: {version}")
    offset += 2

    group_cipher: str | None = None
    if offset + 4 <= len(info):
        code = info[offset : offset + 4]
        group_cipher = CIPHER_BY_CODE.get(code, code.hex())
        offset += 4

    pairwise: list[str] = []
    if offset + 2 <= len(info):
        (pw_count,) = struct.unpack_from("<H", info, offset)
        offset += 2
        for _ in range(pw_count):
            if offset + 4 > len(info):
                raise ValueError("Truncated RSN pairwise cipher list")
            code = info[offset : offset + 4]
            pairwise.append(CIPHER_BY_CODE.get(code, code.hex()))
            offset += 4

    akm: list[str] = []
    if offset + 2 <= len(info):
        (akm_count,) = struct.unpack_from("<H", info, offset)
        offset += 2
        for _ in range(akm_count):
            if offset + 4 > len(info):
                raise ValueError("Truncated RSN AKM list")
            code = info[offset : offset + 4]
            akm.append(AKM_BY_CODE.get(code, code.hex()))
            offset += 4

    mfpr = False
    mfpc = False
    if offset + 2 <= len(info):
        (caps,) = struct.unpack_from("<H", info, offset)
        mfpr = bool(caps & 0x0040)
        mfpc = bool(caps & 0x0080)
        offset += 2

    group_mgmt: str | None = None
    if offset + 2 <= len(info):
        (pmkid_count,) = struct.unpack_from("<H", info, offset)
        offset += 2
        offset += pmkid_count * 16
        if offset + 4 <= len(info):
            code = info[offset : offset + 4]
            group_mgmt = CIPHER_BY_CODE.get(code, code.hex())

    return RsnInfo(
        group_cipher=group_cipher,
        pairwise=pairwise,
        akm=akm,
        group_mgmt=group_mgmt,
        mfpr=mfpr,
        mfpc=mfpc,
    )


def _classify_eapol_key(key_info: int) -> int | None:
    """Determine EAPOL-Key 4-way handshake message number 1..4 from Key Info bits."""
    ack = bool(key_info & 0x0080)
    mic = bool(key_info & 0x0100)
    secure = bool(key_info & 0x0200)
    install = bool(key_info & 0x0040)
    if ack and not mic:
        return 1
    if not ack and mic and not secure:
        return 2
    if ack and mic and (secure or install):
        return 3
    if not ack and mic and secure:
        return 4
    return None


def _safe_mac(val: Any) -> str | None:
    if not val:
        return None
    s = str(val).lower()
    if s in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return s
    return normalize_mac(s)


def parse_dot11_packet(
    pkt: Packet, *, batch_id: str | None = None, index: int | None = None
) -> Dot11Observation:
    """Parse a Scapy packet into a Dot11Observation. Raises ValueError on malformed frames."""
    if not pkt.haslayer(Dot11):
        raise ValueError("Packet does not contain an 802.11 Dot11 layer")

    dot11 = pkt.getlayer(Dot11)
    assert dot11 is not None
    ts_utc = epoch_to_utc_iso(float(pkt.time)) if getattr(pkt, "time", None) else utc_now_iso()

    addr1 = _safe_mac(getattr(dot11, "addr1", None))
    addr2 = _safe_mac(getattr(dot11, "addr2", None))
    addr3 = _safe_mac(getattr(dot11, "addr3", None))

    fc_raw = int(getattr(dot11, "FCfield", 0))
    to_ds = bool(fc_raw & 0x01)
    from_ds = bool(fc_raw & 0x02)
    protected_frame = bool(fc_raw & 0x40)

    ftype_num = int(getattr(dot11, "type", -1))
    subtype_num = int(getattr(dot11, "subtype", -1))
    if ftype_num not in (0, 1, 2):
        raise ValueError(f"Unsupported Dot11 frame type: {ftype_num}")

    channel: int | None = None
    rssi: int | None = None
    if pkt.haslayer(RadioTap):
        rt = pkt.getlayer(RadioTap)
        freq = getattr(rt, "ChannelFrequency", None)
        if isinstance(freq, int):
            channel = freq_to_channel(freq)
        sig = getattr(rt, "dBm_AntSignal", None)
        if isinstance(sig, int):
            rssi = sig

    bssid: str | None = None
    sta_mac: str | None = None
    if ftype_num == 0:
        bssid = addr3
        if subtype_num in (0, 1, 2, 3, 4, 10, 11, 12):
            # Mgmt directed between STA and AP
            if addr2 and bssid and addr2 != bssid:
                sta_mac = addr2
            elif addr1 and bssid and addr1 != bssid and addr1 != "ff:ff:ff:ff:ff:ff":
                sta_mac = addr1
    elif ftype_num == 2:
        if to_ds and not from_ds:
            bssid = addr1
            sta_mac = addr2
        elif from_ds and not to_ds:
            bssid = addr2
            sta_mac = addr1
        else:
            bssid = addr3

    ssid: str | None = None
    rsn: RsnInfo | None = None
    elt = pkt.getlayer(Dot11Elt)
    while elt is not None:
        elt_id = int(getattr(elt, "ID", -1))
        info = bytes(getattr(elt, "info", b""))
        if elt_id == 0 and ssid is None:
            ssid = info.decode("utf-8", errors="replace")
        elif elt_id == 3 and len(info) >= 1:
            channel = int(info[0])
        elif elt_id == 48 and rsn is None:
            rsn = parse_rsn_ie(info)
        elt = elt.payload.getlayer(Dot11Elt) if elt.payload else None

    beacon_interval: int | None = None
    capability: int | None = None
    tsf: int | None = None
    reason_code: int | None = None
    auth_algo: int | None = None
    auth_seq: int | None = None
    auth_status: int | None = None
    eapol_type: str | None = None
    eapol_key_msg: int | None = None

    frame_type = {0: "mgmt", 1: "ctrl", 2: "data"}[ftype_num]
    subtype = f"type{ftype_num}_{subtype_num}"

    if ftype_num == 0:
        if subtype_num == 8 and (b := pkt.getlayer(Dot11Beacon)) is not None:
            subtype = "beacon"
            beacon_interval = int(b.beacon_interval)
            capability = int(b.cap)
            tsf = int(b.timestamp)
        elif subtype_num == 5 and (pr := pkt.getlayer(Dot11ProbeResp)) is not None:
            subtype = "probe_resp"
            beacon_interval = int(pr.beacon_interval)
            capability = int(pr.cap)
            tsf = int(pr.timestamp)
        elif subtype_num == 4 and pkt.haslayer(Dot11ProbeReq):
            subtype = "probe_req"
        elif subtype_num == 12 and (deauth := pkt.getlayer(Dot11Deauth)) is not None:
            subtype = "deauth"
            reason_code = int(deauth.reason)
        elif subtype_num == 10 and (disas := pkt.getlayer(Dot11Disas)) is not None:
            subtype = "disassoc"
            reason_code = int(disas.reason)
        elif subtype_num == 11 and (au := pkt.getlayer(Dot11Auth)) is not None:
            subtype = "auth"
            auth_algo = int(au.algo)
            auth_seq = int(au.seqnum)
            auth_status = int(au.status)
        elif subtype_num == 0 and pkt.haslayer(Dot11AssoReq):
            subtype = "assoc_req"
        elif subtype_num == 1 and pkt.haslayer(Dot11AssoResp):
            subtype = "assoc_resp"
    elif ftype_num == 2 and (eapol := pkt.getlayer(EAPOL)) is not None:
        frame_type = "eapol"
        subtype = "eapol"
        etype = int(getattr(eapol, "type", -1))
        if etype == 0:
            eapol_type = "eap"
        elif etype == 1:
            eapol_type = "start"
        elif etype == 3:
            eapol_type = "key"
            raw_layer = eapol.payload.getlayer(Raw) if eapol.payload else None
            payload_bytes = bytes(raw_layer.load) if raw_layer is not None else bytes(eapol.payload)
            if len(payload_bytes) >= 3:
                (_, key_info) = struct.unpack_from(">BH", payload_bytes, 0)
                eapol_key_msg = _classify_eapol_key(key_info)
    elif ftype_num == 2:
        subtype = "data"

    raw_ref = {"batch_id": batch_id, "index": index} if batch_id is not None else None
    return Dot11Observation(
        ts_utc=ts_utc,
        frame_type=frame_type,
        subtype=subtype,
        addr1=addr1,
        addr2=addr2,
        addr3=addr3,
        bssid=bssid,
        sta_mac=sta_mac,
        ssid=ssid,
        channel=channel,
        rssi=rssi,
        beacon_interval=beacon_interval,
        capability=capability,
        tsf=tsf,
        protected_frame=protected_frame,
        reason_code=reason_code,
        auth_algo=auth_algo,
        auth_seq=auth_seq,
        auth_status=auth_status,
        eapol_type=eapol_type,
        eapol_key_msg=eapol_key_msg,
        rsn=rsn,
        raw_ref=raw_ref,
    )
