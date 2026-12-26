"""M4 log and observation parsers (dot11, FreeRADIUS, pfSense filterlog, ISC/Kea DHCP, hostapd)."""

from __future__ import annotations

import json
import re
from typing import Any

from vwise_wids.models import (
    Dot11Observation,
    EventInput,
    EventSource,
    epoch_to_utc_iso,
    normalize_mac,
    parse_utc_iso,
    utc_now_iso,
)

RFC5424_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))")
FILTERLOG_RE = re.compile(r"filterlog(?:\[\d+\])?(?::|\s+(?:\d+|-)\s+-\s+(?:-|\[[^\]]*\]))\s*(.+)$")
IFACE_VLAN_RE = re.compile(r"(?:vtnet\d+|eth\d+|ens\d+)[._](?:vlan)?(\d+)")
ISC_DHCPACK_RE = re.compile(
    r"DHCPACK on (\d+\.\d+\.\d+\.\d+) to ([0-9a-fA-F:]{17})(?:.*?\bvia\s+([A-Za-z0-9._-]+))?"
)
KEA_LEASE_RE = re.compile(
    r"DHCP4_LEASE_(?:ALLOC|RENEW).*?(?:address|ip)[=:\s]+(\d+\.\d+\.\d+\.\d+).*?"
    r"(?:hwaddr|mac)[=:\s]+([0-9a-fA-F:]{17})(?:.*?(?:iface|subnet|vlan)[=:\s]+([A-Za-z0-9._-]+))?"
)
HOSTAPD_MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")


def _extract_ts(line: str, fallback: str | None = None) -> str:
    m = RFC5424_TS_RE.search(line)
    if m:
        dt = parse_utc_iso(m.group(1))
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    return fallback or utc_now_iso()


def _extract_vlan(iface: str | None) -> int | None:
    if not iface:
        return None
    m = IFACE_VLAN_RE.search(iface)
    if m:
        return int(m.group(1))
    if iface.isdigit():
        return int(iface)
    return None


def dot11_obs_to_event(obs: Dot11Observation, *, test_id: str | None = None) -> EventInput:
    ev_type = f"dot11.{obs.subtype}"
    if obs.frame_type == "eapol":
        ev_type = "dot11.eapol"
    detail: dict[str, Any] = {}
    if obs.protected_frame:
        detail["protected_frame"] = True
    if obs.reason_code is not None:
        detail["reason_code"] = obs.reason_code
    if obs.eapol_type is not None:
        detail["eapol_type"] = obs.eapol_type
    if obs.eapol_key_msg is not None:
        detail["eapol_key_msg"] = obs.eapol_key_msg
    if obs.rsn is not None:
        detail["rsn"] = obs.rsn.model_dump(mode="json")
    return EventInput(
        ts_utc=obs.ts_utc,
        source=EventSource.DOT11,
        type=ev_type,
        sta_mac=obs.sta_mac,
        bssid=obs.bssid,
        ssid=obs.ssid,
        channel=obs.channel,
        test_id=test_id,
        detail=detail,
        raw_ref=obs.raw_ref,
    )


def parse_radius_line(line: str, *, test_id: str | None = None) -> EventInput | None:
    s = line.strip()
    if not s:
        return None
    brace = s.find("{")
    if brace == -1:
        return EventInput(
            ts_utc=_extract_ts(s),
            source=EventSource.SYSTEM,
            type="system.unparsed",
            test_id=test_id,
            detail={"source_parser": "radius", "line": s[:256]},
        )
    try:
        data = json.loads(s[brace:])
    except json.JSONDecodeError:
        return EventInput(
            ts_utc=_extract_ts(s),
            source=EventSource.SYSTEM,
            type="system.unparsed",
            test_id=test_id,
            detail={"source_parser": "radius", "line": s[:256]},
        )

    ev_name = str(data.get("event", "")).lower()
    if ev_name not in ("radius.accept", "radius.reject"):
        return EventInput(
            ts_utc=_extract_ts(s),
            source=EventSource.SYSTEM,
            type="system.unparsed",
            test_id=test_id,
            detail={"source_parser": "radius", "line": s[:256]},
        )

    ts_epoch = data.get("ts_epoch")
    ts_utc = epoch_to_utc_iso(float(ts_epoch)) if ts_epoch is not None else _extract_ts(s)
    sta_mac_raw = data.get("sta_mac") or None
    sta_mac: str | None = None
    if isinstance(sta_mac_raw, str) and sta_mac_raw.strip():
        try:
            sta_mac = normalize_mac(sta_mac_raw)
        except ValueError:
            sta_mac = None

    return EventInput(
        ts_utc=ts_utc,
        source=EventSource.RADIUS,
        type=ev_name,
        sta_mac=sta_mac,
        test_id=test_id,
        detail={
            "nas": data.get("nas", ""),
            "cn": data.get("cn", ""),
            "serial": data.get("serial", ""),
            "reason": data.get("reason", ""),
        },
    )


def parse_pfsense_line(line: str, *, test_id: str | None = None) -> EventInput | None:
    s = line.strip()
    if not s:
        return None
    ts_utc = _extract_ts(s)

    # 1. filterlog CSV
    fm = FILTERLOG_RE.search(s)
    if fm:
        fields = [f.strip() for f in fm.group(1).split(",")]
        if len(fields) >= 14:
            rule_num = fields[0]
            tracker = fields[3]
            iface = fields[4]
            action = fields[6].lower()
            direction = fields[7].lower()
            ip_ver = fields[8]
            vlan = _extract_vlan(iface)
            proto_name = ""
            src_ip: str | None = None
            dst_ip: str | None = None
            src_port: str | None = None
            dst_port: str | None = None
            if ip_ver == "4" and len(fields) >= 20:
                proto_name = fields[16].lower()
                src_ip = fields[18]
                dst_ip = fields[19]
                if proto_name in ("tcp", "udp") and len(fields) >= 22:
                    src_port = fields[20]
                    dst_port = fields[21]
            ev_type = "pfsense.fw_block" if action == "block" else "pfsense.fw_pass"
            return EventInput(
                ts_utc=ts_utc,
                source=EventSource.PFSENSE,
                type=ev_type,
                vlan=vlan,
                src_ip=src_ip,
                dst_ip=dst_ip,
                test_id=test_id,
                detail={
                    "rule": rule_num,
                    "tracker": tracker,
                    "iface": iface,
                    "action": action,
                    "direction": direction,
                    "ip_version": ip_ver,
                    "proto": proto_name,
                    "src_port": src_port,
                    "dst_port": dst_port,
                },
            )

    # 2. ISC dhcpd DHCPACK
    dm = ISC_DHCPACK_RE.search(s)
    if dm:
        ip_addr, mac_raw, iface = dm.group(1), dm.group(2), dm.group(3)
        return EventInput(
            ts_utc=ts_utc,
            source=EventSource.DHCP,
            type="dhcp.ack",
            sta_mac=normalize_mac(mac_raw),
            vlan=_extract_vlan(iface),
            src_ip=ip_addr,
            test_id=test_id,
            detail={"dhcp_backend": "isc", "iface": iface or ""},
        )

    # 3. Kea DHCP4 lease allocation
    km = KEA_LEASE_RE.search(s)
    if km:
        ip_addr, mac_raw, iface = km.group(1), km.group(2), km.group(3)
        return EventInput(
            ts_utc=ts_utc,
            source=EventSource.DHCP,
            type="dhcp.ack",
            sta_mac=normalize_mac(mac_raw),
            vlan=_extract_vlan(iface),
            src_ip=ip_addr,
            test_id=test_id,
            detail={"dhcp_backend": "kea", "iface": iface or ""},
        )

    return EventInput(
        ts_utc=ts_utc,
        source=EventSource.SYSTEM,
        type="system.unparsed",
        test_id=test_id,
        detail={"source_parser": "pfsense", "line": s[:256]},
    )


def parse_hostapd_line(line: str, *, test_id: str | None = None) -> EventInput | None:
    s = line.strip()
    if not s:
        return None
    ts_utc = _extract_ts(s)
    mac_match = HOSTAPD_MAC_RE.search(s)
    sta_mac = normalize_mac(mac_match.group(1)) if mac_match else None

    if (
        "RADIUS: No response from Authentication server" in s
        or "RADIUS server" in s
        and "no response" in s.lower()
    ):
        return EventInput(
            ts_utc=ts_utc,
            source=EventSource.HOSTAPD,
            type="hostapd.radius_timeout",
            sta_mac=sta_mac,
            test_id=test_id,
            detail={"message": s[:256]},
        )
    if "EAP" in s and "timeout" in s.lower():
        return EventInput(
            ts_utc=ts_utc,
            source=EventSource.HOSTAPD,
            type="hostapd.eap_timeout",
            sta_mac=sta_mac,
            test_id=test_id,
            detail={"message": s[:256]},
        )
    if "IEEE 802.1X: authentication failed" in s or "CTRL-EVENT-EAP-FAILURE" in s:
        return EventInput(
            ts_utc=ts_utc,
            source=EventSource.HOSTAPD,
            type="hostapd.auth_failed",
            sta_mac=sta_mac,
            test_id=test_id,
            detail={"message": s[:256]},
        )

    return EventInput(
        ts_utc=ts_utc,
        source=EventSource.SYSTEM,
        type="system.unparsed",
        test_id=test_id,
        detail={"source_parser": "hostapd", "line": s[:256]},
    )
