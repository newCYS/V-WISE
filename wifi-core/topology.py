#!/usr/bin/env python3
"""STATUS: UNTESTED — Mininet-WiFi topology for V-WISE VM-WIFI-CORE.

Creates the virtual wireless enterprise topology using mac80211_hwsim and wmediumd:
- AP-CORP-01: VWISE-CORPORATE (02:00:00:00:10:01, ch 36, static VLAN 30 bridge, NAS 10.20.10.10)
- AP-GUEST-01: VWISE-GUEST (02:00:00:00:10:02, ch 11, ap_isolate=1, WPA3-SAE, VLAN 40 bridge)
- AP-ROGUE-01: optional adversarial AP (02:00:00:00:99:01, VWISE-FREE-WIFI or Evil Twin)
- STA-EMP-01, STA-GUEST-01, STA-UNAUTH-01

Static per-SSID bridges are the default. Pass --dynamic-vlan to enable optional RFC 3580 mode.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import sys
from typing import Any


def _load_env(env_path: pathlib.Path) -> dict[str, str]:
    values = dict(os.environ)
    if env_path.exists():
        for raw in env_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            values.setdefault(key.strip(), val.strip().strip('"').strip("'"))
    return values


def _require_secret(env: dict[str, str], name: str) -> str:
    val = env.get(name, "")
    if not val or val.startswith("CHANGE_ME_"):
        raise RuntimeError(f"Required environment variable {name} is missing or still a placeholder.")
    return val


def render_template(template_path: pathlib.Path, replacements: dict[str, str]) -> str:
    """Render a hostapd or wpa_supplicant template without leaving unresolved variables."""
    content = template_path.read_text(encoding="utf-8")
    for key, value in replacements.items():
        content = content.replace(f"${{{key}}}", value)
    return content


def build_topology(
    *,
    wpa_profile: str = "wpa3-128",
    dynamic_vlan: bool = False,
    enable_rogue: bool = False,
    rogue_ssid: str = "VWISE-FREE-WIFI",
    dry_run: bool = False,
) -> dict[str, Any]:
    """Build or dry-run the V-WISE Mininet-WiFi topology."""
    base_dir = pathlib.Path(__file__).resolve().parent
    env = _load_env(base_dir.parent / ".env")
    radius_secret = _require_secret(env, "RADIUS_SHARED_SECRET") if not dry_run else "DRY_RUN_PLACEHOLDER"
    guest_psk = _require_secret(env, "GUEST_SAE_PASSPHRASE") if not dry_run else "DRY_RUN_PLACEHOLDER"

    corp_template_map = {
        "wpa3-128": base_dir / "hostapd" / "ap-corp-01.conf.tmpl",
        "wpa2": base_dir / "hostapd" / "ap-corp-01-wpa2.conf.tmpl",
        "wpa3-192": base_dir / "hostapd" / "ap-corp-01-suiteb192.conf.tmpl",
    }
    if wpa_profile not in corp_template_map:
        raise ValueError(f"Unsupported wpa_profile: {wpa_profile}")

    corp_conf = render_template(
        corp_template_map[wpa_profile],
        {
            "AP_CORP_IFACE": "ap1-wlan1",
            "RADIUS_SHARED_SECRET": radius_secret,
            "AP_CORP_BRIDGE": "br-vlan30",
        },
    )
    if dynamic_vlan:
        corp_conf = corp_conf.replace("dynamic_vlan=0", "dynamic_vlan=1")

    guest_conf = render_template(
        base_dir / "hostapd" / "ap-guest-01.conf.tmpl",
        {
            "AP_GUEST_IFACE": "ap2-wlan1",
            "GUEST_SAE_PASSPHRASE": guest_psk,
            "AP_GUEST_BRIDGE": "br-vlan40",
        },
    )

    spec: dict[str, Any] = {
        "wpa_profile": wpa_profile,
        "dynamic_vlan": dynamic_vlan,
        "enable_rogue": enable_rogue,
        "aps": [
            {"name": "AP-CORP-01", "ssid": "VWISE-CORPORATE", "bssid": "02:00:00:00:10:01", "channel": 36, "vlan": 30},
            {"name": "AP-GUEST-01", "ssid": "VWISE-GUEST", "bssid": "02:00:00:00:10:02", "channel": 11, "vlan": 40},
        ],
        "stations": ["STA-EMP-01", "STA-GUEST-01", "STA-UNAUTH-01"],
        "corp_conf_preview_lines": len(corp_conf.splitlines()),
        "guest_conf_preview_lines": len(guest_conf.splitlines()),
    }
    if enable_rogue:
        spec["aps"].append(
            {"name": "AP-ROGUE-01", "ssid": rogue_ssid, "bssid": "02:00:00:00:99:01", "channel": 11, "vlan": None}
        )

    if dry_run:
        print(f"DRY-RUN: Topology spec ready (profile={wpa_profile}, dynamic_vlan={dynamic_vlan}, rogue={enable_rogue})")
        return spec

    # Imported lazily so offline tests and --dry-run do not require Mininet-WiFi on Windows.
    from mn_wifi.cli import CLI
    from mn_wifi.link import wmediumd
    from mn_wifi.net import Mininet_wifi
    from mn_wifi.wmediumdConnector import interference

    out_dir = pathlib.Path("/run/vwise")
    out_dir.mkdir(parents=True, exist_ok=True)
    corp_conf_path = out_dir / "ap-corp-01.conf"
    guest_conf_path = out_dir / "ap-guest-01.conf"
    corp_conf_path.write_text(corp_conf, encoding="utf-8", newline="\n")
    guest_conf_path.write_text(guest_conf, encoding="utf-8", newline="\n")
    os.chmod(corp_conf_path, 0o600)
    os.chmod(guest_conf_path, 0o600)

    net = Mininet_wifi(link=wmediumd, wmediumd_mode=interference)
    ap1 = net.addAccessPoint("ap1", ssid="VWISE-CORPORATE", mac="02:00:00:00:10:01", channel="36", mode="a", position="10,20,0")
    ap2 = net.addAccessPoint("ap2", ssid="VWISE-GUEST", mac="02:00:00:00:10:02", channel="11", mode="g", position="40,20,0")

    net.addStation("sta_emp", mac="02:00:00:00:30:01", position="12,22,0")
    net.addStation("sta_gst", mac="02:00:00:00:40:01", position="42,22,0")
    net.addStation("sta_una", mac="02:00:00:00:50:01", position="14,24,0")

    if enable_rogue:
        rogue_conf = render_template(
            base_dir / "hostapd" / "ap-rogue-01.conf.tmpl",
            {"AP_ROGUE_IFACE": "ap3-wlan1", "ROGUE_SSID": rogue_ssid},
        )
        rogue_conf_path = out_dir / "ap-rogue-01.conf"
        rogue_conf_path.write_text(rogue_conf, encoding="utf-8", newline="\n")
        net.addAccessPoint("ap3", ssid=rogue_ssid, mac="02:00:00:00:99:01", channel="11", mode="g", position="15,20,0")

    net.configureWifiNodes()
    net.build()
    ap1.start([])
    ap2.start([])
    CLI(net)
    net.stop()
    return spec


def main() -> int:
    parser = argparse.ArgumentParser(description="V-WISE Mininet-WiFi topology launcher")
    parser.add_argument("--wpa-profile", choices=("wpa3-128", "wpa2", "wpa3-192"), default="wpa3-128")
    parser.add_argument("--dynamic-vlan", action="store_true", help="Enable optional RFC 3580 dynamic VLAN mode")
    parser.add_argument("--rogue", action="store_true", help="Spawn virtual AP-ROGUE-01 (lab only)")
    parser.add_argument("--rogue-ssid", default="VWISE-FREE-WIFI")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    build_topology(
        wpa_profile=args.wpa_profile,
        dynamic_vlan=args.dynamic_vlan,
        enable_rogue=args.rogue,
        rogue_ssid=args.rogue_ssid,
        dry_run=args.dry_run,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
