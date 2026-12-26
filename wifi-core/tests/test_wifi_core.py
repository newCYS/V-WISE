"""Offline tests for hostapd/supplicant templates, syntax rules, and hwsim0 sensor batching."""

from __future__ import annotations

import pathlib
import sys

from scapy.layers.dot11 import Dot11, Dot11Beacon, RadioTap

WIFI_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(WIFI_DIR / "sensor") not in sys.path:
    sys.path.insert(0, str(WIFI_DIR / "sensor"))
if str(WIFI_DIR) not in sys.path:
    sys.path.insert(0, str(WIFI_DIR))

from hwsim_sensor import HwsimSensor  # noqa: E402
from topology import build_topology  # noqa: E402


def test_hostapd_strict_key_value_syntax() -> None:
    """Every non-comment line in hostapd templates must be a single key=value with no inline '#'."""
    templates = list((WIFI_DIR / "hostapd").glob("*.conf.tmpl"))
    assert len(templates) == 5
    for path in templates:
        for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            assert "#" not in line, f"Inline comment disallowed in {path.name}:{lineno}: {line}"
            assert "=" in line, f"Expected key=value in {path.name}:{lineno}: {line}"


def test_corp_default_is_wpa3_enterprise_128_pmf_required() -> None:
    text = (WIFI_DIR / "hostapd" / "ap-corp-01.conf.tmpl").read_text(encoding="utf-8")
    assert "ssid=VWISE-CORPORATE" in text
    assert "bssid=02:00:00:00:10:01" in text
    assert "channel=36" in text
    assert "wpa_key_mgmt=WPA-EAP-SHA256" in text
    assert "ieee80211w=2" in text
    assert "own_ip_addr=10.20.10.10" in text
    assert "auth_server_addr=10.20.20.10" in text
    assert "dynamic_vlan=0" in text


def test_guest_is_wpa3_sae_with_isolation() -> None:
    text = (WIFI_DIR / "hostapd" / "ap-guest-01.conf.tmpl").read_text(encoding="utf-8")
    assert "ssid=VWISE-GUEST" in text
    assert "bssid=02:00:00:00:10:02" in text
    assert "channel=11" in text
    assert "wpa_key_mgmt=SAE" in text
    assert "ieee80211w=2" in text
    assert "ap_isolate=1" in text


def test_topology_dry_run_matches_spec() -> None:
    spec = build_topology(wpa_profile="wpa3-128", dynamic_vlan=False, enable_rogue=True, dry_run=True)
    assert len(spec["aps"]) == 3
    assert spec["aps"][0]["bssid"] == "02:00:00:00:10:01"
    assert spec["aps"][1]["bssid"] == "02:00:00:00:10:02"
    assert spec["aps"][2]["bssid"] == "02:00:00:00:99:01"


def test_sensor_batches_synthetic_frames_in_dry_run(tmp_path: pathlib.Path) -> None:
    """SYNTHETIC TEST DATA — verifies ring buffer and gzip batching without live hwsim0."""
    pkt = RadioTap() / Dot11(type=0, subtype=8, addr2="02:00:00:00:10:01") / Dot11Beacon()
    sensor = HwsimSensor(
        api_url="https://10.20.60.10:8443",
        ca_file=tmp_path / "ca.pem",
        token="synthetic-test-token",
        ring_dir=tmp_path / "ring",
        dry_run=True,
    )
    res = sensor.send_batch([pkt, pkt])
    assert res["dry_run"] is True
    assert res["frame_count"] == 2
    assert res["bytes"] > 0
    assert sensor.frames_sent == 2
    assert len(list((tmp_path / "ring").glob("*.pcap"))) == 1
