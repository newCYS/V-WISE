"""Tests verifying synthetic PCAP fixtures parse cleanly in Scapy."""

from __future__ import annotations

from pathlib import Path

from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Deauth
from scapy.layers.eap import EAPOL
from scapy.utils import rdpcap
from tests.fixtures.gen_pcaps import generate_all_fixtures


def test_generate_all_fixtures_parse_in_scapy(tmp_path: Path) -> None:
    files = generate_all_fixtures(tmp_path)
    assert len(files) == 12

    auth = rdpcap(str(files["authorized_baseline.pcap"]))
    assert len(auth) == 2
    assert all(pkt.haslayer(Dot11Beacon) for pkt in auth)

    auth_10m = rdpcap(str(files["authorized_10min.pcap"]))
    assert len(auth_10m) == 120

    burst = rdpcap(str(files["deauth_burst.pcap"]))
    assert len(burst) == 25
    assert all(pkt.haslayer(Dot11Deauth) for pkt in burst)

    eapol = rdpcap(str(files["eapol_4way.pcap"]))
    assert len(eapol) == 7
    assert sum(1 for pkt in eapol if pkt.haslayer(EAPOL)) == 5
    assert all(pkt.haslayer(Dot11) for pkt in eapol)
