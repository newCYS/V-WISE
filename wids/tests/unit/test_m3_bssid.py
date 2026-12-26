"""Table-driven tests for M3 BSSID and profile validation."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from vwise_wids.m2_inventory.module import InventoryModule
from vwise_wids.m2_inventory.sign import generate_keypair, sign_file
from vwise_wids.m3_bssid.module import BssidValidationModule
from vwise_wids.models import Dot11Observation, RsnInfo, VerdictKind

REPO_ROOT = Path(__file__).resolve().parents[3]
BASE_INV = REPO_ROOT / "wids" / "config" / "ap_inventory.yaml"


def _verified_inventory(tmp_path: Path) -> InventoryModule:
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


def _corp_rsn(*, akm: list[str] | None = None, mfpr: bool = True, mfpc: bool = True) -> RsnInfo:
    return RsnInfo(
        group_cipher="CCMP",
        pairwise=["CCMP"],
        akm=akm or ["WPA-EAP-SHA256"],
        group_mgmt="BIP-CMAC-128",
        mfpr=mfpr,
        mfpc=mfpc,
    )


@pytest.mark.parametrize(
    ("bssid", "ssid", "channel", "rsn", "expected_verdict", "expected_diffs"),
    [
        ("02:00:00:00:10:01", "VWISE-CORPORATE", 36, _corp_rsn(), VerdictKind.AUTHORIZED, []),
        (
            "02:00:00:00:99:01",
            "VWISE-FREE-WIFI",
            6,
            _corp_rsn(akm=["WPA-PSK"], mfpr=False),
            VerdictKind.UNKNOWN_BSSID,
            [],
        ),
        ("02:00:00:00:99:01", "", 6, _corp_rsn(akm=["WPA-PSK"], mfpr=False), VerdictKind.UNKNOWN_BSSID, []),
        ("02:00:00:00:99:01", "VWISE-CORPORATE", 36, _corp_rsn(), VerdictKind.EVIL_TWIN_CANDIDATE, []),
        ("02:00:00:00:10:01", "VWISE-CORPORATE", 44, _corp_rsn(), VerdictKind.PROFILE_MISMATCH, ["channel"]),
        (
            "02:00:00:00:10:01",
            "VWISE-CORPORATE",
            36,
            _corp_rsn(mfpr=False, mfpc=False),
            VerdictKind.PROFILE_MISMATCH,
            ["pmf"],
        ),
        (
            "02:00:00:00:10:01",
            "VWISE-CORPORATE",
            36,
            _corp_rsn(akm=["WPA-PSK"], mfpr=False),
            VerdictKind.PROFILE_MISMATCH,
            ["akm", "pmf"],
        ),
    ],
)
def test_bssid_validation_matrix(
    tmp_path: Path,
    bssid: str,
    ssid: str,
    channel: int,
    rsn: RsnInfo,
    expected_verdict: VerdictKind,
    expected_diffs: list[str],
) -> None:
    inv = _verified_inventory(tmp_path)
    m3 = BssidValidationModule(debounce_s=30.0)
    obs = Dot11Observation(
        ts_utc="2026-12-14T00:00:01.000Z",
        frame_type="mgmt",
        subtype="beacon",
        bssid=bssid,
        ssid=ssid,
        channel=channel,
        rsn=rsn,
    )
    verdict = m3.evaluate(obs, inv)
    assert verdict is not None
    assert verdict.verdict == expected_verdict
    assert sorted(verdict.diffs) == sorted(expected_diffs)


def test_bssid_unverified_inventory_and_debounce_and_tsf(tmp_path: Path) -> None:
    m3 = BssidValidationModule(debounce_s=30.0)
    obs = Dot11Observation(
        ts_utc="2026-12-14T00:00:01.000Z",
        frame_type="mgmt",
        subtype="beacon",
        bssid="02:00:00:00:10:01",
        ssid="VWISE-CORPORATE",
        channel=36,
        tsf=5000,
        rsn=_corp_rsn(),
    )
    unver = m3.evaluate(obs, None)
    assert unver is not None
    assert unver.verdict == VerdictKind.UNVERIFIED_INVENTORY

    inv = _verified_inventory(tmp_path)
    v1 = m3.evaluate(obs, inv)
    assert v1 is not None
    assert m3.should_emit(v1) is True  # first always immediate

    obs2 = obs.model_copy(update={"ts_utc": "2026-12-14T00:00:10.000Z", "tsf": 6000})
    v2 = m3.evaluate(obs2, inv)
    assert v2 is not None
    assert m3.should_emit(v2) is False  # within 30s debounce

    # TSF regression triggers tsf diff
    obs3 = obs.model_copy(update={"ts_utc": "2026-12-14T00:00:40.000Z", "tsf": 100})
    v3 = m3.evaluate(obs3, inv)
    assert v3 is not None
    assert v3.verdict == VerdictKind.PROFILE_MISMATCH
    assert "tsf" in v3.diffs
    assert m3.should_emit(v3) is True
