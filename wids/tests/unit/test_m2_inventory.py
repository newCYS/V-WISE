"""Unit tests for M2 signed AP inventory."""

from __future__ import annotations

import shutil
from pathlib import Path

from vwise_wids.bus import Context, TopicBus
from vwise_wids.config import WidsConfig
from vwise_wids.m2_inventory.module import InventoryModule
from vwise_wids.m2_inventory.sign import generate_keypair, sign_file
from vwise_wids.models import AlertType, RawAlert, Severity
from vwise_wids.store import WidsStore

REPO_ROOT = Path(__file__).resolve().parents[3]
BASE_INV = REPO_ROOT / "wids" / "config" / "ap_inventory.yaml"


def _setup_signed_inv(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    inv = tmp_path / "ap_inventory.yaml"
    shutil.copy(BASE_INV, inv)
    priv = tmp_path / "inv.key"
    pub = tmp_path / "inventory.pub"
    sig = tmp_path / "ap_inventory.yaml.sig"
    generate_keypair(priv, pub)
    sign_file(inv, priv, sig)
    return inv, sig, pub, priv


async def test_inventory_valid_signature(tmp_path: Path) -> None:
    inv, sig, pub, _ = _setup_signed_inv(tmp_path)
    bus = TopicBus()
    store = WidsStore(tmp_path / "wids.db")
    mod = InventoryModule(inv, sig, pub)
    ctx = Context(bus=bus, store=store, config=WidsConfig(db_path=str(tmp_path / "wids.db")))
    await mod.start(ctx)
    assert mod.verified is True
    assert mod.health().status == "ok"
    assert mod.get_by_bssid("02:00:00:00:10:01") is not None
    assert "VWISE-CORPORATE" in mod.protected_ssids
    store.close()


async def test_inventory_fail_closed_on_tamper_and_missing_sig(tmp_path: Path) -> None:
    inv, sig, pub, _ = _setup_signed_inv(tmp_path)
    inv.write_text(inv.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")

    bus = TopicBus()
    q_alerts = bus.subscribe("alerts.raw")
    store = WidsStore(tmp_path / "wids.db")
    mod = InventoryModule(inv, sig, pub)
    ctx = Context(bus=bus, store=store, config=WidsConfig(db_path=str(tmp_path / "wids.db")))
    await mod.start(ctx)
    assert mod.verified is False
    assert mod.health().status == "fault"
    alert = q_alerts.get_nowait()
    assert isinstance(alert, RawAlert)
    assert alert.type == AlertType.PIPELINE_FAULT
    assert alert.suggested_severity == Severity.CRITICAL

    sig.unlink()
    assert mod.load_and_verify() is False
    store.close()


def test_inventory_rejects_duplicate_bssid_and_bad_schema(tmp_path: Path) -> None:
    inv = tmp_path / "ap_inventory.yaml"
    inv.write_text(
        """
protected_ssids: [VWISE-CORPORATE]
aps:
  - name: A1
    role: corporate
    ssid: VWISE-CORPORATE
    bssid: "02:00:00:00:10:01"
    channel: 36
    band: 5GHz
    oui: "02:00:00"
    rsn: {akm: [WPA-EAP-SHA256], pairwise: [CCMP], mfpr: true, mfpc: true}
  - name: A2
    role: corporate
    ssid: VWISE-CORPORATE
    bssid: "02:00:00:00:10:01"
    channel: 36
    band: 5GHz
    oui: "02:00:00"
    rsn: {akm: [WPA-EAP-SHA256], pairwise: [CCMP], mfpr: true, mfpc: true}
""",
        encoding="utf-8",
    )
    priv = tmp_path / "inv.key"
    pub = tmp_path / "inventory.pub"
    sig = tmp_path / "ap_inventory.yaml.sig"
    generate_keypair(priv, pub)
    sign_file(inv, priv, sig)

    mod = InventoryModule(inv, sig, pub)
    assert mod.load_and_verify() is False
    assert "Duplicate BSSID" in (mod.fault_reason or "")

    inv.write_text("aps: not-a-list\n", encoding="utf-8")
    sign_file(inv, priv, sig)
    assert mod.load_and_verify() is False
    assert "schema error" in (mod.fault_reason or "").lower()
