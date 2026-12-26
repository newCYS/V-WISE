"""M2 WidsModule implementation: Signed AP Identity Inventory (FR-18)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from vwise_wids.bus import Context
from vwise_wids.m2_inventory.sign import verify_file
from vwise_wids.models import (
    AlertType,
    ModuleHealth,
    RawAlert,
    RsnInfo,
    Severity,
    normalize_mac,
    utc_now_iso,
)


class InventoryRsnSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    akm: list[str]
    pairwise: list[str]
    group_mgmt: str | None = None
    mfpr: bool
    mfpc: bool

    def to_rsn_info(self) -> RsnInfo:
        return RsnInfo(
            pairwise=list(self.pairwise),
            akm=list(self.akm),
            group_mgmt=self.group_mgmt,
            mfpr=self.mfpr,
            mfpc=self.mfpc,
        )


class InventoryApEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    role: Literal["corporate", "guest"]
    ssid: str
    bssid: str
    channel: int = Field(ge=1, le=177)
    band: str
    oui: str
    rsn: InventoryRsnSpec

    @field_validator("bssid")
    @classmethod
    def _val_bssid(cls, v: str) -> str:
        return normalize_mac(v)

    @field_validator("oui")
    @classmethod
    def _val_oui(cls, v: str) -> str:
        parts = v.strip().lower().replace("-", ":").split(":")
        if len(parts) != 3 or any(len(p) != 2 for p in parts):
            raise ValueError(f"Invalid OUI format: {v!r}")
        return ":".join(parts)


class InventoryDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protected_ssids: list[str] = Field(default_factory=list)
    aps: list[InventoryApEntry] = Field(default_factory=list)


class InventoryModule:
    """Loads signed AP inventory and fails closed on signature/schema errors."""

    name = "m2_inventory"
    subscribes: tuple[str, ...] = ()
    publishes: tuple[str, ...] = ("alerts.raw",)

    def __init__(
        self,
        inventory_path: Path | None = None,
        sig_path: Path | None = None,
        pub_path: Path | None = None,
    ) -> None:
        self._inventory_path = inventory_path
        self._sig_path = sig_path
        self._pub_path = pub_path
        self.verified = False
        self.fault_reason: str | None = None
        self.by_bssid: dict[str, InventoryApEntry] = {}
        self.by_ssid: dict[str, list[InventoryApEntry]] = {}
        self.protected_ssids: set[str] = set()
        self.sha256: str = ""
        self._ctx: Context | None = None

    def load_and_verify(self) -> bool:
        assert self._inventory_path is not None
        assert self._sig_path is not None
        assert self._pub_path is not None

        self.verified = False
        self.fault_reason = None
        self.by_bssid.clear()
        self.by_ssid.clear()
        self.protected_ssids.clear()

        if not self._inventory_path.exists():
            self.fault_reason = f"Missing inventory file: {self._inventory_path}"
            return False
        if not verify_file(self._inventory_path, self._pub_path, self._sig_path):
            self.fault_reason = "Ed25519 signature verification failed or signature/public key missing"
            return False

        raw_bytes = self._inventory_path.read_bytes()
        self.sha256 = hashlib.sha256(raw_bytes).hexdigest()
        try:
            parsed = yaml.safe_load(raw_bytes.decode("utf-8"))
            doc = InventoryDocument.model_validate(parsed)
        except Exception as exc:
            self.fault_reason = f"Inventory schema error: {exc}"
            return False

        for ap in doc.aps:
            if ap.bssid in self.by_bssid:
                self.by_bssid.clear()
                self.by_ssid.clear()
                self.fault_reason = f"Duplicate BSSID in inventory: {ap.bssid}"
                return False
            self.by_bssid[ap.bssid] = ap
            self.by_ssid.setdefault(ap.ssid, []).append(ap)

        self.protected_ssids = set(doc.protected_ssids)
        self.verified = True
        return True

    async def start(self, ctx: Context) -> None:
        self._ctx = ctx
        ctx.inventory = self
        if self._inventory_path is None:
            self._inventory_path = Path(ctx.config.inventory_path)
        if self._sig_path is None:
            self._sig_path = Path(ctx.config.inventory_sig_path)
        if self._pub_path is None:
            self._pub_path = Path(ctx.config.inventory_pub_path)

        ok = self.load_and_verify()
        ctx.store.record_inventory_snapshot(
            sha256=self.sha256,
            verified=ok,
            ap_count=len(self.by_bssid),
            snapshot_json=yaml.safe_dump({k: v.model_dump(mode="json") for k, v in self.by_bssid.items()}),
        )
        if not ok:
            await ctx.bus.publish(
                "alerts.raw",
                RawAlert(
                    ts_utc=utc_now_iso(),
                    type=AlertType.PIPELINE_FAULT,
                    suggested_severity=Severity.CRITICAL,
                    summary=f"AP inventory verification failed (fail closed): {self.fault_reason}",
                    test_id=ctx.active_test_id,
                    detail={"module": self.name, "reason": self.fault_reason or "unknown"},
                ),
            )

    async def stop(self) -> None:
        return None

    def get_by_bssid(self, bssid: str | None) -> InventoryApEntry | None:
        if not self.verified or not bssid:
            return None
        return self.by_bssid.get(bssid.lower())

    def dump_public(self) -> dict[str, object]:
        return {
            "verified": self.verified,
            "fault_reason": self.fault_reason,
            "sha256": self.sha256,
            "protected_ssids": sorted(self.protected_ssids),
            "aps": [ap.model_dump(mode="json") for ap in self.by_bssid.values()],
        }

    def health(self) -> ModuleHealth:
        return ModuleHealth(
            name=self.name,
            status="ok" if self.verified else "fault",
            detail=self.fault_reason or "verified",
            counters={"ap_count": len(self.by_bssid), "verified": 1 if self.verified else 0},
        )
