"""M3 WidsModule implementation: BSSID and AP Profile Validation (S09 M3)."""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any

import yaml

from vwise_wids.bus import Context
from vwise_wids.m2_inventory.module import InventoryApEntry, InventoryModule
from vwise_wids.models import (
    BssidVerdict,
    Dot11Observation,
    ModuleHealth,
    VerdictKind,
    parse_utc_iso,
)

WEAK_AKMS = {"WPA-PSK", "WPA-PSK-SHA256", "WPA-EAP"}


class BssidValidationModule:
    """Validates observed AP beacons/probe-responses against signed M2 inventory."""

    name = "m3_bssid"
    subscribes: tuple[str, ...] = ("obs.dot11",)
    publishes: tuple[str, ...] = ("verdicts.bssid",)

    def __init__(self, debounce_s: float | None = None) -> None:
        self._debounce_s_override = debounce_s
        self.debounce_s: float = 30.0
        self._ctx: Context | None = None
        self._task: asyncio.Task[None] | None = None
        self._last_emitted: dict[tuple[str, str | None, VerdictKind, frozenset[str]], float] = {}
        self._last_tsf: dict[str, int] = {}
        self.verdicts_emitted = 0
        self.debounced = 0

    def _load_debounce(self, ctx: Context) -> float:
        if self._debounce_s_override is not None:
            return self._debounce_s_override
        try:
            with open(ctx.config.policy_path, encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            if isinstance(data, dict) and isinstance(data.get("m3"), dict):
                return float(data["m3"].get("debounce_s", 30.0))
        except Exception:
            pass
        return 30.0

    def evaluate(self, obs: Dot11Observation, inv: InventoryModule | None) -> BssidVerdict | None:
        if obs.subtype not in ("beacon", "probe_resp") or not obs.bssid:
            return None

        bssid = obs.bssid.lower()
        ssid = obs.ssid

        if inv is None or not inv.verified:
            return BssidVerdict(
                ts_utc=obs.ts_utc,
                bssid=bssid,
                ssid=ssid,
                channel=obs.channel,
                verdict=VerdictKind.UNVERIFIED_INVENTORY,
                rsn=obs.rsn,
                raw_ref=obs.raw_ref,
            )

        entry: InventoryApEntry | None = inv.get_by_bssid(bssid)
        if entry is None:
            if not ssid:
                verdict = VerdictKind.UNKNOWN_BSSID
            elif ssid in inv.protected_ssids:
                verdict = VerdictKind.EVIL_TWIN_CANDIDATE
            else:
                verdict = VerdictKind.UNKNOWN_BSSID
            return BssidVerdict(
                ts_utc=obs.ts_utc,
                bssid=bssid,
                ssid=ssid,
                channel=obs.channel,
                verdict=verdict,
                rsn=obs.rsn,
                raw_ref=obs.raw_ref,
            )

        diffs: list[str] = []
        if ssid != entry.ssid:
            diffs.append("ssid")
        if obs.channel is not None and obs.channel != entry.channel:
            diffs.append("channel")

        expected_akms = set(entry.rsn.akm)
        observed_akms = set(obs.rsn.akm) if obs.rsn else set()
        if not expected_akms.issubset(observed_akms):
            diffs.append("akm")
        else:
            unexpected_weak = (observed_akms - expected_akms) & WEAK_AKMS
            if unexpected_weak or (entry.rsn.mfpr and any(a in WEAK_AKMS for a in observed_akms)):
                diffs.append("akm")

        expected_pw = set(entry.rsn.pairwise)
        observed_pw = set(obs.rsn.pairwise) if obs.rsn else set()
        if expected_pw != observed_pw:
            diffs.append("pairwise")

        if (entry.rsn.mfpr and not (obs.rsn and obs.rsn.mfpr)) or (
            entry.rsn.mfpc and not (obs.rsn and obs.rsn.mfpc)
        ):
            diffs.append("pmf")

        if not bssid.startswith(entry.oui.lower()):
            diffs.append("oui")

        if obs.tsf is not None:
            prev_tsf = self._last_tsf.get(bssid)
            if prev_tsf is not None and obs.tsf < prev_tsf:
                diffs.append("tsf")
            self._last_tsf[bssid] = obs.tsf

        verdict = VerdictKind.PROFILE_MISMATCH if diffs else VerdictKind.AUTHORIZED
        return BssidVerdict(
            ts_utc=obs.ts_utc,
            bssid=bssid,
            ssid=ssid,
            channel=obs.channel,
            verdict=verdict,
            diffs=diffs,
            expected_name=entry.name,
            expected_role=entry.role,
            rsn=obs.rsn,
            raw_ref=obs.raw_ref,
        )

    def should_emit(self, verdict: BssidVerdict) -> bool:
        key = (verdict.bssid, verdict.ssid, verdict.verdict, frozenset(verdict.diffs))
        ts_sec = parse_utc_iso(verdict.ts_utc).timestamp()
        last = self._last_emitted.get(key)
        if last is None or (ts_sec - last) >= self.debounce_s:
            self._last_emitted[key] = ts_sec
            return True
        self.debounced += 1
        return False

    async def start(self, ctx: Context) -> None:
        self._ctx = ctx
        self.debounce_s = self._load_debounce(ctx)
        q = ctx.bus.subscribe("obs.dot11")
        self._task = asyncio.create_task(self._run(q), name="m3_bssid")

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def _run(self, q: asyncio.Queue[Any]) -> None:
        assert self._ctx is not None
        while True:
            obs = await q.get()
            if not isinstance(obs, Dot11Observation):
                continue
            verdict = self.evaluate(obs, self._ctx.inventory)
            if verdict is not None and self.should_emit(verdict):
                self.verdicts_emitted += 1
                await self._ctx.bus.publish("verdicts.bssid", verdict)

    def health(self) -> ModuleHealth:
        return ModuleHealth(
            name=self.name,
            status="ok",
            counters={"verdicts_emitted": self.verdicts_emitted, "debounced": self.debounced},
        )
