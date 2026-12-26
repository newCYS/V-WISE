"""M6 WidsModule implementation: Rogue AP and 802.11 Anomaly Detector (S09 M6)."""

from __future__ import annotations

import asyncio
import contextlib
from collections import defaultdict, deque
from typing import Any

import yaml

from vwise_wids.bus import Context
from vwise_wids.models import (
    AlertType,
    BssidVerdict,
    Dot11Observation,
    ModuleHealth,
    RawAlert,
    Severity,
    VerdictKind,
    parse_utc_iso,
)


class RogueDetectionModule:
    """Detects Evil Twin, Rogue AP, AP Identity Anomaly, RSN Downgrade, and Deauth anomalies."""

    name = "m6_rogue"
    subscribes: tuple[str, ...] = ("verdicts.bssid", "obs.dot11")
    publishes: tuple[str, ...] = ("alerts.raw",)

    def __init__(self, *, deauth_per_10s: int | None = None, alert_cooldown_s: float | None = None) -> None:
        self._deauth_override = deauth_per_10s
        self._cooldown_override = alert_cooldown_s
        self.deauth_per_10s = 20
        self.alert_cooldown_s = 30.0
        self._ctx: Context | None = None
        self._tasks: list[asyncio.Task[None]] = []
        self._last_alert_ts: dict[tuple[AlertType, str | None, str | None], float] = {}
        self._deauth_windows: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self.alerts_emitted = 0

    def _load_policy(self, ctx: Context) -> None:
        try:
            with open(ctx.config.policy_path, encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            if isinstance(data, dict) and isinstance(data.get("m6"), dict):
                m6 = data["m6"]
                self.deauth_per_10s = int(m6.get("deauth_per_10s", 20))
                self.alert_cooldown_s = float(m6.get("alert_cooldown_s", 30.0))
        except Exception:
            pass
        if self._deauth_override is not None:
            self.deauth_per_10s = self._deauth_override
        if self._cooldown_override is not None:
            self.alert_cooldown_s = self._cooldown_override

    def _can_emit(self, alert_type: AlertType, bssid: str | None, sta_mac: str | None, ts_utc: str) -> bool:
        key = (alert_type, bssid, sta_mac)
        ts_sec = parse_utc_iso(ts_utc).timestamp()
        last = self._last_alert_ts.get(key)
        if last is None or (ts_sec - last) >= self.alert_cooldown_s:
            self._last_alert_ts[key] = ts_sec
            return True
        return False

    def evaluate_verdict(self, v: BssidVerdict) -> list[RawAlert]:
        out: list[RawAlert] = []
        rsn_summary = v.rsn.model_dump(mode="json") if v.rsn else None

        if v.verdict == VerdictKind.EVIL_TWIN_CANDIDATE:
            out.append(
                RawAlert(
                    ts_utc=v.ts_utc,
                    type=AlertType.EVIL_TWIN,
                    suggested_severity=Severity.CRITICAL,
                    summary=f"Evil Twin candidate on protected SSID {v.ssid!r} from unknown BSSID {v.bssid}",
                    bssid=v.bssid,
                    ssid=v.ssid,
                    channel=v.channel,
                    first_seen=v.ts_utc,
                    last_seen=v.ts_utc,
                    detail={"rsn_summary": rsn_summary, "raw_ref": v.raw_ref},
                    request_pcap_slice=True,
                    slice_center_ts=v.ts_utc,
                )
            )
        elif v.verdict == VerdictKind.UNKNOWN_BSSID:
            out.append(
                RawAlert(
                    ts_utc=v.ts_utc,
                    type=AlertType.ROGUE_AP,
                    suggested_severity=Severity.HIGH,
                    summary=f"Rogue AP detected: unknown BSSID {v.bssid} SSID {v.ssid!r} ch {v.channel}",
                    bssid=v.bssid,
                    ssid=v.ssid,
                    channel=v.channel,
                    first_seen=v.ts_utc,
                    last_seen=v.ts_utc,
                    detail={"rsn_summary": rsn_summary, "raw_ref": v.raw_ref},
                    request_pcap_slice=True,
                    slice_center_ts=v.ts_utc,
                )
            )
        elif v.verdict == VerdictKind.PROFILE_MISMATCH:
            out.append(
                RawAlert(
                    ts_utc=v.ts_utc,
                    type=AlertType.AP_IDENTITY_ANOMALY,
                    suggested_severity=Severity.HIGH,
                    summary=f"AP identity anomaly on {v.bssid} ({v.ssid}): diffs={v.diffs}",
                    bssid=v.bssid,
                    ssid=v.ssid,
                    channel=v.channel,
                    first_seen=v.ts_utc,
                    last_seen=v.ts_utc,
                    detail={"diffs": v.diffs, "rsn_summary": rsn_summary, "raw_ref": v.raw_ref},
                    request_pcap_slice=True,
                    slice_center_ts=v.ts_utc,
                )
            )
            if set(v.diffs) & {"pmf", "akm", "pairwise"}:
                out.append(
                    RawAlert(
                        ts_utc=v.ts_utc,
                        type=AlertType.RSN_DOWNGRADE,
                        suggested_severity=Severity.HIGH,
                        summary=f"RSN/PMF security downgrade on {v.bssid} ({v.ssid}): diffs={v.diffs}",
                        bssid=v.bssid,
                        ssid=v.ssid,
                        channel=v.channel,
                        first_seen=v.ts_utc,
                        last_seen=v.ts_utc,
                        detail={"diffs": v.diffs, "rsn_summary": rsn_summary, "raw_ref": v.raw_ref},
                        request_pcap_slice=True,
                        slice_center_ts=v.ts_utc,
                    )
                )
        return out

    def evaluate_obs(self, obs: Dot11Observation, ctx: Context) -> list[RawAlert]:
        if obs.subtype not in ("deauth", "disassoc"):
            return []

        out: list[RawAlert] = []
        inv = ctx.inventory
        entry = inv.get_by_bssid(obs.bssid) if (inv and inv.verified) else None

        if entry is not None and entry.rsn.mfpr and not obs.protected_frame:
            out.append(
                RawAlert(
                    ts_utc=obs.ts_utc,
                    type=AlertType.UNPROTECTED_MGMT_ON_PMF_BSS,
                    suggested_severity=Severity.MEDIUM,
                    summary=f"Unprotected {obs.subtype} frame on PMF-required BSS {obs.bssid}",
                    bssid=obs.bssid,
                    ssid=entry.ssid,
                    channel=obs.channel or entry.channel,
                    sta_mac=obs.sta_mac,
                    first_seen=obs.ts_utc,
                    last_seen=obs.ts_utc,
                    detail={"reason_code": obs.reason_code, "raw_ref": obs.raw_ref},
                    request_pcap_slice=True,
                    slice_center_ts=obs.ts_utc,
                )
            )

        src = obs.addr2 or "unknown"
        dst = obs.addr1 or "unknown"
        ts_sec = parse_utc_iso(obs.ts_utc).timestamp()
        dq = self._deauth_windows[(src, dst)]
        dq.append(ts_sec)
        while dq and ts_sec - dq[0] > 10.0:
            dq.popleft()
        if len(dq) > self.deauth_per_10s:
            out.append(
                RawAlert(
                    ts_utc=obs.ts_utc,
                    type=AlertType.DEAUTH_RATE_ANOMALY,
                    suggested_severity=Severity.MEDIUM,
                    summary=f"Deauth rate anomaly: {len(dq)} frames/10s from {src} -> {dst}",
                    bssid=obs.bssid,
                    channel=obs.channel,
                    sta_mac=obs.sta_mac,
                    first_seen=obs.ts_utc,
                    last_seen=obs.ts_utc,
                    count=len(dq),
                    detail={"src": src, "dst": dst, "count_10s": len(dq), "raw_ref": obs.raw_ref},
                    request_pcap_slice=True,
                    slice_center_ts=obs.ts_utc,
                )
            )
        return out

    async def _publish_filtered(self, alerts: list[RawAlert], ctx: Context) -> None:
        for raw in alerts:
            if not self._can_emit(raw.type, raw.bssid, raw.sta_mac, raw.ts_utc):
                continue
            if raw.test_id is None and ctx.active_test_id is not None:
                raw = raw.model_copy(update={"test_id": ctx.active_test_id})
            if raw.request_pcap_slice:
                ctx.request_pcap_slice(
                    center_ts=raw.slice_center_ts or raw.ts_utc,
                    reason=raw.type.value,
                    window_s=5,
                )
            self.alerts_emitted += 1
            await ctx.bus.publish("alerts.raw", raw)

    async def start(self, ctx: Context) -> None:
        self._ctx = ctx
        self._load_policy(ctx)
        q_v = ctx.bus.subscribe("verdicts.bssid")
        q_o = ctx.bus.subscribe("obs.dot11")
        self._tasks.append(asyncio.create_task(self._consume_verdicts(q_v), name="m6_verdicts"))
        self._tasks.append(asyncio.create_task(self._consume_obs(q_o), name="m6_obs"))

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
        for t in self._tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await t
        self._tasks.clear()

    async def _consume_verdicts(self, q: asyncio.Queue[Any]) -> None:
        assert self._ctx is not None
        while True:
            v = await q.get()
            if isinstance(v, BssidVerdict):
                alerts = self.evaluate_verdict(v)
                await self._publish_filtered(alerts, self._ctx)

    async def _consume_obs(self, q: asyncio.Queue[Any]) -> None:
        assert self._ctx is not None
        while True:
            obs = await q.get()
            if isinstance(obs, Dot11Observation):
                alerts = self.evaluate_obs(obs, self._ctx)
                await self._publish_filtered(alerts, self._ctx)

    def health(self) -> ModuleHealth:
        return ModuleHealth(
            name=self.name,
            status="ok",
            counters={"alerts_emitted": self.alerts_emitted},
        )
