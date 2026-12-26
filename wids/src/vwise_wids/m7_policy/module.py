"""M7 WidsModule implementation: Security Policy Engine (S09 M7)."""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path
from typing import Any

import yaml

from vwise_wids.bus import Context
from vwise_wids.models import (
    Alert,
    AlertType,
    ModuleHealth,
    RawAlert,
    Severity,
    utc_now_iso,
)

ADVISORY_ACTIONS: dict[AlertType, str] = {
    AlertType.EVIL_TWIN: "Advisory: locate/terminate rogue BSS on protected SSID; verify client CA pinning",
    AlertType.ROGUE_AP: "Advisory: investigate unauthorized AP BSSID in virtual air",
    AlertType.AP_IDENTITY_ANOMALY: "Advisory: diff AP config against golden expected/*.apconf",
    AlertType.RSN_DOWNGRADE: "Advisory: enforce ieee80211w=2 and WPA-EAP-SHA256/Suite-B-192 on AP",
    AlertType.UNPROTECTED_MGMT_ON_PMF_BSS: "Advisory: inspect unprotected management frame source; verify PMF",
    AlertType.DEAUTH_RATE_ANOMALY: "Advisory: review deauth burst source and confirm PMF protection",
    AlertType.UNAUTH_STATION: "Advisory: verify 802.1X controlled port remains blocked and station quarantined",
    AlertType.AUTH_FAIL_BURST: "Advisory: inspect repeated EAP-TLS failures for client cert/device abuse",
    AlertType.CERT_REJECTED: "Advisory: review rejected client certificate details in FreeRADIUS logs",
    AlertType.CERT_REVOKED_USE: "Advisory: revoked certificate presented; keep access denied and audit device",
    AlertType.RADIUS_UNAVAILABLE: "Advisory: check VM-RADIUS-PKI freeradius service and VLAN 10->20 PF-01",
    AlertType.GUEST_LATERAL_ATTEMPT: "Advisory: verify pfSense PF-05 and hostapd ap_isolate=1 remain active",
    AlertType.QUARANTINE_EGRESS_ATTEMPT: "Advisory: verify pfSense PF-07 blocks all VLAN 50 egress",
    AlertType.PIPELINE_FAULT: "Advisory: inspect WIDS module health, inventory signature, or sensor stream",
}


class PolicyEngineModule:
    """Applies policy.yaml severities, escalation rules, and advisory actions (fail closed)."""

    name = "m7_policy"
    subscribes: tuple[str, ...] = ("alerts.raw",)
    publishes: tuple[str, ...] = ("alerts.final",)

    def __init__(self, policy_path: Path | None = None) -> None:
        self._policy_path = policy_path
        self.policy_valid = False
        self.fault_reason: str | None = None
        self.severity_map: dict[AlertType, Severity] = {}
        self.containment_mode = "advisory_only"
        self.dedup_window_s = 30.0
        self._last_seen: dict[tuple[AlertType, str | None, str | None], float] = {}
        self._ctx: Context | None = None
        self._task: asyncio.Task[None] | None = None
        self.alerts_finalized = 0

    def load_policy(self, path: Path) -> bool:
        self.policy_valid = False
        self.fault_reason = None
        self.severity_map.clear()
        if not path.exists():
            self.fault_reason = f"Missing policy file: {path}"
            return False
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("severity"), dict):
                raise ValueError("Missing 'severity' mapping in policy.yaml")
            for k, v in data["severity"].items():
                at = AlertType(str(k))
                sev = Severity(str(v))
                self.severity_map[at] = sev
            self.containment_mode = str(data.get("containment", "advisory_only"))
            if isinstance(data.get("m6"), dict):
                self.dedup_window_s = float(data["m6"].get("alert_cooldown_s", 30.0))
            self.policy_valid = True
            return True
        except Exception as exc:
            self.fault_reason = f"Invalid policy.yaml: {exc}"
            self.severity_map.clear()
            return False

    def evaluate(self, raw: RawAlert) -> Alert:
        if not self.policy_valid:
            # Fail closed: all alerts forced to HIGH when policy is invalid (S09 M7)
            sev = Severity.HIGH
        else:
            sev = self.severity_map.get(raw.type, raw.suggested_severity)
            if (
                raw.type == AlertType.EVIL_TWIN
                or raw.type == AlertType.PIPELINE_FAULT
                and raw.suggested_severity == Severity.CRITICAL
            ):
                sev = Severity.CRITICAL

        detail = dict(raw.detail)
        detail["containment"] = self.containment_mode
        if raw.type == AlertType.EVIL_TWIN and raw.sta_mac:
            detail["victim_mac"] = raw.sta_mac

        return Alert(
            alert_id=raw.alert_id,
            ts_utc=raw.ts_utc,
            type=raw.type,
            severity=sev,
            summary=raw.summary,
            bssid=raw.bssid,
            ssid=raw.ssid,
            channel=raw.channel,
            sta_mac=raw.sta_mac,
            first_seen=raw.first_seen or raw.ts_utc,
            last_seen=raw.last_seen or raw.ts_utc,
            count=raw.count,
            incident_id=raw.incident_id,
            test_id=raw.test_id,
            event_ids=list(raw.event_ids),
            recommended_action=ADVISORY_ACTIONS.get(raw.type),
            detail=detail,
        )

    async def start(self, ctx: Context) -> None:
        self._ctx = ctx
        path = self._policy_path or Path(ctx.config.policy_path)
        ok = self.load_policy(path)
        if not ok:
            fault = Alert(
                ts_utc=utc_now_iso(),
                type=AlertType.PIPELINE_FAULT,
                severity=Severity.HIGH,
                summary=f"Policy file invalid (fail closed to HIGH): {self.fault_reason}",
                test_id=ctx.active_test_id,
                recommended_action=ADVISORY_ACTIONS[AlertType.PIPELINE_FAULT],
                detail={"module": self.name, "reason": self.fault_reason or "invalid"},
            )
            ctx.store.append_alert(fault)
            self.alerts_finalized += 1
            await ctx.bus.publish("alerts.final", fault)

        q = ctx.bus.subscribe("alerts.raw")
        self._task = asyncio.create_task(self._run(q), name="m7_policy")

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def _run(self, q: asyncio.Queue[Any]) -> None:
        assert self._ctx is not None
        while True:
            raw = await q.get()
            if not isinstance(raw, RawAlert):
                continue
            if raw.test_id is None and self._ctx.active_test_id is not None:
                raw = raw.model_copy(update={"test_id": self._ctx.active_test_id})
            alert = self.evaluate(raw)
            self._ctx.store.append_alert(alert)
            self.alerts_finalized += 1
            if self._ctx.metrics is not None:
                self._ctx.metrics.observe_alert(alert)
            await self._ctx.bus.publish("alerts.final", alert)

    def health(self) -> ModuleHealth:
        return ModuleHealth(
            name=self.name,
            status="ok" if self.policy_valid else "fault",
            detail=self.fault_reason or "loaded",
            counters={"alerts_finalized": self.alerts_finalized},
        )
