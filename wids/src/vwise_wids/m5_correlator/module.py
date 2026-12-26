"""M5 WidsModule implementation: Authentication Event Correlator (S09 M5)."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
from collections import defaultdict, deque
from typing import Any

import yaml

from vwise_wids.bus import Context
from vwise_wids.models import (
    Alert,
    AlertType,
    Event,
    EventSource,
    Incident,
    ModuleHealth,
    RawAlert,
    Severity,
    TimelineEntry,
    new_ulid,
    parse_utc_iso,
)

LAB_INTERNAL_NETS = (
    ipaddress.ip_network("10.20.0.0/16"),
    ipaddress.ip_network("172.31.254.0/30"),
)


def _is_lab_internal(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip in net for net in LAB_INTERNAL_NETS)


class CorrelatorModule:
    """Correlates dot11, RADIUS, DHCP, hostapd, and pfSense events into incidents."""

    name = "m5_correlator"
    subscribes: tuple[str, ...] = ("events.norm", "alerts.final")
    publishes: tuple[str, ...] = ("corr.sessions", "incidents", "alerts.raw")

    def __init__(self, *, reorder_hold_s: float = 0.05) -> None:
        self.reorder_hold_s = reorder_hold_s
        self.corr_window_s = 10.0
        self.incident_window_s = 30.0
        self.idle_close_s = 60.0
        self.auth_fail_count = 3
        self.auth_fail_window_s = 60.0

        self._ctx: Context | None = None
        self._tasks: list[asyncio.Task[None]] = []
        self._reorder_buf: list[tuple[float, Event]] = []
        self._ip_by_mac: dict[str, tuple[str, float]] = {}
        self._mac_by_ip: dict[str, tuple[str, float]] = {}
        self._reject_times_by_mac: dict[str, deque[float]] = defaultdict(deque)
        self._radius_timeout_times: deque[float] = deque()
        self._open_incidents_by_mac: dict[str, Incident] = {}
        self._open_incidents_by_bssid: dict[str, Incident] = {}
        self._session_state: dict[str, dict[str, Any]] = defaultdict(dict)

        self.events_correlated = 0
        self.incidents_opened = 0
        self.alerts_raised = 0
        self.latencies_ms: list[float] = []

    def _load_policy(self, ctx: Context) -> None:
        try:
            with open(ctx.config.policy_path, encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            if isinstance(data, dict) and isinstance(data.get("m5"), dict):
                m5 = data["m5"]
                self.corr_window_s = float(m5.get("corr_window_s", 10.0))
                self.incident_window_s = float(m5.get("incident_window_s", 30.0))
                self.idle_close_s = float(m5.get("idle_close_s", 60.0))
                afb = m5.get("auth_fail_burst", {})
                if isinstance(afb, dict):
                    self.auth_fail_count = int(afb.get("count", 3))
                    self.auth_fail_window_s = float(afb.get("window_s", 60.0))
        except Exception:
            pass

    def _get_or_open_incident(
        self,
        *,
        ts_utc: str,
        sta_mac: str | None,
        bssid: str | None,
        src_ip: str | None,
        trigger: str,
        severity: Severity,
        test_id: str | None,
    ) -> Incident:
        assert self._ctx is not None
        ts_sec = parse_utc_iso(ts_utc).timestamp()

        inc: Incident | None = None
        if sta_mac and sta_mac in self._open_incidents_by_mac:
            cand = self._open_incidents_by_mac[sta_mac]
            if ts_sec - parse_utc_iso(cand.updated_utc).timestamp() <= self.idle_close_s:
                inc = cand
        elif bssid and bssid in self._open_incidents_by_bssid:
            cand = self._open_incidents_by_bssid[bssid]
            if ts_sec - parse_utc_iso(cand.updated_utc).timestamp() <= self.idle_close_s:
                inc = cand

        if inc is None:
            inc = Incident(
                incident_id=new_ulid(),
                opened_utc=ts_utc,
                updated_utc=ts_utc,
                status="open",
                severity=severity,
                sta_mac=sta_mac,
                bssid=bssid,
                src_ip=src_ip,
                test_id=test_id,
                trigger_types=[trigger],
            )
            self.incidents_opened += 1
        else:
            inc.updated_utc = ts_utc
            if trigger not in inc.trigger_types:
                inc.trigger_types.append(trigger)
            if sta_mac and not inc.sta_mac:
                inc.sta_mac = sta_mac
            if bssid and not inc.bssid:
                inc.bssid = bssid
            if src_ip and not inc.src_ip:
                inc.src_ip = src_ip
            order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
            if order.index(severity) > order.index(inc.severity):
                inc.severity = severity

        if sta_mac:
            self._open_incidents_by_mac[sta_mac] = inc
        if bssid:
            self._open_incidents_by_bssid[bssid] = inc
        return inc

    def _attach_event_to_incident(self, inc: Incident, ev: Event, summary: str) -> None:
        assert self._ctx is not None
        if ev.event_id not in inc.event_ids:
            inc.event_ids.append(ev.event_id)
            inc.timeline.append(
                TimelineEntry(
                    ts_utc=ev.ts_utc,
                    source=ev.source.value,
                    type=ev.type,
                    event_id=ev.event_id,
                    summary=summary,
                )
            )
            inc.timeline.sort(key=lambda t: t.ts_utc)
            inc.updated_utc = max(inc.updated_utc, ev.ts_utc)
        self._ctx.store.upsert_incident(inc)
        self._ctx.bus.publish_nowait("incidents", inc)

    async def process_event(self, ev: Event) -> None:
        assert self._ctx is not None
        self.events_correlated += 1
        ts_sec = parse_utc_iso(ev.ts_utc).timestamp()

        sta_mac = ev.sta_mac
        if not sta_mac and ev.src_ip and ev.src_ip in self._mac_by_ip:
            mapped_mac, exp = self._mac_by_ip[ev.src_ip]
            if ts_sec <= exp:
                sta_mac = mapped_mac

        # Track DHCP IP<->MAC bindings
        if ev.source == EventSource.DHCP and ev.type == "dhcp.ack" and ev.sta_mac and ev.src_ip:
            exp = ts_sec + 3600.0
            self._ip_by_mac[ev.sta_mac] = (ev.src_ip, exp)
            self._mac_by_ip[ev.src_ip] = (ev.sta_mac, exp)
            sess = self._session_state[ev.sta_mac]
            sess["ip"] = ev.src_ip
            sess["vlan"] = ev.vlan
            sess["last_ts"] = ev.ts_utc
            # Attach DHCP event to open incident for this MAC if within incident window
            if ev.sta_mac in self._open_incidents_by_mac:
                inc = self._open_incidents_by_mac[ev.sta_mac]
                inc.src_ip = ev.src_ip
                self._attach_event_to_incident(inc, ev, f"DHCP lease {ev.src_ip} VLAN {ev.vlan}")
            await self._ctx.bus.publish("corr.sessions", {"sta_mac": ev.sta_mac, **sess})
            return

        # Attach preceding dot11 auth/assoc/eapol to session & open incident
        if ev.source == EventSource.DOT11 and sta_mac:
            sess = self._session_state[sta_mac]
            sess["last_dot11"] = ev.type
            sess["last_dot11_ts"] = ev.ts_utc
            sess["bssid"] = ev.bssid or sess.get("bssid")
            sess.setdefault("recent_events", deque(maxlen=10)).append(ev)
            if sta_mac in self._open_incidents_by_mac:
                inc = self._open_incidents_by_mac[sta_mac]
                if abs(ts_sec - parse_utc_iso(inc.updated_utc).timestamp()) <= self.incident_window_s:
                    self._attach_event_to_incident(inc, ev, f"802.11 {ev.type}")
            return

        # RADIUS Accept / Reject
        if ev.source == EventSource.RADIUS and sta_mac:
            sess = self._session_state[sta_mac]
            if ev.type == "radius.accept":
                sess["auth_status"] = "accepted"
                sess["cn"] = ev.detail.get("cn")
                await self._ctx.bus.publish("corr.sessions", {"sta_mac": sta_mac, **sess})
                return

            if ev.type == "radius.reject":
                sess["auth_status"] = "rejected"
                reason = str(ev.detail.get("reason", ""))
                is_revoked = "revoked" in reason.lower()
                alert_type = AlertType.CERT_REVOKED_USE if is_revoked else AlertType.CERT_REJECTED
                sev = Severity.HIGH if is_revoked else Severity.LOW

                inc = self._get_or_open_incident(
                    ts_utc=ev.ts_utc,
                    sta_mac=sta_mac,
                    bssid=sess.get("bssid"),
                    src_ip=None,
                    trigger=alert_type.value,
                    severity=sev,
                    test_id=ev.test_id,
                )
                # Backfill recent dot11 events within corr_window_s
                for prev_ev in list(sess.get("recent_events", [])):
                    if abs(ts_sec - parse_utc_iso(prev_ev.ts_utc).timestamp()) <= self.corr_window_s:
                        self._attach_event_to_incident(inc, prev_ev, f"802.11 {prev_ev.type}")
                self._attach_event_to_incident(inc, ev, f"RADIUS reject ({reason or 'policy'})")

                await self._emit_raw_alert(
                    RawAlert(
                        ts_utc=ev.ts_utc,
                        type=alert_type,
                        suggested_severity=sev,
                        summary=f"RADIUS rejected {sta_mac}: {reason or 'certificate rejected'}",
                        sta_mac=sta_mac,
                        bssid=sess.get("bssid"),
                        incident_id=inc.incident_id,
                        test_id=ev.test_id,
                        event_ids=list(inc.event_ids),
                        detail={"cn": ev.detail.get("cn", ""), "reason": reason},
                    )
                )

                # Check auth fail burst
                dq = self._reject_times_by_mac[sta_mac]
                dq.append(ts_sec)
                while dq and ts_sec - dq[0] > self.auth_fail_window_s:
                    dq.popleft()
                if len(dq) >= self.auth_fail_count:
                    await self._emit_raw_alert(
                        RawAlert(
                            ts_utc=ev.ts_utc,
                            type=AlertType.AUTH_FAIL_BURST,
                            suggested_severity=Severity.MEDIUM,
                            summary=f"Auth failure burst ({len(dq)} rejects in {int(self.auth_fail_window_s)}s) for {sta_mac}",
                            sta_mac=sta_mac,
                            bssid=sess.get("bssid"),
                            count=len(dq),
                            incident_id=inc.incident_id,
                            test_id=ev.test_id,
                            event_ids=list(inc.event_ids),
                            detail={"reject_count": len(dq)},
                        )
                    )
                return

        # hostapd events
        if ev.source == EventSource.HOSTAPD:
            if ev.type == "hostapd.radius_timeout":
                self._radius_timeout_times.append(ts_sec)
                while self._radius_timeout_times and ts_sec - self._radius_timeout_times[0] > 30.0:
                    self._radius_timeout_times.popleft()
                if len(self._radius_timeout_times) >= 2:
                    inc = self._get_or_open_incident(
                        ts_utc=ev.ts_utc,
                        sta_mac=sta_mac,
                        bssid=ev.bssid,
                        src_ip=None,
                        trigger=AlertType.RADIUS_UNAVAILABLE.value,
                        severity=Severity.HIGH,
                        test_id=ev.test_id,
                    )
                    self._attach_event_to_incident(inc, ev, "hostapd RADIUS timeout")
                    await self._emit_raw_alert(
                        RawAlert(
                            ts_utc=ev.ts_utc,
                            type=AlertType.RADIUS_UNAVAILABLE,
                            suggested_severity=Severity.HIGH,
                            summary="RADIUS server unreachable from AP-CORP-01 (fail closed)",
                            sta_mac=sta_mac,
                            incident_id=inc.incident_id,
                            test_id=ev.test_id,
                            event_ids=list(inc.event_ids),
                            detail={"timeouts_30s": len(self._radius_timeout_times)},
                        )
                    )
            elif ev.type in ("hostapd.auth_failed", "hostapd.eap_timeout") and sta_mac:
                inc = self._get_or_open_incident(
                    ts_utc=ev.ts_utc,
                    sta_mac=sta_mac,
                    bssid=ev.bssid,
                    src_ip=None,
                    trigger=AlertType.UNAUTH_STATION.value,
                    severity=Severity.MEDIUM,
                    test_id=ev.test_id,
                )
                self._attach_event_to_incident(inc, ev, f"hostapd {ev.type}")
                await self._emit_raw_alert(
                    RawAlert(
                        ts_utc=ev.ts_utc,
                        type=AlertType.UNAUTH_STATION,
                        suggested_severity=Severity.MEDIUM,
                        summary=f"Unauthorized station {sta_mac} failed 802.1X authentication",
                        sta_mac=sta_mac,
                        incident_id=inc.incident_id,
                        test_id=ev.test_id,
                        event_ids=list(inc.event_ids),
                        detail=dict(ev.detail),
                    )
                )
            return

        # pfSense firewall block events
        if ev.source == EventSource.PFSENSE and ev.type == "pfsense.fw_block":
            if ev.vlan == 40 and _is_lab_internal(ev.dst_ip):
                inc = self._get_or_open_incident(
                    ts_utc=ev.ts_utc,
                    sta_mac=sta_mac,
                    bssid=None,
                    src_ip=ev.src_ip,
                    trigger=AlertType.GUEST_LATERAL_ATTEMPT.value,
                    severity=Severity.HIGH,
                    test_id=ev.test_id,
                )
                self._attach_event_to_incident(inc, ev, f"Guest lateral block {ev.src_ip} -> {ev.dst_ip}")
                await self._emit_raw_alert(
                    RawAlert(
                        ts_utc=ev.ts_utc,
                        type=AlertType.GUEST_LATERAL_ATTEMPT,
                        suggested_severity=Severity.HIGH,
                        summary=f"Guest VLAN 40 lateral attempt {ev.src_ip} -> {ev.dst_ip} blocked",
                        sta_mac=sta_mac,
                        incident_id=inc.incident_id,
                        test_id=ev.test_id,
                        event_ids=list(inc.event_ids),
                        detail={"src_ip": ev.src_ip, "dst_ip": ev.dst_ip, "vlan": ev.vlan},
                    )
                )
            elif ev.vlan == 50:
                inc = self._get_or_open_incident(
                    ts_utc=ev.ts_utc,
                    sta_mac=sta_mac,
                    bssid=None,
                    src_ip=ev.src_ip,
                    trigger=AlertType.QUARANTINE_EGRESS_ATTEMPT.value,
                    severity=Severity.MEDIUM,
                    test_id=ev.test_id,
                )
                self._attach_event_to_incident(
                    inc, ev, f"Quarantine VLAN 50 block {ev.src_ip} -> {ev.dst_ip}"
                )
                await self._emit_raw_alert(
                    RawAlert(
                        ts_utc=ev.ts_utc,
                        type=AlertType.QUARANTINE_EGRESS_ATTEMPT,
                        suggested_severity=Severity.MEDIUM,
                        summary=f"Quarantine VLAN 50 probe {ev.src_ip} -> {ev.dst_ip} blocked",
                        sta_mac=sta_mac,
                        incident_id=inc.incident_id,
                        test_id=ev.test_id,
                        event_ids=list(inc.event_ids),
                        detail={"src_ip": ev.src_ip, "dst_ip": ev.dst_ip, "vlan": ev.vlan},
                    )
                )

    async def _emit_raw_alert(self, raw: RawAlert) -> None:
        assert self._ctx is not None
        self.alerts_raised += 1
        await self._ctx.bus.publish("alerts.raw", raw)

    async def flush_reorder_buffer(self) -> None:
        if not self._reorder_buf:
            return
        self._reorder_buf.sort(key=lambda item: item[0])
        items = list(self._reorder_buf)
        self._reorder_buf.clear()
        for _, ev in items:
            await self.process_event(ev)

    async def start(self, ctx: Context) -> None:
        self._ctx = ctx
        self._load_policy(ctx)
        q_ev = ctx.bus.subscribe("events.norm")
        q_al = ctx.bus.subscribe("alerts.final")
        self._tasks.append(asyncio.create_task(self._consume_events(q_ev), name="m5_events"))
        self._tasks.append(asyncio.create_task(self._consume_alerts(q_al), name="m5_alerts"))

    async def stop(self) -> None:
        await self.flush_reorder_buffer()
        for t in self._tasks:
            t.cancel()
        for t in self._tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await t
        self._tasks.clear()

    async def _consume_events(self, q: asyncio.Queue[Any]) -> None:
        while True:
            try:
                ev = await asyncio.wait_for(q.get(), timeout=self.reorder_hold_s)
                if isinstance(ev, Event):
                    self._reorder_buf.append((parse_utc_iso(ev.ts_utc).timestamp(), ev))
                    # Drain immediately queued items before optional short hold
                    while not q.empty():
                        nxt = q.get_nowait()
                        if isinstance(nxt, Event):
                            self._reorder_buf.append((parse_utc_iso(nxt.ts_utc).timestamp(), nxt))
                    if len(self._reorder_buf) >= 64:
                        await self.flush_reorder_buffer()
            except asyncio.TimeoutError:
                await self.flush_reorder_buffer()

    async def _consume_alerts(self, q: asyncio.Queue[Any]) -> None:
        assert self._ctx is not None
        while True:
            al = await q.get()
            if not isinstance(al, Alert):
                continue
            if al.type in (
                AlertType.EVIL_TWIN,
                AlertType.ROGUE_AP,
                AlertType.AP_IDENTITY_ANOMALY,
                AlertType.RSN_DOWNGRADE,
            ):
                inc = self._get_or_open_incident(
                    ts_utc=al.ts_utc,
                    sta_mac=al.sta_mac,
                    bssid=al.bssid,
                    src_ip=None,
                    trigger=al.type.value,
                    severity=al.severity,
                    test_id=al.test_id,
                )
                if al.alert_id not in inc.alert_ids:
                    inc.alert_ids.append(al.alert_id)
                self._ctx.store.upsert_incident(inc)
                await self._ctx.bus.publish("incidents", inc)

    def health(self) -> ModuleHealth:
        return ModuleHealth(
            name=self.name,
            status="ok",
            counters={
                "events_correlated": self.events_correlated,
                "incidents_opened": self.incidents_opened,
                "alerts_raised": self.alerts_raised,
            },
        )
