"""M9 MetricsRegistry: Prometheus exposition & SQL view verification (S10 §2, S11 §4)."""

from __future__ import annotations

import threading
from collections import defaultdict

from vwise_wids.bus import Context
from vwise_wids.models import Alert, Event, ModuleHealth, parse_utc_iso

LATENCY_BUCKETS_MS = (50.0, 100.0, 250.0, 500.0, 1000.0, 2000.0, 5000.0)


class MetricsRegistry:
    """Thread-safe in-memory counters and histograms exported on GET /api/v1/metrics."""

    name = "m9_metrics"
    subscribes: tuple[str, ...] = ()
    publishes: tuple[str, ...] = ()

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[str, int] = defaultdict(int)
        self._events_by_source: dict[str, int] = defaultdict(int)
        self._alerts_by_label: dict[tuple[str, str], int] = defaultdict(int)
        self._auth_by_result: dict[str, int] = defaultdict(int)
        self._fw_blocks_by_vlan: dict[int, int] = defaultdict(int)
        self._latency_bucket_counts: list[int] = [0] * (len(LATENCY_BUCKETS_MS) + 1)
        self._latency_sum_ms: float = 0.0
        self._latency_count: int = 0
        self._ctx: Context | None = None

    def inc(self, metric: str, value: int = 1) -> None:
        with self._lock:
            self._counters[metric] += value

    def observe_event(self, ev: Event) -> None:
        lat_ms = max(
            0.0,
            (parse_utc_iso(ev.ingest_ts_utc) - parse_utc_iso(ev.ts_utc)).total_seconds() * 1000.0,
        )
        with self._lock:
            self._events_by_source[ev.source.value] += 1
            if ev.type == "radius.accept":
                self._auth_by_result["accept"] += 1
            elif ev.type == "radius.reject":
                self._auth_by_result["reject"] += 1
            elif ev.type == "pfsense.fw_block":
                self._fw_blocks_by_vlan[ev.vlan if ev.vlan is not None else -1] += 1
            self._latency_sum_ms += lat_ms
            self._latency_count += 1
            placed = False
            for idx, bound in enumerate(LATENCY_BUCKETS_MS):
                if lat_ms <= bound:
                    self._latency_bucket_counts[idx] += 1
                    placed = True
                    break
            if not placed:
                self._latency_bucket_counts[-1] += 1

    def observe_alert(self, alert: Alert) -> None:
        with self._lock:
            self._alerts_by_label[(alert.type.value, alert.severity.value)] += 1

    def render_prometheus(self, ctx: Context) -> str:
        lines: list[str] = []
        with self._lock:
            lines.append("# HELP vwise_frames_parsed_total Total 802.11 frames parsed by M1")
            lines.append("# TYPE vwise_frames_parsed_total counter")
            lines.append(f"vwise_frames_parsed_total {self._counters['vwise_frames_parsed_total']}")

            lines.append("# HELP vwise_events_total Normalized events ingested by source")
            lines.append("# TYPE vwise_events_total counter")
            for src, count in sorted(self._events_by_source.items()):
                lines.append(f'vwise_events_total{{source="{src}"}} {count}')

            lines.append("# HELP vwise_alerts_total Alerts finalized by type and severity")
            lines.append("# TYPE vwise_alerts_total counter")
            for (atype, sev), count in sorted(self._alerts_by_label.items()):
                lines.append(f'vwise_alerts_total{{type="{atype}",severity="{sev}"}} {count}')

            lines.append("# HELP vwise_radius_auth_total RADIUS auth outcomes")
            lines.append("# TYPE vwise_radius_auth_total counter")
            for res in ("accept", "reject"):
                lines.append(f'vwise_radius_auth_total{{result="{res}"}} {self._auth_by_result[res]}')

            lines.append("# HELP vwise_fw_blocks_total pfSense firewall drops by VLAN")
            lines.append("# TYPE vwise_fw_blocks_total counter")
            for vlan, count in sorted(self._fw_blocks_by_vlan.items()):
                lines.append(f'vwise_fw_blocks_total{{vlan="{vlan}"}} {count}')

            lines.append("# HELP vwise_ingest_latency_ms Ingest latency histogram in ms")
            lines.append("# TYPE vwise_ingest_latency_ms histogram")
            cum = 0
            for idx, bound in enumerate(LATENCY_BUCKETS_MS):
                cum += self._latency_bucket_counts[idx]
                lines.append(f'vwise_ingest_latency_ms_bucket{{le="{int(bound)}"}} {cum}')
            cum += self._latency_bucket_counts[-1]
            lines.append(f'vwise_ingest_latency_ms_bucket{{le="+Inf"}} {cum}')
            lines.append(f"vwise_ingest_latency_ms_sum {self._latency_sum_ms:.3f}")
            lines.append(f"vwise_ingest_latency_ms_count {self._latency_count}")

        lines.append("# HELP vwise_bus_queue_depth Current topic bus queue depth")
        lines.append("# TYPE vwise_bus_queue_depth gauge")
        lines.append(f"vwise_bus_queue_depth {ctx.bus.total_depth()}")

        lines.append("# HELP vwise_module_health Module health (1=ok, 0.5=degraded, 0=fault)")
        lines.append("# TYPE vwise_module_health gauge")
        for mname, mod in sorted(ctx.module_registry.items()):
            h = mod.health()
            val = 1.0 if h.status == "ok" else (0.5 if h.status == "degraded" else 0.0)
            lines.append(f'vwise_module_health{{module="{mname}"}} {val}')
        return "\n".join(lines) + "\n"

    async def start(self, ctx: Context) -> None:
        self._ctx = ctx
        ctx.metrics = self

    async def stop(self) -> None:
        return None

    def health(self) -> ModuleHealth:
        return ModuleHealth(
            name=self.name,
            status="ok",
            counters={"events_observed": self._latency_count},
        )
