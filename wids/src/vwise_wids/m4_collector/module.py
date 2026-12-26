"""M4 WidsModule implementation: Multi-source Event Collector & Normalizer."""

from __future__ import annotations

import asyncio
import contextlib
from collections import defaultdict
from pathlib import Path
from typing import Any

from vwise_wids.bus import Context
from vwise_wids.m4_collector.parsers import (
    dot11_obs_to_event,
    parse_hostapd_line,
    parse_pfsense_line,
    parse_radius_line,
)
from vwise_wids.m4_collector.tailer import FileTailer
from vwise_wids.models import (
    Dot11Observation,
    Event,
    EventInput,
    EventSource,
    ModuleHealth,
    parse_utc_iso,
    utc_now_iso,
)


class CollectorModule:
    """Normalizes 802.11, RADIUS, pfSense, DHCP, and hostapd events into hash-chained Event records."""

    name = "m4_collector"
    subscribes: tuple[str, ...] = ("obs.dot11", "events.raw")
    publishes: tuple[str, ...] = ("events.norm",)

    def __init__(self, *, beacon_sample_s: float | None = None, start_tailers: bool = True) -> None:
        self._beacon_sample_s_override = beacon_sample_s
        self.beacon_sample_s: float = 30.0
        self._start_tailers = start_tailers
        self._ctx: Context | None = None
        self._tasks: list[asyncio.Task[None]] = []
        self._last_beacon_ts: dict[str, float] = {}
        self._skew_streaks: dict[str, int] = defaultdict(int)
        self.events_stored = 0
        self.unparsed_count = 0
        self.by_source: dict[str, int] = defaultdict(int)

    def _should_store_dot11(self, obs: Dot11Observation) -> bool:
        if obs.subtype in ("beacon", "probe_resp"):
            bssid = obs.bssid or "unknown"
            ts_sec = parse_utc_iso(obs.ts_utc).timestamp()
            last = self._last_beacon_ts.get(bssid)
            if last is None or (ts_sec - last) >= self.beacon_sample_s:
                self._last_beacon_ts[bssid] = ts_sec
                return True
            return False
        return obs.frame_type in ("mgmt", "eapol")

    def ingest_event_input(self, ev_in: EventInput) -> Event:
        assert self._ctx is not None
        if ev_in.test_id is None and self._ctx.active_test_id is not None:
            ev_in = ev_in.model_copy(update={"test_id": self._ctx.active_test_id})

        skew_s = abs((parse_utc_iso(ev_in.ingest_ts_utc) - parse_utc_iso(ev_in.ts_utc)).total_seconds())
        src_key = ev_in.source.value
        if skew_s > 2.0 and ev_in.source != EventSource.SYSTEM:
            self._skew_streaks[src_key] += 1
            if self._skew_streaks[src_key] == 3:
                skew_ev = EventInput(
                    ts_utc=utc_now_iso(),
                    source=EventSource.SYSTEM,
                    type="system.clock_skew",
                    test_id=ev_in.test_id,
                    detail={"source": src_key, "skew_seconds": round(skew_s, 3)},
                )
                persisted_skew = self._ctx.store.append_event(skew_ev)
                self._ctx.bus.publish_nowait("events.norm", persisted_skew)
        else:
            self._skew_streaks[src_key] = 0

        persisted = self._ctx.store.append_event(ev_in)
        self.events_stored += 1
        self.by_source[persisted.source.value] += 1
        if persisted.type == "system.unparsed":
            self.unparsed_count += 1
        if self._ctx.metrics is not None:
            self._ctx.metrics.observe_event(persisted)
        self._ctx.bus.publish_nowait("events.norm", persisted)
        return persisted

    def ingest_log_line(self, source_kind: str, line: str) -> Event | None:
        assert self._ctx is not None
        tid = self._ctx.active_test_id
        ev_in: EventInput | None = None
        if source_kind == "radius":
            ev_in = parse_radius_line(line, test_id=tid)
        elif source_kind == "pfsense":
            ev_in = parse_pfsense_line(line, test_id=tid)
        elif source_kind == "wificore":
            ev_in = parse_hostapd_line(line, test_id=tid)
        if ev_in is None:
            return None
        return self.ingest_event_input(ev_in)

    async def start(self, ctx: Context) -> None:
        self._ctx = ctx
        self.beacon_sample_s = (
            self._beacon_sample_s_override
            if self._beacon_sample_s_override is not None
            else float(ctx.config.beacon_sample_s)
        )
        q_dot11 = ctx.bus.subscribe("obs.dot11")
        q_raw = ctx.bus.subscribe("events.raw")
        self._tasks.append(asyncio.create_task(self._consume_dot11(q_dot11), name="m4_dot11"))
        self._tasks.append(asyncio.create_task(self._consume_raw(q_raw), name="m4_raw"))
        if self._start_tailers:
            for kind, fpath in (
                ("radius", Path(ctx.config.log_sources.radius)),
                ("pfsense", Path(ctx.config.log_sources.pfsense)),
                ("wificore", Path(ctx.config.log_sources.wificore)),
            ):

                def _cb(line: str, k: str = kind) -> None:
                    self.ingest_log_line(k, line)

                tailer = FileTailer(fpath, _cb)
                self._tasks.append(asyncio.create_task(tailer.run(), name=f"m4_tail_{kind}"))

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
        for t in self._tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await t
        self._tasks.clear()

    async def _consume_dot11(self, q: asyncio.Queue[Any]) -> None:
        assert self._ctx is not None
        while True:
            obs = await q.get()
            if isinstance(obs, Dot11Observation) and self._should_store_dot11(obs):
                ev_in = dot11_obs_to_event(obs, test_id=self._ctx.active_test_id)
                self.ingest_event_input(ev_in)

    async def _consume_raw(self, q: asyncio.Queue[Any]) -> None:
        while True:
            item = await q.get()
            if isinstance(item, EventInput):
                self.ingest_event_input(item)

    def health(self) -> ModuleHealth:
        return ModuleHealth(
            name=self.name,
            status="ok",
            counters={
                "events_stored": self.events_stored,
                "unparsed_count": self.unparsed_count,
                **{f"src_{k}": v for k, v in self.by_source.items()},
            },
        )
