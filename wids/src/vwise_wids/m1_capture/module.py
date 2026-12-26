"""M1 WidsModule implementation (Wireless Interface Monitor)."""

from __future__ import annotations

import asyncio
import contextlib
import time

from vwise_wids.bus import Context
from vwise_wids.m1_capture.sources import ApiBatchSource, FrameSource
from vwise_wids.models import EventInput, EventSource, ModuleHealth, utc_now_iso


class CaptureModule:
    """Consumes FrameSources and publishes Dot11Observation messages to obs.dot11."""

    name = "m1_capture"
    subscribes: tuple[str, ...] = ()
    publishes: tuple[str, ...] = ("obs.dot11", "events.norm")

    def __init__(self, source: FrameSource | None = None, fault_cooldown_s: float = 5.0) -> None:
        self.source: FrameSource = source if source is not None else ApiBatchSource()
        self._fault_cooldown_s = fault_cooldown_s
        self._last_fault_mono = 0.0
        self._ctx: Context | None = None
        self._task: asyncio.Task[None] | None = None
        self.frames_parsed = 0
        self.parse_errors = 0
        self.dropped = 0

    async def start(self, ctx: Context) -> None:
        self._ctx = ctx
        self._task = asyncio.create_task(self._run(), name="m1_capture")

    async def stop(self) -> None:
        if isinstance(self.source, ApiBatchSource):
            await self.source.close()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def _run(self) -> None:
        assert self._ctx is not None
        async for obs, err in self.source.observations():
            if err is not None:
                self.parse_errors += 1
                now = time.monotonic()
                if now - self._last_fault_mono >= self._fault_cooldown_s:
                    self._last_fault_mono = now
                    ev = EventInput(
                        ts_utc=utc_now_iso(),
                        source=EventSource.SYSTEM,
                        type="system.pipeline_fault",
                        test_id=self._ctx.active_test_id,
                        detail={"module": self.name, "error": str(err)},
                    )
                    await self._ctx.bus.publish("events.norm", ev)
                continue
            if obs is not None:
                self.frames_parsed += 1
                if self._ctx.metrics is not None:
                    self._ctx.metrics.inc("vwise_frames_parsed_total")
                await self._ctx.bus.publish("obs.dot11", obs)

    def health(self) -> ModuleHealth:
        return ModuleHealth(
            name=self.name,
            status="ok",
            counters={
                "frames_parsed": self.frames_parsed,
                "parse_errors": self.parse_errors,
                "dropped": self.dropped,
            },
        )
