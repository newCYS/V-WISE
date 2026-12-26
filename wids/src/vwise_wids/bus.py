"""In-process typed topic bus and WidsModule Protocol (S08 §3)."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

from vwise_wids.models import ModuleHealth

if TYPE_CHECKING:
    from vwise_wids.config import WidsConfig
    from vwise_wids.m2_inventory.module import InventoryModule
    from vwise_wids.m9_metrics.metrics import MetricsRegistry
    from vwise_wids.store import WidsStore


class TopicBus:
    """Asyncio pub/sub topic bus with per-subscriber bounded queues."""

    def __init__(self, max_queue_size: int = 4096) -> None:
        self._max_queue_size = max_queue_size
        self._subscribers: dict[str, list[asyncio.Queue[Any]]] = defaultdict(list)
        self.published_counts: dict[str, int] = defaultdict(int)
        self.dropped_counts: dict[str, int] = defaultdict(int)

    def subscribe(self, topic: str) -> asyncio.Queue[Any]:
        q: asyncio.Queue[Any] = asyncio.Queue(maxsize=self._max_queue_size)
        self._subscribers[topic].append(q)
        return q

    async def publish(self, topic: str, msg: Any) -> None:
        self.published_counts[topic] += 1
        for q in list(self._subscribers.get(topic, [])):
            if q.full():
                self.dropped_counts[topic] += 1
            else:
                await q.put(msg)

    def publish_nowait(self, topic: str, msg: Any) -> None:
        self.published_counts[topic] += 1
        for q in list(self._subscribers.get(topic, [])):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                self.dropped_counts[topic] += 1

    def total_depth(self) -> int:
        return sum(q.qsize() for qs in self._subscribers.values() for q in qs)

    async def wait_idle(self, timeout_s: float = 2.0) -> None:
        deadline = asyncio.get_running_loop().time() + timeout_s
        while self.total_depth() > 0 and asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.01)


@dataclass
class Context:
    """Shared dependency container passed to each module at start."""

    bus: TopicBus
    store: WidsStore
    config: WidsConfig
    metrics: MetricsRegistry | None = None
    inventory: InventoryModule | None = None
    active_test_id: str | None = None
    active_run_id: str | None = None
    pcap_slice_requests: list[dict[str, Any]] = field(default_factory=list)
    module_registry: dict[str, WidsModule] = field(default_factory=dict)

    def request_pcap_slice(self, center_ts: str, reason: str, window_s: int = 5) -> None:
        self.pcap_slice_requests.append({"center_ts": center_ts, "reason": reason, "window_s": window_s})


class WidsModule(Protocol):
    """Contract implemented by all nine WIDS modules (S08 §3)."""

    name: str
    subscribes: tuple[str, ...]
    publishes: tuple[str, ...]

    async def start(self, ctx: Context) -> None: ...

    async def stop(self) -> None: ...

    def health(self) -> ModuleHealth: ...
