"""FrameSource abstraction (pcap file, API batch, passive live interface)."""

from __future__ import annotations

import asyncio
import gzip
import io
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from scapy.packet import Packet
from scapy.utils import rdpcap

from vwise_wids.m1_capture.parser import parse_dot11_packet
from vwise_wids.models import Dot11Observation


class FrameSource(ABC):
    """Abstract passive source of 802.11 observations (never transmits)."""

    @abstractmethod
    def observations(self) -> AsyncIterator[tuple[Dot11Observation | None, Exception | None]]:
        """Yield (Dot11Observation, None) or (None, Exception) on parse error."""
        ...


class PcapFileSource(FrameSource):
    """Reads frames from a pcap/pcapng file (optionally pacing at realtime speed)."""

    def __init__(self, path: str | Path, *, realtime: bool = False, batch_id: str | None = None) -> None:
        self.path = Path(path)
        self.realtime = realtime
        self.batch_id = batch_id or self.path.name

    async def observations(self) -> AsyncIterator[tuple[Dot11Observation | None, Exception | None]]:
        packets = rdpcap(str(self.path))
        prev_t: float | None = None
        for idx, pkt in enumerate(packets):
            pkt_t = float(pkt.time) if getattr(pkt, "time", None) else None
            if self.realtime and prev_t is not None and pkt_t is not None and pkt_t > prev_t:
                await asyncio.sleep(min(pkt_t - prev_t, 1.0))
            if pkt_t is not None:
                prev_t = pkt_t
            try:
                obs = parse_dot11_packet(pkt, batch_id=self.batch_id, index=idx)
                yield obs, None
            except Exception as exc:
                yield None, exc


class ApiBatchSource(FrameSource):
    """Parses gzip-compressed pcap batches pushed to POST /api/v1/frames."""

    def __init__(self) -> None:
        self._queue: asyncio.Queue[tuple[str, bytes] | None] = asyncio.Queue()

    async def enqueue_batch(self, batch_id: str, gzip_pcap_bytes: bytes) -> None:
        await self._queue.put((batch_id, gzip_pcap_bytes))

    async def close(self) -> None:
        await self._queue.put(None)

    async def observations(self) -> AsyncIterator[tuple[Dot11Observation | None, Exception | None]]:
        while True:
            item = await self._queue.get()
            if item is None:
                break
            batch_id, gz_bytes = item
            try:
                raw_pcap = gzip.decompress(gz_bytes)
                packets = rdpcap(io.BytesIO(raw_pcap))
            except Exception as exc:
                yield None, exc
                continue
            for idx, pkt in enumerate(packets):
                try:
                    obs = parse_dot11_packet(pkt, batch_id=batch_id, index=idx)
                    yield obs, None
                except Exception as exc:
                    yield None, exc


class LiveIfaceSource(FrameSource):
    """Passive live capture on hwsim0/mon0 (lab VM only, never transmits)."""

    def __init__(self, iface: str) -> None:
        self.iface = iface
        self._stopped = False

    def stop(self) -> None:
        self._stopped = True

    async def observations(self) -> AsyncIterator[tuple[Dot11Observation | None, Exception | None]]:
        from scapy.sendrecv import AsyncSniffer

        q: asyncio.Queue[Packet | None] = asyncio.Queue(maxsize=2048)
        loop = asyncio.get_running_loop()

        def _on_pkt(pkt: Any) -> None:
            if not self._stopped:
                loop.call_soon_threadsafe(q.put_nowait, pkt)

        sniffer = AsyncSniffer(iface=self.iface, prn=_on_pkt, store=False)
        sniffer.start()
        idx = 0
        try:
            while not self._stopped:
                try:
                    pkt = await asyncio.wait_for(q.get(), timeout=0.5)
                except asyncio.TimeoutError:
                    continue
                if pkt is None:
                    break
                try:
                    obs = parse_dot11_packet(pkt, batch_id=f"live-{self.iface}", index=idx)
                    yield obs, None
                except Exception as exc:
                    yield None, exc
                idx += 1
        finally:
            sniffer.stop()
