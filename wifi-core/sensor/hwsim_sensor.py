#!/usr/bin/env python3
"""STATUS: UNTESTED — Passive hwsim0 802.11 frame sensor for VM-WIFI-CORE.

hwsim0 exists only inside VM-WIFI-CORE. This sensor brings hwsim0 up in live mode,
captures 802.11 management and EAPOL frames passively (never transmits), stores a
bounded local PCAP ring buffer, and forwards gzip-compressed PCAP batches over
CA-pinned TLS to https://10.20.60.10:8443/api/v1/frames with Bearer authentication.

Supports --replay <pcap> and --dry-run for offline verification.
"""

from __future__ import annotations

import argparse
import gzip
import logging
import os
import ssl
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
from scapy.packet import Packet
from scapy.utils import rdpcap, wrpcap

LOG = logging.getLogger("hwsim_sensor")


def ensure_interface_up(iface: str = "hwsim0") -> None:
    """Bring hwsim0 (or another monitor interface) up before passive sniffing."""
    subprocess.run(["ip", "link", "set", "dev", iface, "up"], check=True)


class PcapRingBuffer:
    """Bounded local directory storing timestamped PCAP batches up to max_bytes."""

    def __init__(self, ring_dir: Path, max_bytes: int = 512 * 1024 * 1024) -> None:
        self.ring_dir = ring_dir
        self.max_bytes = max_bytes
        self.ring_dir.mkdir(parents=True, exist_ok=True)

    def write_batch(self, batch_name: str, packets: list[Packet]) -> bytes:
        batch_path = self.ring_dir / f"{batch_name}.pcap"
        wrpcap(str(batch_path), packets)
        raw = batch_path.read_bytes()
        self._enforce_limit()
        return gzip.compress(raw)

    def _enforce_limit(self) -> None:
        files = sorted(self.ring_dir.glob("*.pcap"), key=lambda p: p.stat().st_mtime)
        total = sum(p.stat().st_size for p in files)
        for p in files:
            if total <= self.max_bytes:
                break
            sz = p.stat().st_size
            p.unlink(missing_ok=True)
            total -= sz


class HwsimSensor:
    """Passive hwsim0 frame batcher with CA-pinned HTTPS forwarding."""

    def __init__(
        self,
        *,
        api_url: str,
        ca_file: Path,
        token: str,
        ring_dir: Path,
        ring_max_bytes: int = 512 * 1024 * 1024,
        batch_interval_s: float = 0.5,
        dry_run: bool = False,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.ca_file = ca_file
        self.token = token
        self.ring = PcapRingBuffer(ring_dir, max_bytes=ring_max_bytes)
        self.batch_interval_s = batch_interval_s
        self.dry_run = dry_run
        self.batches_sent = 0
        self.frames_sent = 0

    def _build_client(self) -> httpx.Client:
        ssl_ctx = ssl.create_default_context(cafile=str(self.ca_file))
        return httpx.Client(verify=ssl_ctx, timeout=10.0, trust_env=False)

    def send_batch(self, packets: list[Packet], client: httpx.Client | None = None) -> dict[str, Any]:
        if not packets:
            return {"skipped": True, "frame_count": 0}
        batch_name = f"hwsim-{int(time.time() * 1000)}-{self.batches_sent}"
        gz_bytes = self.ring.write_batch(batch_name, packets)
        if self.dry_run:
            self.batches_sent += 1
            self.frames_sent += len(packets)
            return {"dry_run": True, "frame_count": len(packets), "bytes": len(gz_bytes)}

        owns_client = client is None
        c = client or self._build_client()
        try:
            resp = c.post(
                f"{self.api_url}/api/v1/frames",
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": "application/vnd.tcpdump.pcap",
                    "Content-Encoding": "gzip",
                },
                content=gz_bytes,
            )
            resp.raise_for_status()
            self.batches_sent += 1
            self.frames_sent += len(packets)
            return dict(resp.json())
        finally:
            if owns_client:
                c.close()

    def replay_pcap(self, pcap_path: Path, batch_size: int = 50) -> int:
        """Read frames from a PCAP file and forward them in batches."""
        packets = list(rdpcap(str(pcap_path)))
        for idx in range(0, len(packets), batch_size):
            self.send_batch(packets[idx : idx + batch_size])
        return len(packets)

    def capture_live(self, iface: str = "hwsim0") -> None:
        """Bring up hwsim0 and sniff passively in rolling batches."""
        from scapy.sendrecv import sniff

        ensure_interface_up(iface)
        LOG.info("Starting passive capture on %s -> %s", iface, self.api_url)
        while True:
            captured = sniff(iface=iface, timeout=self.batch_interval_s, store=True)
            if captured:
                self.send_batch(list(captured))


def main() -> int:
    parser = argparse.ArgumentParser(description="V-WISE passive hwsim0 TLS frame sensor")
    parser.add_argument("--iface", default="hwsim0")
    parser.add_argument("--api-url", default=os.environ.get("WIDS_API_URL", "https://10.20.60.10:8443"))
    parser.add_argument("--ca-file", default="/etc/vwise/pki/vwise-ca-chain.pem")
    parser.add_argument("--token-env", default="WIDS_SENSOR_TOKEN")
    parser.add_argument("--ring-dir", default="/var/lib/vwise/pcap-ring")
    parser.add_argument("--replay", help="Replay a PCAP file instead of live capture")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    token = os.environ.get(args.token_env, "")
    if not args.dry_run and (not token or token.startswith("CHANGE_ME_")):
        raise SystemExit(f"ERROR: Set a non-placeholder token in env var {args.token_env}.")

    sensor = HwsimSensor(
        api_url=args.api_url,
        ca_file=Path(args.ca_file),
        token=token or "dry-run-token",
        ring_dir=Path(args.ring_dir),
        dry_run=args.dry_run,
    )
    if args.replay:
        count = sensor.replay_pcap(Path(args.replay))
        LOG.info("Replayed %d frames (%d batches)", count, sensor.batches_sent)
        return 0
    if args.dry_run:
        LOG.info("Dry-run complete (no live capture performed).")
        return 0
    sensor.capture_live(iface=args.iface)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
