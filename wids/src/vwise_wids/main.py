"""Main entrypoint wiring all nine V-WISE WIDS modules and Uvicorn TLS server."""

from __future__ import annotations

import argparse
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI

from vwise_wids.bus import Context, TopicBus, WidsModule
from vwise_wids.config import WidsConfig, load_wids_config
from vwise_wids.m1_capture.module import CaptureModule
from vwise_wids.m1_capture.sources import ApiBatchSource
from vwise_wids.m2_inventory.module import InventoryModule
from vwise_wids.m3_bssid.module import BssidValidationModule
from vwise_wids.m4_collector.module import CollectorModule
from vwise_wids.m5_correlator.module import CorrelatorModule
from vwise_wids.m6_rogue.module import RogueDetectionModule
from vwise_wids.m7_policy.module import PolicyEngineModule
from vwise_wids.m8_api.app import ApiModule, create_app
from vwise_wids.m8_api.auth import TokenAuthManager
from vwise_wids.m9_metrics.metrics import MetricsRegistry
from vwise_wids.store import WidsStore


def build_runtime(
    cfg: WidsConfig,
    *,
    auth_manager: TokenAuthManager | None = None,
    start_tailers: bool = True,
) -> tuple[FastAPI, Context, list[WidsModule]]:
    bus = TopicBus()
    store = WidsStore(cfg.db_path)
    ctx = Context(bus=bus, store=store, config=cfg)

    m9 = MetricsRegistry()
    m2 = InventoryModule()
    m3 = BssidValidationModule()
    m4 = CollectorModule(start_tailers=start_tailers)
    m5 = CorrelatorModule()
    m6 = RogueDetectionModule()
    m7 = PolicyEngineModule()
    m1 = CaptureModule(source=ApiBatchSource())
    m8 = ApiModule(auth_manager=auth_manager)

    modules: list[WidsModule] = [m9, m2, m3, m4, m5, m6, m7, m1, m8]
    for mod in modules:
        ctx.module_registry[mod.name] = mod

    app = create_app(ctx, auth_manager=auth_manager)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        for mod in modules:
            await mod.start(ctx)
        try:
            yield
        finally:
            for mod in reversed(modules):
                await mod.stop()
            store.close()

    app.router.lifespan_context = lifespan
    return app, ctx, modules


def cli() -> None:
    parser = argparse.ArgumentParser(description="Run V-WISE WIDS & Evidence API")
    parser.add_argument("--config", type=Path, default=Path("wids/config/wids.yaml"))
    args = parser.parse_args()
    cfg = load_wids_config(args.config)
    app, _, _ = build_runtime(cfg)
    uvicorn.run(
        app,
        host=cfg.listen_host,
        port=cfg.listen_port,
        ssl_certfile=cfg.tls.cert_file,
        ssl_keyfile=cfg.tls.key_file,
        log_level="info",
    )


if __name__ == "__main__":
    cli()
