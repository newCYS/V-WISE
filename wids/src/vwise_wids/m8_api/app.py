"""M8 FastAPI Evidence Collection & Ingest API (S10)."""

from __future__ import annotations

import gzip
import hashlib
import io
import shutil
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from scapy.utils import rdpcap, wrpcap

from vwise_wids.bus import Context
from vwise_wids.m1_capture.module import CaptureModule
from vwise_wids.m1_capture.sources import ApiBatchSource
from vwise_wids.m4_collector.module import CollectorModule
from vwise_wids.m8_api.auth import TokenAuthManager, TokenRecord, problem_response
from vwise_wids.m8_api.bundler import build_evidence_bundle
from vwise_wids.models import (
    TEST_ID_RE,
    EventInput,
    ModuleHealth,
    epoch_to_utc_iso,
    new_ulid,
    utc_now_iso,
)


class EventsBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[EventInput] = Field(min_length=1)


class ApiModule:
    """M8 WidsModule wrapper holding FastAPI app state."""

    name = "m8_api"
    subscribes: tuple[str, ...] = ()
    publishes: tuple[str, ...] = ("frames.raw", "events.raw")

    def __init__(self, auth_manager: TokenAuthManager | None = None) -> None:
        self.auth = auth_manager
        self._ctx: Context | None = None
        self.requests_handled = 0

    async def start(self, ctx: Context) -> None:
        self._ctx = ctx
        if self.auth is None:
            self.auth = TokenAuthManager(
                Path(ctx.config.tokens_path),
                rate_limit_per_min=ctx.config.rate_limit_per_min,
            )

    async def stop(self) -> None:
        return None

    def health(self) -> ModuleHealth:
        return ModuleHealth(
            name=self.name,
            status="ok",
            counters={"requests_handled": self.requests_handled},
        )


def create_app(ctx: Context, auth_manager: TokenAuthManager | None = None) -> FastAPI:
    app = FastAPI(title="V-WISE Evidence & Ingest API", version="0.1.0")
    auth = auth_manager or TokenAuthManager(
        Path(ctx.config.tokens_path),
        rate_limit_per_min=ctx.config.rate_limit_per_min,
    )
    active_runs: dict[str, dict[str, str]] = {}

    @app.exception_handler(HTTPException)
    async def _http_exc(request: Request, exc: HTTPException) -> JSONResponse:
        return problem_response(exc.status_code, "HTTP Error", str(exc.detail), str(request.url.path))

    @app.exception_handler(RequestValidationError)
    async def _val_exc(request: Request, exc: RequestValidationError) -> JSONResponse:
        return problem_response(422, "Schema Validation Failed", str(exc.errors()), str(request.url.path))

    def require_scope(scope: str) -> Any:
        def _dep(request: Request) -> TokenRecord:
            return auth.authenticate(request, scope)

        return _dep

    @app.get("/api/v1/health")
    async def get_health() -> dict[str, Any]:
        ev_dir = Path(ctx.config.evidence_dir)
        ev_dir.mkdir(parents=True, exist_ok=True)
        usage = shutil.disk_usage(ev_dir)
        disk_free_pct = round((usage.free / usage.total) * 100.0, 2) if usage.total else 0.0
        modules = {name: mod.health().model_dump(mode="json") for name, mod in ctx.module_registry.items()}
        overall = "ok"
        if any(m["status"] == "fault" for m in modules.values()):
            overall = "fault"
        elif any(m["status"] == "degraded" for m in modules.values()):
            overall = "degraded"
        return {
            "status": overall,
            "ts_utc": utc_now_iso(),
            "clock_offset_ms": 0.0,
            "disk_free_pct": disk_free_pct,
            "queue_depth": ctx.bus.total_depth(),
            "active_test_id": ctx.active_test_id,
            "modules": modules,
        }

    @app.get("/api/v1/metrics", dependencies=[Depends(require_scope("read"))])
    async def get_metrics() -> Response:
        if ctx.metrics is None:
            return Response(content="", media_type="text/plain")
        text = ctx.metrics.render_prometheus(ctx)
        return Response(content=text, media_type="text/plain; version=0.0.4")

    @app.post("/api/v1/events", dependencies=[Depends(require_scope("ingest"))])
    async def post_events(body: EventsBatchRequest) -> dict[str, Any]:
        if len(body.events) > ctx.config.max_events_batch:
            raise HTTPException(
                status_code=413,
                detail=f"Events batch exceeds limit {ctx.config.max_events_batch}",
            )
        collector = ctx.module_registry.get("m4_collector")
        event_ids: list[str] = []
        for ev_in in body.events:
            if isinstance(collector, CollectorModule):
                ev = collector.ingest_event_input(ev_in)
            else:
                if ev_in.test_id is None and ctx.active_test_id is not None:
                    ev_in = ev_in.model_copy(update={"test_id": ctx.active_test_id})
                ev = ctx.store.append_event(ev_in)
                await ctx.bus.publish("events.norm", ev)
            event_ids.append(ev.event_id)
        return {"accepted": len(event_ids), "event_ids": event_ids}

    @app.post("/api/v1/frames", dependencies=[Depends(require_scope("ingest"))])
    async def post_frames(request: Request) -> dict[str, Any]:
        raw_gz = await request.body()
        if not raw_gz:
            raise HTTPException(status_code=422, detail="Empty frame batch body")
        if len(raw_gz) > ctx.config.max_frames_batch_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Frame batch exceeds {ctx.config.max_frames_batch_bytes} bytes",
            )
        try:
            raw_pcap = gzip.decompress(raw_gz)
            pkts = rdpcap(io.BytesIO(raw_pcap))
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid gzip pcap payload: {exc}") from exc

        batch_id = new_ulid()
        ring_dir = Path(ctx.config.pcap_ring_dir)
        ring_dir.mkdir(parents=True, exist_ok=True)
        pcap_path = ring_dir / f"{batch_id}.pcap"
        wrpcap(str(pcap_path), pkts)
        file_bytes = pcap_path.read_bytes()
        sha = hashlib.sha256(file_bytes).hexdigest()

        times = [float(p.time) for p in pkts if getattr(p, "time", None)]
        first_ts = epoch_to_utc_iso(min(times)) if times else None
        last_ts = epoch_to_utc_iso(max(times)) if times else None

        ctx.store.record_pcap_batch(
            batch_id=batch_id,
            received_utc=utc_now_iso(),
            first_frame_ts=first_ts,
            last_frame_ts=last_ts,
            frame_count=len(pkts),
            size_bytes=len(file_bytes),
            sha256=sha,
            file_path=str(pcap_path),
            test_id=ctx.active_test_id,
        )
        ctx.store.enforce_pcap_ring_limit(ctx.config.pcap_ring_max_bytes)

        m1 = ctx.module_registry.get("m1_capture")
        if isinstance(m1, CaptureModule) and isinstance(m1.source, ApiBatchSource):
            await m1.source.enqueue_batch(batch_id, raw_gz)

        return {"batch_id": batch_id, "frame_count": len(pkts), "sha256": sha}

    @app.get("/api/v1/events", dependencies=[Depends(require_scope("read"))])
    async def get_events(
        since: str | None = None,
        until: str | None = None,
        type: str | None = None,
        sta_mac: str | None = None,
        test_id: str | None = None,
        limit: int = 200,
    ) -> dict[str, Any]:
        items = ctx.store.query_events(
            since=since,
            until=until,
            event_type=type,
            sta_mac=sta_mac,
            test_id=test_id,
            limit=min(limit, 5000),
        )
        return {"count": len(items), "items": [i.model_dump(mode="json") for i in items]}

    @app.get("/api/v1/alerts", dependencies=[Depends(require_scope("read"))])
    async def get_alerts(
        since: str | None = None,
        until: str | None = None,
        type: str | None = None,
        severity: str | None = None,
        sta_mac: str | None = None,
        test_id: str | None = None,
        limit: int = 200,
    ) -> dict[str, Any]:
        items = ctx.store.query_alerts(
            since=since,
            until=until,
            alert_type=type,
            severity=severity,
            sta_mac=sta_mac,
            test_id=test_id,
            limit=min(limit, 1000),
        )
        return {"count": len(items), "items": [i.model_dump(mode="json") for i in items]}

    @app.get("/api/v1/alerts/{alert_id}", dependencies=[Depends(require_scope("read"))])
    async def get_alert(alert_id: str) -> dict[str, Any]:
        item = ctx.store.get_alert(alert_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        return item.model_dump(mode="json")

    @app.get("/api/v1/incidents", dependencies=[Depends(require_scope("read"))])
    async def get_incidents(
        test_id: str | None = None, status: str | None = None, limit: int = 200
    ) -> dict[str, Any]:
        items = ctx.store.query_incidents(test_id=test_id, status=status, limit=min(limit, 1000))
        return {"count": len(items), "items": [i.model_dump(mode="json") for i in items]}

    @app.get("/api/v1/incidents/{incident_id}", dependencies=[Depends(require_scope("read"))])
    async def get_incident(incident_id: str) -> dict[str, Any]:
        item = ctx.store.get_incident(incident_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return item.model_dump(mode="json")

    @app.get("/api/v1/inventory", dependencies=[Depends(require_scope("read"))])
    async def get_inventory() -> dict[str, Any]:
        if ctx.inventory is None:
            raise HTTPException(status_code=503, detail="Inventory module not initialized")
        return ctx.inventory.dump_public()

    @app.post("/api/v1/tests/{test_id}/begin", dependencies=[Depends(require_scope("test"))])
    async def begin_test(test_id: str) -> dict[str, Any]:
        if not TEST_ID_RE.fullmatch(test_id):
            raise HTTPException(status_code=422, detail=f"Invalid test_id: {test_id}")
        run = ctx.store.begin_test_run(test_id)
        ctx.active_test_id = test_id
        ctx.active_run_id = run.run_id
        active_runs[test_id] = {"run_id": run.run_id, "started_utc": run.started_utc}
        return run.model_dump(mode="json")

    @app.post("/api/v1/tests/{test_id}/end", dependencies=[Depends(require_scope("test"))])
    async def end_test(test_id: str) -> dict[str, Any]:
        if not TEST_ID_RE.fullmatch(test_id):
            raise HTTPException(status_code=422, detail=f"Invalid test_id: {test_id}")
        run_info = active_runs.pop(test_id, None)
        started_utc = run_info["started_utc"] if run_info else None
        run_id = run_info["run_id"] if run_info else (ctx.active_run_id or new_ulid())
        ended_utc = utc_now_iso()

        await ctx.bus.wait_idle(timeout_s=1.0)
        bundle = build_evidence_bundle(
            ctx.store,
            Path(ctx.config.evidence_dir),
            test_id=test_id,
            since_utc=started_utc,
            until_utc=ended_utc,
            log_paths={
                "radius": Path(ctx.config.log_sources.radius),
                "pfsense": Path(ctx.config.log_sources.pfsense),
                "wificore": Path(ctx.config.log_sources.wificore),
            },
        )
        ctx.store.complete_test_run(run_id, bundle.bundle_id, ended_utc)
        if ctx.active_test_id == test_id:
            ctx.active_test_id = None
            ctx.active_run_id = None
        return {
            "run_id": run_id,
            "test_id": test_id,
            "bundle_id": bundle.bundle_id,
            "manifest": bundle.model_dump(mode="json"),
        }

    @app.get("/api/v1/evidence/{ref_id}", dependencies=[Depends(require_scope("read"))])
    async def get_evidence_manifest(ref_id: str) -> dict[str, Any]:
        res = ctx.store.get_evidence_bundle(ref_id)
        if res is None:
            raise HTTPException(status_code=404, detail="Evidence bundle not found")
        bundle, _ = res
        return bundle.model_dump(mode="json")

    @app.get("/api/v1/evidence/{ref_id}/files/{name:path}", dependencies=[Depends(require_scope("read"))])
    async def get_evidence_file(ref_id: str, name: str) -> Response:
        res = ctx.store.get_evidence_bundle(ref_id)
        if res is None:
            raise HTTPException(status_code=404, detail="Evidence bundle not found")
        bundle, bdir = res
        item = next((i for i in bundle.items if i.name == name), None)
        if item is None:
            raise HTTPException(status_code=404, detail="Evidence file not in manifest")
        base_resolved = bdir.resolve()
        fpath = (bdir / name).resolve()
        if base_resolved not in fpath.parents:
            raise HTTPException(status_code=403, detail="Invalid evidence file path")
        if not fpath.exists():
            raise HTTPException(status_code=404, detail="Evidence file missing from disk")
        content = fpath.read_bytes()
        actual_sha = hashlib.sha256(content).hexdigest()
        if actual_sha != item.sha256:
            raise HTTPException(
                status_code=500,
                detail=f"Evidence integrity mismatch on {name}: expected {item.sha256}, got {actual_sha}",
            )
        return Response(
            content=content,
            media_type=item.type,
            headers={"X-Content-SHA256": actual_sha},
        )

    @app.get("/api/v1/integrity/verify", dependencies=[Depends(require_scope("read"))])
    async def verify_integrity() -> dict[str, Any]:
        return ctx.store.verify_integrity()

    return app
