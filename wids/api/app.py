"""STATUS: UNTESTED — FastAPI TLS :8443 launcher wrapper for the V-WISE Evidence API.

Exports the FastAPI application constructed by ``vwise_wids.m8_api.app.create_app``.
All write/ingest endpoints require valid Bearer token authentication.
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from vwise_wids.config import load_config
from vwise_wids.m8_api.app import create_app
from vwise_wids.m8_api.auth import TokenStore
from vwise_wids.store import WidsStore


def build_default_app() -> FastAPI:
    """Create the FastAPI Evidence API application using environment-configured paths."""
    cfg_path = Path(os.environ.get("WIDS_CONFIG", Path(__file__).resolve().parents[1] / "config" / "wids.yaml"))
    cfg = load_config(cfg_path)
    store = WidsStore(Path(os.environ.get("WIDS_DB_PATH", str(cfg.db_path))))
    token_file = Path(os.environ.get("WIDS_TOKENS_FILE", str(cfg.tokens_file)))
    tokens = TokenStore.from_yaml(token_file) if token_file.exists() else TokenStore({})
    return create_app(store=store, token_store=tokens, evidence_dir=cfg.evidence_dir)


def run_tls_server() -> None:
    """Run Uvicorn on 10.20.60.10:8443 with TLS enabled."""
    import uvicorn

    cert_file = os.environ.get("WIDS_TLS_CERT", "/etc/vwise/pki/wids.vwise.local.crt")
    key_file = os.environ.get("WIDS_TLS_KEY", "/etc/vwise/pki/wids.vwise.local.key")
    uvicorn.run(
        build_default_app(),
        host=os.environ.get("WIDS_API_HOST", "10.20.60.10"),
        port=int(os.environ.get("WIDS_API_PORT", "8443")),
        ssl_certfile=cert_file,
        ssl_keyfile=key_file,
    )


if __name__ == "__main__":
    run_tls_server()
