"""Configuration loader for V-WISE WIDS."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class TlsConfig(BaseModel):
    cert_file: str = "/etc/vwise/pki/wids.vwise.local.crt"
    key_file: str = "/etc/vwise/pki/wids.vwise.local.key"
    ca_file: str = "/etc/vwise/pki/vwise-ca-chain.pem"


class LogSourcesConfig(BaseModel):
    radius: str = "/var/log/vwise/radius.log"
    pfsense: str = "/var/log/vwise/pfsense.log"
    wificore: str = "/var/log/vwise/wificore.log"


class WidsConfig(BaseModel):
    listen_host: str = "10.20.60.10"
    listen_port: int = 8443
    tls: TlsConfig = Field(default_factory=TlsConfig)
    db_path: str = "/var/lib/vwise/wids.db"
    evidence_dir: str = "/var/lib/vwise/evidence"
    pcap_ring_dir: str = "/var/lib/vwise/pcap_ring"
    pcap_ring_max_bytes: int = 4 * 1024 * 1024 * 1024
    inventory_path: str = "wids/config/ap_inventory.yaml"
    inventory_sig_path: str = "wids/config/ap_inventory.yaml.sig"
    inventory_pub_path: str = "wids/config/inventory.pub"
    policy_path: str = "wids/config/policy.yaml"
    tokens_path: str = "/etc/vwise/api_tokens.yaml"
    staged_low_mem: bool = False
    mode: str = "full"
    beacon_sample_s: int = 30
    max_events_batch: int = 1000
    max_frames_batch_bytes: int = 5 * 1024 * 1024
    rate_limit_per_min: int = 600
    log_sources: LogSourcesConfig = Field(default_factory=LogSourcesConfig)


def load_wids_config(path: str | Path | None = None) -> WidsConfig:
    raw: dict[str, Any] = {}
    if path is not None:
        p = Path(path)
        if p.exists():
            loaded = yaml.safe_load(p.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                raw = loaded
    cfg = WidsConfig.model_validate(raw)
    if env_mode := os.getenv("WIDS_MODE"):
        cfg.mode = env_mode
        if env_mode == "headless":
            cfg.staged_low_mem = True
    if env_db := os.getenv("WIDS_DB_PATH"):
        cfg.db_path = env_db
    if env_ev := os.getenv("WIDS_EVIDENCE_DIR"):
        cfg.evidence_dir = env_ev
    if env_ring := os.getenv("WIDS_PCAP_RING_DIR"):
        cfg.pcap_ring_dir = env_ring
    if env_tok := os.getenv("WIDS_TOKENS_PATH"):
        cfg.tokens_path = env_tok
    if env_pol := os.getenv("WIDS_POLICY_PATH"):
        cfg.policy_path = env_pol
    if env_inv := os.getenv("WIDS_INVENTORY_PATH"):
        cfg.inventory_path = env_inv
    return cfg
