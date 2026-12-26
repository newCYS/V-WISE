# Diagram and Asset Credits

All technical diagrams and the hero banner in `docs/assets/` are **original works** generated deterministically from the V-WISE design specification by `docs/assets/src/generate_diagrams.py` (MIT License, Copyright (c) 2026 Hashem Al-Sukar).

No AI image generators and no third-party trademarked logos were used.

## Asset List

- `hero.svg` / `hero.png` — V-WISE project banner and summary pills.
- `architecture.svg` / `architecture.png` — Seven-layer V-WISE architecture overview.
- `gcp-nesting.svg` / `gcp-nesting.png` — GCP `n2-standard-4`, Proxmox VE 9, host reserve, and VM 101-104 resource allocations.
- `network.svg` / `network.png` — L3 `ens4` MASQUERADE, `vmbr0` transit `/30`, `vmbr1` VLAN-aware bridge, VLANs 10-60 subnets and gateways.
- `firewall-zones.svg` / `firewall-zones.png` — pfSense CE 2.8.1 trust zones, first-match-wins ordering, allowed and blocked flows.
- `wifi-topology.svg` / `wifi-topology.png` — `VM-WIFI-CORE` virtual radios, APs, stations, rogue AP, and `hwsim0` passive TLS sensor.
- `eap-tls-flow.svg` / `eap-tls-flow.png` — 802.1X EAP-TLS happy path and failure paths (invalid/expired/revoked cert, untrusted server cert, RADIUS unavailable).
- `pki-chain.svg` / `pki-chain.png` — Offline Root CA, Issuing CA, server/client/WIDS leaves, CRL, and negative test certificates.
- `wids-pipeline.svg` / `wids-pipeline.png` — Telemetry sources, nine Python WIDS modules, SQLite store, SHA-256 evidence bundles, and Grafana OSS.
- `validation.svg` / `validation.png` — Validation scenarios W-01 through W-12 grouped by domain showing expected pass conditions only.

## Font Stack

Diagrams specify the standard CSS font stack `Inter, 'Segoe UI', system-ui, -apple-system, sans-serif` (and monospace `JetBrains Mono, Consolas, 'Courier New', monospace`). No font files are bundled.
