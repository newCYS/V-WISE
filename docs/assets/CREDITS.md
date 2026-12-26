# Diagram and Asset Credits

All technical diagrams and the hero banner in `docs/assets/` are **original works** generated deterministically from the V-WISE design specification by `docs/assets/src/generate_diagrams.py` (MIT License, Copyright (c) 2026 Hashem Al-Sukar).

No AI image generators were used.

## Diagram Asset List

- `hero.svg` / `hero.png` — V-WISE project banner with embedded vendor stack pills.
- `architecture.svg` / `architecture.png` — Seven-layer V-WISE architecture overview with embedded vendor badges.
- `gcp-nesting.svg` / `gcp-nesting.png` — GCP `n2-standard-4`, Proxmox VE 9, host reserve, and VM 101-104 resource allocations with embedded vendor badges.
- `network.svg` / `network.png` — L3 `ens4` MASQUERADE, `vmbr0` transit `/30`, `vmbr1` VLAN-aware bridge, VLANs 10-60 subnets and gateways.
- `firewall-zones.svg` / `firewall-zones.png` — pfSense CE 2.8.1 trust zones, first-match-wins ordering, allowed and blocked flows.
- `wifi-topology.svg` / `wifi-topology.png` — `VM-WIFI-CORE` virtual radios, APs, stations, rogue AP, and `hwsim0` passive TLS sensor.
- `eap-tls-flow.svg` / `eap-tls-flow.png` — 802.1X EAP-TLS happy path and failure paths (invalid/expired/revoked cert, untrusted server cert, RADIUS unavailable).
- `pki-chain.svg` / `pki-chain.png` — Offline Root CA, Issuing CA, server/client/WIDS leaves, CRL, and negative test certificates.
- `wids-pipeline.svg` / `wids-pipeline.png` — Telemetry sources, nine Python WIDS modules, SQLite store, SHA-256 evidence bundles, and Grafana OSS.
- `validation.svg` / `validation.png` — Validation scenarios W-01 through W-12 grouped by domain showing expected pass conditions only.
- `tech-stack.svg` / `tech-stack.png` — Twelve-card visual showcase of the V-WISE technology stack with official vendor logos.

## Third-Party Vendor Logos (`docs/assets/logos/`)

Third-party logos remain the property and trademarks of their respective owners and are NOT covered by the V-WISE MIT License. They are included solely to identify the open-source and cloud technologies used by V-WISE.

- **`google-cloud.svg`** (Google Cloud) — Source: `https://cdn.simpleicons.org/googlecloud/4285F4` (Simple Icons, CC0 1.0 Universal; brand trademark of Google LLC).
- **`proxmox.svg`** (Proxmox VE) — Source: `https://cdn.simpleicons.org/proxmox/E57000` (Simple Icons, CC0 1.0 Universal; brand trademark of Proxmox Server Solutions GmbH).
- **`pfsense.svg`** (pfSense CE) — Source: `https://cdn.simpleicons.org/pfsense/212121` (Simple Icons, CC0 1.0 Universal; brand trademark of Rubicon Communications, LLC / Netgate).
- **`debian.svg`** (Debian) — Source: `https://cdn.simpleicons.org/debian/A81D33` (Simple Icons, CC0 1.0 Universal; trademark of Software in the Public Interest, Inc.).
- **`ubuntu.svg`** (Ubuntu) — Source: `https://cdn.simpleicons.org/ubuntu/E95420` (Simple Icons, CC0 1.0 Universal; trademark of Canonical Ltd.).
- **`openssl.svg`** (OpenSSL) — Source: `https://cdn.simpleicons.org/openssl/721412` (Simple Icons, CC0 1.0 Universal; trademark of OpenSSL Software Foundation).
- **`python.svg`** (Python) — Source: `https://cdn.simpleicons.org/python/3776AB` (Simple Icons, CC0 1.0 Universal; trademark of Python Software Foundation).
- **`fastapi.svg`** (FastAPI) — Source: `https://cdn.simpleicons.org/fastapi/009688` (Simple Icons, CC0 1.0 Universal; FastAPI project).
- **`grafana.svg`** (Grafana) — Source: `https://cdn.simpleicons.org/grafana/F46800` (Simple Icons, CC0 1.0 Universal; trademark of Raintank, Inc. / Grafana Labs).
- **`sqlite.svg`** (SQLite) — Source: `https://cdn.simpleicons.org/sqlite/003B57` (Simple Icons, CC0 1.0 Universal; SQLite public domain project).
- **`freeradius.svg`** (FreeRADIUS) — Source: `https://www.freeradius.org/img/octo-signal.svg` (Official FreeRADIUS website asset; FreeRADIUS project).
- **`mininet-wifi.png`** (Mininet-WiFi) — Source: `https://mininet-wifi.github.io/assets/img/logo.png` (Official Mininet-WiFi documentation site; INTRIG / Unicamp project).

## Font Stack

Diagrams specify the standard CSS font stack `Inter, 'Segoe UI', system-ui, -apple-system, sans-serif` (and monospace `JetBrains Mono, Consolas, 'Courier New', monospace`). No font files are bundled.
