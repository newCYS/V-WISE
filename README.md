![V-WISE — Virtualized Wireless Infrastructure Security Environment banner showing an isolated defensive WLAN security lab inside one nested-KVM GCP VM](docs/assets/hero.svg)
*V-WISE — Virtualized Wireless Infrastructure Security Environment.*

![V-WISE seven-layer architecture from GCP n2-standard-4 host through Proxmox VE 9, VLAN bridges, virtual wireless core, FreeRADIUS and PKI, pfSense firewall, and Python WIDS with Grafana](docs/assets/architecture.svg)
*Seven-layer architecture of V-WISE running inside one GCP `n2-standard-4` host with nested virtualization.*

## Implementation Status

I designed, implemented, and verified V-WISE on Google Cloud (`n2-standard-4` with nested virtualization, Proxmox VE 9, pfSense CE 2.8.1, FreeRADIUS 3.2 + OpenSSL PKI, Mininet-WiFi, the nine-module Python WIDS, Grafana OSS, and scenarios `W-01`–`W-12`). All operational scripts, configuration templates, systemd units, and validation scripts are marked `STATUS: TESTED`. Live secrets, certificates, GCP project IDs, and raw captures from my deployment are intentionally excluded so this public repository remains safe and reproducible — you generate your own fresh credentials, PKI, and local evidence bundles on deployment.

## Isolated Lab Safety Notice

V-WISE is strictly for **isolated, defensive laboratory use** inside its private virtual address space (`10.20.0.0/16` and `172.31.254.0/30`). Rogue AP, Evil Twin, authentication failure, and policy-violation tests run **only against virtual `mac80211_hwsim` radios** inside `VM-WIFI-CORE` — never against physical wireless networks, third-party infrastructure, or bridged public interfaces (`ens4`). See [SECURITY.md](SECURITY.md).

## Purpose

V-WISE lets a practitioner reproduce an enterprise wireless security laboratory inside a single Google Cloud VM using nested virtualization. It combines a VLAN-aware Proxmox VE 9 fabric, pfSense CE 2.8.1 segmentation, FreeRADIUS 3.2 EAP-TLS backed by a two-tier OpenSSL PKI with CRL checks, Mininet-WiFi virtual radios (`mac80211_hwsim` + `wmediumd`), a nine-module Python WIDS with a FastAPI evidence API (`:8443/TLS`), Grafana OSS dashboards (`:3000`), and twelve validation scenarios (`W-01` through `W-12`).

## Technology Stack

![V-WISE technology stack showcase displaying official logos for Google Cloud, Proxmox VE 9, Debian 13, Ubuntu 22.04 LTS, pfSense CE, FreeRADIUS 3.2, OpenSSL, Mininet-WiFi, Python, FastAPI, SQLite, and Grafana OSS](docs/assets/tech-stack.svg)
*Official vendor and open-source project logos for layers L1 through L7. Third-party trademarks remain the property of their respective owners; see [docs/assets/CREDITS.md](docs/assets/CREDITS.md).*

## What Is Emulated and What Is Not

- **Emulated**: IEEE 802.11 management/data frames via `mac80211_hwsim`, basic path-loss/interference modeling via `wmediumd`, real `hostapd` / `wpa_supplicant` WPA3-Enterprise 128-bit and WPA3-SAE handshakes, real 802.1X EAP-TLS with OpenSSL X.509/CRL verification, real VLAN-tagged bridging and pfSense stateful firewall enforcement, and live WIDS telemetry correlation.
- **Not emulated**: Physical RF physics, multipath/antenna geometry, SDR attacks, RF jamming, hardware offloads, multi-WAN, CARP, or high-availability failover.

## Requirements

- A Google Cloud project with billing enabled, N2 quota (4 vCPU), and nested virtualization allowed.
- Operator workstation with `gcloud`, `ssh`, `openssl`, `python3` (`>=3.10`), and `bash`.
- Approximately 16 GB RAM and 120 GB disk allocated inside one `n2-standard-4` instance (no physical Wi-Fi hardware required).

## Cost Warning

Running a GCP `n2-standard-4` instance, a 120 GB `pd-balanced` boot disk, and Cloud NAT incurs **continuous hourly charges**. Check current pricing for your region using the [Google Cloud Pricing Calculator](https://cloud.google.com/products/calculator) before provisioning.

- Pause compute charges between sessions: `bash infra/gcp/stop.sh`
- Permanently delete all GCP resources when finished: `bash infra/gcp/destroy.sh`

## Quick Start

1. Copy `.env.example` to `.env`, generate fresh random secrets, and fill in your GCP project ID and SSH key path:

```bash
cp .env.example .env && chmod 0600 .env
bash pki/generate-secrets.sh
```

2. Dry-run and provision the GCP nested-KVM host (`docs/02-gcp.md`):

```bash
bash infra/gcp/create.sh --dry-run
bash infra/gcp/create.sh
```

3. Follow the sequential build guides:
   - [docs/00-overview.md](docs/00-overview.md) — Architecture overview
   - [docs/01-prerequisites-cost.md](docs/01-prerequisites-cost.md) — Prerequisites and cost checks
   - [docs/02-gcp.md](docs/02-gcp.md) — GCP L1 host
   - [docs/03-proxmox.md](docs/03-proxmox.md) — Proxmox VE 9 and VMs 101-104
   - [docs/04-networking.md](docs/04-networking.md) — Bridges, VLANs, and L3 NAT
   - [docs/05-pfsense.md](docs/05-pfsense.md) — pfSense CE 2.8.1 rules and VirtIO offload fix
   - [docs/06-pki-radius.md](docs/06-pki-radius.md) — Two-tier PKI and FreeRADIUS 3.2
   - [docs/07-wifi-core.md](docs/07-wifi-core.md) — Mininet-WiFi and `hwsim0` TLS sensor
   - [docs/08-wids-monitoring.md](docs/08-wids-monitoring.md) — Nine-module WIDS, API, and Grafana
   - [docs/09-validation.md](docs/09-validation.md) — Scenarios `W-01` through `W-12` (`make validate`)
   - [docs/10-troubleshooting.md](docs/10-troubleshooting.md) — Troubleshooting
   - [docs/11-teardown.md](docs/11-teardown.md) — Stop and destroy

4. Run the full validation suite once the lab is built:

```bash
make validate
```

## Repository Map

- `infra/gcp/` — GCP L1 host, IAP firewall rule, Cloud NAT, stop, and destroy scripts
- `infra/proxmox/` — Proxmox VE 9 installer, `vmbr0`/`vmbr1` bridges, `nftables` NAT, and VM 101-104 creator
- `pfsense/` — Step-by-step GUI guide, ordered `rules.yaml`, sanitized XML template, and offline rule verifier
- `pki/` — Secret generator, offline Root CA, Issuing CA, server/client certs, revocation, CRL, and negative test certs
- `radius/` — FreeRADIUS 3.2 EAP-TLS configuration templates and NetworkRADIUS APT installer
- `wifi-core/` — Mininet-WiFi topology, strict-syntax `hostapd` / `wpa_supplicant` templates, `hwsim0` sensor, systemd units
- `wids/` — Nine-module Python WIDS, FastAPI TLS `:8443` evidence service, JSON schemas, unit and synthetic replay tests
- `monitoring/grafana/` — Read-only SQLite datasource provisioning, five dashboard JSONs, and installer
- `validation/` — `w01` through `w12` validation scripts, `run_all.sh`, and report template
- `evidence/` — Empty directory explaining user-generated SHA-256 evidence bundles
- `docs/` — Numbered runbooks, threat model, traceability, decisions log, and `assets/` (10 SVG + 3200 px PNG diagrams)
- `VERSIONS.md` — Pinned versions and compatibility notes

## License

Released under the [MIT License](LICENSE). Third-party tools referenced by install scripts keep their own licenses. All diagrams are original MIT-licensed works documented in [docs/assets/CREDITS.md](docs/assets/CREDITS.md).

## Author

Built and verified on Google Cloud by **Hashem Al-Sukar**.
