# 00 — Overview

**STATUS: UNTESTED** — Reference documentation generated from the V-WISE design specification and official vendor docs.

![V-WISE seven-layer architecture showing GCP host, Proxmox VE 9, VLAN bridges, virtual wireless core, FreeRADIUS and PKI, pfSense firewall, and Python WIDS with Grafana](assets/architecture.svg)
*Seven-layer architecture of V-WISE running inside one GCP `n2-standard-4` host with nested virtualization.*

## Goal

Understand the V-WISE seven-layer architecture, scope boundaries, and build sequence before provisioning any cloud resources.

## Run on

Operator workstation (reading only; no commands execute against cloud infrastructure).

## Prerequisites

- Familiarity with Linux networking, VLAN tagging (IEEE 802.1Q), and SSH.
- A Google Cloud account with billing enabled and nested virtualization permitted by organization policy (only when you are ready to deploy).

## Steps

1. Review the seven layers in order:
   - **L1 — Cloud Host**: GCP `n2-standard-4` (4 vCPU, 16 GB RAM, 120 GB `pd-balanced`), nested KVM, `canIpForward`, no public IP.
   - **L2 — Hypervisor**: Proxmox VE 9.x on Debian 13 (Trixie), LVM-thin storage (no ZFS or Ceph).
   - **L3 — Virtual Switching**: `vmbr0` transit (`172.31.254.0/30`, MTU `1460`) and VLAN-aware `vmbr1` (tags `10-60`). Never bridge guests onto `ens4`.
   - **L4 — Wireless Core**: `VM-WIFI-CORE` (VM 103) running Mininet-WiFi, `mac80211_hwsim`, `wmediumd`, `hostapd`, `wpa_supplicant`, and the passive `hwsim0` TLS frame sensor.
   - **L5 — AAA & PKI**: `VM-RADIUS-PKI` (VM 102) running FreeRADIUS 3.2 EAP-TLS and a two-tier OpenSSL PKI with CRL checks.
   - **L6 — Enforcement**: `VM-PFSENSE-GW` (VM 101) running pfSense CE 2.8.1 for inter-VLAN routing, default deny, NAT, DHCP, DNS, and RFC 5424 syslog.
   - **L7 — WIDS & Monitoring**: `VM-WIDS-MON` (VM 104) running the nine-module Python WIDS, FastAPI evidence API (`:8443/TLS`), SQLite store, and Grafana OSS (`:3000`).
2. Follow the numbered guides in `docs/` sequentially from `01-prerequisites-cost.md` through `11-teardown.md`.

## Expected output

A clear mental model of the lab before running any billable script.

## Verify

Confirm you can locate the matching guide for each layer in `docs/` and have read `SECURITY.md` and `VERSIONS.md`.

## Rollback

No resources created at this stage.

## Common errors

- **Expecting physical RF fidelity**: V-WISE uses `mac80211_hwsim` and `wmediumd`; it does not emulate physical RF physics, jamming, SDRs, or high availability.
- **Skipping the safety boundary**: Never run rogue AP templates or tests against physical wireless interfaces or external networks.
