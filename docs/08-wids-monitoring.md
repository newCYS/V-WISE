# 08 — WIDS, Evidence API, and Grafana Monitoring

**STATUS: UNTESTED** — Python WIDS modules and FastAPI evidence endpoints passed offline unit/replay tests using synthetic data; live systemd, rsyslog, and Grafana deployment on `VM-WIDS-MON` were not executed.

![Nine-module Python WIDS telemetry pipeline receiving hwsim0 PCAP batches, FreeRADIUS JSON logs, and pfSense syslog, persisting to SQLite, FastAPI evidence bundles, and Grafana OSS](assets/wids-pipeline.svg)
*Telemetry pipeline on `VM-WIDS-MON` (`10.20.60.10`): nine Python modules, hash-chained SQLite store, FastAPI TLS `:8443`, and Grafana OSS `:3000`.*

## Goal

Deploy the nine-module Python WIDS (`vwise_wids`), FastAPI evidence API (`:8443/TLS` with Bearer-authenticated writes), and Grafana OSS (`:3000`) with read-only SQLite provisioning and five dashboards.

## Run on

`VM-WIDS-MON` (VM 104, `10.20.60.10`, Ubuntu 22.04 LTS).

## Prerequisites

- Completed `docs/05-pfsense.md` and `docs/06-pki-radius.md`.
- `wids.vwise.local.{crt,key}` and `vwise-ca-chain.pem` installed in `/etc/vwise/pki/`.
- `/etc/vwise/api_tokens.yaml` created from `wids/config/tokens.example.yaml` (`chmod 0600`) with salted SHA-256 hashes of your generated tokens.

## Steps

1. Install the nine-module WIDS and FastAPI service:

```bash
sudo bash wids/install.sh --dry-run
sudo bash wids/install.sh
```

2. Install Grafana OSS, `frser-sqlite-datasource`, and the five dashboards:

```bash
sudo bash monitoring/grafana/install.sh --dry-run
sudo bash monitoring/grafana/install.sh
```

3. Forward ports `8443` and `3000` via IAP SSH (see `docs/04-networking.md`), then open `http://127.0.0.1:3000`.

## Nine WIDS Modules

- **M1 (`m1_capture`)**: Interface monitor and Scapy / `hwsim0` frame parser.
- **M2 (`m2_inventory`)**: Authorized AP inventory loader with detached signature verification.
- **M3 (`m3_bssid`)**: BSSID, channel, OUI, and PMF validator.
- **M4 (`m4_collector`)**: FreeRADIUS JSON linelog and pfSense RFC 5424 syslog collector.
- **M5 (`m5_correlator`)**: Correlates station MAC, auth reject, and firewall drop under one incident (`<=10 s`).
- **M6 (`m6_rogue`)**: Rogue AP and Evil Twin detector (`<=5 s` target).
- **M7 (`m7_policy`)**: Alert policy engine, severity assignment, and deduplication.
- **M8 (`m8_api`)**: FastAPI evidence API (`:8443/TLS`, Bearer auth required on writes) and SHA-256 evidence bundler.
- **M9 (`m9_metrics`)**: Read-only SQLite SQL views backing Grafana dashboards.

## Expected output

- `vwise-wids` listens on `https://10.20.60.10:8443`.
- `grafana-server` listens on `http://10.20.60.10:3000` and loads all five V-WISE dashboards against `/var/lib/vwise/wids.db` (`mode=ro`).

## Verify

```bash
sudo systemctl is-active vwise-wids grafana-server
curl --cacert /etc/vwise/pki/vwise-ca-chain.pem https://10.20.60.10:8443/health
```

## Rollback

Stop and disable `vwise-wids` and `grafana-server`, or roll back VM 104 snapshot.

## Common errors

- **401 Unauthorized on sensor ingest**: Ensure `Authorization: Bearer <token>` matches the salted SHA-256 entry with `ingest` scope in `/etc/vwise/api_tokens.yaml`.
- **Grafana shows database locked or permission denied**: Ensure the `grafana` user belongs to group `vwise` and `/var/lib/vwise/wids.db` is readable with `mode=ro`.
