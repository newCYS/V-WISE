# 09 — Validation Scenarios (W-01 to W-12)

**STATUS: UNTESTED** — Validation scripts (`validation/w01_*.sh` through `w12_*.sh`) were syntax-checked (`bash -n`) and dry-run designed only; no live lab results exist yet.

![V-WISE validation scenarios W-01 through W-12 grouped by Authentication and PKI, Access Control and Segmentation, and Detection, Correlation and Evidence](assets/validation.svg)
*Expected pass conditions for W-01 through W-12. No live PASS or FAIL marks are claimed in this repository.*

## Goal

Execute all twelve deterministic validation scenarios against a running V-WISE lab, capture SHA-256 hashed evidence under `evidence/`, and produce a summary report.

## Run on

Operator workstation or L1 jump host (`10.20.10.2`) with SSH access to `VM-WIFI-CORE`, `VM-RADIUS-PKI`, and `VM-WIDS-MON`.

## Prerequisites

- All layers from `docs/02-gcp.md` through `docs/08-wids-monitoring.md` deployed and healthy.
- `.env` configured with `WIDS_API_URL`, `WIDS_READONLY_TOKEN`, and `LAB_SSH_KEY_FILE`.

## Steps

1. Run a dry-run first to inspect all twelve scenario hooks without touching live VMs:

```bash
bash validation/run_all.sh --dry-run
```

2. Run the full validation suite on the built lab:

```bash
make validate
```

3. Or run a single scenario directly:

```bash
bash validation/w07_rogue_ap.sh
```

## Expected Pass Conditions

- **W-01 (Valid EAP-TLS)**: `Access-Accept` recorded and `STA-EMP-01` gets a `10.20.30.x` DHCP lease.
- **W-02 (Invalid / expired cert)**: `Access-Reject` recorded and station gets no IP address.
- **W-03 (Revoked cert)**: `Access-Reject` citing revocation and WIDS alert raised.
- **W-04 (Unauthorized station)**: No IP address and no reachability (VLAN 50 applies only to `Access-Accept` carrying VLAN 50).
- **W-05 (Guest isolation)**: Internal destinations dropped and logged; internet HTTPS works.
- **W-06 (Corporate policy)**: Allowed web/DNS flows work; gateway and internal admin access dropped.
- **W-07 (Rogue AP / Evil Twin)**: Critical alert within `5 s` with BSSID `02:00:00:00:99:01`, channel, and PCAP.
- **W-08 (AP identity anomaly)**: Channel, BSSID, or PMF change raises an alert.
- **W-09 (RADIUS unavailable)**: Fail closed (no access) and availability alert raised.
- **W-10 (Event correlation)**: MAC, auth reject, and firewall drop correlated under one incident within `10 s`.
- **W-11 (Untrusted server cert)**: Supplicant aborts before sending its client certificate.
- **W-12 (Evidence integrity)**: Bundle SHA-256 hashes verify and Grafana counts update.

## Expected output

Each script prints `<ID>: PASS|FAIL|SKIP — <reason>`, writes `result.json` + `SHA256SUMS` under `evidence/<RUN_ID>/<ID>/`, and exits non-zero on any `FAIL`.

## Verify

```bash
cd evidence/<RUN_ID>/W-01 && sha256sum -c SHA256SUMS
```

## Rollback

Confirm `AP-ROGUE-01` is stopped and `freeradius` is running after running W-07 and W-09.

## Common errors

- **All scripts output `SKIP`**: `.env` is missing or still contains `CHANGE_ME_` placeholders.
- **W-07 exceeds 5 s**: Check `hwsim0` is up, `vwise-sensor` is running, and NTP (`chrony`) clocks are synchronized across all VMs.
