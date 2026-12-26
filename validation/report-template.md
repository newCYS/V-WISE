# V-WISE Validation Report Template

Copy or let `validation/run_all.sh` generate a timestamped report under `validation/reports/` (git-ignored).

## Run Metadata

- **Run ID**: `<YYYYMMDDTHHMMSSZ>`
- **Operator**: `<name or alias>`
- **GCP zone and machine type**: `<e.g. us-central1-a / n2-standard-4>`
- **Proxmox VE version**: `<pveversion output>`
- **pfSense CE version**: `<2.8.1 or fallback>`
- **FreeRADIUS version**: `<freeradius -v output>`
- **Mininet-WiFi commit**: `<commit SHA>`
- **Evidence bundle root**: `evidence/<RUN_ID>/`

## Scenario Outcomes

- **W-01 (Valid EAP-TLS)**: `<PASS / FAIL / SKIP>` — `<reason and SHA-256 reference>`
- **W-02 (Invalid / expired cert)**: `<PASS / FAIL / SKIP>` — `<reason and SHA-256 reference>`
- **W-03 (Revoked cert)**: `<PASS / FAIL / SKIP>` — `<reason and SHA-256 reference>`
- **W-04 (Unauthorized station)**: `<PASS / FAIL / SKIP>` — `<reason and SHA-256 reference>`
- **W-05 (Guest isolation)**: `<PASS / FAIL / SKIP>` — `<reason and SHA-256 reference>`
- **W-06 (Corporate policy)**: `<PASS / FAIL / SKIP>` — `<reason and SHA-256 reference>`
- **W-07 (Rogue AP / Evil Twin)**: `<PASS / FAIL / SKIP>` — `<reason, detection ms, PCAP hash>`
- **W-08 (AP identity anomaly)**: `<PASS / FAIL / SKIP>` — `<reason and alert ID>`
- **W-09 (RADIUS unavailable)**: `<PASS / FAIL / SKIP>` — `<reason and alert ID>`
- **W-10 (Event correlation)**: `<PASS / FAIL / SKIP>` — `<reason and incident ID>`
- **W-11 (Untrusted server cert)**: `<PASS / FAIL / SKIP>` — `<reason and supplicant log hash>`
- **W-12 (Evidence integrity)**: `<PASS / FAIL / SKIP>` — `<bundle hash verification result>`

## Notes

- Record any deviations, fallback profiles used (e.g., WPA2-Enterprise fallback or pfSense 2.7.2), or open issues.
