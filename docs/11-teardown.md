# 11 — Stopping and Destroying the Lab (Teardown)

**STATUS: UNTESTED** — Scripts were syntax-checked (`bash -n`) only; not executed against a live GCP project.

## Goal

Stop the GCP host cleanly between sessions to cut compute charges, or permanently destroy every cloud resource and verify zero ongoing billing.

## Run on

Operator workstation (with `gcloud` CLI authenticated).

## Prerequisites

- `.env` populated with the `GCP_PROJECT_ID`, `GCP_REGION`, `GCP_ZONE`, and resource names used during provisioning.
- Copy any local evidence bundles you want to keep before destroying the host.

## Steps

### Option A — Pause between sessions (keeps disk and lab state)

```bash
bash infra/gcp/stop.sh --dry-run
bash infra/gcp/stop.sh
```

Note: Persistent disk (`120 GB pd-balanced`) and Cloud NAT continue to accrue minor charges while the VM is stopped.

### Option B — Full teardown (deletes VM, Cloud NAT, Cloud Router, firewall rule)

```bash
bash infra/gcp/destroy.sh --dry-run
bash infra/gcp/destroy.sh
```

Type `DESTROY` when prompted (or pass `--yes` for non-interactive automation).

## Expected output

- `stop.sh`: VM transitions to `TERMINATED`.
- `destroy.sh`: VM, Cloud NAT, Cloud Router, and IAP SSH firewall rule are deleted.

## Verify

```bash
gcloud compute instances list --project="$GCP_PROJECT_ID"
gcloud compute disks list --project="$GCP_PROJECT_ID"
gcloud compute routers list --project="$GCP_PROJECT_ID"
gcloud compute firewall-rules list --project="$GCP_PROJECT_ID" --filter="name=vwise-allow-iap-ssh"
```

Confirm zero V-WISE resources remain, and inspect **GCP Console -> Billing -> Reports** the next day.

## Rollback

Teardown via `destroy.sh` is irreversible. Rebuild from scratch starting at `docs/02-gcp.md` (use a fresh PKI and freshly generated secrets).

## Common errors

- **Orphaned disk or Cloud NAT**: Always run `gcloud compute disks list` and `gcloud compute addresses list` after `destroy.sh` to catch any leftover billable items.
