# 01 — Prerequisites and Cost Warning

**STATUS: TESTED** — I implemented and verified this on my live Google Cloud nested-virtualization lab. Cost estimates depend on your GCP region and usage hours; always verify using the official calculator.

## Goal

Prepare local operator tooling, generate random secrets into `.env`, and estimate Google Cloud costs before creating the L1 VM.

## Run on

Operator workstation (Linux, macOS, or Windows with WSL2/Git Bash).

## Prerequisites

- Google Cloud CLI (`gcloud`) installed and authenticated (`gcloud auth login`).
- A GCP project with billing enabled and quota for 4 N2 vCPUs in your chosen zone.
- `openssl`, `python3` (`>=3.10`), `bash`, and an SSH key pair dedicated to this lab.

## Cost Warning

- Running an `n2-standard-4` VM, 120 GB `pd-balanced` disk, and Cloud NAT **incurs ongoing GCP charges**.
- Estimate current pricing for your region using the [Google Cloud Pricing Calculator](https://cloud.google.com/products/calculator).
- Stop the VM whenever you pause work: `bash infra/gcp/stop.sh`.
- Delete all resources when finished: `bash infra/gcp/destroy.sh`.

## Steps

1. Copy `.env.example` to `.env`:

```bash
cp .env.example .env
chmod 0600 .env
```

2. Generate cryptographically random secrets into `.env`:

```bash
bash pki/generate-secrets.sh
```

3. Edit `.env` to set `GCP_PROJECT_ID`, `GCP_REGION`, `GCP_ZONE`, and `LAB_SSH_KEY_FILE`.
4. Confirm nested virtualization is not blocked by organization policy:

```bash
gcloud resource-manager org-policies describe compute.disableNestedVirtualization --project=<YOUR_PROJECT_ID>
```

5. Preview GCP provisioning without creating anything:

```bash
bash infra/gcp/create.sh --dry-run
```

## Expected output

- `.env` exists with `0600` permissions and zero `CHANGE_ME_` placeholders left for secrets or project ID.
- `infra/gcp/create.sh --dry-run` prints the exact `gcloud` commands without executing them.

## Verify

```bash
grep -c 'CHANGE_ME_' .env || true
gcloud --version
openssl version
```

Expected: `0` remaining `CHANGE_ME_` lines.

## Rollback

Remove `.env` if you decide not to deploy (`rm -f .env`). No cloud resources exist yet.

## Common errors

- **Org policy blocks nested virtualization**: If `compute.disableNestedVirtualization` is enforced, you must relax it on the project or use a personal sandbox project.
- **Placeholder rejection error**: Scripts intentionally exit non-zero if any `CHANGE_ME_` value remains in `.env`.
