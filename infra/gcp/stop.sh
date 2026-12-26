#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation (with gcloud CLI authenticated)
# Stops the V-WISE L1 GCP instance cleanly to halt compute charges (disk remains billed).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

usage() {
  echo "Usage: bash infra/gcp/stop.sh [--dry-run]"
}

parse_common_flags "$@"
load_env
require_var GCP_PROJECT_ID
require_var GCP_ZONE
require_var GCP_INSTANCE_NAME
require_gcloud

if [[ "$DRY_RUN" -eq 0 ]]; then
  status="$(gcloud compute instances describe "$GCP_INSTANCE_NAME" --project="$GCP_PROJECT_ID" --zone="$GCP_ZONE" --format='value(status)' 2>/dev/null || echo "NOT_FOUND")"
  if [[ "$status" == "TERMINATED" || "$status" == "STOPPED" ]]; then
    echo "OK: Instance $GCP_INSTANCE_NAME is already stopped ($status)."
    exit 0
  fi
  if [[ "$status" == "NOT_FOUND" ]]; then
    echo "INFO: Instance $GCP_INSTANCE_NAME does not exist."
    exit 0
  fi
fi

echo "INFO: Stopping GCP instance $GCP_INSTANCE_NAME in $GCP_ZONE"
run_cmd gcloud compute instances stop "$GCP_INSTANCE_NAME" \
  --project="$GCP_PROJECT_ID" \
  --zone="$GCP_ZONE"

echo "Done (DRY_RUN=${DRY_RUN}). Disk and Cloud NAT still incur minor charges until destroy.sh runs."
