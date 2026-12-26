#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation (with gcloud CLI authenticated)
# Creates the IAP-only SSH firewall rule for the V-WISE L1 host (no 0.0.0.0/0).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

usage() {
  echo "Usage: bash infra/gcp/firewall.sh [--dry-run]"
}

parse_common_flags "$@"
load_env
require_var GCP_PROJECT_ID
require_var GCP_NETWORK
require_var GCP_FW_RULE_IAP
require_var GCP_NETWORK_TAG
require_gcloud

if [[ "$DRY_RUN" -eq 0 ]] && gcloud compute firewall-rules describe "$GCP_FW_RULE_IAP" --project="$GCP_PROJECT_ID" >/dev/null 2>&1; then
  echo "OK: Firewall rule $GCP_FW_RULE_IAP already exists (no change)."
  exit 0
fi

echo "INFO: Creating IAP-only SSH ingress rule (35.235.240.0/20 -> tcp:22, tag=${GCP_NETWORK_TAG})"
run_cmd gcloud compute firewall-rules create "$GCP_FW_RULE_IAP" \
  --project="$GCP_PROJECT_ID" \
  --network="$GCP_NETWORK" \
  --direction=INGRESS \
  --action=allow \
  --rules=tcp:22 \
  --source-ranges=35.235.240.0/20 \
  --target-tags="$GCP_NETWORK_TAG" \
  --description="V-WISE IAP TCP forwarding SSH access only (no public SSH)"

echo "Done (DRY_RUN=${DRY_RUN})."
