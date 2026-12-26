#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation (with gcloud CLI authenticated)
# Destroys the V-WISE L1 VM, Cloud NAT, Cloud Router, and IAP SSH firewall rule.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

usage() {
  echo "Usage: bash infra/gcp/destroy.sh [--dry-run] [--yes]"
}

parse_common_flags "$@"
load_env
require_var GCP_PROJECT_ID
require_var GCP_REGION
require_var GCP_ZONE
require_var GCP_INSTANCE_NAME
require_var GCP_ROUTER_NAME
require_var GCP_NAT_NAME
require_var GCP_FW_RULE_IAP
require_gcloud

if [[ "$DRY_RUN" -eq 0 && "$ASSUME_YES" -eq 0 ]]; then
  echo "WARNING: This permanently deletes:"
  echo "  - VM: $GCP_INSTANCE_NAME ($GCP_ZONE)"
  echo "  - Cloud NAT: $GCP_NAT_NAME"
  echo "  - Cloud Router: $GCP_ROUTER_NAME ($GCP_REGION)"
  echo "  - Firewall rule: $GCP_FW_RULE_IAP"
  read -r -p "Type DESTROY to confirm: " confirm
  if [[ "$confirm" != "DESTROY" ]]; then
    echo "Aborted."
    exit 1
  fi
fi

if [[ "$DRY_RUN" -eq 1 ]] || gcloud compute instances describe "$GCP_INSTANCE_NAME" --project="$GCP_PROJECT_ID" --zone="$GCP_ZONE" >/dev/null 2>&1; then
  run_cmd gcloud compute instances delete "$GCP_INSTANCE_NAME" \
    --project="$GCP_PROJECT_ID" --zone="$GCP_ZONE" --quiet
else
  echo "OK: Instance $GCP_INSTANCE_NAME already absent."
fi

if [[ "$DRY_RUN" -eq 1 ]] || gcloud compute routers nats describe "$GCP_NAT_NAME" --project="$GCP_PROJECT_ID" --router="$GCP_ROUTER_NAME" --region="$GCP_REGION" >/dev/null 2>&1; then
  run_cmd gcloud compute routers nats delete "$GCP_NAT_NAME" \
    --project="$GCP_PROJECT_ID" --router="$GCP_ROUTER_NAME" --region="$GCP_REGION" --quiet
else
  echo "OK: Cloud NAT $GCP_NAT_NAME already absent."
fi

if [[ "$DRY_RUN" -eq 1 ]] || gcloud compute routers describe "$GCP_ROUTER_NAME" --project="$GCP_PROJECT_ID" --region="$GCP_REGION" >/dev/null 2>&1; then
  run_cmd gcloud compute routers delete "$GCP_ROUTER_NAME" \
    --project="$GCP_PROJECT_ID" --region="$GCP_REGION" --quiet
else
  echo "OK: Cloud Router $GCP_ROUTER_NAME already absent."
fi

if [[ "$DRY_RUN" -eq 1 ]] || gcloud compute firewall-rules describe "$GCP_FW_RULE_IAP" --project="$GCP_PROJECT_ID" >/dev/null 2>&1; then
  run_cmd gcloud compute firewall-rules delete "$GCP_FW_RULE_IAP" \
    --project="$GCP_PROJECT_ID" --quiet
else
  echo "OK: Firewall rule $GCP_FW_RULE_IAP already absent."
fi

echo "Done (DRY_RUN=${DRY_RUN}). Verify zero residual disks/addresses in GCP Billing and Compute Engine."
