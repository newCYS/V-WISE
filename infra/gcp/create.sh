#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation (with gcloud CLI authenticated)
# Provisions Cloud Router, Cloud NAT, IAP SSH rule, and the GCP n2-standard-4 nested-KVM L1 host.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

usage() {
  echo "Usage: bash infra/gcp/create.sh [--dry-run]"
}

parse_common_flags "$@"
load_env
require_var GCP_PROJECT_ID
require_var GCP_REGION
require_var GCP_ZONE
require_var GCP_NETWORK
require_var GCP_ROUTER_NAME
require_var GCP_NAT_NAME
require_var GCP_FW_RULE_IAP
require_var GCP_NETWORK_TAG
require_var GCP_INSTANCE_NAME
require_var GCP_MACHINE_TYPE
require_var GCP_DISK_SIZE_GB
require_var GCP_DISK_TYPE
require_var GCP_MIN_CPU_PLATFORM
require_gcloud

# 1. Ensure IAP-only SSH firewall rule exists
if [[ "$DRY_RUN" -eq 1 ]]; then
  bash "${SCRIPT_DIR}/firewall.sh" --dry-run
else
  bash "${SCRIPT_DIR}/firewall.sh"
fi

# 2. Cloud Router + Cloud NAT (allows L1 egress without a public IP)
if [[ "$DRY_RUN" -eq 0 ]] && gcloud compute routers describe "$GCP_ROUTER_NAME" --project="$GCP_PROJECT_ID" --region="$GCP_REGION" >/dev/null 2>&1; then
  echo "OK: Cloud Router $GCP_ROUTER_NAME already exists."
else
  echo "INFO: Creating Cloud Router $GCP_ROUTER_NAME in $GCP_REGION"
  run_cmd gcloud compute routers create "$GCP_ROUTER_NAME" \
    --project="$GCP_PROJECT_ID" \
    --network="$GCP_NETWORK" \
    --region="$GCP_REGION"
fi

if [[ "$DRY_RUN" -eq 0 ]] && gcloud compute routers nats describe "$GCP_NAT_NAME" --project="$GCP_PROJECT_ID" --router="$GCP_ROUTER_NAME" --region="$GCP_REGION" >/dev/null 2>&1; then
  echo "OK: Cloud NAT $GCP_NAT_NAME already exists."
else
  echo "INFO: Creating Cloud NAT $GCP_NAT_NAME on $GCP_ROUTER_NAME"
  run_cmd gcloud compute routers nats create "$GCP_NAT_NAME" \
    --project="$GCP_PROJECT_ID" \
    --router="$GCP_ROUTER_NAME" \
    --region="$GCP_REGION" \
    --auto-allocate-nat-external-ips \
    --nat-all-subnet-ip-ranges
fi

# 3. L1 Debian 13 nested-virtualization VM (no public IP, canIpForward enabled)
if [[ "$DRY_RUN" -eq 0 ]] && gcloud compute instances describe "$GCP_INSTANCE_NAME" --project="$GCP_PROJECT_ID" --zone="$GCP_ZONE" >/dev/null 2>&1; then
  echo "OK: Instance $GCP_INSTANCE_NAME already exists."
else
  echo "INFO: Creating nested-KVM VM $GCP_INSTANCE_NAME ($GCP_MACHINE_TYPE, ${GCP_DISK_SIZE_GB}GB $GCP_DISK_TYPE)"
  run_cmd gcloud compute instances create "$GCP_INSTANCE_NAME" \
    --project="$GCP_PROJECT_ID" \
    --zone="$GCP_ZONE" \
    --network="$GCP_NETWORK" \
    --machine-type="$GCP_MACHINE_TYPE" \
    --image-family=debian-13 \
    --image-project=debian-cloud \
    --boot-disk-size="${GCP_DISK_SIZE_GB}GB" \
    --boot-disk-type="$GCP_DISK_TYPE" \
    --enable-nested-virtualization \
    --can-ip-forward \
    --min-cpu-platform="$GCP_MIN_CPU_PLATFORM" \
    --no-address \
    --tags="$GCP_NETWORK_TAG" \
    --metadata=enable-oslogin=TRUE,serial-port-enable=TRUE \
    --no-shielded-secure-boot
fi

echo "Done (DRY_RUN=${DRY_RUN})."
echo "WARNING: This VM accrues GCP billing while running. Stop with infra/gcp/stop.sh when idle."
