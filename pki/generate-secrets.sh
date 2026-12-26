#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation (before running GCP/Proxmox/PKI scripts)
# Populates .env with cryptographically random secrets, replacing CHANGE_ME_ secret placeholders.
set -euo pipefail

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    *) echo "Usage: bash pki/generate-secrets.sh [--dry-run]" >&2; exit 1 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_EXAMPLE="${REPO_ROOT}/.env.example"
ENV_FILE="${ENV_FILE:-${REPO_ROOT}/.env}"

if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl is required to generate random secrets." >&2
  exit 1
fi

rand_b64url() {
  openssl rand -base64 "$1" | tr '+/' '-_' | tr -d '=\n'
}

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "+ create or update ${ENV_FILE} from ${ENV_EXAMPLE} with fresh random secrets (chmod 0600)"
  echo "+ keys replaced if still CHANGE_ME_:"
  echo "  PKI_ROOT_PASSPHRASE, RADIUS_SHARED_SECRET, GUEST_SAE_PASSPHRASE,"
  echo "  WIDS_SENSOR_TOKEN, WIDS_ADMIN_TOKEN, WIDS_READONLY_TOKEN, GRAFANA_ADMIN_PASSWORD"
  exit 0
fi

if [[ ! -f "$ENV_FILE" ]]; then
  cp "$ENV_EXAMPLE" "$ENV_FILE"
  echo "INFO: Created $ENV_FILE from .env.example"
fi

chmod 0600 "$ENV_FILE"

replace_if_placeholder() {
  local key="$1"
  local val="$2"
  if grep -q "^${key}=CHANGE_ME_" "$ENV_FILE"; then
    local tmp
    tmp="$(mktemp)"
    awk -v k="$key" -v v="$val" 'index($0, k "=") == 1 { print k "=" v; next } { print }' "$ENV_FILE" > "$tmp"
    mv "$tmp" "$ENV_FILE"
    chmod 0600 "$ENV_FILE"
    echo "INFO: Generated random value for $key"
  else
    echo "OK: $key already customized (left unchanged)."
  fi
}

replace_if_placeholder "PKI_ROOT_PASSPHRASE" "$(rand_b64url 32)"
replace_if_placeholder "RADIUS_SHARED_SECRET" "$(rand_b64url 32)"
replace_if_placeholder "GUEST_SAE_PASSPHRASE" "$(rand_b64url 18)"
replace_if_placeholder "WIDS_SENSOR_TOKEN" "$(rand_b64url 32)"
replace_if_placeholder "WIDS_ADMIN_TOKEN" "$(rand_b64url 32)"
replace_if_placeholder "WIDS_READONLY_TOKEN" "$(rand_b64url 32)"
replace_if_placeholder "GRAFANA_ADMIN_PASSWORD" "$(rand_b64url 20)"

echo "Done. Set GCP_PROJECT_ID and LAB_SSH_KEY_FILE manually in $ENV_FILE (never print or commit .env)."
