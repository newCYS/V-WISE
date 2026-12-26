#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host (over SSH to lab VMs)
# Shared helpers for W-01..W-12 validation scripts: PASS/FAIL/SKIP output, evidence hashing, --dry-run.
set -euo pipefail

DRY_RUN=0
for arg in "${@:-}"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    "") ;;
    *) echo "ERROR: Unknown option: $arg" >&2; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ENV_FILE="${ENV_FILE:-${REPO_ROOT}/.env}"

if [[ -f "$ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  set -a
  source "$ENV_FILE"
  set +a
fi

RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
EVIDENCE_BASE="${REPO_ROOT}/${LAB_EVIDENCE_DIR:-evidence}/${RUN_ID}"

init_evidence() {
  local sid="$1"
  SCENARIO_DIR="${EVIDENCE_BASE}/${sid}"
  mkdir -p "$SCENARIO_DIR"
}

check_env_ready() {
  if [[ ! -f "$ENV_FILE" ]]; then
    return 1
  fi
  for v in WIDS_API_URL WIDS_READONLY_TOKEN LAB_SSH_KEY_FILE; do
    local val="${!v:-}"
    if [[ -z "$val" || "$val" == CHANGE_ME_* ]]; then
      return 1
    fi
  done
  return 0
}

report_result() {
  local sid="$1"
  local status="$2"
  local reason="$3"
  printf '%s: %s — %s\n' "$sid" "$status" "$reason"
  if [[ -n "${SCENARIO_DIR:-}" ]]; then
    printf '{"scenario":"%s","status":"%s","reason":"%s","ts_utc":"%s"}\n' \
      "$sid" "$status" "$reason" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "${SCENARIO_DIR}/result.json"
    (cd "$SCENARIO_DIR" && sha256sum * > SHA256SUMS 2>/dev/null || true)
  fi
  case "$status" in
    PASS|SKIP) return 0 ;;
    *) return 1 ;;
  esac
}

ssh_lab() {
  local host="$1"
  shift
  ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -i "${LAB_SSH_KEY_FILE}" "${LAB_SSH_USER:-vwise}@${host}" "$@"
}

api_get() {
  local path="$1"
  curl -fsS --cacert "${WIDS_CA_FILE:-/etc/vwise/pki/vwise-ca-chain.pem}" \
    -H "Authorization: Bearer ${WIDS_READONLY_TOKEN}" \
    "${WIDS_API_URL}${path}"
}
