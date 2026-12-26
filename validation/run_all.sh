#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# Runs validation scenarios W-01 through W-12, writes a summary report, and exits non-zero on any FAIL.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
export RUN_ID

ARGS=("$@")
SCRIPTS=(
  w01_valid_eap_tls.sh
  w02_invalid_cert.sh
  w03_revoked_cert.sh
  w04_unauth_station.sh
  w05_guest_isolation.sh
  w06_corp_policy.sh
  w07_rogue_ap.sh
  w08_ap_identity_anomaly.sh
  w09_radius_unavailable.sh
  w10_event_correlation.sh
  w11_untrusted_server_cert.sh
  w12_evidence_integrity.sh
)

REPORT_DIR="${REPO_ROOT}/validation/reports"
mkdir -p "$REPORT_DIR"
REPORT_FILE="${REPORT_DIR}/run-${RUN_ID}.md"

{
  echo "# V-WISE Validation Run Report (${RUN_ID})"
  echo ""
  echo "- Run UTC: ${RUN_ID}"
  echo "- Mode: ${ARGS[*]:-live}"
  echo ""
  echo "## Scenario Results"
  echo ""
} > "$REPORT_FILE"

for script in "${SCRIPTS[@]}"; do
  set +e
  OUTPUT="$(bash "${SCRIPT_DIR}/${script}" "${ARGS[@]}")"
  RC=$?
  set -e
  echo "$OUTPUT"
  echo "- ${OUTPUT}" >> "$REPORT_FILE"
  if [[ "$RC" -ne 0 ]]; then
    FAIL_COUNT=$((FAIL_COUNT + 1))
  elif echo "$OUTPUT" | grep -q ": SKIP"; then
    SKIP_COUNT=$((SKIP_COUNT + 1))
  else
    PASS_COUNT=$((PASS_COUNT + 1))
  fi
done

{
  echo ""
  echo "## Summary"
  echo ""
  echo "- PASS: ${PASS_COUNT}"
  echo "- SKIP: ${SKIP_COUNT}"
  echo "- FAIL: ${FAIL_COUNT}"
} >> "$REPORT_FILE"

echo "Summary: PASS=${PASS_COUNT} SKIP=${SKIP_COUNT} FAIL=${FAIL_COUNT} (report: ${REPORT_FILE})"
if [[ "$FAIL_COUNT" -gt 0 ]]; then
  exit 1
fi
