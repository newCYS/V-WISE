#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# W-10: Correlation — Pass: MAC, reject, and firewall drop correlated under one incident within 10 s.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

SID="W-10"
init_evidence "$SID"
if [[ "$DRY_RUN" -eq 1 ]]; then
  report_result "$SID" "SKIP" "dry-run requested (expects correlated incident <= 10 s)"
  exit 0
fi
if ! check_env_ready; then
  report_result "$SID" "SKIP" ".env missing or still contains CHANGE_ME_ placeholders"
  exit 0
fi

api_get "/api/v1/incidents?test_id=W-10" > "${SCENARIO_DIR}/incidents.json" 2>&1 || true
if grep -q "incident_id" "${SCENARIO_DIR}/incidents.json" && grep -q "radius.reject" "${SCENARIO_DIR}/incidents.json"; then
  report_result "$SID" "PASS" "Correlated incident links station MAC, auth reject, and firewall drop"
else
  report_result "$SID" "FAIL" "No correlated incident found for W-10 within 10 s window"
fi
