#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# W-08: AP identity anomaly — Pass: channel, BSSID, or PMF change raises alert.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

SID="W-08"
init_evidence "$SID"
if [[ "$DRY_RUN" -eq 1 ]]; then
  report_result "$SID" "SKIP" "dry-run requested (expects alert on channel/BSSID/PMF drift)"
  exit 0
fi
if ! check_env_ready; then
  report_result "$SID" "SKIP" ".env missing or still contains CHANGE_ME_ placeholders"
  exit 0
fi

api_get "/api/v1/alerts?test_id=W-08" > "${SCENARIO_DIR}/alerts.json" 2>&1 || true
if grep -qE "identity|channel|pmf|bssid" "${SCENARIO_DIR}/alerts.json"; then
  report_result "$SID" "PASS" "AP identity anomaly alert recorded"
else
  report_result "$SID" "FAIL" "No AP identity anomaly alert recorded for W-08 (trigger channel/BSSID/PMF drift on AP-CORP-01 first)"
fi
