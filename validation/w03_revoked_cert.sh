#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# W-03: Revoked client cert — Pass: Access-Reject for revocation and WIDS alert raised.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

SID="W-03"
init_evidence "$SID"
if [[ "$DRY_RUN" -eq 1 ]]; then
  report_result "$SID" "SKIP" "dry-run requested (expects CRL revocation reject and WIDS alert)"
  exit 0
fi
if ! check_env_ready; then
  report_result "$SID" "SKIP" ".env missing or still contains CHANGE_ME_ placeholders"
  exit 0
fi

OUT="${SCENARIO_DIR}/w03.log"
ssh_lab "10.20.10.10" "sudo ip netns exec sta-unauth-01 wpa_supplicant -B -i sta_una-wlan0 -c /etc/vwise/sta-revoked-01.conf && sleep 3 && sudo ip netns exec sta-unauth-01 ip -br addr show sta_una-wlan0" > "$OUT" 2>&1 || true
api_get "/api/v1/events?test_id=W-03&type=radius.reject" > "${SCENARIO_DIR}/events.json" 2>&1 || true
api_get "/api/v1/alerts?test_id=W-03" > "${SCENARIO_DIR}/alerts.json" 2>&1 || true

if grep -iq "revok" "${SCENARIO_DIR}/events.json" && grep -q "alert_id" "${SCENARIO_DIR}/alerts.json"; then
  report_result "$SID" "PASS" "Revoked certificate rejected for CRL revocation and WIDS alert created"
else
  report_result "$SID" "FAIL" "Missing revocation reject reason or WIDS alert (see ${SCENARIO_DIR})"
fi
