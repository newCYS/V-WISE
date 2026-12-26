#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# W-09: RADIUS unavailable — Pass: fail closed (no access granted) and availability alert raised.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

SID="W-09"
init_evidence "$SID"
if [[ "$DRY_RUN" -eq 1 ]]; then
  report_result "$SID" "SKIP" "dry-run requested (expects fail-closed and availability alert)"
  exit 0
fi
if ! check_env_ready; then
  report_result "$SID" "SKIP" ".env missing or still contains CHANGE_ME_ placeholders"
  exit 0
fi

OUT="${SCENARIO_DIR}/w09.log"
ssh_lab "10.20.20.10" "sudo systemctl stop freeradius" >> "$OUT" 2>&1 || true
ssh_lab "10.20.10.10" "sudo ip netns exec sta-emp-01 dhclient -timeout 5 -1 sta_emp-wlan0 || true; sudo ip netns exec sta-emp-01 ip -br addr show sta_emp-wlan0" >> "$OUT" 2>&1 || true
sleep 5
api_get "/api/v1/alerts?test_id=W-09" > "${SCENARIO_DIR}/alerts.json" 2>&1 || true
ssh_lab "10.20.20.10" "sudo systemctl start freeradius" >> "$OUT" 2>&1 || true

if ! grep -q "10\.20\.30\." "$OUT" && grep -iq "radius" "${SCENARIO_DIR}/alerts.json"; then
  report_result "$SID" "PASS" "Failed closed while FreeRADIUS was stopped and raised availability alert"
else
  report_result "$SID" "FAIL" "Fail-closed or availability alert check failed (see ${SCENARIO_DIR})"
fi
