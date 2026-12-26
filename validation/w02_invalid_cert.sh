#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# W-02: Self-signed or expired client cert — Pass: Access-Reject and no IP address.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

SID="W-02"
init_evidence "$SID"
if [[ "$DRY_RUN" -eq 1 ]]; then
  report_result "$SID" "SKIP" "dry-run requested (expects Access-Reject and no IP)"
  exit 0
fi
if ! check_env_ready; then
  report_result "$SID" "SKIP" ".env missing or still contains CHANGE_ME_ placeholders"
  exit 0
fi

OUT="${SCENARIO_DIR}/w02.log"
ssh_lab "10.20.10.10" "sudo ip netns exec sta-unauth-01 wpa_supplicant -B -i sta_una-wlan0 -c /etc/vwise/sta-expired-01.conf && sleep 3 && sudo ip netns exec sta-unauth-01 ip -br addr show sta_una-wlan0" > "$OUT" 2>&1 || true
api_get "/api/v1/events?test_id=W-02&type=radius.reject" > "${SCENARIO_DIR}/events.json" 2>&1 || true

if ! grep -Eq "10\.20\.(30|40|50)\." "$OUT" && grep -q "radius.reject" "${SCENARIO_DIR}/events.json"; then
  report_result "$SID" "PASS" "Expired/self-signed cert received Access-Reject and no IP address"
else
  report_result "$SID" "FAIL" "Station obtained an IP or radius.reject was missing (see ${OUT})"
fi
