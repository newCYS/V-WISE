#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# W-01: Valid EAP-TLS — Pass: Access-Accept and 10.20.30.x DHCP lease.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

SID="W-01"
init_evidence "$SID"
if [[ "$DRY_RUN" -eq 1 ]]; then
  report_result "$SID" "SKIP" "dry-run requested (expects Access-Accept and 10.20.30.x lease)"
  exit 0
fi
if ! check_env_ready; then
  report_result "$SID" "SKIP" ".env missing or still contains CHANGE_ME_ placeholders"
  exit 0
fi

OUT="${SCENARIO_DIR}/w01.log"
ssh_lab "10.20.10.10" "sudo ip netns exec sta-emp-01 wpa_supplicant -B -i sta_emp-wlan0 -c /etc/vwise/sta-emp-01.conf && sleep 3 && sudo ip netns exec sta-emp-01 dhclient -1 sta_emp-wlan0 && sudo ip netns exec sta-emp-01 ip -br addr show sta_emp-wlan0" > "$OUT" 2>&1 || true
api_get "/api/v1/events?test_id=W-01&type=radius.accept" > "${SCENARIO_DIR}/events.json" 2>&1 || true

if grep -q "10\.20\.30\." "$OUT" && grep -q "radius.accept" "${SCENARIO_DIR}/events.json"; then
  report_result "$SID" "PASS" "Access-Accept recorded and STA-EMP-01 obtained 10.20.30.x lease"
else
  report_result "$SID" "FAIL" "Missing Access-Accept event or 10.20.30.x DHCP lease (see ${OUT})"
fi
