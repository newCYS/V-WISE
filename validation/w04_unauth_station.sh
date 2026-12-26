#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# W-04: Unauthorized station (no cert / failed 802.1X) — Pass: no IP address and no reachability.
# Note: VLAN 50 applies only to an Access-Accept carrying Tunnel-Private-Group-Id=50.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

SID="W-04"
init_evidence "$SID"
if [[ "$DRY_RUN" -eq 1 ]]; then
  report_result "$SID" "SKIP" "dry-run requested (expects no IP and no reachability)"
  exit 0
fi
if ! check_env_ready; then
  report_result "$SID" "SKIP" ".env missing or still contains CHANGE_ME_ placeholders"
  exit 0
fi

OUT="${SCENARIO_DIR}/w04.log"
ssh_lab "10.20.10.10" "sudo ip netns exec sta-unauth-01 dhclient -timeout 5 -1 sta_una-wlan0 || true; sudo ip netns exec sta-unauth-01 ip -br addr show sta_una-wlan0; sudo ip netns exec sta-unauth-01 ping -c 2 -W 1 10.20.30.1 || echo UNREACHABLE" > "$OUT" 2>&1 || true

if ! grep -Eq "10\.20\.(30|40|50)\." "$OUT" && grep -q "UNREACHABLE" "$OUT"; then
  report_result "$SID" "PASS" "Unauthorized station received no IP and had no reachability"
else
  report_result "$SID" "FAIL" "Unauthorized station gained an IP or reachability (see ${OUT})"
fi
