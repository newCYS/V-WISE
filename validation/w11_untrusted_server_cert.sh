#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# W-11: Untrusted server cert — Pass: supplicant aborts before sending client certificate.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

SID="W-11"
init_evidence "$SID"
if [[ "$DRY_RUN" -eq 1 ]]; then
  report_result "$SID" "SKIP" "dry-run requested (expects supplicant abort before client cert)"
  exit 0
fi
if ! check_env_ready; then
  report_result "$SID" "SKIP" ".env missing or still contains CHANGE_ME_ placeholders"
  exit 0
fi

OUT="${SCENARIO_DIR}/w11.log"
ssh_lab "10.20.10.10" "sudo ip netns exec sta-emp-01 wpa_supplicant -d -i sta_emp-wlan0 -c /etc/vwise/sta-wrongca-server-test.conf > /tmp/w11-sup.log 2>&1 & sleep 4; sudo pkill -f sta-wrongca-server-test.conf || true; cat /tmp/w11-sup.log" > "$OUT" 2>&1 || true

if grep -iqE "certificate verify failed|CTRL-EVENT-EAP-FAILURE|unknown ca" "$OUT"; then
  report_result "$SID" "PASS" "Supplicant aborted EAP-TLS handshake on untrusted server certificate"
else
  report_result "$SID" "FAIL" "Supplicant did not report server certificate verification failure (see ${OUT})"
fi
