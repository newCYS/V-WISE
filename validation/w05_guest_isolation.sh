#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# W-05: Guest isolation — Pass: internal destinations dropped and logged, internet HTTPS works.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

SID="W-05"
init_evidence "$SID"
if [[ "$DRY_RUN" -eq 1 ]]; then
  report_result "$SID" "SKIP" "dry-run requested (expects RFC1918 drop+log and HTTPS egress)"
  exit 0
fi
if ! check_env_ready; then
  report_result "$SID" "SKIP" ".env missing or still contains CHANGE_ME_ placeholders"
  exit 0
fi

OUT="${SCENARIO_DIR}/w05.log"
ssh_lab "10.20.10.10" "sudo ip netns exec sta-gst-01 curl -sS --max-time 8 -o /dev/null -w 'HTTPS=%{http_code}\n' https://deb.debian.org; sudo ip netns exec sta-gst-01 curl -sS --max-time 3 -k https://10.20.10.1 || echo INTERNAL=DROPPED" > "$OUT" 2>&1 || true
api_get "/api/v1/events?test_id=W-05&type=fw.block" > "${SCENARIO_DIR}/fw_blocks.json" 2>&1 || true

if grep -qE "HTTPS=(200|301|302)" "$OUT" && grep -q "INTERNAL=DROPPED" "$OUT" && grep -q "fw.block" "${SCENARIO_DIR}/fw_blocks.json"; then
  report_result "$SID" "PASS" "Guest internal access dropped and logged; internet HTTPS succeeded"
else
  report_result "$SID" "FAIL" "Guest isolation check failed (see ${OUT})"
fi
