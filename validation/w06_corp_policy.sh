#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# W-06: Corporate policy — Pass: allowed web/DNS flows work, admin access to gateway/internal dropped.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

SID="W-06"
init_evidence "$SID"
if [[ "$DRY_RUN" -eq 1 ]]; then
  report_result "$SID" "SKIP" "dry-run requested (expects web allowed and admin dropped)"
  exit 0
fi
if ! check_env_ready; then
  report_result "$SID" "SKIP" ".env missing or still contains CHANGE_ME_ placeholders"
  exit 0
fi

OUT="${SCENARIO_DIR}/w06.log"
ssh_lab "10.20.10.10" "sudo ip netns exec sta-emp-01 curl -sS --max-time 8 -o /dev/null -w 'WEB=%{http_code}\n' https://deb.debian.org; sudo ip netns exec sta-emp-01 curl -sS --max-time 3 -k https://10.20.30.1 || echo ADMIN_GW=DROPPED; sudo ip netns exec sta-emp-01 curl -sS --max-time 3 -k https://10.20.60.10:8443/health || echo ADMIN_WIDS=DROPPED" > "$OUT" 2>&1 || true

if grep -qE "WEB=(200|301|302)" "$OUT" && grep -q "ADMIN_GW=DROPPED" "$OUT" && grep -q "ADMIN_WIDS=DROPPED" "$OUT"; then
  report_result "$SID" "PASS" "Corporate allowed egress worked and admin destinations were dropped"
else
  report_result "$SID" "FAIL" "Corporate policy verification failed (see ${OUT})"
fi
