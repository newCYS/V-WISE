#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# W-07: Rogue AP / Evil Twin (virtual radio only) — Pass: Critical alert within 5 s with BSSID, channel, PCAP.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

SID="W-07"
init_evidence "$SID"
if [[ "$DRY_RUN" -eq 1 ]]; then
  report_result "$SID" "SKIP" "dry-run requested (expects Critical alert <= 5 s with BSSID, channel, PCAP)"
  exit 0
fi
if ! check_env_ready; then
  report_result "$SID" "SKIP" ".env missing or still contains CHANGE_ME_ placeholders"
  exit 0
fi

START_MS=$(date +%s%3N)
ssh_lab "10.20.10.10" "sudo hostapd -B /run/vwise/ap-rogue-01.conf" > "${SCENARIO_DIR}/rogue_start.log" 2>&1 || true
DETECTED=0
for _ in $(seq 1 10); do
  api_get "/api/v1/alerts?test_id=W-07" > "${SCENARIO_DIR}/alerts.json" 2>&1 || true
  if grep -q "02:00:00:00:99:01" "${SCENARIO_DIR}/alerts.json" && grep -iq "critical" "${SCENARIO_DIR}/alerts.json"; then
    DETECTED=1
    break
  fi
  sleep 0.5
done
END_MS=$(date +%s%3N)
ELAPSED_MS=$((END_MS - START_MS))
ssh_lab "10.20.10.10" "sudo pkill -f ap-rogue-01.conf || true" >/dev/null 2>&1 || true

if [[ "$DETECTED" -eq 1 && "$ELAPSED_MS" -le 5000 ]]; then
  report_result "$SID" "PASS" "Rogue AP Critical alert raised in ${ELAPSED_MS} ms with BSSID 02:00:00:00:99:01"
else
  report_result "$SID" "FAIL" "Rogue AP alert not confirmed within 5 s (detected=${DETECTED}, elapsed=${ELAPSED_MS} ms)"
fi
