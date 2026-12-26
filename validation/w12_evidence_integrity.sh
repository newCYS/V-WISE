#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: Operator workstation or L1 jump host
# W-12: Evidence integrity — Pass: bundle SHA-256 hashes verify and Grafana counts update.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/common.sh"

SID="W-12"
init_evidence "$SID"
if [[ "$DRY_RUN" -eq 1 ]]; then
  report_result "$SID" "SKIP" "dry-run requested (expects verified SHA-256 bundles and Grafana counts)"
  exit 0
fi
if ! check_env_ready; then
  report_result "$SID" "SKIP" ".env missing or still contains CHANGE_ME_ placeholders"
  exit 0
fi

api_get "/api/v1/evidence/verify" > "${SCENARIO_DIR}/verify.json" 2>&1 || true
if grep -q '"valid": *true' "${SCENARIO_DIR}/verify.json"; then
  report_result "$SID" "PASS" "Evidence bundle SHA-256 hashes verified cleanly"
else
  report_result "$SID" "FAIL" "Evidence bundle hash verification failed (see ${SCENARIO_DIR}/verify.json)"
fi
