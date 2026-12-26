#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: VM-WIDS-MON (10.20.60.10, Ubuntu 22.04 LTS, as root)
# Installs the 9-module Python WIDS and FastAPI Evidence API in a virtualenv and deploys systemd unit.
set -euo pipefail

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    *) echo "Usage: sudo bash wids/install.sh [--dry-run]" >&2; exit 1 ;;
  esac
done

APP_DIR="/opt/v-wise"
VENV_DIR="${APP_DIR}/.venv"

run_cmd() {
  echo "+ $*"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    "$@"
  fi
}

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run as root (sudo)." >&2
  exit 1
fi

run_cmd apt-get update
run_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-venv python3-pip rsyslog chrony sqlite3
run_cmd install -d -o vwise -g vwise -m 0750 /var/lib/vwise /var/lib/vwise/evidence /var/log/vwise /etc/vwise/pki
if [[ "$DRY_RUN" -eq 0 ]]; then
  python3 -m venv "$VENV_DIR"
  "${VENV_DIR}/bin/pip" install --upgrade pip
  "${VENV_DIR}/bin/pip" install -e "${APP_DIR}/wids"
  install -m 0644 "${APP_DIR}/wids/systemd/vwise-wids.service" /etc/systemd/system/vwise-wids.service
  systemctl daemon-reload
  systemctl enable --now vwise-wids
else
  echo "+ create venv at ${VENV_DIR} and pip install -e ${APP_DIR}/wids"
  echo "+ install systemd unit vwise-wids.service and enable"
fi

echo "Done (DRY_RUN=${DRY_RUN})."
