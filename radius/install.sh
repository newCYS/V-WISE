#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: VM-RADIUS-PKI (10.20.20.10, Ubuntu 22.04 LTS, as root)
# Installs FreeRADIUS 3.2 from the official NetworkRADIUS APT repository and deploys V-WISE EAP-TLS configs.
set -euo pipefail

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    *) echo "Usage: sudo bash radius/install.sh [--dry-run]" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${ENV_FILE:-${REPO_ROOT}/.env}"

if [[ -f "$ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  set -a
  source "$ENV_FILE"
  set +a
else
  echo "ERROR: Missing .env at $ENV_FILE" >&2
  exit 1
fi

if [[ -z "${RADIUS_SHARED_SECRET:-}" || "${RADIUS_SHARED_SECRET}" == CHANGE_ME_* ]]; then
  echo "ERROR: RADIUS_SHARED_SECRET is missing or still a CHANGE_ME_ placeholder." >&2
  exit 1
fi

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

echo "INFO: Adding official NetworkRADIUS APT repository for FreeRADIUS 3.2 (Ubuntu 22.04 jammy)"
run_cmd install -d -o root -g root -m 0755 /etc/apt/keyrings
if [[ "$DRY_RUN" -eq 0 ]]; then
  curl -fsSL 'https://packages.networkradius.com/pgp/packages%40networkradius.com' \
    -o /etc/apt/keyrings/packages.networkradius.com.asc
  printf 'Package: /freeradius/\nPin: origin "packages.networkradius.com"\nPin-Priority: 999\n' \
    > /etc/apt/preferences.d/networkradius
  echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/packages.networkradius.com.asc] http://packages.networkradius.com/freeradius-3.2/ubuntu/jammy jammy main" \
    > /etc/apt/sources.list.d/networkradius.list
else
  echo "+ download NetworkRADIUS GPG key, write APT pin (priority 999), and add freeradius-3.2 jammy source"
fi

run_cmd apt-get update
run_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y freeradius freeradius-utils rsyslog chrony curl

echo "INFO: Deploying V-WISE EAP-TLS FreeRADIUS configuration"
if [[ "$DRY_RUN" -eq 0 ]]; then
  FR_DIR="/etc/freeradius/3.0"
  install -d -o root -g freerad -m 0750 "${FR_DIR}/certs/vwise" "${FR_DIR}/certs/vwise/crl"
  install -m 0640 -o root -g freerad "${SCRIPT_DIR}/eap" "${FR_DIR}/mods-enabled/eap"
  install -m 0640 -o root -g freerad "${SCRIPT_DIR}/logging" "${FR_DIR}/mods-enabled/vwise_linelog"
  install -m 0640 -o root -g freerad "${SCRIPT_DIR}/authorize" "${FR_DIR}/mods-config/files/authorize"
  install -m 0640 -o root -g freerad "${SCRIPT_DIR}/sites/default" "${FR_DIR}/sites-enabled/default"
  install -m 0640 -o root -g freerad "${SCRIPT_DIR}/sites/check-eap-tls" "${FR_DIR}/sites-enabled/check-eap-tls"
  rm -f "${FR_DIR}/sites-enabled/inner-tunnel" "${FR_DIR}/sites-enabled/status"

  # Render clients.conf without printing the shared secret
  python3 -c '
import os, pathlib
tmpl = pathlib.Path(os.environ["TMPL"]).read_text(encoding="utf-8")
rendered = tmpl.replace("${RADIUS_SHARED_SECRET}", os.environ["RADIUS_SHARED_SECRET"])
pathlib.Path(os.environ["OUT"]).write_text(rendered, encoding="utf-8")
' TMPL="${SCRIPT_DIR}/clients.conf.tmpl" OUT="${FR_DIR}/clients.conf"
  chown root:freerad "${FR_DIR}/clients.conf"
  chmod 0640 "${FR_DIR}/clients.conf"

  touch /var/log/freeradius/vwise-auth.jsonl
  chown freerad:freerad /var/log/freeradius/vwise-auth.jsonl
  chmod 0640 /var/log/freeradius/vwise-auth.jsonl

  freeradius -CX
  systemctl enable --now freeradius
  systemctl restart freeradius
else
  echo "+ install eap, vwise_linelog, authorize, sites/default, sites/check-eap-tls into /etc/freeradius/3.0/"
  echo "+ render clients.conf (mode 0640 root:freerad) without echoing secret"
  echo "+ freeradius -CX && systemctl enable --now freeradius"
fi

echo "Done (DRY_RUN=${DRY_RUN}). Copy radius.vwise.local cert/key, vwise-ca-chain.pem, and CRLs into /etc/freeradius/3.0/certs/vwise/ before running eapol_test."
