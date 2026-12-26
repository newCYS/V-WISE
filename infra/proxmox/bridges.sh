#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: GCP L1 Debian 13 / Proxmox VE 9 host (as root)
# Configures vmbr0 (172.31.254.0/30 transit) and VLAN-aware vmbr1 (tags 10-60).
# Never bridges guests onto ens4.
set -euo pipefail

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    *) echo "Usage: sudo bash infra/proxmox/bridges.sh [--dry-run]" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="${SCRIPT_DIR}/interfaces.tmpl"

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run as root (sudo)." >&2
  exit 1
fi

if [[ ! -f "$TEMPLATE" ]]; then
  echo "ERROR: Missing template $TEMPLATE" >&2
  exit 1
fi

if grep -Eq 'bridge-ports.*ens4' "$TEMPLATE"; then
  echo "ERROR: Safety violation — template attempts to bridge ens4!" >&2
  exit 1
fi

echo "INFO: Installing /etc/network/interfaces from $TEMPLATE"
if [[ "$DRY_RUN" -eq 0 ]]; then
  if [[ -f /etc/network/interfaces && ! -f /etc/network/interfaces.pre-vwise ]]; then
    cp /etc/network/interfaces /etc/network/interfaces.pre-vwise
    echo "INFO: Backed up original interfaces to /etc/network/interfaces.pre-vwise"
  fi
  install -m 0644 "$TEMPLATE" /etc/network/interfaces
  ifreload -a
  ip -br link show vmbr0 vmbr1 vmbr1.10
  bridge vlan show dev vmbr1
else
  echo "+ backup /etc/network/interfaces -> /etc/network/interfaces.pre-vwise"
  echo "+ install -m 0644 $TEMPLATE /etc/network/interfaces"
  echo "+ ifreload -a"
fi

echo "Done (DRY_RUN=${DRY_RUN})."
