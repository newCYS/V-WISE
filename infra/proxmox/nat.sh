#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: GCP L1 Debian 13 / Proxmox VE 9 host (as root)
# Enables IPv4 forwarding and L3 MASQUERADE NAT from vmbr0 (172.31.254.0/30) out ens4.
set -euo pipefail

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    *) echo "Usage: sudo bash infra/proxmox/nat.sh [--dry-run]" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run as root (sudo)." >&2
  exit 1
fi

echo "INFO: Installing sysctl IPv4 forwarding rules"
if [[ "$DRY_RUN" -eq 0 ]]; then
  install -m 0644 "${SCRIPT_DIR}/99-vwise.sysctl.conf" /etc/sysctl.d/99-vwise.conf
  sysctl --system >/dev/null
  echo "INFO: Installing nftables ruleset"
  install -m 0640 "${SCRIPT_DIR}/nftables.conf" /etc/nftables.conf
  nft -c -f /etc/nftables.conf
  systemctl enable --now nftables
  systemctl reload nftables
  nft list ruleset | head -n 40
else
  echo "+ install -m 0644 ${SCRIPT_DIR}/99-vwise.sysctl.conf /etc/sysctl.d/99-vwise.conf"
  echo "+ sysctl --system"
  echo "+ install -m 0640 ${SCRIPT_DIR}/nftables.conf /etc/nftables.conf"
  echo "+ nft -c -f /etc/nftables.conf"
  echo "+ systemctl enable --now nftables && systemctl reload nftables"
fi

echo "Done (DRY_RUN=${DRY_RUN})."
