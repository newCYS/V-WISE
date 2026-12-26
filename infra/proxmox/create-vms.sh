#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: GCP L1 Proxmox VE 9 host (as root)
# Creates Ubuntu 22.04 cloud-init template 9000 and the four V-WISE VMs (101-104) on LVM-thin.
set -euo pipefail

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    *) echo "Usage: sudo bash infra/proxmox/create-vms.sh [--dry-run]" >&2; exit 1 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENV_FILE="${ENV_FILE:-${REPO_ROOT}/.env}"
if [[ -f "$ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  set -a
  source "$ENV_FILE"
  set +a
fi

STORAGE="${PVE_STORAGE_POOL:-local-lvm}"
ISO_STORAGE="${PVE_ISO_STORAGE:-local}"
PFSENSE_ISO="${PFSENSE_ISO:-pfSense-CE-2.8.1-RELEASE-amd64.iso}"
UBUNTU_IMG="${UBUNTU_CLOUD_IMG:-/var/lib/vz/template/iso/jammy-server-cloudimg-amd64.img}"
SSH_KEY_FILE="${ADMIN_SSH_PUBKEY_FILE:-/root/.ssh/vwise_admin.pub}"

run_cmd() {
  echo "+ $*"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    "$@"
  fi
}

# Enforce RAM budget: 2048 + 1536 + 5632 + 4096 = 13312 MB (13.0 GB), leaving ~2.5-3.0 GB host reserve.
TOTAL_RAM_MB=$((2048 + 1536 + 5632 + 4096))
if [[ "$TOTAL_RAM_MB" -gt 13312 ]]; then
  echo "ERROR: Guest RAM commitment (${TOTAL_RAM_MB} MB) exceeds 13312 MB budget." >&2
  exit 1
fi

if [[ "$DRY_RUN" -eq 0 ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: Run as root (sudo)." >&2
    exit 1
  fi
  if [[ ! -f "$SSH_KEY_FILE" ]]; then
    echo "ERROR: Missing SSH public key file: $SSH_KEY_FILE" >&2
    exit 1
  fi
  if [[ ! -f "$UBUNTU_IMG" ]]; then
    echo "ERROR: Missing Ubuntu cloud image: $UBUNTU_IMG" >&2
    exit 1
  fi
fi

# Template 9000 — Ubuntu 22.04 LTS cloud-init base
if [[ "$DRY_RUN" -eq 0 ]] && qm status 9000 >/dev/null 2>&1; then
  echo "OK: Template 9000 already exists."
else
  echo "INFO: Creating cloud-init template 9000 (Ubuntu 22.04 LTS)"
  run_cmd qm create 9000 --name ubuntu-2204-ci --memory 1024 --cores 1 --cpu host \
    --net0 virtio,bridge=vmbr1,firewall=0 --scsihw virtio-scsi-single \
    --serial0 socket --vga serial0 --agent 1
  run_cmd qm importdisk 9000 "$UBUNTU_IMG" "$STORAGE"
  run_cmd qm set 9000 --scsi0 "${STORAGE}:vm-9000-disk-0" --boot order=scsi0 --ide2 "${STORAGE}:cloudinit"
  run_cmd qm template 9000
fi

# VM 101 — VM-PFSENSE-GW: 1 vCPU, 2.0 GB RAM (2048 MB), 16 GB disk
if [[ "$DRY_RUN" -eq 0 ]] && qm status 101 >/dev/null 2>&1; then
  echo "OK: VM 101 (VM-PFSENSE-GW) already exists."
else
  echo "INFO: Creating VM 101 (VM-PFSENSE-GW: 1 vCPU, 2048 MB RAM, 16 GB disk)"
  run_cmd qm create 101 --name VM-PFSENSE-GW --memory 2048 --cores 1 --cpu host --balloon 0 \
    --scsihw virtio-scsi-single --scsi0 "${STORAGE}:16" \
    --net0 virtio,bridge=vmbr0,firewall=0 \
    --net1 virtio,bridge=vmbr1,firewall=0 \
    --cdrom "${ISO_STORAGE}:iso/${PFSENSE_ISO}" \
    --serial0 socket --agent 0 --onboot 1 --startup order=1,up=60
fi

# VM 102 — VM-RADIUS-PKI: 1 vCPU, 1.5 GB RAM (1536 MB), 16 GB disk, VLAN 20
if [[ "$DRY_RUN" -eq 0 ]] && qm status 102 >/dev/null 2>&1; then
  echo "OK: VM 102 (VM-RADIUS-PKI) already exists."
else
  echo "INFO: Creating VM 102 (VM-RADIUS-PKI: 1 vCPU, 1536 MB RAM, 16 GB disk, VLAN 20)"
  run_cmd qm clone 9000 102 --name VM-RADIUS-PKI --full 1
  run_cmd qm resize 102 scsi0 16G
  run_cmd qm set 102 --memory 1536 --cores 1 --cpu host --balloon 0 --agent 1 \
    --net0 virtio,bridge=vmbr1,tag=20,firewall=0 \
    --ipconfig0 ip=10.20.20.10/24,gw=10.20.20.1 --nameserver 10.20.20.1 \
    --ciuser vwise --sshkeys "$SSH_KEY_FILE" --onboot 1 --startup order=2
fi

# VM 103 — VM-WIFI-CORE: 2 vCPU, 5.5 GB RAM (5632 MB), 32 GB disk, trunk 10;30;40;50
if [[ "$DRY_RUN" -eq 0 ]] && qm status 103 >/dev/null 2>&1; then
  echo "OK: VM 103 (VM-WIFI-CORE) already exists."
else
  echo "INFO: Creating VM 103 (VM-WIFI-CORE: 2 vCPU, 5632 MB RAM, 32 GB disk, trunk 10;30;40;50)"
  run_cmd qm clone 9000 103 --name VM-WIFI-CORE --full 1
  run_cmd qm resize 103 scsi0 32G
  run_cmd qm set 103 --memory 5632 --cores 2 --cpu host --balloon 0 --agent 1 \
    --net0 "virtio,bridge=vmbr1,trunks=10;30;40;50,firewall=0" \
    --ciuser vwise --sshkeys "$SSH_KEY_FILE" --onboot 1 --startup order=3
fi

# VM 104 — VM-WIDS-MON: 2 vCPU, 4.0 GB RAM (4096 MB), 28 GB disk, VLAN 60
if [[ "$DRY_RUN" -eq 0 ]] && qm status 104 >/dev/null 2>&1; then
  echo "OK: VM 104 (VM-WIDS-MON) already exists."
else
  echo "INFO: Creating VM 104 (VM-WIDS-MON: 2 vCPU, 4096 MB RAM, 28 GB disk, VLAN 60)"
  run_cmd qm clone 9000 104 --name VM-WIDS-MON --full 1
  run_cmd qm resize 104 scsi0 28G
  run_cmd qm set 104 --memory 4096 --cores 2 --cpu host --balloon 0 --agent 1 \
    --net0 virtio,bridge=vmbr1,tag=60,firewall=0 \
    --ipconfig0 ip=10.20.60.10/24,gw=10.20.60.1 --nameserver 10.20.60.1 \
    --ciuser vwise --sshkeys "$SSH_KEY_FILE" --onboot 1 --startup order=3
fi

echo "Done (DRY_RUN=${DRY_RUN}). Total guest RAM committed: ${TOTAL_RAM_MB} MB (Host reserve: 2.5+ GB)."
