#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: GCP L1 Debian 13 host (as root)
# Installs Proxmox VE 9.x (trixie no-subscription) on Debian 13 with LVM-thin (no ZFS/Ceph).
# Two-phase script: --phase 1 installs kernel and asks for reboot; --phase 2 installs proxmox-ve.
set -euo pipefail

DRY_RUN=0
PHASE=""

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --phase=1) PHASE=1 ;;
    --phase=2) PHASE=2 ;;
    --phase) ;;
    1|2) PHASE="$arg" ;;
    *)
      echo "Usage: sudo bash infra/proxmox/install.sh --phase 1|2 [--dry-run]" >&2
      exit 1
      ;;
  esac
done

if [[ -z "$PHASE" ]]; then
  echo "ERROR: Specify --phase 1 (kernel + repo) or --phase 2 (proxmox-ve packages after reboot)." >&2
  exit 1
fi

run_cmd() {
  echo "+ $*"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    "$@"
  fi
}

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENV_FILE="${ENV_FILE:-${REPO_ROOT}/.env}"
if [[ -f "$ENV_FILE" ]]; then
  # shellcheck disable=SC1090
  set -a
  source "$ENV_FILE"
  set +a
fi

PVE_HOSTNAME="${PVE_HOSTNAME:-pve-vwise}"
PVE_DOMAIN="${PVE_DOMAIN:-vwise.local}"

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run as root (sudo)." >&2
  exit 1
fi

if [[ "$PHASE" == "1" ]]; then
  echo "INFO: Verifying nested KVM hardware exposure"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    if [[ "$(grep -cw vmx /proc/cpuinfo || true)" -eq 0 ]]; then
      echo "ERROR: VMX flag missing. Confirm --enable-nested-virtualization on GCP VM." >&2
      exit 1
    fi
    ls -l /dev/kvm
  fi

  PRIMARY_IP="172.31.254.1"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    if [[ -n "${PVE_HOST_MGMT_IP:-}" && "$PVE_HOST_MGMT_IP" != CHANGE_ME_* ]]; then
      PRIMARY_IP="$PVE_HOST_MGMT_IP"
    fi
    if ! grep -q "${PVE_HOSTNAME}.${PVE_DOMAIN}" /etc/hosts; then
      echo "${PRIMARY_IP} ${PVE_HOSTNAME}.${PVE_DOMAIN} ${PVE_HOSTNAME}" >> /etc/hosts
      echo "INFO: Added ${PRIMARY_IP} ${PVE_HOSTNAME}.${PVE_DOMAIN} to /etc/hosts"
    fi
  else
    echo "+ ensure ${PVE_HOSTNAME}.${PVE_DOMAIN} exists in /etc/hosts"
  fi

  echo "INFO: Configuring Proxmox VE 9 (trixie) no-subscription repository"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    cat > /etc/apt/sources.list.d/proxmox-release-trixie.list <<'EOF'
deb [arch=amd64 signed-by=/etc/apt/keyrings/proxmox-release-trixie.gpg] http://download.proxmox.com/debian/pve trixie pve-no-subscription
EOF
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL https://enterprise.proxmox.com/debian/proxmox-release-trixie.gpg \
      -o /etc/apt/keyrings/proxmox-release-trixie.gpg
  else
    echo "+ write /etc/apt/sources.list.d/proxmox-release-trixie.list and download GPG key"
  fi

  run_cmd apt-get update
  run_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y proxmox-default-kernel curl gpg
  echo "INFO: Phase 1 complete. Reboot the L1 host, then run: sudo bash infra/proxmox/install.sh --phase 2"
  exit 0
fi

echo "INFO: Phase 2 — installing Proxmox VE 9 packages (no ZFS/Ceph)"
if [[ "$DRY_RUN" -eq 0 ]]; then
  if ! uname -r | grep -q "pve"; then
    echo "ERROR: Running kernel ($(uname -r)) is not a Proxmox kernel. Reboot after --phase 1 first." >&2
    exit 1
  fi
fi

run_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y proxmox-ve postfix open-iscsi chrony ifupdown2 nftables lvm2
run_cmd apt-get remove -y os-prober || true
run_cmd apt-get autoremove -y
run_cmd update-grub
if [[ "$DRY_RUN" -eq 0 ]]; then
  pveversion
  echo "INFO: Confirm LVM-thin storage (local-lvm) exists in pvesm status. Do NOT enable ZFS or Ceph."
  pvesm status || true
fi
echo "Done (DRY_RUN=${DRY_RUN}, PHASE=${PHASE})."
