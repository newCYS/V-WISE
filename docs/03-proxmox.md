# 03 — Proxmox VE 9 Installation and VM Creation

**STATUS: UNTESTED** — Scripts were syntax-checked (`bash -n`) only; not executed against a live Debian 13 / Proxmox VE 9 host.

## Goal

Install Proxmox VE 9.x (Debian 13 "Trixie" no-subscription repo) with LVM-thin storage (no ZFS, no Ceph), create Ubuntu 22.04 template `9000`, and provision VMs `101` through `104`.

## Run on

GCP L1 Debian 13 host (connected via IAP SSH, as `root` or via `sudo`).

## Prerequisites

- Completed `docs/02-gcp.md` with `/dev/kvm` verified.
- Repository cloned onto the L1 host (with your `.env` configured).
- Uploaded ISOs/images in `/var/lib/vz/template/iso/`:
  - `pfSense-CE-2.8.1-RELEASE-amd64.iso`
  - `jammy-server-cloudimg-amd64.img`
- Admin SSH public key stored at `/root/.ssh/vwise_admin.pub`.

## Steps

1. Run Phase 1 (verifies nested KVM, adds Proxmox VE 9 `trixie` repository, installs `proxmox-default-kernel`):

```bash
sudo bash infra/proxmox/install.sh --phase 1
```

2. Reboot into the Proxmox kernel:

```bash
sudo reboot
```

3. Reconnect via IAP SSH and run Phase 2 (installs `proxmox-ve`, `ifupdown2`, `nftables`, `lvm2`; removes `os-prober`):

```bash
sudo bash infra/proxmox/install.sh --phase 2
```

4. Configure `vmbr0`, `vmbr1`, and L3 NAT (`docs/04-networking.md`) before starting VMs.
5. Preview VM creation, then create template `9000` and VMs `101`-`104`:

```bash
sudo bash infra/proxmox/create-vms.sh --dry-run
sudo bash infra/proxmox/create-vms.sh
```

## VM Allocations

- **Host reserve**: 2.5 GB RAM, 16 GB disk, shared CPU, jump IP `10.20.10.2`
- **VM 101 (`VM-PFSENSE-GW`)**: 1 vCPU, 2.0 GB RAM (`2048` MB), 16 GB disk, `vmbr0` + `vmbr1`
- **VM 102 (`VM-RADIUS-PKI`)**: 1 vCPU, 1.5 GB RAM (`1536` MB), 16 GB disk, `vmbr1` tag `20` (`10.20.20.10`)
- **VM 103 (`VM-WIFI-CORE`)**: 2 vCPU, 5.5 GB RAM (`5632` MB), 32 GB disk, `vmbr1` trunk `10;30;40;50`
- **VM 104 (`VM-WIDS-MON`)**: 2 vCPU, 4.0 GB RAM (`4096` MB), 28 GB disk, `vmbr1` tag `60` (`10.20.60.10`)

## Expected output

- `pveversion` reports Proxmox VE `9.x`.
- `qm list` shows template `9000` and VMs `101`, `102`, `103`, `104`.
- Total committed guest RAM is `13312` MB (13.0 GB), leaving 2.5+ GB reserved for the host.

## Verify

```bash
pveversion
pvesm status
qm list
```

## Rollback

Destroy individual VMs with `qm stop <id> && qm destroy <id>` if needed, or destroy the entire GCP host with `infra/gcp/destroy.sh`.

## Common errors

- **Phase 2 aborts saying non-PVE kernel**: You must reboot after Phase 1 so `uname -r` includes `pve`.
- **Trying to use ZFS or Ceph**: Avoid both on a 16 GB RAM host; stick to LVM-thin (`local-lvm`).
- **Proxmox VE 8 packages**: Do not install PVE 8; it reached end of life in August 2026.
