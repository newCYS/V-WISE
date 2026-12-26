# 04 — Virtual Networking, Bridges, and L3 NAT

**STATUS: UNTESTED** — Templates and scripts were syntax-checked (`bash -n`) only; not applied to a live Proxmox host.

![Virtual network fabric showing Cloud NAT, ens4 L3 MASQUERADE, vmbr0 transit /30, pfSense, vmbr1 VLAN-aware bridge, and VLANs 10 through 60](assets/network.svg)
*Bridges, VLANs, subnets, and gateways. Guests attach only to `vmbr1`; `ens4` is terminated at L3.*

## Goal

Configure `vmbr0` (`172.31.254.0/30` transit), VLAN-aware `vmbr1` (tags `10-60`), the host management jump interface `vmbr1.10` (`10.20.10.2/24`), and L3 MASQUERADE NAT between `vmbr0` and `ens4`.

## Run on

GCP L1 Proxmox VE 9 host (as `root` / `sudo`).

## Prerequisites

- Completed `docs/03-proxmox.md` (Phase 2 finished, `ifupdown2` and `nftables` installed).
- Active IAP SSH session (keep a second session open when reloading networking).

## Steps

1. Preview and apply bridge definitions from `infra/proxmox/interfaces.tmpl`:

```bash
sudo bash infra/proxmox/bridges.sh --dry-run
sudo bash infra/proxmox/bridges.sh
```

2. Preview and apply IPv4 forwarding + `nftables` L3 MASQUERADE:

```bash
sudo bash infra/proxmox/nat.sh --dry-run
sudo bash infra/proxmox/nat.sh
```

3. Forward Proxmox (`8006`), pfSense (`443`), Grafana (`3000`), and WIDS API (`8443`) locally over IAP SSH from your workstation:

```bash
gcloud compute ssh "$GCP_INSTANCE_NAME" --zone="$GCP_ZONE" --tunnel-through-iap -- \
  -L 8006:127.0.0.1:8006 -L 8443:10.20.60.10:8443 -L 3000:10.20.60.10:3000
```

## Addressing Summary

- **Transit (`vmbr0`)**: `172.31.254.0/30` — Host `.1`, pfSense WAN `.2`, MTU `1460`
- **VLAN 10 (`MGMT`)**: `10.20.10.0/24` — Gateway `.1`, Jump `.2`, AP NAS `.10`
- **VLAN 20 (`AUTH`)**: `10.20.20.0/24` — Gateway `.1`, FreeRADIUS `.10`
- **VLAN 30 (`CORP`)**: `10.20.30.0/24` — Gateway `.1`, DHCP `.100-.200`
- **VLAN 40 (`GUEST`)**: `10.20.40.0/24` — Gateway `.1`, DHCP `.100-.200`
- **VLAN 50 (`QUAR`)**: `10.20.50.0/24` — Gateway `.1`, DHCP `.100-.150`
- **VLAN 60 (`SEC`)**: `10.20.60.0/24` — Gateway `.1`, WIDS/API/Grafana `.10`

## Expected output

- `vmbr0` carries `172.31.254.1/30` at MTU `1460`.
- `vmbr1` shows VLAN filtering enabled for VIDs `10-60`.
- `nft list ruleset` shows `masquerade` for `172.31.254.0/30` exiting `ens4`.

## Verify

```bash
ip -br addr show vmbr0 vmbr1 vmbr1.10
bridge vlan show dev vmbr1
sysctl net.ipv4.ip_forward
sudo nft list table ip nat
```

## Rollback

Restore `/etc/network/interfaces.pre-vwise` and reload with `sudo ifreload -a`, then run `sudo systemctl stop nftables`.

## Common errors

- **Bridging `ens4`**: Never bridge guest VMs onto `ens4`; GCP VPC enforces L3 anti-spoofing and drops foreign MACs.
- **Fragmented TLS/downloads**: GCP VPC MTU is `1460`. Keep `mtu 1460` on `ens4`, `vmbr0`, and pfSense WAN (`MSS 1420`).
