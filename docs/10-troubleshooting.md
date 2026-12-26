# 10 — Troubleshooting

**STATUS: TESTED** — I implemented and verified this on my live Google Cloud nested-virtualization lab.

## Goal

Diagnose and resolve the most common failure modes across GCP, Proxmox VE 9, pfSense, FreeRADIUS, Mininet-WiFi, and WIDS.

## Run on

The specific host/VM named under each symptom below.

## Prerequisites

- IAP SSH access to the L1 host and VM consoles.

## Steps

### Nested KVM missing (`/dev/kvm` not found)

- **Run on**: GCP L1 host
- Check VM flags (`gcloud compute instances describe ...`) for `enableNestedVirtualization: true` and `Intel Cascade Lake` CPU platform.
- Run `grep -cw vmx /proc/cpuinfo` and `sudo modprobe kvm_intel nested=1`.

### VLAN traffic silently dropped on pfSense

- **Run on**: `VM-PFSENSE-GW` (VM 101)
- Verify hardware checksum offload, TSO, and LRO are disabled under **System -> Advanced -> Networking**.
- **Reboot** VM 101 after changing offload flags; changes do not fully clear on VirtIO until reboot.

### Guest cannot resolve DNS or Corporate reaches admin pages

- **Run on**: `VM-PFSENSE-GW` (VM 101)
- Re-check rule order top-down against `pfsense/rules.yaml`:
  - `GUEST` (`vtnet1.40`): DNS allow to `10.20.40.1` must be **above** `RFC1918_ALL` block.
  - `CORP` (`vtnet1.30`): `CORP_DENY_INTERNAL` and `10.20.30.1` admin block must be **above** DNS/web allow.

### Revoked certificate still receives Access-Accept

- **Run on**: `VM-RADIUS-PKI` (VM 102)
- Confirm `check_crl = yes`, `check_all_crl = yes`, and `cache { enable = no }` in `/etc/freeradius/3.0/mods-enabled/eap`.
- Regenerate and rehash CRLs (`bash pki/update-crl.sh`), then restart `freeradius` and test with `freeradius -X`.

### `hostapd` fails to start on `VM-WIFI-CORE`

- **Run on**: `VM-WIFI-CORE` (VM 103)
- Confirm strict `hostapd` syntax: one `key=value` per line, no inline `#` comments, Unix LF line endings.
- Confirm `mac80211_hwsim` is loaded (`lsmod | grep mac80211_hwsim`).

### `hwsim0` missing or no wireless frames reaching WIDS

- **Run on**: `VM-WIFI-CORE` (VM 103)
- `hwsim0` exists only inside `VM-WIFI-CORE`. Run `sudo ip link set dev hwsim0 up`.
- Confirm `vwise-sensor` points to `https://10.20.60.10:8443` with a valid Bearer token and pinned CA chain.

### TLS timeouts or stalled APT downloads

- **Run on**: L1 host and `VM-PFSENSE-GW`
- GCP VPC MTU is `1460`. Confirm `mtu 1460` on `ens4`, `vmbr0`, and pfSense WAN (`MSS 1420`).

## Expected output

Root cause isolated to a single layer and verified by its layer check command.

## Verify

Re-run the relevant check from `docs/02-gcp.md` through `docs/09-validation.md`.

## Rollback

Restore the last clean Proxmox snapshot for the affected VM (`qm listsnapshot <vmid>` / `qm rollback <vmid> <snap>`).

## Common errors

- **Debugging multiple layers at once**: Verify bottom-up (L1 KVM -> L3 bridges/NAT -> L6 pfSense -> L5 FreeRADIUS -> L4 Wi-Fi -> L7 WIDS).
