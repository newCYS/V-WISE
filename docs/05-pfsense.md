# 05 — pfSense CE 2.8.1 Firewall and Routing

**STATUS: UNTESTED** — Manual GUI instructions match `pfsense/README.md` and `pfsense/rules.yaml`; rule ordering is checked offline by `pfsense/verify.py`, not on a live pfSense VM.

![pfSense CE 2.8.1 firewall trust zones showing allowed data, authentication, and telemetry flows and red blocked flows](assets/firewall-zones.svg)
*Trust zones and first-match-wins rule evaluation on pfSense CE 2.8.1.*

## Goal

Configure `VM-PFSENSE-GW` (VM 101) with VirtIO offloads disabled, VLAN interfaces `10-60`, DHCP, DNS Resolver, outbound NAT, ordered firewall rules, and remote RFC 5424 syslog export to `10.20.60.10:514`.

## Run on

`VM-PFSENSE-GW` (VM 101) console and web GUI (via IAP SSH tunnel).

## Prerequisites

- VM 101 booted with `pfSense-CE-2.8.1-RELEASE-amd64.iso` attached (fallback: 2.7.2).
- `vmbr0` and `vmbr1` active on the Proxmox host.

## Steps

1. Follow `pfsense/README.md` step by step for exact GUI menu paths and values:
   - Assign `vtnet0` (`WAN`, `172.31.254.2/30`, gateway `172.31.254.1`, MTU `1460`, MSS `1420`).
   - Disable VirtIO offloads under **System -> Advanced -> Networking** (checksum offload, TSO, LRO), click **Save**, then **reboot**.
   - Create VLANs `10`, `20`, `30`, `40`, `50`, `60` on `vtnet1` with `.1` gateways.
   - Configure DHCP on `CORP` (`.100-.200`), `GUEST` (`.100-.200`), and `QUAR` (`.100-.150`).
   - Enable DNS Resolver on `MGMT`, `AUTH`, `CORP`, `GUEST`, `SEC`.
   - Create aliases `RFC1918_ALL`, `CORP_DENY_INTERNAL`, `WIDS_HOST`, `NTP_SERVERS`, `ADMIN_PORTS`.
   - Add firewall rules top-down matching `pfsense/rules.yaml`:
     - **CORP (`vtnet1.30`)**: place deny-internal and deny-gateway-admin **above** DNS and web allow rules.
     - **GUEST (`vtnet1.40`)**: place DNS allow to `10.20.40.1` **above** the `RFC1918_ALL` block rule.
     - **VLAN 10 and 20 telemetry**: allow only TCP `8443` and port `514` to `10.20.60.10`, plus DNS/NTP/package updates.
     - **Every VLAN**: end with an explicit logged `block any -> any` rule.
     - **WAN (`vtnet0`)**: zero inbound pass rules.
   - Enable RFC 5424 remote syslog to `10.20.60.10:514` under **Status -> System Logs -> Settings**.

2. Validate the rule specification offline from your workstation:

```bash
python3 pfsense/verify.py pfsense/rules.yaml
```

## Expected output

- `ifconfig -m vtnet1` shows no active `RXCSUM`, `TXCSUM`, `TSO4`, or `LRO` flags.
- `pfsense/verify.py` prints `OK: pfsense/rules.yaml passed all pfSense rule-order invariants.`

## Verify

- Ping `172.31.254.1` from the pfSense shell.
- Verify DNS resolution and HTTPS egress from `CORP` and `GUEST` after Stage 3 brings up stations.
- Verify blocked attempts appear in `/var/log/vwise/` on `VM-WIDS-MON`.

## Rollback

Restore a Proxmox snapshot taken before firewall edits (`qm rollback 101 <snapname>`).

## Common errors

- **Guest cannot resolve DNS**: The `RFC1918_ALL` block rule was placed above the DNS allow rule to `10.20.40.1`.
- **Corporate reaches internal admin pages**: The `CORP_DENY_INTERNAL` or `10.20.30.1` block rule was placed below the web/DNS allow rules.
- **Silent packet drops on VLANs**: Hardware checksum offload, TSO, or LRO is still enabled on VirtIO NICs (requires a reboot after disabling).
