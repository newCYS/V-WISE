# pfSense CE 2.8.1 Configuration Guide

**STATUS: UNTESTED** — Written from official Netgate documentation and the V-WISE design specification. Verify every menu label against the installed pfSense CE release.

This guide configures `VM-PFSENSE-GW` (VM 101: 1 vCPU, 2.0 GB RAM, 16 GB disk) as the Layer 3 gateway, stateful firewall, DHCP server, DNS forwarder, NAT router, and syslog exporter.

## 1. Console Install

- Boot `pfSense-CE-2.8.1-RELEASE-amd64.iso` (fallback: pfSense CE 2.7.2 if VirtIO regressions appear).
- Select **Install pfSense**, choose **Auto (UFS)** on the 16 GB VirtIO-SCSI disk, and reboot when finished (detach the ISO in Proxmox).
- At the console interface assignment prompt:
  - `vtnet0` = `WAN`
  - `vtnet1` = skip initially or assign after creating VLANs
- Select option **2 (Set interface(s) IP address)** -> `WAN`:
  - IPv4: `172.31.254.2`
  - Subnet mask: `30` (`255.255.255.252`)
  - Upstream gateway: `172.31.254.1`
  - Disable DHCP on WAN, disable IPv6, disable HTTP redirect if preferred (HTTPS recommended).

## 2. Mandatory VirtIO Offload Disable (Reboot Required)

On KVM/Proxmox VirtIO NICs, hardware offloading breaks checksums across VLAN trunks and routed frames.

- Open **System -> Advanced -> Networking**.
- Check **Disable hardware checksum offload**.
- Check **Disable hardware TCP segmentation offload**.
- Check **Disable hardware large receive offload**.
- Click **Save**, then run **Diagnostics -> Reboot**.
- Verify from the pfSense shell:

```sh
ifconfig -m vtnet1 | grep options
```

Confirm none of `RXCSUM`, `TXCSUM`, `TSO4`, or `LRO` are active in `options=`.

## 3. Interfaces, VLANs, MTU, and Gateways

- Open **Interfaces -> Assignments -> VLANs -> Add** (Parent Interface: `vtnet1`):
  - Tag `10`, Description `MGMT`
  - Tag `20`, Description `AUTH`
  - Tag `30`, Description `CORP`
  - Tag `40`, Description `GUEST`
  - Tag `50`, Description `QUAR`
  - Tag `60`, Description `SEC`
- Open **Interfaces -> Assignments** and assign each VLAN interface (`vtnet1.10` .. `vtnet1.60`).
- Configure each interface under **Interfaces -> \<name\>**:
  - **WAN (`vtnet0`)**: Static IPv4 `172.31.254.2/30`, gateway `172.31.254.1`, **MTU `1460`**, **MSS `1420`**, uncheck **Block private networks** and **Block bogon networks** (because `vmbr0` uses RFC 1918 transit `172.31.254.0/30`).
  - **MGMT (`vtnet1.10`)**: Static IPv4 `10.20.10.1/24`
  - **AUTH (`vtnet1.20`)**: Static IPv4 `10.20.20.1/24`
  - **CORP (`vtnet1.30`)**: Static IPv4 `10.20.30.1/24`
  - **GUEST (`vtnet1.40`)**: Static IPv4 `10.20.40.1/24`
  - **QUAR (`vtnet1.50`)**: Static IPv4 `10.20.50.1/24`
  - **SEC (`vtnet1.60`)**: Static IPv4 `10.20.60.1/24`

## 4. DHCP, Outbound NAT, and DNS Resolver

- **Services -> DHCP Server** (record whether Kea or ISC backend is active):
  - `MGMT`, `AUTH`, `SEC`: Disabled (static addressing only).
  - `CORP`: Enabled, Range `10.20.30.100` - `10.20.30.200`, DNS `10.20.30.1`, Gateway `10.20.30.1`.
  - `GUEST`: Enabled, Range `10.20.40.100` - `10.20.40.200`, DNS `10.20.40.1`, Gateway `10.20.40.1`.
  - `QUAR`: Enabled, Range `10.20.50.100` - `10.20.50.150`, DNS `10.20.50.1`, Gateway `10.20.50.1`.
- **Firewall -> NAT -> Outbound**:
  - Select **Automatic outbound NAT rule generation** (translates `10.20.0.0/16` out `vtnet0`).
- **Services -> DNS Resolver -> General Settings**:
  - Enable DNS Resolver, Network Interfaces: `MGMT`, `AUTH`, `CORP`, `GUEST`, `SEC`.
  - Enable Forwarding Mode (uses configured upstream DNS resolvers).

## 5. Aliases

Create under **Firewall -> Aliases -> IP / Ports**:

- `RFC1918_ALL` (Network): `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
- `CORP_DENY_INTERNAL` (Network): `10.20.10.0/24`, `10.20.20.0/24`, `10.20.40.0/24`, `10.20.50.0/24`, `10.20.60.0/24`, `172.31.254.0/30`
- `WIDS_HOST` (Host): `10.20.60.10`
- `NTP_SERVERS` (Host): `time.google.com`
- `ADMIN_PORTS` (Port): `22`, `80`, `443`, `3000`, `8006`, `8443`

## 6. Ordered Firewall Rules (First Match Wins)

Add rules strictly matching `pfsense/rules.yaml`.pfSense evaluates top-to-bottom on the **incoming interface** and stops at the first matching rule.

- **WAN (`vtnet0`)**: Zero inbound pass rules.
- **MGMT (`vtnet1.10`)**:
  - Pass `10.20.10.10` -> `10.20.20.10` UDP `1812, 1813` (RADIUS)
  - Pass `10.20.10.10` -> `10.20.60.10` TCP `8443` and UDP/TCP `514` (WIDS telemetry only)
  - Pass `10.20.10.2` -> `10.20.10.1, 10.20.20.10, 10.20.60.10` TCP `22, 443, 3000, 8006, 8443` (Admin jump)
  - Pass `10.20.10.0/24` -> `10.20.10.1` TCP/UDP `53` (DNS)
  - Pass `10.20.10.0/24` -> `NTP_SERVERS` UDP `123` (NTP)
  - Pass `10.20.10.0/24` -> `!RFC1918_ALL` TCP `80, 443` (Package updates)
  - Block `any` -> `any`, Log enabled (Default deny)
- **AUTH (`vtnet1.20`)**:
  - Pass `10.20.20.10` -> `10.20.60.10` TCP `8443` and UDP/TCP `514` (WIDS telemetry only)
  - Pass `10.20.20.0/24` -> `10.20.20.1` TCP/UDP `53` (DNS)
  - Pass `10.20.20.0/24` -> `NTP_SERVERS` UDP `123` (NTP)
  - Pass `10.20.20.0/24` -> `!RFC1918_ALL` TCP `80, 443` (Package updates)
  - Block `any` -> `any`, Log enabled (Default deny)
- **CORP (`vtnet1.30`)** — deny-internal rules MUST sit **above** DNS and web allow rules:
  - Block `10.20.30.0/24` -> `CORP_DENY_INTERNAL`, Log enabled
  - Block `10.20.30.0/24` -> `10.20.30.1` TCP `22, 80, 443`, Log enabled (Deny gateway admin)
  - Pass `10.20.30.0/24` -> `10.20.30.1` TCP/UDP `53` (DNS)
  - Pass `10.20.30.0/24` -> `!RFC1918_ALL` TCP `80, 443`, Log enabled (Web egress)
  - Block `any` -> `any`, Log enabled (Default deny)
- **GUEST (`vtnet1.40`)** — DNS allow MUST sit **above** the RFC 1918 block:
  - Pass `10.20.40.0/24` -> `10.20.40.1` TCP/UDP `53` (Guest DNS)
  - Block `10.20.40.0/24` -> `RFC1918_ALL`, Log enabled
  - Pass `10.20.40.0/24` -> `any` TCP `80, 443`, Log enabled (Internet web)
  - Block `any` -> `any`, Log enabled (Default deny)
- **QUAR (`vtnet1.50`)**:
  - Block `any` -> `any`, Log enabled (Quarantine drops everything)
- **SEC (`vtnet1.60`)**:
  - Pass `10.20.60.0/24` -> `10.20.60.1` TCP/UDP `53` (DNS)
  - Pass `10.20.60.0/24` -> `NTP_SERVERS` UDP `123` (NTP)
  - Pass `10.20.60.0/24` -> `!RFC1918_ALL` TCP `80, 443` (Package updates)
  - Block `any` -> `any`, Log enabled (Default deny)

## 7. Time Sync and Remote Syslog

- **System -> General Setup**: Timeservers `time.google.com`, Timezone `Etc/UTC`.
- **Status -> System Logs -> Settings -> Remote Logging**:
  - Check **Enable Remote Logging**.
  - Remote log server: `10.20.60.10:514`.
  - Log Message Format: **Syslog (RFC 5424)**.
  - Remote Syslog Contents: **Firewall events**, **DHCP events**, **System events**.
  - Click **Save**.

## 8. Automated Rule-Order Verification

Validate the YAML rule specification offline:

```bash
python3 pfsense/verify.py pfsense/rules.yaml
```
