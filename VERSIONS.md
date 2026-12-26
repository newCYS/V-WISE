# Pinned Versions and Compatibility

Verified against official documentation as of **2026-12-27**. Re-verify package availability before provisioning a new lab.

## Layer 1 — GCP Compute Engine Host

- **Machine type**: `n2-standard-4` (4 vCPU, 16 GB RAM)
- **Boot disk**: 120 GB `pd-balanced`
- **Base image**: `debian-13` (`debian-cloud` project, Debian 13 "Trixie")
- **CPU platform**: `Intel Cascade Lake` minimum (`--enable-nested-virtualization`, `--can-ip-forward`)
- **Egress**: `--no-address` with Cloud Router and Cloud NAT
- **SSH access**: IAP TCP forwarding only (`35.235.240.0/20` to TCP `22`)
- **Reference**: Google Cloud nested virtualization documentation

## Layer 2 — Hypervisor

- **Proxmox VE**: 9.x (`trixie` `pve-no-subscription` repository)
- **Why not PVE 8**: Proxmox VE 8 reached end of life on 2026-08-31.
- **Storage**: LVM-thin (`local-lvm`); no ZFS, no Ceph (preserves RAM on 16 GB host).
- **Network package**: `ifupdown2` for VLAN-aware `vmbr1` bridge configuration.
- **Reference**: Proxmox VE wiki ("Install Proxmox VE on Debian 13 Trixie")

## Layer 3 — Virtual Networking

- **Transit bridge**: `vmbr0` (`172.31.254.0/30`, MTU `1460`, L3 MASQUERADE to `ens4`)
- **Internal bridge**: `vmbr1` (VLAN-aware, tags `10-60`, never bridged to `ens4`)
- **Firewall**: `nftables` on the Debian/Proxmox L1 host

## Layer 4 — Firewall / Gateway (VM 101)

- **pfSense CE**: 2.8.1 (`pfSense-CE-2.8.1-RELEASE-amd64.iso`, FreeBSD 15.0-CURRENT, documented on `docs.netgate.com`)
- **Fallback**: pfSense CE 2.7.2 if VirtIO (`vtnet`) issues block lab bring-up
- **Note**: Netgate maintains newer releases (pfSense CE 2.9.x line noted in late 2026); 2.8.1 is retained as the conservative pinned baseline because of documented release notes and `vtnet` offload guidance. Re-check Netgate's download mirror before install.
- **Mandatory setting**: Disable hardware checksum offload, TSO, and LRO under **System -> Advanced -> Networking**, then reboot.

## Layer 5 — Linux Guest OS (VM 102, VM 103, VM 104)

- **Ubuntu Server**: 22.04 LTS (`jammy-server-cloudimg-amd64.img`)
- **Why 22.04 LTS instead of 24.04 LTS**: Mininet-WiFi's upstream `util/install.sh -Wlnfv` assumes legacy Python/APT packaging (`pep8`, no PEP 668 `EXTERNALLY-MANAGED` blocker). Ubuntu 22.04 LTS remains supported and is explicitly supported by NetworkRADIUS FreeRADIUS 3.2 packages.
- **Kernel extra modules**: `linux-modules-extra-$(uname -r)` (ensures `mac80211_hwsim` is present on cloud kernels)

## Layer 5 — AAA and PKI (VM 102)

- **FreeRADIUS**: 3.2.x from official NetworkRADIUS APT repository (`http://packages.networkradius.com/freeradius-3.2/ubuntu/jammy jammy main`, APT pin priority `999`)
- **Signing key**: `https://packages.networkradius.com/pgp/packages%40networkradius.com`
- **Why not Ubuntu 22.04 default repo**: Ubuntu 22.04 ships FreeRADIUS 3.0.x (EOL).
- **OpenSSL**: System OpenSSL 3.0.x on Ubuntu 22.04 LTS (PKI default profile: ECDSA P-384 / SHA-384; optional `rsa3072` profile).

## Layer 6 — Wireless Emulation (VM 103)

- **hostapd / wpa_supplicant / eapol_test**: Built from upstream `hostap_2_11` (`https://w1.fi/hostap.git`) with `CONFIG_SAE=y`, `CONFIG_IEEE80211W=y`, `CONFIG_EAP_TLS=y`, `CONFIG_SUITEB=y`, `CONFIG_SUITEB192=y`, `CONFIG_FULL_DYNAMIC_VLAN=y`.
- **Mininet-WiFi**: `https://github.com/intrig-unicamp/mininet-wifi.git` (record exact commit hash at install time in `/etc/vwise/mininet-wifi.commit`).
- **Medium emulation**: `wmediumd` (server mode, socket `/var/run/wmediumd.sock`) with `mac80211_hwsim`.
- **Default WPA profile**: WPA3-Enterprise 128-bit (`WPA-EAP-SHA256`, `CCMP`, `ieee80211w=2`). WPA2-Enterprise fallback and WPA3-Enterprise 192-bit templates are also provided.
- **Guest SSID profile**: WPA3-SAE (`wpa_key_mgmt=SAE`, `sae_pwe=2`, `ieee80211w=2`, `ap_isolate=1`).

## Layer 7 — WIDS, Evidence API, and Grafana (VM 104)

- **Python**: `>=3.10` (Ubuntu 22.04 default Python 3.10.x)
- **FastAPI**: `>=0.110,<1`
- **Uvicorn**: `>=0.27,<1` (`uvicorn[standard]`)
- **Pydantic**: `>=2.6,<3`
- **Scapy**: `>=2.5,<3`
- **Cryptography**: `>=42.0`
- **HTTPX**: `>=0.27,<1`
- **PyYAML**: `>=6.0,<7`
- **python-ulid**: `>=2.2,<4`
- **aiofiles**: `>=23.2,<26`
- **Grafana OSS**: Current stable from `https://apt.grafana.com` (11.x-13.x line; pin exact installed version on the VM).
- **Grafana SQLite plugin**: `frser-sqlite-datasource` (`>=4.1.x`, configured read-only with `pathOptions: mode=ro`).

## CI and Verification Tooling

- **gitleaks**: v8.21.2 (full history scan, `fetch-depth: 0`)
- **shellcheck**: Ubuntu 22.04 APT package
- **ruff**: `>=0.4`
- **pytest**: `>=8.0`
- **mypy**: `>=1.10`
- **jsonschema**: `>=4.21`
- **yamllint**: `>=1.35`
