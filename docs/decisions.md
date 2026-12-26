# Design Decisions Log

Records the concrete choices made for this public reference implementation where the design specification allowed options or required current vendor checks.

## Reference Implementation Status

- **Decision**: State prominently near the top of `README.md` that this repository is an **untested reference implementation** built from the specification and official docs, not a copy of a running lab. Mark every script/config not run end-to-end against real infrastructure with `STATUS: UNTESTED`.

## Hypervisor and Host OS

- **Decision**: Proxmox VE 9.x on Debian 13 (Trixie), LVM-thin storage (`local-lvm`), no ZFS, no Ceph.
- **Reason**: Proxmox VE 8 reached end of life on 2026-08-31. LVM-thin leaves enough RAM headroom on a 16 GB `n2-standard-4` host for all four VMs plus a 2.5 GB host reserve.

## Firewall Guest

- **Decision**: pfSense CE 2.8.1 (with 2.7.2 noted as fallback); mandatory VirtIO checksum, TSO, and LRO offload disable followed by reboot.
- **Reason**: Documented on `docs.netgate.com` with FreeBSD 15.0-CURRENT base and known KVM VirtIO offload guidance.

## Linux Guest OS (VM 102, 103, 104)

- **Decision**: Ubuntu Server 22.04 LTS (`jammy`).
- **Reason**: Mininet-WiFi's upstream `util/install.sh -Wlnfv` runs cleanly on 22.04 without Ubuntu 24.04's PEP 668 `EXTERNALLY-MANAGED` blocker and removed `pep8` package. FreeRADIUS 3.2 is officially packaged for `jammy` via NetworkRADIUS.

## FreeRADIUS 3.2 Source

- **Decision**: Official NetworkRADIUS APT repository (`http://packages.networkradius.com/freeradius-3.2/ubuntu/jammy jammy main`) with APT pin priority `999`.
- **Reason**: Ubuntu 22.04 default repositories ship FreeRADIUS 3.0.x (EOL).

## PKI Profile

- **Decision**: ECDSA P-384 / SHA-384 default (`PKI_PROFILE=p384`) with optional `rsa3072` profile; offline Root CA key encrypted with AES-256; Issuing CA online for server/client signing and CRL generation.
- **Reason**: Strong modern baseline compatible with both WPA3-Enterprise 128-bit and optional Suite-B-192.

## WPA Profiles and VLAN Assignment

- **Decision**: Default Corporate SSID to **WPA3-Enterprise 128-bit** (`WPA-EAP-SHA256`, `CCMP`, `ieee80211w=2` PMF required). Provide WPA2-Enterprise fallback and optional Suite-B-192 templates.
- **Decision**: Default Guest SSID to **WPA3-SAE** (`sae_pwe=2`, `ieee80211w=2`, `ap_isolate=1`) with a randomly generated passphrase.
- **Decision**: Default to **static per-SSID VLAN bridging** (Corporate -> VLAN 30, Guest -> VLAN 40). RFC 3580 dynamic VLAN is documented and toggled via `--dynamic-vlan`.
- **Decision**: Rejected 802.1X stations receive **no port and no IP address**. VLAN 50 applies only when an `Access-Accept` explicitly carries `Tunnel-Private-Group-Id=50`.

## Firewall Ordering

- **Decision**: Enforce Corporate deny-internal (`CORP_DENY_INTERNAL`) and gateway admin deny (`10.20.30.1:22,80,443`) **above** DNS/web allow rules. Enforce Guest DNS allow (`10.20.40.1:53`) **above** the `RFC1918_ALL` block rule. Enforce explicit logged default-deny last on every VLAN and zero inbound pass rules on WAN.
- **Reason**: pfSense evaluates first-match-wins top-to-bottom on the incoming interface.

## Wireless Frame Capture

- **Decision**: Run `wifi-core/sensor/hwsim_sensor.py` inside `VM-WIFI-CORE`, bringing up `hwsim0` and forwarding gzipped PCAP batches over CA-pinned TLS to `https://10.20.60.10:8443/api/v1/frames`.
- **Reason**: `hwsim0` exists only inside `VM-WIFI-CORE` and cannot be bridged directly to `VM-WIDS-MON`.

## Grafana Datasource

- **Decision**: Use `frser-sqlite-datasource` in read-only mode (`pathOptions: mode=ro`) against `/var/lib/vwise/wids.db`, querying read-only SQL views created by WIDS M9.
- **Reason**: Avoids adding a separate time-series database process inside the 4.0 GB RAM budget of `VM-WIDS-MON`.

## Repository Layout and Licensing

- **Decision**: Built cleanly under `v-wise/` with MIT License (`Copyright (c) 2026 Hashem Al-Sukar`), zero Markdown/HTML tables anywhere, and ten hand-authored SVG/PNG diagrams generated from code.
