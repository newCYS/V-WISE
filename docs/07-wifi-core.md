# 07 — Virtual Wireless Core and hwsim0 Frame Sensor

**STATUS: UNTESTED** — `hostapd` template syntax and `hwsim_sensor.py` PCAP batching were unit-tested offline; live `mac80211_hwsim` / Mininet-WiFi execution was not run.

![Virtual wireless topology inside VM-WIFI-CORE showing AP-CORP-01, AP-GUEST-01, AP-ROGUE-01, stations, and hwsim0 passive frame sensor](assets/wifi-topology.svg)
*Virtual wireless topology inside `VM-WIFI-CORE` (VM 103) with passive `hwsim0` TLS frame sensor.*

## Goal

Build upstream `hostap_2_11` (`hostapd`, `wpa_supplicant`, `eapol_test`) with WPA3-SAE, PMF, EAP-TLS, and Suite-B-192, install Mininet-WiFi with `wmediumd`, launch the virtual wireless core, and start the passive `hwsim0` TLS frame sensor.

## Run on

`VM-WIFI-CORE` (VM 103, Ubuntu 22.04 LTS, trunk VLANs `10;30;40;50`).

## Prerequisites

- Completed `docs/06-pki-radius.md` with client cert and `vwise-ca-chain.pem` copied to `/etc/vwise/pki/`.
- `RADIUS_SHARED_SECRET`, `GUEST_SAE_PASSPHRASE`, and `WIDS_SENSOR_TOKEN` configured in `/etc/vwise/vwise.env`.

## Steps

1. Preview and run the wireless stack installer:

```bash
sudo bash wifi-core/install.sh --dry-run
sudo bash wifi-core/install.sh
```

2. Verify `mac80211_hwsim` and custom `hostapd`:

```bash
modprobe mac80211_hwsim radios=0
lsmod | grep mac80211_hwsim
command -v hostapd
hostapd -v
```

3. Dry-run the topology launcher, then launch with the default WPA3-Enterprise 128-bit profile (static per-SSID bridges):

```bash
python3 wifi-core/topology.py --dry-run
sudo python3 wifi-core/topology.py --wpa-profile wpa3-128
```

Optional flags:
- `--wpa-profile wpa2` — WPA2-Enterprise fallback
- `--wpa-profile wpa3-192` — optional Suite-B-192 profile (requires GCMP-256 support)
- `--dynamic-vlan` — optional RFC 3580 dynamic VLAN assignment toggle
- `--rogue` — spawns virtual `AP-ROGUE-01` (`02:00:00:00:99:01`) for W-07 testing only

4. Install and start the systemd units for continuous operation (review paths inside `wifi-core/systemd/` first):

```bash
sudo cp wifi-core/systemd/vwise-sensor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vwise-sensor
```

## Expected output

- `AP-CORP-01` (`VWISE-CORPORATE`, `02:00:00:00:10:01`, ch `36`, VLAN `30`, PMF required).
- `AP-GUEST-01` (`VWISE-GUEST`, `02:00:00:00:10:02`, ch `11`, WPA3-SAE, `ap_isolate=1`, VLAN `40`).
- `hwsim0` is up and `hwsim_sensor.py` forwards gzipped PCAP batches over CA-pinned TLS to `https://10.20.60.10:8443/api/v1/frames`.

## Verify

```bash
ip link show hwsim0
sudo systemctl status vwise-sensor --no-pager
```

## Rollback

Stop `vwise-sensor`, stop `topology.py`, and remove `/run/vwise/*.conf`.

## Common errors

- **`hostapd` fails to parse config**: Keep strict `key=value` syntax — one directive per line, comments only on their own lines, never inline `#`.
- **`hwsim0` missing or DOWN**: `hwsim0` exists only inside `VM-WIFI-CORE` after `mac80211_hwsim` loads. Bring it up with `sudo ip link set dev hwsim0 up`.
- **Rejected station expecting VLAN 50**: Rejected 802.1X stations receive **no port and no IP**. VLAN 50 applies only to an Access-Accept carrying `Tunnel-Private-Group-Id=50`.
