# Threat Model

V-WISE is a closed defensive laboratory designed to study enterprise WLAN threats without touching real wireless spectrum.

## Assets

- **Root CA and Issuing CA private keys** (trust anchor for EAP-TLS and WIDS TLS)
- **FreeRADIUS shared secret and API Bearer tokens**
- **Management VLAN (`10.20.10.0/24`) and Security VLAN (`10.20.60.0/24`)**
- **Forensic evidence store (`/var/lib/vwise/wids.db`) and SHA-256 bundles**

## Trust Boundaries

- **Cloud edge (`ens4` / `vmbr0`)**: L3 terminated with `nftables` MASQUERADE; zero public IP; SSH allowed only from GCP IAP range `35.235.240.0/20`.
- **Inter-VLAN boundary (`VM-PFSENSE-GW`)**: Default deny, first-match-wins ordered rules, logged drops.
- **Wireless air (`mac80211_hwsim`)**: Untrusted by default until 802.1X EAP-TLS completes with valid non-revoked X.509 credentials.
- **Telemetry ingest (`10.20.60.10:8443`)**: CA-pinned TLS with Bearer-token authentication for all write operations.

## Key Threats and Mitigations

- **Spoofed or Rogue AP / Evil Twin (`AP-ROGUE-01`)**
  - Mitigation: Signed AP inventory baseline (M2), BSSID/channel/PMF drift validator (M3), rogue/Evil Twin detector (M6), and mandatory server SAN validation on supplicants (`altsubject_match="DNS:radius.vwise.local"`). Validated by W-07, W-08, W-11.
- **Stolen, expired, self-signed, or revoked client certificate**
  - Mitigation: Two-tier PKI, strict `clientAuth` EKU, FreeRADIUS `check_crl = yes`, `check_all_crl = yes`, TLS session cache disabled. Validated by W-02, W-03.
- **Unauthorized wireless station attempting DHCP/routing**
  - Mitigation: Failed 802.1X stations receive `Access-Reject` with no port and no IP address. Validated by W-04.
- **Guest or corporate lateral movement to admin/AAA/WIDS**
  - Mitigation: `ap_isolate=1` on guest SSID; pfSense `CORP_DENY_INTERNAL` and gateway-admin deny rules above allow rules; Guest `RFC1918_ALL` block below DNS allow; explicit default deny on every VLAN. Validated by W-05, W-06.
- **AAA outage causing fail-open access**
  - Mitigation: `hostapd` and FreeRADIUS default to fail-closed (no cached accept, no open fallback); WIDS raises availability alert. Validated by W-09.
- **Evidence tampering or unauthenticated API writes**
  - Mitigation: Bearer token auth required on all API writes; hash-chained SQLite events; SHA-256 evidence bundle manifests; Grafana mounted `mode=ro`. Validated by W-12.
- **Accidental secret leakage into public git history**
  - Mitigation: `.gitignore`, `.env.example` with `CHANGE_ME_` placeholders, runtime placeholder rejection, `gitleaks` full-history CI scan, and `scripts/check_repo.py`.

## Out of Scope Threats

- Physical layer RF jamming, SDR replay, or side-channel attacks (no physical radios).
- Hypervisor escape or GCP control-plane compromise.
- Volumetric DDoS or multi-node high-availability failover testing.
