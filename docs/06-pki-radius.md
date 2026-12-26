# 06 — Two-Tier OpenSSL PKI and FreeRADIUS 3.2

**STATUS: UNTESTED** — PKI scripts were exercised in a temporary local directory via `pki/tests/test_pki.py`; FreeRADIUS installation and runtime were not executed on a live VM.

![Two-tier OpenSSL PKI hierarchy showing offline Root CA, Issuing CA, serverAuth and clientAuth certificates, CRL, and four negative test certificates](assets/pki-chain.svg)
*Two-tier OpenSSL PKI hierarchy, CRL enforcement, and negative test certificate fixtures.*

![802.1X EAP-TLS authentication sequence diagram showing happy path Access-Accept and three failure paths](assets/eap-tls-flow.svg)
*802.1X EAP-TLS sequence including invalid/revoked cert rejection, untrusted server cert abort, and RADIUS-down fail-closed behavior.*

## Goal

Initialize the offline Root CA and online Issuing CA, generate server/client and negative test certificates, and install FreeRADIUS 3.2 configured strictly for EAP-TLS with CRL enforcement and disabled TLS session caching.

## Run on

`VM-RADIUS-PKI` (VM 102, `10.20.20.10`, Ubuntu 22.04 LTS). Keep the Root CA private key offline after signing the Issuing CA.

## Prerequisites

- Completed `docs/05-pfsense.md` (VLAN 20 egress for APT updates and NTP working).
- `.env` populated with random `PKI_ROOT_PASSPHRASE` and `RADIUS_SHARED_SECRET`.

## Steps

1. Initialize the two-tier PKI (default profile: ECDSA P-384 / SHA-384):

```bash
export PKI_DIR=/opt/vwise-pki
sudo -E bash pki/init-ca.sh
```

2. Issue the FreeRADIUS server cert (`SAN: DNS:radius.vwise.local`), the WIDS API cert, and the valid employee client cert:

```bash
sudo -E bash pki/issue-server.sh radius.vwise.local DNS:radius.vwise.local 730
sudo -E bash pki/issue-server.sh wids.vwise.local DNS:wids.vwise.local,IP:10.20.60.10 730
sudo -E bash pki/issue-client.sh STA-EMP-01 365
```

3. Generate negative test certificates (expired, self-signed, wrong-CA, revoked):

```bash
sudo -E bash pki/make-test-certs.sh
```

4. Verify the chain, EKUs, SAN, CRL rejection, and negative certs:

```bash
sudo -E bash pki/verify.sh radius.vwise.local STA-EMP-01
```

5. Install FreeRADIUS 3.2 from the official NetworkRADIUS repository and deploy V-WISE configs:

```bash
sudo bash radius/install.sh --dry-run
sudo bash radius/install.sh
```

6. Copy `radius.vwise.local.{crt,key}`, `vwise-ca-chain.pem`, and `crl/*.crl.pem` into `/etc/freeradius/3.0/certs/vwise/` and run `sudo openssl rehash /etc/freeradius/3.0/certs/vwise/crl`, then restart `freeradius`.

## Expected output

- `pki/verify.sh` reports valid chain/SAN/EKU for `radius.vwise.local` and `STA-EMP-01`, and rejects `STA-REVOKED-01`, `STA-EXPIRED-01`, `STA-SELF-01`, and `STA-WRONGCA-01`.
- `freeradius -v` reports `3.2.x` from NetworkRADIUS.
- `freeradius -CX` passes configuration validation cleanly.

## Verify

```bash
freeradius -v
sudo freeradius -CX
sudo systemctl is-active freeradius
```

## Rollback

Remove `/opt/vwise-pki` and `/etc/freeradius/3.0/certs/vwise`, or roll back VM 102 snapshot.

## Common errors

- **Revoked cert still accepted**: Verify `check_crl = yes`, `check_all_crl = yes`, `cache { enable = no }`, and re-run `openssl rehash` on the CRL directory after running `pki/revoke-client.sh`.
- **FreeRADIUS 3.0 installed instead of 3.2**: Confirm `/etc/apt/preferences.d/networkradius` pins `packages.networkradius.com` at priority `999`.
- **Missing SAN mismatch protection**: Supplicants must keep `altsubject_match="DNS:radius.vwise.local"`.
