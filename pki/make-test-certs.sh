#!/usr/bin/env bash
# STATUS: UNTESTED (unit-tested locally with OpenSSL in pki/tests/test_pki.py; not deployed on VM-RADIUS-PKI)
# Run on: VM-RADIUS-PKI (10.20.20.10) or offline PKI host
# Generates negative test certificates for W-02, W-03, and W-11:
#   - STA-EXPIRED-01 (backdated expired cert signed by Issuing CA)
#   - STA-SELF-01    (self-signed cert)
#   - STA-WRONGCA-01 (signed by an untrusted Rogue CA)
#   - STA-REVOKED-01 (signed by Issuing CA, then revoked in CRL)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PKI_DIR="${PKI_DIR:-/opt/vwise-pki}"
export VWISE_SAN="DNS:unused.vwise.local"

if [[ ! -f "$PKI_DIR/issuing/certs/issuing.crt" ]]; then
  echo "ERROR: Initialize the main PKI first with bash pki/init-ca.sh" >&2
  exit 1
fi

# 1. Expired client certificate (valid window in the past)
EXP_DIR="$PKI_DIR/out/STA-EXPIRED-01"
mkdir -p "$EXP_DIR"
openssl ecparam -name secp384r1 -genkey -noout -out "$EXP_DIR/STA-EXPIRED-01.key"
chmod 0400 "$EXP_DIR/STA-EXPIRED-01.key"
openssl req -config "${SCRIPT_DIR}/openssl/issuing-ca.cnf" \
  -key "$EXP_DIR/STA-EXPIRED-01.key" -new -sha384 \
  -subj "/O=V-WISE Lab/OU=TestNegative/CN=STA-EXPIRED-01" \
  -out "$EXP_DIR/STA-EXPIRED-01.csr"
openssl ca -batch -config "${SCRIPT_DIR}/openssl/issuing-ca.cnf" \
  -extensions v3_client -startdate 20200101000000Z -enddate 20200102000000Z -notext -md sha384 \
  -in "$EXP_DIR/STA-EXPIRED-01.csr" \
  -out "$EXP_DIR/STA-EXPIRED-01.crt"

# 2. Self-signed client certificate
SELF_DIR="$PKI_DIR/out/STA-SELF-01"
mkdir -p "$SELF_DIR"
openssl ecparam -name secp384r1 -genkey -noout -out "$SELF_DIR/STA-SELF-01.key"
chmod 0400 "$SELF_DIR/STA-SELF-01.key"
openssl req -x509 -new -key "$SELF_DIR/STA-SELF-01.key" -sha384 -days 30 \
  -subj "/O=V-WISE Negative/CN=STA-SELF-01" \
  -out "$SELF_DIR/STA-SELF-01.crt"

# 3. Wrong-CA certificate (separate Rogue CA not trusted by FreeRADIUS or supplicants)
WRONG_DIR="$PKI_DIR/out/STA-WRONGCA-01"
mkdir -p "$WRONG_DIR"
openssl ecparam -name secp384r1 -genkey -noout -out "$WRONG_DIR/rogue-ca.key"
chmod 0400 "$WRONG_DIR/rogue-ca.key"
openssl req -x509 -new -key "$WRONG_DIR/rogue-ca.key" -sha384 -days 365 \
  -subj "/O=Untrusted Test CA/CN=V-WISE Wrong Test CA" \
  -out "$WRONG_DIR/rogue-ca.crt"
openssl ecparam -name secp384r1 -genkey -noout -out "$WRONG_DIR/STA-WRONGCA-01.key"
chmod 0400 "$WRONG_DIR/STA-WRONGCA-01.key"
openssl req -new -key "$WRONG_DIR/STA-WRONGCA-01.key" -sha384 \
  -subj "/O=Untrusted Test CA/CN=STA-WRONGCA-01" \
  -out "$WRONG_DIR/STA-WRONGCA-01.csr"
openssl x509 -req -in "$WRONG_DIR/STA-WRONGCA-01.csr" \
  -CA "$WRONG_DIR/rogue-ca.crt" -CAkey "$WRONG_DIR/rogue-ca.key" -CAcreateserial \
  -days 30 -sha384 -out "$WRONG_DIR/STA-WRONGCA-01.crt"

# 4. Revoked client certificate (issued then revoked + CRL updated)
bash "${SCRIPT_DIR}/issue-client.sh" STA-REVOKED-01 365
bash "${SCRIPT_DIR}/revoke-client.sh" STA-REVOKED-01 keyCompromise

echo "OK: Generated negative test certificates under $PKI_DIR/out/:"
echo "  - STA-EXPIRED-01"
echo "  - STA-SELF-01"
echo "  - STA-WRONGCA-01"
echo "  - STA-REVOKED-01 (revoked in Issuing CRL)"
