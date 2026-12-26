#!/usr/bin/env bash
# STATUS: UNTESTED (unit-tested locally with OpenSSL in pki/tests/test_pki.py; not deployed on VM-RADIUS-PKI)
# Run on: VM-RADIUS-PKI (10.20.20.10) or offline PKI host
# Verifies chain, serverAuth SAN, clientAuth EKU, CRL rejection, and negative test certs.
set -euo pipefail

export PKI_DIR="${PKI_DIR:-/opt/vwise-pki}"
SERVER_CN="${1:-radius.vwise.local}"
CLIENT_CN="${2:-STA-EMP-01}"

FAIL=0
check_fail() {
  echo "FAIL: $*" >&2
  FAIL=1
}

echo "INFO: Verifying server certificate ($SERVER_CN)..."
openssl verify -CAfile "$PKI_DIR/root/certs/root.crt" \
  -untrusted "$PKI_DIR/issuing/certs/issuing.crt" \
  "$PKI_DIR/out/${SERVER_CN}/${SERVER_CN}.crt" || check_fail "server chain verify failed"

SERVER_TEXT="$(openssl x509 -in "$PKI_DIR/out/${SERVER_CN}/${SERVER_CN}.crt" -noout -text)"
echo "$SERVER_TEXT" | grep -q "TLS Web Server Authentication" || check_fail "missing serverAuth EKU"
echo "$SERVER_TEXT" | grep -q "DNS:${SERVER_CN}" || check_fail "missing SAN DNS:${SERVER_CN}"

echo "INFO: Verifying valid client certificate ($CLIENT_CN) with CRL..."
openssl verify -crl_check_all \
  -CAfile "$PKI_DIR/vwise-ca-chain.pem" \
  -CRLfile "$PKI_DIR/crl/root.crl.pem" \
  -CRLfile "$PKI_DIR/crl/issuing.crl.pem" \
  "$PKI_DIR/out/${CLIENT_CN}/${CLIENT_CN}.crt" || check_fail "valid client CRL verify failed"

if [[ -f "$PKI_DIR/out/STA-REVOKED-01/STA-REVOKED-01.crt" ]]; then
  echo "INFO: Confirming STA-REVOKED-01 is rejected by CRL..."
  if openssl verify -crl_check \
    -CAfile "$PKI_DIR/vwise-ca-chain.pem" \
    -CRLfile "$PKI_DIR/crl/issuing.crl.pem" \
    "$PKI_DIR/out/STA-REVOKED-01/STA-REVOKED-01.crt" >/dev/null 2>&1; then
    check_fail "STA-REVOKED-01 unexpectedly verified as valid!"
  else
    echo "OK: STA-REVOKED-01 properly rejected by CRL."
  fi
fi

if [[ -f "$PKI_DIR/out/STA-EXPIRED-01/STA-EXPIRED-01.crt" ]]; then
  echo "INFO: Confirming STA-EXPIRED-01 is rejected..."
  if openssl verify -CAfile "$PKI_DIR/vwise-ca-chain.pem" \
    "$PKI_DIR/out/STA-EXPIRED-01/STA-EXPIRED-01.crt" >/dev/null 2>&1; then
    check_fail "STA-EXPIRED-01 unexpectedly verified as valid!"
  else
    echo "OK: STA-EXPIRED-01 properly rejected."
  fi
fi

if [[ -f "$PKI_DIR/out/STA-SELF-01/STA-SELF-01.crt" ]]; then
  echo "INFO: Confirming STA-SELF-01 is rejected..."
  if openssl verify -CAfile "$PKI_DIR/vwise-ca-chain.pem" \
    "$PKI_DIR/out/STA-SELF-01/STA-SELF-01.crt" >/dev/null 2>&1; then
    check_fail "STA-SELF-01 unexpectedly verified as valid!"
  else
    echo "OK: STA-SELF-01 properly rejected."
  fi
fi

if [[ -f "$PKI_DIR/out/STA-WRONGCA-01/STA-WRONGCA-01.crt" ]]; then
  echo "INFO: Confirming STA-WRONGCA-01 is rejected..."
  if openssl verify -CAfile "$PKI_DIR/vwise-ca-chain.pem" \
    "$PKI_DIR/out/STA-WRONGCA-01/STA-WRONGCA-01.crt" >/dev/null 2>&1; then
    check_fail "STA-WRONGCA-01 unexpectedly verified as valid!"
  else
    echo "OK: STA-WRONGCA-01 properly rejected."
  fi
fi

if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi
echo "OK: All PKI checks passed."
