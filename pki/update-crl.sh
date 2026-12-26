#!/usr/bin/env bash
# STATUS: UNTESTED (unit-tested locally with OpenSSL in pki/tests/test_pki.py; not deployed on VM-RADIUS-PKI)
# Run on: VM-RADIUS-PKI (10.20.20.10) or offline PKI host
# Regenerates the Issuing CA CRL (and optionally copies it into FreeRADIUS certdir) and runs openssl rehash.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PKI_DIR="${PKI_DIR:-/opt/vwise-pki}"
export VWISE_SAN="DNS:unused.vwise.local"

openssl ca -batch -config "${SCRIPT_DIR}/openssl/issuing-ca.cnf" \
  -gencrl -out "$PKI_DIR/issuing/crl/issuing.crl.pem"

mkdir -p "$PKI_DIR/crl"
cp "$PKI_DIR/issuing/crl/issuing.crl.pem" "$PKI_DIR/crl/issuing.crl.pem"
if [[ -f "$PKI_DIR/root/crl/root.crl.pem" ]]; then
  cp "$PKI_DIR/root/crl/root.crl.pem" "$PKI_DIR/crl/root.crl.pem"
fi
openssl rehash "$PKI_DIR/crl"

if [[ -n "${RADIUS_CRL_DIR:-}" && -d "$RADIUS_CRL_DIR" ]]; then
  cp "$PKI_DIR/crl/"*.crl.pem "$RADIUS_CRL_DIR/"
  openssl rehash "$RADIUS_CRL_DIR"
  echo "INFO: Updated FreeRADIUS CRL directory at $RADIUS_CRL_DIR"
fi

echo "OK: Issuing CRL refreshed and rehashed at $PKI_DIR/crl"
