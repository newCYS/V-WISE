#!/usr/bin/env bash
# STATUS: UNTESTED (unit-tested locally with OpenSSL in pki/tests/test_pki.py; not deployed on VM-RADIUS-PKI)
# Run on: VM-RADIUS-PKI (10.20.20.10) or offline PKI host
# Revokes an issued certificate and immediately regenerates + rehashes the Issuing CA CRL.
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: bash pki/revoke-client.sh <common-name-or-cert-path> [crl-reason]" >&2
  exit 1
fi

TARGET="$1"
REASON="${2:-keyCompromise}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PKI_DIR="${PKI_DIR:-/opt/vwise-pki}"
export VWISE_SAN="DNS:unused.vwise.local"

if [[ -f "$TARGET" ]]; then
  CERT_PATH="$TARGET"
else
  CERT_PATH="$PKI_DIR/out/$TARGET/${TARGET}.crt"
fi

if [[ ! -f "$CERT_PATH" ]]; then
  echo "ERROR: Certificate not found: $CERT_PATH" >&2
  exit 1
fi

openssl ca -batch -config "${SCRIPT_DIR}/openssl/issuing-ca.cnf" \
  -revoke "$CERT_PATH" -crl_reason "$REASON"

bash "${SCRIPT_DIR}/update-crl.sh"
echo "OK: Revoked $CERT_PATH (reason=$REASON) and refreshed CRL."
