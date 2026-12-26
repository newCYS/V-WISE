#!/usr/bin/env bash
# STATUS: UNTESTED (unit-tested locally with OpenSSL in pki/tests/test_pki.py; not deployed on VM-RADIUS-PKI)
# Run on: VM-RADIUS-PKI (10.20.20.10) or offline PKI host
# Issues a serverAuth certificate with Subject Alternative Name (default: DNS:radius.vwise.local).
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: bash pki/issue-server.sh <common-name> [san-list] [days]" >&2
  echo "Example: bash pki/issue-server.sh radius.vwise.local DNS:radius.vwise.local 730" >&2
  exit 1
fi

CN="$1"
SAN="${2:-DNS:${CN}}"
DAYS="${3:-730}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PKI_DIR="${PKI_DIR:-/opt/vwise-pki}"
export PKI_PROFILE="${PKI_PROFILE:-p384}"
export VWISE_SAN="$SAN"

OUT_DIR="$PKI_DIR/out/$CN"
mkdir -p "$OUT_DIR"

if [[ "$PKI_PROFILE" == "p384" ]]; then
  openssl ecparam -name secp384r1 -genkey -noout -out "$OUT_DIR/${CN}.key"
elif [[ "$PKI_PROFILE" == "rsa3072" ]]; then
  openssl genrsa -out "$OUT_DIR/${CN}.key" 3072
else
  echo "ERROR: Unsupported PKI_PROFILE=$PKI_PROFILE" >&2
  exit 1
fi
chmod 0400 "$OUT_DIR/${CN}.key"

openssl req -config "${SCRIPT_DIR}/openssl/issuing-ca.cnf" \
  -key "$OUT_DIR/${CN}.key" -new -sha384 \
  -subj "/O=V-WISE Lab/OU=Servers/CN=${CN}" \
  -out "$OUT_DIR/${CN}.csr"

openssl ca -batch -config "${SCRIPT_DIR}/openssl/issuing-ca.cnf" \
  -extensions v3_server -days "$DAYS" -notext -md sha384 \
  -in "$OUT_DIR/${CN}.csr" \
  -out "$OUT_DIR/${CN}.crt"

cp "$PKI_DIR/vwise-ca-chain.pem" "$OUT_DIR/vwise-ca-chain.pem"
echo "OK: Issued serverAuth certificate for ${CN} (SAN=${SAN}) at ${OUT_DIR}/${CN}.crt"
