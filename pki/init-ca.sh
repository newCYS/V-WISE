#!/usr/bin/env bash
# STATUS: UNTESTED (unit-tested locally with OpenSSL in pki/tests/test_pki.py; not deployed on VM-RADIUS-PKI)
# Run on: VM-RADIUS-PKI (10.20.20.10) or offline operator workstation
# Initializes the two-tier OpenSSL PKI: offline Root CA (encrypted key) + Issuing CA + initial CRLs.
set -euo pipefail

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    *) echo "Usage: bash pki/init-ca.sh [--dry-run]" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
if [[ -f "${REPO_ROOT}/.env" && -z "${PKI_DIR:-}" ]]; then
  # shellcheck disable=SC1090
  set -a
  source "${REPO_ROOT}/.env"
  set +a
fi

export PKI_DIR="${PKI_DIR:-/opt/vwise-pki}"
export PKI_PROFILE="${PKI_PROFILE:-p384}"
export VWISE_SAN="${VWISE_SAN:-DNS:radius.vwise.local}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "+ initialize two-tier PKI at ${PKI_DIR} (profile=${PKI_PROFILE})"
  exit 0
fi

PASS_FILE="${PKI_ROOT_PASS_FILE:-}"
TEMP_PASS=""
cleanup() {
  if [[ -n "$TEMP_PASS" && -f "$TEMP_PASS" ]]; then
    rm -f "$TEMP_PASS"
  fi
}
trap cleanup EXIT

if [[ -z "$PASS_FILE" ]]; then
  if [[ -z "${PKI_ROOT_PASSPHRASE:-}" || "${PKI_ROOT_PASSPHRASE}" == CHANGE_ME_* ]]; then
    echo "ERROR: Set PKI_ROOT_PASS_FILE or a non-placeholder PKI_ROOT_PASSPHRASE in .env." >&2
    exit 1
  fi
  TEMP_PASS="$(mktemp)"
  chmod 0600 "$TEMP_PASS"
  printf '%s' "$PKI_ROOT_PASSPHRASE" > "$TEMP_PASS"
  PASS_FILE="$TEMP_PASS"
fi

gen_key() {
  local out_key="$1"
  local encrypted="${2:-0}"
  if [[ "$PKI_PROFILE" == "p384" ]]; then
    if [[ "$encrypted" == "1" ]]; then
      openssl ecparam -name secp384r1 -genkey | openssl ec -aes256 -passout "file:${PASS_FILE}" -out "$out_key"
    else
      openssl ecparam -name secp384r1 -genkey -noout -out "$out_key"
    fi
  elif [[ "$PKI_PROFILE" == "rsa3072" ]]; then
    if [[ "$encrypted" == "1" ]]; then
      openssl genrsa -aes256 -passout "file:${PASS_FILE}" -out "$out_key" 3072
    else
      openssl genrsa -out "$out_key" 3072
    fi
  else
    echo "ERROR: Unsupported PKI_PROFILE=$PKI_PROFILE (use p384 or rsa3072)" >&2
    exit 1
  fi
  chmod 0400 "$out_key"
}

for tier in root issuing; do
  mkdir -p "$PKI_DIR/$tier"/{private,certs,newcerts,crl}
  chmod 0700 "$PKI_DIR/$tier/private"
  touch "$PKI_DIR/$tier/index.txt"
  [[ -f "$PKI_DIR/$tier/serial" ]] || echo "1000" > "$PKI_DIR/$tier/serial"
  [[ -f "$PKI_DIR/$tier/crlnumber" ]] || echo "1000" > "$PKI_DIR/$tier/crlnumber"
done
mkdir -p "$PKI_DIR/crl" "$PKI_DIR/out"

if [[ -f "$PKI_DIR/root/certs/root.crt" && -f "$PKI_DIR/issuing/certs/issuing.crt" ]]; then
  echo "OK: PKI already initialized at $PKI_DIR"
  exit 0
fi

# 1. Offline Root CA (10 years, pathlen:1, AES-256 encrypted key)
gen_key "$PKI_DIR/root/private/root.key" 1
openssl req -config "${SCRIPT_DIR}/openssl/root-ca.cnf" \
  -key "$PKI_DIR/root/private/root.key" -passin "file:${PASS_FILE}" \
  -new -x509 -days 3650 -sha384 -extensions v3_root \
  -subj "/O=V-WISE Lab/OU=Security/CN=V-WISE Root CA" \
  -out "$PKI_DIR/root/certs/root.crt"

# 2. Issuing CA (5 years, pathlen:0)
gen_key "$PKI_DIR/issuing/private/issuing.key" 0
openssl req -config "${SCRIPT_DIR}/openssl/issuing-ca.cnf" \
  -key "$PKI_DIR/issuing/private/issuing.key" \
  -new -sha384 \
  -subj "/O=V-WISE Lab/OU=Wireless AAA/CN=V-WISE Issuing CA" \
  -out "$PKI_DIR/issuing/issuing.csr"

openssl ca -batch -config "${SCRIPT_DIR}/openssl/root-ca.cnf" \
  -passin "file:${PASS_FILE}" \
  -extensions v3_issuing -days 1825 -notext -md sha384 \
  -in "$PKI_DIR/issuing/issuing.csr" \
  -out "$PKI_DIR/issuing/certs/issuing.crt"

# 3. Trust chain (Issuing + Root)
cat "$PKI_DIR/issuing/certs/issuing.crt" "$PKI_DIR/root/certs/root.crt" > "$PKI_DIR/vwise-ca-chain.pem"

# 4. Initial CRLs + OpenSSL hash symlinks
openssl ca -batch -config "${SCRIPT_DIR}/openssl/root-ca.cnf" \
  -passin "file:${PASS_FILE}" -gencrl -out "$PKI_DIR/root/crl/root.crl.pem"
openssl ca -batch -config "${SCRIPT_DIR}/openssl/issuing-ca.cnf" \
  -gencrl -out "$PKI_DIR/issuing/crl/issuing.crl.pem"

cp "$PKI_DIR/root/crl/root.crl.pem" "$PKI_DIR/crl/root.crl.pem"
cp "$PKI_DIR/issuing/crl/issuing.crl.pem" "$PKI_DIR/crl/issuing.crl.pem"
openssl rehash "$PKI_DIR/crl"

echo "OK: V-WISE two-tier PKI initialized at $PKI_DIR (profile=$PKI_PROFILE)."
echo "SECURITY: Move $PKI_DIR/root/private/root.key offline after issuing the Issuing CA."
