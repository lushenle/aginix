#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="${1:-$SCRIPT_DIR/certs}"

if ! command -v openssl >/dev/null 2>&1; then
  echo "error: openssl is required to generate local TLS certificates" >&2
  exit 1
fi

mkdir -p "$CERT_DIR"

if [[ -f "$CERT_DIR/ca.pem" && -f "$CERT_DIR/server.pem" && -f "$CERT_DIR/server.key" ]]; then
  echo "certs already exist in $CERT_DIR (skipping generation)"
  exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cat >"$TMP_DIR/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = Aginix Local Dev CA

[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

cat >"$TMP_DIR/server.cnf" <<'EOF'
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no

[dn]
CN = search-gateway

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:search-gateway,DNS:localhost,IP:127.0.0.1
EOF

openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$TMP_DIR/ca.key" \
  -out "$CERT_DIR/ca.pem" \
  -config "$TMP_DIR/ca.cnf" >/dev/null 2>&1

openssl req -newkey rsa:2048 -nodes \
  -keyout "$CERT_DIR/server.key" \
  -out "$TMP_DIR/server.csr" \
  -config "$TMP_DIR/server.cnf" >/dev/null 2>&1

openssl x509 -req -days 365 \
  -in "$TMP_DIR/server.csr" \
  -CA "$CERT_DIR/ca.pem" \
  -CAkey "$TMP_DIR/ca.key" \
  -CAcreateserial \
  -out "$CERT_DIR/server.pem" \
  -extensions v3_req \
  -extfile "$TMP_DIR/server.cnf" >/dev/null 2>&1

chmod 644 "$CERT_DIR/ca.pem" "$CERT_DIR/server.pem"
# Local-only dev key mounted read-only into the non-root search-gateway container.
chmod 644 "$CERT_DIR/server.key"
echo "generated local CA and server certs in $CERT_DIR"
