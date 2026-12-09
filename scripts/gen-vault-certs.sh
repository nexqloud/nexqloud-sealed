#!/usr/bin/env bash
set -euo pipefail

# Generates the PKI for the sealed-vault mTLS hop:
#   ca.pem                       the trust anchor (shared by vault + das-service)
#   vault-server.{pem,key}       the vault's HTTPS server cert (signed by ca)
#   das-client.{pem,key}         das-service's client cert for /v1/swap (signed by ca)
#
# Usage:
#   scripts/gen-vault-certs.sh <out-dir> <public-hostname> [nebula-ip]
#
# <public-hostname> is the name clients dial (e.g. vault.das-dev.dcptunnel.net) —
# it goes into the server cert's SAN so mTLS hostname verification passes.
# <nebula-ip> is the vault's overlay address for direct (non-edge) access.
#
# Vault env:      NEXQLOUD_VAULT_TLS_CERT=vault-server.pem
#                 NEXQLOUD_VAULT_TLS_KEY=vault-server.key
#                 NEXQLOUD_VAULT_CLIENT_CA=ca.pem
# das-service:    DAS_ENCLAVE_CLIENT_CERT=das-client.pem
#                 DAS_ENCLAVE_CLIENT_KEY=das-client.key
#                 DAS_ENCLAVE_CA=ca.pem

OUT="${1:-.}"
HOST="${2:-sealed-vault}"
NEBULA_IP="${3:-100.64.8.113}"

mkdir -p "$OUT"

openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/ca.key"
openssl req -x509 -new -key "$OUT/ca.key" -sha256 -days 365 -subj "/CN=sealed-vault-ca" -out "$OUT/ca.pem"

openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/vault-server.key"
openssl req -new -key "$OUT/vault-server.key" -subj "/CN=sealed-vault" -out "$OUT/vault-server.csr"
cat > "$OUT/vault-server.ext" <<EOF
subjectAltName=DNS:${HOST},IP:${NEBULA_IP},IP:127.0.0.1
EOF
openssl x509 -req -in "$OUT/vault-server.csr" -CA "$OUT/ca.pem" -CAkey "$OUT/ca.key" \
  -CAcreateserial -days 365 -sha256 \
  -extfile "$OUT/vault-server.ext" \
  -out "$OUT/vault-server.pem"
rm -f "$OUT/vault-server.ext"

openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/das-client.key"
openssl req -new -key "$OUT/das-client.key" -subj "/CN=das-service" -out "$OUT/das-client.csr"
openssl x509 -req -in "$OUT/das-client.csr" -CA "$OUT/ca.pem" -CAkey "$OUT/ca.key" \
  -CAcreateserial -days 365 -sha256 -out "$OUT/das-client.pem"

rm -f "$OUT"/*.csr
echo "generated ca.pem, vault-server.{pem,key}, das-client.{pem,key} in $OUT"
echo "SAN: DNS:${HOST} IP:${NEBULA_IP} IP:127.0.0.1"
