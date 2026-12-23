#!/usr/bin/env bash
# Builds the TLS fixtures for src/awslite/http.test.ts. Run it from the repository root:
#
#   bash tools/gen-awslite-tls-fixtures.sh
#
# It needs the system openssl, version 3.4 or later (for -not_before and -not_after). It writes PEM files into
# src/awslite/__fixtures__/tls/ and nothing else. The keys are new on every run, so the files change every run; commit
# the set the tests pass with.
#
# The test adds ca.pem to the process's default trust store and serves each leaf from a local server:
#  - localhost.pem: issued by the test CA for the name "localhost". The transport must accept it.
#  - elsewhere.pem: issued by the same CA for "elsewhere.invalid". Served on localhost, the transport must refuse it
#    (the name does not match, even though the issuer is trusted).
#  - stranger.pem: self-signed for "localhost" and never trusted. The transport must refuse it, whatever
#    NODE_TLS_REJECT_UNAUTHORIZED says.
#
# These keys guard nothing. Every name here is a test name.
set -euo pipefail

OUT="src/awslite/__fixtures__/tls"
mkdir -p "$OUT"
[ -f package.json ] || { echo "run from the repository root" >&2; exit 2; }

version=$(openssl version | awk '{print $2}')
case "$version" in
  3.[0-3].*|1.*|0.*) echo "openssl $version is too old; 3.4 or later is needed" >&2; exit 2 ;;
esac

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

NOT_BEFORE="20260101000000Z"
NOT_AFTER="21260101000000Z"

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

# The CA. Its key is not kept.
key "$WORK/ca.key"
openssl req -x509 -new -key "$WORK/ca.key" -subj "/CN=awslite test CA" \
  -not_before "$NOT_BEFORE" -not_after "$NOT_AFTER" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
  -out "$OUT/ca.pem"

leaf() {
  local name="$1" dns="$2"
  key "$OUT/$name.key.pem"
  openssl req -new -key "$OUT/$name.key.pem" -subj "/CN=$dns" -out "$WORK/$name.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' \
    "$dns" >"$WORK/$name.ext"
  openssl x509 -req -in "$WORK/$name.csr" -CA "$OUT/ca.pem" -CAkey "$WORK/ca.key" -set_serial "0x$(openssl rand -hex 8)" \
    -not_before "$NOT_BEFORE" -not_after "$NOT_AFTER" -extfile "$WORK/$name.ext" -out "$OUT/$name.pem" 2>/dev/null
}

leaf localhost localhost
leaf elsewhere elsewhere.invalid

# The stranger: self-signed for localhost, trusted by nobody.
key "$OUT/stranger.key.pem"
openssl req -x509 -new -key "$OUT/stranger.key.pem" -subj "/CN=localhost" \
  -not_before "$NOT_BEFORE" -not_after "$NOT_AFTER" \
  -addext "subjectAltName=DNS:localhost" -addext "extendedKeyUsage=serverAuth" \
  -out "$OUT/stranger.pem"

echo "wrote $(ls "$OUT" | wc -l | tr -d ' ') files to $OUT"
