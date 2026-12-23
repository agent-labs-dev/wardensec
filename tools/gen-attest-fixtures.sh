#!/usr/bin/env bash
# Builds the certificate fixtures for src/authority/kernel/attest.test.ts and der.test.ts (authority design 3.6 and
# section 6). Run it from the repository root:
#
#   bash tools/gen-attest-fixtures.sh
#
# It needs the system openssl, version 3.4 or later (for -not_before and -not_after). It writes PEM files into
# src/authority/kernel/__fixtures__/attest/ and nothing else. Every certificate has fixed validity dates, so the
# tests can judge validity at fixed times. The keys are new on every run, so the files change every run; commit the
# set the tests pass with.
#
# Only the leaf keys are kept. The tests sign attestation statements with them, as a hardware key signs with its
# attestation key. Root and intermediate keys stay in a temporary directory and are deleted.
#
# Every name here is a test name. No real maker, model or host appears in any certificate.
#
#   bash tools/gen-attest-fixtures.sh ceremonies
#
# writes only the synthetic creation ceremonies into __fixtures__/attest/ceremonies/, one
# per format and class, in the shapes platforms send: none, packed self, a packed chain to model A, tpm with an RS256
# credential, android-key, android-safetynet, apple, fido-u2f, and a synced none. It reads leaf A's key and the
# certificates already here, needs only node, and leaves the PEM files alone. The statements of formats the kernel
# does not read carry synthetic bytes of realistic size; real ones replace them after authority 7.15.
set -euo pipefail

OUT="src/authority/kernel/__fixtures__/attest"
[ -d "$OUT" ] || { echo "run from the repository root" >&2; exit 2; }

if [ "${1:-}" = "ceremonies" ]; then
  mkdir -p "$OUT/ceremonies"
  OUT="$OUT" node --input-type=module <<'EOF'
import { createHash, createPrivateKey, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const out = process.env.OUT;
const b64u = (b) => Buffer.from(b).toString("base64url");
const sha = (b) => createHash("sha256").update(b).digest();
const pemDer = (name) =>
  Buffer.from(
    readFileSync(join(out, `${name}.pem`), "utf8").replace(/-----(BEGIN|END) CERTIFICATE-----/g, "").replace(/\s+/g, ""),
    "base64",
  );

function head(major, n) {
  if (n < 24) return [(major << 5) | n];
  if (n < 0x100) return [(major << 5) | 24, n];
  if (n < 0x10000) return [(major << 5) | 25, n >> 8, n & 0xff];
  return [(major << 5) | 26, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
}
function cbor(v) {
  if (typeof v === "number") return Buffer.from(v >= 0 ? head(0, v) : head(1, -1 - v));
  if (typeof v === "string") return Buffer.concat([Buffer.from(head(3, Buffer.byteLength(v))), Buffer.from(v)]);
  if (v instanceof Uint8Array) return Buffer.concat([Buffer.from(head(2, v.length)), v]);
  if (Array.isArray(v)) return Buffer.concat([Buffer.from(head(4, v.length)), ...v.map(cbor)]);
  const parts = [Buffer.from(head(5, v.size))];
  for (const [k, x] of v) parts.push(cbor(k), cbor(x));
  return Buffer.concat(parts);
}

function credential(alg) {
  if (alg === -257) {
    const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
    const j = publicKey.export({ format: "jwk" });
    const cose = new Map([[1, 3], [3, -257], [-1, Buffer.from(j.n, "base64url")], [-2, Buffer.from(j.e, "base64url")]]);
    return { alg, cose, privateKey, spki: b64u(publicKey.export({ type: "spki", format: "der" })) };
  }
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const j = publicKey.export({ format: "jwk" });
  const cose = new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(j.x, "base64url")], [-3, Buffer.from(j.y, "base64url")]]);
  return { alg, cose, privateKey, spki: b64u(publicKey.export({ type: "spki", format: "der" })) };
}

const RP_ID = "sign.wd.example.test";
const party = { rp_id: RP_ID, origin: `https://${RP_ID}` };
const ZERO = "00000000-0000-0000-0000-000000000000";
const MODEL_A = "f1d0c0de-0000-4000-8000-00000000000a";
const OTHER = "f1d0c0de-0000-4000-8000-00000000000c";
const UP = 0x01, UV = 0x04, BE = 0x08, BS = 0x10, AT = 0x40;
const modelA = { aaguid: MODEL_A, status: "trusted", aaguid_ext: "optional", roots: [b64u(pemDer("root-a"))] };

function write(name, { alg = -7, flags = UP | UV | AT, aaguid, fmt, statement, models = [], expect }) {
  const key = credential(alg);
  const id = randomBytes(32);
  const challenge = b64u(sha(`an enrolment body for ${name}`));
  const client = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge, origin: party.origin }));
  const auth = Buffer.concat([
    sha(RP_ID),
    Buffer.from([flags]),
    Buffer.alloc(4),
    Buffer.from(aaguid.replaceAll("-", ""), "hex"),
    Buffer.from([id.length >> 8, id.length & 0xff]),
    id,
    cbor(key.cose),
  ]);
  const signed = Buffer.concat([auth, sha(client)]);
  const object = new Map([["fmt", fmt], ["attStmt", statement({ signed, key })], ["authData", auth]]);
  const input = {
    ceremony: { credential_id: b64u(id), client_data_json: b64u(client), attestation_object: b64u(cbor(object)) },
    challenge,
    claim: { credential_id: b64u(id), alg, spki: key.spki, aaguid },
    last_modified_ms: Date.UTC(2026, 9, 5, 12, 0, 0),
    party,
    models,
    restricted_aaguids: [],
  };
  writeFileSync(join(out, "ceremonies", `${name}.json`), `${JSON.stringify({ input, expect }, null, 2)}\n`);
}

const st = (entries) => new Map(entries);
const cert = pemDer("leaf-a");
const inter = pemDer("inter-a");

write("none", { aaguid: ZERO, fmt: "none", statement: () => st([]), expect: { key_class: "device_bound", attestation: "none" } });
write("synced-none", {
  flags: UP | UV | AT | BE | BS, aaguid: ZERO, fmt: "none", statement: () => st([]),
  expect: { key_class: "synced", attestation: "none", backed_up: true },
});
write("packed-self", {
  aaguid: OTHER, fmt: "packed",
  statement: ({ signed, key }) => st([["alg", -7], ["sig", sign("sha256", signed, key.privateKey)]]),
  expect: { key_class: "device_bound", attestation: "self" },
});
write("packed-chain", {
  aaguid: MODEL_A, fmt: "packed", models: [modelA],
  statement: ({ signed }) =>
    st([["alg", -7], ["sig", sign("sha256", signed, createPrivateKey(readFileSync(join(out, "leaf-a.key.pem"))))], ["x5c", [cert, inter]]]),
  expect: { key_class: "attested_hardware", attestation: "verified" },
});
write("tpm-rs256", {
  alg: -257, aaguid: OTHER, fmt: "tpm",
  statement: () =>
    st([["ver", "2.0"], ["alg", -257], ["x5c", [cert, inter]], ["sig", randomBytes(256)], ["certInfo", randomBytes(161)], ["pubArea", randomBytes(310)]]),
  expect: { key_class: "device_bound", attestation: "format_not_read" },
});
write("android-key", {
  aaguid: OTHER, fmt: "android-key",
  statement: () => st([["alg", -7], ["sig", randomBytes(71)], ["x5c", [cert, inter, inter, inter]]]),
  expect: { key_class: "device_bound", attestation: "format_not_read" },
});
write("android-safetynet", {
  aaguid: OTHER, fmt: "android-safetynet",
  statement: () => st([["ver", "241713000"], ["response", randomBytes(6000)]]),
  expect: { key_class: "device_bound", attestation: "format_not_read" },
});
write("apple", {
  flags: UP | UV | AT | BE | BS, aaguid: ZERO, fmt: "apple",
  statement: () => st([["x5c", [cert, inter]]]),
  expect: { key_class: "synced", attestation: "format_not_read", backed_up: true },
});
write("fido-u2f", {
  aaguid: ZERO, fmt: "fido-u2f",
  statement: () => st([["sig", randomBytes(71)], ["x5c", [cert]]]),
  expect: { key_class: "device_bound", attestation: "format_not_read" },
});
EOF
  echo "wrote $(find "$OUT/ceremonies" -name '*.json' | wc -l | tr -d ' ') ceremonies to $OUT/ceremonies"
  exit 0
fi

version=$(openssl version | awk '{print $2}')
case "$version" in
  3.[0-3].*|1.*|0.*) echo "openssl $version is too old; 3.4 or later is needed" >&2; exit 2 ;;
esac

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# Test AAGUIDs. A is the listed model; B is a second model, used for the mismatch case.
AAGUID_A="f1d0c0de-0000-4000-8000-00000000000a"
AAGUID_B="f1d0c0de-0000-4000-8000-00000000000b"

# The extension value is an OCTET STRING holding the 16 AAGUID bytes (04 10 ...).
aaguid_der() {
  local hex
  hex=$(printf '%s' "$1" | tr -d '-')
  printf 'DER:04:10'
  for ((i = 0; i < 32; i += 2)); do printf ':%s' "${hex:i:2}"; done
}

CA_FROM=20240101000000Z
CA_TO=20600101000000Z      # after 2049, so this one is a GeneralizedTime
LEAF_FROM=20250101000000Z
LEAF_TO=20300101000000Z

cat >"$WORK/ext.cnf" <<EOF
[root]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[inter_pl0]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign

[inter]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign

[inter_nokcs]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature

[leaf]
basicConstraints = critical, CA:FALSE
1.3.6.1.4.1.45724.1.1.4 = $(aaguid_der "$AAGUID_A")

[leaf_ca]
basicConstraints = critical, CA:TRUE
1.3.6.1.4.1.45724.1.1.4 = $(aaguid_der "$AAGUID_A")

[leaf_b]
basicConstraints = critical, CA:FALSE
1.3.6.1.4.1.45724.1.1.4 = $(aaguid_der "$AAGUID_B")

[leaf_noaaguid]
basicConstraints = critical, CA:FALSE

[leaf_critical]
basicConstraints = critical, CA:FALSE
1.3.6.1.4.1.45724.1.1.4 = $(aaguid_der "$AAGUID_A")
1.3.6.1.4.1.99999.1 = critical, DER:05:00
EOF

LEAF_SUBJECT="/C=XX/O=Warden Test/OU=Authenticator Attestation/CN=Warden Test Key"
NO_OU_SUBJECT="/C=XX/O=Warden Test/CN=Warden Test Key"

key() { # name kind
  case "$2" in
    p256) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/$1.key" ;;
    p384) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/$1.key" ;;
    p521) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out "$WORK/$1.key" ;;
    rsa2048) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$WORK/$1.key" ;;
    rsa1024) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out "$WORK/$1.key" ;;
    ed25519) openssl genpkey -algorithm ED25519 -out "$WORK/$1.key" ;;
  esac 2>/dev/null
}

root() { # name kind digest cn
  key "$1" "$2"
  local digest=()
  [ -n "$3" ] && digest=("-$3")
  openssl req -x509 -new -key "$WORK/$1.key" ${digest[@]+"${digest[@]}"} -subj "/C=XX/O=Warden Test/CN=$4" \
    -not_before "$CA_FROM" -not_after "$CA_TO" -set_serial 1 \
    -config "$WORK/ext.cnf" -extensions root -out "$OUT/$1.pem" 2>/dev/null
}

issue() { # name kind issuer digest section subject from to serial
  key "$1" "$2"
  openssl req -new -key "$WORK/$1.key" -subj "$6" -out "$WORK/$1.csr" 2>/dev/null
  local digest=()
  [ -n "$4" ] && digest=("-$4")
  openssl x509 -req -in "$WORK/$1.csr" -CA "$OUT/$3.pem" -CAkey "$WORK/$3.key" ${digest[@]+"${digest[@]}"} \
    -not_before "$7" -not_after "$8" -set_serial "$9" \
    -extfile "$WORK/ext.cnf" -extensions "$5" -out "$OUT/$1.pem" 2>/dev/null
}

keep_key() { cp "$WORK/$1.key" "$OUT/$1.key.pem"; }

# Chain A: root A (P-256) -> intermediate A (P-256, path length 0) -> leaves.
root root-a p256 sha256 "Warden Test Root A"
issue inter-a p256 root-a sha256 inter_pl0 "/C=XX/O=Warden Test/CN=Warden Test Intermediate A" \
  "$CA_FROM" "$CA_TO" 2

# The good leaf, and one leaf per attestation algorithm the check accepts.
issue leaf-a p256 inter-a sha256 leaf "$LEAF_SUBJECT" "$LEAF_FROM" "$LEAF_TO" 10
issue leaf-a-p384 p384 inter-a sha256 leaf "$LEAF_SUBJECT" "$LEAF_FROM" "$LEAF_TO" 11
issue leaf-a-p521 p521 inter-a sha256 leaf "$LEAF_SUBJECT" "$LEAF_FROM" "$LEAF_TO" 12
issue leaf-a-ed25519 ed25519 inter-a sha256 leaf "$LEAF_SUBJECT" "$LEAF_FROM" "$LEAF_TO" 13
issue leaf-a-rsa rsa2048 inter-a sha256 leaf "$LEAF_SUBJECT" "$LEAF_FROM" "$LEAF_TO" 14
for k in leaf-a leaf-a-p384 leaf-a-p521 leaf-a-ed25519 leaf-a-rsa; do keep_key "$k"; done

# Leaves that break one leaf rule each. They share leaf A's key; only the rule under test differs.
for spec in "leaf-a-ca leaf_ca $LEAF_SUBJECT" "leaf-a-noou leaf $NO_OU_SUBJECT" \
  "leaf-a-aaguid-b leaf_b $LEAF_SUBJECT" "leaf-a-noaaguid leaf_noaaguid $LEAF_SUBJECT" \
  "leaf-a-critical leaf_critical $LEAF_SUBJECT"; do
  read -r name section subject <<<"$spec"
  openssl req -new -key "$WORK/leaf-a.key" -subj "$subject" -out "$WORK/$name.csr" 2>/dev/null
  openssl x509 -req -in "$WORK/$name.csr" -CA "$OUT/inter-a.pem" -CAkey "$WORK/inter-a.key" -sha256 \
    -not_before "$LEAF_FROM" -not_after "$LEAF_TO" -set_serial 20 \
    -extfile "$WORK/ext.cnf" -extensions "$section" -out "$OUT/$name.pem" 2>/dev/null
done

# An intermediate without keyCertSign, and a leaf under it.
issue inter-a-nokcs p256 root-a sha256 inter_nokcs "/C=XX/O=Warden Test/CN=Warden Test No Cert Sign" \
  "$CA_FROM" "$CA_TO" 3
issue leaf-nokcs p256 inter-a-nokcs sha256 leaf "$LEAF_SUBJECT" "$LEAF_FROM" "$LEAF_TO" 30
keep_key leaf-nokcs

# A second intermediate under intermediate A, whose path length 0 forbids it, and a leaf under that.
issue inter-a-deep p256 inter-a sha256 inter "/C=XX/O=Warden Test/CN=Warden Test Deep Intermediate" \
  "$CA_FROM" "$CA_TO" 4
issue leaf-deep p256 inter-a-deep sha256 leaf "$LEAF_SUBJECT" "$LEAF_FROM" "$LEAF_TO" 31
keep_key leaf-deep

# Root A's key under another name: its signatures verify, but it is not the leaf chain's named issuer.
openssl req -x509 -new -key "$WORK/root-a.key" -sha256 -subj "/C=XX/O=Warden Test/CN=Warden Test Root A2" \
  -not_before "$CA_FROM" -not_after "$CA_TO" -set_serial 5 \
  -config "$WORK/ext.cnf" -extensions root -out "$OUT/root-a-renamed.pem" 2>/dev/null

# A root nobody lists for model A: the wrong-root case.
root root-other p256 sha256 "Warden Test Root A"

# One root per certificate signature algorithm, each signing one leaf directly (x5c holds the leaf alone).
for spec in "es384 p384 sha384" "es512 p521 sha512" "rs256 rsa2048 sha256" "rs384 rsa2048 sha384" \
  "rs512 rsa2048 sha512" "ed25519 ed25519 -" "rs1024 rsa1024 sha256"; do
  read -r alg kind digest <<<"$spec"
  [ "$digest" = "-" ] && digest=""
  root "root-$alg" "$kind" "$digest" "Warden Test Root $alg"
  issue "leaf-$alg" p256 "root-$alg" "$digest" leaf "$LEAF_SUBJECT" "$LEAF_FROM" "$LEAF_TO" 40
  keep_key "leaf-$alg"
done

echo "wrote $(find "$OUT" -maxdepth 1 -name '*.pem' | wc -l | tr -d ' ') PEM files to $OUT"
