// The keeper enrolment check and the attestation classifier.
//
// A keeper key is enrolled by a WebAuthn creation ceremony. Any passkey enrols: synced, on one device, or a hardware
// key that proves its model. This file decides two things, and keeps them apart.
//
// `verifyKeeperEnrolment` decides whether the ceremony enrols. In order, the first failure naming itself, from the
// closed list ENROLMENT_REFUSALS:
//
//   1. Client data: strict JSON, type "webauthn.create", the challenge the caller derived from the body, the genesis
//      signing origin, crossOrigin absent or false, topOrigin absent. The attestation object: bounded, strict CBOR
//      holding exactly fmt (any text), attStmt (any map) and authData. Authenticator data: the relying party hash of
//      the genesis signing relying party id; UP, UV and AT set; BS never set without BE (`bad_authenticator_data`);
//      an attested credential whose COSE key is exactly a -7, -8 or -257 key (`algorithm` for any other; an RS256
//      modulus of MIN_RSA_BITS to MAX_RSA_BITS bits, in one SPKI spelling).
//   2. The class, from the flags: BE set is `synced`, whatever the attestation says. BE is fixed for the life of a
//      credential; BS is recorded (`backed_up`) and never refused.
//   3. to 7. `classifyAttestation`, below. Only a verified `packed` chain to a model the trust data marks `denied`, or
//      that the install's `trust.restrict` names, refuses (`model_denied`): a known-bad device. A key that only claims
//      such an AAGUID without a verified chain enrols at its flag class; the restriction binds where a floor demands
//      `attested_hardware`, which a claim never meets.
//   8. The credential's key, algorithm, id and AAGUID are exactly the claim's, and the id is neither in use nor
//      tombstoned.
//   9. The class is not below the estate's `assurance.enrol_min` when the estate raised it (`below_enrol_min`).
//
// `classifyAttestation` decides the class's evidence and never refuses on its own account. It reads only `packed`:
//
//   3. `fmt` "none" with an empty statement is `none`. Any other format is `format_not_read`: the kernel does not
//      parse it, and its bytes only had to be strict CBOR inside the bounds. `packed` with exactly alg and sig is
//      `self`, its signature checked with the credential's own key and algorithm. `packed` with alg, sig and one to
//      four certificates in x5c is read on; any other packed statement is a failed chain (`bad_statement`).
//   4. The leaf, read by der.ts: X.509 v3, not a CA, exactly one OU, "Authenticator Attestation", no critical
//      extension this check does not read, and the FIDO AAGUID extension equal to the authenticator data's AAGUID
//      when present, and present when the model's entry says `aaguid_ext: "required"`.
//   5. The model is listed (else `unlisted_model`). Every intermediate is a CA with keyCertSign, and every path length
//      is respected. The chain verifies, name by name and signature by signature, to a root listed for that AAGUID.
//      Every certificate on the path is valid at the record's LastModified.
//   6. attStmt.sig verifies over authData followed by sha256(clientDataJSON), with the leaf key and attStmt.alg.
//   7. The model is `trusted` in the effective trust data and not in the install's `trust.restrict` list: then the
//      key is `attested_hardware` (or `synced` with a verified model, when BE is set). Otherwise `model_denied`.
//
// A failure in 3 to 6 is the reason `chain_failed` with one fault from ATTESTATION_FAULTS, and the key enrols at its
// flag class. A model later added to the trust data never upgrades an enrolled credential.
//
// It survives batch attestation: many keys of one model share an attestation key, so the proof is about the model,
// never about one device.
//
// The ceremony is attacker-controlled. Nothing here throws for any of it, and no result carries input text: a
// refusal, a class, a status and a fault are each one word from a closed list, and a verified model is named by its
// AAGUID in the one lower-case form. The trust data, the credential sets and the enrolment minimum come from the
// release and the fold; a malformed one is a programming error and throws.
//
// This file imports only sibling kernel files, and takes verify, createPublicKey, Buffer.from and hashing from
// intrinsics.ts.

import { isKeeperAlg, KEEPER_ALGS } from "./cose-algs.js";
import {
  aaguidExtension,
  basicConstraints,
  type Certificate,
  keyCertSign,
  nameAttributes,
  OID,
  readCertificate,
} from "./der.js";
import { INTRINSICS, sha256, utf8, utf8Strict } from "./intrinsics.js";
import { decodeBase64url } from "./license.js";
import type { Ceremony } from "./record.js";
import {
  checkClientData,
  ED25519_SPKI_PREFIX,
  keeperKeyFromSpki,
  P256_SPKI_PREFIX,
  type SigningParty,
} from "./webauthn.js";

const cryptoVerify = INTRINSICS.verify;
const cryptoCreatePublicKey = INTRINSICS.createPublicKey;
const bufferFrom = INTRINSICS.bufferFrom;

// Four certificates of at most 4 KiB, the authenticator data and the signature fit well inside this. Client data is
// capped by checkClientData (webauthn.ts) at 2 KiB.
export const MAX_ATTESTATION_OBJECT_BYTES = 24 * 1024;
export const MAX_X5C = 4;
// WebAuthn's own bound on a credential id.
export const MAX_CREDENTIAL_ID_BYTES = 1023;
export const LEAF_OU = "Authenticator Attestation";

// CBOR bounds. The attestation object nests three deep (object, attStmt, x5c); nothing needs more than 16 items.
const MAX_CBOR_DEPTH = 4;
const MAX_CBOR_ITEMS = 16;
const MAX_CBOR_TEXT_BYTES = 64;

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_BS = 0x10;
const FLAG_AT = 0x40;
const FLAG_ED = 0x80;

// The closed list of enrolment refusals, in the order the checks run.
export const ENROLMENT_REFUSALS = Object.freeze([
  "bad_client_data",
  "wrong_type",
  "wrong_challenge",
  "wrong_origin",
  "cross_origin",
  "top_origin",
  "bad_attestation_object",
  "bad_authenticator_data",
  "wrong_rp_id",
  "user_not_present",
  "user_not_verified",
  "no_attested_credential",
  "algorithm",
  "bad_credential_key",
  "model_denied",
  "claim_mismatch",
  "credential_tombstoned",
  "credential_in_use",
  "below_enrol_min",
] as const);

export type EnrolmentRefusal = (typeof ENROLMENT_REFUSALS)[number];

// The key classes, weakest first. The order is the order `enrol_min` compares in.
export const KEY_CLASSES = Object.freeze(["synced", "device_bound", "attested_hardware"] as const);
export type KeyClass = (typeof KEY_CLASSES)[number];

// Why a key is not attested hardware. Informational: shown at enrolment and stored with the credential, never a
// refusal.
export const ATTESTATION_REASONS = Object.freeze([
  "none",
  "self",
  "format_not_read",
  "unlisted_model",
  "chain_failed",
] as const);
export type AttestationReason = (typeof ATTESTATION_REASONS)[number];

// What the fold stores as `attestation.status`.
export const ATTESTATION_STATUSES = Object.freeze(["verified", ...ATTESTATION_REASONS] as const);
export type AttestationStatus = (typeof ATTESTATION_STATUSES)[number];

// Which step of a `packed` statement failed, carried with `chain_failed`.
export const ATTESTATION_FAULTS = Object.freeze([
  "bad_statement",
  "bad_certificate",
  "leaf_not_v3",
  "leaf_is_ca",
  "leaf_ou",
  "critical_extension",
  "aaguid_mismatch",
  "aaguid_extension_missing",
  "intermediate_not_ca",
  "intermediate_key_usage",
  "path_length_exceeded",
  "chain_unverified",
  "outside_validity",
  "bad_attestation_signature",
] as const);
export type AttestationFault = (typeof ATTESTATION_FAULTS)[number];

// The evidence for a class. `model` is the verified model's AAGUID.
export type Attestation =
  | { readonly status: "verified"; readonly model: string }
  | { readonly status: "none" | "self" | "format_not_read" | "unlisted_model" }
  | { readonly status: "chain_failed"; readonly fault: AttestationFault };

// The credential algorithms a keeper key may use: ES256, Ed25519 and RS256.
export const ENROLMENT_ALGS = KEEPER_ALGS;
export type EnrolmentAlg = (typeof ENROLMENT_ALGS)[number];

// One hardware key model in the effective trust data (`hardware-roots.json`, as adopted). `aaguid` is the lower-case
// 8-4-4-4-12 form. `roots` are the model's attestation root certificates, DER as unpadded base64url. It feeds the
// opt-in `attested_hardware` class only.
export interface HardwareModel {
  readonly aaguid: string;
  readonly status: "trusted" | "denied";
  readonly aaguid_ext: "required" | "optional";
  readonly roots: readonly string[];
}

// What the body claims for the credential this ceremony creates (`CredentialClaim`). `spki` is DER as unpadded
// base64url, `credential_id` unpadded base64url, `aaguid` the 8-4-4-4-12 form.
export interface AttestedClaim {
  readonly credential_id: string;
  readonly alg: number;
  readonly spki: string;
  readonly aaguid: string;
}

export interface EnrolmentInput {
  readonly ceremony: Ceremony;
  // The challenge the client data must carry, as unpadded base64url: enrolChallenge(body) for this record.
  readonly challenge: string;
  readonly claim: AttestedClaim;
  // The record's LastModified, epoch ms, as S3 set it. Certificate validity is judged here.
  readonly last_modified_ms: number;
  readonly party: SigningParty;
  // The effective trust data.
  readonly models: readonly HardwareModel[];
  // AAGUIDs the install's `trust.restrict` records deny.
  readonly restricted_aaguids: readonly string[];
  // Credential ids, as unpadded base64url, that a keeper holds now, and ids that were removed.
  readonly known_credential_ids: ReadonlySet<string>;
  readonly tombstoned_credential_ids: ReadonlySet<string>;
  // The estate's `assurance.enrol_min`, when it raised it. Absent admits every class.
  readonly enrol_min?: KeyClass;
  // Cap the class at what is provable without attestation: data the authenticator did not authenticate (the BE
  // flag under `none` or an unread format) never raises a key above `synced`. The fold passes this only for
  // records at positions whose adopted release declared `cap_unattested`, so enrolled history keeps its class.
  readonly cap_unattested?: boolean;
}

export type EnrolmentResult =
  | {
      readonly ok: true;
      readonly credential_id: string;
      readonly alg: EnrolmentAlg;
      readonly spki: string;
      // The authenticator data's AAGUID: claimed, or proven when `aaguid_proven`.
      readonly aaguid: string;
      readonly aaguid_proven: boolean;
      readonly key_class: KeyClass;
      // BE and BS at creation.
      readonly backup_eligible: boolean;
      readonly backed_up: boolean;
      readonly attestation: Attestation;
      // The signature counter at creation. The fold sets the credential's first counter mark from it.
      readonly counter: number;
    }
  | { readonly ok: false; readonly reason: EnrolmentRefusal };

function refuse(reason: EnrolmentRefusal): EnrolmentResult {
  return Object.freeze({ ok: false, reason });
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

function concat(parts: readonly (Uint8Array | readonly number[])[]): Uint8Array {
  let size = 0;
  for (const p of parts) size += p.length;
  const out = new Uint8Array(size);
  let at = 0;
  for (const p of parts) {
    for (let i = 0; i < p.length; i += 1) out[at + i] = p[i] ?? 0;
    at += p.length;
  }
  return out;
}

const HEX = "0123456789abcdef";

// 16 bytes as the lower-case 8-4-4-4-12 form.
export function formatAaguid(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    if (i === 4 || i === 6 || i === 8 || i === 10) out += "-";
    const b = bytes[i] ?? 0;
    out += HEX.charAt(b >> 4) + HEX.charAt(b & 15);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// Strict CBOR: definite lengths, shortest heads, integers below 2^32, byte and text strings, arrays and maps whose
// keys are integers or text, each key once. No tags or floats. Only false, true and null are simple values.

export type Cbor = number | string | boolean | null | Uint8Array | readonly Cbor[] | ReadonlyMap<number | string, Cbor>;

interface CborStep {
  readonly value: Cbor;
  readonly next: number;
}

// With shortest heads, the encoded bytes order integer and text keys by type, length and value.
function keyPrecedes(a: Uint8Array, b: Uint8Array): boolean {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return (a[i] ?? 0) < (b[i] ?? 0);
  }
  return a.length < b.length;
}

function readCbor(src: Uint8Array, at: number, depth: number, ordered = false): CborStep | null {
  if (depth > MAX_CBOR_DEPTH || at >= src.length) return null;
  const initial = src[at] ?? 0;
  const major = initial >> 5;
  const info = initial & 31;
  let arg: number;
  let p = at + 1;
  if (info < 24) {
    arg = info;
  } else if (info >= 24 && info <= 26) {
    const size = info === 24 ? 1 : info === 25 ? 2 : 4;
    if (p + size > src.length) return null;
    arg = 0;
    for (let i = 0; i < size; i += 1) arg = arg * 256 + (src[p + i] ?? 0);
    // The shortest head: a value that fits the smaller form must use it.
    if (arg < (info === 24 ? 24 : info === 25 ? 0x100 : 0x10000)) return null;
    p += size;
  } else {
    // 27 (eight bytes), 28 to 30 (reserved) and 31 (indefinite).
    return null;
  }
  switch (major) {
    case 0:
      return { value: arg, next: p };
    case 1:
      return { value: -1 - arg, next: p };
    case 2:
    case 3: {
      if (p + arg > src.length) return null;
      const bytes = src.subarray(p, p + arg);
      if (major === 2) return { value: bytes, next: p + arg };
      if (arg > MAX_CBOR_TEXT_BYTES) return null;
      try {
        return { value: utf8Strict(bytes), next: p + arg };
      } catch {
        return null;
      }
    }
    case 4: {
      if (arg > MAX_CBOR_ITEMS) return null;
      const items: Cbor[] = [];
      for (let i = 0; i < arg; i += 1) {
        const step = readCbor(src, p, depth + 1, ordered);
        if (step === null) return null;
        items.push(step.value);
        p = step.next;
      }
      return { value: Object.freeze(items), next: p };
    }
    case 5: {
      if (arg > MAX_CBOR_ITEMS) return null;
      const map = new Map<number | string, Cbor>();
      let previous: Uint8Array | undefined;
      for (let i = 0; i < arg; i += 1) {
        const key = readCbor(src, p, depth + 1, ordered);
        if (key === null || (typeof key.value !== "number" && typeof key.value !== "string")) return null;
        if (map.has(key.value)) return null;
        if (ordered) {
          const encoded = src.subarray(p, key.next);
          if (previous && !keyPrecedes(previous, encoded)) return null;
          previous = encoded;
        }
        const value = readCbor(src, key.next, depth + 1, ordered);
        if (value === null) return null;
        map.set(key.value, value.value);
        p = value.next;
      }
      return { value: map, next: p };
    }
    case 7:
      if (info === 20 || info === 21) return { value: info === 21, next: p };
      return info === 22 ? { value: null, next: p } : null;
    default:
      return null;
  }
}

function isMap(v: Cbor | undefined): v is ReadonlyMap<number | string, Cbor> {
  return v instanceof Map;
}

/** The signed extension output is one complete CBOR map keyed by extension identifier. */
export function validAssertionExtensions(bytes: Uint8Array): boolean {
  const read = readCbor(bytes, 0, 1, true);
  return (
    read !== null &&
    read.next === bytes.length &&
    isMap(read.value) &&
    [...read.value.keys()].every((key) => typeof key === "string" && key.length > 0)
  );
}

function hasExactKeys(map: ReadonlyMap<number | string, Cbor>, keys: readonly (number | string)[]): boolean {
  if (map.size !== keys.length) return false;
  for (const k of keys) if (!map.has(k)) return false;
  return true;
}

// ---------------------------------------------------------------------------------------------------------------
// Authenticator data and the credential key.

interface CredentialData {
  readonly flags: number;
  readonly counter: number;
  readonly aaguid: Uint8Array;
  readonly credential_id: Uint8Array;
  readonly cose: Cbor;
}

// rpIdHash (32) | flags (1) | signCount (4) | aaguid (16) | credentialIdLength (2) | credentialId | COSE key |
// extensions (a CBOR map, only when ED is set). Every byte must be accounted for.
function readCredentialData(auth: Uint8Array): CredentialData | null {
  const flags = auth[32] ?? 0;
  if (auth.length < 55) return null;
  const counter = (auth[33] ?? 0) * 0x1000000 + (((auth[34] ?? 0) << 16) | ((auth[35] ?? 0) << 8) | (auth[36] ?? 0));
  const idLength = ((auth[53] ?? 0) << 8) | (auth[54] ?? 0);
  if (idLength < 1 || idLength > MAX_CREDENTIAL_ID_BYTES || 55 + idLength > auth.length) return null;
  const cose = readCbor(auth, 55 + idLength, 1);
  if (cose === null) return null;
  let end = cose.next;
  if ((flags & FLAG_ED) !== 0) {
    const extensions = readCbor(auth, end, 1);
    if (extensions === null || !isMap(extensions.value)) return null;
    end = extensions.next;
  }
  if (end !== auth.length) return null;
  return {
    flags,
    counter,
    aaguid: auth.subarray(37, 53),
    credential_id: auth.subarray(55, 55 + idLength),
    cose: cose.value,
  };
}

// The COSE key, exactly: {1: 2, 3: -7, -1: 1, -2: x, -3: y} for P-256, {1: 1, 3: -8, -1: 6, -2: x} for Ed25519,
// {1: 3, 3: -257, -1: n, -2: e} for RS256. Returns the key's SPKI in its one spelling, or a refusal.
function credentialSpki(cose: Cbor): { readonly alg: EnrolmentAlg; readonly spki: Uint8Array } | EnrolmentRefusal {
  if (!isMap(cose)) return "bad_credential_key";
  const alg = cose.get(3);
  if (!isKeeperAlg(alg)) return "algorithm";
  let spki: Uint8Array | null;
  if (alg === -257) {
    spki = hasExactKeys(cose, [1, 3, -1, -2]) && cose.get(1) === 3 ? rsaSpki(cose.get(-1), cose.get(-2)) : null;
    // The kernel's one RSA rule decides, the same reader an assertion uses: the platform must accept the key too.
    if (spki === null || keeperKeyFromSpki(-257, spki) === null) return "bad_credential_key";
    return { alg, spki };
  }
  const x = cose.get(-2);
  if (!(x instanceof Uint8Array) || x.length !== 32) return "bad_credential_key";
  if (alg === -7) {
    const y = cose.get(-3);
    if (!hasExactKeys(cose, [1, 3, -1, -2, -3]) || cose.get(1) !== 2 || cose.get(-1) !== 1) return "bad_credential_key";
    if (!(y instanceof Uint8Array) || y.length !== 32) return "bad_credential_key";
    spki = concat([P256_SPKI_PREFIX, x, y]);
  } else {
    if (!hasExactKeys(cose, [1, 3, -1, -2]) || cose.get(1) !== 1 || cose.get(-1) !== 6) return "bad_credential_key";
    spki = concat([ED25519_SPKI_PREFIX, x]);
  }
  // The platform must accept the key: a P-256 point must be on the curve.
  if (keeperKeyFromSpki(alg, spki) === null) return "bad_credential_key";
  return { alg, spki };
}

// rsaEncryption with NULL parameters, as every platform writes it.
const RSA_ALGORITHM_ID = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];

function derLength(n: number): number[] {
  if (n < 0x80) return [n];
  if (n < 0x100) return [0x81, n];
  return [0x82, n >> 8, n & 0xff];
}

function derElement(tag: number, content: Uint8Array): Uint8Array {
  return concat([[tag, ...derLength(content.length)], content]);
}

// A positive INTEGER from unsigned big-endian bytes that are already minimal.
function derUnsigned(bytes: Uint8Array): Uint8Array {
  return derElement(0x02, (bytes[0] ?? 0) & 0x80 ? concat([[0], bytes]) : bytes);
}

// The one SPKI spelling of an RSA key: SEQUENCE { rsaEncryption NULL, BIT STRING { SEQUENCE { n, e } } }, with n and
// e unsigned and minimal in DER. n is MIN_RSA_BITS to MAX_RSA_BITS bits; e is exactly 65537, the one
// exponent an assertion accepts (webauthn.ts readKeeperKey), so no key enrols that could never sign. Anything else is
// null.
function rsaSpki(n: Cbor | undefined, e: Cbor | undefined): Uint8Array | null {
  if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array)) return null;
  const top = n[0] ?? 0;
  if (top === 0 || n.length * 8 > MAX_RSA_BITS) return null;
  let bits = n.length * 8;
  for (let mask = 0x80; (top & mask) === 0; mask >>= 1) bits -= 1;
  if (bits < MIN_RSA_BITS) return null;
  // Some authenticators encode 65537 in a fixed-width unsigned word.
  const exponent = e.length === 4 && e[0] === 0 ? e.subarray(1) : e;
  if (exponent.length !== 3 || exponent[0] !== 1 || exponent[1] !== 0 || exponent[2] !== 1) return null;
  const key = derElement(0x30, concat([derUnsigned(n), derUnsigned(exponent)]));
  return derElement(0x30, concat([RSA_ALGORITHM_ID, derElement(0x03, concat([[0], key]))]));
}

// ---------------------------------------------------------------------------------------------------------------
// Signatures.

type Hash = "sha256" | "sha384" | "sha512";

type SignatureRule =
  | { readonly kind: "ec"; readonly hash: Hash; readonly curve?: "P-256" | "P-384" | "P-521" }
  | { readonly kind: "rsa"; readonly hash: Hash }
  | { readonly kind: "ed25519" };

// The certificate signature algorithms a chain may use, by their AlgorithmIdentifier DER in hex. ECDSA identifiers
// carry no parameters; RSA ones carry NULL; Ed25519 carries none. Nothing else is accepted.
const CERT_SIGNATURES: ReadonlyMap<string, SignatureRule> = new Map<string, SignatureRule>([
  ["300a06082a8648ce3d040302", { kind: "ec", hash: "sha256" }],
  ["300a06082a8648ce3d040303", { kind: "ec", hash: "sha384" }],
  ["300a06082a8648ce3d040304", { kind: "ec", hash: "sha512" }],
  ["300d06092a864886f70d01010b0500", { kind: "rsa", hash: "sha256" }],
  ["300d06092a864886f70d01010c0500", { kind: "rsa", hash: "sha384" }],
  ["300d06092a864886f70d01010d0500", { kind: "rsa", hash: "sha512" }],
  ["300506032b6570", { kind: "ed25519" }],
]);

// The attestation statement algorithms, by COSE number, each bound to one key type.
const STATEMENT_SIGNATURES: ReadonlyMap<number, SignatureRule> = new Map<number, SignatureRule>([
  [-7, { kind: "ec", hash: "sha256", curve: "P-256" }],
  [-35, { kind: "ec", hash: "sha384", curve: "P-384" }],
  [-36, { kind: "ec", hash: "sha512", curve: "P-521" }],
  [-8, { kind: "ed25519" }],
  [-257, { kind: "rsa", hash: "sha256" }],
]);

export const MIN_RSA_BITS = 2048;
// The largest RS256 credential key, which bounds the cost of every later verify with it.
export const MAX_RSA_BITS = 4096;

// Whether `sig` over `data` verifies with the key in `cert` under `rule`. The key's type must be the rule's: an
// ECDSA rule needs an EC key (of the rule's curve, when it names one), an RSA rule an RSA key of at least 2048 bits,
// Ed25519 an Ed25519 key.
//
// Unlike a keeper's assertion (webauthn.ts), nothing here holds a signature to one spelling. A second spelling of a
// certificate or statement signature would change no answer: the certificate is trusted for what it says, and the
// record is unique by its body hash and its credential id.
function verifiesWith(cert: Certificate, rule: SignatureRule, data: Uint8Array, sig: Uint8Array): boolean {
  const key = cert.key;
  if (key.kind !== rule.kind) return false;
  if (key.kind === "ec" && rule.kind === "ec" && rule.curve !== undefined && key.curve !== rule.curve) return false;
  if (key.kind === "rsa" && key.bits < MIN_RSA_BITS) return false;
  return verifiesWithSpki(cert.spki, rule, data, sig);
}

// Whether `sig` over `data` verifies with the SPKI key under `rule`. The caller has matched the key's type to the rule.
function verifiesWithSpki(spki: Uint8Array, rule: SignatureRule, data: Uint8Array, sig: Uint8Array): boolean {
  try {
    const publicKey = cryptoCreatePublicKey({ key: bufferFrom(spki), format: "der", type: "spki" });
    if (rule.kind === "ed25519") return cryptoVerify(null, data, publicKey, sig) === true;
    if (rule.kind === "ec") return cryptoVerify(rule.hash, data, { key: publicKey, dsaEncoding: "der" }, sig) === true;
    return cryptoVerify(rule.hash, data, publicKey, sig) === true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// The chain.

// Extensions this check reads. A critical extension outside this set means a rule the certificate's issuer expects
// a verifier to apply, which this check would not apply, so the certificate is refused.
const UNDERSTOOD_CRITICAL: ReadonlySet<string> = new Set([OID.basicConstraints, OID.keyUsage]);

function hasUnknownCritical(cert: Certificate): boolean {
  return cert.extensions.some((e) => e.critical && !UNDERSTOOD_CRITICAL.has(e.oid));
}

// The rules for a certificate that signs another: a CA with keyCertSign, whose path length allows `below`
// intermediates between it and the leaf, and no critical extension this check does not read.
function issuerProblem(cert: Certificate, below: number): AttestationFault | null {
  const bc = basicConstraints(cert);
  if (bc === null) return "bad_certificate";
  if (hasUnknownCritical(cert)) return "critical_extension";
  if (bc === "absent" || !bc.ca) return "intermediate_not_ca";
  const kcs = keyCertSign(cert);
  if (kcs === null) return "bad_certificate";
  if (kcs !== true) return "intermediate_key_usage";
  if (bc.path_len !== null && below > bc.path_len) return "path_length_exceeded";
  return null;
}

// Each certificate is issued by the next: the issuer name is the next one's subject, byte for byte, and the
// signature verifies with the next one's key.
function pathSigned(path: readonly Certificate[]): boolean {
  for (let i = 0; i + 1 < path.length; i += 1) {
    const child = path[i];
    const parent = path[i + 1];
    if (child === undefined || parent === undefined || !bytesEqual(child.issuer, parent.subject)) return false;
    const rule = CERT_SIGNATURES.get(hexOf(child.signature_algorithm));
    if (rule === undefined || !verifiesWith(parent, rule, child.tbs, child.signature)) return false;
  }
  return true;
}

function validAt(path: readonly Certificate[], atMs: number): boolean {
  return path.every((c) => c.not_before_ms <= atMs && atMs <= c.not_after_ms);
}

function hexOf(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += HEX.charAt(b >> 4) + HEX.charAt(b & 15);
  return out;
}

// The model's roots, read once per check. A root that is not a certificate is a defect in the release.
function rootsOf(model: HardwareModel): readonly Certificate[] {
  if (!Array.isArray(model.roots) || model.roots.length === 0) {
    throw new RangeError("a hardware model must list at least one root");
  }
  return model.roots.map((text) => {
    const der = typeof text === "string" ? decodeBase64url(text) : null;
    const cert = der === null ? null : readCertificate(der);
    if (cert === null) throw new RangeError("a hardware root is not a certificate");
    return cert;
  });
}

const AAGUID_TEXT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// The one entry for an AAGUID, or null when the model is not listed. Two entries for one AAGUID, or an entry out of
// shape, is a defect in the trust data.
function modelFor(models: readonly HardwareModel[], aaguid: string): HardwareModel | null {
  if (!Array.isArray(models)) throw new RangeError("hardware models must be a list");
  const found = models.filter((m) => m.aaguid === aaguid);
  if (found.length > 1) throw new RangeError("a hardware model is listed twice");
  const model = found[0];
  if (model === undefined) return null;
  if (!AAGUID_TEXT.test(model.aaguid)) throw new RangeError("a hardware model's aaguid is out of shape");
  if (model.status !== "trusted" && model.status !== "denied") throw new RangeError("unknown hardware model status");
  if (model.aaguid_ext !== "required" && model.aaguid_ext !== "optional") {
    throw new RangeError("unknown aaguid_ext rule");
  }
  return model;
}

// Step 5: the chain from the leaf to a listed root, and validity at `atMs`.
function checkChain(x5c: readonly Certificate[], model: HardwareModel, atMs: number): AttestationFault | null {
  const roots = rootsOf(model);
  // An x5c whose last certificate is listed carries its own anchor. That covers a model whose entry lists its
  // attestation certificate itself, which then anchors a one-certificate x5c. Otherwise every listed root is a
  // candidate issuer of the last certificate.
  const last = x5c[x5c.length - 1];
  const carried = last === undefined ? undefined : roots.find((r) => bytesEqual(r.der, last.der));
  const chain = carried === undefined ? x5c : x5c.slice(0, -1);
  const candidates = carried === undefined ? roots : [carried];

  for (let i = 1; i < chain.length; i += 1) {
    const cert = chain[i];
    const problem = cert === undefined ? "bad_certificate" : issuerProblem(cert, i - 1);
    if (problem !== null) return problem;
  }

  let signed = false;
  for (const root of candidates) {
    // A listed root that signs a certificate on the path is held to the issuer rules too; one that fails them
    // anchors nothing. A listed leaf anchors only itself and signs nothing here.
    if (chain.length > 0 && issuerProblem(root, chain.length - 1) !== null) continue;
    const path = [...chain, root];
    if (!pathSigned(path)) continue;
    signed = true;
    if (validAt(path, atMs)) return null;
  }
  return signed ? "outside_validity" : "chain_unverified";
}

// ---------------------------------------------------------------------------------------------------------------
// The check.

function isTime(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function checkInputs(input: EnrolmentInput): void {
  if (!isTime(input.last_modified_ms)) throw new RangeError("last_modified_ms must be a time");
  if (!(input.known_credential_ids instanceof Set) || !(input.tombstoned_credential_ids instanceof Set)) {
    throw new RangeError("credential id sets must be sets");
  }
  if (!Array.isArray(input.restricted_aaguids) || !input.restricted_aaguids.every((a) => typeof a === "string")) {
    throw new RangeError("restricted aaguids must be a list of strings");
  }
  if (input.enrol_min !== undefined && !(KEY_CLASSES as readonly string[]).includes(input.enrol_min)) {
    throw new RangeError("enrol_min must be a key class");
  }
}

const NONE: Attestation = Object.freeze({ status: "none" });
const SELF: Attestation = Object.freeze({ status: "self" });
const NOT_READ: Attestation = Object.freeze({ status: "format_not_read" });
const UNLISTED: Attestation = Object.freeze({ status: "unlisted_model" });

function chainFailed(fault: AttestationFault): Attestation {
  return Object.freeze({ status: "chain_failed", fault });
}

// What classifyAttestation reads: the parsed statement, the authenticator data and client data it signs, and the
// credential's own key for self attestation.
export interface StatementInput {
  readonly fmt: string;
  readonly att_stmt: ReadonlyMap<number | string, Cbor>;
  readonly auth_data: Uint8Array;
  readonly client_data: Uint8Array;
  readonly aaguid: Uint8Array;
  readonly credential: { readonly alg: EnrolmentAlg; readonly spki: Uint8Array };
  readonly last_modified_ms: number;
  readonly models: readonly HardwareModel[];
  readonly restricted_aaguids: readonly string[];
}

// The credential key as a signature rule, for self attestation.
const SELF_RULES: ReadonlyMap<EnrolmentAlg, SignatureRule> = new Map<EnrolmentAlg, SignatureRule>([
  [-7, { kind: "ec", hash: "sha256", curve: "P-256" }],
  [-8, { kind: "ed25519" }],
  [-257, { kind: "rsa", hash: "sha256" }],
]);

// Self attestation: the credential's own key signs with its own algorithm. The key was checked at step 1.
function verifiesSelf(input: StatementInput, alg: number, sig: Uint8Array, signed: Uint8Array): boolean {
  const rule = SELF_RULES.get(input.credential.alg);
  return (
    alg === input.credential.alg && rule !== undefined && verifiesWithSpki(input.credential.spki, rule, signed, sig)
  );
}

// Steps 3 to 7: the evidence for the key's class. "model_denied" is the one outcome that refuses: a verified chain to
// a model the trust data denies or the install restricted. Everything else is the evidence, verified or not.
export function classifyAttestation(input: StatementInput): Attestation | "model_denied" {
  const { fmt, att_stmt: attStmt } = input;
  if (fmt === "none") return attStmt.size === 0 ? NONE : chainFailed("bad_statement");
  if (fmt !== "packed") return NOT_READ;

  // 3. Packed: self (alg, sig) or with a chain (alg, sig, x5c).
  const alg = attStmt.get("alg");
  const sig = attStmt.get("sig");
  const x5c = attStmt.get("x5c");
  const signed = concat([input.auth_data, sha256(input.client_data)]);
  if (typeof alg !== "number" || !(sig instanceof Uint8Array)) return chainFailed("bad_statement");
  if (hasExactKeys(attStmt, ["alg", "sig"])) {
    return verifiesSelf(input, alg, sig, signed) ? SELF : chainFailed("bad_attestation_signature");
  }
  if (!hasExactKeys(attStmt, ["alg", "sig", "x5c"]) || !Array.isArray(x5c)) return chainFailed("bad_statement");
  if (x5c.length < 1 || x5c.length > MAX_X5C) return chainFailed("bad_statement");

  // 4. The leaf.
  const certs: Certificate[] = [];
  for (const item of x5c as readonly Cbor[]) {
    const cert = item instanceof Uint8Array ? readCertificate(item) : null;
    if (cert === null) return chainFailed("bad_certificate");
    certs.push(cert);
  }
  const leaf = certs[0];
  if (leaf === undefined) return chainFailed("bad_statement");
  if (leaf.version !== 3) return chainFailed("leaf_not_v3");
  const bc = basicConstraints(leaf);
  if (bc === null) return chainFailed("bad_certificate");
  if (bc !== "absent" && bc.ca) return chainFailed("leaf_is_ca");
  const ou = nameAttributes(leaf.subject_name, OID.organizationalUnit);
  if (ou === null) return chainFailed("bad_certificate");
  if (ou.length !== 1 || ou[0] !== LEAF_OU) return chainFailed("leaf_ou");
  if (hasUnknownCritical(leaf)) return chainFailed("critical_extension");
  const aaguid = formatAaguid(input.aaguid);
  const model = modelFor(input.models, aaguid);
  const extension = aaguidExtension(leaf);
  if (extension === null) return chainFailed("bad_certificate");
  if (extension === "absent") {
    if (model?.aaguid_ext === "required") return chainFailed("aaguid_extension_missing");
  } else if (!bytesEqual(extension, input.aaguid)) {
    return chainFailed("aaguid_mismatch");
  }

  // 5. The chain, to a root listed for this model.
  if (model === null) return UNLISTED;
  const chainFault = checkChain(certs, model, input.last_modified_ms);
  if (chainFault !== null) return chainFailed(chainFault);

  // 6. The statement's signature, by the leaf key.
  const rule = STATEMENT_SIGNATURES.get(alg);
  if (rule === undefined || !verifiesWith(leaf, rule, signed, sig)) return chainFailed("bad_attestation_signature");

  // 7. Trusted, and not restricted by this install.
  if (model.status !== "trusted" || input.restricted_aaguids.includes(aaguid)) return "model_denied";
  return Object.freeze({ status: "verified", model: aaguid });
}

// Verifies one keeper credential's creation ceremony and derives its class. See the head of this file for the checks
// and their order.
export function verifyKeeperEnrolment(input: EnrolmentInput): EnrolmentResult {
  checkInputs(input);
  const { ceremony, challenge, claim, last_modified_ms, party } = input;

  // 1. Client data.
  const clientBytes = typeof ceremony.client_data_json === "string" ? decodeBase64url(ceremony.client_data_json) : null;
  if (clientBytes === null) return refuse("bad_client_data");
  const clientFault = checkClientData(clientBytes, "webauthn.create", challenge, party);
  if (clientFault !== null) return refuse(clientFault);

  // 1. The attestation object.
  const objectBytes =
    typeof ceremony.attestation_object === "string" ? decodeBase64url(ceremony.attestation_object) : null;
  if (objectBytes === null || objectBytes.length > MAX_ATTESTATION_OBJECT_BYTES)
    return refuse("bad_attestation_object");
  const top = readCbor(objectBytes, 0, 1);
  if (top === null || top.next !== objectBytes.length || !isMap(top.value)) return refuse("bad_attestation_object");
  const object = top.value;
  const fmt = object.get("fmt");
  const attStmt = object.get("attStmt");
  const auth = object.get("authData");
  if (!hasExactKeys(object, ["fmt", "attStmt", "authData"]) || typeof fmt !== "string" || !isMap(attStmt)) {
    return refuse("bad_attestation_object");
  }
  if (!(auth instanceof Uint8Array)) return refuse("bad_attestation_object");

  // 1. Authenticator data.
  if (auth.length < 37) return refuse("bad_authenticator_data");
  if (typeof party.rp_id !== "string" || !bytesEqual(auth.subarray(0, 32), sha256(utf8(party.rp_id)))) {
    return refuse("wrong_rp_id");
  }
  const flags = auth[32] ?? 0;
  if ((flags & FLAG_UP) === 0) return refuse("user_not_present");
  if ((flags & FLAG_UV) === 0) return refuse("user_not_verified");
  if ((flags & FLAG_AT) === 0) return refuse("no_attested_credential");
  // A key that is backed up but cannot be is not a key the specification describes.
  if ((flags & FLAG_BE) === 0 && (flags & FLAG_BS) !== 0) return refuse("bad_authenticator_data");
  const data = readCredentialData(auth);
  if (data === null) return refuse("bad_authenticator_data");
  const key = credentialSpki(data.cose);
  if (typeof key === "string") return refuse(key);

  // 2. The flags.
  const backupEligible = (flags & FLAG_BE) !== 0;
  const backedUp = (flags & FLAG_BS) !== 0;

  // 3 to 7. The evidence.
  const attestation = classifyAttestation({
    fmt,
    att_stmt: attStmt,
    auth_data: auth,
    client_data: clientBytes,
    aaguid: data.aaguid,
    credential: key,
    last_modified_ms,
    models: input.models,
    restricted_aaguids: input.restricted_aaguids,
  });
  if (attestation === "model_denied") return refuse("model_denied");
  const keyClass: KeyClass = backupEligible
    ? "synced"
    : attestation.status === "verified"
      ? "attested_hardware"
      : input.cap_unattested === true && attestation.status !== "self"
        ? "synced"
        : "device_bound";

  // 8. The claim, and the id's history.
  const aaguid = formatAaguid(data.aaguid);
  const claimId = typeof claim.credential_id === "string" ? decodeBase64url(claim.credential_id) : null;
  const claimSpki = typeof claim.spki === "string" ? decodeBase64url(claim.spki) : null;
  if (
    claimId === null ||
    claimSpki === null ||
    !bytesEqual(claimId, data.credential_id) ||
    ceremony.credential_id !== claim.credential_id ||
    claim.alg !== key.alg ||
    !bytesEqual(claimSpki, key.spki) ||
    claim.aaguid !== aaguid
  ) {
    return refuse("claim_mismatch");
  }
  if (input.tombstoned_credential_ids.has(claim.credential_id)) return refuse("credential_tombstoned");
  if (input.known_credential_ids.has(claim.credential_id)) return refuse("credential_in_use");

  // 9. The estate's raised minimum.
  if (input.enrol_min !== undefined && KEY_CLASSES.indexOf(keyClass) < KEY_CLASSES.indexOf(input.enrol_min)) {
    return refuse("below_enrol_min");
  }

  return Object.freeze({
    ok: true,
    credential_id: claim.credential_id,
    alg: key.alg,
    spki: claim.spki,
    aaguid,
    aaguid_proven: attestation.status === "verified",
    key_class: keyClass,
    backup_eligible: backupEligible,
    backed_up: backedUp,
    attestation,
    counter: data.counter,
  });
}
