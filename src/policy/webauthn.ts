import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { utf8Strict } from "../authority/kernel/intrinsics.js";
import { decodeBase64url, signatureScalarIsCanonical } from "../authority/kernel/license.js";
import { parseStrict } from "../authority/kernel/strictjson.js";
import {
  AUTH_DATA_BYTES,
  isStrictDerEcdsa,
  MAX_CLIENT_DATA_BYTES,
  rsaSpkiBits,
  validAssertionData,
} from "../authority/kernel/webauthn.js";
import { publicKeyFor } from "../model/config.js";
import type { CredentialKeyFacts } from "../model/enrolment.js";

// WebAuthn assertion verification, offline. A console decision is authorised by the
// operator's own authenticator — a passkey in your password manager, Touch ID, Face ID, Windows Hello, a security
// key — signing the decision body's
// hash as the WebAuthn challenge. The scanner verifies that signature against the public key the operator
// registered in the operators file (reviewed in git), so nothing the console process holds can authorise a
// decision: not a Cloudflare Access token it saw, not a cookie, not its own IAM role. No network call is made.

export type WebAuthnAlg = -7 | -8 | -257;

export interface StoredCredential {
  id: string; // base64url credential id
  alg: WebAuthnAlg;
  public_key: string; // base64 SubjectPublicKeyInfo (DER), as PublicKeyCredential.getPublicKey() returns it
  // Optional counter/class facts carried from the authority roster or enrolment ledger so assertions enforce
  // monotonic signCount and immutable backup-eligible flags.
  sign_count?: number;
  key_class?: CredentialKeyFacts["key_class"];
  backup_eligible?: boolean;
}

export interface Assertion {
  credential_id: string;
  authenticator_data: string; // base64url
  client_data_json: string; // base64url
  signature: string; // base64url
}

export interface Expected {
  challenge: string; // base64url of the 32 challenge bytes
  rpId: string; // the console hostname
  origin: string; // https://<rpId>
  // Highest previously accepted signCount for this credential; when non-zero for a non-synced key, a lower or equal
  // assertion counter is refused as `sign_count`.
  lastSignCount?: number;
  keyClass?: CredentialKeyFacts["key_class"];
}

export type AssertionFailure =
  | "credential"
  | "client_data"
  | "type"
  | "challenge"
  | "origin"
  | "rp_id"
  | "user_present"
  | "user_verified"
  | "bad_authenticator_data"
  | "sign_count"
  | "key"
  | "signature";

export type AssertionResult = { ok: true } | { ok: false; why: AssertionFailure };

const FLAG_USER_PRESENT = 0x01;
const FLAG_USER_VERIFIED = 0x04;
const FLAG_EXTENSION_DATA = 0x80;

function fail(why: AssertionFailure): AssertionResult {
  return { ok: false, why };
}

// The challenge the browser signs for a body hash: the hash's 32 bytes, base64url, exactly as clientDataJSON
// carries it back.
export function challengeFor(sha256HexDigest: string): string {
  return Buffer.from(sha256HexDigest, "hex").toString("base64url");
}

// A registered key is parsed and checked against its algorithm by publicKeyFor (src/model/config.ts), which the quorum
// count shares: a key that verifies nothing here counts toward no quorum there.

function decodeStrictB64Url(text: string): Buffer | null {
  const bytes = decodeBase64url(text);
  return bytes === null ? null : Buffer.from(bytes);
}

function jsonObject(bytes: Buffer): Record<string, unknown> | null {
  if (bytes.length > MAX_CLIENT_DATA_BYTES) return null;
  let text: string;
  try {
    text = utf8Strict(bytes);
  } catch {
    return null;
  }
  const parsed = parseStrict(text);
  if (!parsed.ok) return null;
  const value = parsed.value;
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function originValid(client: Record<string, unknown>, expectedOrigin: string): boolean {
  if (client.origin !== expectedOrigin) return false;
  if (Object.hasOwn(client, "crossOrigin") && client.crossOrigin !== false) return false;
  if (Object.hasOwn(client, "topOrigin")) return false;
  return true;
}

/** Unsigned 32-bit signCount from the fixed assertion header, or null when malformed. */
export function assertionSignCount(a: Pick<Assertion, "authenticator_data">): number | null {
  const auth = decodeStrictB64Url(a.authenticator_data);
  if (auth === null || !validAssertionData(auth)) return null;
  return auth.readUInt32BE(33);
}

// Verifies one assertion. Every check is explicit and the first failure names itself; user verification (a
// biometric or a PIN, not a mere tap) is required, because the signature stands for a person's decision.
export function verifyAssertion(a: Assertion, credential: StoredCredential, expected: Expected): AssertionResult {
  if (a.credential_id !== credential.id) return fail("credential");
  const clientBytes = decodeStrictB64Url(a.client_data_json);
  if (clientBytes === null) return fail("client_data");
  const client = jsonObject(clientBytes);
  if (client === null) return fail("client_data");
  if (client.type !== "webauthn.get") return fail("type");
  if (client.challenge !== expected.challenge) return fail("challenge");
  if (!originValid(client, expected.origin)) return fail("origin");
  const auth = decodeStrictB64Url(a.authenticator_data);
  if (auth === null) return fail("bad_authenticator_data");
  if (auth.length < AUTH_DATA_BYTES) return fail("rp_id");
  if (!validAssertionData(auth)) return fail("bad_authenticator_data");
  const flags = auth[32] ?? 0;
  const rpIdHash = createHash("sha256").update(expected.rpId, "utf8").digest();
  if (!auth.subarray(0, 32).equals(rpIdHash)) return fail("rp_id");
  if ((flags & FLAG_USER_PRESENT) === 0) return fail("user_present");
  if ((flags & FLAG_USER_VERIFIED) === 0) return fail("user_verified");
  if (
    credential.backup_eligible !== undefined &&
    ((flags & FLAG_BACKUP_ELIGIBLE) !== 0) !== credential.backup_eligible
  ) {
    return fail("bad_authenticator_data");
  }
  const key = publicKeyFor(credential);
  if (key === null) return fail("key");
  const signature = decodeStrictB64Url(a.signature);
  if (signature === null) return fail("signature");
  const signed = Buffer.concat([auth, createHash("sha256").update(clientBytes).digest()]);
  let ok = false;
  try {
    if (credential.alg === -7) {
      ok = isStrictDerEcdsa(signature) && cryptoVerify("sha256", signed, { key, dsaEncoding: "der" }, signature);
    } else if (credential.alg === -257) {
      const rsaBits = rsaSpkiBits(Buffer.from(credential.public_key, "base64"));
      ok = rsaBits !== null && signature.length === rsaBits / 8 && cryptoVerify("sha256", signed, key, signature);
    } else {
      ok = signatureScalarIsCanonical(signature) && cryptoVerify(null, signed, key, signature);
    }
  } catch {
    ok = false;
  }
  if (!ok) return fail("signature");
  const signCount = auth.readUInt32BE(33);
  const floor = Math.max(expected.lastSignCount ?? 0, credential.sign_count ?? 0);
  const keyClass = expected.keyClass ?? credential.key_class;
  if (floor > 0 && keyClass !== "synced" && signCount <= floor) return fail("sign_count");
  return { ok: true };
}

// ---- registration ---------------------------------------------------------------------------------------------------

// A create ceremony as the browser reported it, for the credential ledger (src/policy/enrolments.ts). Registration
// is checked here, never taken from a clipboard: a public key a human copies into a pull request has no binding to a
// device. A key enrolled at run time
// has to be checked by the machine instead, which means reading the ceremony rather than taking the page's word.
export interface Attestation {
  client_data_json: string; // base64url
  attestation_object: string; // base64url
}

export interface ExpectedCreate {
  // base64url of the 32 challenge bytes the console issued for this ceremony.
  challenge: string;
  rpId: string; // the signing hostname
  origin: string; // https://<rpId>
}

export type AttestationFailure =
  | "client_data"
  | "type"
  | "challenge"
  | "origin"
  | "attestation_object"
  | "rp_id"
  | "user_present"
  | "user_verified"
  | "no_credential"
  // BS (backed up) set with BE (backup eligible) clear: no authenticator can be both, so the flags are not one's.
  | "bad_authenticator_data"
  | "key";

// The key's class and backup flags come from the same authenticator data as the key itself (CredentialKeyFacts).
export interface MadeCredential extends CredentialKeyFacts {
  id: string; // base64url credential id, read from the authenticator data
  alg: WebAuthnAlg;
  public_key: string; // base64 SubjectPublicKeyInfo, re-encoded from the COSE key the authenticator returned
  sign_count: number;
}

export type AttestationResult = { ok: true; credential: MadeCredential } | { ok: false; why: AttestationFailure };

const FLAG_ATTESTED_DATA = 0x40;
const FLAG_BACKUP_ELIGIBLE = 0x08;
const FLAG_BACKED_UP = 0x10;

// 2.1: BE decides, BS informs. BE is fixed for the life of a credential, so it alone decides the class; BS is recorded
// as it stood at registration. This ceremony requests no attestation, so nothing here proves a hardware model and the
// class is never `attested_hardware`: a key that keeps BE clear is a passkey on one device, as the key reports. Returns
// null for BS without BE, which no authenticator reports.
export function keyFactsFromFlags(flags: number): CredentialKeyFacts | null {
  const backupEligible = (flags & FLAG_BACKUP_ELIGIBLE) !== 0;
  const backedUp = (flags & FLAG_BACKED_UP) !== 0;
  if (backedUp && !backupEligible) return null;
  return {
    backup_eligible: backupEligible,
    backed_up: backedUp,
    key_class: backupEligible ? "synced" : "device_bound",
  };
}

function failCreate(why: AttestationFailure): AttestationResult {
  return { ok: false, why };
}

// A CBOR reader with only what WebAuthn needs: definite-length integers, byte and text strings, arrays and maps.
// Tags, indefinite lengths, floats and everything else are refused rather than skipped, because an attestation
// object that needs them is not one a platform authenticator wrote, and guessing at it is how a parser becomes an
// attack surface. It is deliberately not a dependency: this file verifies signatures and takes nothing from npm.
interface Read {
  value: unknown;
  next: number;
}

const CBOR_MAX_ITEMS = 64;
const CBOR_MAX_DEPTH = 4;

function readCbor(b: Buffer, at: number, depth = 0): Read | null {
  if (depth > CBOR_MAX_DEPTH || at >= b.length) return null;
  const initial = b[at] ?? 0;
  const major = initial >> 5;
  const minor = initial & 0x1f;
  let length = minor;
  let cursor = at + 1;
  if (major === 7) {
    if (minor === 20 || minor === 21) return { value: minor === 21, next: cursor };
    return minor === 22 ? { value: null, next: cursor } : null;
  }
  if (minor === 24) {
    if (cursor + 1 > b.length) return null;
    length = b[cursor] ?? 0;
    cursor += 1;
  } else if (minor === 25) {
    if (cursor + 2 > b.length) return null;
    length = b.readUInt16BE(cursor);
    cursor += 2;
  } else if (minor === 26) {
    if (cursor + 4 > b.length) return null;
    length = b.readUInt32BE(cursor);
    cursor += 4;
  } else if (minor >= 27) {
    return null;
  }
  if (major === 0) return { value: length, next: cursor };
  if (major === 1) return { value: -1 - length, next: cursor };
  if (major === 2 || major === 3) {
    if (cursor + length > b.length) return null;
    const bytes = b.subarray(cursor, cursor + length);
    return { value: major === 2 ? bytes : bytes.toString("utf8"), next: cursor + length };
  }
  if (major === 4 || major === 5) {
    const items = major === 4 ? length : length * 2;
    if (items > CBOR_MAX_ITEMS) return null;
    const out: unknown[] = [];
    for (let i = 0; i < items; i++) {
      const read = readCbor(b, cursor, depth + 1);
      if (read === null) return null;
      out.push(read.value);
      cursor = read.next;
    }
    if (major === 4) return { value: out, next: cursor };
    const map = new Map<unknown, unknown>();
    for (let i = 0; i < out.length; i += 2) {
      const key = out[i];
      if ((typeof key !== "number" && typeof key !== "string") || map.has(key)) return null;
      map.set(key, out[i + 1]);
    }
    return { value: map, next: cursor };
  }
  return null;
}

function cborMap(bytes: Buffer): Map<unknown, unknown> | null {
  const read = readCbor(bytes, 0);
  return read?.value instanceof Map && read.next === bytes.length ? read.value : null;
}

function coseBytes(value: unknown, max = 1024): string | null {
  return Buffer.isBuffer(value) && value.length > 0 && value.length <= max ? value.toString("base64url") : null;
}

// The COSE key an authenticator puts in its attested credential data, re-encoded as the base64 SubjectPublicKeyInfo
// every other part of this system holds. It goes through a JWK and node:crypto rather than through hand-built DER: a
// key that does not parse must fail, and letting the platform's own parser decide that is one fewer place to be wrong.
export function spkiFromCoseKey(key: Map<unknown, unknown>): { alg: WebAuthnAlg; public_key: string } | null {
  const kty = key.get(1);
  const alg = key.get(3);
  if (alg !== -7 && alg !== -8 && alg !== -257) return null;
  let jwk: Record<string, string> | null = null;
  if (kty === 2 && alg === -7) {
    const x = coseBytes(key.get(-2));
    const y = coseBytes(key.get(-3));
    if (key.get(-1) !== 1 || x === null || y === null) return null;
    jwk = { kty: "EC", crv: "P-256", x, y };
  } else if (kty === 1 && alg === -8) {
    const x = coseBytes(key.get(-2));
    if (key.get(-1) !== 6 || x === null) return null;
    jwk = { kty: "OKP", crv: "Ed25519", x };
  } else if (kty === 3 && alg === -257) {
    const n = coseBytes(key.get(-1));
    const e = coseBytes(key.get(-2));
    if (n === null || e === null) return null;
    jwk = { kty: "RSA", n, e };
  }
  if (jwk === null) return null;
  try {
    const parsed = createPublicKey({ key: jwk, format: "jwk" });
    return { alg, public_key: parsed.export({ type: "spki", format: "der" }).toString("base64") };
  } catch {
    return null;
  }
}

// rpIdHash (32) | flags (1) | signCount (4) | aaguid (16) | credIdLen (2) | credId | COSE key | extensions.
function attestedCredential(auth: Buffer, facts: CredentialKeyFacts): MadeCredential | null {
  if (auth.length < 55) return null;
  const idLength = auth.readUInt16BE(53);
  if (idLength < 1 || idLength > 1024 || auth.length < 55 + idLength) return null;
  const cose = readCbor(auth, 55 + idLength);
  if (!(cose?.value instanceof Map)) return null;
  const hasExtensions = ((auth[32] ?? 0) & FLAG_EXTENSION_DATA) !== 0;
  if (hasExtensions ? cborMap(auth.subarray(cose.next)) === null : cose.next !== auth.length) return null;
  const key = spkiFromCoseKey(cose.value);
  if (key === null) return null;
  return {
    id: auth.subarray(55, 55 + idLength).toString("base64url"),
    alg: key.alg,
    public_key: key.public_key,
    sign_count: auth.readUInt32BE(33),
    ...facts,
  };
}

// Verifies one registration ceremony and returns the credential the authenticator actually made. The checks are the
// assertion's, with `webauthn.create` in place of `webauthn.get`: the challenge is the console's, not one the page
// invented, because a challenge a page generates for itself proves nothing to a server; the origin and the relying
// party are the signer's, so a credential made anywhere else is not one this ledger accepts; and user verification is
// required for the same reason it is on a decision — the key stands for a person.
//
// Attestation is requested as "none" (src/signer/page.ts), so there is no attestation statement to check and none is
// looked for. What binds the key to this ceremony is that the caller compares the credential returned here against
// the one the record's body names, and that the record carries an assertion by that key over its own body hash.
export function verifyAttestation(a: Attestation, expected: ExpectedCreate): AttestationResult {
  const clientBytes = decodeStrictB64Url(a.client_data_json);
  if (clientBytes === null) return failCreate("client_data");
  const client = jsonObject(clientBytes);
  if (client === null) return failCreate("client_data");
  if (client.type !== "webauthn.create") return failCreate("type");
  if (client.challenge !== expected.challenge) return failCreate("challenge");
  if (!originValid(client, expected.origin)) return failCreate("origin");
  const attestBytes = decodeStrictB64Url(a.attestation_object);
  if (attestBytes === null) return failCreate("attestation_object");
  const object = cborMap(attestBytes);
  const auth = object?.get("authData");
  if (!Buffer.isBuffer(auth) || auth.length < AUTH_DATA_BYTES) return failCreate("attestation_object");
  const rpIdHash = createHash("sha256").update(expected.rpId, "utf8").digest();
  if (!auth.subarray(0, 32).equals(rpIdHash)) return failCreate("rp_id");
  const flags = auth[32] ?? 0;
  if ((flags & FLAG_USER_PRESENT) === 0) return failCreate("user_present");
  if ((flags & FLAG_USER_VERIFIED) === 0) return failCreate("user_verified");
  if ((flags & FLAG_ATTESTED_DATA) === 0) return failCreate("no_credential");
  const facts = keyFactsFromFlags(flags);
  if (facts === null) return failCreate("bad_authenticator_data");
  const credential = attestedCredential(auth, facts);
  if (credential === null) return failCreate("key");
  return { ok: true, credential };
}

// The class and backup flags of a ceremony the ledger has already accepted, for the fold to store beside the key
// (src/policy/enrolments.ts). It reads the same authenticator data verifyAttestation checked; null for anything that
// is not a ceremony it would have accepted.
export function keyFactsOf(a: Pick<Attestation, "attestation_object">): CredentialKeyFacts | null {
  const auth = cborMap(Buffer.from(a.attestation_object, "base64url"))?.get("authData");
  if (!Buffer.isBuffer(auth) || auth.length < 37) return null;
  return keyFactsFromFlags(auth[32] ?? 0);
}
