// The keeper assertion check ("Assertion check" and "Counter rule").
//
// A keeper signs a body with a passkey. The signer page asks the passkey for a WebAuthn assertion whose challenge is
// sha256(UTF-8(body_c14n)); the bench, through the host's FIDO2 tools, is one optional path to the same assertion.
// This file decides whether one such assertion stands for this body. In order, the first failure naming itself:
//
//   1. The signature names the stored credential.
//   2. The body is an authority body. Its `created` and its link are read here from the signed text itself, so the
//      challenge, the time and the link kind all come from the same bytes.
//   3. Client data: strict JSON in UTF-8 within a size cap; `type` is "webauthn.get"; `challenge` is exactly the
//      body's challenge; `origin` is exactly the genesis signing origin; `crossOrigin` absent or false; `topOrigin`
//      absent. A passkey sign-in on the console host has the console's origin, so it can never sign a record.
//   4. Authenticator data: fixed header, optional signed extension map, no attested credential, and never backup-state
//      set with backup-eligible clear (malformed: BS can only be on for a key that may be backed up); the relying
//      party hash is sha256 of the genesis signing relying party id; user presence and user verification set.
//   5. Backup-eligible equals the enrolled backup-eligible (`key_class_changed`). BE is fixed for a credential's life,
//      so a difference means something other than the enrolled authenticator answered; the fold raises
//      KEEPER_KEY_CLASS_CHANGED (high). Backup-state informs only: it may turn on when a provider syncs, and the ok
//      result reports it (`backed_up`) for the fold to record. It is never a refusal.
//   6. The stored algorithm is -7 (ECDSA P-256 with SHA-256), -8 (Ed25519) or -257 (RSASSA-PKCS1-v1_5 with SHA-256,
//      modulus at least MIN_RSA_BITS), and the stored key is exactly that algorithm's key in its one SPKI spelling, so
//      a key is never read under another algorithm.
//   7. The signature verifies over authenticator data followed by sha256 of the client data. ECDSA signatures must be
//      strict DER; Ed25519 signatures must be 64 bytes with a reduced scalar; RSA signatures must be exactly the
//      modulus length.
//   8. The counter rule, below.
//
// The key class (`synced`, `device_bound`, `attested_hardware`) is decided once, by the kernel, from the creation
// ceremony, and the fold stores it with the credential. This check reads the stored class and never derives one from
// an assertion; it only holds the assertion's BE to the enrolled BE.
//
// The counter rule. The fold keeps, per credential, the highest counter it has accepted (`last_counter`) and the
// `LastModified` of the record that set it (`last_counter_at`); registration sets the first mark. A key that only ever
// reports zero keeps no counter and is accepted every time. A strictly greater counter always moves the mark.
//
// For a `synced` key a lower or equal counter is accepted as `synced_copy`: the mark stays, no clone is named, and the
// fold sets `synced_copy_seen`. A synced key is a copy by design; its protection is the vault account.
//
// For a `device_bound` or `attested_hardware` key, once it has reported a non-zero counter, every later assertion must
// report a strictly greater one, except:
//   - a lower or equal counter on a record drafted at or before the mark's `LastModified` is two tabs signing at once.
//     An exact-link record is refused (`counter_not_increasing`: sign again). A floating record is accepted and the
//     mark stays, because a late veto must never be refused for landing late.
//   - a lower or equal counter on a record drafted after the mark's `LastModified` is a clone: the record is refused
//     (`key_cloned`). The fold distrusts the credential from that position and raises KEEPER_KEY_CLONED.
// The counter rule runs last, so only a genuine signature by the stored key can move a mark or name a key cloned.
// One code names a clone in every ledger: the check takes an optional `counter_floor`, the Defend ledger's
// highest counter for the credential, and judges against it when it is above this ledger's mark.
//
// The input is attacker-controlled: every sig field, the body text and anything inside the client data. Nothing here
// throws for any of it, and no result carries input text: a refusal is one word from ASSERTION_REFUSALS. The mark and
// `last_modified_ms` come from the fold and the reader; a malformed one is a programming error and throws.
//
// This file imports only sibling kernel files, reads RSA keys with der.ts, and takes verify, createPublicKey and
// hashing from intrinsics.ts.

// MIN_RSA_BITS is the attestation check's floor, reused so one number governs every RSA key the kernel reads. The
// import is circular (attest.ts imports this file); each file reads the other's bindings only inside functions.
import { MIN_RSA_BITS, validAssertionExtensions } from "./attest.js";
import { linkKindOf, readBody } from "./body.js";
import { parseUtcSeconds } from "./clock.js";
import { isKeeperAlg, type KeeperAlg } from "./cose-algs.js";
import { encapsulated, OID, oidHex, parseDer, readSmallUint, TAG } from "./der.js";
import { INTRINSICS, type KeyObject, sha256, utf8, utf8Strict } from "./intrinsics.js";
import { decodeBase64url, signatureScalarIsCanonical } from "./license.js";
import type { KeeperSig } from "./record.js";
import { type Json, parseStrict } from "./strictjson.js";

const cryptoVerify = INTRINSICS.verify;
const cryptoCreatePublicKey = INTRINSICS.createPublicKey;
const bufferFrom = INTRINSICS.bufferFrom;

// The algorithms a keeper credential may use (`pubKeyCredParams`): ECDSA P-256 with SHA-256, Ed25519, and
// RSASSA-PKCS1-v1_5 with SHA-256 for built-in desktop authenticators that make only RSA keys.
export { KEEPER_ALGS, type KeeperAlg } from "./cose-algs.js";

// rpIdHash (32) | flags (1) | signCount (4), followed by extension outputs only when flagged.
export const AUTH_DATA_BYTES = 37;
const MAX_ASSERTION_AUTH_BYTES = 1024;

// Real client data is a few hundred bytes. The cap bounds the parse; a record is at most 64 KiB anyway.
export const MAX_CLIENT_DATA_BYTES = 2048;

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_BS = 0x10;
const FLAG_AT = 0x40;
const FLAG_ED = 0x80;

/** Both assertion readers verify the signature over all of these bytes, including any extensions. */
export function validAssertionData(auth: Uint8Array): boolean {
  if (auth.length < AUTH_DATA_BYTES || auth.length > MAX_ASSERTION_AUTH_BYTES) return false;
  const flags = auth[32] ?? 0;
  if ((flags & FLAG_AT) !== 0 || (flags & (FLAG_BE | FLAG_BS)) === FLAG_BS) return false;
  return (flags & FLAG_ED) === 0
    ? auth.length === AUTH_DATA_BYTES
    : validAssertionExtensions(auth.subarray(AUTH_DATA_BYTES));
}

const MAX_COUNTER = 0xffff_ffff;

// The key classes, decided once from the creation ceremony and stored by the fold.
export const KEY_CLASSES = Object.freeze(["synced", "device_bound", "attested_hardware"] as const);
export type KeyClass = (typeof KEY_CLASSES)[number];

// RSA keys above this size are refused as `bad_key`. No authenticator makes them; the bound caps the cost of a verify.
export const MAX_RSA_BITS = 8192;

// The closed list of refusals, in the order the checks run.
export const ASSERTION_REFUSALS = Object.freeze([
  "credential_mismatch",
  "bad_body",
  "bad_client_data",
  "wrong_type",
  "wrong_challenge",
  "wrong_origin",
  "cross_origin",
  "top_origin",
  "bad_authenticator_data",
  "wrong_rp_id",
  "user_not_present",
  "user_not_verified",
  "key_class_changed",
  "bad_algorithm",
  "bad_key",
  "bad_signature",
  "counter_not_increasing",
  "key_cloned",
] as const);

export type AssertionRefusal = (typeof ASSERTION_REFUSALS)[number];

// The refusals the fold raises an alarm for, with the code and its severity. Both are mailed.
export const ASSERTION_ALARMS = Object.freeze({
  key_class_changed: Object.freeze({ code: "KEEPER_KEY_CLASS_CHANGED", severity: "high" }),
  key_cloned: Object.freeze({ code: "KEEPER_KEY_CLONED", severity: "critical" }),
} as const);

// Which credential types may verify which signatures. A keeper passkey (`webauthn`) verifies every kind of
// signature. An OpenSSH security-key credential (`sshsk`, the terminal renderer's `sshsig`) counts for Defend acts
// only: it never verifies an authority record and never a mark batch.
export const CREDENTIAL_TYPES = Object.freeze(["webauthn", "sshsk"] as const);
export type CredentialType = (typeof CREDENTIAL_TYPES)[number];
export const SIGNING_PURPOSES = Object.freeze(["authority_record", "defend_act", "mark_batch"] as const);
export type SigningPurpose = (typeof SIGNING_PURPOSES)[number];

/** Whether a credential of this type may verify a signature for this purpose. An unknown type or purpose throws. */
export function credentialMayVerify(type: CredentialType, purpose: SigningPurpose): boolean {
  if (!(CREDENTIAL_TYPES as readonly string[]).includes(type)) throw new RangeError("not a credential type");
  if (!(SIGNING_PURPOSES as readonly string[]).includes(purpose)) throw new RangeError("not a signing purpose");
  return type === "webauthn" || purpose === "defend_act";
}

// The install's one relying party for signing, from genesis (`install.signing_rp_id`, `install.signing_origin`).
export interface SigningParty {
  readonly rp_id: string;
  readonly origin: string;
}

// What the fold holds for a credential that this check reads. `spki` is the DER SubjectPublicKeyInfo, base64url.
// `alg` is a number, not KeeperAlg, so a stored value outside the three is refused here rather than trusted.
// `backup_eligible` is BE from the creation ceremony and `key_class` the class the kernel derived from it: `synced`
// when BE was set, and also when no attestation authenticated a clear BE (attest.ts caps such a key at `synced`).
// Both come from the fold, so a value outside that rule is a programming error and throws.
export interface KeeperCredentialKey {
  readonly credential_id: string;
  readonly alg: number;
  readonly spki: string;
  readonly backup_eligible: boolean;
  readonly key_class: KeyClass;
}

// The highest counter accepted for a credential, and the `LastModified` (epoch ms) of the record that set it.
export interface CounterMark {
  readonly last_counter: number;
  readonly last_counter_at: number;
}

export interface AssertionInput {
  // The assertion as the record carries it (`sig` or `cosig`).
  readonly sig: KeeperSig;
  // The exact signed text of the record.
  readonly body_c14n: string;
  // The record's `LastModified`, epoch ms, as S3 set it. Becomes the new mark's time when the counter advances.
  readonly last_modified_ms: number;
  readonly credential: KeeperCredentialKey;
  readonly mark: CounterMark;
  readonly party: SigningParty;
  // The highest counter another ledger accepted for this credential, and when: every folder passes the Defend ledger's
  // per-credential maximum. The counter rule runs against whichever of `mark` and this floor is higher, so a key cloned
  // and used only for Defend acts is still named a clone here. The mark this check returns is always this ledger's own:
  // a floor never moves it.
  readonly counter_floor?: CounterMark;
}

// advanced: the counter rose and the mark moves to this record. no_counter: the key reports zero and has never
// reported more. parallel: a floating record from a second tab, accepted with the mark left where it was.
// synced_copy: a synced key reported a lower or equal counter; accepted with the mark left where it was.
export type CounterOutcome = "advanced" | "no_counter" | "parallel" | "synced_copy";

export type AssertionResult =
  | {
      readonly ok: true;
      readonly counter: number;
      readonly counter_outcome: CounterOutcome;
      // The mark after this record. The fold stores it in place of the old one.
      readonly mark: CounterMark;
      // The stored class, echoed so the fold records the outcome against the class it applied.
      readonly key_class: KeyClass;
      // BS in this assertion. The fold records it as the latest backup state seen ("backed up since").
      readonly backed_up: boolean;
    }
  | { readonly ok: false; readonly reason: AssertionRefusal };

// ---------------------------------------------------------------------------------------------------------------
// The challenge.

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function encodeBase64url(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = ((bytes[i] ?? 0) << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += ALPHABET.charAt(n >> 18) + ALPHABET.charAt((n >> 12) & 63);
    out += ALPHABET.charAt((n >> 6) & 63) + ALPHABET.charAt(n & 63);
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = (bytes[i] ?? 0) << 16;
    out += ALPHABET.charAt(n >> 18) + ALPHABET.charAt((n >> 12) & 63);
  } else if (rest === 2) {
    const n = ((bytes[i] ?? 0) << 16) | ((bytes[i + 1] ?? 0) << 8);
    out += ALPHABET.charAt(n >> 18) + ALPHABET.charAt((n >> 12) & 63) + ALPHABET.charAt((n >> 6) & 63);
  }
  return out;
}

// The challenge a keeper's key signs for a body: sha256 of its UTF-8 bytes, as unpadded base64url, exactly as
// client data carries it back.
export function bodyChallenge(bodyC14n: string): string {
  return encodeBase64url(sha256(utf8(bodyC14n)));
}

// ---------------------------------------------------------------------------------------------------------------
// Keys and signatures.

// A keeper key's SubjectPublicKeyInfo has one spelling per algorithm: these DER prefixes, then the raw key.
// P-256: SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING { 0x04 ‖ X ‖ Y } }, 91 bytes.
export const P256_SPKI_PREFIX: readonly number[] = Object.freeze([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
  0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
]);
const P256_SPKI_BYTES = 91;
// Ed25519: SEQUENCE { SEQUENCE { id-Ed25519 }, BIT STRING { 32 bytes } }, 44 bytes.
export const ED25519_SPKI_PREFIX: readonly number[] = Object.freeze([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);
const ED25519_SPKI_BYTES = 44;

function startsWith(bytes: Uint8Array, prefix: readonly number[]): boolean {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i += 1) if (bytes[i] !== prefix[i]) return false;
  return true;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

// The largest SPKI an RSA key of MAX_RSA_BITS takes, with room for its headers.
const MAX_RSA_SPKI_BYTES = MAX_RSA_BITS / 8 + 64;

// The length in bytes of an RSA keeper key's modulus, if `spki` is one in its one spelling: DER (each length and
// integer minimal, as der.ts reads it), SEQUENCE { SEQUENCE { rsaEncryption, NULL }, BIT STRING { SEQUENCE { n, e } } },
// n positive with MIN_RSA_BITS to MAX_RSA_BITS bits, e exactly 65537, nothing after. Otherwise null.
function rsaModulusBytes(spki: Uint8Array): number | null {
  const root = parseDer(spki, MAX_RSA_SPKI_BYTES);
  const [algorithm, bits] = root?.children ?? [];
  if (root?.tag !== TAG.SEQUENCE || root.children?.length !== 2 || algorithm?.tag !== TAG.SEQUENCE) return null;
  const params = algorithm.children ?? [];
  if (params.length !== 2 || oidHex(params[0]) !== OID.rsaEncryption || params[1]?.tag !== TAG.NULL) return null;
  if (bits?.tag !== TAG.BIT_STRING) return null;
  const rsa = encapsulated(bits);
  const [modulus, exponent] = rsa?.children ?? [];
  if (rsa?.tag !== TAG.SEQUENCE || rsa.children?.length !== 2 || modulus?.tag !== TAG.INTEGER) return null;
  if (readSmallUint(exponent) !== 65537) return null;
  const n = modulus.source.subarray(modulus.body, modulus.end);
  if (((n[0] ?? 0) & 0x80) !== 0) return null;
  const value = n[0] === 0 ? n.subarray(1) : n;
  const top = value[0] ?? 0;
  if (top === 0) return null;
  const modulusBits = value.length * 8 - (Math.clz32(top) - 24);
  if (modulusBits < MIN_RSA_BITS || modulusBits > MAX_RSA_BITS) return null;
  return value.length;
}

/** The modulus length in bits of an RSA public key in its one SPKI spelling (65537, 2,048 to the maximum), or null. */
export function rsaSpkiBits(spki: Uint8Array): number | null {
  const bytes = rsaModulusBytes(spki);
  return bytes === null ? null : bytes * 8;
}

// A stored key the platform accepts, and for RSA the length every signature must have.
interface KeeperKey {
  readonly key: KeyObject;
  readonly signatureBytes: number;
}

// The stored key, if it is exactly the algorithm's key in its one spelling and the platform accepts it (for P-256,
// the point must be on the curve).
function keeperKey(alg: KeeperAlg, spkiText: string): KeeperKey | null {
  if (typeof spkiText !== "string") return null;
  const spki = decodeBase64url(spkiText);
  return spki === null ? null : readKeeperKey(alg, spki);
}

function readKeeperKey(alg: KeeperAlg, spki: Uint8Array): KeeperKey | null {
  let signatureBytes = 0;
  if (alg === -257) {
    const size = rsaModulusBytes(spki);
    if (size === null) return null;
    signatureBytes = size;
  } else {
    const [prefix, size] = alg === -7 ? [P256_SPKI_PREFIX, P256_SPKI_BYTES] : [ED25519_SPKI_PREFIX, ED25519_SPKI_BYTES];
    if (spki.length !== size || !startsWith(spki, prefix)) return null;
  }
  try {
    return { key: cryptoCreatePublicKey({ key: bufferFrom(spki), format: "der", type: "spki" }), signatureBytes };
  } catch {
    return null;
  }
}

// The same, from the SPKI bytes. The attestation check (attest.ts) uses it for a new credential's key.
export function keeperKeyFromSpki(alg: KeeperAlg, spki: Uint8Array): KeyObject | null {
  return readKeeperKey(alg, spki)?.key ?? null;
}

// ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }, in strict DER: short-form lengths, each integer positive,
// non-zero, minimally encoded and at most 256 bits, and nothing after. So one signature has one spelling here, and
// the platform's own DER reader is not the only thing deciding it. Whether r and s are below the group order is
// left to verify, which refuses them otherwise. Today's platform refuses the same spellings on its own, so this is a
// second lock on the same door; webauthn.test.ts holds both.
export function isStrictDerEcdsa(sig: Uint8Array): boolean {
  if (sig.length < 8 || sig.length > 72) return false;
  if (sig[0] !== 0x30 || sig[1] !== sig.length - 2) return false;
  let at = 2;
  for (let n = 0; n < 2; n += 1) {
    if (sig[at] !== 0x02) return false;
    const len = sig[at + 1] ?? 0;
    if (len < 1 || len > 33 || at + 2 + len > sig.length) return false;
    const first = sig[at + 2] ?? 0;
    if ((first & 0x80) !== 0) return false;
    if (first === 0 && (len === 1 || ((sig[at + 3] ?? 0) & 0x80) === 0)) return false;
    // 33 bytes only for a 256-bit value whose top bit needs the leading zero.
    if (len === 33 && first !== 0) return false;
    at += 2 + len;
  }
  return at === sig.length;
}

function signatureVerifies(alg: KeeperAlg, stored: KeeperKey, data: Uint8Array, sig: Uint8Array): boolean {
  const key = stored.key;
  try {
    if (alg === -7) {
      return isStrictDerEcdsa(sig) && cryptoVerify("sha256", data, { key, dsaEncoding: "der" }, sig) === true;
    }
    // PKCS #1 v1.5 (the default padding for an RSA key). One spelling: exactly the modulus length.
    if (alg === -257) return sig.length === stored.signatureBytes && cryptoVerify("sha256", data, key, sig) === true;
    return signatureScalarIsCanonical(sig) && cryptoVerify(null, data, key, sig) === true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// The check.

type JsonObject = { readonly [key: string]: Json };

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isCount(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= MAX_COUNTER;
}

function isTime(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function refuse(reason: AssertionRefusal) {
  return Object.freeze({ ok: false, reason });
}

// What the counter rule decides; the check adds the class and the backup state.
type CounterVerdict =
  | { readonly ok: true; readonly counter: number; readonly outcome: CounterOutcome; readonly mark: CounterMark }
  | { readonly ok: false; readonly reason: AssertionRefusal };

function counted(counter: number, outcome: CounterOutcome, mark: CounterMark): CounterVerdict {
  return { ok: true, counter, outcome, mark };
}

// The client data refusals, shared with the attestation check (attest.ts).
export type ClientDataRefusal = Extract<
  AssertionRefusal,
  "bad_client_data" | "wrong_type" | "wrong_challenge" | "wrong_origin" | "cross_origin" | "top_origin"
>;

// The client data rules (attestation step 1). `type` is "webauthn.get" for an assertion and "webauthn.create" for a
// credential's creation.
export function checkClientData(
  bytes: Uint8Array,
  type: "webauthn.get" | "webauthn.create",
  challenge: string,
  party: SigningParty,
): ClientDataRefusal | null {
  if (bytes.length > MAX_CLIENT_DATA_BYTES) return "bad_client_data";
  let text: string;
  try {
    text = utf8Strict(bytes);
  } catch {
    return "bad_client_data";
  }
  const parsed = parseStrict(text);
  if (!parsed.ok || !isObject(parsed.value)) return "bad_client_data";
  const c = parsed.value;
  if (c.type !== type) return "wrong_type";
  if (c.challenge !== challenge) return "wrong_challenge";
  if (typeof c.origin !== "string" || c.origin.length === 0 || c.origin !== party.origin) return "wrong_origin";
  if (Object.hasOwn(c, "crossOrigin") && c.crossOrigin !== false) return "cross_origin";
  if (Object.hasOwn(c, "topOrigin")) return "top_origin";
  return null;
}

// The counter rule. `keyClass` is the stored class, `created` the record's own drafting time and `floating` whether
// it carries an anchor.
function counterRule(
  keyClass: KeyClass,
  counter: number,
  mark: CounterMark,
  createdMs: number,
  floating: boolean,
  lastModifiedMs: number,
): CounterVerdict {
  if (counter > mark.last_counter) {
    return counted(counter, "advanced", { last_counter: counter, last_counter_at: lastModifiedMs });
  }
  if (mark.last_counter === 0) return counted(counter, "no_counter", mark);
  // Lower or equal after a non-zero count. A synced key is a copy by design: accepted, the mark stays.
  if (keyClass === "synced") return counted(counter, "synced_copy", mark);
  // `created` has whole seconds, as `LastModified` does; a record drafted in the same second the mark landed is read
  // as a second tab, the side that never distrusts an honest key.
  if (createdMs <= mark.last_counter_at) {
    return floating ? counted(counter, "parallel", mark) : { ok: false, reason: "counter_not_increasing" };
  }
  return { ok: false, reason: "key_cloned" };
}

// The mark the counter rule judges against: this ledger's, or the floor when the floor's counter is higher. On equal
// counters the later time is taken, the side that reads a record as a second tab rather than a clone.
function effectiveMark(mark: CounterMark, floor: CounterMark | undefined): CounterMark {
  if (floor === undefined || floor.last_counter < mark.last_counter) return mark;
  if (floor.last_counter === mark.last_counter && floor.last_counter_at <= mark.last_counter_at) return mark;
  return floor;
}

// The stored class must be one of the three and agree with the stored BE: BE set is always `synced`, and nothing
// sits above `synced` unless BE was clear. A key whose BE no attestation authenticated is capped at `synced`
// with BE clear (attest.ts), so `synced` may hold either BE.
function storedClassIsSound(credential: KeeperCredentialKey): boolean {
  const be = credential.backup_eligible;
  const keyClass: unknown = credential.key_class;
  if (be !== true && be !== false) return false;
  if (keyClass !== "synced" && keyClass !== "device_bound" && keyClass !== "attested_hardware") return false;
  return !(be && keyClass !== "synced");
}

// The authority and Defend ledgers bind different challenges and judge counters separately.
// Both require the same passkey checks before a counter or backup flag can count.
export function verifyPasskey(
  sig: KeeperSig | Readonly<Record<string, unknown>>,
  challenge: string,
  party: SigningParty,
  credential: Pick<KeeperCredentialKey, "alg" | "spki" | "backup_eligible">,
) {
  const clientBytes = typeof sig.client_data_json === "string" ? decodeBase64url(sig.client_data_json) : null;
  if (clientBytes === null) return refuse("bad_client_data");
  const clientFault = checkClientData(clientBytes, "webauthn.get", challenge, party);
  if (clientFault !== null) return refuse(clientFault);

  const auth = typeof sig.authenticator_data === "string" ? decodeBase64url(sig.authenticator_data) : null;
  if (auth === null || !validAssertionData(auth)) return refuse("bad_authenticator_data");
  const flags = auth[32] ?? 0;
  if (typeof party.rp_id !== "string" || !bytesEqual(auth.subarray(0, 32), sha256(utf8(party.rp_id)))) {
    return refuse("wrong_rp_id");
  }
  if ((flags & FLAG_UP) === 0) return refuse("user_not_present");
  if ((flags & FLAG_UV) === 0) return refuse("user_not_verified");
  if (((flags & FLAG_BE) !== 0) !== credential.backup_eligible) return refuse("key_class_changed");

  const alg = credential.alg;
  if (!isKeeperAlg(alg)) return refuse("bad_algorithm");
  const key = keeperKey(alg, credential.spki);
  if (key === null) return refuse("bad_key");

  const signature = typeof sig.signature === "string" ? decodeBase64url(sig.signature) : null;
  if (signature === null) return refuse("bad_signature");
  const clientHash = sha256(clientBytes);
  const signed = new Uint8Array(auth.length + clientHash.length);
  for (let i = 0; i < auth.length; i += 1) signed[i] = auth[i] ?? 0;
  for (let i = 0; i < clientHash.length; i += 1) signed[auth.length + i] = clientHash[i] ?? 0;
  if (!signatureVerifies(alg, key, signed, signature)) return refuse("bad_signature");

  // signCount, big-endian, unsigned.
  const counter = (auth[33] ?? 0) * 0x1000000 + (((auth[34] ?? 0) << 16) | ((auth[35] ?? 0) << 8) | (auth[36] ?? 0));
  return { ok: true, counter, backed_up: (flags & FLAG_BS) !== 0 } as const;
}

// Verifies one keeper assertion over one record's body. See the head of this file for the checks and their order.
export function verifyKeeperAssertion(input: AssertionInput): AssertionResult {
  const { sig, body_c14n, last_modified_ms, credential, mark, party } = input;
  if (!isCount(mark.last_counter) || !isTime(mark.last_counter_at)) {
    throw new RangeError("counter mark must hold a 32-bit count and a time");
  }
  const floor = input.counter_floor;
  if (floor !== undefined && (!isCount(floor.last_counter) || !isTime(floor.last_counter_at))) {
    throw new RangeError("counter floor must hold a 32-bit count and a time");
  }
  if (!isTime(last_modified_ms)) throw new RangeError("last_modified_ms must be a time");
  if (!storedClassIsSound(credential)) {
    throw new RangeError("credential must hold a key class that agrees with its backup-eligible flag");
  }

  if (typeof sig.credential_id !== "string" || sig.credential_id !== credential.credential_id) {
    return refuse("credential_mismatch");
  }

  const read = readBody(body_c14n);
  if (!read.ok) return refuse("bad_body");
  const createdMs = parseUtcSeconds(read.header.created);
  const linkKind = linkKindOf(read.header);
  if (createdMs === null || linkKind === "none") return refuse("bad_body");

  const verified = verifyPasskey(sig, bodyChallenge(body_c14n), party, credential);
  if (!verified.ok) return verified;
  const { counter, backed_up } = verified;
  const keyClass = credential.key_class;
  const judged = effectiveMark(mark, floor);
  const v = counterRule(keyClass, counter, judged, createdMs, linkKind === "anchor", last_modified_ms);
  if (!v.ok) return refuse(v.reason);
  // Only an advance moves this ledger's mark; otherwise it stays this ledger's own, whatever the floor was.
  const next = v.outcome === "advanced" ? v.mark : mark;
  return Object.freeze({
    ok: true,
    counter: v.counter,
    counter_outcome: v.outcome,
    mark: Object.freeze({ last_counter: next.last_counter, last_counter_at: next.last_counter_at }),
    key_class: keyClass,
    backed_up,
  });
}
