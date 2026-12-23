// The offline WDL1 and WDL2 license verifier.
//
// A license is one line of text: WDL1.<payload>.<signature>. The payload is unpadded base64url of a UTF-8 JSON
// object. The signature is unpadded base64url of an Ed25519 signature over the ASCII bytes of "WDL1.<payload>"
// exactly as written. The format belongs to the website, which issues licenses; its reference is
// the license format document in the website repository. This file implements steps 1 to 9 of that reference, in the same
// order, with the same limits and the same failure names, so both verifiers give the same answer for the same input.
// The shared vectors in __fixtures__/wdl1-vectors.v1.json hold the two to that.
// WDL2.<payload>.<signature>.<pq_kid>.<pq_signature> keeps the version-1 payload. Ed25519 signs "WDL2.<payload>"
// and ML-DSA parameter set 87 signs the first four fields. The paired issuer entry is specific to WDL2.
//
// Two things here are stricter than the format text, on purpose, and the website adopts both:
//   - the payload is read with strictjson.ts, so a duplicate key, a byte order mark, trailing data, a lone surrogate
//     or nesting deeper than 16 is "bad_payload";
//   - the signature's scalar S must be below the group order L, checked here as well as inside node:crypto, so one
//     license never has two valid signatures.
//
// The input is attacker-controlled. Nothing in the payload is trusted before the signature verifies. A failure is a
// name only; no part of the input is put into an error, a log line or a metric label.
//
// The verifier is synchronous, reads no clock and makes no network call. The caller passes the instant to judge at:
// the record's LastModified when a license is installed, and now.early when the state is computed (licstate.ts).
//
// This file imports only sibling kernel files. It takes verify, createPublicKey and its UTF-8 encoding and decoding
// from intrinsics.ts, which captured them before any third-party module could run, so patching node:crypto or the
// text globals later changes nothing here. The decoder is fatal and keeps a byte order mark, so strict JSON can
// refuse it.

import { type AwsInstant, civilUtcMs } from "./clock.js";
import {
  INTRINSICS,
  type KeyObject,
  ML_DSA_87_SIGNATURE_BYTES,
  readMlDsa87Spki,
  utf8,
  utf8Strict,
  verifyMlDsa87,
} from "./intrinsics.js";
import { parseStrict } from "./strictjson.js";

const cryptoVerify = INTRINSICS.verify;
const cryptoCreatePublicKey = INTRINSICS.createPublicKey;

export const LICENSE_PREFIX = "WDL1";
export const LICENSE_VERSION = 1;
export const HYBRID_LICENSE_PREFIX = "WDL2";
export const HYBRID_LICENSE_ALG = "Ed25519-MLDSA87";
/** Larger inputs are refused before any parsing, counted in UTF-8 bytes. */
export const MAX_LICENSE_BYTES = 16 * 1024;
/**
 * The longest a license may run, expires_at minus issued_at. With a key's not_after this bounds what a retired key can
 * still sign: nothing it signs is valid after not_after plus this term.
 */
export const MAX_TERM_DAYS = 400;
const MAX_TERM_MS = MAX_TERM_DAYS * 24 * 60 * 60 * 1000;

/** The failure names of the format, in the order the steps can produce them. The shared vector file lists the same. */
export const WDL1_FAILURES = [
  "too_large",
  "malformed",
  "bad_prefix",
  "bad_payload",
  "unsupported_version",
  "unknown_key",
  "key_retired",
  "bad_signature_format",
  "bad_signature",
  "invalid_fields",
  "not_yet_valid",
  "expired",
] as const;
export type Wdl1Failure = (typeof WDL1_FAILURES)[number];

/**
 * Reasons only the product gives. The verifier never returns them: the binding check gives "wrong_hub_account" and
 * boot gives "keys_unusable" when the built-in key list does not parse.
 */
export const PRODUCT_LICENSE_FAILURES = ["wrong_hub_account", "keys_unusable"] as const;
export type ProductLicenseFailure = (typeof PRODUCT_LICENSE_FAILURES)[number];
export type LicenseFailure = Wdl1Failure | ProductLicenseFailure;

type LicenseKeyFields = {
  readonly kid: string;
  /** Unpadded base64url of the raw 32-byte public key. */
  readonly public_key: string;
  /** RFC 3339 UTC, or null. Licenses issued after this time are not trusted under this key. */
  readonly not_after: string | null;
};

type ClassicalIssuer = { readonly alg: "Ed25519" };
type HybridIssuer = {
  readonly alg: typeof HYBRID_LICENSE_ALG;
  readonly pq_kid: string;
  /** Unpadded base64url of the canonical SPKI DER for ML-DSA parameter set 87. */
  readonly pq_public_key: string;
};

/** Each hybrid issuer binds both public keys to one identity and horizon in the release trust file. */
export type LicenseKeyEntry = LicenseKeyFields & (ClassicalIssuer | HybridIssuer);

/** A parsed issuer. A runtime that cannot load the PQ public key keeps its identity with a null key object. */
export type LicenseKey = LicenseKeyFields & {
  readonly notAfterMs: number | null;
  readonly keyObject: KeyObject;
} & (ClassicalIssuer | (HybridIssuer & { readonly pqKeyObject: KeyObject | null }));

export type LicenseKeyListFault =
  | "not_a_list"
  | "not_an_object"
  | "bad_kid"
  | "duplicate_kid"
  | "bad_alg"
  | "bad_public_key"
  | "bad_not_after";

export type LicenseKeyListResult =
  | { readonly ok: true; readonly keys: readonly LicenseKey[] }
  | { readonly ok: false; readonly fault: LicenseKeyListFault; readonly index: number };

/** The one feature that unlocks Defend. Every release carries Defend; only a license naming this turns it on. */
export const DEFEND_FEATURE = "defend";

/**
 * The feature that lets an install publish a Warden Proof (`proof.seal`, `proof.publish`). A license that carries
 * `defend` grants it too (licstate.ts `entitlementsOf`): licenses issued before the feature existed carry
 * `["watch","defend"]`, and every Defend holder may publish with no reissue.
 */
export const PROOF_FEATURE = "proof";

/** Whether a verified license's features unlock Defend. */
export function grantsDefend(payload: Pick<LicensePayload, "features">): boolean {
  return payload.features.includes(DEFEND_FEATURE);
}

export interface LicensePayload {
  readonly v: 1;
  readonly kid: string;
  readonly license_id: string;
  readonly account_id: string;
  readonly licensee: string;
  readonly estate: string;
  readonly hub_account_id: string | null;
  readonly plan: string;
  readonly features: readonly string[];
  readonly issued_at: string;
  readonly not_before: string;
  readonly expires_at: string;
}

/**
 * The verifier's answer. A failure carries the payload only when the signature verified and every field is valid,
 * which is the case for "key_retired", "not_yet_valid" and "expired". Before that point the payload is not trusted
 * and is not returned.
 */
export type LicenseVerifyResult =
  | { readonly ok: true; readonly payload: LicensePayload }
  | { readonly ok: false; readonly reason: Wdl1Failure; readonly payload?: LicensePayload };

const KID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const PQ_KID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const RFC3339_UTC_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HUB_ACCOUNT_RE = /^\d{12}$/;

// ---------------------------------------------------------------------------------------------------------------
// Base64url without padding (RFC 4648 section 5). Strict: padding, whitespace, the standard alphabet's + and /, and
// non-canonical trailing bits are all refused.

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const LOOKUP: ReadonlyMap<string, number> = new Map([...ALPHABET].map((c, i) => [c, i]));

/** Returns null for anything that is not canonical unpadded base64url. */
export function decodeBase64url(text: string): Uint8Array | null {
  if (text.length % 4 === 1) return null;
  const values: number[] = [];
  for (const c of text) {
    const v = LOOKUP.get(c);
    if (v === undefined) return null;
    values.push(v);
  }
  const out = new Uint8Array(Math.floor((values.length * 3) / 4));
  let o = 0;
  let i = 0;
  for (; i + 3 < values.length; i += 4) {
    const n =
      ((values[i] ?? 0) << 18) | ((values[i + 1] ?? 0) << 12) | ((values[i + 2] ?? 0) << 6) | (values[i + 3] ?? 0);
    out[o++] = (n >> 16) & 255;
    out[o++] = (n >> 8) & 255;
    out[o++] = n & 255;
  }
  const rest = values.length - i;
  if (rest === 2) {
    const a = values[i] ?? 0;
    const b = values[i + 1] ?? 0;
    if ((b & 15) !== 0) return null;
    out[o++] = ((a << 2) | (b >> 4)) & 255;
  } else if (rest === 3) {
    const a = values[i] ?? 0;
    const b = values[i + 1] ?? 0;
    const c = values[i + 2] ?? 0;
    if ((c & 3) !== 0) return null;
    out[o++] = ((a << 2) | (b >> 4)) & 255;
    out[o++] = ((b << 4) | (c >> 2)) & 255;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// Fields

/**
 * Parses an RFC 3339 UTC timestamp ("Z" only). Returns epoch milliseconds, or null for anything else.
 *
 * The issuer parses with Date.UTC and refuses a date it rolls over. This reads through the kernel's own calendar
 * (clock.ts civilUtcMs) and gives the same answer for every input: Date.UTC reads years 0 to 99 as 19xx, so the issuer
 * refuses them, and so does this. No Date is named, so code that replaces the Date global cannot move a license's
 * window.
 */
export function parseUtcTimestamp(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const m = RFC3339_UTC_RE.exec(value);
  if (!m) return null;
  const y = Number(m[1]);
  if (y < 100) return null;
  const ms = civilUtcMs(y, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  if (ms === null) return null;
  const frac = m[7] ? Number(`0.${m[7]}`) * 1000 : 0;
  return ms + Math.floor(frac);
}

function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isText(value: unknown, min: number, max: number): value is string {
  return typeof value === "string" && value.length >= min && value.length <= max;
}

/** Checks every payload field once the signature has verified. Unknown fields are ignored. */
export function validatePayload(p: Readonly<Record<string, unknown>>): LicensePayload | null {
  const features = p.features;
  if (
    p.v !== LICENSE_VERSION ||
    typeof p.kid !== "string" ||
    !KID_RE.test(p.kid) ||
    typeof p.license_id !== "string" ||
    !UUID_RE.test(p.license_id) ||
    !isText(p.account_id, 1, 128) ||
    !isText(p.licensee, 1, 200) ||
    !isText(p.estate, 1, 64) ||
    !(p.hub_account_id === null || (typeof p.hub_account_id === "string" && HUB_ACCOUNT_RE.test(p.hub_account_id))) ||
    !isText(p.plan, 1, 64) ||
    !Array.isArray(features) ||
    !features.every((f) => isText(f, 1, 64))
  ) {
    return null;
  }
  const issued = parseUtcTimestamp(p.issued_at);
  const notBefore = parseUtcTimestamp(p.not_before);
  const expires = parseUtcTimestamp(p.expires_at);
  if (issued === null || notBefore === null || expires === null) return null;
  if (expires - issued > MAX_TERM_MS) return null;
  return Object.freeze({
    v: 1,
    kid: p.kid,
    license_id: p.license_id,
    account_id: p.account_id,
    licensee: p.licensee,
    estate: p.estate,
    hub_account_id: p.hub_account_id,
    plan: p.plan,
    features: Object.freeze([...(features as readonly string[])]),
    issued_at: p.issued_at as string,
    not_before: p.not_before as string,
    expires_at: p.expires_at as string,
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Keys

/**
 * Parses a public key list, either an array or {"keys": [...]}, the two shapes the website accepts. A list that does
 * not parse is refused whole. Unknown algorithm labels reserve their key IDs but cannot verify a license.
 */
export function parseLicenseKeys(input: unknown): LicenseKeyListResult {
  const list = Array.isArray(input) ? input : isRecord(input) ? input.keys : undefined;
  if (!Array.isArray(list)) return { ok: false, fault: "not_a_list", index: -1 };
  const seen = new Set<string>();
  const keys: LicenseKey[] = [];
  for (let index = 0; index < list.length; index += 1) {
    const entry: unknown = list[index];
    if (!isRecord(entry)) return { ok: false, fault: "not_an_object", index };
    const { kid, alg, public_key, not_after } = entry;
    if (typeof kid !== "string" || !KID_RE.test(kid)) return { ok: false, fault: "bad_kid", index };
    if (seen.has(kid)) return { ok: false, fault: "duplicate_kid", index };
    seen.add(kid);
    if (typeof alg !== "string" || !/^[A-Za-z0-9][A-Za-z0-9.-]{0,31}$/.test(alg)) {
      return { ok: false, fault: "bad_alg", index };
    }
    if (alg !== "Ed25519" && alg !== HYBRID_LICENSE_ALG) continue;
    const raw = typeof public_key === "string" ? decodeBase64url(public_key) : null;
    if (raw === null || raw.length !== 32 || typeof public_key !== "string") {
      return { ok: false, fault: "bad_public_key", index };
    }
    let notAfterMs: number | null = null;
    if (not_after !== null && not_after !== undefined) {
      notAfterMs = parseUtcTimestamp(not_after);
      if (notAfterMs === null) return { ok: false, fault: "bad_not_after", index };
    }
    let keyObject: KeyObject;
    try {
      keyObject = cryptoCreatePublicKey({ key: { kty: "OKP", crv: "Ed25519", x: public_key }, format: "jwk" });
    } catch {
      return { ok: false, fault: "bad_public_key", index };
    }
    const classical = {
      kid,
      alg,
      public_key,
      not_after: notAfterMs === null ? null : (not_after as string),
      notAfterMs,
      keyObject,
    };
    if (alg === "Ed25519") {
      keys.push(Object.freeze({ ...classical, alg }));
      continue;
    }
    const { pq_kid, pq_public_key } = entry;
    if (typeof pq_kid !== "string" || !PQ_KID_RE.test(pq_kid)) return { ok: false, fault: "bad_kid", index };
    const der = typeof pq_public_key === "string" ? decodeBase64url(pq_public_key) : null;
    const pq = der === null ? null : readMlDsa87Spki(der);
    if (pq === null || typeof pq_public_key !== "string") return { ok: false, fault: "bad_public_key", index };
    keys.push(Object.freeze({ ...classical, alg, pq_kid, pq_public_key, pqKeyObject: pq.key }));
  }
  if (list.length > 0 && keys.length === 0) return { ok: false, fault: "bad_alg", index: 0 };
  return { ok: true, keys: Object.freeze(keys) };
}

/** A change of either public key or its identifier changes the issuer. */
export function sameLicenseKey(a: LicenseKey, b: LicenseKey): boolean {
  if (a.kid !== b.kid || a.alg !== b.alg || a.public_key !== b.public_key) return false;
  return a.alg === "Ed25519" || (b.alg === a.alg && a.pq_kid === b.pq_kid && a.pq_public_key === b.pq_public_key);
}

/** A key can be used across releases only if both trust it. Use the earlier horizon. */
export function meetLicenseKeys(own: readonly LicenseKey[], adopted: readonly LicenseKey[]): LicenseKeyEntry[] {
  const keys: LicenseKeyEntry[] = [];
  for (const k of own) {
    const a = adopted.find((x) => sameLicenseKey(k, x));
    if (a === undefined) continue;
    const not_after = (k.notAfterMs ?? Infinity) <= (a.notAfterMs ?? Infinity) ? k.not_after : a.not_after;
    const entry = { kid: k.kid, alg: k.alg, public_key: k.public_key, not_after };
    keys.push(
      k.alg === "Ed25519"
        ? { ...entry, alg: k.alg }
        : { ...entry, alg: k.alg, pq_kid: k.pq_kid, pq_public_key: k.pq_public_key },
    );
  }
  return keys;
}

/** Keep the legacy fallback for a ledger whose adopted trust data is unavailable. */
export function classicalLicenseKeys(list: LicenseKeyListResult): LicenseKeyListResult {
  if (!list.ok || list.keys.every((k) => k.alg === "Ed25519")) return list;
  return Object.freeze({ ok: true, keys: Object.freeze(list.keys.filter((k) => k.alg === "Ed25519")) });
}

// ---------------------------------------------------------------------------------------------------------------
// Signature

// The order of the Ed25519 group, L = 2^252 + 27742317777372353535851937790883648493, as 32 little-endian bytes.
const GROUP_ORDER_LE: readonly number[] = Object.freeze([
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
]);

/**
 * True when the scalar S, the last 32 bytes of a 64-byte signature read little-endian, is below L. S + L verifies the
 * same equation as S, so without this one license would have a second valid signature.
 */
export function signatureScalarIsCanonical(signature: Uint8Array): boolean {
  if (signature.length !== 64) return false;
  for (let i = 31; i >= 0; i -= 1) {
    const s = signature[32 + i] ?? 0;
    const l = GROUP_ORDER_LE[i] ?? 0;
    if (s < l) return true;
    if (s > l) return false;
  }
  return false;
}

function signatureVerifies(data: Uint8Array, key: KeyObject, signature: Uint8Array): boolean {
  if (!signatureScalarIsCanonical(signature)) return false;
  try {
    return cryptoVerify(null, data, key, signature) === true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// The verifier

/**
 * Removes the whitespace a license file may carry at either end: space, tab, CR and LF, nothing else. A byte order
 * mark or a no-break space stays, and the file then fails.
 */
export function trimLicenseText(text: string): string {
  return text.replace(/^[\t\n\r ]+|[\t\n\r ]+$/g, "");
}

/** Size in UTF-8 bytes, without encoding a string that is plainly too large. */
function utf8Length(text: string, limit: number): number {
  // UTF-8 never takes fewer bytes than UTF-16 code units, so a string longer than the limit is too large already.
  if (text.length > limit) return text.length;
  return utf8(text).length;
}

function fail(reason: Wdl1Failure, payload?: LicensePayload): LicenseVerifyResult {
  return payload ? { ok: false, reason, payload } : { ok: false, reason };
}

/**
 * Verifies a license against a parsed key list at the instant `atMs`, offline. The instant is an AwsInstant: a record's
 * S3 LastModified or the early reading of a Now (clock.ts), never a plain clock reading, so a node clock forged forward
 * cannot expire a good license (attack IN-A3).
 *
 * Order, stopping at the first failure: clock, size, shape, prefix, payload and signature decoding, version, key
 * lookup, signature, fields with the term, key retirement, validity window.
 *
 * Throws RangeError when `atMs` is not a finite number: a broken clock never passes a license.
 */
export function verifyLicense(text: string, keys: readonly LicenseKey[], atMs: AwsInstant): LicenseVerifyResult {
  // Step 1: the clock.
  if (typeof atMs !== "number" || !Number.isFinite(atMs)) throw new RangeError("verifyLicense: invalid clock");

  // Step 2: size, trim and envelope shape. Keep WDL1's shape-before-prefix failure order.
  if (utf8Length(text, MAX_LICENSE_BYTES) > MAX_LICENSE_BYTES) return fail("too_large");
  const parts = trimLicenseText(text).split(".");
  const [prefix, body, sig, pqKid, pqSig] = parts as [string, string, string, string?, string?];
  if (parts.length === 3 && prefix !== LICENSE_PREFIX) return fail("bad_prefix");
  const hybrid = prefix === HYBRID_LICENSE_PREFIX;
  if (parts.length !== (hybrid ? 5 : 3) || (hybrid && (!body || !sig || !pqKid || !pqSig))) return fail("malformed");

  // Step 4: decode the payload and the signature; the payload is a JSON object with v equal to 1.
  const bodyBytes = decodeBase64url(body);
  const sigBytes = decodeBase64url(sig);
  if (bodyBytes === null || body.length === 0) return fail("bad_payload");
  if (sigBytes === null || sigBytes.length !== 64) return fail("bad_signature_format");
  let json: string;
  try {
    json = utf8Strict(bodyBytes);
  } catch {
    return fail("bad_payload");
  }
  const parsed = parseStrict(json);
  if (!parsed.ok || !isRecord(parsed.value)) return fail("bad_payload");
  const decoded: Readonly<Record<string, unknown>> = parsed.value;
  if (decoded.v !== LICENSE_VERSION) return fail("unsupported_version");

  // Step 5: the key.
  const key = keys.find((k) => k.kid === decoded.kid);
  if (!key || (key.alg === HYBRID_LICENSE_ALG) !== hybrid) return fail("unknown_key");
  if (key.alg === HYBRID_LICENSE_ALG && pqKid !== key.pq_kid) return fail("unknown_key");

  // Step 6: Ed25519 signs the ASCII format prefix and payload, exactly as written.
  if (!signatureVerifies(utf8(`${prefix}.${body}`), key.keyObject, sigBytes)) {
    return fail("bad_signature");
  }
  if (key.alg === HYBRID_LICENSE_ALG) {
    if (key.pqKeyObject === null) return fail("unknown_key");
    const signature = decodeBase64url(pqSig ?? "");
    if (signature === null || signature.length !== ML_DSA_87_SIGNATURE_BYTES) return fail("bad_signature_format");
    const message = utf8(`${HYBRID_LICENSE_PREFIX}.${body}.${sig}.${pqKid}`);
    if (!verifyMlDsa87(message, key.pqKeyObject, signature)) return fail("bad_signature");
  }

  // Step 7: every field, and the term.
  const payload = validatePayload(decoded);
  if (!payload) return fail("invalid_fields");

  // Step 8: a retired key covers only licenses issued at or before its not_after.
  if (key.notAfterMs !== null) {
    const issued = parseUtcTimestamp(payload.issued_at);
    if (issued === null || issued > key.notAfterMs) return fail("key_retired", payload);
  }

  // Step 9: not_before <= at < expires_at.
  const notBefore = parseUtcTimestamp(payload.not_before) ?? Number.POSITIVE_INFINITY;
  const expiresAt = parseUtcTimestamp(payload.expires_at) ?? Number.NEGATIVE_INFINITY;
  if (atMs < notBefore) return fail("not_yet_valid", payload);
  if (atMs >= expiresAt) return fail("expired", payload);
  return { ok: true, payload };
}
