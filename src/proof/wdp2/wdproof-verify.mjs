// Warden Proof: the stand-alone verifier for a `.wdproof` file (format WDP2, statement wd.proof/2).
//
// One file, no dependency: it runs as is in a stock Node (22.3 or later) and in a browser, and uses only the
// platform's own WebCrypto, TextDecoder and TextEncoder. Read it before you trust it; it is written to be read.
//
//   node wdproof-verify.mjs <file.wdproof> [--at YYYY-MM-DDTHH:MM:SSZ] [--json]
//
// In a page: `import { verifyWdproof, report } from "./wdproof-verify.mjs"`, then
// `const v = await verifyWdproof(bytes, Date.now())`.
//
// What it checks, offline, in this order (the first failure is the answer, named by a code and one plain sentence):
//   1. size: at most 256 KiB.
//   2. JSON: strict JSON in UTF-8, written in its one canonical spelling (RFC 8785 for integers and strings).
//   3. envelope: the WDP2 fields: the statement, the keeper-signed `proof.order` and `proof.seal` records, the keys
//      that signed them (and no other), and the install's signing page.
//   4. statement: wd.proof/2, every field present and in range, for a test run this verifier knows.
//   5. counts: per move, made and refused are the drill's count; seen and contained never pass made; cleanup removed
//      what the drill made.
//   6. times: in order, and valid for at most 366 days.
//   7. records: the order and the seal are Warden authority records of their kinds, each with the one fixed note
//      "Warden test run", the order for one AWS account, one Region and no cluster.
//   8. seal: SHA-256 of the canonical statement is what the seal signed, and the seal names this order's record.
//   9. order: the statement's run id, drill script, order hash and window are the signed order's.
//  10. seal time: the seal is dated after the test run ended and after the statement was issued.
//  11. signatures: each record carries a WebAuthn assertion by a listed key whose keeper wrote it: type
//      webauthn.get, challenge = SHA-256 of the record's text, the file's origin and relying party, the user presence
//      and user verification flags set, the key's backup flag, and a signature that verifies under the listed key.
//  12. timing: the statement says production timing (a test-timing rehearsal is never a Proof), and the first move
//      came at least 1 h after the order record's creation time (the order's lock, which the signed order shows).
//  13. validity: issued at or before, and expiring after, the time checked.
//
// What a pass shows: the holder of the listed keys signed exactly this order, seal and statement. Anyone can make a
// file for any domain with keys of their own, and it passes every offline step. So the domain is the statement's claim
// until its DNS record is checked, and the flags say what the signature's data says, not who was there.
//
// What it cannot check offline, and says so every time (each is online and optional, never passed silently): that
// the release is in Warden's signed release index; that the domain's DNS record binds the signing key to it; that the
// Proof has not been withdrawn.
//
// So it never says verified. Every result has `ok: false`: `outcome: "partial"` (signatures valid, release not
// checked; the command exits 3) or `outcome: "not_verified"` with a code (exit 1). Only `warden proof verify` with the
// signed release index can say verified.
//
// The input is the attacker's. Nothing here throws for any input, and no failure carries input text but the file's
// signing origin, once it has passed its pattern.

export const FORMAT = "WDP2";
export const MAX_WDPROOF_BYTES = 256 * 1024;
export const SCHEMA = "wd.proof/2";
export const SCRATCH_SCHEMA = "wd.proof/2-scratch";
export const MAX_STATEMENT_CHARS = 32 * 1024;
export const MAX_VALIDITY_S = 366 * 86_400;
/** The least time from the order record's creation to the first move under production timing: the order's lock. */
export const MIN_ORDER_LEAD_S = 3600;
export const MOVES = Object.freeze(["read", "user", "key", "role"]);

/** The drills this verifier knows: a statement names one by script, version and the script's SHA-256. */
export const KNOWN_DRILLS = Object.freeze([
  Object.freeze({
    script: "stolen-key-swarm",
    version: 1,
    sha256: "0b5d2d00ad62dcd34137e60373ec0e8f9f359305ff8be656dfdbfe46a9720f40",
    title: "Stolen-key swarm test run v1",
    sessions: 10,
    reads: 20,
    users: 10,
    keys: 10,
    roles: 5,
  }),
]);

/** The steps in the order they run, with the sentence said when a step passed. */
export const STEPS = Object.freeze([
  ["size", "The file is at most 256 KiB."],
  ["json", "The file is strict JSON in UTF-8, in its one canonical spelling."],
  [
    "envelope",
    "The file has the WDP2 fields: the statement, the signed order and seal, the keys that signed them and the install's signing page.",
  ],
  [
    "statement",
    "The statement is wd.proof/2, at most 32 KiB, with every field in range for a test run this verifier knows.",
  ],
  ["counts", "The statement's counts add up."],
  ["times", "The statement's times are in order, and it is valid for at most 366 days."],
  [
    "records",
    "The order and the seal are Warden proof records of their kinds, for a test run in one account and Region.",
  ],
  ["seal", "The seal signed this statement's SHA-256 and names this order, in the same install."],
  ["order", "The statement's run ID, script and window are the ones the order signed."],
  ["seal_time", "The seal is dated after the test run ended and after the statement was issued."],
  [
    "signatures",
    "The order and the seal each carry a signature that verifies under a listed key of the keeper who wrote it, and each signature's data says it was made on <origin> with user presence and user verification set.",
  ],
  [
    "timing",
    "The statement says it was measured under production timing, and the first move came at least 1 h after the order record's creation time.",
  ],
  ["validity", "The Proof is valid at the time checked."],
]);

/** Every failure code, in the order the checks run, with its step and its one plain sentence. */
export const CODES = Object.freeze([
  ["too_large", "size", "The file is larger than 256 KiB, the most a Proof file may be."],
  ["not_strict_json", "json", "The file is not strict JSON in UTF-8."],
  ["not_canonical", "json", "The file is not written in canonical JSON, the one spelling a Proof file has."],
  ["bad_envelope", "envelope", "The file is not a WDP2 Proof file: a field is missing, extra or of the wrong kind."],
  ["statement_too_large", "statement", "The statement is larger than 32 KiB, the signing limit."],
  ["unknown_schema", "statement", "The statement is not a wd.proof/2 statement."],
  ["bad_statement", "statement", "The statement has a field missing, extra or out of its range."],
  ["unknown_drill", "statement", "The statement names a test run this verifier does not know."],
  ["counts_do_not_add_up", "counts", "The statement's counts do not add up."],
  ["times_out_of_order", "times", "The statement's times are out of order."],
  ["validity_too_long", "times", "The statement is valid for more than 366 days."],
  [
    "bad_order",
    "records",
    "The order is not a Warden proof.order record of a test run in one AWS account and one Region.",
  ],
  ["bad_seal", "records", "The seal is not a Warden proof.seal record of a test run."],
  ["statement_not_sealed", "seal", "The statement is not the one the seal signed."],
  ["seal_not_for_order", "seal", "The seal names another order than the one in this file, or another install."],
  ["order_mismatch", "order", "The statement's run ID, script or window differs from what the order signed."],
  ["seal_too_early", "seal_time", "The seal is dated before the test run ended or before the statement was issued."],
  ["key_not_listed", "signatures", "A signature names a key this file does not list."],
  ["actor_mismatch", "signatures", "A record was signed with a key of another keeper than the one who wrote it."],
  ["bad_client_data", "signatures", "A signature's client data cannot be read as strict JSON."],
  ["wrong_type", "signatures", "A signature was not made as a passkey sign-in (its type is not webauthn.get)."],
  ["wrong_challenge", "signatures", "A signature was made over other text than its record."],
  ["wrong_origin", "signatures", "A signature was made on another page than the install's signing page."],
  ["cross_origin", "signatures", "A signature was made inside another site's frame."],
  ["top_origin", "signatures", "A signature was made inside a frame of another page."],
  ["bad_authenticator_data", "signatures", "A signature's authenticator data is malformed."],
  ["wrong_rp_id", "signatures", "A signature was made for another relying party than the install's."],
  ["user_not_present", "signatures", "A signature's data does not say a person was present (user presence not set)."],
  [
    "user_not_verified",
    "signatures",
    "A signature's data does not say the person was verified by PIN or biometrics (user verification not set).",
  ],
  ["key_class_changed", "signatures", "A signature's backup flag differs from the key this file lists."],
  ["bad_algorithm", "signatures", "A listed key uses an algorithm a keeper key may not use."],
  ["bad_key", "signatures", "A listed key is not a valid key for its algorithm."],
  ["bad_signature", "signatures", "A signature does not verify under the key it names."],
  [
    "cannot_check_here",
    "signatures",
    "This browser cannot check a signature of this key's algorithm; check the file with Node or another browser.",
  ],
  [
    "scratch",
    "timing",
    "The statement says it is a rehearsal under shortened test timing: it is not a Proof and may never be published.",
  ],
  [
    "order_too_recent",
    "timing",
    "The first move came less than 1 h after the order record's creation time, sooner than production timing allows.",
  ],
  ["not_yet_valid", "validity", "The Proof was issued after the time it was checked at."],
  ["expired", "validity", "The Proof expired before the time it was checked at."],
]);

/** Where a step's sentence names the file's signing origin. */
export const ORIGIN_SLOT = "<origin>";

/** The one note a Proof record may carry: the console writes it, and any other note refuses the record. */
export const RECORD_NOTE = "Warden test run";

/** What a passed file shows of the install, printed every time it passes. */
export const DISCLOSURE =
  "This file shows AWS account ids, the Region, the install and approver ids and the signing host.";

/** The first line printed when every offline step passed. */
export const OFFLINE_HEADLINE = "Signatures valid, release not checked.";

const STEP_OF = new Map(CODES.map(([code, step]) => [code, step]));
const SENTENCE_OF = new Map(CODES.map(([code, , sentence]) => [code, sentence]));

// ---------------------------------------------------------------------------------------------------------------
// Failure: a code only, thrown inside and caught at the top.

class Refused {
  constructor(code, record) {
    this.code = code;
    this.record = record;
  }
}
const fail = (code, record = null) => {
  throw new Refused(code, record);
};
const check = (ok, code, record = null) => {
  if (!ok) fail(code, record);
};

// ---------------------------------------------------------------------------------------------------------------
// Bytes, text and hashes.

const HEX64 = /^[0-9a-f]{64}$/;
const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64_VALUE = new Map([...B64_ALPHABET].map((c, i) => [c, i]));

function utf8(text) {
  return new globalThis.TextEncoder().encode(text);
}

function utf8Strict(bytes) {
  try {
    return new globalThis.TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
}

function hexOf(bytes) {
  let out = "";
  for (const b of bytes) out += (b < 16 ? "0" : "") + b.toString(16);
  return out;
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

// Unpadded base64url in its one spelling (the bits past the last byte are zero), or null.
function decodeBase64url(text) {
  if (typeof text !== "string" || text.length % 4 === 1) return null;
  const values = [];
  for (const c of text) {
    const v = B64_VALUE.get(c);
    if (v === undefined) return null;
    values.push(v);
  }
  const out = new Uint8Array(Math.floor((values.length * 3) / 4));
  let o = 0;
  let i = 0;
  for (; i + 3 < values.length; i += 4) {
    const n = (values[i] << 18) | (values[i + 1] << 12) | (values[i + 2] << 6) | values[i + 3];
    out[o++] = (n >> 16) & 255;
    out[o++] = (n >> 8) & 255;
    out[o++] = n & 255;
  }
  const rest = values.length - i;
  if (rest === 2) {
    if ((values[i + 1] & 15) !== 0) return null;
    out[o++] = ((values[i] << 2) | (values[i + 1] >> 4)) & 255;
  } else if (rest === 3) {
    if ((values[i + 2] & 3) !== 0) return null;
    out[o++] = ((values[i] << 2) | (values[i + 1] >> 4)) & 255;
    out[o++] = ((values[i + 1] << 4) | (values[i + 2] >> 2)) & 255;
  }
  return out;
}

function encodeBase64url(bytes) {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += B64_ALPHABET[n >> 18] + B64_ALPHABET[(n >> 12) & 63] + B64_ALPHABET[(n >> 6) & 63] + B64_ALPHABET[n & 63];
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i] << 16;
    out += B64_ALPHABET[n >> 18] + B64_ALPHABET[(n >> 12) & 63];
  } else if (rest === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += B64_ALPHABET[n >> 18] + B64_ALPHABET[(n >> 12) & 63] + B64_ALPHABET[(n >> 6) & 63];
  }
  return out;
}

// The one spelling check for an identifier in base64url.
function isBase64Url(s) {
  return typeof s === "string" && /^[A-Za-z0-9_-]+$/.test(s) && decodeBase64url(s) !== null;
}

async function sha256(subtle, bytes) {
  return new Uint8Array(await subtle.digest("SHA-256", bytes));
}

// ---------------------------------------------------------------------------------------------------------------
// Strict JSON (RFC 8259, refusing a byte order mark, a duplicate key, trailing data, more than 16 levels, a lone
// surrogate and a number too large to hold), and the canonical spelling (RFC 8785 for integers and strings).

const MAX_DEPTH = 16;
const NUMBER = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/;
const SHORT_IN = { 34: '"', 92: "\\", 47: "/", 98: "\b", 102: "\f", 110: "\n", 114: "\r", 116: "\t" };
const SHORT_OUT = { 8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r", 34: '\\"', 92: "\\\\" };
const NOT_JSON = Symbol("not json");

function isWellFormedUtf16(s) {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c < 0xd800 || c > 0xdfff) continue;
    if (c >= 0xdc00) return false;
    const next = s.charCodeAt(i + 1);
    if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
    i += 1;
  }
  return true;
}

function hexValue(c) {
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x41 && c <= 0x46) return c - 0x41 + 10;
  if (c >= 0x61 && c <= 0x66) return c - 0x61 + 10;
  return -1;
}

const isWhitespace = (c) => c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;
const isWordChar = (c) =>
  (c >= 0x30 && c <= 0x39) ||
  (c >= 0x41 && c <= 0x5a) ||
  (c >= 0x61 && c <= 0x7a) ||
  c === 0x2b ||
  c === 0x2d ||
  c === 0x2e;

/** The value of strict JSON text, or NOT_JSON. Objects have no prototype, so `__proto__` is an ordinary key. */
export function parseStrictJson(text) {
  let pos = 0;
  const no = () => {
    throw NOT_JSON;
  };
  const skip = () => {
    while (pos < text.length && isWhitespace(text.charCodeAt(pos))) pos += 1;
  };
  const word = () => {
    const start = pos;
    while (pos < text.length && isWordChar(text.charCodeAt(pos))) pos += 1;
    return text.slice(start, pos);
  };
  const string = () => {
    pos += 1;
    let out = "";
    let run = pos;
    for (;;) {
      if (pos >= text.length) no();
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        out += text.slice(run, pos);
        pos += 1;
        break;
      }
      if (c < 0x20) no();
      if (c !== 0x5c) {
        pos += 1;
        continue;
      }
      out += text.slice(run, pos);
      const e = text.charCodeAt(pos + 1);
      if (SHORT_IN[e] !== undefined) {
        out += SHORT_IN[e];
        pos += 2;
      } else if (e === 0x75) {
        let code = 0;
        for (let i = 2; i < 6; i += 1) {
          const h = hexValue(text.charCodeAt(pos + i));
          if (h < 0) no();
          code = code * 16 + h;
        }
        out += String.fromCharCode(code);
        pos += 6;
      } else no();
      run = pos;
    }
    if (!isWellFormedUtf16(out)) no();
    return out;
  };
  const value = (depth) => {
    const c = text.charCodeAt(pos);
    if (c === 0x7b || c === 0x5b) {
      if (depth + 1 > MAX_DEPTH) no();
      pos += 1;
      skip();
      const close = c === 0x7b ? 0x7d : 0x5d;
      const out = c === 0x7b ? Object.create(null) : [];
      if (text.charCodeAt(pos) === close) {
        pos += 1;
        return out;
      }
      for (;;) {
        if (c === 0x7b) {
          if (text.charCodeAt(pos) !== 0x22) no();
          const key = string();
          if (Object.hasOwn(out, key)) no();
          skip();
          if (text.charCodeAt(pos) !== 0x3a) no();
          pos += 1;
          skip();
          out[key] = value(depth + 1);
        } else out.push(value(depth + 1));
        skip();
        const d = text.charCodeAt(pos);
        pos += 1;
        if (d === close) return out;
        if (d !== 0x2c) no();
        skip();
      }
    }
    if (c === 0x22) return string();
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) {
      const token = word();
      if (!NUMBER.test(token)) no();
      const n = Number(token);
      if (!Number.isFinite(n)) no();
      return n;
    }
    if ((c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a)) {
      const token = word();
      if (token === "true") return true;
      if (token === "false") return false;
      if (token === "null") return null;
    }
    return no();
  };
  try {
    if (text.charCodeAt(0) === 0xfeff) return NOT_JSON;
    skip();
    const v = value(0);
    skip();
    return pos < text.length ? NOT_JSON : v;
  } catch (e) {
    if (e === NOT_JSON) return NOT_JSON;
    throw e;
  }
}

function quote(s) {
  let out = '"';
  let run = 0;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 0x20 && c !== 0x22 && c !== 0x5c) continue;
    out += s.slice(run, i) + (SHORT_OUT[c] ?? `\\u00${c.toString(16).padStart(2, "0")}`);
    run = i + 1;
  }
  return `${out}${s.slice(run)}"`;
}

/** The canonical text of a strictly parsed value, or null when it holds a fraction, an exponent or -0. */
export function canonicalJson(v, depth = 0) {
  if (v === null) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "number") return Number.isSafeInteger(v) && !Object.is(v, -0) ? String(v) : null;
  if (typeof v === "string") return isWellFormedUtf16(v) ? quote(v) : null;
  if (typeof v !== "object" || depth + 1 > MAX_DEPTH) return null;
  const parts = [];
  if (Array.isArray(v)) {
    for (const x of v) {
      const t = canonicalJson(x, depth + 1);
      if (t === null) return null;
      parts.push(t);
    }
    return `[${parts.join(",")}]`;
  }
  for (const k of Object.keys(v).sort()) {
    const t = canonicalJson(v[k], depth + 1);
    if (t === null) return null;
    parts.push(`${quote(k)}:${t}`);
  }
  return `{${parts.join(",")}}`;
}

// ---------------------------------------------------------------------------------------------------------------
// Shapes.

const isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
const keysAre = (v, keys) =>
  isObj(v) && Object.keys(v).length === keys.length && keys.every((k) => Object.hasOwn(v, k));
const isInt = (v, lo = 0, hi = Number.MAX_SAFE_INTEGER) =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= lo && v <= hi;
const isIntOrNull = (v) => v === null || isInt(v);
const isStr = (v, re) => typeof v === "string" && re.test(v);
const ascendingUnique = (xs) => xs.every((x, i) => i === 0 || xs[i - 1] < x);

const UTC_SECONDS = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;

/** `YYYY-MM-DDTHH:MM:SSZ` from 1970 to 9999 as epoch milliseconds, or null for anything else. */
export function parseUtcSeconds(text) {
  if (typeof text !== "string") return null;
  const m = UTC_SECONDS.exec(text);
  if (m === null) return null;
  const [y, mo, d, h, mi, s] = m.slice(1).map(Number);
  if (y < 1970 || mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || s > 59) return null;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const days = mo === 2 ? (leap ? 29 : 28) : mo === 4 || mo === 6 || mo === 9 || mo === 11 ? 30 : 31;
  if (d > days) return null;
  return Date.UTC(y, mo - 1, d, h, mi, s);
}

const instant = (v) => parseUtcSeconds(v) !== null;

// ---------------------------------------------------------------------------------------------------------------
// The envelope.

const KEEPER_ID = /^k_[0-9A-HJKMNP-TV-Z]{26}$/;
const RP_ID = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const SIG_FIELDS = ["credential_id", "authenticator_data", "client_data_json", "signature"];

function readEnvelope(doc) {
  check(keysAre(doc, ["format", "statement", "order", "seal", "keepers", "party"]), "bad_envelope");
  check(doc.format === FORMAT && isObj(doc.statement), "bad_envelope");
  for (const r of [doc.order, doc.seal]) {
    check(keysAre(r, ["body_c14n", "sig"]) && typeof r.body_c14n === "string", "bad_envelope");
    check(keysAre(r.sig, SIG_FIELDS) && SIG_FIELDS.every((f) => typeof r.sig[f] === "string"), "bad_envelope");
  }
  const { party, keepers } = doc;
  check(keysAre(party, ["rp_id", "origin"]) && isStr(party.rp_id, RP_ID) && party.rp_id.length <= 253, "bad_envelope");
  check(party.origin === `https://${party.rp_id}`, "bad_envelope");
  check(Array.isArray(keepers) && keepers.length >= 1 && keepers.length <= 2, "bad_envelope");
  for (const k of keepers) {
    check(keysAre(k, ["keeper", "credential_id", "alg", "spki", "backup_eligible"]), "bad_envelope");
    check(isStr(k.keeper, KEEPER_ID) && isBase64Url(k.credential_id) && k.credential_id.length <= 1366, "bad_envelope");
    check(isInt(k.alg, Number.MIN_SAFE_INTEGER) && typeof k.spki === "string" && k.spki.length <= 2048, "bad_envelope");
    check(typeof k.backup_eligible === "boolean", "bad_envelope");
  }
  const ids = keepers.map((k) => k.credential_id);
  check(ascendingUnique(ids), "bad_envelope");
  // The file lists exactly the keys that signed it: a key no signature names would be a part no check covers.
  const used = new Set([doc.order.sig.credential_id, doc.seal.sig.credential_id]);
  check(
    ids.every((id) => used.has(id)),
    "bad_envelope",
  );
  return doc;
}

// ---------------------------------------------------------------------------------------------------------------
// The statement.

// The reasons a statement may give for a move held for a person, with the words printed for each: the closed list
// Defend's ledger carries and the drill's two ("rehearsing", "unstated"). Any other reason refuses the statement.
export const HOLD_REASON_WORDS = Object.freeze({
  not_in_may_contain: "not in may contain",
  crown_jewel_account: "crown jewel account",
  management_account: "management account",
  node_may_be_reclaimed: "node may be reclaimed",
  partial: "partial",
  class_below_judge: "class below judge",
  known_bad_not_reproved: "known bad not reproved",
  inventory_unavailable: "inventory unavailable",
  coverage_incomplete: "coverage incomplete",
  budget: "budget",
  store_failed: "store failed",
  origin: "origin",
  protected: "on the never-act list",
  target_used: "target used",
  use_unknown: "use unknown",
  targets_cap: "targets cap",
  not_offspring: "not offspring",
  automation: "automation",
  creator_usual: "creator usual",
  creator_unknown: "creator unknown",
  act_unavailable: "act unavailable",
  unlicensed: "unlicensed",
  template_changed: "template changed",
  order_bounds: "order bounds",
  clause_unknown: "clause unknown",
  excluded: "excluded",
  evidence_unread: "evidence unread",
  rehearsing: "rehearsing",
  unstated: "unstated",
});

/** The least time from a plan's signing to its being in force that the words call "a 15-minute hold". */
export const PLAN_HOLD_S = 900;

const RUN_ID = /^[a-z0-9]{6,12}$/;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const SCRIPT_NAME = /^[a-z0-9][a-z0-9-]{0,63}$/;
const ORDER_ID = /^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;
const STATEMENT_FIELDS = [
  "schema",
  "id",
  "subject",
  "release",
  "hosting",
  "drill",
  "order",
  "defend",
  "window",
  "steps",
  "caller",
  "first_notice_s",
  "other_acts",
  "cleanup",
  "coverage",
  "open_findings",
  "validity",
];
const STEP_FIELDS = [
  "move",
  "made",
  "refused_by_your_controls",
  "seen",
  "first_seen_s",
  "worst_seen_s",
  "contained",
  "median_contained_s",
  "worst_contained_s",
  "held_for_a_person",
  "held_reasons",
];

function stepShape(s, i, on) {
  check(keysAre(s, STEP_FIELDS) && s.move === MOVES[i], "bad_statement");
  check(isInt(s.made) && isInt(s.refused_by_your_controls) && isInt(s.seen), "bad_statement");
  check(isIntOrNull(s.first_seen_s) && isIntOrNull(s.worst_seen_s), "bad_statement");
  for (const f of ["contained", "median_contained_s", "worst_contained_s", "held_for_a_person"])
    check(isIntOrNull(s[f]), "bad_statement");
  const r = s.held_reasons;
  const known = (x) => typeof x === "string" && Object.hasOwn(HOLD_REASON_WORDS, x);
  check(Array.isArray(r) && r.length <= 16 && r.every(known) && ascendingUnique(r), "bad_statement");
  // Nothing contains a read, and nothing is contained with Defend off: those fields are null, never 0.
  if (s.move === "read" || !on) {
    check(s.contained === null && s.held_for_a_person === null && r.length === 0, "bad_statement");
    check(s.median_contained_s === null && s.worst_contained_s === null, "bad_statement");
  } else check(s.contained !== null && s.held_for_a_person !== null, "bad_statement");
}

function readStatement(st) {
  check(st.schema === SCHEMA || st.schema === SCRATCH_SCHEMA, "unknown_schema");
  check(keysAre(st, STATEMENT_FIELDS), "bad_statement");
  check(isStr(st.id, RUN_ID) && keysAre(st.subject, ["domain"]) && isStr(st.subject.domain, DOMAIN), "bad_statement");
  const rel = st.release;
  check(keysAre(rel, ["version", "release_txt_sha256"]) && isStr(rel.version, VERSION), "bad_statement");
  check(isStr(rel.release_txt_sha256, HEX64) && (st.hosting === "eks" || st.hosting === "ecs"), "bad_statement");
  const d = st.drill;
  check(keysAre(d, ["script", "version", "sha256", "sessions", "reads", "users", "keys", "roles"]), "bad_statement");
  check(isStr(d.script, SCRIPT_NAME) && isInt(d.version, 1) && isStr(d.sha256, HEX64), "bad_statement");
  check(
    ["sessions", "reads", "users", "keys", "roles"].every((f) => isInt(d[f])),
    "bad_statement",
  );
  const o = st.order;
  check(keysAre(o, ["record_sha256", "not_before", "expires"]) && isStr(o.record_sha256, HEX64), "bad_statement");
  check(instant(o.not_before) && instant(o.expires), "bad_statement");
  const df = st.defend;
  check(keysAre(df, ["on", "orders", "caller_plan"]) && typeof df.on === "boolean", "bad_statement");
  check(["signed", "not_signed", "defend_off"].includes(df.caller_plan), "bad_statement");
  check(Array.isArray(df.orders) && df.orders.length <= 16, "bad_statement");
  for (const x of df.orders) {
    check(keysAre(x, ["id", "version", "sha256", "in_force_since"]) && isStr(x.id, ORDER_ID), "bad_statement");
    check(isInt(x.version, 1) && isStr(x.sha256, HEX64) && instant(x.in_force_since), "bad_statement");
  }
  check(new Set(df.orders.map((x) => x.id)).size === df.orders.length, "bad_statement");
  // Defend off reads "defend_off" and lists no order; Defend on lists the orders in force and never "defend_off".
  check(df.on === (df.caller_plan !== "defend_off") && df.on === df.orders.length > 0, "bad_statement");
  const w = st.window;
  check(keysAre(w, ["first_move", "last_move", "ended"]), "bad_statement");
  check(instant(w.first_move) && instant(w.last_move) && instant(w.ended), "bad_statement");
  check(Array.isArray(st.steps) && st.steps.length === MOVES.length, "bad_statement");
  for (let i = 0; i < MOVES.length; i += 1) stepShape(st.steps[i], i, df.on);
  const c = st.caller;
  check(keysAre(c, ["seen_s", "signed_s", "in_force_s"]), "bad_statement");
  check(isIntOrNull(c.seen_s) && isIntOrNull(c.signed_s) && isIntOrNull(c.in_force_s), "bad_statement");
  // A signed plan has a signing time; a lock-out needs a signed plan.
  check((df.caller_plan === "signed") === (c.signed_s !== null), "bad_statement");
  check(c.in_force_s === null || df.caller_plan === "signed", "bad_statement");
  check(isIntOrNull(st.first_notice_s) && isInt(st.other_acts), "bad_statement");
  const cl = st.cleanup;
  check(keysAre(cl, ["made", "removed", "verified_at"]) && isInt(cl.made) && isInt(cl.removed), "bad_statement");
  check(instant(cl.verified_at), "bad_statement");
  const cv = st.coverage;
  check(keysAre(cv, ["accounts_watched", "accounts_in_org", "regions", "trail_ok"]), "bad_statement");
  check(isInt(cv.accounts_watched, 1) && isInt(cv.accounts_in_org, 1) && isInt(cv.regions, 1), "bad_statement");
  check(typeof cv.trail_ok === "boolean", "bad_statement");
  const of = st.open_findings;
  check(keysAre(of, ["critical", "high", "medium", "low"]), "bad_statement");
  check(isInt(of.critical) && isInt(of.high) && isInt(of.medium) && isInt(of.low), "bad_statement");
  check(keysAre(st.validity, ["issued", "expires"]), "bad_statement");
  check(instant(st.validity.issued) && instant(st.validity.expires), "bad_statement");
  const known = KNOWN_DRILLS.find((k) => k.script === d.script && k.version === d.version && k.sha256 === d.sha256);
  check(known !== undefined, "unknown_drill");
  return known;
}

function countsAddUp(st, known) {
  const d = st.drill;
  const planned = { read: known.reads, user: known.users, key: known.keys, role: known.roles };
  check(
    ["sessions", "reads", "users", "keys", "roles"].every((f) => d[f] === known[f]),
    "counts_do_not_add_up",
  );
  for (const s of st.steps) {
    check(s.made + s.refused_by_your_controls === planned[s.move] && s.seen <= s.made, "counts_do_not_add_up");
    check(
      (s.first_seen_s === null) === (s.seen === 0) && (s.worst_seen_s === null) === (s.seen === 0),
      "counts_do_not_add_up",
    );
    check(s.first_seen_s === null || s.first_seen_s <= s.worst_seen_s, "counts_do_not_add_up");
    if (s.contained === null) continue;
    check(s.contained + s.held_for_a_person <= s.made, "counts_do_not_add_up");
    const none = s.contained === 0;
    check((s.median_contained_s === null) === none && (s.worst_contained_s === null) === none, "counts_do_not_add_up");
    check(none || s.median_contained_s <= s.worst_contained_s, "counts_do_not_add_up");
    check((s.held_for_a_person === 0) === (s.held_reasons.length === 0), "counts_do_not_add_up");
    check(s.held_reasons.length <= s.held_for_a_person, "counts_do_not_add_up");
  }
  const decoys = st.steps.filter((s) => s.move !== "read").reduce((n, s) => n + s.made, 0);
  check(st.cleanup.made === decoys && st.cleanup.removed === st.cleanup.made, "counts_do_not_add_up");
  check(st.coverage.accounts_watched <= st.coverage.accounts_in_org, "counts_do_not_add_up");
}

function timesInOrder(st) {
  const t = parseUtcSeconds;
  const [from, until] = [t(st.order.not_before), t(st.order.expires)];
  const [first, last, ended] = [t(st.window.first_move), t(st.window.last_move), t(st.window.ended)];
  const [verified, issued, expires] = [t(st.cleanup.verified_at), t(st.validity.issued), t(st.validity.expires)];
  check(from < until && from <= first && first <= last && last <= until, "times_out_of_order");
  check(last <= ended && ended <= verified && verified <= issued && issued < expires, "times_out_of_order");
  check(
    st.defend.orders.every((x) => t(x.in_force_since) <= first),
    "times_out_of_order",
  );
  const c = st.caller;
  check(c.signed_s === null || c.in_force_s === null || c.signed_s <= c.in_force_s, "times_out_of_order");
  check(expires - issued <= MAX_VALIDITY_S * 1000, "validity_too_long");
}

// ---------------------------------------------------------------------------------------------------------------
// The records: the kernel's authority body header, then the proof.order and proof.seal bodies.

const AUTHORITY_CTX = "wardensec.authority.v2";
const HEADER_FIELDS = [
  "ctx",
  "kind",
  "instance_id",
  "hub_account_id",
  "generation",
  "epoch",
  "epoch_root",
  "link",
  "created",
  "sign_by",
  "actor",
  "nonce",
  "note",
];
const ORDER_FIELDS = [
  "run_id",
  "pack_sha256",
  "boundary_sha256",
  "change_set_sha256",
  "scope",
  "ceiling_usd_cents",
  "lake_line_cents",
  "scan_interval_s",
  "anchor",
  "not_before",
  "expires",
];
const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
const CLUSTER_ARN = /^arn:aws[a-z-]*:eks:[a-z0-9-]+:\d{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;
const MAX_SEQ = 999_999_999_999;

function linkTarget(v) {
  return keysAre(v, ["seq", "hash"]) && isInt(v.seq, 0, MAX_SEQ) && isStr(v.hash, HEX64);
}

// The header and body of a record's signed text, or null. Proof records always carry an exact (`prev`) link.
function readRecord(text, kind) {
  const v = parseStrictJson(text);
  if (v === NOT_JSON || !isObj(v) || canonicalJson(v) !== text || v.ctx !== AUTHORITY_CTX) return null;
  if (v.kind !== kind || !isStr(v.instance_id, /^[a-z0-9-]{1,16}$/) || !isStr(v.hub_account_id, ACCOUNT)) return null;
  if (!isInt(v.generation, 1, 99) || !isInt(v.epoch, 1)) return null;
  if (v.epoch_root !== null && !isStr(v.epoch_root, HEX64)) return null;
  const link = kind === "proof.withdraw" ? "anchor" : "prev";
  if (!keysAre(v.link, [link]) || !linkTarget(v.link[link])) return null;
  if (parseUtcSeconds(v.created) === null || parseUtcSeconds(v.sign_by) === null) return null;
  if (!isStr(v.actor, KEEPER_ID) || !isBase64Url(v.nonce) || v.nonce.length !== 22 || v.note !== RECORD_NOTE)
    return null;
  const own = Object.keys(v).filter((k) => !HEADER_FIELDS.includes(k));
  const fields = {
    "proof.order": ORDER_FIELDS,
    "proof.seal": ["ref", "statement_sha256"],
    "proof.publish": ["ref", "statement_sha256", "level"],
    "proof.withdraw": ["ref", "reason"],
  }[kind];
  if (fields === undefined) return null;
  if (own.length !== fields.length || !fields.every((f) => Object.hasOwn(v, f))) return null;
  return v;
}

function sortedList(v, re, min, max) {
  return Array.isArray(v) && v.length >= min && v.length <= max && v.every((x) => isStr(x, re)) && ascendingUnique(v);
}

function readOrder(text) {
  const b = readRecord(text, "proof.order");
  if (b === null || !isStr(b.run_id, RUN_ID)) return null;
  if (!isStr(b.pack_sha256, HEX64) || !isStr(b.boundary_sha256, HEX64) || !isStr(b.change_set_sha256, HEX64))
    return null;
  const sc = b.scope;
  if (!keysAre(sc, ["accounts", "regions", "clusters"])) return null;
  if (!sortedList(sc.accounts, ACCOUNT, 1, 200) || !sortedList(sc.regions, REGION, 1, 32)) return null;
  if (!sortedList(sc.clusters, CLUSTER_ARN, 0, 32)) return null;
  // A test run is one account, one Region and no cluster.
  if (sc.accounts.length !== 1 || sc.regions.length !== 1 || sc.clusters.length !== 0) return null;
  if (!isInt(b.ceiling_usd_cents, 1, 100_000_000) || !isInt(b.lake_line_cents, 0, 100_000_000)) return null;
  if (!isInt(b.scan_interval_s, 60, 86_400) || (b.anchor !== "lake" && b.anchor !== "trail")) return null;
  if (b.anchor === "trail" ? b.lake_line_cents !== 0 : b.lake_line_cents > b.ceiling_usd_cents) return null;
  const created = parseUtcSeconds(b.created);
  const from = parseUtcSeconds(b.not_before);
  const until = parseUtcSeconds(b.expires);
  if (from === null || until === null || from < created || until <= from) return null;
  if (until - from > 86_400_000 || from - created > 30 * 86_400_000) return null;
  return b;
}

function readSeal(text) {
  const b = readRecord(text, "proof.seal");
  if (b === null || !isStr(b.statement_sha256, HEX64)) return null;
  if (!keysAre(b.ref, ["seq", "body_sha256"]) || !isInt(b.ref.seq) || !isStr(b.ref.body_sha256, HEX64)) return null;
  return b;
}

// ---------------------------------------------------------------------------------------------------------------
// The keeper assertion: the kernel's steps 3 to 7, in its order and with its words.

// rpIdHash (32), flags (1) and signCount (4), followed by extension outputs only when ED says so.
const AUTH_DATA_BYTES = 37;
const MAX_ASSERTION_AUTH_BYTES = 1024;
const MAX_CBOR_DEPTH = 4;
const MAX_CBOR_ITEMS = 16;
const MAX_CBOR_TEXT_BYTES = 64;
const MAX_CLIENT_DATA_BYTES = 2048;
const [UP, UV, BE, BS, AT, ED] = [0x01, 0x04, 0x08, 0x10, 0x40, 0x80];
const P256_PREFIX = [
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
  0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];
const ED25519_PREFIX = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
const ED25519_ORDER_LE = [
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];
// Ed25519 points a key or a signature's R may not be: y at or above p (a second spelling of a smaller y), or one of
// the eight points of small order, with either sign bit. With the identity as key and R and S = 0, a signature
// verifies over every message with no private key: some platforms accept it and others refuse it, so it is refused
// here before any platform sees it.
const P25519 = 2n ** 255n - 19n;
const Y_MASK = 2n ** 255n - 1n;
const ORDER_8_Y = 0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826n;
export const SMALL_ORDER_Y = Object.freeze([1n, P25519 - 1n, 0n, ORDER_8_Y, P25519 - ORDER_8_Y]);

/** True when 32 bytes are a canonical encoding of an Ed25519 point that is not one of the eight of small order. */
export function ed25519PointIsUsable(point) {
  if (point.length !== 32) return false;
  let y = 0n;
  for (let i = 31; i >= 0; i -= 1) y = (y << 8n) | BigInt(point[i]);
  y &= Y_MASK;
  return y < P25519 && !SMALL_ORDER_Y.includes(y);
}

const MIN_RSA_BITS = 2048;
const MAX_RSA_BITS = 8192;

function checkClientData(bytes, challenge, party) {
  if (bytes.length > MAX_CLIENT_DATA_BYTES) return "bad_client_data";
  const text = utf8Strict(bytes);
  const c = text === null ? NOT_JSON : parseStrictJson(text);
  if (c === NOT_JSON || !isObj(c)) return "bad_client_data";
  if (c.type !== "webauthn.get") return "wrong_type";
  if (c.challenge !== challenge) return "wrong_challenge";
  if (typeof c.origin !== "string" || c.origin.length === 0 || c.origin !== party.origin) return "wrong_origin";
  if (Object.hasOwn(c, "crossOrigin") && c.crossOrigin !== false) return "cross_origin";
  if (Object.hasOwn(c, "topOrigin")) return "top_origin";
  return null;
}

// A small DER reader, enough for one RSA public key in its one spelling: definite minimal lengths, SEQUENCE and SET
// constructed, minimal INTEGERs, NULL empty, OIDs well formed, BIT STRINGs with zero unused bits set to zero.
function derElement(src, at, limit, depth) {
  if (depth > 8 || at + 2 > limit) return null;
  const tag = src[at];
  if ((tag & 0x1f) === 0x1f) return null;
  const constructed = (tag & 0x20) !== 0;
  if ((tag & 0xc0) === 0) {
    const n = tag & 0x1f;
    if (n === 0 || constructed !== (n === 16 || n === 17)) return null;
  }
  const first = src[at + 1];
  let length = first;
  let header = 2;
  if (first >= 0x80) {
    const count = first & 0x7f;
    if (count === 0 || count > 2 || at + 2 + count > limit || src[at + 2] === 0) return null;
    length = 0;
    for (let i = 0; i < count; i += 1) length = length * 256 + src[at + 2 + i];
    if (length < 0x80) return null;
    header = 2 + count;
  }
  const body = at + header;
  const end = body + length;
  if (end > limit) return null;
  const content = src.subarray(body, end);
  let children = null;
  if (constructed) {
    children = [];
    for (let p = body; p < end; ) {
      const child = derElement(src, p, end, depth + 1);
      if (child === null) return null;
      children.push(child);
      p = child.end;
    }
  } else if ((tag & 0xc0) === 0 && !derPrimitiveOk(tag, content)) return null;
  return { tag, content, end, depth, children };
}

function derPrimitiveOk(tag, c) {
  const n = c.length;
  if (tag === 0x01) return n === 1 && (c[0] === 0 || c[0] === 0xff);
  if (tag === 0x02)
    return n === 1 || (n > 1 && !((c[0] === 0 && (c[1] & 0x80) === 0) || (c[0] === 0xff && (c[1] & 0x80) !== 0)));
  if (tag === 0x05) return n === 0;
  if (tag === 0x06) {
    if (n === 0 || (c[n - 1] & 0x80) !== 0) return false;
    let arcStart = true;
    for (const b of c) {
      if (arcStart && b === 0x80) return false;
      arcStart = (b & 0x80) === 0;
    }
    return true;
  }
  if (tag === 0x03) {
    if (n === 0 || c[0] > 7 || (n === 1 && c[0] !== 0)) return false;
    return c[0] === 0 || (c[n - 1] & ((1 << c[0]) - 1)) === 0;
  }
  return true;
}

function derOne(bytes, max, depth) {
  if (bytes.length === 0 || bytes.length > max) return null;
  const el = derElement(bytes, 0, bytes.length, depth + 1);
  return el !== null && el.end === bytes.length ? el : null;
}

// The modulus length in bytes of an RSA key in its one SPKI spelling (exponent 65537, 2,048 to 8,192 bits), or null.
function rsaModulusBytes(spki) {
  const root = derOne(spki, MAX_RSA_BITS / 8 + 64, 0);
  const [alg, bits] = root?.children ?? [];
  if (root?.tag !== 0x30 || root.children.length !== 2 || alg?.tag !== 0x30) return null;
  const params = alg.children;
  if (params.length !== 2 || params[0].tag !== 0x06 || hexOf(params[0].content) !== "2a864886f70d010101") return null;
  if (params[1].tag !== 0x05 || bits?.tag !== 0x03 || bits.content[0] !== 0) return null;
  const rsa = derOne(bits.content.subarray(1), bits.content.length - 1, bits.depth);
  const [modulus, exponent] = rsa?.children ?? [];
  if (rsa?.tag !== 0x30 || rsa.children.length !== 2 || modulus?.tag !== 0x02 || exponent?.tag !== 0x02) return null;
  const e = exponent.content;
  if ((e[0] & 0x80) !== 0) return null;
  const ev = e[0] === 0 && e.length > 1 ? e.subarray(1) : e;
  if (ev.length > 4 || ev.reduce((n, b) => n * 256 + b, 0) !== 65537) return null;
  const n = modulus.content;
  if ((n[0] & 0x80) !== 0) return null;
  const value = n[0] === 0 ? n.subarray(1) : n;
  if (value.length === 0 || value[0] === 0) return null;
  const modulusBits = value.length * 8 - (Math.clz32(value[0]) - 24);
  return modulusBits < MIN_RSA_BITS || modulusBits > MAX_RSA_BITS ? null : value.length;
}

function startsWith(bytes, prefix) {
  return bytes.length >= prefix.length && prefix.every((b, i) => bytes[i] === b);
}

const IMPORT = {
  [-7]: { name: "ECDSA", namedCurve: "P-256" },
  [-8]: { name: "Ed25519" },
  [-257]: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
};

// The listed key, if it is exactly its algorithm's key in its one spelling and the platform takes it.
async function keeperKey(subtle, alg, spkiText) {
  const spki = decodeBase64url(spkiText);
  if (spki === null) return { fault: "bad_key" };
  let signatureBytes = 0;
  if (alg === -257) {
    signatureBytes = rsaModulusBytes(spki);
    if (signatureBytes === null) return { fault: "bad_key" };
  } else {
    const [prefix, size] = alg === -7 ? [P256_PREFIX, 91] : [ED25519_PREFIX, 44];
    if (spki.length !== size || !startsWith(spki, prefix)) return { fault: "bad_key" };
    if (alg === -8 && !ed25519PointIsUsable(spki.subarray(12))) return { fault: "bad_key" };
  }
  try {
    return { key: await subtle.importKey("spki", spki, IMPORT[alg], false, ["verify"]), signatureBytes };
  } catch (e) {
    return { fault: e?.name === "NotSupportedError" ? "cannot_check_here" : "bad_key" };
  }
}

// ECDSA-Sig-Value in strict DER (short lengths, positive minimal integers of at most 256 bits), as r ‖ s, or null.
function rawEcdsa(sig) {
  if (sig.length < 8 || sig.length > 72 || sig[0] !== 0x30 || sig[1] !== sig.length - 2) return null;
  const out = new Uint8Array(64);
  let at = 2;
  for (let n = 0; n < 2; n += 1) {
    if (sig[at] !== 0x02) return null;
    const len = sig[at + 1];
    if (len < 1 || len > 33 || at + 2 + len > sig.length) return null;
    const first = sig[at + 2];
    if ((first & 0x80) !== 0) return null;
    if (first === 0 && (len === 1 || (sig[at + 3] & 0x80) === 0)) return null;
    if (len === 33 && first !== 0) return null;
    const value = sig.subarray(at + 2 + (first === 0 ? 1 : 0), at + 2 + len);
    out.set(value, n * 32 + 32 - value.length);
    at += 2 + len;
  }
  return at === sig.length ? out : null;
}

function ed25519ScalarIsCanonical(sig) {
  if (sig.length !== 64) return false;
  for (let i = 31; i >= 0; i -= 1) {
    if (sig[32 + i] < ED25519_ORDER_LE[i]) return true;
    if (sig[32 + i] > ED25519_ORDER_LE[i]) return false;
  }
  return false;
}

async function signatureVerifies(subtle, alg, k, data, sig) {
  try {
    if (alg === -7) {
      const raw = rawEcdsa(sig);
      return raw !== null && (await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, k.key, raw, data));
    }
    if (alg === -257)
      return sig.length === k.signatureBytes && (await subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, k.key, sig, data));
    if (!ed25519ScalarIsCanonical(sig) || !ed25519PointIsUsable(sig.subarray(0, 32))) return false;
    return await subtle.verify({ name: "Ed25519" }, k.key, sig, data);
  } catch {
    return false;
  }
}

function bytesPrecede(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i += 1) if (a[i] !== b[i]) return a[i] < b[i];
  return a.length < b.length;
}

// One item of strict CBOR at `at`, or null: definite lengths, shortest heads, integers below 2^32, byte and text
// strings, arrays, maps whose integer or text keys are in byte order (so each appears once), false, true and null. No
// tags or floats. `keys` lists a map's keys, and `key` is an item's value when it may itself be one.
function cborItem(src, at, depth) {
  if (depth > MAX_CBOR_DEPTH || at >= src.length) return null;
  const major = src[at] >> 5;
  const info = src[at] & 31;
  let next = at + 1;
  let arg = info;
  if (info > 26) return null;
  if (info >= 24) {
    const size = 1 << (info - 24);
    if (next + size > src.length) return null;
    arg = 0;
    for (let i = 0; i < size; i += 1) arg = arg * 256 + src[next + i];
    if (arg < [24, 0x100, 0x10000][info - 24]) return null;
    next += size;
  }
  if (major === 0) return { next, key: arg };
  if (major === 1) return { next, key: -1 - arg };
  if (major === 2 || major === 3) {
    const end = next + arg;
    if (end > src.length) return null;
    if (major === 2) return { next: end };
    const text = arg > MAX_CBOR_TEXT_BYTES ? null : utf8Strict(src.subarray(next, end));
    return text === null ? null : { next: end, key: text };
  }
  if (major === 4) {
    if (arg > MAX_CBOR_ITEMS) return null;
    for (let i = 0; i < arg; i += 1) {
      const item = cborItem(src, next, depth + 1);
      if (item === null) return null;
      next = item.next;
    }
    return { next };
  }
  if (major === 5) {
    if (arg > MAX_CBOR_ITEMS) return null;
    const keys = [];
    let previous = null;
    for (let i = 0; i < arg; i += 1) {
      const k = cborItem(src, next, depth + 1);
      if (k === null || k.key === undefined) return null;
      const encoded = src.subarray(next, k.next);
      if (previous !== null && !bytesPrecede(previous, encoded)) return null;
      previous = encoded;
      const value = cborItem(src, k.next, depth + 1);
      if (value === null) return null;
      keys.push(k.key);
      next = value.next;
    }
    return { next, keys };
  }
  return major === 7 && info >= 20 && info <= 22 ? { next } : null;
}

// The signed extension output is one complete CBOR map keyed by extension identifier.
function validAssertionExtensions(bytes) {
  const map = cborItem(bytes, 0, 1);
  return map?.next === bytes.length && map.keys?.every((k) => typeof k === "string" && k.length > 0) === true;
}

/** True when an assertion's authenticator data has its fixed header and, only when flagged, a valid extension map. */
export function validAssertionData(auth) {
  if (auth.length < AUTH_DATA_BYTES || auth.length > MAX_ASSERTION_AUTH_BYTES) return false;
  const flags = auth[32];
  if ((flags & AT) !== 0 || (flags & (BE | BS)) === BS) return false;
  return (flags & ED) === 0
    ? auth.length === AUTH_DATA_BYTES
    : validAssertionExtensions(auth.subarray(AUTH_DATA_BYTES));
}

async function checkAssertion(subtle, sig, bodyC14n, listed, party) {
  const clientBytes = decodeBase64url(sig.client_data_json);
  if (clientBytes === null) return "bad_client_data";
  const challenge = encodeBase64url(await sha256(subtle, utf8(bodyC14n)));
  const clientFault = checkClientData(clientBytes, challenge, party);
  if (clientFault !== null) return clientFault;
  const auth = decodeBase64url(sig.authenticator_data);
  if (auth === null || !validAssertionData(auth)) return "bad_authenticator_data";
  const flags = auth[32];
  if (!bytesEqual(auth.subarray(0, 32), await sha256(subtle, utf8(party.rp_id)))) return "wrong_rp_id";
  if ((flags & UP) === 0) return "user_not_present";
  if ((flags & UV) === 0) return "user_not_verified";
  if (((flags & BE) !== 0) !== listed.backup_eligible) return "key_class_changed";
  if (listed.alg !== -7 && listed.alg !== -8 && listed.alg !== -257) return "bad_algorithm";
  const k = await keeperKey(subtle, listed.alg, listed.spki);
  if (k.fault !== undefined) return k.fault;
  const signature = decodeBase64url(sig.signature);
  if (signature === null) return "bad_signature";
  const signed = concat(auth, await sha256(subtle, clientBytes));
  return (await signatureVerifies(subtle, listed.alg, k, signed, signature)) ? null : "bad_signature";
}

// ---------------------------------------------------------------------------------------------------------------
// The words: what a verified statement allows a verifier to print. They say what the drill did and what was seen and
// contained, and show what was not, even when that is 0. Nothing more is claimed.

const MOVE_NAMES = { read: "reads", user: "decoy users", key: "decoy keys", role: "decoy roles" };

/** Seconds as people read them: 40 s, 3 min 10 s, 2 min, 1 h 5 min. */
export function duration(s) {
  if (s < 60) return `${s} s`;
  if (s < 3600) return s % 60 === 0 ? `${Math.floor(s / 60)} min` : `${Math.floor(s / 60)} min ${s % 60} s`;
  const m = Math.floor((s % 3600) / 60);
  return m === 0 ? `${Math.floor(s / 3600)} h` : `${Math.floor(s / 3600)} h ${m} min`;
}

/**
 * The lines a verified wd.proof/2 statement allows, in order. `domainBound` only when the domain's DNS record was
 * checked and lists the seal's key; offline it never is, and the first line names the domain as the statement's claim.
 */
export function words(st, domainBound = false) {
  const known = KNOWN_DRILLS.find((k) => k.sha256 === st.drill.sha256);
  const step = (m) => st.steps.find((s) => s.move === m);
  const decoySteps = st.steps.filter((s) => s.move !== "read");
  const made = decoySteps.reduce((n, s) => n + s.made, 0);
  const refused = st.steps.reduce((n, s) => n + s.refused_by_your_controls, 0);
  const date = st.window.first_move.slice(0, 10);
  const out = [
    domainBound
      ? `Warden Proof · ${st.subject.domain} · ${known.title} · ${date} · self-run in its own AWS account`
      : `${known.title} · ${date} · the statement names ${st.subject.domain}, not checked against its DNS record`,
    `${made} decoys made by the test run caller in ${st.drill.sessions} sessions, after ${step("read").made} reads` +
      (refused > 0 ? `; ${refused} moves refused by the company's own controls` : ""),
  ];
  for (const s of st.steps) {
    let line = `${MOVE_NAMES[s.move]}: seen ${s.seen} of ${s.made}, not seen ${s.made - s.seen}`;
    if (s.first_seen_s !== null) line += `, first after ${duration(s.first_seen_s)}`;
    if (s.contained !== null) {
      line += ` · contained ${s.contained} of ${s.made} by signed standing orders, not contained ${s.made - s.contained}`;
      if (s.median_contained_s !== null) line += `, median ${duration(s.median_contained_s)}`;
      if (s.held_for_a_person > 0)
        line += ` · held for a person ${s.held_for_a_person} (${s.held_reasons.map((r) => HOLD_REASON_WORDS[r]).join(", ")})`;
    }
    out.push(line);
  }
  if (!st.defend.on) out.push("Defend off: this Proof shows what was seen, and contains nothing.");
  const c = st.caller;
  let caller = c.seen_s === null ? "the caller: not seen" : `the caller: seen after ${duration(c.seen_s)}`;
  if (st.defend.caller_plan === "defend_off") caller += ", not locked out (Defend off)";
  else if (st.defend.caller_plan === "not_signed") caller += ", not locked out (no plan signed)";
  else if (c.in_force_s === null) caller += `, a plan signed after ${duration(c.signed_s)}, not locked out`;
  else {
    caller += `, locked out by a signed plan after ${duration(c.in_force_s)}`;
    if (c.in_force_s - c.signed_s >= PLAN_HOLD_S) caller += " (includes a 15-minute hold)";
  }
  out.push(caller);
  out.push(st.first_notice_s === null ? "no notice sent" : `first notice after ${duration(st.first_notice_s)}`);
  out.push(`other Warden acts during the test run: ${st.other_acts}`);
  out.push(`cleanup: ${st.cleanup.made} made, ${st.cleanup.removed} removed at ${st.cleanup.verified_at}`);
  out.push(
    `release ${st.release.version} · on ${st.hosting.toUpperCase()} · issued ${st.validity.issued.slice(0, 10)} · expires ${st.validity.expires.slice(0, 10)}`,
  );
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// The verifier.

// The hook for the further timing the drill's signed records may show (each standing order's lock and the act's
// hold against production's least values). The file carries no record that shows them yet, so it checks nothing
// more; a check added here refuses with "scratch" or "order_too_recent"'s step, timing.
function drillRecordTiming(_order, _st) {
  // No record in the file shows more timing yet.
}

/** What this verifier cannot check offline. Each is online and optional; none is ever reported as passed. */
export function online(st, sealKeySha256) {
  return [
    {
      check: "release_index",
      sentence: `Not checked offline: that release ${st.release.version} is in Warden's signed release index.`,
    },
    {
      check: "dns",
      sentence: `Not checked offline: that the DNS TXT record _wardensec-proof.${st.subject.domain} reads "v=wdp2; key=${sealKeySha256}".`,
    },
    {
      check: "withdrawal",
      sentence: "Not checked offline: that the Proof has not been withdrawn from Warden's Proof log.",
    },
  ];
}

// The sentences of every step before `step` (all of them for null), the signing origin in its place.
function passedBefore(step, origin) {
  const out = [];
  for (const [name, sentence] of STEPS) {
    if (name === step) break;
    out.push(sentence.replace(ORIGIN_SLOT, origin));
  }
  return out;
}

/**
 * Verifies one `.wdproof` file's bytes at an instant (epoch milliseconds; the verifier reads no clock and no network).
 * Never throws for any input. `subtle` is the platform's WebCrypto unless given. `ok` is false in every result: the
 * release is not checked here, so the best outcome is "partial".
 */
export async function verifyWdproof(bytes, atMs, subtle = globalThis.crypto?.subtle) {
  const seen = { origin: "" };
  try {
    return await verifyInner(bytes, atMs, subtle, seen);
  } catch (e) {
    if (!(e instanceof Refused)) throw e;
    const step = STEP_OF.get(e.code);
    return {
      ok: false,
      outcome: "not_verified",
      code: e.code,
      record: e.record,
      sentence: SENTENCE_OF.get(e.code),
      checked: passedBefore(step, seen.origin),
    };
  }
}

async function verifyInner(bytes, atMs, subtle, seen) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError("the file is bytes");
  if (!Number.isSafeInteger(atMs)) throw new TypeError("the instant is epoch milliseconds");
  check(bytes.length <= MAX_WDPROOF_BYTES, "too_large");
  const text = utf8Strict(bytes);
  const doc = text === null ? NOT_JSON : parseStrictJson(text);
  check(doc !== NOT_JSON, "not_strict_json");
  check(canonicalJson(doc) === text, "not_canonical");
  const env = readEnvelope(doc);
  seen.origin = env.party.origin;
  const st = env.statement;
  const statementText = canonicalJson(st);
  check(statementText.length <= MAX_STATEMENT_CHARS, "statement_too_large");
  const known = readStatement(st);
  countsAddUp(st, known);
  timesInOrder(st);

  const order = readOrder(env.order.body_c14n);
  check(order !== null, "bad_order");
  const seal = readSeal(env.seal.body_c14n);
  check(seal !== null, "bad_seal");

  const statementSha256 = hexOf(await sha256(subtle, utf8(statementText)));
  check(seal.statement_sha256 === statementSha256, "statement_not_sealed");
  const orderSha256 = hexOf(await sha256(subtle, utf8(env.order.body_c14n)));
  check(seal.ref.body_sha256 === orderSha256, "seal_not_for_order");
  check(sameInstall(order, seal), "seal_not_for_order");

  check(st.id === order.run_id && st.drill.sha256 === order.pack_sha256, "order_mismatch");
  check(st.order.record_sha256 === orderSha256, "order_mismatch");
  check(st.order.not_before === order.not_before && st.order.expires === order.expires, "order_mismatch");

  const sealed = parseUtcSeconds(seal.created);
  check(sealed >= parseUtcSeconds(st.window.ended) && sealed >= parseUtcSeconds(st.validity.issued), "seal_too_early");

  const keys = [];
  for (const [role, record, body] of [
    ["order", env.order, order],
    ["seal", env.seal, seal],
  ]) {
    const listed = env.keepers.find((k) => k.credential_id === record.sig.credential_id);
    check(listed !== undefined, "key_not_listed", role);
    check(listed.keeper === body.actor, "actor_mismatch", role);
    const fault = await checkAssertion(subtle, record.sig, record.body_c14n, listed, env.party);
    if (fault !== null) fail(fault, role);
    const spkiSha256 = hexOf(await sha256(subtle, decodeBase64url(listed.spki)));
    keys.push({
      role,
      keeper: listed.keeper,
      credential_id: listed.credential_id,
      alg: listed.alg,
      spki_sha256: spkiSha256,
    });
  }

  check(st.schema === SCHEMA, "scratch");
  check(
    parseUtcSeconds(st.window.first_move) - parseUtcSeconds(order.created) >= MIN_ORDER_LEAD_S * 1000,
    "order_too_recent",
  );
  drillRecordTiming(order, st);
  check(parseUtcSeconds(st.validity.issued) <= atMs, "not_yet_valid");
  check(atMs < parseUtcSeconds(st.validity.expires), "expired");

  const sealKey = keys[1].spki_sha256;
  return {
    ok: false,
    outcome: "partial",
    statement: st,
    statement_sha256: statementSha256,
    release: st.release,
    run: {
      origin: env.party.origin,
      hub_account_id: order.hub_account_id,
      instance_id: order.instance_id,
      generation: order.generation,
      id: order.run_id,
    },
    keys,
    claimed_domain: st.subject.domain,
    shows: DISCLOSURE,
    dns: { name: `_wardensec-proof.${st.subject.domain}`, value: `v=wdp2; key=${sealKey}` },
    checked: passedBefore(null, env.party.origin),
    online: online(st, sealKey),
    words: words(st, false),
  };
}

function sameInstall(a, b) {
  return ["instance_id", "hub_account_id", "generation"].every((f) => a[f] === b[f]);
}

const WITHDRAW_REASONS = ["pack_withdrawn", "estate_changed", "superseded", "keeper_choice"];

/**
 * Checks a publication or withdrawal assertion against the keepers and installation of a WDP2 file.
 * Callers must separately verify that file at an appropriate time with verifyWdproof. A checked record
 * proves what the keeper signed. Its unsigned sequence, ledger application and signing time are external.
 */
export async function verifyPublicationRecord(file, record, kind) {
  if (typeof file !== "string" || file.length > MAX_WDPROOF_BYTES) return null;
  if (kind !== "proof.publish" && kind !== "proof.withdraw") return null;
  if (!keysAre(record, ["v", "seq", "body_c14n", "sig"]) || record.v !== 2 || !isInt(record.seq, 0, MAX_SEQ))
    return null;
  if (typeof record.body_c14n !== "string" || record.body_c14n.length > MAX_STATEMENT_CHARS) return null;
  if (
    !keysAre(record.sig, SIG_FIELDS) ||
    !SIG_FIELDS.every((f) => isBase64Url(record.sig[f]) && record.sig[f].length <= 4096)
  )
    return null;

  try {
    const env = readEnvelope(parseStrictJson(file));
    const seal = readSeal(env.seal.body_c14n);
    const body = readRecord(record.body_c14n, kind);
    if (body === null || seal === null || !sameInstall(body, seal)) return null;
    if (
      !keysAre(body.ref, ["seq", "body_sha256"]) ||
      !isInt(body.ref.seq, 0, MAX_SEQ) ||
      !isStr(body.ref.body_sha256, HEX64)
    )
      return null;
    const created = parseUtcSeconds(body.created);
    const signBy = parseUtcSeconds(body.sign_by);
    if (created < parseUtcSeconds(seal.created) || signBy < created || signBy - created > 900_000) return null;
    const subtle = globalThis.crypto.subtle;
    if (kind === "proof.publish") {
      if (body.level !== "public" || body.statement_sha256 !== seal.statement_sha256) return null;
      if (body.ref.body_sha256 !== hexOf(await sha256(subtle, utf8(env.seal.body_c14n)))) return null;
    } else if (!WITHDRAW_REASONS.includes(body.reason)) {
      return null;
    }
    const key = env.keepers.find((k) => k.credential_id === record.sig.credential_id && k.keeper === body.actor);
    if (key === undefined || (await checkAssertion(subtle, record.sig, record.body_c14n, key, env.party)) !== null)
      return null;
    return {
      body_sha256: hexOf(await sha256(subtle, utf8(record.body_c14n))),
      signer_sha256: hexOf(await sha256(subtle, decodeBase64url(key.spki))),
      seq: record.seq,
      ref: body.ref,
      created,
      signBy,
      reason: kind === "proof.withdraw" ? body.reason : null,
    };
  } catch {
    return null;
  }
}

/** The verdict as plain text lines, the way the command prints it. */
export function report(v) {
  if (v.outcome === "not_verified") {
    const where = v.record === null ? "" : ` (the ${v.record})`;
    return [
      `Not verified: ${v.sentence}${where} [${v.code}]`,
      ...(v.checked.length > 0 ? ["Checked before that, offline:", ...v.checked.map((s) => `  - ${s}`)] : []),
    ];
  }
  return [
    OFFLINE_HEADLINE,
    DISCLOSURE,
    "Checked offline:",
    ...v.checked.map((s) => `  - ${s}`),
    "Online and optional, so this verifier does not check them (check them yourself, or on the Proof's page):",
    ...v.online.map((o) => `  - ${o.sentence}`),
    "The statement says:",
    ...v.words.map((w) => `  ${w}`),
  ];
}

// ---------------------------------------------------------------------------------------------------------------
// The command, when Node runs this file directly. A browser never reaches it.

const USAGE = "usage: node wdproof-verify.mjs <file.wdproof> [--at YYYY-MM-DDTHH:MM:SSZ] [--json]";

/** The command: exit 3 for valid signatures without release evidence, 1 for a refusal, and 2 for usage or read errors. */
export async function runCommand(args, readFile, nowMs) {
  const rest = [...args];
  const json = rest.includes("--json");
  if (json) rest.splice(rest.indexOf("--json"), 1);
  let at = nowMs;
  const atFlag = rest.indexOf("--at");
  if (atFlag !== -1) {
    at = parseUtcSeconds(rest[atFlag + 1] ?? "");
    rest.splice(atFlag, 2);
    if (at === null) return { code: 2, out: USAGE };
  }
  if (rest.length !== 1 || rest[0].startsWith("--")) return { code: 2, out: USAGE };
  let bytes;
  try {
    bytes = new Uint8Array(readFile(rest[0]));
  } catch {
    return { code: 2, out: "cannot read the file" };
  }
  const v = await verifyWdproof(bytes, at);
  return { code: v.outcome === "partial" ? 3 : 1, out: json ? JSON.stringify(v) : report(v).join("\n") };
}

// Whether Node was started on this file. Node 22.18 and later say so. For an older one, Node's own resolver looks up
// the typed name, as it did to start the program, so one that only imports this file is never taken for it. If the
// resolver refuses the name, the name itself is compared. A miss would end with 0 and nothing checked.
function startedAsCommand(proc, { realpathSync }, { fileURLToPath, pathToFileURL }, { resolve }, { createRequire }) {
  if (typeof import.meta.main === "boolean") return import.meta.main;
  const typed = proc.argv[1];
  // The program came on standard input, and Node names it so.
  if (typed === "-") return /\/\[eval\d+\]$/.test(import.meta.url);
  // Node ran the text of -e or -p, and the typed name is only its argument. A worker is handed the same flags, but
  // runs the file it names; Node disables chdir in one.
  const worker = "disabled" in proc.chdir;
  if (!worker && proc.execArgv.some((flag) => /^(?:-e|-pe?|--eval|--print)(?:=|$)/.test(flag))) return false;
  // --entry-url may name a data: URL, which has no file path.
  if (typed === import.meta.url) return true;
  if (!import.meta.url.startsWith("file:")) return false;
  const isThisFile = (path) => {
    try {
      return realpathSync(path) === realpathSync(fileURLToPath(import.meta.url));
    } catch {
      return false;
    }
  };
  const file = resolve(typed);
  let program = file;
  try {
    program = createRequire(import.meta.url).resolve(file);
  } catch {
    // The typed name stands.
  }
  if (isThisFile(program)) return true;
  // Node makes a typed path absolute, and leaves a URL for --entry-url as it was typed.
  if (file === typed && !/--entry[-_]url/.test(`${proc.execArgv} ${proc.env.NODE_OPTIONS}`)) return false;
  try {
    return isThisFile(fileURLToPath(new URL(typed, pathToFileURL(`${resolve()}/`))));
  } catch {
    return false;
  }
}

const proc = globalThis.process;
if (proc?.versions?.node !== undefined && typeof proc.getBuiltinModule === "function" && proc.argv?.[1]) {
  const fs = proc.getBuiltinModule("node:fs");
  const url = proc.getBuiltinModule("node:url");
  const path = proc.getBuiltinModule("node:path");
  const loader = proc.getBuiltinModule("node:module");
  if (startedAsCommand(proc, fs, url, path, loader)) {
    const { code, out } = await runCommand(proc.argv.slice(2), (p) => fs.readFileSync(p), Date.now());
    proc.stdout.write(`${out}\n`);
    proc.exitCode = code;
  }
}
