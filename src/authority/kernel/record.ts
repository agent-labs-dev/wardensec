// The stored authority record and what makes stored bytes one.
//
// Each accepted position is one object, `r/<seq>.json` with `seq` zero-padded to twelve digits, written once by the
// notary, at most 64 KiB (the kinds listed below at most 256 KiB). A mailbox record is the same envelope without
// `seq`. The envelope carries the exact signed text, `body_c14n`, and the keeper signatures and ceremonies over it.
// `record_hash` is sha256 of the raw stored bytes; links name it.
//
// Bytes that are not a v2 envelope at a conforming key are a stray: listed, never walked, never part of the chain.
// parseEnvelope decides that, and names the reason with a fixed word. Everything inside `body_c14n` is left to readBody
// (body.ts) and the fold, whose refusals stay attached to the record's body hash.
//
// The input is attacker-controlled. Sizes are checked before anything is decoded, nothing here throws for any
// bytes, and no result carries input text.

import { type AuthorityKind, isAuthorityKind, isBase64Url, KIND_CLASSES, type KindClass, MAX_SEQ } from "./body.js";
import { canon, parseCanonical } from "./canon.js";
import { INTRINSICS, utf8, utf8Strict } from "./intrinsics.js";
import { type Json, parseStrict } from "./strictjson.js";

export { MAX_SEQ };

// Pure ML-DSA with parameter set 87 only. The fixed DER header includes the algorithm identifier without parameters,
// the BIT STRING length and zero unused bits. No key is ever taken from an assertion.
const PREFIX = INTRINSICS.bufferFrom("30820a32300b060960864801650304031303820a2100", "hex");
export function companionKey(spki: unknown) {
  if (!isBase64Url(spki) || spki.length !== 3486) return null;
  const key = INTRINSICS.bufferFrom(spki, "base64url");
  if (!PREFIX.every((b, i) => key[i] === b)) return null;
  try {
    return INTRINSICS.createPublicKey({ key, format: "der", type: "spki" });
  } catch {
    return null;
  }
}

// Both votes must belong to the same keeper. Bind the precise classical assertion too, including its
// credential and counter, and separate authors, cosigners, acts, confirmations and response plans.
export function pairedSignature(
  keys: Readonly<Record<string, string>> | undefined,
  keeper: string,
  role: string,
  body: string,
  sig: KeeperSig | Readonly<Record<string, unknown>>,
): boolean {
  const { ml_dsa_87_v1: proof, ...assertion } = sig;
  if (keys === undefined) return proof === undefined;
  if (!isBase64Url(proof) || proof.length !== 6170) return false;
  const key = companionKey(keys[keeper]);
  if (!key) return false;
  try {
    const message = utf8(`wardensec.ml-dsa-87.v1\0${role}\0${keeper}\0${canon(assertion)}\0${body}`);
    return INTRINSICS.verify(null, message, key, INTRINSICS.bufferFrom(proof, "base64url"));
  } catch {
    return false;
  }
}

export const RECORD_VERSION = 2;
export const MAX_RECORD_BYTES = 64 * 1024;
export const MAX_GENESIS_RECORD_BYTES = 256 * 1024;

// One ceremony per credential a body introduces: genesis brings two or three keys, keeper.accept one to three.
export const MAX_CEREMONIES = 3;

// A keeper's WebAuthn assertion over sha256(UTF-8(body_c14n)). Every field is base64url.
export interface KeeperSig {
  readonly credential_id: string;
  readonly authenticator_data: string;
  readonly client_data_json: string;
  readonly signature: string;
  readonly ml_dsa_87_v1?: string;
}

// A credential's creation ceremony. Every field is base64url.
export interface Ceremony {
  readonly credential_id: string;
  readonly client_data_json: string;
  readonly attestation_object: string;
}

export interface AuthorityRecord {
  readonly v: 2;
  // Equal to the number in the key. Absent on mailbox records.
  readonly seq?: number;
  // The exact canonical JSON that was signed.
  readonly body_c14n: string;
  // The author's assertion. Absent only on genesis, regenesis and keeper.accept.
  readonly sig?: KeeperSig;
  // A second keeper on a stand-down, which makes it not countermandable.
  readonly cosig?: KeeperSig;
  // One per credential the body introduces.
  readonly ceremonies?: readonly Ceremony[];
  readonly enrol_ml_dsa_87_v1?: string;
}

// ---------------------------------------------------------------------------------------------------------------
// Keys.

const RECORD_KEY = /^r\/(\d{12})\.json$/;

export function recordKey(seq: number): string {
  if (!Number.isSafeInteger(seq) || seq < 0 || seq > MAX_SEQ) throw new RangeError("seq is outside 0..999999999999");
  return `r/${String(seq).padStart(12, "0")}.json`;
}

// The position a key names, or null for any key that does not match ^r/\d{12}\.json$.
export function seqOfKey(key: string): number | null {
  if (typeof key !== "string") return null;
  const m = RECORD_KEY.exec(key);
  return m === null ? null : Number(m[1]);
}

// ---------------------------------------------------------------------------------------------------------------
// The envelope.

export type StrayReason =
  | "too_large"
  | "not_utf8"
  | "not_json"
  | "not_envelope"
  | "wrong_version"
  | "bad_key"
  | "seq_mismatch";

export type EnvelopeSource = { readonly source: "hub"; readonly key: string } | { readonly source: "mailbox" };

export type EnvelopeResult =
  | { readonly ok: true; readonly record: AuthorityRecord }
  | { readonly ok: false; readonly stray: StrayReason };

// An acceptance can carry the complete founding record. Confirmation carries that acceptance in turn.
export const LARGE_RECORD_KINDS = Object.freeze(["genesis", "regenesis", "keeper.accept", "keeper.confirm"]);

export function sizeCapFor(kind: AuthorityKind): number {
  return LARGE_RECORD_KINDS.includes(kind) ? MAX_GENESIS_RECORD_BYTES : MAX_RECORD_BYTES;
}

type JsonObject = { readonly [key: string]: Json };

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// An object holding exactly these keys, each a base64url string.
function readB64Fields<K extends string>(
  v: Json | undefined,
  fields: readonly K[],
): Readonly<Record<K, string>> | null {
  if (!isObject(v)) return null;
  const keys = Object.keys(v);
  if (keys.length !== fields.length) return null;
  const out = Object.create(null) as Record<K, string>;
  for (const f of fields) {
    const value = v[f];
    if (!Object.hasOwn(v, f) || !isBase64Url(value)) return null;
    out[f] = value;
  }
  return Object.freeze(out);
}

const SIG_FIELDS = ["credential_id", "authenticator_data", "client_data_json", "signature"] as const;
const CEREMONY_FIELDS = ["credential_id", "client_data_json", "attestation_object"] as const;
const ENVELOPE_FIELDS: ReadonlySet<string> = new Set([
  "v",
  "seq",
  "body_c14n",
  "sig",
  "cosig",
  "ceremonies",
  "enrol_ml_dsa_87_v1",
]);

function readSig(v: Json | undefined): KeeperSig | null {
  return isObject(v) && Object.hasOwn(v, "ml_dsa_87_v1")
    ? readB64Fields(v, [...SIG_FIELDS, "ml_dsa_87_v1"])
    : readB64Fields(v, SIG_FIELDS);
}

function readCeremonies(v: Json | undefined): readonly Ceremony[] | null {
  if (!Array.isArray(v) || v.length < 1 || v.length > MAX_CEREMONIES) return null;
  const out: Ceremony[] = [];
  for (const item of v as readonly Json[]) {
    const c = readB64Fields(item, CEREMONY_FIELDS);
    if (c === null) return null;
    out.push(c);
  }
  return Object.freeze(out);
}

// Reads stored bytes as an envelope, or names why they are a stray. In order: the size (256 KiB, before anything is
// decoded); the key (hub records only); UTF-8; strict JSON; an object; `v` equal to 2; exactly the envelope's
// fields, each in shape; `seq` equal to the key's number (absent for the mailbox); and, for bytes over 64 KiB, a body
// whose kind allows the larger envelope. The body is not otherwise read here.
//
// A byte order mark is kept by the decoder, so strict JSON refuses it.
export function parseEnvelope(raw: Uint8Array, where: EnvelopeSource): EnvelopeResult {
  const stray = (reason: StrayReason): EnvelopeResult => ({ ok: false, stray: reason });
  if (!(raw instanceof Uint8Array) || raw.length > MAX_GENESIS_RECORD_BYTES) return stray("too_large");
  let keySeq: number | null = null;
  if (where.source === "hub") {
    keySeq = seqOfKey(where.key);
    if (keySeq === null) return stray("bad_key");
  }
  let text: string;
  try {
    text = utf8Strict(raw);
  } catch {
    return stray("not_utf8");
  }
  const parsed = parseStrict(text);
  if (!parsed.ok) return stray("not_json");
  const e = parsed.value;
  if (!isObject(e)) return stray("not_envelope");
  if (e.v !== RECORD_VERSION) return stray("wrong_version");
  for (const key of Object.keys(e)) if (!ENVELOPE_FIELDS.has(key)) return stray("not_envelope");
  const body = e.body_c14n;
  if (typeof body !== "string" || body.length === 0) return stray("not_envelope");
  const record: { -readonly [K in keyof AuthorityRecord]: AuthorityRecord[K] } = { v: RECORD_VERSION, body_c14n: body };
  for (const part of ["sig", "cosig"] as const) {
    if (!Object.hasOwn(e, part)) continue;
    const sig = readSig(e[part]);
    if (sig === null) return stray("not_envelope");
    record[part] = sig;
  }
  if (Object.hasOwn(e, "ceremonies")) {
    const ceremonies = readCeremonies(e.ceremonies);
    if (ceremonies === null) return stray("not_envelope");
    record.ceremonies = ceremonies;
  }
  if (Object.hasOwn(e, "enrol_ml_dsa_87_v1")) {
    if (!isBase64Url(e.enrol_ml_dsa_87_v1) || record.sig || !record.ceremonies) return stray("not_envelope");
    record.enrol_ml_dsa_87_v1 = e.enrol_ml_dsa_87_v1;
  }
  if (keySeq === null) {
    if (Object.hasOwn(e, "seq")) return stray("seq_mismatch");
  } else {
    if (e.seq !== keySeq) return stray("seq_mismatch");
    record.seq = keySeq;
  }
  if (raw.length > MAX_RECORD_BYTES) {
    const parsedBody = parseCanonical(body);
    const kind = parsedBody.ok && isObject(parsedBody.value) ? parsedBody.value.kind : null;
    if (!isAuthorityKind(kind) || raw.length > sizeCapFor(kind)) return stray("too_large");
  }
  return { ok: true, record: Object.freeze(record) };
}

// ---------------------------------------------------------------------------------------------------------------
// What each kind's envelope carries.

export interface EnvelopeRule {
  readonly sig: "required" | "absent";
  readonly ceremonies: "required" | "absent";
}

const SIGNED: EnvelopeRule = Object.freeze({ sig: "required", ceremonies: "absent" });
const ENROLS: EnvelopeRule = Object.freeze({ sig: "absent", ceremonies: "required" });

// Genesis, regenesis and keeper.accept introduce keys and carry no `sig`. credential.add is signed by a live key of
// the same keeper and carries the new key's ceremony. Every other kind is signed and introduces no key.
export const ENVELOPE_RULES: Readonly<Record<AuthorityKind, EnvelopeRule>> = Object.freeze(
  Object.fromEntries(
    Object.keys(KIND_CLASSES).map((kind) => {
      if (kind === "genesis" || kind === "regenesis" || kind === "keeper.accept") return [kind, ENROLS];
      if (kind === "credential.add") return [kind, Object.freeze({ sig: "required", ceremonies: "required" })];
      return [kind, SIGNED];
    }),
  ) as Record<AuthorityKind, EnvelopeRule>,
);

// The envelope matches the kind and the class the fold computed: `sig` and `ceremonies` present or absent as the
// kind's rule says, and `cosig` only on a stand-down, signed by a different credential than `sig`. Whether the
// signatures verify, and whether the ceremonies match the credentials the body claims, are later checks.
export function checkEnvelope(
  record: AuthorityRecord,
  kind: AuthorityKind,
  cls: KindClass,
): "envelope_mismatch" | null {
  if (!isAuthorityKind(kind) || !KIND_CLASSES[kind].includes(cls)) return "envelope_mismatch";
  const rule = ENVELOPE_RULES[kind];
  if ((record.sig !== undefined) !== (rule.sig === "required")) return "envelope_mismatch";
  if ((record.ceremonies !== undefined) !== (rule.ceremonies === "required")) return "envelope_mismatch";
  if (record.cosig !== undefined) {
    if (cls !== "standdown" || record.sig === undefined) return "envelope_mismatch";
    if (record.cosig.credential_id === record.sig.credential_id) return "envelope_mismatch";
  }
  return null;
}
