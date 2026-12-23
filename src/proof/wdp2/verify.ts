import { isBase64Url, readBody } from "../../authority/kernel/body.js";
import { tryCanon } from "../../authority/kernel/canon.js";
import { parseUtcSeconds } from "../../authority/kernel/clock.js";
import { sha256, utf8, utf8Strict } from "../../authority/kernel/intrinsics.js";
import { readProofOrder, readProofSeal } from "../../authority/kernel/kinds/proof.js";
import { decodeBase64url } from "../../authority/kernel/license.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { type SigningParty, verifyKeeperAssertion } from "../../authority/kernel/webauthn.js";
import {
  type DrillStatement,
  PROOF_STATEMENT_RULES,
  STATEMENT_SCHEMA,
  validateProofStatement,
} from "../../authority/words/proof-statement.js";
import { ed25519PointIsUsable } from "./ed25519.js";
import {
  DISCLOSURE,
  dnsRecord,
  MAX_KEEPERS,
  MAX_STATEMENT_CHARS,
  MAX_WDPROOF2_BYTES,
  MIN_ORDER_LEAD_S,
  passedBefore,
  sentenceOf,
  stepOf,
  WDP2_FORMAT,
  type Wdp2Code,
  type Wdproof2,
  type WdproofKeeper,
} from "./format.js";
import { PROOF_RECORD_NOTE } from "./note.js";
import { proofWords } from "./words.js";

// The product's verifier for a `.wdproof` file (format WDP2): every offline step of PROOF-DESIGN section 3, in its
// order, the first failure named by a code and one plain sentence. The keeper assertions are checked by the kernel's
// own check (kernel/webauthn.ts, verifyKeeperAssertion), called here, never copied; the record bodies are read by the
// kernel's own readers. No clock and no network: the caller passes the instant to judge at. The input is the
// attacker's: nothing here throws for any bytes, and no failure carries input text but the file's signing origin,
// once it has passed its pattern.
//
// The stand-alone verifier (wdproof-verify.mjs) runs the same steps with the same codes, with no dependency. The
// tests establish that the two give the same verdict on every vector of the shared file and on every single-byte
// change of a valid vector; for any other input they establish nothing more.
//
// What a pass shows, offline: the holder of the listed keys signed exactly this order, seal and statement. Anyone can
// make a file for any domain with keys of their own, and it passes every offline step; only the online DNS check binds
// the seal's key to the domain the statement names, so until then the domain is the statement's claim.

export type RecordRole = "order" | "seal";

export interface VerifiedKey {
  readonly role: RecordRole;
  readonly keeper: string;
  readonly credential_id: string;
  readonly alg: number;
  readonly spki_sha256: string;
}

export interface OnlineCheck {
  readonly check: "release_index" | "dns" | "withdrawal";
  readonly sentence: string;
}

type SignatureVerdict =
  | {
      readonly ok: true;
      readonly statement: DrillStatement;
      readonly statement_sha256: string;
      readonly keys: readonly VerifiedKey[];
      /** The domain the statement names: its claim, until the online DNS check binds the seal's key to it. */
      readonly claimed_domain: string;
      /** What the file shows of the install (format.ts DISCLOSURE), said every time it passes. */
      readonly shows: string;
      readonly dns: { readonly name: string; readonly value: string };
      readonly checked: readonly string[];
      /** What the file cannot prove offline: each is online and optional, and never reported as passed. */
      readonly online: readonly OnlineCheck[];
      readonly words: readonly string[];
    }
  | {
      readonly ok: false;
      readonly code: Wdp2Code;
      readonly record: RecordRole | null;
      readonly sentence: string;
      readonly checked: readonly string[];
    };

export type Wdp2Verdict =
  | (Extract<SignatureVerdict, { ok: true }> & { readonly outcome: "verified" })
  | (Omit<Extract<SignatureVerdict, { ok: true }>, "ok"> & {
      readonly ok: false;
      readonly outcome: "partial";
      readonly sentence: "Signatures valid, release not checked.";
    })
  | (Omit<Extract<SignatureVerdict, { ok: false }>, "code"> & {
      readonly outcome: "not_verified";
      readonly code: Wdp2Code | "release_unverified";
    });

/** The release check (the signed release index under the production root) is the caller's: this layer reads no release files. */
export function verifyWdproof2(
  bytes: Uint8Array,
  atMs: number,
  inRelease?: (release: { readonly version: string; readonly release_txt_sha256: string }) => boolean,
): Wdp2Verdict {
  const signatures = verifyWdproof2Signatures(bytes, atMs);
  if (!signatures.ok) return { ...signatures, outcome: "not_verified" };
  if (!inRelease)
    return { ...signatures, ok: false, outcome: "partial", sentence: "Signatures valid, release not checked." };
  if (!inRelease(signatures.statement.release))
    return {
      ok: false,
      outcome: "not_verified",
      code: "release_unverified",
      record: null,
      sentence: "The signed release index does not verify the file's release under the production root.",
      checked: signatures.checked,
    };
  return {
    ...signatures,
    outcome: "verified",
    checked: [...signatures.checked, "The release matches the signed index under the production root."],
    online: signatures.online.filter((entry) => entry.check !== "release_index"),
  };
}

class Refused {
  constructor(
    readonly code: Wdp2Code,
    readonly record: RecordRole | null,
  ) {}
}
const fail = (code: Wdp2Code, record: RecordRole | null = null): never => {
  throw new Refused(code, record);
};
function check(ok: boolean, code: Wdp2Code, record: RecordRole | null = null): asserts ok {
  if (!ok) fail(code, record);
}

const KEEPER_ID = /^k_[0-9A-HJKMNP-TV-Z]{26}$/;
const RP_ID = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const SIG_FIELDS = ["credential_id", "authenticator_data", "client_data_json", "signature"] as const;

type Obj = { readonly [key: string]: Json };
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const keysAre = (v: unknown, keys: readonly string[]): v is Obj =>
  isObj(v) && Object.keys(v).length === keys.length && keys.every((k) => Object.hasOwn(v, k));
const isInt = (v: unknown, lo = 0, hi = Number.MAX_SAFE_INTEGER): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= lo && v <= hi;
const isStr = (v: unknown, re: RegExp): v is string => typeof v === "string" && re.test(v);
const ascendingUnique = (xs: readonly string[]): boolean => xs.every((x, i) => i === 0 || (xs[i - 1] as string) < x);
const ms = (v: string): number => parseUtcSeconds(v) as number;
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const textSha256 = (t: string): string => hex(sha256(utf8(t)));

// ---------------------------------------------------------------------------------------------------------------
// The envelope.

function readEnvelope(doc: Json): Wdproof2 {
  check(keysAre(doc, ["format", "statement", "order", "seal", "keepers", "party"]), "bad_envelope");
  check(doc.format === WDP2_FORMAT && isObj(doc.statement), "bad_envelope");
  for (const r of [doc.order, doc.seal]) {
    check(keysAre(r, ["body_c14n", "sig"]) && typeof r.body_c14n === "string", "bad_envelope");
    const sig = r.sig;
    check(keysAre(sig, SIG_FIELDS) && SIG_FIELDS.every((f) => typeof sig[f] === "string"), "bad_envelope");
  }
  const { party, keepers } = doc;
  check(keysAre(party, ["rp_id", "origin"]) && isStr(party.rp_id, RP_ID) && party.rp_id.length <= 253, "bad_envelope");
  check(party.origin === `https://${party.rp_id}`, "bad_envelope");
  check(Array.isArray(keepers) && keepers.length >= 1 && keepers.length <= MAX_KEEPERS, "bad_envelope");
  for (const k of keepers) {
    check(keysAre(k, ["keeper", "credential_id", "alg", "spki", "backup_eligible"]), "bad_envelope");
    check(isStr(k.keeper, KEEPER_ID) && isBase64Url(k.credential_id) && k.credential_id.length <= 1366, "bad_envelope");
    check(isInt(k.alg, Number.MIN_SAFE_INTEGER) && typeof k.spki === "string" && k.spki.length <= 2048, "bad_envelope");
    check(typeof k.backup_eligible === "boolean", "bad_envelope");
  }
  const env = doc as unknown as Wdproof2;
  const ids = env.keepers.map((k) => k.credential_id);
  check(ascendingUnique(ids), "bad_envelope");
  // The file lists exactly the keys that signed it: a key no signature names would be a part no check covers.
  const used = new Set([env.order.sig.credential_id, env.seal.sig.credential_id]);
  check(
    ids.every((id) => used.has(id)),
    "bad_envelope",
  );
  return env;
}

// ---------------------------------------------------------------------------------------------------------------
// The records, read by the kernel. A proof record always carries an exact (`prev`) link: its class adds power or
// grants nothing, and neither floats.

function readRecordAs(text: string, kind: "proof.order" | "proof.seal") {
  const r = readBody(text);
  if (!r.ok || r.header.kind !== kind || r.header.link === null || !("prev" in r.header.link)) return null;
  // The one fixed note the console writes: a file carries no free text of the signer's.
  return r.header.note === PROOF_RECORD_NOTE ? r : null;
}

function readOrderRecord(text: string) {
  const r = readRecordAs(text, "proof.order");
  const created = r === null ? null : parseUtcSeconds(r.header.created);
  if (r === null || created === null) return null;
  const order = readProofOrder(r.body, created);
  if (order === null) return null;
  // A test run is one account, one Region and no cluster.
  const { accounts, regions, clusters } = order.scope;
  return accounts.length === 1 && regions.length === 1 && clusters.length === 0 ? { header: r.header, order } : null;
}

function readSealRecord(text: string) {
  const r = readRecordAs(text, "proof.seal");
  if (r === null) return null;
  const seal = readProofSeal(r.body);
  return seal === null ? null : { header: r.header, seal };
}

// ---------------------------------------------------------------------------------------------------------------
// The verifier.

/**
 * The hook for the further timing the drill's signed records may show: each standing order's lock (effective time
 * minus decision time) and the act's hold, against production's least values. The file carries no record that shows
 * them yet, so this checks nothing more; a check added here refuses at the timing step, as the stand-alone verifier's
 * drillRecordTiming must.
 */
function drillRecordTiming(_order: NonNullable<ReturnType<typeof readOrderRecord>>, _st: DrillStatement): void {
  // No record in the file shows more timing yet.
}

function onlineChecks(st: DrillStatement, sealKeySha256: string): OnlineCheck[] {
  const dns = dnsRecord(st.subject.domain, sealKeySha256);
  return [
    {
      check: "release_index",
      sentence: `Not checked offline: that release ${st.release.version} is in Warden's signed release index.`,
    },
    { check: "dns", sentence: `Not checked offline: that the DNS TXT record ${dns.name} reads "${dns.value}".` },
    {
      check: "withdrawal",
      sentence: "Not checked offline: that the Proof has not been withdrawn from Warden's Proof log.",
    },
  ];
}

/**
 * Verifies one `.wdproof` file at an instant (epoch milliseconds). Never throws for any bytes; a non-integer instant
 * is a caller's error and throws.
 */
export function verifyWdproof2Signatures(bytes: Uint8Array, atMs: number): SignatureVerdict {
  if (!Number.isSafeInteger(atMs)) throw new TypeError("the instant is epoch milliseconds");
  const seen = { origin: "" };
  try {
    return verifyInner(bytes, atMs, seen);
  } catch (e) {
    if (!(e instanceof Refused)) throw e;
    return Object.freeze({
      ok: false,
      code: e.code,
      record: e.record,
      sentence: sentenceOf(e.code),
      checked: passedBefore(stepOf(e.code), seen.origin),
    });
  }
}

function decodeFile(bytes: Uint8Array): Json {
  check(bytes.length <= MAX_WDPROOF2_BYTES, "too_large");
  let text: string;
  try {
    text = utf8Strict(bytes);
  } catch {
    return fail("not_strict_json");
  }
  const parsed = parseStrict(text);
  check(parsed.ok, "not_strict_json");
  const again = tryCanon(parsed.value);
  check(again.ok && again.text === text, "not_canonical");
  return parsed.value;
}

function verifyInner(bytes: Uint8Array, atMs: number, seen: { origin: string }): SignatureVerdict {
  const env = readEnvelope(decodeFile(bytes));
  seen.origin = env.party.origin;
  const canonical = tryCanon(env.statement);
  check(canonical.ok, "bad_statement");
  check(canonical.text.length <= MAX_STATEMENT_CHARS, "statement_too_large");
  const checked = validateProofStatement(env.statement, PROOF_STATEMENT_RULES, parseUtcSeconds);
  if (!checked.ok) return fail(checked.code);
  const st = checked.statement;

  const order = readOrderRecord(env.order.body_c14n);
  check(order !== null, "bad_order");
  const seal = readSealRecord(env.seal.body_c14n);
  check(seal !== null, "bad_seal");

  const statementSha256 = textSha256(canonical.text);
  check(seal.seal.statement_sha256 === statementSha256, "statement_not_sealed");
  const orderSha256 = textSha256(env.order.body_c14n);
  check(seal.seal.ref.body_sha256 === orderSha256, "seal_not_for_order");
  const sameInstall = (["instance_id", "hub_account_id", "generation"] as const).every(
    (f) => order.header[f] === seal.header[f],
  );
  check(sameInstall, "seal_not_for_order");

  check(st.id === order.order.run_id && st.drill.sha256 === order.order.pack_sha256, "order_mismatch");
  check(st.order.record_sha256 === orderSha256, "order_mismatch");
  check(st.order.not_before === order.order.not_before && st.order.expires === order.order.expires, "order_mismatch");

  const sealed = ms(seal.header.created);
  check(sealed >= ms(st.window.ended) && sealed >= ms(st.validity.issued), "seal_too_early");

  const keys: VerifiedKey[] = [];
  const records = [
    ["order", env.order, order.header.actor],
    ["seal", env.seal, seal.header.actor],
  ] as const;
  for (const [role, record, actor] of records) {
    const listed = env.keepers.find((k) => k.credential_id === record.sig.credential_id);
    check(listed !== undefined, "key_not_listed", role);
    check(listed.keeper === actor, "actor_mismatch", role);
    const r = assertion(record.sig, record.body_c14n, listed, env.party);
    if (r !== null) fail(r, role);
    const spki = decodeBase64url(listed.spki) as Uint8Array;
    keys.push({
      role,
      keeper: listed.keeper,
      credential_id: listed.credential_id,
      alg: listed.alg,
      spki_sha256: hex(sha256(spki)),
    });
  }

  check(st.schema === STATEMENT_SCHEMA, "scratch");
  check(ms(st.window.first_move) - ms(order.header.created) >= MIN_ORDER_LEAD_S * 1000, "order_too_recent");
  drillRecordTiming(order, st);
  check(ms(st.validity.issued) <= atMs, "not_yet_valid");
  check(atMs < ms(st.validity.expires), "expired");

  const sealKey = (keys[1] as VerifiedKey).spki_sha256;
  return Object.freeze({
    ok: true,
    statement: st,
    statement_sha256: statementSha256,
    keys,
    claimed_domain: st.subject.domain,
    shows: DISCLOSURE,
    dns: dnsRecord(st.subject.domain, sealKey),
    checked: passedBefore(null, env.party.origin),
    online: onlineChecks(st, sealKey),
    words: proofWords(st, false),
  });
}

/**
 * The kernel's assertion check (steps 3 to 7) for one record, or the refusal. Offline there is no counter mark: the
 * mark is empty, so the counter rule (step 8) always passes, as it does for any first signature. The stored key class
 * is the one the listed backup flag implies, so step 5 holds the assertion's flag to the listed key's. An Ed25519 key
 * or R that is a small-order point or not canonical is refused here (ed25519.ts), at the place the stand-alone
 * verifier refuses it: the key where the key is read, R where the signature is verified.
 */
function assertion(
  sig: Wdproof2["order"]["sig"],
  bodyC14n: string,
  listed: WdproofKeeper,
  party: SigningParty,
): Wdp2Code | null {
  const r = verifyKeeperAssertion({
    sig,
    body_c14n: bodyC14n,
    last_modified_ms: 0,
    credential: {
      credential_id: listed.credential_id,
      alg: listed.alg,
      spki: listed.spki,
      backup_eligible: listed.backup_eligible,
      key_class: listed.backup_eligible ? "synced" : "device_bound",
    },
    mark: { last_counter: 0, last_counter_at: 0 },
    party,
  });
  if (listed.alg === -8 && (r.ok || r.reason === "bad_signature")) {
    // The kernel read the key and reached the signature: the key is 44 bytes of SPKI, its point the last 32.
    const point = (decodeBase64url(listed.spki) as Uint8Array).subarray(12);
    if (!ed25519PointIsUsable(point)) return "bad_key";
    const signature = decodeBase64url(sig.signature);
    if (r.ok && !(signature !== null && ed25519PointIsUsable(signature.subarray(0, 32)))) return "bad_signature";
  }
  if (r.ok) return null;
  // Records were read before this check, and the key was found by its credential id, so the kernel cannot answer
  // bad_body or credential_mismatch here; with an empty mark it cannot answer a counter refusal either.
  switch (r.reason) {
    case "credential_mismatch":
    case "bad_body":
    case "counter_not_increasing":
    case "key_cloned":
      throw new Error(`the kernel answered ${r.reason} where it cannot`);
    default:
      return r.reason;
  }
}
