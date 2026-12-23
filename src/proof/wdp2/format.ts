import { createHash } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import type { KeeperSig } from "../../authority/kernel/record.js";
import type { SigningParty } from "../../authority/kernel/webauthn.js";
import type { DrillStatement } from "../../authority/words/proof-statement.js";

export {
  HOLD_REASON_WORDS,
  KNOWN_DRILLS,
  MAX_STATEMENT_CHARS,
  MAX_VALIDITY_S,
  MIN_ORDER_LEAD_S,
  PLAN_HOLD_S,
} from "../../authority/words/proof-statement.js";

// The `.wdproof` file, format WDP2: one canonical JSON object that carries a wd.proof/2 statement, the two keeper
// records that sign it (the applied `proof.order` and the `proof.seal` over the statement's SHA-256, each with its
// passkey assertion), the keys that made those two signatures and the install's signing page. Anyone can check it
// offline: the file holds everything the signatures cover, and nothing a check does not cover.
//
//   format     "WDP2"
//   statement  the wd.proof/2 statement (src/proof/drill/statement.ts)
//   order      { body_c14n, sig }: the proof.order record's exact signed text and its keeper's WebAuthn assertion
//   seal       { body_c14n, sig }: the proof.seal record's exact signed text and its keeper's WebAuthn assertion
//   keepers    1 or 2 keys, ascending by credential id, exactly those the two assertions name:
//              { keeper, credential_id, alg, spki, backup_eligible } as the install enrolled them
//   party      { rp_id, origin }: the install's signing relying party and origin, from genesis
//
// The verifiers (verify.ts for the product, wdproof-verify.mjs stand-alone and in the browser) run the same steps in
// the same order and give the same code; __fixtures__/wdproof-vectors.v2.json holds them to it.

export const WDP2_FORMAT = "WDP2";
export const MAX_WDPROOF2_BYTES = 256 * 1024;
export const MAX_KEEPERS = 2;

export interface WdproofRecord {
  readonly body_c14n: string;
  readonly sig: KeeperSig;
}

export interface WdproofKeeper {
  readonly keeper: string;
  readonly credential_id: string;
  readonly alg: number;
  /** DER SubjectPublicKeyInfo, unpadded base64url. */
  readonly spki: string;
  readonly backup_eligible: boolean;
}

export interface Wdproof2 {
  readonly format: typeof WDP2_FORMAT;
  readonly statement: DrillStatement;
  readonly order: WdproofRecord;
  readonly seal: WdproofRecord;
  readonly keepers: readonly WdproofKeeper[];
  readonly party: SigningParty;
}

/** The steps in the order they run, with the sentence a verifier says when a step passed. */
export const WDP2_STEPS = Object.freeze([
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
] as const);

export type Wdp2Step = (typeof WDP2_STEPS)[number][0];

/**
 * Every failure code in the order the checks run, with its step and its one plain sentence. `cannot_check_here` is
 * the stand-alone verifier's alone (a browser without the key's algorithm); the product verifier never gives it.
 */
export const WDP2_CODES = Object.freeze([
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
] as const);

export type Wdp2Code = (typeof WDP2_CODES)[number][0];

export const sentenceOf = (code: Wdp2Code): string =>
  (WDP2_CODES.find(([c]) => c === code) as (typeof WDP2_CODES)[number])[2];

/** Where a step's sentence names the signing origin the file lists (an `https://` origin that passed its pattern). */
export const ORIGIN_SLOT = "<origin>";

/**
 * The sentences of every step before `step` (every step when `step` is null): what a failure at `step` still checked.
 * `origin` is the file's signing origin; only the signatures step names it, and it is read before that step runs.
 */
export function passedBefore(step: Wdp2Step | null, origin: string): string[] {
  const i = step === null ? WDP2_STEPS.length : WDP2_STEPS.findIndex(([s]) => s === step);
  return WDP2_STEPS.slice(0, i).map(([, sentence]) => sentence.replace(ORIGIN_SLOT, origin));
}

/**
 * What a passed file shows of the install, said every time it passes: the signed records' full text carries the hub
 * account id, the drill's account and Region, the install id, the approvers' keeper ids and the signing host.
 */
export const DISCLOSURE =
  "This file shows AWS account ids, the Region, the install and approver ids and the signing host.";

/** The first line a verifier prints when every offline step passed but the release is not checked: never "verified". */
export const OFFLINE_HEADLINE = "Signatures valid, release not checked.";

export const stepOf = (code: Wdp2Code): Wdp2Step =>
  (WDP2_CODES.find(([c]) => c === code) as (typeof WDP2_CODES)[number])[1];

export class Wdp2TooLarge extends Error {
  constructor(readonly bytes: number) {
    super(`a .wdproof file is at most ${MAX_WDPROOF2_BYTES} bytes; this one would be ${bytes}`);
    this.name = "Wdp2TooLarge";
  }
}

/**
 * The file's bytes: the canonical JSON of the envelope, keepers ascending by credential id. Throws when the parts do
 * not fit in 256 KiB or hold a value outside canonical JSON. The verifier, not this, decides whether the parts
 * verify.
 */
export function writeWdproof(f: Omit<Wdproof2, "format">): Uint8Array {
  const keepers = [...f.keepers].sort((a, b) =>
    a.credential_id < b.credential_id ? -1 : a.credential_id > b.credential_id ? 1 : 0,
  );
  const bytes = new TextEncoder().encode(canon({ format: WDP2_FORMAT, ...f, keepers }));
  if (bytes.length > MAX_WDPROOF2_BYTES) throw new Wdp2TooLarge(bytes.length);
  return bytes;
}

/** SHA-256 hex of a key's DER SPKI: what the domain's `_wardensec-proof` TXT record names. */
export function spkiSha256(spkiBase64url: string): string {
  return createHash("sha256").update(Buffer.from(spkiBase64url, "base64url")).digest("hex");
}

/** The DNS TXT record a domain publishes to bind a seal's key: name and value. */
export function dnsRecord(domain: string, sealSpkiSha256: string): { readonly name: string; readonly value: string } {
  return { name: `_wardensec-proof.${domain}`, value: `v=wdp2; key=${sealSpkiSha256}` };
}
