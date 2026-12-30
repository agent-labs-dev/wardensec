// The Witness, as the kernel sees it.
//
// `witness.bind` (root: 24 hours with one approver, 1 hour with two; a Witness in the hub account is accepted) puts the
// Witness's checkpoint key in the ledger. A Witness in the hub account that exists before genesis is named by genesis
// itself (the `witness` field; genesis.ts) and is bound at position 0 with no `witness.bind`. From then on every folder
// verifies the Witness's signed checkpoints with that key and nothing else: a checkpoint is canonical JSON under its
// own `ctx`, signed with ECDSA P-256 over SHA-256 (KMS `ECDSA_SHA_256`, raw message), the signature in strict DER. A
// checkpoint that does not verify is not a checkpoint.
//
// What the fold does with a verified checkpoint:
//   - it names another generation or genesis, or a different hash at a position the fold accepted: WITNESS_DISAGREES;
//   - none newer than 30 minutes (on the early reading): WITNESS_SILENT;
//   - `signing.notice_hold`: a non-floating record is not matured until a checkpoint names its record hash with a
//     `sent_at` at or before the maturity instant (W-A3);
//   - a regenesis claim needs a checkpoint no older than 24 hours at the claim's LastModified carrying the recovery
//     commitment (regenesis.ts).
// Comparing the scanner's recorded `state_sha256` with the Witness's (W-A5) is the Witness's and the run record's.
//
// The input is attacker-controlled. Nothing here throws for any checkpoint or body. This file imports only sibling
// kernel files.

import { HEADER_FIELDS } from "./body.js";
import { hasHiddenChar, parseCanonical } from "./canon.js";
import { type AwsInstant, parseUtcSeconds } from "./clock.js";
import { INTRINSICS, utf8 } from "./intrinsics.js";
import { decodeBase64url } from "./license.js";
import type { Json } from "./strictjson.js";
import { isStrictDerEcdsa, keeperKeyFromSpki, rsaSpkiBits } from "./webauthn.js";

export const CHECKPOINT_CTX = "wardensec.witness.checkpoint.v1";
/** A checkpoint older than this is silence (W-A8). */
export const WITNESS_SILENT_MS = 30 * 60_000;
/** A regenesis needs a checkpoint at most this old at its LastModified. */
export const RECOVERY_CHECKPOINT_MAX_AGE_MS = 24 * 3_600_000;
export const MAX_NOTICES = 10_000;
export const MAX_CHECKPOINT_BYTES = 2 * 1024 * 1024;

export interface WitnessBinding {
  readonly account_id: string;
  readonly region: string;
  /** DER SubjectPublicKeyInfo of the Witness's P-256 checkpoint key, base64url. */
  readonly checkpoint_spki: string;
  readonly notice_policy_sha256: string;
  /** The extension. Always present on a `witness.bind`; a carried genesis binding may omit all four. The courier's
   * P-256 key, which signs webhooks and mail.
   */
  readonly courier_spki?: string;
  /** The address key (RSA 3,072): channels are sealed to it and only the courier opens them. */
  readonly address_spki?: string;
  /** sha256 of the seed stack the Witness built itself from. */
  readonly seed_sha256?: string;
  /** The role keepers use to read the Witness account, in that account. */
  readonly keeper_role_arn?: string;
}

export interface Notice {
  readonly record_hash: string;
  readonly sent_at: number;
}

export interface Checkpoint {
  readonly generation: number;
  readonly genesis_hash: string;
  readonly recovery_commitment: string | null;
  readonly head_seq: number;
  readonly head_hash: string;
  readonly state_sha256: string;
  readonly notices: readonly Notice[];
  readonly at: number;
  readonly account_id: string;
}

/** A checkpoint as the reader fetched it: the exact signed text and its signature. */
export interface SignedCheckpoint {
  readonly body: string;
  readonly signature: string;
}

export const CHECKPOINT_REFUSALS = Object.freeze(["bad_checkpoint", "bad_key", "bad_signature"] as const);
export type CheckpointRefusal = (typeof CHECKPOINT_REFUSALS)[number];

export type CheckpointResult =
  | { readonly ok: true; readonly checkpoint: Checkpoint }
  | { readonly ok: false; readonly reason: CheckpointRefusal };

type JsonObject = { readonly [key: string]: Json };

const SHA256_HEX = /^[0-9a-f]{64}$/;
const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
const CHECKPOINT_FIELDS = [
  "ctx",
  "generation",
  "genesis_hash",
  "recovery_commitment",
  "head_seq",
  "head_hash",
  "state_sha256",
  "notices",
  "at",
  "account_id",
] as const;

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function exactly(o: JsonObject, fields: readonly string[]): boolean {
  const keys = Object.keys(o);
  return keys.length === fields.length && fields.every((f) => Object.hasOwn(o, f));
}

function isInt(v: unknown, lo: number, hi: number): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= lo && v <= hi;
}

const HEADER: ReadonlySet<string> = new Set(HEADER_FIELDS);

const BINDING_FIELDS = ["account_id", "region", "checkpoint_spki", "notice_policy_sha256"] as const;
const EXTENSION_FIELDS = ["courier_spki", "address_spki", "seed_sha256", "keeper_role_arn"] as const;
const BIND_FIELDS = [...BINDING_FIELDS, ...EXTENSION_FIELDS] as const;
/** The address key is KMS `RSA_3072`. */
export const ADDRESS_KEY_BITS = 3072;
const ROLE = /^arn:aws:iam::(\d{12}):role(\/[A-Za-z0-9+=,.@_-]{1,64}){1,8}$/;

/** A `witness.bind` body's own fields: the four of the authority design and the four of the extension, or null. */
export function readWitnessBind(body: JsonObject): WitnessBinding | null {
  const own = Object.keys(body).filter((k) => !HEADER.has(k));
  if (own.length !== BIND_FIELDS.length || !BIND_FIELDS.every((f) => Object.hasOwn(body, f))) return null;
  return bindingOf(body);
}

/**
 * The genesis `witness` field: exactly the four fields, or the four and the whole extension, or null. A colocated
 * Witness named by genesis is bound at position 0 and needs no `witness.bind`.
 */
export function readWitnessBinding(v: Json | undefined): WitnessBinding | null {
  if (!isObject(v) || !(exactly(v, BINDING_FIELDS) || exactly(v, BIND_FIELDS))) return null;
  return bindingOf(v);
}

function p256(text: unknown): boolean {
  const spki = typeof text === "string" ? decodeBase64url(text) : null;
  return spki !== null && keeperKeyFromSpki(-7, spki) !== null;
}

function bindingOf(body: JsonObject): WitnessBinding | null {
  const { account_id, region, checkpoint_spki, notice_policy_sha256 } = body;
  if (typeof account_id !== "string" || !ACCOUNT.test(account_id)) return null;
  if (typeof region !== "string" || region.length > 32 || !REGION.test(region)) return null;
  if (typeof notice_policy_sha256 !== "string" || !SHA256_HEX.test(notice_policy_sha256)) return null;
  if (typeof checkpoint_spki !== "string" || !p256(checkpoint_spki)) return null;
  const base = { account_id, region, checkpoint_spki, notice_policy_sha256 };
  if (!Object.hasOwn(body, "courier_spki")) return Object.freeze(base);
  const { courier_spki, address_spki, seed_sha256, keeper_role_arn } = body;
  if (typeof courier_spki !== "string" || !p256(courier_spki) || courier_spki === checkpoint_spki) return null;
  const address = typeof address_spki === "string" ? decodeBase64url(address_spki) : null;
  if (address === null || rsaSpkiBits(address) !== ADDRESS_KEY_BITS || keeperKeyFromSpki(-257, address) === null) {
    return null;
  }
  if (typeof seed_sha256 !== "string" || !SHA256_HEX.test(seed_sha256)) return null;
  const role = typeof keeper_role_arn === "string" ? ROLE.exec(keeper_role_arn) : null;
  if (role === null || role[1] !== account_id) return null;
  return Object.freeze({
    ...base,
    courier_spki,
    address_spki: address_spki as string,
    seed_sha256,
    keeper_role_arn: keeper_role_arn as string,
  });
}

function readNotices(v: Json | undefined): readonly Notice[] | null {
  if (!Array.isArray(v) || v.length > MAX_NOTICES) return null;
  const out: Notice[] = [];
  for (const n of v as readonly Json[]) {
    if (!isObject(n) || !exactly(n, ["record_hash", "sent_at"])) return null;
    const { record_hash, sent_at } = n;
    if (typeof record_hash !== "string" || !SHA256_HEX.test(record_hash)) return null;
    const at = typeof sent_at === "string" ? parseUtcSeconds(sent_at) : null;
    if (at === null) return null;
    out.push(Object.freeze({ record_hash, sent_at: at }));
  }
  return Object.freeze(out);
}

function readCheckpoint(text: string): Checkpoint | null {
  if (typeof text !== "string" || text.length > MAX_CHECKPOINT_BYTES || hasHiddenChar(text)) return null;
  const parsed = parseCanonical(text);
  if (!parsed.ok || !isObject(parsed.value)) return null;
  const c = parsed.value;
  if (!exactly(c, CHECKPOINT_FIELDS) || c.ctx !== CHECKPOINT_CTX) return null;
  const { generation, genesis_hash, recovery_commitment, head_seq, head_hash, state_sha256, at, account_id } = c;
  if (!isInt(generation, 1, 99) || !isInt(head_seq, 0, 999_999_999_999)) return null;
  for (const h of [genesis_hash, head_hash, state_sha256]) {
    if (typeof h !== "string" || !SHA256_HEX.test(h)) return null;
  }
  if (
    recovery_commitment !== null &&
    (typeof recovery_commitment !== "string" || !SHA256_HEX.test(recovery_commitment))
  ) {
    return null;
  }
  if (typeof account_id !== "string" || !ACCOUNT.test(account_id)) return null;
  const atMs = typeof at === "string" ? parseUtcSeconds(at) : null;
  const notices = readNotices(c.notices);
  if (atMs === null || notices === null) return null;
  return Object.freeze({
    generation,
    genesis_hash: genesis_hash as string,
    recovery_commitment,
    head_seq,
    head_hash: head_hash as string,
    state_sha256: state_sha256 as string,
    notices,
    at: atMs,
    account_id,
  });
}

/** Verifies a checkpoint against the bound key. */
export function verifyCheckpoint(signed: SignedCheckpoint, binding: WitnessBinding): CheckpointResult {
  if (typeof signed !== "object" || signed === null) return { ok: false, reason: "bad_checkpoint" };
  const checkpoint = readCheckpoint(signed.body);
  if (checkpoint === null) return { ok: false, reason: "bad_checkpoint" };
  const spki = decodeBase64url(binding.checkpoint_spki);
  const key = spki === null ? null : keeperKeyFromSpki(-7, spki);
  if (key === null) return { ok: false, reason: "bad_key" };
  const sig = typeof signed.signature === "string" ? decodeBase64url(signed.signature) : null;
  if (sig === null || !isStrictDerEcdsa(sig)) return { ok: false, reason: "bad_signature" };
  let good = false;
  try {
    good = INTRINSICS.verify("sha256", utf8(signed.body), { key, dsaEncoding: "der" }, sig) === true;
  } catch {
    good = false;
  }
  return good ? { ok: true, checkpoint } : { ok: false, reason: "bad_signature" };
}

/** Whether a verified checkpoint names this install: its generation and genesis, from the bound Witness's account. */
export function namesInstall(
  checkpoint: Checkpoint,
  install: { readonly generation: number; readonly genesis_hash: string },
  binding: WitnessBinding,
): boolean {
  return (
    checkpoint.generation === install.generation &&
    checkpoint.genesis_hash === install.genesis_hash &&
    checkpoint.account_id === binding.account_id
  );
}

/**
 * How genesis stands with the Witness: `carried` when genesis named a Witness in the hub account, which binds it at
 * position 0; `checkpoint` when a Witness bound later by `witness.bind` has signed a checkpoint naming this genesis
 * (the readback of a separate Witness's holder); `waiting` otherwise. What genesis carries that needs the Witness (a
 * Defend choice) takes effect only once this is not `waiting`, so a separate Witness's holder keeps the two-person
 * property of genesis.
 */
export type GenesisWitness = "carried" | "checkpoint" | "waiting";

/** `named` is the newest checkpoint verified with the bound key and naming this install (namesInstall), or null. */
export function genesisWitness(carried: boolean, named: Checkpoint | null): GenesisWitness {
  if (carried) return "carried";
  return named === null ? "waiting" : "checkpoint";
}

/** Whether a checkpoint names a record's hash as noticed at or before `atMs`. */
export function noticedBy(checkpoint: Checkpoint | null, recordHash: string, at: AwsInstant): boolean {
  if (checkpoint === null) return false;
  return checkpoint.notices.some((n) => n.record_hash === recordHash && n.sent_at <= at);
}
