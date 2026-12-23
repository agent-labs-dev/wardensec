// Regenesis: recovery when every keeper lost every key.
//
// A regenesis claim is `RegenesisBody {header, recovery {code}, keeper {keeper_id, email_hmac, display,
// credentials[1..3]}, reason, carry: "policy" | "none"}` with one ceremony per credential and no `sig`. It is exactly
// linked, written at the current epoch, and its actor is the new keeper. The kernel checks, at the claim's position:
//   - the recovery code hashes, under its own domain, to the commitment the chain signed at the claim's position;
//   - through maturity, the code also hashes to the hub tag `wardensec:recovery-commitment`;
//   - when a Witness is bound, a verified Witness checkpoint no older than 24 hours at the claim's LastModified carries
//     the same commitment and names this claim as its head or in a signed notice;
//   - the code was never used by an earlier claim, whatever became of it;
//   - the ceremonies (keepers.ts enrolAll), against the roster it would replace: a credential id or key that was ever
//     held is never enrolled again.
// The hub tag and the Witness checkpoint are read as they stand at the fold; a refusal by either refuses the claim
// alone and never its place in the chain (judgeClaimGates).
// The claim then waits its `recovery.lock_days` (7 to 30) from its own LastModified (locks.ts). Any live keeper of
// the current epoch may veto it, frozen or not; a veto of a claim is restraint and never countermandable;
// interference inside the window voids it. While it waits every fold raises AUTHORITY_RECOVERY_PENDING; a vetoed
// claim burns its code and raises AUTHORITY_RECOVERY_VETOED until the owner clears the hub commitment.
//
// When it takes effect: epoch n + 1 with the claim's raw hash as `epoch_root`, every earlier credential revoked and
// tombstoned, every earlier keeper removed, the new keeper confirmed, quorums at their floors, every other waiting
// record void, freezes ended. `carry: "policy"` keeps the effective policy and each quieting decision to its own
// expiry; `"none"` returns to the defaults. AUTHORITY_RECOVERED. The fold applies all of that; this file reads the
// claim, judges it and builds the new roster.
//
// The recovery commitment also lives in the signed chain: genesis `recovery.commitment` or a matured `recovery.set`,
// both keeper-signed while the keepers still held keys. Every fold judges every claim against the signed commitment at
// its position and against the used codes, however old the claim is, so a claim that was refused while fresh is
// never accepted later. Elapsed time supplies no evidence of prior approval by the hub or Witness.
// Until there is a durable receipt, each replay must verify both applicable gates. A claim that takes effect
// burns the signed commitment; the new epoch signs a new one with `recovery.set`. A refused claim raises
// AUTHORITY_RECOVERY_REFUSED for the longest wait a claim may ask for.
//
// The input is attacker-controlled. Nothing here throws for any body. This file imports only sibling kernel files.

import { HEADER_FIELDS, readBody } from "./body.js";
import { hasHiddenChar } from "./canon.js";
import type { AwsInstant } from "./clock.js";
import { readClaims } from "./enrol.js";
import { type Commitments, codeCommitment } from "./genesis.js";
import {
  type EnrolEnv,
  enrolAll,
  type Keeper,
  type KeeperResult,
  type LifecycleRecord,
  type Roster,
} from "./keepers.js";
import type { Json } from "./strictjson.js";
import { type Checkpoint, RECOVERY_CHECKPOINT_MAX_AGE_MS } from "./witness.js";

/** The domain a recovery code is hashed under: sha256("wardensec.recovery.v1\0" ‖ code). */
export const RECOVERY_DOMAIN = "wardensec.recovery.v1\u0000";
export const CARRY = Object.freeze(["policy", "none"] as const);
export type Carry = (typeof CARRY)[number];

export const REGENESIS_REFUSALS = Object.freeze([
  "bad_claim",
  "recovery_unread",
  "no_recovery_commitment",
  "recovery_mismatch",
  "code_used",
  "recovery_not_signed",
  "recovery_signed_mismatch",
  "witness_checkpoint_missing",
  "witness_commitment_mismatch",
] as const);
export type RegenesisRefusal = (typeof REGENESIS_REFUSALS)[number];

export interface RegenesisClaim {
  /** sha256 of the code under RECOVERY_DOMAIN. */
  readonly commitment: string;
  readonly keeper_id: string;
  readonly carry: Carry;
}

type JsonObject = { readonly [key: string]: Json };

const KEEPER_ID = /^k_[0-9A-HJKMNP-TV-Z]{26}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const FIELDS = ["recovery", "keeper", "reason", "carry"] as const;
const HEADER: ReadonlySet<string> = new Set(HEADER_FIELDS);

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isText(v: unknown, max: number): v is string {
  if (typeof v !== "string" || hasHiddenChar(v)) return false;
  let chars = 0;
  for (const _ of v) {
    chars += 1;
    if (chars > max) return false;
  }
  return chars >= 1;
}

export function recoveryCommitment(code: unknown): string | null {
  return codeCommitment(RECOVERY_DOMAIN, code);
}

/** Reads a regenesis claim's own fields. The credentials are enrolled by `foundRegenesis`. */
export function readRegenesis(bodyC14n: string): { readonly ok: true; readonly claim: RegenesisClaim } | null {
  const r = readBody(bodyC14n);
  if (!r.ok || r.header.kind !== "regenesis") return null;
  const b = r.body;
  const own = Object.keys(b).filter((k) => !HEADER.has(k));
  if (own.length !== FIELDS.length || !FIELDS.every((f) => Object.hasOwn(b, f))) return null;
  const { recovery, keeper, reason, carry } = b;
  if (!isObject(recovery) || Object.keys(recovery).length !== 1 || !Object.hasOwn(recovery, "code")) return null;
  const commitment = recoveryCommitment(recovery.code);
  if (commitment === null) return null;
  if (!isObject(keeper) || Object.keys(keeper).length !== 4) return null;
  const { keeper_id, email_hmac, display } = keeper;
  if (typeof keeper_id !== "string" || !KEEPER_ID.test(keeper_id) || keeper_id !== r.header.actor) return null;
  if (typeof email_hmac !== "string" || !SHA256_HEX.test(email_hmac) || !isText(display, 64)) return null;
  if (!Object.hasOwn(keeper, "credentials") || !isText(reason, 200)) return null;
  if (carry !== "policy" && carry !== "none") return null;
  return { ok: true, claim: Object.freeze({ commitment, keeper_id, carry }) };
}

export interface ClaimContext {
  readonly claim: RegenesisClaim;
  /** The raw hub record the Witness must identify, not just the reusable commitment. */
  readonly record: { readonly seq: number | null; readonly hash: string };
  /** The recovery commitment the chain had signed (genesis or a matured `recovery.set`) at the claim's position. */
  readonly signed: string | null;
  readonly commitments: Commitments;
  /** A Witness is bound at the claim's position. */
  readonly witness_bound: boolean;
  /** The newest verified Witness checkpoint, or null. */
  readonly checkpoint: Checkpoint | null;
  readonly lm: AwsInstant;
  /** Commitments of every earlier claim. */
  readonly used: ReadonlySet<string>;
}

/**
 * Judges a claim's code at its position against the chain alone: the signed commitment and the used codes, on every
 * fold however old the claim. A claim refused here has no place in the chain.
 */
export function judgeClaimCode(c: Pick<ClaimContext, "claim" | "signed" | "used">): RegenesisRefusal | null {
  if (c.used.has(c.claim.commitment)) return "code_used";
  if (c.signed === null) return "recovery_not_signed";
  if (c.signed !== c.claim.commitment) return "recovery_signed_mismatch";
  return null;
}

/**
 * Judges the gates outside the chain through maturity: the hub tag and, once a Witness is bound, a fresh Witness
 * checkpoint. The fold reads them as they stand now, which is all it can know of them at the claim's position, so a
 * refusal here touches the claim alone: the claim keeps its place in the chain, every record linked after it still
 * links and applies, a veto still lands on it, and its code is spent.
 */
export function judgeClaimGates(
  c: Pick<ClaimContext, "claim" | "record" | "commitments" | "witness_bound" | "checkpoint" | "lm">,
): RegenesisRefusal | null {
  const tag = c.commitments.recovery;
  if (tag === "unread") return "recovery_unread";
  if (tag === null) return "no_recovery_commitment";
  if (tag !== c.claim.commitment) return "recovery_mismatch";
  if (c.witness_bound) {
    const cp = c.checkpoint;
    if (cp === null || cp.at < c.lm - RECOVERY_CHECKPOINT_MAX_AGE_MS) return "witness_checkpoint_missing";
    if (cp.recovery_commitment !== c.claim.commitment) return "witness_commitment_mismatch";
    const atHead = cp.head_seq === c.record.seq && cp.head_hash === c.record.hash;
    if (!atHead && !cp.notices.some((n) => n.record_hash === c.record.hash && n.sent_at <= cp.at)) {
      return "witness_checkpoint_missing";
    }
  }
  return null;
}

/** Both judgements, the chain's first: what a claim answers at its position. */
export function judgeClaim(c: ClaimContext): RegenesisRefusal | null {
  return judgeClaimCode(c) ?? judgeClaimGates(c);
}

/**
 * The roster after a claim takes effect: every earlier credential revoked and tombstoned, every earlier keeper
 * removed, invites gone, the claim's keeper confirmed with its new credentials. Enrolment is judged against the roster
 * being replaced, so no key that was ever held comes back.
 */
export function foundRegenesis(roster: Roster, rec: LifecycleRecord, env: EnrolEnv): KeeperResult {
  const r = readBody(rec.body_c14n);
  const read = readRegenesis(rec.body_c14n);
  if (!r.ok || read === null) return { ok: false, reason: "bad_body" };
  const claims = readClaims(r.body);
  if (!claims.ok) return { ok: false, reason: claims.reason };
  const enrolled = enrolAll(roster, rec, r.body, claims.claims, env);
  if (!enrolled.ok) return enrolled;
  const keeper = r.body.keeper as JsonObject;
  const ended: string[] = [];
  const endedSpkis: string[] = [];
  const old: Keeper[] = [];
  for (const k of roster.keepers) {
    for (const c of k.credentials) {
      if (c.state === "revoked") continue;
      ended.push(c.credential_id);
      endedSpkis.push(c.spki);
    }
    if (k.keeper_id === read.claim.keeper_id) continue;
    old.push(
      Object.freeze({
        ...k,
        state: "removed" as const,
        removed_seq: k.removed_seq ?? rec.seq,
        credentials: Object.freeze(k.credentials.map((c) => Object.freeze({ ...c, state: "revoked" as const }))),
      }),
    );
  }
  const founder: Keeper = Object.freeze({
    keeper_id: read.claim.keeper_id,
    email_hmac: keeper.email_hmac as string,
    display: keeper.display as string,
    state: "confirmed" as const,
    credentials: Object.freeze(enrolled.credentials.map((c) => Object.freeze({ ...c }))),
    accept: null,
    confirmed_seq: rec.seq,
    removed_seq: null,
  });
  return Object.freeze({
    ok: true as const,
    subject: null,
    roster: Object.freeze({
      keepers: Object.freeze([...old, founder]),
      invites: Object.freeze([]),
      tombstoned_ids: Object.freeze([...roster.tombstoned_ids, ...ended]),
      tombstoned_spkis: Object.freeze([...roster.tombstoned_spkis, ...endedSpkis]),
      deny_aaguids: roster.deny_aaguids,
    }),
  });
}

// ---------------------------------------------------------------------------------------------------------------
// The recovery doors and the resume rule after a recovery.

/**
 * Whether a `defend.resume` waits the after-recovery lock row (`defend.resume.after_recovery`: no lock with two
 * keepers, one hour solo): a regenesis took effect in this generation and Defend stands paused by it. A new generation
 * carries no pause: its first signature turns Defend on as any genesis does.
 */
export function resumeAfterRecovery(state: { readonly defend_paused_by_recovery: boolean }): boolean {
  return state.defend_paused_by_recovery;
}

export type RecoveryDoorId =
  | "spare_revokes_lost"
  | "spare_revokes_copy"
  | "regenesis"
  | "new_generation"
  | "new_generation_with_witness_holder";

export interface RecoveryDoor {
  readonly id: RecoveryDoorId;
  readonly situation: string;
  readonly path: string;
  readonly wait: string;
  /** Whether the launch release offers it (one path back when every key is lost, the new generation). */
  readonly offered_v1: boolean;
}

/** The rows, in its order. */
export const RECOVERY_DOORS: readonly RecoveryDoor[] = Object.freeze([
  Object.freeze({
    id: "spare_revokes_lost",
    situation: "Lost one passkey, and you hold a spare",
    path: "Revoke the lost passkey with the spare",
    wait: "none",
    offered_v1: true,
  }),
  Object.freeze({
    id: "spare_revokes_copy",
    situation: "A copy of your passkey is in a thief's hands, and you hold a spare",
    path: "Revoke the copied passkey with the spare. Whoever revokes first keeps the approver. Warden emails the approvers after each revocation",
    wait: "none",
    offered_v1: true,
  }),
  Object.freeze({
    id: "regenesis",
    situation: "Every passkey lost, or a thief revoked the spare",
    path: "Recover and keep your keys' history (starting approvals over)",
    wait: "7 days at least; then Defend is paused and its orders void, and resuming Defend waits 1 hour",
    offered_v1: false,
  }),
  Object.freeze({
    id: "new_generation",
    situation: "One account, with the Watchdog in this account",
    path: "Start approvals over today: the account owner starts over, and your settings are carried across",
    wait: "none, like your first signature",
    offered_v1: true,
  }),
  Object.freeze({
    id: "new_generation_with_witness_holder",
    situation: "A separate Watchdog held by another person",
    path: "Starting approvals over needs both the hub's deploy role and the Watchdog holder",
    wait: "none, like your first signature",
    offered_v1: true,
  }),
] as const);

export interface DoorFacts {
  readonly hub_account_id: string;
  /** The bound Witness's account, or null when none is bound. */
  readonly witness_account_id: string | null;
  /** The most live passkeys any one confirmed keeper holds. */
  readonly max_live_keys: number;
  /** The chain has signed a recovery commitment (genesis or `recovery.set`). */
  readonly recovery_committed: boolean;
}

/**
 * The doors open to this estate now, in RECOVERY_DOORS order. The spare doors need a keeper with two live keys;
 * regenesis needs a signed recovery commitment (and is not offered at launch); the new generation is the owner's alone
 * when the Witness is absent or in this account, and needs the Witness holder when it is elsewhere.
 */
export function recoveryDoors(f: DoorFacts, v1 = true): readonly RecoveryDoor[] {
  const separate = f.witness_account_id !== null && f.witness_account_id !== f.hub_account_id;
  const open: Record<RecoveryDoorId, boolean> = {
    spare_revokes_lost: f.max_live_keys >= 2,
    spare_revokes_copy: f.max_live_keys >= 2,
    regenesis: f.recovery_committed,
    new_generation: !separate,
    new_generation_with_witness_holder: separate,
  };
  return Object.freeze(RECOVERY_DOORS.filter((d) => open[d.id] && (!v1 || d.offered_v1)));
}
