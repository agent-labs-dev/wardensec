// A new generation: the account owner's fast recovery door. Act A18 moves the hub to `AuthorityGeneration + 1`, which
// makes a new authority bucket; the old bucket is retained, locked and readable. The new genesis may carry the old
// generation's effective policy by its head hash:
//
//   carry: { generation, head_sha256 }
//
// `generation` is the one just before the new genesis's own, and `head_sha256` the raw hash of the old chain's head
// the founder was shown (setup/recover.ts `carryOf`). The fold of the new generation reads the old bucket
// (`FoldInput.previous`), keeps exactly the records up to and including that head (`truncateToHead`: hub positions
// at or below it, and mailbox objects no later than it), folds them as they stood at the head's LastModified, and
// carries the applied policy changes of that fold (`judgeCarry`). So the carry holds nothing the old head does not
// contain: a record written to the old bucket after the head, or a change still waiting out its lock at the head,
// is not carried, and a quieting change keeps its own expiry. Every carried change was signed by keepers of the old
// generation, and the new genesis is signed with the new setup words and the new founder's passkey.
//
// The old chain's genesis is checked against its own setup code (the hub tag now commits the new one): the head hash
// pins the old chain from the new genesis, which is what makes it trusted. A carry that cannot be read degrades the
// new fold as unread; one that does not match refuses the new genesis. The fold raises AUTHORITY_NEW_GENERATION
// (high) naming the carried head.
//
// The input is attacker-controlled. Nothing here throws for any input. This file imports only sibling kernel files.

import type { FoldInput, FoldState } from "./fold.js";
import { sha256 } from "./intrinsics.js";
import type { ActiveChange } from "./policykeys.js";
import type { Json } from "./strictjson.js";
import type { HubVersion } from "./walk.js";

export interface GenerationCarry {
  readonly generation: number;
  readonly head_sha256: string;
}

const SHA256_HEX = /^[0-9a-f]{64}$/;
const RECORD_KEY = /^r\/(\d{12})\.json$/;
const HEX = "0123456789abcdef";

function hexOf(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += HEX.charAt(b >> 4) + HEX.charAt(b & 15);
  return out;
}

/** A genesis `carry` field: `{generation, head_sha256}` naming the generation just before `ownGeneration`, or null. */
export function readGenerationCarry(v: Json | undefined, ownGeneration: number): GenerationCarry | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as { readonly [key: string]: Json };
  const keys = Object.keys(o);
  if (keys.length !== 2 || !Object.hasOwn(o, "generation") || !Object.hasOwn(o, "head_sha256")) return null;
  const { generation, head_sha256 } = o;
  if (typeof generation !== "number" || !Number.isSafeInteger(generation) || generation !== ownGeneration - 1) {
    return null;
  }
  if (generation < 1 || typeof head_sha256 !== "string" || !SHA256_HEX.test(head_sha256)) return null;
  return Object.freeze({ generation, head_sha256 });
}

export type Truncated =
  | { readonly ok: true; readonly input: FoldInput; readonly head_seq: number; readonly head_lm: number }
  | { readonly ok: false; readonly reason: "carry_unread" | "carry_head_missing" };

function seqOf(v: HubVersion): number | null {
  const m = RECORD_KEY.exec(v.key);
  return m === null ? null : Number(m[1]);
}

/**
 * The old generation's listing cut at the carried head: the hub record whose bytes hash to `head_sha256`, every hub
 * version at or below its position, and the mailbox objects no later than it. The old genesis is checked against
 * its own setup code, given as `ownCommitment`.
 */
export function truncateToHead(previous: FoldInput, carry: GenerationCarry, ownCommitment: string): Truncated {
  if (previous.hub === null || previous.mailbox === null || previous.bucket.generation !== carry.generation) {
    return { ok: false, reason: "carry_unread" };
  }
  let head: { seq: number; lm: number } | null = null;
  for (const v of previous.hub) {
    const seq = seqOf(v);
    if (seq === null || v.bytes === null || v.delete_marker) continue;
    if (hexOf(sha256(v.bytes)) === carry.head_sha256) {
      head = { seq, lm: v.lm };
      break;
    }
  }
  if (head === null) return { ok: false, reason: "carry_head_missing" };
  const at = head;
  const hub = previous.hub.filter((v) => {
    const seq = seqOf(v);
    // A stray written by the cut still extends a lock in the carried history.
    return seq === null ? v.lm <= at.lm : seq <= at.seq;
  });
  const mailbox = previous.mailbox.filter((m) => m.lm <= at.lm);
  return {
    ok: true,
    head_seq: at.seq,
    head_lm: at.lm,
    input: Object.freeze({
      ...previous,
      hub,
      mailbox,
      commitments: { genesis: ownCommitment, recovery: null },
      checkpoint: null,
      // An old generation that itself carried from the one before it reads that one the same way.
      previous: previous.previous ?? null,
    }),
  };
}

export type CarryJudgement =
  | { readonly ok: true; readonly changes: Readonly<Record<string, readonly ActiveChange[]>> }
  | { readonly ok: false; readonly reason: "carry_mismatch" };

/**
 * The policy a new genesis carries: the applied changes of the old generation folded at its head, when that fold
 * verified, names the carried generation and ends exactly at the carried head.
 */
export function judgeCarry(old: FoldState, carry: GenerationCarry): CarryJudgement {
  if (old.degraded !== null || old.status !== "folded" || old.install === null) {
    return { ok: false, reason: "carry_mismatch" };
  }
  if (old.install.generation !== carry.generation || old.head?.hash !== carry.head_sha256) {
    return { ok: false, reason: "carry_mismatch" };
  }
  return { ok: true, changes: old.policy_changes };
}
