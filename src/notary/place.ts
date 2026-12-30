// Where the notary writes a record.
//
// The notary writes at the lowest free key above the last accepted record. A key is taken when the listing shows any
// version or delete marker at it: a record, a refused record, or a stray someone else left at a conforming key. Strays
// at other keys, and a stray at the highest key, never push the position anywhere: the search starts at the head, not
// at the highest key listed, so a key planted at r/999999999999.json cannot overflow twelve digits.
//
//   - An exact-link record (`prev`) must name the current last accepted record. Otherwise the keeper read a chain that
//     has moved on, and the caller is told to re-sign (409): what the keeper read is exactly what applies.
//   - A floating record (`anchor`) goes to the next free key without a new touch.
//   - Genesis (no link) goes to the lowest free key from position 0; the fold refuses it anywhere but position 0.
//
// What the record means at that position is admit.ts's to judge, with the fold. This file imports only kernel files.

import { type Link, type LinkTarget, MAX_SEQ } from "../authority/kernel/body.js";
import { type AuthorityRecord, RECORD_VERSION, seqOfKey } from "../authority/kernel/record.js";
import type { HubVersion } from "../authority/kernel/walk.js";

/**
 * The least time a record must have left to its sign-by time when its write begins. S3 dates the object when the write
 * lands, and every reader refuses one dated past `sign_by`. The setup terminal stops taking a confirmation at the same
 * moment.
 */
export const MIN_SIGN_BY_LEFT_MS = 15_000;

export type Placement =
  | { readonly ok: true; readonly seq: number }
  | { readonly ok: false; readonly reason: "re_sign" | "ledger_full" };

/** Every conforming position the listing shows anything at: a version or a delete marker. */
export function occupiedPositions(hub: readonly HubVersion[]): ReadonlySet<number> {
  const taken = new Set<number>();
  for (const v of hub) {
    const seq = seqOfKey(v.key);
    if (seq !== null) taken.add(seq);
  }
  return taken;
}

/** The position a record with `link` takes, given the head the fold found and the positions the listing shows. */
export function place(head: LinkTarget | null, occupied: ReadonlySet<number>, link: Link): Placement {
  if (link !== null && "prev" in link) {
    if (head === null || link.prev.seq !== head.seq || link.prev.hash !== head.hash) {
      return { ok: false, reason: "re_sign" };
    }
  }
  let seq = head === null ? 0 : head.seq + 1;
  // Bounded by the listing: each step passes one taken position.
  while (occupied.has(seq)) seq += 1;
  if (seq > MAX_SEQ) return { ok: false, reason: "ledger_full" };
  return { ok: true, seq };
}

/**
 * The bytes the notary stores at `seq`: the envelope the caller signed, with the position added, in one fixed field
 * order. Only fields the envelope parser admitted are carried, so nothing the caller added beside them is stored.
 */
export function storedBytes(record: AuthorityRecord, seq: number): Buffer {
  const out: Record<string, unknown> = { v: RECORD_VERSION, seq, body_c14n: record.body_c14n };
  if (record.sig !== undefined) out.sig = record.sig;
  if (record.cosig !== undefined) out.cosig = record.cosig;
  if (record.ceremonies !== undefined) out.ceremonies = record.ceremonies;
  if (record.enrol_ml_dsa_87_v1 !== undefined) out.enrol_ml_dsa_87_v1 = record.enrol_ml_dsa_87_v1;
  return Buffer.from(JSON.stringify(out), "utf8");
}
