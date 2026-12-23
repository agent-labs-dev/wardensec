import { foldEvidence } from "../authority/evidence.js";
// Admission: would the fold accept this record at this position (step 3)?
//
// The notary is a gate, not an authority, and it must never be a second opinion that can drift from the law. So it
// does not re-implement any check: it puts the record where it would land, with the LastModified it would carry, into
// the listing it just read, and folds with the pinned kernel. The record is admitted exactly when that fold accepts it
// at that position, which is the verdict every reader will reach when it folds the same objects. A record the fold
// would refuse, for any reason including the license gate alone, is not written; the caller gets the fold's word.
//
// NOTARY_REFUSALS is the one closed list of words the notary answers and logs with: the fold's own refusals, the
// envelope words the notary checks before it reads anything, and its own few. No refusal is ever caller text.
//
// This file imports only kernel files and node:crypto.

import { createHash } from "node:crypto";
import type { Now } from "../authority/kernel/clock.js";
import {
  FOLD_REFUSALS,
  type FoldDegradedCause,
  type FoldInput,
  type FoldRefusal,
  type FoldState,
} from "../authority/kernel/fold.js";
import { recordKey } from "../authority/kernel/record.js";
import type { HubVersion } from "../authority/kernel/walk.js";

// The notary's own words, before and around the fold.
//   too_large .. seq_present: the envelope, checked before any read (stray reasons of record.ts, with `seq_mismatch`
//                 named for what it is here: the caller sent a position, which is the notary's to choose).
//   bad_request:  the invocation is not one the notary takes.
//   re_sign:      an exact-link record whose `prev` is not the head (409).
//   ledger_full:  no free position is left below twelve digits.
//   degraded:     the fold is degraded (unread, flood, unfetchable, genesis mismatch; its cause is carried).
//   not_accepted: the fold neither accepted nor refused the record at its position.
//   unavailable:  storage could not be read or written; nothing was written.
//   contended:    a floating record lost the race for its key twice.
export const NOTARY_OWN_REFUSALS = Object.freeze([
  "too_large",
  "not_utf8",
  "not_json",
  "not_envelope",
  "wrong_version",
  "seq_present",
  "bad_request",
  "re_sign",
  "ledger_full",
  "degraded",
  "not_accepted",
  "unavailable",
  "contended",
] as const);

export type NotaryRefusal = (typeof NOTARY_OWN_REFUSALS)[number] | FoldRefusal;

/** The closed list of words the notary refuses with. */
export const NOTARY_REFUSALS: readonly NotaryRefusal[] = Object.freeze([
  ...new Set<NotaryRefusal>([...NOTARY_OWN_REFUSALS, ...FOLD_REFUSALS]),
]);

const REFUSAL_SET: ReadonlySet<string> = new Set(NOTARY_REFUSALS);

export function isNotaryRefusal(v: unknown): v is NotaryRefusal {
  return typeof v === "string" && REFUSAL_SET.has(v);
}

/** An AWS error code's shape (readErrorCode's), or `other`. */
export function isStoreCode(v: unknown): v is string {
  return typeof v === "string" && /^[A-Za-z][A-Za-z0-9.]{0,63}$/.test(v);
}

/** The record as it would be stored: its position, its exact bytes, and the LastModified it would carry. */
export interface Trial {
  readonly seq: number;
  readonly stored: Uint8Array;
  readonly lm: number;
}

export type Admission =
  | { readonly ok: true; readonly record_hash: string; readonly state: FoldState }
  | {
      readonly ok: false;
      readonly reason: NotaryRefusal;
      readonly state: FoldState;
      /** With `degraded`: why, in the fold's closed words. Null otherwise. */
      readonly cause: FoldDegradedCause | null;
    };

const sha256Hex = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");

// The listing plus the one version the notary would write.
function withTrial(hub: readonly HubVersion[] | null, t: Trial, hash: string): readonly HubVersion[] | null {
  if (hub === null) return null;
  const version: HubVersion = {
    key: recordKey(t.seq),
    version_id: "notary-trial",
    lm: t.lm,
    delete_marker: false,
    size: t.stored.length,
    etag: `"${hash.slice(0, 32)}"`,
    storage_class: "STANDARD",
    bytes: t.stored,
  };
  return [...hub, version];
}

/** The fold's verdict on `trial` at its position, over the listing in `input`, at `now`. */
export function admit(input: FoldInput, trial: Trial, now: Now): Admission {
  const record_hash = sha256Hex(trial.stored);
  const state = foldEvidence({ ...input, hub: withTrial(input.hub, trial, record_hash) }, now);
  const refused = state.refused.find((r) => r.source === "hub" && r.seq === trial.seq);
  if (refused !== undefined) return { ok: false, reason: refused.reason, state, cause: null };
  if (state.head !== null && state.head.seq === trial.seq && state.head.hash === record_hash) {
    return { ok: true, record_hash, state };
  }
  if (state.degraded === null) return { ok: false, reason: "not_accepted", state, cause: null };
  return { ok: false, reason: "degraded", state, cause: state.degraded_cause ?? null };
}
