// Locks, veto, withdraw, lapse, the settle window and interference.
//
// A record is active at the position of its last required approval. If its class has a lock it becomes effective at
// that approval's LastModified plus the lock, and is applied by the first fold whose early reading is at or past
// `effective_at + 300 s` (the settle window), provided no veto, and no withdraw by its author, with a LastModified
// before `effective_at` exists in the hub ledger or the mailbox. S3 lists are strongly consistent, so five minutes
// after maturity every cancel written before it is visible, and a change never applies for one run and un-applies
// the next. A cancel at or after `effective_at` is too late and is ignored.
//
// A pending record that has not gathered its quorum within 7 days lapses: an approval whose LastModified is 7 days or
// more after the record's own does not revive it, and a fold whose late reading is past that time ends it.
//
// Interference extends a lock. A stray, an extra version or a delete marker whose LastModified falls inside a record's
// lock window moves `effective_at` to 24 hours after the last such object, repeating while later objects fall inside
// the extended window. Only the party who controls the hub ledger can create those, and that is exactly the party who
// would gain from interfering during a lock. A regenesis claim in that situation is void.
//
// A countermanded veto restarts its target's lock at `max(original effective_at, countermand LastModified + 1 h)`
// (stand-downs): the fold drops the countermanded veto and passes that relock time as `not_before_ms`. It moves
// effective_at, and with it the cancel cut-off and the settle window, so a veto written in that hour still counts.
//
// A regenesis claim has class `special` and waits its signed `recovery.lock_days` (7 to 30 days) from its own
// LastModified. Interference inside that window voids it, and any counting veto before it takes effect stops it.
//
// A lock never matures in a degraded fold. Every time comparison is a tagged clock question (clock.ts), so a forged
// clock can only delay power; a question the two readings answer differently is returned in `skew`.
//
// The lock length comes from kernel/classes.ts (`lockSeconds`), the settle window, lapse and interference lengths from
// data/floors.json. Solo locks counted from the Witness's sent notice pass that later start as `active_ms`.
//
// This file imports only sibling kernel files.

import { type AuthorityKind, KIND_CLASSES, type KindClass } from "./body.js";
import { classRule, timing } from "./classes.js";
import { askClock, type Now, type NowQuestion } from "./clock.js";

const S = 1000;

export interface LockInput {
  readonly kind: AuthorityKind;
  /** The class the fold computed; it must be one KIND_CLASSES gives the kind. `special` only for genesis,
   * keeper.accept (no lock) and regenesis (its signed lock_days). */
  readonly cls: KindClass;
  /** The lock this record waits, in seconds (classes.ts lockSeconds, or a regenesis's lock_days); 0 for none. */
  readonly lock_s: number;
  /** The record's own LastModified, epoch milliseconds. */
  readonly created_ms: number;
  /** The LastModified at which its quorum was met, or null while it still waits for approvals. */
  readonly active_ms: number | null;
  /** LastModified of every veto of this record that counts (vetoCounts), in any order. */
  readonly vetoes: readonly number[];
  /** LastModified of every withdraw of this record by its author keeper (mayWithdraw), in any order. */
  readonly withdrawals: readonly number[];
  /** LastModified of every stray, extra version and delete marker the fold saw, in any order. */
  readonly interference_ms: readonly number[];
  /** A countermanded veto's relock (standdown.ts countermandRestores): effective_at is at least this. */
  readonly not_before_ms?: number;
  /** Until the Witness sends notice there is no effective time to cut off cancellations. */
  readonly awaiting_notice?: boolean;
  /** The fold is degraded: no lock matures. */
  readonly degraded: boolean;
}

export type LockState =
  | { readonly state: "pending"; readonly skew: readonly NowQuestion[] }
  | { readonly state: "lapsed"; readonly skew: readonly NowQuestion[] }
  | { readonly state: "vetoed" | "withdrawn"; readonly at: number; readonly skew: readonly NowQuestion[] }
  | { readonly state: "void"; readonly skew: readonly NowQuestion[] }
  | {
      readonly state: "locked";
      readonly effective_at: number;
      readonly apply_at: number;
      readonly extended: boolean;
      readonly held_by: "time" | "degraded";
      readonly skew: readonly NowQuestion[];
    }
  | {
      readonly state: "applied";
      readonly effective_at: number;
      readonly extended: boolean;
      readonly skew: readonly NowQuestion[];
    };

function isMs(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

// Whether records of this kind and class can be vetoed. A regenesis claim can; genesis and keeper.accept cannot. A pair
// no record can have is the caller's mistake.
function hasVeto(kind: AuthorityKind, cls: KindClass): boolean {
  const classes: readonly KindClass[] | undefined = Object.hasOwn(KIND_CLASSES, kind) ? KIND_CLASSES[kind] : undefined;
  if (classes === undefined || !classes.includes(cls)) throw new RangeError("this kind cannot take that class");
  if (cls === "special") return kind === "regenesis";
  return classRule(cls).veto;
}

function checkInput(i: LockInput): void {
  if (!Number.isSafeInteger(i.lock_s) || i.lock_s < 0) throw new RangeError("a lock is whole seconds from 0");
  const veto = hasVeto(i.kind, i.cls);
  if (i.kind === "regenesis") {
    if (i.lock_s < timing("recovery_lock_min_s") || i.lock_s > timing("recovery_lock_max_s")) {
      throw new RangeError("a start-over waits its lock_days, 7 to 30 days");
    }
  } else if (i.lock_s > 0 && (!veto || i.cls === "special")) {
    throw new RangeError("this class has no lock");
  }
  if (i.vetoes.length > 0 && !veto) throw new RangeError("this class has no veto");
  if (i.not_before_ms !== undefined && !isMs(i.not_before_ms)) {
    throw new RangeError("a LastModified is whole milliseconds");
  }
  if (!isMs(i.created_ms)) throw new RangeError("a LastModified is whole milliseconds");
  if (i.active_ms !== null && (!isMs(i.active_ms) || i.active_ms < i.created_ms)) {
    throw new RangeError("a record is active at or after its own LastModified");
  }
  for (const list of [i.vetoes, i.withdrawals, i.interference_ms]) {
    for (const t of list) if (!isMs(t)) throw new RangeError("a LastModified is whole milliseconds");
  }
}

// effective_at after interference: each object inside [active, effective_at) moves effective_at to 24 hours after it,
// never earlier than it already was. `interfered` is true when any object fell inside the window.
function extend(
  active: number,
  start: number,
  interference: readonly number[],
): { at: number; extended: boolean; interfered: boolean } {
  let at = start;
  let extended = false;
  let interfered = false;
  for (const t of [...interference].sort((a, b) => a - b)) {
    if (t >= active && t < at) {
      interfered = true;
      const moved = t + timing("interference_extend_s") * S;
      if (moved > at) {
        at = moved;
        extended = true;
      }
    }
  }
  return { at, extended, interfered };
}

function earliestBefore(times: readonly number[], cutoff: number): number | null {
  let best: number | null = null;
  for (const t of times) if (t < cutoff && (best === null || t < best)) best = t;
  return best;
}

/** Where one record stands at this fold: waiting, cancelled, lapsed, locked or applied. */
export function lockState(input: LockInput, now: Now): LockState {
  checkInput(input);
  const clock = askClock(now);
  const lapseAt = input.created_ms + timing("pending_lapse_s") * S;
  const done = <T extends object>(r: T): T & { readonly skew: readonly NowQuestion[] } =>
    Object.freeze({ ...r, skew: clock.decisive() });

  const active = input.active_ms;
  // The first effective_at: the lock's end, or a countermanded veto's relock when that is later.
  const lockEnd = active === null ? null : active + input.lock_s * S;
  const nb = input.not_before_ms;
  const start = lockEnd === null ? null : nb !== undefined && nb > lockEnd ? nb : lockEnd;
  const locked = active !== null && start !== null && start > active;
  const window = locked ? extend(active, start, input.interference_ms) : null;

  if (window?.interfered === true && input.kind === "regenesis") return done({ state: "void" as const });

  // A cancel counts when it was written before the record took effect; before it was active, any time up to its lapse.
  const cutoff = active === null ? lapseAt : input.awaiting_notice ? Infinity : (window?.at ?? active);
  const veto = earliestBefore(input.vetoes, cutoff);
  const withdraw = earliestBefore(input.withdrawals, cutoff);
  if (withdraw !== null && (veto === null || withdraw <= veto))
    return done({ state: "withdrawn" as const, at: withdraw });
  if (veto !== null) return done({ state: "vetoed" as const, at: veto });

  if (active === null) {
    return clock.passed("pending_ended", lapseAt)
      ? done({ state: "lapsed" as const })
      : done({ state: "pending" as const });
  }
  if (active >= lapseAt) return done({ state: "lapsed" as const });
  if (window === null) return done({ state: "applied" as const, effective_at: active, extended: false });

  const applyAt = window.at + timing("settle_s") * S;
  if (input.degraded) {
    return done({
      state: "locked" as const,
      effective_at: window.at,
      apply_at: applyAt,
      extended: window.extended,
      held_by: "degraded" as const,
    });
  }
  if (clock.passed("lock_matured", applyAt)) {
    return done({ state: "applied" as const, effective_at: window.at, extended: window.extended });
  }
  return done({
    state: "locked" as const,
    effective_at: window.at,
    apply_at: applyAt,
    extended: window.extended,
    held_by: "time" as const,
  });
}

export interface VetoSigner {
  /** The kind of the record the veto targets. */
  readonly kind: AuthorityKind;
  /** The class of the record the veto targets. */
  readonly cls: KindClass;
  readonly signer_keeper: string;
  readonly signer_credential: string;
  /** The keeper the target acts on, when it acts on one keeper. */
  readonly subject: string | null;
  /** Credential ids the target revokes. */
  readonly revokes: readonly string[];
}

/**
 * Whether a veto counts against its target. It never counts against a class without a veto, nor when the subject of a
 * `keeper.remove` signs it, nor when it is signed with a credential the target revokes: the party being removed cannot
 * keep themselves in by vetoing their own removal. The subject of any other kind may veto: a keeper whose one key
 * another keeper revokes vetoes with another live key. A regenesis veto counts by any current-epoch key (the caller
 * has checked the signer); the claim's revocation of every earlier credential never silences its own vetoes.
 */
export function vetoCounts(v: VetoSigner): boolean {
  if (!hasVeto(v.kind, v.cls)) return false;
  if (v.kind === "regenesis") return true;
  if (v.kind === "keeper.remove" && v.subject !== null && v.signer_keeper === v.subject) return false;
  return !v.revokes.includes(v.signer_credential);
}

/**
 * Whether a withdraw may end a record: it must come from the record's author keeper, with any of their keys. When it
 * counts is lockState's question (before effective). A thief and the honest keeper who share a passkey are the same
 * keeper, so each can cancel the other's pending record; restraint wins ties, the safe direction.
 */
export function mayWithdraw(w: { readonly author: string; readonly signer_keeper: string }): boolean {
  return w.author === w.signer_keeper;
}
