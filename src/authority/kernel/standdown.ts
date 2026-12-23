// Stand-downs and countermand.
//
// A stand-down lowers the install's own active defence: it pauses Defend, ends a standing order, vetoes another
// keeper's pending record, freezes another keeper's key or unenrols a cluster's reader (I10). It takes one keeper and
// takes effect at its own position, at once, because stopping must never wait.
//
// Its remedy is the countermand. Any other keeper may sign one `countermand {ref}` within 24 hours of the stand-down's
// LastModified, including a keeper confirmed after it; the stand-down's author may not. The countermand
// restores what the stand-down ended: Defend resumes, the order is live again if before its `until`, a vetoed
// record's lock restarts at `max(original, countermand + 1 h)`, a freeze lifts, an unenrolled cluster is enrolled
// again. A stand-down that carries a second
// keeper's `cosig` cannot be countermanded. Each stand-down is countermanded at most once, and a countermanded
// stand-down signed again cannot be countermanded, because restraint wins ties. The remedy against a keeper who
// repeats a stand-down is to freeze their key in the same minute: a frozen key never signs a stand-down. A regenesis
// veto and a freeze of one's own key are restraint, not stand-downs, and are never countermanded.
//
// On Defend (`defend.pause`, `defend.order_end`) a single-keeper stand-down lapses after 60 minutes unless cosigned, so
// one key can stop future action for an hour, loudly. With one keeper (the census at the stand-down's position is one)
// no cosigner exists, so time takes its place: the stand-down becomes durable after a 60-minute solo lock, and a
// withdraw by its author inside that hour ends it. One keeper may sign at most two consecutive stand-downs on the same
// subject in 24 hours. Each Defend kind's lapse is its own row of floors.json (`standdown_lapse_s`); a veto and a
// freeze do not lapse.
//
// This file imports only sibling kernel files.

import type { AuthorityClass } from "./body.js";
import { type LapsingStanddownKind, standdownLapseSeconds, timing } from "./classes.js";
import { askClock, hasPassed, type Now, type NowQuestion } from "./clock.js";
import type { CredentialState } from "./quorum.js";

const S = 1000;

export type StanddownKind = "defend.pause" | "defend.order_end" | "veto" | "credential.freeze" | "cluster.unenrol";

export interface StanddownRecord {
  readonly kind: StanddownKind;
  /** The class the fold computed: `standdown`, or `restraint` for a regenesis veto or a freeze of one's own key. */
  readonly cls: AuthorityClass;
  readonly author: string;
  readonly lm: number;
  /** It carries a valid cosig from a second keeper. */
  readonly cosigned: boolean;
  /** It repeats a stand-down on the same subject that was countermanded. */
  readonly repeat_of_countermanded: boolean;
  /**
   * What it stood down: "defend", an order's body hash, a vetoed record's body hash, a frozen credential id, or the
   * unenrolled clusters' UIDs, sorted and joined with commas.
   */
  readonly target: string;
}

export type CountermandRefusal =
  | "not_a_standdown"
  | "own_standdown"
  | "cosigned"
  | "already_countermanded"
  | "repeat_not_countermandable"
  | "window_closed";

export type CountermandJudgement = { readonly ok: true } | { readonly ok: false; readonly reason: CountermandRefusal };

/**
 * Whether a countermand reverses its stand-down. `already` is true when an earlier countermand of it was accepted.
 * The window is judged by the two records' LastModified, which AWS set.
 */
export function judgeCountermand(
  sd: StanddownRecord,
  cm: { readonly signer_keeper: string; readonly lm: number },
  already: boolean,
): CountermandJudgement {
  if (sd.cls !== "standdown") return { ok: false, reason: "not_a_standdown" };
  if (cm.signer_keeper === sd.author) return { ok: false, reason: "own_standdown" };
  if (sd.cosigned) return { ok: false, reason: "cosigned" };
  if (already) return { ok: false, reason: "already_countermanded" };
  if (sd.repeat_of_countermanded) return { ok: false, reason: "repeat_not_countermandable" };
  if (cm.lm < sd.lm || cm.lm >= sd.lm + timing("countermand_window_s") * S) {
    return { ok: false, reason: "window_closed" };
  }
  return { ok: true };
}

/**
 * Whether a countermand could still be signed now: the console's question. It closes on the early reading (restraint
 * lasts), so a clock forged forward cannot close it early.
 */
export function countermandWindowOpen(
  sd: StanddownRecord,
  now: Now,
): { readonly open: boolean; readonly decisive: boolean } {
  const a = hasPassed(now, "countermand_window_closed", sd.lm + timing("countermand_window_s") * S);
  return { open: !a.passed, decisive: a.decisive };
}

/** A vetoed record's lock, restarted by a countermand of the veto: never sooner than an hour after the countermand. */
export function relockEffectiveAt(originalEffectiveAt: number, countermandLm: number): number {
  return Math.max(originalEffectiveAt, countermandLm + timing("countermand_relock_s") * S);
}

export type Restore =
  | { readonly restore: "defend_resumes" }
  | { readonly restore: "order_live"; readonly order: string }
  | { readonly restore: "relock"; readonly target: string; readonly not_before_ms: number }
  | { readonly restore: "freeze_lifts"; readonly credential_id: string }
  | { readonly restore: "enrol_restores"; readonly uids: readonly string[] };

/** What an accepted countermand restores. The fold applies it; an order comes back only if before its `until`. */
export function countermandRestores(sd: StanddownRecord, countermandLm: number): Restore {
  switch (sd.kind) {
    case "defend.pause":
      return { restore: "defend_resumes" };
    case "defend.order_end":
      return { restore: "order_live", order: sd.target };
    case "veto":
      return {
        restore: "relock",
        target: sd.target,
        not_before_ms: countermandLm + timing("countermand_relock_s") * S,
      };
    case "credential.freeze":
      return { restore: "freeze_lifts", credential_id: sd.target };
    case "cluster.unenrol":
      return { restore: "enrol_restores", uids: sd.target.split(",") };
    default:
      throw new RangeError("not a stand-down kind");
  }
}

export type StanddownSigner =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: "credential_frozen" | "credential_revoked" | "credential_distrusted" };

/** A stand-down needs a live key. A frozen key can never stand down, which is what ends a repeating stand-down. */
export function judgeStanddownSigner(state: CredentialState): StanddownSigner {
  switch (state) {
    case "live":
      return { ok: true };
    case "frozen":
      return { ok: false, reason: "credential_frozen" };
    case "revoked":
      return { ok: false, reason: "credential_revoked" };
    case "distrusted":
      return { ok: false, reason: "credential_distrusted" };
    default:
      throw new RangeError("not a credential state");
  }
}

export interface StanddownSigning {
  readonly author: string;
  readonly kind: StanddownKind;
  readonly target: string;
  readonly lm: number;
}

/**
 * At most two consecutive stand-downs by one keeper on the same subject in 24 hours. `prior` is every earlier
 * stand-down on any subject; a stand-down by another keeper on the same subject breaks the run.
 */
export function checkStanddownRepeat(
  prior: readonly StanddownSigning[],
  next: StanddownSigning,
): { readonly ok: true } | { readonly ok: false; readonly reason: "standdown_repeat" } {
  const since = next.lm - timing("countermand_window_s") * S;
  const sameSubject = prior
    .filter((p) => p.kind === next.kind && p.target === next.target && p.lm <= next.lm && p.lm > since)
    .sort((a, b) => b.lm - a.lm);
  let run = 0;
  for (const p of sameSubject) {
    if (p.author !== next.author) break;
    run += 1;
  }
  return run >= 2 ? { ok: false, reason: "standdown_repeat" } : { ok: true };
}

export interface DefendStanddown {
  /** Which Defend stand-down: its lapse is its own row in floors.json. */
  readonly kind: LapsingStanddownKind;
  readonly lm: number;
  readonly cosigned: boolean;
  /** The census at the stand-down's position was one. */
  readonly solo: boolean;
  /** LastModified of every withdraw of it by its author keeper. */
  readonly withdrawals: readonly number[];
  /** LastModified of the accepted countermand, or null. */
  readonly countermanded_at: number | null;
}

export type DefendStanddownState =
  | { readonly state: "standing"; readonly durable: boolean; readonly skew: readonly NowQuestion[] }
  | { readonly state: "lapsed"; readonly skew: readonly NowQuestion[] }
  | { readonly state: "withdrawn" | "countermanded"; readonly at: number; readonly skew: readonly NowQuestion[] };

function isMs(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

/** A solo author's exclusive withdrawal deadline, shared by the fold and the signing surface. */
export function soloWithdrawalUntil(
  sd: Omit<DefendStanddown, "kind"> & { readonly kind: StanddownKind },
): number | null {
  if (sd.kind !== "defend.pause" && sd.kind !== "defend.order_end") return null;
  if (!sd.solo || sd.cosigned || sd.countermanded_at !== null || sd.withdrawals.length !== 0) return null;
  return sd.lm + timing("standdown_solo_durable_s") * S;
}

/** Where a `defend.pause` or `defend.order_end` stands at this fold. */
export function defendStanddownState(sd: DefendStanddown, now: Now): DefendStanddownState {
  if (!isMs(sd.lm)) throw new RangeError("a LastModified is whole milliseconds");
  if (sd.countermanded_at !== null && (!isMs(sd.countermanded_at) || sd.countermanded_at < sd.lm)) {
    throw new RangeError("a countermand comes after its stand-down");
  }
  for (const w of sd.withdrawals) if (!isMs(w)) throw new RangeError("a LastModified is whole milliseconds");
  const lapse = standdownLapseSeconds(sd.kind);
  if (lapse === null) throw new RangeError("not a Defend stand-down");
  const clock = askClock(now);
  const hour = sd.lm + (sd.solo ? timing("standdown_solo_durable_s") : lapse) * S;

  let withdrawn: number | null = null;
  if (sd.solo) {
    for (const w of sd.withdrawals) if (w >= sd.lm && w < hour && (withdrawn === null || w < withdrawn)) withdrawn = w;
  }
  const cm = sd.countermanded_at;
  if (withdrawn !== null && (cm === null || withdrawn <= cm)) {
    return { state: "withdrawn", at: withdrawn, skew: clock.decisive() };
  }
  if (cm !== null) return { state: "countermanded", at: cm, skew: clock.decisive() };
  if (sd.cosigned) return { state: "standing", durable: true, skew: clock.decisive() };
  // The hour ends on the early reading: for a lapse that is power beginning again, so it begins late; for a solo
  // stand-down it is the end of the withdraw window, after which the stop is durable.
  const passed = clock.passed("lock_matured", hour);
  if (sd.solo) return { state: "standing", durable: passed, skew: clock.decisive() };
  return passed
    ? { state: "lapsed", skew: clock.decisive() }
    : { state: "standing", durable: false, skew: clock.decisive() };
}
