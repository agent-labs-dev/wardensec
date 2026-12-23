import { baselinePass, countedAs, pastCap } from "./caps.js";
import type { ChangeWaitRefusal, ChangeWaitRowId, ChangeWaits } from "./change-waits.js";
import type { LockFacts } from "./kinds/index.js";
import type { PolicyClass, QuietBasis } from "./policykeys.js";
import { AWAY_KEY } from "./sologuards.js";
import type { KeyClass } from "./webauthn.js";

/** Maps a `policy.change` class, lock facts and key to its own `change_waits.rows` slot without merging classes. */
export function changeWaitRowFor(cls: PolicyClass, facts: LockFacts, key?: string): ChangeWaitRowId {
  if (cls !== "root") return cls;
  if (facts.away_end === true) return "assurance.away_end";
  if (facts.long === true) return key?.startsWith("assurance.") === true ? "assurance.long" : "root.long";
  return "root";
}

export interface DraftWait {
  readonly row: ChangeWaitRowId;
  readonly cls: PolicyClass;
  readonly author: string;
  readonly at_ms: number;
  readonly quiet: QuietBasis | null;
  readonly key?: string;
}

export interface DraftWaitOutcome {
  readonly keepers: number;
  readonly quorum: number;
  readonly solo: boolean;
  readonly lock_s: number;
  readonly floor: KeyClass;
  readonly capped: boolean;
  readonly solo_notice: boolean;
  readonly away_hold_until_ms: number | null;
}

export type DraftWaitVerdict =
  | ({ readonly ok: true } & DraftWaitOutcome)
  | {
      readonly ok: false;
      readonly reason: ChangeWaitRefusal;
      readonly until_ms: number | null;
      readonly floor: KeyClass;
    };

/** Admission, wait and post-lock holds for a drafted `policy.change` from `change_waits`, with refusal reason and end. */
export function judgeDraftWait(w: ChangeWaits, d: DraftWait): DraftWaitVerdict {
  const r = w.rows[d.row];
  if (r === undefined) return { ok: false, reason: "no_keepers", until_ms: null, floor: "synced" };
  if (!r.available) return { ok: false, reason: r.reason, until_ms: r.until_ms, floor: r.floor };
  if (d.author !== "" && !r.signers.some((s) => s.keeper_id === d.author)) {
    return { ok: false, reason: "below_floor", until_ms: null, floor: r.floor };
  }
  let lock_s = r.lock_s;
  const fw = w.first_week;
  if (fw !== null && d.quiet !== null) {
    const basis = fw.runs.find((x) => x.run_id === d.quiet?.run_id) ?? null;
    const facts = {
      cls: d.cls,
      solo: r.solo,
      first_complete_run_ms: fw.from_ms,
      record_ms: d.at_ms,
      basis_run_ms: basis?.at_ms ?? null,
      quiets: d.quiet.quiets.length,
      quiets_total: d.quiet.quiets_total,
      ceiling: d.quiet.ceiling,
      critical: basis === null,
    };
    if (baselinePass(facts, { window_s: (fw.until_ms - fw.from_ms) / 1000, solo_lock_s: fw.lock_s })) {
      lock_s = Math.min(lock_s, fw.lock_s);
    }
  }
  const as = countedAs(d.cls, lock_s);
  if ((as === "authority" || as === "quiet_narrow") && w.capped.includes(d.author)) {
    const past = pastCap(as, r.solo);
    if (past.kind === "lock") lock_s = Math.max(lock_s, past.lock_s);
  }
  const baseAs = countedAs(d.cls, r.lock_s);
  const capped =
    (baseAs === "authority" || baseAs === "quiet_narrow") && w.capped.includes(d.author) && lock_s > r.lock_s;
  const soloLocked = r.solo && r.lock_s > 0 && lock_s > 0;
  const solo_notice = w.solo_notice && soloLocked;
  const away = w.away_hold_until_ms;
  const away_hold_until_ms =
    soloLocked &&
    d.key !== AWAY_KEY &&
    d.row !== "assurance.away_end" &&
    away !== null &&
    away > d.at_ms + lock_s * 1000
      ? away
      : null;
  return {
    ok: true,
    keepers: r.keepers,
    quorum: r.quorum,
    solo: r.solo,
    lock_s,
    floor: r.floor,
    capped,
    solo_notice,
    away_hold_until_ms,
  };
}

/** The wait the fold's lock rule gives a drafted change signed at `at_ms`, or null when its row cannot be signed now. */
export function draftLockSeconds(w: ChangeWaits, d: DraftWait): number | null {
  const v = judgeDraftWait(w, d);
  return v.ok ? v.lock_s : null;
}

/** The wait and post-lock holds the fold gives a drafted `policy.change`, or null when its row cannot be signed now. */
export function draftWait(w: ChangeWaits, d: DraftWait): DraftWaitOutcome | null {
  const v = judgeDraftWait(w, d);
  if (!v.ok) return null;
  const { ok: _, ...out } = v;
  return out;
}
