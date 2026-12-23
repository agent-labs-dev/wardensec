import type { AuthorityKind } from "./body.js";
import type { LockRowId } from "./classes.js";
import type { LockFacts } from "./kinds/index.js";

/** Every `LockFacts` flag combination `lockRowFor` branches on, so `WARRANT_DATA.lock_rows` admits every valid row. */
export const LOCK_FACT_VARIANTS: readonly LockFacts[] = Object.freeze([
  {},
  { long: true },
  { census_raise: true },
  { census_drop: true },
  { after_verifier_pause: true },
  { after_recovery: true },
  { below_floor: true },
  { away_end: true },
]);

/** Extra `WARRANT_DATA.lines` entries so a `policy.change` warrant never states a floor wait as exact. */
export const POLICY_LOCK_LINES = Object.freeze({
  on_approvals_cap: "It takes effect as soon as it has its approvals; past today's unlocked count it waits longer.",
  policy_more: "; this install's own approvals may make it longer",
  policy_solo: "; this install's own approvals, notice or away mode may make it longer",
  policy_solo_away_end: "; this install's own approvals or notice may make it longer",
  policy_quiet_solo:
    "; the first week, this install's own approvals, notice or away mode may make it shorter or longer",
});

export interface LockLineWords {
  readonly at_once: string;
  readonly on_approvals: string;
  readonly on_approvals_cap: string;
  readonly solo: string;
  readonly cancel: string;
  readonly policy_more: string;
  readonly policy_solo: string;
  readonly policy_solo_away_end: string;
  readonly policy_quiet_solo: string;
}

/** Formats the warrant's `lock_line` from its floor seconds and class, keeping `policy.change` true in every case. */
export function formatLockLine(
  kind: AuthorityKind,
  cls: string,
  f: { readonly lock_row: LockRowId; readonly solo: boolean },
  secs: number,
  duration: string,
  data: { readonly floats: readonly string[]; readonly vetoable: readonly string[]; readonly lines: LockLineWords },
): string {
  const L = data.lines;
  const policy = kind === "policy.change";
  if (secs === 0) return data.floats.includes(cls) ? L.at_once : policy ? L.on_approvals_cap : L.on_approvals;
  const suffix = policy
    ? f.solo
      ? f.lock_row === "assurance.away_end"
        ? L.policy_solo_away_end
        : L.policy_solo
      : L.policy_more
    : "";
  const head =
    policy && f.solo && f.lock_row === "quiet"
      ? `Its standard wait is ${duration} after the last approval${L.solo}${L.policy_quiet_solo}`
      : `It waits ${policy ? "at least " : ""}${duration} after the last approval${f.solo ? L.solo : ""}${suffix}`;
  return `${head}. Every approver is told first${data.vetoable.includes(cls) ? L.cancel : ""}.`;
}
