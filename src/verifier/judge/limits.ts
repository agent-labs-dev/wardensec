// Defend's hard limits: constants compiled into the verifier. The class quorums are floors no setting lowers. Each cap
// has a default and a ceiling; a `defend.settings` record (class `defend`, so `min(2, K)` keepers or a solo lock) may
// set a cap between its minimum and its ceiling, never past it. Reverts are never limited. The caps are claimed as
// fixed-index slots (store/slots.ts, plan-caps.ts); this file only says how many there are. The `plan_*`, `live_items*`
// and `plans_per_keeper_per_day` rows are. The `template_*` and `order_live_items_per_account` rows bound the managed
// standing orders (standing/templates.ts): a template's own ceilings never pass them.

import type { Json } from "../../authority/kernel/strictjson.js";
import { MAX_SPAN_S } from "../parse.js";

const HOUR = 3600;
const DAY = 24 * HOUR;

interface Cap {
  readonly default: number;
  readonly ceiling: number;
  readonly min: number;
}
const cap = (d: number, ceiling: number, min = 1): Cap => Object.freeze({ default: d, ceiling, min });

export const DEFEND_HARD_LIMITS = Object.freeze({
  /** Distinct keepers per class before `min(2, K)`: settings may raise a class, never lower one. */
  quorum: Object.freeze({ standard: 1, critical: 2 }),
  caps: Object.freeze({
    live_acts: cap(10, 25),
    live_critical_acts: cap(3, 5),
    live_acts_per_account: cap(5, 10),
    live_acts_per_target: cap(1, 1),
    manual_acts_per_hour: cap(6, 20),
    manual_acts_per_day: cap(24, 60),
    order_firings_per_hour: cap(3, 3),
    order_firings_per_day: cap(10, 10),
    // Every standing order's firings in an hour, the backstop under a swarm: raised for managed templates.
    all_firings_per_hour: cap(60, 100),
    enis_per_isolation: cap(16, 16),
    renewal_lifetime_s: cap(7 * DAY, 30 * DAY, HOUR),
    plans_per_hour: cap(20, 40),
    plans_per_day: cap(200, 400),
    // One response plan's caps. A case larger than one plan is split into parts by the builder.
    plan_steps: cap(40, 60),
    plan_principals_contained: cap(25, 40),
    plan_isolations: cap(6, 10),
    plan_addresses_blocked: cap(25, 50),
    plan_critical_steps: cap(6, 10),
    plan_accounts_touched: cap(6, 10),
    /** `plan_unheld_items`: now-tranche steps whose target no actor created. */
    plan_unheld_items: cap(10, 20),
    /** The follow clause's `max_targets` (follow targets are attacker-created by construction). */
    plan_follow_targets: cap(25, 60),
    /** The follow clause's window, `until − created`. */
    plan_follow_window_s: cap(2 * HOUR, 6 * HOUR, 15 * 60),
    /** Live Defend items in the estate: each live plan item, and each single act as one item (replaces `live_acts`
     *  for plans). */
    live_items: cap(40, 100),
    live_items_per_account: cap(25, 40),
    /** Plans signed per keeper per UTC day (amended; plan-caps.ts says what counts). */
    plans_per_keeper_per_day: cap(6, 12),
    /** One managed-template order's activations in an hour, when it acts only on fresh offspring (T1, T2). */
    template_offspring_firings_per_hour: cap(30, 60),
    /** One managed-template order's activations in an hour, when it can act on an existing caller (T3, T4, T6). */
    template_caller_firings_per_hour: cap(6, 6),
    /** Standing orders' live acts in one account, counted apart from people's plans so a swarm never starves one. */
    order_live_items_per_account: cap(40, 100),
  }),
  /** Live acts above `live_acts − 2` once accepted raise the class. */
  live_cap_margin: 2,
  /** An act body's life per class. */
  max_span_s: MAX_SPAN_S,
  /** An embedded plan older than this is `plan_stale` (check 10). */
  plan_max_age_s: 30 * 60,
  /** Plan requests per sweep, reverts and hold checks per sweep. */
  per_sweep: Object.freeze({ plans: 5, reverts: 10, hold_checks: 10, confirmations: 10 }),
});

export type CapId = keyof typeof DEFEND_HARD_LIMITS.caps;
export const CAP_IDS: readonly CapId[] = Object.freeze(Object.keys(DEFEND_HARD_LIMITS.caps) as CapId[]);
export type Limits = Readonly<Record<CapId, number>>;

export const DEFAULT_LIMITS: Limits = Object.freeze(
  Object.fromEntries(CAP_IDS.map((id) => [id, DEFEND_HARD_LIMITS.caps[id].default])) as Record<CapId, number>,
);

export type LimitsResult =
  | { readonly ok: true; readonly limits: Limits }
  | { readonly ok: false; readonly key: string };

/**
 * The effective caps from a signed `defend.settings` `limits` value: the defaults, with each named cap replaced. An
 * unknown cap, a value that is not a whole number, or one outside its minimum and ceiling refuses the whole value,
 * naming the closed cap id or `limits`.
 */
export function effectiveLimits(signed: Json | undefined): LimitsResult {
  if (signed === undefined) return { ok: true, limits: DEFAULT_LIMITS };
  if (typeof signed !== "object" || signed === null || Array.isArray(signed)) return { ok: false, key: "limits" };
  const out: Record<string, number> = { ...DEFAULT_LIMITS };
  for (const [k, v] of Object.entries(signed)) {
    if (!(CAP_IDS as readonly string[]).includes(k)) return { ok: false, key: "limits" };
    const c = DEFEND_HARD_LIMITS.caps[k as CapId];
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v < c.min || v > c.ceiling) return { ok: false, key: k };
    out[k] = v;
  }
  return { ok: true, limits: Object.freeze(out) as Limits };
}
