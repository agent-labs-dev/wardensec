import type { AccountId } from "../model/index.js";
import type { SelfSignal } from "../rules/types.js";

// The two codes that hold Defend to its time-to-contain promise.

export const CONTAIN_PIPELINE_P95_S = 90;
export const CONTAIN_PIPELINE_WINDOW_MS = 24 * 3_600_000;
export const CONTAIN_NOW_LIMIT_MS = 5 * 60_000;

export const CONTAIN_CODES = ["CONTAIN_PIPELINE_SLOW", "CONTAIN_SLOW"] as const;

/** The value at rank ceil(p * n) of the sorted values (nearest rank); null for no values. */
export function nearestRank(values: readonly number[], p: number): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.max(1, Math.ceil(p * sorted.length)) - 1] ?? null;
}

/** What the pipeline check reads of a timeline record. */
export interface PipelineSample {
  readonly drill: boolean;
  /** T4, the plan ready, epoch ms; null when absent. */
  readonly planned_ms: number | null;
  /** T4 minus T1 in seconds; null when the path has no T1 (a tick, sweep or agent case). */
  readonly detect_to_plan_s: number | null;
}

export function containPipelineSlow(
  samples: readonly PipelineSample[],
  now_ms: number,
  hub: AccountId,
): SelfSignal | null {
  const recent = samples.filter(
    (s) =>
      !s.drill &&
      s.planned_ms !== null &&
      s.detect_to_plan_s !== null &&
      s.planned_ms <= now_ms &&
      now_ms - s.planned_ms < CONTAIN_PIPELINE_WINDOW_MS,
  );
  const p95 = nearestRank(
    recent.map((s) => s.detect_to_plan_s as number),
    0.95,
  );
  if (p95 === null || p95 <= CONTAIN_PIPELINE_P95_S) return null;
  return {
    code: "CONTAIN_PIPELINE_SLOW",
    account: hub,
    subject: "contain.pipeline",
    facts: { p95_s: Math.round(p95), plans: recent.length, promise_s: CONTAIN_PIPELINE_P95_S },
  };
}

/** The step of a signed plan that is still running, and the closed reason it is, as the verifier knows them. */
export const SLOW_WHY = ["running", "throttled", "retrying", "waiting_cap"] as const;
export type SlowWhy = (typeof SLOW_WHY)[number];

/** A signed plan whose now tranche is not yet in effect. */
export interface InFlightPlan {
  readonly plan12: string;
  /** T6, the signature, epoch ms. */
  readonly signed_ms: number;
  /** T8a, epoch ms; null while the now tranche is not in effect. */
  readonly now_in_effect_ms: number | null;
  readonly drill: boolean;
  /** The step still running, when one is. */
  readonly step: { readonly n: number; readonly why: SlowWhy } | null;
  /** Throttle wait so far, milliseconds. */
  readonly throttle_ms: number;
}

export function containSlow(plans: readonly InFlightPlan[], now_ms: number, hub: AccountId): SelfSignal[] {
  const out: SelfSignal[] = [];
  for (const p of plans) {
    if (p.drill || p.now_in_effect_ms !== null || !/^[0-9a-f]{12}$/.test(p.plan12)) continue;
    const waited = now_ms - p.signed_ms;
    if (waited <= CONTAIN_NOW_LIMIT_MS) continue;
    out.push({
      code: "CONTAIN_SLOW",
      account: hub,
      subject: `plan.${p.plan12}`,
      facts: {
        waited_s: Math.round(waited / 1000),
        step: p.step?.n ?? 0,
        why: p.step?.why ?? "running",
        throttle_s: Math.round(p.throttle_ms / 1000),
      },
    });
  }
  return out;
}

// ----: the plans CONTAIN_SLOW reads, from the undo ledger the run already read (src/run/defend-checks.ts).

type Entry = { readonly [key: string]: unknown };
const isObj = (v: unknown): v is Entry => typeof v === "object" && v !== null && !Array.isArray(v);
const FINAL = new Set(["applied", "already", "target_gone", "target_changed", "class_rose", "protected_now"]);
const ENDED = new Set([...FINAL, "failed", "not_started", "expired"]);

/**
 * The signed plans whose now tranche the verifier took (`plan_accepted`, tranche `now`) and has not brought to rest
 * (`plan_done`), each with the first step not at rest and why: `waiting_cap` when it waits on a live-item cap, else
 * `running`.
 */
export function inFlightPlans(entries: readonly Entry[]): InFlightPlan[] {
  const plans = new Map<
    string,
    { at: number; drill: boolean; steps: number[]; done: boolean; outcomes: Map<number, string>; throttle: number }
  >();
  for (const e of entries) {
    const h = typeof e.act_hash === "string" && /^[0-9a-f]{64}$/.test(e.act_hash) ? e.act_hash : null;
    if (h === null) continue;
    if (e.kind === "plan_accepted" && isObj(e.plan) && e.plan.tranche === "now" && !plans.has(h)) {
      const steps = Array.isArray(e.plan.steps) ? e.plan.steps.filter((n): n is number => typeof n === "number") : [];
      const at = Date.parse(String(e.at));
      if (Number.isFinite(at))
        plans.set(h, { at, drill: e.drill === true, steps, done: false, outcomes: new Map(), throttle: 0 });
      continue;
    }
    const p = plans.get(h);
    if (p === undefined) continue;
    if (e.kind === "plan_done" && isObj(e.done) && e.done.tranche === "now") p.done = true;
    if (e.kind === "plan_step_outcome" && isObj(e.step) && typeof e.step.n === "number") {
      if (!p.steps.includes(e.step.n)) continue;
      p.outcomes.set(e.step.n, String(e.step.outcome));
      if (typeof e.step.throttle_ms === "number") p.throttle += e.step.throttle_ms;
    }
  }
  const out: InFlightPlan[] = [];
  for (const [h, p] of plans) {
    if (p.done) continue;
    const n = [...p.steps].sort((a, b) => a - b).find((x) => !ENDED.has(p.outcomes.get(x) ?? ""));
    out.push({
      plan12: h.slice(0, 12),
      signed_ms: p.at,
      now_in_effect_ms: null,
      drill: p.drill,
      step: n === undefined ? null : { n, why: p.outcomes.get(n) === "held_cap" ? "waiting_cap" : "running" },
      throttle_ms: p.throttle,
    });
  }
  return out;
}
