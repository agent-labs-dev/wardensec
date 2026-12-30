// The Defend verifier's sweep: one sweep per wake, in a fixed order, inside a fixed time budget.
//
// This is the scaffold. The order, the time budget, the fail-closed environment and the log lines are real; every step
// is `unbuilt` until a later step module fills it in. A sweep with an unbuilt or failed step is never healthy:
// the verifier claims health only when every step ran (Principle 7).
//
// The entry (main.ts) calls `wake` and reads nothing from its invocation payload, not even an object key: S3
// notifications, the trail rule and the one-minute rule all only mean "look now". It logs through obsLine (no pino, no
// package): closed events, codes and counts. The closed graph is held by tools/verifier-imports.test.ts and its size
// by tools/verifier-size.test.ts.

import { readErrorCode } from "../authority/kernel/read.js";
import { type LogId, logId } from "../obs/fields.js";
import type { ObsLine } from "../obs/line.js";
import { SWEEP_TIMEOUT_S } from "./heartbeat.js";
import { readEnv, type VerifierEnv } from "./inputs.js";
import { VERDICTS } from "./parse.js";

/** The sweep's steps, in the order they run. */
export const SWEEP_STEPS = Object.freeze([
  // 1. Load and hash-check baked data. Fail closed: nothing else runs.
  { id: "baked", starts_effects: false, fail_closed: true },
  // 2. Fold the authority ledger from the pinned genesis; resolve keepers, enablement, settings, orders, pause.
  { id: "fold", starts_effects: false, fail_closed: false },
  // 3. List Defend prefixes by version; a delete marker or extra version is `tampered`.
  { id: "tamper", starts_effects: false, fail_closed: true },
  // 4. Reconcile any intent without an outcome.
  { id: "recover", starts_effects: true, fail_closed: false },
  // 5. Renewals written before the act's expiry.
  { id: "renewals", starts_effects: true, fail_closed: false },
  // 6. Reverts due, oldest first, at most 10. Before anything new, on purpose.
  { id: "reverts", starts_effects: true, fail_closed: false },
  // 7. Hold-check live acts.
  { id: "hold_check", starts_effects: false, fail_closed: false },
  // 8. CloudTrail confirmations due, at most 10.
  { id: "confirmations", starts_effects: false, fail_closed: false },
  // 9. Standing orders: the trail queue, then slow-path proposals.
  { id: "standing_orders", starts_effects: true, fail_closed: false },
  // 10. Act requests: check, then execute.
  { id: "act_requests", starts_effects: true, fail_closed: false },
  // 11. Plan requests, at most 5.
  { id: "plan_requests", starts_effects: false, fail_closed: false },
  // 12. Health probe and the tick.
  { id: "health", starts_effects: false, fail_closed: false },
] as const);

export type StepId = (typeof SWEEP_STEPS)[number]["id"];
export const STEP_IDS: readonly StepId[] = Object.freeze(SWEEP_STEPS.map((s) => s.id));

/**
 * May step `id` start an effecting call (before the cutoff)? Every step that starts effects, and two that mostly read
 * `hold_check`, whose re-assertion re-applies a signed forward step, and `confirmations`, whose deviation reverts the
 * act at once. Both still run after the cutoff, as reads; only their effecting calls wait.
 */
export function mayEffect(id: StepId): boolean {
  return (
    id === "hold_check" || id === "confirmations" || (SWEEP_STEPS.find((s) => s.id === id)?.starts_effects ?? false)
  );
}

/** The function's timeout (the template's), and the point after which no step that starts an effect begins. */
export const SWEEP_TIMEOUT_MS = SWEEP_TIMEOUT_S * 1_000;
export const EFFECT_CUTOFF_MS = 60_000;
/** No step begins with less than this left, so a sweep never outlives its timeout with a call in flight. */
export const STEP_RESERVE_MS = 15_000;

export type StepOutcome = "ok" | "failed" | "unbuilt" | "tampered";

/** The final verdicts the verifier writes, counted on each `tick`. */
export type VerdictKind = (typeof VERDICTS)[number];

/**
 * What a sweep counts for its `tick`: act requests looked at, final verdicts written, and the held acts still waiting
 * (hold.ts `holdsPending`; the last whole count reported wins). `failed` keeps the first thrown error's AWS code for
 * the sweep's line, and nothing else of the error.
 */
export interface Tally {
  readonly actSeen: () => void;
  readonly verdict: (kind: VerdictKind) => void;
  readonly holdsPending: (n: number) => void;
  readonly failed: (e: unknown) => "failed";
}

export interface SweepContext {
  readonly env: VerifierEnv;
  /** Milliseconds since the sweep began. */
  readonly elapsed: () => number;
  /**
   * Asked before every effecting call. True only in a step that may effect (`mayEffect`) and only before
   * EFFECT_CUTOFF_MS; once the cutoff is seen the gate stays shut for the rest of the sweep, whatever the clock does.
   */
  readonly mayStartEffect: () => boolean;
  readonly tally: Tally;
}

export type Step = (ctx: SweepContext) => Promise<StepOutcome>;
export type Steps = Readonly<Record<StepId, Step>>;

const unbuilt: Step = async () => "unbuilt";

/** The steps as built so far: every one unbuilt in the scaffold. */
export const BUILT_STEPS: Steps = Object.freeze(
  Object.fromEntries(STEP_IDS.map((id) => [id, unbuilt])) as Record<StepId, Step>,
);

/**
 * Several parts run as one sweep step, in order (`act_requests` runs the single acts, then the signed plan tranches;
 * `recover` runs reconciliation, then the plan side). `failed` when any part failed or threw, `unbuilt` only when
 * every part is, else `ok`. Every part runs: one part failing never skips the next.
 */
export function chainSteps(...parts: readonly Step[]): Step {
  return async (ctx) => {
    const outs: StepOutcome[] = [];
    for (const part of parts) outs.push(await part(ctx).catch((e: unknown): StepOutcome => ctx.tally.failed(e)));
    if (outs.some((o) => o !== "ok" && o !== "unbuilt")) return "failed";
    return outs.length > 0 && outs.every((o) => o === "unbuilt") ? "unbuilt" : "ok";
  };
}

export interface SweepReport {
  readonly outcomes: Readonly<Partial<Record<StepId, StepOutcome | "deferred">>>;
  readonly ran: number;
  readonly deferred: number;
  readonly failed: number;
  readonly unbuilt: number;
  readonly first_failed: StepId | null;
  /** AWS's code for the first error a step threw, `other` for any other error; null when none threw. */
  readonly first_error: LogId<"aws_error_code"> | null;
  readonly aborted: boolean;
  readonly healthy: boolean;
  readonly ms: number;
  readonly acts_seen: number;
  readonly verdicts: Readonly<Record<VerdictKind, number>>;
  /** Held acts still waiting at the sweep's end: the tick's `holds_pending` (metric `defend_holds_pending`). */
  readonly holds_pending: number;
}

/**
 * Runs one sweep: the steps in SWEEP_STEPS order. After EFFECT_CUTOFF_MS a step that starts effects is deferred to the
 * next sweep; with less than STEP_RESERVE_MS left no step begins. A step that throws counts as failed; a fail-closed
 * step that does not succeed ends the sweep. Healthy only when every step ran and returned ok.
 */
export async function sweep(env: VerifierEnv, steps: Steps, now: () => number): Promise<SweepReport> {
  const start = now();
  const elapsed = (): number => now() - start;
  // The effect gate: shut for good the first time the cutoff is seen, between steps or inside one.
  let effectsShut = false;
  const effectsOpen = (): boolean => {
    if (!effectsShut && elapsed() >= EFFECT_CUTOFF_MS) effectsShut = true;
    return !effectsShut;
  };
  let actsSeen = 0;
  let holds = 0;
  let firstError: SweepReport["first_error"] = null;
  const verdicts = Object.fromEntries(VERDICTS.map((v) => [v, 0])) as Record<VerdictKind, number>;
  const tally: Tally = Object.freeze({
    actSeen: (): void => {
      actsSeen++;
    },
    verdict: (kind: VerdictKind): void => {
      if (Object.hasOwn(verdicts, kind)) verdicts[kind]++;
    },
    holdsPending: (n: number): void => {
      if (Number.isSafeInteger(n) && n >= 0) holds = n;
    },
    failed: (e: unknown) => {
      firstError ??= logId("aws_error_code", readErrorCode(e));
      return "failed";
    },
  });
  const outcomes: Partial<Record<StepId, StepOutcome | "deferred">> = {};
  let aborted = false;
  for (const step of SWEEP_STEPS) {
    if (aborted) break;
    const t = elapsed();
    if ((step.starts_effects && !effectsOpen()) || t > SWEEP_TIMEOUT_MS - STEP_RESERVE_MS) {
      outcomes[step.id] = "deferred";
      continue;
    }
    const ctx: SweepContext = Object.freeze({
      env,
      elapsed,
      mayStartEffect: (): boolean => mayEffect(step.id) && effectsOpen(),
      tally,
    });
    let outcome: StepOutcome;
    try {
      outcome = await steps[step.id](ctx);
    } catch (e) {
      outcome = tally.failed(e);
    }
    // A complete scan reporting tamper still permits gated reverts. An unread scan stops the entire sweep.
    const detected = step.id === "tamper" && outcome === "tampered";
    if (outcome !== "ok" && outcome !== "failed" && outcome !== "unbuilt") outcome = "failed";
    outcomes[step.id] = outcome;
    if (step.fail_closed && outcome !== "ok" && !detected) aborted = true;
  }
  const values = STEP_IDS.map((id) => outcomes[id]);
  const count = (o: StepOutcome | "deferred"): number => values.filter((v) => v === o).length;
  return Object.freeze({
    outcomes: Object.freeze(outcomes),
    ran: values.filter((v) => v === "ok" || v === "failed" || v === "unbuilt").length,
    deferred: count("deferred"),
    failed: count("failed"),
    unbuilt: count("unbuilt"),
    first_failed: STEP_IDS.find((id) => outcomes[id] === "failed") ?? null,
    first_error: firstError,
    aborted,
    healthy: values.every((v) => v === "ok"),
    ms: elapsed(),
    acts_seen: actsSeen,
    verdicts: Object.freeze({ ...verdicts }),
    holds_pending: holds,
  });
}

export interface VerifierDeps {
  readonly env: () => Readonly<Record<string, string | undefined>>;
  readonly steps: Steps;
  readonly now: () => number;
  readonly log: ObsLine;
}

export type WakeResult = { readonly outcome: "refused"; readonly reason: string } | SweepReport;

/** One wake: read the environment (fail closed), sweep, write one line. */
export async function wake(deps: VerifierDeps): Promise<WakeResult> {
  const env = readEnv(deps.env());
  if (!env.ok) {
    deps.log.error("defend.env.refused", { reason: env.reason });
    return Object.freeze({ outcome: "refused", reason: env.reason });
  }
  const report = await sweep(env.env, deps.steps, deps.now);
  const { ran, deferred, failed, unbuilt, first_failed, first_error, aborted, healthy, ms } = report;
  const counts = { ran, deferred, failed, unbuilt, first_failed, aborted, healthy, ms };
  if (healthy) deps.log.info("defend.sweep.finished", { ...counts });
  else deps.log.warn("defend.sweep.finished", { ...counts, ...(first_error === null ? {} : { first_error }) });
  return report;
}
