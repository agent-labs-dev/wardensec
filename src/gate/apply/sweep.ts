import type { Json } from "../../release/canon.js";
import type { ApplyResult, Hex64, StackPlanRequest, StackPlanResult } from "./apply.js";
import { type GateIssue, type GateStack, valueSha256 } from "./params.js";

// The gate's hourly `sweep`, its expiry part. A time-boxed keeper parameter
// (params.json `time_boxed`: GateBootstrap, the BreakglassPrincipals entries) whose signing record's `expires` has
// passed is reverted: the gate's fold already holds the narrower signed value again, so a live stack still running the
// wider one is planned back to it and applied. The clear value of that narrower value is the template's own default,
// held to the signed hash; the gate never invents a value, and when the default is not the signed one it reports that
// instead of planning. A revert only narrows, so the plan needs no record: its parameter reads `signed`. The plan goes
// through the ordinary `plan` and `apply` operations, so every check of 3.9.3 runs.
//
// A stack already at the template default (the closed form) holds no grant: nothing to revert, whatever the fold signs.
// Each issue's detail starts `<names> on <stack>: <why>: `, which the head's log line reads.
//
// Before genesis, head-wiring.ts bootstrapSweep reports clock expiry without applying a change. The
// drift compare, the veto revert of an active-lane scanner and the SweepCompleted metric are slice. Sweep writes
// nothing else.

/** A live wardensec stack as the sweep sees it. */
export interface SweepStack {
  readonly stack: GateStack;
  /** The stack's live parameter values. */
  readonly live: Readonly<Record<string, string>>;
  /** The adopted release's template for this stack, parsed. */
  readonly template: Json;
}

export interface SweepDeps {
  readonly stacks: () => Promise<readonly SweepStack[]>;
  /** The newest effectively adopted release: live stacks run an adopted release (W-D1). */
  readonly adopted_release_sha256: Hex64;
  /** The adopted params.json's `time_boxed` names. */
  readonly timeBoxed: readonly string[];
  /** The value hash the gate's fold holds as signed for this stack's parameter now, or null. */
  readonly signed: (stack: GateStack, name: string) => string | null;
  readonly plan: (r: StackPlanRequest) => Promise<StackPlanResult>;
  readonly apply: (plan_sha256: Hex64) => Promise<ApplyResult>;
}

export interface SweepRevert {
  readonly stack: GateStack;
  readonly params: readonly string[];
  readonly plan_sha256: Hex64 | null;
  readonly applied: boolean;
}

export interface SweepResult {
  readonly reverts: readonly SweepRevert[];
  /** What the sweep could not revert, in the gate's own words. */
  readonly issues: readonly GateIssue[];
}

function defaultOf(template: Json, name: string): string | null {
  const params = (template as { Parameters?: Record<string, { Default?: unknown }> } | null)?.Parameters;
  const d = params?.[name]?.Default;
  return typeof d === "string" ? d : typeof d === "number" ? String(d) : null;
}

/** Plans and applies the revert of every expired time-boxed keeper value on the live stacks. */
export async function sweepExpiry(deps: SweepDeps): Promise<SweepResult> {
  const reverts: SweepRevert[] = [];
  const issues: GateIssue[] = [];
  for (const s of await deps.stacks()) {
    const back: Record<string, string> = {};
    for (const name of [...deps.timeBoxed].sort()) {
      const live = s.live[name];
      const signed = deps.signed(s.stack, name);
      if (live === undefined || signed === null || valueSha256(live) === signed) continue;
      const d = defaultOf(s.template, name);
      if (d !== null && live === d) continue;
      if (d === null || valueSha256(d) !== signed) {
        issues.push({
          code: "GATE_PARAM_NOT_READ",
          detail: `${name} on ${s.stack}: not read: the clear form of its signed value (not the template default)`,
        });
        continue;
      }
      back[name] = d;
    }
    const names = Object.keys(back);
    if (names.length === 0) continue;
    const planned = await deps.plan({
      release_sha256: deps.adopted_release_sha256,
      index_chain: [],
      stack: s.stack,
      keeper_params: back,
    });
    const on = (why: string, r: GateIssue): GateIssue => ({
      code: r.code,
      detail: `${names.join(",")} on ${s.stack}: ${why}: ${r.detail}`.slice(0, 1024),
    });
    if (!planned.ok || planned.plan.refusals.length > 0) {
      issues.push(...(planned.ok ? planned.plan.refusals : planned.refusals).map((r) => on("plan refused", r)));
      reverts.push({
        stack: s.stack,
        params: names,
        plan_sha256: planned.ok ? planned.plan.plan_sha256 : null,
        applied: false,
      });
      continue;
    }
    const applied = await deps.apply(planned.plan.plan_sha256);
    if (!applied.ok) issues.push(...applied.refusals.map((r) => on("apply refused", r)));
    reverts.push({ stack: s.stack, params: names, plan_sha256: planned.plan.plan_sha256, applied: applied.ok });
  }
  return { reverts, issues: issues.slice(0, 64) };
}
