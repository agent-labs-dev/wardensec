import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { Json } from "../../release/canon.js";
import type { ApplyResult, GatePlan, StackPlanRequest, StackPlanResult } from "./apply.js";
import type { GateStack } from "./params.js";
import { type SweepDeps, type SweepStack, sweepExpiry } from "./sweep.js";

// The hourly expiry sweep on the gate stack's two time-boxed parameters. Its refusal pages "a break-glass or bootstrap
// grant may be outliving its window", so it refuses only when a value is live past its window and cannot be set back,
// or when the sweep truly cannot tell; a stack already at the closed form holds no grant, whatever the fold signs.

const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const ROLE_A = "arn:aws:iam::111122223333:role/BreakA";
const ROLE_B = "arn:aws:iam::111122223333:role/BreakB";
const PLAN = "f".repeat(64);

/** The gate template's two time-boxed parameters, at their shipped defaults. */
const TPL = {
  Parameters: {
    GateBootstrap: { Type: "String", Default: "no" },
    BreakglassPrincipals: { Type: "String", Default: "" },
    InstallId: { Type: "String" },
  },
} as Json;

function world(o: {
  template?: Json;
  live: Record<string, string>;
  signed: Record<string, string>;
  plan?: (r: StackPlanRequest) => StackPlanResult;
  apply?: ApplyResult;
}) {
  const planned: StackPlanRequest[] = [];
  const applied: string[] = [];
  const stacks: SweepStack[] = [
    { stack: "gate", live: { InstallId: "abcdefgh", ...o.live }, template: o.template ?? TPL },
  ];
  const deps: SweepDeps = {
    stacks: () => Promise.resolve(stacks),
    adopted_release_sha256: "a".repeat(64),
    timeBoxed: ["BreakglassPrincipals", "GateBootstrap"],
    signed: (stack: GateStack, name: string) => (stack === "gate" ? (o.signed[name] ?? null) : null),
    plan: (r) => {
      planned.push(r);
      return Promise.resolve(
        o.plan?.(r) ?? { ok: true, plan: { plan_sha256: PLAN, refusals: [] } as unknown as GatePlan },
      );
    },
    apply: (h) => {
      applied.push(h);
      return Promise.resolve(o.apply ?? { ok: true, plan_sha256: h, executed: true, change_set_arn: "arn" });
    },
  };
  return { deps, planned, applied };
}

describe("the expiry sweep on a fresh install", () => {
  it("answers ok when the bootstrap window was signed open and is already closed: no plan, no issue", async () => {
    // Genesis signs the snapshot setup rendered at A11, while the bootstrap window was still open; A11's close then
    // set GateBootstrap=no before the first signature. The fold holds "yes" with no window; the stack runs "no".
    const w = world({
      live: { GateBootstrap: "no", BreakglassPrincipals: "" },
      signed: { GateBootstrap: sha("yes"), BreakglassPrincipals: sha("") },
    });
    expect(await sweepExpiry(w.deps)).toEqual({ reverts: [], issues: [] });
    expect(w.planned).toEqual([]);
    expect(w.applied).toEqual([]);
  });

  it("answers ok when a signed break-glass value is still in force, or the stack already runs no break-glass", async () => {
    const inForce = world({
      live: { GateBootstrap: "no", BreakglassPrincipals: ROLE_A },
      signed: { GateBootstrap: sha("no"), BreakglassPrincipals: sha(ROLE_A) },
    });
    expect(await sweepExpiry(inForce.deps)).toEqual({ reverts: [], issues: [] });
    // A break-glass role signed in force, yet the stack already runs none: narrower than signed, nothing to revert.
    const closed = world({
      live: { GateBootstrap: "no", BreakglassPrincipals: "" },
      signed: { GateBootstrap: sha("no"), BreakglassPrincipals: sha(ROLE_A) },
    });
    expect(await sweepExpiry(closed.deps)).toEqual({ reverts: [], issues: [] });
    expect([...inForce.planned, ...closed.planned]).toEqual([]);
  });
});

describe("the expiry sweep on a value live past its window", () => {
  it("plans and applies a break-glass value back to the closed form once its window has run out", async () => {
    // The record's window ran out: the fold holds its `before` (no break-glass) again; the stack still runs the role.
    const w = world({
      live: { GateBootstrap: "no", BreakglassPrincipals: ROLE_A },
      signed: { GateBootstrap: sha("no"), BreakglassPrincipals: sha("") },
    });
    expect(await sweepExpiry(w.deps)).toEqual({
      reverts: [{ stack: "gate", params: ["BreakglassPrincipals"], plan_sha256: PLAN, applied: true }],
      issues: [],
    });
    expect(w.planned.map((p) => p.keeper_params)).toEqual([{ BreakglassPrincipals: "" }]);
    expect(w.applied).toEqual([PLAN]);
  });

  it("plans a bootstrap window signed closed but live open back to no", async () => {
    const w = world({
      live: { GateBootstrap: "yes", BreakglassPrincipals: "" },
      signed: { GateBootstrap: sha("no"), BreakglassPrincipals: sha("") },
    });
    const r = await sweepExpiry(w.deps);
    expect(r.issues).toEqual([]);
    expect(w.planned.map((p) => p.keeper_params)).toEqual([{ GateBootstrap: "no" }]);
  });

  it("refuses a revert whose apply is refused, naming the parameter and the stack", async () => {
    const w = world({
      live: { GateBootstrap: "no", BreakglassPrincipals: ROLE_A },
      signed: { GateBootstrap: sha("no"), BreakglassPrincipals: sha("") },
      apply: { ok: false, refusals: [{ code: "GATE_CHANGE_SET_FAILED", detail: "the change set failed" }] },
    });
    const r = await sweepExpiry(w.deps);
    expect(r.reverts).toEqual([{ stack: "gate", params: ["BreakglassPrincipals"], plan_sha256: PLAN, applied: false }]);
    expect(r.issues).toEqual([
      { code: "GATE_CHANGE_SET_FAILED", detail: "BreakglassPrincipals on gate: apply refused: the change set failed" },
    ]);
  });

  it("refuses a revert whose plan is refused, naming the parameter and the stack", async () => {
    const w = world({
      live: { GateBootstrap: "no", BreakglassPrincipals: ROLE_A },
      signed: { GateBootstrap: sha("no"), BreakglassPrincipals: sha("") },
      plan: () => ({ ok: false, refusals: [{ code: "GATE_STACK_IN_PROGRESS", detail: "UPDATE_IN_PROGRESS" }] }),
    });
    const r = await sweepExpiry(w.deps);
    expect(r.reverts).toEqual([{ stack: "gate", params: ["BreakglassPrincipals"], plan_sha256: null, applied: false }]);
    expect(r.issues).toEqual([
      { code: "GATE_STACK_IN_PROGRESS", detail: "BreakglassPrincipals on gate: plan refused: UPDATE_IN_PROGRESS" },
    ]);
    expect(w.applied).toEqual([]);
  });

  it("refuses, naming it, a live value whose signed clear form it cannot read", async () => {
    // Two roles live, one signed: the signed value is neither the live one nor the closed form, so the sweep cannot
    // tell what to set and never invents it.
    const w = world({
      live: { GateBootstrap: "no", BreakglassPrincipals: `${ROLE_A},${ROLE_B}` },
      signed: { GateBootstrap: sha("no"), BreakglassPrincipals: sha(ROLE_A) },
    });
    const r = await sweepExpiry(w.deps);
    expect(r.reverts).toEqual([]);
    expect(r.issues).toEqual([
      {
        code: "GATE_PARAM_NOT_READ",
        detail: "BreakglassPrincipals on gate: not read: the clear form of its signed value (not the template default)",
      },
    ]);
    expect(w.planned).toEqual([]);
    expect(JSON.stringify(r)).not.toContain(ROLE_A);
  });

  it("refuses, naming it, a time-boxed value whose template gives no closed form, even an empty one", async () => {
    // With no Default the sweep has no closed form to compare with or set: an empty live value is not taken as closed.
    const w = world({
      template: {
        Parameters: {
          GateBootstrap: { Type: "String", Default: "no" },
          BreakglassPrincipals: { Type: "String" },
          InstallId: { Type: "String" },
        },
      } as Json,
      live: { GateBootstrap: "no", BreakglassPrincipals: "" },
      signed: { GateBootstrap: sha("no"), BreakglassPrincipals: sha(ROLE_A) },
    });
    const r = await sweepExpiry(w.deps);
    expect(r).toEqual({
      reverts: [],
      issues: [
        {
          code: "GATE_PARAM_NOT_READ",
          detail:
            "BreakglassPrincipals on gate: not read: the clear form of its signed value (not the template default)",
        },
      ],
    });
    expect(w.planned).toEqual([]);
  });
});
