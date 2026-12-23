import { describe, expect, it } from "vitest";
import type { VerifierEnv } from "./inputs.js";
import { EFFECT_CUTOFF_MS, mayEffect, STEP_IDS, type Step, type StepId, type Steps, sweep } from "./sweep.js";

// (6 sweep-order.test.ts): renewals before reverts, reverts before anything new, and no new effecting call after 60
// seconds, held inside a step as well as between steps.

const env = {} as VerifierEnv;

interface Call {
  readonly step: StepId;
  readonly at: number;
}

/** Steps that each try `tries` effecting calls of `cost` ms, starting each only when the sweep's gate is open. */
function effecting(clock: { t: number }, calls: Call[], tries: number, cost: number, refused: StepId[]): Steps {
  return Object.fromEntries(
    STEP_IDS.map((id) => [
      id,
      ((ctx) => {
        for (let i = 0; i < tries; i++) {
          if (!ctx.mayStartEffect()) {
            refused.push(id);
            break;
          }
          calls.push({ step: id, at: clock.t });
          clock.t += cost;
        }
        return Promise.resolve("ok");
      }) as Step,
    ]),
  ) as Steps;
}

// The steps the gate opens to are those that start effects, and the hold check and the confirmations, whose
// re-assertion and deviation revert are effecting calls (sweep.ts `mayEffect`).
const EFFECT_STEPS: readonly StepId[] = STEP_IDS.filter(mayEffect);

describe("sweep order", () => {
  it("runs recovery, then renewals, then reverts, then anything new", async () => {
    const clock = { t: 0 };
    const calls: Call[] = [];
    await sweep(env, effecting(clock, calls, 1, 100, []), () => clock.t);
    const first = (id: StepId): number => calls.findIndex((c) => c.step === id);
    expect(calls.map((c) => c.step)).toEqual(EFFECT_STEPS);
    expect(first("recover")).toBeLessThan(first("renewals"));
    expect(first("renewals")).toBeLessThan(first("reverts"));
    expect(first("reverts")).toBeLessThan(first("standing_orders"));
    expect(first("reverts")).toBeLessThan(first("act_requests"));
  });

  it("starts no effecting call at or after 60 seconds, even inside a step that began before", async () => {
    const clock = { t: 0 };
    const calls: Call[] = [];
    const refused: StepId[] = [];
    // Each step would make ten calls of 7 s: recovery alone would run to 70 s without the gate.
    const r = await sweep(env, effecting(clock, calls, 10, 7_000, refused), () => clock.t);
    expect(calls.length).toBeGreaterThan(0);
    for (const c of calls) expect(c.at).toBeLessThan(EFFECT_CUTOFF_MS);
    expect(calls.every((c) => c.step === "recover")).toBe(true);
    expect(calls).toHaveLength(9);
    expect(refused).toContain("recover");
    expect(r.outcomes.standing_orders).toBe("deferred");
    expect(r.outcomes.act_requests).toBe("deferred");
    expect(r.healthy).toBe(false);
  });

  it("lets reverts still begin before the cutoff when renewals ran long", async () => {
    let t = 0;
    const calls: StepId[] = [];
    const steps = Object.fromEntries(
      STEP_IDS.map((id) => [
        id,
        ((ctx) => {
          if (id === "renewals") t = EFFECT_CUTOFF_MS - 1;
          if (ctx.mayStartEffect()) calls.push(id);
          return Promise.resolve("ok");
        }) as Step,
      ]),
    ) as Steps;
    const r = await sweep(env, steps, () => t);
    expect(calls).toEqual([
      "recover",
      "renewals",
      "reverts",
      "hold_check",
      "confirmations",
      "standing_orders",
      "act_requests",
    ]);
    expect(r.healthy).toBe(true);
  });

  it("never opens the effect gate to a step that does not start effects", async () => {
    const seen: [StepId, boolean][] = [];
    const steps = Object.fromEntries(
      STEP_IDS.map((id) => [
        id,
        ((ctx) => {
          seen.push([id, ctx.mayStartEffect()]);
          return Promise.resolve("ok");
        }) as Step,
      ]),
    ) as Steps;
    await sweep(env, steps, () => 0);
    for (const [id, open] of seen) expect(open).toBe(EFFECT_STEPS.includes(id));
  });

  it("keeps the gate shut once the cutoff passes, whatever the clock does after", async () => {
    let t = 0;
    const later: boolean[] = [];
    const steps = Object.fromEntries(
      STEP_IDS.map((id) => [
        id,
        ((ctx) => {
          if (id === "recover") {
            t = EFFECT_CUTOFF_MS;
            later.push(ctx.mayStartEffect());
            t = 0; // a clock stepping back must not reopen it
            later.push(ctx.mayStartEffect());
          }
          if (id === "renewals") later.push(ctx.mayStartEffect());
          return Promise.resolve("ok");
        }) as Step,
      ]),
    ) as Steps;
    const r = await sweep(env, steps, () => t);
    expect(later).toEqual([false, false]);
    expect(r.outcomes.renewals).toBe("deferred");
    expect(r.outcomes.act_requests).toBe("deferred");
    expect(r.outcomes.hold_check).toBe("ok");
  });
});

// The production step map binds recover, renewals, reverts and act_requests to built code, in the fixed SWEEP_STEPS
// order, so a sweep on a healthy estate with nothing to do runs them all and none is unbuilt.
describe("the verifier's own step map", () => {
  it("binds the single act's four steps, run in the fixed order", async () => {
    const { VerifierWorld } = await import("../testing/verifier-world.js");
    const { verifierWake } = await import("./main.js");
    const w = new VerifierWorld();
    const r = await verifierWake(w.wiring());
    if (!("outcomes" in r.result)) throw new Error("refused");
    expect(Object.keys(r.result.outcomes)).toEqual(STEP_IDS);
    for (const id of ["recover", "renewals", "reverts", "act_requests"] as const) {
      expect(r.result.outcomes[id], id).toBe("ok");
    }
    // Step 9 drains the night watch orders: with none in force it drains nothing and is ok. Step 11 takes the response
    // plans the console asked for and the scanner proposed.
    expect(r.result.outcomes.standing_orders).toBe("ok");
    expect(r.result.outcomes.plan_requests).toBe("ok");
  });
});
