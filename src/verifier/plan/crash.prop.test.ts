import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { loadLedger } from "../ledger.js";
import { reconcile } from "../reconcile.js";
import { hashOf, makePlan, PlanWorld, type StepSpec } from "../testing/plan-world.js";
import { CONTAINED, executeTranche, recoverPlans } from "./execute.js";

// ("Crash"): a crash at any store write or call of the sweep that runs a tranche, with the write or call either lost or
// landed before its answer was lost. Then sweeps a minute apart: reconciliation, then the plan side of recovery (and
// the judge's step taking the tranche again if `plan_accepted` itself was lost). Within six sweeps the tranche is done;
// every step has exactly one final outcome; a step counted contained has its whole effect and is live, any other step
// has none and is not live; no call happened that a stored intent did not describe; and the ledger loads as one chain.

type Obj = { readonly [k: string]: Json };

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

async function play(seed: number) {
  const rand = rng(seed);
  const count = 2 + Math.floor(rand() * 5);
  const specs: StepSpec[] = Array.from({ length: count }, (_, i) => ({
    target: rand() < 0.2 && i > 0 ? `r${i}` : `r${i + 1}`,
    calls: 1 + Math.floor(rand() * 2),
  }));
  const plan = makePlan(specs);
  const plan_hash = hashOf(plan);
  const w = new PlanWorld(plan);
  w.limits = { ...w.limits, live_acts_per_target: 2 };
  for (const s of plan.steps) {
    if (rand() < 0.2)
      w.errors.set(
        s.n,
        new Map([[s.binding.forward.length === 2 ? "tag_role" : "attach_role_policy", "AccessDenied"]]),
      );
  }
  const tranche = { plan, plan_hash, tranche: "now" as const, steps: plan.steps.map((s) => s.n), apply_ms: w.t };
  w.crashAt = 1 + Math.floor(rand() * (6 + count * 8));
  w.crashLands = rand() < 0.5;
  await executeTranche(w.context(await w.ledger()), tranche, w.entries()).catch(() => null);
  const interrupted = !w.entries().some((e) => e.kind === "plan_done");
  w.crashAt = Number.POSITIVE_INFINITY;
  for (let sweep = 0; sweep < 6; sweep++) {
    w.t += 70_000;
    const ledger = await w.ledger();
    const ctx = w.context(ledger);
    await reconcile(ctx, w.entries());
    const entries = w.entries();
    if (!entries.some((e) => e.kind === "plan_accepted")) await executeTranche(ctx, tranche, entries);
    else await recoverPlans(ctx, entries, () => Promise.resolve(plan));
  }
  return { w, plan, plan_hash, specs, interrupted };
}

describe("plan execution survives a crash anywhere", () => {
  it("ends every tranche with one outcome per step and effects that match", { timeout: 120_000 }, async () => {
    const seen = { interrupted: 0, contained: 0, not: 0 };
    for (let seed = 1; seed <= 160; seed++) {
      const { w, plan, plan_hash, specs, interrupted } = await play(seed);
      if (interrupted) seen.interrupted++;
      const at = `seed ${seed}`;
      const entries = w.entries();
      const done = entries.filter((e) => e.kind === "plan_done");
      expect(done, at).toHaveLength(1);
      const loaded = await loadLedger(w.store());
      expect(loaded.ok, at).toBe(true);
      if (!loaded.ok) continue;
      for (const s of plan.steps) {
        const finals = entries
          .filter((e) => e.kind === "plan_step_outcome" && (e.step as Obj).n === s.n)
          .map((e) => (e.step as Obj).outcome as string)
          .filter((o) => o !== "held_cap");
        expect(finals, `${at} step ${s.n}`).toHaveLength(1);
        const contained = CONTAINED.includes(finals[0] as never);
        seen[contained ? "contained" : "not"]++;
        const live = loaded.state.active.has(`${plan_hash.slice(0, 12)}.${s.n}`);
        const effect = w.stepEffect(s.n, specs[s.n - 1]?.calls ?? 2);
        expect([contained, live, effect], `${at} step ${s.n} ${finals[0]}`).toEqual(
          contained ? [true, true, "on"] : [false, false, "off"],
        );
      }
      expect(w.undescribedCalls, at).toEqual([]);
      expect(w.sameTargetOverlap, at).toBe(0);
    }
    // The schedule really exercised recovery, and both endings.
    expect(seen.interrupted).toBeGreaterThan(40);
    expect(seen.contained).toBeGreaterThan(100);
    expect(seen.not).toBeGreaterThan(40);
  });
});
