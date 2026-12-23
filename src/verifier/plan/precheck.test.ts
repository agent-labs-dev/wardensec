import { describe, expect, it } from "vitest";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { FENCE_DOCUMENT, fencePolicyArn } from "../actions/fence.js";
import { CLASS_RAISES } from "../actions/table.js";
import { fenceHand } from "../hands/iam-fence.js";
import { PROTECTED_SOURCES } from "../judge/protect.js";
import type { DefendEntry } from "../ledger.js";
import { PLAN_CLASS_ROSE_WHY, PLAN_PROTECTED_WHY } from "../parse.js";
import { hashOf, makePlan, PlanWorld, type StepSpec, T0 } from "../testing/plan-world.js";
import { containedSteps, executeTranche, lastOutcomes, liveSteps, type PlanContext, roseSteps } from "./execute.js";
import { alreadyInPlace } from "./precheck.js";
import type { ResponsePlan, Step } from "./records.js";

// (item 2): immediately before each step's write the verifier records one outcome from the closed list, from a fake
// estate (PlanWorld: a real ledger over a versioned bucket, hands whose effects are a map).

type Obj = { readonly [k: string]: Json };

function setup(specs: readonly StepSpec[]) {
  const plan = makePlan(specs);
  const w = new PlanWorld(plan);
  return { plan, w, plan_hash: hashOf(plan) };
}

const kinds = (w: PlanWorld, k: string): DefendEntry[] => w.entries().filter((e) => e.kind === k);
const outcomeOf = (w: PlanWorld, n: number): Obj | undefined =>
  kinds(w, "plan_step_outcome")
    .map((e) => e.step as Obj)
    .filter((s) => s.n === n)
    .at(-1);
const cursorsOf = (w: PlanWorld): number[] => kinds(w, "plan_cursor").map((e) => (e.cursor as Obj).n as number);
const callsOn = (w: PlanWorld, n: number): string[] => w.callOrder.filter((c) => c.item === n).map((c) => c.op);

async function run(
  plan: ResponsePlan,
  w: PlanWorld,
  plan_hash: string,
  o: { tranche?: "now" | "held"; steps?: number[]; tweak?: (ctx: PlanContext) => PlanContext } = {},
) {
  const ledger = await w.ledger();
  const base = w.context(ledger);
  const ctx = o.tweak === undefined ? base : o.tweak(base);
  const r = await executeTranche(
    ctx,
    {
      plan,
      plan_hash,
      tranche: o.tranche ?? "now",
      steps: o.steps ?? plan.steps.map((s) => s.n),
      apply_ms: w.t,
    },
    w.entries(),
  );
  return { r, ledger };
}

describe("apply-time outcomes", () => {
  it("applied: the write succeeded and the read-back shows the effect", async () => {
    const { plan, w, plan_hash } = setup([{}]);
    const { r } = await run(plan, w, plan_hash);
    expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "applied" });
    expect(r?.state).toBe("complete");
  });

  it("already: the hand's own read shows the exact effect; nothing is written, so there is nothing to undo", async () => {
    const { plan, w, plan_hash } = setup([{}, {}]);
    w.effects.set("1/0", true);
    w.effects.set("1/1", true);
    const { r, ledger } = await run(plan, w, plan_hash);
    expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "already" });
    expect(callsOn(w, 1)).toEqual([]);
    expect(cursorsOf(w)).toEqual([2]);
    expect(kinds(w, "intent").filter((e) => (e.call as Obj).item === 1)).toEqual([]);
    // The undo ledger: no live item for the step, so no revert will ever run for it.
    expect(liveSteps(ledger.state, plan_hash).map((a) => a.item)).toEqual([2]);
    expect(r?.state).toBe("complete");
    expect(kinds(w, "plan_done")[0]?.done).toMatchObject({ contained: 2, steps: 2 });
  });

  it("is not already when only part of the effect is in place: the step runs", async () => {
    const { plan, w, plan_hash } = setup([{}]);
    w.effects.set("1/0", true);
    await run(plan, w, plan_hash);
    expect(outcomeOf(w, 1)?.outcome).toBe("applied");
    expect(callsOn(w, 1)).toEqual(["attach_role_policy", "tag_role"]);
  });

  it("target_gone: no cursor, no call, nothing to undo, and contained when no paired step failed", async () => {
    const { plan, w, plan_hash } = setup([{ actor: "a/x1" }, { actor: "a/x2" }]);
    w.identities.set(1, null);
    const { r, ledger } = await run(plan, w, plan_hash);
    expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "target_gone" });
    expect(cursorsOf(w)).toEqual([2]);
    expect(callsOn(w, 1)).toEqual([]);
    expect(liveSteps(ledger.state, plan_hash).map((a) => a.item)).toEqual([2]);
    expect(r?.state).toBe("complete");
  });

  it("target_gone does not count as contained when a paired step for the same actor failed", async () => {
    const { plan, w, plan_hash } = setup([{ actor: "a/x1" }, { actor: "a/x1" }, { actor: "a/x2" }]);
    w.identities.set(1, null);
    w.errors.set(2, new Map([["attach_role_policy", "AccessDenied"]]));
    const { r } = await run(plan, w, plan_hash);
    expect(outcomeOf(w, 1)?.outcome).toBe("target_gone");
    expect(outcomeOf(w, 2)?.outcome).toBe("failed");
    expect(r?.state).toBe("partial");
    expect(kinds(w, "plan_done")[0]?.done).toMatchObject({ state: "partial", contained: 1, steps: 3 });
    expect([...containedSteps(plan, lastOutcomes(w.entries(), plan_hash))]).toEqual([3]);
  });

  it("a tranche whose only steps are gone with a failed partner is failed, not complete", async () => {
    const { plan, w, plan_hash } = setup([{ actor: "a/x1" }, { actor: "a/x1" }]);
    w.identities.set(1, null);
    w.errors.set(2, new Map([["attach_role_policy", "AccessDenied"]]));
    const { r } = await run(plan, w, plan_hash);
    expect(r?.state).toBe("failed");
  });

  it("target_changed: same name, another identity: refused, nothing called", async () => {
    const { plan, w, plan_hash } = setup([{}]);
    w.identities.set(1, "id-recreated");
    const { r } = await run(plan, w, plan_hash);
    expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "target_changed" });
    expect(callsOn(w, 1)).toEqual([]);
    expect(r?.state).toBe("failed");
  });

  it("protected_now: a signed set changed since signing protects the target: refused with the set", async () => {
    const { plan, w, plan_hash } = setup([{}, {}]);
    w.protections.set(1, "protected_breakglass");
    await run(plan, w, plan_hash);
    expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "protected_now", why: "protected_breakglass" });
    expect(callsOn(w, 1)).toEqual([]);
    expect(outcomeOf(w, 2)?.outcome).toBe("applied");
  });

  it("class_rose never executes without its confirmation: it moves to the held tranche, which runs it", async () => {
    const { plan, w, plan_hash } = setup([{}, {}]);
    w.rises.set(1, "crown_jewel_account");
    const now = await run(plan, w, plan_hash);
    expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "class_rose", why: "crown_jewel_account" });
    expect(callsOn(w, 1)).toEqual([]);
    expect(cursorsOf(w)).toEqual([2]);
    expect(now.r?.state).toBe("partial");
    expect(roseSteps(w.entries(), plan_hash)).toEqual([1]);

    // Running the now tranche again (recovery, a later sweep) still does not run it.
    await run(plan, w, plan_hash);
    expect(callsOn(w, 1)).toEqual([]);

    // The held tranche, executed only once the judge has its confirmation, takes it; its class is not asked again.
    const held = await run(plan, w, plan_hash, { tranche: "held", steps: [] });
    expect(callsOn(w, 1)).toEqual(["attach_role_policy", "tag_role"]);
    expect(outcomeOf(w, 1)?.outcome).toBe("applied");
    expect(held.r?.state).toBe("complete");
    const accepted = kinds(w, "plan_accepted").map((e) => e.plan as Obj);
    expect(accepted.map((a) => [a.tranche, a.steps])).toEqual([
      ["now", [1, 2]],
      ["held", [1]],
    ]);
    const done = kinds(w, "plan_done").map((e) => e.done as Obj);
    expect(done.map((d) => [d.tranche, d.state])).toEqual([
      ["now", "partial"],
      ["held", "complete"],
    ]);
  });

  it("a critical step's class is not asked: it cannot rise", async () => {
    const { plan, w, plan_hash } = setup([{ class: "critical" }]);
    w.rises.set(1, "crown_jewel_account");
    await run(plan, w, plan_hash);
    expect(outcomeOf(w, 1)?.outcome).toBe("applied");
  });

  it("held_cap: a cap reached since signing holds the step and the rest", async () => {
    const { plan, w, plan_hash } = setup([{}, {}]);
    w.limits = { ...w.limits, live_items: 1 };
    await run(plan, w, plan_hash);
    expect(outcomeOf(w, 1)?.outcome).toBe("applied");
    expect(outcomeOf(w, 2)).toEqual({ n: 2, outcome: "held_cap", why: "live_items" });
  });

  it("failed: AWS refused, the step is compensated and its code recorded", async () => {
    const { plan, w, plan_hash } = setup([{}]);
    w.errors.set(1, new Map([["tag_role", "AccessDenied"]]));
    await run(plan, w, plan_hash);
    expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "failed", code: "AccessDenied" });
    expect(w.stepEffect(1, 2)).toBe("off");
  });

  it("a read that fails decides nothing: no outcome, no call, the step waits", async () => {
    const { plan, w, plan_hash } = setup([{}]);
    await run(plan, w, plan_hash, {
      tweak: (c) => ({ ...c, ports: { ...c.ports, protectedNow: () => Promise.reject(new Error("unreadable")) } }),
    });
    expect(outcomeOf(w, 1)).toBeUndefined();
    expect(callsOn(w, 1)).toEqual([]);
  });

  it("re-reads a just-created identity that is not yet visible, and records the wait", async () => {
    const created_at = formatUtcSeconds(T0 - 30_000);
    const { plan, w, plan_hash } = setup([{ created_at }]);
    let reads = 0;
    await run(plan, w, plan_hash, {
      tweak: (c) => ({
        ...c,
        ports: {
          ...c.ports,
          identity: (_h, s) => Promise.resolve(++reads < 3 ? null : s.binding.target_identity),
        },
      }),
    });
    expect(reads).toBe(3);
    const o = outcomeOf(w, 1);
    expect(o?.outcome).toBe("applied");
    expect(o?.throttle_ms).toBe(w.sleeps.reduce((a, b) => a + b, 0));
  });

  it("an old target that reads as gone is target_gone at once", async () => {
    const { plan, w, plan_hash } = setup([{ created_at: formatUtcSeconds(T0 - 3_600_000) }]);
    w.identities.set(1, null);
    await run(plan, w, plan_hash);
    expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "target_gone" });
    expect(w.sleeps).toEqual([]);
  });
});

describe("already is the hand's exact read-back", () => {
  const ACCOUNT = "444455556666";
  const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/app/orders-api`;
  const NOW = Date.UTC(2026, 9, 21, 12, 0, 0);

  function fenceStep(): { plan_hash: string; step: Step } {
    const plan = makePlan([{}]);
    const base = plan.steps[0] as Step;
    const step = {
      ...base,
      binding: {
        ...base.binding,
        forward: [
          {
            i: 0,
            op: "write_role_fence",
            account: ACCOUNT,
            region: "global",
            resource_arn: ROLE_ARN,
            params: { PolicyArn: fencePolicyArn(ROLE_ARN, "abcdefgh") },
          },
        ],
      },
    } as Step;
    return { plan_hash: hashOf(plan), step };
  }

  function hand(document: string | null) {
    const list = () =>
      Promise.resolve({
        items: document === null ? [] : [{ policyArn: fencePolicyArn(ROLE_ARN, "abcdefgh") }],
        next: null,
      });
    return fenceHand({
      install: "abcdefgh",
      reader: {
        listAttachedRolePolicies: list,
        listAttachedUserPolicies: list,
        getPolicy: () => Promise.resolve({ defaultVersionId: "v1" }),
        getPolicyVersion: () => Promise.resolve({ document: document ?? "{}" }),
      },
      writer: () => ({ invoke: () => Promise.reject(new Error("no write in a precheck")) }),
      now: () => NOW,
      sleep: () => Promise.resolve(),
    });
  }

  const exact = () => JSON.stringify(FENCE_DOCUMENT);

  it("an attached policy with the exact deny is already", async () => {
    const { plan_hash, step } = fenceStep();
    expect(await alreadyInPlace(hand(exact()) as never, plan_hash, step)).toBe(true);
  });

  it("a policy of the same name with a different document is not already", async () => {
    const { plan_hash, step } = fenceStep();
    const other = exact().replace("Deny", "Allow");
    expect(other).not.toBe(exact());
    expect(await alreadyInPlace(hand(other) as never, plan_hash, step)).toBe(false);
    expect(await alreadyInPlace(hand(`${exact()} `) as never, plan_hash, step)).toBe(true);
    expect(await alreadyInPlace(hand(null) as never, plan_hash, step)).toBe(false);
  });
});

describe("the outcome records", () => {
  it("restate the class raises and the protected sources exactly", () => {
    expect([...PLAN_CLASS_ROSE_WHY]).toEqual([...CLASS_RAISES]);
    expect([...PLAN_PROTECTED_WHY]).toEqual(PROTECTED_SOURCES.map((s) => `protected_${s}`));
  });

  it("class_rose and protected_now must say why, from their own closed lists; throttle_ms is bounded", async () => {
    const ledger = await new PlanWorld().ledger();
    const ok = async (step: Obj): Promise<boolean> =>
      (await ledger.append({ kind: "plan_step_outcome", act_hash: "a".repeat(64), drill: false, step })).ok;
    expect(await ok({ n: 1, outcome: "applied" })).toBe(true);
    expect(await ok({ n: 1, outcome: "class_rose", why: "crown_jewel_account" })).toBe(true);
    expect(await ok({ n: 1, outcome: "class_rose" })).toBe(false);
    expect(await ok({ n: 1, outcome: "class_rose", why: "protected_breakglass" })).toBe(false);
    expect(await ok({ n: 1, outcome: "protected_now", why: "protected_breakglass" })).toBe(true);
    expect(await ok({ n: 1, outcome: "protected_now", why: "live_items" })).toBe(false);
    expect(await ok({ n: 1, outcome: "applied", throttle_ms: 1500 })).toBe(true);
    expect(await ok({ n: 1, outcome: "applied", throttle_ms: 60_001 })).toBe(false);
    expect(await ok({ n: 1, outcome: "applied", throttle_ms: 0 })).toBe(false);
  });
});
