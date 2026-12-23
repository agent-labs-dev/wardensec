import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { s3Error } from "../../testing/__fixtures__/awslite-bucket.js";
import { pagerMail } from "../echo.js";
import { MemoryStore } from "../intake/testing.js";
import { DEFAULT_LIMITS } from "../judge/limits.js";
import { type DefendEntry, loadLedger, sealEntry } from "../ledger.js";
import { readEntry } from "../parse.js";
import { reconcile } from "../reconcile.js";
import { revertDue } from "../revert.js";
import { mailInputFor } from "../steps.js";
import { chainSteps, type SweepContext, type Step as SweepStep } from "../sweep.js";
import { hashOf, makePlan, PlanWorld, type StepSpec } from "../testing/plan-world.js";
import { planAtRest } from "./at-rest.js";
import {
  executeTranche,
  liveSteps,
  MAX_IN_FLIGHT,
  planEnvelope,
  planExecuteStep,
  planIsHash,
  planRecoverStep,
  recoverPlans,
  renewPlan,
  trancheState,
  UNDO_PLAN_HOLD_S,
  undoPlan,
} from "./execute.js";
import type { ResponsePlan } from "./records.js";
import { terminalNotice, terminalNoticeKey } from "./terminal.js";
import { timelineKey } from "./timeline.js";

// A signed tranche runs in order, four at most in flight and one per target, every step all or back, steps independent,
// with stops, held_cap, target_changed, the cursor, and the envelope acts "undo this plan" and "renew this plan".

type Obj = { readonly [k: string]: Json };

function setup(specs: readonly StepSpec[], o: Parameters<typeof makePlan>[1] = {}) {
  const plan = makePlan(specs, o);
  const w = new PlanWorld(plan);
  return { plan, w, plan_hash: hashOf(plan) };
}

const all = (plan: ResponsePlan): number[] => plan.steps.map((s) => s.n);
const kinds = (w: PlanWorld, k: string): DefendEntry[] => w.entries().filter((e) => e.kind === k);
const outcomeOf = (w: PlanWorld, n: number): Obj | undefined =>
  kinds(w, "plan_step_outcome")
    .map((e) => e.step as Obj)
    .filter((s) => s.n === n)
    .at(-1);

async function run(
  plan: ResponsePlan,
  w: PlanWorld,
  plan_hash: string,
  steps: readonly number[] = all(plan),
  gate: () => boolean = () => true,
) {
  const ledger = await w.ledger();
  const ctx = w.context(ledger, gate);
  const r = await executeTranche(ctx, { plan, plan_hash, tranche: "now", steps, apply_ms: w.t }, w.entries());
  return { r, ledger, ctx };
}

describe("plan execution", () => {
  it("runs every step in n order, at most four at once, on one chain, and ends complete", async () => {
    const { plan, w, plan_hash } = setup(Array.from({ length: 9 }, () => ({})));
    const { r } = await run(plan, w, plan_hash);
    expect(r?.state).toBe("complete");
    for (const n of all(plan)) {
      expect(outcomeOf(w, n)?.outcome).toBe("applied");
      expect(w.stepEffect(n, 2)).toBe("on");
    }
    expect(w.maxInFlight).toBeGreaterThan(1);
    expect(w.maxInFlight).toBeLessThanOrEqual(MAX_IN_FLIGHT);
    expect(kinds(w, "plan_cursor").map((e) => (e.cursor as Obj).n)).toEqual(all(plan));
    const done = kinds(w, "plan_done");
    expect(done).toHaveLength(1);
    expect(done[0]?.done).toEqual({ tranche: "now", state: "complete", contained: 9, steps: 9 });
    expect(w.undescribedCalls).toEqual([]);
    // The concurrent appends left one valid chain whose head agrees with the fold.
    const loaded = await loadLedger(w.store());
    expect(loaded.ok).toBe(true);
    if (loaded.ok) expect(liveSteps(loaded.state, plan_hash)).toHaveLength(9);
  });

  it("never has two steps on one target in flight, and starts every contain step before any secure step", async () => {
    const { plan, w, plan_hash } = setup([
      { target: "same" },
      { target: "same" },
      { target: "b" },
      { target: "c", stage: "secure" },
      { target: "d", stage: "secure" },
    ]);
    w.limits = { ...DEFAULT_LIMITS, live_acts_per_target: 2 };
    const { r } = await run(plan, w, plan_hash);
    expect(r?.state).toBe("complete");
    expect(w.sameTargetOverlap).toBe(0);
    const cursors = kinds(w, "plan_cursor").map((e) => e.seq as number);
    const firstSecure = kinds(w, "plan_cursor").find((e) => (e.cursor as Obj).n === 4)?.seq as number;
    for (const n of [1, 2, 3]) {
      const seq = kinds(w, "plan_cursor").find((e) => (e.cursor as Obj).n === n)?.seq as number;
      expect(seq).toBeLessThan(firstSecure);
    }
    expect(cursors).toEqual([...cursors].sort((a, b) => a - b));
  });

  it("compensates a failed step's completed calls, leaves the other steps standing, and ends partial", async () => {
    const { plan, w, plan_hash } = setup(Array.from({ length: 5 }, () => ({})));
    w.errors.set(3, new Map([["tag_role", "LimitExceeded"]]));
    const { r, ledger } = await run(plan, w, plan_hash);
    expect(r?.state).toBe("partial");
    expect(outcomeOf(w, 3)).toEqual({ n: 3, outcome: "failed", code: "LimitExceeded" });
    expect(w.stepEffect(3, 2)).toBe("off");
    expect(w.callOrder.filter((c) => c.item === 3).map((c) => c.op)).toEqual([
      "attach_role_policy",
      "tag_role",
      // DEF 3.12: the inverse of every forward call with an intent, newest first.
      "untag_role",
      "detach_role_policy",
    ]);
    for (const n of [1, 2, 4, 5]) expect(w.stepEffect(n, 2)).toBe("on");
    expect(liveSteps(ledger.state, plan_hash).map((a) => a.item)).toEqual([1, 2, 4, 5]);
    expect(kinds(w, "plan_done")[0]?.done).toMatchObject({ state: "partial", contained: 4, steps: 5 });
  });

  it("is failed when no step held", async () => {
    const { plan, w, plan_hash } = setup([{ calls: 1 }, { calls: 1 }]);
    w.errors.set(1, new Map([["attach_role_policy", "AccessDenied"]]));
    w.errors.set(2, new Map([["attach_role_policy", "AccessDenied"]]));
    const { r } = await run(plan, w, plan_hash);
    expect(r?.state).toBe("failed");
  });

  for (const reason of ["policy_tampered", "ledger_tampered", "enclave_unhealthy"] as const) {
    it(`turns the steps not yet started into not_started on ${reason}; started steps stand`, async () => {
      const { plan, w, plan_hash } = setup(Array.from({ length: 8 }, () => ({})));
      w.stopAfter = { started: 2, reason };
      const { r } = await run(plan, w, plan_hash);
      expect(r?.state).toBe("partial");
      const started = kinds(w, "plan_cursor").map((e) => (e.cursor as Obj).n as number);
      expect(started).toEqual([1, 2]);
      for (const n of started) expect(outcomeOf(w, n)?.outcome).toBe("applied");
      for (const n of all(plan).filter((m) => !started.includes(m))) {
        expect(outcomeOf(w, n)).toEqual({ n, outcome: "not_started", why: reason });
        expect(w.stepEffect(n, 2)).toBe("off");
      }
    });
  }

  it("stops on the verifier's own pause in the ledger", async () => {
    const { plan, w, plan_hash } = setup([{}, {}]);
    const ledger = await w.ledger();
    await ledger.append({ kind: "paused", pause: { by: "keeper" } });
    const ctx = w.context(ledger);
    const r = await executeTranche(ctx, { plan, plan_hash, tranche: "now", steps: [1, 2], apply_ms: w.t }, w.entries());
    expect(r?.state).toBe("failed");
    expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "not_started", why: "paused" });
    expect(w.callOrder).toEqual([]);
  });

  it("holds the rest at a live-item cap until expires_at, resumes when room frees, then expires what is left", async () => {
    const { plan, w, plan_hash } = setup(Array.from({ length: 5 }, () => ({})));
    w.limits = { ...DEFAULT_LIMITS, live_items: 2 };
    const first = await run(plan, w, plan_hash);
    expect(first.r?.state).toBe("running");
    expect([1, 2].map((n) => outcomeOf(w, n)?.outcome)).toEqual(["applied", "applied"]);
    for (const n of [3, 4, 5]) expect(outcomeOf(w, n)).toEqual({ n, outcome: "held_cap", why: "live_items" });
    // Another sweep with the cap still full writes nothing new.
    const before = w.entries().length;
    w.t += 30_000;
    await recoverPlans(w.context(await w.ledger()), w.entries(), () => Promise.resolve(plan));
    expect(w.entries().length).toBe(before);
    // One more item of room: step 3 runs, 4 and 5 stay held.
    w.limits = { ...DEFAULT_LIMITS, live_items: 3 };
    w.t += 30_000;
    await recoverPlans(w.context(await w.ledger()), w.entries(), () => Promise.resolve(plan));
    expect(outcomeOf(w, 3)?.outcome).toBe("applied");
    expect(outcomeOf(w, 4)?.outcome).toBe("held_cap");
    // Past expires_at: the held steps expire and the tranche ends.
    w.t = Date.parse(plan.expires_at) + 1_000;
    const [rep] = await recoverPlans(w.context(await w.ledger()), w.entries(), () => Promise.resolve(plan));
    expect(rep?.state).toBe("partial");
    expect(outcomeOf(w, 4)?.outcome).toBe("expired");
    expect(outcomeOf(w, 5)?.outcome).toBe("expired");
    expect(kinds(w, "plan_done")[0]?.done).toMatchObject({ state: "partial", contained: 3, steps: 5 });
  });

  it("refuses a step whose target changed identity and continues; a target that is gone counts as contained", async () => {
    // target_gone counts only when no paired step failed, so the gone target serves an actor of its own here.
    const { plan, w, plan_hash } = setup([{}, {}, { actor: "a/x3" }, {}]);
    w.identities.set(2, "id-recreated");
    w.identities.set(3, null);
    const { r } = await run(plan, w, plan_hash);
    expect(r?.state).toBe("partial");
    expect(outcomeOf(w, 2)?.outcome).toBe("target_changed");
    expect(outcomeOf(w, 3)?.outcome).toBe("target_gone");
    expect(w.callOrder.some((c) => c.item === 2 || c.item === 3)).toBe(false);
    expect(outcomeOf(w, 4)?.outcome).toBe("applied");
    expect(kinds(w, "plan_done")[0]?.done).toMatchObject({ contained: 3, steps: 4 });
  });

  it("starts nothing past expires_at: expired_unexecuted", async () => {
    const { plan, w, plan_hash } = setup([{}, {}]);
    w.t = Date.parse(plan.expires_at);
    const { r } = await run(plan, w, plan_hash);
    expect(r?.state).toBe("expired_unexecuted");
    expect(w.callOrder).toEqual([]);
  });

  // A solo keeper's held tranche, judged from its hold record, starts within one sweep window of its hold's end past
  // the plan's expires_at; the bound rides on its plan_accepted, so recovery holds the same one.
  it("starts a tranche given its own start bound past expires_at, records the bound, and recovery keeps it", async () => {
    const { plan, w, plan_hash } = setup([{}, {}]);
    w.t = Date.parse(plan.expires_at) + 60_000;
    const until_ms = w.t + 5 * 60_000;
    const ledger = await w.ledger();
    const ctx = w.context(ledger, () => false);
    const x = { plan, plan_hash, tranche: "held" as const, steps: all(plan), apply_ms: w.t, until_ms };
    await executeTranche(ctx, x, w.entries());
    expect(kinds(w, "plan_accepted")[0]?.expires_at).toBe(new Date(until_ms).toISOString().replace(/\.\d{3}Z$/, "Z"));
    expect(kinds(w, "plan_step_outcome")).toEqual([]);
    // The next sweep, still inside the bound, starts every step; past it, nothing would start.
    const again = await w.ledger();
    await recoverPlans(w.context(again), w.entries(), () => Promise.resolve(plan));
    expect(all(plan).map((n) => outcomeOf(w, n)?.outcome)).toEqual(["applied", "applied"]);
  });

  it("calls the terminal port once, when the plan's last tranche comes to rest, with the ledger as it then stands", async () => {
    const { plan, w, plan_hash } = setup([{}, {}]);
    const ledger = await w.ledger();
    const seen: number[] = [];
    const base = w.context(ledger);
    const ctx = {
      ...base,
      ports: {
        ...base.ports,
        terminal: (_p: ResponsePlan, _h: string, e: readonly DefendEntry[]) => {
          seen.push(e.filter((x) => x.kind === "plan_step_outcome").length);
          return Promise.resolve();
        },
      },
    };
    await executeTranche(ctx, { plan, plan_hash, tranche: "now", steps: all(plan), apply_ms: w.t }, w.entries());
    await executeTranche(ctx, { plan, plan_hash, tranche: "now", steps: all(plan), apply_ms: w.t }, w.entries());
    expect(seen).toEqual([2]);
  });

  it("leaves the rest to the next sweep when the effect gate shuts, and resumes from the cursor", async () => {
    const { plan, w, plan_hash } = setup(Array.from({ length: 6 }, () => ({})));
    let budget = 2;
    const gate = (): boolean => budget-- > 0;
    const first = await run(plan, w, plan_hash, all(plan), gate);
    expect(first.r?.state).toBe("running");
    expect(kinds(w, "plan_step_outcome").some((e) => (e.step as Obj).outcome === "not_started")).toBe(false);
    w.t += 20_000;
    const ledger = await w.ledger();
    const ctx = w.context(ledger);
    await reconcile(ctx, w.entries());
    const [rep] = await recoverPlans(w.context(await w.ledger()), w.entries(), () => Promise.resolve(plan));
    expect(rep?.state).toBe("complete");
    for (const n of all(plan)) expect(w.stepEffect(n, 2)).toBe("on");
    const cursors = kinds(w, "plan_cursor").map((e) => (e.cursor as Obj).n);
    expect(new Set(cursors).size).toBe(cursors.length);
  });

  it("does not execute a drill plan, and does not take one tranche twice", async () => {
    const drill = setup([{}], { drill: true });
    expect(await (await run(drill.plan, drill.w, drill.plan_hash)).r).toBeNull();
    expect(drill.w.entries()).toEqual([]);
    const { plan, w, plan_hash } = setup([{}]);
    await run(plan, w, plan_hash);
    const n = w.entries().length;
    const again = await run(plan, w, plan_hash);
    expect(again.r?.state).toBe("complete");
    expect(w.entries().length).toBe(n);
  });
});

describe("undo this plan, renew this plan", () => {
  it("undo is critical with the 30-minute hold and reverts every live step; renew moves every box", async () => {
    const { plan, w, plan_hash } = setup([{}, { class: "critical" }, {}]);
    const { ledger } = await run(plan, w, plan_hash);
    expect(planEnvelope(ledger.state, plan_hash, "revert")).toEqual({
      class: "critical",
      hold_s: UNDO_PLAN_HOLD_S,
      items: [1, 2, 3],
    });
    expect(planEnvelope(ledger.state, plan_hash, "renew")?.class).toBe("critical");
    const later = "2026-10-21T15:00:00Z";
    expect(await renewPlan(ledger, plan_hash, later)).toBe(true);
    expect(liveSteps(ledger.state, plan_hash).map((a) => a.expires_at)).toEqual([later, later, later]);
    w.t += 120_000;
    const l2 = await w.ledger();
    expect(await undoPlan(w.context(l2), w.entries(), plan_hash)).toBe(true);
    for (const n of [1, 2, 3]) expect(w.stepEffect(n, 2)).toBe("off");
    expect(liveSteps(l2.state, plan_hash)).toEqual([]);
    expect(planEnvelope(l2.state, plan_hash, "revert")).toBeNull();
    expect(await renewPlan(l2, plan_hash, later)).toBe(false);
  });

  it("renew is standard when every live step is", async () => {
    const { plan, w, plan_hash } = setup([{}, {}]);
    const { ledger } = await run(plan, w, plan_hash);
    expect(planEnvelope(ledger.state, plan_hash, "renew")).toEqual({ class: "standard", hold_s: null, items: [1, 2] });
  });

  it("the revert engine ends a plan step's box like any item", async () => {
    const { plan, w, plan_hash } = setup([{ calls: 1 }]);
    await run(plan, w, plan_hash);
    w.t += 3600_000 + 120_000;
    const { revertDue } = await import("../revert.js");
    const l = await w.ledger();
    const rep = await revertDue(w.context(l), w.entries());
    expect(rep.reverted).toBe(1);
    expect(w.stepEffect(1, 1)).toBe("off");
  });
});

describe("plan ledger kinds", () => {
  const ctx = {
    verifier_build: "b".repeat(64),
    at: "2026-10-21T12:00:00Z",
    authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 1, seq: 0 },
  };
  const h = "a".repeat(64);
  it("each kind carries its own field and no other", () => {
    expect(() =>
      sealEntry({ kind: "plan_cursor", act_hash: h, expires_at: "2026-10-21T13:00:00Z" }, null, ctx),
    ).toThrow();
    expect(() =>
      sealEntry({ kind: "plan_done", act_hash: h, step: { n: 1, outcome: "applied" } }, null, ctx),
    ).toThrow();
    expect(() => sealEntry({ kind: "intent_x" as never, act_hash: h }, null, ctx)).toThrow();
    const ok = sealEntry({ kind: "plan_step_outcome", act_hash: h, step: { n: 2, outcome: "applied" } }, null, ctx);
    expect(() => readEntry(ok as unknown as Json)).not.toThrow();
  });
  it("held_cap and not_started must say why; only failed carries a code; the plan hash is required", () => {
    expect(() =>
      sealEntry({ kind: "plan_step_outcome", act_hash: h, step: { n: 1, outcome: "held_cap" } }, null, ctx),
    ).toThrow();
    expect(() =>
      sealEntry({ kind: "plan_step_outcome", act_hash: h, step: { n: 1, outcome: "applied", code: "X1" } }, null, ctx),
    ).toThrow();
    expect(() => sealEntry({ kind: "plan_step_outcome", step: { n: 1, outcome: "applied" } }, null, ctx)).toThrow();
    expect(() =>
      sealEntry(
        { kind: "plan_step_outcome", act_hash: h, step: { n: 1, outcome: "failed", code: "AccessDenied" } },
        null,
        ctx,
      ),
    ).not.toThrow();
  });
  it("a cursor names only ops the action table holds", () => {
    const cursor = (op: string) => ({
      tranche: "now",
      n: 1,
      act: "aws.iam.role.quarantine",
      target_sha256: "f".repeat(64),
      class: "standard",
      forward: [
        {
          i: 0,
          op,
          account: "444455556666",
          region: "global",
          resource_arn: "arn:aws:iam::444455556666:role/r",
          params: {},
        },
      ],
    });
    const at = { kind: "plan_cursor" as const, act_hash: h, expires_at: "2026-10-21T13:00:00Z" };
    expect(() => sealEntry({ ...at, cursor: cursor("attach_role_policy") }, null, ctx)).not.toThrow();
    expect(() => sealEntry({ ...at, cursor: cursor("delete_everything") }, null, ctx)).toThrow();
  });
  it("the tranche state follows the outcomes", () => {
    expect(trancheState(["applied", "already", "target_gone"], 2)).toBe("complete");
    expect(trancheState(["applied", "failed"], 2)).toBe("partial");
    expect(trancheState(["failed", "not_started"], 1)).toBe("failed");
    expect(trancheState(["expired", "expired"], 0)).toBe("expired_unexecuted");
    expect(trancheState(["expired", "target_changed"], 0)).toBe("failed");
  });
});

describe("the sweep's plan parts", () => {
  const sctx = { mayStartEffect: () => true } as unknown as SweepContext;
  const step =
    (o: Awaited<ReturnType<SweepStep>>): SweepStep =>
    () =>
      Promise.resolve(o);

  it("chainSteps runs every part in order and fails when any part fails or throws", async () => {
    const order: number[] = [];
    const mark =
      (n: number): SweepStep =>
      () => {
        order.push(n);
        return Promise.resolve("ok");
      };
    expect(await chainSteps(mark(1), step("failed"), mark(2))(sctx)).toBe("failed");
    expect(order).toEqual([1, 2]);
    expect(await chainSteps(step("ok"), () => Promise.reject(new Error("x")))(sctx)).toBe("failed");
    expect(await chainSteps(step("unbuilt"), step("unbuilt"))(sctx)).toBe("unbuilt");
    expect(await chainSteps(step("unbuilt"), step("ok"))(sctx)).toBe("ok");
  });

  it("executes the accepted tranches, then recovery continues them in a later sweep", async () => {
    const { plan, w, plan_hash } = setup([{}, {}, {}]);
    w.limits = { ...DEFAULT_LIMITS, live_items: 1 };
    const deps = {
      open: async () => {
        const ledger = await w.ledger();
        return { ctx: w.context(ledger), entries: w.entries() };
      },
      load: () => Promise.resolve(plan),
      accepted: () => Promise.resolve([{ plan, plan_hash, tranche: "now" as const, steps: [1, 2, 3], apply_ms: w.t }]),
    };
    expect(await planExecuteStep(deps)(sctx)).toBe("ok");
    expect(outcomeOf(w, 2)?.outcome).toBe("held_cap");
    w.limits = { ...DEFAULT_LIMITS };
    w.t += 30_000;
    expect(await planRecoverStep(deps)(sctx)).toBe("ok");
    expect(kinds(w, "plan_done")[0]?.done).toMatchObject({ state: "complete", contained: 3 });
    expect(await planRecoverStep({ ...deps, open: () => Promise.resolve(null) })(sctx)).toBe("failed");
  });
});

// Recovery and execution hash the loaded body again. A body swapped in the store after the judge accepted the tranche
// carries no signature and starts nothing.
describe("a plan body that is not its hash starts no step", () => {
  it("refuses a swapped body in executeTranche and in recovery", async () => {
    const { plan, w, plan_hash } = setup([{}, {}]);
    const swapped = { ...plan, expires_at: new Date(Date.parse(plan.expires_at) + 3_600_000).toISOString() };
    expect(planIsHash(plan, plan_hash)).toBe(true);
    expect(planIsHash(swapped as ResponsePlan, plan_hash)).toBe(false);
    const ctx = w.context(await w.ledger());
    const before = w.entries().length;
    expect(
      await executeTranche(
        ctx,
        { plan: swapped as ResponsePlan, plan_hash, tranche: "now", steps: [1, 2], apply_ms: w.t },
        w.entries(),
      ),
    ).toBeNull();
    expect(w.entries().length).toBe(before);
    // Accepted with the true body, step 2 held by the cap, then the store's body is swapped: nothing more starts.
    w.limits = { ...DEFAULT_LIMITS, live_items: 1 };
    expect((await run(plan, w, plan_hash)).r?.state).toBe("running");
    expect(outcomeOf(w, 2)?.outcome).toBe("held_cap");
    w.limits = { ...DEFAULT_LIMITS, live_items: 2 };
    const after = w.entries().length;
    w.t += 30_000;
    const load = () => Promise.resolve(swapped as ResponsePlan);
    expect(await recoverPlans(w.context(await w.ledger()), w.entries(), load)).toEqual([]);
    expect(w.entries().length).toBe(after);
    // The true body resumes the same tranche.
    await recoverPlans(w.context(await w.ledger()), w.entries(), () => Promise.resolve(plan));
    expect(outcomeOf(w, 2)?.outcome).toBe("applied");
  });
});

it("an undo stops an open tranche before a waiting step starts", async () => {
  const base = makePlan([{}, {}, { class: "critical" }]);
  const plan = {
    ...base,
    steps: base.steps.map((step) => (step.n === 3 ? { ...step, tranche: "held" as const } : step)),
  };
  const w = new PlanWorld(plan);
  const plan_hash = hashOf(plan);
  w.limits = { ...DEFAULT_LIMITS, live_items: 1 };
  expect((await run(plan, w, plan_hash, [1, 2])).r?.state).toBe("running");
  expect(outcomeOf(w, 2)?.outcome).toBe("held_cap");
  const ledger = await w.ledger();
  expect((await ledger.append({ kind: "revert_accepted", act_hash: plan_hash, request_hash: "3".repeat(64) })).ok).toBe(
    true,
  );
  w.limits = { ...DEFAULT_LIMITS, live_items: 2 };
  await recoverPlans(w.context(await w.ledger()), w.entries(), () => Promise.resolve(plan));
  expect(kinds(w, "plan_cursor").map((e) => (e.cursor as Obj).n)).toEqual([1]);
  await revertDue(w.context(await w.ledger()), w.entries());
  const rest = {
    store: w.store(),
    intake: new MemoryStore(),
    pager: { publish: () => Promise.resolve() },
    now: () => w.t,
  };
  for (let wake = 0; wake < 2; wake++) {
    const ctx = w.context(await w.ledger());
    await recoverPlans(
      {
        ...ctx,
        ports: {
          ...ctx.ports,
          terminal: (p, h, rows) => planAtRest(rest, p, h, rows).then(() => undefined),
        },
      },
      w.entries(),
      () => Promise.resolve(plan),
    );
    for (const key of [terminalNoticeKey(plan_hash), timelineKey(plan_hash)])
      expect(w.bucket.objects.filter((row) => row.key.endsWith(`/${key}`))).toHaveLength(1);
    await planAtRest(rest, plan, plan_hash, w.entries());
  }
  expect(outcomeOf(w, 3)).toMatchObject({ outcome: "not_started", why: "undo_approved" });
  expect(outcomeOf(w, 2)).toMatchObject({ outcome: "not_started", why: "undo_approved" });
  expect(kinds(w, "plan_cursor")).toHaveLength(1);
  expect(kinds(w, "plan_done")).toHaveLength(1);
});

it.each([false, true])("keeps a failed whole-item read unconfirmed (cold recovery: %s)", async (cold) => {
  const { plan, w, plan_hash } = setup([{}]);
  const ctx = w.context(await w.ledger());
  if (cold)
    w.bucket.override = (r) => {
      if (r.method !== "PUT" || !r.path.includes("/defend/ledger/")) return null;
      return JSON.parse(Buffer.from(r.body).toString()).kind === "plan_step_outcome"
        ? s3Error(403, "AccessDenied")
        : null;
    };
  await executeTranche(
    {
      ...ctx,
      hands: { ...ctx.hands, readBack: () => Promise.resolve(false) },
      ports: {
        ...ctx.ports,
        churn: () => Promise.resolve([{ what: "cluster_node", by: "unattributed", at_ms: w.t, event: null }]),
      },
    },
    { plan, plan_hash, tranche: "now", steps: [1], apply_ms: w.t },
    w.entries(),
  );
  expect(kinds(w, "read_back_failed")).toHaveLength(1);
  if (cold) {
    expect(kinds(w, "plan_done")).toHaveLength(0);
    w.bucket.override = null;
    await recoverPlans(w.context(await w.ledger()), w.entries(), () => Promise.resolve(plan));
  }
  expect(outcomeOf(w, 1)?.outcome).toBe("not_confirmed");
  const done = kinds(w, "plan_done")[0] as DefendEntry;
  expect(done.done).toMatchObject({ contained: 0, state: "failed" });
  const notice = terminalNotice({ plan, plan_hash, entries: w.entries(), signed: true, now: w.t });
  expect(notice?.lines).toContain("Steps not confirmed: 1.");
  if (!cold) {
    expect(outcomeOf(w, 1)?.churn).toEqual(["cluster_node"]);
    expect(notice?.lines.join(" ")).not.toContain("it was done as you signed");
  }
  const input = await mailInputFor(done, w.entries(), { act: () => Promise.resolve(null) });
  if (!input) throw new Error("expected the tranche result");
  const mail = pagerMail(input, { console_origin: "https://console.example.test" });
  expect(mail.text).toContain("Steps not confirmed: 1.");
  expect(mail.subject).toContain("ALERT");
});
