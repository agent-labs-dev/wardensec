import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { AwsError } from "../../awslite/http.js";
import type { DefendEntry } from "../ledger.js";
import type { Hands } from "../reconcile.js";
import { hashOf, makePlan, PlanWorld, type StepSpec, T0 } from "../testing/plan-world.js";
import { executeTranche, throttleWaits } from "./execute.js";
import {
  BACKOFF_BASE_MS,
  BACKOFF_CAP_MS,
  backoffMs,
  type RetryClock,
  retryingHands,
  STEP_RETRY_MS,
  StepRetry,
  spentCode,
  transientOf,
} from "./retry.js";

// (item 2): transient errors (throttling, server errors, a just-created identity not yet visible) are retried with
// jittered backoff for up to 60 seconds per step before `failed`; the wait is recorded as throttle wait.

type Obj = { readonly [k: string]: Json };

const throttle = (): AwsError => new AwsError("iam", "AttachRolePolicy", "throttled", 400, "Throttling", null);
const server = (): AwsError => new AwsError("iam", "AttachRolePolicy", "server", 503, "ServiceUnavailable", null);

function fakeClock(random = (): number => 1): RetryClock & { t: number; sleeps: number[] } {
  const c = {
    t: 0,
    sleeps: [] as number[],
    now: () => c.t,
    sleep: (ms: number) => {
      c.sleeps.push(ms);
      c.t += ms;
      return Promise.resolve();
    },
    random,
  };
  return c;
}

describe("the backoff", () => {
  it("is full jitter under min(cap, base × 2^attempt)", () => {
    expect(backoffMs(0, () => 1)).toBe(BACKOFF_BASE_MS);
    expect(backoffMs(3, () => 1)).toBe(BACKOFF_BASE_MS * 8);
    expect(backoffMs(30, () => 1)).toBe(BACKOFF_CAP_MS);
    expect(backoffMs(4, () => 0.5)).toBe((BACKOFF_BASE_MS * 16) / 2);
    expect(backoffMs(4, () => 0)).toBe(0);
    // A broken random source cannot stretch a wait past its ceiling.
    expect(backoffMs(2, () => 7)).toBe(BACKOFF_BASE_MS * 4);
    expect(backoffMs(2, () => Number.NaN)).toBe(BACKOFF_BASE_MS * 4);
  });

  it("classifies only throttling and server errors as transient", () => {
    expect(transientOf(throttle())).toBe("throttled");
    expect(transientOf(server())).toBe("server");
    expect(transientOf(new AwsError("iam", "Op", "denied", 403, "AccessDenied", null))).toBe(null);
    expect(transientOf(new Error("timeout"))).toBe(null);
    expect(transientOf(null)).toBe(null);
    expect(spentCode(throttle())).toBe("Throttling");
    expect(spentCode(new AwsError("iam", "Op", "server", 500, "Unrecognised", null))).toBe("ServiceUnavailable");
  });
});

describe("one step's budget", () => {
  it("stops at 60 s: a call that always throttles answers its code once the budget is spent", async () => {
    const clock = fakeClock();
    const retry = new StepRetry(clock);
    let calls = 0;
    const hands = retryingHands(
      {
        call: () => {
          calls++;
          return Promise.reject(throttle());
        },
      } as unknown as Hands,
      retry,
      false,
    );
    const answer = await hands.call("h", {});
    expect(answer).toEqual({ outcome: "Throttling" });
    expect(clock.sleeps.reduce((a, b) => a + b, 0)).toBe(STEP_RETRY_MS);
    expect(retry.waited_ms).toBe(STEP_RETRY_MS);
    expect(clock.t).toBe(STEP_RETRY_MS);
    expect(calls).toBe(clock.sleeps.length + 1);
    expect(Math.max(...clock.sleeps)).toBeLessThanOrEqual(BACKOFF_CAP_MS);
  });

  it("counts time spent in calls against the budget, not only the sleeps", async () => {
    const clock = fakeClock();
    const retry = new StepRetry(clock);
    const hands = retryingHands(
      {
        call: () => {
          clock.t += 5_000; // each attempt takes five seconds
          return Promise.reject(server());
        },
      } as unknown as Hands,
      retry,
      false,
    );
    expect(await hands.call("h", {})).toEqual({ outcome: "ServiceUnavailable" });
    expect(clock.t).toBeLessThanOrEqual(STEP_RETRY_MS + 5_000);
    expect(retry.left_ms).toBeLessThanOrEqual(0);
  });

  it("never retries a refusal or a lost answer", async () => {
    const clock = fakeClock();
    const retry = new StepRetry(clock);
    let calls = 0;
    const refused = retryingHands(
      {
        call: () => {
          calls++;
          return Promise.resolve({ outcome: "AccessDenied" });
        },
      } as unknown as Hands,
      retry,
      true,
    );
    expect(await refused.call("h", {})).toEqual({ outcome: "AccessDenied" });
    const lost = retryingHands({ call: () => Promise.reject(new Error("timeout")) } as unknown as Hands, retry, true);
    await expect(lost.call("h", {})).rejects.toThrow("timeout");
    expect(calls).toBe(1);
    expect(clock.sleeps).toEqual([]);
  });

  it("retries a not-visible answer only for a target created recently", async () => {
    let answers = ["NoSuchEntity", "NoSuchEntity", "ok"];
    const base = { call: () => Promise.resolve({ outcome: answers.shift() as string }) } as unknown as Hands;
    const recent = fakeClock();
    expect(await retryingHands(base, new StepRetry(recent), true).call("h", {})).toEqual({ outcome: "ok" });
    expect(recent.sleeps).toHaveLength(2);
    answers = ["NoSuchEntity", "ok"];
    const old = fakeClock();
    expect(await retryingHands(base, new StepRetry(old), false).call("h", {})).toEqual({ outcome: "NoSuchEntity" });
    expect(old.sleeps).toEqual([]);
  });
});

describe("retries in a running plan", () => {
  function setup(specs: readonly StepSpec[]) {
    const plan = makePlan(specs);
    const w = new PlanWorld(plan);
    return { plan, w, plan_hash: hashOf(plan) };
  }
  const outcomeOf = (w: PlanWorld, n: number): Obj | undefined =>
    w
      .entries()
      .filter((e: DefendEntry) => e.kind === "plan_step_outcome")
      .map((e) => e.step as Obj)
      .filter((s) => s.n === n)
      .at(-1);

  /** Runs the now tranche with item `n`'s forward calls throwing `fail()` the first `times` times. */
  async function run(w: PlanWorld, plan: ReturnType<typeof makePlan>, plan_hash: string, n: number, times: number) {
    const ledger = await w.ledger();
    const ctx = w.context(ledger);
    const inner = ctx.hands;
    let left = times;
    const hands: Hands = {
      ...inner,
      call: (h, c) => {
        if (c.item === n && String(c.op) === "attach_role_policy" && left-- > 0) return Promise.reject(throttle());
        return inner.call(h, c);
      },
    };
    return executeTranche(
      { ...ctx, hands },
      { plan, plan_hash, tranche: "now", steps: plan.steps.map((s) => s.n), apply_ms: w.t },
      w.entries(),
    );
  }

  it("a throttled step that clears applies, with its wait recorded as throttle wait", async () => {
    const { plan, w, plan_hash } = setup([{}, {}]);
    const r = await run(w, plan, plan_hash, 1, 3);
    expect(r?.state).toBe("complete");
    const o = outcomeOf(w, 1);
    expect(o?.outcome).toBe("applied");
    const waited = w.sleeps.reduce((a, b) => a + b, 0);
    expect(waited).toBeGreaterThan(0);
    expect(o?.throttle_ms).toBe(waited);
    expect(outcomeOf(w, 2)).toEqual({ n: 2, outcome: "applied" });
    expect(throttleWaits(w.entries(), plan_hash)).toEqual({ 1: waited });
  });

  it("a step throttled past 60 s is failed with AWS's code, compensated, and the others still run", async () => {
    const { plan, w, plan_hash } = setup([{}, {}]);
    const r = await run(w, plan, plan_hash, 1, Number.POSITIVE_INFINITY);
    expect(r?.state).toBe("partial");
    expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "failed", code: "Throttling", throttle_ms: STEP_RETRY_MS });
    expect(w.stepEffect(1, 2)).toBe("off");
    expect(outcomeOf(w, 2)?.outcome).toBe("applied");
    // The plan's clock moved by the step's budget, and no further.
    expect(w.t - T0).toBe(STEP_RETRY_MS);
  });

  it("the throttle wait is per step: a second throttled step has its own budget", async () => {
    // One target, so the two steps run one after the other (the fake clock adds overlapping sleeps).
    const { plan, w, plan_hash } = setup([{ target: "same" }, { target: "same" }]);
    w.limits = { ...w.limits, live_acts_per_target: 2 };
    const ledger = await w.ledger();
    const ctx = w.context(ledger);
    const inner = ctx.hands;
    const hands: Hands = {
      ...inner,
      call: (h, c) => (String(c.op) === "attach_role_policy" ? Promise.reject(throttle()) : inner.call(h, c)),
    };
    await executeTranche(
      { ...ctx, hands },
      { plan, plan_hash, tranche: "now", steps: [1, 2], apply_ms: w.t },
      w.entries(),
    );
    expect(outcomeOf(w, 1)?.throttle_ms).toBe(STEP_RETRY_MS);
    expect(outcomeOf(w, 2)?.throttle_ms).toBe(STEP_RETRY_MS);
  });
});
