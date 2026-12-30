import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { AwsError, errorKind } from "../../awslite/http.js";
import { signedActSessions } from "../../defend/own-acts.js";
import { runFenceWriter } from "../../fence-writer/index.js";
import { FENCE_DOCUMENT, FENCE_PROTOCOL, FENCE_TAG, fencePolicyArn } from "../actions/fence.js";
import { transportHands } from "../hands/transport.js";
import { ACT12_MARK } from "../judge/plan.js";
import type { DefendEntry } from "../ledger.js";
import { type ForwardUntil, type Hands, reconcile } from "../reconcile.js";
import { revertDue } from "../revert.js";
import { ACCOUNT, hashOf, makePlan, PlanWorld, type StepSpec, T0 } from "../testing/plan-world.js";
import { executeTranche, liveSteps, recoverPlans, throttleWaits } from "./execute.js";
import type { ResponsePlan, Step } from "./records.js";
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
import { containTimeline } from "./timeline.js";

// (item 2): transient errors (throttling, server errors, a just-created identity not yet visible) are retried with
// jittered backoff for up to 60 seconds per step; the wait is recorded as throttle wait. A throttle that outlasts it is
// `failed`. A server error may follow a write that landed, so only a success settles the call after one.

type Obj = { readonly [k: string]: Json };

const throttle = (): AwsError => new AwsError("iam", "AttachRolePolicy", "throttled", 400, "Throttling", null);
const server = (): AwsError => new AwsError("iam", "AttachRolePolicy", "server", 503, "ServiceUnavailable", null);
/** What a deadline handed to the hands says now. */
const endNow = (end?: ForwardUntil): number | undefined => (typeof end === "function" ? end() : end);
/** An error as the client classifies it, by its status and code. */
const answered = (status: number, code: string): AwsError =>
  new AwsError("iam", "AttachRolePolicy", errorKind(status, code), status, code, null);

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
    expect(spentCode(new AwsError("iam", "Op", "throttled", 429, "Unrecognised", null))).toBe("Throttling");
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
    await expect(hands.call("h", {})).rejects.toMatchObject({ kind: "server", code: "ServiceUnavailable" });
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

  describe("after a server error, which may follow a write that landed", () => {
    /** Answers `first`, then `then` for every later call. */
    const calls = (first: () => Promise<unknown>, then: () => Promise<unknown>, recent = false) => {
      let n = 0;
      const hands = { call: () => (n++ === 0 ? first() : then()) } as unknown as Hands;
      return retryingHands(hands, new StepRetry(fakeClock()), recent).call("h", {});
    };
    const answer = (outcome: string) => () => Promise.resolve({ outcome });
    const refuse = (e: () => Error) => () => Promise.reject(e());

    it.each([
      ["more server errors", refuse(server)],
      ["throttling", refuse(throttle)],
      ["a denial", answer("AccessDenied")],
      ["an identity refusal", answer("TargetIdentityMissing")],
      ["a changed target", answer("TaskNetworkChanged")],
    ])("%s does not make the call refused: it stays unanswered", async (_name, then) => {
      await expect(calls(refuse(server), then)).rejects.toMatchObject({ kind: "server", status: 503 });
    });

    it("a not-visible answer that outlasts the budget does not either", async () => {
      await expect(calls(refuse(server), answer("NoSuchEntity"), true)).rejects.toMatchObject({ kind: "server" });
    });

    it.each(["ok", "already"])("%s settles the call", async (outcome) => {
      expect(await calls(refuse(server), answer(outcome))).toEqual({ outcome });
    });

    it("a server error after throttling counts the same", async () => {
      let n = 0;
      const hands = {
        call: () => (n++ === 1 ? Promise.reject(server()) : Promise.reject(throttle())),
      } as unknown as Hands;
      const call = retryingHands(hands, new StepRetry(fakeClock()), false).call("h", {});
      await expect(call).rejects.toMatchObject({ kind: "server" });
    });

    it.each([
      [503, "Throttling"],
      [503, "SlowDown"],
      [500, "RequestLimitExceeded"],
    ])("an HTTP %i %s counts the same, though it reads as throttling", async (status, code) => {
      const e = () => answered(status, code);
      expect(transientOf(e())).toBe("throttled");
      await expect(calls(refuse(e), answer("AccessDenied"))).rejects.toMatchObject({ status, code });
      await expect(calls(refuse(e), refuse(e))).rejects.toMatchObject({ status, code });
      expect(await calls(refuse(e), answer("already"))).toEqual({ outcome: "already" });
    });

    it.each([
      [400, "Throttling"],
      [429, "Throttling"],
      [429, "TooManyRequestsException"],
    ])("an HTTP %i %s alone never wrote, so a later refusal stands", async (status, code) => {
      const e = () => answered(status, code);
      expect(await calls(refuse(e), answer("AccessDenied"))).toEqual({ outcome: "AccessDenied" });
      expect(await calls(refuse(e), refuse(e))).toEqual({ outcome: code });
    });
  });

  describe("with a forward deadline", () => {
    /** Every call throws `e`; returns when each was sent, and what the call came to. */
    const until = async (e: () => Error, deadline?: number) => {
      const clock = fakeClock();
      const sent: number[] = [];
      const passed: unknown[] = [];
      const call = (_h: string, _c: Obj, end?: ForwardUntil) => {
        sent.push(clock.t);
        passed.push(endNow(end));
        return Promise.reject(e());
      };
      const hands = retryingHands({ call } as unknown as Hands, new StepRetry(clock), false);
      const end = await hands.call("h", {}, deadline).catch((x: unknown) => x);
      return { sent, passed, end };
    };

    it("sends nothing at or after it, and hands it on with every call", async () => {
      const r = await until(throttle, 1_750);
      expect(r.sent).toEqual([0, 250, 750]);
      expect(new Set(r.passed)).toEqual(new Set([1_750]));
      expect(r.end).toEqual({ outcome: "ForwardWindowClosed" });
    });

    it("a write that may have landed before it stays unanswered", async () => {
      const r = await until(server, 1_750);
      expect(r.sent).toEqual([0, 250, 750]);
      expect(r.end).toMatchObject({ kind: "server", status: 503 });
    });

    it("an inverse has none and keeps its whole budget", async () => {
      const r = await until(throttle);
      expect(r.sent.at(-1)).toBe(STEP_RETRY_MS);
      expect(r.end).toEqual({ outcome: "Throttling" });
    });
  });
});

describe("a box measured by a clock that is set back", () => {
  /** A step whose real time is `t`, whose wall clock reads `t + skew`, and whose monotonic clock reads `t` if it has one. */
  const step = (mono: boolean) => {
    const c = { t: 0, skew: 0 };
    const clock: RetryClock = {
      now: () => c.t + c.skew,
      monotonic: mono ? () => c.t + 0.4 : undefined,
      sleep: (ms) => {
        c.t += ms;
        return Promise.resolve();
      },
      random: () => 1,
    };
    return { c, retry: new StepRetry(clock) };
  };
  const passed = async (retry: StepRetry, until: number) => {
    const seen: (number | undefined)[] = [];
    const call: Hands["call"] = (_h, _c, end) => {
      seen.push(endNow(end));
      return Promise.resolve({ outcome: "ok" });
    };
    const answer = await retryingHands({ call } as unknown as Hands, retry, false).call("h", {}, until);
    return { answer: answer.outcome, seen };
  };

  it("hands on a deadline brought forward by as much, and sends nothing once the box has run", async () => {
    const { c, retry } = step(true);
    const until = retry.startBox() + 60_000;
    c.t = 30_000;
    expect(await passed(retry, until)).toEqual({ answer: "ok", seen: [until] });
    c.skew = -1_500;
    expect(await passed(retry, until)).toEqual({ answer: "ok", seen: [until - 1_500] });
    c.t = 59_999;
    expect((await passed(retry, until)).answer).toBe("ok");
    c.t = 60_000;
    expect(await passed(retry, until)).toEqual({ answer: "ForwardWindowClosed", seen: [] });
    expect(retry.left_ms).toBe(0);
  });

  it("moves the deadline a call already holds when the clock is set back while it reads", async () => {
    const { c, retry } = step(true);
    const until = retry.startBox() + 60_000;
    const ends: (number | undefined)[] = [];
    const call: Hands["call"] = (_h, _c, end) => {
      ends.push(endNow(end));
      c.t = 30_000;
      c.skew = -1_500;
      ends.push(endNow(end));
      return Promise.resolve({ outcome: "ok" });
    };
    const hands = retryingHands({ call } as unknown as Hands, retry, false);
    await hands.call("h", {}, until);
    expect(ends).toEqual([until, until - 1_500]);
    // A deadline that is itself asked for is brought forward by as much.
    await hands.call("h", {}, () => until - 1_000);
    expect(ends.slice(2)).toEqual([until - 2_500, until - 2_500]);
    expect(retry.boxNow()).toBe(30_000);
  });

  it("counts from the box's start, not from what the clocks showed before it", async () => {
    const { c, retry } = step(true);
    // Ten seconds of checks, then the wall clock runs ahead, the box starts on it, and the clock is put right.
    c.t = 10_000;
    c.skew = 5_000;
    const until = retry.startBox() + 60_000;
    c.skew = 0;
    c.t = 69_999;
    expect((await passed(retry, until)).answer).toBe("ok");
    c.t = 70_000;
    expect((await passed(retry, until)).answer).toBe("ForwardWindowClosed");
  });

  it("without a monotonic clock, the step's own sleeps still count", async () => {
    const { c, retry } = step(false);
    const until = retry.startBox() + 1_750;
    for (let n = 0; n < 3; n++) await retry.pause(n);
    c.skew = -1_500;
    expect((await passed(retry, until)).answer).toBe("ForwardWindowClosed");
  });

  it("a wall clock set forward ends the box early, as it did", async () => {
    const { c, retry } = step(true);
    const until = retry.startBox() + 60_000;
    c.skew = 60_000;
    expect((await passed(retry, until)).answer).toBe("ForwardWindowClosed");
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

  describe("a one-write step whose write lands and is answered 503", () => {
    const BOX_MS = 3600_000;
    const denied = { outcome: "AccessDenied" };
    type Reply = () => Promise<{ outcome: string }>;

    /**
     * Runs the step while AWS is failing: the attach is answered by `replies` in turn (the last one repeats) and
     * lands on the first call when `lands`; the detach always answers `undo`.
     */
    async function outage(o: { lands: boolean; replies: readonly Reply[]; undo: Reply; box_s?: number }) {
      const { plan, w, plan_hash } = setup([{ calls: 1, ...(o.box_s === undefined ? {} : { box_s: o.box_s }) }]);
      const ledger = await w.ledger();
      const ctx = w.context(ledger);
      const sent: string[] = [];
      const hands: Hands = {
        ...ctx.hands,
        call: async (h, c) => {
          const op = String(c.op);
          sent.push(op);
          if (op !== "attach_role_policy") return o.undo();
          const k = sent.filter((x) => x === op).length;
          if (k === 1 && o.lands) await ctx.hands.call(h, c);
          return (o.replies[Math.min(k, o.replies.length) - 1] as Reply)();
        },
      };
      const r = await executeTranche(
        { ...ctx, hands },
        { plan, plan_hash, tranche: "now", steps: [1], apply_ms: w.t },
        w.entries(),
      );
      const kinds = () => w.entries().map((e) => e.kind);
      /** One later sweep: reconciliation, the box's end, then the plan's own recovery. */
      const sweep = async (over: Partial<Hands> = {}) => {
        const later = w.context(await w.ledger());
        const now = { ...later, hands: { ...later.hands, ...over } };
        await reconcile(now, w.entries());
        const due = await revertDue(now, w.entries());
        await recoverPlans(now, w.entries(), () => Promise.resolve(plan));
        return { due, live: liveSteps(now.ledger.state, plan_hash).length };
      };
      return { plan, plan_hash, w, r, sent, kinds, sweep, live: liveSteps(ledger.state, plan_hash).length };
    }

    const unavailable: Reply = () => Promise.reject(server());
    const throttled: Reply = () => Promise.reject(throttle());
    const failing =
      (status: number, code: string): Reply =>
      () =>
        Promise.reject(answered(status, code));
    const deny: Reply = () => Promise.resolve(denied);

    it.each([
      ["503 until the budget is spent", [unavailable], unavailable],
      ["throttling until the budget is spent", [unavailable, throttled], throttled],
      ["access denied", [unavailable, deny], deny],
      ["access denied after a 503 Throttling", [failing(503, "Throttling"), deny], deny],
      ["access denied after a 503 SlowDown", [failing(503, "SlowDown"), deny], deny],
      ["503 SlowDown until the budget is spent", [failing(503, "SlowDown")], failing(503, "SlowDown")],
    ] as const)("then %s, with its undo failing too: stays open and is undone at its box end", async (...row) => {
      const [, replies, undo] = row;
      const { w, r, kinds, sweep, live } = await outage({ lands: true, replies, undo });
      // The policy is attached, and nothing says otherwise: the intent is open, the item live, the plan running.
      expect(w.stepEffect(1, 1)).toBe("on");
      expect(kinds()).toEqual(["plan_accepted", "plan_cursor", "intent", "trail_throttled"]);
      expect(live).toBe(1);
      expect(r).toMatchObject({ state: "running", in_flight: 1, outcomes: {} });

      // AWS recovers: the next sweep finds the write, and the step is applied.
      w.t += 61_000;
      expect((await sweep()).live).toBe(1);
      expect(outcomeOf(w, 1)?.outcome).toBe("applied");
      expect(w.stepEffect(1, 1)).toBe("on");

      w.t += BOX_MS;
      const end = await sweep();
      expect(end.due).toMatchObject({ due: 1, reverted: 1, failed: 0 });
      expect(end.live).toBe(0);
      expect(w.stepEffect(1, 1)).toBe("off");
      expect(kinds()).toContain("reverted");
      expect(kinds()).not.toContain("compensated");
      expect(w.undescribedCalls).toEqual([]);
    });

    it("is never closed while the denial lasts, and is compensated once the undo lands", async () => {
      const { w, kinds, sweep } = await outage({ lands: true, replies: [unavailable, deny], undo: deny });
      // Reads are denied too, so nothing shows the write and each try is refused.
      const blind = { call: deny, observe: () => Promise.reject(new Error("AccessDenied")) };
      for (let n = 0; n < 2; n++) {
        w.t += 61_000;
        expect((await sweep(blind)).live).toBe(1);
        expect(w.stepEffect(1, 1)).toBe("on");
        expect(kinds()).not.toContain("compensated");
      }
      w.t += 61_000;
      expect((await sweep()).live).toBe(0);
      expect(w.stepEffect(1, 1)).toBe("off");
      expect(kinds()).toContain("compensated");
    });

    it("then a retry that finds it in place: applied at once", async () => {
      const already: Reply = () => Promise.resolve({ outcome: "already" });
      const { w, r, kinds } = await outage({ lands: true, replies: [unavailable, already], undo: deny });
      expect(r?.state).toBe("complete");
      expect(outcomeOf(w, 1)?.outcome).toBe("applied");
      expect(kinds()).not.toContain("compensated");
    });

    it("throttling alone wrote nothing: the step is failed and closed, though its undo is refused", async () => {
      const { w, r, kinds, live } = await outage({ lands: false, replies: [throttled], undo: throttled });
      expect(r?.state).toBe("failed");
      expect(outcomeOf(w, 1)).toMatchObject({ outcome: "failed", code: "Throttling" });
      expect(kinds()).toContain("compensated");
      expect(live).toBe(0);
      expect(w.stepEffect(1, 1)).toBe("off");
    });

    it.each([400, 429])("an HTTP %i Throttling, then a denial: refused and closed at once", async (status) => {
      const replies = [failing(status, "Throttling"), deny];
      const { w, r, kinds, live } = await outage({ lands: false, replies, undo: deny });
      expect(r?.state).toBe("failed");
      expect(outcomeOf(w, 1)).toMatchObject({ outcome: "failed", code: "AccessDenied" });
      expect(kinds()).toContain("compensated");
      expect(kinds()).not.toContain("trail_throttled");
      expect(live).toBe(0);
    });

    describe("in a 60-second box", () => {
      const attaches = (w: PlanWorld) => w.callOrder.filter(({ op }) => op === "attach_role_policy").length;

      it("a write that did not land is never made by recovery after the box, only closed", async () => {
        const { w, r, kinds, sweep } = await outage({
          lands: false,
          replies: [unavailable, deny],
          undo: deny,
          box_s: 60,
        });
        expect(r).toMatchObject({ state: "running", in_flight: 1 });
        // AWS takes an attach again but still refuses the detach: one made now would stay.
        const inner = w.hands();
        const call: Hands["call"] = (h, c) => (c.op === "attach_role_policy" ? inner.call(h, c) : deny());
        w.t = T0 + 61_250;
        await sweep({ call });
        expect(attaches(w)).toBe(0);
        expect(w.stepEffect(1, 1)).toBe("off");
        expect(kinds().filter((k) => k === "intent")).toHaveLength(1);

        w.t += 61_000;
        expect((await sweep()).live).toBe(0);
        expect(attaches(w)).toBe(0);
        expect(kinds()).toContain("compensated");
      });

      it("a write that landed is still found and undone after the box", async () => {
        const { w, sweep, kinds } = await outage({ lands: true, replies: [unavailable, deny], undo: deny, box_s: 60 });
        expect(w.stepEffect(1, 1)).toBe("on");
        w.t = T0 + 61_250;
        const end = await sweep();
        expect(end.due).toMatchObject({ due: 1, reverted: 1, failed: 0 });
        expect(end.live).toBe(0);
        expect(w.stepEffect(1, 1)).toBe("off");
        expect(attaches(w)).toBe(1);
        expect(kinds()).toContain("reverted");
      });

      it("a write that landed and that CloudTrail does not show yet is undone, not made again", async () => {
        const { w, sweep } = await outage({ lands: true, replies: [unavailable, deny], undo: deny, box_s: 60 });
        w.t = T0 + 61_250;
        expect((await sweep({ trail: () => Promise.resolve("not_seen") })).live).toBe(0);
        expect(w.stepEffect(1, 1)).toBe("off");
        expect(attaches(w)).toBe(1);
      });

      it("a retry is not sent at the box's end, though the retry budget reaches it", async () => {
        const at: number[] = [];
        const { plan, w, plan_hash } = setup([{ calls: 1, box_s: 60 }]);
        const ctx = w.context(await w.ledger());
        const call: Hands["call"] = (h, c) => {
          if (c.op !== "attach_role_policy") return ctx.hands.call(h, c);
          at.push(w.t - T0);
          return w.t - T0 < 60_000 ? throttled() : ctx.hands.call(h, c);
        };
        const now = { ...ctx, hands: { ...ctx.hands, call } };
        await executeTranche(now, { plan, plan_hash, tranche: "now", steps: [1], apply_ms: w.t }, w.entries());
        expect(at.length).toBeGreaterThan(1);
        expect(Math.max(...at)).toBeLessThan(60_000);
        expect(w.stepEffect(1, 1)).toBe("off");
        expect(outcomeOf(w, 1)).toMatchObject({ outcome: "failed", code: "ForwardWindowClosed" });
      });
    });

    describe("in a 60-second box whose wall clock is set back 1.5 seconds", () => {
      /** Throttles the attach until `until` ms have really passed, each call taking `takes` ms, and says when each was sent. */
      async function setBack(o: { until: number; takes: number; first?: number; monotonic: boolean }) {
        const { plan, w, plan_hash } = setup([{ calls: 1, box_s: 60 }]);
        w.monotonic = o.monotonic;
        const ctx = w.context(await w.ledger());
        const at: number[] = [];
        const call: Hands["call"] = (h, c) => {
          if (c.op !== "attach_role_policy") return ctx.hands.call(h, c);
          at.push(w.t - T0);
          if (w.t - T0 >= o.until) return ctx.hands.call(h, c);
          w.t += at.length === 1 ? (o.first ?? o.takes) : o.takes;
          w.skew = -1_500;
          return throttled();
        };
        const now = { ...ctx, hands: { ...ctx.hands, call } };
        await executeTranche(now, { plan, plan_hash, tranche: "now", steps: [1], apply_ms: w.t }, w.entries());
        return { w, at };
      }

      it.each([
        ["one call took 250 ms", { takes: 0, first: 250, monotonic: true }],
        ["one call took 250 ms and there is no monotonic clock", { takes: 0, first: 250, monotonic: false }],
        ["every call took 2.3 seconds", { takes: 2_300, monotonic: true }],
      ])("attaches nothing after the box when %s", async (_name, o) => {
        const { w, at } = await setBack({ until: 60_000, ...o });
        expect(at.length).toBeGreaterThan(5);
        expect(Math.max(...at)).toBeLessThan(60_000);
        expect(w.stepEffect(1, 1)).toBe("off");
        expect(outcomeOf(w, 1)).toMatchObject({ outcome: "failed", code: "ForwardWindowClosed" });
      });

      it.each([true, false])("still attaches inside the box (monotonic clock: %s)", async (monotonic) => {
        const { w, at } = await setBack({ until: 50_000, takes: 0, first: 250, monotonic });
        expect(at.at(-1)).toBeGreaterThanOrEqual(50_000);
        expect(at.at(-1)).toBeLessThan(60_000);
        expect(w.stepEffect(1, 1)).toBe("on");
        expect(outcomeOf(w, 1)?.outcome).toBe("applied");
      });
    });

    it("a box that ends between two calls opens nothing for the second and undoes the first at once", async () => {
      const { plan, w, plan_hash } = setup([{ calls: 2, box_s: 60 }]);
      const ctx = w.context(await w.ledger());
      const asked: string[] = [];
      const hands: Hands = {
        ...ctx.hands,
        prior: (h, c) => {
          asked.push(`prior ${c.op}`);
          return ctx.hands.prior(h, c);
        },
        session: (h, c, mode) => {
          asked.push(`${mode} ${c.op}`);
          return ctx.hands.session(h, c, mode);
        },
        call: async (h, c, end) => {
          const answer = await ctx.hands.call(h, c, end);
          if (c.op === "attach_role_policy") {
            // 60.5 seconds have passed; the wall clock shows 59.
            w.t = T0 + 60_500;
            w.skew = -1_500;
            asked.length = 0;
          }
          return answer;
        },
      };
      const x = { plan, plan_hash, tranche: "now", steps: [1], apply_ms: w.t } as const;
      await executeTranche({ ...ctx, hands }, x, w.entries());
      // Only the undo's own read and session: none for the second call.
      expect(asked).toEqual(["prior detach_role_policy", "revert detach_role_policy"]);
      expect(w.callOrder.map((c) => c.op)).toEqual(["attach_role_policy", "detach_role_policy"]);
      expect(w.entries().filter((e) => e.kind === "intent")).toHaveLength(1);
      expect(w.entries().map((e) => e.kind)).toContain("compensated");
      expect(w.stepEffect(1, 2)).toBe("off");
      expect(liveSteps(ctx.ledger.state, plan_hash)).toEqual([]);
    });

    it.each([
      ["not_allowed", null],
      ["paused", { started: 1, reason: "paused" }],
    ] as const)("a box that ends before the first intent closes the step as not started (%s)", async (why, stop) => {
      const { plan, w, plan_hash } = setup([{ calls: 1, box_s: 60 }]);
      w.stopAfter = stop;
      const ledger = await w.ledger();
      const append = ledger.append.bind(ledger);
      ledger.append = async (draft) => {
        const entry = await append(draft);
        if (draft.kind === "plan_cursor") w.t = T0 + 60_000;
        return entry;
      };
      const ctx = w.context(ledger);
      let reads = 0;
      const prior: Hands["prior"] = (h, c) => (reads++ < 2 ? Promise.reject(throttle()) : ctx.hands.prior(h, c));
      const now = { ...ctx, hands: { ...ctx.hands, prior } };
      const x = { plan, plan_hash, tranche: "now", steps: [1], apply_ms: w.t } as const;
      const r = await executeTranche(now, x, w.entries());
      expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "not_started", why, throttle_ms: 750 });
      expect(r).toMatchObject({ state: "failed", in_flight: 0, stopped: false });
      expect(w.entries().at(-1)?.kind).toBe("plan_done");
      expect(w.callOrder).toEqual([]);
    });

    const timelineOf = (plan: Parameters<typeof containTimeline>[0], plan_hash: string, w: PlanWorld) => {
      const none = { events: null, case: null, plan: null, notice: null, confirmation: null };
      return containTimeline(plan, plan_hash, w.entries(), {
        detected_by: "sweep",
        cited_calls: [],
        call_to_plan: null,
        written: { ...none, signature: T0 },
        entryWritten: () => w.t,
        throttle_ms: throttleWaits(w.entries(), plan_hash),
      });
    };

    it("recovery records the wait of the run it settles, so the timeline leaves it out", async () => {
      const { plan, plan_hash, w, sweep } = await outage({ lands: true, replies: [unavailable], undo: deny });
      const waited = w.sleeps.reduce((a, b) => a + b, 0);
      expect(waited).toBe(STEP_RETRY_MS);
      expect(throttleWaits(w.entries(), plan_hash)).toEqual({});

      w.t += 61_000;
      await sweep();
      expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "applied", throttle_ms: waited });
      expect(throttleWaits(w.entries(), plan_hash)).toEqual({ 1: waited });
      const t = timelineOf(plan, plan_hash, w);
      expect(t.throttle).toEqual([{ n: 1, wait_ms: waited }]);
      expect(t.figures_s.sign_to_now_tranche).toBe((w.t - T0 - waited) / 1000);
    });

    describe("a run throttled before its first intent", () => {
      const slow = () => Promise.reject(throttle());
      const started = (w: PlanWorld) => w.entries().some((e) => e.kind === "plan_cursor");

      /** One run with `over` in place of the world's hands, which leaves the step in flight with no intent. */
      async function noIntent(over: (w: PlanWorld, hands: Hands) => Partial<Hands>, box_s = 3600) {
        const { plan, w, plan_hash } = setup([{ calls: 1, box_s }]);
        const ctx = w.context(await w.ledger());
        const now = { ...ctx, hands: { ...ctx.hands, ...over(w, ctx.hands) } };
        const x = { plan, plan_hash, tranche: "now", steps: [1], apply_ms: w.t } as const;
        const r = await executeTranche(now, x, w.entries());
        expect(r).toMatchObject({ state: "running", in_flight: 1, outcomes: {} });
        expect(w.entries().map((e) => e.kind)).toEqual(["plan_accepted", "plan_cursor", "trail_throttled"]);
        const sweep = async () => {
          const later = w.context(await w.ledger());
          await reconcile(later, w.entries());
          await revertDue(later, w.entries());
          await recoverPlans(later, w.entries(), () => Promise.resolve(plan));
        };
        return { plan, plan_hash, w, sweep };
      }

      it.each([
        ["the first prior read", () => ({ prior: slow })],
        [
          "the prior read of its first call",
          (w: PlanWorld, h: Hands) => ({
            prior: (...a: Parameters<Hands["prior"]>) => (started(w) ? slow() : h.prior(...a)),
          }),
        ],
        ["the first session", () => ({ session: slow })],
      ] as const)("%s: recovery applies the step and the timeline leaves the wait out", async (_name, over) => {
        const { plan, plan_hash, w, sweep } = await noIntent(over);
        expect(w.t - T0).toBe(STEP_RETRY_MS);

        w.t += 61_250;
        await sweep();
        expect(w.stepEffect(1, 1)).toBe("on");
        expect(outcomeOf(w, 1)).toEqual({ n: 1, outcome: "applied", throttle_ms: STEP_RETRY_MS });
        const t = timelineOf(plan, plan_hash, w);
        expect(t.throttle).toEqual([{ n: 1, wait_ms: STEP_RETRY_MS }]);
        expect(t.figures_s.sign_to_now_tranche).toBe(61.25);
      });

      it("the entry it leaves claims no session and no call", async () => {
        const { w, sweep } = await noIntent(() => ({ session: slow }));
        const left = w.entries().at(-1)?.call as Obj;
        const none = `ASIA${"0".repeat(16)}`;
        expect(left).toMatchObject({ item: 1, step: 0, params: { throttle_ms: STEP_RETRY_MS } });
        expect(left.session).toMatchObject({ access_key_id: none, mode: "observe" });
        expect(left).not.toHaveProperty("outcome");
        w.t += 61_250;
        await sweep();
        const keys = signedActSessions(w.entries() as unknown as Obj[]).map((s) => s.access_key_id);
        expect(keys).toHaveLength(1);
        expect(keys).not.toContain(none);
      });

      it("a step whose box ended meanwhile is closed as not started, with its wait", async () => {
        const { w, sweep } = await noIntent(() => ({ session: slow }), 60);
        w.t += 61_250;
        await sweep();
        expect(w.callOrder).toEqual([]);
        expect(outcomeOf(w, 1)).toMatchObject({ outcome: "not_started", throttle_ms: STEP_RETRY_MS });
      });
    });

    it("a step recovery undoes keeps its wait too, and one that never waited records none", async () => {
      const failed = await outage({ lands: false, replies: [unavailable, deny], undo: deny, box_s: 60 });
      const waited = failed.w.sleeps.reduce((a, b) => a + b, 0);
      failed.w.t = T0 + 61_250;
      await failed.sweep();
      expect(outcomeOf(failed.w, 1)).toEqual({ n: 1, outcome: "failed", throttle_ms: waited });

      const lost: Reply = () => Promise.reject(new Error("timeout"));
      const plain = await outage({ lands: true, replies: [lost], undo: deny });
      expect(plain.kinds()).toEqual(["plan_accepted", "plan_cursor", "intent"]);
      plain.w.t += 61_000;
      await plain.sweep();
      expect(outcomeOf(plain.w, 1)).toEqual({ n: 1, outcome: "applied" });
    });
  });
});

describe("the real hands, whose reads before a write see the clock set back", () => {
  const INSTALL = "abcdefgh";
  const ARN = `arn:aws:iam::${ACCOUNT}:role/r1`;
  const FENCE = fencePolicyArn(ARN, INSTALL);

  /** One step over the real transport and an account of one role; `fence` asks the real session cutoff writer. */
  function real(fence: boolean) {
    const base = makePlan([{ calls: 1, box_s: 60 }]);
    const step = base.steps[0] as Step;
    const call = { account: ACCOUNT, region: "global", resource_arn: ARN };
    const forward: Obj[] = [
      { i: 0, op: "tag_role", ...call, params: { Key: FENCE_TAG, Value: ACT12_MARK } },
      { i: 1, op: "write_role_fence", ...call, params: { PolicyArn: FENCE } },
    ];
    const fenced = { ...step, act: "aws.iam.role.fence", binding: { ...step.binding, forward } } as Step;
    const plan = { ...base, instance_id: INSTALL, steps: [fence ? fenced : step] } as ResponsePlan;
    const w = new PlanWorld(plan);
    const attached = new Set<string>();
    const tags = new Map<string, string>();
    const sent: number[] = [];
    const untils: unknown[] = [];
    const on = {
      /** The read of the role that is the last one before a write. */
      lastRead: (): void => undefined,
      attach: (): Promise<void> => Promise.resolve(),
      writer: (): void => undefined,
    };
    let reads = Number.NaN;
    const roleId = step.binding.target_identity;
    const written = () => Promise.resolve({ requestId: "req-1" });
    const api = {
      getRole: () => {
        // The call checks the role once, then the write checks it again.
        if (++reads === 2) on.lastRead();
        const list = [...tags].map(([key, value]) => ({ key, value }));
        return Promise.resolve({ arn: ARN, roleId, permissionsBoundaryArn: null, tags: list });
      },
      listAttachedRolePolicies: () =>
        Promise.resolve({ items: [...attached].map((policyArn) => ({ policyArn })), next: null }),
      listRoleTags: () => Promise.resolve({ items: [...tags].map(([key, value]) => ({ key, value })), next: null }),
      getPolicy: () => Promise.resolve({ defaultVersionId: "v1" }),
      getPolicyVersion: () => Promise.resolve({ document: JSON.stringify(FENCE_DOCUMENT) }),
      attachRolePolicy: async (_n: string, arn: string) => {
        await on.attach();
        sent.push(w.t - T0);
        attached.add(arn);
        return written();
      },
      detachRolePolicy: (_n: string, arn: string) => {
        attached.delete(arn);
        return written();
      },
      tagRole: (_n: string, list: readonly { key: string; value: string }[]) => {
        for (const t of list) tags.set(t.key, t.value);
        return written();
      },
      untagRole: (_n: string, keys: readonly string[]) => {
        for (const k of keys) tags.delete(k);
        return written();
      },
    };
    const unused = (): never => {
      throw new Error("unexpected client");
    };
    const invoke = async (_k: unknown, _fn: unknown, payload: Readonly<Record<string, unknown>>): Promise<string> => {
      if (Object.keys(payload).length === 0) return JSON.stringify({ protocol: FENCE_PROTOCOL });
      untils.push(payload.write_until_ms);
      on.writer();
      const ctx = {
        iam: api as never,
        account: ACCOUNT,
        install: INSTALL,
        protected: [],
        sleep: () => Promise.resolve(),
      };
      // The writer's own clock keeps the right time.
      return JSON.stringify(await runFenceWriter(payload, { ...ctx, now: () => w.t }));
    };
    const none = { ec2: unused, asg: unused, waf: unused, estate: unused, egress: unused };
    let serial = 0;
    async function run() {
      const ctx = w.context(await w.ledger());
      const transport = transportHands({
        entries: () => w.entries(),
        plans: (h) => (h === hashOf(plan) ? plan : undefined),
        inScope: () => true,
        protectedIds: () => new Set(),
        lookup: async () => [],
        now: ctx.now,
        sleep: ctx.ports.sleep,
        iam: () => api as never,
        tags: { instance: INSTALL, iam_region: "us-east-1" },
        partition: "aws",
        clients: { ...none, invoke },
        assume: async () => ({
          packed: 30,
          keys: {
            accessKeyId: `ASIA${String(++serial).padStart(16, "0")}`,
            secretAccessKey: "example",
            sessionToken: "example",
            expiration: new Date(T0 + 900_000),
          },
        }),
      });
      const call: Hands["call"] = (h, c, end) => {
        reads = c.op === (fence ? "write_role_fence" : "attach_role_policy") ? 0 : Number.NaN;
        return transport.call(h, c, end);
      };
      const x = { plan, plan_hash: hashOf(plan), tranche: "now", steps: [1], apply_ms: w.t } as const;
      await executeTranche({ ...ctx, hands: { ...transport, call } }, x, w.entries());
      return w
        .entries()
        .filter((e) => e.kind === "plan_step_outcome")
        .map((e) => e.step as Obj)
        .at(-1);
    }
    return { w, on, attached, tags, sent, untils, run };
  }

  it("sends no attach at 60.45 seconds when the wall clock is set back during its last read", async () => {
    const a = real(false);
    let tries = 0;
    let read = 0;
    a.on.attach = () => {
      // Eleven throttled calls take 4.05 seconds, and their backoffs 55.75.
      if (++tries > 11) return Promise.resolve();
      a.w.t += tries === 1 ? 370 : 368;
      return Promise.reject(throttle());
    };
    a.on.lastRead = () => {
      if (tries !== 11) return;
      read = a.w.t - T0;
      a.w.t = T0 + 60_450;
      a.w.skew = -1_500;
    };
    const outcome = await a.run();
    expect(read).toBe(59_800);
    expect(a.sent).toEqual([]);
    expect(a.attached.size).toBe(0);
    expect(outcome).toMatchObject({ outcome: "failed", code: "ForwardWindowClosed" });
  });

  describe("a session cutoff by a verifier whose clock is two seconds ahead and is put right mid-call", () => {
    async function cutoff(o: { readsUntil: number; writerFrom?: number }) {
      const f = real(true);
      f.w.skew = 2_000;
      f.on.lastRead = () => {
        f.w.t = T0 + o.readsUntil;
        f.w.skew = 0;
      };
      f.on.writer = () => {
        f.w.t = T0 + (o.writerFrom ?? o.readsUntil);
      };
      return { ...f, outcome: await f.run() };
    }

    it("is not asked for after the box", async () => {
      const f = await cutoff({ readsUntil: 60_450 });
      expect(f.untils).toEqual([]);
      expect(f.sent).toEqual([]);
      expect(f.outcome).toMatchObject({ outcome: "failed", code: "ForwardWindowClosed" });
      expect(f.tags.size).toBe(0);
    });

    it("gives the writer the box's real end", async () => {
      const f = await cutoff({ readsUntil: 30_000 });
      expect(f.untils).toEqual([T0 + 60_000]);
      expect(f.sent).toEqual([30_000]);
      expect([...f.attached]).toEqual([FENCE]);
      expect(f.outcome).toMatchObject({ outcome: "applied" });
    });

    it("is refused by a writer that starts after the box", async () => {
      const f = await cutoff({ readsUntil: 30_000, writerFrom: 60_450 });
      expect(f.untils).toEqual([T0 + 60_000]);
      expect(f.sent).toEqual([]);
      expect(f.outcome).toMatchObject({ outcome: "failed", code: "ForwardWindowClosed" });
    });
  });
});
