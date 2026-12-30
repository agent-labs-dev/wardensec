import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  AbortedError,
  BudgetExhaustedError,
  CallBudget,
  type Clock,
  RateLimits,
  Semaphore,
  systemClock,
  TokenBucket,
} from "./ratelimit.js";

// A clock whose sleep advances time instantly, so bucket waits are deterministic.
function fakeClock(start = 1_000_000): Clock & { advance(ms: number): void; slept: number[] } {
  let now = start;
  const slept: number[] = [];
  return {
    slept,
    now: () => now,
    advance: (ms) => {
      now += ms;
    },
    sleep: (ms, signal) => {
      if (signal?.aborted) return Promise.reject(new AbortedError());
      slept.push(ms);
      now += ms;
      return Promise.resolve();
    },
  };
}

describe("TokenBucket", () => {
  it("grants the burst, then refills at the rate", async () => {
    const clock = fakeClock();
    const bucket = new TokenBucket(2, 2, clock);
    expect(bucket.tryTake()).toBe(true);
    expect(bucket.tryTake()).toBe(true);
    expect(bucket.tryTake()).toBe(false);
    clock.advance(500);
    expect(bucket.available()).toBe(1);
    expect(bucket.tryTake()).toBe(true);
    expect(bucket.tryTake()).toBe(false);
    await bucket.take();
    expect(clock.slept).toEqual([500]);
    clock.advance(10_000);
    expect(bucket.available()).toBe(2);
  });

  it("rejects a non-positive rate and aborts a waiting take", async () => {
    expect(() => new TokenBucket(0)).toThrow(RangeError);
    const clock = fakeClock();
    const bucket = new TokenBucket(1, 1, clock);
    bucket.tryTake();
    const ac = new AbortController();
    ac.abort();
    await expect(bucket.take(ac.signal)).rejects.toBeInstanceOf(AbortedError);
  });
});

describe("Semaphore", () => {
  it("bounds concurrency and hands slots to waiters in order", async () => {
    const sem = new Semaphore(2);
    const r1 = await sem.acquire();
    const r2 = await sem.acquire();
    expect(sem.inFlight).toBe(2);
    let third = false;
    const p3 = sem.acquire().then((r) => {
      third = true;
      return r;
    });
    await Promise.resolve();
    expect(third).toBe(false);
    expect(sem.waiting).toBe(1);
    r1();
    const r3 = await p3;
    expect(third).toBe(true);
    expect(sem.inFlight).toBe(2);
    r1();
    expect(sem.inFlight).toBe(2);
    r2();
    r3();
    expect(sem.inFlight).toBe(0);
  });

  it("releases on throw and rejects an aborted waiter", async () => {
    const sem = new Semaphore(1);
    await expect(sem.run(() => Promise.reject(new Error("boom")))).rejects.toThrow("boom");
    expect(sem.inFlight).toBe(0);
    const hold = await sem.acquire();
    const ac = new AbortController();
    const waiting = sem.acquire(ac.signal);
    ac.abort();
    await expect(waiting).rejects.toBeInstanceOf(AbortedError);
    expect(sem.waiting).toBe(0);
    hold();
    expect(() => new Semaphore(0)).toThrow(RangeError);
  });
});

describe("Semaphore waiters on one signal", () => {
  function counted() {
    const ac = new AbortController();
    const add = vi.spyOn(ac.signal, "addEventListener");
    const remove = vi.spyOn(ac.signal, "removeEventListener");
    return { ac, add, remove };
  }

  it("cancels thousands of waiters through one listener, and leaves those on another signal", async () => {
    const { ac, add } = counted();
    const sem = new Semaphore(1);
    const hold = await sem.acquire();
    const waiting = Array.from({ length: 20_000 }, () => sem.acquire(ac.signal));
    const other = sem.acquire(new AbortController().signal);
    const plain = sem.acquire();
    expect(add).toHaveBeenCalledTimes(1);
    expect(sem.waiting).toBe(20_002);
    ac.abort();
    const settled = await Promise.allSettled(waiting);
    expect(settled.every((s) => s.status === "rejected" && s.reason instanceof AbortedError)).toBe(true);
    expect(sem.waiting).toBe(2);
    hold();
    (await other)();
    (await plain)();
    expect(sem.inFlight).toBe(0);
  });

  it("listens only while a waiter is queued", async () => {
    const { ac, add, remove } = counted();
    const sem = new Semaphore(1);
    const first = await sem.acquire(ac.signal);
    expect(add).not.toHaveBeenCalled();
    const second = sem.acquire(ac.signal);
    const third = sem.acquire(ac.signal);
    first();
    const releaseSecond = await second;
    expect(remove).not.toHaveBeenCalled();
    releaseSecond();
    const releaseThird = await third;
    expect(remove).toHaveBeenCalledTimes(1);
    // A slot already held is its holder's: the abort takes nothing back.
    ac.abort();
    expect(sem.inFlight).toBe(1);
    releaseThird();
    expect(sem.inFlight).toBe(0);
  });
});

describe("CallBudget and RateLimits", () => {
  it("spends to the cap and reports exhaustion", () => {
    const b = new CallBudget(3);
    expect(b.take()).toBe(true);
    expect(b.take(2)).toBe(true);
    expect(b.exhausted).toBe(true);
    expect(b.take()).toBe(false);
    expect(b.remaining).toBe(0);
    expect(b.used).toBe(3);
    const e = new BudgetExhaustedError("123456789012", 3);
    expect(e.code).toBe("BudgetExhausted");
    expect(e.message).toContain("123456789012");
  });

  it("keeps budgets, slots and event buckets per account and region", () => {
    const clock = fakeClock();
    const limits = new RateLimits({ api_calls_per_account: 2, region_concurrency: 4 }, clock);
    const a = limits.budget("123456789012");
    const b = limits.budget("210987654321");
    expect(a.take(2)).toBe(true);
    expect(a.exhausted).toBe(true);
    expect(b.exhausted).toBe(false);
    expect(limits.budget("123456789012")).toBe(a);
    expect(limits.regionSlots("123456789012").limit).toBe(4);
    expect(limits.regionSlots("123456789012")).toBe(limits.regionSlots("123456789012"));
    const bucket = limits.eventsBucket("123456789012", "us-east-1");
    expect(limits.eventsRps).toBe(2);
    expect(bucket.ratePerSecond).toBe(2);
    expect(bucket).toBe(limits.eventsBucket("123456789012", "us-east-1"));
    expect(bucket).not.toBe(limits.eventsBucket("123456789012", "us-west-2"));
    expect(limits.usage().get("123456789012")).toEqual({ used: 2, max: 2 });
  });
});

describe("systemClock", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("sleeps on real timers and rejects when aborted", async () => {
    let done = false;
    const p = systemClock.sleep(100).then(() => {
      done = true;
    });
    await vi.advanceTimersByTimeAsync(99);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    await p;
    expect(done).toBe(true);
    const ac = new AbortController();
    const sleeping = systemClock.sleep(1000, ac.signal);
    ac.abort();
    await expect(sleeping).rejects.toBeInstanceOf(AbortedError);
    expect(typeof systemClock.now()).toBe("number");
  });
});
