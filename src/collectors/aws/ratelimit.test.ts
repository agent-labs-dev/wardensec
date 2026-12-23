import { describe, expect, it } from "vitest";
import { FakeClock } from "./__fixtures__/clock.js";
import { VirtualClock } from "./__fixtures__/virtual-clock.js";
import { backoffMs, RateLimiters, REWARD_AFTER_SUCCESSES, SERVICE_RATES, TokenBucket } from "./ratelimit.js";

describe("TokenBucket", () => {
  it("admits concurrent waiters one refill at a time", async () => {
    const clock = new VirtualClock(0);
    const bucket = new TokenBucket({ rate: 5, burst: 1 }, clock);
    await bucket.take();
    const waits = Array.from({ length: 3 }, async () => {
      await bucket.take();
      return clock.now();
    });
    expect(await clock.drive(Promise.all(waits))).toEqual([200, 400, 600]);
  });

  it("does not debit a refill when the clock cancels a wait", async () => {
    const aborted = new DOMException("cancelled", "AbortError");
    const clock = new FakeClock();
    clock.sleep = () => Promise.reject(aborted);
    const bucket = new TokenBucket({ rate: 5, burst: 1 }, clock);
    await bucket.take();
    await expect(bucket.take()).rejects.toBe(aborted);
    clock.advance(200);
    await expect(bucket.take()).resolves.toBeUndefined();
  });

  it("rechecks the drained burst when a throttle lands during a wait", async () => {
    const clock = new VirtualClock(0);
    const bucket = new TokenBucket({ rate: 5, burst: 1 }, clock);
    await bucket.take();
    const wait = bucket.take().then(() => clock.now());
    const throttle = clock.sleep(100).then(() => bucket.penalize());
    expect(await clock.drive(Promise.all([wait, throttle]))).toEqual([500, 2.5]);
  });

  it("serves the burst immediately and then waits one interval per token", async () => {
    const clock = new FakeClock();
    const b = new TokenBucket({ rate: 2, burst: 2 }, clock);
    for (let i = 0; i < 4; i += 1) await b.take();
    expect(clock.sleeps).toEqual([500, 500]);
  });

  it("refills with elapsed time and never beyond the burst", async () => {
    const clock = new FakeClock();
    const b = new TokenBucket({ rate: 2, burst: 2 }, clock);
    await b.take();
    await b.take();
    clock.advance(10_000);
    await b.take();
    await b.take();
    await b.take();
    expect(clock.sleeps).toEqual([500]);
  });

  it("halves the rate on a throttle down to a floor, and earns it back after clean calls", async () => {
    const clock = new FakeClock();
    const b = new TokenBucket({ rate: 8, burst: 8 }, clock);
    expect(b.penalize()).toBe(4);
    expect(b.penalize()).toBe(2);
    for (let i = 0; i < 10; i += 1) b.penalize();
    expect(b.currentRate).toBe(1);
    await b.take();
    expect(clock.sleeps).toEqual([1000]);
    for (let i = 0; i < REWARD_AFTER_SUCCESSES; i += 1) b.reward();
    expect(b.currentRate).toBe(1.25);
    for (let i = 0; i < REWARD_AFTER_SUCCESSES * 20; i += 1) b.reward();
    expect(b.currentRate).toBe(8);
  });
});

describe("RateLimiters", () => {
  it("resolves the spec by the key's service prefix and keeps one bucket per key", () => {
    const limiters = new RateLimiters(new FakeClock());
    const lookup = limiters.bucket("cloudtrail:lookup/123456789012/us-east-1");
    expect(lookup.spec).toEqual(SERVICE_RATES["cloudtrail:lookup"]);
    expect(limiters.bucket("cloudtrail:lookup/123456789012/us-east-1")).toBe(lookup);
    expect(limiters.bucket("cloudtrail:lookup/123456789012/eu-west-1")).not.toBe(lookup);
    expect(limiters.bucket("iam/123456789012").spec).toEqual(SERVICE_RATES.iam);
    expect(limiters.bucket("unknown-service").spec).toEqual(SERVICE_RATES.default);
    lookup.penalize();
    expect(limiters.snapshot()).toMatchObject({ "cloudtrail:lookup/123456789012/us-east-1": 1 });
  });
});

describe("backoffMs", () => {
  it("is full-jitter exponential capped at capMs", () => {
    const policy = { maxAttempts: 3, baseMs: 500, capMs: 8000, random: () => 1 };
    expect(backoffMs(policy, 0)).toBe(500);
    expect(backoffMs(policy, 1)).toBe(1000);
    expect(backoffMs(policy, 10)).toBe(8000);
    expect(backoffMs({ ...policy, random: () => 0 }, 3)).toBe(0);
    const r = backoffMs({ ...policy, random: undefined }, 2);
    expect(r).toBeGreaterThanOrEqual(0);
    expect(r).toBeLessThanOrEqual(2000);
  });
});
