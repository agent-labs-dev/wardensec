import { describe, expect, it } from "vitest";
import { AUTH_FAILURES_PER_MINUTE, SinkLimits } from "./limits.js";

const RUN = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
const RUN2 = "01J9Q6M7A2B3C4DEFGHJKMNPQR";

function limits(clock = () => new Date("2026-09-08T06:00:00Z")): SinkLimits {
  return new SinkLimits({ max_calls_per_run: 3, spend_cap_run_usd: 1, spend_cap_day_usd: 2 }, clock);
}

describe("sink limits", () => {
  it("allows max_calls_per_run model calls and applies the spend breaker per tier", () => {
    const l = limits();
    expect(l.complete(RUN, "t2")).toEqual({ ok: true });
    expect(l.complete(RUN, "t3")).toEqual({ ok: true });
    expect(l.complete(RUN, "t2")).toEqual({ ok: true });
    expect(l.complete(RUN, "t2")).toEqual({ ok: false, code: "LLM_CALL_CAP" });
    expect(l.callsFor(RUN)).toBe(3);
    l.recordSpend(RUN2, 1.0);
    expect(l.complete(RUN2, "t2")).toEqual({ ok: false, code: "LLM_SPEND_CAP" });
    l.recordSpend("01J9Q0CCCCCCCCCCCCCCCCCCCC", 1.0);
    expect(l.complete("01J9Q0DDDDDDDDDDDDDDDDDDDD", "t2")).toEqual({ ok: false, code: "LLM_SPEND_CAP" });
  });

  it("caps the console's chat per person, per day and on spend, apart from the scan's breaker", () => {
    let now = new Date("2026-09-12T10:00:00Z");
    const chat = { max_calls_per_day: 3, spend_cap_day_usd: 0.5, max_calls_per_actor_day: 2 };
    const l = new SinkLimits({ max_calls_per_run: 3, spend_cap_run_usd: 1, spend_cap_day_usd: 2, chat }, () => now);
    const alice = "a".repeat(64);
    const bob = "b".repeat(64);
    expect(l.chat(alice)).toEqual({ ok: true });
    expect(l.chat(alice)).toEqual({ ok: true });
    expect(l.chat(alice)).toEqual({ ok: false, code: "CHAT_ACTOR_CAP" });
    expect(l.chat(bob)).toEqual({ ok: true });
    expect(l.chat(bob)).toEqual({ ok: false, code: "CHAT_CALL_CAP" });
    expect(l.chatsToday()).toBe(3);
    expect(l.chatsToday(alice)).toBe(2);
    // A new UTC day starts every count again.
    now = new Date("2026-09-13T00:00:01Z");
    expect(l.chatsToday()).toBe(0);
    expect(l.chat(alice)).toEqual({ ok: true });
    l.recordChatSpend(0.5);
    expect(l.chatSpendToday()).toBe(0.5);
    expect(l.chat(bob)).toEqual({ ok: false, code: "CHAT_SPEND_CAP" });
    expect(l.breaker.dayTotal()).toBe(0);
    expect(() => l.recordChatSpend(Number.NaN)).toThrow(RangeError);
  });

  it("answers no chat without chat caps, or with a cap of zero", () => {
    expect(limits().chat("a".repeat(64))).toEqual({ ok: false, code: "CHAT_CALL_CAP" });
    const off = new SinkLimits({
      max_calls_per_run: 3,
      spend_cap_run_usd: 1,
      spend_cap_day_usd: 2,
      chat: { max_calls_per_day: 40, spend_cap_day_usd: 0, max_calls_per_actor_day: 10 },
    });
    expect(off.chat("a".repeat(64))).toEqual({ ok: false, code: "CHAT_SPEND_CAP" });
  });

  it("keeps a failure budget per caller, so one caller's refusals never throttle another", () => {
    let now = new Date("2026-09-12T10:00:00Z");
    const l = limits(() => now);
    const console = "system:serviceaccount:wardensec-console:wardensec-console|10.0.0.7";
    const scanner = "system:serviceaccount:wardensec:wardensec|10.0.0.5";
    for (let i = 0; i < AUTH_FAILURES_PER_MINUTE - 1; i++) l.recordAuthFailure(console);
    expect(l.authThrottled(console)).toBe(false);
    l.recordAuthFailure(console);
    expect(l.authThrottled(console)).toBe(true);
    expect(l.authThrottled(scanner)).toBe(false);
    expect(l.authThrottled("system:serviceaccount:wardensec:wardensec|10.0.0.7")).toBe(false);
    // The window slides: a minute on, the console is asked about again.
    now = new Date("2026-09-12T10:01:00Z");
    expect(l.authThrottled(console)).toBe(false);
  });
});
