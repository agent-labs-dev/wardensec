import { describe, expect, it } from "vitest";
import { isNow } from "./kernel/clock.js";
import { FoldClock, foldTime, wholeSecondNow } from "./time.js";

// Trusted time for a fold: two readings, `early` and `late`, from the local clock and the `Date` headers of this fold's
// own AWS answers, in whole seconds. A spread over 120 s is CLOCK_SKEW.

const T = Date.UTC(2026, 9, 9, 12, 0, 0);
const imf = (ms: number): string => new Date(ms).toUTCString();

function clocks(wall: number) {
  let mono = 1_000;
  return {
    local: { wall: () => wall + (mono - 1_000), mono: () => mono },
    tick: (ms: number) => {
      mono += ms;
    },
  };
}

describe("wholeSecondNow", () => {
  it("reads one clock reading as the second it falls in, which the kernel takes", () => {
    for (const ms of [0, 1, 437, 999]) {
      expect(wholeSecondNow(T + ms)).toEqual({ early: T, late: T });
      expect(isNow(wholeSecondNow(T + ms))).toBe(true);
    }
    expect(wholeSecondNow(T + 1000)).toEqual({ early: T + 1000, late: T + 1000 });
  });
});

describe("foldTime", () => {
  it("with no AWS answer, both readings are the local clock and the fold says it is unanchored", () => {
    const c = clocks(T + 400);
    const t = foldTime(new FoldClock(c.local));
    expect(t.now).toEqual({ early: T, late: T + 1_000 });
    expect(isNow(t.now)).toBe(true);
    expect(t.aws_answers).toBe(0);
    expect(t.skewed).toBe(false);
  });

  it("a node clock set forward cannot move early forward: AWS bounds it", () => {
    const c = clocks(T + 3_600_000);
    const clock = new FoldClock(c.local);
    const sent = clock.sent();
    c.tick(50);
    expect(clock.observe("s3", imf(T), sent)).toBe(true);
    const t = foldTime(clock);
    expect(t.now.early).toBeLessThanOrEqual(T + 1_000);
    expect(t.now.late).toBeGreaterThanOrEqual(T + 3_600_000);
    expect(t.skewed).toBe(true);
    expect(t.aws_answers).toBe(1);
  });

  it("a node clock set back cannot move late back: AWS bounds it", () => {
    const c = clocks(T - 3_600_000);
    const clock = new FoldClock(c.local);
    const sent = clock.sent();
    c.tick(20);
    clock.observe("sts", imf(T), sent);
    const t = foldTime(clock);
    expect(t.now.early).toBeLessThanOrEqual(T - 3_600_000 + 1_000);
    expect(t.now.late).toBeGreaterThanOrEqual(T);
    expect(t.skewed).toBe(true);
  });

  it("agreeing clocks within 120 s are not skewed, and readings stay whole seconds", () => {
    const c = clocks(T + 30_250);
    const clock = new FoldClock(c.local);
    const sent = clock.sent();
    c.tick(10);
    clock.observe("s3", imf(T), sent);
    const t = foldTime(clock);
    expect(t.skewed).toBe(false);
    expect(t.now.early % 1000).toBe(0);
    expect(t.now.late % 1000).toBe(0);
    expect(t.now.early).toBeLessThanOrEqual(T);
    expect(t.now.late).toBeGreaterThanOrEqual(T + 30_000);
  });

  it("a header that does not parse is no answer", () => {
    const c = clocks(T);
    const clock = new FoldClock(c.local);
    expect(clock.observe("s3", "Thu, 09 Oct 2026 25:00:00 GMT", clock.sent())).toBe(false);
    expect(clock.observe("s3", "not a date", clock.sent())).toBe(false);
    expect(foldTime(clock).aws_answers).toBe(0);
  });
});
