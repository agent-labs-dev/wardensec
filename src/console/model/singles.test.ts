import { describe, expect, it } from "vitest";
import { type SinglesTaken, singlesDay, singlesMonth, singlesSince, singlesWeek } from "./singles.js";

// The single actions an approver signed, counted over each page's own window, and their median time to take effect.

const NOW = Date.parse("2026-11-13T12:00:00Z");
const H = 3_600_000;
const D = 24 * H;
const taken = (...ago: number[]): SinglesTaken => ({
  taken: ago.map((a) => ({ at_ms: NOW - a, span_s: 60 })),
  complete: true,
});

describe("the single actions' windows", () => {
  it("Handled by Warden counts the last 24 hours", () => {
    expect(singlesDay(taken(23 * H, 25 * H), NOW).n).toBe(1);
  });
  it("Cases counts the last 7 days", () => {
    expect(singlesWeek(taken(6 * D, 8 * D), NOW).n).toBe(1);
  });
  it("the time to contain card counts the last 30 days", () => {
    expect(singlesMonth(taken(29 * D, 31 * D), NOW).n).toBe(1);
  });
});

describe("the median time to take effect", () => {
  const spans = (...s: number[]): SinglesTaken => ({
    taken: s.map((span_s) => ({ at_ms: NOW, span_s })),
    complete: false,
  });
  it("is the middle one of an odd count, whatever their order", () => {
    expect(singlesSince(spans(300, 60, 900), 0)).toEqual({ n: 3, median_s: 300, complete: false });
  });
  it("is the lower middle of an even count, and none of no action", () => {
    expect(singlesSince(spans(40, 10, 30, 20), 0).median_s).toBe(20);
    expect(singlesSince(spans(), 0).median_s).toBeNull();
  });
});
