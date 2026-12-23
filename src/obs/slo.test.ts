import { describe, expect, it } from "vitest";
import { baseDraft, iso, T0 } from "./__fixtures__/telemetry.js";
import { burnOf, SCANNER_SLOS, type SloRun, sloOf, sloRunOf } from "./slo.js";
import { buildTelemetry, SloSnapshot } from "./telemetry.js";
import { thresholdValue } from "./thresholds.js";

// Scanner-side service levels (.3): coverage and duration from run telemetry, error budget in runs, and the burn rule.
// Time is an argument.

const DAY = 86_400_000;
const NOW = T0 + 40 * DAY;
const DEADLINE = 3600;

// One full run a day for 30 days, newest first; `bad` marks the days (0 = today) whose run missed both levels.
function runs(bad: readonly number[] = [], days = 30): SloRun[] {
  return Array.from({ length: days }, (_, d) => ({
    at: iso(NOW - d * DAY - 60_000),
    wanted_ratio: bad.includes(d) ? 0.9 : 1,
    duration_s: bad.includes(d) ? DEADLINE : 600,
    deadline_s: DEADLINE,
  }));
}

const level = (s: SloSnapshot, slo: string, window: string) =>
  s.levels.find((l) => l.slo === slo && l.window === window);

describe("service levels", () => {
  it("measures coverage and duration over 7 and 30 days from the scanner, in a record that parses", () => {
    const s = sloOf({ runs: runs(), now_ms: NOW });
    expect(SloSnapshot.parse(s)).toEqual(s);
    expect(SCANNER_SLOS).toEqual(["coverage", "duration"]);
    expect(s.levels.map((l) => `${l.slo}/${l.window}/${l.source}`)).toEqual([
      "coverage/7d/scanner",
      "coverage/30d/scanner",
      "duration/7d/scanner",
      "duration/30d/scanner",
    ]);
    expect(level(s, "coverage", "30d")).toEqual({
      slo: "coverage",
      window: "30d",
      ratio_permille: 1000,
      target_permille: 950,
      met: true,
      budget_left: 1,
      bad_events: 0,
      source: "scanner",
    });
    expect(s.computed_at).toBe(iso(NOW));
  });

  it("counts a run at exactly the coverage line as good and one below as bad", () => {
    const at = (r: number) =>
      level(
        sloOf({ runs: [{ at: iso(NOW - 1000), wanted_ratio: r, duration_s: 1, deadline_s: DEADLINE }], now_ms: NOW }),
        "coverage",
        "7d",
      )?.bad_events;
    expect(at(thresholdValue("coverage.reads.attention"))).toBe(0);
    expect(at(0.9799)).toBe(1);
  });

  it("counts a run finishing at two thirds of its deadline as bad, and one with no duration or no ratio as bad", () => {
    const one = (r: Partial<SloRun>) =>
      sloOf({
        runs: [{ at: iso(NOW - 1000), wanted_ratio: 1, duration_s: 1, deadline_s: DEADLINE, ...r }],
        now_ms: NOW,
      });
    expect(level(one({ duration_s: 2399 }), "duration", "7d")?.bad_events).toBe(0);
    expect(level(one({ duration_s: 2400 }), "duration", "7d")?.bad_events).toBe(1);
    expect(level(one({ duration_s: null }), "duration", "7d")?.bad_events).toBe(1);
    expect(level(one({ wanted_ratio: null }), "coverage", "7d")?.bad_events).toBe(1);
  });

  it("keeps runs outside the window out, and reports nothing measured as null, never as met", () => {
    const s = sloOf({ runs: runs([], 30), now_ms: NOW });
    expect(level(s, "coverage", "7d")?.bad_events).toBe(0);
    const old = runs([20, 21], 30);
    expect(level(sloOf({ runs: old, now_ms: NOW }), "coverage", "7d")?.bad_events).toBe(0);
    expect(level(sloOf({ runs: old, now_ms: NOW }), "coverage", "30d")?.bad_events).toBe(2);
    const none = level(sloOf({ runs: [], now_ms: NOW }), "duration", "30d");
    expect(none).toMatchObject({ ratio_permille: null, met: null, budget_left: null, bad_events: 0 });
  });

  it("states the error budget in runs, rounding the ratio down", () => {
    const s = sloOf({ runs: runs([3]), now_ms: NOW });
    expect(level(s, "coverage", "30d")).toMatchObject({
      ratio_permille: 966,
      met: true,
      budget_left: 0,
      bad_events: 1,
    });
    expect(level(s, "coverage", "7d")).toMatchObject({
      ratio_permille: 857,
      met: false,
      budget_left: -1,
      bad_events: 1,
    });
  });

  it("takes a signed target in permille and refuses one outside (0, 1000)", () => {
    const s = sloOf({ runs: runs(), now_ms: NOW, targets_permille: { coverage: 990 } });
    expect(level(s, "coverage", "7d")?.target_permille).toBe(990);
    expect(level(s, "duration", "7d")?.target_permille).toBe(950);
    for (const bad of [0, 1000, 990.5, -1, Number.NaN]) {
      expect(() => sloOf({ runs: runs(), now_ms: NOW, targets_permille: { coverage: bad } })).toThrow(RangeError);
    }
  });

  it("derives a run from its telemetry", () => {
    const d = baseDraft();
    d.collect.status.OK = 98;
    d.collect.status.DENIED = 2;
    d.collect.status.EXCLUDED = 5;
    const t = buildTelemetry(d, { scopeSize: 1 });
    expect(sloRunOf(t, DEADLINE)).toEqual({
      at: t.sealed_at,
      wanted_ratio: 0.98,
      duration_s: 600,
      deadline_s: DEADLINE,
    });
    const empty = buildTelemetry(baseDraft(), { scopeSize: 1 });
    expect(sloRunOf(empty, DEADLINE).wanted_ratio).toBeNull();
  });
});

describe("the burn rule", () => {
  it("burns with two bad runs in 7 days and both burn rates over 2", () => {
    // Ten days of runs: 7-day rate (2/7)/0.05 = 5.7, 30-day rate (2/10)/0.05 = 4.
    expect(burnOf({ runs: runs([1, 2], 10), now_ms: NOW })).toEqual(["coverage", "duration"]);
  });

  it("does not burn on one bad run, which is a runs-incomplete notice", () => {
    expect(burnOf({ runs: runs([1]), now_ms: NOW })).toEqual([]);
  });

  it("does not burn when the 30-day rate is at 2 or below", () => {
    // 2 bad in 7 of 7 days, but a 30-day window of 100 runs: rate30 = (2/100)/(0.05) = 0.4.
    const many = [
      ...runs([1, 2], 7),
      ...Array.from({ length: 93 }, (_, k) => ({
        at: iso(NOW - 8 * DAY - k * 3_600_000),
        wanted_ratio: 1,
        duration_s: 600,
        deadline_s: DEADLINE,
      })),
    ];
    expect(level(sloOf({ runs: many, now_ms: NOW }), "coverage", "7d")?.bad_events).toBe(2);
    expect(burnOf({ runs: many, now_ms: NOW })).toEqual([]);
  });

  it("burns exactly above rate 2, not at it", () => {
    // 30-day: 3 bad of 30 -> (0.1)/(0.05) = 2, not over 2. 4 bad of 30 -> 2.67.
    expect(burnOf({ runs: runs([1, 2, 10]), now_ms: NOW })).toEqual([]);
    expect(burnOf({ runs: runs([1, 2, 10, 11]), now_ms: NOW })).toEqual(["coverage", "duration"]);
  });
});
