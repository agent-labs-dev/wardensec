import { describe, expect, it } from "vitest";
import { ACCOUNT, aggregates, H32, H32B, KEY_ID, T0 } from "../model/__fixtures__/samples.js";
import { BehavioralAggregates, emptyDailyAggregate } from "../model/aggregates.js";
import {
  type AggregateContribution,
  emptyAggregates,
  isWarm,
  mergeDaily,
  rollAggregates,
  writeMedianDaily,
} from "./aggregates.js";
import { isStateError } from "./errors.js";

function contribution(scope: string, exhausted: boolean, n = 1): AggregateContribution {
  return {
    scope,
    exhausted,
    daily: {
      ...emptyDailyAggregate(),
      principal_event: { [`${H32}|CreateAccessKey`]: n },
      first_seen: { [H32]: exhausted ? T0 : "2026-09-01T00:00:00Z" },
    },
  };
}

describe("mergeDaily", () => {
  it("sums counters and keeps the earliest first_seen", () => {
    const a = { ...emptyDailyAggregate(), principal_event: { k: 1 }, first_seen: { p: "2026-09-02T00:00:00Z" } };
    const b = {
      ...emptyDailyAggregate(),
      principal_event: { k: 2, j: 1 },
      ecr_puller: { [H32B]: 4 },
      first_seen: { p: "2026-09-01T00:00:00Z", q: "2026-09-03T00:00:00Z" },
    };
    const m = mergeDaily(a, b);
    expect(m.principal_event).toEqual({ k: 3, j: 1 });
    expect(m.ecr_puller).toEqual({ [H32B]: 4 });
    expect(m.write_scope).toEqual({});
    const scoped = mergeDaily(
      { ...emptyDailyAggregate(), write_scope: { [`${ACCOUNT}|us-east-1`]: 2 } },
      { ...emptyDailyAggregate(), write_scope: { [`${ACCOUNT}|us-east-1`]: 3, [`${ACCOUNT}|us-west-2`]: 1 } },
    );
    expect(scoped.write_scope).toEqual({ [`${ACCOUNT}|us-east-1`]: 5, [`${ACCOUNT}|us-west-2`]: 1 });
    expect(m.first_seen).toEqual({ p: "2026-09-01T00:00:00Z", q: "2026-09-03T00:00:00Z" });
    expect(a.principal_event).toEqual({ k: 1 });
  });
});

describe("rollAggregates", () => {
  it("starts from nothing, merges only exhausted scopes and reports the skipped ones", () => {
    const r = rollAggregates({
      previous: null,
      today: "2026-09-08",
      fingerprint_key_id: KEY_ID,
      contributions: [
        contribution("iam|1/global", true, 2),
        contribution("x|1/us-east-1", false),
        contribution("y|1/us-west-2", true, 3),
      ],
    });
    expect(r.skipped_scopes).toEqual(["x|1/us-east-1"]);
    expect(r.warm_days).toBe(1);
    expect(r.aggregates.daily["2026-09-08"]?.principal_event).toEqual({ [`${H32}|CreateAccessKey`]: 5 });
    expect(r.aggregates.daily["2026-09-08"]?.first_seen).toEqual({ [H32]: T0 });
    expect(BehavioralAggregates.parse(r.aggregates)).toEqual(r.aggregates);
  });

  it("drops dates outside the 30-day window, keeps the rest and replaces today's entry", () => {
    const previous = aggregates();
    previous.daily["2026-08-09"] = emptyDailyAggregate(); // exactly 30 days back: dropped
    previous.daily["2026-08-10"] = emptyDailyAggregate(); // 29 days back: kept
    previous.daily["2026-09-09"] = emptyDailyAggregate(); // the future: dropped
    const r = rollAggregates({
      previous,
      today: "2026-09-08",
      fingerprint_key_id: KEY_ID,
      contributions: [contribution("iam|1/global", true, 7)],
    });
    expect(r.dropped_dates).toEqual(["2026-08-09", "2026-09-09"]);
    expect(Object.keys(r.aggregates.daily)).toEqual(["2026-08-10", "2026-09-08"]);
    expect(r.aggregates.daily["2026-09-08"]?.principal_event).toEqual({ [`${H32}|CreateAccessKey`]: 7 });
    expect(r.aggregates.warm_days).toBe(2);
  });

  it("leaves today untouched when nothing exhausted arrived and never writes an empty day", () => {
    const r = rollAggregates({
      previous: aggregates(),
      today: "2026-09-10",
      fingerprint_key_id: KEY_ID,
      contributions: [contribution("iam|1/global", false)],
    });
    expect(Object.keys(r.aggregates.daily)).toEqual(["2026-09-08"]);
    expect(r.warm_days).toBe(1);
    expect(isWarm(r.aggregates, 1)).toBe(true);
    expect(isWarm(r.aggregates, 30)).toBe(false);
    expect(isWarm(null, 1)).toBe(false);
  });

  it("writeMedianDaily: null until warm, a missing day reads as 0, even and odd windows", () => {
    const day = (n: number) => ({ ...emptyDailyAggregate(), write_scope: { [`${ACCOUNT}|us-west-2`]: n } });
    const warm = {
      ...emptyAggregates(KEY_ID),
      warm_days: 7,
      daily: {
        "2026-09-01": day(40),
        "2026-09-02": day(35),
        "2026-09-03": day(50),
        "2026-09-04": day(60),
        "2026-09-05": emptyDailyAggregate(),
        "2026-09-06": emptyDailyAggregate(),
        "2026-09-07": day(45),
      },
    };
    // Sorted: 0, 0, 35, 40, 45, 50, 60 — the quiet days are in the median, not ignored.
    expect(writeMedianDaily(warm, ACCOUNT, "us-west-2", 7)).toBe(40);
    // Another scope in the same store has no count on any day: median 0, not null.
    expect(writeMedianDaily(warm, ACCOUNT, "eu-west-1", 7)).toBe(0);
    // Warming: the same days below the requirement are no baseline.
    expect(writeMedianDaily({ ...warm, warm_days: 6 }, ACCOUNT, "us-west-2", 7)).toBeNull();
    expect(writeMedianDaily(null, ACCOUNT, "us-west-2", 1)).toBeNull();
    // An even window averages the two middle days.
    const even = { ...warm, warm_days: 8, daily: { ...warm.daily, "2026-09-08": day(70) } };
    expect(writeMedianDaily(even, ACCOUNT, "us-west-2", 7)).toBe(42.5);
    expect(writeMedianDaily(aggregates(), ACCOUNT, "us-west-2", 7)).toBe(18);
  });

  it("refuses aggregates keyed under another fingerprint key", () => {
    const previous = { ...emptyAggregates("ffffffffffffffff") };
    expect(() =>
      rollAggregates({ previous, today: "2026-09-08", fingerprint_key_id: KEY_ID, contributions: [] }),
    ).toThrowError(expect.objectContaining({ code: "AGGREGATES_KEY_MISMATCH" }));
    try {
      rollAggregates({ previous, today: "2026-09-08", fingerprint_key_id: KEY_ID, contributions: [] });
    } catch (e) {
      expect(isStateError(e, "AGGREGATES_KEY_MISMATCH")).toBe(true);
    }
  });
});
