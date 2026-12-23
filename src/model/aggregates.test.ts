import { describe, expect, it } from "vitest";
import { aggregates, H32 } from "./__fixtures__/samples.js";
import { BehavioralAggregates, DailyAggregate, emptyDailyAggregate } from "./aggregates.js";

describe("BehavioralAggregates", () => {
  it("parses a valid rolling window", () => {
    expect(BehavioralAggregates.parse(aggregates())).toEqual(aggregates());
    expect(DailyAggregate.safeParse(emptyDailyAggregate()).success).toBe(true);
  });

  it("a day stored before write_scope, principal_net or login_failures existed still parses, with the counters empty", () => {
    const stored = aggregates();
    const {
      write_scope: _dropped,
      principal_net: _net,
      login_failures: _fail,
      ...legacyDay
    } = stored.daily["2026-09-08"] as DailyAggregate;
    const parsed = BehavioralAggregates.parse({ ...stored, daily: { "2026-09-08": legacyDay } });
    expect(parsed.daily["2026-09-08"]?.write_scope).toEqual({});
    expect(parsed.daily["2026-09-08"]?.principal_net).toEqual({});
    expect(parsed.daily["2026-09-08"]?.login_failures).toEqual({});
    expect(parsed.daily["2026-09-08"]?.principal_event).toEqual(stored.daily["2026-09-08"]?.principal_event);
  });

  it("write_scope is keyed by account|region and nothing else", () => {
    const hashed = aggregates();
    hashed.daily["2026-09-08"] = { ...emptyDailyAggregate(), write_scope: { [`${H32}|us-west-2`]: 1 } };
    expect(BehavioralAggregates.safeParse(hashed).success).toBe(false);
    const global = aggregates();
    global.daily["2026-09-08"] = { ...emptyDailyAggregate(), write_scope: { "123456789012|global": 1 } };
    expect(BehavioralAggregates.safeParse(global).success).toBe(false);
  });

  it("rejects keys that are not keyed hashes, negative counts and bad dates", () => {
    const named = aggregates();
    named.daily["2026-09-08"] = {
      ...emptyDailyAggregate(),
      principal_event: { "arn:aws:iam::1:user/x|CreateUser": 1 },
    };
    expect(BehavioralAggregates.safeParse(named).success).toBe(false);
    const negative = aggregates();
    negative.daily["2026-09-08"] = { ...emptyDailyAggregate(), ecr_puller: { [H32]: -1 } };
    expect(BehavioralAggregates.safeParse(negative).success).toBe(false);
    const badDate = { ...aggregates(), daily: { "09/08/2026": emptyDailyAggregate() } };
    expect(BehavioralAggregates.safeParse(badDate).success).toBe(false);
  });
});
