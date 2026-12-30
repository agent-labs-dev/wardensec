import { describe, expect, it } from "vitest";
import { ACCOUNT, event, KEY_ID } from "../model/__fixtures__/samples.js";
import {
  BehavioralAggregates,
  EDGE_MINUTES,
  EVENT_FAMILIES,
  type EventFamily,
  type EventFamilyCoverage,
  type EventRecord,
} from "../model/index.js";
import { rcpt } from "./__fixtures__/records.js";
import { type RollScope, rollAggregates } from "./aggregates.js";

// `days_complete`: a day is complete for a family in a scope only when every name of that family drained on the
// day's own read and again on a second read, a later day's read whose 25-hour window re-read the end of the first; the
// overlap is counted once, by event id, and a late arrival in it is counted when it shows up.

const REGION = "us-east-1";
const SCOPE = `${ACCOUNT}|${REGION}`;
const D1 = "2026-09-08";
const D2 = "2026-09-09";
// Daily runs at 06:00 UTC: the window is 25 h ending 15 minutes before the run.
const D1_TO = "2026-09-08T05:45:00.000Z";
const D1_FROM = "2026-09-07T04:45:00.000Z";
const D2_TO = "2026-09-09T05:45:00.000Z";
const D2_FROM = "2026-09-08T04:45:00.000Z";

const drained = rcpt({ collector: "cloudtrail-events", region: REGION, status: "OK", next_token_exhausted: true });

function coverage(family: EventFamily, ok: boolean): EventFamilyCoverage {
  return {
    family,
    status: ok ? "OK" : "PARTIAL",
    ...(ok ? {} : { reason: "PaginationIncomplete" as const }),
    names: EVENT_FAMILIES[family].map((name, i) =>
      ok || i > 0
        ? { name, pages: 1, rows: 0, exhausted: true }
        : { name, pages: 4, rows: 200, exhausted: false, stop: "PageBudget" as const },
    ),
  };
}

function scope(from: string, to: string, families: EventFamilyCoverage[]): RollScope {
  return { account: ACCOUNT, region: REGION, from, to, families };
}

let n = 0;
function ev(time: string): EventRecord {
  n += 1;
  return { ...event(), tid: `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`, time, region: REGION };
}

function day1(events: EventRecord[]) {
  return rollAggregates({
    previous: null,
    date: D1,
    events,
    receipts: [drained],
    fingerprintKeyId: KEY_ID,
    scopes: [scope(D1_FROM, D1_TO, [coverage("tamper", true), coverage("identity", false)])],
  });
}

describe("days_complete", () => {
  it("a day's own read records where it ended, its edge ids and what drained, and completes nothing yet", () => {
    const late = ev("2026-09-08T05:00:00.000Z");
    const early = ev("2026-09-07T12:00:00.000Z");
    const out = day1([early, late]);
    const d1 = out.aggregates.daily[D1];
    expect(d1?.read_to[SCOPE]).toBe(D1_TO);
    // Only the events within the edge's reach of the read end are kept for the next read.
    expect(d1?.edge[SCOPE]).toEqual([late.tid]);
    expect(d1?.drained).toEqual({ [`${SCOPE}|tamper`]: 1 });
    expect(d1?.days_complete).toEqual({});
    expect(BehavioralAggregates.parse(out.aggregates)).toEqual(out.aggregates);
  });

  it("the next day's read, re-reading the first's end, completes exactly the families both reads drained", () => {
    const first = day1([ev("2026-09-08T05:00:00.000Z")]);
    const second = rollAggregates({
      previous: first.aggregates,
      date: D2,
      events: [],
      receipts: [drained],
      fingerprintKeyId: KEY_ID,
      scopes: [scope(D2_FROM, D2_TO, [coverage("tamper", true), coverage("identity", true)])],
    });
    expect(second.completed).toBe(1);
    expect(second.aggregates.daily[D1]?.days_complete).toEqual({ [`${SCOPE}|tamper`]: 1 });
    // Identity did not drain on the first read: one good read is not two.
    expect(second.aggregates.daily[D1]?.days_complete[`${SCOPE}|identity`]).toBeUndefined();
    expect(second.aggregates.daily[D2]?.drained).toEqual({ [`${SCOPE}|tamper`]: 1, [`${SCOPE}|identity`]: 1 });
    // The stored previous day is not edited in place.
    expect(first.aggregates.daily[D1]?.days_complete).toEqual({});
  });

  it("a second read that drained nothing, or that does not reach back to the first's end, completes nothing", () => {
    const first = day1([]);
    const undrained = rollAggregates({
      previous: first.aggregates,
      date: D2,
      events: [],
      receipts: [drained],
      fingerprintKeyId: KEY_ID,
      scopes: [scope(D2_FROM, D2_TO, [coverage("tamper", false)])],
    });
    expect(undrained.aggregates.daily[D1]?.days_complete).toEqual({});
    const gap = rollAggregates({
      previous: first.aggregates,
      date: D2,
      events: [],
      receipts: [drained],
      fingerprintKeyId: KEY_ID,
      scopes: [scope("2026-09-08T06:00:00.000Z", D2_TO, [coverage("tamper", true)])],
    });
    expect(gap.completed).toBe(0);
    expect(gap.aggregates.daily[D1]?.days_complete).toEqual({});
  });

  it("counts the overlap once by event id, and a late arrival in it when it shows up", () => {
    const counted = ev("2026-09-08T05:30:00.000Z");
    const first = day1([counted]);
    const late = ev("2026-09-08T05:40:00.000Z");
    const older = ev("2026-09-08T04:50:00.000Z");
    const fresh = ev("2026-09-08T12:00:00.000Z");
    expect(Date.parse(D1_TO) - Date.parse(older.time)).toBeLessThan(EDGE_MINUTES * 60_000);
    const second = rollAggregates({
      previous: first.aggregates,
      date: D2,
      events: [counted, late, fresh],
      receipts: [drained],
      fingerprintKeyId: KEY_ID,
      scopes: [scope(D2_FROM, D2_TO, [coverage("tamper", true)])],
    });
    expect(second.events_deduped).toBe(1);
    expect(second.events_counted).toBe(2);
    const key = `${event().principal.arn_h}|CreateAccessKey`;
    expect(second.aggregates.daily[D2]?.principal_event[key]).toBe(2);
  });

  it("with no edge kept for the scope, nothing at or before the first read's end is counted again", () => {
    const first = day1([ev("2026-09-08T05:30:00.000Z")]);
    const d1 = first.aggregates.daily[D1];
    if (d1 === undefined) throw new Error("no day");
    const { [SCOPE]: _dropped, ...edge } = d1.edge;
    const capped = { ...first.aggregates, daily: { [D1]: { ...d1, edge } } };
    const second = rollAggregates({
      previous: capped,
      date: D2,
      events: [ev("2026-09-08T05:40:00.000Z"), ev("2026-09-08T06:00:00.000Z")],
      receipts: [drained],
      fingerprintKeyId: KEY_ID,
      scopes: [scope(D2_FROM, D2_TO, [coverage("tamper", true)])],
    });
    expect(second.events_deduped).toBe(1);
    expect(second.events_counted).toBe(1);
  });

  it("a scope whose read did not drain marks no read end: the next day counts its overlap", () => {
    const capped = rcpt({
      collector: "cloudtrail-events",
      region: REGION,
      status: "PARTIAL",
      reason: "PaginationIncomplete",
      next_token_exhausted: false,
    });
    const out = rollAggregates({
      previous: null,
      date: D1,
      events: [ev("2026-09-08T05:30:00.000Z")],
      receipts: [capped],
      fingerprintKeyId: KEY_ID,
      scopes: [scope(D1_FROM, D1_TO, [coverage("tamper", true)])],
    });
    expect(out.aggregates.daily[D1]?.read_to).toEqual({});
    expect(out.aggregates.daily[D1]?.drained).toEqual({ [`${SCOPE}|tamper`]: 1 });
  });
});

describe("many scopes completing one earlier day", () => {
  const REGIONS = ["eu-west-1", "eu-west-2", "us-east-1", "us-east-2", "us-west-2"];
  const receipts = REGIONS.map((region) => ({ ...drained, region }));
  const scopes = (from: string, to: string): RollScope[] =>
    REGIONS.map((region) => ({ ...scope(from, to, [coverage("tamper", true), coverage("identity", true)]), region }));
  const roll = (previous: BehavioralAggregates | null, date: string, from: string, to: string, by = scopes(from, to)) =>
    rollAggregates({ previous, date, events: [], receipts, fingerprintKeyId: KEY_ID, scopes: by });
  const marks = REGIONS.flatMap((r) => [`${ACCOUNT}|${r}|tamper`, `${ACCOUNT}|${r}|identity`]);

  it("marks every scope in scope order, and never edits the stored day", () => {
    const first = roll(null, D1, D1_FROM, D1_TO).aggregates;
    const stored = first.daily[D1];
    if (stored === undefined) throw new Error("missing day");
    Object.freeze(stored.days_complete);
    Object.freeze(stored);
    const second = roll(first, D2, D2_FROM, D2_TO);
    expect(second.completed).toBe(marks.length);
    // The stored bytes depend on this order.
    expect(Object.keys(second.aggregates.daily[D1]?.days_complete ?? {})).toEqual(marks);
    expect(stored.days_complete).toEqual({});
  });

  it("gives the same day whether the scopes complete it in one roll or one at a time", () => {
    const first = roll(null, D1, D1_FROM, D1_TO).aggregates;
    const together = roll(first, D2, D2_FROM, D2_TO).aggregates.daily[D1];
    let apart = first;
    for (const one of scopes(D2_FROM, D2_TO)) apart = roll(apart, D2, D2_FROM, D2_TO, [one]).aggregates;
    expect(JSON.stringify(together)).toBe(JSON.stringify(apart.daily[D1]));
  });

  it("copies nothing when no scope completes anything", () => {
    const first = roll(null, D1, D1_FROM, D1_TO).aggregates;
    const done = roll(first, D2, D2_FROM, D2_TO).aggregates;
    const again = roll(done, D2, D2_FROM, D2_TO);
    expect(again.completed).toBe(0);
    expect(again.aggregates.daily[D1]).toBe(done.daily[D1]);
  });
});
