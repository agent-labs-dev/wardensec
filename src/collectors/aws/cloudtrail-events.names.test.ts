import { CloudTrailClient, LookupEventsCommand, type LookupEventsCommandInput } from "@aws-sdk/client-cloudtrail";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  EVENT_FAMILIES,
  EventFamilyCoverage,
  EventNeed,
  eventNeedVouched,
  LOOKUP_FAMILY_ORDER,
  parseEventNeed,
} from "../../model/event.js";
import { GLOBAL_REGION } from "../../model/primitives.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { lookupRow } from "./__fixtures__/assume-role-event.js";
import type { FakeClock } from "./__fixtures__/clock.js";
import { makeCtx, offlineClients, throttled } from "./__fixtures__/context.js";
import { collectCloudTrailEvents, LOOKUP_PAGE_SIZE } from "./cloudtrail-events.js";

// per-name receipts: every event name a family reads carries its own outcome, so a flood on one name leaves only the
// checks that read that name unobserved.

const ct = mockClient(CloudTrailClient);
const NOW = "2026-09-08T06:00:00.000Z";
type Row = ReturnType<typeof lookupRow>;
type Answer = Row[] | ((token: string | undefined) => { Events: Row[]; NextToken?: string });

function table(answers: Record<string, Answer>, clock?: FakeClock, advanceMs = 0): void {
  ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
    if (clock && advanceMs > 0) clock.advance(advanceMs);
    const a = input.LookupAttributes?.[0];
    const answer = answers[`${a?.AttributeKey}=${a?.AttributeValue}`];
    if (answer === undefined) return { Events: [] };
    return typeof answer === "function" ? answer(input.NextToken) : { Events: answer };
  });
}

const stopLogging = lookupRow("aaaaaaaa-0000-4000-8000-000000000001", "StopLogging", "2026-09-08T05:10:00.000Z", {
  eventSource: "cloudtrail.amazonaws.com",
});
const createUser = lookupRow("aaaaaaaa-0000-4000-8000-000000000002", "CreateUser", "2026-09-08T05:20:00.000Z");

// An endless stream of no-op UpdateTrail calls: every page is full and carries a next token.
function flood(name: string): Answer {
  return (token) => {
    const n = Number(token ?? "0");
    const events = Array.from({ length: LOOKUP_PAGE_SIZE }, (_, i) =>
      lookupRow(
        `cccccccc-0000-4000-8000-${String(n * 100 + i).padStart(12, "0")}`,
        name,
        `2026-09-08T05:${String(59 - ((n * LOOKUP_PAGE_SIZE + i) % 60)).padStart(2, "0")}:00.000Z`,
        { eventSource: "cloudtrail.amazonaws.com" },
      ),
    );
    return { Events: events, NextToken: String(n + 1) };
  };
}

describe("EventNeed with an optional name", () => {
  it("accepts a family or a name of that family, and nothing else", () => {
    expect(EventNeed.safeParse("ev:tamper").success).toBe(true);
    expect(EventNeed.safeParse("ev:tamper/StopLogging").success).toBe(true);
    expect(EventNeed.safeParse("ev:identity/CreateUser").success).toBe(true);
    expect(EventNeed.safeParse("ev:write_sample").success).toBe(true);
    for (const bad of [
      "ev:tamper/CreateUser", // a name of another family
      "ev:tamper/NoSuchCall",
      "ev:write_sample/PutObject", // the sample has no names
      "ev:tamper/",
      "ev:tamper/StopLogging/x",
      "ev:secrets/StopLogging",
      "ev:tamper/StopLogging ",
    ]) {
      expect(EventNeed.safeParse(bad).success, bad).toBe(false);
    }
  });

  it("splits a need into its family and name", () => {
    expect(parseEventNeed("ev:tamper")).toEqual({ family: "tamper" });
    expect(parseEventNeed("ev:tamper/StopLogging")).toEqual({ family: "tamper", name: "StopLogging" });
  });
});

describe("EventFamilyCoverage", () => {
  const drained = (family: "tamper" | "key") =>
    EVENT_FAMILIES[family].map((name) => ({ name, pages: 1, rows: 0, exhausted: true }));

  it("parses a drained family", () => {
    const c = { family: "key", status: "OK", names: drained("key") };
    expect(EventFamilyCoverage.parse(c)).toEqual(c);
  });

  it("refuses an OK family with an undrained name, and a stop-less undrained name", () => {
    const names = drained("key");
    names[1] = { name: names[1]?.name ?? "", pages: 4, rows: 200, exhausted: false };
    expect(EventFamilyCoverage.safeParse({ family: "key", status: "OK", names }).success).toBe(false);
    expect(
      EventFamilyCoverage.safeParse({ family: "key", status: "PARTIAL", reason: "PaginationIncomplete", names })
        .success,
    ).toBe(false);
  });

  it("refuses a PARTIAL family without a reason, and an OK family with one", () => {
    const names = drained("key");
    expect(EventFamilyCoverage.safeParse({ family: "key", status: "PARTIAL", names }).success).toBe(false);
    expect(EventFamilyCoverage.safeParse({ family: "key", status: "OK", reason: "Throttled", names }).success).toBe(
      false,
    );
  });

  it("refuses a missing, duplicated, reordered or foreign name: every name of the family is accounted for", () => {
    const names = drained("key");
    const ok = (n: unknown[]) => EventFamilyCoverage.safeParse({ family: "key", status: "OK", names: n }).success;
    expect(ok(names.slice(1))).toBe(false);
    expect(ok([...names, names[0]])).toBe(false);
    expect(ok([...names].reverse())).toBe(false);
    expect(ok([...names.slice(0, 2), { name: "StopLogging", pages: 1, rows: 0, exhausted: true }])).toBe(false);
  });

  it("refuses a name outcome carrying an unknown stop", () => {
    const names = drained("key").map((n, i) => (i === 0 ? { ...n, exhausted: false, stop: "Bored" } : n));
    expect(
      EventFamilyCoverage.safeParse({ family: "key", status: "PARTIAL", reason: "ReadFailed", names }).success,
    ).toBe(false);
  });
});

describe("cloudtrail-events per-name outcomes", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  it("records every name of every family with its pages and rows, and vouches for all when drained", async () => {
    table({ "EventName=StopLogging": [stopLogging], "EventName=CreateUser": [createUser] });
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 900,
      now: NOW,
    });
    expect(r.families.map((f) => f.family)).toEqual([...LOOKUP_FAMILY_ORDER]);
    for (const f of r.families) {
      expect(EventFamilyCoverage.parse(f.coverage)).toEqual(f.coverage);
      expect(f.coverage.status).toBe("OK");
      expect(f.coverage.names.map((n) => n.name)).toEqual([...EVENT_FAMILIES[f.family]]);
    }
    const tamper = r.families.find((f) => f.family === "tamper")?.coverage;
    expect(tamper?.names[0]).toEqual({ name: "StopLogging", pages: 1, rows: 1, exhausted: true });
    expect(tamper?.names[1]).toEqual({ name: "DeleteTrail", pages: 1, rows: 0, exhausted: true });
    const coverage = r.families.map((f) => f.coverage);
    for (const need of ["ev:tamper", "ev:tamper/StopLogging", "ev:identity/CreateUser", "ev:write_sample"] as const)
      expect(eventNeedVouched(need, coverage), need).toBe(true);
  });

  it("a flood on UpdateTrail leaves only UpdateTrail and its family unobserved; StopLogging read in full still vouches", async () => {
    table({ "EventName=StopLogging": [stopLogging], "EventName=UpdateTrail": flood("UpdateTrail") });
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
      pages_per_event_name: 2,
    });
    // The receipt still says the scope did not drain: per-name vouching narrows what is unobserved, never hides it.
    expect(CollectorReceipt.parse(r.receipt)).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete" });
    const tamper = r.families.find((f) => f.family === "tamper")?.coverage;
    expect(tamper).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete" });
    // Read on past its cap while the scope's seconds lasted, and stopped at its cap's count there.
    const flooded = tamper?.names.find((n) => n.name === "UpdateTrail");
    expect(flooded).toMatchObject({ name: "UpdateTrail", exhausted: false, stop: "PageBudget" });
    expect(flooded?.pages).toBeGreaterThan(2);
    expect(flooded?.rows).toBe((flooded?.pages ?? 0) * LOOKUP_PAGE_SIZE);
    expect(tamper?.names.find((n) => n.name === "StopLogging")).toEqual({
      name: "StopLogging",
      pages: 1,
      rows: 1,
      exhausted: true,
    });
    // Names after the flooded one still ran: a page cap is the name's stop, not the family's.
    expect(tamper?.names.filter((n) => n.name !== "UpdateTrail").every((n) => n.exhausted)).toBe(true);

    const coverage = r.families.map((f) => f.coverage);
    expect(eventNeedVouched("ev:tamper/StopLogging", coverage)).toBe(true);
    expect(eventNeedVouched("ev:tamper/DeleteTrail", coverage)).toBe(true);
    expect(eventNeedVouched("ev:tamper/UpdateTrail", coverage)).toBe(false);
    expect(eventNeedVouched("ev:tamper", coverage)).toBe(false);
    expect(eventNeedVouched("ev:identity", coverage)).toBe(true);
    expect(eventNeedVouched("ev:identity/CreateUser", coverage)).toBe(true);
  });

  it("a throttled name is that name's stop; the names around it still vouch", async () => {
    table({ "EventName=CreateUser": [createUser] });
    ct.on(LookupEventsCommand, {
      LookupAttributes: [{ AttributeKey: "EventName", AttributeValue: "DeleteTrail" }],
    }).rejects(throttled());
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 900,
      now: NOW,
    });
    const tamper = r.families.find((f) => f.family === "tamper")?.coverage;
    expect(tamper).toMatchObject({ status: "PARTIAL", reason: "Throttled" });
    expect(tamper?.names.find((n) => n.name === "DeleteTrail")).toEqual({
      name: "DeleteTrail",
      pages: 0,
      rows: 0,
      exhausted: false,
      stop: "Throttled",
    });
    const coverage = r.families.map((f) => f.coverage);
    expect(eventNeedVouched("ev:tamper/StopLogging", coverage)).toBe(true);
    expect(eventNeedVouched("ev:tamper/DeleteTrail", coverage)).toBe(false);
    expect(eventNeedVouched("ev:identity/CreateUser", coverage)).toBe(true);
  });

  // This test's subject changed: a seconds halt ends its own slice, so tamper's unread names carry the stop and the
  // following slice still reads.
  it("a seconds halt mid-family records every unread name of its slice with the stop, and the next slice still reads", async () => {
    const { ctx, sink, clock } = makeCtx({ region: GLOBAL_REGION });
    table({ "EventName=StopLogging": [stopLogging] }, clock, 20_000);
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    const tamper = r.families.find((f) => f.family === "tamper")?.coverage;
    expect(tamper).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted" });
    expect(tamper?.names[0]).toEqual({ name: "StopLogging", pages: 1, rows: 1, exhausted: true });
    // DeleteTrail started before tamper's 30 s deadline and its one empty page drained it; the deadline passed during it.
    expect(tamper?.names[1]).toEqual({ name: "DeleteTrail", pages: 1, rows: 0, exhausted: true });
    expect(tamper?.names.slice(2).every((n) => n.pages === 0 && n.rows === 0 && n.stop === "SecondsBudget")).toBe(true);
    for (const f of r.families) expect(EventFamilyCoverage.parse(f.coverage)).toEqual(f.coverage);
    const alertCut = r.families.find((f) => f.family === "alert_cut")?.coverage;
    expect(alertCut?.names[0]).toMatchObject({ pages: 1, exhausted: true });
    const coverage = r.families.map((f) => f.coverage);
    expect(eventNeedVouched("ev:tamper/StopLogging", coverage)).toBe(true);
    expect(eventNeedVouched("ev:tamper/DeleteTrail", coverage)).toBe(true);
    expect(eventNeedVouched("ev:tamper/UpdateTrail", coverage)).toBe(false);
    expect(eventNeedVouched("ev:tamper", coverage)).toBe(false);
    expect(eventNeedVouched(`ev:alert_cut/${alertCut?.names[0]?.name}`, coverage)).toBe(true);
  });

  it("an undrained sample makes the sample need unobserved without touching the named families", async () => {
    table({});
    ct.on(LookupEventsCommand, {
      LookupAttributes: [{ AttributeKey: "ReadOnly", AttributeValue: "false" }],
    }).rejects(throttled());
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 900,
      now: NOW,
    });
    const sample = r.families.find((f) => f.family === "write_sample")?.coverage;
    expect(sample).toEqual({ family: "write_sample", status: "PARTIAL", reason: "Throttled", names: [] });
    const coverage = r.families.map((f) => f.coverage);
    expect(eventNeedVouched("ev:write_sample", coverage)).toBe(false);
    expect(eventNeedVouched("ev:tamper", coverage)).toBe(true);
  });

  it("a family the scope did not read vouches for nothing", async () => {
    table({});
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 900,
      now: NOW,
      families: ["tamper"],
    });
    const coverage = r.families.map((f) => f.coverage);
    expect(eventNeedVouched("ev:tamper/StopLogging", coverage)).toBe(true);
    expect(eventNeedVouched("ev:identity", coverage)).toBe(false);
    expect(eventNeedVouched("ev:identity/CreateUser", coverage)).toBe(false);
    expect(eventNeedVouched("ev:tamper", [])).toBe(false);
  });
});
