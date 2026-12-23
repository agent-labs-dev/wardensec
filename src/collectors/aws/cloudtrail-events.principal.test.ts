import { CloudTrailClient, LookupEventsCommand, type LookupEventsCommandInput } from "@aws-sdk/client-cloudtrail";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EVENT_FAMILIES } from "../../model/event.js";
import { GLOBAL_REGION } from "../../model/primitives.js";
import { lookupRow } from "./__fixtures__/assume-role-event.js";
import { FakeClock } from "./__fixtures__/clock.js";
import { HOME_REGION, makeCtx, offlineClients } from "./__fixtures__/context.js";
import {
  collectCloudTrailEvents,
  type EventsResult,
  LOOKUP_PAGE_SIZE,
  PRINCIPAL_PAGES_PER_NAME,
  RECON_PAGES_PER_NAME,
  RECON_READ_SECONDS,
} from "./cloudtrail-events.js";
import { ApiCallBudget } from "./types.js";

// the hub region's trail is full of the install's own writes and the scanner's own reads. The named families in
// the reserved slices page through that churn until the scope's time or calls run out, and `rest`, where the identity
// family sits, was never reached: a role made by a person between two scans was not read. The principal-creation read
// comes first and outside the slice deadlines, newest first, so the newest CreateRole is read however full the window.

const ct = mockClient(CloudTrailClient);
const NOW = "2026-11-07T17:20:00.000Z";
const CHURN = 300;
const BENCH = ["0e00d2a5", "d3171250", "b93c121c", "7eab395c"].map((p) => `${p}-0000-4000-8000-000000000001`);
const PAGE_COST_MS = 2_000;

function nameOf(input: LookupEventsCommandInput): string {
  const a = input.LookupAttributes?.[0];
  return `${a?.AttributeKey}=${a?.AttributeValue}`;
}

// Every name answers a full page of the install's churn with a next token, each page costing PAGE_COST_MS; CreateRole
// answers the four bench roles newest first, then CHURN older roles of the install's own.
function churnEstate(clock: FakeClock): string[] {
  const calls: string[] = [];
  ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
    const key = nameOf(input);
    calls.push(key);
    clock.advance(PAGE_COST_MS);
    const n = Number(input.NextToken ?? "0");
    if (key === "EventName=CreateRole") {
      const bench = BENCH.map((id, i) => lookupRow(id, "CreateRole", `2026-11-07T16:${54 - i * 5}:00.000Z`));
      const install = Array.from({ length: CHURN }, (_, i) =>
        lookupRow(`cccccccc-0000-4000-8000-${String(i).padStart(12, "0")}`, "CreateRole", "2026-11-07T10:00:00.000Z"),
      );
      const all = [...bench, ...install];
      const page = all.slice(n * LOOKUP_PAGE_SIZE, (n + 1) * LOOKUP_PAGE_SIZE);
      const more = (n + 1) * LOOKUP_PAGE_SIZE < all.length;
      return { Events: page, ...(more ? { NextToken: String(n + 1) } : {}) };
    }
    if (key === "EventName=CreateUser") return { Events: [] };
    const events = Array.from({ length: LOOKUP_PAGE_SIZE }, (_, i) =>
      lookupRow(
        `aaaaaaaa-${String(n).padStart(4, "0")}-4000-8000-${String(calls.length * 100 + i).padStart(12, "0")}`,
        input.LookupAttributes?.[0]?.AttributeValue ?? "AttachRolePolicy",
        "2026-11-07T16:59:51.000Z",
      ),
    );
    return { Events: events, NextToken: String(n + 1) };
  });
  return calls;
}

function identityNames(r: EventsResult) {
  return r.families.find((f) => f.family === "identity")?.coverage.names ?? [];
}

describe("cloudtrail-events principal-creation read", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  it("reads the newest CreateRole first while the install's churn runs the scope out of time", async () => {
    const clock = new FakeClock();
    // The scope's time ends a minute in, as the run's collect wall did in the hub region.
    const { ctx, sink, pages } = makeCtx({
      region: GLOBAL_REGION,
      clock,
      budget: { deadline_ms: clock.now() + 60_000 },
    });
    const calls = churnEstate(clock);
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    // The read happened before the slices, and the bench roles are on its pages.
    expect(calls.slice(0, 2)).toEqual(["EventName=CreateUser", "EventName=CreateRole"]);
    const read = pages.filter((p) => p.source.request.Read === "principal");
    const ids = read.flatMap((p) => (p.body as { Events: { EventId: string }[] }).Events.map((e) => e.EventId));
    expect(ids.slice(0, 4)).toEqual(BENCH);
    // Honest about the rest: the page cap is a named stop on CreateRole, the budget a named stop on what came after.
    expect(r.receipt.status).toBe("PARTIAL");
    const names = identityNames(r);
    expect(names[0]).toMatchObject({ name: "CreateUser", exhausted: true });
    expect(names[1]).toMatchObject({
      name: "CreateRole",
      exhausted: false,
      stop: "PageBudget",
      pages: PRINCIPAL_PAGES_PER_NAME,
      rows: PRINCIPAL_PAGES_PER_NAME * LOOKUP_PAGE_SIZE,
    });
    expect(names.slice(2).every((n) => !n.exhausted && n.stop === "SecondsBudget")).toBe(true);
    expect(r.principal_read).toMatchObject({ rows: PRINCIPAL_PAGES_PER_NAME * LOOKUP_PAGE_SIZE });
    expect(r.principal_read?.names.map((n) => n.name)).toEqual(["CreateUser", "CreateRole"]);
    expect(r.budget_left.seconds).toBe(0);
    // The CreateRole flood is named like any other capped name.
    expect(r.pressure.flooded.find((f) => f.subject === "identity")).toMatchObject({ top_name: "CreateRole" });
  });

  it("reads CreateRole when the account's call budget runs out in the first slices, and names the gap", async () => {
    const clock = new FakeClock();
    const { ctx, sink, pages } = makeCtx({
      region: GLOBAL_REGION,
      clock,
      budget: { api_calls: new ApiCallBudget(12) },
    });
    churnEstate(clock);
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    expect(r.receipt).toMatchObject({ status: "PARTIAL" });
    const read = pages.filter((p) => p.source.request.Read === "principal");
    expect(read.length).toBe(1 + PRINCIPAL_PAGES_PER_NAME);
    expect(
      identityNames(r)
        .slice(2)
        .every((n) => n.stop === "ApiBudget"),
    ).toBe(true);
    expect(r.budget_left.calls).toBe(0);
  });

  it("reads the identity listings next, under their own seconds, and names their flood before the slices run", async () => {
    const clock = new FakeClock();
    const { ctx, sink, pages } = makeCtx({ region: GLOBAL_REGION, clock });
    const calls = churnEstate(clock);
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    const listings = EVENT_FAMILIES.iam_recon;
    const first = calls.indexOf("EventName=StopLogging");
    // Every listing call came before tamper's first, and the read spent no more than its own seconds.
    const asked = calls.slice(0, first).filter((c) => listings.includes(c.slice("EventName=".length)));
    expect(asked).toHaveLength(pages.filter((p) => p.source.request.Read === "recon").length);
    // One call starts every PAGE_COST_MS until the read's seconds pass.
    expect(asked.length).toBe(Math.ceil((RECON_READ_SECONDS * 1000) / PAGE_COST_MS));
    const names = r.families.find((f) => f.family === "iam_recon")?.coverage.names ?? [];
    expect(names.map((n) => n.name)).toEqual([...listings]);
    // The first name ran into its page cap, which is a named flood; the rest stopped at the read's seconds.
    expect(names[0]).toMatchObject({ exhausted: false, stop: "PageBudget", pages: RECON_PAGES_PER_NAME });
    expect(names.slice(2).every((n) => !n.exhausted && n.stop === "SecondsBudget")).toBe(true);
    expect(r.pressure.flooded.find((f) => f.subject === "iam_recon")).toMatchObject({ top_name: listings[0] });
    // The slices keep their own time: tamper still starts after the listings.
    expect(r.families.find((f) => f.family === "tamper")?.started).toBe(true);
    expect(r.principal_read?.names.map((n) => n.name)).toEqual(["CreateUser", "CreateRole"]);
  });

  it("asks no listing outside the global region, where CloudTrail records no IAM call", async () => {
    const clock = new FakeClock();
    const { ctx, sink } = makeCtx({ region: HOME_REGION, clock });
    const calls = churnEstate(clock);
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    expect(calls.filter((c) => EVENT_FAMILIES.iam_recon.includes(c.slice("EventName=".length)))).toEqual([]);
    const recon = r.families.find((f) => f.family === "iam_recon");
    expect(recon).toMatchObject({ started: false, exhausted: true, coverage: { status: "OK" } });
  });

  it("reads nothing first when the rule packs watch no identity name", async () => {
    const clock = new FakeClock();
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION, clock });
    const calls = churnEstate(clock);
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
      families: ["tamper", "write_sample"],
    });
    expect(calls[0]).toBe("EventName=StopLogging");
    expect(r.principal_read).toBeUndefined();
  });
});
