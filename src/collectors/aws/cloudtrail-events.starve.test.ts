import { CloudTrailClient, LookupEventsCommand, type LookupEventsCommandInput } from "@aws-sdk/client-cloudtrail";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LOOKUP_FAMILY_ORDER } from "../../model/event.js";
import { eventReadSignals } from "../../rules/core/V-025.js";
import { FakeClock } from "./__fixtures__/clock.js";
import { ACCOUNT, HOME_REGION, makeCtx, offlineClients, throttled } from "./__fixtures__/context.js";
import { collectCloudTrailEvents } from "./cloudtrail-events.js";

// starve (threat V2/O2): LookupEvents allows two requests a second per account and region, shared by every caller, so
// any member principal can spend it. A read stopped by a throttle, or by its slice deadline once the slice was
// throttled, is starved and says so; a slow account whose deadline passed with no throttle behind it is not.

const ct = mockClient(CloudTrailClient);
const NOW = "2026-09-08T06:00:00.000Z";

function nameOf(input: LookupEventsCommandInput): string | undefined {
  const a = input.LookupAttributes?.[0];
  return a?.AttributeKey === "EventName" ? a.AttributeValue : undefined;
}

describe("cloudtrail-events starve", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  it("a clean read reports no starve", async () => {
    ct.on(LookupEventsCommand).resolves({ Events: [] });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    expect(r.pressure).toEqual({ flooded: [] });
    expect(eventReadSignals(ACCOUNT, HOME_REGION, r.pressure)).toEqual([]);
  });

  it("a throttled name outside tamper is starved, names its slice and leaves tamper vouched", async () => {
    ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
      if (nameOf(input) === "CreateUser") throw throttled();
      return { Events: [] };
    });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    // The throttle also slows the shared bucket, so the names after it may run out the slice: each is starved too.
    expect(r.pressure.starved).toMatchObject({ slices: ["rest"], throttles: 3, tamper: false });
    expect(r.pressure.starved?.names).toBeGreaterThanOrEqual(1);
    const [signal] = eventReadSignals(ACCOUNT, HOME_REGION, r.pressure);
    expect(signal).toMatchObject({
      code: "EVENT_READ_STARVED",
      account: ACCOUNT,
      region: HOME_REGION,
      subject: "lookup",
      facts: { slices_starved: 1, throttles: 3, tamper_undrained: false, slice_rest: true },
    });
    // The finding names its fix: read this account from the trail stream.
    expect(signal?.facts?.fix).toBe("trail_stream");
  });

  it("a throttled tamper name marks tamper undrained", async () => {
    ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
      if (nameOf(input) === "StopLogging") throw throttled();
      return { Events: [] };
    });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
      families: LOOKUP_FAMILY_ORDER,
    });
    expect(r.pressure.starved).toMatchObject({ slices: ["tamper"], tamper: true });
    expect(eventReadSignals(ACCOUNT, HOME_REGION, r.pressure)[0]?.facts).toMatchObject({ tamper_undrained: true });
  });

  it("a slice deadline after throttling is starved; the same deadline with no throttle is not", async () => {
    // Every tamper call is throttled once and then answers after costing ten seconds: the 30 s tamper slice runs
    // out mid-family. The second run costs the same time with no throttle.
    const run = (throttle: boolean) => {
      const clock = new FakeClock();
      const tried = new Set<string>();
      ct.reset();
      ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
        const name = nameOf(input) ?? "";
        if (!["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"].includes(name)) return { Events: [] };
        clock.advance(10_000);
        if (throttle && !tried.has(name)) {
          tried.add(name);
          throw throttled();
        }
        return { Events: [] };
      });
      const { ctx, sink } = makeCtx({ region: HOME_REGION, clock });
      return collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
        lookup_seconds_per_scope: 120,
        now: NOW,
      });
    };
    const starved = await run(true);
    const tamper = starved.families.find((f) => f.family === "tamper");
    expect(tamper?.coverage.names.some((n) => n.stop === "SecondsBudget")).toBe(true);
    expect(starved.pressure.starved).toMatchObject({ slices: ["tamper"], tamper: true });

    const slow = await run(false);
    const slowTamper = slow.families.find((f) => f.family === "tamper");
    expect(slowTamper?.coverage.names.some((n) => n.stop === "SecondsBudget")).toBe(true);
    expect(slow.pressure.starved).toBeUndefined();
  });

  it("a throttle that the retries absorb is not a starve", async () => {
    const tried = new Set<string>();
    ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
      const name = nameOf(input) ?? "";
      if (name === "CreateUser" && !tried.has(name)) {
        tried.add(name);
        throw throttled();
      }
      return { Events: [] };
    });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    expect(r.receipt.status).toBe("OK");
    expect(r.pressure.starved).toBeUndefined();
  });
});
