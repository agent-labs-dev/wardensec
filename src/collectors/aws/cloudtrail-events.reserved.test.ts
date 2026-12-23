import { CloudTrailClient, LookupEventsCommand, type LookupEventsCommandInput } from "@aws-sdk/client-cloudtrail";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EVENT_FAMILIES, type EventFamily, eventNeedVouched, LOOKUP_FAMILY_ORDER } from "../../model/event.js";
import { GLOBAL_REGION } from "../../model/primitives.js";
import { lookupRow } from "./__fixtures__/assume-role-event.js";
import { FakeClock } from "./__fixtures__/clock.js";
import { makeCtx, offlineClients } from "./__fixtures__/context.js";
import {
  collectCloudTrailEvents,
  LOOKUP_PAGE_SIZE,
  LOOKUP_SECONDS_FLOOR,
  LOOKUP_SLICES,
  lookupSliceSeconds,
  RESERVED_SLICE_FLOOR_SECONDS,
} from "./cloudtrail-events.js";

// reserved slices and floors (closes O2 fallback and I7): under LookupEvents the scope deadline is split into slices
// with their own deadlines, so a flood in one family cannot spend the time `tamper`, `alert_cut`, `ember_probe` and
// `exposure` are owed. The floors are image constants.

const ct = mockClient(CloudTrailClient);
const NOW = "2026-09-08T06:00:00.000Z";
const RESERVED: readonly EventFamily[] = ["tamper", "alert_cut", "ember_probe", "exposure"];

// Every call to a flooded name returns a full page with a next token and costs `costMs` of the clock: the
// flood spends wall time until its slice's deadline stops it. Every other name answers one empty page at once.
function floodNames(names: ReadonlySet<string>, clock: FakeClock, costMs: number): void {
  ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
    const a = input.LookupAttributes?.[0];
    if (a?.AttributeKey !== "EventName" || !names.has(a.AttributeValue ?? "")) return { Events: [] };
    clock.advance(costMs);
    const n = Number(input.NextToken ?? "0");
    const events = Array.from({ length: LOOKUP_PAGE_SIZE }, (_, i) =>
      lookupRow(
        `dddddddd-0000-4000-8000-${String(n * 100 + i).padStart(12, "0")}`,
        a.AttributeValue ?? "",
        `2026-09-08T05:${String(59 - (i % 60)).padStart(2, "0")}:00.000Z`,
      ),
    );
    return { Events: events, NextToken: String(n + 1) };
  });
}

describe("lookup slices", () => {
  it("are tamper, alert_cut, ember_probe, exposure and the rest, with the design's shares", () => {
    expect(LOOKUP_SLICES.map((s) => [s.slice, s.share])).toEqual([
      ["tamper", 0.25],
      ["alert_cut", 0.15],
      ["ember_probe", 0.15],
      ["exposure", 0.15],
      ["rest", 0.3],
    ]);
    expect(LOOKUP_SLICES.reduce((n, s) => n + s.share, 0)).toBeCloseTo(1, 10);
  });

  it("the floors are 120 s a scope and 20 s a slice", () => {
    expect(LOOKUP_SECONDS_FLOOR).toBe(120);
    expect(RESERVED_SLICE_FLOOR_SECONDS).toBe(20);
  });

  it("every slice gets at least the slice floor, and the slices sum to the scope setting, over the whole range", () => {
    for (let t = LOOKUP_SECONDS_FLOOR; t <= 900; t += 1) {
      const s = lookupSliceSeconds(t);
      expect(Object.keys(s)).toEqual(["tamper", "alert_cut", "ember_probe", "exposure", "rest"]);
      for (const v of Object.values(s)) expect(v, `${t}`).toBeGreaterThanOrEqual(RESERVED_SLICE_FLOOR_SECONDS);
      expect(Object.values(s).reduce((n, v) => n + v, 0)).toBeCloseTo(t, 6);
    }
    expect(lookupSliceSeconds(120)).toEqual({ tamper: 30, alert_cut: 20, ember_probe: 20, exposure: 20, rest: 30 });
    expect(lookupSliceSeconds(900)).toEqual({
      tamper: 225,
      alert_cut: 135,
      ember_probe: 135,
      exposure: 135,
      rest: 270,
    });
  });

  it("refuses a setting under the floor, a fraction and a non-finite value", () => {
    for (const bad of [119, 30, 0, -1, 120.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => lookupSliceSeconds(bad), String(bad)).toThrow(RangeError);
    }
  });
});

describe("cloudtrail-events reserved slices", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  it("refuses to run a scope under the floor, before any call", async () => {
    const { ctx, sink, clock } = makeCtx({ region: GLOBAL_REGION });
    floodNames(new Set(), clock, 0);
    await expect(
      collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, { lookup_seconds_per_scope: 119, now: NOW }),
    ).rejects.toThrow(RangeError);
    expect(ct.commandCalls(LookupEventsCommand)).toHaveLength(0);
  });

  it("a flood in identity does not stop tamper, alert_cut, ember_probe or exposure", async () => {
    const { ctx, sink, clock } = makeCtx({ region: GLOBAL_REGION });
    floodNames(new Set(EVENT_FAMILIES.identity), clock, 60_000);
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    expect(r.families.map((f) => f.family)).toEqual([...LOOKUP_FAMILY_ORDER]);
    for (const family of RESERVED) {
      expect(
        r.families.find((f) => f.family === family),
        family,
      ).toMatchObject({ started: true, exhausted: true });
      expect(r.families.find((f) => f.family === family)?.coverage.status, family).toBe("OK");
    }
    expect(r.families.find((f) => f.family === "identity")).toMatchObject({ exhausted: false, stop: "SecondsBudget" });
    const coverage = r.families.map((f) => f.coverage);
    expect(eventNeedVouched("ev:tamper", coverage)).toBe(true);
    expect(eventNeedVouched("ev:alert_cut", coverage)).toBe(true);
    expect(eventNeedVouched("ev:ember_probe", coverage)).toBe(true);
    expect(eventNeedVouched("ev:exposure", coverage)).toBe(true);
    expect(eventNeedVouched("ev:identity", coverage)).toBe(false);
  });

  it("a flood in tamper spends only tamper's slice: every other slice still runs in full", async () => {
    const { ctx, sink, clock } = makeCtx({ region: GLOBAL_REGION });
    floodNames(new Set(["UpdateTrail"]), clock, 10_000);
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    const tamper = r.families.find((f) => f.family === "tamper");
    expect(tamper).toMatchObject({ started: true, exhausted: false });
    // The flood stops at tamper's own deadline (30 s of 120), not the scope's: no other family loses a name.
    const updateTrail = tamper?.coverage.names.find((n) => n.name === "UpdateTrail");
    expect(updateTrail).toMatchObject({ exhausted: false, stop: "SecondsBudget" });
    // Three 10 s pages fit tamper's 30 s; the scope's 120 s would have let the flood run its full page cap.
    expect(updateTrail?.pages).toBeLessThanOrEqual(3);
    for (const f of r.families.filter((x) => x.family !== "tamper")) {
      expect(f, f.family).toMatchObject({ started: true, exhausted: true });
    }
    expect(r.receipt.status).toBe("PARTIAL");
  });

  it("a flood that outlasts one reserved slice never halts the next one, nor the rest", async () => {
    const { ctx, sink, clock } = makeCtx({ region: GLOBAL_REGION });
    // One call to this name costs more than ember_probe's 20 s slice: the slice overruns on its first page.
    floodNames(new Set([EVENT_FAMILIES.ember_probe[0] ?? ""]), clock, 50_000);
    // Every family is asked for here, packs included: a name query per member, and more of them since session_mint,
    // host_exec, frontend and hsm_control than the rest's own 30 s of a 120 s scope holds at LookupEvents' 2 rps once
    // the flood has spent the time the slices before it left over. The property is that the flood takes none of the rest's
    // own share, so the scope is sized for the rest's names to fit it; a core install asks for 47.
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 200,
      now: NOW,
    });
    expect(r.families.find((f) => f.family === "ember_probe")).toMatchObject({
      exhausted: false,
      stop: "SecondsBudget",
    });
    for (const family of ["exposure", "identity", "alarm_path", "write_sample"] as const) {
      expect(
        r.families.find((f) => f.family === family),
        family,
      ).toMatchObject({ started: true, exhausted: true });
    }
  });

  it("the run's own deadline still bounds every slice", async () => {
    const clock = new FakeClock();
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION, clock, budget: { deadline_ms: clock.now() + 5_000 } });
    floodNames(new Set(["StopLogging"]), clock, 10_000);
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 900,
      now: NOW,
    });
    const others = r.families.filter((f) => !["tamper", "identity", "iam_recon"].includes(f.family));
    expect(others.every((f) => !f.started && f.stop === "SecondsBudget")).toBe(true);
    // The identity listings are outside the slices but inside the run's deadline: read until it passes, then stopped.
    const recon = r.families.find((f) => f.family === "iam_recon");
    expect(recon).toMatchObject({ started: true, exhausted: false, stop: "SecondsBudget" });
    expect(recon?.coverage.names.some((n) => n.exhausted)).toBe(true);
    expect(recon?.coverage.names.at(-1)?.stop).toBe("SecondsBudget");
    // The principal-creation read is outside the slices: its names are read whole, the rest of identity is not.
    const identity = r.families.find((f) => f.family === "identity");
    expect(identity?.stop).toBe("SecondsBudget");
    const names = identity?.coverage.names ?? [];
    expect(names.filter((n) => n.exhausted).map((n) => n.name)).toEqual(["CreateUser", "CreateRole"]);
    expect(names.slice(2).every((n) => n.stop === "SecondsBudget")).toBe(true);
  });
});
