import { CloudTrailClient, LookupEventsCommand, type LookupEventsCommandInput } from "@aws-sdk/client-cloudtrail";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EVENT_FAMILIES, eventNeedVouched, LOOKUP_FAMILY_ORDER } from "../../model/event.js";
import { GLOBAL_REGION } from "../../model/primitives.js";
import { lookupRow } from "./__fixtures__/assume-role-event.js";
import { FakeClock } from "./__fixtures__/clock.js";
import { makeCtx, offlineClients } from "./__fixtures__/context.js";
import {
  collectCloudTrailEvents,
  type EventsResult,
  LOOKUP_PAGE_SIZE,
  ROLE_HISTORY_NAMES,
  WORKLOAD_MINT_NAMES,
} from "./cloudtrail-events.js";

// The context reads: the role-history and workload sign-in names are asked only when this scope read something they
// judge (a role creation, a secret value), after every sweep name and in the scope's own seconds. Unasked they cost no
// call; asked and not reached they are unread, so the family is PARTIAL and the rule keeps its alpha.2 severity.

const ct = mockClient(CloudTrailClient);
const NOW = "2026-09-08T06:00:00.000Z";
const CONTEXT: readonly string[] = [...ROLE_HISTORY_NAMES, ...WORKLOAD_MINT_NAMES];

interface Estate {
  // Names that answer one row.
  rows?: readonly string[];
  // Every write-sample page costs this much of the clock and has a next page: the sample runs the scope's time out.
  sampleCostMs?: number;
  clock?: FakeClock;
}

function estate(o: Estate): string[] {
  const calls: string[] = [];
  ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
    const a = input.LookupAttributes?.[0];
    const value = a?.AttributeValue ?? "";
    calls.push(value);
    if (a?.AttributeKey === "ReadOnly" && o.sampleCostMs !== undefined) {
      o.clock?.advance(o.sampleCostMs);
      const n = Number(input.NextToken ?? "0");
      const events = Array.from({ length: LOOKUP_PAGE_SIZE }, (_, i) =>
        lookupRow(
          `bbbbbbbb-0000-4000-8000-${String(n * 100 + i).padStart(12, "0")}`,
          "TagRole",
          "2026-09-08T05:30:00Z",
        ),
      );
      return { Events: events, NextToken: String(n + 1) };
    }
    if (a?.AttributeKey === "EventName" && o.rows?.includes(value))
      return {
        Events: [lookupRow(`aaaaaaaa-0000-4000-8000-${value.length}0000000000`, value, "2026-09-08T05:40:00Z")],
      };
    return { Events: [] };
  });
  return calls;
}

function namesOf(r: EventsResult, family: "identity" | "session_mint") {
  return r.families.find((f) => f.family === family)?.coverage.names ?? [];
}

describe("cloudtrail-events context reads", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  it("asks no role-history or workload sign-in name when the scope read no role creation and no secret value", async () => {
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    const calls = estate({});
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    for (const name of CONTEXT) expect(calls, name).not.toContain(name);
    const sweep = new Set(LOOKUP_FAMILY_ORDER.flatMap((f) => EVENT_FAMILIES[f])).size + 1;
    expect(calls).toHaveLength(sweep - CONTEXT.length);
    for (const name of ["ListUsers", "PutResourcePolicy", "CreateFilter", "UpdateFilter"]) {
      expect(calls.filter((n) => n === name)).toHaveLength(1);
    }
    // Nothing in the scope rests on them: they hold their place with no page and no row, and the families stay whole.
    for (const n of [...namesOf(r, "identity"), ...namesOf(r, "session_mint")].filter((x) => CONTEXT.includes(x.name)))
      expect(n).toEqual({ name: n.name, pages: 0, rows: 0, exhausted: true });
    expect(r.receipt.status).toBe("OK");
    expect(
      eventNeedVouched(
        "ev:identity",
        r.families.map((f) => f.coverage),
      ),
    ).toBe(true);
  });

  it("asks a role's later IAM writes after the sweep once the scope read a role creation", async () => {
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    const calls = estate({ rows: ["CreateRole", "PutRolePolicy"] });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    const sample = calls.indexOf("false");
    for (const name of ROLE_HISTORY_NAMES) expect(calls.indexOf(name), name).toBeGreaterThan(sample);
    expect(calls).not.toContain("AssumeRoleWithWebIdentity");
    const put = namesOf(r, "identity").find((n) => n.name === "PutRolePolicy");
    expect(put).toEqual({ name: "PutRolePolicy", pages: 1, rows: 1, exhausted: true });
    expect(r.receipt.status).toBe("OK");
    expect(
      eventNeedVouched(
        "ev:identity",
        r.families.map((f) => f.coverage),
      ),
    ).toBe(true);
  });

  it("asks the web-identity sign-ins once the scope read a secret value, or in the global region for readers elsewhere", async () => {
    const reader = makeCtx({ region: "eu-west-1" });
    let calls = estate({ rows: ["GetSecretValue"] });
    await collectCloudTrailEvents(reader.ctx, { clients: offlineClients() }, reader.sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    expect(calls.indexOf("AssumeRoleWithWebIdentity")).toBeGreaterThan(calls.indexOf("false"));
    for (const name of ROLE_HISTORY_NAMES) expect(calls).not.toContain(name);

    ct.reset();
    const regional = makeCtx({ region: "eu-west-1" });
    calls = estate({});
    await collectCloudTrailEvents(regional.ctx, { clients: offlineClients() }, regional.sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
      secret_readers_elsewhere: true,
    });
    expect(calls).not.toContain("AssumeRoleWithWebIdentity");

    ct.reset();
    const global = makeCtx({ region: GLOBAL_REGION });
    calls = estate({});
    await collectCloudTrailEvents(global.ctx, { clients: offlineClients() }, global.sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
      secret_readers_elsewhere: true,
    });
    expect(calls).toContain("AssumeRoleWithWebIdentity");
  });

  it("says a role's history was not read when the scope's seconds ran out before it, and never takes a sweep name's time", async () => {
    const clock = new FakeClock();
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION, clock });
    const calls = estate({ rows: ["CreateRole"], sampleCostMs: 5_000, clock });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    for (const name of ROLE_HISTORY_NAMES) expect(calls, name).not.toContain(name);
    const identity = namesOf(r, "identity");
    expect(identity.find((n) => n.name === "CreateRole")).toMatchObject({ rows: 1, exhausted: true });
    for (const name of ROLE_HISTORY_NAMES)
      expect(identity.find((n) => n.name === name)).toEqual({
        name,
        pages: 0,
        rows: 0,
        exhausted: false,
        stop: "SecondsBudget",
      });
    // Every named sweep family outside identity still drained: the context names waited for the time the sweep left.
    for (const f of r.families.filter((x) => x.family !== "identity" && x.family !== "write_sample"))
      expect(f, f.family).toMatchObject({ exhausted: true });
    expect(r.families.find((f) => f.family === "identity")).toMatchObject({ exhausted: false, stop: "SecondsBudget" });
    expect(
      eventNeedVouched(
        "ev:identity",
        r.families.map((f) => f.coverage),
      ),
    ).toBe(false);
    expect(r.receipt.status).toBe("PARTIAL");
  });
});
