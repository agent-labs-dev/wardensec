import { createHash } from "node:crypto";
import { CloudTrailClient, LookupEventsCommand, type LookupEventsCommandInput } from "@aws-sdk/client-cloudtrail";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { eventNeedVouched } from "../../model/event.js";
import type { KeyedHash } from "../../model/primitives.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { eventReadSignals } from "../../rules/core/V-025.js";
import { ORG_TRAIL_MAX_PAGES } from "../controls.js";
import { lookupRow } from "./__fixtures__/assume-role-event.js";
import { FakeClock } from "./__fixtures__/clock.js";
import { ACCOUNT, HOME_REGION, makeCtx, offlineClients } from "./__fixtures__/context.js";
import { collectCloudTrailEvents, DEFAULT_PAGES_PER_EVENT_NAME, LOOKUP_PAGE_SIZE } from "./cloudtrail-events.js";

// flood and the org trail control (threats O6 and I7). A name stopped at its page cap is flooded: the finding names the
// top name and the top principal (as the run's keyed hash, never its text). A flood of no-op UpdateTrail calls on a
// throwaway trail spends the tamper slice and the UpdateTrail cap, and still cannot hide a change to the organisation
// trail, which a control reads by ARN outside every budget.

const ct = mockClient(CloudTrailClient);
const NOW = "2026-09-08T06:00:00.000Z";
const FLOODER = `arn:aws:iam::${ACCOUNT}:user/flooder`;
const ORG_TRAIL = `arn:aws:cloudtrail:${HOME_REGION}:${ACCOUNT}:trail/org-trail`;
const keyed = (v: string): KeyedHash => createHash("md5").update(`k:${v}`).digest("hex");

function attr(input: LookupEventsCommandInput): { key?: string; value?: string } {
  const a = input.LookupAttributes?.[0];
  return { key: a?.AttributeKey, value: a?.AttributeValue };
}

// A flooded name answers full pages forever, each call costing `costMs`; every row is the flooder's.
function floodPage(name: string, token: string | undefined, prefix: string) {
  const n = Number(token ?? "0");
  const Events = Array.from({ length: LOOKUP_PAGE_SIZE }, (_, i) =>
    lookupRow(`${prefix}-0000-4000-8000-${String(n * 100 + i).padStart(12, "0")}`, name, "2026-09-08T05:30:00.000Z", {
      userIdentity: { type: "IAMUser", accountId: ACCOUNT, arn: FLOODER },
    }),
  );
  return { Events, NextToken: String(n + 1) };
}

const orgTrailChange = lookupRow("cccccccc-0000-4000-8000-000000000001", "UpdateTrail", "2026-09-08T05:00:00.000Z", {
  eventSource: "cloudtrail.amazonaws.com",
  requestParameters: { name: ORG_TRAIL },
});

describe("cloudtrail-events flood", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  it("a name at its page cap is flooded, with the top name and the keyed top principal", async () => {
    ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
      const { key, value } = attr(input);
      if (key === "EventName" && value === "UpdateTrail") return floodPage("UpdateTrail", input.NextToken, "dddddddd");
      if (key === "EventName" && value === "CreateUser") return floodPage("CreateUser", input.NextToken, "eeeeeeee");
      return { Events: [] };
    });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients(), keyed }, sink, {
      lookup_seconds_per_scope: 900,
      now: NOW,
    });
    const rows = DEFAULT_PAGES_PER_EVENT_NAME * LOOKUP_PAGE_SIZE;
    expect(r.pressure.flooded).toEqual([
      {
        subject: "tamper",
        names: 1,
        top_name: "UpdateTrail",
        top_name_rows: rows,
        top_principal_h: keyed(FLOODER),
        top_principal_rows: rows,
      },
      {
        subject: "identity",
        names: 1,
        top_name: "CreateUser",
        top_name_rows: rows,
        top_principal_h: keyed(FLOODER),
        top_principal_rows: rows,
      },
    ]);
    // Only the flooded names are unvouched; the rest of tamper still vouches.
    const coverage = r.families.map((f) => f.coverage);
    expect(eventNeedVouched("ev:tamper/UpdateTrail", coverage)).toBe(false);
    expect(eventNeedVouched("ev:tamper/StopLogging", coverage)).toBe(true);
    const signals = eventReadSignals(ACCOUNT, HOME_REGION, r.pressure);
    expect(signals.map((s) => [s.code, s.subject])).toEqual([
      ["EVENT_READ_FLOODED", "tamper"],
      ["EVENT_READ_FLOODED", "identity"],
    ]);
    expect(signals[0]?.facts).toEqual({
      names_flooded: 1,
      top_name: "UpdateTrail",
      top_name_rows: rows,
      top_principal_h: keyed(FLOODER),
      top_principal_rows: rows,
    });
    // The principal's own text never leaves the collector in a signal.
    expect(JSON.stringify(signals)).not.toContain("flooder");
    expect(r.pressure.starved).toBeUndefined();
  });

  it("without the run's hasher the principal is counted, never named", async () => {
    ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
      const { key, value } = attr(input);
      if (key === "EventName" && value === "UpdateTrail") return floodPage("UpdateTrail", input.NextToken, "dddddddd");
      return { Events: [] };
    });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    expect(r.pressure.flooded[0]).not.toHaveProperty("top_principal_h");
    expect(r.pressure.flooded[0]?.top_principal_rows).toBe(DEFAULT_PAGES_PER_EVENT_NAME * LOOKUP_PAGE_SIZE);
  });

  it("an UpdateTrail flood that spends the tamper slice cannot hide a change to the organization trail", async () => {
    // Every flooded call costs eight seconds: the UpdateTrail cap and the 30 s tamper slice are both spent.
    const clock = new FakeClock();
    const calls: { key?: string; value?: string }[] = [];
    ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
      const a = attr(input);
      calls.push(a);
      if (a.key === "ResourceName" && a.value === ORG_TRAIL) return { Events: [orgTrailChange] };
      if (a.key === "EventName" && a.value === "UpdateTrail") {
        clock.advance(8_000);
        return floodPage("UpdateTrail", input.NextToken, "dddddddd");
      }
      return { Events: [] };
    });
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION, clock });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients(), keyed }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
      controls: { org_trail_arns: [ORG_TRAIL, `arn:aws:cloudtrail:${HOME_REGION}:210987654321:trail/elsewhere`] },
    });
    // Asked first, by ARN, only for the trail this scope owns.
    expect(calls[0]).toEqual({ key: "ResourceName", value: ORG_TRAIL });
    expect(calls.filter((c) => c.key === "ResourceName")).toHaveLength(1);
    // The flood did its work on the family read: UpdateTrail did not drain.
    const tamper = r.families.find((f) => f.family === "tamper");
    expect(tamper?.coverage.names.find((n) => n.name === "UpdateTrail")?.exhausted).toBe(false);
    expect(r.org_trail).toEqual([
      { trail_arn: ORG_TRAIL, pages: 1, rows: 1, exhausted: true, names: { UpdateTrail: 1 } },
    ]);
    // The change is evidence: emitted as a tamper page under the control.
    const control = pages.filter((p) => p.source.request.Control === "org_trail");
    expect(control).toHaveLength(1);
    expect(control[0]?.source.request).toMatchObject({ Family: "tamper", LookupKey: "ResourceName" });
    expect(JSON.stringify(control[0]?.body)).toContain("cccccccc-0000-4000-8000-000000000001");
    expect(CollectorReceipt.safeParse(r.receipt).success).toBe(true);
  });

  it("the org trail control at its own page cap is a high flood of its own", async () => {
    ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
      const { key, value } = attr(input);
      if (key === "ResourceName" && value === ORG_TRAIL) return floodPage("UpdateTrail", input.NextToken, "ffffffff");
      return { Events: [] };
    });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients(), keyed }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
      controls: { org_trail_arns: [ORG_TRAIL] },
    });
    expect(r.org_trail[0]).toMatchObject({ exhausted: false, stop: "PageBudget", pages: ORG_TRAIL_MAX_PAGES });
    expect(r.pressure.flooded[0]).toMatchObject({ subject: "org_trail", top_principal_h: keyed(FLOODER) });
    expect(r.pressure.flooded[0]).not.toHaveProperty("top_name");
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete", next_token_exhausted: false });
  });
});
