import { CloudTrailClient, LookupEventsCommand, type LookupEventsCommandInput } from "@aws-sdk/client-cloudtrail";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EVENT_FAMILIES, LOOKUP_FAMILY_ORDER } from "../../model/event.js";
import { EvidenceSource } from "../../model/evidence.js";
import { GLOBAL_REGION } from "../../model/primitives.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { ProxyTunnelError } from "../../net/http.js";
import { STATIC_REGIONS } from "../../run/scope.js";
import type { PrevRunFootprint } from "../controls.js";
import { ReceiptBuilder } from "../receipt.js";
import { assumeRoleLookupRow, lookupRow, PREV_FINISHED, PREV_STARTED } from "./__fixtures__/assume-role-event.js";
import type { FakeClock } from "./__fixtures__/clock.js";
import {
  ACCOUNT,
  accessDenied,
  HOME_REGION,
  HUB_ACCOUNT,
  HUB_ROLE_ARN,
  HUB_SESSION_NAME,
  makeCtx,
  offlineClients,
  PREV_RUN_ID,
  SPOKE_ROLE_ARN,
  throttled,
} from "./__fixtures__/context.js";
import {
  collectCloudTrailEvents,
  eventWindow,
  LOOKUP_PAGE_SIZE,
  lookupPages,
  ROLE_HISTORY_NAMES,
  WORKLOAD_MINT_NAMES,
} from "./cloudtrail-events.js";

const ct = mockClient(CloudTrailClient);
const NOW = "2026-09-08T06:00:00.000Z";
const T = (h: string) => `2026-09-08T${h}:00.000Z`;
type Row = ReturnType<typeof lookupRow>;

function attr(input: LookupEventsCommandInput): { key?: string; value?: string } {
  const a = input.LookupAttributes?.[0];
  return { key: a?.AttributeKey, value: a?.AttributeValue };
}

// Answers by lookup attribute; a table value may be a function of the NextToken for multi-page queries.
type Answer = Row[] | ((token: string | undefined) => { Events: Row[]; NextToken?: string });
function table(answers: Record<string, Answer>, clock?: FakeClock, advanceMs = 0) {
  const calls: LookupEventsCommandInput[] = [];
  ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
    calls.push(input);
    if (clock && advanceMs > 0) clock.advance(advanceMs);
    const { key, value } = attr(input);
    const a = answers[`${key}=${value}`];
    if (a === undefined) return { Events: [] };
    return typeof a === "function" ? a(input.NextToken) : { Events: a };
  });
  return calls;
}

const stopLogging = lookupRow("aaaaaaaa-0000-4000-8000-000000000001", "StopLogging", T("05:10"), {
  eventSource: "cloudtrail.amazonaws.com",
});
const createUser = lookupRow("aaaaaaaa-0000-4000-8000-000000000002", "CreateUser", T("05:20"));
const putPolicy = lookupRow("aaaaaaaa-0000-4000-8000-000000000003", "PutBucketPolicy", T("05:30"), {
  eventSource: "s3.amazonaws.com",
});

describe("eventWindow", () => {
  it("is 25 h ending now−15 min, widened by a carry-over and clamped to 90 days", () => {
    expect(eventWindow(NOW)).toEqual({ from: "2026-09-07T04:45:00.000Z", to: "2026-09-08T05:45:00.000Z" });
    expect(eventWindow(NOW, "2026-09-06T04:45:00.000Z").from).toBe("2026-09-06T04:45:00.000Z");
    expect(eventWindow(NOW, "2026-09-07T20:00:00.000Z").from).toBe("2026-09-07T04:45:00.000Z");
    expect(eventWindow(NOW, "2025-01-01T00:00:00.000Z").from).toBe("2026-06-10T06:00:00.000Z");
  });
});

describe("cloudtrail-events collector", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  it("refuses the global scope", async () => {
    const { ctx, sink } = makeCtx();
    await expect(
      collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, { lookup_seconds_per_scope: 120 }),
    ).rejects.toThrow(/per region/);
  });

  it("reads the principal names, then every family tamper-first, dedupes by eventID, and proves zeroes with empty pages", async () => {
    const calls = table({
      "EventName=StopLogging": [stopLogging],
      "EventName=CreateUser": [createUser],
      "ReadOnly=false": [createUser, putPolicy],
    });
    const { ctx, sink, pages } = makeCtx({ region: GLOBAL_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "cloudtrail-events",
      region: GLOBAL_REGION,
      status: "OK",
      next_token_exhausted: true,
      errors: [],
    });
    expect(r.receipt.reached_from).toBeUndefined();
    expect(r.window).toEqual(eventWindow(NOW));
    expect(r.unique_events).toBe(3);
    expect(r.write_count_25h).toBe(2);
    expect(r.families.map((f) => f.family)).toEqual([...LOOKUP_FAMILY_ORDER]);
    for (const f of r.families) expect(f).toMatchObject({ started: true, exhausted: true });
    expect(r.families.find((f) => f.family === "tamper")).toMatchObject({
      queries: EVENT_FAMILIES.tamper.length,
      events: 1,
    });
    expect(r.families.find((f) => f.family === "write_sample")).toMatchObject({ queries: 1, events: 1 });

    // The role-history and workload sign-in names are context reads: this scope read no role creation or secret value.
    const notAsked = ROLE_HISTORY_NAMES.length + WORKLOAD_MINT_NAMES.length;
    const totalQueries = new Set(LOOKUP_FAMILY_ORDER.flatMap((f) => EVENT_FAMILIES[f])).size + 1 - notAsked;
    expect(calls).toHaveLength(totalQueries);
    // The principal-creation read comes first, then the identity listings, then tamper.
    const recon = EVENT_FAMILIES.iam_recon.length;
    expect(calls.slice(0, 3 + recon).map((c) => attr(c))).toEqual([
      { key: "EventName", value: "CreateUser" },
      { key: "EventName", value: "CreateRole" },
      ...EVENT_FAMILIES.iam_recon.map((value) => ({ key: "EventName", value })),
      { key: "EventName", value: "StopLogging" },
    ]);
    expect(attr(calls.at(-1) ?? {})).toEqual({ key: "ReadOnly", value: "false" });
    expect(calls[0]).toMatchObject({
      MaxResults: LOOKUP_PAGE_SIZE,
      StartTime: new Date(r.window.from),
      EndTime: new Date(r.window.to),
    });

    expect(pages).toHaveLength(totalQueries);
    expect(r.receipt.pages).toBe(totalQueries);
    expect(r.receipt.items).toBe(3);
    for (const p of pages) {
      expect(EvidenceSource.parse(p.source)).toEqual(p.source);
      expect(p.source.request).toMatchObject({
        LookupKey: expect.any(String),
        MaxResults: LOOKUP_PAGE_SIZE,
        Family: expect.any(String),
      });
    }
    expect(pages.map((p) => p.source.page)).toEqual(pages.map((_, i) => i + 1));
    const writePage = pages.at(-1)?.body as { Events: unknown[]; Deduped: number };
    expect(writePage.Events).toHaveLength(1);
    expect(writePage.Deduped).toBe(1);
    const createPage = pages.find((p) => p.source.request.LookupValue === "CreateUser")?.body as {
      Events: { EventId: string; CloudTrailEvent: { eventName: string } }[];
    };
    expect(createPage.Events[0]).toMatchObject({
      EventId: createUser.EventId,
      ReadOnly: false,
      CloudTrailEvent: { eventName: "CreateUser" },
    });
  });

  it("reads a busy event name on past its page budget while the scope's seconds last: PARTIAL(PaginationIncomplete) with reached_from at the oldest fetched", async () => {
    // One StopLogging a second, newest first, more than the scope's seconds read.
    const newest = Date.parse("2026-09-08T05:40:00.000Z");
    const page = (token: string | undefined) => {
      const n = token === undefined ? 0 : Number(token);
      const events = Array.from({ length: LOOKUP_PAGE_SIZE }, (_, i) =>
        lookupRow(
          `bbbbbbbb-0000-4000-8000-${String(n * 100 + i).padStart(12, "0")}`,
          "StopLogging",
          new Date(newest - (n * LOOKUP_PAGE_SIZE + i) * 1000).toISOString(),
        ),
      );
      return { Events: events, NextToken: String(n + 1) };
    };
    table({ "EventName=StopLogging": page });
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
      pages_per_event_name: 2,
    });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete", next_token_exhausted: false });
    const tamper = r.families.find((f) => f.family === "tamper");
    const name = tamper?.coverage.names.find((n) => n.name === "StopLogging");
    expect(name).toMatchObject({ exhausted: false, stop: "PageBudget" });
    expect(name?.pages).toBeGreaterThan(2);
    expect(tamper).toMatchObject({
      pages: (name?.pages ?? 0) + EVENT_FAMILIES.tamper.length - 1,
      exhausted: false,
      stop: "PageBudget",
    });
    expect(r.families.find((f) => f.family === "identity")).toMatchObject({ started: true, exhausted: true });
    expect(r.reached_from).toBe(new Date(newest - ((name?.rows ?? 0) - 1) * 1000).toISOString());
    expect(r.unique_events).toBe(name?.rows);
  });

  // This test's subject changed: the seconds budget is split into reserved slices, so a seconds halt in tamper ends
  // tamper's slice only.
  it("spends tamper's slice tamper-first; a seconds halt there ends only that slice, with reached_from at the window end", async () => {
    const { ctx, sink, clock } = makeCtx({ region: GLOBAL_REGION });
    table({ "EventName=StopLogging": [stopLogging] }, clock, 20_000);
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted", next_token_exhausted: false });
    expect(r.families[0]).toMatchObject({
      family: "tamper",
      started: true,
      queries: 2,
      exhausted: false,
      stop: "SecondsBudget",
    });
    // Every slice after it starts on its own deadline: each reads at least its first name.
    for (const family of ["alert_cut", "ember_probe", "exposure", "identity"] as const) {
      expect(
        r.families.find((f) => f.family === family),
        family,
      ).toMatchObject({ started: true });
    }
    expect(r.reached_from).toBe(r.window.to);
    expect(r.unique_events).toBe(1);
  });

  it("retries an initial busy proxy in each Region and identifies exhausted reads", async () => {
    const regions = STATIC_REGIONS.slice(0, 17);
    const busy = new ProxyTunnelError("ProxyDenied", "proxy busy", 503, { refusal: "EGRESS_BUSY" });
    const seen = new Set<string>();
    ct.on(LookupEventsCommand).callsFake(async (_input, client) => {
      const region = await client().config.region();
      if (region === regions[0]) throw busy;
      if (!seen.has(region)) {
        seen.add(region);
        throw busy;
      }
      return { Events: [] };
    });
    const clients = offlineClients();
    const answers = await Promise.all(
      regions.map(async (region) => {
        const { ctx } = makeCtx({ region });
        const receipt = new ReceiptBuilder("cloudtrail-events", { account: ACCOUNT, region }, ctx.clock);
        const outcome = await lookupPages(
          ctx,
          receipt,
          { clients },
          {
            account: ACCOUNT,
            region,
            key: "EventName",
            value: "StopLogging",
            start: new Date(T("04:00")),
            end: new Date(T("05:00")),
          },
        );
        return { outcome, receipt: receipt.finish() };
      }),
    );
    expect(seen.size).toBe(16);
    expect(answers.slice(1).every(({ outcome }) => outcome.pages === 1 && outcome.exhausted)).toBe(true);
    expect(answers[0]?.outcome).toMatchObject({ pages: 0, exhausted: false, code: "EGRESS_BUSY" });
    expect(answers[0]?.receipt).toMatchObject({
      region: regions[0],
      errors: [{ api: "cloudtrail:LookupEvents", code: "EGRESS_BUSY", count: 3 }],
    });
  });

  it("throttling on one name is retried, then PARTIAL(Throttled); the other names still run", async () => {
    table({ "EventName=CreateUser": [createUser] });
    ct.on(LookupEventsCommand, {
      LookupAttributes: [{ AttributeKey: "EventName", AttributeValue: "StopLogging" }],
    }).rejects(throttled());
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    // The phase-1 families only: the rate assertion below counts the clean names read after the throttles.
    const families = LOOKUP_FAMILY_ORDER.filter(
      (f) => !["alert_cut", "exposure", "ember_probe", "alarm_path"].includes(f),
    );
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 900,
      now: NOW,
      families,
    });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "Throttled", next_token_exhausted: false });
    expect(r.receipt.errors).toEqual([{ api: "cloudtrail:LookupEvents", code: "ThrottlingException", count: 3 }]);
    expect(r.families.find((f) => f.family === "tamper")).toMatchObject({
      exhausted: false,
      stop: "Throttled",
      queries: EVENT_FAMILIES.tamper.length,
    });
    expect(r.families.find((f) => f.family === "identity")).toMatchObject({ exhausted: true, events: 1 });
    // Three throttles halve 2 rps down to the 0.25 floor; the clean names that follow earn some of it back.
    const rate = ctx.limiters.bucket(`cloudtrail:lookup/${ACCOUNT}/${GLOBAL_REGION}`).currentRate;
    expect(rate).toBeGreaterThan(0.25);
    expect(rate).toBeLessThan(1);
  });

  it("retries event history on the next scan after a busy proxy", async () => {
    const read = () => {
      const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
      return collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
        lookup_seconds_per_scope: 120,
        now: NOW,
      });
    };
    ct.on(LookupEventsCommand).rejects(
      new ProxyTunnelError("ProxyDenied", "CONNECT: 503", 503, { refusal: "EGRESS_BUSY" }),
    );
    expect((await read()).receipt.errors).toContainEqual(expect.objectContaining({ code: "EGRESS_BUSY" }));
    table({});
    expect((await read()).receipt.status).toBe("OK");
  });

  it("a denied LookupEvents before any page is FAILED(AccessDenied) and halts every family", async () => {
    ct.on(LookupEventsCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ region: GLOBAL_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      api_calls: 1,
      expected_actions_denied: ["cloudtrail:LookupEvents"],
    });
    expect(r.families.every((f) => f.stop === "AccessDenied")).toBe(true);
    expect(pages).toHaveLength(0);
  });

  it("a LookupEvents the estate's SCP refuses is FAILED(AccessDenied) with no action asked for", async () => {
    ct.on(LookupEventsCommand).rejects(
      accessDenied(
        "AccessDeniedException",
        "with an explicit deny in a service control policy for cloudtrail:LookupEvents",
      ),
    );
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      expected_actions_denied: [],
      errors: [expect.objectContaining({ api: "cloudtrail:LookupEvents", cause: "ScpDeny" })],
    });
  });

  it("a malformed CloudTrailEvent is counted and makes the scope PARTIAL(FieldPolicy)", async () => {
    table({ "EventName=StopLogging": [{ ...stopLogging, CloudTrailEvent: "{broken" }] });
    const { ctx, sink, pages } = makeCtx({ region: GLOBAL_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
    });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "FieldPolicy", next_token_exhausted: true });
    expect(r.receipt.errors).toEqual([{ api: "cloudtrail:LookupEvents", code: "MalformedEvent", count: 1 }]);
    const tamperPage = pages.find((p) => p.source.request.LookupValue === "StopLogging");
    const body = tamperPage?.body as { Events: { CloudTrailEvent: unknown }[] };
    expect(body.Events[0]?.CloudTrailEvent).toBeNull();
  });

  describe("controls", () => {
    const prev: PrevRunFootprint = {
      run_id: PREV_RUN_ID,
      started: PREV_STARTED,
      finished: PREV_FINISHED,
      hub_account: HUB_ACCOUNT,
      hub_role_arn: HUB_ROLE_ARN,
      hub_session_name: HUB_SESSION_NAME,
      sts_region: HOME_REGION,
      home_region: HOME_REGION,
      spokes_assumed: [ACCOUNT],
      iam_read: true,
    };

    it("C1 passes on the recorded AssumeRole outside the family budget; a page carrying it is scrubbed", async () => {
      const calls = table({
        [`ResourceName=${SPOKE_ROLE_ARN}`]: [assumeRoleLookupRow()],
        "ReadOnly=false": [assumeRoleLookupRow()],
      });
      const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
      const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
        lookup_seconds_per_scope: 120,
        now: NOW,
        families: ["write_sample"],
        controls: {
          c1: {
            account: ACCOUNT,
            spoke_role_arn: SPOKE_ROLE_ARN,
            sts_region: HOME_REGION,
            prev,
            now: Date.parse(NOW),
          },
        },
      });
      expect(r.controls).toEqual([expect.objectContaining({ control_id: "C1", status: "PASS" })]);
      expect(r.receipt).toMatchObject({ status: "OK", controls: r.controls });
      expect(attr(calls[0] ?? {})).toEqual({ key: "ResourceName", value: SPOKE_ROLE_ARN });
      expect(calls[0]?.StartTime?.toISOString()).toBe("2026-09-07T05:45:00.000Z");
      // Control lookups are coverage, not evidence: only the family page reaches the sink.
      expect(pages).toHaveLength(1);
      expect(JSON.stringify(pages)).not.toContain("IQoJb3JpZ2luX2Vj");
      expect(JSON.stringify(pages)).toContain("ASIAEXAMPLE000000002");
    });

    it("C2 FAIL makes the global scope SUSPECT_ZERO(ControlFailed); C1b FAIL is PARTIAL(WriteStreamQuiet)", async () => {
      // Another caller's IAM read in the window: not the previous run's, so the control fails.
      const othersRead = lookupRow(
        "cccccccc-0000-4000-8000-000000000002",
        "GetAccountAuthorizationDetails",
        T("05:00"),
      );
      table({ "EventName=GetAccountAuthorizationDetails": [othersRead], "ReadOnly=false": [createUser] });
      const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
      const suspect = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
        lookup_seconds_per_scope: 120,
        now: NOW,
        families: ["write_sample"],
        controls: { c2: { account: ACCOUNT, is_hub: false, prev, spoke_role_arn: SPOKE_ROLE_ARN } },
      });
      expect(suspect.receipt).toMatchObject({ status: "SUSPECT_ZERO", reason: "ControlFailed" });
      expect(suspect.controls[0]).toMatchObject({
        control_id: "C2",
        status: "FAIL",
        observed: { matched: 0, events: 1 },
      });

      const quiet = await collectCloudTrailEvents(
        makeCtx({ region: GLOBAL_REGION }).ctx,
        { clients: offlineClients() },
        sink,
        {
          lookup_seconds_per_scope: 120,
          now: NOW,
          families: ["write_sample"],
          controls: { c1b: { median_daily: 100 } },
        },
      );
      expect(quiet.write_count_25h).toBe(1);
      expect(quiet.controls[0]).toMatchObject({ control_id: "C1b", status: "FAIL", expected: { min_write_count: 20 } });
      expect(quiet.receipt).toMatchObject({
        status: "PARTIAL",
        reason: "WriteStreamQuiet",
        next_token_exhausted: true,
      });
    });

    it("C1b is NA, and the receipt stays OK, where the scope's own baseline is idle or still warming", async () => {
      table({ "ReadOnly=false": [] });
      const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
      const idle = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
        lookup_seconds_per_scope: 120,
        now: NOW,
        families: ["write_sample"],
        controls: { c1b: { median_daily: 4, warm_days: 30 } },
      });
      expect(idle.write_count_25h).toBe(0);
      expect(idle.controls[0]).toMatchObject({
        control_id: "C1b",
        status: "NA",
        observed: { reason: "baseline_idle", median_daily: 4 },
      });
      expect(idle.receipt).toMatchObject({ status: "OK", next_token_exhausted: true });

      const warming = await collectCloudTrailEvents(
        makeCtx({ region: GLOBAL_REGION }).ctx,
        { clients: offlineClients() },
        sink,
        {
          lookup_seconds_per_scope: 120,
          now: NOW,
          families: ["write_sample"],
          controls: { c1b: { median_daily: null, warm_days: 3 } },
        },
      );
      expect(warming.controls[0]).toMatchObject({
        control_id: "C1b",
        status: "NA",
        observed: { reason: "warming", warm_days: 3 },
      });
      expect(warming.receipt.status).toBe("OK");
    });

    it("C2 passes when the previous session's GetAccountAuthorizationDetails is visible, stopping at the witness", async () => {
      const gaad = lookupRow("cccccccc-0000-4000-8000-000000000001", "GetAccountAuthorizationDetails", T("05:00"), {
        userIdentity: {
          type: "AssumedRole",
          principalId: `AROAEXAMPLESPOKE0000:wardensec-${PREV_RUN_ID}`,
          accountId: ACCOUNT,
          sessionContext: { sessionIssuer: { type: "Role", arn: SPOKE_ROLE_ARN, accountId: ACCOUNT } },
        },
      });
      const calls = table({
        "EventName=GetAccountAuthorizationDetails": (token) =>
          token === undefined ? { Events: [gaad], NextToken: "more" } : { Events: [createUser] },
      });
      const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
      const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
        lookup_seconds_per_scope: 120,
        now: NOW,
        families: [],
        controls: { c2: { account: ACCOUNT, is_hub: false, prev, spoke_role_arn: SPOKE_ROLE_ARN } },
      });
      expect(r.receipt.status).toBe("OK");
      expect(r.controls[0]).toMatchObject({ control_id: "C2", status: "PASS", observed: { matched: 1, pages: 1 } });
      expect(calls).toHaveLength(1);
    });

    it("C2 crowded by other callers' calls leaves the global scope PARTIAL(FootprintUnverified), not SUSPECT_ZERO", async () => {
      const crowd = (token: string | undefined) => {
        const page = Number(token ?? "0");
        const rows = Array.from({ length: 50 }, (_, i) =>
          lookupRow(
            `dddddddd-0000-4000-8000-${String(page * 50 + i).padStart(12, "0")}`,
            "GetAccountAuthorizationDetails",
            T("05:00"),
          ),
        );
        return { Events: rows, NextToken: String(page + 1) };
      };
      table({ "EventName=GetAccountAuthorizationDetails": crowd });
      const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
      const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
        lookup_seconds_per_scope: 120,
        now: NOW,
        families: [],
        controls: { c2: { account: ACCOUNT, is_hub: false, prev, spoke_role_arn: SPOKE_ROLE_ARN } },
      });
      expect(r.controls[0]).toMatchObject({
        control_id: "C2",
        status: "NA",
        observed: { reason: "crowded", calls: 500, callers: 1 },
      });
      expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "FootprintUnverified" });
    });
  });
});
