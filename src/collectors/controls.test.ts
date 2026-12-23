import { describe, expect, it } from "vitest";
import { GLOBAL_REGION } from "../model/primitives.js";
import type { CollectorReceipt } from "../model/receipt.js";
import {
  ASSUME_ROLE_EVENT_ID,
  assumeRoleEvent,
  PREV_FINISHED,
  PREV_STARTED,
  spokeSideAssumeRoleEvent,
} from "./aws/__fixtures__/assume-role-event.js";
import {
  ACCOUNT,
  HOME_REGION,
  HUB_ACCOUNT,
  HUB_ROLE_ARN,
  HUB_SESSION_NAME,
  PREV_RUN_ID,
  SPOKE_ROLE_ARN,
} from "./aws/__fixtures__/context.js";
import {
  type LookedUpEvent,
  type LookupFn,
  type LookupQuery,
  scrubTrailEvent,
  type TrailEvent,
} from "./aws/trail-event.js";
import {
  applyC8,
  C1_MAX_PAGES,
  C1_WINDOW_SLACK_MS,
  C1B_MIN_EXPECTED,
  C1B_MIN_WARM_DAYS,
  C2_CROWDED,
  type C9Copy,
  evalC1b,
  evalC3,
  evalC5,
  evalC6,
  evalC8,
  evalC9,
  footprintWindow,
  matchesFootprint,
  ORG_TRAIL_MAX_PAGES,
  orgTrailsInScope,
  type PrevRunFootprint,
  runC1,
  runC1h,
  runC2,
  runOrgTrailControl,
  settleC9Homes,
} from "./controls.js";

// A clock a minute after the previous run finished: inside the 90-day lookup horizon, so the controls evaluate
// rather than answering NA.
const NOW = Date.parse(PREV_FINISHED) + 60_000;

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

function looked(detail: TrailEvent): LookedUpEvent {
  const s = scrubTrailEvent(detail);
  return {
    EventId: detail.eventID,
    EventName: detail.eventName,
    EventTime: detail.eventTime,
    Resources: [],
    CloudTrailEvent: s.event,
    scrubbed: s.scrubbed,
  };
}

// A lookup that answers from a table keyed on "<key>=<value>" and records every query.
function fakeLookup(table: Record<string, LookedUpEvent[]>, stop?: "AccessDenied" | "Throttled") {
  const queries: LookupQuery[] = [];
  const lookup: LookupFn = (q) => {
    queries.push(q);
    if (stop !== undefined) return Promise.resolve({ events: [], pages: 0, exhausted: false, stop, code: stop });
    return Promise.resolve({ events: table[`${q.key}=${q.value}`] ?? [], pages: 1, exhausted: true });
  };
  return { lookup, queries };
}

const hubEvent = (name: string, id: string): TrailEvent =>
  assumeRoleEvent({ eventName: name, eventID: id, eventSource: "logs.amazonaws.com", requestParameters: {} });

describe("C1 (spoke AssumeRole footprint)", () => {
  it("passes on a recorded readOnly:true AssumeRole carrying the previous run's identity", async () => {
    const { lookup, queries } = fakeLookup({ [`ResourceName=${SPOKE_ROLE_ARN}`]: [looked(assumeRoleEvent())] });
    const r = await runC1(lookup, {
      account: ACCOUNT,
      spoke_role_arn: SPOKE_ROLE_ARN,
      sts_region: HOME_REGION,
      prev,
      now: NOW,
    });
    expect(r).toMatchObject({ control_id: "C1", status: "PASS", scope: { account: ACCOUNT, region: HOME_REGION } });
    expect(r.observed).toMatchObject({ matched: 1, events: 1 });
    const q = queries[0];
    expect(q).toMatchObject({
      key: "ResourceName",
      value: SPOKE_ROLE_ARN,
      maxPages: C1_MAX_PAGES,
      exemptFromDeadline: true,
    });
    expect(q?.start.toISOString()).toBe(new Date(Date.parse(PREV_STARTED) - C1_WINDOW_SLACK_MS).toISOString());
    expect(q?.end.toISOString()).toBe(new Date(Date.parse(PREV_FINISHED) + C1_WINDOW_SLACK_MS).toISOString());
    expect(assumeRoleEvent().readOnly).toBe(true);
  });

  it("fails when the session name, source identity, issuer or user agent do not match", async () => {
    const cases: Partial<TrailEvent>[] = [
      { requestParameters: { ...assumeRoleEvent().requestParameters, roleSessionName: "wardensec-other" } },
      { requestParameters: { ...assumeRoleEvent().requestParameters, sourceIdentity: "wardensec-run-other" } },
      { userAgent: "aws-cli/2.17.0" },
      {
        userIdentity: {
          ...assumeRoleEvent().userIdentity,
          sessionContext: { sessionIssuer: { arn: "arn:aws:iam::210987654321:role/Other" } },
        },
      },
      { eventName: "GetCallerIdentity" },
    ];
    for (const c of cases) {
      const { lookup } = fakeLookup({ [`ResourceName=${SPOKE_ROLE_ARN}`]: [looked(assumeRoleEvent(c))] });
      const r = await runC1(lookup, {
        account: ACCOUNT,
        spoke_role_arn: SPOKE_ROLE_ARN,
        sts_region: HOME_REGION,
        prev,
        now: NOW,
      });
      expect(r.status).toBe("FAIL");
    }
    expect(matchesFootprint(assumeRoleEvent(), { sessionIssuerArn: HUB_ROLE_ARN })).toBe(true);
  });

  // The estate case: the trusting account's copy of the call, which carries no session context at all. It must
  // PASS, and the same event with a different session name must not — that is what proves the hub-account and
  // session-name pins replaced the issuer ARN rather than merely dropping it.
  it("passes on the spoke-side copy of the same call, and only for the previous run's session", async () => {
    const base = { account: ACCOUNT, spoke_role_arn: SPOKE_ROLE_ARN, sts_region: HOME_REGION, prev, now: NOW };
    const good = fakeLookup({ [`ResourceName=${SPOKE_ROLE_ARN}`]: [looked(spokeSideAssumeRoleEvent())] });
    expect((await runC1(good.lookup, base)).status).toBe("PASS");

    const otherSession = fakeLookup({
      [`ResourceName=${SPOKE_ROLE_ARN}`]: [
        looked(
          spokeSideAssumeRoleEvent({
            userIdentity: {
              type: "AWSAccount",
              principalId: "AROAEXAMPLEHUB000000:wardensec-someone-else",
              accountId: HUB_ACCOUNT,
            },
          }),
        ),
      ],
    });
    expect((await runC1(otherSession.lookup, base)).status).toBe("FAIL");

    const otherAccount = fakeLookup({
      [`ResourceName=${SPOKE_ROLE_ARN}`]: [
        looked(
          spokeSideAssumeRoleEvent({
            userIdentity: {
              type: "AWSAccount",
              principalId: `AROAEXAMPLEHUB000000:${HUB_SESSION_NAME}`,
              accountId: "555555555555",
            },
          }),
        ),
      ],
    });
    expect((await runC1(otherAccount.lookup, base)).status).toBe("FAIL");
  });

  it("is NA on bootstrap and on a spoke's first day; a lookup error is a FAIL that names its stop", async () => {
    const { lookup } = fakeLookup({});
    const base = { account: ACCOUNT, spoke_role_arn: SPOKE_ROLE_ARN, sts_region: HOME_REGION, now: NOW };
    expect((await runC1(lookup, { ...base, prev: null })).status).toBe("NA");
    expect((await runC1(lookup, { ...base, prev: { ...prev, spokes_assumed: [] } })).status).toBe("NA");
    const denied = fakeLookup({}, "AccessDenied");
    const r = await runC1(denied.lookup, { ...base, prev });
    expect(r.status).toBe("FAIL");
    expect(r.observed).toMatchObject({ stop: "AccessDenied", matched: 0 });
  });
});

describe("C1h (hub footprint)", () => {
  // `CreateLogStream` is not a witness: it is written at the end of a run, so it is absent
  // whenever the ledger write did not happen and out of reach of a window anchored at the run's start.
  // Keyed on the event name, not the session: `Username=<hub session>` selects everything the previous run did,
  // and LookupEvents answers newest-first, so its own opening calls sit behind thousands of its own reads.
  it("passes on a GetCallerIdentity by the hub session in the home region and stops there", async () => {
    const { lookup, queries } = fakeLookup({
      "EventName=GetCallerIdentity": [looked(hubEvent("GetCallerIdentity", "11111111-1111-4111-8111-111111111111"))],
    });
    const r = await runC1h(lookup, { prev, hub_account: HUB_ACCOUNT, home_region: HOME_REGION, now: NOW });
    expect(r).toMatchObject({
      control_id: "C1h",
      status: "PASS",
      scope: { account: HUB_ACCOUNT, region: HOME_REGION },
    });
    expect(queries).toHaveLength(1);
    expect(queries[0]).toMatchObject({
      account: HUB_ACCOUNT,
      region: HOME_REGION,
      key: "EventName",
      value: "GetCallerIdentity",
    });
  });

  it("falls back to AssumeRole when the run's identity came from cache", async () => {
    const { lookup, queries } = fakeLookup({
      "EventName=AssumeRole": [looked(hubEvent("AssumeRole", "55555555-5555-4555-8555-555555555555"))],
    });
    const r = await runC1h(lookup, { prev, hub_account: HUB_ACCOUNT, home_region: HOME_REGION, now: NOW });
    expect(r.status).toBe("PASS");
    expect(queries.map((q) => q.value)).toEqual(["GetCallerIdentity", "AssumeRole"]);
  });

  it("falls back to the global region, fails when neither has a match, NA on bootstrap", async () => {
    const seen: string[] = [];
    const lookup: LookupFn = (q) => {
      seen.push(q.region);
      const hit =
        q.region === GLOBAL_REGION && q.value === "GetCallerIdentity"
          ? [looked(hubEvent("GetCallerIdentity", "22222222-2222-4222-8222-222222222222"))]
          : [];
      return Promise.resolve({ events: hit, pages: 1, exhausted: true });
    };
    const r = await runC1h(lookup, { prev, hub_account: HUB_ACCOUNT, home_region: HOME_REGION, now: NOW });
    expect(r.status).toBe("PASS");
    // Both witnesses tried in the home region, then the global one answers on the first.
    expect(seen).toEqual([HOME_REGION, HOME_REGION, GLOBAL_REGION]);

    const { lookup: empty } = fakeLookup({
      [`Username=${HUB_SESSION_NAME}`]: [looked(hubEvent("DescribeTrails", "33333333-3333-4333-8333-333333333333"))],
    });
    const hub = { hub_account: HUB_ACCOUNT, home_region: HOME_REGION, now: NOW };
    expect((await runC1h(empty, { ...hub, prev })).status).toBe("FAIL");
    expect((await runC1h(empty, { ...hub, prev: null })).status).toBe("NA");
    // Past the 90-day lookup horizon the trail cannot answer, and a control that cannot be evaluated says so:
    // a FAIL here reads as evidence that Warden's own footprint was erased.
    expect((await runC1h(empty, { ...hub, prev, now: NOW + 91 * 24 * 60 * 60 * 1000 })).status).toBe("NA");
  });
});

describe("C2 (IAM read footprint in the global region)", () => {
  const gaad = looked(
    assumeRoleEvent({
      eventName: "GetAccountAuthorizationDetails",
      eventID: "44444444-4444-4444-8444-444444444444",
      eventSource: "iam.amazonaws.com",
    }),
  );
  const hub = { account: HUB_ACCOUNT, is_hub: true, prev, spoke_role_arn: SPOKE_ROLE_ARN };
  const spoke = { account: ACCOUNT, is_hub: false, prev, spoke_role_arn: SPOKE_ROLE_ARN };

  // The same read by another caller: an administrator listing IAM in the same minutes.
  const othersGaad = (i: number, who = "alice") =>
    looked(
      assumeRoleEvent({
        eventName: "GetAccountAuthorizationDetails",
        eventID: `55555555-5555-4555-8555-${String(i).padStart(12, "0")}`,
        eventSource: "iam.amazonaws.com",
        userIdentity: { type: "IAMUser", accountId: HUB_ACCOUNT, arn: `arn:aws:iam::${HUB_ACCOUNT}:user/${who}` },
      }),
    );
  const sessionOn = (role: string, session: string, id: string, principal = `AROAEXAMPLE000000000:${session}`) =>
    looked(
      assumeRoleEvent({
        eventName: "GetAccountAuthorizationDetails",
        eventID: id,
        eventSource: "iam.amazonaws.com",
        userIdentity: {
          type: "AssumedRole",
          principalId: principal,
          accountId: ACCOUNT,
          sessionContext: { sessionIssuer: { type: "Role", arn: role, accountId: ACCOUNT } },
        },
      }),
    );
  const spokeGaad = sessionOn(SPOKE_ROLE_ARN, `wardensec-${PREV_RUN_ID}`, "66666666-6666-4666-8666-666666666666");
  // Everything the previous run's session called after its IAM read, newest first: by session, ten pages hold only
  // these, so a lookup by session never reaches the read it looks for.
  const sessionTail = Array.from({ length: 600 }, (_, i) =>
    looked(
      assumeRoleEvent({
        eventName: "LookupEvents",
        eventID: `77777777-7777-4777-8777-${String(i).padStart(12, "0")}`,
        eventSource: "cloudtrail.amazonaws.com",
      }),
    ),
  );

  it("finds the previous run's IAM read by its name, behind everything its session called after it", async () => {
    const { lookup, queries } = fakeLookup({
      [`Username=${HUB_SESSION_NAME}`]: sessionTail.slice(0, 500),
      "EventName=GetAccountAuthorizationDetails": [othersGaad(1), gaad],
    });
    const r = await runC2(lookup, hub);
    expect(r).toMatchObject({ control_id: "C2", status: "PASS", observed: { matched: 1 } });
    expect(queries[0]).toMatchObject({
      region: GLOBAL_REGION,
      key: "EventName",
      value: "GetAccountAuthorizationDetails",
      exemptFromDeadline: true,
    });
  });

  it("matches the spoke's session by name on the spoke role, and no other caller's read", async () => {
    const { lookup } = fakeLookup({ "EventName=GetAccountAuthorizationDetails": [othersGaad(2), spokeGaad] });
    expect((await runC2(lookup, spoke)).status).toBe("PASS");
    // Only another caller's read in the window, read whole: Warden's own read is missing, which is the failure.
    const { lookup: others } = fakeLookup({ "EventName=GetAccountAuthorizationDetails": [othersGaad(3)] });
    expect((await runC2(others, spoke)).status).toBe("FAIL");
    expect((await runC2(others, hub)).status).toBe("FAIL");
  });

  it("a session of the same name on another role is not the previous run's", async () => {
    const other = `arn:aws:iam::${ACCOUNT}:role/someone-else`;
    const { lookup } = fakeLookup({
      "EventName=GetAccountAuthorizationDetails": [
        sessionOn(other, `wardensec-${PREV_RUN_ID}`, "88888888-8888-4888-8888-888888888881"),
        sessionOn(other, HUB_SESSION_NAME, "88888888-8888-4888-8888-888888888882"),
      ],
    });
    expect((await runC2(lookup, spoke)).status).toBe("FAIL");
    expect((await runC2(lookup, hub)).status).toBe("FAIL");
  });

  it("knows the session by LookupEvents' user name when the principal id does not carry it", async () => {
    const bare = sessionOn(SPOKE_ROLE_ARN, "x", "99999999-9999-4999-8999-999999999999", "AROAEXAMPLE000000000");
    const named = { ...bare, Username: `wardensec-${PREV_RUN_ID}` };
    const { lookup } = fakeLookup({ "EventName=GetAccountAuthorizationDetails": [named] });
    expect((await runC2(lookup, spoke)).status).toBe("PASS");
    const { lookup: unnamed } = fakeLookup({ "EventName=GetAccountAuthorizationDetails": [bare] });
    expect((await runC2(unnamed, spoke)).status).toBe("FAIL");
  });

  it("other callers' calls filling the page cap leave it unchecked, naming the crowding, never a pass or a FAIL", async () => {
    const flood = Array.from({ length: 500 }, (_, i) => othersGaad(100 + i, i % 3 === 0 ? "bob" : "alice"));
    const lookup: LookupFn = () =>
      Promise.resolve({ events: flood, pages: 10, exhausted: false, stop: "PageBudget" as const });
    const r = await runC2(lookup, hub);
    expect(r).toMatchObject({
      status: "NA",
      observed: { reason: C2_CROWDED, matched: 0, calls: 500, callers: 2, stop: "PageBudget" },
    });
    // The same pages read whole, without the call: the footprint is missing.
    const drained: LookupFn = () => Promise.resolve({ events: flood, pages: 10, exhausted: true });
    expect((await runC2(drained, hub)).status).toBe("FAIL");
  });

  it("fails without the event, NA on bootstrap", async () => {
    const { lookup: other } = fakeLookup({ "EventName=GetAccountAuthorizationDetails": [] });
    expect((await runC2(other, spoke)).status).toBe("FAIL");
    // A previous run that never dialled iam (the log profile) left no read to find: NA, never a silent trail.
    const noIam = await runC2(other, { ...spoke, prev: { ...prev, iam_read: false } });
    expect(noIam).toMatchObject({ status: "NA", observed: { reason: "iam_not_dialled" } });
    expect((await runC2(other, { ...spoke, prev: null })).status).toBe("NA");
  });
});

describe("pure controls", () => {
  it("C1b: NA while warming, NA on an idle baseline, 20 % of the median otherwise, NA when capped below it", () => {
    const base = { account: ACCOUNT, region: HOME_REGION, capped: false };
    // No baseline yet (BOOTSTRAP and the first C1B_MIN_WARM_DAYS days): a zero is not a failure, whatever the count.
    const warming = evalC1b({ ...base, write_count_25h: 0, median_daily: null, warm_days: 2 });
    expect(warming.status).toBe("NA");
    expect(warming.observed).toMatchObject({ reason: "warming", warm_days: 2, write_count_25h: 0 });
    expect(warming.expected).toEqual({ min_warm_days: C1B_MIN_WARM_DAYS, median_fraction: 0.2 });
    expect(evalC1b({ ...base, write_count_25h: 1, median_daily: null }).status).toBe("NA");
    // A scope that hardly writes cannot be "far quieter than usual": the control has nothing to say there.
    const idle = evalC1b({ ...base, write_count_25h: 0, median_daily: 10 });
    expect(idle.status).toBe("NA");
    expect(idle.observed).toMatchObject({ reason: "baseline_idle", median_daily: 10 });
    expect(idle.expected).toEqual({ min_expected: C1B_MIN_EXPECTED, expected_count: 2, median_fraction: 0.2 });
    // The smallest median that is judged: 20 % of 15 is the C1B_MIN_EXPECTED floor.
    expect(evalC1b({ ...base, write_count_25h: 0, median_daily: 15 }).status).toBe("FAIL");
    const withMedian = evalC1b({ ...base, write_count_25h: 19, median_daily: 100 });
    expect(withMedian.status).toBe("FAIL");
    expect(withMedian.expected).toEqual({
      min_write_count: 20,
      median_daily: 100,
      check: {
        trail: ["IsLogging", "LatestDeliveryTime"],
        events_25h: ["StopLogging", "UpdateTrail", "DeleteTrail", "PutEventSelectors"],
      },
    });
    expect(evalC1b({ ...base, write_count_25h: 20, median_daily: 100 }).status).toBe("PASS");
    const capped = evalC1b({ ...base, write_count_25h: 5, median_daily: 100, capped: true });
    expect(capped.status).toBe("NA");
    expect(capped.observed).toMatchObject({ reason: "sample_capped" });
    // A capped sample already past the expectation is positive evidence, not an unknown.
    expect(evalC1b({ ...base, write_count_25h: 20, median_daily: 100, capped: true }).status).toBe("PASS");
  });

  it("C3: equal counts pass, unequal fail, incomplete sources are NA", () => {
    const base = { account: ACCOUNT, authorization_details_exhausted: true };
    expect(evalC3({ ...base, credential_report_users: 12, authorization_details_users: 12 }).status).toBe("PASS");
    expect(evalC3({ ...base, credential_report_users: 12, authorization_details_users: 11 }).status).toBe("FAIL");
    expect(evalC3({ ...base, credential_report_users: null, authorization_details_users: 11 }).status).toBe("NA");
    expect(
      evalC3({
        ...base,
        credential_report_users: 12,
        authorization_details_users: 12,
        authorization_details_exhausted: false,
      }).status,
    ).toBe("NA");
  });

  it("C5: kube-system pods and nodes must both be present", () => {
    expect(evalC5({ account: ACCOUNT, cluster: "reference", kube_system_pods: 7, nodes: 3 }).status).toBe("PASS");
    expect(evalC5({ account: ACCOUNT, cluster: "reference", kube_system_pods: 0, nodes: 3 }).status).toBe("FAIL");
    expect(evalC5({ account: ACCOUNT, cluster: "reference", kube_system_pods: 7, nodes: 0 })).toMatchObject({
      status: "FAIL",
      scope: { account: ACCOUNT, cluster: "reference" },
    });
  });

  it("C8: zero items where the baseline had some is SUSPECT_ZERO; bootstrap passes vacuously", () => {
    const receipt: CollectorReceipt = {
      collector: "ec2",
      account: ACCOUNT,
      region: "us-east-1",
      status: "OK",
      pages: 1,
      next_token_exhausted: true,
      items: 0,
      bytes: 10,
      api_calls: 1,
      duration_ms: 5,
      errors: [],
      controls: [],
      expected_actions_denied: [],
    };
    expect(evalC8(receipt, null).status).toBe("PASS");
    expect(evalC8(receipt, 0).status).toBe("PASS");
    // A window collector's zero is a quiet window: does not apply, and the receipt is not turned SUSPECT_ZERO.
    const quiet = { ...receipt, collector: "cloudtrail-events" as const, items: 0 };
    expect(evalC8(quiet, 1)).toMatchObject({ status: "NA", observed: { reason: "window_collector" } });
    expect(applyC8(quiet, 1).status).toBe("OK");
    expect(evalC8({ ...receipt, items: 3 }, 40).status).toBe("PASS");
    expect(evalC8({ ...receipt, status: "PARTIAL", reason: "Throttled", next_token_exhausted: false }, 40).status).toBe(
      "NA",
    );
    const applied = applyC8(receipt, 40);
    expect(applied).toMatchObject({ status: "SUSPECT_ZERO", reason: "ControlFailed" });
    expect(applied.controls.at(-1)).toMatchObject({ control_id: "C8", status: "FAIL" });
    expect(applyC8({ ...receipt, items: 2 }, 40).status).toBe("OK");
  });

  it("C9: delivery within 60 min passes; lag or no delivery fails; no logging trail is NA", () => {
    const now = "2026-09-08T06:00:00.000Z";
    const base = { account: ACCOUNT, region: HOME_REGION, now };
    expect(
      evalC9({ ...base, trails: [{ is_logging: true, latest_delivery_time: "2026-09-08T05:50:00.000Z" }] }),
    ).toMatchObject({
      status: "PASS",
      observed: { lag_minutes: 10 },
    });
    expect(
      evalC9({ ...base, trails: [{ is_logging: true, latest_delivery_time: "2026-09-08T04:30:00.000Z" }] }),
    ).toMatchObject({
      status: "FAIL",
      observed: { lag_minutes: 90 },
    });
    expect(evalC9({ ...base, trails: [{ is_logging: true, latest_delivery_time: null }] }).status).toBe("FAIL");
    expect(
      evalC9({ ...base, trails: [{ is_logging: false, latest_delivery_time: "2026-09-08T05:50:00.000Z" }] }).status,
    ).toBe("NA");
    expect(evalC9({ ...base, trails: [] }).status).toBe("NA");
  });

  it("C6 is re-exported from controls-c6.ts", () => {
    expect(
      evalC6({ account: ACCOUNT, region: HOME_REGION, detectors: 1, statistics_total: 2, findings_listed: 0 }).status,
    ).toBe("FAIL");
  });

  it("footprintWindow widens the previous run by 15 min on both sides", () => {
    const w = footprintWindow(prev);
    expect(w.end.getTime() - w.start.getTime()).toBe(18 * 60_000 + 2 * C1_WINDOW_SLACK_MS);
    expect(ASSUME_ROLE_EVENT_ID).toMatch(/^[0-9a-f-]{36}$/);
  });
});

// the organisation trail is read by its ARN every hourly read, outside every family budget and slice deadline, so a
// flood on a throwaway trail cannot hide a change to it.
describe("org trail control", () => {
  const ORG_TRAIL = `arn:aws:cloudtrail:${HOME_REGION}:${ACCOUNT}:trail/org-trail`;
  const START = new Date("2026-09-07T04:45:00.000Z");
  const END = new Date("2026-09-08T05:45:00.000Z");

  it("reads only the trails this scope owns, by ARN account and home region; anything else is never asked", () => {
    const arns = [
      ORG_TRAIL,
      ORG_TRAIL,
      `arn:aws:cloudtrail:${HOME_REGION}:${HUB_ACCOUNT}:trail/org-trail`,
      `arn:aws:cloudtrail:us-east-1:${ACCOUNT}:trail/org-trail`,
      `arn:aws-us-gov:cloudtrail:${HOME_REGION}:${ACCOUNT}:trail/gov`,
      `arn:aws:cloudtrail:${HOME_REGION}:${ACCOUNT}:trail/bad name`,
      "org-trail",
      "",
    ];
    expect(orgTrailsInScope(arns, ACCOUNT, HOME_REGION)).toEqual([
      `arn:aws-us-gov:cloudtrail:${HOME_REGION}:${ACCOUNT}:trail/gov`,
      ORG_TRAIL,
    ]);
    expect(orgTrailsInScope(arns, ACCOUNT, "ap-south-1")).toEqual([]);
  });

  it("asks by ResourceName, outside the deadline, under its own page cap, and counts the names it saw", async () => {
    const asked: LookupQuery[] = [];
    const change = looked({
      eventVersion: "1.08",
      eventID: "cccccccc-0000-4000-8000-000000000001",
      eventName: "UpdateTrail",
      eventTime: "2026-09-08T05:00:00.000Z",
      eventSource: "cloudtrail.amazonaws.com",
    });
    const lookup: LookupFn = (q) => {
      asked.push(q);
      return Promise.resolve({ events: [change, { ...change, EventId: "x" }], pages: 1, exhausted: true });
    };
    const r = await runOrgTrailControl(lookup, {
      account: ACCOUNT,
      region: HOME_REGION,
      trail_arns: [ORG_TRAIL],
      start: START,
      end: END,
    });
    expect(asked).toEqual([
      {
        account: ACCOUNT,
        region: HOME_REGION,
        key: "ResourceName",
        value: ORG_TRAIL,
        start: START,
        end: END,
        maxPages: ORG_TRAIL_MAX_PAGES,
        exemptFromDeadline: true,
      },
    ]);
    expect(r).toEqual([{ trail_arn: ORG_TRAIL, pages: 1, rows: 2, exhausted: true, names: { UpdateTrail: 2 } }]);
  });

  it("an undrained read names its stop; no trail in scope asks nothing", async () => {
    const capped: LookupFn = () =>
      Promise.resolve({ events: [], pages: ORG_TRAIL_MAX_PAGES, exhausted: false, stop: "PageBudget" });
    const input = { account: ACCOUNT, region: HOME_REGION, trail_arns: [ORG_TRAIL], start: START, end: END };
    expect((await runOrgTrailControl(capped, input))[0]).toMatchObject({ exhausted: false, stop: "PageBudget" });
    let calls = 0;
    const none: LookupFn = () => {
      calls += 1;
      return Promise.resolve({ events: [], pages: 0, exhausted: true });
    };
    expect(await runOrgTrailControl(none, { ...input, trail_arns: [] })).toEqual([]);
    expect(calls).toBe(0);
  });
});

// A Region holding only idle copies of a trail homed elsewhere is NA `home_region_elsewhere` only where the scan judged
// that trail in its home Region; otherwise the control says the lag went unjudged, and why.
describe("C9 settled against the scan's home-Region reads", () => {
  const HOME = "us-east-1";
  const IDLE = "eu-north-1";
  const NOW = "2026-09-08T06:00:00.000Z";
  const posture = (region: string, c9: boolean, status: CollectorReceipt["status"] = "OK"): CollectorReceipt => ({
    collector: "cloudtrail-posture",
    account: ACCOUNT,
    region,
    status,
    pages: 1,
    next_token_exhausted: true,
    items: 1,
    bytes: 10,
    api_calls: 3,
    duration_ms: 5,
    errors: [],
    controls: c9
      ? [
          evalC9({
            account: ACCOUNT,
            region,
            now: NOW,
            trails: [{ is_logging: true, latest_delivery_time: "2026-09-07T22:50:00.000Z", home: false }],
          }),
        ]
      : [],
    expected_actions_denied: [],
  });
  const copy = (region: string, logging: boolean | null, trail = "t1"): C9Copy => ({
    trail,
    account: ACCOUNT,
    region,
    home: HOME,
    logging,
  });
  const c9Of = (rs: readonly CollectorReceipt[], region: string) =>
    rs.find((r) => r.region === region)?.controls.find((c) => c.control_id === "C9");

  it("keeps home_region_elsewhere where the trail's status was read in its home Region", () => {
    const receipts = [posture(HOME, false), posture(IDLE, true)];
    const out = settleC9Homes(receipts, [copy(HOME, true), copy(IDLE, true)]);
    expect(out).toEqual(receipts);
    expect(c9Of(out, IDLE)).toMatchObject({ status: "NA", observed: { reason: "home_region_elsewhere" } });
  });

  it("says home_region_not_scanned, naming the home Region, when the scan's Regions leave it out", () => {
    const out = settleC9Homes([posture(IDLE, true)], [copy(IDLE, true)]);
    expect(c9Of(out, IDLE)).toEqual({
      control_id: "C9",
      scope: { account: ACCOUNT, region: IDLE },
      status: "NA",
      observed: { reason: "home_region_not_scanned", logging_trails: 1, lag_minutes: 430, home_regions: [HOME] },
      expected: { max_lag_minutes: 60 },
    });
    // The Region's own read was whole: its receipt stays OK, and no delivery lag is claimed for it.
    expect(out[0]?.status).toBe("OK");
  });

  it("says home_region_unread when the home Region was read but the trail's status there did not answer", () => {
    for (const home of [posture(HOME, false, "PARTIAL"), posture(HOME, false)]) {
      const out = settleC9Homes([home, posture(IDLE, true)], [copy(HOME, null), copy(IDLE, true)]);
      expect(c9Of(out, IDLE)).toMatchObject({
        status: "NA",
        observed: { reason: "home_region_unread", home_regions: [HOME] },
      });
    }
    // Another trail read at home does not stand in for this one.
    const other = settleC9Homes(
      [posture(HOME, false), posture(IDLE, true)],
      [copy(HOME, true, "t2"), copy(IDLE, true)],
    );
    expect(c9Of(other, IDLE)).toMatchObject({ observed: { reason: "home_region_unread" } });
  });

  it("a home Region the config skipped counts as not scanned", () => {
    const out = settleC9Homes([posture(HOME, false, "SKIPPED"), posture(IDLE, true)], [copy(IDLE, true)]);
    expect(c9Of(out, IDLE)).toMatchObject({ observed: { reason: "home_region_not_scanned" } });
  });
});
