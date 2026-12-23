import type { ControlResult, ControlStatus } from "../model/control.js";
import type { EvidenceRecord } from "../model/evidence.js";
import {
  type AccountId,
  type ClusterName,
  GLOBAL_REGION,
  type IsoDateTime,
  type JsonValue,
  type Region,
  type RunId,
} from "../model/primitives.js";
import { CollectorReceipt } from "../model/receipt.js";
import {
  type LookedUpEvent,
  type LookupFn,
  type LookupResult,
  stringParam,
  type TrailEvent,
} from "./aws/trail-event.js";

// Silent-zero controls: "zero" is a verified fact only when Warden's own previous-run footprint is visible in the
// same source.

export const C1_WINDOW_SLACK_MS = 15 * 60 * 1000;
export const C1_MAX_PAGES = 2;
// LookupEvents answers newest-first, so a window that ends at the previous run's *finish* puts that run's own first
// calls behind everything the account did in the minutes after it.
export const C1H_MAX_PAGES = 8;
// The window C1h asks about, measured from the run's start: long enough to hold the opening calls of a run, short
// enough that they are not buried under an account's ordinary traffic.
export const C1H_WINDOW_MS = 5 * 60 * 1000;
export const C2_MAX_PAGES = 10;
// `CreateLogStream` is written at the *end* of a run — absent whenever the ledger write did not happen, and unreachable
// from a window anchored at the start.
export const C1H_EVENT_NAMES: readonly string[] = ["GetCallerIdentity", "AssumeRole"];
// CloudTrail's LookupEvents keeps 90 days. Past that a footprint is not missing, it is unaskable, and a control that
// cannot be evaluated must say NA rather than FAIL — a FAIL here is read as evidence of tampering.
export const LOOKUP_HORIZON_MS = 90 * 24 * 60 * 60 * 1000;
export const C2_EVENT_NAME = "GetAccountAuthorizationDetails";
export const C1B_MEDIAN_FRACTION = 0.2;
// C1b compares a scope's last 25 h with that scope's own 30-day daily median of ReadOnly=false events, and says nothing
// until it has one.
export const C1B_MIN_WARM_DAYS = 7;
export const C1B_MIN_EXPECTED = 3;
// What a reader checks when C1b fails: the trail's status, and the calls that stop or narrow it in the window.
export const C1B_CHECK = {
  trail: ["IsLogging", "LatestDeliveryTime"],
  events_25h: ["StopLogging", "UpdateTrail", "DeleteTrail", "PutEventSelectors"],
} as const;
export const C9_MAX_LAG_MINUTES = 60;
export const WARDEN_UA_PREFIX = "wardensec/";

export function runSessionName(runId: RunId): string {
  return `wardensec-${runId}`;
}

export function runSourceIdentity(runId: RunId): string {
  return `wardensec-run-${runId}`;
}

// What the previous manifest recorded about its own sessions (1a, SnapshotManifest).
export interface PrevRunFootprint {
  run_id: RunId;
  started: IsoDateTime;
  finished: IsoDateTime;
  hub_account: AccountId;
  hub_role_arn: string;
  hub_session_name: string;
  sts_region: Region;
  home_region: Region;
  // Spokes the previous run assumed; one absent here is on its first day (NA).
  spokes_assumed: readonly AccountId[];
  // Whether the previous run dialled the iam collector at all (a receipt other than SKIPPED). A `log` profile run never
  // does, and asked of its footprint would read the absence of a call nobody made as a silent trail, and every hourly
  // run would be PARTIAL on exactly that.
  iam_read: boolean;
}

export function footprintWindow(prev: PrevRunFootprint): { start: Date; end: Date } {
  return {
    start: new Date(Date.parse(prev.started) - C1_WINDOW_SLACK_MS),
    end: new Date(Date.parse(prev.finished) + C1_WINDOW_SLACK_MS),
  };
}

// C1h's window: the same start, but ending as soon as the run's opening calls are covered. See C1H_MAX_PAGES.
export function hubFootprintWindow(prev: PrevRunFootprint): { start: Date; end: Date } {
  const full = footprintWindow(prev);
  return { start: full.start, end: new Date(Math.min(Date.parse(prev.started) + C1H_WINDOW_MS, full.end.getTime())) };
}

// Whether the previous run is still inside the lookup horizon. Outside it, a control that reads the trail can only say
// "unasked" — never "absent".
export function withinLookupHorizon(prev: PrevRunFootprint, now: number): boolean {
  return now - Date.parse(prev.started) <= LOOKUP_HORIZON_MS;
}

export interface FootprintMatch {
  sessionIssuerArn: string;
  // The spoke-side identity of the same call. Both are required for that branch to be taken.
  hubAccount?: AccountId;
  hubSessionName?: string;
  roleSessionName?: string;
  sourceIdentity?: string;
}

// The match: the calling identity, userAgent^wardensec/, and for AssumeRole the session name and source identity.
export function matchesFootprint(e: TrailEvent, m: FootprintMatch): boolean {
  const identity = e.userIdentity;
  const hubSide = identity?.sessionContext?.sessionIssuer?.arn === m.sessionIssuerArn;
  const spokeSide =
    m.hubAccount !== undefined &&
    m.hubSessionName !== undefined &&
    identity?.type === "AWSAccount" &&
    identity.accountId === m.hubAccount &&
    (identity.principalId ?? "").endsWith(`:${m.hubSessionName}`);
  if (!hubSide && !spokeSide) return false;
  if (!(e.userAgent ?? "").startsWith(WARDEN_UA_PREFIX)) return false;
  if (m.roleSessionName !== undefined && stringParam(e, "roleSessionName") !== m.roleSessionName) return false;
  if (m.sourceIdentity !== undefined) {
    const si = stringParam(e, "sourceIdentity") ?? e.userIdentity?.sessionContext?.sourceIdentity;
    if (si !== m.sourceIdentity) return false;
  }
  return true;
}

function windowJson(w: { start: Date; end: Date }): JsonValue {
  return { from: w.start.toISOString(), to: w.end.toISOString() };
}

function lookupObserved(r: LookupResult, matched: number): JsonValue {
  return {
    matched,
    events: r.events.length,
    pages: r.pages,
    exhausted: r.exhausted,
    ...(r.stop !== undefined ? { stop: r.stop } : {}),
    ...(r.code !== undefined ? { code: r.code } : {}),
  };
}

function result(
  control_id: ControlResult["control_id"],
  scope: ControlResult["scope"],
  status: ControlStatus,
  observed: JsonValue,
  expected: JsonValue,
): ControlResult {
  return { control_id, scope, status, observed, expected };
}

export interface C1Input {
  account: AccountId;
  spoke_role_arn: string;
  sts_region: Region;
  prev: PrevRunFootprint | null;
  // Epoch millis, so the horizon check is a pure function of its input.
  now: number;
}

// the previous run's AssumeRole into this spoke is visible in the spoke's trail.
export async function runC1(lookup: LookupFn, input: C1Input): Promise<ControlResult> {
  const scope = { account: input.account, region: input.sts_region };
  const expectedBase: Record<string, JsonValue> = { min_matched: 1, resource: input.spoke_role_arn };
  if (input.prev === null) return result("C1", scope, "NA", { reason: "bootstrap" }, expectedBase);
  if (!input.prev.spokes_assumed.includes(input.account)) {
    return result("C1", scope, "NA", { reason: "spoke_first_day" }, expectedBase);
  }
  if (!withinLookupHorizon(input.prev, input.now)) {
    return result("C1", scope, "NA", { reason: "outside_lookup_horizon" }, expectedBase);
  }
  const prev = input.prev;
  const window = footprintWindow(prev);
  const match: FootprintMatch = {
    sessionIssuerArn: prev.hub_role_arn,
    hubAccount: prev.hub_account,
    hubSessionName: prev.hub_session_name,
    roleSessionName: runSessionName(prev.run_id),
    sourceIdentity: runSourceIdentity(prev.run_id),
  };
  const r = await lookup({
    account: input.account,
    // Where the *previous* run called STS, which is where its AssumeRole was logged.
    region: prev.sts_region,
    key: "ResourceName",
    value: input.spoke_role_arn,
    start: window.start,
    end: window.end,
    maxPages: C1_MAX_PAGES,
    exemptFromDeadline: true,
    stopWhen: (ev) => isAssumeRoleMatch(ev, match),
  });
  const matched = r.events.filter((ev) => isAssumeRoleMatch(ev, match)).length;
  return result("C1", scope, matched >= 1 ? "PASS" : "FAIL", lookupObserved(r, matched), {
    ...expectedBase,
    window: windowJson(window),
  });
}

function isAssumeRoleMatch(ev: LookedUpEvent, match: FootprintMatch): boolean {
  return ev.EventName === "AssumeRole" && ev.CloudTrailEvent !== null && matchesFootprint(ev.CloudTrailEvent, match);
}

export interface C1hInput {
  prev: PrevRunFootprint | null;
  hub_account: AccountId;
  home_region: Region;
  // Epoch millis, so the horizon check is a pure function of its input.
  now: number;
}

// C1h: the previous hub session left a GetCallerIdentity or an AssumeRole in the home region or <GLOBAL_REGION>.
export async function runC1h(lookup: LookupFn, input: C1hInput): Promise<ControlResult> {
  const scope = { account: input.hub_account, region: input.home_region };
  const expected: Record<string, JsonValue> = { min_matched: 1, event_names: [...C1H_EVENT_NAMES] };
  if (input.prev === null) return result("C1h", scope, "NA", { reason: "bootstrap" }, expected);
  const prev = input.prev;
  if (!withinLookupHorizon(prev, input.now)) {
    return result("C1h", scope, "NA", { reason: "outside_lookup_horizon" }, expected);
  }
  const window = hubFootprintWindow(prev);
  const regions = [...new Set<Region>([prev.home_region, GLOBAL_REGION])];
  const match: FootprintMatch = {
    sessionIssuerArn: prev.hub_role_arn,
    hubAccount: prev.hub_account,
    hubSessionName: prev.hub_session_name,
  };
  const isMatch = (ev: LookedUpEvent): boolean =>
    C1H_EVENT_NAMES.includes(ev.EventName) &&
    ev.CloudTrailEvent !== null &&
    matchesFootprint(ev.CloudTrailEvent, match);
  let matched = 0;
  const perRegion: Record<string, JsonValue> = {};
  // Keyed on the event name, not on the session name.
  for (const region of regions) {
    for (const eventName of C1H_EVENT_NAMES) {
      const r = await lookup({
        account: prev.hub_account,
        region,
        key: "EventName",
        value: eventName,
        start: window.start,
        end: window.end,
        maxPages: C1H_MAX_PAGES,
        exemptFromDeadline: true,
        stopWhen: isMatch,
      });
      const n = r.events.filter(isMatch).length;
      matched += n;
      perRegion[`${region}/${eventName}`] = lookupObserved(r, n);
      if (n > 0) break;
    }
    if (matched > 0) break;
  }
  return result(
    "C1h",
    scope,
    matched >= 1 ? "PASS" : "FAIL",
    { matched, regions: perRegion },
    {
      ...expected,
      window: windowJson(window),
    },
  );
}

export interface C2Input {
  account: AccountId;
  is_hub: boolean;
  prev: PrevRunFootprint | null;
  // The role a member account's session assumes; the hub's is the previous run's own.
  spoke_role_arn: string;
}

// The previous run's own session as CloudTrail records its call: the role that issued the session, and the session's
// name (LookupEvents' Username, or the principal id's suffix). A session of the same name on another role is not it.
function calledAs(ev: LookedUpEvent, role: string, session: string): boolean {
  if (ev.CloudTrailEvent?.userIdentity?.sessionContext?.sessionIssuer?.arn !== role) return false;
  if (ev.Username === session) return true;
  return (ev.CloudTrailEvent.userIdentity.principalId ?? "").endsWith(`:${session}`);
}

// the previous run's IAM read (GetAccountAuthorizationDetails) is visible in <GLOBAL_REGION> under its session.
// Asked by the event name: a lookup by session answers newest first, so the run's IAM read, made early, sits behind
// every call the session made after it (thousands of event reads alone) and past any page cap. A lookup that read the
// window whole without the call is FAIL. One that stopped at its page cap without it could not check: any caller in the
// account can fill the pages with that one call, denied calls included, so the control is NA ("crowded"), naming how
// many calls of it and by how many callers, never a pass and never a FAIL.
export async function runC2(lookup: LookupFn, input: C2Input): Promise<ControlResult> {
  const scope = { account: input.account, region: GLOBAL_REGION };
  const expected: Record<string, JsonValue> = { min_matched: 1, event_name: C2_EVENT_NAME };
  if (input.prev === null) return result("C2", scope, "NA", { reason: "bootstrap" }, expected);
  const prev = input.prev;
  if (!input.is_hub && !prev.spokes_assumed.includes(input.account)) {
    return result("C2", scope, "NA", { reason: "spoke_first_day" }, expected);
  }
  if (!prev.iam_read) return result("C2", scope, "NA", { reason: "iam_not_dialled" }, expected);
  const username = input.is_hub ? prev.hub_session_name : runSessionName(prev.run_id);
  const role = input.is_hub ? prev.hub_role_arn : input.spoke_role_arn;
  const window = footprintWindow(prev);
  const isMatch = (ev: LookedUpEvent): boolean => ev.EventName === C2_EVENT_NAME && calledAs(ev, role, username);
  const r = await lookup({
    account: input.account,
    region: GLOBAL_REGION,
    key: "EventName",
    value: C2_EVENT_NAME,
    start: window.start,
    end: window.end,
    maxPages: C2_MAX_PAGES,
    exemptFromDeadline: true,
    stopWhen: isMatch,
  });
  const matched = r.events.filter(isMatch).length;
  const withWindow = { ...expected, window: windowJson(window) };
  if (matched === 0 && r.stop === "PageBudget") {
    const callers = new Set(r.events.map((ev) => ev.CloudTrailEvent?.userIdentity?.arn ?? ev.Username ?? ""));
    return result(
      "C2",
      scope,
      "NA",
      {
        ...(lookupObserved(r, 0) as Record<string, JsonValue>),
        reason: C2_CROWDED,
        calls: r.events.length,
        callers: callers.size,
      },
      withWindow,
    );
  }
  return result("C2", scope, matched >= 1 ? "PASS" : "FAIL", lookupObserved(r, matched), withWindow);
}

// The IAM-read control's reason when other callers' calls of its one name filled its pages: it could not be checked.
export const C2_CROWDED = "crowded";

// The organisation trail control (closes O6 step 4).
export const ORG_TRAIL_CONTROL = "org_trail";
export const ORG_TRAIL_MAX_PAGES = 10;
const TRAIL_ARN = /^arn:aws[a-z-]*:cloudtrail:([a-z0-9-]+):(\d{12}):trail\/[A-Za-z0-9_.-]{1,128}$/;

// The organisation trail ARNs this (account, region) scope owns: one whose ARN names this account and region. Anything
// that is not a trail ARN is dropped, never queried.
export function orgTrailsInScope(arns: readonly string[], account: AccountId, region: Region): string[] {
  const out = new Set<string>();
  for (const arn of arns) {
    const m = TRAIL_ARN.exec(arn);
    if (m !== null && m[1] === region && m[2] === account) out.add(arn);
  }
  return [...out].sort();
}

export interface OrgTrailInput {
  account: AccountId;
  region: Region;
  trail_arns: readonly string[];
  start: Date;
  end: Date;
}

export interface OrgTrailRead {
  trail_arn: string;
  pages: number;
  rows: number;
  exhausted: boolean;
  stop?: LookupResult["stop"];
  // The events that name the trail, by name, so a reader sees which calls touched it.
  names: Record<string, number>;
}

// Reads every organisation trail this scope owns, by ResourceName, exempt from the deadline.
export async function runOrgTrailControl(lookup: LookupFn, input: OrgTrailInput): Promise<OrgTrailRead[]> {
  const out: OrgTrailRead[] = [];
  for (const arn of orgTrailsInScope(input.trail_arns, input.account, input.region)) {
    const r = await lookup({
      account: input.account,
      region: input.region,
      key: "ResourceName",
      value: arn,
      start: input.start,
      end: input.end,
      maxPages: ORG_TRAIL_MAX_PAGES,
      exemptFromDeadline: true,
    });
    const names: Record<string, number> = {};
    for (const ev of r.events) names[ev.EventName] = (names[ev.EventName] ?? 0) + 1;
    out.push({
      trail_arn: arn,
      pages: r.pages,
      rows: r.events.length,
      exhausted: r.exhausted,
      ...(r.exhausted ? {} : { stop: r.stop ?? "Error" }),
      names,
    });
  }
  return out;
}

export interface C1bInput {
  account: AccountId;
  region: Region;
  write_count_25h: number;
  // The write-stream sample hit its budget: the count is a lower bound.
  capped: boolean;
  // This scope's 30-day daily median of ReadOnly=false events (state/aggregates writeMedianDaily); null until the
  // aggregates hold C1B_MIN_WARM_DAYS days, which includes BOOTSTRAP.
  median_daily: number | null;
  // Days the aggregates hold, so a warming NA can say how far along it is.
  warm_days?: number;
}

// C1b: the write stream is not quiet: ReadOnly=false count in 25 h >= 20 % of the scope's own 30-day daily median. NA
// while the baseline is warming, NA where the baseline is too quiet to support the claim, and never a FAIL that an
// ordinary day for the scope would also produce.
export function evalC1b(input: C1bInput): ControlResult {
  const scope = { account: input.account, region: input.region };
  const observed = {
    write_count_25h: input.write_count_25h,
    capped: input.capped,
    median_daily: input.median_daily,
    ...(input.warm_days === undefined ? {} : { warm_days: input.warm_days }),
  };
  if (input.median_daily === null) {
    return result(
      "C1b",
      scope,
      "NA",
      { ...observed, reason: "warming" },
      { min_warm_days: C1B_MIN_WARM_DAYS, median_fraction: C1B_MEDIAN_FRACTION },
    );
  }
  const expectedCount = Math.ceil(C1B_MEDIAN_FRACTION * input.median_daily);
  if (expectedCount < C1B_MIN_EXPECTED) {
    return result(
      "C1b",
      scope,
      "NA",
      { ...observed, reason: "baseline_idle" },
      { min_expected: C1B_MIN_EXPECTED, expected_count: expectedCount, median_fraction: C1B_MEDIAN_FRACTION },
    );
  }
  const expected = {
    min_write_count: expectedCount,
    median_daily: input.median_daily,
    check: { trail: [...C1B_CHECK.trail], events_25h: [...C1B_CHECK.events_25h] },
  };
  if (input.write_count_25h >= expectedCount) return result("C1b", scope, "PASS", observed, expected);
  // Below the expectation with an unfinished sample: the count is a lower bound, neither quiet nor verified.
  if (input.capped) return result("C1b", scope, "NA", { ...observed, reason: "sample_capped" }, expected);
  return result("C1b", scope, "FAIL", observed, expected);
}

export interface C3Input {
  account: AccountId;
  credential_report_users: number | null;
  authorization_details_users: number | null;
  authorization_details_exhausted: boolean;
}

// the credential report and GetAccountAuthorizationDetails agree on the user count (root row excluded).
export function evalC3(input: C3Input): ControlResult {
  const scope = { account: input.account };
  const observed = {
    credential_report_users: input.credential_report_users,
    authorization_details_users: input.authorization_details_users,
    authorization_details_exhausted: input.authorization_details_exhausted,
  };
  if (
    input.credential_report_users === null ||
    input.authorization_details_users === null ||
    !input.authorization_details_exhausted
  ) {
    return result("C3", scope, "NA", { ...observed, reason: "source_incomplete" }, "equal");
  }
  const status = input.credential_report_users === input.authorization_details_users ? "PASS" : "FAIL";
  return result("C3", scope, status, observed, "equal");
}

export interface C5Input {
  account: AccountId;
  cluster: ClusterName;
  kube_system_pods: number;
  nodes: number;
}

// a cluster with no kube-system pod or no node was not listed, it was missed.
export function evalC5(input: C5Input): ControlResult {
  const scope = { account: input.account, cluster: input.cluster };
  const observed = { kube_system_pods: input.kube_system_pods, nodes: input.nodes };
  const status = input.kube_system_pods >= 1 && input.nodes >= 1 ? "PASS" : "FAIL";
  return result("C5", scope, status, observed, { min_kube_system_pods: 1, min_nodes: 1 });
}

// Collectors whose items are what happened in a window, not what exists.
export const WINDOW_COLLECTORS: ReadonlySet<string> = new Set(["cloudtrail-events", "eks-audit"]);

// items = 0 where the baseline had > 0 and the receipt says OK. PASS vacuously without a baseline.
export function evalC8(receipt: CollectorReceipt, baseline_items: number | null): ControlResult {
  const scope =
    receipt.region !== undefined
      ? { account: receipt.account, region: receipt.region }
      : { account: receipt.account, cluster: receipt.cluster ?? "unknown" };
  const observed = { items: receipt.items, baseline_items, receipt_status: receipt.status };
  const expected = { items_min: baseline_items !== null && baseline_items > 0 ? 1 : 0 };
  if (WINDOW_COLLECTORS.has(receipt.collector))
    return result("C8", scope, "NA", { ...observed, reason: "window_collector" }, expected);
  if (baseline_items === null) return result("C8", scope, "PASS", { ...observed, reason: "bootstrap" }, expected);
  if (receipt.status !== "OK") return result("C8", scope, "NA", { ...observed, reason: "receipt_not_ok" }, expected);
  const status = baseline_items > 0 && receipt.items === 0 ? "FAIL" : "PASS";
  return result("C8", scope, status, observed, expected);
}

// Attaches to a finished receipt; a FAIL turns it SUSPECT_ZERO(ControlFailed).
export function applyC8(receipt: CollectorReceipt, baseline_items: number | null): CollectorReceipt {
  const c8 = evalC8(receipt, baseline_items);
  const next: CollectorReceipt = { ...receipt, controls: [...receipt.controls, c8] };
  if (c8.status === "FAIL") {
    next.status = "SUSPECT_ZERO";
    next.reason = "ControlFailed";
  }
  return CollectorReceipt.parse(next);
}

export interface C9Trail {
  is_logging: boolean;
  latest_delivery_time: IsoDateTime | null;
  /** Read in its home Region (or a trail that names none). Absent: judged, as before Regions were told apart. */
  home?: boolean;
  /** This Region's status recorded a delivery error or a failed last attempt. */
  fault?: boolean;
}

export interface C9Input {
  account: AccountId;
  region: Region;
  now: IsoDateTime;
  trails: readonly C9Trail[];
}

// the logging trail delivered within 60 min. FAIL ⇒ PARTIAL(DeliveryLag); log rules render "lag n min". Any copy that
// delivered within the bound passes. A copy of a trail homed in another Region is judged stale only on a recorded fault:
// an idle Region delivers nothing because it has nothing to deliver, and the home Region, which carries the
// global-service events, says whether the trail lags. Only such idle copies here: NA `home_region_elsewhere`, which
// settleC9Homes keeps only where the scan read each such trail's home Region (one Region cannot see the others).
export function evalC9(input: C9Input): ControlResult {
  const scope = { account: input.account, region: input.region };
  const expected = { max_lag_minutes: C9_MAX_LAG_MINUTES };
  const logging = input.trails.filter((t) => t.is_logging);
  if (logging.length === 0) {
    return result("C9", scope, "NA", { reason: "no_logging_trail", trails: input.trails.length }, expected);
  }
  const nowMs = Date.parse(input.now);
  const best = (trails: readonly C9Trail[]): number | null => {
    const delivered = trails.flatMap((t) =>
      t.latest_delivery_time === null ? [] : [Math.max(0, (nowMs - Date.parse(t.latest_delivery_time)) / 60000)],
    );
    return delivered.length === 0 ? null : Math.floor(Math.min(...delivered));
  };
  const fresh = best(logging);
  if (fresh !== null && fresh < C9_MAX_LAG_MINUTES) {
    return result("C9", scope, "PASS", { lag_minutes: fresh, logging_trails: logging.length }, expected);
  }
  const judged = logging.filter((t) => t.home !== false || t.fault === true);
  if (judged.length === 0) {
    const observed = { reason: "home_region_elsewhere", logging_trails: logging.length, lag_minutes: fresh };
    return result("C9", scope, "NA", observed, expected);
  }
  return result("C9", scope, "FAIL", { lag_minutes: best(judged), logging_trails: logging.length }, expected);
}

/** One Region's copy of a trail, as the scan's evidence holds it. */
export interface C9Copy {
  trail: string;
  account: AccountId;
  region: string;
  home: string | null;
  // GetTrailStatus answered for this copy; null: it was not read.
  logging: boolean | null;
}

/** The scan's trail copies, from its cloudtrail.trail records. */
export function c9CopiesOf(evidence: readonly EvidenceRecord[]): C9Copy[] {
  return evidence.flatMap((r) => {
    if (r.kind !== "cloudtrail.trail") return [];
    const m = r.material as { HomeRegion?: unknown; Status?: { IsLogging?: unknown } } | null;
    const home = typeof m?.HomeRegion === "string" ? m.HomeRegion : null;
    const logging = typeof m?.Status?.IsLogging === "boolean" ? m.Status.IsLogging : null;
    return [{ trail: r.resource.stable_id_h, account: r.source.account, region: r.source.region, home, logging }];
  });
}

// A Region whose delivery control is NA because its only logging copies are of trails homed elsewhere: that stands only
// when the scan read each such trail's status in its home Region, where its lag is judged. Otherwise the lag was judged
// nowhere, and the control says so and why: `home_region_not_scanned` (the scan's Regions leave the home out) or
// `home_region_unread` (it was read there, and the status did not answer). Still NA, as every control that could not
// decide: a FAIL would call the Region's own read partial and its delivery late, neither of which was seen.
export function settleC9Homes(receipts: readonly CollectorReceipt[], copies: readonly C9Copy[]): CollectorReceipt[] {
  const readAtHome = new Set(
    copies.filter((c) => c.logging !== null && c.home !== null && c.region === c.home).map((c) => c.trail),
  );
  const scanned = new Set(
    receipts.filter((r) => r.collector === "cloudtrail-posture" && r.status !== "SKIPPED").map((r) => r.region),
  );
  return receipts.map((r) => {
    if (r.collector !== "cloudtrail-posture") return r;
    const at = r.controls.findIndex(
      (c) => c.control_id === "C9" && c.status === "NA" && reasonOf(c.observed) === "home_region_elsewhere",
    );
    const c9 = r.controls[at];
    if (c9 === undefined) return r;
    const unjudged = copies.filter(
      (c) =>
        c.account === r.account &&
        c.region === r.region &&
        c.logging === true &&
        c.home !== null &&
        c.home !== c.region &&
        !readAtHome.has(c.trail),
    );
    if (unjudged.length === 0) return r;
    const homes = [...new Set(unjudged.map((c) => c.home as string))].sort();
    const reason = homes.some((h) => scanned.has(h)) ? "home_region_unread" : "home_region_not_scanned";
    const observed = { ...(c9.observed as Record<string, JsonValue>), reason, home_regions: homes };
    const controls = r.controls.map((c, i) => (i === at ? result("C9", c9.scope, "NA", observed, c9.expected) : c));
    return CollectorReceipt.parse({ ...r, controls });
  });
}

function reasonOf(observed: JsonValue): unknown {
  return observed !== null && typeof observed === "object" && !Array.isArray(observed) ? observed.reason : undefined;
}

// belongs to the differ, to the coverage planner; is controls-c6.ts, evaluated by the guardduty collector.
export { type C6Input, evalC6 } from "./controls-c6.js";
