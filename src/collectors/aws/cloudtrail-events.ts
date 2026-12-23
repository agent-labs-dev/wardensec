import { LookupEventsCommand } from "@aws-sdk/client-cloudtrail";
import { z } from "zod";
import { KEY_SWEEP_PAGES, type KeySweepPlan, type SweptKey } from "../../embers/sweep.js";
import { LOOKUP_SECONDS_FLOOR, RESERVED_SLICE_FLOOR_SECONDS } from "../../model/config.js";
import type { ControlResult } from "../../model/control.js";
import {
  EVENT_FAMILIES,
  type EventFamily,
  type EventFamilyCoverage,
  type EventNameOutcome,
  type EventReadStop,
  LOOKUP_FAMILY_ORDER,
} from "../../model/event.js";
import { WRITE_NAMES } from "../../model/lane-forward.js";
import { GLOBAL_REGION, type IsoDateTime, type KeyedHash, type Region, Token } from "../../model/primitives.js";
import {
  type C1bInput,
  type C1hInput,
  type C1Input,
  C2_CROWDED,
  type C2Input,
  evalC1b,
  ORG_TRAIL_CONTROL,
  type OrgTrailRead,
  runC1,
  runC1h,
  runC2,
  runOrgTrailControl,
} from "../controls.js";
import { ReceiptBuilder } from "../receipt.js";
import { classifyAwsError } from "./errors.js";
import { jsonReady } from "./json.js";
import {
  outsideAllowSet,
  type PageEnvelope,
  paginate,
  type RequestParams,
  rawPage,
  STOP_REASON,
  type StopReason,
} from "./paginate.js";
import {
  type LookedUpEvent,
  type LookupFn,
  type LookupQuery,
  type LookupResult,
  parseTrailEvent,
  scrubTrailEvent,
} from "./trail-event.js";
import {
  ApiCallBudget,
  type CollectorDeps,
  type EventSourceResult,
  type PageSink,
  type ScopeContext,
} from "./types.js";

// cloudtrail-events collector, `lookup` source (catalog, D9): named families by EventName, in reserved slices of
// cloudtrail.lookup_seconds_per_scope, then the ReadOnly=false sample in the rest; controls /C1h/ by
// ResourceName/Username outside the budgets; eventID dedupe per scope; reached_from carry-over.

export const LOOKUP_PAGE_SIZE = 50;
export const EVENT_WINDOW_HOURS = 25;
export const EVENT_WINDOW_LAG_MINUTES = 15;
export const LOOKUP_MAX_AGE_DAYS = 90;
export const DEFAULT_PAGES_PER_EVENT_NAME = 4;
// The principal-creation read: V-003's day-0 names, read first and outside the slice deadlines, so the install's
// own churn in the reserved slices never spends the seconds a new role or user needs. Bounded by this cap per name.
export const PRINCIPAL_EVENT_NAMES = ["CreateUser", "CreateRole"] as const;
export const PRINCIPAL_PAGES_PER_NAME = 4;
// The identity listings next, where IAM records them only, within their own seconds: a flood past the cap is named.
export const RECON_PAGES_PER_NAME = 10;
export const RECON_READ_SECONDS = 45;
interface FirstRead {
  family: EventFamily;
  names: readonly string[];
  pages: number;
  read: "principal" | "recon";
  seconds?: number;
  only?: Region;
}
const FIRST_READS: readonly FirstRead[] = [
  { family: "identity", names: PRINCIPAL_EVENT_NAMES, pages: PRINCIPAL_PAGES_PER_NAME, read: "principal" },
  {
    family: "iam_recon",
    names: EVENT_FAMILIES.iam_recon,
    pages: RECON_PAGES_PER_NAME,
    read: "recon",
    seconds: RECON_READ_SECONDS,
    only: GLOBAL_REGION,
  },
];
// Context reads: names only a judgment in this scope uses. They are asked after every slice's names, in the seconds the
// scope has left, so they never take a sweep name's time. A role's later IAM writes matter only once this scope read a
// role creation (V-003's role history); a workload's web-identity sign-in only once it read a secret value (V-018's
// sync proof). With nothing under judgment a name is not asked: no page, no row, and no judgment here rests on it.
// Asked and not reached, it is an unread name like any other: the family is PARTIAL, the rule says the history was not
// read and keeps alpha.2's severity. Each name keeps the sweep's page cap.
export const ROLE_HISTORY_NAMES = [
  "AttachRolePolicy",
  "DetachRolePolicy",
  "PutRolePolicy",
  "DeleteRolePolicy",
  "PutRolePermissionsBoundary",
  "DeleteRolePermissionsBoundary",
  "DeleteRole",
  "AddRoleToInstanceProfile",
  "TagRole",
] as const;
export const WORKLOAD_MINT_NAMES = ["AssumeRoleWithWebIdentity"] as const;
interface ContextRead {
  family: EventFamily;
  names: readonly string[];
  // The names whose rows in this scope put a role or a reader under judgment; one not drained counts too.
  when: readonly string[];
}
const CONTEXT_READS: readonly ContextRead[] = [
  { family: "identity", names: ROLE_HISTORY_NAMES, when: ["CreateRole"] },
  { family: "session_mint", names: WORKLOAD_MINT_NAMES, when: ["GetSecretValue", "BatchGetSecretValue"] },
];
const CONTEXT_NAMES: ReadonlyMap<string, EventFamily> = new Map(
  CONTEXT_READS.flatMap((c) => c.names.map((n) => [n, c.family] as const)),
);
export const LOOKUP_API = "cloudtrail:LookupEvents";
export { LOOKUP_SECONDS_FLOOR, RESERVED_SLICE_FLOOR_SECONDS };

// Reserved slices (closes O2 fallback and I7).
export type LookupSlice = "tamper" | "alert_cut" | "ember_probe" | "exposure" | "rest";
export const LOOKUP_SLICES: readonly { slice: LookupSlice; share: number }[] = [
  { slice: "tamper", share: 0.25 },
  { slice: "alert_cut", share: 0.15 },
  { slice: "ember_probe", share: 0.15 },
  { slice: "exposure", share: 0.15 },
  { slice: "rest", share: 0.3 },
];
const RESERVED_FAMILIES: ReadonlySet<EventFamily> = new Set(["tamper", "alert_cut", "ember_probe", "exposure"]);

function sliceOf(family: EventFamily): LookupSlice {
  return RESERVED_FAMILIES.has(family) ? (family as LookupSlice) : "rest";
}

// Seconds per slice for a scope setting. A reserved slice gets its share, never under the slice floor; `rest` gets what
// remains, so the slices sum to the setting.
export function lookupSliceSeconds(totalSeconds: number): Record<LookupSlice, number> {
  if (!Number.isInteger(totalSeconds) || totalSeconds < LOOKUP_SECONDS_FLOOR) {
    throw new RangeError(`lookup_seconds_per_scope must be an integer of at least ${LOOKUP_SECONDS_FLOOR}`);
  }
  const out = {} as Record<LookupSlice, number>;
  let reserved = 0;
  for (const { slice, share } of LOOKUP_SLICES) {
    if (slice === "rest") continue;
    out[slice] = Math.max(RESERVED_SLICE_FLOOR_SECONDS, share * totalSeconds);
    reserved += out[slice];
  }
  const rest = totalSeconds - reserved;
  if (rest < RESERVED_SLICE_FLOOR_SECONDS) throw new RangeError("lookup slices leave the rest under the slice floor");
  return { tamper: out.tamper, alert_cut: out.alert_cut, ember_probe: out.ember_probe, exposure: out.exposure, rest };
}

const LookupRow = z.looseObject({
  EventId: z.string().optional(),
  EventName: z.string().optional(),
  ReadOnly: z.string().optional(),
  AccessKeyId: z.string().optional(),
  EventTime: z.date().optional(),
  EventSource: z.string().optional(),
  Username: z.string().optional(),
  Resources: z
    .array(z.looseObject({ ResourceType: z.string().optional(), ResourceName: z.string().optional() }))
    .optional(),
  CloudTrailEvent: z.string().optional(),
});
type LookupRow = z.infer<typeof LookupRow>;
const LookupPage = z.looseObject({ Events: z.array(LookupRow).optional(), NextToken: z.string().optional() });
type LookupPage = z.infer<typeof LookupPage>;

// The delivery horizon: an absence check reads no further than `window end − delivery bound`, because CloudTrail
// delivers late. The bound starts at 60 minutes, is lowered only by measurement (a source's p99 of ingestion time minus
// event time), and never falls under 15 minutes.
export const DELIVERY_BOUND_DEFAULT_S = 3600;
export const DELIVERY_BOUND_FLOOR_S = 900;

export function deliveryBound(measuredP99S?: number | null): number {
  if (measuredP99S === undefined || measuredP99S === null || !Number.isFinite(measuredP99S)) {
    return DELIVERY_BOUND_DEFAULT_S;
  }
  return Math.min(DELIVERY_BOUND_DEFAULT_S, Math.max(DELIVERY_BOUND_FLOOR_S, Math.ceil(measuredP99S)));
}

export function horizonOf(windowEnd: IsoDateTime, boundS: number): IsoDateTime {
  return new Date(Date.parse(windowEnd) - boundS * 1000).toISOString();
}

// 25 h ending now−15 min (#8); a capped previous scope widens the start to its window start (#7), never beyond what
// LookupEvents can serve.
export function eventWindow(now: IsoDateTime, carryOverFrom?: IsoDateTime): { from: IsoDateTime; to: IsoDateTime } {
  const nowMs = Date.parse(now);
  const toMs = nowMs - EVENT_WINDOW_LAG_MINUTES * 60_000;
  let fromMs = toMs - EVENT_WINDOW_HOURS * 3_600_000;
  if (carryOverFrom !== undefined) fromMs = Math.min(fromMs, Date.parse(carryOverFrom));
  fromMs = Math.max(fromMs, nowMs - LOOKUP_MAX_AGE_DAYS * 86_400_000);
  return { from: new Date(fromMs).toISOString(), to: new Date(toMs).toISOString() };
}

function rowOf(raw: LookupRow): { row: LookedUpEvent | null; malformed: boolean } {
  if (raw.EventId === undefined || raw.EventName === undefined || raw.EventTime === undefined) {
    return { row: null, malformed: true };
  }
  const parsed = parseTrailEvent(raw.CloudTrailEvent);
  const scrubbed = parsed === null ? null : scrubTrailEvent(parsed);
  return {
    row: {
      EventId: raw.EventId,
      EventName: raw.EventName,
      EventTime: raw.EventTime.toISOString(),
      ...(raw.EventSource !== undefined ? { EventSource: raw.EventSource } : {}),
      ...(raw.ReadOnly !== undefined ? { ReadOnly: raw.ReadOnly === "true" } : {}),
      ...(raw.Username !== undefined ? { Username: raw.Username } : {}),
      ...(raw.AccessKeyId !== undefined ? { AccessKeyId: raw.AccessKeyId } : {}),
      Resources: raw.Resources ?? [],
      CloudTrailEvent: scrubbed?.event ?? null,
      scrubbed: scrubbed?.scrubbed ?? [],
    },
    malformed: raw.CloudTrailEvent !== undefined && parsed === null,
  };
}

function lookupRequest(q: LookupQuery): RequestParams {
  return {
    LookupKey: q.key,
    ...(Token.safeParse(q.value).success ? { LookupValue: q.value } : { LookupValueOmitted: true }),
    StartTime: q.start.toISOString(),
    EndTime: q.end.toISOString(),
    MaxResults: LOOKUP_PAGE_SIZE,
  };
}

// Pages past a name's cap that rows exempt from it may take (capExempt): about two thousand rows a day of the install's
// own calls and AWS's own, read in full, before the name stops at its cap and says so.
export const EXEMPT_PAGES_PER_NAME = 40;

// Rows that do not spend a name's page cap: the install's own calls (its workload roles' sessions, by the run's keyed
// hash of the role) and calls AWS makes itself (a service acting as itself, or through a service-linked role of the
// account being read, which no person can assume). They are still read, emitted and counted; only the cap is kept for
// every other caller, so the install's own reads every few minutes never fill the cap that tells a flood. A flood by any
// other caller, another account's service-linked role among them, still stops at the cap.
export function capExempt(
  ownRolesH: ReadonlySet<KeyedHash>,
  keyed: ((value: string) => KeyedHash) | undefined,
  account: string,
): (row: LookedUpEvent) => boolean {
  const linked = new RegExp(`^arn:[^:]+:iam::${account.replace(/\D/g, "")}:role/aws-service-role/`);
  return (row) => {
    const who = row.CloudTrailEvent?.userIdentity;
    if (who === undefined) return false;
    if (who.type === "AWSService") return true;
    const issuer = who.sessionContext?.sessionIssuer?.arn;
    if (issuer === undefined || issuer === "") return false;
    if (linked.test(issuer)) return true;
    return keyed !== undefined && ownRolesH.size > 0 && ownRolesH.has(keyed(issuer));
  };
}

export interface LookupPagesQuery extends LookupQuery {
  deadline_ms?: number;
  // With maxPages: rows this answers true for do not spend the cap; the cap is counted in the other rows (maxPages full
  // pages of them), and the read takes at most EXEMPT_PAGES_PER_NAME pages more.
  exempt?: (row: LookedUpEvent) => boolean;
  // Scope-wide eventID set: rows already seen are dropped from the page and counted as Deduped.
  dedupe?: Set<string>;
  // Every row the read returned, before the dedupe drops those already seen.
  onRow?: (row: LookedUpEvent) => void;
  onPage?: (env: PageEnvelope<LookupPage>, rows: LookedUpEvent[], request: RequestParams) => Promise<void> | void;
  // The token a read stopped at its cap handed back (`next`): the read goes on from that page.
  startToken?: string;
}

export interface LookupPagesResult extends LookupResult {
  // With `exempt`: the read stopped because the rows that spend the cap filled it, not at the exempt rows' own bound.
  capFilled?: true;
  // With `exempt`: pages read past the name's cap, which the exempt rows bought.
  pastCap?: number;
  malformed: number;
  deduped: number;
  // Calls LookupEvents refused as throttled, retried or not: what tells a starved read from a slow one.
  throttled: number;
  // PageBudget only: where a later read of the same query goes on from.
  next?: string;
}

// One LookupEvents query paginated under the bucket "cloudtrail:lookup/<account>/<region>" (2 rps).
export async function lookupPages(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  deps: CollectorDeps,
  q: LookupPagesQuery,
): Promise<LookupPagesResult> {
  // The paginator accounts for each attempt against this scope rate and deadline.
  const client = deps.clients.cloudtrail(q.account, q.region, { singleAttempt: true });
  const request = lookupRequest(q);
  const events: LookedUpEvent[] = [];
  let pageRows: LookedUpEvent[] = [];
  let malformed = 0;
  let deduped = 0;
  let throttled = 0;
  let witnessed = false;
  // Rows that spend the cap, when some rows are exempt from it.
  let capRows = 0;
  const exempt = q.maxPages === undefined ? undefined : q.exempt;
  const maxPages = q.maxPages === undefined || exempt === undefined ? q.maxPages : q.maxPages + EXEMPT_PAGES_PER_NAME;
  const capRowsMax = (q.maxPages ?? 0) * LOOKUP_PAGE_SIZE;
  const outcome = await paginate<LookupPage>(
    ctx,
    receipt,
    {
      api: LOOKUP_API,
      bucket: `cloudtrail:lookup/${q.account}/${q.region}`,
      request,
      ...(maxPages !== undefined ? { maxPages } : {}),
      ...(exempt === undefined ? {} : { capReached: () => capRows >= capRowsMax }),
      ...(q.deadline_ms !== undefined ? { deadline_ms: q.deadline_ms } : {}),
      ...(q.exemptFromDeadline !== undefined ? { exemptFromDeadline: q.exemptFromDeadline } : {}),
      ...(q.startToken !== undefined ? { startToken: q.startToken } : {}),
      send: async (token) => {
        let out: unknown;
        try {
          out = await client.send(
            new LookupEventsCommand({
              LookupAttributes: [{ AttributeKey: q.key, AttributeValue: q.value }],
              StartTime: q.start,
              EndTime: q.end,
              MaxResults: LOOKUP_PAGE_SIZE,
              NextToken: token,
            }),
          );
        } catch (err) {
          // Counted here, rethrown untouched: the paginator still classifies, retries and stops as before.
          if (classifyAwsError(err).cls === "Throttled") throttled += 1;
          throw err;
        }
        return LookupPage.parse(out);
      },
      // body() runs before items() and nextToken() for the same page (paginate.ts), so the page's rows are known when
      // they are counted and the witness stop is known when the token is read.
      body: (o) => {
        const rows: LookedUpEvent[] = [];
        let dedupedHere = 0;
        for (const raw of o.Events ?? []) {
          const r = rowOf(raw);
          if (r.malformed) malformed += 1;
          if (r.row === null) continue;
          q.onRow?.(r.row);
          if (exempt !== undefined && !exempt(r.row)) capRows += 1;
          if (q.dedupe?.has(r.row.EventId)) {
            dedupedHere += 1;
            continue;
          }
          q.dedupe?.add(r.row.EventId);
          rows.push(r.row);
        }
        deduped += dedupedHere;
        pageRows = rows;
        return { ...request, Events: rows.map((r) => jsonReady(r)), Deduped: dedupedHere };
      },
      items: () => pageRows.length,
      nextToken: (o) => (witnessed ? undefined : o.NextToken),
    },
    async (env) => {
      events.push(...pageRows);
      if (q.stopWhen !== undefined && pageRows.some(q.stopWhen)) witnessed = true;
      if (q.onPage) await q.onPage(env, pageRows, request);
    },
  );
  if (malformed > 0) {
    for (let i = 0; i < malformed; i += 1) receipt.error(LOOKUP_API, "MalformedEvent");
    receipt.partial("FieldPolicy");
  }
  const capFilled = exempt !== undefined && outcome.stop === "PageBudget" && capRows >= capRowsMax;
  return {
    events,
    pages: outcome.pages,
    exhausted: outcome.exhausted,
    ...(outcome.stop !== undefined ? { stop: outcome.stop } : {}),
    ...(outcome.code !== undefined ? { code: outcome.code } : {}),
    ...(outcome.cause !== undefined ? { cause: outcome.cause } : {}),
    ...(capFilled ? { capFilled: true as const } : {}),
    ...(outcome.next !== undefined ? { next: outcome.next } : {}),
    ...(exempt === undefined ? {} : { pastCap: Math.max(0, outcome.pages - (q.maxPages ?? 0)) }),
    malformed,
    deduped,
    throttled,
  };
}

// The LookupFn the controls consume: bound to this scope's receipt, free to query any (account, region).
export function makeLookup(ctx: ScopeContext, receipt: ReceiptBuilder, deps: CollectorDeps): LookupFn {
  return async (q) => {
    const r = await lookupPages(ctx, receipt, deps, q);
    return {
      events: r.events,
      pages: r.pages,
      exhausted: r.exhausted,
      ...(r.stop !== undefined ? { stop: r.stop } : {}),
      ...(r.code !== undefined ? { code: r.code } : {}),
    };
  };
}

export interface EventsControls {
  c1?: C1Input;
  c1h?: C1hInput;
  c2?: C2Input;
  c1b?: Pick<C1bInput, "median_daily" | "warm_days">;
  // The estate's organisation trail ARNs; the control reads those whose ARN names this scope (controls.ts).
  org_trail_arns?: readonly string[];
}

export interface EventsOptions {
  lookup_seconds_per_scope: number;
  pages_per_event_name?: number;
  families?: readonly EventFamily[];
  now?: IsoDateTime;
  // Previous window start for this scope when its receipt carried reached_from (#7).
  carry_over_from?: IsoDateTime;
  controls?: EventsControls;
  // The uniform key sweep: every Active key of the account by AccessKeyId, in the run's order, inside the `ember_probe`
  // slice.
  key_sweep?: KeySweepPlan;
  // The install's own roles as the run's keyed hashes of their ARNs (run/self.ts keyedOwnRoles): their sessions' rows
  // do not spend a name's page cap (capExempt).
  own_roles_h?: readonly KeyedHash[];
  // The write sample is the scope's last read: past its slice it may read on to `until_ms` (the collection step's
  // deadline less what the step does after its cells) when `idle()` says no other events read waits for a slot then,
  // and while the account's calls left exceed `reserve()`, what its unfinished events reads still need.
  sample_overrun?: SampleOverrun;
  // Roles read secret values on an earlier scan. A web-identity sign-in through the global STS endpoint is recorded in
  // the global region while the secret read it serves is recorded in another, so that scope asks the sign-ins (a
  // context read) even when it read no secret itself.
  secret_readers_elsewhere?: boolean;
}

export interface SampleOverrun {
  until_ms: number;
  idle: () => boolean;
  reserve: () => number;
}

// Where the write sample stops: its slice's deadline, or the step's idle time after it (never past the scope's own).
function sampleDeadline(ctx: ScopeContext, slice: number, overrun: SampleOverrun | undefined): number {
  if (overrun === undefined || !overrun.idle()) return slice;
  return Math.max(slice, Math.min(overrun.until_ms, ctx.budget.deadline_ms ?? overrun.until_ms));
}

// The account's calls as the sample sees them: past its slice's deadline it may not take the calls the account's other
// unfinished events reads still need, and stops at the call budget when only those are left.
class ReadOnCalls extends ApiCallBudget {
  constructor(
    private readonly inner: ApiCallBudget,
    private readonly clock: { now(): number },
    private readonly from_ms: number,
    private readonly reserve: () => number,
  ) {
    super(inner.max);
  }
  override take(): boolean {
    if (this.clock.now() >= this.from_ms && this.inner.remaining <= this.reserve()) return false;
    return this.inner.take();
  }
  override get remaining(): number {
    return this.inner.remaining;
  }
}

// A name a page cap stopped, held until the write sample ends: a drained sample holds every row of a write name (one
// CloudTrail records as a write alone, every row of its read a write), so it reads whole and never narrows the receipt.
// Any other reads on from `next`, `share` pages at a time (readOnCapped).
interface CappedName {
  at: IsoDateTime;
  rows: number;
  writes: boolean;
  family: EventFamily;
  read?: FirstRead["read"];
  share: number;
  next?: string;
}

const WRITES: ReadonlySet<string> = new Set(WRITE_NAMES);

function cappedName(
  name: string,
  res: LookupPagesResult,
  windowTo: IsoDateTime,
  from: Pick<CappedName, "family" | "read" | "share">,
): CappedName {
  const events = res.events;
  return {
    at: events.at(-1)?.EventTime ?? windowTo,
    rows: events.length,
    writes: WRITES.has(name) && events.length > 0 && events.every((e) => e.ReadOnly === false),
    ...from,
    ...(res.next !== undefined ? { next: res.next } : {}),
  };
}

export interface KeySweepOutcome {
  planned: number;
  active: number;
  // Active keys the cap left out: the declared gap.
  over_cap: number;
  keys: SweptKey[];
}

export interface FamilyOutcome {
  family: EventFamily;
  started: boolean;
  queries: number;
  pages: number;
  events: number;
  exhausted: boolean;
  stop?: StopReason;
  // The per-name receipt: what each name of the family read, so a flood on one name leaves only the checks that read it
  // unobserved.
  coverage: EventFamilyCoverage;
}

// The receipt's stop vocabulary and the paginator's are one closed set; this fails to compile if they drift.
const _stopsAgree: [StopReason, EventReadStop] extends [EventReadStop, StopReason] ? true : never = true;
void _stopsAgree;

function unread(name: string, stop: StopReason): EventNameOutcome {
  return { name, pages: 0, rows: 0, exhausted: false, stop };
}

// Family status from its names (or, for the nameless sample, its one query): OK only when everything drained; otherwise
// PARTIAL with the first stop's receipt reason.
function familyCoverage(family: EventFamily, names: EventNameOutcome[], sampleStop?: StopReason): EventFamilyCoverage {
  const stop = sampleStop ?? names.find((n) => !n.exhausted)?.stop;
  return stop === undefined
    ? { family, status: "OK", names }
    : { family, status: "PARTIAL", reason: STOP_REASON[stop], names };
}

// Starve and flood: what the scope's own reads say about a caller spending the account's LookupEvents quota or flooding
// a name past its page cap.
export interface EventReadStarve {
  // Names (and the nameless write sample) stopped by a throttle, or by their slice deadline in a throttled slice.
  names: number;
  slices: LookupSlice[];
  // Throttled calls across the scope's reads, the org trail control included.
  throttles: number;
  // The `tamper` slice, or the org trail control, was among the starved: tamper did not drain.
  tamper: boolean;
}

export interface EventReadFlood {
  // The family whose names hit their page cap, or the org trail control's own read.
  subject: EventFamily | typeof ORG_TRAIL_CONTROL;
  names: number;
  // The flooded name with the most rows read, and its rows. A name from the family's closed table, or for the
  // org trail control the count only.
  top_name?: string;
  top_name_rows: number;
  // The principal with the most rows in the pages read, as the run's keyed hash, and its rows.
  top_principal_h?: KeyedHash;
  top_principal_rows: number;
}

export interface EventReadPressure {
  starved?: EventReadStarve;
  flooded: EventReadFlood[];
}

// What the principal-creation read took from the scope, and what the scope had left when the read ended.
export interface PrincipalRead {
  names: EventNameOutcome[];
  rows: number;
}

export interface EventsBudgetLeft {
  calls: number;
  // Seconds to the scope's own deadline when it ended; null when the scope had none.
  seconds: number | null;
}

export interface EventsResult extends EventSourceResult {
  window: { from: IsoDateTime; to: IsoDateTime };
  // Where an absence check over this read stops (window end − the unmeasured 60-minute delivery bound).
  horizon: IsoDateTime;
  families: FamilyOutcome[];
  unique_events: number;
  write_count_25h: number;
  reached_from?: IsoDateTime;
  controls: ControlResult[];
  org_trail: OrgTrailRead[];
  pressure: EventReadPressure;
  key_sweep?: KeySweepOutcome;
  principal_read?: PrincipalRead;
  budget_left: EventsBudgetLeft;
}

// One name a first read took: its outcome, and the rows it kept for the flood tally.
interface PriorRead {
  outcome: EventNameOutcome;
  events: LookedUpEvent[];
  pages: number;
  // The rows its flood tally counts when it stopped at its cap (floodRows).
  capRows?: readonly LookedUpEvent[];
  // Present when it read past its cap on exempt rows without stopping at the cap; true once the first read's own seconds
  // then ran out, which files it as a flood naming who made those rows.
  spentTime?: boolean;
}

// The names one flooded subject's pages stopped at, each with its rows and the rows its caller tally counts.
interface FloodTally {
  entries: { name: string; rows: number; events: readonly LookedUpEvent[] }[];
}

const newTally = (): FloodTally => ({ entries: [] });

function tallyFlood(t: FloodTally, name: string, rows: number, events: readonly LookedUpEvent[]): void {
  t.entries.push({ name, rows, events });
}

// The rows a name's flood tally counts. A read stopped because the rows that spend the cap filled it is named on those
// rows: the exempt rows beside them did not stop it, and naming the install there would hide the caller who did. A
// read stopped at the exempt rows' own bound, or one whose exempt rows ran its read out of time, counts every row.
function floodRows(res: LookupPagesResult, exempt: (row: LookedUpEvent) => boolean): readonly LookedUpEvent[] {
  return res.capFilled === true ? res.events.filter((e) => !exempt(e)) : res.events;
}

// A name that read past its cap on exempt rows and was not already counted as stopped at its cap: if its read's seconds
// then run out, those pages cost a later name its read, and the flood is filed naming who made them.
interface PastCap {
  tally: FloodTally;
  name: string;
  rows: number;
  events: readonly LookedUpEvent[];
}

// The most counted key; ties break on the key so the answer never moves with read order.
function topOf(m: ReadonlyMap<string, number>): [string, number] | undefined {
  let best: [string, number] | undefined;
  for (const [k, n] of m) if (best === undefined || n > best[1] || (n === best[1] && k < best[0])) best = [k, n];
  return best;
}

// A subject's flood from its tally; null when no name is left in it (`whole`: names a drained write sample read in full).
function floodOf(
  subject: EventReadFlood["subject"],
  t: FloodTally,
  keyed: ((value: string) => KeyedHash) | undefined,
  nameIsClosed: boolean,
  whole: ReadonlySet<string> = new Set(),
): EventReadFlood | null {
  const names = new Set<string>();
  const byName = new Map<string, number>();
  const byPrincipal = new Map<string, number>();
  for (const e of t.entries) {
    if (whole.has(e.name)) continue;
    names.add(e.name);
    byName.set(e.name, (byName.get(e.name) ?? 0) + e.rows);
    for (const ev of e.events) {
      const arn = ev.CloudTrailEvent?.userIdentity?.arn;
      if (arn === undefined || arn === "") continue;
      byPrincipal.set(arn, (byPrincipal.get(arn) ?? 0) + 1);
    }
  }
  if (names.size === 0) return null;
  const name = topOf(byName);
  const principal = topOf(byPrincipal);
  return {
    subject,
    names: names.size,
    ...(nameIsClosed && name !== undefined ? { top_name: name[0] } : {}),
    top_name_rows: name?.[1] ?? 0,
    // A principal is the caller's own text: it leaves only as the run's keyed hash, never as a label or a fact.
    ...(principal !== undefined && keyed !== undefined ? { top_principal_h: keyed(principal[0]) } : {}),
    top_principal_rows: principal?.[1] ?? 0,
  };
}

// A stop that ends more than the query: SecondsBudget ends the slice it fell in; the others end the scope.
const HALTING: ReadonlySet<StopReason> = new Set(["AccessDenied", "ApiBudget", "SecondsBudget", "ByteBudget"]);

// What reading on added to a capped name, and where its newest-first read reached.
interface ReadOn {
  pages: number;
  // Rows returned, those another read already emitted among them; `events` counts only the new ones.
  rows: number;
  events: number;
  at?: IsoDateTime;
  whole: boolean;
}

type ReadOnPage = (name: string, c: CappedName, until: number, ctx: ScopeContext) => Promise<LookupPagesResult>;

// Reading on: once every name had its first share and the write sample ended, each capped name goes on from where its
// cap stopped, one share at a time and in turn, within the write sample's bounds. A halting stop ends it for every
// name, any other for that name alone; a name not read whole keeps its cap.
async function readOnCapped(
  capped: readonly [string, CappedName][],
  until: number,
  scheduleEnd: number,
  read: ReadOnPage,
  ctx: ScopeContext,
  overrun: SampleOverrun | undefined,
): Promise<Map<string, ReadOn>> {
  const out = new Map<string, ReadOn>();
  const readCtx: ScopeContext =
    until > scheduleEnd && overrun !== undefined
      ? {
          ...ctx,
          budget: {
            ...ctx.budget,
            api_calls: new ReadOnCalls(ctx.budget.api_calls, ctx.clock, scheduleEnd, overrun.reserve),
          },
        }
      : ctx;
  let open = capped;
  while (open.length > 0) {
    const still: [string, CappedName][] = [];
    for (const [name, c] of open) {
      const res = await read(name, c, until, readCtx);
      const got = out.get(name) ?? { pages: 0, rows: 0, events: 0, whole: false };
      got.pages += res.pages;
      got.rows += res.events.length + res.deduped;
      got.events += res.events.length;
      const oldest = res.events.at(-1)?.EventTime;
      if (oldest !== undefined) got.at = oldest;
      got.whole = res.exhausted;
      out.set(name, got);
      if (res.exhausted) continue;
      if (res.stop !== undefined && HALTING.has(res.stop)) return out;
      if (res.stop !== "PageBudget" || res.next === undefined) continue;
      c.next = res.next;
      still.push([name, c]);
    }
    open = still;
  }
  return out;
}

export async function collectCloudTrailEvents(
  ctx: ScopeContext,
  deps: CollectorDeps,
  sink: PageSink,
  opts: EventsOptions,
): Promise<EventsResult> {
  if (ctx.region === "global")
    throw new RangeError("cloudtrail-events runs per region; IAM/STS events live in <GLOBAL_REGION>");
  // Refused under the floor before any call: a lowered budget never reaches AWS (config refuses it first).
  const sliceSeconds = lookupSliceSeconds(opts.lookup_seconds_per_scope);
  const region: Region = ctx.region;
  const receipt = new ReceiptBuilder("cloudtrail-events", { account: ctx.account, region }, ctx.clock);
  const lookup = makeLookup(ctx, receipt, deps);
  const controls: ControlResult[] = [];
  const now = opts.now ?? new Date(ctx.clock.now()).toISOString();
  const window = eventWindow(now, opts.carry_over_from);
  const start = new Date(window.from);
  const end = new Date(window.to);
  const seen = new Set<string>();
  let pageNo = 0;
  let throttles = 0;

  // Controls first: keyed on the previous run's footprint, outside the family budgets. A footprint control that cannot
  // confirm the previous run makes the receipt PARTIAL, not SUSPECT_ZERO: what is unverified is Warden's own trace,
  // not the account's data.
  if (opts.controls?.c1) {
    const r = await runC1(lookup, opts.controls.c1);
    receipt.control(r, "FootprintUnverified");
    controls.push(r);
  }
  if (opts.controls?.c1h) {
    const r = await runC1h(lookup, opts.controls.c1h);
    receipt.control(r, "FootprintUnverified");
    controls.push(r);
  }
  if (opts.controls?.c2) {
    const r = await runC2(lookup, opts.controls.c2);
    receipt.control(r);
    // Other callers' calls filled the control's pages: Warden's own trace is unverified, the receipt PARTIAL.
    if (r.status === "NA" && (r.observed as { reason?: unknown }).reason === C2_CROWDED)
      receipt.partial("FootprintUnverified");
    controls.push(r);
  }

  const flooded: EventReadFlood[] = [];
  let orgTrailStarved = false;
  // The org trail control: outside every family budget and slice deadline (controls.ts).
  const orgTrail = await runOrgTrailControl(
    async (q) => {
      const r = await lookupPages(ctx, receipt, deps, {
        ...q,
        dedupe: seen,
        onPage: async (env, _rows, request) => {
          pageNo += 1;
          await sink(
            rawPage(
              "cloudtrail-events",
              ctx,
              { api: LOOKUP_API, request: { ...request, Family: "tamper", Control: ORG_TRAIL_CONTROL } },
              { ...env, page: pageNo },
            ),
          );
        },
      });
      throttles += r.throttled;
      if (r.stop === "PageBudget") {
        const t = newTally();
        tallyFlood(t, ORG_TRAIL_CONTROL, r.events.length + r.deduped, r.events);
        const flood = floodOf(ORG_TRAIL_CONTROL, t, deps.keyed, false);
        if (flood !== null) flooded.push(flood);
      }
      if (r.stop === "Throttled" || (r.stop === "SecondsBudget" && r.throttled > 0)) orgTrailStarved = true;
      return {
        events: r.events,
        pages: r.pages,
        exhausted: r.exhausted,
        ...(r.stop !== undefined ? { stop: r.stop } : {}),
        ...(r.code !== undefined ? { code: r.code } : {}),
      };
    },
    {
      account: ctx.account,
      region,
      trail_arns: opts.controls?.org_trail_arns ?? [],
      start,
      end,
    },
  );
  // An undrained org trail read is a read the run did not finish: PARTIAL with its stop, never a quiet zero.
  for (const t of orgTrail) {
    if (t.stop === undefined) continue;
    receipt.partial(STOP_REASON[t.stop]);
    receipt.undrained();
  }

  const pagesPerName = opts.pages_per_event_name ?? DEFAULT_PAGES_PER_EVENT_NAME;
  const exempt = capExempt(new Set(opts.own_roles_h ?? []), deps.keyed, ctx.account);
  const outcomes: FamilyOutcome[] = [];
  const starvedSlices: LookupSlice[] = [];
  let starvedNames = 0;
  let writeCount = 0;
  let anyPage = false;
  let denied = false;
  // Named only for a denial Warden's own allow set could lift (paginate.ts outsideAllowSet).
  let deniedByRole = false;
  // A stop that ends the scope: a denial or a scope-wide budget. A slice's own deadline never sets it.
  let halted: StopReason | undefined;
  let keySweep: KeySweepOutcome | undefined;
  const capped = new Map<string, CappedName>();
  // Rows the write sample added, by name (a capped write name's rows past its cap), and every row it returned.
  const sampleRows = new Map<string, number>();
  const sampleAll = new Map<string, number>();
  const tick = (m: Map<string, number>, name: string): void => {
    m.set(name, (m.get(name) ?? 0) + 1);
  };
  // Each slice's flood tallies and its exempt rows that spent its seconds, filed once the write sample has said which
  // capped names it read whole.
  const slices: { tallies: { family: EventFamily; tally: FloodTally }[]; spentRows: PastCap[] }[] = [];

  const requested = opts.families ?? LOOKUP_FAMILY_ORDER;
  // LookupEvents filters by name across services. Within this account, Region and window, a drained
  // empty read also covers any later family sharing the name. A skipped or partial read never does.
  const emptyNames = new Set<string>();
  // The first reads, outside the slices: their names keep their place in their family instead of in `rest`.
  const prior = new Map<EventFamily, Map<string, PriorRead>>();
  for (const first of FIRST_READS) {
    if (!requested.includes(first.family)) continue;
    const held = new Map<string, PriorRead>();
    prior.set(first.family, held);
    const until = first.seconds === undefined ? undefined : ctx.clock.now() + first.seconds * 1000;
    for (const name of first.names) {
      // CloudTrail records IAM's calls in the global region alone: elsewhere these names hold nothing to read.
      if (first.only !== undefined && region !== first.only) {
        held.set(name, { outcome: { name, pages: 0, rows: 0, exhausted: true }, events: [], pages: 0 });
        continue;
      }
      if (halted === undefined && ctx.budget.api_calls.remaining === 0) halted = "ApiBudget";
      if (halted !== undefined) {
        held.set(name, { outcome: unread(name, halted), events: [], pages: 0 });
        continue;
      }
      const res = await lookupPages(ctx, receipt, deps, {
        account: ctx.account,
        region,
        key: "EventName",
        value: name,
        start,
        end,
        maxPages: first.pages,
        // The principal-creation read runs outside every deadline, so it keeps its own cap whoever the caller.
        ...(first.read === "principal" ? { exemptFromDeadline: true } : { exempt }),
        ...(until === undefined ? {} : { deadline_ms: until }),
        dedupe: seen,
        onPage: async (env, _rows, request) => {
          pageNo += 1;
          await sink(
            rawPage(
              "cloudtrail-events",
              ctx,
              { api: LOOKUP_API, request: { ...request, Family: first.family, Read: first.read } },
              { ...env, page: pageNo },
            ),
          );
        },
      });
      anyPage = anyPage || res.pages > 0;
      throttles += res.throttled;
      const stop = res.exhausted ? undefined : (res.stop ?? "Error");
      const rows = res.events.length + res.deduped;
      if (res.exhausted && res.pages > 0 && rows === 0) emptyNames.add(name);
      held.set(name, {
        outcome: { name, pages: res.pages, rows, exhausted: res.exhausted, ...(stop === undefined ? {} : { stop }) },
        events: res.events,
        pages: res.pages,
        capRows: floodRows(res, exempt),
        ...((res.pastCap ?? 0) > 0 && res.stop !== "PageBudget" ? { spentTime: false } : {}),
      });
      if (stop === "PageBudget")
        capped.set(
          name,
          cappedName(name, res, window.to, { family: first.family, read: first.read, share: first.pages }),
        );
      else if (stop !== undefined) receipt.reachedFrom(res.events.at(-1)?.EventTime ?? window.to);
      if (res.stop === "AccessDenied") {
        denied = true;
        if (!outsideAllowSet(res)) deniedByRole = true;
      }
      if (res.stop !== undefined && HALTING.has(res.stop) && res.stop !== "SecondsBudget") halted = res.stop;
    }
    // The read's own seconds ran out: the names that read past their cap on exempt rows spent them.
    if ([...held.values()].some((h) => h.outcome.stop === "SecondsBudget"))
      for (const h of held.values()) if (h.spentTime === false) h.spentTime = true;
  }
  // A name a first read holds: its outcome in the family's order, its rows and pages on the family's count.
  const fromPrior = (
    fo: FamilyOutcome,
    tally: FloodTally,
    name: string,
    spent: PastCap[],
  ): EventNameOutcome | undefined => {
    const held = prior.get(fo.family)?.get(name);
    if (held === undefined) return undefined;
    if (held.pages > 0) fo.started = true;
    fo.queries += held.pages > 0 ? 1 : 0;
    fo.pages += held.pages;
    fo.events += held.events.length;
    if (held.outcome.stop === "PageBudget") tallyFlood(tally, name, held.outcome.rows, held.capRows ?? held.events);
    else if (held.spentTime === true) spent.push({ tally, name, rows: held.outcome.rows, events: held.events });
    if (!held.outcome.exhausted) {
      fo.exhausted = false;
      fo.stop = held.outcome.stop;
    }
    return held.outcome;
  };
  // A context name keeps its place in its family's order, and the sweep's stop when the sweep never reached it; the
  // context reads after the slices fill it in.
  const later = new Map<string, EventNameOutcome>();
  const tallyOf = new Map<EventFamily, FloodTally>();
  const laterOf = (family: EventFamily, name: string, stop?: StopReason): EventNameOutcome | undefined => {
    if (CONTEXT_NAMES.get(name) !== family) return undefined;
    const n: EventNameOutcome = stop === undefined ? { name, pages: 0, rows: 0, exhausted: true } : unread(name, stop);
    later.set(name, n);
    return n;
  };
  const heldOrLater = (
    fo: FamilyOutcome,
    tally: FloodTally,
    name: string,
    spent: PastCap[],
    stop?: StopReason,
  ): EventNameOutcome | undefined => fromPrior(fo, tally, name, spent) ?? laterOf(fo.family, name, stop);
  const scopeStart = ctx.clock.now();
  let sliceEndSeconds = 0;
  // The last slice's deadline: where the scope's own seconds end.
  let scheduleEnd = scopeStart;
  for (const { slice } of LOOKUP_SLICES) {
    // The slice ends at its place on the scope's schedule, or its own seconds after it starts if a slice before it
    // overran (one call cannot be cut short): time a slice before it left unspent rolls forward, and time a prior
    // slice overspent is never taken from this one.
    sliceEndSeconds += sliceSeconds[slice];
    const own = Math.max(scopeStart + sliceEndSeconds * 1000, ctx.clock.now() + sliceSeconds[slice] * 1000);
    const deadline = ctx.budget.deadline_ms === undefined ? own : Math.min(own, ctx.budget.deadline_ms);
    scheduleEnd = deadline;
    // The slice's own deadline passed: its unread names stop here, and the following slice still starts.
    let sliceStop: StopReason | undefined;
    let sliceThrottles = 0;
    // Each family's flood tally, filed once the slice ends; the names that read past their cap on exempt rows.
    const sliceTallies: { family: EventFamily; tally: FloodTally }[] = [];
    const pastCap: PastCap[] = [];
    // The names a first read held whose exempt rows ran that read out of its seconds.
    const spent: PastCap[] = [];

    for (const family of requested.filter((f) => sliceOf(f) === slice)) {
      const names: EventNameOutcome[] = [];
      let sampleStop: StopReason | undefined;
      const tally = newTally();
      tallyOf.set(family, tally);
      const fo: FamilyOutcome = {
        family,
        started: false,
        queries: 0,
        pages: 0,
        events: 0,
        exhausted: true,
        coverage: { family, status: "OK", names },
      };
      outcomes.push(fo);
      const before = halted ?? sliceStop;
      if (before !== undefined) {
        // Never started: every name a first read did not hold is unfetched for the whole window.
        let unfetched = family === "write_sample";
        for (const name of EVENT_FAMILIES[family]) {
          const held = fromPrior(fo, tally, name, spent);
          if (held === undefined) unfetched = true;
          names.push(held ?? laterOf(family, name, before) ?? unread(name, before));
        }
        if (unfetched) {
          fo.exhausted = false;
          fo.stop = before;
          receipt.reachedFrom(window.to);
        }
        if (family === "write_sample") sampleStop = before;
        fo.coverage = familyCoverage(family, names, sampleStop);
        sliceTallies.push({ family, tally });
        continue;
      }
      const queries: { key: LookupQuery["key"]; value: string; maxPages?: number }[] =
        family === "write_sample"
          ? [{ key: "ReadOnly", value: "false" }]
          : EVENT_FAMILIES[family].map((name) => ({ key: "EventName", value: name, maxPages: pagesPerName }));
      const until = family === "write_sample" ? sampleDeadline(ctx, deadline, opts.sample_overrun) : deadline;
      const overrun = opts.sample_overrun;
      const readCtx: ScopeContext =
        until > deadline && overrun !== undefined
          ? {
              ...ctx,
              budget: {
                ...ctx.budget,
                api_calls: new ReadOnCalls(ctx.budget.api_calls, ctx.clock, deadline, overrun.reserve),
              },
            }
          : ctx;
      for (const query of queries) {
        const held = heldOrLater(fo, tally, query.value, spent);
        if (held !== undefined) {
          names.push(held);
          continue;
        }
        if (query.key === "EventName" && emptyNames.has(query.value)) {
          fo.started = true;
          names.push({ name: query.value, pages: 0, rows: 0, exhausted: true });
          continue;
        }
        if (ctx.clock.now() >= until) sliceStop = "SecondsBudget";
        else if (ctx.budget.api_calls.remaining === 0) halted = "ApiBudget";
        const now = halted ?? sliceStop;
        if (now !== undefined) {
          fo.exhausted = false;
          // This name and every later one of the family were never read.
          if (family === "write_sample") sampleStop = now;
          else
            for (const name of EVENT_FAMILIES[family].slice(names.length))
              names.push(heldOrLater(fo, tally, name, spent, now) ?? unread(name, now));
          fo.stop = now;
          receipt.reachedFrom(window.to);
          break;
        }
        fo.started = true;
        fo.queries += 1;
        const res = await lookupPages(readCtx, receipt, deps, {
          account: ctx.account,
          region,
          key: query.key,
          value: query.value,
          start,
          end,
          ...(query.maxPages !== undefined ? { maxPages: query.maxPages, exempt } : {}),
          deadline_ms: until,
          dedupe: seen,
          ...(family === "write_sample" ? { onRow: (r: LookedUpEvent) => tick(sampleAll, r.EventName) } : {}),
          onPage: async (env, rows, request) => {
            pageNo += 1;
            fo.pages += 1;
            fo.events += rows.length;
            if (family === "write_sample") for (const r of rows) tick(sampleRows, r.EventName);
            await sink(
              rawPage(
                "cloudtrail-events",
                ctx,
                { api: LOOKUP_API, request: { ...request, Family: family } },
                { ...env, page: pageNo },
              ),
            );
          },
        });
        anyPage = anyPage || res.pages > 0;
        sliceThrottles += res.throttled;
        if (query.key === "EventName" && res.exhausted && res.pages > 0 && res.events.length + res.deduped === 0)
          emptyNames.add(query.value);
        if (family !== "write_sample" && res.stop === "PageBudget")
          tallyFlood(tally, query.value, res.events.length + res.deduped, floodRows(res, exempt));
        else if ((res.pastCap ?? 0) > 0)
          pastCap.push({ tally, name: query.value, rows: res.events.length + res.deduped, events: res.events });
        // Every ReadOnly=false row counts for C1b, including those a named family already emitted.
        if (family === "write_sample") writeCount += res.events.length + res.deduped;
        const stop = res.exhausted ? undefined : (res.stop ?? "Error");
        if (family === "write_sample") sampleStop = stop;
        else
          names.push({
            name: query.value,
            pages: res.pages,
            rows: res.events.length + res.deduped,
            exhausted: res.exhausted,
            ...(stop !== undefined ? { stop } : {}),
          });
        if (stop === undefined) continue;
        fo.exhausted = false;
        fo.stop = stop;
        // Newest first: the last row is the oldest reached; nothing fetched means the window end.
        if (stop === "PageBudget" && family !== "write_sample")
          capped.set(query.value, cappedName(query.value, res, window.to, { family, share: pagesPerName }));
        else receipt.reachedFrom(res.events.at(-1)?.EventTime ?? window.to);
        if (res.stop === "AccessDenied") {
          denied = true;
          if (!outsideAllowSet(res)) deniedByRole = true;
        }
        if (res.stop !== undefined && HALTING.has(res.stop)) {
          if (res.stop === "SecondsBudget") sliceStop = res.stop;
          else halted = res.stop;
          for (const name of EVENT_FAMILIES[family].slice(names.length))
            names.push(heldOrLater(fo, tally, name, spent, res.stop) ?? unread(name, res.stop));
          fo.stop = res.stop;
          break;
        }
      }
      fo.coverage = familyCoverage(family, names, sampleStop);
      sliceTallies.push({ family, tally });
    }
    // The uniform key sweep, after the slice's names: every planned key gets the same request, page cap and dedupe; a
    // key the slice's time or the scope's budget did not reach is recorded unread, never skipped quietly.
    if (slice === "ember_probe" && opts.key_sweep !== undefined) {
      const plan = opts.key_sweep;
      const keys: SweptKey[] = [];
      let firstUnread: StopReason | undefined;
      for (const id of plan.order) {
        if (ctx.clock.now() >= deadline) sliceStop = "SecondsBudget";
        else if (ctx.budget.api_calls.remaining === 0) halted = "ApiBudget";
        const stopped = halted ?? sliceStop;
        if (stopped !== undefined) {
          firstUnread ??= stopped;
          keys.push({ id, rows: 0, observed: false, stop: stopped });
          continue;
        }
        const res = await lookupPages(ctx, receipt, deps, {
          account: ctx.account,
          region,
          key: "AccessKeyId",
          value: id,
          start,
          end,
          maxPages: KEY_SWEEP_PAGES,
          deadline_ms: deadline,
          dedupe: seen,
          onPage: async (env, _rows, request) => {
            pageNo += 1;
            await sink(
              rawPage(
                "cloudtrail-events",
                ctx,
                { api: LOOKUP_API, request: { ...request, Family: "ember_probe", Sweep: "AccessKeyId" } },
                { ...env, page: pageNo },
              ),
            );
          },
        });
        anyPage = anyPage || res.pages > 0;
        sliceThrottles += res.throttled;
        const rows = res.events.length + res.deduped;
        const observed = res.exhausted || (res.stop === "PageBudget" && rows > 0);
        if (!observed) firstUnread ??= res.stop ?? "Error";
        keys.push({ id, rows, observed, ...(observed || res.stop === undefined ? {} : { stop: res.stop }) });
        if (res.stop === "AccessDenied") {
          denied = true;
          if (!outsideAllowSet(res)) deniedByRole = true;
        }
        if (res.stop !== undefined && HALTING.has(res.stop)) {
          if (res.stop === "SecondsBudget") sliceStop = res.stop;
          else halted = res.stop;
        }
      }
      if (firstUnread !== undefined) {
        receipt.partial(STOP_REASON[firstUnread]);
        receipt.undrained();
        receipt.reachedFrom(window.to);
      }
      keySweep = { planned: plan.order.length, active: plan.active, over_cap: plan.over_cap, keys };
    }
    // The read ran out of its seconds after names read past their cap on exempt rows: those pages cost a later name or
    // key its read, so they are filed as the flood they were, naming who made them, beside the stop (once the write
    // sample has said which capped names it read whole).
    slices.push({ tallies: sliceTallies, spentRows: [...spent, ...(sliceStop === "SecondsBudget" ? pastCap : [])] });
    // Starved: a name stopped by a throttle, or by the slice's own deadline once the slice was throttled.
    throttles += sliceThrottles;
    let starvedHere = 0;
    for (const fo of outcomes) {
      if (sliceOf(fo.family) !== slice) continue;
      const stops = fo.family === "write_sample" ? [fo.stop] : fo.coverage.names.map((n) => n.stop);
      for (const stop of stops) {
        if (stop === "Throttled" || (stop === "SecondsBudget" && sliceThrottles > 0)) starvedHere += 1;
      }
    }
    // A sweep key stopped the same way is starved too: a starved sweep hides a key's use like a starved name.
    if (slice === "ember_probe") {
      for (const k of keySweep?.keys ?? []) {
        if (k.stop === "Throttled" || (k.stop === "SecondsBudget" && sliceThrottles > 0)) starvedHere += 1;
      }
    }
    if (starvedHere > 0) {
      starvedNames += starvedHere;
      starvedSlices.push(slice);
    }
  }
  // The context reads, in the seconds the slices left: only for a role or a reader this scope put under judgment.
  const readName = (name: string) => outcomes.flatMap((o) => o.coverage.names).find((n) => n.name === name);
  for (const c of CONTEXT_READS) {
    const fo = outcomes.find((o) => o.family === c.family);
    const judged =
      (c.family === "session_mint" && opts.secret_readers_elsewhere === true && region === GLOBAL_REGION) ||
      c.when.some((w) => {
        const n = readName(w);
        return n !== undefined && (n.rows > 0 || !n.exhausted);
      });
    if (fo === undefined || !judged) continue;
    const tally = tallyOf.get(c.family) ?? newTally();
    for (const name of c.names) {
      const n = later.get(name);
      if (n === undefined) continue;
      if (halted === undefined && ctx.budget.api_calls.remaining === 0) halted = "ApiBudget";
      const before = halted ?? (ctx.clock.now() >= scheduleEnd ? "SecondsBudget" : undefined);
      if (before !== undefined) {
        Object.assign(n, unread(name, before));
        receipt.reachedFrom(window.to);
        continue;
      }
      fo.started = true;
      fo.queries += 1;
      const res = await lookupPages(ctx, receipt, deps, {
        account: ctx.account,
        region,
        key: "EventName",
        value: name,
        start,
        end,
        maxPages: pagesPerName,
        exempt,
        deadline_ms: scheduleEnd,
        dedupe: seen,
        onPage: async (env, rows, request) => {
          pageNo += 1;
          fo.pages += 1;
          fo.events += rows.length;
          await sink(
            rawPage(
              "cloudtrail-events",
              ctx,
              { api: LOOKUP_API, request: { ...request, Family: c.family } },
              { ...env, page: pageNo },
            ),
          );
        },
      });
      anyPage = anyPage || res.pages > 0;
      throttles += res.throttled;
      const rows = res.events.length + res.deduped;
      const stop = res.exhausted ? undefined : (res.stop ?? "Error");
      delete n.stop;
      Object.assign(n, { pages: res.pages, rows, exhausted: res.exhausted }, stop === undefined ? {} : { stop });
      if (res.stop === "PageBudget") tallyFlood(tally, name, rows, floodRows(res, exempt));
      if (stop === "PageBudget")
        capped.set(name, cappedName(name, res, window.to, { family: c.family, share: pagesPerName }));
      else if (stop !== undefined) receipt.reachedFrom(res.events.at(-1)?.EventTime ?? window.to);
      if (stop === "Throttled" || (stop === "SecondsBudget" && res.throttled > 0)) {
        starvedNames += 1;
        if (!starvedSlices.includes("rest")) starvedSlices.push("rest");
      }
      if (res.stop === "AccessDenied") {
        denied = true;
        if (!outsideAllowSet(res)) deniedByRole = true;
      }
      if (res.stop !== undefined && HALTING.has(res.stop) && res.stop !== "SecondsBudget") halted = res.stop;
    }
    // A family the sweep left whole keeps that word only if its context names drained too; one already undrained keeps
    // the stop the sweep gave it.
    fo.coverage = familyCoverage(fo.family, fo.coverage.names);
    const left = fo.coverage.names.find((x) => !x.exhausted);
    if (left === undefined) {
      fo.exhausted = true;
      delete fo.stop;
    } else if (fo.exhausted) {
      fo.exhausted = false;
      fo.stop = left.stop;
    }
  }
  // Receipts list families in the order asked for, whatever order the slices read them in.
  outcomes.sort((x, y) => requested.indexOf(x.family) - requested.indexOf(y.family));

  // A drained write sample read every write of the window: a write name its page cap stopped reads whole from it.
  const sample = outcomes.find((o) => o.family === "write_sample");
  const drained = sample?.exhausted === true;
  const whole = new Set<string>();
  const vouched = new Set<string>();
  for (const [name, c] of capped) {
    // The sample must hold at least the rows the name's own read returned, or it is not the stream that name is in.
    if (drained && c.writes && (sampleAll.get(name) ?? 0) >= c.rows) vouched.add(name);
  }
  for (const name of vouched) whole.add(name);
  const short = [...capped].filter(([name]) => !vouched.has(name));
  const readOn =
    halted === undefined && short.length > 0
      ? await readOnCapped(
          short,
          sampleDeadline(ctx, scheduleEnd, opts.sample_overrun),
          scheduleEnd,
          async (name, c, until, readCtx) => {
            const res = await lookupPages(readCtx, receipt, deps, {
              account: ctx.account,
              region,
              key: "EventName",
              value: name,
              start,
              end,
              maxPages: c.share,
              ...(c.next === undefined ? {} : { startToken: c.next }),
              deadline_ms: until,
              dedupe: seen,
              onPage: async (env, _rows, request) => {
                pageNo += 1;
                const label: RequestParams = c.read === undefined ? {} : { Read: c.read };
                await sink(
                  rawPage(
                    "cloudtrail-events",
                    ctx,
                    { api: LOOKUP_API, request: { ...request, Family: c.family, ...label } },
                    { ...env, page: pageNo },
                  ),
                );
              },
            });
            anyPage = anyPage || res.pages > 0;
            throttles += res.throttled;
            if (res.stop === "AccessDenied") {
              denied = true;
              if (!outsideAllowSet(res)) deniedByRole = true;
            }
            return res;
          },
          ctx,
          opts.sample_overrun,
        )
      : new Map<string, ReadOn>();
  for (const [name, c] of capped) {
    if (readOn.get(name)?.whole === true) whole.add(name);
    else if (!whole.has(name)) receipt.reachedFrom(readOn.get(name)?.at ?? c.at);
  }
  for (const fo of outcomes) {
    if (fo.family === "write_sample") continue;
    const names = fo.coverage.names;
    let changed = false;
    for (const n of names) {
      if (n.stop !== "PageBudget") continue;
      const more = readOn.get(n.name);
      if (more !== undefined) {
        n.pages += more.pages;
        n.rows += more.rows;
        fo.pages += more.pages;
        fo.events += more.events;
      }
      if (!whole.has(n.name)) continue;
      if (vouched.has(n.name)) n.rows += sampleRows.get(n.name) ?? 0;
      n.exhausted = true;
      delete n.stop;
      changed = true;
    }
    if (!changed) continue;
    fo.coverage = familyCoverage(fo.family, names);
    const left = names.find((n) => !n.exhausted);
    fo.exhausted = left === undefined;
    if (left === undefined) delete fo.stop;
    else fo.stop = left.stop;
  }
  // A family that holds a name stopped at its cap keeps that flood as it is: the exempt rows never join its tally, so
  // the caller who filled the cap stays the one named however many rows the install read beside it.
  for (const { tallies, spentRows } of slices) {
    const capFilled = new Set(
      tallies.filter((t) => t.tally.entries.some((e) => !whole.has(e.name))).map((t) => t.tally),
    );
    for (const p of spentRows) if (!capFilled.has(p.tally)) tallyFlood(p.tally, p.name, p.rows, p.events);
    for (const { family, tally } of tallies) {
      const flood = floodOf(family, tally, deps.keyed, true, whole);
      if (flood !== null) flooded.push(flood);
    }
  }

  for (const fo of outcomes) {
    if (fo.stop !== undefined) receipt.partial(STOP_REASON[fo.stop]);
    if (!fo.exhausted) receipt.undrained();
  }
  if (deniedByRole) receipt.deniedAction("cloudtrail:LookupEvents");
  if (denied && !anyPage) receipt.fail("AccessDenied");

  if (opts.controls?.c1b) {
    const write = outcomes.find((o) => o.family === "write_sample");
    const r = evalC1b({
      account: ctx.account,
      region,
      write_count_25h: writeCount,
      capped: write === undefined || !write.exhausted,
      median_daily: opts.controls.c1b.median_daily,
      ...(opts.controls.c1b.warm_days === undefined ? {} : { warm_days: opts.controls.c1b.warm_days }),
    });
    receipt.control(r, "WriteStreamQuiet");
    controls.push(r);
  }

  if (orgTrailStarved) starvedNames += 1;
  const starved: EventReadStarve | undefined =
    starvedNames === 0
      ? undefined
      : {
          names: starvedNames,
          slices: starvedSlices,
          throttles,
          tamper: orgTrailStarved || starvedSlices.includes("tamper"),
        };
  const finished = receipt.finish();
  const principal = prior.get("identity");
  return {
    receipt: finished,
    window,
    horizon: horizonOf(window.to, deliveryBound()),
    families: outcomes,
    unique_events: seen.size,
    write_count_25h: writeCount,
    ...(finished.reached_from !== undefined ? { reached_from: finished.reached_from } : {}),
    controls,
    org_trail: orgTrail,
    pressure: { ...(starved === undefined ? {} : { starved }), flooded },
    ...(keySweep === undefined ? {} : { key_sweep: keySweep }),
    ...(principal === undefined
      ? {}
      : {
          principal_read: {
            names: [...principal.values()].map((p) => p.outcome),
            rows: [...principal.values()].reduce((n, p) => n + p.outcome.rows, 0),
          },
        }),
    budget_left: {
      calls: ctx.budget.api_calls.remaining,
      seconds:
        ctx.budget.deadline_ms === undefined
          ? null
          : Math.max(0, Math.round((ctx.budget.deadline_ms - ctx.clock.now()) / 1000)),
    },
  };
}
