import { gunzipSync } from "node:zlib";
import {
  GetQueryResultsCommand,
  StartQueryCommand,
  type StartQueryCommandOutput,
  StopQueryCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { z } from "zod";
import { parseUnknown } from "../../json/parse.js";
import { claimsDefend } from "../../model/defend-issuer.js";
import {
  EVENT_FAMILIES,
  EVENT_FAMILY_KEYS,
  type EventFamily,
  type EventFamilyCoverage,
  type EventKey,
  type EventNameOutcome,
  type EventReadStop,
  eventKey,
} from "../../model/event.js";
import { laneCarries, laneRouteId, RECON_NAMES, selectedReadKey } from "../../model/lane-forward.js";
import type { AccountId, ApiName, IsoDateTime, JsonValue, KeyedHash, Token } from "../../model/primitives.js";
import { ReceiptBuilder } from "../receipt.js";
import { deliveryBound, horizonOf } from "./cloudtrail-events.js";
import type { LogsClientFactory } from "./eks-audit.js";
import { foldRow, INSIGHTS_ENDED, type ResultRow } from "./eks-audit-queries.js";
import type { DenialCause } from "./errors.js";
import { jsonReady, pageBytes, pageDigest } from "./json.js";
import { noteDenied, pollQuery, STOP_REASON, type StopReason, sendOnce, stopQuery } from "./paginate.js";
import { type LookedUpEvent, parseTrailEvent, scrubTrailEvent } from "./trail-event.js";
import {
  EXCEPT_RECORDS_QUERY,
  KEY_RECORDS_QUERY,
  LAG_QUERY,
  LagRow,
  NameCountRow,
  RECORDS_QUERY,
  RecordRow,
  STREAM_QUERY_LIMIT,
  TOP_CALLER_QUERY,
  TopCallerRow,
  UNION_KEYS,
  UNION_NAME_COUNT_QUERY,
  UNION_RECORDS_QUERY,
} from "./trail-stream-queries.js";
import type { EventSourceFamily, EventSourceResult, PageSink, ScopeContext } from "./types.js";

// trail-stream reader: the organisation trail as CloudWatch Logs delivers it, read with Logs Insights in the hub
// account.

export const STREAM_API: ApiName = "logs:GetQueryResults";
export const STREAM_POLL_MS = 1000;
// One Insights query's wall; a query still running after it is stopped and the family names the timeout.
export const STREAM_QUERY_WALL_MS = 120_000;

export interface TrailStreamDeps {
  clients: LogsClientFactory;
  // The run's keyed hasher: a caller's ARN leaves this module only as its keyed hash.
  keyed?: (value: string) => KeyedHash;
}

export interface TrailStreamOptions {
  // The trail group name, or the exact group ARN when linked to the hub from another account.
  log_group: string;
  now: IsoDateTime;
  window_hours: number;
  families: readonly EventFamily[];
  // Bytes of Insights scan the read may spend (cloudtrail.trail_stream.max_gb_scanned_per_hour, per hour read).
  scan_budget_bytes: number;
  // Families whose busiest callers to name, per account (OBSERVABILITY-FIT 1.4); `self_principals_h` are the install's
  // own principals, as keyed hashes, never named as a family's busiest caller.
  top_callers?: readonly EventFamily[];
  self_principals_h?: readonly KeyedHash[];
  // The largest `stream_lag_s` the stored week of reads measured; absent until a week exists.
  stream_lag_week_max_s?: number | null;
}

// The busiest caller of a family in one account that is not the install itself.
export interface TopCaller {
  family: EventFamily;
  account: AccountId;
  principal_h: KeyedHash;
  rows: number;
}

// The stream's delivery as this read measured it.
export interface StreamLag {
  measured: boolean;
  records: number;
  p99_s: number | null;
  newest_age_s: number | null;
  delivery_bound_s: number;
  lagging: boolean;
}

export interface TrailStreamResult extends EventSourceResult {
  window: { from: IsoDateTime; to: IsoDateTime };
  // Where an absence check over this read stops: window end − the delivery bound.
  horizon: IsoDateTime;
  lag: StreamLag;
  bytes_scanned: number;
  rows: Partial<Record<EventFamily, number>>;
  top_callers: TopCaller[];
}

const StartOut = z.looseObject({ queryId: z.string().optional() });
const ResultsOut = z.looseObject({
  status: z.string().optional(),
  results: z.array(z.array(z.looseObject({ field: z.string().optional(), value: z.string().optional() }))).optional(),
  statistics: z.looseObject({ bytesScanned: z.number().optional() }).optional(),
});

type QueryOutcome =
  | { ok: true; rows: ResultRow[]; bytes: number }
  | { ok: false; stop: StopReason; code?: Token; cause?: DenialCause };

// A read that stops here stops every read after it.
const HALTS: ReadonlySet<EventReadStop> = new Set(["AccessDenied", "NotFound", "SecondsBudget"]);

// `defend` has no names: it is every event that claims to be Defend's, by the AWS-written session issuer or the worn
// source identity; the audit (src/defend/audit.ts) decides which claims are true.
const inFamily = (family: EventFamily, e: LookedUpEvent): boolean =>
  family === "defend" ? claimsDefend(e.CloudTrailEvent) : EVENT_FAMILY_KEYS[family].includes(keyOf(e));

function keyOf(e: LookedUpEvent): EventKey {
  return eventKey(e.EventSource ?? "", e.EventName);
}

function hoursBefore(to: IsoDateTime, hours: number): IsoDateTime {
  return new Date(Date.parse(to) - hours * 3_600_000).toISOString();
}

function epochSeconds(iso: IsoDateTime): number {
  return Math.floor(Date.parse(iso) / 1000);
}

// A family whose read stopped before its names were counted: every name undrained, with the stop.
function stoppedFamily(family: EventFamily, stop: EventReadStop): EventFamilyCoverage {
  return {
    family,
    status: "PARTIAL",
    reason: STOP_REASON[stop],
    names: EVENT_FAMILIES[family].map((name) => ({ name, pages: 0, rows: 0, exhausted: false, stop })),
  };
}

function eventRow(raw: string): LookedUpEvent | null {
  const parsed = parseTrailEvent(raw);
  if (parsed === null) return null;
  const { event, scrubbed } = scrubTrailEvent(parsed);
  return {
    EventId: event.eventID,
    EventName: event.eventName,
    EventTime: event.eventTime,
    EventSource: event.eventSource,
    ...(event.readOnly !== undefined ? { ReadOnly: event.readOnly } : {}),
    Resources: [],
    CloudTrailEvent: event,
    scrubbed,
  };
}

export async function collectTrailStream(
  ctx: ScopeContext,
  deps: TrailStreamDeps,
  sink: PageSink,
  opts: TrailStreamOptions,
): Promise<TrailStreamResult> {
  if (ctx.region === "global") throw new RangeError("trail-stream reads the log group in its own region");
  const region = ctx.region;
  const client = deps.clients.logs(ctx.account, region);
  const receipt = new ReceiptBuilder("trail-stream", { account: ctx.account, region }, ctx.clock);
  const bucket = `logs/${ctx.account}/${region}`;
  const window = { from: hoursBefore(opts.now, opts.window_hours), to: opts.now };
  const families: EventSourceFamily[] = [];
  const rows: Partial<Record<EventFamily, number>> = {};
  const top: TopCaller[] = [];
  let bytesScanned = 0;
  let lastQueryBytes = 0;
  let pageNo = 0;
  let halted: EventReadStop | null = null;
  // The bound in force: the stored week's largest measured lag, or 60 minutes until a week exists. Never this read's
  // own p99, which sees only records already delivered.
  const bound = deliveryBound(opts.stream_lag_week_max_s);

  const runQuery = async (queryString: string): Promise<QueryOutcome> => {
    const started = await sendOnce<z.infer<typeof StartOut>>(ctx, receipt, bucket, {
      api: "logs:StartQuery",
      send: async () =>
        StartOut.parse(
          (await client.send(
            new StartQueryCommand({
              ...(opts.log_group.startsWith("arn:")
                ? { logGroupIdentifiers: [opts.log_group] }
                : { logGroupName: opts.log_group }),
              startTime: epochSeconds(window.from),
              endTime: epochSeconds(window.to),
              queryString,
              limit: STREAM_QUERY_LIMIT,
            }),
          )) as StartQueryCommandOutput,
        ),
    });
    if (!started.ok) {
      noteDenied(receipt, started, "logs:StartQuery");
      return started;
    }
    const queryId = started.out.queryId;
    if (queryId === undefined) {
      receipt.error("logs:StartQuery", "QueryIdMissing");
      return { ok: false, stop: "Error", code: "QueryIdMissing" };
    }
    const wall = ctx.clock.now() + STREAM_QUERY_WALL_MS;
    // The most any poll has reported: the last answer may leave the count out.
    let scanned = 0;
    // CloudWatch Logs bills the query until it ends, so a poll that leaves before a terminal status stops it, whatever
    // ended the poll.
    let running = true;
    try {
      for (;;) {
        const r = await pollQuery<z.infer<typeof ResultsOut>>(ctx, receipt, bucket, {
          api: STREAM_API,
          wait_ms: STREAM_POLL_MS,
          wall_ms: wall,
          send: async (abortSignal) =>
            ResultsOut.parse(await client.send(new GetQueryResultsCommand({ queryId }), { abortSignal })),
        });
        if (!r.ok) return r;
        const status = r.out.status ?? "Unknown";
        scanned = Math.max(scanned, Math.round(r.out.statistics?.bytesScanned ?? 0));
        if (!INSIGHTS_ENDED.has(status)) {
          if (status === "Scheduled" || status === "Running") continue;
          receipt.error(STREAM_API, `Query${status}`);
          return { ok: false, stop: "Error" };
        }
        running = false;
        bytesScanned += scanned;
        lastQueryBytes = scanned;
        if (status === "Complete") return { ok: true, rows: (r.out.results ?? []).map(foldRow), bytes: scanned };
        receipt.error(STREAM_API, `Query${status}`);
        return { ok: false, stop: status === "Timeout" ? "Timeout" : "Error" };
      }
    } finally {
      if (running) {
        await stopQuery(ctx, receipt, bucket, {
          api: "logs:StopQuery",
          send: async (abortSignal) =>
            (await client.send(new StopQueryCommand({ queryId }), { abortSignal })).success === true,
        });
        // AWS bills a stopped query for what it scanned: charge at least a full scan at the last known cost.
        bytesScanned += Math.max(scanned, lastQueryBytes);
      }
    }
  };

  // A query is never started that the budget cannot pay for at the last scan's cost.
  const affordable = (): boolean => bytesScanned + lastQueryBytes <= opts.scan_budget_bytes;

  const settle = (r: Exclude<QueryOutcome, { ok: true }>, first: boolean): EventReadStop => {
    if (first && (r.stop === "AccessDenied" || r.stop === "NotFound")) receipt.fail(STOP_REASON[r.stop]);
    else receipt.partial(STOP_REASON[r.stop]);
    return r.stop;
  };

  const emit = async (
    request: Record<string, Token | number | boolean>,
    body: Record<string, JsonValue>,
    n: number,
  ) => {
    pageNo += 1;
    const ready = jsonReady(body);
    receipt.page(pageBytes(ready), n);
    await sink({
      collector: "trail-stream",
      source: {
        api: STREAM_API,
        account: ctx.account,
        region,
        page: pageNo,
        response_sha256: pageDigest(ready),
        request,
      },
      observed_at: new Date(ctx.clock.now()).toISOString(),
      items: n,
      body: ready,
    });
  };

  const parseRows = <T>(schema: z.ZodType<T>, raw: readonly ResultRow[]): T[] =>
    raw.flatMap((row) => {
      const p = schema.safeParse(row);
      if (p.success) return [p.data];
      receipt.error(STREAM_API, "RowRejected");
      return [];
    });

  // The lag first: one small aggregate, so a stream that stopped delivering is known whatever the families cost.
  const lag: StreamLag = {
    measured: false,
    records: 0,
    p99_s: null,
    newest_age_s: null,
    delivery_bound_s: bound,
    lagging: false,
  };
  const lagRead = await runQuery(LAG_QUERY);
  if (!lagRead.ok) {
    const stop = settle(lagRead, true);
    if (HALTS.has(stop)) halted = stop;
  } else {
    const r = parseRows(LagRow, lagRead.rows)[0];
    lag.measured = r !== undefined;
    lag.records = r?.n ?? 0;
    // This window's p99 is a measurement for the manifest, never the bound: it holds only records already delivered.
    lag.p99_s = r?.p99_ms === undefined ? null : Math.max(0, r.p99_ms / 1000);
    lag.newest_age_s =
      r?.newest_ms === undefined || lag.records === 0 ? null : Math.max(0, (Date.parse(opts.now) - r.newest_ms) / 1000);
    lag.lagging = lag.newest_age_s === null || lag.newest_age_s > lag.delivery_bound_s;
    if (lag.lagging) receipt.partial("DeliveryLag");
  }

  // The stop a read about to start must name, or null when it may start.
  const gate = (): EventReadStop | null => {
    if (halted === null && !affordable()) {
      halted = "ByteBudget";
      receipt.partial("ByteBudget");
    }
    return halted;
  };
  const failed = (r: Exclude<QueryOutcome, { ok: true }>, first: boolean): EventReadStop => {
    const stop = settle(r, first);
    if (HALTS.has(stop)) halted = stop;
    return stop;
  };

  // The named families: one union read, split by key on the answer. Rows are counted per key once each, however many
  // reads return them.
  const named = opts.families.filter((f) => f !== "write_sample");
  const wantedKeys = UNION_KEYS.filter((k) => named.some((f) => EVENT_FAMILY_KEYS[f].includes(k)));
  const unionEvents: LookedUpEvent[] = [];
  const readByKey = new Map<EventKey, number>();
  const unionIds = new Set<string>();
  let unionLoss = false;
  const take = (raw: readonly ResultRow[]) => {
    const records = parseRows(RecordRow, raw);
    if (records.length < raw.length) unionLoss = true;
    for (const r of records) {
      const e = eventRow(r["@message"]);
      if (e === null) {
        unionLoss = true;
        receipt.error(STREAM_API, "RecordUnparsed");
        continue;
      }
      if (unionIds.has(e.EventId)) continue;
      unionIds.add(e.EventId);
      unionEvents.push(e);
      const key = keyOf(e);
      readByKey.set(key, (readByKey.get(key) ?? 0) + 1);
    }
  };
  // Per key: the window's total when counted, and the stop of a key left undrained.
  let totals: ReadonlyMap<EventKey, number> | null = null;
  const keyStop = new Map<EventKey, EventReadStop>();
  let countStop: EventReadStop = "PageBudget";
  let unionStop: EventReadStop | null = null;
  let unionCapped = false;
  if (named.length > 0) {
    unionStop = gate();
    const first = unionStop === null ? await runQuery(UNION_RECORDS_QUERY) : null;
    if (first !== null && !first.ok) unionStop = failed(first, !lag.measured);
    else if (first !== null) {
      take(first.rows);
      unionCapped = first.rows.length >= STREAM_QUERY_LIMIT;
      if (unionCapped) totals = await refill();
    }
  }

  // At the cap: count every key, then read every undrained key that one read can hold whole.
  async function refill(): Promise<ReadonlyMap<EventKey, number> | null> {
    const stop = gate();
    if (stop !== null) {
      countStop = stop;
      return null;
    }
    const counted = await runQuery(UNION_NAME_COUNT_QUERY);
    if (!counted.ok) {
      countStop = failed(counted, false);
      return null;
    }
    const counts = new Map<EventKey, number>();
    const parsed = parseRows(NameCountRow, counted.rows);
    if (parsed.length < counted.rows.length) unionLoss = true;
    for (const c of parsed) {
      const key = eventKey(c.eventSource, c.eventName);
      counts.set(key, (counts.get(key) ?? 0) + c.n);
    }
    const short = (k: EventKey) => (readByKey.get(k) ?? 0) < (counts.get(k) ?? 0);
    const flood = UNION_KEYS.reduce((a, b) => ((counts.get(b) ?? 0) > (counts.get(a) ?? 0) ? b : a));
    const rest = UNION_KEYS.reduce((sum, k) => (k === flood ? sum : sum + (counts.get(k) ?? 0)), 0);
    if (rest < STREAM_QUERY_LIMIT && wantedKeys.some((k) => k !== flood && short(k)) && gate() === null) {
      const r = await runQuery(EXCEPT_RECORDS_QUERY[flood] as string);
      if (r.ok) take(r.rows);
      else failed(r, false);
    }
    for (const k of wantedKeys) {
      if (!short(k)) continue;
      if ((counts.get(k) ?? 0) > STREAM_QUERY_LIMIT) {
        keyStop.set(k, "PageBudget");
        continue;
      }
      const s = gate();
      if (s !== null) {
        keyStop.set(k, s);
        continue;
      }
      const r = await runQuery(KEY_RECORDS_QUERY[k] as string);
      if (r.ok) take(r.rows);
      else keyStop.set(k, failed(r, false));
    }
    return counts;
  }

  // A named family's coverage: under the cap every name drained; at the cap a name drained when the rows read for its
  // keys are every row the counts say the window holds for them (a key the counts do not list holds none).
  function namedCoverage(family: EventFamily): EventFamilyCoverage {
    if (unionStop !== null) return stoppedFamily(family, unionStop);
    if (unionLoss) {
      receipt.partial("SchemaRejected");
      receipt.undrained();
      return stoppedFamily(family, "Error");
    }
    const keys = EVENT_FAMILY_KEYS[family];
    const names = EVENT_FAMILIES[family].map((name): EventNameOutcome => {
      const own = keys.filter((k) => k.endsWith(`|${name}`));
      const rows = own.reduce((n, k) => n + (readByKey.get(k) ?? 0), 0);
      if (!unionCapped) return { name, pages: 1, rows, exhausted: true };
      const short = own.find((k) => totals === null || (readByKey.get(k) ?? 0) < (totals.get(k) ?? 0));
      if (short === undefined) return { name, pages: 1, rows, exhausted: true };
      return { name, pages: 1, rows, exhausted: false, stop: keyStop.get(short) ?? countStop };
    });
    if (names.every((n) => n.exhausted)) return { family, status: "OK", names };
    receipt.partial("PaginationIncomplete");
    return { family, status: "PARTIAL", reason: "PaginationIncomplete", names };
  }

  // The write sample: every write, newest first, to the cap. It has no names to vouch for.
  const sample: { read: boolean; events: LookedUpEvent[]; coverage: EventFamilyCoverage | null } = {
    read: false,
    events: [],
    coverage: null,
  };
  if (opts.families.includes("write_sample")) {
    const family: EventFamily = "write_sample";
    const stop = gate();
    const read = stop === null ? await runQuery(RECORDS_QUERY[family]) : null;
    if (read === null) sample.coverage = stoppedFamily(family, stop ?? "Error");
    else if (!read.ok) sample.coverage = stoppedFamily(family, failed(read, named.length === 0 && !lag.measured));
    else {
      sample.read = true;
      for (const r of parseRows(RecordRow, read.rows)) {
        const e = eventRow(r["@message"]);
        if (e === null) receipt.error(STREAM_API, "RecordUnparsed");
        else sample.events.push(e);
      }
      const lost = sample.events.length < read.rows.length;
      if (lost) {
        receipt.undrained();
        receipt.partial("SchemaRejected");
      }
      const capped = read.rows.length >= STREAM_QUERY_LIMIT;
      if (capped) receipt.partial("PaginationIncomplete");
      sample.coverage = lost
        ? stoppedFamily(family, "Error")
        : capped
          ? { family, status: "PARTIAL", reason: "PaginationIncomplete", names: [] }
          : { family, status: "OK", names: [] };
    }
  }

  // Pages and coverage in the order the families were asked; a record two families hold is paged once, first.
  const seen = new Set<string>();
  for (const family of opts.families) {
    const isSample = family === "write_sample";
    const coverage = isSample ? (sample.coverage ?? stoppedFamily(family, "Error")) : namedCoverage(family);
    if (isSample ? sample.read : unionStop === null) {
      const own = isSample ? sample.events : unionEvents.filter((e) => inFamily(family, e));
      const events = own.filter((e) => !seen.has(e.EventId));
      for (const e of events) seen.add(e.EventId);
      rows[family] = events.length;
      await emit(
        { family, query: "records", hours: opts.window_hours },
        { Family: family, From: window.from, To: window.to, Events: events.map((e) => jsonReady(e)) },
        events.length,
      );
    }
    families.push({ family, coverage });
  }

  // The busiest non-install caller per account, for each family asked: keyed before it leaves, never named.
  const self = new Set(opts.self_principals_h ?? []);
  for (const family of opts.top_callers ?? []) {
    if (halted !== null || deps.keyed === undefined || !affordable()) break;
    const r = await runQuery(TOP_CALLER_QUERY[family]);
    if (!r.ok) {
      settle(r, false);
      continue;
    }
    const best = new Map<AccountId, TopCaller>();
    for (const row of parseRows(TopCallerRow, r.rows)) {
      const principal_h = deps.keyed(row["userIdentity.arn"]);
      if (self.has(principal_h)) continue;
      const have = best.get(row.recipientAccountId);
      if (have === undefined || row.n > have.rows) {
        best.set(row.recipientAccountId, { family, account: row.recipientAccountId, principal_h, rows: row.n });
      }
    }
    top.push(...[...best.values()].sort((a, b) => (a.account < b.account ? -1 : a.account > b.account ? 1 : 0)));
  }

  return {
    receipt: receipt.finish(),
    families,
    window,
    horizon: horizonOf(window.to, lag.delivery_bound_s),
    lag,
    bytes_scanned: bytesScanned,
    rows,
    top_callers: top,
  };
}

// ---- the lane's events/ objects as the tick's source (to) ----
//
// The event lane (src/lane/drain.ts) writes every admitted event once, in `events/<yyyy>/<mm>/<dd>/<hh>/<cycle>-<seq>
// .ndjson.gz`, one JSON line per event with the envelope as EventBridge delivered it.

export const LANE_API: ApiName = "s3:GetObject";
// One object is one drained batch (10 messages per receive, a few receives per batch); far below this.
export const LANE_OBJECT_MAX_BYTES = 16 * 1024 * 1024;

/** Thrown by a lane reader for an object over LANE_OBJECT_MAX_BYTES: refused, never read as one of ours. */
export class LaneObjectTooLarge extends Error {
  override readonly name = "LaneObjectTooLarge";
}
const TOO_LARGE = Symbol("too large");
// A window's objects: about 60 cycles an hour, a few batches each; a hostile flood is still bounded by this.
export const LANE_MAX_OBJECTS_PER_HOUR = 20_000;
// The whole read's budget, whatever the window: a flood of cheap denied writes from any watched account is drained and
// persisted, and the tick must not grow with it until it is killed (which would stop the watch for every account).
export const LANE_MAX_WINDOW_BYTES = 256 * 1024 * 1024;
export const LANE_MAX_WINDOW_EVENTS = 200_000;
// One page per this many events of a family, so no page body holds a family's whole window.
export const LANE_PAGE_EVENTS = 1_000;
// How late an event may reach an object and still be vouched for: CloudTrail's delivery to EventBridge plus the drain's
// cycle.
export const LANE_DELIVERY_BOUND_MINUTES = 20;
/** How far past the reader's clock an event time may lie and still count as the newest: AWS's clock and ours differ. */
export const LANE_EVENT_SKEW_MS = 5 * 60_000;
// Objects fetched at once: a few hundred an hour read one by one take minutes. Read and judged in key order still, so
// the budgets stop at the same object whatever order the fetches finish in.
export const LANE_GET_CONCURRENCY = 16;
// The drain's clock and the key's: an object is selected when it was written from this long before `from` on.
const LANE_KEY_SKEW_MS = 5 * 60_000;
const LANE_KEY = /^events\/\d{4}\/\d{2}\/\d{2}\/\d{2}\/\d{8}T\d{6}Z-[0-9a-f]{8}-\d{1,6}\.ndjson\.gz$/;
const LANE_ACCOUNT = /^\d{12}$/;
const LANE_REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;

/** The lane's objects under the install's state prefix: keys relative to it, as the drain writes them. */
export interface LaneObjectReader {
  list(prefix: string): Promise<readonly string[]>;
  get(key: string): Promise<Uint8Array>;
  /** One listing page under the prefix, in key order: its oldest keys, since every lane key begins with its time. */
  oldest?(prefix: string): Promise<readonly string[]>;
}

export interface LaneObjectsOptions {
  now: IsoDateTime;
  window_hours: number;
  families: readonly EventFamily[];
  /** Count selected management reads by source account and EventBridge region for Watch readback. */
  readManagementEvidence?: boolean;
  /** Retain source-route identity for the sweep’s delivery comparison. */
  routeEvidence?: boolean;
  /** LANE_DELIVERY_BOUND_MINUTES unless a test narrows it. */
  delivery_bound_minutes?: number;
  /** LANE_MAX_WINDOW_BYTES and LANE_MAX_WINDOW_EVENTS unless a test narrows them. */
  max_window_bytes?: number;
  max_window_events?: number;
}

export interface LaneObjectsResult extends EventSourceResult {
  /** The window the families vouch for: from `now - window_hours` to the delivery horizon (`now - bound`). */
  window: { from: IsoDateTime; to: IsoDateTime };
  objects: number;
  rows: Partial<Record<EventFamily, number>>;
  /** `<account>:<eventId>` of every event read in the window, sorted. */
  lane_ids: string[];
  route_ids?: ReadonlySet<string>;
  selected_reads?: ReadonlyMap<string, ReadonlyMap<string, number>>;
  /** Every object of the window was listed and read. */
  complete: boolean;
  /** The newest event time read, at or before `now` plus LANE_EVENT_SKEW_MS; null when none was read whole. */
  newest: IsoDateTime | null;
}

function hourPrefixes(from: number, to: number): string[] {
  const out: string[] = [];
  for (let t = Math.floor(from / 3_600_000) * 3_600_000; t <= to; t += 3_600_000) {
    const d = new Date(t).toISOString();
    out.push(`events/${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/`);
  }
  return out;
}

// One object line: {v, queue, message_id, omitted, event: <envelope>}. Only the envelope's account and its detail (the
// CloudTrail record) are read; anything else in the line is ignored.
function laneLine(
  line: string,
): { account: AccountId; region: unknown; source: unknown; detailType: unknown; row: LookedUpEvent } | null {
  let v: unknown;
  try {
    v = parseUnknown(line);
  } catch {
    return null;
  }
  if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
  const env = (v as Record<string, unknown>).event;
  if (env === null || typeof env !== "object" || Array.isArray(env)) return null;
  const account = (env as Record<string, unknown>).account;
  const detail = (env as Record<string, unknown>).detail;
  if (typeof account !== "string" || !LANE_ACCOUNT.test(account)) return null;
  if (detail === null || typeof detail !== "object" || Array.isArray(detail)) return null;
  const row = eventRow(JSON.stringify(detail));
  return row === null
    ? null
    : {
        account: account as AccountId,
        region: (env as Record<string, unknown>).region,
        source: (env as Record<string, unknown>).source,
        detailType: (env as Record<string, unknown>)["detail-type"],
        row,
      };
}

// The drain's write time, from its key: events/YYYY/MM/DD/HH/<YYYYMMDDTHHMMSSZ>-<hex>-<n>.ndjson.gz.
function drainedAt(key: string): number {
  const stamp = key.slice(key.lastIndexOf("/") + 1, key.lastIndexOf("/") + 17);
  return Date.parse(
    `${stamp.slice(0, 4)}-${stamp.slice(4, 6)}-${stamp.slice(6, 8)}T${stamp.slice(9, 11)}:${stamp.slice(11, 13)}:${stamp.slice(13, 15)}Z`,
  );
}

/** The lane's objects as the tick's source. */
export async function collectLaneObjects(
  ctx: ScopeContext,
  deps: { lane: LaneObjectReader },
  sink: PageSink,
  opts: LaneObjectsOptions,
): Promise<LaneObjectsResult> {
  if (ctx.region === "global") throw new RangeError("the live-event reader's objects live in the hub's home region");
  const region = ctx.region;
  const receipt = new ReceiptBuilder("trail-stream", { account: ctx.account, region }, ctx.clock);
  const boundMs = (opts.delivery_bound_minutes ?? LANE_DELIVERY_BOUND_MINUTES) * 60_000;
  const from = Date.parse(hoursBefore(opts.now, opts.window_hours));
  const now = Date.parse(opts.now);
  const horizon = Math.max(from, now - boundMs);
  const window = { from: new Date(from).toISOString(), to: new Date(horizon).toISOString() };
  const events: { account: AccountId; row: LookedUpEvent }[] = [];
  const ids = new Set<string>();
  const routeIds = opts.routeEvidence === true || opts.readManagementEvidence === true ? new Set<string>() : undefined;
  const maxEvents = opts.max_window_events ?? LANE_MAX_WINDOW_EVENTS;
  const selectedReads = new Map<string, Map<string, number>>();
  let dropped = false;
  let objects = 0;
  let bytes = 0;
  let stop: EventReadStop | null = null;

  for (const prefix of hourPrefixes(from - LANE_KEY_SKEW_MS, now)) {
    if (stop !== null) break;
    let keys: readonly string[];
    try {
      receipt.call();
      keys = await deps.lane.list(prefix);
    } catch {
      receipt.error("s3:ListBucket" as ApiName, "ListFailed");
      stop = "Error";
      break;
    }
    const own = keys.filter((k) => k.startsWith(prefix) && LANE_KEY.test(k)).sort();
    if (own.length > LANE_MAX_OBJECTS_PER_HOUR) {
      stop = "PageBudget";
      break;
    }
    const due = own.filter((key) => {
      const at = drainedAt(key);
      return at >= from - LANE_KEY_SKEW_MS && at <= now;
    });
    for (let i = 0; i < due.length && stop === null; i += LANE_GET_CONCURRENCY) {
      const batch = due.slice(i, i + LANE_GET_CONCURRENCY);
      // Fetched together, unpacked one at a time: only one object's text is held at once, as before.
      const bodies = await Promise.all(
        batch.map(async (key) => {
          receipt.call();
          return await deps.lane.get(key).catch((e: unknown) => (e instanceof LaneObjectTooLarge ? TOO_LARGE : null));
        }),
      );
      for (const body of bodies) {
        // A read that failed may answer next time, and what the object holds is unknown: the window stops here.
        if (body === null) {
          receipt.error(LANE_API, "ObjectUnreadable");
          stop = "Error";
          break;
        }
        let text: string;
        try {
          if (body === TOO_LARGE) throw new LaneObjectTooLarge();
          text = gunzipSync(body, { maxOutputLength: LANE_OBJECT_MAX_BYTES }).toString("utf8");
        } catch (e) {
          // Larger than any batch the drain writes, or bytes that do not unpack: not one of ours, or one that is
          // damaged for good. It is refused by name and counted, so the window stays partial, and the read goes on:
          // one such object must not hide every healthy event beside it on each run until it leaves the window.
          const tooLarge = e instanceof LaneObjectTooLarge || (e as { code?: unknown }).code === "ERR_BUFFER_TOO_LARGE";
          dropped = true;
          receipt.rejectedRow(LANE_API, tooLarge ? "ObjectTooLarge" : "ObjectUnreadable");
          continue;
        }
        bytes += Buffer.byteLength(text, "utf8");
        if (bytes > (opts.max_window_bytes ?? LANE_MAX_WINDOW_BYTES)) {
          stop = "ByteBudget";
          break;
        }
        objects += 1;
        for (const line of text.split("\n")) {
          if (line === "") continue;
          const got = laneLine(line);
          if (got === null) {
            dropped = true;
            receipt.rejectedRow(LANE_API, "RecordUnparsed");
            continue;
          }
          const id = `${got.account}:${got.row.EventId}`;
          if (routeIds !== undefined) {
            if (typeof got.region !== "string" || !LANE_REGION.test(got.region)) {
              dropped = true;
              receipt.rejectedRow(LANE_API, "RecordUnparsed");
              continue;
            }
            const routeId = laneRouteId(got.account, got.region, got.row.EventId);
            if (routeIds.has(routeId)) continue;
            if (routeIds.size >= maxEvents) {
              stop = "PageBudget";
              break;
            }
            routeIds.add(routeId);
          }
          if (opts.readManagementEvidence === true && typeof got.region === "string" && got.row.ReadOnly === true) {
            const action = selectedReadKey(
              got.source,
              got.detailType,
              got.row.EventSource ?? "",
              got.row.EventName,
              got.row.CloudTrailEvent?.eventCategory,
            );
            const at = Date.parse(got.row.EventTime);
            if (action !== null && at >= from && at <= now) {
              const scope = `${got.account}|${got.region}`;
              const counts = selectedReads.get(scope) ?? new Map<string, number>();
              counts.set(action, (counts.get(action) ?? 0) + 1);
              selectedReads.set(scope, counts);
            }
          }
          if (ids.has(id)) continue;
          if (ids.size >= maxEvents) {
            stop = "PageBudget";
            break;
          }
          ids.add(id);
          events.push({ account: got.account, row: got.row });
        }
        if (stop !== null) break;
      }
      if (stop !== null) break;
    }
  }
  if (stop !== null) {
    receipt.partial(STOP_REASON[stop]);
    // Nothing read under a stopped budget is kept: an absence it would imply proves nothing, and the rows are dropped
    // with it so the memory goes too.
    events.length = 0;
  }

  const families: EventSourceFamily[] = [];
  const rows: Partial<Record<EventFamily, number>> = {};
  const paged = new Set<string>();
  let pageNo = 0;
  for (const family of opts.families) {
    if (stop !== null) {
      families.push({ family, coverage: stoppedFamily(family, stop) });
      continue;
    }
    const isSample = family === "write_sample";
    const own = events.filter(({ row }) => (isSample ? row.ReadOnly !== true : inFamily(family, row)));
    const fresh = own.flatMap(({ account, row }) => {
      const id = `${account}:${row.EventId}`;
      if (paged.has(id)) return [];
      paged.add(id);
      return [row];
    });
    rows[family] = fresh.length;
    // Bounded pages: one at least, so an empty family still has its receipt page.
    const chunks: LookedUpEvent[][] = [];
    for (let i = 0; i === 0 || i < fresh.length; i += LANE_PAGE_EVENTS)
      chunks.push(fresh.slice(i, i + LANE_PAGE_EVENTS));
    for (const chunk of chunks) {
      pageNo += 1;
      const body = jsonReady({
        Family: family,
        From: window.from,
        To: window.to,
        Events: chunk.map((e) => jsonReady(e)),
      });
      receipt.page(pageBytes(body), chunk.length);
      await sink({
        collector: "trail-stream",
        source: {
          api: LANE_API,
          account: ctx.account,
          region,
          page: pageNo,
          response_sha256: pageDigest(body),
          request: { family, query: "lane", hours: opts.window_hours },
        },
        observed_at: new Date(ctx.clock.now()).toISOString(),
        items: chunk.length,
        body,
      });
    }
    if (dropped) {
      families.push({ family, coverage: stoppedFamily(family, "Error") });
      continue;
    }
    if (isSample) {
      families.push({ family, coverage: { family, status: "OK", names: [] } });
      continue;
    }
    // Selected reads can be present, but a lane object read cannot prove their absence in any source scope.
    const names: EventNameOutcome[] = EVENT_FAMILIES[family].map((name) =>
      !RECON_NAMES.includes(name) && laneCarries(name, false)
        ? { name, pages: chunks.length, rows: own.filter(({ row }) => row.EventName === name).length, exhausted: true }
        : { name, pages: 0, rows: 0, exhausted: false, stop: "NotForwarded" },
    );
    const coverage: EventFamilyCoverage = names.every((x) => x.exhausted)
      ? { family, status: "OK", names }
      : { family, status: "PARTIAL", reason: STOP_REASON.NotForwarded, names };
    families.push({ family, coverage });
  }

  return {
    receipt: receipt.finish(),
    families,
    window,
    objects,
    rows,
    lane_ids: [...ids].sort(),
    ...(routeIds === undefined ? {} : { route_ids: routeIds }),
    ...(opts.readManagementEvidence === true ? { selected_reads: selectedReads } : {}),
    complete: stop === null && !dropped,
    newest: events.reduce<IsoDateTime | null>(
      (m, { row: e }) =>
        Date.parse(e.EventTime) <= now + LANE_EVENT_SKEW_MS && (m === null || Date.parse(e.EventTime) > Date.parse(m))
          ? e.EventTime
          : m,
      null,
    ),
  };
}
