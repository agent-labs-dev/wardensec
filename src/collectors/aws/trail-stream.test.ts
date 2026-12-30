import {
  CloudWatchLogsClient,
  GetQueryResultsCommand,
  type GetQueryResultsCommandInput,
  StartQueryCommand,
  type StartQueryCommandInput,
  StopQueryCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EVENT_FAMILIES, EventFamilyCoverage } from "../../model/event.js";
import type { KeyedHash } from "../../model/primitives.js";
import { CollectorReceipt } from "../../model/receipt.js";
import {
  ACCOUNT,
  abortingOnSleep,
  abortingOnWait,
  accessDenied,
  hungCall,
  makeCtx,
  neverAnswers,
  offlineClients,
  onTimers,
  throttled,
} from "./__fixtures__/context.js";
import { collectTrailStream, type TrailStreamOptions } from "./index.js";
import { STREAM_POLL_MS, STREAM_QUERY_WALL_MS } from "./trail-stream.js";
import {
  EXCEPT_RECORDS_QUERY,
  KEY_RECORDS_QUERY,
  LAG_QUERY,
  RECORDS_QUERY,
  STREAM_QUERY_LIMIT,
  TOP_CALLER_QUERY,
  UNION_NAME_COUNT_QUERY,
  UNION_RECORDS_QUERY,
} from "./trail-stream-queries.js";

// the trail stream read with Logs Insights. One constant union query for every named family (Insights bills a full scan
// per query) and one for the write sample, per-name vouching that a flood on one name cannot take from another whether
// it is older or newer, a per-scan byte budget that stops the read before a query it cannot pay for and charges a query
// stopped at its wall, and the busiest non-install caller per account, keyed.

const logs = mockClient(CloudWatchLogsClient);
const REGION = "us-east-1";
const GROUP = "aws-cloudtrail-logs-org";
const NOW = "2026-09-16T12:00:00.000Z";
const MEMBER = "210987654321";

type Row = { field: string; value: string }[];
const row = (o: Record<string, string>): Row => Object.entries(o).map(([field, value]) => ({ field, value }));

let ids = 0;
function record(name: string, source: string, over: Record<string, unknown> = {}): Row {
  ids += 1;
  return row({
    "@timestamp": "2026-09-16 11:30:00.000",
    "@message": JSON.stringify({
      eventVersion: "1.09",
      eventID: `00000000-0000-0000-0000-${String(ids).padStart(12, "0")}`,
      eventTime: "2026-09-16T11:30:00Z",
      eventName: name,
      eventSource: source,
      awsRegion: REGION,
      readOnly: false,
      recipientAccountId: MEMBER,
      userIdentity: { type: "AssumedRole", arn: `arn:aws:sts::${MEMBER}:assumed-role/ops/alice` },
      ...over,
    }),
  });
}

// A stream delivering on time: records in the window, the newest a minute old, p99 two minutes.
const ON_TIME: Row[] = [row({ n: "40", newest_ms: String(Date.parse("2026-09-16T11:59:00.000Z")), p99_ms: "120000" })];

interface Answers {
  lag?: Row[];
  records: Partial<Record<string, Row[]>>;
  counts?: Row[];
  callers?: Row[];
  bytes?: number;
  deny?: boolean;
  // A query text that never completes: it reports `stall_bytes` scanned while running.
  stall?: string;
  stall_bytes?: number;
}

// The answer a constant query text gets: `records` is keyed `union`, a family (the write sample), `key:<key>` or
// `except:<key>`. A text that is no constant throws.
function answerOf(a: Answers, text: string): Row[] {
  if (text === LAG_QUERY) return a.lag ?? ON_TIME;
  if (text === UNION_RECORDS_QUERY) return a.records.union ?? [];
  if (text === UNION_NAME_COUNT_QUERY) return a.counts ?? [];
  if (Object.values(TOP_CALLER_QUERY).includes(text)) return a.callers ?? [];
  for (const [label, table] of [
    ["", RECORDS_QUERY],
    ["key:", KEY_RECORDS_QUERY],
    ["except:", EXCEPT_RECORDS_QUERY],
  ] as const) {
    const hit = Object.entries(table).find(([, q]) => q === text)?.[0];
    if (hit !== undefined) return a.records[`${label}${hit}`] ?? [];
  }
  throw new Error("a query text that is not a constant");
}

function install(a: Answers): StartQueryCommandInput[] {
  const started: StartQueryCommandInput[] = [];
  const queries = new Map<string, Row[]>();
  logs.on(StartQueryCommand).callsFake((input: StartQueryCommandInput) => {
    if (a.deny === true) throw accessDenied("AccessDeniedException", "explicit deny in a service control policy");
    started.push(input);
    const id = `q-${started.length}`;
    queries.set(id, answerOf(a, input.queryString ?? ""));
    if (input.queryString === a.stall) stalled.add(id);
    return { queryId: id };
  });
  const stalled = new Set<string>();
  logs.on(GetQueryResultsCommand).callsFake((input: GetQueryResultsCommandInput) =>
    stalled.has(input.queryId ?? "")
      ? { status: "Running", results: [], statistics: { bytesScanned: a.stall_bytes ?? 0 } }
      : {
          status: "Complete",
          results: queries.get(input.queryId ?? "") ?? [],
          statistics: { bytesScanned: a.bytes ?? 1_000_000 },
        },
  );
  logs.on(StopQueryCommand).resolves({ success: true });
  return started;
}

function opts(over: Partial<TrailStreamOptions> = {}): TrailStreamOptions {
  return {
    log_group: GROUP,
    now: NOW,
    window_hours: 2,
    families: ["tamper", "identity"],
    scan_budget_bytes: 2 * 2 ** 30,
    ...over,
  };
}

const keyed = (v: string): KeyedHash => `${Buffer.from(v).toString("hex").padEnd(32, "0").slice(0, 32)}` as KeyedHash;

describe("trail-stream reader", () => {
  beforeEach(() => {
    logs.reset();
    ids = 0;
  });
  afterEach(() => logs.reset());

  it("stops the running query when the run is aborted", async () => {
    const started = install({ records: {} });
    const { ctx, sink } = makeCtx({ region: REGION });
    ctx.signal = abortingOnSleep(ctx.clock);
    await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts());
    expect(started).toHaveLength(1);
    expect(logs.commandCalls(StopQueryCommand)).toHaveLength(1);
  });

  it("stops the query at the abort while a poll is still out, and drops what the poll answers later", async () => {
    const started = install({ records: {} });
    const poll = hungCall();
    logs.on(GetQueryResultsCommand).callsFake(poll.send);
    const { ctx, sink } = makeCtx({ region: REGION });
    ctx.signal = poll.signal;
    const r = await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts());
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted" });
    expect(started).toHaveLength(1);
    expect(logs.commandCalls(StopQueryCommand)).toHaveLength(1);
    expect(await poll.fail()).toEqual([]);
  });

  it("stops the query when the run ends during a poll's backoff or its wait for a token, and on a refused poll", async () => {
    // The first wait is the poll's own, the second the backoff after a throttle, the third the drained bucket's.
    for (const [fail, nth] of [
      [throttled, 2],
      [throttled, 3],
      [accessDenied, undefined],
    ] as const) {
      logs.reset();
      const started = install({ records: {} });
      logs.on(GetQueryResultsCommand).callsFake(() => {
        throw fail();
      });
      const { ctx, sink, clock } = makeCtx({ region: REGION });
      if (nth !== undefined) ctx.signal = abortingOnWait(clock, nth);
      const r = await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts());
      expect(r.receipt.status).not.toBe("OK");
      expect(started).toHaveLength(1);
      expect(logs.commandCalls(StopQueryCommand)).toHaveLength(1);
    }
  });

  it("a query it could not stop is named in the receipt, with the action it was refused", async () => {
    install({ records: {}, stall: UNION_RECORDS_QUERY });
    logs.on(StopQueryCommand).rejects(accessDenied());
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts());
    expect(logs.commandCalls(StopQueryCommand)).toHaveLength(1);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "AccessDenied" });
    expect(r.receipt.expected_actions_denied).toEqual(["logs:StopQuery"]);
    expect(r.receipt.errors.map((e) => e.api)).toContain("logs:StopQuery");
  });

  it("spends the budget on what a running poll reported when the last answer leaves the count out", async () => {
    const started = install({ records: {} });
    const seen = new Set<string | undefined>();
    logs.on(GetQueryResultsCommand).callsFake(({ queryId }: GetQueryResultsCommandInput) => {
      if (seen.has(queryId)) return { status: "Complete", results: ON_TIME };
      seen.add(queryId);
      return { status: "Running", statistics: { bytesScanned: 1_000_000 } };
    });
    const { ctx, sink } = makeCtx({ region: REGION });
    const over = opts({ scan_budget_bytes: 1_000_000 });
    const r = await collectTrailStream(ctx, { clients: offlineClients() }, sink, over);
    expect(started.map((q) => q.queryString)).toEqual([LAG_QUERY]);
    expect(r.bytes_scanned).toBe(1_000_000);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "ByteBudget" });
  });

  it("names a stop CloudWatch did not confirm", async () => {
    const reading = async (success: boolean) => {
      logs.reset();
      install({ records: {}, stall: UNION_RECORDS_QUERY });
      logs.on(StopQueryCommand).resolves({ success });
      const { ctx, sink } = makeCtx({ region: REGION });
      return (await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts())).receipt;
    };
    const unconfirmed = { api: "logs:StopQuery", code: "StopUnconfirmed", count: 1 };
    expect((await reading(true)).errors).not.toContainEqual(unconfirmed);
    expect((await reading(false)).errors).toContainEqual(unconfirmed);
  });

  it("sends no poll past the query's wall, a throttled one's retry included", async () => {
    install({ records: {} });
    const { ctx, clock, sink } = makeCtx({ region: REGION });
    const wall = clock.now() + STREAM_QUERY_WALL_MS;
    const polls: number[] = [];
    logs.on(GetQueryResultsCommand).callsFake((input: GetQueryResultsCommandInput) => {
      if (input.queryId !== "q-1") return { status: "Complete", results: [] };
      polls.push(clock.now());
      if (polls.length === 1) clock.advance(STREAM_QUERY_WALL_MS - 2 * STREAM_POLL_MS - 1);
      if (polls.length === 2) throw throttled();
      return { status: "Running" };
    });
    await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts());
    expect(polls).toHaveLength(2);
    expect(Math.max(...polls)).toBeLessThan(wall);
    expect(logs.commandCalls(StopQueryCommand)).toHaveLength(1);
  });

  it.each([
    ["query's wall", STREAM_QUERY_WALL_MS, undefined, "Timeout", "QueryWall"],
    ["step's deadline", 5_000, 5_000, "BudgetExhausted", "StepDeadline"],
  ])("stops the query at the %s while a poll is still out", async (_name, ends, step, reason, code) => {
    vi.useFakeTimers();
    try {
      install({ records: {} });
      // Only the first query's poll hangs: a query that reached its own wall leaves the rest of the read to run.
      logs
        .on(GetQueryResultsCommand)
        .callsFake((input: GetQueryResultsCommandInput) =>
          input.queryId === "q-1" ? neverAnswers() : { status: "Complete", results: [] },
        );
      const { ctx, sink } = makeCtx({ region: REGION });
      onTimers(ctx);
      if (step !== undefined) ctx.budget.deadline_ms = Date.now() + step;
      const read = collectTrailStream(ctx, { clients: offlineClients() }, sink, opts());
      await vi.advanceTimersByTimeAsync(ends - 1);
      expect(logs.commandCalls(StopQueryCommand)).toHaveLength(0);
      await vi.advanceTimersByTimeAsync(1);
      expect(logs.commandCalls(StopQueryCommand)).toHaveLength(1);
      await vi.advanceTimersByTimeAsync(60_000);
      expect((await read).receipt).toMatchObject({
        status: "PARTIAL",
        reason,
        errors: [{ api: "logs:GetQueryResults", code, count: 1 }],
      });
    } finally {
      vi.useRealTimers();
    }
  });

  it("names the poll's own action when the poll is refused, not the start that succeeded", async () => {
    install({ records: {} });
    logs.on(GetQueryResultsCommand).rejects(accessDenied());
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts());
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      expected_actions_denied: ["logs:GetQueryResults"],
    });
  });

  it("sends an explicit linked group by ARN without also selecting a local name", async () => {
    const started = install({ records: {} });
    const { ctx, sink } = makeCtx({ region: REGION });
    const group = `arn:aws:logs:${REGION}:${MEMBER}:log-group:${GROUP}`;
    await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts({ log_group: group }));
    expect(started).toHaveLength(2);
    for (const query of started) {
      expect(query.logGroupIdentifiers).toEqual([group]);
      expect(query.logGroupName).toBeUndefined();
    }
  });

  it("queries every multipart write and credits its own S3 data-event receipt", async () => {
    const names = ["InitiateMultipartUpload", "UploadPart", "UploadPartCopy"];
    const started = install({
      records: {
        union: names.map((name) => record(name, "s3.amazonaws.com", { additionalEventData: { SSEApplied: "SSE_C" } })),
      },
    });
    const { ctx, sink, pages } = makeCtx({ region: REGION });
    const result = await collectTrailStream(
      ctx,
      { clients: offlineClients() },
      sink,
      opts({ families: ["object_data"] }),
    );
    expect(result.rows.object_data).toBe(3);
    for (const name of names) {
      expect(started[1]?.queryString).toContain(`"${name}"`);
      expect(result.families[0]?.coverage.names.find((r) => r.name === name)).toMatchObject({
        rows: 1,
        exhausted: true,
      });
    }
    expect(JSON.stringify(pages)).toContain("SSE_C");
  });

  it("reads every named family with one constant union query over the window, split by family, and pages the scrubbed records", async () => {
    const started = install({
      records: {
        union: [
          record("StopLogging", "cloudtrail.amazonaws.com"),
          record("CreateAccessKey", "iam.amazonaws.com", {
            responseElements: { accessKey: { accessKeyId: "AKIAEXAMPLE", secretAccessKey: "s3cr3t" } },
          }),
        ],
      },
    });
    const { ctx, sink, pages } = makeCtx({ region: REGION });
    const r = await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts({ families: ["tamper", "key"] }));
    // The lag aggregate first, then one union records query: one scan answers every named family.
    expect(started.map((s) => s.queryString)).toEqual([LAG_QUERY, UNION_RECORDS_QUERY]);
    expect(started.every((s) => s.logGroupName === GROUP)).toBe(true);
    expect(started[1]?.endTime).toBe(Date.parse(NOW) / 1000);
    expect((started[1]?.endTime ?? 0) - (started[1]?.startTime ?? 0)).toBe(2 * 3600);
    expect(CollectorReceipt.parse(r.receipt)).toMatchObject({ collector: "trail-stream", status: "OK" });
    // CreateAccessKey is filed under its own family, `key`, by its source and name.
    expect(r.rows).toEqual({ tamper: 1, key: 1 });
    for (const f of r.families) {
      expect(EventFamilyCoverage.parse(f.coverage).status).toBe("OK");
      expect(f.coverage.names.every((n) => n.exhausted)).toBe(true);
    }
    // The page reads like a LookupEvents page: the record parsed, the secret gone at the boundary.
    expect(pages.every((p) => p.collector === "trail-stream")).toBe(true);
    const text = JSON.stringify(pages);
    expect(text).toContain("StopLogging");
    expect(text).not.toContain("s3cr3t");
  });

  it.each([true, false])("withholds drainage after rejected rows, valid sibling present %s", async (mixed) => {
    const valid = record("StopLogging", "cloudtrail.amazonaws.com");
    const bad = [row({ "@message": "invalid" }), row({ "@message": "x".repeat(300_000) })];
    install({ records: { union: mixed ? [valid, ...bad] : bad, write_sample: bad } });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectTrailStream(
      ctx,
      { clients: offlineClients() },
      sink,
      opts({ families: ["tamper", "write_sample"] }),
    );
    expect(r.receipt).toMatchObject({ status: "PARTIAL", next_token_exhausted: false });
    expect(r.rows.tamper).toBe(Number(mixed));
    for (const { coverage } of r.families) {
      expect(coverage.status).toBe("PARTIAL");
      expect(coverage.names.some((n) => n.exhausted)).toBe(false);
    }
  });

  it("de-duplicates a record by event id across families and drops a message that is not a record", async () => {
    const dup = record("StopLogging", "cloudtrail.amazonaws.com");
    install({ records: { union: [dup, dup, row({ "@message": "not json" })] } });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts());
    expect(r.rows.tamper).toBe(1);
    expect(r.receipt.errors.some((e) => e.code === "RecordUnparsed")).toBe(true);
  });

  it("a flood on one name at the cap leaves only that name undrained: the name counts say which", async () => {
    const flood = Array.from({ length: STREAM_QUERY_LIMIT - 1 }, () =>
      record("UpdateTrail", "cloudtrail.amazonaws.com"),
    );
    const stop = record("StopLogging", "cloudtrail.amazonaws.com");
    const started = install({
      records: { union: [stop, ...flood] },
      counts: [
        row({ eventSource: "cloudtrail.amazonaws.com", eventName: "StopLogging", n: "1" }),
        row({ eventSource: "cloudtrail.amazonaws.com", eventName: "UpdateTrail", n: "25000" }),
      ],
    });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts({ families: ["tamper"] }));
    expect(started.map((s) => s.queryString)).toEqual([LAG_QUERY, UNION_RECORDS_QUERY, UNION_NAME_COUNT_QUERY]);
    const names = new Map(r.families[0]?.coverage.names.map((n) => [n.name, n]));
    expect(names.get("StopLogging")).toMatchObject({ exhausted: true, rows: 1 });
    expect(names.get("UpdateTrail")).toMatchObject({ exhausted: false, stop: "PageBudget" });
    // A name the window does not hold at all counted zero rows: it drained.
    expect(names.get("DeleteTrail")).toMatchObject({ exhausted: true, rows: 0 });
    expect(r.families[0]?.coverage).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete" });
    expect(r.receipt.status).toBe("PARTIAL");
    expect(EventFamilyCoverage.parse(r.families[0]?.coverage).names).toHaveLength(EVENT_FAMILIES.tamper.length);
  });

  it("a flood newer than the target: one scan excepting the flooding key reads every other key whole", async () => {
    // A member principal calls StopLogging, then floods denied DeleteTrail calls: the union answers only the flood.
    const flood = Array.from({ length: STREAM_QUERY_LIMIT }, () =>
      record("DeleteTrail", "cloudtrail.amazonaws.com", { errorCode: "AccessDenied" }),
    );
    const stop = record("StopLogging", "cloudtrail.amazonaws.com");
    const started = install({
      records: { union: flood, "except:cloudtrail.amazonaws.com|DeleteTrail": [stop] },
      counts: [
        row({ eventSource: "cloudtrail.amazonaws.com", eventName: "StopLogging", n: "1" }),
        row({ eventSource: "cloudtrail.amazonaws.com", eventName: "DeleteTrail", n: "40000" }),
      ],
    });
    const { ctx, sink, pages } = makeCtx({ region: REGION });
    const r = await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts({ families: ["tamper"] }));
    expect(started.map((s) => s.queryString)).toEqual([
      LAG_QUERY,
      UNION_RECORDS_QUERY,
      UNION_NAME_COUNT_QUERY,
      EXCEPT_RECORDS_QUERY["cloudtrail.amazonaws.com|DeleteTrail"],
    ]);
    const names = new Map(r.families[0]?.coverage.names.map((n) => [n.name, n]));
    expect(names.get("StopLogging")).toMatchObject({ exhausted: true, rows: 1 });
    expect(names.get("DeleteTrail")).toMatchObject({ exhausted: false, stop: "PageBudget" });
    expect(JSON.stringify(pages)).toContain("StopLogging");
  });

  it("two floods newer than the target: the undrained key is read alone, tamper first", async () => {
    const flood = [
      ...Array.from({ length: STREAM_QUERY_LIMIT / 2 }, () => record("DeleteTrail", "cloudtrail.amazonaws.com")),
      ...Array.from({ length: STREAM_QUERY_LIMIT / 2 }, () => record("CreateAccessKey", "iam.amazonaws.com")),
    ];
    const stop = record("StopLogging", "cloudtrail.amazonaws.com");
    const started = install({
      records: { union: flood, "key:cloudtrail.amazonaws.com|StopLogging": [stop] },
      counts: [
        row({ eventSource: "cloudtrail.amazonaws.com", eventName: "StopLogging", n: "1" }),
        row({ eventSource: "cloudtrail.amazonaws.com", eventName: "DeleteTrail", n: "30000" }),
        row({ eventSource: "iam.amazonaws.com", eventName: "CreateAccessKey", n: "20000" }),
      ],
    });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts({ families: ["tamper", "key"] }));
    expect(started.map((s) => s.queryString)).toEqual([
      LAG_QUERY,
      UNION_RECORDS_QUERY,
      UNION_NAME_COUNT_QUERY,
      KEY_RECORDS_QUERY["cloudtrail.amazonaws.com|StopLogging"],
    ]);
    const tamper = new Map(r.families[0]?.coverage.names.map((n) => [n.name, n]));
    expect(tamper.get("StopLogging")).toMatchObject({ exhausted: true, rows: 1 });
    const key = new Map(r.families[1]?.coverage.names.map((n) => [n.name, n]));
    expect(key.get("CreateAccessKey")).toMatchObject({ exhausted: false, stop: "PageBudget" });
  });

  it("a query stopped at its wall is charged a full scan: the read starts nothing it can no longer pay for", async () => {
    const started = install({
      records: {},
      bytes: 600_000_000,
      stall: UNION_RECORDS_QUERY,
      stall_bytes: 200_000_000,
    });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectTrailStream(
      ctx,
      { clients: offlineClients() },
      sink,
      opts({ families: ["tamper", "write_sample"], scan_budget_bytes: 1_500_000_000 }),
    );
    // lag 0.6 GB, the stalled union charged 0.6 GB (its last known scan cost, above the 0.2 GB it reported): the
    // write sample's 0.6 GB would pass 1.5 GB.
    expect(started.map((s) => s.queryString)).toEqual([LAG_QUERY, UNION_RECORDS_QUERY]);
    expect(r.bytes_scanned).toBe(1_200_000_000);
    expect(r.families[0]?.coverage).toMatchObject({ status: "PARTIAL", reason: "Timeout" });
    expect(r.families[1]?.coverage).toMatchObject({ status: "PARTIAL", reason: "ByteBudget" });
  });

  it("never starts a query its budget cannot pay for; every family left unread names the byte budget", async () => {
    const started = install({ records: {}, bytes: 900_000_000 });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectTrailStream(
      ctx,
      { clients: offlineClients() },
      sink,
      opts({ families: ["tamper", "identity", "write_sample"], scan_budget_bytes: 2_000_000_000 }),
    );
    // The lag aggregate and the union read: the write sample's scan would pass the cap.
    expect(started.map((s) => s.queryString)).toEqual([LAG_QUERY, UNION_RECORDS_QUERY]);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "ByteBudget" });
    expect(r.families.slice(0, 2).every((f) => f.coverage.status === "OK")).toBe(true);
    for (const f of r.families.slice(2)) {
      expect(f.coverage).toMatchObject({ status: "PARTIAL", reason: "ByteBudget" });
      expect(f.coverage.names.every((n) => !n.exhausted && n.stop === "ByteBudget")).toBe(true);
    }
  });

  it("a refused read fails the receipt, names the denial on every family, and starts nothing more", async () => {
    install({ records: {}, deny: true });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectTrailStream(ctx, { clients: offlineClients() }, sink, opts());
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "AccessDenied" });
    expect(r.families.flatMap((f) => f.coverage.names).every((n) => n.stop === "AccessDenied")).toBe(true);
  });

  it("names the busiest non-install caller of a family per account, by keyed hash only", async () => {
    const self = `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Hub/run`;
    install({
      records: {},
      callers: [
        row({ recipientAccountId: ACCOUNT, "userIdentity.arn": self, n: "900" }),
        row({ recipientAccountId: ACCOUNT, "userIdentity.arn": "arn:aws:iam::123456789012:user/bob", n: "40" }),
        row({ recipientAccountId: MEMBER, "userIdentity.arn": `arn:aws:sts::${MEMBER}:assumed-role/x/y`, n: "7" }),
        row({ recipientAccountId: MEMBER, "userIdentity.arn": `arn:aws:sts::${MEMBER}:assumed-role/x/z`, n: "3" }),
      ],
    });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectTrailStream(
      ctx,
      { clients: offlineClients(), keyed },
      sink,
      opts({ families: ["tamper"], top_callers: ["tamper"], self_principals_h: [keyed(self)] }),
    );
    expect(r.top_callers).toEqual([
      { family: "tamper", account: ACCOUNT, principal_h: keyed("arn:aws:iam::123456789012:user/bob"), rows: 40 },
      { family: "tamper", account: MEMBER, principal_h: keyed(`arn:aws:sts::${MEMBER}:assumed-role/x/y`), rows: 7 },
    ]);
    expect(JSON.stringify(r)).not.toContain("user/bob");
  });

  it("refuses the global scope", async () => {
    const { ctx, sink } = makeCtx();
    await expect(collectTrailStream(ctx, { clients: offlineClients() }, sink, opts())).rejects.toThrow(/own region/);
  });
});
