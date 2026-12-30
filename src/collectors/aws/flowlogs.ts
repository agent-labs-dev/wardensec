import {
  type AthenaClient,
  GetQueryExecutionCommand,
  GetQueryResultsCommand,
  StartQueryExecutionCommand,
  StopQueryExecutionCommand,
} from "@aws-sdk/client-athena";
import { z } from "zod";
import type { IpClass } from "../../model/event.js";
import type { AccountId, ApiName, IsoDateTime, JsonValue, KeyedHash, Region, Token } from "../../model/primitives.js";
import { netPrefix } from "../../normalise/ipclass.js";
import { untrusted } from "../../obs/untrusted.js";
import { ReceiptBuilder } from "../receipt.js";
import type { DenialCause } from "./errors.js";
import {
  bytesBucket,
  EgressPeerRow,
  flowQuery,
  foldRows,
  InboundPortRow,
  inboundPortBody,
  QUERY_LIMIT,
  type QueryName,
  type QueryWindow,
  RESULTS_PAGE,
  type ResultRow,
  SHAPES,
  SourceRow,
  shapeOf,
  shapeRow,
} from "./flowlogs-queries.js";
import { jsonReady, pageBytes, pageDigest } from "./json.js";
import { noteDenied, pollQuery, STOP_REASON, type StopReason, sendOnce, stopQuery } from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// flowlogs collector (flowlogs row): the estate's own network sensor, read from the VPC flow logs it already delivers
// to a bucket, through Athena in the bucket's region. Polls are calls, never pages; only a results page carries a kind.

export const POLL_MS = 2_000;
export const QUERY_WALL_MS = 8 * 60_000;
export const ATHENA_CATALOG = "AwsDataCatalog";

export interface AthenaClientFactory {
  athena(account: AccountId, region: Region): AthenaClient;
}

export interface FlowLogsDeps {
  clients: AthenaClientFactory;
  // The run's keyed hasher and address classifier (run/composition.ts): what turns a source address into the three
  // facts a page may carry.
  keyed: (value: string) => KeyedHash;
  classify: (address: string) => IpClass;
}

export interface FlowLogsOptions {
  now: IsoDateTime;
  bucket: string;
  regions?: readonly Region[];
  workgroup: string;
  database: string;
  table: string;
  window_hours: number;
  // This source's equal share of sensors.flowlogs.max_gb_per_run, in bytes.
  scan_budget_bytes: number;
}

export interface FlowLogsResult extends CollectorResult {
  bucket: string;
  window: QueryWindow;
  bytes_scanned: number;
  rows: Record<QueryName, number>;
  // Rows the grammar refused, per shape: counted on the receipt too, never partially kept.
  rejected_rows: number;
}

const StartOut = z.looseObject({ QueryExecutionId: z.string().optional() });
const ExecutionOut = z.looseObject({
  QueryExecution: z
    .looseObject({
      Status: z.looseObject({ State: z.string().optional(), StateChangeReason: z.string().optional() }).optional(),
      Statistics: z.looseObject({ DataScannedInBytes: z.number().optional() }).optional(),
    })
    .optional(),
});
const ResultsOut = z.looseObject({
  NextToken: z.string().optional(),
  ResultSet: z
    .looseObject({
      Rows: z
        .array(z.looseObject({ Data: z.array(z.looseObject({ VarCharValue: z.string().optional() })).optional() }))
        .optional(),
      ResultSetMetadata: z
        .looseObject({ ColumnInfo: z.array(z.looseObject({ Name: z.string().optional() })).optional() })
        .optional(),
    })
    .optional(),
});

type QueryOutcome =
  | { ok: true; rows: ResultRow[]; bytes_scanned: number }
  | { ok: false; stop: StopReason; code: Token; cause?: DenialCause; cut?: boolean };

// The states Athena bills nothing after.
const ENDED: ReadonlySet<string> = new Set(["SUCCEEDED", "FAILED", "CANCELLED"]);

function hoursBefore(to: IsoDateTime, hours: number): IsoDateTime {
  return new Date(Date.parse(to) - hours * 3_600_000).toISOString();
}

// A cancelled query whose reason names bytes is the workgroup's cutoff, the configured cap on a bulk source.
function cutByCap(reason: string | undefined): boolean {
  return reason !== undefined && /byte|scan/i.test(reason);
}

// Athena names a setup fault in its message and nowhere else — a results location outside its region, a workgroup or
// table that is not there, files the table does not describe — under one error name for all of them.
const SETUP_FAULTS: readonly (readonly [RegExp, Token])[] = [
  [/S3 location .*query results|output ?location/i, "SetupResultsLocation"],
  [/work ?group .*(not found|does not exist|not exist)/i, "SetupWorkGroupMissing"],
  [
    /(table|database|schema|catalog) .*(not found|does not exist)|TABLE_NOT_FOUND|SCHEMA_NOT_FOUND/i,
    "SetupTableMissing",
  ],
  [/COLUMN_NOT_FOUND|SYNTAX_ERROR|TYPE_MISMATCH|INVALID_FUNCTION_ARGUMENT|INVALID_CAST/i, "SetupQueryShape"],
  [/HIVE_BAD_DATA|HIVE_CURSOR_ERROR|HIVE_INVALID|malformed/i, "SetupSourceFormat"],
  [/access denied|AccessDenied|not authorized|permission/i, "SetupDenied"],
];

function setupFault(text: string | undefined): Token | undefined {
  if (text === undefined) return undefined;
  for (const [re, token] of SETUP_FAULTS) if (re.test(text)) return token;
  return undefined;
}

function messageOf(err: unknown): string | undefined {
  const m = typeof err === "object" && err !== null ? (err as { message?: unknown }).message : undefined;
  return typeof m === "string" ? m : undefined;
}

export async function collectFlowLogs(
  ctx: ScopeContext,
  deps: FlowLogsDeps,
  sink: PageSink,
  opts: FlowLogsOptions,
): Promise<FlowLogsResult> {
  if (ctx.region === "global")
    throw new RangeError("flowlogs collector runs in the bucket's region, never on the global scope");
  const region: Region = ctx.region;
  const client = deps.clients.athena(ctx.account, region);
  const receipt = new ReceiptBuilder("flowlogs", { account: ctx.account, region }, ctx.clock);
  const bucket = `athena/${ctx.account}/${region}`;
  const window: QueryWindow = { from: hoursBefore(opts.now, opts.window_hours), to: opts.now };
  const pageNo = new Map<ApiName, number>();
  const rows: Record<QueryName, number> = { inbound_port: 0, source: 0, egress_peer: 0 };
  let bytesScanned = 0;
  let rejectedRows = 0;
  const finish = (): FlowLogsResult => ({
    receipt: receipt.finish(),
    bucket: opts.bucket,
    window,
    bytes_scanned: bytesScanned,
    rows,
    rejected_rows: rejectedRows,
  });

  const emit = async (
    api: ApiName,
    request: Record<string, Token | number | boolean>,
    body: Record<string, unknown>,
    items: number,
  ): Promise<void> => {
    const n = (pageNo.get(api) ?? 0) + 1;
    pageNo.set(api, n);
    const ready = jsonReady(body);
    const bytes = pageBytes(ready);
    receipt.page(bytes, items);
    await sink({
      collector: "flowlogs",
      source: { api, account: ctx.account, region, page: n, response_sha256: pageDigest(ready), request },
      observed_at: new Date(ctx.clock.now()).toISOString(),
      items,
      body: ready,
    });
  };

  // The one Athena query: start, poll the execution to a terminal state, read every results page, stop it if the wall
  // or the step deadline passes. The query text carries the table and the window, never an address.
  const runQuery = async (): Promise<QueryOutcome> => {
    const text = flowQuery({
      database: opts.database,
      table: opts.table,
      window,
      ...(opts.regions === undefined ? {} : { regions: opts.regions }),
    });
    let refusal: string | undefined;
    const started = await sendOnce<z.infer<typeof StartOut>>(ctx, receipt, bucket, {
      api: "athena:StartQueryExecution",
      send: async () => {
        try {
          return StartOut.parse(
            await client.send(
              new StartQueryExecutionCommand({
                QueryString: text,
                QueryExecutionContext: { Database: opts.database, Catalog: ATHENA_CATALOG },
                WorkGroup: opts.workgroup,
                ClientRequestToken: `${ctx.run_id}-flows-${region}`.slice(0, 128),
              }),
            ),
          );
        } catch (err) {
          refusal = messageOf(err);
          throw err;
        }
      },
    });
    if (!started.ok) {
      noteDenied(receipt, started, "athena:StartQueryExecution");
      // An InvalidRequestException is Athena refusing the setup, not the identity: a denial is already named.
      const fault = started.code === "InvalidRequestException" ? setupFault(refusal) : undefined;
      if (fault !== undefined) receipt.error("athena:StartQueryExecution", fault);
      return started;
    }
    const id = started.out.QueryExecutionId;
    if (id === undefined) {
      receipt.error("athena:StartQueryExecution", "QueryIdMissing");
      return { ok: false, stop: "Error", code: "QueryIdMissing" };
    }
    const wall = ctx.clock.now() + QUERY_WALL_MS;
    // The most the query has reported scanning, billed however its polling ends.
    let scanned = 0;
    // Athena bills the query until it ends, so a poll that leaves before a terminal state stops it, whatever ended the
    // poll.
    let running = true;
    try {
      for (;;) {
        const r = await pollQuery<z.infer<typeof ExecutionOut>>(ctx, receipt, bucket, {
          api: "athena:GetQueryExecution",
          wait_ms: POLL_MS,
          wall_ms: wall,
          send: async (abortSignal) =>
            ExecutionOut.parse(
              await client.send(new GetQueryExecutionCommand({ QueryExecutionId: id }), { abortSignal }),
            ),
        });
        if (!r.ok) return r;
        const status = r.out.QueryExecution?.Status;
        const state = status?.State ?? "UNKNOWN";
        scanned = Math.max(scanned, Math.round(r.out.QueryExecution?.Statistics?.DataScannedInBytes ?? 0));
        if (state === "QUEUED" || state === "RUNNING") {
          if (scanned < opts.scan_budget_bytes) continue;
          receipt.error("athena:GetQueryExecution", "ScanCutoff");
          return { ok: false, stop: "ByteBudget", code: "ScanCutoff", cut: true };
        }
        running = !ENDED.has(state);
        if (state === "SUCCEEDED") break;
        const cut = state === "CANCELLED" && cutByCap(status?.StateChangeReason);
        const code: Token = cut ? "ScanCutoff" : `Query${state}`;
        receipt.error("athena:GetQueryExecution", code);
        const fault = cut ? undefined : setupFault(status?.StateChangeReason);
        if (fault !== undefined) receipt.error("athena:GetQueryExecution", fault);
        return { ok: false, stop: cut ? "ByteBudget" : "Error", code, cut };
      }
    } finally {
      bytesScanned += scanned;
      if (running)
        await stopQuery(ctx, receipt, bucket, {
          api: "athena:StopQueryExecution",
          // Athena's answer is empty: having one is the confirmation.
          send: async (abortSignal) => {
            await client.send(new StopQueryExecutionCommand({ QueryExecutionId: id }), { abortSignal });
            return true;
          },
        });
    }
    // The results, a page at a time; the header row names the columns.
    let columns: string[] | undefined;
    const out: ResultRow[] = [];
    let token: string | undefined;
    for (;;) {
      const r = await sendOnce<z.infer<typeof ResultsOut>>(ctx, receipt, bucket, {
        api: "athena:GetQueryResults",
        send: async (abortSignal) =>
          ResultsOut.parse(
            await client.send(
              new GetQueryResultsCommand({ QueryExecutionId: id, MaxResults: RESULTS_PAGE, NextToken: token }),
              { abortSignal },
            ),
          ),
        interruptible: true,
      });
      if (!r.ok) {
        noteDenied(receipt, r, "athena:GetQueryResults");
        return r;
      }
      const raw = (r.out.ResultSet?.Rows ?? []).map((row) => (row.Data ?? []).map((d) => d.VarCharValue));
      if (columns === undefined) {
        const meta = (r.out.ResultSet?.ResultSetMetadata?.ColumnInfo ?? []).map((c) => c.Name ?? "");
        const header = raw[0];
        columns = meta.length > 0 && meta.every((c) => c !== "") ? meta : (header ?? []).map((c) => c ?? "");
        out.push(...foldRows(columns, raw.slice(1)));
      } else out.push(...foldRows(columns, raw));
      token = r.out.NextToken;
      if (token === undefined) break;
    }
    return { ok: true, rows: out, bytes_scanned: scanned };
  };

  const settle = (r: Exclude<QueryOutcome, { ok: true }>): void => {
    if (r.cut === true) {
      receipt.partial("HighVolumeSkipped");
      return;
    }
    const reason = STOP_REASON[r.stop];
    receipt.fail(reason);
    ctx.log.debug("collect.flowlogs.incomplete", {
      stop: r.stop,
      code: r.code === undefined ? null : untrusted(r.code),
    });
  };

  const refuse = (): void => {
    rejectedRows += 1;
    receipt.rejectedRow("athena:GetQueryResults");
  };

  const parseRows = <T>(schema: z.ZodType<T>, raw: readonly ResultRow[]): T[] => {
    const out: T[] = [];
    for (const row of raw) {
      const p = schema.safeParse(row);
      if (p.success) out.push(p.data);
      else refuse();
    }
    return out;
  };

  // The egress rows, one per interface × peer, folded per interface × peer class. A peer the address parser does not
  // read is refused like any row the grammar refuses.
  const egressBody = (parsed: readonly EgressPeerRow[]): Record<string, JsonValue>[] => {
    const groups = new Map<
      string,
      {
        log_region: string;
        interface_id: string;
        peer_class: IpClass;
        peers: number;
        flows: number;
        bytes: number;
        total: number;
      }
    >();
    for (const row of parsed) {
      if (netPrefix(row.peer) === null) {
        refuse();
        continue;
      }
      const peerClass = deps.classify(row.peer);
      const k = `${row.log_region}|${row.interface_id}|${peerClass}`;
      const g = groups.get(k) ?? {
        log_region: row.log_region,
        interface_id: row.interface_id,
        peer_class: peerClass,
        peers: 0,
        flows: 0,
        bytes: 0,
        total: 0,
      };
      g.peers += 1;
      g.flows += row.flows;
      g.bytes += row.bytes;
      g.total = Math.max(g.total, row.peers);
      groups.set(k, g);
    }
    return [...groups.entries()]
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(([, g]) => ({
        log_region: g.log_region,
        interface_id: g.interface_id,
        peer_class: g.peer_class,
        peers_count: g.peers,
        peers_total: g.total,
        flows: g.flows,
        bytes: g.bytes,
        bytes_bucket: bytesBucket(g.bytes),
        from: window.from,
        to: window.to,
      }));
  };

  if (ctx.budget.api_calls.remaining === 0) {
    receipt.partial("BudgetExhausted");
    receipt.pagesSkipped(1);
    return finish();
  }
  const r = await runQuery();
  if (!r.ok) {
    settle(r);
    return finish();
  }
  if (r.bytes_scanned > opts.scan_budget_bytes)
    ctx.log.warn("collect.flowlogs.over_share", {
      bytes_scanned: r.bytes_scanned,
      scan_budget_bytes: opts.scan_budget_bytes,
    });

  // The one result set, split by shape; a row naming no shape is refused like a row the grammar refuses.
  const byShape: Record<QueryName, ResultRow[]> = { inbound_port: [], source: [], egress_peer: [] };
  for (const row of r.rows) {
    const shape = shapeOf(row);
    if (shape === undefined) refuse();
    else byShape[shape].push(shapeRow(shape, row));
  }

  for (const name of SHAPES) {
    const raw = byShape[name];
    if (raw.length >= QUERY_LIMIT) receipt.partial("HighVolumeSkipped");
    let body: Record<string, JsonValue>[];
    if (name === "inbound_port") {
      body = parseRows(InboundPortRow, raw).map((row) => inboundPortBody(row, window));
    } else if (name === "egress_peer") {
      body = egressBody(parseRows(EgressPeerRow, raw));
    } else {
      body = parseRows(SourceRow, raw).flatMap((row) => {
        const prefix = netPrefix(row.srcaddr);
        if (prefix === null) {
          refuse();
          return [];
        }
        return [
          {
            log_region: row.log_region,
            interface_id: row.interface_id,
            src_h: deps.keyed(row.srcaddr),
            net_h: deps.keyed(prefix),
            src_class: deps.classify(row.srcaddr),
            ports: row.ports,
            refused_ports: row.refused_ports,
            flows: row.flows,
            rejected: row.rejected,
            top_port: row.top_port,
            bytes: row.bytes,
            from: window.from,
            to: window.to,
          },
        ];
      });
    }
    rows[name] = body.length;
    await emit(
      "athena:GetQueryResults",
      { query: name, hours: opts.window_hours },
      {
        query: name,
        bucket: opts.bucket,
        from: window.from,
        to: window.to,
        statistics: { bytes_scanned: r.bytes_scanned, rows: raw.length },
        rows: body,
      },
      body.length,
    );
  }
  return finish();
}
