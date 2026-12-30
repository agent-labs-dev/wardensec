import {
  AthenaClient,
  GetQueryExecutionCommand,
  GetQueryResultsCommand,
  StartQueryExecutionCommand,
  StopQueryExecutionCommand,
} from "@aws-sdk/client-athena";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CollectorReceipt, sha256Hex } from "../../model/index.js";
import { FakeClock } from "./__fixtures__/clock.js";
import {
  ACCOUNT,
  abortingOnSleep,
  abortingOnWait,
  accessDenied,
  HOME_REGION,
  hungCall,
  makeCtx,
  neverAnswers,
  onTimers,
  throttled,
} from "./__fixtures__/context.js";
import {
  BRUTE_IP,
  CLOUD_IP,
  defaultAnswers,
  ENI_PUBLIC,
  LOG_REGION,
  mockAthena,
  offlineAthenaClients,
  SCANNER_IP,
  TOR_PEER_IP,
  UNKNOWN_PEER_IP,
} from "./__fixtures__/flowlogs.js";
import { collectFlowLogs, type FlowLogsDeps, type FlowLogsOptions, POLL_MS, QUERY_WALL_MS } from "./flowlogs.js";
import {
  BRUTE_CONNECTIONS_MIN,
  BRUTE_PORTS_MAX,
  bytesBucket,
  EGRESS_PEERS_PER_INTERFACE,
  EgressPeerRow,
  EPHEMERAL_FLOOR,
  FLOW_COLUMNS,
  FOLLOWUP_LIMIT,
  FOLLOWUP_MAX_HOURS,
  FollowUpRefused,
  FollowUpRow,
  flowFollowUpQuery,
  flowQuery,
  foldRows,
  INBOUND_FLOWS_MIN,
  InboundPortRow,
  NAMED_FLOWS_MIN,
  NAMED_PORTS,
  PRIVILEGED_PORTS,
  partitionDays,
  QUERY_LIMIT,
  REPLY_SOURCES_MIN,
  REPLY_SRCPORTS_MAX,
  SHAPE_COLUMNS,
  SOURCE_FLOWS_MIN,
  SOURCE_PORTS_MIN,
  shapeOf,
  shapeRow,
} from "./flowlogs-queries.js";
import type { RawPage } from "./types.js";
import { ApiCallBudget } from "./types.js";

const athena = mockClient(AthenaClient);
const NOW = "2026-09-08T06:00:00.000Z";
const keyed = (v: string): string => sha256Hex(`k|${v}`).slice(0, 32);
const deps: FlowLogsDeps = {
  clients: offlineAthenaClients(),
  keyed,
  classify: (ip) => (ip === CLOUD_IP ? "aws_cloud" : ip === TOR_PEER_IP ? "tor_exit" : "unknown"),
};
const OPTS: FlowLogsOptions = {
  now: NOW,
  bucket: "example-flowlogs-123456789012",
  workgroup: "wardensec",
  database: "wardensec",
  table: "vpc_flow_logs",
  window_hours: 25,
  scan_budget_bytes: 5 * 2 ** 30,
};

function apisOf(pages: RawPage[]): string[] {
  return pages.map((p) => p.source.api);
}

describe("flowlogs queries", () => {
  it("names the partition days a window touches and scopes the one query to the days, the window and inbound", () => {
    const w = { from: "2026-09-07T05:00:00.000Z", to: "2026-09-08T06:00:00.000Z" };
    expect(partitionDays(w)).toEqual(["2026/09/07", "2026/09/08"]);
    const q = flowQuery({ database: "wardensec", table: "vpc_flow_logs", window: w });
    // Every region the bucket holds: the row says which (log_region); nothing pins the cell's region.
    expect(q).not.toContain("region =");
    expect(q).toContain("SELECT region AS log_region");
    expect(q).toContain(`day IN ('2026/09/07', '2026/09/08')`);
    expect(q).toContain(`start >= ${Math.floor(Date.parse(w.from) / 1000)}`);
    expect(q).toContain(`dstport BETWEEN 1 AND ${EPHEMERAL_FLOOR - 1}`);
    // Private space on the source side is excluded, on the destination side required: inbound, inferred.
    expect(q).toContain("NOT (srcaddr LIKE '10.%'");
    expect(q).toContain("(dstaddr LIKE '10.%'");
    // One scan: every shape comes out of one GROUPING SETS pass, told apart by grouping().
    expect(q.match(/FROM "wardensec"\."vpc_flow_logs"/g)).toHaveLength(1);
    // the egress shape is one more grouping set in the same pass, not a second query.
    expect(q).toContain(
      "GROUP BY GROUPING SETS ((region, interface_id, dstport, protocol, action), (region, interface_id, dstport, srcaddr), (region, interface_id, dstaddr))",
    );
    expect(q).toContain("grouping(protocol, action, srcaddr) AS gs");
    // Replies to the estate's own connections are dropped from the inbound shape (accepted rows only), the rest is
    // floored except accepted knocks on low or named ports; a scan is refused ports.
    expect(q).toContain(
      `HAVING (min(gs) = 1 AND NOT (max(action) = 'ACCEPT' AND (max(priv) * 2 >= sum(flows) OR (max(sources) >= ${REPLY_SOURCES_MIN} AND max(srcports) <= ${REPLY_SRCPORTS_MAX})))`,
    );
    expect(q).toContain(
      `AND (sum(flows) >= ${INBOUND_FLOWS_MIN} OR (max(action) = 'ACCEPT' AND sum(flows) >= ${NAMED_FLOWS_MIN} AND (max(port) < ${PRIVILEGED_PORTS} OR max(port) IN (${NAMED_PORTS.join(", ")}))))`,
    );
    expect(q).toContain(`sum(CASE WHEN srcport < ${PRIVILEGED_PORTS} THEN 1 ELSE 0 END) AS priv`);
    expect(NAMED_PORTS).toContain(22);
    expect(NAMED_PORTS).toContain(5432);
    // The brute shape is the rule's contract: fifty accepted flows on one named port (the busiest of at most two), not
    // fifty flows summed over the source's ports — and attempts, not a session: a peer answering mostly from a
    // privileged port is a reply to a connection the estate opened, and fewer than BRUTE_CONNECTIONS_MIN source ports
    // is a few connections (one HTTPS session from a local 5985 logged every window read as a WinRM brute force).
    // The scan branch is untouched: refused ports alone.
    expect(q).toContain(
      `OR (min(gs) = 6 AND (sum(CASE WHEN rejected > 0 THEN 1 ELSE 0 END) >= ${SOURCE_PORTS_MIN} OR (max(flows - rejected) >= ${SOURCE_FLOWS_MIN} AND count(*) <= ${BRUTE_PORTS_MAX} AND max_by(port, flows - rejected) IN (${NAMED_PORTS.join(", ")}) AND sum(priv) * 2 < sum(flows) AND max_by(srcports, flows - rejected) >= ${BRUTE_CONNECTIONS_MIN})))`,
    );
    expect(BRUTE_CONNECTIONS_MIN).toBe(20);
    // The guards sit in the source clause alone: the inbound shape keeps its own reply test.
    const source = q.slice(q.indexOf("OR (min(gs) = 6"));
    expect(q.match(/sum\(priv\) \* 2 < sum\(flows\)/g)).toHaveLength(1);
    expect(q.match(/max_by\(srcports, flows - rejected\) >= /g)).toHaveLength(1);
    expect(source).toContain(`max_by(srcports, flows - rejected) >= ${BRUTE_CONNECTIONS_MIN}`);
    // The floor reads the judged port's source ports, not the larger of the two: a session on 5985 does not borrow
    // the twenty connections the same peer makes to our 443.
    expect(source).not.toContain("max(srcports) >= ");
    expect(q).toContain("max_by(port, flows - rejected) AS top_port");
    // Each shape capped separately: inbound busiest first, sources by refused ports first so a scanner never ranks
    // below a busy peer.
    expect(q).toContain("ORDER BY CASE WHEN q = 'source' THEN refused_ports END DESC NULLS LAST, flows DESC) AS rn");
    expect(q).toContain(`WHERE rn <= ${QUERY_LIMIT}`);
    expect(q).toContain(`SELECT ${FLOW_COLUMNS.join(", ")}`);
    expect(() => flowQuery({ database: "wardensec; drop", table: "t", window: w })).toThrow(/identifier/);
  });

  it("adds the egress shape to the same scan: connections the interface opened, its busiest peers, all counted", () => {
    const w = { from: "2026-09-07T05:00:00.000Z", to: "2026-09-08T06:00:00.000Z" };
    const q = flowQuery({ database: "wardensec", table: "vpc_flow_logs", window: w });
    expect(q.match(/FROM "wardensec"\."vpc_flow_logs"/g)).toHaveLength(1);
    expect(q.startsWith("WITH f AS (")).toBe(true);
    // Outbound: a private source, a public destination below the floor, from an unprivileged source port above the
    // destination port, accepted. A reply our service sends a client fails one half: it never counts as egress.
    const outbound = `(srcaddr LIKE '10.%'`;
    expect(q).toContain(outbound);
    expect(q).toContain(`NOT (dstaddr LIKE '10.%'`);
    expect(q).toContain(`srcport >= ${PRIVILEGED_PORTS} AND srcport > dstport AND action = 'ACCEPT'`);
    // Each direction lands in its own sets: inbound columns are null on an outbound flow and the reverse.
    expect(q).toContain("WHERE (gs IN (1, 6) AND port IS NOT NULL) OR (gs = 7 AND dstaddr IS NOT NULL)");
    expect(q).toContain("CASE WHEN gs = 1 THEN 'inbound_port' WHEN gs = 6 THEN 'source' ELSE 'egress_peer' END AS q");
    expect(q).toContain("    OR min(gs) = 7");
    // The per-interface cut keeps the busiest peers by bytes and says how many there were before it.
    expect(q).toContain("count(*) OVER (PARTITION BY q, log_region, interface_id) AS peers");
    expect(q).toContain(`WHERE q <> 'egress_peer' OR rk <= ${EGRESS_PEERS_PER_INTERFACE})`);
    expect(EGRESS_PEERS_PER_INTERFACE).toBe(20);
    // The query names no address of its own: the peer comes back as a cell and is classified in-process.
    expect(SHAPE_COLUMNS.egress_peer).toEqual([
      "log_region",
      "interface_id",
      "peer",
      "ports",
      "flows",
      "bytes",
      "packets",
      "peers",
    ]);
    expect(FLOW_COLUMNS.slice(-2)).toEqual(["peer", "peers"]);
  });

  it("parses an egress row fail-closed and buckets a volume by its power of two", () => {
    const [row] = foldRows(SHAPE_COLUMNS.egress_peer, [
      [LOG_REGION, ENI_PUBLIC, TOR_PEER_IP, "1", "4", "2048", "4", "9"],
    ]);
    expect(EgressPeerRow.safeParse(row).success).toBe(true);
    expect(EgressPeerRow.safeParse({ ...row, bytes: "lots" }).success).toBe(false);
    expect(EgressPeerRow.safeParse({ ...row, extra: "1" }).success).toBe(false);
    expect(shapeOf({ q: "egress_peer" })).toBe("egress_peer");
    expect(bytesBucket(0)).toBe(0);
    expect(bytesBucket(1)).toBe(0);
    expect(bytesBucket(2048)).toBe(11);
    expect(bytesBucket(2047)).toBe(10);
  });

  it("folds result rows by the header's column names, tells the shapes apart, and parses them fail-closed", () => {
    const rows = foldRows(
      ["log_region", "interface_id", "port", "protocol", "action", "flows", "sources", "bytes", "packets"],
      [
        ["eu-west-1", ENI_PUBLIC, "22", "6", "REJECT", "9", "3", "540", "9"],
        ["eu-west-1", ENI_PUBLIC, "70000", "6", "REJECT", "9", "3", "540", "9"],
      ],
    );
    expect(InboundPortRow.safeParse(rows[0]).success).toBe(true);
    expect(InboundPortRow.safeParse(rows[1]).success).toBe(false);

    const mixed = foldRows(FLOW_COLUMNS, [
      [
        "inbound_port",
        "eu-west-1",
        ENI_PUBLIC,
        "22",
        "6",
        "REJECT",
        undefined,
        "9",
        "3",
        "540",
        "9",
        "1",
        "1",
        "9",
        "22",
      ],
      [
        "source",
        "eu-west-1",
        ENI_PUBLIC,
        undefined,
        undefined,
        undefined,
        SCANNER_IP,
        "9",
        "1",
        "540",
        "9",
        "3",
        "3",
        "9",
        "22",
      ],
      ["neither", "eu-west-1", ENI_PUBLIC],
    ]);
    expect(mixed.map(shapeOf)).toEqual(["inbound_port", "source", undefined]);
    const inbound = shapeRow("inbound_port", mixed[0] as Record<string, string>);
    expect(Object.keys(inbound)).toEqual([...SHAPE_COLUMNS.inbound_port]);
    expect(InboundPortRow.safeParse(inbound).success).toBe(true);
    const source = shapeRow("source", mixed[1] as Record<string, string>);
    expect(Object.keys(source)).toEqual([...SHAPE_COLUMNS.source]);
    expect(source).not.toHaveProperty("q");
    expect(source).not.toHaveProperty("sources");
  });
});

describe("flowlogs collector", () => {
  beforeEach(() => athena.reset());
  afterEach(() => athena.reset());

  it("refuses the global scope", async () => {
    const { ctx, sink } = makeCtx();
    await expect(collectFlowLogs(ctx, deps, sink, OPTS)).rejects.toThrow(/bucket's region/);
  });

  it("runs the one query in the workgroup, keys and classifies every source, and emits one results page per shape", async () => {
    mockAthena(athena);
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "flowlogs",
      account: ACCOUNT,
      region: HOME_REGION,
      status: "OK",
      errors: [],
    });
    expect(r.rows).toEqual({ inbound_port: 4, source: 3, egress_peer: 3 });
    expect(r.bytes_scanned).toBe(1_200_000_000);
    expect(r.window).toEqual({ from: "2026-09-07T05:00:00.000Z", to: NOW });
    expect(apisOf(pages)).toEqual(["athena:GetQueryResults", "athena:GetQueryResults", "athena:GetQueryResults"]);
    const starts = athena.commandCalls(StartQueryExecutionCommand).map((c) => c.args[0].input);
    expect(starts).toHaveLength(1);
    expect(starts[0]?.WorkGroup).toBe("wardensec");
    expect(starts[0]?.QueryExecutionContext).toEqual({ Database: "wardensec", Catalog: "AwsDataCatalog" });
    expect(athena.commandCalls(StopQueryExecutionCommand)).toHaveLength(0);

    const inbound = pages[0]?.body as { query: string; rows: Record<string, unknown>[]; statistics: unknown };
    expect(inbound.query).toBe("inbound_port");
    expect(inbound.statistics).toEqual({ bytes_scanned: 1_200_000_000, rows: 4 });
    expect(inbound.rows[0]).toEqual({
      log_region: "eu-west-1",
      interface_id: ENI_PUBLIC,
      port: 22,
      protocol: "tcp",
      action: "REJECT",
      flows: 9347,
      sources: 312,
      bytes: 561000,
      packets: 9347,
      from: "2026-09-07T05:00:00.000Z",
      to: NOW,
    });
    const source = pages[1]?.body as { query: string; rows: Record<string, unknown>[]; statistics: unknown };
    expect(source.query).toBe("source");
    expect(source.statistics).toEqual({ bytes_scanned: 1_200_000_000, rows: 3 });
    expect(source.rows[0]).toEqual({
      log_region: "eu-west-1",
      interface_id: ENI_PUBLIC,
      src_h: keyed(SCANNER_IP),
      net_h: keyed("198.51.100.0/24"),
      src_class: "unknown",
      ports: 412,
      refused_ports: 410,
      flows: 980,
      rejected: 975,
      top_port: 22,
      bytes: 58000,
      from: "2026-09-07T05:00:00.000Z",
      to: NOW,
    });
    expect(source.rows[2]).toMatchObject({ src_h: keyed(CLOUD_IP), src_class: "aws_cloud" });
    // The egress page: one row per interface × peer class, the peers classified and dropped.
    const egress = pages[2]?.body as { query: string; rows: Record<string, unknown>[]; statistics: unknown };
    expect(egress.query).toBe("egress_peer");
    expect(egress.statistics).toEqual({ bytes_scanned: 1_200_000_000, rows: 3 });
    expect(egress.rows).toEqual([
      {
        log_region: "eu-west-1",
        interface_id: ENI_PUBLIC,
        peer_class: "aws_cloud",
        peers_count: 1,
        peers_total: 37,
        flows: 900,
        bytes: 880_000_000,
        bytes_bucket: bytesBucket(880_000_000),
        from: "2026-09-07T05:00:00.000Z",
        to: NOW,
      },
      {
        log_region: "eu-west-1",
        interface_id: ENI_PUBLIC,
        peer_class: "tor_exit",
        peers_count: 1,
        peers_total: 37,
        flows: 40,
        bytes: 2_400_000,
        bytes_bucket: 21,
        from: "2026-09-07T05:00:00.000Z",
        to: NOW,
      },
      {
        log_region: "eu-west-1",
        interface_id: ENI_PUBLIC,
        peer_class: "unknown",
        peers_count: 1,
        peers_total: 37,
        flows: 120,
        bytes: 5_200_000,
        bytes_bucket: 22,
        from: "2026-09-07T05:00:00.000Z",
        to: NOW,
      },
    ]);
    // No address, no query text, on any page.
    const text = JSON.stringify(pages.map((p) => p.body));
    for (const leaked of [SCANNER_IP, BRUTE_IP, CLOUD_IP, TOR_PEER_IP, UNKNOWN_PEER_IP, "SELECT", "srcaddr", '"peer":'])
      expect(text.includes(leaked)).toBe(false);
    for (const p of pages) expect(p.source.request).toMatchObject({ hours: 25 });
  });

  it("reads results across pages under one header", async () => {
    mockAthena(athena, { ...defaultAnswers(), pageSize: 2 });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(r.rows).toEqual({ inbound_port: 4, source: 3, egress_peer: 3 });
    expect(r.receipt.status).toBe("OK");
  });

  it("withholds flow coverage when no evidence row survives", async () => {
    const a = defaultAnswers();
    a.rows = {
      inbound_port: [[LOG_REGION, "bad", "22", "6", "ACCEPT", "1", "1", "1", "1"]],
      source: [],
      egress_peer: [],
    };
    mockAthena(athena, a);
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", next_token_exhausted: false });
    expect(r.rejected_rows).toBe(1);
  });

  it("a row the grammar refuses is dropped and counted, never partially kept", async () => {
    const a = defaultAnswers();
    a.rows = {
      ...a.rows,
      inbound_port: [...a.rows.inbound_port, ["eu-west-1", "not-an-eni", "22", "6", "ACCEPT", "1", "1", "1", "1"]],
    };
    mockAthena(athena, a);
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(r.rows.inbound_port).toBe(4);
    expect(r.rejected_rows).toBe(1);
    expect(r.receipt.errors).toEqual([{ api: "athena:GetQueryResults", code: "RowRejected", count: 1 }]);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", next_token_exhausted: false });
  });

  it("a query the workgroup's cutoff canceled is the configured cap: PARTIAL(HighVolumeSkipped), no page", async () => {
    const a = defaultAnswers();
    a.state = { State: "CANCELLED", StateChangeReason: "Query exceeded the bytes scanned cutoff" };
    mockAthena(athena, a);
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "HighVolumeSkipped" });
    expect(r.receipt.errors).toEqual([{ api: "athena:GetQueryExecution", code: "ScanCutoff", count: 1 }]);
    expect(r.rows).toEqual({ inbound_port: 0, source: 0, egress_peer: 0 });
    expect(apisOf(pages)).toEqual([]);
  });

  it("stops a running query at its share of the signed scan budget", async () => {
    const a = defaultAnswers();
    a.state = { State: "RUNNING" };
    mockAthena(athena, a);
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const result = await collectFlowLogs(ctx, deps, sink, { ...OPTS, scan_budget_bytes: a.bytes });
    expect(athena.commandCalls(StopQueryExecutionCommand)).toHaveLength(1);
    expect(result.receipt).toMatchObject({ status: "PARTIAL", reason: "HighVolumeSkipped" });
    expect(result.bytes_scanned).toBe(a.bytes);
    expect(pages).toHaveLength(0);
  });

  it("a query it could not stop is no clean cutoff: the receipt carries the refusal and names the action", async () => {
    const a = defaultAnswers();
    a.state = { State: "RUNNING" };
    const cut = async (refusal: Error) => {
      athena.reset();
      mockAthena(athena, a);
      athena.on(StopQueryExecutionCommand).rejects(refusal);
      const { ctx, sink } = makeCtx({ region: HOME_REGION });
      const r = await collectFlowLogs(ctx, deps, sink, { ...OPTS, scan_budget_bytes: a.bytes });
      expect(athena.commandCalls(StopQueryExecutionCommand).length).toBeGreaterThan(0);
      return r.receipt;
    };
    const denied = await cut(accessDenied());
    expect(denied).toMatchObject({ status: "PARTIAL", reason: "AccessDenied" });
    expect(denied.expected_actions_denied).toEqual(["athena:StopQueryExecution"]);
    expect(denied.errors).toContainEqual(expect.objectContaining({ api: "athena:StopQueryExecution" }));
    const failed = await cut(Object.assign(new Error("no"), { name: "InvalidRequestException" }));
    expect(failed).toMatchObject({ status: "PARTIAL", reason: "ReadFailed", expected_actions_denied: [] });
  });

  it("a query that scanned past this source's share is kept whole: the cutoff is the workgroup's, the share is logged", async () => {
    mockAthena(athena);
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectFlowLogs(ctx, deps, sink, { ...OPTS, scan_budget_bytes: 1_000_000_000 });
    expect(r.receipt).toMatchObject({ status: "OK", errors: [] });
    expect(r.rows).toEqual({ inbound_port: 4, source: 3, egress_peer: 3 });
    expect(r.bytes_scanned).toBe(1_200_000_000);
    expect(apisOf(pages)).toHaveLength(3);
  });

  it("a shape answering the row cap reads PARTIAL(HighVolumeSkipped); the other shape stands", async () => {
    const a = defaultAnswers();
    const row = a.rows.source[0] as readonly string[];
    a.rows = { ...a.rows, source: Array.from({ length: QUERY_LIMIT }, () => row) };
    mockAthena(athena, a);
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "HighVolumeSkipped", errors: [] });
    expect(r.rows).toEqual({ inbound_port: 4, source: QUERY_LIMIT, egress_peer: 3 });
  });

  it("a failed query FAILS the scope with its state named; a denied start names the action", async () => {
    const a = defaultAnswers();
    a.state = { State: "FAILED", StateChangeReason: "SYNTAX_ERROR" };
    mockAthena(athena, a);
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "ReadFailed" });
    expect(r.receipt.errors).toEqual([
      { api: "athena:GetQueryExecution", code: "QueryFAILED", count: 1 },
      { api: "athena:GetQueryExecution", code: "SetupQueryShape", count: 1 },
    ]);

    athena.reset();
    mockAthena(athena);
    athena.on(StartQueryExecutionCommand).rejects(accessDenied("AccessDeniedException"));
    const denied = await collectFlowLogs(makeCtx({ region: HOME_REGION }).ctx, deps, sink, OPTS);
    expect(denied.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      expected_actions_denied: ["athena:StartQueryExecution"],
    });
  });

  it("names the setup fault Athena refused a start for, beside the counted code", async () => {
    mockAthena(athena);
    athena
      .on(StartQueryExecutionCommand)
      .rejects(
        Object.assign(
          new Error(
            "The S3 location provided to save your query results is invalid. Please check your S3 location is correct and is in the same region and try again.",
          ),
          { name: "InvalidRequestException", $metadata: { httpStatusCode: 400 } },
        ),
      );
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "ReadFailed" });
    expect(r.receipt.errors.map((e) => e.code)).toEqual(["InvalidRequestException", "SetupResultsLocation"]);

    // A refusal that matches nothing in the vocabulary adds nothing.
    athena.reset();
    mockAthena(athena);
    athena.on(StartQueryExecutionCommand).rejects(
      Object.assign(new Error("Something else entirely"), {
        name: "InvalidRequestException",
        $metadata: { httpStatusCode: 400 },
      }),
    );
    const again = await collectFlowLogs(makeCtx({ region: HOME_REGION }).ctx, deps, sink, OPTS);
    expect(again.receipt.errors.map((e) => e.code)).toEqual(["InvalidRequestException"]);
  });

  it("stops the query when the step deadline passes while it runs", async () => {
    const a = defaultAnswers();
    a.state = { State: "RUNNING" };
    mockAthena(athena, a);
    const clock = new FakeClock();
    const { ctx, sink } = makeCtx({ region: HOME_REGION, clock, budget: { deadline_ms: clock.now() + 5_000 } });
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(athena.commandCalls(StopQueryExecutionCommand)).toHaveLength(1);
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "BudgetExhausted" });
    expect(r.receipt.errors).toContainEqual({ api: "athena:GetQueryExecution", code: "StepDeadline", count: 1 });
  });

  it("does not ask for the permission when a policy outside Warden's role refuses the start", async () => {
    for (const [message, cause] of [
      ["with an explicit deny in a service control policy", "ScpDeny"],
      ["because no service control policy allows the athena:StartQueryExecution action", "ScpDeny"],
      ["with an explicit deny in a VPC endpoint policy", "VpceDeny"],
      ["because no VPC endpoint policy allows the athena:StartQueryExecution action", "VpceDeny"],
    ] as const) {
      athena.reset();
      mockAthena(athena);
      athena.on(StartQueryExecutionCommand).rejects(accessDenied("AccessDeniedException", message));
      const { ctx, sink } = makeCtx({ region: HOME_REGION });
      const r = await collectFlowLogs(ctx, deps, sink, OPTS);
      expect(r.receipt).toMatchObject({ status: "FAILED", reason: "AccessDenied", expected_actions_denied: [] });
      expect(r.receipt.errors).toEqual([
        { api: "athena:StartQueryExecution", code: "AccessDeniedException", count: 1, cause },
      ]);
    }
  });

  it("stops the query when the run ends during a poll's backoff, on a refused poll, and with its calls spent", async () => {
    const running = () => {
      athena.reset();
      const a = defaultAnswers();
      a.state = { State: "RUNNING" };
      mockAthena(athena, a);
      return makeCtx({ region: HOME_REGION, clock: new FakeClock() });
    };
    const backoff = running();
    athena.on(GetQueryExecutionCommand).rejects(throttled());
    // The first wait is the poll's own; the second is the backoff after the throttle.
    backoff.ctx.signal = abortingOnWait(backoff.clock, 2);
    const r = await collectFlowLogs(backoff.ctx, deps, backoff.sink, OPTS);
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "BudgetExhausted" });
    expect(athena.commandCalls(StopQueryExecutionCommand)).toHaveLength(1);

    const refused = running();
    athena.on(GetQueryExecutionCommand).rejects(accessDenied());
    await collectFlowLogs(refused.ctx, deps, refused.sink, OPTS);
    expect(athena.commandCalls(StopQueryExecutionCommand)).toHaveLength(1);

    // The start and one poll spend the whole allowance; the stop still goes out.
    const spent = running();
    spent.ctx.budget.api_calls = new ApiCallBudget(2);
    await collectFlowLogs(spent.ctx, deps, spent.sink, OPTS);
    expect(athena.commandCalls(GetQueryExecutionCommand)).toHaveLength(1);
    expect(athena.commandCalls(StopQueryExecutionCommand)).toHaveLength(1);
  });

  it("sends no poll past the query's wall, a throttled one's retry included", async () => {
    mockAthena(athena);
    const { ctx, clock, sink } = makeCtx({ region: HOME_REGION });
    const wall = clock.now() + QUERY_WALL_MS;
    const polls: number[] = [];
    athena.on(GetQueryExecutionCommand).callsFake(() => {
      polls.push(clock.now());
      if (polls.length === 1) clock.advance(QUERY_WALL_MS - 2 * POLL_MS - 1);
      if (polls.length === 2) throw throttled();
      return { QueryExecution: { Status: { State: "RUNNING" } } };
    });
    await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(polls).toHaveLength(2);
    expect(Math.max(...polls)).toBeLessThan(wall);
    expect(athena.commandCalls(StopQueryExecutionCommand)).toHaveLength(1);
  });

  it.each([
    ["query's wall", QUERY_WALL_MS, undefined, "Timeout", "QueryWall"],
    ["step's deadline", 5_000, 5_000, "BudgetExhausted", "StepDeadline"],
  ])("stops the query at the %s while a poll is still out", async (_name, ends, step, reason, code) => {
    vi.useFakeTimers();
    try {
      mockAthena(athena);
      athena.on(GetQueryExecutionCommand).callsFake(neverAnswers);
      const { ctx, sink } = makeCtx({ region: HOME_REGION });
      onTimers(ctx);
      if (step !== undefined) ctx.budget.deadline_ms = Date.now() + step;
      const read = collectFlowLogs(ctx, deps, sink, OPTS);
      await vi.advanceTimersByTimeAsync(ends - 1);
      expect(athena.commandCalls(StopQueryExecutionCommand)).toHaveLength(0);
      await vi.advanceTimersByTimeAsync(1);
      expect(athena.commandCalls(StopQueryExecutionCommand)).toHaveLength(1);
      expect((await read).receipt).toMatchObject({
        status: "FAILED",
        reason,
        errors: [{ api: "athena:GetQueryExecution", code, count: 1 }],
      });
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    [GetQueryExecutionCommand, "athena:GetQueryExecution"],
    [GetQueryResultsCommand, "athena:GetQueryResults"],
  ] as const)("names the read that was refused, not the start that succeeded: %#", async (command, action) => {
    for (const [message, denied] of [
      ["not authorized", [action]],
      ["with an explicit deny in a service control policy", []],
    ] as const) {
      athena.reset();
      mockAthena(athena);
      athena.on(command as typeof GetQueryResultsCommand).rejects(accessDenied("AccessDeniedException", message));
      const { ctx, sink } = makeCtx({ region: HOME_REGION });
      const { receipt } = await collectFlowLogs(ctx, deps, sink, OPTS);
      expect(receipt).toMatchObject({ status: "FAILED", reason: "AccessDenied", expected_actions_denied: denied });
      expect(receipt.errors).toMatchObject([{ api: action, code: "AccessDeniedException" }]);
    }
  });

  it("counts the most a query reported scanning once, however its polling ended", async () => {
    const scanned = 123_456;
    const reading = async (after: () => object) => {
      athena.reset();
      mockAthena(athena);
      let polls = 0;
      athena.on(GetQueryExecutionCommand).callsFake(() => {
        polls += 1;
        const Statistics = { DataScannedInBytes: scanned };
        return polls === 1 ? { QueryExecution: { Status: { State: "RUNNING" }, Statistics } } : after();
      });
      const { ctx, sink } = makeCtx({ region: HOME_REGION });
      const read = await collectFlowLogs(ctx, deps, sink, { ...OPTS, scan_budget_bytes: 2 * scanned });
      return { bytes: read.bytes_scanned, stops: athena.commandCalls(StopQueryExecutionCommand).length };
    };
    const state = (State: string, bytes?: number) => () => ({
      QueryExecution: { Status: { State }, Statistics: { DataScannedInBytes: bytes } },
    });
    const refused = () => {
      throw accessDenied();
    };
    expect(await reading(refused)).toEqual({ bytes: scanned, stops: 1 });
    // Still running at the wall, its later polls naming no count.
    expect(await reading(state("RUNNING"))).toEqual({ bytes: scanned, stops: 1 });
    expect(await reading(state("SUCCEEDED", scanned + 1))).toEqual({ bytes: scanned + 1, stops: 0 });
    expect(await reading(state("FAILED", scanned))).toEqual({ bytes: scanned, stops: 0 });
    expect(await reading(state("RUNNING", 2 * scanned))).toEqual({ bytes: 2 * scanned, stops: 1 });
  });

  it("leaves a query that ended by itself alone", async () => {
    for (const State of ["SUCCEEDED", "FAILED", "CANCELLED"]) {
      athena.reset();
      mockAthena(athena, { ...defaultAnswers(), state: { State } });
      const { ctx, sink } = makeCtx({ region: HOME_REGION });
      await collectFlowLogs(ctx, deps, sink, OPTS);
      expect(athena.commandCalls(StopQueryExecutionCommand), State).toHaveLength(0);
    }
  });

  it("stops the query when the run is aborted while it runs", async () => {
    const a = defaultAnswers();
    a.state = { State: "RUNNING" };
    mockAthena(athena, a);
    const { ctx, sink } = makeCtx({ region: HOME_REGION, clock: new FakeClock() });
    ctx.signal = abortingOnSleep(ctx.clock);
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(athena.commandCalls(StopQueryExecutionCommand)).toHaveLength(1);
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "BudgetExhausted" });
  });

  it("stops the query at the abort while a poll is still out, and drops what the poll answers later", async () => {
    mockAthena(athena, defaultAnswers());
    const poll = hungCall();
    athena.on(GetQueryExecutionCommand).callsFake(poll.send);
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    ctx.signal = poll.signal;
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "BudgetExhausted" });
    const signalOf = (args: readonly unknown[] | undefined) =>
      (args?.[1] as { abortSignal?: AbortSignal } | undefined)?.abortSignal;
    expect(signalOf(athena.commandCalls(GetQueryExecutionCommand)[0]?.args)?.aborted).toBe(true);
    // The stop goes out under a signal of its own.
    expect(signalOf(athena.commandCalls(StopQueryExecutionCommand)[0]?.args)?.aborted).toBe(false);
    expect(await poll.fail()).toEqual([]);
    expect(athena.commandCalls(StopQueryExecutionCommand)).toHaveLength(1);
  });

  it("ends a results page still out at the abort, and leaves the finished query alone", async () => {
    mockAthena(athena, defaultAnswers());
    const page = hungCall();
    athena.on(GetQueryResultsCommand).callsFake(page.send);
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    ctx.signal = page.signal;
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "BudgetExhausted" });
    expect(await page.fail()).toEqual([]);
    expect(athena.commandCalls(StopQueryExecutionCommand)).toHaveLength(0);
  });

  it("waits for the id of a query whose start is out at the abort, then stops it", async () => {
    mockAthena(athena, defaultAnswers());
    const stop = new AbortController();
    athena.on(StartQueryExecutionCommand).callsFake(async () => {
      stop.abort();
      await new Promise((resolve) => setTimeout(resolve, 5));
      return { QueryExecutionId: "started-late" };
    });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    ctx.signal = stop.signal;
    await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(athena.commandCalls(GetQueryExecutionCommand)).toHaveLength(0);
    expect(athena.commandCalls(StopQueryExecutionCommand).map((c) => c.args[0].input)).toEqual([
      { QueryExecutionId: "started-late" },
    ]);
  });
});

describe("flowlogs egress folding and follow-up reads", () => {
  beforeEach(() => athena.reset());
  afterEach(() => athena.reset());

  it("folds peers of one class on one interface into one row, the busiest peers counted, the total kept", async () => {
    const a = defaultAnswers();
    a.rows = {
      ...a.rows,
      egress_peer: [
        [LOG_REGION, ENI_PUBLIC, TOR_PEER_IP, "1", "10", "1000", "10", "120"],
        [LOG_REGION, ENI_PUBLIC, "192.0.2.67", "1", "5", "3000", "5", "120"],
        [LOG_REGION, ENI_PUBLIC, "not-an-address", "1", "5", "3000", "5", "120"],
      ],
    };
    const tor = new Set([TOR_PEER_IP, "192.0.2.67"]);
    mockAthena(athena, a);
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectFlowLogs(
      ctx,
      { ...deps, classify: (ip) => (tor.has(ip) ? "tor_exit" : "unknown") },
      sink,
      OPTS,
    );
    expect(r.rows.egress_peer).toBe(1);
    expect(r.rejected_rows).toBe(1);
    expect(r.receipt.errors).toEqual([{ api: "athena:GetQueryResults", code: "RowRejected", count: 1 }]);
    const egress = pages[2]?.body as { rows: Record<string, unknown>[] };
    expect(egress.rows).toEqual([
      expect.objectContaining({
        peer_class: "tor_exit",
        peers_count: 2,
        peers_total: 120,
        flows: 15,
        bytes: 4000,
        bytes_bucket: 11,
      }),
    ]);
  });

  it("an egress shape answering the row cap reads PARTIAL(HighVolumeSkipped)", async () => {
    const a = defaultAnswers();
    const row = a.rows.egress_peer[0] as readonly string[];
    a.rows = { ...a.rows, egress_peer: Array.from({ length: QUERY_LIMIT }, () => row) };
    mockAthena(athena, a);
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectFlowLogs(ctx, deps, sink, OPTS);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "HighVolumeSkipped" });
  });

  const w = { from: "2026-09-08T01:00:00.000Z", to: "2026-09-08T06:00:00.000Z" };
  const base = { database: "wardensec", table: "vpc_flow_logs", window: w };

  it("flow.by_eni and flow.by_addr build one bounded aggregate over the exact value", () => {
    const byEni = flowFollowUpQuery({ ...base, target: { by: "eni", interface_id: ENI_PUBLIC } });
    expect(byEni).toContain(`AND interface_id = '${ENI_PUBLIC}'`);
    expect(byEni).toContain(`day IN ('2026/09/08')`);
    expect(byEni).toContain(`LIMIT ${FOLLOWUP_LIMIT}`);
    expect(byEni.match(/FROM "wardensec"\."vpc_flow_logs"/g)).toHaveLength(1);
    const byAddr = flowFollowUpQuery({ ...base, target: { by: "addr", address: SCANNER_IP } });
    expect(byAddr).toContain(`AND (srcaddr = '${SCANNER_IP}' OR dstaddr = '${SCANNER_IP}')`);
    const v6 = flowFollowUpQuery({ ...base, target: { by: "addr", address: "2001:db8::7" } });
    expect(v6).toContain("srcaddr = '2001:db8::7'");
    const [row] = foldRows(
      ["log_region", "interface_id", "dir", "peer", "port", "protocol", "action", "flows", "bytes", "packets"],
      [[LOG_REGION, ENI_PUBLIC, "in", SCANNER_IP, "22", "6", "REJECT", "9", "540", "9"]],
    );
    expect(FollowUpRow.safeParse(row).success).toBe(true);
    expect(FollowUpRow.safeParse({ ...row, dir: "sideways" }).success).toBe(false);
  });

  it("refuses an unsafe value or a window past six hours, and builds nothing", () => {
    const refused = (f: () => unknown): string | undefined => {
      try {
        f();
      } catch (e) {
        return e instanceof FollowUpRefused ? e.code : "other";
      }
      return undefined;
    };
    for (const address of [
      "198.51.100.7' OR '1'='1",
      "198.51.100.7 ",
      "999.1.1.1",
      "not-an-ip",
      "2001:DB8::7",
      "198.51.100.7;--",
      "",
    ])
      expect(
        refused(() => flowFollowUpQuery({ ...base, target: { by: "addr", address } })),
        address,
      ).toBe("FOLLOWUP_UNSAFE_VALUE");
    for (const interface_id of ["eni-XYZ", "eni-0a1b2c3d' --", "i-0a1b2c3d4e5f60718", ""])
      expect(
        refused(() => flowFollowUpQuery({ ...base, target: { by: "eni", interface_id } })),
        interface_id,
      ).toBe("FOLLOWUP_UNSAFE_VALUE");
    const long = { from: "2026-09-07T23:59:59.000Z", to: "2026-09-08T06:00:00.000Z" };
    expect(FOLLOWUP_MAX_HOURS).toBe(6);
    expect(
      refused(() => flowFollowUpQuery({ ...base, window: long, target: { by: "eni", interface_id: ENI_PUBLIC } })),
    ).toBe("FOLLOWUP_WINDOW");
    const backwards = { from: w.to, to: w.from };
    expect(
      refused(() => flowFollowUpQuery({ ...base, window: backwards, target: { by: "eni", interface_id: ENI_PUBLIC } })),
    ).toBe("FOLLOWUP_WINDOW");
    expect(() =>
      flowFollowUpQuery({ ...base, database: "x; drop", target: { by: "eni", interface_id: ENI_PUBLIC } }),
    ).toThrow(/identifier/);
  });
});
