import {
  CloudWatchLogsClient,
  DescribeLogStreamsCommand,
  type DescribeLogStreamsCommandInput,
  GetQueryResultsCommand,
  type GetQueryResultsCommandInput,
  StartQueryCommand,
  type StartQueryCommandInput,
  StopQueryCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EksAuditJoin } from "../../run/pages/eks-audit.js";
import { makeCtx, offlineClients } from "./__fixtures__/context.js";
import { collectEksAudit, type EksAuditOptions, HOURLY_WINDOW_HOURS, logGroupFor } from "./eks-audit.js";
import { AUDIT_CLASSES_QUERY, HOURLY_QUERIES, QUERY_TEXT, type QueryName } from "./eks-audit-queries.js";
import type { RawPage } from "./types.js";

// the hourly run reads a cluster's audit stream through narrow, fixed Logs Insights queries (rbac_write, awsauth_write,
// anonymous), over the newest hours only, on its own scan budget, and each query's rows are evidence of its own class
// and nothing else. The daily set (classes, RBAC use, authenticator) stays daily.

const logs = mockClient(CloudWatchLogsClient);
const REGION = "us-west-2";
const CLUSTER = "web";
const NOW = "2026-09-16T12:00:00.000Z";
const T0 = "2026-09-16 11:00:00.000";
const T1 = "2026-09-16 11:59:59.000";

type Row = { field: string; value: string }[];
const row = (o: Record<string, string>): Row => Object.entries(o).map(([field, value]) => ({ field, value }));

function classRow(over: Record<string, string>): Row {
  return row({
    "user.username": "alice",
    verb: "patch",
    "objectRef.resource": "clusterrolebindings",
    "annotations.authorization.k8s.io/decision": "allow",
    "responseStatus.code": "200",
    has_credential: "0",
    bound: "0",
    impersonated: "0",
    aws_auth: "0",
    controller_manager: "0",
    n: "3",
    first: T0,
    last: T1,
    sources: "1",
    ...over,
  });
}

const ROWS: Partial<Record<QueryName, Row[]>> = {
  probe: [row({ "@logStream": "kube-apiserver-audit-a", n: "4000", bytes: "60000000", first: T0, last: T1 })],
  // A deleted ClusterRoleBinding is an RBAC write and a delete: the hourly page carries the write only.
  rbac_write: [classRow({ verb: "delete" })],
  awsauth_write: [
    classRow({
      verb: "update",
      "objectRef.resource": "configmaps",
      "objectRef.namespace": "kube-system",
      aws_auth: "1",
    }),
  ],
  anonymous: [
    classRow({
      "user.username": "system:anonymous",
      verb: "get",
      "objectRef.resource": "pods",
      "objectRef.subresource": "exec",
      "annotations.authorization.k8s.io/decision": "forbid",
      "responseStatus.code": "403",
    }),
  ],
};

function install(bytesScanned = 60_000_000): StartQueryCommandInput[] {
  const started: StartQueryCommandInput[] = [];
  const queries = new Map<string, QueryName>();
  logs.on(DescribeLogStreamsCommand).callsFake((input: DescribeLogStreamsCommandInput) => {
    if (input.logGroupName !== logGroupFor(CLUSTER)) throw new Error("wrong group");
    return { logStreams: [{ logStreamName: `${input.logStreamNamePrefix}0` }] };
  });
  logs.on(StartQueryCommand).callsFake((input: StartQueryCommandInput) => {
    started.push(input);
    const name = (Object.keys(QUERY_TEXT) as QueryName[]).find((q) => QUERY_TEXT[q] === input.queryString);
    if (name === undefined) throw new Error("unknown query text");
    const id = `q-${started.length}`;
    queries.set(id, name);
    return { queryId: id };
  });
  logs.on(GetQueryResultsCommand).callsFake((input: GetQueryResultsCommandInput) => {
    const name = queries.get(input.queryId ?? "") as QueryName;
    const results = ROWS[name] ?? [];
    return { status: "Complete", results, statistics: { bytesScanned, recordsMatched: results.length } };
  });
  logs.on(StopQueryCommand).resolves({ success: true });
  return started;
}

function hourly(over: Partial<EksAuditOptions> = {}): EksAuditOptions {
  return {
    cluster: CLUSTER,
    now: NOW,
    window_hours: HOURLY_WINDOW_HOURS,
    streams: ["audit"],
    scan_budget_bytes: 2 * 2 ** 30,
    cadence: "hourly",
    ...over,
  };
}

const nameOf = (s: StartQueryCommandInput): QueryName =>
  (Object.keys(QUERY_TEXT) as QueryName[]).find((q) => QUERY_TEXT[q] === s.queryString) as QueryName;

describe("eks-audit hourly queries", () => {
  beforeEach(() => logs.reset());
  afterEach(() => logs.reset());

  it("are fixed texts over the audit stream, each narrower than the daily classes query, with its rows' shape", () => {
    // The fourth is self_admission: its own shape (the object's name and the impersonation target), pinned in
    // eks-audit.identity.test.ts; the three class slices keep the classes query's.
    expect([...HOURLY_QUERIES]).toEqual(["rbac_write", "awsauth_write", "anonymous", "self_admission"]);
    const [auditFilter, , , stats] = AUDIT_CLASSES_QUERY.split("\n");
    for (const q of HOURLY_QUERIES.filter((h) => h !== "self_admission")) {
      const text = QUERY_TEXT[q];
      const lines = text.split("\n");
      expect(lines[0]).toBe(auditFilter);
      expect(lines.at(-1)).toBe(stats);
      expect(text).not.toMatch(/\$\{|<|>/);
      expect(text.length).toBeLessThan(AUDIT_CLASSES_QUERY.length);
    }
    expect(QUERY_TEXT.rbac_write).toContain('objectRef.resource in ["clusterroles", "clusterrolebindings"');
    expect(QUERY_TEXT.awsauth_write).toContain("aws_auth and verb in");
    expect(QUERY_TEXT.anonymous).toContain('user.username = "system:anonymous"');
  });

  it("runs the probe and the four hourly queries over the newest hours, never the daily set", async () => {
    const started = install();
    const { ctx, sink, pages } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, hourly());
    expect(started.map(nameOf)).toEqual(["probe", "rbac_write", "awsauth_write", "anonymous", "self_admission"]);
    const span = (s: StartQueryCommandInput) => (s.endTime ?? 0) - (s.startTime ?? 0);
    expect(started.slice(1).every((s) => span(s) === HOURLY_WINDOW_HOURS * 3600)).toBe(true);
    expect(r.window?.hours).toBe(HOURLY_WINDOW_HOURS);
    expect(r.receipt.status).toBe("OK");
    expect(r.rows).toMatchObject({ rbac_write: 1, awsauth_write: 1, anonymous: 1, audit_classes: 0, rbac_use: 0 });
    const queries = pages.map((p) => (p.body as { query?: string }).query).filter((q) => q !== undefined);
    expect(queries).toEqual(["probe", "rbac_write", "awsauth_write", "anonymous", "self_admission"]);
  });

  it("each hourly page is evidence of its own class only", async () => {
    install();
    const { ctx, sink, pages } = makeCtx({ region: REGION });
    await collectEksAudit(ctx, { clients: offlineClients() }, sink, hourly());
    const join = new EksAuditJoin();
    const kinds = (q: string) =>
      pages
        .filter((p: RawPage) => (p.body as { query?: string }).query === q)
        .flatMap((p) => join.absorb(p).map((i) => i.kind));
    expect(kinds("rbac_write")).toEqual(["eksaudit.rbac_write"]);
    expect(kinds("awsauth_write")).toEqual(["eksaudit.awsauth_write"]);
    expect(kinds("anonymous")).toEqual(["eksaudit.anonymous"]);
  });

  it("spends its own hourly budget: a budget that buys no hour leaves the probe as the whole read, said so", async () => {
    const started = install(60_000_000);
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectEksAudit(
      ctx,
      { clients: offlineClients() },
      sink,
      hourly({ scan_budget_bytes: 70_000_000 }),
    );
    expect(started.map(nameOf)).toEqual(["probe"]);
    expect(r.window).toBeNull();
    expect(r.receipt.status).toBe("PARTIAL");
    expect(r.receipt.reason).toBe("HighVolumeSkipped");
  });
});
