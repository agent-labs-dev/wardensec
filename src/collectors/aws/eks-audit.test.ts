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
import { DescribeClusterCommand, EKSClient } from "@aws-sdk/client-eks";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CLUSTER_LOG_OFF, CollectorReceipt } from "../../model/receipt.js";
import { budgetTruncations, SCAN_BUDGET_TRUNCATED } from "../budget.js";
import {
  ACCOUNT,
  abortingOnSleep,
  abortingOnWait,
  accessDenied,
  hungCall,
  makeCtx,
  neverAnswers,
  notFound,
  offlineClients,
  onTimers,
  throttled,
} from "./__fixtures__/context.js";
import { collectEksAudit, type EksAuditOptions, logGroupFor, POLL_MS, QUERY_WALL_MS } from "./eks-audit.js";
import { QUERY_LIMIT, QUERY_TEXT, type QueryName } from "./eks-audit-queries.js";
import type { RawPage } from "./types.js";

const logs = mockClient(CloudWatchLogsClient);
const eks = mockClient(EKSClient);
const REGION = "us-west-2";
const CLUSTER = "web";
const NOW = "2026-09-16T12:00:00.000Z";
const T0 = "2026-09-16 11:00:00.000";
const T1 = "2026-09-16 11:59:59.000";

type Row = { field: string; value: string }[];
const row = (o: Record<string, string>): Row => Object.entries(o).map(([field, value]) => ({ field, value }));

function classRow(over: Record<string, string> = {}): Row {
  return row({
    "user.username": "system:serviceaccount:payments:api",
    verb: "get",
    "objectRef.resource": "secrets",
    "objectRef.namespace": "payments",
    "annotations.authorization.k8s.io/decision": "allow",
    "responseStatus.code": "200",
    has_credential: "1",
    bound: "1",
    impersonated: "0",
    aws_auth: "0",
    controller_manager: "0",
    n: "12",
    first: T0,
    last: T1,
    sources: "1",
    ...over,
  });
}

function defaultRows(): Record<QueryName, Row[]> {
  return {
    // The hourly slices answer nothing here: this file reads the daily set.
    rbac_write: [],
    awsauth_write: [],
    anonymous: [],
    // no self-admission request and no node claim.
    self_admission: [],
    node_identity: [],
    probe: [
      row({ "@logStream": "kube-apiserver-audit-a", n: "43096", bytes: "66722755", first: T0, last: T1 }),
      row({ "@logStream": "kube-apiserver-audit-b", n: "49161", bytes: "70941647", first: T0, last: T1 }),
      row({ "@logStream": "authenticator-a", n: "214", bytes: "81303", first: T0, last: T1 }),
      row({ "@logStream": "kube-apiserver-a", n: "1533", bytes: "331202", first: T0, last: T1 }),
    ],
    audit_classes: [
      classRow(),
      classRow({
        "user.username": "system:anonymous",
        verb: "get",
        "objectRef.resource": "pods",
        "objectRef.subresource": "exec",
        "annotations.authorization.k8s.io/decision": "forbid",
        "responseStatus.code": "403",
        has_credential: "0",
        bound: "0",
      }),
      classRow({ "objectRef.resource": "leases", "objectRef.apiGroup": "coordination.k8s.io", verb: "update" }),
    ],
    rbac_use: [
      row({
        "user.username": "system:serviceaccount:payments:api",
        binding_kind: "RoleBinding",
        binding: "api-secrets/payments",
        role_kind: "Role",
        role: "secret-reader",
        subject_kind: "ServiceAccount",
        subject: "api/payments",
        n: "12",
        first: T0,
        last: T1,
      }),
    ],
    authenticator: [
      row({
        msg: "access granted",
        arn: `arn:aws:iam::${ACCOUNT}:user/alice`,
        groups: "system:masters",
        n: "4",
        first: T0,
        last: T1,
      }),
      row({
        msg: "access granted",
        arn: `arn:aws:iam::${ACCOUNT}:role/node-group`,
        username: "system:node:ip-10-0-1-2.ec2.internal",
        groups: "system:bootstrappers system:nodes",
        n: "26",
        first: T0,
        last: T1,
      }),
    ],
  };
}

interface Group {
  streams: Partial<Record<string, number>>;
  rows: Record<QueryName, Row[]>;
  // GetQueryResults answers Running this many times before Complete.
  running: number;
  bytesScanned: number;
  started: StartQueryCommandInput[];
  // StartQuery refuses this one query with an SCP-shaped denial; the others answer.
  deny?: QueryName;
  // The cluster's own control-plane logging setting, as eks:DescribeCluster answers it: every type on unless named.
  logging?: Partial<Record<"audit" | "authenticator", boolean>>;
}

function install(over: Partial<Group> = {}): Group {
  const g: Group = {
    streams: { "kube-apiserver-audit-": 2, "authenticator-": 1 },
    rows: defaultRows(),
    running: 1,
    bytesScanned: 143_000_000,
    started: [],
    ...over,
  };
  const queries = new Map<string, { name: QueryName; polls: number }>();
  const on = ["api", "audit", "authenticator"].filter((t) => g.logging?.[t as "audit"] !== false);
  const off = ["audit", "authenticator"].filter((t) => g.logging?.[t as "audit"] === false);
  eks.on(DescribeClusterCommand).resolves({
    cluster: {
      name: CLUSTER,
      logging: {
        clusterLogging: [
          { types: on as never, enabled: true },
          ...(off.length === 0 ? [] : [{ types: off as never, enabled: false }]),
        ],
      },
    },
  });
  logs.on(DescribeLogStreamsCommand).callsFake((input: DescribeLogStreamsCommandInput) => {
    if (input.logGroupName !== logGroupFor(CLUSTER)) throw notFound("ResourceNotFoundException");
    const n = g.streams[input.logStreamNamePrefix ?? ""] ?? 0;
    return { logStreams: Array.from({ length: n }, (_, i) => ({ logStreamName: `${input.logStreamNamePrefix}${i}` })) };
  });
  logs.on(StartQueryCommand).callsFake((input: StartQueryCommandInput) => {
    g.started.push(input);
    const name = (Object.keys(QUERY_TEXT) as QueryName[]).find((q) => QUERY_TEXT[q] === input.queryString);
    if (name === undefined) throw new Error("unknown query text");
    if (name === g.deny) {
      g.started.pop();
      throw accessDenied("AccessDeniedException", "explicit deny in a service control policy");
    }
    const queryId = `q-${g.started.length}`;
    queries.set(queryId, { name, polls: 0 });
    return { queryId };
  });
  logs.on(GetQueryResultsCommand).callsFake((input: GetQueryResultsCommandInput) => {
    const q = queries.get(input.queryId ?? "");
    if (q === undefined) throw notFound("ResourceNotFoundException");
    q.polls += 1;
    if (q.polls <= g.running) return { status: "Running", results: [], statistics: {} };
    return {
      status: "Complete",
      results: g.rows[q.name],
      statistics: { bytesScanned: g.bytesScanned, recordsMatched: g.rows[q.name].length, recordsScanned: 100 },
    };
  });
  logs.on(StopQueryCommand).resolves({ success: true });
  return g;
}

function opts(over: Partial<EksAuditOptions> = {}): EksAuditOptions {
  return {
    cluster: CLUSTER,
    now: NOW,
    window_hours: 24,
    streams: ["audit", "authenticator"],
    scan_budget_bytes: 64 * 2 ** 30,
    ...over,
  };
}

function tally(pages: RawPage[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const p of pages)
    out[`${p.source.api}:${String((p.body as { query?: string }).query ?? (p.body as { stream?: string }).stream)}`] =
      (out[
        `${p.source.api}:${String((p.body as { query?: string }).query ?? (p.body as { stream?: string }).stream)}`
      ] ?? 0) + 1;
  return out;
}

function startedNames(g: Group): QueryName[] {
  return g.started.map(
    (s) => (Object.keys(QUERY_TEXT) as QueryName[]).find((q) => QUERY_TEXT[q] === s.queryString) as QueryName,
  );
}

describe("eks-audit collector", () => {
  beforeEach(() => {
    logs.reset();
    eks.reset();
  });
  afterEach(() => {
    logs.reset();
    eks.reset();
  });

  it("refuses the global scope", async () => {
    const { ctx, sink } = makeCtx();
    await expect(collectEksAudit(ctx, { clients: offlineClients() }, sink, opts())).rejects.toThrow(/cluster's region/);
  });

  it("reads the streams, probes the newest hour, then runs the five queries over the window; every page names the cluster", async () => {
    const g = install();
    const { ctx, sink, pages, clock } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "eks-audit",
      account: ACCOUNT,
      cluster: CLUSTER,
      status: "OK",
      next_token_exhausted: true,
      errors: [],
      expected_actions_denied: [],
    });
    expect(r.receipt.region).toBeUndefined();
    // the self-admission slice and every node claim are read daily too.
    expect(startedNames(g)).toEqual([
      "probe",
      "audit_classes",
      "rbac_use",
      "authenticator",
      "self_admission",
      "node_identity",
    ]);
    // The probe covers the newest hour; the main queries the whole window, unnarrowed.
    const sec = (iso: string) => Math.floor(Date.parse(iso) / 1000);
    expect(g.started[0]).toMatchObject({
      logGroupName: logGroupFor(CLUSTER),
      startTime: sec(NOW) - 3600,
      endTime: sec(NOW),
      limit: QUERY_LIMIT,
    });
    expect(g.started[1]).toMatchObject({ startTime: sec(NOW) - 24 * 3600, endTime: sec(NOW) });
    expect(r.window).toEqual({ from: "2026-09-15T12:00:00.000Z", to: NOW, hours: 24 });
    expect(r.narrowed).toBe(false);
    expect(r.bytes_scanned).toBe(6 * 143_000_000);
    expect(r.streams?.audit).toMatchObject({ streams: 2, events: 92257 });
    // The third classified-query row (a bound token updating a lease) carries no class and leaves no row.
    expect(r.rows).toEqual({
      probe: 4,
      audit_classes: 2,
      rbac_use: 1,
      authenticator: 2,
      rbac_write: 0,
      awsauth_write: 0,
      anonymous: 0,
      self_admission: 0,
      node_identity: 0,
    });
    expect(tally(pages)).toEqual({
      "logs:DescribeLogStreams:audit": 1,
      "logs:DescribeLogStreams:authenticator": 1,
      "logs:GetQueryResults:probe": 1,
      "logs:GetQueryResults:audit_classes": 1,
      "logs:GetQueryResults:rbac_use": 1,
      "logs:GetQueryResults:authenticator": 1,
      "logs:GetQueryResults:self_admission": 1,
      "logs:GetQueryResults:node_identity": 1,
    });
    for (const p of pages) {
      expect(p.source.cluster).toBe(CLUSTER);
      expect(p.source.region).toBe(REGION);
      expect((p.body as { clusterName?: string }).clusterName).toBe(CLUSTER);
    }
    // 2 stream lists + 6 × (start + 2 polls); polls are calls, not pages; one poll interval per poll.
    expect(r.receipt.api_calls).toBe(2 + 6 * 3);
    expect(r.receipt.pages).toBe(8);
    expect(clock.sleeps.filter((s) => s === POLL_MS)).toHaveLength(12);
    // The classified rows carry their classes; the authenticator rows the mapping split into groups.
    const classes = pages.find((p) => (p.body as { query?: string }).query === "audit_classes")?.body as {
      rows: { classes: string[]; username: string }[];
    };
    expect(classes.rows.map((x) => x.classes)).toEqual([["sensitive_verb"], ["sensitive_verb", "anonymous", "denied"]]);
    const auth = pages.find((p) => (p.body as { query?: string }).query === "authenticator")?.body as {
      rows: Record<string, unknown>[];
    };
    expect(auth.rows[0]).toEqual({
      decision: "granted",
      arn: `arn:aws:iam::${ACCOUNT}:user/alice`,
      groups: ["system:masters"],
      count: 4,
      first: "2026-09-16T11:00:00.000Z",
      last: "2026-09-16T11:59:59.000Z",
    });
    expect(auth.rows[1]).toMatchObject({
      username: "system:node:ip-10-0-1-2.ec2.internal",
      groups: ["system:bootstrappers", "system:nodes"],
    });
    const probe = pages.find((p) => (p.body as { query?: string }).query === "probe")?.body as {
      streams: { stream: string; events: number }[];
    };
    expect(probe.streams.map((s) => [s.stream, s.events])).toEqual([
      ["audit", 92257],
      ["authenticator", 214],
    ]);
  });

  it("a group that does not exist, or an audit family with no stream, is FAILED(AuditLogAbsent) before any query", async () => {
    const g = install();
    const { ctx, sink } = makeCtx({ region: REGION });
    const missing = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ cluster: "other" }));
    expect(missing.receipt).toMatchObject({ status: "FAILED", reason: "AuditLogAbsent", cluster: "other" });
    expect(missing.receipt.errors).toEqual([
      { api: "logs:DescribeLogStreams", code: "ResourceNotFoundException", count: 1 },
    ]);
    expect(g.started).toHaveLength(0);

    g.streams = { "kube-apiserver-audit-": 0, "authenticator-": 1 };
    const absent = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(absent.receipt).toMatchObject({ status: "FAILED", reason: "AuditLogAbsent" });
    expect(absent.receipt.errors).toEqual([{ api: "logs:DescribeLogStreams", code: "AuditStreamAbsent", count: 1 }]);
    expect(g.started).toHaveLength(0);
  });

  it("an absent authenticator family is PARTIAL(AuditLogAbsent) and the audit read still happens", async () => {
    const g = install({ streams: { "kube-apiserver-audit-": 2, "authenticator-": 0 } });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "AuditLogAbsent" });
    expect(r.receipt.errors).toEqual([{ api: "logs:DescribeLogStreams", code: "AuthenticatorStreamAbsent", count: 1 }]);
    expect(startedNames(g)).toEqual(["probe", "audit_classes", "rbac_use", "self_admission", "node_identity"]);
    expect(r.rows.authenticator).toBe(0);
  });

  it("an authenticator family absent because the cluster's own setting has that log off is declared not applicable here: OK, and the audit read happens", async () => {
    const g = install({
      streams: { "kube-apiserver-audit-": 2, "authenticator-": 0 },
      logging: { authenticator: false },
    });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt.status).toBe("OK");
    expect(r.receipt.errors).toEqual([{ api: "logs:DescribeLogStreams", code: "AuthenticatorStreamAbsent", count: 1 }]);
    expect((r.receipt.declared ?? []).map((d) => [d.subject, d.code])).toEqual([
      ["authenticator_stream", CLUSTER_LOG_OFF],
    ]);
    expect(startedNames(g)).toEqual(["probe", "audit_classes", "rbac_use", "self_admission", "node_identity"]);
    expect(eks.commandCalls(DescribeClusterCommand)).toHaveLength(1);
  });

  it("a group or an audit family absent because the cluster's audit log is off is declared not applicable here, OK with nothing queried", async () => {
    const g = install({ logging: { audit: false, authenticator: false } });
    const { ctx, sink } = makeCtx({ region: REGION });
    const missing = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ cluster: "other" }));
    expect(CollectorReceipt.parse(missing.receipt)).toEqual(missing.receipt);
    expect(missing.receipt).toMatchObject({ status: "OK", cluster: "other" });
    expect((missing.receipt.declared ?? []).map((d) => [d.subject, d.code])).toEqual([
      ["audit_stream", CLUSTER_LOG_OFF],
    ]);
    g.streams = { "kube-apiserver-audit-": 0, "authenticator-": 0 };
    const absent = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(absent.receipt.status).toBe("OK");
    expect((absent.receipt.declared ?? []).map((d) => d.subject)).toEqual(["audit_stream"]);
    expect(g.started).toHaveLength(0);
  });

  it("a stream absent while the cluster says that log is on stays a gap, and so does a cluster setting that could not be read", async () => {
    install({ streams: { "kube-apiserver-audit-": 2, "authenticator-": 0 } });
    const { ctx, sink } = makeCtx({ region: REGION });
    const on = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(on.receipt).toMatchObject({ status: "PARTIAL", reason: "AuditLogAbsent" });
    expect(on.receipt.declared).toBeUndefined();
    eks.on(DescribeClusterCommand).rejects(accessDenied());
    const unread = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(unread.receipt).toMatchObject({ status: "PARTIAL", reason: "AuditLogAbsent" });
    expect(unread.receipt.declared).toBeUndefined();
  });

  it("a stream absent while the cluster's setting does not name that log type stays a gap", async () => {
    install({ streams: { "kube-apiserver-audit-": 2, "authenticator-": 0 } });
    eks.on(DescribeClusterCommand).resolves({
      cluster: { name: CLUSTER, logging: { clusterLogging: [{ types: ["api", "audit"], enabled: true }] } },
    });
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "AuditLogAbsent" });
    expect(r.receipt.declared).toBeUndefined();
  });

  it("an audit family that logged nothing in the newest hour is SUSPECT_ZERO(StreamSilent), never OK", async () => {
    const g = install();
    g.rows.probe = [row({ "@logStream": "authenticator-a", n: "214", bytes: "81303", first: T0, last: T1 })];
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(r.receipt).toMatchObject({ status: "SUSPECT_ZERO", reason: "StreamSilent" });
    expect(r.streams?.audit).toEqual({ streams: 0, events: 0, bytes: 0 });
    // The window is still read: silence now and activity earlier is exactly the picture worth having.
    expect(startedNames(g)).toEqual([
      "probe",
      "audit_classes",
      "rbac_use",
      "authenticator",
      "self_admission",
      "node_identity",
    ]);
  });

  it("keeps the budget warning when a narrowed query also rejected a row", async () => {
    const g = install();
    g.rows.audit_classes = [classRow({ n: "bad" }), classRow()];
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ scan_budget_bytes: 4 * 2 ** 30 }));
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "SchemaRejected",
      reached_from: "2026-09-16T06:00:00.000Z",
    });
    expect(budgetTruncations([r.receipt])).toMatchObject([
      { code: SCAN_BUDGET_TRUNCATED, subject: "sensors.eks_audit_gb_per_run" },
    ]);
  });

  it("the scan budget narrows the window before the main queries, and says so; too small for an hour, the probe is the read", async () => {
    // 143 MB an hour, five queries: 4 GiB buys six hours of the 24 asked for.
    const g = install();
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ scan_budget_bytes: 4 * 2 ** 30 }));
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "HighVolumeSkipped",
      reached_from: "2026-09-16T06:00:00.000Z",
    });
    expect(r.narrowed).toBe(true);
    expect(r.receipt.errors.map((e) => e.code)).not.toContain("ResultCap");
    expect(r.window).toEqual({ from: "2026-09-16T06:00:00.000Z", to: NOW, hours: 6 });
    expect(g.started[1]?.startTime).toBe(Math.floor(Date.parse("2026-09-16T06:00:00.000Z") / 1000));

    const g2 = install();
    const small = await collectEksAudit(
      ctx,
      { clients: offlineClients() },
      sink,
      opts({ scan_budget_bytes: 200_000_000 }),
    );
    expect(small.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "HighVolumeSkipped",
      reached_from: "2026-09-16T11:00:00.000Z",
    });
    expect(small.window).toBeNull();
    expect(startedNames(g2)).toEqual(["probe"]);
    expect(small.rows.probe).toBe(4);
  });

  it("a denied probe is FAILED(AccessDenied) naming the action; a denied main query is PARTIAL and the rest still run", async () => {
    install();
    logs.on(StartQueryCommand).rejects(accessDenied());
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      expected_actions_denied: ["logs:StartQuery"],
    });
    expect(r.receipt.errors).toEqual([{ api: "logs:StartQuery", code: "AccessDeniedException", count: 1 }]);

    const g = install({ deny: "rbac_use" });
    const partial = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(partial.receipt).toMatchObject({ status: "PARTIAL", reason: "AccessDenied" });
    // An SCP's refusal is outside Warden's allow set: the error carries the cause and the action is not asked for.
    expect(partial.receipt.errors).toEqual([
      { api: "logs:StartQuery", code: "AccessDeniedException", count: 1, cause: "ScpDeny" },
    ]);
    expect(partial.receipt.expected_actions_denied).toEqual([]);
    expect(startedNames(g)).toEqual(["probe", "audit_classes", "authenticator", "self_admission", "node_identity"]);
  });

  it("a query still running when the run is aborted is stopped", async () => {
    install({ running: Number.POSITIVE_INFINITY });
    const { ctx, sink } = makeCtx({ region: REGION });
    ctx.signal = abortingOnSleep(ctx.clock);
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ streams: ["audit"] }));
    expect(r.receipt.errors).toEqual([{ api: "logs:GetQueryResults", code: "StepDeadline", count: 1 }]);
    expect(logs.commandCalls(StopQueryCommand)).toHaveLength(1);
  });

  it("a query whose poll is still out at the abort is stopped at once, and the late answer is dropped", async () => {
    install();
    const poll = hungCall();
    logs.on(GetQueryResultsCommand).callsFake(poll.send);
    const { ctx, sink } = makeCtx({ region: REGION });
    ctx.signal = poll.signal;
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ streams: ["audit"] }));
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "BudgetExhausted" });
    expect(logs.commandCalls(StopQueryCommand)).toHaveLength(1);
    expect(await poll.fail()).toEqual([]);
    expect(logs.commandCalls(GetQueryResultsCommand)).toHaveLength(1);
  });

  it("a query is stopped when the run ends during a poll's backoff or its wait for a token, and on a refused poll", async () => {
    const read = async (fail: () => Error, signal: (ctx: ReturnType<typeof makeCtx>) => AbortSignal | undefined) => {
      logs.reset();
      install();
      logs.on(GetQueryResultsCommand).callsFake(() => {
        throw fail();
      });
      const t = makeCtx({ region: REGION });
      t.ctx.signal = signal(t);
      const r = await collectEksAudit(t.ctx, { clients: offlineClients() }, t.sink, opts({ streams: ["audit"] }));
      expect(logs.commandCalls(StopQueryCommand)).toHaveLength(1);
      return r.receipt;
    };
    // The first wait is the poll's own, the second the backoff after a throttle, the third the drained bucket's.
    for (const nth of [2, 3])
      expect(await read(throttled, (t) => abortingOnWait(t.clock, nth))).toMatchObject({
        status: "FAILED",
        reason: "BudgetExhausted",
      });
    expect(await read(accessDenied, () => undefined)).toMatchObject({ status: "FAILED", reason: "AccessDenied" });
  });

  it("a query it could not stop is named in the receipt, with the action it was refused", async () => {
    install();
    // The probe answers; the queries after it never end.
    logs
      .on(GetQueryResultsCommand)
      .callsFake((input: GetQueryResultsCommandInput) =>
        input.queryId === "q-1" ? { status: "Complete", results: defaultRows().probe } : { status: "Running" },
      );
    logs.on(StopQueryCommand).rejects(accessDenied());
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ streams: ["audit"] }));
    expect(logs.commandCalls(StopQueryCommand).length).toBeGreaterThan(0);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "AccessDenied" });
    expect(r.receipt.expected_actions_denied).toEqual(["logs:StopQuery"]);
    expect(r.receipt.errors.map((e) => e.api)).toContain("logs:StopQuery");
  });

  it("counts the most a query reported scanning once, however its polling ended", async () => {
    const scanned = 12_345;
    const reading = async (after: () => object, step?: number) => {
      logs.reset();
      install();
      let polls = 0;
      logs.on(GetQueryResultsCommand).callsFake(() => {
        polls += 1;
        return polls === 1 ? { status: "Running", statistics: { bytesScanned: scanned } } : after();
      });
      const { ctx, sink, clock } = makeCtx({ region: REGION });
      if (step !== undefined) ctx.budget.deadline_ms = clock.now() + step;
      const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ streams: ["audit"] }));
      return { bytes: r.bytes_scanned, reason: r.receipt.reason, stops: logs.commandCalls(StopQueryCommand).length };
    };
    const refused = () => {
      throw accessDenied();
    };
    const state = (status: string, bytesScanned?: number) => () => ({ status, statistics: { bytesScanned } });
    expect(await reading(refused)).toEqual({ bytes: scanned, reason: "AccessDenied", stops: 1 });
    // Still running at the query's wall and at the step's deadline, its later polls naming a smaller count or none.
    expect(await reading(state("Running", 1))).toEqual({ bytes: scanned, reason: "Timeout", stops: 1 });
    const cut = await reading(state("Running"), 4 * POLL_MS);
    expect(cut).toEqual({ bytes: scanned, reason: "BudgetExhausted", stops: 1 });
    expect(await reading(state("Failed", scanned))).toMatchObject({ bytes: scanned, stops: 0 });
  });

  it.each([
    ["a quiet group", [row({ "@logStream": "kube-apiserver-audit-a", n: "7", bytes: "700", first: T0, last: T1 })]],
    ["an empty hour", []],
  ])("spends the budget on what a running poll reported when the last answer has no counts: %s", async (_, probe) => {
    const g = install();
    const seen = new Set<string | undefined>();
    logs.on(GetQueryResultsCommand).callsFake(({ queryId }: GetQueryResultsCommandInput) => {
      if (seen.has(queryId)) return { status: "Complete", results: queryId === "q-1" ? probe : [] };
      seen.add(queryId);
      const statistics = { bytesScanned: 1_000_000, recordsMatched: 7, recordsScanned: 90 };
      return { status: "Running", statistics };
    });
    const { ctx, pages, sink } = makeCtx({ region: REGION });
    const over = { streams: ["audit"] as const, scan_budget_bytes: 1_000_000 };
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts(over));
    expect(startedNames(g)).toEqual(["probe"]);
    expect(r.bytes_scanned).toBe(1_000_000);
    expect(r.receipt.status).not.toBe("OK");
    expect(r.receipt.pages_skipped).toBe(4);
    expect(r.narrowed).toBe(true);
    expect(budgetTruncations([r.receipt])).toMatchObject([
      { code: SCAN_BUDGET_TRUNCATED, subject: "sensors.eks_audit_gb_per_run", facts: { pages_skipped: 4 } },
    ]);
    expect(pages.at(-1)?.body).toMatchObject({
      statistics: { bytes_scanned: 1_000_000, records_matched: 7, records_scanned: 90 },
    });
  });

  it.each([
    ["at", 999_000, ["probe", "audit_classes"], 3],
    ["one byte short of", 998_999, ["probe", "audit_classes", "rbac_use"], 2],
  ])("starts no main query once those before it have scanned the budget: %s it", async (_, first, sent, skipped) => {
    const g = install();
    g.rows.probe = [row({ "@logStream": "kube-apiserver-audit-a", n: "7", bytes: "700", first: T0, last: T1 })];
    const seen = new Set<string | undefined>();
    logs.on(GetQueryResultsCommand).callsFake(({ queryId }: GetQueryResultsCommandInput) => {
      if (queryId === "q-1") return { status: "Complete", results: g.rows.probe, statistics: { bytesScanned: 1_000 } };
      // Only the running poll carries the counts.
      if (seen.has(queryId)) return { status: "Complete", results: [] };
      seen.add(queryId);
      return { status: "Running", statistics: { bytesScanned: queryId === "q-2" ? first : 999_000 } };
    });
    const { ctx, sink } = makeCtx({ region: REGION });
    const over = { streams: ["audit"] as const, scan_budget_bytes: 1_000_000 };
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts(over));
    expect(startedNames(g)).toEqual(sent);
    expect(r.bytes_scanned).toBe(1_000 + first + (sent.length - 2) * 999_000);
    expect(r.narrowed).toBe(true);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "HighVolumeSkipped",
      reached_from: "2026-09-16T11:00:00.000Z",
      pages_skipped: skipped,
    });
    expect(budgetTruncations([r.receipt])).toMatchObject([
      { code: SCAN_BUDGET_TRUNCATED, subject: "sensors.eks_audit_gb_per_run" },
    ]);
  });

  it("names a stop CloudWatch did not confirm", async () => {
    const reading = async (success: boolean) => {
      logs.reset();
      install({ running: Number.POSITIVE_INFINITY });
      logs.on(StopQueryCommand).resolves({ success });
      const { ctx, sink } = makeCtx({ region: REGION });
      return (await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ streams: ["audit"] }))).receipt;
    };
    const unconfirmed = { api: "logs:StopQuery", code: "StopUnconfirmed", count: 1 };
    expect((await reading(true)).errors).not.toContainEqual(unconfirmed);
    expect((await reading(false)).errors).toContainEqual(unconfirmed);
  });

  it("a query still running at the wall is stopped and the read is PARTIAL(Timeout)", async () => {
    install({ running: Number.POSITIVE_INFINITY });
    const { ctx, sink, clock } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ streams: ["audit"] }));
    // The probe is the first query: nothing read, so the receipt fails rather than narrowing.
    expect(r.receipt).toMatchObject({ status: "FAILED", reason: "Timeout" });
    expect(r.receipt.errors).toEqual([{ api: "logs:GetQueryResults", code: "QueryWall", count: 1 }]);
    expect(logs.commandCalls(StopQueryCommand)).toHaveLength(1);
    expect(clock.totalSlept).toBeGreaterThanOrEqual(QUERY_WALL_MS);
  });

  it("sends no poll past the query's wall, a throttled one's retry included", async () => {
    install();
    const { ctx, clock, sink } = makeCtx({ region: REGION });
    const polls: number[] = [];
    let wall = 0;
    logs.on(GetQueryResultsCommand).callsFake(() => {
      polls.push(clock.now());
      if (polls.length === 1) {
        wall = clock.now() - POLL_MS + QUERY_WALL_MS;
        clock.advance(QUERY_WALL_MS - 2 * POLL_MS - 1);
      }
      if (polls.length === 2) throw throttled();
      return { status: "Running" };
    });
    await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ streams: ["audit"] }));
    expect(polls).toHaveLength(2);
    expect(Math.max(...polls)).toBeLessThan(wall);
    expect(logs.commandCalls(StopQueryCommand)).toHaveLength(1);
  });

  it.each([
    ["query's wall", QUERY_WALL_MS, undefined, "Timeout", "QueryWall"],
    ["step's deadline", 5_000, 5_000, "BudgetExhausted", "StepDeadline"],
  ])("a query is stopped at the %s while a poll is still out", async (_name, ends, step, reason, code) => {
    vi.useFakeTimers();
    try {
      install();
      logs.on(GetQueryResultsCommand).callsFake(neverAnswers);
      const { ctx, sink } = makeCtx({ region: REGION });
      onTimers(ctx);
      if (step !== undefined) ctx.budget.deadline_ms = Date.now() + step;
      const read = collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ streams: ["audit"] }));
      await vi.advanceTimersByTimeAsync(ends - 1);
      expect(logs.commandCalls(StopQueryCommand)).toHaveLength(0);
      await vi.advanceTimersByTimeAsync(1);
      expect(logs.commandCalls(StopQueryCommand)).toHaveLength(1);
      expect((await read).receipt).toMatchObject({
        status: "FAILED",
        reason,
        errors: [{ api: "logs:GetQueryResults", code, count: 1 }],
      });
    } finally {
      vi.useRealTimers();
    }
  });

  it("a denied poll names the poll's own action, not the start that succeeded", async () => {
    install();
    logs.on(GetQueryResultsCommand).rejects(accessDenied());
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts({ streams: ["audit"] }));
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      expected_actions_denied: ["logs:GetQueryResults"],
    });
  });

  it.each([true, false])("holds audit coverage after malformed evidence, valid sibling present %s", async (mixed) => {
    const g = install();
    g.rows.audit_classes = [classRow({ n: "many" }), ...(mixed ? [classRow()] : [])];
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(r.receipt).toMatchObject({ status: "PARTIAL", next_token_exhausted: false, cluster_region: REGION });
    expect(r.rows.audit_classes).toBe(Number(mixed));
  });

  it("drops and counts a row the grammar does not cover, and marks a query that answered the cap", async () => {
    const g = install();
    g.rows.audit_classes = [classRow({ n: "many" }), classRow()];
    g.rows.rbac_use = Array.from({ length: QUERY_LIMIT }, () => g.rows.rbac_use[0] as Row);
    const { ctx, sink } = makeCtx({ region: REGION });
    const r = await collectEksAudit(ctx, { clients: offlineClients() }, sink, opts());
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "SchemaRejected" });
    // The cap is named apart from a budget's narrowing, so the words never send a person to a setting for it.
    expect(r.receipt.errors).toEqual([
      { api: "logs:GetQueryResults", code: "ResultCap", count: 1 },
      { api: "logs:GetQueryResults", code: "RowRejected", count: 1 },
    ]);
    expect(r.receipt.reached_from).toBeUndefined();
    expect(r.rows.audit_classes).toBe(1);
    expect(r.rows.rbac_use).toBe(QUERY_LIMIT);
  });
});
