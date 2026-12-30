import {
  type CloudWatchLogsClient,
  DescribeLogStreamsCommand,
  GetQueryResultsCommand,
  StartQueryCommand,
  StopQueryCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { DescribeClusterCommand, type EKSClient } from "@aws-sdk/client-eks";
import { z } from "zod";
import type { AccountId, ApiName, ClusterName, IsoDateTime, JsonValue, Region, Token } from "../../model/primitives.js";
import { CLUSTER_LOG_OFF, RESULT_CAP } from "../../model/receipt.js";
import {
  agentClassOf,
  auditTargetField,
  credentialTypeOf,
  nodeNameAddress,
  nodeNameInstance,
  tokenSubject,
} from "../../normalise/eks-audit.js";
import { untrusted } from "../../obs/untrusted.js";
import { ReceiptBuilder } from "../receipt.js";
import {
  type AuditClass,
  AuthRow,
  affordableHours,
  ClassRow,
  type ClassSlice,
  classifyRow,
  foldRow,
  HOURLY_CLASS,
  HOURLY_QUERIES,
  INSIGHTS_ENDED,
  isSelfAdmission,
  NodeIdentityRow,
  ProbeRow,
  QUERY_LIMIT,
  QUERY_TEXT,
  type QueryName,
  RbacRow,
  type ResultRow,
  SelfAdmissionRow,
  STREAM_PREFIX,
  type StreamKind,
  type StreamTotals,
  streamTotals,
} from "./eks-audit-queries.js";
import type { DenialCause } from "./errors.js";
import { jsonReady, pageBytes, pageDigest } from "./json.js";
import {
  absorbSingle,
  callOnce,
  noteDenied,
  pollQuery,
  SCOPE_HALTING,
  STOP_REASON,
  type StopReason,
  sendOnce,
  stopQuery,
} from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// eks-audit collector (multi-cluster; one cell per discovered cluster): the AWS-side read of a cluster's control plane.

export const LOG_GROUP_PREFIX = "/aws/eks/";
export const LOG_GROUP_SUFFIX = "/cluster";
export const PROBE_HOURS = 1;
// The hourly run's window: the newest two hours, so an hour's lines that landed late in the group are read by the next
// run rather than by none. An overlap is read twice; a gap is never read.
export const HOURLY_WINDOW_HOURS = 2;
export const STREAM_LIST_LIMIT = 50;
// One Insights query's wall: a scan of a few gigabytes answers in seconds; a query still running after this is stopped
// and the read is PARTIAL(Timeout).
export const QUERY_WALL_MS = 120_000;
export const POLL_MS = 1000;

export function logGroupFor(cluster: ClusterName): string {
  return `${LOG_GROUP_PREFIX}${cluster}${LOG_GROUP_SUFFIX}`;
}

export interface LogsClientFactory {
  logs(account: AccountId, region: Region): CloudWatchLogsClient;
  // The cluster's own logging setting, asked only when a log family has no stream; without it an absent family stays a
  // gap.
  eks?(account: AccountId, region: Region): EKSClient;
}

export interface EksAuditDeps {
  clients: LogsClientFactory;
}

export interface EksAuditOptions {
  cluster: ClusterName;
  now: IsoDateTime;
  window_hours: number;
  streams: readonly StreamKind[];
  // Bytes of Insights scan this cluster may spend this run.
  scan_budget_bytes: number;
  // `hourly`: the log profile's narrow queries only (rbac_write, awsauth_write, anonymous), each page evidence of its
  // own class.
  cadence?: "daily" | "hourly";
}

export interface EksAuditWindow {
  from: IsoDateTime;
  to: IsoDateTime;
  hours: number;
}

export interface EksAuditResult extends CollectorResult {
  cluster: ClusterName;
  // The main queries' window; null when the budget bought no hour and the probe was the whole read.
  window: EksAuditWindow | null;
  narrowed: boolean;
  bytes_scanned: number;
  rows: Record<QueryName, number>;
  streams: Record<StreamKind, StreamTotals> | null;
}

const StreamsOut = z.looseObject({
  logStreams: z.array(z.looseObject({ logStreamName: z.string().optional() })).optional(),
});
const ClusterLoggingOut = z.looseObject({
  cluster: z
    .looseObject({
      logging: z
        .looseObject({
          clusterLogging: z
            .array(z.looseObject({ types: z.array(z.string()).optional(), enabled: z.boolean().optional() }))
            .optional(),
        })
        .optional(),
    })
    .optional(),
});
const StartQueryOut = z.looseObject({ queryId: z.string().optional() });
const ResultField = z.looseObject({ field: z.string().optional(), value: z.string().optional() });
const ResultsOut = z.looseObject({
  status: z.string().optional(),
  results: z.array(z.array(ResultField)).optional(),
  statistics: z
    .looseObject({
      bytesScanned: z.number().optional(),
      recordsMatched: z.number().optional(),
      recordsScanned: z.number().optional(),
    })
    .optional(),
});

interface QueryStatistics {
  bytes_scanned: number;
  records_matched: number;
  records_scanned: number;
}

type QueryOutcome =
  | { ok: true; rows: ResultRow[]; statistics: QueryStatistics }
  | { ok: false; stop: StopReason; code?: Token; cause?: DenialCause };

const QUERY_ORDER: readonly { name: QueryName; needs: StreamKind }[] = [
  { name: "audit_classes", needs: "audit" },
  { name: "rbac_use", needs: "audit" },
  { name: "authenticator", needs: "authenticator" },
  // the full run reads the self-admission slice too, so its checks are covered whichever run posts them, and every node
  // claim with its address, which only the daily read holds.
  { name: "self_admission", needs: "audit" },
  { name: "node_identity", needs: "audit" },
];
const HOURLY_ORDER: readonly { name: QueryName; needs: StreamKind }[] = HOURLY_QUERIES.map((name) => ({
  name,
  needs: "audit" as const,
}));

function isClassSlice(name: QueryName): name is ClassSlice {
  return Object.hasOwn(HOURLY_CLASS, name);
}

function hoursBefore(to: IsoDateTime, hours: number): IsoDateTime {
  return new Date(Date.parse(to) - hours * 3_600_000).toISOString();
}

function epochSeconds(at: IsoDateTime): number {
  return Math.floor(Date.parse(at) / 1000);
}

// Groups come back as "a b c": the mapping's group list, split like the authenticator wrote it.
function groupsOf(v: string | undefined): string[] {
  return (v ?? "")
    .split(" ")
    .map((g) => g.trim())
    .filter((g) => g.length > 0);
}

// The account of an ARN, or undefined when it names none.
function arnAccount(arn: string | undefined): string | undefined {
  const a = arn?.split(":")[4];
  return a === undefined || a === "" ? undefined : a;
}

function classRowBody(
  r: ClassRow,
  classes: readonly (AuditClass | "self_admission")[],
  account: AccountId,
): Record<string, JsonValue> {
  const opt = (v: string | undefined): Record<string, string> => (v === undefined || v === "" ? {} : { value: v });
  const field = (key: string, v: string | undefined): Record<string, JsonValue> => {
    const o = opt(v);
    return o.value === undefined ? {} : { [key]: o.value };
  };
  const decision = r["annotations.authorization.k8s.io/decision"];
  const code = r["responseStatus.code"];
  return {
    classes: [...classes],
    username: r["user.username"],
    verb: r.verb,
    ...field("apiGroup", r["objectRef.apiGroup"]),
    ...field("resource", r["objectRef.resource"]),
    ...field("subresource", r["objectRef.subresource"]),
    ...field("namespace", r["objectRef.namespace"]),
    ...(auditTargetField(r["objectRef.apiGroup"], r["objectRef.resource"]) !== undefined &&
    r.workload_names === 1 &&
    r.named_requests === r.n
      ? field("workload_name", r.workload_name)
      : {}),
    ...(decision === undefined ? {} : { decision }),
    ...(code === undefined ? {} : { code }),
    has_credential: r.has_credential,
    bound: r.bound,
    impersonated: r.impersonated,
    aws_auth: r.aws_auth,
    agent_class: agentClassOf(r),
    credential_type: credentialTypeOf(r),
    iam_mapped: r.iam_mapped,
    pod_bound: r.pod_bound,
    ...field("iam_arn", r.iam_arn),
    // Whether the IAM principal EKS authenticated sits in another account than the cluster's: read before the ARN is
    // keyed, for the boundary's identity class (normalise/eks-audit.ts identityClass).
    ...(arnAccount(r.iam_arn) === undefined ? {} : { iam_other_account: arnAccount(r.iam_arn) !== account }),
    count: r.n,
    first: r.first,
    last: r.last,
    sources: r.sources,
  };
}

// A self-admission row: the classes shape plus the object's name, the impersonation target and, for a TokenRequest, the
// username the minted token authenticates as (the form `admission.managers` is written in).
function selfAdmissionRowBody(r: SelfAdmissionRow, account: AccountId): Record<string, JsonValue> {
  const name = r["objectRef.name"];
  const target = r["impersonatedUser.username"];
  const token =
    r["objectRef.resource"] === "serviceaccounts" && r["objectRef.subresource"] === "token"
      ? tokenSubject(r["objectRef.namespace"], name)
      : undefined;
  return {
    ...classRowBody(r, ["self_admission"], account),
    ...(name === undefined || name === "" ? {} : { name }),
    ...(target === undefined || target === "" ? {} : { impersonated_user: target }),
    ...(token === undefined ? {} : { token_subject: token }),
  };
}

function nodeIdentityRowBody(r: NodeIdentityRow): Record<string, JsonValue> {
  const source = r["sourceIPs.0"];
  // Whether the request came from the address the node's own name carries, decided before either is keyed.
  const named = nodeNameAddress(r["user.username"]);
  const instance = nodeNameInstance(r["user.username"]);
  return {
    username: r["user.username"],
    ...(instance === undefined ? {} : { instance }),
    ...(source === undefined || source === "" ? {} : { source }),
    ...(named === undefined || source === undefined || source === "" ? {} : { name_is_source: named === source }),
    iam_mapped: r.iam_mapped,
    impersonated: r.impersonated,
    ...(r.iam_arn === undefined || r.iam_arn === "" ? {} : { iam_arn: r.iam_arn }),
    count: r.n,
    first: r.first,
    last: r.last,
  };
}

function rbacRowBody(r: RbacRow): Record<string, JsonValue> {
  return {
    username: r["user.username"],
    binding_kind: r.binding_kind,
    binding: r.binding,
    role_kind: r.role_kind,
    role: r.role,
    subject_kind: r.subject_kind,
    subject: r.subject,
    count: r.n,
    first: r.first,
    last: r.last,
  };
}

function authRowBody(r: AuthRow): Record<string, JsonValue> {
  return {
    decision: r.msg === "access granted" ? "granted" : "denied",
    arn: r.arn,
    ...(r.username === undefined || r.username === "" ? {} : { username: r.username }),
    groups: groupsOf(r.groups),
    count: r.n,
    first: r.first,
    last: r.last,
  };
}

export async function collectEksAudit(
  ctx: ScopeContext,
  deps: EksAuditDeps,
  sink: PageSink,
  opts: EksAuditOptions,
): Promise<EksAuditResult> {
  if (ctx.region === "global")
    throw new RangeError("eks-audit collector runs in the cluster's region, never on the global scope");
  const region: Region = ctx.region;
  const client = deps.clients.logs(ctx.account, region);
  const receipt = new ReceiptBuilder(
    "eks-audit",
    { account: ctx.account, cluster: opts.cluster, cluster_region: region },
    ctx.clock,
  );
  const bucket = `logs/${ctx.account}/${region}`;
  const group = logGroupFor(opts.cluster);
  const pageNo = new Map<ApiName, number>();
  const rows: Record<QueryName, number> = {
    probe: 0,
    audit_classes: 0,
    rbac_use: 0,
    authenticator: 0,
    rbac_write: 0,
    awsauth_write: 0,
    anonymous: 0,
    self_admission: 0,
    node_identity: 0,
  };
  let bytesScanned = 0;
  let streams: Record<StreamKind, StreamTotals> | null = null;
  let window: EksAuditWindow | null = null;
  let narrowed = false;
  const finish = (): EksAuditResult => ({
    receipt: receipt.finish(),
    cluster: opts.cluster,
    window,
    narrowed,
    bytes_scanned: bytesScanned,
    rows,
    streams,
  });

  // Every page names its cluster in the body and on the source (the scope), and is numbered per API.
  const emit = async (
    api: ApiName,
    request: Record<string, Token | number | boolean>,
    body: Record<string, unknown>,
    items: number,
  ): Promise<void> => {
    const n = (pageNo.get(api) ?? 0) + 1;
    pageNo.set(api, n);
    const ready = jsonReady({ clusterName: opts.cluster, ...body });
    const bytes = pageBytes(ready);
    receipt.page(bytes, items);
    await sink({
      collector: "eks-audit",
      source: {
        api,
        account: ctx.account,
        region,
        cluster: opts.cluster,
        page: n,
        response_sha256: pageDigest(ready),
        request,
      },
      observed_at: new Date(ctx.clock.now()).toISOString(),
      items,
      body: ready,
    });
  };

  // A log family with no stream is the cluster's own setting only when AWS says that log type is switched off: then the
  // read cannot apply here and is declared so, the receipt staying OK. A type the setting has on, or a setting that
  // could not be read, leaves the absence a gap as before. Asked once, only when a family is missing.
  let logTypes: ReadonlyMap<string, boolean> | null | undefined;
  const logOff = async (stream: StreamKind): Promise<boolean> => {
    if (logTypes === undefined) {
      const eks = deps.clients.eks?.(ctx.account, region);
      if (eks === undefined) logTypes = null;
      else {
        const r = await sendOnce<z.infer<typeof ClusterLoggingOut>>(ctx, receipt, `eks/${ctx.account}/${region}`, {
          api: "eks:DescribeCluster",
          send: async () => ClusterLoggingOut.parse(await eks.send(new DescribeClusterCommand({ name: opts.cluster }))),
        });
        const types = new Map<string, boolean>();
        if (r.ok) {
          for (const setup of r.out.cluster?.logging?.clusterLogging ?? []) {
            if (setup.enabled === undefined) continue;
            for (const t of setup.types ?? []) types.set(t, setup.enabled);
          }
        }
        logTypes = r.ok ? types : null;
      }
    }
    return logTypes?.get(stream) === false;
  };
  const declareOff = (stream: StreamKind): void =>
    receipt.notApplicable(CLUSTER_LOG_OFF, stream === "audit" ? "audit_stream" : "authenticator_stream");

  // 1. The streams: existence per family.
  const present: Record<StreamKind, boolean> = { audit: false, authenticator: false };
  for (const stream of opts.streams) {
    const prefix = STREAM_PREFIX[stream];
    const r = await callOnce<z.infer<typeof StreamsOut>>(ctx, receipt, {
      api: "logs:DescribeLogStreams",
      bucket,
      request: { stream, limit: STREAM_LIST_LIMIT },
      send: async () =>
        StreamsOut.parse(
          await client.send(
            new DescribeLogStreamsCommand({
              logGroupName: group,
              logStreamNamePrefix: prefix,
              limit: STREAM_LIST_LIMIT,
            }),
          ),
        ),
      items: (o) => o.logStreams?.length ?? 0,
      // Stream names carry a control-plane instance hash and nothing a kind reads: the count is the page.
      body: (o) => ({ clusterName: opts.cluster, stream, streams: (o.logStreams ?? []).length }),
      expectNotFound: true,
    });
    if (!r.ok) {
      if (r.stop === "NotFound") {
        receipt.error("logs:DescribeLogStreams", r.code ?? "ResourceNotFoundException");
        if (await logOff("audit")) declareOff("audit");
        else receipt.fail("AuditLogAbsent");
        return finish();
      }
      absorbSingle(receipt, r, { primary: true, action: "logs:DescribeLogStreams" });
      return finish();
    }
    present[stream] = (r.env.out.logStreams ?? []).length > 0;
    await sink({
      collector: "eks-audit",
      source: {
        api: "logs:DescribeLogStreams",
        account: ctx.account,
        region,
        cluster: opts.cluster,
        page: (pageNo.get("logs:DescribeLogStreams") ?? 0) + 1,
        response_sha256: r.env.response_sha256,
        request: { stream, limit: STREAM_LIST_LIMIT },
      },
      observed_at: new Date(ctx.clock.now()).toISOString(),
      items: r.env.items,
      body: r.env.body,
    });
    pageNo.set("logs:DescribeLogStreams", (pageNo.get("logs:DescribeLogStreams") ?? 0) + 1);
    if (!present[stream]) {
      receipt.error("logs:DescribeLogStreams", stream === "audit" ? "AuditStreamAbsent" : "AuthenticatorStreamAbsent");
      if (await logOff(stream)) {
        declareOff(stream);
        if (stream === "audit") return finish();
        continue;
      }
      if (stream === "audit") {
        receipt.fail("AuditLogAbsent");
        return finish();
      }
      receipt.partial("AuditLogAbsent");
    }
  }

  // One Insights query: start, poll to a terminal status, stop it if the wall passes. Polls are calls, not pages.
  const runQuery = async (name: QueryName, from: IsoDateTime, to: IsoDateTime): Promise<QueryOutcome> => {
    const started = await sendOnce<z.infer<typeof StartQueryOut>>(ctx, receipt, bucket, {
      api: "logs:StartQuery",
      send: async () =>
        StartQueryOut.parse(
          await client.send(
            new StartQueryCommand({
              logGroupName: group,
              startTime: epochSeconds(from),
              endTime: epochSeconds(to),
              queryString: QUERY_TEXT[name],
              limit: QUERY_LIMIT,
            }),
          ),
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
    const wall = ctx.clock.now() + QUERY_WALL_MS;
    // The most any poll has reported, billed however the polling ends: an answer may leave the counts out.
    const most: QueryStatistics = { bytes_scanned: 0, records_matched: 0, records_scanned: 0 };
    // CloudWatch Logs bills the query until it ends, so a poll that leaves before a terminal status stops it, whatever
    // ended the poll.
    let running = true;
    try {
      for (;;) {
        const r = await pollQuery<z.infer<typeof ResultsOut>>(ctx, receipt, bucket, {
          api: "logs:GetQueryResults",
          wait_ms: POLL_MS,
          wall_ms: wall,
          send: async (abortSignal) =>
            ResultsOut.parse(await client.send(new GetQueryResultsCommand({ queryId }), { abortSignal })),
        });
        if (!r.ok) return r;
        const status = r.out.status ?? "Unknown";
        const stats = r.out.statistics;
        most.bytes_scanned = Math.max(most.bytes_scanned, Math.round(stats?.bytesScanned ?? 0));
        most.records_matched = Math.max(most.records_matched, Math.round(stats?.recordsMatched ?? 0));
        most.records_scanned = Math.max(most.records_scanned, Math.round(stats?.recordsScanned ?? 0));
        if (status === "Scheduled" || status === "Running") continue;
        running = !INSIGHTS_ENDED.has(status);
        if (status === "Complete") return { ok: true, rows: (r.out.results ?? []).map(foldRow), statistics: most };
        const code: Token = `Query${status}`;
        receipt.error("logs:GetQueryResults", code);
        return { ok: false, stop: status === "Timeout" ? "Timeout" : "Error", code };
      }
    } finally {
      bytesScanned += most.bytes_scanned;
      if (running)
        await stopQuery(ctx, receipt, bucket, {
          api: "logs:StopQuery",
          send: async (abortSignal) =>
            (await client.send(new StopQueryCommand({ queryId }), { abortSignal })).success === true,
        });
    }
  };

  // A failed query folds into the receipt like a failed page.
  const settle = (name: QueryName, r: Exclude<QueryOutcome, { ok: true }>, primary: boolean): void => {
    const reason = STOP_REASON[r.stop];
    if (primary) receipt.fail(reason);
    else receipt.partial(reason);
    ctx.log.debug("collect.eks_audit.incomplete", {
      query: name,
      stop: r.stop,
      code: r.code === undefined ? null : untrusted(r.code),
    });
  };

  // Rows are parsed fail-closed: a row the grammar does not cover is dropped and counted, never partially kept.
  const parseRows = <T>(schema: z.ZodType<T>, raw: readonly ResultRow[]): T[] => {
    const out: T[] = [];
    for (const row of raw) {
      const p = schema.safeParse(row);
      if (p.success) out.push(p.data);
      else receipt.rejectedRow("logs:GetQueryResults");
    }
    return out;
  };

  // 2. The probe: the newest hour, every stream of the group.
  const probeFrom = hoursBefore(opts.now, PROBE_HOURS);
  const probed = await runQuery("probe", probeFrom, opts.now);
  if (!probed.ok) {
    settle("probe", probed, true);
    return finish();
  }
  const probeRows = parseRows(ProbeRow, probed.rows);
  rows.probe = probeRows.length;
  streams = streamTotals(probeRows);
  const groupBytesPerHour = probeRows.reduce((n, r) => n + r.bytes, 0) / PROBE_HOURS;
  await emit(
    "logs:GetQueryResults",
    { query: "probe", hours: PROBE_HOURS },
    {
      query: "probe",
      from: probeFrom,
      to: opts.now,
      statistics: probed.statistics,
      streams: opts.streams
        .filter((s) => present[s])
        .map((s) => ({ stream: s, ...streams?.[s], from: probeFrom, to: opts.now })),
    },
    probeRows.length,
  );
  if (present.audit && streams.audit.events === 0) receipt.suspectZero("StreamSilent");

  // 3. The budget, applied by narrowing the window before any main query is started.
  const planned = (opts.cadence === "hourly" ? HOURLY_ORDER : QUERY_ORDER).filter((q) => present[q.needs]);
  const hours = affordableHours(
    Math.max(0, opts.scan_budget_bytes - probed.statistics.bytes_scanned),
    groupBytesPerHour,
    planned.length,
    opts.window_hours,
  );
  if (hours < opts.window_hours) {
    narrowed = true;
    // The configured cap on a bulk log stream, which is what HighVolumeSkipped means everywhere it is read (the run
    // stays COMPLETE, V-025 grades it low, the digest says "capped, as configured"); `reached_from` says from where.
    receipt.partial("HighVolumeSkipped");
    receipt.reachedFrom(hoursBefore(opts.now, Math.max(hours, PROBE_HOURS)));
    ctx.log.info("collect.eks_audit.narrowed", {
      cluster: untrusted(opts.cluster),
      window_hours: opts.window_hours,
      hours,
      group_bytes_per_hour: groupBytesPerHour,
    });
  }
  if (hours < 1 && planned.length > 0) receipt.pagesSkipped(planned.length);
  if (hours < 1 || planned.length === 0) return finish();
  const from = hoursBefore(opts.now, hours);
  window = { from, to: opts.now, hours };

  // 4. The main queries, in order; a halt (either budget, the step deadline) leaves the rest counted as skipped.
  for (const [i, q] of planned.entries()) {
    // The window was bought at the probe's estimate. What the queries really scanned decides whether another starts, and
    // a query never sent leaves the probe's hour as all that every query covers.
    if (bytesScanned >= opts.scan_budget_bytes) {
      narrowed = true;
      receipt.partial("HighVolumeSkipped");
      receipt.reachedFrom(probeFrom);
      receipt.pagesSkipped(planned.length - i);
      break;
    }
    if (ctx.budget.api_calls.remaining === 0) {
      receipt.partial("BudgetExhausted");
      receipt.pagesSkipped(planned.length - i);
      break;
    }
    const r = await runQuery(q.name, from, opts.now);
    if (!r.ok) {
      settle(q.name, r, false);
      if (SCOPE_HALTING.has(r.stop)) {
        receipt.pagesSkipped(planned.length - i - 1);
        break;
      }
      continue;
    }
    if (r.rows.length >= QUERY_LIMIT) {
      receipt.partial("HighVolumeSkipped");
      receipt.error("logs:GetQueryResults", RESULT_CAP);
    }
    let body: Record<string, JsonValue>[];
    if (q.name === "audit_classes") {
      body = parseRows(ClassRow, r.rows)
        .map((row) => ({ row, classes: classifyRow(row) }))
        .filter((x) => x.classes.length > 0)
        .map((x) => classRowBody(x.row, x.classes, ctx.account));
    } else if (q.name === "self_admission") {
      body = parseRows(SelfAdmissionRow, r.rows)
        .filter(isSelfAdmission)
        .map((row) => selfAdmissionRowBody(row, ctx.account));
    } else if (q.name === "node_identity") {
      body = parseRows(NodeIdentityRow, r.rows).map(nodeIdentityRowBody);
    } else if (isClassSlice(q.name)) {
      // An hourly page is evidence of its own class alone: a deleted binding read by the RBAC-write slice is a write
      // here, and whether it was also a delete is the daily read's to say, over the whole stream.
      const own = HOURLY_CLASS[q.name];
      body = parseRows(ClassRow, r.rows)
        .filter((row) => classifyRow(row).includes(own))
        .map((row) => classRowBody(row, [own], ctx.account));
    } else if (q.name === "rbac_use") {
      body = parseRows(RbacRow, r.rows).map(rbacRowBody);
    } else {
      body = parseRows(AuthRow, r.rows).map(authRowBody);
    }
    rows[q.name] = body.length;
    await emit(
      "logs:GetQueryResults",
      { query: q.name, hours },
      { query: q.name, from, to: opts.now, statistics: r.statistics, rows: body },
      body.length,
    );
  }
  return finish();
}
