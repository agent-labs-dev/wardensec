import {
  type CloudWatchClient,
  DescribeAlarmsCommand,
  GetMetricDataCommand,
  GetMetricStreamCommand,
  ListMetricStreamsCommand,
} from "@aws-sdk/client-cloudwatch";
import { type CloudWatchLogsClient, DescribeMetricFiltersCommand } from "@aws-sdk/client-cloudwatch-logs";
import { type EventBridgeClient, ListRulesCommand, ListTargetsByRuleCommand } from "@aws-sdk/client-eventbridge";
import { ListSubscriptionsByTopicCommand, type SNSClient } from "@aws-sdk/client-sns";
import { z } from "zod";
import { sdkRead } from "../aws/lite.js";
import type { oamClient } from "../awslite/svc/oam.js";
import { absorb, absorbSingle, callOnce, paginate, STOP_REASON, type StopReason } from "../collectors/aws/paginate.js";
import type { ScopeContext } from "../collectors/aws/types.js";
import { ReceiptBuilder } from "../collectors/receipt.js";
import type { CollectorReceipt, Token } from "../model/index.js";
import { tokenOr } from "../model/index.js";
import { ALARM_TOKENS } from "../obs/labels.js";
import {
  type AlarmShape,
  type AlarmToken,
  alarmNameOf,
  isWardenNamespace,
  OBS_ALARMS,
  OBS_FILTERS,
  OBS_NAMESPACE,
  topicArn,
  WARDEN_NAMESPACES,
} from "../obs/plane.js";
import { coverageEvaluationPeriods } from "../obs/thresholds.js";
import type { SelfCode } from "../rules/selfcodes.js";
import type { SelfSignal } from "../rules/types.js";
import type { SelfCheckReceipt } from "./receipt.js";

// The observability plane watches itself (.1, 3.7.2, 3.12.4, 3.14). Each run, with the hub role's reads and nothing
// else: Every code ends in a receipt, and a read that did not happen is never a pass.

export const OBSERVE_APIS = {
  alarms: "cloudwatch:DescribeAlarms",
  filters: "logs:DescribeMetricFilters",
  subscriptions: "sns:ListSubscriptionsByTopic",
  streams: "cloudwatch:ListMetricStreams",
  stream: "cloudwatch:GetMetricStream",
  links: "oam:ListLinks",
  link: "oam:GetLink",
  rules: "events:ListRules",
  targets: "events:ListTargetsByRule",
  metricData: "cloudwatch:GetMetricData",
} as const;

/** The codes this check answers for, in receipt order. */
export const OBSERVE_CODES = [
  "OBSERVE_ALARM_DRIFT",
  "NOTICE_UNSUBSCRIBED",
  "OBS_METRICS_FORWARDED",
  "EXPORT_FANOUT",
] as const satisfies readonly SelfCode[];
type ObserveCode = (typeof OBSERVE_CODES)[number];

const ALARM_PREFIX = "wardensec-";
// Bounds on the per-entity tails. A hub with more streams, links or matching rules than this is reported partial.
const MAX_STREAMS = 25;
const MAX_LINKS = 25;
const MAX_FANOUT_RULES = 50;
const METRIC_RESOURCE = "AWS::CloudWatch::Metric";
const SECURITY_HUB_EVENT = { source: "aws.securityhub", "detail-type": "Security Hub Findings - Imported" } as const;
// "As of yesterday": S3 publishes BucketSizeBytes once a day; three days of window always holds the newest point.
const BUCKET_WINDOW_MS = 3 * 86_400_000;

// ---- the reads ----

export interface MetricDataQuery {
  readonly id: string;
  readonly bucket: string;
}

export interface ObserveReads {
  describeAlarms(i: { prefix: string; nextToken?: string }): Promise<object>;
  describeMetricFilters(i: { logGroupName: string; nextToken?: string }): Promise<object>;
  listSubscriptionsByTopic(i: { topicArn: string; nextToken?: string }): Promise<object>;
  listMetricStreams(i: { nextToken?: string }): Promise<object>;
  getMetricStream(i: { name: string }): Promise<object>;
  listRules(i: { nextToken?: string }): Promise<object>;
  listTargetsByRule(i: { rule: string; nextToken?: string }): Promise<object>;
  getMetricData(i: { queries: readonly MetricDataQuery[]; start: Date; end: Date }): Promise<object>;
  listLinks(i: { nextToken?: string }): Promise<object>;
  getLink(i: { arn: string }): Promise<object>;
}

export function observeReads(clients: {
  cloudwatch: CloudWatchClient;
  logs: CloudWatchLogsClient;
  sns: SNSClient;
  events: EventBridgeClient;
  oam: ReturnType<typeof oamClient>;
}): ObserveReads {
  return {
    listLinks: (i) => sdkRead(() => clients.oam.listLinks(i)),
    getLink: (i) => sdkRead(() => clients.oam.getLink(i)),
    describeAlarms: (i) =>
      clients.cloudwatch.send(
        new DescribeAlarmsCommand({
          AlarmNamePrefix: i.prefix,
          AlarmTypes: ["MetricAlarm"],
          MaxRecords: 100,
          NextToken: i.nextToken,
        }),
      ),
    describeMetricFilters: (i) =>
      clients.logs.send(new DescribeMetricFiltersCommand({ logGroupName: i.logGroupName, nextToken: i.nextToken })),
    listSubscriptionsByTopic: (i) =>
      clients.sns.send(new ListSubscriptionsByTopicCommand({ TopicArn: i.topicArn, NextToken: i.nextToken })),
    listMetricStreams: (i) => clients.cloudwatch.send(new ListMetricStreamsCommand({ NextToken: i.nextToken })),
    getMetricStream: (i) => clients.cloudwatch.send(new GetMetricStreamCommand({ Name: i.name })),
    listRules: (i) => clients.events.send(new ListRulesCommand({ EventBusName: "default", NextToken: i.nextToken })),
    listTargetsByRule: (i) =>
      clients.events.send(
        new ListTargetsByRuleCommand({ Rule: i.rule, EventBusName: "default", NextToken: i.nextToken }),
      ),
    getMetricData: (i) =>
      clients.cloudwatch.send(
        new GetMetricDataCommand({
          StartTime: i.start,
          EndTime: i.end,
          ScanBy: "TimestampDescending",
          MetricDataQueries: i.queries.map((q) => ({
            Id: q.id,
            ReturnData: true,
            MetricStat: {
              Metric: {
                Namespace: "AWS/S3",
                MetricName: "BucketSizeBytes",
                Dimensions: [
                  { Name: "BucketName", Value: q.bucket },
                  { Name: "StorageType", Value: "StandardStorage" },
                ],
              },
              Period: 86_400,
              Stat: "Average",
            },
          })),
        }),
      ),
  };
}

const When = z.union([z.date(), z.string()]);
const Dimension = z.looseObject({ Name: z.string().optional(), Value: z.string().optional() });

const AlarmsPage = z.looseObject({
  MetricAlarms: z
    .array(
      z.looseObject({
        AlarmName: z.string().optional(),
        StateValue: z.string().optional(),
        StateUpdatedTimestamp: When.optional(),
        Namespace: z.string().optional(),
        MetricName: z.string().optional(),
        Statistic: z.string().optional(),
        ExtendedStatistic: z.string().optional(),
        Dimensions: z.array(Dimension).optional(),
        Unit: z.string().optional(),
        Period: z.number().optional(),
        EvaluationPeriods: z.number().optional(),
        DatapointsToAlarm: z.number().optional(),
        Threshold: z.number().optional(),
        ThresholdMetricId: z.string().optional(),
        ComparisonOperator: z.string().optional(),
        TreatMissingData: z.string().optional(),
        ActionsEnabled: z.boolean().optional(),
        AlarmActions: z.array(z.string()).optional(),
        OKActions: z.array(z.string()).optional(),
        Metrics: z
          .array(
            z.looseObject({
              Id: z.string().optional(),
              Expression: z.string().optional(),
              Label: z.string().optional(),
              ReturnData: z.boolean().optional(),
              MetricStat: z
                .looseObject({
                  Metric: z
                    .looseObject({
                      Namespace: z.string().optional(),
                      MetricName: z.string().optional(),
                      Dimensions: z.array(Dimension).optional(),
                    })
                    .optional(),
                  Period: z.number().optional(),
                  Stat: z.string().optional(),
                  Unit: z.string().optional(),
                })
                .optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
type AlarmRecord = NonNullable<z.infer<typeof AlarmsPage>["MetricAlarms"]>[number];

const MetricFiltersPage = z.looseObject({
  metricFilters: z
    .array(
      z.looseObject({
        filterName: z.string().optional(),
        filterPattern: z.string().optional(),
        metricTransformations: z
          .array(
            z.looseObject({
              metricName: z.string().optional(),
              metricNamespace: z.string().optional(),
              metricValue: z.string().optional(),
              defaultValue: z.number().optional(),
              dimensions: z.record(z.string(), z.string()).optional(),
              unit: z.string().optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
  nextToken: z.string().optional(),
});
type FilterRecord = NonNullable<z.infer<typeof MetricFiltersPage>["metricFilters"]>[number];

const SubscriptionsPage = z.looseObject({
  Subscriptions: z.array(z.looseObject({ SubscriptionArn: z.string().optional() })).optional(),
  NextToken: z.string().optional(),
});

const StreamsPage = z.looseObject({
  Entries: z.array(z.looseObject({ Name: z.string().optional(), State: z.string().optional() })).optional(),
  NextToken: z.string().optional(),
});
const NamespaceFilter = z.looseObject({
  Namespace: z.string().optional(),
  MetricNames: z.array(z.string()).optional(),
});
const Stream = z.looseObject({
  State: z.string().optional(),
  IncludeFilters: z.array(NamespaceFilter).optional(),
  ExcludeFilters: z.array(NamespaceFilter).optional(),
});

const LinksPage = z.looseObject({
  Items: z
    .array(z.looseObject({ Arn: z.string().optional(), ResourceTypes: z.array(z.string()).optional() }))
    .optional(),
  NextToken: z.string().optional(),
});
const Link = z.looseObject({
  ResourceTypes: z.array(z.string()).optional(),
  LinkConfiguration: z
    .looseObject({ MetricConfiguration: z.looseObject({ Filter: z.string().optional() }).optional() })
    .optional(),
});

const RulesPage = z.looseObject({
  Rules: z
    .array(
      z.looseObject({ Name: z.string().optional(), State: z.string().optional(), EventPattern: z.string().optional() }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
const TargetsPage = z.looseObject({
  Targets: z.array(z.looseObject({ Arn: z.string().optional() })).optional(),
  NextToken: z.string().optional(),
});

const MetricData = z.looseObject({
  MetricDataResults: z
    .array(
      z.looseObject({
        Id: z.string().optional(),
        Timestamps: z.array(When).optional(),
        Values: z.array(z.number()).optional(),
      }),
    )
    .optional(),
});

export type ObserveRead<T> = { status: "read"; value: T } | { status: "unobserved"; reason: Token };

export type AlarmState = "OK" | "ALARM" | "INSUFFICIENT_DATA" | "UNREAD";
export interface AlarmStateRow {
  alarm: AlarmToken;
  state: AlarmState;
  since: string | null;
}

// Drift is a closed token naming what differs, never the value that differs.
export type DriftField =
  | "absent"
  | "pattern"
  | "metric"
  | "value"
  | "default_value"
  | "unit"
  | "dimensions"
  | "statistic"
  | "period"
  | "queries"
  | "evaluation_periods"
  | "datapoints"
  | "threshold"
  | "comparison"
  | "missing_data"
  | "actions";

export interface AlarmsView {
  states: AlarmStateRow[];
  read_at: string;
  // The five plane alarms as read; a token absent from the map was not seen.
  plane: Partial<Record<AlarmToken, AlarmRecord>>;
  exhausted: boolean;
}

export interface FiltersView {
  // The plane's five filters by metric, as read; null when the group holds no filter of that name.
  plane: Record<string, FilterRecord | null>;
  exhausted: boolean;
}

export interface NoticeView {
  topic_exists: boolean;
  confirmed: number;
  pending: number;
  exhausted: boolean;
}

export interface ForwardView {
  read: number;
  exporting: number;
  // Read and could not be decided (a link filter outside the evaluated grammar).
  undecided: number;
  exhausted: boolean;
}

export interface FanoutView {
  rules_forwarding: number;
  targets_outside: number;
  undecided: number;
  exhausted: boolean;
}

export interface BucketSize {
  bytes: number;
  as_of: string;
}
export interface BucketSizes {
  state: BucketSize | null;
  spool: BucketSize | null;
}

export interface ObserveReadResult {
  partition: string;
  notice_topic: string;
  alarms: ObserveRead<AlarmsView>;
  filters: ObserveRead<FiltersView>;
  notice: ObserveRead<NoticeView>;
  streams: ObserveRead<ForwardView>;
  links: ObserveRead<ForwardView>;
  // null: the Security Hub sink is off, so nothing of Warden's is imported to fan out.
  fanout: ObserveRead<FanoutView> | null;
  // null: no bucket-size read was asked for this run.
  bucket_sizes: ObserveRead<BucketSizes> | null;
  receipts: CollectorReceipt[];
}

function unread(api: string, stop: StopReason): Token {
  return STOP_REASON[stop] ?? tokenOr(api, "ReadFailed");
}

const iso = (v: Date | string | undefined): string | null => {
  if (v === undefined) return null;
  const ms = v instanceof Date ? v.getTime() : Date.parse(v);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
};

const STATES: ReadonlySet<string> = new Set(["OK", "ALARM", "INSUFFICIENT_DATA"]);
const TOKEN_BY_NAME: ReadonlyMap<string, AlarmToken> = new Map(ALARM_TOKENS.map((t) => [alarmNameOf(t), t]));
const PLANE_TOKENS: ReadonlySet<AlarmToken> = new Set(OBS_ALARMS.map((a) => a.token));

async function readAlarms(ctx: ScopeContext, receipt: ReceiptBuilder, reads: ObserveReads) {
  const states = new Map<AlarmToken, AlarmStateRow>();
  const plane: Partial<Record<AlarmToken, AlarmRecord>> = {};
  const outcome = await paginate<z.infer<typeof AlarmsPage>>(
    ctx,
    receipt,
    {
      api: OBSERVE_APIS.alarms,
      bucket: `cloudwatch/${ctx.account}/${ctx.region}`,
      request: { Scope: "observe" },
      send: async (token) =>
        AlarmsPage.parse(
          await reads.describeAlarms({ prefix: ALARM_PREFIX, ...(token === undefined ? {} : { nextToken: token }) }),
        ),
      nextToken: (out) => out.NextToken,
      items: (out) => out.MetricAlarms?.length ?? 0,
      maxPages: 5,
    },
    (env) => {
      for (const a of env.out.MetricAlarms ?? []) {
        const token = a.AlarmName === undefined ? undefined : TOKEN_BY_NAME.get(a.AlarmName);
        if (token === undefined) continue;
        const state = a.StateValue !== undefined && STATES.has(a.StateValue) ? (a.StateValue as AlarmState) : "UNREAD";
        states.set(token, { alarm: token, state, since: iso(a.StateUpdatedTimestamp) });
        if (PLANE_TOKENS.has(token)) plane[token] = a;
      }
    },
  );
  absorb(receipt, outcome, { primary: true, action: OBSERVE_APIS.alarms });
  if (outcome.stop !== undefined && outcome.pages === 0) {
    return { status: "unobserved", reason: unread(OBSERVE_APIS.alarms, outcome.stop) } as const;
  }
  const rows = ALARM_TOKENS.flatMap((t) => {
    const row = states.get(t);
    return row === undefined ? [] : [row];
  });
  const value: AlarmsView = {
    states: rows,
    read_at: new Date(ctx.clock.now()).toISOString(),
    plane,
    exhausted: outcome.exhausted,
  };
  return { status: "read", value } as const;
}

async function readFilters(ctx: ScopeContext, receipt: ReceiptBuilder, reads: ObserveReads, logGroup: string) {
  const plane: Record<string, FilterRecord | null> = Object.fromEntries(OBS_FILTERS.map((f) => [f.metric, null]));
  const byName = new Map<string, string>(OBS_FILTERS.map((f) => [f.name, f.metric]));
  const outcome = await paginate<z.infer<typeof MetricFiltersPage>>(
    ctx,
    receipt,
    {
      api: OBSERVE_APIS.filters,
      bucket: `logs/${ctx.account}/${ctx.region}`,
      request: { Scope: "observe" },
      send: async (token) =>
        MetricFiltersPage.parse(
          await reads.describeMetricFilters({
            logGroupName: logGroup,
            ...(token === undefined ? {} : { nextToken: token }),
          }),
        ),
      nextToken: (out) => out.nextToken,
      items: (out) => out.metricFilters?.length ?? 0,
      maxPages: 10,
    },
    (env) => {
      for (const f of env.out.metricFilters ?? []) {
        const metric = f.filterName === undefined ? undefined : byName.get(f.filterName);
        if (metric !== undefined) plane[metric] = f;
      }
    },
  );
  absorb(receipt, outcome, { action: OBSERVE_APIS.filters });
  if (outcome.stop !== undefined && outcome.pages === 0) {
    return { status: "unobserved", reason: unread(OBSERVE_APIS.filters, outcome.stop) } as const;
  }
  return { status: "read", value: { plane, exhausted: outcome.exhausted } satisfies FiltersView } as const;
}

async function readNotice(ctx: ScopeContext, receipt: ReceiptBuilder, reads: ObserveReads, topic: string) {
  const view: NoticeView = { topic_exists: true, confirmed: 0, pending: 0, exhausted: false };
  const outcome = await paginate<z.infer<typeof SubscriptionsPage>>(
    ctx,
    receipt,
    {
      api: OBSERVE_APIS.subscriptions,
      bucket: `sns/${ctx.account}/${ctx.region}`,
      request: { Scope: "observe" },
      send: async (token) =>
        SubscriptionsPage.parse(
          await reads.listSubscriptionsByTopic({
            topicArn: topic,
            ...(token === undefined ? {} : { nextToken: token }),
          }),
        ),
      nextToken: (out) => out.NextToken,
      items: (out) => out.Subscriptions?.length ?? 0,
      maxPages: 10,
      // SNS answers NotFound for a deleted topic: that is the answer, not a failed read.
      expectNotFound: true,
    },
    (env) => {
      for (const s of env.out.Subscriptions ?? []) {
        // Confirmed only once SNS has replaced the placeholder ("PendingConfirmation", "Deleted") with an ARN.
        if (s.SubscriptionArn?.startsWith("arn:") === true) view.confirmed += 1;
        else view.pending += 1;
      }
    },
  );
  if (outcome.stop === "NotFound" && outcome.pages === 0) {
    return { status: "read", value: { ...view, topic_exists: false, exhausted: true } } as const;
  }
  absorb(receipt, outcome, { action: OBSERVE_APIS.subscriptions });
  if (outcome.stop !== undefined && outcome.pages === 0) {
    return { status: "unobserved", reason: unread(OBSERVE_APIS.subscriptions, outcome.stop) } as const;
  }
  view.exhausted = outcome.exhausted;
  return { status: "read", value: view } as const;
}

type NsFilter = z.infer<typeof NamespaceFilter>;

/** Whether a metric stream with these filters carries any Warden namespace. */
export function streamExports(include: readonly NsFilter[] | undefined, exclude: readonly NsFilter[] | undefined) {
  if (include !== undefined && include.length > 0) {
    return include.some((f) => f.Namespace !== undefined && isWardenNamespace(f.Namespace));
  }
  // Every namespace but the excluded: home only when each Warden namespace is excluded whole.
  const whole = new Set(
    (exclude ?? []).filter((f) => (f.MetricNames ?? []).length === 0).map((f) => f.Namespace ?? ""),
  );
  return WARDEN_NAMESPACES.some((ns) => !whole.has(ns));
}

async function readStreams(ctx: ScopeContext, receipt: ReceiptBuilder, reads: ObserveReads) {
  const names: string[] = [];
  const view: ForwardView = { read: 0, exporting: 0, undecided: 0, exhausted: true };
  const list = await paginate<z.infer<typeof StreamsPage>>(
    ctx,
    receipt,
    {
      api: OBSERVE_APIS.streams,
      bucket: `cloudwatch/${ctx.account}/${ctx.region}`,
      request: { Scope: "observe" },
      send: async (token) =>
        StreamsPage.parse(await reads.listMetricStreams(token === undefined ? {} : { nextToken: token })),
      nextToken: (out) => out.NextToken,
      items: (out) => out.Entries?.length ?? 0,
      maxPages: 5,
    },
    (env) => {
      for (const s of env.out.Entries ?? []) {
        // A stopped stream sends nothing while stopped; starting it again is a change the next run reads.
        if (s.Name !== undefined && s.State !== "stopped") names.push(s.Name);
      }
    },
  );
  absorb(receipt, list, { action: OBSERVE_APIS.streams });
  if (list.stop !== undefined && list.pages === 0) {
    return { status: "unobserved", reason: unread(OBSERVE_APIS.streams, list.stop) } as const;
  }
  view.exhausted = list.exhausted && names.length <= MAX_STREAMS;
  for (const name of names.slice(0, MAX_STREAMS)) {
    const r = await callOnce<z.infer<typeof Stream>>(ctx, receipt, {
      api: OBSERVE_APIS.stream,
      bucket: `cloudwatch/${ctx.account}/${ctx.region}`,
      request: { Scope: "observe" },
      send: async () => Stream.parse(await reads.getMetricStream({ name })),
    });
    if (!r.ok) {
      absorbSingle(receipt, r, { action: OBSERVE_APIS.stream });
      view.exhausted = false;
      continue;
    }
    view.read += 1;
    if (r.env.out.State !== "stopped" && streamExports(r.env.out.IncludeFilters, r.env.out.ExcludeFilters)) {
      view.exporting += 1;
    }
  }
  return { status: "read", value: view } as const;
}

// The link filter grammar this check evaluates: `Namespace IN (...)` and `Namespace NOT IN (...)` over single-quoted
// names.
const LINK_FILTER = /^\s*namespace\s+(not\s+)?in\s*\(\s*('[^'\\]*'(?:\s*,\s*'[^'\\]*')*)\s*\)\s*$/i;

/** true: the filter lets a Warden namespace through; false: it does not; null: outside the evaluated grammar. */
export function linkFilterExports(filter: string): boolean | null {
  const m = LINK_FILTER.exec(filter);
  if (m === null) return null;
  const names = (m[2] ?? "").split(",").map((s) => s.trim().slice(1, -1));
  if (m[1] === undefined) return names.some(isWardenNamespace);
  const listed = new Set(names);
  return WARDEN_NAMESPACES.some((ns) => !listed.has(ns));
}

async function readLinks(ctx: ScopeContext, receipt: ReceiptBuilder, reads: ObserveReads) {
  const { listLinks, getLink } = reads;
  const arns: string[] = [];
  const view: ForwardView = { read: 0, exporting: 0, undecided: 0, exhausted: true };
  const list = await paginate<z.infer<typeof LinksPage>>(
    ctx,
    receipt,
    {
      api: OBSERVE_APIS.links,
      bucket: `oam/${ctx.account}/${ctx.region}`,
      request: { Scope: "observe" },
      send: async (token) => LinksPage.parse(await listLinks(token === undefined ? {} : { nextToken: token })),
      nextToken: (out) => out.NextToken,
      items: (out) => out.Items?.length ?? 0,
      maxPages: 5,
    },
    (env) => {
      for (const l of env.out.Items ?? []) {
        view.read += 1;
        if (l.Arn !== undefined && (l.ResourceTypes ?? []).includes(METRIC_RESOURCE)) arns.push(l.Arn);
      }
    },
  );
  absorb(receipt, list, { action: OBSERVE_APIS.links });
  if (list.stop !== undefined && list.pages === 0) {
    return { status: "unobserved", reason: unread(OBSERVE_APIS.links, list.stop) } as const;
  }
  view.exhausted = list.exhausted && arns.length <= MAX_LINKS;
  for (const arn of arns.slice(0, MAX_LINKS)) {
    const r = await callOnce<z.infer<typeof Link>>(ctx, receipt, {
      api: OBSERVE_APIS.link,
      bucket: `oam/${ctx.account}/${ctx.region}`,
      request: { Scope: "observe" },
      send: async () => Link.parse(await getLink({ arn })),
    });
    if (!r.ok) {
      absorbSingle(receipt, r, { action: OBSERVE_APIS.link });
      view.exhausted = false;
      continue;
    }
    const filter = r.env.out.LinkConfiguration?.MetricConfiguration?.Filter;
    const verdict = filter === undefined || filter.trim() === "" ? true : linkFilterExports(filter);
    if (verdict === null) view.undecided += 1;
    else if (verdict) view.exporting += 1;
  }
  return { status: "read", value: view } as const;
}

// One event-pattern field against one value: true matches, false does not, null is an operator not evaluated.
function fieldMatches(spec: unknown, value: string): boolean | null {
  if (spec === undefined) return true;
  if (!Array.isArray(spec)) return null;
  let undecided = false;
  for (const el of spec) {
    if (typeof el === "string") {
      if (el === value) return true;
      continue;
    }
    if (el === null || typeof el !== "object" || Object.keys(el).length !== 1) {
      undecided = true;
      continue;
    }
    const [op, arg] = Object.entries(el)[0] as [string, unknown];
    if (op === "prefix" && typeof arg === "string") {
      if (value.startsWith(arg)) return true;
    } else if (op === "equals-ignore-case" && typeof arg === "string") {
      if (value.toLowerCase() === arg.toLowerCase()) return true;
    } else if (op === "anything-but" && (typeof arg === "string" || Array.isArray(arg))) {
      const not = Array.isArray(arg) ? arg : [arg];
      if (not.every((n) => typeof n === "string")) {
        if (!not.includes(value)) return true;
      } else undecided = true;
    } else {
      undecided = true;
    }
  }
  return undecided ? null : false;
}

/** Whether a rule's event pattern can match a Security Hub import: true, false, or null when it cannot be decided. */
export function matchesSecurityHubImport(eventPattern: string): boolean | null {
  let p: unknown;
  try {
    p = JSON.parse(eventPattern);
  } catch {
    return null;
  }
  if (p === null || typeof p !== "object" || Array.isArray(p)) return null;
  const pattern = p as Record<string, unknown>;
  const source = fieldMatches(pattern.source, SECURITY_HUB_EVENT.source);
  const type = fieldMatches(pattern["detail-type"], SECURITY_HUB_EVENT["detail-type"]);
  if (source === false || type === false) return false;
  if (source === null || type === null) return null;
  // Other fields (detail, account, region) narrow which imports match, never whether any can: counted as a match.
  return true;
}

const ARN = /^arn:[a-z0-9-]+:([a-z0-9-]+):([a-z0-9-]*):(\d{12})?:(.*)$/;

/** A target outside the account: another account's resource, or an API destination (an endpoint outside AWS). */
function outsideAccount(targetArn: string, account: string): boolean {
  const m = ARN.exec(targetArn);
  if (m === null) return true;
  if (m[3] !== undefined && m[3] !== account) return true;
  return m[1] === "events" && (m[4] ?? "").startsWith("api-destination/");
}

async function readFanout(ctx: ScopeContext, receipt: ReceiptBuilder, reads: ObserveReads) {
  const view: FanoutView = { rules_forwarding: 0, targets_outside: 0, undecided: 0, exhausted: true };
  const matching: string[] = [];
  const list = await paginate<z.infer<typeof RulesPage>>(
    ctx,
    receipt,
    {
      api: OBSERVE_APIS.rules,
      bucket: `events/${ctx.account}/${ctx.region}`,
      request: { Scope: "observe" },
      send: async (token) => RulesPage.parse(await reads.listRules(token === undefined ? {} : { nextToken: token })),
      nextToken: (out) => out.NextToken,
      items: (out) => out.Rules?.length ?? 0,
      maxPages: 10,
    },
    (env) => {
      for (const r of env.out.Rules ?? []) {
        if (r.Name === undefined || r.EventPattern === undefined) continue;
        if (r.State !== "ENABLED" && r.State !== "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS") continue;
        const m = matchesSecurityHubImport(r.EventPattern);
        if (m === null) view.undecided += 1;
        else if (m) matching.push(r.Name);
      }
    },
  );
  absorb(receipt, list, { action: OBSERVE_APIS.rules });
  if (list.stop !== undefined && list.pages === 0) {
    return { status: "unobserved", reason: unread(OBSERVE_APIS.rules, list.stop) } as const;
  }
  view.exhausted = list.exhausted && matching.length <= MAX_FANOUT_RULES;
  for (const rule of matching.slice(0, MAX_FANOUT_RULES)) {
    let outside = 0;
    const targets = await paginate<z.infer<typeof TargetsPage>>(
      ctx,
      receipt,
      {
        api: OBSERVE_APIS.targets,
        bucket: `events/${ctx.account}/${ctx.region}`,
        request: { Scope: "observe" },
        send: async (token) =>
          TargetsPage.parse(
            await reads.listTargetsByRule({ rule, ...(token === undefined ? {} : { nextToken: token }) }),
          ),
        nextToken: (out) => out.NextToken,
        items: (out) => out.Targets?.length ?? 0,
        maxPages: 3,
      },
      (env) => {
        for (const t of env.out.Targets ?? [])
          if (t.Arn !== undefined && outsideAccount(t.Arn, ctx.account)) outside += 1;
      },
    );
    absorb(receipt, targets, { action: OBSERVE_APIS.targets });
    if (!targets.exhausted) view.exhausted = false;
    if (outside > 0) {
      view.rules_forwarding += 1;
      view.targets_outside += outside;
    }
  }
  return { status: "read", value: view } as const;
}

async function readBucketSizes(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  reads: ObserveReads,
  buckets: { state: string; spool: string },
) {
  const end = new Date(ctx.clock.now());
  const start = new Date(end.getTime() - BUCKET_WINDOW_MS);
  const queries = [
    { id: "state", bucket: buckets.state },
    { id: "spool", bucket: buckets.spool },
  ];
  const r = await callOnce<z.infer<typeof MetricData>>(ctx, receipt, {
    api: OBSERVE_APIS.metricData,
    bucket: `cloudwatch/${ctx.account}/${ctx.region}`,
    request: { Scope: "observe" },
    send: async () => MetricData.parse(await reads.getMetricData({ queries, start, end })),
  });
  if (!r.ok) {
    absorbSingle(receipt, r, { action: OBSERVE_APIS.metricData });
    return { status: "unobserved", reason: unread(OBSERVE_APIS.metricData, r.stop) } as const;
  }
  const newest = (id: string): BucketSize | null => {
    const row = (r.env.out.MetricDataResults ?? []).find((x) => x.Id === id);
    let best: BucketSize | null = null;
    const ts = row?.Timestamps ?? [];
    const vs = row?.Values ?? [];
    for (let i = 0; i < Math.min(ts.length, vs.length); i += 1) {
      const at = iso(ts[i]);
      const v = vs[i];
      if (at === null || v === undefined || !Number.isFinite(v) || v < 0) continue;
      if (best === null || at > best.as_of) best = { bytes: Math.round(v), as_of: at };
    }
    return best;
  };
  return { status: "read", value: { state: newest("state"), spool: newest("spool") } } as const;
}

export interface ReadObserveArgs {
  // The hub account and home region: ctx.account and ctx.region.
  ctx: ScopeContext;
  reads: ObserveReads;
  partition: string;
  // config.ledger.log_group: the group the plane's filters sit on.
  log_group: string;
  // The state and spool buckets, on a full run; null where this run makes no bucket-size read.
  buckets: { state: string; spool: string } | null;
  // Whether an effective export target names the Security Hub sink.
  securityhub_sink: boolean;
}

export async function readObserve(a: ReadObserveArgs): Promise<ObserveReadResult> {
  const receipt = new ReceiptBuilder("selfcheck", { account: a.ctx.account, region: a.ctx.region }, a.ctx.clock);
  const notice_topic = topicArn("notice", a.partition, a.ctx.region, a.ctx.account);
  const alarms = await readAlarms(a.ctx, receipt, a.reads);
  const filters = await readFilters(a.ctx, receipt, a.reads, a.log_group);
  const notice = await readNotice(a.ctx, receipt, a.reads, notice_topic);
  const streams = await readStreams(a.ctx, receipt, a.reads);
  const links = await readLinks(a.ctx, receipt, a.reads);
  const fanout = a.securityhub_sink ? await readFanout(a.ctx, receipt, a.reads) : null;
  const bucket_sizes = a.buckets === null ? null : await readBucketSizes(a.ctx, receipt, a.reads, a.buckets);
  return {
    partition: a.partition,
    notice_topic,
    alarms,
    filters,
    notice,
    streams,
    links,
    fanout,
    bucket_sizes,
    receipts: [receipt.finish()],
  };
}

// ---- the verdicts ----

export interface ObserveInputs {
  hub_account: string;
  home_region: string;
  // config.scan.interval_max_seconds: the widest gap the install permits, which the coverage alarm's window covers (as
  // the dead-man's does; selfcheck/deadman.ts says why the ceiling, not the CronJob's schedule).
  interval_max_seconds: number;
  reads: ObserveReadResult | null;
}

export interface ObserveResult {
  signals: SelfSignal[];
  receipts: SelfCheckReceipt[];
  // The health record's `alarms` and `alarms_read_at` (.1); empty and null when unread.
  alarms: AlarmStateRow[];
  alarms_read_at: string | null;
  // The health page's bucket sizes; null when unread or not asked for, never a zero.
  bucket_sizes: BucketSizes | null;
}

function receiptOf(code: ObserveCode, status: SelfCheckReceipt["status"], sentence: string): SelfCheckReceipt {
  return { code, status, sentence: status === "complete" ? null : sentence };
}

const sameList = (a: readonly string[] | undefined, b: readonly string[]): boolean =>
  (a ?? []).length === b.length && b.every((x, i) => (a ?? [])[i] === x);

function filterDrift(f: (typeof OBS_FILTERS)[number], read: FilterRecord | null): DriftField | null {
  if (read === null) return "absent";
  if (read.filterPattern !== f.pattern) return "pattern";
  const ts = read.metricTransformations ?? [];
  const t = ts[0];
  if (ts.length !== 1 || t === undefined || t.metricNamespace !== OBS_NAMESPACE || t.metricName !== f.metric) {
    return "metric";
  }
  if (t.metricValue !== f.value) return "value";
  if (t.defaultValue !== f.defaultValue) return "default_value";
  if (t.unit !== f.unit) return "unit";
  if (Object.keys(t.dimensions ?? {}).length > 0) return "dimensions";
  return null;
}

function queriesMatch(shape: AlarmShape, read: AlarmRecord): boolean {
  const want = shape.queries ?? [];
  const got = read.Metrics ?? [];
  if (want.length !== got.length) return false;
  return want.every((q, i) => {
    const g = got[i];
    if (g === undefined || g.Id !== q.id || (g.ReturnData ?? true) !== q.returnData) return false;
    if (g.Expression !== q.expression || g.Label !== q.label) return false;
    if (q.metric === undefined) return g.MetricStat === undefined;
    const s = g.MetricStat;
    return (
      s !== undefined &&
      s.Metric?.Namespace === q.metric.namespace &&
      s.Metric?.MetricName === q.metric.name &&
      (s.Metric?.Dimensions ?? []).length === 0 &&
      s.Period === q.metric.period &&
      s.Stat === q.metric.stat &&
      s.Unit === undefined
    );
  });
}

// What differs in one plane alarm, the coverage alarm's evaluation periods aside (periodsDrift).
function alarmDrift(a: (typeof OBS_ALARMS)[number], read: AlarmRecord, topic: string): DriftField | null {
  const s = a.shape;
  if (s.metric !== undefined) {
    if (read.Namespace !== s.metric.namespace || read.MetricName !== s.metric.name || read.Metrics !== undefined) {
      return "metric";
    }
    if ((read.Dimensions ?? []).length > 0 || read.Unit !== undefined) return "dimensions";
    if (read.Statistic !== s.metric.statistic || read.ExtendedStatistic !== undefined) return "statistic";
    if (read.Period !== s.metric.period) return "period";
  } else if (read.Namespace !== undefined || read.MetricName !== undefined || !queriesMatch(s, read)) {
    return "queries";
  }
  if (s.evaluationPeriods !== null && read.EvaluationPeriods !== s.evaluationPeriods) return "evaluation_periods";
  const datapoints = read.DatapointsToAlarm ?? read.EvaluationPeriods;
  if (datapoints !== (s.datapointsToAlarm ?? read.EvaluationPeriods)) return "datapoints";
  if (read.ThresholdMetricId !== undefined || read.Threshold !== s.threshold) return "threshold";
  if (read.ComparisonOperator !== s.comparison) return "comparison";
  if (read.TreatMissingData !== s.treatMissingData) return "missing_data";
  // ActionsEnabled absent is not "enabled": DisableAlarmActions is the silent switch this check exists to see.
  if (read.ActionsEnabled !== true || !sameList(read.AlarmActions, [topic]) || !sameList(read.OKActions, [topic])) {
    return "actions";
  }
  return null;
}

function driftCheck(i: ObserveInputs, r: ObserveReadResult, out: ObserveResult): void {
  const code = "OBSERVE_ALARM_DRIFT";
  const where = { account: i.hub_account, region: i.home_region };
  const gaps: string[] = [];
  const raise = (subject: string, field: DriftField, facts: Record<string, number> = {}) =>
    out.signals.push({ code, ...where, subject, facts: { field, ...facts } });

  if (r.filters.status === "unobserved") {
    gaps.push(`the metric filters on the ledger group could not be read (${r.filters.reason})`);
  } else {
    const v = r.filters.value;
    for (const f of OBS_FILTERS) {
      const read = v.plane[f.metric] ?? null;
      // A filter not seen on a list cut short may be on a page that was not read.
      if (read === null && !v.exhausted) continue;
      const field = filterDrift(f, read);
      if (field !== null) raise(`filter:${f.metric}`, field);
    }
    if (!v.exhausted) gaps.push("only part of the ledger group's metric filters were listed");
  }

  if (r.alarms.status === "unobserved") {
    gaps.push(`the Warden alarms could not be read (${r.alarms.reason})`);
  } else {
    const v = r.alarms.value;
    for (const a of OBS_ALARMS) {
      const read = v.plane[a.token];
      if (read === undefined) {
        if (v.exhausted) raise(`alarm:${a.token}`, "absent");
        continue;
      }
      const field = alarmDrift(a, read, topicArn(a.topic, r.partition, i.home_region, i.hub_account));
      if (field !== null) {
        raise(`alarm:${a.token}`, field);
        continue;
      }
      if (a.shape.evaluationPeriods === null) periodsCheck(i, read, raise, gaps);
    }
    if (!v.exhausted) gaps.push("only part of the Warden alarms were listed");
  }

  if (r.notice.status === "unobserved") {
    gaps.push(`the notice topic could not be read (${r.notice.reason})`);
  } else if (!r.notice.value.topic_exists) {
    raise("notice_topic", "absent");
  }

  // The filters and the alarms are what the code is about: without either read, nothing was compared that would let
  // yesterday's finding resolve.
  const status =
    r.filters.status === "unobserved" || r.alarms.status === "unobserved"
      ? "unobserved"
      : gaps.length === 0
        ? "complete"
        : "partial";
  out.receipts.push(
    receiptOf(
      code,
      status,
      `Warden could not compare the whole observability plane with the release: ${gaps.join("; ")}`,
    ),
  );
}

function periodsCheck(
  i: ObserveInputs,
  read: AlarmRecord,
  raise: (subject: string, field: DriftField, facts?: Record<string, number>) => void,
  gaps: string[],
): void {
  let expected: number;
  try {
    expected = coverageEvaluationPeriods(i.interval_max_seconds);
  } catch {
    gaps.push("the signed scan interval is not a usable number, so the coverage alarm's window was not checked");
    return;
  }
  if (read.EvaluationPeriods !== expected) {
    raise("alarm:coverage_low", "evaluation_periods", {
      evaluation_periods: read.EvaluationPeriods ?? 0,
      expected_evaluation_periods: expected,
      interval_max_seconds: i.interval_max_seconds,
    });
  }
}

function noticeCheck(i: ObserveInputs, r: ObserveReadResult, out: ObserveResult): void {
  const code = "NOTICE_UNSUBSCRIBED";
  const where = { account: i.hub_account, region: i.home_region };
  if (r.notice.status === "unobserved") {
    out.receipts.push(
      receiptOf(
        code,
        "unobserved",
        `Warden could not list the subscriptions on ${r.notice_topic} (${r.notice.reason}), so nothing here says whether an operations notice reaches anybody`,
      ),
    );
    return;
  }
  const v = r.notice.value;
  if (!v.topic_exists) {
    out.signals.push({ code, ...where, subject: "topic_absent", facts: { confirmed: 0, pending: 0 } });
  } else if (v.confirmed === 0) {
    out.signals.push({
      code,
      ...where,
      subject: v.pending > 0 ? "subscription_unconfirmed" : "no_subscription",
      facts: { confirmed: 0, pending: v.pending },
    });
  }
  out.receipts.push(
    receiptOf(
      code,
      v.exhausted || v.confirmed > 0 ? "complete" : "partial",
      "Warden listed only part of the notice topic's subscriptions, so a confirmed one may be missing from this count",
    ),
  );
}

function forwardCheck(i: ObserveInputs, r: ObserveReadResult, out: ObserveResult): void {
  const code = "OBS_METRICS_FORWARDED";
  const where = { account: i.hub_account, region: i.home_region };
  const gaps: string[] = [];
  if (r.streams.status === "read") {
    const v = r.streams.value;
    if (v.exporting > 0) {
      out.signals.push({ code, ...where, subject: "stream", facts: { exporting: v.exporting, streams_read: v.read } });
    }
    if (!v.exhausted) gaps.push("only part of the metric streams were read");
  } else {
    gaps.push(`the metric streams could not be listed (${r.streams.reason})`);
  }
  if (r.links.status === "read") {
    const v = r.links.value;
    if (v.exporting > 0) {
      out.signals.push({ code, ...where, subject: "link", facts: { exporting: v.exporting, links_read: v.read } });
    }
    if (!v.exhausted) gaps.push("only part of the observability links were read");
    if (v.undecided > 0) gaps.push(`${v.undecided} observability link filters are outside what Warden evaluates`);
  } else {
    gaps.push(`the observability links could not be listed (${r.links.reason})`);
  }
  const status =
    r.streams.status === "unobserved" && r.links.status === "unobserved"
      ? "unobserved"
      : gaps.length === 0
        ? "complete"
        : "partial";
  out.receipts.push(
    receiptOf(code, status, `Warden could not see every way its metrics may leave the account: ${gaps.join("; ")}`),
  );
}

function fanoutCheck(i: ObserveInputs, r: ObserveReadResult, out: ObserveResult): void {
  const code = "EXPORT_FANOUT";
  const where = { account: i.hub_account, region: i.home_region };
  if (r.fanout === null) {
    // The Security Hub sink is off: no Warden import exists to be forwarded, so the code's condition is answered.
    out.receipts.push(receiptOf(code, "complete", ""));
    return;
  }
  if (r.fanout.status === "unobserved") {
    out.receipts.push(
      receiptOf(
        code,
        "unobserved",
        `Warden could not list the rules on the default event bus (${r.fanout.reason}), so nothing here says whether its Security Hub imports are forwarded`,
      ),
    );
    return;
  }
  const v = r.fanout.value;
  if (v.rules_forwarding > 0) {
    out.signals.push({
      code,
      ...where,
      subject: "default_bus",
      facts: { rules_forwarding: v.rules_forwarding, targets_outside: v.targets_outside },
    });
  }
  const gaps = [
    ...(v.exhausted ? [] : ["only part of the default bus's rules or their targets were read"]),
    ...(v.undecided > 0 ? [`${v.undecided} rule patterns are outside what Warden evaluates`] : []),
  ];
  out.receipts.push(
    receiptOf(
      code,
      gaps.length === 0 ? "complete" : "partial",
      `Warden could not decide every default-bus rule: ${gaps.join("; ")}`,
    ),
  );
}

export function evaluateObserve(i: ObserveInputs): ObserveResult {
  const out: ObserveResult = { signals: [], receipts: [], alarms: [], alarms_read_at: null, bucket_sizes: null };
  const r = i.reads;
  if (r === null) {
    for (const code of OBSERVE_CODES) {
      out.receipts.push(
        receiptOf(
          code,
          "unobserved",
          "Warden made no observability-plane read this run (the AWS collection step did not complete, or AWS is disabled)",
        ),
      );
    }
    return out;
  }
  if (r.alarms.status === "read") {
    out.alarms = r.alarms.value.states;
    out.alarms_read_at = r.alarms.value.read_at;
  }
  if (r.bucket_sizes?.status === "read") out.bucket_sizes = r.bucket_sizes.value;
  driftCheck(i, r, out);
  noticeCheck(i, r, out);
  forwardCheck(i, r, out);
  fanoutCheck(i, r, out);
  return out;
}
