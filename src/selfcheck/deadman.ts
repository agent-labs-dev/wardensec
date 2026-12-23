import { type CloudWatchClient, DescribeAlarmsCommand } from "@aws-sdk/client-cloudwatch";
import { type CloudWatchLogsClient, DescribeMetricFiltersCommand } from "@aws-sdk/client-cloudwatch-logs";
import { ListSubscriptionsByTopicCommand, type SNSClient } from "@aws-sdk/client-sns";
import { z } from "zod";
import { absorb, absorbSingle, callOnce, paginate, STOP_REASON } from "../collectors/aws/paginate.js";
import type { ScopeContext } from "../collectors/aws/types.js";
import { ReceiptBuilder } from "../collectors/receipt.js";
import type { CollectorReceipt, RunProfile, Sha256Hex, Token } from "../model/index.js";
import { sha256Hex, tokenOr } from "../model/index.js";
import { ALARM_TOKENS } from "../obs/labels.js";
import { type AlarmToken, alarmNameOf } from "../obs/plane.js";
import type { SelfSignal } from "../rules/types.js";
import type { SelfCheckReceipt } from "./receipt.js";

// "Silence is treated as an incident" (README) rests on three AWS objects that fail independently and quietly: the
// metric filter on the ledger log group, the wardensec-deadman alarm it feeds, and a confirmed subscription on
// whatever topic that alarm pages.

// The shape the hub template creates (infra/cloudformation/wardensec-hub.yaml).
export const DEADMAN = {
  alarm_name: "wardensec-deadman",
  metric_namespace: "Wardensec",
  metric_name: "WardensecRan",
  // Keyed on the record's profile: the hourly `log` run writes to the same group, and a filter that counted its records
  // would hold this alarm green over a daily run that had stopped.
  filter_pattern: '{ $.state != "FAILED" && $.profile = "full" }',
  period_seconds: 3600,
  // EvaluationPeriods = ceil((schedule_interval + 30 min) / 1 h).
  grace_seconds: 1800,
  statistic: "Sum",
  comparison: "LessThanThreshold",
  threshold: 1,
  treat_missing_data: "breaching",
} as const;

/** How a heartbeat alarm treats an absent result. */
export function deadmanTreatMissingData(_profile: RunProfile = "full"): string {
  return DEADMAN.treat_missing_data;
}

// The alarm and the metric have fixed names (wardensec-hub.yaml DeadmanAlarm, RanFilter): there is one Warden per
// estate, and only the ledger group, which outlives an uninstall, carries the install's id.

// A `log` profile's run has its own heartbeat: its filter keys on the record's profile, its metric and alarm carry
// `-log`, and its window is the hourly one.
export function deadmanAlarmName(_logGroup: string, profile: RunProfile = "full"): string {
  return profile === "full" ? DEADMAN.alarm_name : `${DEADMAN.alarm_name}-${profile}`;
}

export function deadmanFilterPattern(profile: RunProfile = "full"): string {
  return profile === "full" ? DEADMAN.filter_pattern : `{ $.state != "FAILED" && $.profile = "${profile}" }`;
}

// The metric the dead-man watches (wardensec-hub.yaml RanFilter/DeadmanAlarm).
export function deadmanMetricName(_logGroup: string, profile: RunProfile = "full"): string {
  return profile === "full" ? DEADMAN.metric_name : `${DEADMAN.metric_name}-${profile}`;
}

export const DEADMAN_APIS = {
  filters: "logs:DescribeMetricFilters",
  alarm: "cloudwatch:DescribeAlarms",
  subscriptions: "sns:ListSubscriptionsByTopic",
} as const;

// An SNS action on the alarm. Anything else in AlarmActions (an autoscaling or SSM action) cannot page a person and is
// counted but not read.
const SNS_ARN = /^arn:[a-z0-9-]+:sns:[a-z0-9-]+:\d{12}:[\w-]+$/;

// ---- the reads ----

export interface DeadmanReads {
  describeMetricFilters(i: { logGroupName: string; nextToken?: string }): Promise<object>;
  describeAlarms(i: { alarmNames: readonly string[] }): Promise<object>;
  listSubscriptionsByTopic(i: { topicArn: string; nextToken?: string }): Promise<object>;
}

export function deadmanReads(clients: {
  logs: CloudWatchLogsClient;
  cloudwatch: CloudWatchClient;
  sns: SNSClient;
}): DeadmanReads {
  return {
    describeMetricFilters: (i) =>
      clients.logs.send(new DescribeMetricFiltersCommand({ logGroupName: i.logGroupName, nextToken: i.nextToken })),
    describeAlarms: (i) =>
      clients.cloudwatch.send(
        new DescribeAlarmsCommand({ AlarmNames: [...i.alarmNames], AlarmTypes: ["MetricAlarm"] }),
      ),
    listSubscriptionsByTopic: (i) =>
      clients.sns.send(new ListSubscriptionsByTopicCommand({ TopicArn: i.topicArn, NextToken: i.nextToken })),
  };
}

const Transformation = z.looseObject({ metricName: z.string().optional(), metricNamespace: z.string().optional() });
const MetricFiltersPage = z.looseObject({
  metricFilters: z
    .array(
      z.looseObject({
        filterPattern: z.string().optional(),
        metricTransformations: z.array(Transformation).optional(),
      }),
    )
    .optional(),
  nextToken: z.string().optional(),
});

const AlarmsPage = z.looseObject({
  MetricAlarms: z
    .array(
      z.looseObject({
        AlarmName: z.string().optional(),
        Namespace: z.string().optional(),
        MetricName: z.string().optional(),
        Metrics: z
          .array(
            z.object({
              Id: z.string().optional(),
              Expression: z.string().optional(),
              ReturnData: z.boolean().optional(),
              MetricStat: z
                .object({
                  Metric: z.object({
                    Namespace: z.string().optional(),
                    MetricName: z.string().optional(),
                    Dimensions: z.array(z.unknown()).optional(),
                  }),
                  Period: z.number(),
                  Stat: z.string(),
                })
                .optional(),
            }),
          )
          .optional(),
        Statistic: z.string().optional(),
        Period: z.number().optional(),
        EvaluationPeriods: z.number().optional(),
        Threshold: z.number().optional(),
        ComparisonOperator: z.string().optional(),
        TreatMissingData: z.string().optional(),
        ActionsEnabled: z.boolean().optional(),
        AlarmActions: z.array(z.string()).optional(),
        InsufficientDataActions: z.array(z.string()).optional(),
        // the alarm's own state and when it last changed, for the run's telemetry `alarms` rows.
        StateValue: z.string().optional(),
        StateUpdatedTimestamp: z.union([z.date(), z.string()]).optional(),
      }),
    )
    .optional(),
});

const PAGER_PROTOCOLS: ReadonlySet<string> = new Set(["email", "email-json", "sms", "https"]);

const SubscriptionsPage = z.looseObject({
  Subscriptions: z.array(
    z.looseObject({ SubscriptionArn: z.string().min(1), Protocol: z.string().min(1), TopicArn: z.string().optional() }),
  ),
  NextToken: z.string().optional(),
});

// What the filter read established. Counts and booleans only: a filter pattern is estate-written text and never
// reaches a finding's facts.
export interface FilterView {
  filters_on_group: number;
  feeding_the_metric: number;
  pattern_matches: boolean;
  exhausted: boolean;
}

// The alarm as read. `topics` holds ARNs so the subscription read knows where to look; nothing here but counts
// reaches a signal's facts.
export interface AlarmView {
  namespace: string;
  metric_name: string;
  math_valid?: boolean;
  statistic: string;
  period_seconds: number;
  evaluation_periods: number;
  // Absent when the alarm carries no static threshold at all — an anomaly-detection alarm names a `ThresholdMetricId`
  // and omits `Threshold`.
  threshold?: number;
  comparison: string;
  treat_missing_data: string;
  actions_enabled: boolean;
  actions: number;
  topics: readonly string[];
  // The SNS topics its INSUFFICIENT_DATA action names: with missing data "missing", how a silent window pages.
  insufficient_topics?: readonly string[];
  // the alarm's state as CloudWatch answered it, and since when; absent when the answer carried none.
  state?: "OK" | "ALARM" | "INSUFFICIENT_DATA";
  state_since?: string;
}

// Only the install's Pager topic supplies identities for loss detection.
export interface SubscriptionView {
  pager_subscriptions?: readonly Sha256Hex[];
  topics_read: number;
  confirmed: number;
  pending: number;
  exhausted: boolean;
}

export type DeadmanRead<T> = { status: "read"; value: T } | { status: "unobserved"; reason: Token };

// Another of the plane's alarms as the same call answered it: its state and since when, nothing else.
export interface PlaneAlarmState {
  alarm: AlarmToken;
  state: "OK" | "ALARM" | "INSUFFICIENT_DATA";
  since: string | null;
}

export interface DeadmanReadResult {
  filters: DeadmanRead<FilterView>;
  // A successful read that found no alarm carries null: absence is an answer, not a failure.
  alarm: DeadmanRead<AlarmView | null>;
  // The plane's other alarms the same call found, in token order; absent when the call failed. An alarm not found is
  // not listed: absence is not a state.
  others?: PlaneAlarmState[];
  // Absent when the alarm was never read or names no SNS action to look at.
  subscriptions?: DeadmanRead<SubscriptionView>;
  // A change check's read of the daily alarm and its topics, from the same alarm call: what the full scan's
  // DEADMAN_UNSUBSCRIBED row is about. Absent on the full scan, whose own alarm is the daily one.
  daily?: { alarm: DeadmanRead<AlarmView | null>; subscriptions?: DeadmanRead<SubscriptionView> };
  pager_subscriptions?: readonly Sha256Hex[];
  receipts: CollectorReceipt[];
  // when the alarm was read, on the run's clock; absent from a result built outside readDeadman.
  alarm_read_at?: string;
}

function unread(receipt: ReceiptBuilder, api: string, r: { stop: keyof typeof STOP_REASON }): Token {
  const finished = receipt.finish();
  return finished.reason ?? STOP_REASON[r.stop] ?? tokenOr(api, "ReadFailed");
}

async function readFilters(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  reads: DeadmanReads,
  logGroup: string,
  profile: RunProfile,
): Promise<DeadmanRead<FilterView>> {
  const view: FilterView = {
    filters_on_group: 0,
    feeding_the_metric: 0,
    pattern_matches: false,
    exhausted: false,
  };
  const outcome = await paginate<z.infer<typeof MetricFiltersPage>>(
    ctx,
    receipt,
    {
      api: DEADMAN_APIS.filters,
      bucket: `logs/${ctx.account}/${ctx.region}`,
      request: { Scope: "deadman" },
      send: async (token) =>
        MetricFiltersPage.parse(await reads.describeMetricFilters({ logGroupName: logGroup, nextToken: token })),
      nextToken: (out) => out.nextToken,
      items: (out) => out.metricFilters?.length ?? 0,
      maxPages: 10,
    },
    (env) => {
      const metric = deadmanMetricName(logGroup, profile);
      for (const f of env.out.metricFilters ?? []) {
        view.filters_on_group += 1;
        const feeds = (f.metricTransformations ?? []).some(
          (t) => t.metricNamespace === DEADMAN.metric_namespace && t.metricName === metric,
        );
        if (!feeds) continue;
        view.feeding_the_metric += 1;
        if (f.filterPattern === deadmanFilterPattern(profile)) view.pattern_matches = true;
      }
    },
  );
  // Before the branch, and whatever the branch decides.
  absorb(receipt, outcome, { primary: true, action: DEADMAN_APIS.filters });
  if (outcome.stop !== undefined && view.filters_on_group === 0) {
    return { status: "unobserved", reason: unread(receipt, DEADMAN_APIS.filters, { stop: outcome.stop }) };
  }
  view.exhausted = outcome.exhausted;
  return { status: "read", value: view };
}

// One call names the run's own dead-man alarm and every other alarm of the plane: the state each is in reaches the
// run's telemetry, so the console names a firing alarm from the newest read of it, whichever run made that read.
const PLANE_ALARM_NAMES: ReadonlyMap<string, AlarmToken> = new Map(ALARM_TOKENS.map((t) => [alarmNameOf(t), t]));

async function readAlarm(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  reads: DeadmanReads,
  alarmName: string,
  alsoName?: string,
): Promise<{
  alarm: DeadmanRead<AlarmView | null>;
  others?: PlaneAlarmState[];
  also?: DeadmanRead<AlarmView | null>;
}> {
  const names = [...new Set([alarmName, ...(alsoName === undefined ? [] : [alsoName]), ...PLANE_ALARM_NAMES.keys()])];
  const r = await callOnce<z.infer<typeof AlarmsPage>>(ctx, receipt, {
    api: DEADMAN_APIS.alarm,
    bucket: `cloudwatch/${ctx.account}/${ctx.region}`,
    request: { Scope: "deadman" },
    send: async () => AlarmsPage.parse(await reads.describeAlarms({ alarmNames: names })),
    items: (out) => out.MetricAlarms?.length ?? 0,
  });
  if (!r.ok) {
    absorbSingle(receipt, r, { primary: true, action: DEADMAN_APIS.alarm });
    const failed = { status: "unobserved", reason: unread(receipt, DEADMAN_APIS.alarm, r) } as const;
    return { alarm: failed, ...(alsoName === undefined ? {} : { also: failed }) };
  }
  const all = r.env.out.MetricAlarms ?? [];
  const others = ALARM_TOKENS.flatMap((t): PlaneAlarmState[] => {
    const name = alarmNameOf(t);
    const a = name === alarmName ? undefined : all.find((x) => x.AlarmName === name);
    const s = a === undefined ? {} : alarmStateOf(a.StateValue, a.StateUpdatedTimestamp);
    return s.state === undefined ? [] : [{ alarm: t, state: s.state, since: s.state_since ?? null }];
  });
  const viewOf = (name: string): DeadmanRead<AlarmView | null> => {
    const found = all.find((a) => a.AlarmName === name);
    return { status: "read", value: found === undefined ? null : alarmView(found) };
  };
  return { alarm: viewOf(alarmName), others, ...(alsoName === undefined ? {} : { also: viewOf(alsoName) }) };
}

function alarmView(found: NonNullable<z.infer<typeof AlarmsPage>["MetricAlarms"]>[number]): AlarmView {
  const actions = found.AlarmActions ?? [];
  const source = found.Metrics?.find((m) => m.Id === "m1");
  const output = found.Metrics?.find((m) => m.Id === "silence");
  const stat = source?.MetricStat;
  const mathValid =
    found.Metrics === undefined
      ? undefined
      : found.Metrics.length === 2 &&
        source?.ReturnData === false &&
        source.Expression === undefined &&
        output?.ReturnData === true &&
        output.MetricStat === undefined &&
        /^(?:IF\(EPOCH\(FILL\(m1,0\)\) < (?:0|[1-9]\d{0,11}), 1, FILL\(m1,0\)\))$/.test(output.Expression ?? "") &&
        (stat?.Metric.Dimensions?.length ?? 0) === 0;
  return {
    namespace: found.Namespace ?? stat?.Metric.Namespace ?? "",
    metric_name: found.MetricName ?? stat?.Metric.MetricName ?? "",
    ...(mathValid === undefined ? {} : { math_valid: mathValid }),
    statistic: found.Statistic ?? stat?.Stat ?? "",
    period_seconds: found.Period ?? stat?.Period ?? 0,
    evaluation_periods: found.EvaluationPeriods ?? 0,
    ...(typeof found.Threshold === "number" && Number.isFinite(found.Threshold) ? { threshold: found.Threshold } : {}),
    comparison: found.ComparisonOperator ?? "",
    treat_missing_data: found.TreatMissingData ?? "missing",
    // ActionsEnabled absent is not "enabled": DisableAlarmActions is exactly the silent switch this check exists to
    // catch, so only an explicit true counts.
    actions_enabled: found.ActionsEnabled === true,
    actions: actions.length,
    topics: actions.filter((a) => SNS_ARN.test(a)),
    insufficient_topics: (found.InsufficientDataActions ?? []).filter((a) => SNS_ARN.test(a)),
    ...alarmStateOf(found.StateValue, found.StateUpdatedTimestamp),
  };
}

const ALARM_STATES = new Set(["OK", "ALARM", "INSUFFICIENT_DATA"]);

// a state outside CloudWatch's three, or a time that does not parse, is carried as absent, never guessed.
function alarmStateOf(value: unknown, at: unknown): Pick<AlarmView, "state" | "state_since"> {
  if (typeof value !== "string" || !ALARM_STATES.has(value)) return {};
  const ms = at instanceof Date ? at.getTime() : typeof at === "string" ? Date.parse(at) : Number.NaN;
  return {
    state: value as NonNullable<AlarmView["state"]>,
    ...(Number.isFinite(ms) ? { state_since: new Date(ms).toISOString() } : {}),
  };
}

async function readSubscriptions(
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
  reads: DeadmanReads,
  topics: readonly string[],
  pagerTopic: string | undefined,
): Promise<DeadmanRead<SubscriptionView>> {
  const view: SubscriptionView = { topics_read: 0, confirmed: 0, pending: 0, exhausted: true };
  for (const topicArn of topics) {
    const pager = topicArn === pagerTopic ? new Set<Sha256Hex>() : null;
    const prefix = `${topicArn}:`;

    const outcome = await paginate<z.infer<typeof SubscriptionsPage>>(
      ctx,
      receipt,
      {
        api: DEADMAN_APIS.subscriptions,
        bucket: `sns/${ctx.account}/${ctx.region}`,
        request: { Scope: "deadman" },
        send: async (token) => {
          const page = SubscriptionsPage.parse(await reads.listSubscriptionsByTopic({ topicArn, nextToken: token }));
          for (const s of page.Subscriptions) {
            if (s.TopicArn !== undefined && s.TopicArn !== topicArn) throw new Error("Subscription topic mismatch");
            if (pager === null || s.SubscriptionArn === "PendingConfirmation" || s.SubscriptionArn === "Deleted")
              continue;
            if (
              !s.SubscriptionArn.startsWith(prefix) ||
              !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(s.SubscriptionArn.slice(prefix.length))
            )
              throw new Error("Malformed Pager subscription");
          }
          return page;
        },
        nextToken: (out) => out.NextToken,
        items: (out) => out.Subscriptions?.length ?? 0,
        maxPages: 10,
      },
      (env) => {
        for (const s of env.out.Subscriptions ?? []) {
          // Only a protocol that reaches a person pages anyone: the hub's pager subscription is e-mail, https or sms
          // (wardensec-hub.yaml PagerProtocol). A queue, a function, an app endpoint or a stream neither confirms nor waits.
          if (!PAGER_PROTOCOLS.has(s.Protocol ?? "")) continue;
          // A subscription is confirmed only when SNS has replaced the placeholder with a real ARN;
          // "PendingConfirmation" and "Deleted" are the two placeholders it uses, and neither delivers anything.
          const arn = s.SubscriptionArn;
          if (arn === "Deleted") continue;
          if (arn?.startsWith("arn:") === true) view.confirmed += 1;
          else view.pending += 1;
          if (pager === null || arn === "PendingConfirmation") continue;
          pager.add(sha256Hex(arn));
        }
      },
    );
    // As in readFilters, and for the same reason.
    absorb(receipt, outcome, { action: DEADMAN_APIS.subscriptions });
    if (outcome.stop !== undefined && outcome.pages === 0) {
      return { status: "unobserved", reason: unread(receipt, DEADMAN_APIS.subscriptions, { stop: outcome.stop }) };
    }
    view.topics_read += 1;
    if (!outcome.exhausted) view.exhausted = false;
    if (pager !== null && outcome.exhausted && pager.size <= 1000) view.pager_subscriptions = [...pager].sort();
  }
  return { status: "read", value: view };
}

export interface ReadDeadmanArgs {
  ctx: ScopeContext;
  reads: DeadmanReads;
  log_group: string;
  profile?: RunProfile;
  pagerTopic?: string;
}

export async function readDeadman(a: ReadDeadmanArgs): Promise<DeadmanReadResult> {
  const receipt = new ReceiptBuilder("selfcheck", { account: a.ctx.account, region: a.ctx.region }, a.ctx.clock);
  const profile = a.profile ?? "full";
  const filters = await readFilters(a.ctx, receipt, a.reads, a.log_group, profile);
  const dailyName = profile === "full" ? undefined : deadmanAlarmName(a.log_group, "full");
  const { alarm, others, also } = await readAlarm(
    a.ctx,
    receipt,
    a.reads,
    deadmanAlarmName(a.log_group, profile),
    dailyName,
  );
  const alarm_read_at = new Date(a.ctx.clock.now()).toISOString();
  const topics = alarm.status === "read" ? (alarm.value?.topics ?? []) : [];
  const subscriptions =
    topics.length === 0 ? undefined : await readSubscriptions(a.ctx, receipt, a.reads, topics, a.pagerTopic);
  // The daily alarm's topics are listed only when they are not the ones just listed.
  const dailyTopics = also?.status === "read" ? (also.value?.topics ?? []) : [];
  const same = dailyTopics.length === topics.length && dailyTopics.every((t) => topics.includes(t));
  const dailySubs =
    dailyTopics.length === 0
      ? undefined
      : same
        ? subscriptions
        : await readSubscriptions(a.ctx, receipt, a.reads, dailyTopics, a.pagerTopic);
  const independent =
    a.pagerTopic !== undefined && !topics.includes(a.pagerTopic) && !dailyTopics.includes(a.pagerTopic)
      ? await readSubscriptions(a.ctx, receipt, a.reads, [a.pagerTopic], a.pagerTopic)
      : undefined;
  const pager = [independent, dailySubs, subscriptions]
    .map((read) => (read?.status === "read" ? read.value.pager_subscriptions : undefined))
    .find((snapshot) => snapshot !== undefined);
  return {
    ...(pager === undefined ? {} : { pager_subscriptions: pager }),
    filters,
    alarm,
    ...(others === undefined ? {} : { others }),
    ...(subscriptions === undefined ? {} : { subscriptions }),
    ...(also === undefined
      ? {}
      : { daily: { alarm: also, ...(dailySubs === undefined ? {} : { subscriptions: dailySubs }) } }),
    receipts: [receipt.finish()],
    alarm_read_at,
  };
}

// ---- the verdicts ----

export interface DeadmanInputs {
  hub_account: string;
  home_region: string;
  // config.ledger.log_group: the group the filter must sit on, which is the group this run writes its record to.
  log_group: string;
  // config.scan.profile: which heartbeat is this run's (deadmanAlarmName).
  profile?: RunProfile;
  // config.scan.interval_max_seconds, from the ConfigMap this scanner loaded.
  interval_max_seconds: number;
  reads: DeadmanReadResult | null;
}

export interface DeadmanResult {
  signals: SelfSignal[];
  receipts: SelfCheckReceipt[];
}

// EvaluationPeriods the alarm needs at its own Period to tolerate one whole schedule interval plus the grace, and
// nothing beyond the period that grace falls in.
export function requiredEvaluationPeriods(intervalSeconds: number, periodSeconds: number): number {
  return Math.ceil((intervalSeconds + DEADMAN.grace_seconds) / periodSeconds);
}

function receiptOf(code: SelfCheckReceipt["code"], status: SelfCheckReceipt["status"], sentence: string) {
  return { code, status, sentence: status === "complete" ? null : sentence } satisfies SelfCheckReceipt;
}

function filterCheck(i: DeadmanInputs, reads: DeadmanReadResult, out: DeadmanResult): void {
  const code = "DEADMAN_FILTER_MISMATCH";
  const read = reads.filters;
  const where = { account: i.hub_account, region: i.home_region };
  if (read.status === "unobserved") {
    out.receipts.push(
      receiptOf(
        code,
        "unobserved",
        `Warden could not read the metric filters on ${i.log_group} (${read.reason}), so nothing here says whether a finished run is still counted`,
      ),
    );
    return;
  }
  const v = read.value;
  if (!v.pattern_matches) {
    out.signals.push({
      code,
      ...where,
      subject: v.feeding_the_metric === 0 ? "metric_filter_absent" : "filter_pattern",
      facts: {
        filters_on_group: v.filters_on_group,
        feeding_the_metric: v.feeding_the_metric,
        pattern_matches: false,
      },
    });
  }
  out.receipts.push(
    receiptOf(
      code,
      v.exhausted ? "complete" : "partial",
      `Warden listed only part of the metric filters on ${i.log_group}, so a filter it did not see may be the one that counts runs`,
    ),
  );
}

function alarmMismatch(v: AlarmView, metric: string, profile: RunProfile = "full"): string | null {
  if (v.namespace !== DEADMAN.metric_namespace || v.metric_name !== metric || v.math_valid === false)
    return "alarm_metric";
  if (v.period_seconds !== DEADMAN.period_seconds) return "alarm_period";
  if (v.statistic !== DEADMAN.statistic) return "alarm_statistic";
  // An alarm with no static threshold — anomaly detection — is a mismatch like any other wrong threshold: it cannot
  // fire at "fewer than one post in the window", which is the whole condition.
  if (v.threshold === undefined || v.threshold !== DEADMAN.threshold) return "alarm_threshold";
  if (v.comparison !== DEADMAN.comparison) return "alarm_comparison";
  if (v.treat_missing_data !== DEADMAN.treat_missing_data) return "alarm_missing_data";
  if (profile === "full") {
    const pages = new Set(v.insufficient_topics ?? []);
    // An alarm with no pager topic at all is the subscription check's to name (no_pager_topic), once.
    if (v.topics.some((t) => !pages.has(t))) return "alarm_missing_data";
  }
  return null;
}

function periodCheck(i: DeadmanInputs, reads: DeadmanReadResult, out: DeadmanResult): void {
  const code = "DEADMAN_PERIOD_MISMATCH";
  const read = reads.alarm;
  const where = { account: i.hub_account, region: i.home_region };
  if (read.status === "unobserved") {
    out.receipts.push(
      receiptOf(
        code,
        "unobserved",
        `Warden could not read the ${deadmanAlarmName(i.log_group, i.profile)} alarm (${read.reason}), so nothing here says whether its window still matches the schedule`,
      ),
    );
    return;
  }
  if (read.value === null) {
    // There is no alarm to have a wrong period; its absence is reported once, by the subscription check.
    out.receipts.push(
      receiptOf(
        code,
        "unobserved",
        `There is no ${deadmanAlarmName(i.log_group, i.profile)} alarm, so its evaluation window was not checked`,
      ),
    );
    return;
  }
  const v = read.value;
  const shape = alarmMismatch(v, deadmanMetricName(i.log_group, i.profile), i.profile ?? "full");
  if (shape !== null) {
    out.signals.push({
      code,
      ...where,
      subject: shape,
      facts: {
        period_seconds: v.period_seconds,
        evaluation_periods: v.evaluation_periods,
        // Omitted, never a stand-in: `FactValue` admits no null and no NaN, and the subject already says
        // `alarm_threshold`.
        ...(v.threshold === undefined ? {} : { threshold: v.threshold }),
        expected_period_seconds: DEADMAN.period_seconds,
      },
    });
    out.receipts.push(receiptOf(code, "complete", ""));
    return;
  }
  const interval = i.interval_max_seconds;
  const required = requiredEvaluationPeriods(interval, v.period_seconds);
  if (v.evaluation_periods !== required) {
    out.signals.push({
      code,
      ...where,
      // Too few pages on a schedule that is simply slower than the alarm expects; too many is the silent one, and the
      // sentence the digest carries has to tell them apart.
      subject: v.evaluation_periods > required ? "window_too_wide" : "window_too_narrow",
      facts: {
        evaluation_periods: v.evaluation_periods,
        expected_evaluation_periods: required,
        period_seconds: v.period_seconds,
        interval_max_seconds: interval,
        grace_seconds: DEADMAN.grace_seconds,
      },
    });
  }
  out.receipts.push(receiptOf(code, "complete", ""));
}

function subscriptionCheck(i: DeadmanInputs, reads: DeadmanReadResult, out: DeadmanResult): void {
  const code = "DEADMAN_UNSUBSCRIBED";
  const read = reads.alarm;
  const where = { account: i.hub_account, region: i.home_region };
  if (read.status === "unobserved") {
    out.receipts.push(
      receiptOf(
        code,
        "unobserved",
        `Warden could not read the ${deadmanAlarmName(i.log_group, i.profile)} alarm (${read.reason}), so nothing here says whether a page would reach anybody`,
      ),
    );
    return;
  }
  if (read.value === null) {
    out.signals.push({ code, ...where, subject: "alarm_absent", facts: { alarm_exists: false } });
    out.receipts.push(receiptOf(code, "complete", ""));
    return;
  }
  const alarm = read.value;
  if (!alarm.actions_enabled || alarm.topics.length === 0) {
    out.signals.push({
      code,
      ...where,
      subject: alarm.actions_enabled ? "no_pager_topic" : "actions_disabled",
      facts: { alarm_exists: true, actions: alarm.actions, actions_enabled: alarm.actions_enabled, confirmed: 0 },
    });
    out.receipts.push(receiptOf(code, "complete", ""));
    return;
  }
  const subs = reads.subscriptions;
  if (subs === undefined || subs.status === "unobserved") {
    const reason = subs === undefined ? "the read was not made" : subs.reason;
    // The topic, not the alarm.
    out.receipts.push(
      receiptOf(
        code,
        "unobserved",
        `Warden could not list the subscriptions on ${alarm.topics.join(", ")}, the topic ${deadmanAlarmName(i.log_group, i.profile)} pages (${reason}), so nothing here says whether a page would reach anybody`,
      ),
    );
    return;
  }
  const v = subs.value;
  if (v.confirmed === 0) {
    out.signals.push({
      code,
      ...where,
      subject: v.pending > 0 ? "subscription_unconfirmed" : "no_subscription",
      facts: { alarm_exists: true, topics_read: v.topics_read, confirmed: 0, pending: v.pending },
    });
  }
  out.receipts.push(
    receiptOf(
      code,
      v.exhausted ? "complete" : "partial",
      "Warden listed only part of the pager topic's subscriptions, so a confirmed one may be missing from this count",
    ),
  );
}

// The three codes this check answers for.
const DEADMAN_CODES = ["DEADMAN_FILTER_MISMATCH", "DEADMAN_PERIOD_MISMATCH", "DEADMAN_UNSUBSCRIBED"] as const;

export function evaluateDeadman(i: DeadmanInputs): DeadmanResult {
  const out: DeadmanResult = { signals: [], receipts: [] };
  if (i.reads === null) {
    for (const code of DEADMAN_CODES) {
      out.receipts.push(
        receiptOf(
          code,
          "unobserved",
          "Warden made no dead-man read this run (the AWS collection step did not complete, or AWS is disabled), so nothing here says whether a page would reach anybody",
        ),
      );
    }
    return out;
  }
  filterCheck(i, i.reads, out);
  periodCheck(i, i.reads, out);
  subscriptionCheck(i, i.reads, out);
  // A change check also answers the daily alarm's pager, from its own read of that alarm and nothing else: that is the
  // alarm a full scan's DEADMAN_UNSUBSCRIBED row is about. Not read, it is not answered.
  if ((i.profile ?? "full") !== "full") {
    const daily = i.reads.daily;
    if (daily === undefined) {
      out.receipts.push(
        receiptOf(
          "DEADMAN_UNSUBSCRIBED",
          "unobserved",
          `Warden did not read the ${deadmanAlarmName(i.log_group, "full")} alarm this run, so nothing here says whether a page would reach anybody when full scans stop`,
        ),
      );
    } else {
      subscriptionCheck(
        { ...i, profile: "full" },
        { ...i.reads, alarm: daily.alarm, subscriptions: daily.subscriptions },
        out,
      );
    }
  }
  return out;
}
