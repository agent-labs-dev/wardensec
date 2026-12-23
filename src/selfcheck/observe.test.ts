import { describe, expect, it, vi } from "vitest";
import { oamClient } from "../awslite/svc/oam.js";
import { accessDenied, makeCtx, notFound } from "../collectors/aws/__fixtures__/context.js";
import { Facts } from "../model/index.js";
import { ALARM_TOKENS } from "../obs/labels.js";
import { alarmNameOf, OBS_ALARMS, OBS_FILTERS, OBS_NAMESPACE } from "../obs/plane.js";
import { coverageEvaluationPeriods } from "../obs/thresholds.js";
import { Fake, jsonAnswer, serviceOptions } from "../testing/__fixtures__/awslite-fake.js";
import {
  evaluateObserve,
  linkFilterExports,
  OBSERVE_CODES,
  type ObserveReads,
  observeReads,
  readObserve,
} from "./observe.js";

// The observability plane's own self-check (.1, 3.7.2, 3.12.4, 3.14): the alarm states and the moment they were read,
// drift of the five filters, five alarms and the notice topic, the notice subscription, metric streams and links that
// carry Warden's numbers out, default-bus rules that fan Security Hub imports out, the two buckets' sizes, and the
// coverage alarm's evaluation periods against the signed interval. Every check ends in a receipt; a read that did not
// happen is never a pass.

const HUB = "123456789012";
const REGION = "eu-west-1";
const PAGER = `arn:aws:sns:${REGION}:${HUB}:wardensec-pager`;
const NOTICE = `arn:aws:sns:${REGION}:${HUB}:wardensec-notice`;
const LOG_GROUP = "/wardensec/ledger";
const DAILY_S = 86_400;
const DAILY_PERIODS = coverageEvaluationPeriods(DAILY_S);
const T_STATE = new Date("2026-10-18T05:00:00.000Z");
const BUCKETS = { state: "wardensec-state-123456789012-abcdefgh", spool: "wardensec-spool-123456789012-abcdefgh" };
// Estate-written text: rule, stream and link names and patterns are the customer's, and none may reach a fact.
const HOSTILE = "pwn{jndi:x}\u001b[31m";

type Obj = Record<string, unknown>;

function filtersPage(over: (f: Obj) => Obj | null = (f) => f): Obj {
  const metricFilters = OBS_FILTERS.map((f) =>
    over({
      filterName: f.name,
      logGroupName: LOG_GROUP,
      filterPattern: f.pattern,
      metricTransformations: [
        {
          metricNamespace: OBS_NAMESPACE,
          metricName: f.metric,
          metricValue: f.value,
          ...(f.defaultValue === undefined ? {} : { defaultValue: f.defaultValue }),
          unit: f.unit,
        },
      ],
    }),
  ).filter((f): f is Obj => f !== null);
  // Another filter on the group (the dead-man's) is not the plane's and is never compared.
  metricFilters.push({ filterName: "wardensec-ran", filterPattern: "{ x }", metricTransformations: [] });
  return { metricFilters };
}

function alarmOf(a: (typeof OBS_ALARMS)[number]): Obj {
  const topic = a.topic === "pager" ? PAGER : NOTICE;
  const s = a.shape;
  return {
    AlarmName: a.name,
    StateValue: "OK",
    StateUpdatedTimestamp: T_STATE,
    ...(s.metric === undefined
      ? {}
      : {
          Namespace: s.metric.namespace,
          MetricName: s.metric.name,
          Statistic: s.metric.statistic,
          Period: s.metric.period,
        }),
    ...(s.queries === undefined
      ? {}
      : {
          Metrics: s.queries.map((q) => ({
            Id: q.id,
            ReturnData: q.returnData,
            ...(q.expression === undefined ? {} : { Expression: q.expression }),
            ...(q.label === undefined ? {} : { Label: q.label }),
            ...(q.metric === undefined
              ? {}
              : {
                  MetricStat: {
                    Metric: { Namespace: q.metric.namespace, MetricName: q.metric.name, Dimensions: [] },
                    Period: q.metric.period,
                    Stat: q.metric.stat,
                  },
                }),
          })),
        }),
    EvaluationPeriods: s.evaluationPeriods ?? DAILY_PERIODS,
    ...(s.datapointsToAlarm === undefined ? {} : { DatapointsToAlarm: s.datapointsToAlarm }),
    Threshold: s.threshold,
    ComparisonOperator: s.comparison,
    TreatMissingData: s.treatMissingData,
    Dimensions: [],
    ActionsEnabled: true,
    AlarmActions: [topic],
    OKActions: [topic],
    InsufficientDataActions: [],
  };
}

function alarmsPage(over: (a: Obj) => Obj | null = (a) => a): Obj {
  const plane = OBS_ALARMS.map((a) => over(alarmOf(a))).filter((a): a is Obj => a !== null);
  return {
    MetricAlarms: [
      ...plane,
      { AlarmName: "wardensec-deadman", StateValue: "ALARM", StateUpdatedTimestamp: T_STATE },
      { AlarmName: "wardensec-deadman-log", StateValue: "INSUFFICIENT_DATA", StateUpdatedTimestamp: T_STATE },
      { AlarmName: "wardensec-defend-creator-history", StateValue: "ALARM", StateUpdatedTimestamp: T_STATE },
      // An alarm under the prefix that names no token, and one AWS state the label domain does not have.
      { AlarmName: `wardensec-${HOSTILE}`, StateValue: "ALARM", StateUpdatedTimestamp: T_STATE },
      { AlarmName: "wardensec-error-burst", StateValue: "SOMETHING_NEW", StateUpdatedTimestamp: T_STATE },
    ],
  };
}

const confirmed = { Subscriptions: [{ SubscriptionArn: `${NOTICE}:0a1b`, Protocol: "email" }] };

function reads(over: Partial<ObserveReads> = {}): ObserveReads {
  return {
    describeAlarms: () => Promise.resolve(alarmsPage()),
    describeMetricFilters: () => Promise.resolve(filtersPage()),
    listSubscriptionsByTopic: () => Promise.resolve(confirmed),
    listMetricStreams: () => Promise.resolve({ Entries: [] }),
    getMetricStream: () => Promise.reject(new Error("no stream to get")),
    listLinks: () => Promise.resolve({ Items: [] }),
    getLink: () => Promise.reject(new Error("no link to get")),
    listRules: () => Promise.resolve({ Rules: [] }),
    listTargetsByRule: () => Promise.resolve({ Targets: [] }),
    getMetricData: () =>
      Promise.resolve({
        MetricDataResults: [
          {
            Id: "state",
            Timestamps: [new Date("2026-10-17T00:00:00Z"), new Date("2026-10-16T00:00:00Z")],
            Values: [4_000_000, 3_000_000],
          },
          { Id: "spool", Timestamps: [], Values: [] },
        ],
      }),
    ...over,
  };
}

interface RunOptions {
  interval?: number;
  sink?: boolean;
  buckets?: typeof BUCKETS | null;
}

async function run(over: Partial<ObserveReads> = {}, o: RunOptions = {}) {
  const t = makeCtx({ account: HUB, region: REGION });
  const result = await readObserve({
    ctx: t.ctx,
    reads: reads(over),
    partition: "aws",
    log_group: LOG_GROUP,
    buckets: o.buckets === undefined ? BUCKETS : o.buckets,
    securityhub_sink: o.sink ?? true,
  });
  const checks = evaluateObserve({
    hub_account: HUB,
    home_region: REGION,
    interval_max_seconds: o.interval ?? DAILY_S,
    reads: result,
  });
  return { result, checks, now: new Date(t.ctx.clock.now()).toISOString() };
}

const codes = (c: { signals: { code: string }[] }) => c.signals.map((s) => s.code);
const signal = (c: { signals: { code: string; subject?: string; facts?: Obj }[] }, code: string, subject?: string) =>
  c.signals.find((s) => s.code === code && (subject === undefined || s.subject === subject));
const receipt = (c: { receipts: { code: string; status: string; sentence: string | null }[] }, code: string) =>
  c.receipts.find((r) => r.code === code);

describe("a healthy plane", () => {
  it("raises nothing and ends every code in a complete receipt", async () => {
    const { checks } = await run();
    expect(checks.signals).toEqual([]);
    expect(checks.receipts.map((r) => [r.code, r.status])).toEqual(OBSERVE_CODES.map((c) => [c, "complete"]));
  });

  it("only reads, through the APIs the hub role is granted for it", async () => {
    const r = reads();
    const spies = Object.fromEntries(
      Object.entries(r).map(([k, f]) => [k, vi.fn(f as (...a: unknown[]) => Promise<object>)]),
    ) as unknown as ObserveReads;
    const t = makeCtx({ account: HUB, region: REGION });
    await readObserve({
      ctx: t.ctx,
      reads: spies,
      partition: "aws",
      log_group: LOG_GROUP,
      buckets: BUCKETS,
      securityhub_sink: true,
    });
    expect(spies.describeAlarms).toHaveBeenCalledTimes(1);
    expect(spies.describeAlarms).toHaveBeenCalledWith({ prefix: "wardensec-" });
    expect(spies.describeMetricFilters).toHaveBeenCalledWith({ logGroupName: LOG_GROUP });
    expect(spies.listSubscriptionsByTopic).toHaveBeenCalledWith({ topicArn: NOTICE });
    expect(spies.getMetricData).toHaveBeenCalledTimes(1);
  });
});

describe("alarm states and the read time (observability 3.4.1)", () => {
  it("records the state and since of every alarm a token names, with one DescribeAlarms call", async () => {
    const { checks, now } = await run();
    expect(checks.alarms_read_at).toBe(now);
    const byToken = Object.fromEntries(checks.alarms.map((a) => [a.alarm, a]));
    expect(byToken.deadman_full).toEqual({ alarm: "deadman_full", state: "ALARM", since: T_STATE.toISOString() });
    expect(byToken.deadman_log?.state).toBe("INSUFFICIENT_DATA");
    expect(byToken.defend_creator_history).toEqual({
      alarm: "defend_creator_history",
      state: "ALARM",
      since: T_STATE.toISOString(),
    });
    for (const a of OBS_ALARMS) expect(byToken[a.token]?.state, a.token).toBe("OK");
    // A state AWS adds later folds to UNREAD; it is never read as OK.
    expect(byToken.error_burst?.state).toBe("UNREAD");
    // An alarm under the prefix that no token names never becomes a row.
    expect(checks.alarms.every((a) => (ALARM_TOKENS as readonly string[]).includes(a.alarm))).toBe(true);
    expect(JSON.stringify(checks)).not.toContain("pwn");
    // An alarm that does not exist (the Witness's, before a Witness) is absent, not UNREAD.
    expect(byToken.witness_silent).toBeUndefined();
  });

  it("names each token's alarm as the templates do", () => {
    expect(alarmNameOf("deadman_full")).toBe("wardensec-deadman");
    expect(alarmNameOf("deadman_log")).toBe("wardensec-deadman-log");
    expect(alarmNameOf("coverage_low")).toBe("wardensec-coverage-low");
    for (const a of OBS_ALARMS) expect(alarmNameOf(a.token)).toBe(a.name);
  });

  it("leaves the read time null and the drift check unobserved when the alarms cannot be read", async () => {
    const { checks } = await run({ describeAlarms: () => Promise.reject(accessDenied()) });
    expect(checks.alarms).toEqual([]);
    expect(checks.alarms_read_at).toBeNull();
    expect(codes(checks)).not.toContain("OBSERVE_ALARM_DRIFT");
    const r = receipt(checks, "OBSERVE_ALARM_DRIFT");
    expect(r?.status).toBe("unobserved");
    expect(r?.sentence).toMatch(/alarms/);
  });

  it("follows DescribeAlarms pages, and never calls an alarm absent that a page it could not follow may hold", async () => {
    let calls = 0;
    const firstPage = alarmsPage((a) => (a.AlarmName === "wardensec-notice-new" ? null : a));
    const { checks } = await run({
      describeAlarms: (i) => {
        calls += 1;
        if (i.nextToken === undefined) return Promise.resolve({ ...firstPage, NextToken: "p2" });
        return Promise.reject(accessDenied());
      },
    });
    expect(calls).toBe(2);
    expect(checks.alarms_read_at).not.toBeNull();
    expect(signal(checks, "OBSERVE_ALARM_DRIFT", "alarm:notice_new")).toBeUndefined();
    expect(receipt(checks, "OBSERVE_ALARM_DRIFT")?.status).toBe("partial");
  });
});

describe("drift of the five filters, five alarms and the notice topic (observability 3.7.2)", () => {
  it("names a changed filter pattern by the filter's metric, never its text", async () => {
    const { checks } = await run({
      describeMetricFilters: () =>
        Promise.resolve(
          filtersPage((f) => (f.filterName === "wardensec-observed" ? { ...f, filterPattern: HOSTILE } : f)),
        ),
    });
    expect(signal(checks, "OBSERVE_ALARM_DRIFT", "filter:WardensecObserved")?.facts).toEqual({ field: "pattern" });
    expect(JSON.stringify(checks.signals)).not.toContain("pwn");
  });

  it("raises a deleted filter, and a filter feeding another metric", async () => {
    const { checks } = await run({
      describeMetricFilters: () =>
        Promise.resolve(
          filtersPage((f) => {
            if (f.filterName === "wardensec-notice-new") return null;
            if (f.filterName === "wardensec-coverage-pct") {
              return { ...f, metricTransformations: [{ metricNamespace: "Other", metricName: "X", metricValue: "1" }] };
            }
            return f;
          }),
        ),
    });
    expect(signal(checks, "OBSERVE_ALARM_DRIFT", "filter:WardensecNoticeNew")?.facts).toEqual({ field: "absent" });
    expect(signal(checks, "OBSERVE_ALARM_DRIFT", "filter:WardensecCoveragePct")?.facts).toEqual({
      field: "metric",
    });
  });

  it("raises a changed threshold, missing-data treatment or math expression", async () => {
    const { checks } = await run({
      describeAlarms: () =>
        Promise.resolve(
          alarmsPage((a) => {
            if (a.AlarmName === "wardensec-runs-incomplete") return { ...a, Threshold: 200 };
            if (a.AlarmName === "wardensec-notice-new") return { ...a, TreatMissingData: "ignore" };
            if (a.AlarmName === "wardensec-obs-block-missing") {
              const m = (a.Metrics as Obj[]).map((q) => (q.Id === "missing" ? { ...q, Expression: "ran * 0" } : q));
              return { ...a, Metrics: m };
            }
            return a;
          }),
        ),
    });
    expect(signal(checks, "OBSERVE_ALARM_DRIFT", "alarm:runs_incomplete")?.facts).toEqual({ field: "threshold" });
    expect(signal(checks, "OBSERVE_ALARM_DRIFT", "alarm:notice_new")?.facts).toEqual({ field: "missing_data" });
    expect(signal(checks, "OBSERVE_ALARM_DRIFT", "alarm:obs_block_missing")?.facts).toEqual({ field: "queries" });
  });

  it("raises disabled actions and actions that reach another topic", async () => {
    const { checks } = await run({
      describeAlarms: () =>
        Promise.resolve(
          alarmsPage((a) => {
            if (a.AlarmName === "wardensec-self-critical-new") return { ...a, ActionsEnabled: false };
            if (a.AlarmName === "wardensec-coverage-low") {
              return { ...a, AlarmActions: [`arn:aws:sns:${REGION}:999999999999:elsewhere`] };
            }
            if (a.AlarmName === "wardensec-runs-incomplete") return { ...a, OKActions: [] };
            return a;
          }),
        ),
    });
    for (const t of ["self_critical_new", "coverage_low", "runs_incomplete"]) {
      expect(signal(checks, "OBSERVE_ALARM_DRIFT", `alarm:${t}`)?.facts, t).toEqual({ field: "actions" });
    }
  });

  it("raises a deleted alarm", async () => {
    const { checks } = await run({
      describeAlarms: () => Promise.resolve(alarmsPage((a) => (a.AlarmName === "wardensec-notice-new" ? null : a))),
    });
    expect(signal(checks, "OBSERVE_ALARM_DRIFT", "alarm:notice_new")?.facts).toEqual({ field: "absent" });
  });

  it("raises a deleted notice topic as drift and as nobody subscribed", async () => {
    const { checks } = await run({
      listSubscriptionsByTopic: () => Promise.reject(notFound("NotFoundException")),
    });
    expect(signal(checks, "OBSERVE_ALARM_DRIFT", "notice_topic")?.facts).toEqual({ field: "absent" });
    expect(signal(checks, "NOTICE_UNSUBSCRIBED", "topic_absent")).toBeDefined();
    expect(receipt(checks, "NOTICE_UNSUBSCRIBED")?.status).toBe("complete");
  });

  it("holds the drift check unobserved, never complete, when the filters cannot be read", async () => {
    const { checks } = await run({ describeMetricFilters: () => Promise.reject(accessDenied()) });
    expect(receipt(checks, "OBSERVE_ALARM_DRIFT")?.status).toBe("unobserved");
    expect(receipt(checks, "OBSERVE_ALARM_DRIFT")?.sentence).toMatch(/filters/);
  });
});

describe("the coverage alarm's evaluation periods against the signed interval (CT T20)", () => {
  it("passes the periods the interval needs, and raises any other count", async () => {
    expect(codes((await run()).checks)).toEqual([]);
    const hourly = await run({}, { interval: 3600 });
    expect(signal(hourly.checks, "OBSERVE_ALARM_DRIFT", "alarm:coverage_low")?.facts).toEqual({
      field: "evaluation_periods",
      evaluation_periods: DAILY_PERIODS,
      expected_evaluation_periods: 2,
      interval_max_seconds: 3600,
    });
  });

  it("holds a weekly interval to the 168-period cap", async () => {
    const weekly = 30 * 86_400;
    const { checks } = await run(
      {
        describeAlarms: () =>
          Promise.resolve(
            alarmsPage((a) => (a.AlarmName === "wardensec-coverage-low" ? { ...a, EvaluationPeriods: 168 } : a)),
          ),
      },
      { interval: weekly },
    );
    expect(codes(checks)).toEqual([]);
  });

  it("does not guess a window when the interval is unusable", async () => {
    const { checks } = await run({}, { interval: 0 });
    expect(codes(checks)).toEqual([]);
    expect(receipt(checks, "OBSERVE_ALARM_DRIFT")?.status).toBe("partial");
  });
});

describe("the notice subscription", () => {
  it("raises no confirmed subscriber, and tells pending from none", async () => {
    const pending = await run({
      listSubscriptionsByTopic: () => Promise.resolve({ Subscriptions: [{ SubscriptionArn: "PendingConfirmation" }] }),
    });
    expect(signal(pending.checks, "NOTICE_UNSUBSCRIBED")?.subject).toBe("subscription_unconfirmed");
    const none = await run({ listSubscriptionsByTopic: () => Promise.resolve({ Subscriptions: [] }) });
    expect(signal(none.checks, "NOTICE_UNSUBSCRIBED")?.subject).toBe("no_subscription");
    expect(signal(none.checks, "NOTICE_UNSUBSCRIBED")?.facts).toEqual({ confirmed: 0, pending: 0 });
  });

  it("says it did not look when the subscriptions cannot be listed", async () => {
    const { checks } = await run({ listSubscriptionsByTopic: () => Promise.reject(accessDenied()) });
    expect(codes(checks)).not.toContain("NOTICE_UNSUBSCRIBED");
    expect(receipt(checks, "NOTICE_UNSUBSCRIBED")?.status).toBe("unobserved");
    // The topic's existence was not learned either, so drift cannot be complete.
    expect(receipt(checks, "OBSERVE_ALARM_DRIFT")?.status).not.toBe("complete");
  });
});

describe("metric streams and links that export Warden's numbers (LS P6)", () => {
  const stream = (name: string, body: Obj) => ({
    listMetricStreams: () => Promise.resolve({ Entries: [{ Name: name, State: body.State ?? "running" }] }),
    getMetricStream: () => Promise.resolve({ Name: name, State: "running", ...body }),
  });

  it("raises a running stream of all namespaces, with the stream's name nowhere in it", async () => {
    const { checks } = await run(stream(HOSTILE, {}));
    expect(signal(checks, "OBS_METRICS_FORWARDED", "stream")?.facts).toEqual({ exporting: 1, streams_read: 1 });
    expect(JSON.stringify(checks)).not.toContain("pwn");
  });

  it("raises a stream that includes a Warden namespace, even for some metric names only", async () => {
    const { checks } = await run(
      stream("s", { IncludeFilters: [{ Namespace: "Wardensec/Telemetry", MetricNames: ["RunSeconds"] }] }),
    );
    expect(signal(checks, "OBS_METRICS_FORWARDED", "stream")).toBeDefined();
  });

  it("passes streams that include only other namespaces or exclude every Warden one", async () => {
    const only = await run(stream("s", { IncludeFilters: [{ Namespace: "AWS/EC2" }] }));
    expect(codes(only.checks)).toEqual([]);
    const excluded = await run(
      stream("s", {
        ExcludeFilters: [
          { Namespace: "Wardensec" },
          { Namespace: "Wardensec/Telemetry" },
          { Namespace: "Wardensec/Gate" },
        ],
      }),
    );
    expect(codes(excluded.checks)).toEqual([]);
  });

  it("still raises a stream that excludes some Warden metric names or only one namespace", async () => {
    const partly = await run(
      stream("s", {
        ExcludeFilters: [
          { Namespace: "Wardensec", MetricNames: ["WardensecObserved"] },
          { Namespace: "Wardensec/Telemetry" },
          { Namespace: "Wardensec/Gate" },
        ],
      }),
    );
    expect(signal(partly.checks, "OBS_METRICS_FORWARDED", "stream")).toBeDefined();
  });

  it("passes a stopped stream: it exports nothing while stopped", async () => {
    const { checks } = await run(stream("s", { State: "stopped" }));
    expect(codes(checks)).toEqual([]);
  });

  const link = (filter: string | undefined, types = ["AWS::CloudWatch::Metric", "AWS::Logs::LogGroup"]) => ({
    listLinks: () =>
      Promise.resolve({ Items: [{ Arn: "arn:aws:oam:eu-west-1:123456789012:link/l1", ResourceTypes: types }] }),
    getLink: () =>
      Promise.resolve({
        ResourceTypes: types,
        LinkConfiguration: filter === undefined ? {} : { MetricConfiguration: { Filter: filter } },
      }),
  });

  it("raises a link that shares every metric", async () => {
    const { checks } = await run(link(undefined));
    expect(signal(checks, "OBS_METRICS_FORWARDED", "link")?.facts).toEqual({ exporting: 1, links_read: 1 });
  });

  it("reads the link's namespace filter, and passes one that keeps Warden home", async () => {
    expect(codes((await run(link("Namespace IN ('AWS/EC2', 'AWS/ELB')"))).checks)).toEqual([]);
    expect(
      codes((await run(link("Namespace NOT IN ('Wardensec', 'Wardensec/Telemetry', 'Wardensec/Gate')"))).checks),
    ).toEqual([]);
    expect(
      signal((await run(link("Namespace IN ('Wardensec')"))).checks, "OBS_METRICS_FORWARDED", "link"),
    ).toBeDefined();
    expect(
      signal((await run(link("Namespace NOT IN ('Wardensec')"))).checks, "OBS_METRICS_FORWARDED", "link"),
    ).toBeDefined();
  });

  it("does not claim either way on a filter it cannot evaluate", async () => {
    const { checks } = await run(link("Namespace NOT LIKE 'AWS/%'"));
    expect(codes(checks)).toEqual([]);
    expect(receipt(checks, "OBS_METRICS_FORWARDED")?.status).toBe("partial");
  });

  it("passes a link that shares no metrics without reading it", async () => {
    const getLink = vi.fn(() => Promise.resolve({}));
    const { checks } = await run({
      listLinks: () =>
        Promise.resolve({ Items: [{ Arn: "arn:aws:oam:eu-west-1:1:link/l", ResourceTypes: ["AWS::Logs::LogGroup"] }] }),
      getLink,
    });
    expect(codes(checks)).toEqual([]);
    expect(getLink).not.toHaveBeenCalled();
  });

  it("keeps the independent stream read when links are refused", async () => {
    const r = reads();
    r.listLinks = () => Promise.reject(Object.assign(new Error("denied"), { name: "AccessDeniedException" }));
    const t = makeCtx({ account: HUB, region: REGION });
    const result = await readObserve({
      ctx: t.ctx,
      reads: r,
      partition: "aws",
      log_group: LOG_GROUP,
      buckets: null,
      securityhub_sink: false,
    });
    const checks = evaluateObserve({
      hub_account: HUB,
      home_region: REGION,
      interval_max_seconds: DAILY_S,
      reads: result,
    });
    const rc = receipt(checks, "OBS_METRICS_FORWARDED");
    expect(rc?.status).toBe("partial");
    expect(rc?.sentence).toMatch(/link/);
  });

  it("parses the namespace filter strictly", () => {
    expect(linkFilterExports("Namespace IN ('AWS/EC2')")).toBe(false);
    expect(linkFilterExports("namespace in ('Wardensec/Gate')")).toBe(true);
    expect(linkFilterExports("Namespace IN ('AWS/EC2') OR Namespace IN ('Wardensec')")).toBeNull();
    expect(linkFilterExports("Namespace IN ('a\\')")).toBeNull();
    expect(linkFilterExports("")).toBeNull();
  });
});

describe("default-bus rules that forward Security Hub imports out of the account (3.12.4)", () => {
  const bus = (rules: Obj[], targets: Record<string, Obj[]>) => ({
    listRules: () => Promise.resolve({ Rules: rules }),
    listTargetsByRule: (i: { rule: string }) => Promise.resolve({ Targets: targets[i.rule] ?? [] }),
  });
  const sh = JSON.stringify({ source: ["aws.securityhub"], "detail-type": ["Security Hub Findings - Imported"] });

  it("raises a rule whose target is another account's bus or an API destination", async () => {
    const { checks } = await run(
      bus(
        [
          { Name: HOSTILE, State: "ENABLED", EventPattern: sh },
          { Name: "b", State: "ENABLED", EventPattern: JSON.stringify({ source: [{ prefix: "aws." }] }) },
        ],
        {
          [HOSTILE]: [{ Id: "t", Arn: "arn:aws:events:eu-west-1:999999999999:event-bus/default" }],
          b: [{ Id: "t", Arn: `arn:aws:events:eu-west-1:${HUB}:api-destination/x/1` }],
        },
      ),
    );
    expect(signal(checks, "EXPORT_FANOUT", "default_bus")?.facts).toEqual({ rules_forwarding: 2, targets_outside: 2 });
    expect(JSON.stringify(checks)).not.toContain("pwn");
  });

  it("passes rules that stay in the account, are disabled or match other sources", async () => {
    const listTargetsByRule = vi.fn((i: { rule: string }) =>
      Promise.resolve({
        Targets:
          i.rule === "in"
            ? [{ Id: "q", Arn: `arn:aws:sqs:eu-west-1:${HUB}:mine` }]
            : [{ Id: "t", Arn: "arn:aws:events:eu-west-1:999999999999:event-bus/default" }],
      }),
    );
    const { checks } = await run({
      listRules: () =>
        Promise.resolve({
          Rules: [
            { Name: "in", State: "ENABLED", EventPattern: sh },
            { Name: "off", State: "DISABLED", EventPattern: sh },
            { Name: "ec2", State: "ENABLED", EventPattern: JSON.stringify({ source: ["aws.ec2"] }) },
            {
              Name: "type",
              State: "ENABLED",
              EventPattern: JSON.stringify({ "detail-type": ["EC2 Spot Instance Interruption Warning"] }),
            },
            { Name: "cron", State: "ENABLED", ScheduleExpression: "rate(1 day)" },
          ],
        }),
      listTargetsByRule,
    });
    expect(codes(checks)).toEqual([]);
    expect(listTargetsByRule.mock.calls.map((c) => c[0].rule)).toEqual(["in"]);
  });

  it("matches a pattern with no source by its detail type, and anything-but by exclusion", async () => {
    const out = [{ Id: "t", Arn: "arn:aws:sns:eu-west-1:999999999999:theirs" }];
    const { checks } = await run(
      bus(
        [
          {
            Name: "a",
            State: "ENABLED",
            EventPattern: JSON.stringify({ "detail-type": ["Security Hub Findings - Imported"] }),
          },
          { Name: "b", State: "ENABLED", EventPattern: JSON.stringify({ source: [{ "anything-but": ["aws.ec2"] }] }) },
        ],
        { a: out, b: out },
      ),
    );
    expect(signal(checks, "EXPORT_FANOUT")?.facts).toEqual({ rules_forwarding: 2, targets_outside: 2 });
  });

  it("does not claim either way on a pattern operator it does not evaluate", async () => {
    const { checks } = await run(
      bus([{ Name: "a", State: "ENABLED", EventPattern: JSON.stringify({ source: [{ suffix: "hub" }] }) }], {}),
    );
    expect(codes(checks)).toEqual([]);
    expect(receipt(checks, "EXPORT_FANOUT")?.status).toBe("partial");
  });

  it("does not read the bus when Warden sends nothing to Security Hub", async () => {
    const listRules = vi.fn(() => Promise.resolve({ Rules: [] }));
    const { checks } = await run({ listRules }, { sink: false });
    expect(listRules).not.toHaveBeenCalled();
    expect(receipt(checks, "EXPORT_FANOUT")?.status).toBe("complete");
  });

  it("says it did not look when the rules cannot be listed", async () => {
    const { checks } = await run({ listRules: () => Promise.reject(accessDenied()) });
    expect(receipt(checks, "EXPORT_FANOUT")?.status).toBe("unobserved");
  });
});

describe("bucket sizes as of yesterday (3.14)", () => {
  it("reads both buckets in one GetMetricData and keeps the newest point of each", async () => {
    const { checks } = await run();
    expect(checks.bucket_sizes).toEqual({
      state: { bytes: 4_000_000, as_of: "2026-10-17T00:00:00.000Z" },
      spool: null,
    });
  });

  it("is null, never zero, when the read fails or was not asked for", async () => {
    expect((await run({ getMetricData: () => Promise.reject(accessDenied()) })).checks.bucket_sizes).toBeNull();
    expect((await run({}, { buckets: null })).checks.bucket_sizes).toBeNull();
  });
});

describe("a run that made no observe read", () => {
  it("owes an unobserved receipt for every code and claims no read time", () => {
    const checks = evaluateObserve({
      hub_account: HUB,
      home_region: REGION,
      interval_max_seconds: DAILY_S,
      reads: null,
    });
    expect(checks.signals).toEqual([]);
    expect(checks.alarms_read_at).toBeNull();
    expect(checks.receipts.map((r) => [r.code, r.status])).toEqual(OBSERVE_CODES.map((c) => [c, "unobserved"]));
  });
});

describe("every signal is closed", () => {
  it("carries facts the finding schema accepts", async () => {
    const all = await run({
      describeAlarms: () => Promise.resolve(alarmsPage((a) => ({ ...a, Threshold: 7 }))),
      listSubscriptionsByTopic: () => Promise.resolve({ Subscriptions: [] }),
      listMetricStreams: () => Promise.resolve({ Entries: [{ Name: "s", State: "running" }] }),
      getMetricStream: () => Promise.resolve({ State: "running" }),
      listRules: () =>
        Promise.resolve({
          Rules: [{ Name: "r", State: "ENABLED", EventPattern: JSON.stringify({ source: ["aws.securityhub"] }) }],
        }),
      listTargetsByRule: () => Promise.resolve({ Targets: [{ Id: "t", Arn: "arn:aws:sqs:eu-west-1:999999999999:q" }] }),
    });
    expect(new Set(codes(all.checks))).toEqual(new Set(OBSERVE_CODES));
    for (const s of all.checks.signals) {
      expect(Facts.safeParse(s.facts).success, s.code).toBe(true);
      expect(s.account).toBe(HUB);
      expect(s.region).toBe(REGION);
    }
  });
});

describe("the production reads", () => {
  const arn = "arn:aws:oam:eu-west-1:123456789012:link/l1";
  const metric = { Arn: arn, ResourceTypes: ["AWS::CloudWatch::Metric"] };

  function linkClient(fake: Fake) {
    const { listLinks, getLink } = observeReads({
      oam: oamClient(serviceOptions(fake.transport), () => Promise.resolve()),
    } as Parameters<typeof observeReads>[0]);
    return { listLinks, getLink };
  }

  it.each(["ListLinks", "GetLink"])(
    "attributes a denied %s to the missing permission without retrying",
    async (operation) => {
      const fake = new Fake(({ path }) =>
        path === `/${operation}`
          ? jsonAnswer({ __type: "AccessDeniedException", message: HOSTILE }, 403)
          : jsonAnswer({ Items: [metric] }),
      );
      const { result, checks } = await run(linkClient(fake));
      expect(fake.requests.filter(({ path }) => path === `/${operation}`)).toHaveLength(1);
      expect(result.receipts[0]).toMatchObject({
        status: "PARTIAL",
        reason: "AccessDenied",
        expected_actions_denied: [`oam:${operation}`],
        errors: [{ api: `oam:${operation}`, code: "AccessDeniedException", count: 1 }],
      });
      expect(receipt(checks, "OBS_METRICS_FORWARDED")?.status).toBe("partial");
      expect(JSON.stringify(result.receipts)).not.toContain(HOSTILE);
    },
  );

  it.each([429, 503])("retries transient HTTP %i responses on both link reads", async (status) => {
    const fake = new Fake(({ path }, index) =>
      index % 2 === 0
        ? jsonAnswer({ code: "TemporaryFault" }, status)
        : jsonAnswer(path === "/ListLinks" ? { Items: [metric] } : metric),
    );
    const { result, checks } = await run(linkClient(fake));
    expect(fake.requests.map((r) => r.path)).toEqual(["/ListLinks", "/ListLinks", "/GetLink", "/GetLink"]);
    expect(result.receipts[0]).toMatchObject({ status: "OK", expected_actions_denied: [] });
    expect(receipt(checks, "OBS_METRICS_FORWARDED")?.status).toBe("complete");
    expect(signal(checks, "OBS_METRICS_FORWARDED", "link")?.facts).toEqual({ exporting: 1, links_read: 1 });
  });

  it("send the self-check calls including paged metric links and their filters", async () => {
    const sent: string[] = [];
    const client = (name: string) => ({
      send: (c: { constructor: { name: string }; input: unknown }) => {
        sent.push(`${name}:${c.constructor.name}`);
        return Promise.resolve({});
      },
    });
    const fake = new Fake((_, i) =>
      jsonAnswer(i === 0 ? { Items: [], NextToken: "second" } : i === 1 ? { Items: [metric] } : metric),
    );
    const ready = vi.fn(() => Promise.resolve());
    const r = observeReads({
      oam: oamClient(serviceOptions(fake.transport), ready),
      cloudwatch: client("cloudwatch"),
      logs: client("logs"),
      sns: client("sns"),
      events: client("events"),
    } as never);
    const { checks } = await run({ listLinks: r.listLinks, getLink: r.getLink });
    expect(receipt(checks, "OBS_METRICS_FORWARDED")?.status).toBe("complete");
    expect(signal(checks, "OBS_METRICS_FORWARDED", "link")?.facts).toEqual({ exporting: 1, links_read: 1 });
    expect(ready).toHaveBeenCalledTimes(3);
    expect(
      fake.requests.map(({ method, path, body }) => [method, path, JSON.parse(Buffer.from(body ?? []).toString())]),
    ).toEqual([
      ["POST", "/ListLinks", { MaxResults: 5 }],
      ["POST", "/ListLinks", { MaxResults: 5, NextToken: "second" }],
      ["POST", "/GetLink", { Identifier: arn, IncludeTags: false }],
    ]);
    await r.describeAlarms({ prefix: "wardensec-" });
    await r.listMetricStreams({});
    await r.getMetricStream({ name: "s" });
    await r.listRules({});
    await r.listTargetsByRule({ rule: "r" });
    await r.getMetricData({ queries: [], start: new Date(0), end: new Date(1) });
    await r.describeMetricFilters({ logGroupName: LOG_GROUP });
    await r.listSubscriptionsByTopic({ topicArn: NOTICE });
    expect(sent).toEqual([
      "cloudwatch:DescribeAlarmsCommand",
      "cloudwatch:ListMetricStreamsCommand",
      "cloudwatch:GetMetricStreamCommand",
      "events:ListRulesCommand",
      "events:ListTargetsByRuleCommand",
      "cloudwatch:GetMetricDataCommand",
      "logs:DescribeMetricFiltersCommand",
      "sns:ListSubscriptionsByTopicCommand",
    ]);
  });
});
