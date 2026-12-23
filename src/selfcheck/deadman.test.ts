import { describe, expect, it, vi } from "vitest";
import { accessDenied, makeCtx } from "../collectors/aws/__fixtures__/context.js";
import type { ScopeContext } from "../collectors/aws/types.js";
import type { LifecycleOutput } from "../diff/lifecycle.js";
import { Facts, type Finding } from "../model/index.js";
import { ALARM_TOKENS } from "../obs/labels.js";
import { alarmNameOf } from "../obs/plane.js";
import { holdUnobservedEdge } from "./console-edge.js";
import {
  DEADMAN,
  type DeadmanReadResult,
  type DeadmanReads,
  deadmanAlarmName,
  deadmanFilterPattern,
  deadmanMetricName,
  deadmanTreatMissingData,
  evaluateDeadman,
  readDeadman,
  requiredEvaluationPeriods,
} from "./deadman.js";

// The three checks behind "silence is treated as an incident": an unconfirmed subscription, a period that does not
// match the schedule and a filter that does not count a post each raise their own code at HIGH, and a read that did
// not happen raises nothing and says so. No new AWS call, grant or egress host — asserted in tools/alarms.test.ts
// against the template that grants them.

const HUB = "123456789012";
const REGION = "us-east-1";
const TOPIC = `arn:aws:sns:${REGION}:${HUB}:wardensec-pager`;
const LOG_GROUP = "/wardensec/ledger";
// config.scan.interval_max_seconds: the widest gap this install permits, which is what the alarm has to cover.
const DAILY_S = 86400;

function scope(): ScopeContext {
  return makeCtx({ account: HUB, region: REGION }).ctx;
}

function filters(pattern: string = DEADMAN.filter_pattern, metric = DEADMAN.metric_name): object {
  return {
    metricFilters: [
      {
        filterName: "wardensec-ran",
        filterPattern: pattern,
        metricTransformations: [{ metricNamespace: DEADMAN.metric_namespace, metricName: metric }],
      },
    ],
  };
}

function alarm(over: Record<string, unknown> = {}): object {
  return {
    MetricAlarms: [
      {
        AlarmName: DEADMAN.alarm_name,
        Namespace: DEADMAN.metric_namespace,
        MetricName: DEADMAN.metric_name,
        Statistic: DEADMAN.statistic,
        Period: DEADMAN.period_seconds,
        EvaluationPeriods: 25,
        Threshold: DEADMAN.threshold,
        ComparisonOperator: DEADMAN.comparison,
        TreatMissingData: DEADMAN.treat_missing_data,
        ActionsEnabled: true,
        AlarmActions: [TOPIC],
        InsufficientDataActions: [TOPIC],
        ...over,
      },
    ],
  };
}

function reads(over: Partial<DeadmanReads> = {}): DeadmanReads {
  return {
    describeMetricFilters: () => Promise.resolve(filters()),
    describeAlarms: () => Promise.resolve(alarm()),
    listSubscriptionsByTopic: () =>
      Promise.resolve({ Subscriptions: [{ SubscriptionArn: `${TOPIC}:abc`, Protocol: "email" }] }),
    ...over,
  };
}

async function run(over: Partial<DeadmanReads> = {}, intervalMax: number = DAILY_S) {
  const result = await readDeadman({ ctx: scope(), reads: reads(over), log_group: LOG_GROUP });
  const checks = evaluateDeadman({
    hub_account: HUB,
    home_region: REGION,
    log_group: LOG_GROUP,
    interval_max_seconds: intervalMax,
    reads: result,
  });
  return { result, checks, codes: checks.signals.map((s) => s.code).sort() };
}

describe("the dead-man plane checks itself (K4)", () => {
  it("raises nothing and calls every check complete on a correctly installed estate", async () => {
    const { result, checks } = await run();
    expect(checks.signals).toEqual([]);
    expect(checks.receipts.map((r) => [r.code, r.status, r.sentence])).toEqual([
      ["DEADMAN_FILTER_MISMATCH", "complete", null],
      ["DEADMAN_PERIOD_MISMATCH", "complete", null],
      ["DEADMAN_UNSUBSCRIBED", "complete", null],
    ]);
    expect(result.receipts[0]?.status).toBe("OK");
  });

  it.each([
    { arn: "PendingConfirmation", subject: "subscription_unconfirmed", pending: 1 },
    { arn: "Deleted", subject: "no_subscription", pending: 0 },
  ])("reports $subject when SNS lists only $arn", async ({ arn, subject, pending }) => {
    const { checks, codes } = await run({
      listSubscriptionsByTopic: () => Promise.resolve({ Subscriptions: [{ SubscriptionArn: arn, Protocol: "email" }] }),
    });
    expect(codes).toEqual(["DEADMAN_UNSUBSCRIBED"]);
    const s = checks.signals[0];
    expect(s?.subject).toBe(subject);
    expect(s?.facts).toMatchObject({ confirmed: 0, pending });
    expect(s?.account).toBe(HUB);
  });

  // A protocol that reaches a person pages someone; a function, a queue, an app endpoint or a stream confirms itself and
  // pages nobody.
  for (const protocol of ["email", "email-json", "sms", "https"]) {
    it(`counts a confirmed ${protocol} subscription as reaching somebody`, async () => {
      const { codes } = await run({
        listSubscriptionsByTopic: () =>
          Promise.resolve({ Subscriptions: [{ SubscriptionArn: `${TOPIC}:p`, Protocol: protocol }] }),
      });
      expect(codes).toEqual([]);
    });
  }
  for (const protocol of ["sqs", "lambda", "application", "firehose"]) {
    it(`raises DEADMAN_UNSUBSCRIBED when the only confirmed subscription is ${protocol}`, async () => {
      const { checks, codes } = await run({
        listSubscriptionsByTopic: () =>
          Promise.resolve({ Subscriptions: [{ SubscriptionArn: `${TOPIC}:p`, Protocol: protocol }] }),
      });
      expect(codes).toEqual(["DEADMAN_UNSUBSCRIBED"]);
      expect(checks.signals[0]?.facts).toMatchObject({ confirmed: 0, pending: 0 });
    });
  }

  it("raises DEADMAN_UNSUBSCRIBED when the alarm is absent, and does not also claim a period", async () => {
    const { checks, codes } = await run({ describeAlarms: () => Promise.resolve({ MetricAlarms: [] }) });
    expect(codes).toEqual(["DEADMAN_UNSUBSCRIBED"]);
    expect(checks.signals[0]?.subject).toBe("alarm_absent");
    const period = checks.receipts.find((r) => r.code === "DEADMAN_PERIOD_MISMATCH");
    expect(period?.status).toBe("unobserved");
    expect(period?.sentence).toContain("no wardensec-deadman alarm");
  });

  it("raises DEADMAN_UNSUBSCRIBED when the alarm's actions are switched off", async () => {
    const { checks, codes } = await run({ describeAlarms: () => Promise.resolve(alarm({ ActionsEnabled: false })) });
    expect(codes).toEqual(["DEADMAN_UNSUBSCRIBED"]);
    expect(checks.signals[0]?.subject).toBe("actions_disabled");
  });

  it("raises DEADMAN_PERIOD_MISMATCH on a window wider than the schedule needs, and names which way it drifted", async () => {
    const { checks, codes } = await run({ describeAlarms: () => Promise.resolve(alarm({ EvaluationPeriods: 168 })) });
    expect(codes).toEqual(["DEADMAN_PERIOD_MISMATCH"]);
    expect(checks.signals[0]?.subject).toBe("window_too_wide");
    expect(checks.signals[0]?.facts).toMatchObject({
      evaluation_periods: 168,
      expected_evaluation_periods: 25,
      interval_max_seconds: 86400,
    });
  });

  it("raises DEADMAN_PERIOD_MISMATCH when the alarm does not treat missing data as breaching", async () => {
    for (const treat of ["missing", "notBreaching", "ignore"]) {
      const { checks } = await run({
        describeAlarms: () => Promise.resolve(alarm({ TreatMissingData: treat })),
      });
      expect(
        checks.signals.map((s) => s.subject),
        treat,
      ).toEqual(["alarm_missing_data"]);
    }
  });

  it("reads the full run metric math and detects a different expression", async () => {
    const expression = "IF(EPOCH(FILL(m1,0)) < 1795092540, 1, FILL(m1,0))";
    for (const value of [expression, expression.replace("FILL(m1,0))", "FILL(m1,1))")]) {
      const { checks } = await run({
        describeAlarms: () =>
          Promise.resolve(
            alarm({
              Namespace: undefined,
              MetricName: undefined,
              Period: undefined,
              Statistic: undefined,
              Metrics: [
                {
                  Id: "m1",
                  ReturnData: false,
                  MetricStat: {
                    Metric: { Namespace: "Wardensec", MetricName: "WardensecRan" },
                    Period: 3600,
                    Stat: "Sum",
                  },
                },
                { Id: "silence", ReturnData: true, Expression: value },
              ],
            }),
          ),
      });
      expect(checks.signals.map((s) => s.subject)).toEqual(value === expression ? [] : ["alarm_metric"]);
    }
  });

  it("raises DEADMAN_PERIOD_MISMATCH when INSUFFICIENT_DATA no longer pages the alarm's pager", async () => {
    for (const actions of [[], ["arn:aws:sns:us-east-1:111111111111:elsewhere"]]) {
      const { checks } = await run({
        describeAlarms: () => Promise.resolve(alarm({ InsufficientDataActions: actions })),
      });
      expect(
        checks.signals.map((s) => s.subject),
        String(actions),
      ).toEqual(["alarm_missing_data"]);
    }
  });

  // The window is not derived from the live CronJob's schedule. That object is a tick now — it fires every two
  // minutes and the pod decides whether a run is due — so deriving from it would ask for EvaluationPeriods 1 and fire
  // this code on every run against the deployed 25. The ceiling in the ConfigMap is the value the alarm is for.
  it("sizes the window from the configured ceiling, not from the CronJob's tick", async () => {
    const { checks, codes } = await run();
    expect(codes).toEqual([]);
    expect(checks.receipts.find((r) => r.code === "DEADMAN_PERIOD_MISMATCH")?.status).toBe("complete");
    // A two-minute tick read as the cadence would ask for one evaluation period against the deployed 25.
    expect(requiredEvaluationPeriods(120, 3600)).toBe(1);
    const tick = await run({}, 120);
    expect(tick.codes).toEqual(["DEADMAN_PERIOD_MISMATCH"]);
    expect(tick.checks.signals[0]?.subject).toBe("window_too_wide");
  });

  it("sizes the window from the widest gap the configured ceiling allows, not its mean", () => {
    // A ceiling of three days is silent for three days: an alarm sized on 24 h pages on the second one.
    expect(requiredEvaluationPeriods(86400, 3600)).toBe(25);
    expect(requiredEvaluationPeriods(3 * 86400, 3600)).toBe(73);
  });

  it("raises DEADMAN_FILTER_MISMATCH when no filter feeds the metric, and names it as absent", async () => {
    const { checks, codes } = await run({ describeMetricFilters: () => Promise.resolve({ metricFilters: [] }) });
    expect(codes).toEqual(["DEADMAN_FILTER_MISMATCH"]);
    expect(checks.signals[0]?.subject).toBe("metric_filter_absent");
  });

  it("raises DEADMAN_FILTER_MISMATCH when the pattern drifted, and never carries the pattern into the facts", async () => {
    const { checks, codes } = await run({
      describeMetricFilters: () => Promise.resolve(filters("{ $.push_status = 200 }")),
    });
    expect(codes).toEqual(["DEADMAN_FILTER_MISMATCH"]);
    expect(checks.signals[0]?.subject).toBe("filter_pattern");
    for (const v of Object.values(checks.signals[0]?.facts ?? {})) {
      expect(typeof v === "string" ? v : "").not.toContain("push_status");
    }
  });

  it("a denied read raises nothing, says so in words, and leaves the receipt not OK", async () => {
    const denied = () => Promise.reject(accessDenied());
    const { result, checks, codes } = await run({ describeAlarms: denied, describeMetricFilters: denied });
    expect(codes).toEqual([]);
    expect(checks.receipts.every((r) => r.status === "unobserved")).toBe(true);
    for (const r of checks.receipts) expect(r.sentence).toMatch(/could not/);
    expect(result.receipts[0]?.status).not.toBe("OK");
  });

  // The alarm read absorbed its own denial; these two did not, so a receipt could finish OK over a read that never
  // happened — and `deadmanReadsAfter` reads that receipt to decide whether the run degrades. A run left COMPLETE
  // over an unobserved read is the resolve-by-absence this whole plane exists to prevent, so each read is asserted
  // on its own rather than behind the three-way denial above, which the alarm's failure alone would have covered.
  it("leaves the receipt not OK when only the metric-filter read was refused", async () => {
    const { result, checks, codes } = await run({ describeMetricFilters: () => Promise.reject(accessDenied()) });
    expect(codes).toEqual([]);
    const receipt = result.receipts[0];
    expect(receipt?.status).not.toBe("OK");
    expect(receipt?.reason).toBe("AccessDenied");
    expect(receipt?.errors.map((e) => e.api)).toContain("logs:DescribeMetricFilters");
    const filter = checks.receipts.find((r) => r.code === "DEADMAN_FILTER_MISMATCH");
    expect(filter?.status).toBe("unobserved");
  });

  it("leaves the receipt not OK when only the subscription read was refused, and still names the alarm read good", async () => {
    const { result, checks, codes } = await run({ listSubscriptionsByTopic: () => Promise.reject(accessDenied()) });
    expect(codes).toEqual([]);
    const receipt = result.receipts[0];
    expect(receipt?.status).not.toBe("OK");
    expect(receipt?.reason).toBe("AccessDenied");
    // Not FAILED: the filter and alarm reads landed, so the scope is partial and not empty.
    expect(receipt?.status).toBe("PARTIAL");
    expect(result.alarm.status).toBe("read");
    expect(result.subscriptions?.status).toBe("unobserved");
    const subs = checks.receipts.find((r) => r.code === "DEADMAN_UNSUBSCRIBED");
    expect(subs?.status).toBe("unobserved");
    expect(subs?.sentence).toMatch(/could not list the subscriptions/);
    // The sentence names the SNS topic whose subscriptions went unread, because that is the resource the operator
    // has to go and look at. The alarm's name is not a topic and cannot be passed to ListSubscriptionsByTopic.
    expect(subs?.sentence).toContain(TOPIC);
  });

  // An anomaly-detection alarm names a `ThresholdMetricId` and carries no `Threshold`. It is a mismatch — it cannot
  // fire on "fewer than one post in the window" — but the absence must reach the finding as an absence: `Facts` is
  // Zod 4 `z.number()`, which rejects NaN, so the stand-in threw the whole rules step on an estate whose only sin
  // was configuring its alarm a different way.
  it("reports an anomaly-detection alarm as a threshold mismatch without putting a non-number in the facts", async () => {
    const { checks, codes } = await run({
      describeAlarms: () => Promise.resolve(alarm({ Threshold: undefined, ThresholdMetricId: "ad1" })),
    });
    expect(codes).toEqual(["DEADMAN_PERIOD_MISMATCH"]);
    const signal = checks.signals[0];
    expect(signal?.subject).toBe("alarm_threshold");
    expect(signal?.facts).not.toHaveProperty("threshold");
    expect(() => Facts.parse(signal?.facts ?? {})).not.toThrow();
    for (const v of Object.values(signal?.facts ?? {})) {
      expect(typeof v === "number" ? Number.isFinite(v) : true).toBe(true);
    }
  });

  // A run whose collection step breached its wall, or one with aws disabled, reaches the lifecycle with no dead-man
  // read at all. Returning nothing was indistinguishable from a clean check: yesterday's pager finding resolved on a
  // run that never asked. Three unobserved receipts say so, and hold it.
  it("raises nothing but says, per code, that it never looked when the reads were never made", () => {
    const checks = evaluateDeadman({
      hub_account: HUB,
      home_region: REGION,
      log_group: LOG_GROUP,
      interval_max_seconds: DAILY_S,
      reads: null,
    });
    expect(checks.signals).toEqual([]);
    expect(checks.receipts.map((r) => r.code).sort()).toEqual([
      "DEADMAN_FILTER_MISMATCH",
      "DEADMAN_PERIOD_MISMATCH",
      "DEADMAN_UNSUBSCRIBED",
    ]);
    expect(checks.receipts.every((r) => r.status === "unobserved")).toBe(true);
    for (const r of checks.receipts) expect(r.sentence).toMatch(/made no dead-man read/);
    // The point of the receipts: a standing finding of any of the three is held, never written resolved.
    const standing = {
      finding_id: "f/aaaaaaaaaaaa",
      rule_id: "V-025",
      state: "RESOLVED",
      resolved_at: "2026-09-11T06:00:00Z",
      facts: { code: "DEADMAN_UNSUBSCRIBED" },
    } as unknown as Finding;
    const meta = {
      findings: [standing],
      closed_by_window: [],
      counts: {
        NEW: 0,
        PERSISTING: 0,
        CHANGED: 0,
        RESOLVED: 1,
        UNOBSERVED: 0,
        REOPENED: 0,
        BASELINE: 0,
        learning: 0,
        bootstrap: false,
      },
      resolved_scopes: { "f/aaaaaaaaaaaa": [] },
    } satisfies LifecycleOutput;
    const held = holdUnobservedEdge(meta, checks.receipts);
    expect(held.findings[0]?.state).toBe("UNOBSERVED");
    expect(held.counts).toMatchObject({ RESOLVED: 0, UNOBSERVED: 1 });
    expect(held.resolved_scopes).toEqual({});
  });

  it("reads each API once on a healthy estate and asks for nothing else", async () => {
    const describeMetricFilters = vi.fn(() => Promise.resolve(filters()));
    const describeAlarms = vi.fn(() => Promise.resolve(alarm()));
    const listSubscriptionsByTopic = vi.fn(() =>
      Promise.resolve({ Subscriptions: [{ SubscriptionArn: `${TOPIC}:abc`, Protocol: "email" }] }),
    );
    await readDeadman({
      ctx: scope(),
      reads: { describeMetricFilters, describeAlarms, listSubscriptionsByTopic },
      log_group: LOG_GROUP,
    });
    expect(describeMetricFilters).toHaveBeenCalledTimes(1);
    expect(describeMetricFilters).toHaveBeenCalledWith(expect.objectContaining({ logGroupName: LOG_GROUP }));
    expect(describeAlarms).toHaveBeenCalledTimes(1);
    expect(listSubscriptionsByTopic).toHaveBeenCalledTimes(1);
    expect(listSubscriptionsByTopic).toHaveBeenCalledWith(expect.objectContaining({ topicArn: TOPIC }));
  });

  it("names every alarm of the plane in its one call, and carries the state of each other one it found", async () => {
    const at = new Date("2026-11-11T01:32:00Z");
    const describeAlarms = vi.fn((_: { alarmNames: readonly string[] }) =>
      Promise.resolve({
        MetricAlarms: [
          ...(alarm() as { MetricAlarms: object[] }).MetricAlarms,
          { AlarmName: "wardensec-dns-long-qname", StateValue: "ALARM", StateUpdatedTimestamp: at },
          { AlarmName: "wardensec-deadman-log", StateValue: "OK", StateUpdatedTimestamp: at },
          // Not one of the plane's: never carried.
          { AlarmName: "wardensec-gate-reconcile-drift", StateValue: "ALARM", StateUpdatedTimestamp: at },
        ],
      }),
    );
    const result = await readDeadman({ ctx: scope(), reads: reads({ describeAlarms }), log_group: LOG_GROUP });
    expect(describeAlarms).toHaveBeenCalledTimes(1);
    const names = describeAlarms.mock.calls[0]?.[0].alarmNames ?? [];
    expect(names[0]).toBe(DEADMAN.alarm_name);
    expect([...names].sort()).toEqual(ALARM_TOKENS.map(alarmNameOf).sort());
    expect(result.others).toEqual([
      { alarm: "deadman_log", state: "OK", since: at.toISOString() },
      { alarm: "dns_long_qname", state: "ALARM", since: at.toISOString() },
    ]);
    expect(result.alarm.status === "read" && result.alarm.value?.metric_name).toBe(DEADMAN.metric_name);
  });

  it("does not look for subscriptions on an alarm action that is not an SNS topic", async () => {
    const listSubscriptionsByTopic = vi.fn(() => Promise.resolve({ Subscriptions: [] }));
    const result: DeadmanReadResult = await readDeadman({
      ctx: scope(),
      reads: reads({
        describeAlarms: () => Promise.resolve(alarm({ AlarmActions: ["arn:aws:automate:us-east-1:ec2:stop"] })),
        listSubscriptionsByTopic,
      }),
      log_group: LOG_GROUP,
    });
    expect(listSubscriptionsByTopic).toHaveBeenCalledTimes(0);
    expect(result.subscriptions).toBeUndefined();
    const checks = evaluateDeadman({
      hub_account: HUB,
      home_region: REGION,
      log_group: LOG_GROUP,
      interval_max_seconds: DAILY_S,
      reads: result,
    });
    expect(checks.signals.map((s) => s.subject)).toEqual(["no_pager_topic"]);
  });
});

// One install per estate: the ledger group carries the install's id, because it outlives an uninstall, and
// the alarm and the metric have fixed names. The scanner is configured with the group and reads the other two as
// constants. A filter on this install's group that feeds some other metric is still the failure that matters: nothing
// would page if this install went silent.
describe("this install's heartbeat, whatever its ledger group's id", () => {
  const GROUP = "/wardensec/ledger/abcdefgh";
  const TOPIC = `arn:aws:sns:${REGION}:${HUB}:wardensec-pager`;

  const groupReads = (metricName: string): DeadmanReads => ({
    describeMetricFilters: () =>
      Promise.resolve({
        metricFilters: [
          {
            filterName: "wardensec-ran",
            filterPattern: DEADMAN.filter_pattern,
            metricTransformations: [{ metricNamespace: DEADMAN.metric_namespace, metricName }],
          },
        ],
      }),
    describeAlarms: (input) =>
      Promise.resolve(
        (input.alarmNames ?? []).includes(DEADMAN.alarm_name)
          ? {
              MetricAlarms: [
                {
                  AlarmName: DEADMAN.alarm_name,
                  Namespace: DEADMAN.metric_namespace,
                  MetricName: DEADMAN.metric_name,
                  Statistic: DEADMAN.statistic,
                  Period: DEADMAN.period_seconds,
                  EvaluationPeriods: 25,
                  Threshold: DEADMAN.threshold,
                  ComparisonOperator: DEADMAN.comparison,
                  TreatMissingData: DEADMAN.treat_missing_data,
                  ActionsEnabled: true,
                  AlarmActions: [TOPIC],
                  InsufficientDataActions: [TOPIC],
                },
              ],
            }
          : { MetricAlarms: [] },
      ),
    listSubscriptionsByTopic: () =>
      Promise.resolve({ Subscriptions: [{ SubscriptionArn: `${TOPIC}:abc`, Protocol: "email" }] }),
  });

  const check = async (metricName: string) => {
    const result = await readDeadman({ ctx: scope(), reads: groupReads(metricName), log_group: GROUP });
    return evaluateDeadman({
      hub_account: HUB,
      home_region: REGION,
      log_group: GROUP,
      interval_max_seconds: DAILY_S,
      reads: result,
    });
  };

  it("reads the fixed alarm and metric names, whatever the group's id", () => {
    expect(deadmanAlarmName(GROUP)).toBe(DEADMAN.alarm_name);
    expect(deadmanMetricName(GROUP)).toBe(DEADMAN.metric_name);
    expect(deadmanAlarmName("/wardensec/ledger/stuvwxyz")).toBe(DEADMAN.alarm_name);
    expect(deadmanAlarmName(LOG_GROUP)).toBe(DEADMAN.alarm_name);
  });

  it("is clean when its own filter feeds its own metric", async () => {
    const checks = await check(DEADMAN.metric_name);
    expect(checks.signals).toEqual([]);
  });

  // The filter on this install's ledger group still counts finished runs, but into a metric no alarm watches.
  it("raises DEADMAN_FILTER_MISMATCH when the filter feeds another metric", async () => {
    const checks = await check(`${DEADMAN.metric_name}-other`);
    expect(checks.signals.map((s) => s.code)).toEqual(["DEADMAN_FILTER_MISMATCH"]);
    expect(checks.signals[0]?.subject).toBe("metric_filter_absent");
    expect(checks.signals[0]?.facts).toMatchObject({ filters_on_group: 1, feeding_the_metric: 0 });
  });
});

describe("the log profile's heartbeat is its own", () => {
  it("names its filter, metric and alarm with the profile", () => {
    expect(deadmanAlarmName("/wardensec/ledger/abcdefgh", "log")).toBe("wardensec-deadman-log");
    expect(deadmanMetricName("/wardensec/ledger", "log")).toBe("WardensecRan-log");
    expect(deadmanFilterPattern("log")).toBe('{ $.state != "FAILED" && $.profile = "log" }');
    expect(deadmanFilterPattern("full")).toBe(DEADMAN.filter_pattern);
    expect(deadmanAlarmName("/wardensec/ledger")).toBe("wardensec-deadman");
    expect(deadmanMetricName("/wardensec/ledger/abcdefgh")).toBe("WardensecRan");
  });
});

// A change check answers the full scan's pager row from the daily alarm itself, read in the same alarm call; its own
// hourly alarm says nothing about the daily one.
describe("the change check's read of the daily alarm's pager", () => {
  const LOG_TOPIC = `arn:aws:sns:${REGION}:${HUB}:wardensec-pager-log`;
  const both = (daily: Record<string, unknown>, hourlyTopic = TOPIC) => ({
    MetricAlarms: [
      { ...(alarm() as { MetricAlarms: object[] }).MetricAlarms[0], ...daily },
      {
        ...(alarm() as { MetricAlarms: object[] }).MetricAlarms[0],
        AlarmName: deadmanAlarmName(LOG_GROUP, "log"),
        EvaluationPeriods: 2,
        TreatMissingData: deadmanTreatMissingData("log"),
        AlarmActions: [hourlyTopic],
      },
    ],
  });
  async function hourly(daily: Record<string, unknown>, o: { hourlyTopic?: string; pending?: string } = {}) {
    const listed: string[] = [];
    const result = await readDeadman({
      ctx: scope(),
      log_group: LOG_GROUP,
      profile: "log",
      reads: reads({
        describeAlarms: () => Promise.resolve(both(daily, o.hourlyTopic)),
        listSubscriptionsByTopic: (i: { topicArn: string }) => {
          listed.push(i.topicArn);
          const arn = i.topicArn === o.pending ? "PendingConfirmation" : `${i.topicArn}:abc`;
          return Promise.resolve({ Subscriptions: [{ SubscriptionArn: arn, Protocol: "email" }] });
        },
      } as Partial<DeadmanReads>),
    });
    const checks = evaluateDeadman({
      hub_account: HUB,
      home_region: REGION,
      log_group: LOG_GROUP,
      profile: "log",
      interval_max_seconds: 3600,
      reads: result,
    });
    return { result, checks, listed, subs: checks.signals.filter((s) => s.code === "DEADMAN_UNSUBSCRIBED") };
  }

  it("raises the daily alarm's switched-off actions while the hourly alarm is healthy", async () => {
    const { subs } = await hourly({ ActionsEnabled: false });
    expect(subs.map((s) => s.subject)).toEqual(["actions_disabled"]);
  });

  it("lists a topic once when both alarms page it, and raises nothing when both reach somebody", async () => {
    const { subs, listed, checks } = await hourly({});
    expect(subs).toEqual([]);
    expect(listed).toEqual([TOPIC]);
    const receipts = checks.receipts.filter((r) => r.code === "DEADMAN_UNSUBSCRIBED");
    expect(receipts.map((r) => r.status)).toEqual(["complete", "complete"]);
  });

  it("answers nothing of the daily alarm when the alarm call failed, or when no daily read was made", async () => {
    const result = await readDeadman({
      ctx: scope(),
      log_group: LOG_GROUP,
      profile: "log",
      reads: reads({ describeAlarms: () => Promise.reject(accessDenied()) }),
    });
    expect(result.daily?.alarm.status).toBe("unobserved");
    const judge = (r: typeof result) =>
      evaluateDeadman({
        hub_account: HUB,
        home_region: REGION,
        log_group: LOG_GROUP,
        profile: "log",
        interval_max_seconds: 3600,
        reads: r,
      }).receipts.filter((x) => x.code === "DEADMAN_UNSUBSCRIBED");
    expect(judge(result).map((r) => r.status)).toEqual(["unobserved", "unobserved"]);
    const { daily: _daily, ...withoutDaily } = (await hourly({})).result;
    const none = judge(withoutDaily);
    expect(none.map((r) => r.status)).toEqual(["complete", "unobserved"]);
    expect(none[1]?.sentence).toContain(deadmanAlarmName(LOG_GROUP, "full"));
  });

  it("lists the daily alarm's own topic when it differs, and raises it when that one waits for confirmation", async () => {
    const { subs, listed } = await hourly({}, { hourlyTopic: LOG_TOPIC, pending: TOPIC });
    expect(listed.sort()).toEqual([TOPIC, LOG_TOPIC].sort());
    expect(subs.map((s) => s.subject)).toEqual(["subscription_unconfirmed"]);
  });
});
