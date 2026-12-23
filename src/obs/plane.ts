import type { ALARM_TOKENS } from "./labels.js";
import { EMF_NAMESPACE } from "./names.js";
import { asPct, COVERAGE_ALARM_PERIOD_S, thresholdValue } from "./thresholds.js";

// The observability plane's AWS objects as the release ships them (.2): the six metric filters on the ledger group,
// the six alarms they feed, and the name of every alarm the health record reads.

// What an alarm's evidence is worth. `aws`: an AWS/* metric.
export const TRUST_CLASSES = ["aws", "lock", "presence", "convenience"] as const;
export type TrustClass = (typeof TRUST_CLASSES)[number];

export type Topic = "pager" | "notice";
export type AlarmToken = (typeof ALARM_TOKENS)[number];

/** The namespace every plane filter publishes into. */
export const OBS_NAMESPACE = "Wardensec";

/** Every namespace the release publishes into: the plane's filters, the embedded metrics and the gate's. */
export const WARDEN_NAMESPACES = Object.freeze([OBS_NAMESPACE, EMF_NAMESPACE, "Wardensec/Gate"] as const);

/** True for a namespace Guard-2's `Wardensec*` pattern covers. */
export function isWardenNamespace(ns: string): boolean {
  return ns.startsWith("Wardensec");
}

// The six metric filters on the ledger group.
export const OBS_FILTERS = Object.freeze([
  {
    id: "ObservedFilter",
    name: "wardensec-observed",
    metric: "WardensecObserved",
    pattern: '{ $.profile = "full" && $.state != "FAILED" && $.obs.v = 1 && $.msg NOT EXISTS }',
    value: "1",
    defaultValue: 0,
    unit: "Count",
  },
  {
    id: "RunIncompleteFilter",
    name: "wardensec-run-incomplete",
    metric: "WardensecRunIncomplete",
    pattern: '{ $.profile = "full" && $.state != "COMPLETE" && $.msg NOT EXISTS }',
    value: "1",
    defaultValue: undefined,
    unit: "Count",
  },
  {
    id: "CoveragePctFilter",
    name: "wardensec-coverage-pct",
    metric: "WardensecCoveragePct",
    pattern: '{ $.profile = "full" && $.obs.coverage_pct >= 0 && $.msg NOT EXISTS }',
    value: "$.obs.coverage_pct",
    defaultValue: undefined,
    unit: "Percent",
  },
  {
    id: "SelfCriticalNewFilter",
    name: "wardensec-self-critical-new",
    metric: "WardensecSelfCriticalNew",
    pattern: "{ $.obs.self_critical_new > 0 && $.msg NOT EXISTS }",
    value: "$.obs.self_critical_new",
    defaultValue: undefined,
    unit: "Count",
  },
  {
    id: "NoticeNewFilter",
    name: "wardensec-notice-new",
    metric: "WardensecNoticeNew",
    pattern: "{ ($.obs.notice_new > 0 || $.obs.log_override IS TRUE) && $.msg NOT EXISTS }",
    value: "1",
    defaultValue: undefined,
    unit: "Count",
  },
  {
    id: "UndeliveredNewFilter",
    name: "wardensec-undelivered-new",
    metric: "WardensecUndeliveredNew",
    pattern: "{ $.obs.undelivered_new > 0 && $.msg NOT EXISTS }",
    value: "$.obs.undelivered_new",
    defaultValue: undefined,
    unit: "Count",
  },
] as const);

/** One query of a metric-math alarm, as the template writes it and DescribeAlarms returns it. */
export interface MathQuery {
  readonly id: string;
  readonly metric?: {
    readonly namespace: string;
    readonly name: string;
    readonly period: number;
    readonly stat: string;
  };
  readonly expression?: string;
  readonly label?: string;
  readonly returnData: boolean;
}

/**
 * An alarm's rule as the release ships it. A single-metric alarm names its metric; the metric-math alarm names its
 * queries.
 */
export interface AlarmShape {
  readonly metric?: {
    readonly namespace: string;
    readonly name: string;
    readonly statistic: string;
    readonly period: number;
  };
  readonly queries?: readonly MathQuery[];
  readonly evaluationPeriods: number | null;
  readonly datapointsToAlarm?: number;
  readonly threshold: number;
  readonly comparison: string;
  readonly treatMissingData: string;
}

export interface ObsAlarm {
  readonly token: AlarmToken;
  readonly id: string;
  readonly name: string;
  readonly topic: Topic;
  readonly trust: TrustClass;
  readonly shape: AlarmShape;
}

const single = (name: string, statistic: string, period: number) => ({
  namespace: OBS_NAMESPACE,
  name,
  statistic,
  period,
});

// The six alarms, with the topic each reaches, its trust class and its rule. A new critical self code and a new
// delivery failure page; the rest are operations notices, read the next working day.
export const OBS_ALARMS: readonly ObsAlarm[] = Object.freeze([
  {
    token: "self_critical_new",
    id: "SelfCriticalNewAlarm",
    name: "wardensec-self-critical-new",
    topic: "pager",
    trust: "presence",
    shape: {
      metric: single("WardensecSelfCriticalNew", "Sum", 3600),
      evaluationPeriods: 1,
      threshold: thresholdValue("alarm.self_critical_new"),
      comparison: "GreaterThanOrEqualToThreshold",
      treatMissingData: "notBreaching",
    },
  },
  // Its trusted path is the `obs.telemetry` check through the Witness's heads.
  {
    token: "obs_block_missing",
    id: "ObsBlockMissingAlarm",
    name: "wardensec-obs-block-missing",
    topic: "notice",
    trust: "convenience",
    shape: {
      queries: [
        {
          id: "ran",
          metric: { namespace: OBS_NAMESPACE, name: "WardensecRan", period: 86400, stat: "Sum" },
          returnData: false,
        },
        {
          id: "observed",
          metric: { namespace: OBS_NAMESPACE, name: "WardensecObserved", period: 86400, stat: "Sum" },
          returnData: false,
        },
        {
          id: "missing",
          expression: "FILL(ran, 0) - FILL(observed, 0)",
          label: "runs without the obs block",
          returnData: true,
        },
      ],
      evaluationPeriods: 1,
      threshold: thresholdValue("alarm.obs_block_missing"),
      comparison: "GreaterThanOrEqualToThreshold",
      treatMissingData: "notBreaching",
    },
  },
  {
    token: "runs_incomplete",
    id: "RunsIncompleteAlarm",
    name: "wardensec-runs-incomplete",
    topic: "notice",
    trust: "presence",
    shape: {
      metric: single("WardensecRunIncomplete", "Sum", 86400),
      evaluationPeriods: 1,
      threshold: thresholdValue("alarm.runs_incomplete"),
      comparison: "GreaterThanOrEqualToThreshold",
      treatMissingData: "notBreaching",
    },
  },
  {
    token: "coverage_low",
    id: "CoverageLowAlarm",
    name: "wardensec-coverage-low",
    topic: "notice",
    trust: "presence",
    shape: {
      metric: single("WardensecCoveragePct", "Minimum", COVERAGE_ALARM_PERIOD_S),
      evaluationPeriods: null,
      datapointsToAlarm: 1,
      threshold: asPct("coverage.reads.fail"),
      comparison: "LessThanThreshold",
      treatMissingData: "notBreaching",
    },
  },
  {
    token: "notice_new",
    id: "NoticeNewAlarm",
    name: "wardensec-notice-new",
    topic: "notice",
    trust: "presence",
    shape: {
      metric: single("WardensecNoticeNew", "Sum", 3600),
      evaluationPeriods: 1,
      threshold: thresholdValue("alarm.notice_new"),
      comparison: "GreaterThanOrEqualToThreshold",
      treatMissingData: "notBreaching",
    },
  },
  {
    token: "undelivered_new",
    id: "UndeliveredNewAlarm",
    name: "wardensec-undelivered-new",
    topic: "pager",
    trust: "presence",
    shape: {
      metric: single("WardensecUndeliveredNew", "Sum", 3600),
      evaluationPeriods: 1,
      threshold: thresholdValue("alarm.undelivered_new"),
      comparison: "GreaterThanOrEqualToThreshold",
      treatMissingData: "notBreaching",
    },
  },
]);

/** The AWS name of each alarm token the health record carries (telemetry `alarms`). */
export function alarmNameOf(token: AlarmToken): string {
  return token === "deadman_full" ? "wardensec-deadman" : `wardensec-${token.replace(/_/g, "-")}`;
}

/** The notice and pager topics' fixed names (wardensec-hub.yaml NoticeTopic, PagerTopic). */
export function topicArn(topic: Topic, partition: string, region: string, account: string): string {
  return `arn:${partition}:sns:${region}:${account}:wardensec-${topic}`;
}
