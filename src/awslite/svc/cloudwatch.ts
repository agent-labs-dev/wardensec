import { type JsonObjectInput, jsonClient } from "../json.js";
import { type Page, ProtocolInputError } from "../protocol.js";
import { bool, int, list, num, opt, req, str, struct, time } from "../shape.js";
import {
  ARN,
  checkDate,
  checkPattern,
  checkText,
  checkToken,
  checkWhole,
  clientOptions,
  malformedAnswer,
  type ServiceOptions,
} from "./service.js";

// CloudWatch (JSON 1.0, query-compatible): the two reads of the reader role's `Plane` statement: DescribeAlarms, for
// the audit alarms' configuration and state, and GetMetricData, for the audit metrics and the audit group's `AWS/Logs
// IncomingLogEvents`.

const TARGET = "GraniteServiceVersion20100801";
const SERVICE = "monitoring";

const ALARM_NAME = /^\P{Cc}{1,255}$/u;
const NAMESPACE = /^(?!:)\P{Cc}{1,255}$/u;
const METRIC_NAME = /^\P{Cc}{1,255}$/u;
const QUERY_ID = /^[a-z][A-Za-z0-9_]{0,254}$/;
const STAT = /^[A-Za-z0-9.:()%-]{1,100}$/;
const WORD = /^[A-Za-z_]{1,64}$/;
const STATE = /^(OK|ALARM|INSUFFICIENT_DATA)$/;
const ACCOUNT = /^\d{12}$/;
const MAX_QUERIES = 500;
const METRIC_DATA_BYTES = 16 * 1024 * 1024;

export type AlarmState = "OK" | "ALARM" | "INSUFFICIENT_DATA";

export interface Dimension {
  readonly name: string;
  readonly value: string;
}

export interface MetricStat {
  readonly namespace: string;
  readonly metricName: string;
  readonly dimensions: readonly Dimension[];
  readonly period: number;
  readonly stat: string;
}

// One query of GetMetricData, or one member of a metric-math alarm: a metric, or an expression over others.
export interface MetricQuery {
  readonly id: string;
  readonly metricStat?: MetricStat | undefined;
  readonly expression?: string | undefined;
  readonly label?: string | undefined;
  readonly returnData?: boolean | undefined;
  readonly period?: number | undefined;
  readonly accountId?: string | undefined;
}

interface AlarmCommon {
  readonly alarmName: string;
  readonly alarmArn: string;
  readonly actionsEnabled: boolean;
  readonly alarmActions: readonly string[];
  readonly okActions: readonly string[];
  readonly insufficientDataActions: readonly string[];
  readonly stateValue: AlarmState;
  readonly stateUpdatedTimestamp: Date | null;
  readonly configurationUpdatedTimestamp: Date | null;
}

export interface MetricAlarm extends AlarmCommon {
  readonly kind: "metric";
  readonly namespace: string | null;
  readonly metricName: string | null;
  readonly statistic: string | null;
  readonly extendedStatistic: string | null;
  readonly dimensions: readonly Dimension[];
  readonly period: number | null;
  readonly evaluationPeriods: number;
  readonly datapointsToAlarm: number | null;
  readonly threshold: number | null;
  readonly comparisonOperator: string;
  readonly treatMissingData: string | null;
  readonly metrics: readonly MetricQuery[];
}

export interface CompositeAlarm extends AlarmCommon {
  readonly kind: "composite";
  readonly alarmRule: string;
}

export type Alarm = MetricAlarm | CompositeAlarm;

export interface MetricSeries {
  readonly id: string;
  readonly label: string | null;
  readonly statusCode: "Complete" | "InternalError" | "PartialData" | "Forbidden";
  readonly timestamps: readonly Date[];
  readonly values: readonly number[];
}

export interface DescribeAlarmsInput {
  // At most 100 names, or a prefix; not both. Neither lists every alarm.
  readonly alarmNames?: readonly string[] | undefined;
  readonly alarmNamePrefix?: string | undefined;
  readonly stateValue?: AlarmState | undefined;
}

export interface CloudWatchClient {
  describeAlarms(input: DescribeAlarmsInput, token: string | null): Promise<Page<Alarm>>;
  getMetricData(
    queries: readonly MetricQuery[],
    startTime: Date,
    endTime: Date,
    token: string | null,
  ): Promise<Page<MetricSeries>>;
}

// ---------------------------------------------------------------------------------------------------------------

const Arn = str({ pattern: ARN });
const Actions = opt(list(Arn, { maxItems: 5 }));
const DIMENSION = struct({ Name: req(str({ maxLength: 255 })), Value: req(str({ maxLength: 1024 })) });
const METRIC_STAT = struct({
  Metric: req(
    struct({
      Namespace: opt(str({ maxLength: 255 })),
      MetricName: opt(str({ maxLength: 255 })),
      Dimensions: opt(list(DIMENSION, { maxItems: 30 })),
    }),
  ),
  Period: req(int()),
  Stat: req(str({ pattern: STAT })),
});
const QUERY = struct({
  Id: req(str({ pattern: QUERY_ID })),
  MetricStat: opt(METRIC_STAT),
  Expression: opt(str({ maxLength: 2048 })),
  Label: opt(str({ maxLength: 2048 })),
  ReturnData: opt(bool()),
  Period: opt(int()),
  AccountId: opt(str({ pattern: ACCOUNT })),
});

const COMMON = {
  AlarmName: req(str({ pattern: ALARM_NAME })),
  AlarmArn: req(Arn),
  ActionsEnabled: opt(bool()),
  AlarmActions: Actions,
  OKActions: Actions,
  InsufficientDataActions: Actions,
  StateValue: req(str({ pattern: STATE })),
  StateUpdatedTimestamp: opt(time()),
  AlarmConfigurationUpdatedTimestamp: opt(time()),
};

const METRIC_ALARM = struct({
  ...COMMON,
  Namespace: opt(str({ maxLength: 255 })),
  MetricName: opt(str({ maxLength: 255 })),
  Statistic: opt(str({ pattern: WORD })),
  ExtendedStatistic: opt(str({ pattern: STAT })),
  Dimensions: opt(list(DIMENSION, { maxItems: 30 })),
  Period: opt(int()),
  EvaluationPeriods: req(int()),
  DatapointsToAlarm: opt(int()),
  Threshold: opt(num()),
  ComparisonOperator: req(str({ pattern: WORD })),
  TreatMissingData: opt(str({ maxLength: 255 })),
  Metrics: opt(list(QUERY, { maxItems: 20 })),
});

const COMPOSITE_ALARM = struct({ ...COMMON, AlarmRule: req(str({ maxLength: 10_240 })) });

type DimensionValue = { readonly Name: string; readonly Value: string };
const dimensionsOf = (d: readonly DimensionValue[] | null): Dimension[] =>
  (d ?? []).map((x) => ({ name: x.Name, value: x.Value }));

type QueryValue = {
  readonly Id: string;
  readonly MetricStat: {
    readonly Metric: {
      readonly Namespace: string | null;
      readonly MetricName: string | null;
      readonly Dimensions: readonly DimensionValue[] | null;
    };
    readonly Period: number;
    readonly Stat: string;
  } | null;
  readonly Expression: string | null;
  readonly Label: string | null;
  readonly ReturnData: boolean | null;
  readonly Period: number | null;
  readonly AccountId: string | null;
};
function queryOf(q: QueryValue): MetricQuery {
  const m = q.MetricStat;
  return {
    id: q.Id,
    metricStat:
      m === null
        ? undefined
        : {
            namespace: m.Metric.Namespace ?? "",
            metricName: m.Metric.MetricName ?? "",
            dimensions: dimensionsOf(m.Metric.Dimensions),
            period: m.Period,
            stat: m.Stat,
          },
    expression: q.Expression ?? undefined,
    label: q.Label ?? undefined,
    returnData: q.ReturnData ?? undefined,
    period: q.Period ?? undefined,
    accountId: q.AccountId ?? undefined,
  };
}

type CommonValue = {
  readonly AlarmName: string;
  readonly AlarmArn: string;
  readonly ActionsEnabled: boolean | null;
  readonly AlarmActions: readonly string[] | null;
  readonly OKActions: readonly string[] | null;
  readonly InsufficientDataActions: readonly string[] | null;
  readonly StateValue: string;
  readonly StateUpdatedTimestamp: Date | null;
  readonly AlarmConfigurationUpdatedTimestamp: Date | null;
};
function commonOf(a: CommonValue): AlarmCommon {
  return {
    alarmName: a.AlarmName,
    alarmArn: a.AlarmArn,
    // AWS's default for an alarm is actions enabled.
    actionsEnabled: a.ActionsEnabled ?? true,
    alarmActions: [...(a.AlarmActions ?? [])],
    okActions: [...(a.OKActions ?? [])],
    insufficientDataActions: [...(a.InsufficientDataActions ?? [])],
    stateValue: a.StateValue as AlarmState,
    stateUpdatedTimestamp: a.StateUpdatedTimestamp,
    configurationUpdatedTimestamp: a.AlarmConfigurationUpdatedTimestamp,
  };
}

// ---------------------------------------------------------------------------------------------------------------
//
// Input checks.

function dimensionsIn(d: readonly Dimension[]): JsonObjectInput[] {
  if (!Array.isArray(d) || d.length > 30) throw new ProtocolInputError("dimensions are not a list of at most 30");
  return d.map((x) => ({
    Name: checkText(x.name, "dimension name", { max: 255 }),
    Value: checkText(x.value, "dimension value", { max: 1024 }),
  }));
}

function queryIn(q: MetricQuery): JsonObjectInput {
  const hasStat = q.metricStat !== undefined;
  const hasExpression = q.expression !== undefined;
  if (hasStat === hasExpression) throw new ProtocolInputError("a metric query needs a metric or an expression");
  const m = q.metricStat;
  return {
    Id: checkPattern(q.id, QUERY_ID, "query id"),
    MetricStat:
      m === undefined
        ? undefined
        : {
            Metric: {
              Namespace: checkPattern(m.namespace, NAMESPACE, "namespace"),
              MetricName: checkPattern(m.metricName, METRIC_NAME, "metric name"),
              Dimensions: dimensionsIn(m.dimensions),
            },
            Period: checkWhole(m.period, 1, 86_400 * 7, "period"),
            Stat: checkPattern(m.stat, STAT, "statistic"),
          },
    Expression: q.expression === undefined ? undefined : checkText(q.expression, "expression", { max: 2048 }),
    Label: q.label === undefined ? undefined : checkText(q.label, "label", { max: 2048 }),
    ReturnData: q.returnData,
    Period: q.period === undefined ? undefined : checkWhole(q.period, 1, 86_400 * 7, "period"),
    AccountId: q.accountId === undefined ? undefined : checkPattern(q.accountId, ACCOUNT, "account id"),
  };
}

export function cloudWatchClient(opts: ServiceOptions): CloudWatchClient {
  const client = jsonClient({
    ...clientOptions("monitoring", opts),
    version: "1.0",
    targetPrefix: TARGET,
    queryCompatible: true,
  });

  return {
    async describeAlarms(input, token) {
      if (input.alarmNames !== undefined && input.alarmNamePrefix !== undefined) {
        throw new ProtocolInputError("alarm names and a prefix cannot both be given");
      }
      const names = input.alarmNames;
      if (names !== undefined && (!Array.isArray(names) || names.length < 1 || names.length > 100)) {
        throw new ProtocolInputError("alarm names are 1 to 100");
      }
      if (input.stateValue !== undefined && !STATE.test(input.stateValue)) {
        throw new ProtocolInputError("alarm state is OK, ALARM or INSUFFICIENT_DATA");
      }
      const r = await client.call(
        "DescribeAlarms",
        {
          AlarmNames: names?.map((n) => checkPattern(n, ALARM_NAME, "alarm name")),
          AlarmNamePrefix:
            input.alarmNamePrefix === undefined ? undefined : checkPattern(input.alarmNamePrefix, ALARM_NAME, "prefix"),
          AlarmTypes: ["CompositeAlarm", "MetricAlarm"],
          StateValue: input.stateValue,
          NextToken: checkToken(token, 4096),
        },
        struct({
          CompositeAlarms: opt(list(COMPOSITE_ALARM, { maxItems: 100 })),
          MetricAlarms: opt(list(METRIC_ALARM, { maxItems: 100 })),
          NextToken: opt(str({ maxLength: 4096 })),
        }),
        { maxResponseBytes: 4 * 1024 * 1024 },
      );
      const metric: Alarm[] = (r.value.MetricAlarms ?? []).map((a) => ({
        ...commonOf(a),
        kind: "metric",
        namespace: a.Namespace,
        metricName: a.MetricName,
        statistic: a.Statistic,
        extendedStatistic: a.ExtendedStatistic,
        dimensions: dimensionsOf(a.Dimensions),
        period: a.Period,
        evaluationPeriods: a.EvaluationPeriods,
        datapointsToAlarm: a.DatapointsToAlarm,
        threshold: a.Threshold,
        comparisonOperator: a.ComparisonOperator,
        treatMissingData: a.TreatMissingData,
        metrics: (a.Metrics ?? []).map(queryOf),
      }));
      const composite: Alarm[] = (r.value.CompositeAlarms ?? []).map((a) => ({
        ...commonOf(a),
        kind: "composite",
        alarmRule: a.AlarmRule,
      }));
      return { items: [...metric, ...composite], next: r.value.NextToken };
    },

    async getMetricData(queries, startTime, endTime, token) {
      if (!Array.isArray(queries) || queries.length < 1 || queries.length > MAX_QUERIES) {
        throw new ProtocolInputError("metric queries are 1 to 500");
      }
      const ids = new Set<string>();
      const sent = queries.map((q) => {
        const one = queryIn(q);
        if (ids.has(q.id)) throw new ProtocolInputError("two metric queries share an id");
        ids.add(q.id);
        return one;
      });
      checkDate(startTime, "start time");
      checkDate(endTime, "end time");
      if (endTime.getTime() <= startTime.getTime()) throw new ProtocolInputError("the end time is not after the start");
      const r = await client.call(
        "GetMetricData",
        { MetricDataQueries: sent, StartTime: startTime, EndTime: endTime, NextToken: checkToken(token, 4096) },
        struct({
          MetricDataResults: opt(
            list(
              struct({
                Id: req(str({ pattern: QUERY_ID })),
                Label: opt(str({ maxLength: 2048 })),
                Timestamps: opt(list(time(), { maxItems: 100_800 })),
                Values: opt(list(num(), { maxItems: 100_800 })),
                StatusCode: req(str({ pattern: /^(Complete|InternalError|PartialData|Forbidden)$/ })),
              }),
              { maxItems: MAX_QUERIES },
            ),
          ),
          NextToken: opt(str({ maxLength: 4096 })),
        }),
        { maxResponseBytes: METRIC_DATA_BYTES },
      );
      const items = (r.value.MetricDataResults ?? []).map((m) => {
        const timestamps = m.Timestamps ?? [];
        const values = m.Values ?? [];
        // A series is points: a time with its value. One without the other is not a shorter series.
        if (timestamps.length !== values.length || !ids.has(m.Id)) {
          throw malformedAnswer(SERVICE, "GetMetricData", r);
        }
        return {
          id: m.Id,
          label: m.Label,
          statusCode: m.StatusCode as MetricSeries["statusCode"],
          timestamps: [...timestamps],
          values: [...values],
        };
      });
      return { items, next: r.value.NextToken };
    },
  };
}
