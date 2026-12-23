import { AwsError } from "../http.js";
import { jsonClient } from "../json.js";
import { type Page, PageLimitError, ProtocolInputError } from "../protocol.js";
import { bool, int, list, map, num, opt, req, str, struct } from "../shape.js";
import {
  checkPattern,
  checkText,
  checkToken,
  checkWhole,
  clientOptions,
  type ServiceOptions,
  utf8Bytes,
} from "./service.js";

// CloudWatch Logs (JSON 1.1): the ledger reads the Witness makes in the hub (`Ledger`, 3.8 steps 4, 5 and 9), and the
// two writes Defend makes to its own ledger stream. A message is data: it is returned as AWS holds it and never read as
// anything else here.

const TARGET = "Logs_20140328";

// AWS's patterns: a group name, a stream name (no ":" or "*"), a filter name.
const GROUP = /^[.\-_/#A-Za-z0-9]{1,512}$/;
const GROUP_IDENTIFIER =
  /^([.\-_/#A-Za-z0-9]{1,512}|arn:aws(-[a-z]+)*:logs:[a-z0-9-]+:\d{12}:log-group:[.\-_/#A-Za-z0-9]{1,512})$/;
const STREAM = /^[^:*]{1,512}$/;
const FILTER_NAME = /^[^:*]{1,512}$/;
const ACCOUNT = /^\d{12}$/;

// A log event message, whole: a ledger line can be up to 256 KiB, and AWS allows 1 MiB.
const MESSAGE_CHARS = 1_048_576;
// PutLogEvents: AWS's batch limits. Each event counts its message bytes plus 26.
const MAX_BATCH_EVENTS = 10_000;
const MAX_BATCH_BYTES = 1_048_576;
const EVENT_OVERHEAD = 26;
// GetLogEvents and FilterLogEvents answer up to 1 MB of events, which JSON escaping can grow.
const EVENTS_PAGE_BYTES = 8 * 1024 * 1024;

const PolicyText = str({ maxLength: 131_072 });

const LOG_GROUP = struct({
  logGroupName: req(str({ pattern: GROUP })),
  arn: opt(str({ maxLength: 2048 })),
  creationTime: opt(int()),
  retentionInDays: opt(int()),
  metricFilterCount: opt(int()),
  storedBytes: opt(int()),
  kmsKeyId: opt(str({ maxLength: 2048 })),
  dataProtectionStatus: opt(str({ pattern: /^[A-Z_]{1,32}$/ })),
  logGroupClass: opt(str({ pattern: /^[A-Z_]{1,32}$/ })),
});

const LOG_STREAM = struct({
  logStreamName: req(str({ pattern: STREAM })),
  creationTime: opt(int()),
  firstEventTimestamp: opt(int()),
  lastEventTimestamp: opt(int()),
  lastIngestionTime: opt(int()),
  arn: opt(str({ maxLength: 2048 })),
});

const OUTPUT_EVENT = struct({
  timestamp: req(int()),
  message: req(str({ maxLength: MESSAGE_CHARS })),
  ingestionTime: req(int()),
});

const FILTERED_EVENT = struct({
  logStreamName: req(str({ pattern: STREAM })),
  timestamp: req(int()),
  message: req(str({ maxLength: MESSAGE_CHARS })),
  ingestionTime: req(int()),
  eventId: req(str({ maxLength: 512 })),
});

const SUBSCRIPTION_FILTER = struct({
  filterName: req(str({ pattern: FILTER_NAME })),
  logGroupName: req(str({ pattern: GROUP })),
  // An empty pattern matches every event: that is the ledger copy's own filter.
  filterPattern: req(str({ maxLength: 1024 })),
  destinationArn: req(str({ maxLength: 2048 })),
  roleArn: opt(str({ maxLength: 2048 })),
  distribution: opt(str({ pattern: /^(Random|ByLogStream)$/ })),
  applyOnTransformedLogs: opt(bool()),
  creationTime: opt(int()),
});

const METRIC_TRANSFORMATION = struct({
  metricName: req(str({ maxLength: 255 })),
  metricNamespace: req(str({ maxLength: 255 })),
  metricValue: req(str({ maxLength: 100 })),
  defaultValue: opt(num()),
  dimensions: opt(map(str({ maxLength: 255 }), { maxEntries: 3 })),
  unit: opt(str({ maxLength: 64 })),
});

const METRIC_FILTER = struct({
  filterName: req(str({ pattern: FILTER_NAME })),
  logGroupName: req(str({ pattern: GROUP })),
  filterPattern: req(str({ maxLength: 1024 })),
  metricTransformations: req(list(METRIC_TRANSFORMATION, { maxItems: 1 })),
  applyOnTransformedLogs: opt(bool()),
  creationTime: opt(int()),
});

const ACCOUNT_POLICY = struct({
  policyName: req(str({ maxLength: 256 })),
  policyType: req(str({ pattern: /^[A-Z_]{1,64}$/ })),
  policyDocument: opt(PolicyText),
  scope: opt(str({ pattern: /^[A-Z_]{1,32}$/ })),
  selectionCriteria: opt(str({ maxLength: 25_600 })),
  accountId: opt(str({ pattern: ACCOUNT })),
  lastUpdatedTime: opt(int()),
});

export type LogGroup = {
  readonly logGroupName: string;
  readonly arn: string | null;
  readonly creationTime: number | null;
  readonly retentionInDays: number | null;
  readonly metricFilterCount: number | null;
  readonly storedBytes: number | null;
  readonly kmsKeyId: string | null;
  readonly dataProtectionStatus: string | null;
  readonly logGroupClass: string | null;
};

export type LogStream = {
  readonly logStreamName: string;
  readonly creationTime: number | null;
  readonly firstEventTimestamp: number | null;
  readonly lastEventTimestamp: number | null;
  readonly lastIngestionTime: number | null;
  readonly arn: string | null;
};

export interface LogEvent {
  readonly timestamp: number;
  readonly message: string;
  readonly ingestionTime: number;
}

export interface FilteredLogEvent extends LogEvent {
  readonly logStreamName: string;
  readonly eventId: string;
}

export interface SubscriptionFilter {
  readonly filterName: string;
  readonly logGroupName: string;
  readonly filterPattern: string;
  readonly destinationArn: string;
  readonly roleArn: string | null;
  readonly distribution: string | null;
  readonly applyOnTransformedLogs: boolean | null;
  readonly creationTime: number | null;
}

export interface MetricFilter {
  readonly filterName: string;
  readonly logGroupName: string;
  readonly filterPattern: string;
  readonly metricTransformations: readonly {
    readonly metricName: string;
    readonly metricNamespace: string;
    readonly metricValue: string;
    readonly defaultValue: number | null;
    readonly dimensions: Readonly<Record<string, string>> | null;
    readonly unit: string | null;
  }[];
  readonly applyOnTransformedLogs: boolean | null;
  readonly creationTime: number | null;
}

export interface AccountPolicy {
  readonly policyName: string;
  readonly policyType: string;
  readonly policyDocument: string | null;
  readonly scope: string | null;
  readonly selectionCriteria: string | null;
  readonly accountId: string | null;
  readonly lastUpdatedTime: number | null;
}

// A transformer, read for whether it is there and how many processors it holds.
export interface Transformer {
  readonly logGroupIdentifier: string | null;
  readonly processorCount: number;
  readonly creationTime: number | null;
  readonly lastModifiedTime: number | null;
}

export interface DataProtectionPolicy {
  readonly logGroupIdentifier: string | null;
  // Null when the group has no data-protection policy.
  readonly policyDocument: string | null;
  readonly lastUpdatedTime: number | null;
}

export interface GetLogEventsOptions {
  readonly startFromHead?: boolean | undefined;
  readonly startTime?: number | undefined;
  readonly endTime?: number | undefined;
  readonly limit?: number | undefined;
}

export interface LogEventsPage {
  readonly events: readonly LogEvent[];
  readonly nextForwardToken: string | null;
  readonly nextBackwardToken: string | null;
}

export interface StreamBounds {
  readonly maxPages: number;
  readonly maxEvents: number;
}

export interface DescribeLogStreamsOptions {
  readonly orderBy?: "LogStreamName" | "LastEventTime" | undefined;
  readonly descending?: boolean | undefined;
  readonly logStreamNamePrefix?: string | undefined;
  readonly limit?: number | undefined;
}

export interface FilterLogEventsOptions {
  readonly logStreamNames?: readonly string[] | undefined;
  readonly logStreamNamePrefix?: string | undefined;
  readonly startTime?: number | undefined;
  readonly endTime?: number | undefined;
  readonly filterPattern?: string | undefined;
  readonly limit?: number | undefined;
}

export interface DescribeMetricFiltersOptions {
  readonly logGroupName?: string | undefined;
  readonly filterNamePrefix?: string | undefined;
  readonly metricName?: string | undefined;
  readonly metricNamespace?: string | undefined;
}

export interface InputLogEvent {
  readonly timestamp: number;
  readonly message: string;
}

export interface RejectedLogEvents {
  readonly tooNewLogEventStartIndex: number | null;
  readonly tooOldLogEventEndIndex: number | null;
  readonly expiredLogEventEndIndex: number | null;
}

// Every event accepted, or which ones AWS refused. A partial refusal is never success.
export type PutLogEventsResult =
  | { readonly accepted: true }
  | { readonly accepted: false; readonly rejected: RejectedLogEvents };

export interface LogsClient {
  describeLogGroups(prefix: string | null, token: string | null): Promise<Page<LogGroup>>;
  describeLogStreams(group: string, opts: DescribeLogStreamsOptions, token: string | null): Promise<Page<LogStream>>;
  getLogEvents(group: string, stream: string, opts: GetLogEventsOptions, token: string | null): Promise<LogEventsPage>;
  // Every event of a stream from its head, in AWS's order, following the forward token until AWS hands back the token
  // it was given. A loop, or a stream past either bound, is refused whole with the PageLimitError collectPages throws,
  // so a caller handles one kind.
  readStream(group: string, stream: string, bounds: StreamBounds): Promise<LogEvent[]>;
  filterLogEvents(group: string, opts: FilterLogEventsOptions, token: string | null): Promise<Page<FilteredLogEvent>>;
  describeSubscriptionFilters(group: string, token: string | null): Promise<Page<SubscriptionFilter>>;
  describeMetricFilters(opts: DescribeMetricFiltersOptions, token: string | null): Promise<Page<MetricFilter>>;
  getTransformer(group: string): Promise<Transformer>;
  getDataProtectionPolicy(group: string): Promise<DataProtectionPolicy>;
  describeAccountPolicies(policyType: AccountPolicyType, token: string | null): Promise<Page<AccountPolicy>>;
  // True when the stream was made, false when it already existed.
  createLogStream(group: string, stream: string): Promise<boolean>;
  putLogEvents(group: string, stream: string, events: readonly InputLogEvent[]): Promise<PutLogEventsResult>;
}

export type AccountPolicyType =
  | "DATA_PROTECTION_POLICY"
  | "SUBSCRIPTION_FILTER_POLICY"
  | "FIELD_INDEX_POLICY"
  | "TRANSFORMER_POLICY"
  | "METRIC_EXTRACTION_POLICY";
const ACCOUNT_POLICY_TYPES: ReadonlySet<string> = new Set<AccountPolicyType>([
  "DATA_PROTECTION_POLICY",
  "SUBSCRIPTION_FILTER_POLICY",
  "FIELD_INDEX_POLICY",
  "TRANSFORMER_POLICY",
  "METRIC_EXTRACTION_POLICY",
]);

function group(v: string): string {
  return checkPattern(v, GROUP, "log group name");
}

function stream(v: string): string {
  checkText(v, "log stream name", { max: 512 });
  return checkPattern(v, STREAM, "log stream name");
}

function millis(v: number | undefined, what: string): number | undefined {
  return v === undefined ? undefined : checkWhole(v, 0, 8.64e15, what);
}

function limit(v: number | undefined, max: number): number | undefined {
  return v === undefined ? undefined : checkWhole(v, 1, max, "page size");
}

function checkPutEvents(events: readonly InputLogEvent[]): void {
  if (events.length < 1 || events.length > MAX_BATCH_EVENTS) {
    throw new ProtocolInputError("a batch holds 1 to 10,000 events");
  }
  let bytes = 0;
  let last = Number.NEGATIVE_INFINITY;
  for (const e of events) {
    checkWhole(e.timestamp, 0, 8.64e15, "event time");
    // AWS takes a batch only in time order.
    if (e.timestamp < last) throw new ProtocolInputError("events are not in time order");
    last = e.timestamp;
    checkText(e.message, "event message", { max: MESSAGE_CHARS });
    bytes += utf8Bytes(e.message) + EVENT_OVERHEAD;
  }
  if (bytes > MAX_BATCH_BYTES) throw new ProtocolInputError("a batch is over 1 MiB");
  // AWS refuses a batch spanning more than 24 hours.
  const first = events[0]?.timestamp ?? 0;
  if (last - first > 24 * 3600 * 1000) throw new ProtocolInputError("a batch spans more than 24 hours");
}

export function logsClient(opts: ServiceOptions): LogsClient {
  const client = jsonClient({ ...clientOptions("logs", opts), version: "1.1", targetPrefix: TARGET });

  const getLogEvents: LogsClient["getLogEvents"] = async (g, s, o, token) => {
    const r = await client.call(
      "GetLogEvents",
      // In the order the SDK sends them, so the bytes equal its bytes.
      {
        logStreamName: stream(s),
        logGroupName: group(g),
        startTime: millis(o.startTime, "start time"),
        endTime: millis(o.endTime, "end time"),
        nextToken: checkToken(token),
        limit: limit(o.limit, 10_000),
        startFromHead: o.startFromHead,
      },
      struct({
        events: req(list(OUTPUT_EVENT)),
        nextForwardToken: opt(str({ maxLength: 8192 })),
        nextBackwardToken: opt(str({ maxLength: 8192 })),
      }),
      { maxResponseBytes: EVENTS_PAGE_BYTES },
    );
    return {
      events: r.value.events,
      nextForwardToken: r.value.nextForwardToken,
      nextBackwardToken: r.value.nextBackwardToken,
    };
  };

  return {
    async describeLogGroups(prefix, token) {
      const r = await client.call(
        "DescribeLogGroups",
        {
          logGroupNamePrefix: prefix === null ? undefined : group(prefix),
          nextToken: checkToken(token),
        },
        struct({ logGroups: opt(list(LOG_GROUP, { maxItems: 50 })), nextToken: opt(str({ maxLength: 8192 })) }),
      );
      return { items: r.value.logGroups ?? [], next: r.value.nextToken };
    },

    async describeLogStreams(g, o, token) {
      if (o.orderBy !== undefined && o.orderBy !== "LogStreamName" && o.orderBy !== "LastEventTime") {
        throw new ProtocolInputError("order is by LogStreamName or LastEventTime");
      }
      // AWS refuses a name prefix when streams are ordered by time.
      if (o.orderBy === "LastEventTime" && o.logStreamNamePrefix !== undefined) {
        throw new ProtocolInputError("a name prefix cannot be used when ordering by time");
      }
      const r = await client.call(
        "DescribeLogStreams",
        {
          logGroupName: group(g),
          logStreamNamePrefix: o.logStreamNamePrefix === undefined ? undefined : stream(o.logStreamNamePrefix),
          orderBy: o.orderBy,
          descending: o.descending,
          nextToken: checkToken(token),
          limit: limit(o.limit, 50),
        },
        struct({ logStreams: opt(list(LOG_STREAM, { maxItems: 50 })), nextToken: opt(str({ maxLength: 8192 })) }),
      );
      return { items: r.value.logStreams ?? [], next: r.value.nextToken };
    },

    getLogEvents,

    async readStream(g, s, bounds) {
      for (const n of [bounds.maxPages, bounds.maxEvents]) {
        if (!Number.isSafeInteger(n) || n < 1)
          throw new ProtocolInputError("stream bounds must be whole numbers above 0");
      }
      const out: LogEvent[] = [];
      const seen = new Set<string>();
      let token: string | null = null;
      for (let pages = 0; ; pages++) {
        if (pages >= bounds.maxPages) throw new PageLimitError("too_many_pages");
        const page = await getLogEvents(g, s, { startFromHead: true }, token);
        if (out.length + page.events.length > bounds.maxEvents) throw new PageLimitError("too_many_items");
        out.push(...page.events);
        const next = page.nextForwardToken;
        // AWS says it reached the end of the stream by handing back the token it was given.
        if (next === null || next === "" || next === token) return out;
        if (seen.has(next)) throw new PageLimitError("loop");
        seen.add(next);
        token = next;
      }
    },

    async filterLogEvents(g, o, token) {
      const names = o.logStreamNames;
      if (names !== undefined) {
        if (names.length < 1 || names.length > 100) throw new ProtocolInputError("1 to 100 stream names");
        for (const n of names) stream(n);
        if (o.logStreamNamePrefix !== undefined) {
          throw new ProtocolInputError("stream names and a stream name prefix cannot be used together");
        }
      }
      const r = await client.call(
        "FilterLogEvents",
        {
          logGroupName: group(g),
          logStreamNames: names,
          logStreamNamePrefix: o.logStreamNamePrefix === undefined ? undefined : stream(o.logStreamNamePrefix),
          startTime: millis(o.startTime, "start time"),
          endTime: millis(o.endTime, "end time"),
          filterPattern:
            o.filterPattern === undefined
              ? undefined
              : checkText(o.filterPattern, "filter pattern", { min: 0, max: 1024 }),
          nextToken: checkToken(token),
          limit: limit(o.limit, 10_000),
        },
        struct({ events: opt(list(FILTERED_EVENT)), nextToken: opt(str({ maxLength: 8192 })) }),
        { maxResponseBytes: EVENTS_PAGE_BYTES },
      );
      return { items: r.value.events ?? [], next: r.value.nextToken };
    },

    async describeSubscriptionFilters(g, token) {
      const r = await client.call(
        "DescribeSubscriptionFilters",
        { logGroupName: group(g), nextToken: checkToken(token) },
        struct({
          subscriptionFilters: opt(list(SUBSCRIPTION_FILTER, { maxItems: 50 })),
          nextToken: opt(str({ maxLength: 8192 })),
        }),
      );
      return { items: r.value.subscriptionFilters ?? [], next: r.value.nextToken };
    },

    async describeMetricFilters(o, token) {
      if ((o.metricName === undefined) !== (o.metricNamespace === undefined)) {
        throw new ProtocolInputError("a metric name and a metric namespace go together");
      }
      if (o.filterNamePrefix !== undefined && o.logGroupName === undefined) {
        throw new ProtocolInputError("a filter name prefix needs a log group");
      }
      const r = await client.call(
        "DescribeMetricFilters",
        {
          logGroupName: o.logGroupName === undefined ? undefined : group(o.logGroupName),
          filterNamePrefix:
            o.filterNamePrefix === undefined
              ? undefined
              : checkPattern(o.filterNamePrefix, FILTER_NAME, "filter name prefix"),
          nextToken: checkToken(token),
          metricName: o.metricName === undefined ? undefined : checkText(o.metricName, "metric name", { max: 255 }),
          metricNamespace:
            o.metricNamespace === undefined
              ? undefined
              : checkText(o.metricNamespace, "metric namespace", { max: 255 }),
        },
        struct({
          metricFilters: opt(list(METRIC_FILTER, { maxItems: 50 })),
          nextToken: opt(str({ maxLength: 8192 })),
        }),
      );
      return { items: r.value.metricFilters ?? [], next: r.value.nextToken };
    },

    async getTransformer(g) {
      const r = await client.call(
        "GetTransformer",
        { logGroupIdentifier: checkPattern(g, GROUP_IDENTIFIER, "log group") },
        struct({
          logGroupIdentifier: opt(str({ maxLength: 2048 })),
          creationTime: opt(int()),
          lastModifiedTime: opt(int()),
          // Each processor is an object; none of its members is read.
          transformerConfig: opt(list(struct({}), { maxItems: 100 })),
        }),
      );
      return {
        logGroupIdentifier: r.value.logGroupIdentifier,
        processorCount: r.value.transformerConfig?.length ?? 0,
        creationTime: r.value.creationTime,
        lastModifiedTime: r.value.lastModifiedTime,
      };
    },

    async getDataProtectionPolicy(g) {
      const r = await client.call(
        "GetDataProtectionPolicy",
        { logGroupIdentifier: checkPattern(g, GROUP_IDENTIFIER, "log group") },
        struct({
          logGroupIdentifier: opt(str({ maxLength: 2048 })),
          policyDocument: opt(PolicyText),
          lastUpdatedTime: opt(int()),
        }),
      );
      return r.value;
    },

    async describeAccountPolicies(policyType, token) {
      if (!ACCOUNT_POLICY_TYPES.has(policyType)) throw new ProtocolInputError("account policy type is not one AWS has");
      const r = await client.call(
        "DescribeAccountPolicies",
        { policyType, nextToken: checkToken(token) },
        struct({
          accountPolicies: opt(list(ACCOUNT_POLICY, { maxItems: 1000 })),
          nextToken: opt(str({ maxLength: 8192 })),
        }),
      );
      return { items: r.value.accountPolicies ?? [], next: r.value.nextToken };
    },

    async createLogStream(g, s) {
      try {
        await client.call("CreateLogStream", { logGroupName: group(g), logStreamName: stream(s) }, struct({}));
        return true;
      } catch (e) {
        if (e instanceof AwsError && e.code === "ResourceAlreadyExistsException") return false;
        throw e;
      }
    },

    async putLogEvents(g, s, events) {
      checkPutEvents(events);
      const r = await client.call(
        "PutLogEvents",
        {
          logGroupName: group(g),
          logStreamName: stream(s),
          logEvents: events.map((e) => ({ timestamp: e.timestamp, message: e.message })),
        },
        struct({
          nextSequenceToken: opt(str({ maxLength: 8192 })),
          rejectedLogEventsInfo: opt(
            struct({
              tooNewLogEventStartIndex: opt(int()),
              tooOldLogEventEndIndex: opt(int()),
              expiredLogEventEndIndex: opt(int()),
            }),
          ),
          // Present when AWS refused the batch's entity; any member at all is a refusal.
          rejectedEntityInfo: opt(struct({ errorType: opt(str({ maxLength: 128 })) })),
        }),
      );
      const info = r.value.rejectedLogEventsInfo;
      const rejected =
        r.value.rejectedEntityInfo !== null ||
        (info !== null &&
          (info.tooNewLogEventStartIndex !== null ||
            info.tooOldLogEventEndIndex !== null ||
            info.expiredLogEventEndIndex !== null));
      if (!rejected) return { accepted: true };
      return {
        accepted: false,
        rejected: {
          tooNewLogEventStartIndex: info?.tooNewLogEventStartIndex ?? null,
          tooOldLogEventEndIndex: info?.tooOldLogEventEndIndex ?? null,
          expiredLogEventEndIndex: info?.expiredLogEventEndIndex ?? null,
        },
      };
    },
  };
}
