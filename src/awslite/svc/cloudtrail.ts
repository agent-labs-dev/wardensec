import { jsonClient } from "../json.js";
import { ProtocolInputError } from "../protocol.js";
import { bool, list, opt, req, str, struct, time } from "../shape.js";
import { type CloudTrailLookupClient, cloudTrailLookupClient } from "./cloudtrail-lookup.js";
import { ARN, checkPattern, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

export type { LookupAttributeKey, LookupInput, LookupRead, TrailEvent } from "./cloudtrail-lookup.js";

const TARGET = "CloudTrail_20131101";
const SERVICE = "cloudtrail";

const QUERY_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DELIVERY_URI = /^s3:\/\/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9](\/[A-Za-z0-9!_.*'()/-]{0,1000})?$/;
// CloudTrail Lake takes a statement of up to 10,000 characters.
const MAX_QUERY = 10_000;
const QUERY_STATUSES = ["QUEUED", "RUNNING", "FINISHED", "FAILED", "CANCELLED", "TIMED_OUT"] as const;
const DELIVERY_STATUSES = [
  "SUCCESS",
  "FAILED",
  "FAILED_SIGNING_FILE",
  "PENDING",
  "RESOURCE_NOT_FOUND",
  "ACCESS_DENIED",
  "ACCESS_DENIED_SIGNING_FILE",
  "CANCELLED",
  "UNKNOWN",
] as const;

export interface LakeQuery {
  readonly queryId: string;
  /** The statement AWS reports running, exactly as it reports it. */
  readonly queryString: string;
  readonly status: (typeof QUERY_STATUSES)[number];
  readonly deliveryS3Uri: string | null;
  readonly deliveryStatus: (typeof DELIVERY_STATUSES)[number] | null;
  readonly errorMessage: string | null;
}

const TRAIL_NAME =
  /^([A-Za-z0-9][A-Za-z0-9._-]{1,126}[A-Za-z0-9]|arn:aws(-[a-z]+)*:cloudtrail:[a-z0-9-]+:\d{12}:trail\/[A-Za-z0-9._-]{3,128})$/;

export interface TrailStatus {
  readonly isLogging: boolean;
  readonly latestDeliveryTime: Date | null;
  readonly latestDeliveryError: string | null;
  readonly startLoggingTime: Date | null;
  readonly stopLoggingTime: Date | null;
  readonly latestCloudWatchLogsDeliveryTime: Date | null;
  readonly latestCloudWatchLogsDeliveryError: string | null;
  readonly latestDigestDeliveryTime: Date | null;
  readonly latestDigestDeliveryError: string | null;
}

export interface EventSelectors {
  readonly trailArn: string | null;
  readonly eventSelectors: readonly {
    readonly readWriteType: string | null;
    readonly includeManagementEvents: boolean | null;
    readonly dataResources: readonly { readonly type: string | null; readonly values: readonly string[] }[];
    readonly excludeManagementEventSources: readonly string[];
  }[];
  readonly advancedEventSelectors: readonly {
    readonly name: string | null;
    readonly fieldSelectors: readonly {
      readonly field: string;
      readonly equals: readonly string[];
      readonly startsWith: readonly string[];
      readonly endsWith: readonly string[];
      readonly notEquals: readonly string[];
      readonly notStartsWith: readonly string[];
      readonly notEndsWith: readonly string[];
    }[];
  }[];
}

export interface Trail {
  readonly name: string;
  readonly trailArn: string;
  readonly homeRegion: string;
  readonly isMultiRegionTrail: boolean;
  readonly isOrganizationTrail: boolean;
  readonly includeGlobalServiceEvents: boolean | null;
  readonly logFileValidationEnabled: boolean | null;
  readonly s3BucketName: string | null;
  readonly s3KeyPrefix: string | null;
  readonly cloudWatchLogsRoleArn: string | null;
  readonly snsTopicName: string | null;
  readonly snsTopicArn: string | null;
  readonly cloudWatchLogsLogGroupArn: string | null;
  readonly kmsKeyId: string | null;
  readonly hasCustomEventSelectors: boolean | null;
  readonly hasInsightSelectors: boolean | null;
}

export interface CloudTrailClient extends CloudTrailLookupClient {
  getTrailStatus(trail: string): Promise<TrailStatus>;
  getEventSelectors(trail: string): Promise<EventSelectors>;
  describeTrails(trails: readonly string[] | null, includeShadowTrails: boolean): Promise<readonly Trail[]>;
  /** Starts a Lake query whose results CloudTrail saves, with its sign file, under `deliveryS3Uri`. */
  startQuery(queryStatement: string, deliveryS3Uri: string): Promise<string>;
  describeQuery(queryId: string): Promise<LakeQuery>;
}

const Short = str({ maxLength: 2048 });
const QUERY_ANSWER = struct({
  QueryId: req(str({ pattern: QUERY_ID })),
  QueryString: opt(str({ maxLength: MAX_QUERY })),
  QueryStatus: opt(str({ pattern: /^[A-Z_]{1,32}$/ })),
  DeliveryS3Uri: opt(str({ maxLength: 1100 })),
  DeliveryStatus: opt(str({ pattern: /^[A-Z_]{1,32}$/ })),
  ErrorMessage: opt(str({ maxLength: 1000 })),
});
const Strings = list(str({ maxLength: 2048 }), { maxItems: 1000 });

const STATUS = struct({
  IsLogging: req(bool()),
  LatestDeliveryError: opt(Short),
  LatestDeliveryTime: opt(time()),
  StartLoggingTime: opt(time()),
  StopLoggingTime: opt(time()),
  LatestCloudWatchLogsDeliveryError: opt(Short),
  LatestCloudWatchLogsDeliveryTime: opt(time()),
  LatestDigestDeliveryTime: opt(time()),
  LatestDigestDeliveryError: opt(Short),
});

const SELECTORS = struct({
  TrailARN: opt(Short),
  EventSelectors: opt(
    list(
      struct({
        ReadWriteType: opt(str({ pattern: /^(ReadOnly|WriteOnly|All)$/ })),
        IncludeManagementEvents: opt(bool()),
        DataResources: opt(list(struct({ Type: opt(Short), Values: opt(Strings) }), { maxItems: 250 })),
        ExcludeManagementEventSources: opt(Strings),
      }),
      { maxItems: 5 },
    ),
  ),
  AdvancedEventSelectors: opt(
    list(
      struct({
        Name: opt(Short),
        FieldSelectors: req(
          list(
            struct({
              Field: req(Short),
              Equals: opt(Strings),
              StartsWith: opt(Strings),
              EndsWith: opt(Strings),
              NotEquals: opt(Strings),
              NotStartsWith: opt(Strings),
              NotEndsWith: opt(Strings),
            }),
            { maxItems: 100 },
          ),
        ),
      }),
      { maxItems: 500 },
    ),
  ),
});

const TRAILS = struct({
  trailList: opt(
    list(
      struct({
        Name: req(Short),
        TrailARN: req(str({ pattern: ARN })),
        HomeRegion: req(str({ pattern: /^[a-z]{2}(-[a-z0-9]+){1,3}-\d{1,2}$/ })),
        IsMultiRegionTrail: req(bool()),
        IsOrganizationTrail: req(bool()),
        IncludeGlobalServiceEvents: opt(bool()),
        LogFileValidationEnabled: opt(bool()),
        S3BucketName: opt(Short),
        S3KeyPrefix: opt(Short),
        CloudWatchLogsRoleArn: opt(Short),
        SnsTopicName: opt(Short),
        SnsTopicARN: opt(Short),
        CloudWatchLogsLogGroupArn: opt(Short),
        KmsKeyId: opt(Short),
        HasCustomEventSelectors: opt(bool()),
        HasInsightSelectors: opt(bool()),
      }),
      { maxItems: 1000 },
    ),
  ),
});

function trailName(v: string): string {
  return checkPattern(v, TRAIL_NAME, "trail name");
}

export function cloudTrailClient(opts: ServiceOptions): CloudTrailClient {
  const client = jsonClient({ ...clientOptions("cloudtrail", opts), version: "1.1", targetPrefix: TARGET });

  return {
    ...cloudTrailLookupClient(opts),

    async getTrailStatus(trail) {
      const r = await client.call("GetTrailStatus", { Name: trailName(trail) }, STATUS);
      const v = r.value;
      return {
        isLogging: v.IsLogging,
        latestDeliveryTime: v.LatestDeliveryTime,
        latestDeliveryError: v.LatestDeliveryError,
        startLoggingTime: v.StartLoggingTime,
        stopLoggingTime: v.StopLoggingTime,
        latestCloudWatchLogsDeliveryTime: v.LatestCloudWatchLogsDeliveryTime,
        latestCloudWatchLogsDeliveryError: v.LatestCloudWatchLogsDeliveryError,
        latestDigestDeliveryTime: v.LatestDigestDeliveryTime,
        latestDigestDeliveryError: v.LatestDigestDeliveryError,
      };
    },

    async getEventSelectors(trail) {
      const r = await client.call("GetEventSelectors", { TrailName: trailName(trail) }, SELECTORS);
      const v = r.value;
      return {
        trailArn: v.TrailARN,
        eventSelectors: (v.EventSelectors ?? []).map((s) => ({
          readWriteType: s.ReadWriteType,
          includeManagementEvents: s.IncludeManagementEvents,
          dataResources: (s.DataResources ?? []).map((d) => ({ type: d.Type, values: d.Values ?? [] })),
          excludeManagementEventSources: s.ExcludeManagementEventSources ?? [],
        })),
        advancedEventSelectors: (v.AdvancedEventSelectors ?? []).map((a) => ({
          name: a.Name,
          fieldSelectors: a.FieldSelectors.map((f) => ({
            field: f.Field,
            equals: f.Equals ?? [],
            startsWith: f.StartsWith ?? [],
            endsWith: f.EndsWith ?? [],
            notEquals: f.NotEquals ?? [],
            notStartsWith: f.NotStartsWith ?? [],
            notEndsWith: f.NotEndsWith ?? [],
          })),
        })),
      };
    },

    async startQuery(queryStatement, deliveryS3Uri) {
      if (typeof queryStatement !== "string" || queryStatement.length === 0 || queryStatement.length > MAX_QUERY) {
        throw new ProtocolInputError("a Lake query statement is 1 to 10000 characters");
      }
      const uri = checkPattern(deliveryS3Uri, DELIVERY_URI, "delivery location");
      const r = await client.call(
        "StartQuery",
        { QueryStatement: queryStatement, DeliveryS3Uri: uri },
        struct({ QueryId: opt(str({ pattern: QUERY_ID })) }),
      );
      if (r.value.QueryId === null) throw malformedAnswer(SERVICE, "StartQuery", r);
      return r.value.QueryId;
    },

    async describeQuery(queryId) {
      const id = checkPattern(queryId, QUERY_ID, "query id");
      const r = await client.call("DescribeQuery", { QueryId: id }, QUERY_ANSWER);
      const v = r.value;
      const status = QUERY_STATUSES.find((x) => x === v.QueryStatus);
      const delivery = v.DeliveryStatus === null ? null : DELIVERY_STATUSES.find((x) => x === v.DeliveryStatus);
      // The answer must name the query asked about, with a status this client knows.
      if (v.QueryId !== id || status === undefined || delivery === undefined || v.QueryString === null) {
        throw malformedAnswer(SERVICE, "DescribeQuery", r);
      }
      return {
        queryId: v.QueryId,
        queryString: v.QueryString,
        status,
        deliveryS3Uri: v.DeliveryS3Uri,
        deliveryStatus: delivery,
        errorMessage: v.ErrorMessage,
      };
    },

    async describeTrails(trails, includeShadowTrails) {
      if (trails !== null) {
        if (trails.length > 1000) throw new ProtocolInputError("too many trail names");
        for (const t of trails) trailName(t);
      }
      const r = await client.call(
        "DescribeTrails",
        { trailNameList: trails === null ? undefined : [...trails], includeShadowTrails },
        TRAILS,
      );
      return (r.value.trailList ?? []).map((t) => ({
        name: t.Name,
        trailArn: t.TrailARN,
        homeRegion: t.HomeRegion,
        isMultiRegionTrail: t.IsMultiRegionTrail,
        isOrganizationTrail: t.IsOrganizationTrail,
        includeGlobalServiceEvents: t.IncludeGlobalServiceEvents,
        logFileValidationEnabled: t.LogFileValidationEnabled,
        s3BucketName: t.S3BucketName,
        s3KeyPrefix: t.S3KeyPrefix,
        cloudWatchLogsRoleArn: t.CloudWatchLogsRoleArn,
        snsTopicName: t.SnsTopicName,
        snsTopicArn: t.SnsTopicARN,
        cloudWatchLogsLogGroupArn: t.CloudWatchLogsLogGroupArn,
        kmsKeyId: t.KmsKeyId,
        hasCustomEventSelectors: t.HasCustomEventSelectors,
        hasInsightSelectors: t.HasInsightSelectors,
      }));
    },
  };
}
