import {
  type ConfigServiceClient,
  DescribeConfigurationRecorderStatusCommand,
  DescribeConfigurationRecordersCommand,
  DescribeDeliveryChannelsCommand,
} from "@aws-sdk/client-config-service";
import { z } from "zod";
import type { AccountId, Region } from "../../model/primitives.js";
import { ReceiptBuilder } from "../receipt.js";
import { absorbSingle, callOnce, rawPage } from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// config collector (collectors table, per region): DescribeConfigurationRecorders, DescribeConfigurationRecorderStatus
// and DescribeDeliveryChannels, the three reads that say whether AWS Config is recording and where it delivers. What
// leaves the collector is a projection, never the SDK answer.

export const CONFIG_APIS = {
  recorders: "config:DescribeConfigurationRecorders",
  status: "config:DescribeConfigurationRecorderStatus",
  delivery: "config:DescribeDeliveryChannels",
} as const;

// The three reads, over the SDK's own answers; the run's factory builds them from its client.
export interface ConfigReads {
  recorders(): Promise<unknown>;
  status(): Promise<unknown>;
  delivery(): Promise<unknown>;
}

export interface ConfigClientFactory {
  // null: this build or route has no Config client; the scope is not read and leaves no receipt.
  config(account: AccountId, region: Region): ConfigReads | null;
}

export interface ConfigDeps {
  clients: ConfigClientFactory;
}

export function configReadsFrom(client: ConfigServiceClient): ConfigReads {
  return {
    recorders: () => client.send(new DescribeConfigurationRecordersCommand({})),
    status: () => client.send(new DescribeConfigurationRecorderStatusCommand({})),
    delivery: () => client.send(new DescribeDeliveryChannelsCommand({})),
  };
}

export interface ConfigCounts {
  recorders: number;
  statuses: number;
  channels: number;
}

export interface ConfigResult extends CollectorResult {
  counts: ConfigCounts;
}

const date = z.union([z.date(), z.string()]);
const opt = z.string().optional();
const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);

const Recorders = loose({
  ConfigurationRecorders: z
    .array(
      loose({
        name: opt,
        roleARN: opt,
        recordingGroup: loose({
          allSupported: z.boolean().optional(),
          includeGlobalResourceTypes: z.boolean().optional(),
          resourceTypes: z.array(z.string()).optional(),
          exclusionByResourceTypes: loose({ resourceTypes: z.array(z.string()).optional() }).optional(),
          recordingStrategy: loose({ useOnly: opt }).optional(),
        }).optional(),
        recordingMode: loose({ recordingFrequency: opt }).optional(),
      }),
    )
    .optional(),
});
type Recorders = z.infer<typeof Recorders>;

const Statuses = loose({
  ConfigurationRecordersStatus: z
    .array(
      loose({
        name: opt,
        recording: z.boolean().optional(),
        lastStatus: opt,
        lastErrorCode: opt,
        lastStartTime: date.optional(),
        lastStopTime: date.optional(),
        lastStatusChangeTime: date.optional(),
      }),
    )
    .optional(),
});
type Statuses = z.infer<typeof Statuses>;

const Channels = loose({
  DeliveryChannels: z
    .array(
      loose({
        name: opt,
        s3BucketName: opt,
        s3KmsKeyArn: opt,
        snsTopicARN: opt,
        configSnapshotDeliveryProperties: loose({ deliveryFrequency: opt }).optional(),
      }),
    )
    .optional(),
});
type Channels = z.infer<typeof Channels>;

const GLOBAL_IAM_TYPES: ReadonlySet<string> = new Set([
  "AWS::IAM::User",
  "AWS::IAM::Group",
  "AWS::IAM::Role",
  "AWS::IAM::Policy",
]);

const defined = <T extends Record<string, unknown>>(o: T): Partial<T> =>
  Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>;

function recordersBody(o: Recorders): Record<string, unknown> {
  return {
    ConfigurationRecorders: (o.ConfigurationRecorders ?? []).map((r) =>
      defined({
        name: r.name,
        roleARN: r.roleARN,
        recordingGroup:
          r.recordingGroup === undefined
            ? undefined
            : defined({
                allSupported: r.recordingGroup.allSupported,
                includeGlobalResourceTypes: r.recordingGroup.includeGlobalResourceTypes,
                // Counts, not names: which types are recorded is not a fact any rule keys on.
                resourceTypesCount: r.recordingGroup.resourceTypes?.length ?? 0,
                exclusionsCount: r.recordingGroup.exclusionByResourceTypes?.resourceTypes?.length ?? 0,
                // The exclusions other than the four global IAM types, which AWS advises recording in one region only.
                exclusionsOtherCount: (r.recordingGroup.exclusionByResourceTypes?.resourceTypes ?? []).filter(
                  (t) => !GLOBAL_IAM_TYPES.has(t),
                ).length,
                strategy: r.recordingGroup.recordingStrategy?.useOnly,
              }),
        recordingFrequency: r.recordingMode?.recordingFrequency,
      }),
    ),
  };
}

function statusBody(o: Statuses): Record<string, unknown> {
  return {
    ConfigurationRecordersStatus: (o.ConfigurationRecordersStatus ?? []).map((s) =>
      // lastErrorMessage is free text and is dropped here, at the boundary.
      defined({
        name: s.name,
        recording: s.recording,
        lastStatus: s.lastStatus,
        lastErrorCode: s.lastErrorCode,
        lastStartTime: s.lastStartTime,
        lastStopTime: s.lastStopTime,
        lastStatusChangeTime: s.lastStatusChangeTime,
      }),
    ),
  };
}

function channelsBody(o: Channels): Record<string, unknown> {
  return {
    DeliveryChannels: (o.DeliveryChannels ?? []).map((c) =>
      // s3KeyPrefix is dropped: a prefix is a name nothing keys on.
      defined({
        name: c.name,
        s3BucketName: c.s3BucketName,
        s3KmsKeyArn: c.s3KmsKeyArn,
        snsTopicARN: c.snsTopicARN,
        deliveryFrequency: c.configSnapshotDeliveryProperties?.deliveryFrequency,
      }),
    ),
  };
}

export async function collectConfig(ctx: ScopeContext, deps: ConfigDeps, sink: PageSink): Promise<ConfigResult> {
  if (ctx.region === "global") throw new RangeError("config collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const reads = deps.clients.config(ctx.account, region);
  if (reads === null) throw new RangeError("config collector was given no client for this scope");
  const receipt = new ReceiptBuilder("config", { account: ctx.account, region }, ctx.clock);
  const bucket = `config/${ctx.account}/${region}`;
  const counts: ConfigCounts = { recorders: 0, statuses: 0, channels: 0 };

  const read = async <O extends object>(
    api: (typeof CONFIG_APIS)[keyof typeof CONFIG_APIS],
    schema: z.ZodType<O>,
    send: () => Promise<unknown>,
    body: (o: O) => Record<string, unknown>,
    items: (o: O) => number,
    primary: boolean,
    count: (n: number) => void,
  ): Promise<boolean> => {
    const r = await callOnce<O>(ctx, receipt, {
      api,
      bucket,
      request: {},
      send: async () => schema.parse(await send()),
      body,
      items,
    });
    if (r.ok) {
      count(r.env.items);
      await sink(rawPage("config", ctx, { api, request: {} }, r.env));
      return true;
    }
    absorbSingle(receipt, r, { action: api, ...(primary ? { primary: true } : {}) });
    return false;
  };

  // The recorders are the primary read: nothing fetched ⇒ FAILED and the other two are not attempted.
  await read(
    CONFIG_APIS.recorders,
    Recorders,
    reads.recorders,
    recordersBody,
    (o) => o.ConfigurationRecorders?.length ?? 0,
    true,
    (n) => {
      counts.recorders += n;
    },
  );
  if (receipt.isFailed) return { receipt: receipt.finish(), counts };
  await read(
    CONFIG_APIS.status,
    Statuses,
    reads.status,
    statusBody,
    (o) => o.ConfigurationRecordersStatus?.length ?? 0,
    false,
    (n) => {
      counts.statuses += n;
    },
  );
  await read(
    CONFIG_APIS.delivery,
    Channels,
    reads.delivery,
    channelsBody,
    (o) => o.DeliveryChannels?.length ?? 0,
    false,
    (n) => {
      counts.channels += n;
    },
  );
  return { receipt: receipt.finish(), counts };
}
