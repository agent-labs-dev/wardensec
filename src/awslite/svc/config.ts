import { jsonClient } from "../json.js";
import { bool, list, opt, str, struct, time } from "../shape.js";
import { ARN, clientOptions, type ServiceOptions } from "./service.js";

// AWS Config (JSON 1.1, target StarlingDoveService, host config.<region>, signed as `config`): the three reads of the
// config collector (collectors/aws/config.ts): whether a configuration recorder exists and what it records, whether it
// is recording and why it last stopped, and where the delivery channel writes.

const TARGET = "StarlingDoveService";

const NAME = { maxLength: 256 } as const;
const WORD = /^[A-Za-z0-9_.:-]{1,128}$/;
const BUCKET = /^[A-Za-z0-9.\-_]{1,255}$/;
const LIST = { maxResponseBytes: 1024 * 1024 } as const;

const Types = opt(list(str({ pattern: WORD }), { maxItems: 1000 }));

const Recorder = struct({
  name: opt(str(NAME)),
  roleARN: opt(str({ pattern: ARN })),
  recordingGroup: opt(
    struct({
      allSupported: opt(bool()),
      includeGlobalResourceTypes: opt(bool()),
      resourceTypes: Types,
      exclusionByResourceTypes: opt(struct({ resourceTypes: Types })),
      recordingStrategy: opt(struct({ useOnly: opt(str({ pattern: WORD })) })),
    }),
  ),
  recordingMode: opt(struct({ recordingFrequency: opt(str({ pattern: WORD })) })),
});

const Status = struct({
  name: opt(str(NAME)),
  recording: opt(bool()),
  lastStatus: opt(str({ pattern: WORD })),
  lastErrorCode: opt(str({ pattern: WORD })),
  lastStartTime: opt(time()),
  lastStopTime: opt(time()),
  lastStatusChangeTime: opt(time()),
});

const Channel = struct({
  name: opt(str(NAME)),
  s3BucketName: opt(str({ pattern: BUCKET })),
  s3KmsKeyArn: opt(str({ pattern: ARN })),
  snsTopicARN: opt(str({ pattern: ARN })),
  configSnapshotDeliveryProperties: opt(struct({ deliveryFrequency: opt(str({ pattern: WORD })) })),
});

export interface ConfigRecorderItem {
  readonly name: string | null;
  readonly roleARN: string | null;
  readonly allSupported: boolean | null;
  readonly includeGlobalResourceTypes: boolean | null;
  readonly resourceTypes: readonly string[] | null;
  readonly excludedResourceTypes: readonly string[] | null;
  readonly useOnly: string | null;
  readonly recordingFrequency: string | null;
}

export interface ConfigRecorderStatusItem {
  readonly name: string | null;
  readonly recording: boolean | null;
  readonly lastStatus: string | null;
  readonly lastErrorCode: string | null;
  readonly lastStartTime: Date | null;
  readonly lastStopTime: Date | null;
  readonly lastStatusChangeTime: Date | null;
}

export interface ConfigChannelItem {
  readonly name: string | null;
  readonly s3BucketName: string | null;
  readonly s3KmsKeyArn: string | null;
  readonly snsTopicARN: string | null;
  readonly deliveryFrequency: string | null;
}

export interface ConfigClient {
  describeConfigurationRecorders(): Promise<readonly ConfigRecorderItem[]>;
  describeConfigurationRecorderStatus(): Promise<readonly ConfigRecorderStatusItem[]>;
  describeDeliveryChannels(): Promise<readonly ConfigChannelItem[]>;
}

export function configClient(opts: ServiceOptions): ConfigClient {
  const client = jsonClient({ ...clientOptions("config", opts), version: "1.1", targetPrefix: TARGET });
  return {
    async describeConfigurationRecorders() {
      const r = await client.call(
        "DescribeConfigurationRecorders",
        {},
        struct({ ConfigurationRecorders: opt(list(Recorder, { maxItems: 100 })) }),
        LIST,
      );
      return (r.value.ConfigurationRecorders ?? []).map((x) => ({
        name: x.name,
        roleARN: x.roleARN,
        allSupported: x.recordingGroup?.allSupported ?? null,
        includeGlobalResourceTypes: x.recordingGroup?.includeGlobalResourceTypes ?? null,
        resourceTypes: x.recordingGroup?.resourceTypes ?? null,
        excludedResourceTypes: x.recordingGroup?.exclusionByResourceTypes?.resourceTypes ?? null,
        useOnly: x.recordingGroup?.recordingStrategy?.useOnly ?? null,
        recordingFrequency: x.recordingMode?.recordingFrequency ?? null,
      }));
    },

    async describeConfigurationRecorderStatus() {
      const r = await client.call(
        "DescribeConfigurationRecorderStatus",
        {},
        struct({ ConfigurationRecordersStatus: opt(list(Status, { maxItems: 100 })) }),
        LIST,
      );
      return r.value.ConfigurationRecordersStatus ?? [];
    },

    async describeDeliveryChannels() {
      const r = await client.call(
        "DescribeDeliveryChannels",
        {},
        struct({ DeliveryChannels: opt(list(Channel, { maxItems: 100 })) }),
        LIST,
      );
      return (r.value.DeliveryChannels ?? []).map((x) => ({
        name: x.name,
        s3BucketName: x.s3BucketName,
        s3KmsKeyArn: x.s3KmsKeyArn,
        snsTopicARN: x.snsTopicARN,
        deliveryFrequency: x.configSnapshotDeliveryProperties?.deliveryFrequency ?? null,
      }));
    },
  };
}
