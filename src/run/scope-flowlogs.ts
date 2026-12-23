import { GetBucketLocationCommand } from "@aws-sdk/client-s3";
import { z } from "zod";
import type { FoldState } from "../authority/kernel/fold.js";
import { regionOfLocationConstraint } from "../collectors/aws/s3.js";
import { documentHash } from "../config/load.js";
import type { LoadedConfig } from "../model/config.js";
import { Region, sha256Hex } from "../model/primitives.js";
import type { ScopePlan } from "./scope.js";

const Sensor = z.strictObject({
  on: z.literal(true),
  regions: z.array(Region).min(1).max(64),
  max_gb_per_run: z.number().int().min(1).max(500),
});
const bucketName = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

export async function installedFlowLogs(
  loaded: LoadedConfig,
  state: Pick<FoldState, "policy" | "install_records" | "status" | "degraded">,
  plan: ScopePlan,
  stack: () => Promise<Readonly<Record<string, string>> | null>,
  location: (command: GetBucketLocationCommand) => Promise<{ LocationConstraint?: string | undefined }>,
): Promise<LoadedConfig> {
  const config = loaded.config;
  if (
    !loaded.installedScanner ||
    !config.aws.enabled ||
    config.scan.profile !== "full" ||
    state.status !== "folded" ||
    state.degraded !== null ||
    !plan.accounts.some((p) => p.account === plan.hub_account && p.status === "OK")
  )
    return loaded;
  const raw = state.policy["sensors.flowlogs"];
  if (typeof raw !== "object" || raw === null || !("on" in raw) || raw.on !== true) return loaded;
  const sensor = Sensor.parse(raw);
  const signed = state.install_records.params.find((p) => p.stack === "hub" && p.name === "FlowLogBucket");
  const live = await stack();
  const bucket = live?.FlowLogBucket;
  if (
    !signed ||
    !bucket ||
    !bucketName.test(bucket) ||
    sha256Hex(bucket) !== signed.value_sha256 ||
    live?.InstallId !== config.instance_id ||
    live.FlowLogsSensor !== "on"
  )
    throw new Error("Flow-log source unverified");
  const region = regionOfLocationConstraint(
    (await location(new GetBucketLocationCommand({ Bucket: bucket, ExpectedBucketOwner: plan.hub_account })))
      .LocationConstraint,
  );
  if (region === null) throw new Error("Flow-log bucket Region unread");
  const flowlogs = {
    ...config.flowlogs,
    regions: [region],
    buckets: [bucket],
    max_gb_scanned_per_run: Math.min(100, sensor.max_gb_per_run),
  };
  plan.flow_log_regions = [...new Set(sensor.regions)].sort();
  plan.cells.push({ collector: "flowlogs", account: plan.hub_account, region, session: "hub" });
  return {
    ...loaded,
    config: { ...config, flowlogs },
    hashes: {
      ...loaded.hashes,
      config_hash: documentHash({
        config_hash: loaded.hashes.config_hash,
        flowlogs,
        partitions: plan.flow_log_regions,
      }),
    },
  };
}
