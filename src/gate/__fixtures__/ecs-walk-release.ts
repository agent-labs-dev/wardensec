import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { packChart } from "../../../tools/release/chart-pack.js";
import { embedEcsWorkloads } from "../../../tools/release/ecs-workloads.js";
import type { ValueEnv } from "../../install/param-sources.js";
import type { Json } from "../../release/canon.js";
import type { ReleaseText } from "../../release/text.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { type RuntimeEnv, runtimeFacts } from "../ecs-runtime.js";

export const EPOCH = 1_700_000_000;
const digest = (c: string) => `sha256:${c.repeat(64)}`;
export const IMAGE: ReleaseText["image"] = {
  index: digest("7"),
  platforms: {
    "linux/amd64": { manifest: digest("8"), config: digest("9") },
    "linux/arm64": { manifest: digest("b"), config: digest("c") },
  },
};
export const RELEASE_SHA = "e".repeat(64);
export function ecsChart() {
  const archive = packChart(fileURLToPath(new URL("../../../charts/wardensec", import.meta.url)), EPOCH);
  return embedEcsWorkloads(Buffer.from(archive.tgz), IMAGE, EPOCH);
}
export const releaseOf = (chart: Buffer): VerifiedRelease =>
  ({
    release_sha256: RELEASE_SHA,
    text: {
      image: IMAGE,
      chart: { tgz_sha256: createHash("sha256").update(chart).digest("hex") },
    } as unknown as ReleaseText,
  }) as VerifiedRelease;

export function describedRuntime(env: ValueEnv): RuntimeEnv {
  const { runtime, ...outputs } = env.outputs;
  const id = outputs.base?.InstallId ?? "";
  return {
    ...env,
    outputs,
    runtimeStack: {
      partition: "aws",
      stack: {
        stackId: `arn:aws:cloudformation:${env.context.region}:${env.context.accountId}:stack/wardensec-ecs/2f1c5a80-0000-4000-8000-000000000001`,
        stackName: "wardensec-ecs",
        stackStatus: "CREATE_COMPLETE",
        creationTime: new Date(EPOCH * 1000),
        lastUpdatedTime: null,
        roleArn: null,
        changeSetId: null,
        enableTerminationProtection: false,
        driftStatus: null,
        capabilities: [],
        parameters: [{ key: "InstallId", value: id }],
        tags: [{ key: "wardensec:install", value: id }],
        outputs: Object.entries(runtime ?? {}).map(([key, value]) => ({ key, value, exportName: null })),
      },
    },
  };
}

export function walkRuntimePlanner(env: () => ValueEnv) {
  const chart = ecsChart();
  const release = releaseOf(chart);
  return async (template: Json, params: Record<string, string>) => {
    const result = await runtimeFacts(
      {
        chart: async () => chart,
        env: async () => describedRuntime(env()),
        putDoc: async (key) => ({ version: `v-${key.slice(-8)}` }),
      },
      release,
      template,
      params,
    );
    if (!result.ok) throw new Error(result.refusals.map((r) => r.detail).join("; "));
    return result.values;
  };
}
