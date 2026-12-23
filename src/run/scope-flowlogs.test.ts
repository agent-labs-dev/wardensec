import { expect, it } from "vitest";
import { flowQuery } from "../collectors/aws/flowlogs-queries.js";
import { flowLogSources, type LoadedConfig, WardenConfig } from "../model/config.js";
import { sha256Hex } from "../model/primitives.js";
import type { ScopePlan } from "./scope.js";
import { installedFlowLogs } from "./scope-flowlogs.js";

const account = "123456789012";
const bucket = "flowlogs-example";
const stack = { InstallId: "abcdefgh", FlowLogsSensor: "on", FlowLogBucket: bucket };
const config = WardenConfig.parse({
  instance_id: stack.InstallId,
  state: { bucket: `wardensec-state-${account}-abcdefgh` },
  admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
});
async function bind(on = true, live = stack) {
  const loaded = { config, installedScanner: true, hashes: { config_hash: sha256Hex("base") } } as LoadedConfig;
  const plan = { hub_account: account, accounts: [{ account, status: "OK" }], cells: [] } as unknown as ScopePlan;
  const state = {
    status: "folded",
    degraded: null,
    policy: { "sensors.flowlogs": { on, regions: ["us-west-2", "us-east-1"], max_gb_per_run: 9 } },
    install_records: { params: [{ stack: "hub", name: "FlowLogBucket", value_sha256: sha256Hex(bucket) }] },
  } as unknown as Parameters<typeof installedFlowLogs>[1];
  const result = await installedFlowLogs(
    loaded,
    state,
    plan,
    async () => live,
    (cmd) => {
      expect(cmd.input).toEqual({ Bucket: bucket, ExpectedBucketOwner: account });
      return Promise.resolve({ LocationConstraint: "EU" });
    },
  );
  return { plan, flow: result.config.flowlogs };
}
it("plans the signed partitions once in the verified bucket's Region", async () => {
  const { plan, flow } = await bind();
  expect(flowLogSources({ flowlogs: flow })).toEqual([{ region: "eu-west-1", bucket }]);
  expect(flow.max_gb_scanned_per_run).toBe(9);
  expect(plan.cells).toEqual([{ collector: "flowlogs", account, region: "eu-west-1", session: "hub" }]);
  expect(
    flowQuery({
      ...flow,
      regions: plan.flow_log_regions,
      window: { from: "2026-09-08T00:00:00Z", to: "2026-09-09T00:00:00Z" },
    }),
  ).toContain("region IN ('us-east-1', 'us-west-2')");
});
it("never trusts an unsigned bucket, disabled grant, or foreign install", async () => {
  expect((await bind(false)).plan.cells).toEqual([]);
  for (const changed of [{ FlowLogBucket: "other-bucket" }, { FlowLogsSensor: "off" }, { InstallId: "other" }])
    await expect(bind(true, { ...stack, ...changed })).rejects.toThrow("unverified");
});
