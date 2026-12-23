import { expect, it } from "vitest";
import { nodeForecastLines } from "./node-forecast.js";

it("reports the proposed shape and the mixed node OS", () => {
  const lines = nodeForecastLines(
    {},
    {
      nodes: [{ status: { nodeInfo: { osImage: "Amazon Linux 2023" } } }],
      daemonSets: [],
    },
  );
  expect(lines[0]).toContain("m5.large, BOTTLEROCKET_x86_64");
  expect(lines).toContain("Requires VPC CNI pod security groups in standard enforcing mode.");
  expect(lines[0]).toContain("dedicated=wardensec:NoSchedule");
  expect(lines).toContain("Warden runs up to 8 pods normally and up to 12 during a node drain or rollout.");
  expect(lines.join("\n")).toContain("Existing nodes use a different OS");
});

it("lists seven eligible DaemonSets with the toleration that admits each and one kept off by the taint", () => {
  const names = Array.from({ length: 7 }, (_, i) => `test/a-${i} (tolerates dedicated with any value)`);
  const daemonSets = Array.from({ length: 8 }, (_, i) => ({
    metadata: { namespace: "test", name: `a-${i}` },
    spec: {
      template: {
        spec: { tolerations: i === 7 ? [] : [{ key: "dedicated", operator: "Exists", effect: "NoSchedule" }] },
      },
    },
  }));
  const lines = nodeForecastLines({}, { nodes: [], daemonSets });
  expect(lines).toContain(`Eligible DaemonSets: ${names.join(", ")}.`);
  expect(lines).toContain("Kept off: test/a-7.");
  expect(lines).toContain("Each eligible DaemonSet runs one pod on every Warden node, beside Warden's own pods.");
  const tolerations = [
    [{ operator: "Exists" }],
    [{ key: "dedicated", operator: "Equal", value: "wardensec", effect: "NoSchedule" }],
  ];
  const named = nodeForecastLines(
    {},
    {
      nodes: [],
      daemonSets: tolerations.map((list, i) => ({
        metadata: { namespace: "kube-system", name: `agent-${i}` },
        spec: { template: { spec: { tolerations: list } } },
      })),
    },
  );
  expect(named).toContain(
    "Eligible DaemonSets: kube-system/agent-0 (tolerates every taint), kube-system/agent-1 (tolerates dedicated=wardensec).",
  );
});
