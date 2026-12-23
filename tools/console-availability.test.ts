import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";
import type { K8sDoc } from "./manifests.js";
import { ROOT } from "./manifests.js";

// the console is the only way a decision gets recorded, and it ran one replica with no disruption budget — one drained
// node took it, unpaged. This asserts the cluster half of the fix (the AWS half is tools/alarms.test.ts) and, because
// an over-tight ResourceQuota is its own outage, it recomputes the quota from the manifests rather than trusting a
// number somebody typed. The overlay it read is deleted, so it reads the chart's reference render (footprint.size
// standard: the release default).

const chart = readChart(join(ROOT, "charts", "wardensec"));
const objects = renderChart(chart, chartValues(chart)).objects as K8sDoc[];
const CONSOLE = "wardensec";
const WORKLOADS = ["wardensec-console"] as const;
const DEPLOYMENTS = objects.filter((d) => d.kind === "Deployment");

type Obj = { [k: string]: unknown };
const obj = (v: unknown): Obj => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const deployment = (name: string): K8sDoc => DEPLOYMENTS.find((d) => d.metadata?.name === name) as K8sDoc;

// Ki/Mi/Gi, the only forms these manifests use, in mebibytes.
function mebibytes(value: unknown): number {
  const m = /^(\d+)(Ki|Mi|Gi)$/.exec(String(value));
  if (m === null) throw new Error(`not a memory quantity: ${String(value)}`);
  const n = Number(m[1]);
  return m[2] === "Gi" ? n * 1024 : m[2] === "Ki" ? n / 1024 : n;
}

describe("the console survives one node (K2)", () => {
  it("renders the console at all: every assertion below reads it", () => {
    for (const name of WORKLOADS) expect(deployment(name), name).toBeDefined();
  });

  it("runs two replicas of each console workload, spread across nodes", () => {
    for (const name of WORKLOADS) {
      const spec = obj(deployment(name).spec);
      expect(spec.replicas, name).toBeGreaterThanOrEqual(2);
      const spread = arr(obj(obj(spec.template).spec).topologySpreadConstraints).map(obj);
      const host = spread.find((c) => c.topologyKey === "kubernetes.io/hostname");
      expect(host, `${name} spreads across nodes`).toBeDefined();
      // ScheduleAnyway, not DoNotSchedule: a one-node wardensec node group must still run both replicas rather than
      // leave one Pending for ever. The budget below is what makes the second node worth having.
      expect(obj(host).whenUnsatisfiable, name).toBe("ScheduleAnyway");
      expect(obj(host).labelSelector, name).toEqual({ matchLabels: { app: name } });
    }
  });

  it("rolls without a surge pod, so the namespace quota is not the thing that breaks first", () => {
    for (const name of WORKLOADS) {
      const strategy = obj(obj(deployment(name).spec).strategy);
      expect(strategy.type, name).toBe("RollingUpdate");
      expect(obj(strategy.rollingUpdate).maxSurge, name).toBe(0);
      expect(obj(strategy.rollingUpdate).maxUnavailable, name).toBe(1);
    }
  });

  it("keeps one of each alive through a drain with a PodDisruptionBudget", () => {
    const budgets = objects.filter(
      (d) => d.kind === "PodDisruptionBudget" && (WORKLOADS as readonly string[]).includes(String(d.metadata?.name)),
    );
    expect(budgets.map((d) => String(d.metadata?.name)).sort()).toEqual([...WORKLOADS].sort());
    for (const b of budgets) {
      const name = String(b.metadata?.name);
      expect(b.apiVersion, name).toBe("policy/v1");
      expect(b.metadata?.namespace, name).toBe(CONSOLE);
      expect(obj(b.spec).minAvailable, name).toBe(1);
      expect(obj(b.spec).selector, name).toEqual({ matchLabels: { app: name } });
      // A budget that permits an empty disruption is a budget that permits the outage it exists to prevent.
      expect(obj(b.spec).unhealthyPodEvictionPolicy, name).toBe("IfHealthyBudget");
    }
  });

  it("fits a scanner replacement and each Deployment replacement during a node drain", () => {
    const hard = obj(obj(objects.find((d) => d.kind === "ResourceQuota")).spec).hard as Obj;
    const resources = (template: unknown) => arr(obj(obj(template).spec).containers).map((c) => obj(obj(c).resources));
    const maxMemory = (template: unknown) =>
      resources(template).reduce((sum, r) => sum + mebibytes(obj(r.limits).memory), 0);
    const scan = objects.find((o) => o.kind === "CronJob" && o.metadata?.name === "wardensec");
    const scanTemplate = obj(obj(obj(scan).spec).jobTemplate).spec;
    const deployments = DEPLOYMENTS.reduce(
      (sum, d) => sum + (Number(obj(d.spec).replicas) + 1) * maxMemory(obj(d.spec).template),
      0,
    );
    expect(mebibytes(hard["limits.memory"])).toBeGreaterThanOrEqual(
      deployments + 2 * maxMemory(obj(scanTemplate).template),
    );
  });

  it("has a quota that admits what the manifests ask for, with room for the pods a roll leaves terminating", () => {
    const quota = obj(obj(objects.find((d) => d.kind === "ResourceQuota")).spec).hard as Obj;
    let pods = 0;
    let memory = 0;
    let terminatingMemory = 0;
    for (const d of DEPLOYMENTS) {
      const spec = obj(d.spec);
      const replicas = Number(spec.replicas);
      const containers = arr(obj(obj(spec.template).spec).containers).map(obj);
      pods += replicas;
      const perPod = containers.reduce((sum, c) => sum + mebibytes(obj(obj(c.resources).limits).memory), 0);
      memory += replicas * perPod;
      // maxSurge 0, so a roll adds no pod — but a terminating pod holds its limits until it is gone, and the three
      // workloads can roll at once (one Argo sync, one node drained). The quota has to admit one of each on top.
      terminatingMemory += perPod;
    }
    expect(Number(quota.pods)).toBeGreaterThanOrEqual(pods + DEPLOYMENTS.length);
    // Not toBeGreaterThan(memory): that passes on a quota one mebibyte over the steady state, which admits no
    // terminating pod at all — the eviction is then refused by the quota and the drain the budget exists for stalls.
    // The number this asserts is the one an operator would have to compute to know the quota is safe.
    expect(terminatingMemory).toBeGreaterThan(0);
    expect(mebibytes(quota["limits.memory"])).toBeGreaterThanOrEqual(memory + terminatingMemory);

    // What the old assertion let through, stated so it cannot come back: one mebibyte over the steady state is
    // greater than `memory` and admits not one terminating pod.
    const tooTight = memory + 1;
    expect(tooTight).toBeGreaterThan(memory);
    expect(tooTight).toBeLessThan(memory + terminatingMemory);
  });
});
