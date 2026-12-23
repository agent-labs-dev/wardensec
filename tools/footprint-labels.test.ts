import { describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";
import { CHART_DIR } from "./chart-lint.js";

// every object Warden runs carries `app.kubernetes.io/part-of: wardensec` and `wardensec.ai/install-id: <install
// id>`, so the Footprint page and an uninstall find all of it by one selector and nothing that is not Warden's. The
// chart is the one install path: every object, every optional branch, both sizes.

type Obj = { kind: string; metadata: { name: string; labels?: Record<string, string> } };
const PART_OF = "app.kubernetes.io/part-of";
const INSTALL = "wardensec.ai/install-id";

const chart = () => readChart(CHART_DIR);

type Labels = Record<string, string> | undefined;
type Spec = {
  template?: { metadata?: { labels?: Labels } };
  jobTemplate?: { metadata?: { labels?: Labels }; spec?: { template?: { metadata?: { labels?: Labels } } } };
};
/** The label maps a controller copies onto what it creates: a workload's pod template, a CronJob's Job and its pods. */
function templateLabels(o: Obj & { spec?: Spec }): [string, Labels][] {
  const at = `${o.kind} ${o.metadata.name}`;
  const s = o.spec ?? {};
  if (o.kind === "CronJob")
    return [
      [`${at} jobTemplate`, s.jobTemplate?.metadata?.labels],
      [`${at} jobTemplate pod template`, s.jobTemplate?.spec?.template?.metadata?.labels],
    ];
  if (["Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"].includes(o.kind))
    return [[`${at} pod template`, s.template?.metadata?.labels]];
  return [];
}
/** Every selector in an object's spec, by key, wherever it sits. */
function selectors(v: unknown, out: unknown[] = []): unknown[] {
  if (Array.isArray(v)) for (const x of v) selectors(x, out);
  else if (v !== null && typeof v === "object")
    for (const [k, x] of Object.entries(v)) {
      if (/[sS]elector$/.test(k) || k === "matchLabels") out.push(x);
      selectors(x, out);
    }
  return out;
}
const values = () => structuredClone(chartValues(chart())) as Record<string, Record<string, unknown>>;

/** Every variant of the chart's values that adds or removes objects: optional integrations on and off, both sizes. */
function variants(): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  for (const size of ["standard", "small"])
    for (const es of [true, false])
      for (const tgb of [true, false]) {
        const v = values();
        v.aws = { ...v.aws, installId: "q2r3s4t5" };
        v.footprint = { size };
        v.integrations = { ...v.integrations, externalSecrets: es };
        v.console = {
          ...v.console,
          loadBalancer: tgb
            ? {
                targetGroupBinding: true,
                targetGroupArnPrefix:
                  "arn:aws:elasticloadbalancing:us-east-1:000000000000:targetgroup/wardensec-edge-con-q2r3s4t5/",
                targetGroupArn:
                  "arn:aws:elasticloadbalancing:us-east-1:000000000000:targetgroup/wardensec-edge-con-q2r3s4t5/0123456789abcdef",
                vpcId: "vpc-0123456789abcdef0",
              }
            : { targetGroupBinding: false, targetGroupArnPrefix: "", targetGroupArn: "", vpcId: "" },
        };
        out.push(v);
      }
  return out;
}

describe("the chart: every object labeled with the install", () => {
  it("every object of every variant carries part-of wardensec and the install id the values name", () => {
    let seen = 0;
    for (const v of variants()) {
      const objects = renderChart(chart(), v).objects as Obj[];
      for (const o of objects) {
        const at = `${o.kind} ${o.metadata.name}`;
        expect(o.metadata.labels?.[PART_OF], at).toBe("wardensec");
        expect(o.metadata.labels?.[INSTALL], at).toBe("q2r3s4t5");
        seen++;
      }
    }
    expect(seen).toBeGreaterThan(100);
  });

  it("the label is the install id value itself, so a second install's objects never match the first's selector", () => {
    const a = values();
    const b = values();
    b.aws = { ...b.aws, installId: "zzzzzzzz" };
    const ids = (v: unknown) =>
      new Set((renderChart(chart(), v).objects as Obj[]).map((o) => o.metadata.labels?.[INSTALL]));
    expect([...ids(a)]).toEqual([String(a.aws?.installId)]);
    expect([...ids(b)]).toEqual(["zzzzzzzz"]);
  });

  it("every pod and Job a controller creates from the chart carries both labels too", () => {
    let seen = 0;
    for (const v of variants())
      for (const o of renderChart(chart(), v).objects as Obj[])
        for (const [at, labels] of templateLabels(o)) {
          expect(labels?.[PART_OF], at).toBe("wardensec");
          expect(labels?.[INSTALL], at).toBe("q2r3s4t5");
          seen++;
        }
    expect(seen).toBeGreaterThan(20);
  });

  // Pod and Job templates now carry the install id, so the check is on selectors themselves
  // rather than on the whole spec.
  it("no selector carries the install id: a label never re-selects a running workload", () => {
    for (const o of renderChart(chart(), values()).objects) {
      const sel = JSON.stringify(selectors((o as { spec?: unknown }).spec ?? {}));
      expect(sel, String((o as Obj).metadata.name)).not.toContain(INSTALL);
    }
  });
});

// This suite's subject changed: the overlay is deleted, so the footprint is the chart's reference render's.
describe("the chart's footprint", () => {
  const objects = renderChart(chart(), values()).objects as (Obj & { spec: Record<string, unknown> })[];
  const docs = (kind: string) => objects.filter((o) => o.kind === kind);

  it("the namespace quota holds twelve pods during a drain", () => {
    expect(docs("ResourceQuota")[0]?.spec.hard).toEqual({
      pods: "12",
      "requests.cpu": "3",
      "limits.memory": "12032Mi",
    });
  });

  it("the lane has its own NetworkPolicy with the scanner's egress and no ingress, and may reach the proxy", () => {
    const nps = docs("NetworkPolicy");
    const by = (n: string) => nps.find((p) => p.metadata.name === n);
    const lane = by("wardensec-lane");
    expect(lane?.spec.podSelector).toEqual({ matchLabels: { app: "wardensec-lane" } });
    expect(lane?.spec.policyTypes).toEqual(["Ingress", "Egress"]);
    expect(lane?.spec.ingress).toEqual([]);
    expect(lane?.spec.egress).toEqual(by("wardensec-scanner")?.spec.egress);
    expect(JSON.stringify(by("wardensec-egress")?.spec.ingress)).toContain(
      '{"podSelector":{"matchLabels":{"app":"wardensec-lane"}}}',
    );
  });
});
