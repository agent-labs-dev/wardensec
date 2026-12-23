import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { chartValues, readChart, renderChart } from "../src/chart/render.js";
import { priceOf } from "../src/footprint/prices.js";
import {
  DEFEND_CREATED,
  ecsWhyIds,
  k8sWhyId,
  sentenceIssues,
  TEMPLATE_NAMES,
  templateWhyId,
  type WhyId,
  whyIds,
  whySentence,
} from "../src/footprint/why.js";
import { parseTemplate } from "./cfn.js";
import { CHART_DIR } from "./chart-lint.js";
import { ROOT } from "./manifests.js";

// one plain sentence per template logical id and chart object, so a release cannot grow a resource without saying why
// it is there. The Footprint page and `warden footprint` show these sentences beside each row, and the price each
// row carries comes from src/footprint/prices.ts, so every resource type a template declares has a price rule too.

const CFN_DIR = join(ROOT, "infra", "cloudformation");

type Resource = { template: string; logicalId: string; type: string };
function templateResources(): Resource[] {
  const out: Resource[] = [];
  for (const file of readdirSync(CFN_DIR).filter((f) => f.endsWith(".yaml"))) {
    const template = file.replace(/^wardensec-/, "").replace(/\.yaml$/, "");
    const doc = parseTemplate(readFileSync(join(CFN_DIR, file), "utf8")) as {
      Resources?: Record<string, { Type: string }>;
    };
    for (const [logicalId, r] of Object.entries(doc.Resources ?? {})) out.push({ template, logicalId, type: r.Type });
  }
  return out;
}

type K8sObject = { apiVersion: string; kind: string; metadata: { name: string } };

/** Every object the chart renders in any variant that adds or removes objects (as tools/footprint-labels.test.ts). */
function chartObjectsAllVariants(): K8sObject[] {
  const chart = readChart(CHART_DIR);
  const out: K8sObject[] = [];
  for (const size of ["standard", "small"])
    for (const es of [true, false])
      for (const tgb of [true, false]) {
        const v = structuredClone(chartValues(chart)) as Record<string, Record<string, unknown>>;
        v.aws = { ...v.aws, installId: "q2r3s4t5" };
        v.footprint = { size };
        v.integrations = { ...v.integrations, externalSecrets: es };
        v.console = {
          ...v.console,
          loadBalancer: tgb
            ? {
                targetGroupBinding: true,
                targetGroupArn:
                  "arn:aws:elasticloadbalancing:us-east-1:000000000000:targetgroup/wardensec-edge-con-q2r3s4t5/0123456789abcdef",
                targetGroupArnPrefix:
                  "arn:aws:elasticloadbalancing:us-east-1:000000000000:targetgroup/wardensec-edge-con-q2r3s4t5/",
                vpcId: "vpc-0123456789abcdef0",
              }
            : { targetGroupBinding: false, targetGroupArn: "", targetGroupArnPrefix: "", vpcId: "" },
        };
        out.push(...(renderChart(chart, v).objects as K8sObject[]));
      }
  return out;
}

const k8sKind = (o: K8sObject) => `k8s:${o.apiVersion}/${o.kind}`;

describe("why sentences: every template resource", () => {
  const resources = templateResources();

  it("reads every template, and every template has its own catalog", () => {
    expect(resources.length).toBeGreaterThan(300);
    const templates = new Set(resources.map((r) => r.template));
    expect([...templates].sort()).toEqual([...TEMPLATE_NAMES].sort());
  });

  it("every logical id of every template has a why", () => {
    const missing = resources.filter((r) => templateWhyId(r.template, r.logicalId) === null);
    expect(missing.map((r) => `${r.template}/${r.logicalId}`)).toEqual([]);
  });

  it("every resource type a template declares has a price rule", () => {
    const unpriced = [...new Set(resources.map((r) => r.type))].filter((t) => priceOf(t) === null);
    expect(unpriced).toEqual([]);
  });

  it("a logical id the templates do not declare has no why, and lookups ignore inherited names", () => {
    expect(templateWhyId("hub", "NoSuchResource")).toBeNull();
    expect(templateWhyId("nosuchstack", "StateBucket")).toBeNull();
    expect(templateWhyId("hub", "constructor")).toBeNull();
    expect(templateWhyId("__proto__", "toString")).toBeNull();
  });
});

describe("why sentences: every chart object", () => {
  // the overlay is deleted; the chart is the one install path.
  const objects = chartObjectsAllVariants();

  it("renders the chart", () => {
    expect(objects.length).toBeGreaterThan(80);
  });

  it("every object of every chart variant has a why", () => {
    const missing = objects.filter((o) => k8sWhyId(o.kind, o.metadata.name) === null);
    expect([...new Set(missing.map((o) => `${o.kind}/${o.metadata.name}`))]).toEqual([]);
  });

  it("every Kubernetes kind they use has a price rule", () => {
    const unpriced = [...new Set(objects.map(k8sKind))].filter((k) => priceOf(k) === null);
    expect(unpriced).toEqual([]);
  });

  it("a content-addressed ConfigMap is found by its base name, and only a ConfigMap is", () => {
    expect(k8sWhyId("ConfigMap", "wardensec-config-44136fa355b3678a")).toBe("k8s/ConfigMap/wardensec-config");
    expect(k8sWhyId("ConfigMap", "wardensec-config")).toBe("k8s/ConfigMap/wardensec-config");
    expect(k8sWhyId("Deployment", "wardensec-console-44136fa355b3678a")).toBeNull();
    expect(k8sWhyId("ConfigMap", "wardensec-config-XYZ")).toBeNull();
    expect(k8sWhyId("ConfigMap", "evil")).toBeNull();
    expect(k8sWhyId("Object", "prototype")).toBeNull();
  });
});

describe("the WhyId catalog", () => {
  it("names nothing that no template or chart declares, so a removed resource takes its sentence with it", () => {
    const declared = new Set<WhyId>();
    for (const r of templateResources()) {
      const id = templateWhyId(r.template, r.logicalId);
      if (id !== null) declared.add(id);
    }
    for (const o of chartObjectsAllVariants()) {
      const id = k8sWhyId(o.kind, o.metadata.name);
      if (id !== null) declared.add(id);
    }
    for (const id of DEFEND_CREATED) declared.add(id);
    // Every footprint sentence names an object a template, the chart or Defend declares.
    expect(whyIds().filter((id) => !declared.has(id))).toEqual([]);
  });

  it("covers what Defend creates on demand: isolation groups, quarantine and session cutoff policies, block sets", () => {
    expect(DEFEND_CREATED.length).toBeGreaterThanOrEqual(4);
    for (const id of DEFEND_CREATED) expect(whySentence(id).length).toBeGreaterThan(0);
  });

  it("explains why old model resources appear in the hub removal plan", () => {
    for (const id of ["hub/AgentInvokeRole", "hub/BedrockRuntimeEndpoint"] as const) {
      expect(whySentence(id), id).toContain("removes");
      expect(whySentence(id), id).toContain("earlier grant");
    }
  });

  it("every sentence is one plain sentence: capitalised, one full stop at the end, no design references", () => {
    const bad = whyIds()
      .map((id) => [id, sentenceIssues(whySentence(id))] as const)
      .filter(([, issues]) => issues.length > 0);
    expect(bad).toEqual([]);
  });

  it("the sentence check refuses what is not one plain sentence", () => {
    expect(sentenceIssues("Holds the ledger.")).toEqual([]);
    expect(sentenceIssues("")).not.toEqual([]);
    expect(sentenceIssues("holds the ledger.")).not.toEqual([]);
    expect(sentenceIssues("Holds the ledger")).not.toEqual([]);
    expect(sentenceIssues("Holds the ledger. Also the keys.")).not.toEqual([]);
    expect(sentenceIssues("Holds the ledger (§8.8).")).not.toEqual([]);
    expect(sentenceIssues("Holds the ledger, see architecture.md.")).not.toEqual([]);
    expect(sentenceIssues("Holds the ledger for slice FP-05.")).not.toEqual([]);
    expect(sentenceIssues("Holds\nthe ledger.")).not.toEqual([]);
    expect(sentenceIssues(`Holds ${"the ledger ".repeat(30)}.`)).not.toEqual([]);
  });

  it("no two resources of one template share a sentence, so each row says something of its own", () => {
    const seen = new Map<string, string>();
    const dupes: string[] = [];
    for (const id of whyIds()) {
      const stack = id.split("/").slice(0, -1).join("/");
      const key = `${stack}\u0000${whySentence(id)}`;
      const other = seen.get(key);
      if (other !== undefined) dupes.push(`${other} = ${id}`);
      else seen.set(key, id);
    }
    expect(dupes).toEqual([]);
  });
});

describe("the sentences an ECS install reads instead", () => {
  it("are each one plain sentence about a resource the catalogue knows, and name no pod, chart or Kubernetes", () => {
    expect(ecsWhyIds().length).toBeGreaterThan(0);
    for (const id of ecsWhyIds()) {
      expect(whyIds(), id).toContain(id);
      const s = whySentence(id, "ecs");
      expect(sentenceIssues(s), id).toEqual([]);
      expect(s, id).not.toBe(whySentence(id));
      expect(s, id).not.toMatch(/\bpods?\b|\bchart\b|\bnodes?\b|Kubernetes|namespace|\bEKS\b/i);
    }
  });

  it("change nothing else: every other resource reads the same on both", () => {
    const own = new Set(ecsWhyIds());
    for (const id of whyIds().filter((i) => !own.has(i))) expect(whySentence(id, "ecs"), id).toBe(whySentence(id));
  });
});
