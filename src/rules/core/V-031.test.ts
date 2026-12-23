import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { CLUSTER, healthyReceipts, receipt, resetCounters } from "../__fixtures__/estate.js";
import { postureRecord, V031_FIXTURES, v031Input } from "../__fixtures__/V-031.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V031 } from "./V-031.js";

// V-031 Privileged workload posture: privileged containers, the node's namespaces, sensitive host mounts and root
// containers, outside the system namespaces, from k8s.workload templates and the pods running without one.

function run(input: ReturnType<typeof v031Input>): { findings: Finding[]; skipped: unknown[] } {
  const out = runEngine([V031], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return { findings: out.findings, skipped: out.skipped };
}
const checks = (fs: readonly Finding[]) => fs.map((f) => String(f.facts.check)).sort();

describe("V-031 contract", () => {
  it("satisfies the rule contract, is registered, introduced by this build and matches its catalog row", () => {
    expect(ruleContractViolations(V031)).toEqual([]);
    expect(RULES).toContain(V031);
    expect(RULES_INTRODUCED_HERE).toContain("V-031");
    expect(catalogMismatches(V031, catalogEntry(loadCatalog(), "V-031"))).toEqual([]);
  });

  it("passes its fixtures, and the files on disk are the scenarios", () => {
    resetCounters();
    for (const { path, fixture } of V031_FIXTURES) {
      const parsed = RuleFixture.parse(fixture);
      expect(runFixture(V031, parsed).failures, path).toEqual([]);
      const disk = JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
      expect(RuleFixture.parse(disk).name, path).toBe(parsed.name);
    }
  });
});

describe("the four checks", () => {
  it("grades the host namespaces: process and IPC high, the network alone medium", () => {
    const { findings } = run(
      v031Input([
        postureRecord("k8s.workload", "pid", { hostPid: true }),
        postureRecord("k8s.workload", "ipc", { hostIpc: true }),
        postureRecord("k8s.workload", "net", { hostNetwork: true }),
      ]),
    );
    const sev = findings.map((f) => [f.facts.host_pid === true || f.facts.host_ipc === true, f.severity.assigned]);
    expect(sev.sort()).toEqual([
      [false, "medium"],
      [true, "high"],
      [true, "high"],
    ]);
    expect(findings.every((f) => f.title === TITLES.HOST_NAMESPACE)).toBe(true);
  });

  it("files one finding per posture and check, whatever the number of containers", () => {
    const { findings } = run(
      v031Input([
        postureRecord("k8s.workload", "many", {
          containers: [{ privileged: true }, { privileged: true, image: "b" }],
          init: [{ privileged: true }],
          hostPid: true,
          hostNetwork: true,
        }),
      ]),
    );
    expect(checks(findings)).toEqual(["host_namespace", "privileged"]);
    const priv = findings.find((f) => f.facts.check === "privileged");
    expect(priv?.facts.privileged_containers).toBe(3);
    expect(priv?.evidence[0]?.fields).toEqual([
      "material.template.containers[0].privileged",
      "material.template.containers[1].privileged",
      "material.template.init_containers[0].privileged",
    ]);
  });

  it("reads root from the container first, the pod second, and nothing from silence", () => {
    const root = (podRoot: boolean | undefined, root: boolean | undefined) =>
      run(
        v031Input([
          postureRecord("k8s.workload", "w", {
            ...(podRoot === undefined ? {} : { podRoot }),
            containers: [root === undefined ? {} : { root }],
          }),
        ]),
      ).findings.length;
    expect(root(true, undefined)).toBe(1);
    expect(root(undefined, true)).toBe(1);
    expect(root(true, false)).toBe(0);
    expect(root(false, undefined)).toBe(0);
    expect(root(undefined, undefined)).toBe(0);
  });

  it("is silent on a harmless host path and on a reader without the verdict", () => {
    const { findings } = run(
      v031Input([
        postureRecord("k8s.workload", "scratch", { sensitiveMounts: 0, hostPaths: 3 }),
        postureRecord("k8s.workload", "old", { sensitiveMounts: null }),
      ]),
    );
    expect(findings).toEqual([]);
  });
});

describe("what is judged", () => {
  it("never judges the system namespaces, and never a workload another controller owns", () => {
    const { findings } = run(
      v031Input([
        postureRecord("k8s.workload", "cni", { system: true, containers: [{ privileged: true }] }),
        postureRecord("k8s.pod", "cni-pod", { system: true, containers: [{ privileged: true }] }),
        postureRecord("k8s.workload", "rs", { owner: "Deployment", containers: [{ privileged: true }] }),
      ]),
    );
    expect(findings).toEqual([]);
  });

  it("files a pod once with its workload, but its own finding when the posture differs or no workload declares it", () => {
    const priv = { containers: [{ privileged: true }] };
    const same = run(v031Input([postureRecord("k8s.workload", "a", priv), postureRecord("k8s.pod", "a", priv)]));
    expect(same.findings.map((f) => f.facts.workload_kind)).toEqual(["template"]);
    // Same image, a privileged spec the template never had: the pod is its own finding.
    const handMade = run(
      v031Input([
        postureRecord("k8s.workload", "a", { containers: [{ image: "a" }] }),
        postureRecord("k8s.pod", "hand", { containers: [{ image: "a", privileged: true }] }),
      ]),
    );
    expect(handMade.findings.map((f) => f.facts.workload_kind)).toEqual(["pod"]);
    // No template at all (an operator's pods): judged as a pod.
    const orphan = run(v031Input([postureRecord("k8s.pod", "op", priv)]));
    expect(orphan.findings.map((f) => f.facts.workload_kind)).toEqual(["pod"]);
    expect(orphan.findings[0]?.cluster).toBe(CLUSTER);
  });

  it("does not let a template in another namespace stand in for a pod, nor any template for a pod made by hand", () => {
    // An accepted privileged agent in "monitoring"; the same image and posture made in "default".
    const priv = { containers: [{ privileged: true }], sensitiveMounts: 1 };
    const agent = postureRecord("k8s.workload", "shipper", { ...priv, namespace: "monitoring" });
    const elsewhere = run(v031Input([agent, postureRecord("k8s.pod", "shipper", { ...priv, namespace: "default" })]));
    expect(elsewhere.findings.filter((f) => f.facts.workload_kind === "pod").length).toBeGreaterThan(0);
    // Same namespace, but no controller made the pod: it is its own finding.
    const bare = run(
      v031Input([agent, postureRecord("k8s.pod", "shipper", { ...priv, namespace: "monitoring", controller: "Pod" })]),
    );
    expect(bare.findings.filter((f) => f.facts.workload_kind === "pod").length).toBeGreaterThan(0);
    // A pod with no namespace key is never folded into a template.
    const unkeyed = postureRecord("k8s.pod", "shipper", { ...priv, namespace: "monitoring" });
    unkeyed.volatile = { pod_count: 1 };
    const noKey = run(v031Input([agent, unkeyed]));
    expect(noKey.findings.filter((f) => f.facts.workload_kind === "pod").length).toBeGreaterThan(0);
    // The owned pod in the same namespace is still the template's finding.
    const owned = run(v031Input([agent, postureRecord("k8s.pod", "shipper", { ...priv, namespace: "monitoring" })]));
    expect(owned.findings.filter((f) => f.facts.workload_kind === "pod")).toEqual([]);
  });

  it("does not let a template in another cluster stand in for a pod", () => {
    const priv = { containers: [{ privileged: true }] };
    const other = postureRecord("k8s.workload", "a", priv);
    other.source = { ...other.source, cluster: "elsewhere" };
    const { findings } = run(
      v031Input([other, postureRecord("k8s.pod", "a", priv)], {
        receipts: [...healthyReceipts(), receipt("k8s", { cluster: "elsewhere" })],
      }),
    );
    expect(findings.map((f) => f.facts.workload_kind).sort()).toEqual(["pod", "template"]);
  });

  it("is UNOBSERVED when k8s failed, and still files from the records it has when k8s is partial", () => {
    const failed = run(
      v031Input([postureRecord("k8s.workload", "a", { containers: [{ privileged: true }] })], {
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "k8s"),
          receipt("k8s", { status: "FAILED", reason: "AccessDenied", cluster: CLUSTER }),
        ],
      }),
    );
    expect(failed.findings).toEqual([]);
    expect(failed.skipped).toEqual(expect.arrayContaining([expect.objectContaining({ check: "privileged" })]));
    const partial = run(
      v031Input([postureRecord("k8s.workload", "a", { containers: [{ privileged: true }] })], {
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "k8s"),
          receipt("k8s", { status: "PARTIAL", reason: "Throttled", cluster: CLUSTER }),
        ],
      }),
    );
    expect(checks(partial.findings)).toEqual(["privileged"]);
  });

  it("carries no estate text: the finding names fields and counts only", () => {
    const { findings } = run(
      v031Input([postureRecord("k8s.workload", "a", { containers: [{ privileged: true }], sensitiveMounts: 1 })]),
    );
    for (const f of findings) {
      for (const v of Object.values(f.facts)) expect(["string", "number", "boolean"]).toContain(typeof v);
    }
  });
});
