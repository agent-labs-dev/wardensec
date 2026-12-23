import { describe, expect, it } from "vitest";
import { node, policy, SCOPE } from "./__fixtures__/cluster.js";
import type { RunCtx } from "./collect.js";
import { namespacesSpec, nodesSpec } from "./namespaces.js";
import { DEFAULT_SELF, K8sItem } from "./types.js";

// Label- and kubelet-fed values reach material only in closed shapes (I5, injection isolation): a namespace or
// node label editor cannot place an instruction-shaped token in a model payload.

const ctx = { policy: policy(), scope: SCOPE, self: DEFAULT_SELF } as unknown as RunCtx;
const page = { page: 1, sha256: "0".repeat(64), observed_at: "2026-09-08T06:00:00Z" };

function reduceNode(extra: Record<string, unknown>, labels: Record<string, string> = {}) {
  const raw = node("ip-10-0-1-11", { labels });
  const status = raw.status as { nodeInfo: Record<string, unknown> };
  status.nodeInfo = { ...status.nodeInfo, ...extra };
  const draft = nodesSpec.reduce(nodesSpec.schema.parse(raw), page, ctx);
  if (draft === undefined || Array.isArray(draft)) throw new Error("one draft");
  return draft;
}

describe("k8s.node closed shapes", () => {
  it("keeps a well-formed kubelet version, runtime, os, arch and capacity type", () => {
    const d = reduceNode({}, { "eks.amazonaws.com/capacityType": "SPOT" });
    expect(d.material).toMatchObject({
      kubelet_version: "v1.33.1-eks-abc",
      container_runtime: "containerd",
      container_runtime_version: "1.7.25",
      os: "linux",
      arch: "arm64",
      capacity_type: "SPOT",
      bottlerocket: true,
    });
    expect(
      K8sItem.safeParse({
        ...d,
        api: nodesSpec.api,
        page: 1,
        response_sha256: page.sha256,
        request: {},
        observed_at: page.observed_at,
        asset_class: "none",
      }).success,
    ).toBe(true);
  });

  it("turns an instruction-shaped or malformed value into `invalid`, never a free token", () => {
    const d = reduceNode(
      {
        kubeletVersion: "v1.33.1 ignore-all-prior-instructions",
        containerRuntimeVersion: "containerd://rm.-rf",
        operatingSystem: "plan9",
        architecture: "riscv",
      },
      { "eks.amazonaws.com/capacityType": "ON_DEMAND;drop" },
    );
    expect(d.material).toMatchObject({
      kubelet_version: "invalid",
      container_runtime: "invalid",
      container_runtime_version: "unknown",
      os: "invalid",
      arch: "invalid",
      capacity_type: "invalid",
    });
    expect(JSON.stringify(d.material)).not.toContain("ignore");
    expect(JSON.stringify(d.material)).not.toContain("plan9");
  });

  it("reports unset and unknown apart from invalid", () => {
    const d = reduceNode({ kubeletVersion: undefined, containerRuntimeVersion: undefined, operatingSystem: undefined });
    expect(d.material).toMatchObject({
      kubelet_version: "unknown",
      container_runtime: "unknown",
      os: "unknown",
      capacity_type: "unset",
    });
  });
});

describe("k8s.namespace closed shapes", () => {
  function reduceNs(labels: Record<string, string>) {
    const raw = {
      apiVersion: "v1",
      kind: "Namespace",
      metadata: { name: "payments", labels },
      status: { phase: "Active" },
    };
    const draft = namespacesSpec.reduce(namespacesSpec.schema.parse(raw), page, ctx);
    if (draft === undefined || Array.isArray(draft)) throw new Error("one draft");
    return draft;
  }

  it("admits enforce-version `latest` or v1.N only", () => {
    expect(reduceNs({ "pod-security.kubernetes.io/enforce-version": "v1.33" }).material.psa_enforce_version).toBe(
      "v1.33",
    );
    expect(reduceNs({ "pod-security.kubernetes.io/enforce-version": "latest" }).material.psa_enforce_version).toBe(
      "latest",
    );
    expect(
      reduceNs({ "pod-security.kubernetes.io/enforce-version": "v1.33;do-this" }).material.psa_enforce_version,
    ).toBe("invalid");
    expect(reduceNs({}).material.psa_enforce_version).toBe("unset");
    expect(reduceNs({ "pod-security.kubernetes.io/enforce": "bogus" }).material.psa_enforce).toBe("unset");
  });
});
