import { describe, expect, it } from "vitest";
import { DISCOVERY, FakeTransport, policy, SCOPE } from "./__fixtures__/cluster.js";
import type { RunCtx } from "./collect.js";
import { CLUSTERROLE_GROUPS, classifyGroups, collectDiscovery } from "./discovery.js";
import { ByteBudget, DEFAULT_SELF } from "./types.js";

function ctx(t: FakeTransport): RunCtx {
  return {
    transport: t,
    policy: policy(),
    scope: SCOPE,
    cluster_ca: t.clusterCa,
    self: DEFAULT_SELF,
    budget: new ByteBudget(1 << 30),
    page_limit: 500,
    signal: new AbortController().signal,
    now: () => new Date("2026-09-08T06:00:00Z"),
    emit: () => undefined,
  };
}

describe("classifyGroups", () => {
  it("names served groups the ClusterRole does not cover, grading security-relevant ones", () => {
    const served = [
      { name: "apps", preferred: "v1" },
      { name: "cert-manager.io", preferred: "v1" },
      { name: "karpenter.sh", preferred: "v1" },
      { name: "authentication.k8s.io", preferred: "v1" },
      { name: "external-secrets.io", preferred: "v1beta1" },
    ];
    const r = classifyGroups(served, ["karpenter.sh"], ["cert-manager.io"]);
    expect(r.groups).toEqual([
      "apps",
      "authentication.k8s.io",
      "cert-manager.io",
      "external-secrets.io",
      "karpenter.sh",
    ]);
    expect(r.unreadable).toEqual([
      { group: "cert-manager.io", security_relevant: true },
      { group: "karpenter.sh", security_relevant: false },
    ]);
    expect(r.external_secrets_version).toBe("v1beta1");
    expect(CLUSTERROLE_GROUPS).toContain("rbac.authorization.k8s.io");
    expect(classifyGroups([{ name: "apps" }], [], []).external_secrets_version).toBeUndefined();
  });
});

describe("collectDiscovery", () => {
  it("reads /apis once and classifies against config", async () => {
    const t = new FakeTransport();
    t.discovery = DISCOVERY;
    const out = await collectDiscovery(ctx(t), [], ["cert-manager.io"]);
    expect(out.stats).toMatchObject({ api: "k8s:apis", api_calls: 1, items: 6, exhausted: true });
    expect(out.result?.unreadable).toEqual([
      { group: "cert-manager.io", security_relevant: true },
      { group: "karpenter.sh", security_relevant: false },
    ]);
    expect(out.result?.external_secrets_version).toBe("v1");
    expect(t.pathsCalled()).toEqual(["/apis"]);
  });

  it("surfaces a 403 as AccessDenied with no result", async () => {
    const t = new FakeTransport().fault("/apis", { status: 403 });
    const out = await collectDiscovery(ctx(t), [], []);
    expect(out.result).toBeUndefined();
    expect(out.stats).toMatchObject({ capped: "AccessDenied", exhausted: false });
  });
});
