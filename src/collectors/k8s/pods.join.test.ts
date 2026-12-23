import { describe, expect, it } from "vitest";
import { meta, policy, referenceCluster, SCOPE } from "./__fixtures__/cluster.js";
import { collectK8s, type K8sItem } from "./index.js";
import { saKey } from "./keys.js";

// A pod record names the service account it runs as in the same join keys the service account record and an EKS Pod
// Identity association spell it, so a role bound to the account reaches the pods that run as it.

const pod = (
  name: string,
  serviceAccount?: string,
  field: "serviceAccountName" | "serviceAccount" = "serviceAccountName",
) => ({
  apiVersion: "v1",
  kind: "Pod",
  metadata: meta(name, "payments", {
    ownerReferences: [{ kind: "ReplicaSet", name: `${name}-aaaa`, controller: true }],
  }),
  spec: {
    containers: [{ name: "app", image: "registry.example/app:1" }],
    ...(serviceAccount === undefined ? {} : { [field]: serviceAccount }),
  },
  status: { phase: "Running" },
});
const account = (name: string) => ({ apiVersion: "v1", kind: "ServiceAccount", metadata: meta(name, "payments") });

async function items(pods: unknown[], accounts: unknown[] = []): Promise<K8sItem[]> {
  const t = referenceCluster().set("/api/v1/pods", pods).set("/api/v1/serviceaccounts", accounts);
  const out: K8sItem[] = [];
  await collectK8s({
    transport: t,
    policy: policy(),
    scope: SCOPE,
    security_relevant_crd_groups: [],
    now: () => new Date("2026-09-08T06:00:00Z"),
    emit: (i) => out.push(i),
  });
  return out;
}
const find = (all: K8sItem[], kind: string, pick: (i: K8sItem) => boolean = () => true) =>
  all.find((i) => i.kind === kind && pick(i));

describe("the service account a pod record names", () => {
  it("is the join key of the account it runs as, the one the service account's own record carries", async () => {
    const all = await items([pod("api", "payments-api")], [account("payments-api")]);
    const expected = saKey(policy(), "payments", "payments-api");
    const mine = find(all, "k8s.pod")?.volatile;
    expect(mine?.runs_as).toBe(expected.name);
    expect(mine?.join).toEqual({ ns: expected.ns });
    expect(find(all, "k8s.serviceaccount", (i) => i.stable_id.endsWith("payments-api"))?.volatile.join).toEqual(
      expected,
    );
  });

  it("reads the deprecated field when the current one is absent, and names `default` when the pod names none", async () => {
    const old = await items([pod("api", "payments-api", "serviceAccount")]);
    expect(find(old, "k8s.pod")?.volatile.runs_as).toBe(saKey(policy(), "payments", "payments-api").name);
    const none = await items([pod("api")]);
    expect(find(none, "k8s.pod")?.volatile.runs_as).toBe("default");
  });
});
