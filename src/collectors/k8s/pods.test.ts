import { describe, expect, it } from "vitest";
import { meta, policy, referenceCluster, SCOPE } from "./__fixtures__/cluster.js";
import { collectK8s, K8sItem } from "./index.js";
import { MAX_POD_SPECS } from "./pods.js";

// Pods of one controller are one record while they run one spec. A pod whose spec differs is read as well, whichever
// place it holds in the list.

const BASE = "reference-cluster/Pod:Deployment/payments/api";
const PLAIN = { name: "app", image: "registry.example/app:1" };
const DEBUG = { name: "debug", image: "registry.example/tools:1", securityContext: { privileged: true } };

function pod(name: string, spec: Record<string, unknown> = {}, phase = "Running"): Record<string, unknown> {
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: meta(name, "payments", {
      labels: { "pod-template-hash": "aaaa" },
      ownerReferences: [{ kind: "ReplicaSet", name: "api-aaaa", controller: true }],
    }),
    spec: { containers: [PLAIN], ...spec },
    status: {
      phase,
      containerStatuses: [
        { name: "app", image: PLAIN.image, imageID: `registry.example/app@sha256:${"a".repeat(64)}` },
      ],
    },
  };
}
// Replicas that each add one more capability, so every spec is its own.
const distinct = (n: number) =>
  Array.from({ length: n }, (_, i) =>
    pod(`api-aaaa-${String(i).padStart(3, "0")}`, {
      containers: [
        { ...PLAIN, securityContext: { capabilities: { add: Array.from({ length: i }, (_x, j) => `CAP_${j}`) } } },
      ],
    }),
  );

async function records(pods: unknown[]): Promise<K8sItem[]> {
  const items: K8sItem[] = [];
  await collectK8s({
    transport: referenceCluster().set("/api/v1/pods", pods),
    policy: policy(),
    scope: SCOPE,
    security_relevant_crd_groups: [],
    now: () => new Date("2026-09-08T06:00:00Z"),
    emit: (i) => items.push(i),
  });
  return items.filter((i) => i.kind === "k8s.pod").map((i) => K8sItem.parse(i));
}
const specOf = (i: K8sItem | undefined) =>
  i?.material.spec as { containers: Record<string, unknown>[]; ephemeral_containers: 0 | Record<string, unknown>[] };

describe("k8s.pod specs within one controller", () => {
  it("reads a privileged debug container on the second of two replicas", async () => {
    const out = await records([pod("api-aaaa-1"), pod("api-aaaa-2", { ephemeralContainers: [DEBUG] })]);
    expect(out).toHaveLength(2);
    const [base, debug] = out;
    // The controller's own record keeps its id, its spec and the count of every pod.
    expect(base?.stable_id).toBe(BASE);
    expect(specOf(base).ephemeral_containers).toBe(0);
    expect(base?.volatile.pod_count).toBe(2);
    expect(base?.volatile.running_digests).toEqual([{ digest: `sha256:${"a".repeat(64)}`, pods: 2, nodes: 0 }]);
    // The other spec is a record of its own under the same controller, which counts no image twice and names no pod.
    expect(debug?.stable_id).toMatch(new RegExp(`^${BASE}/spec-[0-9a-f]{16}$`));
    expect(specOf(debug).ephemeral_containers).toEqual([expect.objectContaining({ privileged: true })]);
    expect(debug?.untrusted["material.controller_name"]).toBe("api");
    expect(debug?.volatile.pod_count).toBe(1);
    expect(debug?.material.running_digest_ids).toEqual([]);
    expect(debug?.untrusted["volatile.pod_name"]).toBeUndefined();
    expect(debug?.volatile.pod_identity_h).toBeUndefined();
  });

  it("keeps one record for replicas that run one spec, whatever the node, the volume names and the image tag", async () => {
    const replica = (n: number) =>
      pod(`api-aaaa-${n}`, {
        nodeName: `node-${n}`,
        containers: [{ ...PLAIN, image: `registry.example/app:${n}` }],
        volumes: [{ name: `kube-api-access-${n}`, projected: { sources: [{ serviceAccountToken: { path: "t" } }] } }],
      });
    const out = await records([replica(1), replica(2), replica(3)]);
    expect(out.map((i) => i.stable_id)).toEqual([BASE]);
    expect(out[0]?.volatile.pod_count).toBe(3);
    expect(out[0]?.material).not.toHaveProperty("specs_truncated");
  });

  it("gives a spec the same id in every run, whatever the order of the other replicas", async () => {
    const debug = pod("api-aaaa-9", { ephemeralContainers: [DEBUG] });
    const net = pod("api-aaaa-5", { hostNetwork: true });
    const ids = async (pods: unknown[]) => (await records(pods)).map((i) => i.stable_id).sort();
    const first = await ids([pod("api-aaaa-1"), debug, net]);
    expect(first).toHaveLength(3);
    expect(await ids([pod("api-aaaa-1"), net, pod("api-aaaa-2"), debug])).toEqual(first);
  });

  it("opens no record for a finished pod's old spec", async () => {
    const out = await records([pod("api-aaaa-1"), pod("api-aaaa-0", { hostNetwork: true }, "Failed")]);
    expect(out.map((i) => i.stable_id)).toEqual([BASE]);
  });

  it("caps the specs of one controller, says so, and still keeps every debug container", async () => {
    const at = await records(distinct(MAX_POD_SPECS));
    expect(at).toHaveLength(MAX_POD_SPECS);
    expect(at[0]?.material).not.toHaveProperty("specs_truncated");

    const over = await records([...distinct(MAX_POD_SPECS + 3), pod("api-aaaa-zzz", { ephemeralContainers: [DEBUG] })]);
    expect(over).toHaveLength(MAX_POD_SPECS + 1);
    const base = over.find((i) => i.stable_id === BASE);
    expect(base?.material.specs_truncated).toBe(true);
    expect(base?.volatile.pod_count).toBe(MAX_POD_SPECS + 4);
    expect(over.filter((i) => specOf(i).ephemeral_containers !== 0)).toHaveLength(1);
  });
});
