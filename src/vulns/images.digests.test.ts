import { describe, expect, it } from "vitest";
import { meta, policy, referenceCluster, SCOPE } from "../collectors/k8s/__fixtures__/cluster.js";
import { collectK8s, type K8sItem } from "../collectors/k8s/index.js";
import { buildImageRecords, type ImageMapEntry, type PullThroughRule, podDigestInputs } from "./images.js";
import { imageRaw } from "./inventory.js";

// k8s.pod digests and ECS task digests join sw.image per digest, through the cluster collector's real output.

const D = (c: string) => `sha256:${c.repeat(64)}`;
const ACCT = SCOPE.account;
const ptc: PullThroughRule[] = [{ prefix: "docker-hub", upstream: "registry-1.docker.io" }];
const map: ImageMapEntry[] = [{ image: "docker.io/library/nginx", cpe: "f5:nginx", grammar: { parts: 3 } }];

function pod(
  name: string,
  ns: string,
  owner: { kind: string; name: string },
  node: string,
  digest: string,
  image: string,
  hash?: string,
) {
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: meta(name, ns, {
      labels: hash === undefined ? {} : { "pod-template-hash": hash },
      ownerReferences: [{ kind: owner.kind, name: owner.name, controller: true }],
    }),
    spec: { containers: [{ name: "app", image }], nodeName: node },
    status: {
      phase: "Running",
      containerStatuses: [{ name: "app", image, imageID: `${image.split(":")[0]}@${digest}` }],
    },
  };
}

async function items(pods: unknown[]): Promise<K8sItem[]> {
  const out: K8sItem[] = [];
  await collectK8s({
    transport: referenceCluster().set("/api/v1/pods", pods),
    policy: policy(),
    scope: SCOPE,
    security_relevant_crd_groups: [],
    now: () => new Date("2026-09-08T06:00:00Z"),
    emit: (i) => out.push(i),
  });
  return out;
}

describe("per-digest joins", () => {
  it("a DaemonSet on a mutable tag gives one image row per digest, each with its own workload", async () => {
    const ds = { kind: "DaemonSet", name: "agent" };
    const its = await items([
      pod("agent-1", "monitoring", ds, "n1", D("c"), "nginx:1.25.3"),
      pod("agent-2", "monitoring", ds, "n2", D("c"), "nginx:1.25.3"),
      pod("agent-3", "monitoring", ds, "n3", D("d"), "nginx:1.25.3"),
    ]);
    const built = buildImageRecords({
      account: ACCT,
      region: SCOPE.region,
      ptc,
      map,
      ecr: [],
      tasks: [],
      pods: podDigestInputs(its),
    });
    const by = new Map(built.records.map((r) => [r.row.digest, r]));
    expect([...by.keys()]).toEqual([D("c"), D("d")]);
    expect(by.get(D("c"))?.running).toEqual({ pods: 2, tasks: 0, workloads: 1 });
    expect(by.get(D("d"))?.running).toEqual({ pods: 1, tasks: 0, workloads: 1 });
    expect(by.get(D("c"))?.row.running_in).toHaveLength(1);
    expect(by.get(D("d"))?.declared?.version).toBe("1.25.3");
    expect(by.get(D("c"))?.row.registry_class).toBe("public_other");
    for (const r of built.records) expect(imageRaw(r.row)).not.toBeNull();
  });

  it("a stalled rollout surfaces both digests, one per ReplicaSet's pods", async () => {
    const old = { kind: "ReplicaSet", name: "api-aaaa" };
    const nw = { kind: "ReplicaSet", name: "api-bbbb" };
    const its = await items([
      pod("api-o1", "payments", old, "n1", D("a"), `${ACCT}.dkr.ecr.${SCOPE.region}.amazonaws.com/api:1`, "aaaa"),
      pod("api-n1", "payments", nw, "n2", D("b"), `${ACCT}.dkr.ecr.${SCOPE.region}.amazonaws.com/api:2`, "bbbb"),
    ]);
    const built = buildImageRecords({
      account: ACCT,
      region: SCOPE.region,
      ptc,
      map,
      ecr: [],
      tasks: [],
      pods: podDigestInputs(its),
    });
    expect(built.records.map((r) => r.row.digest)).toEqual([D("a"), D("b")]);
    expect(built.records.every((r) => r.row.registry_class === "ecr_private")).toBe(true);
  });

  it("one digest running in the cluster and in ECS is one row with both places", async () => {
    const its = await items([
      pod("api-o1", "payments", { kind: "ReplicaSet", name: "api-aaaa" }, "n1", D("a"), "nginx:1.25.3", "aaaa"),
    ]);
    const built = buildImageRecords({
      account: ACCT,
      region: SCOPE.region,
      ptc,
      map,
      ecr: [],
      tasks: [{ task: "arn:t/1", cluster: "arn:c", containers: [{ image: "nginx:1.25.3", digest: D("a") }] }],
      pods: podDigestInputs(its),
    });
    expect(built.records).toHaveLength(1);
    expect(built.records[0]?.running).toEqual({ pods: 1, tasks: 1, workloads: 1 });
    expect(built.records[0]?.row.running_in).toHaveLength(2);
  });

  it("joins the ECR scan to a cluster digest", async () => {
    const its = await items([
      pod("api-o1", "payments", { kind: "ReplicaSet", name: "api-aaaa" }, "n1", D("a"), "x/y:1", "aaaa"),
    ]);
    const built = buildImageRecords({
      account: ACCT,
      region: SCOPE.region,
      ptc,
      map,
      ecr: [
        {
          repository: "y",
          registryId: ACCT,
          digest: D("a"),
          tags: ["1"],
          scanStatus: "COMPLETE",
          scanCompletedAt: "2026-10-01T00:00:00.000Z",
        },
      ],
      tasks: [],
      pods: podDigestInputs(its),
    });
    expect(built.records[0]?.row.scan_completed_at).toBe("2026-10-01T00:00:00.000Z");
    expect(built.records[0]?.row.running_in).toHaveLength(1);
  });

  it("podDigestInputs drops what is not a digest entry", () => {
    const base = { kind: "k8s.pod", stable_id: "c/Pod:Deployment/ns/x", untrusted: {} };
    const got = podDigestInputs([
      {
        ...base,
        volatile: {
          running_digests: [
            { digest: "latest", pods: 1, nodes: 1 },
            { digest: D("a"), pods: -1, nodes: 1 },
            { digest: D("a"), pods: 2, nodes: 1 },
            null,
            "x",
          ],
        },
      },
      { ...base, kind: "k8s.node", volatile: { running_digests: [{ digest: D("b"), pods: 1, nodes: 1 }] } },
      { ...base, volatile: {} },
      { ...base, volatile: { running_digests: "x" } },
    ]);
    expect(got).toEqual([{ workload: base.stable_id, digests: [{ digest: D("a"), pods: 2, nodes: 1 }] }]);
  });
});
