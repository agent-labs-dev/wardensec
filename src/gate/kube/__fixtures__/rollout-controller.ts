import type { HttpResponse } from "../../../awslite/http.js";
import type { KubeObject } from "../../../install/kube/client.js";
import type { FakeCluster } from "./apiserver-defaults.js";

type O = Record<string, unknown>;

/** Turn applied chart Deployments into controller-owned ReplicaSets and pods for rollout reads. */
export function rolloutController(cluster: FakeCluster, failed = (_name: string, _image: string) => false) {
  const pods = new Map<string, KubeObject[]>();
  const replicaSets = new Map<string, KubeObject>();

  const observe = (o: KubeObject) => {
    if (o.kind !== "Deployment") return;
    const meta = o.metadata as O;
    const name = String(meta.name);
    const spec = o.spec as { replicas: number; template: { spec: O } };
    const container = (spec.template.spec.containers as { name: string; image: string }[])[0];
    if (container === undefined) throw new Error("fixture Deployment has no container");
    const revision = String(meta.resourceVersion);
    const hash = `${name}-${revision}`;
    meta.uid = name;
    meta.generation = Number(revision);
    meta.annotations = { ...(meta.annotations as O), "deployment.kubernetes.io/revision": revision };
    const stalled = failed(name, container.image);
    o.status = {
      observedGeneration: meta.generation,
      replicas: spec.replicas,
      readyReplicas: spec.replicas,
      updatedReplicas: spec.replicas,
      availableReplicas: spec.replicas,
      conditions: [
        { type: "Available", status: "True" },
        {
          type: "Progressing",
          status: stalled ? "False" : "True",
          reason: stalled ? "ProgressDeadlineExceeded" : "NewReplicaSetAvailable",
        },
      ],
    };
    cluster.live.set(`Deployment/wardensec/${name}`, o);
    replicaSets.set(name, {
      kind: "ReplicaSet",
      metadata: {
        namespace: "wardensec",
        name: hash,
        uid: hash,
        labels: { "pod-template-hash": hash },
        annotations: meta.annotations,
        ownerReferences: [{ kind: "Deployment", uid: name, controller: true }],
      },
      spec: {
        replicas: spec.replicas,
        template: {
          ...spec.template,
          metadata: { labels: { "pod-template-hash": hash } },
        },
      },
    });
    pods.set(
      name,
      Array.from({ length: spec.replicas }, (_, i) => ({
        kind: "Pod",
        metadata: {
          namespace: "wardensec",
          name: `${hash}-${i}`,
          uid: `${hash}-${i}`,
          labels: { app: name, "pod-template-hash": hash },
          ownerReferences: [{ kind: "ReplicaSet", uid: hash, controller: true }],
        },
        spec: spec.template.spec,
        status: {
          phase: "Running",
          conditions: [{ type: "Ready", status: "True" }],
          containerStatuses: [
            { name: container.name, ready: true, state: { running: {} }, imageID: `containerd://${container.image}` },
          ],
        },
      })),
    );
  };
  return {
    observe,
    snapshot: () => ({ pods: [...pods.values()].flat(), replicaSets: [...replicaSets.values()], jobs: [] }),
  };
}

export function rolloutListReply(
  plural: string,
  controller: ReturnType<typeof rolloutController>,
  includePods: boolean,
): HttpResponse | undefined {
  const kinds = { pods: "Pod", replicasets: "ReplicaSet", jobs: "Job" } as const;
  if (!Object.hasOwn(kinds, plural)) return undefined;
  const { pods, replicaSets, jobs } = controller.snapshot();
  const items = plural === "pods" ? (includePods ? pods : []) : plural === "replicasets" ? replicaSets : jobs;
  return {
    status: 200,
    headers: {},
    body: Buffer.from(
      JSON.stringify({
        kind: `${kinds[plural as keyof typeof kinds]}List`,
        items,
        metadata: { resourceVersion: "20" },
      }),
    ),
  };
}
