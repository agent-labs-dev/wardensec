import { expect } from "vitest";
import type { ApiServer, KubeObject } from "../../testing/apiserver.js";

// Envtest runs no kube-controller-manager, kubelet, ESO or EKS network policy controller.
// Their objects go through the API server so discovery, admission, UIDs and rollout reads stay real.
export async function installControllers(server: ApiServer, podReady?: (app: string, ip: string) => void) {
  const apiGroup = "rbac.authorization.k8s.io";
  const user = "eks:network-policy-controller";
  const name = "envtest-network-policy-controller";
  expect(
    (
      await server.create({
        apiVersion: `${apiGroup}/v1`,
        kind: "ClusterRole",
        metadata: { name },
        rules: [{ apiGroups: ["networking.k8s.io"], resources: ["networkpolicies"], verbs: ["patch"] }],
      })
    ).status,
  ).toBe(201);
  expect(
    (
      await server.create({
        apiVersion: `${apiGroup}/v1`,
        kind: "ClusterRoleBinding",
        metadata: { name },
        roleRef: { apiGroup, kind: "ClusterRole", name },
        subjects: [{ kind: "User", name: user, apiGroup }],
      })
    ).status,
  ).toBe(201);
  const patch = async (path: string, body: unknown, identity?: string) => {
    const reply = await server.request("PATCH", path, body, {
      patchType: "merge-patch+json",
      ...(identity ? { as: { user: identity } } : {}),
    });
    expect(reply.status, JSON.stringify(reply.body)).toBe(200);
    return reply.body as KubeObject;
  };
  const create = async (obj: KubeObject) => {
    const reply = await server.create(obj);
    expect(reply.status, JSON.stringify(reply.body)).toBe(201);
    return reply.body as { metadata: { uid: string } };
  };
  let nextIp = 100;
  const initialized = new Set<string>();
  return async (object: KubeObject) => {
    const name = String(object.metadata?.name);
    const ns = String(object.metadata?.namespace);
    const kind = String(object.kind);
    if (!["NetworkPolicy", "SecretStore", "ExternalSecret", "TargetGroupBinding", "Deployment"].includes(kind)) return;
    const path = await server.path(String(object.apiVersion), kind, ns, name);
    if (initialized.has(path)) return;
    initialized.add(path);
    if (kind === "NetworkPolicy")
      return patch(
        `${path}?fieldManager=controller`,
        { metadata: { finalizers: ["networking.k8s.aws/resources"] } },
        user,
      );
    if (kind === "TargetGroupBinding")
      return patch(`${path}/status`, { status: { observedGeneration: object.metadata?.generation } });
    if (kind !== "Deployment")
      return patch(`${path}/status`, {
        status: {
          conditions: [
            {
              type: "Ready",
              status: "True",
              reason: "Valid",
              message: "Ready",
              lastTransitionTime: new Date().toISOString(),
            },
          ],
        },
      });
    const spec = object.spec as {
      replicas: number;
      template: {
        metadata: { labels: Record<string, string> };
        spec: { containers: { name: string; image: string }[] };
      };
    };
    const hash = "5678abcd";
    const rsName = `${name}-${hash}`;
    const labels = { ...spec.template.metadata.labels, "pod-template-hash": hash };
    const annotations = { "deployment.kubernetes.io/revision": "1" };
    const revision = await patch(`${path}?fieldManager=kube-controller-manager`, { metadata: { annotations } });
    const rs = await create({
      apiVersion: "apps/v1",
      kind: "ReplicaSet",
      metadata: {
        name: rsName,
        namespace: ns,
        labels,
        annotations,
        ownerReferences: [
          { apiVersion: "apps/v1", kind: "Deployment", name, uid: object.metadata?.uid, controller: true },
        ],
      },
      spec: {
        replicas: spec.replicas,
        selector: { matchLabels: labels },
        template: { ...spec.template, metadata: { ...spec.template.metadata, labels } },
      },
    });
    const container = spec.template.spec.containers[0];
    if (!container) throw new Error("Missing workload container");
    for (let i = 0; i < spec.replicas; i++) {
      const pod = `${rsName}-${i}`;
      await create({
        apiVersion: "v1",
        kind: "Pod",
        metadata: {
          name: pod,
          namespace: ns,
          labels,
          ownerReferences: [
            { apiVersion: "apps/v1", kind: "ReplicaSet", name: rsName, uid: rs.metadata.uid, controller: true },
          ],
        },
        spec: spec.template.spec,
      });
      const ip = `10.0.1.${nextIp++}`;
      await patch(`${await server.path("v1", "Pod", ns, pod)}/status`, {
        status: {
          phase: "Running",
          podIP: ip,
          conditions: [{ type: "Ready", status: "True" }],
          containerStatuses: [
            {
              name: container.name,
              image: container.image,
              imageID: `containerd://${container.image}`,
              ready: true,
              restartCount: 0,
              state: { running: {} },
            },
          ],
        },
      });
      podReady?.(name, ip);
    }
    return patch(`${path}/status`, {
      status: {
        observedGeneration: revision.metadata?.generation,
        replicas: spec.replicas,
        readyReplicas: spec.replicas,
        availableReplicas: spec.replicas,
        updatedReplicas: spec.replicas,
        conditions: [
          { type: "Available", status: "True" },
          { type: "Progressing", status: "True", reason: "NewReplicaSetAvailable" },
        ],
      },
    });
  };
}
