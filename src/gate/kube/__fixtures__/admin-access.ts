import { isObject, type KubeObject } from "../../../install/kube/address.js";
import {
  type ImageGeneration,
  listOutgoingGeneration,
  selectedImages,
} from "../../../install/kube/admission-generations.js";
import type { FakeCluster } from "./apiserver-defaults.js";

export function seedAccess(cluster: FakeCluster, objects: readonly KubeObject[], previous?: ImageGeneration) {
  for (const obj of objects) {
    if (obj.kind === "Namespace") {
      if (cluster.live.has("Namespace//wardensec")) continue;
      const ns = structuredClone(obj);
      if (isObject(ns.metadata)) delete ns.metadata.annotations;
      cluster.put(ns);
    } else if (
      [
        "Role",
        "RoleBinding",
        "ClusterRole",
        "ClusterRoleBinding",
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
      ].includes(String(obj.kind))
    ) {
      cluster.put(listOutgoingGeneration(obj, previous));
    }
  }
}

export function activeImages(cluster: FakeCluster, name = "wardensec-images") {
  const ns = cluster.live.get("Namespace//wardensec")?.metadata;
  return selectedImages(
    cluster.live.get(`ValidatingAdmissionPolicy//${name}`)?.spec,
    isObject(ns) ? ns.annotations : null,
  );
}

export function enforceScannerProbe(cluster: FakeCluster) {
  const dry = cluster.dryRunApply.bind(cluster);
  cluster.dryRunApply = (obj, operation) => {
    if (obj.kind === "CronJob" && isObject(obj.metadata) && obj.metadata.name === "wardensec-writer-probe") {
      const spec = obj.spec as { jobTemplate: { spec: { template: { spec: { containers: { image: string }[] } } } } };
      const image = spec.jobTemplate.spec.template.spec.containers[0]?.image;
      if (!image || !activeImages(cluster)?.wardensec?.includes(image))
        return Promise.resolve({
          ok: false,
          why: "refused",
          status: 403,
          reason: "Forbidden",
          fenced: "ValidatingAdmissionPolicy 'wardensec-images' denied request",
        });
    }
    return dry(obj, operation);
  };
}
