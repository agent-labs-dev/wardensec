import type { RemovalScope } from "../../install/removal-target.js";
import {
  type KubernetesApproval,
  kubernetesApproval,
  parseRetirementManifest,
} from "../../install/retirement-manifest.js";

export function pinDecision(card: KubernetesApproval, kept: readonly string[]) {
  const excluded = new Set(kept);
  return {
    kube_cluster: card.kube_cluster,
    kube_objects: card.kube_objects.filter((id) => !excluded.has(id)),
    kept_after_signature: card.kube_objects.filter((id) => excluded.has(id)),
  };
}

/** Reconstruct the confirmed card for declaration checks. Only the deletion set goes to Retire as pins. */
export function readPinDecision(text: string, scope: RemovalScope, names: readonly string[]) {
  const manifest = parseRetirementManifest(text, scope, names);
  const kept = kubernetesApproval(manifest.kube_cluster, JSON.parse(text).kept_after_signature);
  const card = kubernetesApproval(manifest.kube_cluster, [...manifest.kube_objects, ...kept.kube_objects]);
  return {
    ...manifest,
    ...card,
    pins: { kube_cluster: card.kube_cluster, kube_objects: manifest.kube_objects, kube_kept: kept.kube_objects },
  };
}
