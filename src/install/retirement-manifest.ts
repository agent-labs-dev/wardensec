import { createHash } from "node:crypto";
import { KUBE_CLUSTER, kubeIdentity } from "./kube/identity.js";
import { type RemovalEvidence, readRemovalEvidence } from "./removal-evidence.js";
import { type RemovalScope, type RemovalTargets, readRemovalTargets, withRemovalStacks } from "./removal-target.js";

export type KubernetesApproval = { kube_cluster: string | null; kube_objects: readonly string[] };
export type RetirementManifest = KubernetesApproval & { targets: RemovalTargets; evidence: RemovalEvidence };
export const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;

export function retirementManifestKey(ref: string): string {
  if (!/^[a-f0-9]{64}$/.test(ref)) throw new Error("invalid decommission hash");
  return `uninstall/manifests/${ref}`;
}

export function retirementSubmission(ref: string, name: string, id: string, token: string) {
  const body = JSON.stringify(["wardensec/delete-submission", 1, ref, name, id, token]);
  return { key: retirementManifestKey(createHash("sha256").update(body).digest("hex")), body };
}

export function kubernetesApproval(cluster: unknown, objects: unknown): KubernetesApproval {
  if (
    (cluster !== null && (typeof cluster !== "string" || !KUBE_CLUSTER.test(cluster))) ||
    !Array.isArray(objects) ||
    objects.length > 512 ||
    !objects.every(kubeIdentity)
  )
    throw new Error("invalid Kubernetes approval");
  const byUid = new Map<string, string>();
  const addresses = new Set<string>();
  for (const identity of objects as string[]) {
    const [target, , , , uid] = identity.split("/");
    const address = identity.slice(0, identity.lastIndexOf("/"));
    if (target !== cluster || !uid || byUid.has(uid) || addresses.has(address))
      throw new Error("ambiguous Kubernetes identity");
    byUid.set(uid, identity);
    addresses.add(address);
  }
  return {
    kube_cluster: cluster,
    kube_objects: [...byUid].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, identity]) => identity),
  };
}

export function parseRetirementManifest(
  text: string,
  scope: RemovalScope,
  names: readonly string[],
): RetirementManifest {
  const value = JSON.parse(text) as Partial<RetirementManifest>;
  const boundNames = withRemovalStacks(names, value.targets);
  const targets = readRemovalTargets(JSON.stringify(value.targets), scope, boundNames);
  const evidence = readRemovalEvidence(value.evidence, boundNames);
  if (
    !targets ||
    !evidence ||
    boundNames.some((name) => (targets[name] !== null) !== Object.hasOwn(evidence.stacks, name))
  )
    throw new Error("the retirement manifest is malformed");
  return { targets, evidence, ...kubernetesApproval(value.kube_cluster, value.kube_objects) };
}
