import { DNS_SUBDOMAIN, KUBE_KINDS, type KubeKind, type KubeRef } from "./address.js";

/** The EKS cluster name and Kubernetes UID grammars used by uninstall's approval. */
export const KUBE_CLUSTER = /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;
export const KUBE_UID = /^[a-zA-Z0-9-]{1,128}$/;

export const chartObjectKey = (r: KubeRef) => `${r.kind}/${r.namespace ?? ""}/${r.name}`;

/** Kubernetes recreates this account while its namespace exists. Keep it, including its no-token setting. */
export const namespaceDefaultAccount = (r: KubeRef) =>
  r.kind === "ServiceAccount" && r.namespace === "wardensec" && r.name === "default";

/** The administrator seeds these as a unit. Both removal paths use the reverse order. */
export const DEFEND_ACCESS: readonly KubeRef[] = Object.freeze(
  (["ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding", "ClusterRole", "ClusterRoleBinding"] as const).map(
    (kind) =>
      Object.freeze({
        kind,
        apiVersion: KUBE_KINDS[kind].apiVersion,
        name: kind.startsWith("ClusterRole") ? "wardensec-defend" : "wardensec-defend-guard",
        namespace: null,
      }),
  ),
);

export function defendAccessIndex(r: { kind: string; namespace: string | null; name: string }): number {
  return r.namespace === null ? DEFEND_ACCESS.findIndex((o) => o.kind === r.kind && o.name === r.name) : -1;
}

export const inRemovalSnapshot = (r: KubeRef) =>
  (r.namespace === "wardensec" && !namespaceDefaultAccount(r)) || defendAccessIndex(r) >= 0;

export function kubeIdentity(value: unknown): boolean {
  if (typeof value !== "string" || value.length > 512) return false;
  const parts = value.split("/");
  const [cluster = "", kind = "", namespace, name = "", uid = ""] = parts;
  return (
    parts.length === 5 &&
    KUBE_CLUSTER.test(cluster) &&
    Object.hasOwn(KUBE_KINDS, kind) &&
    namespace === (KUBE_KINDS[kind as KubeKind].namespaced ? "wardensec" : "") &&
    DNS_SUBDOMAIN.test(name) &&
    KUBE_UID.test(uid)
  );
}
