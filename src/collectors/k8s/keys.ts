import type { FieldPolicy } from "../../fieldpolicy/index.js";

// Join keys for Kubernetes identities.

// Namespaces (and Pod Identity's service account name) kept literal.
export const K8S_RESERVED_NS_RE = /^(default|kube-system|kube-public|kube-node-lease)$/;
// RBAC subjects and EKS Kubernetes groups kept literal.
export const K8S_SYSTEM_SUBJECT_RE = /^(system:[a-z0-9:.-]+|cluster-admin|admin|edit|view|default)$/;

export function reservedOrKeyed(policy: FieldPolicy, value: string, re: RegExp): string {
  return re.test(value) ? value : policy.keyring.hash(value);
}

// A service account's (namespace, name) as Pod Identity's namespace and serviceAccount fields spell it.
export function saKey(policy: FieldPolicy, namespace: string, name: string): { ns: string; name: string } {
  return {
    ns: reservedOrKeyed(policy, namespace, K8S_RESERVED_NS_RE),
    name: reservedOrKeyed(policy, name, K8S_RESERVED_NS_RE),
  };
}

// A namespace as every join spells it: V-031 matches a pod group to the workload that declares it within one namespace,
// never across the cluster.
export function nsKey(policy: FieldPolicy, namespace: string): string {
  return reservedOrKeyed(policy, namespace, K8S_RESERVED_NS_RE);
}

// A group as an access entry's kubernetesGroups spells it.
export function groupKey(policy: FieldPolicy, name: string): string {
  return reservedOrKeyed(policy, name, K8S_SYSTEM_SUBJECT_RE);
}

// A user as an access entry's username spells it: always keyed (the normaliser's "named" spec).
export function userKey(policy: FieldPolicy, name: string): string {
  return policy.keyring.hash(name);
}
