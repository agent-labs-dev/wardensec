import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import type { JsonValue } from "../../model/index.js";
import type { ItemDraft, KindSpec, RunCtx } from "./collect.js";
import gateRole from "./gate-role.json" with { type: "json" };
import { groupKey, K8S_RESERVED_NS_RE, reservedOrKeyed, saKey, userKey } from "./keys.js";
import { K8sObject, reduceMeta, resourceType, stableId, tokenOr, tokens, truncate } from "./meta.js";
import type { K8sSelf } from "./types.js";

// k8s.rbac_binding (ClusterRoleBindings, RoleBindings) and k8s.rbac_role (ClusterRoles, Roles): the V-012 cluster-admin
// surface and the self-check enumeration.

const RBAC_API = "rbac.authorization.k8s.io/v1";
// Compare before the collector sorts and reduces rules and discards subject API groups.
// The parity test reads both objects from the release chart.
const DEFEND = "wardensec-defend";
const defendRules = (policyVerbs: string[]) => [
  { apiGroups: [""], resources: ["pods", "nodes"], verbs: ["get", "patch"] },
  { apiGroups: ["networking.k8s.io"], resources: ["networkpolicies"], verbs: policyVerbs },
  { apiGroups: ["batch"], resources: ["cronjobs"], verbs: ["get", "patch"] },
];
// The role as this release ships it, and as v0.1.0 did: it stays that way until the administrator applies the new one.
const DEFEND_RULES = [defendRules(["get", "list", "create", "delete"]), defendRules(["get", "create", "delete"])];
const DEFEND_REF = { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: DEFEND };
const DEFEND_SUBJECTS = [{ ...DEFEND_REF, kind: "Group" }];

const Subject = z.looseObject({
  kind: z.string(),
  name: z.string(),
  namespace: z.string().optional(),
  apiGroup: z.string().optional(),
});
type Subject = z.infer<typeof Subject>;

const Binding = K8sObject.extend({
  roleRef: z.looseObject({ apiGroup: z.string().optional(), kind: z.string(), name: z.string() }),
  subjects: z.array(Subject).optional(),
});
type Binding = z.infer<typeof Binding>;

export type SubjectClass =
  | "self_sa"
  | "serviceaccount"
  | "all_serviceaccounts"
  | "self_namespace_serviceaccounts"
  | "namespace_serviceaccounts"
  | "authenticated"
  | "unauthenticated"
  | "anonymous"
  | "masters"
  | "system_group"
  | "group"
  | "user"
  | "other";

export function subjectClass(s: Subject, self: K8sSelf, bindingNamespace?: string): SubjectClass {
  if (s.kind === "ServiceAccount") {
    return s.name === self.service_account && (s.namespace || bindingNamespace) === self.namespace
      ? "self_sa"
      : "serviceaccount";
  }
  if (s.kind === "User") return s.name === "system:anonymous" ? "anonymous" : "user";
  if (s.kind !== "Group") return "other";
  switch (s.name) {
    case "system:serviceaccounts":
      return "all_serviceaccounts";
    case `system:serviceaccounts:${self.namespace}`:
      return "self_namespace_serviceaccounts";
    case "system:authenticated":
      return "authenticated";
    case "system:unauthenticated":
      return "unauthenticated";
    case "system:masters":
      return "masters";
    default:
      if (s.name.startsWith("system:serviceaccounts:")) return "namespace_serviceaccounts";
      return s.name.startsWith("system:") ? "system_group" : "group";
  }
}

const SELF_CLASSES: ReadonlySet<SubjectClass> = new Set([
  "self_sa",
  "all_serviceaccounts",
  "self_namespace_serviceaccounts",
]);

interface ExpectedSubject {
  kind: "User" | "Group" | "ServiceAccount";
  name: string;
  namespace?: string;
}

interface BootstrapBinding {
  role: string;
  subjects: readonly ExpectedSubject[];
}

const U = (name: string): ExpectedSubject => ({ kind: "User", name });
const G = (name: string): ExpectedSubject => ({ kind: "Group", name });
const SA = (name: string, namespace = "kube-system"): ExpectedSubject => ({ kind: "ServiceAccount", name, namespace });
const own = (name: string, ...subjects: ExpectedSubject[]): [string, BootstrapBinding] => [
  name,
  { role: name, subjects },
];

// ClusterRoleBindings the apiserver reconciles at start (RBAC bootstrap policy) and the ones EKS installs, as exact
// (name → ClusterRole, subjects) shapes, pinned to the Kubernetes 1.33 / EKS defaults.
const BOOTSTRAP_BINDINGS: ReadonlyMap<string, BootstrapBinding> = new Map<string, BootstrapBinding>([
  own("cluster-admin", G("system:masters")),
  own("system:basic-user", G("system:authenticated")),
  own("system:discovery", G("system:authenticated")),
  own("system:public-info-viewer", G("system:authenticated"), G("system:unauthenticated")),
  own("system:service-account-issuer-discovery", G("system:serviceaccounts")),
  own("system:monitoring", G("system:monitoring")),
  own("system:node"),
  own("system:node-proxier", U("system:kube-proxy")),
  own("system:kube-controller-manager", U("system:kube-controller-manager")),
  own("system:kube-scheduler", U("system:kube-scheduler")),
  own("system:volume-scheduler", U("system:kube-scheduler")),
  own("system:kube-dns", SA("kube-dns")),
  own("system:coredns", SA("coredns")),
  own("aws-node", SA("aws-node")),
  own("eks:addon-manager", U("eks:addon-manager")),
  ["eks:addon-cluster-admin", { role: "cluster-admin", subjects: [U("eks:addon-manager")] }],
  own("eks:az-poller", U("eks:az-poller")),
  own("eks:certificate-controller", U("eks:certificate-controller")),
  own("eks:cloud-controller-manager", U("eks:cloud-controller-manager")),
  own("eks:fargate-manager", U("eks:fargate-manager")),
  own("eks:fargate-scheduler", U("eks:fargate-scheduler")),
  own("eks:k8s-metrics", U("eks:k8s-metrics")),
  own("eks:kube-proxy-windows", G("eks:kube-proxy-windows")),
  own("eks:node-manager", U("eks:node-manager")),
  own("eks:nodewatcher", U("eks:nodewatcher")),
  own("eks:pod-identity-mutating-webhook", U("eks:pod-identity-mutating-webhook")),
  own("eks:service-operations", U("eks:service-operations")),
  own("eks:tagging-controller", U("eks:tagging-controller")),
  own("eks:network-policy-controller", U("eks:network-policy-controller")),
  own("eks:extension-metrics-manager", U("eks:extension-metrics-manager")),
  own("eks:vpc-resource-controller", SA("eks-vpc-resource-controller")),
  [
    "eks:podsecuritypolicy:authenticated",
    { role: "eks:podsecuritypolicy:privileged", subjects: [G("system:authenticated")] },
  ],
]);
const CONTROLLER_PREFIX = "system:controller:";

// Operators whose job is the very grant V-012 grades: the Secrets a secret-syncing or certificate controller reads
// cluster-wide, the wildcard a GitOps controller applies manifests with.
interface WellKnownOperator {
  id: string;
  // Exact namespaces the upstream chart is installed into: never a wildcard, so a copied ServiceAccount elsewhere
  // in the cluster earns nothing.
  namespaces: readonly string[];
  service_accounts: readonly string[];
}
const WELL_KNOWN_OPERATORS: readonly WellKnownOperator[] = [
  {
    id: "external_secrets",
    namespaces: ["external-secrets", "external-secrets-system"],
    service_accounts: ["external-secrets", "external-secrets-cert-controller", "external-secrets-webhook"],
  },
  {
    id: "cert_manager",
    namespaces: ["cert-manager"],
    service_accounts: [
      "cert-manager",
      "cert-manager-cainjector",
      "cert-manager-webhook",
      "cert-manager-startupapicheck",
    ],
  },
  {
    id: "kube_state_metrics",
    namespaces: [
      "kube-system",
      "monitoring",
      "kube-prometheus-stack",
      "prometheus",
      "observability",
      "kube-state-metrics",
    ],
    service_accounts: ["kube-state-metrics"],
  },
  {
    id: "argocd",
    namespaces: ["argocd"],
    service_accounts: [
      "argocd-application-controller",
      "argocd-applicationset-controller",
      "argocd-server",
      "argocd-repo-server",
      "argocd-notifications-controller",
    ],
  },
  {
    id: "keda",
    namespaces: ["keda"],
    service_accounts: ["keda-operator", "keda-metrics-server", "keda-admission-webhooks"],
  },
  {
    id: "aws_load_balancer_controller",
    namespaces: ["kube-system"],
    service_accounts: ["aws-load-balancer-controller"],
  },
  { id: "ebs_csi", namespaces: ["kube-system"], service_accounts: ["ebs-csi-controller-sa", "ebs-csi-node-sa"] },
  { id: "efs_csi", namespaces: ["kube-system"], service_accounts: ["efs-csi-controller-sa", "efs-csi-node-sa"] },
  { id: "external_dns", namespaces: ["external-dns", "kube-system"], service_accounts: ["external-dns"] },
  { id: "velero", namespaces: ["velero"], service_accounts: ["velero"] },
];

// The one operator every subject of a binding belongs to, or nothing: a User or Group beside the operator's
// ServiceAccount, a ServiceAccount outside the table, or two operators in one binding all yield nothing.
export function wellKnownOperator(subjects: readonly Subject[]): string | undefined {
  let found: string | undefined;
  for (const s of subjects) {
    if (s.kind !== "ServiceAccount" || s.namespace === undefined) return undefined;
    const ns = s.namespace;
    const op = WELL_KNOWN_OPERATORS.find((o) => o.service_accounts.includes(s.name) && o.namespaces.includes(ns));
    if (op === undefined || (found !== undefined && found !== op.id)) return undefined;
    found = op.id;
  }
  return found;
}

const K8S_CONTROLLERS = [
  "attachdetach-controller",
  "bootstrap-signer",
  "certificate-controller",
  "clusterrole-aggregation-controller",
  "cronjob-controller",
  "daemon-set-controller",
  "deployment-controller",
  "disruption-controller",
  "endpoint-controller",
  "endpointslice-controller",
  "endpointslicemirroring-controller",
  "ephemeral-volume-controller",
  "expand-controller",
  "generic-garbage-collector",
  "horizontal-pod-autoscaler",
  "job-controller",
  "legacy-service-account-token-cleaner",
  "namespace-controller",
  "node-controller",
  "persistent-volume-binder",
  "pod-garbage-collector",
  "pv-protection-controller",
  "pvc-protection-controller",
  "replicaset-controller",
  "replication-controller",
  "resourcequota-controller",
  "root-ca-cert-publisher",
  "route-controller",
  "selinux-warning-controller",
  "service-account-controller",
  "service-cidrs-controller",
  "service-controller",
  "statefulset-controller",
  "storage-version-migrator-controller",
  "token-cleaner",
  "ttl-after-finished-controller",
  "ttl-controller",
  "validatingadmissionpolicy-status-controller",
  "volumeattributesclass-protection-controller",
] as const;

// ClusterRoles the apiserver reconciles (kubernetes.io/bootstrapping=rbac-defaults), by exact name.
export const K8S_DEFAULT_CLUSTER_ROLES: ReadonlySet<string> = new Set([
  "admin",
  "edit",
  "view",
  "cluster-admin",
  "system:aggregate-to-admin",
  "system:aggregate-to-edit",
  "system:aggregate-to-view",
  "system:auth-delegator",
  "system:basic-user",
  "system:certificates.k8s.io:certificatesigningrequests:nodeclient",
  "system:certificates.k8s.io:certificatesigningrequests:selfnodeclient",
  "system:certificates.k8s.io:kube-apiserver-client-approver",
  "system:certificates.k8s.io:kube-apiserver-client-kubelet-approver",
  "system:certificates.k8s.io:kubelet-serving-approver",
  "system:certificates.k8s.io:legacy-unknown-approver",
  "system:coredns",
  "system:discovery",
  "system:heapster",
  "system:kube-aggregator",
  "system:kube-controller-manager",
  "system:kube-dns",
  "system:kube-scheduler",
  "system:kubelet-api-admin",
  "system:monitoring",
  "system:node",
  "system:node-bootstrapper",
  "system:node-problem-detector",
  "system:node-proxier",
  "system:persistent-volume-provisioner",
  "system:public-info-viewer",
  "system:service-account-issuer-discovery",
  "system:volume-scheduler",
  ...K8S_CONTROLLERS.map((c) => `${CONTROLLER_PREFIX}${c}`),
]);

// ClusterRoles EKS installs, by exact name.
export const EKS_DEFAULT_CLUSTER_ROLES: ReadonlySet<string> = new Set([
  "aws-node",
  "eks:addon-manager",
  "eks:az-poller",
  "eks:certificate-controller",
  "eks:cloud-controller-manager",
  "eks:cloud-provider-extraction-migration",
  "eks:extension-metrics-manager",
  "eks:fargate-manager",
  "eks:fargate-scheduler",
  "eks:k8s-metrics",
  "eks:kube-proxy-windows",
  "eks:network-policy-controller",
  "eks:node-bootstrapper",
  "eks:node-manager",
  "eks:nodewatcher",
  "eks:pod-identity-mutating-webhook",
  "eks:podsecuritypolicy:privileged",
  "eks:service-operations",
  "eks:tagging-controller",
  "eks:vpc-resource-controller",
]);

// EKS ClusterRoles that are platform defaults only in the exact shape EKS ships: their reduced rules, and the one
// subject EKS binds each to. Wider rules, or any other subject, are judged.
const SHIPPED_EKS_ROLES: ReadonlyMap<string, { rules: string; subject: string }> = new Map([
  [
    "eks:kms-storage-migrator",
    {
      rules: JSON.stringify([
        { api_groups: ["core"], resources: ["configmaps", "secrets"], verbs: ["get", "list", "patch", "watch"] },
        { api_groups: ["coordination.k8s.io"], resources: ["leases"], verbs: ["create", "get", "list", "watch"] },
        { api_groups: ["coordination.k8s.io"], resources: ["leases"], verbs: ["update"], names: 1 },
      ]),
      // A subject as subjectKey writes it: kind, namespace (none for a User), name.
      subject: "User||eks:kms-storage-migrator",
    },
  ],
]);

function shippedRules(rules: readonly Rule[]): string {
  return JSON.stringify(
    rules.map((rule) => ({
      api_groups: tokens((rule.apiGroups ?? []).map((g) => (g === "" ? "core" : g))),
      resources: tokens(rule.resources),
      verbs: tokens(rule.verbs),
      ...((rule.nonResourceURLs ?? []).length > 0 ? { urls: tokens(rule.nonResourceURLs) } : {}),
      ...((rule.resourceNames ?? []).length > 0 ? { names: (rule.resourceNames ?? []).length } : {}),
    })),
  );
}

function subjectKey(s: Pick<Subject, "kind" | "name" | "namespace">): string {
  return `${s.kind}|${s.namespace ?? ""}|${s.name}`;
}

function sameSubjects(actual: readonly Subject[], expected: readonly ExpectedSubject[]): boolean {
  if (actual.length !== expected.length) return false;
  return actual.map(subjectKey).sort().join("\n") === expected.map(subjectKey).sort().join("\n");
}

// The binding is one the platform reconciles: a ClusterRoleBinding of an exact bootstrap shape, or the
// `system:controller:<x>` → `system:controller:<x>` → kube-system/<x> shape (whose ClusterRole is judged on its own).
export function bootstrapDefault(
  kind: "ClusterRoleBinding" | "RoleBinding",
  name: string,
  roleRef: { kind: string; name: string },
  subjects: readonly Subject[],
): boolean {
  if (kind !== "ClusterRoleBinding" || roleRef.kind !== "ClusterRole") return false;
  const expected =
    BOOTSTRAP_BINDINGS.get(name) ??
    (name.startsWith(CONTROLLER_PREFIX) && K8S_DEFAULT_CLUSTER_ROLES.has(name)
      ? { role: name, subjects: [SA(name.slice(CONTROLLER_PREFIX.length))] }
      : undefined);
  if (expected === undefined || expected.role !== roleRef.name) return false;
  return sameSubjects(subjects, expected.subjects);
}

const SA_GROUP_PREFIX = "system:serviceaccounts:";

// One subject's join key: a service account by (namespace, name), a user or group by name, and the
// `system:serviceaccounts:<ns>` group by its namespace key, so a namespace name never appears literally.
function subjectJoin(s: Subject, bindingNamespace: string | undefined, ctx: RunCtx): JsonValue {
  if (s.kind === "ServiceAccount") {
    const ns = s.namespace || bindingNamespace;
    return ns === undefined ? {} : saKey(ctx.policy, ns, s.name);
  }
  if (s.kind === "User") return { user: userKey(ctx.policy, s.name) };
  if (s.kind !== "Group") return {};
  if (s.name.startsWith(SA_GROUP_PREFIX)) {
    return { ns_group: reservedOrKeyed(ctx.policy, s.name.slice(SA_GROUP_PREFIX.length), K8S_RESERVED_NS_RE) };
  }
  return { group: groupKey(ctx.policy, s.name) };
}

function bindingDraft(kind: "ClusterRoleBinding" | "RoleBinding", b: Binding, ctx: RunCtx): ItemDraft {
  const r = reduceMeta(b.metadata, ctx.policy);
  const subjectList = b.subjects ?? [];
  const bindingNamespace = kind === "RoleBinding" ? b.metadata.namespace : undefined;
  const classes = subjectList.map((s) => subjectClass(s, ctx.self, bindingNamespace));
  const subjects: JsonValue[] = [];
  const joins: JsonValue[] = [];
  subjectList.forEach((s, i) => {
    joins.push(subjectJoin(s, bindingNamespace, ctx));
    r.untrusted[`material.subjects[${i}].name`] = truncate(s.name);
    if (s.namespace !== undefined) r.untrusted[`material.subjects[${i}].namespace`] = truncate(s.namespace);
    subjects.push({ kind: tokenOr(s.kind, "Unknown"), class: classes[i] ?? "other" });
  });
  r.untrusted["material.role_ref.name"] = truncate(b.roleRef.name);
  const shippedRole = b.roleRef.kind === "ClusterRole" ? SHIPPED_EKS_ROLES.get(b.roleRef.name) : undefined;
  if (shippedRole !== undefined) {
    r.volatile.shipped_subjects =
      subjectList.length > 0 && subjectList.every((s) => subjectKey(s) === shippedRole.subject);
  }
  if (
    kind === "ClusterRoleBinding" &&
    b.metadata.name === DEFEND &&
    b.metadata.namespace === undefined &&
    isDeepStrictEqual(b.roleRef, DEFEND_REF) &&
    isDeepStrictEqual(subjectList, DEFEND_SUBJECTS)
  )
    r.volatile.defend_access_h = ctx.policy.keyring.hash(DEFEND);
  const isSelfBinding = kind === "ClusterRoleBinding" && b.metadata.name === ctx.self.cluster_role_binding;
  const operator = wellKnownOperator(subjectList);
  // The referenced role's identity as the normaliser keys it (`<cluster>:<stable_id>`): a Role lives in the binding's
  // namespace, a ClusterRole is cluster-scoped.
  const roleNamespace = b.roleRef.kind === "Role" ? b.metadata.namespace : undefined;
  const roleIdentity = `${ctx.scope.cluster}:${stableId(ctx.scope.cluster, b.roleRef.kind, b.roleRef.name, roleNamespace)}`;
  Object.assign(r.material, {
    scope: kind === "ClusterRoleBinding" ? "Cluster" : "Namespace",
    role_ref: {
      kind: tokenOr(b.roleRef.kind, "Unknown"),
      name_h: ctx.policy.keyring.hash(roleIdentity),
      is_cluster_admin: b.roleRef.name === "cluster-admin",
      is_system: b.roleRef.name.startsWith("system:"),
      is_self_reader: b.roleRef.kind === "ClusterRole" && b.roleRef.name === ctx.self.cluster_role,
    },
    subjects,
    subject_count: subjects.length,
    binds_self_sa: classes.includes("self_sa"),
    binds_self_via_group: classes.some((c) => c === "all_serviceaccounts" || c === "self_namespace_serviceaccounts"),
    binds_self: classes.some((c) => SELF_CLASSES.has(c)),
    binds_authenticated: classes.includes("authenticated"),
    binds_unauthenticated: classes.includes("unauthenticated") || classes.includes("anonymous"),
    binds_masters: classes.includes("masters"),
    // Colour: the name starts with `system:`. Exemption is `bootstrap_default`, the exact reconciled shape.
    system_named: b.metadata.name.startsWith("system:"),
    bootstrap_default: bootstrapDefault(kind, b.metadata.name, b.roleRef, subjectList),
    is_self_binding: isSelfBinding,
    is_self_namespace: kind === "RoleBinding" && b.metadata.namespace === ctx.self.namespace,
    ...(operator === undefined ? {} : { operator }),
  });
  // The attack graph's join keys (src/collectors/k8s/keys.ts). Volatile: a binding's ahash does not move for them.
  r.volatile.join = {
    ...(kind === "RoleBinding" && b.metadata.namespace !== undefined
      ? { ns: reservedOrKeyed(ctx.policy, b.metadata.namespace, K8S_RESERVED_NS_RE) }
      : {}),
    subjects: joins,
  };
  return {
    ...r,
    kind: "k8s.rbac_binding",
    resource_type: resourceType(RBAC_API, kind),
    stable_id: stableId(ctx.scope.cluster, kind, b.metadata.name, b.metadata.namespace),
    asset_class: "identity",
  };
}

export const clusterRoleBindingsSpec: KindSpec<Binding> = {
  kind: "k8s.rbac_binding",
  api: "k8s:rbac.authorization.k8s.io/v1/clusterrolebindings",
  path: "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
  schema: Binding,
  reduce: (b, _p, ctx) => bindingDraft("ClusterRoleBinding", b, ctx),
};

export const roleBindingsSpec: KindSpec<Binding> = {
  kind: "k8s.rbac_binding",
  api: "k8s:rbac.authorization.k8s.io/v1/rolebindings",
  path: "/apis/rbac.authorization.k8s.io/v1/rolebindings",
  schema: Binding,
  reduce: (b, _p, ctx) => bindingDraft("RoleBinding", b, ctx),
};

const Rule = z.looseObject({
  apiGroups: z.array(z.string()).optional(),
  resources: z.array(z.string()).optional(),
  verbs: z.array(z.string()).default([]),
  resourceNames: z.array(z.string()).optional(),
  nonResourceURLs: z.array(z.string()).optional(),
});
type Rule = z.infer<typeof Rule>;

export function isChartGateRole(kind: string, name: string, rules: readonly Rule[], aggregated: boolean): boolean {
  return kind === "ClusterRole" && name === gateRole.name && !aggregated && isDeepStrictEqual(rules, gateRole.rules);
}

// `rules` is `[]PolicyRule` with no `omitempty` in k8s.io/api/rbac/v1, so an empty rule set serialises as an explicit
// `null` on every cluster — EKS's own `eks:extension-metrics-apiserver` and two stock Helm charts do it.
const Role = K8sObject.extend({
  rules: z
    .array(Rule)
    .nullish()
    .transform((r) => r ?? undefined),
  aggregationRule: z.unknown().optional(),
});
type Role = z.infer<typeof Role>;

const READ = new Set(["get", "list", "watch", "*"]);
const EXEC = new Set(["pods/exec", "pods/attach", "pods/portforward", "pods/*", "*"]);

function coreGroup(r: Rule): boolean {
  const g = r.apiGroups ?? [];
  return g.length === 0 || g.includes("") || g.includes("*");
}

export interface RoleFacts {
  wildcard_verbs: boolean;
  wildcard_resources: boolean;
  secrets_read: boolean;
  pods_exec: boolean;
  escalate: boolean;
  bind: boolean;
  impersonate: boolean;
}

export function roleFacts(rules: readonly Rule[]): RoleFacts {
  const f: RoleFacts = {
    wildcard_verbs: false,
    wildcard_resources: false,
    secrets_read: false,
    pods_exec: false,
    escalate: false,
    bind: false,
    impersonate: false,
  };
  for (const r of rules) {
    const verbs = new Set(r.verbs);
    const res = r.resources ?? [];
    const anyVerb = verbs.has("*");
    if (anyVerb) f.wildcard_verbs = true;
    if (res.includes("*")) f.wildcard_resources = true;
    if (coreGroup(r) && (res.includes("secrets") || res.includes("*")) && [...verbs].some((v) => READ.has(v))) {
      f.secrets_read = true;
    }
    if (coreGroup(r) && res.some((x) => EXEC.has(x)) && (anyVerb || verbs.has("create"))) f.pods_exec = true;
    if (verbs.has("escalate") || anyVerb) f.escalate = true;
    if (verbs.has("bind") || anyVerb) f.bind = true;
    if (verbs.has("impersonate") || anyVerb) f.impersonate = true;
  }
  return f;
}

function roleDraft(kind: "ClusterRole" | "Role", role: Role, ctx: RunCtx): ItemDraft {
  const r = reduceMeta(role.metadata, ctx.policy);
  const rules = role.rules ?? [];
  const reduced: JsonValue[] = rules.map((rule, i) => {
    (rule.resourceNames ?? []).forEach((n, j) => {
      r.untrusted[`material.rules[${i}].resource_names[${j}]`] = truncate(n);
    });
    return {
      api_groups: tokens((rule.apiGroups ?? []).map((g) => (g === "" ? "core" : g))),
      resources: tokens(rule.resources),
      verbs: tokens(rule.verbs),
      non_resource_urls: tokens(rule.nonResourceURLs),
      resource_names_count: (rule.resourceNames ?? []).length,
    };
  });
  const name = role.metadata.name;
  Object.assign(r.material, {
    scope: kind === "ClusterRole" ? "Cluster" : "Namespace",
    is_cluster_admin: kind === "ClusterRole" && name === "cluster-admin",
    // Colour: the prefixes. Exemption is the exact default name.
    is_system: name.startsWith("system:"),
    is_eks_managed: name.startsWith("eks:"),
    is_k8s_default: kind === "ClusterRole" && K8S_DEFAULT_CLUSTER_ROLES.has(name),
    is_eks_default: kind === "ClusterRole" && EKS_DEFAULT_CLUSTER_ROLES.has(name),
    is_self_reader: kind === "ClusterRole" && name === ctx.self.cluster_role,
    is_self_named: name.startsWith("wardensec-"),
    aggregation_rule: role.aggregationRule !== undefined,
    rules_count: rules.length,
    rules: reduced,
    ...roleFacts(rules),
  });
  // Volatile, so a reader of this shape moves no record's material hash.
  if (
    kind === "ClusterRole" &&
    name === DEFEND &&
    role.metadata.namespace === undefined &&
    role.aggregationRule === undefined &&
    DEFEND_RULES.some((shipped) => isDeepStrictEqual(rules, shipped))
  )
    r.volatile.defend_access_h = ctx.policy.keyring.hash(DEFEND);
  if (isChartGateRole(kind, name, rules, role.aggregationRule !== undefined)) r.volatile.chart_gate_role = true;
  const shipped = kind === "ClusterRole" ? SHIPPED_EKS_ROLES.get(name) : undefined;
  if (shipped !== undefined && shippedRules(rules) === shipped.rules) r.volatile.shipped = true;
  return {
    ...r,
    kind: "k8s.rbac_role",
    resource_type: resourceType(RBAC_API, kind),
    stable_id: stableId(ctx.scope.cluster, kind, name, role.metadata.namespace),
    asset_class: "identity",
  };
}

export const clusterRolesSpec: KindSpec<Role> = {
  kind: "k8s.rbac_role",
  api: "k8s:rbac.authorization.k8s.io/v1/clusterroles",
  path: "/apis/rbac.authorization.k8s.io/v1/clusterroles",
  schema: Role,
  reduce: (role, _p, ctx) => roleDraft("ClusterRole", role, ctx),
};

export const rolesSpec: KindSpec<Role> = {
  kind: "k8s.rbac_role",
  api: "k8s:rbac.authorization.k8s.io/v1/roles",
  path: "/apis/rbac.authorization.k8s.io/v1/roles",
  schema: Role,
  reduce: (role, _p, ctx) => roleDraft("Role", role, ctx),
};
