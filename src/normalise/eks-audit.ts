// Kubernetes identity at the boundary: which kind of identity made an audited request, decided by what the
// authenticator attached to it, never by a name prefix.

export const IDENTITY_CLASSES = [
  "anonymous",
  "iam_mapped",
  "node",
  "service_account",
  "control_plane",
  "other",
] as const;
export type IdentityClass = (typeof IDENTITY_CLASSES)[number];

// The client-written user agent reduced to the control-plane components the list names, and nothing else. Carried as a
// class, never as a trust on its own: it matters only beside an exact username, no IAM and no impersonation.
export const AGENT_CLASSES = ["controller_manager", "scheduler", "apiserver", "other"] as const;
export type AgentClass = (typeof AGENT_CLASSES)[number];

// The credential the API server recorded for a request, by the kind its credential id names: a service-account token
// (`JTI=`), a client certificate (`X509SHA256=`), or neither. The API server writes it, so unlike the agent the caller
// cannot choose it.
export const CREDENTIAL_TYPES = ["service_account_token", "client_certificate", "other"] as const;
export type CredentialType = (typeof CREDENTIAL_TYPES)[number];

// The controller manager's per-controller identities (`--use-service-account-credentials`, upstream's controller
// names).
const CONTROLLER_SERVICE_ACCOUNTS: readonly string[] = [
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
  "service-account-controller",
  "service-cidrs-controller",
  "service-controller",
  "statefulset-controller",
  "token-cleaner",
  "ttl-after-finished-controller",
  "ttl-controller",
  "validatingadmissionpolicy-status-controller",
];

// The identities EKS runs its own components as, the users its bootstrap ClusterRoleBindings name
// (collectors/k8s/rbac.ts BOOTSTRAP_BINDINGS).
const EKS_COMPONENT_USERS: readonly string[] = [
  "eks:addon-manager",
  "eks:az-poller",
  "eks:certificate-controller",
  "eks:cloud-controller-manager",
  "eks:fargate-manager",
  "eks:fargate-scheduler",
  "eks:k8s-metrics",
  "eks:node-manager",
  "eks:nodewatcher",
  "eks:pod-identity-mutating-webhook",
  "eks:service-operations",
  "eks:tagging-controller",
  "eks:network-policy-controller",
  "eks:extension-metrics-manager",
];

const IAM_COMPONENTS: ReadonlySet<string> = new Set(["eks:addon-manager"]);

// Exact username → the agent class its requests must carry. Never a prefix, never a pattern.
export const CONTROL_PLANE_IDENTITIES: ReadonlyMap<string, AgentClass> = new Map<string, AgentClass>([
  ["system:kube-controller-manager", "controller_manager"],
  ["system:kube-scheduler", "scheduler"],
  ["system:apiserver", "apiserver"],
  ...CONTROLLER_SERVICE_ACCOUNTS.map((sa): [string, AgentClass] => [
    `system:serviceaccount:kube-system:${sa}`,
    "controller_manager",
  ]),
  ...EKS_COMPONENT_USERS.map((u): [string, AgentClass] => [u, "other"]),
]);

const CONTROLLER_PREFIX = "system:serviceaccount:kube-system:";
const CERTIFICATE_USERS: ReadonlySet<string> = new Set(["system:kube-controller-manager", "system:kube-scheduler"]);

// Whether a request carries the credential the component of that name authenticates with. A controller's account holds
// a token bound to no pod and no node; the scheduler and the controller manager itself hold a certificate of the
// cluster's CA. A stolen or minted token bound to a pod, or a Secret's token (which has no id), is neither. Unknown is
// not held: only an explicit false says a token is unbound. The other names are no service account's, so no token of
// one authenticates as them.
function componentCredential(user: string, raw: IdentityInput): boolean {
  if (user.startsWith(CONTROLLER_PREFIX))
    return raw.credential_type === "service_account_token" && raw.bound === false && raw.pod_bound === false;
  if (CERTIFICATE_USERS.has(user)) return raw.credential_type === "client_certificate" && raw.bound === false;
  return true;
}

export const ANONYMOUS_USER = "system:anonymous";
const NODE_PREFIX = "system:node:";
const SA_PREFIX = "system:serviceaccount:";
// The install's own namespace: the chart's admission guard (charts/wardensec/templates/admission-guard.yaml) fixes it,
// so the boundary may too.
export const SELF_NAMESPACE = "wardensec";
export const SELF_SA_PREFIX = `${SA_PREFIX}${SELF_NAMESPACE}:`;

// The fields of one audited request row the class reads.
export interface IdentityInput {
  username?: unknown;
  iam_mapped?: unknown;
  iam_other_account?: unknown;
  pod_bound?: unknown;
  bound?: unknown;
  credential_type?: unknown;
  impersonated?: unknown;
  agent_class?: unknown;
}

export function identityClass(raw: IdentityInput): IdentityClass {
  const user = typeof raw.username === "string" ? raw.username : "";
  const iam = raw.iam_mapped === true;
  // Unknown impersonation is impersonation: only an explicit false lets a row be control plane or a bound account.
  const impersonated = raw.impersonated !== false;
  if (user === ANONYMOUS_USER && !iam) return "anonymous";
  if (iam) {
    if (user.startsWith(NODE_PREFIX)) return "node";
    // EKS's add-on manager installs an add-on's workloads as a principal of EKS's own account, under a reserved name
    // an access entry cannot take. A principal of the cluster's own account under it is a mapping someone wrote and
    // stays judged, as does an impersonated request or one carrying another component's agent; so does any other
    // reserved name arriving through IAM, which no EKS component is seen to do. The rules judge again a principal the
    // cluster's own aws-auth or access entries map (rules/core/V-029.ts rows).
    if (
      IAM_COMPONENTS.has(user) &&
      raw.iam_other_account === true &&
      !impersonated &&
      raw.agent_class === CONTROL_PLANE_IDENTITIES.get(user)
    )
      return "control_plane";
    return "iam_mapped";
  }
  const agent = CONTROL_PLANE_IDENTITIES.get(user);
  if (agent !== undefined && !impersonated && raw.agent_class === agent && componentCredential(user, raw))
    return "control_plane";
  if (user.startsWith(SA_PREFIX) && raw.pod_bound === true && !impersonated) return "service_account";
  return "other";
}

export function agentClassOf(flags: {
  controller_manager: boolean;
  scheduler: boolean;
  apiserver: boolean;
}): AgentClass {
  if (flags.controller_manager) return "controller_manager";
  if (flags.scheduler) return "scheduler";
  if (flags.apiserver) return "apiserver";
  return "other";
}

export function credentialTypeOf(flags: { jwt: boolean; client_cert: boolean }): CredentialType {
  if (flags.jwt) return "service_account_token";
  if (flags.client_cert) return "client_certificate";
  return "other";
}

// The service account a TokenRequest mints for, as the username its token will authenticate as: the form
// `admission.managers` is written in, so V-029 matches the keyed hash of one against the other.
export function tokenSubject(namespace: unknown, name: unknown): string | undefined {
  if (typeof namespace !== "string" || typeof name !== "string" || namespace === "" || name === "") return undefined;
  return `${SA_PREFIX}${namespace}:${name}`;
}

// The one writer that fills a service-account-token Secret: the controller manager's token controller writes the token
// into every Secret of that type, and updates no other. The audit log never carries a Secret's type, so this write is
// what tells such a Secret from any other of the same namespace.
export const TOKEN_CONTROLLER = "system:kube-controller-manager";
export const SYSTEM_NAMESPACE = "kube-system";

export function fillsTokenSecret(
  raw: IdentityInput & { verb?: unknown; resource?: unknown; subresource?: unknown; namespace?: unknown },
): boolean {
  return (
    raw.username === TOKEN_CONTROLLER &&
    raw.verb === "update" &&
    raw.resource === "secrets" &&
    raw.subresource === undefined &&
    raw.namespace === SYSTEM_NAMESPACE &&
    identityClass(raw) === "control_plane"
  );
}

// Whether an impersonation target is one of the install's own service accounts.
export function impersonatesSelf(target: unknown): boolean {
  return typeof target === "string" && target.startsWith(SELF_SA_PREFIX) && target.length > SELF_SA_PREFIX.length;
}

// The node row's own class: a node claim through IAM, not impersonated, is `node` pending V-029's address check;
// anything else claiming a node name is `other`.
// The private address a node's name carries: `ip-10-0-1-5.<domain>` from an instance's private DNS name, or
// `fargate-ip-10-0-1-5.<domain>` from a Fargate session. The authenticator writes the name from the instance or session
// behind the credential, not from anything the caller sends. Undefined for a name that is the instance's resource name.
export function nodeNameAddress(username: string): string | undefined {
  const host = username.startsWith(NODE_PREFIX) ? username.slice(NODE_PREFIX.length) : username;
  const m = /^(?:fargate-)?ip-(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})(?:\.|$)/.exec(host);
  if (m === null) return undefined;
  const octets = m.slice(1, 5).map(Number);
  return octets.every((o) => o <= 255) ? octets.join(".") : undefined;
}

// The instance a node's name is, when the name is the instance's resource name (`i-0123456789abcdef0.<domain>`).
export function nodeNameInstance(username: string): string | undefined {
  const host = username.startsWith(NODE_PREFIX) ? username.slice(NODE_PREFIX.length) : username;
  return /^(i-[0-9a-f]{8,17})(?:\.|$)/.exec(host)?.[1];
}

export function nodeIdentityClass(raw: IdentityInput): "node" | "other" {
  const user = typeof raw.username === "string" ? raw.username : "";
  return user.startsWith(NODE_PREFIX) && raw.iam_mapped === true && raw.impersonated === false ? "node" : "other";
}

/** The target a classified request can name, from its API group and resource. */
export function auditTargetField(group: unknown, resource: unknown): "pod" | "workload" | "object" | undefined {
  if (group === undefined || group === "") return resource === "pods" ? "pod" : undefined;
  if (
    group === "apps" &&
    typeof resource === "string" &&
    ["deployments", "daemonsets", "statefulsets", "replicasets"].includes(resource)
  )
    return "workload";
  if (
    group === "rbac.authorization.k8s.io" &&
    typeof resource === "string" &&
    ["roles", "rolebindings", "clusterroles", "clusterrolebindings"].includes(resource)
  )
    return "object";
  if (group === "batch" && (resource === "jobs" || resource === "cronjobs")) return "workload";
  if (
    group === "admissionregistration.k8s.io" &&
    (resource === "mutatingwebhookconfigurations" || resource === "validatingwebhookconfigurations")
  )
    return "object";
  return undefined;
}
