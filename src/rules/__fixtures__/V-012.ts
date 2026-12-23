// Builders and scenarios for V-012 (cluster-admin surface): records shaped as the resident k8s collector emits them
// (collectors/k8s/{rbac,configmaps,metrics}.ts through normaliseK8sItem) and as KIND_SPECS emits eks.access_entry /
// eks.cluster, plus the eks event family. tools/gen-rule-fixtures.ts writes V012_FIXTURES to fixtures/rules/V-012.
// Nothing here names a real estate.
import type { z } from "zod";
import {
  EKS_DEFAULT_CLUSTER_ROLES,
  isChartGateRole,
  K8S_DEFAULT_CLUSTER_ROLES,
  roleFacts,
  type SubjectClass,
} from "../../collectors/k8s/rbac.js";
import type {
  ChangeRecord,
  EventRecord,
  EvidenceRecord,
  Finding,
  JsonValue,
  KeyedHash,
  RequestValue,
} from "../../model/index.js";
import { eidFor, findingIdFor, fingerprintFor, sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  CLUSTER,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  nextHandle,
  PRINCIPAL_H,
  PRINCIPAL_H2,
  REGION,
  REGION2,
  RUN_ID,
  receipt,
} from "./estate.js";

export const ADMIN_ROLE_H: KeyedHash = "77777777777777777777777777777777";
export const BREAKGLASS_USER_H: KeyedHash = "88888888888888888888888888888888";
export const NODE_ROLE_H: KeyedHash = "99999999999999999999999999999999";
export const DEPLOYER_ROLE_H: KeyedHash = "abababababababababababababababab";
export const CLUSTER_ADMIN_POLICY = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy";
export const ADMIN_POLICY = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy";
export const EDIT_POLICY = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy";
export const VIEW_POLICY = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy";

let strCounter = 100;
function str(): `STR#${number}` {
  strCounter += 1;
  return `STR#${strCounter}`;
}

type Material = Record<string, JsonValue>;
type Untrusted = Record<string, `STR#${number}`>;

interface K8sOpts {
  account?: string;
  cluster?: string;
}

// The normaliser's keyed identity of a k8s object: keyed("<cluster>:<stable_id>") — the fixture's stand-in hasher.
function identityHash(cluster: string, stableId: string): KeyedHash {
  return sha256Hex(`${cluster}:${stableId}`).slice(0, 32);
}

function k8sRecord(
  kind: "k8s.rbac_binding" | "k8s.rbac_role" | "k8s.aws_auth" | "k8s.metrics",
  api: string,
  resourceType: string,
  stableId: string,
  material: Material,
  volatile: Material,
  untrusted: Untrusted,
  opts: K8sOpts = {},
): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const cluster = opts.cluster ?? CLUSTER;
  const identity = `${cluster}:${stableId}`;
  return {
    eid: eidFor(kind, account, REGION2, identity),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stableId}`),
    kind,
    source: {
      api,
      account,
      region: REGION2,
      cluster,
      page: 1,
      response_sha256: sha256Hex(`page|${stableId}`),
      request: { limit: 500 },
    },
    resource: { type: resourceType, stable_id_h: identityHash(cluster, stableId), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile,
    untrusted,
    fingerprints: {},
    asset_class: "identity",
    collector_run_id: RUN_ID,
  };
}

export interface SubjectSpec {
  kind: "User" | "Group" | "ServiceAccount";
  class: SubjectClass;
}

export interface BindingSpec {
  scope?: "Cluster" | "Namespace";
  roleKind?: "ClusterRole" | "Role";
  // roleRef.name; defaults to cluster-admin / the reader / the binding's own name.
  role?: string;
  clusterAdmin?: boolean;
  systemRole?: boolean;
  selfReader?: boolean;
  subjects: SubjectSpec[];
  // The collector's exact reconciled bootstrap shape (rbac.ts bootstrapDefault); a `system:` name alone is colour.
  bootstrapDefault?: boolean;
  selfBinding?: boolean;
  // The collector's well-known operator id (rbac.ts WELL_KNOWN_OPERATORS) when every subject is that operator's SA.
  operator?: string;
}

const SELF_CLASSES: ReadonlySet<SubjectClass> = new Set([
  "self_sa",
  "all_serviceaccounts",
  "self_namespace_serviceaccounts",
]);

function k8sStableId(cluster: string, kind: string, name: string, namespace: string | undefined): string {
  return namespace === undefined ? `${cluster}/${kind}/${name}` : `${cluster}/${kind}/${namespace}/${name}`;
}

// k8s.rbac_binding as collectors/k8s/rbac.ts bindingDraft reduces it: subjects carry kind + class only, every name
// is an untrusted handle, the roleRef carries the keyed identity of the role it names.
export function bindingRecord(
  name: string,
  spec: BindingSpec,
  opts: K8sOpts & { namespace?: string } = {},
): EvidenceRecord {
  const cluster = opts.cluster ?? CLUSTER;
  const scope = spec.scope ?? "Cluster";
  const kind = scope === "Cluster" ? "ClusterRoleBinding" : "RoleBinding";
  const ns = scope === "Namespace" ? (opts.namespace ?? "apps") : undefined;
  const roleKind = spec.roleKind ?? "ClusterRole";
  const roleName = spec.role ?? (spec.clusterAdmin ? "cluster-admin" : spec.selfReader ? "wardensec-reader" : name);
  const classes = spec.subjects.map((s) => s.class);
  const untrusted: Untrusted = { "material.name": str(), "material.role_ref.name": str() };
  spec.subjects.forEach((_s, i) => {
    untrusted[`material.subjects[${i}].name`] = str();
  });
  if (ns !== undefined) untrusted["material.namespace"] = str();
  const material: Material = {
    labels_count: 0,
    annotations_count: 0,
    ...(ns === undefined ? {} : { system_namespace: ns === "kube-system" || ns === "kube-public" }),
    scope,
    role_ref: {
      kind: roleKind,
      name_h: identityHash(cluster, k8sStableId(cluster, roleKind, roleName, roleKind === "Role" ? ns : undefined)),
      is_cluster_admin: spec.clusterAdmin === true || roleName === "cluster-admin",
      is_system: spec.systemRole === true || roleName.startsWith("system:"),
      is_self_reader: spec.selfReader === true,
    },
    subjects: spec.subjects.map((s) => ({ kind: s.kind, class: s.class })),
    subject_count: spec.subjects.length,
    binds_self_sa: classes.includes("self_sa"),
    binds_self_via_group: classes.some((c) => c === "all_serviceaccounts" || c === "self_namespace_serviceaccounts"),
    binds_self: classes.some((c) => SELF_CLASSES.has(c)),
    binds_authenticated: classes.includes("authenticated"),
    binds_unauthenticated: classes.includes("unauthenticated") || classes.includes("anonymous"),
    binds_masters: classes.includes("masters"),
    system_named: name.startsWith("system:"),
    bootstrap_default: spec.bootstrapDefault === true,
    is_self_binding: spec.selfBinding === true,
    is_self_namespace: ns === "wardensec",
    ...(spec.operator === undefined ? {} : { operator: spec.operator }),
  };
  return k8sRecord(
    "k8s.rbac_binding",
    scope === "Cluster"
      ? "k8s:rbac.authorization.k8s.io/v1/clusterrolebindings"
      : "k8s:rbac.authorization.k8s.io/v1/rolebindings",
    `rbac.authorization.k8s.io/v1/${kind}`,
    k8sStableId(cluster, kind, name, ns),
    material,
    { uid: `uid-${name}`, created_at: "2026-09-01T00:00:00Z" },
    untrusted,
    opts,
  );
}

export interface RawRuleSpec {
  apiGroups?: string[];
  resources?: string[];
  verbs: string[];
  nonResourceURLs?: string[];
  resourceNames?: string[];
}

export interface RoleSpec {
  scope?: "Cluster" | "Namespace";
  rules: RawRuleSpec[];
  clusterAdmin?: boolean;
  selfReader?: boolean;
  selfNamed?: boolean;
  aggregation?: boolean;
}

const tokens = (values: readonly string[] | undefined): string[] => [...(values ?? [])].sort();

// k8s.rbac_role as collectors/k8s/rbac.ts roleDraft reduces it: rules reduced per entry ("" -> "core"), the
// collector's roleFacts flags on top, resourceNames counted and quarantined; the platform-default facts come from
// the collector's exact name sets, the prefix facts from the name.
export function roleRecord(name: string, spec: RoleSpec, opts: K8sOpts & { namespace?: string } = {}): EvidenceRecord {
  const cluster = opts.cluster ?? CLUSTER;
  const scope = spec.scope ?? "Cluster";
  const kind = scope === "Cluster" ? "ClusterRole" : "Role";
  const ns = scope === "Namespace" ? (opts.namespace ?? "apps") : undefined;
  const untrusted: Untrusted = { "material.name": str() };
  if (ns !== undefined) untrusted["material.namespace"] = str();
  const reduced: JsonValue[] = spec.rules.map((r, i) => {
    (r.resourceNames ?? []).forEach((_n, j) => {
      untrusted[`material.rules[${i}].resource_names[${j}]`] = str();
    });
    return {
      api_groups: tokens((r.apiGroups ?? []).map((g) => (g === "" ? "core" : g))),
      resources: tokens(r.resources),
      verbs: tokens(r.verbs),
      non_resource_urls: tokens(r.nonResourceURLs),
      resource_names_count: (r.resourceNames ?? []).length,
    };
  });
  const material: Material = {
    labels_count: 0,
    annotations_count: 0,
    ...(ns === undefined ? {} : { system_namespace: false }),
    scope,
    is_cluster_admin: scope === "Cluster" && (spec.clusterAdmin === true || name === "cluster-admin"),
    is_system: name.startsWith("system:"),
    is_eks_managed: name.startsWith("eks:"),
    is_k8s_default: scope === "Cluster" && K8S_DEFAULT_CLUSTER_ROLES.has(name),
    is_eks_default: scope === "Cluster" && EKS_DEFAULT_CLUSTER_ROLES.has(name),
    is_self_reader: spec.selfReader === true,
    is_self_named: spec.selfNamed === true || name.startsWith("wardensec-"),
    aggregation_rule: spec.aggregation === true,
    rules_count: spec.rules.length,
    rules: reduced,
    ...roleFacts(spec.rules.map((r) => ({ ...r }))),
  };
  return k8sRecord(
    "k8s.rbac_role",
    scope === "Cluster" ? "k8s:rbac.authorization.k8s.io/v1/clusterroles" : "k8s:rbac.authorization.k8s.io/v1/roles",
    `rbac.authorization.k8s.io/v1/${kind}`,
    k8sStableId(cluster, kind, name, ns),
    material,
    {
      uid: `uid-${name}`,
      created_at: "2026-09-01T00:00:00Z",
      ...(isChartGateRole(
        kind,
        name,
        spec.rules.map((r) => ({ ...r })),
        spec.aggregation === true,
      )
        ? { chart_gate_role: true }
        : {}),
    },
    untrusted,
    opts,
  );
}

export interface AwsAuthEntrySpec {
  arn_h: KeyedHash | "invalid";
  groups: string[];
}

export interface AwsAuthSpec {
  roles?: AwsAuthEntrySpec[];
  users?: AwsAuthEntrySpec[];
  accounts_h?: KeyedHash[];
  parse_ok?: boolean;
}

// k8s.aws_auth as collectors/k8s/configmaps.ts awsAuthDraft reduces it: entries sorted by arn_h, masters precomputed.
export function awsAuthRecord(spec: AwsAuthSpec, opts: K8sOpts = {}): EvidenceRecord {
  const entries = (list: AwsAuthEntrySpec[] | undefined): { arn_h: string; groups: string[]; masters: boolean }[] =>
    [...(list ?? [])]
      .sort((a, b) => (a.arn_h < b.arn_h ? -1 : a.arn_h > b.arn_h ? 1 : 0))
      .map((e) => ({ arn_h: e.arn_h, groups: tokens(e.groups), masters: e.groups.includes("system:masters") }));
  const roles = entries(spec.roles);
  const users = entries(spec.users);
  const material: Material = {
    parse_ok: spec.parse_ok ?? true,
    map_roles: roles,
    map_users: users,
    map_accounts_h: [...(spec.accounts_h ?? [])].sort(),
    masters_count: [...roles, ...users].filter((e) => e.masters).length,
  };
  return k8sRecord(
    "k8s.aws_auth",
    "k8s:core/v1/configmaps",
    "v1/ConfigMap",
    `${opts.cluster ?? CLUSTER}/AwsAuth/kube-system/aws-auth`,
    material,
    {},
    {},
    opts,
  );
}

export interface MetricsSpec {
  legacy?: number;
  stale?: number;
  valid?: number;
}

// k8s.metrics as collectors/k8s/metrics.ts emits it: the legacy counters material, the valid-token and
// authentication totals volatile (normalise/kinds.ts).
export function metricsRecord(spec: MetricsSpec = {}, opts: K8sOpts = {}): EvidenceRecord {
  const legacy = spec.legacy ?? 0;
  return k8sRecord(
    "k8s.metrics",
    "k8s:metrics",
    "kube-apiserver/metrics",
    `${opts.cluster ?? CLUSTER}/Metrics/kube-apiserver`,
    {
      serviceaccount_legacy_tokens_total: legacy,
      serviceaccount_stale_tokens_total: spec.stale ?? 0,
      serviceaccount_legacy_auto_token_secrets_total: 0,
      serviceaccount_legacy_manual_secrets_total: 0,
      legacy_tokens_seen: legacy > 0,
    },
    { serviceaccount_valid_tokens_total: spec.valid ?? 0, authentication_attempts: 0 },
    {},
    opts,
  );
}

// The differ's record of a first observation: what a fixture carries so a delta-gated clause sees a NEW record.
export function newRecord(record: EvidenceRecord): ChangeRecord {
  return { eid: record.eid, kind: "NEW", changed_paths: [] };
}

interface EksOpts {
  account?: string;
  region?: string;
}

function eksRecord(
  kind: "eks.access_entry" | "eks.cluster",
  api: string,
  resourceType: string,
  stableId: string,
  material: Material,
  untrusted: Untrusted,
  opts: EksOpts = {},
): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  return {
    eid: eidFor(kind, account, region, stableId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stableId}`),
    kind,
    source: { api, account, region, page: 1, response_sha256: sha256Hex(`page|${stableId}`), request: {} },
    resource: { type: resourceType, stable_id_h: sha256Hex(stableId).slice(0, 32), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted,
    fingerprints: {},
    asset_class: kind === "eks.access_entry" ? "identity" : "none",
    collector_run_id: RUN_ID,
  };
}

export interface AccessPolicySpec {
  policyArn: string;
  scope: "cluster" | "namespace";
  // Reserved namespaces stay literal; any other is hashed by the normaliser and absent from the fixture.
  namespaces?: string[];
}

export interface AccessEntrySpec {
  principal_h: KeyedHash;
  type?: string;
  // Reserved groups (system:*) stay literal under kubernetesGroups.
  groups?: string[];
  // Non-reserved groups arrive hashed under kubernetesGroups_h.
  groups_h?: KeyedHash[];
  policies?: AccessPolicySpec[];
}

// eks.access_entry as KIND_SPECS emits it: principalArn hashed, AWS-owned policy ARNs literal, groups reserved-or-hashed.
export function accessEntryRecord(id: string, spec: AccessEntrySpec, opts: EksOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  const material: Material = {
    principalArn_h: spec.principal_h,
    type: spec.type ?? "STANDARD",
    ...(spec.groups !== undefined && spec.groups.length > 0 ? { kubernetesGroups: tokens(spec.groups) } : {}),
    ...(spec.groups_h !== undefined && spec.groups_h.length > 0 ? { kubernetesGroups_h: tokens(spec.groups_h) } : {}),
    accessPolicies: (spec.policies ?? []).map((p) => ({
      policyArn: p.policyArn,
      accessScope: { type: p.scope, ...(p.namespaces === undefined ? {} : { namespaces: tokens(p.namespaces) }) },
    })),
    createdAt: "2026-03-01T10:00:00Z",
    modifiedAt: "2026-08-15T12:30:00Z",
    username_h: sha256Hex(`u|${id}`).slice(0, 32),
  };
  const arn = `arn:aws:eks:${region}:${account}:access-entry/${CLUSTER}/role/${account}/${id}/00000000-0000-4000-8000-000000000000`;
  return eksRecord(
    "eks.access_entry",
    "eks:DescribeAccessEntry",
    "AWS::EKS::AccessEntry",
    arn,
    material,
    { "material.username": str() },
    opts,
  );
}

export interface EksClusterSpec {
  // undefined = the flag absent from DescribeCluster.
  bootstrapAdmin?: boolean;
  mode?: "API" | "API_AND_CONFIG_MAP" | "CONFIG_MAP";
  publicEndpoint?: boolean;
}

// eks.cluster as KIND_SPECS emits it (the V-012 slice: accessConfig).
export function eksClusterRecord(name: string, spec: EksClusterSpec = {}, opts: EksOpts = {}): EvidenceRecord {
  const accessConfig: Material = {
    ...(spec.mode === undefined ? {} : { authenticationMode: spec.mode }),
    ...(spec.bootstrapAdmin === undefined ? {} : { bootstrapClusterCreatorAdminPermissions: spec.bootstrapAdmin }),
  };
  const material: Material = {
    arn_h: sha256Hex(`arn|${name}`).slice(0, 32),
    version: "1.33",
    status: "ACTIVE",
    resourcesVpcConfig: {
      endpointPublicAccess: spec.publicEndpoint === true,
      endpointPrivateAccess: true,
      ...(spec.publicEndpoint === true ? { publicAccessCidrs: ["0.0.0.0/0"] } : {}),
    },
    ...(Object.keys(accessConfig).length === 0 ? {} : { accessConfig }),
  };
  const arn = `arn:aws:eks:${opts.region ?? REGION}:${opts.account ?? ACCOUNT}:cluster/${name}`;
  return eksRecord(
    "eks.cluster",
    "eks:DescribeCluster",
    "AWS::EKS::Cluster",
    arn,
    material,
    { "material.name": str() },
    opts,
  );
}

export interface EksEventOpts extends EventOpts {
  request?: Record<string, RequestValue>;
}

// An eks-family event (CreateAccessEntry / AssociateAccessPolicy / UpdateAccessEntry) with its allowlisted request fields.
export function eksEvent(opts: EksEventOpts = {}): EventRecord {
  const { request, ...rest } = opts;
  const e = event({ name: "CreateAccessEntry", source: "eks.amazonaws.com", ...rest });
  return { ...e, request: request ?? {} };
}

export const masters = (): SubjectSpec => ({ kind: "Group", class: "masters" });
export const group = (): SubjectSpec => ({ kind: "Group", class: "group" });
export const user = (): SubjectSpec => ({ kind: "User", class: "user" });
export const sa = (): SubjectSpec => ({ kind: "ServiceAccount", class: "serviceaccount" });
export const selfSa = (): SubjectSpec => ({ kind: "ServiceAccount", class: "self_sa" });
export const authenticated = (): SubjectSpec => ({ kind: "Group", class: "authenticated" });
export const anonymous = (): SubjectSpec => ({ kind: "User", class: "anonymous" });
export const unauthenticated = (): SubjectSpec => ({ kind: "Group", class: "unauthenticated" });
export const allSas = (): SubjectSpec => ({ kind: "Group", class: "all_serviceaccounts" });
export const nsSas = (): SubjectSpec => ({ kind: "Group", class: "namespace_serviceaccounts" });

export const WILDCARD: RawRuleSpec = { apiGroups: ["*"], resources: ["*"], verbs: ["*"] };
export const SECRETS_READ: RawRuleSpec = { apiGroups: [""], resources: ["secrets"], verbs: ["get", "list", "watch"] };
const VIEW_RULE: RawRuleSpec = { apiGroups: [""], resources: ["pods", "configmaps"], verbs: ["get", "list", "watch"] };
// The garbage collector's real shape: every resource, no wildcard verb (a platform default that reads secrets).
const GC_RULE: RawRuleSpec = {
  apiGroups: ["*"],
  resources: ["*"],
  verbs: ["delete", "get", "list", "patch", "update", "watch"],
};
// eks:addon-manager's escalate/bind shape.
const ADDON_MANAGER_RULES: RawRuleSpec[] = [
  { apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles", "roles"], verbs: ["escalate", "bind"] },
  { apiGroups: ["apps"], resources: ["daemonsets", "deployments"], verbs: ["*"] },
];

// The rbac + aws-auth + metrics side of one cluster: nine flagged bindings, four flagged roles, two aws-auth
// masters entries, legacy tokens in use; the reconciled bootstrap set, the platform's exact defaults and the
// namespaced shapes alongside.
export function v012RbacEstate(): EvidenceRecord[] {
  return [
    bindingRecord("platform-admins", { clusterAdmin: true, subjects: [group()] }),
    bindingRecord("everyone-admin", { clusterAdmin: true, subjects: [authenticated()] }),
    bindingRecord("all-sas-admin", { clusterAdmin: true, subjects: [allSas(), sa()] }),
    bindingRecord("anon-view", { role: "view", subjects: [anonymous(), unauthenticated()] }),
    bindingRecord("everyone-edit", { role: "view", subjects: [authenticated()] }),
    bindingRecord(
      "ns-admin",
      { scope: "Namespace", clusterAdmin: true, subjects: [user()] },
      { namespace: "payments" },
    ),
    // A `system:` name outside the reconciled set is graded on its grant.
    bindingRecord("system:evil", { clusterAdmin: true, subjects: [user()] }),
    // Admin through a wildcard ClusterRole: as admin as cluster-admin.
    bindingRecord("gitops-admins", { role: "gitops-controller", subjects: [group()] }),
    // Every authenticated principal reads every secret: CRITICAL through the joined role.
    bindingRecord("everyone-secrets", { role: "secret-sync", subjects: [authenticated()] }),
    bindingRecord("system:basic-user", { systemRole: true, subjects: [authenticated()], bootstrapDefault: true }),
    bindingRecord("system:public-info-viewer", {
      systemRole: true,
      subjects: [authenticated(), unauthenticated()],
      bootstrapDefault: true,
    }),
    bindingRecord("cluster-admin", { clusterAdmin: true, subjects: [masters()], bootstrapDefault: true }),
    bindingRecord("wardensec-reader", { selfReader: true, subjects: [selfSa()], selfBinding: true }),
    bindingRecord(
      "payments-deployer",
      { scope: "Namespace", roleKind: "Role", role: "deployer", subjects: [user()] },
      { namespace: "payments" },
    ),
    roleRecord("gitops-controller", { rules: [WILDCARD] }),
    roleRecord("secret-sync", { rules: [SECRETS_READ] }),
    roleRecord("rbac-manager", {
      rules: [
        { apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterroles"], verbs: ["escalate"] },
        { apiGroups: ["rbac.authorization.k8s.io"], resources: ["clusterrolebindings"], verbs: ["bind"] },
      ],
    }),
    roleRecord("debugger", { rules: [{ apiGroups: [""], resources: ["pods/exec"], verbs: ["create"] }] }),
    roleRecord("system:controller:expand-controller", { rules: [SECRETS_READ] }),
    roleRecord("eks:addon-manager", { rules: ADDON_MANAGER_RULES }),
    roleRecord("cluster-admin", { clusterAdmin: true, rules: [WILDCARD] }),
    roleRecord("wardensec-reader", {
      selfReader: true,
      rules: [{ apiGroups: [""], resources: ["pods"], verbs: ["get", "list"] }],
    }),
    roleRecord("edit", { aggregation: true, rules: [SECRETS_READ] }),
    roleRecord("db-creds-reader", {
      rules: [{ apiGroups: [""], resources: ["secrets"], verbs: ["get", "list"], resourceNames: ["db-creds"] }],
    }),
    roleRecord("ns-admin", { scope: "Namespace", rules: [WILDCARD] }, { namespace: "payments" }),
    roleRecord("view", { rules: [VIEW_RULE] }),
    awsAuthRecord({
      roles: [
        { arn_h: NODE_ROLE_H, groups: ["system:bootstrappers", "system:nodes"] },
        { arn_h: ADMIN_ROLE_H, groups: ["system:masters"] },
      ],
      users: [{ arn_h: BREAKGLASS_USER_H, groups: ["system:masters"] }],
    }),
    metricsRecord({ legacy: 3, stale: 1, valid: 40 }),
  ];
}

// The first observation of the rbac estate's counter (the legacy clause is delta-gated).
export function v012RbacChanges(): ChangeRecord[] {
  return [newRecord(metricsRecord({ legacy: 3, stale: 1, valid: 40 }))];
}

// The scanner's own RBAC widened, and a platform-named wildcard: shapes that must not pass silently.
export function v012SelfWidenedEstate(): EvidenceRecord[] {
  return [
    bindingRecord("wardensec-reader", { clusterAdmin: true, subjects: [selfSa()], selfBinding: true }),
    roleRecord("wardensec-reader", { selfReader: true, rules: [SECRETS_READ] }),
    // An `eks:` name does not exempt a wildcard grant.
    roleRecord("eks:az-poller", { rules: [WILDCARD] }),
    // A bootstrap name whose subjects moved is not the reconciled shape.
    bindingRecord("system:basic-user", { systemRole: true, subjects: [authenticated(), anonymous()] }),
  ];
}

// The EKS control-plane side: access entries and the clusters' bootstrap creator flag.
export function v012EksEstate(): EvidenceRecord[] {
  return [
    accessEntryRecord("platform-admin", {
      principal_h: ADMIN_ROLE_H,
      groups: ["system:masters"],
      policies: [{ policyArn: CLUSTER_ADMIN_POLICY, scope: "cluster" }],
    }),
    accessEntryRecord("app-deployer", {
      principal_h: DEPLOYER_ROLE_H,
      groups_h: [sha256Hex("g|deployers").slice(0, 32)],
      policies: [{ policyArn: ADMIN_POLICY, scope: "namespace", namespaces: ["default"] }],
    }),
    accessEntryRecord("auditor", {
      principal_h: PRINCIPAL_H2,
      policies: [{ policyArn: VIEW_POLICY, scope: "cluster" }],
    }),
    accessEntryRecord("eks-node", { principal_h: NODE_ROLE_H, type: "EC2_LINUX", groups: ["system:nodes"] }),
    eksClusterRecord("reference-cluster", { bootstrapAdmin: true, mode: "API_AND_CONFIG_MAP" }),
    eksClusterRecord("second-cluster", { bootstrapAdmin: false, mode: "API" }),
  ];
}

const TID = (n: number): string => `t/00000001-0000-4000-8000-${String(n).padStart(12, "0")}`;

// The eks event family: a non-deployer granting system:masters then cluster-admin, a deployer associating an edit
// policy, a denied update, and a successful update widening an entry to system:masters.
export function v012Events(): EventRecord[] {
  return [
    eksEvent({
      tid: TID(1),
      name: "CreateAccessEntry",
      request: {
        clusterName: "res-9",
        principalArn: "res-10",
        type: "STANDARD",
        "kubernetesGroups.count": 1,
        "kubernetesGroups.systemMasters": true,
      },
    }),
    eksEvent({
      tid: TID(2),
      name: "AssociateAccessPolicy",
      request: {
        clusterName: "res-9",
        principalArn: "res-10",
        policyArn: CLUSTER_ADMIN_POLICY,
        "accessScope.type": "cluster",
      },
    }),
    eksEvent({
      tid: TID(3),
      name: "AssociateAccessPolicy",
      principal_h: PRINCIPAL_H2,
      is_deployer: true,
      type: "AssumedRole",
      ua_class: "terraform",
      request: {
        clusterName: "res-9",
        principalArn: "res-11",
        policyArn: EDIT_POLICY,
        "accessScope.type": "namespace",
      },
    }),
    eksEvent({
      tid: TID(4),
      name: "UpdateAccessEntry",
      principal_h: PRINCIPAL_H2,
      error_code: "AccessDeniedException",
      request: { clusterName: "res-9", principalArn: "res-10", "kubernetesGroups.systemMasters": true },
    }),
    eksEvent({
      tid: TID(5),
      name: "UpdateAccessEntry",
      request: {
        clusterName: "res-9",
        principalArn: "res-12",
        "kubernetesGroups.count": 2,
        "kubernetesGroups.systemMasters": true,
      },
    }),
  ];
}

// The estate's records of one collector's kinds, no events: what the checks that read a failed collector would have
// judged (the rule's other checks judge their own reads, so an empty fixture carries nothing they would flag).
function readBy(prefix: string): Pick<RuleCtxInput, "evidence" | "changes"> {
  const estate = v012Estate();
  return {
    evidence: (estate.evidence ?? []).filter((e) => e.kind.startsWith(prefix)),
    changes: estate.changes ?? [],
  };
}

export function v012Estate(): Pick<RuleCtxInput, "evidence" | "events" | "changes"> {
  return { evidence: [...v012RbacEstate(), ...v012EksEstate()], events: v012Events(), changes: v012RbacChanges() };
}

// A clean cluster: the reconciled bootstrap bindings, the platform's exact default roles, a node-only aws-auth, no
// legacy tokens, view-only access entries, creator admin off, and an eks write that failed plus an event outside
// the family.
export function v012CleanEstate(): Pick<RuleCtxInput, "evidence" | "events"> {
  return {
    evidence: [
      bindingRecord("system:basic-user", { systemRole: true, subjects: [authenticated()], bootstrapDefault: true }),
      bindingRecord("cluster-admin", { clusterAdmin: true, subjects: [masters()], bootstrapDefault: true }),
      bindingRecord("wardensec-reader", { selfReader: true, subjects: [selfSa()], selfBinding: true }),
      bindingRecord(
        "payments-deployer",
        { scope: "Namespace", roleKind: "Role", role: "deployer", subjects: [user()] },
        { namespace: "payments" },
      ),
      roleRecord("cluster-admin", { clusterAdmin: true, rules: [WILDCARD] }),
      roleRecord("system:controller:generic-garbage-collector", { rules: [GC_RULE] }),
      roleRecord("eks:addon-manager", { rules: ADDON_MANAGER_RULES }),
      roleRecord("view", { rules: [VIEW_RULE] }),
      roleRecord("db-creds-reader", {
        rules: [{ apiGroups: [""], resources: ["secrets"], verbs: ["get"], resourceNames: ["db-creds"] }],
      }),
      awsAuthRecord({ roles: [{ arn_h: NODE_ROLE_H, groups: ["system:bootstrappers", "system:nodes"] }] }),
      metricsRecord({ legacy: 0, stale: 0, valid: 40 }),
      accessEntryRecord("auditor", {
        principal_h: PRINCIPAL_H2,
        policies: [{ policyArn: VIEW_POLICY, scope: "cluster" }],
      }),
      accessEntryRecord("eks-node", { principal_h: NODE_ROLE_H, type: "EC2_LINUX", groups: ["system:nodes"] }),
      eksClusterRecord("reference-cluster", { bootstrapAdmin: false, mode: "API" }),
    ],
    events: [
      eksEvent({
        tid: TID(11),
        name: "CreateAccessEntry",
        error_code: "AccessDeniedException",
        request: { "kubernetesGroups.systemMasters": true },
      }),
      event({ tid: TID(12), name: "CreateAccessKey", principal_h: PRINCIPAL_H }),
    ],
  };
}

const LEGACY_TITLE = "Legacy ServiceAccount tokens authenticated to the API server";

// The previous run's legacy-token finding for `metrics`, as the board keeps it (fingerprint = V-012 | 1 | eid).
export function baselineLegacyFinding(metrics: EvidenceRecord, total: number): Finding {
  const fingerprint = fingerprintFor("V-012", 1, [metrics.eid]);
  return {
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: "V-012",
    rule_version: "1.0",
    title: LEGACY_TITLE,
    mode: "state",
    pack: "core",
    severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
    state: "PERSISTING",
    first_seen: "2026-09-01T06:00:00Z",
    last_seen: "2026-09-07T06:00:00Z",
    age_days: 6,
    account: ACCOUNT,
    cluster: CLUSTER,
    resources: [{ handle: metrics.resource.handle, type: metrics.resource.type, asset_class: "identity" }],
    evidence: [
      { ref: metrics.eid, fields: ["material.serviceaccount_legacy_tokens_total"], ahash_at_eval: sha256Hex("old") },
    ],
    facts: {
      facet: "legacy_tokens",
      legacy_tokens_total: total,
      stale_tokens_total: 1,
      counter_moved: false,
      first_seen: true,
      delta_known: false,
    },
    attack: { attck: ["T1550.001"], sources: ["aws K8-03"] },
    exposure: { internet: false, external_principal: false },
    remediation_template: "R-09",
  };
}

// The aws-auth record grew a masters entry and the legacy counter moved 3 -> 8 since the baseline: the changes the
// differ would emit, plus the baseline finding V-012 reads the previous counter from.
export function driftInput(): RuleCtxInput {
  const auth = awsAuthRecord({
    roles: [
      { arn_h: NODE_ROLE_H, groups: ["system:bootstrappers", "system:nodes"] },
      { arn_h: ADMIN_ROLE_H, groups: ["system:masters"] },
    ],
  });
  const metrics = metricsRecord({ legacy: 8, stale: 1, valid: 40 });
  const from = sha256Hex("before");
  const to = sha256Hex("after");
  return baseInput({
    evidence: [auth, metrics],
    changes: [
      {
        eid: auth.eid,
        kind: "CHANGED",
        changed_paths: [
          { path: "material.map_roles[1].arn_h", from_hash: from, to_hash: to },
          { path: "material.masters_count", from_hash: from, to_hash: to },
        ],
      },
      {
        eid: metrics.eid,
        kind: "CHANGED",
        changed_paths: [{ path: "material.serviceaccount_legacy_tokens_total", from_hash: from, to_hash: to }],
      },
    ],
    history: { baseline: [baselineLegacyFinding(metrics, 3)] },
  });
}

export interface RuleFixtureSpec {
  rel: string;
  fixture: z.input<typeof RuleFixture>;
}

const failedK8s = () => [
  ...healthyReceipts().filter((r) => r.collector !== "k8s"),
  receipt("k8s", { cluster: CLUSTER, status: "FAILED", reason: "AccessDenied" }),
];
const failedEks = () => [
  ...healthyReceipts().filter((r) => r.collector !== "eks"),
  receipt("eks", { status: "FAILED", reason: "AccessDenied" }),
];

// fixtures/rules/V-012/{pos,neg,empty}: what tools/gen-rule-fixtures.ts writes.
export const V012_FIXTURES: readonly RuleFixtureSpec[] = [
  {
    rel: "fixtures/rules/V-012/pos/rbac-admin-surface.json",
    fixture: {
      name: "cluster-admin and wildcard-role bindings, capability ClusterRoles, aws-auth masters, legacy tokens",
      rule_id: "V-012",
      kind: "positive",
      input: baseInput({ evidence: v012RbacEstate(), changes: v012RbacChanges() }),
      expect: {
        findings: 16,
        severities: {
          "facet=role": "high",
          "facet=aws_auth": "high",
          "facet=legacy_tokens": "high",
          "everyone_admin=true": "critical",
          "anonymous=true": "critical",
          "binding_scope=Namespace": "high",
          "system_named=true": "high",
          "everyone_capability=true": "critical",
        },
        facts: [
          { facet: "binding", role_cluster_admin: true, everyone: false, group_subjects: 1, role_joined: true },
          { facet: "binding", role_cluster_admin: true, authenticated: true, everyone_admin: true },
          { facet: "binding", role_cluster_admin: false, authenticated: true, everyone_admin: false, anonymous: false },
          {
            facet: "binding",
            role_cluster_admin: true,
            all_serviceaccounts: true,
            serviceaccount_subjects: 1,
            sa_identity_tracked: false,
          },
          { facet: "binding", role_cluster_admin: false, anonymous: true, role_known: true },
          { facet: "binding", binding_scope: "Namespace", role_cluster_admin: true },
          { facet: "binding", system_named: true, role_cluster_admin: true, user_subjects: 1 },
          { facet: "binding", role_cluster_admin: false, role_wildcard: true, admin_equivalent: true },
          {
            facet: "binding",
            authenticated: true,
            role_secrets_read: true,
            admin_equivalent: false,
            everyone_capability: true,
          },
          { facet: "role", wildcard: true, bindings: 1 },
          { facet: "role", secrets_read: true, wildcard: false, bound_everyone: true },
          { facet: "role", escalate: true, bind: true, bindings: 0 },
          { facet: "role", pods_exec: true },
          { facet: "aws_auth", entry_kind: "role", masters_count: 2 },
          { facet: "aws_auth", entry_kind: "user" },
          {
            facet: "legacy_tokens",
            legacy_tokens_total: 3,
            counter_moved: false,
            first_seen: true,
            delta_known: false,
          },
        ],
        titles: [
          "Binding grants cluster-admin or a wildcard-equivalent role",
          "Binding grants cluster-admin to every principal or ServiceAccount",
          "Binding grants a role to anonymous or unauthenticated requests",
          "Binding grants a role to every authenticated principal",
          "ClusterRole grants wildcard verbs on wildcard resources",
          "ClusterRole grants cluster-wide secrets read",
          "ClusterRole grants escalate, bind or impersonate",
          "ClusterRole grants pods/exec",
          "aws-auth maps an IAM principal to system:masters",
          LEGACY_TITLE,
        ],
      },
    },
  },
  {
    rel: "fixtures/rules/V-012/pos/self-rbac-widened.json",
    fixture: {
      name: "scanner binding and reader widened, an eks-named wildcard role, a bootstrap name with moved subjects",
      rule_id: "V-012",
      kind: "positive",
      input: baseInput({ evidence: v012SelfWidenedEstate() }),
      expect: {
        findings: 4,
        severities: {
          "self_binding=true": "critical",
          "self_reader=true": "critical",
          "wildcard=true": "high",
          "anonymous=true": "critical",
        },
        facts: [
          { facet: "binding", self_binding: true, role_cluster_admin: true, role_self_reader: false },
          { facet: "role", self_reader: true, secrets_read: true, read_only: true },
          { facet: "role", wildcard: true, eks_named: true, platform_default: true },
          { facet: "binding", system_named: true, anonymous: true, authenticated: true },
        ],
        titles: [
          "Scanner ClusterRoleBinding widened beyond its reader role and ServiceAccount",
          "Scanner ClusterRole widened beyond read-only",
          "ClusterRole grants wildcard verbs on wildcard resources",
          "Binding grants a role to anonymous or unauthenticated requests",
        ],
      },
    },
  },
  {
    rel: "fixtures/rules/V-012/pos/eks-access-entries-and-events.json",
    fixture: {
      name: "admin access entries, creator admin retained, access-entry writes outside and inside the deployer identity",
      rule_id: "V-012",
      kind: "positive",
      input: baseInput({ evidence: v012EksEstate(), events: v012Events() }),
      expect: {
        findings: 7,
        severities: {
          "facet=access_entry": "high",
          "facet=bootstrap_admin": "high",
          "deployer=false": "critical",
          "deployer=true": "high",
        },
        facts: [
          { facet: "access_entry", cluster_admin_policy: true, system_masters: true, entry_type: "STANDARD" },
          { facet: "access_entry", admin_policy: true, admin_policy_cluster_scope: false, cluster_admin_policy: false },
          { facet: "bootstrap_admin", bootstrap_admin: true, authentication_mode: "API_AND_CONFIG_MAP" },
          { facet: "event", event_name: "CreateAccessEntry", deployer: false, system_masters: true, events: 1 },
          {
            facet: "event",
            event_name: "AssociateAccessPolicy",
            deployer: false,
            admin_policy: true,
            cluster_scope: true,
          },
          { facet: "event", event_name: "AssociateAccessPolicy", deployer: true, admin_policy: false, events: 1 },
          { facet: "event", event_name: "UpdateAccessEntry", deployer: false, system_masters: true, events: 1 },
        ],
        titles: [
          "EKS access entry grants cluster-admin",
          "EKS access entry grants AmazonEKSAdminPolicy",
          "Cluster creator retains admin (bootstrapClusterCreatorAdminPermissions)",
          "Access entry created or widened",
          "Access entry created or widened by a deployer identity",
        ],
      },
    },
  },
  {
    rel: "fixtures/rules/V-012/pos/aws-auth-drift-and-legacy-delta.json",
    fixture: {
      name: "aws-auth principal set drifted since the baseline; the legacy-token counter moved against the baseline finding",
      rule_id: "V-012",
      kind: "positive",
      input: driftInput(),
      expect: {
        findings: 3,
        severities: { "facet=aws_auth_drift": "high", "facet=legacy_tokens": "high" },
        facts: [
          { facet: "aws_auth_drift", masters_changed: true, changed_paths: 2 },
          { facet: "aws_auth", masters: true },
          { facet: "legacy_tokens", legacy_tokens_total: 8, counter_moved: true, delta_known: true, delta: 5 },
        ],
        titles: ["aws-auth principal set changed since the baseline"],
      },
    },
  },
  {
    rel: "fixtures/rules/V-012/neg/bootstrap-set-and-view-only.json",
    fixture: {
      name: "reconciled bootstrap set, platform default roles, node-only aws-auth, view-only entries, creator admin off",
      rule_id: "V-012",
      kind: "negative",
      input: baseInput(v012CleanEstate()),
      expect: { findings: 0 },
    },
  },
  {
    rel: "fixtures/rules/V-012/empty/k8s-receipt-failed.json",
    fixture: {
      name: "k8s collector FAILED: every check that reads it is UNOBSERVED, never clean",
      rule_id: "V-012",
      kind: "empty",
      input: baseInput({ ...readBy("k8s."), receipts: failedK8s() }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    rel: "fixtures/rules/V-012/empty/eks-receipt-failed.json",
    fixture: {
      name: "eks collector FAILED: every check that reads it is UNOBSERVED, never clean",
      rule_id: "V-012",
      kind: "empty",
      input: baseInput({ ...readBy("eks."), receipts: failedEks() }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
