import type { AccountId, EvidenceCitation, EvidenceRecord } from "../../model/index.js";
import type { PolicyDoc, Statement, Tri } from "../eval.js";
import { triOr } from "../eval.js";
import { globMatch, type OpCounter } from "../glob.js";
import {
  type EdgeBasis,
  type EdgeKind,
  edgeIdOf,
  type GraphEdge,
  type GraphNode,
  type NodeId,
  type NodeKind,
  nodeIdOf,
} from "../types.js";

// Kubernetes edges. Records join on the keys of src/collectors/k8s/keys.ts, never on a name: no estate string is read
// or compared here.

export const MODELLED_K8S = ["k8s_rbac", "eks_access_entry", "aws_auth", "pod_identity", "irsa", "imds"] as const;

export interface K8sEdgeInput {
  evidence: readonly EvidenceRecord[];
  // One op per edge recorded; when it runs out the graph stops and says it is incomplete.
  budget?: OpCounter;
}

export interface K8sGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  modelled: readonly (typeof MODELLED_K8S)[number][];
  complete: boolean;
}

const COST: Partial<Record<EdgeKind, GraphEdge["cost"]>> = {
  access_entry: 1,
  aws_auth: 1,
  k8s_bind: 1,
  k8s_admin: 1,
  k8s_impersonate: 1,
  k8s_sa_token: 1,
  irsa: 1,
  pod_identity: 1,
  k8s_pod_as_sa: 2,
  k8s_escalate: 2,
  node_role: 2,
  k8s_node_proxy: 3,
};

const MASTERS = "system:masters";
const ALL_SAS = "system:serviceaccounts";
const AUTHENTICATED = "system:authenticated";
const UNAUTHENTICATED = "system:unauthenticated";
const NODES = "system:nodes";
const ANYONE_KEY = "anyone";
const ACCESS_POLICY = "arn:aws:eks::aws:cluster-access-policy/";
// Access policies whose rules include creating workloads (the admin and edit cluster roles).
const WORKLOAD_POLICIES = new Set(["AmazonEKSAdminPolicy", "AmazonEKSEditPolicy"]);
const NODE_ENTRY_TYPES = new Set(["EC2_LINUX", "EC2_WINDOWS", "FARGATE_LINUX", "HYBRID_LINUX"]);
const WORKLOADS: readonly [string, string][] = [
  ["core", "pods"],
  ["core", "replicationcontrollers"],
  ["apps", "deployments"],
  ["apps", "replicasets"],
  ["apps", "statefulsets"],
  ["apps", "daemonsets"],
  ["batch", "jobs"],
  ["batch", "cronjobs"],
];
const RBAC_GROUP = "rbac.authorization.k8s.io";

type Tree = Record<string, unknown>;
const asTree = (v: unknown): Tree | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Tree) : undefined;
const asList = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);
const strs = (v: unknown): string[] => asList(v).flatMap((x) => (typeof x === "string" ? [x] : []));

function cite(r: EvidenceRecord, field?: string): EvidenceCitation {
  return { ref: r.eid, fields: [field === undefined ? "material" : `material.${field}`], ahash_at_eval: r.ahash };
}

// ---- RBAC rule matching ----

export interface K8sRule {
  api_groups: string[];
  resources: string[];
  verbs: string[];
  resource_names_count: number;
}

function ruleOf(v: unknown): K8sRule | undefined {
  const t = asTree(v);
  if (t === undefined) return undefined;
  const n = t.resource_names_count;
  return {
    api_groups: strs(t.api_groups),
    resources: strs(t.resources),
    verbs: strs(t.verbs),
    resource_names_count: typeof n === "number" ? n : 0,
  };
}

// Kubernetes RBAC's ResourceMatches: `*`, the exact resource, or `*/<subresource>` for a subresource request.
function resourceMatches(rule: K8sRule, resource: string): boolean {
  const slash = resource.indexOf("/");
  const sub = slash < 0 ? undefined : resource.slice(slash + 1);
  return rule.resources.some((r) => r === "*" || r === resource || (sub !== undefined && r === `*/${sub}`));
}

// Whether the rules allow `verb` on `group`/`resource`: yes, maybe (only through a rule limited to named objects),
// or no.
export function rulesAllow(rules: readonly K8sRule[], group: string, resource: string, verb: string): Tri {
  let out: Tri = "no";
  for (const r of rules) {
    if (!(r.api_groups.includes("*") || r.api_groups.includes(group))) continue;
    if (!resourceMatches(r, resource)) continue;
    if (!(r.verbs.includes("*") || r.verbs.includes(verb))) continue;
    if (r.resource_names_count === 0) return "yes";
    out = "maybe";
  }
  return out;
}

const anyOf = (ts: readonly Tri[]): Tri => ts.reduce<Tri>((a, b) => triOr(a, b), "no");

export interface K8sAbilities {
  admin: Tri;
  podAsSa: Tri;
  saToken: Tri;
  impersonateSa: Tri;
  impersonateUsers: Tri;
  impersonateGroups: Tri;
  nodeProxy: Tri;
  escalate: Tri;
  // create on the binding kind of the same scope: what turns escalate into a proven path.
  createBinding: Tri;
}

// What rules grant, read at one scope: a namespace scope sees only namespaced resources.
export function abilities(rules: readonly K8sRule[], clusterScope: boolean): K8sAbilities {
  const allow = (g: string, r: string, v: string) => rulesAllow(rules, g, r, v);
  const admin = rules.some(
    (r) =>
      r.resource_names_count === 0 && r.verbs.includes("*") && r.resources.includes("*") && r.api_groups.includes("*"),
  );
  const cluster = (t: Tri): Tri => (clusterScope ? t : "no");
  return {
    admin: clusterScope && admin ? "yes" : "no",
    podAsSa: anyOf(WORKLOADS.map(([g, r]) => allow(g, r, "create"))),
    saToken: allow("core", "serviceaccounts/token", "create"),
    impersonateSa: allow("core", "serviceaccounts", "impersonate"),
    impersonateUsers: cluster(allow("core", "users", "impersonate")),
    impersonateGroups: cluster(allow("core", "groups", "impersonate")),
    nodeProxy: cluster(anyOf([allow("core", "nodes/proxy", "get"), allow("core", "nodes/proxy", "create")])),
    escalate: anyOf(
      (clusterScope ? ["roles", "clusterroles"] : ["roles"]).flatMap((r) => [
        allow(RBAC_GROUP, r, "escalate"),
        allow(RBAC_GROUP, r, "bind"),
      ]),
    ),
    createBinding: allow(RBAC_GROUP, clusterScope ? "clusterrolebindings" : "rolebindings", "create"),
  };
}

// ---- trust checks for the AWS side ----

function actionMatches(st: Statement, action: string): boolean | null {
  const hit = (list: readonly string[]) =>
    list.some((p) => globMatch(p, action, { mode: "plain", caseInsensitive: true }) === true);
  if (st.Action !== undefined) return hit(st.Action);
  if (st.NotAction !== undefined) return !hit(st.NotAction);
  return false;
}

// Whether a role's trust lets a principal the `who` test accepts take `action`: yes when an unconditional Allow matches
// and no Deny does, maybe when only a conditional Allow (or a conditional Deny) is in the way, no otherwise.
function trustAllows(doc: PolicyDoc, action: string, who: (st: Statement) => boolean): Tri {
  let allow: Tri = "no";
  let deny: Tri = "no";
  for (const st of doc.Statement ?? []) {
    if (st.Principal === undefined || !who(st) || actionMatches(st, action) !== true) continue;
    const t: Tri = (st.Condition ?? []).length === 0 ? "yes" : "maybe";
    if (st.Effect === "Deny") deny = triOr(deny, t);
    else if (st.Effect === "Allow") allow = triOr(allow, t);
  }
  if (deny === "yes") return "no";
  if (allow === "yes" && deny === "maybe") return "maybe";
  return allow;
}

const federated = (st: Statement): boolean => st.Principal?.Any === true || (st.Principal?.Federated ?? []).length > 0;
const podsService = (st: Statement): boolean =>
  st.Principal?.Any === true || (st.Principal?.Service ?? []).includes("pods.eks.amazonaws.com");

// ---- the builder ----

interface Sa {
  rec: EvidenceRecord;
  node: NodeId;
  cluster: string;
  ns: string;
}

interface Iam {
  rec: EvidenceRecord;
  node: NodeId;
  trust: PolicyDoc | undefined;
}

class Builder {
  readonly nodes = new Map<NodeId, GraphNode>();
  readonly edges = new Map<string, GraphEdge>();
  complete = true;
  // Per cluster key: its service accounts, and the user and group nodes something named.
  readonly sas = new Map<string, Sa[]>();
  readonly users = new Map<string, Map<NodeId, EvidenceRecord>>();
  readonly groups = new Map<string, Map<NodeId, EvidenceRecord>>();
  readonly accounts = new Map<string, AccountId>();

  constructor(readonly budget: OpCounter | undefined) {}

  node(kind: NodeKind, key: string, account?: AccountId): NodeId {
    const id = nodeIdOf(kind, key);
    if (!this.nodes.has(id)) this.nodes.set(id, { node: id, kind, key, ...(account === undefined ? {} : { account }) });
    return id;
  }

  identity(cluster: string, kind: "k8s_user" | "k8s_group", name: string, rec: EvidenceRecord): NodeId {
    const id = this.node(kind, `${cluster}|${name}`, this.accounts.get(cluster));
    const seen = kind === "k8s_user" ? this.users : this.groups;
    const m = seen.get(cluster) ?? new Map<NodeId, EvidenceRecord>();
    if (!m.has(id)) m.set(id, rec);
    seen.set(cluster, m);
    return id;
  }

  group(cluster: string, name: string, rec: EvidenceRecord): NodeId {
    return this.identity(cluster, "k8s_group", name, rec);
  }

  add(
    kind: EdgeKind,
    from: NodeId,
    to: NodeId,
    allowed: Tri,
    basis: EdgeBasis,
    cites: EvidenceCitation[],
    discriminator = "",
  ): void {
    if (allowed === "no" || from === to) return;
    const b = this.budget;
    if (b !== undefined) {
      if (b.used >= b.limit) {
        this.complete = false;
        return;
      }
      b.used += 1;
    }
    const edge: GraphEdge = {
      edge: edgeIdOf(kind, from, to, basis, discriminator),
      kind,
      from,
      to,
      certainty: allowed === "yes" ? "proven" : "conditional",
      basis,
      cites: dedupe(cites).slice(0, 4),
      cost: COST[kind] ?? 5,
    };
    const have = this.edges.get(edge.edge);
    if (have === undefined || (have.certainty !== "proven" && edge.certainty === "proven")) {
      this.edges.set(edge.edge, edge);
    }
  }

  sasIn(cluster: string, ns?: string): Sa[] {
    const all = this.sas.get(cluster) ?? [];
    return ns === undefined ? all : all.filter((s) => s.ns === ns);
  }
}

function dedupe(cites: EvidenceCitation[]): EvidenceCitation[] {
  const seen = new Set<string>();
  return cites.filter((c) => {
    if (seen.has(c.ref)) return false;
    seen.add(c.ref);
    return true;
  });
}

// The cluster a record is about, as one key: account, region and the cluster's name.
export function clusterKeyOf(r: EvidenceRecord): string | undefined {
  const name = r.kind.startsWith("k8s.") ? r.source.cluster : r.cluster_attribution?.cluster;
  return name === undefined ? undefined : `${r.source.account}|${r.source.region}|${name}`;
}

const byEid = (a: EvidenceRecord, b: EvidenceRecord) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0);

export function buildK8sEdges(input: K8sEdgeInput): K8sGraph {
  const b = new Builder(input.budget);
  const evidence = [...input.evidence].sort(byEid);
  const iam = new Map<string, Iam>();
  const roles = new Map<string, EvidenceRecord>();
  for (const r of evidence) {
    const m = r.material as Tree;
    const cluster = clusterKeyOf(r);
    if (cluster !== undefined && !b.accounts.has(cluster)) b.accounts.set(cluster, r.source.account);
    if (r.kind === "iam.role" || r.kind === "iam.user") {
      const arn = str(m.Arn_h);
      if (arn === undefined) continue;
      const trust = asTree(m.AssumeRolePolicyDocument);
      iam.set(arn, {
        rec: r,
        node: nodeIdOf("principal", r.resource.stable_id_h),
        trust: trust !== undefined && Array.isArray(trust.Statement) ? (trust as PolicyDoc) : undefined,
      });
    } else if (r.kind === "k8s.rbac_role") {
      roles.set(r.resource.stable_id_h, r);
    } else if (r.kind === "k8s.serviceaccount" && cluster !== undefined) {
      const j = asTree(asTree(r.volatile)?.join);
      const ns = str(j?.ns);
      const name = str(j?.name);
      if (ns === undefined || name === undefined) continue;
      const sa: Sa = { rec: r, node: b.node("k8s_sa", `${cluster}|${ns}|${name}`, r.source.account), cluster, ns };
      const list = b.sas.get(cluster);
      if (list === undefined) b.sas.set(cluster, [sa]);
      else list.push(sa);
    }
  }
  const principal = (arnH: string | undefined): Iam | undefined => {
    if (arnH === undefined) return undefined;
    const p = iam.get(arnH);
    if (p !== undefined) b.node("principal", p.rec.resource.stable_id_h, p.rec.source.account);
    return p;
  };
  const saNode = (cluster: string, ns: string | undefined, name: string | undefined): Sa | undefined =>
    ns === undefined || name === undefined
      ? undefined
      : b.sasIn(cluster, ns).find((s) => s.node === nodeIdOf("k8s_sa", `${cluster}|${ns}|${name}`));

  // Reaching every service account of a scope: the cluster, or one namespace.
  const toSas = (
    kind: EdgeKind,
    from: NodeId,
    cluster: string,
    ns: string | undefined,
    allowed: Tri,
    basis: EdgeBasis,
    cites: EvidenceCitation[],
    discriminator = "",
  ) => {
    for (const sa of b.sasIn(cluster, ns))
      b.add(kind, from, sa.node, allowed, basis, [...cites, cite(sa.rec)], discriminator);
  };

  // ---- AWS into the cluster: access entries and aws-auth ----
  for (const r of evidence) {
    const cluster = clusterKeyOf(r);
    if (cluster === undefined) continue;
    const m = r.material as Tree;
    if (r.kind === "eks.access_entry") {
      const p = principal(str(m.principalArn_h));
      if (p === undefined) continue;
      const c = [cite(p.rec), cite(r)];
      const user = str(m.username_h);
      if (user !== undefined)
        b.add("access_entry", p.node, b.identity(cluster, "k8s_user", user, r), "yes", "eks_access_entry", c);
      const groups = [...strs(m.kubernetesGroups), ...strs(m.kubernetesGroups_h)];
      if (NODE_ENTRY_TYPES.has(str(m.type) ?? "")) groups.push(NODES);
      for (const g of groups) b.add("access_entry", p.node, b.group(cluster, g, r), "yes", "eks_access_entry", c);
      asList(m.accessPolicies).forEach((v, i) => {
        const ap = asTree(v);
        const arn = str(ap?.policyArn);
        if (arn === undefined || !arn.startsWith(ACCESS_POLICY)) return;
        const policy = arn.slice(ACCESS_POLICY.length);
        const scope = asTree(ap?.accessScope);
        const ci = [cite(p.rec), cite(r, `accessPolicies[${i}]`)];
        const namespaces =
          scope?.type === "namespace" ? [...strs(scope.namespaces), ...strs(scope.namespaces_h)] : undefined;
        if (policy === "AmazonEKSClusterAdminPolicy" && namespaces === undefined) {
          b.add("access_entry", p.node, b.group(cluster, MASTERS, r), "yes", "eks_access_entry", ci, policy);
        } else if (WORKLOAD_POLICIES.has(policy) || policy === "AmazonEKSClusterAdminPolicy") {
          for (const ns of namespaces ?? [undefined]) {
            toSas("access_entry", p.node, cluster, ns, "yes", "eks_access_entry", ci, policy);
          }
        }
      });
    } else if (r.kind === "k8s.aws_auth") {
      const joins = asTree(asTree(r.volatile)?.join);
      for (const key of ["map_roles", "map_users"] as const) {
        const entries = asList(m[key]);
        const keys = asList(joins?.[key]);
        entries.forEach((e, i) => {
          const p = principal(str(asTree(e)?.arn_h));
          const j = asTree(keys[i]);
          if (p === undefined || j === undefined) return;
          const c = [cite(p.rec), cite(r, `${key}[${i}]`)];
          const user = str(j.user);
          if (user !== undefined)
            b.add("aws_auth", p.node, b.identity(cluster, "k8s_user", user, r), "yes", "aws_auth", c);
          for (const g of strs(j.groups)) b.add("aws_auth", p.node, b.group(cluster, g, r), "yes", "aws_auth", c);
        });
      }
    }
  }

  // ---- RBAC ----
  const grants: {
    subject: NodeId;
    cluster: string;
    ns: string | undefined;
    clusterScope: boolean;
    can: K8sAbilities;
    r: EvidenceRecord;
    c: EvidenceCitation[];
  }[] = [];
  for (const r of evidence) {
    if (r.kind !== "k8s.rbac_binding") continue;
    const cluster = clusterKeyOf(r);
    if (cluster === undefined) continue;
    const m = r.material as Tree;
    const ref = asTree(m.role_ref);
    const role = roles.get(str(ref?.name_h) ?? "");
    const j = asTree(asTree(r.volatile)?.join);
    const clusterScope = m.scope === "Cluster";
    const ns = clusterScope ? undefined : str(j?.ns);
    if (!clusterScope && ns === undefined) continue;
    let rules: K8sRule[];
    if (role !== undefined) rules = asList((role.material as Tree).rules).flatMap((x) => ruleOf(x) ?? []);
    else if (ref?.is_cluster_admin === true)
      rules = [{ api_groups: ["*"], resources: ["*"], verbs: ["*"], resource_names_count: 0 }];
    else continue;
    const can = abilities(rules, clusterScope);
    const subjects = asList(m.subjects);
    const keys = asList(j?.subjects);
    const ruleCite = role === undefined ? cite(r, "role_ref") : cite(role, "rules");
    subjects.forEach((s, i) => {
      const subject = subjectNode(b, cluster, asTree(s), asTree(keys[i]), r, i);
      if (subject !== undefined)
        grants.push({ subject, cluster, ns, clusterScope, can, r, c: [cite(r, `subjects[${i}]`), ruleCite] });
    });
  }
  // Every subject is a node before any grant is drawn, so impersonation reaches users and groups named anywhere.
  for (const { subject, cluster, ns, clusterScope, can, r, c } of grants) {
    const masters = () => b.group(cluster, MASTERS, r);
    b.add("k8s_admin", subject, masters(), can.admin, "k8s_rbac", c);
    toSas("k8s_pod_as_sa", subject, cluster, ns, can.podAsSa, "k8s_rbac", c);
    toSas("k8s_sa_token", subject, cluster, ns, can.saToken, "k8s_rbac", c);
    toSas("k8s_impersonate", subject, cluster, ns, can.impersonateSa, "k8s_rbac", c);
    toSas("k8s_node_proxy", subject, cluster, undefined, can.nodeProxy === "no" ? "no" : "maybe", "k8s_rbac", c);
    if (can.impersonateUsers !== "no") {
      for (const u of [...(b.users.get(cluster)?.keys() ?? [])])
        b.add("k8s_impersonate", subject, u, can.impersonateUsers, "k8s_rbac", c);
    }
    if (can.impersonateGroups !== "no") {
      b.add("k8s_impersonate", subject, masters(), can.impersonateGroups, "k8s_rbac", c);
      for (const g of [...(b.groups.get(cluster)?.keys() ?? [])])
        b.add("k8s_impersonate", subject, g, can.impersonateGroups, "k8s_rbac", c);
    }
    if (can.escalate !== "no") {
      // Granting oneself anything still needs a binding: proven only when the same scope may create one.
      const t: Tri = can.escalate === "yes" && can.createBinding === "yes" ? "yes" : "maybe";
      if (clusterScope) b.add("k8s_escalate", subject, masters(), t, "k8s_rbac", c);
      else toSas("k8s_escalate", subject, cluster, ns, t, "k8s_rbac", c);
    }
  }

  // ---- group membership and the cluster administrators ----
  for (const [cluster, groups] of b.groups) {
    for (const [g, rec] of groups) {
      const key = b.nodes.get(g)?.key.slice(cluster.length + 1);
      if (key === MASTERS) {
        toSas("k8s_pod_as_sa", g, cluster, undefined, "yes", "k8s_rbac", [cite(rec)]);
      } else if (key === ALL_SAS) {
        for (const sa of b.sasIn(cluster)) b.add("k8s_bind", sa.node, g, "yes", "k8s_rbac", [cite(sa.rec), cite(rec)]);
      } else if (key?.startsWith("nsgroup|") === true) {
        const ns = key.slice("nsgroup|".length);
        for (const sa of b.sasIn(cluster, ns))
          b.add("k8s_bind", sa.node, g, "yes", "k8s_rbac", [cite(sa.rec), cite(rec)]);
      } else if (key === AUTHENTICATED) {
        for (const sa of b.sasIn(cluster)) b.add("k8s_bind", sa.node, g, "yes", "k8s_rbac", [cite(sa.rec), cite(rec)]);
        for (const [u, urec] of b.users.get(cluster) ?? [])
          b.add("k8s_bind", u, g, "yes", "k8s_rbac", [cite(urec), cite(rec)]);
      } else if (key === UNAUTHENTICATED) {
        b.add("k8s_bind", b.node("anyone", ANYONE_KEY), g, "maybe", "k8s_rbac", [cite(rec)]);
      }
    }
  }

  // ---- out of the cluster to AWS ----
  for (const r of evidence) {
    const cluster = clusterKeyOf(r);
    if (cluster === undefined) continue;
    const m = r.material as Tree;
    if (r.kind === "k8s.serviceaccount") {
      const p = principal(str(m.irsa_role_arn_h));
      const sa = b.sasIn(cluster).find((s) => s.rec === r);
      if (p === undefined || sa === undefined) continue;
      // The subject condition names the namespace and account in the clear, which the graph never reads: an IRSA edge
      // whose trust admits a web identity is conditional at best.
      const t = p.trust === undefined ? "maybe" : trustAllows(p.trust, "sts:AssumeRoleWithWebIdentity", federated);
      b.add("irsa", sa.node, p.node, t === "no" ? "no" : "maybe", "irsa", [
        cite(r, "irsa_role_arn_h"),
        cite(p.rec, "AssumeRolePolicyDocument"),
      ]);
    } else if (r.kind === "eks.pod_identity_assoc") {
      const p = principal(str(m.roleArn_h));
      const sa = saNode(
        cluster,
        str(m.namespace) ?? str(m.namespace_h),
        str(m.serviceAccount) ?? str(m.serviceAccount_h),
      );
      if (p === undefined || sa === undefined) continue;
      const t = p.trust === undefined ? "maybe" : trustAllows(p.trust, "sts:AssumeRole", podsService);
      b.add("pod_identity", sa.node, p.node, t, "pod_identity", [
        cite(sa.rec),
        cite(r),
        cite(p.rec, "AssumeRolePolicyDocument"),
      ]);
    } else if (r.kind === "eks.nodegroup") {
      const p = principal(str(m.nodeRole_h));
      if (p === undefined) continue;
      // Whether a pod reaches the node's credentials depends on the metadata hop limit and network policy, which
      // no record here decides.
      for (const sa of b.sasIn(cluster)) {
        b.add("node_role", sa.node, p.node, "maybe", "imds", [cite(sa.rec), cite(r, "nodeRole_h"), cite(p.rec)]);
      }
    }
  }

  const nodes = [...b.nodes.values()].sort((x, y) => (x.node < y.node ? -1 : x.node > y.node ? 1 : 0));
  const edges = [...b.edges.values()].sort((x, y) => (x.edge < y.edge ? -1 : x.edge > y.edge ? 1 : 0));
  return { nodes, edges, modelled: MODELLED_K8S, complete: b.complete };
}

// A binding subject's node. The anonymous user and the unauthenticated group are open to anyone.
function subjectNode(
  b: Builder,
  cluster: string,
  s: Tree | undefined,
  j: Tree | undefined,
  rec: EvidenceRecord,
  i: number,
): NodeId | undefined {
  if (s === undefined || j === undefined) return undefined;
  const kind = s.kind;
  if (kind === "ServiceAccount") {
    const ns = str(j.ns);
    const name = str(j.name);
    if (ns === undefined || name === undefined) return undefined;
    // A binding may name a service account the run did not see (or one not created yet): it is still a node.
    return b.node("k8s_sa", `${cluster}|${ns}|${name}`, b.accounts.get(cluster));
  }
  if (kind === "User") {
    const user = str(j.user);
    if (user === undefined) return undefined;
    const id = b.identity(cluster, "k8s_user", user, rec);
    if (s.class === "anonymous") {
      b.add("k8s_bind", b.node("anyone", ANYONE_KEY), id, "maybe", "k8s_rbac", [cite(rec, `subjects[${i}]`)]);
    }
    return id;
  }
  if (kind === "Group") {
    const nsGroup = str(j.ns_group);
    if (nsGroup !== undefined) return b.group(cluster, `nsgroup|${nsGroup}`, rec);
    const g = str(j.group);
    return g === undefined ? undefined : b.group(cluster, g, rec);
  }
  return undefined;
}
