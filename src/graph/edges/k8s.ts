import type { AccountId, EvidenceCitation, EvidenceRecord } from "../../model/index.js";
import type { PolicyDoc, Statement, Tri } from "../eval.js";
import { triOr } from "../eval.js";
import { globMatch, type OpCounter } from "../glob.js";
import {
  type EdgeBasis,
  type EdgeKind,
  edgeIdOf,
  edgeLimit,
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
  // One op per edge drawn; when it runs out the graph stops and says it is incomplete.
  budget?: OpCounter;
  /** A caller may lower the construction cap. */
  maxEdges?: number;
}

export interface K8sGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  modelled: readonly (typeof MODELLED_K8S)[number][];
  // False when the operation or edge budget bounded construction.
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

// The most fan-outs the builder remembers. One it does not remember is drawn again: the same edges, for more operations.
const MAX_DRAWN = 100_000;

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
  // Set by the first edge the operation or edge budget refused: nothing is drawn after it.
  halted = false;
  // Per cluster key: its service accounts (all, and by namespace), and the user and group nodes something named.
  private readonly sas = new Map<string, { all: Sa[]; byNs: Map<string, Sa[]> }>();
  // Each service account under its own node key, so a lookup never hashes the others.
  private readonly saByKey = new Map<string, Sa>();
  // The fan-outs already drawn, with the strongest answer each was drawn under.
  private readonly drawn = new Map<string, Tri>();
  readonly users = new Map<string, Map<NodeId, EvidenceRecord>>();
  readonly groups = new Map<string, Map<NodeId, EvidenceRecord>>();
  readonly accounts = new Map<string, AccountId>();

  private readonly limit: number;

  constructor(readonly input: K8sEdgeInput) {
    this.limit = edgeLimit(input.maxEdges);
  }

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
    if (allowed === "no" || from === to || this.halted) return;
    const b = this.input.budget;
    if (b !== undefined) {
      if (b.used >= b.limit) {
        this.halted = true;
        return;
      }
      b.used += 1;
    }
    const id = edgeIdOf(kind, from, to, basis, discriminator);
    const have = this.edges.get(id);
    if (have === undefined) {
      if (this.edges.size >= this.limit) {
        this.halted = true;
        return;
      }
    } else if (have.certainty === "proven" || allowed !== "yes") return;
    this.edges.set(id, {
      edge: id,
      kind,
      from,
      to,
      certainty: allowed === "yes" ? "proven" : "conditional",
      basis,
      cites: dedupe(cites).slice(0, 4),
      cost: COST[kind] ?? 5,
    });
  }

  // Whether a fan-out still has edges to draw: not when it is refused, nor when the same one was drawn under an answer
  // at least as strong. Many bindings may grant one subject the same thing. Ask only for a fan-out with a target:
  // remembering the empty ones would hold memory for every subject and no edge.
  opens(allowed: Tri, ...fan: string[]): boolean {
    if (allowed === "no" || this.halted) return false;
    const key = fan.join("|");
    const had = this.drawn.get(key);
    if (had === "yes" || had === allowed) return false;
    if (had !== undefined || this.drawn.size < MAX_DRAWN) this.drawn.set(key, allowed);
    return true;
  }

  addSa(sa: Sa, key: string): void {
    if (!this.saByKey.has(key)) this.saByKey.set(key, sa);
    const c = this.sas.get(sa.cluster) ?? { all: [], byNs: new Map<string, Sa[]>() };
    this.sas.set(sa.cluster, c);
    c.all.push(sa);
    const list = c.byNs.get(sa.ns);
    if (list === undefined) c.byNs.set(sa.ns, [sa]);
    else list.push(sa);
  }

  sa(cluster: string, ns: string, name: string): Sa | undefined {
    return this.saByKey.get(saKey(cluster, ns, name));
  }

  sasIn(cluster: string, ns?: string): readonly Sa[] {
    const c = this.sas.get(cluster);
    return (ns === undefined ? c?.all : c?.byNs.get(ns)) ?? [];
  }
}

const saKey = (cluster: string, ns: string, name: string): string => `${cluster}|${ns}|${name}`;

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

interface Binding {
  rec: EvidenceRecord;
  cluster: string;
  // Absent for a cluster-wide binding.
  ns: string | undefined;
  clusterScope: boolean;
  // Absent for cluster-admin, whose rules are known without its record.
  role: EvidenceRecord | undefined;
  subjects: unknown[];
  keys: unknown[];
}

// The bindings that grant something, one at a time in evidence order.
function* bindings(
  evidence: readonly EvidenceRecord[],
  roles: ReadonlyMap<string, EvidenceRecord>,
): Generator<Binding, void> {
  for (const rec of evidence) {
    if (rec.kind !== "k8s.rbac_binding") continue;
    const cluster = clusterKeyOf(rec);
    if (cluster === undefined) continue;
    const m = rec.material as Tree;
    const ref = asTree(m.role_ref);
    const role = roles.get(str(ref?.name_h) ?? "");
    if (role === undefined && ref?.is_cluster_admin !== true) continue;
    const j = asTree(asTree(rec.volatile)?.join);
    const clusterScope = m.scope === "Cluster";
    const ns = clusterScope ? undefined : str(j?.ns);
    if (!clusterScope && ns === undefined) continue;
    yield { rec, cluster, ns, clusterScope, role, subjects: asList(m.subjects), keys: asList(j?.subjects) };
  }
}

function rulesOf(role: EvidenceRecord | undefined): K8sRule[] {
  if (role === undefined) return [{ api_groups: ["*"], resources: ["*"], verbs: ["*"], resource_names_count: 0 }];
  return asList((role.material as Tree).rules).flatMap((x) => ruleOf(x) ?? []);
}

const byEid = (a: EvidenceRecord, b: EvidenceRecord) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0);

export function buildK8sEdges(input: K8sEdgeInput): K8sGraph {
  const b = new Builder(input);
  const evidence = [...input.evidence].sort(byEid);
  const iam = new Map<string, Iam>();
  const roles = new Map<string, EvidenceRecord>();
  const saOf = new Map<EvidenceRecord, Sa>();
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
      const key = saKey(cluster, ns, name);
      const sa: Sa = { rec: r, node: b.node("k8s_sa", key, r.source.account), cluster, ns };
      b.addSa(sa, key);
      saOf.set(r, sa);
    }
  }
  const principal = (arnH: string | undefined): Iam | undefined => {
    if (arnH === undefined) return undefined;
    const p = iam.get(arnH);
    if (p !== undefined) b.node("principal", p.rec.resource.stable_id_h, p.rec.source.account);
    return p;
  };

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
    const sas = b.sasIn(cluster, ns);
    if (!sas.some((sa) => sa.node !== from)) return;
    if (!b.opens(allowed, "sas", kind, from, cluster, ns ?? "*", basis, discriminator)) return;
    for (const sa of sas) {
      if (b.halted) break;
      b.add(kind, from, sa.node, allowed, basis, [...cites, cite(sa.rec)], discriminator);
    }
  };

  // Reaching every user or every group something named in a cluster.
  const toNames = (
    kind: "users" | "groups",
    from: NodeId,
    cluster: string,
    allowed: Tri,
    cites: EvidenceCitation[],
  ) => {
    const names = b[kind].get(cluster);
    if (names === undefined || (names.size === 1 && names.has(from))) return;
    if (!b.opens(allowed, kind, from, cluster)) return;
    // The administrators' group goes first: a cap that cuts the rest still leaves the edge to it.
    if (kind === "groups")
      b.add("k8s_impersonate", from, nodeIdOf("k8s_group", `${cluster}|${MASTERS}`), allowed, "k8s_rbac", cites);
    for (const to of names.keys()) {
      if (b.halted) break;
      b.add("k8s_impersonate", from, to, allowed, "k8s_rbac", cites);
    }
  };

  // ---- AWS into the cluster: access entries and aws-auth ----
  for (const r of evidence) {
    if (b.halted) break;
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
      for (const g of groups) {
        if (b.halted) break;
        b.add("access_entry", p.node, b.group(cluster, g, r), "yes", "eks_access_entry", c);
      }
      for (const [i, v] of asList(m.accessPolicies).entries()) {
        if (b.halted) break;
        const ap = asTree(v);
        const arn = str(ap?.policyArn);
        if (arn === undefined || !arn.startsWith(ACCESS_POLICY)) continue;
        const policy = arn.slice(ACCESS_POLICY.length);
        const scope = asTree(ap?.accessScope);
        const ci = [cite(p.rec), cite(r, `accessPolicies[${i}]`)];
        const namespaces =
          scope?.type === "namespace" ? [...strs(scope.namespaces), ...strs(scope.namespaces_h)] : undefined;
        if (policy === "AmazonEKSClusterAdminPolicy" && namespaces === undefined) {
          b.add("access_entry", p.node, b.group(cluster, MASTERS, r), "yes", "eks_access_entry", ci, policy);
        } else if (WORKLOAD_POLICIES.has(policy) || policy === "AmazonEKSClusterAdminPolicy") {
          for (const ns of namespaces ?? [undefined]) {
            if (b.halted) break;
            toSas("access_entry", p.node, cluster, ns, "yes", "eks_access_entry", ci, policy);
          }
        }
      }
    } else if (r.kind === "k8s.aws_auth") {
      const joins = asTree(asTree(r.volatile)?.join);
      for (const key of ["map_roles", "map_users"] as const) {
        const entries = asList(m[key]);
        const keys = asList(joins?.[key]);
        for (const [i, e] of entries.entries()) {
          if (b.halted) break;
          const p = principal(str(asTree(e)?.arn_h));
          const j = asTree(keys[i]);
          if (p === undefined || j === undefined) continue;
          const c = [cite(p.rec), cite(r, `${key}[${i}]`)];
          const user = str(j.user);
          if (user !== undefined)
            b.add("aws_auth", p.node, b.identity(cluster, "k8s_user", user, r), "yes", "aws_auth", c);
          for (const g of strs(j.groups)) {
            if (b.halted) break;
            b.add("aws_auth", p.node, b.group(cluster, g, r), "yes", "aws_auth", c);
          }
        }
      }
    }
  }

  // ---- RBAC ----
  // Every subject is a node before any grant is drawn, so impersonation reaches users and groups named anywhere. The
  // grants themselves are never held: there is one per subject of every binding.
  for (const g of bindings(evidence, roles)) {
    if (b.halted) break;
    for (const [i, s] of g.subjects.entries()) {
      if (b.halted) break;
      const subject = subjectNode(b, g.cluster, asTree(s), asTree(g.keys[i]), g.rec);
      // The anonymous user is open to anyone, like the unauthenticated group below.
      if (subject !== undefined && asTree(s)?.kind === "User" && asTree(s)?.class === "anonymous") {
        const c = [cite(g.rec, `subjects[${i}]`)];
        b.add("k8s_bind", b.node("anyone", ANYONE_KEY), subject, "maybe", "k8s_rbac", c);
      }
    }
  }
  const grant = (subject: NodeId, g: Binding, can: K8sAbilities, c: EvidenceCitation[]) => {
    const { cluster, ns } = g;
    // The administrators' group is a node of every cluster with a grant, whatever the grant allows.
    const masters = b.group(cluster, MASTERS, g.rec);
    b.add("k8s_admin", subject, masters, can.admin, "k8s_rbac", c);
    toSas("k8s_pod_as_sa", subject, cluster, ns, can.podAsSa, "k8s_rbac", c);
    toSas("k8s_sa_token", subject, cluster, ns, can.saToken, "k8s_rbac", c);
    toSas("k8s_impersonate", subject, cluster, ns, can.impersonateSa, "k8s_rbac", c);
    toSas("k8s_node_proxy", subject, cluster, undefined, can.nodeProxy === "no" ? "no" : "maybe", "k8s_rbac", c);
    toNames("users", subject, cluster, can.impersonateUsers, c);
    toNames("groups", subject, cluster, can.impersonateGroups, c);
    if (can.escalate !== "no") {
      // Granting oneself anything still needs a binding: proven only when the same scope may create one.
      const t: Tri = can.escalate === "yes" && can.createBinding === "yes" ? "yes" : "maybe";
      if (g.clusterScope) b.add("k8s_escalate", subject, masters, t, "k8s_rbac", c);
      else toSas("k8s_escalate", subject, cluster, ns, t, "k8s_rbac", c);
    }
  };
  for (const g of bindings(evidence, roles)) {
    if (b.halted) break;
    const can = abilities(rulesOf(g.role), g.clusterScope);
    const ruleCite = g.role === undefined ? cite(g.rec, "role_ref") : cite(g.role, "rules");
    for (const [i, s] of g.subjects.entries()) {
      if (b.halted) break;
      const subject = subjectNode(b, g.cluster, asTree(s), asTree(g.keys[i]), g.rec);
      if (subject !== undefined) grant(subject, g, can, [cite(g.rec, `subjects[${i}]`), ruleCite]);
    }
  }

  // ---- group membership and the cluster administrators ----
  const bindAll = (cluster: string, ns: string | undefined, group: NodeId, rec: EvidenceRecord) => {
    for (const sa of b.sasIn(cluster, ns)) {
      if (b.halted) break;
      b.add("k8s_bind", sa.node, group, "yes", "k8s_rbac", [cite(sa.rec), cite(rec)]);
    }
  };
  for (const [cluster, groups] of b.groups) {
    if (b.halted) break;
    for (const [g, rec] of groups) {
      if (b.halted) break;
      const key = b.nodes.get(g)?.key.slice(cluster.length + 1);
      if (key === MASTERS) {
        toSas("k8s_pod_as_sa", g, cluster, undefined, "yes", "k8s_rbac", [cite(rec)]);
      } else if (key === ALL_SAS) {
        bindAll(cluster, undefined, g, rec);
      } else if (key?.startsWith("nsgroup|") === true) {
        bindAll(cluster, key.slice("nsgroup|".length), g, rec);
      } else if (key === AUTHENTICATED) {
        bindAll(cluster, undefined, g, rec);
        for (const [u, urec] of b.users.get(cluster) ?? []) {
          if (b.halted) break;
          b.add("k8s_bind", u, g, "yes", "k8s_rbac", [cite(urec), cite(rec)]);
        }
      } else if (key === UNAUTHENTICATED) {
        b.add("k8s_bind", b.node("anyone", ANYONE_KEY), g, "maybe", "k8s_rbac", [cite(rec)]);
      }
    }
  }

  // ---- out of the cluster to AWS ----
  for (const r of evidence) {
    if (b.halted) break;
    const cluster = clusterKeyOf(r);
    if (cluster === undefined) continue;
    const m = r.material as Tree;
    if (r.kind === "k8s.serviceaccount") {
      const p = principal(str(m.irsa_role_arn_h));
      const sa = saOf.get(r);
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
      const ns = str(m.namespace) ?? str(m.namespace_h);
      const name = str(m.serviceAccount) ?? str(m.serviceAccount_h);
      const sa = ns === undefined || name === undefined ? undefined : b.sa(cluster, ns, name);
      if (p === undefined || sa === undefined) continue;
      const t = p.trust === undefined ? "maybe" : trustAllows(p.trust, "sts:AssumeRole", podsService);
      b.add("pod_identity", sa.node, p.node, t, "pod_identity", [
        cite(sa.rec),
        cite(r),
        cite(p.rec, "AssumeRolePolicyDocument"),
      ]);
    } else if (r.kind === "eks.nodegroup") {
      const p = principal(str(m.nodeRole_h));
      const sas = b.sasIn(cluster);
      if (p === undefined || sas.length === 0 || !b.opens("maybe", "node_role", p.node, cluster)) continue;
      // Whether a pod reaches the node's credentials depends on the metadata hop limit and network policy, which
      // no record here decides.
      for (const sa of sas) {
        if (b.halted) break;
        b.add("node_role", sa.node, p.node, "maybe", "imds", [cite(sa.rec), cite(r, "nodeRole_h"), cite(p.rec)]);
      }
    }
  }

  const nodes = [...b.nodes.values()].sort((x, y) => (x.node < y.node ? -1 : x.node > y.node ? 1 : 0));
  const edges = [...b.edges.values()].sort((x, y) => (x.edge < y.edge ? -1 : x.edge > y.edge ? 1 : 0));
  return { nodes, edges, modelled: MODELLED_K8S, complete: !b.halted };
}

// A binding subject's node: the same one however often it is asked for.
function subjectNode(
  b: Builder,
  cluster: string,
  s: Tree | undefined,
  j: Tree | undefined,
  rec: EvidenceRecord,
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
    return user === undefined ? undefined : b.identity(cluster, "k8s_user", user, rec);
  }
  if (kind === "Group") {
    const nsGroup = str(j.ns_group);
    if (nsGroup !== undefined) return b.group(cluster, `nsgroup|${nsGroup}`, rec);
    const g = str(j.group);
    return g === undefined ? undefined : b.group(cluster, g, rec);
  }
  return undefined;
}
