import { beforeEach, describe, expect, it } from "vitest";
import { FakeTransport, policy as fieldPolicy, KEY, SCOPE } from "../collectors/k8s/__fixtures__/cluster.js";
import { collectKind, type KindSpec, type RunCtx } from "../collectors/k8s/collect.js";
import { configMapsSpec } from "../collectors/k8s/configmaps.js";
import { clusterRoleBindingsSpec, clusterRolesSpec, roleBindingsSpec, rolesSpec } from "../collectors/k8s/rbac.js";
import { serviceAccountsSpec } from "../collectors/k8s/serviceaccounts.js";
import { ByteBudget, DEFAULT_SELF, type K8sItem } from "../collectors/k8s/types.js";
import type { EvidenceKind, EvidenceRecord } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence, normaliseK8sItem } from "../normalise/evidence.js";
import { newGlobRegistries } from "../normalise/globs.js";
import { HandleTable } from "../normalise/handles.js";
import { retainedHeapBytes } from "../run/__fixtures__/heap.js";
import { buildK8sEdges, type K8sGraph, rulesAllow } from "./edges/k8s.js";
import { type OpCounter, opCounter } from "./glob.js";
import { graphSha256 } from "./search.js";
import { edgeLimit, type GraphEdge, MAX_BUILDER_EDGES, nodeIdOf } from "./types.js";

// Kubernetes edges. Every record goes through the production path: Kubernetes objects through the collector's own
// reduce (src/collectors/k8s) and normaliseK8sItem, AWS items through normaliseEvidence. The graph joins on keys only;
// nothing here is a real cluster or account.

const A = SCOPE.account;
const CLUSTER = SCOPE.cluster;
const CK = `${A}|${SCOPE.region}|${CLUSTER}`;
const keyed = keyedHasher(KEY);
const handles = new HandleTable({ rng: seededRng(1) });

let records: EvidenceRecord[];
let uid = 0;
let k8s: { sas: unknown[]; crs: unknown[]; rs: unknown[]; crbs: unknown[]; rbs: unknown[]; cms: unknown[] };

function nctx(region: string, api: string, cluster?: string): NormaliseContext {
  return {
    run_id: "01J00000000000000000000000" as never,
    account: A,
    region: region as never,
    ...(cluster === undefined ? {} : { cluster: cluster as never }),
    observed_at: "2026-10-22T00:00:00.000Z" as never,
    source: { api, page: 1, response_sha256: "0".repeat(64) as never, request: {} },
    keyed,
    handles,
    globs: newGlobRegistries(),
    clusters: [CLUSTER as never],
  };
}

function aws(kind: EvidenceKind, raw: Record<string, unknown>, region = SCOPE.region): EvidenceRecord {
  const r = normaliseEvidence(kind, raw, nctx(region, "test:Describe"));
  if (!r.ok) throw new Error(`${kind}: ${r.reason} ${r.detail}`);
  records.push(r.record);
  return r.record;
}

const nextUid = (): string => {
  uid += 1;
  return `uid-${uid}`;
};
const meta = (name: string, namespace?: string) => ({
  name,
  uid: nextUid(),
  creationTimestamp: "2026-09-01T00:00:00Z",
  ...(namespace === undefined ? {} : { namespace }),
});
const sa = (name: string, namespace: string, annotations?: Record<string, string>) =>
  k8s.sas.push({ metadata: { ...meta(name, namespace), ...(annotations === undefined ? {} : { annotations }) } });
const rule = (apiGroups: string[], resources: string[], verbs: string[], resourceNames?: string[]) => ({
  apiGroups,
  resources,
  verbs,
  ...(resourceNames === undefined ? {} : { resourceNames }),
});
const clusterRole = (name: string, ...rules: unknown[]) => k8s.crs.push({ metadata: meta(name), rules });
const role = (name: string, namespace: string, ...rules: unknown[]) =>
  k8s.rs.push({ metadata: meta(name, namespace), rules });
type Subj = { kind: string; name: string; namespace?: string };
const crb = (name: string, roleName: string, ...subjects: Subj[]) =>
  k8s.crbs.push({ metadata: meta(name), roleRef: { kind: "ClusterRole", name: roleName }, subjects });
const rb = (name: string, namespace: string, roleRef: { kind: string; name: string }, ...subjects: Subj[]) =>
  k8s.rbs.push({ metadata: meta(name, namespace), roleRef, subjects });
const G = (name: string): Subj => ({ kind: "Group", name });
const U = (name: string): Subj => ({ kind: "User", name });
const SA = (name: string, namespace: string): Subj => ({ kind: "ServiceAccount", name, namespace });

const iamArn = (kind: "role" | "user", name: string) => `arn:aws:iam::${A}:${kind}/${name}`;
const doc = (...Statement: unknown[]) => ({ Version: "2012-10-17", Statement });
function iamRole(name: string, trust: unknown): EvidenceRecord {
  return aws(
    "iam.role",
    {
      RoleName: name,
      RoleId: `AROA${name.toUpperCase().padEnd(16, "X")}`,
      Arn: iamArn("role", name),
      Path: "/",
      CreateDate: "2026-01-01T00:00:00Z",
      AssumeRolePolicyDocument: trust,
      RolePolicyList: [],
      RoleLastUsed: {},
    },
    "global",
  );
}
function iamUser(name: string): EvidenceRecord {
  return aws(
    "iam.user",
    {
      UserName: name,
      UserId: `AIDA${name.toUpperCase().padEnd(16, "X")}`,
      Arn: iamArn("user", name),
      Path: "/",
      CreateDate: "2026-01-01T00:00:00Z",
      UserPolicyList: [],
    },
    "global",
  );
}
const podsTrust = doc({
  Effect: "Allow",
  Principal: { Service: "pods.eks.amazonaws.com" },
  Action: ["sts:AssumeRole", "sts:TagSession"],
});
const oidcTrust = doc({
  Effect: "Allow",
  Principal: { Federated: `arn:aws:iam::${A}:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC` },
  Action: "sts:AssumeRoleWithWebIdentity",
  Condition: { StringEquals: { "oidc.eks.us-east-1.amazonaws.com/id/ABC:sub": "system:serviceaccount:a:b" } },
});
const ec2Trust = doc({ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" });

function accessEntry(principal: string, over: Record<string, unknown> = {}): EvidenceRecord {
  return aws("eks.access_entry", {
    clusterName: CLUSTER,
    principalArn: principal,
    accessEntryArn: `arn:aws:eks:${SCOPE.region}:${A}:access-entry/${CLUSTER}/x/${records.length}`,
    type: "STANDARD",
    ...over,
  });
}

async function collectInto(spec: KindSpec<never>, path: string, items: unknown[]): Promise<void> {
  const out: K8sItem[] = [];
  const t = new FakeTransport().set(path, items);
  const ctx: RunCtx = {
    transport: t,
    policy: fieldPolicy(),
    scope: SCOPE,
    cluster_ca: undefined,
    self: DEFAULT_SELF,
    budget: new ByteBudget(1 << 30),
    page_limit: 500,
    signal: new AbortController().signal,
    now: () => new Date("2026-10-22T00:00:00Z"),
    emit: (i) => out.push(i),
  };
  await collectKind(spec, ctx);
  for (const item of out) {
    const r = normaliseK8sItem(item, nctx(SCOPE.region, item.api, CLUSTER));
    if (!r.ok) throw new Error(`${item.kind}: ${r.reason} ${r.detail}`);
    records.push(r.record);
  }
}

async function build(
  opts: { budget?: number | OpCounter; shuffle?: boolean; maxEdges?: number } = {},
): Promise<K8sGraph> {
  await collectInto(serviceAccountsSpec as never, "/api/v1/serviceaccounts", k8s.sas);
  await collectInto(clusterRolesSpec as never, "/apis/rbac.authorization.k8s.io/v1/clusterroles", k8s.crs);
  await collectInto(rolesSpec as never, "/apis/rbac.authorization.k8s.io/v1/roles", k8s.rs);
  await collectInto(
    clusterRoleBindingsSpec as never,
    "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
    k8s.crbs,
  );
  await collectInto(roleBindingsSpec as never, "/apis/rbac.authorization.k8s.io/v1/rolebindings", k8s.rbs);
  await collectInto(configMapsSpec as never, "/api/v1/configmaps", k8s.cms);
  const evidence = opts.shuffle === true ? [...records].reverse() : records;
  return buildK8sEdges({
    evidence,
    ...(opts.budget === undefined
      ? {}
      : { budget: typeof opts.budget === "number" ? opCounter(opts.budget) : opts.budget }),
    ...(opts.maxEdges === undefined ? {} : { maxEdges: opts.maxEdges }),
  });
}

const principalNode = (r: EvidenceRecord) => nodeIdOf("principal", r.resource.stable_id_h);
const saNode = (ns: string, name: string) => {
  const p = fieldPolicy();
  const key = (v: string) => (/^(default|kube-system|kube-public|kube-node-lease)$/.test(v) ? v : p.keyring.hash(v));
  return nodeIdOf("k8s_sa", `${CK}|${key(ns)}|${key(name)}`);
};
const groupNode = (name: string) => nodeIdOf("k8s_group", `${CK}|${name}`);
const MASTERS = groupNode("system:masters");
const ANYONE = nodeIdOf("anyone", "anyone");

function edge(g: K8sGraph, kind: GraphEdge["kind"], from: string, to: string): GraphEdge | undefined {
  return g.edges.find((e) => e.kind === kind && e.from === from && e.to === to);
}
function reaches(g: K8sGraph, from: string, to: string, provenOnly = true): GraphEdge[] | undefined {
  // Breadth-first over the edges: the test's own reachability, independent of the search slice.
  const prev = new Map<string, GraphEdge>();
  const queue = [from];
  const seen = new Set(queue);
  while (queue.length > 0) {
    const n = queue.shift() as string;
    if (n === to) {
      const path: GraphEdge[] = [];
      for (let at = to; at !== from; ) {
        const e = prev.get(at) as GraphEdge;
        path.unshift(e);
        at = e.from;
      }
      return path;
    }
    for (const e of g.edges) {
      if (e.from === n && !seen.has(e.to) && (!provenOnly || e.certainty === "proven")) {
        seen.add(e.to);
        prev.set(e.to, e);
        queue.push(e.to);
      }
    }
  }
  return undefined;
}

beforeEach(() => {
  records = [];
  k8s = { sas: [], crs: [], rs: [], crbs: [], rbs: [], cms: [] };
});

describe("keys", () => {
  it("the collector's keyring and the normaliser's keyed hash agree (the joins below rest on it)", () => {
    expect(fieldPolicy().keyring.hash("platform")).toBe(keyed("platform"));
  });

  it("join keys are volatile: a namespace or subject name never appears in material, and ahash ignores them", async () => {
    sa("web", "team-a");
    clusterRole("ops", rule(["*"], ["*"], ["*"]));
    crb("ops", "ops", G("platform"), U("alice"), SA("web", "team-a"), G("system:serviceaccounts:team-a"));
    await build();
    for (const r of records.filter((x) => x.kind.startsWith("k8s."))) {
      const material = JSON.stringify(r.material);
      for (const s of ["team-a", "platform", "alice", "web"]) expect(material).not.toContain(s);
      expect(JSON.stringify(r.volatile)).not.toContain("team-a");
    }
    const binding = records.find((r) => r.kind === "k8s.rbac_binding") as EvidenceRecord;
    expect(binding.volatile.join).toEqual({
      subjects: [
        { group: keyed("platform") },
        { user: keyed("alice") },
        { ns: keyed("team-a"), name: keyed("web") },
        { ns_group: keyed("team-a") },
      ],
    });
  });
});

describe("AWS into the cluster", () => {
  it("an access entry group bound to cluster-admin reaches every service account and its Pod Identity role", async () => {
    const deployer = iamRole("deployer", ec2Trust);
    const data = iamRole("data", podsTrust);
    sa("web", "team-a");
    sa("default", "kube-system");
    crb("platform-admin", "cluster-admin", G("platform"));
    clusterRole("cluster-admin", rule(["*"], ["*"], ["*"]));
    accessEntry(iamArn("role", "deployer"), { kubernetesGroups: ["platform"] });
    aws("eks.pod_identity_assoc", {
      clusterName: CLUSTER,
      associationArn: `arn:aws:eks:${SCOPE.region}:${A}:podidentityassociation/${CLUSTER}/a-1`,
      roleArn: iamArn("role", "data"),
      namespace: "team-a",
      serviceAccount: "web",
    });
    const g = await build();
    const path = reaches(g, principalNode(deployer), principalNode(data));
    // The admin's own rules create pods anywhere: the shortest path skips the administrators' group.
    expect(path?.map((e) => e.kind)).toEqual(["access_entry", "k8s_pod_as_sa", "pod_identity"]);
    expect(path?.every((e) => e.certainty === "proven")).toBe(true);
    expect(path?.map((e) => e.basis)).toEqual(["eks_access_entry", "k8s_rbac", "pod_identity"]);
    expect(edge(g, "k8s_admin", groupNode(keyed("platform")), MASTERS)?.certainty).toBe("proven");
    for (const e of g.edges) expect(e.cites.length).toBeGreaterThanOrEqual(1);
    expect(edge(g, "k8s_pod_as_sa", MASTERS, saNode("kube-system", "default"))?.certainty).toBe("proven");
  });

  it("a Pod Identity role whose trust does not admit the pods service gets no edge; an unread trust is conditional", async () => {
    iamRole("nottrusting", ec2Trust);
    sa("web", "team-a");
    aws("eks.pod_identity_assoc", {
      clusterName: CLUSTER,
      associationArn: `arn:aws:eks:${SCOPE.region}:${A}:podidentityassociation/${CLUSTER}/a-2`,
      roleArn: iamArn("role", "nottrusting"),
      namespace: "team-a",
      serviceAccount: "web",
    });
    const g = await build();
    expect(g.edges.filter((e) => e.kind === "pod_identity")).toEqual([]);
  });

  it("access policies: cluster admin reaches the administrators; edit in a namespace reaches only that namespace", async () => {
    const admin = iamRole("admin", ec2Trust);
    const editor = iamRole("editor", ec2Trust);
    sa("web", "team-a");
    sa("api", "team-b");
    accessEntry(iamArn("role", "admin"), {
      accessPolicies: [
        {
          policyArn: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
          accessScope: { type: "cluster" },
        },
      ],
    });
    accessEntry(iamArn("role", "editor"), {
      accessPolicies: [
        {
          policyArn: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy",
          accessScope: { type: "namespace", namespaces: ["team-a"] },
        },
      ],
    });
    const g = await build();
    expect(edge(g, "access_entry", principalNode(admin), MASTERS)?.certainty).toBe("proven");
    expect(edge(g, "access_entry", principalNode(editor), saNode("team-a", "web"))?.certainty).toBe("proven");
    expect(edge(g, "access_entry", principalNode(editor), saNode("team-b", "api"))).toBeUndefined();
  });

  it("aws-auth maps an IAM user to a user and groups; a RoleBinding reaches only its own namespace", async () => {
    const dev = iamUser("dev");
    sa("web", "team-a");
    sa("api", "team-b");
    role("deployer", "team-a", rule(["apps"], ["deployments"], ["create", "get"]));
    rb("dev-deploy", "team-a", { kind: "Role", name: "deployer" }, U("dev-user"));
    k8s.cms.push({
      metadata: meta("aws-auth", "kube-system"),
      data: { mapUsers: `- userarn: ${iamArn("user", "dev")}\n  username: dev-user\n  groups: [readers]\n` },
    });
    const g = await build();
    const user = nodeIdOf("k8s_user", `${CK}|${keyed("dev-user")}`);
    expect(edge(g, "aws_auth", principalNode(dev), user)?.certainty).toBe("proven");
    expect(edge(g, "aws_auth", principalNode(dev), groupNode(keyed("readers")))?.basis).toBe("aws_auth");
    expect(edge(g, "k8s_pod_as_sa", user, saNode("team-a", "web"))?.certainty).toBe("proven");
    expect(edge(g, "k8s_pod_as_sa", user, saNode("team-b", "api"))).toBeUndefined();
  });

  it("an access entry group and a binding group join on the same key", () => {
    iamRole("r", ec2Trust);
    accessEntry(iamArn("role", "r"), { kubernetesGroups: ["platform", "system:masters"] });
    const entry = records.at(-1) as EvidenceRecord;
    expect(entry.material.kubernetesGroups_h).toEqual([keyed("platform")]);
    expect(entry.material.kubernetesGroups).toEqual(["system:masters"]);
  });
});

describe("RBAC inside the cluster", () => {
  it("serviceaccounts/token through */token, impersonation and nodes/proxy", async () => {
    sa("web", "team-a");
    clusterRole("tokens", rule([""], ["*/token"], ["create"]));
    clusterRole("imp", rule([""], ["groups"], ["impersonate"]));
    clusterRole("proxy", rule([""], ["nodes/proxy"], ["get"]));
    crb("t", "tokens", U("t"));
    crb("i", "imp", U("i"));
    crb("p", "proxy", U("p"));
    const g = await build();
    const u = (n: string) => nodeIdOf("k8s_user", `${CK}|${keyed(n)}`);
    expect(edge(g, "k8s_sa_token", u("t"), saNode("team-a", "web"))?.certainty).toBe("proven");
    expect(edge(g, "k8s_impersonate", u("i"), MASTERS)?.certainty).toBe("proven");
    expect(edge(g, "k8s_node_proxy", u("p"), saNode("team-a", "web"))?.certainty).toBe("conditional");
  });

  it("impersonating groups through a RoleBinding grants nothing: groups are cluster-scoped", async () => {
    sa("web", "team-a");
    clusterRole("imp", rule([""], ["groups"], ["impersonate"]));
    rb("i", "team-a", { kind: "ClusterRole", name: "imp" }, U("i"));
    const g = await build();
    expect(g.edges.filter((e) => e.kind === "k8s_impersonate")).toEqual([]);
  });

  it("a rule limited to named objects is conditional", async () => {
    sa("web", "team-a");
    role("tok", "team-a", rule([""], ["serviceaccounts/token"], ["create"], ["web"]));
    rb("tok", "team-a", { kind: "Role", name: "tok" }, U("x"));
    const g = await build();
    const e = edge(g, "k8s_sa_token", nodeIdOf("k8s_user", `${CK}|${keyed("x")}`), saNode("team-a", "web"));
    expect(e?.certainty).toBe("conditional");
  });

  it("escalate is proven only with create on the binding kind of its scope", async () => {
    clusterRole("esc", rule(["rbac.authorization.k8s.io"], ["clusterroles"], ["escalate"]));
    clusterRole(
      "esc-bind",
      rule(["rbac.authorization.k8s.io"], ["clusterroles"], ["bind"]),
      rule(["rbac.authorization.k8s.io"], ["clusterrolebindings"], ["create"]),
    );
    crb("a", "esc", U("a"));
    crb("b", "esc-bind", U("b"));
    const g = await build();
    const u = (n: string) => nodeIdOf("k8s_user", `${CK}|${keyed(n)}`);
    expect(edge(g, "k8s_escalate", u("a"), MASTERS)?.certainty).toBe("conditional");
    expect(edge(g, "k8s_escalate", u("b"), MASTERS)?.certainty).toBe("proven");
  });

  it("group membership: every SA joins system:serviceaccounts, a namespace's SAs its group, anyone the unauthenticated", async () => {
    sa("web", "team-a");
    sa("api", "team-b");
    clusterRole("view", rule([""], ["pods"], ["get"]));
    crb("all", "view", G("system:serviceaccounts"), G("system:serviceaccounts:team-a"), G("system:unauthenticated"));
    crb("anon", "view", U("system:anonymous"));
    const g = await build();
    const all = groupNode("system:serviceaccounts");
    expect(edge(g, "k8s_bind", saNode("team-a", "web"), all)?.certainty).toBe("proven");
    expect(edge(g, "k8s_bind", saNode("team-b", "api"), all)?.certainty).toBe("proven");
    const nsA = groupNode(`nsgroup|${keyed("team-a")}`);
    expect(edge(g, "k8s_bind", saNode("team-a", "web"), nsA)).toBeDefined();
    expect(edge(g, "k8s_bind", saNode("team-b", "api"), nsA)).toBeUndefined();
    expect(edge(g, "k8s_bind", ANYONE, groupNode("system:unauthenticated"))?.certainty).toBe("conditional");
    const anon = nodeIdOf("k8s_user", `${CK}|${keyed("system:anonymous")}`);
    expect(edge(g, "k8s_bind", ANYONE, anon)?.certainty).toBe("conditional");
  });

  it("a binding to a role the run did not read grants nothing, unless it names cluster-admin", async () => {
    sa("web", "team-a");
    crb("ghost", "ghost-role", U("g"));
    crb("ca", "cluster-admin", U("c"));
    const g = await build();
    const u = (n: string) => nodeIdOf("k8s_user", `${CK}|${keyed(n)}`);
    expect(g.edges.some((e) => e.from === u("g"))).toBe(false);
    expect(edge(g, "k8s_admin", u("c"), MASTERS)?.certainty).toBe("proven");
  });
});

describe("out of the cluster", () => {
  it("IRSA is conditional (the subject condition is not read); a trust with no web identity gets none", async () => {
    iamRole("irsa", oidcTrust);
    iamRole("plain", ec2Trust);
    sa("web", "team-a", { "eks.amazonaws.com/role-arn": iamArn("role", "irsa") });
    sa("api", "team-a", { "eks.amazonaws.com/role-arn": iamArn("role", "plain") });
    const g = await build();
    const irsa = g.edges.filter((e) => e.kind === "irsa");
    expect(irsa).toHaveLength(1);
    expect(irsa[0]?.from).toBe(saNode("team-a", "web"));
    expect(irsa[0]?.certainty).toBe("conditional");
  });

  it("every pod may reach the node role through the metadata service: conditional, basis imds", async () => {
    const node = iamRole("node", ec2Trust);
    sa("web", "team-a");
    aws("eks.nodegroup", {
      clusterName: CLUSTER,
      nodegroupArn: `arn:aws:eks:${SCOPE.region}:${A}:nodegroup/${CLUSTER}/ng/1`,
      nodeRole: iamArn("role", "node"),
    });
    const g = await build();
    const e = edge(g, "node_role", saNode("team-a", "web"), principalNode(node));
    expect(e?.certainty).toBe("conditional");
    expect(e?.basis).toBe("imds");
  });
});

describe("the graph", () => {
  it("is the same whatever order the evidence arrives in, and stops incomplete when the budget runs out", async () => {
    sa("web", "team-a");
    sa("api", "team-b");
    clusterRole("cluster-admin", rule(["*"], ["*"], ["*"]));
    crb("x", "cluster-admin", G("platform"));
    const a = await build();
    records = [];
    const b = await build({ shuffle: true });
    expect(b).toEqual(a);
    records = [];
    const c = await build({ budget: 1 });
    expect(c.complete).toBe(false);
    expect(c.edges).toHaveLength(1);
    expect(a.complete).toBe(true);
    expect(a.modelled).toEqual(["k8s_rbac", "eks_access_entry", "aws_auth", "pod_identity", "irsa", "imds"]);
  });

  // What the default `edit` role grants over a namespace's service accounts: a pod as one, its token, its identity.
  const edit = () =>
    clusterRole(
      "edit",
      rule([""], ["pods"], ["create"]),
      rule([""], ["serviceaccounts/token"], ["create"]),
      rule([""], ["serviceaccounts"], ["impersonate"]),
    );
  const EDIT = { kind: "ClusterRole", name: "edit" };
  const names = (n: number, prefix: string) => Array.from({ length: n }, (_, i) => `${prefix}-${i}`);

  it("stops at the edge cap when one binding names hundreds of subjects over hundreds of accounts", async () => {
    edit();
    for (const n of names(300, "sa")) sa(n, "team-a");
    rb("flood", "team-a", EDIT, ...names(300, "nobody").map(U));
    const budget = opCounter(50_000_000);
    const g = await build({ budget });
    expect(300 * 300 * 3).toBeGreaterThan(MAX_BUILDER_EDGES);
    expect(g.complete).toBe(false);
    expect(g.edges).toHaveLength(MAX_BUILDER_EDGES);
    // The first edge past the cap ends the build: nothing is tried after it.
    expect(budget.used).toBe(MAX_BUILDER_EDGES + 1);
    expect(graphSha256(g)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("keeps a deterministic subset of the whole graph under a lowered cap, and is whole exactly at it", async () => {
    edit();
    for (const n of names(4, "sa")) sa(n, "team-a");
    rb("some", "team-a", EDIT, ...names(3, "user").map(U));
    const full = await build();
    expect(full).toMatchObject({ complete: true });
    records = [];
    const cut = await build({ maxEdges: 5 });
    expect(cut.complete).toBe(false);
    expect(cut.edges).toHaveLength(5);
    for (const x of cut.edges) expect(full.edges).toContainEqual(x);
    records = [];
    expect(await build({ maxEdges: 5, shuffle: true })).toEqual(cut);
    records = [];
    expect(await build({ maxEdges: full.edges.length })).toEqual(full);
  });

  it("draws a grant once, however many bindings repeat it", async () => {
    edit();
    for (const n of names(10, "sa")) sa(n, "team-a");
    for (const n of names(40, "again")) rb(n, "team-a", EDIT, U("dev"), U("dev"));
    const budget = opCounter(1_000);
    const g = await build({ budget });
    expect(g.complete).toBe(true);
    // Three abilities over ten accounts, and the administrators' group over the same ten.
    expect(g.edges.filter((x) => x.from !== MASTERS)).toHaveLength(30);
    expect(g.edges).toHaveLength(40);
    expect(budget.used).toBe(g.edges.length);
  });

  it.each([Number.NaN, Number.POSITIVE_INFINITY, -1, undefined])("a cap of %s is the hard cap", (asked) => {
    expect(edgeLimit(asked)).toBe(MAX_BUILDER_EDGES);
  });

  it("a lowered cap is a whole count, and never above the hard cap", () => {
    expect(edgeLimit(0)).toBe(0);
    expect(edgeLimit(3.7)).toBe(3);
    expect(edgeLimit(MAX_BUILDER_EDGES + 1)).toBe(MAX_BUILDER_EDGES);
  });

  it("still stops at the hard cap when the cap it is given is not a number", async () => {
    edit();
    for (const n of names(300, "sa")) sa(n, "team-a");
    rb("flood", "team-a", EDIT, ...names(300, "nobody").map(U));
    const g = await build({ maxEdges: Number.NaN });
    expect(g.complete).toBe(false);
    expect(g.edges).toHaveLength(MAX_BUILDER_EDGES);
  });

  // Records as normalise leaves them, for estates too large to collect here and for a chosen evidence order.
  const record = (kind: string, id: string, material: object, join: object = {}): EvidenceRecord =>
    ({
      eid: `e/${id}`,
      ahash: "0".repeat(64),
      kind,
      source: { account: A, region: SCOPE.region, cluster: CLUSTER },
      resource: { stable_id_h: id },
      material,
      volatile: { join },
    }) as unknown as EvidenceRecord;
  const editRole = (id: string, named = 0) =>
    record("k8s.rbac_role", id, {
      rules: [
        {
          api_groups: ["core"],
          resources: ["pods", "serviceaccounts", "serviceaccounts/token"],
          verbs: ["create", "impersonate"],
          resource_names_count: named,
        },
      ],
    });
  function bindingOf(users: number) {
    const subjects = names(users, "user").map(() => ({ kind: "User" }));
    const keys = names(users, "user").map((user) => ({ user }));
    return (id: string, roleId: string) =>
      record(
        "k8s.rbac_binding",
        id,
        { scope: "Namespaced", role_ref: { name_h: roleId }, subjects },
        { ns: "team-a", subjects: keys },
      );
  }
  const account = (id: string) => record("k8s.serviceaccount", id, {}, { ns: "team-a", name: id });

  it("holds no more for a hundred thousand grants that reach nothing than for the subjects they name", () => {
    const bind = bindingOf(5_000);
    const last = bind("z-last", "edit");
    const { material } = last;
    // The builder reads the last binding after it has been through every other one.
    const held: number[] = [];
    Object.defineProperty(last, "material", {
      get: () => {
        held.push(retainedHeapBytes());
        return material;
      },
    });
    const budget = opCounter(1_000);
    const bindings = names(19, "binding").map((id) => bind(id, "edit"));
    const g = buildK8sEdges({ evidence: [editRole("edit"), ...bindings, last], budget });
    expect(held.length).toBeGreaterThan(2);
    expect(Math.max(...held) - (held[0] as number)).toBeLessThan(4 * 1024 * 1024);
    expect(g).toEqual(buildK8sEdges({ evidence: [editRole("edit"), bind("only", "edit")] }));
    expect(g).toMatchObject({ complete: true, edges: [] });
    expect(g.nodes).toHaveLength(5_001);
    expect(budget.used).toBe(0);
  });

  it("draws the same edges when there are more fan-outs than it remembers", () => {
    const bind = bindingOf(34_000);
    const evidence = [account("web"), editRole("edit"), bind("a", "edit")];
    const once = buildK8sEdges({ evidence });
    const budget = opCounter(1_000_000);
    const twice = buildK8sEdges({ evidence: [...evidence, bind("b", "edit")], budget });
    // Compared as one string each: a deep comparison of a hundred thousand edges takes far longer than the build.
    expect(JSON.stringify(twice) === JSON.stringify(once)).toBe(true);
    expect(once.edges).toHaveLength(34_000 * 3 + 1);
    // Only the few fan-outs past the limit cost operations twice.
    expect(budget.used - twice.edges.length).toBe(34_000 * 3 - 100_000);
  }, 60_000);

  it("cites the first binding that proves an edge, over an earlier one that only may grant it", () => {
    const bind = bindingOf(1);
    const evidence = [
      account("web"),
      editRole("limited", 1),
      editRole("edit"),
      bind("a", "limited"),
      bind("b", "edit"),
      bind("c", "edit"),
      bind("d", "limited"),
    ];
    const g = buildK8sEdges({ evidence });
    const drawn = g.edges.filter((x) => x.from !== MASTERS);
    expect(drawn.map((x) => x.kind).sort()).toEqual(["k8s_impersonate", "k8s_pod_as_sa", "k8s_sa_token"]);
    for (const x of drawn) {
      expect(x.certainty).toBe("proven");
      expect(x.cites.map((c) => c.ref)).toEqual(["e/b", "e/edit", "e/web"]);
      expect(x.cites[0]?.fields).toEqual(["material.subjects[0]"]);
    }
    expect(buildK8sEdges({ evidence: [...evidence].reverse() })).toEqual(g);
  });

  it("does not fill fan-out repeat tracking with node groups in clusters that have no service accounts", () => {
    const emptyCluster = "empty-cluster";
    const roles: EvidenceRecord[] = [];
    const emptyGroups: EvidenceRecord[] = [];
    for (let i = 0; i < 100_000; i++) {
      const id = String(i).padStart(6, "0");
      const arn = `h:role:${id}`;
      roles.push(record("iam.role", `role-${id}`, { Arn_h: arn }));
      emptyGroups.push({
        eid: `e/0-ng-${id}`,
        ahash: "0".repeat(64),
        kind: "eks.nodegroup",
        source: { account: A, region: SCOPE.region },
        cluster_attribution: { cluster: emptyCluster },
        resource: { stable_id_h: `ng-${id}` },
        material: { nodeRole_h: arn },
        volatile: { join: {} },
      } as unknown as EvidenceRecord);
    }
    const liveRole = record("iam.role", "role-live", { Arn_h: "h:role:live" });
    const ng = (eid: string) =>
      ({
        eid,
        ahash: "0".repeat(64),
        kind: "eks.nodegroup",
        source: { account: A, region: SCOPE.region },
        cluster_attribution: { cluster: CLUSTER },
        resource: { stable_id_h: eid },
        material: { nodeRole_h: "h:role:live" },
        volatile: { join: {} },
      }) as unknown as EvidenceRecord;
    const budget = opCounter(10);
    const g = buildK8sEdges({
      evidence: [...roles, ...emptyGroups, liveRole, account("web"), ng("e/z-ng-1"), ng("e/z-ng-2")],
      budget,
    });
    expect(g.complete).toBe(true);
    expect(g.edges).toHaveLength(1);
    expect(budget.used).toBe(1);
  }, 60_000);

  it("rulesAllow follows Kubernetes RBAC matching", () => {
    const r = (g: string[], res: string[], v: string[], n = 0) => ({
      api_groups: g,
      resources: res,
      verbs: v,
      resource_names_count: n,
    });
    expect(rulesAllow([r(["core"], ["pods"], ["create"])], "core", "pods", "create")).toBe("yes");
    expect(rulesAllow([r(["apps"], ["pods"], ["create"])], "core", "pods", "create")).toBe("no");
    expect(rulesAllow([r(["*"], ["*"], ["*"])], "batch", "jobs", "create")).toBe("yes");
    expect(rulesAllow([r(["core"], ["*/token"], ["create"])], "core", "serviceaccounts/token", "create")).toBe("yes");
    expect(rulesAllow([r(["core"], ["*/token"], ["create"])], "core", "pods", "create")).toBe("no");
    expect(rulesAllow([r(["core"], ["pods"], ["create"], 1)], "core", "pods", "create")).toBe("maybe");
  });
});
