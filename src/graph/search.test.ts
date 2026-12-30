import { describe, expect, it } from "vitest";
import { createLogger } from "../log.js";
import { type CollectorId, type CollectorReceipt, type EvidenceRecord, sha256Hex } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../normalise/evidence.js";
import { globRegistriesFor } from "../normalise/globs.js";
import { HandleTable } from "../normalise/handles.js";
import { retainedHeapBytes } from "../run/__fixtures__/heap.js";
import { OP_BUDGETS } from "../run/budgets.js";
import { type Composition, setComposition } from "../run/composition.js";
import { emptyArtifacts, type StepContext } from "../run/lifecycle.js";
import type { ScopePlan } from "../run/scope.js";
import { buildGraph, graphOutputOf, stageWith } from "../run/steps/graph.js";
import { collapseEquivalents } from "./collapse.js";
import { opCounter, resolveGlobs } from "./glob.js";
import { type MechanismEntry, mechanismStatuses } from "./mechanisms.js";
import { graphSha256, type Jewel, type PathIndex, pathIdOf, pathSummary, SEARCH_CAPS, searchPaths } from "./search.js";
import { type EdgeId, edgeIdOf, type GraphEdge, type GraphNode, type NodeId, nodeIdOf } from "./types.js";

// Search: collapse, reverse uniform-cost search per jewel under reserved shares, caps, per-jewel completeness,
// by_finding and the per-run summary; and the graph step that runs it on a run's evidence.

const A = "111111111111";
const P = (k: string): NodeId => nodeIdOf("principal", k);
const node = (k: string, kind: GraphNode["kind"] = "principal"): GraphNode => ({
  node: kind === "principal" ? P(k) : nodeIdOf(kind, k),
  kind,
  key: k,
  account: A,
});
const ANYONE = nodeIdOf("anyone", "anyone");
const anyoneNode: GraphNode = { node: ANYONE, kind: "anyone", key: "anyone" };
function e(
  from: NodeId,
  to: NodeId,
  o: { cost?: GraphEdge["cost"]; certainty?: GraphEdge["certainty"]; kind?: GraphEdge["kind"] } = {},
): GraphEdge {
  const kind = o.kind ?? "assume";
  return {
    edge: edgeIdOf(kind, from, to, "trust_policy"),
    kind,
    from,
    to,
    certainty: o.certainty ?? "proven",
    basis: "trust_policy",
    cites: [{ ref: "e/0000000000" as never, fields: ["material"], ahash_at_eval: "0".repeat(64) as never }],
    cost: o.cost ?? 1,
  };
}
const ALL_MODELLED: MechanismEntry[] = mechanismStatuses([]).map((m) => ({ id: m.id, status: "modelled" }));
const jewel = (k: string, o: Partial<Jewel> = {}): Jewel => ({
  node: P(k),
  type: "kms_key",
  basis: "keeper",
  asset_class: "signing_key",
  ...o,
});
// A chain anyone → c0 → c1 → … → jewel of n edges.
function chain(n: number, prefix: string, to: NodeId, cost: GraphEdge["cost"] = 1) {
  const nodes = Array.from({ length: n - 1 }, (_, i) => node(`${prefix}${i}`));
  const ids = [ANYONE, ...nodes.map((x) => x.node), to];
  const edges = ids.slice(1).map((t, i) => e(ids[i] as NodeId, t, { cost }));
  return { nodes, edges };
}
function search(nodes: GraphNode[], edges: GraphEdge[], jewels: Jewel[], extra: object = {}) {
  return searchPaths({ run_id: "r1", graph: { nodes, edges }, jewels, mechanisms: ALL_MODELLED, ...extra });
}

describe("the reverse search", () => {
  it("finds the cheapest path from a source to a jewel, with its certainty the weakest edge's", () => {
    const J = node("jewel");
    const a = node("a");
    const b = node("b");
    const edges = [
      e(ANYONE, a.node),
      e(a.node, J.node, { cost: 5 }),
      e(a.node, b.node),
      e(b.node, J.node, { certainty: "conditional" }),
    ];
    const { index } = search([anyoneNode, J, a, b], edges, [jewel("jewel")]);
    expect(index.paths).toHaveLength(1);
    const p = index.paths[0];
    expect(p?.edges).toEqual([edges[0], edges[2], edges[3]].map((x) => x?.edge));
    expect(p?.cost).toBe(3);
    expect(p?.certainty).toBe("conditional");
    expect(p?.source_class).toBe("anyone");
    expect(p?.path).toBe(pathIdOf(p?.edges as EdgeId[]));
    expect(index.per_jewel[P("jewel")]).toEqual({ complete: true, reasons: [] });
  });

  it("stops at depth 6 and cost 12", () => {
    const J = node("jewel");
    const six = chain(6, "s", J.node);
    expect(search([anyoneNode, J, ...six.nodes], six.edges, [jewel("jewel")]).index.paths).toHaveLength(1);
    const seven = chain(7, "s", J.node);
    expect(search([anyoneNode, J, ...seven.nodes], seven.edges, [jewel("jewel")]).index.paths).toHaveLength(0);
    const dear = chain(3, "d", J.node, 5);
    expect(search([anyoneNode, J, ...dear.nodes], dear.edges, [jewel("jewel")]).index.paths).toHaveLength(0);
    expect(SEARCH_CAPS.depth).toBe(6);
    expect(SEARCH_CAPS.cost).toBe(12);
  });

  it("gives each jewel a reserved share: a jewel behind a huge fan-in cannot starve the next", () => {
    const J1 = node("j1");
    const J2 = node("j2");
    const fan = Array.from({ length: 500 }, (_, i) => node(`f${i}`));
    // Distinct edge costs keep the fan from collapsing into one node.
    const edges = [
      ...fan.map((f, i) => e(f.node, J1.node, { cost: ((i % 5) + 1) as GraphEdge["cost"] })),
      e(ANYONE, J2.node),
    ];
    fan.forEach((f, i) => {
      edges.push(e(fan[(i + 1) % fan.length]?.node as NodeId, f.node, { kind: "pass_role" }));
    });
    const budget = opCounter(400);
    const { index, bounded } = search([anyoneNode, J1, J2, ...fan], edges, [jewel("j1"), jewel("j2")], { budget });
    expect(index.per_jewel[P("j1")]).toEqual({ complete: false, reasons: ["cap"] });
    expect(index.per_jewel[P("j2")]).toEqual({ complete: true, reasons: [] });
    expect(index.paths.map((p) => p.jewel)).toContain(P("j2"));
    expect(budget.used).toBeLessThanOrEqual(400);
    expect(bounded?.length).toBe(5);
  });

  it("searches self jewels before code defaults and keeper marks", () => {
    const J1 = node("a-keeper");
    const J2 = node("z-self");
    const edges = [
      ...Array.from({ length: 50 }, (_, i) =>
        e(node(`x${i}`).node, J1.node, { cost: ((i % 5) + 1) as GraphEdge["cost"] }),
      ),
      e(ANYONE, J2.node),
    ];
    // A wall that passes after two clock reads: the start, and the first edge looked at. Whichever jewel goes first
    // is the one searched; the self jewel, though later in node order, goes first.
    let reads = 0;
    const clock = { now: () => (++reads <= 2 ? 0 : SEARCH_CAPS.wall_ms + 1) };
    const { index } = search([anyoneNode, J1, J2], edges, [jewel("a-keeper"), jewel("z-self", { basis: "self" })], {
      clock,
    });
    expect(index.per_jewel[P("z-self")]?.complete).toBe(true);
    expect(index.per_jewel[P("a-keeper")]?.reasons).toEqual(["cap"]);
  });

  it("keeps the cheapest 2,000 paths and bounds the jewels that lost one", () => {
    const J = node("jewel");
    const sources = Array.from({ length: SEARCH_CAPS.paths + 1 }, (_, i) => node(`ext${i}`, "external_account"));
    const edges = sources.map((s, i) => e(s.node, J.node, { cost: i === 0 ? 2 : 1 }));
    const { index } = search([J, ...sources], edges, [jewel("jewel")]);
    expect(index.paths).toHaveLength(SEARCH_CAPS.paths);
    expect(index.paths.every((p) => p.cost === 1)).toBe(true);
    expect(index.per_jewel[P("jewel")]?.reasons).toEqual(["cap"]);
  });

  it("keeps exactly the first 2,000 by cost then id, and bounds every jewel that lost one, early or late", () => {
    // Searched in this order: `early` fills the cap and is displaced, `late` finds it full and is refused.
    const early = jewel("early", { basis: "self" });
    const whole = jewel("whole", { basis: "code_default" });
    const mixed = jewel("mixed", { basis: "code_default" });
    const late = jewel("late");
    const sources = Array.from({ length: 1_000 }, (_, i) => node(`ext${i}`, "external_account"));
    const to = (j: Jewel, n: number, cost: (i: number) => GraphEdge["cost"]) =>
      sources.slice(0, n).map((s, i) => ({ edge: e(s.node, j.node, { cost: cost(i) }), jewel: j.node }));
    const all = [
      ...to(early, 800, () => 4),
      ...to(whole, 900, () => 1),
      ...to(mixed, 1_000, (i) => (i % 2 === 0 ? 2 : 4)),
      ...to(late, 300, () => 5),
    ];
    const ranked = all
      .map((x) => ({ cost: x.edge.cost, path: pathIdOf([x.edge.edge]), jewel: x.jewel }))
      .sort((a, b) => a.cost - b.cost || (a.path < b.path ? -1 : 1));
    const jewels = [late, mixed, whole, early];
    const nodes = [...["early", "whole", "mixed", "late"].map((k) => node(k)), ...sources];
    const { index } = search(
      nodes,
      all.map((x) => x.edge),
      jewels,
    );
    expect(index.paths.map(({ cost, path, jewel }) => ({ cost, path, jewel }))).toEqual(
      ranked.slice(0, SEARCH_CAPS.paths),
    );
    // The cut falls inside one cost, so the ids decide it.
    expect(ranked[SEARCH_CAPS.paths - 1]?.cost).toBe(ranked[SEARCH_CAPS.paths]?.cost);
    const lost = new Set(ranked.slice(SEARCH_CAPS.paths).map((x) => x.jewel));
    expect(lost).toEqual(new Set([early.node, mixed.node, late.node]));
    for (const j of jewels) {
      expect(index.per_jewel[j.node]).toEqual(
        lost.has(j.node) ? { complete: false, reasons: ["cap"] } : { complete: true, reasons: [] },
      );
    }
  });

  it("holds no more paths than it keeps while a hub joins thousands of sources to many jewels", () => {
    const hub = node("hub");
    const targets = Array.from({ length: 60 }, (_, i) => `target${i}`);
    const sources = Array.from({ length: 2_000 }, (_, i) => node(`ext${i}`, "external_account"));
    const edges = [...sources.map((s) => e(s.node, hub.node)), ...targets.map((t) => e(hub.node, P(t)))];
    // The clock is read at the start and before each edge: 2,001 edges a jewel.
    const held: number[] = [];
    let reads = 0;
    const clock = {
      now: () => {
        if (reads++ % 20_010 === 0) held.push(retainedHeapBytes());
        return 0;
      },
    };
    const nodes = [hub, ...targets.map((t) => node(t)), ...sources];
    const { index } = search(
      nodes,
      edges,
      targets.map((t) => jewel(t)),
      { clock },
    );
    expect(index.paths).toHaveLength(SEARCH_CAPS.paths);
    expect(held.length).toBeGreaterThan(4);
    expect(Math.max(...held) - (held[0] as number)).toBeLessThan(6 * 1024 * 1024);
  });

  it("per-jewel completeness reads the mechanisms that can grant the jewel's type", () => {
    const J = node("secret");
    const { index } = searchPaths({
      run_id: "r1",
      graph: { nodes: [J], edges: [] },
      jewels: [jewel("secret", { type: "secret", asset_class: "secret_store" })],
      mechanisms: mechanismStatuses([]),
    });
    expect(index.per_jewel[P("secret")]).toEqual({
      complete: false,
      reasons: ["identity_policy", "secretsmanager_policy"],
    });
  });
});

describe("collapse", () => {
  it("folds a thousand identical roles into one node with a member count; the path survives", () => {
    const J = node("jewel");
    const roles = Array.from({ length: 1000 }, (_, i) => node(`r${String(i).padStart(4, "0")}`));
    const edges = roles.flatMap((r) => [e(ANYONE, r.node), e(r.node, J.node)]);
    const { index } = search([anyoneNode, J, ...roles], edges, [jewel("jewel")]);
    expect(index.collapsed_groups).toBe(1);
    expect(index.nodes).toBe(3);
    expect(index.edges).toBe(2);
    expect(index.paths).toHaveLength(1);
    const c = collapseEquivalents({ nodes: [anyoneNode, J, ...roles], edges }, new Set([J.node, ANYONE]));
    const [rep, members] = [...c.members.entries()][0] ?? [];
    expect(members).toHaveLength(1000);
    expect(rep).toBe([...roles.map((r) => r.node)].sort()[0]);
  });

  it("never folds a jewel or a source, nor two identities whose edges differ", () => {
    const a = node("a");
    const b = node("b");
    const J = node("jewel");
    const edges = [
      e(ANYONE, a.node),
      e(ANYONE, b.node),
      e(a.node, J.node),
      e(b.node, J.node, { certainty: "conditional" }),
    ];
    expect(collapseEquivalents({ nodes: [anyoneNode, a, b, J], edges }, new Set([J.node])).members.size).toBe(0);
    const same = [e(a.node, J.node), e(b.node, J.node)];
    expect(collapseEquivalents({ nodes: [a, b, J], edges: same }, new Set([a.node])).members.size).toBe(0);
  });
});

describe("the index", () => {
  it("is the same whatever the input order, and fills by_finding from its subjects' paths", () => {
    const J = node("jewel");
    const K = node("key2");
    const s = node("subject");
    const edges = [e(s.node, J.node), e(s.node, K.node, { certainty: "conditional" }), e(ANYONE, K.node)];
    const jewels = [jewel("jewel"), jewel("key2", { asset_class: "secret_store", basis: "self" })];
    const findings = [{ finding: "f1", subjects: [s.node] }];
    const one = search([anyoneNode, J, K, s], edges, jewels, { findings }).index;
    const two = search([s, K, J, anyoneNode], [...edges].reverse(), [...jewels].reverse(), { findings }).index;
    expect(two).toEqual(one);
    expect(one.by_finding.f1?.opens).toBe(2);
    expect(one.by_finding.f1?.jewel_classes).toEqual(["secret_store", "signing_key"]);
    expect(one.paths.find((p) => p.source === s.node)?.source_class).toBe("finding_subject");
    expect(one.v).toBe(2);
    expect(one.graph_sha256).toMatch(/^[0-9a-f]{64}$/);
    const sum = pathSummary(one, jewels);
    expect(sum).toEqual({
      complete_jewels: 2,
      incomplete_jewels: 0,
      open: { proven: 2, conditional: 1, unknown: 0 },
      to_self: 2,
      by_jewel_class: { signing_key: 1, secret_store: 2 },
      by_source_class: { internet: 0, anyone: 1, external_account: 0, exploitable_workload: 0, finding_subject: 2 },
    });
  });
});

describe("the graph's hash", () => {
  it("is the hash of the canonical serialisation, though the graph is never one string", () => {
    const whole = (g: { nodes: GraphNode[]; edges: GraphEdge[] }) =>
      sha256Hex(
        JSON.stringify({
          nodes: [...g.nodes].sort((a, b) => (a.node < b.node ? -1 : 1)),
          edges: [...g.edges].sort((a, b) => (a.edge < b.edge ? -1 : 1)),
        }),
      );
    const J = node("jewel");
    const odd = [node('q"\\\n'), node("\u00e9\u{1f511}"), node("\ud800"), node("x", "k8s_sa"), anyoneNode];
    const edges = odd.map((n, i) => e(n.node, J.node, { cost: ((i % 5) + 1) as GraphEdge["cost"] }));
    edges.push({ ...e(J.node, ANYONE), session: { tag_session: "yes", set_source_identity: "no" } });
    for (const g of [
      { nodes: [], edges: [] },
      { nodes: [J], edges: [] },
      { nodes: [J, ...odd], edges },
      { nodes: [...odd, J], edges: [...edges].reverse() },
    ])
      expect(graphSha256(g)).toBe(whole(g));
    expect(graphSha256({ nodes: [], edges: [] })).toBe(sha256Hex('{"nodes":[],"edges":[]}'));
  });
});

describe("the graph step", () => {
  const keyed = keyedHasher();
  function ctx(c: object): NormaliseContext {
    return {
      run_id: "01J00000000000000000000000" as never,
      account: A,
      region: "global" as never,
      observed_at: "2026-10-22T00:00:00.000Z" as never,
      source: {
        api: "iam:GetAccountAuthorizationDetails",
        page: 1,
        response_sha256: "0".repeat(64) as never,
        request: {},
      },
      keyed,
      handles: new HandleTable({ rng: seededRng(1) }),
      globs: globRegistriesFor(c),
    };
  }
  const receipt = (collector: CollectorId): CollectorReceipt =>
    ({
      collector,
      account: A,
      region: "us-east-1",
      status: "OK",
      pages: 1,
      next_token_exhausted: true,
      items: 1,
      bytes: 1,
      api_calls: 1,
      duration_ms: 1,
      errors: [],
      controls: [],
      expected_actions_denied: [],
    }) as CollectorReceipt;
  function openRole(c: object, name: string, principal: object = { AWS: "*" }): EvidenceRecord {
    const r = normaliseEvidence(
      "iam.role",
      {
        RoleName: name,
        RoleId: `AROA${name.toUpperCase().padEnd(16, "X")}`,
        Arn: `arn:aws:iam::${A}:role/${name}`,
        Path: "/",
        CreateDate: "2026-01-01T00:00:00Z",
        AssumeRolePolicyDocument: {
          Version: "2012-10-17",
          Statement: [{ Effect: "Allow", Principal: principal, Action: "sts:AssumeRole" }],
        },
        RolePolicyList: [],
        RoleLastUsed: {},
      },
      ctx(c),
    );
    if (!r.ok) throw new Error(r.detail);
    return r.record;
  }
  function run(graphOps: number, evidence?: EvidenceRecord[]) {
    const c = { signals: [] as { code: string; facts: unknown }[], keyed };
    const a = emptyArtifacts();
    a.plan = { hub_account: A } as unknown as ScopePlan;
    a.evidence = evidence ?? [openRole(c, "open-a"), openRole(c, "open-b")];
    a.receipts = [receipt("iam")];
    setComposition(a, c as unknown as Composition);
    const sctx = {
      run: { run_id: "01J00000000000000000000000", config: { config: { state: { bucket: "wardensec-state-x" } } } },
      log: createLogger({ level: "silent" }),
    } as unknown as StepContext;
    return { a, c, out: stageWith(graphOps)(sctx, a) };
  }

  it("builds the run's edges under graph_ops and leaves the graph and its path index for later steps", async () => {
    const { a, c, out } = run(OP_BUDGETS.graph_ops);
    const rec = await out;
    const g = graphOutputOf(a);
    expect(g).toBeDefined();
    expect(g?.graph.edges.filter((x) => x.kind === "assume" && x.from === ANYONE)).toHaveLength(2);
    expect(g?.index.run_id).toBe("01J00000000000000000000000");
    expect(g?.index.mechanisms.find((m) => m.id === "trust_policy")?.status).toBe("modelled");
    expect(g?.index.mechanisms.find((m) => m.id === "kms_key_policy")?.status).toBe("not_read");
    // No crown jewels until: the index carries no paths, and says so in its counts.
    expect(g?.index.paths).toEqual([]);
    expect(g?.summary.complete_jewels).toBe(0);
    const used = rec.ops?.find((o) => o.budget === "graph_ops")?.used ?? 0;
    expect(used).toBeGreaterThan(0);
    expect(c.signals.map((s) => s.code)).not.toContain("GRAPH_BOUNDED");
  });

  it("raises GRAPH_BOUNDED, naming principals by node id and counts only, when graph_ops runs out", async () => {
    const { a, c, out } = run(1);
    await out;
    expect(graphOutputOf(a)?.complete).toBe(false);
    const s = c.signals.find((x) => x.code === "GRAPH_BOUNDED");
    expect(s).toBeDefined();
    for (const v of Object.values(s?.facts as Record<string, unknown>)) {
      expect(typeof v === "number" || /^n\/[1-9A-HJ-NP-Za-km-z]{1,10}$/.test(String(v))).toBe(true);
    }
  });

  // A record as normalise leaves it, for the fields the Kubernetes builder reads.
  const clusterRecord = (kind: string, id: string, material: object, join?: object): EvidenceRecord =>
    ({
      eid: `e/${id}`,
      ahash: "0".repeat(64),
      kind,
      source: { account: A, region: "us-east-1", ...(kind.startsWith("k8s.") ? { cluster: "prod" } : {}) },
      ...(kind.startsWith("eks.") ? { cluster_attribution: { cluster: "prod" } } : {}),
      resource: { stable_id_h: id },
      material,
      volatile: join === undefined ? {} : { join },
    }) as unknown as EvidenceRecord;
  // Anyone on the network may run a pod as `web` in team-a, whose pod identity is the role `target`.
  const exposed = (target: EvidenceRecord): EvidenceRecord[] => [
    clusterRecord("k8s.serviceaccount", "sa", {}, { ns: "team-a", name: "web" }),
    clusterRecord("k8s.rbac_role", "role", {
      rules: [{ api_groups: ["core"], resources: ["pods"], verbs: ["create"], resource_names_count: 0 }],
    }),
    clusterRecord(
      "k8s.rbac_binding",
      "open",
      { scope: "Namespaced", role_ref: { name_h: "role" }, subjects: [{ kind: "Group" }] },
      { ns: "team-a", subjects: [{ group: "system:unauthenticated" }] },
    ),
    clusterRecord("eks.pod_identity_assoc", "assoc", {
      roleArn_h: target.material.Arn_h,
      namespace: "team-a",
      serviceAccount: "web",
    }),
  ];
  const accounts = (n: number): EvidenceRecord[] =>
    Array.from({ length: n }, (_, i) =>
      clusterRecord("k8s.serviceaccount", `sa-${i}`, {}, { ns: "team-a", name: `sa-${i}` }),
    );
  function graphOf(c: object, evidence: EvidenceRecord[], target: EvidenceRecord, ops: number) {
    const regs = globRegistriesFor(c);
    const budget = opCounter(ops);
    const to: Jewel = {
      node: P(target.resource.stable_id_h),
      type: "principal",
      basis: "keeper",
      asset_class: "signing_key",
    };
    const resolution = resolveGlobs(regs, opCounter(1_000_000));
    const out = buildGraph({ run_id: "r", evidence, receipts: [], registries: regs, resolution, budget, jewels: [to] });
    const kindOf = new Map(out.graph.edges.map((x) => [x.edge, x.kind]));
    const paths = out.index.paths.map((p) => p.edges.map((id) => kindOf.get(id)));
    return { out, budget, paths, state: out.index.per_jewel[to.node] };
  }
  const THROUGH_CLUSTER = ["k8s_bind", "k8s_pod_as_sa", "pod_identity"];

  it("still draws the cluster's edges and finds the path through it when the AWS edges run out of operations", async () => {
    const c = {};
    const target = openRole(c, "target", { Service: "pods.eks.amazonaws.com" });
    const crowd = Array.from({ length: 40 }, (_, i) => openRole(c, `crowd-${i}`, { AWS: `arn:aws:iam::${A}:root` }));
    // Enough service accounts that the few operations a refused match leaves over could not draw them.
    const cluster = [...exposed(target), ...accounts(250)];
    const evidence = [target, ...crowd, ...cluster];
    const { out, budget, paths, state } = graphOf(c, evidence, target, 20_000);
    // Without the crowd the same budget is enough, so it is the AWS edges that were cut here, and only those.
    const quiet = graphOf(c, [target, ...cluster], target, 20_000).out;
    expect(quiet.complete).toBe(true);
    const inCluster = (g: typeof out) =>
      g.graph.edges.filter((x) => x.basis === "k8s_rbac" || x.basis === "pod_identity");
    expect(inCluster(out)).toEqual(inCluster(quiet));
    expect(out.complete).toBe(false);
    expect(paths).toContainEqual(THROUGH_CLUSTER);
    expect(budget.used).toBeLessThanOrEqual(budget.limit);
    // The path is reported, and the graph's gap still is too: no jewel reads as searched whole.
    expect(out.bounded).not.toBeNull();
    expect(state?.complete).toBe(false);
    expect(state?.reasons).toContain("cap");
    const { c: composition, out: step } = run(20_000, evidence);
    await step;
    expect(composition.signals.map((s) => s.code)).toContain("GRAPH_BOUNDED");
  });

  it("leaves the AWS edges and the search their operations when one binding floods the cluster's", () => {
    const c = {};
    const target = openRole(c, "target");
    const alone = graphOf(c, [target], target, 2_000);
    expect(alone.paths).toEqual([["assume"]]);
    const many = Array.from({ length: 50 }, (_, i) => i);
    const flood = [
      ...exposed(target),
      ...accounts(50),
      clusterRecord(
        "k8s.rbac_binding",
        "flood",
        { scope: "Namespaced", role_ref: { name_h: "role" }, subjects: many.map(() => ({ kind: "User" })) },
        { ns: "team-a", subjects: many.map((i) => ({ user: `nobody-${i}` })) },
      ),
    ];
    const { out, paths, state } = graphOf(c, [target, ...flood], target, 2_000);
    expect(out.complete).toBe(false);
    expect(out.graph.edges.filter((x) => x.kind === "k8s_pod_as_sa").length).toBeLessThanOrEqual(200);
    expect(paths).toContainEqual(["assume"]);
    expect(out.bounded).not.toBeNull();
    expect(state?.reasons).toContain("cap");
  });

  it("buildGraph is the step's own assembly: deterministic over the same evidence", () => {
    const c = {};
    const evidence = [openRole(c, "x")];
    const regs = globRegistriesFor(c);
    const mk = () =>
      buildGraph({
        run_id: "r",
        evidence,
        receipts: [],
        registries: regs,
        resolution: resolveGlobs(regs, opCounter(1_000_000)),
        budget: opCounter(1_000_000),
      }).index as PathIndex;
    expect(mk()).toEqual(mk());
  });
});
