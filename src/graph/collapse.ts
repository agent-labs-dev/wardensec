import type { GraphEdge, GraphNode, NodeId } from "./types.js";

// Collapse equivalents (search step 1).

const COLLAPSIBLE: ReadonlySet<GraphNode["kind"]> = new Set(["principal", "k8s_sa"]);

export interface Collapsed {
  nodes: GraphNode[];
  edges: GraphEdge[];
  // Representative → every member (itself included), only for groups of two or more.
  members: Map<NodeId, NodeId[]>;
  // Member → its representative, for every node folded into another.
  rep: Map<NodeId, NodeId>;
}

const ends = (e: GraphEdge, other: NodeId) => `${e.kind}|${other}|${e.certainty}|${e.basis}|${e.cost}`;

function push<K, V>(m: Map<K, V[]>, k: K, v: V): void {
  const list = m.get(k);
  if (list === undefined) m.set(k, [v]);
  else list.push(v);
}

export function collapseEquivalents(
  graph: { nodes: readonly GraphNode[]; edges: readonly GraphEdge[] },
  keep: ReadonlySet<NodeId>,
): Collapsed {
  const out = new Map<NodeId, string[]>();
  const into = new Map<NodeId, string[]>();
  for (const e of graph.edges) {
    push(out, e.from, ends(e, e.to));
    push(into, e.to, ends(e, e.from));
  }
  const bySignature = new Map<string, NodeId[]>();
  for (const n of graph.nodes) {
    if (!COLLAPSIBLE.has(n.kind) || keep.has(n.node)) continue;
    const o = (out.get(n.node) ?? []).sort();
    const i = (into.get(n.node) ?? []).sort();
    // A node with no edges at all is not part of any path; folding it would only blur the counts.
    if (o.length === 0 && i.length === 0) continue;
    // Two nodes with an edge between them name each other in their signatures, so they never match.
    const sig = `${n.kind}\u0000${n.account ?? ""}\u0000${o.join("\u0001")}\u0000${i.join("\u0001")}`;
    push(bySignature, sig, n.node);
  }
  const rep = new Map<NodeId, NodeId>();
  const members = new Map<NodeId, NodeId[]>();
  for (const group of bySignature.values()) {
    if (group.length < 2) continue;
    group.sort();
    const r = group[0] as NodeId;
    members.set(r, group);
    for (const m of group.slice(1)) rep.set(m, r);
  }
  const nodes = graph.nodes.filter((n) => !rep.has(n.node));
  const seen = new Set<string>();
  const edges: GraphEdge[] = [];
  // Edges sorted by id: the edge kept for a merged pair is always the same one.
  for (const e of [...graph.edges].sort((a, b) => (a.edge < b.edge ? -1 : a.edge > b.edge ? 1 : 0))) {
    if (rep.has(e.from) || rep.has(e.to)) continue;
    const key = `${e.kind}|${e.from}|${e.to}|${e.basis}|${e.certainty}`;
    if (seen.has(key)) continue;
    seen.add(key);
    edges.push(e);
  }
  return { nodes, edges, members, rep };
}
