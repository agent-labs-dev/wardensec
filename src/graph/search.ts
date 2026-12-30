import { createHash } from "node:crypto";
import bs58 from "bs58";
import type { AssetClass } from "../model/index.js";
import { sha256Bytes } from "../model/index.js";
import { collapseEquivalents } from "./collapse.js";
import type { Certainty } from "./eval.js";
import type { OpCounter } from "./glob.js";
import {
  CERTAINTIES,
  type CompletenessReason,
  type JewelType,
  jewelCompleteness,
  type MechanismEntry,
  type MechanismId,
  type MechanismStatus,
} from "./mechanisms.js";
import type { EdgeId, GraphEdge, GraphNode, NodeId } from "./types.js";

// Search, jewel first:
// 1. Collapse equivalents (collapse.ts).
// 2. Reverse uniform-cost search from each jewel, to depth 6 and cost 12, each jewel with a reserved share of the
//    operation budget: `self` jewels first, then `code_default`, then keeper marks, in node order inside each class.
//    A jewel that does not spend its share leaves it to the ones after it; none can spend another's.
// 3. Every source the reverse search reached (internet, anyone, external accounts, and the exploitable workloads and
//    finding subjects the caller names) gets its cheapest path; `by_finding` is filled from those paths.
// 4. Caps: 200,000 nodes after collapsing, 1,000,000 edges, 2,000 paths, the graph_ops budget, and a 30 s wall when
//    the caller passes a clock. A cap makes the affected jewels incomplete and keeps the cheapest paths; the five
//    principals with the most edges are named for GRAPH_BOUNDED.
// Everything is pure and ordered by ids: the same graph gives the same index, byte for byte.

export const SEARCH_CAPS = {
  depth: 6,
  cost: 12,
  nodes: 200_000,
  edges: 1_000_000,
  paths: 2_000,
  wall_ms: 30_000,
  by_finding_paths: 8,
} as const;

export const SOURCE_CLASSES = [
  "internet",
  "anyone",
  "external_account",
  "exploitable_workload",
  "finding_subject",
] as const;
export type SourceClass = (typeof SOURCE_CLASSES)[number];

export const JEWEL_BASES = ["self", "code_default", "keeper"] as const;
export type JewelBasis = (typeof JEWEL_BASES)[number];

export type PathId = `q/${string}`;

export interface Jewel {
  node: NodeId;
  type: JewelType;
  basis: JewelBasis;
  asset_class: AssetClass;
}

export interface PathRow {
  path: PathId;
  source: NodeId;
  source_class: SourceClass;
  jewel: NodeId;
  edges: EdgeId[];
  cost: number;
  certainty: Certainty;
}

export interface PathIndex {
  v: 2;
  run_id: string;
  graph_sha256: string;
  mechanisms: { id: MechanismId; status: MechanismStatus }[];
  per_jewel: Record<NodeId, { complete: boolean; reasons: CompletenessReason[] }>;
  nodes: number;
  edges: number;
  collapsed_groups: number;
  paths: PathRow[];
  by_finding: Record<string, { opens: number; jewel_classes: AssetClass[]; paths: PathId[] }>;
}

export interface SearchInput {
  run_id: string;
  graph: { nodes: readonly GraphNode[]; edges: readonly GraphEdge[] };
  // Set when a cap cut the graph's construction: an edge it lacks may lead to any jewel, so none is complete.
  graphCut?: boolean;
  jewels: readonly Jewel[];
  mechanisms: readonly MechanismEntry[];
  // Sources beyond the graph's own internet, anyone and external-account nodes.
  sources?: readonly { node: NodeId; class: "exploitable_workload" | "finding_subject" }[];
  // Each finding and the nodes it is about; its paths are those from its subjects.
  findings?: readonly { finding: string; subjects: readonly NodeId[] }[];
  budget?: OpCounter;
  clock?: { now(): number };
}

export interface SearchResult {
  index: PathIndex;
  // Set when any cap was hit: the five principals contributing the most edges, for GRAPH_BOUNDED.
  bounded: { node: NodeId; edges: number }[] | null;
}

const NODE_SOURCE: Partial<Record<GraphNode["kind"], SourceClass>> = {
  internet: "internet",
  anyone: "anyone",
  external_account: "external_account",
};
const CERTAINTY_RANK: Record<Certainty, number> = { proven: 0, conditional: 1, unknown: 2 };
const BASIS_ORDER: Record<JewelBasis, number> = { self: 0, code_default: 1, keeper: 2 };
const byId = <T extends { edge: string }>(a: T, b: T) => (a.edge < b.edge ? -1 : a.edge > b.edge ? 1 : 0);

export function pathIdOf(edges: readonly EdgeId[]): PathId {
  return `q/${bs58.encode(sha256Bytes(edges.join(","))).slice(0, 10)}`;
}

// The hash of JSON.stringify({ nodes, edges }), fed one item at a time: a large graph as one string passes V8's limit.
export function graphSha256(graph: { nodes: readonly GraphNode[]; edges: readonly GraphEdge[] }): string {
  const nodes = [...graph.nodes].sort((a, b) => (a.node < b.node ? -1 : a.node > b.node ? 1 : 0));
  const edges = [...graph.edges].sort(byId);
  const hash = createHash("sha256");
  const feed = (items: readonly object[]) => {
    items.forEach((x, i) => {
      hash.update(`${i === 0 ? "" : ","}${JSON.stringify(x)}`);
    });
  };
  hash.update('{"nodes":[');
  feed(nodes);
  hash.update('],"edges":[');
  feed(edges);
  return hash.update("]}").digest("hex");
}

interface Entry {
  cost: number;
  depth: number;
  node: NodeId;
}
const nearer = (a: Entry, b: Entry) =>
  a.cost !== b.cost ? a.cost < b.cost : a.depth !== b.depth ? a.depth < b.depth : a.node < b.node;

// A path found, and its place in the order they were found: the last tie-break, so the order is total.
interface Candidate {
  row: PathRow;
  at: number;
}
const byCost = (a: Candidate, b: Candidate) =>
  a.row.cost - b.row.cost || (a.row.path < b.row.path ? -1 : a.row.path > b.row.path ? 1 : a.at - b.at);

// A small binary heap: the item no other comes before is at the top.
class Heap<T> {
  readonly items: T[] = [];
  constructor(private readonly before: (a: T, b: T) => boolean) {}
  get size(): number {
    return this.items.length;
  }
  push(e: T): void {
    const a = this.items;
    a.push(e);
    let i = a.length - 1;
    while (i > 0) {
      const p = (i - 1) >> 1;
      if (!this.before(a[i] as T, a[p] as T)) break;
      [a[i], a[p]] = [a[p] as T, a[i] as T];
      i = p;
    }
  }
  pop(): T | undefined {
    const a = this.items;
    const top = a[0];
    const last = a.pop();
    if (a.length > 0 && last !== undefined) {
      a[0] = last;
      let i = 0;
      for (;;) {
        const l = 2 * i + 1;
        const r = l + 1;
        let m = i;
        if (l < a.length && this.before(a[l] as T, a[m] as T)) m = l;
        if (r < a.length && this.before(a[r] as T, a[m] as T)) m = r;
        if (m === i) break;
        [a[i], a[m]] = [a[m] as T, a[i] as T];
        i = m;
      }
    }
    return top;
  }
}

interface Label {
  cost: number;
  // The edge toward the jewel from this (node, depth), and the label it leads to; null at the jewel.
  next: GraphEdge | null;
}

export function searchPaths(input: SearchInput): SearchResult {
  const jewelSet = new Set(input.jewels.map((j) => j.node));
  const sourceClass = new Map<NodeId, SourceClass>();
  for (const n of input.graph.nodes) {
    const c = NODE_SOURCE[n.kind];
    if (c !== undefined) sourceClass.set(n.node, c);
  }
  for (const s of input.sources ?? []) if (!sourceClass.has(s.node)) sourceClass.set(s.node, s.class);
  for (const f of input.findings ?? []) {
    for (const n of f.subjects) if (!sourceClass.has(n)) sourceClass.set(n, "finding_subject");
  }
  const keep = new Set<NodeId>([...jewelSet, ...sourceClass.keys()]);
  const collapsed = collapseEquivalents(input.graph, keep);

  // Global caps: the cheapest edges are kept, and every jewel is bounded.
  const globalCap = collapsed.nodes.length > SEARCH_CAPS.nodes || collapsed.edges.length > SEARCH_CAPS.edges;
  const edges = [...collapsed.edges].sort((a, b) => a.cost - b.cost || byId(a, b)).slice(0, SEARCH_CAPS.edges);
  const into = new Map<NodeId, GraphEdge[]>();
  for (const e of edges) {
    const list = into.get(e.to);
    if (list === undefined) into.set(e.to, [e]);
    else list.push(e);
  }

  const budget = input.budget;
  const started = input.clock?.now();
  const overWall = () =>
    input.clock !== undefined && started !== undefined && input.clock.now() - started > SEARCH_CAPS.wall_ms;
  const jewels = [...input.jewels].sort(
    (a, b) => BASIS_ORDER[a.basis] - BASIS_ORDER[b.basis] || (a.node < b.node ? -1 : a.node > b.node ? 1 : 0),
  );
  const capped = new Set<NodeId>();
  // The paths cap: only the cheapest are held, the dearest of them on top. A jewel that lost one is bounded.
  const cheapest = new Heap<Candidate>((a, b) => byCost(a, b) > 0);
  let offered = 0;
  const offer = (row: PathRow) => {
    const candidate = { row, at: offered++ };
    if (cheapest.size >= SEARCH_CAPS.paths) {
      const dearest = cheapest.items[0] as Candidate;
      const displaces = byCost(candidate, dearest) < 0;
      capped.add((displaces ? dearest : candidate).row.jewel);
      if (!displaces) return;
      cheapest.pop();
    }
    cheapest.push(candidate);
  };
  jewels.forEach((jewel, i) => {
    if (globalCap || input.graphCut === true) capped.add(jewel.node);
    const left = budget === undefined ? Number.POSITIVE_INFINITY : Math.max(0, budget.limit - budget.used);
    const share = Math.floor(left / (jewels.length - i));
    let spent = 0;
    const labels = new Map<string, Label>();
    const heap = new Heap<Entry>(nearer);
    const key = (n: NodeId, d: number) => `${n}|${d}`;
    labels.set(key(jewel.node, 0), { cost: 0, next: null });
    heap.push({ cost: 0, depth: 0, node: jewel.node });
    const found = new Map<NodeId, string>();
    let stopped = false;
    while (heap.size > 0 && !stopped) {
      const at = heap.pop() as Entry;
      const k = key(at.node, at.depth);
      if ((labels.get(k)?.cost ?? Number.POSITIVE_INFINITY) < at.cost) continue;
      if (at.node !== jewel.node && sourceClass.has(at.node) && !found.has(at.node)) found.set(at.node, k);
      if (at.depth >= SEARCH_CAPS.depth) continue;
      for (const e of into.get(at.node) ?? []) {
        if (spent >= share || overWall()) {
          stopped = true;
          break;
        }
        spent += 1;
        const cost = at.cost + e.cost;
        if (cost > SEARCH_CAPS.cost || e.from === jewel.node) continue;
        const nk = key(e.from, at.depth + 1);
        if ((labels.get(nk)?.cost ?? Number.POSITIVE_INFINITY) <= cost) continue;
        labels.set(nk, { cost, next: e });
        heap.push({ cost, depth: at.depth + 1, node: e.from });
      }
    }
    if (budget !== undefined) budget.used += spent;
    if (stopped) capped.add(jewel.node);
    for (const [source, k] of [...found.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      const row = pathFrom(source, k, labels, jewel.node, sourceClass.get(source) as SourceClass);
      if (row !== undefined) offer(row);
    }
  });

  const paths = cheapest.items.sort(byCost).map((c) => c.row);

  const per_jewel: PathIndex["per_jewel"] = {};
  for (const j of jewels) {
    per_jewel[j.node] = jewelCompleteness(j.type, input.mechanisms, capped.has(j.node));
  }
  const classOf = new Map(input.jewels.map((j) => [j.node, j.asset_class]));
  const by_finding: PathIndex["by_finding"] = {};
  for (const f of [...(input.findings ?? [])].sort((a, b) => (a.finding < b.finding ? -1 : 1))) {
    const subjects = new Set(f.subjects.map((n) => collapsed.rep.get(n) ?? n));
    const mine = paths.filter((p) => subjects.has(p.source));
    if (mine.length === 0) continue;
    by_finding[f.finding] = {
      opens: mine.length,
      jewel_classes: [...new Set(mine.flatMap((p) => classOf.get(p.jewel) ?? []))].sort(),
      paths: mine.slice(0, SEARCH_CAPS.by_finding_paths).map((p) => p.path),
    };
  }

  const index: PathIndex = {
    v: 2,
    run_id: input.run_id,
    graph_sha256: graphSha256(input.graph),
    mechanisms: input.mechanisms.map((m) => ({ id: m.id, status: m.status })),
    per_jewel,
    nodes: collapsed.nodes.length,
    edges: collapsed.edges.length,
    collapsed_groups: collapsed.members.size,
    paths,
    by_finding,
  };
  return { index, bounded: capped.size > 0 ? topContributors(input.graph) : null };
}

function pathFrom(
  source: NodeId,
  start: string,
  labels: ReadonlyMap<string, Label>,
  jewel: NodeId,
  source_class: SourceClass,
): PathRow | undefined {
  const edges: GraphEdge[] = [];
  let label = labels.get(start);
  let depth = Number(start.slice(start.lastIndexOf("|") + 1));
  while (label?.next != null) {
    edges.push(label.next);
    depth -= 1;
    label = labels.get(`${label.next.to}|${depth}`);
  }
  if (edges.length === 0 || edges.at(-1)?.to !== jewel) return undefined;
  const ids = edges.map((e) => e.edge);
  const certainty = edges.reduce<Certainty>(
    (w, e) => (CERTAINTY_RANK[e.certainty] > CERTAINTY_RANK[w] ? e.certainty : w),
    "proven",
  );
  return {
    path: pathIdOf(ids),
    source,
    source_class,
    jewel,
    edges: ids,
    cost: edges.reduce((s, e) => s + e.cost, 0),
    certainty,
  };
}

// The five principals with the most edges in or out: who made the graph this big.
export function topContributors(graph: { nodes: readonly GraphNode[]; edges: readonly GraphEdge[] }) {
  const principals = new Set(graph.nodes.filter((n) => n.kind === "principal").map((n) => n.node));
  const count = new Map<NodeId, number>();
  for (const e of graph.edges) {
    for (const n of [e.from, e.to]) if (principals.has(n)) count.set(n, (count.get(n) ?? 0) + 1);
  }
  return [...count.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
    .slice(0, 5)
    .map(([node, edges]) => ({ node, edges }));
}

// The per-run summary (OBSERVABILITY-FIT 1.4): counts by certainty and by target, numbers and closed tokens only.
export interface PathSummary {
  complete_jewels: number;
  incomplete_jewels: number;
  open: Record<Certainty, number>;
  to_self: number;
  by_jewel_class: Partial<Record<AssetClass, number>>;
  by_source_class: Record<SourceClass, number>;
}

export function pathSummary(index: PathIndex, jewels: readonly Jewel[]): PathSummary {
  const jewel = new Map(jewels.map((j) => [j.node, j]));
  const open = Object.fromEntries(CERTAINTIES.map((c) => [c, 0])) as Record<Certainty, number>;
  const by_source_class = Object.fromEntries(SOURCE_CLASSES.map((c) => [c, 0])) as Record<SourceClass, number>;
  const by_jewel_class: Partial<Record<AssetClass, number>> = {};
  let to_self = 0;
  for (const p of index.paths) {
    open[p.certainty] += 1;
    by_source_class[p.source_class] += 1;
    const j = jewel.get(p.jewel);
    if (j === undefined) continue;
    by_jewel_class[j.asset_class] = (by_jewel_class[j.asset_class] ?? 0) + 1;
    if (j.basis === "self") to_self += 1;
  }
  const states = Object.values(index.per_jewel);
  return {
    complete_jewels: states.filter((s) => s.complete).length,
    incomplete_jewels: states.filter((s) => !s.complete).length,
    open,
    to_self,
    by_jewel_class,
    by_source_class,
  };
}
