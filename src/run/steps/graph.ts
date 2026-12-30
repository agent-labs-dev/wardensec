import { buildAwsEdges } from "../../graph/edges/aws.js";
import { buildK8sEdges } from "../../graph/edges/k8s.js";
import { patternFacts } from "../../graph/eval.js";
import { type GlobResolution, type OpCounter, opCounter, resolveGlobs } from "../../graph/glob.js";
import { mechanismStatuses } from "../../graph/mechanisms.js";
import {
  type Jewel,
  type PathIndex,
  type PathSummary,
  pathSummary,
  searchPaths,
  topContributors,
} from "../../graph/search.js";
import type { GraphEdge, GraphNode, NodeId } from "../../graph/types.js";
import type { CaseId } from "../../intel/cases.js";
import type { CollectorReceipt, EvidenceRecord, Facts } from "../../model/index.js";
import { type GlobRegistries, globRegistriesFor } from "../../normalise/globs.js";
import type { GraphSummary } from "../../rules/ctx.js";
import { canonicalJson } from "../../state/chain.js";
import { GRAPH_OP_SHARES, OP_BUDGETS } from "../budgets.js";
import type { GraphTelemetry } from "../composition.js";
import { compositionOf, hasComposition } from "../composition.js";
import type { JewelReach } from "../jewel-reach.js";
import { graphJewelsOf } from "../jewels.js";
import type { RunArtifacts, Stage } from "../lifecycle.js";

// Step 7: the graph.

const RESOLUTION = "graph.globs";
const PATHS = "graph.paths";

// What the graph step leaves for the steps after it: the graph, its path index and the index's summary.
export interface GraphOutput {
  graph: { nodes: GraphNode[]; edges: GraphEdge[] };
  complete: boolean;
  jewels: Jewel[];
  index: PathIndex;
  summary: PathSummary;
  bounded: { node: string; edges: number }[] | null;
}

export function stage(): Stage {
  return stageWith(OP_BUDGETS.graph_ops);
}

// The stage under a given graph_ops limit: the runner uses OP_BUDGETS (stage above); a test may use less.
export function stageWith(graphOps: number): Stage {
  return (ctx, a) => {
    const glob = opCounter(OP_BUDGETS.glob_ops);
    const graph = opCounter(graphOps);
    if (hasComposition(a)) {
      const c = compositionOf(a);
      const resolution = resolveGlobs(globRegistriesFor(c), glob);
      a.extra.set(RESOLUTION, resolution);
      const account = a.plan?.hub_account;
      if (resolution.exhausted && account !== undefined) {
        c.signals.push({ code: "GLOB_BOUNDED", account, facts: boundedFacts(resolution) });
      }
      const out = buildGraph({
        run_id: run_id_of(ctx),
        evidence: a.evidence,
        receipts: a.receipts,
        registries: globRegistriesFor(c),
        resolution,
        budget: graph,
        jewels: graphJewelsOf({
          evidence: a.evidence,
          keyed: c.keyed,
          stateBucket: ctx.run.config.config.state.bucket,
        }),
      });
      a.extra.set(PATHS, out);
      c.jewelReach = jewelReachOf(out, a.evidence, run_id_of(ctx));
      c.graph = { summary: graphSummaryOf(out, resolution), telemetry: graphTelemetryOf(out) };
      if (out.bounded !== null && account !== undefined) {
        c.signals.push({ code: "GRAPH_BOUNDED", account, facts: graphBoundedFacts(out) });
      }
    }
    return Promise.resolve({
      ops: [
        { budget: "graph_ops", used: graph.used, limit: graph.limit },
        { budget: "glob_ops", used: glob.used, limit: glob.limit },
      ],
    });
  };
}

const run_id_of = (ctx: { run?: { run_id: string } }): string => ctx.run?.run_id ?? "";

// the graph as a rule may read it, and as telemetry records it: counts, the edges by kind, whether it is whole.
export function graphSummaryOf(out: GraphOutput, resolution: GlobResolution | undefined): GraphSummary {
  const by: Record<string, number> = {};
  for (const e of out.graph.edges) by[e.kind] = (by[e.kind] ?? 0) + 1;
  return {
    complete: out.complete && out.bounded === null,
    nodes: out.graph.nodes.length,
    edges: out.graph.edges.length,
    edges_by_kind: Object.fromEntries(Object.entries(by).sort(([x], [y]) => (x < y ? -1 : 1))),
    globs_bounded: resolution?.exhausted === true,
  };
}

// the telemetry record's graph block (obs/telemetry.ts): counts and the open paths by certainty.
export function graphTelemetryOf(out: GraphOutput): GraphTelemetry {
  return {
    nodes: out.index.nodes,
    edges: out.index.edges,
    jewels_complete: out.summary.complete_jewels,
    jewels_incomplete: out.summary.incomplete_jewels,
    paths: out.summary.open,
  };
}

// the cases' proven jewel reach.
export function jewelReachOf(out: GraphOutput, evidence: readonly EvidenceRecord[], runId: string): JewelReach {
  const held = new Map<string, ReadonlyMap<CaseId, number>>();
  return (cases) => {
    if (out.jewels.length === 0 || cases.length === 0) return new Map();
    const memo = canonicalJson(cases.map((x) => [x.case_id, x.refs]));
    const had = held.get(memo);
    if (had !== undefined) return had;
    const nodeOf = new Map(out.graph.nodes.map((n) => [n.key, n.node]));
    const keyOf = new Map(evidence.map((r) => [r.eid as string, r.resource.stable_id_h as string]));
    const findings = cases.map((x) => ({
      finding: x.case_id,
      subjects: [
        ...new Set(x.refs.map((r) => nodeOf.get(keyOf.get(r) ?? "")).filter((n): n is NodeId => n !== undefined)),
      ],
    }));
    const result = searchPaths({
      run_id: runId,
      graph: { nodes: out.graph.nodes, edges: out.graph.edges.filter((e) => e.certainty === "proven") },
      jewels: out.jewels,
      mechanisms: out.index.mechanisms.map((m) => ({ id: m.id, status: m.status })),
      findings,
      budget: opCounter(OP_BUDGETS.graph_ops),
    });
    const reach = new Map<CaseId, number>(
      Object.entries(result.index.by_finding).map(([id, f]) => [id as CaseId, f.opens]),
    );
    held.set(memo, reach);
    return reach;
  };
}

export interface GraphInput {
  run_id: string;
  evidence: readonly EvidenceRecord[];
  receipts: readonly CollectorReceipt[];
  registries: GlobRegistries;
  resolution: GlobResolution;
  budget: OpCounter;
  /** What the search runs toward; none, no path is found and every jewel count is 0. */
  jewels?: readonly Jewel[];
}

// Runs one phase under its own part of the budget, and charges the whole for what it spent.
function under<T>(whole: OpCounter, ops: number, phase: (part: OpCounter) => T): T {
  const part = opCounter(Math.max(0, ops));
  const out = phase(part);
  whole.used += part.used;
  return out;
}

// The AWS and Kubernetes edges and the search, each under its part of graph_ops (GRAPH_OP_SHARES), and the mechanisms'
// statuses from this run's receipts.
export function buildGraph(i: GraphInput): GraphOutput {
  const left = () => i.budget.limit - i.budget.used;
  const held = Math.floor(left() * GRAPH_OP_SHARES.search);
  const k8s = under(i.budget, Math.floor(left() * GRAPH_OP_SHARES.k8s_edges), (budget) =>
    buildK8sEdges({ evidence: i.evidence, budget }),
  );
  const aws = under(i.budget, left() - held, (budget) =>
    buildAwsEdges({ evidence: i.evidence, patterns: patternFacts(i.registries, i.resolution), budget }),
  );
  const complete = aws.complete && k8s.complete;
  const nodes = new Map<string, GraphNode>();
  for (const n of [...aws.nodes, ...k8s.nodes]) if (!nodes.has(n.node)) nodes.set(n.node, n);
  const edges = new Map<string, GraphEdge>();
  for (const e of [...aws.edges, ...k8s.edges]) if (!edges.has(e.edge)) edges.set(e.edge, e);
  const graph = {
    nodes: [...nodes.values()].sort((x, y) => (x.node < y.node ? -1 : x.node > y.node ? 1 : 0)),
    edges: [...edges.values()].sort((x, y) => (x.edge < y.edge ? -1 : x.edge > y.edge ? 1 : 0)),
  };
  const jewels: Jewel[] = [...(i.jewels ?? [])];
  const result = searchPaths({
    run_id: i.run_id,
    graph,
    graphCut: !complete,
    jewels,
    mechanisms: mechanismStatuses(i.receipts),
    budget: i.budget,
  });
  return {
    graph,
    complete,
    jewels,
    index: result.index,
    summary: pathSummary(result.index, jewels),
    bounded: result.bounded ?? (complete ? null : topContributors(graph)),
  };
}

// The graph step's output, once it ran; undefined before it, or in a runner composed without it.
export function graphOutputOf(a: RunArtifacts): GraphOutput | undefined {
  return a.extra.get(PATHS) as GraphOutput | undefined;
}

// Counts and the node ids of the five principals contributing the most edges: numbers and tokens only.
export function graphBoundedFacts(o: GraphOutput): Facts {
  const facts: Facts = {
    nodes: o.index.nodes,
    edges: o.index.edges,
    incomplete_jewels: o.summary.incomplete_jewels,
  };
  (o.bounded ?? []).forEach((t, i) => {
    facts[`top_${i + 1}`] = t.node;
    facts[`top_${i + 1}_edges`] = t.edges;
  });
  return facts;
}

// The run's glob resolution, once the graph step ran; undefined before it, or in a runner composed without it.
export function globResolutionOf(a: RunArtifacts): GlobResolution | undefined {
  return a.extra.get(RESOLUTION) as GlobResolution | undefined;
}

// Counts and the keyed stable ids of the five owners that spent the most: numbers and tokens only.
export function boundedFacts(r: GlobResolution): Facts {
  const facts: Facts = {
    patterns_bounded: [...r.patterns.values()].filter((p) => p.reason === "budget").length,
    glob_ops_used: r.ops.used,
    glob_ops_limit: r.ops.limit,
  };
  r.top.forEach((t, i) => {
    facts[`top_${i + 1}`] = t.owner;
    facts[`top_${i + 1}_ops`] = t.ops;
  });
  return facts;
}
