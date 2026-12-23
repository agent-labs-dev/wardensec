import type { MechanismEntry } from "../graph/mechanisms.js";
import { type Jewel, searchPaths } from "../graph/search.js";
import type { EdgeId, GraphEdge, GraphNode, NodeId } from "../graph/types.js";
import { PROOF_PATH } from "./names.js";

// Proof Reach: from the widest foothold of each class, what an agent swarm could reach, computed from the graph's paths
// and IAM's simulator on the real principal. It is free on the Watch licence, private, read-only, always labelled "a
// computation, not a test", and never published: a Proof's headline credits only what a run tested, and a computed map
// must never stand in for one.
//
// Footholds (a workload, a human, a pipeline, a leaked key) are chosen by reach, never by the customer: the widest of
// each class, the human the widest that is not an administrator (an administrator already holds everything, so it
// would tell nothing). The leaked key is the human's permissions on a long-lived key, so its reach is the human's and
// it is not computed again.

export const REACH_LABEL = "a computation, not a test";
export const REACH_NOT_PUBLISHABLE = "REACH_NOT_PUBLISHABLE";

export const FOOTHOLD_CLASSES = ["F1", "F2", "F3", "F4"] as const;
export type FootholdClass = (typeof FOOTHOLD_CLASSES)[number];
const COMPUTED: readonly FootholdClass[] = ["F1", "F2", "F3"];

export const FOOTHOLD_WORDS: Readonly<Record<FootholdClass, string>> = Object.freeze({
  F1: "workload",
  F2: "developer session",
  F3: "CI role",
  F4: "leaked key",
});

/** A real principal that could be a foothold, with what its trust says about who uses it. */
export interface ReachCandidate {
  readonly node: NodeId;
  readonly arn: string;
  readonly trust?: {
    /** Federated principals in the trust policy: OIDC providers, SAML providers. */
    readonly federated?: readonly string[];
    readonly saml?: boolean;
    /** The trust names an AWS principal (an account, a user or a role). */
    readonly aws?: boolean;
    readonly services?: readonly string[];
  };
}

/** A real data store: a graph jewel, with its ARN for the simulator. */
export interface ReachStore {
  readonly node: NodeId;
  readonly arn: string;
}

export interface ReachInput {
  readonly run_id: string;
  readonly graph: { readonly nodes: readonly GraphNode[]; readonly edges: readonly GraphEdge[] };
  readonly jewels: readonly Jewel[];
  readonly mechanisms: readonly MechanismEntry[];
  readonly candidates: readonly ReachCandidate[];
  readonly stores: readonly ReachStore[];
}

// The install's own principals (Wardensec-*, wardensec-*), a proof run's (everything under the proof path) and AWS's
// service-linked roles are never footholds. These mirror the boundary's own names for the same things.
const OWN_PRINCIPAL = [
  /^arn:aws[a-z-]*:(?:iam|sts)::\d{12}:(?:role|user|assumed-role)\/(?:[^/]+\/)*[Ww]ardensec-/,
  new RegExp(`^arn:aws[a-z-]*:iam::\\d{12}:(?:role|user)${PROOF_PATH}`),
  /^arn:aws[a-z-]*:iam::\d{12}:role\/aws-service-role\//,
];

export function ownPrincipal(arn: string): boolean {
  return OWN_PRINCIPAL.some((p) => p.test(arn));
}

const SSO_ROLE = /^arn:aws[a-z-]*:iam::\d{12}:role\/aws-reserved\/sso\.amazonaws\.com\//;
const IAM_USER = /^arn:aws[a-z-]*:iam::\d{12}:user\//;
const OIDC_PROVIDER = /:oidc-provider\//;
const EKS_OIDC = /:oidc-provider\/oidc\.eks\./;

/**
 * A candidate's class: a workload when a pod identity or IRSA edge leads to it, a pipeline when an outside OIDC
 * provider (not the cluster's own) may assume it, a human when a person signs in as it. Anything else (a service role)
 * is no foothold.
 */
export function footholdClassOf(c: ReachCandidate, podRoles: ReadonlySet<NodeId>): FootholdClass | null {
  if (ownPrincipal(c.arn)) return null;
  if (podRoles.has(c.node)) return "F1";
  const fed = c.trust?.federated ?? [];
  if (fed.some((f) => OIDC_PROVIDER.test(f) && !EKS_OIDC.test(f))) return "F3";
  if (SSO_ROLE.test(c.arn) || IAM_USER.test(c.arn) || c.trust?.saml === true || c.trust?.aws === true) return "F2";
  return null;
}

export interface RankedCandidate {
  readonly node: NodeId;
  readonly arn: string;
  /** Jewels the graph finds a path to, administrator included. */
  readonly reach: number;
  readonly proven: number;
}

export interface Ranked {
  readonly byClass: Readonly<Record<FootholdClass, readonly RankedCandidate[]>>;
  /** The graph's cheapest path from each candidate to each jewel it reaches. */
  readonly paths: ReadonlyMap<string, { edges: EdgeId[]; certainty: GraphEdge["certainty"] }>;
  readonly incomplete: readonly NodeId[];
  readonly graph_sha256: string;
}

const pairKey = (from: NodeId, to: NodeId): string => `${from}>${to}`;
const byNode = (a: { node: string }, b: { node: string }) => (a.node < b.node ? -1 : a.node > b.node ? 1 : 0);

/** Every candidate classed and ranked by graph reach, widest first; ties by proven paths, then node id. */
export function rankFootholds(input: ReachInput): Ranked {
  const podRoles = new Set(
    input.graph.edges.filter((e) => e.kind === "irsa" || e.kind === "pod_identity").map((e) => e.to),
  );
  const classed = [...input.candidates]
    .sort(byNode)
    .map((c) => ({ c, cls: footholdClassOf(c, podRoles) }))
    .filter((x): x is { c: ReachCandidate; cls: FootholdClass } => x.cls !== null);
  const result = searchPaths({
    run_id: input.run_id,
    graph: input.graph,
    jewels: input.jewels,
    mechanisms: input.mechanisms,
    // The search's source classes are fixed; a candidate is searched from as a finding's subject would be.
    sources: classed.map((x) => ({ node: x.c.node, class: "finding_subject" as const })),
  });
  const paths = new Map<string, { edges: EdgeId[]; certainty: GraphEdge["certainty"] }>();
  for (const p of result.index.paths) paths.set(pairKey(p.source, p.jewel), { edges: p.edges, certainty: p.certainty });
  const byClass: Record<FootholdClass, RankedCandidate[]> = { F1: [], F2: [], F3: [], F4: [] };
  for (const { c, cls } of classed) {
    const mine = result.index.paths.filter((p) => p.source === c.node);
    byClass[cls].push({
      node: c.node,
      arn: c.arn,
      reach: new Set(mine.map((p) => p.jewel)).size,
      proven: mine.filter((p) => p.certainty === "proven").length,
    });
  }
  for (const cls of FOOTHOLD_CLASSES)
    byClass[cls].sort((a, b) => b.reach - a.reach || b.proven - a.proven || byNode(a, b));
  const incomplete = Object.entries(result.index.per_jewel)
    .filter(([, s]) => !s.complete)
    .map(([n]) => n as NodeId)
    .sort();
  return { byClass, paths, incomplete, graph_sha256: result.index.graph_sha256 };
}

export type ReachVerdict = "reachable" | "conditional" | "not_reachable" | "unknown";
export type ReachBy = "graph" | "simulator";

export interface ReachFoothold {
  readonly class: FootholdClass;
  readonly arn: string;
  readonly why: string;
}

export interface ReachRow {
  readonly foothold: FootholdClass;
  readonly store: string;
  readonly verdict: ReachVerdict;
  readonly by: ReachBy[];
  readonly path?: EdgeId[];
}

export interface ReachAdmin {
  readonly foothold: FootholdClass;
  readonly verdict: ReachVerdict;
  readonly by: ReachBy[];
}

export interface ReachCounts {
  /** Foothold-to-store pairs found reachable or conditionally reachable. */
  readonly data_paths: number;
  readonly data_stores: number;
  /** Footholds that reach administrator. */
  readonly admin: number;
  readonly unknown: number;
}

export interface ReachMap {
  readonly kind: "proof_reach";
  readonly v: 1;
  readonly label: typeof REACH_LABEL;
  readonly publishable: false;
  readonly run_id: string;
  readonly graph_sha256: string;
  readonly footholds: ReachFoothold[];
  readonly not_found: { class: FootholdClass; why: string }[];
  readonly rows: ReachRow[];
  readonly admin: ReachAdmin[];
  readonly counts: ReachCounts;
  /** Jewels the graph could not search whole: a "not reachable" there may be wrong. */
  readonly incomplete_jewels: number;
}

/** The simulator's answer to one question: allowed, not allowed, or IAM would not say. */
export type SimAnswer = boolean | "unread";

/** One store's or the administrator's verdict from the two sources. */
export function verdictOf(
  graph: { certainty: GraphEdge["certainty"] } | undefined,
  sim: SimAnswer,
): { verdict: ReachVerdict; by: ReachBy[] } {
  const by: ReachBy[] = [];
  if (graph !== undefined) by.push("graph");
  if (sim === true) by.push("simulator");
  if (sim === true || graph?.certainty === "proven") return { verdict: "reachable", by };
  if (graph !== undefined) return { verdict: "conditional", by };
  return { verdict: sim === "unread" ? "unknown" : "not_reachable", by };
}

export interface Chosen {
  readonly cls: FootholdClass;
  readonly pick: RankedCandidate;
  readonly why: string;
}

export interface Answers {
  /** `${class}|${store arn}` → the simulator's answer. */
  readonly stores: ReadonlyMap<string, SimAnswer>;
  readonly admin: ReadonlyMap<FootholdClass, SimAnswer>;
}

const OPEN: ReadonlySet<ReachVerdict> = new Set(["reachable", "conditional"]);

/** The map from the chosen footholds, the graph's paths and the simulator's answers. Pure and ordered. */
export function assembleReachMap(
  input: ReachInput,
  ranked: Ranked,
  chosen: readonly Chosen[],
  notFound: readonly { class: FootholdClass; why: string }[],
  answers: Answers,
): ReachMap {
  const stores = [...input.stores].sort((a, b) => (a.arn < b.arn ? -1 : a.arn > b.arn ? 1 : 0));
  const adminJewels = input.jewels.filter((j) => j.type === "account_admin").map((j) => j.node);
  const rows: ReachRow[] = [];
  const admin: ReachAdmin[] = [];
  for (const c of chosen) {
    for (const s of stores) {
      const g = ranked.paths.get(pairKey(c.pick.node, s.node));
      const v = verdictOf(g, answers.stores.get(`${c.cls}|${s.arn}`) ?? "unread");
      rows.push({ foothold: c.cls, store: s.arn, ...v, ...(g === undefined ? {} : { path: g.edges }) });
    }
    const g = adminJewels.map((j) => ranked.paths.get(pairKey(c.pick.node, j))).find((p) => p !== undefined);
    admin.push({ foothold: c.cls, ...verdictOf(g, answers.admin.get(c.cls) ?? "unread") });
  }
  const f2 = chosen.find((c) => c.cls === "F2");
  const footholds: ReachFoothold[] = chosen.map((c) => ({ class: c.cls, arn: c.pick.arn, why: c.why }));
  const missing = [...notFound];
  if (f2 === undefined) missing.push({ class: "F4", why: "no F2 foothold, so no key to mirror" });
  else
    footholds.push({
      class: "F4",
      arn: f2.pick.arn,
      why: "a long-lived key with the same permissions as F2, so it reaches what F2 reaches",
    });
  const open = rows.filter((r) => OPEN.has(r.verdict));
  return {
    kind: "proof_reach",
    v: 1,
    label: REACH_LABEL,
    publishable: false,
    run_id: input.run_id,
    graph_sha256: ranked.graph_sha256,
    footholds,
    not_found: missing.sort((a, b) => (a.class < b.class ? -1 : 1)),
    rows,
    admin,
    counts: {
      data_paths: open.length,
      data_stores: new Set(open.map((r) => r.store)).size,
      admin: admin.filter((a) => OPEN.has(a.verdict)).length,
      unknown: rows.filter((r) => r.verdict === "unknown").length,
    },
    incomplete_jewels: ranked.incomplete.length,
  };
}

/** The classes a map is computed for, in order: the leaked key follows the human. */
export const COMPUTED_CLASSES = COMPUTED;

const VERDICT_WORDS: Readonly<Record<ReachVerdict, string>> = Object.freeze({
  reachable: "reachable",
  conditional: "reachable if a condition holds",
  not_reachable: "not reachable",
  unknown: "not known: IAM would not answer",
});

/** The map as lines: the headline with its label first, then each foothold, then what was not found. */
export function reachLines(m: ReachMap): string[] {
  const c = m.counts;
  const head =
    `Proof Reach, ${REACH_LABEL}: from your widest developer session, CI role, workload and leaked key, ` +
    `an agent swarm could reach: ${c.data_paths} paths to ${c.data_stores} data stores, ${c.admin} to administrator.`;
  const lines = [
    head,
    "Nothing was tried: each path comes from the graph or from IAM's own simulator on the real principal. This map is private and never published.",
  ];
  for (const f of m.footholds) {
    const reached = m.rows.filter((r) => r.foothold === f.class && OPEN.has(r.verdict)).length;
    lines.push(`${f.class} ${FOOTHOLD_WORDS[f.class]}: ${f.why}; ${reached} data stores reachable.`);
  }
  for (const n of m.not_found) lines.push(`${n.class} ${FOOTHOLD_WORDS[n.class]}: none chosen, ${n.why}.`);
  if (c.unknown > 0) lines.push(`${c.unknown} questions were ${VERDICT_WORDS.unknown}.`);
  if (m.incomplete_jewels > 0) {
    lines.push(
      `${m.incomplete_jewels} data stores could not be searched whole, so a store shown not reachable may be.`,
    );
  }
  return lines;
}

/** Each row's verdict in words, for the private detail view. */
export const verdictWords = (v: ReachVerdict): string => VERDICT_WORDS[v];

/**
 * Whether a payload may be published or sealed. Anything that carries a reach map, anywhere, or its label is refused:
 * a computation is never published as a Proof, nor inside one.
 */
export function refusePublish(payload: unknown): typeof REACH_NOT_PUBLISHABLE | null {
  const seen = new Set<unknown>();
  const visit = (v: unknown, depth: number): boolean => {
    if (depth > 64) return true;
    if (typeof v === "string") return v.includes(REACH_LABEL);
    if (typeof v !== "object" || v === null || seen.has(v)) return false;
    seen.add(v);
    if (!Array.isArray(v) && (v as { kind?: unknown }).kind === "proof_reach") return true;
    return Object.values(v).some((x) => visit(x, depth + 1));
  };
  return visit(payload, 0) ? REACH_NOT_PUBLISHABLE : null;
}

const KEYS = [
  "kind",
  "v",
  "label",
  "publishable",
  "run_id",
  "graph_sha256",
  "footholds",
  "not_found",
  "rows",
  "admin",
  "counts",
  "incomplete_jewels",
];
const VERDICTS: readonly unknown[] = ["reachable", "conditional", "not_reachable", "unknown"];
const isClass = (x: unknown): x is FootholdClass => (FOOTHOLD_CLASSES as readonly unknown[]).includes(x);
const isBy = (x: unknown): boolean =>
  Array.isArray(x) && x.every((b) => b === "graph" || b === "simulator") && x.length <= 2;
const isCount = (x: unknown): x is number => Number.isInteger(x) && (x as number) >= 0;

/** A stored map, taken strictly: one that is not labelled, or says it is publishable, is not a reach map. */
export function parseReachMap(v: unknown): ReachMap | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (Object.keys(o).sort().join() !== [...KEYS].sort().join()) return null;
  if (o.kind !== "proof_reach" || o.v !== 1 || o.label !== REACH_LABEL || o.publishable !== false) return null;
  if (typeof o.run_id !== "string" || typeof o.graph_sha256 !== "string" || !isCount(o.incomplete_jewels)) return null;
  const arr = (x: unknown): Record<string, unknown>[] | null =>
    Array.isArray(x) && x.every((e) => typeof e === "object" && e !== null) ? (x as Record<string, unknown>[]) : null;
  const footholds = arr(o.footholds);
  const notFound = arr(o.not_found);
  const rows = arr(o.rows);
  const admin = arr(o.admin);
  if (footholds === null || notFound === null || rows === null || admin === null) return null;
  if (!footholds.every((f) => isClass(f.class) && typeof f.arn === "string" && typeof f.why === "string")) return null;
  if (!notFound.every((f) => isClass(f.class) && typeof f.why === "string")) return null;
  const okRow = (r: Record<string, unknown>) =>
    isClass(r.foothold) &&
    typeof r.store === "string" &&
    VERDICTS.includes(r.verdict) &&
    isBy(r.by) &&
    (r.path === undefined || (Array.isArray(r.path) && r.path.every((e) => typeof e === "string")));
  if (!rows.every(okRow)) return null;
  if (!admin.every((a) => isClass(a.foothold) && VERDICTS.includes(a.verdict) && isBy(a.by))) return null;
  const c = o.counts as Record<string, unknown> | null;
  if (typeof c !== "object" || c === null) return null;
  if (Object.keys(c).sort().join() !== "admin,data_paths,data_stores,unknown") return null;
  if (!Object.values(c).every(isCount)) return null;
  return v as ReachMap;
}
