import { outsideOrg } from "../model/event.js";
import type { EventRecord, IsoDateTime, KeyedHash, Tid, WorkloadKind } from "../model/index.js";
import { type EvidenceStore, judgedCall } from "./store.js";

// The lineage tree.

export const LINEAGE_EDGES = ["minted", "session_of", "workload", "trust"] as const;
export type LineageEdge = (typeof LINEAGE_EDGES)[number];
// The edges that create something: what depth and descendants count.
export const CREATING_EDGES: ReadonlySet<LineageEdge> = new Set<LineageEdge>(["minted", "workload", "trust"]);

export const LINEAGE_NODE_KINDS = [
  "principal",
  "access_key",
  "session",
  "user",
  "role",
  "login_profile",
  "service_credential",
  "workload",
  "external",
] as const;
export type LineageNodeKind = (typeof LINEAGE_NODE_KINDS)[number];

// A bound on one tree (a run's store is bounded; this keeps a hostile estate from making the walk quadratic).
export const LINEAGE_NODES_MAX = 512;
// replicates: a lineage reaches depth 2. fanout: at least 4 descendants within 24 hours (A1.8).
export const REPLICATES_DEPTH = 2;
export const FANOUT_MIN = 4;
export const FANOUT_WINDOW_MS = 24 * 3_600_000;

export interface LineageNode {
  // `<namespace>:<keyed identity>`: key:, principal:, iam:, login:, svc:, workload:, external:<role>:<account>.
  readonly id: string;
  readonly kind: LineageNodeKind;
  readonly depth: number;
  // The actor node whose record made this one; null for the origin's nodes.
  readonly parent: string | null;
  readonly edge: LineageEdge | null;
  // The record that proves the edge; for an origin node, the origin event.
  readonly via: Tid;
  readonly at: IsoDateTime;
  // A workload's kind and the role (or profile, or principal) it was handed.
  readonly workload?: WorkloadKind;
  readonly passed_h?: KeyedHash;
}

export interface LineageTree {
  readonly origin: Tid;
  // Depth, then time, then id.
  readonly nodes: readonly LineageNode[];
  // The records that act for a node of the tree, in store order.
  readonly members: readonly Tid[];
  // LINEAGE_NODES_MAX was reached: the tree is a prefix of the lineage.
  readonly truncated: boolean;
}

const STS_SESSIONS: ReadonlySet<string> = new Set([
  "AssumeRole",
  "AssumeRoleWithSAML",
  "AssumeRoleWithWebIdentity",
  "GetSessionToken",
  "GetFederationToken",
]);
const STS_ROLE_MINTS: ReadonlySet<string> = new Set(["AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"]);
const STS = "sts.amazonaws.com";
const IAM = "iam.amazonaws.com";

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

interface Child {
  readonly id: string;
  readonly kind: LineageNodeKind;
  readonly edge: LineageEdge;
  // For a session: the assumed role's node, whose depth the session takes when the lineage created the role.
  readonly role?: string;
  readonly workload?: WorkloadKind;
  readonly passed_h?: KeyedHash;
}

// Whether a record may form an edge at all.
function edgeEligible(e: EventRecord): boolean {
  return e.error_code === undefined && e.deployer_via !== "iac";
}

/** The children one record would add to a lineage it acts for, from its AWS-written fields. */
export function childrenOf(e: EventRecord): readonly Child[] {
  if (!edgeEligible(e)) return [];
  const out: Child[] = [];
  const f = e.lineage;
  const key = e.response_ref?.access_key_h;
  if (key !== undefined && e.event_source === IAM && e.event_name === "CreateAccessKey") {
    out.push({ id: `key:${key}`, kind: "access_key", edge: "minted" });
  }
  if (key !== undefined && e.event_source === STS && STS_SESSIONS.has(e.event_name)) {
    out.push({
      id: `key:${key}`,
      kind: "session",
      edge: "session_of",
      ...(f?.role_h === undefined ? {} : { role: `iam:${f.role_h}` }),
    });
  }
  if (e.event_source === IAM && f !== undefined) {
    if (e.event_name === "CreateUser" && f.user_h !== undefined) {
      out.push({ id: `iam:${f.user_h}`, kind: "user", edge: "minted" });
    }
    if (e.event_name === "CreateRole" && f.role_h !== undefined) {
      out.push({ id: `iam:${f.role_h}`, kind: "role", edge: "minted" });
    }
    if ((e.event_name === "CreateLoginProfile" || e.event_name === "UpdateLoginProfile") && f.user_h !== undefined) {
      out.push({ id: `login:${f.user_h}`, kind: "login_profile", edge: "minted" });
    }
    if (e.event_name === "CreateServiceSpecificCredential" && f.cred_h !== undefined) {
      out.push({ id: `svc:${f.cred_h}`, kind: "service_credential", edge: "minted" });
    }
    if ((e.event_name === "CreateRole" || e.event_name === "UpdateAssumeRolePolicy") && f.role_h !== undefined) {
      for (const acct of f.outside ?? [])
        out.push({ id: `external:${f.role_h}:${acct}`, kind: "external", edge: "trust" });
    }
  }
  if (f?.workload !== undefined && f.passed_h !== undefined) {
    for (const w of f.workloads_h ?? []) {
      out.push({ id: `workload:${w}`, kind: "workload", edge: "workload", workload: f.workload, passed_h: f.passed_h });
    }
  }
  return out;
}

/**
 * Whether a record is a role session of a workload whose id its AWS-written session name already matched: an instance's
 * carries the EC2 role delivery mark, a function's runs under the role it was handed, a task's under the role an
 * override handed it (or any role, its task id being unique).
 */
export function workloadSession(e: EventRecord, workload: WorkloadKind | undefined, passed?: KeyedHash): boolean {
  const p = e.principal;
  if (p.type !== "AssumedRole") return false;
  switch (workload) {
    case "instance":
      return p.ec2_role_delivery;
    case "function":
      return p.session_issuer_h !== undefined && p.session_issuer_h === passed;
    case "task":
      return passed === undefined || p.session_issuer_h === passed;
    default:
      // A service, an access entry or a pod identity association: no AWS-written session name ties their sessions to
      // them (log: the EKS-audit pod join is an open item).
      return false;
  }
}

// The tree nodes a record acts for.
function actingIds(e: EventRecord, nodes: ReadonlyMap<string, LineageNode>): string[] {
  const p = e.principal;
  const ids: string[] = [];
  const have = (id: string): void => {
    if (nodes.has(id)) ids.push(id);
  };
  if (p.access_key_h !== undefined) have(`key:${p.access_key_h}`);
  have(`principal:${p.arn_h}`);
  if (p.name_h !== undefined) have(`iam:${p.name_h}`);
  if (p.session_name_h !== undefined) {
    const w = nodes.get(`workload:${p.session_name_h}`);
    if (w !== undefined && workloadSession(e, w.workload, w.passed_h)) ids.push(w.id);
  }
  const role = e.lineage?.role_h;
  if (role !== undefined && e.event_source === STS && STS_ROLE_MINTS.has(e.event_name) && outsideOrg(p)) {
    if (p.account !== e.account) have(`external:${role}:${p.account}`);
  }
  return ids;
}

// At equal depth, the strongest proof acts: an AWS-issued key, then the ARN, then the name, the session name, the
// outside account.
const PROOF_ORDER: readonly string[] = ["key", "principal", "iam", "workload", "external"];
const proofRank = (id: string): number => PROOF_ORDER.indexOf(id.slice(0, id.indexOf(":")));

function actor(e: EventRecord, nodes: ReadonlyMap<string, LineageNode>): LineageNode | undefined {
  let best: LineageNode | undefined;
  for (const id of actingIds(e, nodes)) {
    const n = nodes.get(id) as LineageNode;
    if (
      best === undefined ||
      n.depth > best.depth ||
      (n.depth === best.depth && proofRank(n.id) < proofRank(best.id))
    ) {
      best = n;
    }
  }
  return best;
}

function storeEvents(store: EvidenceStore): EventRecord[] {
  // The store's own order: time, then tid. A lineage grows by judged records only: history and the install's own
  // deployment never extend it.
  return [...store.events.values()]
    .filter((e) => judgedCall(store, e))
    .sort((a, b) => Date.parse(a.time) - Date.parse(b.time) || cmp(a.tid, b.tid));
}

/**
 * The lineage tree from one origin event, over every judged record the store holds. Undefined when the store does not
 * hold the origin or the origin is not judged. Nodes are added once, by the first record (in store order, over repeated
 * passes) that reaches them, so the same store and origin always give the same tree.
 */
export function lineageTree(origin: Tid, store: EvidenceStore): LineageTree | undefined {
  const o = store.events.get(origin);
  if (o === undefined || !judgedCall(store, o)) return undefined;
  const nodes = new Map<string, LineageNode>();
  const root = (id: string, kind: LineageNodeKind): void => {
    nodes.set(id, { id, kind, depth: 0, parent: null, edge: null, via: o.tid, at: o.time });
  };
  root(`principal:${o.principal.arn_h}`, "principal");
  if (o.principal.access_key_h !== undefined) {
    root(`key:${o.principal.access_key_h}`, o.principal.session_issuer_h === undefined ? "access_key" : "session");
  }
  const events = storeEvents(store);
  const members = new Set<Tid>();
  let truncated = false;
  for (let changed = true; changed && !truncated; ) {
    changed = false;
    for (const e of events) {
      const by = actor(e, nodes);
      if (by === undefined) continue;
      members.add(e.tid);
      for (const c of childrenOf(e)) {
        if (nodes.has(c.id)) continue;
        if (nodes.size >= LINEAGE_NODES_MAX) {
          truncated = true;
          break;
        }
        const roleDepth = c.role === undefined ? undefined : nodes.get(c.role)?.depth;
        const depth = CREATING_EDGES.has(c.edge) ? by.depth + 1 : Math.max(by.depth, roleDepth ?? 0);
        nodes.set(c.id, {
          id: c.id,
          kind: c.kind,
          depth,
          parent: by.id,
          edge: c.edge,
          via: e.tid,
          at: e.time,
          ...(c.workload === undefined ? {} : { workload: c.workload }),
          ...(c.passed_h === undefined ? {} : { passed_h: c.passed_h }),
        });
        changed = true;
      }
      if (truncated) break;
    }
  }
  const sorted = [...nodes.values()].sort(
    (a, b) => a.depth - b.depth || Date.parse(a.at) - Date.parse(b.at) || cmp(a.id, b.id),
  );
  const order = new Map(events.map((e, i) => [e.tid, i]));
  const mem = [...members].sort((a, b) => (order.get(a) ?? 0) - (order.get(b) ?? 0));
  return { origin, nodes: sorted, members: mem, truncated };
}

/** The nodes something in the lineage created (every creating edge), in tree order. */
export function descendants(tree: LineageTree): LineageNode[] {
  return tree.nodes.filter((n) => n.edge !== null && CREATING_EDGES.has(n.edge));
}

/** The deepest creation in the tree (0 when nothing was created). */
export function lineageDepth(tree: LineageTree): number {
  return Math.max(0, ...tree.nodes.map((n) => n.depth));
}

/** The records on the path from the origin to a node, origin side first: the edges that prove it is in the tree. */
export function pathTo(tree: LineageTree, id: string): LineageNode[] {
  const byId = new Map(tree.nodes.map((n) => [n.id, n]));
  const out: LineageNode[] = [];
  for (
    let n = byId.get(id);
    n !== undefined && n.edge !== null;
    n = n.parent === null ? undefined : byId.get(n.parent)
  ) {
    out.push(n);
    if (out.length > tree.nodes.length) break;
  }
  return out.reverse();
}

/** Every depth's nodes, origin first: the generations a swarm view shows (A1.8). */
export function generations(tree: LineageTree): LineageNode[][] {
  const out: LineageNode[][] = [];
  for (const n of tree.nodes) {
    const g = out[n.depth] ?? [];
    g.push(n);
    out[n.depth] = g;
  }
  return out.map((g) => g ?? []);
}

/** The depth a record acts at in a tree (the deepest node it acts for), or undefined when it acts for none. */
export function actingDepth(e: EventRecord, tree: LineageTree): number | undefined {
  const nodes = new Map(tree.nodes.map((n) => [n.id, n]));
  return actor(e, nodes)?.depth;
}
