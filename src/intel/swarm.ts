import type { EventRecord, EvidenceCitation, KeyedHash, Tid } from "../model/index.js";
import { type Bucket, type BucketName, LOG2_BUCKETS } from "../quarantine/types.js";
import { type Actor, type ActorId, type ActorKind, actorIdOf } from "./actor.js";
import { hourInWindow } from "./check/common.js";
import { lockstepPartners } from "./check/coord/lockstep.js";
import { attributableAsn } from "./check/coord/same_origin_asn.js";
import { type Claim, type ClaimType, checkClaim } from "./claims.js";
import { fingerprintKey, fingerprintOf } from "./fingerprint.js";
import { actingDepth, CREATING_EDGES, childrenOf, type LineageTree, lineageTree } from "./lineage.js";
import type { Statement } from "./patterns.js";
import { type EvidenceStore, judgedCall } from "./store.js";

// The deterministic swarm detector. Linked actors, known deployers, principals seen on 20 or more of
// the last 30 days and protected identities never count toward the 3.

export const SWARM = Object.freeze({
  actors_min: 3,
  kinds_min: 2,
  days_seen_max: 20,
  days_window: 30,
  growing_ticks: 2,
});
export const IDENTITY_KINDS: readonly ActorKind[] = Object.freeze(["principal", "access_key", "session", "workload"]);
// The A1.8 claims, in table order: what SwarmView.kinds lists.
export const SWARM_KINDS: readonly ClaimType[] = Object.freeze([
  "workload_child",
  "fanout",
  "replicates",
  "agent_pace",
  "machine_pace",
  "broad_enumeration",
  "lockstep",
  "same_tooling",
  "overlapping_sessions",
  "same_origin_asn",
]);
const GROWTH_KINDS: ReadonlySet<ClaimType> = new Set<ClaimType>(["replicates", "fanout"]);

export interface SwarmView {
  // The origin principal's actor.
  readonly origin?: ActorId;
  // The counted lineage actors by generation (creation depth from the origin), origin first.
  readonly generations: readonly (readonly ActorId[])[];
  readonly kinds: readonly ClaimType[];
  // How many lineage identity actors counted, as a log2 bucket.
  readonly members: Bucket;
  // Actors joined only by behaviour: shown apart, never in the response.
  readonly linked: readonly ActorId[];
  // The lineage's newest generation was created within 2 ticks.
  readonly still_growing: boolean;
}

export interface SwarmInput {
  // The case's origin event (its earliest seed event).
  readonly origin: Tid | undefined;
  readonly actors: readonly Actor[];
  readonly statements: readonly Statement[];
  // Protected identities by keyed id (DEF 3.10): never counted.
  readonly protected_h: readonly KeyedHash[];
  readonly tick_ms: number;
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** n as a log2 bucket (the closed number form: n0, n1, n2_3, ...). */
export function bucketOf(n: number): Bucket {
  const at = (i: number): BucketName => LOG2_BUCKETS[Math.min(i, LOG2_BUCKETS.length - 1)] as BucketName;
  if (!(n >= 1)) return { b: at(0) };
  return { b: at(n >= 65536 ? LOG2_BUCKETS.length - 1 : 32 - Math.clz32(Math.floor(n))) };
}

function evidenceOf(a: Actor, store: EvidenceStore): EventRecord[] {
  return a.evidence.map((r) => store.events.get(r as Tid)).filter((e): e is EventRecord => e !== undefined);
}

// Days among the last 30 on which a principal made any call the daily aggregates counted.
function daysSeen(arn: KeyedHash, store: EvidenceStore): number {
  const daily = store.aggregates?.daily ?? {};
  const now = Date.parse(store.aws_now);
  const prefix = `${arn}|`;
  let n = 0;
  for (const [day, agg] of Object.entries(daily)) {
    const t = Date.parse(`${day}T00:00:00Z`);
    if (Number.isNaN(t) || t > now || now - t > SWARM.days_window * 86_400_000) continue;
    if (Object.keys(agg.principal_event).some((k) => k.startsWith(prefix))) n++;
  }
  return n;
}

// Whether a lineage actor may count toward the swarm minimum.
function countsTowardSwarm(a: Actor, store: EvidenceStore, protectedIds: ReadonlySet<ActorId>): boolean {
  if (a.entry !== "lineage" || !IDENTITY_KINDS.includes(a.kind) || protectedIds.has(a.actor_id)) return false;
  const events = evidenceOf(a, store);
  // A known deployer (I7: the principal matches the install's deployer principals).
  if (events.some((e) => e.principal.is_deployer)) return false;
  if (a.kind === "principal") {
    const arn = events[0]?.principal.arn_h;
    if (arn !== undefined && daysSeen(arn, store) >= SWARM.days_seen_max) return false;
  }
  return true;
}

// A statement code made, with what its check cited.
export interface CodeStatement extends Statement {
  readonly cites: readonly EvidenceCitation[];
}

function confirmedBy(claim: Claim, store: EvidenceStore): CodeStatement | undefined {
  const refs = Object.values(claim)
    .flat()
    .filter((v): v is string => typeof v === "string" && v !== claim.t);
  const o = checkClaim(claim, { closure: refs }, store);
  return o.status === "confirmed" && !o.defect
    ? { claim, status: "confirmed", proposed_by: "code", cites: o.cites }
    : undefined;
}

export const COORDINATION_CANDIDATES_MAX = 16;

/**
 * Principals outside the origin's that share something AWS recorded with the origin's calls: a /24 or an attributable
 * AS outside the estate's egress and AWS, or a complete tooling fingerprint.
 */
export function coordinationCandidates(origin: EventRecord, store: EvidenceStore): Tid[] {
  const own = (e: EventRecord): boolean =>
    e.principal.arn_h === origin.principal.arn_h ||
    (origin.principal.access_key_h !== undefined && e.principal.access_key_h === origin.principal.access_key_h);
  const marks = new Set<string>();
  const marksOf = (e: EventRecord): string[] => {
    const out: string[] = [];
    const outside =
      e.src.ip_class !== "org_egress" && e.src.ip_class !== "aws_service" && e.src.ip_class !== "aws_cloud";
    if (outside && e.src.net_h !== undefined) out.push(`net:${e.src.net_h}`);
    const asn = attributableAsn(e);
    if (asn !== undefined) out.push(`asn:${asn}`);
    const f = fingerprintOf(e);
    if (f !== undefined) out.push(`fp:${fingerprintKey(f)}`);
    return out;
  };
  // Only judged calls: history and the install's own deployment move with nobody.
  const events = [...store.events.values()].filter((e) => judgedCall(store, e));
  for (const e of events) if (own(e)) for (const m of marksOf(e)) marks.add(m);
  const first = new Map<KeyedHash, EventRecord>();
  for (const e of events) {
    if (own(e) || first.has(e.principal.arn_h)) continue;
    if (marksOf(e).some((m) => marks.has(m))) first.set(e.principal.arn_h, e);
  }
  return [...first.values()]
    .sort((a, b) => Date.parse(a.time) - Date.parse(b.time) || cmp(a.tid, b.tid))
    .slice(0, COORDINATION_CANDIDATES_MAX)
    .map((e) => e.tid);
}

// The fanout window code proposes: from the origin's hour (or the store's first complete one) to the last complete one.
function fanoutWindow(origin: EventRecord, store: EvidenceStore): { from: string; to: string } | undefined {
  const hour = (ms: number): string => new Date(ms).toISOString().slice(0, 13);
  const last = hour(Date.parse(store.horizon) - 3_600_000);
  let from = hour(Date.parse(origin.time));
  for (let ms = Date.parse(`${from}:00:00Z`); !hourInWindow(from, store) && from < last; ) {
    ms += 3_600_000;
    from = hour(ms);
  }
  return hourInWindow(from, store) && hourInWindow(last, store) && from <= last ? { from, to: last } : undefined;
}

/**
 * The statements code makes for one case, every tick, with agents off: replicates and fanout from the origin, a
 * workload_child for every workload the lineage created, the pace of every lineage identity actor, and lockstep between
 * the origin and the principals that moved with it.
 */
export function swarmStatements(
  origin: Tid | undefined,
  actors: readonly Actor[],
  store: EvidenceStore,
): CodeStatement[] {
  const o = origin === undefined ? undefined : store.events.get(origin);
  if (o === undefined) return [];
  const claims: Claim[] = [{ t: "replicates", root: o.tid }];
  const window = fanoutWindow(o, store);
  if (window !== undefined) claims.push({ t: "fanout", origin: o.tid, window });
  const tree = lineageTree(o.tid, store);
  for (const t of tree?.members ?? []) {
    const e = store.events.get(t);
    if (e !== undefined && childrenOf(e).some((c) => c.edge === "workload")) {
      claims.push({ t: "workload_child", creator: e.tid, workload: e.tid });
    }
  }
  for (const a of actors) {
    if (a.entry !== "lineage" || !IDENTITY_KINDS.includes(a.kind)) continue;
    const ref = a.kind === "principal" && a.value.startsWith("user-") ? a.value : a.evidence[0];
    if (ref === undefined) continue;
    for (const t of ["agent_pace", "machine_pace", "broad_enumeration"] as const) claims.push({ t, actor: ref });
  }
  const partners = lockstepPartners(o.tid, store);
  if (partners.length >= 2) claims.push({ t: "lockstep", set: [o.tid, ...partners] });
  for (const b of coordinationCandidates(o, store)) {
    for (const t of ["same_tooling", "overlapping_sessions", "same_origin_asn"] as const)
      claims.push({ t, a: o.tid, b });
  }
  const seen = new Set<string>();
  const out: CodeStatement[] = [];
  for (const c of claims) {
    const key = JSON.stringify(c);
    if (seen.has(key)) continue;
    seen.add(key);
    const s = confirmedBy(c, store);
    if (s !== undefined) out.push(s);
  }
  return out;
}

// Each counted actor's generation: a key's or session's node depth, a principal's own node depth (the origin's) or else
// the shallowest depth any of its records acts at (a created user or role, a workload's sessions).
function generationsOf(tree: LineageTree | undefined, counted: readonly Actor[], store: EvidenceStore): ActorId[][] {
  if (tree === undefined) return [];
  const depth = new Map<ActorId, number>();
  const lower = (id: ActorId, d: number): void => {
    const was = depth.get(id);
    if (was === undefined || d < was) depth.set(id, d);
  };
  for (const n of tree.nodes) {
    const h = n.id.slice(n.id.indexOf(":") + 1);
    if (n.id.startsWith("key:")) {
      lower(actorIdOf("access_key", h), n.depth);
      lower(actorIdOf("session", h), n.depth);
    } else if (n.id.startsWith("principal:")) lower(actorIdOf("principal", h), n.depth);
  }
  for (const t of tree.members) {
    const e = store.events.get(t);
    const d = e === undefined ? undefined : actingDepth(e, tree);
    if (e !== undefined && d !== undefined) lower(actorIdOf("principal", e.principal.arn_h), d);
  }
  const out: ActorId[][] = [];
  for (const a of counted) {
    const g = depth.get(a.actor_id);
    if (g !== undefined) out[g] = [...(out[g] ?? []), a.actor_id];
  }
  return Array.from(out, (g) => [...(g ?? [])].sort(cmp));
}

/** The case's swarm, when its actors meet the bar (A1.8); null otherwise. Pure and order-free. */
export function swarmOf(input: SwarmInput, store: EvidenceStore): SwarmView | null {
  const protectedIds = new Set<ActorId>(input.protected_h.flatMap((h) => IDENTITY_KINDS.map((k) => actorIdOf(k, h))));
  const counted = input.actors.filter((a) => countsTowardSwarm(a, store, protectedIds));
  const confirmed = new Set(
    input.statements.filter((s) => s.status === "confirmed" && s.proposed_by === "code").map((s) => s.claim.t),
  );
  const kinds = SWARM_KINDS.filter((k) => confirmed.has(k));
  const grows = kinds.some((k) => GROWTH_KINDS.has(k));
  if (counted.length < SWARM.actors_min || !(grows || kinds.length >= SWARM.kinds_min)) return null;

  const tree = input.origin === undefined ? undefined : lineageTree(input.origin, store);
  const created = (tree?.nodes ?? []).filter((n) => n.edge !== null && CREATING_EDGES.has(n.edge));
  const deepest = Math.max(0, ...created.map((n) => n.depth));
  const newest = Math.max(...created.filter((n) => n.depth === deepest).map((n) => Date.parse(n.at)));
  const now = Date.parse(store.aws_now);
  const origin = input.actors.find((a) => a.kind === "principal" && a.role_in_case === "origin")?.actor_id;
  return {
    ...(origin === undefined ? {} : { origin }),
    generations: generationsOf(tree, counted, store),
    kinds,
    members: bucketOf(counted.length),
    linked: input.actors
      .filter((a) => a.entry === "linked")
      .map((a) => a.actor_id)
      .sort(cmp),
    still_growing: deepest > 0 && now - newest <= SWARM.growing_ticks * input.tick_ms,
  };
}
