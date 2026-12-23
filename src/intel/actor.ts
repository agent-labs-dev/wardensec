import { compositeHash, isMint } from "../correlate/lineage.js";
import type { EventRecord, WorkloadKind } from "../model/event.js";
import type { Eid, Handle, IsoDateTime, KeyedHash, Tid } from "../model/primitives.js";
import type { CaseSeed } from "./cases.js";
import { originOf } from "./check/coord/replicates.js";
import { lineageTree, workloadSession } from "./lineage.js";
import type { Statement } from "./patterns.js";
import { type EvidenceStore, judgedCall } from "./store.js";

// Case actors and lineage.

export const ACTOR_KINDS = [
  "principal",
  "session",
  "access_key",
  "source_ip",
  "asn",
  "user_agent",
  "workload",
] as const;
export type ActorKind = (typeof ACTOR_KINDS)[number];
export const ACTOR_ENTRIES = ["lineage", "linked"] as const;
export type ActorEntry = (typeof ACTOR_ENTRIES)[number];
export const ACTOR_ROLES = ["origin", "child", "member", "infrastructure"] as const;
export type ActorRole = (typeof ACTOR_ROLES)[number];
export type ActorId = `a/${string}`;

export interface Actor {
  readonly actor_id: ActorId;
  readonly kind: ActorKind;
  // A handle: rendered only through the surface's fence with its display name (INT 3.13).
  readonly value: Handle;
  readonly first_seen: IsoDateTime;
  readonly last_seen: IsoDateTime;
  readonly entry: ActorEntry;
  readonly role_in_case: ActorRole;
  // Mint depth from the origin key 0 for the origin's key; absent for a principal.
  readonly generation?: number;
  // At least one record that shows the actor, at most ACTOR_EVIDENCE_MAX, earliest first.
  readonly evidence: readonly (Eid | Tid)[];
}

export interface CaseActors {
  readonly actors: readonly Actor[];
  // `${kind}:${keyed identity}` to the actor's id, for the case file's sentences. Server-side only.
  readonly ids: Readonly<Record<string, ActorId>>;
}

export const ACTOR_EVIDENCE_MAX = 64;
// Claims proved by AWS-written keys, ARNs and creating records: what they join is lineage.
const LINEAGE_CLAIMS: ReadonlySet<string> = new Set(["minted", "session_of", "same_actor", "workload_child"]);
// Claims that join only by behaviour or network: what they join is linked (lockstep with, the pairwise
// coordination claims with).
const LINKED_CLAIMS: ReadonlySet<string> = new Set([
  "same_source",
  "lockstep",
  "same_tooling",
  "overlapping_sessions",
  "same_origin_asn",
]);
const ROLE_ORDER: Readonly<Record<ActorRole, number>> = { origin: 0, child: 1, member: 2, infrastructure: 3 };

interface Draft {
  kind: ActorKind;
  identity: KeyedHash;
  value?: Handle;
  entry: ActorEntry;
  role: ActorRole;
  generation?: number;
  times: number[];
  evidence: Set<Tid>;
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function actorKey(kind: ActorKind, identity: KeyedHash): string {
  return `${kind}:${identity}`;
}

export function actorIdOf(kind: ActorKind, identity: KeyedHash): ActorId {
  return `a/${compositeHash("actor", kind, identity)}`;
}

// The held events a statement names, a set's members included.
function tidsOf(s: Statement): Tid[] {
  return Object.values(s.claim)
    .flat()
    .filter((v): v is Tid => typeof v === "string" && v.startsWith("t/"));
}

// The key's actor kind: a session when it was used under a session issuer or issued by STS.
function keyKind(key: KeyedHash, events: readonly EventRecord[]): "session" | "access_key" {
  const session = events.some(
    (e) =>
      (e.principal.access_key_h === key && e.principal.session_issuer_h !== undefined) ||
      (e.response_ref?.access_key_h === key && e.event_source === "sts.amazonaws.com"),
  );
  return session ? "session" : "access_key";
}

/**
 * Builds a case's actors from its seed, its lineage events and its confirmed statements, over judged records only: a
 * call made before the install first watched, or one proven the install's own deployment, makes no actor. Pure and
 * order-free.
 */
export function actorsOf(seed: CaseSeed, statements: readonly Statement[], store: EvidenceStore): CaseActors {
  const judged = (t: Tid): boolean => {
    const e = store.events.get(t);
    return e !== undefined && judgedCall(store, e);
  };
  const get = (t: Tid): EventRecord | undefined => (judged(t) ? store.events.get(t) : undefined);
  const lineageTids = new Set<Tid>(seed.seed_refs.filter((r): r is Tid => r.startsWith("t/")));
  for (const k of seed.lineage_keys) for (const t of store.lineage.get(k) ?? []) lineageTids.add(t);
  const linkedTids = new Set<Tid>();
  for (const s of statements) {
    if (s.status !== "confirmed") continue;
    // A confirmed replicates or fanout proves the whole lineage tree: every record that acts for one of its nodes,
    // joined by AWS-written keys, names and creating records, is lineage.
    if (s.claim.t === "replicates" || s.claim.t === "fanout") {
      const root = originOf(s.claim.t === "replicates" ? s.claim.root : s.claim.origin, store);
      const tree = root.ok ? lineageTree(root.v.tid, store) : undefined;
      for (const t of tree?.members ?? []) lineageTids.add(t);
    }
    if (LINEAGE_CLAIMS.has(s.claim.t)) for (const t of tidsOf(s)) lineageTids.add(t);
    else if (LINKED_CLAIMS.has(s.claim.t)) for (const t of tidsOf(s)) linkedTids.add(t);
  }
  const byOrder = (ts: Iterable<Tid>): EventRecord[] =>
    [...ts]
      .map(get)
      .filter((e): e is EventRecord => e !== undefined)
      .sort((a, b) => Date.parse(a.time) - Date.parse(b.time) || cmp(a.tid, b.tid));
  const lineage = byOrder(lineageTids);
  const linked = byOrder([...linkedTids].filter((t) => !lineageTids.has(t)));
  const all = [...lineage, ...linked];

  // The origin: the earliest seed event's principal and key.
  const seedEvents = byOrder(seed.seed_refs.filter((r): r is Tid => r.startsWith("t/")));
  const origin = seedEvents[0];
  const originKey = origin?.principal.access_key_h;

  // Generations by mint, from the origin's key, within the lineage events.
  const generation = new Map<KeyedHash, number>();
  if (originKey !== undefined) generation.set(originKey, 0);
  for (let pass = 0; pass < 4; pass++) {
    for (const e of lineage) {
      const by = e.principal.access_key_h;
      const child = e.response_ref?.access_key_h;
      if (e.error_code !== undefined || !isMint(e) || by === undefined || child === undefined) continue;
      const g = generation.get(by);
      if (g !== undefined && !generation.has(child)) generation.set(child, g + 1);
    }
  }

  // The workloads the lineage created: each by the ids its role sessions are named by, with its kind, the role it was
  // handed and when.
  const created = new Map<KeyedHash, { kind: WorkloadKind; passed?: KeyedHash; at: number }>();
  for (const e of lineage) {
    const f = e.lineage;
    if (f?.workload === undefined || f.workloads_h === undefined) continue;
    if (e.error_code !== undefined || e.deployer_via === "iac") continue;
    for (const w of f.workloads_h) {
      if (!created.has(w))
        created.set(w, {
          kind: f.workload,
          ...(f.passed_h === undefined ? {} : { passed: f.passed_h }),
          at: Date.parse(e.time),
        });
    }
  }
  const workloadOf = (e: EventRecord): KeyedHash | undefined => {
    const n = e.principal.session_name_h;
    const w = n === undefined ? undefined : created.get(n);
    return w !== undefined && Date.parse(e.time) >= w.at && workloadSession(e, w.kind, w.passed) ? n : undefined;
  };

  const drafts = new Map<string, Draft>();
  const see = (
    kind: ActorKind,
    identity: KeyedHash,
    entry: ActorEntry,
    e: EventRecord,
    over: Partial<Pick<Draft, "value" | "role">> = {},
  ): void => {
    const k = actorKey(kind, identity);
    const d = drafts.get(k) ?? {
      kind,
      identity,
      entry,
      role: "member" as ActorRole,
      times: [],
      evidence: new Set<Tid>(),
    };
    if (entry === "lineage") d.entry = "lineage";
    if (over.value !== undefined) d.value = over.value;
    if (over.role !== undefined && ROLE_ORDER[over.role] < ROLE_ORDER[d.role]) d.role = over.role;
    d.times.push(Date.parse(e.time));
    d.evidence.add(e.tid);
    drafts.set(k, d);
  };
  for (const [entry, events] of [
    ["lineage", lineage],
    ["linked", linked],
  ] as const) {
    for (const e of events) {
      const p = e.principal;
      const isOrigin = origin !== undefined && entry === "lineage" && p.arn_h === origin.principal.arn_h;
      see("principal", p.arn_h, entry, e, { value: p.handle, role: isOrigin ? "origin" : "member" });
      if (p.access_key_h !== undefined) {
        const g = generation.get(p.access_key_h);
        const role: ActorRole = p.access_key_h === originKey ? "origin" : g !== undefined && g > 0 ? "child" : "member";
        see(keyKind(p.access_key_h, all), p.access_key_h, entry, e, { role });
      }
      const minted = e.response_ref?.access_key_h;
      if (entry === "lineage" && minted !== undefined && e.error_code === undefined && isMint(e)) {
        see(keyKind(minted, all), minted, "lineage", e, { role: "child" });
      }
      if (entry === "lineage" && e.error_code === undefined && e.deployer_via !== "iac") {
        for (const w of e.lineage?.workloads_h ?? [])
          if (created.has(w)) see("workload", w, "lineage", e, { role: "child" });
      }
      const acting = workloadOf(e);
      if (acting !== undefined) see("workload", acting, entry, e, { role: "child" });
    }
  }

  // Case-local display handles for keys and sessions, in order of first sight.
  const ordered = [...drafts.values()].sort(
    (a, b) =>
      Math.min(...a.times) - Math.min(...b.times) || cmp(actorKey(a.kind, a.identity), actorKey(b.kind, b.identity)),
  );
  let creds = 0;
  let sessions = 0;
  let works = 0;
  for (const d of ordered) {
    if (d.kind === "access_key") d.value = `cred-${++creds}`;
    else if (d.kind === "session") d.value = `sess-${++sessions}`;
    else if (d.kind === "workload") d.value = `work-${++works}`;
  }

  const actors: Actor[] = ordered.map((d) => {
    const evidence = [...d.evidence].sort(
      (a, b) => Date.parse(get(a)?.time ?? "") - Date.parse(get(b)?.time ?? "") || cmp(a, b),
    );
    const g = d.kind === "principal" ? undefined : generation.get(d.identity);
    return {
      actor_id: actorIdOf(d.kind, d.identity),
      kind: d.kind,
      value: d.value as Handle,
      first_seen: new Date(Math.min(...d.times)).toISOString(),
      last_seen: new Date(Math.max(...d.times)).toISOString(),
      entry: d.entry,
      role_in_case: d.role,
      ...(g === undefined ? {} : { generation: g }),
      evidence: evidence.slice(0, ACTOR_EVIDENCE_MAX),
    };
  });
  actors.sort(
    (a, b) =>
      Number(a.entry === "linked") - Number(b.entry === "linked") ||
      ROLE_ORDER[a.role_in_case] - ROLE_ORDER[b.role_in_case] ||
      Date.parse(a.first_seen) - Date.parse(b.first_seen) ||
      cmp(a.actor_id, b.actor_id),
  );
  const ids: Record<string, ActorId> = {};
  for (const d of ordered) ids[actorKey(d.kind, d.identity)] = actorIdOf(d.kind, d.identity);
  return { actors, ids };
}
