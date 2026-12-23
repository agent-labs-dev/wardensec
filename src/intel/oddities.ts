import { compositeHash } from "../correlate/lineage.js";
import { familyOf } from "../model/event.js";
import type { EventRecord, Handle, IsoDateTime, KeyedHash, Tid } from "../model/index.js";
import type { Bucket } from "../quarantine/types.js";
import { fanoutRun } from "./check/coord/fanout.js";
import { agentPaceWindow, broadEnumerationWindow, machinePaceWindow } from "./check/coord/pace.js";
import { RANKED, recordOf, tierOf } from "./check/escalates.js";
import { checkClaim } from "./claims.js";
import { descendants, FANOUT_MIN, FANOUT_WINDOW_MS, lineageTree } from "./lineage.js";
import type { EvidenceStore } from "./store.js";
import { bucketOf } from "./swarm.js";

// The oddity set: what HUNT looks at, computed by code every tick from the store, never by free reading.

export const ODDITY_KINDS = [
  "first_use",
  "breadth_burst",
  "denied_retry",
  "mint_fanout",
  "session_fanout",
  "cross_account",
  "machine_pace",
  "agent_pace",
  "lane_unmatched",
] as const;
export type OddityKind = (typeof ODDITY_KINDS)[number];

export const ODDITY_LIMITS = Object.freeze({
  rows_max: 30,
  refs_max: 8,
  denied_min: 10,
  denied_window_ms: 30 * 60_000,
  sessions_min: 5,
  session_networks_min: 3,
  // Mint fan-out builds a lineage tree per creator: the bound keeps a tick's cost linear in the store.
  fanout_creators_max: 64,
  baseline_days: 30,
  // A mint chain is followed back at most this far to find a lineage's first key.
  root_hops_max: 32,
});

export interface OddityRow {
  // An opaque id of the lineage: a hash of its first key (or principal, or role).
  readonly lineage: string;
  // The lineage's first principal, as its run handle (rendered only through the surface's fence).
  readonly principal: Handle;
  readonly kinds: readonly OddityKind[];
  // The calls that show the oddities, earliest first, at most refs_max.
  readonly refs: readonly Tid[];
  // Crown jewels the lineage reaches (the graph's); 0 until it is given.
  readonly jewel_reach: number;
  // V-041's privilege tier for the lineage's principal, broadest first; "unknown" when no finding says.
  readonly tier: (typeof RANKED)[number] | "unknown";
  // Mint hops from the lineage's first key to the deepest actor with an oddity.
  readonly depth: number;
  // How many calls the oddities rest on, as a log2 bucket.
  readonly calls: Bucket;
  readonly first_at: IsoDateTime;
  readonly last_at: IsoDateTime;
}

export interface OdditySet {
  readonly rows: readonly OddityRow[];
  // Rows before the cap, and how many the cap left out (never silent).
  readonly total: number;
  readonly dropped: number;
}

export interface OddityInput {
  readonly from: IsoDateTime;
  readonly to: IsoDateTime;
  // The lane's calls that matched no rule (B), when the caller has them.
  readonly lane_unmatched?: readonly Tid[];
  // Jewel reach by lineage id, when the graph has computed it.
  readonly jewel_reach?: Readonly<Record<string, number>>;
}

const STS_ROLE_MINTS: ReadonlySet<string> = new Set(["AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"]);
const MINTS: readonly string[] = [
  "CreateAccessKey",
  "AssumeRole",
  "AssumeRoleWithSAML",
  "AssumeRoleWithWebIdentity",
  "GetSessionToken",
  "GetFederationToken",
];
const DENIED = /AccessDenied|Unauthorized|Forbidden/;

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const ms = (e: EventRecord): number => Date.parse(e.time);

interface Hit {
  readonly kind: OddityKind;
  // The actor the oddity is about: its key, else its principal; or a role's sessions.
  readonly actor: EventRecord;
  readonly role?: KeyedHash;
  readonly refs: readonly EventRecord[];
}

interface Lineage {
  readonly id: string;
  readonly principal: Handle;
  readonly arn: KeyedHash;
  readonly depth: number;
}

// The mint that returned each key, for walking a key back to its lineage's first.
function mintIndex(store: EvidenceStore): Map<KeyedHash, EventRecord> {
  const out = new Map<KeyedHash, EventRecord>();
  for (const name of MINTS) {
    for (const t of store.byEventName.get(name) ?? []) {
      const e = store.events.get(t);
      const k = e?.response_ref?.access_key_h;
      if (e !== undefined && k !== undefined && e.error_code === undefined && !out.has(k)) out.set(k, e);
    }
  }
  return out;
}

function lineageOf(h: Hit, mints: ReadonlyMap<KeyedHash, EventRecord>): Lineage {
  if (h.role !== undefined) {
    return {
      id: compositeHash("oddity", "role", h.role),
      principal: h.actor.principal.handle,
      arn: h.actor.principal.arn_h,
      depth: 0,
    };
  }
  let e = h.actor;
  let key = e.principal.access_key_h;
  let depth = 0;
  const seen = new Set<KeyedHash>();
  while (key !== undefined && !seen.has(key) && depth < ODDITY_LIMITS.root_hops_max) {
    seen.add(key);
    const m = mints.get(key);
    if (m === undefined) break;
    e = m;
    key = m.principal.access_key_h;
    depth++;
  }
  const id =
    key === undefined ? compositeHash("oddity", "principal", e.principal.arn_h) : compositeHash("oddity", "key", key);
  return { id, principal: e.principal.handle, arn: e.principal.arn_h, depth };
}

function inWindow(store: EvidenceStore, from: number, to: number): EventRecord[] {
  return [...store.events.values()]
    .filter((e) => {
      const t = ms(e);
      return t >= from && t < to;
    })
    .sort((a, b) => ms(a) - ms(b) || cmp(a.tid, b.tid));
}

function byActor(events: readonly EventRecord[]): Map<string, EventRecord[]> {
  const out = new Map<string, EventRecord[]>();
  for (const e of events) {
    const k = e.principal.access_key_h ?? e.principal.arn_h;
    const list = out.get(k) ?? [];
    list.push(e);
    out.set(k, list);
  }
  return out;
}

function paceHits(actors: ReadonlyMap<string, EventRecord[]>): Hit[] {
  const out: Hit[] = [];
  for (const calls of actors.values()) {
    const first = calls[0] as EventRecord;
    const span = (w: [number, number] | undefined, list: readonly EventRecord[], kind: OddityKind): void => {
      if (w !== undefined)
        out.push({ kind, actor: first, refs: [list[w[0]] as EventRecord, list[w[1]] as EventRecord] });
    };
    span(broadEnumerationWindow(calls), calls, "breadth_burst");
    span(machinePaceWindow(calls), calls, "machine_pace");
    const reads = calls.filter((e) => e.read_only);
    span(agentPaceWindow(reads), reads, "agent_pace");
  }
  return out;
}

function deniedRetry(actors: ReadonlyMap<string, EventRecord[]>): Hit[] {
  const out: Hit[] = [];
  for (const calls of actors.values()) {
    const denied = new Map<string, EventRecord[]>();
    for (const e of calls) {
      const fam = familyOf(e.event_source, e.event_name);
      if (fam === undefined) continue;
      const list = denied.get(fam) ?? [];
      if (e.error_code !== undefined && DENIED.test(e.error_code)) {
        list.push(e);
        denied.set(fam, list);
        continue;
      }
      if (e.error_code !== undefined) continue;
      const recent = list.filter((d) => ms(e) - ms(d) <= ODDITY_LIMITS.denied_window_ms);
      if (recent.length >= ODDITY_LIMITS.denied_min) {
        out.push({ kind: "denied_retry", actor: e, refs: [recent[0] as EventRecord, e] });
        break;
      }
    }
  }
  return out;
}

function firstUses(events: readonly EventRecord[], store: EvidenceStore): Hit[] {
  const cited = new Set<string>();
  for (const f of store.findings.values()) for (const c of f.evidence) cited.add(c.ref);
  const out: Hit[] = [];
  const tried = new Set<string>();
  for (const e of events) {
    if (cited.has(e.tid) || e.error_code !== undefined || e.principal.access_key_h === undefined) continue;
    for (const [dimension, value] of [
      ["region", e.region],
      ["network", e.src.net_h],
    ] as const) {
      if (value === undefined) continue;
      const key = `${e.principal.arn_h}|${dimension}|${value}`;
      if (tried.has(key)) continue;
      tried.add(key);
      const claim = { t: "first_use", principal: e.tid, dimension, value: e.tid };
      const o = checkClaim(claim, { closure: [e.tid] }, store);
      if (o.status === "confirmed" && !o.defect) out.push({ kind: "first_use", actor: e, refs: [e] });
    }
  }
  return out;
}

function mintFanout(events: readonly EventRecord[], store: EvidenceStore, from: number, to: number): Hit[] {
  const creators = new Map<KeyedHash, EventRecord>();
  for (const e of events) {
    const creates =
      e.error_code === undefined &&
      e.deployer_via !== "iac" &&
      (e.response_ref !== undefined || e.lineage !== undefined);
    if (creates && !creators.has(e.principal.arn_h)) creators.set(e.principal.arn_h, e);
  }
  const out: Hit[] = [];
  for (const e of [...creators.values()].slice(0, ODDITY_LIMITS.fanout_creators_max)) {
    const first = store.byPrincipal.get(e.principal.arn_h)?.[0] ?? e.tid;
    const tree = lineageTree(first, store);
    if (tree === undefined) continue;
    const run = fanoutRun(descendants(tree), from - FANOUT_WINDOW_MS, to);
    if (run === undefined || run.length < FANOUT_MIN) continue;
    const refs = run.map((n) => store.events.get(n.via)).filter((x): x is EventRecord => x !== undefined);
    out.push({ kind: "mint_fanout", actor: store.events.get(first) ?? e, refs });
  }
  return out;
}

function sessionFanout(events: readonly EventRecord[]): Hit[] {
  const roles = new Map<KeyedHash, Map<KeyedHash, EventRecord[]>>();
  for (const e of events) {
    const role = e.principal.session_issuer_h;
    const key = e.principal.access_key_h;
    if (e.principal.type !== "AssumedRole" || role === undefined || key === undefined) continue;
    const sessions = roles.get(role) ?? new Map<KeyedHash, EventRecord[]>();
    sessions.set(key, [...(sessions.get(key) ?? []), e]);
    roles.set(role, sessions);
  }
  const out: Hit[] = [];
  for (const [role, sessions] of roles) {
    const spans = [...sessions.values()].map((calls) => ({
      start: ms(calls[0] as EventRecord),
      end: ms(calls[calls.length - 1] as EventRecord),
      nets: new Set(calls.map((c) => c.src.net_h).filter((h) => h !== undefined)),
      first: calls[0] as EventRecord,
    }));
    for (const s of spans) {
      const live = spans.filter((x) => x.start <= s.start && x.end >= s.start);
      const nets = new Set(live.flatMap((x) => [...x.nets]));
      if (live.length >= ODDITY_LIMITS.sessions_min && nets.size >= ODDITY_LIMITS.session_networks_min) {
        const refs = live.map((x) => x.first).sort((a, b) => ms(a) - ms(b) || cmp(a.tid, b.tid));
        out.push({ kind: "session_fanout", actor: s.first, role, refs });
        break;
      }
    }
  }
  return out;
}

function crossAccount(events: readonly EventRecord[], store: EvidenceStore, from: number): Hit[] {
  const daily = Object.entries(store.aggregates?.daily ?? {}).filter(([day]) => {
    const t = Date.parse(`${day}T00:00:00Z`);
    return t < from && from - t <= ODDITY_LIMITS.baseline_days * 86_400_000;
  });
  const out: Hit[] = [];
  const seen = new Set<KeyedHash>();
  for (const e of events) {
    if (e.error_code !== undefined || !STS_ROLE_MINTS.has(e.event_name) || e.principal.account === e.account) continue;
    if (seen.has(e.principal.arn_h)) continue;
    seen.add(e.principal.arn_h);
    const key = `${e.principal.arn_h}|${e.event_name}`;
    if (daily.some(([, d]) => (d.principal_event[key] ?? 0) > 0)) continue;
    out.push({ kind: "cross_account", actor: e, refs: [e] });
  }
  return out;
}

function tierFor(arn: KeyedHash, store: EvidenceStore): OddityRow["tier"] {
  const record = recordOf(arn, store);
  const rank = record === undefined ? undefined : tierOf(store.findings.values(), record.eid);
  return rank === undefined ? "unknown" : (RANKED[rank] ?? "unknown");
}

const TIER_ORDER: readonly OddityRow["tier"][] = [...RANKED, "unknown"];

/** The window's oddity set: one row per lineage, ranked by code, at most 30. Pure and deterministic. */
export function oddities(input: OddityInput, store: EvidenceStore): OdditySet {
  const from = Date.parse(input.from);
  const to = Date.parse(input.to);
  if (Number.isNaN(from) || Number.isNaN(to) || from >= to) return { rows: [], total: 0, dropped: 0 };
  const events = inWindow(store, from, to);
  const actors = byActor(events);
  const lane = (input.lane_unmatched ?? [])
    .map((t) => store.events.get(t))
    .filter((e): e is EventRecord => e !== undefined)
    .map((e): Hit => ({ kind: "lane_unmatched", actor: e, refs: [e] }));
  const hits: Hit[] = [
    ...firstUses(events, store),
    ...paceHits(actors),
    ...deniedRetry(actors),
    ...mintFanout(events, store, from, to),
    ...sessionFanout(events),
    ...crossAccount(events, store, from),
    ...lane,
  ];

  const mints = mintIndex(store);
  const rows = new Map<string, { l: Lineage; kinds: Set<OddityKind>; refs: Map<Tid, EventRecord>; depth: number }>();
  for (const h of hits) {
    const l = lineageOf(h, mints);
    const row = rows.get(l.id) ?? { l, kinds: new Set<OddityKind>(), refs: new Map<Tid, EventRecord>(), depth: 0 };
    row.kinds.add(h.kind);
    for (const e of h.refs) row.refs.set(e.tid, e);
    row.depth = Math.max(row.depth, l.depth);
    rows.set(l.id, row);
  }
  const built: OddityRow[] = [...rows.values()].map((r) => {
    const refs = [...r.refs.values()].sort((a, b) => ms(a) - ms(b) || cmp(a.tid, b.tid));
    return {
      lineage: r.l.id,
      principal: r.l.principal,
      kinds: ODDITY_KINDS.filter((k) => r.kinds.has(k)),
      refs: refs.slice(0, ODDITY_LIMITS.refs_max).map((e) => e.tid),
      jewel_reach: input.jewel_reach?.[r.l.id] ?? 0,
      tier: tierFor(r.l.arn, store),
      depth: r.depth,
      calls: bucketOf(refs.length),
      first_at: (refs[0] as EventRecord).time,
      last_at: (refs[refs.length - 1] as EventRecord).time,
    };
  });
  built.sort(
    (a, b) =>
      b.jewel_reach - a.jewel_reach ||
      TIER_ORDER.indexOf(a.tier) - TIER_ORDER.indexOf(b.tier) ||
      b.depth - a.depth ||
      b.kinds.length - a.kinds.length ||
      Date.parse(a.first_at) - Date.parse(b.first_at) ||
      cmp(a.lineage, b.lineage),
  );
  const kept = built.slice(0, ODDITY_LIMITS.rows_max);
  return { rows: kept, total: built.length, dropped: built.length - kept.length };
}
