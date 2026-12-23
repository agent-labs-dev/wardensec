import { EVENT_FAMILIES, type EventRecord, familyOf } from "../model/event.js";
import type { EvidenceCitation, Finding } from "../model/finding.js";
import {
  type Eid,
  type FindingId,
  type Handle,
  type IsoDateTime,
  type KeyedHash,
  type Sev,
  sevRank,
  type Tid,
} from "../model/primitives.js";
import { type Actor, type ActorId, actorKey, actorsOf } from "./actor.js";
import type { BlastRadius } from "./blast.js";
import type { CaseId, CaseSeed } from "./cases.js";
import { LOCKSTEP } from "./check/coord/lockstep.js";
import { AGENT_PACE, BROAD_ENUMERATION, MACHINE_PACE } from "./check/coord/pace.js";
import { FIRST_USE_MIN_DAYS } from "./check/first_use.js";
import { FANOUT_MIN, REPLICATES_DEPTH } from "./lineage.js";
import { classify, type Statement } from "./patterns.js";
import { headlineFor, type SentenceId, statementSentence, titleFits } from "./sentences.js";
import { type EvidenceStore, judgedCall } from "./store.js";
import { type SwarmView, swarmOf, swarmStatements } from "./swarm.js";

// The case file: the shared `Case` record, built by pure code from a case seed
// (src/intel/cases.ts `CaseSeed`, case renamed), the code statements and the confirmed agent statements about it.

export const CASE_STATUSES = ["active_attack", "suspected", "contained", "closed"] as const;
export type CaseStatus = (typeof CASE_STATUSES)[number];
export const CASE_PHASES = ["live", "quiet", "blind"] as const;
export type CasePhase = (typeof CASE_PHASES)[number];
export const CONFIDENCE_LEVELS = ["proven", "strong", "partial", "weak"] as const;
export type ConfidenceLevel = (typeof CONFIDENCE_LEVELS)[number];

export const CASE_TIMELINE_MAX = 500;
export const CASE_MERGED_MAX = 32;
export const LIVE_TICKS = 2;

// A sentence by id with its slot values (rendered by src/intel/sentences.ts renderSentence at the surface).
export interface SentenceRef {
  readonly id: SentenceId;
  readonly slots: Readonly<Record<string, string | number>>;
}

// A confirmed or refused statement with the records its checker cited.
export interface CaseStatement extends Statement {
  readonly cites: readonly EvidenceCitation[];
}

export interface CaseEvent {
  readonly at: IsoDateTime;
  readonly sentence: SentenceRef;
  readonly cites: readonly (Eid | Tid)[];
  readonly actor_ids: readonly ActorId[];
  readonly proposed_by: "code" | "t4";
}

export const EXPOSURE_KINDS = ["access_key", "secret", "parameter"] as const;
export interface ExposureItem {
  readonly kind: (typeof EXPOSURE_KINDS)[number];
  readonly subject: Handle;
  readonly cites: readonly (Eid | Tid)[];
  readonly do: "rotate_outside_aws";
}

export interface ConfidenceBasis {
  readonly statements_confirmed: number;
  readonly claim_kinds: number;
  readonly evidence_records: number;
  readonly independent_sources: number;
  readonly undecidable: number;
}

// What decides in code and hands in.
export interface CaseDecided {
  readonly status: CaseStatus;
  readonly severity: Sev;
  readonly severity_because: SentenceRef | null;
  readonly confidence: { readonly level: ConfidenceLevel; readonly basis: ConfidenceBasis };
}

// Last tick's case, as the store of cases keeps it.
export interface PriorCase {
  readonly case_id: CaseId;
  readonly merged_from: readonly CaseId[];
  readonly opened_at: IsoDateTime;
  readonly seed_fingerprints: readonly CaseId[];
}

export interface CaseHold {
  readonly actor_id: ActorId;
  readonly expires_at: IsoDateTime;
}

export interface CaseInput {
  readonly seed: CaseSeed;
  readonly statements: readonly CaseStatement[];
  readonly decided: CaseDecided;
  readonly prior: readonly PriorCase[];
  readonly holds: readonly CaseHold[];
  readonly coverage: { readonly tick_ms: number; readonly verified: boolean; readonly source_dark: boolean };
  /** Protected identities by keyed id (DEF 3.10): never counted toward a swarm (A1.8). */
  readonly protected_h?: readonly KeyedHash[];
  /** The run-wide identity caseIdentities assigned this seed; buildCases always sets it. */
  readonly identity?: CaseIdentity;
}

export interface CaseIdentity {
  readonly case_id: CaseId;
  readonly merged_from: readonly CaseId[];
  readonly opened_at: IsoDateTime;
  /** Set when a prior case this seed overlaps was kept by another seed of the run: the case it split from. */
  readonly split_from: CaseId | null;
}

export interface SeedIdentityInput {
  readonly seed: CaseSeed;
  readonly fingerprints: readonly CaseId[];
  readonly opened: IsoDateTime;
}

export interface Case {
  readonly origin?: "model-found";
  readonly case_id: CaseId;
  readonly merged_from: readonly CaseId[];
  readonly seed_fingerprints: readonly CaseId[];
  readonly opened_at: IsoDateTime;
  readonly updated_at: IsoDateTime;
  readonly status: CaseStatus;
  readonly phase: CasePhase;
  readonly severity: Sev;
  readonly severity_because: SentenceRef | null;
  readonly headline: SentenceRef;
  // Agent-written slot sentences that passed both checks; [] until then and when agents are off.
  readonly narrative: readonly never[];
  readonly timeline: readonly CaseEvent[];
  readonly actors: readonly Actor[];
  // The swarm, when the actors meet the bar (A1.8). The blast radius, activity, gaps and the plan hand-off: later.
  readonly swarm: SwarmView | null;
  // what the actors can reach (src/run/blast-step.ts); null when no principal of the case was resolved.
  readonly blast_radius: BlastRadius | null;
  readonly confidence: CaseDecided["confidence"];
  readonly activity: null;
  readonly could_not_check: readonly never[];
  readonly still_exposed: readonly ExposureItem[];
  readonly holds_expire_at: IsoDateTime | null;
  readonly findings: readonly FindingId[];
  readonly proposed: null;
  readonly plan_request: null;
  readonly agent: {
    readonly investigated: boolean;
    readonly turns: number;
    readonly dropped: Readonly<Record<string, number>>;
    readonly models: readonly string[];
  };
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** The case's id, the ids it absorbed and when it opened. */
export function caseIdentity(
  seed: CaseSeed,
  fingerprints: readonly CaseId[],
  opened: IsoDateTime,
  prior: readonly PriorCase[],
): { case_id: CaseId; merged_from: CaseId[]; opened_at: IsoDateTime } {
  const mine = new Set(fingerprints);
  const overlap = prior
    .filter((p) => mine.has(p.case_id) || p.seed_fingerprints.some((f) => mine.has(f)))
    .sort((a, b) => Date.parse(a.opened_at) - Date.parse(b.opened_at) || cmp(a.case_id, b.case_id));
  const keep = overlap[0];
  if (keep === undefined) return { case_id: seed.case_id, merged_from: [], opened_at: opened };
  const absorbed = new Set<CaseId>(keep.merged_from);
  for (const p of overlap.slice(1)) {
    absorbed.add(p.case_id);
    for (const m of p.merged_from) absorbed.add(m);
  }
  if (seed.case_id !== keep.case_id) absorbed.add(seed.case_id);
  absorbed.delete(keep.case_id);
  return {
    case_id: keep.case_id,
    merged_from: [...absorbed].sort(cmp).slice(0, CASE_MERGED_MAX),
    opened_at: keep.opened_at,
  };
}

const overlaps = (p: PriorCase, mine: ReadonlySet<CaseId>) =>
  mine.has(p.case_id) || p.seed_fingerprints.some((f) => mine.has(f));

/**
 * Every seed's identity, decided once over the whole run: one prior case is kept by exactly one seed, so two
 * seeds of a run never carry one case id.
 */
export function caseIdentities(
  seeds: readonly SeedIdentityInput[],
  prior: readonly PriorCase[],
): Readonly<Record<CaseId, CaseIdentity>> {
  const ordered = [...seeds].sort(
    (a, b) => Date.parse(a.opened) - Date.parse(b.opened) || cmp(a.seed.case_id, b.seed.case_id),
  );
  const mine = new Map(ordered.map((s) => [s.seed.case_id, new Set(s.fingerprints)]));
  const claims = new Map<CaseId, PriorCase[]>();
  const claimant = new Map<CaseId, CaseId>();
  for (const p of [...prior].sort((a, b) => cmp(a.case_id, b.case_id))) {
    const own = ordered.find((s) => mine.get(s.seed.case_id)?.has(p.case_id) === true);
    const by = own ?? ordered.find((s) => overlaps(p, mine.get(s.seed.case_id) ?? new Set()));
    if (by === undefined) continue;
    claimant.set(p.case_id, by.seed.case_id);
    claims.set(by.seed.case_id, [...(claims.get(by.seed.case_id) ?? []), p]);
  }
  const out = new Map<CaseId, CaseIdentity>();
  const taken = new Set<CaseId>();
  for (const s of ordered) {
    const owned = claims.get(s.seed.case_id);
    if (owned === undefined) continue;
    const id = caseIdentity(s.seed, s.fingerprints, s.opened, owned);
    out.set(s.seed.case_id, { ...id, split_from: null });
    taken.add(id.case_id);
    for (const m of id.merged_from) taken.add(m);
  }
  for (const s of ordered) {
    if (out.has(s.seed.case_id)) continue;
    const fps = mine.get(s.seed.case_id) ?? new Set<CaseId>();
    const first = prior
      .filter((p) => overlaps(p, fps))
      .sort((a, b) => Date.parse(a.opened_at) - Date.parse(b.opened_at) || cmp(a.case_id, b.case_id))[0];
    const keptBy = first === undefined ? undefined : out.get(claimant.get(first.case_id) ?? ("" as CaseId));
    const free = [s.seed.case_id, ...[...s.fingerprints].sort(cmp)].find((f) => !taken.has(f)) ?? s.seed.case_id;
    out.set(s.seed.case_id, {
      case_id: free,
      merged_from: [],
      opened_at: s.opened,
      split_from: keptBy?.case_id ?? null,
    });
    taken.add(free);
  }
  const record: Record<CaseId, CaseIdentity> = {};
  for (const s of ordered) {
    const id = out.get(s.seed.case_id);
    if (id !== undefined) record[s.seed.case_id] = id;
  }
  return record;
}

/** Every merged id to the case that absorbed it, for /c/<id> redirects. */
export function redirects(cases: readonly Pick<Case, "case_id" | "merged_from">[]): Readonly<Record<CaseId, CaseId>> {
  const out: Record<CaseId, CaseId> = {};
  for (const c of [...cases].sort((a, b) => cmp(a.case_id, b.case_id))) {
    for (const m of c.merged_from) if (m !== c.case_id && out[m] === undefined) out[m] = c.case_id;
  }
  return out;
}

// ---- sentences ----

interface Ctx {
  readonly store: EvidenceStore;
  readonly ids: Readonly<Record<string, ActorId>>;
  readonly handles: Readonly<Record<string, Handle>>;
}

function event(ref: string, store: EvidenceStore): EventRecord | undefined {
  return ref.startsWith("t/") ? store.events.get(ref as Tid) : undefined;
}

// A principal reference as a handle: a user- handle as it is, a Tid as its principal's.
function principalRef(ref: string, store: EvidenceStore): Handle | undefined {
  if (!ref.startsWith("t/")) return ref as Handle;
  return event(ref, store)?.principal.handle;
}

function keyHandle(key: KeyedHash | undefined, x: Ctx): Handle | undefined {
  if (key === undefined) return undefined;
  return x.handles[actorKey("access_key", key)] ?? x.handles[actorKey("session", key)];
}

// The slots of a confirmed statement's sentence, from its claim and the records it cites; undefined when a slot has no
// value in the records (the statement then has no timeline line, never a guessed one).
function slotsOf(s: CaseStatement, cited: readonly EventRecord[], x: Ctx): Record<string, string | number> | undefined {
  const c = s.claim;
  const e = cited[0];
  const account = e?.account;
  const need = <T extends Record<string, string | number | undefined>>(
    o: T,
  ): Record<string, string | number> | undefined =>
    Object.values(o).every((v) => v !== undefined) ? (o as Record<string, string | number>) : undefined;
  switch (c.t) {
    case "did":
    case "attempted":
      return need({ at: e?.time, actor: principalRef(c.actor, x.store), account, action: c.action });
    case "minted":
      return need({
        at: e?.time,
        parent: e?.principal.handle,
        account,
        action: e?.event_name,
        child: keyHandle(e?.response_ref?.access_key_h, x),
      });
    case "session_of":
      return { use: c.use, assume: c.assume };
    case "same_actor":
      return { a: c.a, b: c.b, via: c.via };
    case "same_source":
      return { a: c.a, b: c.b };
    case "precedes":
      return { a: c.a, b: c.b, minutes: c.within_minutes };
    case "first_use":
      return need({
        principal: principalRef(c.principal, x.store),
        account,
        dimension: c.dimension,
        days: FIRST_USE_MIN_DAYS,
      });
    case "from_outside":
    case "not_deployer":
      return { tid: c.tid };
    case "escalates":
      return need({ principal: principalRef(c.principal, x.store), account, via: c.via });
    case "followed_by_tamper": {
      const hit = cited[1];
      const family = hit === undefined ? undefined : familyOf(hit.event_source, hit.event_name);
      return need({ minutes: c.within_minutes, anchor: c.anchor, family, tid: hit?.tid });
    }
    case "denied_then_allowed":
      return need({ principal: principalRef(c.principal, x.store), account, family: c.family });
    case "revoked_then_used": {
      const use = cited[1];
      return need({
        principal: principalRef(c.principal, x.store),
        account: use?.account,
        key: keyHandle(use?.principal.access_key_h, x),
      });
    }
    case "workload_child":
      return need({ creator: principalRef(c.creator, x.store), account, workload: c.workload });
    case "fanout":
      return need({ origin: principalRef(c.origin, x.store), account, count: FANOUT_MIN });
    case "replicates":
      return need({ root: principalRef(c.root, x.store), account, depth: REPLICATES_DEPTH });
    case "agent_pace":
      return need({
        actor: principalRef(c.actor, x.store),
        account,
        names: AGENT_PACE.names_min,
        services: AGENT_PACE.services_min,
        minutes: AGENT_PACE.span_min_ms / 60_000,
      });
    case "machine_pace":
      return need({ actor: principalRef(c.actor, x.store), account, calls: MACHINE_PACE.calls_min });
    case "broad_enumeration":
      return need({
        actor: principalRef(c.actor, x.store),
        account,
        services: BROAD_ENUMERATION.services_min,
        names: BROAD_ENUMERATION.names_min,
      });
    case "lockstep":
      return need({
        a: principalRef(c.set[0] as string, x.store),
        b: principalRef(c.set[1] as string, x.store),
        c: principalRef(c.set[2] as string, x.store),
        seconds: LOCKSTEP.within_ms / 1_000,
        times: LOCKSTEP.times_min,
      });
    case "same_tooling":
    case "overlapping_sessions":
    case "same_origin_asn":
      return need({ a: principalRef(c.a, x.store), b: principalRef(c.b, x.store) });
  }
}

function actorIdsOf(events: readonly EventRecord[], x: Ctx): ActorId[] {
  const out = new Set<ActorId>();
  for (const e of events) {
    const p = x.ids[actorKey("principal", e.principal.arn_h)];
    if (p !== undefined) out.add(p);
    const k = e.principal.access_key_h;
    const kid = k === undefined ? undefined : (x.ids[actorKey("access_key", k)] ?? x.ids[actorKey("session", k)]);
    if (kid !== undefined) out.add(kid);
  }
  return [...out].sort(cmp);
}

function timelineOf(statements: readonly CaseStatement[], x: Ctx): CaseEvent[] {
  const out: CaseEvent[] = [];
  for (const s of statements) {
    if (s.status !== "confirmed" || s.cites.length === 0) continue;
    const cited = s.cites.map((c) => event(c.ref, x.store)).filter((e): e is EventRecord => e !== undefined);
    const slots = slotsOf(s, cited, x);
    if (slots === undefined) continue;
    const times = cited.map((e) => Date.parse(e.time));
    const at =
      s.claim.t === "minted"
        ? cited[0]?.time
        : times.length === 0
          ? undefined
          : new Date(Math.max(...times)).toISOString();
    if (at === undefined) continue;
    out.push({
      at,
      sentence: { id: s.claim.t === "minted" ? "claim.minted_by" : statementSentence(s.claim.t), slots },
      cites: [...new Set(s.cites.map((c) => c.ref))],
      actor_ids: actorIdsOf(cited, x),
      proposed_by: s.proposed_by,
    });
  }
  return out
    .sort(
      (a, b) =>
        Date.parse(a.at) - Date.parse(b.at) ||
        Number(a.proposed_by === "t4") - Number(b.proposed_by === "t4") ||
        cmp(JSON.stringify(a.sentence), JSON.stringify(b.sentence)),
    )
    .slice(0, CASE_TIMELINE_MAX);
}

// ---- exposure ----

const SECRET_READS: ReadonlySet<string> = new Set(["GetSecretValue", "BatchGetSecretValue"]);
const PARAMETER_READS: ReadonlySet<string> = new Set(
  EVENT_FAMILIES.ember_probe.filter((n) => n.startsWith("GetParameter")),
);

function stillExposed(actors: readonly Actor[], findings: readonly Finding[], store: EvidenceStore): ExposureItem[] {
  const out = new Map<string, ExposureItem>();
  const lineageTids = new Set(actors.filter((a) => a.entry === "lineage").flatMap((a) => a.evidence));
  for (const a of actors) {
    // A key the lineage minted: whatever its state, a copy may sit outside AWS.
    if (a.entry === "lineage" && a.kind === "access_key" && a.role_in_case === "child") {
      out.set(`k:${a.actor_id}`, {
        kind: "access_key",
        subject: a.value,
        cites: a.evidence.slice(0, 1),
        do: "rotate_outside_aws",
      });
    }
  }
  const burstCites = new Set<Tid>();
  for (const f of findings) {
    if (f.rule_id !== "V-018" || f.facts.code !== "SECRET_BURST") continue;
    for (const c of f.evidence) if (c.ref.startsWith("t/")) burstCites.add(c.ref as Tid);
  }
  for (const tid of burstCites) lineageTids.add(tid);
  const burstOnly = burstCites.size > 0 && findings.every((f) => f.rule_id === "V-018");
  // Other sessions under the same role can be routine refreshes. Expand a burst-only case by its cited credentials.
  const burstKeys = new Set([...burstCites].flatMap((t) => event(t, store)?.principal.access_key_h ?? []));
  for (const t of [...lineageTids].sort(cmp)) {
    const e = event(t, store);
    if (e === undefined || !judgedCall(store, e) || e.error_code !== undefined) continue;
    if (
      burstOnly &&
      !burstCites.has(t) &&
      (e.principal.access_key_h === undefined || !burstKeys.has(e.principal.access_key_h))
    )
      continue;
    const kind =
      e.event_source === "secretsmanager.amazonaws.com" && SECRET_READS.has(e.event_name)
        ? "secret"
        : e.event_source === "ssm.amazonaws.com" && PARAMETER_READS.has(e.event_name)
          ? "parameter"
          : undefined;
    if (kind === undefined) continue;
    for (const r of e.resources) {
      const prev = out.get(`r:${r.arn_h}`);
      out.set(`r:${r.arn_h}`, {
        kind,
        subject: r.handle,
        cites: prev === undefined ? [e.tid] : [...prev.cites, e.tid].slice(0, 8),
        do: "rotate_outside_aws",
      });
    }
  }
  return [...out.values()];
}

// ---- the case ----

/**
 * The seed finding a case is named after: the most severe, then the first seen, then the lowest id, so the headline does
 * not move with the order the findings arrive in.
 */
export function headFinding(findings: readonly Finding[]): Finding | undefined {
  return [...findings].sort(
    (a, b) =>
      sevRank(b.severity.assigned) - sevRank(a.severity.assigned) ||
      Date.parse(a.first_seen) - Date.parse(b.first_seen) ||
      cmp(a.finding_id, b.finding_id),
  )[0];
}

/**
 * The headline: a code pattern's own words when one names the case; else what the seed finding says happened and who
 * did it. Its only possible subject is the origin principal, an actor this run built from records in its own store.
 * A finding's resource handle is never a subject: a finding carried on the board keeps the display handle of the run
 * that made it, which the run drawing the case may not hold, or may hold for another resource.
 */
export function headlineOf(
  pattern: ReturnType<typeof classify>["pattern"],
  origin: Actor | undefined,
  findings: readonly Finding[],
  account: string,
): SentenceRef {
  const head = headFinding(findings);
  const title = head !== undefined && titleFits(head.title) ? head.title : undefined;
  if (origin !== undefined) {
    if (pattern === "unclassified" && title !== undefined) {
      return { id: "headline.finding", slots: { title, subject: origin.value, account } };
    }
    return { id: headlineFor(pattern), slots: { subject: origin.value, account } };
  }
  if (pattern === "unclassified" && title !== undefined)
    return { id: "headline.finding_only", slots: { title, account } };
  return { id: "headline.no_subject", slots: { case: pattern, account } };
}

/** The case's account: the origin's call's, else the account of the finding the case is named after. */
export function caseAccount(originAccount: string | undefined, findings: readonly Finding[]): string {
  return originAccount ?? headFinding(findings)?.account ?? "";
}

export function seedIdentityInput(seed: CaseSeed, store: EvidenceStore): SeedIdentityInput {
  const findings = seed.seed_findings.map((id) => store.findings.get(id)).filter((f) => f !== undefined);
  const fingerprints = [...new Set(findings.map((f) => f.fingerprint))].sort(cmp);
  const inventoryOnly = findings.every((f) => f.evidence.every((c) => c.ref.startsWith("e/")));
  const observations = findings.map((f) => {
    if (!inventoryOnly || f.first_seen !== f.last_seen) return f.first_seen;
    const times = f.evidence.flatMap((citation) => {
      const record = store.evidence.get(citation.ref as Eid);
      return record?.ahash === citation.ahash_at_eval ? [record.observed_at] : [];
    });
    return times.sort((a, b) => Date.parse(a) - Date.parse(b))[0] ?? f.first_seen;
  });
  const opened = observations.sort((a, b) => Date.parse(a) - Date.parse(b))[0] ?? seed.last_seed_at;
  return { seed, fingerprints, opened };
}

/** Builds every case of one run, their identities decided together (caseIdentities). The run's entry point. */
export function buildCases(inputs: readonly CaseInput[], store: EvidenceStore): Case[] {
  const prior = inputs[0]?.prior ?? [];
  const ids = caseIdentities(
    inputs.map((i) => seedIdentityInput(i.seed, store)),
    prior,
  );
  return inputs.map((i) => buildCase({ ...i, prior, identity: ids[i.seed.case_id] }, store));
}

/** The case's origin event: the earliest of the seed's records (the one actorsOf and the swarm detector start from). */
export function originOf(seed: Pick<CaseSeed, "seed_refs">, store: EvidenceStore): Tid | undefined {
  return seed.seed_refs
    .filter((r): r is Tid => r.startsWith("t/"))
    .map((t) => store.events.get(t))
    .filter((e) => e !== undefined)
    .sort((a, b) => Date.parse(a.time) - Date.parse(b.time) || cmp(a.tid, b.tid))[0]?.tid;
}

/** Builds the shared Case record for one seed. Pure, total and independent of statement order. */
export function buildCase(input: CaseInput, store: EvidenceStore): Case {
  const { seed } = input;
  // Code's own swarm statements, every build, with agents off: from the origin (the earliest seed event, as actorsOf
  // takes it) over the actors the given statements make, then the actors again with them.
  const origin0 = originOf(seed, store);
  const given = actorsOf(seed, input.statements, store).actors;
  const keyed = new Map<string, CaseStatement>();
  for (const s of [...input.statements, ...swarmStatements(origin0, given, store)]) {
    const k = `${s.proposed_by}:${JSON.stringify(s.claim)}`;
    if (!keyed.has(k)) keyed.set(k, s);
  }
  const statements = [...keyed.values()].sort((a, b) => cmp(JSON.stringify(a), JSON.stringify(b)));
  const findings = seed.seed_findings.map((id) => store.findings.get(id)).filter((f) => f !== undefined);
  const { fingerprints, opened: firstSeen } = seedIdentityInput(seed, store);
  const identity = input.identity ?? caseIdentity(seed, fingerprints, firstSeen, input.prior);

  const { actors, ids } = actorsOf(seed, statements, store);
  const handles: Record<string, Handle> = {};
  for (const a of actors) {
    for (const [k, id] of Object.entries(ids)) if (id === a.actor_id) handles[k] = a.value;
  }
  const x: Ctx = { store, ids, handles };
  const timeline = timelineOf(statements, x);

  const origin =
    actors.find((a) => a.kind === "principal" && a.role_in_case === "origin") ??
    actors.find((a) => a.kind === "principal" && a.entry === "lineage");
  const originEvent = origin === undefined ? undefined : event(origin.evidence[0] ?? "", store);
  const account = caseAccount(originEvent?.account, findings);
  const { pattern } = classify(statements);

  const now = Date.parse(store.aws_now);
  const lineage = actors.filter((a) => a.entry === "lineage");
  const seen = lineage.some((a) => now - Date.parse(a.last_seen) <= LIVE_TICKS * input.coverage.tick_ms);
  const phase: CasePhase = input.coverage.source_dark
    ? "blind"
    : seen
      ? "live"
      : input.coverage.verified
        ? "quiet"
        : "blind";

  const lineageIds = new Set(lineage.map((a) => a.actor_id));
  const holds = input.holds
    .filter((h) => lineageIds.has(h.actor_id))
    .map((h) => h.expires_at)
    .sort((a, b) => Date.parse(a) - Date.parse(b));
  const times = [seed.last_seed_at, ...timeline.map((t) => t.at)].sort((a, b) => Date.parse(a) - Date.parse(b));

  return {
    case_id: identity.case_id,
    ...(seed.trigger === "hunt" ? { origin: "model-found" as const } : {}),
    merged_from: identity.merged_from,
    seed_fingerprints: fingerprints,
    opened_at: identity.opened_at,
    updated_at: times[times.length - 1] ?? seed.last_seed_at,
    status: input.decided.status,
    phase,
    severity: input.decided.severity,
    severity_because: input.decided.severity_because,
    headline: headlineOf(pattern, origin, findings, account),
    narrative: [],
    timeline,
    actors,
    swarm: swarmOf(
      { origin: origin0, actors, statements, protected_h: input.protected_h ?? [], tick_ms: input.coverage.tick_ms },
      store,
    ),
    blast_radius: null,
    confidence: input.decided.confidence,
    activity: null,
    could_not_check: [],
    still_exposed: stillExposed(actors, findings, store),
    holds_expire_at: holds[0] ?? null,
    findings: [...seed.seed_findings],
    proposed: null,
    plan_request: null,
    agent: { investigated: false, turns: 0, dropped: {}, models: [] },
  };
}
