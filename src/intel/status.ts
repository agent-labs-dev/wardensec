import { isExpectedEmberTouch } from "../embers/controls.js";
import { CASE_STATUS_BASES } from "../model/case-index.js";
import { type EventRecord, familyOf, signedDeployer } from "../model/event.js";
import type { Finding } from "../model/finding.js";
import type { FindingId, IsoDateTime, Tid } from "../model/primitives.js";
import type { ActorEntry, ActorId, ActorKind } from "./actor.js";
import type { CaseStatement, CaseStatus } from "./casefile.js";
import { ALERT_CUT_CHECKS, beforeWatch, SELF_CHECKS } from "./cases.js";
import { cutDirection } from "./check/cut.js";
import type { CheckResult, CodeClaim } from "./claims.js";
import { type EvidenceStore, judgedCall } from "./store.js";

// Case status in code. Pure, total and independent of input order.

export const ATTACK_SIGNALS = ["tamper", "alert_cut", "ember_touched"] as const;
export type AttackSignal = (typeof ATTACK_SIGNALS)[number];

// The qualifiers of the anchor rule. `reaches_jewel` and `from_outside` qualify only together.
export const ANCHOR_QUALIFIERS = [
  "ember_touched",
  "minted",
  "escalates",
  "followed_by_tamper",
  "revoked_then_used",
  "replicates",
  "swarm",
] as const;
export type AnchorQualifier = (typeof ANCHOR_QUALIFIERS)[number];

// What a confirmed statement contributes. `statement` is any other confirmed statement: it keeps a case open.
export const STATUS_FACT_KINDS = [
  "seen_active",
  ...ANCHOR_QUALIFIERS,
  "reaches_jewel",
  "from_outside",
  "statement",
] as const;
export type StatusFactKind = (typeof STATUS_FACT_KINDS)[number];

export const QUIET_CLOSE_MS = 7 * 24 * 3_600_000;

/** A code finding that is an attack signal on its own unless every record it cites is proven `iac`. */
export interface StatusSignal {
  readonly at: IsoDateTime;
  readonly kind: AttackSignal;
  readonly iac: boolean;
  readonly finding_id?: FindingId;
  readonly events?: readonly { readonly at: IsoDateTime; readonly event: Tid }[];
}

export interface StatusFact {
  readonly at: IsoDateTime;
  readonly kind: StatusFactKind;
  readonly event?: Tid;
  /** For seen_active: the lineage actor seen, when known. A sighting with no actor counts against every hold. */
  readonly actor_id?: ActorId;
}

export interface StatusActor {
  readonly actor_id: ActorId;
  readonly kind: ActorKind;
  readonly entry: ActorEntry;
  readonly first_seen: IsoDateTime;
}

/** A Defend hold as the ledger read it back: placed, confirmed live at `confirmed_at`, ends at `expires_at`. */
export interface StatusHold {
  readonly actor_id: ActorId;
  readonly placed_at: IsoDateTime;
  readonly confirmed_at: IsoDateTime;
  readonly expires_at: IsoDateTime;
}

export interface WorkloadDisposition {
  readonly actor_id: ActorId;
  readonly at: IsoDateTime;
  readonly state: "isolated" | "listed";
}

/** An applied case.close or case.downgrade: it covers records up to `through` and took effect at `effective_at`. */
export interface CaseDecisionIn {
  readonly kind: "close" | "downgrade";
  readonly through: IsoDateTime;
  readonly effective_at: IsoDateTime;
  readonly case_sha256?: string;
}

/** A span over which every source covering the case's actors was read without a gap. */
export interface CoverageSpan {
  readonly from: IsoDateTime;
  readonly to: IsoDateTime;
}

export interface StatusInput {
  readonly now: IsoDateTime;
  readonly tick_ms: number;
  readonly seeds: readonly IsoDateTime[];
  readonly signals: readonly StatusSignal[];
  readonly facts: readonly StatusFact[];
  readonly actors: readonly StatusActor[];
  readonly holds: readonly StatusHold[];
  readonly workloads: readonly WorkloadDisposition[];
  readonly decisions: readonly CaseDecisionIn[];
  readonly coverage: readonly CoverageSpan[];
  /**
   * The case was seeded only by customer or ungraduated pack findings (cases.ts customOnly). Such a case may be
   * Suspected, or closed, but never Under attack on their strength: a vendor code finding that joins it makes it an
   * ordinary case.
   */
  readonly custom_only?: boolean;
  /**
   * An attack an earlier run decided, carried at its last record: the run cannot decide it again from what it reads (its
   * calls have left the read window, or the read came back short), and reads no reason to lower it (its signal resolved
   * away, or history). It stands as one attack record at that instant: a signed close or downgrade through it, or a
   * confirmed hold after it, ends it; time alone never does.
   */
  readonly carried_attack?: IsoDateTime;
}

export const STATUS_BASES = CASE_STATUS_BASES;
export type StatusBasis = (typeof STATUS_BASES)[number];

export interface StatusResult {
  readonly status: CaseStatus;
  readonly basis: StatusBasis;
  /** What the case is when no hold or close stands: contained is always over active_attack. */
  readonly open_status: "active_attack" | "suspected";
  /** The latest record that kept the case open (seed, signal or fact), or null with none: "quiet since". */
  readonly quiet_since: IsoDateTime | null;
}

/** Higher is louder. Removing records never lowers it; adding statements never lowers it. */
export const STATUS_RANK: Readonly<Record<CaseStatus, number>> = Object.freeze({
  closed: 0,
  suspected: 1,
  contained: 2,
  active_attack: 3,
});

const NEED_HOLD: ReadonlySet<ActorKind> = new Set<ActorKind>(["principal", "session", "access_key"]);
const QUALIFIERS: ReadonlySet<StatusFactKind> = new Set<StatusFactKind>(ANCHOR_QUALIFIERS);

const ms = (s: string): number => Date.parse(s);
const latest = (xs: readonly number[]): number => (xs.length === 0 ? Number.NEGATIVE_INFINITY : Math.max(...xs));

// Whether the attack bar is met by records of which at least one is after `after`: a signal, an anchor, or else the
// attack an earlier run decided, carried at its last record.
function attackBy(
  signals: readonly StatusSignal[],
  facts: readonly StatusFact[],
  after: number,
  carried: number = Number.NEGATIVE_INFINITY,
): StatusBasis | null {
  if (signals.some((s) => !s.iac && ms(s.at) > after)) return "signal";
  const times = (k: (f: StatusFact) => boolean) => facts.filter(k).map((f) => ms(f.at));
  const seen = times((f) => f.kind === "seen_active");
  const quals = times((f) => QUALIFIERS.has(f.kind));
  const reach = times((f) => f.kind === "reaches_jewel");
  const outside = times((f) => f.kind === "from_outside");
  if (reach.length > 0 && outside.length > 0) quals.push(Math.max(latest(reach), latest(outside)));
  if (seen.length > 0 && quals.length > 0 && (latest(seen) > after || latest(quals) > after)) return "anchor";
  return carried > after ? "carried" : null;
}

function contained(
  input: StatusInput,
  now: number,
  actors: readonly StatusActor[],
  facts: readonly StatusFact[],
  signals: readonly StatusSignal[],
  holds: readonly StatusHold[],
  workloads: readonly WorkloadDisposition[],
  carried: number,
): boolean {
  const lineage = actors.filter((a) => a.entry === "lineage");
  const held = lineage.filter((a) => NEED_HOLD.has(a.kind));
  if (held.length === 0) return false;
  const placed: number[] = [];
  for (const a of held) {
    const live = holds
      .filter(
        (h) =>
          h.actor_id === a.actor_id &&
          ms(h.placed_at) <= ms(h.confirmed_at) &&
          ms(h.expires_at) > now &&
          ms(h.confirmed_at) >= now - input.tick_ms,
      )
      .map((h) => ms(h.placed_at));
    if (live.length === 0) return false;
    // From the earliest placement among its live holds: a sighting after any of them undoes containment.
    const since = Math.min(...live);
    if (facts.some((f) => f.kind === "seen_active" && f.actor_id === a.actor_id && ms(f.at) > since)) return false;
    placed.push(since);
  }
  for (const w of lineage.filter((a) => a.kind === "workload")) {
    if (!workloads.some((d) => d.actor_id === w.actor_id)) return false;
  }
  const start = Math.min(...placed);
  if (facts.some((f) => f.kind === "seen_active" && f.actor_id === undefined && ms(f.at) > start)) return false;
  if (facts.some((f) => f.kind === "minted" && ms(f.at) > start)) return false;
  return carried <= start && !signals.some((s) => !s.iac && ms(s.at) > start);
}

// Whether coverage was read without a gap over [from, to]: the spans, merged where they touch, hold one that does.
function covered(spans: readonly CoverageSpan[], from: number, to: number): boolean {
  const sorted = spans.map((s) => [ms(s.from), ms(s.to)] as const).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  let cur: [number, number] | null = null;
  for (const [a, b] of sorted) {
    if (b < a) continue;
    if (cur !== null && a <= cur[1]) cur[1] = Math.max(cur[1], b);
    else cur = [a, b];
    if (cur[0] <= from && cur[1] >= to) return true;
  }
  return false;
}

export function caseDecisionAt(decisions: readonly CaseDecisionIn[], now: IsoDateTime): CaseDecisionIn | undefined {
  // The decision in force: the latest to take effect; on a tie the downgrade, the louder of the two.
  return decisions
    .filter((d) => ms(d.effective_at) <= ms(now) && ms(d.through) <= ms(d.effective_at))
    .sort(
      (a, b) =>
        ms(a.effective_at) - ms(b.effective_at) ||
        Number(a.kind === "downgrade") - Number(b.kind === "downgrade") ||
        ms(a.through) - ms(b.through),
    )
    .at(-1);
}

/** The case's status at `input.now`, from its records up to then. Pure, total, order-independent. */
export function caseStatus(input: StatusInput): StatusResult {
  const now = ms(input.now);
  const upTo = (s: string): boolean => ms(s) <= now;
  const seeds = input.seeds.filter(upTo);
  const signals = input.signals.filter((s) => upTo(s.at));
  const facts = input.facts.filter((f) => upTo(f.at));
  const actors = input.actors.filter((a) => upTo(a.first_seen));
  const holds = input.holds.filter((h) => upTo(h.confirmed_at));
  const workloads = input.workloads.filter((w) => upTo(w.at));
  const coverage = input.coverage
    .filter((c) => upTo(c.from))
    .map((c) => ({ from: c.from, to: upTo(c.to) ? c.to : input.now }));
  const decision = caseDecisionAt(input.decisions, input.now);

  const carried =
    input.carried_attack !== undefined && upTo(input.carried_attack)
      ? ms(input.carried_attack)
      : Number.NEGATIVE_INFINITY;
  const last = latest([
    ...seeds.map(ms),
    ...signals.map((s) => ms(s.at)),
    ...facts.map((f) => ms(f.at)),
    ...(Number.isFinite(carried) ? [carried] : []),
  ]);
  const quiet_since = Number.isFinite(last) ? new Date(last).toISOString() : null;
  const after = decision === undefined ? Number.NEGATIVE_INFINITY : ms(decision.through);
  const attack = input.custom_only === true ? null : attackBy(signals, facts, after, carried);

  if (attack !== null) {
    if (contained(input, now, actors, facts, signals, holds, workloads, carried)) {
      return { status: "contained", basis: "contained", open_status: "active_attack", quiet_since };
    }
    return { status: "active_attack", basis: attack, open_status: "active_attack", quiet_since };
  }
  if (decision?.kind === "close" && !(last > after)) {
    const before =
      input.custom_only === true || attackBy(signals, facts, Number.NEGATIVE_INFINITY, carried) === null
        ? "suspected"
        : "active_attack";
    return { status: "closed", basis: "signed_close", open_status: before, quiet_since };
  }
  const reach = facts.some((f) => f.kind === "reaches_jewel");
  if (!reach && Number.isFinite(last) && now - last >= QUIET_CLOSE_MS && covered(coverage, last, now)) {
    return { status: "closed", basis: "quiet_close", open_status: "suspected", quiet_since };
  }
  const basis: StatusBasis = decision?.kind === "downgrade" ? "signed_downgrade" : "suspected";
  return { status: "suspected", basis, open_status: "suspected", quiet_since };
}

/** One case's applied case.close and case.downgrade records (the fold's `case_records.decisions`) as caseStatus reads
 *  them. */
export function caseDecisionsOf(
  applied: readonly {
    readonly kind: "close" | "downgrade";
    readonly case_id: string;
    readonly through: string;
    readonly effective_at_ms: number;
    readonly case_sha256?: string;
  }[],
  caseId: string,
  includeCaseHash = false,
): CaseDecisionIn[] {
  return applied
    .filter((d) => d.case_id === caseId && Number.isFinite(d.effective_at_ms))
    .map((d) => ({
      kind: d.kind,
      through: d.through,
      effective_at: new Date(d.effective_at_ms).toISOString(),
      ...(includeCaseHash && d.case_sha256 !== undefined ? { case_sha256: d.case_sha256 } : {}),
    }));
}

// ---- from the case's code records ----

// The targets V-002 resolves a tamper call against; anything else ("unresolved") names nothing it could check.
const RESOLVED_TARGETS: ReadonlySet<string> = new Set([
  "trail",
  "trail_cmk",
  "trail_bucket",
  "eks_cluster",
  "detector",
]);

// The rules whose rows can be an attack signal: a V-045 row, any V-002 row (a posture row or an unresolved target was one
// before they were ruled none), and V-024's alert cuts.
export function couldSignal(f: Finding): boolean {
  if (f.rule_id === "V-045") return !isExpectedEmberTouch(f.facts.ember_label);
  if (f.rule_id === "V-002") return true;
  const check = f.facts.check ?? f.facts.code;
  return f.rule_id === "V-024" && typeof check === "string" && (ALERT_CUT_CHECKS.has(check) || SELF_CHECKS.has(check));
}

/**
 * The attack signal a code finding is, if any (V-045 ember, V-002 tamper, V-024 alert-cut). A V-002 row is one only when
 * it rests on a call against a target it resolved: a posture row (no call) or a call whose target it could not resolve
 * is shown and signals nothing.
 */
export function signalKindOf(f: Pick<Finding, "rule_id" | "facts" | "mode">): AttackSignal | undefined {
  if (f.mode === "meta") return undefined;
  const c = f.facts.check ?? f.facts.code;
  const check = typeof c === "string" ? c : undefined;
  if (f.rule_id === "V-045" && !isExpectedEmberTouch(f.facts.ember_label)) return "ember_touched";
  if (f.rule_id === "V-002") {
    const target = f.facts.target;
    return f.facts.keyed_by === "event" && typeof target === "string" && RESOLVED_TARGETS.has(target)
      ? "tamper"
      : undefined;
  }
  if (f.rule_id === "V-024" && check !== undefined && (ALERT_CUT_CHECKS.has(check) || SELF_CHECKS.has(check))) {
    return "alert_cut";
  }
  return undefined;
}

// Whether a finding cites every call it groups: its own count of calls (`calls`, or `events` where the rule counts
// them so) is its citations'.
function citesWhole(f: Finding): boolean {
  const n = f.facts.calls ?? f.facts.events;
  return typeof n !== "number" || n === f.evidence.filter((c) => c.ref.startsWith("t/")).length;
}

function citedEvents(refs: readonly string[], store: EvidenceStore): EventRecord[] {
  return refs
    .filter((r) => r.startsWith("t/"))
    .map((r) => store.events.get(r as Tid))
    .filter((e): e is EventRecord => e !== undefined);
}

/**
 * The case findings that are attack signals, in whatever state they are on the board, each dated at the latest of its
 * first_seen and the judged calls it cites. History (beforeWatch) is no signal, and neither is a finding whose held
 * calls are all history or the install's own deployment: only a judged act signals.
 */
export function signalsOf(findings: readonly Finding[], store: EvidenceStore): StatusSignal[] {
  const out: StatusSignal[] = [];
  for (const f of findings) {
    const kind = signalKindOf(f);
    if (kind === undefined || beforeWatch(f)) continue;
    const held = citedEvents(
      f.evidence.map((c) => c.ref),
      store,
    );
    const events = held.filter((e) => judgedCall(store, e));
    const directions = events.map((e) => cutDirection(e, store));
    // When the finding cites every call it groups, those calls decide; a finding whose citations are capped was judged
    // by its rule over all of them (beforeWatch above).
    if (held.length > 0 && events.length === 0 && citesWhole(f)) continue;
    // A tamper or alert-cut row whose every call widened what alerts or records (check/cut.ts) is no attack: an
    // administrator setting a filter to only label findings, or deactivating a trusted IP list, cuts nothing. Only a row
    // that cites every call it groups is judged so: past the cap, the cut may be among the calls it does not cite. An
    // ember touched is an attack whichever way the call went.
    if (
      kind !== "ember_touched" &&
      citesWhole(f) &&
      events.length > 0 &&
      directions.every((direction) => direction === "not_cut")
    ) {
      continue;
    }
    const hard = kind === "ember_touched" || directions.includes("cut");
    const iac =
      !hard && events.length > 0 && events.every((e) => e.deployer_via === "iac" && signedDeployer(e) === "matched");
    // A finding keeps its first_seen while it persists or returns under the same fingerprint, so a repeat tamper is
    // dated by the newest event it cites: a close or a hold signed between the two never hides the second one.
    const at = Math.max(ms(f.first_seen), ...events.map((e) => ms(e.time)));
    const alarmPath = SELF_CHECKS.has(String(f.facts.check ?? f.facts.code));
    const qualifying = events
      .filter((e, i) => {
        if (kind === "ember_touched") return true;
        const direction = directions[i];
        const directed = direction !== undefined && direction !== "not_cut";
        // A grouped finding can cite the caller that led to the cut. That context is not the cut itself.
        const ownAlarm = alarmPath && familyOf(e.event_source, e.event_name) === "alarm_path";
        return (
          direction === "cut" ||
          ((directed || ownAlarm) && !(e.deployer_via === "iac" && signedDeployer(e) === "matched"))
        );
      })
      .map((e) => ({ at: e.time, event: e.tid }));
    out.push({
      at: new Date(at).toISOString() as IsoDateTime,
      kind,
      iac,
      finding_id: f.finding_id,
      events: qualifying,
    });
  }
  return out;
}

const FACT_OF: Readonly<Partial<Record<string, StatusFactKind>>> = {
  minted: "minted",
  escalates: "escalates",
  followed_by_tamper: "followed_by_tamper",
  revoked_then_used: "revoked_then_used",
  from_outside: "from_outside",
  seen_active: "seen_active",
  // code's swarm statements anchor a case with agents off.
  replicates: "replicates",
};

// A code statement with how its check settled.
export interface CodeStatement {
  readonly claim: CodeClaim;
  readonly status: CheckResult["status"];
  readonly cites: CheckResult["cites"];
}

/**
 * The facts of the case's confirmed statements, each at the latest judged event it cites (the run's AWS clock when it
 * cites none, never earlier).
 */
export function factsOf(
  statements: readonly CaseStatement[],
  code: readonly CodeStatement[],
  store: EvidenceStore,
): StatusFact[] {
  const out: StatusFact[] = [];
  const add = (t: string, refs: readonly string[]): void => {
    const kind = FACT_OF[t] ?? "statement";
    // A statement that rests only on history or the install's own deployment is no fact of the case; an anchor's
    // qualifier (a mint, an escalation, a tamper after it) is one only when every call it cites is judged, so a key minted
    // before the install watched and used after it links nothing.
    const held = citedEvents(refs, store);
    const judged = held.filter((e) => judgedCall(store, e));
    if (held.length > 0 && judged.length === 0) return;
    if (QUALIFIERS.has(kind) && judged.length < held.length) return;
    const last = judged.sort((a, b) => ms(b.time) - ms(a.time) || a.tid.localeCompare(b.tid))[0];
    const at = last === undefined ? store.aws_now : new Date(ms(last.time)).toISOString();
    out.push({ at, kind, ...(last === undefined ? {} : { event: last.tid }) });
  };
  for (const s of statements)
    if (s.status === "confirmed")
      add(
        s.claim.t,
        s.cites.map((c) => c.ref),
      );
  for (const s of code) {
    if (s.status === "confirmed" && s.claim.t === "seen_active")
      add(
        s.claim.t,
        s.cites.map((c) => c.ref),
      );
  }
  return out;
}
