import type { EventRecord } from "../model/event.js";
import type { EvidenceCitation } from "../model/finding.js";
import type { AccountId, FindingId, Handle, Sha256Hex, Tid } from "../model/primitives.js";
import type { SelfSignal } from "../rules/types.js";
import type { CaseStatement } from "./casefile.js";
import { type CaseId, type CaseSeed, type CaseTrigger, casesSkippedSignal } from "./cases.js";
import { QUIET_MIN_MS } from "./check/quiet_interval.js";
import { eventsByKey } from "./check/seen_active.js";
import {
  type CheckOutcome,
  type CheckReason,
  type Claim,
  type ClaimStatus,
  type CodeClaim,
  checkClaim,
  checkCodeClaim,
  type FIRST_USE_DIMENSIONS,
  PRECEDES_MAX_MINUTES,
} from "./claims.js";
import { budgetRefusal, estimateCost } from "./fq/cost.js";
import { evaluate, type FqRow } from "./fq/eval.js";
import type { BaselineDimension, FqRefusalCode, Query } from "./fq/types.js";
import { isRefusal, validateQuery } from "./fq/validate.js";
import type { EvidenceStore } from "./store.js";

// Phase A of the `investigate` step: code playbooks, pure, every case, both profiles, the model off. Phase A has its
// own reserved budget, never shared with phase B: 4,000,000 row visits and 180 s per run, at most 40 queries and 600
// rows per case, 5,000 checks per run, 64 claims per type per case.

export const PHASE_A_LIMITS = Object.freeze({
  row_visits: 4_000_000,
  wall_ms: 180_000,
  queries_per_case: 40,
  rows_per_case: 600,
  checks_per_run: 5_000,
  claims_per_type: 64,
});
export type PhaseALimits = { -readonly [K in keyof typeof PHASE_A_LIMITS]: number };

// The steps of a playbook, in the credential playbook's order.
export const PLAYBOOK_STEPS = ["entity", "lineage", "events", "baseline", "reach", "findings", "coverage"] as const;
export type PlaybookStep = (typeof PLAYBOOK_STEPS)[number];

// One playbook per trigger kind.
const CREDENTIAL: readonly PlaybookStep[] = PLAYBOOK_STEPS;
export const PLAYBOOKS: Readonly<Record<CaseTrigger, readonly PlaybookStep[]>> = Object.freeze({
  new_finding: CREDENTIAL,
  anomaly: CREDENTIAL,
  guardduty: CREDENTIAL,
  ember: ["entity", "lineage", "events", "reach", "findings", "coverage"],
  tamper: ["entity", "lineage", "events", "baseline", "findings", "coverage"],
  bait: ["entity", "lineage", "events", "baseline", "findings", "coverage"],
  path: ["entity", "baseline", "reach", "findings", "coverage"],
  // a HUNT lead is checked again by code as a credential case would be.
  hunt: CREDENTIAL,
  // a lane hit is checked by code as a credential case would be, inside the lane's cycle.
  lane: CREDENTIAL,
});

// The baseline dimensions this install keeps that answer the playbook's "network, service, region"; hour and privilege
// have no counter until V-043's (to), so they are not asked.
const BASELINE_ASKED: readonly BaselineDimension[] = ["principal_net", "principal_event", "principal_regions"];
// The first-use dimensions a checker can decide today (check/first_use.ts): the others are always undecidable.
const FIRST_USE_ASKED: readonly (typeof FIRST_USE_DIMENSIONS)[number][] = ["network", "region"];
// The most seed actors and lineage children a playbook asks about by name; the per-case query cap bounds the rest.
const ACTORS_MAX = 4;
const CHILDREN_MAX = 4;
const SESSION_NAMES: ReadonlySet<string> = new Set([
  "AssumeRole",
  "AssumeRoleWithSAML",
  "AssumeRoleWithWebIdentity",
  "GetFederationToken",
  "GetSessionToken",
]);

export type PhaseAStop = "rows" | "wall" | "checks";
export type CaseStop = PhaseAStop | "case_queries" | "case_rows";

export interface PlaybookQuery {
  readonly qid: string;
  readonly by: "playbook";
  readonly step: PlaybookStep;
  readonly ast: Query;
  readonly ast_sha256: Sha256Hex | null;
  readonly outcome: "ok" | FqRefusalCode;
  readonly cost_estimate: number;
  readonly row_visits: number;
  readonly result_sha256?: Sha256Hex;
  readonly total?: number;
  readonly truncated?: boolean;
}

export interface PlaybookClaim {
  readonly cid: string;
  readonly by: "playbook";
  readonly claim: Claim | CodeClaim;
  readonly status: ClaimStatus;
  readonly reason?: CheckReason;
  readonly cites: readonly EvidenceCitation[];
}

export interface CaseInvestigation {
  readonly case_id: CaseId;
  readonly trigger: CaseTrigger;
  readonly seed_findings: readonly FindingId[];
  readonly queries: readonly PlaybookQuery[];
  readonly claims: readonly PlaybookClaim[];
  // The confirmed event and behaviour claims, as the case's code statements (proposed_by "code").
  readonly statements: readonly CaseStatement[];
  readonly closure_size: number;
  readonly row_visits: number;
  readonly rows: number;
  // Why the case stopped short of its playbook, or null when it ran whole.
  readonly stopped: CaseStop | null;
}

export interface PhaseAResult {
  // The store every query and check read (3.14 transcript header).
  readonly store_sha256: Sha256Hex;
  readonly cases_considered: number;
  readonly cases_investigated: number;
  // Ranked: the cases past the 200 bound, then any left when the budget ended.
  readonly cases_skipped: readonly CaseId[];
  readonly row_visits: number;
  readonly checks: number;
  readonly wall_ms: number;
  readonly stopped: PhaseAStop | null;
  readonly defects: number;
  readonly cases: readonly CaseInvestigation[];
}

// What phase A has spent of its run budget before a case; a case returns it with its own spending added.
export interface PhaseASpent {
  readonly rows: number;
  readonly checks: number;
}

// One case's investigation, what the run has spent after it, why the run's budget ended in it (if it did), and how many
// checker confirmations the engine's citation check refused.
export interface CaseOutcome {
  readonly investigation: CaseInvestigation;
  readonly spent: PhaseASpent;
  readonly stopped: "rows" | "checks" | null;
  readonly defects: number;
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

class Budget {
  stopped: "rows" | "checks" | null = null;
  constructor(
    readonly limits: PhaseALimits,
    public rows: number,
    public checks: number,
  ) {}
}

class CaseRun {
  readonly closure: Set<string>;
  readonly queries: PlaybookQuery[] = [];
  readonly asked: Sha256Hex[] = [];
  readonly found: Tid[] = [];
  rows = 0;
  visits = 0;
  stopped: CaseStop | null = null;
  constructor(
    readonly seed: CaseSeed,
    readonly store: EvidenceStore,
    readonly budget: Budget,
  ) {
    this.closure = new Set<string>([...seed.seed_handles, ...seed.seed_refs]);
  }

  // Grows the closure by the refs a row holds: its record's id, and the handles that record names.
  private grow(row: FqRow): void {
    if (row.kind === "event") {
      const e = this.store.events.get(row.tid);
      this.closure.add(row.tid);
      if (e === undefined) return;
      this.found.push(row.tid);
      this.closure.add(e.principal.handle);
      for (const r of e.resources) this.closure.add(r.handle);
    } else if (row.kind === "evidence") {
      this.closure.add(row.eid);
      const r = this.store.evidence.get(row.eid);
      if (r !== undefined) this.closure.add(r.resource.handle);
    }
  }

  ask(step: PlaybookStep, ast: Query): void {
    const l = this.budget.limits;
    if (this.stopped !== null) return;
    if (this.queries.length >= l.queries_per_case) {
      this.stopped = "case_queries";
      return;
    }
    if (this.rows >= l.rows_per_case) {
      this.stopped = "case_rows";
      return;
    }
    const qid = `q${this.queries.length + 1}`;
    const v = validateQuery(ast, { closure: [...this.closure], asked: this.asked }, this.store);
    if (isRefusal(v)) {
      this.queries.push({
        qid,
        by: "playbook",
        step,
        ast,
        ast_sha256: null,
        outcome: v.code,
        cost_estimate: 0,
        row_visits: 0,
      });
      return;
    }
    const cost = estimateCost(v.query, this.store);
    const over = budgetRefusal(cost, l.row_visits - this.budget.rows);
    if (over !== null) {
      this.queries.push({
        qid,
        by: "playbook",
        step,
        ast,
        ast_sha256: v.ast_sha256,
        outcome: over.code,
        cost_estimate: cost,
        row_visits: 0,
      });
      this.budget.stopped = "rows";
      this.stopped = "rows";
      return;
    }
    this.asked.push(v.ast_sha256);
    const r = evaluate(v, this.store);
    this.budget.rows += r.visits;
    this.visits += r.visits;
    this.rows += r.rows.length;
    for (const row of r.rows) this.grow(row);
    this.queries.push({
      qid,
      by: "playbook",
      step,
      ast,
      ast_sha256: v.ast_sha256,
      outcome: "ok",
      cost_estimate: cost,
      row_visits: r.visits,
      result_sha256: r.result_sha256,
      total: r.total,
      truncated: r.truncated,
    });
  }
}

const isUser = (h: string): boolean => h.startsWith("user-");
const isCredHandle = (h: string): boolean => h.startsWith("cred-") || h.startsWith("sess-");
const isResHandle = (h: string): boolean => h.startsWith("res-");

// The seed events the store holds, in store order (time, then tid).
function seedEvents(seed: CaseSeed, store: EvidenceStore): EventRecord[] {
  return seed.seed_refs
    .filter((r): r is Tid => r.startsWith("t/"))
    .map((t) => store.events.get(t))
    .filter((e): e is EventRecord => e !== undefined)
    .sort((a, b) => cmp(a.time, b.time) || cmp(a.tid, b.tid));
}

// Runs one case's playbook: its queries in the playbook's order, the second half over the lineage the first found.
function runPlaybook(run: CaseRun, steps: readonly PlaybookStep[]): void {
  const { seed, store } = run;
  const has = new Set(steps);
  const actors = seed.seed_handles.filter(isUser).slice(0, ACTORS_MAX);
  // The seed's resources: a posture case has no actor, and its playbook asks about what the findings name instead.
  const resources = seed.seed_handles.filter(isResHandle).slice(0, ACTORS_MAX);
  if (has.has("entity")) {
    for (const h of [...actors, ...seed.seed_handles.filter(isCredHandle), ...resources]) {
      run.ask("entity", { op: "entity", ref: h });
    }
  }
  if (has.has("lineage")) {
    for (const a of actors) {
      run.ask("lineage", { op: "lineage", from: a, kind: "credential", depth: 3 });
      run.ask("lineage", { op: "lineage", from: a, kind: "session", depth: 2 });
    }
  }
  const actorSet = new Set(actors);
  const children: Handle[] = [];
  for (const t of run.found) {
    const h = store.events.get(t)?.principal.handle;
    if (h !== undefined && isUser(h) && !actorSet.has(h) && !children.includes(h)) children.push(h);
  }
  const subjects = [...actors, ...children.slice(0, CHILDREN_MAX)];
  if (has.has("events")) {
    // Writes first, then reads.
    for (const s of subjects) {
      run.ask("events", { op: "events", where: { actor: s, read_only: false }, limit: 50 });
      run.ask("events", { op: "events", where: { actor: s, read_only: true }, limit: 50 });
    }
  }
  if (has.has("baseline")) {
    for (const a of actors)
      for (const d of BASELINE_ASKED) run.ask("baseline", { op: "baseline", actor: a, dimension: d });
  }
  if (has.has("reach")) {
    for (const s of subjects) run.ask("reach", { op: "reach", from: s, to: "jewels", max_hops: 3 });
  }
  if (has.has("findings")) {
    for (const s of [...subjects, ...resources]) run.ask("findings", { op: "findings", where: { subject: s } });
  }
  if (has.has("coverage")) {
    // Every enabled region of every account a seed event touched.
    const accounts = new Set(seedEvents(seed, store).map((e) => e.account));
    for (const r of seed.seed_refs) {
      const rec = r.startsWith("e/") ? store.evidence.get(r) : undefined;
      if (rec !== undefined) accounts.add(rec.source.account);
    }
    const regions = new Set<string>();
    for (const a of [...accounts].sort(cmp)) for (const r of store.coverage.regions_by_account[a] ?? []) regions.add(r);
    for (const r of [...regions].sort(cmp)) run.ask("coverage", { op: "coverage", scope: { region: r } });
  }
}

// The standard claims, each type bounded per case, over refs the closure holds.
function standardClaims(run: CaseRun, perType: number): { claims: Claim[]; code: CodeClaim[] } {
  const { seed, store, closure } = run;
  const events = seedEvents(seed, store).filter((e) => closure.has(e.tid));
  const out: Claim[] = [];
  const counts = new Map<string, number>();
  const add = (c: Claim): void => {
    const n = counts.get(c.t) ?? 0;
    if (n >= perType) return;
    counts.set(c.t, n + 1);
    out.push(c);
  };
  // One event per distinct principal stands for that principal.
  const principals = [...new Map(events.map((e) => [e.principal.arn_h, e])).values()];
  // minted and session_of across seed pairs.
  for (const p of principals) {
    for (const e of events) {
      if (e.tid === p.tid || e.principal.access_key_h === undefined) continue;
      if (e.principal.access_key_h === p.principal.access_key_h) continue;
      add({ t: "minted", parent: p.tid, child: e.tid });
    }
  }
  for (const a of events) {
    if (!SESSION_NAMES.has(a.event_name)) continue;
    for (const u of events) if (u.tid !== a.tid) add({ t: "session_of", assume: a.tid, use: u.tid });
  }
  // same_actor across seed findings of different rules.
  const byFinding = seed.seed_findings
    .map((id) => store.findings.get(id))
    .filter((f) => f !== undefined)
    .map((f) => ({
      rule: f.rule_id,
      tid: f.evidence.map((c) => c.ref).find((r) => r.startsWith("t/") && closure.has(r)),
    }))
    .filter((x): x is { rule: typeof x.rule; tid: Tid } => x.tid !== undefined);
  for (let i = 0; i < byFinding.length; i += 1) {
    for (let j = i + 1; j < byFinding.length; j += 1) {
      const a = byFinding[i] as (typeof byFinding)[number];
      const b = byFinding[j] as (typeof byFinding)[number];
      if (a.rule === b.rule || a.tid === b.tid) continue;
      add({ t: "same_actor", a: a.tid, b: b.tid, via: "credential" });
      add({ t: "same_actor", a: a.tid, b: b.tid, via: "session" });
    }
  }
  for (const e of events) add({ t: "followed_by_tamper", anchor: e.tid, within_minutes: PRECEDES_MAX_MINUTES });
  // first_use on the seed events, in the dimensions a checker can decide.
  for (const e of events) {
    for (const d of FIRST_USE_ASKED) add({ t: "first_use", principal: e.tid, dimension: d, value: e.tid });
  }
  for (const e of events) {
    add({ t: "from_outside", tid: e.tid });
    add({ t: "not_deployer", tid: e.tid });
  }
  // The behaviour claims the patterns read, over the seed principals and their writes and families.
  for (const p of principals) {
    for (const e of events) {
      if (e.principal.arn_h === p.principal.arn_h && !e.read_only)
        add({ t: "escalates", principal: p.tid, via: e.tid });
    }
    add({ t: "revoked_then_used", principal: p.tid });
  }
  // seen_active and quiet_interval on every lineage credential and session, one held event standing for each key.
  const code: CodeClaim[] = [];
  const codeCounts = new Map<string, number>();
  const addCode = (c: CodeClaim): void => {
    const n = codeCounts.get(c.t) ?? 0;
    if (n >= perType) return;
    codeCounts.set(c.t, n + 1);
    code.push(c);
  };
  const keyed = new Map<string, Tid>();
  for (const t of [...events.map((e) => e.tid), ...run.found]) {
    const k = store.events.get(t)?.principal.access_key_h;
    if (k !== undefined && closure.has(t) && !keyed.has(k)) keyed.set(k, t);
  }
  const horizon = Date.parse(store.horizon);
  for (const [k, t] of keyed) {
    addCode({ t: "seen_active", subject: t });
    const last = eventsByKey(k, store).at(-1);
    if (last === undefined) continue;
    const from = Date.parse(last.time) + 1000;
    if (horizon - from < QUIET_MIN_MS) continue;
    addCode({ t: "quiet_interval", subject: t, from: new Date(from).toISOString(), to: store.horizon });
  }
  return { claims: out, code };
}

/**
 * Phase A on one case: its trigger's playbook, then the standard claims, inside what the run has left of phase A's
 * budget.
 */
export function investigateCase(
  seed: CaseSeed,
  store: EvidenceStore,
  spent: PhaseASpent,
  limitsIn: Partial<PhaseALimits> = {},
): CaseOutcome {
  const limits: PhaseALimits = { ...PHASE_A_LIMITS, ...limitsIn };
  const budget = new Budget(limits, spent.rows, spent.checks);
  let defects = 0;
  const run = new CaseRun(seed, store, budget);
  runPlaybook(run, PLAYBOOKS[seed.trigger]);
  const { claims, code } = standardClaims(run, limits.claims_per_type);
  const ctx = { closure: [...run.closure].sort(cmp) };
  const decided: PlaybookClaim[] = [];
  const statements: CaseStatement[] = [];
  const decide = (c: Claim | CodeClaim, o: CheckOutcome, isCode: boolean): void => {
    budget.checks += 1;
    if (o.defect) defects += 1;
    decided.push({
      cid: `c${decided.length + 1}`,
      by: "playbook",
      claim: c,
      status: o.status,
      ...(o.reason === undefined ? {} : { reason: o.reason }),
      cites: o.cites,
    });
    if (!isCode && o.status === "confirmed") {
      statements.push({ claim: c as Claim, status: o.status, proposed_by: "code", cites: o.cites });
    }
  };
  const checksLeft = (): boolean => {
    if (budget.stopped !== null) return false;
    if (budget.checks >= limits.checks_per_run) {
      budget.stopped = "checks";
      return false;
    }
    return true;
  };
  for (const c of claims) {
    if (!checksLeft()) break;
    decide(c, checkClaim(c, ctx, store), false);
  }
  for (const c of code) {
    if (!checksLeft()) break;
    decide(c, checkCodeClaim(c, ctx, store), true);
  }
  return {
    investigation: {
      case_id: seed.case_id,
      trigger: seed.trigger,
      seed_findings: seed.seed_findings,
      queries: run.queries,
      claims: decided,
      statements,
      closure_size: run.closure.size,
      row_visits: run.visits,
      rows: run.rows,
      stopped: run.stopped ?? budget.stopped,
    },
    spent: { rows: budget.rows, checks: budget.checks },
    stopped: budget.stopped,
    defects,
  };
}

/** What phase A raises for late meta: INTEL_CASES_SKIPPED (medium) and CHECKER_DEFECT (high), each once. */
export function phaseASignals(r: Pick<PhaseAResult, "cases_skipped" | "defects">, account: AccountId): SelfSignal[] {
  const out: SelfSignal[] = [];
  const skipped = casesSkippedSignal(r.cases_skipped, account);
  if (skipped !== null) out.push(skipped);
  if (r.defects > 0) out.push({ code: "CHECKER_DEFECT", account, facts: { defects: r.defects } });
  return out;
}
