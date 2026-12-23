import type { Case, CaseStatement } from "../../intel/casefile.js";
import { type CaseSeed, compareShape } from "../../intel/cases.js";
import { type CheckOutcome, Claim, checkClaim } from "../../intel/claims.js";
import type { Query } from "../../intel/fq/types.js";
import { SEV_ORDER } from "../../intel/severity.js";
import type { CodeStatement } from "../../intel/status.js";
import type { EvidenceStore } from "../../intel/store.js";
import { type ProjectionTable, projectFactModel } from "../../llm/project.js";
import type { CodeOnlyMark } from "../../model/agent-memory.js";
import type { ModelRole } from "../../model/config.js";
import type { Finding } from "../../model/finding.js";
import type { FindingId, Sev } from "../../model/primitives.js";
import type { ModelVisible } from "../../quarantine/types.js";
import { type AttackCase, type AttackModeState, attackCaseOrder } from "../attack-mode.js";
import type { TurnMode } from "../credentials.js";
import {
  gateNarrative,
  type Lexicon,
  NARRATIVE_DROP_REASONS,
  type NarrativeDropReason,
  type NarrativeStatement,
} from "../narrative-gate.js";
import { buildPayload, referencesIn } from "../payload.js";
import { type RefutedNarrative, type RefuterInput, refuteNarrative } from "../refute.js";
import type { AgentRun, ClaimAnswer, ItemResult, RuntimePorts, ToolAnswer } from "../runtime.js";
import type { FollowUpRead, PlannerClaim } from "../turn.js";

// INVESTIGATE. Which cases the agents look at, with which role, and what a look may change.

export const INVESTIGATE_CASES_MAX = 12;
export const INVESTIGATE_STATEMENTS_MAX = 64;
export const INVESTIGATE_ENTITIES_MAX = 64;

export type InvestigateReason = "severity" | "reach" | "escalate";
export type InvestigateRole = Extract<ModelRole, "lead" | "hunt">;
export type Urgency = "active_attack" | "suspected";

// The cases step's record of a case, as much of it as INVESTIGATE reads.
export interface InvestigateRecord {
  readonly case: Pick<
    Case,
    | "case_id"
    | "merged_from"
    | "seed_fingerprints"
    | "status"
    | "severity"
    | "updated_at"
    | "actors"
    | "swarm"
    | "findings"
  >;
}

export interface InvestigateCandidate {
  readonly record: InvestigateRecord;
  readonly seed: CaseSeed;
  // Phase A's checked statements and code activity statements for the case.
  readonly statements: readonly CaseStatement[];
  readonly code: readonly CodeStatement[];
  // Jewel reach from the blast radius, when the caller has it; the seed's shape counts too.
  readonly jewel_reach?: boolean;
}

export interface SelectInput {
  readonly candidates: readonly InvestigateCandidate[];
  readonly attack: AttackModeState;
  readonly max_cases: number;
  // Findings whose TRIAGE `escalate` code confirmed this tick.
  readonly escalated: ReadonlySet<FindingId>;
  // Case ids earlier ticks kept code-only: a case that absorbed one stays code-only.
  readonly code_only_prior: CodeOnlyPrior;
  // Which roles run (src/run/agents/step.ts modelFor).
  readonly roles: { readonly lead: boolean; readonly hunt: boolean };
}

export interface InvestigatePick {
  readonly case_id: string;
  readonly role: InvestigateRole;
  readonly urgency: Urgency;
  readonly reasons: readonly InvestigateReason[];
  readonly jewel_reach: boolean;
  // Put first by attack mode.
  readonly attack_first: boolean;
}

export interface InvestigateSelection {
  readonly picks: readonly InvestigatePick[];
  readonly code_only: readonly string[];
  readonly deferred: readonly string[];
  readonly role_off: readonly string[];
  readonly below_bar: number;
}

const SEV_RANK = (s: Sev): number => SEV_ORDER.indexOf(s);

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Code's jewel reach for a case: the blast radius's, or the seed's attack shape. Never model output. */
export function caseJewelReach(c: Pick<InvestigateCandidate, "seed" | "jewel_reach">): boolean {
  return c.jewel_reach === true || c.seed.shape.jewel_reach > 0;
}

/**
 * The case ids earlier ticks kept code-only (agent memory's `code_only`, carried 400 days), or "unread" when the memory
 * that carries them could not be read: then every case is code-only, so a damaged memory can only stop model help.
 */
export type CodeOnlyPrior = ReadonlySet<string> | "unread";

/** The prior a tick reads from the code-only marks its memory carried. */
export function codeOnlyPriorOf(marks: readonly CodeOnlyMark[] | "unread"): CodeOnlyPrior {
  return marks === "unread" ? "unread" : new Set(marks.map((m) => m.id));
}

/** The ids a code-only case leaves for later ticks: its id, its seed's, every id it absorbed and its fingerprints. */
export function codeOnlyIds(c: Pick<InvestigateCandidate, "seed" | "record">): string[] {
  return [
    ...new Set([
      c.record.case.case_id,
      c.seed.case_id,
      ...c.record.case.merged_from,
      ...c.record.case.seed_fingerprints,
    ]),
  ];
}

/** INT 3.3: a case a model must never see. */
export function codeOnlyCase(c: Pick<InvestigateCandidate, "seed" | "record">, prior: CodeOnlyPrior): boolean {
  if (prior === "unread") return true;
  if (!c.seed.planner_eligible || c.seed.self) return true;
  if (c.seed.trigger === "ember" || c.seed.trigger === "tamper" || c.seed.trigger === "bait") return true;
  return codeOnlyIds(c).some((id) => prior.has(id));
}

/** Why a case is over the bar, or [] when it is not. */
export function overBar(c: InvestigateCandidate, escalated: ReadonlySet<FindingId>): InvestigateReason[] {
  const k = c.record.case;
  if (k.status === "closed") return [];
  const out: InvestigateReason[] = [];
  if (SEV_RANK(k.severity) >= SEV_RANK("high")) out.push("severity");
  if ((k.status === "active_attack" || k.status === "suspected") && caseJewelReach(c)) out.push("reach");
  if (k.findings.some((f) => escalated.has(f)) || c.seed.seed_findings.some((f) => escalated.has(f))) {
    out.push("escalate");
  }
  return out;
}

export function attackCaseOf(c: InvestigateCandidate): AttackCase {
  return {
    case_id: c.record.case.case_id,
    status: c.record.case.status,
    jewel_reach: caseJewelReach(c),
    still_growing: c.record.case.swarm?.still_growing === true,
    lineage_depth: c.seed.shape.lineage_depth,
    updated_at: c.record.case.updated_at,
    lineage_keys: c.seed.lineage_keys,
  };
}

/** The model role allowed for a case, before the signed models are consulted. */
export function investigateRoleOf(c: InvestigateCandidate, attack: AttackModeState): InvestigateRole {
  return attack.on && c.record.case.status === "active_attack" && caseJewelReach(c) ? "lead" : "hunt";
}

/** The bar, the code-only rule, the ranking and the roles for one tick. Pure. */
export function selectInvestigations(input: SelectInput): InvestigateSelection {
  const max = Math.max(0, Math.min(INVESTIGATE_CASES_MAX, Math.floor(input.max_cases)));
  const codeOnly: string[] = [];
  let below = 0;
  const over: { c: InvestigateCandidate; reasons: InvestigateReason[] }[] = [];
  const seen = new Set<string>();
  for (const c of input.candidates) {
    const id = c.record.case.case_id;
    if (seen.has(id)) continue;
    seen.add(id);
    const reasons = overBar(c, input.escalated);
    if (reasons.length === 0) {
      below += 1;
      continue;
    }
    if (codeOnlyCase(c, input.code_only_prior)) {
      codeOnly.push(id);
      continue;
    }
    over.push({ c, reasons });
  }
  const first = (x: InvestigateCandidate): boolean => input.attack.on && x.record.case.status === "active_attack";
  over.sort((a, b) => {
    const fa = first(a.c);
    const fb = first(b.c);
    if (fa !== fb) return fa ? -1 : 1;
    if (fa) return attackCaseOrder(attackCaseOf(a.c), attackCaseOf(b.c));
    return compareShape(a.c.seed, b.c.seed) || cmp(a.c.record.case.case_id, b.c.record.case.case_id);
  });
  const picks: InvestigatePick[] = [];
  const deferred: string[] = [];
  const roleOff: string[] = [];
  for (const { c, reasons } of over) {
    const id = c.record.case.case_id;
    let role = investigateRoleOf(c, input.attack);
    if (role === "lead" && !input.roles.lead) role = "hunt";
    if (role === "hunt" && !input.roles.hunt) {
      roleOff.push(id);
      continue;
    }
    if (picks.length >= max) {
      deferred.push(id);
      continue;
    }
    picks.push({
      case_id: id,
      role,
      urgency: c.record.case.status === "active_attack" ? "active_attack" : "suspected",
      reasons,
      jewel_reach: caseJewelReach(c),
      attack_first: first(c),
    });
  }
  return { picks, code_only: codeOnly.sort(cmp), deferred, role_off: roleOff, below_bar: below };
}

// ---------------------------------------------------------------------------------------------------------------------
//
// One case's look.

// The run's ports for one case: queries and reads (the follow-up executor, bound to the case's urgency).
export type CaseToolPorts = Pick<RuntimePorts, "query" | "read">;

/**
 * The AgentRun's ports, routed to the case being investigated. Items run one after another, so one case's ports are
 * current at a time; a second `use` while one is current throws, and a call with none current is refused.
 */
export class CasePortRouter implements RuntimePorts {
  #current: (CaseToolPorts & { check(claim: PlannerClaim): Promise<ClaimAnswer> }) | null = null;
  constructor(private readonly converseFn: RuntimePorts["converse"]) {}

  use(p: CaseToolPorts & { check(claim: PlannerClaim): Promise<ClaimAnswer> }): () => void {
    if (this.#current !== null) throw new Error("INVESTIGATE_PORTS_BUSY");
    this.#current = p;
    return () => {
      this.#current = null;
    };
  }

  converse(...request: Parameters<RuntimePorts["converse"]>): ReturnType<RuntimePorts["converse"]> {
    return this.converseFn(...request);
  }
  query(q: Query, closure: ReadonlySet<string>): Promise<ToolAnswer> {
    return this.#current === null ? Promise.resolve({ ok: false }) : this.#current.query(q, closure);
  }
  read(r: FollowUpRead, closure: ReadonlySet<string>): Promise<ToolAnswer> {
    return this.#current === null ? Promise.resolve({ ok: false }) : this.#current.read(r, closure);
  }
  check(claim: PlannerClaim): Promise<ClaimAnswer> {
    return this.#current === null ? Promise.resolve({ confirmed: false }) : this.#current.check(claim);
  }
}

/** A confirmed statement as the model sees it (src/llm/project.ts projectFactModel): its claim type as the key. */
export function statementModel(claim: NarrativeStatement["claim"], table: ProjectionTable): ModelVisible {
  const { t, ...fields } = claim;
  return projectFactModel(t, fields, table);
}

// A checker for one claim: INT's checkers and the coordination checkers (checkClaim dispatches both).
export type ClaimChecker = (claim: unknown, closure: ReadonlySet<string>, store: EvidenceStore) => CheckOutcome;
export const defaultChecker: ClaimChecker = (claim, closure, store) =>
  checkClaim(claim, { closure: [...closure] }, store);

/**
 * The check port for one case: each claim the gates admitted is checked against the run's store within the case's
 * closure (the payload's references and every result's since).
 */
export class InvestigateChecks {
  readonly #recorded: { id: string; statement: CaseStatement }[] = [];
  #next: number;
  #defects = 0;
  readonly closure: Set<string>;

  constructor(
    private readonly store: EvidenceStore,
    private readonly table: ProjectionTable,
    closure: ReadonlySet<string>,
    payloadStatements: number,
    private readonly checker: ClaimChecker = defaultChecker,
  ) {
    this.closure = new Set(closure);
    this.#next = payloadStatements;
  }

  // The references a tool answer showed the model join the closure, as they do the runtime's.
  saw(a: ToolAnswer): ToolAnswer {
    if (a.ok) for (const r of referencesIn(a.value)) this.closure.add(r);
    return a;
  }

  check(claim: PlannerClaim): ClaimAnswer {
    let out: CheckOutcome;
    try {
      out = this.checker(claim, this.closure, this.store);
    } catch {
      return { confirmed: false };
    }
    if (out.defect) this.#defects += 1;
    if (out.status !== "confirmed" || out.defect) return { confirmed: false };
    const parsed = Claim.safeParse(claim);
    if (!parsed.success) return { confirmed: false };
    this.#next += 1;
    const statement: CaseStatement = { claim: parsed.data, status: "confirmed", proposed_by: "t4", cites: out.cites };
    this.#recorded.push({ id: `s${this.#next}`, statement });
    return { confirmed: true, statement: statementModel(parsed.data, this.table) };
  }

  // A refuter's claim: checked the same way, never recorded as a statement.
  probe(claim: PlannerClaim): ClaimAnswer {
    try {
      const out = this.checker(claim, this.closure, this.store);
      return out.status === "confirmed" && !out.defect
        ? { confirmed: true, statement: statementModel(claim as NarrativeStatement["claim"], this.table) }
        : { confirmed: false };
    } catch {
      return { confirmed: false };
    }
  }

  recorded(): readonly { id: string; statement: CaseStatement }[] {
    return [...this.#recorded];
  }

  defects(): number {
    return this.#defects;
  }
}

export interface InvestigateDeps {
  readonly run: AgentRun;
  readonly router: CasePortRouter;
  readonly store: EvidenceStore;
  readonly table: ProjectionTable;
  // How many principal handles the table has issued (the decoy's numbering).
  readonly principals: number;
  readonly rng: () => number;
  // The signed model for a role and its turn mode, or null when the role has none.
  readonly model: (role: InvestigateRole) => { readonly model: string; readonly mode: TurnMode } | null;
  // The case's query and read ports, bound to its urgency (targeted reads only for an active attack).
  readonly tools: (pick: InvestigatePick) => CaseToolPorts;
  readonly lexicon: Lexicon | null;
  // The refuter role's one call, or null when the refuter has no model: nothing is then shown.
  readonly refuter: { converse(input: RefuterInput): Promise<unknown> } | null;
  readonly checker?: ClaimChecker;
  // The same code-only set selectInvestigations read: checked again here, so no path sends such a case.
  readonly code_only_prior?: CodeOnlyPrior;
}

export interface InvestigationProduct {
  readonly case_id: string;
  readonly role: InvestigateRole;
  readonly model: string | null;
  readonly result: Pick<ItemResult, "stop" | "turns" | "transcript_sha256" | "error"> | null;
  // The statements a checker confirmed this tick, by the ids the narrative cites.
  readonly statements: readonly { readonly id: string; readonly statement: CaseStatement }[];
  readonly narrative: RefutedNarrative["shown"];
  // per shown sentence (same order), the held records its cited statements rest on (their checkers' cites and the
  // record ids their claims name, and any record a part names), for the console to anchor each cite.
  readonly narrative_refs: readonly (readonly string[])[];
  readonly narrative_dropped: Readonly<Record<NarrativeDropReason, number>>;
  readonly refuter: Omit<RefutedNarrative, "shown">;
  readonly checker_defects: number;
  // The case record's `agent` block.
  readonly agent: Case["agent"];
}

export function payloadStatements(c: InvestigateCandidate): NarrativeStatement[] {
  const out: NarrativeStatement[] = [];
  for (const s of c.statements) if (s.status === "confirmed") out.push(s);
  for (const s of c.code) if (s.status === "confirmed") out.push({ ...s, proposed_by: "code" });
  return out.slice(0, INVESTIGATE_STATEMENTS_MAX);
}

const HELD_REF = /^[te]\//;

/** The held records a shown sentence rests on: what its cited statements' checkers cited and their claims name. */
function narrativeRefs(
  sentence: RefutedNarrative["shown"][number],
  statements: ReadonlyMap<string, NarrativeStatement>,
): string[] {
  const out = new Set<string>();
  for (const id of sentence.cites) {
    const st = statements.get(id);
    if (st === undefined) continue;
    for (const c of st.cites ?? []) out.add(c.ref);
    for (const v of Object.values(st.claim).flat()) if (typeof v === "string" && HELD_REF.test(v)) out.add(v);
  }
  for (const p of sentence.parts) if ("ref" in p && HELD_REF.test(p.ref)) out.add(p.ref);
  return [...out].sort();
}

const noDrops = (): Record<NarrativeDropReason, number> =>
  Object.fromEntries(NARRATIVE_DROP_REASONS.map((r) => [r, 0])) as Record<NarrativeDropReason, number>;

function emptyProduct(pick: InvestigatePick, model: string | null): InvestigationProduct {
  return {
    case_id: pick.case_id,
    role: pick.role,
    model,
    result: null,
    statements: [],
    narrative: [],
    narrative_refs: [],
    narrative_dropped: noDrops(),
    refuter: {
      off: null,
      verdicts: { entailed: 0, not_entailed: 0, overclaims: 0 },
      disputes: [],
      counter_facts: [],
      dropped_counters: 0,
    },
    checker_defects: 0,
    agent: { investigated: false, turns: 0, dropped: {}, models: [] },
  };
}

/**
 * One case's INVESTIGATE item: the payload from the case's code statements, the loop through the run (gates and
 * ceilings there), the confirmed statements, the narrative through both gates, and the plan request extended through
 * the code map. Code-only cases never reach here (selectInvestigations).
 */
export async function investigateCase(
  c: InvestigateCandidate,
  pick: InvestigatePick,
  deps: InvestigateDeps,
): Promise<InvestigationProduct> {
  if (codeOnlyCase(c, deps.code_only_prior ?? new Set()) || c.record.case.case_id !== pick.case_id)
    return emptyProduct(pick, null);
  const chosen = deps.model(pick.role);
  if (chosen === null) return emptyProduct(pick, null);
  const statements = payloadStatements(c);
  const findings = c.seed.seed_findings
    .map((id) => deps.store.findings.get(id))
    .filter((f): f is Finding => f !== undefined);
  const entities = [
    ...new Set([...c.record.case.actors.map((a) => a.value as string), ...c.seed.seed_handles, ...c.seed.seed_refs]),
  ]
    .sort(cmp)
    .slice(0, INVESTIGATE_ENTITIES_MAX);
  const payload = buildPayload({
    job: "investigate",
    store: deps.store,
    table: deps.table,
    principals: deps.principals,
    findings,
    entities,
    statements: statements.map((s) => statementModel(s.claim, deps.table)),
    rng: deps.rng,
  });
  const checks = new InvestigateChecks(deps.store, deps.table, payload.closure, payload.statements.size, deps.checker);
  const tools = deps.tools(pick);
  const release = deps.router.use({
    query: async (q, closure) => checks.saw(await tools.query(q, closure).catch(() => ({ ok: false }) as const)),
    read: async (r, closure) => checks.saw(await tools.read(r, closure).catch(() => ({ ok: false }) as const)),
    check: async (claim) => checks.check(claim),
  });
  let result: ItemResult;
  try {
    result = await deps.run.item({
      job: "investigate",
      role: pick.role,
      model: chosen.model,
      mode: chosen.mode,
      payload,
      case_id: pick.case_id,
    });
  } finally {
    release();
  }
  const kept = new Set(result.output.statements.map((s) => s.id));
  const confirmed = checks.recorded().filter((r) => kept.has(r.id));
  const byId = new Map<string, NarrativeStatement>();
  for (const [i, s] of statements.entries()) byId.set(`s${i + 1}`, s);
  for (const r of confirmed) byId.set(r.id, r.statement);
  const gated = gateNarrative(result.output.narrative, {
    lexicon: deps.lexicon,
    closure: checks.closure,
    statements: byId,
    status: c.record.case.status,
  });
  const refuted = await refuteNarrative(
    gated.kept,
    { statements: byId, closure: checks.closure },
    deps.refuter === null
      ? null
      : {
          converse: (input) => deps.refuter?.converse(input) ?? Promise.resolve(null),
          query: async (q, closure) => await tools.query(q, closure).catch(() => ({ ok: false }) as const),
          check: async (claim) => checks.probe(claim),
        },
  );
  const { shown, ...refuter } = refuted;
  const dropped: Record<string, number> = {};
  for (const [k, n] of Object.entries(gated.dropped)) if (n > 0) dropped[k] = n;
  if (refuted.verdicts.not_entailed > 0) dropped.refuter_not_entailed = refuted.verdicts.not_entailed;
  if (refuted.verdicts.overclaims > 0) dropped.refuter_overclaims = refuted.verdicts.overclaims;
  return {
    case_id: pick.case_id,
    role: pick.role,
    model: chosen.model,
    result: {
      stop: result.stop,
      turns: result.turns,
      transcript_sha256: result.transcript_sha256,
      ...(result.error === undefined ? {} : { error: result.error }),
    },
    statements: confirmed,
    narrative: shown,
    narrative_refs: shown.map((x) => narrativeRefs(x, byId)),
    narrative_dropped: gated.dropped,
    refuter,
    checker_defects: checks.defects(),
    agent: { investigated: true, turns: result.turns, dropped, models: [chosen.model] },
  };
}
