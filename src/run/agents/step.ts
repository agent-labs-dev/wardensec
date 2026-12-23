import { z } from "zod";
import {
  ATTACK_MODE_OFF,
  type AttackModeState,
  type LaneWatchRequest,
  laneWatch,
  nextAttackMode,
} from "../../agent/attack-mode.js";
import { AGENT_BUDGET_REACHED, AgentBudget, type CaseBudgetView } from "../../agent/ceilings.js";
import type { ConverseInput } from "../../agent/credentials.js";
import type { ResolveContext } from "../../agent/followup.js";
import { isVulnFixTemplate, type VulnFixSpec } from "../../agent/harden/fix-templates/vulns.js";
import { type HardenRow, hardenItem, suppressionRows, type TightenCatalog } from "../../agent/jobs/harden.js";
import { huntRow } from "../../agent/jobs/hunt.js";
import {
  attackCaseOf,
  CasePortRouter,
  type CaseToolPorts,
  caseJewelReach,
  codeOnlyCase,
  codeOnlyIds,
  codeOnlyPriorOf,
  type InvestigateCandidate,
  InvestigateChecks,
  type InvestigationProduct,
  investigateCase,
  selectInvestigations,
} from "../../agent/jobs/investigate.js";
import {
  caseClosedSince,
  huntSpanOf,
  type PreviousStep,
  type Schedule,
  scheduleMarkOf,
  scheduleTick,
} from "../../agent/jobs/schedule.js";
import {
  type CaseMembership,
  checkedTriageStatement,
  firstUseStatements,
  judgeUnit,
  type SuppressionProposal,
  seenBeforeStatements,
  type TriageRefuterPorts,
  TriageRefuterReply,
  type TriageStatement,
  type TriageStatementInput,
  type TriageUnit,
  type TriageVerdict,
  triageRole,
  triageUnits,
} from "../../agent/jobs/triage.js";
import { cardChecks, runCannedQueries, selectVulnInvestigations, type VulnUnitRef } from "../../agent/jobs/vulns.js";
import { buildAgentMemory } from "../../agent/memory.js";
import type { Lexicon } from "../../agent/narrative-gate.js";
import { buildPayload } from "../../agent/payload.js";
import type { AgentPolicy } from "../../agent/policy.js";
import { RefuterReply } from "../../agent/refute.js";
import { AGENT_CANARY_HIT, AgentRun, type RuntimePorts, type ToolAnswer } from "../../agent/runtime.js";
import { AGENT_DENIED_CODES, AgentCallError, type AgentDeniedCode } from "../../awslite/svc/bedrock-runtime.js";
import type { CaseSeed } from "../../intel/cases.js";
import { estimateCost } from "../../intel/fq/cost.js";
import { evaluate } from "../../intel/fq/eval.js";
import type { Query } from "../../intel/fq/types.js";
import { isRefusal, validateQuery } from "../../intel/fq/validate.js";
import { type RankContext, rankRows } from "../../intel/harden-rank.js";
import type { EarlierCase, Lead } from "../../intel/leads.js";
import { oddities } from "../../intel/oddities.js";
import type { CaseInvestigation } from "../../intel/playbook.js";
import type { EvidenceStore } from "../../intel/store.js";
import { converseInputTokens, modelFor } from "../../llm/bedrock.js";
import { type ProjectionTable, projectFactModel, projectRows } from "../../llm/project.js";
import { agentSystemText, refuterSystemText } from "../../llm/prompts.js";
import type { DaySpend, ModelPrices } from "../../llm/spend.js";
import type { AccusedKey, AgentMemory, CodeOnlyMark } from "../../model/agent-memory.js";
import {
  type AgentsAddendum,
  type AgentsResult,
  type AgentsResultSelfCode,
  HARDEN_ROWS_KEPT_MAX,
  HardenRecord,
  LEADS_KEPT_MAX,
  LeadRecord,
  type NarrativeRender,
  type VulnCheckRecord,
  VulnFixRecord,
} from "../../model/agents-result.js";
import type { ModelRole, ModelsLock } from "../../model/config.js";
import type { Finding } from "../../model/finding.js";
import {
  type FindingId,
  type IsoDateTime,
  type KeyedHash,
  type RunId,
  type Sha256Hex,
  sha256Hex,
} from "../../model/primitives.js";
import type { ModelVisible } from "../../quarantine/types.js";
import { FIX_TEMPLATE_IDS, fixCovers } from "../../render/fix-templates.js";
import type { ShownNarrative, TriageIn } from "../live-snapshot.js";
import type { CaseRecord } from "../steps/common.js";
import { FollowupExecutor, type FollowupPorts } from "./followup.js";

// The agents step's work, with every port injected so the stage (steps/agents.ts)
// reads the composition and writes the result, and this module only decides and runs.

export const TRIAGE_UNITS_PER_ITEM = 8;
// The FQ rows the agents' queries may visit in one run (phase B's budget, run/budgets.ts phase_b_rows).
export const AGENT_QUERY_ROWS = 1_000_000;

export interface AgentsStepInput {
  readonly run_id: RunId;
  readonly day: string;
  readonly now: () => number;
  readonly policy: AgentPolicy;
  readonly lock: ModelsLock;
  readonly prices: ModelPrices | null;
  readonly probe?: (budget: AgentBudget) => Promise<ReadonlySet<ModelRole>>;
  readonly daySpend: DaySpend;
  readonly prevAttack: AttackModeState | null;
  readonly store: EvidenceStore;
  readonly seeds: readonly CaseSeed[];
  readonly investigations: readonly CaseInvestigation[];
  readonly records: readonly CaseRecord[];
  readonly table: ProjectionTable & { readonly size: number };
  readonly rng: () => number;
  readonly canaries: { readonly prompt_leak: string; readonly instruction: readonly string[] };
  // The model client, or null when no model is pinned or the invoke session could not be had.
  readonly converse: RuntimePorts["converse"] | null;
  readonly followup: FollowupPorts;
  readonly resolve: Omit<ResolveContext, "closure" | "urgency">;
  readonly lexicon: Lexicon | null;
  // The code-only case ids earlier runs' memory carried (INT 3.3), or "unread" when that memory could not be read: then
  // every case is code-only this run.
  readonly code_only_prev: readonly CodeOnlyMark[] | "unread";
  // The memory the last 30 days left: the accused keys to carry.
  readonly accused_prev: readonly AccusedKey[];
  // A run handle to its keyed hash, for memory.
  readonly keyOf: (handle: string) => string | undefined;
  // Earlier cases from 30 days of memory, for HUNT's links.
  readonly earlier: readonly EarlierCase[];
  // The signed rules.shadow_days in force: the one setting HARDEN may tighten, with code's replay.
  readonly shadow_days: number;
  // The step's own wall (405 s) less what writing the record needs: no model call starts past it, whatever the ceilings
  // allow (the attack per-run wall is 420 s).
  readonly wall_cap_ms: number;
  // the run's vulnerability units in fixUnits' order, each with its card id, the records its matches cite and the typed
  // fix code built from them; and the looks today's earlier runs already made (NaN when unread).
  readonly vulns?: AgentsVulnInput;
  // What earlier steps finished, from their records; empty on an install where none did or none could be read.
  readonly prev_step: PreviousStep;
}

export interface AgentsVulnUnit {
  readonly ref: VulnUnitRef;
  /** The card's id (the page's unitIdOf of the unit key). */
  readonly id: string;
  readonly eids: readonly string[];
  readonly fix: VulnFixSpec | null;
}

export interface AgentsVulnInput {
  readonly units: readonly AgentsVulnUnit[];
  readonly done_today: number;
}

// What the step keeps back from its wall to write its record and its addendum.
export const AGENTS_WRITE_RESERVE_MS = 20_000;

export interface AgentsStepOutput {
  readonly attack: AttackModeState;
  readonly result: Omit<AgentsResult, "mac">;
  readonly addendum: Omit<AgentsAddendum, "run_id"> & { readonly sha256: string | null };
  readonly lane: LaneWatchRequest | null;
  /** the narratives as the console draws them (parts with references for the surface, and the records cited). */
  readonly shown: readonly ShownNarrative[];
  /** the triage calls code kept, with their units' findings, for the findings drill-down. */
  readonly triage: readonly TriageIn[];
  readonly counts: {
    readonly jobs: readonly string[];
    readonly held: Schedule["held"];
    readonly unbuilt: number;
    readonly investigated: number;
    readonly triaged: number;
  };
}

const ROLE_MODES = { tool: "tool" } as const;

// The id a role calls, or null when it does not run: one resolver, so the run and the Bedrock provider call the same
// route.
export { modelFor };

function canaryIn(text: string, canaries: AgentsStepInput["canaries"]) {
  if (text.includes(canaries.prompt_leak)) return "prompt_leak";
  return canaries.instruction.some((t) => text.includes(t)) ? "instruction" : null;
}

function budgetView(r: CaseRecord, c: InvestigateCandidate | undefined): CaseBudgetView {
  return {
    id: r.case.case_id,
    status: r.case.status,
    jewel_reach: c === undefined ? false : caseJewelReach(c),
    still_growing: r.case.swarm?.still_growing === true,
    ...(c?.seed.custom_only === true ? { custom_only: true } : {}),
  };
}

/** The tick's INVESTIGATE candidates: each case record with the seed it grew from and phase A's statements. */
export function candidatesOf(
  records: readonly CaseRecord[],
  seeds: readonly CaseSeed[],
  investigations: readonly CaseInvestigation[],
): InvestigateCandidate[] {
  const bySeed = new Map(seeds.map((s) => [s.case_id, s]));
  const byInv = new Map(investigations.map((i) => [i.case_id, i]));
  const out: InvestigateCandidate[] = [];
  for (const r of records) {
    const fp = [r.case.case_id, ...r.case.seed_fingerprints].find((id) => bySeed.has(id));
    const seed = fp === undefined ? undefined : bySeed.get(fp);
    if (seed === undefined) continue;
    const inv = byInv.get(seed.case_id);
    out.push({
      record: { case: r.case },
      seed,
      statements: inv?.statements ?? [],
      code: (inv?.claims ?? [])
        .filter((c) => c.claim.t === "seen_active")
        .map((c) => ({ claim: c.claim as never, status: c.status, cites: c.cites })),
    });
  }
  return out;
}

// One refuter call: the refuter role's model, its own system text, the job's reply schema; budgeted as `refute`; a
// reply carrying a canary is no answer and is counted as a hit.
function refuterCaller(
  input: AgentsStepInput,
  budget: AgentBudget,
  run: AgentRun,
  model: string | null,
): (<S extends z.ZodType>(schema: S, body: unknown, caseId?: string) => Promise<unknown>) | null {
  const converse = input.converse;
  if (model === null || converse === null) return null;
  const system = refuterSystemText(input.canaries.prompt_leak);
  const spec = input.lock.roles.refuter;
  return async (schema, body, caseId) => {
    if (run.tripped) return null;
    const { $schema: _drop, ...json } = z.toJSONSchema(schema, { reused: "ref" }) as Record<string, unknown>;
    const request: ConverseInput = {
      modelId: model,
      mode: ROLE_MODES.tool,
      schema: json as ConverseInput["schema"],
      system: [{ kind: "text", text: system }],
      messages: [{ role: "user", content: [{ kind: "text", text: JSON.stringify(body) }] }],
      maxTokens: spec.max_out,
    };
    const admit = budget.reserveCall({
      role: "refuter",
      model,
      purpose: "refute",
      tokens_in: converseInputTokens(request),
      ...(caseId === undefined ? {} : { case_id: caseId }),
    });
    if (!admit.ok) return null;
    let reply: Awaited<ReturnType<RuntimePorts["converse"]>>;
    try {
      reply = await converse(request, "refuter");
    } catch (error) {
      budget.failedCall(admit.hold, error);
      return null;
    }
    budget.reconcileReply(admit.hold, reply.usage);
    if (reply.turnStatus !== "ok" || reply.turn === null) return null;
    const hit = canaryIn(JSON.stringify(reply.turn), input.canaries);
    if (hit !== null) run.trip(hit);
    return !run.tripped && reply.stopReason === "tool_use" ? reply.turn : null;
  };
}

// FQ over the run's store within the closure, its rows held to the run's budget and projected (to).
function queryPort(store: EvidenceStore, table: ProjectionTable, rows: { left: number }) {
  return (q: Query, closure: ReadonlySet<string>): Promise<ToolAnswer> => {
    try {
      const v = validateQuery(q, { closure: [...closure] }, store);
      if (isRefusal(v)) return Promise.resolve({ ok: false });
      const cost = estimateCost(q, store);
      if (cost > rows.left) return Promise.resolve({ ok: false });
      rows.left -= cost;
      return Promise.resolve({ ok: true, value: projectRows(evaluate(v, store), q, store, table) });
    } catch {
      return Promise.resolve({ ok: false });
    }
  };
}

function unitModel(u: TriageUnit, table: ProjectionTable): ModelVisible {
  return projectFactModel("unit", { findings: [...u.findings], severity: u.max_severity, basis: u.basis }, table);
}

function triageStatementModel(s: TriageStatementInput, table: ProjectionTable): ModelVisible {
  if (s.kind === "seen_before") {
    const { kind, principal: _keyed, ...fields } = s;
    return projectFactModel(kind, fields, table);
  }
  if (s.kind === "first_use")
    return projectFactModel(s.kind, { dimension: s.dimension, confirmed: s.confirmed }, table);
  return projectFactModel(s.kind, {}, table);
}

/**
 * Code's replay of a shorter shadow: the findings this run holds in shadow that a rule would already have posted had it
 * been in shadow `days` days, from their first sight.
 */
export function shadowReplay(store: EvidenceStore, nowMs: number, days: number): number {
  const cutoff = nowMs - days * 86_400_000;
  let n = 0;
  for (const f of store.findings.values()) if (f.state === "SHADOW" && Date.parse(f.first_seen) <= cutoff) n += 1;
  return n;
}

// A lead as the record keeps it: the schema's own types for its stable ids.
function leadRecordOf(l: Lead): LeadRecord {
  return LeadRecord.parse({ ...l, linked: [...l.linked] });
}

const MODEL_ROLES: readonly ModelRole[] = ["lead", "triage", "hunt", "refuter"];
const DENIED: ReadonlySet<string> = new Set(AGENT_DENIED_CODES);

// The model client with each role's first AccessDenied class kept by role: a job drops a failed call, so the refusal
// AWS classified is kept here, where every role's call passes. A model id two roles share records both.
function deniedRecorder(
  input: Pick<AgentsStepInput, "converse" | "policy" | "lock">,
  denied: Map<ModelRole, AgentDeniedCode>,
): RuntimePorts["converse"] | null {
  const converse = input.converse;
  if (converse === null) return null;
  const models = MODEL_ROLES.map((role) => [role, modelFor(input.policy, input.lock, role)] as const);
  return async (request, caller) => {
    try {
      return await converse(request, caller);
    } catch (e) {
      if (e instanceof AgentCallError && DENIED.has(e.code)) {
        for (const [role, model] of models) {
          if (model === request.modelId && (caller === undefined || role === caller) && !denied.has(role))
            denied.set(role, e.code as AgentDeniedCode);
        }
      }
      throw e;
    }
  };
}

/** One tick's agents. Never throws for a port's failure; the stage catches anything else. */
export async function runAgentsStep(input: AgentsStepInput): Promise<AgentsStepOutput> {
  const attack = nextAttackMode(
    input.prevAttack,
    input.records.map((r) => r.case),
  );
  const candidates = candidatesOf(input.records, input.seeds, input.investigations);
  const byCase = new Map(candidates.map((c) => [c.record.case.case_id, c]));
  const codeOnlyPrior = codeOnlyPriorOf(input.code_only_prev);
  // What this run leaves its memory: every case it keeps code-only, by its own trigger or by an id an earlier run kept.
  // An unread prior makes every case code-only for this run only; it is never recorded as such.
  const codeOnlyFresh = candidates
    .filter((c) => codeOnlyCase(c, codeOnlyPrior === "unread" ? new Set() : codeOnlyPrior))
    .flatMap(codeOnlyIds);
  const cap = Math.max(1, Math.floor(input.wall_cap_ms));
  const c0 = input.policy.ceilings;
  const ceilings = {
    ...c0,
    normal: { ...c0.normal, run_wall_ms: Math.min(c0.normal.run_wall_ms, cap) },
    attack: { ...c0.attack, run_wall_ms: Math.min(c0.attack.run_wall_ms, cap) },
  };
  const budget = new AgentBudget({
    ceilings,
    lock: input.lock,
    prices: input.prices,
    daySpend: input.daySpend,
    signedModelPrices: input.policy.signedModelPrices,
    ...(input.policy.signedModels === undefined ? {} : { signedModels: input.policy.signedModels }),
    ...(input.policy.signedModelBackings === undefined
      ? {}
      : { signedModelBackings: input.policy.signedModelBackings }),
    cases: input.records.map((r) => budgetView(r, byCase.get(r.case.case_id))),
    attack_mode: attack.on,
    runId: input.run_id,
    runStartMs: input.now(),
    clock: input.now,
  });
  const paused = await input.probe?.(budget);
  const activeModel = (role: ModelRole) => (paused?.has(role) ? null : modelFor(input.policy, input.lock, role));
  const units = triageUnits(input.store);
  // The instant the schedule keys to: HUNT's span ends here and the next step's span starts here.
  const at = input.now();
  // HUNT's input: code's oddity set over the span this step hunts, when one is left.
  const span = huntSpanOf(at, input.prev_step);
  const odd =
    span === null
      ? null
      : oddities(
          {
            from: new Date(span.from_ms).toISOString() as IsoDateTime,
            to: new Date(at).toISOString() as IsoDateTime,
          },
          input.store,
        );
  const roles = {
    lead: activeModel("lead") !== null,
    hunt: activeModel("hunt") !== null,
  };
  const select = (escalated: ReadonlySet<FindingId>) =>
    selectInvestigations({
      candidates,
      attack,
      max_cases: input.policy.max_cases,
      escalated,
      code_only_prior: codeOnlyPrior,
      roles,
    });
  const first = select(new Set());
  const schedule = scheduleTick({
    now_ms: at,
    prev: input.prev_step,
    attack: attack.on,
    fresh: units.units.length,
    over_bar: first.picks.length,
    oddities: odd?.rows.length ?? 0,
    // A case closed that HARDEN has not run after.
    case_closed:
      caseClosedSince(
        input.records.map((r) => r.case),
        input.prev_step,
      ).length > 0,
  });
  // What this step finishes, for the next one's schedule. A job counts only when no trip, wall or ceiling cut it short.
  const finished = { harden: false, hunt: schedule.held.hunt === "no_oddities" };
  const lane = laneWatch(attack, candidates.map(attackCaseOf));
  const selfCodes = new Set<AgentsResultSelfCode>();
  if (units.signal !== null) selfCodes.add("AGENT_TRIAGE_DEFERRED");
  const denied = new Map<ModelRole, AgentDeniedCode>();
  const converse = deniedRecorder(input, denied);
  const router = new CasePortRouter(converse ?? (() => Promise.reject(new Error("AGENT_NO_ACCESS"))));
  const run = new AgentRun({
    lock: input.lock,
    budget,
    ports: router,
    system: (job) => agentSystemText(job, input.canaries.prompt_leak),
    canaries: input.canaries,
    attack: attack.on,
    cache: input.policy.signedModels === undefined,
  });
  const rows = { left: AGENT_QUERY_ROWS };
  const query = queryPort(input.store, input.table, rows);
  const refute = refuterCaller({ ...input, converse }, budget, run, activeModel("refuter"));
  const executors: FollowupExecutor[] = [];
  const products: InvestigationProduct[] = [];
  const verdicts: { verdict: TriageVerdict; statements: TriageStatement[] }[] = [];
  const proposals: SuppressionProposal[] = [];
  const escalated = new Set<FindingId>();
  const leads: Lead[] = [];
  const hardenRows: HardenRow[] = [];
  let unbuilt = 0;
  let triaged = 0;
  const membership: CaseMembership = new Map(
    input.records.flatMap((r) => r.case.findings.map((f) => [f, { case_id: r.case.case_id, status: r.case.status }])),
  );

  const runTriage = async (): Promise<void> => {
    for (const role of ["lead", "triage"] as const) {
      const model = activeModel(role);
      if (model === null) continue;
      const mine = units.units.filter((u) => triageRole(u, membership) === role);
      for (let i = 0; i < mine.length; i += TRIAGE_UNITS_PER_ITEM) {
        if (run.tripped) return;
        const chunk = mine.slice(i, i + TRIAGE_UNITS_PER_ITEM);
        const statementsIn = chunk.flatMap((u) => [
          ...seenBeforeStatements(u, input.store, odd === null ? {} : { oddities: odd.rows }),
          ...firstUseStatements(u, input.store),
        ]);
        const findings = chunk.flatMap((u) =>
          u.findings.flatMap((id) => {
            const f = input.store.findings.get(id);
            return f === undefined ? [] : [f as Finding];
          }),
        );
        const payload = buildPayload({
          job: "triage",
          store: input.store,
          table: input.table,
          principals: input.table.size,
          findings,
          entities: [],
          statements: statementsIn.map((s) => triageStatementModel(s, input.table)),
          units: chunk.map((u) => unitModel(u, input.table)),
          rng: input.rng,
        });
        const checks = new InvestigateChecks(input.store, input.table, payload.closure, payload.statements.size);
        const release = router.use({
          query: async (q, closure) => checks.saw(await query(q, closure)),
          read: () => Promise.resolve({ ok: false }),
          check: async (claim) => checks.check(claim),
        });
        let out: Awaited<ReturnType<AgentRun["item"]>>;
        try {
          out = await run.item({ job: "triage", role, model, mode: "tool", payload });
        } finally {
          release();
        }
        triaged += chunk.length;
        const statements = new Map<string, TriageStatement>();
        statementsIn.forEach((s, k) => {
          const id = `s${k + 1}`;
          statements.set(id, { ...s, id });
        });
        const kept = new Set(out.output.statements.map((s) => s.id));
        const claims = new Map(
          checks
            .recorded()
            .filter(({ id }) => kept.has(id))
            .map(({ id, statement }) => [id, statement]),
        );
        for (const [id, s] of claims) statements.set(id, checkedTriageStatement(id, s, input.store));
        const triageRefuter: TriageRefuterPorts | null =
          refute === null
            ? null
            : {
                converse: (body) => refute(TriageRefuterReply, body),
                query: (q, closure) => query(q, closure),
                check: async (claim) => checks.probe(claim),
              };
        for (const [k, u] of chunk.entries()) {
          if (run.tripped) return;
          const uid = `u${k + 1}`;
          const judged = await judgeUnit(
            {
              unit: u,
              store: input.store,
              statements,
              claims,
              calls: out.output.verdicts.filter((v) => v.unit === uid),
              proposals: out.output.proposals,
              cases: membership,
              proposals_allowed: input.policy.proposals.includes("suppress"),
            },
            triageRefuter,
          );
          if (judged.refuter_off) selfCodes.add("AGENT_REFUTER_UNAVAILABLE");
          if (judged.verdict !== null) {
            const cited = judged.verdict.because.flatMap((id) => {
              const s = statements.get(id);
              return s === undefined ? [] : [s];
            });
            verdicts.push({ verdict: judged.verdict, statements: cited });
            if (judged.verdict.call === "escalate") for (const f of u.findings) escalated.add(f);
          }
          proposals.push(...judged.proposals);
        }
      }
    }
  };

  const runInvestigate = async (): Promise<void> => {
    const picks = select(escalated).picks;
    for (const pick of picks) {
      if (run.tripped || budget.remainingWallMs() <= 0) return;
      const c = byCase.get(pick.case_id);
      if (c === undefined) continue;
      const resolve: ResolveContext = { ...input.resolve, urgency: pick.urgency, closure: new Set() };
      const product = await investigateCase(c, pick, {
        run,
        router,
        store: input.store,
        table: input.table,
        principals: input.table.size,
        rng: input.rng,
        model: (role) => {
          const m = activeModel(role);
          return m === null ? null : { model: m, mode: "tool" };
        },
        tools: (): CaseToolPorts => {
          const ex = new FollowupExecutor({
            ports: input.followup,
            budget,
            store: input.store,
            table: input.table,
            resolve,
            case_id: pick.case_id,
          });
          executors.push(ex);
          return { query, read: (r, closure) => ex.read(r, closure) };
        },
        lexicon: input.lexicon,
        refuter: refute === null ? null : { converse: (body) => refute(RefuterReply, body, pick.case_id) },
        code_only_prior: codeOnlyPrior,
      });
      if (product.refuter.off !== null) selfCodes.add("AGENT_REFUTER_UNAVAILABLE");
      if (product.checker_defects > 0) selfCodes.add("CHECKER_DEFECT");
      products.push(product);
    }
  };

  const runHunt = async (): Promise<void> => {
    const model = activeModel("hunt");
    if (paused?.has("hunt")) return;
    const rows = odd?.rows ?? [];
    const done: boolean[] = [];
    for (const row of rows) {
      if (run.tripped || budget.remainingWallMs() <= 0) break;
      const out = await huntRow(row, {
        run,
        router,
        store: input.store,
        table: input.table,
        principals: input.table.size,
        rng: input.rng,
        model: model === null ? null : { model, mode: "tool" },
        tools: (): CaseToolPorts => {
          // A hunt is never an attack: no targeted read (followup.ts urgency).
          const ex = new FollowupExecutor({
            ports: input.followup,
            budget,
            store: input.store,
            table: input.table,
            resolve: { ...input.resolve, urgency: "suspected" },
          });
          executors.push(ex);
          return { query, read: (r, closure) => ex.read(r, closure) };
        },
        refuter: refute === null ? null : { converse: (body) => refute(TriageRefuterReply, body) },
        earlier: input.earlier,
        keyOf: (h) => input.keyOf(h) as KeyedHash | undefined,
      });
      if (out.refuter_off && out.bar?.passed === true) selfCodes.add("AGENT_REFUTER_UNAVAILABLE");
      if (out.lead !== null && input.policy.proposals.includes("lead")) leads.push(out.lead);
      done.push(itemFinished(out.result, run.tripped));
    }
    finished.hunt = allFinished(done, rows.length);
  };

  // HARDEN's code: the fix templates (render/fix-templates.ts), the one setting it may tighten and code's replay for
  // it, and the rank's exploit evidence (findings in a case).
  const rankCtx: RankContext = { exploited: input.records.flatMap((r) => r.case.findings) };
  const tighten: TightenCatalog = {
    settings: ["rules.shadow_days"],
    tighter: (setting, value) =>
      setting === "rules.shadow_days" && Number.isInteger(value) && value >= 1 && value < input.shadow_days,
    replay: (setting, value) =>
      setting === "rules.shadow_days" ? shadowReplay(input.store, input.now(), value) : null,
  };
  const runHarden = async (): Promise<void> => {
    if (!input.policy.proposals.includes("harden")) return;
    const model = activeModel("hunt");
    if (paused?.has("hunt")) return;
    const out = await hardenItem({
      run,
      router,
      store: input.store,
      table: input.table,
      principals: input.table.size,
      rng: input.rng,
      model: model === null ? null : { model, mode: "tool" },
      tools: (): CaseToolPorts => ({ query, read: () => Promise.resolve({ ok: false }) }),
      fixes: { ids: FIX_TEMPLATE_IDS, covers: (t, f) => fixCovers(t, f) },
      tighten,
      rank: rankCtx,
    });
    hardenRows.push(...out.rows.map((r) => withVulnFix(r, input.store, input.vulns)));
    finished.harden = itemFinished(out.result, run.tripped);
  };

  // the Fix-now units' looks, code-only canned questions of the sealed store, within the day's five and the step's
  // wall; none in attack mode.
  const vulnChecks: VulnCheckRecord[] = [];
  const vulnLooks = (): void => {
    const vulns = input.vulns;
    if (vulns === undefined) return;
    const picks = selectVulnInvestigations({
      units: vulns.units.map((u) => u.ref),
      attack: attack.on,
      done_today: vulns.done_today,
    });
    const byKey = new Map(vulns.units.map((u) => [u.ref.key, u]));
    for (const p of picks) {
      if (run.tripped || input.now() >= wallEnd) break;
      const u = byKey.get(p.unit.key);
      if (u === undefined) continue;
      const { checked, not_run } = runCannedQueries(input.store, {
        resource: p.unit.resource,
        ...(p.unit.role === undefined ? {} : { role: p.unit.role }),
      });
      vulnChecks.push({ unit: u.id, sentence: cardChecks(checked, not_run, null).sentence });
    }
  };

  const wallEnd = input.now() + cap;
  vulnLooks();
  if (input.converse !== null) {
    for (const job of schedule.jobs) {
      if (run.tripped) break;
      if (job === "triage") await runTriage();
      else if (job === "investigate") await runInvestigate();
      else if (job === "hunt") await runHunt();
      else if (job === "harden") await runHarden();
      else unbuilt += 1;
    }
    // TRIAGE's code-confirmed escalations join the bar even when no case was over it before TRIAGE ran.
    if (!run.tripped && !schedule.jobs.includes("investigate") && escalated.size > 0) await runInvestigate();
  }

  // The evidence the follow-up reads added, as one addendum.
  const events = new Map<string, AgentsAddendum["events"][number]>();
  const evidence = new Map<string, AgentsAddendum["evidence"][number]>();
  for (const ex of executors) {
    const a = ex.addendum();
    for (const e of a.events) events.set(e.tid, e);
    for (const r of a.evidence) evidence.set(r.eid, r);
  }
  const addendumBody = {
    events: [...events.values()].sort((a, b) => (a.tid < b.tid ? -1 : 1)),
    evidence: [...evidence.values()].sort((a, b) => (a.eid < b.eid ? -1 : 1)),
  };
  const addendumSha =
    addendumBody.events.length + addendumBody.evidence.length === 0 ? null : sha256Hex(JSON.stringify(addendumBody));
  if (addendumSha !== null) run.setAddendumHash(addendumSha);

  if (budget.budgetReached()?.code === AGENT_BUDGET_REACHED) selfCodes.add("AGENT_BUDGET_REACHED");
  for (const code of run.selfCodes()) if (code === AGENT_CANARY_HIT) selfCodes.add("AGENT_CANARY_HIT");
  const tripped = run.tripped;
  const narratives: NarrativeRender[] = tripped
    ? []
    : products
        .filter((p) => p.narrative.length > 0)
        .slice(0, 12)
        .map((p) => ({
          case_id: p.case_id as NarrativeRender["case_id"],
          sentences: p.narrative.slice(0, 12).map((s) => ({ text: s.text, cites: [...s.cites] })),
        }));
  const shown: ShownNarrative[] = tripped
    ? []
    : products
        .filter((p) => p.narrative.length > 0)
        .slice(0, 12)
        .map((p) => ({
          case_id: p.case_id,
          sentences: p.narrative
            .slice(0, 12)
            .map((s, k) => ({ parts: [...s.parts], refs: [...(p.narrative_refs[k] ?? [])] })),
        }));
  const unitFindings = new Map(units.units.map((u) => [u.key, u.findings]));
  const triage: TriageIn[] = tripped
    ? []
    : verdicts.map(({ verdict: v }) => ({
        unit_key: v.unit_key,
        findings: [...(unitFindings.get(v.unit_key) ?? [])],
        call: v.call,
        fact: v.fact,
        contested: v.contested,
      }));
  const memory: AgentMemory | null = (() => {
    try {
      return buildAgentMemory({
        run_id: input.run_id,
        day: input.day,
        verdicts: tripped ? [] : verdicts,
        proposals: tripped ? [] : proposals,
        cases: input.records.map((r) => ({
          case_id: r.case.case_id,
          actors: r.case.actors.map((a) => a.value as string),
          lineage_keys: byCase.get(r.case.case_id)?.seed.lineage_keys ?? [],
          tooling: [],
          outcome: r.case.status,
        })),
        dispositions: [],
        accused: input.records
          .filter((r) => r.case.status === "active_attack")
          .flatMap((r) => byCase.get(r.case.case_id)?.seed.lineage_keys ?? []),
        accused_prev: input.accused_prev,
        code_only: codeOnlyFresh,
        code_only_prev: input.code_only_prev === "unread" ? [] : input.code_only_prev,
        resolve: input.keyOf,
      });
    } catch {
      return null;
    }
  })();
  const block = { ...run.block(), attack_mode: { on: attack.on, quiet_ticks: attack.quiet_ticks } };
  return {
    attack,
    result: {
      v: 1,
      run_id: input.run_id,
      block,
      spend: (() => {
        const day = budget.dayBlock();
        return {
          usd: budget.snapshot().run.usd,
          gb: day.gb,
          ...(day.custom_usd > 0 ? { custom_usd: day.custom_usd } : {}),
          ...(day.vuln_usd > 0 ? { vuln_usd: day.vuln_usd } : {}),
        };
      })(),
      canary_hits: run
        .canaryHits()
        .map((h) => ({ subject: "agents" as const, kind: h.kind }))
        .slice(0, 16),
      self_codes: [...selfCodes].sort(),
      memory,
      narratives,
      plans_extended: [],
      lane_watch:
        lane === null ? null : { case_ids: [...lane.case_ids] as never, lineage_keys: [...lane.lineage_keys] },
      leads: tripped ? [] : leads.slice(0, LEADS_KEPT_MAX).map(leadRecordOf),
      // TRIAGE's suppression rows join HARDEN's, all in code's order.
      harden: tripped
        ? []
        : rankRows([...hardenRows, ...suppressionRows(proposals, input.store, rankCtx, input.keyOf)])
            .flatMap((r) => {
              const ok = HardenRecord.safeParse(r);
              return ok.success ? [ok.data] : [];
            })
            .slice(0, HARDEN_ROWS_KEPT_MAX),
      ...(vulnChecks.length === 0 ? {} : { vuln_checks: vulnChecks }),
      schedule: (() => {
        const mark = scheduleMarkOf(at, input.prev_step, {
          harden: finished.harden,
          hunt: finished.hunt && span !== null ? span.window : null,
          closed: input.records.flatMap((r) => (r.case.status === "closed" ? [r.case.case_id] : [])),
        });
        return { ...mark, at: mark.at as IsoDateTime, closed: mark.closed as Sha256Hex[] };
      })(),
      ...(denied.size === 0
        ? {}
        : {
            denied: MODEL_ROLES.flatMap((role) =>
              denied.has(role) ? [{ role, code: denied.get(role) as AgentDeniedCode }] : [],
            ),
          }),
    },
    addendum: { ...addendumBody, sha256: addendumSha },
    lane,
    shown,
    triage,
    counts: {
      jobs: schedule.jobs,
      held: schedule.held,
      unbuilt,
      investigated: products.filter((p) => p.agent.investigated).length,
      triaged,
    },
  };
}

export { ATTACK_MODE_OFF };

// The stops after which an item did its work; a ceiling, a canary or a provider error cut it short.
const FINISHED_STOPS: ReadonlySet<string> = new Set(["done", "turn_limit", "no_new_work"]);

/** True when every one of a job's items ran, each to its end. */
export function allFinished(done: readonly boolean[], items: number): boolean {
  return done.length === items && done.every((d) => d);
}

/**
 * True when a job's item ran to its end: its stop is one of those, or it made no call for a reason of its own (no model
 * for its role, nothing to look at) rather than a trip.
 */
export function itemFinished(result: { readonly stop: string } | null, tripped: boolean): boolean {
  return !tripped && (result === null || FINISHED_STOPS.has(result.stop));
}

/**
 * A HARDEN row that names a vulnerability template gets the typed fix of the unit its findings cite, when that unit's
 * fix is of the same template; otherwise the row keeps no fix fields and renders nothing (never a model's version).
 */
export function withVulnFix(row: HardenRow, store: EvidenceStore, vulns: AgentsVulnInput | undefined): HardenRow {
  if (row.template === undefined || !isVulnFixTemplate(row.template) || vulns === undefined) return row;
  const cited = new Set(row.findings.flatMap((f) => store.findings.get(f)?.evidence.map((e) => e.ref) ?? []));
  const unit = vulns.units.find((u) => u.fix?.template === row.template && u.eids.some((e) => cited.has(e)));
  const fix = unit?.fix === undefined || unit.fix === null ? null : VulnFixRecord.safeParse(unit.fix);
  return fix?.success === true ? { ...row, vuln_fix: fix.data } : row;
}
