import type { CaseId, CaseSeeds } from "../../intel/cases.js";
import {
  type CaseInvestigation,
  investigateCase,
  PHASE_A_LIMITS,
  type PhaseALimits,
  type PhaseAResult,
  type PhaseASpent,
  type PhaseAStop,
  phaseASignals,
} from "../../intel/playbook.js";
import { buildEvidenceStore, type EvidenceStore, StoreBuildError } from "../../intel/store.js";
import type { Span } from "../../obs/telemetry.js";
import { signedDefendCalls } from "../../rules/shared/defend-acts.js";
import { deployIdentityOf, deploymentCalls } from "../../rules/shared/deployment.js";
import { readEndOf, selfPrincipals } from "../analyse.js";
import type { Composition } from "../composition.js";
import { compositionOf, eventFamiliesOf, hasComposition } from "../composition.js";
import { keyedDefendSessions } from "../defend-own.js";
import type { StepOps } from "../exit.js";
import { holdTheSeal, sealOf } from "../freeze.js";
import { inOwnHandles, runHeldHandles } from "../held-handles.js";
import type { RunArtifacts, Stage, StageOutcome, StepContext } from "../lifecycle.js";
import { readsOf } from "../trail-source.js";
import { runSeeds, setInvestigation, watchingOf } from "./common.js";

// Step 8: investigate, phase A.

// The run's phase A result and the store it read are held in the shared module (common.ts), for the cases step.
export { investigationOf } from "./common.js";

export interface PhaseARun {
  readonly store: EvidenceStore;
  readonly seeds: CaseSeeds;
  // The run's clock in ms, read only to hold the wall between cases; nothing decided depends on it.
  readonly now: () => number;
  // The wall left to phase A, never more than PHASE_A_LIMITS.wall_ms.
  readonly wall_ms?: number;
  readonly limits?: Partial<PhaseALimits>;
}

/**
 * Phase A over the run's ranked case seeds (src/intel/playbook.ts investigateCase per case), holding the wall between
 * cases.
 */
export function runPhaseA(input: PhaseARun): PhaseAResult {
  const limits = { ...PHASE_A_LIMITS, ...input.limits };
  const wall = Math.min(input.wall_ms ?? limits.wall_ms, limits.wall_ms);
  const start = input.now();
  const cases: CaseInvestigation[] = [];
  const left: CaseId[] = [];
  let spent: PhaseASpent = { rows: 0, checks: 0 };
  let stopped: PhaseAStop | null = null;
  let defects = 0;
  for (const seed of input.seeds.cases) {
    if (stopped === null && input.now() - start >= wall) stopped = "wall";
    if (stopped !== null) {
      left.push(seed.case_id);
      continue;
    }
    const out = investigateCase(seed, input.store, spent, limits);
    cases.push(out.investigation);
    spent = out.spent;
    stopped = out.stopped;
    defects += out.defects;
  }
  return {
    store_sha256: input.store.store_sha256,
    cases_considered: input.seeds.cases.length + input.seeds.skipped.length,
    cases_investigated: cases.length,
    cases_skipped: [...input.seeds.skipped, ...left],
    row_visits: spent.rows,
    checks: spent.checks,
    wall_ms: Math.max(0, input.now() - start),
    stopped,
    defects,
    cases,
  };
}

/** What phase A spent of its row budget, as the step reports it. */
export function phaseAOps(r: Pick<PhaseAResult, "row_visits">): StepOps[] {
  return [{ budget: "phase_a_rows", used: r.row_visits, limit: PHASE_A_LIMITS.row_visits }];
}

/** The telemetry record's `intel.phase_a` block. */
export function phaseATelemetry(r: PhaseAResult): {
  cases: number;
  skipped: number;
  row_visits: number;
  wall_ms: number;
} {
  return { cases: r.cases_investigated, skipped: r.cases_skipped.length, row_visits: r.row_visits, wall_ms: r.wall_ms };
}

/**
 * Phase A as a child span of the `investigate` step span (OBSERVABILITY-FIT 1.4): its row visits against its row
 * budget, its wall as its duration, `breached` when the budget or the wall ended it.
 */
export function phaseASpan(
  r: PhaseAResult,
  at: { span_id: string; parent: string | null; start_ms: number; wall_ms?: number },
): Span {
  return {
    span_id: at.span_id,
    parent: at.parent,
    kind: "phase",
    name: "investigate.phase_a",
    start_ms: at.start_ms,
    dur_ms: r.wall_ms,
    status: r.stopped === null ? "ok" : "breached",
    attrs: { row_visits: r.row_visits, ops_used: r.row_visits, ops_limit: PHASE_A_LIMITS.row_visits },
  };
}

function storeOf(ctx: StepContext, a: RunArtifacts, c: Composition): EvidenceStore {
  const now = new Date(ctx.run.clock.now()).toISOString();
  const end = c.window?.[1];
  const horizon = readEndOf(c, now);
  const plan = a.plan;
  const families = eventFamiliesOf(c.eventScopes);
  const config = ctx.run.config;
  // The same proof the rules read (rules/shared/deployment.ts), so the case seeds and the checks hold it too.
  const deploy =
    plan === undefined || plan === null
      ? null
      : deployIdentityOf({
          hub_account: plan.hub_account,
          ...selfPrincipals(config, plan, c.keyed, c.deployRoleGeneration),
        });
  return buildEvidenceStore({
    run_id: ctx.run.run_id,
    profile: ctx.run.config.config.scan.profile,
    aws_now: now,
    horizon,
    evidence: a.evidence,
    events: a.events,
    findings: a.findings.map((f) => inOwnHandles(f, runHeldHandles(c, a), c.made)),
    history: { baseline: c.baselineBoard?.findings ?? [], resolved: c.resolved },
    aggregates: c.roll?.aggregates ?? null,
    coverage: {
      receipts: a.receipts,
      event_reads: readsOf(c),
      controls: [...(plan?.controls ?? []), ...a.controls],
      regions_by_account: plan?.regions_by_account ?? {},
      clusters: plan?.clusters ?? [],
      ...(families === undefined ? {} : { event_families: families }),
    },
    watching_since: watchingOf(c, config.config.scan.profile, end ?? horizon),
    // The install's own work, proven by a record: its deployment, and the calls Defend made under an act a person
    // signed (the undo ledger's sessions). Neither joins, grows, anchors or signals a case.
    deployment: [
      ...deploymentCalls(a.events, deploy, horizon),
      ...signedDefendCalls(a.events, { self_defend_sessions: keyedDefendSessions(c.defend?.sessions, c.keyed) }),
    ],
  });
}

function investigate(ctx: StepContext, a: RunArtifacts): StageOutcome {
  const c = compositionOf(a);
  let store: EvidenceStore;
  try {
    store = storeOf(ctx, a, c);
  } catch (e) {
    // The sealed records did not build a store: nothing is investigated, and the log says why by its closed code.
    if (!(e instanceof StoreBuildError)) throw e;
    ctx.log.error("investigate.store_refused", { code: e.code });
    return {};
  }
  const seeds = runSeeds(store, a.groups, c.jewelReach);
  const result = runPhaseA({
    store,
    seeds,
    now: () => ctx.run.clock.now(),
    wall_ms: Math.max(0, Math.min(PHASE_A_LIMITS.wall_ms, ctx.deadline.remaining())),
  });
  setInvestigation(c, { result, store });
  const account = a.plan?.hub_account;
  if (account !== undefined) c.signals.push(...phaseASignals(result, account));
  ctx.log.info("investigate.finished", {
    cases: result.cases_considered,
    investigated: result.cases_investigated,
    skipped: result.cases_skipped.length,
    row_visits: result.row_visits,
    checks: result.checks,
    defects: result.defects,
    wall_ms: result.wall_ms,
    stopped: result.stopped ?? "none",
  });
  return { ops: phaseAOps(result) };
}

// Holds the seal first: a run that changed after it is FAILED and not investigated; a run never sealed (its rules step
// failed) has nothing to investigate.
export function stage(): Stage {
  return (ctx, a) => {
    if (!hasComposition(a)) return Promise.resolve({});
    const held = holdTheSeal(ctx, a);
    if (held.state === "FAILED" || sealOf(compositionOf(a)) === null) return Promise.resolve(held);
    return Promise.resolve({ ...held, ...investigate(ctx, a) });
  };
}
