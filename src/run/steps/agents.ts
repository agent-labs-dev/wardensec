import { previousAttackMode } from "../../agent/attack-mode.js";
import { NO_PREVIOUS_STEP } from "../../agent/jobs/schedule.js";
import { routeProofOf, withRouteProof } from "../../agent/memory.js";
import { type AgentPolicy, agentPolicyOf } from "../../agent/policy.js";
import type { RuntimePorts } from "../../agent/runtime.js";
import { defendOn } from "../../authority/kernel/defend-on.js";
import { agentDeniedSentence, signedLanePauseSentence } from "../../console/words/agents.js";
import type { EarlierCase } from "../../intel/leads.js";
import { loadNarrativeLexicon } from "../../llm/narrative-lexicon.js";
import {
  type DaySpend,
  dayStartMs,
  deriveDaySpend,
  loadModelPrices,
  type ModelPrices,
  utcDayKey,
} from "../../llm/spend.js";
import { readTrip, type TripState } from "../../llm/trip.js";
import type { AccusedKey, CodeOnlyMark, RouteProofMark } from "../../model/agent-memory.js";
import { AGENTS_RESULT_SELF_CODES, type AgentDeniedRecord, type AgentsResult } from "../../model/agents-result.js";
import { routeOf } from "../../model/bedrock-serving.js";
import type { ModelRole, ModelsLock } from "../../model/config.js";
import type { Read } from "../../model/estate-read.js";
import { modelLabel } from "../../model/model-choice.js";
import { signedModelRuleDeclared } from "../../model/scanner-route.js";
import { watchesEmber } from "../../normalise/ember-observation.js";
import { errorInfo } from "../../obs/errors.js";
import type { LedgerWindow } from "../../state/ledger.js";
import { readAgentMemory } from "../../state/persist.js";
import { iamEntityReader } from "../agents/iam-read.js";
import { installedLanesOf, installedModelConverse } from "../agents/installed-models.js";
import { type AgentGrant, openAgentModel, readAgentGrant, runFollowupPorts, takeFlight } from "../agents/ports.js";
import {
  hitsOwed,
  markStarted,
  type PreviousStepRead,
  readPreviousStep,
  sealResult,
  stoppedResult,
  writeAgentsAddendum,
  writeAgentsResult,
} from "../agents/result.js";
import { type PriorProof, proveRoute, type RouteProofAnswer, routeProofSelfCodes } from "../agents/route-proof.js";
import { signedLaneUsage } from "../agents/signed-model-state.js";
import { AGENTS_WRITE_RESERVE_MS, type AgentsStepInput, modelFor, runAgentsStep } from "../agents/step.js";
import { agentsVulnInput, agentsVulnUnits, vulnLooksToday } from "../agents/vulns-input.js";
import { inventoryOf, k8sIdentitiesOf, subjectAccountOf } from "../case-targets.js";
import { eventContextFor } from "../collect.js";
import { compositionOf, hasComposition } from "../composition.js";
import type { RunArtifacts, Stage, StageOutcome, StepContext } from "../lifecycle.js";
import {
  type AgentDenied,
  type AgentsSetting,
  type AgentsWork,
  agentsSettingOf,
  agentsToday,
  currentPlansOf,
  fullSnapshotStoreOf,
  writeLiveSnapshot,
} from "../live-snapshot.js";
import { agentsLoggingFor } from "../posture-live.js";
import { recordedPqReadiness } from "../pq-readiness-record.js";
import { recordedRiskRanking } from "../risk-ranking.js";
import { scanReadPass } from "../scan-read.js";
import { casePublicationHeld, casesOf, investigationOf, priorAgentsOf, runSeeds, type StageDeps } from "./common.js";

// The agents step.
export * from "../agents/followup.js";

const ROLES: readonly ModelRole[] = ["lead", "triage", "hunt", "refuter"];

function pricesOrNull(): ModelPrices | null {
  try {
    return loadModelPrices();
  } catch {
    return null;
  }
}

// the trip as this record says it: time-boxed, resuming by itself at `until`.
function tripRecord(t: Exclude<TripState, { kind: "clear" }>): NonNullable<AgentsResult["trip"]> {
  return t.kind === "tripped"
    ? { kind: "tripped", tripped_by: t.tripped_by, until: new Date(t.until_ms).toISOString() }
    : { kind: "unknown" };
}

async function agents(deps: StageDeps, ctx: StepContext, a: RunArtifacts): Promise<StageOutcome> {
  const c = compositionOf(a);
  const config = ctx.run.config;
  const store = c.store;
  const inv = investigationOf(c);
  const cases = casesOf(c);
  if (store === null || inv === null || cases === null || config.config.scan.profile !== "full") return {};
  const now = (): number => ctx.run.clock.now();
  const startMs = now();
  const keyed = c.keyed;
  const leave = async (body: Omit<AgentsResult, "mac">): Promise<void> => {
    try {
      await writeAgentsResult(store, sealResult(body, keyed));
    } catch (e) {
      ctx.log.error("agents.write_failed", { code: "AGENTS_RESULT", error: errorInfo(e) });
    }
  };
  // Before any way out of this step, agents off included: every stop below carries them. A write that fails loses
  // nothing, because the next run finds the unread record again from the ledger (result.ts readUnchainedAgents).
  const owed = await hitsOwed(
    { store, ledger: c.ledger, head: c.heads?.head ?? null, keyed, nowMs: startMs },
    priorAgentsOf(c),
  );
  const basePolicy = agentPolicyOf(config, ctx.run.home_region);
  const installed =
    config.installedScanner && config.installedModelLock !== undefined && a.hub !== undefined && c.authority !== null
      ? installedLanesOf(ctx, a.hub, c.authority.state, basePolicy, config.installedModelLock)
      : null;
  const lock = installed?.lock ?? config.models;
  const policy = installed?.policy ?? basePolicy;
  if (lock === undefined || (!ROLES.some((r) => modelFor(policy, lock, r) !== null) && !installed?.pauses.size)) {
    // With no model to stop, a record that still cannot be read stays unread for the next run, never a guessed hit.
    if (owed !== null && !owed.assumed) {
      ctx.log.warn("agents.tripped", { code: "AGENT_CANARY_HIT" });
      await leave(stoppedResult(ctx.run.run_id, [], owed));
    }
    ctx.log.info("agents.finished", { ran: false, jobs: 0, investigated: 0, triaged: 0, steps_added: 0 });
    return { note: "agents_off" };
  }
  const seams = deps.agents ?? {};
  const flight = await (seams.flight?.(ctx, a) ?? takeFlight(store, ctx.run.run_id, startMs));
  const day = utcDayKey(new Date(startMs));
  if (!flight.ok) {
    ctx.log.warn("agents.skipped", { code: "AGENT_STEP_SKIPPED" });
    const skipped = stoppedResult(ctx.run.run_id, ["AGENT_STEP_SKIPPED"], owed);
    await writeAgentsResult(store, sealResult(skipped, keyed)).catch(() => undefined);
    return { note: "AGENT_STEP_SKIPPED" };
  }

  const head = a.ledger ?? null;
  // this run's own record, just written: the only head the walk may take as its first link unread.
  const own = { ownHead: head !== null && head.run_id === ctx.run.run_id };
  let daySpend: DaySpend = { ok: false };
  // the looks today's earlier runs made; unknown (no looks) until the day's window reads.
  let vulnLooks = Number.NaN;
  let accusedPrev: readonly AccusedKey[] = [];
  // INT 3.3 across ticks: the code-only ids the memory carried; unread (every case code-only) until it is read.
  let codeOnlyPrev: readonly CodeOnlyMark[] | "unread" = "unread";
  let earlier: EarlierCase[] = [];
  let proofPrev: PriorProof = "unread";
  // What earlier steps finished; unread (every job due) until the ledger window reads.
  let prevStep: PreviousStepRead = { kind: "unread", prev: NO_PREVIOUS_STEP };
  const ledger = c.ledger;
  if (ledger !== null) {
    try {
      const today = await scanReadPass("agents_reads", () => ledger.chainedSince(head, dayStartMs(startMs), own));
      daySpend = deriveDaySpend(today, startMs);
      vulnLooks = await vulnLooksToday(store, today, ctx.run.run_id);
    } catch (e) {
      ctx.log.warn("agents.ledger.unread", { error: errorInfo(e) });
    }
    let month: LedgerWindow | null = null;
    try {
      month = await scanReadPass("agents_reads", () => ledger.chainedSince(head, startMs - 30 * 86_400_000, own));
      const memory = await readAgentMemory(
        store,
        month.records.map((r) => r.record),
        new Date(startMs),
      );
      accusedPrev = memory.accused;
      codeOnlyPrev = memory.code_only;
      proofPrev = routeProofOf(memory.memories);
      earlier = memory.memories.flatMap((m) =>
        m.cases.map((k) => ({
          case_id: k.case_id,
          lineage_keys: k.lineage_keys,
          tooling: k.tooling,
          outcome: k.outcome,
        })),
      );
    } catch (e) {
      ctx.log.warn("agents.ledger.unread", { error: errorInfo(e) });
    }
    if (month !== null) prevStep = await readPreviousStep(store, month, ctx.run.run_id, keyed, startMs);
  }

  // The hub's grant before the trip: a hub that grants no model is agents off, said plainly, never a trip or an
  // AGENT_NO_ACCESS the operator has to decode.
  let granted: Read<AgentGrant> | null = null;
  try {
    granted =
      installed !== null || seams.converse !== undefined
        ? ((await seams.grant?.(ctx, a)) ?? null)
        : a.hub === undefined
          ? null
          : await readAgentGrant(ctx, a.hub);
  } catch (e) {
    ctx.log.warn("agents.grant.unread", { error: errorInfo(e) });
    granted = null;
  }
  if (granted?.ok === false) ctx.log.warn("agents.grant.unread", { reason: "not_read" });
  if (granted?.ok === true && granted.value.models.length === 0) {
    ctx.log.warn("agents.no_access", { code: "AGENT_NO_MODEL_GRANTED" });
    const body = stoppedResult(ctx.run.run_id, ["AGENT_NO_MODEL_GRANTED"], owed);
    await leave(body);
    await writeAgentsSnapshot(ctx, a, { result: body, narratives: [], triage: [] });
    return { note: "AGENT_NO_MODEL_GRANTED" };
  }

  // (W03): before any model call, the trip derived from the chained ledger window by the run's clock (AWS time).
  const trip: TripState =
    c.ledger !== null && a.ledger === undefined
      ? { kind: "unknown" }
      : await readTrip(c.ledger, head, [], startMs, own);
  if (trip.kind !== "clear") {
    const tripped = trip.kind === "tripped";
    ctx.log.warn("agents.tripped", { code: tripped ? "LLM_TRIPPED" : "LLM_TRIP_UNKNOWN" });
    const body = stoppedResult(ctx.run.run_id, tripped ? ["LLM_TRIPPED"] : [], owed, tripRecord(trip));
    await leave(body);
    await writeAgentsSnapshot(ctx, a, { result: body, narratives: [], triage: [] });
    return { note: tripped ? "LLM_TRIPPED" : "LLM_TRIP_UNKNOWN" };
  }

  if (owed !== null) {
    ctx.log.warn("agents.tripped", { code: "AGENT_CANARY_HIT" });
    // The ledger does not hold these hits yet, so no trip has a date: the next run chains them and names it.
    const body = stoppedResult(ctx.run.run_id, [], owed, { kind: "unknown" });
    await leave(body);
    await writeAgentsSnapshot(ctx, a, { result: body, narratives: [], triage: [] });
    return { note: "AGENT_CANARY_HIT" };
  }

  const ids = [...new Set(ROLES.flatMap((r) => modelFor(policy, lock, r) ?? []))];
  let converse: RuntimePorts["converse"] | null = null;
  let installedAccessCheck: AgentsStepInput["probe"];
  let grant: Read<AgentGrant> | null = null;
  try {
    if (installed !== null && a.hub !== undefined) {
      const opened = await installedModelConverse(ctx, a.hub, installed, store, seams.installed);
      converse = opened?.converse ?? null;
      installedAccessCheck = opened?.probe;
    } else if (seams.converse !== undefined) {
      converse = await seams.converse(ctx, a, ids);
      grant = (await seams.grant?.(ctx, a)) ?? null;
    } else if (a.hub !== undefined) {
      // The session follows the hub's grant as the hub stack wrote it, both lists, on the hub's own Bedrock Runtime
      // endpoint when it has one; an unread grant, or an endpoint whose name is not read, opens no session.
      const path = await openAgentModel(ctx, a.hub, granted === null ? {} : { grant: granted });
      grant = path.grant;
      converse = path.converse;
      if (!path.endpoint.ok) ctx.log.warn("agents.no_access", { code: "AGENT_ENDPOINT_UNREAD" });
      else if (converse === null) ctx.log.warn("agents.no_access", { code: "AGENT_NO_ACCESS" });
    }
  } catch (e) {
    ctx.log.warn("agents.no_access", { code: "AGENT_NO_ACCESS", error: errorInfo(e) });
  }
  const plan = a.plan;
  const followup =
    seams.followup?.(ctx, a) ??
    (a.hub === undefined || plan === undefined
      ? null
      : runFollowupPorts({
          ctx,
          hub: a.hub,
          events: () => eventContextFor(ctx, c, plan),
          keyed,
          inventory: inventoryOf(c),
          // the run's stored events, the event window persist_post wrote into the snapshot.
          stored: () => a.events,
          accountOf: subjectAccountOf(c),
          iamEntity: iamEntityReader({
            ctx,
            keyed: c.keyed,
            handles: c.handles,
            accountsOfKey: (k) => {
              const a = subjectAccountOf(c)({ key: "AccessKeyId", value: k });
              return a === null ? [] : [a];
            },
            hub: a.hub.account,
          }),
        }));
  if (followup === null) return { note: "agents_no_hub" };

  // Before the first model call: a run that started its model and leaves no record is chained as the worst case
  // (result.ts readPriorAgents). A marker that cannot be written means no model call at all.
  try {
    await markStarted(store, ctx.run.run_id, now());
  } catch (e) {
    ctx.log.error("agents.write_failed", { code: "AGENTS_STARTED", error: errorInfo(e) });
    return { note: "AGENTS_STARTED_UNWRITTEN" };
  }

  // Before the first model call; an open grant leaves the run rules-only.
  let proof: RouteProofAnswer | null = null;
  if (converse !== null && grant?.ok === true) {
    proof = await proveRoute({
      grant: grant.value,
      hubRegion: ctx.run.home_region,
      runId: ctx.run.run_id,
      prior: proofPrev,
      converse,
    });
    converse = proof.converse;
    if (proof.fresh) {
      if (proof.mark.outcome === "held")
        ctx.log.info("agents.route_proof", { outcome: proof.mark.outcome, code: proof.mark.code });
      else ctx.log.warn("agents.route_proof", { outcome: proof.mark.outcome, code: proof.mark.code });
    }
  }

  const ran = await runAgentsStep({
    ...(installedAccessCheck ? { probe: installedAccessCheck } : {}),
    run_id: ctx.run.run_id,
    day,
    now,
    policy,
    lock,
    prices: seams.prices ? seams.prices() : pricesOrNull(),
    daySpend,
    prevAttack: previousAttackMode(head?.agents),
    store: inv.store,
    // The seeds the cases step built its records from, rebuilt from the same sealed store and groups.
    seeds: runSeeds(inv.store, a.groups, c.jewelReach).cases,
    investigations: inv.result.cases,
    records: cases.cases,
    table: c.handles,
    rng: deps.handleRng ?? Math.random,
    canaries: c.canaries,
    converse,
    followup,
    resolve: {
      lookup: (h) => c.handles.expand(h)?.text as string | undefined,
      // the identities the run's own Kubernetes inventory names (case-targets.ts k8sIdentitiesOf).
      k8s_identities: k8sIdentitiesOf(c),
      embers: { has: (v: string) => watchesEmber(c, v) },
    },
    lexicon: loadNarrativeLexicon(),
    code_only_prev: codeOnlyPrev,
    accused_prev: accusedPrev,
    earlier,
    shadow_days: config.policy.rules.shadow_days,
    keyOf: (h) => inv.store.handles.get(h as never),
    wall_cap_ms: ctx.deadline.remaining() - AGENTS_WRITE_RESERVE_MS,
    prev_step: prevStep.prev,
    ...(() => {
      const v = agentsVulnInput(agentsVulnUnits(c, inv.store, startMs), vulnLooks);
      return v === undefined ? {} : { vulns: v };
    })(),
  });
  const out = proof === null ? ran : { ...ran, result: withProof(ran.result, proof.mark) };
  for (const d of out.result.denied ?? []) ctx.log.warn("agents.call_denied", { code: d.code, role: d.role });

  if (out.addendum.sha256 !== null) {
    await writeAgentsAddendum(store, {
      run_id: ctx.run.run_id,
      events: out.addendum.events,
      evidence: out.addendum.evidence,
    }).catch((e: unknown) => ctx.log.error("agents.write_failed", { code: "AGENTS_ADDENDUM", error: errorInfo(e) }));
  }
  await leave(out.result);
  const laneModels =
    installed === null
      ? undefined
      : await Promise.all(
          installed.scope.map(async ({ choice: { ref, target } }) => ({
            usage: await signedLaneUsage(store, ref, day).catch(() => null),
            role: ref.lane,
            model: target.invokeId,
            revision: ref.revision,
            label: modelLabel(ref.lane, target),
            status:
              installed.pauses.get(ref.lane) ??
              (installedAccessCheck === undefined ? ("route" as const) : ("ready" as const)),
          })),
        );
  await writeAgentsSnapshot(
    ctx,
    a,
    {
      result: out.result,
      narratives: out.shown,
      triage: out.triage,
      denied:
        installed === null
          ? deniedWords(out.result.denied ?? [], policy, lock, ctx.run.home_region)
          : [...installed.pauses].map(([role, reason]) => ({ role, sentence: signedLanePauseSentence(reason) })),
    },
    laneModels,
  );
  ctx.log.info("agents.finished", {
    ran: true,
    jobs: out.counts.jobs.length,
    investigated: out.counts.investigated,
    triaged: out.counts.triaged,
    // The jobs the schedule held back and why, and whether earlier steps' records were read, absent or unread.
    held: out.counts.held,
    previous_step: prevStep.kind,
  });
  return {};
}

// Each refused role's sentence: what AWS named, the Regions its resolved route may be processed in from the hub's
// Region, and the CloudTrail check.
function deniedWords(
  denied: readonly AgentDeniedRecord[],
  policy: AgentPolicy,
  lock: ModelsLock,
  hubRegion: string,
): AgentDenied[] {
  return denied.map((d) => {
    const id = modelFor(policy, lock, d.role);
    const r = id === null ? null : routeOf(lock.serving, id, policy.home_region, policy.allow_global_profile);
    return {
      role: d.role,
      sentence: agentDeniedSentence(d.code, { hubRegion, route: r?.ok === true ? r.route : null }),
    };
  });
}

function withProof(result: Omit<AgentsResult, "mac">, mark: RouteProofMark): Omit<AgentsResult, "mac"> {
  let memory = result.memory;
  try {
    memory = memory === null ? null : withRouteProof(memory, mark);
  } catch {
    // not carried: the next run proves the route again.
  }
  const codes = [...new Set([...result.self_codes, ...routeProofSelfCodes(mark)])];
  return { ...result, memory, self_codes: codes };
}

/**
 * the console's live snapshot rewritten with the agents' work: their HARDEN rows, the narratives with their cites, the
 * triage calls and the Agents page's view over today's chained blocks and this run's own. Never throws.
 */
async function writeAgentsSnapshot(
  ctx: StepContext,
  a: RunArtifacts,
  work: Omit<AgentsWork, "blocks">,
  signed?: AgentsSetting["lanes"],
): Promise<void> {
  const c = compositionOf(a);
  const store = c.store;
  const inv = investigationOf(c);
  const decided = casesOf(c);
  if (store === null || inv === null || decided === null || casePublicationHeld(c)) return;
  try {
    const nowMs = ctx.run.clock.now();
    const today = await agentsToday(c.ledger, a.ledger ?? null, nowMs);
    const fold = c.authority?.state ?? null;
    const plans =
      fold !== null && defendOn(fold)
        ? await currentPlansOf(store, decided, {
            instance_id: ctx.run.config.config.instance_id,
            hub: a.hub?.account ?? null,
            now_ms: nowMs,
          })
        : new Map();
    const own = { run_id: ctx.run.run_id, at: new Date(nowMs).toISOString(), block: work.result.block };
    await writeLiveSnapshot(
      store,
      ctx.log,
      {
        run_id: ctx.run.run_id,
        at: inv.store.aws_now,
        cases: decided,
        risks: recordedRiskRanking(a),
        pqReadiness: recordedPqReadiness(a),
        store: inv.store,
        handles: c.handles,
        fold,
        plans,
        installedScanner: ctx.run.config.installedScanner,
        agents: {
          ...agentsSettingOf(
            ctx.run.config,
            ctx.run.home_region,
            today.spent,
            await agentsLoggingFor(ctx, c, a.hub?.account),
            fold,
          ),
          ...(signed === undefined
            ? {}
            : { on: signed.length > 0, models: signed, lanes: signed, signedLaneBudgets: true }),
        },
        work: { ...work, blocks: [...today.blocks, own] },
      },
      fullSnapshotStoreOf(store),
      { firstFull: c.fullHeldCasePublication === true },
    );
  } catch (e) {
    ctx.log.error("live.snapshot.failed", { code: "LIVE_SNAPSHOT_WRITE_FAILED", error: errorInfo(e) });
  }
}

/** The agents step. Never throws and never changes the run's state: the run is already recorded. */
export function stage(deps: StageDeps = {}): Stage {
  return async (ctx, a) => {
    if (!hasComposition(a)) return {};
    const fold = compositionOf(a).authority?.state;
    if (ctx.run.config.installedScanner && !signedModelRuleDeclared(fold)) return {};
    try {
      return await agents(deps, ctx, a);
    } catch (e) {
      ctx.log.error("agents.failed", { code: "AGENTS_STEP_FAILED", error: errorInfo(e) });
      return { note: "AGENTS_STEP_FAILED" };
    }
  };
}

export { AGENTS_RESULT_SELF_CODES };
