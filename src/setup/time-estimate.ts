import { readFileSync } from "node:fs";
import { z } from "zod";
import { lockSeconds } from "../authority/kernel/classes.js";
import { HELD_CAP_MS } from "../install/deploy-window.js";
import { networkRoundTripMs } from "../install/network-profile.js";
import { ACT, ECS_CLOSE } from "./act-record.js";
import type { WatchScope } from "./answers.js";
import type { PlanAct, WholePlan } from "./go-plan.js";
import type { HostingKind } from "./hosting-view.js";
import { HELD_PLAN } from "./plan.js";
import { actStepBudget, closeBudgetMs, ECS_CLOSE_WORK_MS } from "./session-budget.js";

const MINUTE = 60_000;
const RENEWAL_RESERVE_MS = 5 * MINUTE;
export const CLOSE_READBACK_MS = 20 * MINUTE;

const Baseline = z.object({
  stepsMinutes: z.record(z.string(), z.number().int().positive()),
  regionalForwardingMinutes: z.number().positive().optional(),
});
const Baselines = z.object({
  version: z.literal(1),
  baselines: z.record(z.string(), z.record(z.string(), Baseline)),
});

function readBaselines(): z.infer<typeof Baselines>["baselines"] {
  for (const path of ["./measured-run-times.json", "../../data/measured-run-times.json"]) {
    try {
      return Baselines.parse(JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"))).baselines;
    } catch (error) {
      if (!(error instanceof Error) || !("code" in error) || error.code !== "ENOENT") throw error;
    }
  }
  return {};
}
const baselines = readBaselines();

// Use the same hosting measurements until a scope has its own measured run.
const baselineFor = (hosting: HostingKind, scope: WatchScope) =>
  baselines[hosting]?.[scope] ?? baselines[hosting]?.["this-account"];

export const bootstrapCloseBudget = (act: Pick<PlanAct, "id" | "does">): number =>
  act.id === ECS_CLOSE ? ECS_CLOSE_WORK_MS : act.does === "close" ? CLOSE_READBACK_MS : 0;

/** The measured work includes proposals. Catalogue times also cover slow waits and legacy closes. */
export function setupWorkMs(hosting: HostingKind, scope: WatchScope, id: string, fallback: number) {
  const minutes = baselineFor(hosting, scope)?.stepsMinutes[id];
  return minutes === undefined ? fallback : minutes * MINUTE;
}

/**
 * Human response has no finite estimate. The Defend lock, when requested, is a separate fixed wait. The time shown to a
 * person follows the measured network. The one an approval hashes takes APPROVED_ROUND_TRIP.
 */
export function estimateRunDuration(
  plan: Pick<WholePlan, "acts" | "regional_audit">,
  hosting: HostingKind,
  scope: WatchScope,
  typical: ReadonlyMap<string, number> = new Map(),
  rttMs = networkRoundTripMs(),
) {
  const closeMs = closeBudgetMs(rttMs);
  const baseline = baselineFor(hosting, scope);
  const shared = plan.acts.some((act) => act.deploy_window === HELD_PLAN);
  const regions = plan.regional_audit?.deployment === "planned" ? plan.regional_audit.regions.length : 0;
  const regionalMs = regions * (baseline?.regionalForwardingMinutes ?? 0) * MINUTE;
  const steps = plan.acts.map((act) => {
    const measuredMs = (baseline?.stepsMinutes[act.id] ?? 0) * MINUTE;
    const fallback = Math.max(typical.get(act.id) ?? 0, bootstrapCloseBudget(act));
    const workMs = shared && measuredMs ? measuredMs : Math.ceil(Math.max(measuredMs, fallback) / MINUTE) * MINUTE;
    return { id: act.id, workMs, settles: 0, measured: measuredMs > 0, regionalMs: act.id === "A06" ? regionalMs : 0 };
  });
  const capacity = HELD_CAP_MS - closeMs;
  let elapsed = 0;
  let last: (typeof steps)[number] | undefined;
  function close() {
    if (last) last.settles += Math.max(1, Math.ceil(elapsed / capacity));
    elapsed = 0;
    last = undefined;
  }
  for (const [index, act] of plan.acts.entries()) {
    const step = steps[index];
    if (!step) continue;
    if (act.id === "A09" && act.committed.whereDnsLives === "elsewhere") close();
    if (act.deploy_window === HELD_PLAN) {
      last = step;
    } else if (act.deploy_window || act.id === "A02" || act.id === ACT.gateLearnsHub || act.id === ECS_CLOSE) {
      close();
      // Legacy bootstrap still uses proposal and execution windows for its three protected operations.
      const budget = actStepBudget(act, step.workMs, false, rttMs);
      if (act.id === ECS_CLOSE || act.id === ACT.gateLearnsHub) step.workMs = budget.workMs;
      step.settles = act.id === "A02" ? 3 * 2 : budget.closeMs / closeMs;
    }
    if (last) elapsed += step.workMs + step.regionalMs;
  }
  close();
  const independentAudit = regions && !plan.acts.some((a) => a.id === "A06" && a.deploy_window === HELD_PLAN);
  const settleCount = steps.reduce((sum, step) => sum + step.settles, independentAudit ? 1 : 0);
  const settleMs = settleCount * closeMs;
  const stepMs = steps.reduce((sum, step) => sum + step.workMs, regionalMs);
  const renewals = Math.max(0, Math.ceil((stepMs + settleMs) / (60 * MINUTE)) - 1);
  const renewalMs = renewals * RENEWAL_RESERVE_MS;
  const human = {
    dns: plan.acts.some((act) => act.id === "A09" && act.committed.whereDnsLives === "elsewhere"),
    alerts: plan.acts.some((act) => act.id === "A06"),
    defendMs: plan.acts.some((act) => act.id === "A17") ? lockSeconds("defend.enable", false) * 1_000 : 0,
  };
  return {
    steps,
    stepMs,
    settleCount,
    settleMs,
    renewalMs,
    human,
    totalMs: stepMs + settleMs + renewalMs + human.defendMs,
    partial: steps.some((step) => !step.measured) || (regions > 0 && regionalMs === 0),
  };
}

export function durationEstimateLine(estimate: ReturnType<typeof estimateRunDuration>): string {
  const minutes = Math.ceil(estimate.totalMs / MINUTE);
  const time = minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
  return estimate.totalMs > 0
    ? `Allow about ${time}${estimate.partial ? " (an upper estimate)" : ""}.`
    : "This plan has no measured duration.";
}

export const defendActivationWait = () => {
  const hours = lockSeconds("defend.enable", false) / 3600;
  return hours <= 0
    ? "Defend activates at once after the required approvals."
    : `Defend activation waits ${hours} hours after the required approvals.`;
};
