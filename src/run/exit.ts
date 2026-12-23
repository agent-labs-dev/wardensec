import type { ControlResult } from "../model/control.js";
import { type ExitCode, exitCodeForRun, type RunOutcome } from "../model/exit.js";
import type { OrgModeResolved, RunState } from "../model/manifest.js";
import type { InstanceId, IsoDateTime, RunId, Token } from "../model/primitives.js";
import type { CollectorReceipt, ReceiptStatus } from "../model/receipt.js";
import { receiptExpected } from "../model/receipt.js";
import type { OP_BUDGET_IDS, StepName } from "./budgets.js";
import type { CoverageIssue, ScopePlan } from "./scope.js";

// the run.summary record and the exit code.

export const STATE_RANK: Readonly<Record<RunState, number>> = {
  COMPLETE: 0,
  PARTIAL: 1,
  DEGRADED: 2,
  FAILED_POST: 3,
  FAILED: 4,
};

export function worstState(a: RunState, b: RunState): RunState {
  return STATE_RANK[a] >= STATE_RANK[b] ? a : b;
}

// Model trouble does not degrade a run.
export const MODEL_TROUBLE_STATE: RunState = "COMPLETE";

// The run state once late meta has appended its findings: model trouble adds MODEL_TROUBLE_STATE and nothing else, and
// late meta never lifts a state another step set.
export function stateAfterLateMeta(
  state: RunState,
  late: readonly { facts: { code?: unknown }; state?: string }[],
  trouble: RunState = MODEL_TROUBLE_STATE,
): RunState {
  const open = late.some((f) => f.facts.code === "LLM_UNAVAILABLE" && f.state !== "RESOLVED");
  return open ? worstState(state, trouble) : state;
}

export type StepOutcome = "ok" | "breached" | "failed" | "skipped";

// What a step spent of one operation budget: reported by the stage, carried to the telemetry record.
export interface StepOps {
  budget: (typeof OP_BUDGET_IDS)[number];
  used: number;
  limit: number;
}

export interface StepRecord {
  step: number;
  name: StepName;
  started: IsoDateTime;
  duration_ms: number;
  wall_ms: number | null;
  outcome: StepOutcome;
  // The run state after this step.
  state: RunState;
  error_code?: Token;
  note?: Token;
  // V8 heap in use and resident set when the step returned, in MiB.
  heap_mb?: number;
  rss_mb?: number;
  // The step's high-water mark (run/heap.ts): the highest V8 heap sampled between entry and return, and the checkpoint
  // it was sampled at ("entry", "exit", or one the step named, such as "rule:v-041").
  peak_heap_mb?: number;
  peak_at?: string;
  // The process's resident-set high-water mark when the step returned.
  max_rss_mb?: number;
  // The operation budgets the step reported against (its registry line's), absent when it reported none.
  ops?: StepOps[];
}

export function memoryNow(): { heap_mb: number; rss_mb: number } {
  const m = process.memoryUsage();
  return { heap_mb: Math.round(m.heapUsed / 1048576), rss_mb: Math.round(m.rss / 1048576) };
}

export interface ReceiptCounts extends Record<Lowercase<ReceiptStatus>, number> {
  total: number;
  // Of the non-OK receipts, those the install's shape or the estate's own policy accounts for (the digest's
  // `receiptExpected`): counted here so the summary and the digest read the same shortfall.
  expected: number;
}

export interface CoverageSummary {
  accounts: number;
  accounts_failed: number;
  regions: number;
  clusters: number;
  // Clusters this install reads from inside: the digest's cluster denominator.
  clusters_resident: number;
  resident: boolean;
  org_mode: OrgModeResolved;
  provisional: boolean;
  receipts: ReceiptCounts;
  controls: { pass: number; fail: number; na: number };
  issues: Partial<Record<CoverageIssue["code"], number>>;
}

export interface RunSummary {
  run_id: RunId;
  instance_id: InstanceId;
  state: RunState;
  exit_code: ExitCode;
  started: IsoDateTime;
  finished: IsoDateTime;
  duration_ms: number;
  failed_step: StepName | null;
  steps: StepRecord[];
  coverage: CoverageSummary | null;
  self_drift: boolean;
}

export function receiptCounts(receipts: readonly CollectorReceipt[]): ReceiptCounts {
  const counts: ReceiptCounts = {
    ok: 0,
    partial: 0,
    failed: 0,
    skipped: 0,
    suspect_zero: 0,
    total: receipts.length,
    expected: 0,
  };
  for (const r of receipts) {
    counts[r.status.toLowerCase() as Lowercase<ReceiptStatus>] += 1;
    if (receiptExpected(r)) counts.expected += 1;
  }
  return counts;
}

export function coverageSummary(
  plan: ScopePlan | undefined,
  receipts: readonly CollectorReceipt[],
  controls: readonly ControlResult[],
  issues: readonly CoverageIssue[],
): CoverageSummary | null {
  if (plan === undefined) return null;
  // Receipt-embedded controls count too.
  const allControls = [...plan.controls, ...controls, ...receipts.flatMap((r) => r.controls)];
  const issueCounts: Partial<Record<CoverageIssue["code"], number>> = {};
  for (const i of [...plan.issues, ...issues]) issueCounts[i.code] = (issueCounts[i.code] ?? 0) + 1;
  return {
    accounts: plan.accounts.length,
    accounts_failed: plan.accounts.filter((a) => a.status === "FAILED").length,
    regions: Object.values(plan.regions_by_account).reduce((n, r) => n + r.length, 0),
    clusters: plan.clusters.length,
    clusters_resident: plan.clusters.filter((c) => c.resident).length,
    resident: plan.resident !== null,
    org_mode: plan.org.mode,
    provisional: plan.provisional,
    receipts: receiptCounts([...plan.receipts, ...receipts]),
    controls: {
      pass: allControls.filter((c) => c.status === "PASS").length,
      fail: allControls.filter((c) => c.status === "FAIL").length,
      na: allControls.filter((c) => c.status === "NA").length,
    },
    issues: issueCounts,
  };
}

export interface SummaryInput {
  run_id: RunId;
  instance_id: InstanceId;
  state: RunState;
  started: IsoDateTime;
  finished: IsoDateTime;
  failed_step: StepName | null;
  steps: StepRecord[];
  coverage: CoverageSummary | null;
  self_drift: boolean;
}

// A run that ends carrying an unsuppressed SELF_DRIFT is a drift outcome whatever was delivered (model/exit.ts).
export function runOutcome(input: Pick<SummaryInput, "state" | "self_drift">): RunOutcome {
  return { state: input.state, self_drift: input.self_drift };
}

export function summarise(input: SummaryInput): RunSummary {
  const outcome = runOutcome(input);
  return {
    ...input,
    duration_ms: Math.max(0, Date.parse(input.finished) - Date.parse(input.started)),
    exit_code: exitCodeForRun(outcome),
  };
}

export { exitCodeForRun };
