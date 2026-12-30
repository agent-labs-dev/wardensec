// The scan's per-run read budgets, read at use. Its subject is the key's fixed name, never anything the estate wrote;
// the digest carries it like every self code.

import type { LoadedConfig, PolicyFile } from "../model/config.js";
import type { CollectorReceipt, ReceiptReason } from "../model/receipt.js";
import type { SelfSignal } from "../rules/types.js";

export const SCAN_BUDGET_TRUNCATED = "SCAN_BUDGET_TRUNCATED";

export interface ScanLimits {
  readonly api_calls_per_account: number;
  readonly region_concurrency: number;
  /** Bytes (the key is signed in MiB). */
  readonly bytes_per_collector: number;
  readonly insights_gb_per_run: number;
  readonly eks_audit_gb_per_run: number;
  readonly flowlogs_gb_per_run: number;
  readonly crd_groups: readonly string[];
}

const MIB = 2 ** 20;

/** The limits this run reads, from the fold's policy. */
export function scanLimits(config: LoadedConfig): ScanLimits {
  return limitsOf(config.policy);
}

/** The limits one policy sets (the fold's, or the release's defaults). */
export function limitsOf(p: PolicyFile): ScanLimits {
  return Object.freeze({
    api_calls_per_account: p.budget.api_calls_per_account,
    region_concurrency: p.budget.region_concurrency,
    bytes_per_collector: p.budget.bytes_per_collector * MIB,
    insights_gb_per_run: p.budget.insights_gb_per_run,
    eks_audit_gb_per_run: p.sensors.eks_audit_gb_per_run,
    flowlogs_gb_per_run: p.sensors.flowlogs.max_gb_per_run,
    crd_groups: Object.freeze([...p.kubernetes.crd_groups]),
  });
}

/**
 * The daily EKS audit read's scanned gigabytes for the whole run: the audit budget, never more than the run's Logs
 * Insights budget, which is the one ceiling on every Insights scan a run makes.
 */
export function eksAuditGbPerRun(limits: ScanLimits): number {
  return Math.min(limits.eks_audit_gb_per_run, limits.insights_gb_per_run);
}

/**
 * The code on a receipt whose software or image read stopped at that read's own time or call limit (run/budgets.ts
 * SOFTWARE_READ). Neither is a signed setting, so raising a budget is not the fix and the signal names it apart.
 */
export const SOFTWARE_READ_LIMIT = "SoftwareReadLimit";

type BudgetKey =
  | "scan.software_read"
  | "budget.api_calls_per_account"
  | "budget.bytes_per_collector"
  | "budget.insights_gb_per_run"
  | "sensors.eks_audit_gb_per_run";

const BY_REASON: Partial<Record<ReceiptReason, BudgetKey>> = {
  BudgetExhausted: "budget.api_calls_per_account",
  ByteBudget: "budget.bytes_per_collector",
};

// The budget a receipt says cut it, or null.
function budgetOf(r: CollectorReceipt, limits: ScanLimits | undefined): BudgetKey | null {
  if (r.collector === "eks-audit" && r.reached_from !== undefined) {
    // The smaller of the two budgets is the one that bought the window (eksAuditGbPerRun).
    return limits !== undefined && limits.insights_gb_per_run < limits.eks_audit_gb_per_run
      ? "budget.insights_gb_per_run"
      : "sensors.eks_audit_gb_per_run";
  }
  if (r.errors.some((e) => e.code === SOFTWARE_READ_LIMIT)) return "scan.software_read";
  const direct = r.reason === undefined ? undefined : BY_REASON[r.reason];
  if (direct !== undefined) return direct;
  for (const e of r.errors) {
    const k = BY_REASON[e.code as ReceiptReason];
    if (k !== undefined) return k;
  }
  return null;
}

/** One SCAN_BUDGET_TRUNCATED per receipt a budget cut, in receipt order. */
export function budgetTruncations(receipts: readonly CollectorReceipt[], limits?: ScanLimits): SelfSignal[] {
  const out: SelfSignal[] = [];
  for (const r of receipts) {
    if (r.status === "OK" || r.status === "SKIPPED") continue;
    const key = budgetOf(r, limits);
    if (key === null) continue;
    out.push({
      code: SCAN_BUDGET_TRUNCATED,
      account: r.account,
      ...(r.cluster !== undefined ? { cluster: r.cluster } : r.region !== undefined ? { region: r.region } : {}),
      subject: key,
      facts: { collector: r.collector, ...(r.pages_skipped === undefined ? {} : { pages_skipped: r.pages_skipped }) },
    });
  }
  return out;
}
