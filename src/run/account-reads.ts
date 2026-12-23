import { type AccountRead, type AccountReads, spokeReadDenial } from "../model/account-reads.js";
import { type CollectorReceipt, notApplicableHere, preCallSkip } from "../model/receipt.js";
import type { DashboardInput } from "../render/dashboard-types.js";
import type { ScopeCell, ScopePlan } from "./scope.js";
import { regionClusterScopeHash } from "./scope-policy.js";

// Cluster receipts have only a name. A matching plan cell supplies the region, unless the name is ambiguous.
const cellKey = (c: Pick<ScopeCell, "collector" | "region" | "cluster">) =>
  JSON.stringify([c.collector, c.cluster === undefined ? c.region : null, c.cluster]);

const awsRead = (r: Pick<CollectorReceipt, "collector">): boolean =>
  r.collector !== "k8s" && r.collector !== "selfcheck";

export function projectAccountReads(
  plan: Pick<ScopePlan, "accounts" | "cells" | "issues" | "narrowing" | "known_places" | "clusters">,
  receipts: readonly CollectorReceipt[],
  run: DashboardInput["run"],
  generation: number,
  prior: ReadonlyMap<string, NonNullable<AccountRead["last_full"]>>,
): AccountReads {
  const narrowedAccounts = new Set([
    ...plan.known_places.regions.filter((r) => r.not_covered.length > 0).map((r) => r.account),
    ...plan.clusters.filter((c) => c.observation === "excluded").map((c) => c.account),
  ]);
  const plannedByAccount = new Map<string, ScopeCell[]>();
  for (const cell of plan.cells) {
    if (!awsRead(cell)) continue;
    const cells = plannedByAccount.get(cell.account) ?? [];
    cells.push(cell);
    plannedByAccount.set(cell.account, cells);
  }
  const all = new Map<string, CollectorReceipt[]>();
  for (const r of receipts) {
    if (!awsRead(r) || preCallSkip(r)) continue;
    const rows = all.get(r.account) ?? [];
    rows.push(r);
    all.set(r.account, rows);
  }
  const rows = plan.accounts.slice(0, 200).map((p): AccountRead => {
    const cells = plannedByAccount.get(p.account) ?? [];
    const planned = new Map<string, ScopeCell[]>();
    for (const cell of cells) {
      const key = cellKey(cell);
      const matches = planned.get(key) ?? [];
      matches.push(cell);
      planned.set(key, matches);
    }
    const reads = all.get(p.account) ?? [];
    const blocked = new Set(reads.filter((r) => spokeReadDenial(r) !== undefined).map((r) => r.collector)).size;
    const regions = new Set<AccountRead["regions"][number]>();
    let completed = 0;
    let global = false;
    let incomplete = false;
    let partial = false;
    for (const r of reads) {
      const key = cellKey(r);
      const matching = planned.get(key);
      const clean =
        r.status === "OK" && r.next_token_exhausted && !r.declared?.some((d) => d.counted > 0 && !notApplicableHere(d));
      if (!clean) {
        incomplete = true;
        partial ||= r.status === "PARTIAL" || r.status === "SUSPECT_ZERO" || r.status === "OK";
        continue;
      }
      if (r.api_calls === 0 || matching === undefined) continue;
      const region = matching.at(-1)?.region;
      if (matching.some((c) => c.region !== region)) {
        partial = true;
        continue;
      }
      if (matching.pop() === undefined) continue;
      completed += 1;
      if (region === "global") global = true;
      else if (region !== undefined) regions.add(region);
    }
    const recordedRead =
      ["COMPLETE", "PARTIAL", "DEGRADED", "FAILED_POST"].includes(run.state) &&
      Date.parse(run.started) <= Date.parse(run.finished);
    const discoveryGap = p.provisional || plan.issues.some((i) => i.account === p.account && i.code === "COVERAGE_GAP");
    const complete =
      recordedRead && p.status === "OK" && completed > 0 && completed === cells.length && !incomplete && !discoveryGap;
    const narrowed = narrowedAccounts.has(p.account);
    return {
      account: p.account,
      planned: cells.length + blocked,
      completed,
      global,
      regions: [...regions].sort(),
      result: complete
        ? narrowed
          ? "scoped"
          : "complete"
        : blocked > 0 || p.status === "FAILED"
          ? "failed"
          : completed > 0 || partial
            ? "partial"
            : "unavailable",
      ...(blocked === 0 ? {} : { assume_role_denied: blocked }),
      last_full:
        complete && !narrowed ? { started: run.started, finished: run.finished } : (prior.get(p.account) ?? null),
    };
  });
  return {
    v: 2,
    generation,
    total_accounts: plan.accounts.length,
    scope_hash: regionClusterScopeHash(plan.narrowing?.regions, plan.narrowing?.clusters),
    rows,
  };
}
