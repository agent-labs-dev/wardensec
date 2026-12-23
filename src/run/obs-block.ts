// The ledger record's observability block (.1). Pure: it reads the run's board, its telemetry record when there is one,
// what persist wrote and the detected log override, and says nothing it cannot prove.

import type { Finding } from "../model/finding.js";
import type { ObsBlock } from "../model/ledger.js";
import { wantedReads } from "../obs/health.js";
import type { RunTelemetry } from "../obs/telemetry.js";
import { isNoticeCode, isUndeliveredCode } from "../obs/thresholds.js";
import { isSelfCode } from "../rules/selfcodes.js";

// The rule every self code is raised under (src/rules/core/V-025.ts), with the code in its facts.
const SELF_RULE = "V-025";

// First raised in this run: a code the board did not hold open before.
const FIRST_RAISED: ReadonlySet<Finding["state"]> = new Set<Finding["state"]>(["NEW", "BASELINE", "REOPENED"]);

export interface ObsInputs {
  // The run's board, as the ledger's counts read it.
  findings: readonly Finding[];
  // The run's sealed telemetry record; null while the run writes none.
  telemetry: RunTelemetry | null;
  // Whether persist wrote the counters file and the telemetry record (DONE or IDEMPOTENT).
  written: { counters: boolean; telemetry: boolean; telemetry_sha256?: string | null };
  // The break-glass log level, as src/obs/env-guard.ts logLevelOverride detected it.
  logOverride: boolean;
}

function firstRaisedCodes(findings: readonly Finding[]): { code: string; critical: boolean }[] {
  const out: { code: string; critical: boolean }[] = [];
  for (const f of findings) {
    if (f.rule_id !== SELF_RULE || !FIRST_RAISED.has(f.state)) continue;
    const code = f.facts.code;
    if (typeof code !== "string") continue;
    out.push({ code, critical: f.severity.assigned === "critical" });
  }
  return out;
}

export function obsBlock(input: ObsInputs): ObsBlock {
  const raised = firstRaisedCodes(input.findings);
  const t = input.telemetry;
  const reads = t === null ? null : wantedReads(t.collect.status);
  const known = reads !== null && reads.wanted > 0;
  return {
    v: 1,
    health_integrity: t === null ? "unknown" : t.health_integrity.verdict,
    coverage_pct: known ? Math.floor((100 * reads.ok) / reads.wanted) : -1,
    receipts_ok: reads === null ? -1 : reads.ok,
    receipts_wanted: reads === null ? -1 : reads.wanted,
    died_runs: raised.filter((r) => r.code === "RUN_STOPPED").length,
    self_critical_new: raised.filter((r) => r.critical && isSelfCode(r.code)).length,
    notice_new: raised.filter((r) => isNoticeCode(r.code)).length,
    undelivered_new: raised.filter((r) => isUndeliveredCode(r.code)).length,
    log_override: input.logOverride,
    gap: !(input.written.counters && input.written.telemetry),
    // The written record's object hash, so a reader can tell the telemetry it fetched is the one this run sealed.
    telemetry_sha256: input.written.telemetry ? (input.written.telemetry_sha256 ?? null) : null,
    // The after-list arrives with the run tail; until then there is none to chain.
    prev_after_sha256: null,
  };
}
