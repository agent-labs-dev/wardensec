import { laneHourOf } from "../../lane/obs.js";
import { NO_MODEL_GRANTED_WORDS } from "../../model/agents-result.js";
import { errorInfo } from "../../obs/errors.js";
import { type CheckStatus, healthFailureCode, verdictFrom } from "../../obs/health.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import { escHtml } from "../../render/escape.js";
import { type SelfCode, selfCodeSpec } from "../../rules/selfcodes/index.js";
import { agentStateWords } from "../agent-state.js";
import { deploymentLine, type ObservedDefend } from "../defend-deployment.js";
import { readFold } from "../display-reads.js";
import type { AgentLine } from "../model/cases.js";
import {
  LIVE_AUDIT_FRESH_MS,
  type LiveAudit,
  laneStatusOf,
  liveAudit,
  readerStalled,
  readLiveAudit,
} from "../model/live-audit.js";
import type { AlarmRead, OwnNote } from "../model/own-health.js";
import type { ConsoleHealthRead, RequestContext } from "../types.js";
import { HEALTH_ROW_WORDS, OBSERVED_WORDS } from "../words/install.js";
import { LEDGER_WORDS } from "../words/ledger.js";
import { HEALTH_SUMMARY_WORDS as W } from "../words/ops.js";
import { RUNBOOK_WORDS } from "../words/runbook.js";
import { VERDICT_GAPS } from "../words/verdict.js";
import { isoDateTimeWords as whenIso } from "../words/when.js";
import type { HealthReadResult, LaneHealthRead } from "./health.js";
import { guideActForCode } from "./health-guides.js";
import type { NeedKind, NeedRow } from "./health-links.js";

const NEED_PRIORITY: Readonly<Record<NeedKind, number>> = {
  fail: 0,
  unknown: 1,
  look: 2,
  not_due: 3,
};

/** Sort Install 'Needs a person' rows strictly Failing -> Cannot tell -> Look -> Not due. */
export function sortNeedRows(rows: readonly NeedRow[]): NeedRow[] {
  return [...rows].sort((a, b) => (NEED_PRIORITY[a.kind] ?? 9) - (NEED_PRIORITY[b.kind] ?? 9));
}

/** Turn an active-setup or failing Defend deployment state into a graded Needs-a-person row. */
export function defendNeedRow(deployment: ObservedDefend | null): readonly NeedRow[] {
  if (
    deployment === null ||
    deployment.kind === "active" ||
    deployment.kind === "absent" ||
    deployment.kind === "read_failed"
  )
    return [];
  const kind: NeedKind = deployment.kind === "refused" || deployment.kind === "partial" ? "fail" : "look";
  return [
    {
      check: "defend.sweep",
      kind,
      text: W.defend_status_needed,
      act: { text: W.defend_act, href: "/defend" },
      since: null,
      due: null,
      code: null,
    },
  ];
}

/** Surface watched account-regions lacking live-event receipts as Look rows. */
export function liveInputNeedRows(audit: LiveAudit | null | undefined): readonly NeedRow[] {
  if (audit == null || audit.scopes.length === 0) return [];
  const missing = audit.scopes.filter(
    (s) => !s.unmanaged && !s.optedOut && !s.readFailed && s.eventCount === 0 && s.lastReceiptAt === null,
  );
  if (missing.length === 0) return [];
  return missing.slice(0, 3).map((s) => ({
    check: "coverage.reads",
    kind: "look" as const,
    text: W.live_input_missing(`${s.account}/${s.region}`),
    act: { text: W.live_input_act, href: "/install#health-detail" },
    since: null,
    due: null,
    code: null,
  }));
}

/** Read live-audit + fold and build any missing live-input NeedRows for Health. */
export async function readLiveInputNeedRows(ctx: RequestContext): Promise<readonly NeedRow[]> {
  const [laneAudit, foldState] = await Promise.all([readLiveAudit(ctx.deps, ctx.now), readFold(ctx)]);
  const audit = liveAudit(laneAudit, ctx.now.getTime(), foldState, null);
  const rows = liveInputNeedRows(audit);
  if (laneStatusOf({ audit, laneStalled: false }).state !== "behind") return rows;
  return [
    ...rows,
    {
      check: "self.critical",
      kind: "look",
      text: VERDICT_GAPS.lane_behind,
      act: { href: "/install#health-detail", text: VERDICT_GAPS.lane_action },
      since: null,
      due: null,
      code: null,
    },
  ];
}

/** Refusal detail line rendered inside Needs a person when Defend deployment was refused (preserves runbook link). */
export function defendRefusalNote(deployment: ObservedDefend | null): string {
  return deployment?.kind === "refused" ? deploymentLine(deployment) : "";
}

/** Steady-state or read-failed Defend status line rendered when Defend is not surfaced as a Needs-a-person row. */
export function defendHealthLine(deployment: ObservedDefend | null): string {
  if (deployment === null) return `<p>${escHtml(OBSERVED_WORDS.defend_unread)}</p>`;
  return deployment.kind === "active" || deployment.kind === "absent" || deployment.kind === "read_failed"
    ? deploymentLine(deployment)
    : "";
}

export interface HealthDetailLike {
  readonly runs: readonly {
    readonly steps: readonly {
      readonly step: string;
      readonly ops?: readonly { readonly budget: string; readonly used: number; readonly limit: number }[];
    }[];
    readonly collect: { readonly status: Readonly<Record<string, number>> };
  }[];
}

/** Explicit warning banner whenever a health telemetry counter reached its safety cap. */
export function cappedCounterWarningHtml(d: HealthDetailLike | null): string {
  const top = d?.runs[0];
  if (top === undefined) return "";
  const capped: string[] = [];
  for (const step of top.steps) {
    for (const op of step.ops ?? []) {
      if (op.limit > 0 && op.used >= op.limit) {
        capped.push(`${step.step} (${op.budget}: ${op.used}/${op.limit})`);
      }
    }
  }
  const cappedCells = top.collect.status.CAPPED ?? 0;
  if (cappedCells > 0) capped.push(`reads (${cappedCells} capped)`);
  if (capped.length === 0) return "";
  return `<p class="warn" data-capped-counter="true"><span class="pill warn">${escHtml(W.capped_badge)}</span> ${escHtml(W.capped_warning(capped.slice(0, 4)))}</p>`;
}

/** Single-run step timing omits misleading p50/p95 labels in favor of "from 1 run". */
export function timingCellsHtml(runCount: number, p50: number, p95: number, fmtSecs: (ms: number) => string): string {
  if (runCount <= 1) {
    return `<td colspan="2" data-single-run="true">${escHtml(W.from_one_run(fmtSecs(p50)))}</td>`;
  }
  return `<td>p50 ${escHtml(fmtSecs(p50))}</td><td>p95 ${escHtml(fmtSecs(p95))}</td>`;
}

/** Wrap verbose step telemetry and raw reads behind a single support disclosure when not already inside a fold. */
export function wrapDiagnosticsFold(html: string, alreadyFolded: boolean): string {
  if (alreadyFolded || html.trim() === "") return html;
  return `<details class="fold" data-diagnostics-fold><summary>${escHtml(W.diagnostics_summary)}</summary>${html}</details>`;
}

export function checkSummary(rows: readonly NeedRow[]) {
  const open = rows.filter((row) => row.kind !== "not_due");
  const grades = Object.keys(NEED_PRIORITY) as NeedKind[];
  const labels = HEALTH_ROW_WORDS.kinds;
  const parts = grades.flatMap((kind) => {
    const count = open.filter((row) => row.kind === kind).length;
    return count ? [`${count} ${labels[kind]}`] : [];
  });
  const first = open[0];
  return {
    line: first ? `Self checks · ${open.length} open · ${parts.join(" · ")}` : "",
    grade: first && first.kind !== "not_due" ? labels[first.kind] : null,
    first: first?.check,
  };
}

export function boardFailureRows(): NeedRow[] {
  return [
    {
      check: "run.state",
      kind: "fail",
      text: W.board_failed,
      act: { text: "Review Runs", href: "/runs" },
      since: null,
      due: null,
      code: null,
    },
  ];
}

export async function readLane(ctx: RequestContext): Promise<LaneHealthRead | null> {
  if (ctx.deps.laneHealth === undefined) return null;
  try {
    return await ctx.deps.laneHealth();
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "lane_health", error: errorInfo(e) });
    return null;
  }
}

export function evidenceGaps(skipped: number, lane: LaneHealthRead | null): NeedRow[] {
  const refused = lane && Array.isArray(lane.receipts) ? laneHourOf(lane.receipts, lane.now_ms).refused : 0;
  const rows: NeedRow[] = [];
  const unknownRow = { kind: "unknown", code: null, since: null, due: null } as const;
  if (skipped)
    rows.push({
      ...unknownRow,
      check: "run.state",
      text: OBSERVED_WORDS.skipped(skipped),
      act: { text: "Review Runs", href: "/runs" },
    });
  if (refused)
    rows.push({
      ...unknownRow,
      check: "self.critical",
      text: OBSERVED_WORDS.refused(refused),
      act: { text: "Review Version", href: "/install/reference/version" },
    });
  return rows;
}

export function selfCodeWords(code: SelfCode): string {
  const title = selfCodeSpec(code).title;
  const text = CHECK_COPY[`V-025::${title}`]?.label ?? title;
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}.`;
}

export function selfAct(code: SelfCode) {
  if (code === "AUTHORITY_STRAY") return LEDGER_WORDS.unknown_files_act;
  if (code === "RUN_STOPPED") return RUNBOOK_WORDS.stopped;
  const spec = selfCodeSpec(code);
  return guideActForCode(code, spec.runbook, spec.title);
}

export function recordedStall(): NeedRow {
  return {
    check: "self.critical",
    kind: "fail",
    text: selfCodeWords("LANE_STALLED"),
    act: selfAct("LANE_STALLED"),
    since: null,
    due: null,
    code: "LANE_STALLED",
  };
}
export function stalledReader(read: LaneHealthRead | null, last?: string): NeedRow[] {
  if (!read || read.receiptsIncomplete || !Number.isSafeInteger(read.now_ms) || !Array.isArray(read.receipts))
    return [];
  const ended = laneHourOf(read.receipts, read.now_ms).receipts[0]?.ended ?? last;
  if (!ended || !readerStalled(read.now_ms, ended)) return [];
  return [{ ...recordedStall(), text: `${OBSERVED_WORDS.stalled} ${whenIso(ended)}.`, since: ended }];
}

/** Each row with what its run's record adds. */
export function withSaid(rows: readonly NeedRow[], own: readonly OwnNote[]): NeedRow[] {
  const byCode = new Map(own.flatMap((n) => (n.code === null ? [] : [[n.code, n] as const])));
  return rows.map((r) => {
    const note = r.code === null ? undefined : byCode.get(r.code);
    return note?.said == null ? r : { ...r, text: `${r.text} ${note.said}`, act: note.remedy ?? r.act };
  });
}

// Compare the alarm transition with the scan, not the time we fetched the alarm.
export function recoveredLane(lane: LaneHealthRead | null, alarms: AlarmRead | null, recorded: string, now: number) {
  if (!lane || !alarms?.alarms) return false;
  const at = Date.parse(alarms.at);
  const scan = Date.parse(recorded);
  const states = alarms.alarms.filter((a) => a.name.startsWith("wardensec-lane-"));
  const stalled = states.find((a) => a.name === "wardensec-lane-stalled");
  if (!(scan < at && at <= now && now - at < LIVE_AUDIT_FRESH_MS) || !stalled || states.some((a) => a.state !== "OK"))
    return false;
  const audit = liveAudit(lane, now);
  if (stalled.since !== null) {
    const since = Date.parse(stalled.since);
    if (!(since <= at)) return false;
    if (since <= scan) {
      // A scan can see the startup backlog without CloudWatch ever changing state. Require
      // progress across two fresh cycles, with new traffic, before retiring that scan's warning.
      const [latest, prior] = audit.receipts;
      if (
        !latest ||
        !prior ||
        Date.parse(prior.ended) < now - LIVE_AUDIT_FRESH_MS ||
        prior.ended >= latest.ended ||
        prior.receive_fault ||
        (prior.startup_refused ?? 0) > 0 ||
        (prior.faults?.receive ?? 0) > 0 ||
        (prior.faults?.persist ?? 0) > 0 ||
        !(Date.parse(audit.newestEvent ?? "") > scan)
      )
        return false;
    }
  }
  return (
    audit.ready &&
    laneStatusOf({ audit, laneStalled: false }).state === "ok" &&
    Date.parse(audit.latestCycle ?? "") > scan
  );
}

// Rejudge only the self check that reported the recovered stall. Keep every other check and open code.
function afterLaneRecovery(v: ConsoleHealthRead): ConsoleHealthRead {
  const { full, self_codes } = v;
  if (!self_codes?.some((c) => c.code === "LANE_STALLED") || full.verdict === "unknown") return v;
  const remaining = self_codes.filter((c) => c.code !== "LANE_STALLED");
  const status: CheckStatus = remaining.some((c) => healthFailureCode(c.code, c.band))
    ? "fail"
    : remaining.length
      ? "attention"
      : "pass";
  const checks = full.checks.map((row) =>
    row.id === "self.critical" && (row.status === "fail" || row.status === "attention") ? { ...row, status } : row,
  );
  const current = { ...v, self_codes: remaining };
  const { verdict, driver, first, n } = verdictFrom(checks, "full");
  const since = checks.find((row) => row.id === first)?.since;
  // Both verdicts use the same scan and clock. The integrity verdict excludes the lane self check.
  const healthy =
    full.verdict === "healthy"
      ? full.slots
      : v.integrity.verdict === "healthy" && v.integrity.as_of === full.as_of
        ? v.integrity.slots
        : {};
  const slots = first === null ? healthy : { check: first, n, ...(verdict === "failing" && since ? { since } : {}) };
  return { ...current, full: { ...full, checks, verdict, headline: verdict, driver, slots } };
}

export function reconcileLane<P extends { rows: NeedRow[] }>(
  read: HealthReadResult,
  v: ConsoleHealthRead | null,
  recorded: P,
  lane: LaneHealthRead | null,
  alarms: AlarmRead | null,
  now: number,
) {
  if (
    !v ||
    !recorded.rows.some((row) => row.code === "LANE_STALLED") ||
    !recoveredLane(lane, alarms, v.laneStalledAt ?? v.full.as_of, now)
  )
    return { panel: recorded, currentRead: read };
  const rows = recorded.rows.filter((row) => row.code !== "LANE_STALLED");
  return { panel: { ...recorded, rows, ...checkSummary(rows) }, currentRead: afterLaneRecovery(v) };
}

// ---- The agents' line ----

/** The agents' state in one line, as the Agents page says it; nothing when no live record is read. */
export function agentHealthLine(a: AgentLine | null | undefined): string {
  if (a === null || a === undefined) return "";
  const p = (head: string, why: string): string =>
    `<p class="agent-line" id="health-agents"><a href="/agents">${escHtml(head)}</a>${why === "" ? "." : `. <span class="muted">${escHtml(why)}</span>`}</p>`;
  if (a.off === "no_model_granted")
    return p(NO_MODEL_GRANTED_WORDS.head, `${NO_MODEL_GRANTED_WORDS.why} ${NO_MODEL_GRANTED_WORDS.how}`);
  if (a.state === "on") return p("Agents on", "");
  return p(`Agents ${agentStateWords("now", a.state) ?? "not fully on"}`, a.why);
}
