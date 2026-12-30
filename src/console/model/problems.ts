import { FOLD_ALARMS, type FoldAlarmCode, type FoldState } from "../../authority/kernel/fold.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { projectScope } from "../../rules/evidence-view.js";
import type { ObservedDefend } from "../defend-deployment.js";
import { isOpen } from "../pages/findings.js";
import { isWaiting, mayApprove, mayVeto } from "../pages/pending.js";
import type { LiveSnapshot, NeedsYou } from "./cases.js";
import { type InstallWindowStatus, installWindowNeedsClose } from "./install-window.js";
import { needsShown } from "./needs.js";
import { isPassThrough } from "./provenance.js";
import { canonicalOpenFindings, type HourlyRead } from "./scan-counts.js";

type Finding = DashboardInput["findings"][number];
const SEVERITY = { critical: 0, high: 1, medium: 2, low: 3, info: 4 } as const;

/** Fold repeat reports only when a rule names the same condition and resources once per region. */
export function openProblems(rows: readonly Finding[]): Finding[][] {
  const problems = new Map<string, Finding[]>();
  const separate: Finding[][] = [];
  for (const finding of rows) {
    if (!isOpen(finding) || finding.parked !== undefined || finding.severity === "info") continue;
    const { account, region, cluster } = projectScope(finding);
    if (
      region === null ||
      region === "global" ||
      cluster !== null ||
      (finding.resources_total ?? finding.resources.length) > finding.resources.length
    ) {
      separate.push([finding]);
      continue;
    }
    const handles = finding.resources.map((r) => r.handle).sort();
    const key = JSON.stringify([account, finding.rule_id, finding.severity, finding.title, handles]);
    const group = problems.get(key) ?? [];
    group.push(finding);
    problems.set(key, group);
  }
  for (const group of problems.values()) {
    if (new Set(group.map((f) => projectScope(f).region)).size === group.length) separate.push(group);
    else for (const finding of group) separate.push([finding]);
  }
  return separate.sort((a, b) => {
    const x = a[0];
    const y = b[0];
    if (x === undefined || y === undefined) return 0;
    return SEVERITY[x.severity] - SEVERITY[y.severity];
  });
}

/** Each different problem once before any of them repeats: one cause in seventeen Regions never hides the others. */
function eachProblemFirst(rows: readonly Finding[]): Finding[] {
  const seen = new Map<string, number>();
  const placed = rows.map((f) => {
    const problem = JSON.stringify([f.rule_id, f.title]);
    const nth = seen.get(problem) ?? 0;
    seen.set(problem, nth + 1);
    return { f, nth };
  });
  return placed.sort((a, b) => a.nth - b.nth).map(({ f }) => f);
}

/** The open critical rows nobody has handled yet: the account's own problems, then the alerts AWS calls critical. */
export interface CriticalRows {
  readonly own: readonly Finding[];
  readonly aws: readonly Finding[];
}

/** Counted in rows, as Findings counts them, so that the number on Home is the number on the page it opens. */
export function criticalRows(board: DashboardInput | null, hourly: HourlyRead | null = null): CriticalRows {
  const open = canonicalOpenFindings(board, hourly).open.filter(
    (f) => f.severity === "critical" && f.parked === undefined,
  );
  return {
    own: eachProblemFirst(open.filter((f) => !isPassThrough(f))),
    aws: eachProblemFirst(open.filter(isPassThrough)),
  };
}

/** Something in the signed record that waits for a person. */
export type OwnerTask =
  | { readonly kind: "first_signature" }
  | { readonly kind: "approvers"; readonly code: ApproverAlarm; readonly times: number }
  | { readonly kind: "licence"; readonly state: "expired" | "invalid" }
  | { readonly kind: "standdown"; readonly of: FoldState["standdowns"][number] }
  | { readonly kind: "decision"; readonly of: FoldState["decisions"][number] }
  | { readonly kind: "approver"; readonly name: string }
  | { readonly kind: "defend" }
  | { readonly kind: "setup" }
  | { readonly kind: "setup_access" };

// What a person who can sign has to look at. The faults of the record itself turn the state red instead
// (verdict-read.ts RECORD_FAULTS), and problems.test.ts holds every other critical or high alarm with its reason.
export const APPROVER_ALARMS = [
  "AUTHORITY_RECOVERY_PENDING",
  "AUTHORITY_RECOVERY_REFUSED",
  "AUTHORITY_RECOVERY_VETOED",
  "AUTHORITY_RECOVERED",
  "KEEPER_KEY_CLONED",
  "KEEPER_KEY_CLASS_CHANGED",
  "KEEPER_SIGNING_BURST",
  "AUTHORITY_NEW_GENERATION",
  "AUTHORITY_BELOW_QUORUM",
  "CLOCK_SKEW_DECISIVE",
] as const satisfies readonly FoldAlarmCode[];
export type ApproverAlarm = (typeof APPROVER_ALARMS)[number];

/** The decisions this person may still approve or stop; for a person who signs nothing, every one that waits. */
export function waitsFor(d: FoldState["decisions"][number], approver: string | null, nowMs: number): boolean {
  // A veto of one's own record is not asked of its author, except a viewer's invitation: Settings and the owner's
  // notice send its signer here to cancel it while the viewer hold runs.
  return approver === null
    ? isWaiting(d)
    : mayApprove(d, approver) || (mayVeto(d, nowMs) && (d.author !== approver || d.kind === "people.set"));
}

function signedTasks(state: FoldState, approver: string | null, nowMs: number): OwnerTask[] {
  const out: OwnerTask[] = [];
  for (const code of APPROVER_ALARMS) {
    const severity = FOLD_ALARMS[code];
    const times = state.alarms.filter((a) => a.code === code).length;
    if (times > 0 && (severity === "critical" || severity === "high")) out.push({ kind: "approvers", code, times });
  }
  if (state.status === "awaiting_genesis") {
    if (state.degraded === null) out.push({ kind: "first_signature" });
  } else if (state.license.state === "expired" || state.license.state === "invalid") {
    out.push({ kind: "licence", state: state.license.state });
  }
  for (const s of state.standdowns)
    if (s.countermandable && s.countermanded_at === null) out.push({ kind: "standdown", of: s });
  for (const d of state.decisions) if (waitsFor(d, approver, nowMs)) out.push({ kind: "decision", of: d });
  for (const k of state.roster.keepers)
    if (k.state === "pending_confirm") out.push({ kind: "approver", name: k.display });
  return out;
}

/** What a person has to do now: the same list, and so the same number, on Home, on Needs you and in the menu. */
export interface NeedsNow {
  readonly critical: CriticalRows;
  readonly live: readonly NeedsYou[];
  readonly tasks: readonly OwnerTask[];
  readonly count: number;
  /** The open findings, for the menu, when the scan and the change checks were read. No part of the count above. */
  readonly open?: number;
}

export interface NeedsNowInput {
  /** The signed record; null when it could not be read. */
  readonly state: FoldState | null;
  readonly board: DashboardInput | null;
  readonly hourly?: HourlyRead | null;
  readonly live?: LiveSnapshot | null;
  readonly deployment?: ObservedDefend | null;
  /** Whether the access that setup used is still switched on. */
  readonly installWindow?: InstallWindowStatus | null;
  /** The approver who reads the page; null for a person who signs nothing. */
  readonly approver: string | null;
  readonly nowMs: number;
}

export function needsNow(input: NeedsNowInput): NeedsNow {
  const { state } = input;
  const critical = criticalRows(input.board, input.hourly ?? null);
  const live = input.live == null ? [] : needsShown(input.live);
  const tasks = state === null ? [] : signedTasks(state, input.approver, input.nowMs);
  if (input.deployment?.kind === "refused") tasks.unshift({ kind: "defend" });
  // The first signature ends what that access can do. The switch itself stays on until a person turns it off.
  if (state?.genesis != null && installWindowNeedsClose(input.installWindow)) tasks.push({ kind: "setup_access" });
  // The first signature is the next step of setup, so an open setup is no second task beside it.
  if (input.board?.setup_open_since != null && !tasks.some((t) => t.kind === "first_signature"))
    tasks.push({ kind: "setup" });
  return { critical, live, tasks, count: critical.own.length + critical.aws.length + live.length + tasks.length };
}
