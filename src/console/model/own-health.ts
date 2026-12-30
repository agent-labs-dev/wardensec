import { z } from "zod";
import { GATE_STACK_NAMES, type GateStack } from "../../gate/api.js";
import type { InstallStackObservation } from "../../gate/journal.js";
import type { DaemonSetHealth } from "../../model/daemonset-health.js";
import { EDGE_KIND_ORDER, type EdgeEniKind } from "../../model/edge-interface.js";
import type { Finding } from "../../model/finding.js";
import { isOwnFinding as isOwnHealth, OWN_HEALTH_RULE } from "../../model/own-finding.js";
import { errorInfo } from "../../obs/errors.js";
import { deadmanSettleS, type PagingAlarm, settling } from "../../obs/health.js";
import { alarmNameOf } from "../../obs/plane.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { projectedScalars, safeEvidenceText } from "../../rules/evidence-view.js";
import {
  ADVISORIES_STALE_CAUSES,
  BASELINE_UNVERIFIED_REASONS,
  CLUSTER_WATCHED_FROM_AWS,
  CRD_GROUPS_AGGREGATE,
  LOG_BOARDS_GAP,
  SELF_CODE_LIST,
  SELF_DRIFT_SUBJECT_TITLES,
  type SelfCode,
  selfCodeSpec,
} from "../../rules/selfcodes/index.js";
import { OPEN_STATES } from "../../run/digest.js";
import { defaultSchedule, LOG_CADENCE } from "../../run/schedule.js";
import { firstScanStage } from "../first-scan.js";
import type { ConsoleDeps, RequestContext } from "../types.js";
import { OWN_HEALTH_WORDS } from "../words/install.js";
import { type ReadCause, readCauseOf } from "./read-model.js";

type BoardFinding = DashboardInput["findings"][number];

// Warden's own health is a kind of its own: the self codes of rule V-025 (src/rules/selfcodes). The estate's pages
// (Findings, Risks, Now's count line, the rail's badge) read the estate board, which leaves them out; Install reads
// them from the whole board. One board object in, one estate view out, for as long as the board object lives.

export { isOwnHealth, OWN_HEALTH_RULE };

const ESTATE = new WeakMap<DashboardInput, DashboardInput>();
const WHOLE = new WeakMap<DashboardInput, DashboardInput>();

/** The board as the estate's pages read it: the same board without Warden's own self codes. */
export function estateBoard(board: DashboardInput): DashboardInput {
  if (WHOLE.has(board)) return board;
  let out = ESTATE.get(board);
  if (out === undefined) {
    out = board.findings.some(isOwnHealth)
      ? { ...board, findings: board.findings.filter((f) => !isOwnHealth(f)) }
      : board;
    ESTATE.set(board, out);
    WHOLE.set(out, board);
  }
  return out;
}

/** Change the estate rows while retaining the full board's self-check provenance. */
export function withEstateFindings(board: DashboardInput, findings: DashboardInput["findings"]): DashboardInput {
  const view = { ...board, findings };
  WHOLE.set(view, wholeBoard(board));
  return view;
}

/** The whole board an estate view was made from: the board itself when it is not one. */
export function wholeBoard(board: DashboardInput): DashboardInput {
  return WHOLE.get(board) ?? board;
}

/** Warden's own self codes on a board, or on the whole board an estate view was made from. */
export function ownHealthOf(board: DashboardInput): BoardFinding[] {
  return wholeBoard(board).findings.filter(isOwnHealth);
}

const BELOW_HIGH: ReadonlySet<BoardFinding["severity"]> = new Set(["medium", "low", "info"]);
const ORDER: readonly BoardFinding["severity"][] = ["critical", "high", "medium", "low", "info"];
// A board row names its code by title: the code's own, or one of the titles a code files under for a cause or a grade.
const CODE_OF: ReadonlyMap<string, SelfCode> = new Map<string, SelfCode>([
  ...SELF_CODE_LIST.map((c) => [selfCodeSpec(c).title, c] as const),
  ...Object.values(BASELINE_UNVERIFIED_REASONS).map((r) => [r.title, "BASELINE_UNVERIFIED"] as const),
  ...Object.values(ADVISORIES_STALE_CAUSES).map((r) => [r.title, "ADVISORIES_STALE"] as const),
  ...Object.values(SELF_DRIFT_SUBJECT_TITLES).map((t) => [t, "SELF_DRIFT"] as const),
  [CRD_GROUPS_AGGREGATE.title, "CRD_GROUPS_UNREADABLE"],
  [CLUSTER_WATCHED_FROM_AWS.title, "COVERAGE_GAP"],
  [LOG_BOARDS_GAP.title, "COVERAGE_GAP"],
]);

/** The self code a board row's title names, or null when it names none. */
export function codeOfTitle(title: string): SelfCode | null {
  return CODE_OF.get(title) ?? null;
}

/** One of Warden's own open self codes as Install lists it: its words, its page and, when its title names one, its code. */
export interface OwnNote {
  readonly fid: string;
  readonly text: string;
  readonly severity: BoardFinding["severity"];
  readonly code: SelfCode | null;
  /** What the run's record adds to its sentence. */
  readonly said?: string | null;
  readonly remedy?: { readonly text: string; readonly href: string };
}

/** Warden's own open self codes on the newest boards, worst first, one per sentence. */
function ownOpen(board: DashboardInput | null, hourly: DashboardInput | null): OwnNote[] {
  if (board === null) return [];
  const newer = hourly !== null && Date.parse(hourly.run.started) > Date.parse(board.run.finished);
  const since = newer ? ownHealthOf(hourly) : [];
  const resolved = new Set(since.filter((f) => !OPEN_STATES.has(f.state)).map((f) => f.fid));
  const seen = new Set<string>();
  const out: OwnNote[] = [];
  const rows = [...since, ...ownHealthOf(board)]
    .filter((f) => OPEN_STATES.has(f.state) && !resolved.has(f.fid))
    .sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
  for (const f of rows) {
    const label = CHECK_COPY[`${f.rule_id}::${f.title}`]?.label ?? f.title;
    const text = `${label.charAt(0).toUpperCase()}${label.slice(1)}`;
    if (seen.has(text)) continue;
    seen.add(text);
    out.push({ fid: f.fid, text, severity: f.severity, code: CODE_OF.get(f.title) ?? null });
  }
  return out;
}

// A row to look at: high or above, or it takes away detection or integrity at more than info. A row whose title names no
// code is one unless it is at info.
export const looked = (n: OwnNote): boolean =>
  !BELOW_HIGH.has(n.severity) || (n.severity !== "info" && (n.code === null || selfCodeSpec(n.code).degrades));

/**
 * Warden's own open self codes below high that take nothing away from detection or integrity, or only at info: Install
 * notes them under Needs a person. The rest are its rows, from the runs' telemetry. A change check that started after the full scan
 * finished adds the ones it found and clears the ones it resolved.
 */
export function ownNotes(board: DashboardInput | null, hourly: DashboardInput | null = null): OwnNote[] {
  return ownCount(board, hourly).notes.filter((n) => !looked(n));
}

/** The self codes Install must look at, from the boards alone: for when the runs' telemetry could not be read. */
export function ownLooks(board: DashboardInput | null, hourly: DashboardInput | null = null): OwnNote[] {
  return ownCount(board, hourly).notes.filter(looked);
}

/** The count every page gives Warden's open checks on itself, with how many there are at each severity, worst first. */
export interface OwnCount {
  readonly n: number;
  readonly by: readonly { readonly severity: BoardFinding["severity"]; readonly n: number }[];
  readonly notes: readonly OwnNote[];
}

/**
 * Warden's open checks on itself as every page counts them: one per sentence, a newer change check's board merged in
 * (what it resolved is gone), and the codes the console's own read answers as settled left out.
 */
export function ownCount(
  board: DashboardInput | null,
  hourly: DashboardInput | null = null,
  settled: Iterable<string> = [],
): OwnCount {
  const gone = new Set(settled);
  const notes = ownOpen(board, hourly).filter((n) => n.code === null || !gone.has(n.code));
  const by = ORDER.flatMap((severity) => {
    const n = notes.filter((x) => x.severity === severity).length;
    return n === 0 ? [] : [{ severity, n }];
  });
  return { n: notes.length, by, notes };
}

/** An open flood's event name and region from the run's record; its busiest caller is held only as a keyed hash. */
export function floodSaid(findings: readonly Pick<Finding, "rule_id" | "state" | "facts" | "region">[]): string | null {
  const f = findings.find(
    (x) => x.rule_id === OWN_HEALTH_RULE && x.facts.code === "EVENT_READ_FLOODED" && OPEN_STATES.has(x.state),
  );
  const name = f === undefined ? undefined : projectedScalars(f).top_name;
  if (f === undefined || typeof name !== "string" || !EVENT_NAME.test(name)) return null;
  return OWN_HEALTH_WORDS.flooded_name(
    name,
    f.region === undefined || f.region === "global" ? null : safeEvidenceText(f.region),
  );
}

const EVENT_NAME = /^[A-Za-z][A-Za-z0-9]{0,63}$/;

/** The interfaces beside the console's load balancer as a run's record names them: the first by id, and how many. */
export interface EdgeInterfaces {
  readonly kind: string;
  readonly type: string | null;
  readonly instance: string | null;
  readonly count: number;
}

/** The self code an interface beside the console's load balancer is raised under. */
export const EDGE_SUBNET_CODE = "CONSOLE_EDGE_SUBNET";

const factToken = (v: unknown): string | null => (typeof v === "string" && EDGE_TOKEN.test(v) ? v : null);
const EDGE_TOKEN = /^[A-Za-z0-9_.:/-]{1,128}$/;

const kindRank = (f: Pick<Finding, "facts">): number => {
  const i = EDGE_KIND_ORDER.indexOf(f.facts.eni_kind as EdgeEniKind);
  return i < 0 ? EDGE_KIND_ORDER.indexOf("other") : i;
};

/** The open interfaces a run's record holds beside the console's load balancer, worst kind first; null when none. */
export function edgeInterfacesOf(
  findings: readonly Pick<Finding, "rule_id" | "state" | "facts">[],
): EdgeInterfaces | null {
  const open = findings
    .filter((f) => f.rule_id === OWN_HEALTH_RULE && f.facts.code === EDGE_SUBNET_CODE && OPEN_STATES.has(f.state))
    .sort((a, b) => kindRank(a) - kindRank(b) || String(a.facts.subject).localeCompare(String(b.facts.subject)));
  const first = open[0];
  if (first === undefined) return null;
  const facts = projectedScalars(first);
  return {
    kind: factToken(facts.eni_kind) ?? "other",
    type: factToken(facts.interface_type),
    instance: factToken(facts.instance),
    count: open.length,
  };
}

/** The self codes a change check's own findings resolved after a full scan sealed, by code. */
export function resolvedSelfCodes(
  findings: readonly Pick<Finding, "rule_id" | "state" | "facts" | "resolved_at">[],
  sealedAt: string,
): Set<string> {
  const after = Date.parse(sealedAt);
  const out = new Set<string>();
  for (const f of findings) {
    const code = f.facts.code;
    if (f.rule_id !== OWN_HEALTH_RULE || f.state !== "RESOLVED" || typeof code !== "string") continue;
    if (f.resolved_at !== undefined && Date.parse(f.resolved_at) > after) out.add(code);
  }
  return out;
}

export interface ObservedAlarm {
  readonly name: string;
  readonly state: "OK" | "ALARM" | "INSUFFICIENT_DATA";
  readonly since: string | null;
  readonly pages: boolean;
  readonly condition: string | null;
}

export interface AlarmRead {
  readonly at: string;
  /** A failed or incomplete service reply supplies no list. */
  readonly alarms: readonly ObservedAlarm[] | null;
}

export async function readInstallAlarms(
  deps: Pick<ConsoleDeps, "installAlarms" | "log" | "clock">,
): Promise<AlarmRead | null> {
  try {
    return (await deps.installAlarms?.()) ?? null;
  } catch (e) {
    deps.log.debug("console.read.failed", { read: "install_alarms", error: errorInfo(e) });
    return { at: deps.clock().toISOString(), alarms: null };
  }
}

export async function readDaemonSetHealth(
  deps: Pick<ConsoleDeps, "installDaemonSets" | "log">,
): Promise<DaemonSetHealth | null | undefined> {
  try {
    return await deps.installDaemonSets?.();
  } catch (e) {
    deps.log.debug("console.read.failed", { read: "daemon_sets", error: errorInfo(e) });
    return null;
  }
}

export function daemonSetFacts(read: DaemonSetHealth, when: string): string[] {
  const problems = read.faults.map(
    ({ namespace, name, reason }) => `${namespace}/${name} had a pod that was not Ready on a Warden node (${reason})`,
  );
  const facts = problems.length === 0 ? [] : [`Kubernetes, ${when}: ${problems.join("; ")}.`];
  if (!read.complete) facts.push(`Kubernetes did not complete the DaemonSet pod read at ${when}.`);
  return facts;
}

export type StackHealth = "settled" | "pending" | "attention" | "absent" | "unread" | "mismatch";

function stackHealth(status: string): StackHealth {
  if (status === "absent" || status === "unread" || status === "mismatch") return status;
  if (status.endsWith("_IN_PROGRESS")) return "pending";
  if (status === "CREATE_COMPLETE" || status === "UPDATE_COMPLETE" || status === "IMPORT_COMPLETE") return "settled";
  return "attention";
}

export function stackHealthRows(
  read: InstallStackObservation,
): { name: string; status: StackHealth; raw: string; count: number | null }[] {
  return Object.entries(read.states).map(([key, value]) => ({
    name: GATE_STACK_NAMES[key as GateStack],
    status: stackHealth(value),
    raw: value,
    count: read.resource_counts?.[key as GateStack] ?? null,
  }));
}

// Keep a failed observation separate from an install that has never emitted one.
// Verified parameter stacks are still usable when the direct observation fails.
export async function readInstallStacks(
  deps: Pick<ConsoleDeps, "installStackObservation" | "hubParameterStack" | "log">,
): Promise<{ stacks: InstallStackObservation | null | undefined; failure?: ReadCause }> {
  let failure: ReadCause | undefined;
  const observed = await deps.installStackObservation?.().catch((error) => {
    failure = readCauseOf(error);
    deps.log.debug("console.read.failed", { read: "install_stacks", error: errorInfo(error) });
    return null;
  });
  const result = (stacks: InstallStackObservation | null | undefined) => ({ stacks, ...(failure && { failure }) });
  if (observed != null && Object.keys(observed.states).length) return result(observed);
  try {
    const fallback = await deps.hubParameterStack?.();
    if (!fallback || fallback.readAt === undefined || !Number.isFinite(fallback.readAt)) return result(observed);
    const states: Partial<Record<GateStack, string>> = {};
    for (const key of ["hub", "gate", "edge", "cluster"] as const) {
      const check = fallback.checks[key];
      if (check) states[key] = check.status ?? (check.verified || check.failure !== undefined ? "unread" : "absent");
    }
    return result(Object.keys(states).length === 0 ? null : { at_ms: fallback.readAt, states });
  } catch (error) {
    deps.log.debug("console.read.failed", { read: "parameter_stacks", error: errorInfo(error) });
    failure ??= readCauseOf(error);
    return result(null);
  }
}

export function stackHealthFacts(
  read: InstallStackObservation,
  when: string,
): { kind: "look" | "unknown"; text: string }[] {
  const rows = stackHealthRows(read);
  const troubled = rows
    .filter((row) => row.status === "attention" || row.status === "pending")
    .map((row) => `${row.name} (${row.raw})`);
  const unread = rows.filter((row) => row.status === "unread").map((row) => row.name);
  const facts: { kind: "look" | "unknown"; text: string }[] = [];
  for (const row of rows) {
    if (row.status === "mismatch")
      facts.push({
        kind: "look",
        text: `${row.name} has a different InstallId. Check the account and Region before changing parameters.`,
      });
  }
  if (troubled.length > 0)
    facts.push({
      kind: "look",
      text: `CloudFormation reported a stack problem or pending change at ${when} in ${troubled.join(", ")}. Check the stack events before making another change.`,
    });
  if (unread.length > 0)
    facts.push({
      kind: "unknown",
      text: `CloudFormation could not read ${unread.join(", ")} at ${when}. The stack read failed. Check stack identity and cloudformation:DescribeStacks access, then reload Install.`,
    });
  return facts;
}

/** The first full alarm may wait only on a confirmed new install. An absent
 * verdict cannot erase a finished board, and a failed read proves no absence. */
export async function scanProgress(
  ctx: RequestContext,
  noVerdict: boolean,
  board: DashboardInput | null,
  failed: boolean,
) {
  if (!noVerdict || failed) return { stage: null, firstScan: false };
  if (board?.run?.finished) return { stage: { kind: "later" as const, hasReceipt: true }, firstScan: false };
  const stage = await firstScanStage(ctx.deps, ctx.now.getTime());
  return { stage, firstScan: stage.kind === "before" || stage.kind === "running" };
}

export const PagingWindow = z
  .strictObject({
    started: z.string().refine((value) => Number.isFinite(Date.parse(value))),
    intervals: z.strictObject({ full: z.int().positive(), log: z.int().positive().nullable() }),
  })
  .optional();

/** When an alarm that setup rang is due to clear. */
function settlesAt(a: PagingAlarm, window?: import("../types.js").ConsoleHealthRead["pagingWindow"]): number {
  const intervals = window?.intervals ?? {
    full: defaultSchedule().interval_seconds,
    log: LOG_CADENCE.interval_seconds,
  };
  return a.defend_setup
    ? Date.parse(a.defend_setup.due)
    : Date.parse(a.defend_reported ?? window?.started ?? a.read_at) + deadmanSettleS(a.alarm, intervals) * 1000;
}

/** A cached alarm can excuse only the same episode, and only until its producer deadline. */
export function stillSettling(
  a: PagingAlarm,
  now: number,
  window?: import("../types.js").ConsoleHealthRead["pagingWindow"],
) {
  if (!settling(a) || !(Date.parse(a.read_at) <= now)) return false;
  return now < settlesAt(a, window);
}

/** The time by which every one of these alarms is due to clear, or null when that is not known for one of them. */
export function alarmsClearAt(
  read: import("../types.js").ConsoleHealthRead | null,
  ringing: readonly { readonly name: string; readonly since: string | null }[],
  now: number,
): string | null {
  const due = ringing.map((live) => {
    const known = read?.paging?.find((a) => alarmNameOf(a.alarm) === live.name && a.since === live.since);
    return known === undefined || !stillSettling(known, now, read?.pagingWindow)
      ? Number.NaN
      : settlesAt(known, read?.pagingWindow);
  });
  const last = Math.max(...due);
  return ringing.length === 0 || !Number.isFinite(last) ? null : new Date(last).toISOString();
}

export function settlingAlarms(read: import("../types.js").ConsoleHealthRead | null, firstScan: boolean, now: number) {
  return (live: ObservedAlarm) =>
    (firstScan && live.name === alarmNameOf("deadman_full")) ||
    read?.paging?.some(
      (a) => alarmNameOf(a.alarm) === live.name && a.since === live.since && stillSettling(a, now, read.pagingWindow),
    ) === true;
}
