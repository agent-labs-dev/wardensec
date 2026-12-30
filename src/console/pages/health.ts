import { installedInvestigationLanes } from "../../authority/scanner-ai.js";
import { projectedScalars } from "../../rules/evidence-view.js";
import { StateError } from "../../state/errors.js";
import { deploymentOf, type ObservedDefend } from "../defend-deployment.js";
import { noteDisplayReadFailure, readFold, takeDisplayReadFailure } from "../display-reads.js";
import { installWindowNeedRow, readInstallWindow } from "../model/install-window.js";
import { LANE_STALE_MS } from "../model/live-audit.js";
import { readCauseOf, readFailureSentence } from "../model/read-model.js";
import { installedAiLine, MODEL_SETTINGS } from "../scanner-ai.js";
import { commandBlock, defendSetupHtml, OPERATOR_SESSION } from "../terminal-command.js";
import { AGENTS_RECORD_WORDS, MODEL_HEALTH_WORDS, modelPreview } from "../words/agents.js";
import { readFailures } from "../words/read-failures.js";
import { NOT_READ_LABEL, STATUS_WORDS } from "../words/status.js";
import { guideActForCheck } from "./health-guides.js";
import {
  agentHealthLine,
  boardFailureRows,
  cappedCounterWarningHtml,
  checkSummary,
  defendNeedRow,
  defendRefusalNote,
  evidenceGaps,
  readLane,
  readLiveInputNeedRows,
  reconcileLane,
  recordedStall,
  selfAct,
  selfCodeWords,
  sortNeedRows,
  stalledReader,
  timingCellsHtml,
  withSaid,
  wrapDiagnosticsFold,
} from "./health-summary.js";
// Health on the console: is Warden watching? The page draws the verdict it was handed and never
// recomputes or adjusts it: healthOf decides, and posture never reaches it. Missing data is a hatched band labelled "no
// data", never a zero; unwatched places have their own hatch.

import { z } from "zod";
import type { CheckAnswer } from "../../checks/catalogue.js";
import { callToPlanSegments, LANE_SEGMENTS, parseCallToPlan } from "../../lane/latency.js";
import { LANE_BACKLOG_S, LANE_HOUR_MS, LANE_RECORDS_MAX, laneHourOf } from "../../lane/obs.js";
import { type LaneReceipt, RECEIPT_FAULT_KINDS } from "../../lane/receipt.js";
import { RunId } from "../../model/primitives.js";
import type { RunProfile } from "../../model/profile.js";
import type { AlertDelivery } from "../../notify/alert-delivery.js";
import { daysLeft } from "../../notify/license.js";
import { errorInfo } from "../../obs/errors.js";
import {
  type CheckStatus,
  dnsTrafficAlarm,
  type HealthCheckId,
  healthFailureCode,
  licenseCheckStatus,
  PAGER_ALARMS,
  type PagingAlarm,
  type Unanswered,
} from "../../obs/health.js";
import { ALARM_TOKENS, LABEL_DOMAINS } from "../../obs/labels.js";
import { alarmNameOf } from "../../obs/plane.js";
import { HealthVerdict, RunTelemetry, WITNESS_INTEGRITY_CHECKS } from "../../obs/telemetry.js";
import {
  ago,
  CHECK_WORDS,
  checkRowSentence,
  headlineText,
  stepBudgetSentence,
  stepsPastWall,
} from "../../obs/words.js";
import { ROW_LABELS } from "../../posture/assurance.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { escHtml } from "../../render/escape.js";
import { fmtInt, fmtUsd } from "../../render/layouts.js";
import { ASSURANCE_ROWS } from "../../rules/selfcodes/core.js";
import { isSelfCode } from "../../rules/selfcodes/index.js";
import { STEP_LABELS, STEP_NAMES } from "../../run/budgets.js";
import { ulidMs } from "../../run/gate.js";
import type { UnrecordedRun } from "../../state/s3.js";
import { VerdictReadError } from "../../state/verdict-read.js";
import { type HealthState, healthPill, startingPill, waitingPill } from "../html.js";
import { readLive, snapOf } from "../live-read.js";
import { accountReadsOf, ruleSummaryOf } from "../model/account-reads.js";
import { advisoryFactHtml, classifyAdvisoryStatus, type FetchTelling } from "../model/advisory-fetch.js";
import { deliveryEvidenceHtml, readAlertDelivery, readInstallTopics, type TopicRead } from "../model/alert-delivery.js";
import { displayBoard } from "../model/board-read.js";
import { type AgentLine, quotedHtml, type Sentence, sentenceHtml } from "../model/cases.js";
import { completenessOf } from "../model/completeness.js";
import {
  type AlarmRead,
  EDGE_SUBNET_CODE,
  floodSaid,
  looked,
  type OwnNote,
  ownCount,
  PagingWindow,
  readDaemonSetHealth,
  readInstallAlarms,
  readInstallStacks,
  scanProgress,
  wholeBoard,
} from "../model/own-health.js";
import { clockOnWords, clockWords, spanWords } from "../now.js";
import type {
  ConsoleHealthRead,
  EstateChange,
  HealthDetailRead,
  HealthWindow,
  LicenseState,
  RequestContext,
  SeverityCounts,
} from "../types.js";
import {
  type ContainState,
  DETECT_TO_PLAN_PROMISE_S,
  durationWords,
  HEALTH_CONTAIN_WORDS,
  LANE_NONE_WORDS,
  lastHour,
  readContain,
} from "../words/contain.js";
import { DEFEND_PAGE_WORDS } from "../words/defend-page.js";
import { DEFEND_SETUP_WORDS } from "../words/defend-setup.js";
import { EDGE_INTERFACE_WORDS } from "../words/edge-interface.js";
import { CHANGE_READ_WORDS, missedWhy } from "../words/hourly.js";
import {
  ALARM_ABSENT_WORDS,
  ALARM_MEANING,
  ALARM_SOURCE_WORDS,
  ALARM_STARTING,
  DEADMAN_COUNTS,
  HEALTH_ROW_WORDS,
  HEALTH_UNREAD_WORDS,
  INSTALL_PAGE,
  OBSERVED_WORDS,
  OWN_LIMIT_WORDS,
  READER_PARTIAL_WORDS,
  READER_RECOVERY_WORDS,
  READS_BASIS_WORDS,
  TILE_DEST,
  VERDICT_WORDS,
} from "../words/install.js";
import { NOW_SCOPE_WORDS } from "../words/proactive.js";
import { RAIL_WORDS } from "../words/rail.js";
import { BOOK_WORDS } from "../words/rules.js";
import { runFailureWords } from "../words/run-gaps.js";
import { RUNBOOK_WORDS } from "../words/runbook.js";
import { SCAN_COUNT_WORDS } from "../words/scan-counts.js";
import { SCAN_READ_WORDS } from "../words/scan-read.js";
import { START_WORDS } from "../words/start.js";
import { joined } from "../words/unread.js";
import { UNRECORDED_WORDS } from "../words/unrecorded.js";
import { PART_WORDS } from "../words/verdict.js";
import { isoDateWords, isoDateTimeWords as whenIso } from "../words/when.js";
import { type AssuranceRead, assuranceBlock, readAssurance } from "./assurance.js";
import { findingsHref, NO_FILTERS, plural, type StateFilter } from "./findings.js";
import { FAULT_WORDS, type LaneHealthRead, laneMinutes, renderLaneRestarts, SEGMENT_WORDS } from "./health-lane.js";
import {
  checkAnchorId,
  installActionRows,
  installAnchorOwners,
  installCheckAnchor,
  isOwnLimit,
  NEED_KINDS,
  type NeedKind,
  type NeedRow,
  pagerRows,
} from "./health-links.js";
import {
  afterNeeds,
  type ClusterGroups,
  clusterEndpointRows,
  deliveryJudged,
  groupClusterEndpoints,
  HEALTH_TILES,
  type HealthTile,
  installNeedRows,
  observedKind,
  partsNote,
  primaryCheckRow,
  RANK,
  readMeterHtml,
  resolvedTile,
  TILE_WORDS,
  type TileKind,
  type TileReads,
  tileKind,
  tileLink,
  tileMeaning,
  tileSource,
  tileSources,
  tileStatus,
  unansweredBy,
  verdictReadMeterHtml,
  worse,
} from "./health-readback.js";
import { readLicense } from "./license.js";
import { readAdvisoryStatus } from "./vuln-read.js";

export type { ClusterGroups, HealthTile, NeedRow, TileReads };
export { afterNeeds, HEALTH_TILES, installNeedRows, readMeterHtml, tileStatus };

type Full = ConsoleHealthRead["full"];
type Check = Full["checks"][number];

export const HEALTH_WINDOWS = ["24h", "7d", "30d", "90d", "365d"] as const satisfies readonly HealthWindow[];
const WINDOW_WORDS: Readonly<Record<HealthWindow, string>> = {
  "24h": "24 hours",
  "7d": "7 days",
  "30d": "30 days",
  "90d": "90 days",
  "365d": "365 days",
};

// ---- The read ----

const DefendUnread = RunTelemetry.shape.integrity.shape.defend_unread.unwrap();
const isCount = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;

// A read the page may draw, or null: both verdicts parse against the telemetry schema in their own scope, the reads are
// counts with ok never above wanted, and Defend's flag is a boolean.
const SWEEP_STATES: ReadonlySet<string> = new Set(["young", "late", "window", "unknown"]);

export function validHealth(read: HealthReadResult): ConsoleHealthRead | null {
  if (read === null || read === HEALTH_NONE || read instanceof VerdictReadError || typeof read !== "object")
    return null;
  const full = HealthVerdict.safeParse(read.full);
  const integrity = HealthVerdict.safeParse(read.integrity);
  if (!full.success || full.data.scope !== "full") return null;
  if (!integrity.success || integrity.data.scope !== "integrity") return null;
  const r = read.reads;
  if (r !== null) {
    if (typeof r !== "object" || !isCount(r.ok) || !isCount(r.wanted) || !isCount(r.unwatched)) return null;
    if (r.ok > r.wanted) return null;
  }
  if (typeof read.defend_on !== "boolean") return null;
  const codes = read.self_codes;
  if (read.laneStalledAt !== undefined && !Iso.safeParse(read.laneStalledAt).success) return null;
  if (
    codes !== undefined &&
    (!Array.isArray(codes) ||
      codes.length > 64 ||
      !codes.every((c) => isSelfCode(c.code) && (c.band === "critical" || c.band === "high")))
  )
    return null;
  const settled = read.settled;
  if (settled !== undefined && (!Array.isArray(settled) || settled.length > 64 || !settled.every(isSelfCode)))
    return null;
  const look = read.look_codes;
  if (look !== undefined && (!Array.isArray(look) || look.length > 64 || !look.every((c) => isSelfCode(c.code))))
    return null;
  const edge = read.edge_interfaces;
  if (edge !== undefined && !isEdgeInterfaces(edge)) return null;
  const over = read.overruns;
  if (over !== undefined && (!Array.isArray(over) || over.length > STEP_LABELS.length || !over.every(isOverrun)))
    return null;
  const unread = read.defend_unread === undefined ? undefined : DefendUnread.safeParse(read.defend_unread);
  if (unread !== undefined && !unread.success) return null;
  const window = PagingWindow.safeParse(read.pagingWindow);
  if (!window.success) return null;
  const paging = read.paging;
  if (
    paging !== undefined &&
    (!Array.isArray(paging) || paging.length > ALARM_TOKENS.length || !paging.every(isPaging))
  )
    return null;
  const unanswered = read.unanswered;
  if (unanswered !== undefined && (!Array.isArray(unanswered) || !unanswered.every(isUnanswered))) return null;
  const license = read.license;
  if (
    license !== undefined &&
    (typeof license !== "object" ||
      license === null ||
      !LICENSE_STATES.has(license.state) ||
      !(license.days_left === null || Number.isSafeInteger(license.days_left)))
  )
    return null;
  const setup = read.defend_setup;
  if (setup !== undefined && !SETUP_KINDS.has(setup)) return null;
  const rowIds = (ids: unknown) =>
    ids === undefined || (Array.isArray(ids) && ids.every((id) => (ASSURANCE_ROWS as readonly string[]).includes(id)));
  const unreadRows = read.unread_rows;
  const uncheckedRows = read.unchecked_rows;
  if (!rowIds(unreadRows) || !rowIds(uncheckedRows)) return null;
  const sweep = read.defend_sweep;
  if (sweep !== undefined && !SWEEP_STATES.has(sweep)) return null;
  const change = read.change_read === undefined ? undefined : ChangeReadShape.safeParse(read.change_read);
  if (change !== undefined && !change.success) return null;
  return {
    full: full.data,
    integrity: integrity.data,
    reads: r === null ? null : { ok: r.ok, wanted: r.wanted, unwatched: r.unwatched },
    defend_on: read.defend_on,
    ...(codes === undefined ? {} : { self_codes: codes.map((c) => ({ code: c.code, band: c.band })) }),
    ...(read.laneStalledAt === undefined ? {} : { laneStalledAt: read.laneStalledAt }),
    ...(look === undefined ? {} : { look_codes: look.map((c) => ({ code: c.code })) }),
    ...(edge === undefined ? {} : { edge_interfaces: { ...edge } }),
    ...(settled === undefined ? {} : { settled: [...settled] }),
    ...(over === undefined ? {} : { overruns: over.map((o) => ({ ...o })) }),
    ...(unread?.data === undefined ? {} : { defend_unread: unread.data }),
    ...(paging === undefined ? {} : { paging: paging.map((a) => ({ ...a })) }),
    ...(window.data && { pagingWindow: window.data }),
    ...(change === undefined ? {} : { change_read: change.data as NonNullable<ConsoleHealthRead["change_read"]> }),
    ...(unanswered === undefined ? {} : { unanswered: unanswered.map((u) => ({ ...u })) }),
    ...(license === undefined ? {} : { license: { state: license.state, days_left: license.days_left } }),
    ...(setup === undefined ? {} : { defend_setup: setup }),
    ...(unreadRows === undefined || unreadRows.length === 0 ? {} : { unread_rows: [...unreadRows] }),
    ...(uncheckedRows === undefined || uncheckedRows.length === 0 ? {} : { unchecked_rows: [...uncheckedRows] }),
    ...(sweep === undefined ? {} : { defend_sweep: sweep }),
  };
}

function unreadRowsText(v: Pick<ConsoleHealthRead, "unread_rows">): string | null {
  const ids = v.unread_rows ?? [];
  return ids.length === 0 ? null : HEALTH_ROW_WORDS.unread_rows(ids.map((id) => ROW_LABELS[id]));
}

// The console's read of changes, checked whole: times, known steps, whole milliseconds.
const Iso = z.string().refine((x) => Number.isFinite(Date.parse(x)));
const PastWall = z.strictObject({
  step: z.enum(STEP_LABELS),
  duration_ms: z.int().nonnegative(),
  wall_ms: z.int().nonnegative(),
});
const PastWalls = z.array(PastWall).max(STEP_LABELS.length);
const ChangeReadShape = z.strictObject({
  at: Iso.nullable(),
  by: z.enum(["full", "change"]).optional(),
  started: Iso.optional(),
  partial: Iso.optional(),
  overran: z.strictObject({ started: Iso, limited: z.boolean(), steps: PastWalls }).optional(),
  missed: z
    .strictObject({
      started: Iso,
      state: z.string().max(16),
      failed: z.enum(STEP_LABELS).optional(),
      cut: PastWalls,
      marks: z.array(z.string().max(64)).max(32),
    })
    .optional(),
});

const SETUP_KINDS: ReadonlySet<string> = new Set(["owed", "deploying"]);

const LICENSE_STATES: ReadonlySet<string> = new Set(LABEL_DOMAINS.license_state);
const CHECK_ID_SET: ReadonlySet<string> = new Set(Object.keys(CHECK_WORDS));
const isUnanswered = (u: unknown): u is Unanswered => {
  if (typeof u !== "object" || u === null) return false;
  const x = u as Record<string, unknown>;
  if (typeof x.id !== "string" || !CHECK_ID_SET.has(x.id)) return false;
  if (x.kind === "not_run") return true;
  return x.kind === "not_due" && typeof x.due === "string" && Number.isFinite(Date.parse(x.due));
};

const ALARM_TOKEN_SET: ReadonlySet<string> = new Set(ALARM_TOKENS);
const isPaging = (a: unknown): a is NonNullable<ConsoleHealthRead["paging"]>[number] => {
  if (typeof a !== "object" || a === null) return false;
  const x = a as Record<string, unknown>;
  return (
    typeof x.alarm === "string" &&
    ALARM_TOKEN_SET.has(x.alarm) &&
    (x.since === null || (typeof x.since === "string" && Number.isFinite(Date.parse(x.since)))) &&
    typeof x.read_at === "string" &&
    Number.isFinite(Date.parse(x.read_at)) &&
    typeof x.starting === "boolean" &&
    (x.defend_setup === undefined || isSetup(x.defend_setup)) &&
    (x.defend_reported === undefined ||
      (typeof x.defend_reported === "string" && Number.isFinite(Date.parse(x.defend_reported))))
  );
};
const isSetup = (u: unknown): boolean => {
  if (typeof u !== "object" || u === null) return false;
  const x = u as Record<string, unknown>;
  return (
    typeof x.kind === "string" &&
    SETUP_KINDS.has(x.kind) &&
    typeof x.due === "string" &&
    Number.isFinite(Date.parse(x.due))
  );
};

const EDGE_TOKEN = /^[A-Za-z0-9_.:/-]{1,128}$/;
const isEdgeToken = (u: unknown): boolean => u === null || (typeof u === "string" && EDGE_TOKEN.test(u));
const isEdgeInterfaces = (u: unknown): boolean => {
  if (typeof u !== "object" || u === null) return false;
  const x = u as Record<string, unknown>;
  return (
    typeof x.kind === "string" &&
    EDGE_TOKEN.test(x.kind) &&
    isEdgeToken(x.type) &&
    isEdgeToken(x.instance) &&
    Number.isSafeInteger(x.count) &&
    (x.count as number) >= 1
  );
};

const STEP_LABEL_SET: ReadonlySet<string> = new Set(STEP_LABELS);
const isOverrun = (o: unknown): o is NonNullable<ConsoleHealthRead["overruns"]>[number] => {
  if (typeof o !== "object" || o === null) return false;
  const x = o as Record<string, unknown>;
  return (
    typeof x.step === "string" &&
    STEP_LABEL_SET.has(x.step) &&
    isCount(x.duration_ms) &&
    isCount(x.wall_ms) &&
    typeof x.cut === "boolean" &&
    (x.missing === undefined || isCount(x.missing))
  );
};

/**
 * One of Warden's own checks on its install, in a reader's words: the plain label every finding of it carries, as a
 * sentence; its title when it has none.
 */
export { selfCodeWords };

/**
 * The open codes behind self.critical at a status (fail: critical, attention: high), in words, sorted and once each.
 * The check's words alone name none; the console names each.
 */
export function selfCodeTitles(v: Pick<ConsoleHealthRead, "self_codes">, status: CheckStatus): string[] {
  if (status !== "fail" && status !== "attention") return [];
  const words = (v.self_codes ?? []).flatMap((c) => {
    const failing = c.code === "LANE_STALLED" || healthFailureCode(c.code, c.band);
    return isSelfCode(c.code) && (status === "fail" ? failing : !failing && c.band === "high")
      ? [selfCodeWords(c.code)]
      : [];
  });
  return [...new Set(words)].sort();
}

/**
 * A check's sentence: the license's one state, steps.budget's step with how long it ran and its budget, the change
 * check's reads as their records state them.
 */
export function namedCheckSentence(
  v: Pick<ConsoleHealthRead, "self_codes" | "overruns" | "license" | "defend_sweep" | "change_read" | "paging">,
  id: HealthCheckId,
  status: CheckStatus,
  figures: { readonly value: number | null; readonly target: number | null } = { value: null, target: null },
): string {
  const sentence = checkRowSentence({ id, status, ...figures });
  if (id === "cadence.log" && v.change_read !== undefined) return changeSentence(v.change_read, status) ?? sentence;
  if (id === "steps.budget") {
    const o = v.overruns?.[0];
    const fits = o !== undefined && (status === "fail") === o.cut && (status === "fail" || status === "attention");
    return fits ? stepBudgetSentence(o) : sentence;
  }
  if (id === "license" && v.license !== undefined && status !== "unknown") return licenseSentence(v.license);
  if (id === "self.critical") return selfCodeTitles(v, status)[0] ?? sentence;
  if (id === "alarms.pager" && status === "attention" && v.paging?.some((a) => dnsTrafficAlarm(a.alarm)))
    return HEALTH_ROW_WORDS.dns_traffic;
  if (id === "alarms.pager" && status === "fail") return PART_WORDS.alarm_rang;
  const look = v.defend_sweep;
  if (id === "defend.sweep" && status === "attention" && (look === "window" || look === "late"))
    return HEALTH_ROW_WORDS.defend_sweep_look[look];
  return sentence;
}

/** Health's change-check row in facts: what the newest reads are, and what a check that did not read states. */
export function changeSentence(c: NonNullable<ConsoleHealthRead["change_read"]>, status: CheckStatus): string | null {
  const W = CHANGE_READ_WORDS;
  const missed = c.missed === undefined ? null : W.missed(whenIso(c.missed.started), missedWhy(c.missed));
  if (status === "fail")
    return c.at === null ? W.none : [W.late(whenIso(c.at)), missed].filter((x) => x !== null).join(" ");
  if (status !== "attention" || missed === null || c.at === null) return null;
  return `${missed} ${W.newest(c.by === "full", whenIso(c.started ?? c.at), whenIso(c.at))}`;
}

function licenseSentence(l: NonNullable<ConsoleHealthRead["license"]>): string {
  const W = HEALTH_ROW_WORDS.license;
  return W[l.state as LicenseState](l.days_left);
}

/**
 * The verdict's headline as the console says it: the same verdict, its rows counted by kind as Needs a person lists
 * them, and its first row named in a reader's words.
 */
export function consoleHeadline(
  v: ConsoleHealthRead,
  elapsed = 0,
  agoOf: (seconds: number) => string = ago,
  beside: readonly NeedRow[] = [],
): string {
  const text = headlineText(v.full, elapsed, agoOf);
  const f = v.full;
  const allRows = [...needRows(v), ...beside];
  const actionRows = allRows.filter((r) => !isOwnLimit(r));
  const rows = actionRows.length > 0 || f.headline === "healthy" ? actionRows : allRows;
  if (rows.length === 0) return text;
  const counts = countsWords(rows);
  if (f.headline === "healthy") {
    const doubt = beside.find((r) => r.kind === "look" || r.kind === "unknown");
    return doubt !== undefined
      ? `${counts.charAt(0).toUpperCase()}${counts.slice(1)}. ${doubt.text}`.trim()
      : `${text} ${counts.charAt(0).toUpperCase()}${counts.slice(1)}.`;
  }
  if (f.headline !== "attention" && f.headline !== "failing") return text;
  const first = primaryCheckRow(rows, allRows, f.slots.check, f.headline === "failing", true) as NeedRow;
  const W = HEALTH_ROW_WORDS.headline;
  if (f.headline === "attention") return W.attention(counts, first.text);
  const since = f.slots.since === undefined ? "" : W.since(whenIso(f.slots.since));
  return rows.length === 1 ? W.failing_one(first.text, since) : W.failing(counts, first.text, since);
}

/** The rows of Needs a person counted by kind, in the list's order: "3 to look at; 1 check not due yet". */
export function countsWords(rows: readonly NeedRow[]): string {
  return NEED_KINDS.flatMap((k) => {
    const n = rows.filter((r) => r.kind === k).length;
    return n === 0 ? [] : [HEALTH_ROW_WORDS.counts[k](n)];
  }).join("; ");
}

/** The reader answered and no full scan has left a verdict yet: a new install, before its first scan. */
export const HEALTH_NONE = "none" as const;

/** A verdict; HEALTH_NONE when none exists yet; null when it could not be read (a throw, a malformed answer, no reader). */
export type HealthReadResult = ConsoleHealthRead | VerdictReadError | null | typeof HEALTH_NONE;

// The console's health read: the dependency's answer, validated. A reader that answers null has no verdict yet (no full
// scan on record), which only a new install does. A throw, an absent reader or a malformed answer is null, which every
// surface says as Unknown and "could not read": it is never "the first scan writes one".
export async function readHealth(ctx: Pick<RequestContext, "deps">): Promise<HealthReadResult> {
  if (ctx.deps.health === undefined) return null;
  try {
    const raw = await ctx.deps.health();
    if (raw === null) return HEALTH_NONE;
    const read = validHealth(raw);
    if (read === null)
      noteDisplayReadFailure("health", new StateError("STATE_OBJECT_INVALID", "Invalid health result"));
    return read;
  } catch (e) {
    if (e instanceof VerdictReadError) return e;
    ctx.deps.log.debug("console.read.failed", { read: "health", error: errorInfo(e) });
    return null;
  }
}

async function readEstate(ctx: RequestContext, window: HealthWindow): Promise<EstateChange | null> {
  if (ctx.deps.estateChange === undefined) return null;
  try {
    return await ctx.deps.estateChange(window);
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "estate_change", error: errorInfo(e) });
    return null;
  }
}

async function readDetail(ctx: RequestContext): Promise<HealthDetailRead | null> {
  if (ctx.deps.healthDetail === undefined) return null;
  try {
    const [detail, cron] = await Promise.all([ctx.deps.healthDetail(), ctx.deps.kube?.cronJob().catch(() => null)]);
    const request = cron?.memoryRequest;
    return detail === null || request === undefined ? detail : { ...detail, scannerMemoryRequest: request };
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "health_detail", error: errorInfo(e) });
    return null;
  }
}

// ---- The pill ----

const PILL: Readonly<Record<Full["verdict"], HealthState>> = {
  healthy: STATUS_WORDS.ok,
  attention: STATUS_WORDS.look,
  failing: STATUS_WORDS.failing,
  unknown: STATUS_WORDS.unknown,
};

export function pillState(read: HealthReadResult): HealthState {
  const v = validHealth(read);
  return v === null ? STATUS_WORDS.unknown : PILL[v.full.verdict];
}

export const HEALTH_NOT_READ = HEALTH_UNREAD_WORDS.short;
/** The rail of an install whose first scan has not finished: not a failed read. */
export const HEALTH_FIRST_SCAN = START_WORDS.no_scans;
const HEALTH_NONE_WORDS = "There is no health result to judge yet. The first finished scan writes one.";

/** The rail's line: a healthy verdict in numbers, any other in the words the Health page uses. */
function railHeadline(read: ConsoleHealthRead, elapsed: number, agoOf: (seconds: number) => string = ago): string {
  const v = read.full;
  if (v.headline !== "healthy") return consoleHeadline(read, elapsed, agoOf);
  const s = v.slots;
  const full = s.full_ago_s === undefined ? "at an unknown time" : agoOf(s.full_ago_s + elapsed);
  return RAIL_WORDS.healthy(full);
}

export function firstHealthCheck(
  read: HealthReadResult,
  delivery: AlertDelivery | null = null,
): HealthCheckId | undefined {
  const v = validHealth(read);
  return v === null ? undefined : installCheckAnchor(needRows(v), delivery);
}

/**
 * The rail foot's health line: the pill and the headline beside it (html.ts fills both slots). Given the page's now, its
 * ages are counted to now rather than to when the verdict was computed.
 */
export function healthChrome(
  read: HealthReadResult,
  nowMs?: number,
  nextFullScan: string | null = null,
  firstRunning: string | null = null,
  delivery: AlertDelivery | null = null,
): {
  healthPill: string;
  healthHeadline: string;
  healthScanHtml?: string;
} {
  const v = validHealth(read);
  const asOf = v === null ? Number.NaN : Date.parse(v.full.as_of);
  const elapsed = nowMs === undefined || !Number.isFinite(asOf) ? 0 : Math.max(0, Math.floor((nowMs - asOf) / 1000));
  const base = {
    healthPill: healthPill(pillState(v), v === null ? undefined : installCheckAnchor(needRows(v), delivery)),
  };
  if (v === null) {
    if (read !== HEALTH_NONE) return { ...base, healthHeadline: verdictFailureWords(read, HEALTH_NOT_READ) };
    const started = firstRunning === null ? Number.NaN : Date.parse(firstRunning);
    if (Number.isFinite(started)) {
      const at = nowMs === undefined ? clockWords(started) : clockOnWords(started, nowMs);
      return { healthPill: startingPill(), healthHeadline: START_WORDS.rail(at) };
    }
    return {
      healthPill: waitingPill(),
      healthHeadline:
        nextFullScan === null ? HEALTH_FIRST_SCAN : `${HEALTH_FIRST_SCAN} · next full scan ${nextFullScan}`,
    };
  }
  const text = railHeadline(v, elapsed);
  const fullAgo = v.full.slots.full_ago_s;
  const scan =
    fullAgo === undefined
      ? {}
      : {
          healthScanHtml: `Last ${escHtml(RAIL_WORDS.scanned)} ${
            nowMs === undefined
              ? escHtml(ago(fullAgo + elapsed))
              : `<span data-ago="${escHtml(new Date(nowMs - (fullAgo + elapsed) * 1000).toISOString())}" data-coarse>${escHtml(ago(fullAgo + elapsed))}</span>`
          }`,
        };
  return { ...base, ...scan, healthHeadline: text };
}

/** No page folds a fold: what had folds of its own stands open, under a heading, inside the one around it. */
const unfolded = (html: string): string =>
  html
    .replace(/<summary\b[^>]*>(<h\d[\s\S]*?)<\/summary>/g, "$1")
    .replace(/<summary\b[^>]*>([\s\S]*?)<\/summary>/g, "<h3>$1</h3>")
    .replace(/<details\b([^>]*)>/g, (_tag, rest: string) => `<div${rest.replace(/ open\b/, "")}>`)
    .replace(/<\/details>/g, "</div>");

const verdictFailureWords = (read: HealthReadResult, otherwise: string): string =>
  read instanceof VerdictReadError
    ? VERDICT_WORDS.read_failure(read.run, whenIso(read.finished), whenIso(read.checked), read.kind)
    : otherwise;
const timeHtml = (iso: string): string => `<time datetime="${escHtml(iso)}">${escHtml(whenIso(iso))}</time>`;

// The two hatches, defined once per page as SVG patterns: drawn by attributes, coloured by class, no inline style.
const HATCH_DEFS =
  '<svg class="hatch-defs" width="0" height="0" aria-hidden="true" focusable="false"><defs>' +
  '<pattern id="hatch-nodata" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line class="hatch-line" x1="0" y1="0" x2="0" y2="6"/></pattern>' +
  '<pattern id="hatch-unwatched" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="rotate(-45)"><line class="hatch-line-unwatched" x1="0" y1="0" x2="0" y2="4"/></pattern>' +
  "</defs></svg>";

function hatch(kind: "nodata" | "unwatched"): string {
  return `<svg class="hatch hatch-${kind}" viewBox="0 0 60 8" width="60" height="8" aria-hidden="true" focusable="false"><rect width="60" height="8" fill="url(#hatch-${kind})"/></svg>`;
}

const NO_DATA = `${hatch("nodata")}<span class="nodata">no data</span>`;

// ---- Block 1: the verdict band ----

const DRIVER_WORDS: Readonly<Record<Full["driver"], string>> = {
  witness: "Driven by the Watchdog",
  scanner: "Driven by the scanner's own record",
  clock: "Driven by the clock: a run is overdue",
  none: VERDICT_WORDS.clear,
};

// What drives the verdict, then what the newest read could not see, from the same list Now names; a healthy verdict
// says nothing limits Warden only when that list is empty.
// `doubts`: a check Warden cannot judge or a note of its own checks is below the line.
function driverHtml(driver: Full["driver"], blind: readonly Sentence[], doubts = false): string {
  if (blind.length === 0) return driver === "none" && doubts ? "" : `${escHtml(DRIVER_WORDS[driver])}.`;
  const items = blind.map((x) => sentenceHtml(joined(x)).replace(/\.$/, "")).join("; ");
  const limits = `<a href="/#state">${escHtml(VERDICT_WORDS.limits(blind.length))}</a>: ${items}.`;
  return driver === "none" ? limits : `${escHtml(DRIVER_WORDS[driver])}. ${limits}`;
}

export function verdictBand(read: HealthReadResult, blind: readonly Sentence[] = []): string {
  const v = validHealth(read);
  if (v === null) {
    return `<section class="verdict-band verdict-unknown" aria-labelledby="verdict-h"><h1 id="verdict-h">Health</h1><p class="verdict-headline">${escHtml(read === HEALTH_NONE ? VERDICT_WORDS.none : verdictFailureWords(read, VERDICT_WORDS.unread))}</p></section>`;
  }
  const f = v.full;
  return [
    `<section class="verdict-band verdict-${f.verdict}" aria-labelledby="verdict-h"><h1 id="verdict-h">Health</h1>`,
    `<p class="verdict-headline">${escHtml(consoleHeadline(v))}</p>`,
    `<p class="verdict-meta">${driverHtml(f.driver, blind)} Computed ${timeHtml(f.as_of)}.</p></section>`,
  ].join("");
}

/**
 * Who could not see what the live record lists: the run that wrote it. A change check is named by its start, as Runs
 * lists it, with the newer one that has started since. The full scan of the board needs no name here.
 */
export function blindBy(
  version: string | undefined,
  fullScan: string | undefined,
  newestCheck: string | undefined,
  now: number,
): string {
  const writer = version?.split(".")[0] ?? "";
  if (fullScan === undefined || writer === fullScan || !RunId.safeParse(writer).success) return "Warden cannot see";
  const at = ulidMs(writer);
  const newer = Date.parse(newestCheck ?? "");
  return NOW_SCOPE_WORDS.check_unseen(clockOnWords(at, now), newer - at >= 60_000 ? clockOnWords(newer, now) : null);
}

/** What a status page or an alert outside the console carries: the one word, never what was seen. */
export const outsideWords = (pill: HealthState): string => VERDICT_WORDS.outside(pill);

/**
 * Install's opening verdict: one headline, then one muted line with what drives it and what is shown outside. The
 * page's own h1 names the page, so this block carries no heading.
 */
export function verdictLine(
  read: HealthReadResult,
  blind: readonly Sentence[] = [],
  starting: { readonly since: string; readonly now: number } | null = null,
  looks: readonly OwnNote[] = [],
  noted: readonly OwnNote[] = [],
  activeAttack = false,
  delivery: AlertDelivery | null = null,
  now?: number,
  observed: readonly NeedRow[] = [],
  endpoints: ClusterGroups | null = null,
  panel?: ReturnType<typeof checkRows>,
  blindTo = "Warden cannot see",
): string {
  const v = validHealth(read);
  const endpointRows = clusterEndpointRows(endpoints);
  if (v === null) {
    const retry = now === undefined || read === HEALTH_NONE ? "" : ' <a href="/install#health">Retry health</a>';
    const since = starting === null ? Number.NaN : Date.parse(starting.since);
    const failure =
      now === undefined
        ? undefined
        : takeDisplayReadFailure(
            "health",
            read instanceof VerdictReadError
              ? (cause) => readFailures.health(cause, verdictFailureWords(read, ""))
              : undefined,
          );
    const head =
      failure ??
      (read !== HEALTH_NONE
        ? verdictFailureWords(read, now === undefined ? VERDICT_WORDS.unread : VERDICT_WORDS.failed(now))
        : starting !== null && Number.isFinite(since)
          ? VERDICT_WORDS.starting(clockOnWords(since, starting.now), spanWords(starting.now - since))
          : VERDICT_WORDS.none);
    const alarm = read instanceof VerdictReadError ? `<p class="sub">${escHtml(VERDICT_WORDS.read_alarm)}</p>` : "";
    const listed = panel?.rows ?? [...observed, ...endpointRows];
    return `<section class="verdict-band verdict-${panel?.grade === "Failing" ? "failing" : "unknown"} install-verdict" id="check-summary" aria-label="Status"><p class="verdict-headline">${escHtml(head)}${retry}${failure === undefined ? "" : ' <a href="/install">Retry this page</a>'}</p>${listed.length === 0 ? "" : `<p><a href="#needs">${escHtml(panel?.line || countsWords(listed))}</a></p>`}${alarm}</section>`;
  }
  const f = v.full;
  const { rows, limits } = panel ?? checkRows(read, looks, noted, delivery, observed, endpoints, null);
  const counts = panel?.line || countsWords(rows);
  const elapsed = now === undefined ? 0 : (now - Date.parse(f.as_of)) / 1000;
  const since =
    f.headline === "failing" && f.slots.since !== undefined
      ? ` · ${escHtml(INSTALL_PAGE.status_since(whenIso(f.slots.since)))}`
      : "";
  const head =
    counts !== ""
      ? `<a href="#needs">${escHtml(counts)}</a>${since}`
      : escHtml(headlineText(f, elapsed, ago, activeAttack));
  const primary = primaryCheckRow(
    rows,
    [...rows, ...limits],
    f.slots.check,
    rows.some((r) => r.kind === "fail"),
  );
  const first =
    primary === undefined
      ? ""
      : `<p class="sub">${escHtml(INSTALL_PAGE.first_check(CHECK_WORDS[primary.check].what))}</p>`;
  const firstGap = blind[0];
  const critical =
    firstGap === undefined
      ? ""
      : `<p class="muted">${escHtml(blindTo)}: ${sentenceHtml(joined(firstGap)).replace(/\.$/, "")}.</p>`;
  const doubts = noted.length > 0 || rows.some((r) => r.kind === "unknown" || r.kind === "fail");
  const driven = driverHtml(f.driver, blind, doubts);
  const extraAttention = rows.some((r) => r.kind !== "not_due");
  return `<section class="verdict-band verdict-${rows.some((r) => r.kind === "fail") ? "failing" : f.verdict === "healthy" && extraAttention ? "attention" : f.verdict} install-verdict" id="check-summary" aria-label="Status"><p class="verdict-headline">${head}</p>${first}${critical}<details class="fold"><summary>${INSTALL_PAGE.health_readback}</summary><p class="verdict-meta">${driven === "" ? "" : `${driven} `}Computed ${timeHtml(f.as_of)}.</p></details></section>`;
}

// ---- Block 2: the tile row ----

function tileHtml(
  tile: HealthTile,
  v: ConsoleHealthRead,
  license: CheckStatus | null = null,
  scan: TileReads | null = null,
  fetchFailing = false,
  delivery: AlertDelivery | null = null,
  now?: number,
  observed: readonly NeedRow[] = [],
): string {
  const why = unansweredBy(v);
  const target = resolvedTile(tile, v, why);
  const kinds = v.full.checks
    .filter((c) => tile.checks.includes(c.id))
    .flatMap((c) => {
      const k = tileKind(c, why);
      return k === null ? [] : [k];
    });
  const head = `<span class="tile-name">${escHtml(target.label)}</span>`;
  const seen = observedKind(tile, observed);
  const liveLicense: TileKind | null = tile.id === "license" ? license : null;
  if (kinds.length === 0) {
    const fallback = liveLicense !== null ? worse(liveLicense, seen) : seen;
    if (fallback === null) {
      return tileLink(target, "nodata", `${head}<span class="tile-state">${NO_DATA}</span>${tileMeaning(tile)}`);
    }
    const note =
      liveLicense !== null && now !== undefined
        ? tileSource(VERDICT_WORDS.license_source, new Date(now).toISOString(), now)
        : "";
    return tileLink(
      target,
      fallback,
      `${head}<span class="tile-state">${TILE_WORDS[fallback]}</span>${tileMeaning(tile)}${note}`,
    );
  }
  const low = kinds.reduce((a, b) => (RANK[b] < RANK[a] ? b : a));
  const status: TileKind = low === "not_due" ? low : tileStatus(tile, v, low);
  // Defend still being set up has not answered yet, which is not OK.
  // The change check's newest check read only part of what it reads: never OK.
  const partlyRead = tile.id === "hourly_run" && status === "pass" ? (v.change_read?.partial ?? null) : null;
  // No change check has run yet: nothing to call OK, as Runs says ("No change check has finished yet").
  const logCheck = v.full.checks.find((c) => c.id === "cadence.log") as { value?: number | null } | undefined;
  const noChangeCheck =
    tile.id === "hourly_run" &&
    status === "pass" &&
    v.change_read === undefined &&
    (logCheck?.value === undefined || logCheck.value === null);
  const judged: TileKind =
    (tile.id === "defend" && v.defend_setup !== undefined && status === "pass") || noChangeCheck
      ? "not_due"
      : partlyRead !== null
        ? "attention"
        : status;
  // The advisory fetch is Intelligence's too: a fetch that brings no list is never OK, and is said as a fact.
  const fetched: TileKind =
    tile.id === "intelligence" && fetchFailing && RANK[judged] > RANK.limited ? "limited" : judged;
  // A scan that left something about your accounts unread is never OK, whatever its read count.
  const partly = tile.id === "reads" && (scan?.gaps ?? 0) > 0;
  const base: TileKind =
    tile.id === "delivery"
      ? deliveryJudged(fetched, delivery)
      : partly && RANK[fetched] > RANK.attention
        ? "attention"
        : fetched;
  const worst: TileKind = worse(worse(base, liveLicense), seen);
  let note = "";
  if (tile.id === "full_run" && scan?.finished !== undefined) {
    note = `<span class="tile-note">Last full scan record finished ${timeHtml(scan.finished)}.</span>`;
  }
  if (tile.id === "reads" && scan !== null) {
    const counted = SCAN_READ_WORDS.tile(fmtInt(scan.made), fmtInt(scan.tried));
    const gaps = Math.max(0, scan.tried - scan.made);
    const said =
      scan.word === undefined
        ? counted
        : `${scan.word}: ${counted}${gaps === 0 ? "" : `; ${plural(gaps, "result")} missing`}`;
    const nowrapRuleIds = (text: string): string =>
      quotedHtml(text).replace(
        /\b(?:V-\d+[a-z]?|LR-\d+|CR-\d+|P-\d+)\b/g,
        (id) => `<code class="rule-id">${id}</code>`,
      );
    const gapSummary =
      scan.gapNames === undefined || scan.gapNames.length === 0
        ? ""
        : scan.gapNames.length === 1
          ? `<span class="tile-note">${nowrapRuleIds(scan.gapNames[0] as string)}</span>`
          : `<span class="tile-note">${nowrapRuleIds(scan.gapNames[0] as string)} (+${fmtInt(scan.gapNames.length - 1)} more in Coverage)</span>`;
    note = `<span class="tile-note">${nowrapRuleIds(said)}</span>${verdictReadMeterHtml(v, scan)}${gapSummary}`;
  } else if (tile.id === "reads" && v.reads !== null) {
    note = `<span class="tile-note">${escHtml(SCAN_READ_WORDS.tile(fmtInt(v.reads.ok), fmtInt(v.reads.wanted)))}</span>${verdictReadMeterHtml(v)}`;
  }
  if (tile.id === "reads" && v.reads !== null) {
    if (v.reads.unwatched > 0) {
      note += `<span class="tile-note">${hatch("unwatched")}${escHtml(plural(v.reads.unwatched, "place"))} unwatched</span>`;
    }
  }
  if (tile.id === "hourly_run" && partlyRead) {
    note = `<span class="tile-note">${escHtml(HEALTH_ROW_WORDS.change_partial(whenIso(partlyRead)))}</span>`;
  }
  const unreadRows = tile.id === "authority" && worst === "unknown" ? unreadRowsText(v) : null;
  if (unreadRows !== null) note = `<span class="tile-note">${escHtml(unreadRows)}</span>`;
  const missed =
    tile.id === "hourly_run" && status === "attention" ? changeSentence(v.change_read ?? { at: null }, status) : null;
  if (missed !== null && v.change_read?.missed !== undefined)
    note = `<span class="tile-note">${escHtml(missed)}</span>`;
  const overran = v.change_read?.overran;
  if (tile.id === "hourly_run" && status === "pass" && overran !== undefined && overran.steps.length > 0) {
    const line = CHANGE_READ_WORDS.overran(whenIso(overran.started), overran.limited, stepsPastWall(overran.steps));
    note += `<span class="tile-note">${escHtml(line)}</span>`;
  }
  if (tile.id === "defend" && v.defend_unread !== undefined) {
    note = `<span class="tile-note">${escHtml(DEFEND_PAGE_WORDS.health_unread(v.defend_unread.read, v.defend_unread.reason))}</span>`;
  }
  if (liveLicense !== null && now !== undefined) {
    note += tileSource(VERDICT_WORDS.license_source, new Date(now).toISOString(), now);
  }
  const direct = scan?.finished !== undefined && tile.id === "reads";
  if (direct) note += tileSource(VERDICT_WORDS.scan_source, scan.finished, now);
  if (worst === "unknown") note += partsNote(tile, v, why);
  return tileLink(
    target,
    worst,
    `${head}<span class="tile-state">${TILE_WORDS[worst]}</span>${tileMeaning(tile)}${note}`,
  );
}

// The Watchdog's tile shows once a run carries a Watchdog check, and never where no Watchdog is bound or read.
function witnessShown(v: ConsoleHealthRead | null, t: HealthTile): boolean {
  if (v === null) return false;
  const carried = v.full.checks.some((c) => t.checks.includes(c.id));
  return carried && !(v.unanswered ?? []).some((u) => u.kind === "not_run" && t.checks.includes(u.id));
}

/**
 * A tile before the first full scan wrote a verdict: the license, which the console reads itself, judged; every other
 * check not due yet, since that scan answers it.
 */
function firstScanTile(
  t: HealthTile,
  license: CheckStatus | null,
  fetchFailing = false,
  running: string | null = null,
  delivery: AlertDelivery | null = null,
  now?: number,
  observed: readonly NeedRow[] = [],
): string {
  const seen = observedKind(t, observed);
  if (t.id === "delivery" && delivery !== null && (delivery.kind === "awaiting_defend" || delivery.check !== null)) {
    const k = worse("attention", seen);
    return tileLink(
      t,
      k,
      `<span class="tile-name">${escHtml(t.label)}</span><span class="tile-state">${TILE_WORDS[k]}</span>`,
    );
  }
  const kind: TileKind = worse(
    t.id === "license" && license !== null
      ? license
      : t.id === "intelligence" && fetchFailing
        ? "limited"
        : t.id === "full_run" && running !== null
          ? "running"
          : "not_due",
    seen,
  );
  const note =
    kind === "running" && running !== null
      ? `<span class="tile-note">${escHtml(HEALTH_ROW_WORDS.running_since(running))}</span>`
      : t.id === "license" && license !== null && now !== undefined
        ? tileSource(VERDICT_WORDS.license_source, new Date(now).toISOString(), now)
        : "";
  return tileLink(
    t,
    kind,
    `<span class="tile-name">${escHtml(t.label)}</span><span class="tile-state">${TILE_WORDS[kind]}</span>${tileMeaning(t)}${note}`,
  );
}

function unreadTile(
  tile: HealthTile,
  read: HealthReadResult,
  license: CheckStatus | null,
  scan: TileReads | null,
  now?: number,
  observed: readonly NeedRow[] = [],
): string {
  const seen = observedKind(tile, observed);
  const kind: TileKind | null = tile.id === "license" && license !== null ? worse(license, seen) : seen;
  let note = "";
  if (tile.id === "license" && license !== null && now !== undefined) {
    note = tileSource(VERDICT_WORDS.license_source, new Date(now).toISOString(), now);
  } else if (tile.id === "reads" && scan !== null) {
    note = `<span class="tile-note">${escHtml(SCAN_READ_WORDS.tile(fmtInt(scan.made), fmtInt(scan.tried)))}</span>${readMeterHtml(scan.made, scan.tried)}`;
    note += tileSource(VERDICT_WORDS.scan_source, scan.finished, now);
  } else if (read instanceof VerdictReadError && tile.id === "full_run") {
    note = tileSource(VERDICT_WORDS.scan_finished, read.finished, now);
  }
  const inner = `<span class="tile-name">${escHtml(tile.label)}</span><span class="tile-state">${kind === null ? NO_DATA : TILE_WORDS[kind]}</span>${tileMeaning(tile)}${note}`;
  return tileLink(tile, kind ?? "nodata", inner);
}

/**
 * `license`: the license check as the console judges it from its own read, or null when that was not read. `running`:
 * when the first full scan started, in words, while it runs.
 */
export function tileRow(
  read: HealthReadResult,
  license: CheckStatus | null = null,
  scan: TileReads | null = null,
  fetchFailing = false,
  running: string | null = null,
  delivery: AlertDelivery | null = null,
  now?: number,
  installed = false,
  deployment: ObservedDefend | null = null,
  observed: readonly NeedRow[] = [],
): string {
  const v = validHealth(read);
  const tiles = HEALTH_TILES.filter(
    (t) =>
      (!installed || t.id !== "intelligence") &&
      (t.defendOnly !== true || (deployment === null ? v?.defend_on === true : deployment.kind === "active")) &&
      (t.witnessOnly !== true || witnessShown(v, t)),
  );
  const body =
    v === null
      ? tiles
          .map((t) =>
            read === HEALTH_NONE || (t.id === "delivery" && delivery?.check != null)
              ? firstScanTile(t, license, fetchFailing, running, delivery, now, observed)
              : unreadTile(t, read, license, scan, now, observed),
          )
          .join("")
      : tiles.map((t) => tileHtml(t, v, license, scan, fetchFailing, delivery, now, observed)).join("");
  const refused =
    deployment?.kind === "refused"
      ? tileLink(
          { href: "#needs", label: "Defend", dest: TILE_DEST.needs },
          "fail",
          `<span class="tile-name">Defend</span><span class="tile-state">${TILE_WORDS.fail}</span><span class="tile-note">${escHtml(deployment.issue ?? deployment.words)}</span>`,
        )
      : "";
  return `${tileSources(read, v, license, scan, now)}<section class="tile-row" aria-label="Health by part">${body}${refused}</section>`;
}

// ---- Block 3: Needs a person ----

function actOf(c: Check): NeedRow["act"] {
  if (c.id === "license") return HEALTH_ROW_WORDS.license.act;
  if (c.id === "chain.defend") return RUNBOOK_WORDS.defend_ledger;
  return HEALTH_ROW_WORDS.actions[c.id] ?? guideActForCheck(c.id, c.runbook, CHECK_WORDS[c.id].what);
}

/**
 * Every check that is not passing, as a person reads it: failing first, then to look at, then what Warden cannot tell,
 * then what is not due yet; newest first within a kind. Each open self code behind self.critical is a row of its own.
 * A check nothing on this install feeds is not a row: notRunLine names those once.
 */
export function needRows(v: ConsoleHealthRead): NeedRow[] {
  const why = unansweredBy(v);
  const rows: NeedRow[] = [];
  for (const c of v.full.checks) {
    if (c.status === "pass") {
      if (c.id === "self.critical" && v.self_codes?.some((x) => x.code === "LANE_STALLED")) rows.push(recordedStall());
      continue;
    }
    const u = c.status === "unknown" ? why.get(c.id) : undefined;
    if (u?.kind === "not_run") continue;
    const base = { check: c.id, since: null, due: null, code: null };
    if (u?.kind === "not_due") {
      // A reported Defend's row says its own bound in its sentence.
      const told = c.id === "defend.sweep" && v.defend_setup !== "deploying";
      const text = told ? HEALTH_ROW_WORDS.defend_sweep_not_due.reported(whenIso(u.due)) : notDueText(v, c.id);
      rows.push({ ...base, kind: "not_due", text, act: null, due: told ? null : u.due });
      continue;
    }
    const kind: NeedKind = c.status === "fail" ? "fail" : c.status === "attention" ? "look" : "unknown";
    const codes =
      c.id === "self.critical" && kind !== "unknown"
        ? (v.self_codes ?? []).flatMap((x) => (isSelfCode(x.code) ? [{ code: x.code, band: x.band }] : []))
        : [];
    if (codes.length > 0) {
      const seen = new Set<string>();
      for (const x of codes) {
        const text =
          x.code === EDGE_SUBNET_CODE && v.edge_interfaces !== undefined
            ? EDGE_INTERFACE_WORDS.sentence(v.edge_interfaces)
            : selfCodeWords(x.code);
        if (seen.has(text)) continue;
        seen.add(text);
        rows.push({
          ...base,
          kind: x.code === "LANE_STALLED" || healthFailureCode(x.code, x.band) ? "fail" : "look",
          text,
          act: selfAct(x.code),
          code: x.code,
          band: x.band,
        });
      }
      continue;
    }
    const named = namedCheckSentence(v, c.id, c.status, c);
    const unread = c.id === "assurance.drift" && kind === "unknown" ? unreadRowsText(v) : null;
    const text = unread === null ? named : `${named} ${unread}`;
    rows.push({ ...base, kind, text, act: actOf(c), since: c.since });
  }
  rows.push(...lookRows(v.look_codes ?? [], rows));
  foldPartialReads(rows);
  const order = new Map(rows.map((r, i) => [r, i]));
  const at = (r: NeedRow): number => (r.since === null ? Number.NEGATIVE_INFINITY : Date.parse(r.since));
  return rows.sort(
    (a, b) =>
      NEED_KINDS.indexOf(a.kind) - NEED_KINDS.indexOf(b.kind) ||
      at(b) - at(a) ||
      (order.get(a) ?? 0) - (order.get(b) ?? 0),
  );
}

/**
 * One partial full scan is one row: when reads went missing, the run's row names them as the cause and the reads rows
 * fold into it, keeping the worse kind.
 */
function foldPartialReads(rows: NeedRow[]): void {
  const run = rows.findIndex((r) => r.check === "run.state" && r.kind === "look");
  if (run < 0) return;
  const reads = rows.filter((r) => (r.check === "coverage.reads" && r.kind !== "unknown") || r.code === "COVERAGE_GAP");
  if (reads.length === 0) return;
  const failing = reads.some((r) => r.kind === "fail");
  rows[run] = {
    ...(rows[run] as NeedRow),
    kind: failing ? "fail" : "look",
    text: HEALTH_ROW_WORDS.partial_reads,
    act: HEALTH_ROW_WORDS.actions["coverage.reads"] ?? null,
  };
  for (const r of reads) rows.splice(rows.indexOf(r), 1);
}

// Self codes below high that take away detection or integrity: each is a row to look at, in its own words, once.
function lookRows(codes: readonly { readonly code: string }[], shown: readonly NeedRow[]): NeedRow[] {
  const seen = new Set(shown.map((r) => r.text));
  const out: NeedRow[] = [];
  for (const { code } of codes) {
    if (!isSelfCode(code)) continue;
    const text = selfCodeWords(code);
    if (seen.has(text)) continue;
    seen.add(text);
    const act = selfAct(code);
    out.push({ check: "self.critical", kind: "look", text, act, since: null, due: null, code, band: "medium" });
  }
  return out;
}

// A not-due row's sentence: the pager check names what each starting dead-man alarm counts.
function notDueText(v: ConsoleHealthRead, id: HealthCheckId): string {
  if (id === "alarms.pager") {
    const paging = v.paging ?? [];
    const counts = paging.flatMap((p) =>
      p.starting && p.alarm in DEADMAN_COUNTS ? [DEADMAN_COUNTS[p.alarm as keyof typeof DEADMAN_COUNTS]] : [],
    );
    const setup = paging.flatMap((p) =>
      p.defend_setup !== undefined
        ? [setupSentence(p, p.defend_setup)]
        : p.defend_reported !== undefined
          ? [reportedSentence(p, p.defend_reported)]
          : [],
    );
    return [
      ...(counts.length === 0 && setup.length > 0 ? [] : [HEALTH_ROW_WORDS.not_due_pager(counts)]),
      ...setup,
    ].join(" ");
  }
  if (id === "defend.sweep") return HEALTH_ROW_WORDS.defend_sweep_not_due.setup;
  return HEALTH_ROW_WORDS.not_due[id] ?? HEALTH_ROW_WORDS.not_due_any(CHECK_WORDS[id].what);
}

/** The checks nothing on this install feeds, named once under the list; empty when there are none. */
export function notRunLine(v: Pick<ConsoleHealthRead, "unanswered" | "unchecked_rows">): string {
  const whats = [
    ...(v.unanswered ?? []).flatMap((u) => (u.kind === "not_run" ? [CHECK_WORDS[u.id].what] : [])),
    ...(v.unchecked_rows ?? []).map((id) => `${ROW_LABELS[id].charAt(0).toLowerCase()}${ROW_LABELS[id].slice(1)}`),
  ];
  if (whats.length === 0) return "";
  const list = whats.length === 1 ? whats[0] : `${whats.slice(0, -1).join(", ")} and ${whats.at(-1)}`;
  return `<p class="muted" data-not-run>${escHtml(HEALTH_ROW_WORDS.not_run(list ?? ""))}</p>`;
}

function scanReadNote(title: string): string {
  return /\bcould not (?:be )?read\b/i.test(title) ? HEALTH_ROW_WORDS.scope_unread : "";
}

function needHtml(r: NeedRow, anchored = true, advisory = false): string {
  const W = HEALTH_ROW_WORDS;
  const when =
    r.evidence != null
      ? ` <span class="need-since">${escHtml(r.evidence.label)}: ${timeHtml(r.evidence.at)}</span>`
      : r.since !== null
        ? ` <span class="need-since">${W.since} ${timeHtml(r.since)}</span>`
        : r.due !== null
          ? ` <span class="need-since">${W.first_due} ${timeHtml(r.due)}</span>`
          : "";
  const act = r.act === null ? "" : ` <a class="need-act" href="${escHtml(r.act.href)}">${escHtml(r.act.text)}</a>`;
  const code = r.code === null ? "" : ` data-code="${escHtml(r.code)}"`;
  const id = anchored ? ` id="${escHtml(checkAnchorId(r.check))}"` : "";
  return `<li class="${advisory ? "limit" : "need"} need-${r.kind}" data-check="${escHtml(r.check)}"${id}${code}><span class="need-status">${W.kinds[r.kind]}</span> <span class="need-text">${r.kind === "not_due" && r.check === "alarms.pager" ? defendSetupHtml(escHtml(r.text)) : escHtml(r.text)}${r.check === "self.critical" && r.band ? scanReadNote(r.text) : ""}</span>${r.command ? commandBlock(r.command, OPERATOR_SESSION) : ""}${when}${act}</li>`;
}

/** The boards' own rows that the runs' telemetry names none like: a self code whose board title names no code. */
function boardRows(v: ConsoleHealthRead, looks: readonly OwnNote[]): NeedRow[] {
  const existing = needRows(v);
  return looks
    .filter(
      (n) => !existing.some((row) => (n.code !== null ? n.code === row.code : n.text === row.text.replace(/\.$/, ""))),
    )
    .map(boardRow);
}

export const fetchFactHtml: (fetch: FetchTelling | null) => string = advisoryFactHtml;

const OWN_ORDER: readonly OwnNote["severity"][] = ["critical", "high", "medium", "low", "info"];
const OWN_SEV_WORD: Readonly<Record<OwnNote["severity"], string>> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

/**
 * Every one of Warden's own open rows, worst first, each graded and a link to its page, under the one count every page
 * gives them (Now, Overview, Runs and Rules say the same number); nothing when there are none.
 */
export function ownNotesLine(notes: readonly OwnNote[], above: readonly NeedRow[] = [], evidenceOnly = false): string {
  if (notes.length === 0) return "";
  // A row already listed above as something to do is counted here, not listed twice.
  const said = new Set(above.map((r) => r.text.replace(/\.$/, "")));
  const codes = new Set(above.flatMap((r) => (r.code === null ? [] : [r.code])));
  const sorted = [...notes].sort((a, b) => OWN_ORDER.indexOf(a.severity) - OWN_ORDER.indexOf(b.severity));
  const listed = sorted.filter((n) => !said.has(n.text) && (n.code === null || !codes.has(n.code)));
  const by = OWN_ORDER.flatMap((s) => {
    const k = sorted.filter((n) => n.severity === s).length;
    return k === 0 ? [] : [`${k} ${s}`];
  });
  const items = listed
    .map(
      (n) =>
        `<li><span class="sev sev-${n.severity}">${OWN_SEV_WORD[n.severity]}</span> <a href="/${escHtml(n.fid)}">${escHtml(n.text)}</a>${scanReadNote(n.text)}</li>`,
    )
    .join("");
  const lead = HEALTH_ROW_WORDS.own_notes(notes.length, by, sorted.length - listed.length);
  const evidence = `<p class="muted" id="own-checks" data-own-notes>${escHtml(lead)}</p>${items === "" ? "" : `<ul class="own-notes">${items}</ul>`}`;
  return evidenceOnly
    ? `<details class="fold"><summary>Scan findings by severity</summary>${evidence}</details>`
    : evidence;
}

// A self code read from the boards, as a row: for when the runs' telemetry could not be read.
function boardRow(n: OwnNote): NeedRow {
  const act = n.code === null ? { text: HEALTH_ROW_WORDS.finding, href: `/${n.fid}` } : selfAct(n.code);
  const kind: NeedKind = n.code === "LANE_STALLED" || healthFailureCode(n.code ?? "", n.severity) ? "fail" : "look";
  return {
    check: "self.critical",
    kind,
    text: `${n.text}.`,
    act: n.remedy ?? act,
    since: null,
    due: null,
    code: n.code,
    band: n.severity,
  };
}

function healthActionRows(
  v: ConsoleHealthRead,
  looks: readonly OwnNote[],
  notes: readonly OwnNote[],
  delivery: AlertDelivery | null,
) {
  return installActionRows(withSaid([...needRows(v), ...boardRows(v, looks)], [...looks, ...notes]), delivery);
}

function checkRows(
  read: HealthReadResult,
  looks: readonly OwnNote[],
  notes: readonly OwnNote[],
  delivery: AlertDelivery | null,
  observed: readonly NeedRow[],
  endpoints: ClusterGroups | null,
  deployment: ObservedDefend | null,
) {
  const v = validHealth(read);
  const actions =
    v === null
      ? installActionRows(withSaid(looks.map(boardRow), looks), delivery)
      : healthActionRows(v, looks, notes, delivery);
  const rows = sortNeedRows([
    ...observed,
    ...clusterEndpointRows(endpoints),
    ...defendNeedRow(deployment),
    ...actions.rows,
  ]);
  return { rows, limits: actions.limits, ...checkSummary(rows) };
}

async function readChecks(ctx: RequestContext, check: CheckAnswer | null) {
  const verdict = readHealth(ctx);
  const current = displayBoard(ctx, false);
  const deliveryEvidence = Promise.all([readInstallAlarms(ctx.deps), readInstallTopics(ctx)]);
  const [
    read,
    notes,
    lane,
    [alarms, topics],
    daemonSets,
    { stacks, failure: stackCause },
    deployment,
    installWindow,
    inputs,
    delivery,
    { stage, firstScan },
    board,
    last,
  ] = await Promise.all([
    verdict,
    Promise.all([verdict, current]).then(([v, b]) => readOwnNotes(ctx, v, b.board)),
    readLane(ctx),
    deliveryEvidence,
    readDaemonSetHealth(ctx.deps),
    readInstallStacks(ctx.deps),
    deploymentOf(ctx),
    readInstallWindow(ctx),
    readLiveInputNeedRows(ctx),
    deliveryEvidence.then((pair) => readAlertDelivery(ctx, check, undefined, undefined, pair)),
    Promise.all([verdict, current]).then(([v, b]) => scanProgress(ctx, v === HEALTH_NONE, b.board, b.failed)),
    current,
    ctx.deps.laneLastCycle?.().catch(() => null),
  ]);
  const v = validHealth(read);
  const observed: NeedRow[] = [
    ...(board.failed ? boardFailureRows() : []),
    ...evidenceGaps(board.skipped, lane),
    ...(!notes.looks.some((n) => n.code === "LANE_STALLED") && !v?.self_codes?.some((n) => n.code === "LANE_STALLED")
      ? stalledReader(lane, last?.ended)
      : []),
    ...installWindowNeedRow(installWindow),
    ...installNeedRows(alarms, topics, v, daemonSets, firstScan, stacks, ctx.now.getTime()),
    ...inputs,
  ];
  const recorded = checkRows(read, notes.looks, notes.notes, delivery, observed, notes.endpoints ?? null, deployment);
  const { panel, currentRead } = reconcileLane(read, v, recorded, lane, alarms, ctx.now.getTime());
  const anchor =
    panel.grade === "Failing" && validHealth(currentRead)?.full.verdict !== "failing"
      ? panel.first
      : (firstHealthCheck(currentRead, delivery) ?? panel.first);
  const reported = v !== null ? pillState(currentRead) : !firstScan ? STATUS_WORDS.unknown : null;
  const grade =
    [STATUS_WORDS.failing, STATUS_WORDS.unknown, STATUS_WORDS.look].find((g) => g === panel.grade || g === reported) ??
    null;
  return {
    read: currentRead,
    notes,
    board,
    lane,
    last,
    installWindow,
    stacks,
    stackFailure: stackCause ? readFailureSentence("installStackObservation", stackCause) : undefined,
    daemonSets,
    alarms,
    topics,
    deployment,
    delivery,
    observed,
    stage,
    firstScan,
    panel,
    anchor,
    grade: firstScan && grade !== STATUS_WORDS.failing ? null : grade,
  };
}

const snapshots = new WeakMap<RequestContext, ReturnType<typeof readChecks>>();
export function currentChecks(ctx: RequestContext, check: CheckAnswer | null = null) {
  const saved = snapshots.get(ctx);
  if (saved) return saved;
  const data = readChecks(ctx, check);
  snapshots.set(ctx, data);
  return data;
}

export function unsettledOwnNotes(read: HealthReadResult, notes: readonly OwnNote[]): OwnNote[] {
  const gone = new Set(validHealth(read)?.settled ?? []);
  return notes.filter((n) => n.code === null || !gone.has(n.code));
}

/** `starting`: the first full scan is running, so nothing has failed and its verdict judges the rest. */
export function needsPerson(
  read: HealthReadResult,
  starting: boolean | null = null,
  notes: readonly OwnNote[] = [],
  looks: readonly OwnNote[] = [],
  delivery: AlertDelivery | null = null,
  endpoints: ClusterGroups | null = null,
  deployment: ObservedDefend | null = null,
  observed: readonly NeedRow[] = [],
  panel?: ReturnType<typeof checkRows>,
): string {
  const v = validHealth(read);
  const open = '<section class="card" id="needs"><h2>Needs a person</h2>';
  const { rows, limits } = panel ?? checkRows(read, looks, notes, delivery, observed, endpoints, deployment);
  if (v === null) {
    const ownRows = rows;
    const ownOwners = installAnchorOwners(ownRows);
    const own = ownRows.map((r) => needHtml(r, ownOwners.has(r))).join("");
    const list = own === "" ? "" : `<ol class="needs">${own}</ol>`;
    const head =
      read !== HEALTH_NONE
        ? `<p class="warn" data-unread-owner>${escHtml(HEALTH_UNREAD_WORDS.owner)} ${escHtml(read instanceof VerdictReadError ? HEALTH_UNREAD_WORDS.verdict : HEALTH_UNREAD_WORDS.read)} <a href="${HEALTH_UNREAD_WORDS.act.href}">${escHtml(HEALTH_UNREAD_WORDS.act.text)}</a></p>`
        : ownRows.length > 0
          ? ""
          : `<p>${escHtml(starting === true ? HEALTH_ROW_WORDS.starting : HEALTH_NONE_WORDS)}</p>`;
    return `${open}${list}${defendRefusalNote(deployment)}${head}${ownNotesLine([...looks, ...notes], ownRows, !!panel)}</section>`;
  }
  const kept = unsettledOwnNotes(read, [...looks, ...notes]);
  const owners = installAnchorOwners([...rows, ...limits]);
  const ownLimits =
    limits.length === 0
      ? ""
      : `<section class="card" id="own-limits"><h2>${escHtml(OWN_LIMIT_WORDS.title)}</h2><p class="muted">${escHtml(OWN_LIMIT_WORDS.lead)}</p><ol class="needs">${limits.map((r) => needHtml(r, owners.has(r), true)).join("")}</ol></section>`;
  const elsewhere = '<p class="muted">What else waits for you is on <a href="/needs">Needs you</a>.</p>';
  const tail = `${notRunLine(v)}${ownNotesLine(kept, [...rows, ...limits], !!panel)}${elsewhere}</section>${ownLimits}`;
  if (rows.length === 0) return `${open}<p>No health problem needs a person.</p>${tail}`;
  return `${open}<ol class="needs">${rows.map((r) => needHtml(r, owners.has(r))).join("")}</ol>${defendRefusalNote(deployment)}${tail}`;
}

// ---- Block 3b: a run that could not be recorded ----

// The newest run of either profile that could not write its run record, while no later run of that profile finished.
export type UnrecordedRead =
  | { readonly run_id: string; readonly profile: RunProfile; readonly marker: UnrecordedRun | "unreadable" }
  | { readonly warning: string };

export const UNRECORDED_WINDOW_MS = 48 * 3600_000;

export async function readUnrecorded(ctx: Pick<RequestContext, "deps" | "now">): Promise<UnrecordedRead | null> {
  const state = ctx.deps.store.state;
  const since = ctx.now.getTime() - UNRECORDED_WINDOW_MS;
  let best: { run_id: string; profile: RunProfile } | null = null;
  for (const profile of ["full", "log"] as const) {
    try {
      const store = profile === "full" ? state : state.withProfile(profile);
      const { runs, truncated } = await store.listRunsSince(since);
      if (truncated) return { warning: UNRECORDED_WORDS.listTruncated };
      const newest = runs.find((r) => r.manifest || r.unrecorded === true);
      if (newest?.unrecorded === true && (best === null || newest.run_id > best.run_id)) {
        best = { run_id: newest.run_id, profile };
      }
    } catch (e) {
      ctx.deps.log.debug("console.read.failed", { read: "runs", error: errorInfo(e) });
      return { warning: readFailures.missingRuns(readCauseOf(e)) };
    }
  }
  if (best === null) return null;
  try {
    const store = best.profile === "full" ? state : state.withProfile(best.profile);
    const marker = await store.getUnrecorded(RunId.parse(best.run_id));
    return marker === null ? null : { ...best, marker };
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "runs", error: errorInfo(e) });
    return { ...best, marker: "unreadable" };
  }
}

export function unrecordedBlock(u: UnrecordedRead | null | undefined): string {
  if (u === null || u === undefined) return "";
  if ("warning" in u) return `<p class="warn">${escHtml(u.warning)}</p>`;
  const m = u.marker === "unreadable" ? null : u.marker;
  const W = UNRECORDED_WORDS;
  const run =
    u.profile === "full"
      ? `<a href="/runs/${escHtml(u.run_id)}"><code>${escHtml(u.run_id)}</code></a>`
      : `<code>${escHtml(u.run_id)}</code>`;
  const when = m === null ? "" : ` at ${timeHtml(m.at)}`;
  const failed = m === null ? W.markerUnread : W.failed(m.failed, m.codes);
  return `<section class="card" id="unrecorded"><h2>${W.title}</h2><p class="warn">${W.lead(W.profile[u.profile], run, when)} ${escHtml(failed)}</p><p>${escHtml(`${W.until[u.profile]} ${W.logLine}`)}</p></section>`;
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const SEV_WORDS: Readonly<Record<(typeof SEVERITIES)[number], string>> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

const BY_SEVERITY: readonly {
  key: "opened" | "resolved" | "lost_sight" | "reopened";
  label: string;
  state: StateFilter;
}[] = [
  { key: "opened", label: "Opened", state: "new" },
  { key: "resolved", label: "Resolved", state: "resolved" },
  { key: "lost_sight", label: "Lost sight of", state: "unobserved" },
  { key: "reopened", label: "Reopened", state: "reopened" },
];

const SINGLES: readonly {
  key: Exclude<keyof EstateChange, "opened" | "resolved" | "lost_sight" | "reopened">;
  label: string;
  href?: string;
  defendOnly?: true;
}[] = [
  { key: "first_privileged_uses", label: SCAN_COUNT_WORDS.first_privileged },
  { key: "signed_changes", label: "Signed policy changes", href: "/ledger" },
];

function severityRow(label: string, counts: SeverityCounts | null, state: StateFilter): string {
  const head = `<th scope="row">${escHtml(label)}</th>`;
  if (counts === null || !SEVERITIES.every((s) => isCount(counts[s]))) {
    return `<tr>${head}<td colspan="${SEVERITIES.length}">${NO_DATA}</td></tr>`;
  }
  const cells = SEVERITIES.map(
    (s) =>
      `<td><a href="${escHtml(findingsHref({ ...NO_FILTERS, sev: s, state }))}">${escHtml(fmtInt(counts[s]))}</a></td>`,
  ).join("");
  return `<tr>${head}${cells}</tr>`;
}

export function estateBlock(
  change: EstateChange | null,
  window: HealthWindow,
  defendOn: boolean,
  starting = false,
): string {
  const switcher = HEALTH_WINDOWS.map(
    (w) =>
      `<a href="/install/reference/health?window=${w}"${w === window ? ' aria-current="true"' : ""}>${escHtml(WINDOW_WORDS[w])}</a>`,
  ).join(" ");
  const open = `<section class="card" id="estate"><h2>Changes in your accounts</h2><nav class="window-switch" aria-label="Window">${switcher}</nav>`;
  if (change === null || typeof change !== "object") {
    return starting
      ? `${open}<p class="muted">${escHtml(HEALTH_ROW_WORDS.estate_starting)}</p></section>`
      : `${open}<p>${NO_DATA}</p></section>`;
  }
  const sevHead = SEVERITIES.map((s) => `<th scope="col">${SEV_WORDS[s]}</th>`).join("");
  const table = `<table class="estate"><caption>Findings over the last ${escHtml(WINDOW_WORDS[window])}, by severity</caption><thead><tr><th scope="col"><span class="sr-only">State</span></th>${sevHead}</tr></thead><tbody>${BY_SEVERITY.map((r) => severityRow(r.label, change[r.key], r.state)).join("")}</tbody></table>`;
  const singles = SINGLES.filter((s) => s.defendOnly !== true || defendOn)
    .map((s) => {
      const n = change[s.key];
      const value = !isCount(n)
        ? NO_DATA
        : s.href === undefined
          ? `<span class="count-n">${escHtml(fmtInt(n))}</span>`
          : `<a href="${escHtml(s.href)}">${escHtml(fmtInt(n))}</a>`;
      return `<dt>${escHtml(s.label)}</dt><dd>${value}</dd>`;
    })
    .join("");
  return `${open}${table}<dl class="estate-counts">${singles}</dl></section>`;
}

// ---- Blocks 5 to 11: the read ----

type Run = RunTelemetry;

export const HEALTH_DETAIL_RUNS = 30;
const DETAIL_INPUT_MAX = 400;

const Count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);

// Observability's own quantities: the run records present. Strict, so a field the page does not
// know refuses the whole read rather than being drawn.
export const ObsSelf = z.strictObject({
  records: z
    .strictObject({ runs: Count, telemetry: Count, counters: Count })
    .refine((r) => r.telemetry <= r.runs && r.counters <= r.runs)
    .nullable(),
});
export type ObsSelf = z.infer<typeof ObsSelf>;

export interface HealthDetail {
  readonly scannerMemoryRequest?: string;
  readonly runs: readonly Run[];
  readonly refused: number;
  readonly self: ObsSelf | null;
}

/** The lower blocks' input, validated: records that do not parse are counted, log runs are skipped, null is no data. */
export function validDetail(read: HealthDetailRead | null): HealthDetail | null {
  if (read === null || typeof read !== "object" || !Array.isArray(read.runs)) return null;
  const runs: Run[] = [];
  const seen = new Set<string>();
  let refused = 0;
  for (const entry of read.runs.slice(0, DETAIL_INPUT_MAX)) {
    const r = RunTelemetry.safeParse(entry);
    if (!r.success) {
      refused++;
      continue;
    }
    if (r.data.profile !== "full" || seen.has(r.data.run_id)) continue;
    seen.add(r.data.run_id);
    runs.push(r.data);
  }
  runs.sort((a, b) => Date.parse(b.sealed_at) - Date.parse(a.sealed_at));
  const self = ObsSelf.safeParse(read.self);
  return {
    ...(read.scannerMemoryRequest === undefined ? {} : { scannerMemoryRequest: read.scannerMemoryRequest }),
    runs: runs.slice(0, HEALTH_DETAIL_RUNS),
    refused,
    self: self.success ? self.data : null,
  };
}

export function percentile(values: readonly number[], p: number): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const rank = Math.min(sorted.length, Math.max(1, Math.ceil(p * sorted.length)));
  return sorted[rank - 1] ?? null;
}

const secs = (ms: number): string => `${(ms / 1000).toFixed(1)} s`;
const pct = (permille: number): string => `${(permille / 10).toFixed(1)}%`;
const usd = (micros: number): string => fmtUsd(micros / 1_000_000);

const section = (id: string, title: string, inner: string): string =>
  `<section class="card" id="${id}"><h2>${escHtml(title)}</h2>${inner}</section>`;
const noData = (id: string, title: string): string => section(id, title, `<p>${NO_DATA}</p>`);
const newest = (d: HealthDetail | null): Run | null => d?.runs[0] ?? null;

// A sparkline of permille values: one point per slot, oldest first; a missing slot breaks the line and is hatched.
function sparkline(points: readonly (number | null)[]): string {
  const w = 120;
  const h = 24;
  const step = points.length > 1 ? w / (points.length - 1) : 0;
  const y = (v: number): string => (h - (Math.min(1000, Math.max(0, v)) / 1000) * h).toFixed(1);
  const lines: string[] = [];
  const gaps: string[] = [];
  let run: string[] = [];
  points.forEach((v, i) => {
    const x = (i * step).toFixed(1);
    if (v === null) {
      if (run.length > 0) lines.push(run.join(" "));
      run = [];
      gaps.push(
        `<rect class="spark-gap" x="${x}" y="0" width="${Math.max(2, step).toFixed(1)}" height="${h}" fill="url(#hatch-nodata)"/>`,
      );
    } else {
      run.push(`${x},${y(v)}`);
    }
  });
  if (run.length > 0) lines.push(run.join(" "));
  const polys = lines.map((pts) => `<polyline class="spark-line" fill="none" points="${pts}"/>`).join("");
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" data-points="${points.length}" aria-hidden="true" focusable="false">${gaps.join("")}${polys}</svg>`;
}

// The figures behind a sparkline, as a visible table that keeps its grid and scrolls sideways inside its card on a
// phone. The blocks already sit inside the page's one detail fold, and a fold is never put inside a fold, so the
// figures are drawn open at the end of their block rather than behind a second disclosure.
const figures = (cls: string, caption: string, head: string, rows: readonly string[]): string =>
  `<div class="scroll"><table class="${cls}"><caption>${escHtml(caption)}</caption><thead><tr>${head}</tr></thead><tbody>${rows.join("")}</tbody></table></div>`;

// ---- Block 5: service levels, 30 days ----

type Slo = (typeof LABEL_DOMAINS.slo)[number];
const SLO_WORDS: Readonly<Record<Slo, { name: string; bad: string }>> = {
  completeness: { name: "Complete full runs", bad: "bad slot" },
  cadence: { name: "Full runs on time", bad: "bad cycle" },
  freshness: { name: "Change checks on time", bad: "bad hour" },
  coverage: { name: "Reads covered", bad: "bad run" },
  duration: { name: "Runs within time", bad: "bad run" },
  witness: { name: "Watchdog cycles seen", bad: "bad cycle" },
  delivery: { name: "Notices delivered", bad: "bad run" },
};
const SOURCE_WORDS = { scanner: "Measured by the scanner", witness: "Measured by the Watchdog" } as const;

const dayOf = (iso: string): string => iso.slice(0, 10);

// The 30 UTC days ending on the newest run's day, oldest first, each with the newest run sealed that day.
function days(d: HealthDetail): { day: string; run: Run | null }[] {
  const top = newest(d);
  if (top === null) return [];
  const byDay = new Map<string, Run>();
  for (const r of d.runs) if (!byDay.has(dayOf(r.sealed_at))) byDay.set(dayOf(r.sealed_at), r);
  const end = Date.parse(`${dayOf(top.sealed_at)}T00:00:00Z`);
  return Array.from({ length: 30 }, (_, i) => {
    const day = new Date(end - (29 - i) * 86_400_000).toISOString().slice(0, 10);
    return { day, run: byDay.get(day) ?? null };
  });
}

const levelOf = (r: Run | null, slo: Slo) => r?.slo.levels.find((l) => l.slo === slo && l.window === "30d") ?? null;

export function sloBlock(d: HealthDetail | null): string {
  const title = "Service levels, 30 days";
  const top = newest(d);
  // A table of six empty rows says nothing. The block stands once a run carries a level.
  if (d === null || top === null || LABEL_DOMAINS.slo.every((slo) => levelOf(top, slo) === null)) return "";
  const ds = days(d);
  const rows = LABEL_DOMAINS.slo.map((slo) => {
    const words = SLO_WORDS[slo];
    const head = `<th scope="row">${escHtml(words.name)}</th>`;
    const now = levelOf(top, slo);
    // The Witness row shows only once a run carries its level, never as a promise.
    if (now === null && slo === "witness") return "";
    if (now === null) return `<tr data-slo="${slo}">${head}<td colspan="4">${NO_DATA}</td></tr>`;
    const known = ds.map((x) => levelOf(x.run, slo)?.met ?? null).filter((m): m is boolean => m !== null);
    const met =
      known.length === 0
        ? NO_DATA
        : `Met on ${fmtInt(known.filter((m) => m).length)} of ${plural(known.length, "day")}`;
    const ratio =
      now.ratio_permille === null ? NO_DATA : `${pct(now.ratio_permille)} against ${pct(now.target_permille)}`;
    const budget = now.budget_left === null ? NO_DATA : `Budget left: ${escHtml(plural(now.budget_left, words.bad))}`;
    const points = ds.map((x) => levelOf(x.run, slo)?.ratio_permille ?? null);
    return `<tr data-slo="${slo}">${head}<td data-label="Met">${met}<br>${ratio}</td><td data-label="Budget">${budget}<br>${escHtml(plural(now.bad_events, "bad event"))}</td><td data-label="30 days">${sparkline(points)}</td><td data-label="Source">${escHtml(SOURCE_WORDS[now.source])}</td></tr>`;
  });
  // Each day's ratio for every level the newest run carries: the numbers behind the lines above, a day a row.
  const shown = LABEL_DOMAINS.slo.filter((slo) => levelOf(top, slo) !== null);
  const dayRows = ds.map(
    (x) =>
      `<tr><th scope="row">${escHtml(isoDateWords(x.day))}</th>${shown
        .map((slo) => {
          const v = levelOf(x.run, slo)?.ratio_permille ?? null;
          return `<td>${v === null ? NO_DATA : pct(v)}</td>`;
        })
        .join("")}</tr>`,
  );
  const dayHead = `<th scope="col">Day</th>${shown.map((slo) => `<th scope="col">${escHtml(SLO_WORDS[slo].name)}</th>`).join("")}`;
  const byDay = shown.length === 0 ? "" : figures("slo-days keep-grid", "Each level's ratio by day", dayHead, dayRows);
  return section(
    "slo",
    title,
    `<table class="slo"><thead><tr><th scope="col" aria-label="Target"></th><th scope="col">Met</th><th scope="col">Budget</th><th scope="col">30 days</th><th scope="col">Source</th></tr></thead><tbody>${rows.join("")}</tbody></table>${byDay}`,
  );
}

// ---- Block 6: step timing ----

export function timingBlock(d: HealthDetail | null): string {
  const title = "Step timing, 30 days";
  const top = newest(d);
  if (d === null || top === null) return noData("timing", title);
  const rows = STEP_NAMES.flatMap((name) => {
    const seen = d.runs.flatMap((r) => r.steps.filter((s) => s.step === name));
    if (seen.length === 0) return [];
    const durs = seen.map((s) => s.duration_ms);
    const p50 = percentile(durs, 0.5) ?? 0;
    const p95 = percentile(durs, 0.95) ?? 0;
    const wall = seen.find((s) => s.wall_ms !== null)?.wall_ms ?? null;
    const scale = Math.max(p95, wall ?? 0, 1);
    const x = (ms: number): string => ((ms / scale) * 120).toFixed(1);
    const bar = `<svg class="step-bar" viewBox="0 0 120 10" width="120" height="10" aria-hidden="true" focusable="false"><rect class="bar-p95" x="0" y="2" width="${x(p95)}" height="6"/><rect class="bar-p50" x="0" y="2" width="${x(p50)}" height="6"/>${wall === null ? "" : `<line class="bar-wall" x1="${x(wall)}" y1="0" x2="${x(wall)}" y2="10"/>`}</svg>`;
    const ops = top.steps.find((s) => s.step === name)?.ops ?? [];
    const budgets =
      ops.length === 0
        ? ""
        : `<br>${ops.map((o) => `${escHtml(o.budget)} ${escHtml(fmtInt(o.used))} of ${escHtml(fmtInt(o.limit))}`).join(", ")}`;
    return [
      `<tr data-step="${name}"><th scope="row">${escHtml(name)}</th>${timingCellsHtml(d.runs.length, p50, p95, secs)}<td data-label="Wall">${wall === null ? "no wall" : `wall ${secs(wall)}`}${budgets}</td><td>${bar}</td></tr>`,
    ];
  });
  const heap = Math.max(...d.runs.map((r) => r.memory.heap_peak_mb));
  const rss = Math.max(...d.runs.map((r) => r.memory.rss_peak_mb));
  const m = top.memory;
  const request =
    d.scannerMemoryRequest === undefined ? "" : ` Current scanner memory request ${escHtml(d.scannerMemoryRequest)}.`;
  const memory = `<p class="memory">Heap peak ${fmtInt(heap)} MB of ${fmtInt(m.heap_limit_mb)} MB. RSS peak ${fmtInt(rss)} MB of ${m.container_limit_mb === null ? "no container limit" : `${fmtInt(m.container_limit_mb)} MB`}. Over ${plural(d.runs.length, "full run")}.${request}</p>`;
  const body =
    rows.length === 0
      ? `<p>${NO_DATA}</p>`
      : `<table class="timing"><thead><tr><th scope="col"><span class="sr-only">Step</span></th><th scope="col">p50</th><th scope="col">p95</th><th scope="col">Wall</th><th scope="col"><span class="sr-only">Note</span></th></tr></thead><tbody>${rows.join("")}</tbody></table>`;
  const capped = cappedCounterWarningHtml(d);
  return section("timing", title, `${capped}${body}${memory}`);
}

// ---- Block 7: reads ----

const REFUSED_CELLS: ReadonlySet<string> = new Set(["DENIED", "CAPPED", "STARVED"]);
const REFUSED_MAX = 50;
const SOURCE_IN_USE: Readonly<Record<Run["collect"]["event_source"], string>> = {
  trail_stream: "The trail's event stream",
  lookup_events: "Event history lookups",
  both: "The trail's event stream and event history lookups",
};
const FAMILY_WORDS: Readonly<Record<(typeof LABEL_DOMAINS.family_outcome)[number], string>> = {
  ok: "read",
  partial: STATUS_WORDS.partly.toLowerCase(),
  unobserved: NOT_READ_LABEL.toLowerCase(),
};

export function readsBlock(d: HealthDetail | null): string {
  const title = "Reads";
  const top = newest(d);
  if (d === null || top === null) return noData("reads", title);
  const perRun = [...d.runs].reverse();
  const points = perRun.map((r) =>
    r.collect.cells_expected === 0 ? null : Math.round((r.collect.status.OK / r.collect.cells_expected) * 1000),
  );
  const runRows = d.runs.map(
    (r) =>
      `<tr><td>${timeHtml(r.sealed_at)}</td><td>${r.collect.cells_expected === 0 ? NO_DATA : `${escHtml(fmtInt(r.collect.status.OK))} of ${escHtml(fmtInt(r.collect.cells_expected))}`}</td></tr>`,
  );
  const coverage = `<h3>Reads made per full scan</h3><p class="muted" data-reads-basis>${escHtml(READS_BASIS_WORDS.detail)} ${timeHtml(top.sealed_at)}.</p>${sparkline(points)}${figures("keep-grid", "Reads that came back OK, per full scan", `<th scope="col">Full scan</th><th scope="col">${escHtml(READS_BASIS_WORDS.column)}</th>`, runRows)}`;

  const worst = Object.entries(top.collect.by_collector)
    .map(([id, c]) => ({ id, c, gap: c.cells - c.by_status.OK - c.by_status.EXCLUDED }))
    .filter((x) => x.gap > 0)
    .sort((a, b) => b.gap - a.gap)
    .slice(0, 5);
  const worstHtml =
    worst.length === 0
      ? "<p>No collector has a gap in the newest run.</p>"
      : `<ol class="worst-collectors">${worst
          .map(({ id, c, gap }) => {
            const by = Object.entries(c.by_status)
              .filter(([s, n]) => s !== "OK" && n > 0)
              .map(([s, n]) => `${escHtml(s)} ${escHtml(fmtInt(n))}`)
              .join(", ");
            return `<li data-collector="${escHtml(id)}">${escHtml(id)}: ${escHtml(plural(gap, "gap"))} of ${escHtml(fmtInt(c.cells))} cells (${by})</li>`;
          })
          .join("")}</ol>`;

  const refused = d.runs
    .flatMap((r) => r.collect.by_scope.filter((v) => REFUSED_CELLS.has(v.worst)).map((v) => ({ r, v })))
    .slice(0, REFUSED_MAX);
  const refusedHtml =
    refused.length === 0
      ? "<p>No denied, capped or starved cells in these runs.</p>"
      : `<table class="refused-cells"><thead><tr><th scope="col">Run</th><th scope="col">Account</th><th scope="col">Region or cluster</th><th scope="col">Status</th></tr></thead><tbody>${refused
          .map(
            ({ r, v }) =>
              `<tr><td>${timeHtml(r.sealed_at)}</td><td>${escHtml(v.account)}</td><td>${escHtml(v.cluster ?? v.region ?? "")}</td><td>${escHtml(v.worst)}</td></tr>`,
          )
          .join("")}</tbody></table>`;

  const fams =
    top.collect.families.length === 0
      ? `<p>Event families: ${NO_DATA}</p>`
      : `<ul class="families">${top.collect.families
          .map(
            (f) =>
              `<li>${escHtml(f.family)}: ${FAMILY_WORDS[f.outcome]}${f.names_not_drained > 0 ? `, ${escHtml(plural(f.names_not_drained, "name"))} not drained` : ""}</li>`,
          )
          .join("")}</ul>`;
  return section(
    "reads",
    title,
    `${coverage}<h3>Worst collectors in the newest run</h3>${worstHtml}<h3>Denied, capped and starved cells, newest first</h3>${refusedHtml}<h3>Event families</h3>${fams}<p>Event source in use: ${escHtml(SOURCE_IN_USE[top.collect.event_source])}.</p><p><a href="/coverage">Coverage, place by place</a></p>`,
  );
}

// ---- Block 8: intelligence ----

const sum = (o: Readonly<Record<string, number>>): number => Object.values(o).reduce((a, b) => a + b, 0);

export function intelBlock(d: HealthDetail | null, installed = false, preview = false, signed = false): string {
  const title = "Intelligence";
  const top = newest(d);
  if (top === null) return noData("intel", title);
  const i = top.intel;
  const lists = i.calls.map((c) => c.usd_list_micros);
  const listSpend = lists.some((x) => x === null)
    ? "list price not known"
    : `${usd(lists.reduce<number>((a, b) => a + (b ?? 0), 0))} at list price this run`;
  const p95 = percentile(
    i.calls.map((c) => c.latency_ms),
    0.95,
  );
  const calls =
    p95 === null
      ? `${plural(i.calls.length, "planner call")} in the newest run, so no latency`
      : `${plural(i.calls.length, "planner call")} in the newest run, p95 ${fmtInt(p95)} ms`;
  const graph =
    i.graph === null
      ? "Graph not built"
      : `Graph complete for ${fmtInt(i.graph.jewels_complete)} of ${fmtInt(i.graph.jewels_complete + i.graph.jewels_incomplete)} most valuable assets`;
  const modelItems = [
    `Model: ${MODEL_HEALTH_WORDS[i.model_state]}${i.model_state === "tripped" && i.tripped_until !== null ? `, until ${timeHtml(i.tripped_until)}` : ""}`,
    // The run's own figure, for the day it was counted on: the Agents page and Running costs say what is spent since.
    // A run that has no day cap recorded has no day figure either (both are written as 0): it says so and sends the
    // reader to Agents, which counts what is spent, rather than printing $0.00 of $0.00.
    i.day_cap_micros === 0
      ? `The full scan does not record model spend; <a href="/agents">Agents</a> shows what is spent; ${listSpend}`
      : `Model spend on the day of the full scan of ${timeHtml(top.started)}: ${usd(i.day_usd_micros)} of ${usd(i.day_cap_micros)} a day (reported); ${listSpend}`,
    calls,
    `${plural(sum(i.gates), "install service discard")}, ${plural(sum(i.fq_refusals), "FQ refusal")}`,
    `${plural(sum(i.canary.planted), "canary", "canaries")} planted, ${plural(i.canary.hits.length, "hit")}`,
    `${plural(
      i.claims.reduce((a, c) => a + c.n, 0),
      "claim",
    )}`,
  ];
  const items = installed
    ? [graph]
    : signed
      ? [
          i.model_state === "tripped" || i.model_state === "unavailable"
            ? modelItems[0]
            : AGENTS_RECORD_WORDS.signed_after_scan,
          `<a href="${MODEL_SETTINGS}">${escHtml(AGENTS_RECORD_WORDS.review_lanes)}</a>`,
          graph,
        ]
      : [...modelItems.map((item) => item + modelPreview(preview)), graph];
  return section("intel", title, `<ul class="intel">${items.map((x) => `<li>${x}</li>`).join("")}</ul>`);
}

// ---- Block 9: integrity ----

export function integrityBlock(d: HealthDetail | null, defendOn: boolean): string {
  const title = "Integrity";
  const top = newest(d);
  if (d === null || top === null) return noData("integrity", title);
  const g = top.integrity;
  const items = [
    g.rc === null
      ? `Record chain: ${NO_DATA}`
      : g.rc.length === 0
        ? OBSERVED_WORDS.record_chain_empty
        : g.rc.verified
          ? OBSERVED_WORDS.record_chain_verified(plural(g.rc.length, "record"), fmtInt(g.rc.length - 1))
          : `Record chain did not verify (${plural(g.rc.length, "record")})`,
    g.authority === null
      ? `Approvals and settings: ${NO_DATA}`
      : g.authority.ok
        ? OBSERVED_WORDS.authority_verified(plural(g.authority.seq + 1, "record"), fmtInt(g.authority.seq))
        : OBSERVED_WORDS.authority_failed(fmtInt(g.authority.seq)),
  ];
  if (defendOn) {
    items.push(
      g.defend === null
        ? `Defend ledger: ${NO_DATA}`
        : `Defend ledger ${fmtInt(g.defend.seq)}, verifier scan ${fmtInt(g.defend.tick_age_s)} s ago`,
    );
  }
  let witness: string;
  if (g.witness === null) {
    // The launch release has no Witness, so a run without its view says nothing about one.
    witness = "";
  } else {
    const w = g.witness;
    const rows = WITNESS_INTEGRITY_CHECKS.map((c) => {
      const last = d.runs.find((r) => {
        const s = r.integrity.witness?.integrity[c];
        return s === "FAIL" || s === "UNREAD";
      });
      const lastText =
        last === undefined
          ? `No FAIL or UNREAD in ${plural(d.runs.length, "run")}`
          : `Last ${escHtml(last.integrity.witness?.integrity[c] ?? "")}: run closed ${timeHtml(last.sealed_at)}`;
      return `<tr data-witness-check="${c}"><th scope="row">${escHtml(c)}</th><td>${escHtml(w.integrity[c])}</td><td>${lastText}</td></tr>`;
    });
    witness = `<table class="witness-checks"><caption>The Watchdog's checks, as of ${timeHtml(w.at)}</caption><thead class="sr-only"><tr><th scope="col">Check</th><th scope="col">Status</th><th scope="col">History</th></tr></thead><tbody>${rows.join("")}</tbody></table>`;
  }
  return section("integrity", title, `<ul>${items.map((x) => `<li>${x}</li>`).join("")}</ul>${witness}`);
}

// ---- Block 10: alarms ----

const ALARM_WORDS: Readonly<Record<(typeof LABEL_DOMAINS.alarm_state)[number], string>> = {
  OK: "OK",
  ALARM: "In alarm",
  INSUFFICIENT_DATA: "Insufficient data",
  UNREAD: NOT_READ_LABEL,
};
/** An alarm row Warden cannot call missing because it could not read whether this install makes the alarm. */
export const ALARM_NOT_READ = ALARM_WORDS.UNREAD;

/**
 * A paging alarm in alarm at its newest read (the full scan's or the newest change check's), by its AWS name and with
 * when that read was: never told as the present.
 */
function pagingHtml(paging: readonly PagingAlarm[]): string {
  return paging
    .map((a) => {
      if (a.defend_setup !== undefined)
        return `<p class="muted" data-paging="${a.alarm}">${defendSetupHtml(escHtml(setupSentence(a, a.defend_setup)))}</p>`;
      if (a.defend_reported !== undefined)
        return `<p class="muted" data-paging="${a.alarm}">${escHtml(reportedSentence(a, a.defend_reported))}</p>`;
      const since = a.since === null ? "" : ` (since ${timeHtml(a.since)})`;
      const what = a.starting
        ? `was in alarm${since}, from before this install's first full scan started`
        : `was firing${since}`;
      return `<p class="warn" data-paging="${a.alarm}">When Warden read it at ${timeHtml(a.read_at)}, ${escHtml(alarmNameOf(a.alarm))} ${what}.</p>`;
    })
    .join("");
}

/** Defend's dead-man alarm read before Defend's first report, in its one sentence. */
function reportedSentence(a: PagingAlarm, reported: string): string {
  const since = a.since === null ? "an unknown time" : whenIso(a.since);
  return DEFEND_SETUP_WORDS.reported(alarmNameOf(a.alarm), whenIso(a.read_at), since, whenIso(reported));
}

/** Defend's dead-man alarm while Defend is being set up, in its one sentence, with its times as Health says them. */
function setupSentence(a: PagingAlarm, setup: NonNullable<PagingAlarm["defend_setup"]>): string {
  const since = a.since === null ? "an unknown time" : whenIso(a.since);
  const name = alarmNameOf(a.alarm);
  return setup.kind === "owed"
    ? DEFEND_SETUP_WORDS.alarm_owed(name, whenIso(a.read_at), since)
    : DEFEND_SETUP_WORDS.alarm(name, whenIso(a.read_at), since, whenIso(setup.due));
}

/**
 * What an alarm in alarm means, in one line, and the first thing to do. A paging alarm is judged by its newest read
 * (`paging`): one a newer read has out of alarm gets no line, and a dead-man alarm that has not yet counted the
 * install's first run says so, never that runs stopped. A notice alarm's line stands on the row's own read.
 */
function alarmMeans(a: (typeof ALARM_TOKENS)[number], paging: readonly PagingAlarm[]): string {
  const line = (words: string) => `<p class="alarm-means">${escHtml(words)}</p>`;
  if (!(PAGER_ALARMS as readonly string[]).includes(a)) return line(ALARM_MEANING[a]);
  const p = paging.find((x) => x.alarm === a);
  // Defend being set up is said once, in the line above the table.
  if (p === undefined || p.defend_setup !== undefined || p.defend_reported !== undefined) return "";
  return p.starting && a in DEADMAN_COUNTS
    ? line(ALARM_STARTING(a as keyof typeof DEADMAN_COUNTS))
    : line(ALARM_MEANING[a]);
}

/** Null means setup omitted the alarm; "Not read" means the install record did not answer. */
export type AbsentAlarms = ReadonlyMap<(typeof ALARM_TOKENS)[number], string | null>;
const NONE_ABSENT: AbsentAlarms = new Map();

/**
 * The alarms of the plane no template of this release makes (health.test.ts holds this to the templates): never in an
 * account, so never a row that waits for a read.
 */
export const ALARMS_NOT_MADE: ReadonlySet<(typeof ALARM_TOKENS)[number]> = new Set([
  "deadman_anchor",
  "witness_silent",
  "export_off_pattern",
]);
/** Defend's own alarms, which its stack makes when Defend is set up. */
const DEFEND_MADE: ReadonlySet<(typeof ALARM_TOKENS)[number]> = new Set(["defend_deadman", "defend_creator_history"]);

/** `defendOn` is null when the health verdict, which says whether Defend is on, was not read. */
function observedAlarmsBlock(read: AlarmRead): string {
  if (read.alarms === null) {
    return section(
      "alarms",
      "Alarms",
      `<p data-alarm-source="console">${escHtml(ALARM_SOURCE_WORDS.console_unread)} Last attempt at ${timeHtml(read.at)}.</p>`,
    );
  }
  const source = `<p data-alarm-source="console">${escHtml(ALARM_SOURCE_WORDS.console)} ${timeHtml(read.at)}.</p>`;
  // The ones that ring stand first.
  const ringing = read.alarms.filter((a) => a.state === "ALARM");
  const rows = [...ringing, ...read.alarms.filter((a) => a.state !== "ALARM")].map((a) => {
    const since = a.since === null ? "" : ` since ${timeHtml(a.since)}`;
    const condition = a.condition === null ? "" : `<p class="muted">${escHtml(a.condition)}</p>`;
    return `<tr><th scope="row">${escHtml(a.name)}</th><td>${escHtml(ALARM_WORDS[a.state])}${since}${condition}</td></tr>`;
  });
  return section(
    "alarms",
    "Alarms",
    `${source}${rows.length === 0 ? "<p>No alarms returned.</p>" : `<table class="alarms"><thead class="sr-only"><tr><th scope="col">Alarm</th><th scope="col">State</th></tr></thead><tbody>${rows.join("")}</tbody></table>`}`,
  );
}

export function alarmsBlock(
  d: HealthDetail | null,
  paging: readonly PagingAlarm[] = [],
  absent: AbsentAlarms = NONE_ABSENT,
  defendOn: boolean | null = null,
): string {
  const title = "Alarms";
  const top = newest(d);
  if (top === null) return paging.length === 0 ? noData("alarms", title) : section("alarms", title, pagingHtml(paging));
  const head =
    top.alarms_read_at === null
      ? "<p>The newest run did not read the alarms. Check the alarm list in Health.</p>"
      : `<p data-alarm-source="scan">${escHtml(ALARM_SOURCE_WORDS.scan)} ${timeHtml(top.alarms_read_at)}.${top.alarms_elided === undefined ? "" : ` ${escHtml(plural(top.alarms_elided, "alarm"))} not recorded.`}</p>`;
  // The run reads every alarm of the plane by name in one call (selfcheck/deadman.ts): when that call answered and the
  // record kept every row, an alarm with no row is one the account does not hold, not one that was not read.
  const whole =
    top.alarms_read_at !== null && top.alarms_elided === undefined && !top.alarms.some((x) => x.state === "UNREAD");
  const rows = ALARM_TOKENS.flatMap((a) => {
    const row = top.alarms.find((x) => x.alarm === a);
    if (row === undefined && ALARMS_NOT_MADE.has(a)) return [];
    if ((row === undefined || row.state === "UNREAD") && absent.get(a) === null) return [];
    // An alarm that was read is shown as read, whatever setup recorded. Defend's are missing only when Defend is on.
    const defend = DEFEND_MADE.has(a) ? defendOn : true;
    const missing = row === undefined && !absent.has(a) && whole && defend === true;
    const state =
      row === undefined
        ? (absent.get(a) ??
          (missing ? ALARM_ABSENT_WORDS.missing : defend === false ? ALARM_ABSENT_WORDS.defend : ALARM_WORDS.UNREAD))
        : ALARM_WORDS[row.state];
    const since = row?.since == null ? "" : ` since ${timeHtml(row.since)}`;
    const means = row?.state === "ALARM" ? alarmMeans(a, paging) : "";
    // The alarm by its AWS name, the one the page mail and CloudWatch carry.
    return [
      `<tr data-alarm="${a}"><th scope="row">${escHtml(alarmNameOf(a))}</th><td${missing ? ' class="warn"' : ""}>${escHtml(state)}${since}${means}</td></tr>`,
    ];
  });
  return section(
    "alarms",
    title,
    `${pagingHtml(paging)}${head}<table class="alarms"><thead class="sr-only"><tr><th scope="col">Alarm</th><th scope="col">State</th></tr></thead><tbody>${rows.join("")}</tbody></table>`,
  );
}

// ---- Block 11: observability itself ----

export function selfBlock(d: HealthDetail | null): string {
  const title = "Observability itself";
  const top = newest(d);
  const s = d?.self ?? null;
  if (top === null && s === null) return noData("obs-self", title);
  const parts: string[] = [];

  if (top !== null) {
    parts.push(
      `<p>${escHtml(plural(top.labels_refused, "label"))} refused. ${escHtml(plural(top.stdout_foreign_lines, "foreign stdout line"))}.</p>`,
    );
  }

  const rec = s?.records ?? null;
  parts.push(
    rec === null
      ? `<p>Run records present: ${NO_DATA}</p>`
      : `<p>Telemetry ${fmtInt(rec.telemetry)} of ${fmtInt(rec.runs)} runs, counters ${fmtInt(rec.counters)} of ${fmtInt(rec.runs)}.</p>`,
  );
  return section("obs-self", title, parts.join(""));
}

const refusedNote = (d: HealthDetail | null): string =>
  d !== null && d.refused > 0
    ? `<p class="warn">${escHtml(plural(d.refused, "record"))} did not parse and ${d.refused === 1 ? "is" : "are"} not drawn.</p>`
    : "";

function detailBlocks(
  d: HealthDetail | null,
  defendOn: boolean | null,
  paging: readonly PagingAlarm[],
  installed = false,
  absent: AbsentAlarms = NONE_ABSENT,
  alarms: AlarmRead | null = null,
  foldDiagnostics = false,
  preview = false,
  signed = false,
): string {
  const diag = wrapDiagnosticsFold(`${timingBlock(d)}${readsBlock(d)}`, !foldDiagnostics);
  return [
    cappedCounterWarningHtml(d),
    sloBlock(d),
    diag,
    intelBlock(d, installed, preview, signed),
    integrityBlock(d, defendOn === true),
    alarms === null ? alarmsBlock(d, paging, absent, defendOn) : observedAlarmsBlock(alarms),
    selfBlock(d),
  ].join("");
}

export function lowerBlocks(
  read: HealthDetailRead | null,
  defendOn: boolean | null,
  paging: readonly PagingAlarm[] = [],
): string {
  const d = validDetail(read);
  return `${refusedNote(d)}${detailBlocks(d, defendOn, paging)}`;
}

// The fold keeps unread-record warnings visible above the detailed checks.
const DETAIL_SUMMARY =
  '<summary><h2>Detail behind each part</h2><span class="muted">Service levels, step timing, reads, model use, record checks, alarms and the live-event reader, from the newest full runs.</span></summary>';

function detailFold(
  read: HealthDetailRead | null,
  defendOn: boolean | null,
  paging: readonly PagingAlarm[],
  lane: string,
  installed: boolean,
  absent: AbsentAlarms,
  alarms: AlarmRead | null,
  openDetail = false,
  preview = false,
  signed = false,
) {
  const d = validDetail(read);
  const inner = `${detailBlocks(d, defendOn, paging, installed, absent, alarms, openDetail, preview, signed)}${lane}`;
  if (openDetail) return `${refusedNote(d)}<div class="health-detail" id="health-detail">${inner}</div>`;
  return `${refusedNote(d)}${cappedCounterWarningHtml(d)}<details class="card health-detail" id="health-detail">${installed ? DETAIL_SUMMARY.replace("model use, ", "") : DETAIL_SUMMARY}${inner}</details>`;
}

export type { LaneHealthRead } from "./health-lane.js";

// LANE_STALE_MS: no cycle ended for 15 minutes.
export { LANE_STALE_MS };
// budgets for the lane's own share, queue to request: the long poll (2 s / 20 s) and A's code (5 s / 30 s).
export const LANE_SHARE_BUDGET_S = { p50: 7, p95: 50 } as const;

export { LANE_NONE_WORDS };

export function laneBlock(read: LaneHealthRead | null, contain: ContainState = { kind: "none" }): string {
  const title = "Live-event reader, last hour";
  const gaps = [...(read?.warnings ?? []), ...(contain.kind !== "none" && contain.warning ? [contain.warning] : [])]
    .map((w) => `<p class="warn">${escHtml(w)}</p>`)
    .join("");
  if (read === null || !Number.isSafeInteger(read.now_ms) || !Array.isArray(read.receipts))
    return noData("lane", title) + gaps;
  const { receipts, refused, hour, counts: c } = laneHourOf(read.receipts, read.now_ms);
  const top = receipts[0];
  if (top === undefined)
    return refused > 0 || read.receiptsIncomplete
      ? section(
          "lane",
          title,
          gaps +
            (refused
              ? `<p class="warn">${escHtml(OBSERVED_WORDS.refused(refused))} There is no data from valid cycles.</p>`
              : ""),
        )
      : noData("lane", title) + gaps;
  const since = read.now_ms - LANE_HOUR_MS;
  const age = Math.max(0, read.now_ms - Date.parse(top.ended));
  const stale = !read.receiptsIncomplete && age >= LANE_STALE_MS;
  const backlog = top.oldest_age_s > LANE_BACKLOG_S;
  const overdue = !read.receiptsIncomplete && age > LANE_BACKLOG_S * 1000;
  const recovery =
    overdue || backlog
      ? ` Catching up.${overdue ? " Waiting for the next reader report." : ""}${backlog ? ` The last measured delay was ${escHtml(laneMinutes(top.oldest_age_s * 1000))}.` : ""}`
      : "";
  const restartView = renderLaneRestarts(read.restarts);
  const head = read.receiptsIncomplete
    ? `${restartView.bannerHtml}<p>${escHtml(READER_PARTIAL_WORDS)}</p>`
    : `${restartView.bannerHtml}<p${overdue || backlog ? ' class="warn"' : ""}>The newest cycle ended ${timeHtml(top.ended)}${stale ? `, ${escHtml(laneMinutes(age))} ago: the live-event reader has stalled` : ""}. Its oldest message waited ${escHtml(fmtInt(top.oldest_age_s))} s.${recovery}</p><p>${escHtml(READER_RECOVERY_WORDS)}</p>`;
  const faults = [
    ...RECEIPT_FAULT_KINDS.filter((k) => c.events[`fault_${k}`] > 0).map(
      (k) => `${fmtInt(c.events[`fault_${k}`])} ${FAULT_WORDS[k]}`,
    ),
    ...(restartView.faultEntry === null ? [] : [restartView.faultEntry]),
  ];
  const hits = Object.entries(c.hits).filter(([, count]) => count > 0);
  const hitRows = hits.map(
    ([id, count]) => `<li><a href="/rules/${escHtml(id)}">${escHtml(id)}</a> ${fmtInt(count)}</li>`,
  );
  const hitList = hitRows.length === 0 ? "" : `<ul>${hitRows.join("")}</ul>`;
  const hitTotal = hits.reduce((sum, [, count]) => sum + count, 0);
  const sum = (f: (r: LaneReceipt) => number): number => hour.reduce((a, r) => a + f(r), 0);
  const counts = `<table class="lane"><thead class="sr-only"><tr><th scope="col">Metric</th><th scope="col">Count</th></tr></thead><tbody>${[
    ["Cycles", fmtInt(hour.length)],
    ["Received", fmtInt(c.events.received)],
    ["Kept", fmtInt(c.events.persisted)],
    ["Rejected", fmtInt(c.events.rejected)],
    ["Rule hits", fmtInt(hitTotal)],
    ["Candidates checked", fmtInt(sum((r) => r.cases_seeded))],
    ["Plan requests", fmtInt(sum((r) => r.plans_requested))],
    ["Past the candidate budget", fmtInt(sum((r) => r.budget_stops))],
    ...(restartView.tableRow === null ? [] : [restartView.tableRow]),
    ["Faults", faults.length === 0 ? (read.receiptsIncomplete ? NO_DATA : "none") : faults.join(", ")],
  ]
    .map(([k, v]) => `<tr><th scope="row">${escHtml(k ?? "")}</th><td>${escHtml(v ?? "")}</td></tr>`)
    .join("")}</tbody></table>`;
  const reads = (Array.isArray(read.latency) ? read.latency : []).slice(0, LANE_RECORDS_MAX).flatMap((l) => {
    const record = typeof l?.text === "string" ? parseCallToPlan(l.text) : null;
    const at = l?.request_written_ms;
    const written = typeof at === "number" && Number.isSafeInteger(at) && at >= 0 ? at : null;
    return record === null || written === null || written < since ? [] : [{ record, request_written_ms: written }];
  });
  const segRows = LANE_SEGMENTS.map((seg) => {
    const vals = reads
      .map((r) => callToPlanSegments(r.record, r.request_written_ms)[seg])
      .filter((v): v is number => v !== null);
    const p50 = percentile(vals, 0.5);
    const p95 = percentile(vals, 0.95);
    const cell = (v: number | null): string => (v === null ? NO_DATA : escHtml(secs(v * 1000)));
    const budget =
      seg === "queue_to_request"
        ? ` against ${LANE_SHARE_BUDGET_S.p50} s and ${LANE_SHARE_BUDGET_S.p95} s${p95 !== null && p95 > LANE_SHARE_BUDGET_S.p95 ? ": over budget" : ""}`
        : "";
    return `<tr data-segment="${seg}"><th scope="row">${escHtml(SEGMENT_WORDS[seg])}</th><td>p50 ${cell(p50)}</td><td>p95 ${cell(p95)}${escHtml(budget)}</td><td>${escHtml(plural(vals.length, "case"))}</td></tr>`;
  });
  // An hour with no case is a measured nothing, said as one sentence, never a table of "no data".
  const latency =
    reads.length === 0
      ? read.latencyIncomplete
        ? ""
        : `<p class="muted lane-latency-none">${escHtml(LANE_NONE_WORDS.latency)}</p>`
      : `<table class="lane-latency"><thead><tr><th scope="col"><span class="sr-only">Stage</span></th><th scope="col">p50</th><th scope="col">p95</th><th scope="col">Cases</th></tr></thead><tbody>${segRows.join("")}</tbody></table>`;
  const note =
    refused > 0
      ? `<p class="warn">${escHtml(plural(refused, "receipt"))} did not parse and ${refused === 1 ? "is" : "are"} not drawn.</p>`
      : "";
  return section(
    "lane",
    title,
    `${head}${counts}<p>${escHtml(BOOK_WORDS.last_hour_hits(hitTotal, new Date(read.now_ms).toISOString()))} ${escHtml(BOOK_WORDS.hit_is)}</p>${hitList}${latency}${containHourRows(contain)}${note}${gaps}`,
  );
}

function containHourRows(state: ContainState): string {
  if (state.kind === "none") return "";
  if (state.kind === "unread") return `<p class="warn">${escHtml(HEALTH_CONTAIN_WORDS.unread)}</p>`;
  const h = lastHour(state.records, state.now_ms);
  if (h.detect_to_plan.n === 0 && h.plan_builder.n === 0 && h.verifier_wake.n === 0)
    return state.warning ? "" : `<p class="muted lane-contain-none">${escHtml(LANE_NONE_WORDS.contain)}</p>`;
  const cell = (v: number | null): string => (v === null ? NO_DATA : escHtml(durationWords(v)));
  const row = (
    key: string,
    label: string,
    f: { n: number; p50: number | null; p95: number | null },
    extra = "",
  ): string =>
    `<tr data-segment="${key}"><th scope="row">${escHtml(label)}</th><td>p50 ${cell(f.p50)}</td><td>p95 ${cell(f.p95)}${escHtml(extra)}</td><td>${escHtml(plural(f.n, "plan"))}</td></tr>`;
  const over = h.detect_to_plan.p95 !== null && h.detect_to_plan.p95 > DETECT_TO_PLAN_PROMISE_S;
  const promise = HEALTH_CONTAIN_WORDS.promise(DETECT_TO_PLAN_PROMISE_S, over);
  return `<table class="lane-contain"><thead><tr><th scope="col">${escHtml(HEALTH_CONTAIN_WORDS.title)}</th><th scope="col">p50</th><th scope="col">p95</th><th scope="col">Plans</th></tr></thead><tbody>${[
    row("detect_to_plan", HEALTH_CONTAIN_WORDS.detect_to_plan, h.detect_to_plan, promise),
    row("plan_builder", HEALTH_CONTAIN_WORDS.plan_builder, h.plan_builder),
    row("verifier_wake", HEALTH_CONTAIN_WORDS.verifier_wake, h.verifier_wake),
  ].join("")}</tbody></table>`;
}

/** Fill in a flood or stopped-scan row from the record of the run whose board holds it. */
async function saidOf(
  ctx: RequestContext,
  own: readonly OwnNote[],
  board: DashboardInput | null,
  hourly: DashboardInput | null,
): Promise<(n: OwnNote) => OwnNote> {
  const notes = new Map<string, OwnNote>();
  for (const [b, profile] of [
    [hourly, "log"],
    [board, "full"],
  ] as const) {
    if (b === null) continue;
    const ids = new Set(wholeBoard(b).findings.map((f) => f.fid));
    const selected = own.filter(
      (n) => ids.has(n.fid) && !notes.has(n.fid) && (n.code === "EVENT_READ_FLOODED" || n.code === "RUN_STOPPED"),
    );
    if (selected.length === 0) continue;
    try {
      const store = profile === "full" ? ctx.deps.store.state : ctx.deps.store.state.withProfile(profile);
      const record = await store.getFindings(RunId.parse(b.run.run_id));
      const findings = record?.findings ?? [];
      for (const n of selected) {
        if (n.code === "EVENT_READ_FLOODED") {
          notes.set(n.fid, { ...n, said: floodSaid(findings) });
          continue;
        }
        const finding = findings.find((f) => f.finding_id === n.fid);
        if (finding === undefined) continue;
        const stopped = RunId.safeParse(projectedScalars(finding).subject);
        if (!stopped.success) continue;
        const died = await store.getDied(stopped.data);
        if (died === null) continue;
        notes.set(n.fid, {
          ...n,
          said: RUNBOOK_WORDS.stopped_receipt(whenIso(died.started), runFailureWords(died)),
          remedy: RUNBOOK_WORDS.stopped_run(stopped.data),
        });
      }
    } catch (e) {
      ctx.deps.log.debug("console.read.failed", { read: "own_notes", error: errorInfo(e) });
    }
  }
  return (n) => notes.get(n.fid) ?? n;
}

// Warden's own self codes from the newest full scan's board and the newest change check's; none when unread.
async function readOwnNotes(
  ctx: RequestContext,
  read: HealthReadResult,
  board: DashboardInput | null,
): Promise<{
  notes: OwnNote[];
  looks: OwnNote[];
  endpoints?: ClusterGroups;
}> {
  try {
    const store = ctx.deps.store;
    const held = typeof store.hourly === "function" ? (await store.hourly().catch(() => null))?.board : null;
    const hourly = held === "unreadable" ? null : (held ?? null);
    const counted = ownCount(board, hourly, validHealth(read)?.settled);
    const said = ctx.req?.path.startsWith("/install")
      ? await saidOf(ctx, counted.notes, board, hourly)
      : (note: OwnNote) => note;
    const endpoints = groupClusterEndpoints(board);
    return {
      notes: counted.notes.filter((n) => !looked(n)).map(said),
      looks: counted.notes.filter(looked).map(said),
      ...(endpoints === undefined ? {} : { endpoints }),
    };
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "own_notes", error: errorInfo(e) });
    return { notes: [], looks: [] };
  }
}

export { agentHealthLine };

// ---- The page ----

export function healthBody(
  read: HealthReadResult,
  change: EstateChange | null,
  window: HealthWindow,
  detail: HealthDetailRead | null = null,
  assurance?: AssuranceRead,
  lane?: LaneHealthRead | null,
  contain?: ContainState,
  unrecorded?: UnrecordedRead | null,
  agent?: AgentLine | null,
): string {
  const v = validHealth(read);
  return `${verdictBand(v)}${healthRows(v, change, window, detail, assurance, lane, contain, unrecorded, agent)}`;
}

export function healthRows(
  read: HealthReadResult,
  change: EstateChange | null,
  window: HealthWindow,
  detail: HealthDetailRead | null = null,
  assurance?: AssuranceRead,
  lane?: LaneHealthRead | null,
  contain?: ContainState,
  unrecorded?: UnrecordedRead | null,
  agent?: AgentLine | null,
  license: CheckStatus | null = null,
  scan: TileReads | null = null,
  fetch: FetchTelling | null = null,
  firstScan = true,
  own: {
    readonly notes: readonly OwnNote[];
    readonly looks: readonly OwnNote[];
    readonly endpoints?: ClusterGroups;
  } = { notes: [], looks: [] },
  running: string | null = null,
  delivery: AlertDelivery | null = null,
  now?: number,
  installed = false,
  absent: AbsentAlarms = NONE_ABSENT,
  deployment: ObservedDefend | null = null,
  observed: readonly NeedRow[] = [],
  alarms: AlarmRead | null = null,
  topics: TopicRead | null = null,
  compact = false,
  openDetail = false,
  panel?: ReturnType<typeof checkRows>,
  preview = false,
): string {
  const v = validHealth(read);
  const defendOn =
    deployment === null
      ? (v?.defend_on ?? null)
      : deployment.kind === "active"
        ? true
        : deployment.kind === "absent"
          ? false
          : null;
  const assurancePanel =
    assurance === undefined ? "" : assuranceBlock(assurance, defendOn, delivery?.kind === "none", compact);
  const laneHtml = lane === undefined ? "" : laneBlock(lane, contain);
  const pending = read === HEALTH_NONE && firstScan;
  const starting = pending && running !== null;
  const tileRows = panel?.rows ?? [...observed, ...pagerRows(delivery), ...own.looks.map(boardRow)];
  const lead = `${needsPerson(pending ? HEALTH_NONE : read, starting, own.notes, own.looks, delivery, own.endpoints, deployment, observed, panel)}${HATCH_DEFS}${tileRow(read === HEALTH_NONE && !firstScan ? null : read, license, scan, fetch?.failing === true, starting ? running : null, delivery, now, installed, deployment, tileRows)}`;
  if (compact) {
    const query = window === "24h" ? "" : `?window=${encodeURIComponent(window)}`;
    return `${lead}${assurancePanel}<p><a id="health-detail" href="/install/reference/health${query}#health-detail">${INSTALL_PAGE.health_evidence}</a></p>`;
  }
  return `${lead}${deliveryEvidenceHtml(delivery, topics, pagerRows(delivery).length === 0)}${fetchFactHtml(fetch)}${installed ? "" : agentHealthLine(agent)}${unrecordedBlock(unrecorded)}${estateBlock(change, window, defendOn === true, starting)}${detailFold(detail, defendOn, v?.paging ?? [], laneHtml, installed, absent, alarms, openDetail, preview, !!agent?.lanes?.length)}${assurancePanel}`;
}

export function windowOf(query: URLSearchParams): HealthWindow | null {
  const all = query.getAll("window");
  if (all.length === 0) return "24h";
  if (all.length > 1) return null;
  const w = all[0];
  return (HEALTH_WINDOWS as readonly string[]).includes(w ?? "") ? (w as HealthWindow) : null;
}

export async function healthSectionHtml(ctx: RequestContext, window: HealthWindow): Promise<string> {
  const p = await healthParts(ctx, window);
  return `${p.verdict}${p.rows}`;
}

export async function healthParts(
  ctx: RequestContext,
  window: HealthWindow,
  check: CheckAnswer | null = null,
  absentRead: Promise<AbsentAlarms> | AbsentAlarms = NONE_ABSENT,
  compact = false,
  openDetail = false,
): Promise<{ readonly verdict: string; readonly rows: string }> {
  const [
    { read, notes, lane, alarms, topics, deployment, delivery, observed, stage, firstScan, panel },
    change,
    detail,
    assurance,
    contain,
    unrecorded,
    live,
    licence,
    modelFold,
  ] = await Promise.all([
    currentChecks(ctx, check),
    readEstate(ctx, window),
    readDetail(ctx),
    readAssurance(ctx),
    readContain(ctx),
    readUnrecorded(ctx),
    readLive(ctx),
    readLicense(ctx),
    ctx.deps.config.installedScanner ? readFold(ctx) : null,
  ]);
  // A board that cannot be read, or whose coverage cannot be counted, leaves the Reads tile to the verdict's own count:
  // not read, never a 500.
  let scan: TileReads | null = null;
  let fullScan: string | undefined;
  try {
    const board = await ctx.deps.store.dashboard();
    fullScan = board?.run?.run_id;
    if (board !== null) {
      const c = completenessOf(board, {
        accountReads: await accountReadsOf(ctx, board),
        rules: await ruleSummaryOf(ctx, board),
      });
      scan = {
        made: c.made,
        tried: c.tried,
        word: c.word,
        gaps: c.gaps.length,
        gapNames: c.gaps.slice(0, 2).map((gap) => gap.what),
        ...(board.run.finished == null ? {} : { finished: board.run.finished }),
      };
    }
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "dashboard", error: errorInfo(e) });
  }
  const fetch = classifyAdvisoryStatus(await readAdvisoryStatus(ctx), ctx.now.getTime()).detail;
  // No verdict is "not due yet" only before any run, or while the first full scan may still be running.
  const since = stage?.kind === "running" ? stage.since : null;
  const sinceMs = since === null ? Number.NaN : Date.parse(since);
  // The license tile uses the console's own license read both before and after the first verdict.
  const license =
    licence === null ? null : licenseCheckStatus(licence.status.state, daysLeft(licence.status, licence.now));
  const signed = installedInvestigationLanes(modelFold);
  const [needs, rest] = afterNeeds(
    healthRows(
      read,
      change,
      window,
      detail,
      assurance,
      lane,
      contain,
      unrecorded,
      snapOf(live)?.agent ?? null,
      license,
      scan,
      fetch,
      firstScan,
      notes,
      Number.isFinite(sinceMs) ? clockOnWords(sinceMs, ctx.now.getTime()) : null,
      delivery,
      ctx.now.getTime(),
      !!ctx.deps.config.installedScanner && !signed,
      await absentRead,
      deployment,
      observed,
      alarms,
      topics,
      compact,
      openDetail,
      panel,
      Boolean(snapOf(live)?.label),
    ),
  );
  const changes = await ctx.deps.store.hourly?.().catch(() => null);
  const summary = verdictLine(
    read,
    snapOf(live)?.now.scope.not_visible ?? [],
    since === null ? null : { since, now: ctx.now.getTime() },
    notes.looks,
    notes.notes,
    snapOf(live)?.cases.some((c) => c.status === "active_attack") ?? false,
    delivery,
    ctx.now.getTime(),
    observed,
    notes.endpoints ?? null,
    panel,
    blindBy(snapOf(live)?.version, fullScan, changes?.history?.runs.at(-1)?.started, ctx.now.getTime()),
  );
  // Install draws the state, what is not checked and the four parts into the first section (pages/verdict-banner.ts),
  // and lines of its own between the two halves of the rows. All that is older detail, so one fold holds it.
  const ai = signed && !compact ? installedAiLine(modelFold, snapOf(live)) : "";
  return {
    verdict: '<section class="install-status" id="status" aria-label="Status"></section>',
    rows: `<details class="fold support" id="support"><summary>${escHtml(PART_WORDS.support)}</summary>${unfolded(`${summary}${needs}${rest}${ai}`)}</details>`,
  };
}

// ---- The Overview lines ----

export interface SinceCounts {
  new: number;
  new_critical: number;
  new_high: number;
  resolved: number;
  // Null when not counted: the part is left out, never said as zero.
  paths: number | null;
  signed: number | null;
  defend: number | null;
}

export function sinceLine(c: SinceCounts): string {
  const worst = [
    c.new_critical > 0 ? `${fmtInt(c.new_critical)} critical` : "",
    c.new_high > 0 ? `${fmtInt(c.new_high)} high` : "",
  ].filter((s) => s !== "");
  const parts = [
    `${plural(c.new, "new finding")}${worst.length === 0 ? "" : ` (${worst.join(", ")})`}`,
    `${fmtInt(c.resolved)} resolved`,
  ];
  if (c.paths !== null) parts.push(`${plural(c.paths, "new path", "new paths")} to a most valuable asset`);
  if (c.signed !== null) parts.push(plural(c.signed, "signed change"));
  if (c.defend !== null) parts.push(plural(c.defend, "Defend action"));
  return `Since the last full run: ${parts.join(", ")}.`;
}

export function overviewHealthLines(
  read: HealthReadResult,
  _board: DashboardInput | null,
  underAttack = false,
): string[] {
  // What changed since the scan before is the Overview's own count (model/scan-counts.ts), said there. During an attack
  // the line says what Health read, never a calm "Watching".
  const v = validHealth(read);
  if (underAttack && v !== null && (v.full.headline === "healthy" || v.full.headline === "attention")) {
    return [headlineText(v.full, 0, ago, true)];
  }
  return [healthChrome(read).healthHeadline];
}
