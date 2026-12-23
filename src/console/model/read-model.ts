export { installedInvestigationLanes } from "../../authority/scanner-ai.js";

import { StackDoesNotExist } from "../../awslite/query.js";
import { type ConsoleAdmission, configuredAdmission } from "../../install/console-admission.js";
import type { RegionalAuditReceipt } from "../../install/regional-audit.js";
import { type LaneReceipt, parseReceipt } from "../../lane/receipt.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { fmtInt } from "../../render/layouts.js";
import { type EventOutcomeRow, readEventOutcomePage } from "../../run/event-outcomes.js";
import type { ScanSchedule } from "../../run/schedule.js";
import { awsErrorName, awsHttpStatus, isStateError } from "../../state/errors.js";
import type { StateStore } from "../../state/s3.js";
import { VerdictReadError } from "../../state/verdict-read.js";
import type { LaneHealthRead } from "../pages/health.js";
import type { LaneRestartHealth } from "../pages/health-lane.js";
import type { ParameterStackRead } from "../routes/footprint.js";
import {
  COVERAGE_FACT_WORDS,
  DISPLAY_READ_WORDS,
  LIVE_LAG_WORDS,
  type ReadCause,
  readFailures,
} from "../words/read-failures.js";
import { isoDateTimeWords } from "../words/when.js";
import { type CanonicalAdvisoryStatus, classifyAdvisoryStatus } from "./advisory-fetch.js";
import type { LiveSnapshot, NeedsYou } from "./cases.js";
import { type Completeness, type CompletenessGap, type CompletenessReads, completenessOf } from "./completeness.js";
import {
  type CanonicalNeedEntry,
  mergeCanonicalNeeds,
  needsShown,
  noticeNeedEntries,
  noticeUrgencyOf,
  sortNeeds,
  URGENCY_ORDER,
} from "./needs.js";
import { recordStale } from "./record-time.js";
import {
  canonicalOpenFindings,
  changeCheckPriorSeverities,
  changeCheckTimes,
  compareWorstFirst,
  type HourlyRead,
  type NextScheduledRunOptions,
  type NextScheduledScan,
  nextScheduledRun,
  OPEN_FINDING_STATES,
  type ScanCounts,
} from "./scan-counts.js";
import type { AdvisoryStatus } from "./vulns.js";

const LIVE_SNAPSHOT_STALE_S = 15 * 60;
const LIVE_EVENT_STALE_S = 30 * 60;
const LIVE_LAG_FRESH_MS = 5 * 60_000;

function liveStreamNotWatching(snap: LiveSnapshot, lastEventAt: string | null, nowMs: number): boolean {
  if (snap.now.state === "not_watching") return true;
  const snapMs = Date.parse(snap.at);
  if (Number.isFinite(snapMs) && Math.floor((nowMs - snapMs) / 1000) > LIVE_SNAPSHOT_STALE_S) return true;
  if (lastEventAt !== null) {
    const evMs = Date.parse(lastEventAt);
    if (Number.isFinite(evMs) && Math.floor((nowMs - evMs) / 1000) > LIVE_EVENT_STALE_S) return true;
  }
  return recordStale(snap.at, nowMs);
}

export type { ReadCause } from "../words/read-failures.js";

/** One canonical gap sentence shared by display banners, pages, status endpoints, and mail. */
export function readFailureSentence(source: string, cause: ReadCause) {
  const label = CONSOLE_READ_BY_ID.get(source)?.label ?? source;
  return readFailures.named(cause, label);
}

/** One canonical badge string for a failed ReadResult, carrying time, cause, and source label. */
export function readFailedBadge(
  result: {
    readonly source: string;
    readonly cause: ReadCause;
    readonly readAt: string;
  },
  next?: import("../words/read-failures.js").ReadDestination,
) {
  const label = CONSOLE_READ_BY_ID.get(result.source)?.label ?? result.source;
  const cause = result.cause === "unavailable" ? "" : `: ${result.cause}`;
  return readFailures.badge(result.cause, isoDateTimeWords(result.readAt), cause, label, next);
}

/** One canonical provenance tag naming the source label and UTC read time. */
export function readProvenanceText(result: { readonly source: string; readonly readAt: string }): string {
  const label = CONSOLE_READ_BY_ID.get(result.source)?.label ?? result.source;
  return `${label}, read at ${isoDateTimeWords(result.readAt)}`;
}

export type ReadResult<T> =
  | { readonly kind: "ok"; readonly value: T; readonly source: string; readonly readAt: string }
  | { readonly kind: "absent"; readonly source: string; readonly readAt: string }
  | {
      readonly kind: "failed";
      readonly cause: ReadCause;
      readonly source: string;
      readonly readAt: string;
      readonly lastKnown?: { readonly value: T; readonly readAt: string };
    };

export type ConsoleReadGroup =
  | ""
  | "store."
  | "state."
  | "kube."
  | "live."
  | "vulnerability."
  | "uninstall."
  | "authority.";

export const CONSOLE_READ_GROUPS: readonly ConsoleReadGroup[] = Object.freeze([
  "",
  "store.",
  "state.",
  "kube.",
  "live.",
  "vulnerability.",
  "uninstall.",
  "authority.",
]);

export interface ConsoleReadSpec {
  readonly id: string;
  readonly group: ConsoleReadGroup;
  readonly method: string;
  readonly label: string;
}

function splitReadId(id: string): { readonly group: ConsoleReadGroup; readonly method: string } {
  const dot = id.indexOf(".");
  if (dot < 0) return { group: "", method: id };
  const prefix = `${id.slice(0, dot + 1)}` as ConsoleReadGroup;
  return { group: prefix, method: id.slice(dot + 1) };
}

/**
 * Single registry of every console display read. Display failure observation, typed reads, and
 * route-read fault-matrix tests generate their reader tables from this one list.
 */
export const CONSOLE_READ_REGISTRY: readonly ConsoleReadSpec[] = Object.freeze(
  Object.entries(DISPLAY_READ_WORDS).map(([id, label]) => {
    const { group, method } = splitReadId(id);
    return Object.freeze({ id, group, method, label });
  }),
);

export const CONSOLE_READ_BY_ID: ReadonlyMap<string, ConsoleReadSpec> = new Map(
  CONSOLE_READ_REGISTRY.map((entry) => [entry.id, entry]),
);

/** Every registered method name for a given console read group (e.g. "store.", "state.", ""). */
export function registeredMethodsForGroup(group: ConsoleReadGroup): readonly string[] {
  return CONSOLE_READ_REGISTRY.filter((entry) => entry.group === group).map((entry) => entry.method);
}

export function readCauseOf(error: unknown): ReadCause {
  if (isStateError(error, "STATE_OBJECT_INVALID") || (error instanceof VerdictReadError && error.kind === "invalid")) {
    return "unreadable";
  }
  if (typeof error !== "object" || error === null) return "unavailable";
  const name = awsErrorName(error);
  const status = awsHttpStatus(error);
  const code = "code" in error ? error.code : undefined;
  if (
    name === "AccessDenied" ||
    name === "AccessDeniedException" ||
    code === "AccessDenied" ||
    code === "AccessDeniedException"
  )
    return "denied";
  if (
    error instanceof StackDoesNotExist ||
    ((name === "ValidationError" || code === "ValidationError") &&
      "message" in error &&
      typeof error.message === "string" &&
      /^Stack (?:with id \S+|\[[^\]]+\]) does not exist$/.test(error.message)) ||
    name === "NoSuchKey" ||
    code === "NoSuchKey"
  )
    return "missing";
  if (status === 403 || status === 401) return "denied";
  if (
    /^(?:Throttling(?:Exception)?|TooManyRequestsException|RequestLimitExceeded|SlowDown)$/.test(String(name)) ||
    status === 429 ||
    code === "ThrottlingException"
  )
    return "throttled";
  if (name === "NotFound" || status === 404) return "missing";
  if (name === "SyntaxError" || name === "ZodError") return "unreadable";
  if (name === "TimeoutError" || code === "ETIMEDOUT" || status === 408 || status === 504) return "timed out";
  return "unavailable";
}

export function readOk<T>(source: string, value: T, now: Date): ReadResult<T> {
  return { kind: "ok", value, source, readAt: now.toISOString() };
}

export function readAbsent<T>(source: string, now: Date): ReadResult<T> {
  return { kind: "absent", source, readAt: now.toISOString() };
}

export function readFailed<T>(
  source: string,
  error: unknown,
  now: Date,
  lastKnown?: { readonly value: T; readonly readAt: string },
): ReadResult<T> {
  return {
    kind: "failed",
    cause: readCauseOf(error),
    source,
    readAt: now.toISOString(),
    ...(lastKnown === undefined ? {} : { lastKnown }),
  };
}

/** Run one registered console read and wrap its outcome into a typed ReadResult<T>. */
export async function captureRead<T>(
  source: string,
  now: Date,
  load: (() => Promise<T | null | undefined>) | undefined,
  lastKnown?: { readonly value: T; readonly readAt: string },
): Promise<ReadResult<T>> {
  if (load === undefined) return readAbsent(source, now);
  try {
    const value = await load();
    if (value === null || value === undefined) return readAbsent(source, now);
    return readOk(source, value, now);
  } catch (error) {
    const failed = readFailed<T>(source, error, now, lastKnown);
    // The fetch status object is optional until the first publication.
    return source === "advisoryStatus" && failed.kind === "failed" && failed.cause === "missing"
      ? readAbsent(source, now)
      : failed;
  }
}

export async function readConsoleAdmission(
  now: Date,
  load: (() => Promise<ParameterStackRead>) | undefined,
): Promise<ReadResult<ConsoleAdmission>> {
  const source = "CloudFormation (wardensec-edge)";
  const read = await captureRead(source, now, load);
  if (read.kind === "failed") return { kind: "failed", cause: read.cause, source, readAt: read.readAt };
  const at = read.kind === "ok" ? read.value.readAt : undefined;
  const readAt = at === undefined ? now : new Date(at);
  const edge = read.kind === "ok" ? read.value.checks.edge : undefined;
  const admission = edge?.verified === true && edge.params ? configuredAdmission(edge.params) : null;
  if (admission !== null && at !== undefined && Number.isFinite(readAt.getTime()))
    return readOk(source, admission, readAt);
  return readFailed(source, { code: edge?.failure }, Number.isFinite(readAt.getTime()) ? readAt : now);
}

export function readRulesEventOutcomes(
  state: Pick<StateStore, "prefix" | "listKeys" | "getBytes">,
  now: Date,
  before: string | null,
) {
  return captureRead("Live event outcomes", now, async () => {
    const page = await readEventOutcomePage(state, now.getTime(), before);
    const pending = page.rows.filter((row) => row.outcome === null && row.acceptedMs !== null);
    const counts = { pending: pending.length, ruled: 0, suppressed: 0, failed: 0, expired: 0, historical: 0 };
    for (const row of page.rows) {
      if (row.acceptedMs === null) counts.historical++;
      else if (row.outcome !== null) counts[row.outcome.status]++;
    }
    const ageMs = (row: EventOutcomeRow): number =>
      row.acceptedMs === null ? 0 : Math.max(0, now.getTime() - row.acceptedMs);
    return {
      ...page,
      rows: page.rows.map((row) => ({ ...row, ageMs: ageMs(row) })),
      counts,
      oldestPendingMs: pending[0] === undefined ? null : ageMs(pending[0]),
    };
  });
}

type BoardFinding = DashboardInput["findings"][number];
type Severity = BoardFinding["severity"];

export interface ConsoleReadsInput {
  readonly board: ReadResult<DashboardInput>;
  readonly hourly?: ReadResult<HourlyRead>;
  readonly live?: ReadResult<LiveSnapshot>;
  readonly schedule?: ReadResult<ScanSchedule>;
  readonly scheduleOptions?: NextScheduledRunOptions;
  readonly advisory?: ReadResult<AdvisoryStatus>;
  readonly advisoryHeldMs?: number | null;
  readonly laneHealth?: ReadResult<LaneHealthRead>;
  readonly laneStalled?: boolean;
  readonly regionalAudit?: ReadResult<readonly RegionalAuditReceipt[]>;
  readonly completenessReads?: CompletenessReads;
  readonly extraReads?: readonly ReadResult<unknown>[];
}

export interface ReadFailureSummary {
  readonly source: string;
  readonly label: string;
  readonly cause: ReadCause;
  readonly sentence: string;
  readonly readAt: string;
  readonly hasLastKnown: boolean;
}

/** One canonical coverage fact per full scan, shared by Overview, Findings, Risks, Runs, and /live.json. */
export interface CoverageFact {
  readonly runId: string;
  readonly scan: string;
  readonly made: number;
  readonly tried: number;
  readonly incomplete: number;
  readonly denominatorText: string;
  readonly whole: boolean;
  readonly word: string;
  readonly accounts: readonly [number, number];
  readonly accountsListed: boolean;
  readonly regions: readonly [number, number];
  readonly clusters: readonly [number, number];
  readonly clustersFromAws?: readonly [number, number];
  readonly dataSources: readonly [number, number];
  readonly gaps: readonly CompletenessGap[];
  readonly extra: readonly CompletenessGap[];
  readonly missedAccounts: number;
  readonly missedAccountReasons: readonly string[];
  readonly chipText: string;
  readonly completeness: Completeness;
}

export type NewestEventClock = "same" | "forwarded" | "processed" | "split" | null;

/** One canonical live-event lag and newest-event fact, in minutes, with one name and one as-of time. */
export interface LiveLagFact {
  readonly kind: "ok" | "absent" | "failed";
  readonly label: string;
  readonly lagMinutes: number | null;
  readonly targetMinutes: number;
  readonly asOf: string | null;
  readonly asOfClock: string | null;
  readonly behind: boolean;
  readonly statusText: string;
  readonly shortText: string;
  readonly lastForwardedAt: string | null;
  readonly lastProcessedAt: string | null;
  readonly newestEventAt: string | null;
  readonly newestEventClock: NewestEventClock;
  readonly newestEventText: string | null;
  readonly failure?: {
    readonly source: string;
    readonly label: string;
    readonly cause: ReadCause;
    readonly readAt: string;
  };
}

export interface ConsoleFacts {
  readonly computedAt: string;
  readonly board: DashboardInput | null;
  readonly boardFailed: boolean;
  readonly hourlyFailed: boolean;
  readonly hourlyFailure: ReadFailureSummary | null;
  readonly openFindings: number;
  readonly openBySeverity: Readonly<Record<Severity, number>>;
  readonly openList: readonly BoardFinding[];
  readonly scanCounts: ScanCounts | null;
  readonly coverage: CoverageFact | null;
  readonly liveLag: LiveLagFact;
  readonly since: {
    readonly rows: readonly BoardFinding[];
    readonly fresh: number;
    readonly critical: number;
    readonly times: ReadonlyMap<string, string>;
    readonly priorSeverities: ReadonlyMap<string, Severity>;
  };
  readonly needsYou: {
    readonly items: readonly NeedsYou[];
    readonly count: number;
  } | null;
  readonly nextFullScan: NextScheduledScan | null;
  readonly advisory: CanonicalAdvisoryStatus | null;
  readonly laneRestarts: LaneRestartHealth | null;
  readonly regionalReceipts: readonly RegionalAuditReceipt[] | null;
  readonly readFailures: readonly ReadFailureSummary[];
}

const ZERO_BY_SEVERITY: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  info: 0,
});

const LIVE_LAG_WINDOW_MS = 60 * 60_000;
const LIVE_LAG_RECEIPT_LIMIT = 2_000;

function clockUtcOf(iso: string): string {
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return isoDateTimeWords(iso);
  return `${new Date(ms).toISOString().slice(11, 16)} UTC`;
}

/** Compute the single scan-coverage view-model fact (`N of M reads`) once from a stored board. */
export function coverageFactOf(board: DashboardInput, reads: CompletenessReads = {}): CoverageFact {
  const c = completenessOf(board, reads);
  const cov = board.coverage;
  const made = c.made;
  const tried = c.tried;
  const incomplete = Math.max(0, tried - made);
  const denominatorText =
    tried === 0 ? COVERAGE_FACT_WORDS.noReads : COVERAGE_FACT_WORDS.reads(fmtInt(made), fmtInt(tried));
  const missedAccounts = Math.max(0, cov.accounts[1] - cov.accounts[0]);
  const why = new Map<string, number>();
  for (const r of cov.receipts) {
    if (r.status === "OK") continue;
    const reason = r.reason ?? r.status;
    why.set(reason, (why.get(reason) ?? 0) + 1);
  }
  const missedAccountReasons = [...why]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 3)
    .map(([reason, n]) => `${fmtInt(n)} ${reason}`);
  const firstGap = c.gaps[0] === undefined ? null : c.gaps[0].what.replace(/\.$/, "");
  const chipText =
    missedAccounts > 0
      ? COVERAGE_FACT_WORDS.chipMissedAccounts(
          denominatorText,
          fmtInt(missedAccounts),
          cov.accounts[1],
          missedAccountReasons.join(", "),
        )
      : c.gaps.length > 0
        ? COVERAGE_FACT_WORDS.chipWithGaps(denominatorText, c.gaps.length, firstGap)
        : !c.whole
          ? COVERAGE_FACT_WORDS.chipPartly(denominatorText)
          : "";
  return {
    runId: c.run_id,
    scan: c.scan,
    made,
    tried,
    incomplete,
    denominatorText,
    whole: c.whole,
    word: c.word,
    accounts: cov.accounts,
    accountsListed: c.accountsListed,
    regions: cov.regions,
    clusters: cov.clusters,
    ...(cov.clusters_from_aws === undefined ? {} : { clustersFromAws: cov.clusters_from_aws }),
    dataSources: cov.collectors,
    gaps: c.gaps,
    extra: c.extra,
    missedAccounts,
    missedAccountReasons,
    chipText,
    completeness: c,
  };
}

function newestEventOf(
  lastForwardedAt: string | null,
  lastProcessedAt: string | null,
): {
  readonly newestEventAt: string | null;
  readonly newestEventClock: NewestEventClock;
  readonly newestEventText: string | null;
} {
  if (lastForwardedAt !== null && lastProcessedAt !== null) {
    const fMs = Date.parse(lastForwardedAt);
    const pMs = Date.parse(lastProcessedAt);
    if (Number.isFinite(fMs) && Number.isFinite(pMs) && Math.abs(fMs - pMs) >= 60_000) {
      return {
        newestEventAt: fMs >= pMs ? lastForwardedAt : lastProcessedAt,
        newestEventClock: "split",
        newestEventText: LIVE_LAG_WORDS.newestSplit(clockUtcOf(lastForwardedAt), clockUtcOf(lastProcessedAt)),
      };
    }
    return {
      newestEventAt: lastForwardedAt,
      newestEventClock: "same",
      newestEventText: LIVE_LAG_WORDS.newestSame(clockUtcOf(lastForwardedAt)),
    };
  }
  if (lastForwardedAt !== null) {
    return {
      newestEventAt: lastForwardedAt,
      newestEventClock: "forwarded",
      newestEventText: LIVE_LAG_WORDS.newestForwarded(clockUtcOf(lastForwardedAt)),
    };
  }
  if (lastProcessedAt !== null) {
    return {
      newestEventAt: lastProcessedAt,
      newestEventClock: "processed",
      newestEventText: LIVE_LAG_WORDS.newestProcessed(clockUtcOf(lastProcessedAt)),
    };
  }
  return { newestEventAt: null, newestEventClock: null, newestEventText: null };
}

/**
 * Compute the single live-event lag (in minutes, never seconds) and newest-event clock fact once
 * from the newest lane receipt and live snapshot, for every page and /live.json.
 */
export function liveLagFactOf(
  laneHealth: ReadResult<LaneHealthRead> | undefined,
  live: ReadResult<LiveSnapshot> | undefined,
  now: Date,
  laneStalled = false,
): LiveLagFact {
  const lastProcessedAt = live?.kind === "ok" ? live.value.now.last_event_at : null;
  if (laneHealth?.kind === "failed") {
    const label = CONSOLE_READ_BY_ID.get(laneHealth.source)?.label ?? laneHealth.source;
    const asOfClock = clockUtcOf(laneHealth.readAt);
    const text = LIVE_LAG_WORDS.failed(label, asOfClock, laneHealth.cause);
    return {
      kind: "failed",
      label: LIVE_LAG_WORDS.label,
      lagMinutes: null,
      targetMinutes: LIVE_LAG_WORDS.targetMinutes,
      asOf: laneHealth.readAt,
      asOfClock,
      behind: false,
      statusText: text,
      shortText: text,
      lastForwardedAt: null,
      lastProcessedAt,
      ...newestEventOf(null, lastProcessedAt),
      failure: {
        source: laneHealth.source,
        label,
        cause: laneHealth.cause,
        readAt: laneHealth.readAt,
      },
    };
  }
  const nowMs = now.getTime();
  const receipts = (laneHealth?.kind === "ok" ? laneHealth.value.receipts : [])
    .slice(0, LIVE_LAG_RECEIPT_LIMIT)
    .map((text) => (typeof text === "string" ? parseReceipt(text) : null))
    .filter(
      (r): r is LaneReceipt =>
        r !== null && Date.parse(r.ended) <= nowMs && Date.parse(r.ended) >= nowMs - LIVE_LAG_WINDOW_MS,
    )
    .sort((a, b) => b.ended.localeCompare(a.ended));
  const lastForwardedAt = receipts.reduce<string | null>((last, r) => {
    const when = r.newest_event_time;
    return when !== null && Date.parse(when) <= Date.parse(r.ended) && when > (last ?? "") ? when : last;
  }, null);
  const newest = newestEventOf(lastForwardedAt, lastProcessedAt);
  const top = receipts[0];
  // Match liveAudit (header): check freshness and worst queue wait across recent cycles, plus receive/persist faults.
  const currentCycles = receipts.filter((r) => Date.parse(r.ended) >= nowMs - LIVE_LAG_FRESH_MS);
  const oldestAgeS =
    currentCycles.length > 0 ? Math.max(...currentCycles.map((r) => r.oldest_age_s)) : (top?.oldest_age_s ?? null);
  const behind = oldestAgeS !== null && oldestAgeS >= LIVE_LAG_WORDS.targetMinutes * 60;
  if (top === undefined || (!behind && lastForwardedAt === null)) {
    return {
      kind: "absent",
      label: LIVE_LAG_WORDS.label,
      lagMinutes: null,
      targetMinutes: LIVE_LAG_WORDS.targetMinutes,
      asOf: null,
      asOfClock: null,
      behind: false,
      statusText: LIVE_LAG_WORDS.absent,
      shortText: LIVE_LAG_WORDS.absent,
      lastForwardedAt,
      lastProcessedAt,
      ...newest,
    };
  }
  const lagMinutes = Math.max(0, Math.floor((oldestAgeS ?? top.oldest_age_s) / 60));
  const asOfClock = clockUtcOf(top.ended);
  const hasFault =
    top.receive_fault !== undefined ||
    (top.startup_refused ?? 0) > 0 ||
    (top.faults?.receive ?? 0) > 0 ||
    (top.faults?.persist ?? 0) > 0;
  const noFreshCycle = currentCycles.length === 0;
  const streamStale =
    live?.kind === "ok" && liveStreamNotWatching(live.value, newest.newestEventAt ?? lastProcessedAt, nowMs);
  if (!behind && (laneStalled || hasFault || noFreshCycle || streamStale)) {
    const text = LIVE_LAG_WORDS.stale(asOfClock);
    return {
      kind: "absent",
      label: LIVE_LAG_WORDS.label,
      lagMinutes: null,
      targetMinutes: LIVE_LAG_WORDS.targetMinutes,
      asOf: top.ended,
      asOfClock,
      behind: false,
      statusText: text,
      shortText: text,
      lastForwardedAt,
      lastProcessedAt,
      ...newest,
    };
  }
  return {
    kind: "ok",
    label: LIVE_LAG_WORDS.label,
    lagMinutes,
    targetMinutes: LIVE_LAG_WORDS.targetMinutes,
    asOf: top.ended,
    asOfClock,
    behind,
    statusText: behind ? LIVE_LAG_WORDS.late(lagMinutes, asOfClock) : LIVE_LAG_WORDS.current(asOfClock),
    shortText: behind ? LIVE_LAG_WORDS.lateShort(lagMinutes, asOfClock) : LIVE_LAG_WORDS.current(asOfClock),
    lastForwardedAt,
    lastProcessedAt,
    ...newest,
  };
}

function readValueOf<T>(result: ReadResult<T> | undefined): T | null {
  if (result === undefined || result.kind === "absent") return null;
  return result.kind === "ok" ? result.value : null;
}

function collectFailures(reads: ConsoleReadsInput): ReadFailureSummary[] {
  const all: (ReadResult<unknown> | undefined)[] = [
    reads.board,
    reads.hourly,
    reads.live,
    reads.schedule,
    reads.advisory,
    reads.laneHealth,
    reads.regionalAudit,
    ...(reads.extraReads ?? []),
  ];
  const out: ReadFailureSummary[] = [];
  for (const r of all) {
    if (r?.kind !== "failed") continue;
    out.push({
      source: r.source,
      label: CONSOLE_READ_BY_ID.get(r.source)?.label ?? r.source,
      cause: r.cause,
      sentence: readFailureSentence(r.source, r.cause),
      readAt: r.readAt,
      hasLastKnown: r.lastKnown !== undefined,
    });
  }
  return out;
}

/**
 * Derive shared console facts (open counts, coverage denominator, live-event lag, change-check rows,
 * next-scan time, advisory state, needs-you count, and read failures) from the typed ReadResult<T>
 * values a caller supplies. Omitted optional reads stay `null` rather than fabricating zero or
 * "not_loaded" defaults (for example, `prelude()` supplies `board` and `hourly`; pages that read
 * live, schedule, advisory, lane, or regional state pass those results explicitly or call the shared
 * helpers).
 */
export function buildConsoleFacts(reads: ConsoleReadsInput, now: Date): ConsoleFacts {
  const boardValue = readValueOf(reads.board);
  const hourlyValue = readValueOf(reads.hourly);
  const canonical = canonicalOpenFindings(boardValue, hourlyValue);
  const fullOpenIds = new Set(
    (boardValue?.findings ?? []).filter((f) => OPEN_FINDING_STATES.has(f.state)).map((f) => f.fid),
  );
  const freshRows = canonical.since.filter((f) => !fullOpenIds.has(f.fid));
  const sinceTimes = boardValue === null ? new Map<string, string>() : changeCheckTimes(boardValue, hourlyValue);
  const priorSeverities =
    boardValue === null ? new Map<string, Severity>() : changeCheckPriorSeverities(boardValue, canonical.since);
  const liveSnap = readValueOf(reads.live);
  const needsItems = liveSnap === null ? [] : needsShown(liveSnap);
  const needsYou =
    reads.live === undefined || reads.live.kind === "failed" ? null : { items: needsItems, count: needsItems.length };
  const nextFullScan =
    reads.schedule === undefined
      ? null
      : nextScheduledRun(readValueOf(reads.schedule), boardValue?.run.finished ?? null, now, {
          ...reads.scheduleOptions,
          ...(reads.schedule.kind === "failed" ? { scheduleReadFailed: true } : {}),
        });
  const advisory =
    reads.advisory === undefined
      ? null
      : classifyAdvisoryStatus(readValueOf(reads.advisory), now.getTime(), {
          readFailed: reads.advisory.kind === "failed",
          ...(reads.advisory.kind === "failed" && { cause: reads.advisory.cause }),
          ...(reads.advisoryHeldMs === undefined ? {} : { held: reads.advisoryHeldMs }),
        });
  const laneHealthValue = readValueOf(reads.laneHealth);
  const regionalReceipts =
    reads.regionalAudit === undefined || reads.regionalAudit.kind === "failed"
      ? null
      : (readValueOf(reads.regionalAudit) ?? []);
  const failures = collectFailures(reads);
  const hourlyFailure = failures.find((f) => f.source === "store.hourly") ?? null;
  const coverage = boardValue === null ? null : coverageFactOf(boardValue, reads.completenessReads);
  const liveLag = liveLagFactOf(reads.laneHealth, reads.live, now, reads.laneStalled === true);
  return {
    computedAt: now.toISOString(),
    board: canonical.board,
    boardFailed: reads.board.kind === "failed",
    hourlyFailed: reads.hourly?.kind === "failed",
    hourlyFailure,
    openFindings: canonical.counts?.open ?? 0,
    openBySeverity: canonical.counts?.openBy ?? ZERO_BY_SEVERITY,
    openList: canonical.open,
    scanCounts: canonical.counts,
    coverage,
    liveLag,
    since: {
      rows: canonical.since,
      fresh: freshRows.length,
      critical: freshRows.filter((f) => f.severity === "critical").length,
      times: sinceTimes,
      priorSeverities,
    },
    needsYou,
    nextFullScan,
    advisory,
    laneRestarts: laneHealthValue?.restarts ?? null,
    regionalReceipts,
    readFailures: failures,
  };
}

export {
  type CanonicalNeedEntry,
  changeCheckPriorSeverities,
  changeCheckTimes,
  compareWorstFirst,
  mergeCanonicalNeeds,
  needsShown,
  noticeNeedEntries,
  noticeUrgencyOf,
  OPEN_FINDING_STATES,
  sortNeeds,
  URGENCY_ORDER,
};
