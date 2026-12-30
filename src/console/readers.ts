import type { FoldState } from "../authority/kernel/fold.js";
import type { ContainFacts, ContainReads } from "../defend/contain.js";
import { readTimelineTexts } from "../defend/contain-read.js";
import { parseCallToPlan } from "../lane/latency.js";
import { laneHourOf } from "../lane/obs.js";
import { type LaneReceipt, parseReceipt } from "../lane/receipt.js";
import { scopeInstance, stateKeys } from "../model/manifest.js";
import { RunId } from "../model/primitives.js";
import { type FindingContainEntry, RUN_CONTAIN_MAX_BYTES, RunContain } from "../model/run-contain.js";
import { type CaseNoticeStatus, readCaseNoticeStatus } from "../notify/case-outbox-status.js";
import { changeEnd } from "../obs/change-read.js";
import {
  type AssuranceRead,
  defendDeployingTold,
  defendSetupOf,
  defendSweepState,
  type HealthInput,
  healthOf,
  pagingAlarms,
  type RunHead,
  recentRunOf,
  stepOverruns,
  unansweredOf,
  wantedReads,
  withChangeCheckCodes,
} from "../obs/health.js";
import type { LABEL_DOMAINS } from "../obs/labels.js";
import { decodeTelemetry, type RunTelemetry } from "../obs/telemetry.js";
import { thresholdValue } from "../obs/thresholds.js";
import { DEFEND_DEPLOY_WINDOW_MS } from "../plane/constants.js";
import { type AssuranceRow, assuranceOf, driftRead, type PostureFacts } from "../posture/assurance.js";
import { decodePosture, POSTURE_MAX_BYTES, storedPosture } from "../posture/store.js";
import { uncheckedRow } from "../posture/unchecked.js";
import { ASSURANCE_ROWS, type AssuranceRowId } from "../rules/selfcodes/core.js";
import { selfCodeSpec } from "../rules/selfcodes/index.js";
import { olderReceiptKeys, REFUSED_LIMIT, ReceiptSearchLimit } from "../run/lane-health.js";
import { laneReader } from "../run/lane-store.js";
import { defaultSchedule, LOG_CADENCE } from "../run/schedule.js";
import { listingFailureWords, type RunListing, type StateStore, ulidTimeMs } from "../state/s3.js";
import { readVerdictRecord, VerdictReadError } from "../state/verdict-read.js";
import type { TrustedTime } from "../time/trusted.js";
import { type DefendReport, NO_REPORT, runTickMs, withRunTick } from "./defend-first-due.js";
import { EDGE_SUBNET_CODE, type EdgeInterfaces, edgeInterfacesOf, resolvedSelfCodes } from "./model/own-health.js";
import { HEALTH_DETAIL_RUNS, type LaneHealthRead } from "./pages/health.js";
import { CHECK_HOLD_MS } from "./store.js";
import type { ConsoleHealthRead, EstateChange, HealthDetailRead, HealthWindow, SeverityCounts } from "./types.js";
import type { ContainRead } from "./words/contain.js";
import { readFailures } from "./words/read-failures.js";

// (.1, 3.10): what the deployed console's Health pages and Contain panel read, from the state bucket and nothing else,
// through one short cache, with no write. Every reader says null for what it could not read, so a page draws "not read"
// or "no data", never a zero it did not measure:

/** The cadence the install ships when the console's fold names none (src/install/context.ts SHIPPED_SCAN, LOG_CADENCE). */
const SHIPPED_INTERVALS = Object.freeze({
  full: defaultSchedule().interval_seconds,
  log: LOG_CADENCE.interval_seconds,
});

export const CONSOLE_STATE_TTL_MS = 120_000;
export { CHECK_HOLD_MS };
/** The newest runs whose telemetry one read looks at: hourly log runs share the listing with the full runs. */
export const TELEMETRY_SCAN = 96;

const WINDOW_MS: Readonly<Record<HealthWindow, number>> = {
  "24h": 86_400_000,
  "7d": 7 * 86_400_000,
  "30d": 30 * 86_400_000,
  "90d": 90 * 86_400_000,
  "365d": 365 * 86_400_000,
};
const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

type State = Pick<StateStore, "listRunsPartial" | "getBytes" | "getManifest" | "getFindings" | "scope"> &
  Partial<
    Pick<
      StateStore,
      "listKeys" | "instance_id" | "headLastModified" | "prefix" | "withProfile" | "getLedgerHead" | "getBytesWithEtag"
    >
  >;

interface TelemetryRead {
  readonly full: readonly RunTelemetry[];
  readonly newest: { readonly log: RunTelemetry | null; readonly orders: RunTelemetry | null };
  /** The newest hourly run's manifest, read beside its telemetry: what keeps a stopped hourly lane late. */
  readonly logHead: RunHead | null;
  /** When the newest change check that read (obs/change-read.ts) finished; null when none in the scan did. */
  readonly logReadAt: string | null;
  readonly logReadStarted: string | null;
  readonly logSteps: LogSteps;
  /** Epoch ms back to which every listed run was looked at and read; 0 when the whole listing was. */
  readonly coveredFromMs: number;
  /** (block 11): the run records of the newest finished runs looked at; null when a read failed. */
  readonly records: RunRecordsRead | null;
  /** The newest listed run that wrote its manifest; null when none has. */
  readonly sealed: string | null;
  readonly verdictFailure: Error | null;
}

/**
 * A short cache read again inside its window once `current` answers false for the held value (a throw keeps it). One
 * check answers every caller for `holdMs`, so a page load's readers share one check, one read and one value.
 */
export function checkedCache<T>(
  read: () => Promise<T>,
  current: (held: T) => Promise<boolean>,
  nowMs: () => number,
  ttlMs = CONSOLE_STATE_TTL_MS,
  holdMs = CHECK_HOLD_MS,
): () => Promise<T> {
  let kept: {
    readonly at: number;
    checked: number;
    checking: { readonly from: number; readonly still: Promise<boolean> } | null;
    readonly value: Promise<T>;
  } | null = null;
  const load = (now: number): Promise<T> => {
    const value = read();
    const entry = { at: now, checked: now, checking: null, value };
    kept = entry;
    value.catch(() => {
      if (kept === entry) kept = null;
    });
    return value;
  };
  return async () => {
    const now = nowMs();
    const held = kept;
    if (held === null || now < held.at || now - held.at >= ttlMs) return await load(now);
    if (now >= held.checked && now - held.checked < holdMs) return await held.value;
    let checking = held.checking;
    if (checking === null) {
      const once = { from: now, still: held.value.then(current).catch(() => true) };
      held.checking = once;
      void once.still.then(() => {
        if (held.checking === once) held.checking = null;
      });
      checking = once;
    }
    if (await checking.still) {
      held.checked = Math.max(held.checked, checking.from);
      return await held.value;
    }
    if (kept !== held && kept !== null) return await kept.value;
    return await load(now);
  };
}

/** One value read once per `ttlMs`; only bounded receipt searches retain failures for a short retry interval. */
export function shortCache<T>(
  read: () => Promise<T>,
  nowMs: () => number,
  ttlMs = CONSOLE_STATE_TTL_MS,
  cacheFailure = false,
): () => Promise<T> {
  let kept: { readonly at: number; readonly value: Promise<T> } | null = null;
  return () => {
    const now = nowMs();
    if (kept !== null && now >= kept.at && now - kept.at < ttlMs) return kept.value;
    const value = read();
    const entry = { at: now, value };
    kept = entry;
    value.catch(() => {
      if (!cacheFailure && kept === entry) kept = null;
    });
    return value;
  };
}

// The hourly runs keep their records under their own profile prefix, never in the full listing. The log board's
// history names the newest of them whatever its age, so a lane that stopped stays late on Health instead of reading as
// one that never ran; `head` is that run's manifest, `telemetry` the newest of the last few that left one. A change
// check a tick started (trigger `tick`) is not the hourly check: Health's cadence row judges the hourly alone, so a
// dead LookupEvents check pages however many change checks finish. One triggered run a tick mark at most, so a scan of
// LOG_TELEMETRY_SCAN that finds only triggered runs spans more than the row's 90 minutes: the hourly is older than the
// oldest of them, and that start bounds it.
const LOG_TELEMETRY_SCAN = 24;
const NO_LOG = { telemetry: null, head: null, readAt: null, readStarted: null, steps: {} } as const;
const READ_STATES: ReadonlySet<string> = new Set(["COMPLETE", "PARTIAL"]);

type LogSteps = Pick<NonNullable<ConsoleHealthRead["change_read"]>, "overran" | "missed">;

/** A run's marks: its board's degraded_by, and REDACTION_FAILURE for a DEGRADED board a refused digest left. */
export function boardMarks(board: {
  run: { state?: string; layout?: string; degraded_by?: readonly string[] };
}): string[] {
  const marks = board.run.degraded_by ?? [];
  const refused = board.run.state === "DEGRADED" && board.run.layout === "failed";
  return refused ? [...new Set([...marks, "REDACTION_FAILURE"])] : [...marks];
}

/** The newest hourly check that did not read, when it started after the newest read did. */
function missedSince(
  missed: LogSteps["missed"],
  read: { at: string | null; started?: string },
): missed is NonNullable<LogSteps["missed"]> {
  if (missed === undefined) return false;
  return read.at === null || !(Date.parse(missed.started) <= Date.parse(read.started ?? read.at));
}

/** The newest read of changes, of either kind: a full scan reads every region's events as the hourly check does. */
function newestRead(
  t: Pick<TelemetryRead, "logReadAt" | "logReadStarted">,
  full: { at: string; started: string } | null,
): { at: string | null; by?: "full" | "change"; started?: string } {
  const change = Date.parse(t.logReadAt ?? "");
  if (full !== null && !(Date.parse(full.at) <= change)) return { at: full.at, by: "full", started: full.started };
  if (t.logReadAt === null) return { at: null };
  return { at: t.logReadAt, by: "change", ...(t.logReadStarted === null ? {} : { started: t.logReadStarted }) };
}

/**
 * The newest scheduled change check: its telemetry and its manifest's head, and when the newest one that read finished
 * (`readAt`, null when none in the scan did; obs/change-read.ts says which do): a change check that fails every hour is
 * no read, as a full scan that fails is none.
 */
async function newestLog(
  state: State,
  nowMs: number,
): Promise<{
  telemetry: RunTelemetry | null;
  head: RunHead | null;
  readAt: string | null;
  readStarted: string | null;
  steps: LogSteps;
}> {
  if (state.withProfile === undefined) return NO_LOG;
  const log = state.withProfile("log");
  const runs = (await log.getDashboardHistory())?.runs ?? [];
  const scan = runs.slice(-LOG_TELEMETRY_SCAN).reverse();
  if (scan.length === 0) return NO_LOG;
  const headFor = async (runId: string, finishedAt?: string): Promise<RunHead | null> => {
    const m = await log.getManifest(RunId.parse(runId)).catch(() => null);
    return m === null
      ? null
      : { run_id: runId, state: m.state, finished_at: finishedAt ?? m.finished, ingested_at: null };
  };
  let head: RunHead | null = null;
  let newest: RunTelemetry | null = null;
  let missed: LogSteps["missed"];
  const marksOf = async (runId: string, ended: string, t: RunTelemetry): Promise<readonly string[] | null> => {
    if (READ_STATES.has(ended) && !t.steps.some((s) => s.outcome === "breached")) return [];
    const board = await log.getDashboardRunInput(RunId.parse(runId)).catch(() => null);
    return board?.run.run_id === runId ? boardMarks(board) : null;
  };
  const withMissed = (steps: LogSteps): LogSteps => (missed === undefined ? steps : { ...steps, missed });
  for (const r of scan) {
    const bytes = await log.getBytes(stateKeys.telemetry(log.scope, RunId.parse(r.run_id)));
    const decoded = bytes === null ? null : decodeTelemetry(bytes);
    const record = decoded?.ok === true && decoded.record.run_id === r.run_id ? decoded.record : null;
    if (record !== null && (record.profile !== "log" || record.trigger === "tick")) continue;
    // A run whose record is gone may be the hourly: it is judged as one, as before.
    head ??= await headFor(r.run_id);
    if (record === null) {
      // A run whose record was not written, that ended complete or partial, is a read only when its start marker says
      // the schedule or a person started it: a tick's check never stands in for the hourly.
      if (head?.run_id === r.run_id && READ_STATES.has(head.state)) {
        const start = await log.getRunStart(RunId.parse(r.run_id)).catch(() => null);
        if (start !== null && start.trigger !== "tick")
          return { telemetry: newest, head, readAt: head.finished_at, readStarted: null, steps: withMissed({}) };
      }
      if (head?.run_id === r.run_id)
        missed = { started: new Date(ulidTimeMs(r.run_id)).toISOString(), state: head.state, cut: [], marks: [] };
      continue;
    }
    newest ??= record;
    // The head's own state is its manifest's; an older run's is its history row's.
    const ended = head?.run_id === r.run_id ? head.state : r.state;
    const end = changeEnd(ended, await marksOf(r.run_id, ended, record), record);
    if (end.read) {
      const finished =
        head?.run_id === r.run_id
          ? Math.max(Date.parse(record.sealed_at), Date.parse(head.finished_at))
          : Date.parse(record.sealed_at);
      const overran =
        end.overran.length === 0 ? undefined : { started: record.started, limited: end.limited, steps: end.overran };
      return {
        telemetry: newest,
        head,
        readAt: Number.isFinite(finished) ? new Date(finished).toISOString() : null,
        readStarted: record.started,
        steps: withMissed(overran === undefined ? {} : { overran }),
      };
    }
    if (head?.run_id === r.run_id)
      missed = {
        started: record.started,
        state: ended,
        ...(end.failed === undefined ? {} : { failed: end.failed }),
        cut: end.cut,
        marks: end.marks,
      };
  }
  const steps = withMissed({});
  if (newest !== null) return { telemetry: newest, head, readAt: null, readStarted: null, steps };
  if (head !== null) return { telemetry: null, head, readAt: null, readStarted: null, steps };
  const oldest = scan.at(-1) as (typeof scan)[number];
  // Only change checks a tick started, fewer than the scan holds, the oldest inside the change checks' late mark: the
  // hourly is not due yet. Past that mark it is late, counted from that oldest start.
  if (scan.length < LOG_TELEMETRY_SCAN && nowMs - ulidTimeMs(oldest.run_id) < thresholdValue("cadence.log.late") * 1000)
    return NO_LOG;
  return {
    telemetry: null,
    head: await headFor(oldest.run_id, new Date(ulidTimeMs(oldest.run_id)).toISOString()),
    readAt: null,
    readStarted: null,
    steps: {},
  };
}

async function readTelemetry(state: State, now: () => number): Promise<TelemetryRead> {
  const unreadHead = new Error(readFailures.ledgerHead("incomplete"));
  const [listing, ledgerHead] = await Promise.all([
    state.listRunsPartial().catch(() => null),
    state.getLedgerHead?.().catch(() => unreadHead),
  ]);
  const head =
    !(ledgerHead instanceof Error) &&
    ledgerHead?.profile === "full" &&
    ledgerHead.instance_id === scopeInstance(state.scope)
      ? ledgerHead
      : null;
  const listed = (listing?.runs ?? []).filter((r) => r.manifest || r.run_id === head?.run_id);
  const runs =
    head === null || listed.some((r) => r.run_id === head.run_id)
      ? listed
      : [...listed, { run_id: head.run_id, manifest: false, post: false, started: false } satisfies RunListing].sort(
          (a, b) => b.run_id.localeCompare(a.run_id),
        );
  const full: RunTelemetry[] = [];
  const newest: { log: RunTelemetry | null; orders: RunTelemetry | null } = { log: null, orders: null };
  // The window the counts can speak for ends at the oldest run looked at, and at the newest finished run whose record
  // could not be read: that run may have been a full one, so a window reaching it would undercount.
  let looked = 0;
  let gapMs = 0;
  let idx = 0;
  const withTelemetry = new Set<string>();
  let verdictFailure: Error | null = listing?.failure
    ? new Error(listingFailureWords(listing.failure))
    : ledgerHead != null && head === null
      ? unreadHead
      : null;
  const decodeRun = async (runId: RunId) => {
    const expected = head?.run_id === runId ? { sha256: head.obs?.telemetry_sha256, profile: head.profile } : undefined;
    const read = await readVerdictRecord(state, runId, expected);
    if (read.kind === "read") withTelemetry.add(runId);
    return read;
  };
  const note = (t: RunTelemetry) => {
    if (t.profile === "orders" && newest.orders === null) newest.orders = t;
  };
  const scan = runs.slice(0, TELEMETRY_SCAN);
  for (; idx < scan.length; idx++) {
    const r = scan[idx] as (typeof scan)[number];
    if (full.length >= HEALTH_DETAIL_RUNS) break;
    looked++;
    const read = await decodeRun(r.run_id);
    if (read.kind === "read") {
      if (read.record.profile === "full") full.push(read.record);
      else note(read.record);
    } else if (r.manifest || head?.run_id === r.run_id) {
      if (gapMs === 0) gapMs = ulidTimeMs(r.run_id);
      if (full.length === 0 && verdictFailure === null) {
        const run = head?.run_id === r.run_id ? head : await state.getManifest(r.run_id).catch(() => null);
        if (run === null || run.run_id !== r.run_id || run.instance_id !== scopeInstance(state.scope)) {
          verdictFailure = new Error(readFailures.scanManifest("incomplete"));
        } else if (run.profile === "full" && run.state !== "FAILED") {
          verdictFailure = new VerdictReadError(read.kind, r.run_id, run.finished, new Date(now()).toISOString());
        }
      }
    }
  }
  if (listing === null || listing.failure?.page === 1)
    throw verdictFailure ?? new Error(readFailures.scanListing("incomplete"));
  // The rest of the scan looks only for the newest orders run: it moves no window.
  for (const r of scan.slice(idx)) {
    if (newest.orders !== null) break;
    const read = await decodeRun(r.run_id);
    if (read.kind === "read") note(read.record);
  }
  const hourly = await newestLog(state, now()).catch(() => NO_LOG);
  newest.log = hourly.telemetry;
  const oldest = runs[looked - 1];
  const edge = looked === runs.length || oldest === undefined ? 0 : ulidTimeMs(oldest.run_id);
  const records = await readRunRecords(
    state,
    scan.slice(0, looked).filter((r) => r.manifest),
    withTelemetry,
  ).catch(() => null);
  return {
    full,
    newest,
    logHead: hourly.head,
    logReadAt: hourly.readAt,
    logReadStarted: hourly.readStarted,
    logSteps: hourly.steps,
    coveredFromMs: listing.failure ? now() : Math.max(edge, gapMs),
    records,
    sealed: sealedOf(listed),
    verdictFailure,
  };
}

const sealedOf = (runs: readonly { readonly run_id: string; readonly manifest: boolean }[]): string | null =>
  runs.find((r) => r.manifest)?.run_id ?? null;

/** What the assurance reader answers for an object that is there but stale or not exactly the shape. */
export const POSTURE_UNREADABLE = "unreadable" as const;

export interface ConsoleReaders {
  readonly caseNotices: () => Promise<CaseNoticeStatus | "unread">;
  readonly health: () => Promise<ConsoleHealthRead | null>;
  readonly estateChange: (window: HealthWindow) => Promise<EstateChange | null>;
  readonly healthDetail: () => Promise<HealthDetailRead | null>;
  readonly defend: ContainReads;
  /** the stored contain timeline records, null when they could not all be read. */
  readonly containTimelines: () => Promise<ContainRead | null>;
  /** the lane's receipts and call-to-plan records of the last hour; null when the listing did not complete. */
  readonly laneHealth: () => Promise<LaneHealthRead | null>;
  readonly laneReceipts: () => Promise<LaneHealthRead | null>;
  readonly laneLastCycle: () => Promise<LaneReceipt | null>;
  /**
   * the PostureFacts the run's persist step wrote. null: there is no object yet. POSTURE_UNREADABLE: one is there and
   * is stale or not exactly the shape. A throw: the bucket could not be read. The page tells the three apart.
   */
  readonly assurance: () => Promise<PostureFacts | null | typeof POSTURE_UNREADABLE>;
}

/** Policy changes the fold applied from `fromMs` on, counted from its decisions; null when the fold cannot speak. */
export function signedChangesSince(state: FoldState, fromMs: number): number | null {
  if (state.status !== "folded" || state.degraded !== null) return null;
  return state.decisions.filter(
    (d) => d.kind === "policy.change" && d.status === "applied" && (d.effective_at ?? d.lm) >= fromMs,
  ).length;
}

const HOUR_MS = 3_600_000;
/** The newest records of each lane directory one read takes: a cycle is a long poll, so an hour holds a few hundred. */
const LANE_RECEIPTS_MAX = 720;
const LANE_LATENCY_MAX = 300;

const hourDir = (prefix: string, kind: "receipts" | "latency", ms: number): string => {
  const d = new Date(ms).toISOString();
  return `${prefix}/lane/${kind}/${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/`;
};

async function inBatches<T, R>(items: readonly T[], size: number, fn: (x: T) => Promise<R>): Promise<R[]> {
  const out: R[] = [];
  for (let i = 0; i < items.length; i += size) out.push(...(await Promise.all(items.slice(i, i + size).map(fn))));
  return out;
}

async function laneKeys(state: State, now: number, kind: "receipts" | "latency") {
  if (state.listKeys === undefined || state.prefix === undefined) return null;
  const keys: string[] = [];
  const warnings: string[] = [];
  for (const at of [now - HOUR_MS, now]) {
    const listed = await state.listKeys(hourDir(state.prefix, kind, at), { maxPages: 5, keepPartial: true });
    if (!listed.complete) {
      const pages = listed.failure
        ? listed.failure.page - (listed.failure.reason === "missing continuation" ? 0 : 1)
        : 5;
      warnings.push(
        `Read ${pages} ${pages === 1 ? "page" : "pages"} of ${kind} for ${new Date(at).toISOString().slice(0, 13)}:00 UTC. Newer records in that hour may be missing.${listed.failure ? ` ${listingFailureWords(listed.failure)}` : ""}`,
      );
    }
    keys.push(...listed.keys.filter((k) => k.endsWith(".json")));
  }
  return { keys: [...new Set(keys)].sort().reverse(), warnings };
}

async function laneText(state: State, key: string): Promise<string | null> {
  const bytes = await state.getBytes(key);
  return bytes === null ? null : Buffer.from(bytes).toString("utf8");
}

/** Keep receipt bodies until they leave the bounded listing. Each cycle's receipt is write-once. */
function laneReceiptReader(state: State, clock: () => number, ttl: number) {
  const bodies = new Map<string, string>();
  return shortCache(
    async (): Promise<LaneHealthRead | null> => {
      const now = clock();
      const keys = await laneKeys(state, now, "receipts");
      if (keys === null) return null;
      const newest = new Set(keys.keys.slice(0, LANE_RECEIPTS_MAX));
      for (const key of bodies.keys()) {
        if (!newest.has(key)) bodies.delete(key);
      }
      const warnings = [...keys.warnings];
      const receipts: (string | null)[] = [];
      const ordered = [...newest];
      const read = async (key: string) => {
        const held = bodies.get(key);
        if (held !== undefined) return held;
        const text = await laneText(state, key).catch(() => null);
        if (text !== null) bodies.set(key, text);
        return text;
      };
      try {
        // Probe first. Only read the rest of the two-hour metrics window
        // when the current format is usable.
        receipts.push(...(await inBatches(ordered.slice(0, REFUSED_LIMIT), 16, read)));
        if (receipts.some((text) => text !== null && parseReceipt(text) !== null)) {
          receipts.push(...(await inBatches(ordered.slice(REFUSED_LIMIT), 16, read)));
          if (keys.keys.length > ordered.length) throw new ReceiptSearchLimit();
        } else if (!warnings.length && state.prefix !== undefined && state.listKeys && !receipts.includes(null)) {
          if (receipts.length >= REFUSED_LIMIT) throw new ReceiptSearchLimit();
          const lane = laneReader({
            prefix: state.prefix,
            listKeys: state.listKeys.bind(state),
            getBytes: state.getBytes.bind(state),
          });
          for await (const key of olderReceiptKeys(lane, now)) {
            const text = Buffer.from(await lane.get(key)).toString("utf8");
            receipts.push(text);
            if (parseReceipt(text)) break;
            if (receipts.length >= REFUSED_LIMIT) throw new ReceiptSearchLimit();
          }
        }
      } catch (error) {
        if (!(error instanceof ReceiptSearchLimit)) throw error;
        warnings.push("The receipt search reached its limit. Check the reader version and recent cycles in Install.");
      }
      if (receipts.some((r) => r === null))
        warnings.push(
          "Some reader cycle receipts could not be read. The cycle history is incomplete. Review the reader in Health.",
        );
      return {
        ...(warnings.length && { warnings, receiptsIncomplete: true }),
        now_ms: now,
        receipts: receipts.filter((r): r is string => r !== null),
        latency: [],
      };
    },
    clock,
    ttl,
    true,
  );
}

async function readLane(
  state: State,
  cycles: Promise<LaneHealthRead | null>,
  now: number,
): Promise<LaneHealthRead | null> {
  const [read, latencyKeys] = await Promise.all([cycles, laneKeys(state, now, "latency")]);
  if (read === null || latencyKeys === null) return null;
  const rows = await inBatches(latencyKeys.keys.slice(0, LANE_LATENCY_MAX), 16, async (key) => {
    const text = await laneText(state, key).catch(() => null);
    const record = text === null ? null : parseCallToPlan(text);
    if (text === null || record === null) return null;
    const requestWritten = await state.headLastModified?.(record.request_key).catch(() => null);
    return { text, request_written_ms: requestWritten ?? null };
  });
  const warnings = [...latencyKeys.warnings];
  if (rows.some((row) => row === null))
    warnings.push(
      "Some call-to-plan records could not be read. The timing read returned no usable record. Check reader latency in Health.",
    );
  return {
    ...read,
    ...(warnings.length && { latencyIncomplete: true, warnings: [...(read.warnings ?? []), ...warnings] }),
    now_ms: now,
    latency: rows.filter((row) => row !== null),
  };
}

const localTime = (ms: number): TrustedTime => ({
  local_ms: ms,
  aws_ms: null,
  skew_ms: null,
  now: { early: Math.floor(ms / 1000) * 1000, late: Math.ceil(ms / 1000) * 1000 },
  skewed: false,
  slow_readings: 0,
});

// The assurance rows a run reads only while Defend is on (src/run/posture-live.ts).
const DEFEND_ROWS: ReadonlySet<AssuranceRowId> = new Set<AssuranceRowId>(["containment_hold", "defend_code"]);

/**
 * Whether Defend is on, from its deployment readback alone: active is on, absent is off, and any other state, or no
 * readback, is not read (null), so Defend's checks stay listed as unread instead of dropping out as if it were off.
 */
export function defendOnOf(read: { readonly kind: string } | null | undefined): boolean | null {
  return read?.kind === "active" ? true : read?.kind === "absent" ? false : null;
}

/**
 * Drift over the panel's rows that apply to this install. A row that was not read is not a row that did not depart, so
 * one unread row that applies leaves drift unread (null). Defend's two rows are read only while Defend is on: with
 * Defend off they do not apply and cannot depart; with Defend's state not read (null) they apply. The panel draws no
 * Watchdog or network sensor row where there is no signed setting to compare.
 */
export function applicableDrift(rows: readonly AssuranceRow[], defendOn: boolean | null): AssuranceRead | null {
  const off = (id: AssuranceRowId) => defendOn === false && DEFEND_ROWS.has(id);
  // Only an explicitly absent baseline is exempt. Failed reads still leave drift unknown.
  const unchecked = new Set(rows.filter(uncheckedRow).map((r) => r.id));
  const judged = rows.filter((r) => !off(r.id) && !unchecked.has(r.id));
  if (judged.some((r) => r.unread === true)) return null;
  const read = driftRead(judged).rows;
  const have = new Set(read.map((r) => r.id));
  const moot = ASSURANCE_ROWS.filter(
    (id) => !have.has(id) && (id === "witness" || id === "flow_logs" || off(id) || unchecked.has(id)),
  );
  return { rows: [...read, ...moot.map((id) => ({ id, drift: false }))] };
}

/** The rows applicableDrift judges that were not read. */
export function applicableUnread(rows: readonly AssuranceRow[], defendOn: boolean | null): AssuranceRowId[] {
  const applies = (r: AssuranceRow) => !(defendOn === false && DEFEND_ROWS.has(r.id));
  return rows.filter((r) => r.unread === true && applies(r) && !uncheckedRow(r)).map((r) => r.id);
}

/** The rows that apply but have no recorded baseline. */
export function applicableUnchecked(rows: readonly AssuranceRow[], defendOn: boolean | null): AssuranceRowId[] {
  return rows.filter((r) => uncheckedRow(r) && !(defendOn === false && DEFEND_ROWS.has(r.id))).map((r) => r.id);
}

/** The console's own fold as the rail reads it: its licence, and whether the first signature is recorded. */
export interface OwnFold {
  readonly license: {
    readonly state: (typeof LABEL_DOMAINS.license_state)[number];
    readonly days_left: number | null;
  } | null;
  readonly genesis: boolean;
}

/**
 * The newest scans' telemetry with the licence and the first signature as the console's own fold reads them now: a
 * full scan that sealed before the first signature folded no licence and no genesis, and stays the newest for a day.
 */
export function withOwnFold(t: RunTelemetry, fold: OwnFold | null): RunTelemetry {
  if (fold === null) return t;
  const settled = settledBy(fold);
  return {
    ...t,
    self_codes: t.self_codes.filter((c) => !settled.has(c.code)),
    ...(fold.license === null ? {} : { license: { ...t.license, ...fold.license } }),
  };
}

/** The self codes the console's own fold answers as gone. */
export function settledBy(fold: OwnFold | null): ReadonlySet<string> {
  const out = new Set<string>();
  if (fold === null) return out;
  if (fold.genesis) out.add("AUTHORITY_AWAITING_GENESIS");
  const state = fold.license?.state;
  if (state === "valid" || state === "expiring") out.add("LICENSE_INVALID");
  if (state === "valid") out.add("LICENSE_EXPIRING");
  return out;
}

// A self code below high that takes away detection or integrity is a row to look at unless it is only informational.
const lookBand = (band: string): boolean => band === "medium" || band === "low";

export function consoleReaders(o: {
  readonly state: State;
  /** Whether Defend's deployment was verified (true), absent (false), or not read (null or a throw). */
  readonly defendOn: () => Promise<boolean | null>;
  /** Whether Defend was chosen at setup and its set-up step has not been run (the fold's readback path). Absent: not read. */
  readonly defendChosen?: () => Promise<boolean>;
  /** When Defend's first self-check is due while it is not yet (defend-first-due.ts); null otherwise. Absent: not read. */
  readonly defendFirstDue?: () => Promise<number | null>;
  /** Defend's report by the one rule (defend-first-due.ts), read in place of `defendFirstDue` when given. */
  readonly defendReport?: () => Promise<DefendReport>;
  readonly dashboard: () => Promise<{
    readonly run: {
      readonly run_id: string;
      readonly degraded_by?: readonly string[];
      readonly state?: string;
      readonly layout?: string;
    };
  } | null>;
  readonly nowMs: () => number;
  readonly ttlMs?: number;
  /** The scan intervals (seconds) the console's fold signs, for the cadence checks; a throw is "not read". */
  readonly intervals?: () => Promise<{ readonly full: number; readonly log: number | null }>;
  /** Whether the signed ledger binds a Witness; false: none is expected, so there is none to read (the launch release ships none). */
  readonly witnessBound?: () => Promise<boolean>;
  /** AWS time now (an STS answer's Date header); null or a throw leaves every time-bound check unknown. */
  readonly awsTime?: () => Promise<TrustedTime | null>;
  /** Signed policy changes applied from this instant on, counted from the console's own fold; null: not read. */
  readonly signedChanges?: (fromMs: number) => Promise<number | null>;
  /**
   * The console's own fold, as the rail reads it: its licence and whether the first signature is recorded. Null or a
   * throw: not read, and the scans' telemetry stands.
   */
  readonly ownFold?: () => Promise<OwnFold | null>;
}): ConsoleReaders {
  const state = o.state;
  const laneReceipts = laneReceiptReader(state, o.nowMs, Math.min(o.ttlMs ?? 30_000, 30_000));
  const boardRun = async (): Promise<string | null | undefined> => {
    try {
      return (await o.dashboard())?.run.run_id ?? null;
    } catch {
      return undefined;
    }
  };
  // A run writes its telemetry before its manifest and board: a held read is read again once a newer run is sealed
  // (no full scan held) or on the board (one held), so the verdict is the run's the page beside it shows.
  const telemetry = checkedCache(
    async () => {
      const board = await boardRun();
      return { ...(await readTelemetry(state, o.nowMs)), board };
    },
    async (held) => {
      if (held.verdictFailure) return false;
      if (held.full.length === 0) {
        const listed = await state.listRunsPartial();
        if (listed.failure) throw new Error(listingFailureWords(listed.failure));
        return sealedOf(listed.runs) === held.sealed;
      }
      const board = await boardRun();
      return board === undefined || board === held.board;
    },
    o.nowMs,
    o.ttlMs,
  );
  const posture = shortCache(storedPosture(state, state.scope, o.nowMs), o.nowMs, o.ttlMs);
  const postureForPage = shortCache(
    async (): Promise<PostureFacts | null | typeof POSTURE_UNREADABLE> => {
      const bytes = await state.getBytes(stateKeys.posture(state.scope), POSTURE_MAX_BYTES);
      return bytes === null ? null : (decodePosture(bytes, o.nowMs()) ?? POSTURE_UNREADABLE);
    },
    o.nowMs,
    o.ttlMs,
  );
  const signedChanges = async (fromMs: number): Promise<number | null> => {
    if (o.signedChanges === undefined) return null;
    try {
      return await o.signedChanges(fromMs);
    } catch {
      return null;
    }
  };
  // The newest run of a profile as the ledger head the checks read: its manifest's state and finish. A manifest that
  // cannot be read is no head ("not read"), never a healthy one.
  const headOf = async (rec: RunTelemetry | null): Promise<RunHead | null> => {
    if (rec === null) return null;
    // An hourly run's manifest is under its own profile prefix, beside its telemetry.
    const scoped = rec.profile === "log" && state.withProfile !== undefined ? state.withProfile("log") : state;
    const m = await scoped.getManifest(RunId.parse(rec.run_id)).catch(() => null);
    return m === null ? null : { run_id: rec.run_id, state: m.state, finished_at: m.finished, ingested_at: null };
  };
  // The self codes the newest change check's board resolved after the full scan sealed; none when it cannot be read.
  const resolvedSince = async (full: RunTelemetry, log: RunTelemetry | null): Promise<ReadonlySet<string>> => {
    if (log === null || state.withProfile === undefined) return new Set();
    try {
      const board = await state.withProfile("log").getFindings(RunId.parse(log.run_id));
      return resolvedSelfCodes(board?.findings ?? [], full.sealed_at);
    } catch {
      return new Set();
    }
  };
  // The full scan's self codes as the newest change check answered them, and every code that check holds open itself
  // when it started after the full scan sealed: a code only a change check raised is Install's too.
  const answeredOf = async (full: RunTelemetry, log: RunTelemetry | null): Promise<RunTelemetry> =>
    withOwnFold(await scansAnswer(full, log), await foldRead());
  const foldRead = async (): Promise<OwnFold | null> => {
    if (o.ownFold === undefined) return null;
    try {
      return await o.ownFold();
    } catch {
      return null;
    }
  };
  const scansAnswer = async (full: RunTelemetry, log: RunTelemetry | null): Promise<RunTelemetry> => {
    const merged = withChangeCheckCodes(full, log, await resolvedSince(full, log));
    if (log === null || log.profile !== "log" || !(Date.parse(log.started) > Date.parse(full.sealed_at))) return merged;
    const held = new Set(merged.self_codes.map((c) => c.code));
    const raised: RunTelemetry["self_codes"] = [];
    for (const c of log.self_codes) {
      if (held.has(c.code)) continue;
      held.add(c.code);
      raised.push(c);
    }
    return raised.length === 0 ? merged : { ...merged, self_codes: [...merged.self_codes, ...raised] };
  };
  // The interfaces beside the load balancer, from the newest record holding them: the later change check's, then the full scan's.
  const edgeRead = new Map<string, EdgeInterfaces | null>();
  const edgeOf = async (profile: "full" | "log", id: string): Promise<EdgeInterfaces | null> => {
    const key = `${profile}/${id}`;
    const kept = edgeRead.get(key);
    if (kept !== undefined) return kept;
    const store = profile === "log" ? state.withProfile?.("log") : state;
    if (store === undefined) return null;
    const record = await Promise.resolve()
      .then(() => store.getFindings(RunId.parse(id)))
      .catch(() => undefined);
    if (record === undefined || record === null) return null;
    const named = edgeInterfacesOf(record.findings);
    if (edgeRead.size >= 8) edgeRead.clear();
    edgeRead.set(key, named);
    return named;
  };
  const edgeInterfaces = async (full: RunTelemetry, log: RunTelemetry | null): Promise<EdgeInterfaces | null> => {
    const newer = log !== null && log.profile === "log" && Date.parse(log.started) > Date.parse(full.sealed_at);
    return (newer && log !== null ? await edgeOf("log", log.run_id) : null) ?? (await edgeOf("full", full.run_id));
  };
  // Read on every page, as the Defend page reads it.
  const report = async (t: TelemetryRead): Promise<DefendReport> => {
    const read =
      o.defendReport !== undefined
        ? await o.defendReport().catch(() => NO_REPORT)
        : { ...NO_REPORT, due: o.defendFirstDue === undefined ? null : await o.defendFirstDue().catch(() => null) };
    return withRunTick(read, runTickMs(t.full[0]));
  };
  let held: {
    readonly at: number;
    readonly t: TelemetryRead;
    readonly due: number | null;
    readonly reported: number | null;
    readonly on: number | null;
    readonly value: Promise<Omit<ConsoleHealthRead, "defend_on"> | null>;
  } | null = null;
  const verdicts = async (): Promise<Omit<ConsoleHealthRead, "defend_on"> | null> => {
    const t = await telemetry();
    if (t.verdictFailure !== null) throw t.verdictFailure;
    const { due, reported_at: reported, on } = await report(t);
    const now = o.nowMs();
    const ttl = o.ttlMs ?? CONSOLE_STATE_TTL_MS;
    const kept = held;
    if (
      kept !== null &&
      kept.t === t &&
      kept.due === due &&
      kept.reported === reported &&
      kept.on === on &&
      now >= kept.at &&
      now - kept.at < ttl
    )
      return await kept.value;
    const value = verdictOf(t, due, reported, on);
    const entry = { at: now, t, due, reported, on, value };
    held = entry;
    value.catch(() => {
      if (held === entry) held = null;
    });
    return await value;
  };
  const verdictOf = async (
    t: TelemetryRead,
    due: number | null,
    reported: number | null,
    on: number | null,
  ): Promise<Omit<ConsoleHealthRead, "defend_on"> | null> => {
    const newest = t.full[0];
    if (newest === undefined) return null;
    const input = await healthInput(t, newest, due, reported, on);
    const { ok, wanted } = wantedReads(newest.collect.status);
    const u = newest.collect.unwatched;
    const answered = await answeredOf(newest, t.newest.log);
    const unread = answered.integrity.defend_unread;
    const full = healthOf(input, "full") as ConsoleHealthRead["full"];
    const setup = defendSetupOf(input.defend_fold, input.defend_first_due);
    const facts = await posture().catch(() => null);
    const fold = input.defend_fold ?? null;
    const panel = facts === null ? [] : assuranceOf(facts);
    const defendOn = fold === null ? null : fold === "on";
    const unreadRows = applicableUnread(panel, defendOn);
    const uncheckedRows = applicableUnchecked(panel, defendOn);
    // The deployment's absence is defend.sweep's one row while young and past the window, never a self code's too.
    const held = defendDeployingTold(input);
    const sweep = defendSweepState(input);
    const own = held ? answered.self_codes.filter((c) => c.code !== "DEFEND_DEPLOYING") : answered.self_codes;
    const log = t.newest.log;
    const stallScan =
      log &&
      Date.parse(log.started) > Date.parse(newest.sealed_at) &&
      log.self_codes.some((c) => c.code === "LANE_STALLED")
        ? log
        : newest;
    const edge = answered.self_codes.some((c) => c.code === EDGE_SUBNET_CODE)
      ? await edgeInterfaces(newest, t.newest.log)
      : null;
    const paging = pagingAlarms(
      input.telemetry.full,
      input.telemetry.log,
      Math.max(1, input.recent_full.length),
      input.intervals_s,
      setup,
      input.defend_reported_at ?? null,
    );
    return {
      full,
      integrity: healthOf(input, "integrity") as ConsoleHealthRead["integrity"],
      reads: wanted > 0 && ok <= wanted ? { ok, wanted, unwatched: u.accounts + u.regions + u.clusters } : null,
      self_codes: own.flatMap((c) =>
        c.band === "critical" || c.band === "high" ? [{ code: c.code, band: c.band }] : [],
      ),
      ...(own.some((c) => c.code === "LANE_STALLED") ? { laneStalledAt: stallScan.sealed_at } : {}),
      settled: [...settledBy(await foldRead()), ...(held ? ["DEFEND_DEPLOYING"] : [])],
      look_codes: own.flatMap((c) => (lookBand(c.band) && selfCodeSpec(c.code).degrades ? [{ code: c.code }] : [])),
      ...(edge === null ? {} : { edge_interfaces: edge }),
      overruns: stepOverruns(newest),
      // Present once a scheduled change check has run: the console judges it by the newest read, not by any finish.
      ...(input.changes === undefined
        ? {}
        : {
            change_read: {
              ...input.changes,
              ...(input.heads.log?.state === "PARTIAL" ? { partial: input.heads.log.finished_at } : {}),
              ...(t.logSteps.overran === undefined ? {} : { overran: t.logSteps.overran }),
              ...(missedSince(t.logSteps.missed, input.changes) ? { missed: t.logSteps.missed } : {}),
            },
          }),
      paging,
      ...(paging.some((a) => a.starting) && {
        pagingWindow: { started: newest.started, intervals: input.intervals_s },
      }),
      unanswered: unansweredOf(input, full),
      ...(answered.license.state === null
        ? {}
        : { license: { state: answered.license.state, days_left: answered.license.days_left } }),
      ...(unread === undefined ? {} : { defend_unread: unread }),
      ...(setup === null ? {} : { defend_setup: setup.kind }),
      ...(unreadRows.length === 0 || input.assurance !== null ? {} : { unread_rows: unreadRows }),
      ...(uncheckedRows.length === 0 ? {} : { unchecked_rows: uncheckedRows }),
      ...(sweep === null ? {} : { defend_sweep: sweep }),
    };
  };
  const healthInput = async (
    t: TelemetryRead,
    newest: RunTelemetry,
    due: number | null,
    reported: number | null,
    on: number | null,
  ): Promise<HealthInput & { changes?: ReturnType<typeof newestRead> }> => {
    const [intervals, aws, bound, facts, full, log, defend] = await Promise.all([
      o.intervals === undefined ? Promise.resolve(SHIPPED_INTERVALS) : o.intervals(),
      (o.awsTime?.() ?? Promise.resolve(null)).catch(() => null),
      (o.witnessBound?.() ?? Promise.resolve(true)).catch(() => true),
      posture().catch(() => null),
      headOf(newest),
      t.logHead === null ? headOf(t.newest.log) : Promise.resolve(t.logHead),
      o.defendOn().catch(() => null),
    ]);
    const chosen = defend === false && o.defendChosen !== undefined ? await o.defendChosen().catch(() => null) : null;
    const board = await o.dashboard().catch(() => null);
    const own = board !== null && full !== null && board.run.run_id === full.run_id;
    const marks = own ? (board.run.degraded_by ?? null) : null;
    const fullEnd = full === null ? null : changeEnd(full.state, own ? boardMarks(board) : null, newest);
    const fullAt = Math.max(...[newest.sealed_at, full?.finished_at ?? ""].map(Date.parse).filter(Number.isFinite));
    const fullRead =
      fullEnd?.read === true && Number.isFinite(fullAt)
        ? { at: new Date(fullAt).toISOString(), started: newest.started }
        : null;
    const ran = t.logHead !== null || t.newest.log !== null;
    const changes = ran ? newestRead(t, fullRead) : undefined;
    const firstDue = defend === true ? due : null;
    const now = aws ?? localTime(o.nowMs());
    const at = now.aws_ms ?? now.local_ms;
    const week = t.full.filter((r, i) => i < 3 || at - Date.parse(r.sealed_at) <= 7 * 86_400_000);
    const rows = facts === null ? null : assuranceOf(facts);
    return {
      ...(facts === null ? {} : { dns_scope: facts.hosting === "ecs" ? "dedicated" : "shared" }),
      // the codes a change check answers are the newest check's when it is newer than the full run.
      telemetry: {
        full: await answeredOf(newest, t.newest.log),
        log: t.newest.log,
        orders: t.newest.orders,
      },
      heads: { full, log, orders: null },
      ...(marks === null ? {} : { full_marks: marks }),
      ...(changes === undefined
        ? {}
        : {
            changes,
            log_read: { at: changes.at, missed: missedSince(t.logSteps.missed, changes), change_at: t.logReadAt },
          }),
      recent_full: week.map(recentRunOf),
      orders_on: t.newest.orders !== null,
      witness: null,
      witness_prev: null,
      witness_absent: false,
      witness_expected: bound,
      intervals_s: { full: intervals.full, log: t.newest.log === null && t.logHead === null ? null : intervals.log },
      exports: [],
      scrape: null,
      projection_at: null,
      filters: null,
      rollups: null,
      // This reader reads no log filter or rollup: the checks on them are not run here. A bound Watchdog it does not
      // read stays unknown.
      not_read: ["filters", "rollups"],
      now,
      assurance: rows === null ? null : applicableDrift(rows, defend),
      defend_fold: defend === true ? "on" : chosen === true ? "owed" : defend === false ? "off" : null,
      defend_first_due: firstDue,
      defend_reported_at: defend === true ? reported : null,
      defend_deploy_until: defend === true && on !== null ? on + DEFEND_DEPLOY_WINDOW_MS : null,
    };
  };
  const timelines = shortCache(
    async (): Promise<ContainRead | null> => {
      if (state.listKeys === undefined || state.instance_id === undefined) return null;
      let warning: string | undefined;
      const records = await readTimelineTexts(
        {
          listKeys: (d, x) => (state.listKeys as StateStore["listKeys"]).call(state, d, x),
          getBytes: (k) => state.getBytes(k),
        },
        state.instance_id,
        (note) => {
          warning = note;
        },
      );
      return records === null && !warning ? null : { now_ms: o.nowMs(), records, ...(warning && { warning }) };
    },
    o.nowMs,
    o.ttlMs,
  );
  return {
    containTimelines: timelines,
    caseNotices: () =>
      readCaseNoticeStatus(
        state.scope,
        (key, max) => state.getBytesWithEtag?.(key, max, false) ?? state.getBytes(key, max),
        o.nowMs(),
      ),
    laneReceipts,
    laneHealth: shortCache(() => readLane(state, laneReceipts(), o.nowMs()), o.nowMs, o.ttlMs),
    laneLastCycle: async () => {
      const held = await laneReceipts();
      return held === null || held.receiptsIncomplete
        ? null
        : (laneHourOf(held.receipts, held.now_ms).receipts[0] ?? null);
    },
    assurance: postureForPage,
    health: async () => {
      const v = await verdicts();
      const defend = await o.defendOn();
      return v === null ? null : { ...v, defend_on: defend ?? false };
    },
    estateChange: async (window) => {
      const t = await telemetry();
      const from = o.nowMs() - WINDOW_MS[window];
      if (t.full.length === 0 || t.coveredFromMs > from) return null;
      const inside = t.full.filter((r) => Date.parse(r.sealed_at) >= from);
      const sum = (pick: (r: RunTelemetry) => Readonly<Record<string, number>>): SeverityCounts =>
        Object.fromEntries(
          SEVERITIES.map((s) => [s, inside.reduce((n, r) => n + (pick(r)[s] ?? 0), 0)]),
        ) as SeverityCounts;
      const sumAll = (pick: (r: RunTelemetry) => Readonly<Record<string, number>> | null | undefined) =>
        inside.every((r) => pick(r) != null) ? sum((r) => pick(r) ?? {}) : null;
      const privileged = inside.map((r) => r.estate.first_privileged_uses);
      return {
        opened: sum((r) => r.estate.opened),
        resolved: sum((r) => r.estate.resolved),
        lost_sight: sumAll((r) => r.estate.lost_sight),
        reopened: sumAll((r) => r.estate.reopened),
        first_privileged_uses: privileged.every((n) => n !== undefined)
          ? privileged.reduce<number>((a, n) => a + (n ?? 0), 0)
          : null,
        signed_changes: await signedChanges(from),
      };
    },
    healthDetail: async () => {
      const t = await telemetry();
      if (t.full.length === 0) return null;
      return { runs: t.full, self: t.records === null ? null : selfOf(t.records) };
    },
    defend: { facts: (fid) => containFacts(o.state, o.dashboard, fid) },
  };
}

export interface RunRecordsRead {
  readonly runs: number;
  readonly telemetry: number;
  readonly counters: number;
}

export const RUN_RECORDS_SCAN = 30;

async function readRunRecords(
  state: State,
  finished: readonly { readonly run_id: string }[],
  withTelemetry: ReadonlySet<string>,
): Promise<RunRecordsRead> {
  const runs = finished.slice(0, RUN_RECORDS_SCAN);
  const present = await inBatches(runs, 8, async (r) =>
    state.getBytes(stateKeys.counters(state.scope, RunId.parse(r.run_id))).then((b) => b !== null),
  );
  return {
    runs: runs.length,
    telemetry: runs.filter((r) => withTelemetry.has(r.run_id)).length,
    counters: present.filter(Boolean).length,
  };
}

function selfOf(r: RunRecordsRead): unknown {
  return { records: { runs: r.runs, telemetry: r.telemetry, counters: r.counters } };
}

// A finding's facts from the newest run's own records: the board names it, the manifest that sealed the same report
// gives the chain hash, and its citations come with the hashes it was evaluated at. Null when any of them is missing.
async function containFacts(
  state: State,
  dashboard: () => Promise<{ readonly run: { readonly run_id: string } } | null>,
  fid: string,
): Promise<ContainFacts | null> {
  const runId = RunId.safeParse((await dashboard())?.run.run_id);
  const full = runId.success ? await runFacts(state, runId.data, fid) : null;
  if (full !== undefined || state.withProfile === undefined) return full ?? null;
  // A finding only the log board holds opens from it.
  const log = state.withProfile("log");
  const logRun = RunId.safeParse((await log.getDashboardCurrent().catch(() => null))?.input.run.run_id);
  return logRun.success ? ((await runFacts(log, logRun.data, fid)) ?? null) : null;
}

// undefined: not on this board; null: on it, unreadable.
async function runFacts(state: State, runId: RunId, fid: string): Promise<ContainFacts | null | undefined> {
  const [board, manifest] = await Promise.all([state.getFindings(runId), state.getManifest(runId)]);
  const f = board?.findings.find((x) => x.finding_id === fid);
  if (board === null || f === undefined) return undefined;
  if (manifest === null || board.report_hash !== manifest.report_hash) return null;
  // the targets and trail events the run wrote beside this board (runs/<run_id>.contain.json), bound to it by its
  // report hash. None written, unreadable or another board's: the panel offers nothing, never a guessed target.
  const contain = await containOf(state, runId, board.report_hash, fid);
  return {
    run_id: runId,
    chain_hash: manifest.chain_hash,
    checkpoint: "manifest",
    finding_id: f.finding_id,
    rule_id: f.rule_id,
    title: f.title,
    fingerprint: f.fingerprint,
    citations: f.evidence.map((c) => ({ ref: c.ref, ahash: c.ahash_at_eval })),
    trail_events: contain?.trail_events ?? [],
    targets: contain?.targets ?? [],
    ...(contain?.gone === undefined ? {} : { gone: contain.gone }),
  };
}

const CONTAIN_MAX_BYTES = RUN_CONTAIN_MAX_BYTES;

async function containOf(
  state: State,
  runId: RunId,
  reportHash: string,
  fid: string,
): Promise<FindingContainEntry | null> {
  try {
    const bytes = await state.getBytes(stateKeys.runContain(state.scope, runId), CONTAIN_MAX_BYTES);
    if (bytes === null) return null;
    const read = RunContain.safeParse(JSON.parse(Buffer.from(bytes).toString("utf8")));
    if (!read.success || read.data.run_id !== runId || read.data.report_hash !== reportHash) return null;
    return read.data.findings.find((x) => x.finding_id === fid) ?? null;
  } catch {
    return null;
  }
}
