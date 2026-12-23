import { type Clock, systemClock } from "../aws/ratelimit.js";
import { classifyAwsError } from "../collectors/aws/errors.js";
import { backoffMs, DEFAULT_RETRY } from "../collectors/aws/ratelimit.js";
import type { AlbKeySource } from "../console/alb.js";
import type { LoadedConfig, PolicyFile } from "../model/config.js";
import { NO_OPERATORS, type OperatorsFile } from "../model/config.js";
import { anchorMinutes, gridPointAtOrBefore, nextGridPoint } from "../model/grid.js";
import type { IsoDateTime, RunId } from "../model/primitives.js";
import type { RunFailure } from "../model/run-request.js";
import {
  RUN_REQUEST_MAX_TTL_MS,
  type RunRequest,
  type RunRequestRecord,
  type RunRequestRefusal,
  type RunStart,
  type RunStartTrigger,
} from "../model/run-request.js";
import { RUN_ACTIVE_DEADLINE_MS } from "../model/scan-deadline.js";
import { errorInfo } from "../obs/errors.js";
import { isoTime } from "../obs/fields.js";
import type { ObsLog } from "../obs/log.js";
import { untrusted } from "../obs/untrusted.js";
import { albPinsOf, latestEnrolmentAnchor, readEnrolments, resolveOperators } from "../policy/enrolments.js";
import { FUTURE_SKEW_MS, runRequestBodyHash, runRequestExpired, runRequestRefusal } from "../policy/run-requests.js";
import type { StoredCredential } from "../policy/webauthn.js";
import { isStateError } from "../state/errors.js";
import type { StateStore } from "../state/s3.js";
import { scanRead, scanReadPass } from "./scan-read.js";
import { pauseWords, type ScanCadence, type ScanSchedule, triggerGapOpen } from "./schedule.js";
import { CUSTOM_WAKE_PERIOD_MS, TICK_PERIOD_MS, TICK_WALL } from "./tick.js";

// The tick gate. The exception, and it is the only one: a tick that reads a signed request writes that request's
// verdict under runs-requested/ before it acts on it, whether it takes the request or refuses it.

// A Job started by hand carries this prefix (runbooks/R-missed-run.md: `kubectl -n wardensec create job
// --from=cronjob/wardensec wardensec-manual-$(date +%s)`).
export const MANUAL_POD_PREFIX = "wardensec-manual-";

// The tick period the CronJob is held to (tools/manifests.ts): exactly the cadence's 5-minute mark (amendment,
// src/run/tick.ts).
export const TICK_PERIOD_MIN_S = TICK_PERIOD_MS / 1000;
export const TICK_PERIOD_MAX_S = TICK_PERIOD_MS / 1000;
// The CronJob controller stops scheduling a CronJob that has missed more than this many start times, so
// startingDeadlineSeconds must stay below this many tick periods.
export const MISSED_START_LIMIT = 100;

export { RUN_ACTIVE_DEADLINE_MS };

// How many candidate requests one tick will consider, and how many verdict objects it will read to count the day.
export const MAX_REQUEST_CANDIDATES = 8;
export const MAX_DAY_RECORDS = 64;

const DAY_MS = 24 * 3600 * 1000;

export type GateSkipReason =
  // The ordinary tick: the grid point has been answered and no request is waiting.
  | "not_due"
  // A request is waiting but the minimum gap or the daily cap holds it back.
  | "manual_blocked"
  // A hand-started Job found a run genuinely in flight. Forbid never governed hand-made Jobs, so this is a hazard this
  // design makes smaller, not one it introduces.
  | "in_flight"
  // The state bucket could not be read, so this tick cannot tell whether a run is due.
  | "unreadable"
  // A signed `scan.paused` is in force: no scheduled run until it ends. A signed request still runs.
  | "paused";

export interface GateRun {
  recordFailure?: (failure: RunFailure) => Promise<void>;
  run: true;
  trigger: RunStartTrigger;
  /** The first full scan before founding, confirmed against the ledger and run store. */
  initial?: true;
  firstScanTriggeredAt?: number;
  // The grid point a scheduled run answers for; absent for a manual or hand-started run.
  due_at?: IsoDateTime;
  // The request under console/runs/ a manual run answers.
  request_id?: string;
  // the channel a signed Send test names.
  send_test?: string;
  // The interval of the schedule the gate answered under (read at use from the fold), for the cadence's overrun.
  interval_seconds?: number;
  // The policy of the gate's fold (run/gate-fold.ts), for what the run reads before its own fold: the watch scope.
  // Never written anywhere; absent when the gate could not fold or no composed gate ran.
  policy?: PolicyFile;
  sentence: string;
}

export interface GateSkip {
  run: false;
  reason: GateSkipReason;
  sentence: string;
  // When a new request may be taken; the console turns this into "sign again after 12:34".
  blocked_until?: IsoDateTime;
  cause?: string;
}

export type GateVerdict = GateRun | GateSkip;

// The grid arithmetic lives in src/model/grid.ts, which depends on nothing but the schema of the block it reads: the
// install responder needs the same sums and must not reach the decision ledger or the WebAuthn verifier this module
// imports (src/setup/mode.test.ts).
export { anchorMinutes, gridPointAtOrBefore, nextGridPoint };

// ---- the gate ----

export interface GateDeps {
  readonly beforeFirstSignature?: boolean;
  config: LoadedConfig;
  // The schedule the fold sets (src/run/schedule.ts): cadence, manual limits and pause, read at use.
  schedule: ScanSchedule;
  store: StateStore;
  run_id: RunId;
  now: Date;
  clock?: Clock;
  started_at_ms?: number;
  signal?: AbortSignal;
  log: ObsLog;
  // process.env.HOSTNAME: the pod's name, which is the break-glass discriminator.
  hostname: string | undefined;
  // The authority roster's signing keys from the gate's own fold (gate-fold.ts): genesis's passkeys live there alone.
  // Any confirmed keeper's key passes whatever `actor` says, so for these the recorded requester is the request's claim.
  keeper_keys?: readonly StoredCredential[];
  // Trusted ALB public-key resolver for verifying first enrolments in the legacy credential ledger. Absent or null
  // fails closed so an embedded key_pem in S3 is never trusted.
  alb_keys?: AlbKeySource | null;
  // A log run a tick asked for (run/tick.ts TriggerCall): its tick's mark and the mark the last one answered. Answered
  // after the schedule and the signed requests, one tick period at least between marks (schedule.ts triggerGapOpen).
  trigger?: {
    readonly mark: number;
    readonly last_triggered_mark: number | null;
    readonly ahead?: boolean;
    readonly customOnly?: true;
  };
}

// The operators as the run itself will read them: the roster plus the passkeys the console enrolled
//.
async function ledgerOperators(deps: GateDeps): Promise<OperatorsFile> {
  const cfg = deps.config.config;
  const file = deps.config.operators ?? NO_OPERATORS;
  const read = await scanRead("gate_enrolments", async () => {
    const anchor = await latestEnrolmentAnchor(deps.store, await deps.store.listRuns());
    const set = await readEnrolments(deps.store, {
      instanceId: cfg.instance_id,
      anchor,
      operators: file,
      rpId: cfg.console.signing_hostname ?? undefined,
      now: deps.now,
      edge: albPinsOf(cfg.console),
      edgeKeys: deps.alb_keys ?? null,
    });
    return resolveOperators(file, set);
  });
  if (read.kind === "ok") return read.value;
  if (read.kind === "gap") deps.log.warn("gate.credentials.unreadable", { error: errorInfo(read.gap.error) });
  return file;
}

function iso(ms: number): IsoDateTime {
  return new Date(ms).toISOString();
}

function startOfUtcDay(ms: number): number {
  return Math.floor(ms / DAY_MS) * DAY_MS;
}

// Step 0 of the gate: a Job somebody made by hand is never gated on the schedule — that is what break-glass is for, and
// R-missed-run.md tells an operator to make one.
async function breakGlass(deps: GateDeps): Promise<GateVerdict> {
  let inFlight: RunId | undefined;
  try {
    const since = deps.now.getTime() - RUN_ACTIVE_DEADLINE_MS;
    const listed = await listRunsForGate(deps, since, true);
    if (listed.truncated) throw Object.assign(new Error("incomplete listing"), { name: "PaginationIncomplete" });
    inFlight = listed.runs.find((r) => r.started && !r.manifest && r.run_id !== deps.run_id)?.run_id;
  } catch (error) {
    deps.log.warn("gate.runs.unreadable", { error: errorInfo(error) });
    const cause = classifyAwsError(error).code;
    return {
      run: false,
      reason: "unreadable",
      cause,
      sentence: `The manual scan's overlap check failed (${cause}). Try again with kubectl -n wardensec create job --from=cronjob/wardensec wardensec-manual-$(date +%s).`,
    };
  }
  if (inFlight !== undefined) {
    return {
      run: false,
      reason: "in_flight",
      // The marker alone cannot tell a run still working from one that died (a pod killed for memory writes no manifest
      // either): the gate holds until RUN_ACTIVE_DEADLINE_MS past the start, and says so.
      sentence: `Run ${inFlight} started less than an hour ago and has written no manifest, so it is treated as still in flight; a run that died holds this gate until an hour after its start. Wait for that.`,
    };
  }
  return {
    run: true,
    trigger: "break_glass",
    sentence: `${deps.hostname} was started by hand, so the gate stands aside.`,
  };
}

async function listRunsForGate(
  deps: GateDeps,
  since: number,
  manual = false,
  maxKeys?: number,
): ReturnType<StateStore["listRunsSince"]> {
  const clock = deps.clock ?? systemClock;
  const started = deps.started_at_ms ?? clock.now();
  const left = TICK_WALL.hard_ms - Math.max(0, clock.now() - started);
  if (!manual && left <= 0) throw new DOMException("The tick's read budget expired", "TimeoutError");
  const wall = AbortSignal.timeout(left > 0 ? left : TICK_WALL.hard_ms);
  const stop = deps.signal === undefined ? wall : AbortSignal.any([wall, deps.signal]);
  for (let attempt = 1; ; attempt += 1) {
    stop.throwIfAborted();
    try {
      const listing = await scanReadPass("scheduled_listing", () => deps.store.listRunsSince(since, maxKeys, stop));
      stop.throwIfAborted();
      return listing;
    } catch (error) {
      if (stop.aborted || !classifyAwsError(error).retryable || attempt >= DEFAULT_RETRY.maxAttempts) throw error;
      const delay = backoffMs(DEFAULT_RETRY, attempt - 1);
      if (clock.now() + delay >= started + TICK_WALL.hard_ms) throw error;
      await clock.sleep(delay, stop);
    }
  }
}

const TICK_SENTENCE = "A tick's rules found what no board holds yet, so this change check reads the lane's events now.";

// The decision, in the order refusals.md sets: break-glass, then the schedule, then a signed request, then nothing.
export async function evaluateGate(deps: GateDeps): Promise<GateVerdict> {
  if (deps.hostname?.startsWith(MANUAL_POD_PREFIX) === true) return await breakGlass(deps);

  const schedule = deps.schedule;
  const nowMs = deps.now.getTime();
  const dueAt = dueAtOf(schedule, nowMs);
  const gapStart = nowMs - schedule.manual_min_gap_seconds * 1000;
  const paused = schedule.paused !== null && schedule.paused.until_ms > nowMs ? schedule.paused : null;

  // One listing answers both questions: has a run started since the grid point (the schedule), and has one started
  // inside the minimum gap (the manual limit).
  let started: { run_id: RunId; at: number }[];
  try {
    const listed = await listRunsForGate(deps, Math.min(dueAt, gapStart));
    if (listed.truncated) {
      deps.log.warn("gate.runs.truncated", { since: isoTime(Math.min(dueAt, gapStart)) });
      return {
        run: false,
        reason: "unreadable",
        sentence: "The run list reached its read limit. This check could not tell whether a run is due.",
      };
    }
    started = listed.runs
      .filter((r) => r.started || r.manifest || r.failed === true)
      .map((r) => ({ run_id: r.run_id, at: ulidMs(r.run_id) }));
  } catch (e) {
    deps.log.warn("gate.runs.unreadable", { error: errorInfo(e) });
    const cause = classifyAwsError(e).code;
    return {
      run: false,
      reason: "unreadable",
      cause,
      sentence: `The runs prefix could not be read (${cause}), so this scheduled scan cannot tell whether a run is due. Nothing was written.`,
    };
  }

  const scheduleDue =
    paused === null &&
    !(await scheduleAnswered(
      deps,
      started.filter((r) => r.at >= dueAt && r.run_id !== deps.run_id),
    ));
  const trigger = deps.trigger;
  const gapOpen =
    trigger !== undefined &&
    triggerGapOpen(
      trigger.last_triggered_mark,
      trigger.mark,
      trigger.customOnly === true ? CUSTOM_WAKE_PERIOD_MS : TICK_PERIOD_MS,
    );
  if (scheduleDue && trigger?.ahead === true && gapOpen) {
    return { run: true, trigger: "tick", sentence: TICK_SENTENCE };
  }
  if (scheduleDue) {
    const initial =
      deps.beforeFirstSignature === true &&
      deps.config.config.scan.profile === "full" &&
      started.length === 0 &&
      (await firstScanHasNoPreviousRun(deps));
    // The scan this check starts anyway answers a request waiting for it, so the request is not left to lapse behind the
    // schedule (so a check that starts a scheduled run also satisfies the pending signed request).
    const scheduled: GateRun = {
      run: true,
      trigger: "scheduled",
      due_at: iso(dueAt),
      interval_seconds: schedule.interval_seconds,
      ...(initial ? { initial: true } : {}),
      sentence: `A run was due at ${iso(dueAt)} and none has started since.`,
    };
    return (await answerRequests(deps, { scheduled })) ?? scheduled;
  }

  const taken = await takeRequest(deps, started, gapStart);
  // A tick's ask, when nothing else runs and the last one began a tick period ago or more; otherwise not this tick.
  if (!taken.run && paused === null && gapOpen) {
    return {
      run: true,
      trigger: "tick",
      sentence: TICK_SENTENCE,
    };
  }
  if (paused !== null && !taken.run && taken.reason === "not_due") {
    return { run: false, reason: "paused", sentence: pauseWords(paused) };
  }
  return taken;
}

async function firstScanHasNoPreviousRun(deps: GateDeps): Promise<boolean> {
  try {
    const listing = await listRunsForGate(deps, 0, false, 1);
    return !listing.truncated && listing.runs.length === 0;
  } catch (error) {
    deps.log.debug("gate.runs.unreadable", { error: errorInfo(error) });
    return false;
  }
}

// A tick's run reads the lane, not LookupEvents, so never answers the schedule; an unreadable marker still does.
async function scheduleAnswered(deps: GateDeps, since: readonly { run_id: RunId }[]): Promise<boolean> {
  for (const r of since) {
    const markerRead = await scanRead("gate_run_start", () => deps.store.getRunStart(r.run_id));
    const marker = markerRead.kind === "ok" ? markerRead.value : null;
    if (marker?.trigger !== "tick") return true;
  }
  return false;
}

function gridAt(c: ScanCadence, nowMs: number): number {
  return gridPointAtOrBefore(nowMs, anchorMinutes(c.anchor_utc), c.interval_seconds);
}

// The grid point a scheduled run answers for: the newest point of the schedule's grid at or before now, or of the
// cadence a change just moved away from when that is newer, so the day of a change runs at the earlier of the two
// times.
export function dueAtOf(schedule: ScanSchedule, nowMs: number): number {
  const now = gridAt(schedule, nowMs);
  return schedule.earlier === null ? now : Math.max(now, gridAt(schedule.earlier, nowMs));
}

// A run id is a ULID, so its own first ten characters are when it started. Reading the start time off the id costs no
// GET, and it is the scanner's own id, never a value the console chose.
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function ulidMs(id: string): number {
  let ms = 0;
  for (const c of id.slice(0, 10)) ms = ms * 32 + CROCKFORD.indexOf(c);
  return ms;
}

// The manual path (§ "Run a scan now"). Only reached when the schedule is satisfied, so a request never displaces a
// scheduled run: it only ever adds one.
async function takeRequest(
  deps: GateDeps,
  started: readonly { run_id: RunId; at: number }[],
  gapStart: number,
): Promise<GateVerdict> {
  // The gap is measured from the last run of any kind: a manual run does not get to jump a scheduled one that has just
  // finished. It is enforced here, in the scanner, from the signed policy the fold read, so a compromised console
  // cannot raise it.
  const recent = started.filter((r) => r.at >= gapStart && r.run_id !== deps.run_id);
  const blockedUntil =
    recent.length === 0 ? null : Math.max(...recent.map((r) => r.at)) + deps.schedule.manual_min_gap_seconds * 1000;
  return (
    (await answerRequests(deps, { blockedUntil })) ?? {
      run: false,
      reason: "not_due",
      sentence: "No run is due and no request is waiting.",
    }
  );
}

// What this check does with a good request: join the scheduled scan it is starting anyway, or take it as a manual run
// when the limits allow.
type Answer = { scheduled: GateRun } | { blockedUntil: number | null };

// Reads the waiting requests and answers each one it reaches. Null when none settles the tick.
async function answerRequests(deps: GateDeps, answer: Answer): Promise<GateVerdict | null> {
  const nowMs = deps.now.getTime();
  const listedRead = await scanRead("gate_run_requests", () =>
    deps.store.listRunRequests(nowMs - RUN_REQUEST_WINDOW_MS, nowMs + FUTURE_SKEW_MS),
  );
  let candidates: string[] = [];
  let incomplete = true;
  if (listedRead.kind === "ok") {
    const listed = listedRead.value;
    if (listed.truncated) deps.log.warn("gate.requests.truncated", { ...listed.failure });
    incomplete = listed.truncated || listed.ids.length > MAX_REQUEST_CANDIDATES;
    candidates = listed.ids.slice(0, MAX_REQUEST_CANDIDATES);
  } else if (listedRead.kind === "gap") {
    deps.log.warn("gate.requests.unlisted", { error: errorInfo(listedRead.gap.error) });
  }
  if (incomplete) {
    if ("scheduled" in answer) return null;
    return { run: false, reason: "unreadable", sentence: "The run requests could not all be read." };
  }
  let historyPromise: Promise<RequestHistory | null> | undefined;
  const getHistory = () => (historyPromise ??= readRequestHistory(deps));
  for (const id of candidates) {
    const taken = await consider(deps, id, answer, getHistory);
    if (taken !== null) return taken;
  }
  return null;
}

// How far back a request may have been written and still be worth reading: its own maximum lifetime plus the clock skew
// the reader allows on either side.
const RUN_REQUEST_WINDOW_MS = RUN_REQUEST_MAX_TTL_MS + 2 * FUTURE_SKEW_MS;

// One candidate. Returns the verdict when this request settles the tick, or null to move on to the next one.
async function consider(
  deps: GateDeps,
  id: string,
  answer: Answer,
  getHistory: () => Promise<RequestHistory | null>,
): Promise<GateVerdict | null> {
  const recordRead = await scanRead("gate_run_requests", () => deps.store.getRunRequestRecord(id));
  if (recordRead.kind !== "ok") {
    if (recordRead.kind === "gap") {
      deps.log.warn("gate.verdict.unreadable", { request_id: untrusted(id), error: errorInfo(recordRead.gap.error) });
    }
    return null;
  }
  const record: RunRequestRecord | null = recordRead.value;
  if (record !== null) return null;

  let request: RunRequest | null = null;
  let malformed = false;
  const reqRead = await scanRead("gate_run_requests", () => deps.store.getRunRequest(id));
  if (reqRead.kind === "ok") {
    request = reqRead.value;
  } else if (reqRead.kind === "gap") {
    // An object under console/runs/ that is not a request is consumed as a refusal rather than skipped, so a console
    // that writes rubbish does not make every tick inside the request window read it again.
    if (!isStateError(reqRead.gap.error) || reqRead.gap.error.code !== "STATE_OBJECT_INVALID") {
      deps.log.warn("gate.request.unreadable", { request_id: untrusted(id), error: errorInfo(reqRead.gap.error) });
      return null;
    }
    malformed = true;
  }
  if (request === null && !malformed) return null;

  if (malformed || request === null) {
    await settle(deps, { request_id: id, verdict: "refused", why: "malformed" }, "malformed");
    return null;
  }
  const hash = runRequestBodyHash(request);
  // The signed not_after is the hard bound: past it nothing takes the request, whichever check reaches it.
  if (runRequestExpired(request, deps.now)) {
    await settle(deps, { request_id: id, verdict: "expired", body_hash: hash }, "expired");
    return null;
  }
  const why = runRequestRefusal(request, hash, {
    instanceId: deps.config.config.instance_id,
    operators: await ledgerOperators(deps),
    rpId: deps.config.config.console.signing_hostname ?? undefined,
    now: deps.now,
    keeperKeys: deps.keeper_keys ?? [],
  });
  if (why !== null) {
    await settle(deps, { request_id: id, verdict: "refused", why, body_hash: hash }, why);
    return null;
  }

  // Deduplicate signed requests by body_hash across ULIDs: a captured RunRequest written under a second ULID inside
  // its validity window must never execute a second time. If prior records cannot be read, fail closed.
  const history = await getHistory();
  if (history === null) {
    if ("scheduled" in answer) return null;
    await settle(deps, { request_id: id, verdict: "refused", why: "uncounted", body_hash: hash }, "uncounted");
    return {
      run: false,
      reason: "manual_blocked",
      blocked_until: iso(startOfUtcDay(deps.now.getTime()) + DAY_MS),
      sentence: "Today's requests could not be counted, so this request is not taken.",
    };
  }
  if (history.seenBodyHashes.has(hash)) {
    await settle(deps, { request_id: id, verdict: "refused", why: "replay", body_hash: hash }, "replay");
    return null;
  }

  if ("scheduled" in answer) {
    const fields = { request_id: id, verdict: "accepted", run_id: deps.run_id, served_by: "scheduled" } as const;
    if (!(await settle(deps, { ...fields, body_hash: hash }, null))) return null;
    history.seenBodyHashes.add(hash);
    return {
      ...answer.scheduled,
      request_id: id,
      ...(request.send_test === undefined ? {} : { send_test: request.send_test }),
      sentence: `${answer.scheduled.sentence} It also answers the request by ${request.actor}: ${request.note}`,
    };
  }

  // Past this point the request is good, so the limits decide. A request they hold is answered now rather than left
  // pending to lapse: the check that reads a request always says what became of it.
  const blockedUntil = answer.blockedUntil;
  if (blockedUntil !== null && blockedUntil > deps.now.getTime()) {
    await settle(deps, { request_id: id, verdict: "refused", why: "min_gap", body_hash: hash }, "min_gap");
    history.seenBodyHashes.add(hash);
    return {
      run: false,
      reason: "manual_blocked",
      blocked_until: iso(blockedUntil),
      sentence: `A run started inside the ${deps.schedule.manual_min_gap_seconds}-second minimum gap, so this request is not taken; a new one may be after ${iso(blockedUntil)}.`,
    };
  }
  const day = history.acceptedToday;
  if (day >= deps.schedule.manual_max_per_day) {
    await settle(deps, { request_id: id, verdict: "refused", why: "daily_limit", body_hash: hash }, "daily_limit");
    history.seenBodyHashes.add(hash);
    return {
      run: false,
      reason: "manual_blocked",
      blocked_until: iso(startOfUtcDay(deps.now.getTime()) + DAY_MS),
      sentence: `${day} manual runs have already started today, which is this install's daily limit, so this request is not taken.`,
    };
  }

  const won = await settle(deps, { request_id: id, verdict: "accepted", run_id: deps.run_id, body_hash: hash }, null);
  if (won) history.seenBodyHashes.add(hash);
  return won
    ? {
        run: true,
        trigger: "manual",
        request_id: id,
        ...(request.send_test === undefined ? {} : { send_test: request.send_test }),
        sentence: `Requested by ${request.actor}: ${request.note}`,
      }
    : null;
}

interface RequestHistory {
  readonly acceptedToday: number;
  readonly seenBodyHashes: Set<string>;
}

// Writes the verdict, and reports whether this tick won it.
async function settle(
  deps: GateDeps,
  fields: Omit<RunRequestRecord, "v" | "instance_id" | "decided">,
  refusal: RunRequestRefusal | "expired" | null,
): Promise<boolean> {
  const record: RunRequestRecord = {
    v: 1,
    instance_id: deps.config.config.instance_id,
    decided: iso(deps.now.getTime()),
    ...fields,
  };
  try {
    await deps.store.putRunRequestRecord(record);
  } catch (e) {
    if (!isStateError(e) || e.code !== "STATE_PRECONDITION_FAILED") {
      deps.log.warn("gate.verdict.unwritten", { request_id: untrusted(fields.request_id), error: errorInfo(e) });
    }
    return false;
  }
  if (refusal !== null) {
    deps.log.warn("gate.request.untaken", {
      request_id: untrusted(fields.request_id),
      verdict: fields.verdict,
      why: refusal,
    });
  }
  return refusal === null;
}

// Manual runs already accepted today and all body hashes settled inside the active replay window, or null when the
// records could not be read completely.
async function readRequestHistory(deps: GateDeps): Promise<RequestHistory | null> {
  const nowMs = deps.now.getTime();
  const dayStart = startOfUtcDay(nowMs);
  const since = Math.min(dayStart, nowMs - RUN_REQUEST_WINDOW_MS) - RUN_REQUEST_WINDOW_MS;
  const read = await scanRead("gate_run_requests", async () => {
    const listed = await deps.store.listRunRequestRecords(since);
    if (listed.truncated || listed.ids.length > MAX_DAY_RECORDS) return null;
    let acceptedToday = 0;
    const seenBodyHashes = new Set<string>();
    for (const id of listed.ids) {
      const record = await deps.store.getRunRequestRecord(id);
      if (record === null) return null;
      if (record.body_hash !== undefined) seenBodyHashes.add(record.body_hash);
      // A request a scheduled scan answered started no run of its own.
      if (record.verdict === "accepted" && record.served_by === undefined && Date.parse(record.decided) >= dayStart) {
        acceptedToday += 1;
      }
    }
    return { acceptedToday, seenBodyHashes };
  });
  if (read.kind === "ok") return read.value;
  if (read.kind === "gap") deps.log.warn("gate.requests.uncounted", { error: errorInfo(read.gap.error) });
  return null;
}

// ---- the start marker ----

// Written the moment the gate commits, before the run does anything else.
export function startMarker(deps: GateDeps, verdict: GateRun): RunStart {
  return {
    v: 1,
    run_id: deps.run_id,
    instance_id: deps.config.config.instance_id,
    started: iso(deps.now.getTime()),
    trigger: verdict.trigger,
    profile: deps.config.config.scan.profile,
    ...(deps.hostname === undefined || deps.hostname === "" ? {} : { pod_name: deps.hostname }),
    ...(verdict.request_id === undefined ? {} : { request_id: verdict.request_id }),
    ...(verdict.due_at === undefined ? {} : { due_at: verdict.due_at }),
  };
}

// The marker is evidence, not a precondition: a run that could not write it still runs, and says so. Refusing to run
// because a marker could not be written would turn one unwritable object into a sentinel that never looks again.
export async function writeStartMarker(deps: GateDeps, verdict: GateRun): Promise<boolean> {
  try {
    await deps.store.putRunStart(startMarker(deps, verdict));
    return true;
  } catch (e) {
    deps.log.warn("gate.marker.unwritten", { error: errorInfo(e) });
    return false;
  }
}
