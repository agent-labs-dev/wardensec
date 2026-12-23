import { SILENCE_COUNTS_FROM } from "../install/contract.js";
import { firstFullScanDeadline, silenceStartMs } from "../model/scan-deadline.js";
import { errorInfo } from "../obs/errors.js";
import type { DashboardInput } from "../render/dashboard-types.js";
import { RUN_ACTIVE_DEADLINE_MS, ulidMs } from "../run/gate.js";
import type { RunListing } from "../state/s3.js";
import { displayReadOwner } from "./display-reads.js";
import { readCauseOf } from "./model/read-model.js";
import { clockOnWords } from "./now.js";
import type { ConsoleDeps } from "./types.js";
import { readFailures } from "./words/read-failures.js";
import { START_WORDS } from "./words/start.js";
import { dateTimeWords } from "./words/when.js";

const READ_STATES = new Set(["COMPLETE", "PARTIAL"]);

/**
 * The install's first full scan while it may still be running, from the run listing alone: exactly one run, with a
 * start marker and nothing else (no manifest, post, died or unrecorded record), started inside the Job's active
 * deadline, while the cluster does not say that no Job is active (`active` false). An older marker beside it is a run
 * that stopped, and a run with any record has finished or failed: neither is a start.
 */
export function firstScanRunning(listing: readonly RunListing[], active: boolean | null, now: number): string | null {
  if (listing.length !== 1 || active === false) return null;
  const r = listing[0];
  if (
    r === undefined ||
    !r.started ||
    r.manifest ||
    r.post ||
    r.died === true ||
    r.unrecorded === true ||
    r.failed === true
  )
    return null;
  const at = ulidMs(r.run_id);
  if (!Number.isFinite(at) || now - at >= RUN_ACTIVE_DEADLINE_MS) return null;
  return new Date(at).toISOString();
}

// A Job starts its pod before the run writes its start marker; this much clock difference between the two is allowed.
const JOB_SLACK_MS = 2 * 60_000;

/**
 * Whether an active Job is the run that started at `startedMs`: one that started at or before it (with the slack) is;
 * a later one is another run (a tick's), never this one alive. A Job with no start time cannot say: not read.
 */
export function jobRuns(jobs: readonly { startTime: string | null }[], startedMs: number): boolean | null {
  let unknown = false;
  for (const j of jobs) {
    const t = j.startTime === null ? Number.NaN : Date.parse(j.startTime);
    if (!Number.isFinite(t)) unknown = true;
    else if (t <= startedMs + JOB_SLACK_MS) return true;
  }
  return unknown ? null : false;
}

export const FIRST_RUN_FAILED_READ_WORDS =
  /could not (?:be )?(?:read|verif(?:y|ied)|confirm)|is unavailable|unreadable/i;

type FailedListing = {
  readonly failure?: import("./words/read-failures.js").ReadCause;
  readonly at: string;
  readonly cause?: string;
  readonly previousStart?: string;
};

const previousStarts = new WeakMap<ConsoleDeps["store"], string>();

export type FirstScanStage =
  | { readonly kind: "before" }
  | { readonly kind: "running"; readonly since: string }
  | { readonly kind: "later"; readonly hasReceipt: boolean }
  | ({ readonly kind: "failed" } & FailedListing);

/** Use the same run listing for absence and activity so a second attempt cannot erase the first observation. */
export async function firstScanStage(
  deps: Pick<ConsoleDeps, "store" | "kube" | "log">,
  now: number,
  observed?: readonly RunListing[],
): Promise<FirstScanStage> {
  let listing: readonly RunListing[];
  try {
    listing = observed ?? (await deps.store.state.listRuns());
  } catch (e) {
    const error = errorInfo(e);
    deps.log.debug("console.read.failed", { read: "runs", error });
    const denied = error.name === "AccessDenied" || error.name === "AccessDeniedException";
    const previousStart = previousStarts.get(displayReadOwner(deps.store));
    return {
      kind: "failed",
      at: new Date(now).toISOString(),
      failure: readCauseOf(e),
      ...(denied ? { cause: "The source denied the read." } : {}),
      ...(previousStart === undefined ? {} : { previousStart }),
    };
  }
  previousStarts.delete(displayReadOwner(deps.store));
  if (listing.length === 0) return { kind: "before" };
  const later: FirstScanStage = {
    kind: "later",
    hasReceipt: listing.some((run) => (run.manifest || run.post) && !run.failed && !run.died && !run.unrecorded),
  };
  const only = listing.length === 1 ? listing[0] : undefined;
  if (only === undefined) return later;
  let active: boolean | null = null;
  if (deps.kube !== undefined) {
    try {
      active = jobRuns(await deps.kube.activeJobs(), ulidMs(only.run_id));
    } catch (e) {
      deps.log.debug("console.read.failed", { read: "jobs", error: errorInfo(e) });
    }
  }
  const started = firstScanRunning(listing, active, now);
  if (started === null) return later;
  let since = started;
  const state = deps.store.state;
  if (typeof state.getRunStart === "function") {
    try {
      const marker = await state.getRunStart(only.run_id);
      if (marker?.run_id === only.run_id && marker.instance_id === state.instance_id) since = marker.started;
    } catch (e) {
      deps.log.debug("console.read.failed", { read: "run_start", error: errorInfo(e) });
    }
  }
  previousStarts.set(displayReadOwner(deps.store), since);
  return { kind: "running", since };
}

/** The first full scan's start, with the newest independently known change check. */
export async function readFirstScan(
  deps: Pick<ConsoleDeps, "store" | "kube" | "log">,
  now: number,
  observed?: readonly RunListing[],
): Promise<{ running: string; read: string | null } | null> {
  const stage = await firstScanStage(deps, now, observed);
  if (stage.kind !== "running") return null;
  let read: string | null = null;
  if (typeof deps.store.hourly === "function") {
    try {
      const runs = (await deps.store.hourly()).history?.runs ?? [];
      read = runs.filter((r) => READ_STATES.has(r.state)).at(-1)?.started ?? null;
    } catch (e) {
      deps.log.debug("console.read.failed", { read: "history", error: errorInfo(e) });
    }
  }
  return { running: stage.since, read };
}

/** No run on record yet, or the first full scan may still be running: what has no verdict is not due yet. */
export async function firstScanPending(
  deps: Pick<ConsoleDeps, "store" | "kube" | "log">,
  now: number,
): Promise<boolean> {
  const stage = await firstScanStage(deps, now);
  return stage.kind === "before" || stage.kind === "running";
}

/** Before the first full scan has run: not started yet, or running since `since`. */
export type FirstScanWait =
  | { readonly waiting: "due" }
  | { readonly waiting: "running"; readonly since: string; readonly boardUnread?: true }
  | { readonly waiting: "recorded" }
  | ({ readonly waiting: "unknown" } & FailedListing);

/**
 * Before the first full scan has run, as Now's band reads it, for a page with no live record: no board, and no run yet
 * or the first full scan may still be running. A failed listing leaves the current scan status unknown.
 */
export async function firstScanWait(
  deps: Pick<ConsoleDeps, "store" | "kube" | "log">,
  now: number,
  boardRead: { readonly board: DashboardInput | null; readonly failed: boolean },
): Promise<FirstScanWait | null> {
  if (boardRead.board !== null) return null;
  const stage = await firstScanStage(deps, now);
  if (stage.kind === "before") return boardRead.failed ? null : { waiting: "due" };
  if (stage.kind === "running")
    return { waiting: "running", since: stage.since, ...(boardRead.failed ? { boardUnread: true as const } : {}) };
  if (stage.kind === "failed") return { ...stage, waiting: "unknown" };
  return stage.hasReceipt && !boardRead.failed ? { waiting: "recorded" } : null;
}

/** What a page the first full scan fills says while it waits for it. */
export function firstScanWaitWords(w: FirstScanWait, now: number, recordQuestions = false): string {
  if (w.waiting === "due")
    return recordQuestions ? `${START_WORDS.page_due} ${START_WORDS.chat_due}` : START_WORDS.page_due;
  if (w.waiting === "recorded") return START_WORDS.page_recorded;
  if (w.waiting === "unknown") return failedListingWords(w);
  const at = clockOnWords(Date.parse(w.since), now);
  if (w.boardUnread) return START_WORDS.rail(at);
  return recordQuestions ? `${START_WORDS.page(at)} ${START_WORDS.chat_running}` : START_WORDS.page(at);
}

export function failedListingWords(w: FailedListing) {
  const previous =
    w.previousStart === undefined
      ? ""
      : ` Last confirmed start. ${START_WORDS.rail(dateTimeWords(Date.parse(w.previousStart)))}.`;
  return readFailures.runList(w.failure ?? "unavailable", dateTimeWords(Date.parse(w.at)), previous);
}

export function firstScanDue(authority: ConsoleDeps["authority"]): number | undefined {
  const created = silenceStartMs(
    authority?.genesis?.params.find((p) => p.stack === "hub" && p.name === SILENCE_COUNTS_FROM)?.shown,
  );
  return created === undefined ? undefined : firstFullScanDeadline(created);
}

export function firstScanDueWords(due: number): string {
  return START_WORDS.due(dateTimeWords(due));
}
