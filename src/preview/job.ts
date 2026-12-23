import { setImmediate as nextTurn } from "node:timers/promises";
import type { ReadCalls } from "../model/read-calls.js";
import type { ListingFailure } from "../state/s3.js";
// The preview job, `warden preview` (step 3). The lane's own drain is never asked for anything here; the job and
// the lane share only the objects the lane has already written.

import { PREVIEW_DEFAULT_WINDOW, type PreviewRequest, RUN_REQUEST_MAX_TTL_MS } from "../model/run-request.js";
import type { ObsLog } from "../obs/catalog.js";
import { logId } from "../obs/fields.js";
import { FUTURE_SKEW_MS, previewQueue, type QueuedPreview } from "../policy/run-requests.js";
import type { KeyedHasher } from "../rules/custom/eval.js";
import { FIELD_TABLE, FIELDS_SHA256, type FieldTable } from "../rules/custom/fields.js";
import {
  awaitWithAbort,
  backtest,
  type PreviewFile,
  type PreviewSource,
  previewBytes,
  previewKey,
} from "../rules/custom/preview.js";
import { Wdc1Rule } from "../rules/custom/types.js";
import { isWdcRefusal, validateRule } from "../rules/custom/validate.js";

/** Bounded settle window for an already-started idempotent preview write during shutdown (inside the 60 s pod grace). */
export const PREVIEW_WRITE_SETTLE_MS = 10_000;

/** The slice of the state store the job reads and writes. */
export interface PreviewStore {
  listPreviewRequests(
    fromMs: number,
    toMs: number,
    options?: { keepPartial?: true; signal?: AbortSignal },
  ): Promise<{ ids: string[]; truncated: boolean; failure?: ListingFailure }>;
  getPreviewRequest(id: string, signal?: AbortSignal): Promise<PreviewRequest | null>;
  getPreviewBytes(key: string, signal?: AbortSignal): Promise<Uint8Array | null>;
  putPreviewOnce(key: string, bytes: Uint8Array, signal?: AbortSignal): Promise<"written" | "idempotent">;
}

/** What may hold a preview back. `null` is "could not be read", which waits as a yes does. */
export interface PreviewGuards {
  /** True while any case is Under attack (attack mode is on). */
  underAttack(signal?: AbortSignal): Promise<boolean | null>;
  /** True while the lane's age is over its budget. */
  laneBehind(signal?: AbortSignal): Promise<boolean | null>;
}

export type PreviewLog = Pick<ObsLog, "info" | "warn">;

export interface PreviewJobDeps {
  readonly store: PreviewStore;
  readonly source: PreviewSource;
  readonly guards: PreviewGuards;
  readonly instanceId: string;
  readonly clock: () => Date;
  readonly keyed: KeyedHasher;
  readonly log: PreviewLog;
  readonly table?: FieldTable;
  readonly fields_sha256?: string;
  readonly read_calls_on?: ReadCalls;
  readonly readCalls?: () => Promise<ReadCalls>;
  readonly cpu_ms?: () => number;
  readonly cpu_limit_ms?: number;
  /** Shutdown signal: cancels pending reads and backtesting immediately; bounds an already-started write. */
  readonly signal?: AbortSignal;
  /** Bounded interval for an already-started idempotent write to settle once shutdown starts. */
  readonly write_settle_ms?: number;
}

export type PreviewWait = "under_attack" | "lane_behind" | "unreadable";

export type PreviewOutcome =
  | { readonly kind: "idle" }
  | { readonly kind: "waiting"; readonly why: PreviewWait }
  | { readonly kind: "written"; readonly key: string }
  | { readonly kind: "failed"; readonly key: string }
  | { readonly kind: "stopped" };

/** How far back a request may have been written and still be live: its own lifetime plus the clock skew allowed. */
const REQUEST_WINDOW_MS = RUN_REQUEST_MAX_TTL_MS + 2 * FUTURE_SKEW_MS;
/** How many candidate requests one run reads: the console chooses the keys, so the job bounds what it will look at. */
const MAX_CANDIDATES = 32;

/** The conditions as a rule the validator can take: the only thing a preview needs from the keeper's draft. */
function probe(match: unknown, fields_sha256: string): unknown {
  return {
    lang: "wdc1",
    id: "CR-000",
    version: 1,
    title: "preview",
    what: "preview",
    severity: "info",
    fields_sha256,
    match,
    tests: { matched: [], unmatched: [] },
  };
}

/** Whether the conditions in a request are ones this release's rule language takes. */
function conditions(request: PreviewRequest, d: PreviewJobDeps): Wdc1Rule["match"] | null {
  const sha = d.fields_sha256 ?? FIELDS_SHA256;
  const body = probe(request.match, sha);
  const v = validateRule(body, {
    table: d.table ?? FIELD_TABLE,
    fields_sha256: sha,
    pack: false,
    read_calls_on: d.read_calls_on ?? false,
  });
  if (isWdcRefusal(v)) return null;
  const parsed = Wdc1Rule.safeParse(body);
  return parsed.success ? parsed.data.match : null;
}

export async function runPreviewJob(d: PreviewJobDeps): Promise<PreviewOutcome> {
  const signal = d.signal;
  if (signal?.aborted) return { kind: "stopped" };
  const now = d.clock();
  let listed: Awaited<ReturnType<PreviewStore["listPreviewRequests"]>>;
  try {
    listed = await awaitWithAbort(
      d.store.listPreviewRequests(now.getTime() - REQUEST_WINDOW_MS, now.getTime() + REQUEST_WINDOW_MS, {
        keepPartial: true,
        ...(signal === undefined ? {} : { signal }),
      }),
      signal,
    );
  } catch (error) {
    if (signal?.aborted) return { kind: "stopped" };
    throw error;
  }
  if (signal?.aborted) return { kind: "stopped" };
  if (listed.truncated) d.log.warn("preview.requests.incomplete", { ...listed.failure });
  if (listed.failure && listed.ids.length === 0) return wait(d, "unreadable");
  if (listed.ids.length === 0) {
    d.log.info("preview.idle", {});
    return { kind: "idle" };
  }
  const all: QueuedPreview[] = [];
  for (const id of listed.ids.slice(-MAX_CANDIDATES)) {
    if (signal?.aborted) return { kind: "stopped" };
    try {
      const request = await awaitWithAbort(d.store.getPreviewRequest(id, signal), signal);
      if (signal?.aborted) return { kind: "stopped" };
      if (request !== null) all.push({ id, request });
    } catch {
      if (signal?.aborted) return { kind: "stopped" };
      d.log.warn("preview.request.refused", { why: "unreadable" });
    }
  }
  // A preview already written for a key settles every request for it.
  const written = new Set<string>();
  for (const q of all) {
    if (signal?.aborted) return { kind: "stopped" };
    try {
      if ((await awaitWithAbort(d.store.getPreviewBytes(q.request.key, signal), signal)) !== null) {
        written.add(q.request.key);
      }
    } catch {
      if (signal?.aborted) return { kind: "stopped" };
      // Unreadable is not written: the request stays queued and is tried on the next run.
    }
  }
  if (signal?.aborted) return { kind: "stopped" };
  const queue = previewQueue(all, { instanceId: d.instanceId, now, written: (k) => written.has(k) });

  // The oldest request whose conditions are the ones its key names and this release can read.
  let chosen: { q: QueuedPreview; match: Wdc1Rule["match"] } | null = null;
  const checked = d.readCalls && queue.length ? { ...d, read_calls_on: await d.readCalls().catch(() => false) } : d;
  for (const q of queue) {
    if (signal?.aborted) return { kind: "stopped" };
    const match = conditions(q.request, checked);
    if (match === null || previewKey(match, d.fields_sha256 ?? FIELDS_SHA256) !== q.request.key) {
      d.log.warn("preview.request.refused", { why: "invalid" });
      continue;
    }
    chosen = { q, match };
    break;
  }
  if (chosen === null) {
    d.log.info("preview.idle", {});
    return { kind: "idle" };
  }

  // Held back while the watch needs the time. A guard that cannot be read holds it back too.
  const attack = await settle(awaitWithAbort(d.guards.underAttack(signal), signal));
  if (signal?.aborted) return { kind: "stopped" };
  if (attack !== false) return wait(d, attack === true ? "under_attack" : "unreadable");
  const behind = await settle(awaitWithAbort(d.guards.laneBehind(signal), signal));
  if (signal?.aborted) return { kind: "stopped" };
  if (behind !== false) return wait(d, behind === true ? "lane_behind" : "unreadable");

  const key = chosen.q.request.key;
  let file: PreviewFile;
  try {
    file = await backtest({
      match: chosen.match,
      fields_sha256: d.fields_sha256 ?? FIELDS_SHA256,
      keyed: d.keyed,
      now: now.getTime(),
      window_days: chosen.q.request.window_days ?? PREVIEW_DEFAULT_WINDOW,
      source: d.source,
      ...(d.table === undefined ? {} : { table: d.table }),
      ...(d.cpu_ms === undefined ? {} : { cpu_ms: d.cpu_ms }),
      ...(d.cpu_limit_ms === undefined ? {} : { cpu_limit_ms: d.cpu_limit_ms }),
      ...(signal === undefined ? {} : { signal }),
    });
  } catch {
    if (signal?.aborted) return { kind: "stopped" };
    d.log.warn("preview.failed", { key: logId("keyed_hash", key.slice(0, 32)) });
    return { kind: "failed", key };
  }
  // Yield one event-loop turn before starting publication so a pending OS termination signal is observed first.
  if (signal !== undefined) {
    await nextTurn();
    if (signal.aborted) return { kind: "stopped" };
  }

  // Backtesting completed cleanly before shutdown: allow an already-started idempotent write a bounded settle interval.
  const writeSettleMs = Math.max(0, d.write_settle_ms ?? PREVIEW_WRITE_SETTLE_MS);
  const writeCtl = new AbortController();
  let settleTimer: NodeJS.Timeout | null = null;
  const onStopDuringWrite = () => {
    if (settleTimer !== null || writeCtl.signal.aborted) return;
    settleTimer = setTimeout(() => {
      writeCtl.abort(new DOMException("Preview write settle window expired", "AbortError"));
    }, writeSettleMs);
  };
  signal?.addEventListener("abort", onStopDuringWrite, { once: true });
  try {
    const how = await awaitWithAbort(d.store.putPreviewOnce(key, previewBytes(file), writeCtl.signal), writeCtl.signal);
    d.log.info("preview.written", {
      key: logId("keyed_hash", key.slice(0, 32)),
      days: file.days.length,
      unread: file.unread,
      estimated: file.estimated,
      matched_now: file.now,
      outcome: how,
    });
    return { kind: "written", key };
  } catch {
    if (signal?.aborted) return { kind: "stopped" };
    d.log.warn("preview.failed", { key: logId("keyed_hash", key.slice(0, 32)) });
    return { kind: "failed", key };
  } finally {
    signal?.removeEventListener("abort", onStopDuringWrite);
    if (settleTimer !== null) clearTimeout(settleTimer);
  }
}

async function settle(p: Promise<boolean | null>): Promise<boolean | null> {
  try {
    return await p;
  } catch {
    return null;
  }
}

function wait(d: PreviewJobDeps, why: PreviewWait): PreviewOutcome {
  d.log.info("preview.waiting", { why });
  return { kind: "waiting", why };
}
