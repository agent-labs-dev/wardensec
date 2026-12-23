// The preview's reads of stored history: the newest snapshot of a UTC day, and the day's event objects, each streamed
// so a day is never held whole beside the next one.

import { setImmediate as nextTurn } from "node:timers/promises";
import { gunzipSync } from "node:zlib";
import type { Json } from "../authority/kernel/strictjson.js";
import { parseUnknown } from "../json/parse.js";
import type { EventRecord } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { RunId } from "../model/primitives.js";
import { callKind, type ReadKind, verifiedReadCalls } from "../model/read-calls.js";
import { type EventContext, eventIdsSha256, normaliseCloudTrailRecord } from "../normalise/events.js";
import { awaitWithAbort, type EvidenceDay, type PreviewDay, type PreviewSource } from "../rules/custom/preview.js";
import type { StateStore } from "../state/s3.js";

const DAY_MS = 86_400_000;
// A month of hourly runs can leave over 11,000 objects, including each run's sidecars.
const RUN_LIST_PAGES = 32;
// One drained batch is far below this; it bounds an object a hostile flood made large.
export const PREVIEW_OBJECT_MAX_BYTES = 64 * 1024 * 1024;
const EVENT_KEY = /^events\/\d{4}\/\d{2}\/\d{2}\/\d{2}\/\d{8}T\d{6}Z-[0-9a-f]{8}-\d{1,6}\.ndjson\.gz$/;
const ACCOUNT = /^\d{12}$/;

/** The state store's reads the source needs (StateStore satisfies it). */
export interface PreviewStateReads extends Partial<Pick<StateStore, "getManifest" | "getSnapshot">> {
  /** The prefix the lane's objects sit under: the wardensec path, then the install's own. */
  readonly prefix: string;
  listRunsSince(
    sinceMs: number,
    maxKeys?: number,
    signal?: AbortSignal,
    maxPages?: number,
  ): Promise<{ runs: readonly { run_id: RunId; manifest: boolean }[]; truncated: boolean }>;
  getBaselineSnapshot(
    runId: RunId,
    pin?: undefined,
    signal?: AbortSignal,
  ): Promise<{ evidence: readonly EvidenceRecord[] } | null>;
  listKeys(
    dir: string,
    opts?: { maxPages?: number; keepPartial?: true; signal?: AbortSignal },
  ): Promise<{ keys: string[]; complete: boolean }>;
  getBytes(key: string, maxBytes?: number, signal?: AbortSignal): Promise<Uint8Array | null>;
}

export interface PreviewSourceOptions {
  readonly state: PreviewStateReads;
  readonly events: EventContext;
  /** The time the run ULIDs are read against (injected for tests). */
  readonly ulidTimeMs: (id: string) => number;
  /** The window's first day, in ms: runs are listed from here once. */
  readonly sinceMs: number;
  /** Optional cancellation signal applied to all history reads from this source. */
  readonly signal?: AbortSignal;
}

function combineSignals(a: AbortSignal | undefined, b: AbortSignal | undefined): AbortSignal | undefined {
  if (a === undefined) return b;
  if (b === undefined || a === b) return a;
  return AbortSignal.any([a, b]);
}

export function stateSource(o: PreviewSourceOptions): PreviewSource {
  let runs: Promise<{ id: string; at: number }[]> | null = null;
  const listing = (signal?: AbortSignal): Promise<{ id: string; at: number }[]> => {
    signal?.throwIfAborted();
    if (runs === null) {
      const pending = o.state.listRunsSince(o.sinceMs, 1000, signal, RUN_LIST_PAGES).then((listing) => {
        if (listing.truncated) throw new Error("the run snapshot listing reached its read limit");
        return listing.runs
          .filter((x) => x.manifest)
          .map((x) => ({ id: x.run_id as string, at: o.ulidTimeMs(x.run_id) }))
          .sort((a, b) => b.at - a.at);
      });
      runs = pending.catch((error) => {
        runs = null;
        throw error;
      });
    }
    return awaitWithAbort(runs, signal);
  };

  return {
    async evidence(day: PreviewDay, callSignal?: AbortSignal): Promise<EvidenceDay | null> {
      const signal = combineSignals(o.signal, callSignal);
      signal?.throwIfAborted();
      const inDay = (await listing(signal)).filter((r) => r.at >= day.at && r.at < day.at + DAY_MS);
      // The newest run of the day whose snapshot reads; an older one stands in for one that does not.
      for (const r of inDay) {
        signal?.throwIfAborted();
        let snap: { evidence: readonly EvidenceRecord[] } | null = null;
        try {
          snap = await awaitWithAbort(o.state.getBaselineSnapshot(r.id as RunId, undefined, signal), signal);
        } catch (error) {
          if (signal?.aborted) throw error;
          snap = null;
        }
        signal?.throwIfAborted();
        if (snap === null) continue;
        const evidence = snap.evidence;
        return { at: new Date(r.at).toISOString(), records: each(evidence) };
      }
      if (inDay.length > 0) throw new Error("the day's snapshots could not be read");
      return null;
    },

    async events(
      day: PreviewDay,
      callSignal?: AbortSignal,
      calls: readonly string[] = [],
    ): Promise<AsyncIterable<EventRecord> | Iterable<EventRecord> | null> {
      const signal = combineSignals(o.signal, callSignal);
      const required = new Set(calls.map(callKind).filter((k): k is ReadKind => k === "sign" || k === "object_data"));
      if (required.size) return streamDay(o.state, await listing(signal), day, required, signal);
      const keys: string[] = [];
      for (let h = 0; h < 24; h += 1) {
        signal?.throwIfAborted();
        const d = new Date(day.at + h * 3_600_000).toISOString();
        const dir = `${o.state.prefix}/events/${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/`;
        const got = await awaitWithAbort(
          o.state.listKeys(dir, { maxPages: 20, keepPartial: true, ...(signal === undefined ? {} : { signal }) }),
          signal,
        );
        signal?.throwIfAborted();
        // An hour not listed whole proves nothing about the day.
        if (!got.complete) throw new Error("an hour of event objects could not be listed whole");
        keys.push(...got.keys.filter((k) => EVENT_KEY.test(k.slice(o.state.prefix.length + 1))).sort());
      }
      if (keys.length === 0) return null;
      return objects(o, keys, signal);
    },
  };
}

// Lane objects omit signing and object calls. Read overlapping full snapshots in time order
// and accept a day only when the observed intervals join, without counting the overlap twice.
async function streamDay(
  store: PreviewStateReads,
  runs: readonly { id: string; at: number }[],
  day: PreviewDay,
  required: ReadonlySet<ReadKind>,
  signal?: AbortSignal,
): Promise<readonly EventRecord[] | null> {
  if (!store.getManifest || !store.getSnapshot) return null;
  const end = day.at + DAY_MS;
  let through = day.at;
  const events = new Map<string, EventRecord>();
  for (const run of [...runs].reverse()) {
    if (run.at < day.at || run.at > end + 26 * 3_600_000) continue;
    signal?.throwIfAborted();
    const m = await awaitWithAbort(store.getManifest(run.id as RunId, signal), signal);
    if (!m || m.run_id !== run.id || m.profile !== "full" || m.state === "FAILED" || !m.coverage.event_reads?.length)
      continue;
    const { event_reads, regions_by_account, receipts } = m.coverage;
    const available = verifiedReadCalls(event_reads, receipts, regions_by_account);
    if ([...required].some((k) => !available.includes(k))) continue;
    const from = Math.max(...event_reads.map((r) => Date.parse(r.from)));
    const to = Math.min(...event_reads.map((r) => Date.parse(r.to)));
    if (from > through || to <= through) continue;
    const snapshot = await awaitWithAbort(store.getSnapshot(m.run_id), signal);
    if (
      !snapshot ||
      snapshot.run_id !== m.run_id ||
      snapshot.instance_id !== m.instance_id ||
      snapshot.events.length !== m.event_count ||
      eventIdsSha256(snapshot.events) !== m.event_ids_sha256
    )
      continue;
    for (const e of snapshot.events) {
      const at = Date.parse(e.time);
      if (at >= day.at && at < end && at >= from && at <= to) events.set(e.tid, e);
    }
    through = to;
    if (through >= end) break;
  }
  if (through < end) return null;
  return [...events.values()].sort((a, b) => a.time.localeCompare(b.time) || a.tid.localeCompare(b.tid));
}

// A snapshot's records handed on one at a time, each let go from the list as it is passed.
function* each(records: readonly EvidenceRecord[]): Generator<EvidenceRecord> {
  const list = records as EvidenceRecord[];
  for (let i = 0; i < list.length; i += 1) {
    yield list[i] as EvidenceRecord;
    (list as (EvidenceRecord | undefined)[])[i] = undefined;
  }
}

const EVENT_YIELD_EVERY = 1024;

// The day's events: each object read, unzipped and parsed alone, its lines normalised the way the scanner normalises
// them. An object that cannot be read ends the day as unread; a line that is not an event is skipped.
async function* objects(
  o: PreviewSourceOptions,
  keys: readonly string[],
  signal?: AbortSignal,
): AsyncGenerator<EventRecord> {
  let parsed = 0;
  for (const key of keys) {
    signal?.throwIfAborted();
    const body = await awaitWithAbort(o.state.getBytes(key, PREVIEW_OBJECT_MAX_BYTES, signal), signal);
    signal?.throwIfAborted();
    if (body === null) throw new Error("an event object is missing");
    const text = gunzipSync(body, { maxOutputLength: PREVIEW_OBJECT_MAX_BYTES }).toString("utf8");
    for (const line of text.split("\n")) {
      signal?.throwIfAborted();
      if (line === "") continue;
      const rec = lineRecord(line, o.events);
      if (rec !== null) yield rec;
      if (signal !== undefined) {
        parsed += 1;
        if (parsed % EVENT_YIELD_EVERY === 0) {
          await nextTurn();
          signal.throwIfAborted();
        }
      }
    }
    if (signal !== undefined) {
      await nextTurn();
      signal.throwIfAborted();
    } else {
      await Promise.resolve();
    }
  }
}

// One object line: {v, queue, message_id, omitted, event: <envelope>}; only the envelope's account and detail are read.
function lineRecord(line: string, ectx: EventContext): EventRecord | null {
  let v: unknown;
  try {
    v = parseUnknown(line);
  } catch {
    return null;
  }
  if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
  const env = (v as Record<string, unknown>).event;
  if (env === null || typeof env !== "object" || Array.isArray(env)) return null;
  const account = (env as Record<string, unknown>).account;
  const detail = (env as Record<string, unknown>).detail;
  if (typeof account !== "string" || !ACCOUNT.test(account)) return null;
  if (detail === null || typeof detail !== "object" || Array.isArray(detail)) return null;
  const r = normaliseCloudTrailRecord(detail as Json, ectx);
  return r.ok ? r.record : null;
}
