import { gunzipSync } from "node:zlib";
import { z } from "zod";
import {
  admissionKey,
  EVENT_OUTCOME_MAX_BYTES,
  EVENT_WORK_INDEX,
  EVENT_WORK_MAX_BYTES,
  type EventOutcome,
  EventWorkIndex,
  outcomeKeyOf,
  readAdmission,
  readOutcome,
  workIndexFloor,
  workIndexTime,
} from "../lane/event-outcome.js";
import { cycleHourPath, cycleId, parseReceipt } from "../lane/receipt.js";
import { awsHttpStatus, StateError } from "../state/errors.js";
import type { StateStore } from "../state/s3.js";
import { laneStateReads } from "./lane-store.js";

type Store = ReturnType<typeof laneStateReads>;
const HOUR_MS = 3_600_000;
const PAGE_BATCHES = 10;
const ARCHIVE_HOURS = 30 * 24;
const MAX_INDEX_BYTES = 2_048;
const IdentityFields = /^(\d{12})\/(trail|image)\/(.+)$/;

export interface EventOutcomeRow {
  readonly id: string;
  readonly account: string;
  readonly acceptedMs: number | null;
  readonly outcome: EventOutcome | null;
}

export interface EventOutcomePage {
  readonly rows: readonly EventOutcomeRow[];
  readonly before: string | null;
}

function invalid(): StateError {
  return new StateError("STATE_OBJECT_INVALID", "Invalid live event index");
}

async function optionalBytes(store: Store, key: string, maxBytes: number): Promise<Uint8Array | null> {
  try {
    return await store.bytes(key, maxBytes);
  } catch (error) {
    if (awsHttpStatus(error) !== 403) throw error;
    // A scoped role can receive a 403 for a missing object. An exact listing can establish absence.
    const listed = await store.list(key, { maxPages: 1, maxKeys: 2 });
    if (listed.complete && listed.keys.length === 0) return null;
    throw error;
  }
}

function readIndex(bytes: Uint8Array | null): readonly string[] {
  if (bytes === null || bytes.byteLength > MAX_INDEX_BYTES) throw invalid();
  let data: unknown;
  try {
    data = JSON.parse(Buffer.from(bytes).toString("utf8"));
  } catch {
    throw invalid();
  }
  const index = EventWorkIndex.safeParse(data);
  if (!index.success) throw invalid();
  return index.data.events;
}

async function readRow(store: Store, id: string, nowMs: number): Promise<EventOutcomeRow | null> {
  const match = IdentityFields.exec(id);
  if (match?.[1] === undefined || match[3] === undefined) throw invalid();
  const key = admissionKey(id);
  const bytes = await optionalBytes(store, `${store.prefix}/${key}`, EVENT_WORK_MAX_BYTES);
  // An index is written before its admissions. A missing admission was never accepted.
  if (bytes === null) return null;
  const admission = readAdmission(bytes, key);
  if (admission.accepted_ms > nowMs) throw invalid();
  const terminal = await optionalBytes(store, `${store.prefix}/${outcomeKeyOf(id)}`, EVENT_OUTCOME_MAX_BYTES);
  return {
    id: match[3],
    account: match[1],
    acceptedMs: admission.accepted_ms,
    outcome: terminal === null ? null : readOutcome(terminal, id),
  };
}

const legacyEvent = z.looseObject({
  v: z.literal(1),
  event: z.looseObject({
    account: z.string().regex(/^\d{12}$/),
    detail: z.looseObject({ eventID: z.string().regex(/^[0-9a-f-]{36}$/) }),
  }),
});

async function historicalRows(store: Store, hourMs: number, nowMs: number): Promise<readonly EventOutcomeRow[]> {
  const hour = cycleHourPath(cycleId(hourMs, "00000000"));
  const dir = `${store.prefix}/lane/receipts/${hour}/`;
  const receipts = await store.list(dir, { maxPages: 4 });
  if (!receipts.complete) throw invalid();
  const keys = receipts.keys
    .filter((key) => key.startsWith(dir) && key.endsWith(".json"))
    .sort()
    .reverse();
  let persisted = false;
  for (let i = 0; i < keys.length && !persisted; i += 8) {
    const batch = await Promise.all(
      keys.slice(i, i + 8).map(async (key) => {
        const bytes = await store.bytes(key, 2 * 1024 * 1024);
        const receipt = bytes === null ? null : parseReceipt(Buffer.from(bytes).toString("utf8"));
        if (receipt === null) throw invalid();
        return receipt;
      }),
    );
    persisted = batch.some((receipt) => receipt.persisted > 0);
  }
  if (!persisted) return [];
  const archive = `${store.prefix}/events/${hour}/`;
  const files = await store.list(archive, { maxPages: 72 });
  if (!files.complete) throw invalid();
  const rows = new Map<string, EventOutcomeRow>();
  const caps = { input: 2 * 1024 * 1024, output: 4 * 1024 * 1024 };
  for (const key of files.keys
    .filter((k) => k.startsWith(archive) && k.endsWith(".ndjson.gz"))
    .sort()
    .slice(-PAGE_BATCHES)) {
    const archived = await store.bytes(key, caps.input);
    if (archived === null) throw invalid();
    try {
      for (const line of gunzipSync(archived, { maxOutputLength: caps.output })
        .toString("utf8")
        .trimEnd()
        .split("\n")) {
        const parsed = legacyEvent.parse(JSON.parse(line));
        const { account, detail } = parsed.event;
        rows.set(`${account}/${detail.eventID}`, { id: detail.eventID, account, acceptedMs: null, outcome: null });
      }
    } catch {
      throw invalid();
    }
  }
  const archived = [...rows.values()];
  const historical: EventOutcomeRow[] = [];
  for (let i = 0; i < archived.length; i += 8) {
    const batch = await Promise.all(
      archived.slice(i, i + 8).map(async (row) => ({
        row,
        admitted: await readRow(store, `${row.account}/trail/${row.id}`, nowMs),
      })),
    );
    for (const { row, admitted } of batch) if (admitted === null) historical.push(row);
  }
  return historical;
}

export async function readEventOutcomePage(
  state: Pick<StateStore, "prefix" | "listKeys" | "getBytes">,
  nowMs: number,
  before: string | null,
): Promise<EventOutcomePage> {
  const store = laneStateReads(state);
  const hourMs = Math.floor(nowMs / HOUR_MS) * HOUR_MS;
  const oldestArchive = hourMs - (ARCHIVE_HOURS - 1) * HOUR_MS;
  const archiveMatch = before?.match(/^archive-(\d{1,15})$/);
  if (archiveMatch?.[1] !== undefined) {
    const at = Number(archiveMatch[1]);
    if (at > hourMs || at < oldestArchive || at % HOUR_MS !== 0) throw invalid();
    return {
      rows: await historicalRows(store, at, nowMs),
      before: at > oldestArchive ? `archive-${at - HOUR_MS}` : null,
    };
  }
  const root = `${store.prefix}/${EVENT_WORK_INDEX}`;
  const cursor = before !== null && workIndexTime(before) !== null ? before : null;
  const floor = workIndexFloor(nowMs);
  const startAfter = cursor !== null && cursor > floor ? cursor : floor;
  const listed = await store.list(root, {
    maxPages: 1,
    maxKeys: PAGE_BATCHES + 1,
    startAfter: `${root}${startAfter}`,
  });
  if (!listed.complete && listed.keys.length !== PAGE_BATCHES + 1) throw invalid();
  const keys = listed.keys
    .map((key) => {
      const name = key.slice(root.length);
      const at = workIndexTime(name);
      if (!key.startsWith(root) || at === null || at > nowMs || (cursor !== null && name <= cursor)) throw invalid();
      return name;
    })
    .sort();
  const chosen = keys.slice(0, PAGE_BATCHES);
  const indices = await Promise.all(
    chosen.map(async (batch) => readIndex(await store.bytes(`${root}${batch}`, MAX_INDEX_BYTES))),
  );
  const ids = new Set(indices.flat());
  const rows: EventOutcomeRow[] =
    keys.length === 0 && cursor === null ? [...(await historicalRows(store, hourMs, nowMs))] : [];
  const events = [...ids];
  for (let i = 0; i < events.length; i += 8) {
    const batch = await Promise.all(events.slice(i, i + 8).map((id) => readRow(store, id, nowMs)));
    for (const row of batch) if (row !== null) rows.push(row);
  }
  const oldest = workIndexTime(chosen.at(-1) ?? "");
  const archiveHour = oldest === null ? hourMs - HOUR_MS : Math.floor(oldest / HOUR_MS) * HOUR_MS;
  const archive =
    archiveHour >= oldestArchive && (oldest !== null || rows.length > 0) ? `archive-${archiveHour}` : null;
  return {
    rows: rows.sort((a, b) => (a.acceptedMs ?? 0) - (b.acceptedMs ?? 0) || a.id.localeCompare(b.id)),
    before: keys.length > PAGE_BATCHES ? (chosen.at(-1) ?? null) : archive,
  };
}
