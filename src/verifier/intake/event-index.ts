// The verifier's event index and the lane comparison.
//
// The index. Every authentic event the intake receives (authentic.ts) is kept as an entry, event id to SHA-256, in one
// object per minute under the verifier's own prefix (defend/intake/index/), which only the verifier role may write
// (the hub bucket policy's defend/* statement and SCP Wardensec-Defend-Hub): the scanner can neither add an entry
// nor remove one. Objects are written once (If-None-Match: *); a second run in the same minute writes the next
// sequence number. The body is the kernel's canonical JSON, entries sorted by account then id, so one minute's
// events have one text.
//
// The lane comparison. Once a minute is older than the lane's delivery horizon, every id the index holds for it must
// be in the lane's persisted objects (events/, or lane/rejects/ by the body's hash, since a lane reject also reached
// the lane). An id that is in neither is LANE_SUPPRESSED (critical): an event AWS delivered to the hub bus that the
// lane never kept, which is what a selective silencing of the lane looks like. A lane read that fails or runs out of
// budget vouches for nothing: the minute stays unchecked and is tried again (proof or silence).
//
// Nothing here logs or returns a field of an event beyond its closed shapes (account, region, id, name, time, hash).

import { gunzipSync } from "node:zlib";
import { canon } from "../../authority/kernel/canon.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { ACCOUNT, type AuthenticEvent, bodySha256, EVENT_ID, REGION } from "./authentic.js";

// Keys here are relative to the install's state prefix, which the S3 adapters (intake/index.ts) add.
/** The verifier's own prefix for the intake. */
export const INTAKE_ROOT = "defend/intake/";
export const INDEX_ROOT = `${INTAKE_ROOT}index/`;
export const CURSOR_KEY = `${INTAKE_ROOT}cursor.json`;
export const SUPPRESSED_ROOT = `${INTAKE_ROOT}suppressed/`;

const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;
/** Writes in one minute: a retried invocation takes the next number; more than this is a fault, never an overwrite. */
export const INDEX_SEQ_MAX = 16;
/** Entries in one object; a run receives far fewer (index.ts bounds it). */
export const INDEX_MAX_ENTRIES = 20_000;
/** The lane drain's delivery bound (trail-stream LANE_DELIVERY_BOUND_MINUTES) plus one drain cycle and skew. */
export const LANE_HORIZON_MS = 30 * MINUTE_MS;
/** How long before a checked minute the lane's objects are read from: the drain's clock against the intake's. */
export const LANE_SKEW_MS = 5 * MINUTE_MS;
/** One lane object, gunzipped (the drain's own cap). */
export const LANE_OBJECT_MAX_BYTES = 64 * 1024 * 1024;
/** Lane objects read in one refresh; past it the read is partial and vouches for nothing. */
export const LANE_MAX_OBJECTS_PER_REFRESH = 2_000;

export interface IndexEntry {
  readonly account: string;
  readonly region: string;
  readonly event_id: string;
  readonly event_name: string;
  readonly event_time: string;
  readonly sha256: string;
  /**
   * The record's own event source and whether its call succeeded, so a reader can require a kept body only for a
   * call that could prove something: a failed call, or another service's same-named one, proves nothing and its
   * body is never kept. Absent on an entry written before they were carried: such an entry is read as before, so
   * proof is still required of it.
   */
  readonly event_source?: string;
  readonly ok?: boolean;
}

export function entryOf(e: AuthenticEvent): IndexEntry {
  const err = e.detail.errorCode;
  return {
    account: e.account,
    region: e.region,
    event_id: e.event_id,
    event_name: e.event_name,
    event_time: e.event_time,
    sha256: e.sha256,
    event_source: e.event_source,
    ok: err === undefined || err === null,
  };
}

export const refOf = (e: { readonly account: string; readonly event_id: string }): string =>
  `${e.account}:${e.event_id}`;

/**
 * Whether a judgement over the index must hold this entry's kept body: only a successful call from the service
 * judged can prove anything, so a failed call or another service's same-named one never holds a judgement up.
 * An entry written before the source and success were carried could be either, so proof is still required of it.
 */
export function entryRequiresProof(e: IndexEntry, source: string): boolean {
  return e.ok !== false && (e.event_source === undefined || e.event_source === source);
}

// ---- keys -------------------------------------------------------------------------------------------------------------

const pad = (n: number, w = 2): string => String(n).padStart(w, "0");

/** The minute's start, epoch milliseconds. */
export const floorMinute = (ms: number): number => Math.floor(ms / MINUTE_MS) * MINUTE_MS;

/** `2026-10-22T10:03Z`. */
export function minuteName(ms: number): string {
  return `${new Date(floorMinute(ms)).toISOString().slice(0, 16)}Z`;
}

function hourPath(ms: number): string {
  const d = new Date(ms);
  return `${d.getUTCFullYear()}/${pad(d.getUTCMonth() + 1)}/${pad(d.getUTCDate())}/${pad(d.getUTCHours())}/`;
}

export function indexKey(minuteMs: number, seq: number): string {
  return `${INDEX_ROOT}${hourPath(minuteMs)}${pad(new Date(minuteMs).getUTCMinutes())}-${pad(seq)}.json`;
}

export function suppressedKey(minuteMs: number): string {
  return `${SUPPRESSED_ROOT}${hourPath(minuteMs)}${pad(new Date(minuteMs).getUTCMinutes())}.json`;
}

const INDEX_KEY = /^defend\/intake\/index\/(\d{4})\/(\d{2})\/(\d{2})\/(\d{2})\/(\d{2})-(\d{2})\.json$/;

/** The minute an index key is for, or null when the key is not one. */
export function minuteOfIndexKey(key: string): number | null {
  const m = INDEX_KEY.exec(key);
  if (m === null) return null;
  const ms = Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:00Z`);
  return Number.isNaN(ms) || indexKey(ms, Number(m[6])) !== key ? null : ms;
}

function hourPrefixes(root: string, fromMs: number, toMs: number): string[] {
  const out: string[] = [];
  for (let t = Math.floor(fromMs / HOUR_MS) * HOUR_MS; t <= toMs; t += HOUR_MS) out.push(`${root}${hourPath(t)}`);
  return out;
}

// ---- ports -----------------------------------------------------------------------------------------------------------

export type PutOutcome = "ok" | "exists" | "conflict";
export type SwapOutcome = "ok" | "changed" | "absent" | "conflict";

/** The state bucket as the intake uses it, keys relative to the install's prefix: write-once and If-Match puts, gets, listing. */
export interface IntakeStore {
  putIfAbsent(key: string, body: string): Promise<PutOutcome>;
  putIfMatch(key: string, body: string, etag: string): Promise<SwapOutcome>;
  /** The object's text and ETag, or null when there is no such key. */
  get(key: string): Promise<{ readonly text: string; readonly etag: string } | null>;
  /** Every key under the prefix. */
  list(prefix: string): Promise<readonly string[]>;
}

/** The lane drain's objects (read only). */
export interface LaneReader {
  list(prefix: string): Promise<readonly string[]>;
  get(key: string): Promise<Uint8Array>;
}

// A failed read is distinct from a missing object (null) and an empty listing.
async function tryRead<T extends object | null>(read: () => Promise<T>): Promise<T | "unread"> {
  try {
    return await read();
  } catch {
    return "unread";
  }
}

// ---- the index object ------------------------------------------------------------------------------------------------

const SHA256 = /^[0-9a-f]{64}$/;
const EVENT_NAME = /^[A-Za-z][A-Za-z0-9_]{0,127}$/;
const EVENT_SOURCE_SHAPE = /^[a-z0-9][a-z0-9.-]{0,120}\.amazonaws\.com$/;
const EVENT_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const MINUTE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}Z$/;

function byRef(a: IndexEntry, b: IndexEntry): number {
  return a.account < b.account ? -1 : a.account > b.account ? 1 : a.event_id < b.event_id ? -1 : 1;
}

/** One minute's object: canonical, entries de-duplicated by account and id, sorted. */
export function serialiseIndex(minuteMs: number, entries: readonly IndexEntry[]): string {
  const seen = new Map<string, IndexEntry>();
  for (const e of entries) if (!seen.has(refOf(e))) seen.set(refOf(e), e);
  const sorted = [...seen.values()].sort(byRef).map((e) => ({ ...e }));
  const text = canon({ v: 1, minute: minuteName(minuteMs), events: sorted });
  if (parseIndex(text) === null) throw new Error("Invalid event index");
  return text;
}

type Obj = { readonly [k: string]: Json };
const isObj = (v: Json | undefined): v is Obj => v !== null && typeof v === "object" && !Array.isArray(v);
const keysAre = (o: Obj, keys: readonly string[]): boolean => {
  const k = Object.keys(o).sort();
  return k.length === keys.length && [...keys].sort().every((x, i) => x === k[i]);
};

const matches = (value: Json | undefined, pattern: RegExp): boolean => typeof value === "string" && pattern.test(value);

/** A minute's object read back: null for anything that is not exactly what serialiseIndex writes. */
export function parseIndex(text: string): { readonly minute: string; readonly events: readonly IndexEntry[] } | null {
  const p = parseStrict(text);
  if (!p.ok || !isObj(p.value) || !keysAre(p.value, ["v", "minute", "events"])) return null;
  const { v, minute, events } = p.value;
  if (v !== 1 || typeof minute !== "string" || !MINUTE.test(minute) || !Array.isArray(events)) return null;
  if (events.length > INDEX_MAX_ENTRIES) return null;
  const out: IndexEntry[] = [];
  const ENTRY_KEYS = ["account", "region", "event_id", "event_name", "event_time", "sha256"] as const;
  for (const e of events as readonly Json[]) {
    // An entry written before the source and success were carried has the six keys alone; nothing else is an entry.
    if (!isObj(e) || !(keysAre(e, ENTRY_KEYS) || keysAre(e, [...ENTRY_KEYS, "event_source", "ok"]))) return null;
    const ok =
      matches(e.account, ACCOUNT) &&
      matches(e.region, REGION) &&
      matches(e.event_id, EVENT_ID) &&
      matches(e.event_name, EVENT_NAME) &&
      matches(e.event_time, EVENT_TIME) &&
      matches(e.sha256, SHA256) &&
      (e.event_source === undefined || matches(e.event_source, EVENT_SOURCE_SHAPE)) &&
      (e.ok === undefined || typeof e.ok === "boolean");
    if (!ok) return null;
    out.push(e as unknown as IndexEntry);
  }
  return { minute, events: out };
}

/** Writes one minute's object once. The key written, or null when every sequence number is taken or a put failed. */
export async function writeIndex(
  store: IntakeStore,
  minuteMs: number,
  entries: readonly IndexEntry[],
): Promise<string | null> {
  const body = serialiseIndex(minuteMs, entries);
  for (let seq = 0; seq < INDEX_SEQ_MAX; seq++) {
    const key = indexKey(minuteMs, seq);
    let r: PutOutcome;
    try {
      r = await store.putIfAbsent(key, body);
    } catch {
      return null;
    }
    if (r === "ok") return key;
    if (r === "conflict") return null;
  }
  return null;
}

export type IndexRead =
  | { readonly complete: true; readonly entries: ReadonlyMap<string, IndexEntry> }
  | { readonly complete: false; readonly why: "list_failed" | "get_failed" | "unparsed" | "partial" };

/** Every entry the index holds for minutes in [fromMs, toMs], by account:id. */
export async function readIndex(
  store: IntakeStore,
  fromMs: number,
  toMs: number,
  selection?: {
    readonly locations: Map<string, string>;
    readonly keep?: (e: IndexEntry) => boolean;
    readonly maxObjects?: number;
    readonly maxEntries?: number;
  },
): Promise<IndexRead> {
  const lo = floorMinute(fromMs);
  const hi = floorMinute(toMs);
  const entries = new Map<string, IndexEntry>();
  let remaining = selection?.maxObjects ?? Number.POSITIVE_INFINITY;
  for (const prefix of hourPrefixes(INDEX_ROOT, lo, hi)) {
    const keys = await tryRead(() => store.list(prefix));
    if (keys === "unread") return { complete: false, why: "list_failed" };
    for (const key of [...keys].sort()) {
      const at = minuteOfIndexKey(key);
      if (at === null || at < lo || at > hi) continue;
      if (remaining-- <= 0) return { complete: false, why: "partial" };
      const got = await tryRead(() => store.get(key));
      if (got === "unread" || got === null) return { complete: false, why: "get_failed" };
      const parsed = parseIndex(got.text);
      if (parsed === null || parsed.minute !== minuteName(at)) return { complete: false, why: "unparsed" };
      for (const e of parsed.events) {
        if (selection?.keep && !selection.keep(e)) continue;
        const ref = refOf(e);
        const prior = entries.get(ref);
        if (prior) {
          if (selection && prior.sha256 !== e.sha256) return { complete: false, why: "partial" };
          continue;
        }
        if (selection?.maxEntries !== undefined && entries.size >= selection.maxEntries)
          return { complete: false, why: "partial" };
        entries.set(ref, e);
        selection?.locations.set(ref, key);
      }
    }
  }
  return { complete: true, entries };
}

/** Whether the index holds this event with this hash (when a hash is given), looking in [fromMs, toMs]. */
export async function indexHolds(
  store: IntakeStore,
  ref: { readonly account: string; readonly event_id: string; readonly sha256?: string },
  fromMs: number,
  toMs: number,
): Promise<"held" | "absent" | "different" | "unread"> {
  const r = await readIndex(store, fromMs, toMs);
  if (!r.complete) return "unread";
  const e = r.entries.get(refOf(ref));
  if (e === undefined) return "absent";
  return ref.sha256 === undefined || ref.sha256 === e.sha256 ? "held" : "different";
}

// ---- the kept bodies ------------------------------------------------------------------------------------------
//
// Beside each index object, the bodies of the events LR-04's order clause replays (IAM mints and STS assumes,
// src/rules/clauses/LR-04.ts `fanoutReads`), exactly as delivered, under the same name below defend/intake/bodies/.
// A body proves nothing by being here: rewitness.ts counts one only when it is authentic again and its SHA-256 is the
// index's for that account:id, so a body written by anyone else, or altered, never counts. Written once, after the
// index and before any delete. Only successful calls are kept (the clause skips a failed one, and a failed assume
// costs a caller nothing, so it must not be able to fill the object). Past the byte cap the object says it is
// incomplete, the intake records how many it dropped and pages DEFEND_WITNESS_CAPPED, and a judgement over it says
// nothing (proof or silence) and raises the same code (rewitness.ts).

export const BODIES_ROOT = `${INTAKE_ROOT}bodies/`;
/** The bodies one object keeps at most, in UTF-8 bytes. */
export const BODIES_MAX_BYTES = 8 * 1024 * 1024;

/** The bodies object kept beside an index object. */
export function bodiesKeyOf(indexObjectKey: string): string | null {
  return minuteOfIndexKey(indexObjectKey) === null ? null : `${BODIES_ROOT}${indexObjectKey.slice(INDEX_ROOT.length)}`;
}

export function serialiseBodies(minuteMs: number, bodies: readonly string[]): string {
  const kept = bodies.slice(0, bodies.length - bodiesCapped(bodies));
  const text = canon({ v: 1, minute: minuteName(minuteMs), complete: kept.length === bodies.length, bodies: kept });
  if (parseBodies(text) === null) throw new Error("Invalid event bodies");
  return text;
}

export function parseBodies(
  text: string,
): { readonly minute: string; readonly complete: boolean; readonly bodies: readonly string[] } | null {
  const p = parseStrict(text);
  if (!p.ok || !isObj(p.value) || !keysAre(p.value, ["v", "minute", "complete", "bodies"])) return null;
  const { v, minute, complete, bodies } = p.value;
  if (v !== 1 || typeof minute !== "string" || !MINUTE.test(minute) || typeof complete !== "boolean") return null;
  if (!Array.isArray(bodies) || bodies.length > INDEX_MAX_ENTRIES) return null;
  if (!bodies.every((b) => typeof b === "string")) return null;
  return { minute, complete, bodies: bodies as readonly string[] };
}

/** How many of `bodies` serialiseBodies drops at the byte cap. */
export function bodiesCapped(bodies: readonly string[]): number {
  let bytes = 0;
  for (let i = 0; i < bodies.length; i++) {
    bytes += Buffer.byteLength(bodies[i] as string, "utf8");
    if (bytes > BODIES_MAX_BYTES) return bodies.length - i;
  }
  return 0;
}

/**
 * Writes the bodies beside the index object just written: the number the byte cap dropped (0 when all were kept), or
 * null when it could not write (nothing may be deleted then).
 */
export async function writeBodies(
  store: IntakeStore,
  indexObjectKey: string,
  bodies: readonly string[],
): Promise<number | null> {
  const key = bodiesKeyOf(indexObjectKey);
  const minute = minuteOfIndexKey(indexObjectKey);
  if (key === null || minute === null) return null;
  try {
    return (await store.putIfAbsent(key, serialiseBodies(minute, bodies))) === "ok" ? bodiesCapped(bodies) : null;
  } catch {
    return null;
  }
}

export type BodiesRead =
  | { readonly complete: true; readonly bodies: readonly string[] }
  | { readonly complete: false; readonly why: "list_failed" | "get_failed" | "unparsed" | "partial" };

/**
 * Every body kept for index minutes in [fromMs, toMs] that `keep` accepts (all when it is absent); the entry cap counts
 * only those. Incomplete when any object is unread, or `partial` when one was capped or the kept bodies pass the cap.
 */
export async function readBodies(
  store: IntakeStore,
  fromMs: number,
  toMs: number,
  keep?: (body: string) => boolean,
  /** Exact companion keys from readIndex. Unrelated minutes are never fetched. */
  selected?: ReadonlySet<string>,
): Promise<BodiesRead> {
  const lo = floorMinute(fromMs);
  const hi = floorMinute(toMs);
  const out: string[] = [];
  for (const prefix of hourPrefixes(BODIES_ROOT, lo, hi)) {
    const keys = await tryRead(async () =>
      selected ? [...selected].filter((k) => k.startsWith(prefix)) : store.list(prefix),
    );
    if (keys === "unread") return { complete: false, why: "list_failed" };
    for (const key of [...keys].sort()) {
      const at = minuteOfIndexKey(`${INDEX_ROOT}${key.slice(BODIES_ROOT.length)}`);
      if (!key.startsWith(BODIES_ROOT) || at === null || at < lo || at > hi) continue;
      const got = await tryRead(() => store.get(key));
      if (got === "unread" || got === null) return { complete: false, why: "get_failed" };
      const parsed = parseBodies(got.text);
      if (parsed === null || parsed.minute !== minuteName(at)) return { complete: false, why: "unparsed" };
      if (!parsed.complete) return { complete: false, why: "partial" };
      for (const b of parsed.bodies) if (keep === undefined || keep(b)) out.push(b);
      if (out.length > INDEX_MAX_ENTRIES) return { complete: false, why: "partial" };
    }
  }
  return { complete: true, bodies: out };
}

// ---- the cursor ------------------------------------------------------------------------------------------------------

/** The last minute the lane comparison has checked, inclusive, and the ETag to swap it by. */
export interface Cursor {
  readonly checked_through_ms: number;
  readonly etag: string | null;
}

export async function readCursor(store: IntakeStore): Promise<Cursor | null | "unread"> {
  const got = await tryRead(() => store.get(CURSOR_KEY));
  if (got === "unread" || got === null) return got;
  const p = parseStrict(got.text);
  if (!p.ok || !isObj(p.value) || !keysAre(p.value, ["v", "checked_through"])) return "unread";
  const at = p.value.checked_through;
  if (p.value.v !== 1 || typeof at !== "string" || !MINUTE.test(at)) return "unread";
  const ms = Date.parse(`${at.slice(0, 16)}:00Z`);
  return Number.isNaN(ms) ? "unread" : { checked_through_ms: ms, etag: got.etag };
}

export async function writeCursor(store: IntakeStore, prev: Cursor | null, throughMs: number): Promise<boolean> {
  const body = canon({ v: 1, checked_through: minuteName(throughMs) });
  try {
    const r =
      prev === null || prev.etag === null
        ? await store.putIfAbsent(CURSOR_KEY, body)
        : await store.putIfMatch(CURSOR_KEY, body, prev.etag);
    return r === "ok";
  } catch {
    return false;
  }
}

// ---- the lane's ids --------------------------------------------------------------------------------------------------

const LANE_EVENTS = /^events\/\d{4}\/\d{2}\/\d{2}\/\d{2}\/(\d{8}T\d{6}Z)-[0-9a-f]{8}-\d{1,6}\.ndjson\.gz$/;
const LANE_REJECTS = /^lane\/rejects\/\d{4}\/\d{2}\/\d{2}\/\d{2}\/(\d{8}T\d{6}Z)-[0-9a-f]{8}-\d{1,6}\.ndjson\.gz$/;
const B64 = /^[A-Za-z0-9+/]*={0,2}$/;

function stampMs(stamp: string): number {
  return Date.parse(
    `${stamp.slice(0, 4)}-${stamp.slice(4, 6)}-${stamp.slice(6, 8)}T${stamp.slice(9, 11)}:${stamp.slice(11, 13)}:${stamp.slice(13, 15)}Z`,
  );
}

interface LaneObjectIds {
  readonly at: number;
  /** account:id of each kept event. */
  readonly refs: readonly string[];
  /** SHA-256 of each rejected body. */
  readonly rejectHashes: readonly string[];
}

/** One events/ line's account:id, or null when the line is not one. */
function laneRef(line: string): string | null {
  const p = parseStrict(line);
  if (!p.ok || !isObj(p.value)) return null;
  const ev = p.value.event;
  if (!isObj(ev)) return null;
  const d = ev.detail;
  if (typeof ev.account !== "string" || !ACCOUNT.test(ev.account) || !isObj(d)) return null;
  return typeof d.eventID === "string" && EVENT_ID.test(d.eventID) ? `${ev.account}:${d.eventID}` : null;
}

/** One lane/rejects/ line's body hash, or null when the line is not one. */
function rejectHash(line: string): string | null {
  const p = parseStrict(line);
  if (!p.ok || !isObj(p.value)) return null;
  const b = p.value.body_b64;
  if (typeof b !== "string" || !B64.test(b)) return null;
  return bodySha256(Buffer.from(b, "base64").toString("utf8"));
}

async function laneLines(lane: LaneReader, key: string): Promise<string[]> {
  const body = await lane.get(key);
  return gunzipSync(body, { maxOutputLength: LANE_OBJECT_MAX_BYTES }).toString("utf8").split("\n");
}

/**
 * Live use check: every envelope the lane kept in events/ objects stamped in [fromMs, toMs], using the original
 * queue body when stored and re-serialising the event otherwise.
 * The caller counts one only when its SHA-256 is the index's for its account:id (the lane's word is never taken on its
 * own). Incomplete when a list or read fails or the object budget runs out.
 */
export async function readLaneEnvelopes(
  lane: LaneReader,
  fromMs: number,
  toMs: number,
): Promise<{ readonly complete: true; readonly bodies: readonly string[] } | { readonly complete: false }> {
  const bodies: string[] = [];
  let budget = LANE_MAX_OBJECTS_PER_REFRESH;
  const root = "events/";
  for (const prefix of hourPrefixes(root, fromMs, toMs)) {
    const keys = await tryRead(() => lane.list(prefix));
    if (keys === "unread") return { complete: false };
    for (const key of [...keys].sort()) {
      const m = LANE_EVENTS.exec(key);
      if (m === null || !key.startsWith(prefix)) continue;
      const at = stampMs(m[1] as string);
      if (Number.isNaN(at) || at < fromMs || at > toMs) continue;
      if (budget-- <= 0) return { complete: false };
      const lines = await tryRead(() => laneLines(lane, key));
      if (lines === "unread") return { complete: false };
      for (const line of lines) {
        if (line === "") continue;
        const p = parseStrict(line);
        if (!p.ok || !isObj(p.value) || !isObj(p.value.event)) continue;
        bodies.push(typeof p.value.raw === "string" ? p.value.raw : JSON.stringify(p.value.event));
      }
    }
  }
  return { complete: true, bodies };
}

/**
 * The lane's persisted ids, kept across the warm process's runs (reserved concurrency 1): each object is read once,
 * and dropped once it is older than every minute still to be checked.
 */
export class LaneIds {
  private readonly objects = new Map<string, LaneObjectIds>();

  get size(): number {
    return this.objects.size;
  }

  /** Reads every lane object written in [fromMs, toMs] not read yet. False when any list or read failed. */
  async refresh(lane: LaneReader, fromMs: number, toMs: number): Promise<boolean> {
    for (const [key, o] of this.objects) if (o.at < fromMs) this.objects.delete(key);
    let budget = LANE_MAX_OBJECTS_PER_REFRESH;
    for (const [root, re, rejects] of [
      ["events/", LANE_EVENTS, false],
      ["lane/rejects/", LANE_REJECTS, true],
    ] as const) {
      for (const prefix of hourPrefixes(root, fromMs, toMs)) {
        const keys = await tryRead(() => lane.list(prefix));
        if (keys === "unread") return false;
        for (const key of [...keys].sort()) {
          if (this.objects.has(key)) continue;
          const m = re.exec(key);
          if (m === null || !key.startsWith(prefix)) continue;
          const at = stampMs(m[1] as string);
          if (Number.isNaN(at) || at < fromMs || at > toMs) continue;
          if (budget-- <= 0) return false;
          const lines = await tryRead(() => laneLines(lane, key));
          if (lines === "unread") return false;
          const refs: string[] = [];
          const rejectHashes: string[] = [];
          for (const line of lines) {
            if (line === "") continue;
            if (rejects) {
              const h = rejectHash(line);
              if (h !== null) rejectHashes.push(h);
            } else {
              const r = laneRef(line);
              if (r !== null) refs.push(r);
            }
          }
          this.objects.set(key, { at, refs, rejectHashes });
        }
      }
    }
    return true;
  }

  /** The entries the lane holds no trace of. */
  missing(entries: Iterable<IndexEntry>): IndexEntry[] {
    const refs = new Set<string>();
    const hashes = new Set<string>();
    for (const o of this.objects.values()) {
      for (const r of o.refs) refs.add(r);
      for (const h of o.rejectHashes) hashes.add(h);
    }
    return [...entries].filter((e) => !refs.has(refOf(e)) && !hashes.has(e.sha256)).sort(byRef);
  }
}

/** The suppression record: what the lane never kept, for minutes [fromMs, throughMs]. Canonical, written once. */
export function serialiseSuppressed(fromMs: number, throughMs: number, missing: readonly IndexEntry[]): string {
  return canon({
    v: 1,
    code: "LANE_SUPPRESSED",
    from: minuteName(fromMs),
    through: minuteName(throughMs),
    events: [...missing].sort(byRef).map((e) => ({ ...e })),
  });
}

// ---- the lane's own receive faults (F175) ----------------------------------------------------------------------------

// A lane that cannot read its queue keeps nothing; its receipts say so in `receive_fault` (src/lane/receipt.ts), read
// before a missing event is called a suppression.

const LANE_RECEIPTS = /^lane\/receipts\/\d{4}\/\d{2}\/\d{2}\/\d{2}\/(\d{8}T\d{6}Z)-[0-9a-f]{8}\.json$/;
const RECEIPT_MAX_BYTES = 256 * 1024;
const RECEIPTS_MAX_READ = 64;

/** The lane's receive-fault classes, as src/lane/receipt.ts RECEIVE_FAULT_CLASSES names them (held equal by a test). */
export const LANE_RECEIVE_FAULT_CLASSES: readonly string[] = [
  "AwsError",
  "ProxyRefusedError",
  "TransportError",
  "SigningError",
  "ProtocolInputError",
  "JsonError",
  "ShapeError",
  "XmlError",
  "TypeError",
  "RangeError",
  "Error",
  "non_error",
];
/** How far back the newest receipts are read, and how many of them must hold a failed receive. */
export const LANE_FAULT_RECENT_MS = 5 * MINUTE_MS;
export const LANE_FAULT_MIN_CYCLES = 2;
/** The lane-fault notice's state: one notice per episode, cleared when the lane keeps what AWS delivered. */
export const LANE_FAULT_KEY = `${INTAKE_ROOT}lane-fault.json`;

export interface LaneReceiveFault {
  /** Cycles in the recent window whose receipt holds a failed receive. */
  readonly cycles: number;
  /** The newest faulting cycle's first fault class. */
  readonly class: string;
  /** Failed receives by queue, summed over those cycles. */
  readonly priority: number;
  readonly lane: number;
}

/** The lane's recent receive faults: null when fewer than LANE_FAULT_MIN_CYCLES cycles failed one, "unread" on a fault. */
export async function laneReceiveFaults(lane: LaneReader, nowMs: number): Promise<LaneReceiveFault | null | "unread"> {
  const fromMs = nowMs - LANE_FAULT_RECENT_MS;
  const found: { at: number; class: string; priority: number; lane: number }[] = [];
  let reads = 0;
  for (const prefix of hourPrefixes("lane/receipts/", fromMs, nowMs)) {
    const keys = await tryRead(() => lane.list(prefix));
    if (keys === "unread") return "unread";
    for (const key of keys) {
      const m = LANE_RECEIPTS.exec(key);
      if (m === null || !key.startsWith(prefix)) continue;
      const at = stampMs(m[1] as string);
      if (Number.isNaN(at) || at < fromMs || at > nowMs) continue;
      if (reads++ >= RECEIPTS_MAX_READ) return "unread";
      let text: string;
      try {
        const body = await lane.get(key);
        if (body.byteLength > RECEIPT_MAX_BYTES) continue;
        text = Buffer.from(body).toString("utf8");
      } catch {
        return "unread";
      }
      const p = parseStrict(text);
      if (!p.ok || !isObj(p.value)) continue;
      const rf = p.value.receive_fault;
      if (rf === undefined || !isObj(rf)) continue;
      const { priority, lane: onLane } = rf;
      const cls = rf.class;
      if (typeof cls !== "string" || !LANE_RECEIVE_FAULT_CLASSES.includes(cls)) continue;
      if (!Number.isSafeInteger(priority) || !Number.isSafeInteger(onLane)) continue;
      found.push({ at, class: cls, priority: priority as number, lane: onLane as number });
    }
  }
  if (found.length < LANE_FAULT_MIN_CYCLES) return null;
  found.sort((a, b) => a.at - b.at);
  return {
    cycles: found.length,
    class: (found[found.length - 1] as (typeof found)[number]).class,
    priority: found.reduce((n, f) => n + f.priority, 0),
    lane: found.reduce((n, f) => n + f.lane, 0),
  };
}

/** The notice state: faulting since a minute, or clear. Null when there is none; "unread" when it cannot be read. */
export async function readLaneFault(
  store: IntakeStore,
): Promise<{ readonly faulting: boolean; readonly etag: string } | null | "unread"> {
  const got = await tryRead(() => store.get(LANE_FAULT_KEY));
  if (got === "unread" || got === null) return got;
  const p = parseStrict(got.text);
  if (!p.ok || !isObj(p.value) || p.value.v !== 1 || typeof p.value.faulting !== "boolean") return "unread";
  return { faulting: p.value.faulting, etag: got.etag };
}

/** Writes the notice state over `prev` (or as new). True only when this run's write is the one stored. */
export async function writeLaneFault(
  store: IntakeStore,
  prev: { readonly etag: string } | null,
  faulting: boolean,
  atMs: number,
): Promise<boolean> {
  const body = canon({ v: 1, code: "LANE_RECEIVE_FAULT", faulting, at: minuteName(atMs) });
  try {
    const r =
      prev === null
        ? await store.putIfAbsent(LANE_FAULT_KEY, body)
        : await store.putIfMatch(LANE_FAULT_KEY, body, prev.etag);
    return r === "ok";
  } catch {
    return false;
  }
}
