import { randomInt } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { z } from "zod";
import { parseUnknown } from "../json/parse.js";
import { scopeInstance, statePrefix } from "../model/manifest.js";
import { sha256Hex } from "../model/primitives.js";
import { OBS_ALARMS } from "../obs/plane.js";
import { isStateError, OversizedObject } from "../state/errors.js";
import { objectBytes, type StateStore } from "../state/s3.js";
import { gateMail } from "./deliver.js";
import { ALARM_SUMMARY_MAIL } from "./words.js";

export const noticeAlarms = OBS_ALARMS.filter((a) => a.topic === "notice").map((a) => a.name);
const State = z.enum(["ALARM", "OK", "INSUFFICIENT_DATA"]);
export type AlarmReading = { name: string; state: z.infer<typeof State> };
const Receipt = z.strictObject({
  id: z.string().regex(/^[a-f0-9]{64}$/),
  at: z.iso.datetime(),
  route: z.enum(["pager", "notice"]),
  watcher: z.string().regex(/^[a-z0-9-]{1,96}$/),
  alarmState: State.optional(),
  pending: z.boolean().optional(),
});
export type AlertPublish = z.infer<typeof Receipt>;
export const MAX_ALERT_ROWS = 4096;
const KEEP = 48 * 3600_000;
const MAX_BYTES = 1536 * 1024;
const Millis = z.number().int().nonnegative();
const Rows = z.array(Receipt).max(MAX_ALERT_ROWS);
const Previous = z.strictObject({
  v: z.literal(1),
  sampled: Millis,
  incomplete: z.boolean(),
  pendingSince: Millis.nullable(),
  rows: Rows,
});
const Current = z.strictObject({
  v: z.literal(2),
  rows: Rows,
  truncatedUntil: Millis,
  lostUntil: Millis,
});
export const AlertHistory = z.discriminatedUnion("v", [Previous, Current]);
export const AlertCheckpoint = z.strictObject({
  v: z.literal(1),
  sampled: Millis,
  incomplete: z.boolean(),
  globalGap: z.literal("us-east-1").nullable(),
  pendingSince: Millis.nullable(),
  pendingThrough: Millis,
  noticeGapUntil: Millis,
});
type Cursor = z.infer<typeof AlertCheckpoint>;
type Store = Pick<StateStore, "bucket" | "scope" | "withProfile" | "getBytesWithEtag" | "putBytesConditional">;
const key = (s: Store) => `${statePrefix(scopeInstance(s.scope))}/notify/alert-publishes`;
const full = (s: Store) => (typeof s.scope === "string" ? s : s.withProfile("full"));
const checkpointKey = (s: Store) => `${key(s)}-checkpoint.json`;
const historyKey = (s: Store) => `${key(s)}.json`;
// If the checkpoint also refuses a write, keep the missing acknowledgement visible in this process
// and durably mark it on the next successful checkpoint. No address or message id is needed.
const gaps = new Map<string, number>();
const identity = (s: Store) => `${s.bucket}/${key(s)}`;

async function read<T>(store: Store, path: string, schema: z.ZodType<T>) {
  const held = await full(store)
    .getBytesWithEtag(path, MAX_BYTES)
    .catch((error: unknown) => {
      if (error instanceof OversizedObject && error.etag) return { etag: error.etag, bytes: new Uint8Array() };
      throw error;
    });
  if (!held) return { etag: null, value: null };
  // A failed storage read must propagate. Only invalid bytes with an observed ETag can be replaced.
  try {
    return { etag: held.etag, value: schema.parse(parseUnknown(Buffer.from(held.bytes).toString("utf8"))) };
  } catch {
    return { etag: held.etag, value: null };
  }
}

async function update<T>(
  store: Store,
  path: string,
  schema: z.ZodType<T>,
  edit: (value: T | null, corrupt: boolean) => T | null,
) {
  for (let attempt = 0; attempt < 12; attempt++) {
    const { etag, value } = await read(store, path, schema);
    const next = edit(value, etag !== null && value === null);
    if (!next) return false;
    const encoded = JSON.stringify(schema.parse(next));
    if (value && JSON.stringify(value) === encoded) return false;
    const bytes = objectBytes(encoded);
    if (bytes.length > MAX_BYTES) throw new Error("ALERT_HISTORY_FULL");
    try {
      await full(store).putBytesConditional(
        path,
        bytes,
        "application/json",
        etag === null ? { ifNoneMatch: true } : { ifMatch: etag },
      );
      return true;
    } catch (error) {
      if (!isStateError(error, "STATE_PRECONDITION_FAILED")) throw error;
      await delay(randomInt(1, Math.min(256, 8 * 2 ** attempt)));
    }
  }
  throw new Error("ALERT_HISTORY_CONTENDED");
}

function initial(now: number, corrupt: boolean, old?: z.infer<typeof Previous>): Cursor {
  return {
    v: 1,
    sampled: old?.sampled ?? 0,
    incomplete: old?.incomplete ?? true,
    globalGap: null,
    pendingSince: old?.pendingSince ?? null,
    pendingThrough: old?.sampled ?? 0,
    noticeGapUntil: corrupt ? now + KEEP : 0,
  };
}

// A compact checkpoint carries liveness and the reservation. The locked receipt list changes only on a data change.
function checkpoint(store: Store, now: number, edit: (c: Cursor) => Cursor | null) {
  const path = checkpointKey(store);
  return update(store, path, AlertCheckpoint, (c, corrupt) => edit(c ?? initial(now, corrupt)));
}

type Counts = { pending: number; confirmed: number };
const isWaiting = (n: Counts) => n.pending > 0 && n.confirmed === 0;

// Ticks come every five minutes, a little early or late. Half a tick past one interval makes this every second tick, so
// a checkpoint never waits for a third and nears the fifteen minutes a reader allows.
const IDLE_MS = 7.5 * 60_000;

// No confirmation is awaited or due, and the last checkpoint is recent and saw the same coverage.
function settled(c: Cursor, now: number, counts: Counts, globalGap: Cursor["globalGap"]) {
  return (
    !isWaiting(counts) &&
    c.pendingSince === null &&
    c.sampled > 0 &&
    c.globalGap === globalGap &&
    now - c.sampled < IDLE_MS
  );
}

// `idle` is a tick whose reading would not move the checkpoint unless it finds a new row. A caller may skip a read then,
// and must not record a sample without it: the next window starts from the last checkpoint and covers the skipped time.
export async function alertWindow(store: Store, now: number, counts: Counts, globalGap: Cursor["globalGap"]) {
  const { value: c } = await read(store, checkpointKey(store), AlertCheckpoint);
  const midnight = new Date(now).setUTCHours(0, 0, 0, 0);
  const cursor = c && !c.incomplete && c.sampled <= now ? c.sampled : 0;
  return {
    start: new Date(Math.max(cursor, midnight) - 15 * 60_000),
    idle:
      c !== null &&
      !c.incomplete &&
      c.sampled < now &&
      !gaps.has(identity(store)) &&
      settled(c, now, counts, globalGap),
  };
}

// The richer reader distinguishes successful local observations from unavailable global coverage or a lower bound.
export async function alertPublicationReport(store: Store, now: number) {
  const { value: h } = await read(store, historyKey(store), AlertHistory);
  const { value: cursor, etag } = await read(store, checkpointKey(store), AlertCheckpoint);
  const c = cursor ?? (etag === null && h?.v === 1 ? initial(now, false, h) : null);
  if (
    !h ||
    !c ||
    c.incomplete ||
    Math.max(c.noticeGapUntil, gaps.get(identity(store)) ?? 0) >= now ||
    (h.v === 2 && h.lostUntil >= now) ||
    !c.sampled ||
    now < c.sampled ||
    now - c.sampled > 15 * 60_000
  )
    throw new Error("ALERT_HISTORY_UNREAD");
  return {
    rows: h.rows.filter((r) => Date.parse(r.at) >= now - KEEP),
    globalGap: c.globalGap,
    truncated: h.v === 2 && h.truncatedUntil >= now,
  };
}

export async function alertPublishes(store: Store, now: number): Promise<readonly AlertPublish[]> {
  return (await alertPublicationReport(store, now)).rows;
}

function mergeRows(store: Store, now: number, actions: readonly AlertPublish[], pending?: (at: number) => boolean) {
  return update(store, historyKey(store), AlertHistory, (h, corrupt) => {
    const seen = new Map<string, AlertPublish>();
    for (const row of h?.rows ?? []) if (Date.parse(row.at) >= now - KEEP) seen.set(row.route + row.id, row);
    for (const row of actions) {
      const id = row.route + row.id;
      if (seen.has(id)) continue;
      const at = Date.parse(row.at);
      if (at > now || at < now - KEEP) throw new Error("ALERT_TIME_INVALID");
      seen.set(id, row.route === "notice" && row.alarmState && pending?.(at) ? { ...row, pending: true } : row);
    }
    const rows = [...seen.values()].sort((a, b) => Date.parse(b.at) - Date.parse(a.at) || a.id.localeCompare(b.id));
    const dropped = rows[MAX_ALERT_ROWS];
    const truncatedUntil = Math.max(h?.v === 2 ? h.truncatedUntil : 0, dropped ? Date.parse(dropped.at) + KEEP : 0);
    return {
      v: 2 as const,
      rows: rows.slice(0, MAX_ALERT_ROWS),
      truncatedUntil,
      lostUntil: corrupt ? now + KEEP : h?.v === 2 ? h.lostUntil : 0,
    };
  });
}

async function flushGap(store: Store, now: number) {
  const id = identity(store);
  const gap = gaps.get(id);
  if (gap === undefined) return;
  await checkpoint(store, now, (c) => ({ ...c, noticeGapUntil: Math.max(c.noticeGapUntil, gap) }));
  if (gaps.get(id) === gap) gaps.delete(id);
}

// Only acknowledgements enter history. A failed write leaves an independent gap across later successful scans.
export async function recordNotice(
  store: Store,
  now: number,
  watcher: "run" | "case" | "alert-test" | "first-notice" | "alarm-summary",
  messageId: string,
) {
  if (!messageId.trim()) throw new Error("NOTICE_UNACKNOWLEDGED");
  try {
    await mergeRows(store, now, [
      { id: sha256Hex(messageId), at: new Date(now).toISOString(), route: "notice", watcher },
    ]);
  } catch (error) {
    gaps.set(identity(store), Math.max(now + KEEP, gaps.get(identity(store)) ?? 0));
    await flushGap(store, now);
    throw error;
  }
}

interface Sample {
  store: Store;
  now: number;
  counts: Counts;
  incomplete?: boolean;
  globalGap?: "us-east-1" | null;
  actions: readonly AlertPublish[];
  current: () => Promise<readonly AlarmReading[]>;
  gate: Parameters<typeof gateMail>[2];
  publish: (subject: string, message: string) => Promise<string>;
  signal?: AbortSignal;
}

async function confirm(d: Sample, since: number) {
  const { store, now } = d;
  const alarms = await d.current();
  const states = new Map(alarms.map((a) => [a.name, State.parse(a.state)]));
  if (alarms.length !== noticeAlarms.length || !noticeAlarms.every((name) => states.has(name)))
    throw new Error("NOTICE_ALARMS_UNREAD");
  const draft = gateMail(
    {
      subject: ALARM_SUMMARY_MAIL.subject,
      lines: [
        ALARM_SUMMARY_MAIL.before,
        ...noticeAlarms.map((name) => `${name}: ${states.get(name)}`),
        ALARM_SUMMARY_MAIL.after,
      ],
    },
    "notice",
    d.gate,
  );
  if (!draft.ok) throw new Error("NOTICE_SUMMARY_REFUSED");
  // Recheck on each conditional-write retry. No second attempt after an ambiguous SNS reply.
  const claimed = await checkpoint(store, now, (c) => {
    d.signal?.throwIfAborted();
    if (c.pendingSince !== since || c.sampled !== now) return null;
    return { ...c, pendingSince: null, pendingThrough: 0 };
  });
  if (claimed) {
    const id = await d.publish(draft.mail.subject, draft.mail.lines.join("\n"));
    await recordNotice(store, now, "alarm-summary", id);
  }
}

export async function sampleAlerts(d: Sample) {
  const { store, now, counts } = d;
  if (![counts.pending, counts.confirmed].every((n) => Number.isSafeInteger(n) && n >= 0))
    throw new Error("NOTICE_SUBSCRIPTIONS_UNREAD");
  const waiting = isWaiting(counts);
  const confirmed = counts.confirmed > 0 && counts.pending === 0;
  const empty = counts.pending + counts.confirmed === 0;
  await flushGap(store, now);
  const prior = await read(store, checkpointKey(store), AlertCheckpoint);
  if (prior.value && prior.value.sampled >= now) return;
  const legacy = prior.etag === null ? (await read(store, historyKey(store), AlertHistory)).value : null;
  const previous = prior.value ?? initial(now, prior.etag !== null, legacy?.v === 1 ? legacy : undefined);
  const since = previous.pendingSince;
  const pending = (at: number) =>
    (waiting && at >= (since ?? previous.sampled)) || (since !== null && at >= since && at <= previous.pendingThrough);
  // A failed row write must neither certify the sample nor keep a confirmation from being reserved.
  if (confirmed && since !== null) {
    // Publish independently of the large row merge, even if that write stalls. Keep the reading
    // incomplete until the merge settles. Another worker may already have reserved this interval.
    const advanced = await checkpoint(store, now, (c) => {
      if (c.sampled >= now) return null;
      const base = prior.etag === null && !c.sampled ? previous : c;
      return {
        ...base,
        sampled: now,
        incomplete: true,
        globalGap: d.globalGap ?? null,
        noticeGapUntil: Math.max(base.noticeGapUntil, c.noticeGapUntil),
      };
    });
    if (!advanced) return;
    const [summary, rows] = await Promise.allSettled([confirm(d, since), mergeRows(store, now, d.actions, pending)]);
    if (rows.status === "rejected") throw rows.reason;
    if (!d.incomplete) await checkpoint(store, now, (c) => (c.sampled === now ? { ...c, incomplete: false } : null));
    if (summary.status === "rejected") throw summary.reason;
    return;
  }
  const [merged] = await Promise.allSettled([mergeRows(store, now, d.actions, pending)]);
  const incomplete = d.incomplete === true || merged.status === "rejected";
  const gap = d.globalGap ?? null;
  await checkpoint(store, now, (held) => {
    const c =
      prior.etag === null && !held.sampled
        ? { ...previous, noticeGapUntil: Math.max(previous.noticeGapUntil, held.noticeGapUntil) }
        : held;
    if (c.sampled >= now) return null;
    if (settled(c, now, counts, gap) && c.incomplete === incomplete && merged.status === "fulfilled" && !merged.value)
      return null;
    return {
      ...c,
      sampled: now,
      incomplete,
      globalGap: gap,
      pendingSince: empty ? null : waiting ? (c.pendingSince ?? now) : c.pendingSince,
      pendingThrough: empty ? 0 : waiting ? now : c.pendingThrough,
    };
  });
  if (merged.status === "rejected") throw merged.reason;
}
