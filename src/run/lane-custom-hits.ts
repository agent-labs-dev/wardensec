// The sweep's read of the lane's customer event rule hits: every `lane/custom/` object written in the run's event
// window, under the install's full-profile state prefix where the lane writes them (src/lane/run.ts).

import {
  CUSTOM_HITS_MAX_BYTES,
  CUSTOM_HITS_PREFIX,
  customHitEventKey,
  parseLaneCustomHits,
} from "../model/lane-custom-hits.js";
import type { LaneHitsInput } from "../rules/custom/lane-findings.js";
import { scanReadPass } from "./scan-read.js";

/** The most hit objects one run reads. */
export const LANE_HITS_OBJECTS_MAX = 1_000;

/** The minimal store this reads: a complete-or-not listing and a bounded read, under one prefix. */
export interface LaneHitsStore {
  readonly prefix: string;
  listKeys(dir: string, opts: { maxPages: number }): Promise<{ keys: readonly string[]; complete: boolean }>;
  getBytes(key: string, maxBytes?: number): Promise<Uint8Array | null>;
}

function hourDirs(fromMs: number, toMs: number): string[] {
  const out: string[] = [];
  const start = Math.floor(fromMs / 3_600_000) * 3_600_000;
  for (let t = start; t <= toMs; t += 3_600_000) {
    const d = new Date(t).toISOString();
    out.push(`${CUSTOM_HITS_PREFIX}${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/`);
  }
  return out;
}

interface HitReadLimits {
  readonly objects: number;
  readonly bytes: number;
  readonly hits: number;
  readonly signal: AbortSignal;
}

export async function readLaneCustomHits(
  store: LaneHitsStore,
  fromMs: number,
  toMs: number,
  limits?: HitReadLimits,
): Promise<LaneHitsInput> {
  const unread: LaneHitsInput = { hits: [], noisy: {}, unread: true };
  if (!(fromMs <= toMs)) return unread;
  const hits: LaneHitsInput["hits"][number][] = [];
  const noisy: Record<string, number> = {};
  let incomplete = false;
  let objects = 0;
  let bytesRead = 0;
  try {
    for (const dir of hourDirs(fromMs, toMs)) {
      if (limits?.signal.aborted) return unread;
      const listed = await scanReadPass("lane_checks", () => store.listKeys(`${store.prefix}/${dir}`, { maxPages: 5 }));
      incomplete ||= !listed.complete;
      for (const key of [...listed.keys].sort()) {
        if (!key.endsWith(".json")) continue;
        const stamp = /\/(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z-(\d{12})-([0-9a-f-]{36})-[0-9a-f]{16}\.json$/.exec(
          key,
        );
        if (stamp === null) return unread;
        const [, y, m, d, h, min, sec, account, eventId] = stamp;
        if (limits !== undefined) {
          const at = Date.parse(`${y}-${m}-${d}T${h}:${min}:${sec}Z`);
          if (!Number.isFinite(at)) return unread;
          if (at < fromMs || at > toMs) continue;
          if (limits.signal.aborted || objects >= limits.objects || bytesRead >= limits.bytes) return unread;
        }
        objects += 1;
        if (objects > LANE_HITS_OBJECTS_MAX) return unread;
        const cap =
          limits === undefined ? CUSTOM_HITS_MAX_BYTES : Math.min(CUSTOM_HITS_MAX_BYTES, limits.bytes - bytesRead);
        const bytes = await scanReadPass("lane_checks", () => store.getBytes(key, cap));
        if (bytes === null || bytes.byteLength > cap || limits?.signal.aborted) return unread;
        bytesRead += bytes.byteLength;
        const rec = parseLaneCustomHits(Buffer.from(bytes).toString("utf8"));
        if (rec === null) return unread;
        if (account === undefined || eventId === undefined) return unread;
        const relative = customHitEventKey(`${y}${m}${d}T${h}${min}${sec}Z-00000000`, account, eventId, rec);
        if (key !== `${store.prefix}/${relative}`) return unread;
        if (rec.hits.some((hit) => hit.account !== account || hit.event_id !== eventId)) return unread;
        if (limits !== undefined && hits.length + rec.hits.length > limits.hits) return unread;
        hits.push(...rec.hits);
        for (const [rule, n] of Object.entries(rec.noisy)) noisy[rule] = (noisy[rule] ?? 0) + n;
      }
    }
  } catch {
    return unread;
  }
  return { hits, noisy, unread: incomplete };
}
