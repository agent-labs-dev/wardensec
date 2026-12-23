import { z } from "zod";
import { parseUnknown } from "../json/parse.js";
import { AccountId, IsoDateTime, Region } from "../model/primitives.js";
import {
  type DetailFailure,
  DetailReadError,
  detailDeadline,
  readDetails,
  readListingPage,
} from "../state/optional-details.js";

/** One built-in live-event match graded below the hand-off set (stored so the rule page can inspect it). */
export const LaneCountedHit = z.strictObject({
  rule: z.string().regex(/^LR-[0-9]{2}[a-z]?$/),
  grade: z.enum(["info", "low", "medium", "high", "critical"]),
  event_id: z.string().min(1).max(128),
  account: AccountId,
  region: Region,
  at: IsoDateTime,
  reason: z
    .string()
    .regex(/^[a-z0-9_]{1,64}$/)
    .optional(),
});
export type LaneCountedHit = z.infer<typeof LaneCountedHit>;

export const MAX_COUNTED_HITS_PER_CYCLE = 500;
export const MAX_COUNTED_HITS_SHOWN = 50;
export const COUNTED_HITS_RETENTION_DAYS = 30;

const CYCLE_ID = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z-[0-9a-f]{8}$/;
const INVERTED_TIME_CEILING_S = 99_999_999_999;

/** Additive per-cycle record of built-in lane matches below the hand-off grade (`lane/hits/<rule>/<inv>-<cycle>.json`). */
export const LaneCountedHitsRecord = z.strictObject({
  v: z.literal(1),
  cycle_id: z.string().min(1).max(64),
  at: IsoDateTime,
  hits: z.array(LaneCountedHit).min(1).max(MAX_COUNTED_HITS_PER_CYCLE),
});
export type LaneCountedHitsRecord = z.infer<typeof LaneCountedHitsRecord>;

function invertedCycleSeconds(cycleId: string): string {
  const m = CYCLE_ID.exec(cycleId);
  if (m === null) throw new Error("not a cycle id");
  const ms = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  const inv = Math.max(0, INVERTED_TIME_CEILING_S - Math.floor(ms / 1000));
  return String(inv).padStart(11, "0");
}

export function countedHitsKey(rule: string, cycleId: string): string {
  return `lane/hits/${rule}/${invertedCycleSeconds(cycleId)}-${cycleId}.json`;
}

export function serialiseCountedHits(record: LaneCountedHitsRecord): string {
  return JSON.stringify(LaneCountedHitsRecord.parse(record));
}

export function parseCountedHits(text: string): LaneCountedHitsRecord | null {
  try {
    const parsed = LaneCountedHitsRecord.safeParse(parseUnknown(text));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

export interface CountedHitsReader {
  readonly prefix?: string;
  listKeys?(
    dir: string,
    opts?: { maxPages?: number; startAfter?: string },
  ): Promise<{ keys: string[]; complete: boolean }>;
  getBytes?(key: string): Promise<Uint8Array | null>;
}

/** Read the newest below-hand-off matches recorded for one live-event rule. */
export async function readLaneCountedHits(
  store: CountedHitsReader,
  ruleId: string,
  maxShown = MAX_COUNTED_HITS_SHOWN,
  unread?: (reason: DetailFailure, part: string) => void,
): Promise<LaneCountedHit[] | null> {
  if (typeof store.listKeys !== "function" || typeof store.getBytes !== "function" || store.prefix === undefined) {
    return null;
  }
  const get = store.getBytes.bind(store);
  const dir = `${store.prefix}/lane/hits/${ruleId}/`;
  if (maxShown <= 0) return [];
  let newest = new Map<string, LaneCountedHit>();
  const byTime = (a: LaneCountedHit, b: LaneCountedHit) => Date.parse(b.at) - Date.parse(a.at);
  let startAfter: string | undefined;
  const list = store.listKeys.bind(store);
  for (let pageNumber = 1; ; pageNumber++) {
    const deadline = detailDeadline();
    const page = await readListingPage(
      () => list(dir, { maxPages: 1, ...(startAfter === undefined ? {} : { startAfter }) }),
      deadline,
    );
    const part = `Hit listing page ${pageNumber}`;
    if ("reason" in page) {
      if (!unread) throw new DetailReadError(page.reason);
      unread(page.reason, part);
      break;
    }
    const keys = page.value.keys.sort();
    for (let i = 0; i < keys.length; i += 16) {
      const batch = await Promise.all(
        keys.slice(i, i + 16).map(async (key) => {
          const read = await readDetails(LaneCountedHitsRecord, () => get(key), undefined, deadline);
          if ("reason" in read) {
            if (!unread) throw new DetailReadError(read.reason);
            unread(read.reason, `Hit records on page ${pageNumber}`);
            return null;
          }
          return read.value;
        }),
      );
      for (const rec of batch) {
        if (!rec) continue;
        for (const hit of rec.hits) {
          if (hit.rule !== ruleId) continue;
          const dedupe = `${hit.account}:${hit.event_id}`;
          const prior = newest.get(dedupe);
          if (!prior || byTime(hit, prior) < 0) newest.set(dedupe, hit);
        }
      }
      newest = new Map([...newest].sort((a, b) => byTime(a[1], b[1])).slice(0, maxShown));
    }
    if (page.value.complete) break;
    const last = keys.at(-1);
    if (last === undefined || (startAfter !== undefined && last <= startAfter)) {
      if (!unread) throw new DetailReadError("read failed");
      unread("read failed", part);
      break;
    }
    startAfter = last;
  }
  return [...newest.values()];
}
