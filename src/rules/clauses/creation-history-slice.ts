import type { HistoryPage, HistoryQuery } from "./creation-history.js";
import type { Observation } from "./creation-history-record.js";
import { h32 } from "./creator-digest.js";

// A slice gets 16 seconds from its first possible request, leaving four seconds for the last response and S3.
export const HISTORY_VISIT_MS = 16_000;
export const HISTORY_PAGES = 12;
export interface SliceReads {
  readonly read: (query: HistoryQuery, token: string | null) => Promise<HistoryPage>;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

export async function readSlicePages(
  d: SliceReads,
  q: HistoryQuery,
  nextRead: { at: number },
): Promise<Observation[] | string> {
  const observations: Observation[] = [];
  let token: string | null = null;
  let retried = false;
  let pages = 0;
  const until = Math.max(d.now(), nextRead.at) + HISTORY_VISIT_MS;
  while (pages < HISTORY_PAGES) {
    if (Math.max(d.now(), nextRead.at) >= until - 4_000) return "day too busy";
    if (nextRead.at > d.now()) await d.sleep(nextRead.at - d.now());
    nextRead.at = d.now() + 1_000;
    const page = await d.read(q, token);
    if (!page.ok) {
      if (page.reason !== "throttled" || retried) return page.reason;
      retried = true;
      continue;
    }
    if (page.gaps) return "unreadable page";
    if (d.now() > until - 2_000) return "day too busy";
    for (const e of page.events) observations.push([e.id, h32(e.principal), e.at]);
    if (page.next === null)
      return observations.sort((a, b) => a[2] - b[2] || a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
    token = page.next;
    pages++;
  }
  return "day too busy";
}
