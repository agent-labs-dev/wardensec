// The single actions that took effect, from Defend's record: Now, Cases and Defend count from this one read.

export interface SingleTaken {
  readonly at_ms: number;
  /** Seconds from its signature to taking effect, the confirmation and any hold included. */
  readonly span_s: number;
}

export interface SinglesTaken {
  readonly taken: readonly SingleTaken[];
  readonly complete: boolean;
}

/** The count and the median time of those taken at or after `sinceMs`. */
export function singlesSince(
  x: SinglesTaken,
  sinceMs: number,
): { readonly n: number; readonly median_s: number | null; readonly complete: boolean } {
  const spans = x.taken
    .filter((t) => t.at_ms >= sinceMs)
    .map((t) => t.span_s)
    .sort((a, b) => a - b);
  const median = spans.length === 0 ? null : (spans[Math.floor((spans.length - 1) / 2)] as number);
  return { n: spans.length, median_s: median, complete: x.complete };
}

const DAY_MS = 86_400_000;

/** Now's Handled by Warden: the last 24 hours. */
export const singlesDay = (x: SinglesTaken, nowMs: number) => singlesSince(x, nowMs - DAY_MS);
/** Cases' count line: the last 7 days, the window of its contained cases. */
export const singlesWeek = (x: SinglesTaken, nowMs: number) => singlesSince(x, nowMs - 7 * DAY_MS);
/** The time to contain card: the last 30 days. */
export const singlesMonth = (x: SinglesTaken, nowMs: number) => singlesSince(x, nowMs - 30 * DAY_MS);
