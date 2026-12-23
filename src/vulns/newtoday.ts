// New today.

export const NEW_TODAY_WINDOW_MS = 24 * 3_600_000;
const DAY_MS = 86_400_000;

export const NEW_TODAY_ANSWERS = ["affected", "not_affected", "scanner_reports_none", "could_not_tell"] as const;
export type NewTodayAnswer = (typeof NEW_TODAY_ANSWERS)[number];

export interface NewTodayGroup {
  readonly group: string;
  /** When the group's first record reached the feed (ISO instant). */
  readonly first_in_feed: string;
  /** The day CISA's list added it (YYYY-MM-DD), or null. */
  readonly kev_added: string | null;
  /** When a curator-signed record for it was published (ISO instant), or null. */
  readonly curated_published: string | null;
}

export interface NewTodayAnswerRow {
  readonly group: string;
  readonly resource: string;
  readonly answer: NewTodayAnswer;
}

export const NEW_TODAY_REASONS = ["first_in_feed", "kev_added", "curated"] as const;
export type NewTodayReason = (typeof NEW_TODAY_REASONS)[number];

export interface NewTodayRow {
  readonly group: string;
  readonly reasons: readonly NewTodayReason[];
  /** The newest of the instants that made it new, epoch milliseconds. */
  readonly newest_ms: number;
  readonly counts: Readonly<Record<NewTodayAnswer, number>>;
}

function instant(iso: string | null): number | null {
  if (iso === null) return null;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? t : null;
}

/** The groups new in the last 24 hours that match anything, newest first, then most affected, then by key. */
export function newToday(
  groups: readonly NewTodayGroup[],
  answers: readonly NewTodayAnswerRow[],
  now_ms: number,
): NewTodayRow[] {
  const floor = now_ms - NEW_TODAY_WINDOW_MS;
  const byGroup = new Map<string, Map<string, NewTodayAnswer>>();
  for (const a of answers) {
    const per = byGroup.get(a.group) ?? new Map<string, NewTodayAnswer>();
    const had = per.get(a.resource);
    if (had === undefined || NEW_TODAY_ANSWERS.indexOf(a.answer) < NEW_TODAY_ANSWERS.indexOf(had)) {
      per.set(a.resource, a.answer);
    }
    byGroup.set(a.group, per);
  }
  const rows: NewTodayRow[] = [];
  const seen = new Set<string>();
  for (const g of groups) {
    if (seen.has(g.group)) continue;
    seen.add(g.group);
    const reasons: NewTodayReason[] = [];
    const times: number[] = [];
    const first = instant(g.first_in_feed);
    if (first !== null && first > floor && first <= now_ms) {
      reasons.push("first_in_feed");
      times.push(first);
    }
    const kev = instant(g.kev_added);
    if (kev !== null && kev <= now_ms && kev + DAY_MS > floor) {
      reasons.push("kev_added");
      times.push(Math.min(kev + DAY_MS - 1, now_ms));
    }
    const cur = instant(g.curated_published);
    if (cur !== null && cur > floor && cur <= now_ms) {
      reasons.push("curated");
      times.push(cur);
    }
    if (reasons.length === 0) continue;
    const counts: Record<NewTodayAnswer, number> = {
      affected: 0,
      not_affected: 0,
      scanner_reports_none: 0,
      could_not_tell: 0,
    };
    for (const a of (byGroup.get(g.group) ?? new Map()).values()) counts[a as NewTodayAnswer] += 1;
    if (counts.affected === 0) continue;
    rows.push({ group: g.group, reasons, newest_ms: Math.max(...times), counts });
  }
  return rows.sort(
    (a, b) =>
      b.newest_ms - a.newest_ms ||
      b.counts.affected - a.counts.affected ||
      (a.group < b.group ? -1 : a.group > b.group ? 1 : 0),
  );
}
