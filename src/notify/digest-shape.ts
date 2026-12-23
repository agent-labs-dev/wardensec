// The digest's shape, read at use: time zone, weekly board day, items per digest, reminder days, quiet posting and the
// board on or off come from the signed `digest.*` keys of the run's fold, never from config.yaml.

import type { FoldState } from "../authority/kernel/fold.js";
import type { BoardWeekday, LoadedConfig, Weekday } from "../model/config.js";
import { weekdayIn } from "../render/layouts.js";
import { changesSince } from "../run/schedule.js";

export interface DigestShape {
  readonly timezone: string;
  readonly max_items: number;
  readonly board_weekday: BoardWeekday;
  /** Today's weekday when a change in the last seven days moved the board away from it and no board has gone since. */
  readonly board_also: Weekday | null;
  readonly critical_reminder_days: number;
  readonly high_reminder_days: number;
  /** A run with nothing to itemise (the quiet or coverage layout) is posted. */
  readonly post_quiet: boolean;
  /** The HTML board is written and linked. */
  readonly dashboard: boolean;
}

const DAY_MS = 86_400_000;
const WEEKDAYS: readonly Weekday[] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

function isWeekday(v: unknown): v is Weekday {
  return typeof v === "string" && (WEEKDAYS as readonly string[]).includes(v);
}

// The calendar date of an instant in an IANA zone, YYYY-MM-DD; UTC's when the zone is unknown to this runtime.
function dateIn(ms: number, timezone: string): string {
  try {
    return new Intl.DateTimeFormat("en-CA", {
      timeZone: timezone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    }).format(ms);
  } catch {
    return new Date(ms).toISOString().slice(0, 10);
  }
}

// The day a change moved the board away from, while the board it owed has not gone out.
function boardAlso(state: FoldState | null, now: Weekday, timezone: string, nowMs: number): Weekday | null {
  if (state === null) return null;
  const since = nowMs - 7 * DAY_MS;
  const { base, changes } = changesSince(state, "digest.board_weekday", since, nowMs);
  const today = dateIn(nowMs, timezone);
  const owed = new Set<Weekday>();
  let current: unknown = base;
  let next = 0;
  for (let t = since; ; t += DAY_MS) {
    const date = dateIn(t, timezone);
    const last = date >= today;
    // Every change dated on or before this date has taken effect; one dated today counts from today.
    while (next < changes.length) {
      const c = changes[next] as (typeof changes)[number];
      if (dateIn(c.at_ms, timezone) > date) break;
      if (isWeekday(c.before) && c.before !== c.after) owed.add(c.before);
      current = c.after;
      next += 1;
    }
    const day = last ? weekdayIn(nowMs, timezone) : weekdayIn(t, timezone);
    if (last) return day !== now && owed.has(day) ? day : null;
    if (day === current || owed.has(day)) owed.clear();
  }
}

/** The digest shape for this run: the fold's `digest.*`, with the log profile's wiring. */
export function digestShape(config: LoadedConfig, state: FoldState | null, nowMs: number): DigestShape {
  const d = config.policy.digest;
  const log = config.config.scan.profile === "log";
  const board: BoardWeekday = log ? "never" : d.board_weekday;
  return Object.freeze({
    timezone: d.timezone,
    max_items: d.max_items,
    board_weekday: board,
    board_also: board === "never" ? null : boardAlso(state, board, d.timezone, nowMs),
    critical_reminder_days: d.critical_reminder_days,
    high_reminder_days: d.high_reminder_days,
    post_quiet: log ? false : !d.quiet_posts,
    dashboard: d.dashboard,
  });
}
