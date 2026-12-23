// The scan grid, in one place and with no dependency.

// The tick, its late limit and its wall. Five minutes: a tick and its change check need up to 240 s.
export const SCAN_TICK_PERIOD_MS = 5 * 60_000;
export const SCAN_TICK_LATE_MS = 2 * 60_000;
export const SCAN_TICK_WALL_MS = 3 * 60_000;
// The old tick: what must not speed up with the tick stays on it.
export const QUARTER_HOUR_MS = 15 * 60_000;

export function tickMarkAtOrBefore(ms: number): number {
  return Math.floor(ms / SCAN_TICK_PERIOD_MS) * SCAN_TICK_PERIOD_MS;
}

// Minutes past midnight UTC of `scan.anchor_utc`. The schema has already held it to HH:MM, so this cannot fail on a
// loaded config; an unparseable string reads as midnight rather than throwing inside a gate that must not.
export function anchorMinutes(anchor: string): number {
  const m = /^([01][0-9]|2[0-3]):([0-5][0-9])$/.exec(anchor);
  return m === null ? 0 : Number(m[1]) * 60 + Number(m[2]);
}

// Runs fire on the anchored grid anchor_utc + k x interval, never on "last finish + interval": the latter drifts later
// by each run's duration and destroys the predictable time of day people build habits around.
export function gridPointAtOrBefore(nowMs: number, anchorMin: number, intervalSeconds: number): number {
  const period = intervalSeconds * 1000;
  const origin = anchorMin * 60_000;
  return origin + Math.floor((nowMs - origin) / period) * period;
}

export function nextGridPoint(nowMs: number, anchorMin: number, intervalSeconds: number): number {
  return gridPointAtOrBefore(nowMs, anchorMin, intervalSeconds) + intervalSeconds * 1000;
}

// The cadence in the words a person uses for it.
export function intervalWords(seconds: number): string {
  const minutes = Math.round(seconds / 60);
  if (minutes % 1440 === 0) {
    const days = minutes / 1440;
    return days === 1 ? "every day" : `every ${days} days`;
  }
  if (minutes % 60 === 0) {
    const hours = minutes / 60;
    return hours === 1 ? "every hour" : `every ${hours} hours`;
  }
  return `every ${minutes} minutes`;
}
