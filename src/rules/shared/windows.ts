import type { EventRecord } from "../../model/index.js";

// Time windows over event lists, shared by the behavioural log rules (V-018, V-005).

export const HOUR_MS = 3_600_000;

export const byTime = (a: EventRecord, b: EventRecord): number =>
  a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0;

// The densest one-hour stretch of the time-ordered events: densestWithin over an hour.
export function densestHour(
  events: readonly EventRecord[],
  keyOf: (e: EventRecord) => string | readonly string[],
  min: number,
  prefer?: (e: EventRecord) => boolean,
): EventRecord[] | null {
  return densestWithin(events, keyOf, min, HOUR_MS, prefer);
}

export function outcomeHour(
  events: readonly EventRecord[],
  keyOf: (e: EventRecord) => string,
  min: number,
  critical: (e: EventRecord) => boolean,
): EventRecord[] | null {
  const successful = (e: EventRecord) => e.error_code === undefined;
  const criticalCalls = new Set(events.filter((e) => successful(e) && critical(e)));
  const preferred = (e: EventRecord) => criticalCalls.has(e);
  const mixed = densestHour(events, keyOf, min, preferred);
  const completed = densestHour(events.filter(successful), keyOf, min, preferred);
  if (!mixed || !completed) return completed ?? mixed;
  if (mixed.some(preferred) && !completed.some(preferred)) return mixed;
  const included = new Set(mixed);
  return completed.every((e) => included.has(e)) ? mixed : completed;
}

// The densest stretch of at most `spanMs` of the time-ordered events, measured by how many distinct `key`s it holds (an
// event may hold several: one call that names many resources counts each); null below `min`; among stretches equally
// rich in keys, the one with the most events.
export function densestWithin(
  events: readonly EventRecord[],
  keyOf: (e: EventRecord) => string | readonly string[],
  min: number,
  spanMs: number,
  prefer?: (e: EventRecord) => boolean,
): EventRecord[] | null {
  const keys = (e: EventRecord): readonly string[] => {
    const k = keyOf(e);
    return typeof k === "string" ? [k] : k;
  };
  const held = new Map<string, number>();
  let best: [number, number] | null = null;
  let bestN = 0;
  let bestPreferred = false;
  let preferred = 0;
  let lo = 0;
  for (let hi = 0; hi < events.length; hi++) {
    const e = events[hi] as EventRecord;
    for (const k of keys(e)) held.set(k, (held.get(k) ?? 0) + 1);
    if (prefer?.(e)) preferred++;
    while (Date.parse(e.time) - Date.parse((events[lo] as EventRecord).time) > spanMs) {
      const leaving = events[lo] as EventRecord;
      if (prefer?.(leaving)) preferred--;
      for (const k of keys(leaving)) {
        const n = (held.get(k) ?? 1) - 1;
        if (n === 0) held.delete(k);
        else held.set(k, n);
      }
      lo++;
    }
    // Among the windows holding the most distinct keys, the one with the most events.
    if (held.size < min) continue;
    const hasPreferred = preferred > 0;
    const denser = held.size > bestN || (held.size === bestN && best !== null && hi - lo > best[1] - best[0]);
    if (best === null || (hasPreferred === bestPreferred ? denser : hasPreferred)) {
      bestPreferred = hasPreferred;
      bestN = held.size;
      best = [lo, hi];
    }
  }
  return best !== null && bestN >= min ? events.slice(best[0], best[1] + 1) : null;
}
