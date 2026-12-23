import type { EventRecord } from "../../model/index.js";

// Events are time ordered. Keep the earliest window on ties and copy its members only once.
// A forward window includes the rest of the interval after the last distinct name was seen.
export function distinctWindow(
  events: readonly EventRecord[],
  span: number,
  field: "region" | "event_name",
  direction: "forward" | "trailing",
): EventRecord[] {
  const times = events.map((e) => Date.parse(e.time));
  const counts = new Map<string, number>();
  let lo = 0;
  let start = 0;
  let end = 0;
  let most = 0;
  for (const [hi, event] of events.entries()) {
    while ((times[hi] as number) - (times[lo] as number) > span) {
      const key = (events[lo++] as EventRecord)[field];
      const count = counts.get(key) as number;
      if (count === 1) counts.delete(key);
      else counts.set(key, count - 1);
    }
    const key = event[field];
    counts.set(key, (counts.get(key) ?? 0) + 1);
    if (counts.size > most) {
      most = counts.size;
      start = lo;
      end = hi + 1;
    }
  }
  if (direction === "forward") {
    while (end < events.length && (times[end] as number) - (times[start] as number) <= span) end++;
  }
  return events.slice(start, end);
}
