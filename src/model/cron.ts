// The CronJob schedule dialect, in one place: the console reads it to say when the next run starts
// and the dead-man self-check reads it to decide what evaluation window the alarm needs (selfcheck/deadman.ts).

const MACROS: Readonly<Record<string, string>> = {
  "@yearly": "0 0 1 1 *",
  "@annually": "0 0 1 1 *",
  "@monthly": "0 0 1 * *",
  "@weekly": "0 0 * * 0",
  "@daily": "0 0 * * *",
  "@midnight": "0 0 * * *",
  "@hourly": "0 * * * *",
};
const MONTH_NAMES = ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"] as const;
const DAY_NAMES = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"] as const;
// Far enough that a schedule firing once a year is found; a schedule that never fires (30 February) stops here.
const HORIZON_YEARS = 5;

interface CronField {
  values: ReadonlySet<number>;
  // `*` or `?` with no step: the field does not restrict, which decides how the two day fields combine.
  star: boolean;
}

function fieldValue(token: string, names: readonly string[] | undefined, offset: number): number | null {
  if (/^[0-9]{1,2}$/.test(token)) return Number(token);
  const i = names?.indexOf(token.toUpperCase()) ?? -1;
  return i < 0 ? null : i + offset;
}

function parseField(expr: string, min: number, max: number, names?: readonly string[], offset = 0): CronField | null {
  const values = new Set<number>();
  let star = false;
  for (const part of expr.split(",")) {
    const [range, stepText, extra] = part.split("/");
    if (range === undefined || extra !== undefined) return null;
    let step = 1;
    if (stepText !== undefined) {
      if (!/^[0-9]{1,2}$/.test(stepText) || Number(stepText) < 1) return null;
      step = Number(stepText);
    }
    let lo: number | null;
    let hi: number | null;
    if (range === "*" || range === "?") {
      lo = min;
      hi = max;
      if (step === 1) star = true;
    } else {
      const [first, last, more] = range.split("-");
      if (first === undefined || more !== undefined) return null;
      lo = fieldValue(first, names, offset);
      // "N/step" runs from N to the end of the field, as robfig/cron (the CronJob controller's parser) reads it.
      hi = last === undefined ? (stepText === undefined ? lo : max) : fieldValue(last, names, offset);
    }
    if (lo === null || hi === null || lo < min || hi > max || lo > hi) return null;
    for (let v = lo; v <= hi; v += step) values.add(v);
  }
  return { values, star };
}

// The first minute strictly after `after` at which a five-field CronJob schedule fires, in UTC (the CronJob sets no
// timeZone and the control plane's clock is UTC), or null for a schedule this reader does not understand or that never
// fires.
export function nextCronRun(schedule: string, after: Date): Date | null {
  const text = schedule.trim();
  const fields = (MACROS[text.toLowerCase()] ?? text).split(/\s+/);
  if (fields.length !== 5) return null;
  const [mi, ho, dom, mo, dow] = fields as [string, string, string, string, string];
  const minutes = parseField(mi, 0, 59);
  const hours = parseField(ho, 0, 23);
  const days = parseField(dom, 1, 31);
  const months = parseField(mo, 1, 12, MONTH_NAMES, 1);
  // 7 is Sunday as well as 0.
  const weekdays = parseField(dow, 0, 7, DAY_NAMES, 0);
  if (minutes === null || hours === null || days === null || months === null || weekdays === null) return null;
  const dayMatches = (t: Date): boolean => {
    const weekday = t.getUTCDay();
    const byDate = days.values.has(t.getUTCDate());
    const byWeekday = weekdays.values.has(weekday) || (weekday === 0 && weekdays.values.has(7));
    return days.star || weekdays.star ? byDate && byWeekday : byDate || byWeekday;
  };
  const start = Math.floor(after.getTime() / 60_000) * 60_000 + 60_000;
  const horizon = Date.UTC(new Date(start).getUTCFullYear() + HORIZON_YEARS, 0, 1);
  let t = new Date(start);
  while (t.getTime() < horizon) {
    const y = t.getUTCFullYear();
    const m = t.getUTCMonth();
    const d = t.getUTCDate();
    const h = t.getUTCHours();
    if (!months.values.has(m + 1)) {
      t = new Date(Date.UTC(y, m + 1, 1));
    } else if (!dayMatches(t)) {
      t = new Date(Date.UTC(y, m, d + 1));
    } else if (!hours.values.has(h)) {
      t = new Date(Date.UTC(y, m, d, h + 1));
    } else if (!minutes.values.has(t.getUTCMinutes())) {
      t = new Date(t.getTime() + 60_000);
    } else {
      return t;
    }
  }
  return null;
}

// How long this schedule may legitimately stay silent, in seconds: the widest gap between consecutive fires over the
// next SAMPLE_FIRES of them.
const SAMPLE_FIRES = 64;

export function scheduleIntervalSeconds(schedule: string, from: Date): number | null {
  let previous = nextCronRun(schedule, from);
  if (previous === null) return null;
  let widest = 0;
  for (let i = 0; i < SAMPLE_FIRES; i += 1) {
    const next = nextCronRun(schedule, previous);
    if (next === null) break;
    widest = Math.max(widest, next.getTime() - previous.getTime());
    previous = next;
  }
  return widest === 0 ? null : Math.round(widest / 1000);
}
