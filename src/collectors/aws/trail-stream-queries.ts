import { z } from "zod";
import { EVENT_FAMILY_KEYS, EventFamily, type EventKey, LOOKUP_FAMILY_ORDER } from "../../model/event.js";

// The `trail-stream` reader's Logs Insights side, pure: the texts it sends and the row shapes it accepts back.

// The Insights result cap: a query answering exactly this many rows may have been cut.
export const STREAM_QUERY_LIMIT = 10_000;
// The rows one top-caller query answers: enough for every account of an organisation to show its busiest callers.
export const TOP_CALLER_LIMIT = 1_000;

// A CloudTrail source or name as it may appear in a query: the closed vocabulary AWS uses, nothing that could quote.
const SAFE_TOKEN = /^[A-Za-z0-9.-]+$/;

function quoted(value: string): string {
  if (!SAFE_TOKEN.test(value)) throw new TypeError("an event-family constant is not a plain token");
  return `"${value}"`;
}

// `(eventSource = "s" and eventName in ["a", "b"]) or …`, grouped by source in table order.
function familyFilter(keys: readonly EventKey[]): string {
  const bySource = new Map<string, string[]>();
  for (const key of keys) {
    const bar = key.indexOf("|");
    const source = key.slice(0, bar);
    const name = key.slice(bar + 1);
    bySource.set(source, [...(bySource.get(source) ?? []), name]);
  }
  return [...bySource.entries()]
    .map(([source, names]) => `(eventSource = ${quoted(source)} and eventName in [${names.map(quoted).join(", ")}])`)
    .join(" or ");
}

// The write sample has no names: every successful or refused write, newest first, to the cap.
const WRITE_SAMPLE_FILTER = "readOnly = 0";

function filterOf(family: EventFamily): string {
  return family === "write_sample" ? WRITE_SAMPLE_FILTER : familyFilter(EVENT_FAMILY_KEYS[family]);
}

// The families the stream reads: the lookup order (tamper first), then the families LookupEvents never reads (`sign`).
export const STREAM_FAMILIES: readonly EventFamily[] = [
  ...LOOKUP_FAMILY_ORDER,
  ...EventFamily.options.filter((f) => !LOOKUP_FAMILY_ORDER.includes(f)),
];

// One records query per family: the whole CloudTrail record, newest first, to the cap.
export const RECORDS_QUERY: Readonly<Record<EventFamily, string>> = Object.fromEntries(
  STREAM_FAMILIES.map((f) => [
    f,
    [
      "fields @timestamp, @message",
      `| filter ${filterOf(f)}`,
      "| sort @timestamp desc",
      `| limit ${STREAM_QUERY_LIMIT}`,
    ].join("\n"),
  ]),
) as Record<EventFamily, string>;

// The families one union read covers: every named family (the write sample is a sample of every write, read alone).
export const UNION_FAMILIES: readonly EventFamily[] = STREAM_FAMILIES.filter((f) => f !== "write_sample");

// Every key of the union families, once each, in stream order: the keys the per-key reads below are built for.
export const UNION_KEYS: readonly EventKey[] = [...new Set(UNION_FAMILIES.flatMap((f) => EVENT_FAMILY_KEYS[f]))];

const recordsOf = (filter: string): string =>
  ["fields @timestamp, @message", `| filter ${filter}`, "| sort @timestamp desc", `| limit ${STREAM_QUERY_LIMIT}`].join(
    "\n",
  );

// The named families read together: Insights bills every byte of the log group in the time range whatever the filter,
// so one scan answers every family and the rows are split by family on the answer.
export const UNION_RECORDS_QUERY: string = recordsOf(familyFilter(UNION_KEYS));

// Asked only when the union read answered the cap: how many rows each key holds in the window.
export const UNION_NAME_COUNT_QUERY: string = [
  `filter ${familyFilter(UNION_KEYS)}`,
  "| stats count(*) as n by eventSource, eventName",
].join("\n");

// Every union key but one: when a single key floods the window, one scan reads every other key whole.
export const EXCEPT_RECORDS_QUERY: Readonly<Record<EventKey, string>> = Object.fromEntries(
  UNION_KEYS.map((k) => [k, recordsOf(familyFilter(UNION_KEYS.filter((o) => o !== k)))]),
);

// One key alone: a key the counts show undrained that no flood-excepting read could reach.
export const KEY_RECORDS_QUERY: Readonly<Record<EventKey, string>> = Object.fromEntries(
  UNION_KEYS.map((k) => [k, recordsOf(familyFilter([k]))]),
);

// The busiest callers of a family, per account (OBSERVABILITY-FIT 1.4): what lets a starved or flooded read name the
// principal behind it. Which callers are the install's own is decided on the answer, by keyed hash, never here.
export const TOP_CALLER_QUERY: Readonly<Record<EventFamily, string>> = Object.fromEntries(
  STREAM_FAMILIES.map((f) => [
    f,
    [
      `filter ${filterOf(f)}`,
      "| stats count(*) as n by recipientAccountId, userIdentity.arn",
      "| sort n desc",
      `| limit ${TOP_CALLER_LIMIT}`,
    ].join("\n"),
  ]),
) as Record<EventFamily, string>;

// The stream's delivery lag over the read window: how many records, the newest record's time, and the p99 of ingestion
// time minus record time.
export const LAG_QUERY = [
  "stats count(*) as n, max(toMillis(@timestamp)) as newest_ms,",
  "pct(toMillis(@ingestionTime) - toMillis(@timestamp), 99) as p99_ms",
].join(" ");

// ---- rows ----

// Insights renders every value as a string.
const count = z.string().regex(/^\d+$/).transform(Number);

export const RecordRow = z.object({ "@message": z.string().min(2).max(262_144) });
export type RecordRow = z.infer<typeof RecordRow>;

export const NameCountRow = z.object({
  eventSource: z.string().regex(SAFE_TOKEN).max(128),
  eventName: z.string().regex(SAFE_TOKEN).max(128),
  n: count,
});
export type NameCountRow = z.infer<typeof NameCountRow>;

export const TopCallerRow = z.object({
  recipientAccountId: z.string().regex(/^\d{12}$/),
  "userIdentity.arn": z.string().min(1).max(2048),
  n: count,
});
export type TopCallerRow = z.infer<typeof TopCallerRow>;

const millis = z
  .string()
  .regex(/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/)
  .transform(Number)
  .pipe(z.number());

export const LagRow = z.object({ n: count, newest_ms: millis.optional(), p99_ms: millis.optional() });
export type LagRow = z.infer<typeof LagRow>;
