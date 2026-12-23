import { AGGREGATE_WINDOW_DAYS, type DailyAggregate } from "../../model/aggregates.js";
import { type EventRecord, UaClass } from "../../model/event.js";
import { Region, type Tid } from "../../model/primitives.js";
import type { CheckResult, ClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import {
  authenticatedSuccess,
  cite,
  confirmed,
  eventOf,
  eventsBy,
  principalOf,
  rejected,
  undecidable,
} from "./common.js";

// `first_use`: the principal's successful, authenticated use of a value, with zero prior successful authenticated
// occurrences over at least 7 complete days in the 30 before it; otherwise undecidable.

export const FIRST_USE_MIN_DAYS = 7;
const DAY_MS = 86_400_000;
const HOUR = /^(?:0|[1-9][0-9]{0,2})$/;
const HOURS_PER_WEEK = 168;
const TIERS: ReadonlySet<string> = new Set(["admin", "privesc", "data", "funds"]);
const SERVICE = /^[a-z0-9-]{1,64}$/;

type Counted = "region" | "network";

// Whether a word names a value of the dimension at all; a word outside it is refused, never echoed.
function wordFits(dimension: ClaimOf<"first_use">["dimension"], v: string): boolean {
  switch (dimension) {
    case "region":
      return Region.safeParse(v).success;
    case "network":
      return false;
    case "service":
      return SERVICE.test(v);
    case "hour_of_week":
      return HOUR.test(v) && Number(v) < HOURS_PER_WEEK;
    case "ua_class":
      return UaClass.safeParse(v).success;
    case "tier":
      return TIERS.has(v);
  }
}

// The counter key's value part for an event, or undefined when the event lacks it.
function dimensionValue(dimension: Counted, e: EventRecord): string | undefined {
  return dimension === "region" ? e.region : e.src.net_h;
}

function counter(dimension: Counted, d: DailyAggregate): Readonly<Record<string, number>> {
  return dimension === "region" ? d.principal_regions : d.principal_net;
}

export function dayComplete(d: DailyAggregate, account: string, regions: readonly string[]): boolean {
  return regions.every((r) => {
    const prefix = `${account}|${r}|`;
    const done = Object.keys(d.days_complete).filter((k) => k.startsWith(prefix));
    const read = Object.keys(d.drained).filter((k) => k.startsWith(prefix));
    return done.length > 0 && read.every((k) => Object.hasOwn(d.days_complete, k));
  });
}

export function checkFirstUse(c: ClaimOf<"first_use">, store: EvidenceStore): CheckResult {
  const isTid = c.value.startsWith("t/");
  if (!isTid && !wordFits(c.dimension, c.value)) return rejected("CLAIM_VOCAB");
  const p = principalOf(c.principal, store);
  if (!p.ok) return p.result;
  if (c.dimension !== "region" && c.dimension !== "network") return undecidable("BASELINE_ABSENT");
  const dimension: Counted = c.dimension;
  const own = eventsBy(p.v, store);
  const fields = dimension === "region" ? ["principal.arn_h", "region"] : ["principal.arn_h", "src.net_h"];

  let use: EventRecord;
  if (isTid) {
    const r = eventOf(c.value as Tid, store);
    if (!r.ok) return r.result;
    use = r.v;
    if (use.principal.arn_h !== p.v || !authenticatedSuccess(use)) return rejected("MISMATCH");
    if (dimensionValue(dimension, use) === undefined) return undecidable("FIELD_ABSENT");
  } else {
    const found = own.find((e) => authenticatedSuccess(e) && dimensionValue(dimension, e) === c.value);
    if (found === undefined) return undecidable("NOT_COVERED");
    use = found;
  }
  const value = dimensionValue(dimension, use) as string;
  const useMs = Date.parse(use.time);
  const same = own.filter((e) => dimensionValue(dimension, e) === value);
  const earlier = same.find((e) => authenticatedSuccess(e) && Date.parse(e.time) < useMs);
  if (earlier !== undefined) return rejected("MISMATCH", [cite(earlier, fields), cite(use, fields)]);

  const aggs = store.aggregates;
  if (aggs === null) return undecidable("BASELINE_STARVED");
  const key = `${p.v}|${value}`;
  const useDay = use.time.slice(0, 10);
  const today = aggs.daily[useDay];
  if (today === undefined) {
    if (useDay !== store.horizon.slice(0, 10)) return undecidable("BASELINE_STARVED");
  } else {
    const inStore = same.filter((e) => e.time.slice(0, 10) === useDay).length;
    if ((counter(dimension, today)[key] ?? 0) > inStore) return undecidable("BASELINE_MIXED");
  }
  const regions = store.coverage.regions_by_account[use.account] ?? [use.region];
  const startMs = Date.parse(`${useDay}T00:00:00Z`);
  let complete = 0;
  for (let i = 1; i <= AGGREGATE_WINDOW_DAYS; i++) {
    const d = aggs.daily[new Date(startMs - i * DAY_MS).toISOString().slice(0, 10)];
    if (d === undefined) continue;
    if ((counter(dimension, d)[key] ?? 0) > 0) return undecidable("BASELINE_MIXED");
    if (dayComplete(d, use.account, regions)) complete++;
  }
  if (complete < FIRST_USE_MIN_DAYS) return undecidable("BASELINE_STARVED");
  return confirmed([cite(use, fields)]);
}
