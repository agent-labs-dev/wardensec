import { AGGREGATE_WINDOW_DAYS } from "../../model/aggregates.js";
import type { EventRecord } from "../../model/event.js";
import type { Finding } from "../../model/finding.js";
import type { FieldPath, IsoDateTime, KeyedHash, Tid } from "../../model/primitives.js";
import type { CheckResult } from "../claims.js";
import { fingerprintKey, fingerprintOf } from "../fingerprint.js";
import type { OddityRow } from "../oddities.js";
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
import { dayComplete } from "./first_use.js";

// `seen_before`, code only: the value a call shows on one dimension had successful, authenticated use by the
// same principal on at least SEEN_BEFORE_MIN_DAYS complete days of the 30 before it.

export const SEEN_BEFORE_MIN_DAYS = 5;
export const SEEN_BEFORE_DIMENSIONS = ["network", "fingerprint"] as const;
export type SeenBeforeDimension = (typeof SEEN_BEFORE_DIMENSIONS)[number];
// How many earlier calls a fingerprint statement cites besides the use.
const PRIOR_CITES_MAX = 3;
const DAY_MS = 86_400_000;

export interface SeenBeforeClaim {
  readonly t: "seen_before";
  // A user- handle, or the event whose principal it is.
  readonly principal: string;
  readonly dimension: SeenBeforeDimension;
  // The call that shows the value.
  readonly value: Tid;
}

export interface SeenBeforeInput {
  // The tick's oddity set (src/intel/oddities.ts): an oddity on the principal moves the cutoff earlier.
  readonly oddities?: readonly OddityRow[];
}

export interface SeenBeforeResult extends CheckResult {
  // Complete days before the cutoff, within the 30 before the use, with the value seen. 0 when not counted.
  readonly days: number;
  readonly of_days: typeof AGGREGATE_WINDOW_DAYS;
  // The earliest finding or oddity on the principal, when one moved the cutoff before the use.
  readonly cutoff: IsoDateTime | null;
}

const dayOf = (iso: string): string => iso.slice(0, 10);

function result(r: CheckResult, days = 0, cutoff: IsoDateTime | null = null): SeenBeforeResult {
  return { ...r, days, of_days: AGGREGATE_WINDOW_DAYS, cutoff };
}

type Marked = Pick<Finding, "evidence" | "resources" | "facts">;

// Whether a finding is on the principal: one of its cited calls was made by it, or one of its resources is it.
function findingOn(f: Marked, p: KeyedHash, store: EvidenceStore): boolean {
  return citesCallBy(f, p, store) || f.resources.some((r) => store.handles.get(r.handle) === p);
}

// An earlier board's finding carries that run's handles: by a cited call or its keyed principal, never by handle.
function earlierFindingOn(f: Marked, p: KeyedHash, store: EvidenceStore): boolean {
  return citesCallBy(f, p, store) || f.facts.principal_h === p;
}

function citesCallBy(f: Marked, p: KeyedHash, store: EvidenceStore): boolean {
  return f.evidence.some((c) => c.ref.startsWith("t/") && store.events.get(c.ref as Tid)?.principal.arn_h === p);
}

/**
 * The earliest finding or oddity on the principal in the 30 days before `beforeMs`, one from before them clamped to the
 * window's start, or null.
 */
export function earliestMark(
  p: KeyedHash,
  store: EvidenceStore,
  input: SeenBeforeInput,
  beforeMs: number,
): string | null {
  const from = beforeMs - AGGREGATE_WINDOW_DAYS * DAY_MS;
  const fromIso = new Date(from).toISOString();
  let min: string | null = null;
  // A mark from before the window still stands (an open finding first seen 45 days ago): clamped to the window's start,
  // so no day of the window counts as clean.
  const take = (iso: string): void => {
    const t = Date.parse(iso);
    if (Number.isNaN(t)) return;
    const at = t < from ? fromIso : new Date(t).toISOString();
    if (min === null || at < min) min = at;
  };
  for (const f of store.findings.values()) if (findingOn(f, p, store)) take(f.first_seen);
  for (const f of store.history.baseline) if (earlierFindingOn(f, p, store)) take(f.first_seen);
  // A finding on the principal resolved in the window carries no first_seen: when it started is unknown, so no day of
  // the window is clean (proof or silence).
  for (const r of store.history.resolved) {
    const at = Date.parse(r.resolved_at);
    if (r.principal_h === p && at >= from && at <= beforeMs) take(new Date(from).toISOString());
  }
  for (const row of input.oddities ?? []) {
    if (store.handles.get(row.principal) === p) take(row.first_at);
    for (const t of row.refs) {
      const e = store.events.get(t);
      if (e !== undefined && e.principal.arn_h === p) take(e.time);
    }
  }
  return min;
}

function fpKey(e: EventRecord): string | undefined {
  const f = fingerprintOf(e);
  return f === undefined ? undefined : fingerprintKey(f);
}

const FIELDS: Readonly<Record<SeenBeforeDimension, FieldPath[]>> = {
  network: ["principal.arn_h", "src.net_h"],
  fingerprint: ["principal.arn_h", "conn"],
};

export function checkSeenBefore(
  c: SeenBeforeClaim,
  store: EvidenceStore,
  input: SeenBeforeInput = {},
): SeenBeforeResult {
  const p = principalOf(c.principal, store);
  if (!p.ok) return result(p.result);
  const u = eventOf(c.value, store);
  if (!u.ok) return result(u.result);
  const use = u.v;
  if (use.principal.arn_h !== p.v || !authenticatedSuccess(use)) return result(rejected("MISMATCH"));
  const value = c.dimension === "network" ? use.src.net_h : fpKey(use);
  if (value === undefined) return result(undecidable("FIELD_ABSENT"));
  const aggs = store.aggregates;
  if (aggs === null) return result(undecidable("BASELINE_STARVED"));

  const useMs = Date.parse(use.time);
  const mark = earliestMark(p.v, store, input, useMs);
  const cutoff = mark !== null && mark < use.time ? mark : null;
  const lastDay = dayOf(cutoff ?? use.time);
  const regions = store.coverage.regions_by_account[use.account] ?? [use.region];
  const priors =
    c.dimension === "fingerprint"
      ? eventsBy(p.v, store).filter((e) => authenticatedSuccess(e) && fpKey(e) === value)
      : [];
  const startMs = Date.parse(`${dayOf(use.time)}T00:00:00Z`);
  let days = 0;
  const cites = [cite(use, FIELDS[c.dimension])];
  for (let i = 1; i <= AGGREGATE_WINDOW_DAYS; i++) {
    const date = new Date(startMs - i * DAY_MS).toISOString().slice(0, 10);
    // Strictly before the cutoff's day: the day of the first mark is not clean.
    if (date >= lastDay) continue;
    const d = aggs.daily[date];
    if (d === undefined || !dayComplete(d, use.account, regions)) continue;
    if (c.dimension === "network") {
      if ((d.principal_net[`${p.v}|${value}`] ?? 0) > 0) days++;
      continue;
    }
    const seen = priors.find((e) => dayOf(e.time) === date);
    if (seen === undefined) continue;
    days++;
    if (cites.length <= PRIOR_CITES_MAX) cites.push(cite(seen, FIELDS.fingerprint));
  }
  if (days < SEEN_BEFORE_MIN_DAYS) return result(undecidable("BASELINE_STARVED"), days, cutoff);
  return result(confirmed(cites), days, cutoff);
}
