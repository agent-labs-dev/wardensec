import type { AccountId, Region } from "../../model/index.js";
import type { LookedUpEvent, LookupFn, TrailEvent } from "./trail-event.js";

// Degraded mode's reader (5.). Per cycle it reads at most POLL_PAGES_PER_SCOPE pages of one scope (5 s at 2 rps)
// and POLL_PAGES_PER_CYCLE pages in all; scopes it cannot reach this cycle are polled first next cycle. What is owed is
// never dropped quietly.

export const POLL_OVERLAP_MS = 20 * 60_000;
export const POLL_PAGES_PER_SCOPE = 10;
export const POLL_PAGES_PER_CYCLE = 120;
export const POLL_SEEN_MAX = 5_000;
export const POLL_OWED_MAX = 8;
const HISTORY_KEEPS_MS = 90 * 24 * 3600_000;

const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;

export interface Interval {
  /** Epoch ms, inclusive. */
  readonly from: number;
  /** Epoch ms, inclusive. */
  readonly to: number;
}

export interface PollState {
  /** When the scope entered event_history: the first window starts an overlap before it. */
  readonly since: number;
  readonly last_polled: number | null;
  /** Windows still to read, oldest first. */
  readonly owed: readonly Interval[];
  /** Event ids handed over, with their event time, kept for the overlap. */
  readonly seen: readonly (readonly [string, number])[];
  /** Milliseconds of Event history given up because AWS does not keep them that long. */
  readonly lost_ms: number;
}

export function freshPoll(since: number): PollState {
  return { since, last_polled: null, owed: [], seen: [], lost_ms: 0 };
}

export interface ScopeRef {
  readonly account: string;
  readonly region: string;
}

export interface PolledRef {
  readonly account: string;
  readonly region: string;
  readonly eventId: string;
  /** Epoch ms of the event's own time. */
  readonly at: number;
}

export interface PollResult {
  readonly account: string;
  readonly region: string;
  /** New write events, parsed, of this scope only: what the lane rules evaluate in the lane's place. */
  readonly events: TrailEvent[];
  /** Every new event's id and time, for the delivery proof (src/lane/degraded.ts deliveryProof). */
  readonly refs: PolledRef[];
  readonly pages: number;
  /** Every owed window was read to its end and nothing was given up. */
  readonly complete: boolean;
  /** Rows without a readable CloudTrailEvent: counted, never evaluated. */
  readonly unparsed: number;
  /** Rows whose event names another account or region: dropped. */
  readonly foreign: number;
  readonly state: PollState;
}

function merge(windows: readonly Interval[]): Interval[] {
  const sorted = [...windows].filter((w) => w.to >= w.from).sort((a, b) => a.from - b.from || a.to - b.to);
  const out: Interval[] = [];
  for (const w of sorted) {
    const last = out[out.length - 1];
    if (last !== undefined && w.from <= last.to + 1)
      out[out.length - 1] = { from: last.from, to: Math.max(last.to, w.to) };
    else out.push({ ...w });
  }
  // Too many windows: the oldest two become their hull. Wider, never narrower.
  while (out.length > POLL_OWED_MAX) {
    const [a, b, ...rest] = out;
    if (a === undefined || b === undefined) break;
    out.splice(0, out.length, { from: a.from, to: b.to }, ...rest);
  }
  return out;
}

/** One poll of one scope: every owed window and the new one, newest first, under `maxPages`. */
export async function pollScope(
  lookup: LookupFn,
  scope: ScopeRef,
  state: PollState,
  now: number,
  maxPages: number,
): Promise<PollResult> {
  if (!ACCOUNT.test(scope.account) || !REGION.test(scope.region)) throw new Error("poll scope is not AWS-shaped");
  const start = (state.last_polled ?? state.since) - POLL_OVERLAP_MS;
  let owed = merge([...state.owed, { from: start, to: now }]);
  let lost = state.lost_ms;
  const keepFrom = now - HISTORY_KEEPS_MS;
  owed = owed.flatMap((w) => {
    if (w.to < keepFrom) {
      lost += w.to - w.from + 1;
      return [];
    }
    if (w.from < keepFrom) {
      lost += keepFrom - w.from;
      return [{ from: keepFrom, to: w.to }];
    }
    return [w];
  });

  const seen = new Map(state.seen);
  const events: TrailEvent[] = [];
  const refs: PolledRef[] = [];
  let unparsed = 0;
  let foreign = 0;
  let pages = 0;
  let stopped = false;
  const left: Interval[] = [];
  // Newest window first: the freshest events are the ones a rule can still act on.
  for (const w of [...owed].reverse()) {
    const budget = maxPages - pages;
    if (budget <= 0 || stopped) {
      left.push(w);
      continue;
    }
    const r = await lookup({
      account: scope.account as AccountId,
      region: scope.region as Region,
      key: "ReadOnly",
      value: "false",
      start: new Date(w.from),
      end: new Date(w.to),
      maxPages: budget,
    });
    pages += r.pages;
    let oldest = Number.POSITIVE_INFINITY;
    for (const row of r.events) {
      const at = Date.parse(row.EventTime);
      if (Number.isFinite(at)) oldest = Math.min(oldest, at);
      if (seen.has(row.EventId)) continue;
      seen.set(row.EventId, Number.isFinite(at) ? at : now);
      const handed = handOver(row, scope);
      if (handed === "unparsed") unparsed += 1;
      else if (handed === "foreign") foreign += 1;
      else {
        events.push(handed);
        refs.push({ account: scope.account, region: scope.region, eventId: row.EventId, at });
      }
    }
    if (!r.exhausted) {
      stopped = r.stop !== undefined;
      // Event history pages newest first: what is left is the window's older part, down to the oldest row read.
      left.push(Number.isFinite(oldest) && oldest >= w.from ? { from: w.from, to: Math.min(w.to, oldest) } : w);
    }
  }

  // Ids are kept for twice the overlap, newest first up to the cap: a late row inside the overlap is still known.
  const keepSeen = now - 2 * POLL_OVERLAP_MS;
  const kept = [...seen]
    .filter(([, at]) => at >= keepSeen)
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
    .slice(0, POLL_SEEN_MAX);
  const remaining = merge(left);
  return {
    account: scope.account,
    region: scope.region,
    events,
    refs,
    pages,
    complete: remaining.length === 0 && lost === state.lost_ms,
    unparsed,
    foreign,
    state: { since: state.since, last_polled: now, owed: remaining, seen: kept, lost_ms: lost },
  };
}

function handOver(row: LookedUpEvent, scope: ScopeRef): TrailEvent | "unparsed" | "foreign" {
  const e = row.CloudTrailEvent;
  if (e === null || e.eventID !== row.EventId) return "unparsed";
  if (e.recipientAccountId !== scope.account || e.awsRegion !== scope.region) return "foreign";
  return e;
}

export interface PollBudget {
  readonly pagesPerScope?: number;
  readonly pagesPerCycle?: number;
}

export interface DegradedPollScope extends ScopeRef {
  readonly poll: PollState;
}

/** One cycle's polls: the least recently polled scopes first, until the cycle's pages are spent. */
export async function pollDegraded(
  lookup: LookupFn,
  scopes: readonly DegradedPollScope[],
  now: number,
  budget: PollBudget = {},
): Promise<{ results: PollResult[]; skipped: number }> {
  const perScope = budget.pagesPerScope ?? POLL_PAGES_PER_SCOPE;
  let left = budget.pagesPerCycle ?? POLL_PAGES_PER_CYCLE;
  const order = [...scopes].sort(
    (a, b) =>
      (a.poll.last_polled ?? Number.NEGATIVE_INFINITY) - (b.poll.last_polled ?? Number.NEGATIVE_INFINITY) ||
      (a.account < b.account ? -1 : a.account > b.account ? 1 : a.region < b.region ? -1 : a.region > b.region ? 1 : 0),
  );
  const results: PollResult[] = [];
  let skipped = 0;
  for (const s of order) {
    if (left <= 0) {
      skipped += 1;
      continue;
    }
    const r = await pollScope(lookup, s, s.poll, now, Math.min(perScope, left));
    left -= Math.max(1, r.pages);
    results.push(r);
  }
  return { results, skipped };
}
