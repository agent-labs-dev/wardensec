import type { AccountId, EventRecord, Facts, Finding, Region, Sha256Hex } from "../../model/index.js";
import type { CoverageView, ScopeRef } from "../types.js";
import { densestWithin } from "./windows.js";

// One principal's bursts, shared by the burst checks (V-043, V-018). A burst is one run of the principal's calls with
// no quiet gap longer than the check's window that somewhere holds the check's count of distinct keys within that
// window. A later burst by the same principal is the same finding seen again: the row cites the latest burst and counts
// every burst its read window holds.

export interface Burst {
  // The burst's calls, time-ordered.
  readonly events: readonly EventRecord[];
  readonly from: string;
}

// `events` time-ordered and already one principal's calls of the check.
export function burstsOf(
  events: readonly EventRecord[],
  keyOf: (e: EventRecord) => string | readonly string[],
  min: number,
  spanMs: number,
): Burst[] {
  const runs: EventRecord[][] = [];
  let last = Number.NEGATIVE_INFINITY;
  for (const e of events) {
    const t = Date.parse(e.time);
    if (t - last > spanMs || runs.length === 0) runs.push([]);
    (runs.at(-1) as EventRecord[]).push(e);
    last = t;
  }
  return runs
    .filter((r) => densestWithin(r, keyOf, min, spanMs) !== null)
    .map((r) => ({ events: r, from: (r[0] as EventRecord).time }));
}

const second = (iso: string): string => `${new Date(Date.parse(iso)).toISOString().slice(0, 19)}Z`;

// The open row the board holds for this finding: what it counted before this read.
export interface BurstPrior {
  readonly bursts: number;
  readonly first: string;
  readonly last: string;
  // The latest call the row's read held (facts.last_call_at): where the latest burst was last seen going on.
  readonly until?: string;
  // The sittings of a schedule the row has watched across reads (facts.watched_sittings), where a rule counts them.
  readonly sittings?: number;
}

// The fact a burst row carries while its principal keeps a pace the rule watched; the lifecycle tells no burst on it.
export const ON_PACE = "on_pace";
// The rules that may mark a row on its pace.
export const PACED_RULES: ReadonlySet<string> = new Set(["V-043"]);

// A row's own count, as its facts hold it.
export function priorOfFacts(facts: Facts | undefined): BurstPrior | undefined {
  const { bursts, first_burst_at: first, last_burst_at: last, last_call_at: until } = facts ?? {};
  if (typeof bursts !== "number" || typeof first !== "string" || typeof last !== "string") return undefined;
  const sittings = facts?.watched_sittings;
  return {
    bursts,
    first,
    last,
    ...(typeof until === "string" ? { until } : {}),
    ...(typeof sittings === "number" ? { sittings } : {}),
  };
}

export function priorOf(
  board: readonly Finding[],
  fingerprint: Sha256Hex,
  told: readonly ToldElsewhere[] = [],
): BurstPrior | undefined {
  const f = board.find((b) => b.fingerprint === fingerprint && b.state !== "RESOLVED");
  const other = told.find((t) => t.fingerprint === fingerprint);
  return laterPrior(priorOfFacts(f?.facts), other);
}

// The row as the other chain's board holds it (run/log-announced.ts): it keeps its count whichever chain read last.
export interface ToldElsewhere extends BurstPrior {
  readonly fingerprint: Sha256Hex;
}

// Of two counts of one row, the one that has seen the later burst (the more bursts on a tie), from the earlier first.
export function laterPrior(a: BurstPrior | undefined, b: BurstPrior | undefined): BurstPrior | undefined {
  if (a === undefined || b === undefined) {
    const one = a ?? b;
    return one === undefined ? undefined : withSittings(withUntil(one.bursts, one.first, one.last, one.until), one);
  }
  const later = b.last > a.last || (b.last === a.last && b.bursts > a.bursts) ? b : a;
  // Of the latest burst, the latest call either board's read held.
  const until = [a, b]
    .filter((p) => p.last === later.last)
    .map((p) => p.until)
    .filter((t) => t !== undefined)
    .sort()
    .at(-1);
  const counted = withUntil(later.bursts, a.first < b.first ? a.first : b.first, later.last, until);
  return withSittings(counted, a, b);
}

// The most sittings either count has watched.
function withSittings(p: BurstPrior, ...from: readonly BurstPrior[]): BurstPrior {
  const most = Math.max(...from.map((f) => f.sittings ?? Number.NEGATIVE_INFINITY));
  return Number.isFinite(most) ? { ...p, sittings: most } : p;
}

function withUntil(bursts: number, first: string, last: string, until: string | undefined): BurstPrior {
  return { bursts, first, last, ...(until === undefined ? {} : { until }) };
}

// What the row says about time and repetition: how many bursts, when the first and the latest began, and whether a
// read of the check's names was cut short by its page budget, so the cited burst may hold only the calls read. The
// board's open row carries what aged out of the read window; a run already under way when the window opened is the
// board's latest burst going on, never a new one.
export function burstFacts(
  bursts: readonly Burst[],
  capped: boolean,
  prior: BurstPrior | undefined,
  windowFromMs: number,
  spanMs: number,
): Facts {
  // A start no quiet gap longer than the window separates from the row's latest burst is that burst read again: a read
  // stopped by its page budget keeps the newest calls, so its cut can fall anywhere inside the burst.
  const until = prior === undefined ? Number.NaN : Date.parse(prior.until ?? prior.last);
  const starts = bursts.map((b) => {
    const t = second(b.from);
    return prior !== undefined && t > prior.last && Date.parse(b.from) - until <= spanMs ? prior.last : t;
  });
  if (prior !== undefined && Date.parse((bursts[0] as Burst).from) - windowFromMs <= spanMs)
    starts[0] = (starts[0] as string) > prior.last ? prior.last : (starts[0] as string);
  const fresh = prior === undefined ? starts : starts.filter((t) => t > prior.last);
  const count = prior === undefined ? starts.length : prior.bursts + new Set(fresh).size;
  const first = prior !== undefined && prior.first < (starts[0] as string) ? prior.first : (starts[0] as string);
  const latest = starts.at(-1) as string;
  return {
    bursts: count,
    first_burst_at: first,
    last_burst_at: prior !== undefined && prior.last > latest ? prior.last : latest,
    ...(capped ? { read_capped: true } : {}),
  };
}

// Whether any account-region's read of one of `names` stopped at its page budget.
export function namesCapped(coverage: CoverageView, account: AccountId, names: readonly string[]): boolean {
  if (coverage.eventFamilies === undefined) return false;
  const regions: readonly Region[] = coverage.regions_by_account[account] ?? [];
  return regions.some((region) =>
    (coverage.eventFamilies?.({ account, region } as ScopeRef) ?? []).some((f) =>
      f.names.some((n) => names.includes(n.name) && n.stop === "PageBudget"),
    ),
  );
}
