import type { EventRecord, Tid } from "../../../model/index.js";
import type { CheckResult, ClaimOf } from "../../claims.js";
import { type EvidenceStore, judgedCall } from "../../store.js";
import { cite, confirmed, eventOf, type Resolved, undecidable } from "../common.js";

// The pace shapes of one actor, from AWS-written times, names and services only: - agent_pace: at least 40
// distinct read names over at least 10 minutes, most gaps between 1 and 30 seconds, across at least 8 services: the
// shape of an LLM-driven attacker, which a per-second script detector misses.

export const AGENT_PACE = Object.freeze({
  names_min: 40,
  span_min_ms: 10 * 60_000,
  gap_min_ms: 1_000,
  gap_max_ms: 30_000,
  services_min: 8,
  // A window longer than this is not looked at: the shape is a burst, and the bound keeps the scan linear.
  span_max_ms: 60 * 60_000,
});
export const MACHINE_PACE = Object.freeze({ calls_min: 200, median_max_ms: 1_000, spread_max_ms: 1_000 });
export const BROAD_ENUMERATION = Object.freeze({ window_ms: 10 * 60_000, services_min: 15, names_min: 60 });
const ENUM_NAME = /^(List|Describe|Get)[A-Z0-9]/;

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function ordered(events: readonly EventRecord[]): EventRecord[] {
  return [...events].sort((a, b) => Date.parse(a.time) - Date.parse(b.time) || cmp(a.tid, b.tid));
}

/**
 * The most calls of one actor a coordination or pace check looks at: the earliest, in time order. These checks are
 * never rejected, so a cut can only cost a confirmation; it bounds the work an actor's own call volume can force on
 * every case build.
 */
export const CALLS_MAX = 20_000;

// The store's events by AWS-issued key, built once per store: a key reference never scans every event.
const KEY_INDEX = new WeakMap<EvidenceStore, ReadonlyMap<string, readonly Tid[]>>();
function byKey(store: EvidenceStore): ReadonlyMap<string, readonly Tid[]> {
  let m = KEY_INDEX.get(store) as Map<string, Tid[]> | undefined;
  if (m !== undefined) return m;
  m = new Map<string, Tid[]>();
  for (const x of store.events.values()) {
    const k = x.principal.access_key_h;
    if (k === undefined) continue;
    const list = m.get(k) ?? [];
    list.push(x.tid);
    m.set(k, list);
  }
  KEY_INDEX.set(store, m);
  return m;
}

/**
 * Every judged call of one actor, in time order: a principal's, or those made with a held event's key (else principal).
 * History and the install's own deployment set nobody's pace and move in step with nobody.
 */
export function callsOf(ref: string, store: EvidenceStore): Resolved<EventRecord[]> {
  if (ref.startsWith("t/")) {
    const e = eventOf(ref as Tid, store);
    if (!e.ok) return e;
    const key = e.v.principal.access_key_h;
    const arn = e.v.principal.arn_h;
    const tids = store.byPrincipal.get(arn) ?? [];
    const calls = tids
      .map((t) => store.events.get(t))
      .filter(
        (x): x is EventRecord =>
          x !== undefined && (key === undefined || x.principal.access_key_h === key) && judgedCall(store, x),
      );
    // A key may serve more than one principal ARN (a user's key, a role session's): gather by key across the store.
    if (key !== undefined) {
      const seen = new Set(calls.map((x) => x.tid));
      for (const t of byKey(store).get(key) ?? []) {
        const x = store.events.get(t);
        if (x !== undefined && !seen.has(x.tid) && judgedCall(store, x)) calls.push(x);
      }
    }
    return { ok: true, v: ordered(calls).slice(0, CALLS_MAX) };
  }
  const k = store.handles.get(ref);
  if (k === undefined) return { ok: false, result: undecidable("REF_UNRESOLVED") };
  const calls = (store.byPrincipal.get(k) ?? [])
    .map((t) => store.events.get(t))
    .filter((x): x is EventRecord => x !== undefined && judgedCall(store, x));
  return { ok: true, v: ordered(calls).slice(0, CALLS_MAX) };
}

const ms = (e: EventRecord): number => Date.parse(e.time);

function bump(m: Map<string, number>, k: string, by: number): void {
  const n = (m.get(k) ?? 0) + by;
  if (n === 0) m.delete(k);
  else m.set(k, n);
}

/** The first window of an actor's read calls that has the agent pace, as [first, last] indexes into `reads`. */
export function agentPaceWindow(reads: readonly EventRecord[]): [number, number] | undefined {
  const p = AGENT_PACE;
  const n = reads.length;
  if (n < p.names_min) return undefined;
  const t = reads.map(ms);
  const P = new Array<number>(n).fill(0);
  for (let k = 1; k < n; k++) {
    const gap = (t[k] as number) - (t[k - 1] as number);
    P[k] = (P[k - 1] as number) + (gap >= p.gap_min_ms && gap <= p.gap_max_ms ? 1 : 0);
  }
  const V = P.map((x, k) => 2 * x - k);
  // Sparse table of range maxima over V.
  const table: number[][] = [V];
  for (let w = 1; 1 << w <= n; w++) {
    const prev = table[w - 1] as number[];
    const row: number[] = [];
    for (let k = 0; k + (1 << w) <= n; k++) row.push(Math.max(prev[k] as number, prev[k + (1 << (w - 1))] as number));
    table.push(row);
  }
  const rangeMax = (a: number, b: number): number => {
    const w = 31 - Math.clz32(b - a + 1);
    return Math.max((table[w] as number[])[a] as number, (table[w] as number[])[b - (1 << w) + 1] as number);
  };
  const names = new Map<string, number>();
  const services = new Map<string, number>();
  let r = -1; // [i, r] is in the counts
  let last = 0; // the last end within span_max of i
  for (let i = 0; i < n; i++) {
    if (r < i) {
      r = i;
      bump(names, (reads[i] as EventRecord).event_name, 1);
      bump(services, (reads[i] as EventRecord).event_source, 1);
    }
    const ti = t[i] as number;
    const ready = (): boolean =>
      names.size >= p.names_min && services.size >= p.services_min && (t[r] as number) - ti >= p.span_min_ms;
    while (!ready() && r + 1 < n && (t[r + 1] as number) - ti <= p.span_max_ms) {
      r++;
      bump(names, (reads[r] as EventRecord).event_name, 1);
      bump(services, (reads[r] as EventRecord).event_source, 1);
    }
    if (last < r) last = r;
    while (last + 1 < n && (t[last + 1] as number) - ti <= p.span_max_ms) last++;
    if (ready() && rangeMax(r, last) > (V[i] as number)) {
      for (let j = r; j <= last; j++) if ((V[j] as number) > (V[i] as number)) return [i, j];
    }
    bump(names, (reads[i] as EventRecord).event_name, -1);
    bump(services, (reads[i] as EventRecord).event_source, -1);
  }
  return undefined;
}

/** The first run of MACHINE_PACE.calls_min consecutive calls with the machine pace, as [first, last] indexes. */
export function machinePaceWindow(calls: readonly EventRecord[]): [number, number] | undefined {
  const p = MACHINE_PACE;
  const size = p.calls_min - 1; // gaps in a run
  if (calls.length < p.calls_min) return undefined;
  const gap = (k: number): number => ms(calls[k] as EventRecord) - ms(calls[k - 1] as EventRecord);
  const at = (q: number): number => sorted[Math.floor(q * (size - 1))] as number;
  const insert = (g: number): void => {
    let lo = 0;
    let hi = sorted.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if ((sorted[mid] as number) < g) lo = mid + 1;
      else hi = mid;
    }
    sorted.splice(lo, 0, g);
  };
  const sorted: number[] = [];
  for (let k = 1; k <= size; k++) insert(gap(k));
  for (let i = 0; ; i++) {
    if (at(0.5) < p.median_max_ms && at(0.9) - at(0.1) <= p.spread_max_ms) return [i, i + size];
    if (i + size + 1 >= calls.length) return undefined;
    sorted.splice(sorted.indexOf(gap(i + 1)), 1);
    insert(gap(i + size + 1));
  }
}

/** The first 10-minute window with a breadth burst, as [first, last] indexes. */
export function broadEnumerationWindow(calls: readonly EventRecord[]): [number, number] | undefined {
  const p = BROAD_ENUMERATION;
  const services = new Map<string, number>();
  const names = new Map<string, number>();
  const add = (e: EventRecord, by: number): void => {
    bump(services, e.event_source, by);
    if (ENUM_NAME.test(e.event_name)) bump(names, e.event_name, by);
  };
  let r = -1;
  for (let i = 0; i < calls.length; i++) {
    const ti = ms(calls[i] as EventRecord);
    if (r < i) {
      r = i;
      add(calls[i] as EventRecord, 1);
    }
    while (
      services.size < p.services_min &&
      names.size < p.names_min &&
      r + 1 < calls.length &&
      ms(calls[r + 1] as EventRecord) - ti <= p.window_ms
    ) {
      r++;
      add(calls[r] as EventRecord, 1);
    }
    if (services.size >= p.services_min || names.size >= p.names_min) return [i, r];
    add(calls[i] as EventRecord, -1);
  }
  return undefined;
}

function settle(calls: readonly EventRecord[], w: [number, number] | undefined): CheckResult {
  if (w === undefined) return undecidable("NOT_COVERED");
  const fields = ["time", "event_name", "event_source"];
  return confirmed([cite(calls[w[0]] as EventRecord, fields), cite(calls[w[1]] as EventRecord, fields)]);
}

export function checkAgentPace(c: ClaimOf<"agent_pace">, store: EvidenceStore): CheckResult {
  const r = callsOf(c.actor, store);
  if (!r.ok) return r.result;
  const reads = r.v.filter((e) => e.read_only);
  return settle(reads, agentPaceWindow(reads));
}

export function checkMachinePace(c: ClaimOf<"machine_pace">, store: EvidenceStore): CheckResult {
  const r = callsOf(c.actor, store);
  if (!r.ok) return r.result;
  return settle(r.v, machinePaceWindow(r.v));
}

export function checkBroadEnumeration(c: ClaimOf<"broad_enumeration">, store: EvidenceStore): CheckResult {
  const r = callsOf(c.actor, store);
  if (!r.ok) return r.result;
  return settle(r.v, broadEnumerationWindow(r.v));
}
