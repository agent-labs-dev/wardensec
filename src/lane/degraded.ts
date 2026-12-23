// Degraded mode (principle 6). Nothing here is attacker text.

import { canon, parseCanonical } from "../authority/kernel/canon.js";
import { type DegradedPollScope, freshPoll, type PollResult, type PollState } from "../collectors/aws/lookup-poll.js";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { laneCarriesType } from "../model/lane-forward.js";
import type { SelfSignal } from "../rules/types.js";

export const LANE_MODES = Object.freeze(["lane", "event_history"] as const);
export type LaneMode = (typeof LANE_MODES)[number];

export const DEGRADE_CAUSES = Object.freeze([
  "trail_stopped",
  "trail_changed",
  "lane_gap",
  "forwarder_tampered",
] as const);
export type DegradeCause = (typeof DEGRADE_CAUSES)[number];

/** Bounds the record: an estate larger than this many account-regions is outside v1's sizing. */
export const MAX_DEGRADED_SCOPES = 4_096;

const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;

export interface ScopeKey {
  readonly account: string;
  readonly region: string;
}

export interface DegradedScope extends DegradedPollScope {
  readonly since: number;
  /** Every cause recorded since the scope degraded, for the Now page. */
  readonly causes: readonly DegradeCause[];
  /** The recorded causes not yet cleared by a positive clean observation; the scope cannot resume while any is. */
  readonly open: readonly DegradeCause[];
  /** When the newest cause was recorded (or a stop cleared): delivery proof must rest on events after it. */
  readonly cause_at: number;
  /** The newest successful trail stop in this account that no newer start has cleared; null when none. */
  readonly trail_stopped_at: number | null;
}

/** Only scopes in event_history are recorded; every other watched scope is on the lane. */
export interface LaneModes {
  readonly scopes: readonly DegradedScope[];
}

export const EMPTY_MODES: LaneModes = Object.freeze({ scopes: Object.freeze([]) as readonly DegradedScope[] });

export interface TrailObservation {
  readonly account: string;
  /** A region, or "*" for every region of the account. */
  readonly region: string;
  readonly kind: "stopped" | "started" | "changed";
  readonly at: number;
}

export interface DeliveryProof {
  readonly account: string;
  readonly region: string;
  /** Matched events are all after this time; it must be at or after the scope's cause_at to count. */
  readonly after: number;
  /** Events from after the break, past the horizon, read in Event history and persisted by the lane. */
  readonly matched: number;
  /** The lane objects over the window were read whole. */
  readonly laneComplete: boolean;
}

export interface ModeInput {
  readonly now: number;
  /** Every account-region the lane watches. */
  readonly estate: readonly ScopeKey[];
  readonly signals: readonly SelfSignal[];
  readonly trail: readonly TrailObservation[];
  readonly proofs: readonly DeliveryProof[];
  /** This cycle's positive clean observations, per scope and cause. */
  readonly clean?: readonly CleanObservation[];
}

/** A check that read the cause's subject back and found it healthy. trail_stopped clears through trail observations. */
export interface CleanObservation {
  readonly account: string;
  readonly region: string;
  readonly cause: Exclude<DegradeCause, "trail_stopped">;
}

export interface ModeChange {
  readonly account: string;
  readonly region: string;
  readonly from: LaneMode;
  readonly to: LaneMode;
  readonly causes: readonly DegradeCause[];
}

const key = (account: string, region: string) => `${account}|${region}`;
const shaped = (s: ScopeKey) => ACCOUNT.test(s.account) && REGION.test(s.region);
const byScope = (a: ScopeKey, b: ScopeKey) => {
  const x = key(a.account, a.region);
  const y = key(b.account, b.region);
  return x < y ? -1 : x > y ? 1 : 0;
};

const TRAIL_SOURCE = "cloudtrail.amazonaws.com";
const STOPS: ReadonlySet<string> = new Set(["StopLogging", "DeleteTrail"]);
const CHANGES: ReadonlySet<string> = new Set(["UpdateTrail", "PutEventSelectors"]);

/** Trail stops, starts and changes from trail events, wherever they were read. Refused calls change nothing. */
export function trailObservationsOf(events: readonly TrailEvent[]): TrailObservation[] {
  const out: TrailObservation[] = [];
  for (const e of events) {
    if (e.eventSource !== TRAIL_SOURCE || e.errorCode !== undefined) continue;
    const account = e.recipientAccountId ?? "";
    const region = e.awsRegion ?? "";
    const at = Date.parse(e.eventTime);
    if (!ACCOUNT.test(account) || !REGION.test(region) || !Number.isFinite(at)) continue;
    if (STOPS.has(e.eventName)) out.push({ account, region: "*", kind: "stopped", at });
    else if (e.eventName === "StartLogging") out.push({ account, region: "*", kind: "started", at });
    else if (CHANGES.has(e.eventName)) out.push({ account, region, kind: "changed", at });
  }
  return out;
}

/** The delivery proof for one degraded scope, from events Event history returned and the lane's persisted ids. */
export function deliveryProof(
  scope: ScopeKey,
  refs: readonly { account: string; region: string; eventId: string; at: number; eventType?: string }[],
  laneIds: ReadonlySet<string>,
  horizon: number,
  since: number,
  laneComplete: boolean,
): DeliveryProof {
  let matched = 0;
  for (const r of refs) {
    if (r.account !== scope.account || r.region !== scope.region || !laneCarriesType(r.eventType)) continue;
    if (!(r.at > since && r.at <= horizon)) continue;
    if (laneIds.has(`${r.account}:${r.eventId}`)) matched += 1;
  }
  return { account: scope.account, region: scope.region, after: since, matched, laneComplete };
}

/** The next cycle's modes, and every scope that changed mode. Pure. */
export function nextModes(prev: LaneModes, i: ModeInput): { modes: LaneModes; changes: ModeChange[] } {
  const estate = new Map<string, ScopeKey>();
  for (const s of i.estate) if (shaped(s)) estate.set(key(s.account, s.region), s);
  const regionsOf = (account: string) => [...estate.values()].filter((s) => s.account === account);

  // This cycle's causes per scope.
  const now = new Map<string, Set<DegradeCause>>();
  const add = (account: string, region: string, cause: DegradeCause) => {
    const k = key(account, region);
    if (!estate.has(k)) return;
    const set = now.get(k) ?? new Set<DegradeCause>();
    set.add(cause);
    now.set(k, set);
  };
  for (const s of i.signals) {
    const region = String(s.region ?? "");
    if (s.code === "LANE_GAP") add(s.account, region, "lane_gap");
    else if (s.code === "FORWARDER_TAMPERED") add(s.account, region, "forwarder_tampered");
  }
  // The newest stop and start per account, from this cycle's observations and the record.
  const stopped = new Map<string, number>();
  const started = new Map<string, number>();
  for (const s of prev.scopes) {
    if (s.trail_stopped_at !== null) stopped.set(s.account, Math.max(stopped.get(s.account) ?? 0, s.trail_stopped_at));
  }
  for (const t of i.trail) {
    if (!ACCOUNT.test(t.account) || !Number.isFinite(t.at)) continue;
    if (t.kind === "stopped") stopped.set(t.account, Math.max(stopped.get(t.account) ?? 0, t.at));
    else if (t.kind === "started") started.set(t.account, Math.max(started.get(t.account) ?? 0, t.at));
    else if (t.region === "*") for (const s of regionsOf(t.account)) add(s.account, s.region, "trail_changed");
    else add(t.account, t.region, "trail_changed");
  }
  const stillStopped = new Map<string, number>();
  for (const [account, at] of stopped)
    if ((started.get(account) ?? Number.NEGATIVE_INFINITY) <= at) stillStopped.set(account, at);
  for (const account of stillStopped.keys())
    for (const s of regionsOf(account)) add(s.account, s.region, "trail_stopped");

  const cleaned = new Map<string, Set<DegradeCause>>();
  for (const c of i.clean ?? []) {
    if (c.cause !== "lane_gap" && c.cause !== "forwarder_tampered" && c.cause !== "trail_changed") continue;
    const k = key(c.account, c.region);
    const set = cleaned.get(k) ?? new Set<DegradeCause>();
    set.add(c.cause);
    cleaned.set(k, set);
  }
  const proofs = new Map(i.proofs.map((p) => [key(p.account, p.region), p]));
  const before = new Map(prev.scopes.map((s) => [key(s.account, s.region), s]));
  const next: DegradedScope[] = [];
  const changes: ModeChange[] = [];
  for (const [k, scope] of estate) {
    const was = before.get(k);
    const fresh = now.get(k) ?? new Set<DegradeCause>();
    const stopAt = stillStopped.get(scope.account) ?? null;
    if (was === undefined) {
      if (fresh.size === 0) continue;
      const causes = DEGRADE_CAUSES.filter((c) => fresh.has(c));
      next.push({
        ...scope,
        since: i.now,
        causes,
        open: causes,
        cause_at: i.now,
        trail_stopped_at: stopAt,
        poll: freshPoll(i.now),
      });
      changes.push({ account: scope.account, region: scope.region, from: "lane", to: "event_history", causes });
      continue;
    }
    const causes = [...was.causes, ...DEGRADE_CAUSES.filter((c) => fresh.has(c) && !was.causes.includes(c))];
    const clean = cleaned.get(k) ?? new Set<DegradeCause>();
    const open = DEGRADE_CAUSES.filter((c) => {
      if (fresh.has(c)) return true;
      if (!was.open.includes(c)) return false;
      if (c === "trail_stopped") return stopAt !== null;
      return !clean.has(c);
    });
    let causeAt = fresh.size > 0 ? Math.max(was.cause_at, i.now) : was.cause_at;
    // A stop cleared by a newer start: proof must come from after the start.
    if (was.open.includes("trail_stopped") && stopAt === null) {
      const start = started.get(scope.account);
      if (start !== undefined && Number.isFinite(start)) causeAt = Math.max(causeAt, start);
    }
    const proof = proofs.get(k);
    const resumed =
      open.length === 0 &&
      proof?.laneComplete === true &&
      proof.matched > 0 &&
      Number.isFinite(proof.after) &&
      proof.after >= causeAt;
    if (resumed) {
      changes.push({ account: scope.account, region: scope.region, from: "event_history", to: "lane", causes });
      continue;
    }
    next.push({ ...was, causes, open, cause_at: causeAt, trail_stopped_at: stopAt });
  }
  next.sort(byScope);
  return { modes: { scopes: next.slice(0, MAX_DEGRADED_SCOPES) }, changes: changes.sort(byScope) };
}

export function laneModeOf(modes: LaneModes, account: string, region: string): LaneMode {
  return modes.scopes.some((s) => s.account === account && s.region === region) ? "event_history" : "lane";
}

/** Each scope's poll state replaced by its poll's. */
export function withPolls(modes: LaneModes, results: readonly PollResult[]): LaneModes {
  const polled = new Map(results.map((r) => [key(r.account, r.region), r.state]));
  return { scopes: modes.scopes.map((s) => ({ ...s, poll: polled.get(key(s.account, s.region)) ?? s.poll })) };
}

/** The lane mode per account-region, as the receipt and the console carry it: closed tokens and times only. */
export function modeRows(modes: LaneModes): {
  account: string;
  region: string;
  mode: LaneMode;
  since: string;
  causes: DegradeCause[];
}[] {
  return modes.scopes.map((s) => ({
    account: s.account,
    region: s.region,
    mode: "event_history" as const,
    since: new Date(s.since).toISOString(),
    causes: [...s.causes],
  }));
}

const CAUSE_WORDS: Readonly<Record<DegradeCause, string>> = {
  trail_stopped: "its CloudTrail trail was stopped",
  trail_changed: "its CloudTrail trail was changed",
  lane_gap: "the live-event reader missed events that Event history holds",
  forwarder_tampered: "its event forwarder is not the one Warden installed",
};

/** The Now page's sentences, one per scope in event_history. */
export function degradedWords(modes: LaneModes): string[] {
  return modes.scopes.map((s) => {
    const at = new Date(s.since).toISOString();
    const when = `${at.slice(11, 16)} UTC on ${at.slice(0, 10)}`;
    const why = s.causes.map((c) => CAUSE_WORDS[c]).join(", and ");
    return `Account ${s.account} in ${s.region}: watching through Event history, slower (minutes behind), since ${when}, because ${why}.`;
  });
}

// ---- the record kept between ticks ----

const MAX_SEEN = 5_000;
const MAX_OWED = 8;

function wire(modes: LaneModes): unknown {
  return {
    v: 2,
    scopes: modes.scopes.map((s) => ({
      account: s.account,
      region: s.region,
      since: s.since,
      causes: [...s.causes],
      open: [...s.open],
      cause_at: s.cause_at,
      trail_stopped_at: s.trail_stopped_at,
      poll: {
        since: s.poll.since,
        last_polled: s.poll.last_polled,
        owed: s.poll.owed.map((w) => [w.from, w.to]),
        seen: s.poll.seen.map(([id, at]) => [id, at]),
        lost_ms: s.poll.lost_ms,
      },
    })),
  };
}

export function serialiseModes(modes: LaneModes): string {
  const text = canon(wire(modes));
  if (parseModes(text) === null) throw new Error("Invalid lane modes");
  return text;
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isMs = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const exactKeys = (o: Record<string, unknown>, keys: readonly string[]) => {
  const k = Object.keys(o);
  return k.length === keys.length && keys.every((x) => Object.hasOwn(o, x));
};
const EVENT_ID = /^[A-Za-z0-9-]{1,128}$/;

function pollOf(v: unknown): PollState | null {
  if (!isObj(v) || !exactKeys(v, ["since", "last_polled", "owed", "seen", "lost_ms"])) return null;
  const { since, last_polled, owed, seen, lost_ms } = v;
  if (!isMs(since) || !(last_polled === null || isMs(last_polled)) || !isMs(lost_ms)) return null;
  if (!Array.isArray(owed) || owed.length > MAX_OWED || !Array.isArray(seen) || seen.length > MAX_SEEN) return null;
  const windows: { from: number; to: number }[] = [];
  for (const w of owed) {
    if (!Array.isArray(w) || w.length !== 2 || !isMs(w[0]) || !isMs(w[1]) || w[1] < w[0]) return null;
    windows.push({ from: w[0], to: w[1] });
  }
  const ids: [string, number][] = [];
  for (const x of seen) {
    if (!Array.isArray(x) || x.length !== 2 || typeof x[0] !== "string" || !EVENT_ID.test(x[0]) || !isMs(x[1]))
      return null;
    ids.push([x[0], x[1]]);
  }
  return { since, last_polled, owed: windows, seen: ids, lost_ms };
}

/** The record, or null for anything that is not exactly what serialiseModes writes. Never throws. */
export function parseModes(text: string): LaneModes | null {
  const p = parseCanonical(text);
  if (!p.ok || !isObj(p.value) || !exactKeys(p.value, ["v", "scopes"]) || p.value.v !== 2) return null;
  const list = p.value.scopes;
  if (!Array.isArray(list) || list.length > MAX_DEGRADED_SCOPES) return null;
  const scopes: DegradedScope[] = [];
  const keys = new Set<string>();
  for (const s of list) {
    const fields = ["account", "region", "since", "causes", "open", "cause_at", "trail_stopped_at", "poll"];
    if (!isObj(s) || !exactKeys(s, fields)) return null;
    const { account, region, since, causes, open, cause_at, trail_stopped_at } = s;
    if (typeof account !== "string" || typeof region !== "string" || !shaped({ account, region })) return null;
    if (!isMs(since) || !isMs(cause_at) || cause_at < since) return null;
    if (!(trail_stopped_at === null || isMs(trail_stopped_at))) return null;
    if (!Array.isArray(causes) || causes.length === 0) return null;
    if (causes.some((c) => !(DEGRADE_CAUSES as readonly unknown[]).includes(c))) return null;
    if (new Set(causes).size !== causes.length) return null;
    if (!Array.isArray(open) || new Set(open).size !== open.length) return null;
    if (open.some((c) => !causes.includes(c))) return null;
    const ordered = DEGRADE_CAUSES.filter((c) => open.includes(c));
    if (ordered.some((c, n) => c !== open[n])) return null;
    const poll = pollOf(s.poll);
    if (poll === null) return null;
    const k = key(account, region);
    if (keys.has(k)) return null;
    keys.add(k);
    scopes.push({
      account,
      region,
      since,
      causes: causes as DegradeCause[],
      open: open as DegradeCause[],
      cause_at,
      trail_stopped_at,
      poll,
    });
  }
  const sorted = [...scopes].sort(byScope);
  if (sorted.some((s, n) => s !== scopes[n])) return null;
  return { scopes };
}
