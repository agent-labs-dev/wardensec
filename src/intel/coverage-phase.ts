import type { AccountId, IsoDateTime, Region } from "../model/primitives.js";
import { type CasePhase, LIVE_TICKS } from "./casefile.js";
import type { CoverageSpan } from "./status.js";

// The coverage phase of a case. Pure, total and order-independent.

export interface DarkWindow {
  readonly from: IsoDateTime;
  /** null: still dark. */
  readonly to: IsoDateTime | null;
}

export interface CoverageSource {
  /** A closed-format source id (`trail:<id>`, `eks_audit:<cluster>`, ...), never a display name. */
  readonly id: string;
  readonly account: AccountId;
  /** null: every region of the account (a multi-region trail). */
  readonly region: Region | null;
  /** The source was read from `read_from` to `read_through`; outside that it vouches for nothing. */
  readonly read_from: IsoDateTime;
  readonly read_through: IsoDateTime;
  readonly dark: readonly DarkWindow[];
  /** The successful starts the read holds, by time, each with its trail's keyed ARN. */
  readonly starts?: readonly TrailStart[];
  /** The successful stops (and other calls that stop a trail) the read holds, by time, each with its trail's keyed ARN. */
  readonly stops?: readonly TrailStart[];
  /** The successful selector changes (PutEventSelectors) the read holds, by time, each with its trail's keyed ARN. */
  readonly selectors?: readonly TrailStart[];
  /** The keyed ARNs of the trails whose stop, or off status, holds a window open at the read's end. */
  readonly stopped?: readonly string[];
}

export interface TrailStart {
  readonly at: IsoDateTime;
  readonly trail: string;
  readonly tid?: string;
}

export interface PhaseActor {
  readonly account: AccountId;
  /** null: a global actor (IAM, STS without a region), covered only by a source that reads every region. */
  readonly region: Region | null;
  /** The earliest call or evidence that places the actor here: the start of the span over which it is known. */
  readonly first_seen: IsoDateTime;
  readonly last_seen: IsoDateTime;
}

export interface PhaseInput {
  readonly now: IsoDateTime;
  /** The end of the run's read: a source read through it is current. Absent: `now`. */
  readonly horizon?: IsoDateTime;
  readonly tick_ms: number;
  readonly actors: readonly PhaseActor[];
  /**
   * With no actor, where the case's own evidence sits and when it was last seen: its sources are judged for gaps and for
   * what was not read, and the case is never live and never blind.
   */
  readonly evidence?: readonly PhaseActor[];
  readonly sources: readonly CoverageSource[];
}

/**
 * A covering source's dark window, closed by now, that reaches the span over which an actor is known (it closed at or
 * after the actor's first sighting): a gap, told from `from` to `to`.
 */
export interface PhaseGap {
  readonly id: string;
  readonly from: IsoDateTime;
  readonly to: IsoDateTime;
  /** The event id of the start that closed a held window. */
  readonly start?: string;
}

export interface PhaseResult {
  readonly phase: CasePhase;
  /** The ids of the covering sources dark now, sorted; empty unless blind by a dark source. */
  readonly dark: readonly string[];
  /** The covering sources not read over the actors' span, sorted: blind when one read nothing to the read's end. */
  readonly unread?: readonly string[];
  /** Closed dark windows over an actor's known span, by start then id, beside a source dark now too. */
  readonly gaps?: readonly PhaseGap[];
}

const ms = (s: string): number => Date.parse(s);

function covers(s: CoverageSource, a: PhaseActor): boolean {
  return s.account === a.account && (s.region === null || (a.region !== null && s.region === a.region));
}

const darkEnd = (w: DarkWindow): number => (w.to === null ? Number.POSITIVE_INFINITY : ms(w.to));

/**
 * The case's phase at `now`. Blind only when the case names an actor and a covering source is dark now, none covers an
 * actor, or one vouches for nothing up to the read's end. A source dark at any time from an actor's
 * first sighting and back by `now` is a gap in `gaps`, not blindness: the actor may have made calls in that window that
 * Warden never saw, however often it was seen after, its own restart of the source included. A window that closed
 * before the actor was first seen is not the case's. A current read that reaches back only past an actor's last
 * sighting (a capped read) names that source in `unread` and leaves the phase as it is: Warden saw the actor, only not
 * every call before. A case with no actor is judged by its own evidence and is quiet at worst.
 */
export function casePhase(input: PhaseInput): PhaseResult {
  const named = casePhaseOf(input);
  if (input.actors.length > 0 || named.phase !== "blind") return named;
  // Blinded says Warden cannot vouch for what a named actor did. A case with no actor names no one to vouch for: it is
  // quiet, and what its evidence's sources lacked (dark now, or not read to the end) is named as not read in full.
  const unread = [...new Set([...named.dark, ...(named.unread ?? [])])].sort();
  return {
    phase: "quiet",
    dark: [],
    ...(unread.length === 0 ? {} : { unread }),
    ...(named.gaps === undefined ? {} : { gaps: named.gaps }),
  };
}

function casePhaseOf(input: PhaseInput): PhaseResult {
  const now = ms(input.now);
  const judged = input.actors.length > 0 ? input.actors : (input.evidence ?? []);
  if (judged.length === 0) return { phase: "blind", dark: [] };
  const darkNow = new Set<string>();
  const gaps = new Map<string, PhaseGap>();
  const unreadIds = new Set<string>();
  const shortIds = new Set<string>();
  const current = ms(input.horizon ?? input.now);
  let unread = false;
  for (const a of judged) {
    const cov = input.sources.filter((s) => covers(s, a));
    if (cov.length === 0) unread = true;
    const seen = ms(a.last_seen);
    const known = ms(a.first_seen);
    for (const s of cov) {
      for (const w of s.dark) {
        if (ms(w.from) > now) continue;
        if (w.to === null || ms(w.to) >= now) darkNow.add(s.id);
        // A window closed before now that reaches [first seen, now]: one entry per source and window.
        else if (ms(w.to) >= known) gaps.set(`${s.id}|${w.from}|${w.to}`, { id: s.id, from: w.from, to: w.to });
      }
      if (ms(s.read_through) < current) {
        unread = true;
        unreadIds.add(s.id);
      } else if (ms(s.read_from) > seen) shortIds.add(s.id);
    }
  }
  const sorted = [...gaps.values()].sort((a, b) => ms(a.from) - ms(b.from) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const told = sorted.length === 0 ? {} : { gaps: sorted };
  if (darkNow.size > 0) return { phase: "blind", dark: [...darkNow].sort(), ...told };
  const short = shortIds.size === 0 ? {} : { unread: [...shortIds].sort() };
  const live = input.actors.some((a) => now - ms(a.last_seen) <= LIVE_TICKS * input.tick_ms);
  if (live) return { phase: "live", dark: [], ...short, ...told };
  if (unread) return { phase: "blind", dark: [], unread: [...unreadIds].sort(), ...told };
  return { phase: "quiet", dark: [], ...short, ...told };
}

/** Overlapping windows as one, by start. */
function overlapped(ws: readonly DarkWindow[]): DarkWindow[] {
  const out: DarkWindow[] = [];
  for (const w of [...ws].sort((a, b) => ms(a.from) - ms(b.from))) {
    const last = out.at(-1);
    if (last !== undefined && ms(w.from) <= darkEnd(last)) {
      if (darkEnd(w) > darkEnd(last)) out[out.length - 1] = { from: last.from, to: w.to };
    } else out.push(w);
  }
  return out;
}

/** A source an earlier verdict held dark now, since when, and the keyed ARNs of the trails whose stop opened it. */
export interface HeldDark {
  readonly id: string;
  readonly since: IsoDateTime;
  readonly trails: readonly string[];
}

/**
 * The start that closes a held window: the first start after it opened of a trail that held it, with no later stop of
 * that trail read and no selector change of it since the window opened; null: it stays open.
 */
export function heldStartOf(s: CoverageSource, h: HeldDark): TrailStart | null {
  let close: TrailStart | null = null;
  for (const trail of h.trails) {
    if ((s.selectors ?? []).some((x) => x.trail === trail && ms(x.at) >= ms(h.since))) continue;
    const lastStop = Math.max(ms(h.since), ...(s.stops ?? []).filter((x) => x.trail === trail).map((x) => ms(x.at)));
    const start = (s.starts ?? []).find((x) => x.trail === trail && ms(x.at) > lastStop);
    if (start !== undefined && (close === null || ms(start.at) < ms(close.at))) close = start;
  }
  return close;
}

export function heldCloseOf(s: CoverageSource, h: HeldDark): IsoDateTime | null {
  return heldStartOf(s, h)?.at ?? null;
}

/**
 * A check's sources with the windows an earlier verdict held open laid under them, each closed where heldCloseOf says.
 * A held source the check did not read is in `unread`.
 */
export function heldDarkUnder(
  sources: readonly CoverageSource[],
  held: readonly HeldDark[],
): { sources: CoverageSource[]; unread: string[] } {
  const unread = held.filter((h) => !sources.some((s) => s.id === h.id)).map((h) => h.id);
  const out = sources.map((s) => {
    const mine = held.filter((h) => h.id === s.id);
    if (mine.length === 0) return s;
    const added = mine.map((h) => ({ from: h.since, to: heldCloseOf(s, h) }));
    return { ...s, dark: overlapped([...s.dark, ...added]) };
  });
  return { sources: out, unread: [...new Set(unread)].sort() };
}

/**
 * The spans, up to `now`, over which every covering source of every actor was read and not dark (caseStatus's
 * `coverage`). Empty when an actor has no covering source.
 */
export function coverageSpans(
  actors: readonly PhaseActor[],
  sources: readonly CoverageSource[],
  now: IsoDateTime,
): CoverageSpan[] {
  const end = ms(now);
  const used = new Map<string, CoverageSource>();
  for (const a of actors) {
    const cov = sources.filter((s) => covers(s, a));
    if (cov.length === 0) return [];
    for (const s of cov) used.set(s.id, s);
  }
  if (used.size === 0) return [];
  const all = [...used.values()];
  const points = new Set<number>([end]);
  for (const s of all) {
    points.add(ms(s.read_from));
    points.add(ms(s.read_through));
    for (const w of s.dark) {
      points.add(ms(w.from));
      if (w.to !== null) points.add(ms(w.to));
    }
  }
  const ps = [...points].filter((p) => p <= end).sort((a, b) => a - b);
  const ok = (t: number): boolean =>
    all.every(
      (s) => ms(s.read_from) <= t && t <= ms(s.read_through) && !s.dark.some((w) => ms(w.from) <= t && t <= darkEnd(w)),
    );
  const out: { from: number; to: number }[] = [];
  for (let i = 0; i + 1 < ps.length; i += 1) {
    const a = ps[i] as number;
    const b = ps[i + 1] as number;
    if (!ok((a + b) / 2)) continue;
    const last = out[out.length - 1];
    if (last !== undefined && last.to === a) last.to = b;
    else out.push({ from: a, to: b });
  }
  return out.map((x) => ({ from: new Date(x.from).toISOString(), to: new Date(x.to).toISOString() }));
}
