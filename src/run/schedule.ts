// The scan's schedule, read at use. Failure goes loud, never quiet. During a pause the run's own words say "Paused by
// <keeper> until <time>", and the dead-man alarm, which counts runs, is not held green by anything: the pause is never
// silent.

import { fromLastModified } from "../authority/kernel/clock.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { proofOrderLiveAt } from "../authority/kernel/kinds/proof.js";
import { POLICY_DEFAULTS, replayKey } from "../authority/kernel/policykeys.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { policyView } from "../authority/project.js";
import { ledgerPolicy } from "../config/ledger-policy.js";
import { dateTimeWords } from "../console/words/when.js";
import type { RunProfile } from "../model/index.js";

export interface ScanCadence {
  readonly interval_seconds: number;
  readonly anchor_utc: string;
}

export interface ScanPause {
  /** When the pause ends, epoch milliseconds. */
  readonly until_ms: number;
  /** The display name of the keeper who signed it, as the roster holds it; null when the fold names nobody. */
  readonly by: string | null;
}

/** Where a schedule came from: a clean fold, or the defaults in force because the fold was degraded or unread. */
export type ScheduleSource = "ledger" | "defaults" | "unread";

export interface ScanSchedule extends ScanCadence {
  readonly manual_min_gap_seconds: number;
  readonly manual_max_per_day: number;
  /** A signed pause in force at the fold's reading, or null. */
  readonly paused: ScanPause | null;
  /** A cadence an effective change moved away from within its own interval: due at the earlier of the two times. */
  readonly earlier: ScanCadence | null;
  readonly source: ScheduleSource;
  /**
   * A Proof run whose signed window holds this reading: its run id and when its window closes. Present only then. Its
   * order's `scan_interval_s` is never applied: a test run is measured at the install's own signed interval.
   */
  readonly proof?: { readonly run_id: string; readonly until_ms: number };
}

const PAUSED = "scan.paused";
const INTERVAL = "scan.interval_seconds";
const ANCHOR = "scan.anchor_utc";

// The hourly log profile's cadence is wiring, not a setting (4.5: LOG_PROFILE is a values-file switch; the tick is
// fixed at 5 minutes): every hour at half past. Between those, a tick whose rules found what no board holds starts a log
// run of its own (trigger `tick`), at most one per tick period.
export const LOG_CADENCE: ScanCadence = Object.freeze({ interval_seconds: 3600, anchor_utc: "06:30" });

/**
 * Whether a tick's trigger at `mark` may start a triggered log run, given the mark the last one answered (null: none
 * recorded): one tick period at least between the two marks, so each tick starts at most one and two neighbouring
 * ticks both may. Measured mark to mark, never from a run's start, which sits a varying time after its mark.
 */
export function triggerGapOpen(lastMark: number | null, mark: number, periodMs: number): boolean {
  return lastMark === null || lastMark > mark || mark - lastMark >= periodMs;
}

// The widest gap between scheduled runs a profile can have: the upper bound of the scan.interval_seconds row
// (policykeys/watch.ts) for the daily run, the fixed hour for the log run.
export const SCAN_INTERVAL_CEILING_S = 86_400;
export function intervalCeilingSeconds(profile: RunProfile): number {
  return profile === "log" ? LOG_CADENCE.interval_seconds : SCAN_INTERVAL_CEILING_S;
}

function num(v: Json | undefined, fallback: number): number {
  return typeof v === "number" && Number.isInteger(v) ? v : fallback;
}

/** The release's own schedule: every default, no pause. What an unread fold falls back to. */
export function defaultSchedule(source: ScheduleSource = "unread", profile: RunProfile = "full"): ScanSchedule {
  const cadence =
    profile === "log"
      ? LOG_CADENCE
      : {
          interval_seconds: num(POLICY_DEFAULTS[INTERVAL], 86_400),
          anchor_utc: typeof POLICY_DEFAULTS[ANCHOR] === "string" ? (POLICY_DEFAULTS[ANCHOR] as string) : "06:00",
        };
  return Object.freeze({
    ...cadence,
    manual_min_gap_seconds: num(POLICY_DEFAULTS["scan.manual_min_gap_seconds"], 1800),
    manual_max_per_day: num(POLICY_DEFAULTS["scan.manual_max_per_day"], 6),
    paused: null,
    earlier: null,
    source,
  });
}

// A keeper's display name as these words carry it: letters, digits, spaces and . ' - only, so a signed name cannot
// carry markup, a mention or a link into a message (Principle 10).
export function plainName(display: string): string | null {
  const plain = display
    .normalize("NFKC")
    .replace(/[^\p{L}\p{N} .'-]/gu, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 64);
  return plain === "" ? null : plain;
}

function displayOf(state: FoldState, keeper: string): string | null {
  const d = state.roster.keepers.find((k) => k.keeper_id === keeper)?.display;
  return d === undefined ? null : plainName(d);
}

interface Signed {
  readonly by: string | null;
  readonly at_ms: number | null;
}

// Who signed the change at `index` of a key's list, and when it took effect.
function signedAt(state: FoldState, key: string, index: number): Signed {
  const sha = state.policy_by[key]?.[index] ?? null;
  const d =
    sha === null
      ? state.decisions.find((x) => x.kind === "genesis")
      : state.decisions.find((x) => x.body_sha256 === sha && x.kind === "policy.change");
  if (d === undefined) return { by: null, at_ms: null };
  return { by: displayOf(state, d.author), at_ms: sha === null ? null : (d.effective_at ?? d.lm) };
}

function untilOf(v: Json | undefined): number | null {
  if (v === null || v === undefined || typeof v !== "object" || Array.isArray(v)) return null;
  const u = (v as Readonly<Record<string, Json>>).until;
  if (typeof u !== "string") return null;
  const ms = Date.parse(u);
  return Number.isFinite(ms) ? ms : null;
}

/** The pause the fold holds in force at `nowMs`, with its signer; null when there is none or it has ended. */
export function pauseOf(state: FoldState, nowMs: number): ScanPause | null {
  const until = untilOf(state.policy[PAUSED]);
  if (until === null || until <= nowMs) return null;
  const changes = state.policy_changes[PAUSED] ?? [];
  for (let i = changes.length - 1; i >= 0; i -= 1) {
    const c = changes[i];
    if (c === undefined || (c.expires_ms !== undefined && c.expires_ms <= nowMs)) continue;
    if (untilOf(c.change.value as Json) !== until) continue;
    return { until_ms: until, by: signedAt(state, PAUSED, i).by };
  }
  return { until_ms: until, by: null };
}

/** Every pause window a clean fold records, oldest first: each signed `{until}` from when it took effect. */
export function pauseWindows(state: FoldState): readonly (ScanPause & { readonly from_ms: number })[] {
  const out: (ScanPause & { readonly from_ms: number })[] = [];
  const changes = state.policy_changes[PAUSED] ?? [];
  changes.forEach((c, i) => {
    const until = untilOf(c.change.value as Json);
    if (until === null) return;
    const s = signedAt(state, PAUSED, i);
    if (s.at_ms === null) return;
    // A later change (a resume, or another pause) ends this one where it took effect.
    let end = until;
    for (let j = i + 1; j < changes.length; j += 1) {
      const at = signedAt(state, PAUSED, j).at_ms;
      if (at !== null) {
        end = Math.min(end, at);
        break;
      }
    }
    if (end > s.at_ms) out.push({ from_ms: s.at_ms, until_ms: end, by: s.by });
  });
  return out;
}

/**
 * The value a key had before its newest effective change, and when that change took effect; null when the key has no
 * signed change, or its newest was carried by genesis.
 */
export function lastChange(state: FoldState, key: string, nowMs: number): { before: Json; at_ms: number } | null {
  const changes = state.policy_changes[key] ?? [];
  if (changes.length === 0) return null;
  const at = signedAt(state, key, changes.length - 1).at_ms;
  if (at === null) return null;
  return { before: replayKey(key, changes.slice(0, -1), fromLastModified(nowMs)).value, at_ms: at };
}

/**
 * A key's effective changes from `sinceMs` to `nowMs`, oldest first, each with its value before and after, and the
 * value the key held at `sinceMs` (`base`).
 */
export function changesSince(
  state: FoldState,
  key: string,
  sinceMs: number,
  nowMs: number,
): { base: Json; changes: { before: Json; after: Json; at_ms: number }[] } {
  const all = state.policy_changes[key] ?? [];
  const lm = fromLastModified(nowMs);
  const at = all.map((_, i) => signedAt(state, key, i).at_ms);
  let first = at.findIndex((t) => t !== null && t >= sinceMs);
  if (first === -1) first = all.length;
  const base = replayKey(key, all.slice(0, first), lm).value;
  const changes: { before: Json; after: Json; at_ms: number }[] = [];
  let before = base;
  for (let i = first; i < all.length; i += 1) {
    const t = at[i];
    const after = replayKey(key, all.slice(0, i + 1), lm).value;
    if (t !== null && t !== undefined && t <= nowMs) changes.push({ before, after, at_ms: t });
    before = after;
  }
  return { base, changes };
}

// The cadence an effective change moved away from, while the change is younger than the old interval.
function earlierCadence(state: FoldState, now: ScanCadence, nowMs: number): ScanCadence | null {
  const iv = lastChange(state, INTERVAL, nowMs);
  const an = lastChange(state, ANCHOR, nowMs);
  const old: ScanCadence = {
    interval_seconds: iv === null ? now.interval_seconds : num(iv.before, now.interval_seconds),
    anchor_utc: an === null || typeof an.before !== "string" ? now.anchor_utc : an.before,
  };
  if (old.interval_seconds === now.interval_seconds && old.anchor_utc === now.anchor_utc) return null;
  const newest = Math.max(iv?.at_ms ?? Number.NEGATIVE_INFINITY, an?.at_ms ?? Number.NEGATIVE_INFINITY);
  return nowMs - newest < old.interval_seconds * 1000 ? old : null;
}

/** The schedule one fold sets, at `nowMs`. */
export function scheduleOf(
  state: FoldState | null,
  nowMs: number,
  o: { readonly lkg?: FoldState | null; readonly profile?: RunProfile } = {},
): ScanSchedule {
  const profile = o.profile ?? "full";
  if (state === null) return defaultSchedule("unread", profile);
  const view = policyView(state);
  const scan = ledgerPolicy(view, state).policy.scan;
  const clean = view.source === "ledger";
  const cadence: ScanCadence =
    profile === "log" ? LOG_CADENCE : { interval_seconds: scan.interval_seconds, anchor_utc: scan.anchor_utc };
  if (!clean) {
    const base = defaultSchedule("defaults", profile);
    const lkgScan = o.lkg == null ? null : ledgerPolicy(policyView(o.lkg), o.lkg).policy.scan;
    if (profile === "log" || lkgScan === null || lkgScan.interval_seconds >= base.interval_seconds) return base;
    return Object.freeze({ ...base, interval_seconds: lkgScan.interval_seconds, anchor_utc: lkgScan.anchor_utc });
  }
  // A Proof order's scan interval is ignored: Watch keeps the signed interval through a test run's window, so what a
  // run measures is what the install does every day, never a faster Watch that only a test run gets.
  const live = profile === "log" ? null : proofOrderLiveAt(state.proof_records, nowMs);
  return Object.freeze({
    ...cadence,
    manual_min_gap_seconds: scan.manual_min_gap_seconds,
    manual_max_per_day: scan.manual_max_per_day,
    paused: pauseOf(state, nowMs),
    earlier: profile === "log" ? null : earlierCadence(state, cadence, nowMs),
    source: "ledger",
    ...(live === null ? {} : { proof: { run_id: live.order.run_id, until_ms: live.order.expires_ms } }),
  });
}

/** The pause in the words the gate, the run and the digest use. */
export function pauseWords(p: ScanPause, nowMs?: number): string {
  const who = p.by ?? "an approver";
  return nowMs !== undefined && p.until_ms <= nowMs
    ? `Watching was paused by ${who} until ${dateTimeWords(p.until_ms)}.`
    : `Paused by ${who} until ${dateTimeWords(p.until_ms)}.`;
}

/**
 * The digest's pause lines for a run: every signed pause that was in force at some moment after `sinceMs` (the previous
 * run's start, or null for the first run) up to `nowMs`.
 */
export function pauseLines(state: FoldState | null, sinceMs: number | null, nowMs: number): string[] {
  return pausesSince(state, sinceMs, nowMs).map((w) => pauseWords(w, nowMs));
}

/** The pauses `pauseLines` words, as data: who signed each, until when, and whether it has ended at `nowMs`. */
export function pausesSince(
  state: FoldState | null,
  sinceMs: number | null,
  nowMs: number,
): (ScanPause & { readonly ended: boolean })[] {
  if (state === null || policyView(state).source !== "ledger") return [];
  return pauseWindows(state)
    .filter((w) => w.from_ms <= nowMs && (sinceMs === null || w.until_ms > sinceMs))
    .map((w) => ({ until_ms: w.until_ms, by: w.by, ended: w.until_ms <= nowMs }));
}
