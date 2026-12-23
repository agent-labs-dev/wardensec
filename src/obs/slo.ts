// Scanner-side service levels and the burn rule (.3). Ratios are kept as counts and compared in integers, so a level at
// its line is never flipped by rounding. A level with nothing to measure is null, never met.

import { CELL_STATUSES } from "../rules/coverage/cells.js";
import { LABEL_DOMAINS } from "./labels.js";
import type { RunTelemetry, SloSnapshot } from "./telemetry.js";
import { type SloId, thresholdValue } from "./thresholds.js";

export type { SloId };
export type SloWindow = (typeof LABEL_DOMAINS.window)[number];
type Level = SloSnapshot["levels"][number];

// The levels this module measures, in the order they are reported.
export const SCANNER_SLOS = Object.freeze(["coverage", "duration"] as const satisfies readonly SloId[]);
type ScannerSlo = (typeof SCANNER_SLOS)[number];

const DAY_MS = 86_400_000;
const WINDOW_MS: Readonly<Record<SloWindow, number>> = Object.freeze({ "7d": 7 * DAY_MS, "30d": 30 * DAY_MS });

// What one full run contributes. A run with no ratio (nothing read, or it died) or no duration is a bad run.
export interface SloRun {
  // When the run finished (sealed), ISO.
  at: string;
  wanted_ratio: number | null;
  duration_s: number | null;
  // The run Job's activeDeadlineSeconds.
  deadline_s: number;
}

export interface SloInput {
  // Full runs; any order.
  runs: readonly SloRun[];
  // AWS time.
  now_ms: number;
  // A signed `observe.slo` record's targets, in permille. Absent: the threshold table's.
  targets_permille?: Partial<Record<SloId, number>>;
}

export function sloRunOf(t: RunTelemetry, deadline_s: number): SloRun {
  const st = t.collect.status;
  let expected = 0;
  for (const s of CELL_STATUSES) expected += st[s];
  const wanted = expected - st.EXCLUDED;
  const started = Date.parse(t.started);
  const sealed = Date.parse(t.sealed_at);
  return {
    at: t.sealed_at,
    wanted_ratio: wanted > 0 ? st.OK / wanted : null,
    duration_s: Number.isFinite(started) && Number.isFinite(sealed) ? (sealed - started) / 1000 : null,
    deadline_s,
  };
}

const TARGET_ID = { coverage: "slo.coverage.target", duration: "slo.duration.target" } as const;

function targetOf(slo: ScannerSlo, signed: Partial<Record<SloId, number>> | undefined): number {
  const t = signed?.[slo];
  if (t === undefined) return Math.round(thresholdValue(TARGET_ID[slo]) * 1000);
  if (!Number.isInteger(t) || t <= 0 || t >= 1000) throw new RangeError("an SLO target is a permille in (0, 1000)");
  return t;
}

const GOOD: Readonly<Record<ScannerSlo, (r: SloRun) => boolean>> = {
  // At least the coverage.reads attention line (0.98).
  coverage: (r) => r.wanted_ratio !== null && r.wanted_ratio >= thresholdValue("coverage.reads.attention"),
  // Under two thirds of the deadline: duration * 3 < deadline * 2, in the table's share.
  duration: (r) =>
    r.duration_s !== null &&
    r.deadline_s > 0 &&
    r.duration_s < r.deadline_s * thresholdValue("slo.duration.deadline_share"),
};

// Good and total runs of one level in one window.
function countsOf(slo: ScannerSlo, window: SloWindow, input: SloInput): { total: number; good: number } {
  const from = input.now_ms - WINDOW_MS[window];
  let total = 0;
  let good = 0;
  for (const r of input.runs) {
    const at = Date.parse(r.at);
    if (!Number.isFinite(at) || at <= from || at > input.now_ms) continue;
    total += 1;
    if (GOOD[slo](r)) good += 1;
  }
  return { total, good };
}

function levelOf(slo: ScannerSlo, window: SloWindow, input: SloInput, target: number): Level {
  const { total, good } = countsOf(slo, window, input);
  const bad = total - good;
  return {
    slo,
    window,
    ratio_permille: total === 0 ? null : Math.floor((good * 1000) / total),
    target_permille: target,
    met: total === 0 ? null : good * 1000 >= target * total,
    // Bad runs the window can still take before the level is missed; negative once it is.
    budget_left: total === 0 ? null : Math.floor(((1000 - target) * total) / 1000) - bad,
    bad_events: bad,
    source: "scanner",
  };
}

export function sloOf(input: SloInput): SloSnapshot {
  const levels: Level[] = [];
  for (const slo of SCANNER_SLOS) {
    const target = targetOf(slo, input.targets_permille);
    for (const window of LABEL_DOMAINS.window) levels.push(levelOf(slo, window, input, target));
  }
  return { computed_at: new Date(input.now_ms).toISOString(), levels };
}

// The burn rule (closes CT T14): SLO_BURN for an SLO only when at least two bad events fall in its 7-day window and
// both its 7-day and 30-day burn rates, (1 - ratio) / (1 - target), exceed the table's rate.
export function burnOf(input: SloInput): SloId[] {
  const minEvents = thresholdValue("slo.burn.min_events");
  const rate = thresholdValue("slo.burn.rate");
  const out: SloId[] = [];
  for (const slo of SCANNER_SLOS) {
    const target = targetOf(slo, input.targets_permille);
    const over = (w: SloWindow): { bad: number; burning: boolean } => {
      const { total, good } = countsOf(slo, w, input);
      const bad = total - good;
      return { bad, burning: total > 0 && bad * 1000 > rate * (1000 - target) * total };
    };
    const w7 = over("7d");
    if (w7.bad >= minEvents && w7.burning && over("30d").burning) out.push(slo);
  }
  return out;
}
