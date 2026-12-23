import type { ContainTimelineRecord } from "../../lane/latency.js";
import { FIGURES, MARKS } from "../../verifier/plan/timeline.js";

// Contain timeline records for the console's tests: marks in epoch milliseconds from a base, and the figures computed
// from them by the design's formulas, so a fixture cannot disagree with itself.

export const BASE = Date.parse("2026-10-20T10:00:00Z");
export const PLAN_ID = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
export const hex = (c: string): string => c.repeat(64);

type Marks = Partial<Record<(typeof MARKS)[number], number | null>>;

export interface TimelineSpec {
  readonly case_id?: string;
  readonly plan_hash?: string;
  readonly drill?: boolean;
  readonly detected_by?: ContainTimelineRecord["detected_by"];
  /** Marks in seconds after BASE (null: absent). */
  readonly t?: Marks;
  readonly throttle_s?: number;
  readonly contained?: Partial<ContainTimelineRecord["contained"]>;
  /** Shift every mark by this many seconds. */
  readonly at_s?: number;
}

const FULL: Marks = {
  t0: 0,
  t1: 100,
  t2: 104,
  t3: 110,
  t4: 141,
  t5: 150,
  t6: 332,
  t7: 345,
  t8a: 374,
  t8: 374,
  t9: 380,
};

export function timeline(spec: TimelineSpec = {}): ContainTimelineRecord {
  const t = { ...FULL, ...(spec.t ?? {}) };
  const shift = spec.at_s ?? 0;
  const marks = Object.fromEntries(
    MARKS.map((m) => {
      const v = t[m];
      return [m, v === null || v === undefined ? null : BASE + (v + shift) * 1000];
    }),
  ) as ContainTimelineRecord["marks"];
  const d = (a: (typeof MARKS)[number], b: (typeof MARKS)[number]): number | null => {
    const x = marks[a];
    const y = marks[b];
    return x === null || y === null ? null : Math.max(0, (y - x) / 1000);
  };
  const throttle = spec.throttle_s ?? 4;
  const toNow = d("t6", "t8a");
  const figures = {
    aws_delivery: d("t0", "t1"),
    detect_to_plan: d("t1", "t4"),
    detection_lag: d("t0", "t3"),
    plan_to_sign: d("t5", "t6"),
    sign_to_now_tranche: toNow === null ? null : Math.max(0, toNow - throttle),
    first_effect: d("t0", "t7"),
    time_to_contain: d("t0", "t8"),
    confirmation_lag: d("t8", "t9"),
  };
  const detected_by = spec.detected_by ?? "lane";
  return {
    v: 1,
    plan_hash: spec.plan_hash ?? hex("a"),
    plan_id: PLAN_ID,
    case_id: spec.case_id ?? hex("c"),
    drill: spec.drill ?? false,
    detected_by,
    marks,
    figures_s: Object.fromEntries(FIGURES.map((f) => [f, figures[f]])) as ContainTimelineRecord["figures_s"],
    throttle: throttle > 0 ? [{ n: 1, wait_ms: throttle * 1000 }] : [],
    contained: {
      state: "contained",
      actors_contained: 7,
      actors: 7,
      steps_contained: 7,
      steps_not_confirmed: 0,
      steps: 7,
      failed: null,
      ...spec.contained,
    },
    call: null,
  };
}

export const text = (r: ContainTimelineRecord): string => JSON.stringify(r);
