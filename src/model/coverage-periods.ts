import { RUN_LATE_GRACE_S } from "../plane/constants.js";

// `wardensec-coverage-low` reads one-hour Minimums across the signed interval plus the late grace, so the newest full
// run's coverage is always inside its window. CloudWatch evaluates at most seven days, so the count is capped at 168,
// never refused.
export const COVERAGE_ALARM_PERIOD_S = 3600;
export const COVERAGE_ALARM_MAX_PERIODS = 168;

export function coverageEvaluationPeriods(intervalSeconds: number): number {
  if (!Number.isFinite(intervalSeconds) || intervalSeconds <= 0)
    throw new RangeError("an interval is a positive number");
  return Math.min(
    COVERAGE_ALARM_MAX_PERIODS,
    Math.ceil((intervalSeconds + RUN_LATE_GRACE_S) / COVERAGE_ALARM_PERIOD_S),
  );
}
