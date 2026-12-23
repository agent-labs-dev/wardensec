// Setup-facing lane capacity copy and sizing warnings, derived from the single LANE_FOOTPRINT_BUDGETS table.

import type { ServiceRestartSummary } from "../install/ecs-ready.js";
import {
  DEFAULT_FOOTPRINT_SIZE,
  type FootprintSize,
  footprintSizeOf,
  LANE_FOOTPRINT_BUDGETS,
  laneCapacityLine,
  recommendedFootprintForRate,
} from "../install/footprint-size.js";

/** The footprint size committed in a plan (defaults to `standard` when no step overrides FootprintSize). */
export function plannedFootprintSize(plan: {
  readonly acts: readonly { readonly id: string; readonly committed: Readonly<Record<string, string>> }[];
}): FootprintSize {
  for (const id of ["A11e", "A05e", "A05"]) {
    const raw = plan.acts.find((act) => act.id === id)?.committed.FootprintSize;
    if (raw === undefined || raw === "") continue;
    const parsed = footprintSizeOf(raw);
    if (parsed !== null) return parsed;
  }
  return DEFAULT_FOOTPRINT_SIZE;
}

/** Compact lane capacity segment appended on compact approval summaries without adding a line. */
export function compactLaneCapacityLine(size: FootprintSize): string {
  const b = LANE_FOOTPRINT_BUDGETS[size];
  return `lane ${b.memoryMib} MiB, ${b.ratedEventsPerSec} ev/s`;
}

/** Warning when the account's observed write rate exceeds the chosen footprint's sustained lane capacity. */
export function formatLaneCapacityWarning(size: FootprintSize, observedEventsPerSec: number): string | null {
  if (!Number.isFinite(observedEventsPerSec) || observedEventsPerSec <= 0) return null;
  const chosen = LANE_FOOTPRINT_BUDGETS[size];
  if (observedEventsPerSec <= chosen.ratedEventsPerSec) return null;
  const rate = Math.round(observedEventsPerSec);
  const recommended = recommendedFootprintForRate(observedEventsPerSec);
  if (recommended !== null && recommended !== size) {
    const target = LANE_FOOTPRINT_BUDGETS[recommended];
    return `Warning: observed ${rate} events/s exceeds ${size} (${chosen.ratedEventsPerSec} events/s); choose --parameter FootprintSize=${recommended} (${target.memoryMib} MiB, up to ${target.ratedEventsPerSec} events/s).`;
  }
  return `Warning: observed ${rate} events/s exceeds ${size} (${chosen.ratedEventsPerSec} events/s), the largest published lane footprint.`;
}

/** Plan and summary lines stating the chosen lane footprint's rated sustained events/s and any rate warning. */
export function laneCapacitySummaryLines(
  size: FootprintSize,
  observedEventsPerSec?: number,
  hosting?: "ecs" | "eks",
): string[] {
  const budget = LANE_FOOTPRINT_BUDGETS[size];
  const lines = [
    hosting === "ecs"
      ? `ECS capacity: ${size} · Event lane ${budget.memoryMib} MiB, up to ${budget.ratedEventsPerSec} events/s.`
      : laneCapacityLine(size),
  ];
  if (observedEventsPerSec !== undefined) {
    const warning = formatLaneCapacityWarning(size, observedEventsPerSec);
    if (warning !== null) lines.push(warning);
  }
  return lines;
}

export interface StopCardAlarm {
  readonly name: string;
  readonly state: string;
  readonly reason?: string | undefined;
}

/** Format restarting ECS services and active CloudWatch alarms for CLI stop cards. */
export function formatStopCardHealth(
  restarts: readonly ServiceRestartSummary[],
  alarms: readonly StopCardAlarm[] = [],
): string[] {
  const lines: string[] = [];
  for (const r of restarts) {
    if (!r.restarting) continue;
    const mins = Math.max(1, Math.round(r.windowMs / 60_000));
    lines.push(
      `Service ${r.service} is restarting (${r.restartCount} non-deployment stops in ${mins} min; last exit: ${r.lastExitReason ?? "unknown"}; logs: ${r.logGroup}).`,
    );
  }
  for (const a of alarms) {
    if (a.state !== "ALARM") continue;
    lines.push(`Alarm ${a.name} is in ALARM${a.reason ? `: ${a.reason}` : ""}.`);
  }
  if (lines.length > 0) {
    lines.push(
      "Next step: inspect the service logs above and resolve the restart or alarm cause before resuming setup.",
    );
  }
  return lines;
}
