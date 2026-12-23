// The install's size: wardensec-cluster's FootprintSize output, the chart's footprint.size (values.ts).
export const FOOTPRINT_SIZES = ["standard", "small"] as const;
export type FootprintSize = (typeof FOOTPRINT_SIZES)[number];
export const DEFAULT_FOOTPRINT_SIZE: FootprintSize = "standard";

/** The console Deployment's replicas, as charts/wardensec/templates/console.yaml sets them. */
export const CONSOLE_REPLICAS: Readonly<Record<FootprintSize, number>> = Object.freeze({ standard: 2, small: 1 });

/** Safe bounds and ratios for deriving the event lane's memory budget from container/task size. */
export const LANE_MEMORY_FALLBACK_MIB = 512;
export const LANE_MEMORY_MIN_MIB = 256;
export const LANE_MEMORY_MAX_MIB = 32_768;
export const LANE_RSS_CEILING_RATIO = 0.85;
export const LANE_OLD_SPACE_RATIO = 0.7;

/** Graceful-restart RSS ceiling in MiB for a container memory limit (85% of container limit). */
export function laneRssCeilingMib(limitMib: number): number {
  return Math.floor(limitMib * LANE_RSS_CEILING_RATIO);
}

/** V8 --max-old-space-size in MiB for a container memory limit (70% aligned down to 32 MiB when >= 256). */
export function laneOldSpaceMib(limitMib: number): number {
  const raw = Math.floor(limitMib * LANE_OLD_SPACE_RATIO);
  return raw >= 256 ? Math.floor(raw / 32) * 32 : raw;
}

export interface LaneFootprintBudget {
  readonly cpuRequest: string;
  readonly cpuLimit: string;
  readonly fargateCpu: number;
  readonly memoryMib: number;
  readonly oldSpaceMib: number;
  readonly rssCeilingMib: number;
  /** Sustained CloudTrail write events per second verified by the offline capacity suite. */
  readonly ratedEventsPerSec: number;
}

/**
 * The event lane's compute, heap, RSS ceiling and sustained rate per FootprintSize.
 * Template, chart, runtime budget and setup/footprint copy all read this one table.
 */
export const LANE_FOOTPRINT_BUDGETS: Readonly<Record<FootprintSize, LaneFootprintBudget>> = Object.freeze({
  standard: Object.freeze({
    cpuRequest: "500m",
    cpuLimit: "1",
    fargateCpu: 512,
    memoryMib: 1024,
    oldSpaceMib: laneOldSpaceMib(1024),
    rssCeilingMib: laneRssCeilingMib(1024),
    ratedEventsPerSec: 100,
  }),
  small: Object.freeze({
    cpuRequest: "250m",
    cpuLimit: "500m",
    fargateCpu: 256,
    memoryMib: 512,
    oldSpaceMib: laneOldSpaceMib(512),
    rssCeilingMib: laneRssCeilingMib(512),
    ratedEventsPerSec: 30,
  }),
});

/** Smallest footprint size whose sustained event rate covers `eventsPerSec`, or null when above standard. */
export function recommendedFootprintForRate(eventsPerSec: number): FootprintSize | null {
  if (!Number.isFinite(eventsPerSec) || eventsPerSec < 0) return null;
  if (eventsPerSec <= LANE_FOOTPRINT_BUDGETS.small.ratedEventsPerSec) return "small";
  if (eventsPerSec <= LANE_FOOTPRINT_BUDGETS.standard.ratedEventsPerSec) return "standard";
  return null;
}

/** One-line capacity statement for a footprint size, shared by setup plans and footprint views. */
export function laneCapacityLine(size: FootprintSize): string {
  const b = LANE_FOOTPRINT_BUDGETS[size];
  return `Event lane (${size}): ${b.memoryMib} MiB memory, sustains up to ${b.ratedEventsPerSec} events/s.`;
}

/** The size an output names: the default when absent, null when it names no size. */
export function footprintSizeOf(output: string | undefined): FootprintSize | null {
  const v = output ?? "";
  if (v === "") return DEFAULT_FOOTPRINT_SIZE;
  return (FOOTPRINT_SIZES as readonly string[]).includes(v) ? (v as FootprintSize) : null;
}
