import { SCAN_TICK_PERIOD_MS, tickMarkAtOrBefore } from "./grid.js";
import { START_DELAY_MAX_S } from "./manifest.js";

// Five minutes under the manifest bound for the full scan's longer collection wall.
export const START_DELAY_DRAW_MAX_S = START_DELAY_MAX_S - 5 * 60;

// charts/wardensec/templates/cronjobs.yaml
export const SCAN_START_DEADLINE_MS = 900_000;
export const RUN_ACTIVE_DEADLINE_MS = 3600_000;

export function silenceStartMs(value: string | undefined): number | undefined {
  if (value === undefined || !/^[1-9]\d{0,11}$/.test(value)) return undefined;
  return Number(value) * 1000;
}

export function firstFullScanDeadline(createdMs: number): number {
  return (
    tickMarkAtOrBefore(createdMs) +
    SCAN_TICK_PERIOD_MS +
    START_DELAY_DRAW_MAX_S * 1000 +
    SCAN_START_DEADLINE_MS +
    RUN_ACTIVE_DEADLINE_MS
  );
}
