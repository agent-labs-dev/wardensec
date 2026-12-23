// How the lane paces itself after a cycle that was not clean. A clean cycle starts the next at once (its long poll is
// the pause); a cycle that failed waits, 5 s doubling to 60 s, and says so once per change of outcome, not once per cycle.

import { EGRESS_REFUSAL_CODES } from "../egress/refusals.js";
import { type ErrorInfo, errorInfo } from "../obs/errors.js";
import { closedMember, logId } from "../obs/fields.js";
import type { LaneFaultStage } from "./drain.js";

export const CYCLE_BACKOFF_INITIAL_MS = 5_000;
export const CYCLE_BACKOFF_MAX_MS = 60_000;

/** From the first cycle until a receive gets through, at most this long, a proxy refusal is start-up, not a fault. */
export const LANE_STARTUP_MS = 120_000;
/** A pod carries its predecessor's run of refusals when that pod's last cycle ended within this. */
export const LANE_REFUSAL_CARRY_MS = 15 * 60_000;
export const STARTUP_KEY = "startup";

export type LaneStage = LaneFaultStage | "prepare";

/** What a failed cycle failed at: the stage and the error it threw, if it threw one. */
export interface LaneFailure {
  readonly stage: LaneStage;
  readonly error: unknown;
}

export const NO_REFUSAL = "none" as const;

/** The egress refusal code an error carries (ProxyRefusedError.refusal), as a closed member; "none" when it has none. */
export function refusalOf(e: unknown): (typeof EGRESS_REFUSAL_CODES)[number] | "other" | typeof NO_REFUSAL {
  let raw: unknown;
  try {
    raw = typeof e === "object" && e !== null ? (e as { refusal?: unknown }).refusal : undefined;
  } catch {
    raw = undefined;
  }
  return raw === undefined ? NO_REFUSAL : closedMember(EGRESS_REFUSAL_CODES, raw);
}

/** The host a transport error was with, as a validated id; "none" when it names none. */
function hostOf(e: unknown): string {
  let raw: unknown;
  try {
    raw = typeof e === "object" && e !== null ? (e as { host?: unknown }).host : undefined;
  } catch {
    raw = undefined;
  }
  return typeof raw === "string" ? (logId("aws_host", raw) ?? "other") : "none";
}

/** The words of one outcome: two failures with the same key are the same outcome and are said once. */
export function outcomeKey(f: LaneFailure | null): string {
  if (f === null) return "ok";
  if (f.error === null) return `${f.stage}|none`;
  const i = errorInfo(f.error);
  return `${f.stage}|${i.name}|${i.error_class}|${i.http_status ?? "none"}|${refusalOf(f.error)}|${hostOf(f.error)}`;
}

/** The fields the one warn line carries: the stage, the error class and code, the refusal code, the wait. */
export function failureFields(
  f: LaneFailure,
  waitMs: number,
): {
  stage: LaneStage;
  error: ErrorInfo | null;
  refusal: ReturnType<typeof refusalOf>;
  wait_ms: number;
} {
  return {
    stage: f.stage,
    error: f.error === null ? null : errorInfo(f.error),
    refusal: f.error === null ? NO_REFUSAL : refusalOf(f.error),
    wait_ms: waitMs,
  };
}

/** The wait after the n-th failed cycle in a row (1-based): 5 s, 10 s, 20 s, 40 s, then 60 s. */
export function backoffMs(
  consecutive: number,
  initialMs = CYCLE_BACKOFF_INITIAL_MS,
  maxMs = CYCLE_BACKOFF_MAX_MS,
): number {
  if (consecutive < 1) return 0;
  return Math.min(maxMs, initialMs * 2 ** Math.min(consecutive - 1, 30));
}
