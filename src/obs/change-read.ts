// Whether Warden is watching changes: which run is a read of changes, and how old the newest may be.

import type { RunTelemetry } from "./telemetry.js";
import { thresholdValue } from "./thresholds.js";

/** A step of a run that ran past its wall, from the run's telemetry. */
export interface StepPastWall {
  readonly step: RunTelemetry["steps"][number]["step"];
  readonly duration_ms: number;
  readonly wall_ms: number;
}

/**
 * How a run's own record says it ended. A read made its event reads, evaluated its rules and wrote its board
 * (`limited`: marks after the read made it DEGRADED). Not a read: what the record states.
 */
export type ChangeEnd =
  | { readonly read: true; readonly limited: boolean; readonly overran: readonly StepPastWall[] }
  | {
      readonly read: false;
      readonly failed?: StepPastWall["step"];
      readonly cut: readonly StepPastWall[];
      readonly marks: readonly string[];
    };

const READ_STATES: ReadonlySet<string> = new Set(["COMPLETE", "PARTIAL"]);

// Faults after the reads and the rules: the board and its findings stand.
const AFTER_READ: ReadonlySet<string> = new Set([
  "LEARN_FAILED",
  "EXCLUDED_WRITE_FAILED",
  "CHECKPOINT_WRITE_FAILED",
  "SINK_PIN_MISMATCH",
  "REDACTION_FAILURE",
  "GRAPH_BUDGET",
  "FAILED_POST",
  "LLM_UNAVAILABLE",
  "LLM_TRIPPED",
  "LLM_TRIP_UNKNOWN",
]);
// A read cut short or set aside in part: told as a partial read, as a PARTIAL run is.
const PARTIAL_READ: ReadonlySet<string> = new Set(["COLLECT_PARTIAL", "K8S_PARTIAL", "NORMALISE_REJECTED"]);
const COLLECT_STEPS: ReadonlySet<string> = new Set(["COLLECT_AWS", "COLLECT_K8S"]);
// The steps up to the rules: one the run stopped waiting for leaves the rules unevaluated.
const READ_STEPS: ReadonlySet<string> = new Set(["SELFCHECK", "SCOPE", "VULNS", "NORMALISE", "DIFF", "GRAPH", "RULES"]);
const STEP_NOTE = /^STEP_([A-Z0-9_]+)_(OVERRAN|BREACHED)$/;

/** Whether a mark leaves the run's reads and rules standing. Any mark not named here does not. */
export function afterTheRead(mark: string): boolean {
  if (AFTER_READ.has(mark) || PARTIAL_READ.has(mark)) return true;
  const m = STEP_NOTE.exec(mark);
  if (m?.[1] === undefined) return false;
  if (m[2] === "OVERRAN" || COLLECT_STEPS.has(m[1])) return true;
  return !READ_STEPS.has(m[1]) && m[1] !== "PERSIST_POST";
}

const noteOf = (s: StepPastWall, kind: "OVERRAN" | "BREACHED") => `STEP_${s.step.toUpperCase()}_${kind}`;
const UP_TO_RULES: ReadonlySet<string> = new Set([...READ_STEPS].map((s) => s.toLowerCase()));

/**
 * The run's end from its state, its marks (its board's degraded_by, with REDACTION_FAILURE for a refused digest's
 * board; null when not read) and its telemetry (null when not read).
 */
export function changeEnd(state: string, marks: readonly string[] | null, t: RunTelemetry | null): ChangeEnd {
  const past = (t?.steps ?? []).filter((s) => s.outcome === "breached" && s.wall_ms !== null);
  const rows = (kind: "OVERRAN" | "BREACHED"): StepPastWall[] =>
    past.flatMap((s) => {
      const row = { step: s.step, duration_ms: s.duration_ms, wall_ms: s.wall_ms ?? 0 };
      return (kind === "BREACHED") === (s.error !== undefined) && (marks ?? []).includes(noteOf(row, kind))
        ? [row]
        : [];
    });
  if (READ_STATES.has(state)) return { read: true, limited: false, overran: rows("OVERRAN") };
  const failed = t?.steps.find((s) => s.outcome === "failed")?.step;
  const stopped = t?.steps.some((s) => UP_TO_RULES.has(s.step) && s.outcome === "breached" && s.error !== undefined);
  const known = marks !== null && marks.length > 0 && marks.every(afterTheRead);
  if ((state === "DEGRADED" || state === "FAILED_POST") && known && t !== null && failed === undefined && !stopped)
    return { read: true, limited: true, overran: rows("OVERRAN") };
  return {
    read: false,
    ...(failed === undefined ? {} : { failed }),
    cut: rows("BREACHED"),
    marks: (marks ?? []).filter((m) => !afterTheRead(m)),
  };
}

export function changeLateMs(): number {
  return thresholdValue("cadence.log.late") * 1000;
}

export function watchingChanges(readAt: number | null, at: number, lateMs = changeLateMs()): boolean {
  return readAt !== null && lateMs > 0 && at - readAt <= lateMs;
}
