import type { CaseStatus } from "../intel/casefile.js";
import type { AgentMode } from "../model/config.js";
import type { AgentsBlock } from "../model/ledger.js";

// Attack mode. Code only: it reads the code status of the run's cases and what the previous tick's
// agents block recorded, never model output, so no model text can start it, end it or keep it on.

export const ATTACK_QUIET_TICKS = 2;

export interface AttackModeState {
  readonly on: boolean;
  // Consecutive ticks with no active case while on (0 when a case is active, or when off).
  readonly quiet_ticks: number;
}

export const ATTACK_MODE_OFF: AttackModeState = Object.freeze({ on: false, quiet_ticks: 0 });

// What a case contributes to attack mode and its order: code status and code facts only.
export interface AttackCase {
  readonly case_id: string;
  readonly status: CaseStatus;
  readonly jewel_reach: boolean;
  readonly still_growing: boolean;
  readonly lineage_depth: number;
  readonly updated_at: string;
  readonly lineage_keys: readonly string[];
}

/** The state the previous tick recorded, or null when it recorded none (or one out of range). */
export function previousAttackMode(prev: Pick<AgentsBlock, "attack_mode"> | undefined | null): AttackModeState | null {
  const s = prev?.attack_mode;
  if (s === undefined) return null;
  if (!Number.isInteger(s.quiet_ticks) || s.quiet_ticks < 0 || s.quiet_ticks >= ATTACK_QUIET_TICKS) return null;
  return { on: s.on, quiet_ticks: s.on ? s.quiet_ticks : 0 };
}

/** This tick's attack mode from the previous tick's state and this tick's cases. */
export function nextAttackMode(
  prev: AttackModeState | null,
  cases: readonly Pick<AttackCase, "status">[],
): AttackModeState {
  if (cases.some((c) => c.status === "active_attack")) return { on: true, quiet_ticks: 0 };
  if (prev === null || !prev.on) return ATTACK_MODE_OFF;
  const quiet = prev.quiet_ticks + 1;
  return quiet >= ATTACK_QUIET_TICKS ? ATTACK_MODE_OFF : { on: true, quiet_ticks: quiet };
}

export function ceilingMode(s: AttackModeState): AgentMode {
  return s.on ? "attack" : "normal";
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Order for active cases: jewel reach, then still growing, then lineage depth, then recency, then id. */
export function attackCaseOrder(a: AttackCase, b: AttackCase): number {
  if (a.jewel_reach !== b.jewel_reach) return a.jewel_reach ? -1 : 1;
  if (a.still_growing !== b.still_growing) return a.still_growing ? -1 : 1;
  if (a.lineage_depth !== b.lineage_depth) return b.lineage_depth - a.lineage_depth;
  const ta = Date.parse(a.updated_at);
  const tb = Date.parse(b.updated_at);
  if (ta !== tb) return (Number.isNaN(tb) ? 0 : tb) - (Number.isNaN(ta) ? 0 : ta);
  return cmp(a.case_id, b.case_id);
}

// What the event lane is asked to watch: the lineage keys of every active case in priority order, so the lane can run its
// ticks for them first. Keys only (handles of AWS-written ids), never text from the estate.
export interface LaneWatchRequest {
  readonly case_ids: readonly string[];
  readonly lineage_keys: readonly string[];
}

export const LANE_WATCH_KEYS_MAX = 256;

/** The lane-tick request for this tick, or null when attack mode is off or no active case has a lineage. */
export function laneWatch(state: AttackModeState, cases: readonly AttackCase[]): LaneWatchRequest | null {
  if (!state.on) return null;
  const active = cases.filter((c) => c.status === "active_attack").sort(attackCaseOrder);
  const keys: string[] = [];
  const seen = new Set<string>();
  const ids: string[] = [];
  for (const c of active) {
    if (c.lineage_keys.length === 0) continue;
    ids.push(c.case_id);
    for (const k of [...c.lineage_keys].sort(cmp)) {
      if (seen.has(k) || keys.length >= LANE_WATCH_KEYS_MAX) continue;
      seen.add(k);
      keys.push(k);
    }
  }
  return keys.length === 0 ? null : { case_ids: ids, lineage_keys: keys };
}
