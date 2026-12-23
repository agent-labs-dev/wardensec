// Event-lane memory budget resolution: derives the graceful-restart RSS ceiling and V8 old-space
// target from the container's effective memory limit (cgroup v2/v1 or WARDEN_LANE_MEMORY_LIMIT_MIB).

import { readFileSync } from "node:fs";
import {
  LANE_FOOTPRINT_BUDGETS,
  LANE_MEMORY_FALLBACK_MIB,
  LANE_MEMORY_MAX_MIB,
  LANE_MEMORY_MIN_MIB,
  LANE_OLD_SPACE_RATIO,
  LANE_RSS_CEILING_RATIO,
  type LaneFootprintBudget,
  laneCapacityLine,
  laneOldSpaceMib,
  laneRssCeilingMib,
  recommendedFootprintForRate,
} from "../install/footprint-size.js";

export {
  LANE_FOOTPRINT_BUDGETS,
  LANE_MEMORY_FALLBACK_MIB,
  LANE_MEMORY_MAX_MIB,
  LANE_MEMORY_MIN_MIB,
  LANE_OLD_SPACE_RATIO,
  LANE_RSS_CEILING_RATIO,
  type LaneFootprintBudget,
  laneCapacityLine,
  laneOldSpaceMib,
  laneRssCeilingMib,
  recommendedFootprintForRate,
};

export const LANE_MEMORY_LIMIT_ENV = "WARDEN_LANE_MEMORY_LIMIT_MIB";
export const CGROUP_V2_MEMORY_MAX = "/sys/fs/cgroup/memory.max";
export const CGROUP_V1_MEMORY_LIMIT = "/sys/fs/cgroup/memory/memory.limit_in_bytes";

const MIB = 1_048_576;
const INT_RE = /^[1-9][0-9]{0,18}$/;

export type LaneBudgetSource = "explicit" | "cgroup" | "env" | "cgroup_and_env" | "fallback";

export interface ResolvedLaneMemoryBudget {
  readonly limitMib: number;
  readonly oldSpaceMib: number;
  readonly rssCeilingMib: number;
  readonly rssCeilingBytes: number;
  readonly source: LaneBudgetSource;
}

export interface LaneBudgetReadOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly readFile?: (path: string) => string | null;
}

/** Parses WARDEN_LANE_MEMORY_LIMIT_MIB if present and within the safe MiB floor/ceiling; null otherwise. */
export function parseLaneMemoryLimitEnv(env: NodeJS.ProcessEnv): number | null {
  const raw = env[LANE_MEMORY_LIMIT_ENV]?.trim();
  if (raw === undefined || !INT_RE.test(raw)) return null;
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < LANE_MEMORY_MIN_MIB || n > LANE_MEMORY_MAX_MIB) return null;
  return n;
}

/** Reads the container's cgroup v2 or v1 memory limit in MiB; null when absent, unreadable, or unbounded. */
export function readCgroupMemoryLimitMib(
  readFile: (path: string) => string | null = (p) => readFileSync(p, "utf8"),
): number | null {
  for (const path of [CGROUP_V2_MEMORY_MAX, CGROUP_V1_MEMORY_LIMIT]) {
    let raw: string;
    try {
      const text = readFile(path);
      if (text === null) continue;
      raw = text.trim();
    } catch {
      continue;
    }
    if (raw === "" || raw === "max" || !INT_RE.test(raw)) continue;
    const bytes = Number(raw);
    if (!Number.isFinite(bytes)) continue;
    const mib = Math.floor(bytes / MIB);
    if (mib < LANE_MEMORY_MIN_MIB || mib > LANE_MEMORY_MAX_MIB) continue;
    return mib;
  }
  return null;
}

function budgetFor(limitMib: number, source: LaneBudgetSource): ResolvedLaneMemoryBudget {
  const rssCeilingMib = laneRssCeilingMib(limitMib);
  return {
    limitMib,
    oldSpaceMib: laneOldSpaceMib(limitMib),
    rssCeilingMib,
    rssCeilingBytes: rssCeilingMib * MIB,
    source,
  };
}

/**
 * Resolves the event lane's memory budget:
 * - Given an explicit MiB number: clamps to [LANE_MEMORY_MIN_MIB, LANE_MEMORY_MAX_MIB] (non-finite/<=0 falls back to 512).
 * - Given runtime options (or omitted): combines cgroup v2/v1 limit and WARDEN_LANE_MEMORY_LIMIT_MIB (taking the tighter
 *   valid bound when both exist), falling back to 512 MiB only when neither exists.
 */
export function resolveLaneMemoryBudget(limitMibOrOpts?: number | LaneBudgetReadOptions): ResolvedLaneMemoryBudget {
  if (typeof limitMibOrOpts === "number") {
    if (!Number.isFinite(limitMibOrOpts) || limitMibOrOpts <= 0) {
      return budgetFor(LANE_MEMORY_FALLBACK_MIB, "fallback");
    }
    const clamped = Math.min(LANE_MEMORY_MAX_MIB, Math.max(LANE_MEMORY_MIN_MIB, Math.floor(limitMibOrOpts)));
    return budgetFor(clamped, "explicit");
  }
  const env = limitMibOrOpts?.env ?? {};
  const envMib = parseLaneMemoryLimitEnv(env);
  const cgroupMib = readCgroupMemoryLimitMib(limitMibOrOpts?.readFile);
  if (cgroupMib !== null && envMib !== null) return budgetFor(Math.min(cgroupMib, envMib), "cgroup_and_env");
  if (cgroupMib !== null) return budgetFor(cgroupMib, "cgroup");
  if (envMib !== null) return budgetFor(envMib, "env");
  return budgetFor(LANE_MEMORY_FALLBACK_MIB, "fallback");
}
