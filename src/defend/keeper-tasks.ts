// A plan's keeper tasks ("Keeper tasks"; 5.): the steps Warden may not take, as closed codes with the fixed words
// of plan-words.ts. They are shown after the steps under "You do these yourself", listed in the plan the keeper signs,
// and never executed.

import { canon } from "../authority/kernel/canon.js";
import type { DefendTarget } from "../verifier/parse.js";
import {
  KEEPER_TASK_CODES,
  KEEPER_TASK_TARGETED,
  type KeeperTask,
  type KeeperTaskCode,
  MAX_KEEPER_TASKS,
} from "../verifier/plan/records.js";
import { keeperTaskWords } from "./plan-words.js";

export interface TaskAsk {
  readonly code: KeeperTaskCode;
  readonly target?: DefendTarget;
}

/** The codes a step's own words rely on: kept first, so the cap never drops them. */
const BOUND_TO_STEPS: ReadonlySet<KeeperTaskCode> = new Set<KeeperTaskCode>(["restart_workloads"]);

function keyOf(t: TaskAsk): string {
  return `${t.code} ${t.target === undefined ? "" : canon(t.target)}`;
}

/** The plan's keeper tasks: deduplicated, the step-bound ones first, then by code order and target, at most 20. */
export function keeperTasks(asks: readonly TaskAsk[]): KeeperTask[] {
  const seen = new Map<string, TaskAsk>();
  for (const a of asks) {
    if (a.target === undefined && KEEPER_TASK_TARGETED.has(a.code)) continue;
    const k = keyOf(a);
    if (!seen.has(k)) seen.set(k, a);
  }
  const order = (a: TaskAsk): number => KEEPER_TASK_CODES.indexOf(a.code);
  const sorted = [...seen.entries()]
    .sort(
      ([ka, a], [kb, b]) =>
        Number(!BOUND_TO_STEPS.has(a.code)) - Number(!BOUND_TO_STEPS.has(b.code)) ||
        order(a) - order(b) ||
        (ka < kb ? -1 : ka > kb ? 1 : 0),
    )
    .map(([, a]) => a);
  return sorted.slice(0, MAX_KEEPER_TASKS).map((a) =>
    Object.freeze({
      code: a.code,
      words: keeperTaskWords(a),
      ...(a.target === undefined ? {} : { target: a.target }),
    }),
  );
}
