import type { CaseId } from "../intel/cases.js";
import type { Eid, Tid } from "../model/primitives.js";

/** the proven jewel reach of each case, from the attack graph's search (steps/graph.ts jewelReachOf). */
export type JewelReach = (
  cases: readonly { readonly case_id: CaseId; readonly refs: readonly (Eid | Tid)[] }[],
) => ReadonlyMap<CaseId, number>;
