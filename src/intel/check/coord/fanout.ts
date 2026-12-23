import type { CheckResult, ClaimOf } from "../../claims.js";
import { descendants, FANOUT_MIN, FANOUT_WINDOW_MS, type LineageNode, lineageTree } from "../../lineage.js";
import type { EvidenceStore } from "../../store.js";
import { cite, confirmed, eventAbsenceVouched, hourInWindow, rejected, undecidable } from "../common.js";
import { originOf, pathCites } from "./replicates.js";

// `fanout(origin, window)`: at least 4 descendants of the origin created within 24 hours, counted over the
// whole tree (any branching factor: a binary tree's grandchildren count), with every creation inside the claim's hours.

const HOUR_MS = 3_600_000;

function startOf(bucket: string): number {
  return Date.parse(`${bucket}:00:00Z`);
}

/** The first FANOUT_MIN descendants created within 24 hours of each other inside [fromMs, toMs), or undefined. */
export function fanoutRun(nodes: readonly LineageNode[], fromMs: number, toMs: number): LineageNode[] | undefined {
  const inside = nodes
    .filter((n) => {
      const t = Date.parse(n.at);
      return t >= fromMs && t < toMs;
    })
    .sort((a, b) => Date.parse(a.at) - Date.parse(b.at) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  for (let i = 0; i + FANOUT_MIN <= inside.length; i++) {
    const run = inside.slice(i, i + FANOUT_MIN);
    const last = run[run.length - 1] as LineageNode;
    if (Date.parse(last.at) - Date.parse((run[0] as LineageNode).at) < FANOUT_WINDOW_MS) return run;
  }
  return undefined;
}

export function checkFanout(c: ClaimOf<"fanout">, store: EvidenceStore): CheckResult {
  const from = startOf(c.window.from);
  const to = startOf(c.window.to) + HOUR_MS;
  if (Number.isNaN(from) || Number.isNaN(to) || from >= to) return rejected("CLAIM_SCHEMA");
  if (!hourInWindow(c.window.from, store) || !hourInWindow(c.window.to, store)) return undecidable("OUTSIDE_WINDOW");
  const o = originOf(c.origin, store);
  if (!o.ok) return o.result;
  if (o.v.deployer_via === "iac") return rejected("MISMATCH", [cite(o.v, ["deployer_via"])]);
  const tree = lineageTree(o.v.tid, store);
  if (tree === undefined) return undecidable("REF_UNRESOLVED");
  const run = fanoutRun(descendants(tree), from, to);
  if (run !== undefined) {
    const byRef = new Map(run.flatMap((n) => pathCites(tree, n.id, store)).map((x) => [x.ref, x] as const));
    return confirmed([...byRef.values()]);
  }
  return undecidable(eventAbsenceVouched(store) ? "OUTSIDE_WINDOW" : "NOT_COVERED");
}
