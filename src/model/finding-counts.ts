import type { Finding } from "./finding.js";
import type { Sev } from "./primitives.js";

export const OPEN_STATES: ReadonlySet<Finding["state"]> = new Set([
  "NEW",
  "CHANGED",
  "REOPENED",
  "PERSISTING",
  "OPEN",
  "BASELINE",
]);

/** A first observation and a new row are both first occurrences. Reopening has its own count. */
export function firstRaised(row: Pick<Finding, "state">): boolean {
  return row.state === "NEW" || row.state === "BASELINE";
}

/** The open population of one observation, using the same lifecycle states in the ledger and on the board. */
export function countOpenFindings<T extends Pick<Finding, "state">>(
  rows: readonly T[],
  severityOf: (row: T) => Sev,
): { open: number; by: Record<Sev, number> } {
  const by = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let open = 0;
  for (const row of rows) {
    if (!OPEN_STATES.has(row.state)) continue;
    open += 1;
    by[severityOf(row)] += 1;
  }
  return { open, by };
}
