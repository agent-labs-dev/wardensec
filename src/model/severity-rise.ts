import type { Finding, FindingChange } from "./finding.js";
import { sevRank, sha256Hex } from "./primitives.js";

// The path a severity rise is told under.
export const SEVERITY_PATH = "severity.assigned";

// The most cited changes one finding carries.
export const MAX_CITED_CHANGES = 50;

type Graded = Pick<Finding, "severity">;

/** The change a finding's severity rise is told as, or undefined when it is not above the severity the board held. */
export function severityRise(f: Graded, before: Graded | undefined): FindingChange | undefined {
  if (before === undefined) return undefined;
  const from = before.severity.assigned;
  const to = f.severity.assigned;
  if (sevRank(to) <= sevRank(from)) return undefined;
  return { path: SEVERITY_PATH, from_hash: sha256Hex(from), to_hash: sha256Hex(to), from, to };
}

/** A finding's changes as it carries them: at most MAX_CITED_CHANGES, the rest counted. */
export function cappedChanges(
  change: readonly FindingChange[],
  elided = 0,
): { change: FindingChange[]; change_elided?: number } {
  const over = elided + Math.max(0, change.length - MAX_CITED_CHANGES);
  return { change: change.slice(0, MAX_CITED_CHANGES), ...(over > 0 ? { change_elided: over } : {}) };
}
