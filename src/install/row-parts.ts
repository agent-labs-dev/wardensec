import type { EvidenceItem, Fix } from "./checks/types.js";

// A row part's verdict before it becomes a CheckResult.
export interface Finding {
  status: "problem" | "needs_you" | "waiting";
  summary: string;
  fix: Fix;
}

export interface Part {
  finding: Finding | null;
  evidence: EvidenceItem[];
}

// First problem, else first operator need, else first wait, in the parts' order.
export function firstFinding(parts: readonly Part[]): Finding | null {
  for (const status of ["problem", "needs_you", "waiting"] as const) {
    const found = parts.find((p) => p.finding?.status === status)?.finding;
    if (found !== undefined && found !== null) return found;
  }
  return null;
}

export function fixOf(text: string, link?: string, copy?: string): Fix {
  const fix: Fix = { text };
  if (link !== undefined) fix.link = link;
  if (copy !== undefined && copy !== "") fix.copy = copy;
  return fix;
}
