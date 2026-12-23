import { z } from "zod";
import { KeyedHash, NonNegInt, type Sev } from "../model/index.js";

// Riskiest principals (.2), pure, versioned `score_v: 1`. Three lists, never one: the top 20 by score, the top 20 by
// rise over 7 days, and every principal with a first privileged use in 7 days whatever its score. A principal
// Warden cannot resolve now stays, marked not present, never dropped.

export const SCORE_V = 1;
export const LIST_SIZE = 20;
export const PART_CAP = 100;
export const OVER = 150;

const WEIGHT: Record<Sev, number> = { critical: 40, high: 15, medium: 5, low: 1, info: 0 };

export const PrincipalRow = z.strictObject({
  principal_h: KeyedHash,
  score: NonNegInt,
  parts: z.strictObject({
    findings: NonNegInt,
    paths: NonNegInt,
    first_privileged: NonNegInt,
    anomalies: NonNegInt,
  }),
  // Score now minus the score 7 days ago; null when there was none to compare.
  rise: z.number().int().nullable(),
  present: z.boolean(),
});
export type PrincipalRow = z.infer<typeof PrincipalRow>;

export const PrincipalFacts = z.strictObject({
  score_v: z.literal(SCORE_V),
  by_score: z.array(PrincipalRow).max(LIST_SIZE),
  by_rise: z.array(PrincipalRow).max(LIST_SIZE),
  first_privileged: z.array(PrincipalRow),
  over_150: NonNegInt,
  new_over_150: NonNegInt,
});
export type PrincipalFacts = z.infer<typeof PrincipalFacts>;

export interface PrincipalInput {
  principal_h: KeyedHash;
  // Severities of the open findings that cite it.
  open_findings: readonly Sev[];
  proven_paths: number;
  first_privileged_7d: number;
  anomalies_7d: number;
  score_7d_ago: number | null;
  present: boolean;
}

const cap = (n: number) => Math.min(PART_CAP, Math.max(0, Math.trunc(n)));

export function scorePrincipal(p: PrincipalInput): PrincipalRow {
  const parts = {
    findings: cap(p.open_findings.reduce((s, sev) => s + WEIGHT[sev], 0)),
    paths: cap(25 * p.proven_paths),
    first_privileged: cap(5 * p.first_privileged_7d),
    anomalies: cap(3 * p.anomalies_7d),
  };
  const score = parts.findings + parts.paths + parts.first_privileged + parts.anomalies;
  return {
    principal_h: p.principal_h,
    score,
    parts,
    rise: p.score_7d_ago === null ? null : score - p.score_7d_ago,
    present: p.present,
  };
}

const byHash = (a: PrincipalRow, b: PrincipalRow) =>
  a.principal_h < b.principal_h ? -1 : a.principal_h > b.principal_h ? 1 : 0;

export function principalFacts(
  inputs: readonly PrincipalInput[],
  prevOver150: ReadonlySet<string> = new Set(),
): PrincipalFacts {
  const rows: PrincipalRow[] = [];
  const firsts = new Set<string>();
  for (const p of inputs) {
    rows.push(scorePrincipal(p));
    if (p.first_privileged_7d > 0) firsts.add(p.principal_h);
  }
  rows.sort(byHash);
  const over = rows.filter((r) => r.score >= OVER);
  return {
    score_v: SCORE_V,
    by_score: [...rows]
      .filter((r) => r.score > 0)
      .sort((a, b) => b.score - a.score || byHash(a, b))
      .slice(0, LIST_SIZE),
    by_rise: rows
      .filter((r) => r.rise !== null && r.rise > 0)
      .sort((a, b) => (b.rise ?? 0) - (a.rise ?? 0) || byHash(a, b))
      .slice(0, LIST_SIZE),
    first_privileged: rows.filter((r) => firsts.has(r.principal_h)),
    over_150: over.length,
    new_over_150: over.filter((r) => !prevOver150.has(r.principal_h)).length,
  };
}
