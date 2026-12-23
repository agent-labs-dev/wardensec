// Single grading entry point shared by all High and Critical rules.
// Rules declare a base grade, ceiling, band, optional escalation/lowering steps, and exposure
// flags backed by VerifiedFact values. Every step only applies when its condition is strictly
// `verified` with value `true`; `unknown` facts are recorded for traceability and never move a
// grade or assert internet/external_principal exposure.
import { type Exposure, type Sev, Sev as SevSchema, sevRank } from "../../model/index.js";
import { type AnyVerifiedFact, type FactRecorder, isVerifiedTrue, type VerifiedFact } from "./types.js";

const SEV_BY_RANK: readonly Sev[] = SevSchema.options;

export function clampSev(rank: number, floor: Sev, ceiling: Sev): Sev {
  const lo = sevRank(floor);
  const hi = sevRank(ceiling);
  const clamped = Math.min(Math.max(rank, lo), hi);
  return SEV_BY_RANK[clamped] ?? floor;
}

export function raiseOneStep(sev: Sev, ceiling: Sev = "critical"): Sev {
  return clampSev(sevRank(sev) + 1, sev, ceiling);
}

export function lowerOneStep(sev: Sev, floor: Sev = "info"): Sev {
  return clampSev(sevRank(sev) - 1, floor, sev);
}

export interface GradeStep {
  readonly when: VerifiedFact<boolean>;
  readonly to?: Sev;
  readonly step?: number;
}

export interface GradeSpec {
  readonly ruleId: string;
  readonly base: Sev;
  readonly ceiling: Sev;
  readonly band?: readonly [Sev, Sev];
  readonly escalate?: readonly GradeStep[];
  readonly lower?: readonly GradeStep[];
  readonly internet?: VerifiedFact<boolean>;
  readonly externalPrincipal?: VerifiedFact<boolean>;
  readonly basis?: readonly AnyVerifiedFact[];
}

export interface GradeDecision {
  readonly floor: Sev;
  readonly ceiling: Sev;
  readonly exposure: Exposure;
  readonly basis: readonly AnyVerifiedFact[];
}

export function gradeFromFacts(recorder: FactRecorder, spec: GradeSpec): GradeDecision {
  const allBasis: AnyVerifiedFact[] = [];
  const push = (fact: AnyVerifiedFact | undefined): void => {
    if (fact === undefined) return;
    recorder.record(fact);
    allBasis.push(fact);
  };
  for (const item of spec.basis ?? []) push(item);
  let rank = sevRank(spec.base);
  for (const item of spec.escalate ?? []) {
    push(item.when);
    if (!isVerifiedTrue(item.when)) continue;
    rank = item.to !== undefined ? Math.max(rank, sevRank(item.to)) : rank + (item.step ?? 1);
  }
  for (const item of spec.lower ?? []) {
    push(item.when);
    if (!isVerifiedTrue(item.when)) continue;
    rank = item.to !== undefined ? Math.min(rank, sevRank(item.to)) : rank - (item.step ?? 1);
  }
  push(spec.internet);
  push(spec.externalPrincipal);

  const bandFloor = spec.band?.[0] ?? "info";
  const bandCeiling = spec.band?.[1] ?? "critical";
  const ceiling = clampSev(sevRank(spec.ceiling), bandFloor, bandCeiling);
  const floor = clampSev(rank, bandFloor, ceiling);
  const exposure: Exposure = {
    internet: isVerifiedTrue(spec.internet),
    external_principal: isVerifiedTrue(spec.externalPrincipal),
  };
  recorder.recordGrade(spec.ruleId, floor, ceiling, allBasis);
  return { floor, ceiling, exposure, basis: allBasis };
}
