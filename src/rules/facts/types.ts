// Shared verified-fact primitives for severity grading across all rule families.
// Every fact belongs to one of four dimensions (environment, use, reach, ownership) and carries
// explicit provenance recording where the observation came from and when it was observed.
// A fact that cannot be proven from usable receipts, evidence, events, or policy is represented
// as `unknown` with a reason rather than silently defaulting to true or false.
// Predicates such as `isVerifiedTrue` and `isVerifiedFalse` return false on `unknown`, ensuring
// unverified context can never escalate severity or claim exposure by assumption.
import type { Eid, IsoDateTime, Sev } from "../../model/index.js";
import type { RuleCtx } from "../types.js";

export type FactDimension = "environment" | "use" | "reach" | "ownership";

export type FactOriginKind =
  | "evidence"
  | "event"
  | "receipt"
  | "aggregates"
  | "policy"
  | "allowlist"
  | "run"
  | "vulns"
  | "blast"
  | "self"
  | "derived"
  | "none";

export interface FactProvenance {
  readonly source: string;
  readonly kind: FactOriginKind;
  readonly observed_at: IsoDateTime | null;
  readonly refs?: readonly string[];
}

export interface VerifiedValue<T> {
  readonly status: "verified";
  readonly dimension: FactDimension;
  readonly fact: string;
  readonly value: T;
  readonly provenance: FactProvenance;
}

export interface UnknownFact {
  readonly status: "unknown";
  readonly dimension: FactDimension;
  readonly fact: string;
  readonly value: undefined;
  readonly reason: string;
  readonly provenance: FactProvenance;
}

export type VerifiedFact<T> = VerifiedValue<T> | UnknownFact;
export type AnyVerifiedFact = VerifiedFact<unknown>;

export interface FactRead {
  readonly dimension: FactDimension;
  readonly fact: string;
  readonly status: "verified" | "unknown";
  readonly source: string;
  readonly kind: FactOriginKind;
  readonly observed_at: IsoDateTime | null;
  readonly refs?: readonly string[];
}

export interface GradeTrace {
  readonly rule_id: string;
  readonly floor: Sev;
  readonly ceiling: Sev;
  readonly dimensions: readonly FactDimension[];
  readonly facts: readonly string[];
}

export interface FactRecorder {
  record(fact: AnyVerifiedFact): void;
  recordGrade(ruleId: string, floor: Sev, ceiling: Sev, basis: readonly AnyVerifiedFact[]): void;
  reads(): readonly FactRead[];
  grades(): readonly GradeTrace[];
}

export function verified<T>(
  dimension: FactDimension,
  fact: string,
  value: T,
  provenance: FactProvenance,
): VerifiedValue<T> {
  return { status: "verified", dimension, fact, value, provenance };
}

export function unknown(
  dimension: FactDimension,
  fact: string,
  reason: string,
  provenance: FactProvenance,
): UnknownFact {
  return { status: "unknown", dimension, fact, value: undefined, reason, provenance };
}

export function isVerified<T>(fact: VerifiedFact<T>): fact is VerifiedValue<T> {
  return fact.status === "verified";
}

export function isUnknown<T>(fact: VerifiedFact<T>): fact is UnknownFact {
  return fact.status === "unknown";
}

export function isVerifiedTrue(fact: VerifiedFact<boolean> | undefined): boolean {
  return fact !== undefined && fact.status === "verified" && fact.value === true;
}

export function isVerifiedFalse(fact: VerifiedFact<boolean> | undefined): boolean {
  return fact !== undefined && fact.status === "verified" && fact.value === false;
}

export function verifiedValue<T>(fact: VerifiedFact<T>): T | undefined;
export function verifiedValue<T, F>(fact: VerifiedFact<T>, fallback: F): T | F;
export function verifiedValue<T, F = undefined>(fact: VerifiedFact<T>, fallback?: F): T | F {
  return fact.status === "verified" ? fact.value : (fallback as F);
}

export function citationProvenance(
  ctx: Pick<RuleCtx, "snapshot" | "held" | "events" | "run" | "clock">,
  citations: readonly { readonly ref: string }[],
  fallbackSource: string,
  fallbackKind: FactOriginKind = "derived",
): FactProvenance {
  for (const c of citations) {
    if (c.ref.startsWith("e/")) {
      const rec = ctx.snapshot.byEid(c.ref as Eid) ?? ctx.held?.snapshot.byEid(c.ref as Eid);
      if (rec !== undefined) {
        return { source: rec.kind, kind: "evidence", observed_at: rec.observed_at, refs: [rec.eid] };
      }
    } else {
      const ev = ctx.events.find((e) => e.tid === c.ref);
      if (ev !== undefined) {
        return { source: "cloudtrail.event", kind: "event", observed_at: ev.time, refs: [ev.tid] };
      }
    }
  }
  return {
    source: fallbackSource,
    kind: fallbackKind,
    observed_at: fallbackKind === "derived" ? ctx.clock.now : (ctx.run.read_end ?? null),
  };
}

export function createFactRecorder(): FactRecorder {
  const seenReads = new Map<string, FactRead>();
  const recordedGrades: GradeTrace[] = [];
  return {
    record(fact) {
      const refs = fact.provenance.refs;
      const key = `${fact.dimension}|${fact.fact}|${fact.status}|${fact.provenance.source}|${fact.provenance.kind}|${fact.provenance.observed_at ?? ""}|${refs?.join(",") ?? ""}`;
      if (!seenReads.has(key)) {
        seenReads.set(key, {
          dimension: fact.dimension,
          fact: fact.fact,
          status: fact.status,
          source: fact.provenance.source,
          kind: fact.provenance.kind,
          observed_at: fact.provenance.observed_at,
          ...(refs === undefined ? {} : { refs }),
        });
      }
    },
    recordGrade(ruleId, floor, ceiling, basis) {
      const dims = [...new Set(basis.map((b) => b.dimension))].sort();
      const names = [...new Set(basis.map((b) => `${b.dimension}.${b.fact}`))].sort();
      recordedGrades.push({ rule_id: ruleId, floor, ceiling, dimensions: dims, facts: names });
    },
    reads() {
      return [...seenReads.values()];
    },
    grades() {
      return [...recordedGrades];
    },
  };
}
