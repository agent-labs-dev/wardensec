import type { Eid, Sev } from "../model/primitives.js";
import { isVerifiedTrue, type VerifiedFact } from "../rules/facts/types.js";
import type {
  CaseDecided,
  CasePhase,
  CaseStatement,
  ConfidenceBasis,
  ConfidenceLevel,
  SentenceRef,
} from "./casefile.js";
import { classify } from "./patterns.js";
import type { StatusResult, StatusSignal } from "./status.js";
import type { EvidenceStore } from "./store.js";

// Case severity and confidence are pure, total decisions based on code evidence. Model output sets neither.
// The severity table holds a single uncorroborated rule that names no starting point and reaches nothing sensitive below critical
// on a suspected case; confidence comes from a closed basis counted over the checkers' results.

export const SEV_ORDER: readonly Sev[] = Object.freeze(["info", "low", "medium", "high", "critical"] as const);
const rankOf = (s: Sev): number => SEV_ORDER.indexOf(s);

export interface SeverityFinding {
  readonly rule_id: string;
  readonly severity: Sev;
}

export interface SeverityInput {
  readonly status: StatusResult;
  readonly phase: CasePhase;
  readonly signals: readonly StatusSignal[];
  /** The blast radius reaches a jewel; false or unknown until proven allowed. */
  readonly reach: boolean | VerifiedFact<boolean>;
  readonly confidence?: ConfidenceLevel;
  /** The starting points the case names (lineage origins); 0 until the case is built. */
  readonly origins?: number;
  /** The severity the newest earlier verdict showed for this case, if one did. */
  readonly shown?: Sev;
  /** The case's findings at their code severity (`severity.assigned`). */
  readonly findings: readonly SeverityFinding[];
}

export interface SeverityResult {
  readonly severity: Sev;
  readonly because: SentenceRef;
}

const ref = (id: SentenceRef["id"], slots: SentenceRef["slots"] = {}): SentenceRef => ({ id, slots });
const reaches = (r: SeverityInput["reach"]): boolean => (typeof r === "boolean" ? r : isVerifiedTrue(r));

function row(i: SeverityInput, reach: boolean): SeverityResult {
  // A suspected case is judged as suspected; contained and closed as the status they were held or closed from.
  const active = i.status.status !== "suspected" && i.status.open_status === "active_attack";
  if (i.signals.some((s) => !s.iac)) return { severity: "critical", because: ref("severity.signal") };
  if (active && i.phase === "blind") return { severity: "critical", because: ref("severity.blind") };
  if (active && reach) return { severity: "critical", because: ref("severity.active_reach") };
  if (active) return { severity: "high", because: ref("severity.active") };
  if (reach) return { severity: "high", because: ref("severity.suspected_reach") };
  return { severity: "medium", because: ref("severity.suspected") };
}

/** The case's severity and its reason. */
export function caseSeverity(i: SeverityInput): SeverityResult {
  const reach = reaches(i.reach);
  const r = row(i, reach);
  const worst = [...i.findings].sort(
    (a, b) => rankOf(b.severity) - rankOf(a.severity) || (a.rule_id < b.rule_id ? -1 : a.rule_id > b.rule_id ? 1 : 0),
  )[0];
  if (worst === undefined || rankOf(worst.severity) <= rankOf(r.severity)) return r;
  // One rule alone, not yet corroborated, with no starting point and nothing sensitive in reach, holds a suspected case
  // below critical. A second rule, a confirmed fact, a starting point or a sensitive thing in reach lets the worst
  // finding grade it. A case an earlier verdict showed critical is never lowered by being decided again on less.
  const rules = new Set(i.findings.map((f) => f.rule_id));
  const alone =
    rules.size === 1 && i.confidence === "weak" && !reach && (i.origins ?? 0) === 0 && i.shown !== "critical";
  if (i.status.status === "suspected" && worst.severity === "critical" && alone) {
    return { severity: "high", because: ref("severity.uncorroborated") };
  }
  return { severity: worst.severity, because: ref("severity.finding", { rule: worst.rule_id }) };
}

// ---- confidence ----

export const CONFIDENCE_RANK: Readonly<Record<ConfidenceLevel, number>> = Object.freeze({
  weak: 0,
  partial: 1,
  strong: 2,
  proven: 3,
});

export const STRONG_MIN_STATEMENTS = 3;
export const STRONG_MIN_KINDS = 2;
export const STRONG_MIN_SOURCES = 2;
export const PARTIAL_MIN_STATEMENTS = 2;

export interface ConfidenceInput {
  readonly statements: readonly CaseStatement[];
  /** A confirmed seen_active on a lineage credential or session (activity `seen`). */
  readonly activity_seen: boolean;
  /**
   * The source each cited record came from (sourcesOf); without it an event is CloudTrail's and an evidence record
   * counts as one source, "evidence".
   */
  readonly sources?: Readonly<Record<string, string>>;
}

const defaultSource = (r: string): string | undefined =>
  r.startsWith("t/") ? "cloudtrail" : r.startsWith("e/") ? "evidence" : undefined;

/**
 * Where each record the statements cite came from: an event is CloudTrail's, an evidence record the API its collector
 * read.
 */
export function sourcesOf(statements: readonly CaseStatement[], store: EvidenceStore): Record<string, string> {
  const out: Record<string, string> = {};
  for (const s of statements) {
    for (const c of s.cites) {
      const r = c.ref as string;
      const src = r.startsWith("t/")
        ? store.events.has(c.ref as never)
          ? "cloudtrail"
          : undefined
        : store.evidence.get(r as Eid)?.source.api;
      if (src !== undefined) out[r] = src;
    }
  }
  return out;
}

/** The case's confidence. */
export function caseConfidence(i: ConfidenceInput): CaseDecided["confidence"] {
  const map = i.sources;
  const sourceOf = (r: string): string | undefined =>
    map === undefined ? defaultSource(r) : Object.hasOwn(map, r) ? map[r] : undefined;
  const confirmed = i.statements.filter((s) => s.status === "confirmed");
  const refs = new Set(confirmed.flatMap((s) => s.cites.map((c) => c.ref as string)));
  const sources = new Set([...refs].map(sourceOf).filter((s): s is string => s !== undefined));
  const basis: ConfidenceBasis = {
    statements_confirmed: confirmed.length,
    claim_kinds: new Set(confirmed.map((s) => s.claim.t)).size,
    evidence_records: refs.size,
    independent_sources: sources.size,
    undecidable: i.statements.filter((s) => s.status === "undecidable").length,
  };
  const level: ConfidenceLevel =
    i.activity_seen && classify(i.statements).pattern !== "unclassified"
      ? "proven"
      : basis.statements_confirmed >= STRONG_MIN_STATEMENTS &&
          basis.claim_kinds >= STRONG_MIN_KINDS &&
          basis.independent_sources >= STRONG_MIN_SOURCES
        ? "strong"
        : basis.statements_confirmed >= PARTIAL_MIN_STATEMENTS
          ? "partial"
          : "weak";
  return { level, basis };
}
