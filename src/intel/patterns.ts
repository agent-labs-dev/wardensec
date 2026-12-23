import { type Claim, type ClaimStatus, type ClaimType, PATTERN_INELIGIBLE } from "./claims.js";

// Patterns: the shape of an incident, named from code statements only.

export const PATTERN_IDS = [
  "revoked_key_reuse",
  "credential_theft_chain",
  "privilege_escalation",
  "cover_tracks",
  "probe_then_access",
  "outside_first_use",
] as const;
export type PatternId = (typeof PATTERN_IDS)[number];

export interface PatternDef {
  readonly id: PatternId;
  // Every inner list is one requirement: one statement of any of these types.
  readonly requires: readonly (readonly ClaimType[])[];
}

// In precedence order: the most specific shape first.
export const PATTERNS: readonly PatternDef[] = Object.freeze([
  // A key used again after its own revocation.
  { id: "revoked_key_reuse", requires: [["revoked_then_used"]] },
  // A credential used from somewhere new or outside, and a credential minted from it.
  { id: "credential_theft_chain", requires: [["minted"], ["first_use", "from_outside"]] },
  // A principal's privilege raised by an identity or key write on it.
  { id: "privilege_escalation", requires: [["escalates"]] },
  // Logging or alerting switched off or weakened by the same lineage.
  { id: "cover_tracks", requires: [["followed_by_tamper"]] },
  // A refused call of a family, then a successful one.
  { id: "probe_then_access", requires: [["denied_then_allowed"]] },
  // A first use of something, from outside.
  { id: "outside_first_use", requires: [["first_use"], ["from_outside"]] },
]);

// A claim with how its check settled and who proposed it.
export interface Statement {
  readonly claim: Claim;
  readonly status: ClaimStatus;
  readonly proposed_by: "code" | "t4";
}

export interface Classification {
  readonly pattern: PatternId | "unclassified";
  // The indexes of the statements that met the pattern's requirements, one per requirement, in requirement order.
  readonly basis: readonly number[];
}

function counts(s: Statement): boolean {
  return s.status === "confirmed" && s.proposed_by === "code" && !PATTERN_INELIGIBLE.has(s.claim.t);
}

/** Names the pattern of one case's statements. Pure, total and deterministic. */
export function classify(statements: readonly Statement[]): Classification {
  const usable = statements.map((s, i) => ({ s, i })).filter(({ s }) => counts(s));
  for (const p of PATTERNS) {
    const basis: number[] = [];
    for (const any of p.requires) {
      const hit = usable.find(({ s, i }) => any.includes(s.claim.t) && !basis.includes(i));
      if (hit === undefined) break;
      basis.push(hit.i);
    }
    if (basis.length === p.requires.length) return { pattern: p.id, basis };
  }
  return { pattern: "unclassified", basis: [] };
}
