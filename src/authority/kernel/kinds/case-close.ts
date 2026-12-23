// The `case.close` and `case.downgrade` kinds. A case that reached active_attack leaves it only by containment or by
// one of these, signed by a keeper: there is no ageing out.
//
// Each is bound to the exact decision: the case id, the hash of the case record the keeper read, and the instant the
// keeper saw it through. The close covers only records up to that instant; a record after it is judged again
// (src/intel/status.ts), so a close signed on Monday never hides Tuesday's tamper. Both are quiet: they lower an
// alarm, so they need the quiet quorum and wait the quiet lock, and a revoke or the removal of their author as
// compromised takes their effect away.
//
// The reason is a closed token. A keeper's own words ride in the header's note, which every surface fences.
//
// The input is attacker-controlled. Nothing here throws. This file imports only sibling kernel files.

import { instantOf, isSha256, type JsonObject, ownFields } from "./read.js";

export const CASE_CLOSE_REASONS = Object.freeze(["resolved", "false_positive", "authorised", "duplicate"] as const);
export const CASE_DOWNGRADE_REASONS = Object.freeze(["false_positive", "authorised", "unconfirmed"] as const);
export type CaseCloseReason = (typeof CASE_CLOSE_REASONS)[number];
export type CaseDowngradeReason = (typeof CASE_DOWNGRADE_REASONS)[number];

export interface CaseDecision {
  readonly kind: "close" | "downgrade";
  /** The case id (its earliest seed's fingerprint, 64 hex). */
  readonly case_id: string;
  /** sha256 of the case record the keeper read when deciding. */
  readonly case_sha256: string;
  /** The instant the keeper saw the case through; never after the record's `created`. */
  readonly through: string;
  readonly through_ms: number;
  readonly reason: CaseCloseReason | CaseDowngradeReason;
}

/** An applied case decision, as the fold lists it: when it took effect, and its position. */
export interface AppliedCaseDecision extends CaseDecision {
  readonly effective_at_ms: number;
  readonly seq: number | null;
}

/** A `case.close` or `case.downgrade` body's own fields, or null. `createdMs` is the header's `created`. */
export function readCaseDecision(
  kind: "case.close" | "case.downgrade",
  body: JsonObject,
  createdMs: number,
): CaseDecision | null {
  if (!ownFields(body, ["case_id", "case_sha256", "through", "reason"])) return null;
  const { case_id, case_sha256, through, reason } = body;
  const at = instantOf(through);
  if (!isSha256(case_id) || !isSha256(case_sha256) || at === null || at > createdMs) return null;
  const reasons: readonly string[] = kind === "case.close" ? CASE_CLOSE_REASONS : CASE_DOWNGRADE_REASONS;
  if (typeof reason !== "string" || !reasons.includes(reason)) return null;
  return Object.freeze({
    kind: kind === "case.close" ? "close" : "downgrade",
    case_id,
    case_sha256,
    through: through as string,
    through_ms: at,
    reason: reason as CaseDecision["reason"],
  });
}
