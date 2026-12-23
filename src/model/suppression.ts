import { z } from "zod";
import { RuleId } from "./finding.js";
import { addIssue, Email, FingerprintKeyId, IsoDateTime, Sev, Sha256Hex, SuppressionId } from "./primitives.js";

export const SUPPRESSION_MAX_DAYS = 90;
const DAY_MS = 24 * 3600 * 1000;
// Rules whose suppressions are shorter still (a decoy touch is silenced for at most a day).
export const SUPPRESSION_MAX_HOURS_BY_RULE: Readonly<Record<string, number>> = Object.freeze({ "V-045": 24 });

/** The longest a suppression of this rule may last, in milliseconds. */
export function suppressionMaxMs(ruleId: string): number {
  const hours = SUPPRESSION_MAX_HOURS_BY_RULE[ruleId];
  return hours === undefined ? SUPPRESSION_MAX_DAYS * DAY_MS : hours * 3600 * 1000;
}

// The first three are the original set; the last four are: a vulnerability is excepted because a control stands in its
// way, the code is not reachable, its source withdrew the advisory, or the package is the owner's own (bound to the
// component's hash by the kernel).
export const SUPPRESSION_REASONS = [
  "documented_exception",
  "false_positive",
  "accepted_risk",
  "compensating_control",
  "not_affected",
  "withdrawn_by_source",
  "private_package",
] as const;
export const SuppressionReason = z.enum(SUPPRESSION_REASONS);
export type SuppressionReason = z.infer<typeof SuppressionReason>;

// A suppression as the engine applies it (I8): bound by fingerprint AND the material ahash of the cited fields; expiry
// <= 90 d; never by pattern.
export const Suppression = z
  .strictObject({
    id: SuppressionId,
    rule_id: RuleId,
    fingerprint: Sha256Hex,
    ahash_at_suppression: Sha256Hex,
    reason: SuppressionReason,
    // Reviewer-facing; never rendered, never reaches a model.
    note: z.string().min(1).max(500),
    owner: z.string().regex(/^[A-Za-z0-9._@-]{1,64}$/, "expected an owner handle"),
    // A console decision's approvers: the distinct operators whose signatures the scanner verified,
    // the deciding operator first.
    approved_by: z.array(Email).min(1).max(4).optional(),
    created: IsoDateTime,
    expires: IsoDateTime,
    max_severity: Sev,
    // Set when a fingerprint-key rotation re-bound ahash_at_suppression under the new key.
    rebound_by: FingerprintKeyId.optional(),
  })
  .check((ctx) => {
    const s = ctx.value;
    const created = Date.parse(s.created);
    const expires = Date.parse(s.expires);
    if (expires <= created) addIssue(ctx, ["expires"], "expires must follow created");
    if (expires - created > SUPPRESSION_MAX_DAYS * DAY_MS) {
      addIssue(ctx, ["expires"], `expires at most ${SUPPRESSION_MAX_DAYS} days after created`);
    } else if (expires - created > suppressionMaxMs(s.rule_id)) {
      addIssue(
        ctx,
        ["expires"],
        `a ${s.rule_id} suppression expires at most ${SUPPRESSION_MAX_HOURS_BY_RULE[s.rule_id]} hours after created`,
      );
    }
    // A CRITICAL carries its approval: a kernel record (its quorum the kernel counted), or verified operators for an
    // older console decision.
    if (!approvalHeld(s, 1)) {
      addIssue(
        ctx,
        ["max_severity"],
        "a CRITICAL suppression needs a signed kernel record or a console decision's approvers",
      );
    }
    if (s.approved_by !== undefined && new Set(s.approved_by).size !== s.approved_by.length) {
      addIssue(ctx, ["approved_by"], "approved_by lists an operator twice: an operator counts once");
    }
    if (s.approved_by !== undefined && !s.id.startsWith("D-")) {
      addIssue(ctx, ["approved_by"], "approved_by belongs to an older console decision");
    }
  });
export type Suppression = z.infer<typeof Suppression>;

// Whether a suppression carries the approval its severity needs. Below CRITICAL, none.
export function approvalHeld(s: Pick<Suppression, "id" | "max_severity" | "approved_by">, quorum: number): boolean {
  if (s.max_severity !== "critical") return true;
  if (s.id.startsWith("K-")) return true;
  return s.id.startsWith("D-") && s.approved_by !== undefined && new Set(s.approved_by).size >= Math.max(1, quorum);
}

export const SuppressionsFile = z
  .strictObject({
    suppressions: z.array(Suppression).default([]),
  })
  .check((ctx) => {
    const seen = new Set<string>();
    ctx.value.suppressions.forEach((s, i) => {
      if (seen.has(s.id)) addIssue(ctx, ["suppressions", i, "id"], `duplicate suppression id ${s.id}`);
      seen.add(s.id);
    });
  });
export type SuppressionsFile = z.infer<typeof SuppressionsFile>;

export function suppressionActive(s: Suppression, now: Date): boolean {
  return Date.parse(s.expires) > now.getTime();
}
