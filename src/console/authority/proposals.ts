// Proposal rows carry no model text in their body or beside any quieting button.
//
// A proposal row is a pointer for a person, never a decision. It is a symbolic rule reference and numbers, rendered in
// fixed words, with one action: "Open the rule". No row carries a sentence from anywhere but this file, and no row
// renders a form, a suppress, a shadow, an allowlist or a pass action.
//
// Provenance:
//   - `analytics`: the shadow engine's measured precision under the bar (src/policy/shadow.ts `precisionProposals`).
//     Numbers and fixed words only.
//   - `model`: a suggestion from a model stage. A model row is admitted only from a planner suggestion the
//     intelligence checkers confirmed, in a run whose canary lane and decoys did not trip (`src/llm/trip.ts`).
//     Until lands no model row is admitted at all: `admitModelRow` refuses every input, and reads none of it.
//   - `model`, suppression: TRIAGE's SuppressionProposal (src/agent/jobs/triage.ts), built
//     only by code from an admitted matches_history with confirmed grounds, after the refuter argued against it. It is
//     an unsigned row: rule, exact subject, days to expiry and, when contested, the counter-facts by kind. Nothing is
//     quiet until a keeper signs it (signing goes through decide); this file renders no form and no sign action.

import { z } from "zod";
import { PlannerClaim, TURN_LIMITS } from "../../agent/turn.js";
import { ResHandle, Sha256Hex, UserHandle } from "../../model/primitives.js";
import type { PrecisionProposal } from "../../policy/shadow.js";
import { escHtml } from "../../render/escape.js";
import { findingsHref, NO_FILTERS } from "../pages/findings.js";

export const PROPOSAL_PROVENANCES = Object.freeze(["analytics", "model"] as const);
export type ProposalProvenance = (typeof PROPOSAL_PROVENANCES)[number];

/** The label every model row carries, word for word. */
export const MODEL_LABEL =
  "Suggested by a model that reads text outsiders can influence. Read the rule and the evidence yourself.";
/** The label every analytics row carries. */
export const ANALYTICS_LABEL = "Measured from your own marks. Read the rule and its findings yourself.";

const RULE = /^V-[0-9]{3}[a-z]?$/;

export interface ProposalRow {
  readonly provenance: ProposalProvenance;
  readonly rule_id: string;
  /** Analytics: the measured precision, 0 to 1. */
  readonly precision: number | null;
}

/** Analytics rows: one per rule under the bar whose id is a rule id and whose precision is a number in range. */
export function analyticsRows(proposals: readonly PrecisionProposal[]): ProposalRow[] {
  return proposals.flatMap((p) =>
    RULE.test(p.rule_id) && Number.isFinite(p.precision) && p.precision >= 0 && p.precision <= 1
      ? [{ provenance: "analytics" as const, rule_id: p.rule_id, precision: p.precision }]
      : [],
  );
}

/**
 * whether a model suggestion becomes a row. Until intelligence's trip state exists, never: the input is not read, so
 * nothing a model wrote can shape the answer.
 */
export function admitModelRow(_suggestion: unknown): ProposalRow | null {
  return null;
}

function precisionWords(p: number | null): string {
  if (p === null) return "";
  return `Precision ${Math.round(p * 100)} percent: most of what it raised was marked not a problem.`;
}

/** One row: the rule id, the numbers, the fixed label and "Open the rule". */
export function proposalHtml(row: ProposalRow): string {
  if (!RULE.test(row.rule_id)) return "";
  const href = findingsHref({ ...NO_FILTERS, rule: row.rule_id });
  const label = row.provenance === "model" ? MODEL_LABEL : ANALYTICS_LABEL;
  return `<li class="proposal ${row.provenance}"><p><span class="mono">${escHtml(row.rule_id)}</span>. ${escHtml(precisionWords(row.precision))}</p><p class="quiet">${escHtml(label)}</p><p><a href="${escHtml(href)}">Open the rule</a></p></li>`;
}

/** Every row, or nothing when there is none. */
export function proposalsHtml(rows: readonly ProposalRow[]): string {
  const items = rows.map(proposalHtml).filter((h) => h !== "");
  return items.length === 0 ? "" : `<h2>Proposals</h2><ul class="proposals">${items.join("")}</ul>`;
}

// ---- suppression proposals -------------------------------------------------------------------------------

/** What every suppression row says, word for word. */
export const SUPPRESSION_NOTE = "Nothing is quiet until an approver signs it.";
/** The tick box a contested row's signature needs, word for word (A1.6). */
export const COUNTER_ACK = "I read the counter-evidence";

// The counter kinds a contested row may name: a planner claim's type, or a query. Closed.
const COUNTER_KINDS: ReadonlySet<string> = new Set([...PlannerClaim.options.map((o) => o.shape.t.value), "query"]);
const CounterNote = z.strictObject({ kind: z.string().refine((k) => COUNTER_KINDS.has(k)) });

const SuppressionRow = z
  .strictObject({
    provenance: z.literal("model"),
    unit_key: z.string().regex(/^[a-z_]{1,32}:[A-Za-z0-9_.|:-]{1,200}$/),
    finding_set_sha256: Sha256Hex,
    rule_id: z.string().regex(RULE),
    subject: z.union([ResHandle, UserHandle]),
    expires_days: z.number().int().min(1).max(TURN_LIMITS.expires_days_max),
    because: z
      .array(z.string().regex(/^s[0-9]{1,6}$/))
      .min(1)
      .max(TURN_LIMITS.because_max),
    contested: z.boolean(),
    counter: z.array(CounterNote).max(4),
    requires_counter_ack: z.boolean(),
  })
  .refine((r) => r.contested === r.counter.length > 0 && r.requires_counter_ack === r.contested);
export type SuppressionRow = z.infer<typeof SuppressionRow>;

/**
 * for TRIAGE's suppression proposals: a row only in a run whose canary lane and decoys did not trip, and only in the
 * closed shape triage builds. Anything else is refused whole.
 */
export function admitSuppressionRow(proposal: unknown, run: { readonly tripped: boolean }): SuppressionRow | null {
  if (run.tripped) return null;
  const r = SuppressionRow.safeParse(proposal);
  return r.success ? r.data : null;
}

/** One suppression row: fixed words, the model label, Contested by kind, and "Open the rule". */
export function suppressionRowHtml(row: SuppressionRow): string {
  const href = findingsHref({ ...NO_FILTERS, rule: row.rule_id });
  const days = `${row.expires_days} ${row.expires_days === 1 ? "day" : "days"}`;
  const what = `Proposal: quiet <span class="mono">${escHtml(row.rule_id)}</span> on <span class="mono">${escHtml(row.subject)}</span> for ${days}. ${escHtml(SUPPRESSION_NOTE)}`;
  const kinds = [...new Set(row.counter.map((c) => c.kind))];
  const contested = row.contested
    ? `<p class="contested"><strong>Contested.</strong> Code confirmed ${row.counter.length} counter-${row.counter.length === 1 ? "fact" : "facts"}: ${kinds.map((k) => `<span class="mono">${escHtml(k)}</span>`).join(", ")}. Signing needs the tick box "${escHtml(COUNTER_ACK)}".</p>`
    : "";
  return `<li class="proposal model${row.contested ? " contested" : ""}"><p>${what}</p>${contested}<p class="quiet">${escHtml(MODEL_LABEL)}</p><p><a href="${escHtml(href)}">Open the rule</a></p></li>`;
}
