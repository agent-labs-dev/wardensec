// The run rule summary's decoder exactly as release v0.1.0-alpha.4 shipped it (src/model/rule-summary.ts at that tag), with
// its two imported patterns inlined as that release defined them. Frozen: a summary this tree writes must still decode
// here, so a rollback to that release reads every summary written since (rule-summary-compat.test.ts).
import { z } from "zod";

const RuleVersion = z.string().regex(/^[0-9]+\.[0-9]+(\.[0-9]+)?$/, "expected major.minor[.patch]");
const RunId = z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/, "expected a ULID");

// The per-run rule summary: what each rule, and each of its checks, did on one run, for the Rules page's "Last result"
// and "History".

export const RULE_SUMMARY_SCHEMA_VERSION = 1 as const;

// Where a rule comes from (4.1: Warden, a Warden pack, lane, yours).
export const RULE_SOURCES = ["warden", "pack", "lane", "yours"] as const;
export const RuleSource = z.enum(RULE_SOURCES);
export type RuleSource = z.infer<typeof RuleSource>;

// ran: evaluated, and every place its needs name was read.
export const CHECK_OUTCOMES = ["ran", "skipped", "unobserved"] as const;
export const CheckOutcome = z.enum(CHECK_OUTCOMES);
export type CheckOutcome = z.infer<typeof CheckOutcome>;

const Count = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const SummaryRuleId = z.string().regex(/^(?:V-[0-9]{3}[a-z]?|LR-[0-9]{2}[a-z]?)$/);
// A check id as code declares it, or the rule's own id for a rule judged whole.
const SummaryCheckId = z.union([z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,63}$/), SummaryRuleId]);

export const RuleSummaryCheck = z.strictObject({
  id: SummaryCheckId,
  outcome: CheckOutcome,
  unobserved_scopes: Count,
  missing_inputs: z.array(z.string().min(1).max(120)).max(16).optional(),
  findings_new: Count,
  // Null where no board holds the rule's findings (a lane rule's hits seed cases, they are not board rows).
  findings_open: Count.nullable(),
});
export type RuleSummaryCheck = z.infer<typeof RuleSummaryCheck>;

export const RuleSummaryRule = z.strictObject({
  rule: SummaryRuleId,
  // Null for a lane rule: lane rules are versioned by the release (its image), not one by one.
  version: RuleVersion.nullable(),
  source: RuleSource,
  // Whole milliseconds the rule took to evaluate, all its checks together; null when nothing timed it.
  ms: Count.nullable(),
  checks: z.array(RuleSummaryCheck).min(1).max(256),
});
export type RuleSummaryRule = z.infer<typeof RuleSummaryRule>;

export const RuleSummary = z.strictObject({
  schema_version: z.literal(RULE_SUMMARY_SCHEMA_VERSION),
  run_id: RunId,
  rules: z.array(RuleSummaryRule).max(1024),
});
export type RuleSummary = z.infer<typeof RuleSummary>;

export const LaneRuleSummary = z.strictObject({
  schema_version: z.literal(RULE_SUMMARY_SCHEMA_VERSION),
  cycle_id: z.string().regex(/^\d{8}T\d{6}Z-[0-9a-f]{8}$/),
  rules: z.array(RuleSummaryRule).max(64),
});
export type LaneRuleSummary = z.infer<typeof LaneRuleSummary>;
