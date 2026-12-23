import { z } from "zod";

// A draft customer rule an agent may propose: HARDEN's `rule.draft`, "a rule that would have caught this lead".

export const RULE_DRAFT_OPS = [
  "eq",
  "ne",
  "in",
  "exists",
  "lt",
  "le",
  "gt",
  "ge",
  "cidr_in",
  "account_in",
  "is",
  "has_tag",
] as const;
export type RuleDraftOp = (typeof RULE_DRAFT_OPS)[number];

export const RULE_DRAFT_FIELD = /^[A-Za-z0-9_.]+(\[\])?(\.[A-Za-z0-9_]+(\[\])?)*$/;
export const RULE_DRAFT_KIND = /^[a-z0-9]+(\.[a-z0-9_]+)+$/;
export const RULE_DRAFT_CALL = /^[a-z0-9.-]{1,64}\.amazonaws\.com\|[A-Za-z0-9]{1,128}$/;
export const RULE_DRAFT_RELATION = /^[a-z][a-z0-9_]{0,63}$/;
export const RULE_DRAFT_LIMITS = Object.freeze({ conds: 16, calls: 16, field: 160, kind: 64 });

export const RuleDraftCondition = z.strictObject({
  field: z.string().max(RULE_DRAFT_LIMITS.field).regex(RULE_DRAFT_FIELD),
  op: z.enum(RULE_DRAFT_OPS),
});
export type RuleDraftCondition = z.infer<typeof RuleDraftCondition>;

const conds = z.array(RuleDraftCondition).min(1).max(RULE_DRAFT_LIMITS.conds);

export const RuleDraftStructure = z.strictObject({
  over: z.enum(["asset", "event"]),
  asset_kind: z.string().max(RULE_DRAFT_LIMITS.kind).regex(RULE_DRAFT_KIND).optional(),
  calls: z.array(z.string().regex(RULE_DRAFT_CALL)).min(1).max(RULE_DRAFT_LIMITS.calls).optional(),
  combine: z.enum(["all", "any"]),
  conds,
  join: z.strictObject({ via: z.string().regex(RULE_DRAFT_RELATION), mode: z.enum(["any", "none"]), conds }).optional(),
});
export type RuleDraftStructure = z.infer<typeof RuleDraftStructure>;
