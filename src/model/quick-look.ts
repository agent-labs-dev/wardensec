import { z } from "zod";
import { IsoDateTime } from "./primitives.js";
import { RuleSummaryRule } from "./rule-summary.js";

/** What can keep a tick from `ok`: a closed list, so it can be logged and counted. */
export const TICK_REASONS = Object.freeze([
  "scope_unread",
  "lane_unread",
  "lane_incomplete",
  "custom_hits_incomplete",
  "event_identity_ambiguous",
  "refresh_incomplete",
  "rules_errored",
  "rules_failed",
  // a finding the invariants refused: the rule ran and its other findings stand.
  "findings_rejected",
  "stall_unread",
  "recon_unread",
  "records_unwritten",
  "tick_unavailable",
  // the stored inventory or the knowledge could not be read for the re-match.
  "vulns_unread",
  // the cycle's new matches could not be recorded for the next full run.
  "vulns_unrecorded",
] as const);
export type TickReason = (typeof TICK_REASONS)[number];

export const QuickLook = z.strictObject({
  schema_version: z.literal(1),
  mark: IsoDateTime,
  started: IsoDateTime,
  ended: IsoDateTime,
  late_seconds: z.number().int().nonnegative(),
  outcome: z.enum(["ok", "partial", "failed"]),
  reasons: z.array(z.enum(TICK_REASONS)).max(TICK_REASONS.length),
  rules: z.array(RuleSummaryRule).max(1024),
});
export type QuickLook = z.infer<typeof QuickLook>;
