import { z } from "zod";
import { CASE_INDEX_MAX } from "../model/case-index.js";
import { InstanceId, IsoDateTime, RunId, Sev, Sha256Hex } from "../model/primitives.js";

// Separate objects leave the released case index, run ledger and legacy sent ledger readable.
const Profile = z.enum(["full", "log"]);
const Draft = z.strictObject({ subject: z.string().min(1).max(99), lines: z.array(z.string().max(80)).max(32) });
const Candidate = z.strictObject({
  case_id: Sha256Hex,
  case_sha256: Sha256Hex,
  kind: z.enum(["blinded", "under_attack"]),
  since: IsoDateTime,
  severity: Sev,
  continues: z.literal(true).optional(),
  draft: Draft,
});
const Closed = z.strictObject({ case_id: Sha256Hex, at: IsoDateTime });
export const CaseNoticeIntent = z.strictObject({
  v: z.literal(1),
  instance_id: InstanceId,
  profile: Profile,
  run_id: RunId,
  report_hash: Sha256Hex,
  index_sha256: Sha256Hex,
  detected_at: IsoDateTime,
  candidates: z.array(Candidate).max(CASE_INDEX_MAX),
  closed: z.array(Closed).max(CASE_INDEX_MAX),
});
export type CaseNoticeIntent = z.infer<typeof CaseNoticeIntent>;

export const OUTBOX_MAX = 5000;
// A cursor is the last id of one millisecond: every run up to it was listed after it had settled. It names no run, so no
// run has to stay on record for it. An earlier release kept its place in an unfinished listing here, as the id of a run
// that others may still come before: that one is not a cursor, and the listing starts over.
export const CURSOR_END = "Z".repeat(16);
export const CASE_OUTBOX_MAX_BYTES = 4 * 1024 * 1024;
export const CASE_NOTICE_ACK_GRACE_MS = 5 * 60_000;
// A reference is printed in grouped hex so it does not resemble a credential or account number.
export function caseNoticeReference(id: string): string {
  return `n-${id.slice(0, 32).match(/.{8}/g)?.join("-") ?? ""}`;
}
// A notice is tried again after a send error or an unanswered try, with these waits between tries, until the provider
// accepts it or CASE_NOTICE_TRY_MAX tries have failed. A try that may have reached the provider is retried too: a
// repeated alert carries the same Notice ID, a lost one is a page nobody reads.
export const CASE_NOTICE_RETRY_WAITS_MS: readonly number[] = [1, 2, 5, 10, 20, 40, 60].map((m) => m * 60_000);
export const CASE_NOTICE_TRY_MAX = CASE_NOTICE_RETRY_WAITS_MS.length + 1;
const State = z.enum(["pending", "attempting", "provider_accepted", "failed", "withheld"]);
const Try = z.strictObject({ at: IsoDateTime, outcome: z.enum(["provider_accepted", "send_failed", "no_reply"]) });
const Entry = Candidate.omit({ draft: true }).extend({
  id: Sha256Hex,
  source_profile: Profile,
  source_run_id: RunId,
  detected_at: IsoDateTime,
  committed_at: IsoDateTime,
  state: State,
  attempt_at: IsoDateTime.optional(),
  acknowledged_at: IsoDateTime.optional(),
  notice_id: Sha256Hex.optional(),
  episode: Sha256Hex.optional(),
  boundary: IsoDateTime.optional(),
  target: z.strictObject({ channel_id: z.string().min(1).max(40), fp: Sha256Hex }).optional(),
  proof_unread: z.literal(true).optional(),
  bridge_held: z.literal(true).optional(),
  withheld_reason: z.enum(["legacy", "delivery_gate", "target", "ownership"]).optional(),
  // Every try made, oldest first, and when a pending notice that failed before may be tried next.
  tries: z.array(Try).max(CASE_NOTICE_TRY_MAX).optional(),
  retry_after: IsoDateTime.optional(),
});
const Checked = z.strictObject({
  profile: Profile,
  run_id: RunId,
  checked_at: IsoDateTime,
  processed: z.boolean(),
  inspected: z.literal(true).optional(),
  started_only: z.literal(true).optional(),
  affected: z.array(Sha256Hex).max(CASE_INDEX_MAX).optional(),
  applied: z.array(Sha256Hex).max(CASE_INDEX_MAX).optional(),
});
export const CaseNoticeOutbox = z
  .strictObject({
    v: z.literal(1),
    rows: z.array(Entry).max(OUTBOX_MAX),
    checked: z.array(Checked).max(OUTBOX_MAX),
    closed: z.array(Closed).max(OUTBOX_MAX),
    discovery: z.enum(["complete", "partial"]),
    // Optional fields keep the first outbox version readable.
    ownership: z.enum(["held", "exclusive"]).optional(),
    catalogued: z.boolean().optional(),
    blind_ended: z.array(Closed).max(OUTBOX_MAX).optional(),
    cursors: z.strictObject({ full: RunId.optional(), log: RunId.optional() }),
  })
  .check((ctx) => {
    const value = ctx.value;
    if (
      new Set(value.rows.map((r) => r.id)).size !== value.rows.length ||
      new Set(value.checked.map((r) => `${r.profile}/${r.run_id}`)).size !== value.checked.length ||
      new Set(value.closed.map((r) => r.case_id)).size !== value.closed.length ||
      new Set(value.blind_ended?.map((r) => r.case_id)).size !== (value.blind_ended?.length ?? 0)
    )
      ctx.issues.push({ code: "custom", input: value, message: "Duplicate case notice outbox identities" });
    if (
      value.rows.some(
        (r) =>
          (r.state === "provider_accepted") !== (r.acknowledged_at !== undefined) ||
          (r.state !== "pending" && r.state !== "withheld") !== (r.attempt_at !== undefined) ||
          (r.retry_after !== undefined && r.state !== "pending") ||
          (r.state === "failed" && (r.tries?.length ?? 0) < CASE_NOTICE_TRY_MAX),
      )
    )
      ctx.issues.push({ code: "custom", input: value, message: "Inconsistent case notice tries" });
  });
export type CaseNoticeOutbox = z.infer<typeof CaseNoticeOutbox>;
export type OutboxEntry = z.infer<typeof Entry>;

/**
 * When the provider took the fixed alert that stands in for held-back details. Undefined when the row records no such
 * answer: nothing was sent, or an earlier release sent it and kept no record.
 */
export function fixedAlertAcceptedAt(r: Pick<OutboxEntry, "state" | "withheld_reason" | "tries">): string | undefined {
  const last = r.state === "withheld" && r.withheld_reason === "delivery_gate" ? r.tries?.at(-1) : undefined;
  return last?.outcome === "provider_accepted" ? last.at : undefined;
}
