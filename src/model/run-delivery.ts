import { z } from "zod";
import { InstanceId, IsoDateTime, RunId } from "./primitives.js";

/** One named channel's outcome in a run's delivery round, persisted beside the post record. */
export const RunDeliveryChannel = z.strictObject({
  channel_id: z.string().regex(/^[A-Za-z0-9_-]{1,40}$/),
  kind: z.enum(["slack", "json"]),
  outcome: z.enum(["sent", "skipped", "refused", "failed"]),
  counts: z
    .strictObject({
      sent: z.int().nonnegative(),
      skipped: z.int().nonnegative(),
      refused: z.int().nonnegative(),
      failed: z.int().nonnegative(),
    })
    .optional(),
  at: IsoDateTime,
});
export type RunDeliveryChannel = z.infer<typeof RunDeliveryChannel>;

export const FindingExportReceipt = z.strictObject({
  target_id: z.string().regex(/^x-(?:0[1-9]|1[0-6])$/),
  sink: z.enum(["files", "securityhub", "eventbridge"]),
  format: z.enum(["ocsf", "asff", "csv", "jsonl"]),
  outcome: z.enum(["sent", "partial", "failed", "skipped"]),
  sent: z.int().nonnegative(),
  refused: z.int().nonnegative(),
  unconfirmed: z.int().nonnegative(),
  skipped: z.int().nonnegative(),
  reason: z.enum(["commit", "content", "format", "empty", "deadline", "policy", "delivery"]).optional(),
});
export type FindingExportReceipt = z.infer<typeof FindingExportReceipt>;

/** Additive per-run channel and finding export delivery receipt (`runs/<run_id>.delivery.json`). */
export const RunDeliveryRecord = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  instance_id: InstanceId,
  at: IsoDateTime,
  channels: z.array(RunDeliveryChannel).max(64),
  exports: z.array(FindingExportReceipt).max(64).optional(),
});
export type RunDeliveryRecord = z.infer<typeof RunDeliveryRecord>;

export interface DeliveryOutcomeInput {
  readonly outcome: string;
  readonly target_id?: string;
}

export class RunDeliveries {
  private readonly slack: DeliveryOutcomeInput[] = [];
  private readonly webhooks: DeliveryOutcomeInput[] = [];

  readonly record = (statement: DeliveryOutcomeInput & { channel_kind: string; message: string }): void => {
    if (statement.channel_kind !== "webhook") return;
    (statement.message === "run" ? this.webhooks : this.slack).push(statement);
  };

  channels(at: IsoDateTime): RunDeliveryChannel[] {
    return runDeliveryChannels(this.slack, this.webhooks, at);
  }
}

const OUTCOME_RANK: Readonly<Record<RunDeliveryChannel["outcome"], number>> = {
  sent: 0,
  skipped: 1,
  refused: 2,
  failed: 3,
};

function outcomeOf(s: DeliveryOutcomeInput): RunDeliveryChannel["outcome"] {
  if (s.outcome === "delivered") return "sent";
  if (s.outcome === "skipped") return "skipped";
  if (s.outcome === "failed") return "failed";
  return "refused";
}

/** Reduce a courier round's Slack and signed webhook statements to one receipt row per named channel. */
export function runDeliveryChannels(
  slack: readonly DeliveryOutcomeInput[],
  webhooks: readonly DeliveryOutcomeInput[],
  at: IsoDateTime,
): RunDeliveryChannel[] {
  const byKey = new Map<string, RunDeliveryChannel>();
  const add = (kind: RunDeliveryChannel["kind"], statements: readonly DeliveryOutcomeInput[]) => {
    for (const s of statements) {
      if (s.target_id === undefined) continue;
      const key = `${kind}:${s.target_id}`;
      const outcome = outcomeOf(s);
      const prev = byKey.get(key);
      if (prev === undefined) {
        byKey.set(key, { channel_id: s.target_id, kind, outcome, at });
      } else {
        const counts = prev.counts ?? { sent: 0, skipped: 0, refused: 0, failed: 0 };
        if (!prev.counts) counts[prev.outcome] += 1;
        counts[outcome] += 1;
        prev.counts = counts;
        if (OUTCOME_RANK[outcome] > OUTCOME_RANK[prev.outcome]) prev.outcome = outcome;
      }
    }
  };
  add("slack", slack);
  add("json", webhooks);
  return [...byKey.values()]
    .sort((a, b) =>
      a.kind !== b.kind
        ? a.kind < b.kind
          ? -1
          : 1
        : a.channel_id < b.channel_id
          ? -1
          : a.channel_id > b.channel_id
            ? 1
            : 0,
    )
    .slice(0, 64);
}
