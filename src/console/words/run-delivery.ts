import type { RunDeliveryChannel, RunDeliveryRecord } from "../../model/run-delivery.js";
import type { DetailFailure } from "../../state/optional-details.js";
import { failureCopy } from "./failure-copy.js";
import { isoSecondWords } from "./when.js";

const OUTCOME_WORDS: Readonly<Record<RunDeliveryChannel["outcome"], string>> = Object.freeze({
  sent: "sent",
  skipped: "skipped (sent nothing because the time for notices ran out)",
  refused: "refused",
  failed: failureCopy`failed`,
});

function messageOutcomes(c: RunDeliveryChannel): string {
  if (!c.counts) return OUTCOME_WORDS[c.outcome];
  const counts = c.counts;
  return (["sent", "refused", "failed", "skipped"] as const)
    .filter((outcome) => counts[outcome] > 0)
    .map((outcome) => `${counts[outcome]} ${outcome}${outcome === "skipped" ? ": the time for notices ran out" : ""}`)
    .join(", ");
}

export const RUN_DELIVERY_WORDS = Object.freeze({
  not_recorded: "Slack and webhook delivery not recorded for this run.",
  unreadable: (reason: string) =>
    `Slack and webhook delivery record could not be read. (${reason}) Delivery is unconfirmed. Check the message history in Alerts.`,
  none_due: "No Slack or signed webhook channels were due in this run's delivery round.",
  channel: (c: RunDeliveryChannel): string =>
    `${c.kind === "slack" ? "Slack" : "Webhook"} ${c.channel_id}: ${messageOutcomes(c)} at ${isoSecondWords(c.at)}.`,
});

export type DeliveryRead = RunDeliveryRecord | null | "unreadable" | { reason: DetailFailure };

// A channel is skipped only when the time for notices ran out, so nothing reached it: that is a problem too.
const channelMissed = (c: RunDeliveryChannel): boolean =>
  c.outcome !== "sent" || (c.counts !== undefined && c.counts.failed + c.counts.refused + c.counts.skipped > 0);

// An export with nothing to send did its job.
const exportMissed = (row: NonNullable<RunDeliveryRecord["exports"]>[number]): boolean =>
  row.refused + row.unconfirmed > 0 || (row.outcome !== "sent" && row.reason !== "empty" && row.reason !== "content");

/** A list's rows say only what did not arrive or is unknown: silence means that every delivery due arrived. */
export function failedDeliveryWords(delivery: DeliveryRead | undefined): string[] {
  if (delivery === undefined) return [];
  if (delivery === null || delivery === "unreadable" || "reason" in delivery) return deliveryReceiptWords(delivery);
  const channels = delivery.channels.filter(channelMissed);
  const exports = (delivery.exports ?? []).filter(exportMissed);
  return channels.length + exports.length === 0 ? [] : deliveryReceiptWords({ ...delivery, channels, exports });
}

/** Human-readable lines for a run's Slack and signed webhook delivery receipt. */
export function deliveryReceiptWords(delivery: DeliveryRead | undefined): string[] {
  if (delivery === undefined) return [];
  if (delivery === null) return [RUN_DELIVERY_WORDS.not_recorded];
  if (delivery === "unreadable") return [RUN_DELIVERY_WORDS.unreadable("read failed")];
  if ("reason" in delivery) return [RUN_DELIVERY_WORDS.unreadable(delivery.reason)];
  const lines = delivery.channels.map(RUN_DELIVERY_WORDS.channel);
  for (const row of delivery.exports ?? []) {
    const reason = {
      commit: "The run could not confirm a new committed findings record.",
      content: "This target does not include findings.",
      format: "This destination does not accept the selected format.",
      empty: "No findings met the severity threshold.",
      deadline: "The delivery window ended.",
      policy: "The signed export could no longer be confirmed.",
      delivery: "Check the destination and its permissions.",
    };
    const sink = { files: "Files", securityhub: "Security Hub", eventbridge: "EventBridge" }[row.sink];
    lines.push(
      `${sink} ${row.target_id} (${row.format}) delivered ${row.sent}, refused ${row.refused}, unconfirmed ${row.unconfirmed}, skipped ${row.skipped}.${row.reason ? ` ${reason[row.reason]}` : ""}`,
    );
  }
  return lines.length ? lines : [RUN_DELIVERY_WORDS.none_due];
}
