import { collectPages } from "../awslite/protocol.js";
import type { SnsClient } from "../awslite/svc/sns.js";

import { STACK_NAMES } from "./contract.js";
import { ALERT_SLOTS } from "./subscription-slots.js";

/** Only a fully read, confirmed subscription whose ARN and TopicArn match this topic counts as an alert route. */
export async function confirmedPagerRoutes(
  list: (token: string | null) => ReturnType<SnsClient["listSubscriptionsByTopic"]>,
  topic: string,
) {
  const subscriptions = await collectPages(list, {
    maxPages: 20,
    maxItems: 2000,
  });
  return new Set(
    subscriptions.flatMap((sub) => {
      if (!["email", "email-json", "https", "sms"].includes(sub.protocol)) return [];
      if (sub.subscriptionArn === "PendingConfirmation" || sub.subscriptionArn === "Deleted") return [];
      if (
        !sub.endpoint ||
        sub.topicArn !== topic ||
        !sub.subscriptionArn.startsWith(`${topic}:`) ||
        !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(sub.subscriptionArn.slice(topic.length + 1))
      )
        throw new Error("malformed Pager subscription");
      const endpoint = sub.protocol === "email" ? sub.endpoint.toLowerCase() : sub.endpoint;
      return [`${sub.protocol}:${endpoint}`];
    }),
  );
}

// Compare at the resource slot: moving an address can delete the SNS subscription shared by two slots.
export async function pagerRemoval(
  before: Readonly<Record<string, string>>,
  after: Readonly<Record<string, string>>,
  readConfirmed: () => Promise<ReadonlySet<string>>,
  stackName: string = STACK_NAMES.hub,
): Promise<"last" | "unread" | null> {
  const endpoints = (params: Readonly<Record<string, string>>): (string | null)[] => {
    // First-install paging owns its initial subscription in Gate. Hub keeps its own slots on the same topic.
    if (stackName === STACK_NAMES.gate) return [params.PagerEmail ? `email:${params.PagerEmail}` : null];
    const slots = (params.AlertTopicSubscriptions ?? "").split(",");
    return [
      params.PagerEndpoint ? `${params.PagerProtocol}:${params.PagerEndpoint}` : null,
      ...Array.from({ length: ALERT_SLOTS }, (_, index) => {
        const address = slots[index];
        return address ? `email:${address}` : null;
      }),
    ];
  };
  const current = endpoints(before);
  const wanted = endpoints(after);
  const removed = new Set(
    current
      .filter((v, index): v is string => v !== null && v !== wanted[index])
      .map((v) => (v.startsWith("email:") ? v.toLowerCase() : v)),
  );
  if (removed.size === 0) return null;
  const confirmed = await readConfirmed().catch(() => null);
  if (confirmed === null) return "unread";
  if (![...removed].some((v) => confirmed.has(v))) return null;
  const survives = [...confirmed].some((v) => !removed.has(v));
  return survives ? null : "last";
}
