import type { ListSubscriptionsByTopicCommandOutput } from "@aws-sdk/client-sns";

type Page = Pick<ListSubscriptionsByTopicCommandOutput, "Subscriptions" | "NextToken">;

/** Returns only a complete email count. Subscriber endpoints never enter the run record. */
export async function readNoticeSubscriptions(
  page: (next: string | undefined, signal: AbortSignal) => Promise<Page>,
  now: () => string,
): Promise<{ at: string; confirmed: number; pending: number } | undefined> {
  const signal = AbortSignal.timeout(5_000);
  let confirmed = 0;
  let pending = 0;
  let next: string | undefined;
  try {
    for (let i = 0; i < 10; i += 1) {
      const result = await page(next, signal);
      for (const subscription of result.Subscriptions ?? []) {
        if (subscription.Protocol !== "email" && subscription.Protocol !== "email-json") continue;
        if (subscription.SubscriptionArn?.startsWith("arn:")) confirmed += 1;
        if (subscription.SubscriptionArn === "PendingConfirmation") pending += 1;
      }
      next = result.NextToken;
      if (!next) return { at: now(), confirmed, pending };
    }
  } catch {
    return undefined;
  }
  return undefined;
}

/** Only use a complete read of the named topic for replay, and never persist a clear address in a receipt. */
export async function firstNoticeEndpoints(
  page: (next: string | undefined, signal: AbortSignal) => Promise<Page>,
  topic: string,
  owner?: string,
): Promise<readonly string[]> {
  const signal = AbortSignal.timeout(5_000);
  const confirmed = new Set<string>();
  const tokens = new Set<string>();
  let next: string | undefined;
  for (let i = 0; i < 10; i++) {
    const result = await page(next, signal);
    for (const row of result.Subscriptions ?? []) {
      if (row.Protocol !== "email" && row.Protocol !== "email-json") continue;
      if (row.TopicArn !== topic || !row.Endpoint) return [];
      const address = row.Endpoint.toLowerCase();
      if (owner !== undefined && address !== owner.toLowerCase()) continue;
      // A missing recipient can be an intended subscriber. Wait rather than broadcasting a one-time replay to a subset.
      if (row.SubscriptionArn === "PendingConfirmation") return [];
      if (
        row.SubscriptionArn?.startsWith(`${topic}:`) &&
        /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(row.SubscriptionArn.slice(topic.length + 1))
      )
        confirmed.add(address);
    }
    next = result.NextToken;
    if (!next) return [...confirmed];
    if (tokens.has(next)) return [];
    tokens.add(next);
  }
  return [];
}
