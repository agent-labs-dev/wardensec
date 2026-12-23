import { expect, it, vi } from "vitest";
import { firstNoticeEndpoints, readNoticeSubscriptions } from "./notice-subscriptions.js";

const at = "2026-11-27T14:25:00Z";

it("records pending and confirmed email from the complete run-time read", async () => {
  const page = vi
    .fn()
    .mockResolvedValueOnce({
      NextToken: "next",
      Subscriptions: [
        { Protocol: "email", SubscriptionArn: "PendingConfirmation", Endpoint: "hidden@example.test" },
        { Protocol: "https", SubscriptionArn: "arn:aws:sns:other" },
        { Protocol: "email", SubscriptionArn: "Deleted" },
      ],
    })
    .mockResolvedValueOnce({ Subscriptions: [{ Protocol: "email-json", SubscriptionArn: "arn:aws:sns:confirmed" }] });
  await expect(readNoticeSubscriptions(page, () => at)).resolves.toEqual({ at, pending: 1, confirmed: 1 });
  expect(page).toHaveBeenNthCalledWith(2, "next", expect.any(AbortSignal));
});

it("leaves subscription status unread when the topic cannot be fully listed", async () => {
  const partial = vi.fn().mockResolvedValue({ NextToken: "more" });
  await expect(readNoticeSubscriptions(partial, () => at)).resolves.toBeUndefined();
  expect(partial).toHaveBeenCalledTimes(10);
  await expect(
    readNoticeSubscriptions(
      () => Promise.reject(new Error("AccessDenied")),
      () => at,
    ),
  ).resolves.toBeUndefined();
});

it("keeps owner mail ineligible when only an alternate address has confirmed", async () => {
  const topic = "arn:aws:sns:us-east-1:111122223333:wardensec-notice";
  const confirmed = `${topic}:11111111-1111-4111-8111-111111111111`;
  const owner = "owner@example.test";
  const from = (ownerArn: string) => () =>
    Promise.resolve({
      Subscriptions: [
        { TopicArn: topic, Endpoint: "alternate@example.test", Protocol: "email", SubscriptionArn: confirmed },
        { TopicArn: topic, Endpoint: owner, Protocol: "email", SubscriptionArn: ownerArn },
      ],
    });
  expect(await firstNoticeEndpoints(from("PendingConfirmation"), topic, owner)).toEqual([]);
  expect(await firstNoticeEndpoints(from(confirmed), topic, owner)).toEqual([owner]);
  expect(await firstNoticeEndpoints(from(confirmed), `${topic}-other`, owner)).toEqual([]);
});
