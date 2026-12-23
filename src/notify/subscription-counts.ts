export type SubscriptionState = "confirmed" | "pending" | "authenticated" | "gone";

/** Counts from one provider reading. Authenticated subscriptions are included in confirmed. */
export function subscriptionCounts(states: readonly SubscriptionState[]) {
  let confirmed = 0;
  let pending = 0;
  let authenticated = 0;
  for (const state of states) {
    if (state === "pending") pending++;
    if (state === "confirmed" || state === "authenticated") confirmed++;
    if (state === "authenticated") authenticated++;
  }
  return { confirmed, pending, authenticated };
}
