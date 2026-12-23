// One Region's GetTrailStatus, about its own delivery. An error string, or a last attempt whose success time is not
// its attempt time, is a fault recorded there; an old delivery time alone is not one.

const text = (v: unknown): string => (typeof v === "string" ? v.trim() : "");

/** A delivery or notification error the Region's status names. */
export function deliveryErrorRecorded(status: Readonly<Record<string, unknown>>): boolean {
  return text(status.LatestDeliveryError) !== "" || text(status.LatestNotificationError) !== "";
}

/** The Region's last delivery or notification attempt did not succeed. */
export function lastDeliveryAttemptFailed(status: Readonly<Record<string, unknown>>): boolean {
  const failed = (attempt: unknown, succeeded: unknown) => text(attempt) !== "" && text(succeeded) !== text(attempt);
  return (
    failed(status.LatestDeliveryAttemptTime, status.LatestDeliveryAttemptSucceeded) ||
    failed(status.LatestNotificationAttemptTime, status.LatestNotificationAttemptSucceeded)
  );
}

export function deliveryFault(status: Readonly<Record<string, unknown>>): boolean {
  return deliveryErrorRecorded(status) || lastDeliveryAttemptFailed(status);
}
