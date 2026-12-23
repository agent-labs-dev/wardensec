import type { DeliveryResult, Destination, Notification } from "./destination.js";

// The console destination. It sends nothing and reports `configured: true` always, because the digest is already
// durable in the state bucket and the console renders it from there.
export function consoleDestination(): Destination {
  return {
    id: "console",
    configured: true,
    deliver(_n: Notification): Promise<DeliveryResult> {
      return Promise.resolve({
        status: "skipped",
        id: "console",
        reason: "the run is already in the state bucket and on the board; the console reads it there",
      });
    },
  };
}
