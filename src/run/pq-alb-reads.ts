import { setTimeout as delay } from "node:timers/promises";
import { AwsError } from "../awslite/http.js";
import { collectPages, isThrottled, type Page } from "../awslite/protocol.js";
import type { AlbPolicyClient } from "../awslite/svc/alb-policy.js";
import type { ServiceOptions } from "../awslite/svc/service.js";
import type { AlbListing, AlbReadClient } from "../collectors/aws/pq-alb.js";
import { scanReadPass } from "./scan-read.js";

/** A refused read: HTTP 403, or the 401 UnauthorizedException that AppSync documents for a caller without access. */
export function denied(error: unknown): boolean {
  return (
    error instanceof AwsError &&
    (error.kind === "denied" || (error.status === 401 && error.code === "UnauthorizedException"))
  );
}

/** Bind the collector's inventory reads to a client with credentials refreshed at each request boundary. */
export function albPolicyReadsFrom(client: AlbPolicyClient, ready: () => Promise<void>): AlbReadClient {
  return {
    describeLoadBalancers: () =>
      listing(ready, (token) => scanReadPass("aws_collector", () => client.describeLoadBalancers(token))),
    async describeLoadBalancerTagKeys(arn) {
      const reason = "Ownership could not be read";
      try {
        const keys = await read(ready, () =>
          scanReadPass("aws_collector", () => client.describeLoadBalancerTagKeys(arn)),
        );
        if (keys !== null) return { keys };
        return { outcome: { status: "unavailable", reason, unreadInputs: 1 } };
      } catch (error) {
        return { outcome: { status: denied(error) ? "access-denied" : "unavailable", reason, unreadInputs: 1 } };
      }
    },
    describeListenerConfigurations: (arn) =>
      listing(ready, (token) => scanReadPass("aws_collector", () => client.describeListenerConfigurations(arn, token))),
    describeSslPolicies: (name) =>
      listing(ready, (token) => scanReadPass("aws_collector", () => client.describeSslPolicies(name, token)), true),
    describeListenerCertificates: (arn) =>
      listing(ready, (token) => scanReadPass("aws_collector", () => client.describeListenerCertificates(arn, token))),
  };
}

// read() owns throttle retries so every attempt passes through ready() before it is signed.
export function inventoryReadOptions(options: ServiceOptions): ServiceOptions {
  return { ...options, retryReads: false };
}

export async function read<T>(ready: () => Promise<void>, operation: () => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    await ready();
    try {
      return await operation();
    } catch (error) {
      if (!isThrottled(error) || attempt === 2) throw error;
      await delay(100 * 2 ** attempt);
    }
  }
}

export async function listing<T>(
  ready: () => Promise<void>,
  fetch: (token: string | null) => Promise<Page<T>>,
  policyLookup = false,
): Promise<AlbListing<T>> {
  const items: T[] = [];
  let pagesRead = 0;
  try {
    await collectPages(
      async (token) => {
        const page = await read(ready, () => fetch(token));
        pagesRead++;
        items.push(...page.items);
        return page;
      },
      { maxPages: 100, maxItems: 40_000 },
    );
    return { items, complete: true, outcome: { status: "covered" } };
  } catch (error) {
    if (policyLookup && pagesRead === 0 && error instanceof AwsError && error.code === "SSLPolicyNotFound") {
      return { items, complete: false };
    }
    return {
      items,
      complete: false,
      outcome: {
        status: denied(error) ? "access-denied" : pagesRead > 0 ? "partial" : "unavailable",
        reason: pagesRead > 0 ? "Listing incomplete" : "Read failed",
        unreadInputs: 1,
      },
    };
  }
}
