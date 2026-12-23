import { z } from "zod";
import type { AwsCaller } from "../install/aws-call.js";
import { APPLIER_STACK } from "../install/contract.js";
import { type Described, describeOneStack } from "./stack-reads.js";

export const APPLIER_QUOTA_UNREAD =
  "The Lambda concurrency quota could not be read. Refresh the administrator session and retry setup.";

const AccountSettings = z.object({
  AccountLimit: z.object({
    ConcurrentExecutions: z.number().int().nonnegative(),
    UnreservedConcurrentExecutions: z.number().int().nonnegative(),
  }),
});

export async function readLambdaQuota(aws: AwsCaller) {
  const answer = await aws.call("lambda", "GetAccountSettings", {}, AccountSettings).catch(() => null);
  return answer === null
    ? null
    : {
        concurrencyLimit: answer.AccountLimit.ConcurrentExecutions,
        unreserved: answer.AccountLimit.UnreservedConcurrentExecutions,
      };
}

/** AWS always keeps at least 100 concurrent executions unreserved; applier + fuse clock take 2 reservations when enabled. */
export const AWS_UNRESERVED_FLOOR = 100;
export const APPLIER_RESERVED_SLOTS = 2;

export function canReserveApplier(quota: Awaited<ReturnType<typeof readLambdaQuota>>, existingSlots = 0): boolean {
  if (quota === null) return false;
  const additional = Math.max(0, APPLIER_RESERVED_SLOTS - existingSlots);
  return (
    quota.concurrencyLimit >= AWS_UNRESERVED_FLOOR + APPLIER_RESERVED_SLOTS &&
    quota.unreserved >= AWS_UNRESERVED_FLOOR + additional
  );
}

export async function readApplierReservation(
  aws: AwsCaller,
  observed?: Described | null,
): Promise<"yes" | "no" | null> {
  const stack = observed === undefined ? await describeOneStack(aws, APPLIER_STACK, true).catch(() => null) : observed;
  const held = stack?.Parameters?.find(({ ParameterKey }) => ParameterKey === "ApplierReserveConcurrency");
  if (held?.ParameterValue === "yes" || held?.ParameterValue === "no") return held.ParameterValue;
  const version = stack?.Parameters?.find(({ ParameterKey }) => ParameterKey === "ApplierZipVersion");
  if (version?.ParameterValue) return null;
  const quota = await readLambdaQuota(aws);
  return quota === null ? null : canReserveApplier(quota) ? "yes" : "no";
}
