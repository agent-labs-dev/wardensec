import { z } from "zod";
import { type AwsCaller, callAllListed } from "../install/aws-call.js";

const LogPolicies = z.object({
  resourcePolicies: z.array(
    z.object({ policyName: z.string().min(1), policyScope: z.enum(["ACCOUNT", "RESOURCE"]).optional() }),
  ),
  nextToken: z.string().optional(),
});

const POLICY = "wardensec-log-delivery";
const ACCOUNT_POLICY_LIMIT = 10;

export interface LogPolicyQuota {
  readonly problem: string | null;
  readonly afterInstall?: number;
}

export async function readLogPolicyQuota(aws: AwsCaller, region: string, owned: boolean): Promise<LogPolicyQuota> {
  try {
    const inventory = await callAllListed(
      aws,
      "logs",
      "DescribeResourcePolicies",
      { policyScope: "ACCOUNT" },
      LogPolicies,
      "resourcePolicies",
      { region },
    );
    const names = new Set(
      inventory.resourcePolicies.filter((p) => p.policyScope !== "RESOURCE").map((p) => p.policyName),
    );
    if (names.has(POLICY))
      return owned
        ? { problem: null, afterInstall: names.size }
        : { problem: `The log policy ${POLICY} in ${region} belongs to another stack or administrator.` };
    if (owned)
      return { problem: `The administrator stack records ${POLICY}, but its log policy is missing in ${region}.` };
    return names.size >= ACCOUNT_POLICY_LIMIT
      ? {
          problem: `The ${ACCOUNT_POLICY_LIMIT} account log policy slots in ${region} are occupied, so Warden cannot create ${POLICY}.`,
        }
      : { problem: null, afterInstall: names.size + 1 };
  } catch {
    return { problem: `Setup could not count the log policies in ${region} with logs:DescribeResourcePolicies.` };
  }
}

export async function logPolicyRefusal(aws: AwsCaller, region: string, owned: boolean): Promise<string | null> {
  return (await readLogPolicyQuota(aws, region, owned)).problem;
}

export function logPolicyQuotaLine(afterInstall: number, compact: boolean): string {
  return `CloudWatch Logs resource policies: ${afterInstall} of ${ACCOUNT_POLICY_LIMIT} used after setup${compact ? "" : `, including ${POLICY}`}.`;
}
