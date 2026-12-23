import { z } from "zod";
import { type AwsCaller, callAllListed } from "../install/aws-call.js";

const LogGroups = z.object({
  logGroups: z.array(z.object({ logGroupName: z.string(), arn: z.string() })),
  nextToken: z.string().optional(),
});

/** Verify the physical destination reported by the approved trail or EKS audit configuration. */
export async function verifiedMetricGroup(
  aws: AwsCaller,
  account: string,
  region: string,
  name: string,
): Promise<string> {
  const expected = `arn:aws:logs:${region}:${account}:log-group:${name}:*`;
  const refusal = `Setup could not verify log group ${name} with logs:DescribeLogGroups.`;
  let groups: z.infer<typeof LogGroups>;
  try {
    groups = await callAllListed(
      aws,
      "logs",
      "DescribeLogGroups",
      { logGroupNamePrefix: name },
      LogGroups,
      "logGroups",
    );
  } catch {
    throw new Error(refusal);
  }
  const exact = groups.logGroups.filter((group) => group.logGroupName === name);
  if (exact.length !== 1 || exact[0]?.arn !== expected) throw new Error(refusal);
  return expected;
}
