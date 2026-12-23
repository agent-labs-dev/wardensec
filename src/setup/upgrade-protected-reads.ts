import type { StackReader } from "../install/context.js";
import { APPLIER_STACK } from "../install/contract.js";
import type { VerifiedRelease } from "../release/verify.js";
import { applierHostingDiffers, deploymentReleaseReady } from "./a02.js";
import { awsReadFailure } from "./aws-failure-words.js";
import type { SigningCustody } from "./signing-evidence.js";
import { describeOneStack } from "./stack-reads.js";

type Say = (lines: string[]) => void;

export async function ecsApplierMigrationNeeded(aws: StackReader, say: Say): Promise<boolean | null> {
  try {
    const stack = await describeOneStack(aws, APPLIER_STACK, true, true);
    if (stack === null) {
      say([`cloudformation:DescribeStacks found no ${APPLIER_STACK} stack.`]);
      return null;
    }
    return applierHostingDiffers(stack, "ecs");
  } catch (error) {
    say([awsReadFailure("cloudformation", "DescribeStacks", error)]);
    return null;
  }
}

export function reviewLine(planOnly: boolean): string {
  return planOnly
    ? "A deployment review is staged. Open Install › Version to check its signatures."
    : "The verified deployment plan is ready for approver signatures.";
}

export async function readReviewPresent(
  custody: SigningCustody | "plan" | null,
  release: VerifiedRelease,
  say: Say,
  list: () => Promise<{ readonly KeyCount: number }>,
  verify?: () => Promise<boolean | null>,
): Promise<boolean | null> {
  if (custody === null) return false;
  try {
    // A plan can list the review in the release store. Checking the protected artifacts still needs custody.
    if (custody !== "plan" && !(await deploymentReleaseReady(custody, release))) return false;
  } catch (error) {
    say([awsReadFailure("s3", "HeadObject", error)]);
    return null;
  }
  try {
    if (verify) return await verify();
    // A legacy plan can report a listing. A count alone cannot authorize reuse for signing.
    const listed = await list();
    return custody === "plan" && listed.KeyCount > 0;
  } catch (error) {
    say([awsReadFailure("s3", "ListObjectsV2", error)]);
    return null;
  }
}
