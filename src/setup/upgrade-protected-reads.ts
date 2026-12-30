import type { StackReader } from "../install/context.js";
import { APPLIER_STACK } from "../install/contract.js";
import type { VerifiedRelease } from "../release/verify.js";
import { applierHostingDiffers, deploymentReleaseReady } from "./a02.js";
import { awsReadFailure } from "./aws-failure-words.js";
import { settledTransitionStack } from "./gate-transition.js";
import type { SigningCustody } from "./signing-evidence.js";
import { type Described, describeOneStack } from "./stack-reads.js";

type Say = (lines: string[]) => void;

/** The releases that this install adopted, and a verified read of one of them. Null: it could not be verified. */
export interface AdoptedReleases {
  readonly hashes: readonly string[];
  read(sha256: string): Promise<Pick<VerifiedRelease, "text" | "manifest"> | null>;
}

const applierZip = (release: Pick<VerifiedRelease, "manifest">) =>
  release.manifest.files[`${APPLIER_STACK}.zip`]?.sha256;

/**
 * The deployed applier may not carry out a plan of this release. Only the administrator's base update renews it. The
 * applier of a later adopted release carries out the plan of an earlier one, so a move to an earlier release does not
 * ask for an earlier applier. An applier of no known release counts as behind.
 */
export async function applierBehind(
  stack: Described,
  release: VerifiedRelease,
  adopted: AdoptedReleases,
): Promise<boolean> {
  const live = stack.Parameters?.find(({ ParameterKey }) => ParameterKey === "ApplierZipSha256")?.ParameterValue;
  if (live === applierZip(release)) return false;
  if (!live) return true;
  for (const sha of new Set([...adopted.hashes].reverse())) {
    if (sha === release.release_sha256) continue;
    const other = await adopted.read(sha).catch(() => null);
    if (other !== null && other.text.seq > release.text.seq && applierZip(other) === live) return false;
  }
  return true;
}

/** CloudFormation has not finished with the applier's stack, so its values do not say what it runs. */
export interface UnsettledApplier {
  readonly unsettled: Described;
}

async function readApplier(
  aws: StackReader,
  say: Say,
  judge: (stack: Described) => boolean | Promise<boolean>,
): Promise<boolean | UnsettledApplier | null> {
  try {
    const stack = await describeOneStack(aws, APPLIER_STACK, true, true);
    if (stack === null) {
      say([`cloudformation:DescribeStacks found no ${APPLIER_STACK} stack.`]);
      return null;
    }
    // Only a settled stack's own values say what it runs. After a finished rollback they are the values from before.
    return settledTransitionStack(stack.StackStatus ?? "") ? await judge(stack) : { unsettled: stack };
  } catch (error) {
    say([awsReadFailure("cloudformation", "DescribeStacks", error)]);
    return null;
  }
}

export const ecsApplierMigrationNeeded = (
  aws: StackReader,
  say: Say,
  observe?: (stack: Described) => void,
): Promise<boolean | UnsettledApplier | null> =>
  readApplier(aws, say, (stack) => {
    observe?.(stack);
    return applierHostingDiffers(stack, "ecs");
  });

/** Whether the deployed applier is behind this release. Null: it could not be read, and `say` told why. */
export const applierBehindNow = (
  aws: StackReader,
  release: VerifiedRelease,
  adopted: AdoptedReleases,
  say: Say,
): Promise<boolean | UnsettledApplier | null> =>
  readApplier(aws, say, (stack) => applierBehind(stack, release, adopted));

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
