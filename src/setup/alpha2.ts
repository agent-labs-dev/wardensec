import { z } from "zod";
import { AwsCallError } from "../install/aws-call.js";
import { readStack } from "../install/context.js";
import { STACK_NAMES } from "../install/contract.js";
import { stockKey } from "../release/stock.js";
import type { SetupAws } from "./aws.js";
import type { ReleaseLocation } from "./release.js";

// Decision of record: this release does not upgrade an alpha.2 install in place and does not remove one. Setup and
// upgrade stop early on it; this release installs fresh in an account that holds no alpha.2 install.

export const ALPHA2_RELEASE = "v0.1.0-alpha.2";
/** release.txt's SHA-256 of the published alpha.2. */
export const ALPHA2_RELEASE_SHA256 = "299ff4cd1a9d2753613d7fff98c264283954ee15137462a077eba22a1d6fbe53";

export const ALPHA2_NO_UPGRADE =
  "This account holds a Warden alpha.2 install. This release does not upgrade alpha.2 in place and does not remove it, and alpha.2's own `warden uninstall` cannot remove an install once its console has recorded genesis. Install this release in an account that holds no alpha.2 install. Nothing was changed.";

/**
 * The stop for a read that failed for any reason but absence (throttling, a permission gap, a wrong Region): setup
 * cannot tell whether the account holds an install it must not change, so it changes nothing.
 */
export function installUnread(e: unknown): string {
  const answered = e instanceof AwsCallError ? ` (${e.service} ${e.action} answered ${e.code})` : "";
  return `Setup could not read this account's Warden stacks${answered}, so it cannot tell whether an install it must not change is here. Check the Region, this session's permissions and AWS throttling, then run it again. Nothing was changed.`;
}

// Absent, or (without s3:ListBucket, as A03 reads it) not visible to this session: no alpha.2 stock either way.
const ABSENT = new Set(["NotFound", "NoSuchKey", "NoSuchBucket", "Forbidden", "AccessDenied"]);

/**
 * The sentence setup stops with when the account holds an alpha.2 install (the hub stack names alpha.2, or the release
 * bucket holds alpha.2's stock because its A03 ran) or when either read fails; null when both reads prove absence.
 */
export async function alpha2Stop(
  reads: Parameters<typeof readStack>[0],
  aws: Pick<SetupAws, "call">,
  at: ReleaseLocation | null,
): Promise<string | null> {
  try {
    const hub = await readStack(reads, STACK_NAMES.hub);
    if (
      hub !== null &&
      (hub.parameters.Release === ALPHA2_RELEASE || hub.parameters.ReleaseSha256 === ALPHA2_RELEASE_SHA256)
    )
      return ALPHA2_NO_UPGRADE;
  } catch (e) {
    return installUnread(e);
  }
  if (at === null) return null;
  try {
    await aws.call(
      "s3",
      "HeadObject",
      { Bucket: at.bucket, Key: stockKey(ALPHA2_RELEASE_SHA256), ExpectedBucketOwner: at.owner },
      z.unknown(),
      { region: at.region },
    );
    return ALPHA2_NO_UPGRADE;
  } catch (e) {
    if (e instanceof AwsCallError && (e.httpStatus === 404 || e.httpStatus === 403 || ABSENT.has(e.code))) return null;
    return installUnread(e);
  }
}
