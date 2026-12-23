import { isSha256 } from "../authority/kernel/kinds/read.js";
import { collectPages } from "../awslite/protocol.js";
import type { S3Client } from "../awslite/s3.js";
import { type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import type { ApplierPorts } from "./apply.js";
import { outcomeAttemptKey, outcomeKey } from "./outcome.js";
import { claimBytes, claimDisposition, refusalKey, submissionKey } from "./submission.js";
import { WRITER_TAKEOVER_MS } from "./writer-lock.js";

interface ClaimPorts {
  readonly fresh?: (hash: string) => void;
  readonly recovery?: {
    read(key: string): Promise<Buffer | null>;
    legacyBlocks(intent: DeploymentIntent, hash: string, approval: string): Promise<boolean>;
  };
  readonly s3: Pick<S3Client, "putObjectIfAbsent">;
  readonly journalBucket: string;
  readonly approvalFor: (intent: DeploymentIntent) => string | undefined;
  readonly startingStateSha256: (intent: DeploymentIntent) => Promise<string | null>;
}

export async function legacyClaimEntry(
  s3: Pick<S3Client, "listObjects">,
  bucket: string,
  key: string,
  beforeRead?: () => void,
) {
  const entries = await collectPages(
    async (token) => {
      beforeRead?.();
      const page = await s3.listObjects(bucket, { prefix: key, maxKeys: 1, continuationToken: token ?? undefined });
      if (page.truncated && !page.nextContinuationToken) throw new Error("incomplete legacy claim listing");
      return { items: page.entries, next: page.truncated ? page.nextContinuationToken : null };
    },
    { maxPages: 4, maxItems: 4 },
  );
  return entries.find((item) => item.key === key);
}

export function legacyStackClaimMayBelong(when: number, signed: number) {
  if (!Number.isSafeInteger(when) || !Number.isSafeInteger(signed))
    throw new Error("could not verify legacy claim age");
  return signed < when + 1000;
}

/** The legacy stack key identifies only the intent. A later keeper record has independent authority. */
export async function legacyClaimBlocks(
  s3: Pick<S3Client, "listObjects">,
  bucket: string,
  intent: DeploymentIntent,
  hash: string,
  approval: string,
  admittedAt: () => Promise<number>,
  requireQuietSince?: () => Promise<number>,
) {
  const key = intent.target.kind === "stack" ? `claims/${hash}.json` : `claims/${approval}/${hash}.json`;
  const entry = await legacyClaimEntry(s3, bucket, key);
  if (!entry) return false;
  const when = entry.lastModified.getTime();
  if (!Number.isSafeInteger(when)) throw new Error("unread legacy claim time");
  if (requireQuietSince && (await requireQuietSince()) < when + WRITER_TAKEOVER_MS)
    throw new Error("a legacy sender may still be active");
  if (intent.target.kind !== "stack") return true;
  return legacyStackClaimMayBelong(when, await admittedAt());
}

/**
 * The applier journal lock serializes invocations. The write-once claim survives a process stop, including a stop after
 * the service accepted an operation but before the applier saw its response. Only an unchanged, unsubmitted claim can resume under a subsequent writer slot.
 */
export function deploymentClaim(ports: ClaimPorts): ApplierPorts["claim"] {
  return async (intent, hash, apply) => {
    const approval = ports.approvalFor(intent);
    if (!isSha256(approval) || hash !== deploymentIntentSha256(intent)) return "state_changed";
    if (await ports.recovery?.legacyBlocks(intent, hash, approval)) return "replay";
    const key = submissionKey(approval, hash);
    const bytes = claimBytes(approval, intent);
    const saved = await ports.s3.putObjectIfAbsent(ports.journalBucket, key, bytes);
    if (saved.ok) ports.fresh?.(hash);
    if (!saved.ok) {
      if (saved.reason !== "exists") return "busy";
      if (!ports.recovery) return "replay";
      const prior = await ports.recovery.read(key);
      if (!prior) throw new Error("unread existing submission claim");
      if (claimDisposition(prior, approval, intent) !== "submission") return "replay";
      if (await ports.recovery.read(refusalKey(approval, hash))) return "replay";
      if (
        (await ports.recovery.read(outcomeAttemptKey(approval, hash))) ||
        (await ports.recovery.read(outcomeKey(approval, hash)))
      )
        return "replay";
    }
    const before = await ports.startingStateSha256(intent);
    if (before === null) throw new Error("could not verify the approved starting state");
    if (before !== intent.before_sha256) return "state_changed";
    await apply();
    return "applied";
  };
}
