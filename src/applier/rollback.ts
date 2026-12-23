import { createHash } from "node:crypto";
import { isSha256 } from "../authority/kernel/kinds/read.js";
import { collectPages } from "../awslite/protocol.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import { canonicalJson } from "../release/canon.js";

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

interface AttemptProof {
  readonly v: 1;
  readonly stack_id: string;
  readonly before_sha256: string;
}

export function rollbackAttemptKey(stackId: string, token: string): string {
  return `claims/attempts/${sha256(stackId)}/${sha256(token)}.json`;
}

export function signedConfigurationKey(stackId: string, stateSha256: string): string {
  return `claims/configurations/${sha256(stackId)}/${stateSha256}.json`;
}

export function attemptProof(stackId: string, beforeSha256: string): Buffer {
  return Buffer.from(canonicalJson({ v: 1, stack_id: stackId, before_sha256: beforeSha256 }));
}

export function signedConfiguration(stackId: string, stateSha256: string): Buffer {
  return Buffer.from(canonicalJson({ v: 1, stack_id: stackId, state_sha256: stateSha256 }));
}

/** A failed operation has a known rollback destination only when both sides have applier evidence. */
export async function rollbackTarget(
  cfn: Pick<CloudFormationClient, "describeStacks" | "describeStackEvents">,
  read: (key: string) => Promise<Uint8Array | null>,
  scope: { stack: string; account: string; region: string; role: string },
): Promise<{ stackId: string; token: string; beforeSha256: string } | null> {
  const page = await cfn.describeStacks(scope.stack, null);
  const live = page.items[0];
  if (
    page.next !== null ||
    page.items.length !== 1 ||
    !live ||
    live.stackStatus !== "UPDATE_ROLLBACK_FAILED" ||
    live.roleArn !== scope.role ||
    !live.stackId.startsWith(`arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${scope.stack}/`)
  )
    return null;
  const events = await collectPages((token) => cfn.describeStackEvents(live.stackId, token), {
    maxPages: 100,
    maxItems: 10_000,
  });
  const event = events.find(
    (row) =>
      row.stackId === live.stackId &&
      row.resourceType === "AWS::CloudFormation::Stack" &&
      row.resourceStatus === "UPDATE_ROLLBACK_FAILED",
  );
  const token = event?.clientRequestToken;
  if (!token) return null;
  const bytes = await read(rollbackAttemptKey(live.stackId, token));
  if (bytes === null) return null;
  const proof = JSON.parse(Buffer.from(bytes).toString("utf8")) as Partial<AttemptProof> | null;
  if (
    proof === null ||
    !isSha256(proof.before_sha256) ||
    !Buffer.from(bytes).equals(attemptProof(live.stackId, proof.before_sha256))
  )
    return null;
  const configuration = await read(signedConfigurationKey(live.stackId, proof.before_sha256));
  if (
    configuration === null ||
    !Buffer.from(configuration).equals(signedConfiguration(live.stackId, proof.before_sha256))
  )
    return null;
  return { stackId: live.stackId, token, beforeSha256: proof.before_sha256 };
}

/** The ledger check must follow the receipt write, immediately before the continuation. */
export async function executeRecordedRollback(
  record: () => Promise<void>,
  stillAllowed: () => Promise<boolean>,
  send: () => Promise<void>,
): Promise<void> {
  await record();
  if (!(await stillAllowed())) throw new Error("rollback authority changed");
  await send();
}
