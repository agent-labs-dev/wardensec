import { parseCanonical } from "../authority/kernel/canon.js";
import { isObject, isSha256 } from "../authority/kernel/kinds/read.js";
import { collectPages } from "../awslite/protocol.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import { canonicalJson } from "../release/canon.js";
import { readStartingState, startingStateSha256 } from "./starting-state.js";

export const deploymentAttemptKey = (intentSha256: string) => `claims/attempts/intents/${intentSha256}.json`;

export function deploymentAttempt(stackId: string, token: string, after: string): Buffer {
  return Buffer.from(canonicalJson({ v: 1, stack: stackId, token, after }));
}

export function readDeploymentAttempt(bytes: Uint8Array) {
  if (bytes.length > 1024) return null;
  const held = Buffer.from(bytes);
  const parsed = parseCanonical(held.toString("utf8"));
  if (!parsed.ok || !isObject(parsed.value)) return null;
  const { stack, token, after } = parsed.value;
  if (
    typeof stack !== "string" ||
    !/^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/[a-zA-Z][a-zA-Z0-9-]*\/[^/]+$/.test(stack) ||
    typeof token !== "string" ||
    !/^wardensec-[0-9a-f]{16}$/.test(token) ||
    !isSha256(after) ||
    !held.equals(deploymentAttempt(stack, token, after))
  )
    return null;
  return { stack, token, after };
}
/** An acknowledgement is recovered only from the applier's own receipt, the specific AWS event and the live state. */
export async function settledDeployment(
  cfn: Pick<CloudFormationClient, "describeStacks" | "getTemplate" | "describeStackEvents">,
  intent: DeploymentIntent,
  bytes: Uint8Array,
  template: string,
): Promise<"applied" | "failed" | "unsettled"> {
  if (intent.target.kind !== "stack" || bytes.length > 1024) return "unsettled";
  const record = readDeploymentAttempt(bytes);
  if (
    !record ||
    record.after !==
      startingStateSha256({ stack_id: record.stack, template_sha256: template, parameters: intent.parameters })
  )
    return "unsettled";
  const live = await readStartingState(cfn, intent, intent.install_id);
  if (!live || live.stack_id !== record.stack) return "unsettled";
  const events = await collectPages((token) => cfn.describeStackEvents(live.stack_id as string, token), {
    maxPages: 20,
    maxItems: 2000,
  });
  const newest = events.find(
    (event) => event.stackId === record.stack && event.resourceType === "AWS::CloudFormation::Stack",
  );
  if (newest?.clientRequestToken !== record.token || typeof newest.resourceStatus !== "string") return "unsettled";
  if (
    ["CREATE_FAILED", "UPDATE_FAILED", "ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(newest.resourceStatus)
  )
    return "failed";
  return (newest.resourceStatus === "UPDATE_COMPLETE" || newest.resourceStatus === "CREATE_COMPLETE") &&
    startingStateSha256(live) === record.after
    ? "applied"
    : "unsettled";
}
