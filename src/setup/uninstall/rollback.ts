import { z } from "zod";
import { callAllListed } from "../../install/aws-call.js";
import { removalRegion } from "../../install/removal-target.js";
import { pendingKeyDeletion, signedClientOf } from "../../install/retained.js";
import { StackResourceId } from "../../install/stack-resource-id.js";
import type { Kept } from "./kept.js";
import { callerFor } from "./remove-stack.js";
import type { StoppedDeps } from "./stopped.js";

const KeyEvents = z.object({
  StackEvents: z.array(
    z.object({
      StackId: z.string(),
      ResourceType: z.string(),
      ResourceStatus: z.string(),
      PhysicalResourceId: StackResourceId.optional(),
    }),
  ),
  NextToken: z.string().optional(),
});

/** A completed CloudFormation key deletion can leave KMS waiting out its deletion period. */
export async function rollbackKeys(d: StoppedDeps, stack: string, id: string, keys: Set<string>): Promise<Kept[]> {
  const caller = callerFor(d, stack);
  if (!caller) throw new Error("stack Region unread");
  const events = await callAllListed(
    caller,
    "cloudformation",
    "DescribeStackEvents",
    { StackName: id },
    KeyEvents,
    "StackEvents",
  );
  for (const e of events.StackEvents) {
    if (e.StackId !== id) throw new Error("rollback event identity changed");
    if (e.ResourceType === "AWS::KMS::Key" && e.ResourceStatus === "DELETE_COMPLETE" && e.PhysicalResourceId)
      keys.add(e.PhysicalResourceId);
  }
  const signed = signedClientOf({ credentials: d.credentials, ...(d.transport ? { transport: d.transport } : {}) });
  const region = removalRegion(stack, d.region);
  const result: Kept[] = [];
  for (const name of keys) {
    if (!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(name)) throw new Error("rollback key identity unread");
    const arn = `arn:${d.partition ?? "aws"}:kms:${region}:${d.account}:key/${name}`;
    let scheduled: Kept["scheduled"] = null;
    try {
      scheduled =
        (await pendingKeyDeletion(await signed("kms", "TrentService", region), arn, d.now ?? Date.now)) ?? false;
    } catch {
      /* An unavailable schedule is reported on the card. */
    }
    result.push({ stack, kind: "AWS::KMS::Key", name, reason: "ledger_key", scheduled });
  }
  return result;
}
