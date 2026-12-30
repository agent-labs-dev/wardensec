import { AwsCallError, type AwsCaller } from "./aws-call.js";
import { STACK_NAMES } from "./contract.js";
import { inProgress } from "./deploy-window.js";
import { type RemovalScope, type RemovalTargets, removalRegion } from "./removal-target.js";
import { EdgeProtectionRoleError, readRemovalStack } from "./stack-removal.js";

/**
 * The settled states the application stack is deleted from. UPDATE_ROLLBACK_FAILED is what a failed upgrade can leave:
 * nothing runs on the stack then, and CloudFormation accepts its delete.
 */
export const RUNTIME_REMOVABLE: ReadonlySet<string> = new Set([
  "CREATE_COMPLETE",
  "UPDATE_COMPLETE",
  "UPDATE_ROLLBACK_COMPLETE",
  "UPDATE_ROLLBACK_FAILED",
  "ROLLBACK_COMPLETE",
]);

/** The approved stacks whose state stops their removal now, one line each. Nothing is changed. */
export async function blockedStacks(admin: AwsCaller, scope: RemovalScope, targets: RemovalTargets): Promise<string[]> {
  const blocked: string[] = [];
  for (const [name, id] of Object.entries(targets)) {
    if (!id) continue;
    const region = removalRegion(name, scope.region, id);
    const read = `aws cloudformation describe-stacks --region ${region} --stack-name ${id}`;
    let status: string;
    try {
      const stack = await readRemovalStack(admin, scope, name, id);
      if (stack === null) continue;
      status = stack.StackStatus;
    } catch (e) {
      // CloudFormation forgets a deleted stack after 90 days, and the endpoint's own step words a foreign role.
      if (e instanceof EdgeProtectionRoleError) continue;
      if (e instanceof AwsCallError && e.code === "ValidationError" && e.detail === "Stack does not exist") continue;
      blocked.push(`The state of ${name} in ${region} could not be read. Check it with \`${read}\`.`);
      continue;
    }
    if (status.startsWith("DELETE_")) continue;
    if (inProgress(status))
      blocked.push(`${name} in ${region} is in ${status}. Wait until it has finished. Check it with \`${read}\`.`);
    else if (name === STACK_NAMES.runtime && !RUNTIME_REMOVABLE.has(status))
      blocked.push(`${name} in ${region} is in ${status}, and it cannot be removed. Check it with \`${read}\`.`);
  }
  return blocked;
}
