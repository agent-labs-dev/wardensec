import { AwsError } from "../awslite/http.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import type { CfnPort } from "../gate/apply/cfn-plan.js";
import { CHANGE_SET_GONE, cfnReads } from "../gate/apply/cfn-port.js";
import { guardedCloudFormationSend } from "../install/cfn-guarded-send.js";

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Stack proposals belong to the applier. Continuing rollback has its own signed-state path. */
export function applierStackPort(cfn: CloudFormationClient): CfnPort {
  const reads = cfnReads(cfn);
  return {
    ...reads,
    async createChangeSet(input) {
      const result = await guardedCloudFormationSend<Awaited<ReturnType<CloudFormationClient["createChangeSet"]>>>({
        operation: "CreateChangeSet",
        target: input.StackName,
        send: () => cfn.createChangeSet(input),
        read: async () => {
          const stack = await reads.describeStack(input.StackName);
          if (stack === "absent" || stack.stackId === undefined) return null;
          try {
            const page = await reads.describeChangeSet(input.ChangeSetName, null, stack.stackId);
            return page.held.changeSetName === input.ChangeSetName &&
              page.held.stackId === stack.stackId &&
              page.held.stackName === input.StackName
              ? { accepted: { id: page.held.changeSetId, stackId: stack.stackId } }
              : null;
          } catch (error) {
            if (error instanceof AwsError && CHANGE_SET_GONE.has(error.code)) return { notPresent: true as const };
            throw error;
          }
        },
        sleep,
      });
      return { arn: result.id, stackId: result.stackId };
    },
    continueUpdateRollback: () => Promise.reject(new Error("a rollback needs independent verification")),
    async deleteChangeSet(arn, stackId) {
      // CloudFormation takes a change set's name only together with its stack.
      const name = arn.split("/")[1] ?? "";
      try {
        await guardedCloudFormationSend({
          operation: "DeleteChangeSet",
          target: arn,
          send: () => cfn.deleteChangeSet(name, stackId),
          read: async () => ((await reads.executionOf(arn)) === "gone" ? { accepted: undefined } : null),
          sleep,
        });
      } catch (error) {
        if (!(error instanceof AwsError && CHANGE_SET_GONE.has(error.code))) throw error;
      }
    },
  };
}
