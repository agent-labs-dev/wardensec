import { AwsError } from "../../awslite/http.js";
import type { CloudFormationClient } from "../../awslite/svc/cloudformation.js";
import { SILENCE_COUNTS_FROM, STACK_NAMES } from "../../install/contract.js";
import type { Json } from "../../release/canon.js";
import type { CfnPort } from "./cfn-plan.js";

type Reads = Pick<CfnPort, "describeStack" | "describeChangeSet" | "getTemplate" | "getStackTemplate" | "executionOf">;

/** Reads shared by the independent applier and the install service. */
export function cfnReads(cfn: CloudFormationClient): Reads {
  return {
    async describeStack(name) {
      try {
        const s = (await cfn.describeStacks(name, null)).items[0];
        if (s === undefined) return "absent";
        const silenceCountsFrom = s.parameters.find((p) => p.key === SILENCE_COUNTS_FROM)?.value;
        return {
          status: s.stackStatus,
          stackId: s.stackId,
          tags: s.tags.map(({ key, value }) => ({ Key: key, Value: value })),
          ...(silenceCountsFrom == null ? {} : { silenceCountsFrom }),
          ...(name === STACK_NAMES.edge
            ? {
                edgeLoadBalancer: {
                  generation: s.parameters.find((p) => p.key === "EdgeGeneration")?.value ?? "",
                  traffic: s.parameters.find((p) => p.key === "EdgeTraffic")?.value ?? "active",
                  protection: s.parameters.find((p) => p.key === "EdgeDeletionProtection")?.value ?? "",
                },
              }
            : {}),
        };
      } catch (e) {
        if (e instanceof AwsError && e.code === "ValidationError") return "absent";
        throw e;
      }
    },
    async describeChangeSet(changeSet, token, stackId) {
      const d = await cfn.describeChangeSet(changeSet, token, stackId);
      return {
        held: {
          changeSetId: d.changeSetId,
          changeSetName: d.changeSetName,
          stackId: d.stackId,
          stackName: d.stackName,
          description: d.description,
          parameters: d.parameters,
          capabilities: d.capabilities,
          notificationArns: d.notificationArns,
          ...(d.tags === undefined ? {} : { tags: d.tags }),
          includeNestedStacks: d.includeNestedStacks,
        },
        status: d.status,
        statusReason: d.statusReason,
        executionStatus: d.executionStatus,
        changes: d.changes.map((c) => ({
          action: c.action,
          logicalId: c.logicalId,
          resourceType: c.resourceType,
          replacement: c.replacement,
          details: c.details as unknown as Json,
          ...(c.scope === undefined ? {} : { scope: c.scope }),
          ...(c.beforeContext !== undefined && c.afterContext !== undefined
            ? { beforeContext: c.beforeContext, afterContext: c.afterContext }
            : {}),
        })),
        next: d.next,
      };
    },
    async getStackTemplate(id) {
      return (await cfn.getTemplate(id, { stage: "Original" })).templateBody;
    },
    async getTemplate(arn, stage) {
      return (await cfn.getTemplate(null, { changeSetName: arn, stage })).templateBody;
    },
    async executionOf(arn) {
      try {
        return (await cfn.describeChangeSet(arn, null)).executionStatus ?? "AVAILABLE";
      } catch (e) {
        if (e instanceof AwsError && CHANGE_SET_GONE.has(e.code)) return "gone";
        throw e;
      }
    },
  };
}

/** CloudFormation's codes for a change set that does not exist (or whose stack is gone). */
export const CHANGE_SET_GONE: ReadonlySet<string> = new Set(["ChangeSetNotFound", "ChangeSetNotFoundException"]);

/** Legacy plan diagnostics can read evidence, and have no stack-writing port. */
export function cfnPort(cfn: CloudFormationClient): CfnPort {
  const refuse = (action: string) => () =>
    Promise.reject(new AwsError("cloudformation", action, "client", 403, "MutationRequiresApplier", null));
  return {
    ...cfnReads(cfn),
    createChangeSet: refuse("CreateChangeSet"),
    continueUpdateRollback: refuse("ContinueUpdateRollback"),
    deleteChangeSet: refuse("DeleteChangeSet"),
  };
}
