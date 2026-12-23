import { AwsError } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import { type CreateChangeSetInput, isApplierChangeSet } from "../gate/apply/cfn-plan.js";
import { observedProposal } from "../gate/create-origin.js";
import { CloudFormationOutcomeUnknown, readCloudFormationOutcome } from "../install/cfn-reconciliation.js";
import { type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { startingStateSha256 } from "./starting-state.js";

export const proposalKey = (approval: string, intent: DeploymentIntent) =>
  `claims/applied/proposals/${approval}/${deploymentIntentSha256(intent)}.json`;

export function vacantStart(intent: DeploymentIntent) {
  const state = { account: intent.account, region: intent.region, stack_id: null, name: intent.target.name };
  return intent.target.kind === "stack" && startingStateSha256(state) === intent.before_sha256 ? state : null;
}

/** Existing receipts contain only the name. New receipts also bind the exact approved request. */
export function vacantProposalName(body: Buffer | null): string | undefined {
  if (!body) return undefined;
  const name = body.toString().split("\n", 1)[0] ?? "";
  if (!/^wd-applier-[0-9a-f]{16}-[0-9a-f]{32}$/.test(name)) throw new Error("Unread vacant proposal");
  return name;
}

export function vacantChangeSetWriter<Result>(
  cfn: { createChangeSet(input: CreateChangeSetInput): Promise<Result> },
  previous: Buffer | null,
  record: (receipt: Buffer) => Promise<void>,
  reconcile: (request: CreateChangeSetInput) => Promise<Result>,
  acknowledge?: (result: Result) => Promise<void>,
): (input: CreateChangeSetInput) => Promise<Result> {
  return async (input) => {
    const savedName = vacantProposalName(previous);
    const receipt = Buffer.from(`${input.ChangeSetName}\n${JSON.stringify(input)}`);
    if (
      input.ChangeSetType !== "CREATE" ||
      (savedName !== undefined && input.ChangeSetName !== savedName) ||
      (previous?.includes(10) && !previous.equals(receipt))
    )
      throw Error("vacant proposal no longer matches");
    if (previous !== null) return reconcile(input);
    await record(receipt);
    const result = await cfn.createChangeSet(input);
    try {
      await acknowledge?.(result);
    } catch (error) {
      throw new CloudFormationOutcomeUnknown("CreateChangeSet", input.StackName, error);
    }
    return result;
  };
}

/** Attribute a lost CREATE response to the saved token before using the returned proposal. */
export function reconcileVacantChangeSet(
  cfn: Pick<CloudFormationClient, "describeStacks" | "describeChangeSet" | "describeStackOperations">,
  intent: DeploymentIntent,
  request: Pick<CreateChangeSetInput, "StackName" | "ChangeSetName" | "ClientToken">,
  sleep: (ms: number) => Promise<void>,
  acknowledged?: { arn: string; stackId: string },
) {
  return readCloudFormationOutcome({
    operation: "CreateChangeSet",
    target: request.StackName,
    sleep,
    async read() {
      const stacks = await collectPages((token) => cfn.describeStacks(intent.target.name, token), {
        maxPages: 2,
        maxItems: 1,
      });
      const live = stacks[0];
      const prefix = `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/${intent.target.name}/`;
      if (!live?.stackId.startsWith(prefix) || live.stackStatus !== "REVIEW_IN_PROGRESS") return null;
      const proposal = await cfn.describeChangeSet(request.ChangeSetName, null, live.stackId);
      if (
        proposal.stackId !== live.stackId ||
        (acknowledged !== undefined &&
          (acknowledged.arn !== proposal.changeSetId || acknowledged.stackId !== proposal.stackId)) ||
        proposal.stackName !== intent.target.name ||
        proposal.changeSetName !== request.ChangeSetName ||
        ["EXECUTE_IN_PROGRESS", "EXECUTE_COMPLETE", "OBSOLETE"].includes(proposal.executionStatus ?? "") ||
        !proposal.changeSetId.startsWith(`arn:aws:cloudformation:${intent.region}:${intent.account}:changeSet/`) ||
        !isApplierChangeSet(proposal.changeSetId, request.ChangeSetName)
      )
        return null;
      try {
        if (!(await observedProposal(cfn, live.stackId, proposal.changeSetId, request.ClientToken, 0))) return null;
      } catch (error) {
        if (error instanceof AwsError && error.kind === "denied")
          throw new CloudFormationOutcomeUnknown("CreateChangeSet", request.StackName, error);
        throw error;
      }
      // The caller's normal proposal inspection still checks the template and approved parameters.
      return { accepted: { arn: proposal.changeSetId, stackId: live.stackId } };
    },
  });
}
