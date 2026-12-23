import { z } from "zod";
import { AwsCallError, type AwsCaller, callAllListed, callAllPages } from "../../install/aws-call.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../../install/contract.js";
import type { SerialEstate } from "../../install/serial-window-authority.js";
import type { SerialStackUpdate } from "../../install/window-journal.js";
import { describeOneStack } from "../stack-reads.js";
import { deleteReceiptedChangeSet } from "./door.js";

const Proposal = z.object({
  StackId: z.string(),
  ChangeSetId: z.string(),
  ExecutionStatus: z.string(),
});
const Template = z.object({ TemplateBody: z.string().min(1).optional() });
const Events = z.object({
  StackEvents: z.array(
    z.object({
      StackId: z.string(),
      PhysicalResourceId: z.string().optional(),
      ResourceType: z.string(),
      ResourceStatus: z.string(),
      ClientRequestToken: z.string().optional(),
    }),
  ),
});
const TERMINAL_UPDATE = /^(UPDATE_COMPLETE|UPDATE_FAILED|UPDATE_ROLLBACK_COMPLETE|UPDATE_ROLLBACK_FAILED)$/;
const BASE_STACKS = new Set<string>([
  STACK_NAMES.base,
  SIGN_IN_STACK,
  BOUNDARIES_STACK,
  BASE_DEPLOY_STACK,
  APPLIER_STACK,
]);
const SETTLED_STACK =
  /^(CREATE_COMPLETE|UPDATE_COMPLETE|UPDATE_FAILED|UPDATE_ROLLBACK_COMPLETE|UPDATE_ROLLBACK_FAILED)$/;

export function isMissingBaseChangeSet(e: unknown): boolean {
  return e instanceof AwsCallError && ["ChangeSetNotFound", "ChangeSetNotFoundException"].includes(e.code);
}

async function readProposal(aws: AwsCaller, changeSetId: string) {
  let observed = false;
  try {
    const pages = await callAllPages(
      aws,
      "cloudformation",
      "DescribeChangeSet",
      { ChangeSetName: changeSetId },
      Proposal,
      {
        onPage: () => {
          observed = true;
        },
      },
    );
    const first = pages[0];
    if (
      !first ||
      pages.some(
        (page) =>
          page.ChangeSetId !== first.ChangeSetId ||
          page.StackId !== first.StackId ||
          page.ExecutionStatus !== first.ExecutionStatus,
      )
    )
      throw new Error("CloudFormation returned conflicting change set pages.");
    return first;
  } catch (error) {
    // A missing continuation does not prove the proposal itself was absent on the exact lookup.
    if (!observed && isMissingBaseChangeSet(error)) return null;
    throw error;
  }
}

/** Close a reservation using exact stack history. A retry may first retire the exact still-available proposal. */
export async function readSerialBaseUpdateResult(
  aws: AwsCaller,
  { stackId, changeSetId, token }: SerialStackUpdate,
  scope: SerialEstate,
  cancel?: () => Promise<void>,
): Promise<boolean> {
  const prefix = `arn:${scope.partition}:cloudformation:${scope.region}:${scope.account}:`;
  const stackName = stackId.split("/")[1];
  if (
    !stackName ||
    !BASE_STACKS.has(stackName) ||
    !stackId.startsWith(`${prefix}stack/${stackName}/`) ||
    !token.startsWith("wd-base-update-") ||
    !changeSetId.startsWith(`${prefix}changeSet/${token}/`)
  )
    return false;
  const proposal = await readProposal(aws, changeSetId);
  if (proposal && (proposal.StackId !== stackId || proposal.ChangeSetId !== changeSetId)) return false;
  const stack = await describeOneStack(aws, stackId, true);
  if (
    stack?.StackId !== stackId ||
    stack.StackName !== stackName ||
    stack.RoleARN !== undefined ||
    !SETTLED_STACK.test(stack.StackStatus ?? "") ||
    !stack.Parameters?.some(
      ({ ParameterKey, ParameterValue }) => ParameterKey === "InstallId" && ParameterValue === scope.install,
    )
  )
    return false;

  let absent = proposal === null;
  if (cancel && proposal?.ExecutionStatus === "AVAILABLE") {
    await cancel();
    // The new journal revision fences the old check. The exact proposal is the dispatch authority
    // for any sender already past that check, so retire it before releasing ownership.
    const still = await readProposal(aws, changeSetId);
    if (
      still &&
      (still.StackId !== stackId || still.ChangeSetId !== changeSetId || still.ExecutionStatus !== "AVAILABLE")
    )
      return false;
    if (still)
      await deleteReceiptedChangeSet(aws, changeSetId, stackId).catch((error: unknown) => {
        if (!isMissingBaseChangeSet(error)) throw error;
      });
    absent = (await readProposal(aws, changeSetId)) === null;
    if (!absent) return false;
  }
  if (!absent && !["EXECUTE_COMPLETE", "EXECUTE_FAILED"].includes(proposal?.ExecutionStatus ?? "")) return false;
  const { StackEvents } = await callAllListed(
    aws,
    "cloudformation",
    "DescribeStackEvents",
    { StackName: stackId },
    Events,
    "StackEvents",
  );
  if (StackEvents.some((e) => e.StackId !== stackId)) return false;
  const roots = StackEvents.filter(
    (e) => e.PhysicalResourceId === stackId && e.ResourceType === "AWS::CloudFormation::Stack",
  );
  const terminal = roots.some((e) => e.ClientRequestToken === token && TERMINAL_UPDATE.test(e.ResourceStatus));
  // A missing proposal plus a complete history back to the root create is the no-execution proof.
  const neverExecuted =
    absent &&
    roots.some((e) => e.ResourceStatus === "CREATE_IN_PROGRESS") &&
    !StackEvents.some((e) => e.ClientRequestToken === token);
  if (!terminal && !(cancel && neverExecuted)) return false;
  const template = await aws.call(
    "cloudformation",
    "GetTemplate",
    { StackName: stackId, TemplateStage: "Original" },
    Template,
  );
  return template.TemplateBody !== undefined;
}
