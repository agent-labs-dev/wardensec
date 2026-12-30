import { REGION } from "../authority/kernel/kinds/read.js";
import { AwsError } from "../awslite/http.js";
import {
  type CfnPlanResult,
  type CfnPort,
  type ChangeLine,
  type Clock,
  type CreateChangeSetInput,
  discardChangeSet,
  isApplierChangeSet,
  planStack,
  type Random,
} from "../gate/apply/cfn-plan.js";
import { guardedCloudFormationSend } from "../install/cfn-guarded-send.js";
import {
  ambiguousCloudFormationReply,
  CloudFormationOutcomeUnknown,
  cloudFormationPreEffectRefusal,
  readCloudFormationOutcome,
} from "../install/cfn-reconciliation.js";
import { isPinnedS3Version, STACK_NAMES } from "../install/contract.js";
import { DEPLOY_ROLE_NAME } from "../install/deploy-window.js";
import {
  type DeploymentIntent,
  deploymentTemplateFile,
  deploymentTemplateLocation,
} from "../install/deployment-intent.js";
import type { CanonLine, FileLine } from "../release/files.js";

export interface StackArtifact {
  readonly file: FileLine;
  readonly canon: CanonLine;
  readonly bytes: Uint8Array;
  readonly version: string;
}

/** The one CREATE proposal of a vacant stack, once it is known that it will not run. */
export interface FailedProposal {
  readonly arn: string;
  readonly changeSetName: string;
  readonly stackId: string;
  /** What closes the approval: CloudFormation could not make the proposal, or it holds an unapproved change. */
  readonly code: "APPLIER_CHANGE_SET_FAILED" | "APPLIER_CHANGE_SET_REFUSED";
}

export interface StackWriter {
  readonly reviewedWebhookHosts?: string;
  /** The approval is a signed release: its template may change only the outputs of this stack. */
  readonly releaseDeployment?: boolean;
  readonly deployRoleArn?: string;
  readonly cfn: CfnPort;
  readonly clock: Clock;
  readonly artifactRegion: string;
  readonly proposalNonce?: Buffer;
  readonly newProposalNonce?: Random;
  /** Present only for a vacant stack, whose CREATE is sent once. */
  readonly vacantCreate?: {
    readonly reconcile: (input: CreateChangeSetInput) => Promise<{ arn: string; stackId: string }>;
    /** Records the proposal that cannot run. It returns only after the record reads back. */
    readonly recordFailure: (proposal: FailedProposal) => Promise<void>;
  };
  readonly stillApproved: () => Promise<boolean>;
  readonly execute: (changeSetArn: string, stackName: string) => Promise<void>;
}

/**
 * `failed`: the one CREATE of a vacant stack could not run, and its proposal is deleted. Nothing can be sent again.
 * `undeclared`: the change set held a change the approval does not cover, and it is deleted.
 * Both end the approval. The caller closes it once the deploy window is sealed, because sealing needs the approval.
 */
export type StackResult = "applied" | "unchanged" | "refused" | "failed" | "undeclared";

export class StackSendDeclined extends Error {
  constructor(readonly rejection: AwsError) {
    super("CloudFormation declined ExecuteChangeSet");
  }
}

/** Called by the window only after any stack status reads, marker and receipt writes have finished. */
export async function executeApprovedChangeSet(
  request: () => Promise<void>,
  stillApproved: () => Promise<boolean>,
): Promise<void> {
  if (!(await stillApproved()))
    throw new AwsError("cloudformation", "ExecuteChangeSet", "client", 409, "ApprovalChanged", null);
  await request();
}

/** Deletes the recorded proposal of a vacant stack, or finds it deleted. */
export async function discardFailedProposal(cfn: CfnPort, failed: FailedProposal): Promise<StackResult> {
  const discarded = await discardChangeSet(cfn, failed.arn, failed.changeSetName, "applier", failed.stackId);
  if (discarded !== "deleted" && discarded !== "gone") return "refused";
  return failed.code === "APPLIER_CHANGE_SET_REFUSED" ? "undeclared" : "failed";
}

/** Only called after the signed path has claimed a verified intent for this stack. */
export async function applyVerifiedStack(
  writer: StackWriter,
  intent: DeploymentIntent,
  artifact: StackArtifact,
  neverReplace: readonly string[],
  acceptChanges?: (rows: readonly ChangeLine[], evidence: CfnPlanResult) => boolean,
): Promise<StackResult> {
  if (
    intent.target.kind !== "stack" ||
    !REGION.test(writer.artifactRegion) ||
    !isPinnedS3Version(artifact.version) ||
    artifact.file.name !== deploymentTemplateFile(intent.target, intent.region) ||
    artifact.file.sha256 !== intent.template_sha256
  ) {
    return "refused";
  }
  const name = intent.target.name;
  const { url } = deploymentTemplateLocation({
    account: intent.account,
    installId: intent.install_id,
    storeRegion: writer.artifactRegion,
    stack: name,
    sha256: intent.template_sha256,
    version: artifact.version,
  });
  const cfn: CfnPort = {
    describeStack: writer.cfn.describeStack.bind(writer.cfn),
    continueUpdateRollback: (stackName, clientToken) =>
      guardedCloudFormationSend({
        operation: "ContinueUpdateRollback",
        target: stackName,
        send: () => writer.cfn.continueUpdateRollback(stackName, clientToken),
        read: async () => {
          const now = await writer.cfn.describeStack(stackName);
          if (now === "absent") return null;
          return now.status === "UPDATE_ROLLBACK_IN_PROGRESS" ||
            now.status === "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS" ||
            now.status === "UPDATE_ROLLBACK_COMPLETE"
            ? { accepted: undefined }
            : null;
        },
        sleep: (ms) => writer.clock.sleep(ms),
      }),
    describeChangeSet: writer.cfn.describeChangeSet.bind(writer.cfn),
    getStackTemplate: writer.cfn.getStackTemplate.bind(writer.cfn),
    getTemplate: writer.cfn.getTemplate.bind(writer.cfn),
    executionOf: writer.cfn.executionOf.bind(writer.cfn),
    deleteChangeSet: (arn, stackId) =>
      guardedCloudFormationSend({
        operation: "DeleteChangeSet",
        target: arn,
        send: () => writer.cfn.deleteChangeSet(arn, stackId),
        read: async () => ((await writer.cfn.executionOf(arn)) === "gone" ? { accepted: undefined } : null),
        sleep: (ms) => writer.clock.sleep(ms),
      }),
    ...(writer.cfn.recordVacantIntent === undefined
      ? {}
      : { recordVacantIntent: writer.cfn.recordVacantIntent.bind(writer.cfn) }),
    ...(writer.cfn.recordOriginalCreate === undefined
      ? {}
      : { recordOriginalCreate: writer.cfn.recordOriginalCreate.bind(writer.cfn) }),
    async createChangeSet(input) {
      try {
        return await writer.cfn.createChangeSet(input);
      } catch (error) {
        // A port below may already have held a lost reply unknown for want of its own readback: that is still a
        // lost reply here, while an unknown with a definite cause (a journal that would not record) stands.
        if (
          error instanceof CloudFormationOutcomeUnknown &&
          error.cause !== undefined &&
          !ambiguousCloudFormationReply(error.cause)
        )
          throw error;
        if (cloudFormationPreEffectRefusal(error)) throw error;
        if (
          writer.vacantCreate &&
          input.ChangeSetType === "CREATE" &&
          (ambiguousCloudFormationReply(error) || error instanceof CloudFormationOutcomeUnknown)
        )
          return writer.vacantCreate.reconcile(input);
        // A lost reply can leave a proposal. Resolve the same unpredictable name on the exact stack with
        // bounded reads, and let planStack check the held template and every parameter before it can be used.
        // No proposal found by those reads: the send's own error stands, as before.
        const prefix = `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/${name}/`;
        return readCloudFormationOutcome({
          operation: "CreateChangeSet",
          target: name,
          sleep: (ms) => writer.clock.sleep(ms),
          read: async () => {
            const current = await writer.cfn.describeStack(name);
            if (current === "absent" || !current.stackId?.startsWith(prefix)) return null;
            const read = await writer.cfn.describeChangeSet(input.ChangeSetName, null, current.stackId);
            return read.held.changeSetName === input.ChangeSetName &&
              read.held.stackName === name &&
              read.held.stackId === current.stackId
              ? { accepted: { arn: read.held.changeSetId, stackId: read.held.stackId } }
              : null;
          },
        }).catch((unread: unknown) => {
          if (error instanceof CloudFormationOutcomeUnknown) throw error;
          throw unread instanceof CloudFormationOutcomeUnknown ? error : unread;
        });
      }
    },
  };
  const nonce = writer.proposalNonce;
  const planned = await planStack(
    cfn,
    {
      caller: "applier",
      stackName: name,
      release_sha256: intent.release_sha256,
      file: artifact.file,
      canon: artifact.canon,
      templateBytes: artifact.bytes,
      delivery: { url },
      params: Object.entries(intent.parameters).map(([name, value]) => ({ name, value })),
      installId: intent.install_id,
      deployRoleArn: writer.deployRoleArn ?? `arn:aws:iam::${intent.account}:role/${DEPLOY_ROLE_NAME}`,
      neverReplace,
    },
    writer.clock,
    nonce ? () => Buffer.from(nonce) : writer.newProposalNonce,
  );
  const arn = planned.change_set_arn;
  const changeSetName = planned.change_set_name;
  const arnPrefix = `arn:aws:cloudformation:${intent.region}:${intent.account}:changeSet/`;
  if (arn === null || changeSetName === null || !arn.startsWith(arnPrefix) || !isApplierChangeSet(arn, changeSetName)) {
    return "refused";
  }
  // The CREATE of a vacant stack is sent once. A later call continues its proposal, so only a final answer deletes it.
  const sentOnce = writer.vacantCreate !== undefined;
  if (sentOnce && planned.refusals.some((issue) => issue.code === "GATE_EXECUTE_PENDING")) return "refused";
  const matches = planned.refusals.length === 0 && (acceptChanges?.(planned.changes, planned) ?? true);
  // WebhookHosts changes only a hub output, and a release can change only the outputs of a stack. A verified,
  // executable proposal can then have zero resource rows.
  // The failed "no changes" response has no verified template and must never reach execution.
  const outputOnly =
    matches &&
    planned.changes.length === 0 &&
    (writer.releaseDeployment === true ||
      (name === STACK_NAMES.hub &&
        writer.reviewedWebhookHosts !== undefined &&
        writer.reviewedWebhookHosts === intent.parameters.WebhookHosts)) &&
    planned.template.matched !== null &&
    (await writer.cfn.executionOf(arn)) === "AVAILABLE";
  if (!matches || (planned.changes.length === 0 && !outputOnly)) {
    const undeclared =
      !matches &&
      (planned.refusals.length === 0 || planned.refusals.some((issue) => issue.code === "GATE_CHANGE_UNDECLARED"));
    if (writer.vacantCreate) {
      if (planned.stack_id === undefined) return "refused";
      const code = undeclared ? "APPLIER_CHANGE_SET_REFUSED" : "APPLIER_CHANGE_SET_FAILED";
      const failed = { arn, changeSetName, stackId: planned.stack_id, code } as const;
      // The record comes first. If the applier stops after the delete, only the record can explain the absence.
      await writer.vacantCreate.recordFailure(failed);
      return discardFailedProposal(writer.cfn, failed);
    }
    const discarded = await discardChangeSet(writer.cfn, arn, changeSetName, "applier", planned.stack_id);
    const deleted = discarded === "deleted" || discarded === "gone";
    if (undeclared) return deleted ? "undeclared" : "refused";
    // For a release, only CloudFormation's own answer "no changes" counts as unchanged.
    if (writer.releaseDeployment === true && planned.template.matched !== null) return "refused";
    return matches && deleted ? "unchanged" : "refused";
  }
  if (!(await writer.stillApproved())) {
    if (!sentOnce) await discardChangeSet(writer.cfn, arn, changeSetName, "applier", planned.stack_id);
    return "refused";
  }
  try {
    await writer.execute(arn, name);
  } catch (error) {
    if (!(error instanceof AwsError)) throw error;
    if (error.code === "ApprovalChanged") {
      if (!sentOnce) await discardChangeSet(writer.cfn, arn, changeSetName, "applier", planned.stack_id);
      return "refused";
    }
    if (
      error.service === "cloudformation" &&
      error.operation === "ExecuteChangeSet" &&
      error.status === 403 &&
      (error.code === "AccessDenied" || error.code === "AccessDeniedException")
    )
      throw new StackSendDeclined(error);
    throw error;
  }
  return "applied";
}
