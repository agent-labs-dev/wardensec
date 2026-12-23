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

export interface StackWriter {
  readonly reviewedWebhookHosts?: string;
  readonly deployRoleArn?: string;
  readonly cfn: CfnPort;
  readonly clock: Clock;
  readonly artifactRegion: string;
  readonly proposalNonce?: Buffer;
  readonly newProposalNonce?: Random;
  readonly reconcileVacantCreate?: (input: CreateChangeSetInput) => Promise<{ arn: string; stackId: string }>;
  readonly stillApproved: () => Promise<boolean>;
  readonly execute: (changeSetArn: string, stackName: string) => Promise<void>;
}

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

/** Only called after the signed path has claimed a verified intent for this stack. */
export async function applyVerifiedStack(
  writer: StackWriter,
  intent: DeploymentIntent,
  artifact: StackArtifact,
  neverReplace: readonly string[],
  acceptChanges?: (rows: readonly ChangeLine[], evidence: CfnPlanResult) => boolean,
  consumeRefusal?: () => Promise<void>,
): Promise<"applied" | "unchanged" | "refused"> {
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
    deleteChangeSet: (arn) =>
      guardedCloudFormationSend({
        operation: "DeleteChangeSet",
        target: arn,
        send: () => writer.cfn.deleteChangeSet(arn),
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
          writer.reconcileVacantCreate &&
          input.ChangeSetType === "CREATE" &&
          (ambiguousCloudFormationReply(error) || error instanceof CloudFormationOutcomeUnknown)
        )
          return writer.reconcileVacantCreate(input);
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
  const matches = planned.refusals.length === 0 && (acceptChanges?.(planned.changes, planned) ?? true);
  // WebhookHosts changes only a hub output. A verified, executable proposal can have zero resource rows.
  // The failed "no changes" response has no verified template and must never reach execution.
  const outputOnly =
    matches &&
    planned.changes.length === 0 &&
    name === STACK_NAMES.hub &&
    writer.reviewedWebhookHosts !== undefined &&
    writer.reviewedWebhookHosts === intent.parameters.WebhookHosts &&
    planned.template.matched !== null &&
    (await writer.cfn.executionOf(arn)) === "AVAILABLE";
  if (!matches || (planned.changes.length === 0 && !outputOnly)) {
    if (
      !matches &&
      (planned.refusals.length === 0 || planned.refusals.some((issue) => issue.code === "GATE_CHANGE_UNDECLARED"))
    )
      await consumeRefusal?.();
    const discarded = await discardChangeSet(writer.cfn, arn, changeSetName, "applier");
    return matches && (discarded === "deleted" || discarded === "gone") ? "unchanged" : "refused";
  }
  if (!(await writer.stillApproved())) {
    await discardChangeSet(writer.cfn, arn, changeSetName, "applier");
    return "refused";
  }
  try {
    await writer.execute(arn, name);
  } catch (error) {
    if (!(error instanceof AwsError)) throw error;
    if (error.code === "ApprovalChanged") {
      await discardChangeSet(writer.cfn, arn, changeSetName, "applier");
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
