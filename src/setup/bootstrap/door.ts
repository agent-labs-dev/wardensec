import { randomUUID } from "node:crypto";
import { z } from "zod";
import { AwsError } from "../../awslite/http.js";
import { collectPages } from "../../awslite/protocol.js";
import { type CloudFormationClient, cloudFormationClient } from "../../awslite/svc/cloudformation.js";
import { observedProposal } from "../../gate/create-origin.js";
import {
  AwsCallError,
  type AwsCaller,
  type CredentialSnapshot,
  LAPTOP_TIMEOUT_MS,
  runtimeAwsCaller,
  type SdkLoader,
} from "../../install/aws-call.js";
import { guardedCloudFormationSend } from "../../install/cfn-guarded-send.js";
import {
  CloudFormationOutcomeUnknown,
  CloudFormationProposalApprovalMismatch,
  cloudFormationPreEffectRefusal,
  readCloudFormationOutcome,
} from "../../install/cfn-reconciliation.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  RELEASE_FOUNDATION_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../../install/contract.js";
import { WINDOW_ACTIONS } from "../../install/deploy-window.js";
import { raiseSetupRefusal } from "../refusal.js";
import { describeOneStack } from "../stack-reads.js";
import type { WalkStackProof } from "../walk-proof.js";
import {
  type BootstrapProposalAck,
  type BootstrapReceipts,
  bootstrapProposalIntent,
  type SavedBootstrapProposal,
} from "./change-set-receipts.js";

// The bootstrap tree's door, as the account administrator; the release store and the gate run as Wardensec-Deploy.

export const BOOTSTRAP_ACTIONS = [
  ["cloudformation", "CreateChangeSet"],
  ["cloudformation", "ExecuteChangeSet"],
  // A seal's stuck rollback, continued inside a window.
  ["cloudformation", "ContinueUpdateRollback"],
  // A failed release-store or gate create, deleted so a re-run can create it.
  ["cloudformation", "DeleteStack"],
  // CloudFormation reads the gate's template as this session.
  ["s3", "PutObject"],
  ["cognito-idp", "UpdateUserPool"],
  ["route53", "ChangeResourceRecordSets"],
  // Wardensec-Deploy holds no grant at rest.
  ...WINDOW_ACTIONS,
] as const;

export const BOOTSTRAP_READ_ACTIONS = [
  ["lambda", "GetAccountSettings"],
  ["logs", "DescribeResourcePolicies"],
  ["cognito-idp", "DescribeUserPool"],
  ["route53", "ListResourceRecordSets"],
  ["route53", "GetChange"],
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "DescribeChangeSet"],
  // This install's own empty or failed stack is deleted only after every page of its resources and change sets reads
  // back nothing live and nothing running (./stack-recover.ts).
  ["cloudformation", "ListStackResources"],
  ["cloudformation", "ListChangeSets"],
  // A stack is ours only by the release's template.
  ["cloudformation", "GetTemplate"],
  // The read-back after a 412.
  ["s3", "HeadObject"],
  ["s3", "HeadBucket"],
  ["s3", "GetBucketVersioning"],
  // Genesis and the stocked releases, read before the gate moves.
  ["s3", "GetObject"],
  ["s3", "ListObjectsV2"],
  // A failed stack's first failed event, for the person's next step.
  ["cloudformation", "DescribeStackEvents"],
  // Before any write: may this session pass Wardensec-Deploy?
  ["iam", "GetRole"],
  ["iam", "ListPolicies"],
  ["iam", "SimulatePrincipalPolicy"],
  ["iam", "GetContextKeysForPrincipalPolicy"],
  // The scanner's and the console's Pod Identity associations, read back after the sign-in stack makes them.
  ["eks", "DescribePodIdentityAssociation"],
  ["eks", "ListPodIdentityAssociations"],
] as const;

/** In creation order: each needs the one before it. */
export const BOOTSTRAP_STACKS = [
  RELEASE_FOUNDATION_STACK,
  STACK_NAMES.base,
  SIGN_IN_STACK,
  BOUNDARIES_STACK,
  BASE_DEPLOY_STACK,
  RELEASE_STACK,
  STACK_NAMES.gate,
] as const;
export type BootstrapStack = (typeof BOOTSTRAP_STACKS)[number];

// The first four use the elapsed time to the next recorded proposal as a
// conservative bound. The protected stack estimates include window opening
// and stop before close. The release seal uses the store's update estimate.
const A02_EXECUTION_SECONDS: Readonly<Record<BootstrapStack, number>> = {
  [RELEASE_FOUNDATION_STACK]: 45,
  [STACK_NAMES.base]: 120,
  [SIGN_IN_STACK]: 60,
  [BOUNDARIES_STACK]: 150,
  [BASE_DEPLOY_STACK]: 90,
  [RELEASE_STACK]: 120,
  [STACK_NAMES.gate]: 180,
};

export const A02_STORE_UPDATE_ESTIMATE_MS = 240_000;

export const a02ExecutionMs = (stack: BootstrapStack | typeof APPLIER_STACK) =>
  (stack === APPLIER_STACK ? 120 : A02_EXECUTION_SECONDS[stack]) * 1000;

const A02_COLLISION_DELETE = ["cloudformation", "DeleteChangeSet"] as const;
const collisionDelete = new WeakMap<AwsCaller, AwsCaller>();
export type BootstrapProposalReads = Pick<
  CloudFormationClient,
  "describeStacks" | "describeChangeSet" | "describeStackOperations"
>;
const proposalReaders = new WeakMap<AwsCaller, BootstrapProposalReads>();

export async function bootstrapProposalObserved(
  port: { readonly aws: AwsCaller; readonly proposalReads?: BootstrapProposalReads },
  stackId: string,
  changeSetId: string,
  saved: SavedBootstrapProposal,
): Promise<boolean> {
  const reads = port.proposalReads ?? proposalReaders.get(port.aws);
  return (
    reads !== undefined &&
    (await observedProposal(reads, stackId, changeSetId, saved.request.ClientToken, saved.started).catch(() => false))
  );
}

export function bootstrapAws(opts: {
  region: string;
  loader?: SdkLoader;
  credentials?: CredentialSnapshot | undefined;
}): AwsCaller {
  const caller = runtimeAwsCaller({
    timeoutMs: LAPTOP_TIMEOUT_MS,
    ...opts,
    allow: [...BOOTSTRAP_ACTIONS, ...BOOTSTRAP_READ_ACTIONS],
  });
  collisionDelete.set(
    caller,
    runtimeAwsCaller({ timeoutMs: LAPTOP_TIMEOUT_MS, ...opts, allow: [A02_COLLISION_DELETE] }),
  );
  const credentials = opts.credentials;
  if (credentials)
    proposalReaders.set(caller, cloudFormationClient({ region: opts.region, credentials: () => credentials }));
  return caller;
}

const Made = z.object({ Id: z.string().optional(), StackId: z.string().optional() });
const AckedStacks = z.object({
  Stacks: z
    .array(
      z.object({ StackId: z.string().optional(), StackStatus: z.string().optional(), RoleARN: z.string().optional() }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
const AckedChangeSet = z.object({
  ChangeSetId: z.string().optional(),
  ChangeSetName: z.string().optional(),
  StackId: z.string().optional(),
  StackName: z.string().optional(),
  Status: z.string().optional(),
  ExecutionStatus: z.string().optional(),
  Description: z.string().optional(),
  Capabilities: z.array(z.string()).optional(),
  Tags: z.array(z.object({ Key: z.string(), Value: z.string() })).optional(),
  NotificationARNs: z.array(z.string()).optional(),
  IncludeNestedStacks: z.boolean().optional(),
  ImportExistingResources: z.boolean().optional(),
  OnStackFailure: z.string().optional(),
});

/** Why a saved proposal's outcome stayed unknown, in plain words; `changeSetId` names a failed acknowledged one. */
export class ProposalOutcomeDetail extends Error {
  override readonly name = "ProposalOutcomeDetail";
  constructor(
    message: string,
    cause?: unknown,
    readonly changeSetId?: string,
  ) {
    super(message, { cause });
  }
}

/** The plain cause of an unknown outcome: the door's own words, then an AWS error's code alone, never its message. */
export function proposalOutcomeCause(error: unknown): string | null {
  const parts: string[] = [];
  let at: unknown = error instanceof CloudFormationOutcomeUnknown ? error.cause : error;
  for (let depth = 0; depth < 4 && at !== undefined; depth++) {
    if (at instanceof ProposalOutcomeDetail) {
      parts.push(at.message);
      at = at.cause;
      continue;
    }
    const code = at instanceof Error ? (at as { code?: unknown }).code : undefined;
    if (typeof code !== "string" || !/^[A-Za-z0-9_.-]{1,64}$/.test(code)) break;
    if (at instanceof AwsCallError || at instanceof AwsError) parts.push(`AWS answered ${code}`);
    else if (/^E[A-Z]+$/.test(code)) parts.push(`the local journal answered ${code}`);
    break;
  }
  return parts.length === 0 ? null : parts.join(": ");
}
const arnId = "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}";
const namedA02 =
  /^(?:wd-bootstrap-[0-9a-f]{16}|wd-bootstrap-(?:seal|follow)-[0-9a-f]{16}(?:-[0-9]{1,3})?|wd-applier-(?:create|activate)-[0-9a-f]{32})$/;
/**
 * Deletes one change set by its exact ARN on its exact stack, through the caller that admits only DeleteChangeSet:
 * the caller has already proved, from the original CREATE receipt, that this install's own approved request made it.
 * A caller not made by bootstrapAws (a test's estate) answers the call itself.
 */
function deleteCollided(aws: AwsCaller, changeSetId: string, stackId: string, readsFrom: AwsCaller) {
  const reads = proposalReaders.get(readsFrom);
  return guardedCloudFormationSend({
    operation: "DeleteChangeSet",
    target: changeSetId,
    send: () =>
      aws.call("cloudformation", "DeleteChangeSet", { ChangeSetName: changeSetId, StackName: stackId }, z.unknown(), {
        singleAttempt: true,
      }),
    read: async () => {
      try {
        // The typed proposal reader exists only when bootstrapAws held a credential snapshot; the bootstrap
        // caller itself holds DescribeChangeSet on the same session either way, so it answers the read.
        if (reads !== undefined) await reads.describeChangeSet(changeSetId, null);
        else await readsFrom.call("cloudformation", "DescribeChangeSet", { ChangeSetName: changeSetId }, z.unknown());
        return null;
      } catch (error) {
        const code = error instanceof Error ? (error as { code?: unknown }).code : undefined;
        if (code === "ChangeSetNotFound" || code === "ChangeSetNotFoundException") return { accepted: undefined };
        throw error;
      }
    },
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  });
}

export function deleteReceiptedChangeSet(aws: AwsCaller, changeSetId: string, stackId: string) {
  return deleteCollided(collisionDelete.get(aws) ?? aws, changeSetId, stackId, aws);
}

/** The mark a refused request leaves (change-set-receipts.ts retireProposals writes the same bytes). */
const spentProposal = (intent: string, request: SavedBootstrapProposal["request"]) => ({
  operation: "CreateChangeSet",
  intent,
  request,
  preEffectRefusal: true,
});

/**
 * The attempt an approved request is on: a saved request marked spent hands on to its retry under that token.
 * A journal read that fails is thrown through `fail`, never taken as absence.
 */
function activeBootstrapAttempt(
  journal: BootstrapReceipts | undefined,
  intent: string,
  approvedStackId: string | undefined,
  stack: string,
  fail: (detail: string, cause?: unknown) => Error,
) {
  const read = <T>(get: () => T) => {
    try {
      return get();
    } catch (error) {
      if (error instanceof CloudFormationProposalApprovalMismatch) throw error;
      throw fail("the saved request could not be read from the journal", error);
    }
  };
  const retired = new Set<string>();
  let attempt = intent;
  for (;;) {
    const at = attempt;
    const saved = read(() => journal?.findProposal?.(at, approvedStackId, stack) ?? null);
    if (
      saved === null ||
      (approvedStackId === undefined && saved.request.StackName !== stack) ||
      !read(() => journal?.hasIntent?.(spentProposal(at, saved.request)))
    )
      return { attempt, saved };
    const token = saved.request.ClientToken;
    if (retired.has(token)) throw fail("the saved request's token was already retired once");
    retired.add(token);
    attempt = JSON.stringify([intent, token]);
  }
}

/**
 * Whether AWS's reply to this approved request's active attempt is kept, read locally before any window: "none"
 * only when the journal read proves it; an unreadable journal or reply is "unreadable", never absence.
 */
export function acknowledgedBootstrapProposal(
  journal: BootstrapReceipts | undefined,
  scope: { account: string; region: string; stack: string },
  request: Readonly<Record<string, unknown>>,
  approval: string,
): { state: "none" } | { state: "acknowledged"; ack: BootstrapProposalAck } | { state: "unreadable"; cause: unknown } {
  try {
    const intent = bootstrapProposalIntent({ ...scope, approval }, scope.stack, request);
    const approved = request.StackName === scope.stack ? undefined : String(request.StackName);
    const { attempt } = activeBootstrapAttempt(
      journal,
      intent,
      approved,
      scope.stack,
      (d, c) => new Error(d, { cause: c }),
    );
    const ack = journal?.findAcknowledged?.(attempt) ?? null;
    return ack === null ? { state: "none" } : { state: "acknowledged", ack };
  } catch (cause) {
    return { state: "unreadable", cause };
  }
}

/**
 * A saved CREATE request whose acknowledged stack was deleted since (an administrator's removal after a stop) is
 * spent: no stack stands under its name, and its exact stack ARN reads DELETE_COMPLETE. It is marked as a refused
 * request is, so the same approval sends a fresh one instead of adopting a stack that is gone. True when it marked it;
 * any read that does not prove that leaves the journal as it was, and an unreadable read is thrown, never absence.
 */
export async function retireDeletedCreate(
  aws: AwsCaller,
  journal: BootstrapReceipts | undefined,
  scope: { account: string; region: string; stack: string },
  request: Readonly<Record<string, unknown>>,
  approval: string,
): Promise<boolean> {
  if (request.ChangeSetType !== "CREATE" || journal?.recordIntent === undefined) return false;
  const known = acknowledgedBootstrapProposal(journal, scope, request, approval);
  if (known.state !== "acknowledged") return false;
  if ((await describeOneStack(aws, scope.stack, true, true)) !== null) return false;
  const gone = await describeOneStack(aws, known.ack.stackId, true);
  if (gone?.StackId !== known.ack.stackId || gone.StackStatus !== "DELETE_COMPLETE") return false;
  const intent = bootstrapProposalIntent({ ...scope, approval }, scope.stack, request);
  const approved = request.StackName === scope.stack ? undefined : String(request.StackName);
  const { attempt, saved } = activeBootstrapAttempt(
    journal,
    intent,
    approved,
    scope.stack,
    (detail, cause) => new Error(detail, { cause }),
  );
  if (!saved) return false;
  journal.recordIntent(spentProposal(attempt, saved.request));
  return true;
}

/** A whole-walk proposal uses the saved approved request on restart. */
export async function submitBootstrapChange(
  aws: AwsCaller,
  scope: { account: string; region: string; stack: string },
  request: Readonly<Record<string, unknown>>,
  proof: WalkStackProof,
  recovery?: {
    journal: BootstrapReceipts | undefined;
    approval: string;
    now(): number;
    sleep(ms: number): Promise<void>;
    reads?: BootstrapProposalReads;
    newToken?: () => string;
    /** Adopt an acknowledged proposal only: anything else stops before any send, as when no window is open. */
    recoverOnly?: true;
  },
): Promise<z.infer<typeof Made>> {
  const name = request.ChangeSetName;
  const update = request.ChangeSetType === "UPDATE";
  const stackPath = new RegExp(
    `^arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${scope.stack}/${arnId}$`,
  );
  if (
    ![...BOOTSTRAP_STACKS, APPLIER_STACK].some((stack) => stack === scope.stack) ||
    !/^[0-9]{12}$/.test(scope.account) ||
    !/^[a-z0-9-]+$/.test(scope.region) ||
    typeof name !== "string" ||
    !namedA02.test(name) ||
    (!update && request.ChangeSetType !== "CREATE") ||
    (request.StackName !== scope.stack && (typeof request.StackName !== "string" || !stackPath.test(request.StackName)))
  )
    throw new Error("A02: the approved stack request could not be verified. Run warden setup go again.");
  const changeSetPath = new RegExp(
    `^arn:aws:cloudformation:${scope.region}:${scope.account}:changeSet/${name}/${arnId}$`,
  );
  const journal = recovery?.journal;
  const reads = recovery?.reads ?? proposalReaders.get(aws);
  const approvedStackId = request.StackName === scope.stack ? undefined : (request.StackName as string);
  const intent = bootstrapProposalIntent({ ...scope, approval: recovery?.approval }, scope.stack, request);
  const readSaved = async ({ request: saved, started }: SavedBootstrapProposal) => {
    if (!reads) return null;
    const stacks = await collectPages((cursor) => reads.describeStacks(approvedStackId ?? saved.StackName, cursor), {
      maxPages: 2,
      maxItems: 1,
    });
    const stackId = stacks[0]?.stackId;
    if (
      !stackId ||
      !stackPath.test(stackId) ||
      (request.StackName !== scope.stack && request.StackName !== stackId) ||
      (saved.StackName !== scope.stack && saved.StackName !== stackId)
    )
      return null;
    const change = await reads.describeChangeSet(name, null, stackId);
    if (
      change.stackId !== stackId ||
      change.stackName !== scope.stack ||
      change.changeSetName !== name ||
      !changeSetPath.test(change.changeSetId) ||
      !(await observedProposal(reads, stackId, change.changeSetId, saved.ClientToken, started))
    )
      return null;
    return { accepted: { Id: change.changeSetId, StackId: stackId } };
  };
  const unknown = (detail: string, cause?: unknown, changeSetId?: string) =>
    raiseSetupRefusal(
      "CFN_OUTCOME_UNKNOWN",
      "APPROVED",
      new CloudFormationOutcomeUnknown("CreateChangeSet", name, new ProposalOutcomeDetail(detail, cause, changeSetId)),
    );
  const recover = async (saved: SavedBootstrapProposal, verify = true) => {
    let made: { Id: string; StackId: string };
    try {
      made = await readCloudFormationOutcome({
        operation: "CreateChangeSet",
        target: name,
        sleep: recovery?.sleep ?? (() => Promise.resolve()),
        read: () => readSaved(saved),
      });
    } catch (error) {
      if (!(error instanceof CloudFormationOutcomeUnknown)) throw error;
      throw unknown(
        reads === undefined
          ? "no reply was saved and this session holds no reader for the request's own events"
          : "no reply was saved and the request's acceptance was not read back from its events",
        error.cause,
      );
    }
    if (verify) proof(saved.request);
    return made;
  };
  // AWS's own reply to the saved request, kept when it came: adopted only if the stack and change set read back as it
  // through this caller, unexecuted and holding exactly what was sent.
  const adopt = async (saved: SavedBootstrapProposal, ack: BootstrapProposalAck) => {
    const sent = saved.request;
    if (
      ack.clientToken !== sent.ClientToken ||
      !changeSetPath.test(ack.changeSetId) ||
      !stackPath.test(ack.stackId) ||
      (approvedStackId !== undefined && ack.stackId !== approvedStackId) ||
      (sent.StackName !== scope.stack && sent.StackName !== ack.stackId)
    )
      throw unknown("the saved reply does not name this request's change set and stack");
    let stacks: z.infer<typeof AckedStacks>;
    try {
      stacks = await aws.call("cloudformation", "DescribeStacks", { StackName: ack.stackId }, AckedStacks);
    } catch (error) {
      throw unknown("the acknowledged stack could not be read", error);
    }
    const shell = stacks.Stacks?.[0];
    if (
      stacks.Stacks?.length !== 1 ||
      stacks.NextToken !== undefined ||
      shell?.StackId !== ack.stackId ||
      (!update && shell.StackStatus !== "REVIEW_IN_PROGRESS") ||
      ((!update || typeof sent.RoleARN === "string") && (shell.RoleARN ?? undefined) !== sent.RoleARN)
    )
      throw unknown("the acknowledged stack is not the unexecuted shell under the approved role");
    let held: z.infer<typeof AckedChangeSet>;
    try {
      held = await aws.call(
        "cloudformation",
        "DescribeChangeSet",
        { ChangeSetName: ack.changeSetId, StackName: ack.stackId },
        AckedChangeSet,
      );
    } catch (error) {
      throw unknown("the acknowledged change set could not be read", error);
    }
    const same = (a: readonly string[] = [], b: readonly string[] = []) =>
      a.length === b.length && new Set(a).size === a.length && a.every((v) => b.includes(v));
    const tags = (rows: unknown) =>
      Array.isArray(rows) ? rows.map((t: { Key?: unknown; Value?: unknown }) => `${t.Key}=${t.Value}`) : [];
    if (
      held.ChangeSetId !== ack.changeSetId ||
      held.ChangeSetName !== name ||
      held.StackId !== ack.stackId ||
      held.StackName !== scope.stack ||
      (held.Description ?? "") !== (typeof sent.Description === "string" ? sent.Description : "") ||
      !same(held.Capabilities, Array.isArray(sent.Capabilities) ? (sent.Capabilities as string[]) : []) ||
      !same(tags(held.Tags), tags(sent.Tags)) ||
      (held.NotificationARNs ?? []).length > 0 ||
      held.IncludeNestedStacks === true ||
      held.ImportExistingResources === true ||
      (held.OnStackFailure !== undefined && held.OnStackFailure !== "ROLLBACK")
    )
      throw unknown("the change set read back is not exactly the acknowledged request");
    if (held.Status === "FAILED") throw unknown("the acknowledged change set failed", undefined, ack.changeSetId);
    const executable = held.Status === "CREATE_COMPLETE" && held.ExecutionStatus === "AVAILABLE";
    const pending =
      (held.Status === "CREATE_PENDING" || held.Status === "CREATE_IN_PROGRESS") &&
      (held.ExecutionStatus ?? "UNAVAILABLE") === "UNAVAILABLE";
    if (!executable && !pending)
      throw unknown(
        `the acknowledged change set is ${held.Status ?? "unread"} and ${held.ExecutionStatus ?? "unread"}, not executable`,
      );
    proof(sent);
    return { Id: ack.changeSetId, StackId: ack.stackId };
  };
  let attempt = intent;
  const settle = (saved: SavedBootstrapProposal) => {
    let ack: BootstrapProposalAck | null;
    try {
      ack = journal?.findAcknowledged?.(attempt) ?? null;
    } catch (error) {
      throw unknown("the saved reply to this request could not be read", error);
    }
    if (ack !== null) return adopt(saved, ack);
    if (recovery?.recoverOnly) throw unknown("no reply to this request is saved, and no window is open to send it");
    return recover(saved);
  };
  const refusal = (request: SavedBootstrapProposal["request"]) => spentProposal(attempt, request);
  const findSaved = () => {
    try {
      return journal?.findProposal?.(attempt, approvedStackId, scope.stack);
    } catch (error) {
      if (error instanceof CloudFormationProposalApprovalMismatch) throw error;
      throw unknown("the saved request could not be read from the journal", error);
    }
  };
  const active = activeBootstrapAttempt(journal, intent, approvedStackId, scope.stack, unknown);
  attempt = active.attempt;
  const existing = active.saved;
  if (existing) return settle(existing);
  if (recovery?.recoverOnly) throw unknown("no saved request matches this approval, and no window is open to send it");

  if (journal?.claimProposal && !update) {
    const live = await describeOneStack(aws, scope.stack, true, true);
    if (live !== null) throw unknown("no saved request matches this approval, and a review shell already exists");
  }

  let sentToken: string | undefined;
  const create = async (StackName: string) => {
    const input = { ...request, StackName, ClientToken: (recovery?.newToken ?? randomUUID)() };
    const saved = { request: input, started: recovery?.now() ?? Date.now() };
    if (journal?.claimProposal?.(attempt, saved) === false) {
      const held = findSaved();
      if (!held) throw unknown("another attempt claimed this request and its saved copy could not be read");
      return settle(held);
    }
    sentToken = input.ClientToken;
    try {
      return await guardedCloudFormationSend({
        operation: "CreateChangeSet",
        target: name,
        send: () => {
          proof(input);
          return aws.call("cloudformation", "CreateChangeSet", input, Made, { singleAttempt: true });
        },
        read: () => readSaved(saved),
        sleep: recovery?.sleep ?? (() => Promise.resolve()),
      });
    } catch (error) {
      if (error instanceof AwsCallError && ["AlreadyExists", "AlreadyExistsException"].includes(error.code))
        throw unknown("CloudFormation already holds a change set of this name", error);
      if (cloudFormationPreEffectRefusal(error)) {
        try {
          journal?.recordIntent?.(refusal(saved.request));
        } catch (receiptError) {
          throw unknown("the refused request could not be marked spent", receiptError);
        }
      }
      throw error;
    }
  };
  const stackName = request.StackName as string;
  const expected = stackPath.test(stackName) ? stackName : null;
  const own = await create(stackName);
  if (
    !own.Id ||
    !changeSetPath.test(own.Id) ||
    !own.StackId ||
    !stackPath.test(own.StackId) ||
    (expected !== null && own.StackId !== expected)
  )
    throw new Error("A02: AWS did not return the approved stack identity. Run warden setup go again.");
  if (sentToken !== undefined) {
    // Kept before any wait: a later session adopts this exact change set from it instead of re-proving acceptance.
    try {
      journal?.acknowledgeProposal?.(attempt, { clientToken: sentToken, changeSetId: own.Id, stackId: own.StackId });
    } catch (error) {
      throw unknown("AWS's reply to this request could not be kept", error);
    }
  }
  return own;
}
