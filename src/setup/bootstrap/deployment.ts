import { createHash, randomUUID } from "node:crypto";
import { z } from "zod";
import { ACCOUNT, isSha256, REGION } from "../../authority/kernel/kinds/read.js";
import { AwsError } from "../../awslite/http.js";
import { collectPages } from "../../awslite/protocol.js";
import { StackDoesNotExist } from "../../awslite/query.js";
import type { Credentials } from "../../awslite/sigv4.js";
import {
  type ChangeSetDescription,
  type CloudFormationClient,
  cloudFormationClient,
  PERMISSIVE_STACK_POLICY,
} from "../../awslite/svc/cloudformation.js";
import { firstChangeSetToken, observedProposal } from "../../gate/create-origin.js";
import { preGenesisStacks } from "../../gate/mode.js";
import { AwsCallError, type AwsCaller, runtimeAwsCaller, type SdkLoader } from "../../install/aws-call.js";
import { guardedCloudFormationSend } from "../../install/cfn-guarded-send.js";
import {
  ambiguousCloudFormationReply,
  CloudFormationOutcomeUnknown,
  CloudFormationProposalApprovalMismatch,
  cloudFormationPreEffectRefusal,
  readCloudFormationOutcome,
  reconcileRecordedCloudFormationRequest,
} from "../../install/cfn-reconciliation.js";
import { isPinnedS3Version, STACK_NAMES } from "../../install/contract.js";
import type { WindowClosure } from "../../install/deploy-window.js";
import { SetupWindowSessionEnded } from "../../install/deploy-window-caller.js";
import { deploymentTemplateLocation } from "../../install/deployment-intent.js";
import { memberAuditName } from "../../install/regional-audit.js";
import { deployRoleArnOf, serialRunId } from "../../install/serial-window-authority.js";
import type { AdministratorDoor } from "../doors.js";
import type { Ledger, LocalStackOps } from "../gate-client.js";
import { raiseSetupRefusal } from "../refusal.js";
import { MAX_INSTALLER_WINDOW_SECONDS } from "../session.js";
import type { WalkStackProof } from "../walk-proof.js";
import {
  type BootstrapProposalAck,
  type BootstrapReceipts,
  bootstrapMutationReceipt,
  bootstrapProposalIntent,
  type SavedBootstrapProposal,
} from "./change-set-receipts.js";
import { ProposalOutcomeDetail } from "./door.js";
import type { SerialSetupApproval } from "./serial-window.js";
import { receiptOwnership, recoverOwnedEmptyOrFailedStack } from "./stack-recover.js";

export interface BootstrapSessionWindow {
  readonly issuedAt: number;
  readonly deadline: number;
}

type BootstrapReads = Pick<CloudFormationClient, "describeStackOperations" | "describeChangeSet" | "describeStacks"> &
  Partial<Pick<CloudFormationClient, "describeStackEvents" | "getTemplate">>;

/** These reads use the approved setup session, separately from the standing installer. */
export function approvedBootstrapReads(region: string, snapshot: Credentials): BootstrapReads {
  return cloudFormationClient({ region, credentials: () => snapshot });
}

export interface BootstrapSource {
  readonly sharedReads?: AwsCaller;
  readonly sharedDetails?: import("./shared-details.js").Details;
  readonly credentialDigest?: string;
  readonly expiresAt?: number;
  readonly serialExecution?: string;
  /** Read the fresh role using the approved administrator, even before a resumed run opens a lease. */
  readonly serialReadback?: AdministratorDoor["window"];
  readonly serialWindow?: (install: string, approval: SerialSetupApproval) => Promise<AdministratorDoor["window"]>;
  readonly closure?: (journalDir: string) => WindowClosure;
  /** The administrator's own bootstrap door in one Region: it may delete this install's proven empty stack. */
  readonly recoverShells?: (region: string) => AwsCaller;
  readonly recoverReservation?: (install: string, session: string, receipt: (lines: string[]) => void) => Promise<void>;
  readonly aws: AwsCaller;
  readonly window: AdministratorDoor["window"];
  readonly issuedAt: number;
  readonly deploymentReads?: (region: string) => BootstrapReads;
}

export interface BootstrapDeploymentScope {
  readonly deployRoleSuffix?: "V2";
  readonly newToken?: () => string;
  readonly account: string;
  readonly homeRegion: string;
  readonly region: string;
  readonly installId: string;
  readonly hosting: "eks" | "ecs";
  readonly stack: string;
  readonly name: string;
  readonly plannedStackId?: string | null;
  readonly approval?: string;
  readonly changeSetType?: "CREATE" | "UPDATE";
  readonly walkProof?: WalkStackProof;
  readonly proposalJournal?: Pick<
    BootstrapReceipts,
    | "findProposal"
    | "claimProposal"
    | "recordProposal"
    | "proposalStarted"
    | "record"
    | "find"
    | "forStack"
    | "acknowledgeProposal"
    | "findAcknowledged"
    | "findKept"
    | "keptReplies"
  >;
  readonly claimMutation?: (request: Readonly<Record<string, unknown>>) => boolean;
  readonly hasMutationReceipt?: (request: Readonly<Record<string, unknown>>) => boolean;
  readonly discardRejectedMutation?: (request: Readonly<Record<string, unknown>>) => void;
  readonly acknowledgeMutation?: (request: Readonly<Record<string, unknown>>) => void;
  readonly templateSha256: string;
  readonly templateVersion: string;
  readonly windowSeconds: number;
  readonly session: BootstrapSessionWindow;
}

const GenerationParameter = z.array(
  z.object({
    ParameterKey: z.string(),
    ParameterValue: z.string().optional(),
    UsePreviousValue: z.boolean().optional(),
  }),
);
const ChangeSetOut = z.object({ Id: z.string().optional(), StackId: z.string().optional() });
const SessionOut = z.object({
  AssumedRoleUser: z.object({ Arn: z.string() }),
  Credentials: z.object({
    AccessKeyId: z.string(),
    SecretAccessKey: z.string(),
    SessionToken: z.string(),
    Expiration: z.date(),
  }),
});

// STS is the approved source's caller, separate from the scoped CloudFormation door.
function issueRole(issuer: AwsCaller, request: Readonly<Record<string, unknown>>) {
  return issuer.call("sts", "AssumeRole", request, SessionOut);
}

/** Same scoped role and source identity as the launcher. Only an already approved source can issue it. */
export async function assumeSetupInstaller(
  source: BootstrapSource,
  arn: string,
  account: string,
  now: number,
  deadline: number | null,
) {
  const partition = arn.split(":")[1];
  const sessionName = `wardensec-install-${Math.floor(now / 1000)}`;
  const identity = arn
    .split("/")
    .at(-1)
    ?.replace(/[^A-Za-z0-9_+=,.@-]/g, "")
    .slice(0, 64);
  if (
    !identity ||
    !partition ||
    !arn.startsWith(`arn:${partition}:`) ||
    arn.split(":")[4] !== account ||
    !source.expiresAt ||
    now >= source.expiresAt ||
    (deadline !== null && deadline <= now)
  )
    throw new Error("The approved source expired.");
  const assume = (inherited: boolean) =>
    issueRole(source.aws, {
      RoleArn: `arn:${partition}:iam::${account}:role/Wardensec-Installer`,
      RoleSessionName: sessionName,
      DurationSeconds: deadline === null ? 3600 : Math.max(900, Math.ceil((deadline - now) / 1000)),
      ...(inherited ? {} : { SourceIdentity: identity }),
    });
  const inherited = arn.includes(":assumed-role/");
  const issued = await assume(inherited).catch((error: unknown) => {
    if (inherited && error instanceof AwsCallError && error.code === "AccessDenied") return assume(false);
    throw error;
  });
  const expected = `arn:${partition}:sts::${account}:assumed-role/Wardensec-Installer/${sessionName}`;
  const { AccessKeyId, SecretAccessKey, SessionToken, Expiration } = issued.Credentials;
  if (
    issued.AssumedRoleUser.Arn !== expected ||
    Expiration.getTime() <= now ||
    !AccessKeyId ||
    !SecretAccessKey ||
    !SessionToken
  )
    throw new Error("The scoped installer session could not be verified.");
  return {
    expected,
    expiresAt: Expiration,
    snapshot: {
      accessKeyId: AccessKeyId,
      secretAccessKey: SecretAccessKey,
      sessionToken: SessionToken,
      expiration: Expiration,
    },
  };
}

export const BOOTSTRAP_DEPLOYMENT_WRITES = [
  ["cloudformation", "CreateChangeSet"],
  ["cloudformation", "ExecuteChangeSet"],
  ["cloudformation", "DeleteChangeSet"],
  ["cloudformation", "UpdateTerminationProtection"],
  ["cloudformation", "GetStackPolicy"],
  ["cloudformation", "SetStackPolicy"],
] as const;

export const BOOTSTRAP_DEPLOYMENT_ROLE = "Wardensec-BootstrapDeployment";
const SESSION_POLICY_MAX = 2048;

function deploymentScope(scope: BootstrapDeploymentScope) {
  const stacks = preGenesisStacks(scope.hosting === "ecs").map((key) => STACK_NAMES[key as keyof typeof STACK_NAMES]);
  const ordinary = stacks.includes(scope.stack as (typeof stacks)[number]);
  const expectedRegion = scope.stack === STACK_NAMES.hubGlobal ? "us-east-1" : scope.homeRegion;
  const expires = scope.session.deadline;
  if (
    !ACCOUNT.test(scope.account) ||
    !REGION.test(scope.homeRegion) ||
    !REGION.test(scope.region) ||
    !/^[a-z2-7]{8}$/.test(scope.installId) ||
    !(ordinary
      ? scope.region === expectedRegion
      : scope.region !== scope.homeRegion && scope.stack === memberAuditName(scope.region)) ||
    !/^wardensec-[a-z0-9]+-[0-9]+-[0-9a-f]{12}$/.test(scope.name) ||
    !isSha256(scope.templateSha256) ||
    !isPinnedS3Version(scope.templateVersion) ||
    !sessionCovers(scope.session, scope.session.issuedAt, scope.windowSeconds) ||
    !Number.isFinite(new Date(expires).getTime()) ||
    expires <= scope.session.issuedAt
  ) {
    throw new Error("invalid approved bootstrap deployment scope");
  }
  const artifact = deploymentTemplateLocation({
    account: scope.account,
    installId: scope.installId,
    storeRegion: scope.homeRegion,
    stack: scope.stack,
    sha256: scope.templateSha256,
    version: scope.templateVersion,
  });
  const stackPath = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${scope.stack}/`;
  const exact = scope.changeSetType === "UPDATE" ? scope.plannedStackId : undefined;
  if (
    scope.changeSetType === "UPDATE" &&
    (!exact?.startsWith(stackPath) || !/^[0-9a-f-]{36}$/.test(exact.slice(stackPath.length)))
  )
    throw new Error("invalid update stack identity in the approved bootstrap scope");
  return {
    expires,
    artifact,
    role: deployRoleArnOf({ ...scope, partition: "aws" }),
    stackPath,
    stackResource: exact ?? `${stackPath}*`,
    changeSetPath: `arn:aws:cloudformation:${scope.region}:${scope.account}:changeSet/${scope.name}/`,
  };
}

/** Scope down the setup session to the reviewed stack, artifact, change-set name and deadline. */
export function bootstrapDeploymentPolicy(scope: BootstrapDeploymentScope) {
  const pin = deploymentScope(scope);
  // Regional stack ARNs repeat the Region in their names. Omit redundant zero
  // milliseconds on their five identical deadlines to stay within the STS limit.
  const deadlineIso = new Date(pin.expires).toISOString();
  const DateLessThan = {
    "aws:CurrentTime":
      scope.stack === memberAuditName(scope.region) ? deadlineIso.replace(/\.000Z$/, "Z") : deadlineIso,
  };
  const update = scope.changeSetType === "UPDATE";
  // An exact stack ARN needs more space in STS's 2,048-character policy. Apply the same deadline once and deny missing time.
  const time = update ? {} : { DateLessThan };
  const deadline = update
    ? [
        {
          Effect: "Deny",
          Action: "*",
          Resource: "*",
          Condition: { DateGreaterThanIfExists: { "aws:CurrentTime": new Date(pin.expires - 1).toISOString() } },
        },
      ]
    : [];
  const changes = { "cloudformation:ChangeSetName": scope.name };
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Effect: "Allow",
        Action: "cloudformation:CreateChangeSet",
        Resource: pin.stackResource,
        Condition: {
          ...time,
          StringEquals: changes,
          StringLike: {
            "cloudformation:TemplateUrl": `${pin.artifact.url.split("?", 1)[0]}?versionId=*`,
          },
          ArnEquals: { "cloudformation:RoleArn": pin.role },
          Null: { "cloudformation:TemplateUrl": "false", "cloudformation:ImportResourceTypes": "true" },
        },
      },
      {
        Effect: "Allow",
        Action: ["cloudformation:ExecuteChangeSet", "cloudformation:DeleteChangeSet"],
        Resource: pin.stackResource,
        Condition: { ...time, StringEquals: changes },
      },
      {
        Effect: "Allow",
        Action: [
          "cloudformation:UpdateTerminationProtection",
          "cloudformation:GetStackPolicy",
          "cloudformation:SetStackPolicy",
        ],
        Resource: pin.stackResource,
        ...(update ? {} : { Condition: time }),
      },
      {
        Effect: "Allow",
        Action: "iam:PassRole",
        Resource: pin.role,
        Condition: { ...time, StringEquals: { "iam:PassedToService": "cloudformation.amazonaws.com" } },
      },
      {
        Effect: "Allow",
        Action: ["s3:GetObject", "s3:GetObjectVersion"],
        Resource: `arn:aws:s3:::${pin.artifact.bucket}/${pin.artifact.key}`,
        ...(update ? {} : { Condition: time }),
      },
      ...deadline,
    ],
  };
}

/** Issue through the person's approved source, with the exact approval deadline inside the AWS session policy. */
export async function issueBootstrapStackOps(deps: {
  /** The approved source: its issuer of the scoped session, its window, and its door for this install's own shells. */
  source: Pick<BootstrapSource, "aws" | "window" | "recoverShells" | "expiresAt" | "serialWindow">;
  scope: BootstrapDeploymentScope;
  readLedger: () => Promise<Ledger>;
  now: () => number;
  loader?: SdkLoader;
  reads?: BootstrapReads;
}): Promise<LocalStackOps | null> {
  if ((await deps.readLedger()) !== "pre_genesis") return null;
  // STS states Expiration in whole seconds, rounded down. A deadline with a fraction of a second (an approved
  // source file's time plus the window) would read as a session that ends before it, so hold it to the second.
  const scope = {
    ...deps.scope,
    session: { ...deps.scope.session, deadline: Math.floor(deps.scope.session.deadline / 1000) * 1000 },
  };
  // The bootstrap window can end while the installer's AWS credentials still work.
  const covered = (at: number) => {
    if (at >= scope.session.deadline && sessionCovers(scope.session, scope.session.issuedAt, scope.windowSeconds))
      throw new SetupWindowSessionEnded(0, "The approved setup session expired before this step could start.");
    return sessionCovers(scope.session, at, scope.windowSeconds);
  };
  const now = deps.now();
  if (!covered(now)) return null;
  const Policy = JSON.stringify(bootstrapDeploymentPolicy(scope));
  if (Policy.length > SESSION_POLICY_MAX) return null;
  let window = deps.source.window;
  if (scope.deployRoleSuffix === "V2") {
    const plan = scope.approval;
    const expires = deps.source.expiresAt;
    if (!plan || expires === undefined || !deps.source.serialWindow || expires < scope.session.deadline) return null;
    window = await deps.source.serialWindow(scope.installId, {
      run: serialRunId(plan),
      plan,
      identity: plan,
      recoverExpired: true,
      async verify() {
        if (
          (await deps.readLedger()) !== "pre_genesis" ||
          !sessionCovers(scope.session, deps.now(), scope.windowSeconds)
        )
          throw new Error("The approved setup session or founding record changed.");
        return { issued: scope.session.issuedAt, expires, approvalExpires: scope.session.deadline };
      },
    });
  }
  const RoleSessionName = `wd-bootstrap-${scope.templateSha256.slice(0, 16)}`;
  const session = await issueRole(deps.source.aws, {
    RoleArn: `arn:aws:iam::${scope.account}:role/${BOOTSTRAP_DEPLOYMENT_ROLE}`,
    RoleSessionName,
    ExternalId: scope.installId,
    DurationSeconds: Math.max(900, Math.ceil((scope.session.deadline - now) / 1000)),
    Policy,
  });
  if (
    session.AssumedRoleUser.Arn !==
      `arn:aws:sts::${scope.account}:assumed-role/${BOOTSTRAP_DEPLOYMENT_ROLE}/${RoleSessionName}` ||
    session.Credentials.Expiration.getTime() < scope.session.deadline ||
    !covered(deps.now())
  )
    return null;
  const aws = runtimeAwsCaller({
    region: scope.region,
    credentials: {
      accessKeyId: session.Credentials.AccessKeyId,
      secretAccessKey: session.Credentials.SecretAccessKey,
      sessionToken: session.Credentials.SessionToken,
    },
    allow: BOOTSTRAP_DEPLOYMENT_WRITES,
    loader: deps.loader,
  });
  return bootstrapStackOps(
    { aws, window },
    scope,
    deps.readLedger,
    deps.now,
    deps.reads,
    deps.source.recoverShells?.(scope.region),
  );
}

/** The setup session's deployment writes, with a fresh founding-record check at each mutation. */
export function bootstrapStackOps(
  door: Pick<AdministratorDoor, "aws" | "window">,
  scope: BootstrapDeploymentScope,
  readLedger: () => Promise<Ledger>,
  now: () => number,
  reads?: BootstrapReads,
  /** The administrator's own bootstrap door in this Region, which clears this install's proven empty stack. */
  shells?: AwsCaller,
): LocalStackOps {
  const pin = deploymentScope(scope);
  function refused(action: string, code: string): never {
    throw new AwsCallError("cloudformation", action, code, null, "The approved bootstrap deployment is closed.");
  }
  function checkTime(action: string) {
    const time = now();
    if (!Number.isFinite(time) || time < scope.session.issuedAt || time >= pin.expires) {
      refused(action, raiseSetupRefusal("BOOTSTRAP_APPROVAL_EXPIRED", "APPROVED"));
    }
  }
  async function check(action: string, region: string) {
    checkTime(action);
    if (region !== scope.region) refused(action, raiseSetupRefusal("BOOTSTRAP_DEPLOYMENT_OUTSIDE_PLAN", "APPROVED"));
    if ((await readLedger()) !== "pre_genesis")
      refused(action, raiseSetupRefusal("BOOTSTRAP_FOUNDING_CLOSED", "APPROVED"));
    checkTime(action);
  }
  const owns = (value: string, prefix: string) =>
    value.startsWith(prefix) && /^[0-9a-f-]{36}$/.test(value.slice(prefix.length));
  // `adopted`: taken from a kept reply, which read back under the approved role; it must still read so at execute.
  // `create`: a CREATE change set, which runs only on its review shell.
  let executable: { changeSetId: string; stackId: string; adopted: boolean; create: boolean } | null = null;
  const missingChangeSet = (error: unknown): boolean =>
    error !== null &&
    typeof error === "object" &&
    "code" in error &&
    (error.code === "ChangeSetNotFound" || error.code === "ChangeSetNotFoundException");

  const mutationReceipt = (operation: string, request: Readonly<Record<string, unknown>>) =>
    bootstrapMutationReceipt(scope, operation, request);

  async function configurationWrite(
    operation: "DeleteChangeSet" | "SetStackPolicy" | "UpdateTerminationProtection",
    target: string,
    request: Readonly<Record<string, unknown>>,
    send: () => Promise<unknown>,
    observed: () => Promise<boolean>,
  ): Promise<void> {
    const receipt = mutationReceipt(operation, request);
    const first = scope.claimMutation?.(receipt);
    if (first !== false) {
      let acknowledged = false;
      try {
        await send();
        acknowledged = true;
      } catch (error) {
        if (!ambiguousCloudFormationReply(error)) {
          if (first === true && cloudFormationPreEffectRefusal(error)) {
            try {
              scope.discardRejectedMutation?.(receipt);
            } catch {
              // Preserve the provider's refusal. A receipt that cannot be released still prevents another send.
            }
          }
          throw error;
        }
      }
      if (acknowledged) {
        try {
          scope.acknowledgeMutation?.(receipt);
        } catch (error) {
          throw raiseSetupRefusal(
            "CFN_OUTCOME_UNKNOWN",
            "APPROVED",
            new CloudFormationOutcomeUnknown(operation, target, error),
          );
        }
        return;
      }
    }
    await readCloudFormationOutcome({
      operation,
      target,
      sleep: (ms) => door.window.sleep(ms),
      async read() {
        return (await observed()) ? { accepted: undefined } : null;
      },
    });
  }

  function deleteRecordedProposal(changeSetId: string, stackId: string, region: string): Promise<void> {
    const request = { ChangeSetName: changeSetId, StackName: stackId };
    return configurationWrite(
      "DeleteChangeSet",
      changeSetId,
      request,
      () => door.aws.call("cloudformation", "DeleteChangeSet", request, z.unknown(), { region, singleAttempt: true }),
      async () => {
        if (!reads) return false;
        try {
          await reads.describeChangeSet(changeSetId, null);
          return false;
        } catch (error) {
          if (missingChangeSet(error)) return true;
          throw error;
        }
      },
    );
  }

  const unknownProposal = (detail: string, cause?: unknown) =>
    raiseSetupRefusal(
      "CFN_OUTCOME_UNKNOWN",
      "APPROVED",
      new CloudFormationOutcomeUnknown("CreateChangeSet", scope.name, new ProposalOutcomeDetail(detail, cause)),
    );

  /** The older receipt of one token, read strictly: a kept receipt that cannot be read stops unknown. */
  function keptReceipt(token: string) {
    const journal = scope.proposalJournal;
    try {
      return (
        (journal?.findKept
          ? journal.findKept(scope.stack, scope.name, token)
          : journal?.find(scope.stack, scope.name, token)) ?? null
      );
    } catch (error) {
      throw unknownProposal("the saved reply to this request could not be read", error);
    }
  }

  /** Whether an acknowledged terminal cleanup retired this exact change set on this exact stack. */
  const retiredByCleanup = (reply: { changeSetId: string; stackId: string }) =>
    scope.hasMutationReceipt?.({
      ...mutationReceipt("DeleteChangeSet", { ChangeSetName: reply.changeSetId, StackName: reply.stackId }),
      terminalCleanup: true,
      outcome: "acknowledged",
    }) === true;

  /** The write-once key of AWS's reply: the attempt for its own token, a separate one for its replacement. */
  const replyKey = (attempt: string, token: string, savedToken: string) =>
    token === savedToken ? attempt : JSON.stringify([attempt, "replacement", token]);

  /** `reply` names the write-once key when `made` is AWS's own reply; a recovered acceptance keeps no reply. */
  function acknowledgeProposal(
    clientToken: unknown,
    made: z.infer<typeof ChangeSetOut>,
    reply?: string,
  ): z.infer<typeof ChangeSetOut> {
    if (
      typeof clientToken === "string" &&
      made.Id &&
      made.StackId &&
      owns(made.Id, pin.changeSetPath) &&
      owns(made.StackId, pin.stackPath)
    ) {
      if (reply !== undefined) {
        // Kept first and never replaced: a different second reply stops here, before the receipt below.
        try {
          scope.proposalJournal?.acknowledgeProposal?.(reply, {
            clientToken,
            changeSetId: made.Id,
            stackId: made.StackId,
          });
        } catch (error) {
          throw unknownProposal("AWS's reply to this request could not be kept", error);
        }
      }
      try {
        scope.proposalJournal?.record({
          stack: scope.stack,
          name: scope.name,
          token: clientToken,
          changeSetId: made.Id,
          stackId: made.StackId,
        });
      } catch (error) {
        throw raiseSetupRefusal(
          "CFN_OUTCOME_UNKNOWN",
          "APPROVED",
          new CloudFormationOutcomeUnknown("CreateChangeSet", scope.name, error),
        );
      }
    }
    return made;
  }

  const deniedRead = (error: unknown): boolean =>
    (error instanceof AwsError && (error.kind === "denied" || error.status === 403)) ||
    (error instanceof Error && (error as { httpStatus?: number }).httpStatus === 403);

  const pairsOf = (rows: readonly { ParameterKey: string; ParameterValue?: unknown }[]): Set<string> | null => {
    const out = new Set<string>();
    for (const row of rows) {
      if (typeof row.ParameterValue !== "string") return null;
      const key = `${row.ParameterKey}=${row.ParameterValue}`;
      if (out.has(key)) return null;
      out.add(key);
    }
    return out;
  };

  const plainFailureMode = (held: ChangeSetDescription): boolean =>
    held.importExistingResources !== true && (held.onStackFailure ?? "ROLLBACK") === "ROLLBACK";

  /** Unique typed key/value pairs; null for a repeated key or a row that is not a string pair. */
  const tagsOf = (rows: unknown): Map<string, string> | null => {
    if (!Array.isArray(rows)) return null;
    const out = new Map<string, string>();
    for (const row of rows as { Key?: unknown; Value?: unknown }[]) {
      if (typeof row?.Key !== "string" || typeof row.Value !== "string" || out.has(row.Key)) return null;
      out.set(row.Key, row.Value);
    }
    return out;
  };
  const sameTags = (held: unknown, sent: unknown): boolean => {
    const got = tagsOf(held);
    const want = tagsOf(sent ?? []);
    return got !== null && want !== null && got.size === want.size && [...want].every(([k, v]) => got.get(k) === v);
  };
  const sameCapabilities = (held: unknown, sent: unknown): boolean => {
    const want = new Set(Array.isArray(sent) ? sent : []);
    return (
      Array.isArray(held) &&
      new Set(held).size === held.length &&
      held.length === want.size &&
      held.every((c) => want.has(c))
    );
  };

  /** Why the read-back shell and change set are not exactly the acknowledged request, or null when they are. */
  function acknowledgedMismatch(
    stack: { stackStatus?: string | null; roleArn?: string | null },
    held: ChangeSetDescription,
    request: SavedBootstrapProposal["request"],
  ): string | null {
    const create = request.ChangeSetType === "CREATE";
    if (create && stack.stackStatus !== "REVIEW_IN_PROGRESS") return "the acknowledged stack is not the review shell";
    if (typeof request.RoleARN !== "string" || stack.roleArn !== request.RoleARN)
      return "the acknowledged stack is not under the approved role";
    if (!Array.isArray(held.parameters) || !Array.isArray(held.notificationArns))
      return "the change set read back is incomplete";
    const wanted = pairsOf((request.Parameters as { ParameterKey: string; ParameterValue?: unknown }[]) ?? []);
    const heldParams = pairsOf(held.parameters);
    if (
      wanted === null ||
      heldParams === null ||
      wanted.size !== heldParams.size ||
      ![...wanted].every((pair) => heldParams.has(pair)) ||
      !sameCapabilities(held.capabilities, request.Capabilities) ||
      (held.description ?? "") !== ((request.Description as string | undefined) ?? "") ||
      held.includeNestedStacks ||
      held.notificationArns.length > 0 ||
      !plainFailureMode(held) ||
      (create && !sameTags(held.tags, request.Tags))
    )
      return "the change set read back is not exactly the acknowledged request";
    const ready = held.status === "CREATE_COMPLETE" && held.executionStatus === "AVAILABLE";
    const pending =
      (held.status === "CREATE_PENDING" || held.status === "CREATE_IN_PROGRESS") &&
      (held.executionStatus ?? "UNAVAILABLE") === "UNAVAILABLE";
    return ready || pending ? null : "the acknowledged change set is not executable";
  }

  /**
   * AWS's kept reply decides alone: the exact shell and change set it named must read back as sent, unexecuted,
   * under the approved role. Any failed check or read stops unknown, with nothing sent and nothing deleted.
   */
  async function adoptAcknowledged(
    ack: BootstrapProposalAck,
    request: SavedBootstrapProposal["request"],
    expectedStackId: string | null,
    token: string,
  ): Promise<{ Id: string; StackId: string }> {
    const receipt = keptReceipt(token);
    if (
      ack.clientToken !== token ||
      request.ClientToken !== token ||
      !owns(ack.changeSetId, pin.changeSetPath) ||
      !owns(ack.stackId, pin.stackPath) ||
      (expectedStackId !== null && ack.stackId !== expectedStackId) ||
      (receipt != null && (receipt.changeSetId !== ack.changeSetId || receipt.stackId !== ack.stackId))
    )
      throw unknownProposal("the saved reply does not name this request's change set and stack");
    if (!reads) throw unknownProposal("this session holds no reader for the acknowledged change set");
    let live: Awaited<ReturnType<BootstrapReads["describeStacks"]>>;
    try {
      live = await reads.describeStacks(ack.stackId, null);
    } catch (error) {
      throw unknownProposal("the acknowledged stack could not be read", error);
    }
    const shell = live.items[0];
    if (live.next !== null || live.items.length !== 1 || shell?.stackId !== ack.stackId)
      throw unknownProposal("the acknowledged stack did not read back");
    let held: ChangeSetDescription;
    try {
      held = await reads.describeChangeSet(ack.changeSetId, null);
    } catch (error) {
      throw unknownProposal("the acknowledged change set could not be read", error);
    }
    if (
      held.changeSetId !== ack.changeSetId ||
      held.changeSetName !== scope.name ||
      held.stackId !== ack.stackId ||
      held.stackName !== scope.stack
    )
      throw unknownProposal("the change set read back is not the acknowledged one");
    const mismatch = acknowledgedMismatch(shell, held, request);
    if (mismatch !== null) throw unknownProposal(mismatch);
    return { Id: ack.changeSetId, StackId: ack.stackId };
  }

  /**
   * The same origin judgement from evidence the installer session may read (DescribeChangeSet, GetTemplate,
   * DescribeStackEvents), for sessions whose boundary holds no DescribeEvents. The held change set must equal
   * the saved request on every field its description exposes, its template must be the approved artifact, and
   * a CREATE shell's first stack event must carry the saved token. Anything unread or different proves nothing.
   */
  async function installerProposalProof(input: {
    stackId: string;
    stackRoleArn: string | null | undefined;
    held: ChangeSetDescription;
    request: SavedBootstrapProposal["request"];
    clientToken: string;
  }): Promise<boolean> {
    if (!reads?.getTemplate || !reads.describeStackEvents) return false;
    try {
      const { held, request } = input;
      const wanted = pairsOf((request.Parameters as { ParameterKey: string; ParameterValue?: unknown }[]) ?? []);
      const heldParams = pairsOf(held.parameters);
      if (wanted === null || heldParams === null || wanted.size !== heldParams.size) return false;
      for (const pair of wanted) if (!heldParams.has(pair)) return false;
      if (!sameCapabilities(held.capabilities, request.Capabilities)) return false;
      if ((held.description ?? "") !== ((request.Description as string | undefined) ?? "")) return false;
      if (held.includeNestedStacks || held.notificationArns.length > 0 || !plainFailureMode(held)) return false;
      if (typeof request.RoleARN === "string" && input.stackRoleArn !== request.RoleARN) return false;
      if (request.ChangeSetType === "CREATE" && !sameTags(held.tags, request.Tags)) return false;
      const template = await reads.getTemplate(input.stackId, { changeSetName: held.changeSetId });
      if (createHash("sha256").update(template.templateBody).digest("hex") !== scope.templateSha256) return false;
      if (request.ChangeSetType === "CREATE") {
        const describeStackEvents = reads.describeStackEvents;
        const events = await collectPages((token) => describeStackEvents(input.stackId, token), {
          maxPages: 10,
          maxItems: 1000,
        });
        let first: { at: number; token: string | null } | undefined;
        for (const event of events) {
          if (event.stackId !== input.stackId || !event.timestamp) return false;
          const at = event.timestamp.getTime();
          if (first === undefined || at < first.at) first = { at, token: event.clientRequestToken };
        }
        if (first?.token !== input.clientToken) return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  // The fresh reply already pins both ARNs. Some setup sessions lack DescribeEvents,
  // and a review shell may have no token yet. A different first token still vetoes it.
  async function requireCreateOrigin(stackId: string, token: string) {
    if (!reads) refused("CreateChangeSet", raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_ORIGIN_UNREAD", "APPROVED"));
    let first: string | null;
    try {
      first = await firstChangeSetToken(reads, stackId);
    } catch (error) {
      if (
        error instanceof AwsError &&
        error.service === "cloudformation" &&
        error.operation === "DescribeEvents" &&
        (error.status === 403 || error.status === 400) &&
        (error.code === "AccessDenied" || error.code === "AccessDeniedException")
      )
        return;
      throw error;
    }
    if (first !== null && first !== token)
      refused("CreateChangeSet", raiseSetupRefusal("BOOTSTRAP_CREATE_ORIGIN_CHANGED", "APPROVED"));
  }

  /** Resends one saved proposal exactly as saved (same token) and records its receipt, for a proven-absent stack. */
  function resendSavedProposal(
    request: SavedBootstrapProposal["request"],
    region: string,
    expectedStackId: string | null,
    reply: string,
  ): () => Promise<{ Id: string; StackId: string }> {
    return async () => {
      scope.walkProof?.(request);
      const made = await door.aws.call("cloudformation", "CreateChangeSet", request, ChangeSetOut, {
        region,
        singleAttempt: true,
      });
      if (
        !made.Id ||
        !owns(made.Id, pin.changeSetPath) ||
        !made.StackId ||
        !owns(made.StackId, pin.stackPath) ||
        (expectedStackId !== null && made.StackId !== expectedStackId)
      )
        throw raiseSetupRefusal(
          "CFN_OUTCOME_UNKNOWN",
          "APPROVED",
          new CloudFormationOutcomeUnknown("CreateChangeSet", scope.name),
        );
      if (request.ChangeSetType === "CREATE" && expectedStackId === null)
        await requireCreateOrigin(made.StackId, request.ClientToken);
      acknowledgeProposal(request.ClientToken, made, reply);
      return { Id: made.Id, StackId: made.StackId };
    };
  }

  async function readRecordedProposal(
    reply: string,
    expectedStackId: string | null,
    clientToken: string,
    started: number,
    request: SavedBootstrapProposal["request"],
    resend: () => Promise<{ Id: string; StackId: string }>,
  ): Promise<{ Id: string; StackId: string; adopted?: true }> {
    let ack: BootstrapProposalAck | null;
    try {
      ack = scope.proposalJournal?.findAcknowledged?.(reply) ?? null;
    } catch (error) {
      // An unread reply is never taken as no reply.
      throw unknownProposal("the saved reply to this request could not be read", error);
    }
    if (ack !== null) {
      const adopted = await adoptAcknowledged(ack, request, expectedStackId, clientToken);
      return { ...adopted, adopted: true };
    }
    // The event history below is only for a request whose reply never came, or for one only the older receipt kept:
    // that reply must first pass every check a kept reply does, and the events then still prove its origin.
    const receipt = keptReceipt(clientToken);
    if (receipt) {
      const named = { clientToken, changeSetId: receipt.changeSetId, stackId: receipt.stackId };
      await adoptAcknowledged(named, request, expectedStackId, clientToken);
    }
    const origin = await reconcileRecordedCloudFormationRequest<{ Id: string; StackId: string }>({
      operation: "CreateChangeSet",
      target: scope.name,
      sleep: (ms) => door.window.sleep(ms),
      async read() {
        if (!reads) return null;
        let live: Awaited<ReturnType<BootstrapReads["describeStacks"]>>;
        try {
          live = await reads.describeStacks(expectedStackId ?? scope.stack, null);
        } catch (error) {
          // A CREATE whose stack provably never landed was not accepted; the saved request may be resent.
          if (error instanceof StackDoesNotExist && expectedStackId === null) return { notPresent: true as const };
          throw error;
        }
        if (live.items.length === 0 && live.next === null && expectedStackId === null)
          return { notPresent: true as const };
        const stackId = live.items[0]?.stackId;
        if (
          live.next !== null ||
          live.items.length !== 1 ||
          !stackId ||
          !owns(stackId, pin.stackPath) ||
          (expectedStackId && expectedStackId !== stackId) ||
          (receipt && receipt.stackId !== stackId)
        )
          return null;
        const held = receipt
          ? await reads.describeChangeSet(receipt.changeSetId, null)
          : await reads.describeChangeSet(scope.name, null, stackId);
        if (
          held.stackId !== stackId ||
          held.stackName !== scope.stack ||
          held.changeSetName !== scope.name ||
          !owns(held.changeSetId, pin.changeSetPath) ||
          (receipt !== null && receipt !== undefined && held.changeSetId !== receipt.changeSetId)
        )
          return null;
        let proved: boolean;
        try {
          proved = await observedProposal(reads, stackId, held.changeSetId, clientToken, started);
        } catch (error) {
          if (!deniedRead(error)) throw error;
          proved = await installerProposalProof({
            stackId,
            stackRoleArn: live.items[0]?.roleArn,
            held,
            request,
            clientToken,
          });
        }
        if (!proved) return null;
        return { accepted: { Id: held.changeSetId, StackId: stackId } };
      },
      // A reply kept only in the older receipt is still a known reply: never sent again.
      ...(receipt
        ? {}
        : {
            replay: {
              operation: "CreateChangeSet" as const,
              authorize: async () => true,
              sendSavedRequest: resend,
            },
          }),
    });
    return receipt ? { ...origin, adopted: true } : origin;
  }

  async function settledUpdateStack(): Promise<string> {
    if (reads === undefined)
      return refused("CreateChangeSet", raiseSetupRefusal("BOOTSTRAP_UPDATE_READ_UNAVAILABLE", "APPROVED"));
    const stack = await reads.describeStacks(scope.stack, null);
    const held = stack.items[0];
    if (
      stack.next !== null ||
      stack.items.length !== 1 ||
      !held ||
      !owns(held.stackId, pin.stackPath) ||
      (scope.plannedStackId && scope.plannedStackId !== held.stackId)
    )
      return refused("CreateChangeSet", raiseSetupRefusal("BOOTSTRAP_STACK_CHANGED", "APPROVED"));
    if (!["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(held.stackStatus))
      throw new AwsCallError(
        "cloudformation",
        "CreateChangeSet",
        raiseSetupRefusal("BOOTSTRAP_UPDATE_INCONCLUSIVE", "APPROVED"),
        null,
        "The stack has unsettled work. Run warden setup go again.",
      );
    return held.stackId;
  }

  let original: {
    input: Readonly<Record<string, unknown>>;
    changeSetId: string;
    stackId: string;
    token: string;
    attempt: string;
  } | null = null;

  return {
    window: door.window,
    residual: "The approved setup session applies this stack before the first signature.",
    async createChangeSet(input, region) {
      await check("CreateChangeSet", region);
      executable = null;
      if (
        input.StackName !== scope.stack ||
        input.ChangeSetName !== scope.name ||
        input.TemplateURL !== pin.artifact.url ||
        (Object.hasOwn(input, "RoleARN") && input.RoleARN !== pin.role) ||
        Object.hasOwn(input, "TemplateBody") ||
        Object.hasOwn(input, "UsePreviousTemplate") ||
        Object.hasOwn(input, "Tags") ||
        Object.hasOwn(input, "ResourcesToImport") ||
        Object.hasOwn(input, "ImportExistingResources") ||
        (input.ChangeSetType !== "CREATE" && input.ChangeSetType !== "UPDATE") ||
        (scope.changeSetType !== undefined && input.ChangeSetType !== scope.changeSetType)
      ) {
        refused("CreateChangeSet", raiseSetupRefusal("BOOTSTRAP_DEPLOYMENT_OUTSIDE_PLAN", "APPROVED"));
      }
      if (scope.stack === STACK_NAMES.hub) {
        const parsed = GenerationParameter.safeParse(input.Parameters);
        const generation = parsed.success
          ? parsed.data.filter(({ ParameterKey }) => ParameterKey === "AuthorityGeneration")
          : [];
        if (
          !parsed.success ||
          generation.length !== 1 ||
          generation[0]?.ParameterValue !== "01" ||
          generation[0].UsePreviousValue === true
        ) {
          refused("CreateChangeSet", raiseSetupRefusal("BOOTSTRAP_DEPLOYMENT_OUTSIDE_PLAN", "APPROVED"));
        }
      }
      const update = input.ChangeSetType === "UPDATE";
      if (!update && !reads)
        refused("CreateChangeSet", raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_ORIGIN_UNREAD", "APPROVED"));
      const pinned: Readonly<Record<string, unknown>> = {
        ...structuredClone(input),
        RoleARN: pin.role,
        ...(update
          ? {}
          : {
              Tags: [
                { Key: "product", Value: "wardensec" },
                { Key: "wardensec:install", Value: scope.installId },
              ],
            }),
      };
      const journal = scope.proposalJournal;
      let planned = scope.plannedStackId;
      let approvedStackId = planned ?? (update ? await settledUpdateStack() : undefined);
      const intentOf = (stackName: unknown) =>
        bootstrapProposalIntent(
          {
            approval: scope.approval,
            name: scope.name,
            template: scope.templateSha256,
            install: scope.installId,
            account: scope.account,
            region,
          },
          scope.stack,
          { ...pinned, StackName: stackName },
        );
      let intent = intentOf(approvedStackId ?? pinned.StackName);
      let attempt = intent;
      function findSaved() {
        try {
          return journal?.findProposal?.(attempt, approvedStackId, scope.stack);
        } catch (error) {
          if (error instanceof CloudFormationProposalApprovalMismatch) throw error;
          throw raiseSetupRefusal(
            "CFN_OUTCOME_UNKNOWN",
            "APPROVED",
            new CloudFormationOutcomeUnknown("CreateChangeSet", scope.name, error),
          );
        }
      }
      // An UPDATE or a walk draws its token, so any token may be this attempt's; a CREATE otherwise sends its own.
      const drawn = update || scope.walkProof !== undefined;
      /**
       * With no saved request for this attempt, a reply kept for this stack and change-set name under a token this
       * attempt may have sent, by either writer, stops unknown. Only the exact change set an acknowledged terminal
       * cleanup retired is set aside: a refused send kept no reply, so a reply under its token is a later attempt's.
       */
      function refuseUnsavedReply(sent: unknown) {
        const ours = (token: string) => drawn || token === sent || token === `${sent}-retry`;
        let unsaved: boolean;
        try {
          if (journal && !journal.keptReplies) throw new Error("This journal cannot list its kept replies.");
          unsaved = (journal?.keptReplies?.(scope.stack, scope.name) ?? []).some(
            (reply) => ours(reply.clientToken) && !retiredByCleanup(reply),
          );
        } catch (error) {
          throw unknownProposal("the saved reply to this attempt could not be read", error);
        }
        if (unsaved) throw unknownProposal("a reply to this attempt is kept without its saved request");
      }
      let saved = findSaved();
      // A positively acknowledged terminal cleanup and a vacant planned name can open another attempt.
      const retiredTokens = new Set<string>();
      while (saved) {
        // A name-only CREATE cannot use an ARN recovered solely from the journal to retire a proposal.
        if (approvedStackId === undefined && saved.request.StackName !== scope.stack) break;
        const token = saved.request.ClientToken;
        const refusedSend = scope.hasMutationReceipt?.({
          ...mutationReceipt("CreateChangeSet", saved.request),
          preEffectRefusal: true,
          outcome: "acknowledged",
        });
        const cleanup = [`${token}-retry`, token]
          .map((proposalToken) => journal?.find(scope.stack, scope.name, proposalToken))
          .find(
            (receipt) =>
              receipt &&
              (approvedStackId === undefined || receipt.stackId === approvedStackId) &&
              retiredByCleanup(receipt),
          );
        let removed = !update && !planned && Boolean(cleanup);
        if (update && cleanup && reads) {
          // An accepted deletion alone may still be publishing. Verify the exact retired proposal is gone
          // before making a different provider request under the still-current approval.
          removed = await reads.describeChangeSet(cleanup.changeSetId, null).then(
            () => false,
            (readError: unknown) => missingChangeSet(readError),
          );
        }
        if (!removed && !refusedSend) break;
        if (retiredTokens.has(token))
          throw raiseSetupRefusal(
            "CFN_OUTCOME_UNKNOWN",
            "APPROVED",
            new CloudFormationOutcomeUnknown("CreateChangeSet", scope.name),
          );
        retiredTokens.add(token);
        attempt = JSON.stringify([intent, token]);
        const next = findSaved();
        if (next?.request.ClientToken === token)
          throw raiseSetupRefusal(
            "CFN_OUTCOME_UNKNOWN",
            "APPROVED",
            new CloudFormationOutcomeUnknown("CreateChangeSet", scope.name),
          );
        saved = next;
      }
      const recover = async ({ request, started }: SavedBootstrapProposal) => {
        await check("CreateChangeSet", region);
        const requestedStackId = request.StackName === scope.stack ? null : request.StackName;
        const stackId = approvedStackId ?? requestedStackId;
        const replacement = {
          ...request,
          StackName: stackId,
          ClientToken: `${request.ClientToken}-retry`,
        };
        const replacementStarted =
          !update && approvedStackId !== undefined
            ? journal?.proposalStarted?.(mutationReceipt("CreateChangeSet", replacement))
            : null;
        const token = replacementStarted == null ? request.ClientToken : replacement.ClientToken;
        const effective: SavedBootstrapProposal["request"] =
          replacementStarted == null || stackId === null
            ? request
            : { ...request, StackName: stackId, ClientToken: replacement.ClientToken };
        const reply = replyKey(attempt, token, request.ClientToken);
        const held = await readRecordedProposal(
          reply,
          stackId,
          token,
          replacementStarted ?? started,
          effective,
          resendSavedProposal(effective, region, stackId, reply),
        );
        scope.walkProof?.(request);
        executable = { changeSetId: held.Id, stackId: held.StackId, adopted: held.adopted === true, create: !update };
        return { id: held.Id, stackId: held.StackId, ...(update ? {} : { clientToken: token }) };
      };
      if (saved) return recover(saved);
      refuseUnsavedReply(input.ClientToken);
      if (!update && shells !== undefined) {
        // An earlier attempt's shell of this stack, with no saved request of this approval: this install's own, empty
        // and idle, it is deleted alone (./stack-recover.ts); anything else holds with Warden's own words.
        const owned = receiptOwnership(journal?.forStack?.(scope.stack), scope.stack);
        const shell = await recoverOwnedEmptyOrFailedStack(
          {
            aws: shells,
            sleep: (ms) => door.window.sleep(ms),
            recordIntent: (request) => scope.claimMutation?.(request) !== false,
          },
          {
            kind: scope.stack === STACK_NAMES.hub || scope.stack === STACK_NAMES.hubGlobal ? "hub" : "region",
            stack: scope.stack,
            region,
            account: scope.account,
            role: pin.role,
            resume: "",
          },
          { stackIds: owned.stackIds.filter((id) => planned === undefined || planned === null || id === planned) },
        );
        if (shell.state === "held" || shell.state === "unverified")
          throw new AwsCallError(
            "cloudformation",
            "CreateChangeSet",
            raiseSetupRefusal("BOOTSTRAP_STACK_HELD", "APPROVED"),
            null,
            shell.lines.join("\n"),
          );
        if (planned && (shell.state === "absent" || shell.state === "deleted")) {
          planned = null;
          approvedStackId = undefined;
          intent = intentOf(pinned.StackName);
          attempt = intent;
        }
      }
      if (!update && planned)
        throw raiseSetupRefusal(
          "CFN_OUTCOME_UNKNOWN",
          "APPROVED",
          new CloudFormationOutcomeUnknown("CreateChangeSet", scope.name),
        );
      const updateStack = update ? await settledUpdateStack() : null;
      if (update && updateStack !== approvedStackId)
        refused("CreateChangeSet", raiseSetupRefusal("BOOTSTRAP_STACK_CHANGED", "APPROVED"));
      const token = drawn ? (scope.newToken ?? randomUUID)() : input.ClientToken;
      if (typeof token !== "string")
        return refused("CreateChangeSet", raiseSetupRefusal("BOOTSTRAP_DEPLOYMENT_OUTSIDE_PLAN", "APPROVED"));
      const request = { ...pinned, StackName: updateStack ?? scope.stack, ClientToken: token };
      scope.walkProof?.(request);
      await check("CreateChangeSet", region);
      const started = now();
      if (journal?.claimProposal?.(attempt, { request, started }) === false) {
        const held = findSaved();
        if (!held)
          throw raiseSetupRefusal(
            "CFN_OUTCOME_UNKNOWN",
            "APPROVED",
            new CloudFormationOutcomeUnknown("CreateChangeSet", scope.name),
          );
        return recover(held);
      }
      let made: z.infer<typeof ChangeSetOut>;
      try {
        made = await door.aws.call("cloudformation", "CreateChangeSet", request, ChangeSetOut, {
          region,
          singleAttempt: true,
        });
      } catch (error) {
        if (error instanceof AwsCallError && ["AlreadyExists", "AlreadyExistsException"].includes(error.code))
          throw raiseSetupRefusal(
            "CFN_OUTCOME_UNKNOWN",
            "APPROVED",
            new CloudFormationOutcomeUnknown("CreateChangeSet", scope.name, error),
          );
        if (!ambiguousCloudFormationReply(error)) {
          if (cloudFormationPreEffectRefusal(error)) {
            try {
              scope.acknowledgeMutation?.({ ...mutationReceipt("CreateChangeSet", request), preEffectRefusal: true });
            } catch (receiptError) {
              throw raiseSetupRefusal(
                "CFN_OUTCOME_UNKNOWN",
                "APPROVED",
                new CloudFormationOutcomeUnknown("CreateChangeSet", scope.name, receiptError),
              );
            }
          }
          throw error;
        }
        return recover({ request, started });
      }
      if (!made.Id || !owns(made.Id, pin.changeSetPath))
        refused("CreateChangeSet", raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_UNREAD", "APPROVED"));
      if ((planned && made.StackId !== planned) || (updateStack !== null && made.StackId !== updateStack))
        throw new AwsCallError(
          "cloudformation",
          "CreateChangeSet",
          raiseSetupRefusal("BOOTSTRAP_STACK_CHANGED", "APPROVED"),
          null,
          `The stack identity changed while AWS prepared change set ${made.Id}. Nothing was executed. Run warden setup go again.`,
        );
      if (!made.StackId || !owns(made.StackId, pin.stackPath))
        refused("CreateChangeSet", raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_UNREAD", "APPROVED"));
      if (!update) await requireCreateOrigin(made.StackId, token);
      acknowledgeProposal(token, made, attempt);
      if (!planned && !update && /^[A-Za-z0-9-]{1,120}$/.test(token)) {
        original = { input: pinned, changeSetId: made.Id, stackId: made.StackId, token, attempt };
      }
      executable = { changeSetId: made.Id, stackId: made.StackId, adopted: false, create: !update };
      return {
        id: made.Id,
        stackId: made.StackId,
        ...(update || token === input.ClientToken ? {} : { clientToken: token }),
      };
    },
    async retryInitialChangeSet({ changeSetId, stackId, region }) {
      const same = original;
      original = null;
      if (!reads || same?.changeSetId !== changeSetId || same.stackId !== stackId || region !== scope.region)
        return null;
      const reviewShell = async () => {
        const read = await reads.describeStacks(scope.stack, null);
        return (
          read.next === null &&
          read.items.length === 1 &&
          read.items[0]?.stackId === stackId &&
          read.items[0].stackStatus === "REVIEW_IN_PROGRESS"
        );
      };
      const failed = await reads.describeChangeSet(changeSetId, null);
      const provedOriginal = await observedProposal(reads, stackId, changeSetId, same.token, 0).catch(
        async (error: unknown) => {
          if (!deniedRead(error)) throw error;
          const live = await reads.describeStacks(stackId, null).catch(() => null);
          return installerProposalProof({
            stackId,
            stackRoleArn: live?.items[0]?.roleArn,
            held: failed,
            request: { ...same.input, StackName: scope.stack, ClientToken: same.token },
            clientToken: same.token,
          });
        },
      );
      if (
        failed.changeSetId !== changeSetId ||
        failed.changeSetName !== scope.name ||
        failed.stackName !== scope.stack ||
        failed.stackId !== stackId ||
        failed.status !== "FAILED" ||
        failed.executionStatus !== "UNAVAILABLE" ||
        failed.includeNestedStacks ||
        !(await reviewShell()) ||
        !provedOriginal
      )
        return null;
      await check("DeleteChangeSet", region);
      await deleteRecordedProposal(changeSetId, stackId, region);
      if (!(await reviewShell())) return null;
      if (scope.walkProof) {
        const gone = await reads.describeChangeSet(changeSetId, null).then(
          () => false,
          (error: unknown) => missingChangeSet(error),
        );
        if (!gone)
          throw new AwsCallError(
            "cloudformation",
            "DeleteChangeSet",
            raiseSetupRefusal("BOOTSTRAP_UPDATE_CLEANUP_UNVERIFIED", "APPROVED"),
            null,
            `Could not verify that change set ${changeSetId} was deleted. Run warden setup go again.`,
          );
      }
      await check("CreateChangeSet", region);
      const clientToken = `${same.token}-retry`;
      const retry = { ...same.input, StackName: stackId, ClientToken: clientToken };
      scope.walkProof?.(retry);
      const receipt = mutationReceipt("CreateChangeSet", retry);
      const started = now();
      const first = scope.proposalJournal?.recordProposal?.(receipt, started) ?? scope.claimMutation?.(receipt);
      const recordedAt = first === false ? (scope.proposalJournal?.proposalStarted?.(receipt) ?? undefined) : started;
      const reply = replyKey(same.attempt, clientToken, same.token);
      const recover = () =>
        recordedAt === undefined
          ? Promise.reject(
              raiseSetupRefusal(
                "CFN_OUTCOME_UNKNOWN",
                "APPROVED",
                new CloudFormationOutcomeUnknown("CreateChangeSet", scope.name),
              ),
            )
          : readRecordedProposal(
              reply,
              stackId,
              clientToken,
              recordedAt,
              retry,
              resendSavedProposal(retry, region, stackId, reply),
            );
      let made: z.infer<typeof ChangeSetOut> & { adopted?: true };
      let replied = false;
      if (first === false) made = await recover();
      else {
        try {
          made = await door.aws.call("cloudformation", "CreateChangeSet", retry, ChangeSetOut, {
            region,
            singleAttempt: true,
          });
          replied = true;
        } catch (error) {
          if (!ambiguousCloudFormationReply(error)) throw error;
          made = await recover();
        }
      }
      if (!made.Id || !owns(made.Id, pin.changeSetPath) || made.StackId !== stackId)
        refused("CreateChangeSet", raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_UNREAD", "APPROVED"));
      acknowledgeProposal(clientToken, made, replied ? reply : undefined);
      executable = { changeSetId: made.Id, stackId, adopted: made.adopted === true, create: true };
      return { changeSetId: made.Id, clientToken };
    },
    async executeChangeSet(input) {
      await check("ExecuteChangeSet", input.region);
      if (!owns(input.changeSetId, pin.changeSetPath) || !owns(input.stackId, pin.stackPath)) {
        refused("ExecuteChangeSet", raiseSetupRefusal("BOOTSTRAP_DEPLOYMENT_OUTSIDE_PLAN", "APPROVED"));
      }
      if (executable?.changeSetId !== input.changeSetId || executable.stackId !== input.stackId)
        refused("ExecuteChangeSet", raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_ORIGIN_UNREAD", "APPROVED"));
      if (reads !== undefined) {
        const stack = await reads.describeStacks(scope.stack, null).catch(() => null);
        const role = stack?.items[0]?.roleArn;
        if (
          stack?.next !== null ||
          stack.items.length !== 1 ||
          stack.items[0]?.stackId !== input.stackId ||
          (executable.create && stack.items[0].stackStatus !== "REVIEW_IN_PROGRESS") ||
          (role !== pin.role && (executable.adopted || role != null))
        )
          refused("ExecuteChangeSet", raiseSetupRefusal("BOOTSTRAP_STACK_CHANGED", "APPROVED"));
        const held = await reads.describeChangeSet(input.changeSetId, null).catch(() => null);
        if (
          held === null ||
          held.changeSetId !== input.changeSetId ||
          held.changeSetName !== scope.name ||
          held.stackId !== input.stackId ||
          held.stackName !== scope.stack ||
          held.executionStatus !== "AVAILABLE"
        )
          refused("ExecuteChangeSet", raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_UNREAD", "APPROVED"));
      }
      await check("ExecuteChangeSet", input.region);
      const request = {
        ChangeSetName: input.changeSetId,
        StackName: input.stackId,
        ClientRequestToken: input.clientToken,
      };
      const receipt = mutationReceipt("ExecuteChangeSet", request);
      await guardedCloudFormationSend({
        operation: "ExecuteChangeSet",
        target: input.stackId,
        recordIntent: () => scope.claimMutation?.(receipt) !== false,
        discardRejected: () => scope.discardRejectedMutation?.(receipt),
        onAcknowledged: () => scope.acknowledgeMutation?.(receipt),
        send: () =>
          door.aws.call("cloudformation", "ExecuteChangeSet", request, z.unknown(), {
            region: input.region,
            singleAttempt: true,
            ...(input.onSend === undefined ? {} : { onSend: input.onSend }),
          }),
        read: async () => {
          if (reads === undefined) return null;
          const held = await reads.describeChangeSet(input.changeSetId, null).catch(() => null);
          return held !== null &&
            held.changeSetId === input.changeSetId &&
            held.changeSetName === scope.name &&
            held.stackId === input.stackId &&
            held.stackName === scope.stack &&
            held.executionStatus?.startsWith("EXECUTE_") === true
            ? { accepted: undefined }
            : null;
        },
        sleep: (ms) => door.window.sleep(ms),
      });
    },
    async deleteChangeSet(input) {
      await check("DeleteChangeSet", input.region);
      if (!owns(input.changeSetId, pin.changeSetPath) || !owns(input.stackId, pin.stackPath)) {
        refused("DeleteChangeSet", raiseSetupRefusal("BOOTSTRAP_DEPLOYMENT_OUTSIDE_PLAN", "APPROVED"));
      }
      await deleteRecordedProposal(input.changeSetId, input.stackId, input.region);
      if (executable?.changeSetId === input.changeSetId && executable.stackId === input.stackId) {
        const cleanup = mutationReceipt("DeleteChangeSet", {
          ChangeSetName: input.changeSetId,
          StackName: input.stackId,
        });
        try {
          // Only the caller's terminal cleanup retires the attempt. Deleting an earlier failed proposal during a
          // replacement must not authorize another CREATE while the replacement's outcome is unresolved.
          scope.acknowledgeMutation?.({ ...cleanup, terminalCleanup: true });
        } catch (error) {
          throw raiseSetupRefusal(
            "CFN_OUTCOME_UNKNOWN",
            "APPROVED",
            new CloudFormationOutcomeUnknown("DeleteChangeSet", input.changeSetId, error),
          );
        }
      }
    },
    async enableTerminationProtection(stackId, region) {
      await check("UpdateTerminationProtection", region);
      if (!owns(stackId, pin.stackPath))
        refused("UpdateTerminationProtection", raiseSetupRefusal("BOOTSTRAP_DEPLOYMENT_OUTSIDE_PLAN", "APPROVED"));
      const protect = { StackName: stackId, EnableTerminationProtection: true };
      await configurationWrite(
        "UpdateTerminationProtection",
        stackId,
        protect,
        () =>
          door.aws.call("cloudformation", "UpdateTerminationProtection", protect, z.unknown(), {
            region,
            singleAttempt: true,
          }),
        async () => {
          if (!reads) return false;
          const page = await reads.describeStacks(stackId, null);
          const observed = page.items[0];
          return (
            page.next === null &&
            page.items.length === 1 &&
            observed?.stackId === stackId &&
            observed.enableTerminationProtection
          );
        },
      );
      const getPolicy = () =>
        door.aws.call(
          "cloudformation",
          "GetStackPolicy",
          { StackName: stackId },
          z.object({ StackPolicyBody: z.string().optional() }),
          { region },
        );
      const current = await getPolicy();
      const request = { StackName: stackId, StackPolicyBody: PERMISSIVE_STACK_POLICY };
      if (current.StackPolicyBody === undefined) {
        await check("SetStackPolicy", region);
        await configurationWrite(
          "SetStackPolicy",
          stackId,
          request,
          () =>
            door.aws.call("cloudformation", "SetStackPolicy", request, z.unknown(), { region, singleAttempt: true }),
          async () => (await getPolicy()).StackPolicyBody === request.StackPolicyBody,
        );
      } else if (
        current.StackPolicyBody !== request.StackPolicyBody &&
        scope.hasMutationReceipt?.(mutationReceipt("SetStackPolicy", request))
      ) {
        throw raiseSetupRefusal(
          "CFN_OUTCOME_UNKNOWN",
          "APPROVED",
          new CloudFormationOutcomeUnknown("SetStackPolicy", stackId),
        );
      }
    },
  };
}

type ResumeAuthority =
  | { readonly kind: "bootstrap"; readonly session: BootstrapSessionWindow }
  | { readonly kind: "applier" }
  | { readonly kind: "refused" };

function sessionCovers(
  session: BootstrapSessionWindow | null,
  time: number,
  windowSeconds: number,
): session is BootstrapSessionWindow {
  return (
    session !== null &&
    Number.isSafeInteger(windowSeconds) &&
    windowSeconds > 0 &&
    windowSeconds <= MAX_INSTALLER_WINDOW_SECONDS &&
    Number.isSafeInteger(session.issuedAt) &&
    Number.isSafeInteger(session.deadline) &&
    session.issuedAt <= time &&
    session.deadline > time &&
    session.deadline - session.issuedAt <= windowSeconds * 1000
  );
}

/** The plan can resume longer than a session. Only the normal approval-session issuer can renew bootstrap authority. */
export async function resumeDeploymentAuthority(input: {
  readonly approvalExpiresAt: number;
  readonly windowSeconds: number;
  readonly now: () => number;
  readonly readLedger: () => Promise<Ledger>;
  readonly currentSession: BootstrapSessionWindow | null;
  readonly issueApprovedSession: () => Promise<BootstrapSessionWindow | null>;
}): Promise<ResumeAuthority> {
  const fresh = await input.readLedger();
  if (fresh === "genesis") return { kind: "applier" };
  const before = input.now();
  if (
    fresh !== "pre_genesis" ||
    !Number.isFinite(before) ||
    !Number.isSafeInteger(input.approvalExpiresAt) ||
    before >= input.approvalExpiresAt
  ) {
    return { kind: "refused" };
  }
  const current = input.currentSession;
  if (sessionCovers(current, before, input.windowSeconds)) {
    return {
      kind: "bootstrap",
      session: { ...current, deadline: Math.min(current.deadline, input.approvalExpiresAt) },
    };
  }
  const issued = await input.issueApprovedSession();
  const after = await input.readLedger();
  if (after === "genesis") return { kind: "applier" };
  const time = input.now();
  if (
    after !== "pre_genesis" ||
    !sessionCovers(issued, time, input.windowSeconds) ||
    issued.issuedAt < before ||
    time >= input.approvalExpiresAt
  ) {
    return { kind: "refused" };
  }
  return { kind: "bootstrap", session: { ...issued, deadline: Math.min(issued.deadline, input.approvalExpiresAt) } };
}
