import { createHash, randomUUID } from "node:crypto";
import { z } from "zod";
import { templateUrl } from "../../gate/apply/copies.js";
import {
  networkCapacity,
  networkInputs,
  networkSlots,
  packApprovedNetwork,
  storedNetwork,
} from "../../install/approved-network.js";
import { isAccessDenied, isNotFound } from "../../install/aws.js";
import { AwsCallError, type AwsCaller, callAllPages, explicitDenyIn, refusalIn } from "../../install/aws-call.js";
import { guardedCloudFormationSend } from "../../install/cfn-guarded-send.js";
import {
  type CloudFormationObservation,
  CloudFormationOutcomeUnknown,
  CloudFormationProposalApprovalMismatch,
  cloudFormationPreEffectRefusal,
  readCloudFormationOutcome,
} from "../../install/cfn-reconciliation.js";
import {
  APPLIER_STACK,
  administratorBaseStack,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  edgeLogBucketName,
  isPinnedS3Version,
  RELEASE_FOUNDATION_STACK,
  RELEASE_STACK,
  releaseObjectKey,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../../install/contract.js";
import {
  CLOCK_SKEW_SECONDS,
  inProgress,
  type OperationRef,
  readWindowHold,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  type WindowCode,
  WindowDiagnostic,
  WindowJournalHold,
  type WindowPort,
  type WindowRefusal,
  WindowSettling,
  windowDeployRoleName,
} from "../../install/deploy-window.js";
import {
  announceWindowSettling,
  callerWindowPort,
  inCreateWindow,
  inOperationWindow,
  proposalBudgetMs,
  requireSetupStackBudget,
  WindowCleanupError,
} from "../../install/deploy-window-caller.js";
import {
  APPLIER_STACK_TEMPLATES,
  deploymentTemplateLocation,
  HUB_DEPLOYMENT_ARCHIVES,
} from "../../install/deployment-intent.js";
import {
  bootstrapChangeSetName,
  bootstrapCreateToken,
  bootstrapSealName,
  EKS_CREATE_RECEIPT,
  eksCreateExecutionToken,
  sealAttemptOf,
} from "../../install/eks-create-receipt.js";
import { gateArchiveStore } from "../../install/gate-archive.js";
import { journalWindowPort, recoveryDeadline, windowRecoverableAt } from "../../install/journal-window-port.js";
import { removalArn } from "../../install/removal-target.js";
import {
  deployRoleArnOf,
  serialEstateDigest,
  serialRoleArn,
  serialRoleIntent,
  serialRunId,
} from "../../install/serial-window-authority.js";
import { requireWalkObject, type WalkStackOperation } from "../../install/setup-walk-proof.js";
import { removalCompleted } from "../../install/stack-removal.js";
import { VENDOR_CONTACT } from "../../install/vendor-contact.js";
import { CLOSE_SIGNED_HORIZON_MS } from "../../install/window-close.js";
import { enterCloseProtocol } from "../../install/window-close-writer.js";
import { freshRoleAdmission } from "../../install/window-context.js";
import type { SerialHead } from "../../install/window-journal.js";
import {
  callerCloseWindowJournal,
  callerSerialWindowJournal,
  callerWindowJournal,
  readSerialRoleDigest,
  readSerialWindowEstate,
} from "../../install/window-journal-caller.js";
import { CanonError, parseTemplateStrict } from "../../release/canon.js";
import { shortCommand } from "../../release/command.js";
import { INLINE_TEMPLATE_MAX, TEMPLATE_URL_MAX } from "../../release/manifest.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { ApplierShellChangeSet, applierShellInstall } from "../applier-shell.js";
import type { ChangeRow } from "../changeset.js";
import type { SessionAuth } from "../credentials.js";
import { readChangeSet, safeStackFailureReason } from "../gate-client.js";
import { SetupHeldSession } from "../held-session.js";
import { carrierReader, readInstallId } from "../install-id.js";
import { APPLIER_QUOTA_UNREAD, canReserveApplier, readLambdaQuota } from "../lambda-quota.js";
import { logPolicyRefusal } from "../log-policy.js";
import { signInHosting, signInRefusal, signInSettled } from "../pod-identity.js";
import { acceptSetupRefusals, formatSetupRefusal, raiseSetupRefusal } from "../refusal.js";
import type { ReleaseDirBytes } from "../release-dir.js";
import { type Described, describeOneStack as describe, StackResourceSummary } from "../stack-reads.js";
import {
  applierHostingParameters,
  creationDifferences,
  templateParameterDefaults,
  templateResources,
} from "../template-intent.js";
import type { BootstrapWalk, WalkStackProof } from "../walk-proof.js";
import { stuckRollbackLines } from "../watch.js";
import { windowRefusalLines } from "../window.js";
import { accountHeld } from "./account-held.js";
import { type BootstrapReceipts, bootstrapProposalIntent, type SavedBootstrapProposal } from "./change-set-receipts.js";
import {
  A02_STORE_UPDATE_ESTIMATE_MS,
  a02ExecutionMs,
  acknowledgedBootstrapProposal,
  BOOTSTRAP_STACKS,
  type BootstrapProposalReads,
  type BootstrapStack,
  deleteReceiptedChangeSet,
  ProposalOutcomeDetail,
  proposalOutcomeCause,
  retireDeletedCreate,
  submitBootstrapChange,
} from "./door.js";
import { paramRefusal } from "./param-refusal.js";
import { eksBootstrapDenial, eksPassRoleEvidence, type PassRoleEvidence } from "./pass-role.js";
import { protectedReleaseProof } from "./release-proof.js";
import { admitFreshSerialRole } from "./serial-admission.js";
import { canResumeSealedClose, type SerialSetupApproval, setupSerialWindow } from "./serial-window.js";
import { boundaryParamsOf, signInParamsOf } from "./sign-in-params.js";
import {
  receiptOwnership,
  recoverOwnedEmptyOrFailedStack,
  type StackOwnershipReceipt,
  type StackRecovery,
} from "./stack-recover.js";
import { checkBootstrapWalk, readStackValues, type WalkUpdateProof, walkUpdateRequest } from "./walk-check.js";
import { configureSettledBase } from "./zone-ttl.js";

export { mayPassDeploy } from "./deploy-pass.js";

// The bootstrap tree: act A02.

export type BootstrapCode =
  | "BOOTSTRAP_STACK_REFUSED"
  | "BOOTSTRAP_TEMPLATE_MISMATCH"
  | "BOOTSTRAP_NOT_INLINE"
  | "BOOTSTRAP_NOT_IN_BUCKET"
  | "BOOTSTRAP_TEMPLATE_TAMPERED"
  | "BOOTSTRAP_TEMPLATE_URL_MISMATCH"
  | "BOOTSTRAP_STACK_EXISTS"
  // The base is absent in this Region, yet its account-wide role names are taken: another install holds this account.
  | "BOOTSTRAP_ACCOUNT_HELD"
  | "BOOTSTRAP_ROLE_NAME_COLLISION"
  | "BOOTSTRAP_PARAM_MISMATCH"
  | "BOOTSTRAP_CHANGE_SET_FAILED"
  // This install's own empty or failed stack Warden could not prove, or could not read back deleted: Warden's hold.
  | "BOOTSTRAP_STACK_HELD"
  | "BOOTSTRAP_POOL_PROTECTION"
  | "BOOTSTRAP_ZONE_TTL"
  | "BOOTSTRAP_STACK_FAILED"
  | "BOOTSTRAP_LOG_POLICY"
  | "BOOTSTRAP_OUTPUT_UNREAD"
  | "BOOTSTRAP_ZIP_MISMATCH"
  | "BOOTSTRAP_ZIP_TAMPERED"
  // The release store's removal of the bootstrap would change more than that one value, or did not read back.
  | "BOOTSTRAP_SEAL_REFUSED"
  // IAM says the session may not pass Wardensec-Deploy to CloudFormation, which the release store's and the gate's
  // creates and the seal need.
  | "BOOTSTRAP_PASS_ROLE_REFUSED"
  // Bringing wardensec-base-deploy to the base's values would change more than its policies, or did not read back.
  | "BOOTSTRAP_FOLLOW_REFUSED"
  // The deploy window the gate's create runs in did not open (src/install/deploy-window.ts); nothing was submitted.
  | WindowCode;

acceptSetupRefusals(["BOOTSTRAP_TEMPLATE_TAMPERED", "BOOTSTRAP_ZIP_TAMPERED"], "APPROVED");

type WindowDenial = Pick<WindowRefusal, "deniedBy" | "deniedAction" | "noAllowIn">;
export type BootstrapResult =
  | ({ state: "refused"; code: BootstrapCode; detail: string; next?: readonly string[] } & WindowDenial)
  | { state: "not_executed"; changeSetId: string; cleanup?: readonly string[] }
  // `created`: a stack created inside the deploy window was waited for there, its lease held through the wait.
  | { state: "executed"; changeSetId: string; stackId: string; created?: Created }
  | { state: "already"; stackId: string };

// `status`: the last status read, still *_IN_PROGRESS only when the wait ran out.
type Created =
  | { ok: true; outputs: Record<string, string>; parameters: Record<string, string> }
  | { ok: false; detail: string; status: string };

export interface BootstrapDeps {
  readonly ledgerAliasExists?: (alias: string) => Promise<boolean>;
  readonly heldSession?: SetupHeldSession;
  aws: AwsCaller;
  readonly walk?: BootstrapWalk;
  readonly serialApproval?: SerialSetupApproval;
  /**
   * The deploy window over the same session and the Region the stacks live in: the gate stack runs as
   * Wardensec-Deploy, which holds no grant at rest, so its create opens the window (src/setup/window.ts).
   */
  window: WindowPort;
  region: string;
  /**
   * `removal` is the release store's one update, the bootstrap's removal; `follow` is wardensec-base-deploy brought to
   * the base's values; `remove` is this release's own stack whose create failed, deleted so a re-run creates it again
   * (its change set id is the one that created it, and `rows` is empty); otherwise the change set creates the stack.
   */
  confirm(change: {
    stack: BootstrapStack;
    changeSetId: string;
    rows: readonly ChangeRow[];
    removal?: true;
    follow?: true;
    protectPool?: true;
    publicZoneName?: string;
    remove?: { status: string };
    /** The gate's template as CloudFormation read it, checked. */
    template?: { file: string; key: string; version: string };
  }): Promise<boolean>;
  sleep(ms: number): Promise<void>;
  pollMs?: number;
  dnsChanges?: import("../dns-change-journal.js").DnsChangeJournal;
  beforeGate?(install: string): Promise<boolean>;
  /** The original CREATE receipts of this install's change sets (src/setup/bootstrap/change-set-receipts.ts). */
  receipts?: BootstrapReceipts;
  proposalReads?: BootstrapProposalReads;
  /** The command that resumes the approved plan, named after an administrator's remedy. */
  resume?: string;
}

function proposalRecovery(deps: BootstrapDeps, walk: BootstrapWalk, releaseOrProposal: string) {
  return {
    journal: deps.receipts,
    approval: walk.approval ?? `${walk.installId}:${releaseOrProposal}`,
    now: () => deps.window.now(),
    sleep: deps.sleep,
    ...(deps.proposalReads === undefined ? {} : { reads: deps.proposalReads }),
  };
}

/**
 * Whether an earlier run of this approval saved exactly this CREATE request for the stack. An absent request reads as
 * null. One that is kept and cannot be read, or does not match its approval, throws: it is never taken as absent.
 */
function proposalSaved(
  deps: BootstrapDeps,
  walk: BootstrapWalk,
  stack: string,
  release: string,
  request: Readonly<Record<string, unknown>>,
) {
  const { approval } = proposalRecovery(deps, walk, release);
  const scope = { stack, account: walk.account, region: deps.region, approval };
  const saved = deps.receipts?.findProposal?.(bootstrapProposalIntent(scope, stack, request), undefined, stack);
  return saved != null;
}

/** Whether CloudFormation holds nothing the request could have made: no stack for a CREATE, no change set for an UPDATE. */
async function proposalAbsent(aws: AwsCaller, stack: string, request: Readonly<Record<string, unknown>>) {
  if (request.ChangeSetType === "CREATE") return (await describe(aws, stack, true)) === null;
  try {
    const { ChangeSetName, StackName } = request;
    await aws.call("cloudformation", "DescribeChangeSet", { ChangeSetName, StackName }, z.unknown());
    return false;
  } catch (error) {
    if (isNotFound(error, "ChangeSetNotFound", "ChangeSetNotFoundException")) return true;
    throw error;
  }
}

/**
 * One approved proposal. Setup can stop, or lose its connection, after it saves a request and before AWS has it. Once
 * no signed copy of that request can still arrive and CloudFormation holds nothing it could have made, the request is
 * marked spent, as a refused one is, and the same approval proposes again.
 */
async function submitProposal(...sent: Parameters<typeof submitBootstrapChange>) {
  const [aws, scope, request, proof, recovery] = sent;
  const journal = recovery?.journal;
  const find = journal?.findProposal;
  if (!recovery || recovery.recoverOnly || !journal || !find) return submitBootstrapChange(...sent);
  let active: { intent: string; saved: SavedBootstrapProposal } | undefined;
  // The request the door judged is the last one it found.
  const findProposal: typeof find = (intent, ...rest) => {
    const saved = find(intent, ...rest);
    active = saved ? { intent, saved } : undefined;
    return saved;
  };
  const submit = () =>
    submitBootstrapChange(aws, scope, request, proof, { ...recovery, journal: { ...journal, findProposal } });
  try {
    return await submit();
  } catch (error) {
    if (!(error instanceof CloudFormationOutcomeUnknown) || !active || journal.findAcknowledged?.(active.intent))
      throw error;
    const { intent, saved } = active;
    const until = saved.started + CLOSE_SIGNED_HORIZON_MS + CLOCK_SKEW_SECONDS * 1000;
    // Timed before the read: a request can still arrive after a read that began too early, however late that read ends.
    const expired = recovery.now() >= until;
    if (!(await proposalAbsent(aws, scope.stack, saved.request))) throw error;
    if (!expired)
      throw raiseSetupRefusal(
        "CFN_OUTCOME_UNKNOWN",
        "APPROVED",
        new CloudFormationOutcomeUnknown(
          error.operation,
          error.target,
          new ProposalOutcomeDetail(
            `CloudFormation has not received it. Setup can safely send it again at or after ${new Date(until).toISOString()}`,
          ),
        ),
      );
    journal.recordIntent?.({
      operation: "CreateChangeSet",
      intent,
      request: saved.request,
      preEffectRefusal: true,
    });
    return submit();
  }
}

export interface BootstrapInput {
  readonly foundationCarrier?: Uint8Array;
  stack: string;
  release: VerifiedRelease;
  /** `<stack>.yaml` as read from the release directory now. */
  template: Uint8Array;
  parameters: Readonly<Record<string, string>>;
  beforeAdmissionSend?: () => Promise<void>;
  /** The service role CloudFormation creates the stack under (the release store and the gate: Wardensec-Deploy). */
  roleArn?: string;
  /** The gate only: its template's object, at the version its put returned. */
  fromBucket?: { bucket: string; key: string; version: string };
  readonly eksReceipt?: { readonly account: string; readonly baseId: string };
  /** The receipt of a first run this one resumes. Used only when that run saved its CREATE request for this stack. */
  readonly firstRunReceipt?: { readonly account: string; readonly baseId: string };
  readonly walkSources?: Readonly<Record<string, string>>;
}

/** Polls of a stack being created, each `pollMs` apart: an hour at the default five seconds. */
export const STACK_POLLS = 720;
export const GATE_ZIP = "wardensec-gate.zip";
const APPLIER_ZIP = "wardensec-applier.zip";
const applierChangeName = (release: string) => `wd-applier-create-${release.slice(0, 32)}`;
const applierActivateName = (release: string) => `wd-applier-activate-${release.slice(0, 32)}`;

/**
 * The resources each applier change set must add, read from the signed template itself: the preparing create adds
 * every resource the template makes without an archive version, and the activation adds only what that version turns
 * on. A hand list here drifted from the template once (two fuse-clock resources) and stopped every fresh A02, so the
 * plan and this check now share one reading. Null when the template cannot be read or turns on nothing.
 */
export function applierCreates(
  template: Uint8Array,
  values: Readonly<Record<string, string>>,
  scope: { region: string; account: string; partition: string },
): ReadonlyMap<string, string> | null {
  try {
    const now = templateResources(template, values, scope);
    const held =
      values.ApplierZipVersion === ""
        ? new Set<string>()
        : new Set(templateResources(template, { ...values, ApplierZipVersion: "" }, scope).map((r) => r.logicalId));
    const creates = new Map(now.filter((r) => !held.has(r.logicalId)).map((r) => [r.logicalId, r.type]));
    return creates.size === 0 ? null : creates;
  } catch {
    return null;
  }
}
export const GATE_TEMPLATE = `${STACK_NAMES.gate}.yaml`;
/** The only files the release store lets the bootstrap put, each at A03's key. */
export const GATE_OBJECTS = [GATE_ZIP, GATE_TEMPLATE] as const;
const HEX64 = /^[0-9a-f]{64}$/;
export const DEPLOY_ROLE = /^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role\/Wardensec-Deploy(?:V2)?$/;
const BUCKET = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
export const INSTALL_ID = /^[a-z2-7]{8}$/;
const ACCOUNT = /^[0-9]{12}$/;

export const sha256 = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");
type Refused = { state: "refused"; code: BootstrapCode; detail: string; next?: readonly string[] };

export { type Described, describeOneStack as describe } from "../stack-reads.js";

export const refused = (code: BootstrapCode, detail: string, next?: readonly string[]): Refused => ({
  state: "refused",
  code,
  detail,
  ...(next === undefined || next.length === 0 ? {} : { next }),
});

function windowRefused(r: WindowRefusal, window: Pick<WindowPort, "roleGeneration">): Refused {
  const role = windowDeployRoleName(window);
  const lines = windowRefusalLines(r, A02_AGAIN, role);
  if (r.cleanup === undefined) return refused(r.code, lines.join(" "));
  return refused(r.code, `${lines.slice(0, 2).join(" ")} Cleanup needs attention: ${r.cleanup}.`, windowRecovery(role));
}
const isBootstrapStack = (s: string): s is BootstrapStack => (BOOTSTRAP_STACKS as readonly string[]).includes(s);
const CreateChangeSetOut = z.object({ Id: z.string().optional(), StackId: z.string().optional() });
const PutOut = z.object({ VersionId: z.string().optional() });
const HeadOut = z.object({
  ChecksumSHA256: z.string().optional(),
  StorageClass: z.string().optional(),
  ServerSideEncryption: z.string().optional(),
  SSECustomerAlgorithm: z.string().optional(),
  SSEKMSKeyId: z.string().optional(),
  VersionId: z.string().optional(),
});

/** The change set name this tree gives a stack for a release: the one mark that says this release created it. */
export { bootstrapChangeSetName, bootstrapSealName, sealAttemptOf } from "../../install/eks-create-receipt.js";

/**
 * The release store's resources the seal changes: the bucket policy, the one that admits the bootstrap until the seal. Nothing
 * else of wardensec-release reads BootstrapPrincipalArn (tools/base-template.test.ts holds the template to this), so the
 * seal's change set is refused unless AWS's change list is exactly these, each a Modify in place. The stack runs as
 * Wardensec-Deploy from its create on, so the seal and its rollback run as the one role the store's policies leave in
 * charge, and ECR and S3 never refuse them.
 */
export const SEAL_CHANGES = ["ReleaseBucketPolicy"] as const;

/** The base's values the release store holds too, and the only ones A02 ever brings it to after its create. */
export const STORE_FOLLOWS = ["NodeRoleArn"] as const;
/**
 * The release store's resources that read STORE_FOLLOWS: the repositories' pull grants. Bringing the store to the base's values may modify these in place and nothing else.
 */
export const STORE_FOLLOW_CHANGES = ["ChartRepository", "ImageRepository"] as const;

/**
 * The parameters wardensec-base-deploy takes, each the base's own value: the policies name this install and the node
 * role the base names, so they hold what the base holds and nothing of their own.
 */
export const BASE_DEPLOY_PARAMETERS = [
  "ApprovedEksAuditLogGroupArn",
  "ApprovedPublicZoneId",
  "ApprovedTrailLogGroupArn",
  "EdgeUserPoolArn",
  "EdgeWebAclArn",
  "Hosting",
  "InstallId",
  "NodeRoleArn",
  "OwnVpcId",
] as const;
type DeployValues = Record<(typeof BASE_DEPLOY_PARAMETERS)[number], string> & Record<string, string>;
export const deployKeys = (v: Readonly<Record<string, string>>): readonly string[] =>
  v.Hosting === "eks"
    ? [...BASE_DEPLOY_PARAMETERS, "InstallerClusterName", ...(v.ApprovedEksVpcId ? networkInputs : [])].sort()
    : BASE_DEPLOY_PARAMETERS;

export { RELEASE_PARAMETERS } from "../../install/release-parameters.js";

/** wardensec-base-deploy's values, read from the base's live parameters (an absent NodeRoleArn is its default ""). */
function deployValuesOf(base: Readonly<Record<string, string>>): DeployValues {
  return {
    ...(base.Hosting !== "ecs" ? { InstallerClusterName: base.InstallerClusterName ?? "" } : {}),
    ...(base.Hosting === "eks" && base.ApprovedEksVpcId
      ? Object.fromEntries(networkInputs.map((k) => [k, base[k] ?? ""]))
      : {}),
    EdgeUserPoolArn: base.EdgeUserPoolArn ?? "",
    EdgeWebAclArn: base.EdgeWebAclArn ?? "",
    Hosting: base.Hosting ?? "eks",
    InstallId: base.InstallId ?? "",
    NodeRoleArn: base.NodeRoleArn ?? "",
    OwnVpcId: base.OwnVpcId ?? "",
    ApprovedPublicZoneId: base.ApprovedPublicZoneId ?? "",
    ApprovedTrailLogGroupArn: base.ApprovedTrailLogGroupArn ?? "",
    ApprovedEksAuditLogGroupArn: base.ApprovedEksAuditLogGroupArn ?? "",
  };
}

export function bootstrapFollowName(releaseSha256: string, values: DeployValues): string {
  const key = deployKeys(values)
    .map((k) => values[k])
    .join("\n");
  return `wd-bootstrap-follow-${sha256(`${releaseSha256}\n${BASE_DEPLOY_STACK}\n${key}`).slice(0, 16)}`;
}

/** The gate zip's key: its content address, A03's key for it. */
export function gateZipKey(zipSha256: string): string {
  if (!HEX64.test(zipSha256)) throw new Error("gateZipKey: not a SHA-256 hex digest");
  return releaseObjectKey(zipSha256);
}

/** Null when `template` is the release's own file for a bootstrap stack and is delivered the way that stack takes it. */
export function bootstrapTemplateFile(stack: string, hosting: string | undefined): string {
  return stack === BASE_DEPLOY_STACK && hosting === "ecs" ? `${stack}-ecs.yaml` : `${stack}.yaml`;
}

export function verifiedReleaseFoundation(carrier: Uint8Array, release: VerifiedRelease): Buffer | null {
  const bad = templateRefusal(RELEASE_STACK, release, carrier);
  if (bad !== null) throw new WindowJournalHold("The signed release store template could not be verified.");
  const root = parseTemplateStrict(carrier);
  const metadata = root && typeof root === "object" && !Array.isArray(root) ? root.Metadata : undefined;
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) return null;
  const encoded = metadata.WardensecReleaseFoundation;
  if (encoded === undefined) return null;
  if (typeof encoded !== "string" || encoded.length > Math.ceil(INLINE_TEMPLATE_MAX / 3) * 4)
    throw new WindowJournalHold("The signed release foundation template is malformed.");
  const bytes = Buffer.from(encoded, "base64");
  if (bytes.length === 0 || bytes.length > INLINE_TEMPLATE_MAX || bytes.toString("base64") !== encoded)
    throw new WindowJournalHold("The signed release foundation template is malformed.");
  return bytes;
}

/**
 * The deploy role generation A02 works under, from one rule that the plan's PassRole check and the apply both use:
 * Wardensec-DeployV2 when the standing base already pins a deploy journal version, or when no base stands and this
 * release carries the signed release foundation and a base template that declares DeployJournalVersion. Any other
 * standing base keeps the legacy Wardensec-Deploy.
 */
export function deployRoleGeneration(input: {
  /** Null when no base stands; otherwise its DeployJournalVersion value, if any. */
  readonly base: { readonly journalVersion?: string | undefined } | null;
  readonly foundation: boolean;
  readonly baseTemplate: Uint8Array;
}): "V2" | undefined {
  if (input.base !== null) return input.base.journalVersion ? "V2" : undefined;
  return input.foundation && Object.hasOwn(templateParameterDefaults(input.baseTemplate), "DeployJournalVersion")
    ? "V2"
    : undefined;
}

/**
 * A standing base's deploy journal version, from exact evidence only: the one stack named wardensec-base with a
 * readable parameter list. A readable list without DeployJournalVersion is a legacy base; a description without its
 * parameters is unreadable and throws, never "legacy".
 */
export function baseGenerationEvidence(base: Described): { journalVersion: string | undefined } {
  const unread = () => new WindowJournalHold("The standing wardensec-base did not read back its parameters.");
  const row = (key: string) => base.Parameters?.filter((p) => p.ParameterKey === key) ?? [];
  const install = row("InstallId");
  if (base.StackName !== STACK_NAMES.base || install.length !== 1 || !install[0]?.ParameterValue) throw unread();
  // No DeployJournalVersion row, or the shipped "", is a legacy base; a row without a readable value is unreadable.
  const journal = row("DeployJournalVersion");
  if (journal.length > 1 || (journal.length === 1 && typeof journal[0]?.ParameterValue !== "string")) throw unread();
  return { journalVersion: journal[0]?.ParameterValue };
}

/**
 * The base as setup reads it for the generation: absent only on CloudFormation's own "Stack does not exist"; any other
 * error, a partial or ambiguous page, throws.
 */
export function describeBaseConclusively(aws: AwsCaller): Promise<Described | null> {
  return describe(aws, STACK_NAMES.base, true, true);
}

/** The same generation before approval, from the release and the base stack as it stands now; a failed read throws. */
export async function plannedDeployRoleSuffix(
  aws: AwsCaller,
  release: { verified: VerifiedRelease; read(name: string): Uint8Array | null | undefined },
): Promise<"V2" | undefined> {
  const carrier = release.read(`${RELEASE_STACK}.yaml`);
  const foundation = !!carrier && verifiedReleaseFoundation(carrier, release.verified) !== null;
  const base = await describeBaseConclusively(aws);
  return deployRoleGeneration({
    base: base === null || base.StackStatus === "REVIEW_IN_PROGRESS" ? null : baseGenerationEvidence(base),
    foundation,
    baseTemplate: release.read(bootstrapTemplateFile(STACK_NAMES.base, undefined)) ?? new Uint8Array(),
  });
}

export function templateRefusal(
  stack: string,
  release: VerifiedRelease,
  template: Uint8Array,
  hosting?: string,
  foundationCarrier?: Uint8Array,
): BootstrapResult | null {
  if (!isBootstrapStack(stack))
    return refused(raiseSetupRefusal("BOOTSTRAP_STACK_REFUSED", "APPROVED"), `${stack} is not a bootstrap stack`);
  const file = bootstrapTemplateFile(stack, hosting);
  if (stack === RELEASE_FOUNDATION_STACK) {
    const signed = foundationCarrier && verifiedReleaseFoundation(foundationCarrier, release);
    if (signed?.equals(template)) return null;
    return refused(
      raiseSetupRefusal("BOOTSTRAP_TEMPLATE_MISMATCH", "APPROVED"),
      "The foundation template does not match the signed release store template.",
    );
  }
  const line = release.text.files.find((f) => f.name === file);
  if (line === undefined || sha256(template) !== line.sha256 || template.length !== line.bytes) {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_TEMPLATE_MISMATCH", "APPROVED"),
      `${file}: the bytes differ from the release's line`,
    );
  }
  const body = Buffer.from(template).toString("utf8");
  const text = Buffer.from(body, "utf8").equals(Buffer.from(template));
  const delivery = release.manifest.files[file]?.delivery ?? [];
  if (file === GATE_TEMPLATE) {
    if (!delivery.includes("bucket") || template.length > TEMPLATE_URL_MAX || !text) {
      return refused(
        raiseSetupRefusal("BOOTSTRAP_NOT_IN_BUCKET", "APPROVED"),
        `${file}: the release does not deliver it from the release bucket`,
      );
    }
  } else if (!delivery.includes("inline") || template.length > INLINE_TEMPLATE_MAX || !text) {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_NOT_INLINE", "APPROVED"),
      `${file}: the release does not deliver it inline`,
    );
  }
  return null;
}

/** Where Warden runs, as the gate stack carries it (src/setup/hosting.ts). */
export type GateHosting = "eks" | "ecs";

const EKS_GATE_PARAMETERS = {
  ClusterName: /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/,
  ClusterSecurityGroupId: /^sg-[0-9a-f]{8,17}$/,
  VpcId: /^vpc-[0-9a-f]{8,17}$/,
  PrivateSubnetIds: /^subnet-[0-9a-f]{8,17}(,subnet-[0-9a-f]{8,17})*$/,
  S3PrefixListId: /^pl-[0-9a-f]{8,17}$/,
};
/** The four values only a cluster gives: on ECS each is empty. */
const CLUSTER_VALUES = ["ClusterName", "ClusterSecurityGroupId", "VpcId", "PrivateSubnetIds"] as const;

/**
 * The hosting a gate's parameters describe, or null when they describe neither: on EKS (Hosting absent, as a gate made
 * before Hosting existed holds it, or "eks") the cluster and its network, each well formed; on ECS every cluster value
 * empty. Both name the region's S3 prefix list.
 */
export function gateHostingOf(parameters: Readonly<Record<string, string>>): GateHosting | null {
  const hosting = parameters.Hosting ?? "eks";
  if (!EKS_GATE_PARAMETERS.S3PrefixListId.test(parameters.S3PrefixListId ?? "")) return null;
  if (hosting === "eks")
    return Object.entries(EKS_GATE_PARAMETERS).every(([key, pattern]) => pattern.test(parameters[key] ?? ""))
      ? "eks"
      : null;
  if (hosting === "ecs") return CLUSTER_VALUES.every((key) => parameters[key] === "") ? "ecs" : null;
  return null;
}

const strictParameter = (name: keyof typeof EKS_GATE_PARAMETERS) =>
  z.object({
    Type: z.literal("String"),
    AllowedPattern: z.literal(EKS_GATE_PARAMETERS[name].source),
    Default: z.never().optional(),
  });
// The same value, or empty: the template's Rules require it on EKS and refuse it on ECS.
const emptyOnEcs = (name: keyof typeof EKS_GATE_PARAMETERS) =>
  z.object({
    Type: z.literal("String"),
    AllowedPattern: z.literal(`^(${EKS_GATE_PARAMETERS[name].source.slice(1, -1)})?$`),
    Default: z.never().optional(),
  });
const resource = (type: string, condition?: string) =>
  z.object({ Type: z.literal(type), Condition: condition === undefined ? z.never().optional() : z.literal(condition) });
const CLUSTER_ARN_SUB = {
  "Fn::Sub": z.literal(`arn:\${AWS::Partition}:eks:\${AWS::Region}:\${AWS::AccountId}:cluster/\${ClusterName}`),
};
const gateFunction = (clusterArn: z.ZodType) =>
  resource("AWS::Lambda::Function").extend({
    Properties: z.object({
      FunctionName: z.literal("wardensec-gate"),
      Environment: z.object({ Variables: z.object({ CLUSTER_ARN: clusterArn }) }),
    }),
  });
const kubeHalf = (condition?: string) =>
  z.object({
    HandsAccessEntry: resource("AWS::EKS::AccessEntry", condition),
    RetireKubeAccessEntry: resource("AWS::EKS::AccessEntry", condition),
    InstallerAccessEntry: resource("AWS::EKS::AccessEntry", condition),
    HandsFunction: resource("AWS::Lambda::Function", condition),
    RetireKubeFunction: resource("AWS::Lambda::Function", condition),
  });

// A gate template from before Hosting: EKS only, every cluster value required, the Kubernetes half always made.
const EKS_GATE = z.object({
  Parameters: z.object({
    Hosting: z.never().optional(),
    ClusterName: strictParameter("ClusterName"),
    ClusterSecurityGroupId: strictParameter("ClusterSecurityGroupId"),
    VpcId: strictParameter("VpcId"),
    PrivateSubnetIds: z.object({ Type: z.literal("CommaDelimitedList"), Default: z.never().optional() }),
    S3PrefixListId: strictParameter("S3PrefixListId"),
  }),
  Resources: kubeHalf().extend({ GateFunction: gateFunction(z.object(CLUSTER_ARN_SUB)) }),
});

// A gate template with Hosting: the Kubernetes half and the head's cluster only under IsEks, and the Rules that hold
// the cluster values to the hosting.
const HOSTED_GATE = z.object({
  Parameters: z.object({
    Hosting: z.object({
      Type: z.literal("String"),
      Default: z.literal("eks"),
      AllowedValues: z.tuple([z.literal("eks"), z.literal("ecs")]),
    }),
    ClusterName: emptyOnEcs("ClusterName"),
    ClusterSecurityGroupId: emptyOnEcs("ClusterSecurityGroupId"),
    VpcId: emptyOnEcs("VpcId"),
    PrivateSubnetIds: z.object({ Type: z.literal("CommaDelimitedList"), Default: z.never().optional() }),
    S3PrefixListId: strictParameter("S3PrefixListId"),
  }),
  Rules: z.object({
    ClusterOnEks: z.object({
      RuleCondition: z.object({ "Fn::Equals": z.tuple([z.object({ Ref: z.literal("Hosting") }), z.literal("eks")]) }),
    }),
    NoClusterOnEcs: z.object({
      RuleCondition: z.object({ "Fn::Equals": z.tuple([z.object({ Ref: z.literal("Hosting") }), z.literal("ecs")]) }),
    }),
  }),
  Conditions: z.object({
    IsEks: z.object({ "Fn::Equals": z.tuple([z.object({ Ref: z.literal("Hosting") }), z.literal("eks")]) }),
  }),
  Resources: kubeHalf("IsEks").extend({
    GateFunction: gateFunction(
      z.object({ "Fn::If": z.tuple([z.literal("IsEks"), z.object(CLUSTER_ARN_SUB), z.literal("")]) }),
    ),
  }),
});

/** The hostings a gate template serves: EKS alone before Hosting existed, both since; none for any other shape. */
export function gateTemplateHostings(template: Uint8Array): readonly GateHosting[] {
  try {
    const parsed = parseTemplateStrict(template);
    if (HOSTED_GATE.safeParse(parsed).success) return ["eks", "ecs"];
    return EKS_GATE.safeParse(parsed).success ? ["eks"] : [];
  } catch (e) {
    if (e instanceof CanonError) return [];
    throw e;
  }
}

const changeSetNameOf = (arn: string | undefined): string | null =>
  /^arn:aws(-[a-z]+)*:cloudformation:[a-z0-9-]+:[0-9]{12}:changeSet\/([A-Za-z0-9-]{1,128})\/[A-Za-z0-9-]+$/.exec(
    arn ?? "",
  )?.[2] ?? null;

/**
 * `foreign`: a stack A02 cannot continue from. `own` when this release's change set made it and its create failed (an
 * earlier run of this A02); otherwise another release, or someone else, made it. `failed`: this release's own release
 * store or gate whose create failed, which A02 deletes as Wardensec-Deploy inside a window once the person says yes,
 * then creates again.
 */
type Existing =
  | { kind: "absent" }
  // `updated`: the gate, since updated by the gate's own checked plans (A06c, its sweep, genesis).
  | { kind: "ours"; described: Described; updated?: true }
  // `changeSetId`: this install's own CREATE receipt's, when the stack AWS describes names no change set.
  | { kind: "failed"; status: string; described: Described; changeSetId?: string }
  | { kind: "foreign"; status: string; own: boolean; described: Described };

const TemplateOut = z.object({ TemplateBody: z.string().optional() });

async function originalTemplate(aws: AwsCaller, stack: string): Promise<string | undefined> {
  const result = await aws.call(
    "cloudformation",
    "GetTemplate",
    { StackName: stack, TemplateStage: "Original" },
    TemplateOut,
  );
  return result.TemplateBody;
}

/** The bootstrap stacks CloudFormation runs as Wardensec-Deploy, from their create on. */
const UNDER_DEPLOY: ReadonlySet<BootstrapStack> = new Set([RELEASE_STACK, STACK_NAMES.gate]);
/**
 * The gate's own updates after A02 made it, each a plan the gate checked and ran as Wardensec-Deploy: A06c's
 * AuthorityBucket, its sweep's GateBootstrap and genesis's GenesisHash. Each leaves it UPDATE_COMPLETE, or
 * UPDATE_ROLLBACK_COMPLETE when one rolled back to what it held.
 */
const GATE_UPDATED = new Set(["UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"]);
/** A failed create's states a delete takes the stack out of. */
const DELETABLE = new Set(["ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "DELETE_FAILED"]);

/** A release store this release created whose seal did not finish: rolled back, stuck, or still running. */
const UNSEALED = new Set([
  "UPDATE_IN_PROGRESS",
  "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
  "UPDATE_ROLLBACK_IN_PROGRESS",
  "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS",
  "UPDATE_ROLLBACK_COMPLETE",
  "UPDATE_ROLLBACK_FAILED",
]);

/**
 * The base is the administrator's own stack, which they update by hand on its own template (Install > Parameters): an
 * update that leaves this release's create change set and template on it is still ours.
 */
async function existing(
  aws: AwsCaller,
  stack: BootstrapStack,
  release: VerifiedRelease,
  foundationTemplate?: Buffer | null,
  receipts?: BootstrapReceipts,
): Promise<Existing> {
  const d = stack === STACK_NAMES.base ? await describeBaseConclusively(aws) : await describe(aws, stack);
  if (d === null || d.StackStatus === "REVIEW_IN_PROGRESS") return { kind: "absent" };
  const named = changeSetNameOf(d.ChangeSetId);
  const status = d.StackStatus ?? "";
  const live = Object.fromEntries((d.Parameters ?? []).map((p) => [p.ParameterKey ?? "", p.ParameterValue ?? ""]));
  // The release store's one update, the bootstrap's removal, is this tree's too, and so is the deploy policies' update
  // to the base's values.
  const seal =
    (stack === RELEASE_STACK || stack === RELEASE_FOUNDATION_STACK) &&
    sealAttemptOf(release.release_sha256, named) !== null;
  // A store update that rolled back after the store was sealed is still this release's: the next run updates it again.
  const sealed =
    status === "UPDATE_COMPLETE" &&
    (seal ||
      // The administrator's own update of the base, which keeps this release's create change set as its last.
      ([STACK_NAMES.base, SIGN_IN_STACK, BOUNDARIES_STACK, RELEASE_FOUNDATION_STACK].some((name) => name === stack) &&
        d.RoleARN === undefined &&
        named === bootstrapChangeSetName(release.release_sha256, stack)) ||
      (stack === BASE_DEPLOY_STACK && named === bootstrapFollowName(release.release_sha256, deployValuesOf(live))));
  const unsealed = seal && UNSEALED.has(status);
  // The gate after its own updates names their change set, not A02's: it is still A02's while it runs as
  // Wardensec-Deploy on this release's template (read below).
  const updated = stack === STACK_NAMES.gate && GATE_UPDATED.has(status) && DEPLOY_ROLE.test(d.RoleARN ?? "");
  const own = bootstrapChangeSetName(release.release_sha256, stack);
  // A create that rolled back may name no change set (live: the gate after an adopted change set's execute). This
  // install's own CREATE receipt for that exact stack ARN and this release's change-set name proves it A02's then;
  // only then: a change set the stack does name, another one or one that cannot be read, is never outweighed by it.
  const receipted =
    (d.ChangeSetId ?? undefined) === undefined &&
    UNDER_DEPLOY.has(stack) &&
    DELETABLE.has(status) &&
    d.StackId !== undefined
      ? (receipts?.forStack?.(stack) ?? []).find((r) => r.name === own && r.stackId === d.StackId)
      : undefined;
  const created = named === own || receipted !== undefined;
  const failed = created && UNDER_DEPLOY.has(stack) && DELETABLE.has(status) && DEPLOY_ROLE.test(d.RoleARN ?? "");
  const ours = created || sealed || unsealed || updated;
  if (
    !ours ||
    (!failed && !sealed && !unsealed && !updated && status !== "CREATE_COMPLETE" && status !== "CREATE_IN_PROGRESS")
  ) {
    return { kind: "foreign", status, own: created, described: d };
  }
  const hosting = d.Parameters?.find((p) => p.ParameterKey === "Hosting")?.ParameterValue;
  const line = release.text.files.find((f) => f.name === bootstrapTemplateFile(stack, hosting));
  const template = d.StackId === undefined ? undefined : await originalTemplate(aws, d.StackId);
  const verified =
    stack === RELEASE_FOUNDATION_STACK
      ? foundationTemplate && template !== undefined && foundationTemplate.equals(Buffer.from(template))
      : line !== undefined && template !== undefined && sha256(template) === line.sha256;
  if (!verified) {
    return { kind: "foreign", status, own: false, described: d };
  }
  if (failed)
    return receipted === undefined
      ? { kind: "failed", status, described: d }
      : { kind: "failed", status, described: d, changeSetId: receipted.changeSetId };
  return updated ? { kind: "ours", described: d, updated: true } : { kind: "ours", described: d };
}

const accountOf = (stackId: string | undefined): string =>
  /^arn:aws(-[a-z]+)*:cloudformation:[a-z0-9-]+:([0-9]{12}):stack\//.exec(stackId ?? "")?.[2] ?? "";

/**
 * Whether the gate, updated since A02 made it, still runs what the release store holds: the template CloudFormation
 * last ran and the gate zip it names are both objects in the release bucket at their content address (this release's,
 * put by A02, or a release A03 stocked since), each read back by its SHA-256. Null when they are; otherwise what is not.
 * A gate whose own update rolled back is read the same way: what it rolled back to is what it ran before.
 */
async function gateRunsStock(aws: AwsCaller, d: Described, bucket: string): Promise<string | null> {
  const stack = STACK_NAMES.gate;
  const account = accountOf(d.StackId);
  if (!BUCKET.test(bucket) || !ACCOUNT.test(account)) return `${stack} names no release bucket in its account`;
  const live = Object.fromEntries((d.Parameters ?? []).map((p) => [p.ParameterKey ?? "", p.ParameterValue ?? ""]));
  const template = await originalTemplate(aws, stack);
  if (template === undefined) return `${stack}'s template could not be read`;
  const hosting = gateHostingOf(live);
  if (hosting === null || !gateTemplateHostings(Buffer.from(template)).includes(hosting))
    return `${stack} does not run a template for its hosting`;
  const held: [string, string][] = [
    ["template", sha256(template)],
    ["gate zip", live.GateZipSha256 ?? ""],
  ];
  for (const [what, hex] of held) {
    if (!HEX64.test(hex)) return `${stack} names no ${what} hash`;
    try {
      const head = await aws.call(
        "s3",
        "HeadObject",
        { Bucket: bucket, Key: releaseObjectKey(hex), ChecksumMode: "ENABLED", ExpectedBucketOwner: account },
        HeadOut,
      );
      if (head.ChecksumSHA256 !== Buffer.from(hex, "hex").toString("base64")) {
        return `${stack}'s ${what} is not the object the release store holds at its address`;
      }
    } catch (e) {
      if (e instanceof AwsCallError && (e.httpStatus === 404 || e.httpStatus === 403 || e.code === "NotFound")) {
        return `${stack}'s ${what} is not one the release store holds`;
      }
      throw e;
    }
  }
  return null;
}

const shownStatus = (status: string): string => (/^[A-Z_]{1,40}$/.test(status) ? status : "status unread");

/** A change set name A02 gives, under any release: the create, the seal and its attempts, the follow. */
const A02_MARK = /^wd-bootstrap-(?:(?:seal|follow)-)?[0-9a-f]{16}(?:-[0-9]{1,3})?$/;

const installOf = (d: Described): string =>
  (d.Parameters ?? []).find((p) => p.ParameterKey === "InstallId")?.ParameterValue ??
  d.Tags?.find((t) => t.Key === "wardensec:install")?.Value ??
  "";

/**
 * The install an earlier release's A02 left, stopped before its first signature: every stack carries A02's change set
 * name (or is this release's own) and one install id, and the gate holds no genesis hash. `warden uninstall` removes
 * exactly those. Null when any stack fails that: the foreign case.
 */
function stoppedInstall(found: ReadonlyMap<BootstrapStack, Existing>): string | null {
  const ids = new Set<string>();
  let other = false;
  for (const stack of BOOTSTRAP_STACKS) {
    const e = found.get(stack);
    if (e === undefined || e.kind === "absent") continue;
    if (e.kind === "foreign" && !e.own) other = true;
    const d = e.described;
    if (e.kind !== "ours" && !A02_MARK.test(changeSetNameOf(d.ChangeSetId) ?? "")) return null;
    if ((d.Parameters ?? []).some((p) => p.ParameterKey === "GenesisHash" && (p.ParameterValue ?? "") !== "")) {
      return null;
    }
    const id = installOf(d);
    if (!INSTALL_ID.test(id)) return null;
    ids.add(id);
  }
  return other && ids.size === 1 ? ([...ids][0] ?? null) : null;
}

/** Why A02 stops at a stack it cannot continue from: the same words on `show` and on `do`. */
function foreignDetail(
  stack: BootstrapStack,
  e: Extract<Existing, { kind: "foreign" }>,
  stopped: string | null,
): string {
  if (e.own) {
    return `${stack} exists (${shownStatus(e.status)}) from an earlier run of this release's A02 whose create failed; A02 continues only from a stack that finished, and nothing was written`;
  }
  return stopped !== null
    ? `${stack} exists (${shownStatus(e.status)}) from install ${stopped}, which an earlier Warden release set up and which stopped before its first signature; this release's A02 does not adopt it, and nothing was written`
    : `${stack} exists (${shownStatus(e.status)}) and this release's bootstrap did not create it, so A02 will not adopt it; nothing was written`;
}

const UNINSTALL_IN_ORDER =
  "`warden uninstall` checks that the stacks belong to one install and removes them in order. Then run warden setup go again.";

/**
 * Whether the release foundation stands. It holds the deploy journal the base names, and nothing removes it once the
 * base is gone. An unreadable answer counts as standing.
 */
async function foundationStands(aws: AwsCaller, found: ReadonlyMap<BootstrapStack, Existing>): Promise<boolean> {
  const base = found.get(STACK_NAMES.base);
  if (
    base !== undefined &&
    base.kind !== "absent" &&
    base.described.Parameters?.some((p) => p.ParameterKey === "DeployJournalVersion" && !!p.ParameterValue)
  )
    return true;
  try {
    const foundation = await describe(aws, RELEASE_FOUNDATION_STACK, true);
    return foundation !== null && foundation.StackStatus !== "REVIEW_IN_PROGRESS";
  } catch {
    return true;
  }
}

/** The base's own create failed while the foundation stands. `warden uninstall` needs a working base, so it is not named. */
const failedBaseLines = (status: string): string[] => [
  `The create of ${STACK_NAMES.base} failed (${shownStatus(status)}). Do not delete it by hand: the release foundation still stands and holds this install's deploy journal.`,
  `Neither setup nor \`warden uninstall\` can continue from this state. Send the failure and the run record to ${VENDOR_CONTACT.support}.`,
];

/** The person's next step past stacks A02 cannot continue from; this release's own failed ones A02 deletes itself. */
async function clearLines(
  aws: AwsCaller,
  found: ReadonlyMap<BootstrapStack, Existing>,
  region: string,
  stopped: string | null,
): Promise<string[]> {
  if (stopped !== null) {
    return [
      `These stacks are install ${stopped}'s. An earlier release made them, and its setup stopped before the first signature.`,
      "`warden uninstall` removes them in one command. It prints the install id and asks you to type it. It opens and closes its own deploy window for the stacks that need one.",
      "Then run warden setup go again.",
    ];
  }
  const stuck = [...found.values()].flatMap((e) =>
    e.kind === "foreign" && e.status === "UPDATE_ROLLBACK_FAILED" && e.described.StackId ? [e.described.StackId] : [],
  );
  if (stuck.length > 0) return stuck.flatMap((id) => stuckRollbackLines(id, region));
  const blocking = [...BOOTSTRAP_STACKS].reverse().flatMap((stack) => {
    const e = found.get(stack);
    return e?.kind === "foreign" ? [{ stack, e }] : [];
  });
  const putBack = blocking.find(({ e }) => e.status === "UPDATE_ROLLBACK_COMPLETE");
  if (putBack !== undefined)
    return [
      `${putBack.stack} is ${putBack.e.status}: CloudFormation put its last update back, so it still holds what it held before. Do not delete it.`,
      UNINSTALL_IN_ORDER,
    ];
  const stands = await foundationStands(aws, found);
  const baseGone = (found.get(STACK_NAMES.base)?.kind ?? "absent") === "absent";
  // A02 keeps the stacks that finished, so only this release's own failed creates go.
  const failedCreate = ({ stack, e }: (typeof blocking)[number]) =>
    e.own &&
    DELETABLE.has(e.status) &&
    e.described.RoleARN === undefined &&
    (stack === RELEASE_FOUNDATION_STACK ? baseGone : stack !== STACK_NAMES.base || !stands);
  if (blocking.every(failedCreate))
    return [
      "Only the create of these stacks failed. Remove only them, newest first:",
      ...blocking.map(({ stack }) => `  aws cloudformation delete-stack --stack-name ${stack} --region ${region}`),
      "then run warden setup again: A02 keeps the stacks that finished.",
    ];
  const failedBase = stands ? blocking.find((b) => b.stack === STACK_NAMES.base && b.e.own) : undefined;
  if (failedBase !== undefined) return failedBaseLines(failedBase.e.status);
  if (stands)
    return [
      "Do not delete these stacks by hand. The release foundation holds this install's deploy journal and cannot be removed once the base is gone.",
      UNINSTALL_IN_ORDER,
    ];
  const lines = [
    "These stacks are yours, left by an A02 that did not finish. This release continues only from stacks its own A02 made and that settled; to run A02 again, remove them, newest first:",
  ];
  const blocked: string[] = [];
  for (const stack of [...BOOTSTRAP_STACKS].reverse()) {
    const e = found.get(stack);
    if (e === undefined || e.kind === "absent" || e.kind === "failed") continue;
    const d = e.described;
    const status = d.StackStatus ?? "";
    if (status === "ROLLBACK_COMPLETE" || d.RoleARN === undefined) {
      lines.push(`  aws cloudformation delete-stack --stack-name ${stack} --region ${region}`);
      continue;
    }
    blocked.push(
      `${stack} (${shownStatus(status)}) runs as Wardensec-Deploy and still holds what it made; a delete by hand runs as that role, which holds no grant outside a deploy window, and this release's A02 removes only the stacks it made itself, so it cannot remove this one.`,
    );
  }
  if (blocked.length > 0) return [...blocked, FOREIGN_LAST];
  return [...lines, "then run warden setup again."];
}

const FOREIGN_LAST =
  "`warden uninstall` removes one install's stacks: each carries A02's change set and that install's id. These do not all, so Warden removes none of them, and A02 stops at this stack. Whoever made them removes them; then run warden setup go again.";

/** The fixed-name limit, said on the A02 card and on the stop when another install holds the account. */
export const ONE_INSTALL_SENTENCE =
  "One AWS account holds one Warden install, in one Region, because its resource names are fixed.";

type Surveyed =
  | { ok: true; found: Map<BootstrapStack, Existing> }
  | { ok: false; code: BootstrapCode; detail: string; next: string[]; command?: string };

/**
 * The bootstrap stacks as they stand, or the stack A02 cannot continue from with the person's next step. `show` and
 * `do` both ask this, so the card never predicts a create the act would then refuse.
 */
async function survey(
  aws: AwsCaller,
  release: VerifiedRelease,
  region: string,
  foundationTemplate?: Buffer | null,
  receipts?: BootstrapReceipts,
): Promise<Surveyed> {
  const found = new Map<BootstrapStack, Existing>();
  for (const stack of BOOTSTRAP_STACKS) {
    if (stack === RELEASE_FOUNDATION_STACK && !foundationTemplate) found.set(stack, { kind: "absent" });
    else found.set(stack, await existing(aws, stack, release, foundationTemplate, receipts));
  }
  for (const [stack, existing] of found) {
    if (administratorBaseStack(stack) && existing.kind !== "absent" && existing.described.RoleARN !== undefined)
      return {
        ok: false,
        code: raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
        detail: `${stack} has a CloudFormation service role; setup requires an administrator-owned base stack.`,
        next: [],
      };
  }
  const gate = found.get(STACK_NAMES.gate);
  if (gate !== undefined && gate.kind !== "absent" && describedHosting(gate.described) === null) {
    return {
      ok: false,
      code: raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
      detail: "the existing gate holds neither an EKS cluster and its network settings nor ECS hosting",
      next: [],
    };
  }
  const stopped = stoppedInstall(found);
  for (const stack of BOOTSTRAP_STACKS) {
    const e = found.get(stack);
    if (e?.kind === "foreign") {
      return {
        ok: false,
        code: raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
        detail: foreignDetail(stack, e, stopped),
        next: await clearLines(aws, found, region, stopped),
        ...(stopped === null ? {} : { command: shortCommand("uninstall") }),
      };
    }
  }
  if (found.get(STACK_NAMES.base)?.kind === "absent") {
    const held = await accountHeld(aws, region, ONE_INSTALL_SENTENCE);
    if (held !== null) return held;
  }
  const ceilings = found.get(BOUNDARIES_STACK);
  const owned =
    ceilings?.kind === "ours" &&
    ceilings.described.Outputs?.some(
      (o) => o.OutputKey === "DeliveryPolicyName" && o.OutputValue === "wardensec-log-delivery",
    ) === true;
  const refusal = await logPolicyRefusal(aws, region, owned);
  if (refusal !== null)
    return {
      ok: false,
      code: raiseSetupRefusal("BOOTSTRAP_LOG_POLICY", "APPROVED"),
      detail: refusal,
      next: [],
    };
  return { ok: true, found };
}

/**
 * A stack A02 cannot continue from, with why and the next step; null when A02 can run (this release's own failed
 * release store or gate is no blocker: A02 deletes it first, once the person says yes). Reads only.
 */
export async function bootstrapBlocker(
  aws: AwsCaller,
  release: VerifiedRelease,
  region: string,
  window?: WindowPort,
  receipts?: BootstrapReceipts,
  resumePlan?: string,
): Promise<{ code: BootstrapCode; detail: string; next: string[]; command?: string } | null> {
  const s = await survey(aws, release, region, undefined, receipts);
  if (!s.ok)
    return { code: s.code, detail: s.detail, next: s.next, ...(s.command === undefined ? {} : { command: s.command }) };
  const applier = await applierScopeBlocker(aws, release, s.found);
  if (applier !== null) return { code: applier.code, detail: applier.detail, next: [] };
  if (window === undefined) return null;
  const base = s.found.get(STACK_NAMES.base);
  const described = base?.kind === "ours" ? base.described : undefined;
  const generation = described?.Parameters?.find(({ ParameterKey }) => ParameterKey === "DeployJournalVersion");
  const role = described?.Outputs?.find(({ OutputKey }) => OutputKey === "DeployRoleArn")?.OutputValue;
  if (!generation?.ParameterValue && !role?.endsWith("/Wardensec-DeployV2"))
    return existingWindowBlocker(s.found, window);
  let head: SerialHead | null | undefined;
  try {
    const install = described?.Parameters?.find(({ ParameterKey }) => ParameterKey === "InstallId")?.ParameterValue;
    const account = accountOf(described?.StackId);
    const partition = described?.StackId?.split(":")[1];
    if (!install || !account || !partition) throw new WindowJournalHold("The base identity is unreadable.");
    const estate = await readSerialWindowEstate(aws, { install, account, partition, region });
    head = await estate?.journal.read();
    // Only the same approved walk can proceed to the recovery check at open.
    if (
      estate?.close &&
      head &&
      resumePlan &&
      head.state.plan === resumePlan &&
      head.state.run === serialRunId(resumePlan) &&
      !head.state.frozen &&
      !head.state.baseUpdate &&
      (head.state.lease || head.state.pending || head.state.phase === "recovery")
    ) {
      await estate.verify(head);
      const role = callerWindowPort({ aws, account, partition, roleGeneration: "2" });
      const deadline = windowRecoverableAt(head, await role.roleTags());
      if (estate.journal.clock(await estate.journal.current(head)).lower < deadline)
        return {
          code: raiseSetupRefusal("GATE_DEPLOY_WINDOW_BUSY", "APPROVED"),
          detail: `The previous deploy window is still held. Resume setup at or after ${new Date(deadline).toISOString()}`,
          next: [],
        };
      return null;
    }
    if (
      !estate ||
      !head ||
      !["admitted", "released", "sample1"].includes(head.state.phase) ||
      (head.state.phase === "sample1" &&
        (!estate.close || !canResumeSealedClose(head.state, estate.journal.clock(head).upper))) ||
      head.state.pending ||
      head.state.baseUpdate
    )
      throw new WindowJournalHold("The verified deploy journal has an unresolved transition.");
    const scope = { install, account, partition, region };
    const roleUnbound =
      head.state.phase === "admitted" &&
      head.state.scope === serialEstateDigest(scope) &&
      head.state.role === serialRoleIntent(scope);
    if (!roleUnbound) await estate.verify(head);
    return null;
  } catch {
    return {
      code: raiseSetupRefusal("GATE_DEPLOY_WINDOW_BUSY", "APPROVED"),
      detail: busyWindowDetail(head),
      next: ["Run warden setup recover --window with the approved administrator session."],
    };
  }
}

/** The window's own reason for stopping, unless the cleanup text already carries it. */
export function windowStopCause(original: unknown, cleanup: string) {
  if (!(original instanceof WindowDiagnostic)) return "";
  const message = original.message.replace(/\.$/, "");
  return cleanup.includes(message) ? "" : `${message}.`;
}

/** Names what holds the serial window and the earliest time its recovery can act. */
export function busyWindowDetail(head: SerialHead | null | undefined) {
  const held = "The deploy window on role/Wardensec-DeployV2 needs its original approved recovery.";
  if (!head) return held;
  const { phase, pending, lease } = head.state;
  const at = (ms: number) => new Date(ms).toISOString();
  const facts = [
    `phase ${phase}`,
    `pending ${pending ? pending.action : "none"}`,
    ...(lease ? [`lease ${lease.key} until ${at(lease.until)}`] : []),
  ].join(", ");
  const when =
    lease || pending ? ` warden setup recover --window can act no earlier than ${at(recoveryDeadline(head))}.` : "";
  return `${held} Its journal reads ${facts}.${when}`;
}

async function applierScopeBlocker(
  aws: AwsCaller,
  release: VerifiedRelease,
  found: ReadonlyMap<BootstrapStack, Existing>,
): Promise<Refused | null> {
  if (!release.text.files.some(({ name }) => name === APPLIER_ZIP)) return null;
  let app: Described | null;
  try {
    app = await describe(aws, APPLIER_STACK);
  } catch (error) {
    if (!(error instanceof AwsCallError)) throw error;
    return refused(
      raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      "The administrator applier stack could not be read.",
    );
  }
  if (app === null) return null;
  const base = found.get(STACK_NAMES.base);
  const install = (stack: Described) =>
    stack.Parameters?.find(({ ParameterKey }) => ParameterKey === "InstallId")?.ParameterValue;
  const baseInstall = base?.kind === "ours" ? (install(base.described) ?? "") : "";
  const foreign = refused(
    raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
    "The applier stack does not belong to this administrator setup.",
  );
  if (base?.kind !== "ours" || app.RoleARN !== undefined || !INSTALL_ID.test(baseInstall)) return foreign;
  if (install(app) === baseInstall) return null;
  // An earlier A02 that stopped after making the applier's create change set leaves an empty review record with no
  // parameters of its own: it is this setup's only when its change sets name this install.
  if (app.StackStatus !== "REVIEW_IN_PROGRESS" || app.StackId === undefined) return foreign;
  try {
    return (await shellApplierInstall(aws, app.StackId)) === baseInstall ? null : foreign;
  } catch (error) {
    if (!(error instanceof AwsCallError)) throw error;
    return refused(
      raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      `The administrator applier stack's change sets could not be read (cloudformation:${error.action} answered ${error.code}).`,
    );
  }
}

async function existingWindowBlocker(
  found: ReadonlyMap<BootstrapStack, Existing>,
  window: WindowPort,
): Promise<{ code: BootstrapCode; detail: string; next: string[] } | null> {
  let held: string | null;
  try {
    held =
      found.get(BASE_DEPLOY_STACK)?.kind === "ours"
        ? await readWindowHold(window)
        : ((await window.closure?.pending()) ?? null);
  } catch (e) {
    held =
      e instanceof AwsCallError
        ? `${e.service}:${e.action} failed (${e.code})`
        : "the stored intent or IAM closure evidence could not be read";
  }
  return held === null
    ? null
    : {
        code: raiseSetupRefusal("GATE_DEPLOY_WINDOW_BUSY", "APPROVED"),
        detail: `the deploy window on role/${windowDeployRoleName(window)} is not verified closed: ${held}`,
        next: windowRecovery(windowDeployRoleName(window)),
      };
}

/** The hosting a gate stack holds; null when its parameters describe neither, or name one twice. */
function describedHosting(gate: Described): GateHosting | null {
  const parameters = gate.Parameters ?? [];
  const live = Object.fromEntries(parameters.map((p) => [p.ParameterKey ?? "", p.ParameterValue ?? ""]));
  return Object.keys(live).length === parameters.length ? gateHostingOf(live) : null;
}

function decidedMatch(d: Described, input: BootstrapInput, stack: BootstrapStack): boolean {
  const live = new Map((d.Parameters ?? []).map((p) => [p.ParameterKey ?? "", p.ParameterValue ?? ""]));
  const approved =
    stack === BOUNDARIES_STACK || stack === SIGN_IN_STACK
      ? Object.keys(input.parameters)
      : stack === STACK_NAMES.base
        ? ["PublicZoneName", "ExistingPublicZoneId", "ApprovedTrailLogGroupArn", "ApprovedEksAuditLogGroupArn"]
        : [];
  for (const k of [...A02_DECIDES, "OrgId", ...approved]) {
    const want = input.parameters[k];
    if (want === undefined) continue;
    // A re-run reads the install id back from the base rather than drawing one: it must still be one.
    if (want === "" && k === "InstallId") {
      if (!INSTALL_ID.test(live.get(k) ?? "")) return false;
      continue;
    }
    // Once removed, the bootstrap stays removed: a re-run never names it again.
    if (k === "BootstrapPrincipalArn" && live.get(k) === "") continue;
    if ((live.get(k) ?? (k === "OrgId" ? "" : undefined)) !== want) return false;
  }
  return (d.RoleARN ?? undefined) === input.roleArn;
}

/** Creates one bootstrap stack by a CREATE change set; "already" when this release's own change set created it. */
export { bootstrapCreateToken } from "../../install/eks-create-receipt.js";

export async function bootstrapStack(deps: BootstrapDeps, input: BootstrapInput): Promise<BootstrapResult> {
  const check = input.beforeAdmissionSend;
  const { stack, release, template } = input;
  const bad = templateRefusal(stack, release, template, input.parameters.Hosting, input.foundationCarrier);
  if (bad !== null) return bad;
  const name = stack as BootstrapStack;
  const badParam = paramRefusal(name, release, input);
  if (badParam !== null) return badParam;
  const src = input.fromBucket;
  if ((name === STACK_NAMES.gate) !== (src !== undefined)) {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_NOT_IN_BUCKET", "APPROVED"),
      `${stack}.yaml: only the install service's template is read from the release bucket`,
    );
  }
  const hosting = name === STACK_NAMES.gate ? gateHostingOf(input.parameters) : null;
  if (name === STACK_NAMES.gate && (hosting === null || !gateTemplateHostings(template).includes(hosting))) {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      "A02 requires a gate template that serves its hosting, and that hosting's cluster and network settings",
    );
  }
  const found = await existing(
    deps.aws,
    name,
    release,
    input.foundationCarrier === undefined ? null : verifiedReleaseFoundation(input.foundationCarrier, release),
  );
  if (name === STACK_NAMES.gate && found.kind !== "absent" && describedHosting(found.described) !== hosting) {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
      `the existing gate is not one for ${hosting ?? "this"} hosting`,
    );
  }
  if (found.kind === "ours" && found.updated === true) {
    // The gate's own updates change what A02 gave it (GateBootstrap, and its zip once it runs its own copy): what
    // stays A02's is the install, the bucket and the role, and the gate still runs what the release store holds.
    const live = new Map((found.described.Parameters ?? []).map((p) => [p.ParameterKey ?? "", p.ParameterValue ?? ""]));
    const same = (["InstallId", "ReleaseBucket"] as const).every((k) => live.get(k) === input.parameters[k]);
    const held = same ? await gateRunsStock(deps.aws, found.described, src?.bucket ?? "") : null;
    if (!same || found.described.RoleARN !== input.roleArn || held !== null) {
      return refused(
        raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
        `${stack} was updated since this release's A02 made it and ${held ?? "does not hold this install's id, release bucket or deploy role"}; nothing was written`,
      );
    }
    return { state: "already", stackId: found.described.StackId ?? name };
  }
  if (found.kind === "ours") {
    if (!decidedMatch(found.described, input, name)) {
      return refused(
        raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
        `${stack} exists but does not hold the values this release's bootstrap decides; the bootstrap tree creates and never updates`,
      );
    }
    return { state: "already", stackId: found.described.StackId ?? name };
  }
  if (found.kind === "foreign")
    return refused(
      raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
      foreignDetail(name, found, null),
    );
  if (found.kind === "failed") {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
      `${stack} exists (${shownStatus(found.status)}) from an earlier run of this release's A02 whose create failed; A02 deletes it before it creates it again`,
    );
  }

  let expected: ReturnType<typeof templateResources>;
  try {
    expected = templateResources(template, input.parameters, {
      region: deps.region,
      account: input.eksReceipt?.account ?? input.roleArn?.split(":")[4] ?? "",
      partition: input.roleArn?.split(":")[1] ?? "aws",
    });
  } catch {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_TEMPLATE_MISMATCH", "APPROVED"),
      `The resources for ${stack} could not be determined. Nothing was submitted.`,
    );
  }

  const changeSetName = bootstrapChangeSetName(release.release_sha256, name);
  const deploy = input.roleArn !== undefined;
  const createToken = bootstrapCreateToken(changeSetName, input.parameters, input.roleArn);
  // This install's own unexecuted change set from an earlier session, proved by its original CREATE receipt.
  const useProposalJournal = deps.walk !== undefined && deps.receipts?.findProposal !== undefined;
  const stale = useProposalJournal
    ? { state: "unproven" as const }
    : await clearReceiptedChangeSet(deps, name, changeSetName, createToken, input.roleArn);
  if (stale.state === "stuck")
    return refused(raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"), stale.detail, stale.next);
  // A request after a cleared one carries a token of its own: CloudFormation may answer a repeated token with the
  // change set it made for it, which is gone.
  const clientToken =
    stale.state === "cleared" ? `${createToken}-${sha256(stale.changeSetId).slice(0, 8)}` : createToken;
  // A decline holds while its shell stands: the walk adopts an acknowledged change set, and only the receipt keeps it.
  const declined = useProposalJournal ? deps.receipts?.find(stack, changeSetName, createToken) : null;
  const shellStands = async (stackId: string) => {
    const d = await describe(deps.aws, stackId, true).catch(() => undefined);
    return d === undefined || (d?.StackId === stackId && d.StackStatus === "REVIEW_IN_PROGRESS");
  };
  if (declined?.declined === true && (await shellStands(declined.stackId)))
    return {
      state: "not_executed",
      changeSetId: declined.changeSetId,
      cleanup: [
        `${stack}'s change set ${declined.changeSetId} was declined earlier and was not executed. If it should not run, an administrator deletes only it: aws cloudformation delete-change-set --change-set-name ${declined.changeSetId} --region ${deps.region}`,
      ],
    };
  const receiptText = `${EKS_CREATE_RECEIPT}${release.release_sha256} ${sha256(template)}`;
  const requestAs = (Description: string) => ({
    StackName: stack,
    ChangeSetName: changeSetName,
    ChangeSetType: "CREATE",
    ClientToken: clientToken,
    ...(src === undefined
      ? { TemplateBody: Buffer.from(template).toString("utf8") }
      : {
          TemplateURL: templateUrl(src.bucket, deps.region, {
            key: src.key,
            version_id: src.version,
            sha256: sha256(template),
          }),
        }),
    Capabilities: ["CAPABILITY_NAMED_IAM"],
    Description,
    ...(input.roleArn === undefined ? {} : { RoleARN: input.roleArn }),
    Parameters: Object.keys(input.parameters)
      .sort()
      .map((k) => ({ ParameterKey: k, ParameterValue: input.parameters[k] ?? "" })),
  });
  // Only a run that finds every stack absent words its CREATE with the receipt. The run that resumes it finds some of
  // them standing, and must continue the request the first one saved rather than propose a second.
  const eksReceipt =
    input.eksReceipt ??
    (deps.walk && proposalSaved(deps, deps.walk, stack, release.release_sha256, requestAs(receiptText))
      ? input.firstRunReceipt
      : undefined);
  const request = requestAs(
    eksReceipt === undefined ? `wardensec bootstrap ${release.release_sha256.slice(0, 16)}` : receiptText,
  );
  // The stack this approval's saved request made was deleted since (removed by its administrator after a stop): that
  // request is spent, and the same approval makes the stack afresh.
  if (useProposalJournal && deps.walk !== undefined && found.kind === "absent")
    await retireDeletedCreate(
      deps.aws,
      deps.receipts,
      { stack, account: deps.walk.account, region: deps.region },
      request,
      proposalRecovery(deps, deps.walk, release.release_sha256).approval,
    );
  const make = async (recoverOnly = false) => {
    await input.beforeAdmissionSend?.();
    if (!deploy) requireSetupStackBudget(0, proposalBudgetMs());
    let proof: WalkStackProof | undefined;
    if (deps.walk) {
      const operation: WalkStackOperation =
        name === STACK_NAMES.base
          ? "A02:base"
          : name === SIGN_IN_STACK
            ? "A02:sign-in"
            : name === BOUNDARIES_STACK
              ? "A02:boundaries"
              : name === BASE_DEPLOY_STACK
                ? input.parameters.Hosting === "ecs"
                  ? "A02:deploy-ecs"
                  : "A02:deploy-eks"
                : name === RELEASE_STACK
                  ? "A02:release"
                  : name === RELEASE_FOUNDATION_STACK
                    ? "A02:release-foundation"
                    : "A02:gate";
      proof = checkBootstrapWalk(
        deps.walk,
        operation,
        stack,
        input.parameters,
        release,
        input.walkSources ?? {},
        templateParameterDefaults(template),
      );
    }
    let made: z.infer<typeof CreateChangeSetOut>;
    if (deps.walk && proof) {
      made = await submitProposal(
        deps.aws,
        { stack, account: deps.walk.account, region: deps.region },
        request,
        proof,
        {
          ...proposalRecovery(deps, deps.walk, release.release_sha256),
          ...(recoverOnly ? { recoverOnly: true as const } : {}),
        },
      );
    } else {
      made = await recordedBootstrapProposal(
        deps.receipts,
        request,
        () => deps.aws.call("cloudformation", "CreateChangeSet", request, CreateChangeSetOut, { singleAttempt: true }),
        () => readCreatedProposal(deps.aws, request),
        deps.sleep,
      );
    }
    const id = made.Id ?? "";
    // Kept before any wait, so a session that ends from here on leaves the next one its proof.
    const prior = deps.receipts?.find(stack, changeSetName, createToken);
    if (id !== "" && made.StackId !== undefined && !(prior?.declined === true && prior.changeSetId === id))
      deps.receipts?.record({
        stack,
        name: changeSetName,
        token: createToken,
        changeSetId: id,
        stackId: made.StackId,
        ...(deps.walk?.approvalSha === undefined ? {} : { approvalSha: deps.walk.approvalSha }),
      });
    return { made, id, read: id === "" ? null : await readChangeSet(deps, id, false, true) };
  };
  if (!deploy && stale.state !== "cleared") {
    // A shell this exact request made is reused below; an earlier one of this install's is cleared alone.
    const reuse = deps.receipts?.find(stack, changeSetName, createToken)?.stackId;
    const shell = await recoverA02Shell(deps, name, receiptOwnership(deps.receipts?.forStack?.(stack), stack, reuse));
    if (shell.state === "deleted") deps.receipts?.retireProposals?.(stack, changeSetName);
    // A walk's unproven shell stays with the proposal journal, which reconciles a lost reply of its own request.
    if (shell.state === "unverified" || (shell.state === "held" && !useProposalJournal)) return heldShell(shell.lines);
  }
  // A deploy-role change set AWS acknowledged, or a journal that cannot say whether it did, goes to the door's
  // read-back outside any window: it adopts or refuses there and never sends, so nothing runs under
  // Wardensec-Deploy before the execute's own window. Only a journal read that proves no reply opens one.
  const adoptable = () => {
    if (!deploy || !useProposalJournal || deps.walk === undefined) return false;
    const scope = { stack, account: deps.walk.account, region: deps.region };
    const approval = proposalRecovery(deps, deps.walk, release.release_sha256).approval;
    return acknowledgedBootstrapProposal(deps.receipts, scope, request, approval).state !== "none";
  };
  const shared = deps.window.roleGeneration === "2" ? deps.heldSession : undefined;
  const attempt = async () => {
    if (adoptable()) {
      await shared?.finish();
      return { ok: true as const, value: await make(true) };
    }
    if (!deploy) return { ok: true as const, value: await (check ? freshRoleAdmission.run(check, make) : make()) };
    return shared ? shared.create(deps.window, make, a02ExecutionMs(name)) : inCreateWindow(deps.window, make, true);
  };
  let making: Awaited<ReturnType<typeof attempt>>;
  try {
    try {
      making = await attempt();
    } catch (e) {
      // Once more past a stale change set, after its empty shell is cleared; the stacks under the deploy role are not.
      if (deploy || !(e instanceof AwsCallError) || e.code !== "AlreadyExistsException") throw e;
      const shell = await recoverA02Shell(deps, name, receiptOwnership(deps.receipts?.forStack?.(stack), stack));
      if (shell.state === "held" || shell.state === "unverified") return heldShell(shell.lines);
      if (shell.state === "deleted") deps.receipts?.retireProposals?.(stack, changeSetName);
      making = await attempt();
    }
  } catch (e) {
    if (e instanceof CloudFormationProposalApprovalMismatch)
      return refused(
        raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
        formatSetupRefusal("BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH", "APPROVED", `${e.message}`),
        [deps.resume ?? "warden setup go"],
      );
    if (e instanceof CloudFormationOutcomeUnknown) {
      const cause = proposalOutcomeCause(e);
      const failedId = e.cause instanceof ProposalOutcomeDetail ? e.cause.changeSetId : undefined;
      return refused(
        raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"),
        formatSetupRefusal(
          "CFN_OUTCOME_UNKNOWN",
          "APPROVED",
          `${e.message}${cause === null ? "" : ` Why: ${safeStackFailureReason(cause)}.`}`,
        ),
        failedId === undefined
          ? deps.resume === undefined
            ? undefined
            : [deps.resume]
          : [reviewShellLine(name, failedId, deps.region), ...(deps.resume === undefined ? [] : [deps.resume])],
      );
    }
    if (!(e instanceof AwsCallError)) throw e;
    if (e.code === "ChangeSetNotFound") {
      return refused(
        raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"),
        `CloudFormation answered a change set for ${stack} and then could not find it; run warden setup again`,
      );
    }
    if (e.code !== "AlreadyExistsException") throw e;
    return refused(
      raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"),
      `a change set named ${changeSetName} already exists on ${stack} from an earlier run and could not be cleared`,
      deploy ? await unprovenChangeSetLines(deps, name, changeSetName) : [deleteLine(name, deps.region, deploy)],
    );
  }
  if (!making.ok) return windowRefused(making, deps.window);
  const { made: created, id: changeSetId, read } = making.value;
  if (read === null)
    return refused(
      raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"),
      "CloudFormation returned no change set id",
    );
  if (!read.ok) {
    const first = await firstFailure(deps.aws, stack, changeSetName);
    const cause = failureReason(read.reason ?? read.detail);
    const detail = `the change set failed: ${cause}${first === null ? "" : `; the first failed event: ${first}`}`;
    // The detail of an early-validation failure sits behind DescribeEvents, outside the door: keep the change set, say the line.
    const events = /DescribeEvents|EarlyValidation/.test(read.reason ?? "")
      ? [describeEventsLine(name, changeSetName, changeSetId, deps.region)]
      : [];
    if (deploy)
      return refused(raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"), detail, [
        ...events,
        reviewShellLine(name, changeSetId, deps.region),
      ]);
    if (events.length > 0) {
      return refused(raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"), detail, [
        ...events,
        `${stack} is an empty REVIEW_IN_PROGRESS shell holding that change set; use its original create receipt to identify it before any removal.`,
      ]);
    }
    const shell = await recoverA02Shell(deps, name, {
      stackIds: created.StackId === undefined ? [] : [created.StackId],
    });
    return refused(
      raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"),
      detail,
      "lines" in shell ? shell.lines : undefined,
    );
  }
  const echoed = read.described.Parameters;
  const values = new Map(echoed?.map((parameter) => [parameter.ParameterKey, parameter.ParameterValue]));
  const parametersChanged =
    echoed !== undefined &&
    (values.size !== echoed.length ||
      Object.entries(input.parameters).some(([key, value]) => values.get(key) !== value));
  const differences = creationDifferences(expected, read.rows);
  if (
    read.described.Status !== "CREATE_COMPLETE" ||
    read.described.ExecutionStatus !== "AVAILABLE" ||
    (read.described.ChangeSetId !== undefined && read.described.ChangeSetId !== changeSetId) ||
    parametersChanged ||
    differences.length > 0
  ) {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"),
      `${stack}: ${differences.join(", ") || "change set identity or parameters"} differ from the approved plan. Run warden setup show --step A02 to review it again.`,
      [reviewShellLine(name, changeSetId, deps.region)],
    );
  }
  // Executes only if what CloudFormation read is the verified file.
  if (src !== undefined || eksReceipt !== undefined) {
    const took = await deps.aws.call(
      "cloudformation",
      "GetTemplate",
      {
        ChangeSetName: changeSetId,
        TemplateStage: "Original",
        ...(eksReceipt !== undefined ? { StackName: created.StackId } : {}),
      },
      TemplateOut,
    );
    if (took.TemplateBody === undefined || sha256(took.TemplateBody) !== sha256(template)) {
      return refused(
        raiseSetupRefusal("BOOTSTRAP_TEMPLATE_URL_MISMATCH", "APPROVED"),
        src === undefined
          ? `CloudFormation's change set for ${stack} does not hold the verified ${stack}.yaml. Nothing was executed.`
          : `CloudFormation read a template for ${stack} from the release bucket (${src.key}, version ${src.version}) that is not the verified ${stack}.yaml. Nothing was executed. Delete change set ${changeSetId} without executing it, find out who else can write ${src.bucket}, then run warden setup again`,
      );
    }
  }
  const stackId = created.StackId ?? read.described.StackId ?? stack;
  const receipt = eksReceipt;
  const owner = input.parameters.InstallId ?? "";
  if (
    receipt !== undefined &&
    (created.StackId !== stackId ||
      read.described.StackId !== stackId ||
      bootstrapRemovalScope(stackId, stack, deps.region, receipt.account) === null ||
      !INSTALL_ID.test(owner))
  )
    return refused(
      raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"),
      "the exact foundation CREATE identity was not read",
    );
  const executeToken =
    receipt === undefined
      ? changeSetName
      : eksCreateExecutionToken({
          stackId,
          changeSetId,
          baseId: receipt.baseId || stackId,
          release: release.release_sha256,
          template: sha256(template),
          role: input.roleArn,
          parameters: input.parameters,
        });
  const shown = src === undefined ? {} : { template: { file: `${stack}.yaml`, key: src.key, version: src.version } };
  if (!(await deps.confirm({ stack: name, changeSetId, rows: read.rows, ...shown }))) {
    const local = deps.receipts?.find(stack, changeSetName, createToken);
    if (local?.changeSetId === changeSetId && local.stackId === stackId)
      deps.receipts?.record({ ...local, declined: true });
    if (deploy) return { state: "not_executed", changeSetId };
    // Declined: the empty shell this request made is deleted alone and called deleted only once it reads back gone.
    const shell = await recoverA02Shell(deps, name, { stackIds: [stackId] });
    if (shell.state === "deleted") deps.receipts?.retireProposals?.(stack, changeSetName);
    return { state: "not_executed", changeSetId, ...("lines" in shell ? { cleanup: shell.lines } : {}) };
  }
  const execute = async () => {
    await input.beforeAdmissionSend?.();
    await guardedBootstrapExecute(deps, changeSetId, receipt === undefined ? undefined : stackId, executeToken, () =>
      deps.aws.call(
        "cloudformation",
        "ExecuteChangeSet",
        {
          StackName: stackId,
          ChangeSetName: changeSetId,
          ClientRequestToken: executeToken,
        },
        z.unknown(),
        receipt === undefined ? undefined : { singleAttempt: true },
      ),
    );
  };
  if (!deploy) {
    requireSetupStackBudget(0, a02ExecutionMs(name));
    await (check ? freshRoleAdmission.run(check, execute) : execute());
    return { state: "executed", changeSetId, stackId };
  }
  const ref = { region: deps.region, stack: name, token: executeToken };
  const wait = async (sleep: (ms: number) => Promise<void>, capture?: () => Promise<void>) => {
    const done = await awaitCreated(
      { ...deps, sleep },
      name,
      receipt !== undefined || deps.walk !== undefined ? stackId : undefined,
      receipt !== undefined || deps.walk !== undefined ? changeSetId : undefined,
    );
    if (!done.ok) await capture?.();
    return {
      value: done,
      settled: done.ok || (done.status !== "" && done.status !== "REVIEW_IN_PROGRESS" && !inProgress(done.status)),
    };
  };
  const ran = await withEksFailureEvidence(deps.aws, stackId, executeToken, (capture) =>
    shared
      ? shared.execute(
          deps.window,
          a02ExecutionMs(name),
          { ...ref, exact: { owner, stackId } },
          execute,
          (sleep) => wait(sleep, capture),
          deps.sleep,
        )
      : inOperationWindow(
          deps.window,
          receipt === undefined && !(INSTALL_ID.test(owner) && stackId.startsWith("arn:"))
            ? ref
            : { ...ref, exact: { owner, stackId } },
          execute,
          (sleep) => wait(sleep, capture),
          deps.sleep,
          "verify-cleanup",
          { checkpointMs: a02ExecutionMs(name) },
        ),
  );
  if (!ran.ok) return windowRefused(ran, deps.window);
  return { state: "executed", changeSetId, stackId, created: ran.value };
}

const STILL_CREATING = "did not finish creating within the wait";
const A02_AGAIN = "warden setup";

/** Waits until a stack this tree made settles where A02 leaves it, then answers its outputs and parameters. */
export async function awaitCreated(
  deps: Pick<BootstrapDeps, "aws" | "sleep" | "pollMs">,
  stack: BootstrapStack,
  stackId?: string,
  expectedChange?: string,
): Promise<Created> {
  let status = "";
  for (let poll = 0; poll < STACK_POLLS; poll++) {
    const d = await describe(deps.aws, stackId ?? stack, stackId !== undefined);
    if (stackId !== undefined && d?.StackId !== stackId)
      return { ok: false, status: "", detail: "the created stack ID was not read back" };
    status = d?.StackStatus ?? "";
    if (expectedChange !== undefined && status === "CREATE_COMPLETE" && d?.ChangeSetId !== expectedChange) {
      await deps.sleep(deps.pollMs ?? 5000);
      continue;
    }
    // The release store's one update, the bootstrap's removal, leaves it UPDATE_COMPLETE with no bootstrap named; the
    // deploy policies' only update is to the base's values, which the caller compares; the base's are the
    // administrator's own.
    const removed =
      status === "UPDATE_COMPLETE" &&
      (stack === BASE_DEPLOY_STACK ||
        stack === STACK_NAMES.base ||
        stack === RELEASE_FOUNDATION_STACK ||
        (stack === RELEASE_STACK &&
          (d?.Parameters ?? []).some(
            (p) => p.ParameterKey === "BootstrapPrincipalArn" && (p.ParameterValue ?? "") === "",
          )));
    // A seal that rolled back leaves the release store as it was before it: created, the bootstrap still named.
    // The gate's own updates since (A06c, its sweep, genesis) leave it updated, or rolled back to what it held.
    const rolledBack =
      ((stack === RELEASE_STACK || stack === RELEASE_FOUNDATION_STACK) && status === "UPDATE_ROLLBACK_COMPLETE") ||
      (stack === STACK_NAMES.gate && GATE_UPDATED.has(status));
    if ((status === "CREATE_COMPLETE" || removed || rolledBack) && d !== null) {
      const outputs: Record<string, string> = {};
      for (const o of d.Outputs ?? []) if (o.OutputKey !== undefined) outputs[o.OutputKey] = o.OutputValue ?? "";
      const parameters: Record<string, string> = {};
      for (const p of d.Parameters ?? [])
        if (p.ParameterKey !== undefined) parameters[p.ParameterKey] = p.ParameterValue ?? "";
      return { ok: true, outputs, parameters };
    }
    // A failure is answered at its terminal status: a rollback still in progress is waited out.
    if (status !== "REVIEW_IN_PROGRESS" && status !== "" && !inProgress(status)) {
      const shown = /^[A-Z_]{1,40}$/.test(status) ? status : "in an unknown status";
      return { ok: false, detail: `${stack} is ${shown}`, status };
    }
    await deps.sleep(deps.pollMs ?? 5000);
  }
  return { ok: false, detail: `${stack} ${STILL_CREATING}`, status };
}

export type ZipResult =
  | { ok: true; state: "put" | "present"; key: string; versionId: string }
  | { ok: false; code: BootstrapCode; detail: string };

/** Puts the release's gate zip at `sha256/<hex>`, add-only; a 412 is reuse only when the object there is the same. */
export function putGateZip(
  deps: Pick<BootstrapDeps, "aws">,
  input: { release: VerifiedRelease; zip: Uint8Array | null; bucket: string; account: string; sealed?: boolean },
): Promise<ZipResult> {
  return putGateObject(deps, { ...input, name: GATE_ZIP, bytes: input.zip });
}

export function putGateObject(
  deps: Pick<BootstrapDeps, "aws">,
  input: {
    release: VerifiedRelease;
    name: (typeof GATE_OBJECTS)[number];
    bytes: Uint8Array | null;
    bucket: string;
    account: string;
    /** The release store names no bootstrap any more: nothing may be put, so the object already there is read back. */
    sealed?: boolean;
  },
): Promise<ZipResult> {
  const zip = input.name === GATE_ZIP;
  const mismatch: BootstrapCode = zip ? "BOOTSTRAP_ZIP_MISMATCH" : "BOOTSTRAP_TEMPLATE_MISMATCH";
  const line = input.release.text.files.find((f) => f.name === input.name);
  if (!(GATE_OBJECTS as readonly string[]).includes(input.name) || line === undefined) {
    return Promise.resolve({
      ok: false,
      code: raiseSetupRefusal(mismatch, "APPROVED"),
      detail: `the release lists no ${input.name}`,
    });
  }
  const bytes = input.bytes;
  if (bytes === null || bytes.length !== line.bytes || sha256(bytes) !== line.sha256) {
    return Promise.resolve({
      ok: false,
      code: raiseSetupRefusal(mismatch, "APPROVED"),
      detail: `${input.name}: the bytes differ from the release's line`,
    });
  }
  return putBootstrapObject(deps, {
    ...input,
    bytes,
    sha256: line.sha256,
    mismatch: zip ? "BOOTSTRAP_ZIP_TAMPERED" : "BOOTSTRAP_TEMPLATE_TAMPERED",
  });
}

/** A verified chart member or release file at its immutable content address. */
export async function putBootstrapObject(
  deps: Pick<BootstrapDeps, "aws" | "walk">,
  input: {
    name: string;
    bytes: Uint8Array;
    sha256: string;
    key?: string;
    bucket: string;
    account: string;
    sealed?: boolean;
    mismatch: "BOOTSTRAP_ZIP_TAMPERED" | "BOOTSTRAP_TEMPLATE_TAMPERED";
  },
): Promise<ZipResult> {
  const bytes = input.bytes;
  if (sha256(bytes) !== input.sha256) {
    return {
      ok: false,
      code: raiseSetupRefusal(input.mismatch, "APPROVED"),
      detail: `${input.name}: the bytes differ from its content address`,
    };
  }
  if (!BUCKET.test(input.bucket) || !ACCOUNT.test(input.account)) {
    return {
      ok: false,
      code: raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      detail: `no release bucket or account to put ${input.name} into`,
    };
  }
  const key = input.key ?? releaseObjectKey(input.sha256);
  const checksum = Buffer.from(input.sha256, "hex").toString("base64");
  if (input.sealed !== true) {
    if (deps.walk) {
      const { account, installId, region } = deps.walk;
      const protectedStore = input.bucket.startsWith("wardensec-templates-");
      const expectedBucket = protectedStore
        ? `wardensec-templates-${account}-${region}-${installId}`
        : `wardensec-release-${account}-${installId}`;
      const expectedKey = key.startsWith("code/")
        ? `code/${input.sha256}`
        : key.startsWith("templates/") && input.name.endsWith(".yaml")
          ? `templates/${input.name.slice(0, -5)}/${input.sha256}.yaml`
          : (input.key ?? releaseObjectKey(input.sha256));
      requireWalkObject(input.bucket, key, sha256(bytes), {
        operation: "A02:archive",
        Bucket: expectedBucket,
        Key: expectedKey,
        Sha256: input.sha256,
      });
    }
    try {
      const put = await deps.aws.call(
        "s3",
        "PutObject",
        {
          Bucket: input.bucket,
          Key: key,
          Body: bytes,
          IfNoneMatch: "*",
          ChecksumSHA256: checksum,
          ExpectedBucketOwner: input.account,
        },
        PutOut,
        { timeoutMs: 600_000 },
      );
      if (!isPinnedS3Version(put.VersionId)) {
        return {
          ok: false,
          code: raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
          detail: `${key}: the put returned no object version`,
        };
      }
      return { ok: true, state: "put", key, versionId: put.VersionId };
    } catch (e) {
      if (!(e instanceof AwsCallError) || (e.httpStatus !== 412 && e.code !== "PreconditionFailed")) throw e;
    }
  }
  const head = await deps.aws.call(
    "s3",
    "HeadObject",
    { Bucket: input.bucket, Key: key, ChecksumMode: "ENABLED", ExpectedBucketOwner: input.account },
    HeadOut,
  );
  const field =
    head.ChecksumSHA256 !== checksum
      ? "checksum"
      : head.StorageClass !== undefined && head.StorageClass !== "STANDARD"
        ? "storage class"
        : head.ServerSideEncryption !== "AES256" ||
            head.SSECustomerAlgorithm !== undefined ||
            head.SSEKMSKeyId !== undefined
          ? "encryption"
          : !isPinnedS3Version(head.VersionId)
            ? "version"
            : null;
  if (field !== null) {
    return {
      ok: false,
      code: raiseSetupRefusal(input.mismatch, "APPROVED"),
      detail: `${key} ${field}`,
    };
  }
  return { ok: true, state: "present", key, versionId: head.VersionId as string };
}

/** Whether the applier template yields both change sets' resources, with this hosting's parameters and sample values. */
function applierTemplateReads(template: Uint8Array, hosting: string, account: string, region: string): boolean {
  try {
    const values = {
      InstallId: "aaaaaaaa",
      OrgId: "",
      ...applierHostingParameters(template, hosting),
      DeploymentCustodianArn: `arn:aws:iam::${account}:role/Admin`,
      ApplierReserveConcurrency: "no",
      ApplierZipSha256: "0".repeat(64),
      ApplierZipVersion: "",
    };
    const scope = { region, account, partition: "aws" };
    return (
      applierCreates(template, values, scope) !== null &&
      applierCreates(template, { ...values, ApplierZipVersion: "pinned" }, scope) !== null
    );
  } catch {
    return false;
  }
}

/** Both phases use the same signed template and administrator approval. Only activation adds the function. */
async function installApplier(
  deps: BootstrapDeps,
  release: VerifiedRelease,
  template: Uint8Array,
  values: Readonly<Record<string, string>>,
  account: string,
  verifiedVersion?: string,
  verifiedGeneration?: Readonly<Record<string, string>>,
): Promise<Refused | null> {
  const expected = sha256(template);
  const preparing = values.ApplierZipVersion === "";
  const name = preparing ? applierChangeName(release.release_sha256) : applierActivateName(release.release_sha256);
  const creates = applierCreates(template, values, { region: deps.region, account, partition: "aws" });
  if (creates === null)
    return refused(
      raiseSetupRefusal("BOOTSTRAP_TEMPLATE_MISMATCH", "APPROVED"),
      `The resources for ${APPLIER_STACK} could not be determined. Nothing was submitted.`,
    );
  const same = (
    pairs: readonly { ParameterKey?: string | undefined; ParameterValue?: string | undefined }[],
    version = values.ApplierZipVersion,
    allowActive = false,
  ) => {
    const actual = new Map(pairs.map(({ ParameterKey, ParameterValue }) => [ParameterKey, ParameterValue]));
    return (
      actual.size === pairs.length &&
      pairs.length === Object.keys(values).length &&
      Object.entries(values).every(([key, value]) =>
        key === "ApplierZipVersion"
          ? actual.get(key) === version || (allowActive && isPinnedS3Version(actual.get(key)))
          : actual.get(key) === value,
      )
    );
  };
  const owns = (id: string) =>
    id.startsWith(`arn:aws:cloudformation:${deps.region}:${account}:stack/${APPLIER_STACK}/`);
  const foreign = () =>
    refused(
      raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
      "The applier stack is outside the administrator setup.",
    );
  const wrongChange = () =>
    refused(
      raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"),
      "The applier change set differed from the administrator approval.",
    );
  const submit = (StackName: string, ChangeSetType: "CREATE" | "UPDATE") => {
    requireSetupStackBudget(0, proposalBudgetMs());
    const request = {
      StackName,
      ChangeSetName: name,
      ChangeSetType,
      ClientToken: name,
      TemplateBody: Buffer.from(template).toString("utf8"),
      Capabilities: ["CAPABILITY_NAMED_IAM"],
      Parameters: Object.entries(values).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue })),
    };
    if (deps.walk) {
      const proof = checkBootstrapWalk(
        deps.walk,
        preparing ? "A02:applier-create" : "A02:applier-activate",
        APPLIER_STACK,
        values,
        release,
        {
          ...(verifiedVersion === undefined ? {} : { ApplierZipVersion: verifiedVersion }),
          ...verifiedGeneration,
        },
        templateParameterDefaults(template),
      );
      const recovery = proposalRecovery(deps, deps.walk, release.release_sha256);
      const applierScope = { stack: APPLIER_STACK, account, region: deps.region };
      return retireDeletedCreate(deps.aws, deps.receipts, applierScope, request, recovery.approval).then(() =>
        submitProposal(deps.aws, applierScope, request, proof, recovery),
      );
    } else {
      return recordedBootstrapProposal(
        deps.receipts,
        request,
        () => deps.aws.call("cloudformation", "CreateChangeSet", request, CreateChangeSetOut, { singleAttempt: true }),
        () => readCreatedProposal(deps.aws, request),
        deps.sleep,
      );
    }
  };
  const wait = async (id: string, start: Described | null) => {
    let live = start;
    for (let poll = 0; poll < STACK_POLLS; poll++) {
      if (
        live?.StackId !== id ||
        live.RoleARN !== undefined ||
        !["CREATE_IN_PROGRESS", "UPDATE_IN_PROGRESS", "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS"].includes(
          live.StackStatus ?? "",
        )
      )
        return live;
      await deps.sleep(deps.pollMs ?? 5000);
      live = await describe(deps.aws, id, true);
    }
    return null;
  };
  const pendingByName = async (stackId: string) =>
    (
      await deps.aws
        .call(
          "cloudformation",
          "DescribeChangeSet",
          { StackName: stackId, ChangeSetName: name },
          z.object({ ChangeSetId: z.string().optional() }),
        )
        .catch((error: unknown) => {
          if (
            !(error instanceof AwsCallError) ||
            !["ChangeSetNotFound", "ChangeSetNotFoundException", "ValidationError"].includes(error.code)
          )
            throw error;
          return null;
        })
    )?.ChangeSetId;
  let current = await describe(deps.aws, APPLIER_STACK);
  let original: string | undefined;
  if (current === null) {
    if (!preparing) return foreign();
    const made = await submit(APPLIER_STACK, "CREATE");
    if (!made.Id || !made.StackId || !owns(made.StackId)) return wrongChange();
    original = made.Id;
    current = { StackStatus: "REVIEW_IN_PROGRESS", StackId: made.StackId, ChangeSetId: made.Id };
  }
  const { StackId: stackId, RoleARN } = current;
  if (!stackId || !owns(stackId) || RoleARN !== undefined) return foreign();
  const held = await wait(stackId, current);
  if (held?.StackId !== stackId || held.RoleARN !== undefined) return foreign();
  let changeSet: string | undefined;
  if (held.StackStatus === "REVIEW_IN_PROGRESS") {
    if (!preparing) return wrongChange();
    if (deps.walk && original === undefined) {
      const made = await submit(stackId, "CREATE");
      if (made.StackId !== stackId) return wrongChange();
      changeSet = made.Id;
    } else {
      // CloudFormation's description of an empty review record may not name its change set: find it by name.
      changeSet = original ?? held.ChangeSetId ?? (await pendingByName(stackId));
    }
  } else {
    if (!["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(held.StackStatus ?? ""))
      return refused(
        raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
        "The administrator applier stack did not settle.",
      );
    const original = await originalTemplate(deps.aws, stackId);
    if (original === undefined || sha256(original) !== expected) return foreign();
    if (same(held.Parameters ?? [], values.ApplierZipVersion, preparing)) return null;
    if (preparing || !same(held.Parameters ?? [], "")) return foreign();
    if (values.ApplierReserveConcurrency === "yes") {
      const quota = await readLambdaQuota(deps.aws);
      if (quota === null)
        return refused(raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"), APPLIER_QUOTA_UNREAD);
      if (!canReserveApplier(quota))
        return refused(raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"), APPLIER_CAPACITY_CHANGED);
    }
    changeSet = deps.walk ? undefined : await pendingByName(stackId);
    if (!changeSet) {
      const made = await submit(stackId, "UPDATE");
      if (made.StackId !== stackId) return wrongChange();
      changeSet = made.Id;
    }
  }
  if (!changeSet?.includes(`:changeSet/${name}/`)) return wrongChange();
  const checked = await readChangeSet(deps, changeSet);
  const ids = checked.ok ? new Set(checked.rows.map(({ logicalId }) => logicalId)) : new Set<string>();
  const staged = await deps.aws.call(
    "cloudformation",
    "GetTemplate",
    { ChangeSetName: changeSet, StackName: stackId, TemplateStage: "Original" },
    TemplateOut,
  );
  if (
    !checked.ok ||
    checked.described.ChangeSetId !== changeSet ||
    checked.described.StackId !== stackId ||
    checked.described.ExecutionStatus !== "AVAILABLE" ||
    !same(checked.described.Parameters ?? []) ||
    checked.rows.length !== creates.size ||
    ids.size !== creates.size ||
    checked.rows.some((row) => row.action !== "Add" || creates.get(row.logicalId) !== row.resourceType) ||
    staged.TemplateBody === undefined ||
    sha256(staged.TemplateBody) !== expected
  )
    return wrongChange();
  requireSetupStackBudget(0, a02ExecutionMs(APPLIER_STACK));
  await guardedBootstrapExecute(deps, changeSet, stackId, name, () =>
    deps.aws.call(
      "cloudformation",
      "ExecuteChangeSet",
      { ChangeSetName: changeSet, StackName: stackId, ClientRequestToken: name },
      z.unknown(),
      { singleAttempt: true },
    ),
  );
  const live = await wait(stackId, await describe(deps.aws, stackId, true));
  const readback = await originalTemplate(deps.aws, stackId);
  if (
    live?.StackId === stackId &&
    live.RoleARN === undefined &&
    (live.StackStatus === "CREATE_COMPLETE" || live.StackStatus === "UPDATE_COMPLETE") &&
    same(live.Parameters ?? []) &&
    readback !== undefined &&
    sha256(readback) === expected
  )
    return null;
  return refused(
    raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
    "The applier did not read back its approved template and archive version.",
  );
}

// ---- act A02 ----

export interface A02Input {
  applierReservation?: "yes" | "no";
  boundaryOptions?: Readonly<Record<string, string>>;
  release: VerifiedRelease;
  releaseProof?: ReleaseDirBytes;
  /** A release file's bytes, read from the release directory now; null when it cannot be read. */
  read(name: string): Uint8Array | null;
  account: string;
  /** The administrator's principal as the bucket policy sees it (aws:PrincipalArn). */
  principalArn: string;
  sessionAuth?: SessionAuth;
  passRoleEvidence?(evidence: PassRoleEvidence): void;
  /** The base's parameters this act does not decide: the installer trust shape and its principals, and the rest. */
  base: Readonly<Record<string, string>>;
  /** The gate's facts read from the estate: the cluster, its network, the S3 prefix list, the owner address. */
  gate: Readonly<Record<string, string>>;
  /** Eight characters [a-z2-7], drawn once; read back from the base on a re-run. */
  drawInstallId(): string;
}

export type A02Step =
  // `updated`: wardensec-base-deploy brought to the base's values.
  | { stack: BootstrapStack; state: "created" | "already" | "updated" }
  | { zip: string; state: "put" | "present" }
  | { template: string; state: "put" | "present" }
  // `deleted`: this release's own stack whose create failed, deleted before it is created again.
  | { deleted: BootstrapStack }
  // The release store names no bootstrap: removed now, or already.
  | { seal: typeof RELEASE_STACK; state: "removed" | "already" };
export type A02Result =
  | {
      state: "done";
      steps: A02Step[];
      installId: string;
      releaseBucket: string;
      gateVersions: readonly { name: string; version: string | null }[];
      createdZoneId?: string;
    }
  | { state: "not_executed"; steps: A02Step[]; stack: BootstrapStack; cleanup?: readonly string[] }
  // `next`: what the person does now, in order.
  | { state: "refused"; steps: A02Step[]; code: BootstrapCode; detail: string; next?: readonly string[] };

// The parameters A02 itself decides, which no caller may supply.
const APPLIER_CAPACITY_CHANGED =
  "The approved applier reservation needs 102 unreserved Lambda executions. Free capacity, then resume setup.";

const A02_DECIDES = new Set([
  "InstallId",
  "DeployJournalVersion",
  "DeployRoleSuffix",
  "ReleaseCustodyStage",
  "SetupCustodianArn",
  "DeploymentCustodianArn",
  "BootstrapPrincipalArn",
  "GateZipSha256",
  "GateTemplateSha256",
  "GateZipKey",
  "GateZipVersion",
  "ReleaseBucket",
  "GateBootstrap",
  "GenesisHash",
  "AuthorityBucket",
  "BreakglassPrincipals",
]);

/** A same-account bucket can predate all Warden stacks. A denied read cannot prove its absence. */
export async function bootstrapBucketRefusal(aws: AwsCaller, account: string, bucket: string) {
  try {
    await aws.call("s3", "HeadBucket", { Bucket: bucket, ExpectedBucketOwner: account }, z.unknown());
    return {
      code: raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
      detail: `The bucket ${bucket} already exists. A02 left it in place.`,
    };
  } catch (e) {
    if (e instanceof AwsCallError && e.httpStatus === 404) return null;
    return {
      code: raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      detail: `A02 could not verify that bucket ${bucket} is absent.`,
    };
  }
}

/**
 * Act A02: the base, the deploy role's policies from the base's values, the release store, the gate zip and template at
 * their keys, the gate by TemplateURL, then the release store's seal. Every refusal it can know comes before any write.
 */
export async function runA02(deps: BootstrapDeps, input: A02Input): Promise<A02Result> {
  const steps: A02Step[] = [];
  try {
    const { walk, serialApproval, heldSession } = deps;
    if (!walk || !serialApproval || !walk.approvalSha || walk.approvalSha !== serialApproval.plan)
      return await runA02Body({ ...deps, heldSession: undefined }, input, steps);
    if (heldSession && heldSession.plan === walk.approvalSha && heldSession.install === walk.installId)
      return await runA02Body(deps, input, steps);
    // An approved A02 without a continuous walk owns just its own protected operations.
    let deadline = serialApproval.deadline;
    if (deadline === undefined) {
      const grant = await serialApproval.verify();
      deadline = Math.min(grant.approvalExpires, grant.expires);
    }
    const local = new SetupHeldSession(walk.approvalSha, walk.installId, deps.window.now, deadline);
    return await local.run(() => runA02Body({ ...deps, heldSession: local }, input, steps));
  } catch (e) {
    const cleanup = e instanceof WindowCleanupError ? e : null;
    const original = cleanup === null ? e : cleanup.cause;
    const withCleanup = (detail: string) => (cleanup ? `${detail}\n${cleanup.cleanup}` : detail);
    if (original instanceof CloudFormationProposalApprovalMismatch)
      return {
        state: "refused",
        code: raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
        detail: withCleanup(
          formatSetupRefusal("BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH", "APPROVED", `${original.message}`),
        ),
        steps,
        next: [deps.resume ?? "warden setup go"],
      };
    if (original instanceof CloudFormationOutcomeUnknown) {
      const why = proposalOutcomeCause(original);
      return {
        state: "refused",
        code: raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
        detail: withCleanup(
          formatSetupRefusal(
            "CFN_OUTCOME_UNKNOWN",
            "APPROVED",
            `The outcome is unknown. Nothing is lost.${why === null ? "" : ` Why: ${safeStackFailureReason(why)}.`}`,
          ),
        ),
        steps,
        next: [deps.resume ?? "warden setup go"],
      };
    }
    const deny = eksBootstrapDenial(original);
    if (cleanup !== null) {
      const failedResult = z
        .union([
          z
            .object({ read: z.object({ ok: z.literal(false), reason: z.string().optional(), detail: z.string() }) })
            .transform(({ read }) => read.reason ?? read.detail),
          z.object({ ok: z.literal(false), detail: z.string() }).transform(({ detail }) => detail),
        ])
        .safeParse(cleanup.value);
      const reason = failedResult.success ? failureReason(failedResult.data) : "";
      const failure =
        deny?.detail ??
        (original instanceof AwsCallError
          ? `${original.service}:${original.action} failed (${original.code}).`
          : windowStopCause(original, cleanup.cleanup));
      return {
        state: "refused",
        steps,
        code: raiseSetupRefusal(
          deny === null
            ? cleanup.eventFailure === undefined
              ? "GATE_DEPLOY_WINDOW_REFUSED"
              : "BOOTSTRAP_STACK_FAILED"
            : deny.passRole
              ? "BOOTSTRAP_PASS_ROLE_REFUSED"
              : "BOOTSTRAP_CHANGE_SET_FAILED",
          "APPROVED",
        ),
        detail: [
          failure,
          reason,
          cleanup.eventFailure === undefined ? "" : `CloudFormation failed event: ${cleanup.eventFailure}.`,
          `Deploy-window cleanup on role/${cleanup.role} could not be verified: ${cleanup.cleanup}.`,
        ]
          .filter(Boolean)
          .join(" "),
        next: windowRecovery(cleanup.role),
      };
    }
    if (deny === null) throw e;
    return {
      state: "refused",
      steps,
      code: raiseSetupRefusal(
        deny.passRole ? "BOOTSTRAP_PASS_ROLE_REFUSED" : "BOOTSTRAP_CHANGE_SET_FAILED",
        "APPROVED",
      ),
      detail: deny.detail,
      next: [
        "After resolving the denial, retry the original setup command in the same Region with a refreshed administrator profile for this account.",
      ],
    };
  }
}

/**
 * The recovery a window stop prints: the product's own recovery first, then the by-hand procedure on the role that
 * holds the window (Wardensec-DeployV2 on a fresh serial install, Wardensec-Deploy before it). The policy names
 * (Wardensec-Deploy-1..6, -Ecs-1..6 and the fuses) are the same on both roles.
 */
export function windowRecovery(role: string): string[] {
  return [
    `First run warden setup recover --window in the administrator session: it reads the deploy-window journal and the role back itself and reconciles a stale window only from verified-empty reads. Only if it stops, continue by hand below.`,
    `Pause Warden deploys in this account. Use a refreshed administrator profile for the same account and verify it with sts get-caller-identity.`,
    `Inspect role/${role} with iam list-role-tags and iam list-attached-role-policies (both take --role-name ${role}). Check lease expiry timestamps (Unix seconds). Wait for live wardensec:window leases to close or expire, and verify every marked operation has finished with cloudformation describe-stacks and describe-stack-events in the marker's Region. Leave unread or still-running operations alone.`,
    `For an unresolved receipt, use the original journal. Confirm the role ID with iam get-role. Establish the outcome of any lost attach reply from IAM audit history before proceeding. Once all deploys are paused and all operations settled, get a successful iam detach-role-policy reply for all six non-fuse Wardensec-Deploy grant policies first, then run both iam list-attached-role-policies --role-name ${role} (confirming zero managed policies other than the known fuse remain attached) and iam list-role-policies --role-name ${role} (confirming zero inline policies exist) before detaching the fuse (Wardensec-Deploy-Fuse or Wardensec-Deploy-Ecs-Fuse) last, including any missing from listings. Clear the settled lease and operation tags.`,
    `After those checks, record administrator recovery on that exact role with iam tag-role --role-name ${role} --tags Key=<reported-closure-receipt-key>,Value=closed. Keep the receipt tag for setup to read. Rerun warden setup with the renewed profile in the original Region. If any operation or detach is unprovable, leave the receipt unresolved.`,
  ];
}

/** A02 for both hostings: the ECS and EKS differences are read from the approved gate parameters below. */
async function runA02Body(source: BootstrapDeps, input: A02Input, steps: A02Step[]): Promise<A02Result> {
  let deps = source;
  const stop = (code: BootstrapCode, detail: string, next?: readonly string[]): A02Result => ({
    state: "refused",
    steps,
    code,
    detail,
    ...(next === undefined || next.length === 0 ? {} : { next }),
  });
  const { release } = input;
  const zipLine = release.text.files.find((f) => f.name === GATE_ZIP);
  if (zipLine === undefined)
    return stop(raiseSetupRefusal("BOOTSTRAP_ZIP_MISMATCH", "APPROVED"), "the release lists no install service zip");
  const templateLine = release.text.files.find((f) => f.name === GATE_TEMPLATE);
  if (templateLine === undefined)
    return stop(raiseSetupRefusal("BOOTSTRAP_TEMPLATE_MISMATCH", "APPROVED"), `the release lists no ${GATE_TEMPLATE}`);
  for (const k of [...Object.keys(input.base), ...Object.keys(input.gate)]) {
    if (A02_DECIDES.has(k))
      return stop(
        raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
        `${k} is decided by this step, not supplied`,
      );
  }
  const principal = /^arn:(aws(?:-[a-z]+)*):(iam|sts)::([0-9]{12}):[A-Za-z0-9+=,.@_/-]+$/.exec(input.principalArn);
  if (principal === null || principal[3] !== input.account) {
    return stop(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      "the administrator's principal is not an IAM or STS ARN",
    );
  }

  // Everything checkable without a write, first: every template, the zip's bytes, and every stack's owner.
  const hosting = gateHostingOf(input.gate);
  if (hosting === null)
    return stop(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      "A02 requires the hosting's cluster and network settings",
    );
  const templates = new Map<BootstrapStack, Uint8Array>();
  const foundationCarrier = input.read(`${RELEASE_STACK}.yaml`) ?? new Uint8Array();
  const storeTemplateRefusal = templateRefusal(RELEASE_STACK, release, foundationCarrier, hosting);
  if (storeTemplateRefusal?.state === "refused") return stop(storeTemplateRefusal.code, storeTemplateRefusal.detail);
  const signedFoundation = verifiedReleaseFoundation(foundationCarrier, release);
  for (const stack of BOOTSTRAP_STACKS) {
    const file = bootstrapTemplateFile(stack, hosting);
    if (stack === RELEASE_FOUNDATION_STACK && !signedFoundation) continue;
    const bytes = stack === RELEASE_FOUNDATION_STACK ? signedFoundation : input.read(file);
    const template = bytes ?? new Uint8Array();
    const bad = templateRefusal(stack, release, template, hosting, foundationCarrier);
    if (bad?.state === "refused") return stop(bad.code, bad.detail);
    templates.set(stack, template);
  }
  let approvedNetworkParams: Record<string, string> = {};
  if (hosting === "eks") {
    const limits = networkCapacity(templates.get(BASE_DEPLOY_STACK) ?? new Uint8Array());
    if (limits) {
      try {
        const n = storedNetwork(input.base.ApprovedEksNetwork ?? "");
        if (n.vpcId !== input.gate.VpcId || n.securityGroupId !== input.gate.ClusterSecurityGroupId)
          return stop(
            raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
            "The approved network no longer matches the selected EKS cluster.",
          );
        const packed = packApprovedNetwork(n, input.account, deps.region, limits);
        if (!packed.ok) return stop(raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"), packed.detail);
        approvedNetworkParams = packed.parameters;
      } catch {
        return stop(
          raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
          "The exact selected EKS network was not verified before approval.",
        );
      }
    }
  }

  const zip = input.read(GATE_ZIP);
  if (zip === null || zip.length !== zipLine.bytes || sha256(zip) !== zipLine.sha256) {
    return stop(
      raiseSetupRefusal("BOOTSTRAP_ZIP_MISMATCH", "APPROVED"),
      `${GATE_ZIP}: the bytes differ from the release's line`,
    );
  }
  const applierLine = release.text.files.find(({ name }) => name === APPLIER_ZIP);
  const applierZip = applierLine === undefined ? null : input.read(APPLIER_ZIP);
  if (
    applierLine !== undefined &&
    (applierZip === null || applierZip.length !== applierLine.bytes || sha256(applierZip) !== applierLine.sha256)
  ) {
    return stop(
      raiseSetupRefusal("BOOTSTRAP_ZIP_MISMATCH", "APPROVED"),
      `${APPLIER_ZIP}: the bytes differ from the release's line`,
    );
  }
  const applierTemplate = applierLine === undefined ? null : input.read(`${APPLIER_STACK}.yaml`);
  if (applierLine !== undefined) {
    const template = release.text.files.find(({ name }) => name === `${APPLIER_STACK}.yaml`);
    if (
      !template ||
      !applierTemplate ||
      template.bytes !== applierTemplate.length ||
      template.sha256 !== sha256(applierTemplate) ||
      applierTemplate.length > INLINE_TEMPLATE_MAX ||
      !release.manifest.files[template.name]?.delivery.includes("inline")
    ) {
      return stop(
        raiseSetupRefusal("BOOTSTRAP_TEMPLATE_MISMATCH", "APPROVED"),
        "The administrator applier template differs from the verified release.",
      );
    }
    // Both applier change sets are held to what these bytes make: read them now, before A02's first write.
    if (!applierTemplateReads(applierTemplate, hosting, input.account, deps.region))
      return stop(
        raiseSetupRefusal("BOOTSTRAP_TEMPLATE_MISMATCH", "APPROVED"),
        `The resources for ${APPLIER_STACK} could not be determined. Nothing was submitted.`,
      );
  }
  const applierReservation = input.applierReservation;
  if (applierTemplate !== null) {
    if (applierReservation === undefined)
      return stop(
        raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
        "The approved setup plan must name the applier's concurrency reservation.",
      );
    const existing = await describe(deps.aws, APPLIER_STACK, true);
    const active = existing?.Parameters?.find(({ ParameterKey }) => ParameterKey === "ApplierZipVersion");
    if (isPinnedS3Version(active?.ParameterValue)) {
      const held = existing?.Parameters?.find(({ ParameterKey }) => ParameterKey === "ApplierReserveConcurrency");
      if (held?.ParameterValue !== applierReservation)
        return stop(
          raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
          "The applier's concurrency reservation differs from the approved setup plan.",
        );
    } else {
      const quota = await readLambdaQuota(deps.aws);
      if (quota === null) return stop(raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"), APPLIER_QUOTA_UNREAD);
      if (applierReservation === "yes" && !canReserveApplier(quota))
        return stop(raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"), APPLIER_CAPACITY_CHANGED);
    }
  }
  const protectedArtifacts: { name: string; bytes: Uint8Array; digest: string }[] = [];
  const proof =
    applierLine === undefined || input.releaseProof === undefined
      ? []
      : protectedReleaseProof(release, input.read, input.releaseProof);
  if (proof === null)
    return stop(
      raiseSetupRefusal("BOOTSTRAP_TEMPLATE_MISMATCH", "APPROVED"),
      "The release's signed index or parameter proof is unread.",
    );
  if (applierLine !== undefined) {
    const deployedTemplates = [...APPLIER_STACK_TEMPLATES].filter((name) => name !== GATE_TEMPLATE);
    for (const name of new Set([...Object.values(HUB_DEPLOYMENT_ARCHIVES), ...deployedTemplates])) {
      const line = release.text.files.find((item) => item.name === name);
      const bytes = input.read(name);
      if (!line || !bytes || line.bytes !== bytes.length || line.sha256 !== sha256(bytes)) {
        return stop(
          raiseSetupRefusal("BOOTSTRAP_TEMPLATE_MISMATCH", "APPROVED"),
          `${name}: the bytes differ from the release's line`,
        );
      }
      protectedArtifacts.push({ name, bytes, digest: line.sha256 });
    }
  }
  const gateTemplate = templates.get(STACK_NAMES.gate) ?? new Uint8Array();
  let gateStore: ReturnType<typeof gateArchiveStore> = null;
  try {
    gateStore = gateArchiveStore(parseTemplateStrict(gateTemplate));
  } catch {
    // A protected release must name the archive used by the signed Gate template.
  }
  if ((applierLine !== undefined && gateStore === null) || (gateStore === "deployment" && applierLine === undefined))
    return stop(
      raiseSetupRefusal("BOOTSTRAP_TEMPLATE_MISMATCH", "APPROVED"),
      "The signed Gate archive location could not be verified.",
    );
  if (!gateTemplateHostings(gateTemplate).includes(hosting)) {
    return stop(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      "A02 requires a gate template that serves its hosting, and that hosting's cluster and network settings",
    );
  }
  // This install's own administrator stack whose create rolled back, proven and empty: deleted alone, so A02 creates it
  // again. Unproven, it stays for the survey below to report as before.
  for (const stack of BOOTSTRAP_STACKS.filter((name) => !UNDER_DEPLOY.has(name))) {
    const failed = await describe(deps.aws, stack).catch(() => null);
    if (failed?.StackStatus !== "ROLLBACK_COMPLETE" && failed?.StackStatus !== "CREATE_FAILED") continue;
    const shell = await recoverA02Shell(deps, stack, receiptOwnership(deps.receipts?.forStack?.(stack), stack));
    if (shell.state === "deleted") steps.push({ deleted: stack });
    if (shell.state === "unverified")
      return stop(raiseSetupRefusal("BOOTSTRAP_STACK_HELD", "APPROVED"), shell.lines[0] ?? "", shell.lines.slice(1));
  }
  const surveyed = await survey(deps.aws, release, deps.region, signedFoundation, deps.receipts);
  if (!surveyed.ok) return stop(surveyed.code, surveyed.detail, surveyed.next);
  const found = surveyed.found;
  const stagedStore = found.get(RELEASE_FOUNDATION_STACK);
  const stagedParams =
    stagedStore?.kind === "ours"
      ? Object.fromEntries(
          (stagedStore.described.Parameters ?? []).map(({ ParameterKey, ParameterValue }) => [
            ParameterKey,
            ParameterValue,
          ]),
        )
      : {};
  const journalOnly =
    stagedStore?.kind === "ours" &&
    stagedStore.described.RoleARN === undefined &&
    stagedParams.ReleaseCustodyStage === "admit" &&
    stagedParams.SetupCustodianArn === input.principalArn &&
    stagedParams.InstallId === deps.walk?.installId &&
    !!deps.serialApproval;
  const applierBlocker = await applierScopeBlocker(deps.aws, release, found);
  if (applierBlocker !== null) return stop(applierBlocker.code, applierBlocker.detail);

  const held = await readInstallId(carrierReader(deps.aws), templates.has(RELEASE_FOUNDATION_STACK));
  if (
    !held.ok &&
    (held.code !== "INSTALL_ID_NO_BASE" ||
      (held.orphans ?? []).some(
        (row) => !journalOnly || row.stack !== RELEASE_FOUNDATION_STACK || row.installId !== stagedParams.InstallId,
      ))
  ) {
    return stop(
      held.code === "INSTALL_ID_UNREAD"
        ? raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED")
        : raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
      held.why,
    );
  }

  const baseExisting = found.get(STACK_NAMES.base);
  const baseTemplate = templates.get(STACK_NAMES.base) ?? new Uint8Array();
  let baseVersion: string | undefined;
  try {
    baseVersion =
      baseExisting?.kind === "ours" ? baseGenerationEvidence(baseExisting.described).journalVersion : undefined;
  } catch (error) {
    return stop(
      raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      error instanceof Error ? error.message : "The standing wardensec-base could not be read.",
    );
  }
  const serial =
    deployRoleGeneration({
      base: baseExisting?.kind === "absent" ? null : { journalVersion: baseVersion },
      foundation: templates.has(RELEASE_FOUNDATION_STACK),
      baseTemplate,
    }) === "V2";
  const pass = await eksPassRoleEvidence(
    deps.aws,
    input.principalArn,
    input.account,
    input.sessionAuth,
    serial ? "V2" : undefined,
  );
  if (pass.state === "denied") return stop(raiseSetupRefusal("BOOTSTRAP_PASS_ROLE_REFUSED", "APPROVED"), pass.detail);
  input.passRoleEvidence?.(pass);

  if (!serial) {
    const window = await existingWindowBlocker(found, deps.window);
    if (window !== null) return stop(window.code, window.detail, window.next);
  }
  if (serial && !deps.serialApproval)
    return stop(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      "The fresh deployment role requires the verified setup approval and session.",
    );
  const installId = held.ok ? held.installId : input.drawInstallId();
  if (journalOnly && stagedParams.InstallId !== installId)
    return stop(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      "The release bucket's original admission names another install.",
    );
  if (baseExisting?.kind !== "ours" && !INSTALL_ID.test(installId)) {
    return stop(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      "the drawn install id is not eight characters [a-z2-7]",
    );
  }
  // Kept before A02's first CloudFormation write, so a run that ends anywhere after it leaves its id to be found.
  if (baseExisting?.kind !== "ours") {
    try {
      deps.receipts?.reserveInstall?.({
        installId,
        stack: STACK_NAMES.base,
        account: input.account,
        region: deps.region,
        release: release.release_sha256,
      });
    } catch (e) {
      return stop(
        raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
        `the install id could not be kept before the first write: ${e instanceof Error ? e.message : "the journal refused it"}`,
      );
    }
  }
  const freshReceipt =
    deps.beforeGate !== undefined && BOOTSTRAP_STACKS.every((name) => found.get(name)?.kind === "absent");
  const createReceipt = (baseId: string) => {
    if (deps.beforeGate === undefined) return {};
    const receipt = { account: input.account, baseId };
    return freshReceipt ? { eksReceipt: receipt } : { firstRunReceipt: receipt };
  };
  if (baseExisting?.kind === "absent") {
    const buckets = [`wardensec-signed-${input.account}-${installId}`];
    if ((freshReceipt || serial) && !journalOnly) buckets.push(`wardensec-release-${input.account}-${installId}`);
    // These names can outlive both the release store and the signed-code bucket.
    buckets.push(
      `wardensec-state-${input.account}-${installId}`,
      `wardensec-authority-${input.account}-${installId}-g01`,
      `wardensec-templates-${input.account}-${deps.region}-${installId}`,
      `wardensec-apply-${input.account}-${deps.region}-${installId}`,
      edgeLogBucketName(input.account, installId),
    );
    for (const bucket of buckets) {
      const refusal = await bootstrapBucketRefusal(deps.aws, input.account, bucket);
      if (refusal) return stop(refusal.code, refusal.detail);
    }
    if (deps.ledgerAliasExists) {
      const alias = `alias/wardensec-ledger-${installId}`;
      try {
        if (await deps.ledgerAliasExists(alias))
          return stop(
            raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", "APPROVED"),
            `The ledger key alias ${alias} already exists. A02 left it in place.`,
          );
      } catch {
        return stop(
          raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
          `A02 could not verify that ledger key alias ${alias} is absent.`,
        );
      }
    }
  }

  const journalScope = {
    account: input.account,
    partition: principal[1] ?? "",
    install: installId,
    region: deps.region,
  };
  const suffix = serial ? { deployRoleSuffix: "V2" as const } : {};
  const expectedDeployRole = deployRoleArnOf({ ...journalScope, ...suffix });
  const deploymentValues: Readonly<Record<string, string>> = serial ? { DeployRoleSuffix: "V2" } : {};
  let bindSerialAdmission = serial && !baseVersion;
  if (serial && baseVersion && deps.serialApproval) {
    const estate = await readSerialWindowEstate(deps.aws, journalScope);
    const head = await estate?.journal.read();
    if (!estate || !head) throw new WindowJournalHold("The original deployment admission could not be read.");
    bindSerialAdmission = head.state.phase === "admitted" && head.state.role === serialRoleIntent(journalScope);
    if (estate.close)
      deps = { ...deps, window: await setupSerialWindow(deps.aws, journalScope, deps.window, deps.serialApproval) };
  }

  // A seal of this release's that CloudFormation could not roll back: its rollback is continued as Wardensec-Deploy,
  // inside a window, before anything else.
  const stuck = found.get(RELEASE_STACK);
  if (stuck?.kind === "ours" && stuck.described.StackStatus === "UPDATE_ROLLBACK_FAILED") {
    const role = stuck.described.RoleARN ?? "";
    if (role !== expectedDeployRole)
      return stop(
        raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
        `${RELEASE_STACK} does not report this account's deploy role`,
      );
    const back = await continueRollback(deps, stuck.described, input.account, { receipts: deps.receipts });
    if (back !== null) return stop(back.code, back.detail, back.next);
  }

  // This release's own release store or gate whose create failed: deleted as Wardensec-Deploy inside a window, newest
  // first and each once the person says yes, so this run creates it again.
  for (const stack of [...UNDER_DEPLOY].reverse()) {
    const e = found.get(stack);
    if (e?.kind !== "failed") continue;
    if (e.described.RoleARN !== expectedDeployRole)
      return stop(
        raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
        `${stack} does not report this account's deploy role`,
      );
    const gone = await deleteOwnFailed(deps, stack, e, input.account);
    if (gone.state === "refused") return stop(gone.code, gone.detail, gone.next);
    if (gone.state === "not_executed") return { state: "not_executed", steps, stack };
    steps.push({ deleted: stack });
    found.set(stack, { kind: "absent" });
  }

  const basePlan = {
    stack: STACK_NAMES.base,
    release,
    template: baseTemplate,
    parameters: { ...input.base, Hosting: hosting, InstallId: installId },
    ...createReceipt(""),
  };
  const foundationTemplate = templates.get(RELEASE_FOUNDATION_STACK) ?? new Uint8Array();
  const foundationParameters = {
    InstallId: installId,
    SetupCustodianArn: input.principalArn,
    GateZipSha256: zipLine.sha256,
    GateTemplateSha256: templateLine.sha256,
    ReleaseCustodyStage: "admit",
  };
  async function advanceFoundation(stage: "sealed" | "stocked") {
    const current = await awaitCreated(deps, RELEASE_FOUNDATION_STACK);
    const described = await describe(deps.aws, RELEASE_FOUNDATION_STACK, true);
    if (
      !current.ok ||
      !described?.StackId ||
      described.RoleARN !== undefined ||
      current.parameters.InstallId !== installId ||
      current.parameters.SetupCustodianArn !== input.principalArn ||
      current.outputs.ReleaseBucketName !== `wardensec-release-${input.account}-${installId}`
    )
      throw new WindowJournalHold("The administrator-owned release foundation changed since its admission.");
    const held = current.parameters.ReleaseCustodyStage;
    if (held === stage || (stage === "sealed" && held === "stocked")) return null;
    if ((stage === "sealed" && held !== "admit") || (stage === "stocked" && held !== "sealed"))
      throw new WindowJournalHold("The release foundation is outside its approved custody stage.");
    // The proposal journal keys updates by request, including the change-set name. Only an
    // executed update consumes its name. An interrupted proposal must still reuse its intent.
    const last = sealAttemptOf(release.release_sha256, changeSetNameOf(described.ChangeSetId));
    return updateInPlace(deps, {
      stack: RELEASE_FOUNDATION_STACK,
      name: bootstrapSealName(release.release_sha256, (last ?? (stage === "sealed" ? 0 : 1)) + 1),
      description: "Warden release foundation custody",
      parameters: Object.keys(current.parameters).map((key) =>
        key === "ReleaseCustodyStage"
          ? { ParameterKey: key, ParameterValue: stage }
          : { ParameterKey: key, UsePreviousValue: true },
      ),
      proof: {
        release,
        prior: { stackId: described.StackId, parameters: current.parameters, template: foundationTemplate },
        operation: "A02:release-foundation",
        changes: { ReleaseCustodyStage: stage },
        sources: async () => ({ ReleaseCustodyStage: stage, SetupCustodianArn: input.principalArn }),
      },
      only: ["ReleaseBucketPolicy"],
      refusal: raiseSetupRefusal("BOOTSTRAP_SEAL_REFUSED", "APPROVED"),
      what: "sealing the release foundation's verified bucket custody",
      confirm: { follow: true },
      readBack: (after, role) =>
        after.ReleaseCustodyStage === stage && role === undefined
          ? null
          : "The release foundation did not read back its verified custody stage.",
    });
  }
  let admissionVersion = baseVersion;
  if (bindSerialAdmission && deps.serialApproval) {
    const approval = deps.serialApproval;
    const journal = callerSerialWindowJournal(
      deps.aws,
      journalScope.account,
      journalScope.install,
      journalScope.region,
    );
    const owner = randomUUID();
    const bucket = `wardensec-release-${journalScope.account}-${journalScope.install}`;
    // A stage that stops with A02's own refusal (its code, words and next step) returns that refusal: it is never
    // turned into a hold that reaches the person as an unexpected error.
    let stageStop: A02Result | null = null;
    const stopAt = (result: A02Result): never => {
      stageStop = result;
      throw new WindowJournalHold("An admission stage stopped.");
    };
    const admit = () =>
      admitFreshSerialRole({
        scope: journalScope,
        journal,
        async verifyApproval() {
          await approval.verify();
          if (
            deps.walk?.installId !== journalScope.install ||
            deps.walk.account !== journalScope.account ||
            deps.walk.region !== journalScope.region
          )
            throw new WindowJournalHold("The admission does not match the approved setup plan.");
          return {
            run: approval.run,
            plan: approval.plan,
            owner,
            bucket,
            principal: input.principalArn,
            roleArn: serialRoleArn(journalScope.account, journalScope.partition),
            stack: STACK_NAMES.base,
          };
        },
        async establishStore() {
          const out = await createOne(deps, steps, {
            stack: RELEASE_FOUNDATION_STACK,
            release,
            foundationCarrier,
            template: foundationTemplate,
            parameters: foundationParameters,
            walkSources: { ReleaseCustodyStage: "admit", SetupCustodianArn: input.principalArn },
          });
          if ("result" in out) return stopAt(out.result);
          if (out.outputs.ReleaseBucketName !== bucket || out.parameters.ReleaseCustodyStage !== "admit")
            throw new WindowJournalHold("The release store's verified journal-only stage did not settle.");
          const result = await deps.aws.call(
            "s3",
            "GetBucketVersioning",
            { Bucket: bucket, ExpectedBucketOwner: journalScope.account },
            z.object({ Status: z.literal("Enabled") }),
            { region: journalScope.region },
          );
          return { bucket, versioned: result.Status === "Enabled" };
        },
        async establishRole(version, check) {
          const out = await createOne(deps, steps, {
            ...basePlan,
            beforeAdmissionSend: check,
            parameters: { ...basePlan.parameters, DeployJournalVersion: version },
            walkSources: { DeployJournalVersion: version },
          });
          if ("result" in out) return stopAt(out.result);
          return {
            stack: STACK_NAMES.base,
            roleArn: out.outputs.DeployRoleArn ?? "",
            initialVersion: out.parameters.DeployJournalVersion ?? "",
          };
        },
        readPhysicalRole: () => readSerialRoleDigest(deps.aws, journalScope.account, journalScope.partition),
      });
    const before = steps.length;
    const admitted = await admit()
      .catch(async (error: unknown) => {
        // An earlier run of this approval wrote the admission moments ago: wait out its settle, then take it over.
        if (!(error instanceof WindowSettling)) throw error;
        steps.length = before;
        announceWindowSettling(deps.window, error.retryAt);
        // The settle runs on AWS's clock, so this one cannot shorten it.
        await deps.window.sleep(WINDOW_CLOSURE_SETTLEMENT_MS + 2_000);
        return admit();
      })
      .catch((error: unknown) => {
        if (stageStop !== null) return stageStop;
        throw error;
      });
    if ("steps" in admitted) return admitted;
    const bound = admitted;
    admissionVersion = bound.state.initialVersion;
    if (!admissionVersion) throw new WindowJournalHold("The initial deploy role journal version did not read back.");
  }
  const baseOut = await createOne(deps, steps, {
    ...basePlan,
    ...(admissionVersion === undefined
      ? {}
      : {
          parameters: { ...basePlan.parameters, DeployJournalVersion: admissionVersion },
          walkSources: { DeployJournalVersion: admissionVersion },
        }),
  });
  if ("result" in baseOut) return baseOut.result;
  const deployRole = baseOut.outputs.DeployRoleArn ?? "";
  const id = baseOut.outputs.InstallId ?? baseOut.parameters.InstallId ?? "";
  if (deployRole !== expectedDeployRole || !INSTALL_ID.test(id) || (baseOut.parameters.Hosting ?? "eks") !== hosting) {
    return stop(
      raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      "wardensec-base reports no deploy role or install id",
    );
  }
  if (held.ok && held.installId !== id) {
    return stop(
      raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      `wardensec-base carries install ${id}, not the ${held.installId} read before`,
    );
  }
  const verifiedGeneration: Readonly<Record<string, string>> =
    admissionVersion !== undefined &&
    baseOut.parameters.DeployJournalVersion === admissionVersion &&
    deployRole === serialRoleArn(input.account, journalScope.partition)
      ? { DeployRoleSuffix: "V2" }
      : {};
  if (serial && deps.serialApproval) {
    const estate = await readSerialWindowEstate(deps.aws, journalScope);
    if (!estate || !admissionVersion)
      throw new WindowJournalHold("Setup could not verify its fresh deploy role admission.");
    const current = await estate.journal.read();
    if (!current) throw new WindowJournalHold("Setup could not read its fresh deployment journal.");
    if (!estate.close)
      await enterCloseProtocol(
        callerCloseWindowJournal(deps.aws, journalScope.account, journalScope.install, journalScope.region),
        current,
        admissionVersion,
        estate.verify,
      );
    const sealed = await advanceFoundation("sealed");
    if (sealed?.state === "refused") return stop(sealed.code, sealed.detail, sealed.next);
    if (sealed?.state === "not_executed") return { state: "not_executed", steps, stack: RELEASE_FOUNDATION_STACK };
    deps = { ...deps, window: await setupSerialWindow(deps.aws, journalScope, deps.window, deps.serialApproval) };
  }

  const { AuthorityGeneration: generation = "01", ...chosen } = input.boundaryOptions ?? {};
  const o = baseOut.outputs;
  const keyPrefix = `arn:aws:kms:${deps.region}:${input.account}:key/`;
  const keyArn = (v: string | undefined) =>
    !!v && v.startsWith(keyPrefix) && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(v.slice(keyPrefix.length));
  const exportSource = baseOut.parameters.SbomSourceAccount;
  const keys = [o.LedgerKeyArn, o.SecretsKeyArn, ...(exportSource ? [o.SbomKeyArn] : [])];
  if (
    (exportSource
      ? exportSource !== o.SbomSourceAccount
      : o.SbomKeyArn !== undefined || o.SbomSourceAccount !== undefined) ||
    !keys.every(keyArn) ||
    new Set(keys).size !== keys.length ||
    o.EdgeUserPoolArn !== `arn:aws:cognito-idp:${deps.region}:${input.account}:userpool/${o.EdgeUserPoolId}` ||
    !o.EdgeUserPoolId?.startsWith(`${deps.region}_`) ||
    !o.EdgeClientId?.match(/^[a-z0-9]{1,128}$/) ||
    o.EdgeDomain !== `wardensec-edge-${id}` ||
    !["watch", "defend"].includes(o.DefendProduct ?? "") ||
    o.DefendProduct !== (baseOut.parameters.DefendProduct ?? "watch")
  )
    return stop(
      raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      "The administrator base did not return the exact keys and sign-in resources approved for this install.",
    );
  const settled = await configureSettledBase(deps, {
    poolId: o.EdgeUserPoolId,
    poolArn: o.EdgeUserPoolArn,
    installId: id,
    mayInitializePool: found.get(SIGN_IN_STACK)?.kind === "absent",
    confirmPoolResume: async () =>
      baseOut.created ||
      deps.confirm({
        stack: STACK_NAMES.base,
        changeSetId: baseOut.stackId,
        rows: [],
        protectPool: true,
        publicZoneName: baseOut.parameters.PublicZoneName ?? "",
      }),
    publicZoneName: baseOut.parameters.PublicZoneName ?? "",
    createdZoneId: o.CreatedPublicZoneId ?? "",
    publicZoneNameServers: o.PublicZoneNameServers ?? "",
  });
  if (settled.state === "declined") return { state: "not_executed", steps, stack: STACK_NAMES.base };
  if (settled.state === "refused") return stop(settled.code, settled.detail);
  const signInBuilt = signInParamsOf(id, baseOut.parameters, o);
  const signInParameters = { ...signInBuilt.parameters, ...signInHosting(hosting, input.gate.ClusterName) };
  const signIn = await createOne(deps, steps, {
    stack: SIGN_IN_STACK,
    release,
    template: templates.get(SIGN_IN_STACK) ?? new Uint8Array(),
    parameters: signInParameters,
    walkSources: signInBuilt.walkSources,
  });
  if ("result" in signIn) return signIn.result;
  const acl = signIn.outputs.EdgeWebAclArn ?? "";
  const scope = { partition: principal[1] ?? "aws", region: deps.region, account: input.account };
  const signInBad = await signInRefusal(deps.aws, signIn, signInParameters, scope);
  if (signInBad !== null) return stop(raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"), signInBad);
  const logsKey = signIn.outputs.LogsKeyArn ?? "";
  if (!keyArn(logsKey))
    return stop(
      raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      "The administrator sign-in stack did not identify the operational logs key.",
    );
  if (hosting === "ecs" && !/^vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})$/.test(baseOut.outputs.OwnVpcId ?? ""))
    return stop(
      raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      "The administrator base did not return the approved VPC for DNS query logging.",
    );
  const builtBoundary = boundaryParamsOf({
    id,
    account: input.account,
    hosting,
    generation,
    acl,
    logsKeyArn: logsKey,
    chosen,
    baseParams: baseOut.parameters,
    baseOutputs: baseOut.outputs,
  });
  const boundaryParameters = { ...builtBoundary.parameters, ...deploymentValues };
  const boundaryOut = await createOne(deps, steps, {
    stack: BOUNDARIES_STACK,
    release,
    template: templates.get(BOUNDARIES_STACK) ?? new Uint8Array(),
    parameters: boundaryParameters,
    // Read from the base and sign-in stacks; the plan's own values (OrgId among them) are checked as committed.
    walkSources: { ...builtBoundary.walkSources, ...verifiedGeneration },
  });
  if ("result" in boundaryOut) return boundaryOut.result;
  if (!Object.entries(boundaryParameters).every(([key, value]) => boundaryOut.parameters[key] === value)) {
    return stop(
      raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      "The administrator boundaries do not identify the approved base and ledger key.",
    );
  }
  if (
    boundaryOut.outputs.EdgeWebAclArn !== acl ||
    (o.DefendProduct === "defend" ? !keyArn(boundaryOut.outputs.ConfirmKeyArn) : !!boundaryOut.outputs.ConfirmKeyArn)
  )
    return stop(
      raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      "The administrator boundaries did not confirm this install's firewall and licensed confirmation key.",
    );
  if (approvedNetworkParams.ApprovedEksVpcId && baseOut.parameters.ApprovedEksNetwork !== input.base.ApprovedEksNetwork)
    return stop(
      raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      "The administrator base holds a different approved EKS network.",
    );
  const want = deployValuesOf({
    ...baseOut.parameters,
    ...approvedNetworkParams,
    EdgeUserPoolArn: baseOut.outputs.EdgeUserPoolArn ?? "",
    EdgeWebAclArn: boundaryOut.outputs.EdgeWebAclArn ?? "",
    InstallId: id,
    OwnVpcId: baseOut.outputs.OwnVpcId ?? "",
    ApprovedPublicZoneId: baseOut.outputs.ApprovedPublicZoneId ?? "",
  });
  const policiesOut = await createOne(deps, steps, {
    stack: BASE_DEPLOY_STACK,
    release,
    template: templates.get(BASE_DEPLOY_STACK) ?? new Uint8Array(),
    parameters: want,
    walkSources: deployValuesOf({
      ...baseOut.parameters,
      ...approvedNetworkParams,
      EdgeUserPoolArn: baseOut.outputs.EdgeUserPoolArn ?? "",
      EdgeWebAclArn: signIn.outputs.EdgeWebAclArn ?? "",
      OwnVpcId: baseOut.outputs.OwnVpcId ?? "",
      ApprovedPublicZoneId: baseOut.outputs.ApprovedPublicZoneId ?? "",
    }),
    ...createReceipt(baseOut.stackId),
  });
  if ("result" in policiesOut) return policiesOut.result;
  if (deployKeys(want).some((k) => (policiesOut.parameters[k] ?? "") !== want[k])) {
    const follow = await followBase(
      deps,
      release,
      want,
      { ...policiesOut, template: templates.get(BASE_DEPLOY_STACK) },
      async () => {
        const [base, signIn] = await Promise.all([
          readStackValues(deps.aws, STACK_NAMES.base),
          readStackValues(deps.aws, SIGN_IN_STACK),
        ]);
        return deployValuesOf({
          ...base.parameters,
          ...approvedNetworkParams,
          EdgeUserPoolArn: base.outputs.EdgeUserPoolArn ?? "",
          EdgeWebAclArn: signIn.outputs.EdgeWebAclArn ?? "",
          OwnVpcId: base.outputs.OwnVpcId ?? "",
          ApprovedPublicZoneId: base.outputs.ApprovedPublicZoneId ?? "",
        });
      },
    );
    if (follow.state === "refused") return stop(follow.code, follow.detail);
    if (follow.state === "not_executed") return { state: "not_executed", steps, stack: BASE_DEPLOY_STACK };
    steps.push({ stack: BASE_DEPLOY_STACK, state: "updated" });
  }

  const storeExisting = found.get(RELEASE_STACK);
  const storeOut = await createOne(deps, steps, {
    stack: RELEASE_STACK,
    release,
    template: templates.get(RELEASE_STACK) ?? new Uint8Array(),
    roleArn: deployRole,
    walkSources: {
      ...verifiedGeneration,
      NodeRoleArn: baseOut.parameters.NodeRoleArn ?? "",
    },
    ...createReceipt(baseOut.stackId),
    parameters: {
      ...deploymentValues,
      InstallId: id,
      BootstrapPrincipalArn: serial ? "" : input.principalArn,
      GateZipSha256: zipLine.sha256,
      GateTemplateSha256: templateLine.sha256,
      NodeRoleArn: baseOut.parameters.NodeRoleArn ?? "",
      Retiring: "no",
    },
  });
  if ("result" in storeOut) return storeOut.result;
  const storeWants = { NodeRoleArn: baseOut.parameters.NodeRoleArn ?? "" };
  if (STORE_FOLLOWS.some((k) => (storeOut.parameters[k] ?? "") !== storeWants[k])) {
    const follow = await followStore(
      deps,
      release,
      deployRole,
      storeWants,
      { ...storeOut, template: templates.get(RELEASE_STACK) },
      async () => ({ NodeRoleArn: (await readStackValues(deps.aws, STACK_NAMES.base)).parameters.NodeRoleArn ?? "" }),
    );
    if (follow.state === "refused") return stop(follow.code, follow.detail, follow.next);
    if (follow.state === "not_executed") return { state: "not_executed", steps, stack: RELEASE_STACK };
    Object.assign(storeOut.parameters, storeWants);
    steps.push({ stack: RELEASE_STACK, state: "updated" });
  }
  const bucket = storeOut.outputs.ReleaseBucketName ?? "";
  if (!BUCKET.test(bucket) || bucket !== (baseOut.outputs.ReleaseBucketName ?? "")) {
    return stop(
      raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      `${RELEASE_STACK} reports no release bucket, or not the one the base names`,
    );
  }

  if (!serial && deps.window.recordWrite) {
    const journal = callerWindowJournal(deps.aws, input.account, id, deps.region);
    if (storeOut.parameters.Retiring === "no" && found.get(STACK_NAMES.gate)?.kind === "absent")
      await journal.initialize();
    deps = { ...deps, window: journalWindowPort(deps.window, journal, true) };
  }

  if (freshReceipt && deps.beforeGate !== undefined && !(await deps.beforeGate(id)))
    return { state: "not_executed", steps, stack: STACK_NAMES.gate };

  const location = deploymentTemplateLocation({
    account: input.account,
    installId: id,
    storeRegion: deps.region,
    stack: STACK_NAMES.gate,
    sha256: templateLine.sha256,
    version: "",
  });
  let protectedGateVersion: string | null = null;
  if (
    found.get(STACK_NAMES.gate)?.kind === "absent" &&
    applierLine !== undefined &&
    applierZip !== null &&
    applierTemplate !== null &&
    applierReservation !== undefined
  ) {
    const values = {
      InstallId: id,
      ...(Object.hasOwn(templateParameterDefaults(applierTemplate), "DeployRoleSuffix")
        ? { DeployRoleSuffix: "" }
        : {}),
      ...deploymentValues,
      OrgId: baseOut.parameters.OrgId ?? "",
      ...applierHostingParameters(applierTemplate, hosting),
      DeploymentCustodianArn: input.principalArn,
      ApplierReserveConcurrency: applierReservation,
      ApplierZipSha256: applierLine.sha256,
      ApplierZipVersion: "",
    };
    const configure = (version: string) =>
      installApplier(
        deps,
        release,
        applierTemplate,
        { ...values, ApplierZipVersion: version },
        input.account,
        version,
        verifiedGeneration,
      ).catch((error: unknown) => {
        if (!(error instanceof AwsCallError)) throw error;
        return refused(
          raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
          `The administrator could not configure the applier stack (${error.code}).`,
        );
      });
    const prepared = await configure("");
    if (prepared !== null) return stop(prepared.code, prepared.detail);
    const held = await describe(deps.aws, APPLIER_STACK, true);
    if (
      held?.Outputs?.find(({ OutputKey }) => OutputKey === "DeploymentArtifactBucketName")?.OutputValue !==
      location.bucket
    )
      return stop(
        raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
        "The administrator applier stack did not identify its protected store.",
      );
    const common = { bucket: location.bucket, account: input.account };
    const stored = await putBootstrapObject(deps, {
      ...common,
      name: APPLIER_ZIP,
      key: `code/${applierLine.sha256}`,
      bytes: applierZip,
      sha256: applierLine.sha256,
      mismatch: "BOOTSTRAP_ZIP_TAMPERED",
    });
    if (!stored.ok) return stop(stored.code, stored.detail);
    const activation = await configure(stored.versionId);
    if (activation !== null) return stop(activation.code, activation.detail);
    const storedZip = await putBootstrapObject(deps, {
      ...common,
      name: GATE_ZIP,
      key: `code/${zipLine.sha256}`,
      bytes: zip,
      sha256: zipLine.sha256,
      mismatch: "BOOTSTRAP_ZIP_TAMPERED",
    });
    if (!storedZip.ok) return stop(storedZip.code, storedZip.detail);
    protectedGateVersion = storedZip.versionId;
    const storedTemplate = await putBootstrapObject(deps, {
      ...common,
      name: GATE_TEMPLATE,
      key: location.key,
      bytes: gateTemplate,
      sha256: templateLine.sha256,
      mismatch: "BOOTSTRAP_TEMPLATE_TAMPERED",
    });
    if (!storedTemplate.ok) return stop(storedTemplate.code, storedTemplate.detail);
    for (const artifact of protectedArtifacts) {
      const zip = artifact.name.endsWith(".zip");
      const stored = await putBootstrapObject(deps, {
        ...common,
        ...artifact,
        sha256: artifact.digest,
        key: zip ? `code/${artifact.digest}` : `templates/${artifact.name.slice(0, -5)}/${artifact.digest}.yaml`,
        mismatch: zip ? "BOOTSTRAP_ZIP_TAMPERED" : "BOOTSTRAP_TEMPLATE_TAMPERED",
      });
      if (!stored.ok) return stop(stored.code, stored.detail);
    }
    for (const { key, bytes } of proof) {
      const stored = await putBootstrapObject(deps, {
        ...common,
        name: "release proof",
        key,
        bytes,
        sha256: sha256(bytes),
        mismatch: "BOOTSTRAP_TEMPLATE_TAMPERED",
      });
      if (!stored.ok) return stop(stored.code, stored.detail);
    }
  } else if (applierLine !== undefined) {
    const readback = await putBootstrapObject(deps, {
      bucket: location.bucket,
      account: input.account,
      name: GATE_ZIP,
      key: `code/${zipLine.sha256}`,
      bytes: zip,
      sha256: zipLine.sha256,
      mismatch: "BOOTSTRAP_ZIP_TAMPERED",
      sealed: true,
    });
    if (!readback.ok) return stop(readback.code, readback.detail);
    protectedGateVersion = readback.versionId;
  }

  // The gate zip and template, at the two keys the release store lets this session put.
  let sealed =
    storeExisting?.kind === "ours" &&
    (storeExisting.described.Parameters ?? []).some(
      (p) => p.ParameterKey === "BootstrapPrincipalArn" && (p.ParameterValue ?? "") === "",
    );
  if (serial) {
    const foundation = await describe(deps.aws, RELEASE_FOUNDATION_STACK, true);
    const stage = foundation?.Parameters?.find(
      ({ ParameterKey }) => ParameterKey === "ReleaseCustodyStage",
    )?.ParameterValue;
    if (stage !== "sealed" && stage !== "stocked")
      throw new WindowJournalHold("The release foundation is outside its verified bootstrap custody stage.");
    sealed = stage === "stocked";
  }
  const put = await putGateZip(deps, { release, zip, bucket, account: input.account, sealed });
  if (!put.ok) return stop(put.code, put.detail);
  steps.push({ zip: put.key, state: put.state });
  const putTemplate = await putGateObject(deps, {
    release,
    name: GATE_TEMPLATE,
    bytes: gateTemplate,
    bucket,
    account: input.account,
    sealed,
  });
  if (!putTemplate.ok) return stop(putTemplate.code, putTemplate.detail);
  steps.push({ template: putTemplate.key, state: putTemplate.state });

  // The gate.
  const gateZipVersion = gateStore === "deployment" ? protectedGateVersion : put.versionId;
  if (!gateZipVersion)
    return stop(
      raiseSetupRefusal("BOOTSTRAP_ZIP_MISMATCH", "APPROVED"),
      "The signed Gate archive version could not be verified.",
    );
  const gateOut = await createOne(deps, steps, {
    stack: STACK_NAMES.gate,
    release,
    template: gateTemplate,
    fromBucket: { bucket, key: putTemplate.key, version: putTemplate.versionId },
    roleArn: deployRole,
    walkSources: {
      ...verifiedGeneration,
      EdgeUserPoolArn: baseOut.outputs.EdgeUserPoolArn ?? "",
      SbomKeyArn: baseOut.outputs.SbomKeyArn ?? "",
      EdgeUserPoolId: baseOut.outputs.EdgeUserPoolId ?? "",
      EdgeClientId: baseOut.outputs.EdgeClientId ?? "",
      EdgeDomain: baseOut.outputs.EdgeDomain ?? "",
      EdgeWebAclArn: acl,
      LogsKeyArn: logsKey,
      GateZipVersion: gateZipVersion,
      ReleaseBucket: storeOut.outputs.ReleaseBucketName ?? "",
    },
    ...(deps.beforeGate !== undefined ? { eksReceipt: { account: input.account, baseId: baseOut.stackId } } : {}),
    parameters: {
      ...input.gate,
      ...deploymentValues,
      EdgeUserPoolArn: baseOut.outputs.EdgeUserPoolArn ?? "",
      SbomKeyArn: baseOut.outputs.SbomKeyArn ?? "",
      EdgeUserPoolId: baseOut.outputs.EdgeUserPoolId ?? "",
      EdgeClientId: baseOut.outputs.EdgeClientId ?? "",
      EdgeDomain: baseOut.outputs.EdgeDomain ?? "",
      EdgeWebAclArn: want.EdgeWebAclArn,
      LogsKeyArn: logsKey,
      InstallId: id,
      GateBootstrap: "yes",
      GateZipKey: "stock",
      GateZipVersion: gateZipVersion,
      GateZipSha256: zipLine.sha256,
      ReleaseBucket: bucket,
    },
  });
  if ("result" in gateOut) return gateOut.result;
  if (gateHostingOf(gateOut.parameters) !== hosting) {
    return stop(
      raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      `the settled gate does not hold ${hosting} hosting and its settings`,
    );
  }

  // The bootstrap leaves the release store: the attended form of the unattended walk's "remove the bootstrap", so a
  // launch install reaches genesis with BootstrapPrincipalArn empty and no put grant left for the administrator.
  const seal = serial
    ? await advanceFoundation("stocked")
    : await removeBootstrap(deps, release, deployRole, {
        ...storeOut,
        template: templates.get(RELEASE_STACK),
      });
  if (seal?.state === "refused") return stop(seal.code, seal.detail, seal.next);
  if (seal?.state === "not_executed") return { state: "not_executed", steps, stack: RELEASE_STACK };
  steps.push({
    seal: RELEASE_STACK,
    state: seal === null ? "already" : seal.state === "updated" ? "removed" : seal.state,
  });
  const versionOutputs = [
    ["wardensec-gate", "GatePublishedVersion"],
    ["wardensec-gate-retire", "RetirePublishedVersion"],
    ["wardensec-gate-kube", "HandsPublishedVersion"],
    ["wardensec-gate-retire-kube", "RetireKubePublishedVersion"],
  ] as const;
  const functions = hosting === "eks" ? versionOutputs : versionOutputs.slice(0, 2);
  const gateVersions = functions.map(([name, output]) => {
    const value = gateOut.outputs[output] ?? "";
    return { name, version: /^[1-9][0-9]{0,19}$/.test(value) ? value : null };
  });
  // Every stack can stand while a stopped run's window is still open. A window this run holds is closed by its session.
  if (serial && deps.heldSession?.active === false) await deps.window.recoverExpired?.(deps.window);
  const createdZoneId = o.CreatedPublicZoneId?.trim() || undefined;
  return {
    state: "done",
    steps,
    installId: id,
    releaseBucket: bucket,
    gateVersions,
    ...(createdZoneId ? { createdZoneId } : {}),
  };

  async function createOne(
    d: BootstrapDeps,
    log: A02Step[],
    one: BootstrapInput & { stack: BootstrapStack },
  ): Promise<{ result: A02Result } | (Extract<Created, { ok: true }> & { stackId: string; created: boolean })> {
    const out = await bootstrapStack(d, one);
    if (out.state === "refused") return { result: stop(out.code, out.detail, out.next) };
    if (out.state === "not_executed")
      return {
        result: {
          state: "not_executed",
          steps: log,
          stack: one.stack,
          ...(out.cleanup === undefined ? {} : { cleanup: out.cleanup }),
        },
      };
    const settled =
      out.state === "executed" && out.created !== undefined
        ? out.created
        : await awaitCreated(
            d,
            one.stack,
            one.eksReceipt !== undefined || d.walk !== undefined ? out.stackId : undefined,
            out.state === "executed" && d.walk !== undefined ? out.changeSetId : undefined,
          );
    if (!settled.ok) {
      // The first failure CloudFormation recorded for this create, and what the person does next.
      const first = await firstFailure(d.aws, one.stack, bootstrapChangeSetName(release.release_sha256, one.stack));
      const detail = first === null ? settled.detail : `${settled.detail}; the first failure: ${first}`;
      return {
        result: stop(
          raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
          detail,
          createFailedNext(one.stack, settled.status, log, d.region),
        ),
      };
    }
    log.push({ stack: one.stack, state: out.state === "already" ? "already" : "created" });
    return { ...settled, stackId: out.stackId, created: out.state === "executed" };
  }
}

/**
 * The release store's one update, BootstrapPrincipalArn emptied, as Wardensec-Deploy inside the administrator's window:
 * the store's policies admit only that role to manage them, so S3 takes the sealed bucket policy and, should anything
 * fail, the rollback's put of the old one.
 */
interface PreviousBootstrapStack {
  readonly stackId: string;
  readonly parameters: Readonly<Record<string, string>>;
  readonly template: Uint8Array | undefined;
}

export async function removeBootstrap(
  deps: BootstrapDeps,
  release: VerifiedRelease,
  deployRole: string,
  prior?: PreviousBootstrapStack,
): Promise<
  | { state: "removed" | "already" }
  | { state: "not_executed" }
  | ({ state: "refused"; code: BootstrapCode; detail: string; next?: readonly string[] } & WindowDenial)
> {
  const stack = RELEASE_STACK;
  const d = await describe(deps.aws, stack);
  const params = (d?.Parameters ?? []).map((p) => p.ParameterKey ?? "").filter((k) => k !== "");
  const live = new Map((d?.Parameters ?? []).map((p) => [p.ParameterKey ?? "", p.ParameterValue ?? ""]));
  if (d === null || !live.has("BootstrapPrincipalArn")) {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_SEAL_REFUSED", "APPROVED"),
      `${stack} reports no BootstrapPrincipalArn to remove`,
    );
  }
  if (live.get("BootstrapPrincipalArn") === "") return { state: "already" };
  // After any update of the store's (a seal that rolled back, or one bringing it to the base's values), the next
  // takes the next name: an executed one stays taken.
  const last = sealAttemptOf(release.release_sha256, changeSetNameOf(d.ChangeSetId));
  const out = await updateInPlace(deps, {
    stack,
    ...(prior === undefined
      ? {}
      : { proof: { release, prior, operation: "A02:seal" as const, changes: { BootstrapPrincipalArn: "" } } }),
    name: bootstrapSealName(release.release_sha256, (last ?? 0) + 1),
    description: `wardensec bootstrap removed ${release.release_sha256.slice(0, 16)}`,
    parameters: params
      .sort()
      .map((k) =>
        k === "BootstrapPrincipalArn"
          ? { ParameterKey: k, ParameterValue: "" }
          : { ParameterKey: k, UsePreviousValue: true },
      ),
    refusal: raiseSetupRefusal("BOOTSTRAP_SEAL_REFUSED", "APPROVED"),
    what: "removing your session",
    confirm: { removal: true },
    role: { arn: deployRole, only: SEAL_CHANGES },
    readBack: (after, role) =>
      (after.BootstrapPrincipalArn ?? "x") !== ""
        ? `${stack} does not read back an empty BootstrapPrincipalArn`
        : role !== deployRole
          ? `${stack} does not read back Wardensec-Deploy as its service role`
          : null,
    failedNext: (status) =>
      status === "UPDATE_ROLLBACK_COMPLETE"
        ? [
            `CloudFormation put ${stack} back as it was: it still names your session, and nothing else A02 made changed.`,
            "Run warden setup again: A02 keeps what it made and removes your session again.",
          ]
        : status === "UPDATE_ROLLBACK_FAILED"
          ? [
              `CloudFormation could not finish putting ${stack} back. Its rollback runs as Wardensec-Deploy, which holds no grant outside a deploy window, so a rollback continued by hand would fail the same way.`,
              "Run warden setup again: A02 continues the rollback as Wardensec-Deploy inside its own deploy window, then removes your session again.",
            ]
          : [`Run warden setup again once ${stack} has settled: A02 reads it and continues from there.`],
  });
  return out.state === "updated" ? { state: "removed" } : out;
}

/**
 * The release store brought to the base's NodeRoleArn after an administrator's base update since A02 made it (A05's
 * node role).
 */
export async function followStore(
  deps: BootstrapDeps,
  release: VerifiedRelease,
  deployRole: string,
  want: Readonly<Record<(typeof STORE_FOLLOWS)[number], string>>,
  prior?: PreviousBootstrapStack,
  sources?: () => Promise<Readonly<Record<string, string>>>,
): Promise<
  | { state: "updated" }
  | { state: "not_executed" }
  | ({ state: "refused"; code: BootstrapCode; detail: string; next?: readonly string[] } & WindowDenial)
> {
  const stack = RELEASE_STACK;
  const d = await describe(deps.aws, stack);
  if (d === null)
    return refused(raiseSetupRefusal("BOOTSTRAP_FOLLOW_REFUSED", "APPROVED"), `${stack} could not be read`);
  const params = (d.Parameters ?? []).map((p) => p.ParameterKey ?? "").filter((k) => k !== "");
  const last = sealAttemptOf(release.release_sha256, changeSetNameOf(d.ChangeSetId));
  const follows = STORE_FOLLOWS as readonly string[];
  return updateInPlace(deps, {
    stack,
    ...(prior === undefined
      ? {}
      : {
          proof: {
            release,
            prior,
            operation: "A02:store-follow" as const,
            changes: want,
            ...(sources === undefined ? {} : { sources }),
          },
        }),
    name: bootstrapSealName(release.release_sha256, (last ?? 0) + 1),
    description: `wardensec bootstrap release store follows the base ${release.release_sha256.slice(0, 16)}`,
    parameters: params
      .sort()
      .map((k) =>
        follows.includes(k)
          ? { ParameterKey: k, ParameterValue: want[k as (typeof STORE_FOLLOWS)[number]] }
          : { ParameterKey: k, UsePreviousValue: true },
      ),
    refusal: raiseSetupRefusal("BOOTSTRAP_FOLLOW_REFUSED", "APPROVED"),
    what: "bringing the release store to the base's values",
    confirm: { follow: true },
    role: { arn: deployRole, only: STORE_FOLLOW_CHANGES, some: true },
    readBack: (after) =>
      STORE_FOLLOWS.every((k) => (after[k] ?? "") === want[k])
        ? null
        : `${stack} does not read back the base's NodeRoleArn`,
    failedNext: () => [
      `Run warden setup again once ${stack} has settled: A02 reads it and brings it to the base's values again.`,
    ],
  });
}

function followBase(
  deps: BootstrapDeps,
  release: VerifiedRelease,
  want: DeployValues,
  prior?: PreviousBootstrapStack,
  sources?: () => Promise<Readonly<Record<string, string>>>,
): Promise<
  { state: "updated" } | { state: "not_executed" } | { state: "refused"; code: BootstrapCode; detail: string }
> {
  return updateInPlace(deps, {
    stack: BASE_DEPLOY_STACK,
    ...(prior === undefined
      ? {}
      : {
          proof: {
            release,
            prior,
            operation: want.Hosting === "ecs" ? ("A02:deploy-ecs" as const) : ("A02:deploy-eks" as const),
            changes: want,
            ...(sources === undefined ? {} : { sources }),
          },
        }),
    name: bootstrapFollowName(release.release_sha256, want),
    description: `wardensec bootstrap deploy policies follow the base ${release.release_sha256.slice(0, 16)}`,
    parameters: deployKeys(want).map((k) => ({ ParameterKey: k, ParameterValue: want[k] })),
    refusal: raiseSetupRefusal("BOOTSTRAP_FOLLOW_REFUSED", "APPROVED"),
    what: "bringing the deploy role's policies to the base's values",
    confirm: { follow: true },
    readBack: (after) =>
      deployKeys(want).every((k) => (after[k] ?? "") === want[k])
        ? null
        : `${BASE_DEPLOY_STACK} does not read back the base's InstallId and NodeRoleArn`,
  });
}

/**
 * One UPDATE change set on a stack's previous template: under the administrator's own session, or, with `role`, run by
 * CloudFormation as that role inside the administrator's deploy window (a lease for the change set's creation, a fresh
 * one with the stack's marker for its execution, held until the stack settles, rollback included). Executed only when
 * AWS would modify and never add, remove or replace (with `role`, exactly `role.only`), and only once the operator said
 * yes to its change list; then waited for to a terminal status and read back by `readBack` (null when the stack holds
 * what was asked). A failure says CloudFormation's first failed event and the person's next step.
 */
async function updateInPlace(
  deps: BootstrapDeps,
  u: {
    stack: BootstrapStack;
    name: string;
    description: string;
    parameters: readonly { ParameterKey: string; ParameterValue?: string; UsePreviousValue?: true }[];
    proof?: WalkUpdateProof;
    refusal: BootstrapCode;
    what: string;
    confirm: { removal?: true; follow?: true };
    only?: readonly string[];
    authorize?: () => Promise<void>;
    /** `some`: AWS's change list may name any non-empty part of `only`, not all of it. */
    role?: { arn: string; only: readonly string[]; some?: true; additions?: Readonly<Record<string, string>> };
    readBack(after: Readonly<Record<string, string>>, role: string | undefined): string | null;
    failedNext?(status: string): string[];
  },
): Promise<
  | { state: "updated" }
  | { state: "not_executed" }
  | ({ state: "refused"; code: BootstrapCode; detail: string; next?: readonly string[] } & WindowDenial)
> {
  const { stack, name } = u;
  const createUpdate = async () => {
    await u.authorize?.();
    if (u.role === undefined) requireSetupStackBudget(0, proposalBudgetMs());
    let walkProof: WalkStackProof | undefined;
    let request = {
      StackName: stack as string,
      ClientToken: name,
      Parameters: u.parameters,
      UsePreviousTemplate: true as boolean | undefined,
      TemplateBody: undefined as string | undefined,
    };
    if (deps.walk) ({ walkProof, request } = await walkUpdateRequest(deps.aws, deps.walk, stack, name, u.proof));
    const { UsePreviousTemplate, TemplateBody, ...parameters } = request;
    const input = {
      ...parameters,
      ChangeSetName: name,
      ChangeSetType: "UPDATE",
      ...(UsePreviousTemplate === undefined ? { TemplateBody } : { UsePreviousTemplate }),
      Capabilities: ["CAPABILITY_NAMED_IAM"],
      Description: u.description,
      ...(u.role === undefined ? {} : { RoleARN: u.role.arn }),
    };
    const created =
      deps.walk && walkProof
        ? await submitProposal(
            deps.aws,
            { stack, account: deps.walk.account, region: deps.region },
            input,
            walkProof,
            proposalRecovery(deps, deps.walk, name),
          )
        : await recordedBootstrapProposal(
            deps.receipts,
            input,
            () =>
              deps.aws.call("cloudformation", "CreateChangeSet", input, CreateChangeSetOut, { singleAttempt: true }),
            () => readCreatedProposal(deps.aws, input),
            deps.sleep,
          );
    const id = created.Id ?? "";
    return { id, stackId: created.StackId, read: id === "" ? null : await readChangeSet(deps, id) };
  };
  const shared = deps.window.roleGeneration === "2" ? deps.heldSession : undefined;
  const making =
    u.role !== undefined
      ? shared
        ? await shared.create(deps.window, createUpdate, A02_STORE_UPDATE_ESTIMATE_MS)
        : await inCreateWindow(deps.window, createUpdate, true)
      : { ok: true as const, value: await createUpdate() };
  if (!making.ok) return windowRefused(making, deps.window);
  const { id: changeSetId, read } = making.value;
  if (read === null)
    return refused(
      raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"),
      "CloudFormation returned no change set id",
    );
  if (!read.ok) return refused(raiseSetupRefusal("BOOTSTRAP_CHANGE_SET_FAILED", "APPROVED"), read.detail);
  const only = u.only ?? u.role?.only;
  const bad = read.rows.filter(
    (r) =>
      (u.role?.additions?.[r.logicalId] !== undefined
        ? r.action !== "Add" || r.resourceType !== u.role.additions[r.logicalId]
        : r.action !== "Modify") ||
      r.replacement === "True" ||
      r.replacement === "Conditional" ||
      (only !== undefined && !only.includes(r.logicalId)),
  );
  const missing =
    only === undefined
      ? []
      : u.role?.some === true
        ? read.rows.length > 0
          ? []
          : only.slice(0, 1)
        : only.filter((id) => !read.rows.some((r) => r.logicalId === id));
  if (bad.length > 0 || missing.length > 0) {
    const said = [
      ...bad.map((r) => `${r.action.toLowerCase()} ${r.logicalId}`),
      ...missing.map((id) => `leave ${id} as it is`),
    ].join(", ");
    return refused(
      u.refusal,
      `${u.what} would ${said}; it may only modify ${only === undefined ? "in place" : only.join(", ")}`,
    );
  }
  if (!(await deps.confirm({ stack, changeSetId, rows: read.rows, ...u.confirm }))) return { state: "not_executed" };
  // The one resolved stack ARN for this update: the marker, the receipt and the execute all name it, so a
  // change set that omits StackId cannot leave the send naming a different (or no) stack than its marker.
  let resolvedStackId: string | undefined;
  const executeUpdate = async () => {
    await guardedBootstrapExecute(
      deps,
      changeSetId,
      resolvedStackId ?? making.value.stackId ?? read.described.StackId,
      name,
      async () => {
        await u.authorize?.();
        return deps.aws.call(
          "cloudformation",
          "ExecuteChangeSet",
          {
            StackName: resolvedStackId ?? making.value.stackId ?? read.described.StackId,
            ChangeSetName: changeSetId,
            ClientRequestToken: name,
          },
          z.unknown(),
        );
      },
    );
  };
  const settle = async (sleep: (ms: number) => Promise<void>, capture?: () => Promise<void>) => {
    let now: Described | null = null;
    for (let poll = 0; poll < STACK_POLLS; poll++) {
      now = await describe(deps.aws, stack);
      if (!inProgress(now?.StackStatus ?? "")) break;
      await sleep(deps.pollMs ?? 5000);
    }
    const status = now?.StackStatus ?? "";
    if (status !== "UPDATE_COMPLETE") await capture?.();
    // A rollback runs as the role too: the stack's marker holds the window until it is over.
    return { value: now, settled: !inProgress(status) };
  };
  let after: Described | null;
  if (u.role === undefined) {
    requireSetupStackBudget(0, A02_STORE_UPDATE_ESTIMATE_MS);
    await executeUpdate();
    after = (await settle(deps.sleep)).value;
  } else {
    // The change set may carry InstallId as UsePreviousValue (or omit it): the verified owner and ARN then
    // come from the live stack itself, never from the change set's parameter rows alone.
    const live = await describe(deps.aws, stack).catch(() => null);
    const updateStackId = making.value.stackId ?? read.described.StackId ?? live?.StackId;
    resolvedStackId = updateStackId;
    const changeSetOwner = (read.described.Parameters ?? []).find(
      (row) => row.ParameterKey === "InstallId",
    )?.ParameterValue;
    const liveOwner = (live?.Parameters ?? []).find((row) => row.ParameterKey === "InstallId")?.ParameterValue;
    const updateOwner =
      changeSetOwner !== undefined && /^[a-z2-7]{8}$/.test(changeSetOwner) ? changeSetOwner : (liveOwner ?? "");
    const ref =
      updateStackId?.startsWith("arn:") === true && /^[a-z2-7]{8}$/.test(updateOwner)
        ? { region: deps.region, stack, token: name, exact: { stackId: updateStackId, owner: updateOwner } }
        : { region: deps.region, stack, token: name };
    const ran = await withEksFailureEvidence(deps.aws, updateStackId, name, (capture) =>
      shared
        ? shared.execute(
            deps.window,
            A02_STORE_UPDATE_ESTIMATE_MS,
            ref,
            executeUpdate,
            (sleep) => settle(sleep, capture),
            deps.sleep,
          )
        : inOperationWindow(
            deps.window,
            ref,
            executeUpdate,
            (sleep) => settle(sleep, capture),
            deps.sleep,
            "verify-cleanup",
            { checkpointMs: A02_STORE_UPDATE_ESTIMATE_MS },
          ),
    );
    if (!ran.ok) return windowRefused(ran, deps.window);
    after = ran.value;
  }
  const status = after?.StackStatus ?? "";
  if (status === "UPDATE_COMPLETE" && after !== null) {
    const values = Object.fromEntries(
      (after.Parameters ?? []).map((p) => [p.ParameterKey ?? "", p.ParameterValue ?? ""]),
    );
    const wrong = u.readBack(values, after.RoleARN);
    return wrong === null ? { state: "updated" } : refused(u.refusal, wrong);
  }
  if (inProgress(status)) {
    return refused(
      raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
      `${stack} did not finish ${u.what} within the wait`,
      u.failedNext?.(status),
    );
  }
  const first = await firstFailure(deps.aws, stack, name);
  return refused(
    raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
    `${stack} is ${shownStatus(status)} after ${u.what}${first === null ? "" : `; the first failure: ${first}`}`,
    u.failedNext?.(status),
  );
}

/** Starts the administrator-owned bucket's final drain after the approved base and repositories have gone. */
export async function startReleaseFoundationDrain(
  deps: BootstrapDeps,
  foundation: Described,
  verifyRemoved: () => Promise<void>,
) {
  const args = Object.fromEntries(
    (foundation.Parameters ?? []).map(({ ParameterKey, ParameterValue }) => [ParameterKey, ParameterValue]),
  );
  if (
    foundation.StackName !== RELEASE_FOUNDATION_STACK ||
    !foundation.StackId ||
    foundation.RoleARN !== undefined ||
    !args.SetupCustodianArn ||
    !["admit", "sealed", "stocked", "drain"].includes(args.ReleaseCustodyStage ?? "")
  )
    throw new WindowJournalHold(
      "The approved release foundation's exact administration and custody could not be verified.",
    );
  await verifyRemoved();
  if (args.ReleaseCustodyStage === "drain") return;
  const result = await updateInPlace(deps, {
    stack: RELEASE_FOUNDATION_STACK,
    name: `wd-foundation-drain-${sha256(foundation.StackId).slice(0, 24)}`,
    description: "Warden release foundation terminal drain",
    parameters: Object.keys(args).map((key) =>
      key === "ReleaseCustodyStage"
        ? { ParameterKey: key, ParameterValue: "drain" }
        : { ParameterKey: key, UsePreviousValue: true },
    ),
    only: ["ReleaseBucketPolicy"],
    authorize: verifyRemoved,
    refusal: raiseSetupRefusal("BOOTSTRAP_SEAL_REFUSED", "APPROVED"),
    what: "preventing new writes to the frozen release foundation",
    confirm: { removal: true },
    readBack: (after, role) =>
      after.ReleaseCustodyStage === "drain" && role === undefined
        ? null
        : "The release foundation did not read back its terminal drain.",
  });
  if (result.state !== "updated")
    throw new WindowJournalHold(
      result.state === "refused" ? result.detail : "The terminal foundation drain was not approved.",
    );
}

const EventsOut = z.object({
  StackEvents: z
    .array(
      z.object({
        StackId: z.string().optional(),
        LogicalResourceId: z.string().optional(),
        ResourceType: z.string().optional(),
        ResourceStatus: z.string().optional(),
        ResourceStatusReason: z.string().optional(),
        ClientRequestToken: z.string().optional(),
      }),
    )
    .optional(),
  NextToken: z.string().optional(),
});
type StackEvent = NonNullable<z.infer<typeof EventsOut>["StackEvents"]>[number];
/** CloudFormation answers events newest first, a hundred to a page; a create and its rollback fit in a few. */
const EVENT_PAGES = 10;
const printable = (s: string): string =>
  s
    .replace(/[\p{Cc}]/gu, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 400);

/**
 * The oldest failed event of the operation `token` started on `stack`, as `<logical id> (<type>) <status>: <reason>`:
 * the cause, which later failures (a rollback's) follow from. Null when none was read; never a reason to stop reading.
 */
export async function firstFailure(
  aws: AwsCaller,
  stack: string,
  token: string,
  exact = false,
): Promise<string | null> {
  let first: StackEvent | null = null;
  let denial: StackEvent | null = null;
  let next: string | undefined;
  let seen = false;
  try {
    for (let page = 0; page < EVENT_PAGES; page++) {
      const out = await aws.call(
        "cloudformation",
        "DescribeStackEvents",
        { StackName: stack, ...(next === undefined ? {} : { NextToken: next }) },
        EventsOut,
      );
      for (const e of out.StackEvents ?? []) {
        if (exact && e.StackId !== stack) continue;
        if (e.ClientRequestToken !== token) {
          // Past the oldest event of this operation: older ones are another operation's.
          if (seen && !exact) return describeEvent(first);
          continue;
        }
        seen = true;
        if (!(e.ResourceStatus ?? "").endsWith("_FAILED")) continue;
        const root = e.LogicalResourceId === (exact ? stack.split("/")[1] : stack);
        if (exact && refusalIn(e.ResourceStatusReason) !== null) denial = e;
        if (!root) first = e;
      }
      next = out.NextToken;
      if (next === undefined) break;
    }
  } catch (e) {
    if (exact || e instanceof AwsCallError) return describeEvent(denial ?? first);
    throw e;
  }
  return describeEvent(denial ?? first);
}

/** A failed evidence read cannot replace either the original operation failure or its cleanup result. */
async function withEksFailureEvidence<T>(
  aws: AwsCaller,
  stackId: string | undefined,
  token: string,
  operation: (capture: () => Promise<void>) => Promise<T>,
): Promise<T> {
  let failure: string | null = null;
  const capture = async () => {
    if (
      failure === null &&
      stackId !== undefined &&
      /^arn:aws(?:-[a-z]+)*:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/[A-Za-z0-9-]+\/[0-9a-f-]+$/.test(stackId)
    )
      failure = await firstFailure(aws, stackId, token, true).catch(() => null);
  };
  try {
    return await operation(capture);
  } catch (e) {
    if (!(e instanceof WindowCleanupError)) throw e;
    await capture();
    throw new WindowCleanupError(e.cleanup, e.role, e.cause, e.value, failure ?? undefined);
  }
}

function bootstrapRemovalScope(id: string | undefined, stack: string, region: string, account?: string) {
  const match = /^arn:(aws(?:-[a-z]+)*):cloudformation:[a-z0-9-]+:([0-9]{12}):stack\//.exec(id ?? "");
  if (!match?.[1] || !match[2] || (account !== undefined && match[2] !== account)) return null;
  const scope = { partition: match[1], account: match[2], region, install: "" };
  return removalArn(id, stack, scope) ? scope : null;
}

const recoveryToken = (action: string, id: string) => `wardensec-a02-${action}-${sha256(id).slice(0, 24)}`;

/**
 * An administrator stack's empty or failed shell from this install (the one this request just made, or an earlier one
 * its receipts name), cleared through the one recovery the hub and the Regions share (./stack-recover.ts). Only for
 * the stacks the administrator's own session makes; those under the deploy role are not.
 */
function recoverA02Shell(
  deps: Pick<BootstrapDeps, "aws" | "region" | "sleep" | "pollMs" | "receipts" | "resume">,
  stack: BootstrapStack,
  receipt: StackOwnershipReceipt,
): Promise<StackRecovery> {
  return recoverOwnedEmptyOrFailedStack(
    {
      aws: deps.aws,
      sleep: deps.sleep,
      ...(deps.pollMs === undefined ? {} : { pollMs: deps.pollMs }),
      recordIntent: (request) => deps.receipts?.recordIntent?.(request) !== false,
    },
    { kind: "base", stack, region: deps.region, resume: deps.resume ?? A02_AGAIN },
    receipt,
  );
}

const InventoryPage = z.object({ StackResourceSummaries: z.array(StackResourceSummary) });

/** Only an unavailable listing permits individual reads. Never mix a partial listing with another observation. */
export async function listStackSummaries(aws: AwsCaller, stack: string) {
  let started = false;
  let pages: z.infer<typeof InventoryPage>[];
  try {
    pages = await callAllPages(aws, "cloudformation", "ListStackResources", { StackName: stack }, InventoryPage, {
      onPage: () => {
        started = true;
      },
    });
  } catch (error) {
    if (
      !started &&
      error instanceof AwsCallError &&
      error.service === "cloudformation" &&
      error.action === "ListStackResources" &&
      (error.code === "ActionNotAllowed" || isAccessDenied(error))
    )
      return null;
    throw error;
  }
  const rows = new Map<string, z.infer<typeof StackResourceSummary>>();
  for (const page of pages) {
    for (const row of page.StackResourceSummaries) {
      if (rows.has(row.LogicalResourceId)) throw new Error(`${row.LogicalResourceId}: duplicate stack resource`);
      rows.set(row.LogicalResourceId, row);
    }
  }
  return rows;
}

const ShellResources = z.object({
  StackResourceSummaries: z
    .array(z.object({ LogicalResourceId: z.string().optional(), ResourceStatus: z.string().optional() }))
    .optional(),
});
const ShellChangeSets = z.object({
  Summaries: z
    .array(
      z.object({
        ChangeSetId: z.string().optional(),
        StackId: z.string().optional(),
        Status: z.string().optional(),
        ExecutionStatus: z.string().optional(),
      }),
    )
    .optional(),
});

/** The administrator's bootstrap door's reads for the shared recovery (./stack-recover.ts): one stack, by name or ARN. */
export function describeShell(aws: AwsCaller, stack: string) {
  return describe(aws, stack, true);
}

/** Every page of one stack's resources. */
export async function listShellResources(aws: AwsCaller, stackId: string) {
  const pages = await callAllPages(aws, "cloudformation", "ListStackResources", { StackName: stackId }, ShellResources);
  return pages.flatMap((page) => page.StackResourceSummaries ?? []);
}

/** Every page of one stack's change sets. */
export async function listShellChangeSets(aws: AwsCaller, stackId: string) {
  const pages = await callAllPages(aws, "cloudformation", "ListChangeSets", { StackName: stackId }, ShellChangeSets);
  return pages.flatMap((page) => page.Summaries ?? []);
}

/** The install an empty applier record belongs to (../applier-shell.ts), read through this door: every page of each. */
export async function shellApplierInstall(aws: AwsCaller, stackId: string): Promise<string | null> {
  const listed = await listShellChangeSets(aws, stackId);
  const described = new Map<string, z.infer<typeof ApplierShellChangeSet>[]>();
  for (const { ChangeSetId } of listed) {
    if (ChangeSetId === undefined) return null;
    const pages = await callAllPages(
      aws,
      "cloudformation",
      "DescribeChangeSet",
      { ChangeSetName: ChangeSetId },
      ApplierShellChangeSet,
    );
    described.set(ChangeSetId, pages);
  }
  return listed.length === 0 ? null : applierShellInstall(stackId, listed, described);
}

/** The one delete of a stack the shared recovery has just proven this install's own and empty, by its ARN. */
export function deleteOwnShell(
  aws: AwsCaller,
  request: { readonly StackName: string; readonly ClientRequestToken: string },
  guard: {
    readonly recordIntent: () => boolean;
    readonly read: () => Promise<CloudFormationObservation<unknown>>;
    readonly sleep: (ms: number) => Promise<void>;
  },
) {
  return guardedCloudFormationSend({
    operation: "DeleteStack",
    target: request.StackName,
    recordIntent: guard.recordIntent,
    send: () => aws.call("cloudformation", "DeleteStack", request, z.unknown(), { singleAttempt: true }),
    read: guard.read,
    sleep: guard.sleep,
    authorizeResend: () => Promise.resolve(true),
  });
}

/** Warden's own hold on a shell it could not prove, or could not read back deleted: never AWS's refusal. */
const heldShell = (lines: readonly string[]) =>
  refused(raiseSetupRefusal("BOOTSTRAP_STACK_HELD", "APPROVED"), lines[0] ?? "", lines.slice(1));

const ReviewChangeSet = z.object({
  ChangeSetId: z.string().optional(),
  ChangeSetName: z.string().optional(),
  StackId: z.string().optional(),
  Status: z.string().optional(),
  ExecutionStatus: z.string().optional(),
});
const goneChangeSet = (e: unknown) =>
  e instanceof AwsCallError && ["ChangeSetNotFound", "ChangeSetNotFoundException"].includes(e.code);

type Stale =
  | { state: "none" }
  | { state: "unproven" }
  | { state: "cleared"; changeSetId: string }
  | { state: "stuck"; detail: string; next: string[] };

/**
 * Clears a review shell's change set that this install's own approved request made in an earlier session and never
 * executed. The proof is its original CREATE receipt in the install's journal (the exact change-set and stack ARNs AWS
 * answered that request, kept before any wait), read back the same from AWS: the stack still REVIEW_IN_PROGRESS (never
 * executed, so it holds no resource) under the service role the request named, the change set created and AVAILABLE.
 * Only that change set is deleted, by its ARN, under the administrator's own session that created it: DeleteChangeSet
 * runs no resource handler and does not use the stack's service role, so it needs no deploy window, and no install guard denies it (OnlyGateDeletesHubAndGate names DeleteStack).
 * Without that proof the change set is `unproven` and stays.
 */
async function clearReceiptedChangeSet(
  deps: Pick<BootstrapDeps, "aws" | "receipts" | "region" | "resume">,
  stack: BootstrapStack,
  name: string,
  token: string,
  roleArn: string | undefined,
): Promise<Stale> {
  const d = await describe(deps.aws, stack);
  if (d === null || d.StackStatus !== "REVIEW_IN_PROGRESS") return { state: "none" };
  const receipt = deps.receipts?.find(stack, name, token) ?? null;
  if (
    receipt === null ||
    !ARN_OF_CHANGE_SET.test(receipt.changeSetId) ||
    d.StackId !== receipt.stackId ||
    (d.RoleARN ?? undefined) !== roleArn
  )
    return { state: "unproven" };
  const read = () =>
    deps.aws.call("cloudformation", "DescribeChangeSet", { ChangeSetName: receipt.changeSetId }, ReviewChangeSet);
  let held: z.infer<typeof ReviewChangeSet>;
  try {
    held = await read();
  } catch (e) {
    if (goneChangeSet(e)) return { state: "none" };
    throw e;
  }
  if (
    held.ChangeSetId !== receipt.changeSetId ||
    held.ChangeSetName !== name ||
    held.StackId !== receipt.stackId ||
    // Created and executable, never executed: what a session that ended before its execution leaves. A failed one
    // keeps the detail it holds for the person, as before.
    held.Status !== "CREATE_COMPLETE" ||
    held.ExecutionStatus !== "AVAILABLE"
  )
    return { state: "unproven" };
  const stuck = (): Stale => ({
    state: "stuck",
    detail: `this install's own change set ${receipt.changeSetId} on ${stack}, never executed, could not be verified deleted`,
    next: [
      `Delete only that change set as the account administrator: aws cloudformation delete-change-set --change-set-name ${receipt.changeSetId} --region ${deps.region}`,
      `Then resume the approved plan with: ${deps.resume ?? A02_AGAIN}`,
    ],
  });
  try {
    await deleteReceiptedChangeSet(deps.aws, receipt.changeSetId, receipt.stackId);
  } catch (e) {
    if (!goneChangeSet(e)) return stuck();
  }
  try {
    await read();
    return stuck();
  } catch (e) {
    if (!goneChangeSet(e)) return stuck();
  }
  return { state: "cleared", changeSetId: receipt.changeSetId };
}

/**
 * The administrator's remedy for a change set on a deploy-role stack that no receipt proves this install made: the
 * exact change set to delete, then the resume line. Its ARN is read by name; unread, the original line stands.
 */
async function unprovenChangeSetLines(
  deps: Pick<BootstrapDeps, "aws" | "region" | "resume">,
  stack: BootstrapStack,
  name: string,
): Promise<string[]> {
  let arn = "";
  let stackId = "";
  try {
    const held = await deps.aws.call(
      "cloudformation",
      "DescribeChangeSet",
      { ChangeSetName: name, StackName: stack },
      ReviewChangeSet,
    );
    arn = held.ChangeSetId ?? "";
    stackId = held.StackId ?? "";
  } catch {
    // The original line below still names what to verify.
  }
  if (!ARN_OF_CHANGE_SET.test(arn)) return [reviewShellLine(stack, "", deps.region)];
  return [
    `No receipt of this install proves it made ${arn}, so A02 left it in place.`,
    `An administrator verifies that ${stackId || stack} in ${deps.region} is REVIEW_IN_PROGRESS and that this change set never executed, then deletes only it: aws cloudformation delete-change-set --change-set-name ${arn} --region ${deps.region}`,
    `Then resume the approved plan with: ${deps.resume ?? A02_AGAIN}`,
  ];
}

const ARN_OF_CHANGE_SET =
  /^arn:aws(-[a-z]+)*:cloudformation:[a-z0-9-]+:[0-9]{12}:changeSet\/[A-Za-z0-9-]{1,128}\/[A-Za-z0-9-]+$/;

/** The line that reads what CloudFormation found wrong in a change set it would not create. */
function describeEventsLine(stack: BootstrapStack, changeSetName: string, changeSetId: string, region: string): string {
  const target = ARN_OF_CHANGE_SET.test(changeSetId)
    ? `--change-set-name ${changeSetId}`
    : `--stack-name ${stack} --change-set-name ${changeSetName}`;
  return `The failed check and the resource it names: aws cloudformation describe-events ${target} --region ${region}`;
}

function reviewShellLine(stack: BootstrapStack, changeSet: string, region: string): string {
  const original = `First verify the original stack ARN in ${region} before any removal. If the installed guard (OnlyGateDeletesHubAndGate) refuses this operation, report the refusal.`;
  if (!ARN_OF_CHANGE_SET.test(changeSet)) return original;
  return [
    original,
    `If ${stack} is still in REVIEW_IN_PROGRESS and this exact change set has never executed, delete only change set ${changeSet} with the renewed administrator profile.`,
    "Verify the original shell is gone before retrying the original setup command.",
  ].join(" ");
}

/** Deleting a stack by hand; the install guard lets only the gate's own role delete the gate and the hub once it is live. */
function deleteLine(stack: BootstrapStack, region: string, deploy: boolean): string {
  const base = `verify the original stack ARN in ${region} before any removal`;
  return deploy
    ? `Delete ${stack} (it holds nothing), then run warden setup again: ${base}. If the organisation's install guard (OnlyGateDeletesHubAndGate) refuses that delete, report the refusal.`
    : `Delete ${stack} (it holds nothing), then run warden setup again: ${base}`;
}

function failureReason(reason: string): string {
  const refusal = refusalIn(reason);
  if (refusal !== null) {
    const policy = explicitDenyIn(reason);
    return `AWS refused ${refusal.action}${policy !== null ? ` (explicit deny in a ${policy})` : refusal.noAllowIn === null ? "" : ` (no allow in a ${refusal.noAllowIn})`}`;
  }
  return safeStackFailureReason(reason);
}

function describeEvent(e: StackEvent | null): string | null {
  if (e === null) return null;
  const head = `${printable(e.LogicalResourceId ?? "?")} (${printable(e.ResourceType ?? "?")}) ${printable(e.ResourceStatus ?? "")}`;
  const why = failureReason(e.ResourceStatusReason ?? "");
  return why === "" ? head : `${head}: ${why}`;
}

function createFailedNext(stack: BootstrapStack, status: string, made: readonly A02Step[], region: string): string[] {
  const lines: string[] = [];
  if (UNDER_DEPLOY.has(stack)) {
    // A stack under Wardensec-Deploy: a delete by hand runs as the role, which holds nothing outside a window, so A02
    // deletes it itself, inside one.
    lines.push(
      `${stack} ${status === "ROLLBACK_COMPLETE" ? "holds nothing now" : `is ${shownStatus(status)} and may hold what CloudFormation could not undo`}. Run warden setup again: A02 asks you, then deletes it as Wardensec-Deploy inside a deploy window, keeps what it made before ${stack} and makes it again.`,
    );
  } else if (stack === STACK_NAMES.base && made.some((s) => "stack" in s && s.stack === RELEASE_FOUNDATION_STACK)) {
    lines.push(...failedBaseLines(status));
  } else {
    lines.push(
      `${stack} is yours and ${status === "ROLLBACK_COMPLETE" ? "holds nothing now" : "may hold what CloudFormation could not undo"}. Delete it:`,
      `  Verify the original stack ARN in ${region} before any removal.`,
      `then run warden setup again: A02 keeps what it made before ${stack} and makes it again.`,
    );
  }
  if (made.some((s) => "stack" in s && s.stack === RELEASE_STACK)) {
    lines.push(
      `${RELEASE_STACK} is made and still names your session: A02 removes it (the seal) only once the install service exists.`,
    );
  }
  return lines;
}

/** A created proposal read back by its exact name on its exact stack, for settling a lost create reply. */
async function readCreatedProposal(
  aws: AwsCaller,
  request: Readonly<Record<string, unknown>>,
): Promise<{ readonly accepted: z.infer<typeof CreateChangeSetOut> } | { readonly notPresent: true } | null> {
  const name = String(request.ChangeSetName);
  const stack = String(request.StackName);
  try {
    const held = await aws.call(
      "cloudformation",
      "DescribeChangeSet",
      { StackName: stack, ChangeSetName: name },
      ReviewChangeSet,
    );
    const onStack = stack.startsWith("arn:")
      ? held.StackId === stack
      : (held.StackId?.includes(`:stack/${stack}/`) ?? false);
    return held.ChangeSetName === name && held.ChangeSetId !== undefined && onStack
      ? { accepted: { Id: held.ChangeSetId, StackId: held.StackId } }
      : null;
  } catch (error) {
    if (goneChangeSet(error)) return { notPresent: true };
    throw error;
  }
}

/** A restarted bootstrap operation reads the exact saved token before considering another send. */
async function recordedBootstrapProposal<T>(
  receipts: BootstrapReceipts | undefined,
  request: Readonly<Record<string, unknown>>,
  send: () => Promise<T>,
  read: () => Promise<{ readonly accepted: T } | { readonly notPresent: true } | null>,
  sleep?: (ms: number) => Promise<void>,
): Promise<T> {
  const receipt = { operation: "CreateChangeSet", request };
  let first = true;
  try {
    return await guardedCloudFormationSend<T>({
      operation: "CreateChangeSet",
      target: String(request.ChangeSetName),
      recordIntent: () => {
        first = receipts?.recordIntent?.(receipt) !== false;
        return first;
      },
      send,
      read,
      sleep: sleep ?? (() => Promise.resolve()),
    });
  } catch (error) {
    if (error instanceof CloudFormationOutcomeUnknown)
      throw raiseSetupRefusal("CFN_OUTCOME_UNKNOWN", "APPROVED", error);
    if (first && cloudFormationPreEffectRefusal(error)) receipts?.discardIntent?.(receipt);
    throw error;
  }
}

/**
 * One bootstrap execute, its exact request recorded first: a lost reply is settled from the change set's own
 * execution status, and a restart that finds the recorded request sends it again only when that same read proves
 * the change set is still unexecuted and this session's confirm has just approved executing it.
 */
async function guardedBootstrapExecute(
  deps: Pick<BootstrapDeps, "aws" | "receipts" | "sleep">,
  changeSetId: string,
  stackId: string | undefined,
  token: string,
  send: () => Promise<unknown>,
): Promise<void> {
  const receipt = {
    operation: "ExecuteChangeSet",
    request: {
      ChangeSetName: changeSetId,
      ClientRequestToken: token,
      ...(stackId === undefined ? {} : { StackName: stackId }),
    },
  };
  let first = true;
  try {
    await guardedCloudFormationSend({
      operation: "ExecuteChangeSet",
      target: stackId ?? changeSetId,
      recordIntent: () => {
        first = deps.receipts?.recordIntent?.(receipt) !== false;
        return first;
      },
      send,
      read: async () => {
        const held = await deps.aws.call(
          "cloudformation",
          "DescribeChangeSet",
          { ChangeSetName: changeSetId },
          ReviewChangeSet,
        );
        if (held.ChangeSetId !== changeSetId || (stackId !== undefined && held.StackId !== stackId)) return null;
        if (held.ExecutionStatus?.startsWith("EXECUTE_") === true) return { accepted: undefined };
        return held.ExecutionStatus === "AVAILABLE" ? { notPresent: true as const } : null;
      },
      sleep: deps.sleep,
      authorizeResend: () => Promise.resolve(true),
    });
  } catch (error) {
    if (error instanceof CloudFormationOutcomeUnknown)
      throw raiseSetupRefusal("CFN_OUTCOME_UNKNOWN", "APPROVED", error);
    if (first && cloudFormationPreEffectRefusal(error)) deps.receipts?.discardIntent?.(receipt);
    throw error;
  }
}

async function bootstrapRecoveryAlreadySent(
  window: WindowPort,
  receipts: BootstrapReceipts | undefined,
  ref: OperationRef,
  operation: "DeleteStack" | "ContinueUpdateRollback",
  request: Readonly<Record<string, unknown>>,
  changeSetId: string | undefined,
): Promise<boolean> {
  if (receipts?.recordIntent?.({ operation, request, changeSetId }) !== false) return false;
  await readCloudFormationOutcome({
    operation,
    target: ref.exact?.stackId ?? ref.stack,
    sleep: (ms) => window.sleep(ms),
    async read() {
      return (await window.stackOperation(ref)) === ref.token ? { accepted: undefined } : null;
    },
  });
  return true;
}

function acknowledgeBootstrapRecovery(
  receipts: BootstrapReceipts | undefined,
  operation: "DeleteStack" | "ContinueUpdateRollback",
  request: { StackName: string },
  changeSetId: string | undefined,
): void {
  try {
    receipts?.recordIntent?.({ operation, request, changeSetId, outcome: "acknowledged" });
  } catch (error) {
    throw raiseSetupRefusal(
      "CFN_OUTCOME_UNKNOWN",
      "APPROVED",
      new CloudFormationOutcomeUnknown(operation, request.StackName, error),
    );
  }
}

function unknownBootstrapRecovery(error: unknown): CloudFormationOutcomeUnknown | undefined {
  const cause = error instanceof WindowCleanupError ? error.cause : error;
  return cause instanceof CloudFormationOutcomeUnknown ? cause : undefined;
}

async function deleteOwnFailed(
  deps: BootstrapDeps,
  stack: BootstrapStack,
  e: Extract<Existing, { kind: "failed" }>,
  account: string,
): Promise<
  | { state: "deleted" }
  | { state: "not_executed" }
  | ({ state: "refused"; code: BootstrapCode; detail: string; next?: readonly string[] } & WindowDenial)
> {
  const id = e.described.StackId;
  const scope = bootstrapRemovalScope(id, stack, deps.region, account);
  const role = e.described.RoleARN;
  if (
    id === undefined ||
    scope === null ||
    role !== deployRoleArnOf({ ...scope, ...(deps.window.roleGeneration === "2" ? { deployRoleSuffix: "V2" } : {}) })
  )
    return refused(
      raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
      "the original failed CREATE identity could not be verified",
    );
  const install = e.described.Parameters?.find((p) => p.ParameterKey === "InstallId")?.ParameterValue ?? "";
  if (!INSTALL_ID.test(install))
    return refused(
      raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
      "the failed CREATE has no verified install identity",
    );
  const current = await describe(deps.aws, id, true).catch(() => null);
  if (
    current?.StackId !== id ||
    current.RoleARN !== role ||
    current.ChangeSetId !== e.described.ChangeSetId ||
    current.StackStatus !== e.status
  )
    return refused(
      raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
      `${id}: the failed CREATE changed before removal approval`,
    );
  const changeSetId = e.described.ChangeSetId ?? e.changeSetId ?? "";
  if (!(await deps.confirm({ stack, changeSetId, rows: [], remove: { status: e.status } })))
    return { state: "not_executed" };

  const token = recoveryToken("failed", id);
  const ref = { region: deps.region, stack, token, exact: { owner: install, stackId: id } };
  const request = { StackName: id, ClientRequestToken: token };
  const ran = await withEksFailureEvidence(deps.aws, id, token, (capture) =>
    inOperationWindow(
      deps.window,
      { region: deps.region, stack, token, exact: { owner: install, stackId: id } },
      async () => {
        if (await bootstrapRecoveryAlreadySent(deps.window, deps.receipts, ref, "DeleteStack", request, changeSetId))
          return;
        const exact = await describe(deps.aws, id, true);
        if (
          exact?.StackId !== id ||
          exact.RoleARN !== role ||
          exact.StackStatus !== e.status ||
          exact.ChangeSetId !== e.described.ChangeSetId
        )
          throw new AwsCallError("cloudformation", "DeleteStack", "ApprovedStackChanged", 409);
        await deps.aws.call("cloudformation", "DeleteStack", request, z.unknown(), {
          singleAttempt: true,
        });
        acknowledgeBootstrapRecovery(deps.receipts, "DeleteStack", request, changeSetId);
      },
      async (sleep) => {
        let status = "";
        for (let poll = 0; poll < STACK_POLLS; poll++) {
          const exact = await describe(deps.aws, id, true);
          if (exact?.StackId !== id || exact.RoleARN !== role) break;
          status = exact.StackStatus ?? "";
          if (!inProgress(status)) break;
          await sleep(deps.pollMs ?? 5000);
        }
        if (status === "DELETE_COMPLETE" && !(await removalCompleted(deps.aws, scope, stack, id, token)))
          status = "REMOVAL_UNATTRIBUTED";
        if (status !== "DELETE_COMPLETE") await capture();
        return { value: status, settled: status === "DELETE_COMPLETE" || status === "DELETE_FAILED" };
      },
      deps.sleep,
      "verify-cleanup",
    ),
  ).catch((error: unknown) => {
    const unknown = unknownBootstrapRecovery(error);
    if (!unknown) throw error;
    return refused(
      raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
      formatSetupRefusal("CFN_OUTCOME_UNKNOWN", "APPROVED", `${unknown.message}`),
      deps.resume ? [deps.resume] : undefined,
    );
  });
  if ("state" in ran) return ran;
  if (!ran.ok) return windowRefused(ran, deps.window);
  if (ran.value === "DELETE_COMPLETE") return { state: "deleted" };
  const first = await firstFailure(deps.aws, id, token);
  return refused(
    raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
    `${stack} is ${shownStatus(ran.value)} after A02 deleted it as Wardensec-Deploy${first === null ? "" : `; the first failure: ${first}`}`,
    ["Nothing else was changed. Run warden setup again once the cause above is gone: A02 deletes it again."],
  );
}

/**
 * Continues a seal's rollback CloudFormation could not finish, as Wardensec-Deploy inside the administrator's window,
 * to UPDATE_ROLLBACK_COMPLETE: the release store as it was before the seal, the bootstrap still named. Null when it got
 * there.
 */
export async function continueRollback(
  deps: Pick<BootstrapDeps, "aws" | "region" | "window" | "sleep" | "pollMs">,
  approved: Described,
  account: string,
  installation?: { readonly receipts: BootstrapReceipts | undefined },
): Promise<{ code: BootstrapCode; detail: string; next?: readonly string[] } | null> {
  const stack = RELEASE_STACK;
  const id = approved.StackId;
  const scope = bootstrapRemovalScope(id, stack, deps.region, account);
  const deployRole = approved.RoleARN;
  if (
    id === undefined ||
    scope === null ||
    deployRole !==
      deployRoleArnOf({ ...scope, ...(deps.window.roleGeneration === "2" ? { deployRoleSuffix: "V2" } : {}) })
  )
    return {
      code: raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
      detail: "the original release rollback identity could not be verified",
    };
  const install = approved.Parameters?.find((p) => p.ParameterKey === "InstallId")?.ParameterValue ?? "";
  if (!INSTALL_ID.test(install))
    return {
      code: raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
      detail: "the rollback has no verified install identity",
    };
  const token = recoveryToken("rollback", id);
  const ref = { region: deps.region, stack, token, exact: { owner: install, stackId: id } };
  const request = { StackName: id, RoleARN: deployRole, ClientRequestToken: token };
  const continued = async () => {
    if (
      await bootstrapRecoveryAlreadySent(
        deps.window,
        installation?.receipts,
        ref,
        "ContinueUpdateRollback",
        request,
        approved.ChangeSetId,
      )
    )
      return;
    const exact = await describe(deps.aws, id, true);
    if (
      exact?.StackId !== id ||
      exact.RoleARN !== deployRole ||
      exact.StackStatus !== "UPDATE_ROLLBACK_FAILED" ||
      exact.ChangeSetId !== approved.ChangeSetId
    )
      throw new AwsCallError("cloudformation", "ContinueUpdateRollback", "ApprovedStackChanged", 409);
    await deps.aws.call("cloudformation", "ContinueUpdateRollback", request, z.unknown(), { singleAttempt: true });
    acknowledgeBootstrapRecovery(installation?.receipts, "ContinueUpdateRollback", request, approved.ChangeSetId);
  };
  const ran = await withEksFailureEvidence(deps.aws, id, token, (capture) =>
    inOperationWindow(
      deps.window,
      ref,
      continued,
      async (sleep) => {
        let status = "";
        for (let poll = 0; poll < STACK_POLLS; poll++) {
          const exact = await describe(deps.aws, id, true);
          if (exact?.StackId !== id || exact.RoleARN !== deployRole) break;
          status = exact.StackStatus ?? "";
          if (!inProgress(status)) break;
          await sleep(deps.pollMs ?? 5000);
        }
        if (status !== "UPDATE_ROLLBACK_COMPLETE") await capture();
        return { value: status, settled: status === "UPDATE_ROLLBACK_COMPLETE" || status === "UPDATE_ROLLBACK_FAILED" };
      },
      deps.sleep,
      "verify-cleanup",
      installation === undefined ? { reconcile: false } : undefined,
    ),
  ).catch((error: unknown) => {
    const unknown = unknownBootstrapRecovery(error);
    if (!unknown) throw error;
    return refused(
      raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
      formatSetupRefusal("CFN_OUTCOME_UNKNOWN", "APPROVED", `${unknown.message}`),
    );
  });
  if ("state" in ran) return { code: ran.code, detail: ran.detail, next: ran.next };
  if (!ran.ok) return windowRefused(ran, deps.window);
  if (ran.value === "UPDATE_ROLLBACK_COMPLETE") return null;
  const first = await firstFailure(deps.aws, id, token);
  return {
    code: raiseSetupRefusal("BOOTSTRAP_STACK_FAILED", "APPROVED"),
    detail: `${stack} is ${shownStatus(ran.value)} after continuing its rollback as Wardensec-Deploy${first === null ? "" : `; the first failure: ${first}`}`,
    next: [
      "Nothing else was changed. Run warden setup again once the cause above is gone: A02 continues the rollback again.",
    ],
  };
}

/**
 * What A02's verification (R0b) reads: the gate created and settled, or since updated by its own checked plans (A06c,
 * its sweep, genesis) and still this install's, as Wardensec-Deploy, running a template and a zip the release store
 * holds; the release store settled with no bootstrap named, the base settled, and the deploy role's policies settled
 * holding the base's InstallId and NodeRoleArn. The tree's updates are the release store's removal of the bootstrap
 * and the policies' update to the base's values; the base's are the administrator's own.
 */
export async function bootstrapSettled(
  aws: AwsCaller,
  requireApplier = false,
): Promise<{ settled: boolean; missing: (BootstrapStack | typeof APPLIER_STACK)[] }> {
  const missing: (BootstrapStack | typeof APPLIER_STACK)[] = [];
  const described = new Map<BootstrapStack, Described | null>();
  const values = new Map<BootstrapStack, Record<string, string>>();
  const outputs = new Map<BootstrapStack, Record<string, string>>();
  for (const stack of BOOTSTRAP_STACKS) {
    const d = await describe(aws, stack);
    described.set(stack, d);
    values.set(
      stack,
      Object.fromEntries((d?.Parameters ?? []).map((p) => [p.ParameterKey ?? "", p.ParameterValue ?? ""])),
    );
    outputs.set(stack, Object.fromEntries((d?.Outputs ?? []).map((o) => [o.OutputKey ?? "", o.OutputValue ?? ""])));
  }
  const baseParams = values.get(STACK_NAMES.base) ?? {};
  const baseOutputs = outputs.get(STACK_NAMES.base) ?? {};
  const v2 = isPinnedS3Version(baseParams.DeployJournalVersion);
  for (const stack of BOOTSTRAP_STACKS) {
    const d = described.get(stack) ?? null;
    const status = d?.StackStatus ?? "";
    if (administratorBaseStack(stack) && d?.RoleARN !== undefined) {
      missing.push(stack);
      continue;
    }
    if (stack === RELEASE_FOUNDATION_STACK) {
      if (
        v2 &&
        (!["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(status) ||
          values.get(stack)?.ReleaseCustodyStage !== "stocked" ||
          values.get(stack)?.InstallId !== baseParams.InstallId ||
          outputs.get(stack)?.ReleaseBucketName !== baseOutputs.ReleaseBucketName)
      )
        missing.push(stack);
      continue;
    }
    if (stack === STACK_NAMES.gate) {
      const own = values.get(stack) ?? {};
      const bucket = outputs.get(RELEASE_STACK)?.ReleaseBucketName ?? "";
      const ours =
        d !== null &&
        describedHosting(d) !== null &&
        (status === "CREATE_COMPLETE" || GATE_UPDATED.has(status)) &&
        DEPLOY_ROLE.test(d.RoleARN ?? "") &&
        INSTALL_ID.test(own.InstallId ?? "") &&
        own.InstallId === values.get(STACK_NAMES.base)?.InstallId &&
        own.ReleaseBucket === bucket &&
        (await gateRunsStock(aws, d, bucket)) === null;
      if (!ours) missing.push(stack);
    }
    if (stack === SIGN_IN_STACK && !signInSettled(d, values, outputs)) missing.push(stack);
    if (stack === BASE_DEPLOY_STACK) {
      const base = deployValuesOf({
        ...values.get(STACK_NAMES.base),
        EdgeUserPoolArn: outputs.get(STACK_NAMES.base)?.EdgeUserPoolArn ?? "",
        EdgeWebAclArn: outputs.get(BOUNDARIES_STACK)?.EdgeWebAclArn ?? "",
        OwnVpcId: outputs.get(STACK_NAMES.base)?.OwnVpcId ?? "",
        ApprovedPublicZoneId: outputs.get(STACK_NAMES.base)?.ApprovedPublicZoneId ?? "",
      });
      const own = deployValuesOf(values.get(stack) ?? {});
      const approved = values.get(STACK_NAMES.base)?.ApprovedEksNetwork;
      if (approved && own.Hosting === "eks") {
        const n = storedNetwork(approved),
          region = d?.StackId?.split(":")[3],
          account = d?.StackId?.split(":")[4];
        const prefix = `arn:aws:ec2:${region}:${account}:`;
        const expected = [
          ...n.subnets.map((id) => `${prefix}subnet/${id}`),
          ...n.routes.map((id) => `${prefix}route-table/${id}`),
        ].sort();
        const held = networkSlots.flatMap((k) => (own[k] ?? "").split(",").filter(Boolean)).sort();
        if (
          n.vpcId !== own.ApprovedEksVpcId ||
          n.securityGroupId !== own.ApprovedEksSecurityGroupId ||
          JSON.stringify(held) !== JSON.stringify(expected)
        ) {
          missing.push(stack);
          continue;
        }
      }
      const same =
        BASE_DEPLOY_PARAMETERS.every((k) => own[k] === base[k]) &&
        own.InstallerClusterName === base.InstallerClusterName &&
        INSTALL_ID.test(own.InstallId);
      if ((status !== "CREATE_COMPLETE" && status !== "UPDATE_COMPLETE") || !same) missing.push(stack);
    }
    if (
      stack === BOUNDARIES_STACK &&
      (!["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(status ?? "") ||
        d?.RoleARN !== undefined ||
        values.get(stack)?.InstallId !== values.get(STACK_NAMES.base)?.InstallId ||
        !outputs.get(SIGN_IN_STACK)?.EdgeWebAclArn ||
        values.get(stack)?.EdgeWebAclArn !== outputs.get(SIGN_IN_STACK)?.EdgeWebAclArn ||
        !values.get(stack)?.LedgerKeyArn ||
        values.get(stack)?.LedgerKeyArn !== outputs.get(STACK_NAMES.base)?.LedgerKeyArn)
    )
      missing.push(stack);
    if (
      stack === STACK_NAMES.base &&
      ((status !== "CREATE_COMPLETE" && status !== "UPDATE_COMPLETE") ||
        v2 !== (baseOutputs.DeployRoleArn?.endsWith("/Wardensec-DeployV2") === true))
    )
      missing.push(stack);
    if (stack === RELEASE_STACK) {
      const base = values.get(STACK_NAMES.base) ?? {};
      const own = values.get(stack) ?? {};
      const same = STORE_FOLLOWS.every((k) => (own[k] ?? "") === (base[k] ?? ""));
      const removed = "BootstrapPrincipalArn" in own && own.BootstrapPrincipalArn === "";
      if ((status !== "CREATE_COMPLETE" && status !== "UPDATE_COMPLETE") || !removed || !same) missing.push(stack);
    }
  }
  if (requireApplier) {
    const app = await describe(aws, APPLIER_STACK);
    const pins = Object.fromEntries(
      (app?.Parameters ?? []).map(({ ParameterKey, ParameterValue }) => [ParameterKey, ParameterValue]),
    );
    if (
      app?.RoleARN !== undefined ||
      (app?.StackStatus !== "CREATE_COMPLETE" && app?.StackStatus !== "UPDATE_COMPLETE") ||
      !INSTALL_ID.test(pins.InstallId ?? "") ||
      pins.InstallId !== values.get(STACK_NAMES.base)?.InstallId ||
      !HEX64.test(pins.ApplierZipSha256 ?? "") ||
      !isPinnedS3Version(pins.ApplierZipVersion)
    )
      missing.push(APPLIER_STACK);
  }
  return { settled: missing.length === 0, missing };
}
