import { createHash } from "node:crypto";
import { z } from "zod";
import { networkCapacity, networkSlots, packApprovedNetwork, storedNetwork } from "../../install/approved-network.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { guardedCloudFormationSend } from "../../install/cfn-guarded-send.js";
import {
  CloudFormationOutcomeUnknown,
  cloudFormationPreEffectRefusal,
  startObservedStackOperation,
} from "../../install/cfn-reconciliation.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  isPinnedS3Version,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../../install/contract.js";
import {
  FUSE_TEMPLATE_DEADLINE_S,
  FuseRepairNoWrite,
  fusePolicyArn,
  inProgress,
  readFuse,
  readWindowHold,
  repairDamagedFuse,
  type WindowPort,
} from "../../install/deploy-window.js";
import { callerWindowPort } from "../../install/deploy-window-caller.js";
import { logPropertyUpdate } from "../../install/log-encryption.js";
import { serialRunId } from "../../install/serial-window-authority.js";
import { readSerialWindowEstate } from "../../install/window-journal-caller.js";
import { canonTemplate } from "../../release/canon.js";
import { releaseCommand } from "../../release/command.js";
import { fileMatches } from "../../release/files.js";
import { INLINE_TEMPLATE_MAX } from "../../release/manifest.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { approveDefendRoutes } from "../approved-network.js";
import { type ChangeRow, replacedRows, rowWords } from "../changeset.js";
import { readChangeSet, safeStackFailureReason } from "../gate-client.js";
import { carrierReader, readInstallId } from "../install-id.js";
import { APPLIER_QUOTA_UNREAD, canReserveApplier, readLambdaQuota } from "../lambda-quota.js";
import {
  installKeyArn,
  logEncryptionUpdate,
  logKeyArn,
  logKeyUpgradeRequired,
  stackOutput,
} from "../log-key-upgrade.js";
import { formatSetupRefusal, raiseSetupRefusal } from "../refusal.js";
import { putAt } from "../stock.js";
import { applierHostingParameters, resourceDifferences } from "../template-intent.js";
import { ORG_UPGRADE_REFUSAL, UPGRADE_SCOPE_UNREAD, upgradeScope } from "../watch-scope.js";
import {
  applyGateCode,
  GATE_STACK,
  type GateCodeCode,
  type GateCodeDeps,
  type GateCodePlan,
  peekGateCodeState,
  planGateCode,
} from "./gate-code.js";
import {
  bootstrapTemplateFile,
  type Described,
  describe,
  firstFailure,
  GATE_TEMPLATE,
  STACK_POLLS,
  templateRefusal,
} from "./index.js";
import { protectedPoolState } from "./pool-protection.js";
import { reconcileSerialBaseUpdate, reserveSerialBaseUpdate } from "./serial-base-update.js";
import { isMissingBaseChangeSet, readSerialBaseUpdateResult } from "./serial-base-update-evidence.js";
import { setupSerialWindow } from "./serial-window.js";

// The administrator's base update: wardensec-base and wardensec-base-deploy brought to a newer release's templates.
// A02 creates the base and never updates it, and every command after the release store's seal runs as
// Wardensec-Installer, whose trust and grants the base itself holds. So a defect in the base (the installer's trust, a
// grant it lacks) is repaired by no setup verb, upgrade or refresh: only by this, under the AWS administrator's own
// session, as A02's base step runs (the two stacks have no service role). It changes nothing else: every parameter
// keeps its live value, and AWS's change list is held to IAM resources added or modified in place. Before genesis it
// also moves the gate's code to the release (gate-code.ts), on the same card.

export type BaseUpdateCode =
  | "BASE_UPDATE_TEMPLATE_REFUSED"
  | "BASE_UPDATE_NO_STACK"
  | "BASE_UPDATE_ORG_SCOPE"
  | "BASE_UPDATE_SCOPE_UNREAD"
  | "BASE_UPDATE_NOT_SETTLED"
  | "BASE_UPDATE_NOT_ADMIN_STACK"
  // The base's InstallId was not read, or another Warden stack here carries a different one.
  | "BASE_UPDATE_INSTALL_ID"
  | "BASE_UPDATE_PARAMETERS_CHANGED"
  | "BASE_UPDATE_CHANGE_SET_FAILED"
  | "BASE_UPDATE_CHANGE_REFUSED"
  | "BASE_UPDATE_PLAN_CHANGED"
  | "BASE_UPDATE_DEPLOY_BUSY"
  | "BASE_UPDATE_FAILED"
  | GateCodeCode;

/** In this order: the deploy role's policies name what the base holds. */
export const BASE_UPDATE_STACKS = [STACK_NAMES.base, SIGN_IN_STACK, BOUNDARIES_STACK, BASE_DEPLOY_STACK] as const;
export type BaseUpdateStack = (typeof BASE_UPDATE_STACKS)[number] | typeof GATE_STACK | typeof APPLIER_STACK;

const SETTLED = new Set(["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"]);
const IAM_TYPES = new Set(["AWS::IAM::Role", "AWS::IAM::ManagedPolicy", "AWS::IAM::Policy", "AWS::IAM::OIDCProvider"]);
const TemplateOut = z.object({ TemplateBody: z.string().optional() });
const CreateOut = z.object({ Id: z.string().optional(), StackId: z.string().optional() });
const HeldChangeSet = z.object({
  ChangeSetId: z.string().optional(),
  ChangeSetName: z.string().optional(),
  StackId: z.string().optional(),
  ExecutionStatus: z.string().optional(),
});
const goneChangeSet = isMissingBaseChangeSet;

/** A base-update change set read back by its exact name on its exact stack, for settling a lost reply. */
async function readBaseUpdateChangeSet(
  aws: AwsCaller,
  stack: string,
  stackId: string,
  name: string,
): Promise<{ readonly accepted: z.infer<typeof CreateOut> } | { readonly notPresent: true } | null> {
  try {
    const held = await aws.call(
      "cloudformation",
      "DescribeChangeSet",
      { StackName: stack, ChangeSetName: name },
      HeldChangeSet,
    );
    return held.ChangeSetName === name && held.StackId === stackId && held.ChangeSetId !== undefined
      ? { accepted: { Id: held.ChangeSetId, StackId: held.StackId } }
      : null;
  } catch (e) {
    if (goneChangeSet(e)) return { notPresent: true };
    throw e;
  }
}
const Artifact = z.object({ VersionId: z.string().optional(), ChecksumSHA256: z.string().optional() });
const sha256 = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");

export type BaseUpdateStep =
  | { stack: BaseUpdateStack; state: "current" }
  // the gate only: not created yet, waiting for base stacks to create the fuse, or past genesis.
  | { stack: typeof GATE_STACK; state: "absent" }
  | { stack: typeof GATE_STACK; state: "after_base" }
  | { stack: typeof GATE_STACK; state: "after_genesis" }
  | { stack: BaseUpdateStack; state: "planned"; changeSetId: string; rows: readonly ChangeRow[]; review?: string }
  | { stack: BaseUpdateStack; state: "updated"; rows: readonly ChangeRow[] };

export type BaseUpdateResult =
  // `planSha256`: the plan's hash, which a run without a terminal names to apply exactly this plan.
  | { state: "planned"; steps: BaseUpdateStep[]; planSha256: string; logKeyStage?: true; accountWideConsent?: true }
  | { state: "done"; steps: BaseUpdateStep[]; logKeyStage?: true }
  | { state: "not_executed"; steps: BaseUpdateStep[]; stack: BaseUpdateStack }
  | { state: "refused"; steps: BaseUpdateStep[]; code: BaseUpdateCode; detail: string };

export interface BaseUpdateDeps {
  /** The administrator's own session (the bootstrap tree's door). */
  aws: AwsCaller;
  readonly networkReader?: AwsCaller;
  /** The deploy window over that session and the stacks' Region: the gate runs as Wardensec-Deploy. */
  window: WindowPort;
  region: string;
  estate?: { account: string; partition: string; hosting?: "ecs" | "eks" };
  sleep(ms: number): Promise<void>;
  pollMs?: number;
  /** The second the run started, which names its change sets: an executed change set's name stays taken. */
  now(): number;
  /** Shown AWS's change list for one stack; true executes it. */
  showTarget?(target: string): void;
  /** Records an exact request before it is sent; false when an earlier run already recorded it. */
  recordIntent?(request: Readonly<Record<string, unknown>>): boolean | void;
  confirm(change: {
    planSha256: string;
    stack: BaseUpdateStack;
    changeSetId: string;
    rows: readonly ChangeRow[];
  }): Promise<boolean>;
  readonly sessionExpires?: number;
  readonly verifySession?: () => Promise<boolean>;
  trust?: GateCodeDeps["trust"];
  /** The live gate's status, which says whether genesis is written (GateCodeDeps.gateStatus); absent, position 0 is read. */
  gateStatus?: GateCodeDeps["gateStatus"];
}

export interface BaseUpdateInput {
  addDefend?: boolean;
  migrateApplier?: boolean;
  release: VerifiedRelease;
  read(name: string): Uint8Array | null;
  /** True: apply. False: make and show the change sets, execute nothing. */
  apply: boolean;
  /** With `apply`, the plan hash a run without a terminal was given: applied only when this run plans the same. */
  planSha256?: string;
}

export function baseUpdatePlanSha(release: VerifiedRelease, steps: readonly BaseUpdateStep[]): string {
  const lines = [`release ${release.release_sha256}`];
  for (const s of steps) {
    lines.push(`stack ${s.stack} ${s.state === "planned" || s.state === "updated" ? "update" : s.state}`);
    if (s.state !== "planned" && s.state !== "updated") continue;
    if (s.state === "planned") lines.push(s.review ?? "");
    for (const r of s.rows) lines.push(JSON.stringify(r));
  }
  return sha256(`${lines.join("\n")}\n`);
}

export function baseUpdateName(releaseSha256: string, stack: BaseUpdateStack, second: number): string {
  return `wd-base-update-${sha256(`${releaseSha256}\n${stack}`).slice(0, 16)}-${second}`;
}

const SAVED_QUERY_IDS = new Set(["RunsByStateQuery", "CoverageByRunQuery", "SelfCriticalNewQuery", "NoticesQuery"]);
function queryUpdate(stack: string | undefined, row: ChangeRow): boolean {
  return (
    stack === BOUNDARIES_STACK &&
    row.resourceType === "AWS::Logs::QueryDefinition" &&
    SAVED_QUERY_IDS.has(row.logicalId) &&
    row.action === "Modify" &&
    row.replacement === "False"
  );
}

function secretsPolicyUpdate(stack: string | undefined, row: ChangeRow): boolean {
  return (
    stack === STACK_NAMES.base &&
    row.logicalId === "SecretsKey" &&
    row.resourceType === "AWS::KMS::Key" &&
    row.action === "Modify" &&
    row.replacement === "False" &&
    !!row.targets?.length &&
    (row.scope === undefined || row.scope.every((field) => field === "Properties")) &&
    (row.details === undefined || row.details.length === row.targets.length) &&
    row.targets.every(
      ({ Attribute, Name, Path, RequiresRecreation }) =>
        (Attribute === undefined || Attribute === "Properties") &&
        (RequiresRecreation === undefined || RequiresRecreation === "Never") &&
        Name === "KeyPolicy" &&
        (Path === undefined || Path === "/Properties/KeyPolicy" || Path.startsWith("/Properties/KeyPolicy/")),
    )
  );
}

function staticPolicyUpdate(stack: string | undefined, row: ChangeRow): boolean {
  if (stack !== BOUNDARIES_STACK || row.action !== "Modify" || row.replacement !== "False") return false;
  return (
    (["TrailBusPermission", "TrailBusDenyOtherWriters"].includes(row.logicalId) &&
      row.resourceType === "AWS::Events::EventBusPolicy") ||
    (row.logicalId === "DeliveryPolicy" && row.resourceType === "AWS::Logs::ResourcePolicy") ||
    (row.logicalId === "TrailBus" &&
      row.resourceType === "AWS::Events::EventBus" &&
      !!row.targets?.length &&
      row.targets.every(({ Attribute, Name, Path }) =>
        logPropertyUpdate({ attribute: Attribute, name: Name, path: Path }, true),
      ))
  );
}

function signInUpdate(stack: string | undefined, row: ChangeRow): boolean {
  if (row.action !== "Modify" || row.replacement !== "False") return false;
  if (stack === STACK_NAMES.base && row.logicalId === "UserPool" && row.resourceType === "AWS::Cognito::UserPool") {
    return (
      !!row.targets?.length &&
      row.targets.every(
        ({ Attribute, Name, Path, RequiresRecreation }) =>
          Attribute === "Properties" &&
          Name === "AdminCreateUserConfig" &&
          RequiresRecreation === "Never" &&
          Path === "/Properties/AdminCreateUserConfig/InviteMessageTemplate/EmailMessage",
      )
    );
  }
  const approved =
    stack === STACK_NAMES.base
      ? {
          UserPoolDomain: "AWS::Cognito::UserPoolDomain",
        }
      : stack === SIGN_IN_STACK
        ? { WebAcl: "AWS::WAFv2::WebACL", ManagedLoginBranding: "AWS::Cognito::ManagedLoginBranding" }
        : stack === BOUNDARIES_STACK
          ? { WafLogging: "AWS::WAFv2::LoggingConfiguration" }
          : {};
  return (
    Object.hasOwn(approved, row.logicalId) && (approved as Record<string, string>)[row.logicalId] === row.resourceType
  );
}

export function baseRowRefusal(
  rows: readonly ChangeRow[],
  stack?: string,
  addDefend = false,
  singleAccount = false,
): string | null {
  const replaced = new Set(replacedRows(rows));
  const boundary = rows.find(
    (r) =>
      r.action === "Modify" &&
      r.resourceType === "AWS::IAM::Role" &&
      r.targets?.some((t) => t.Name === "PermissionsBoundary" || t.Path?.startsWith("/Properties/PermissionsBoundary")),
  );
  if (boundary !== undefined) return `AWS would change the permissions boundary assigned to ${boundary.logicalId}`;
  const bad = rows.filter(
    (r) =>
      !(
        singleAccount &&
        stack === STACK_NAMES.base &&
        r.action === "Remove" &&
        ((r.logicalId === "MemberStackSetAdministrator" && r.resourceType === "AWS::IAM::Role") ||
          (r.logicalId === "MemberAdminBoundary" && r.resourceType === "AWS::IAM::ManagedPolicy"))
      ) &&
      ((!IAM_TYPES.has(r.resourceType) &&
        !queryUpdate(stack, r) &&
        !secretsPolicyUpdate(stack, r) &&
        !staticPolicyUpdate(stack, r) &&
        !(stack === BOUNDARIES_STACK && logEncryptionUpdate(r, "WafLogGroup", true)) &&
        !signInUpdate(stack, r) &&
        !(
          stack === SIGN_IN_STACK &&
          r.logicalId === "LogsKey" &&
          r.resourceType === "AWS::KMS::Key" &&
          r.action === "Add"
        ) &&
        !(stack === BOUNDARIES_STACK && logEncryptionUpdate(r, "DnsQueryLogGroup")) &&
        !(
          addDefend &&
          stack === BOUNDARIES_STACK &&
          r.action === "Add" &&
          ((r.logicalId === "ConfirmKey" && r.resourceType === "AWS::KMS::Key") ||
            (r.logicalId === "ConfirmKeyAlias" && r.resourceType === "AWS::KMS::Alias"))
        )) ||
        (r.action !== "Add" && r.action !== "Modify") ||
        replaced.has(r) ||
        (r.action === "Modify" &&
          (r.replacement === "" || (r.resourceType === "AWS::IAM::Role" && r.replacement !== "False")))),
  );
  if (bad.length === 0) return null;
  return `AWS would ${bad.map((r) => rowWords(r, replaced.has(r))).join(", ")}; this change is outside the permitted in-place administrator updates`;
}

function applierRowRefusal(rows: readonly ChangeRow[], codeChanged: boolean): string | null {
  const code = rows.find((row) => row.logicalId === "ApplierFunction");
  if (
    (codeChanged && code === undefined) ||
    (code !== undefined &&
      (code.resourceType !== "AWS::Lambda::Function" || code.action !== "Modify" || code.replacement !== "False"))
  )
    return "AWS did not report an in-place applier function update";
  const fuseFn = rows.find((row) => row.logicalId === "FuseClockFunction");
  if (
    fuseFn !== undefined &&
    (fuseFn.resourceType !== "AWS::Lambda::Function" ||
      (fuseFn.action !== "Add" && (fuseFn.action !== "Modify" || fuseFn.replacement !== "False")))
  )
    return "AWS did not report an in-place fuse-clock function update";
  const journal = rows.find((row) => row.logicalId === "ApplierJournal");
  if (
    journal &&
    (journal.resourceType !== "AWS::S3::Bucket" ||
      journal.action !== "Modify" ||
      journal.replacement !== "False" ||
      journal.scope?.length !== 1 ||
      journal.scope[0] !== "Properties" ||
      !journal.targets?.length ||
      journal.targets.length !== journal.details?.length ||
      !journal.targets.every(
        ({ Attribute, Name, Path, RequiresRecreation }) =>
          Attribute === "Properties" &&
          Name === "BucketEncryption" &&
          RequiresRecreation === "Never" &&
          (Path === undefined ||
            Path === "/Properties/BucketEncryption" ||
            Path.startsWith("/Properties/BucketEncryption/")),
      ))
  )
    return "Only an in-place encryption update is permitted on the applier journal";
  const custody = rows.filter((row) => ["ApplierJournalCustody", "DeploymentArtifactCustody"].includes(row.logicalId));
  if (
    custody.some(
      (row) =>
        row.resourceType !== "AWS::S3::BucketPolicy" ||
        row.action !== "Modify" ||
        row.replacement !== "False" ||
        row.targets?.some(({ Name, Path }) => Name === "Bucket" || Path?.startsWith("/Properties/Bucket")),
    )
  )
    return "AWS would move an applier custody policy outside its current bucket";
  const groups = rows.filter((row) => ["ApplierLogGroup", "FuseClockLogGroup"].includes(row.logicalId));
  if (groups.some((row) => row.resourceType !== "AWS::Logs::LogGroup" || row.action !== "Add"))
    return "AWS would change an existing applier log group";
  const policy = rows.filter(
    (row) => row !== code && row !== fuseFn && row !== journal && !custody.includes(row) && !groups.includes(row),
  );
  if (
    policy.some(
      ({ logicalId, action, resourceType }) =>
        !(
          ([
            "ApplierRole",
            "ApplierBoundary",
            "ApplierArtifactPins",
            "BootstrapDeployment",
            "BootstrapDeploymentBoundary",
          ].includes(logicalId) &&
            action === "Modify") ||
          (["ApplierGrants", "ApplierReadGrants", "ApplierReadBoundary", "FuseClockBoundary"].includes(logicalId) &&
            (action === "Add" || action === "Modify") &&
            resourceType === "AWS::IAM::ManagedPolicy") ||
          (["ApplierReadRole", "FuseClockRole"].includes(logicalId) &&
            (action === "Add" || action === "Modify") &&
            resourceType === "AWS::IAM::Role")
        ),
    )
  )
    return "AWS would change resources outside the applier function and its policies";
  return baseRowRefusal(policy);
}

export function baseChangeLines(rows: readonly ChangeRow[], stack?: string): string[] {
  const signInNote = rows.some((row) => signInUpdate(stack, row))
    ? ["This release changes sign-in configuration through the administrator base update."]
    : [];
  const queryNote = rows.some((row) => queryUpdate(stack, row))
    ? ["This release changes saved queries through the administrator update."]
    : [];
  return signInNote.concat(
    queryNote,
    rows.flatMap((row) => [
      `  ${rowWords(row, row.replacement === "True" || row.replacement === "Conditional")}`,
      ...Array.from(
        new Set(
          row.targets?.map((t) => {
            const name = safeStackFailureReason(t.Path ?? t.Name ?? t.Attribute ?? "Property");
            const value = (v: string | undefined) =>
              v === undefined ? "unavailable" : safeStackFailureReason(v, 1024);
            return t.BeforeValue === undefined && t.AfterValue === undefined
              ? `    ${name}`
              : `    ${name} ${value(t.BeforeValue)} → ${value(t.AfterValue)}`;
          }),
        ),
      ),
    ]),
  );
}

/** An old applier template without Hosting renders the EKS grant. */
export function applierHostingDiffers(stack: Described, hosting: "ecs" | "eks"): boolean {
  const values = (stack.Parameters ?? []).filter(({ ParameterKey }) => ParameterKey === "Hosting");
  return values.length > 1 || (values.length === 0 ? "eks" : values[0]?.ParameterValue) !== hosting;
}

export async function runBaseUpdate(deps: BaseUpdateDeps, input: BaseUpdateInput): Promise<BaseUpdateResult> {
  const steps: BaseUpdateStep[] = [];
  const stop = (code: BaseUpdateCode, detail: string): BaseUpdateResult => ({ state: "refused", steps, code, detail });
  const { release } = input;
  const second = Math.floor(deps.now() / 1000);

  // Everything readable first, for both stacks, so a refusal comes before any change set.
  let installedHosting = deps.estate?.hosting;
  const bases: { stack: BaseUpdateStack; template: Uint8Array; description: Described; stackId: string }[] = [];
  for (const stack of input.migrateApplier ? [STACK_NAMES.base] : BASE_UPDATE_STACKS) {
    let d: Described | null;
    try {
      d = await describe(deps.aws, stack, true);
    } catch (e) {
      if (stack !== STACK_NAMES.base) throw e;
      return stop(raiseSetupRefusal("BASE_UPDATE_SCOPE_UNREAD", "APPROVED"), UPGRADE_SCOPE_UNREAD);
    }
    if (d === null && (stack === SIGN_IN_STACK || stack === BOUNDARIES_STACK)) {
      const next = input.read(bootstrapTemplateFile(BOUNDARIES_STACK, undefined));
      const needsLogStack = next !== null && declaredParameters(Buffer.from(next).toString("utf8")).has("LogsKeyArn");
      return stop(
        raiseSetupRefusal("BASE_UPDATE_PARAMETERS_CHANGED", "APPROVED"),
        needsLogStack
          ? `This installation is missing ${stack}, which this release needs for log encryption. No stack was changed.`
          : `This installation uses an older parameter layout, so run \`warden uninstall\`, then run \`${releaseCommand("setup", "go", [], release.text.release)}\` with the new release.`,
      );
    }
    if (d === null) {
      return stop(
        raiseSetupRefusal("BASE_UPDATE_NO_STACK", "PREFLIGHT"),
        deps.estate?.hosting === "ecs"
          ? `No ECS base stack was found in ${deps.region}. Nothing was changed. Rerun ${releaseCommand("base-update", undefined, [], release.text.release)} from the original installation data directory.`
          : `${stack} does not exist: there is no base to update; setup creates it (A02)`,
      );
    }
    // Use the same base read for hosting and scope. An administrator can be on a
    // second workstation without the original answers. Older bases predate Hosting.
    if (stack === STACK_NAMES.base && deps.estate && installedHosting === undefined) {
      const modes = d.Parameters?.filter((p) => p.ParameterKey === "Hosting") ?? [];
      const live = modes.length === 0 ? "eks" : modes[0]?.ParameterValue;
      if (modes.length > 1 || (live !== "ecs" && live !== "eks"))
        return stop(
          raiseSetupRefusal("BASE_UPDATE_SCOPE_UNREAD", "APPROVED"),
          "The base stack's hosting could not be verified. Nothing was changed.",
        );
      installedHosting = live;
    }
    const hosting = d.Parameters?.find((p) => p.ParameterKey === "Hosting")?.ParameterValue ?? installedHosting;
    const bytes = input.read(bootstrapTemplateFile(stack, hosting)) ?? new Uint8Array();
    const bad = templateRefusal(stack, release, bytes, hosting);
    if (bad?.state === "refused")
      return stop(raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"), bad.detail);
    const status = d.StackStatus ?? "";
    if (!SETTLED.has(status)) {
      return stop(
        raiseSetupRefusal("BASE_UPDATE_NOT_SETTLED", "APPROVED"),
        `${stack} is ${/^[A-Z_]{1,40}$/.test(status) ? status : "in an unknown status"}; run this again once it has settled`,
      );
    }
    if (d.RoleARN !== undefined) {
      return stop(
        raiseSetupRefusal("BASE_UPDATE_NOT_ADMIN_STACK", "APPROVED"),
        `${stack} runs under a service role, and the base is the administrator's own stack; nothing was changed`,
      );
    }
    const expected = deps.estate;
    const [, partition, region, account, name] =
      /^arn:([^:]+):cloudformation:([^:]+):([0-9]{12}):stack\/([^/]+)\/[0-9a-f-]+$/.exec(d.StackId ?? "") ?? [];
    if (
      d.StackId === undefined ||
      region !== deps.region ||
      name !== stack ||
      (expected !== undefined && (partition !== expected.partition || account !== expected.account))
    ) {
      return stop(
        raiseSetupRefusal("BASE_UPDATE_INSTALL_ID", "PREFLIGHT"),
        `${stack} is outside the selected AWS account or Region. Nothing was changed.`,
      );
    }
    if (stack === STACK_NAMES.base) {
      const organizationScoped = upgradeScope(d.Parameters);
      if (organizationScoped === true)
        return stop(raiseSetupRefusal("BASE_UPDATE_ORG_SCOPE", "PREFLIGHT"), ORG_UPGRADE_REFUSAL);
      if (organizationScoped === undefined)
        return stop(raiseSetupRefusal("BASE_UPDATE_SCOPE_UNREAD", "APPROVED"), UPGRADE_SCOPE_UNREAD);
    }
    bases.push({ stack, template: bytes, description: d, stackId: d.StackId });
  }
  // The update carries the base's id forward and runs only on an install
  // whose stacks all carry that one id.
  const held = await readInstallId(carrierReader(deps.aws));
  if (!held.ok)
    return stop(raiseSetupRefusal("BASE_UPDATE_INSTALL_ID", "PREFLIGHT"), `${held.why}; nothing was changed`);

  if (installedHosting === "ecs") {
    const gate = await describe(deps.aws, GATE_STACK);
    if (gate !== null && !gate.Parameters?.some((p) => p.ParameterKey === "Hosting" && p.ParameterValue === "ecs")) {
      return stop(
        raiseSetupRefusal("BASE_UPDATE_INSTALL_ID", "PREFLIGHT"),
        `The selected Region does not hold the expected ECS install. Nothing was changed. Run ${releaseCommand("base-update", undefined, [], release.text.release)} from the installation data directory for that install.`,
      );
    }
  }
  const account = deps.estate?.account ?? bases[0]?.stackId.split(":")[4] ?? "";
  const target = `Install ${held.installId} in AWS account ${account}, Region ${deps.region}.`;
  deps.showTarget?.(target);
  const baseStack = bases.find(({ stack }) => stack === STACK_NAMES.base);
  const signIn = bases.find(({ stack }) => stack === SIGN_IN_STACK);
  const boundaries = bases.find(({ stack }) => stack === BOUNDARIES_STACK);
  const baseParameters = baseStack?.description.Parameters ?? [];
  const liveBaseParams = Object.fromEntries(
    baseParameters.map(({ ParameterKey, ParameterValue }) => [ParameterKey ?? "", ParameterValue]),
  );
  if (
    [signIn, boundaries].some(
      (base) =>
        !base?.description.Parameters?.some(
          ({ ParameterKey, ParameterValue }) => ParameterKey === "InstallId" && ParameterValue === held.installId,
        ) &&
        !!base &&
        declaredParameters(Buffer.from(base.template).toString("utf8")).has("InstallId"),
    )
  )
    return stop(
      raiseSetupRefusal("BASE_UPDATE_INSTALL_ID", "PREFLIGHT"),
      "The sign-in and boundaries stacks must belong to the same installation.",
    );
  const logsKey = logKeyArn(signIn?.description ?? null);
  const needsLogsKey =
    boundaries !== undefined && declaredParameters(Buffer.from(boundaries.template).toString("utf8")).has("LogsKeyArn");
  const logKeyStage = needsLogsKey && logsKey === undefined;
  const stage = logKeyStage ? { logKeyStage: true as const } : {};
  if ([signIn, boundaries].some((base) => base !== undefined && base.stackId.split(":")[4] !== account))
    return stop(
      raiseSetupRefusal("BASE_UPDATE_INSTALL_ID", "PREFLIGHT"),
      "The sign-in and boundaries stacks must belong to the selected AWS account.",
    );
  const serialScope = {
    account,
    partition: deps.estate?.partition ?? bases[0]?.stackId.split(":")[1] ?? "",
    region: deps.region,
    install: held.installId,
  };
  const serialRefusal = (error: unknown) =>
    error instanceof Error ? error.message : "The deploy role's journal is unreadable.";
  const serialConfigured =
    deps.window.roleGeneration === "2" ||
    baseParameters.some(
      ({ ParameterKey, ParameterValue }) => ParameterKey === "DeployJournalVersion" && !!ParameterValue,
    );
  const sessionExpiry = () => {
    const expires = deps.sessionExpires;
    return expires !== undefined && Number.isSafeInteger(expires) && expires > deps.now() ? expires : null;
  };
  const expired = "The administrator session expiry could not be verified.";
  if (serialConfigured && !input.migrateApplier && sessionExpiry() === null)
    return stop(raiseSetupRefusal("BASE_UPDATE_DEPLOY_BUSY", "APPROVED"), expired);
  let serial: Awaited<ReturnType<typeof readSerialWindowEstate>> = null;
  let window = deps.window;
  const fuseHosting =
    baseParameters.some(({ ParameterKey, ParameterValue }) => ParameterKey === "Hosting" && ParameterValue === "ecs") ||
    deps.estate?.hosting === "ecs"
      ? "ecs"
      : "eks";
  const hostingFuseArn = fusePolicyArn(deps.window.policyArns, fuseHosting);
  const repairSerialFuse = async (arn: string, check: () => Promise<void>) => {
    if (arn !== hostingFuseArn) return false;
    // The reservation checks the complete hosting inventory, allowing only the retained fuse.
    // The fuse writer still uses its own lock and verifies the acknowledged policy version.
    const repaired = await repairDamagedFuse({ fuse: window.fuse }, arn, async () => {
      await check();
      return null;
    });
    const read = await readFuse(window, arn);
    return "deadlineS" in read && read.deadlineS === FUSE_TEMPLATE_DEADLINE_S && read.versionId === repaired.versionId;
  };
  const repairSerial = async () => {
    if (!serial) throw new Error("The serial deploy journal is unread.");
    const reservation = await reserveSerialBaseUpdate(window, serial.journal, serial.verify, {
      repairArn: hostingFuseArn,
    });
    try {
      if (!(await repairSerialFuse(hostingFuseArn, reservation.check)))
        throw new Error("The repaired serial deploy fuse did not read back.");
    } catch (error) {
      if (error instanceof FuseRepairNoWrite) await reservation.release();
      throw error;
    }
    await reservation.release();
  };
  if (serialConfigured) {
    try {
      serial = await readSerialWindowEstate(deps.aws, serialScope);
      if (!serial) throw new Error("The base stack did not verify the serial deploy role.");
      if (window.roleGeneration !== "2") {
        window = {
          ...callerWindowPort({
            aws: deps.aws,
            account,
            partition: serialScope.partition,
            roleGeneration: "2",
            now: deps.now,
            sleep: deps.sleep,
          }),
          fuse: window.fuse,
        };
      }
      if (input.apply)
        await reconcileSerialBaseUpdate(window, serial.journal, serial.verify, (request, current, fence) =>
          "repairArn" in request
            ? repairSerialFuse(request.repairArn, current).catch((error: unknown) => {
                if (error instanceof FuseRepairNoWrite) return true;
                throw error;
              })
            : readSerialBaseUpdateResult(deps.aws, request, serialScope, fence),
        );
    } catch (error) {
      return stop(raiseSetupRefusal("BASE_UPDATE_DEPLOY_BUSY", "APPROVED"), serialRefusal(error));
    }
  }
  let applierPins: Readonly<Record<string, string>> | undefined;
  let applierCodeChanged = false;
  const zip = release.text.files.find(({ name }) => name === `${APPLIER_STACK}.zip`);
  if (
    input.migrateApplier &&
    (zip === undefined ||
      baseParameters.find(({ ParameterKey }) => ParameterKey === "Hosting")?.ParameterValue !== "ecs")
  )
    return stop(
      raiseSetupRefusal("BASE_UPDATE_PARAMETERS_CHANGED", "APPROVED"),
      "The ECS base hosting and the signed applier archive must be established before migration.",
    );
  if (zip !== undefined && !logKeyStage) {
    const app = await describe(deps.aws, APPLIER_STACK);
    const stackId = app?.StackId;
    const values = Object.fromEntries(
      (app?.Parameters ?? []).map(({ ParameterKey, ParameterValue }) => [ParameterKey, ParameterValue]),
    );
    if (
      !app ||
      !stackId?.startsWith(`arn:aws:cloudformation:${deps.region}:${account}:stack/${APPLIER_STACK}/`) ||
      app.RoleARN !== undefined ||
      !SETTLED.has(app.StackStatus ?? "") ||
      values.InstallId !== held.installId
    ) {
      return stop(
        raiseSetupRefusal("BASE_UPDATE_NOT_ADMIN_STACK", "APPROVED"),
        "The deployment applier is outside this administrator setup.",
      );
    }
    const name = `${APPLIER_STACK}.yaml`;
    const line = release.text.files.find((entry) => entry.name === name);
    const template = input.read(name);
    if (
      !line ||
      !template ||
      !fileMatches(name, template, line) ||
      template.length > INLINE_TEMPLATE_MAX ||
      !release.manifest.files[name]?.delivery.includes("inline")
    )
      return stop(
        raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
        "The applier template differs from the verified release.",
      );

    const live = await deps.aws
      .call("cloudformation", "GetTemplate", { StackName: stackId, TemplateStage: "Original" }, TemplateOut)
      .catch(() => null);
    let templateChanged: boolean;
    try {
      if (live?.TemplateBody === undefined) throw new Error("missing current applier template");
      templateChanged = !canonTemplate(Buffer.from(live.TemplateBody)).equals(canonTemplate(template));
    } catch {
      return stop(
        raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
        "The deployed applier template could not be verified.",
      );
    }
    if (input.migrateApplier && !applierHostingDiffers(app, "ecs")) return { state: "done", steps };
    applierCodeChanged = values.ApplierZipSha256 !== zip.sha256;
    if (applierCodeChanged || templateChanged || input.migrateApplier) {
      let version = values.ApplierZipVersion;
      if (applierCodeChanged) {
        const bucket = `wardensec-templates-${account}-${deps.region}-${held.installId}`;
        const key = `code/${zip.sha256}`;
        const head = () =>
          deps.aws.call(
            "s3",
            "HeadObject",
            { Bucket: bucket, Key: key, ChecksumMode: "ENABLED", ExpectedBucketOwner: account },
            Artifact,
          );
        let missing = false;
        let object = await head().catch((error: unknown) => {
          missing =
            error instanceof AwsCallError &&
            error.httpStatus === 404 &&
            (error.code === "NoSuchKey" || error.code === "NotFound");
          return null;
        });
        // The change set and the plan's hash both name the archive's version, so --plan stores it too. The write is
        // add-only at the archive's own hash, and nothing runs it before an approved change.
        if (missing) {
          const archive = input.read(zip.name);
          if (!archive || !fileMatches(zip.name, archive, zip))
            return stop(
              raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
              "The deployment applier archive differs from the verified release.",
            );
          try {
            await putAt({ aws: deps.aws, account, bucket }, key, archive, "verified applier archive");
          } catch (e) {
            if (!(e instanceof Error && "code" in e && typeof e.code === "string")) throw e;
            const custodian = values.DeploymentCustodianArn;
            return stop(
              raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
              `The verified applier archive could not be stored (${e.code}). Only the deployment custodian${custodian ? ` ${custodian}` : " recorded at setup"} can write to its bucket. No stack has changed. Run ${releaseCommand("base-update", undefined, [], release.text.release)} again, signed in as that administrator.`,
            );
          }
          deps.showTarget?.(`Stored the verified applier archive ${zip.sha256}. No stack has changed.`);
          object = await head().catch(() => null);
        }
        if (!object || object.ChecksumSHA256 !== Buffer.from(zip.sha256, "hex").toString("base64")) {
          return stop(
            raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
            "The protected applier archive does not match the verified release.",
          );
        }
        version = object.VersionId;
      }
      if (!isPinnedS3Version(version))
        return stop(
          raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
          "The applier archive has no immutable version.",
        );
      const hosting = baseParameters.find(({ ParameterKey }) => ParameterKey === "Hosting")?.ParameterValue ?? "eks";
      const applierHosting = applierHostingParameters(template, hosting);
      if (input.migrateApplier && applierHosting.Hosting !== "ecs")
        return stop(
          raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
          "The signed applier template does not take the ECS hosting pin.",
        );
      if (applierHosting.Hosting !== undefined && hosting !== "eks" && hosting !== "ecs")
        return stop(
          raiseSetupRefusal("BASE_UPDATE_PARAMETERS_CHANGED", "APPROVED"),
          "The base stack has an unknown hosting value.",
        );
      const addingFuseClock =
        !live.TemplateBody.includes("FuseClockFunction:") &&
        Buffer.from(template).toString("utf8").includes("FuseClockFunction:");
      let applierReserveOverride: { readonly ApplierReserveConcurrency: "no" } | undefined;
      if (values.ApplierReserveConcurrency === "yes" && addingFuseClock) {
        const quota = await readLambdaQuota(deps.aws);
        if (quota === null) return stop(raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"), APPLIER_QUOTA_UNREAD);
        const existingSlots = isPinnedS3Version(values.ApplierZipVersion) ? 1 : 0;
        if (!canReserveApplier(quota, existingSlots)) applierReserveOverride = { ApplierReserveConcurrency: "no" };
      }
      applierPins = {
        ApplierZipSha256: zip.sha256,
        ApplierZipVersion: version,
        ...applierHosting,
        ...(applierReserveOverride ?? {}),
      };
      bases.push({ stack: APPLIER_STACK, template, description: app, stackId });
      deps.showTarget?.(
        `Review the deployment applier template SHA-256 ${line.sha256} and archive SHA-256 ${zip.sha256}.`,
      );
    }
  }

  const installerCluster = baseParameters.find(
    ({ ParameterKey }) => ParameterKey === "InstallerClusterName",
  )?.ParameterValue;
  const networkRecord = baseParameters.find(
    ({ ParameterKey }) => ParameterKey === "ApprovedEksNetwork",
  )?.ParameterValue;
  let approvedRecord = networkRecord;
  const addingEksDefend = input.addDefend && liveBaseParams.Hosting !== "ecs" && !logKeyStage && !input.migrateApplier;
  if (addingEksDefend) {
    try {
      if (!networkRecord || !installerCluster || !deps.networkReader) throw new Error();
      const previous = storedNetwork(networkRecord);
      const network = await approveDefendRoutes(deps.networkReader, installerCluster, deps.region, previous);
      const extra = network.routes.filter((id) => !previous.routes.includes(id));
      if (extra.length) {
        approvedRecord = JSON.stringify(network);
        deps.showTarget?.(
          `Defend needs return routes in the cluster's route tables ${extra.join(", ")}. The selected subnets stay the same.`,
        );
      }
    } catch {
      return stop(
        raiseSetupRefusal("BASE_UPDATE_PARAMETERS_CHANGED", "APPROVED"),
        "The resident EKS cluster or its return route tables could not be verified against the approved Watch network.",
      );
    }
  }
  const reviewed = [];
  let accountWideConsent = false;
  for (const base of bases) {
    if (input.migrateApplier && base.stack !== APPLIER_STACK) continue;
    // CloudFormation cannot review a dependent update until the sign-in stack has created the physical key.
    if (logKeyStage && base.stack !== SIGN_IN_STACK) continue;
    const live = await deps.aws.call(
      "cloudformation",
      "GetTemplate",
      { StackName: base.stackId, TemplateStage: "Original" },
      TemplateOut,
    );
    if (live.TemplateBody === undefined)
      return stop(
        raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
        `${base.stack}: the current template could not be read. Nothing was changed.`,
      );
    const pins = base.stack === APPLIER_STACK ? applierPins : undefined;
    const enableDefend =
      input.addDefend === true &&
      [STACK_NAMES.base, SIGN_IN_STACK, BOUNDARIES_STACK].some((n) => n === base.stack) &&
      base.description.Parameters?.some((p) => p.ParameterKey === "DefendProduct" && p.ParameterValue === "watch") ===
        true;
    const declared = declaredParameters(Buffer.from(base.template).toString("utf8"));
    const liveParameters = (base.description.Parameters ?? [])
      .filter((p) => p.ParameterKey !== undefined)
      .map((p) => [p.ParameterKey ?? "", p.ParameterValue] as const);
    const migration: Record<string, string> = {};
    const liveValues = new Map(liveParameters);
    const add = (key: string, value: string | undefined) => {
      if (declared.has(key) && !liveValues.has(key) && value !== undefined) migration[key] = value;
    };
    if (base.stack === SIGN_IN_STACK) {
      add("LedgerKeyArn", installKeyArn(stackOutput(baseStack?.description, "LedgerKeyArn"), base.stackId));
      add("OperatorRoles", liveBaseParams.OperatorRoles);
      const trust = {
        AuditorIamUser: liveBaseParams.InstallerTrust === "iam-user-mfa" ? liveBaseParams.InstallerPrincipals : "",
        OperatorPermissionSets: liveBaseParams.OperatorPermissionSets,
      };
      for (const [key, value] of Object.entries(trust)) {
        if (!declared.has(key)) continue;
        if (value === undefined) {
          if (!liveValues.has(key)) continue;
          return stop(
            raiseSetupRefusal("BASE_UPDATE_PARAMETERS_CHANGED", "APPROVED"),
            `The administrator base did not report the auditor's ${key} trust value.`,
          );
        }
        if (liveValues.get(key) !== value) migration[key] = value;
      }
    }
    if (base.stack === BOUNDARIES_STACK) {
      if (liveValues.has("LogsKeyArn") && liveValues.get("LogsKeyArn") !== logsKey)
        return stop(
          raiseSetupRefusal("BASE_UPDATE_PARAMETERS_CHANGED", "APPROVED"),
          logKeyUpgradeRequired(release.text.release),
        );
      add("LogsKeyArn", logsKey);
    }
    if (base.stack === STACK_NAMES.base && approvedRecord && approvedRecord !== networkRecord)
      migration.ApprovedEksNetwork = approvedRecord;
    const intended = new Map([...liveValues, ...Object.entries(migration)]);
    const consent =
      declared.has("OperatorPermissionSets") &&
      intended.get("OperatorRoles") === "create" &&
      liveBaseParams.InstallerTrust !== "iam-user-mfa" &&
      intended.get("OperatorPermissionSets") === "";
    if (consent) {
      if (input.apply && input.planSha256 === undefined)
        return stop(
          raiseSetupRefusal("BASE_UPDATE_PARAMETERS_CHANGED", "APPROVED"),
          `This installation has a blank sign-in trust scope. Run ${releaseCommand("base-update", undefined, ["--plan"], release.text.release)} and approve its exact plan hash to retain account-wide sign-in.`,
        );
      deps.showTarget?.(
        `${base.stack}: This plan retains account-wide sign-in for the Identity Center operator roles.`,
      );
      accountWideConsent = true;
      migration.OperatorPermissionSets = "*";
      intended.set("OperatorPermissionSets", "*");
    }
    const parameters = [...intended].sort(([a], [b]) => a.localeCompare(b));
    const clusterPin =
      base.stack === BASE_DEPLOY_STACK &&
      declared.has("InstallerClusterName") &&
      !parameters.some(([key]) => key === "InstallerClusterName")
        ? (installerCluster ?? "")
        : undefined;
    const addsHosting = pins?.Hosting !== undefined && !parameters.some(([key]) => key === "Hosting");
    const addsSerial = ["DeployJournalVersion", "DeployRoleSuffix"].filter(
      (key) => declared.has(key) && !parameters.some(([name]) => name === key),
    );
    const serialValues = addsSerial.map((key) => ({
      ParameterKey: key,
      ParameterValue: key === "DeployRoleSuffix" && serial !== null ? "V2" : "",
    }));
    let current =
      pins === undefined &&
      !enableDefend &&
      Object.keys(migration).length === 0 &&
      sha256(live.TemplateBody) === sha256(base.template);
    if (
      !current &&
      (liveValues.size !== liveParameters.length ||
        parameters.length + Number(clusterPin !== undefined) + Number(addsHosting) + serialValues.length !==
          declared.size ||
        parameters.some(([key]) => !declared.has(key)))
    ) {
      return stop(
        raiseSetupRefusal("BASE_UPDATE_PARAMETERS_CHANGED", "APPROVED"),
        `This installation uses an older parameter layout, so run \`warden uninstall\`, then run \`${releaseCommand("setup", "go", [], release.text.release)}\` with the new release.`,
      );
    }
    let networkValues: Record<string, string> | undefined;
    if ((!current || addingEksDefend) && base.stack === BASE_DEPLOY_STACK && approvedRecord) {
      try {
        const limits = networkCapacity(base.template);
        if (!limits && addingEksDefend) throw new Error();
        if (limits) {
          const network = storedNetwork(approvedRecord);
          if (
            addingEksDefend &&
            (network.vpcId !== liveValues.get("ApprovedEksVpcId") ||
              network.securityGroupId !== liveValues.get("ApprovedEksSecurityGroupId") ||
              !networkSlots.every((slot) => declared.has(slot) && liveValues.has(slot)))
          )
            throw new Error();
          const packed = packApprovedNetwork(network, account, deps.region, limits);
          if (!packed.ok) return stop(raiseSetupRefusal("BASE_UPDATE_PARAMETERS_CHANGED", "APPROVED"), packed.detail);
          const changed = parameters.filter(
            ([key, value]) => networkSlots.some((slot) => slot === key) && (value ?? "") !== packed.parameters[key],
          );
          if (changed.length > 0) {
            current = false;
            networkValues = Object.fromEntries(changed.map(([key]) => [key, packed.parameters[key] ?? ""]));
          }
        }
      } catch {
        return stop(
          raiseSetupRefusal("BASE_UPDATE_PARAMETERS_CHANGED", "APPROVED"),
          "The approved EKS network or target policy capacity could not be read.",
        );
      }
    }
    const review = sha256(
      JSON.stringify([
        target,
        base.stackId,
        sha256(live.TemplateBody),
        parameters,
        enableDefend,
        ...(consent ? ["approve-account-wide-sign-in"] : []),
        ...(pins === undefined ? [] : [pins]),
        ...(clusterPin === undefined ? [] : [clusterPin]),
        ...serialValues,
        ...(networkValues === undefined ? [] : [networkValues]),
      ]),
    );
    if (logKeyStage && current)
      return stop(
        raiseSetupRefusal("BASE_UPDATE_PARAMETERS_CHANGED", "APPROVED"),
        logKeyUpgradeRequired(release.text.release),
      );
    reviewed.push({
      ...base,
      parameters,
      pins,
      migration,
      clusterPin,
      networkValues,
      review,
      current,
      enableDefend,
      addsHosting,
      serialValues,
    });
  }
  for (const {
    stack,
    template,
    stackId,
    parameters,
    pins,
    migration,
    clusterPin,
    networkValues,
    review,
    current,
    enableDefend,
    addsHosting,
    serialValues,
  } of reviewed) {
    if (current) {
      steps.push({ stack, state: "current" });
      continue;
    }
    const name = baseUpdateName(release.release_sha256, stack, second);
    let id: string;
    try {
      const createRequest = {
        StackName: stackId,
        ChangeSetName: name,
        ChangeSetType: "UPDATE",
        ClientToken: name,
        TemplateBody: Buffer.from(template).toString("utf8"),
        Capabilities: ["CAPABILITY_NAMED_IAM"],
        Description: `wardensec base update ${release.release_sha256.slice(0, 16)}`,
        Parameters: [
          ...parameters.map(([key]) =>
            pins !== undefined && Object.hasOwn(pins, key)
              ? { ParameterKey: key, ParameterValue: pins[key] }
              : networkValues !== undefined && Object.hasOwn(networkValues, key)
                ? { ParameterKey: key, ParameterValue: networkValues[key] }
                : Object.hasOwn(migration, key)
                  ? { ParameterKey: key, ParameterValue: migration[key] }
                  : key === "DefendProduct" && enableDefend
                    ? { ParameterKey: key, ParameterValue: "defend" }
                    : { ParameterKey: key, UsePreviousValue: true },
          ),
          ...(addsHosting ? [{ ParameterKey: "Hosting", ParameterValue: pins?.Hosting }] : []),
          ...serialValues,
          ...(clusterPin === undefined ? [] : [{ ParameterKey: "InstallerClusterName", ParameterValue: clusterPin }]),
        ],
      };
      const made = await guardedCloudFormationSend<z.infer<typeof CreateOut>>({
        operation: "CreateChangeSet",
        target: stackId,
        recordIntent: () => deps.recordIntent?.(createRequest) !== false,
        send: () => deps.aws.call("cloudformation", "CreateChangeSet", createRequest, CreateOut),
        read: () => readBaseUpdateChangeSet(deps.aws, stack, stackId, name),
        sleep: deps.sleep,
      });
      id = made.StackId === stackId ? (made.Id ?? "") : "";
    } catch (e) {
      if (e instanceof CloudFormationOutcomeUnknown)
        return stop(
          raiseSetupRefusal("BASE_UPDATE_CHANGE_SET_FAILED", "APPROVED"),
          formatSetupRefusal(
            "CFN_OUTCOME_UNKNOWN",
            "APPROVED",
            `${e.message} Read the current state with ${releaseCommand("base-update", undefined, ["--plan"], release.text.release)}.`,
          ),
        );
      if (!(e instanceof AwsCallError)) throw e;
      return stop(
        raiseSetupRefusal("BASE_UPDATE_CHANGE_SET_FAILED", "APPROVED"),
        `CloudFormation refused the change set for ${stack} (${e.code}): this release's template does not take the base's live parameters; nothing was changed`,
      );
    }
    if (id === "")
      return stop(
        raiseSetupRefusal("BASE_UPDATE_CHANGE_SET_FAILED", "APPROVED"),
        "CloudFormation returned no change set id",
      );
    const read = await readChangeSet(deps, id, true);
    if (!read.ok)
      return stop(raiseSetupRefusal("BASE_UPDATE_CHANGE_SET_FAILED", "APPROVED"), `${stack}: ${read.detail}`);
    // The template differs and AWS would change nothing: the release's template is the same resources, written
    // otherwise. There is nothing to repair.
    if (logKeyStage && !read.rows.some((row) => row.logicalId === "LogsKey" && row.action === "Add"))
      return stop(
        raiseSetupRefusal("BASE_UPDATE_CHANGE_REFUSED", "APPROVED"),
        logKeyUpgradeRequired(release.text.release),
      );
    if (
      stack === BOUNDARIES_STACK &&
      Object.hasOwn(migration, "LogsKeyArn") &&
      parameters.some(([key, value]) => key === "Hosting" && value === "ecs") &&
      !read.rows.some(
        (row) =>
          logEncryptionUpdate(row, "DnsQueryLogGroup") &&
          row.targets?.some(({ Name, Path }) => Name === "KmsKeyId" || Path === "/Properties/KmsKeyId"),
      )
    )
      return stop(
        raiseSetupRefusal("BASE_UPDATE_CHANGE_REFUSED", "APPROVED"),
        "The change set does not update the DNS log group's encryption in place.",
      );
    if (read.rows.length === 0) {
      if (addingEksDefend && (networkValues || migration.ApprovedEksNetwork))
        return stop(
          raiseSetupRefusal("BASE_UPDATE_PARAMETERS_CHANGED", "APPROVED"),
          "CloudFormation could not confirm the required Defend network change.",
        );
      steps.push({ stack, state: "current" });
      continue;
    }
    if (
      read.described.StackId !== stackId ||
      read.described.ChangeSetId !== id ||
      read.described.ExecutionStatus !== "AVAILABLE"
    ) {
      return stop(
        raiseSetupRefusal("BASE_UPDATE_CHANGE_SET_FAILED", "APPROVED"),
        `${stack}: CloudFormation did not return an available change set on the selected stack.`,
      );
    }
    const why =
      stack === APPLIER_STACK
        ? applierRowRefusal(read.rows, applierCodeChanged)
        : baseRowRefusal(
            read.rows,
            stack,
            enableDefend,
            baseParameters.some(
              ({ ParameterKey, ParameterValue }) => ParameterKey === "OrgId" && ParameterValue === "",
            ),
          );
    if (why !== null) {
      return stop(
        raiseSetupRefusal("BASE_UPDATE_CHANGE_REFUSED", "APPROVED"),
        `${stack}: ${why}. Nothing was executed; change set ${name} is left unexecuted for you to read and delete`,
      );
    }
    steps.push({ stack, state: "planned", changeSetId: id, rows: read.rows, review });
  }

  // Inspect the hosting's fuse policy: repair an idle damaged default version even when base-deploy already matches,
  // and detect a pre-fuse install so administrator base stacks apply before planning the gate change set.
  const fuseStatus = input.migrateApplier || logKeyStage ? null : await readFuse(deps.window, hostingFuseArn);
  const FUSE_REPAIR_ID = "fuse-repair";
  if (fuseStatus !== null && "damaged" in fuseStatus) {
    const deployIdx = steps.findIndex((s) => s.stack === BASE_DEPLOY_STACK);
    if (deployIdx !== -1 && steps[deployIdx]?.state === "current") {
      steps[deployIdx] = {
        stack: BASE_DEPLOY_STACK,
        state: "planned",
        changeSetId: FUSE_REPAIR_ID,
        rows: [
          {
            action: "Modify",
            logicalId: "DeployFusePolicy",
            resourceType: "AWS::IAM::ManagedPolicy",
            replacement: "False",
            targets: [],
          },
        ],
        review: sha256(JSON.stringify([FUSE_REPAIR_ID, hostingFuseArn])),
      };
    }
  }

  // Before genesis, the gate's code moves on its own change set. When the fuse policy does not yet exist (an alpha.4
  // upgrade) and base stacks are planned, stage and apply the administrator-owned base stacks first so DeployFusePolicy
  // and FuseClockFunction exist before opening any deploy window for wardensec-gate.
  let gateWindow: WindowPort = window;
  let gateRequest = baseUpdateName(release.release_sha256, GATE_STACK, second);
  if (serial && !window.openingPort && !window.serialWindow) {
    gateWindow = {
      ...window,
      async openingPort() {
        const expires = sessionExpiry();
        if (expires === null) throw new Error(expired);
        const plan = sha256(JSON.stringify([serialScope, release.release_sha256, GATE_STACK, gateRequest]));
        const selected = await setupSerialWindow(deps.aws, serialScope, window, {
          plan,
          run: serialRunId(plan),
          identity: plan,
          async verify() {
            if (!(await deps.verifySession?.()) || sessionExpiry() !== expires)
              throw new Error("The approved administrator session could not be verified.");
            return { expires, approvalExpires: expires };
          },
        });
        return selected.openingPort();
      },
    };
  }
  const gateDeps = {
    aws: deps.aws,
    window: gateWindow,
    region: deps.region,
    sleep: deps.sleep,
    pollMs: deps.pollMs,
    trust: deps.trust ?? null,
    gateStatus: deps.gateStatus,
    now: deps.now,
    recordIntent: deps.recordIntent,
  };
  const baseNeedsApply = steps.some((s) => s.state === "planned");
  const fuseMissingBeforeBase = fuseStatus !== null && "missing" in fuseStatus;
  const fuseDamagedBeforeBase = fuseStatus !== null && "damaged" in fuseStatus;
  let deferredPreGenesisGate = false;
  let gatePlan: Extract<GateCodePlan, { state: "planned" }> | null = null;
  if (!input.migrateApplier && !logKeyStage) {
    if (baseNeedsApply && (fuseMissingBeforeBase || fuseDamagedBeforeBase)) {
      const peek = await peekGateCodeState(gateDeps, release);
      if (peek.state === "refused") return stop(peek.code, peek.detail);
      if (peek.state === "absent") steps.push({ stack: GATE_STACK, state: "absent" });
      else if (peek.state === "after_genesis") steps.push({ stack: GATE_STACK, state: "after_genesis" });
      else if (peek.state === "current") steps.push({ stack: GATE_STACK, state: "current" });
      else {
        deferredPreGenesisGate = true;
        steps.push({ stack: GATE_STACK, state: "after_base" });
      }
    } else {
      const gate = await planGateCode(
        gateDeps,
        release,
        input.read(GATE_TEMPLATE),
        baseUpdateName(release.release_sha256, GATE_STACK, second),
      );
      if (gate.state === "refused") return stop(gate.code, gate.detail);
      if (gate.state === "planned") {
        gatePlan = gate;
        steps.push({
          stack: GATE_STACK,
          state: "planned",
          changeSetId: gate.changeSetId,
          rows: gate.rows,
          review: sha256(JSON.stringify([gate.stackId, gate.read, gate.logsKey ?? null])),
        });
      } else if (gate.state === "absent") steps.push({ stack: GATE_STACK, state: "absent" });
      else if (gate.state === "after_genesis") steps.push({ stack: GATE_STACK, state: "after_genesis" });
      else steps.push({ stack: GATE_STACK, state: "current" });
    }
  }

  const planSha256 = baseUpdatePlanSha(release, steps);
  if (!input.apply)
    return {
      state: "planned",
      steps,
      planSha256,
      ...stage,
      ...(accountWideConsent ? { accountWideConsent: true } : {}),
    };
  if (input.planSha256 !== undefined && input.planSha256 !== planSha256) {
    return stop(
      raiseSetupRefusal("BASE_UPDATE_PLAN_CHANGED", "APPROVED"),
      `this run plans ${planSha256.slice(0, 12)}, not the plan you named; nothing was executed. Run ${releaseCommand("base-update", undefined, ["--plan"], release.text.release)} again and read it`,
    );
  }

  const done: BaseUpdateStep[] = [];
  for (const step of steps) {
    if (step.state !== "planned") {
      if (step.stack === GATE_STACK && step.state === "after_base" && input.planSha256 === undefined) continue;
      done.push(step);
      continue;
    }
    const { stack, changeSetId, rows } = step;
    if (input.planSha256 === undefined && !(await deps.confirm({ planSha256, stack, changeSetId, rows }))) {
      return { state: "not_executed", steps: done, stack };
    }
    if (stack === BASE_DEPLOY_STACK && changeSetId === FUSE_REPAIR_ID) {
      if (serial) {
        try {
          await repairSerial();
        } catch (error) {
          return {
            state: "refused",
            steps: done,
            code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
            detail: serialRefusal(error),
          };
        }
        done.push({ stack, state: "updated", rows });
        continue;
      }
      const hold = await readWindowHold(deps.window).catch(() => "the deploy role's active grants could not be read");
      if (hold !== null) {
        return {
          state: "refused",
          steps: done,
          code: raiseSetupRefusal("BASE_UPDATE_DEPLOY_BUSY", "APPROVED"),
          detail: `${stack} fuse repair was skipped because ${hold}. Detach the idle window and rerun ${releaseCommand("base-update", undefined, [], release.text.release)}.`,
        };
      }
      try {
        await repairDamagedFuse(deps.window, hostingFuseArn, () => readWindowHold(deps.window));
      } catch (e) {
        return {
          state: "refused",
          steps: done,
          code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
          detail: e instanceof Error ? e.message : "The deploy-window fuse policy repair could not be verified.",
        };
      }
      done.push({ stack, state: "updated", rows });
      continue;
    }
    if (stack === GATE_STACK && gatePlan !== null) {
      gateRequest = gatePlan.changeSetId;
      const moved = await applyGateCode(gateDeps, gatePlan);
      if (!moved.ok) return { state: "refused", steps: done, code: moved.code, detail: moved.detail };
      done.push({ stack, state: "updated", rows });
      continue;
    }
    const touchesDeployRole =
      stack === BASE_DEPLOY_STACK ||
      stack === APPLIER_STACK ||
      rows.some((r) => r.logicalId === "DeployRole" || r.logicalId === "DeployBoundary");
    if (touchesDeployRole && serial === null) {
      const hold = await readWindowHold(window).catch(() => "the deploy role's active grants could not be read");
      if (hold !== null) {
        return {
          state: "refused",
          steps: done,
          code: raiseSetupRefusal("BASE_UPDATE_DEPLOY_BUSY", "APPROVED"),
          detail: `${stack} was left unchanged because ${hold}. Rerun ${releaseCommand("base-update", undefined, [], release.text.release)} after the deployment finishes.`,
        };
      }
    }
    const token = changeSetId.split("/")[1] ?? baseUpdateName(release.release_sha256, stack, second);
    const base = reviewed.find((b) => b.stack === stack);
    if (base === undefined)
      return {
        state: "refused",
        steps: done,
        code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
        detail: "The base stack is missing from the plan.",
      };
    const live = await readChangeSet(deps, changeSetId, true);
    const differences = live.ok ? resourceDifferences(rows, live.rows) : [];
    const expectedValues = { ...base.migration, ...base.pins, ...base.networkValues };
    if (logKeyStage || Object.keys(expectedValues).length > 0) {
      const pinned = await deps.aws.call(
        "cloudformation",
        "GetTemplate",
        {
          StackName: base.stackId,
          ChangeSetName: changeSetId,
          TemplateStage: "Original",
        },
        TemplateOut,
      );
      if (pinned.TemplateBody === undefined || sha256(pinned.TemplateBody) !== sha256(base.template))
        return {
          state: "refused",
          steps: done,
          code: raiseSetupRefusal("BASE_UPDATE_PLAN_CHANGED", "APPROVED"),
          detail: `${stack}: the change set does not hold the verified template.`,
        };
    }
    if (
      !live.ok ||
      live.described.ChangeSetId !== changeSetId ||
      live.described.StackId !== base.stackId ||
      live.described.ExecutionStatus !== "AVAILABLE" ||
      !Object.entries(expectedValues).every(([key, value]) =>
        live.described.Parameters?.some(
          ({ ParameterKey, ParameterValue }) => ParameterKey === key && ParameterValue === value,
        ),
      ) ||
      differences.length > 0
    ) {
      const what = differences.length > 0 ? differences.join(", ") : stack;
      return {
        state: "refused",
        steps: done,
        code: raiseSetupRefusal("BASE_UPDATE_PLAN_CHANGED", "APPROVED"),
        detail: `${what} differs from the approved change set. Run ${releaseCommand("base-update", undefined, ["--plan"], release.text.release)} to review it again.`,
      };
    }
    // An invitation-only stack update can still reset the pool to its creation defaults.
    const touchesPool = stack === STACK_NAMES.base && rows.some((row) => row.resourceType === "AWS::Cognito::UserPool");
    const readPool = (description: Described | null) =>
      protectedPoolState(
        deps,
        account,
        held.installId,
        stackOutput(description, "EdgeUserPoolId"),
        stackOutput(description, "EdgeUserPoolArn"),
      ).catch(() => null);
    const poolBefore = touchesPool ? await readPool(base.description) : undefined;
    if (poolBefore === null)
      return {
        state: "refused",
        steps: done,
        code: raiseSetupRefusal("BASE_UPDATE_CHANGE_REFUSED", "APPROVED"),
        detail:
          "The UserPool identity, deletion protection, MFA or sign-in methods could not be verified. The base update was not executed.",
      };
    let reservation: Awaited<ReturnType<typeof reserveSerialBaseUpdate>> | undefined;
    const serialRequest = { stackId: base.stackId, changeSetId, token };
    if (touchesDeployRole && serial) {
      try {
        reservation = await reserveSerialBaseUpdate(window, serial.journal, serial.verify, serialRequest);
      } catch (error) {
        return {
          state: "refused",
          steps: done,
          code: raiseSetupRefusal("BASE_UPDATE_DEPLOY_BUSY", "APPROVED"),
          detail: serialRefusal(error),
        };
      }
    }
    let outcomeUncertain = false;
    let resendProven = false;
    try {
      const request = { StackName: base.stackId, ChangeSetName: changeSetId, ClientRequestToken: token };
      // The recorded request is loaded before any send: a restart that finds it reads the change set's own
      // execution status first, and sends again only when that read proves it never executed.
      await guardedCloudFormationSend({
        operation: "ExecuteChangeSet",
        target: base.stackId,
        recordIntent: () => deps.recordIntent?.(request) !== false,
        send: () =>
          startObservedStackOperation(
            async () => {
              await reservation?.check();
              // A throw before this point means this attempt never reached the transport.
              outcomeUncertain = true;
              try {
                await deps.aws.call("cloudformation", "ExecuteChangeSet", request, z.unknown(), {
                  singleAttempt: true,
                });
              } catch (error) {
                if (
                  cloudFormationPreEffectRefusal(error) ||
                  (error instanceof AwsCallError &&
                    error.attempts === 1 &&
                    (error.httpStatus === 400 || error.httpStatus === 429) &&
                    /^Throttling(?:Exception)?$/.test(error.code))
                )
                  outcomeUncertain = false;
                throw error;
              }
            },
            deps.window,
            { region: deps.region, stack, token, exact: { stackId: base.stackId, owner: "" } },
          ),
        read: async () => {
          const held = await deps.aws.call(
            "cloudformation",
            "DescribeChangeSet",
            { ChangeSetName: changeSetId },
            HeldChangeSet,
          );
          if (held.ChangeSetId !== changeSetId || held.StackId !== base.stackId) return null;
          if (held.ExecutionStatus?.startsWith("EXECUTE_") === true) return { accepted: undefined };
          return held.ExecutionStatus === "AVAILABLE" ? { notPresent: true as const } : null;
        },
        sleep: deps.sleep,
        authorizeResend: () => {
          resendProven = true;
          return Promise.resolve(true);
        },
      });
    } catch (e) {
      if (reservation && !outcomeUncertain && (resendProven || !(e instanceof CloudFormationOutcomeUnknown))) {
        try {
          await reservation.release();
        } catch (error) {
          return {
            state: "refused",
            steps: done,
            code: raiseSetupRefusal("BASE_UPDATE_DEPLOY_BUSY", "APPROVED"),
            detail: serialRefusal(error),
          };
        }
      }
      if (reservation && !(e instanceof CloudFormationOutcomeUnknown) && !(e instanceof AwsCallError))
        return {
          state: "refused",
          steps: done,
          code: raiseSetupRefusal("BASE_UPDATE_DEPLOY_BUSY", "APPROVED"),
          detail: serialRefusal(e),
        };
      if (e instanceof CloudFormationOutcomeUnknown)
        return {
          state: "refused",
          steps: done,
          code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
          detail: formatSetupRefusal(
            "CFN_OUTCOME_UNKNOWN",
            "APPROVED",
            `${e.message} Read the current state with ${releaseCommand("base-update", undefined, ["--plan"], release.text.release)}.`,
          ),
        };
      if (!(e instanceof AwsCallError)) throw e;
      return {
        state: "refused",
        steps: done,
        code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
        detail: `CloudFormation did not confirm execution on ${stack} (${e.code}). Run ${releaseCommand("base-update", undefined, ["--plan"], release.text.release)} to read its current state.`,
      };
    }
    let status = "";
    for (let poll = 0; poll < STACK_POLLS; poll++) {
      status = (await describe(deps.aws, base.stackId))?.StackStatus ?? "";
      if (!inProgress(status)) break;
      await deps.sleep(deps.pollMs ?? 5000);
    }
    if (poolBefore !== undefined) {
      const updated = await describe(deps.aws, base.stackId, true).catch(() => null);
      if ((await readPool(updated)) !== poolBefore)
        return {
          state: "refused",
          steps: done,
          code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
          detail:
            "The base update could not confirm the original UserPool protection and sign-in methods. Have the administrator verify active deletion protection, MFA and the approved passkey settings before continuing.",
        };
    }
    const after = await deps.aws.call(
      "cloudformation",
      "GetTemplate",
      { StackName: base.stackId, TemplateStage: "Original" },
      TemplateOut,
    );
    const templateMatches = after.TemplateBody !== undefined && sha256(after.TemplateBody) === sha256(base.template);
    if (reservation) {
      try {
        if (
          after.TemplateBody === undefined ||
          (status === "UPDATE_COMPLETE" && !templateMatches) ||
          !(await readSerialBaseUpdateResult(deps.aws, serialRequest, serialScope))
        )
          throw new Error("The exact base update is still held until CloudFormation confirms its terminal result.");
        await reservation.release();
      } catch (error) {
        return {
          state: "refused",
          steps: done,
          code: raiseSetupRefusal("BASE_UPDATE_NOT_SETTLED", "APPROVED"),
          detail: serialRefusal(error),
        };
      }
    }
    if (logKeyStage || Object.keys(expectedValues).length > 0) {
      const current = await describe(deps.aws, base.stackId, true);
      if (
        current?.RoleARN !== undefined ||
        (logKeyStage && logKeyArn(current) === undefined) ||
        !Object.entries(expectedValues).every(([key, value]) =>
          current?.Parameters?.some(
            ({ ParameterKey, ParameterValue }) => ParameterKey === key && ParameterValue === value,
          ),
        )
      )
        return {
          state: "refused",
          steps: done,
          code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
          detail:
            base.pins !== undefined
              ? "The updated applier did not read back the approved archive."
              : `${stack}: the approved parameters or log encryption key could not be read after the update.`,
        };
    }
    if (status !== "UPDATE_COMPLETE" || !templateMatches) {
      const first = await firstFailure(deps.aws, base.stackId, token, true);
      return {
        state: "refused",
        steps: done,
        code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
        detail: `${stack} is ${/^[A-Z_]{1,40}$/.test(status) ? status : "in an unknown status"} after its update, not on this release's template${first === null ? "" : `; the first failure: ${first}`}`,
      };
    }
    if (stack === BASE_DEPLOY_STACK && fuseDamagedBeforeBase) {
      try {
        if (serial) {
          const currentFuse = await readFuse(window, hostingFuseArn);
          if ("damaged" in currentFuse) await repairSerial();
        } else {
          await repairDamagedFuse(deps.window, hostingFuseArn, () => readWindowHold(deps.window));
        }
      } catch (e) {
        return {
          state: "refused",
          steps: done,
          code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
          detail: e instanceof Error ? e.message : "The deploy-window fuse policy repair could not be verified.",
        };
      }
    }
    done.push({ stack, state: "updated", rows });
  }
  if (deferredPreGenesisGate && input.planSha256 === undefined) {
    // Require verified canonical readback of the created or repaired fuse before opening any gate window.
    const verifiedFuse = await readFuse(deps.window, hostingFuseArn).catch(() => null);
    if (verifiedFuse === null || "missing" in verifiedFuse || "damaged" in verifiedFuse) {
      return {
        state: "refused",
        steps: done,
        code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
        detail:
          "The deploy-window fuse policy did not read back as a canonical fuse after administrator base updates; wardensec-gate was not planned.",
      };
    }
    const gate = await planGateCode(
      gateDeps,
      release,
      input.read(GATE_TEMPLATE),
      baseUpdateName(release.release_sha256, GATE_STACK, second),
    );
    if (gate.state === "refused") return { state: "refused", steps: done, code: gate.code, detail: gate.detail };
    if (gate.state === "planned") {
      // This change set did not exist when the foundation plan was reviewed.
      const gateStep = {
        stack: GATE_STACK,
        state: "planned",
        changeSetId: gate.changeSetId,
        rows: gate.rows,
        review: sha256(JSON.stringify([gate.stackId, gate.read, gate.logsKey ?? null])),
      } as const;
      if (!(await deps.confirm({ ...gateStep, planSha256: baseUpdatePlanSha(release, [gateStep]) }))) {
        return { state: "not_executed", steps: done, stack: GATE_STACK };
      }
      gateRequest = gate.changeSetId;
      const moved = await applyGateCode(gateDeps, gate);
      if (!moved.ok) return { state: "refused", steps: done, code: moved.code, detail: moved.detail };
      done.push({ stack: GATE_STACK, state: "updated", rows: gate.rows });
    } else if (gate.state === "absent") done.push({ stack: GATE_STACK, state: "absent" });
    else if (gate.state === "after_genesis") done.push({ stack: GATE_STACK, state: "after_genesis" });
    else done.push({ stack: GATE_STACK, state: "current" });
  }
  return { state: "done", steps: done, ...stage };
}

export function baseUpdateLines(r: BaseUpdateResult, release?: string): string[] {
  const lines: string[] = [];
  for (const s of r.steps) {
    if (s.state === "current") lines.push(`${s.stack}: already on this release's template.`);
    else if (s.state === "absent") lines.push(`${s.stack}: not created yet; A02 creates it on this release.`);
    else if (s.state === "after_base")
      lines.push(
        `${s.stack}: will be planned and applied after the administrator base stacks create the deploy-window fuse.`,
      );
    else if (s.state === "after_genesis")
      lines.push(`${s.stack}: after the first signature its code moves only by a signed release.adopt; left as it is.`);
    else {
      lines.push(`${s.stack}: ${s.state === "updated" ? "updated" : "AWS's change list"}:`);
      if (s.stack === BOUNDARIES_STACK && s.rows.some((r) => r.logicalId === "ConfirmKey" && r.action === "Add"))
        lines.push(
          "Adding Defend creates its confirmation key in this administrator update and requires signed activation.",
        );
      lines.push(...baseChangeLines(s.rows, s.stack));
    }
  }
  const afterGenesis = r.steps.some((s) => s.state === "after_genesis");
  const afterBase = r.steps.some((s) => s.state === "after_base");
  if (r.state === "planned") {
    const any = r.steps.some((s) => s.state === "planned");
    const apply = releaseCommand("base-update", undefined, ["--plan-sha", r.planSha256], release);
    lines.push(
      any
        ? r.accountWideConsent
          ? `Plan ${r.planSha256}. Nothing was executed. To retain account-wide Identity Center sign-in and apply this plan, run \`${apply}\`.`
          : `Plan ${r.planSha256}. Nothing was executed. To apply it, run \`${releaseCommand("base-update", undefined, [], release)}\` at a terminal, or \`${apply}\`.`
        : "No base update is needed.",
    );
  } else if (r.state === "done") {
    lines.push(
      r.logKeyStage
        ? `The sign-in stack update is complete. Rerun \`${releaseCommand("base-update", undefined, [], release)}\` to finish the remaining stacks.`
        : afterBase
          ? `The administrator base update is complete. Run \`${releaseCommand("base-update", undefined, ["--plan"], release)}\` to plan and apply ${GATE_STACK}.`
          : afterGenesis
            ? `The base update is complete. Rerun ${releaseCommand("upgrade", undefined, [], release)} with the same release options.`
            : `The base update is complete. Run \`${releaseCommand("setup", undefined, [], release)}\` to continue.`,
    );
  } else if (r.state === "not_executed") {
    lines.push(`Nothing was executed for ${r.stack}. Its change set is left unexecuted.`);
  } else {
    lines.push(`${r.code}: ${r.detail}`);
  }
  return lines;
}

/** The parameter names a released template declares: each two-space key under its top-level `Parameters:`. */
export function declaredParameters(template: string): ReadonlySet<string> {
  const out = new Set<string>();
  let inside = false;
  for (const line of template.split("\n")) {
    if (/^[A-Za-z]/.test(line)) inside = /^Parameters:\s*$/.test(line);
    else if (inside) {
      const m = /^ {2}([A-Za-z0-9]+):/.exec(line);
      if (m?.[1] !== undefined) out.add(m[1]);
    }
  }
  return out;
}
