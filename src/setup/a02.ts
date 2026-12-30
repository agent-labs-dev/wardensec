import { z } from "zod";
import { AwsError } from "../awslite/http.js";
import { struct } from "../awslite/shape.js";
import { ECR_SERVICE_LINKED_ROLE } from "../footprint/survivors.js";
import {
  type ApprovedNetwork,
  networkCapacity,
  packApprovedNetwork,
  storedNetwork,
} from "../install/approved-network.js";
import type { CredentialSnapshot } from "../install/aws-call.js";
import { AwsCallError, type AwsCaller, callAllListed, failedWith, type SdkLoader } from "../install/aws-call.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  RELEASE_FOUNDATION_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../install/contract.js";
import { type WindowPort, windowDeployRoleName } from "../install/deploy-window.js";
import { callerWindowPort } from "../install/deploy-window-caller.js";
import { DEPLOY_ROLE_NAME } from "../install/deploy-window-fuse.js";
import { DELEGATION_TTL_SECONDS } from "../install/dns-records.js";
import { localWindowWrites } from "../install/local-window-writes.js";
import type { SignedClient } from "../install/retained.js";
import { lazyCallerFuseLock } from "../install/window-journal-caller.js";
import { consoleHostnameFor, signingHostnameFor } from "../model/hostnames.js";
import type { JsonValue } from "../model/primitives.js";
import { sha256Hex } from "../model/primitives.js";
import type { VerifiedRelease } from "../release/verify.js";
import { BOOTSTRAP_ROW } from "./act.js";
import { readClosestPublicZoneCut } from "./address.js";
import { type Answers, alertEmailOf, InstallerUserArn, ownerEmailOf } from "./answers.js";
import { type BootstrapReceipts, bootstrapChangeSetReceipts } from "./bootstrap/change-set-receipts.js";
import { type Described, describeOneStack } from "./stack-reads.js";

export { bootstrapChangeSetReceipts };

import { SBOM_KEY_DISCLOSURE } from "../footprint/identities.js";
import { quotaUse, usesDefaultEventBus } from "../footprint/plan-inventory.js";
import { serialRunId } from "../install/serial-window-authority.js";
import { closeCredentialDigest } from "../install/window-close-authority.js";
import type { BootstrapSource } from "./bootstrap/deployment.js";
import { type BootstrapProposalReads, bootstrapAws } from "./bootstrap/door.js";
import { gateBehindLine, readGateCode } from "./bootstrap/gate-code.js";
import {
  type A02Result,
  bootstrapBlocker,
  bootstrapBucketRefusal,
  bootstrapSettled,
  bootstrapTemplateFile,
  GATE_TEMPLATE,
  GATE_ZIP,
  gateZipKey,
  ONE_INSTALL_SENTENCE,
  plannedDeployRoleSuffix,
  runA02,
  verifiedReleaseFoundation,
  windowRecovery,
} from "./bootstrap/index.js";
import type { SessionAuth } from "./credentials.js";
import type { DnsChangeJournal } from "./dns-change-journal.js";
import { readA02DnsHandoff } from "./dns-handoff.js";
import type { LocalRelease } from "./gate-client.js";
import { deployTaggingReach, EKS_BOOTSTRAP_ACCESS } from "./hosting-view.js";
import { APPLIER_QUOTA_UNREAD, readApplierReservation } from "./lambda-quota.js";
import { verifiedMetricGroup } from "./metric-filter-groups.js";
import { iamUserPeopleRoleProblem, resolveOperatorRoles } from "./operator-roles.js";
import { operatorRoleGuidance, SSO_ROLE } from "./operator-sets-notice.js";
import { performedPlanSha256 } from "./performed.js";
import { POD_IDENTITY_INVENTORY, signInHosting } from "./pod-identity.js";
import { chooseTrailGroup, Trails } from "./resolve.js";
import {
  existingTargets,
  resourceLines,
  type StackTagCoverage,
  tagCoverageLines,
  templateResources,
  templateTagCoverage,
} from "./template-intent.js";
import type { BootstrapWalk } from "./walk-proof.js";
import { bootstrapWindowClosure } from "./window-closure.js";

export { readApplierConcurrency } from "./bootstrap/applier-reservation.js";
export {
  applierHostingDiffers,
  type BaseUpdateDeps,
  baseChangeLines,
  baseUpdateLines,
  runBaseUpdate,
} from "./bootstrap/base-update.js";
export { recordedBootstrapCreates, recordedBootstrapProposal } from "./bootstrap/change-set-receipts.js";
export {
  approvedBootstrapReads,
  assumeSetupInstaller,
  type BootstrapSource,
  issueBootstrapStackOps,
} from "./bootstrap/deployment.js";
export {
  A02_STORE_UPDATE_ESTIMATE_MS,
  a02ExecutionMs,
  BOOTSTRAP_STACKS,
  type BootstrapStack,
  bootstrapAws,
  bootstrapProposalObserved,
} from "./bootstrap/door.js";
export {
  bootstrapBlocker as readBootstrapBlocker,
  continueRollback,
  type Described,
  describe,
  firstFailure,
  GATE_TEMPLATE,
  GATE_ZIP,
  listStackSummaries,
  STACK_POLLS,
  templateRefusal,
} from "./bootstrap/index.js";
// The bootstrap tree's other uses, both under the AWS administrator's own session: the base's repair after the seal
// (warden base-update), and the reads and template check the removal of an install that stopped before genesis
// makes of the stacks A02 made (src/setup/uninstall/stopped.ts).
export { initialDeploymentPlan, initialStackParameters } from "./bootstrap/initial-plan.js";
export { eksPassRoleEvidence } from "./bootstrap/pass-role.js";
export {
  deploymentReleaseReady,
  offerProtectedIndex,
  type Published,
  publishDeploymentRelease,
} from "./bootstrap/release-proof.js";
export { type Details, nodeAccessClient, sharedDetails } from "./bootstrap/shared-details.js";
export { RECOVERABLE_SHELLS, standingShellLines } from "./bootstrap/stack-recover.js";

import { eksPassRoleEvidence } from "./bootstrap/pass-role.js";
import { formatSetupRefusal, raiseSetupRefusal } from "./refusal.js";
import { type DirIo, loadReleaseDir, type ReleaseDirBytes } from "./release-dir.js";
import type { ActResult } from "./verify.js";

// Setup's own A02: the one entry into the bootstrap tree (src/setup/bootstrap).

export interface BootstrapPort {
  readonly ledgerAliasExists?: (alias: string) => Promise<boolean>;
  /** The bootstrap tree's own door (src/setup/bootstrap/door.ts), under the administrator's own session. */
  readonly aws: AwsCaller;
  /** The deploy window over that session, for the gate's create, and the Region the stacks live in. */
  readonly window: WindowPort;
  readonly region: string;
  /** The release the launcher verified, and its files as read from the release directory now. */
  readonly release: LocalRelease;
  readonly releaseProof?: ReleaseDirBytes;
  /** The original CREATE receipts of A02's change sets, kept in the install's journal. */
  readonly receipts?: BootstrapReceipts;
  readonly proposalReads?: BootstrapProposalReads;
}

/** Where the launcher mounts the verified release, read only (tools/setup-cmd.ts RELEASE_MOUNT). */
export const RELEASE_DIR = "/release";

/** The release directory the launcher mounted, verified from the built-in root; null when it does not verify. */
export function releaseDirPortOf(opts: {
  dir: DirIo;
  builtInRoot: Uint8Array | null;
  /** Told why a directory was refused (an unverified root chain is named by its root code), once per refusal. */
  refused?: (why: string) => void;
}): { release: LocalRelease; bytes: ReleaseDirBytes } | null {
  if (opts.builtInRoot === null) return null;
  const loaded = loadReleaseDir(opts.dir, RELEASE_DIR, { builtInRoot: opts.builtInRoot });
  if (!loaded.ok) opts.refused?.(loaded.why);
  return loaded.ok ? { release: loaded.release, bytes: loaded.bytes } : null;
}

/** The pre-base EKS administrator steps share A02's bucket read in the caller's own session. */
export function freshSignedBucketCheck(opts: {
  region: string;
  account: string;
  installId: string;
  credentials?: CredentialSnapshot | undefined;
  loader?: SdkLoader | undefined;
}) {
  return bootstrapBucketRefusal(
    bootstrapAws({
      region: opts.region,
      credentials: opts.credentials,
      ...(opts.loader ? { loader: opts.loader } : {}),
    }),
    opts.account,
    `wardensec-signed-${opts.account}-${opts.installId}`,
  );
}

/** The administrator only needs presence. A denied or incomplete read cannot clear the name. */
export async function ledgerAliasExists(signed: SignedClient, region: string, alias: string) {
  if (!/^alias\/wardensec-ledger-[a-z2-7]{8}$/.test(alias)) throw new Error("Invalid ledger alias.");
  const kms = await signed("kms", "TrentService", region);
  try {
    await kms.call("DescribeKey", { KeyId: alias }, struct({}));
    return true;
  } catch (error) {
    if (
      error instanceof AwsError &&
      error.service === "kms" &&
      error.operation === "DescribeKey" &&
      error.status === 400 &&
      error.code === "NotFoundException"
    )
      return false;
    throw error;
  }
}

/** The production port: the bootstrap door in this region and the verified release directory. */
export function bootstrapPortOf(opts: {
  region: string;
  account: string;
  partition: string;
  releaseDir: { release: LocalRelease; bytes?: ReleaseDirBytes } | null;
  journalDir?: string;
  loader?: SdkLoader;
  credentials?: CredentialSnapshot | undefined;
  /** The window's settle and renewal waits; absent, real time. */
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  /** Prints a deploy-role settle where no setup session shows it (the interactive walk). */
  settling?: (until: number) => void;
}): BootstrapPort | null {
  if (opts.releaseDir === null) return null;
  const aws = bootstrapAws({
    region: opts.region,
    credentials: opts.credentials,
    ...(opts.loader === undefined ? {} : { loader: opts.loader }),
  });
  const raw = callerWindowPort({
    aws,
    account: opts.account,
    partition: opts.partition,
    ...(opts.sleep === undefined ? {} : { sleep: opts.sleep }),
    ...(opts.now === undefined ? {} : { now: opts.now }),
    ...(opts.settling === undefined ? {} : { settling: opts.settling }),
  });
  return {
    aws,
    window: {
      ...raw,
      fuse: {
        ...raw.fuse,
        lock: raw.fuse.lock ?? lazyCallerFuseLock(aws, opts.account, opts.partition, opts.region),
        lockNow: raw.now,
        lockSleep: raw.sleep,
      },
      ...(opts.journalDir === undefined
        ? {}
        : {
            recordWrite: localWindowWrites(opts.journalDir, opts.account, opts.partition),
            closure: bootstrapWindowClosure({
              aws,
              directory: opts.journalDir,
              account: opts.account,
              partition: opts.partition,
            }),
          }),
    },
    region: opts.region,
    release: opts.releaseDir.release,
    ...(opts.releaseDir.bytes === undefined ? {} : { releaseProof: opts.releaseDir.bytes }),
    ...(opts.journalDir === undefined ? {} : { receipts: bootstrapChangeSetReceipts(opts.journalDir) }),
  };
}

/**
 * A bootstrap stack A02 cannot continue from, with why and the person's next step, read with the tree's own door; null
 * when A02 can run. `show`, `do` and the walk all stop on it, so the card never predicts what the act would refuse.
 */
export function a02Blocker(
  port: BootstrapPort,
  resumePlan?: string,
): Promise<{ code: string; detail: string; next: string[] } | null> {
  return bootstrapBlocker(port.aws, port.release.verified, port.region, port.window, port.receipts, resumePlan);
}

/** The deploy role A02's plan checks iam:PassRole for: the same generation the apply runs under (deployRoleGeneration). */
export async function a02DeployRoleSuffix(
  port: Pick<BootstrapPort, "aws" | "release">,
): Promise<{ ok: true; suffix: "V2" | undefined } | { ok: false; lines: string[] }> {
  try {
    return { ok: true, suffix: await plannedDeployRoleSuffix(port.aws, port.release) };
  } catch {
    return {
      ok: false,
      lines: [
        "A02 cannot start: the deploy role generation could not be read from wardensec-base and this release. Nothing was written.",
      ],
    };
  }
}

/** A settled stack can still have an unresolved deploy window from the last A02. */
export async function a02PendingClosure(port: BootstrapPort | null): Promise<string[] | null> {
  try {
    const held = await port?.window.closure?.pending();
    return held == null
      ? null
      : [`A02 cannot continue: ${held}.`, ...windowRecovery(windowDeployRoleName(port?.window ?? {}))];
  } catch {
    return [
      "A02 cannot continue: its deploy-window closure evidence is unreadable.",
      ...windowRecovery(windowDeployRoleName(port?.window ?? {})),
    ];
  }
}

export { startReleaseFoundationDrain } from "./bootstrap/index.js";
export {
  canResumeSealedClose,
  type SerialSetupApproval,
  setupHistoryReader,
  setupSerialWindow,
} from "./bootstrap/serial-window.js";

export type A02Values =
  | {
      ok: true;
      base: Record<string, string>;
      gate: Record<string, string>;
      boundaryOptions?: Record<string, string>;
      applierReservation?: "yes" | "no";
      principalArn: string;
      notes: string[];
    }
  | { ok: false; unread: string };

const ROLE_NAME = /^[A-Za-z0-9+=,.@_-]{1,64}$/;
const CALLER = /^arn:(aws(?:-[a-z]+)*):(iam|sts)::([0-9]{12}):(user|assumed-role)\/(.+)$/;
const ROLE_PATH = /^\/([A-Za-z0-9+=,.@_-]+\/)*$/;
const MAX_ROLE_PAGES = 20;

const ListRolesOut = z.object({
  Roles: z
    .array(z.object({ RoleName: z.string().optional(), Path: z.string().optional(), Arn: z.string().optional() }))
    .optional(),
  IsTruncated: z.boolean().optional(),
  Marker: z.string().optional(),
});
const ClusterOut = z.object({
  cluster: z
    .object({
      logging: z
        .object({
          clusterLogging: z
            .array(z.object({ enabled: z.boolean().optional(), types: z.array(z.string()).optional() }))
            .optional(),
        })
        .optional(),
      resourcesVpcConfig: z
        .object({ vpcId: z.string().optional(), clusterSecurityGroupId: z.string().optional() })
        .optional(),
    })
    .optional(),
});
const PrefixListsOut = z.object({
  PrefixLists: z
    .array(
      z.object({
        PrefixListId: z.string().optional(),
        PrefixListName: z.string().optional(),
        OwnerId: z.string().optional(),
      }),
    )
    .optional(),
});

export async function readRegionalS3PrefixList(aws: AwsCaller, region: string): Promise<string | null> {
  const name = `com.amazonaws.${region}.s3`;
  const lists = await callAllListed(
    aws,
    "ec2",
    "DescribeManagedPrefixLists",
    { Filters: [{ Name: "prefix-list-name", Values: [name] }] },
    PrefixListsOut,
    "PrefixLists",
  );
  const owned = (lists.PrefixLists ?? []).filter((list) => list.PrefixListName === name && list.OwnerId === "AWS");
  const id = owned.length === 1 ? owned[0]?.PrefixListId : undefined;
  return id && /^pl-[0-9a-f]{8,17}$/.test(id) ? id : null;
}

/** The installer trust shape picked from the caller, and the caller as aws:PrincipalArn. Pure; the path is read. */
export function installerTrustOf(
  callerArn: string,
  rolePath: string | null,
  secondInstallerArn?: string,
): { ok: true; base: Record<string, string>; principalArn: string; note: string } | { ok: false; unread: string } {
  const m = CALLER.exec(callerArn);
  if (m === null) return { ok: false, unread: "your session is not an IAM user or an assumed role" };
  const [, partition, , account, kind, rest] = m as unknown as [string, string, string, string, string, string];
  if (secondInstallerArn !== undefined && kind !== "user")
    return { ok: false, unread: "a second installer requires an IAM user caller with MFA" };
  if (kind === "user") {
    // A comma would create another principal in CloudFormation's list.
    if (m[2] !== "iam" || callerArn.includes(",")) return { ok: false, unread: "invalid installer user ARN" };
    const principals = secondInstallerArn === undefined ? callerArn : `${callerArn},${secondInstallerArn}`;
    if (
      secondInstallerArn !== undefined &&
      (partition !== "aws" ||
        !InstallerUserArn.safeParse(secondInstallerArn).success ||
        secondInstallerArn.split(":")[4] !== account ||
        secondInstallerArn.split("/").at(-1)?.toLowerCase() === rest.split("/").at(-1)?.toLowerCase() ||
        principals.length > 542)
    )
      return {
        ok: false,
        unread:
          "Name a distinct second IAM user in this account. The two installer ARNs and comma must fit in 542 characters.",
      };
    return {
      ok: true,
      base: { InstallerTrust: "iam-user-mfa", InstallerPrincipals: principals, PermissionSetName: "" },
      principalArn: callerArn,
      note:
        secondInstallerArn === undefined
          ? "the installer trust requires MFA for your IAM user"
          : `the installer trusts only ${callerArn} and ${secondInstallerArn} with MFA`,
    };
  }
  const roleName = rest.split("/")[0] ?? "";
  if (!ROLE_NAME.test(roleName)) return { ok: false, unread: "your session's role name is not a role name" };
  if (rolePath === null || !ROLE_PATH.test(rolePath)) {
    return { ok: false, unread: `the path of your role ${roleName} was not read` };
  }
  const roleArn = `arn:${partition}:iam::${account}:role${rolePath}${roleName}`;
  const sso = SSO_ROLE.exec(roleName);
  if (sso !== null) {
    return {
      ok: true,
      base: { InstallerTrust: "identity-center", InstallerPrincipals: "", PermissionSetName: sso[1] ?? "" },
      principalArn: roleArn,
      note: `the installer is a session of the permission set ${sso[1] ?? ""} (picked from your session)`,
    };
  }
  return {
    ok: true,
    base: { InstallerTrust: "role", InstallerPrincipals: roleArn, PermissionSetName: "" },
    principalArn: roleArn,
    note: `the installer is a session of your role ${roleName} (picked from your session)`,
  };
}

async function rolePathOf(aws: AwsCaller, roleName: string): Promise<string | null> {
  let marker: string | undefined;
  for (let page = 0; page < MAX_ROLE_PAGES; page++) {
    const out = await aws.call(
      "iam",
      "ListRoles",
      { MaxItems: 1000, ...(marker === undefined ? {} : { Marker: marker }) },
      ListRolesOut,
    );
    const hit = (out.Roles ?? []).find((r) => r.RoleName === roleName);
    if (hit !== undefined) return hit.Path ?? "/";
    if (out.IsTruncated !== true || out.Marker === undefined) return null;
    marker = out.Marker;
  }
  return null;
}

/** Whether a role with exactly this ARN exists in the account, read page by page; null when not read. */
async function roleExists(aws: AwsCaller, arn: string): Promise<boolean> {
  let marker: string | undefined;
  for (let page = 0; page < MAX_ROLE_PAGES; page++) {
    const out = await aws.call(
      "iam",
      "ListRoles",
      { MaxItems: 1000, ...(marker === undefined ? {} : { Marker: marker }) },
      ListRolesOut,
    );
    if ((out.Roles ?? []).some((r) => r.Arn === arn)) return true;
    if (out.IsTruncated !== true || out.Marker === undefined) return false;
    marker = out.Marker;
  }
  return false;
}

const tried = async <T>(f: () => Promise<T>): Promise<T | null> => {
  try {
    return await f();
  } catch (e) {
    if (e instanceof AwsCallError) return null;
    throw e;
  }
};

const InstallerUsers = z.object({
  Users: z.array(z.object({ Arn: z.string().min(1) })),
  IsTruncated: z.boolean(),
});

const differentTrust = {
  ok: false,
  unread:
    "The existing base stack has different installer trust. An account administrator must review it before setup can continue",
} as const;

/** A shared answers file can name the current caller only when the live stack already authorizes both users. */
export async function readInstallerTrust(
  aws: AwsCaller,
  callerArn: string,
  secondInstallerArn?: string,
  base?: Described | null,
) {
  if (secondInstallerArn !== undefined) {
    const held =
      base === undefined ? await describeOneStack(aws, STACK_NAMES.base, true, true).catch(() => undefined) : base;
    if (held === undefined) return { ok: false, unread: "the existing installer trust could not be read" } as const;
    let other = secondInstallerArn;
    let pair: string | undefined;
    if (held !== null) {
      const values = (key: string) => held.Parameters?.filter((p) => p.ParameterKey === key) ?? [];
      const modes = values("InstallerTrust");
      const lists = values("InstallerPrincipals");
      pair = lists[0]?.ParameterValue;
      const members = pair?.split(",") ?? [];
      if (
        held.StackName !== STACK_NAMES.base ||
        modes.length !== 1 ||
        modes[0]?.ParameterValue !== "iam-user-mfa" ||
        lists.length !== 1 ||
        members.length !== 2 ||
        !members.includes(callerArn) ||
        !members.includes(secondInstallerArn)
      )
        return differentTrust;
      const peer = members.find((member) => member !== callerArn);
      if (!peer) return differentTrust;
      other = peer;
    }
    const trust = installerTrustOf(callerArn, null, other);
    if (!trust.ok) return trust;
    try {
      const { Users } = await callAllListed(aws, "iam", "ListUsers", { MaxItems: 1000 }, InstallerUsers, "Users");
      if (!Users.some((user) => user.Arn === other))
        return {
          ok: false,
          unread: "the other installer user was not found in this account. Check the full IAM user ARN and path",
        } as const;
    } catch {
      return {
        ok: false,
        unread: "iam:ListUsers could not verify the other installer. Check read permissions and retry",
      } as const;
    }
    // Retain the stack's order so a takeover does not itself propose a parameter change.
    return { ...trust, base: pair === undefined ? trust.base : { ...trust.base, InstallerPrincipals: pair }, other };
  }
  const role = CALLER.exec(callerArn)?.[4] === "assumed-role" ? (CALLER.exec(callerArn)?.[5] ?? "") : "";
  const roleName = role.split("/")[0] ?? "";
  const path = roleName === "" ? null : await tried(() => rolePathOf(aws, roleName));
  return installerTrustOf(callerArn, path, secondInstallerArn);
}

/** What A02 reads of the answers on ECS: the owner's address and the operator roles; there is no cluster to name. */
export type EcsA02Answers = Pick<
  Answers,
  | "firstOperatorEmail"
  | "alertEmail"
  | "secondInstallerArn"
  | "operatorRoles"
  | "operatorPermissionSets"
  | "policyCheckRepository"
> &
  Partial<Pick<Answers, "whereDnsLives" | "zone" | "trailLogGroupName">>;

type A02Reads = { approvedNetwork?: ApprovedNetwork; defendLicensed?: boolean; installerMfaWindow?: number } & (
  | {
      aws: AwsCaller;
      typed?: Readonly<Record<string, string>>;
      /** A private subnet of the cluster, chosen the way A05 chooses the node group's (src/setup/resolve.ts). */
      privateSubnets(): Promise<string | null>;
      answers: Answers;
      orgId: string;
      region: string;
      callerArn: string;
    }
  | {
      /** ECS: there is no cluster to read, so the install service is made with no Kubernetes half (Hosting=ecs). */
      hosting: "ecs";
      forwardingOrgId?: string;
      aws: AwsCaller;
      typed?: Readonly<Record<string, string>>;
      answers: EcsA02Answers;
      region: string;
      callerArn: string;
    }
);

const NO_CLUSTER = { Hosting: "ecs", ClusterName: "", ClusterSecurityGroupId: "", VpcId: "", PrivateSubnetIds: "" };

/** Approval and apply both resolve these physical targets. A trail may share a name with a different log
 * group and a zone may belong to another account. Reading the same group and zone identities on both paths
 * lets the signed parameter comparison stop the install if the customer's configuration changes between them. */
export async function readFoundationTargets(
  d: {
    aws: AwsCaller;
    answers: Pick<EcsA02Answers, "zone" | "whereDnsLives" | "trailLogGroupName">;
    region: string;
    typed?: Readonly<Record<string, string>>;
  },
  account: string,
  auditGroup: string,
) {
  const publicZone = d.answers.zone?.toLowerCase() ?? "";
  const makeZone = publicZone !== "" && d.answers.whereDnsLives === "elsewhere";
  let existingZone = "";
  if (publicZone !== "" && d.answers.whereDnsLives === "route53-here") {
    const cut = await readClosestPublicZoneCut(d.aws, publicZone);
    if (cut.classification === "unread")
      return { ok: false as const, unread: "the existing public hosted zone was not verified" };
    if (cut.classification === "elsewhere") {
      return {
        ok: false as const,
        unread:
          cut.delegationState === "delegated-elsewhere" && cut.parentZone !== null
            ? `Route 53 zone ${cut.parentZone.name} (${cut.parentZone.id}) delegates ${cut.cutZone} outside this account`
            : "the existing public hosted zone was not verified",
      };
    }
    existingZone = cut.zoneId;
    if (!/^Z[A-Z0-9]+$/.test(existingZone))
      return { ok: false as const, unread: "the existing public hosted zone was not verified" };
  }
  const trails = await tried(() => d.aws.call("cloudtrail", "DescribeTrails", { includeShadowTrails: true }, Trails));
  if (trails === null)
    return {
      ok: false as const,
      unread: "Setup could not read the trail destinations with cloudtrail:DescribeTrails.",
    };
  const selectedTrail = d.typed?.TrailLogGroupName ?? d.answers.trailLogGroupName;
  const trail = chooseTrailGroup(trails.trailList, account, d.region, selectedTrail);
  if (trail && trail.group.length > 58)
    return { ok: false as const, unread: "The approved trail log group exceeds the hub’s 58-character name limit." };
  const selectedAudit = d.typed?.ClusterAuditLogGroup;
  if (selectedAudit !== undefined && selectedAudit !== "" && selectedAudit !== auditGroup)
    return {
      ok: false as const,
      unread: "The approved EKS audit group must match this cluster's active audit destination.",
    };
  let approvedTrail = "";
  let approvedAudit = "";
  try {
    if (trail !== null) approvedTrail = await verifiedMetricGroup(d.aws, account, d.region, trail.group);
    if (selectedAudit !== "" && auditGroup !== "")
      approvedAudit = await verifiedMetricGroup(d.aws, account, d.region, auditGroup);
  } catch (error) {
    return {
      ok: false as const,
      unread: error instanceof Error ? error.message : "Setup could not verify the approved metric-filter groups.",
    };
  }
  return {
    ok: true as const,
    base: {
      ConsoleHostname: consoleHostnameFor(publicZone),
      SigningHostname: signingHostnameFor(publicZone),
      ApprovedTrailLogGroupArn: approvedTrail,
      ApprovedEksAuditLogGroupArn: approvedAudit,
      PublicZoneName: makeZone ? publicZone : "",
      ExistingPublicZoneId: existingZone,
    },
  };
}

/** Both the preview and the write receive these settings. A value supplied by the administrator
 * must be present in the signed preview even when it overrides a CloudFormation parameter default. */
export function approvedBoundaryOptions(
  orgId: string,
  typed?: Readonly<Record<string, string>>,
): Record<string, string> {
  const options: Record<string, string> = { OrgId: orgId };
  for (const key of [
    "AuthorityGeneration",
    "FlowLogBucket",
    "FlowLogsSensor",
    "SpokeRoleName",
    "WitnessAccountId",
    "AgentModelArns",
    "AgentRoutedModelArns",
  ]) {
    const value = typed?.[key];
    if (value !== undefined) options[key] = value;
  }
  return options;
}

export async function readA02Values(d: A02Reads): Promise<A02Values> {
  const notes: string[] = [];
  const trust = await readInstallerTrust(d.aws, d.callerArn, d.answers.secondInstallerArn);
  if (!trust.ok) return trust;
  notes.push(trust.note);

  const chosen = await resolveOperatorRoles(
    d.aws,
    "other" in trust ? { ...d.answers, secondInstallerArn: trust.other } : d.answers,
    d.callerArn,
  );
  const peopleRoleProblem = iamUserPeopleRoleProblem(d.callerArn, chosen);
  if (peopleRoleProblem !== null) return { ok: false, unread: peopleRoleProblem };
  if (!chosen.ok) return { ok: false, unread: chosen.unread };

  let auditGroup = "";
  let clusterValues: Record<string, string> = NO_CLUSTER;
  if ("hosting" in d) notes.push("ECS hosting: no cluster is read, and the install service is made without one");
  else {
    const cluster = await tried(() => d.aws.call("eks", "DescribeCluster", { name: d.answers.cluster }, ClusterOut));
    if (cluster?.cluster?.logging?.clusterLogging?.some((row) => row.enabled && row.types?.includes("audit")))
      auditGroup = `/aws/eks/${d.answers.cluster}/cluster`;
    const vpc = cluster?.cluster?.resourcesVpcConfig?.vpcId ?? "";
    const sg = cluster?.cluster?.resourcesVpcConfig?.clusterSecurityGroupId ?? "";
    if (!/^vpc-[0-9a-f]{8,17}$/.test(vpc) || !/^sg-[0-9a-f]{8,17}$/.test(sg)) {
      return { ok: false, unread: `the VPC and cluster security group of ${d.answers.cluster} were not read` };
    }
    const subnet = (await d.privateSubnets()) ?? "";
    if (!/^subnet-[0-9a-f]{8,17}(,subnet-[0-9a-f]{8,17})*$/.test(subnet)) {
      return {
        ok: false,
        unread: `no private subnet of ${d.answers.cluster} was found for the install service's executor`,
      };
    }
    notes.push(
      `The administrator checks TCP 443 access from the install and removal functions’ security group to EKS API group ${sg}.`,
    );
    if (!subnet.includes(","))
      notes.push("Setup chooses one private subnet with a working NAT route for both install functions.");
    clusterValues = {
      ClusterName: d.answers.cluster,
      ClusterSecurityGroupId: sg,
      VpcId: vpc,
      PrivateSubnetIds: subnet,
    };
  }
  const prefixId = await tried(() => readRegionalS3PrefixList(d.aws, d.region));
  if (!prefixId) {
    return { ok: false, unread: "the region's AWS-owned S3 prefix list was not read" };
  }

  const orgId = "hosting" in d ? "" : d.orgId;
  notes.push(orgId === "" ? "the base is made for this account alone" : `organization ${orgId}`);

  const nodeRole = "hosting" in d ? "" : (d.answers.nodeRoleArn ?? "");
  if (nodeRole !== "") {
    const account = CALLER.exec(d.callerArn)?.[3] ?? "";
    if (nodeRole.split(":")[4] !== account) {
      return { ok: false, unread: `the node role ${nodeRole} is not in this account` };
    }
    const exists = await tried(() => roleExists(d.aws, nodeRole));
    if (exists !== true) {
      return {
        ok: false,
        unread: `the node role ${nodeRole} ${exists === false ? "does not exist" : "was not read"}`,
      };
    }
    notes.push(`the node group borrows ${nodeRole}; the base names it so the deploy role may pass it`);
  }

  const sbomSourceAccount = d.typed?.SbomAdminAccount || d.callerArn.split(":")[4] || "";
  if (!/^[0-9]{12}$/.test(sbomSourceAccount)) return { ok: false, unread: "the approved Inspector source account" };
  const targets = await readFoundationTargets(d, CALLER.exec(d.callerArn)?.[3] ?? "", auditGroup);
  if (!targets.ok) return targets;
  const boundaryOptions = approvedBoundaryOptions("hosting" in d ? (d.forwardingOrgId ?? "") : d.orgId, d.typed);
  if (!/^(0[1-9]|[1-9][0-9])$/.test(boundaryOptions.AuthorityGeneration ?? "01"))
    return { ok: false, unread: "The generation number must be between 01 and 99." };
  const roles = chosen.roles;
  const repo = d.answers.policyCheckRepository;
  const operatorSets =
    roles === "create"
      ? (d.answers.operatorPermissionSets ?? chosen.permissionSets ?? trust.base.PermissionSetName ?? "")
      : "";
  if (roles === "create" && trust.base.InstallerTrust !== "iam-user-mfa" && operatorSets === "") {
    return {
      ok: false,
      unread: `operatorPermissionSets is not set. ${operatorRoleGuidance().join(" ")}`,
    };
  }
  notes.push(chosen.note);
  notes.push(
    roles === "create"
      ? `wardensec-base makes the operator roles (${operatorSets === "*" ? "explicit account-wide Identity Center opt-in: every permission set in this account" : operatorSets === "" ? (d.answers.secondInstallerArn ? "both named IAM users with MFA" : "the named IAM user with MFA") : `Identity Center permission set(s): ${operatorSets}`})${repo === undefined ? "" : ` and the policy-check role for ${repo}`}`
      : "the operator roles already exist in this account; R4 reads them",
  );
  return {
    ok: true,
    principalArn: trust.principalArn,
    boundaryOptions,
    base: {
      ...trust.base,
      ...(d.approvedNetwork ? { ApprovedEksNetwork: JSON.stringify(d.approvedNetwork) } : {}),
      DefendProduct: d.defendLicensed ? "defend" : "watch",
      SbomSourceAccount: d.typed?.SbomExport === "yes" ? sbomSourceAccount : "",
      ...targets.base,
      ...(d.installerMfaWindow === undefined ? {} : { InstallerMfaWindow: String(d.installerMfaWindow) }),
      OrgId: orgId,
      NodeRoleArn: nodeRole,
      ...("hosting" in d ? {} : { InstallerClusterName: d.answers.cluster }),
      ...operatorRoleValues(d.answers, roles, operatorSets),
    },
    gate: {
      ...clusterValues,
      S3PrefixListId: prefixId,
      OwnerEmail: ownerEmailOf(d.answers),
      PagerEmail: alertEmailOf(d.answers),
      NodeRoleArn: nodeRole,
    },
    notes,
  };
}

export function operatorRoleValues(
  answers: EcsA02Answers,
  roles: "create" | "existing",
  resolvedSets?: string,
): Record<string, string> {
  const repo = answers.policyCheckRepository;
  return {
    OperatorRoles: roles,
    OperatorPermissionSets: roles === "create" ? (resolvedSets ?? answers.operatorPermissionSets ?? "") : "",
    PolicyCheckSubjects: roles === "create" && repo !== undefined ? `repo:${repo}:ref:refs/heads/main` : "",
    GitHubOidcProviderArn: "",
  };
}

/** Eight characters [a-z2-7] from eight random bytes: 256 is a multiple of 32, so each character is uniform. */
export function drawInstallId(drawBytes: (n: number) => Uint8Array): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  return [...drawBytes(8)].map((b) => alphabet[b & 31]).join("");
}

/**
 * R0b, A02's verifier: every bootstrap stack exists and settled, the release store with its bootstrap removed, and the
 * deploy role's policies and the release store holding the base's values. Setup's own door.
 */
export async function readBootstrapRow(
  aws: AwsCaller,
  now: Date,
  // The stored release: when given, the row also says whether the gate runs its code.
  release?: VerifiedRelease,
): Promise<ActResult> {
  const observedAt = now.toISOString();
  try {
    const read = await bootstrapSettled(
      aws,
      release?.text.files.some(({ name }) => name === `${APPLIER_STACK}.zip`),
    );
    // The gate's zip against the stored release's, from its parameters; unread, the row says so.
    let behind: string | null = null;
    if (read.settled && release !== undefined) {
      try {
        behind = gateBehindLine(await readGateCode(aws, release, false), release.text.release);
      } catch (e) {
        const code = e instanceof AwsCallError && /^[A-Za-z0-9.]{1,64}$/.test(e.code) ? e.code : "an error";
        behind = `The install service's code was not read (${code}).`;
      }
    }
    return read.settled
      ? {
          id: BOOTSTRAP_ROW,
          status: "done",
          summary: `wardensec-base, wardensec-base-deploy, wardensec-release and wardensec-gate exist and have settled, the deploy role's policies and the release store hold the base's values, and the release store names no bootstrap session.${behind === null ? "" : ` ${behind}`}`,
          evidence: [],
          observedAt,
        }
      : {
          id: BOOTSTRAP_ROW,
          status: "needs_you",
          summary: `${read.missing.join(" and ")} ${read.missing.length === 1 ? "does" : "do"} not exist yet, has not settled, still names the bootstrap session, or does not hold the base's values.`,
          evidence: [],
          observedAt,
        };
  } catch (e) {
    return {
      id: BOOTSTRAP_ROW,
      status: "waiting",
      summary: `${BOOTSTRAP_ROW} could not read your stacks${e instanceof AwsCallError ? `: ${e.service}:${e.action} ${failedWith(e)}` : ""}. Nothing is claimed.`,
      evidence: [],
      observedAt,
      retryAfterSec: 300,
    };
  }
}

/** What happened, in the walk's words. */
export function a02Lines(out: A02Result, hosting: "eks" | "ecs" = "eks"): string[] {
  const lines = out.steps.map((s) =>
    "stack" in s
      ? `  ${s.stack}: ${s.state === "created" ? "created" : s.state === "updated" ? "updated to the base's values" : "already created by this release"}`
      : "deleted" in s
        ? `  ${s.deleted}: deleted (this release's own create had failed)`
        : "seal" in s
          ? `  ${s.seal}: ${s.state === "removed" ? "your session removed" : "your session already removed"}; only the installer may put release files (sha256/, stock/, releases/); Gate alone writes index/ and gate/, and door/ has its own single writer`
          : `  ${"zip" in s ? s.zip : s.template}: ${s.state === "put" ? "put" : "already there, the same object"}${"template" in s ? " (the install service's template, which CloudFormation reads from the release bucket)" : ""}`,
  );
  if (out.state === "done") {
    return [
      ...lines,
      ...out.gateVersions.map(({ name, version }) =>
        version === null
          ? `  ${name}: published version unread. Check the wardensec-gate stack outputs.`
          : `  ${name}: published version ${version}.`,
      ),
      ...(out.gateVersions.some(({ version }) => version !== null && version !== "1")
        ? ["Lambda continues the version sequence for each fixed function name even after deletion."]
        : []),
      `A02 is done: install ${out.installId}, release bucket ${out.releaseBucket}.`,
      `Unsigned setup access ends when ${hosting === "ecs" ? "A11e" : "A11"} closes the marker or 72 hours after the gate stack was created, whichever comes first. Use an approved setup session to close the marker.`,
      "Continue as the installer: a session of the Wardensec-Installer role the base made.",
    ];
  }
  if (out.state === "not_executed")
    return [...lines, `Nothing was executed for ${out.stack}. A02 stopped.`, ...(out.cleanup ?? [])];
  const stopped =
    out.code === "BOOTSTRAP_CHANGE_SET_FAILED" ? out.detail.replace(/\.+$/, "") : `${out.code}. ${out.detail}`;
  return [...lines, `A02 stopped: ${stopped.replace(/\.+$/, "")}.`, ...(out.next ?? [])];
}

/**
 * Everything A02 changes in AWS, in its order, from the values read and the verified release alone: what `setup show`
 * prints and what an approval by hash binds. Nothing here reads or writes.
 */
export function a02Plan(
  release: LocalRelease["verified"],
  values: Extract<A02Values, { ok: true }>,
  disclosure?: {
    release: LocalRelease;
    region: string;
    account: string;
    partition: string;
    long?: boolean;
    /** The deploy-role generation read from the standing base (a02DeployRoleSuffix); absent before any base read. */
    generation?: "V2" | "legacy";
  },
):
  | {
      ok: true;
      changes: Record<string, JsonValue>;
      lines: string[];
      inventory: string[];
      resourceIds: string[];
      defaultBusRules: number;
    }
  | { ok: false; unread: string } {
  const line = (name: string) => release.text.files.find((f) => f.name === name);
  const baseT = line("wardensec-base.yaml");
  const signInT = line(`${SIGN_IN_STACK}.yaml`);
  const boundariesT = line(`${BOUNDARIES_STACK}.yaml`);
  const deployFile = bootstrapTemplateFile(BASE_DEPLOY_STACK, values.gate.Hosting);
  const deployT = line(deployFile);
  const storeT = line(`${RELEASE_STACK}.yaml`);
  const gateT = line(GATE_TEMPLATE);
  const zip = line(GATE_ZIP);
  const applierZip = line(`${APPLIER_STACK}.zip`);
  const applierT = line(`${APPLIER_STACK}.yaml`);
  if (
    baseT === undefined ||
    signInT === undefined ||
    boundariesT === undefined ||
    deployT === undefined ||
    storeT === undefined ||
    gateT === undefined ||
    zip === undefined
  ) {
    return { ok: false, unread: "this release lists no bootstrap template or gate zip" };
  }
  if (applierZip !== undefined && applierT === undefined)
    return { ok: false, unread: "this release lists no administrator applier template" };
  const reservation = values.applierReservation;
  if (applierZip !== undefined && reservation === undefined)
    return { ok: false, unread: "the approved setup plan must name the applier's concurrency reservation" };
  let carried: Buffer | null = null;
  const carrier = disclosure?.release.read(storeT.name);
  if (carrier) {
    try {
      carried = verifiedReleaseFoundation(carrier, release);
    } catch {
      return { ok: false, unread: "the administrator's release foundation template is unreadable" };
    }
  }
  // The apply's rule (deployRoleGeneration): a standing legacy base keeps the classic store and role even when this
  // release carries the foundation, so the plan, its role and its parameters say the same.
  const serialPlan = disclosure?.generation === undefined ? carried !== null : disclosure.generation === "V2";
  const freshFoundation = serialPlan ? carried : null;
  const deployRole = `${DEPLOY_ROLE_NAME}${serialPlan ? "V2" : ""}`;
  const roleValues: Record<string, string> = serialPlan ? { DeployRoleSuffix: "V2" } : {};
  const applier =
    applierZip !== undefined && applierT !== undefined && reservation !== undefined
      ? {
          file: applierT,
          zip_sha256: applierZip.sha256,
          values: {
            DeploymentCustodianArn: values.principalArn,
            ApplierZipSha256: applierZip.sha256,
            Hosting: values.gate.Hosting ?? "eks",
            ApplierReserveConcurrency: reservation,
          },
        }
      : null;
  const base: Record<string, string> = { ...values.base };
  const store: Record<string, string> = {
    BootstrapPrincipalArn: serialPlan ? "" : values.principalArn,
    GateZipSha256: zip.sha256,
    GateTemplateSha256: gateT.sha256,
  };
  const gate: Record<string, string> = {
    ...values.gate,
    GateBootstrap: "yes",
    GateZipKey: "stock",
    GateZipSha256: zip.sha256,
  };
  const stackInputs = [
    { file: baseT, values: { ...base, Hosting: values.gate.Hosting ?? "eks" } },
    {
      file: signInT,
      values: {
        ConsoleHostname: base.ConsoleHostname ?? "",
        OperatorRoles: base.OperatorRoles ?? "create",
        OperatorPermissionSets: base.OperatorPermissionSets ?? "",
        ...signInHosting(values.gate.Hosting ?? "eks", values.gate.ClusterName),
      },
    },
    {
      file: boundariesT,
      values: {
        DefendProduct: base.DefendProduct ?? "watch",
        Hosting: values.gate.Hosting ?? "eks",
        OrgId: base.OrgId ?? "",
        AgentModelArns: "",
        AgentRoutedModelArns: "",
        ...values.boundaryOptions,
      },
    },
    { file: deployT, values: { NodeRoleArn: base.NodeRoleArn ?? "" } },
    { file: storeT, values: { ...store, NodeRoleArn: base.NodeRoleArn ?? "", Retiring: "no" } },
    ...(applier === null ? [] : [applier]),
    { file: gateT, values: gate },
  ];
  let packedNetwork: Record<string, string> | null = null;
  if (disclosure && values.gate.Hosting !== "ecs") {
    const bytes = disclosure.release.read(deployFile);
    if (bytes) {
      const limits = networkCapacity(bytes);
      if (limits) {
        if (!base.ApprovedEksNetwork)
          return { ok: false, unread: "The exact EKS network must be read before approval." };
        const packed = packApprovedNetwork(
          storedNetwork(base.ApprovedEksNetwork),
          disclosure.account,
          disclosure.region,
          limits,
        );
        if (!packed.ok) return { ok: false, unread: packed.detail };
        packedNetwork = packed.parameters;
      }
    }
  }
  const inventory: string[] = [];
  const resourceIds: string[] = [];
  const resources: Record<string, JsonValue> = {};
  let defaultBusRules = 0;
  const tagCoverage: StackTagCoverage[] = [];
  if (disclosure !== undefined) {
    if (freshFoundation) {
      const foundation = templateResources(
        freshFoundation,
        {
          ReleaseCustodyStage: "admit",
          InstallId: "abcd2345",
          SetupCustodianArn: values.principalArn,
          GateZipSha256: zip.sha256,
          GateTemplateSha256: gateT.sha256,
        },
        disclosure,
      );
      resources[`${RELEASE_FOUNDATION_STACK}.yaml`] = foundation.map((row) => ({ ...row }));
      defaultBusRules += foundation.filter(usesDefaultEventBus).length;
      resourceIds.push(...foundation.map((row) => `${RELEASE_FOUNDATION_STACK}/${row.logicalId}`));
      inventory.push(`CREATES in ${RELEASE_FOUNDATION_STACK} (${foundation.length})`, ...resourceLines(foundation));
    }
    for (const input of stackInputs) {
      const file = input.file;
      const bytes = disclosure.release.read(file.name);
      if (bytes === null || bytes.length !== file.bytes || sha256Hex(bytes) !== file.sha256)
        return { ok: false, unread: `${file.name} differs from the verified release` };
      try {
        const previewValues =
          serialPlan && input.file.name === baseT.name
            ? { ...input.values, DeployJournalVersion: "approved-initial-version" }
            : file.name === applierT?.name
              ? { ...input.values, ...roleValues, ApplierZipVersion: "approved-archive-version" }
              : serialPlan && [storeT.name, gateT.name, boundariesT.name].includes(file.name)
                ? { ...input.values, ...roleValues }
                : input.values;
        const active = templateResources(bytes, previewValues, disclosure);
        defaultBusRules += active.filter(usesDefaultEventBus).length;
        resources[file.name] = active.map((r) => ({ ...r }));
        const stack = file.name.slice(0, -5);
        tagCoverage.push(templateTagCoverage(stack, bytes, active));
        resourceIds.push(...active.map((r) => `${stack}/${r.logicalId}`));
        const lines = resourceLines(active);
        if (active.some((r) => r.logicalId === "SbomKey")) inventory.push(SBOM_KEY_DISCLOSURE);
        if (active.some((r) => r.logicalId === "UserPool"))
          inventory.push(
            "After the base settles, the administrator enables and verifies sign-in pool deletion protection.",
          );
        if (active.some((r) => r.logicalId === "PublicZone"))
          inventory.push(
            `After the base settles, the administrator sets the created public zone's apex NS TTL to ${DELEGATION_TTL_SECONDS} seconds and verifies readback.`,
          );
        if (active.some((r) => r.logicalId === "ConfirmKey"))
          inventory.push("The Defend verifier uses the licensed confirmation key.");
        if (active.some((r) => r.logicalId === "ScannerPodIdentity")) inventory.push(...POD_IDENTITY_INVENTORY);

        const foundation = new Set(
          resourceLines(active.filter(({ type }) => type === "AWS::EC2::VPC" || type === "AWS::Route53::HostedZone")),
        );
        const shown = disclosure.long
          ? lines
          : [...foundation, ...lines.filter((line) => !foundation.has(line))].slice(0, 6);
        inventory.push(
          `CREATES in ${file.name.slice(0, -5)} (${active.length})`,
          ...shown,
          ...(shown.length === lines.length
            ? []
            : [`  … ${lines.length - shown.length} more. Run with --long for the full list.`]),
        );
        if (file.name === applierT?.name)
          inventory.push(
            "wardensec-applier is made in two change sets from the same signed template: the second adds ApplierFunction and FuseClockFunction once the signed code archive is stored.",
          );
        const affected = existingTargets(active);
        if (affected.length > 0) inventory.push("MODIFIES existing resources", ...resourceLines(affected));
        const quota = quotaUse(active);
        if (quota.length > 0) inventory.push(`${stack} uses shared account quotas for ${quota.join(", ")}.`);
      } catch {
        return { ok: false, unread: `${file.name} resources could not be determined` };
      }
    }
    inventory.push(...tagCoverageLines(tagCoverage));
  }
  const key = gateZipKey(zip.sha256);
  const templateKey = gateZipKey(gateT.sha256);
  const rows = (p: Readonly<Record<string, string>>) =>
    Object.keys(p)
      .sort()
      .map((k) => `       ${k.padEnd(26)} ${p[k] === "" ? "(empty)" : p[k]}`);
  return {
    ok: true,
    changes: {
      ...(freshFoundation
        ? {
            release_foundation: {
              stack: RELEASE_FOUNDATION_STACK,
              template_sha256: sha256Hex(freshFoundation),
              on: "fresh base creation",
              administrator: values.principalArn,
              first: "conditional deployment journal before the base role",
            },
          }
        : {}),
      base: { stack: "wardensec-base", template_sha256: baseT.sha256, parameters: base },
      sign_in: {
        stack: SIGN_IN_STACK,
        template_sha256: signInT.sha256,
        from_base: ["InstallId", "ConsoleHostname", "EdgeClientId", "EdgeUserPoolId", "EdgeDomain", "LedgerKeyArn"],
        parameters: signInHosting(values.gate.Hosting ?? "eks", values.gate.ClusterName),
      },
      boundaries: {
        stack: BOUNDARIES_STACK,
        template_sha256: boundariesT.sha256,
        parameters: { ...(values.boundaryOptions ?? {}), ...roleValues },
      },
      base_deploy: {
        stack: BASE_DEPLOY_STACK,
        template_file: deployFile,
        ...(packedNetwork ? { approved_network: packedNetwork } : {}),
        template_sha256: deployT.sha256,
        parameters: "verified base outputs for the VPC, public zone and role, plus the approved log groups",
      },
      release_store: {
        stack: RELEASE_STACK,
        template_sha256: storeT.sha256,
        role: deployRole,
        parameters: { ...store, ...roleValues },
        from_base: "InstallId and NodeRoleArn",
      },
      ...(applier === null
        ? {}
        : {
            applier: {
              stack: APPLIER_STACK,
              template_sha256: applier.file.sha256,
              zip_sha256: applier.zip_sha256,
              reserve_concurrency: applier.values.ApplierReserveConcurrency,
            },
          }),
      zip: { key, sha256: zip.sha256 },
      template: { key: templateKey, sha256: gateT.sha256 },
      gate: {
        stack: "wardensec-gate",
        template_sha256: gateT.sha256,
        role: deployRole,
        parameters: { ...gate, ...roleValues },
      },
      seal: freshFoundation
        ? { stack: RELEASE_FOUNDATION_STACK, changes: "verified bucket custody after role readback and after stocking" }
        : { stack: RELEASE_STACK, empties: "BootstrapPrincipalArn", role: deployRole },
      ...(disclosure === undefined ? {} : { resources }),
    },
    inventory,
    resourceIds,
    defaultBusRules,
    lines: [
      ONE_INSTALL_SENTENCE,
      ...inventory,
      "A02 makes these changes in AWS with your own session, in this order. Each stack is a CloudFormation change set",
      "from this release's own template bytes, and AWS's change list for it is printed before it executes:",
      ...(freshFoundation
        ? [
            `     Create ${RELEASE_FOUNDATION_STACK} and verify the conditional deployment journal before the base deploy role.`,
            "     Bind the role ID to that journal and seal bucket custody before creating the repository stack.",
          ]
        : []),
      `  1. create stack wardensec-base from wardensec-base.yaml sha256 ${baseT.sha256}, with`,
      `       ${"InstallId".padEnd(26)} eight characters [a-z2-7] drawn when A02 runs, or read back from the base`,
      ...rows(base),
      `     Create ${SIGN_IN_STACK} with the verified pool and client: ${signInT.name} sha256 ${signInT.sha256}`,
      ...(values.gate.Hosting === "ecs"
        ? []
        : [
            `     and, in cluster ${values.gate.ClusterName ?? ""}, the scanner's and the console's Pod Identity associations`,
          ]),
      `     Create ${BOUNDARIES_STACK} with the verified firewall: ${boundariesT.name} sha256 ${boundariesT.sha256}`,
      `  2. create stack ${BASE_DEPLOY_STACK} from ${deployFile} sha256 ${deployT.sha256} (the deploy role's`,
      "     policies), with the base's InstallId and NodeRoleArn; an existing one is updated to the base's values only",
      ...(values.gate.Hosting === "ecs"
        ? []
        : [
            "     Warden's deploy role may add its own three tags to this cluster, but",
            "     it cannot change or remove any tag you set.",
          ]),
      ...(freshFoundation
        ? [
            `  3. create the repositories in ${RELEASE_STACK} from its signed template under ${deployRole}.`,
            ...rows({ ...store, BootstrapPrincipalArn: "" }),
            `  4. put ${GATE_ZIP} at ${key} and ${GATE_TEMPLATE} at ${templateKey} in the foundation bucket, add-only.`,
          ]
        : [
            `  3. create stack ${RELEASE_STACK} from ${RELEASE_STACK}.yaml sha256 ${storeT.sha256} (the release bucket and`,
            "     repositories), under the base's Wardensec-Deploy role inside a deploy window, with the base's InstallId and",
            "     NodeRoleArn, and",
            ...rows(store),
            `  4. put ${GATE_ZIP} at ${key} and ${GATE_TEMPLATE} at ${templateKey} in the release bucket ${RELEASE_STACK}`,
            "     makes, add-only",
          ]),
      ...(applier === null
        ? []
        : [
            `     Create ${APPLIER_STACK} from ${applier.file.name} sha256 ${applier.file.sha256} using verified archive sha256 ${applier.zip_sha256}.`,
            `     Reserve two Lambda executions (one each for the deployment applier and fuse clock): ${applier.values.ApplierReserveConcurrency}.`,
          ]),
      `  5. create stack wardensec-gate from ${GATE_TEMPLATE} sha256 ${gateT.sha256}, read by CloudFormation from the`,
      `     release bucket and refused unless it is the release's, under the base's ${deployRole} role inside a`,
      "     deploy window, with",
      `       ${"InstallId".padEnd(26)} the base's`,
      `       ${"ReleaseBucket".padEnd(26)} the release store's ReleaseBucketName`,
      `       ${"GateZipVersion".padEnd(26)} the object version S3 returns for that put`,
      ...rows(gate),
      ...(gate.Hosting === "ecs" ? [] : [`     ${EKS_BOOTSTRAP_ACCESS}`]),
      `     If the change list creates an image cache rule, AWS creates ${ECR_SERVICE_LINKED_ROLE} unless the role already exists.`,
      ...(freshFoundation
        ? [`  6. Update ${RELEASE_FOUNDATION_STACK} to stocked custody, then read back the bucket policy.`]
        : [
            `  6. update ${RELEASE_STACK}: BootstrapPrincipalArn emptied and every other value as it stands, run by`,
            "     CloudFormation as Wardensec-Deploy inside a deploy window, refused unless AWS's change list is exactly",
            "     ReleaseBucketPolicy, modified in place",
          ]),
      "The administrator creates and owns the trail forwarder permissions boundary.",
      ...deployTaggingReach(values.gate.Hosting === "ecs" ? "ecs" : "eks"),
      "Activate the wardensec:install cost allocation tag in Billing and Cost Management so the footprint page reconciles the estimate with billed cost.",
      "A stack this release's A02 already created is read back and kept, and brought to the base's values only.",
      "wardensec-base and wardensec-base-deploy never run as Wardensec-Deploy: every later change to them is yours.",
    ],
  };
}

export interface WalkA02Deps {
  /** ECS: the gate is made with no Kubernetes half; the words say so. */
  hosting?: "ecs";
  checkPlacement?: () => Promise<readonly string[] | null>;
  port: BootstrapPort;
  values: Extract<A02Values, { ok: true }>;
  account: string;
  sessionAuth?: SessionAuth;
  ask(question: string): Promise<string>;
  recordChanges?(stack: string, logicalIds: readonly string[]): void;
  say(lines: readonly string[]): void;
  drawBytes(n: number): Uint8Array;
  /** The install id drawn before approval for the cluster access manifest; A02 draws one only without it. */
  plannedInstallId?: string;
  dnsChanges?: DnsChangeJournal;
  walk?: BootstrapWalk;
  serialApproval?: import("./bootstrap/serial-window.js").SerialSetupApproval;
  heldSession?: import("./held-session.js").SetupHeldSession;
  /** The line that resumes the approved plan, named after an administrator's remedy. */
  resume?: string;
  read?: AwsCaller;
  onDnsHandoff?: (lines: readonly string[]) => void;
  sleep(ms: number): Promise<void>;
}

// Resource types that attach to something you already own: EKS access entries always target your cluster; security-group
// rules and routes only when their template target is a customer resource, not one this stack creates.
const ALWAYS_SHARED: Readonly<Record<string, string>> = {
  "AWS::EKS::AccessEntry": "who can reach your existing EKS cluster",
};
const TARGET_SHARED: Readonly<Record<string, string>> = {
  "AWS::EC2::SecurityGroupIngress": "the rules of an existing security group",
  "AWS::EC2::SecurityGroupEgress": "the rules of an existing security group",
  "AWS::EC2::Route": "an existing route table",
};

/** One row of AWS's change list, naming the existing resource it changes when it changes one. */
export function changeListRow(
  r: { action: string; logicalId: string; resourceType: string },
  existing?: ReadonlySet<string>,
): string {
  const shared =
    ALWAYS_SHARED[r.resourceType] ?? (existing?.has(r.logicalId) ? TARGET_SHARED[r.resourceType] : undefined);
  return `  ${r.action} ${r.logicalId} (${r.resourceType})${shared === undefined ? "" : ` · changes ${shared}`}`;
}

function existingChangeIds(d: WalkA02Deps, stack: string): ReadonlySet<string> {
  const params =
    stack === "wardensec-base"
      ? d.values.base
      : stack === "wardensec-gate"
        ? d.values.gate
        : stack === BOUNDARIES_STACK
          ? (d.values.boundaryOptions ?? {})
          : {};
  try {
    const bytes = d.port.release.read(`${stack}.yaml`);
    if (bytes === null) return new Set();
    const rows = templateResources(bytes, params, { region: d.port.region, account: d.account, partition: "aws" });
    return new Set(existingTargets(rows).map((row) => row.logicalId));
  } catch {
    return new Set();
  }
}

/** Runs A02 at the keyboard: each change list is printed and executes only on the typed act id. */
export async function walkA02(d: WalkA02Deps): Promise<A02Result> {
  const refusal = await d.checkPlacement?.();
  if (refusal != null) {
    d.say(refusal);
    return {
      state: "refused",
      steps: [],
      code: raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
      detail: refusal.join(" "),
    };
  }
  let foundationApproved = false;
  const out = await runA02(
    {
      aws: d.port.aws,
      ...(d.port.ledgerAliasExists ? { ledgerAliasExists: d.port.ledgerAliasExists } : {}),
      dnsChanges: d.dnsChanges,
      ...(d.walk === undefined ? {} : { walk: d.walk }),
      heldSession: d.heldSession,
      ...(d.serialApproval === undefined ? {} : { serialApproval: d.serialApproval }),
      ...(d.port.receipts === undefined ? {} : { receipts: d.port.receipts }),
      ...(d.port.proposalReads === undefined ? {} : { proposalReads: d.port.proposalReads }),
      ...(d.resume === undefined ? {} : { resume: d.resume }),
      window: d.port.window,
      region: d.port.region,
      sleep: d.sleep,
      beforeGate: async (install) => {
        d.say([
          `${d.hosting === "ecs" ? "ECS" : "EKS"} foundations for ${install} are created. Stop here to remove an empty foundation with warden uninstall.`,
        ]);
        return (await d.ask("Type A02 to continue to the install service, anything else to stop: ")).trim() === "A02";
      },
      confirm: async (c) => {
        d.say([
          "",
          ...(c.remove !== undefined
            ? [
                `${c.stack} is ${c.remove.status}: this release's A02 created it and the create failed. A02 deletes it as Wardensec-Deploy inside a deploy window, then creates it again.`,
              ]
            : [
                c.protectPool
                  ? c.publicZoneName
                    ? `If needed, enable deletion protection on the sign-in pool and set the apex NS TTL for ${c.publicZoneName} to ${DELEGATION_TTL_SECONDS} seconds.`
                    : "Enable deletion protection on the verified sign-in pool."
                  : `AWS's change list for ${c.stack}:`,
                ...(() => {
                  const existing = existingChangeIds(d, c.stack);
                  return c.rows.map((row) => changeListRow(row, existing));
                })(),
              ]),
          ...(c.template === undefined
            ? []
            : [
                `  ${c.template.file}: CloudFormation read it from the release bucket (${c.template.key}, version ${c.template.version}); its sha256 is the verified file's.`,
              ]),
        ]);
        const foundation =
          (c.stack === "wardensec-base" || c.stack === BOUNDARIES_STACK || c.stack === SIGN_IN_STACK) &&
          !c.follow &&
          c.remove === undefined &&
          !c.removal;
        if (foundation && !foundationApproved) {
          if (c.stack === "wardensec-base" && !c.protectPool)
            d.say([
              `After the base settles, this administrator session enables deletion protection on the sign-in pool and sets any created public zone's apex NS TTL to ${DELEGATION_TTL_SECONDS} seconds, then reads them back.`,
            ]);
          for (const file of ["wardensec-base.yaml", `${SIGN_IN_STACK}.yaml`, `${BOUNDARIES_STACK}.yaml`]) {
            const signed = d.port.release.verified.text.files.find((entry) => entry.name === file);
            if (signed === undefined) return false;
            d.say([`${file} sha256 ${signed.sha256}`]);
          }
        }
        const typed =
          foundation && foundationApproved
            ? "A02"
            : (
                await d.ask(
                  c.protectPool
                    ? "Type A02 to approve these changes, anything else to stop: "
                    : foundation
                      ? "Type A02 to create the administrator base and workload boundaries, anything else to stop: "
                      : c.removal === true
                        ? `Type A02 to remove your session from ${c.stack}, anything else to stop: `
                        : c.remove !== undefined
                          ? `Type A02 to delete ${c.stack}, anything else to stop: `
                          : c.follow === true
                            ? `Type A02 to update ${c.stack} to the base's values, anything else to stop: `
                            : `Type A02 to create ${c.stack}, anything else to stop: `,
                )
              ).trim();
        if (typed !== "A02") return false;
        if (foundation) foundationApproved = true;
        const refusal = await d.checkPlacement?.();
        if (refusal == null) {
          d.recordChanges?.(
            c.stack,
            c.rows.map((r) => r.logicalId),
          );
          return true;
        }
        d.say(refusal);
        return false;
      },
    },
    {
      release: d.port.release.verified,
      ...(d.port.releaseProof === undefined ? {} : { releaseProof: d.port.releaseProof }),
      read: (name) => d.port.release.read(name),
      account: d.account,
      principalArn: d.values.principalArn,
      ...(d.values.applierReservation === undefined ? {} : { applierReservation: d.values.applierReservation }),
      ...(d.sessionAuth === undefined ? {} : { sessionAuth: d.sessionAuth }),
      passRoleEvidence: ({ detail }) => d.say([detail]),
      base: d.values.base,
      ...(d.values.boundaryOptions ? { boundaryOptions: d.values.boundaryOptions } : {}),
      gate: d.values.gate,
      drawInstallId: () => d.plannedInstallId ?? drawInstallId(d.drawBytes),
    },
  );
  d.say(a02Lines(out, d.hosting ?? "eks"));
  const publicZone = d.values.base.PublicZoneName?.trim() ?? "";
  if (out.state === "done" && publicZone !== "" && out.createdZoneId && d.read) {
    const handoff = await readA02DnsHandoff({ aws: d.read, domain: publicZone, zoneId: out.createdZoneId });
    (d.onDnsHandoff ?? d.say)(handoff.lines);
  }
  return out;
}

// ECS A02 is the bootstrap tree EKS runs (runA02): the base, the deploy role's policies, the release store, then the
// one install service, wardensec-gate, made with Hosting=ecs and no cluster values, so it has no Kubernetes half. No
// second install service and no closer of its own: the gate's hourly sweep closes deploy windows on ECS as on EKS, and
// warden uninstall removes what this made.

export interface EcsA02Deps {
  forwardingOrgId?: string;
  defendLicensed?: boolean;
  typed?: Readonly<Record<string, string>>;
  readonly port: BootstrapPort;
  /** Setup's own door, for the reads A02 is given (src/setup/a02.ts readA02Values). */
  readonly read: AwsCaller;
  readonly answers: EcsA02Answers;
  readonly account: string;
  readonly callerArn: string;
  readonly sessionAuth?: SessionAuth;
  readonly installerMfaWindow?: number;
  readonly approvedEksReadersSha256?: string;
}

export type EcsA02Ready =
  | {
      readonly ok: true;
      readonly values: Extract<A02Values, { ok: true }>;
      readonly sha: string;
      readonly changes: Record<string, JsonValue>;
      readonly lines: string[];
    }
  | { readonly ok: false; readonly lines: string[] };

/** What ECS A02 would change and the hash an approval binds; it reads and writes nothing else. */
export async function ecsA02Ready(
  d: EcsA02Deps,
  long = false,
  approved?: Extract<A02Values, { ok: true }>,
  resumePlan?: string,
): Promise<EcsA02Ready> {
  const values =
    approved ??
    (await readA02Values({
      defendLicensed: d.defendLicensed,
      hosting: "ecs",
      forwardingOrgId: d.forwardingOrgId ?? "",
      ...(d.typed ? { typed: d.typed } : {}),
      aws: d.read,
      answers: d.answers,
      region: d.port.region,
      callerArn: d.callerArn,
      ...(d.installerMfaWindow === undefined ? {} : { installerMfaWindow: d.installerMfaWindow }),
    }));
  if (!values.ok) return { ok: false, lines: [`A02 cannot start: ${values.unread}. Nothing was written.`] };
  if (!approved && d.approvedEksReadersSha256) values.gate.ApprovedEksReadersSha256 = d.approvedEksReadersSha256;
  const blocked = await a02Blocker(d.port, resumePlan);
  if (blocked !== null)
    return { ok: false, lines: [`A02 cannot run (${blocked.code}): ${blocked.detail}.`, ...blocked.next] };
  const suffix = await a02DeployRoleSuffix(d.port);
  if (!suffix.ok) return { ok: false, lines: suffix.lines };
  const pass = await eksPassRoleEvidence(d.port.aws, values.principalArn, d.account, d.sessionAuth, suffix.suffix);
  if (pass.state === "denied") return { ok: false, lines: [`A02 cannot run: ${pass.detail}`] };
  const verified = d.port.release.verified;
  if (verified.manifest.files[`${APPLIER_STACK}.zip`] !== undefined) {
    const reservation = await readApplierReservation(d.port.aws);
    if (reservation === null) return { ok: false, lines: [APPLIER_QUOTA_UNREAD] };
    if (approved && reservation !== approved.applierReservation)
      return {
        ok: false,
        lines: [
          formatSetupRefusal(
            "GO_PREFLIGHT_CHANGED",
            "APPROVED",
            "Lambda concurrency no longer covers the approved A02 reservation.",
          ),
        ],
      };
    if (!approved) values.applierReservation = reservation;
  }
  const plan = a02Plan(verified, values, {
    release: d.port.release,
    region: d.port.region,
    account: d.account,
    partition: "aws",
    long,
    generation: suffix.suffix === "V2" ? "V2" : "legacy",
  });
  if (!plan.ok) return { ok: false, lines: [`A02 cannot start: ${plan.unread}. Nothing was written.`] };
  const changes = { hosting: "ecs", ...plan.changes };
  const sha = performedPlanSha256({
    act: "A02",
    release_sha256: verified.release_sha256,
    account: d.account,
    region: d.port.region,
    changes,
    watch_scope: "this-account",
    organization_id: "",
  });
  return {
    ok: true,
    values,
    sha,
    changes,
    lines: ["A02 reads:", ...values.notes.map((n) => `  ${n}`), pass.detail, "", ...plan.lines],
  };
}

/** Runs ECS A02: each change list is printed and executes only on `ask`'s A02 (the walk's, or the approved hash's). */
/**
 * The verified setup approval the fresh deploy role requires, without its session read: the approval's identity and a
 * check of the session's read-back identity. The apply reads the session back with its own caller.
 */
export interface SerialSetupGrant {
  readonly approval: Omit<import("./bootstrap/serial-window.js").SerialSetupApproval, "verify">;
  check(owner: { Account: string; Arn: string }): { issued: number; expires: number; approvalExpires: number };
}

const CallerIdentityOut = z.object({ Account: z.string(), Arn: z.string() });

/**
 * The grant of the verified setup approval, from setup's own inputs: the approved foundation walk, the session's
 * credentials and expiry, the approval's deadline and the bootstrap source that issued this session. None missing and
 * the source's credential digest this session's, or there is no grant and the fresh serial path refuses.
 */
export function serialSetupGrant(input: {
  readonly walk?: BootstrapWalk;
  readonly credentials?: { readonly accessKeyId: string; readonly sessionToken?: string | undefined };
  readonly sessionExpires?: number;
  readonly approvalExpires?: number;
  readonly account: string;
  readonly arn: string;
  readonly source: () => Pick<BootstrapSource, "credentialDigest" | "serialExecution" | "issuedAt"> | null | undefined;
}): SerialSetupGrant | undefined {
  const { walk, credentials, sessionExpires: expires, approvalExpires } = input;
  const plan = walk?.approvalSha;
  if (!walk?.approval || !plan || expires === undefined || approvalExpires === undefined || !credentials?.sessionToken)
    return undefined;
  const source = input.source();
  if (!source || source.credentialDigest !== closeCredentialDigest(credentials.accessKeyId, credentials.sessionToken))
    return undefined;
  return {
    approval: {
      run: serialRunId(plan),
      deadline: Math.min(expires, approvalExpires),
      plan,
      identity: walk.approval,
      recoverExpired: true,
      ...(source.serialExecution === undefined ? {} : { execution: source.serialExecution }),
    },
    check(owner) {
      if (owner.Account !== input.account || owner.Arn !== input.arn || !(source.issuedAt < expires))
        throw new Error("The approved setup session did not read back for deploy admission.");
      return { issued: source.issuedAt, expires, approvalExpires };
    },
  };
}

export function runEcsA02(
  d: EcsA02Deps,
  ready: Extract<EcsA02Ready, { ok: true }>,
  io: {
    plannedInstallId?: string;
    dnsChanges?: DnsChangeJournal;
    walk?: BootstrapWalk;
    serialGrant?: SerialSetupGrant;
    heldSession?: WalkA02Deps["heldSession"];
    resume?: string;
    ask(question: string): Promise<string>;
    recordChanges?: WalkA02Deps["recordChanges"];
    onDnsHandoff?: WalkA02Deps["onDnsHandoff"];
    say(lines: readonly string[]): void;
    drawBytes(n: number): Uint8Array;
    sleep(ms: number): Promise<void>;
  },
): Promise<A02Result> {
  const { serialGrant, ...rest } = io;
  // Read back with the apply's own caller, as the EKS apply does with its session.
  const serialApproval: import("./bootstrap/serial-window.js").SerialSetupApproval | undefined = serialGrant && {
    ...serialGrant.approval,
    async verify() {
      return serialGrant.check(await d.read.call("sts", "GetCallerIdentity", {}, CallerIdentityOut));
    },
  };
  return walkA02({
    hosting: "ecs",
    port: d.port,
    read: d.read,
    values: ready.values,
    account: d.account,
    ...(d.sessionAuth === undefined ? {} : { sessionAuth: d.sessionAuth }),
    ...rest,
    ...(serialApproval === undefined ? {} : { serialApproval }),
  });
}
