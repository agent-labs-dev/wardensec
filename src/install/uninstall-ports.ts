import { z } from "zod";
import { MAX_INVOKE_DEADLINE_MS, type Transport } from "../awslite/http.js";
import { restJsonClient, restPath } from "../awslite/restjson.js";
import { s3Client } from "../awslite/s3.js";
import { bool, doc, opt, str, struct } from "../awslite/shape.js";
import type { Credentials } from "../awslite/sigv4.js";
import { isWithheldId } from "../awslite/svc/physical-id.js";
import { clientOptions } from "../awslite/svc/service.js";
import { taggingClient } from "../awslite/svc/tagging.js";
import { elsewhereOwned } from "../footprint/after-uninstall-scope.js";
import { installTagArns } from "../footprint/install-tags.js";
import { type InstallInventory, isAwsPlace } from "../footprint/record.js";
import { inventoryTrail, type TrailFacts } from "../footprint/survivors.js";
import { keptAfterSignatureLine, type NamespaceInventory } from "../footprint/uninstall-namespace.js";
import {
  approvedKubeObjects,
  type FrontDoorScope,
  frontDoorSteps,
  organizationHandoff,
  organizationOf,
  type PlanStep,
  stepText,
} from "../footprint/uninstall-plan.js";
import { progressKey, readProgress } from "../footprint/uninstall-progress.js";
import { PROGRESS_BYTES, ProgressWriteError, saveProgress } from "../footprint/uninstall-progress-write.js";
import {
  ALB_PROTECTION_UNVERIFIED,
  EARLIER_ORG_STEP,
  KUBE_CLEANUP_PENDING,
  KUBE_CLEANUP_UNREAD,
  withStoppedWords,
} from "../footprint/uninstall-words.js";
import { AttemptRefusal, type FreezeReport } from "../gate/retire/freeze-attempt.js";
import {
  displayObject,
  FREEZE_WRITERS,
  INSPECT_CLUSTER,
  RETIRE_NAMESPACE,
  RETIRE_STACK_ORDER,
  VERIFY_CLUSTER,
} from "../gate/retire/index.js";
import type { RetireUninstallRequest } from "../gate/retire/uninstall.js";
import { verifyEdgeRemoval } from "../setup/uninstall/edge-firewall.js";
import { unprotectEdgeForRemoval } from "../setup/uninstall/edge-load-balancer.js";
import type { StackObservation, StepRun, UninstallPorts } from "../setup/uninstall/execute.js";
import { memberStackSet, memberStackSetSettled } from "../setup/uninstall/member-stacksets.js";
import { nodeTraffic } from "../setup/uninstall/node-traffic.js";
import { afterHubStep, organizationGuards } from "../setup/uninstall/organization-guards.js";
import { checkSignInLinks, EKS_REMOVAL_READS, PodIdentityStop } from "../setup/uninstall/pod-identity.js";
import { sharedPrivateDns } from "../setup/uninstall/private-dns.js";
import { verifyReleaseBucketEmpty } from "../setup/uninstall/release-exit.js";
import { kubeObservation } from "../setup/uninstall-words.js";
import { type AwsActionPair, AwsCallError, type AwsCaller, callAllPages } from "./aws-call.js";
import { AwsWriterUnverified, freezeAwsWriters } from "./aws-writer-freeze.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  RELEASE_FOUNDATION_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "./contract.js";
import {
  inProgress,
  type LeftWindow,
  type MarkedStack,
  readWindowHold,
  settleLeftWindow,
  WINDOW_ACTIONS,
  WindowDiagnostic,
  type WindowPort,
  WindowSettling,
  windowDeployRoleName,
} from "./deploy-window.js";
import { inOperationWindow, SetupWindowSessionEnded, WindowCleanupError } from "./deploy-window-caller.js";
import { ecsRemovalDetail, isEcsRemovalDetail } from "./ecs-removal-cause.js";
import { type EcsSettlement, sameEcsOperation } from "./ecs-removal-settlement.js";
import {
  ecsRetryFence,
  RETRY_PENDING,
  RETRY_UNREAD,
  RetryPersistenceUnavailable,
  RetrySubmissionPending,
} from "./ecs-retry-fence.js";
import { freezeEcsServices, type ScannerStop, stopInstallTasks, stopScannerSchedule } from "./ecs-scanner-stop.js";
import { ecsClusterEmpty, interfacesGone, type RetainedWait, taskFamilyOf, taskRevisionsGone } from "./ecs-teardown.js";
import {
  leftWindowSettled,
  leftWindowWaiting,
  leftWindowWords,
  ownWindowClosed,
  ownWindowNotClosed,
  windowNotOpened,
} from "./left-window-words.js";
import { memberAuditRegion } from "./regional-audit.js";
import { changedStackResource, type RemovalEvidence } from "./removal-evidence.js";
import {
  isDefendClusterStack,
  type RemovalScope,
  type RemovalTargets,
  removalArn,
  removalOwned,
  removalRegion,
  removalToken,
  withRemovalStacks,
} from "./removal-target.js";
import {
  codeOf,
  failed,
  MAX_PAGES,
  readKeySchedule,
  retainedIdentityKey,
  retainedOps,
  signedClientOf,
} from "./retained.js";
import { needsContinuity } from "./retained-identity.js";
import {
  checkFoundationPolicies,
  ecsBlockersSettled,
  ecsFailedSettlement,
  readRemovalStack,
  readStackEvidence,
  removalCompleted,
  stackEventAttributed,
} from "./stack-removal.js";
import { tagState } from "./tag-states.js";
import {
  Any,
  clusterProof,
  DELETE_FAILED,
  PINNED_ACTIONS,
  PINNED_KINDS,
  type RetireAnswer,
  readRetire,
  StackResource,
  TRAIL_NAME,
  Trails,
  TrailTags,
  WARDEN_STACK,
  WINDOW_FAILURE,
} from "./uninstall-ports-model.js";
import { blockedStacks, RUNTIME_REMOVABLE } from "./uninstall-preflight.js";

// The uninstall tree's ports (and 4.4; wiring audit 2, B5): what `warden uninstall` runs each step of plan with,
// under the account administrator's own session, never the installer's and never one of Warden's own identities
// (Principle 3).

/** Every pair the uninstall's ports call through the SDK; src/install/uninstall-ports.test.ts holds the file to it. */
export const UNINSTALL_CALLS = [
  ["cloudformation", "DescribeStacks"],
  ["lambda", "GetFunctionConcurrency"],
  ["inspector2", "GetSbomExport"],
  ["cloudwatch", "DescribeAlarms"],
  ["cloudwatch", "DisableAlarmActions"],
  ["lambda", "ListVersionsByFunction"],
  ["lambda", "PutFunctionConcurrency"],
  ["cloudformation", "DescribeStackSet"],
  ["cloudformation", "DescribeStackResource"],
  ["cloudformation", "ListStackResources"],
  ["iam", "GetRole"],
  ["iam", "GetPolicy"],
  ["iam", "ListEntitiesForPolicy"],
  ["iam", "DeletePolicy"],
  ["cloudformation", "UpdateTerminationProtection"],
  ["cloudformation", "DeleteStack"],
  ["s3", "ListObjectVersions"],
  ["s3", "ListBuckets"],
  ["s3", "HeadObject"],
  ["s3", "GetObject"],
  ["s3", "GetBucketTagging"],
  ["ecr", "DescribeRepositories"],
  ["ecr", "ListTagsForResource"],
  ["s3", "DeleteObjects"],
  ["s3", "DeleteBucket"],
  ["s3", "PutObject"],
  ["elasticloadbalancing", "DescribeLoadBalancerAttributes"],
  ["elasticloadbalancing", "DescribeTargetGroups"],
  ["elasticloadbalancing", "DescribeTargetHealth"],
  ...EKS_REMOVAL_READS,
  ["wafv2", "GetWebACLForResource"],
  ["wafv2", "GetWebACL"],
  ["wafv2", "ListResourcesForWebACL"],
  ["elasticloadbalancing", "DescribeLoadBalancers"],
  ["cloudformation", "CreateChangeSet"],
  ["cloudformation", "DescribeChangeSet"],
  ["cloudformation", "GetTemplate"],
  ["cloudformation", "DeleteChangeSet"],
  ["cloudformation", "ExecuteChangeSet"],
  ["cognito-idp", "DescribeUserPool"],
  ["cognito-idp", "UpdateUserPool"],
  ["cognito-idp", "DeleteUserPool"],
  ["route53", "ListResourceRecordSets"],
  ["route53", "GetChange"],
  ["route53", "ChangeResourceRecordSets"],
  ["route53", "ListTagsForResource"],
  ["route53", "DeleteHostedZone"],
  ["cloudtrail", "DescribeTrails"],
  ["cloudtrail", "ListTags"],
  // ECS hosting (ecs-teardown.ts): the VPC's lingering Fargate interfaces. Both hostings: the after-uninstall read of
  // each resource the tagging index still lists, by its id (tag-states.ts).
  ["ec2", "DescribeNetworkInterfaces"],
  ["ec2", "DescribeVpcs"],
  ["ec2", "DescribeSubnets"],
  ["ec2", "DescribeSecurityGroups"],
  ["ec2", "DescribeInternetGateways"],
  ["ec2", "DescribeRouteTables"],
  ["ec2", "DescribeNatGateways"],
  ["ec2", "DescribeVpcEndpoints"],
  ["ec2", "DescribeAddresses"],
  ["ec2", "DescribeInstances"],
  ["ec2", "DescribeVolumes"],
  ["ec2", "DescribeVpcPeeringConnections"],
  ["acm", "DescribeCertificate"],
  ["signer", "GetSigningProfile"],
  ["sns", "Publish"],
  ["organizations", "ListPoliciesForTarget"],
  ["organizations", "ListTagsForResource"],
  ["organizations", "DetachPolicy"],
] as const satisfies readonly AwsActionPair[];

/**
 * The uninstall's door: its own calls, and the deploy window's, which every delete of a stack that runs as
 * Wardensec-Deploy opens first (that role holds no grant at rest).
 */
export const UNINSTALL_ACTIONS = [...UNINSTALL_CALLS, ...WINDOW_ACTIONS] as const;

/** The awslite calls beside them: the retire's Invoke, the tag search, and the two services setup has no SDK for. */
export const UNINSTALL_SIGNED_ACTIONS = [
  ["events", "DescribeEventBus"],
  ["lambda", "InvokeFunction"],
  ["events", "DescribeRule"],
  ["events", "ListTargetsByRule"],
  ["events", "DisableRule"],
  ["ecs", "UpdateService"],
  ["tag", "GetResources"],
  ["kms", "ScheduleKeyDeletion"],
  ["kms", "DeleteAlias"],
  ["kms", "ListAliases"],
  ["kms", "DescribeKey"],
  ["kms", "ListResourceTags"],
  ["logs", "DescribeLogGroups"],
  ["logs", "ListTagsForResource"],
  ["logs", "PutLogGroupDeletionProtection"],
  ["logs", "DeleteLogGroup"],
  // ECS hosting: administrator retirement of the approved task revisions after the workloads; the after-uninstall read (tag-states.ts).
  ["ecs", "ListTaskDefinitions"],
  ["ecs", "DeregisterTaskDefinition"],
  ["ecs", "DeleteTaskDefinitions"],
  ["ecs", "DescribeClusters"],
  ["ecs", "DescribeTaskDefinition"],
  ["ecs", "DescribeTasks"],
  ["ecs", "DescribeServices"],
  ["secretsmanager", "DescribeSecret"],
  ["logs", "DescribeLogGroups"],
] as const;

export const RETIRE_FUNCTION = "wardensec-gate-retire";

/** One retire request, `{decommission_ref, step}`, and the function's answer as it sent it. */
export type RetireInvoke = (request: {
  decommission_ref?: string;
  attempt?: string;
  runtime_after_hub?: true;
  freeze_deadline?: number;
  kube_cluster?: string;
  kube_objects?: readonly string[];
  step: "cluster" | "stacks" | typeof FREEZE_WRITERS | typeof INSPECT_CLUSTER | typeof VERIFY_CLUSTER;
  targets?: RemovalTargets;
  evidence?: RemovalEvidence;
}) => Promise<unknown>;

/** `lambda:InvokeFunction` on `wardensec-gate-retire:uninstall`, signed with the dedicated uninstall session for each call. */
export function lambdaRetireInvoke(opts: {
  readonly region: string;
  readonly credentials: () => Promise<Credentials>;
  readonly transport?: Transport;
}): (request: Parameters<RetireInvoke>[0] | RetireUninstallRequest) => Promise<unknown> {
  const path = restPath("/2015-03-31/functions/{FunctionName}/invocations", { FunctionName: RETIRE_FUNCTION });
  return async (request) => {
    const creds = await opts.credentials();
    const client = restJsonClient(
      clientOptions("lambda", {
        region: opts.region,
        credentials: () => creds,
        deadlineMs: MAX_INVOKE_DEADLINE_MS,
        transport: opts.transport,
      }),
    );
    const r = await client.call(
      "Invoke",
      { method: "POST", path, query: [["Qualifier", "uninstall"]], body: { ...request } },
      struct({
        ok: opt(bool()),
        step: opt(doc()),
        code: opt(doc()),
        storeCode: opt(str({ maxLength: 64 })),
        detail: opt(doc()),
        done: opt(doc()),
        namespace: opt(doc()),
        data: opt(doc()),
      }),
      {
        maxResponseBytes:
          "op" in request ||
          request.step === VERIFY_CLUSTER ||
          request.step === INSPECT_CLUSTER ||
          request.step === "cluster"
            ? 6 * 1024 * 1024
            : 64 * 1024,
      },
    );
    if (r.headers["x-amz-function-error"] !== undefined) throw new Error("the uninstall function failed");
    // Optional wire fields decode to null. The refusal schema distinguishes a missing code from a bad one.
    const { storeCode, ...answer } = r.value;
    return JSON.parse(JSON.stringify(storeCode === null ? answer : r.value)) as unknown;
  };
}

export interface UninstallPortsInput {
  readonly deployRoleSuffix?: RemovalScope["deployRoleSuffix"];
  readonly freshFoundation?: {
    readonly beforeRoleDeletion: () => Promise<void>;
    readonly drain: () => Promise<void>;
  };
  readonly releaseVersions?: (bucket: string) => Promise<readonly string[]> | undefined;
  readonly dnsChanges?: import("../setup/dns-change-journal.js").DnsChangeJournal;
  readonly recordBatch?: import("./version-delete.js").BatchRecorder;
  /** The administrator's SDK caller, held to UNINSTALL_ACTIONS. */
  readonly admin: AwsCaller;
  readonly validation?: () => import("./validation-records.js").ValidationSnapshot | null | undefined;
  /** The deploy window over the administrator's session (lease opener `admin`). */
  readonly window: WindowPort;
  readonly retire: RetireInvoke;
  /** Credentials and the transport for the awslite calls (the tag search, KMS and Logs). */
  readonly credentials: () => Promise<Credentials>;
  readonly transport?: Transport;
  readonly account: string;
  readonly region: string;
  readonly inventory: InstallInventory;
  /** Whether this install is in an organization, for a run after the hub, whose OrgId went with it. */
  readonly organization?: boolean;
  /** The hub stack's outputs and parameters, read before anything starts. */
  readonly hub: {
    readonly outputs: Readonly<Record<string, string>>;
    readonly parameters: Readonly<Record<string, string>>;
  };
  /** The decommission in force for the running release (its body hash), or null when none is. */
  readonly removalRef?: string | (() => string | null);
  readonly decommissionRef: string | null | (() => string | null);
  readonly observeNamespace?: (value: NamespaceInventory) => void;
  readonly stateVersion?: () => string | undefined;
  readonly priorApproval?: boolean;
  readonly partialCluster?: boolean;
  readonly identities?: Map<string, string | null>;
  readonly afterHub?: boolean;
  readonly approvalRun?: string | (() => string);
  readonly beforeWrite?: () => void;
  readonly confirmAdminDelete?: () => Promise<void>;
  readonly settleRetirement?: () => Promise<void>;
  /** Read again before every request to delete the stacks, after any wait: what stops that request, or null. */
  readonly beforeRetirement?: () => Promise<Extract<RetireAnswer, { ok: false }> | null>;
  readonly startAttempt?: (ref: string) => Promise<void>;
  readonly reportAttempt?: (ref: string, report: FreezeReport | null) => Promise<{ at: number; count: number }>;
  readonly markRemovalStarted?: () => void;
  readonly endingNotice?: {
    readonly text: () => string | undefined;
    readonly reserve: (topic: string) => "reserved" | "accepted" | "unknown";
    readonly accepted: (topic: string, messageId: string) => void;
  };
  readonly writerFence?: ScannerStop["writerFence"];
  readonly removalEvidence?: () => RemovalEvidence | undefined;
  readonly verifyDeployRole?: () => Promise<void>;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  /** How many 10-second polls a stack delete is waited for. */
  readonly maxPolls?: number;
  readonly targets?: RemovalTargets;
  readonly verifySubmission?: (name: string, id: string, token: string) => Promise<boolean>;
  readonly recordSubmission?: (name: string, id: string, token: string) => void;
  readonly recordCompletion?: (name: string, id: string) => void;
  readonly prepareReleaseStore?: (
    id: string,
    verifyIdentity: () => Promise<void>,
    parameters: NonNullable<PlanStep["release_parameters"]>,
  ) => Promise<string | null>;
  readonly partition?: string;
  readonly report?: (line: string) => void;
}

const DELETE_RUNNING_STILL: StepRun = { failed: "DeleteStillRunning" };

/** What of the organization's policies is still attached, for an end that runs no more steps. */
export const organizationStateOf = (x: Parameters<typeof organizationGuards>[0]) => organizationGuards(x).state();

/** The ports the executor runs the plan with. */
export function uninstallPortsOf(x: UninstallPortsInput): UninstallPorts &
  Required<Pick<UninstallPorts, "approvalEvidence">> & {
    /**
     * After the hub, in the run that asked for its delete: closes the deploy window the install service held for this
     * removal's own stacks once their deletes have finished. The line saying so; when the close did not finish, the one
     * sentence saying why and what to do, and the next delete under the window words what it finds as this run's own;
     * null when nothing held the window.
     */
    closeOwnWindow(): Promise<string | null>;
    /** After the hub: why the organization's guards still hold the rest, or null when none is read attached. */
    organizationHold(): Promise<string | null>;
  } {
  const at = (region: string | null) => ({ region: region === null || region === "global" ? x.region : region });
  const stateBucket = (x.hub.outputs.StateBucketName ?? "").trim();
  const topic = (x.hub.outputs.NoticeTopicArn ?? "").trim();
  const hubCluster = (x.hub.parameters.ClusterName ?? "").trim();
  const orgEstate = x.inventory.rows.some((r) => r.part === "org");
  // The plan's own reading, so a first run and a resumed one ask for the same policy read before they finish.
  const inOrganization =
    organizationHandoff(x.inventory, x.organization ?? organizationOf(x.hub.parameters).organization) !== undefined;
  const verifiedTerminal = new Set<string>();
  const lastStackStatus = new Map<string, string | undefined>();
  const retireOrder = withRemovalStacks(RETIRE_STACK_ORDER, x.targets);
  const retireStacks = new Set(retireOrder);
  const scope: RemovalScope = {
    partition: x.partition ?? "aws",
    account: x.account,
    region: x.region,
    install: x.inventory.install_id,
    // Front-door removal targets only its own stacks. The base already established the role generation.
    ...(x.deployRoleSuffix === "V2" || x.targets?.[RELEASE_FOUNDATION_STACK] ? { deployRoleSuffix: "V2" } : {}),
  };
  const guards = organizationGuards({ admin: x.admin, scope, inventory: x.inventory });
  const retryFenceFor = async (id: string, region: string) => {
    const approval = typeof x.approvalRun === "function" ? x.approvalRun() : x.approvalRun;
    const credentials = await x.credentials();
    return ecsRetryFence(
      s3Client({ region, credentials: () => credentials, transport: x.transport, expectedBucketOwner: x.account }),
      {
        account: x.account,
        install: scope.install,
        approval: approval ?? "",
        root: id,
        token: tokenOf(id),
      },
      x.beforeWrite ?? (() => undefined),
    );
  };
  let verifiedClusterRef: string | null = null;
  const memo = new Map<string, Promise<RetireAnswer | null>>();
  const decommission = () => (typeof x.decommissionRef === "function" ? x.decommissionRef() : x.decommissionRef);
  const tokenOf = (id: string) =>
    removalToken(id, scope.install, typeof x.removalRef === "function" ? x.removalRef() : x.removalRef);
  const invokeRetire = (
    step: "cluster" | "stacks" | typeof FREEZE_WRITERS | typeof INSPECT_CLUSTER | typeof VERIFY_CLUSTER,
    freezeDeadline?: number,
  ): Promise<RetireAnswer | null> => {
    const ref = decommission();
    const evidence = x.removalEvidence?.();
    x.beforeWrite?.();
    return ref === null
      ? Promise.resolve<RetireAnswer>({ ok: false, code: "NoDecommissionInForce" })
      : x
          .retire({
            decommission_ref: ref,
            step,
            ...(freezeDeadline === undefined ? {} : { freeze_deadline: freezeDeadline }),
            ...(step === "stacks" && x.targets?.[STACK_NAMES.runtime] ? { runtime_after_hub: true } : {}),
            ...(evidence === undefined
              ? {}
              : {
                  evidence: {
                    roleId: evidence.roleId,
                    stacks: Object.fromEntries(
                      Object.entries(evidence.stacks).filter(([name]) => retireStacks.has(name)),
                    ),
                  },
                }),
            ...(hubCluster === "" || step === VERIFY_CLUSTER
              ? {}
              : { kube_cluster: hubCluster, kube_objects: approvedKubeObjects(x.inventory, hubCluster) }),
            ...(x.targets === undefined
              ? {}
              : {
                  targets: Object.fromEntries(retireOrder.map((name) => [name, x.targets?.[name] ?? null])),
                }),
          })
          .then((raw) => {
            if (step === FREEZE_WRITERS && (raw as { step?: unknown } | null)?.step !== FREEZE_WRITERS) return null;
            if (step === VERIFY_CLUSTER) {
              const proof = clusterProof.safeParse(raw);
              if (!proof.success) {
                const refused = readRetire(raw, windowDeployRoleName(x.window));
                return refused && !refused.ok ? refused : null;
              }
              return {
                ok: true as const,
                namespace: proof.data.namespace ?? undefined,
                observations: [
                  ...proof.data.data
                    .filter(([, s]) => s === "after-signature")
                    .map(([id]) => keptAfterSignatureLine(displayObject(id))),
                  ...(["gone", "replaced", "present"] as const).flatMap((state) =>
                    proof.data.data
                      .filter(([, observed]) => observed === state)
                      .map(([id]) => kubeObservation(id, state)),
                  ),
                ],
                done:
                  proof.data.done.length ||
                  proof.data.data.some(([, state]) => state === "present" || state === "replaced")
                    ? ["Cleanup pending"]
                    : [],
              };
            }
            return readRetire(raw, windowDeployRoleName(x.window));
          })
          .catch(() => null);
  };
  /**
   * ECS hosting: Fargate's network interfaces can outlive their tasks, and the VPC cannot be deleted while one stands.
   * When the stacks step stops with the approved wardensec-ecs still there, the uninstall waits for its VPC to hold no
   * interface (up to 20 minutes) and, after attribution of hub deletion, retries the approved runtime ID as the administrator.
   */
  const settleEcs = async (first: RetireAnswer | null): Promise<RetireAnswer | null> => {
    if (first?.ok === true) return first;
    const id = x.targets?.[STACK_NAMES.runtime];
    if (id == null) return first;
    let status: string | undefined;
    try {
      status = (await readRemovalStack(x.admin, scope, STACK_NAMES.runtime, id))?.StackStatus;
    } catch {
      return first;
    }
    if (status !== "DELETE_FAILED" && status !== "DELETE_IN_PROGRESS") return first;
    // Retire loses its commitment reader with the hub. Finish only the originally approved runtime
    // after CloudFormation attributes the exact hub deletion to this removal.
    const hub = x.targets?.[STACK_NAMES.hub];
    if (!hub || !(await removalCompleted(x.admin, scope, STACK_NAMES.hub, hub, tokenOf(hub)))) return first;
    const out = await deleteStack(STACK_NAMES.runtime, x.region);
    return out === "removed"
      ? { ok: true, done: [...(first?.done ?? []), STACK_NAMES.runtime] }
      : {
          ok: false,
          code: typeof out === "object" ? out.failed : "RemovalUnattributed",
          ...(typeof out === "object" && out.detail ? { detail: out.detail } : {}),
          ...(first?.done?.length ? { done: first.done } : {}),
        };
  };
  const retired = async (step: "cluster" | "stacks"): Promise<RetireAnswer | null> => {
    const hit = await memo.get(step);
    if (hit?.ok === true) return hit;
    if (step === "stacks" && x.settleRetirement) {
      try {
        await x.settleRetirement();
      } catch (error) {
        if (!(error instanceof WindowDiagnostic)) throw error;
        if (!(error instanceof WindowSettling))
          return { ok: false, code: "RetireDeployWindowBusy", detail: error.message };
        // Only the local signed-window check can supply a retry time. Read stack outcomes even on a fresh resume.
        const hold = {
          ok: false,
          code: "RetireWindowSettling",
          retryAt: error.retryAt,
          detail: error.message,
        } as const;
        memo.set(step, Promise.resolve(hold));
        return hold;
      }
    }
    const held = step === "stacks" ? await x.beforeRetirement?.() : null;
    if (held) return held;
    const p = step === "stacks" ? invokeRetire(step).then(settleEcs) : invokeRetire(step);
    memo.set(step, p);
    return p;
  };
  const ops = retainedOps({
    releaseVersions: x.releaseVersions,
    sleep: x.sleep,
    identities: x.identities,
    validation: () => x.validation?.(),
    edgeGone: () => stackGone(STACK_NAMES.edge).catch(() => false),
    recordBatch: x.recordBatch,
    dnsChanges: x.dnsChanges,
    admin: x.admin,
    signed: signedClientOf({
      credentials: x.credentials,
      transport: x.transport,
      ...(x.beforeWrite === undefined ? {} : { beforeWrite: x.beforeWrite }),
    }),
    ...(x.beforeWrite === undefined ? {} : { signedKeyRemovalAt: x.now }),
    now: x.now,
    account: x.account,
    region: x.region,
    partition: scope.partition,
    ...(x.report === undefined ? {} : { refused: x.report, notice: x.report }),
  });
  const ours = (step: PlanStep): string | null => {
    const p = step.place;
    if (p === null) return x.region;
    if (!isAwsPlace(p)) return null;
    return p.account === x.account ? p.region : null;
  };

  // Read before the first step, while every stack still stands: each pinned row's id as its own stack answers it. A task
  // definition is held by its family: updates register new revisions. Each revision is checked before deletion.
  const pinId = (kind: string | null, id: string, region: string) =>
    kind === "AWS::ECS::TaskDefinition" ? (taskFamilyOf(id, x.account, region) ?? id) : id;
  const pinKey = (logical: string, id: string) => `${logical}\u0000${id}`;
  let pinned: Promise<{ owned: Set<string>; unread: Set<string> }> | null = null;
  const pins = (): Promise<{ owned: Set<string>; unread: Set<string> }> => {
    pinned ??= (async () => {
      const owned = new Set<string>();
      const unread = new Set<string>();
      for (const r of x.inventory.rows) {
        if (!r.origin.startsWith("stack:") || !PINNED_KINDS.has(r.kind) || r.id === "") continue;
        if (!isAwsPlace(r.place) || r.place.account !== x.account) continue;
        const stack = r.origin.slice("stack:".length);
        if (!WARDEN_STACK.test(stack)) continue;
        const target = x.targets?.[stack];
        if (target == null) continue;
        try {
          const out = await x.admin.call(
            "cloudformation",
            "DescribeStackResource",
            { StackName: target, LogicalResourceId: r.name },
            StackResource,
            at(r.place.region),
          );
          const d = out.StackResourceDetail;
          if (d?.StackId !== target || d.LogicalResourceId !== r.name) {
            unread.add(r.name);
            continue;
          }
          if (d.PhysicalResourceId !== undefined && d.ResourceType === r.kind) {
            owned.add(pinKey(r.name, pinId(r.kind, d.PhysicalResourceId, r.place.region)));
          }
        } catch {
          unread.add(r.name);
        }
      }
      return { owned, unread };
    })();
    return pinned;
  };
  /** Null when the step's id is the one a Warden stack holds under the step's logical name; else the refusal. */
  async function heldToStack(step: PlanStep): Promise<StepRun | null> {
    if (step.id === null || isWithheldId(step.id)) return failed("NoPhysicalId");
    const p = await pins();
    const region = step.place !== null && isAwsPlace(step.place) ? step.place.region : x.region;
    if (p.owned.has(pinKey(step.target, pinId(step.kind, step.id, region)))) return null;
    return failed(p.unread.has(step.target) ? "StackResourceNotRead" : "IdNotStackOwned");
  }

  // Three quick observations in the first ten seconds, then the original cadence and hour limit.
  const deleteInterval = (poll: number) => [2_000, 3_000, 5_000][poll] ?? 10_000;
  const deletePolls = x.maxPolls ?? 362;

  async function waitDeleted(
    name: string,
    id: string,
    token: string,
    sleep = x.sleep,
    afterOperation = Number.NEGATIVE_INFINITY,
    freshDelete = false,
  ): Promise<StepRun> {
    verifiedTerminal.delete(id);
    for (let i = 0; i < deletePolls; i++) {
      const s = await readRemovalStack(x.admin, scope, name, id);
      lastStackStatus.set(name, s?.StackStatus);
      const fence =
        name === STACK_NAMES.runtime && (s?.StackStatus === "DELETE_COMPLETE" || s?.StackStatus === "DELETE_FAILED")
          ? await retryFenceFor(id, scope.region)
          : null;
      const fenceState = fence ? await fence.load() : null;
      const cutoff = Math.max(afterOperation, fenceState?.preceding?.end ?? Number.NEGATIVE_INFINITY);
      if (s?.StackStatus === "DELETE_COMPLETE") {
        if (name === STACK_NAMES.runtime) {
          const result = await ecsFailedSettlement(x.admin, scope, id, token, "DELETE_COMPLETE", cutoff);
          if (fence && fenceState && !(await fence.unchanged(fenceState)))
            return { failed: "RetrySubmissionPending", detail: RETRY_PENDING };
          if (result !== true) return { failed: "RemovalUnattributed", detail: result.detail };
          const current = await readRemovalStack(x.admin, scope, name);
          if (current !== null && current.StackId !== id) return failed("StackIdentityNotApproved");
        } else if (!(await removalCompleted(x.admin, scope, name, id, token))) return failed("RemovalUnattributed");
        verifiedTerminal.add(id);
        x.recordCompletion?.(name, id);
        return "removed";
      }
      if (s?.StackStatus === "DELETE_FAILED") {
        if (name === STACK_NAMES.runtime) {
          const settlement = await ecsFailedSettlement(x.admin, scope, id, token, "DELETE_FAILED", cutoff);
          if (fence && fenceState && !(await fence.unchanged(fenceState)))
            return { failed: "RetrySubmissionPending", detail: RETRY_PENDING };
          if (settlement !== true) {
            if (settlement.failure === "RETIRE_DELETE_FAILED") verifiedTerminal.add(id);
            return {
              failed:
                settlement.failure === "RETIRE_INCOMPLETE"
                  ? cutoff > Number.NEGATIVE_INFINITY
                    ? "RetrySubmissionPending"
                    : "RemovalUnattributed"
                  : DELETE_FAILED,
              detail:
                cutoff > Number.NEGATIVE_INFINITY && settlement.cause === "unproven"
                  ? RETRY_PENDING
                  : settlement.detail,
            };
          }
        } else if (
          freshDelete &&
          (await stackEventAttributed(x.admin, scope, name, id, token, "DELETE_FAILED", undefined, undefined, {
            latest: true,
          }))
        )
          verifiedTerminal.add(id);
        return failed(DELETE_FAILED);
      }
      if (i + 1 < deletePolls) await sleep(deleteInterval(i));
    }
    return DELETE_RUNNING_STILL;
  }

  async function verifyMembers(name: string, id: string) {
    if (x.removalEvidence === undefined) return;
    const approved = x.removalEvidence()?.stacks[name];
    if (approved === undefined) throw new Error("stack resources were not approved");
    const changed = changedStackResource(approved, await readStackEvidence(x.admin, scope, name, id));
    if (changed !== undefined) {
      x.report?.(`${name} was kept. Resource ${changed} changed since approval. A fresh uninstall approval is needed.`);
      throw new Error("stack resource identity changed");
    }
  }

  async function scannerOff(controls: ScannerStop = x): Promise<StepRun> {
    const name = STACK_NAMES.runtime;
    const id = x.targets?.[name];
    if (!id) return failed("StackIdentityNotApproved");
    const stack = await readRemovalStack(x.admin, scope, name, id);
    const current = await readRemovalStack(x.admin, scope, name);
    if (current && current.StackId !== id) return failed("StackIdentityNotApproved");
    if (stack?.StackStatus === "DELETE_COMPLETE")
      return (await stackGone(name)) ? "absent" : failed("RemovalUnattributed");
    if (!stack || !current) return failed("OriginalStackUnread");
    await verifyMembers(name, id);
    return stopScannerSchedule(controls, scope, id);
  }

  async function drainTasks(id: string, deadline?: number, controls: ScannerStop = x): Promise<StepRun> {
    const off = await scannerOff(controls);
    if (typeof off === "object") return off;
    if (off === "absent" && (await stackGone(STACK_NAMES.runtime))) return "absent";
    const services = await freezeEcsServices(controls, scope, id, deadline);
    return typeof services === "object" ? services : stopInstallTasks(controls, scope, id, deadline);
  }

  /** Set when this run's own close did not finish: the window a later step finds is then this run's own. */
  let ownWindowOpen = false;

  /** A window marker of this removal's own: its install, one of its approved stacks, this removal's token for it. */
  const ownMarker = (m: MarkedStack): boolean => {
    if (m.exact === undefined || m.exact.owner !== scope.install || m.token === null) return false;
    const id = x.targets?.[m.stack];
    if (!id || id !== m.exact.stackId) return false;
    return m.token === tokenOf(id) || (m.stack === RELEASE_STACK && m.token === `wd-retiring-${scope.install}`);
  };

  /**
   * A busy window at one of this removal's own deletes: what an earlier run of this same removal left (its session
   * ended inside the window, the process was killed) is settled, after waiting for its own operation still running; null
   * then. Otherwise the paragraph naming what holds it. Only the approved removal itself settles: after the hub (its
   * approval and journal re-proved) or with its signed decommission in force, every write under its removal window.
   */
  async function leftWindow(): Promise<string | null> {
    const mayAct = x.targets !== undefined && (x.afterHub === true || decommission() !== null);
    // A window this run's own close left open is this run's, never said as an earlier run's.
    const whose = ownWindowOpen ? "this" : "earlier";
    for (let poll = 0; ; poll++) {
      let left: LeftWindow;
      try {
        left = await settleLeftWindow(x.window, ownMarker, mayAct, true);
      } catch (e) {
        return leftWindowWords({ state: "unread", code: codeOf(e) }, whose, windowDeployRoleName(x.window));
      }
      if (left.state === "settled" || left.state === "clear") ownWindowOpen = false;
      if (left.state === "settled") {
        x.report?.(
          whose === "this"
            ? ownWindowClosed(left, windowDeployRoleName(x.window))
            : leftWindowSettled(left, windowDeployRoleName(x.window)),
        );
        return null;
      }
      if (left.state !== "waiting" || poll >= deletePolls)
        return leftWindowWords(left, whose, windowDeployRoleName(x.window));
      if (poll === 0) x.report?.(leftWindowWaiting(left.stacks));
      await x.sleep(deleteInterval(poll));
    }
  }

  async function closeOwnWindow(): Promise<string | null> {
    if (x.targets === undefined || x.afterHub !== true) return null;
    let left: LeftWindow;
    try {
      left = await settleLeftWindow(x.window, ownMarker, true, true);
    } catch (e) {
      ownWindowOpen = true;
      return ownWindowNotClosed({ state: "unread", code: codeOf(e) }, windowDeployRoleName(x.window));
    }
    if (left.state === "clear") return null;
    if (left.state === "settled")
      return left.stacks.length > 0 ? ownWindowClosed(left, windowDeployRoleName(x.window)) : null;
    ownWindowOpen = true;
    return ownWindowNotClosed(left, windowDeployRoleName(x.window));
  }

  async function deleteStack(name: string, region: string): Promise<StepRun> {
    let observedFailure = false;
    const result = await deleteOnce(name, region, () => {
      observedFailure = true;
    });
    if (
      !observedFailure ||
      name !== STACK_NAMES.runtime ||
      typeof result !== "object" ||
      result.failed !== DELETE_FAILED
    )
      return result;
    const id = x.targets?.[name];
    if (!id || !verifiedTerminal.has(id)) return result;
    const prior = await ecsFailedSettlement(x.admin, scope, id, tokenOf(id));
    if (prior === true || !prior.operation?.inventoryCanSettle) return result;
    return deleteOnce(name, region);
  }

  async function deleteOnce(name: string, region: string, onFirstFailure?: () => void): Promise<StepRun> {
    const id = x.targets?.[name];
    if (id === undefined || removalRegion(name, x.region) !== region) return failed("StackIdentityNotApproved");
    let reservedRetry = false;
    try {
      if (id === null) {
        const current = await readRemovalStack(x.admin, scope, name);
        if (current === null) return "absent";
        x.report?.(`${current.StackId} appeared after approval and was kept. A new uninstall plan is required.`);
        return failed("StackIdentityNotApproved");
      }
      const token = tokenOf(id);
      let prior: EcsSettlement | undefined;
      const fence = name === STACK_NAMES.runtime ? await retryFenceFor(id, region) : null;
      const reservation = fence ? await fence.load() : null;
      const after = reservation?.preceding?.end ?? Number.NEGATIVE_INFINITY;
      const s = await readRemovalStack(x.admin, scope, name, id);
      if (s === null) return failed("StackIdentityNotRead");
      const observed = (out: StepRun) => {
        if (
          !reservation?.preceding &&
          s.StackStatus !== "DELETE_FAILED" &&
          typeof out === "object" &&
          out.failed === DELETE_FAILED
        )
          onFirstFailure?.();
        return out;
      };
      if (s.StackStatus === "DELETE_COMPLETE" || s.StackStatus === "DELETE_IN_PROGRESS")
        return observed(await waitDeleted(name, id, token, x.sleep, after));
      if (reservation?.preceding && s.StackStatus !== "DELETE_FAILED") throw new RetrySubmissionPending();
      if (inProgress(s.StackStatus)) return failed("AnotherOperationInProgress");
      if (name === STACK_NAMES.runtime) {
        if (s.StackStatus === "DELETE_FAILED") {
          prior = await ecsFailedSettlement(x.admin, scope, id, token, "DELETE_FAILED", after);
          if (prior === true || prior.cause === "unproven")
            return reservation?.preceding
              ? { failed: "RetrySubmissionPending", detail: RETRY_PENDING }
              : { failed: "RemovalUnattributed", ...(prior === true ? {} : { detail: prior.detail }) };
          if (!prior.operation?.inventoryCanSettle) {
            if (!(await ecsBlockersSettled(x.admin, scope, id, prior)))
              return { failed: DELETE_FAILED, detail: prior.detail };
          }
          const drained = await drainTasks(id);
          if (typeof drained === "object") return drained;
          const left = await interfacesGone({ admin: x.admin, sleep: x.sleep, now: x.now }, id, region);
          const cluster =
            left === "gone"
              ? await ecsClusterEmpty({ admin: x.admin, signed: signedClientOf(x) }, id, region)
              : "unread";
          if (left === "gone" && cluster !== "empty")
            return {
              failed: cluster === "tasks" ? "EcsClusterTasksRemain" : "EcsClusterNotRead",
              detail: prior.detail,
            };
          if (left !== "gone")
            return {
              failed: left === "remain" ? "EcsNetworkInterfacesRemain" : "EcsNetworkInterfacesNotRead",
              detail: prior.detail,
            };
        } else if (!RUNTIME_REMOVABLE.has(s.StackStatus)) {
          return failed("RemovalUnattributed");
        } else {
          const drained = await drainTasks(id);
          if (typeof drained === "object") return drained;
        }
      }
      await verifyMembers(name, id);
      if (name === SIGN_IN_STACK) await checkSignInLinks(x.admin, scope, id);
      const remove = async () => {
        const current = await readRemovalStack(x.admin, scope, name, id);
        if (current === null || current.RoleARN !== s.RoleARN || current.StackStatus !== s.StackStatus)
          throw new Error("the approved stack changed");
        if (name === BOUNDARIES_STACK) await checkFoundationPolicies(x.admin, signedClientOf(x), scope, id);
        if (name === STACK_NAMES.base && scope.deployRoleSuffix === "V2") {
          if (!x.freshFoundation) throw new Error("The approved deploy-role removal freeze is unreadable.");
          await x.freshFoundation.beforeRoleDeletion();
        }
        if (current.RoleARN !== undefined) await x.verifyDeployRole?.();
        if (current.EnableTerminationProtection === true)
          await x.admin.call(
            "cloudformation",
            "UpdateTerminationProtection",
            {
              StackName: id,
              EnableTerminationProtection: false,
            },
            z.object({ StackId: z.literal(id) }),
            at(region),
          );
        if (name === RELEASE_STACK) {
          if (!(await checkReleaseRepositories(region)))
            throw new Error("the release repositories changed after approval");
          const bucket = `wardensec-release-${scope.account}-${scope.install}`;
          if (scope.deployRoleSuffix !== "V2")
            try {
              await verifyReleaseBucketEmpty(x.admin, scope, bucket);
            } catch (error) {
              x.report?.(`${bucket}: ${error instanceof Error ? error.message : "emptiness could not be verified"}.`);
              throw error;
            }
        }
        if (name === RELEASE_FOUNDATION_STACK)
          await verifyReleaseBucketEmpty(x.admin, scope, `wardensec-release-${scope.account}-${scope.install}`);
        if (current.RoleARN !== undefined) await x.verifyDeployRole?.();
        await verifyMembers(name, id);
        if (prior !== undefined) {
          const latest = await ecsFailedSettlement(x.admin, scope, id, token);
          if (
            !sameEcsOperation(prior, latest) ||
            (latest !== true &&
              !latest.operation?.inventoryCanSettle &&
              !(await ecsBlockersSettled(x.admin, scope, id, latest))) ||
            (await interfacesGone({ admin: x.admin, sleep: x.sleep, now: x.now, limitMs: 0 }, id, region)) !== "gone" ||
            (await ecsClusterEmpty({ admin: x.admin, signed: signedClientOf(x) }, id, region)) !== "empty"
          )
            throw new Error("removal settlement changed before retry");
        }
        if (prior !== undefined && prior !== true) {
          if (!fence || !reservation || !prior.operation) throw new RetryPersistenceUnavailable();
          await fence.reserve(reservation, prior.operation);
          reservedRetry = true;
        }
        await x.confirmAdminDelete?.();
        if (name === SIGN_IN_STACK) await checkSignInLinks(x.admin, scope, id);
        x.beforeWrite?.();
        x.recordSubmission?.(name, id, token);
        await x.admin.call("cloudformation", "DeleteStack", { StackName: id, ClientRequestToken: token }, Any, {
          ...at(region),
          singleAttempt: true,
        });
      };
      if (name === BASE_DEPLOY_STACK && scope.deployRoleSuffix !== "V2" && (await readWindowHold(x.window)) !== null) {
        const held = await leftWindow();
        if (held !== null) return { failed: WINDOW_FAILURE.GATE_DEPLOY_WINDOW_BUSY, detail: held };
      }
      if (name === APPLIER_STACK && s.RoleARN !== undefined)
        return {
          failed: "APPLIER_STACK_ROLE",
          detail: "The applier stack is attached to a service role and needs administrator review.",
        };
      if (s.RoleARN === undefined) {
        await remove();
        return observed(
          await waitDeleted(
            name,
            id,
            token,
            x.sleep,
            prior !== undefined && prior !== true ? prior.operation?.end : undefined,
          ),
        );
      }
      await x.verifyDeployRole?.();
      const open = () =>
        inOperationWindow(
          x.window,
          { region, stack: name, token, exact: { stackId: id, owner: scope.install } },
          remove,
          async (sleep) => {
            const value = await waitDeleted(
              name,
              id,
              token,
              sleep,
              prior !== undefined && prior !== true ? prior.operation?.end : undefined,
              s.StackStatus !== "DELETE_FAILED",
            );
            return {
              value,
              settled: verifiedTerminal.has(id),
            };
          },
          x.sleep,
          "verify-cleanup",
          { reconcile: false },
        );
      let run = await open();
      // A busy window refused before writing anything. What an earlier run of this same removal left is settled and
      // the window opened once more; anything else is named, and the step stops.
      if (!run.ok && run.code === "GATE_DEPLOY_WINDOW_BUSY" && scope.deployRoleSuffix !== "V2") {
        const held = await leftWindow();
        if (held !== null) return { failed: WINDOW_FAILURE[run.code], detail: held };
        run = await open();
        if (!run.ok && run.code === "GATE_DEPLOY_WINDOW_BUSY")
          return {
            failed: WINDOW_FAILURE[run.code],
            detail: windowNotOpened(run.detail, windowDeployRoleName(x.window)),
          };
      }
      if (run.ok) return observed(run.value);
      if (scope.deployRoleSuffix !== "V2") return failed(WINDOW_FAILURE[run.code]);
      return {
        failed: WINDOW_FAILURE[run.code],
        detail: windowNotOpened(run.detail, windowDeployRoleName(x.window), run.heldUntilMs),
      };
    } catch (e) {
      if (e instanceof SetupWindowSessionEnded) throw e;
      if (e instanceof RetryPersistenceUnavailable || e instanceof RetrySubmissionPending)
        return {
          failed: e instanceof RetrySubmissionPending ? "RetrySubmissionPending" : "RetryPersistenceUnavailable",
          detail: e instanceof RetrySubmissionPending ? RETRY_PENDING : RETRY_UNREAD,
        };
      if (reservedRetry && id && !verifiedTerminal.has(id)) {
        if (e instanceof WindowCleanupError)
          x.report?.("The deploy window could not be verified closed. The durable retry reservation remains pending.");
        return { failed: "RetrySubmissionPending", detail: RETRY_PENDING };
      }
      if (e instanceof WindowCleanupError) {
        x.report?.("The deploy window could not be verified closed. Check the stack operation before retrying.");
        const value = e.value;
        if (e.cause instanceof RetrySubmissionPending || e.cause instanceof RetryPersistenceUnavailable)
          return {
            failed: e.cause.name,
            detail: e.cause instanceof RetrySubmissionPending ? RETRY_PENDING : RETRY_UNREAD,
          };
        return {
          failed: e.cause ? codeOf(e.cause) : "WindowCleanupUnverified",
          ...(typeof value === "object" && value !== null && "detail" in value && isEcsRemovalDetail(value.detail)
            ? { detail: `${value.detail} The deploy window could not be verified closed.` }
            : {}),
        };
      }
      if (name === STACK_NAMES.runtime && e instanceof AwsCallError && e.action === "DescribeStacks")
        return {
          failed:
            e.code === "ValidationError" && e.detail === "Stack does not exist"
              ? "OriginalStackAbsent"
              : "OriginalStackUnread",
          ...(id
            ? {
                detail: ecsRemovalDetail(id, tokenOf(id), e.detail === "Stack does not exist" ? "absent" : "unread"),
              }
            : {}),
        };
      if (e instanceof PodIdentityStop) return { failed: e.code, detail: e.detail };
      if (e instanceof AwsCallError && e.httpStatus !== null && e.detail !== "Stack does not exist")
        return { failed: e.code, awsError: e };
      return failed(codeOf(e));
    }
  }

  const repositories = x.inventory.rows.filter(
    (r) => r.kind === "AWS::ECR::Repository" && r.origin === `stack:${RELEASE_STACK}`,
  );
  async function checkReleaseRepositories(region: string): Promise<boolean> {
    if (repositories.length !== 2) return false;
    for (const repository of repositories) {
      if ((await ops.liveIdentity(repository.kind, repository.id, region, scope.install)) !== null) return false;
    }
    return true;
  }

  let releasePrepared: Promise<string | null> | undefined;
  async function prepareReleaseRepositories(
    region: string,
    parameters: PlanStep["release_parameters"],
  ): Promise<StepRun> {
    const id = x.targets?.[RELEASE_STACK];
    if (!parameters || id == null || x.prepareReleaseStore === undefined)
      return failed("ReleaseStoreIdentityNotApproved");
    // The shipped repository policies deny direct image deletion by the administrator. The existing Retiring
    // update enables EmptyOnDelete under Wardensec-Deploy, on this exact stack only.
    if (!(await checkReleaseRepositories(region))) return failed("RepositoryIdentityUnverified");
    await verifyMembers(RELEASE_STACK, id);
    releasePrepared ??= x.prepareReleaseStore(
      id,
      async () => {
        await verifyMembers(RELEASE_STACK, id);
        if (!(await checkReleaseRepositories(region))) throw new Error("the approved release repositories changed");
      },
      parameters,
    );
    const fault = await releasePrepared;
    if (fault === null) return "removed";
    x.report?.(`${id}: ${fault}`);
    return failed("ReleaseStoreNotPrepared");
  }

  async function decommissionStep(step: PlanStep): Promise<StepRun> {
    // Without a decommission in force the retire functions refuse every step, so nothing starts.
    if (decommission() === null) return failed("NoDecommissionInForce");
    if (orgEstate) {
      const g = await guards.detachInstallGuard(step.id);
      if (typeof g === "object") return g;
    }
    // The retire functions judge the signed decommission in their own fold; this step only confirms it is in force.
    return "removed";
  }

  async function observedKube(requireRead = false): Promise<string[]> {
    const proof = await invokeRetire(VERIFY_CLUSTER).catch(() => null);
    if (proof?.ok && proof.observations) {
      if (proof.namespace) x.observeNamespace?.(proof.namespace);
      return proof.observations;
    }
    const detail = proof && !proof.ok && proof.detail ? proof.detail : KUBE_CLEANUP_UNREAD;
    if (requireRead) {
      x.report?.(detail);
      throw new Error(detail);
    }
    return [detail];
  }

  async function kubeStep(step: PlanStep): Promise<StepRun> {
    const p = step.place;
    if (p === null || isAwsPlace(p) || p.cluster !== hubCluster || hubCluster === "")
      return failed("OutsideRetireReach");
    if (step.action === "remove_namespaced_objects" && step.target !== RETIRE_NAMESPACE)
      return failed("OutsideRetireReach");
    const r = await retired("cluster");
    if (!r?.ok) {
      const lines = [...(r?.detail ? [r.detail] : []), ...(await observedKube())];
      return {
        failed: r?.code ?? "RetireNoAnswer",
        detail: [...new Set(lines)].join("\n"),
        ...(r?.done?.length ? { done: r.done } : {}),
      };
    }
    if (r.namespace) x.observeNamespace?.(r.namespace);
    return r.done.length || r.namespace?.keptAfterSignature?.length ? "removed" : "absent";
  }

  function retainedStep(step: PlanStep, region: string, deferWait: RetainedWait): Promise<StepRun> {
    if (step.id === null || step.kind === null) return Promise.resolve(failed("NoPhysicalId"));
    return ops.removeRetained(step.kind, step.id, region, scope.install, deferWait);
  }

  async function run(step: PlanStep, deferWait: RetainedWait = false): Promise<StepRun> {
    await pins();
    if (step.phase === "kubernetes") return kubeStep(step);
    if (step.action === "confirm_decommission") return decommissionStep(step);
    // Only v0.1.0's plans have this step: wardensec-org is the management account's, and this session never deletes it.
    if (step.action === "delete_stack" && step.target === STACK_NAMES.org)
      return { failed: "ManagementAccountAct", detail: EARLIER_ORG_STEP };
    const region = ours(step);
    if (region === null) return failed("OutsideSessionReach");
    if (PINNED_ACTIONS.has(step.action)) {
      const refused = await heldToStack(step);
      if (refused !== null) return refused;
    }
    switch (step.action) {
      case "delete_stack": {
        const auditRegion = memberAuditRegion(step.target);
        if (auditRegion !== null) {
          const id = x.targets?.[step.target];
          if (
            step.by !== "retire" ||
            region !== auditRegion ||
            step.id !== id ||
            (id !== null && !removalArn(id, step.target, scope))
          )
            return failed("StackIdentityNotApproved");
        }
        if (isDefendClusterStack(step.target)) {
          const id = x.targets?.[step.target];
          if (step.by !== "retire" || !id || !removalArn(id, step.target, { ...scope, region }) || step.id !== id)
            return failed("StackIdentityNotApproved");
        }
        if (step.by === "retire" && retireStacks.has(step.target)) {
          if (x.afterHub) {
            const id = x.targets?.[step.target];
            if (id === null)
              return (await readRemovalStack(x.admin, scope, step.target)) === null
                ? "absent"
                : failed("StackIdentityNotApproved");
            if (!id) return failed("StackIdentityNotApproved");
            if (step.target === STACK_NAMES.runtime) return deleteStack(step.target, region);
            const status = (await readRemovalStack(x.admin, scope, step.target, id))?.StackStatus;
            if (status === "DELETE_COMPLETE") return waitDeleted(step.target, id, tokenOf(id));
            return failed("RemovalUnattributed");
          }
          // Shared traffic first: the retire function deletes every retire stack in one call, so both checks pass
          // before any of them is asked for. A refusal deletes nothing and the next run checks again.
          const hub = x.targets?.[STACK_NAMES.hub];
          const cluster = x.targets?.[STACK_NAMES.cluster];
          for (const check of [
            hubCluster && hub ? () => sharedPrivateDns(x.admin, scope, hub) : null,
            cluster ? () => nodeTraffic(x.admin, scope, cluster) : null,
          ]) {
            const c = check === null ? null : await check();
            if (c !== null && !c.ok) return { failed: c.code, detail: c.lines.join("\n") };
          }
          const r = await retired("stacks");
          if (r === null) return failed("RetireNoAnswer");
          if (!r.ok) {
            return {
              failed: r.code,
              ...(r.retryAt === undefined ? {} : { retryAt: r.retryAt }),
              ...(r.detail ? { detail: r.detail } : {}),
              ...(r.done?.length ? { done: r.done } : {}),
            };
          }
          const id = x.targets?.[step.target];
          if (id === null) return "absent";
          if (id === undefined) return failed("StackIdentityNotApproved");
          if (!(await stackGone(step.target))) return failed("RemovalUnattributed");
          x.recordCompletion?.(step.target, id);
          return "removed";
        }
        if (!WARDEN_STACK.test(step.target)) return failed("StackNotWardensec");
        return deleteStack(step.target, region);
      }
      case "turn_off_deletion_protection":
        if (step.id === null) return failed("NoPhysicalId");
        if (step.target !== "Alb" && step.target !== "UserPool") return failed("NoVerbForKind");
        if (step.target === "Alb") {
          const id = x.targets?.[STACK_NAMES.edge];
          if (!id) return failed("StackIdentityNotApproved");
          const ownerName = x.targets?.[SIGN_IN_STACK] === null ? STACK_NAMES.base : SIGN_IN_STACK;
          const baseId = x.targets?.[ownerName],
            evidence = x.removalEvidence?.()?.stacks[ownerName];
          return unprotectEdgeForRemoval({
            aws: x.admin,
            window: x.window,
            scope,
            stackId: id,
            alb: step.id,
            evidence: x.removalEvidence?.()?.stacks[STACK_NAMES.edge],
            base: baseId && evidence ? { id: baseId, evidence } : undefined,
            sleep: x.sleep,
            verify: async () => {
              if ((await heldToStack(step)) !== null) throw new Error("EdgeRemovalIdentity");
            },
          });
        }
        return ops.protectionOff(step.target, step.id, region);
      case "empty_before_delete":
        if (step.id === null) return failed("NoPhysicalId");
        if (scope.deployRoleSuffix === "V2" && step.id === `wardensec-release-${scope.account}-${scope.install}`) {
          if (!x.freshFoundation) return failed("FoundationRemovalNotApproved");
          await x.freshFoundation.drain();
          return "removed";
        }
        return /Repository$/.test(step.target)
          ? prepareReleaseRepositories(region, step.release_parameters)
          : ops.emptyBucket(step.id, region, false, scope.install);
      case "delete_retained":
      case "schedule_key_deletion":
        return retainedStep(step, region, deferWait);
      case "delete_trail":
        if (step.id === null) return failed("NoPhysicalId");
        if (step.id !== `arn:${scope.partition}:cloudtrail:${region}:${scope.account}${TRAIL_NAME}`)
          return failed("IdNotStackOwned");
        if (!x.inventory.rows.some((r) => r.kind === "AWS::CloudTrail::Trail" && r.id === step.id))
          return failed("TrailIdentityNotApproved");
        try {
          const tags = await x.admin.call(
            "cloudtrail",
            "ListTags",
            { ResourceIdList: [step.id] },
            TrailTags,
            at(region),
          );
          const only = tags.ResourceTagList[0];
          if (
            tags.NextToken ||
            tags.ResourceTagList.length !== 1 ||
            only?.ResourceId !== step.id ||
            !removalOwned(
              scope,
              [],
              only.TagsList.filter((t) => t.Key === "wardensec:install").map((t) => t.Value),
            )
          )
            return failed("TrailOwnershipUnverified");
          x.report?.(`Kept ${step.id}: CloudTrail did not establish whether it was created again under the same ARN.`);
          return failed("TrailContinuityUnverified");
        } catch (e) {
          return codeOf(e) === "TrailNotFoundException" ? "absent" : failed(codeOf(e));
        }
      case "delete_stackset_instances":
      case "delete_stackset":
        return memberStackSet(x.admin, step);
      default:
        return failed("NoVerbForStep");
    }
  }

  async function stackGone(name: string): Promise<boolean> {
    const id = x.targets?.[name];
    if (!id) return false;
    if (name !== STACK_NAMES.runtime) {
      if (
        !(await removalCompleted(x.admin, scope, name, id, tokenOf(id))) ||
        (x.verifySubmission && !(await x.verifySubmission(name, id, tokenOf(id))))
      )
        return false;
      if (name === STACK_NAMES.edge || name === SIGN_IN_STACK || name === STACK_NAMES.base) {
        const evidence = x.removalEvidence?.()?.stacks[name];
        if (!evidence) return false;
        const ownerName = x.targets?.[SIGN_IN_STACK] === null ? STACK_NAMES.base : SIGN_IN_STACK;
        const baseId = x.targets?.[ownerName],
          baseEvidence = x.removalEvidence?.()?.stacks[ownerName];
        await verifyEdgeRemoval(
          x.admin,
          scope,
          name,
          { id, evidence },
          baseId && baseEvidence ? { id: baseId, evidence: baseEvidence } : undefined,
        );
      }
      return true;
    }
    try {
      const fence = await retryFenceFor(id, scope.region);
      const reservation = await fence.load();
      const exact = await readRemovalStack(x.admin, scope, name, id);
      if (
        exact?.StackStatus !== "DELETE_COMPLETE" ||
        (await ecsFailedSettlement(x.admin, scope, id, tokenOf(id), "DELETE_COMPLETE", reservation.preceding?.end)) !==
          true
      )
        return false;
      if (
        !(await fence.unchanged(reservation)) ||
        (x.verifySubmission && !(await x.verifySubmission(name, id, tokenOf(id))))
      )
        return false;
      const current = await readRemovalStack(x.admin, scope, name);
      return current === null || (current.StackId === id && current.StackStatus === "DELETE_COMPLETE");
    } catch {
      return false;
    }
  }

  let hubRead = x.afterHub === true;
  const hubGone = async (): Promise<boolean> => (hubRead ||= await stackGone(STACK_NAMES.hub).catch(() => false));

  /** A stack of the stacks step not yet removed: deleting under this removal's token, never asked to, or failed. */
  async function unfinished(name: string, id: string): Promise<StackObservation> {
    const status = (await readRemovalStack(x.admin, scope, name, id))?.StackStatus;
    if (status === "DELETE_IN_PROGRESS")
      return (await stackEventAttributed(x.admin, scope, name, id, tokenOf(id), status)) &&
        (!x.verifySubmission || (await x.verifySubmission(name, id, tokenOf(id))))
        ? "deleting"
        : "RemovalUnconfirmed";
    if (status === "DELETE_FAILED") return "StackStillPresent";
    return status === undefined || status.startsWith("DELETE_") ? "RemovalUnconfirmed" : "not_started";
  }

  async function verifyCompleted(step: PlanStep, status: "done" | "absent"): Promise<boolean> {
    if (step.action === "delete_stack")
      return x.targets?.[step.target] === null
        ? status === "absent" && (await readRemovalStack(x.admin, scope, step.target)) === null
        : status === "done" && (await stackGone(step.target));
    if (step.action === "confirm_decommission") {
      if (!decommission() && !(await stackGone(STACK_NAMES.hub))) return false;
      if (!orgEstate) return true;
      // wardensec-org also grants this read, and goes after the hub. The detach this run recorded then lets the rest go
      // on, AWS refuses what a guard still denies, and organizationState keeps the uninstall from finishing unread.
      return (await guards.installGuardGone(step.id)) ?? (await hubGone());
    }
    if (step.phase === "kubernetes") {
      if (await stackGone(STACK_NAMES.hub)) return true;
      const ref = decommission();
      if (ref !== null && ref === verifiedClusterRef) {
        x.beforeWrite?.();
        return true;
      }
      verifiedClusterRef = null;
      let proof = await invokeRetire(VERIFY_CLUSTER);
      for (const delay of [1000, 2000]) {
        if (proof && (proof.ok || proof.code !== "RetireDeleteFailed")) break;
        await x.sleep(delay);
        if (decommission() !== ref) return false;
        proof = await invokeRetire(VERIFY_CLUSTER);
      }
      if (proof?.ok && proof.done.length === 0 && ref !== null && ref === decommission()) {
        verifiedClusterRef = ref;
        return true;
      }
      if (proof?.ok) for (const line of proof.observations ?? []) x.report?.(line);
      x.report?.(proof?.ok ? KUBE_CLEANUP_PENDING : (proof?.detail ?? KUBE_CLEANUP_UNREAD));
      return false;
    }
    // These only read, and complete only when the resource is already absent.
    if (step.action === "delete_trail") return (await run(step)) === "absent";
    if (step.action === "delete_stackset" || step.action === "delete_stackset_instances")
      return memberStackSetSettled(x.admin, step, x.report);
    const region = ours(step);
    if (!region || !step.id) return false;
    if (step.action === "turn_off_deletion_protection") {
      if (step.target === "Alb") {
        if (await stackGone(STACK_NAMES.edge)) return true;
        try {
          const got = await x.admin.call(
            "elasticloadbalancing",
            "DescribeLoadBalancerAttributes",
            { LoadBalancerArn: step.id },
            z.object({ Attributes: z.array(z.object({ Key: z.string(), Value: z.string() })) }),
            at(region),
          );
          const protection = got.Attributes.filter((a) => a.Key === "deletion_protection.enabled");
          if (protection.length === 1 && protection[0]?.Value === "false") return true;
          x.report?.(ALB_PROTECTION_UNVERIFIED);
          return false;
        } catch (error) {
          if (codeOf(error) === "LoadBalancerNotFound") return true;
          x.report?.(`Could not read the approved load balancer’s deletion protection (${codeOf(error)}).`);
          return false;
        }
      }
      try {
        const got = await x.admin.call(
          "cognito-idp",
          "DescribeUserPool",
          { UserPoolId: step.id },
          z.object({ UserPool: z.object({ DeletionProtection: z.string() }) }),
          at(region),
        );
        return got.UserPool.DeletionProtection === "INACTIVE";
      } catch (error) {
        return codeOf(error) === "ResourceNotFoundException";
      }
    }
    if (!step.kind) return false;
    if (step.action === "empty_before_delete") {
      if (step.kind === "AWS::ECR::Repository") {
        if (await stackGone(RELEASE_STACK)) return true;
        const id = x.targets?.[RELEASE_STACK];
        return (
          !!id &&
          (await readRemovalStack(x.admin, scope, RELEASE_STACK, id))?.Parameters?.some(
            (p) => p.ParameterKey === "Retiring" && p.ParameterValue === "yes",
          ) === true
        );
      }
      try {
        // An empty bucket fits in one complete page; a page that names a next one, or contradicts itself, is not empty.
        const [versions] = await callAllPages(
          x.admin,
          "s3",
          "ListObjectVersions",
          { Bucket: step.id, ExpectedBucketOwner: x.account, MaxKeys: 1 },
          z.object({ Versions: z.array(Any).optional(), DeleteMarkers: z.array(Any).optional() }),
          { ...at(region), maxPages: 1 },
        );
        return !versions?.Versions?.length && !versions?.DeleteMarkers?.length;
      } catch (error) {
        return codeOf(error) === "NoSuchBucket";
      }
    }
    if (step.action === "schedule_key_deletion") {
      const arn = x.identities?.get(retainedIdentityKey(step.kind, step.id, region, scope.install));
      if (!arn) return false;
      try {
        const kms = await signedClientOf(x)("kms", "TrentService", region);
        const scheduled = await readKeySchedule(kms, arn, x.now, x.sleep);
        return scheduled !== null;
      } catch {
        return false;
      }
    }
    if (needsContinuity(step.kind)) {
      const state = await ops.liveIdentity(step.kind, step.id, region, scope.install);
      return state === "absent";
    }
    if (step.kind === "AWS::ECS::TaskDefinition") {
      const family = taskFamilyOf(step.id, x.account, region);
      if (!family || !x.identities) return false;
      const signed = signedClientOf(x);
      return taskRevisionsGone(
        await signed("ecs", "AmazonEC2ContainerServiceV20141113", region),
        await signed("tagging", "ResourceGroupsTaggingAPI_20170126", region),
        family,
        { ...scope, region },
        x.identities,
        x.recordBatch,
      );
    }
    try {
      if (step.kind === "AWS::Cognito::UserPool")
        await x.admin.call("cognito-idp", "DescribeUserPool", { UserPoolId: step.id }, Any, at(region));
      else if (step.kind === "AWS::Route53::HostedZone")
        await x.admin.call(
          "route53",
          "ListResourceRecordSets",
          { HostedZoneId: step.id, MaxItems: 1 },
          Any,
          at(region),
        );
    } catch (error) {
      return (
        (step.kind === "AWS::Cognito::UserPool" && codeOf(error) === "ResourceNotFoundException") ||
        (step.kind === "AWS::Route53::HostedZone" && codeOf(error) === "NoSuchHostedZone")
      );
    }
    return false;
  }

  return {
    async run(step, deferWait) {
      const after = inOrganization && afterHubStep(step, x.afterHub === true) && (await hubGone());
      const held = after ? await guards.hold() : null;
      if (held !== null) return { failed: "HubGuardsAttached", detail: held };
      const out = await run(step, deferWait);
      return withStoppedWords(after ? guards.explain(out) : out);
    },
    organizationHold: async () => (inOrganization && (await hubGone()) ? guards.hold() : null),
    ...(inOrganization ? { organizationState: guards.state } : {}),
    sleep: x.sleep,
    closeOwnWindow,
    ...(x.targets?.[STACK_NAMES.runtime] && (x.afterHub || !x.removalEvidence)
      ? {
          stopScannerSchedule: () =>
            x.afterHub || decommission() ? scannerOff() : Promise.resolve(failed("NoDecommissionInForce")),
        }
      : {}),
    stackStatus: (name) => lastStackStatus.get(name),
    blockedStacks: () => blockedStacks(x.admin, scope, x.targets ?? {}),
    groupedStacks: x.afterHub ? [] : retireOrder,
    askMs: MAX_INVOKE_DEADLINE_MS,
    verifyCompleted,
    ...(x.targets && !x.afterHub && x.removalEvidence
      ? {
          async freezeWriters(): Promise<StepRun> {
            if (!decommission()) return failed("NoDecommissionInForce");
            const evidence = x.removalEvidence?.();
            if (!evidence || !x.targets) return failed("StackIdentityNotApproved");
            const id = x.targets[STACK_NAMES.runtime];
            const workloads = async (deadline: number, controls: ScannerStop) => {
              if (id) {
                const tasks = await drainTasks(id, deadline, controls);
                if (typeof tasks === "object")
                  throw new AwsWriterUnverified("the ECS schedules, services or tasks", tasks.detail);
                return;
              }
              if (hubCluster === "") return;
              const r = await invokeRetire(FREEZE_WRITERS, deadline);
              if (!r?.ok) throw new AwsWriterUnverified("the Kubernetes workloads", r?.detail);
            };
            const ref = decommission();
            if (!ref) return failed("NoDecommissionInForce");
            const { startAttempt, reportAttempt } = x;
            if (!startAttempt || !reportAttempt) return failed("RETIRE_WRITER_UNVERIFIED");
            let started = false;
            try {
              await startAttempt(ref);
              started = true;
              await freezeAwsWriters(
                {
                  ...x,
                  markRemovalStarted: x.markRemovalStarted,
                  // The gate's unconfirmed attempt expires during a long drain. Closing it by token
                  // first proves no other session took over before we start the fresh readbacks.
                  renewAttempt: async (check) => {
                    await reportAttempt(ref, null);
                    started = false;
                    check();
                    await startAttempt(ref);
                    started = true;
                  },
                  confirmedWriters: async (report) => {
                    const accepted = await reportAttempt(ref, report);
                    x.report?.(
                      `The removal session confirmed that every writer stopped at ${new Date(accepted.at).toISOString()}.`,
                    );
                  },
                  announceEnding: x.endingNotice
                    ? async (check: () => void) => {
                        const text = x.endingNotice?.text();
                        const topics = [
                          ...new Set(
                            [topic, x.hub.outputs.PagerTopicArn].filter((value): value is string => Boolean(value)),
                          ),
                        ];
                        if (!text || topics.length === 0) {
                          x.report?.(
                            "The removal notice could not be sent, so removal continues under the signed approval.",
                          );
                          return;
                        }
                        let failed = false;
                        for (const TopicArn of topics) {
                          try {
                            if (
                              !new RegExp(
                                `^arn:${scope.partition}:sns:${scope.region}:${scope.account}:wardensec-(notices?|pager)$`,
                              ).test(TopicArn)
                            )
                              throw new Error("the delivery topic was not verified");
                            check();
                            const reservation = x.endingNotice?.reserve(TopicArn);
                            if (reservation === "accepted") continue;
                            if (reservation !== "reserved") {
                              failed = true;
                              continue;
                            }
                            const accepted = await x.admin.call(
                              "sns",
                              "Publish",
                              { TopicArn, Subject: "Warden removal", Message: text },
                              z.object({ MessageId: z.string().min(1) }),
                              { beforeSend: check },
                            );
                            x.endingNotice?.accepted(TopicArn, accepted.MessageId);
                          } catch {
                            failed = true;
                          }
                        }
                        if (failed)
                          x.report?.(
                            "The removal notice could not be confirmed, so removal continues under the signed approval.",
                          );
                      }
                    : undefined,
                },
                scope,
                x.targets,
                evidence,
                workloads,
                id
                  ? async (controls) => {
                      const result = await scannerOff(controls);
                      if (typeof result === "object")
                        throw new AwsWriterUnverified("the ECS scan schedule", result.detail);
                    }
                  : undefined,
                undefined,
                async (name, id, status) => {
                  if (status === "DELETE_COMPLETE") return stackGone(name);
                  if (!x.priorApproval && !x.verifySubmission) return false;
                  return (await unfinished(name, id)) === "deleting";
                },
              );
              return "removed";
            } catch (error) {
              if (started) await reportAttempt(ref, null).catch(() => undefined);
              if (error instanceof AttemptRefusal) return { failed: error.code, detail: error.message };
              return {
                failed: "RETIRE_WRITER_UNVERIFIED",
                detail:
                  error instanceof AwsWriterUnverified
                    ? error.message
                    : "Check the signed window and run uninstall again.",
              };
            }
          },
        }
      : {}),
    async stackOutcomes(steps) {
      const outcomes = new Map<number, StackObservation>();
      if (!memo.has("stacks")) return outcomes;
      for (const step of steps.filter(
        (s) => s.action === "delete_stack" && s.by === "retire" && retireStacks.has(s.target),
      )) {
        const id = x.targets?.[step.target];
        if (id === undefined) continue;
        try {
          if (id === null) {
            outcomes.set(
              step.n,
              (await readRemovalStack(x.admin, scope, step.target)) === null ? "absent" : "StackStillPresent",
            );
          } else {
            const removed = await stackGone(step.target);
            if (removed) {
              x.recordCompletion?.(step.target, id);
              outcomes.set(step.n, "done");
            } else outcomes.set(step.n, await unfinished(step.target, id));
          }
        } catch {
          outcomes.set(step.n, "RemovalUnconfirmed");
        }
      }
      return outcomes;
    },
    async approvalEvidence(plan) {
      if (plan.steps.some((step) => step.id !== null && isWithheldId(step.id)))
        throw new Error("A removal step needs the physical address of a withheld resource.");
      if (x.partialCluster) for (const line of await observedKube(true)) x.report?.(line);
      if (x.priorApproval === true) return [];
      const evidence: string[] = [];
      const ref = decommission();
      if (ref && hubCluster && !x.afterHub && !x.partialCluster) {
        const ids = approvedKubeObjects(x.inventory, hubCluster);
        if (ids.length) {
          const result = await x.retire({
            step: INSPECT_CLUSTER,
            decommission_ref: ref,
            kube_cluster: hubCluster,
            kube_objects: ids,
          });
          const answer = z
            .object({
              ok: z.literal(true),
              step: z.literal(INSPECT_CLUSTER),
              data: z.array(z.string().refine((id) => ids.includes(id))).max(512),
            })
            .parse(result);
          evidence.push(...answer.data.map((id) => keptAfterSignatureLine(displayObject(id))));
        }
      }
      for (const step of plan.steps) {
        if (
          step.id === null ||
          step.kind === null ||
          !["empty_before_delete", "delete_retained", "schedule_key_deletion"].includes(step.action)
        )
          continue;
        const region = ours(step);
        if (region === null || (await heldToStack(step)) !== null) continue;
        const identity = await ops.approveIdentity(step.kind, step.id, region, scope.install);
        if (identity !== undefined) evidence.push(`  ${step.target}: ${identity}`);
      }
      return [...new Set(evidence)];
    },
    takesNoticeTopic: (step) =>
      step.action === "delete_stack" &&
      (step.target === STACK_NAMES.hub || (step.by === "retire" && retireStacks.has(step.target))),
    async writeProgress(key, json, begin) {
      const install = /^wardensec-state-[0-9]{12}-([a-z2-7]{8})$/.exec(stateBucket)?.[1];
      const report = readProgress(JSON.parse(json));
      if (!report || report.install_id !== install || key !== progressKey(report.uninstall_id))
        throw new Error("invalid uninstall progress");
      const version = x.stateVersion?.();
      if (install !== scope.install || !version) throw new Error("the original state bucket could not be verified");
      const target = { Bucket: stateBucket, ExpectedBucketOwner: x.account, Key: `wardensec/${install}/${key}` };
      await x.admin.call(
        "s3",
        "HeadObject",
        { ...target, VersionId: version },
        z.object({ VersionId: z.literal(version) }),
      );
      const tags = await x.admin.call(
        "s3",
        "GetBucketTagging",
        { Bucket: stateBucket, ExpectedBucketOwner: x.account },
        z.object({ TagSet: z.array(z.object({ Key: z.string(), Value: z.string() })) }),
      );
      if (
        !removalOwned(
          scope,
          [],
          tags.TagSet.filter((t) => t.Key === "wardensec:install").map((t) => t.Value),
        )
      )
        throw new Error("state bucket ownership changed");
      if (Buffer.byteLength(json) > PROGRESS_BYTES) throw new Error("uninstall progress exceeds the size limit");
      const read = async () => {
        const got = await x.admin.call(
          "s3",
          "GetObject",
          target,
          z.object({
            ContentLength: z.number().int().min(0).max(PROGRESS_BYTES),
            ETag: z.string(),
            Body: z.custom<{ transformToByteArray(): Promise<Uint8Array> }>(),
          }),
        );
        const bytes = await got.Body.transformToByteArray();
        if (bytes.length !== got.ContentLength) throw new Error("incomplete progress record");
        return { body: bytes, etag: got.ETag };
      };
      if (begin) {
        const object = await read();
        const prior = readProgress(JSON.parse(Buffer.from(object.body).toString("utf8")));
        if (!prior) throw new ProgressWriteError("RETIRE_PROGRESS_UNCHECKED");
        return prior;
      }
      return saveProgress(report, {
        put: async (condition) => {
          await x.admin.call(
            "s3",
            "PutObject",
            {
              ...target,
              ...condition,
              Body: json,
              ContentType: "application/json",
              ChecksumAlgorithm: "SHA256",
            },
            Any,
          );
        },
        read,
        lost: (e, creating) =>
          e instanceof AwsCallError &&
          (e.httpStatus === 412 || (!creating && e.httpStatus === 409 && e.code === "ConditionalRequestConflict")),
      }).catch((error: unknown) => {
        if (error instanceof AwsCallError) throw new ProgressWriteError("RETIRE_PROGRESS_WRITE_FAILED", codeOf(error));
        throw error;
      });
    },
    async mail(subject, lines) {
      if (x.endingNotice) return false;
      if (!/^arn:aws[a-z-]*:sns:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]{1,256}$/.test(topic)) return false;
      try {
        await x.admin.call(
          "sns",
          "Publish",
          { TopicArn: topic, Subject: subject.slice(0, 99), Message: lines.join("\n") },
          Any,
        );
        return true;
      } catch {
        return false;
      }
    },
    tagSearch: afterUninstallSearch(x),
    now: x.now,
  };
}

/** The trail facts for the plan: undefined when the install made no trail (no inventory row names one). */
/**
 * The front door's part of the uninstall (`warden edge remove`): the plan's steps for the edge stack, or for the
 * address stack and its retained zone, each run through these ports in order, stopping at the first that fails.
 * Every step is the administrator's own; a delete of a stack that runs as Wardensec-Deploy opens the administrator's
 * window and holds it until the delete reads an end state.
 */
export async function frontDoorRun(
  ports: Required<Pick<UninstallPorts, "run" | "approvalEvidence">>,
  inventory: InstallInventory,
  scope: FrontDoorScope,
): Promise<{ text: string; outcome: StepRun }[]> {
  const out: { text: string; outcome: StepRun }[] = [];
  const steps = frontDoorSteps(inventory, scope);
  await ports.approvalEvidence({ steps });
  for (const step of steps) {
    const outcome = await ports.run(step);
    out.push({ text: stepText(step), outcome });
    if (typeof outcome === "object") break;
  }
  return out;
}

export async function trailFactsOf(
  admin: AwsCaller,
  inv: InstallInventory,
  hub: Pick<RemovalScope, "partition" | "region" | "account">,
): Promise<TrailFacts | null | undefined> {
  if (inventoryTrail(inv) === undefined) return undefined;
  const expected = `arn:${hub.partition}:cloudtrail:${hub.region}:${hub.account}${TRAIL_NAME}`;
  const { trailList } = await admin.call("cloudtrail", "DescribeTrails", { includeShadowTrails: false }, Trails, {
    region: hub.region,
  });
  const arns = new Set(trailList.map((t) => t.TrailARN));
  if (!arns.has(expected)) return undefined;
  const ours = inv.rows.some(
    (row) =>
      row.kind === "AWS::CloudTrail::Trail" &&
      row.id === expected &&
      isAwsPlace(row.place) &&
      row.place.region === hub.region &&
      row.place.account === hub.account,
  );
  if (!ours && inv.unread.some((gap) => gap.source === "stack")) return null;
  return {
    place: { account: hub.account, region: hub.region },
    arn: expected,
    warden_created: ours,
    other_trails: arns.size - 1,
  };
}

/**
 * Shared readback only: no window, retirement, journal writes or removal ports. Each resource still carrying the
 * install's tag, read from its own service (tag-states.ts): a stale tag is marked as such; AWS's record
 * of a deleted resource carries `record`, and one whose state could not be read carries `unread`, the command that
 * reads it.
 */
export function afterUninstallSearch(
  x: Pick<
    UninstallPortsInput,
    "admin" | "credentials" | "transport" | "account" | "region" | "inventory" | "now" | "partition"
  >,
): () => Promise<unknown> {
  const partition = x.partition ?? "aws";
  return async () => {
    const installId = x.inventory.install_id;
    const places = new Map<string, { account: string; region: string }>();
    for (const r of [...x.inventory.rows, ...x.inventory.drift.unexpected]) {
      if (!isAwsPlace(r.place)) continue;
      // Another administrator's stacks are not this removal's to prove gone: the report names them as not searched.
      if (elsewhereOwned(r, x.account)) continue;
      // Any other place this session does not reach leaves the proof not read, never passed.
      if (r.place.account !== x.account) return null;
      const region = r.place.region === "global" ? x.region : r.place.region;
      places.set(region, { account: r.place.account, region });
    }
    places.set(x.region, { account: x.account, region: x.region });
    const bucketRegions = new Map<string, string>(
      x.inventory.rows.flatMap((r) =>
        r.kind === "AWS::S3::Bucket" &&
        r.id !== "" &&
        !r.quarantined &&
        isAwsPlace(r.place) &&
        r.place.account === x.account &&
        r.place.region !== "global"
          ? [[`arn:${partition}:s3:::${r.id}`, r.place.region] as const]
          : [],
      ),
    );
    const byArn = new Map<string, { account: string; region: string; arn: string }>();
    for (const p of [...places.values()].sort((a, b) => a.region.localeCompare(b.region))) {
      const creds = await x.credentials();
      const tags = taggingClient({ region: p.region, credentials: () => creds, transport: x.transport });
      for (const arn of await installTagArns(tags, installId, { maxPages: MAX_PAGES, maxItems: 10_000 })) {
        if (!byArn.has(arn)) byArn.set(arn, { ...p, region: bucketRegions.get(arn) ?? p.region, arn });
      }
    }
    const indexed = new Set(byArn.keys());
    for (const row of x.inventory.rows) {
      if (
        row.origin !== `stack:${STACK_NAMES.hub}` ||
        row.name !== "CodeSigningProfile" ||
        row.kind !== "AWS::Signer::SigningProfile" ||
        row.state !== "present" ||
        row.quarantined ||
        !isAwsPlace(row.place) ||
        row.place.region !== x.region ||
        row.place.account !== x.account
      )
        continue;
      const prefix = `arn:${partition}:signer:${x.region}:${x.account}:/signing-profiles/`;
      const name = row.id.startsWith(prefix) ? row.id.slice(prefix.length) : row.id;
      if (!/^[A-Za-z0-9_]{2,64}$/.test(name)) continue;
      const arn = prefix + name;
      byArn.set(arn, { account: x.account, region: x.region, arn });
    }
    const readers = {
      admin: x.admin,
      signed: signedClientOf({ credentials: x.credentials, transport: x.transport }),
      now: x.now,
    };
    const listed: Record<string, unknown>[] = [];
    for (const l of byArn.values()) {
      const state = await tagState(readers, l.arn, { ...l, partition });
      if (state.is === "gone") {
        if (indexed.has(l.arn)) listed.push({ ...l, stale: true });
      } else if (state.is === "record")
        listed.push({
          ...l,
          record: { state: state.state, ...(state.until === undefined ? {} : { until: state.until }) },
        });
      else
        listed.push(
          state.is === "unread" ? { ...l, unread: state.read, ...(state.denied ? { denied: true } : {}) } : l,
        );
    }
    return listed;
  };
}

export { type ClusterRemovalControls, stoppedCluster, stoppedClusterFailure } from "./stopped-cluster.js";
