import { z } from "zod";
import { formatStop } from "../cli/stop-format.js";
import { regionalPriceSource, regionalRates } from "../footprint/list-prices.js";
import { DEPLOY_WINDOW_WORDS } from "../footprint/who-can-change.js";
import { isAccessDenied } from "../install/aws.js";
import {
  AWS_RETRY,
  AwsCallError,
  type AwsCaller,
  type AwsCallOptions,
  callAllListed,
  isTransient,
} from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../install/contract.js";
import { MAX_DEFEND_CONTROL_PLANE_SUBNETS } from "../install/defend-network.js";
import type { ClosestPublicZoneCut, DnsAnswerExpectation, DnsCutEvidence } from "../install/dns-cut.js";
import { type ControllerPodBinding, KubeClientError } from "../install/kube/client.js";
import {
  type ClusterAccess,
  type ClusterApiReader,
  missingPrerequisites,
  type ServedApis,
} from "../install/kube/prerequisites.js";
import { KubeTokenError } from "../install/kube/token.js";
import { discoverController } from "../launch/address.js";
import { Refusal } from "../launch/respond.js";
import { isStopCode } from "../model/exit.js";
import { sha256Hex } from "../model/primitives.js";
import { releaseCommand } from "../release/command.js";
import { imageRepository } from "../release/image-source.js";
import { ECS_EXEC_ROLE, ECS_EXEC_SCANNER_ROLE, ECS_EXEC_WORKER_ROLE } from "../runtime/ecs-workload-render.js";
import { PREFLIGHT_ROW } from "./act.js";
import type { SetupAction, SetupService } from "./actions.js";
import {
  buildParentZoneRows,
  preflightDnsOpts,
  readParentZone,
  readPreflightDns,
  resolveClosestPublicZoneCut,
} from "./address.js";
import { probeExistingAlertTopics } from "./alert-routes.js";
import type { Answers } from "./answers.js";
import { isScopedInstaller, type SetupAws } from "./aws.js";
import { judgeKubernetes, readServedVersions, type ServedVersions } from "./kube-versions.js";
import { APPLIER_QUOTA_UNREAD, canReserveApplier, readLambdaQuota } from "./lambda-quota.js";
import { type LogPolicyQuota, readLogPolicyQuota } from "./log-policy.js";
import { modelPreflightRows } from "./model-preflight.js";
import { IAM_USER_PEOPLE_ROLES, iamUserPeopleRoleProblem, resolveOperatorRoles } from "./operator-roles.js";
import { type ReviewShell, shellReviewRow, shellStop, splitRunnableCommand } from "./preflight-entry.js";
import { borrowedRoleBlock, consoleHttpsBlock, repositoryWarning } from "./pull-preflight.js";
import { PULL_BLOCK_WORDS, PULL_UNREAD_WORDS, type PullCheck } from "./pull-preflight-words.js";
import { defendControlPlaneProblem } from "./resolve-defend.js";
import {
  readEndpointReach,
  SHARED_ENDPOINTS,
  type SharedEndpointProof,
  sharedEndpointProof,
} from "./shared-endpoints.js";
import { pacedAll } from "./stack-reads.js";
import type { ActResult } from "./verify.js";

// A00 PREFLIGHT. WHAT IT REFUSES. Only what no later act could work around: a partition
// other than `aws`, a workstation clock more than five minutes from AWS's, a launcher older than the release's
// `min-launcher`, no cluster this release can run on, and a cluster that does not serve the kinds of the two controllers
// the chart relies on (the External Secrets Operator and the AWS Load Balancer Controller), when it was read.

export const CLOCK_SKEW_MAX_MS = 5 * 60_000;

/** The ECS stack's own network (infra/cloudformation/wardensec-base.yaml, resource OwnVpc). */
export const ECS_NETWORK_CIDR = "10.96.0.0/20";
const POD_IDENTITY_ADDON = "eks-pod-identity-agent";
const STACKSETS_PRINCIPAL = "member.org.stacksets.cloudformation.amazonaws.com";
// CloudWatch Logs standard ingestion, us-east-1 list price.

// Defend reserves one slot for each of four functions and Lambda requires 100 slots left unreserved.
const DEFEND_RESERVATION_MINIMUM = 104;
function reservationShortfall(quota: NonNullable<PreflightFacts["lambda"]>): string {
  return quota.concurrencyLimit < DEFEND_RESERVATION_MINIMUM
    ? "Ask AWS to raise the Concurrent executions quota before reserving capacity."
    : "Free unreserved capacity before reserving slots.";
}

export function defendConcurrencyNote(quota: PreflightFacts["lambda"]): string | null {
  return quota !== null && quota.unreserved < DEFEND_RESERVATION_MINIMUM
    ? `Defend will share Lambda concurrency. ${reservationShortfall(quota)}`
    : null;
}

export { readLambdaQuota };

import { buildNetworkQuotaRows, DEFAULT_VPC_QUOTA } from "./dns-handoff.js";
import { edgeNetworkRead, nodeSubnetsOf, type SetupAdvice } from "./edge-network.js";

export { DEFAULT_VPC_QUOTA };

// What stays after an uninstall, said at A00 in these words.
export const WHAT_STAYS =
  "Warden writes records nobody can delete for ten years, the root user included: a few kilobytes, cents a year. A quiet uninstall needs a signed off switch; with one approver that waits one hour. Without it, removal alarms as tampering, by design.";

export type PreflightStatus = "ok" | "posture" | "offer" | "refuse" | "unread";

import { CONTROLLER_SERVICE_ACCOUNT_NEED } from "./controller-identity.js";
import type { SessionAuth } from "./credentials.js";
import { formatSetupRefusal, raiseSetupRefusal } from "./refusal.js";

// The closed set of sentence ids. A refusal's id is what the act journal records as `refusal` (OBSERVABILITY-FIT ), so
// it is a code and never free text.
export const PREFLIGHT_SENTENCES = {
  CALLER: { refuses: false },
  [IAM_USER_PEOPLE_ROLES]: { refuses: true },
  DEFEND_CONTROL_PLANE_SUBNETS: { refuses: false },
  CONTROLLER_SERVICE_ACCOUNT: { refuses: true },
  EDGE_NETWORK: { refuses: true },
  SUBNET_ADDRESSES_LOW: { refuses: false },
  PARTITION_NOT_AWS: { refuses: true },
  CLOCK_SKEW: { refuses: true },
  LAUNCHER_TOO_OLD: { refuses: true },
  NO_CLUSTER: { refuses: true },
  CLUSTER_TOO_OLD: { refuses: true },
  CLUSTER_TOO_NEW: { refuses: true },
  // the two controllers the chart relies on and does not install, read from the cluster's API discovery.
  NO_EXTERNAL_SECRETS: { refuses: true },
  NO_LOAD_BALANCER_CONTROLLER: { refuses: true },
  CLUSTER_APIS: { refuses: false },
  INSTALL_PRESENT: { refuses: false },
  REVIEW_IN_PROGRESS: { refuses: true },
  SOURCE_READ_DENIED: { refuses: true },
  SOURCE_READ_UNREAD: { refuses: true },
  BOOTSTRAP_STACK_EXISTS: { refuses: true },
  BOOTSTRAP_ROLE_NAME_COLLISION: { refuses: true },
  MFA_IDP: { refuses: false },
  MFA_ATTESTED: { refuses: false },
  MFA_UNPROVEN: { refuses: false },
  ORGANISATION: { refuses: false },
  MANAGEMENT_ACCOUNT: { refuses: false },
  GUARD_POLICY_TYPES: { refuses: false },
  STACKSETS_TRUSTED_ACCESS: { refuses: false },
  STACKSETS_DELEGATED: { refuses: false },
  LAMBDA_CONCURRENCY: { refuses: false },
  IMAGE_STORE: { refuses: false },
  LAUNCHER: { refuses: false },
  LICENCE: { refuses: false },
  CLUSTER: { refuses: false },
  POD_IDENTITY_AGENT: { refuses: false },
  NETWORK_POLICY: { refuses: false },
  ACCESS_MODE_API: { refuses: false },
  ACCESS_MODE_MIXED: { refuses: false },
  // A02 creates the gate's access entries, which EKS refuses on a CONFIG_MAP cluster, so the switch comes first.
  ACCESS_MODE_CONFIG_MAP: { refuses: true },
  PRIVATE_ENDPOINT: { refuses: false },
  PRIVATE_ENDPOINT_OFF: { refuses: true },
  AUDIT_LOG: { refuses: false },
  AUDIT_LOG_OFF: { refuses: false },
  PARENT_ZONE: { refuses: false },
  PRIVATE_ZONE_SHADOW: { refuses: false },
  DNS_ANSWER_CONFLICT: { refuses: true },
  NO_WITNESS: { refuses: false },
  SINGLE_ACCOUNT_FENCES: { refuses: false },
  WORKSTATION: { refuses: false },
  EGRESS: { refuses: false },
  VPC_QUOTA: { refuses: true },
  LOG_POLICY_QUOTA: { refuses: true },
  MODEL_NOT_CALLABLE: { refuses: false },
  EIP_QUOTA: { refuses: false },
  IMAGE_PULL_UNREAD: { refuses: false },
  IMAGE_PULL_POLICY: { refuses: false },
  IMAGE_PULL_BLOCKED: { refuses: true },
  ECS_EIP_EXHAUSTED: { refuses: true },
  ADDRESS_RANGES: { refuses: false },
  ADDRESS_OVERLAP: { refuses: false },
  [SHARED_ENDPOINTS]: { refuses: true },
  WHAT_STAYS: { refuses: false },
  // ECS hosting: Warden runs in a network of its own, and no cluster is read or changed.
  ECS_HOSTING: { refuses: false },
} as const satisfies Record<string, { refuses: boolean }>;
export type PreflightId = keyof typeof PREFLIGHT_SENTENCES;

// The assurance rows names. Each is printed; none may refuse.
export const ASSURANCE_IDS: readonly PreflightId[] = [
  "MANAGEMENT_ACCOUNT",
  "MFA_UNPROVEN",
  "MFA_IDP",
  "AUDIT_LOG_OFF",
  "ACCESS_MODE_MIXED",
  "STACKSETS_DELEGATED",
  "GUARD_POLICY_TYPES",
  "STACKSETS_TRUSTED_ACCESS",
  "NO_WITNESS",
  "LICENCE",
  "SINGLE_ACCOUNT_FENCES",
];

export type LicenceState = "valid" | "expiring" | "expired" | "unlicensed" | "invalid" | "other-account";

export type OrganisationFacts =
  | { member: false }
  | {
      member: true;
      management: boolean;
      // null: this session may not read it (only the management account or a delegated administrator can).
      scp: boolean | null;
      rcp: boolean | null;
      stacksetsTrusted: boolean | null;
      delegatedAdmins: readonly string[] | null;
    };

export type ClusterFacts =
  | { found: false; available: readonly string[] }
  | {
      found: true;
      name: string;
      controlPlaneSubnetCount?: number;
      version: string;
      podIdentityAgent: boolean | null;
      networkPolicy: boolean | null;
      authMode: string;
      endpointPrivate: boolean;
      auditLogging: boolean;
    };

// The region's network, read and never changed.
export interface NetworkFacts {
  vpcs: readonly { id: string; cidrs: readonly string[] }[];
  vpcQuota?: number | null;
  eipsUsed: number;
  regionalAmazonEips?: number;
  ownNat?: { ip: string; regional: boolean };
  // null: the account attribute was not answered.
  eipQuota: number | null;
  // The interface endpoint services already in the cluster's VPC, by the last label of each ServiceName.
  endpointServicesHere: readonly string[];
  sharedEndpoints?: SharedEndpointProof;
}

export interface EgressFacts {
  proxies: readonly { name: string; at: string }[];
  caBundle: string | null;
}

const PROXY_VARIABLES = ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] as const;
const NO_PROXY_VARIABLES = ["NO_PROXY", "no_proxy"] as const;

// Never a proxy URL's user or password.
function proxyAt(value: string): string {
  try {
    const u = new URL(value);
    return /^https?:$/.test(u.protocol) && u.host !== "" ? `${u.protocol}//${u.host}` : "(set, not a URL)";
  } catch {
    return "(set, not a URL)";
  }
}

const printableOr = (value: string, why: string) => (/^[ -~]{1,512}$/.test(value) ? value : why);

export function egressOf(env: Readonly<Record<string, string | undefined>>): EgressFacts {
  const set = (name: string) => (env[name] ?? "") !== "";
  return {
    proxies: [
      ...PROXY_VARIABLES.filter(set).map((name) => ({ name, at: proxyAt(env[name] as string) })),
      ...NO_PROXY_VARIABLES.filter(set).map((name) => ({ name, at: printableOr(env[name] as string, "(set)") })),
    ],
    caBundle: set("NODE_EXTRA_CA_CERTS") ? printableOr(env.NODE_EXTRA_CA_CERTS as string, "(set)") : null,
  };
}

/** What the cluster's API discovery answered, or why it was not asked (a closed reason, never server text). */
export type ClusterApisFact = { read: true; served: ServedApis } | { read: false; why: string };

// Every fact is null when it was not read, and the screen says so.
export interface DeniedSourceRead {
  readonly check: string;
  readonly target: string;
  readonly required: boolean;
  readonly unreadCause?: string;
}

// These checks must conclude before setup can establish the target and its present stack inventory.
const REQUIRED_SOURCE_READS = new Set([
  "sts:GetCallerIdentity",
  "cloudformation:DescribeStacks",
  "cloudformation:GetTemplate",
  // The selected plan decides whether EKS discovery is required.
]);

export function observeSourceReads(source: SetupAws, guard?: (service: string, action: string) => void) {
  const denied = new Map<string, DeniedSourceRead>();
  const watch = async <T>(
    service: string,
    action: string,
    input: Readonly<Record<string, unknown>>,
    read: () => Promise<T>,
  ): Promise<T> => {
    guard?.(service, action);
    try {
      return await read();
    } catch (error) {
      const check = `${service}:${action}`;
      const deniedRead = isAccessDenied(error) || (error instanceof AwsCallError && /^Forbidden/.test(error.code));
      const cause =
        error instanceof AwsCallError ? error.code : error instanceof z.ZodError ? "InvalidResponse" : undefined;
      const uncertain =
        cause === "InvalidResponse" ||
        (error instanceof AwsCallError &&
          (isTransient(error.code, error.httpStatus) ||
            (check === "cloudformation:DescribeStacks" &&
              (error.code !== "ValidationError" || error.detail !== "Stack does not exist"))));
      if (deniedRead || uncertain) {
        // Name the input without displaying requests that may contain tokens or other private parameters.
        const names = [
          "StackName",
          "RoleName",
          "UserName",
          "PolicySourceArn",
          "name",
          "clusterName",
          "addonName",
          "DNSName",
          "ServicePrincipal",
          "GroupIds",
          "SubnetIds",
          "VpcIds",
          "VpcEndpointIds",
          "TopicArn",
        ];
        const target =
          names
            .flatMap((key) => {
              const value = input[key];
              if (typeof value === "string") return [value];
              return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
            })
            .join(", ")
            .replace(/[^\x20-\x7e]/g, "?")
            .slice(0, 256) || "this account";
        denied.set(`${check} ${target}`, {
          check,
          target,
          required: REQUIRED_SOURCE_READS.has(check),
          ...(uncertain && !deniedRead && cause !== undefined ? { unreadCause: cause } : {}),
        });
      }
      throw error;
    }
  };
  const aws: SetupAws = {
    call<S extends SetupService, T>(
      service: S,
      action: SetupAction<S>,
      input: Readonly<Record<string, unknown>>,
      output: z.ZodType<T>,
      opts?: AwsCallOptions,
    ): Promise<T> {
      return watch(service, action, input, () => source.call(service, action, input, output, opts));
    },
  };
  return {
    aws,
    readOnly: (reader: ReadOnlyAws): ReadOnlyAws => ({
      call(service, action, input, output, opts) {
        return watch(service, action, input, () => reader.call(service, action, input, output, opts));
      },
    }),
    caller: (reader: AwsCaller): AwsCaller => ({
      call(service, action, input, output, opts) {
        return watch(service, action, input, () => reader.call(service, action, input, output, opts));
      },
    }),
    reads: () => [...denied.values()].sort((a, b) => `${a.check} ${a.target}`.localeCompare(`${b.check} ${b.target}`)),
  };
}

export function deniedSourceReadRows(denied: readonly DeniedSourceRead[], mfa: boolean): PreflightRow[] {
  return denied.map(({ check, target, required, unreadCause }) => ({
    id:
      unreadCause === undefined
        ? raiseSetupRefusal("SOURCE_READ_DENIED", ["PREFLIGHT", "APPROVED"])
        : raiseSetupRefusal("SOURCE_READ_UNREAD", "PREFLIGHT"),
    status: required ? "refuse" : "unread",
    sentence:
      unreadCause === undefined
        ? `${check} for ${target} was denied. ${
            mfa && required
              ? "This check needs an authenticated IAM MFA session before the plan."
              : "The source identity needs read access for this check."
          }`
        : `${check} for ${target} is unread (${unreadCause}). AWS reads retry up to ${AWS_RETRY.maxAttempts} attempts within a ${AWS_RETRY.budgetMs / 1000}-second retry window.`,
  }));
}

export interface PreflightFacts {
  deniedSourceReads?: readonly DeniedSourceRead[];
  sourceMfa?: boolean;
  bootstrapCollision?: {
    code?: string;
    detail: string;
    next: readonly string[];
    command?: string;
  };
  approvalSession?: boolean;
  applierApproval?: boolean;
  networkReceiptRequired?: boolean;
  /**
   * The cluster's served APIs, read from this workstation with the installer's own EKS token. Absent or null: no
   * reader was wired. Every install of this release plans the console edge (the zone is always answered and A10 always runs), so
   * the load balancer controller is always asked for.
   */
  clusterApis?: ClusterApisFact | null;
  // Absent or null: not read.
  network?: NetworkFacts | null;
  // Ranges this install would add to the region. Empty on EKS, which creates no VPC; on ECS, Warden's own network.
  plannedCidrs?: readonly string[];
  // Where Warden runs. Absent is eks. On ecs the cluster is null because none is read.
  hosting?: "ecs";
  region: string;
  peopleRoleProblem?: string | null;
  controller?: { serviceAccount: string; roleArn: string } | { problem: string } | null;
  edgeNetworkProblem?: string | null;
  /** What to know of the addresses left where Warden's nodes run. */
  nodeAddresses?: SetupAdvice;
  /** The private zones that cover the console's names. */
  privateZoneShadow?: SetupAdvice;
  caller: { account: string; arn: string; partition: string; auth?: SessionAuth } | null;
  clockSkewMs: number | null;
  // The workstation setup runs on (process.platform), so a workstation fix names its own command.
  workstationPlatform?: string;
  installPresent: boolean | null;
  reviewShells?: readonly ReviewShell[];
  logPolicyQuota?: LogPolicyQuota;
  foundation?: {
    base: boolean | null;
    baseId?: string;
    // The InstallId the live base carries (its output, else its parameter): a base this install's approved A02 made
    // carries the install id that plan pinned.
    baseInstallId?: string;
    signIn?: boolean | null;
    boundaries: boolean | null;
    vpc: string | null;
  };
  repositoryWarnings?: readonly string[];
  pullCheck?: PullCheck | null;
  ecsNetworkPresent?: boolean | null;
  ecsNatExpected?: true;
  defendLicensed?: boolean;
  defendPresent?: boolean;
  organisation: OrganisationFacts | null;
  lambda: { concurrencyLimit: number; unreserved: number } | null;
  imageStore: { engine: string; version: string } | null;
  launcher: { version: string; min: string } | null;
  licence: LicenceState | null;
  cluster: ClusterFacts | null;
  // What EKS serves. Absent, null or unread: KUBERNETES_FALLBACK judges and the row says so.
  kubeVersions?: ServedVersions | null;
  parentZoneHere: boolean | null;
  dnsCut?: ClosestPublicZoneCut | null;
  dnsAnswer?: DnsAnswerExpectation | null;
  dnsAnswerConflict?: { readonly sentence: string; readonly command?: string } | null;
  egress?: EgressFacts | null;
  // The release the bound run carries, which the printed commands are pinned to. Absent: the <release> placeholder.
  release?: string;
}

export interface PreflightRow {
  id: PreflightId;
  status: PreflightStatus;
  sentence: string;
  /** What the approval screen says of a row to check first; the saved plan carries the sentence. */
  brief?: string;
  short?: string;
  command?: string;
  conditionalDelete?: string;
  example?: string;
  // A change to the customer's own cluster; oneWay is the A00 card's phrase for it.
  change?: { undoable: true } | { undoable: false; oneWay: string };
}

// What a single account gets instead of a service control policy, said once on A00 and only where no such policy can
// bind the hub: no organisation, or the organisation's management account. The deploy window's words are the
// footprint's own, so A00 and the footprint never say two different things about Wardensec-Deploy.
export const SINGLE_ACCOUNT_FENCES = `Its own session cutoffs stand instead: a permissions boundary on its installer and deploy roles, termination protection on each stack it creates, and bucket and repository policies only Wardensec-Deploy may change. An administrator of this account can still remove them; each removal is a CloudTrail event. ${DEPLOY_WINDOW_WORDS}`;

export interface PreflightScreen {
  rows: readonly PreflightRow[];
  controller?: { serviceAccount: string; roleArn: string };
  sharedEndpoints?: string;
  contingent?: readonly string[];
  approvalChecks?: readonly string[];
  verdict: "go" | "refused" | "unread";
  // The first refusal's sentence id, for the journal.
  refusal: PreflightId | null;
}

// The launcher changes caller and MFA context after approval, and the walk itself creates the hub and network.
// Bind the capacity decision and actual conflicts, independent of how many unrelated addresses AWS lists.
export function approvalPreflight(screen: PreflightScreen) {
  const results = new Map<string, string[]>();
  for (const row of screen.rows) {
    if (
      [
        "CALLER",
        "MFA_IDP",
        "MFA_ATTESTED",
        "MFA_UNPROVEN",
        "INSTALL_PRESENT",
        "REVIEW_IN_PROGRESS",
        "SOURCE_READ_DENIED",
        "SOURCE_READ_UNREAD",
        // Advice about the account around Warden, which changes by itself: it never voids an approval.
        "PRIVATE_ZONE_SHADOW",
        "SUBNET_ADDRESSES_LOW",
      ].includes(row.id)
    )
      continue;
    const value = ["VPC_QUOTA", "EIP_QUOTA", "ADDRESS_RANGES"].includes(row.id)
      ? row.status
      : JSON.stringify([row.status, row.sentence]);
    const values = results.get(row.id) ?? [];
    values.push(value);
    results.set(row.id, values);
  }
  if (screen.controller)
    results.set("CONTROLLER_SERVICE_ACCOUNT", [screen.controller.serviceAccount, screen.controller.roleArn]);
  return Object.fromEntries([...results].map(([id, values]) => [id, sha256Hex(JSON.stringify(values.sort()))]));
}

export function preflightNetworkOwnership(facts: PreflightFacts) {
  return { vpc: facts.foundation?.vpc ?? null, nat: facts.network?.ownNat?.ip ?? null };
}

// Whether the approval read the cluster's Pod Identity agent, or null when it read no cluster.
export function preflightPodIdentityAgent(facts: PreflightFacts): boolean | null {
  return facts.cluster?.found === true ? facts.cluster.podIdentityAgent : null;
}

export function preflightBeforeInstallEffects(
  facts: PreflightFacts,
  // wardenAgent: the approval read the agent absent and the cluster stack (A05) now holds the one it installed.
  before: ReturnType<typeof preflightNetworkOwnership> & { wardenAgent?: boolean },
  reserved: number,
): PreflightFacts {
  const live = facts.network;
  const now = preflightNetworkOwnership(facts);
  const newVpc = before.vpc === null && now.vpc !== null;
  const newNat = before.nat === null ? live?.ownNat : undefined;
  const cluster = facts.cluster;
  // A05 installs the agent the approval offered; read it back as the approved 'offer' row, never the other way round.
  const ownAgent = before.wardenAgent === true && cluster?.found === true && cluster.podIdentityAgent === true;
  return {
    ...facts,
    ...(ownAgent ? { cluster: { ...cluster, podIdentityAgent: false } } : {}),
    lambda: facts.lambda && { ...facts.lambda, unreserved: facts.lambda.unreserved + reserved },
    ...(newVpc && facts.foundation ? { foundation: { ...facts.foundation, vpc: null } } : {}),
    ...(newNat ? { ecsNetworkPresent: false } : {}),
    ...(live
      ? {
          network: {
            ...live,
            vpcs: newVpc ? live.vpcs.filter(({ id }) => id !== now.vpc) : live.vpcs,
            eipsUsed: live.eipsUsed - Number(newNat !== undefined),
            ...(live.regionalAmazonEips === undefined
              ? {}
              : { regionalAmazonEips: live.regionalAmazonEips - Number(newNat?.regional === true) }),
          },
        }
      : {}),
  };
}

// "1.30" < "1.31", "1.9" < "1.10": numeric, part by part.
export function versionBelow(version: string, floor: string): boolean {
  const a = version.split(".").map((p) => Number.parseInt(p, 10));
  const b = floor.split(".").map((p) => Number.parseInt(p, 10));
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i] ?? 0;
    const y = b[i] ?? 0;
    if (Number.isNaN(x) || Number.isNaN(y)) return true;
    if (x !== y) return x < y;
  }
  return false;
}

function ipv4(address: string): number | null {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^[0-9]{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

export function cidrContains(cidr: string, address: string): boolean {
  const [base, bitsText] = cidr.split("/");
  const at = ipv4(address);
  const from = ipv4(base ?? "");
  const bits = Number(bitsText ?? "32");
  if (at === null || from === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  if (bits === 0) return true;
  const span = 2 ** (32 - bits);
  return Math.floor(at / span) === Math.floor(from / span);
}

export function cidrsOverlap(a: string, b: string): boolean {
  const [baseA] = a.split("/");
  const [baseB] = b.split("/");
  return cidrContains(a, baseB ?? "") || cidrContains(b, baseA ?? "");
}

const unread = (id: PreflightId, what: string, why: string): PreflightRow => ({
  id,
  status: "unread",
  sentence: `${what} was not read: ${why}. Nothing is claimed about it.`,
});

export function preflightScreen(f: PreflightFacts): PreflightScreen {
  const rows: PreflightRow[] = [];
  const add = (row: PreflightRow) => rows.push(row);

  add({
    id: "WORKSTATION",
    status: "ok",
    sentence:
      "This workstation needs the launcher, a container engine to load the release image (docker or podman), and an AWS session for this account; nothing else is installed on it.",
  });
  const egress = egressSentence(f.egress ?? null);
  if (egress !== null) add({ id: "EGRESS", status: "posture", sentence: egress });

  // Who is acting, and in which partition.
  if (f.caller === null) add(unread("CALLER", "Who is acting", "sts:GetCallerIdentity did not answer"));
  else {
    add({
      id: raiseSetupRefusal("CALLER", "PREFLIGHT"),
      status: "ok",
      sentence: `Acting as ${f.caller.arn} in account ${f.caller.account}, region ${f.region}.`,
    });
    if (f.caller.partition !== "aws") {
      add({
        id: raiseSetupRefusal("PARTITION_NOT_AWS", "PREFLIGHT"),
        status: "refuse",
        sentence: `This session is in the ${f.caller.partition} partition; this release is built and priced for aws only. Switch to a profile in the aws partition and check it with aws sts get-caller-identity.`,
        example: "aws sts get-caller-identity --profile my-aws-profile",
      });
    }
    if (f.caller.arn.includes(":assumed-role/")) {
      add({
        id: "MFA_IDP",
        status: "posture",
        sentence:
          "This is a role session. MFA for this session is your identity provider's job: AWS cannot show whether it was asked.",
      });
    } else if (f.caller.arn.includes(":user/") && f.caller.auth === "launcher-mfa") {
      add({
        id: "MFA_ATTESTED",
        status: "ok",
        sentence: "AWS authenticated the IAM user's MFA when the launcher minted this session.",
      });
    } else {
      add({
        id: "MFA_UNPROVEN",
        status: "posture",
        sentence:
          f.caller.auth === "iam-access-key"
            ? "This IAM access key has no MFA context. Approve the plan with warden setup go to authenticate the same user."
            : "The current session's MFA is unverified. Setup records this gap as installer-mfa-unproven.",
      });
    }
  }

  for (const row of deniedSourceReadRows(f.deniedSourceReads ?? [], f.sourceMfa === true)) add(row);

  if (f.bootstrapCollision) {
    const isRoleCollision = f.bootstrapCollision.code === "BOOTSTRAP_ROLE_NAME_COLLISION";
    if (isRoleCollision) {
      const guidance = f.bootstrapCollision.next.join(" ");
      add({
        id: raiseSetupRefusal("BOOTSTRAP_ROLE_NAME_COLLISION", ["PREFLIGHT", "APPROVED"]),
        status: "refuse",
        sentence: guidance ? `${f.bootstrapCollision.detail}. ${guidance}` : f.bootstrapCollision.detail,
      });
    } else {
      add({
        id: raiseSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"]),
        status: "refuse",
        sentence: formatSetupRefusal("BOOTSTRAP_STACK_EXISTS", ["PREFLIGHT", "APPROVED"], f.bootstrapCollision.detail, {
          prefix: "A02 cannot run",
        }),
        ...splitRunnableCommand(
          [...(f.bootstrapCollision.command ? [f.bootstrapCollision.command] : []), ...f.bootstrapCollision.next].join(
            "\n",
          ),
        ),
      });
    }
  }

  for (const shell of f.reviewShells ?? []) add(shellReviewRow(shell));

  if (f.peopleRoleProblem) {
    add({ id: IAM_USER_PEOPLE_ROLES, status: "refuse", sentence: f.peopleRoleProblem });
  }

  if (f.controller && "problem" in f.controller) {
    add({
      id: raiseSetupRefusal("CONTROLLER_SERVICE_ACCOUNT", "PREFLIGHT"),
      status: "refuse",
      sentence: f.controller.problem,
    });
  }

  if (f.edgeNetworkProblem)
    add({ id: raiseSetupRefusal("EDGE_NETWORK", "PREFLIGHT"), status: "refuse", sentence: f.edgeNetworkProblem });

  if (f.clockSkewMs === null) add(unread("CLOCK_SKEW", "This workstation's clock", "no AWS response time was read"));
  else if (Math.abs(f.clockSkewMs) > CLOCK_SKEW_MAX_MS) {
    // Each command enables the system's own configured network time source; neither names a host.
    const linuxFix = "sudo timedatectl set-ntp true";
    const macFix = "sudo systemsetup -setusingnetworktime on";
    add({
      id: raiseSetupRefusal("CLOCK_SKEW", "PREFLIGHT"),
      status: "refuse",
      sentence: `This workstation's clock is ${Math.round(Math.abs(f.clockSkewMs) / 1000)} s from AWS's; signatures and expiries are wrong past five minutes. Turn on network time sync, then run setup again: on Linux, ${linuxFix}; on macOS, ${macFix}.`,
      example: f.workstationPlatform === "darwin" ? macFix : linuxFix,
    });
  }

  if (f.launcher !== null && versionBelow(f.launcher.version, f.launcher.min)) {
    add({
      id: raiseSetupRefusal("LAUNCHER_TOO_OLD", "LOCAL"),
      status: "refuse",
      sentence: `The launcher is ${f.launcher.version} and this release needs ${f.launcher.min} or later. Fetch the launcher again from the page that names this release, then run it again.`,
    });
  } else if (f.launcher !== null) {
    add({
      id: "LAUNCHER",
      status: "ok",
      sentence: `Launcher ${f.launcher.version} (this release needs ${f.launcher.min}).`,
    });
  }

  if (f.logPolicyQuota?.problem)
    add({
      id: raiseSetupRefusal("LOG_POLICY_QUOTA", "PREFLIGHT"),
      status: "refuse",
      sentence: f.logPolicyQuota.problem,
    });
  if (
    f.foundation?.base === true &&
    (f.foundation.signIn === false || f.foundation.boundaries === false) &&
    f.installPresent === false
  ) {
    add({
      id: "INSTALL_PRESENT",
      status: "posture",
      sentence:
        "The administrator base exists. Setup verifies it before continuing with sign-in protection and workload boundaries.",
      command: "warden status",
    });
  } else if (f.installPresent === true) {
    add({
      id: "INSTALL_PRESENT",
      status: "posture",
      sentence: `${STACK_NAMES.hub} is already in this account: this setup resumes or upgrades that install, and creates nothing twice.`,
      command: "warden status",
    });
  } else if (f.installPresent === null)
    add(unread("INSTALL_PRESENT", "Whether an install is here", "DescribeStacks did not answer"));

  // The organisation: posture, every part of it.
  const org = f.organisation;
  if (org === null) {
    add(unread("ORGANISATION", "The organization", "this session may not describe it"));
  } else if (!org.member) {
    add({
      id: "ORGANISATION",
      status: "ok",
      sentence: "This account is in no organization: a single account is a complete install.",
    });
    add({
      id: "SINGLE_ACCOUNT_FENCES",
      status: "posture",
      sentence: `No organization, so no service control policy guards Warden. ${SINGLE_ACCOUNT_FENCES}`,
    });
  } else {
    add({ id: "ORGANISATION", status: "ok", sentence: "This account is in an organization." });
    if (org.management) {
      add({
        id: "MANAGEMENT_ACCOUNT",
        status: "posture",
        sentence:
          "This account manages your organization. No service control policy can ever bind it. Allowed; Defend here holds in mode account, and the panel says so.",
      });
      add({
        id: "SINGLE_ACCOUNT_FENCES",
        status: "posture",
        sentence: `No service control policy guards Warden here. ${SINGLE_ACCOUNT_FENCES}`,
      });
    }
    if (org.scp === false || org.rcp === false) {
      const off = [
        org.scp === false ? "service control policies" : "",
        org.rcp === false ? "resource control policies" : "",
      ]
        .filter((s) => s !== "")
        .join(" and ");
      add({
        id: "GUARD_POLICY_TYPES",
        status: "posture",
        sentence: `${off[0]?.toUpperCase() ?? ""}${off.slice(1)} are not enabled at the root, so the organization policies cannot be attached until they are.`,
      });
    }
    if (org.stacksetsTrusted === false) {
      add({
        id: "STACKSETS_TRUSTED_ACCESS",
        status: "posture",
        sentence:
          "Trusted access for StackSets is off, so the watched account roles are launched account by account (A07b).",
      });
    }
    if (org.delegatedAdmins !== null && org.delegatedAdmins.length > 0) {
      add({
        id: "STACKSETS_DELEGATED",
        status: "posture",
        sentence: `Delegated StackSets administrators: ${org.delegatedAdmins.join(", ")}. Such an account can deploy into member accounts' watched account roles, but not into the hub.`,
      });
    }
  }

  if (f.lambda === null) {
    add({
      id: raiseSetupRefusal("LAMBDA_CONCURRENCY", "PREFLIGHT"),
      status: "unread",
      sentence: APPLIER_QUOTA_UNREAD,
      command: "aws lambda get-account-settings",
    });
  } else {
    const short = f.lambda.unreserved < DEFEND_RESERVATION_MINIMUM;
    add({
      id: raiseSetupRefusal("LAMBDA_CONCURRENCY", "PREFLIGHT"),
      status: short ? "posture" : "ok",
      sentence:
        `Lambda concurrency: ${f.lambda.concurrencyLimit} in this Region, ${f.lambda.unreserved} unreserved. ` +
        (canReserveApplier(f.lambda)
          ? "Setup can reserve two executions (one each for the deployment applier and fuse clock)."
          : "Setup works without a Lambda concurrency reservation for the deployment applier and fuse clock.") +
        (short
          ? ` Four new Defend concurrency reservations would exceed available Lambda capacity. ${reservationShortfall(f.lambda)}`
          : ""),
    });
  }

  networkRows(f, add);
  for (const sentence of f.repositoryWarnings ?? []) add({ id: "IMAGE_PULL_POLICY", status: "posture", sentence });
  if (f.pullCheck === "roleUnread" || f.pullCheck === "groupUnread")
    add({ id: "IMAGE_PULL_UNREAD", status: "unread", sentence: PULL_UNREAD_WORDS[f.pullCheck] });
  else if (f.pullCheck)
    add({
      id: raiseSetupRefusal("IMAGE_PULL_BLOCKED", "PREFLIGHT"),
      status: "refuse",
      sentence: PULL_BLOCK_WORDS[f.pullCheck],
    });

  if (f.imageStore === null)
    add(unread("IMAGE_STORE", "The workstation's image store", "the launcher did not report it"));
  else
    add({ id: "IMAGE_STORE", status: "ok", sentence: `Image store: ${f.imageStore.engine} ${f.imageStore.version}.` });

  if (f.licence === null) add(unread("LICENCE", "The licence", "no licence was given to read"));
  else {
    add({
      id: "LICENCE",
      status: f.licence === "valid" ? "ok" : "posture",
      sentence:
        f.licence === "valid"
          ? "Licence: valid."
          : `Licence: ${f.licence}. Shown, never enforced here: a licence problem never stops an install or the watch.`,
    });
  }

  if (f.hosting === "ecs") {
    add({
      id: "ECS_HOSTING",
      status: "ok",
      sentence: `ECS hosting: Warden runs on Fargate in a network of its own, ${ECS_NETWORK_CIDR}, created by the administrator base, with one NAT gateway and one public address added by A05e. No Kubernetes cluster is read or changed, and Kubernetes coverage of clusters elsewhere needs separate enrollment.`,
    });
  } else clusterRows(f, add);

  for (const row of [...buildParentZoneRows(f), ...modelPreflightRows(f)]) add(row);
  if (f.privateZoneShadow !== undefined) add({ id: "PRIVATE_ZONE_SHADOW", status: "posture", ...f.privateZoneShadow });

  add({
    id: "NO_WITNESS",
    status: "posture",
    sentence:
      "No Watchdog: this release ships none. The first signature is signed without one, and the panel shows it as posture.",
  });
  add({ id: "WHAT_STAYS", status: "posture", sentence: WHAT_STAYS });

  const refused = rows.find((r) => r.status === "refuse");
  const approvalChecks = [
    ...(f.networkReceiptRequired
      ? [
          "EKS network access is checked against the receipt written after the cluster administrator verifies the selected private network.",
        ]
      : []),
    ...(f.approvalSession ? ["The AWS session is checked after it is bound to the exact approved setup plan."] : []),
    ...(f.applierApproval
      ? [
          "Protected deployment requests are checked against the applier approval after it is bound to the exact plan, account and Region.",
        ]
      : []),
  ];
  return {
    rows,
    ...(f.controller && !("problem" in f.controller) ? { controller: f.controller } : {}),
    verdict: refused !== undefined ? "refused" : f.caller === null ? "unread" : "go",
    ...(f.network?.sharedEndpoints && "ids" in f.network.sharedEndpoints
      ? { sharedEndpoints: f.network.sharedEndpoints.ids.join(",") }
      : {}),
    refusal: refused?.id ?? null,
    approvalChecks,
    contingent: [
      ...approvalChecks,
      ...(f.foundation?.base === false
        ? ["Installer role trust and permissions are checked after A02 creates Wardensec-Installer."]
        : []),
      ...(f.hosting === "ecs"
        ? ["ECS service readiness is checked after the application stack creates the service."]
        : []),
    ],
  };
}

function networkRows(f: PreflightFacts, add: (row: PreflightRow) => void): void {
  const n = f.network ?? null;
  if (n === null) {
    add(unread("VPC_QUOTA", "The VPCs in this region", "ec2:DescribeVpcs did not answer"));
    add(unread("EIP_QUOTA", "The Elastic IP quota and usage", "ec2 did not answer"));
    add(unread("ADDRESS_RANGES", "The address ranges in use", "ec2:DescribeVpcs did not answer"));
    return;
  }
  const ecs = f.hosting === "ecs";
  for (const row of buildNetworkQuotaRows({
    region: f.region,
    ecs,
    foundationVpc: f.foundation?.vpc,
    defendLicensed: f.defendLicensed,
    defendPresent: f.defendPresent,
    ecsNetworkPresent: f.ecsNetworkPresent,
    vpcs: n.vpcs,
    vpcQuota: n.vpcQuota,
    eipsUsed: n.eipsUsed,
    regionalAmazonEips: n.regionalAmazonEips,
    eipQuota: n.eipQuota,
  })) {
    add(row);
  }
  const used = n.vpcs.flatMap((v) => v.cidrs.map((cidr) => ({ cidr, vpc: v.id })));
  add({
    id: "ADDRESS_RANGES",
    status: "ok",
    sentence: `Address ranges in use: ${used.length === 0 ? "none" : used.map((u) => u.cidr).join(", ")}. ${ecs ? `Warden's own network takes ${ECS_NETWORK_CIDR}, and the console endpoint two /26 ranges inside it.` : "The console endpoint takes two free /26 ranges inside the cluster's VPC."}`,
  });
  const clashes = (f.plannedCidrs ?? []).flatMap((p) =>
    used.filter((u) => cidrsOverlap(p, u.cidr)).map((u) => `${p} overlaps ${u.cidr} (${u.vpc})`),
  );
  const endpoints = n.sharedEndpoints;
  if (endpoints !== undefined)
    add(
      "problem" in endpoints
        ? { id: SHARED_ENDPOINTS, status: "refuse", sentence: endpoints.problem }
        : {
            id: SHARED_ENDPOINTS,
            status: "ok",
            sentence: `Reuses existing private DNS for ${endpoints.services.join(", ")}.`,
          },
    );
  if (clashes.length > 0) {
    add({
      id: "ADDRESS_OVERLAP",
      status: "offer",
      sentence: `${clashes.join("; ")}. Choose another range before the step that creates it.`,
    });
  }
}

export function defendSubnetProblem(count: number | undefined): string | null {
  if (count === undefined || count <= MAX_DEFEND_CONTROL_PLANE_SUBNETS) return null;
  return `Defend is unavailable: the cluster has ${count} control-plane subnets and Defend supports at most ${MAX_DEFEND_CONTROL_PLANE_SUBNETS}. Use ECS hosting for Defend, or continue with Watch on this cluster.`;
}

export async function readDefendSubnetProblem(aws: SetupAws, cluster: string): Promise<string | null> {
  const problem = await defendControlPlaneProblem(aws, cluster);
  if (problem === null) return null;
  return `Defend could not use the cluster’s control-plane network: ${problem}. Check the EKS network, choose ECS hosting for Defend, or continue with Watch on this cluster.`;
}

function clusterRows(f: PreflightFacts, add: (row: PreflightRow) => void): void {
  const c = f.cluster;
  if (c === null) {
    add(unread("CLUSTER", "The cluster", "eks:DescribeCluster did not answer"));
    return;
  }
  if (!c.found) {
    const pickOther = c.available.length > 1 ? " Choose any cluster named above." : "";
    add({
      id: raiseSetupRefusal("NO_CLUSTER", "PREFLIGHT"),
      status: "refuse",
      sentence: `The answered cluster is not in ${f.region}. Clusters here: ${c.available.length === 0 ? "none" : c.available.join(", ")}.${pickOther}`,
      ...(c.available[0] === undefined
        ? {}
        : splitRunnableCommand(releaseCommand("setup", "answers", ["--set", `cluster=${c.available[0]}`], f.release))),
    });
    return;
  }
  const defendProblem = defendSubnetProblem(c.controlPlaneSubnetCount);
  if (defendProblem !== null) {
    add({ id: "DEFEND_CONTROL_PLANE_SUBNETS", status: "posture", sentence: defendProblem });
  }
  const kube = judgeKubernetes(c.version, f.kubeVersions ?? null);
  if (!kube.ok && kube.id === "CLUSTER_TOO_OLD") {
    add({
      id: raiseSetupRefusal("CLUSTER_TOO_OLD", "PREFLIGHT"),
      status: "refuse",
      sentence: `${c.name}: ${kube.sentence}`,
      command: `aws eks update-cluster-version --name ${c.name} --kubernetes-version ${kube.oldest} --region ${f.region}`,
    });
    return;
  }
  if (!kube.ok) {
    add({
      id: raiseSetupRefusal("CLUSTER_TOO_NEW", "PREFLIGHT"),
      status: "refuse",
      sentence: `${c.name}: ${kube.sentence}`,
    });
    return;
  }
  add({ id: "CLUSTER", status: "ok", sentence: `Cluster ${c.name}. ${kube.sentence}` });
  if (f.nodeAddresses) add({ id: "SUBNET_ADDRESSES_LOW", status: "posture", ...f.nodeAddresses });
  prerequisiteRows(f.clusterApis ?? null, c.name, add);
  if (c.podIdentityAgent === false) {
    add({
      id: "POD_IDENTITY_AGENT",
      status: "offer",
      sentence:
        "A change to your cluster: the Pod Identity agent is not installed, and A05 installs it as an EKS add-on. It can be undone by removing the add-on.",
      change: { undoable: true },
    });
  } else if (c.podIdentityAgent === null)
    add(unread("POD_IDENTITY_AGENT", "The Pod Identity agent", "eks:ListAddons did not answer"));
  if (c.networkPolicy === false) {
    add({
      id: "NETWORK_POLICY",
      status: "offer",
      sentence:
        "A change to your cluster: the VPC CNI does not enforce network policy, so Warden's own network policies would be written and not enforced. Turning enforcement on applies to every namespace's policies, and can be undone with the same command set to false.",
      command: `aws eks update-addon --cluster-name ${c.name} --addon-name vpc-cni --resolve-conflicts PRESERVE --configuration-values '{"enableNetworkPolicy":"true"}' --region ${f.region}`,
      change: { undoable: true },
    });
  } else if (c.networkPolicy === null)
    add(unread("NETWORK_POLICY", "Network policy enforcement", "the VPC CNI add-on was not read"));
  if (c.authMode === "API") add({ id: "ACCESS_MODE_API", status: "ok", sentence: "Access entries are on (API)." });
  else if (c.authMode === "API_AND_CONFIG_MAP") {
    add({
      id: "ACCESS_MODE_MIXED",
      status: "posture",
      sentence:
        "Access entries and the aws-auth ConfigMap are both on: Warden uses access entries, and the panel shows the ConfigMap as a second door.",
    });
  } else {
    add({
      id: raiseSetupRefusal("ACCESS_MODE_CONFIG_MAP", "PREFLIGHT"),
      status: "refuse",
      sentence:
        "A change to your cluster: access entries are off (CONFIG_MAP), and the install service A02 creates needs them. Switch to API_AND_CONFIG_MAP with this command before A02; it changes nobody's access and cannot be undone, since a cluster never goes back to CONFIG_MAP.",
      command: `aws eks update-cluster-config --name ${c.name} --access-config authenticationMode=API_AND_CONFIG_MAP --region ${f.region}`,
      change: {
        undoable: false,
        oneWay: `switching ${c.name} to API_AND_CONFIG_MAP access entries; a cluster never goes back to CONFIG_MAP`,
      },
    });
  }
  if (c.endpointPrivate) add({ id: "PRIVATE_ENDPOINT", status: "ok", sentence: "Private endpoint access is on." });
  else {
    add({
      id: raiseSetupRefusal("PRIVATE_ENDPOINT_OFF", "PREFLIGHT"),
      status: "refuse",
      sentence:
        "A change to your cluster: private endpoint access is off, and the install service's executor applies Warden's chart from inside the VPC with no route out of it, so it reaches the cluster only through that endpoint. Turn it on before A02 with this command; it is free, changes nobody's access and leaves the public endpoint as it is, and it can be undone with the same command set to false.",
      command: `aws eks update-cluster-config --name ${c.name} --resources-vpc-config endpointPrivateAccess=true --region ${f.region}`,
      change: { undoable: true },
    });
  }
  if (c.auditLogging) add({ id: "AUDIT_LOG", status: "ok", sentence: "Control-plane audit logging is on." });
  else {
    const rate = regionalRates(f.region)?.logsPerGb;
    const ingestion = rate == null ? "rate unavailable" : `$${rate} per GB`;
    add({
      id: "AUDIT_LOG_OFF",
      status: "offer",
      sentence: `Control-plane audit logging is off. CloudWatch Logs ingestion: ${ingestion}. ${regionalPriceSource(f.region)}. Logging off is a signed install choice and a panel row, never a refusal.`,
    });
  }
}

// before any stack exists, what the cluster serves for the chart's controller-served kinds. Missing, each is
// its fixed sentence and its install command, and refuses: A11 could only fail on it after every stack exists. Not
// read (a private endpoint, or a session the cluster does not admit), it is said and claimed nothing about; A11's
// plan then names a missing one in the same sentence.
function prerequisiteRows(apis: ClusterApisFact | null, cluster: string, add: (row: PreflightRow) => void): void {
  if (apis === null || !apis.read) {
    add({
      id: "CLUSTER_APIS",
      status: "unread",
      brief: "Kubernetes APIs were not read.",
      sentence: `What the cluster serves for External Secrets v1 and TargetGroupBinding was not read: ${apis === null ? "this workstation has no Kubernetes reader" : apis.why}. Nothing is claimed about it; the later step that deploys Warden to the cluster names either one if it is missing, after the other stacks exist. Before you approve, check from a machine that reaches the cluster: \`kubectl get --raw /apis/external-secrets.io/v1\` must list both externalsecrets and secretstores, and \`kubectl get --raw /apis/elbv2.k8s.aws/v1beta1\` must list targetgroupbindings. If either answers Error from server (NotFound), the cluster does not serve that version: install or upgrade that controller first. Any other error, such as Forbidden, Unauthorized or a timeout, means the check was not made and says nothing about the version: use a session and a network that can read it, then check again.`,
    });
    return;
  }
  const missing = missingPrerequisites(apis.served, { edgePlanned: true });
  for (const p of missing)
    add({
      id:
        p.id === "external-secrets"
          ? raiseSetupRefusal("NO_EXTERNAL_SECRETS", "PREFLIGHT")
          : raiseSetupRefusal("NO_LOAD_BALANCER_CONTROLLER", "PREFLIGHT"),
      status: "refuse",
      sentence: p.sentence,
      command: p.command(cluster),
    });
  if (missing.length === 0) {
    add({
      id: "CLUSTER_APIS",
      status: "ok",
      sentence:
        "The cluster serves external-secrets.io/v1 SecretStore and ExternalSecret, and elbv2.k8s.aws TargetGroupBinding.",
    });
  }
}

/** The fact a reader's failure is: its closed code, never its message. */
export function clusterApisUnread(e: unknown): ClusterApisFact {
  if (e instanceof KubeClientError) return { read: false, why: `the API server could not be asked (${e.code})` };
  if (e instanceof KubeTokenError) return { read: false, why: "no EKS token could be made from this session" };
  throw e;
}

const MARK: Readonly<Record<PreflightStatus, string>> = {
  ok: "ok     ",
  posture: "posture",
  offer: "offer  ",
  refuse: "REFUSE ",
  unread: "unread ",
};

export function egressSentence(e: EgressFacts | null): string | null {
  if (e === null || (e.proxies.length === 0 && e.caBundle === null)) return null;
  const through =
    e.proxies.length === 0
      ? "No proxy variable is set"
      : `Proxy variables in use: ${e.proxies.map((p) => `${p.name} ${p.at}`).join(", ")}`;
  const ca =
    e.caBundle === null
      ? "no extra CA bundle is named, so TLS trusts Node's own roots only"
      : `TLS trusts the extra CA bundle ${e.caBundle} (NODE_EXTRA_CA_CERTS) beside Node's own roots`;
  return `${through}; ${ca}.`;
}

export function preflightLines(s: PreflightScreen): string[] {
  const lines = [
    `A00 Preflight: ${s.verdict === "go" ? "nothing refuses" : s.verdict === "refused" ? `refused (${s.refusal})` : "who is acting was not read"}`,
  ];
  const localIds = new Set<PreflightId>([
    "WORKSTATION",
    "EGRESS",
    "IMAGE_STORE",
    "LAUNCHER",
    "LAUNCHER_TOO_OLD",
    "LICENCE",
  ]);
  const local = s.rows.filter((row) => localIds.has(row.id));
  const source = s.rows.filter((row) => !localIds.has(row.id));
  for (const [title, rows] of [
    ["Stage 1 · Local facts", local],
    ["Stage 2 · Source identity and account", source],
  ] as const) {
    if (rows.length === 0) continue;
    lines.push(title);
    for (const row of rows) {
      lines.push(`  ${MARK[row.status]}  ${row.status === "refuse" ? `[${row.id}] ` : ""}${row.sentence}`);
      if ((row.status === "refuse" || row.change !== undefined) && row.command !== undefined) {
        lines.push(`             ${row.command}`);
      }
      if ((row.status === "refuse" || row.change !== undefined) && row.example !== undefined) {
        lines.push(`             Example: ${row.example}`);
      }
    }
  }
  if (s.contingent?.length) lines.push("Stage 3 · Contingent checks", ...s.contingent.map((line) => `  ${line}`));
  return lines;
}

export function preflightBlockLines(screen: PreflightScreen, resume: string): string[] {
  const rows = screen.rows.filter(
    (r) =>
      r.status === "refuse" ||
      r.id === "SOURCE_READ_DENIED" ||
      r.id === "IMAGE_PULL_UNREAD" ||
      (r.id === "CALLER" && r.status === "unread"),
  );
  const first = rows.find((row) => row.id === screen.refusal) ?? rows[0];
  const code = first !== undefined && isStopCode(first.id) ? first.id : "SOURCE_READ_UNREAD";
  if (first?.conditionalDelete)
    return shellStop(code, first.sentence, first.conditionalDelete, resume, preflightLines({ ...screen, rows }));
  const action = first?.command;
  const next = action !== undefined && !/[<>\r\n]/.test(action) ? action : resume;
  return formatStop({
    code,
    cause: first?.sentence ?? "Warden could not verify the prerequisites for this setup run.",
    detail: [
      ...preflightLines({
        ...screen,
        rows: rows.map((row) =>
          row.command === next ? { id: row.id, status: row.status, sentence: row.sentence } : row,
        ),
      }),
      rows.some((row) => row.id === "REVIEW_IN_PROGRESS" && row.status === "refuse")
        ? "Resolve the review shell before continuing setup."
        : "Setup stopped before approval.",
    ],
    next,
  }).lines;
}

// Refused changes that cannot be undone, for the A00 card.
export function oneWayChanges(s: PreflightScreen): string[] {
  return s.rows.flatMap((r) => (r.status === "refuse" && r.change?.undoable === false ? [r.change.oneWay] : []));
}

// P0's answer. Evidence is the posture and offers, so the walk shows them beside the act.
export function preflightResult(s: PreflightScreen, now: Date): ActResult {
  const refused = s.rows.filter((r) => r.status === "refuse");
  const commands = refused.flatMap((r) => (r.command === undefined ? [] : [r.command]));
  const evidence = s.rows
    .filter((r) => r.status === "posture" || r.status === "offer" || r.status === "unread")
    .map((r) => ({ label: r.id, value: r.sentence }));
  const base = { id: PREFLIGHT_ROW, evidence, observedAt: now.toISOString() } as const;
  if (refused.length > 0) {
    return {
      ...base,
      status: "problem",
      summary: refused.map((r) => `${r.id}: ${r.sentence}`).join(" "),
      fix: { text: refused[0]?.sentence ?? "", ...(commands.length === 0 ? {} : { copy: commands.join("\n") }) },
    };
  }
  if (s.verdict === "unread") {
    return {
      ...base,
      status: "waiting",
      summary: "Who is acting was not read, so nothing on the preflight screen can be claimed.",
      retryAfterSec: 60,
    };
  }
  return {
    ...base,
    status: "done",
    summary: "The preflight refuses nothing. Posture and offers are listed beside it.",
  };
}

// ---- the reads ----

// Every call readPreflight makes. src/setup/actions.ts holds each in setup's door, and the test holds this list to it.
export const PREFLIGHT_READS = [
  ["logs", "DescribeResourcePolicies"],
  ["sts", "GetCallerIdentity"],
  ["cloudformation", "DescribeStacks"],
  ["organizations", "DescribeOrganization"],
  ["organizations", "ListRoots"],
  ["organizations", "ListAWSServiceAccessForOrganization"],
  ["organizations", "ListDelegatedAdministrators"],
  ["eks", "DescribeCluster"],
  ["eks", "ListClusters"],
  ["eks", "DescribeClusterVersions"],
  ["eks", "ListAddons"],
  ["eks", "DescribeAddon"],
  ["route53", "ListHostedZones"],
  ["route53", "ListHostedZonesByName"],
  ["route53", "ListResourceRecordSets"],
  ["route53", "GetHostedZone"],
  ["ec2", "DescribeVpcs"],
  ["ec2", "DescribeSubnets"],
  ["ec2", "DescribeRouteTables"],
  ["ec2", "DescribeInternetGateways"],
  ["iam", "SimulatePrincipalPolicy"],
  ["iam", "GetRole"],
  ["iam", "ListRoles"],
  ["iam", "ListRolePolicies"],
  ["iam", "ListAttachedRolePolicies"],
  ["ec2", "DescribeSecurityGroups"],
  ["ec2", "DescribeAddresses"],
  ["ec2", "DescribeAccountAttributes"],
  ["ec2", "DescribeVpcEndpoints"],
  ["lambda", "GetAccountSettings"],
  ["sns", "ListSubscriptionsByTopic"],
] as const;

const Caller = z.object({ Account: z.string(), Arn: z.string() });
const Stacks = z.object({
  NextToken: z.string().optional(),
  Stacks: z
    .array(
      z.object({
        StackStatus: z.string().optional(),
        StackName: z.string().optional(),
        StackId: z.string().optional(),
        ChangeSetId: z.string().nullable().optional(),
        CreationTime: z.coerce.date().optional(),
        Outputs: z.array(z.object({ OutputKey: z.string().optional(), OutputValue: z.string().optional() })).optional(),
        Parameters: z
          .array(z.object({ ParameterKey: z.string().optional(), ParameterValue: z.string().optional() }))
          .optional(),
      }),
    )
    .optional(),
});
const Org = z.object({ Organization: z.object({ MasterAccountId: z.string().optional() }).optional() });
const Roots = z.object({
  Roots: z
    .array(z.object({ PolicyTypes: z.array(z.object({ Type: z.string(), Status: z.string() })).optional() }))
    .optional(),
});
const Access = z.object({
  EnabledServicePrincipals: z.array(z.object({ ServicePrincipal: z.string().optional() })).optional(),
});
const Delegated = z.object({
  DelegatedAdministrators: z.array(z.object({ Id: z.string().optional(), Name: z.string().optional() })).optional(),
});
const Cluster = z.object({
  cluster: z
    .object({
      name: z.string().optional(),
      arn: z.string().optional(),
      version: z.string().optional(),
      endpoint: z.string().optional(),
      identity: z.object({ oidc: z.object({ issuer: z.string().optional() }).optional() }).optional(),
      certificateAuthority: z.object({ data: z.string().optional() }).optional(),
      accessConfig: z.object({ authenticationMode: z.string().optional() }).optional(),
      resourcesVpcConfig: z
        .object({
          vpcId: z.string().optional(),
          subnetIds: z.array(z.string()).optional(),
          clusterSecurityGroupId: z.string().optional(),
          endpointPrivateAccess: z.boolean().optional(),
        })
        .optional(),
      logging: z
        .object({
          clusterLogging: z
            .array(z.object({ types: z.array(z.string()).optional(), enabled: z.boolean().optional() }))
            .optional(),
        })
        .optional(),
    })
    .optional(),
});
const Clusters = z.object({ clusters: z.array(z.string()).optional() });
const Addons = z.object({ addons: z.array(z.string()).optional() });
const Addon = z.object({ addon: z.object({ configurationValues: z.string().optional() }).optional() });
const Vpcs = z.object({
  Vpcs: z
    .array(
      z.object({
        VpcId: z.string().optional(),
        CidrBlockAssociationSet: z.array(z.object({ CidrBlock: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});
const Addresses = z.object({
  Addresses: z
    .array(
      z.object({
        PublicIpv4Pool: z.string().optional(),
        NetworkBorderGroup: z.string().optional(),
        PublicIp: z.string().optional(),
        AllocationId: z.string().optional(),
        Tags: z.array(z.object({ Key: z.string(), Value: z.string() })).optional(),
      }),
    )
    .optional(),
});
const AccountAttributes = z.object({
  AccountAttributes: z
    .array(
      z.object({
        AttributeName: z.string().optional(),
        AttributeValues: z.array(z.object({ AttributeValue: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});
const Endpoints = z.object({
  VpcEndpoints: z
    .array(
      z.object({
        VpcEndpointId: z.string().optional(),
        ServiceName: z.string().optional(),
        VpcEndpointType: z.string().optional(),
        PrivateDnsEnabled: z.boolean().optional(),
        State: z.string().optional(),
        PolicyDocument: z.string().optional(),
        Groups: z.array(z.object({ GroupId: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});
async function attempt<T>(read: () => Promise<T>): Promise<T | null> {
  try {
    return await read();
  } catch (e) {
    if (e instanceof AwsCallError) return null;
    throw e;
  }
}

export { preflightDnsOpts, readParentZone, resolveClosestPublicZoneCut };

type PreflightStack = NonNullable<z.infer<typeof Stacks>["Stacks"]>[number];
type CreatingReceipt = {
  readonly stackId: string | undefined;
  readonly changeSetId: string | undefined;
  readonly belongsToApproval?: boolean;
  readonly state?: "pending" | "declined" | "settled";
};

async function liveStack(aws: SetupAws, name: string, onReview?: (stack: PreflightStack) => Promise<void>) {
  try {
    const out = await aws.call(
      "cloudformation",
      "DescribeStacks",
      { StackName: name },
      Stacks.refine(
        (value) =>
          !value.NextToken &&
          value.Stacks?.length === 1 &&
          value.Stacks[0]?.StackName === name &&
          !!value.Stacks[0].StackStatus,
      ),
    );
    const stack = out.Stacks?.[0];
    if (stack === undefined) return null;
    if (stack.StackStatus === "REVIEW_IN_PROGRESS") await onReview?.(stack);
    return stack.StackStatus === "DELETE_COMPLETE" || stack.StackStatus === "REVIEW_IN_PROGRESS" ? false : stack;
  } catch (e) {
    if (e instanceof z.ZodError) return null;
    if (!(e instanceof AwsCallError)) throw e;
    return e.code === "ValidationError" && e.detail === "Stack does not exist" ? false : null;
  }
}

export async function readPreflight(
  source: SetupAws,
  opts: {
    region: string;
    cluster: string;
    zone?: string;
    whereDnsLives?: DnsAnswerExpectation["whereDnsLives"];
    dnsLocation?: DnsAnswerExpectation["dnsLocation"];
    hostedZoneId?: string;
    recordDnsCut?: (evidence: DnsCutEvidence) => void;
    readDnsCut?: (domain: string) => DnsCutEvidence | null;
    controller?:
      | NonNullable<PreflightScreen["controller"]>
      | {
          readonly selected?: string;
          readonly running: (cluster: ClusterAccess) => Promise<readonly ControllerPodBinding[]>;
        };
    peopleRoles?: Pick<Answers, "operatorRoles" | "operatorPermissionSets" | "policyCheckRepository"> &
      Partial<Pick<Answers, "whereDnsLives">>;
    creationReceipts?: () => readonly CreatingReceipt[] | null;
    recoveringCreate?: (stack: string, stackId: string, changeSetId: string) => Promise<boolean>;
    additionalStacks?: readonly string[];
    inspectBootstrap?: () => Promise<{
      code?: string;
      detail: string;
      next: readonly string[];
      command?: string;
    } | null>;
    installImage?: boolean;
    nodeRoleArn?: string;
    /** NodeSubnetIds as typed for this run. */
    nodeSubnetIds?: string;
    installId?: string;
    kube?: ClusterApiReader;
    env?: Readonly<Record<string, string | undefined>>;
    // ECS: no cluster is read.
    hosting?: "ecs";
    defendLicensed?: boolean;
    readVpcQuota?: () => Promise<number | null>;
  },
): Promise<PreflightFacts> {
  const observed = observeSourceReads(source);
  const aws = observed.aws;
  const caller = await attempt(() => aws.call("sts", "GetCallerIdentity", {}, Caller));
  const partition = caller === null ? null : (caller.Arn.split(":")[1] ?? "");
  const peopleRoles =
    caller === null || opts.peopleRoles === undefined
      ? null
      : await resolveOperatorRoles(aws, opts.peopleRoles, caller.Arn);
  const peopleRoleProblem =
    peopleRoles !== null && !peopleRoles.ok
      ? (iamUserPeopleRoleProblem(caller?.Arn ?? "", peopleRoles) ?? peopleRoles.unread)
      : null;

  const reviewShells = new Map<string, NonNullable<PreflightFacts["reviewShells"]>[number]>();
  let receipts: readonly CreatingReceipt[] | null | undefined;
  const stackReads = new Map<string, ReturnType<typeof liveStack>>();
  const readStack = (name: string) => {
    const prior = stackReads.get(name);
    if (prior) return prior;
    const read = liveStack(aws, name, async (stack) => {
      if (receipts === undefined) receipts = opts.creationReceipts ? opts.creationReceipts() : [];
      const changeSet = stack.ChangeSetId;
      const scope =
        partition === "aws" && caller !== null && /^[0-9]{12}$/.test(caller.Account) && /^[a-z0-9-]+$/.test(opts.region)
          ? `arn:aws:cloudformation:${opts.region}:${caller.Account}:`
          : "";
      const exact =
        scope !== "" &&
        stack.StackId?.startsWith(`${scope}stack/${name}/`) &&
        changeSet?.startsWith(scope) &&
        /^changeSet\/[a-zA-Z0-9-]+\/[a-zA-Z0-9-]+$/.test(changeSet.slice(scope.length));
      const matching = exact
        ? (receipts?.filter((receipt) => receipt.stackId === stack.StackId && receipt.changeSetId === changeSet) ?? [])
        : [];
      const receipt = matching.length === 1 ? matching[0] : undefined;
      const declined = receipt?.state === "declined";
      const recovering =
        matching.length === 0 &&
        receipts !== null &&
        exact === true &&
        typeof stack.StackId === "string" &&
        typeof changeSet === "string" &&
        (await opts.recoveringCreate?.(name, stack.StackId, changeSet)) === true;
      reviewShells.set(name, {
        name,
        ...(stack.StackId ? { id: stack.StackId } : {}),
        ...(stack.CreationTime ? { created: stack.CreationTime } : {}),
        recorded: receipts === null ? null : matching.length > 0 || recovering,
        disposition: declined
          ? "declined"
          : recovering || (receipt?.belongsToApproval && receipt.state === "pending")
            ? "in-flight"
            : "unattributed",
        ...(receipts !== null &&
        matching.length === 0 &&
        !recovering &&
        scope !== "" &&
        stack.StackId?.startsWith(`${scope}stack/${name}/`) &&
        /^stack\/[a-zA-Z0-9-]+\/[a-zA-Z0-9-]+$/.test(stack.StackId.slice(scope.length))
          ? {
              conditionalDelete: `aws cloudformation delete-stack --stack-name ${stack.StackId} --region ${opts.region}`,
            }
          : {}),
        ...(declined
          ? { recovery: `aws cloudformation delete-change-set --change-set-name ${changeSet} --region ${opts.region}` }
          : {}),
      });
    });
    stackReads.set(name, read);
    return read;
  };
  const [hub, runtime, base, signIn, boundaries] = await Promise.all([
    readStack(STACK_NAMES.hub),

    opts.hosting === "ecs" ? readStack(STACK_NAMES.runtime) : null,
    readStack(STACK_NAMES.base),
    readStack(SIGN_IN_STACK),
    readStack(BOUNDARIES_STACK),
  ]);
  if (opts.additionalStacks !== undefined) {
    const alreadyRead = new Set<string>([
      STACK_NAMES.hub,
      STACK_NAMES.runtime,
      STACK_NAMES.base,
      SIGN_IN_STACK,
      BOUNDARIES_STACK,
    ]);
    await pacedAll(
      [
        ...new Set([...opts.additionalStacks, BASE_DEPLOY_STACK, APPLIER_STACK, RELEASE_STACK, STACK_NAMES.gate]),
      ].filter((name) => !alreadyRead.has(name)),
      readStack,
    );
  }
  const bootstrapCollision =
    opts.inspectBootstrap &&
    [
      base,
      signIn,
      boundaries,
      await stackReads.get(BASE_DEPLOY_STACK),
      await stackReads.get(RELEASE_STACK),
      await stackReads.get(STACK_NAMES.gate),
    ].some(Boolean)
      ? await opts.inspectBootstrap()
      : null;
  const installPresent = hub === null ? null : !!hub;
  const existingGate = await stackReads.get(STACK_NAMES.gate);
  if (caller && partition) {
    const at = { partition, region: opts.region, account: caller.Account };
    const gateOutputs = existingGate ? existingGate.Outputs : undefined;
    await probeExistingAlertTopics({ aws, at, gateOutputs, hubOutputs: hub ? hub.Outputs : undefined });
  }
  const ecsNetworkPresent = runtime === null ? null : !!runtime;
  let pullCheck: PullCheck | null = null;
  const roles: { arn: string; label: string }[] = [];
  if (
    runtime &&
    runtime.StackName === STACK_NAMES.runtime &&
    opts.installId &&
    runtime.Parameters?.some((p) => p.ParameterKey === "InstallId" && p.ParameterValue === opts.installId) &&
    runtime.Parameters.some((p) => p.ParameterKey === "Workload" && p.ParameterValue === "off")
  ) {
    const group = runtime.Outputs?.find((o) => o.OutputKey === "ConsoleSecurityGroupId")?.OutputValue;
    pullCheck = group ? await consoleHttpsBlock(aws, group) : "groupUnread";
    if (caller && partition === "aws") {
      for (const name of [ECS_EXEC_ROLE, ECS_EXEC_SCANNER_ROLE, ECS_EXEC_WORKER_ROLE])
        roles.push({ arn: `arn:aws:iam::${caller.Account}:role/${name}`, label: name });
    }
  } else if (opts.hosting === "ecs" && runtime === null && opts.installId) {
    pullCheck = "groupUnread";
  } else if (opts.hosting !== "ecs" && opts.nodeRoleArn) {
    const role =
      base === false
        ? opts.nodeRoleArn
        : base?.Parameters?.find((p) => p.ParameterKey === "NodeRoleArn")?.ParameterValue;
    if (role && caller) {
      pullCheck = await borrowedRoleBlock(aws, role, caller.Account);
      if (role.startsWith(`arn:aws:iam::${caller.Account}:role/`)) roles.push({ arn: role, label: "EKS node role" });
    } else if (role !== "") pullCheck = "roleUnread";
  } else if (opts.hosting !== "ecs" && opts.installImage && opts.installId && caller) {
    const stack = await readStack(STACK_NAMES.cluster);
    if (
      stack &&
      stack.StackName === STACK_NAMES.cluster &&
      stack.Parameters?.some((p) => p.ParameterKey === "InstallId" && p.ParameterValue === opts.installId)
    ) {
      const role = stack.Outputs?.find((o) => o.OutputKey === "NodeInstanceRoleArn")?.OutputValue;
      if (role?.startsWith(`arn:aws:iam::${caller.Account}:role/`)) roles.push({ arn: role, label: "EKS node role" });
    }
  }
  const repositoryWarnings: string[] = [];
  if (opts.installImage && opts.installId && caller && partition === "aws") {
    const repository = `arn:aws:ecr:${opts.region}:${caller.Account}:repository/${imageRepository(opts.installId)}`;
    for (const role of roles) {
      const warning = await repositoryWarning(aws, role.arn, repository, role.label);
      if (warning) repositoryWarnings.push(warning);
    }
  }

  let organisation: OrganisationFacts | null;
  try {
    const out = await aws.call("organizations", "DescribeOrganization", {}, Org);
    const roots = await attempt(() => aws.call("organizations", "ListRoots", {}, Roots));
    const types = roots === null ? null : (roots.Roots ?? []).flatMap((r) => r.PolicyTypes ?? []);
    const enabled = (type: string) =>
      types === null ? null : types.some((t) => t.Type === type && t.Status === "ENABLED");
    const access = await attempt(() =>
      callAllListed(
        aws,
        "organizations",
        "ListAWSServiceAccessForOrganization",
        {},
        Access,
        "EnabledServicePrincipals",
      ),
    );
    const delegated = await attempt(() =>
      aws.call("organizations", "ListDelegatedAdministrators", { ServicePrincipal: STACKSETS_PRINCIPAL }, Delegated),
    );
    organisation = {
      member: true,
      management: caller !== null && out.Organization?.MasterAccountId === caller.Account,
      scp: enabled("SERVICE_CONTROL_POLICY"),
      rcp: enabled("RESOURCE_CONTROL_POLICY"),
      stacksetsTrusted:
        access === null
          ? null
          : (access.EnabledServicePrincipals ?? []).some((p) => p.ServicePrincipal === STACKSETS_PRINCIPAL),
      delegatedAdmins:
        delegated === null
          ? null
          : (delegated.DelegatedAdministrators ?? []).map(
              (d) => `${d.Id ?? "?"}${d.Name === undefined ? "" : ` (${d.Name})`}`,
            ),
    };
  } catch (e) {
    if (!(e instanceof AwsCallError)) throw e;
    organisation = e.code === "AWSOrganizationsNotInUseException" ? { member: false } : null;
  }

  let cluster: ClusterFacts | null = null;
  let clusterApis: ClusterApisFact | null = null;
  let controller: PreflightFacts["controller"] = null;
  let vpcId: string | null = null;
  let edgeNetworkProblem: string | null = null;
  let nodeAddresses: SetupAdvice | null = null;
  if (opts.hosting !== "ecs")
    try {
      const out = await aws.call("eks", "DescribeCluster", { name: opts.cluster }, Cluster);
      const c = out.cluster ?? {};
      vpcId = c.resourcesVpcConfig?.vpcId ?? null;
      const addons = await attempt(() =>
        callAllListed(aws, "eks", "ListAddons", { clusterName: opts.cluster }, Addons, "addons"),
      );
      const cni = await attempt(() =>
        aws.call("eks", "DescribeAddon", { clusterName: opts.cluster, addonName: "vpc-cni" }, Addon),
      );
      let networkPolicy: boolean | null = null;
      if (cni !== null) {
        try {
          const values = JSON.parse(cni.addon?.configurationValues ?? "{}") as Record<string, unknown>;
          networkPolicy = String(values.enableNetworkPolicy) === "true";
        } catch {
          networkPolicy = null;
        }
      }
      const access = { arn: c.arn ?? "", endpoint: c.endpoint ?? "", caBase64: c.certificateAuthority?.data ?? "" };
      if (opts.kube !== undefined) {
        clusterApis =
          access.arn === "" || access.endpoint === "" || access.caBase64 === ""
            ? { read: false, why: "eks:DescribeCluster reported no endpoint or certificate authority" }
            : await opts.kube(access).then(
                (served): ClusterApisFact => ({ read: true, served }),
                (e: unknown) => clusterApisUnread(e),
              );
      }
      if (opts.controller !== undefined) {
        let edge: Awaited<ReturnType<typeof edgeNetworkRead>>;
        [controller, edge] = await Promise.all([
          clusterApis?.read && !clusterApis.served["load-balancer-controller"]
            ? null
            : "running" in opts.controller
              ? readControllerBinding(aws, opts.cluster, c, access, opts.controller)
              : opts.controller,
          edgeNetworkRead(
            aws,
            opts.cluster,
            c.resourcesVpcConfig,
            nodeSubnetsOf(
              opts.nodeSubnetIds,
              await (stackReads.get(STACK_NAMES.cluster) ?? liveStack(aws, STACK_NAMES.cluster)),
            ),
          ),
        ]);
        edgeNetworkProblem = edge.problem;
        nodeAddresses = edge.advice;
      }
      cluster = {
        found: true,
        name: c.name ?? opts.cluster,
        ...(c.resourcesVpcConfig?.subnetIds === undefined
          ? {}
          : { controlPlaneSubnetCount: c.resourcesVpcConfig.subnetIds.length }),
        version: c.version ?? "0",
        podIdentityAgent: addons === null ? null : (addons.addons ?? []).includes(POD_IDENTITY_ADDON),
        networkPolicy,
        authMode: c.accessConfig?.authenticationMode ?? "CONFIG_MAP",
        endpointPrivate: c.resourcesVpcConfig?.endpointPrivateAccess === true,
        auditLogging: (c.logging?.clusterLogging ?? []).some(
          (l) => l.enabled === true && (l.types ?? []).includes("audit"),
        ),
      };
    } catch (e) {
      if (!(e instanceof AwsCallError)) throw e;
      if (e.code === "ResourceNotFoundException") {
        const list = await attempt(() => callAllListed(aws, "eks", "ListClusters", {}, Clusters, "clusters"));
        cluster = { found: false, available: list?.clusters ?? [] };
      } else cluster = null;
    }

  if (opts.hosting !== "ecs" && opts.controller !== undefined && cluster === null) {
    controller = {
      problem:
        "A10 could not verify the controller because the EKS cluster could not be read. Check the cluster and session, then run setup again.",
    };
  }
  const kubeVersions = opts.hosting === "ecs" ? null : await readServedVersions(aws);

  const scopedInstaller = caller !== null && isScopedInstaller(caller.Arn);
  const dnsResult = await readPreflightDns(aws, { ...opts, scopedInstaller }, base);

  const natCidr =
    opts.hosting === "ecs" &&
    runtime &&
    opts.installId &&
    runtime.Parameters?.some((p) => p.ParameterKey === "InstallId" && p.ParameterValue === opts.installId)
      ? runtime.Outputs?.find((o) => o.OutputKey === "NatEgressCidrs")?.OutputValue
      : undefined;
  const natIp = natCidr?.endsWith("/32") ? natCidr.slice(0, -3) : undefined;
  const network = await readNetwork(
    aws,
    vpcId,
    opts.region,
    natIp && opts.installId ? { ip: natIp, installId: opts.installId } : undefined,
    opts.readVpcQuota,
  );
  if (
    opts.hosting !== "ecs" &&
    hub &&
    hub.Outputs?.some((item) => item.OutputKey === "VpceIds" && item.OutputValue) &&
    !hub.Parameters?.some((item) => item.ParameterKey === "ReuseEndpointIds" && item.ParameterValue)
  ) {
    const problem =
      "The installed hub owns private endpoints. Use the documented removal path before installing this release.";
    if (network !== null) network.sharedEndpoints = { problem };
  }

  const baseInstallId = base
    ? (base.Outputs?.find((row) => row.OutputKey === "InstallId")?.OutputValue ??
      base.Parameters?.find((row) => row.ParameterKey === "InstallId")?.ParameterValue)
    : undefined;
  return {
    network,
    pullCheck,
    peopleRoleProblem,
    controller,
    edgeNetworkProblem,
    ...(nodeAddresses === null ? {} : { nodeAddresses }),
    repositoryWarnings,
    region: opts.region,
    caller: caller === null ? null : { account: caller.Account, arn: caller.Arn, partition: partition ?? "" },
    // The shared door strips the response metadata, the Date header with it (src/install/aws-call.ts).
    clockSkewMs: null,
    workstationPlatform: process.platform,
    logPolicyQuota: await readLogPolicyQuota(
      aws,
      opts.region,
      !!boundaries &&
        boundaries.Outputs?.some(
          (o) => o.OutputKey === "DeliveryPolicyName" && o.OutputValue === "wardensec-log-delivery",
        ) === true,
    ),
    installPresent,
    deniedSourceReads: observed.reads(),
    ...(bootstrapCollision ? { bootstrapCollision } : {}),
    reviewShells: [...reviewShells.values()].sort((a, b) => a.name.localeCompare(b.name)),
    foundation: {
      base: base === null ? null : !!base,
      ...(base && base.StackId !== undefined ? { baseId: base.StackId } : {}),
      ...(baseInstallId ? { baseInstallId } : {}),
      signIn: signIn === null ? null : !!signIn,
      boundaries: boundaries === null ? null : !!boundaries,
      vpc: base ? (base.Outputs?.find((row) => row.OutputKey === "OwnVpcId")?.OutputValue ?? null) : null,
    },
    organisation,
    lambda: await readLambdaQuota(aws),
    imageStore: null,
    launcher: null,
    licence: null,
    cluster,
    clusterApis,
    kubeVersions,
    ...dnsResult,
    egress: opts.env === undefined ? null : egressOf(opts.env),
    // No planned ranges on ECS either: Warden's network is a VPC of its own, which overlaps nothing it is joined to.
    ...(opts.hosting === "ecs" ? { hosting: "ecs" as const, ecsNetworkPresent } : {}),
    ...(opts.defendLicensed === true ? { defendLicensed: true as const } : {}),
    ...(natCidr === undefined ? {} : { ecsNatExpected: true as const }),
  };
}

async function readControllerBinding(
  aws: SetupAws,
  cluster: string,
  identity: { identity?: { oidc?: { issuer?: string | undefined } | undefined } | undefined },
  access: ClusterAccess,
  input: { selected?: string; running(cluster: ClusterAccess): Promise<readonly ControllerPodBinding[]> },
): Promise<NonNullable<PreflightFacts["controller"]>> {
  if (!access.arn || !access.endpoint || !access.caBase64) {
    return {
      problem: "A10 could not read the cluster endpoint and certificate. Check the EKS cluster, then run setup again.",
    };
  }
  try {
    const controller = await discoverController({ aws }, { name: cluster, ...identity }, input.selected, true);
    if (!/^arn:aws:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]+$/.test(controller.roleArn)) {
      return {
        problem:
          "A10 could not verify the IAM role for ControllerServiceAccount. Check the running controller’s IAM binding.",
      };
    }
    const running = await input.running(access);
    const pod = running[0];
    if (
      running.length !== 1 ||
      pod?.serviceAccount !== controller.serviceAccount ||
      pod.irsaRoleArn !== controller.roleArn
    ) {
      return {
        problem: `A10 cannot match ControllerServiceAccount to one running controller binding. Check the controller Pods and their IAM binding, then run setup again. ${CONTROLLER_SERVICE_ACCOUNT_NEED}`,
      };
    }
    return { serviceAccount: controller.serviceAccount, roleArn: controller.roleArn };
  } catch (e) {
    if (e instanceof Refusal) return { problem: e.sentence };
    if (e instanceof AwsCallError || e instanceof KubeClientError || e instanceof KubeTokenError) {
      return {
        problem:
          "A10 could not read ControllerServiceAccount. Use a session that can read controller Pods and IAM role trust, then run setup again.",
      };
    }
    throw e;
  }
}

// The region's network, for A00's quota and address rows. Every read is a Describe; none changes anything.
async function readNetwork(
  aws: SetupAws,
  vpcId: string | null,
  region: string,
  nat?: { ip: string; installId: string },
  readVpcQuota?: () => Promise<number | null>,
): Promise<NetworkFacts | null> {
  const vpcs = await attempt(() => callAllListed(aws, "ec2", "DescribeVpcs", {}, Vpcs, "Vpcs"));
  const addresses = await attempt(() => aws.call("ec2", "DescribeAddresses", {}, Addresses));
  if (vpcs === null || addresses === null) return null;
  const vpcQuota = readVpcQuota ? await readVpcQuota().catch(() => null) : undefined;
  const attrs = await attempt(() =>
    aws.call("ec2", "DescribeAccountAttributes", { AttributeNames: ["vpc-max-elastic-ips"] }, AccountAttributes),
  );
  const raw = attrs?.AccountAttributes?.find((a) => a.AttributeName === "vpc-max-elastic-ips")?.AttributeValues?.[0]
    ?.AttributeValue;
  const quota = /^\d+$/.test(raw ?? "") ? Number(raw) : null;
  const endpoints =
    vpcId === null
      ? null
      : await attempt(() =>
          callAllListed(
            aws,
            "ec2",
            "DescribeVpcEndpoints",
            { Filters: [{ Name: "vpc-id", Values: [vpcId] }], MaxResults: 1000 },
            Endpoints,
            "VpcEndpoints",
          ),
        );
  const listed = (vpcs.Vpcs ?? []).map((v) => ({
    id: v.VpcId ?? "?",
    cidrs: (v.CidrBlockAssociationSet ?? []).flatMap((c) => (c.CidrBlock === undefined ? [] : [c.CidrBlock])),
  }));
  const reach =
    vpcId === null
      ? undefined
      : await readEndpointReach(aws, endpoints?.VpcEndpoints, listed.find((v) => v.id === vpcId)?.cidrs);
  const isRegional = (a: { PublicIpv4Pool?: string | undefined; NetworkBorderGroup?: string | undefined }) =>
    a.PublicIpv4Pool === "amazon" && a.NetworkBorderGroup === region;
  const owned =
    nat &&
    (addresses.Addresses ?? []).filter(
      (a) =>
        a.PublicIp === nat.ip &&
        /^eipalloc-[0-9a-f]+$/.test(a.AllocationId ?? "") &&
        a.Tags?.some(({ Key, Value }) => Key === "wardensec:install" && Value === nat.installId),
    );
  return {
    vpcs: listed,
    ...(vpcQuota === undefined ? {} : { vpcQuota }),
    eipsUsed: (addresses.Addresses ?? []).length,
    regionalAmazonEips: (addresses.Addresses ?? []).filter(isRegional).length,
    ...(nat && owned?.length === 1 && owned[0] ? { ownNat: { ip: nat.ip, regional: isRegional(owned[0]) } } : {}),
    eipQuota: quota !== null && Number.isSafeInteger(quota) ? quota : null,
    endpointServicesHere: (endpoints?.VpcEndpoints ?? [])
      .filter((e) => e.VpcEndpointType === "Interface")
      .map((e) => (e.ServiceName ?? "").split(".").at(-1) ?? ""),
    ...(vpcId === null ? {} : { sharedEndpoints: sharedEndpointProof(region, endpoints?.VpcEndpoints, reach) }),
  };
}
