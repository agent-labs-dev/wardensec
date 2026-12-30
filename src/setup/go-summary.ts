import { commandLines, wrapLine } from "../cli/terminal.js";
import { RETAINED_LEDGER } from "../footprint/expected.js";
import { SBOM_KEY_DISCLOSURE, sbomExportDisclosure } from "../footprint/identities.js";
import {
  installQuoteBasis,
  REGIONAL_RATE_DATE,
  RETAINED_STORAGE_BASIS,
  regionalPriceSource,
  regionalRates,
  retainedStorageReference,
} from "../footprint/list-prices.js";
import { priceOf } from "../footprint/prices.js";
import {
  ECR_SERVICE_LINKED_ROLE,
  ECS_SERVICE_LINKED_ROLE,
  EDGE_LOGS,
  KEEPER_DECIDES,
  STACK_RETAINS,
} from "../footprint/survivors.js";
import { APPLIER_CUSTODY_AFTER_REMOVAL, FINDINGS_ACCESS_AFTER_HUB } from "../footprint/uninstall-words.js";
import { APPLIER_STACK, RELEASE_STACK, STACK_NAMES } from "../install/contract.js";
import { closeBudgetMs, proposalBudgetMs } from "../install/deploy-window-caller.js";
import { DELEGATION_TTL_SECONDS } from "../install/dns-records.js";
import { NO_TRAIL_GROUP } from "../install/trail-group.js";
import node from "../model/embedded-node.json" with { type: "json" };
import { ECS_KUBERNETES_LINE } from "../model/hosting-words.js";
import { consoleHostnameFor, signingHostnameFor } from "../model/hostnames.js";
import { recordedReleaseCommand, shortCommand } from "../release/command.js";
import { A02_STORE_UPDATE_ESTIMATE_MS, a02ExecutionMs, BOOTSTRAP_STACKS } from "./a02.js";
import { type Act, usd } from "./act.js";
import { ACT, STEP_LABELS } from "./act-record.js";
import { approvalAdmissionWords } from "./admission.js";
import { ALERT_CHECKPOINT_WAIT, alertConfirmationTargetLines, setupAlertTargets } from "./alert-routes.js";
import { WATCH_SCOPE_CHOICES } from "./answers.js";
import { hubPrivateDnsServices } from "./cost.js";
import { type EarlierRetainedRead, earlierRetainedLines } from "./earlier-retained.js";
import { eksReaderPlanLines } from "./eks-reader-plan.js";
import { CLOSE, ECS_CLOSE, type PlanAct, type WholePlan, wholePlanSha256 } from "./go-plan.js";
import { ECS_OUTPUTS } from "./go-rules.js";
import { deployTaggingReach, EKS_BOOTSTRAP_ACCESS, EKS_SHARED_ADMISSION } from "./hosting-view.js";
import { setupChartLines } from "./kube-apply.js";
import {
  compactLaneCapacityLine,
  formatLaneCapacityWarning,
  laneCapacitySummaryLines,
  plannedFootprintSize,
} from "./lane-capacity.js";
import { EKS_POD_CAPACITY } from "./node-forecast.js";
import { HELD_PLAN } from "./plan.js";
import { ECS_CLUSTER_NAME } from "./resolve.js";
import { actStepBudget, mfaCodesLine, promptBudget, type SourceMode } from "./session-budget.js";
import { existingTargetEntries, existingTargets, resourceLines, unresolvedExternalRefs } from "./template-intent.js";
import { bootstrapCloseBudget, durationEstimateLine, estimateRunDuration } from "./time-estimate.js";
import { trailAlarmPlanLines } from "./trail-alarms.js";
import type { Walk } from "./walk.js";

/** Display only: the catalogue's titles are hashed into the plan and stay as they are. */
export const GO_STEP_WORDS: Readonly<Record<string, string>> = Object.freeze({
  A02: "Roles and the install service the rest runs on",
  A03: "Copy the release into your account",
  A05: "Prepare your cluster for Warden",
  A06: "Create Warden's hub: ledger, state and alerts",
  A06c: "Tell the install service where the hub is",
  A07: "Add the global watchers and the pager",
  A08: "Create the DNS zone for the console",
  A09: "Point your domain at that zone",
  A10: "Open the console endpoint and sign-in",
  A10b: "Enable and verify load balancer deletion protection",
  A11: "Deploy the scanner to your cluster",
  A05e: "Build Warden's network for Fargate",
  A11e: "Start the console, scanner and other tasks on Fargate",
  [ECS_CLOSE]: "Close the install service's first-install window",
  [CLOSE]: "Close the install service's first-install window",
});

const shortStep = (a: PlanAct): string => STEP_LABELS[a.id] ?? a.title;

export function installWindowDuration(seconds: number): string {
  const minutes = Math.floor(seconds / 60);
  return seconds % 60 === 0 ? `${minutes} minutes` : `${minutes} min ${seconds % 60} s`;
}

function mfaWindow(facts?: SummaryFacts): string {
  const minutes = facts?.mfaWindowMinutes;
  if (minutes === undefined) return "";
  return Number.isInteger(minutes)
    ? ` · ${minutes}-minute MFA session`
    : ` · MFA session of ${installWindowDuration(Math.round(minutes * 60))}`;
}

// Every value the plan commits to is either shown on the one screen (SUMMARY_SHOWN) or on this reviewed list of what
// only the plan file shows, with why a person need not read it before typing the id. A value on neither list is shown
// on the screen as "Also set", so nothing the hash covers can be added without either being shown or reviewed here.
// src/setup/go.test.ts and src/setup/registry-approval.test.ts hold every key of the EKS and ECS plans to the two lists.
const DIGEST = "a file digest the release signature already binds";
const FILLED = "empty here; the install service fills it from what an earlier step made";
const ALWAYS = "the same on every install of this release";
const WINDOW = "the install service's first-install window, which the last step closes";
const WIRING = "how the install service wires its own stacks together";
const SUMMARY_SINGLE_STEP: Readonly<Record<string, string>> = Object.freeze({
  "A02 wardensec-base-deploy.yaml sha256": DIGEST,
  "A02 wardensec-base-deploy-ecs.yaml sha256": DIGEST,
  "A02 wardensec-applier.zip sha256": DIGEST,
  "A02 wardensec-applier ApplierReserveConcurrency":
    "Whether the account can reserve two Lambda executions (one each for the applier and fuse clock).",
  "A02 wardensec-gate.yaml sha256": DIGEST,
  "A02 wardensec-gate.zip sha256": DIGEST,
  "A02 wardensec-release.yaml sha256": DIGEST,
  "A02 wardensec-gate GateZipSha256": DIGEST,
  "A02 wardensec-release GateZipSha256": DIGEST,
  "A02 wardensec-release GateTemplateSha256": DIGEST,
  "A02 bootstrap resource digest": DIGEST,
  "A08 ExistingZoneId": "the Route 53 zone the console DNS line names, read from this account",
  "A10 EdgeDeletionProtection": "Creation starts unprotected so CloudFormation can roll back.",
  "A10 EdgeGeneration": "A fresh install starts on the first load balancer generation.",
  "A10 EdgeTraffic": "The signed edge plan starts with normal routing.",
  "A10b EdgeDeletionProtection": "The protection step enables deletion protection after the create is verified.",
  "A10 ConsoleTargetNaming": "the plan names the exact target group and its ARN prefix",
  "A10 ZoneId": "the Route 53 zone the console DNS line names, read from this account",
  "A02 wardensec-gate AdministratorAlbSecurityGroupId":
    "the load balancer group named by the administrator’s network receipt",
  "A02 wardensec-gate AdministratorConsoleSecurityGroupId":
    "the console destination group named by the administrator’s network receipt",
  "A02 wardensec-gate AdministratorChecksSecurityGroupId":
    "the checks function group named by the administrator’s network receipt",
  "A02 wardensec-gate AdministratorHandsSecurityGroupId": "listed in the administrator's verified private API paths",
  "A02 wardensec-gate AdministratorNodeSecurityGroupId": "listed in the administrator's verified private API paths",
  "A02 wardensec-gate ApprovedEksReadersSha256": "the reader receipt digest bound by the setup plan",
  "A02 wardensec-gate BootstrapObjectUIDs": "the administrator's verified Kubernetes object identities, empty on ECS",
  "A02 wardensec-gate GateZipKey": ALWAYS,
  "A02 wardensec-gate GateBootstrap": WINDOW,
  "A02 wardensec-release Retiring": "no on every install; yes only while a release is being withdrawn",
  "A02 wardensec-base PublicZoneName": "The delegated zone is shown in the DNS line.",
  "A02 wardensec-base ExistingPublicZoneId": "The verified zone ID is listed in the full administrator plan.",
  "A02 wardensec-base ApprovedEksNetwork": "The full administrator plan binds each selected subnet and route-table ID.",
  "A02 wardensec-base DefendProduct":
    "The administrator reserves a confirmation key only for the licensed Defend product.",
  "A02 wardensec-base SbomSourceAccount":
    "The administrator binds the reserved key to the approved Inspector source account.",
  "A02 wardensec-boundaries DefendProduct": "The signed licence determines whether the confirmation key is created.",
  "A06 SecretsKeyArn": FILLED,
  "A02 wardensec-base ApprovedTrailLogGroupArn": "The full administrator plan lists the verified log group ARN.",
  "A02 wardensec-base ApprovedEksAuditLogGroupArn":
    "The full administrator plan lists the verified cluster audit group ARN.",
  "A05e Vpc": "The administrator base VPC output used for the workload.",
  "A06 LedgerKeyArn": FILLED,
  "A11e LedgerKeyArn": FILLED,
  "A17 LedgerKeyArn": FILLED,
  "A02 wardensec-base NodeRoleArn": FILLED,
  "A02 wardensec-base InstallerClusterName":
    "the cluster named in the installer’s controller identity read permissions",
  "A02 wardensec-base InstallerMfaWindow": "shown in the installer MFA window line",
  "A11e ZoneA": "the same zone A named for A05e",
  "A11e ZoneB": "the same zone B named for A05e",
  "A11e S3PrefixListId": "the same regional S3 prefix list named for A02",
  "A05e S3PrefixListId": "the same regional S3 prefix list named for A02",
  "A02 wardensec-gate NodeRoleArn": FILLED,
  "A02 wardensec-base GitHubOidcProviderArn": "used only for the policy-check role, which the roles line names",
  "A02 wardensec-gate ClusterSecurityGroupId": "an EKS cluster's network ids; empty on ECS",
  "A02 wardensec-gate PrivateSubnetIds": "an EKS cluster's network ids; empty on ECS",
  "A02 wardensec-gate VpcId": "an EKS cluster's network ids; empty on ECS",
  "A03 image index to import": DIGEST,
  "A03 objects it puts": DIGEST,
  ...Object.fromEntries(
    [
      "ConfigSha256",
      "ConfigVersion",
      "ConsoleTargetGroupArn",
      "EgressConfigSha16",
      "EgressConfigSha256",
      "EgressConfigVersion",
      "PushStagedSecretArn",
      "FounderEmail",
      "ImageDigest",
      "InstallParams",
      "KernelSha256",
      "LogConfigSha256",
      "LogConfigVersion",
      "ReleaseSeq",
      "ReleaseSha256",
      "ReleaseVersion",
    ].map((name) => [`A05e ${name}`, FILLED]),
  ),
  "A05e LogSuspended": ALWAYS,
  "A05e SpokeRoleName": ALWAYS,
  "A05e Workload": "off until the last step starts the tasks",
  "A05 NodeGroupName": "the name of the node group the step adds to the cluster shown above",
  "A06 ConsoleEnabled": ALWAYS,
  "A06 ManagementAccount": "the plan records account placement and skips billed reads in the management account",
  "A06 AuditorRoleName": "the full plan names the role allowed to read signed records and run history",
  "A06 CoverageEvaluationPeriods": ALWAYS,
  "A06 DeadmanEvaluationPeriods": ALWAYS,
  "A06 ReuseEndpointIds": "the hub uses the existing endpoints named in the full plan",
  "A06 GenesisCommitment": "the hash of the setup words shown on this screen",
  "A06 GlobalRegion": "where AWS delivers account-wide events; the step row names that Region",
  "A06 RegionalAuditOptOut": "the full plan names these Region opt-outs",
  "A06 RegionalAuditRegions": "the regional forwarding section lists the same Regions and their targets",
  "A06 LogProfile": ALWAYS,
  "A06 ManagedBy": ALWAYS,
  "A06 ReviewedCapabilities": DIGEST,
  "A06 SpokeRoleName": ALWAYS,
  "A06 TrailLogGroupInAccount": "whether the trail's log group is in this account; the trail line names the group",
  "A06c stacks it may change": WIRING,
  "A06c values it may set": WIRING,
  "A07 EdgeZoneIds": "the existing watcher zones and every console zone in the account",
  "A07 HubRegion": "the same home Region named at the top of the plan and in the forwarding target",
  "A07 GlobalRegion": "the step row names that Region",
  "A07 ManagedBy": ALWAYS,
  "A07 ReconHubRegion": ALWAYS,
  "A07 SpokeRoleName": ALWAYS,
  "A10 ReviewedCapabilities": DIGEST,
  "A10 SignerCodeSha256": DIGEST,
  "A10 SignerSignedKey": DIGEST,
  "A11 chart of release": DIGEST,
  "A11 delivered by": ALWAYS,
  "A11e SpokeRoleName": ALWAYS,
  "A11e Workload": "on: the last step starts the tasks",
  ...Object.fromEntries(
    [CLOSE, ECS_CLOSE].flatMap((close) =>
      ["GateBootstrap", "other parameter changes", "resource replacements", "resources it may modify", "stack"].map(
        (name) => [`${close} ${name}`, WINDOW],
      ),
    ),
  ),
});

const HOSTING_KEYS = ["A02 wardensec-gate Hosting", "A02 wardensec-base-sign-in Hosting", "A06 Hosting"];
const CLUSTER_KEYS = [
  "A02 wardensec-gate ClusterName",
  "A02 wardensec-base-sign-in ClusterName",
  "A05 ClusterName",
  "A06 ClusterName",
  "A10 ClusterName",
];
const ORG_KEYS = ["A02 wardensec-base OrgId", "A02 wardensec-boundaries OrgId"];
const CONSOLE_KEYS = ["A10 ConsoleHostname", "A02 wardensec-base ConsoleHostname"];
const SIGNING_KEYS = ["A10 SigningHostname", "A02 wardensec-base SigningHostname"];
const ZONE_KEYS = ["A08 ZoneName", "A09 zone", "A10 ZoneName"];
const DNS_KEYS = ["A08 WhereDnsLives", "A09 whereDnsLives", "A10 WhereDnsLives"];
const OWNER_KEYS = ["A02 wardensec-gate OwnerEmail", "A06 OwnerEmail", "A10 FirstOperatorEmail"];
const ALERT_KEYS = ["A02 wardensec-gate PagerEmail", "A07 PagerEndpoint", "A10 AlertEmail"];
const NOTICE_KEYS = ["A06 NoticeEmail"];
const ROLE_KEYS = ["A02 wardensec-base OperatorRoles"];
const ROLE_SET_KEYS = ["A02 wardensec-base OperatorPermissionSets"];
const ROLE_CHECK_KEYS = ["A02 wardensec-base PolicyCheckSubjects"];
const TRAIL_KEYS = ["A06 TrailLogGroupName"];
const RETENTION_KEYS = ["A06 StateRetentionDays"];
const UNPLANNED_KEYS = ["A02 A02 cannot be planned", "A03 A03 cannot be planned"];

const FOUNDATION_DIGESTS = [
  ["Base", "wardensec-base.yaml"],
  ["Sign-in firewall and branding", "wardensec-base-sign-in.yaml"],
  ["Boundaries", "wardensec-boundaries.yaml"],
  ["Applier", "wardensec-applier.yaml"],
] as const;

export function foundationDigestLines(committed: ReadonlyMap<string, string>, width = Infinity): string[] {
  return FOUNDATION_DIGESTS.flatMap(([label, file]) => {
    const digest = committed.get(`A02 ${file} sha256`);
    if (!digest) return [];
    const space = width - label.length - 2;
    const shown = digest.length <= space ? digest : `${digest.slice(0, space - 9)}…${digest.slice(-8)}`;
    return [`${label}: ${shown}`];
  });
}

/** Every committed value the one screen shows, by "<step> <name>". */
export const SUMMARY_SHOWN: ReadonlySet<string> = new Set([
  ...FOUNDATION_DIGESTS.map(([, file]) => `A02 ${file} sha256`),
  ...HOSTING_KEYS,
  ...CLUSTER_KEYS,
  ...ORG_KEYS,
  ...CONSOLE_KEYS,
  ...SIGNING_KEYS,
  ...ZONE_KEYS,
  ...DNS_KEYS,
  "A09 nsTtlSeconds",
  ...OWNER_KEYS,
  ...ALERT_KEYS,
  ...NOTICE_KEYS,
  ...ROLE_KEYS,
  ...ROLE_SET_KEYS,
  ...ROLE_CHECK_KEYS,
  ...TRAIL_KEYS,
  ...RETENTION_KEYS,
  ...UNPLANNED_KEYS,
  "A02 wardensec-gate S3PrefixListId",
  "A05e ZoneA",
  "A05e ZoneB",
]);

export function boundNetworkLines(committed: ReadonlyMap<string, string>): string[] {
  const prefix = committed.get("A02 wardensec-gate S3PrefixListId");
  if (prefix === undefined) return [];
  const zoneA = committed.get("A05e ZoneA");
  const zoneB = committed.get("A05e ZoneB");
  return [
    `Regional S3 prefix list: ${prefix}. Network path only; IAM and bucket policies decide.`,
    ...(zoneA && zoneB ? [`ECS availability zones (A, B): ${zoneA}, ${zoneB}.`] : []),
    ...(committed.has("A02 wardensec-base InstallerMfaWindow")
      ? [
          `Install sign-in window: ${installWindowDuration(Number(committed.get("A02 wardensec-base InstallerMfaWindow")))}.`,
        ]
      : []),
  ];
}
// Protection can execute only if every other property is identical to the verified create.
export const SUMMARY_FILE_ONLY: Readonly<Record<string, string>> = Object.freeze({
  ...SUMMARY_SINGLE_STEP,
  ...Object.fromEntries(
    [...SUMMARY_SHOWN, ...Object.keys(SUMMARY_SINGLE_STEP)]
      .filter((k) => k.startsWith("A10 ") && k !== "A10 EdgeDeletionProtection")
      .map((k) => [k.replace("A10 ", "A10b "), "The protection update keeps the reviewed console endpoint value."]),
  ),
});

// The rules A02 derives who may install from; the screen words them only while they are exactly these.
const REACH_RULES: Readonly<Record<string, string>> = {
  "wardensec-base InstallerTrust": "the shape of the session that runs A02: IAM user, permission set or role",
  "wardensec-base InstallerPrincipals": "your session's principal, for the shapes that name one",
  "wardensec-base PermissionSetName": "the permission set of the session running A02, empty for an IAM user or role",
  "wardensec-release BootstrapPrincipalArn": "your session's role, emptied again by the seal",
};

/** Who can install, on a crowded approval screen: each user by name. The saved plan has the handover steps. */
export function reachBrief(plan: WholePlan): string[] {
  const committed = plan.acts.find((a) => a.id === "A02")?.committed;
  const principals = committed?.["wardensec-base InstallerPrincipals"];
  if (committed?.["wardensec-base InstallerTrust"] !== "iam-user-mfa" || !principals) return reachLines(plan, true);
  const seconds = Number(committed["wardensec-base InstallerMfaWindow"]);
  const operators = committed["wardensec-base OperatorRoles"] === "create" ? ", as do the new operator roles" : "";
  return [
    `Installer trusts only ${principals.split(",").join(" and ")}${seconds > 0 ? ` within ${installWindowDuration(seconds)} of MFA` : " with MFA"}${operators}.`,
  ];
}

export function reachLines(plan: WholePlan, compact = false): string[] {
  const a02 = plan.acts.find((a) => a.id === "A02");
  if (a02 === undefined) return [];
  const trust = a02.committed["wardensec-base InstallerTrust"];
  const principals = a02.committed["wardensec-base InstallerPrincipals"];
  if (trust === "iam-user-mfa" && principals) {
    const seconds = Number(a02.committed["wardensec-base InstallerMfaWindow"]);
    const window = seconds > 0 ? ` within ${installWindowDuration(seconds)} of MFA` : " with MFA";
    const users = principals.split(",");
    return [
      `Installer trust: only ${users.join(" and ")} can assume Wardensec-Installer${window}. To transfer access, an account administrator must update the base stack's installer trust.`,
      ...(users.length === 2
        ? [
            "Both users need permission to assume the role. Setup cannot verify permission to assume the role for another user. To take over, use your own fresh MFA session and the installation data directory.",
            ...(a02.committed["wardensec-base OperatorRoles"] === "create"
              ? ["The new operator roles also trust both users with MFA."]
              : []),
          ]
        : []),
    ];
  }
  const rules = new Map(a02.derived.map((d) => [d.name, d.rule]));
  if (Object.entries(REACH_RULES).every(([name, rule]) => rules.get(name) === rule)) {
    return compact
      ? ["Your install session can write the release store until step 1 seals it."]
      : [
          "Install access: your session, as an IAM user, permission set or role. Your role may write the release store until step 1 seals it.",
        ];
  }
  return Object.keys(REACH_RULES).flatMap((name) => {
    const rule = rules.get(name);
    return rule === undefined ? [] : [`Install access, ${name}: ${rule}`];
  });
}

function planAlertTargets(plan: WholePlan) {
  const committed = committedOf(plan);
  const first = (keys: readonly string[]) =>
    keys.map((key) => committed.get(key)).find((value) => value !== undefined && value !== "");
  const owner = first(OWNER_KEYS);
  if (owner === undefined) return [];
  const alert = first(ALERT_KEYS);
  const notice = first(NOTICE_KEYS);
  return setupAlertTargets(
    { region: plan.region },
    {
      firstOperatorEmail: owner,
      ...(alert === undefined ? {} : { alertEmail: alert }),
      ...(notice === undefined ? {} : { noticeEmail: notice }),
    },
  ).filter((target) => target.recipients.length > 0);
}

/**
 * The approval screen's form of the same, within its line budget: one line per address, naming each topic (after
 * the wardensec- prefix) and its Region. The full plan and `setup plan` list topic by topic.
 */
export function alertConfirmationApprovalLines(plan: WholePlan): string[] {
  const targets = planAlertTargets(plan);
  if (targets.length === 0) return [];
  // address -> Region -> short topic names, in the targets' order.
  const byAddress = new Map<string, Map<string, string[]>>();
  for (const target of targets)
    for (const address of target.recipients) {
      const regions = byAddress.get(address) ?? new Map<string, string[]>();
      regions.set(target.region, [...(regions.get(target.region) ?? []), target.topic.replace(/^wardensec-/, "")]);
      byAddress.set(address, regions);
    }
  const mails = targets.reduce((sum, target) => sum + target.recipients.length, 0);
  return [
    `Your part: confirm ${mails} AWS ${mails === 1 ? "mail" : "mails"} before Warden starts (it waits up to ${Math.round(ALERT_CHECKPOINT_WAIT.maxMs / 60_000)} min):`,
    ...[...byAddress].map(
      ([address, regions]) =>
        `  ${[...regions].map(([region, topics]) => `${topics.join(", ")} (${region})`).join("; ")}: ${address}`,
    ),
  ];
}

/**
 * The person's part during the run, before approval: each AWS subscription mail the plan's stacks send, by topic,
 * Region and address, and that the run waits for them once, before Warden starts.
 */
export function alertConfirmationPlanLines(plan: WholePlan): string[] {
  const targets = planAlertTargets(plan);
  if (targets.length === 0) return [];
  const lines = alertConfirmationTargetLines(targets);
  const mails = targets.reduce((sum, target) => sum + target.recipients.length, 0);
  const minutes = Math.round(ALERT_CHECKPOINT_WAIT.maxMs / 60_000);
  return [
    `Your part: confirm ${mails} AWS subscription ${mails === 1 ? "mail" : "mails"} before Warden starts:`,
    ...lines,
    `  Choose Confirm subscription in each mail; the run waits up to ${minutes} min.`,
    "  For unsubscribe protection: warden alerts confirm --url-file <file>",
  ];
}

export function committedOf(plan: WholePlan): Map<string, string> {
  return new Map(plan.acts.flatMap((a) => Object.entries(a.committed).map(([k, v]) => [`${a.id} ${k}`, v] as const)));
}

export function plansUnusedAccessAnalyzer(plan: WholePlan): boolean {
  const hub = plan.acts.find((a) => a.id === "A06");
  const selected = hub?.committed.CreateUnusedAccessAnalyzer;
  if (selected !== undefined) return selected === "true";
  return hub?.creation?.some((resource) => resource.logicalId === "UnusedAccessAnalyzer") ?? false;
}

function unusedAccessPrice(plan: WholePlan, counts?: SummaryFacts["analyzerPrincipals"]): string {
  if (!plansUnusedAccessAnalyzer(plan)) return "";
  const rate = regionalRates(plan.region)?.unusedAccessPrincipalMonth;
  if (rate == null) return ` The wardensec-unused-access analyzer rate is unavailable in ${plan.region}.`;
  const basis = ` The wardensec-unused-access analyzer adds ${usd(rate)} per IAM role or user analyzed each month.`;
  return counts === undefined
    ? `${basis} Setup could not count the account's roles and users.`
    : `${basis} Preflight counted ${counts.roles} roles and ${counts.users} users, or ${usd((counts.roles + counts.users) * rate)} a month before new roles are created.`;
}

export function compactAnalyzerPrice(plan: WholePlan, counts?: SummaryFacts["analyzerPrincipals"]): string {
  const rate = regionalRates(plan.region)?.unusedAccessPrincipalMonth;
  if (rate == null) return "Analyzer · regional rate unavailable";
  if (!counts) return `Analyzer · ${usd(rate)}/principal/mo; unread`;
  return `Analyzer · ${counts.roles} roles + ${counts.users} users: ${monthly((counts.roles + counts.users) * rate)} extra`;
}

function skippedTrailAlarms(params: PlanAct["committed"], observed: string | undefined): string | undefined {
  // One place words the way back, so this summary and the approval screen can never disagree about it.
  return trailAlarmPlanLines(params, false, observed)[0];
}

function controllerPermissions(plan: WholePlan): string[] {
  const controller = plan.eks_controller;
  if (!controller) return [];
  const associations = `${controller.cluster_arn.replace(":cluster/", ":podidentityassociation/")}/*`;
  return [
    `To recheck the controller’s identity on resume, the installer can get ServiceAccount ${controller.namespace}/${controller.name}.`,
    `EKS reads for the same check: eks:ListPodIdentityAssociations on ${controller.cluster_arn} and eks:DescribePodIdentityAssociation on ${associations}.`,
    `Outstanding on your side: the role of ${controller.namespace}/${controller.name} needs the Deny statement the console stack outputs (ControllerDenyStatement), so that controller cannot edit Warden's console listener rules. ${R9_WAIVER}`,
  ];
}

// The waiver changes what R9 says, not whether it is open: setup ends on R9 until IAM reads the Deny.
const R9_WAIVER =
  "R9 stays open until IAM reads that Deny. ControllerDenyWaiver records that you accept the risk, but R9 still shows open and setup ends unfinished until IAM reads the Deny.";

/** The end of a setup run that stops on R9, or null when the cluster step is done. */
export function r9OpenLine(walk: Pick<Walk, "lines">, planCommand: string): string | null {
  const cluster = walk.lines.find((line) => line.act.id === ACT.cluster);
  if (cluster === undefined || cluster.state === "done") return null;
  const waived = / is waived, not verified\./.test(cluster.why) ? ` ${R9_WAIVER}` : "";
  return `R9 is open. ${cluster.why}${waived} Run ${planCommand} to read the remaining checks.\n`;
}

function targetGroupSummary(prefix: string | undefined): string[] {
  return prefix
    ? [
        `Console target group ${prefix.split("/").at(-2)} uses ARN prefix ${prefix}. AWS allocates the last segment at creation and Warden records it on Namespace wardensec.`,
      ]
    : [];
}

function hubNetworkLines(plan: WholePlan): string[] {
  const hub = plan.acts.find((a) => a.id === "A06");
  if (hub === undefined) return [];
  const principalPolicy = plan.organization_id
    ? `aws:PrincipalOrgID for ${plan.organization_id}`
    : `aws:PrincipalAccount for ${plan.account} and any configured Watchdog account`;
  const resourcePolicy = plan.organization_id
    ? `aws:ResourceOrgID for ${plan.organization_id}`
    : `aws:ResourceAccount for ${plan.account} and any configured Watchdog account`;
  if (hub.committed.Hosting === "ecs") {
    const rate = regionalRates(plan.region)?.logsPerGb;
    const ingestion = rate == null ? "rate unavailable" : `$${rate} per GB`;
    return [
      `Private DNS for ECR API, ECR Docker, CloudWatch Logs and Secrets Manager applies inside Warden's VPC. Interface endpoint policies use ${principalPolicy}, and S3 and STS web-identity policies use ${resourcePolicy}. Resolver query logs are kept for one day and billed as CloudWatch Logs ingestion (${ingestion} in ${plan.region}).`,
    ];
  }
  if (!hub.committed.ReuseEndpointIds) {
    return [
      `Private DNS for ${[...hubPrivateDnsServices(plan.region)].join(", ")} applies inside the VPC. Interface endpoint policies use ${principalPolicy}, and STS web-identity calls use ${resourcePolicy}.`,
    ];
  }
  return [
    `Shared VPC: reuses existing private DNS for ${[...hubPrivateDnsServices(plan.region)].join(", ")}. Those endpoints keep their full-access policies and the VPC keeps its existing DNS and S3 routes. Warden adds no Resolver query logging here.`,
  ];
}

/** The Regions this plan covers by name, how to leave one out before approving, and that the choice is final. */
function regionalForwardingLines({ regions }: NonNullable<WholePlan["regional_audit"]>): string[] {
  if (regions.length === 0) return ["Regional forwarding: no other Region."];
  const answers = shortCommand("setup", "answers", ["--expert", "--audit-region-opt-out", "<regions>"]);
  return [
    `Regional forwarding: ${regions.map(({ region }) => region).join(", ")}.`,
    `To leave one out, run ${answers}, then ${shortCommand("setup", "go")}.`,
    "Regions are fixed when setup finishes. This release cannot add or remove one later.",
  ];
}

function embeddedNetworkLines(plan: WholePlan): string[] {
  const receipt = plan.embedded_network;
  if (!receipt) return [];
  return [
    ...receipt.rules.map(
      (rule) =>
        `Private EKS API, ${rule.caller}: TCP ${rule.port} ingress from ${rule.source} to ${rule.destination}, rule ${rule.ruleId} in account ${rule.owner}. Administrator verified ${receipt.rules_verified_at}.`,
    ),
    "A security group named as a source or destination stands for every network interface attached to that group.",
    `After approval and on resume, Warden tests each path from its source. Run ${recordedReleaseCommand("setup", "eks-access", [], plan.release)} to verify the exact ingress rules again.`,
  ];
}

function approvedEksUidLines(plan: WholePlan): string[] {
  const saved = plan.acts.find(({ id }) => id === "A02")?.committed["wardensec-gate BootstrapObjectUIDs"];
  if (!saved) return [];
  const objects = JSON.parse(saved) as Readonly<Record<string, string>>;
  return [
    "Approved Kubernetes object UIDs",
    ...Object.entries(objects).map(([identity, uid]) => `  ${identity} = ${uid}`),
  ];
}

// Stack retention and what uninstall leaves behind are different decisions. Keep the
// stack identity until after classification, including for the multi-stack bootstrap.
export function removalRetention(plan: WholePlan, view: "approval" | "crowded" | "full" | "stop"): string[] {
  const resources = new Map<string, string>();
  const roles = new Set<string>();
  for (const act of plan.acts) {
    for (const row of act.creation ?? []) {
      if (row.retains)
        resources.set(`${act.stack?.replace(/^wardensec-/, "") ?? act.id}/${row.logicalId}`, row.logicalId);
      if (row.type === "AWS::ECS::Cluster") roles.add(ECS_SERVICE_LINKED_ROLE);
    }
    for (const id of act.resourceIds ?? []) {
      if (!id.startsWith("wardensec-")) continue;
      const key = id.slice("wardensec-".length);
      if (STACK_RETAINS.has(key) || RETAINED_LEDGER.has(key)) resources.set(key, id);
      if (key === "gate/ImageCacheRule") roles.add(ECR_SERVICE_LINKED_ROLE);
    }
  }
  const kept: string[] = [];
  const removed: string[] = [];
  for (const [key, name] of resources) {
    if (RETAINED_LEDGER.has(key) || KEEPER_DECIDES.has(key) || key === EDGE_LOGS) kept.push(name);
    else removed.push(name);
  }
  kept.push(...roles);
  // A retry screen names the resources without suggesting the removal command.
  const keptLabel = view === "stop" ? "Kept after removal" : "Kept after warden uninstall";
  const cleanup = view === "stop" ? "at uninstall" : "by warden uninstall";
  const details = view === "crowded" ? crowdedRetention(kept) : retentionDetails(plan, kept, view !== "full");
  return [
    ...(kept.length ? [`${keptLabel}: ${kept.join(", ")}.`, ...details] : []),
    ...(removed.length
      ? [
          `Kept by their stacks, then removed ${cleanup} unless still in use: ${view === "full" ? removed.join(", ") : view === "stop" ? `${removed.length} (the full plan lists them)` : removed.length}.`,
        ]
      : []),
  ];
}

function retentionCostLines(plan: WholePlan, names: readonly string[], compact = false): string[] {
  const days = Number(plan.acts.find(({ id }) => id === "A06")?.committed.StateRetentionDays);
  const costs = [
    ...(names.includes("AuthorityBucket") ? [retainedStorageReference("authority", undefined, compact)] : []),
    ...(names.includes("StateBucket")
      ? [retainedStorageReference("findings", Number.isSafeInteger(days) && days > 0 ? days : undefined, compact)]
      : []),
  ];
  return costs.length === 0
    ? []
    : compact
      ? [`US East storage estimate. ${costs.join(" ")} Usage extra.`]
      : [...costs, RETAINED_STORAGE_BASIS];
}

export function sbomStandingPriceLine(plan: WholePlan): string[] {
  const base = plan.acts.find(({ id }) => id === "A02");
  if (
    !base?.resourceIds?.includes("wardensec-base/SbomKey") &&
    !base?.creation?.some(({ logicalId }) => logicalId === "SbomKey")
  )
    return [];
  const monthlyPrice = priceOf("AWS::KMS::Key", {}, plan.region)?.usd_month;
  return [
    monthlyPrice == null
      ? "SBOM export key is billed even when exports are off. Regional rate unavailable."
      : `SBOM export key: ${monthly(monthlyPrice)}, including when exports are off.`,
  ];
}

/** On a crowded approval screen: that what stays costs, and who must be ready. The saved plan has the prices. */
const crowdedRetention = (names: readonly string[]): string[] => [
  names.includes("StateBucket")
    ? "Kept storage stays billed. Before removal, name a findings reader in IAM."
    : "Kept storage stays billed.",
  ...(names.includes("wardensec-applier/ApplierJournalCustody")
    ? ["Keep the deployment custodian available for the kept applier buckets."]
    : []),
];

function retentionDetails(plan: WholePlan, names: readonly string[], compact = false): string[] {
  const keyPrice = priceOf("AWS::KMS::Key", {}, plan.region)?.usd_month;
  return [
    ...(names.includes("AuthorityBucket") && names.includes("wardensec-base/LedgerKey")
      ? [
          `LedgerKey, which encrypts the ledger log group, costs ${keyPrice == null ? "an unread regional rate" : monthly(keyPrice)} while kept.`,
        ]
      : []),
    ...retentionCostLines(plan, names, compact),
    ...(names.includes("StateBucket")
      ? [compact ? "Before removal, designate a reader for findings through account IAM." : FINDINGS_ACCESS_AFTER_HUB]
      : []),
    ...(names.includes("wardensec-applier/ApplierJournalCustody")
      ? [
          compact
            ? "Keep the deployment custodian available to manage the retained applier buckets."
            : APPLIER_CUSTODY_AFTER_REMOVAL,
        ]
      : []),
  ];
}

export function certificateDnsLine(zone: string): string {
  return `ACM writes two validation CNAME records in your existing Route 53 zone for ${consoleHostnameFor(zone)} and ${signingHostnameFor(zone)}.`;
}

export function existingChangeLines(plan: WholePlan, ecs: boolean, label: (act: PlanAct) => string): string[] {
  const bootstrap = plan.acts.find((act) => act.id === "A02");
  const gate = bootstrap?.committed["wardensec-gate ClusterName"];
  const dns = plan.acts.find((act) => act.id === "A08")?.committed;
  return [
    ...(!ecs && gate && bootstrap && bootstrap.committed["wardensec-gate Hosting"] === "eks"
      ? [`${label(bootstrap)}: Warden access entries in ${gate}, with no access policy.`]
      : []),
    ...plan.acts.flatMap((act) => {
      const rows = act.creation ?? [];
      const ownIds = new Set([
        ...rows.map((row) => row.logicalId),
        ...act.derived
          .filter(
            (d) =>
              d.source === "baseOwnVpcId" ||
              (ecs &&
                d.source !== undefined &&
                (Object.hasOwn(ECS_OUTPUTS, d.source) || d.source === "vpcRouteTableIds")),
          )
          .map((d) => d.name),
      ]);
      const targets = [
        ...new Set(
          existingTargets(rows).flatMap((row) =>
            existingTargetEntries(row, ownIds).map(([key, value]) => {
              if (key === "LogGroupName" && row.type === "AWS::Logs::MetricFilter")
                return `log group ${value}, metric filter ${row.targets.FilterName ?? row.logicalId}`;
              if (act.id === "A10" && key === "HostedZoneId" && dns?.ZoneName) {
                const zoneId = act.committed.ZoneId || dns.ExistingZoneId;
                if (dns.WhereDnsLives === "route53-here" && zoneId)
                  return `existing Route 53 zone ${zoneId} (${dns.ZoneName})`;
                if (dns.WhereDnsLives === "elsewhere")
                  return `Route 53 zone for ${dns.ZoneName}, created by the foundation stack`;
              }
              return unresolvedExternalRefs(value, ownIds).length > 0
                ? "resolved when the step runs"
                : value.replace(new RegExp(`^arn:[^:]+:iam::${plan.account}:`), "");
            }),
          ),
        ),
      ];
      return targets.length ? [`${label(act)} ${targets.join(", ")}`] : [];
    }),
    ...hubNetworkLines(plan).filter((line) => line.startsWith("Shared VPC")),
  ];
}

export function setupLicenseLines(plan: WholePlan, width = 80): [string, ...string[]] {
  if (plan.setup_license === undefined)
    return ["License: none (Watch needs none). Add one later in Settings › License."];
  const digest = ` (sha256 ${plan.setup_license.sha256.slice(0, 12)})`;
  if (committedOf(plan).get("A02 wardensec-base DefendProduct") !== "watch") {
    return [`License: sealed for the first signature${digest}. Check its state in Settings › License.`];
  }
  return [
    `License: sealed (Watch)${digest}.`,
    ...commandLines(
      shortCommand("base-update", undefined, ["--to", plan.release, "--license", "warden.license"]),
      width,
      "AWS admin for Defend: ",
    ),
    "Settings › License › Add license. For Defend, approver runs `warden defend on`.",
  ];
}

export function goSummaryLines(plan: WholePlan, facts: SummaryFacts = {}): string[] {
  const committed = committedOf(plan);
  const vals = (keys: readonly string[], extra: readonly string[] = []): string[] => [
    ...new Set([...extra, ...keys.map((k) => committed.get(k) ?? "")].filter((v) => v !== "")),
  ];
  const width = Math.max(40, Math.min(SCREEN, facts.columns ?? SCREEN));
  const para = (text: string): string[] => wrap("", text, "  ", width);
  const confirmKey =
    committed.get("A02 wardensec-base DefendProduct") === "defend"
      ? para("Defend includes a KMS confirmation key used only by the verifier.")
      : [];
  const sbom =
    committed.get("A06 SbomExport") === "yes"
      ? para(sbomExportDisclosure(committed.get("A06 SbomAdminAccount") || plan.account, plan.region, plan.account))
      : [];
  const admin =
    plan.eks_access_sha256 === undefined
      ? []
      : [
          ...EKS_SHARED_ADMISSION,
          ...targetGroupSummary(plan.eks_target_prefix),
          ...controllerPermissions(plan),
          ...embeddedNetworkLines(plan),
          ...approvedEksUidLines(plan),
          `Embedded nodes use ${plan.acts.find((act) => act.id === "A05")?.committed.InstanceTypes ?? node.instanceType} for peak workloads and dedicated console pod interfaces.`,
          ...(facts.accessStop
            ? []
            : [
                "Cluster administrator runs before approval:",
                recordedReleaseCommand("setup", "eks-access", ["--plan-sha", plan.eks_access_sha256], plan.release),
              ]),
        ];
  const hosting = vals(HOSTING_KEYS);
  const embedded =
    hosting.join() !== "ecs" &&
    (plan.eks_access_sha256 !== undefined || hosting.includes("eks") || plan.acts.some((a) => a.id === "A05"));
  const podCapacity = embedded
    ? [width >= EKS_POD_CAPACITY.length ? EKS_POD_CAPACITY : "Up to 8 pods, 12 on drain or rollout."]
    : [];
  const clusters = vals(CLUSTER_KEYS).join(", ");
  const runs =
    hosting.join() === "ecs"
      ? clusters === ECS_CLUSTER_NAME
        ? "Runs on ECS Fargate."
        : `Runs on ECS Fargate (ECS cluster ${clusters}).`
      : hosting.join() === "eks"
        ? `Runs in EKS cluster ${clusters}.`
        : `Hosting: ${hosting.join(", ")}. Clusters: ${clusters}.`;
  const org = vals(ORG_KEYS, plan.organization_id === "" ? [] : [plan.organization_id]);
  const zone = vals(ZONE_KEYS).join(", ");
  const consoleHost = vals(CONSOLE_KEYS).join(", ");
  const dns = vals(DNS_KEYS);
  const admission = approvalAdmissionWords(plan).flatMap(para);
  const ttl = committed.get("A09 nsTtlSeconds") ?? DELEGATION_TTL_SECONDS;
  const dnsLine =
    dns.join() === "route53-here"
      ? certificateDnsLine(zone)
      : dns.join() === "elsewhere"
        ? `Console DNS: setup assigns four NS records for ${zone} (TTL ${ttl}s); add once at your external DNS.`
        : `Console DNS: ${dns.join(", ")} for ${zone}.`;
  const owner = vals(OWNER_KEYS);
  const alerts = vals(ALERT_KEYS);
  const notices = vals(NOTICE_KEYS);
  const people =
    owner.join() === alerts.join()
      ? `First approver and alerts: ${owner.join(", ")}.`
      : `First approver: ${owner.join(", ")}. Alerts: ${alerts.join(", ") || "none"}.`;
  const roles = committed.get(ROLE_KEYS[0] as string);
  const sets = vals(ROLE_SET_KEYS).join(", ");
  const subjects = vals(ROLE_CHECK_KEYS).join(", ");
  const trail = vals(TRAIL_KEYS).join(", ");
  const retention = vals(RETENTION_KEYS).join(", ");
  const noTrailNote = skippedTrailAlarms(plan.acts.find((a) => a.id === "A06")?.committed ?? {}, facts.trailNote);
  const unlisted = facts.accessStop
    ? []
    : [...committed].filter(
        ([k]) => facts.typed?.has(k) === true || (!SUMMARY_SHOWN.has(k) && !Object.hasOwn(SUMMARY_FILE_ONLY, k)),
      );
  const undone = [...new Set(undoneRows(plan, facts).map((u) => u.text))];
  const fileOnly = [...committed.keys()].filter(
    (k) => !facts.typed?.has(k) && Object.hasOwn(SUMMARY_FILE_ONLY, k),
  ).length;
  // A plan generated from the templates leads with what it creates, what existing things it changes, what it costs
  // and what stays after removal; the step list is the resource count per step.
  const generated = plan.acts.some((act) => act.creation !== undefined);
  const foundationDigests = foundationDigestLines(committed, width);
  const windowLines = plan.acts.some((a) => a.deploy_window)
    ? para(
        "Approved steps share six Deploy policies for up to 60 min from first attachment. Setup detaches them during release copy and DNS polling. A running operation may overrun and closes before another dispatch. Setup closes for 1 min at the end or before an external DNS delegation or pause.",
      )
    : [];
  const compactWindow = width <= 48 && windowLines.length > 0;
  const timing = ` · ${durationEstimateLine(estimateRunDuration(plan, hosting.includes("ecs") ? "ecs" : "eks", plan.watch_scope, facts.typicalMs))}${mfaWindow(facts)}`;
  const signedIn = facts.sessionWork ? ` · ${setupSessionWorkLine(facts.sessionWork, true)}` : "";
  const mfa =
    !facts.sessionWork && facts.approvalMfa ? " · an MFA code after approval and again each time the session ends" : "";
  const approvalTiming = para(`${plan.acts.length} steps · one approval${timing}${signedIn}${mfa}`);
  const lead: string[] = [];
  if (generated) {
    const created = plan.acts.filter((act) => act.creation?.length || act.chart?.length || act.resourceIds?.length);
    const retained = removalRetention(plan, "approval");
    const clip = (line: string) => (line.length <= width ? line : `${line.slice(0, width - 1)}…`);
    const changes = existingChangeLines(plan, hosting.join() === "ecs", (act) => goStepLabel(plan, act)).flatMap(
      (line) => wrapLine(`  ${line}`, width, "    "),
    );
    lead.push(
      "Creates",
      ...created.map((act) =>
        clip(
          `  ${goStepLabel(plan, act)} · ${act.creation?.length ?? act.chart?.length ?? act.resourceIds?.length}${act.chart ? `, ${act.chart.filter((o) => o.namespace === null).length} cluster-wide (each in --full)` : ""}`,
        ),
      ),
      ...(plan.regional_audit?.regions.length
        ? [clip(`  Forwarding stacks · ${plan.regional_audit.regions.length} Regions`)]
        : []),
      "Changes to existing resources",
      ...(changes.length === 0 ? ["  none"] : changes),
      ...para(`Cost · ${monthlyWithUsage(plan.usd_per_month, plan.cost_incomplete)}`),
      ...para(`List prices · ${plan.region} · ${REGIONAL_RATE_DATE}`),
      ...(retained.length ? retained : ["Retention after removal: see the full plan."]).flatMap(para),
      ...(plan.regional_audit ? [] : [""]),
    );
    return [
      ...lead,
      ...setupLicenseLines(plan, width).flatMap(para),
      ...windowLines,
      ...foundationDigests,
      ...confirmKey,
      ...para(SBOM_KEY_DISCLOSURE),
      ...sbom,
      clip(
        compactWindow
          ? `AWS account ${plan.account} · ${plan.region} · ${plan.release}`
          : `AWS account ${plan.account} · ${plan.region} · ${plan.release} · ${compactLaneCapacityLine(plannedFootprintSize(plan))}`,
      ),
      ...para(runs),
      ...(hosting.join() === "ecs" ? [`ECS capacity: ${plannedFootprintSize(plan)}`] : []),
      ...(facts.laneWriteRatePerSec === undefined
        ? []
        : (() => {
            const w = formatLaneCapacityWarning(plannedFootprintSize(plan), facts.laneWriteRatePerSec);
            return w === null ? [] : para(w);
          })()),
      ...(hosting.join() === "ecs" ? para("Watch reads AWS-side EKS settings only.") : []),
      ...(plansUnusedAccessAnalyzer(plan) ? para(compactAnalyzerPrice(plan, facts.analyzerPrincipals)) : []),
      ...podCapacity,
      ...admin,
      ...para(
        `Watch scope: ${WATCH_SCOPE_CHOICES[plan.watch_scope]}${org.length === 0 ? "" : ` (${org.join(", ")})`}.`,
      ),
      ...para(`Console: https://${consoleHost}`),
      ...para(dnsLine),
      ...admission,
      ...boundNetworkLines(committed).flatMap(para),
      ...reachLines(plan).flatMap(para),
      ...para(`${people}${notices.length === 0 ? "" : ` Notices: ${notices.join(", ")}.`}`),
      ...(retention === ""
        ? []
        : para(
            compactWindow
              ? `Findings locked ${retention} days, unshortenable.`
              : `Findings kept ${retention} days, locked: nobody can shorten that.`,
          )),
      ...UNPLANNED_KEYS.flatMap((k) => {
        const why = committed.get(k);
        return why === undefined ? [] : para(`${k.split(" ")[0]} cannot be planned yet.`);
      }),
      ...(unlisted.length === 0
        ? []
        : para(`Also set: ${unlisted.map(([k, v]) => `${k} = ${v === "" ? "(empty)" : v}`).join("; ")}`)),
      ...approvalTiming,
      ...(undone.length === 0 ? [] : ["What cannot be undone", ...undone.flatMap(para)]),
      ...para(
        `${fileOnly} file-only ${fileOnly === 1 ? "value" : "values"}: --full. Remove Warden later: \`warden uninstall\``,
      ),
    ];
  }

  return [
    ...windowLines,
    `AWS account ${plan.account} · ${plan.region} · ${plan.release}`,
    ...foundationDigests,
    ...confirmKey,
    ...para(SBOM_KEY_DISCLOSURE),
    ...sbom,
    runs,
    ...laneCapacitySummaryLines(
      plannedFootprintSize(plan),
      facts.laneWriteRatePerSec,
      hosting.join() === "ecs" ? "ecs" : "eks",
    ).flatMap(para),
    ...(hosting.join() === "ecs" ? para(ECS_KUBERNETES_LINE) : []),
    ...setupLicenseLines(plan, width).flatMap(para),
    `Watch scope: ${WATCH_SCOPE_CHOICES[plan.watch_scope]}${org.length === 0 ? "" : ` (${org.join(", ")})`}.`,
    ...(plan.regional_audit === undefined ? [] : regionalForwardingLines(plan.regional_audit).flatMap(para)),
    ...para(`Console: https://${consoleHost} · signing at https://${vals(SIGNING_KEYS).join(", ")}`),
    ...para(dnsLine),
    ...admission,
    ...boundNetworkLines(committed).flatMap(para),
    ...para(`${people}${notices.length === 0 ? "" : ` Notices: ${notices.join(", ")}.`}`),
    ...reachLines(plan).flatMap(para),
    ...(plan.acts.some((a) => a.id === "A05") ? para(EKS_BOOTSTRAP_ACCESS) : []),
    ...podCapacity,
    ...admin,
    ...hubNetworkLines(plan).flatMap(para),
    ...(roles === undefined || roles === "existing"
      ? []
      : para(
          roles === "create"
            ? `Creates deploy, analyst and operator roles for ${sets === "" ? "any permission set" : `the permission sets ${sets}`} of this account's Identity Center${subjects === "" ? "" : `, and a policy-check role for ${subjects}`}.`
            : `Operator roles: ${roles}.`,
        )),
    ...(trail === "" ? [] : noTrailNote === undefined ? [`Trail alarms read ${trail}.`] : para(noTrailNote)),
    ...(facts.concurrencyNote === undefined ? [] : para(facts.concurrencyNote)),
    ...UNPLANNED_KEYS.flatMap((k) => {
      const why = committed.get(k);
      return why === undefined ? [] : para(`${k.split(" ")[0]} cannot be planned yet: ${why}`);
    }),
    ...(unlisted.length === 0
      ? []
      : para(`Also set: ${unlisted.map(([k, v]) => `${k} = ${v === "" ? "(empty)" : v}`).join("; ")}`)),
    ...approvalTiming,
    ...plan.acts.map((act, i) => {
      const where = act.region !== undefined && act.region !== plan.region ? ` · in ${act.region}` : "";
      return `  ${i + 1}. ${goStepLabel(plan, act)}${where}${act.audit_forwarder === undefined ? "" : " · forward IAM writes and sign-ins"}${act.cost_incomplete ? " · estimate incomplete" : act.usd_per_month === 0 ? "" : ` · ${monthly(act.usd_per_month)}`}`;
    }),
    ...wrap(
      "  ",
      `${plan.cost_incomplete ? "Incomplete Watch subtotal" : "Watch costs about"} ${monthly(plan.usd_per_month)} plus usage. ${regionalPriceSource(plan.region)}.${unusedAccessPrice(plan, facts.analyzerPrincipals)}`,
      "  ",
      width,
    ),
    "",
    "Cannot be undone",
    ...undone.flatMap((sentence) => wrap("  •", sentence, "    ", width)),
    "",
    "To remove Warden later: `warden uninstall`.",
  ];
}

/** The one label a step has on the summary and in the run. */
export function goStepLabel(plan: WholePlan, act: Pick<PlanAct, "id" | "title">): string {
  return act.id === "A08" && dnsIsHere(plan) ? "Use existing console DNS" : shortStep(act as PlanAct);
}

/** True when Route 53 in this account already serves the name: A08 uses that zone and A09 has nothing to publish. */
function dnsIsHere(plan: WholePlan): boolean {
  return plan.acts.find((a) => a.id === "A09")?.committed.whereDnsLives === "route53-here";
}

/** The step's plain words for THIS plan: A08 and A09 read differently when the name is already served here. */
export function goStepWords(plan: WholePlan, id: string, title: string): string {
  if (dnsIsHere(plan)) {
    if (id === "A08") return "Use the DNS zone in this account that already serves your name";
    if (id === "A09") return "Nothing to publish: Route 53 in this account already serves your name";
  }
  return GO_STEP_WORDS[id] ?? title;
}

/** What the printed plan can say beyond the plan itself, none of which is hashed. */
export interface PlanView {
  readonly trailNote?: string | undefined;
  readonly ecsSteps?: ReadonlyMap<string, Act>;
  readonly typicalMs?: ReadonlyMap<string, number>;
  readonly approve?: string;
  readonly file?: boolean;
  readonly facts?: SummaryFacts;
}

/** A02 has multiple independently resumable stack operations. Each estimate includes the close bracket where the checkpoint opens a window. */
export function setupCheckpointTimes(plan: WholePlan, typical: ReadonlyMap<string, number>): readonly number[] {
  if (plan.acts.some((act) => act.deploy_window === HELD_PLAN)) {
    const hosting = plan.acts.some(({ id }) => id === "A05e" || id === "A11e") ? "ecs" : "eks";
    const estimate = estimateRunDuration(plan, hosting, plan.watch_scope, typical);
    return estimate.steps.map(({ workMs, settles, regionalMs }) => workMs + regionalMs + settles * closeBudgetMs());
  }
  return plan.acts.flatMap((act) => {
    if (act.does === "delegation") return [];
    const duration = typical.get(act.id) ?? bootstrapCloseBudget(act);
    const stackOperations = (window: boolean, execute = duration) => {
      const close = window ? closeBudgetMs() : 0;
      return [proposalBudgetMs() + close, execute + close];
    };
    // Every other step is one atomic budget, checked whole before it starts: the run's own check (runGo).
    if (act.id !== ACT.bootstrap) {
      const step = actStepBudget(act, duration);
      return [step.workMs + step.closeMs];
    }
    // The seal is a separate update after the gate is created.
    return [
      ...BOOTSTRAP_STACKS.flatMap((stack) => [
        ...(stack === STACK_NAMES.gate && Object.hasOwn(act.committed, "wardensec-applier ApplierReserveConcurrency")
          ? [
              ...stackOperations(false, a02ExecutionMs(APPLIER_STACK)),
              ...stackOperations(false, a02ExecutionMs(APPLIER_STACK)),
            ]
          : []),
        ...stackOperations(stack === RELEASE_STACK || stack === STACK_NAMES.gate, a02ExecutionMs(stack)),
      ]),
      ...stackOperations(true, A02_STORE_UPDATE_ESTIMATE_MS),
    ];
  });
}

export function setupSessionWorkLine(
  work: NonNullable<SummaryFacts["sessionWork"]>,
  compact = false,
  crowded = false,
): string {
  const total = work.checkpoints.reduce((sum, duration) => sum + duration, 0);
  const minutes = Math.ceil(total / 60_000);
  const workLine = compact
    ? `Of that, about ${minutes} min needs a live AWS sign-in`
    : `About ${minutes} minutes of signed-in work`;
  if (work.mode === "iam_user_mfa" && work.renewalMs !== undefined) {
    // The count the run asks for: renewals at the same checkpoints the run checks, from the same session.
    const { codes } = promptBudget({
      mode: work.mode,
      checkpoints: work.checkpoints,
      leftMs: work.expiry === null ? null : work.expiry - work.now,
      issuanceMs: work.renewalMs,
      freshAtStart: work.freshAtStart === true,
    });
    const window = `${Math.round(work.renewalMs / 60_000)} min`;
    if (compact) return `${workLine}, ${codes} MFA ${codes === 1 ? "code" : "codes"} of ${window} each`;
    return `${workLine}. Each MFA code covers ${window}. ${mfaCodesLine(codes, work.freshAtStart === true)}`;
  }
  if (work.expiry === null) return `${workLine}.`;
  let left = Math.max(0, work.expiry - work.now);
  const renewal = work.renewalMs ?? left;
  const when = new Date(work.expiry).toISOString().slice(11, 16);
  let pauses = 0;
  for (const checkpoint of work.checkpoints) {
    if (left <= checkpoint) {
      if (renewal <= checkpoint)
        return `${workLine}. Your sign-in lasts until ${when} UTC. A fresh sign-in must cover the next checkpoint before setup can continue.`;
      pauses++;
      left = renewal;
    }
    left -= checkpoint;
  }
  const count = pauses === 1 ? "once" : `${pauses} times`;
  if (crowded && pauses > 0) return `${workLine}: yours ends ${when} UTC, then setup pauses ${count}.`;
  if (compact && pauses === 0) return `${workLine}, sign-in ends ${when} UTC`;
  return `${workLine}. Your sign-in lasts until ${when} UTC${pauses === 0 ? "." : `, so expect setup to pause ${count} at a safe checkpoint. It requests a new session from your profile or stops and prints the command to continue. A sign-in lasting at least ${Math.ceil(minutes / 60) + 1} hours can avoid these pauses.`}`;
}

/** What setup read about where it runs that the plan does not hold; it only chooses which true sentence prints. */
export interface SummaryFacts {
  readonly accessStop?: boolean;
  readonly sessionWork?: {
    readonly checkpoints: readonly number[];
    readonly now: number;
    readonly expiry: number | null;
    readonly renewalMs?: number;
    readonly mode?: SourceMode;
    readonly freshAtStart?: boolean;
  };
  readonly earlierRetained?: EarlierRetainedRead | undefined;
  readonly analyzerPrincipals?: { roles: number; users: number } | undefined;
  readonly logPoliciesAfterInstall?: number | undefined;
  readonly approvalMfa?: boolean;
  readonly estimateMinutes?: number;
  readonly mfaWindowMinutes?: number;
  readonly trailNote?: string | undefined;
  readonly concurrencyNote?: string | undefined;
  /** True when this account is the organization's management account; undefined when it could not be read. */
  readonly management?: boolean | undefined;
  /** "<step> <name>" of every value the command's --parameter set: shown as set, whichever list it is on. */
  readonly typed?: ReadonlySet<string> | undefined;
  /** The terminal's width; the summary wraps to it (SCREEN when unknown). */
  readonly columns?: number | undefined;
  /** Observed sustained CloudTrail write rate (events/s), when measured before approval. */
  readonly laneWriteRatePerSec?: number | undefined;
  readonly typicalMs?: ReadonlyMap<string, number>;
}

const MANAGEMENT_IF =
  "If this account is your organization's management account, that cannot be undone either. This account manages your organization, and no service control policy can ever bind it, so the organization's guard is absent here, as it is in a single account with no organization. Warden reports a scanner role in the management account as a finding for as long as it runs.";

const AUTHORITY_RETENTION =
  "The authority bucket keeps every authority record for ten years in COMPLIANCE mode, and nothing can shorten that. Records are small and each one costs a keeper's touch, so the bill is small, but the bucket itself cannot be deleted while it holds a record, and its name, with this generation in it, stays taken.";
const AUTHORITY_DISCLOSURE =
  "The authority bucket locks each signed record for ten years in COMPLIANCE mode. Nobody can shorten that period. Storage charges depend on the bytes stored and how long they are kept. The bucket cannot be deleted or its name reused while it holds any record.";

/**
 * Short true words for each sentence a template lists as irreversible, keyed by the template's exact sentence, so a
 * changed sentence prints as the template wrote it until it is given new short words here. null drops a sentence that
 * is not true for this install; the plan file retains the complete disclosure.
 */
export const GO_UNDONE_WORDS: Readonly<Record<string, (plan: WholePlan, facts: SummaryFacts) => string | null>> =
  Object.freeze({
    "wardensec-release and wardensec-gate take Wardensec-Deploy as their CloudFormation service role, which CloudFormation never takes off a stack: every later change to them, their delete included, runs as that role, which holds no grant outside a deploy window. wardensec-base and wardensec-base-deploy never take it.":
      () => "The release and installer stacks can only ever be updated or deleted through Warden's deploy role.",
    "The retention you choose for the findings bucket is Object Lock in COMPLIANCE mode. Nobody can shorten a retain-until date afterwards: not this stack's deploy role, not this account's root user, not AWS Support. You pay to store every byte for the whole window. Choosing 400 days is choosing to store 400 days.":
      (plan) => {
        const days = plan.acts.find((a) => a.committed.StateRetentionDays !== undefined)?.committed.StateRetentionDays;
        return `Findings stay locked for ${days ? `${days} days` : "the retention period"}. You pay. No one can shorten the lock.`;
      },
    [AUTHORITY_RETENTION]: () =>
      "AuthorityBucket keeps signed records under Object Lock for ten years and cannot be deleted until then.",
    [MANAGEMENT_IF]: (_plan, facts) =>
      facts.management === true
        ? "This is your organization's management account. No organization policy can guard Warden here."
        : facts.management === false
          ? null
          : "If this is your organization's management account, no organization policy can guard Warden here.",
    "Publishing this zone's four name servers at your registrar is the point of no return, not this launch. A delegation that points at a zone you later delete is an invitation to take the name over, which is why the zone is kept when this stack is deleted rather than removed with it.":
      (plan) =>
        dnsIsHere(plan)
          ? null
          : "Once you publish the four name servers, keep the zone. Deleting it lets someone take the name.",
    "The signing page's address becomes permanent at the first decision anybody signs. Changing it afterwards stops every decision already recorded from applying, for good, which is why the parameter that changes it is spelled out rather than merely typed.":
      () => "After first signature, changing the signing address voids all decisions.",
  });

export function undoneRows(plan: WholePlan, facts: SummaryFacts = {}): { id: string; text: string }[] {
  return plan.acts.flatMap((a) =>
    a.irreversible.flatMap((sentence) => {
      const short = GO_UNDONE_WORDS[sentence];
      const text = short === undefined ? sentence : short(plan, facts);
      return text === null ? [] : [{ id: a.id, text }];
    }),
  );
}

const SCREEN = 112;

function wrap(first: string, text: string, indent: string, width = SCREEN): string[] {
  const space = first === "" || first.endsWith(" ") ? "" : " ";
  return wrapLine(first + space + text.trim().replace(/\s+/g, " "), width, indent);
}

const monthly = (n: number): string => (n === 0 ? "no fixed charge" : `${usd(n)} a month`);

export function monthlyWithUsage(n: number, incomplete?: boolean, basis = ""): string {
  const qualifier = incomplete ? "incomplete subtotal " : n === 0 ? "" : "about ";
  return `${qualifier}${monthly(n)}${basis} plus usage`;
}

function summaryLines(plan: WholePlan, view: PlanView): string[] {
  const hosting = plan.acts.some(({ id }) => id === "A05e" || id === "A11e") ? "ecs" : "eks";
  const estimate = estimateRunDuration(plan, hosting, plan.watch_scope, view.typicalMs);
  const work = new Map(estimate.steps.map((step) => [step.id, step.workMs]));
  const rows = plan.acts.map((a) => {
    const ms = work.get(a.id) ?? 0;
    const when = ms === 0 ? "Unmeasured" : `${ms / 60_000} min`;
    const words = goStepWords(plan, a.id, a.title);
    return {
      id: a.id,
      words,
      when,
      cost: a.cost_incomplete ? `Incomplete · ${monthly(a.usd_per_month)}` : monthly(a.usd_per_month),
    };
  });
  const idWidth = Math.max(11, ...rows.map((r) => r.id.length + 2));
  const wide = Math.max(...rows.map((r) => r.words.length)) + 2;
  const undone = undoneRows(plan, view.facts);
  return [
    "WHAT THIS DOES",
    ...(plan.acts.some((a) => a.deploy_window)
      ? wrap(
          "  ",
          plan.acts
            .filter((a) => a.deploy_window)
            .map((a) => a.id)
            .join(", ") +
            ": " +
            HELD_PLAN,
          "  ",
        )
      : []),
    ...hubNetworkLines(plan).flatMap((line) => wrap("  ", line, "  ")),
    ...foundationDigestLines(committedOf(plan)).map((line) => `  ${line}`),
    ...boundNetworkLines(committedOf(plan)).map((line) => `  ${line}`),
    `  Watch scope: ${WATCH_SCOPE_CHOICES[plan.watch_scope]}.`,
    ...wrap(
      "  ",
      `Installs Warden in AWS account ${plan.account}, Region ${plan.region}, release ${plan.release}, in ${plan.acts.length} steps, in this order:`,
      "  ",
    ),
    ...rows.map((r) => `  ${r.id.padEnd(idWidth)}${r.words.padEnd(wide)}${r.when.padEnd(18)}${r.cost}`.trimEnd()),
    ...(plan.acts.some((a) => a.id === "A05") ? wrap("  ", EKS_BOOTSTRAP_ACCESS, "  ") : []),
    "",
    "HOW LONG",
    `  ${durationEstimateLine(estimate)}`,
    `  ${estimate.settleCount} deploy-window settles and closure overhead: ${Math.ceil(estimate.settleMs / 60_000)} min.`,
    `  AWS session renewal reserve: ${Math.ceil(estimate.renewalMs / 60_000)} min.`,
    ...(view.facts?.sessionWork
      ? wrap("  ", setupSessionWorkLine(view.facts.sessionWork), "  ")
      : view.facts?.approvalMfa
        ? wrap("  ", "Enter an MFA code after approval and each time the AWS session ends.", "  ")
        : []),
    ...(estimate.human.dns
      ? wrap(
          "  ",
          `One DNS hand-off: A02 assigns four name server records with TTL ${DELEGATION_TTL_SECONDS} seconds for your external DNS provider once, and A09 verifies public DNS delegation before A10.`,
          "  ",
        )
      : []),
    ...(estimate.human.alerts ? ["  Alert delivery waits for a person to confirm the subscription."] : []),
    "WHAT IT COSTS",
    ...wrap(
      "  ",
      `${plan.cost_incomplete ? "Incomplete Watch subtotal" : "Watch costs about"} ${usd(plan.usd_per_month)} a month plus usage. ${regionalPriceSource(plan.region)}.${unusedAccessPrice(plan, view.facts?.analyzerPrincipals)}`,
      "  ",
    ),
    "",
    "CANNOT BE UNDONE",
    ...(undone.length === 0 ? ["  nothing"] : undone.flatMap((row) => wrap(`  ${row.id}:`, row.text, "       "))),
    "",
    "ONE APPROVAL",
    ...wrap("  ", "One code approves the whole plan. If it changes, read the new plan before approving again.", "  "),
    ...(view.approve === undefined || plan.acts.some((a) => a.committed.TrailLogGroupName === NO_TRAIL_GROUP)
      ? []
      : ["", `  approve it:  ${view.approve}`]),
    "  Nothing has been created by reading this.",
    "",
    "TO REMOVE IT LATER",
    ...wrap(
      "  ",
      "Run `warden uninstall` for what removal keeps and costs, including locked buckets, keys and any DNS zone Warden made. Before the first signature you only type the install id; after it, an approver signs the removal in the console first.",
      "  ",
    ),
    "",
  ];
}

export function wholePlanLines(plan: WholePlan, view: PlanView = {}): string[] {
  const out: string[] = [
    ...(view.file ? [] : summaryLines(plan, view)),
    `THE WHOLE PLAN for ${plan.account} in ${plan.region}, release ${plan.release}, step by step`,
    ...laneCapacitySummaryLines(plannedFootprintSize(plan), view.facts?.laneWriteRatePerSec).map((l) => `  ${l}`),
    `  release sha256 ${plan.release_sha256}`,
    ...(plan.baselineSha256 ? [`  Shared settings baseline SHA-256 ${plan.baselineSha256}`] : []),
    ...(view.file
      ? [
          ...alertConfirmationPlanLines(plan),
          ...approvalAdmissionWords(plan).map((line) => `  ${line}`),
          `  plan sha256 ${wholePlanSha256(plan)}`,
          `  catalogue sha256 ${plan.acts_sha256}`,
          ...(plan.setup_license === undefined
            ? []
            : [`  sealed setup licence ${plan.setup_license.key} sha256 ${plan.setup_license.sha256}`]),
          `  AWS organization: ${plan.organization_identity_id || plan.organization_id || "(none)"}`,
          `  Watch scope: ${WATCH_SCOPE_CHOICES[plan.watch_scope]}.`,
          `  ${plan.cost_incomplete ? "Incomplete monthly subtotal" : "Estimated monthly cost"}: ${usd(plan.usd_per_month)}. ${installQuoteBasis(plan.acts.some((a) => a.id === "A05e") ? "ecs" : "eks", plan.region, plannedFootprintSize(plan))}${unusedAccessPrice(plan, view.facts?.analyzerPrincipals)}`,
        ]
      : []),
    "",
    ...(view.file
      ? [
          "One code approves the whole plan. The hash covers the recorded steps, actions, values, cost estimates and digests.",
          "",
          "The duration below and earlier resource prices are outside the plan hash.",
          `  ${durationEstimateLine(estimateRunDuration(plan, plan.acts.some((a) => a.id === "A05e") ? "ecs" : "eks", plan.watch_scope, view.facts?.typicalMs ?? view.typicalMs))}`,
        ]
      : ["The values marked <- follow the rule shown when the step runs."]),
    "",
    ...earlierRetainedLines(view.facts?.earlierRetained, view.file ? undefined : view.facts?.columns),
  ];
  out.push(
    ...eksReaderPlanLines(
      plan.eksReaders ?? [],
      plan.eksReaderInstallId !== undefined || plan.eksReaderReceiptPending === true,
    ),
  );
  const dns = plan.acts.find((a) => a.id === "A09")?.committed;
  if (dns?.whereDnsLives === "route53-here") out.push(certificateDnsLine(dns.zone ?? "<zone>"));
  if (plan.regional_audit !== undefined) {
    out.push(
      plan.regional_audit.deployment === "planned" ? "REGIONAL FORWARDING" : "REGIONAL FORWARDING · TEMPLATE UNREAD",
    );
    for (const row of plan.regional_audit.regions) {
      out.push(`  ${row.region} · ${row.stack} · ${row.template} · ${row.cost_basis}`);
      for (const rule of row.rules)
        out.push(`    ${rule.logical_id} (${rule.name}) → ${rule.target.arn} using ${rule.target.role_arn}`);
    }
    for (const region of plan.regional_audit.opted_out) out.push(`  ${region} · opted out of forwarding`);
    out.push("");
  }
  for (const a of plan.acts) {
    const pad = view.file ? `  ${a.id}  ` : "       ";
    out.push(
      `  ${a.id}  ${a.title}${a.stack === undefined ? "" : `  (stack ${a.stack} in ${a.region ?? plan.region})`}`,
    );
    if (a.id === "A02") {
      const hosting = plan.acts.some((step) => step.id === "A05e") ? "ecs" : "eks";
      out.push(...deployTaggingReach(hosting).map((line) => `${pad}${line}`));
    }
    if (a.id === "A06" && a.committed.SbomExport === "yes") {
      out.push(pad + sbomExportDisclosure(a.committed.SbomAdminAccount || plan.account, plan.region, plan.account));
    }
    if (view.file && a.id === "A02" && plan.acts.some((step) => step.id === "A05")) {
      out.push(...wrap(pad, EKS_BOOTSTRAP_ACCESS, " ".repeat(pad.length)), EKS_POD_CAPACITY);
      if (plan.eks_access_sha256 !== undefined)
        out.push(
          ...EKS_SHARED_ADMISSION,
          ...targetGroupSummary(plan.eks_target_prefix),
          ...controllerPermissions(plan).map((line) => `${pad}${line}`),
          ...embeddedNetworkLines(plan).map((line) => `${pad}${line}`),
          ...approvedEksUidLines(plan),
          `${pad}Cluster administrator before approval: ${recordedReleaseCommand("setup", "eks-access", ["--plan-sha", plan.eks_access_sha256], plan.release)}`,
        );
    }
    if (view.file && a.actions?.length) out.push(...wrap(pad, `May use: ${a.actions.join(", ")}`, pad));
    if (a.template_sha256 !== undefined) out.push(`${pad}template sha256 ${a.template_sha256}`);
    for (const [name, value] of Object.entries(a.committed).sort(([x], [y]) => x.localeCompare(y))) {
      const dormant = name === "FlowLogsSensor" && value === "on" && a.committed.FlowLogBucket === "";
      const setting = dormant ? "(inactive) on" : value === "" ? "(empty)" : value;
      const why = dormant
        ? "No flow log bucket was supplied."
        : name === "TrailLogGroupName"
          ? (skippedTrailAlarms(a.committed, view.trailNote) ?? view.trailNote)
          : undefined;
      out.push(`${pad}${name.padEnd(30)} = ${setting}${why === undefined ? "" : ` — ${why}`}`);
    }
    for (const d of a.derived) out.push(`${pad}${d.name.padEnd(30)} <- ${d.rule}`);
    const forwarder = a.audit_forwarder;
    if (forwarder !== undefined) {
      out.push(
        `${pad}Create ${forwarder.resource_type} ${forwarder.logical_id} (${forwarder.rule_name}) in ${forwarder.region}`,
        `${pad}  Target ${forwarder.target.id} ${forwarder.target.arn}`,
        `${pad}  Uses ${forwarder.target.role_arn}`,
        `${pad}  Event delivery, queue and retention costs depend on usage.`,
      );
    }
    if (a.creation !== undefined) {
      const operation = a.addsToExistingStack ? "Adds to existing stack" : "Creates";
      out.push(`${pad}${operation}${view.file ? " · resource descriptions" : ""}`, ...resourceLines(a.creation));
    }
    if (a.inventory !== undefined) out.push(...a.inventory);
    if (a.chart !== undefined) out.push(`${pad}Kubernetes objects`, ...setupChartLines(a.chart));
    const disclosed = view.ecsSteps?.get(a.id)?.disclosure;
    if (disclosed !== undefined) {
      for (const cost of disclosed.cost) {
        out.push(...wrap(pad, `${cost.what}: ${monthly(cost.usdPerMonth)}`, pad));
      }
    }
    out.push("");
  }
  if (view.file && plan.first_signature_actions !== undefined) {
    out.push(
      "First signature after the install window closes",
      ...wrap("  ", `May use: ${plan.first_signature_actions.join(", ")}`, "  "),
      "",
    );
  }
  const retained = removalRetention(plan, "full");
  if (retained.length > 0) out.push("RETENTION AND REMOVAL", ...retained.map((line) => `  ${line}`), "");
  const full = plan.acts.flatMap((act) =>
    act.irreversible.flatMap((sentence) => {
      const text = sentence === AUTHORITY_RETENTION ? AUTHORITY_DISCLOSURE : sentence;
      return view.file ? [`  ${act.id}: ${text}`] : wrap(`  ${act.id}:`, text, "       ");
    }),
  );
  if (full.length > 0)
    out.push(view.file ? "CANNOT BE UNDONE" : "Stack retention and irreversible effects", ...full, "");
  if (
    !view.file &&
    view.approve !== undefined &&
    plan.acts.some((act) => act.committed.TrailLogGroupName === NO_TRAIL_GROUP)
  ) {
    out.push(`approve it:  ${view.approve}`, "");
  }
  return out;
}
