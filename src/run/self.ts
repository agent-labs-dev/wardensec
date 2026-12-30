import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { userAgentPrefixMiddleware } from "../aws/clients.js";
import type { Clock } from "../aws/ratelimit.js";
import { awsTimeClock, watchAwsTime } from "../collectors/aws/clock.js";
import { DEPLOY_ROLE_NAME, SERIAL_DEPLOY_ROLE_NAME, windowDeployRoleName } from "../install/deploy-window-fuse.js";
import type { LoadedConfig } from "../model/config.js";
import { type AccountId, STATE_BUCKET_PATTERN } from "../model/index.js";
import type { KeyedHash, Region } from "../model/primitives.js";
import { MODEL_LANE_BOUNDARY, type SignedModelRoute } from "../model/scanner-route.js";
import type { RoutingHttpHandler } from "../net/http.js";
import type { DeployRoleGeneration } from "../normalise/events.js";
import { roleKey } from "../normalise/lineage.js";
import type { SelfAlarmPathKeyed, SelfSignal } from "../rules/types.js";
import { type AwsTimeSink, type LocalClocks, systemClocks, TrustedClock } from "../time/trusted.js";
import { VERSION } from "../version.js";
import { scanRead } from "./scan-read.js";

// The IAM principals the install itself produces, by the names its own templates give them (infra/cloudformation): what
// the rules hold a created role, a Pod Identity binding or a caller's session issuer against. By ARN, never by prefix.

export interface InstallNames {
  partition: string;
  hub_account: AccountId;
  // Every account in scope, the hub included: the spoke role is rendered into each.
  accounts: readonly AccountId[];
  state_bucket: string;
  spoke_role_name: string;
  deployRoleGeneration: DeployRoleGeneration | null;
  // Only the exact hub roles selected by current signed revisions.
  modelRoutes?: readonly Pick<SignedModelRoute, "roleName">[];
  // Where Warden runs. Absent when the process cannot tell: both hostings' roles are then named.
  hosting?: "eks" | "ecs" | undefined;
}

/** The install's hosting as the loaded configuration proves it: an ECS task, or an installed scanner that is not one. */
export function installHostingOf(
  config: Pick<LoadedConfig, "hosting" | "installedScanner">,
): "eks" | "ecs" | undefined {
  return config.hosting ?? (config.installedScanner === true ? "eks" : undefined);
}

// The one install role that reads secret values: the cluster's External Secrets reader (wardensec-hub.yaml).
export const SECRET_READER_ROLE = "wardensec-secrets-reader";
export const secretReaderArn = (partition: string, hub: AccountId): string =>
  `arn:${partition}:iam::${hub}:role/${SECRET_READER_ROLE}`;

export interface InstallPrincipals {
  // Role ARNs, sorted and unique.
  roles: string[];
  // Setup's role ARNs in the hub, sorted.
  setup: string[];
  // Includes setup for template parity. Only workload roles enter self_principals_h.
  roleBoundaries: Record<string, readonly string[]>;
  // Legacy single-boundary runs used the hub scanner's boundary.
  boundary: string;
}

// The roles the templates create for Warden's own work, by the names they give them (src/run/self.test.ts holds the
// list to infra/cloudformation). A person's or a CI workflow's sign-in role is never one.
// wardensec-base.yaml: setup's roles. A person signs in to them, so they are never among the workload roles.
const INSTALLER_ROLE = "Wardensec-Installer";
export const SETUP_ROLES = [INSTALLER_ROLE, DEPLOY_ROLE_NAME, SERIAL_DEPLOY_ROLE_NAME] as const;
// Role path and name to policy path and name, each relative to the same account.
const HUB_ROLES = {
  "wardensec/IAM": "wardensec/InventoryBoundary",
  "Wardensec-MemberAdmin": "Wardensec-Boundary-MemberAdmin",
  "Wardensec-Hub-ReadOnly": "Wardensec-Boundary",
  "Wardensec-Validate": "Wardensec-Boundary",
  [SECRET_READER_ROLE]: "Wardensec-Boundary-SecretsReader",
  "Wardensec-Console": "Wardensec-Boundary-Console",
  "Wardensec-Agent-Invoke": "Wardensec-Boundary-AgentInvoke",
  "Wardensec-Applier": "Wardensec-Boundary-Applier",
  "Wardensec-Applier-Fuse": "Wardensec-Boundary-Applier-Fuse",
  "Wardensec-Applier-Read": "Wardensec-Boundary-Applier-Read",
  "Wardensec-Authority-Notary": "Wardensec-Boundary-Notary",
  "Wardensec-BootstrapDeployment": "Wardensec-Boundary-BootstrapDeployment",
  "Wardensec-Checks": "Wardensec-Boundary-Checks",
  "Wardensec-Advisories-Fetch": "Wardensec-Boundary-Advisories",
  "wardensec-node": "Wardensec-Boundary-Node",
  "wardensec-pod-scanner": "wardensec-pod-boundary-scanner",
  "wardensec-pod-console": "wardensec-pod-boundary-console",
  "wardensec-signer": "Wardensec-Boundary-Signer",
  "Wardensec-Defend-Verifier": "Wardensec-Boundary-Defend-Verifier",
  "Wardensec-Gate": "Wardensec-Boundary-Gate",
  "Wardensec-Gate-Kube": "Wardensec-Boundary-Gate",
  "Wardensec-Gate-Retire": "Wardensec-Boundary-Gate-Retire",
  "Wardensec-Gate-Retire-Kube": "Wardensec-Boundary-Gate",
  "Wardensec-Gate-Scheduler": "Wardensec-Boundary-Gate",
  "Wardensec-Ecs-Exec": "Wardensec-Boundary-Ecs",
  "Wardensec-Ecs-Exec-Scanner": "Wardensec-Boundary-Ecs",
  "Wardensec-Ecs-Exec-Worker": "Wardensec-Boundary-Ecs",
  "Wardensec-Ecs-Preview": "Wardensec-Boundary-EcsPreview",
  "Wardensec-Ecs-Egress": "Wardensec-Boundary-Ecs",
  "Wardensec-Ecs-Schedule": "Wardensec-Boundary-Ecs",
};

// The roles only one hosting's templates create (src/run/self.test.ts holds both lists to infra/cloudformation). On the
// other hosting the name is free for anyone to take, so it is never the install's own there.
const HOSTING_ROLES: Readonly<Record<"eks" | "ecs", ReadonlySet<string>>> = {
  eks: new Set([
    SECRET_READER_ROLE,
    "wardensec-node",
    "wardensec-pod-scanner",
    "wardensec-pod-console",
    "Wardensec-Gate-Kube",
    "Wardensec-Gate-Retire-Kube",
    "Wardensec-Defend-K8s",
  ]),
  ecs: new Set([
    "Wardensec-Ecs-Exec",
    "Wardensec-Ecs-Exec-Scanner",
    "Wardensec-Ecs-Exec-Worker",
    "Wardensec-Ecs-Preview",
    "Wardensec-Ecs-Egress",
    "Wardensec-Ecs-Schedule",
  ]),
};

export function installPrincipals(n: InstallNames): InstallPrincipals {
  const absent = n.hosting === undefined ? undefined : HOSTING_ROLES[n.hosting === "ecs" ? "eks" : "ecs"];
  const iam = (account: AccountId) => `arn:${n.partition}:iam::${account}`;
  const roleBoundaries: Record<string, string[]> = {};
  const add = (account: AccountId, name: string, ...policies: [string] | [string, string]) => {
    const arn = `${iam(account)}:role/${name}`;
    if (absent?.has(name)) return arn;
    roleBoundaries[arn] = policies.map((policy) => `${iam(account)}:policy/${policy}`);
    return arn;
  };
  for (const account of new Set([n.hub_account, ...n.accounts])) {
    const hub = account === n.hub_account;
    add(account, n.spoke_role_name, "Wardensec-Boundary");
    add(account, "Wardensec-Trail-Forward", "Wardensec-Boundary-Forwarder");
    add(account, "Wardensec-Sbom-Export", "Wardensec-Boundary-Sbom");
    add(account, "Wardensec-MemberExec", "Wardensec-Boundary-MemberExec");
    // Only these two member roles can use either a local legacy boundary or the enrolled member boundary.
    if (hub) {
      add(account, "Wardensec-Defend-Act", "Wardensec-Boundary-Defend-Act");
      add(account, "Wardensec-Defend-K8s", "Wardensec-Boundary-Defend-K8s");
    } else {
      add(account, "Wardensec-Defend-Act", "Wardensec-Boundary-Defend-Act", "Wardensec-Boundary-Defend-MemberAct");
      add(account, "Wardensec-Defend-K8s", "Wardensec-Boundary-Defend-K8s", "Wardensec-Boundary-Defend-MemberK8s");
    }
    add(
      account,
      "Wardensec-Defend-FenceWriter",
      hub ? "Wardensec-Boundary-Defend-FenceWriter" : "Wardensec-Boundary-Defend-MemberWriter",
    );
  }
  for (const [name, policy] of Object.entries(HUB_ROLES)) add(n.hub_account, name, policy);
  for (const route of n.modelRoutes ?? []) add(n.hub_account, route.roleName, MODEL_LANE_BOUNDARY);
  const roles = Object.keys(roleBoundaries).sort();
  const setup = [add(n.hub_account, INSTALLER_ROLE, "Wardensec-Boundary-Installer")];
  if (n.deployRoleGeneration !== null) {
    const name = windowDeployRoleName(n.deployRoleGeneration === "2" ? { roleGeneration: "2" } : {});
    setup.push(add(n.hub_account, name, "Wardensec-Boundary-Deploy"));
  }
  return { roles, setup: setup.sort(), roleBoundaries, boundary: `${iam(n.hub_account)}:policy/Wardensec-Boundary` };
}

// The approved openers in the global IAM watcher's deploy-window rules.
export const WINDOW_OPENER_ROLES = [
  "Wardensec-Gate",
  "Wardensec-Gate-Retire",
  "Wardensec-Applier",
  "Wardensec-BootstrapDeployment",
] as const;

/** The installed deploy role's keyed ARN and request target, plus the window openers' keyed ARNs. */
export function keyedDeployRoles(
  n: Pick<InstallNames, "partition" | "hub_account">,
  keyed: (value: string) => KeyedHash,
  nameKey: (account: string, name: string) => string,
  generation: DeployRoleGeneration,
) {
  const role = (name: string): string => `arn:${n.partition}:iam::${n.hub_account}:role/${name}`;
  const name = windowDeployRoleName(generation === "2" ? { roleGeneration: "2" } : {});
  return {
    role_h: keyed(role(name)),
    name_h: keyed(nameKey(n.hub_account, name)),
    openers_h: WINDOW_OPENER_ROLES.map((name) => keyed(role(name))),
    installer_h: keyed(role(INSTALLER_ROLE)),
  };
}

// Keep these identities available even when the stack read cannot establish the deploy generation.
export function keyedDeploymentWriters(
  n: Pick<InstallNames, "partition" | "hub_account">,
  keyed: (value: string) => KeyedHash,
) {
  return ["Wardensec-Gate", "Wardensec-Applier", "Wardensec-Applier-Fuse"].map((name) =>
    keyed(`arn:${n.partition}:iam::${n.hub_account}:role/${name}`),
  );
}

/** The install's own roles and its secret reader as the rules hold them: keyed ARNs. */
export function keyedOwnRoles(n: InstallNames, keyed: (value: string) => KeyedHash, own = installPrincipals(n)) {
  const self_boundaries_h: Record<KeyedHash, KeyedHash[]> = {};
  const self_role_names_h: KeyedHash[] = [];
  for (const arn of own.roles) {
    const policies = own.roleBoundaries[arn];
    if (!policies) throw new Error("Missing workload role boundary");
    self_boundaries_h[keyed(arn)] = policies.map((policy) => keyed(policy));
    const name = /^arn:[^:]+:iam::(\d{12}):role\/(?:[^/]+\/)*([^/]+)$/.exec(arn);
    if (name) self_role_names_h.push(keyed(roleKey(name[1] as string, name[2] as string)));
  }
  return {
    self_principals_h: Object.keys(self_boundaries_h),
    self_deployment_writers_h: keyedDeploymentWriters(n, keyed),
    ...(n.deployRoleGeneration === null
      ? {}
      : { self_deploy: keyedDeployRoles(n, keyed, roleKey, n.deployRoleGeneration) }),
    self_boundaries_h,
    self_role_names_h,
    self_setup_h: own.setup.map((arn) => keyed(arn)),
    // ECS has no External Secrets reader: a role of that name there is not the install's.
    ...(n.hosting === "ecs" ? {} : { self_secret_reader_h: keyed(secretReaderArn(n.partition, n.hub_account)) }),
  };
}

// Warden's own alarm path (V-024 SELF_ALARM_PATH_CUT): the alarms, topics, EventBridge rules and log groups the
// install's templates create, by the names the templates give them.
export interface InstallAlarmPath {
  alarms: string[];
  topics: string[];
  rules: string[];
  log_groups: string[];
}

export const OWN_ALARMS = [
  // wardensec-hub.yaml
  "wardensec-lane-stalled",
  "wardensec-lane-priority-stalled",
  "wardensec-lane-undelivered",
  "wardensec-deadman",
  "wardensec-deadman-log",
  "wardensec-authority-alarm",
  "wardensec-self-critical-new",
  "wardensec-obs-block-missing",
  "wardensec-verdict-read-failed",
  "wardensec-runs-incomplete",
  "wardensec-coverage-low",
  "wardensec-notice-new",
  "wardensec-undelivered-new",
  "wardensec-unexpected-write",
  "wardensec-error-burst",
  "wardensec-authority-notary-refusals",
  "wardensec-admission-changed",
  "wardensec-namespace-deleted",
  "wardensec-namespace-entered",
  "wardensec-audit-silent",
  "wardensec-dns-nxdomain",
  "wardensec-dns-long-qname",
  // wardensec-defend.yaml
  "wardensec-defend-intake-backlog",
  "wardensec-defend-deadman",
  "wardensec-defend-invocations",
  "wardensec-defend-orders-stalled",
  "wardensec-defend-creator-history",
  "wardensec-defend-orders-wakes",
  "wardensec-defend-errors",
  // wardensec-edge.yaml
  "wardensec-edge-console-no-healthy-targets",
  "wardensec-edge-console-unhealthy-targets",
  "wardensec-edge-signer-no-healthy-targets",
  "wardensec-edge-signer-unhealthy-targets",
  "wardensec-edge-certificate-expiry",
  // wardensec-gate.yaml
  "wardensec-gate-drift",
  "wardensec-gate-reconcile-drift",
  "wardensec-gate-bell-refusing",
  "wardensec-gate-sweep-refusing",
  "wardensec-gate-fold-failed",
  "wardensec-gate-bootstrap-narrowed",
  "wardensec-gate-cluster-record-refused",
  "wardensec-gate-base-admin-pending",
  "wardensec-gate-deploy-window-stale",
  "wardensec-gate-bell-silent",
  "wardensec-gate-bell-failing",
  "wardensec-gate-bell-rule-failing",
  "wardensec-gate-sweep-silent",
  "wardensec-gate-sweep-failing",
  "wardensec-gate-head-errors",
  "wardensec-gate-head-uninvoked",
] as const;

const OWN_TOPICS = [
  "wardensec-pager",
  "wardensec-notice",
  "wardensec-pager-global",
  "wardensec-defend-confirm",
  "wardensec-edge-alerts",
] as const;

const OWN_RULES = [
  // wardensec-hub.yaml
  "wardensec-lane-in",
  "wardensec-trail-decoys-in",
  // the members' ECR pushes onto the lane queue.
  "wardensec-lane-ecr-in",
  "wardensec-lane-priority-in",
  // the management-read events of the hub account, onto the lane queue when the hub opts in.
  "wardensec-lane-recon-in",
  "wardensec-trail-hub-recon",
  "wardensec-watch-lane",
  "wardensec-notary-drain",
  // the advisory fetch schedule.
  "wardensec-advisories-fetch",
  // the optional SBOM export's daily start and its watcher.
  "wardensec-sbom-export",
  "wardensec-watch-sbom",
  "wardensec-watch-code-signing",
  "wardensec-watch-pod-identity",
  // the ECS hosting's four: a change to Warden's tasks, a use of its execution roles outside them, a schedule in its
  // schedule group, and a task of Warden's started with what it runs overridden.
  "wardensec-watch-ecs",
  "wardensec-watch-ecs-roles",
  "wardensec-watch-ecs-schedule",
  "wardensec-watch-ecs-overrides",
  "wardensec-watch-secret-policies",
  "wardensec-watch-vpc-endpoints",
  "wardensec-watch-vpc-endpoint-deletions",
  "wardensec-watch-reused-s3-endpoint",
  "wardensec-watch-authority-bucket",
  "wardensec-watch-notary",
  "wardensec-watch-stacks",
  "wardensec-watch-release",
  "wardensec-watch-install",
  "wardensec-watch-ledger",
  "wardensec-watch-installer-notice",
  // the hub administrator's StackSet, administration-role and stack calls, paged at the call.
  "wardensec-watch-stacksets",
  "wardensec-watch-stackset-admin-role",
  "wardensec-watch-stack-calls",
  // wardensec-member.yaml and wardensec-org.yaml
  "wardensec-trail",
  // the ECR push forwarder.
  "wardensec-trail-ecr",
  "wardensec-trail-integrity",
  "wardensec-trail-recon",
  // the hub account's forwarder of its StackSets administration role's assumptions.
  "wardensec-trail-stackset-admin",
  // wardensec-hub-global.yaml
  "wardensec-trail-hub-global-audit",
  "wardensec-trail-hub-global-recon",
  "wardensec-watch-iam-roles",
  "wardensec-watch-iam-service-roles",
  "wardensec-watch-deploy-attachments",
  "wardensec-watch-forwarders",
  "wardensec-watch-iam-policies",
  "wardensec-watch-iam-boundaries",
  "wardensec-watch-deploy-fuse",
  "wardensec-watch-installer-notice-global",
  "wardensec-watch-edge-zones",
  "wardensec-watch-edge-domains",
  // wardensec-defend.yaml
  "wardensec-defend-sweep",
  "wardensec-defend-orders-wide-in",
  "wardensec-defend-trail-in",
  "wardensec-defend-intake-in",
  "wardensec-defend-intake-wake",
  "wardensec-defend-plan-wake",
  "wardensec-defend-orders-in",
  "wardensec-watch-defend",
  "wardensec-defend-watch-confirm",
  "wardensec-defend-acted-page",
  "wardensec-defend-watch-spoke",
  // wardensec-edge.yaml
  "wardensec-edge-w1-load-balancer",
  "wardensec-edge-w2-registrations",
  "wardensec-edge-w2-registrations-no-session",
  "wardensec-edge-w3-user-pool",
  "wardensec-edge-w5-firewall",
  "wardensec-edge-w5-certificate",
  "wardensec-edge-w5-security-groups",
  "wardensec-edge-w5-routes",
  "wardensec-edge-w7-signer",
  // wardensec-gate.yaml
  "wardensec-gate-bell",
] as const;

const OWN_LOG_GROUPS = [
  "/aws/lambda/wardensec-applier",
  "/aws/lambda/wardensec-applier-fuse",
  "/aws/lambda/wardensec-cluster",
  "/aws/lambda/wardensec-defend",
  "/aws/lambda/wardensec-defend-intake",
  "/aws/lambda/wardensec-defend-plan",
  "/aws/lambda/wardensec-defend-orders",
  "/aws/lambda/wardensec-signer",
  "/aws/lambda/wardensec-authority-notary",
  "/aws/lambda/wardensec-checks",
  // the advisory fetch function.
  "/aws/lambda/wardensec-advisories",
  // the optional SBOM export.
  "/aws/lambda/wardensec-sbom",
  "/wardensec/ledger-defend",
  "/wardensec/gate",
  // wardensec-ecs.yaml, on ECS hosting: one per task family.
  "/wardensec/ecs/console",
  "/wardensec/ecs/egress",
  "/wardensec/ecs/lane",
  "/wardensec/ecs/preview",
  "/wardensec/ecs/scanner",
  "aws-waf-logs-wardensec-edge",
  "/wardensec/dns-queries",
  "/aws/lambda/wardensec-fence-writer",
] as const;

export function installAlarmPath(n: Pick<InstallNames, "state_bucket">): InstallAlarmPath {
  const installId = STATE_BUCKET_PATTERN.exec(n.state_bucket)?.[2];
  const logGroups: string[] = [...OWN_LOG_GROUPS];
  if (installId !== undefined) logGroups.push(`/wardensec/ledger/${installId}`);
  return {
    alarms: [...OWN_ALARMS].sort(),
    topics: [...OWN_TOPICS].sort(),
    rules: [...OWN_RULES].sort(),
    log_groups: logGroups.sort(),
  };
}

// ---- The run's clock ----
//
// The run keeps time by AWS.

// How long the boot read of AWS time may take. A run that cannot reach STS in this time cannot scan either.
export const RUN_TIME_PROBE_MS = 3_000;

// One read that makes AWS answer once through a client watched by `sink`. It never throws for what AWS answers.
export type AwsTimeProbe = (sink: AwsTimeSink, signal: AbortSignal) => Promise<void>;

// The alarm path, each bare name keyed as the normaliser keys an alarm-path call's target.
export function keyedAlarmPath(
  own: ReturnType<typeof installAlarmPath>,
  keyed: (value: string) => KeyedHash,
): SelfAlarmPathKeyed {
  return {
    alarms: own.alarms.map((n) => keyed(n)),
    topics: own.topics.map((n) => keyed(n)),
    rules: own.rules.map((n) => keyed(n)),
    log_groups: own.log_groups.map((n) => keyed(n)),
  };
}

export interface RunTime {
  readonly clock: Clock;
  readonly trusted: TrustedClock;
  // "aws": the clock is AWS time. "local": no AWS answer carried a time, and the run keeps the node's clock.
  readonly source: "aws" | "local";
}

// The boot probe: sts:GetCallerIdentity in the home region, which needs no permission and is the call the broker makes
// first anyway.
export function stsTimeProbe(region: Region, requestHandler: RoutingHttpHandler): AwsTimeProbe {
  return async (sink, signal) => {
    const sts = new STSClient({
      region,
      requestHandler,
      maxAttempts: 1,
      customUserAgent: [
        ["wardensec", VERSION],
        ["run", "boot"],
      ],
    });
    sts.middlewareStack.addRelativeTo(userAgentPrefixMiddleware(`wardensec/${VERSION} run/boot`), {
      relation: "after",
      toMiddleware: "getUserAgentMiddleware",
      name: "wardenUserAgentPrefix",
    });
    watchAwsTime(sts, sink, "sts");
    await scanRead("scope_discovery", () => sts.send(new GetCallerIdentityCommand({}), { abortSignal: signal }));
  };
}

// The run's clock: AWS time when the probe got an answer with a time, else `base`.
export async function readRunTime(
  probe: AwsTimeProbe | null,
  base: Clock,
  local: LocalClocks = systemClocks,
  timeoutMs = RUN_TIME_PROBE_MS,
): Promise<RunTime> {
  const trusted = new TrustedClock(local);
  if (probe !== null) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      await probe(trusted, controller.signal);
    } catch {
      // The probe's own failure is the same as no answer.
    } finally {
      clearTimeout(timer);
    }
  }
  const aws = awsTimeClock(trusted, base);
  return Object.freeze({ clock: aws ?? base, trusted, source: aws === null ? "local" : "aws" });
}

// Local minus AWS in milliseconds over every AWS answer the run has read; null when the run never had AWS time.
export function runClockSkewMs(time: RunTime): number | null {
  if (time.source === "local") return null;
  const skew = time.trusted.skewMs();
  return skew === null ? null : Math.round(skew);
}

// CLOCK_SKEW (high, R-01) from the run's own reading: the node's clock and AWS's differ by more than 120 s.
export function runClockSignals(
  time: RunTime,
  account: AccountId,
  raised: readonly Pick<SelfSignal, "code">[],
): SelfSignal[] {
  if (time.source === "local" || !time.trusted.reading().skewed) return [];
  if (raised.some((s) => s.code === "CLOCK_SKEW")) return [];
  const skew = runClockSkewMs(time);
  return [
    {
      code: "CLOCK_SKEW",
      account,
      subject: "run-clock",
      ...(skew === null ? {} : { facts: { skew_s: Math.round(skew / 1000) } }),
    },
  ];
}
