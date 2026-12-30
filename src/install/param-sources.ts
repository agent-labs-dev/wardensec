import { LANES } from "../authority/kernel/policykeys/model-target.js";
import { coverageEvaluationPeriods } from "../model/coverage-periods.js";
import type { EksReaderProof } from "../model/eks-reader-proof.js";
import { notRead, type Read } from "../model/estate-read.js";
import { SCAN_TICK_PERIOD_MS } from "../model/grid.js";
import { modelLaneParam, SIGNED_MODEL_FIELDS } from "../model/scanner-route.js";
import type { ReleaseText } from "../release/text.js";
import { ENDPOINT_INGRESS_CIDRS, IPV4, isConsoleIngressCidrs, isSignerIngressCidrs } from "./cidr-patterns.js";
import {
  GATE_ZIP_VERSION_PATTERN,
  isPinnedS3Version,
  networkSlots,
  S3_OBJECT_VERSION_PATTERN,
  type STACK_NAMES,
} from "./contract.js";
import { type Schema, s as z } from "./schema-lite.js";
import { validTrailLocation } from "./trail-group.js";

// Every chart value and every template parameter has exactly one source.

export type StackKey = keyof typeof STACK_NAMES;
export type OutputStack = StackKey | "base-sign-in";

/** Every read the gate makes for a value. The functions that turn an answer into a value are in values-sources.ts. */
export const ESTATE_READS = [
  "image.repository",
  "gate.region",
  "gate.accountId",
  "gate.hosting",
  "setup.deploymentCustodianArn",
  "setup.applierZipVersion",
  "gate.verifierSignedVersion",
  "gate.fenceWriterSignedVersion",
  "eks.kubernetesMinor",
  "eks.vpcId",
  "eks.clusterSecurityGroupId",
  "eks.oidcIssuerHost",
  "eks.podIdentityAddon",
  "iam.oidcProviderArn",
  "iam.existingOidcProviderArn",
  "organizations.orgId",
  "organizations.managementAccount",
  "kubernetes.apiServerClusterIp",
  "kubernetes.lbControllerRoleArn",
  "kubernetes.lbControllerServiceAccount",
  "network.controlPlaneIps",
  "network.vpceIps",
  "network.endpointServices",
  "network.s3PrefixCidrs",
  "ec2.edgeAvailabilityZones",
  "ec2.internetGatewayId",
  "ec2.nodeSubnetIds",
  "ec2.endpointSubnetIds",
  // the route tables the hub's S3 gateway endpoint is attached to, judged on every hub plan by the one S3 path judge
  // (src/gate/value-reads.ts routeTableReads): the hub's own tables the proof holds for, none when it fails, unread when
  // a read it rests on is refused. Never a value carried forward unjudged.
  "ec2.routeTableIds",
  "ec2.wardensecSourceAddressPrefix",
  "ec2.sourcePrefixWardenOnly",
  "ec2.vpcCidrs",
  // the resident cluster's control-plane subnets (EKS resourcesVpcConfig.subnetIds) as CIDRs, and the route tables
  // those subnets use, in the same order; the Defend enclave is routed to these and nowhere else.
  "eks.controlPlaneSubnetCidrs",
  "ec2.controlPlaneRouteTableIds",
  // what the Defend stack's verifier is pinned to: the runtime version A17 pins, the genesis the estate was founded
  // with, and the account's unreserved Lambda concurrency.
  "lambda.verifierRuntimeVersionArn",
  "authority.genesisSha256",
  "lambda.unreservedConcurrency",
  // the Defend stack's outputs its spoke and cluster stacks name: the enclave's address, its STS endpoint and the
  // verifier's security group.
  "cloudformation.defendEip",
  "cloudformation.defendStsVpce",
  "cloudformation.defendS3Vpce",
  "cloudformation.defendVerifierSecurityGroupId",
  // the estate's own public egress addresses (its NAT gateways' and egress proxies' /32s), which the member-defend
  // perimeter policy admits and refuses every other public address for.
  "ec2.estateEgressCidrs",
  // act A08 and A09's reads, made by setup since the address helper went.
  "route53.existingZoneId",
  "route53.zoneNameServers",
  "gate.helperCodeVersion",
  // the signer function's zip, put by the gate like the helper's.
  "gate.signerCodeVersion",
  // the object versions of the notary's, the checks function's and the advisory fetch function's zips at
  // releases/<release>/, read from A03's code record (src/gate/code-estate.ts codeEstate), the same record setup's hub
  // act derives them from.
  "gate.notaryCodeVersion",
  "gate.checksCodeVersion",
  "gate.advisoriesCodeVersion",
  // the gate's own copy of its zip, and the region's S3 prefix list for the hands' egress.
  "gate.gateZipKey",
  "gate.gateZipVersion",
  "ec2.s3PrefixListId",
  "gate.releaseSha256",
  // the verifier zip as the install's own signing profile signed it: the key the signing job
  // wrote and that zip's digest.
  "gate.verifierSignedKey",
  "gate.verifierSignedSha256",
  // the signer and fence-writer zips signed the same way, and the profile version the fence writer's in-account code
  // signing config trusts.
  "gate.signerSignedKey",
  "gate.signerSignedSha256",
  "gate.fenceWriterSignedKey",
  "gate.fenceWriterSignedSha256",
  "gate.signingProfileVersionArn",
  "cloudformation.edgeExists",
  // whether the wardensec-defend stack exists, which is when the hub carries Defend's bucket statements.
  "cloudformation.defendExists",
  "logs.trailLogGroupInAccount",
  "witness.checkpointSpki",
  // the agents' pinned model ARNs, from the gate's own kernel fold of `llm.enabled` and `agents.models`
  // (values-sources.ts agentModelArns).
  "authority.agentModelArns",
  // the foundation-model ARNs only a chosen inference profile reaches, from the same fold and the same signed choice.
  "authority.agentRoutedModelArns",
  "authority.modelLaneParameters",
  // the principals the fence writer refuses beyond its fixed patterns: the signed break-glass identities and the roles
  // that may use the deploy role (judge/protected.ts), from the gate's kernel fold.
  "authority.protectedPrincipals",
  // whether the signed defend.settings turns block sets on (`yes`/`no`); no reader yet, as above.
  "authority.blockSets",
  // the accounts in Defend's effective scope (the signed defend.enable within watch scope), from the gate's kernel fold.
  "authority.defendAccounts",
  // the A17 readback the install service recorded on the hub role, from the gate's kernel fold.
  "authority.a17Readback",
  // the accounts whose S3 Control hosts the egress list carries (gate/derived/accounts.ts namedAccounts).
  "authority.watchAccounts",
  // the ECS stack's two zone ids (wardensec-ecs.yaml ZoneA, ZoneB): the stack's own once it exists, else the first two
  // zone ids that hold a subnet in the region, read by setup (sources ecsZoneA, ecsZoneB). No gate reader: after the
  // first signature a plan carries the stack's own.
  "ec2.ecsZoneA",
  "ec2.ecsZoneB",
  // the values the install service's own plan of the ECS stack sets with Workload=on, by stack parameter
  // (src/gate/ecs-runtime.ts runtimeFacts): the verified release's image, the three task documents it writes once and
  // the console's first-sign-in values. Only that plan reads them; a request never carries them.
  "gate.ecsTaskValues",
  // The administrator verifies these inputs before creating the managed policy stacks. The signed edge
  // transfer and the protection step own the lifecycle fields; ordinary requests cannot supply them.
  "setup.approvedNetwork",
  "setup.deployNetworkInputs",
  "setup.defendConfirmationKey",
  "gate.edgeLifecycle",
] as const;
export type EstateRead = (typeof ESTATE_READS)[number];

/** Lines of the verified release the gate reads (`bundle` is the release ConfigMap's files, the verified bytes). */
export const RELEASE_LINES = [
  "release",
  "image index",
  "min launcher",
  "file wardensec-gate.zip",
  "file wardensec-applier.zip",
  "file wardensec-gate.yaml",
  "file capabilities.json",
  // the verifier's zip, whose digest pins the Defend stack's version.
  "file wardensec-verifier.zip",
  // the fence writer's zip, whose digest pins the member-defend stack's fence writer version.
  "file wardensec-fence-writer.zip",
  "file authority-kernel.js",
  // the release the console's browser genesis signs, by the hash of its release.txt and its sequence number.
  "release sha256",
  "release seq",
  "bundle",
] as const;
export type ReleaseLineKey = (typeof RELEASE_LINES)[number];

/** Documents the gate renders from signed state, each owned by the code that defines its content. */
export const GATE_DOCS = ["config", "logConfig", "egressConfig", "shapes"] as const;
export type GateDoc = (typeof GATE_DOCS)[number];

/** Independently selectable keeper choices. A trail destination includes its account selection. */
export const KEEPER_CHOICES = [
  "alertEmail",
  "firstKeeperEmail",
  "zone",
  "clusterName",
  "witnessAccountId",
  "targetOus",
  "reconEnabled",
  "installerTrust",
  "installerPrincipals",
  "gitopsServiceAccount",
  // The External Secrets controller's service account, when it is not the one the prerequisite command installs.
  "esoServiceAccount",
  "breakglassPrincipals",
  "clusterAuditLogGroup",
  "natEgressCidrs",
  "analystRoleName",
  "auditorRoleName",
  "operatorRoleName",
  "gateBootstrap",
  "genesisHash",
  // Defaulted at install, signed at genesis.
  "accessLogBucket",
  "amiType",
  "authorityGeneration",
  "bootstrapNonce",
  "bootstrapPrincipalArn",
  "gitHubOidcProviderArn",
  "operatorPermissionSets",
  "operatorRoles",
  "policyCheckSubjects",
  "capacityType",
  "controllerDenyWaiver",
  "consoleIngressCidrs",
  "signerIngressCidrs",
  "createDashboard",
  "createUnusedAccessAnalyzer",
  "edgeEnabled",
  "edgeSubnetCidrs",
  "exportEventBridge",
  "exportSecurityHub",
  "flowLogBucket",
  "genesisCommitment",
  "instanceTypes",
  "nodeCount",
  "nodeGroupName",
  "nodeRoleArn",
  "noticeEmail",
  // Bootstrap seeds this address from the approved alert email. Later it has its own signed change.
  "pagerEmail",
  "pagerEndpoint",
  "pagerProtocol",
  "passkeySignIn",
  "permissionSetName",
  "pushEnabled",
  "repositoryUrl",
  "reuseEndpointIds",
  "reuseS3EndpointId",
  "sessionHours",
  "setupOpen",
  "setupOperators",
  "signingHostnameChange",
  "spoolExportDays",
  "spoolOutboxDays",
  "spoolTailDays",
  "stateRetentionDays",
  "trailLogGroupName",
  "volumeGiB",
  "whereDnsLives",
  // Derived by the install gate from effective state; the signed value is the effective one.
  "proxiedRegions",
  "workloadEgressHosts",
  "webhookHosts",
  "flowLogsSensor",
  // the advisory fetch cadence, from intel.advisories.fetch.
  "advisoriesFetch",
  // the optional SBOM export and the member that administers Inspector.
  "sbomExport",
  "sbomAdminAccount",
  "alertTopicSubscriptions",
  "noticeTopicSubscriptions",
  // the member StackSet's targets on the organisation stack, every account scope.accounts has ever included.
  "memberAccountFilter",
  "memberAccounts",
  // the member whose stack makes the SBOM export role.
  "sbomExportAccount",
  // The owner address: the first keeper's, set by the launcher, never derived.
  "ownerEmail",
  // the flow-log stack's two choices the signed sensors.flowlogs row carries (its regions and max_gb_per_run,
  // tools/settings-coverage.test.ts).
  "bytesScannedCutoffGB",
  "regions",
  // the install's size, wardensec-cluster.yaml FootprintSize.
  "footprintSize",
  // signed keeper override that may only turn DNS alarm paging off, never force it on.
  "dnsAlarmsPage",
] as const;
export type KeeperChoice = (typeof KEEPER_CHOICES)[number];

const PARAM_NAME_EXCEPTIONS: Partial<Record<KeeperChoice, string>> = {
  firstKeeperEmail: "FirstOperatorEmail",
  zone: "ZoneName",
};
/** The template parameter each keeper choice fills. */
export const KEEPER_CHOICE_PARAMS = Object.freeze(
  Object.fromEntries(
    KEEPER_CHOICES.map((c) => [c, PARAM_NAME_EXCEPTIONS[c] ?? `${c[0]?.toUpperCase()}${c.slice(1)}`]),
  ) as Record<KeeperChoice, string>,
);

/** What the gate holds when it resolves values: its own context, the stacks' outputs, its reads, the release. */
export interface ValueEnv {
  /** Exact endpoints from independently verified, signed read-only EKS enrollment receipts. */
  approvedEksReaders?: readonly EksReaderProof[];
  readonly context: {
    readonly region: string;
    readonly accountId: string;
    readonly hosting?: "ecs" | "eks";
    readonly residentDefend?: boolean;
  };
  outputs: Partial<Record<OutputStack, Readonly<Record<string, string>>>>;
  estate: Partial<Record<EstateRead, Read<unknown>>>;
  release: Partial<Record<ReleaseLineKey, unknown>>;
  // A location qualifies the group choice. It cannot supply an independent stack override.
  keeper: Partial<Record<KeeperChoice, unknown>> & { trailLogGroupInAccount?: "true" | "false" };
  docs: Partial<Record<GateDoc, Readonly<Record<string, string>>>>;
  /** Every stack parameter the gate planned, with its class (src/gate/apply/params.ts ParamLine); absent is unread. */
  params?: readonly PlannedParam[];
  /** Why `params` is unread, as a not-read reason that names the stack or file (src/gate/planned-params.ts). */
  paramsUnread?: string;
}

/** One planned stack parameter: its stack, name, class, value hash, and its clear value only when public. */
export interface PlannedParam {
  readonly stack: string;
  readonly name: string;
  readonly class: "derived" | "keeper";
  readonly value_sha256: string;
  readonly shown: string | null;
}

/** An input to a derivation: another value of the same table, or one of the env's sources. */
export type Input =
  | `values:${string}`
  | `output:${OutputStack}.${string}`
  | `estate:${EstateRead}`
  | `release:${ReleaseLineKey}`
  | `keeper:${KeeperChoice}`
  | `keeper?:${keyof ValueEnv["keeper"]}`
  | `doc:${GateDoc}`
  | "params:planned";
export type Ctx = ValueEnv["context"];
export type DeriveFn = (args: readonly unknown[], ctx: Ctx) => unknown;

export type ValueSource =
  | {
      from: "output";
      stack: OutputStack;
      key: string;
      schema: Schema;
      parse?: (raw: string, ctx: Ctx) => unknown;
      /**
       * The value when the stack was read and carries no such output: its template predates the output, so it runs what
       * this value names.
       */
      absent?: unknown;
    }
  | { from: "estate"; read: EstateRead; schema: Schema }
  | { from: "release"; line: ReleaseLineKey; schema: Schema }
  | { from: "derived"; inputs: readonly Input[]; fn: DeriveFn; schema: Schema }
  | { from: "fixed"; value: unknown; because: string }
  | { from: "keeper"; field: KeeperChoice; schema: Schema; fallback?: unknown };
// ---- schemas ----

const CIDR4 = `${IPV4}/([0-9]|[12][0-9]|3[0-2])`;
/** Printable ASCII without quotes, backslashes or newlines: the shape of every estate string that reaches a template. */
export const PRINTABLE = /^[ !#-&(-[\]-~]{0,2048}$/;
export const Printable = z.string().regex(PRINTABLE);
export const ObjectVersion = z.string().regex(/^[A-Za-z0-9._-]{1,1024}$/);
const PeriodCount = z.string().regex(/^[1-9][0-9]{0,2}$/);

// ---- derivations ----

// An hourly schedule, or the tick (5 minutes; 15 before it moved) whose sweep is hourly.
const SWEEP_HOURLY = /^(?:[0-5]?[0-9]|\*\/5|\*\/15) \* \* \* \*$/;

/**
 * The dead-man alarm's evaluation periods, ceil((interval + 30 min) / 1 h), from the scan schedule: hourly (`M * * *
 * *`) or daily (`M H * * *`), or the 5-minute tick, whose sweep is hourly (amendment). Any other schedule has no
 * derivation and is refused.
 */
export function deadmanPeriods(cron: string): string | undefined {
  const minutes = SWEEP_HOURLY.test(cron)
    ? 60
    : /^[0-5]?[0-9] (1?[0-9]|2[0-3]) \* \* \*$/.test(cron)
      ? 1440
      : undefined;
  return minutes === undefined ? undefined : String(Math.ceil((minutes + 30) / 60));
}

/**
 * The coverage alarm's evaluation periods (.2), ceil((interval + 45 min) / 1 h) at most 168, from the same schedule
 * shapes as the dead-man's. Any other schedule has no derivation and is refused.
 */
export function coveragePeriods(cron: string): string | undefined {
  const minutes = SWEEP_HOURLY.test(cron)
    ? 60
    : /^[0-5]?[0-9] (1?[0-9]|2[0-3]) \* \* \*$/.test(cron)
      ? 1440
      : undefined;
  return minutes === undefined ? undefined : String(coverageEvaluationPeriods(minutes * 60));
}

export const out = (stack: OutputStack, key: string, schema: Schema, parse?: (raw: string, ctx: Ctx) => unknown) =>
  ({ from: "output", stack, key, schema, ...(parse === undefined ? {} : { parse }) }) as const;
/** An output a stack of an older template does not carry yet: `absent` is what that older template runs. */
export const outOr = (stack: StackKey, key: string, schema: Schema, absent: unknown) =>
  ({ from: "output", stack, key, schema, absent }) as const;
export const estate = (read: EstateRead, schema: Schema = Printable) => ({ from: "estate", read, schema }) as const;
export const derived = (inputs: readonly Input[], fn: DeriveFn, schema: Schema = Printable) =>
  ({ from: "derived", inputs, fn, schema }) as const;
export const fixed = (value: unknown, because: string) => ({ from: "fixed", value, because }) as const;
export const same = (args: readonly unknown[]) => args[0];

/** The scan schedule, the one chart value a template parameter reads (both tables hold this one source). */
export const SCAN_SCHEDULE = fixed(
  `*/${SCAN_TICK_PERIOD_MS / 60_000} * * * *`,
  `The ${SCAN_TICK_PERIOD_MS / 60_000}-minute scan runs the due list; the signed scan interval says when a scheduled check is due.`,
);

/** The chart values the template parameters read, by path: a test holds each to its VALUE_SOURCES entry. */
export const CORE_VALUE_SOURCES: Readonly<Record<string, ValueSource>> = { "scan.schedule": SCAN_SCHEDULE };

// ---- template parameters ----

// The first control-plane subnet and route table are required; the other three are empty when the cluster has fewer.
const cidrOrEmpty = (n: number): Schema =>
  z.string().regex(new RegExp(`^${n === 1 ? "" : "(|"}${CIDR4}${n === 1 ? "" : ")"}$`));
const routeTableOrEmpty = (n: number): Schema =>
  z.string().regex(n === 1 ? /^rtb-[0-9a-f]{8,17}$/ : /^(|rtb-[0-9a-f]{8,17})$/);

/** One value the install service's own ECS plan sets (estate gate.ecsTaskValues), held to its template pattern. */
const fromFields = (read: EstateRead, param: string, schema: Schema) =>
  derived(
    [`estate:${read}`],
    ([v]) =>
      typeof v === "object" && v !== null && Object.hasOwn(v, param)
        ? (v as Record<string, unknown>)[param]
        : undefined,
    schema,
  );
const ecsTask = (param: string, schema: Schema) => fromFields("gate.ecsTaskValues", param, schema);
const Hex64 = z.string().regex(/^[0-9a-f]{64}$/);

const zoneDerived = (prefix: string) =>
  derived(["keeper:zone"], ([zone]) => `${prefix}.${String(zone)}`, z.string().regex(/^[a-z0-9.-]{1,253}$/));

/** One source per template parameter, by name (a name means the same thing in every template). */
export const TEMPLATE_PARAM_SOURCES: Readonly<Record<string, ValueSource>> = {
  ...Object.fromEntries(
    KEEPER_CHOICES.map((field) => [KEEPER_CHOICE_PARAMS[field], { from: "keeper", field, schema: Printable } as const]),
  ),
  InstallId: out("base", "InstallId", z.string().regex(/^[a-z2-7]{8}$/)),
  DeployJournalVersion: fixed(
    null,
    "The approved administrator pins the original journal version before creating the role.",
  ),
  ReleaseCustodyStage: fixed(
    null,
    "The approved administrator advances the release foundation custody through verified stages.",
  ),
  SetupCustodianArn: estate("setup.deploymentCustodianArn", Printable),
  InstallerClusterName: derived(["keeper:clusterName"], same),
  InstallerMfaWindow: fixed(null, "A02 sets this from the approved install plan and updates keep the live value."),
  ReleaseBucket: out("base", "ReleaseBucketName", Printable),
  // The base stack's two role outputs; the hub admits each by ARN and no other role by name.
  DeployRoleArn: out(
    "base",
    "DeployRoleArn",
    z.string().regex(/^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role\/Wardensec-Deploy(?:V2)?$/),
  ),
  DeployRoleSuffix: out("base", "DeployRoleArn", z.enum(["", "V2"]), (arn) => {
    const match = /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:role\/Wardensec-Deploy(V2)?$/.exec(arn);
    return match === null ? undefined : (match[1] ?? "");
  }),
  InstallerRoleArn: out(
    "base",
    "InstallerRoleArn",
    z.string().regex(/^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role\/Wardensec-Installer$/),
  ),
  PagerTopicArn: out("hub", "PagerTopicArn", Printable),
  ZoneId: out("address", "ZoneId", Printable),
  ExistingZoneId: estate("route53.existingZoneId", z.string().regex(/^(|Z[A-Z0-9]{1,32})$/)),
  ZoneNameServers: estate("route53.zoneNameServers"),
  EdgeZoneIds: derived(["output:address.ZoneId"], same),
  Release: { from: "release", line: "release", schema: Printable },
  DeploymentCustodianArn: estate("setup.deploymentCustodianArn", Printable),
  ApplierZipSha256: { from: "release", line: "file wardensec-applier.zip", schema: z.string().regex(/^[0-9a-f]{64}$/) },
  ApplierReserveConcurrency: derived(
    ["estate:lambda.unreservedConcurrency"],
    ([n]) => (typeof n === "number" && n >= 101 ? "yes" : "no"),
    z.enum(["yes", "no"]),
  ),
  ApplierZipVersion: estate("setup.applierZipVersion", Printable),
  GateZipSha256: { from: "release", line: "file wardensec-gate.zip", schema: z.string().regex(/^[0-9a-f]{64}$/) },
  GateTemplateSha256: {
    from: "release",
    line: "file wardensec-gate.yaml",
    schema: z.string().regex(/^[0-9a-f]{64}$/),
  },
  ReviewedCapabilities: { from: "release", line: "file capabilities.json", schema: z.string().regex(/^[0-9a-f]{64}$/) },
  HelperCodeVersion: estate("gate.helperCodeVersion", ObjectVersion),
  SignerCodeVersion: estate("gate.signerCodeVersion", ObjectVersion),
  // The notary: its code, and the release and kernel its fold is pinned to.
  NotaryCodeVersion: estate("gate.notaryCodeVersion", ObjectVersion),
  // The checks function: its zip's version, from A03's code record like the notary's.
  ChecksCodeVersion: estate("gate.checksCodeVersion", ObjectVersion),
  // The advisory fetch function: its zip's version, from A03's code record.
  AdvisoriesCodeVersion: estate("gate.advisoriesCodeVersion", ObjectVersion),
  // The gate stack: its own copy of its zip, the hands' subnets and the S3 prefix list their egress names.
  ApprovedEksReadersSha256: outOr("gate", "ApprovedEksReadersSha256", Printable, ""),
  BootstrapObjectUIDs: outOr("gate", "BootstrapObjectUIDs", z.string().regex(/^[^\r\n]{0,4096}$/), ""),
  GateZipKey: estate("gate.gateZipKey", z.string().regex(/^(gate\/[0-9a-f]{16}\/wardensec-gate\.zip|stock)$/)),
  GateZipVersion: estate("gate.gateZipVersion", z.string().regex(GATE_ZIP_VERSION_PATTERN)),
  PrivateSubnetIds: estate("ec2.nodeSubnetIds"),
  S3PrefixListId: estate("ec2.s3PrefixListId", z.string().regex(/^pl-[0-9a-f]{8,17}$/)),
  ReleaseSha256: estate("gate.releaseSha256", z.string().regex(/^[0-9a-f]{64}$/)),
  KernelSha256: { from: "release", line: "file authority-kernel.js", schema: z.string().regex(/^[0-9a-f]{64}$/) },
  ConsoleHostname: zoneDerived("console"),
  SigningHostname: zoneDerived("sign"),
  AdministratorConsoleSecurityGroupId: outOr("gate", "AdministratorConsoleSecurityGroupId", Printable, ""),
  AdministratorAlbSecurityGroupId: outOr("gate", "AdministratorAlbSecurityGroupId", Printable, ""),
  AdministratorChecksSecurityGroupId: outOr("gate", "AdministratorChecksSecurityGroupId", Printable, ""),
  AdministratorHandsSecurityGroupId: outOr("gate", "AdministratorHandsSecurityGroupId", Printable, ""),
  AdministratorNodeSecurityGroupId: outOr("gate", "AdministratorNodeSecurityGroupId", Printable, ""),
  ClusterSecurityGroupId: estate("eks.clusterSecurityGroupId"),
  VpcId: estate("eks.vpcId"),
  OidcIssuerHost: estate("eks.oidcIssuerHost"),
  ExistingPodIdentityAddon: estate("eks.podIdentityAddon"),
  OidcProviderArn: estate("iam.oidcProviderArn"),
  ExistingOidcProviderArn: estate("iam.existingOidcProviderArn"),
  ManagementAccount: estate("organizations.managementAccount", z.enum(["true", "false"])),
  OrgId: estate("organizations.orgId", z.string().regex(/^o-[a-z0-9]{10,32}$/)),
  ConsoleTargetNaming: outOr("edge", "ConsoleTargetNaming", z.enum(["legacy", "install"]), "legacy"),
  ControllerRoleArn: estate("kubernetes.lbControllerRoleArn"),
  ControllerServiceAccount: estate("kubernetes.lbControllerServiceAccount"),
  EdgeAvailabilityZones: estate("ec2.edgeAvailabilityZones"),
  InternetGatewayId: estate("ec2.internetGatewayId"),
  NodeSubnetIds: estate("ec2.nodeSubnetIds"),
  EndpointSubnetIds: estate("ec2.endpointSubnetIds"),
  EcsChecksSubnetId: out("runtime", "ProxySubnetId", z.string().regex(/^subnet-[0-9a-f]{8,17}$/)),
  EcsEndpointSecurityGroupId: out("runtime", "EndpointSecurityGroupId", z.string().regex(/^sg-[0-9a-f]{8,17}$/)),
  // The judged list itself, never a carried string; at most the route tables a VPC holds by default.
  RouteTableIds: estate("ec2.routeTableIds", z.array(z.string().regex(/^rtb-[0-9a-f]{8,17}$/)).max(200)),
  WardensecSourceAddressPrefix: estate("ec2.wardensecSourceAddressPrefix"),
  ConsoleEnabled: estate("cloudformation.edgeExists"),
  DefendEnabled: estate("cloudformation.defendExists", z.enum(["yes", "no"])),
  A17Readback: estate("authority.a17Readback", z.string().regex(/^([0-9a-f]{64})?$/)),
  // Setup verifies the destination. Later a keeper can sign a location together with a new group name.
  TrailLogGroupInAccount: derived(
    ["estate:logs.trailLogGroupInAccount", "keeper?:trailLogGroupName", "keeper?:trailLogGroupInAccount"],
    ([local, group, signed]) => (signed === null ? local : validTrailLocation(group, signed) ? signed : undefined),
    z.enum(["true", "false"]),
  ),
  EndpointIngressCidr: estate("ec2.vpcCidrs", z.string().regex(ENDPOINT_INGRESS_CIDRS)),
  GlobalRegion: derived(["estate:gate.region"], ([r]) =>
    String(r).startsWith("cn-") ? "cn-north-1" : String(r).startsWith("us-gov-") ? "us-gov-west-1" : "us-east-1",
  ),
  ManagedBy: fixed("wardensec", "The release names the managing tool."),
  SpokeRoleName: fixed("wardensec-spoke", "Watched account are created with this one name by the release."),
  // the member, spoke and self-test templates' facts of the hub.
  HubClusterName: derived(["keeper:clusterName"], same),
  Hosting: estate("gate.hosting", z.enum(["eks", "ecs"])),
  StateBucketName: out("hub", "StateBucketName", z.string().regex(/^wardensec-state-[0-9]{12}-[a-z2-7]{8}$/)),
  VpceIds: out("hub", "VpceIds", Printable),
  ReconHubRegion: fixed(
    "",
    "A07 stages the global forwarder off. The gate derives its destination from signed hub consent.",
  ),
  RegionalAuditOptOut: fixed("", "Setup binds the approved Regional audit exclusions."),
  RegionalAuditRegions: fixed("", "Setup binds the approved Regional audit scope."),
  RegionalAuditOnly: fixed("no", "The member template retains its watched-account mode."),
  ReconEnabled: { from: "keeper", field: "reconEnabled", schema: z.enum(["no", "yes"]), fallback: "no" },
  ExportEventBridge: { from: "keeper", field: "exportEventBridge", schema: z.enum(["no", "yes"]), fallback: "no" },
  ExportSecurityHub: { from: "keeper", field: "exportSecurityHub", schema: z.enum(["no", "yes"]), fallback: "no" },
  // The flow-log templates' defaults.
  FlowLogAccount: fixed("", "The delivery prefix names the account the flow-log stack is launched in."),
  StartDay: fixed("2026/01/01", "The projection's first day; a day before the first object costs nothing."),
  LauncherArn: fixed(
    null,
    "Typed by whoever launches the flow-log stack by hand (runbooks/R-flowlogs.md); the install service never applies that stack.",
  ),
  HubRoleArn: out(
    "hub",
    "HubRoleArn",
    z.string().regex(/^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role\/Wardensec-Hub-ReadOnly$/),
  ),
  // The organisation stack's StackSet caller: the management account runs it as SELF; a delegated StackSets
  // administrator changes it on the stack's own form, never through the gate.
  CallAs: fixed("SELF", "The organization stack runs in the management account."),
  MemberRegions: fixed(null, "The administrator names them on the organization stack's own form."),
  ExistingResourcePolicy: fixed(null, "The administrator answers it on the organization stack's own form."),
  HubGuards: fixed("attached", "Only the administrator lifts them, during a removal."),
  // The organisation's door: closed. Only `warden org --admin-door`, run in the management account, opens it, for two
  // hours; the gate never sets it.
  AdminDoorUntil: fixed(
    "1970-01-01T00:00:00Z",
    "The time-boxed administrator access is closed unless its administrator opens it.",
  ),
  // The release store's way out: no. Only warden uninstall of an install that never reached genesis sets yes, as
  // Wardensec-Deploy on CloudFormation directly; the gate never sets it.
  Retiring: fixed(
    "no",
    "The release store keeps its repositories on delete unless an install that never reached the first signature is removed.",
  ),
  // The hourly check is always on the due list (values log.suspended is fixed false), so its own dead-man always stands.
  LogProfile: fixed("true", "The hourly check always runs, so an hourly check that stops pages on its own dead-man."),
  SilenceCountsFrom: fixed(
    null,
    "The install service records the hub's start when it creates the stack and keeps the value on updates.",
  ),
  DeadmanEvaluationPeriods: derived(["values:scan.schedule"], ([cron]) => deadmanPeriods(String(cron)), PeriodCount),
  CoverageEvaluationPeriods: derived(["values:scan.schedule"], ([cron]) => coveragePeriods(String(cron)), PeriodCount),
  DnsAlarmsPage: derived(
    ["estate:ec2.sourcePrefixWardenOnly", "keeper?:dnsAlarmsPage"],
    ([only, override]) => {
      if (override === "false") return "false";
      return only === true ? "true" : only === false ? "false" : undefined;
    },
    z.enum(["true", "false"]),
  ),
  // The Defend stack: the enclave, peered to the resident cluster's control-plane subnets and nothing else.
  HubVpcId: estate("eks.vpcId"),
  EnclaveCidr: fixed(
    "10.255.0.0/24",
    "The isolated network is a network nothing else uses, and this /24 is one a cluster VPC rarely routes; the peering connection refuses an overlap.",
  ),
  ...Object.fromEntries(
    [1, 2, 3, 4].flatMap((n) => [
      [
        `ClusterSubnetCidr${n}`,
        derived(
          ["estate:eks.controlPlaneSubnetCidrs"],
          ([l]) => (Array.isArray(l) ? (l[n - 1] ?? "") : undefined),
          cidrOrEmpty(n),
        ),
      ],
      [
        `ClusterRouteTable${n}`,
        derived(
          ["estate:ec2.controlPlaneRouteTableIds"],
          ([l]) => (Array.isArray(l) ? (l[n - 1] ?? "") : undefined),
          routeTableOrEmpty(n),
        ),
      ],
    ]),
  ),
  StateBucket: out("hub", "StateBucketName", Printable),
  AuthorityBucket: out("hub", "AuthorityBucketName", Printable),
  // The verifier: Lambda's CodeSha256 is the base64 digest of the SIGNED zip, which differs from the release's own
  // digest; the signing step checks the release digest before it signs.
  DeploymentStage: fixed("active", "The preparation approval explicitly selects the inactive network phase."),
  VerifierSignedVersion: estate("gate.verifierSignedVersion", Printable),
  FenceWriterSignedVersion: estate(
    "gate.fenceWriterSignedVersion",
    z.string().regex(S3_OBJECT_VERSION_PATTERN).refine(isPinnedS3Version),
  ),
  VerifierCodeSha256: estate("gate.verifierSignedSha256", z.string().regex(/^[A-Za-z0-9+/]{43}=$/)),
  CodeSigningConfigArn: out("hub", "CodeSigningConfigArn", Printable),
  SignedCodeBucket: out("hub", "SignedCodeBucketName", Printable),
  VerifierSignedKey: estate(
    "gate.verifierSignedKey",
    z.string().regex(/^signed\/wardensec-verifier\/[0-9a-f]{64}\/[A-Za-z0-9._-]{1,128}$/),
  ),
  // the signer (A10) and the fence writer run signed zips too: each version is pinned to its SIGNED zip's digest, and
  // the fence writer's own code signing config trusts the hub's profile version.
  SignerSignedKey: estate(
    "gate.signerSignedKey",
    z.string().regex(/^signed\/wardensec-signer\/[0-9a-f]{64}\/[A-Za-z0-9._-]{1,128}$/),
  ),
  SignerCodeSha256: estate("gate.signerSignedSha256", z.string().regex(/^[A-Za-z0-9+/]{43}=$/)),
  MemberExecutionRoleName: fixed(
    "",
    "Member enrollment supplies its own execution role as a StackSet instance override.",
  ),
  FencePolicyArn: fixed("", "Member enrollment supplies its retained fence policy as a StackSet instance override."),
  FenceWriterSignedKey: estate(
    "gate.fenceWriterSignedKey",
    // Earlier adopted templates still read the original signing job key.
    z
      .string()
      .regex(/^(?:member-code\/[0-9a-f]{64}|signed\/wardensec-fence-writer\/[0-9a-f]{64}\/[A-Za-z0-9._-]{1,128})$/),
  ),
  FenceWriterCodeSha256: estate("gate.fenceWriterSignedSha256", z.string().regex(/^[A-Za-z0-9+/]{43}=$/)),
  SigningProfileVersionArn: estate(
    "gate.signingProfileVersionArn",
    z
      .string()
      .regex(/^arn:aws[a-z-]*:signer:[a-z0-9-]+:[0-9]{12}:\/signing-profiles\/[a-zA-Z0-9_]{2,64}\/[a-zA-Z0-9]{10}$/),
  ),
  BlockSets: estate("authority.blockSets", z.enum(["yes", "no"])),
  DefendAccounts: estate("authority.defendAccounts", z.array(z.string().regex(/^[0-9]{12}$/))),
  ProtectedPrincipals: estate(
    "authority.protectedPrincipals",
    z.array(z.string().regex(/^arn:aws(-[a-z]+)*:iam::[0-9]{12}:(role|user)\/[A-Za-z0-9_+=,.@/-]{1,512}$/)).max(64),
  ),
  VerifierRuntimeVersionArn: estate(
    "lambda.verifierRuntimeVersionArn",
    z.string().regex(/^arn:aws[a-z-]*:lambda:[a-z0-9-]+::runtime:[0-9a-f]{64}$/),
  ),
  GenesisSha256: estate("authority.genesisSha256", z.string().regex(/^[0-9a-f]{64}$/)),
  SigningHost: zoneDerived("sign"),
  ReserveConcurrency: derived(
    ["estate:lambda.unreservedConcurrency"],
    // "yes" reserves 1, and Lambda allows a reservation only while 100 or more stay unreserved.
    ([n]) => (typeof n === "number" ? (n >= 101 ? "yes" : "no") : undefined),
    z.enum(["yes", "no"]),
  ),
  // The Defend spoke and per-cluster stacks.
  HubAccountId: derived(["estate:gate.accountId"], same, z.string().regex(/^[0-9]{12}$/)),
  HubRegion: derived(["estate:gate.region"], same, z.string().regex(/^[a-z]{2}(-[a-z]+)+-[0-9]$/)),
  DefendEip: estate("cloudformation.defendEip", z.string().regex(new RegExp(`^${IPV4}$`))),
  DefendStsVpce: estate("cloudformation.defendStsVpce", z.string().regex(/^vpce-[0-9a-f]{8,17}$/)),
  DefendS3Vpce: estate("cloudformation.defendS3Vpce", z.string().regex(/^vpce-[0-9a-f]{8,17}$/)),
  // the pinned model ARNs the agent invoke role may call, from the model choice check informs and the keepers sign
  // (`llm.enabled`, `agents.models`, `agents.allow_global_profile`): an inference profile's ARN in the home region with
  // the foundation-model ARNs it routes to (no region for a global profile), or an on-demand model's own ARN
  // (src/gate/derived/agent-models.ts). Empty turns the agents' role and endpoint off.
  AgentModelArns: estate(
    "authority.agentModelArns",
    z
      .array(
        z
          .string()
          .regex(
            /^arn:aws(-[a-z]+)*:bedrock:(?:(?:[a-z]{2}(-[a-z]+)+-[0-9])?::foundation-model|[a-z]{2}(-[a-z]+)+-[0-9]:[0-9]{12}:inference-profile)\/[A-Za-z0-9._:-]{1,128}$/,
          ),
      )
      .max(32),
  ),
  // the foundation-model ARNs a chosen profile routes to that no role calls on demand, in every destination region (a
  // global profile's with no region too), from the same signed choice. Empty when no role uses a profile.
  AgentRoutedModelArns: estate(
    "authority.agentRoutedModelArns",
    z
      .array(
        z
          .string()
          .regex(/^arn:aws(-[a-z]+)*:bedrock:(?:[a-z]{2}(-[a-z]+)+-[0-9])?::foundation-model\/[A-Za-z0-9._:-]{1,128}$/),
      )
      .max(32),
  ),
  // One coherent read of the lane grants derived by the install gate from the effective signed target map.
  ...Object.fromEntries(
    LANES.flatMap((lane) =>
      SIGNED_MODEL_FIELDS.map((field) => {
        const name = modelLaneParam(lane, field);
        return [name, fromFields("authority.modelLaneParameters", name, z.string())];
      }),
    ),
  ),
  // The ECS stack (wardensec-ecs.yaml). Workload is the step's: A05e alone plans the network with off.
  Workload: fixed(
    "on",
    "Every plan of the ECS stack after its first runs the tasks: only A05e, before the console endpoint exists, fixes off.",
  ),
  ApprovedEksNetwork: estate("setup.approvedNetwork", z.string()),
  ApprovedEksVpcId: fromFields(
    "setup.deployNetworkInputs",
    "ApprovedEksVpcId",
    z.string().regex(/^vpc-[0-9a-f]{8,17}$/),
  ),
  ApprovedEksSecurityGroupId: fromFields(
    "setup.deployNetworkInputs",
    "ApprovedEksSecurityGroupId",
    z.string().regex(/^sg-[0-9a-f]{8,17}$/),
  ),
  ...Object.fromEntries(networkSlots.map((slot) => [slot, fromFields("setup.deployNetworkInputs", slot, z.string())])),
  DefendProduct: out("base", "DefendProduct", z.enum(["watch", "defend"])),
  SbomSourceAccount: outOr("base", "SbomSourceAccount", z.string().regex(/^$|^[0-9]{12}$/), ""),
  ConfirmKeyArn: estate(
    "setup.defendConfirmationKey",
    z.string().regex(/^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key\/[a-f0-9-]{36}$/),
  ),
  EdgeTraffic: fromFields("gate.edgeLifecycle", "EdgeTraffic", z.enum(["pending", "active"])),
  EdgeGeneration: fromFields("gate.edgeLifecycle", "EdgeGeneration", z.string().regex(/^[1-9][0-9]{0,11}$/)),
  EdgeDeletionProtection: fromFields("gate.edgeLifecycle", "EdgeDeletionProtection", z.enum(["on", "off"])),
  OwnVpcId: out("base", "OwnVpcId", z.string().regex(/^(?:vpc-[0-9a-f]{8,17})?$/)),
  ApprovedPublicZoneId: out("base", "ApprovedPublicZoneId", z.string().regex(/^(?:Z[A-Z0-9]+)?$/)),
  ApprovedTrailLogGroupArn: out("base", "ApprovedTrailLogGroupArn", z.string()),
  ApprovedEksAuditLogGroupArn: out("base", "ApprovedEksAuditLogGroupArn", z.string()),
  ExistingPublicZoneId: out("base", "ExistingPublicZoneId", z.string()),
  PublicZoneName: out("base", "PublicZoneName", z.string()),
  LedgerLogGroup: derived(["output:base.InstallId"], ([id]) => `/wardensec/ledger/${id}`),
  EdgeUserPoolId: out("base", "EdgeUserPoolId", z.string().regex(/^[a-z0-9-]+_[A-Za-z0-9]+$/)),
  EdgeUserPoolArn: out(
    "base",
    "EdgeUserPoolArn",
    z.string().regex(/^arn:aws:cognito-idp:[a-z0-9-]+:[0-9]{12}:userpool\/[a-z0-9-]+_[A-Za-z0-9]+$/),
  ),
  EdgeClientId: out("base", "EdgeClientId", z.string().regex(/^[a-z0-9]{1,128}$/)),
  EdgeDomain: out("base", "EdgeDomain", z.string().regex(/^wardensec-edge-[a-z2-7]{8}$/)),
  FirstOperatorDisplayName: fixed("", "Optional display name for the initial owner account; empty by default."),
  ConsoleIngressCidrs: {
    from: "keeper",
    field: "consoleIngressCidrs",
    schema: z.string().refine(isConsoleIngressCidrs),
    fallback: "0.0.0.0/0",
  },
  SignerIngressCidrs: {
    from: "keeper",
    field: "signerIngressCidrs",
    schema: z.string().refine(isSignerIngressCidrs),
    fallback: "",
  },
  EdgeWebAclArn: out(
    "base-sign-in",
    "EdgeWebAclArn",
    z.string().regex(/^arn:aws:wafv2:[a-z0-9-]+:[0-9]{12}:regional\/webacl\/wardensec-edge\/[0-9a-f-]{36}$/),
  ),
  SecretsKeyArn: out(
    "base",
    "SecretsKeyArn",
    z.string().regex(/^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key\/[a-f0-9-]{36}$/),
  ),
  SbomKeyArn: outOr(
    "base",
    "SbomKeyArn",
    z.string().regex(/^$|^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key\/[a-f0-9-]{36}$/),
    "",
  ),
  AuditorIamUser: derived(["keeper:installerTrust", "keeper:installerPrincipals"], ([trust, principals]) =>
    trust === "iam-user-mfa" ? principals : "",
  ),
  LogsKeyArn: out(
    "base-sign-in",
    "LogsKeyArn",
    z.string().regex(/^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key\/[a-f0-9-]{36}$/),
  ),
  LedgerKeyArn: out("base", "LedgerKeyArn", z.string().regex(/^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key\/[a-f0-9-]{36}$/)),
  Vpc: out("base", "OwnVpcId", z.string().regex(/^vpc-[0-9a-f]{8,17}$/)),
  ZoneA: estate("ec2.ecsZoneA", z.string().regex(/^[a-z0-9]+-az[1-9][0-9]*$/)),
  ZoneB: estate("ec2.ecsZoneB", z.string().regex(/^[a-z0-9]+-az[1-9][0-9]*$/)),
  ImageDigest: ecsTask("ImageDigest", z.string().regex(/^sha256:[0-9a-f]{64}$/)),
  ConsoleTargetGroupArn: ecsTask(
    "ConsoleTargetGroupArn",
    z
      .string()
      .regex(
        /^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:targetgroup\/wardensec-edge-con\/[0-9a-f]{16}$/,
      ),
  ),
  ConfigSha256: ecsTask("ConfigSha256", Hex64),
  ConfigVersion: ecsTask("ConfigVersion", ObjectVersion),
  LogConfigSha256: ecsTask("LogConfigSha256", Hex64),
  LogConfigVersion: ecsTask("LogConfigVersion", ObjectVersion),
  EgressConfigSha256: ecsTask("EgressConfigSha256", Hex64),
  EgressConfigVersion: ecsTask("EgressConfigVersion", ObjectVersion),
  PushStagedSecretArn: ecsTask(
    "PushStagedSecretArn",
    z
      .string()
      .regex(/^arn:aws:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:wardensec\/[a-z2-7]{8}\/push-staged-[A-Za-z0-9]{6}$/),
  ),
  EgressConfigSha16: ecsTask("EgressConfigSha16", z.string().regex(/^[0-9a-f]{16}$/)),
  FounderEmail: ecsTask(
    "FounderEmail",
    z.string().regex(/^(?:[^\s@<>"A-Z]{1,64}@[a-z0-9.-]{1,253}\.[a-z]{2,63}|\{[ -~]{1,4094}\})$/),
  ),
  ReleaseVersion: ecsTask("ReleaseVersion", z.string().regex(/^[0-9]+[.][0-9]+[.][0-9]+(-[0-9A-Za-z.-]+)?$/)),
  ReleaseSeq: ecsTask("ReleaseSeq", z.string().regex(/^[1-9][0-9]{0,9}$/)),
  InstallParams: ecsTask("InstallParams", z.string().regex(/^(?:\[[ -~]{0,4094}\]|\{[ -~]{1,4094}\})$/)),
  LogSuspended: ecsTask("LogSuspended", z.enum(["true", "false"])),
  EstateEgressCidrs: estate("ec2.estateEgressCidrs", z.array(z.string().regex(new RegExp(`^${IPV4}/32$`))).max(50)),
  VerifierSecurityGroupId: estate(
    "cloudformation.defendVerifierSecurityGroupId",
    z.string().regex(/^(|sg-[0-9a-f]{8,17})$/),
  ),
};
// ---- resolution ----

/** A value, or why not: a reason, or null when it waits on another value whose reason is already named. */
export type Got = { ok: true; value: unknown } | { ok: false; reason: string | null };
const missing = (what: string): Got => ({ ok: false, reason: notRead(what).notRead });

export class Resolver {
  private readonly memo = new Map<string, Got | "busy">();
  constructor(
    private readonly env: ValueEnv,
    private readonly values: Readonly<Record<string, ValueSource>> = CORE_VALUE_SOURCES,
  ) {}

  /** A chart value by path, resolved once. */
  value(path: string): Got {
    const m = this.memo.get(path);
    if (m === "busy") return { ok: false, reason: null };
    if (m !== undefined) return m;
    const s = this.values[path];
    if (s === undefined) return { ok: false, reason: null };
    this.memo.set(path, "busy");
    const got = this.source(path, s);
    this.memo.set(path, got);
    return got;
  }

  input(input: Input): Got {
    const at = input.indexOf(":");
    const kind = input.slice(0, at);
    const name = input.slice(at + 1);
    const env = this.env;
    switch (kind) {
      case "values":
        return this.value(name);
      case "output": {
        const dot = name.indexOf(".");
        const stack = name.slice(0, dot) as OutputStack;
        const key = name.slice(dot + 1);
        const v = env.outputs[stack]?.[key];
        return v === undefined ? missing(`output ${stack} ${key}`) : { ok: true, value: v };
      }
      case "estate": {
        const read = name as EstateRead;
        if (read === "gate.region") return { ok: true, value: env.context.region };
        if (read === "gate.hosting") return { ok: true, value: env.context.hosting ?? "eks" };
        if (read === "gate.accountId") return { ok: true, value: env.context.accountId };
        const r = env.estate[read];
        if (r === undefined) return missing(read);
        return r.ok ? { ok: true, value: r.value } : { ok: false, reason: r.notRead };
      }
      case "release": {
        const v = env.release[name as ReleaseLineKey];
        return v === undefined ? missing(`release ${name}`) : { ok: true, value: v };
      }
      case "keeper": {
        const v = env.keeper[name as KeeperChoice];
        return v === undefined ? missing(`approver choice ${name}`) : { ok: true, value: v };
      }
      case "keeper?": {
        return { ok: true, value: env.keeper[name as keyof ValueEnv["keeper"]] ?? null };
      }
      case "params":
        return env.params === undefined
          ? missing(env.paramsUnread ?? "install parameters: the install service planned none for any stack")
          : { ok: true, value: env.params };
      default: {
        const v = env.docs[name as GateDoc];
        return v === undefined ? missing(`gate document ${name}`) : { ok: true, value: v };
      }
    }
  }

  /** One source; its value parsed by its own schema, or `refused: <path>`. */
  source(path: string, s: ValueSource): Got {
    let raw: Got;
    switch (s.from) {
      case "fixed":
        return { ok: true, value: s.value };
      case "output": {
        const got = this.input(`output:${s.stack}.${s.key}`);
        if (!got.ok && s.absent !== undefined && this.env.outputs[s.stack] !== undefined) {
          raw = { ok: true, value: s.absent };
          break;
        }
        raw = got.ok && s.parse !== undefined ? { ok: true, value: s.parse(String(got.value), this.env.context) } : got;
        break;
      }
      case "estate":
        raw = this.input(`estate:${s.read}`);
        break;
      case "release":
        raw = this.input(`release:${s.line}`);
        break;
      case "keeper":
        raw = this.input(`keeper:${s.field}`);
        if (!raw.ok && s.fallback !== undefined) raw = { ok: true, value: s.fallback };
        break;
      case "derived": {
        const got = s.inputs.map((i) => this.input(i));
        const failed = got.find((g) => !g.ok);
        raw = failed ?? {
          ok: true,
          value: s.fn(
            got.map((g) => (g.ok ? g.value : undefined)),
            this.env.context,
          ),
        };
        break;
      }
    }
    if (!raw.ok) return raw;
    const parsed = s.schema.safeParse(raw.value);
    return parsed.success ? { ok: true, value: parsed.data } : { ok: false, reason: `refused: ${path}` };
  }
}

/** One template parameter from its source (the class and consent rules that use it are slice). */
export function resolveParam(name: string, env: ValueEnv): Read<unknown> | { ok: false; refused: string } {
  const s = TEMPLATE_PARAM_SOURCES[name];
  if (s === undefined) return { ok: false, refused: `refused: ${/^[A-Za-z0-9]{1,64}$/.test(name) ? name : "<name>"}` };
  // Only ECS has a dedicated network stack. Never substitute an empty value for an unread ECS output.
  if (s.from === "output" && s.stack === "runtime" && env.context.hosting !== "ecs") return { ok: true, value: "" };
  const got = new Resolver(env).source(name, s);
  if (got.ok) return { ok: true, value: got.value };
  return got.reason?.startsWith("refused: ")
    ? { ok: false, refused: got.reason }
    : { ok: false, notRead: got.reason ?? notRead("parameter input").notRead };
}

/** The release lines values read, from the verified release.txt and the verified bundle files. */
export function releaseLines(
  text: ReleaseText,
  bundle: Readonly<Record<string, string>>,
  releaseSha256?: string,
): Record<ReleaseLineKey, unknown> {
  const file = (name: string) => text.files.find((f) => f.name === name)?.sha256;
  return {
    release: text.release,
    "image index": text.image.index,
    "min launcher": text.min_launcher,
    "file wardensec-gate.zip": file("wardensec-gate.zip"),
    "file wardensec-applier.zip": file("wardensec-applier.zip"),
    "file wardensec-gate.yaml": file("wardensec-gate.yaml"),
    "file capabilities.json": file("capabilities.json"),
    "file wardensec-verifier.zip": file("wardensec-verifier.zip"),
    "file wardensec-fence-writer.zip": file("wardensec-fence-writer.zip"),
    "file authority-kernel.js": file("authority-kernel.js"),
    "release sha256": releaseSha256,
    "release seq": text.seq,
    bundle,
  };
}
