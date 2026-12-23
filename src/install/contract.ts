import { albKeyHost, cognitoIssuerUrl } from "../console/alb.js";
import { consoleTargetName } from "../model/console-target.js";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import type { Sev } from "../model/primitives.js";
import { PSL_FILE } from "../model/psl.js";

// The install's shared names (as amended by the owner's decisions): the stacks, their parameters and outputs; edge
// resource names within AWS limits; release files and Lambda bundles; the responder's environment; the helper roles'
// actions; the values keys the Connect tool may write; the scanner's edge self codes; the checklist rows.

export const WHERE_DNS_LIVES = ["elsewhere", "route53-here"] as const;
export type WhereDnsLives = (typeof WHERE_DNS_LIVES)[number];
export const YES_NO = ["yes", "no"] as const;
export const PASSKEY_SIGN_IN = ["off", "on"] as const;
export const CONSOLE_PROVIDERS = ["alb-cognito"] as const;
// The only value SigningHostnameChange accepts: every recorded decision is signed for the old address.
export const SIGNING_HOSTNAME_CHANGE_PHRASE = "discard-every-decision";
export const SESSION_HOURS = [
  "1",
  "2",
  "3",
  "4",
  "5",
  "6",
  "7",
  "8",
  "9",
  "10",
  "11",
  "12",
  "13",
  "14",
  "15",
  "16",
  "17",
  "18",
  "19",
  "20",
  "21",
  "22",
  "23",
  "24",
] as const;

// One install per estate: every stack name is a constant, with no function form,
// because there is nothing left to choose per install.
export const STACK_NAMES = {
  base: "wardensec-base",
  gate: "wardensec-gate",
  hub: "wardensec-hub",
  hubGlobal: "wardensec-hub-global",
  cluster: "wardensec-cluster",
  // Warden on ECS (Fargate), in the cluster stack's place: its own network, cluster and roles (act A05e,
  // Workload=off), then its tasks (act A11e, Workload=on). An EKS install never makes it.
  runtime: "wardensec-ecs",
  address: "wardensec-address",
  edge: "wardensec-edge",
  org: "wardensec-org",
  // Defend's hub stack, submitted by act A17. "Off" is this stack not existing.
  defend: "wardensec-defend",
  memberDefend: "wardensec-member-defend",
} as const;

/**
 * The deploy role's managed policies, beside wardensec-base and the AWS administrator's like it: A02's bootstrap tree
 * creates and updates it, the administrator deletes it. Not a STACK_NAMES key, so the gate has no stack key for it.
 */
export const SIGN_IN_STACK = "wardensec-base-sign-in";
export const BOUNDARIES_STACK = "wardensec-boundaries";
export const NETWORK_DOCUMENTS = 6;
export const networkSlot = (n: number) => `ApprovedEksNetwork${n}`;
export const networkSlots = Array.from({ length: NETWORK_DOCUMENTS }, (_, i) => networkSlot(i + 1));
export const networkInputs = ["ApprovedEksVpcId", "ApprovedEksSecurityGroupId", ...networkSlots] as const;

export const BASE_DEPLOY_STACK = "wardensec-base-deploy";
export const RELEASE_FOUNDATION_STACK = "wardensec-release-foundation";
export const APPLIER_STACK = "wardensec-applier";
export const DEPLOYMENT_BUCKET_SUB = `wardensec-templates-\${AWS::AccountId}-\${AWS::Region}-\${InstallId}`;

export const GATE_CHANGE_SET_PREFIX = "wd-gate-";

export function administratorBaseStack(name: string): boolean {
  return (
    name === STACK_NAMES.base ||
    name === BASE_DEPLOY_STACK ||
    name === SIGN_IN_STACK ||
    name === BOUNDARIES_STACK ||
    name === RELEASE_FOUNDATION_STACK
  );
}

/**
 * The release store (bucket and repositories), apart from the base so the base stays the administrator's own stack: A02
 * creates and seals it as Wardensec-Deploy inside a deploy window, and the uninstall deletes it as that role, after the
 * gate and before the deploy role's policies. Not a STACK_NAMES key: the gate never plans it. Its names are
 * fixed by InstallId, so the base's outputs say them.
 */
export const RELEASE_STACK = "wardensec-release";

export interface ParameterSpec {
  readonly name: string;
  readonly type: "String" | "Number" | "CommaDelimitedList";
  readonly default?: string;
  readonly allowed?: readonly string[];
  readonly pattern?: string;
  // A NoEcho parameter is never prefilled by a link (src/install/urls.ts).
  readonly noEcho?: true;
  // A parameter the launch must ASK a human for, and that no link Warden builds may carry. quickCreateUrl refuses
  // one rather than dropping it quietly, so a caller that believes it prefilled the value finds out where the mistake
  // is.
  readonly typed?: true;
}

// Act A08: the product zone and nothing else, tagged with the install it belongs to.
export const ADDRESS_PARAMETERS = [
  { name: "InstallId", type: "String", pattern: INSTALL_ID_PATTERN.source },
  { name: "WhereDnsLives", type: "String", allowed: WHERE_DNS_LIVES },
  { name: "ZoneName", type: "String" },
  { name: "ExistingZoneId", type: "String", default: "" },
] as const satisfies readonly ParameterSpec[];
export type AddressParameterName = (typeof ADDRESS_PARAMETERS)[number]["name"];

// The numbered three are the operator's instructions; ZoneId is what the edge act writes into.
export const ADDRESS_OUTPUTS = ["1NextStep", "2NameServers", "3RecordTable", "ZoneId", "InstallId"] as const;
export type AddressOutputName = (typeof ADDRESS_OUTPUTS)[number];

// Act A10. Everything but FirstOperatorEmail is filled in by `warden setup` or has a default.
export const EDGE_SWITCHED_RULES: readonly string[] = [
  "SignedOutRule",
  "ConsoleSignInRestartRule",
  "SignInHelpRule",
  "ConsoleRule",
];

export const EDGE_PARAMETERS = [
  { name: "DeployRoleSuffix", type: "String", default: "", allowed: ["", "V2"] },
  { name: "EdgeUserPoolId", type: "String" },
  { name: "EdgeUserPoolArn", type: "String" },
  { name: "EdgeClientId", type: "String" },
  { name: "EdgeDomain", type: "String" },
  { name: "EdgeWebAclArn", type: "String" },
  { name: "ConsoleTargetNaming", type: "String", default: "legacy", allowed: ["legacy", "install"] },
  { name: "InstallId", type: "String", pattern: INSTALL_ID_PATTERN.source },
  { name: "ZoneName", type: "String" },
  { name: "ZoneId", type: "String" },
  // Read by `warden setup` from the zone itself; no launch helper reads them.
  { name: "ZoneNameServers", type: "CommaDelimitedList" },
  { name: "WhereDnsLives", type: "String", allowed: WHERE_DNS_LIVES },
  { name: "ConsoleHostname", type: "String" },
  { name: "SigningHostname", type: "String" },
  { name: "ClusterName", type: "String" },
  { name: "VpcId", type: "String" },
  { name: "AdministratorAlbSecurityGroupId", type: "String", default: "" },
  { name: "AdministratorConsoleSecurityGroupId", type: "String", default: "" },
  { name: "ClusterSecurityGroupId", type: "String" },
  { name: "EdgeSubnetCidrs", type: "CommaDelimitedList" },
  { name: "EdgeAvailabilityZones", type: "CommaDelimitedList" },
  { name: "InternetGatewayId", type: "String" },
  { name: "ControllerRoleArn", type: "String" },
  { name: "ControllerServiceAccount", type: "String" },
  { name: "PagerTopicArn", type: "String" },
  { name: "ReleaseBucket", type: "String" },
  { name: "Release", type: "String" },
  // The signer function's code: the S3 object version of releases/<Release>/wardensec-signer.zip.
  { name: "SignerCodeVersion", type: "String" },
  // the hub's code signing config and signed-code bucket, and the signer zip as this account's own signing profile
  // signed it: its key and its digest in Lambda's base64 form.
  { name: "CodeSigningConfigArn", type: "String" },
  { name: "SignedCodeBucket", type: "String" },
  { name: "SignerSignedKey", type: "String" },
  { name: "SignerCodeSha256", type: "String" },
  { name: "ReviewedCapabilities", type: "String" },
  // No default, and typed: CloudFormation refuses an empty or malformed value at the form, and nothing Warden
  // builds may fill it in on the operator's behalf.
  { name: "FirstOperatorEmail", type: "String", typed: true },
  { name: "AlertEmail", type: "String", default: "" },
  { name: "ConsoleIngressCidrs", type: "String", default: "0.0.0.0/0" },
  { name: "SignerIngressCidrs", type: "String", default: "" },
  { name: "EdgeEnabled", type: "String", default: "yes", allowed: YES_NO },
  { name: "SigningHostnameChange", type: "String", default: "", allowed: ["", SIGNING_HOSTNAME_CHANGE_PHRASE] },
  { name: "ControllerDenyWaiver", type: "String", default: "" },
  { name: "EdgeTraffic", type: "String", default: "active", allowed: ["active", "pending"] as const },
  { name: "EdgeDeletionProtection", type: "String", default: "off", allowed: ["off", "on"] as const },
  { name: "EdgeGeneration", type: "String", default: "1", pattern: "^[1-9][0-9]{0,11}$" },
  { name: "SessionHours", type: "Number", default: "8", allowed: SESSION_HOURS },
  // On by default on new installs: passkey sign-in with password and TOTP kept for fallback and recovery.
  { name: "PasskeySignIn", type: "String", default: "on", allowed: PASSKEY_SIGN_IN },
  { name: "FirstOperatorDisplayName", type: "String", default: "" },
  // Where this install's copy of the repository lives, so every checklist row can link the INSTALL step it names and
  // the Connect workflow it asks for. Empty is honest: the rows then name the step without a link.
  { name: "RepositoryUrl", type: "String", default: "" },
] as const satisfies readonly ParameterSpec[];
export type EdgeParameterName = (typeof EDGE_PARAMETERS)[number]["name"];

export const EDGE_OUTPUTS = [
  "ConsoleTargetNaming",
  "1OpenWardensec",
  // where the door's temporary password went, how long it lasts, and how to get a new one.
  "2YourFirstSignIn",
  "3WhatIsExposed",
  "4PermissionsAdded",
  "ValuesForRender",
  "AlbArn",
  "AlbSecurityGroupId",
  "ConsoleTargetGroupArn",
  "SignerTargetGroupArn",
  "UserPoolId",
  "UserPoolClientId",
  "CognitoIssuer",
  "CognitoDomain",
  "EdgeSubnetCidrs",
  "ZoneNameServers",
  // The topic the edge's own watchers publish to: the hub's pager when Launch 1 found one, else this stack's own.
  "AlertTopicArn",
  "ControllerDenyStatement",
] as const;
export type EdgeOutputName = (typeof EDGE_OUTPUTS)[number];

export const SILENCE_COUNTS_FROM = "SilenceCountsFrom";

export const HUB_PARAMETERS_ADDED = [
  { name: "ReviewedCapabilities", type: "String", default: "" },
  // Governs the pager action of the two DNS rate alarms alone. They assume WardensecSourceAddressPrefix matches
  // Warden's lookups and nothing else; on a shared cluster it often cannot, because pods resolve through CoreDNS
  // and the Resolver logs CoreDNS's address.
  { name: "DnsAlarmsPage", type: "String", default: "true", allowed: ["true", "false"] },
] as const satisfies readonly ParameterSpec[];

// wardensec-hub.yaml's parameters with no default: every one of these is a blank box on the hub's launch page, and a
// blank box is where an install stops.
export const HUB_REQUIRED_PARAMETERS = [
  "ManagementAccount",
  "LedgerKeyArn",
  "InstallId",
  "ClusterName",
  "TrailLogGroupName",
  "ClusterAuditLogGroup",
  // OrgId is not here: it defaults to "", a single account with no organization.
  // AnalystRoleName and OperatorRoleName are not here either: each defaults to "", naming no role.
  "OidcProviderArn",
  "OidcIssuerHost",
  "VpcId",
  "EndpointSubnetIds",
  "RouteTableIds",
  "EndpointIngressCidr",
  "NatEgressCidrs",
  "SecretsKeyArn",
  "WardensecSourceAddressPrefix",
] as const;
export type HubRequiredParameter = (typeof HUB_REQUIRED_PARAMETERS)[number];

// The hub parameters the setup responder may put in a launch link, in the template's own order so the review page reads
// top to bottom.
export const HUB_LAUNCH_PARAMETERS = [
  "ManagementAccount",
  // The edge stack's own InstallId: the front door was launched before the hub, and carried the id here.
  "LedgerKeyArn",
  "InstallId",
  "ClusterName",
  "OrgId",
  "AnalystRoleName",
  "AuditorRoleName",
  "OperatorRoleName",
  "OidcProviderArn",
  "OidcIssuerHost",
  "VpcId",
  "EndpointSubnetIds",
  "RouteTableIds",
  "EndpointIngressCidr",
  "NatEgressCidrs",
  "SecretsKeyArn",
  "ConsoleEnabled",
  "ReviewedCapabilities",
] as const;
export type HubLaunchParameter = (typeof HUB_LAUNCH_PARAMETERS)[number];

// A quick-create link needs only each parameter's name (and that it is not NoEcho), which is why this stands in for the
// hub template's full specification.
export const HUB_LAUNCH_SPEC: readonly ParameterSpec[] = HUB_LAUNCH_PARAMETERS.map((name) => ({
  name,
  type: "String",
}));

export const HUB_GLOBAL_PARAMETERS_ADDED = [
  // The product zones W6 watches; empty until an edge exists.
  { name: "EdgeZoneIds", type: "CommaDelimitedList", default: "" },
] as const satisfies readonly ParameterSpec[];

// AWS name limits the edge names live within.
export const EDGE_NAME_LIMITS = {
  alb: 32,
  targetGroup: 32,
  securityGroup: 255,
  role: 64,
  function: 64,
  userPool: 128,
  webAcl: 128,
  logGroup: 512,
  secret: 512,
  cognitoDomainPrefix: 63,
  bucket: 63,
} as const;

// One install per estate: the front door's names are fixed.
export const EDGE_NAME_PREFIX = "wardensec-";
export const EDGE_NAME = `${EDGE_NAME_PREFIX}edge`;

// The EKS add-on that turns a Pod Identity association into credentials a pod can read. Named once: the cluster act
// creates it, the cluster act's pre-flight refuses a parameter that disagrees with the estate about it, the setup
// resolver reads whether it is there, and R9 checks it is ACTIVE.
export const POD_IDENTITY_ADDON = "eks-pod-identity-agent";

const ACCOUNT_PATTERN = /^[0-9]{12}$/;
const STACK_UUID_PATTERN = /^([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const STACK_ARN_PATTERN =
  /^arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/[A-Za-z][A-Za-z0-9-]{0,127}\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;

export interface EdgeNames {
  alb: string;
  targetGroups: { console: string; signer: string; install: string };
  securityGroups: { alb: string; install: string };
  roles: { address: string; edgeHelper: string; install: string };
  functions: { address: string; edgeHelper: string; install: string };
  userPool: string;
  webAcl: string;
  wafLogGroup: string;
  bootstrapSecret: string;
  cognitoDomainPrefix: string;
  edgeLogBucket: string;
}

export type EdgeNamesResult = { ok: true; names: EdgeNames } | { ok: false; reason: string };

// The UUID at the end of a CloudFormation stack id; null for anything else.
export function stackUuidOf(stackId: string): string | null {
  return STACK_ARN_PATTERN.exec(stackId)?.[1] ?? null;
}

export const edgeLogBucketName = (account: string, install: string): string =>
  `wardensec-edge-logs-${account}-${install}`;

export function edgeNames(
  account: string,
  stackUuid: string,
  installId: string,
  scopedTarget = false,
  generation = "1",
): EdgeNamesResult {
  if (!ACCOUNT_PATTERN.test(account)) return { ok: false, reason: "The account id must be 12 digits." };
  const uuid = STACK_UUID_PATTERN.exec(stackUuid);
  if (uuid === null || uuid[1] === undefined) {
    return { ok: false, reason: "The stack's UUID must be lower-case hex in the form 8-4-4-4-12." };
  }
  if (!INSTALL_ID_PATTERN.test(installId)) {
    return { ok: false, reason: "The InstallId must be eight characters of a-z and 2-7, the hub stack's own." };
  }
  if (!/^[1-9][0-9]{0,11}$/.test(generation))
    return { ok: false, reason: "The load balancer generation must be a positive decimal of at most twelve digits." };
  const alb = `wardensec-${installId}-e${generation}`;
  return {
    ok: true,
    names: {
      alb,
      targetGroups: {
        console: scopedTarget ? consoleTargetName(installId) : `${EDGE_NAME}-con`,
        signer: `${EDGE_NAME}-sgn`,
        install: `${EDGE_NAME}-ins`,
      },
      securityGroups: { alb: `${EDGE_NAME}-alb`, install: `${EDGE_NAME_PREFIX}install` },
      roles: {
        address: `${EDGE_NAME_PREFIX}address`,
        edgeHelper: `${EDGE_NAME_PREFIX}edge-helper`,
        install: `${EDGE_NAME_PREFIX}install`,
      },
      functions: {
        address: `${EDGE_NAME_PREFIX}address`,
        edgeHelper: `${EDGE_NAME_PREFIX}edge-helper`,
        install: `${EDGE_NAME_PREFIX}install`,
      },
      // Retained by the template, so it carries the install id like every name that outlives its stack.
      userPool: `${EDGE_NAME}-${installId}`,
      webAcl: EDGE_NAME,
      wafLogGroup: `aws-waf-logs-${EDGE_NAME}`,
      bootstrapSecret: `wardensec/${installId}/bootstrap-operator`,
      cognitoDomainPrefix: `${EDGE_NAME}-${installId}`,
      edgeLogBucket: edgeLogBucketName(account, installId),
    },
  };
}

// The load balancer's session cookies, one per host.
export const COOKIE_NAMES = { console: "WardensecConsoleAuth", signer: "WardensecSignerAuth" } as const;
export const ALB_COOKIE_SHARDS = 4;

export function albCookieShards(name: string): string[] {
  return Array.from({ length: ALB_COOKIE_SHARDS }, (_, i) => `${name}-${i}`);
}

// public-keys.auth.elb.<region>.amazonaws.com and https://cognito-idp.<region>.amazonaws.com/<poolId>, from the
// verifier itself so the console-proxy allowlist and the verifier cannot disagree.
export const ALB_KEY_HOST: (region: string) => string = albKeyHost;
export const cognitoIssuer: (region: string, poolId: string) => string = cognitoIssuerUrl;

// Each stocked at releaseObjectKey of its hash; zips also at releases/<Release>/ for the templates that pin a version.
export const RELEASE_FILES = [
  "wardensec-address.yaml",
  "wardensec-cluster.yaml",
  "wardensec-edge.yaml",
  "wardensec-hub.yaml",
  "wardensec-hub-global.yaml",
  "wardensec-defend.yaml",
  "wardensec-ecs.yaml",
  "wardensec-helper.zip",
  "wardensec-install.zip",
  "wardensec-signer.zip",
  "wardensec-verifier.zip",
  "capabilities.json",
  // The act catalogue (tools/acts.ts): every act card's words, hashed as capabilities.json is.
  "acts.json",
  "release.json",
  "SHA256SUMS",
] as const;
export type ReleaseFile = (typeof RELEASE_FILES)[number];
export const RELEASE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;

// Version IDs that can be carried unchanged in the gate's S3 and CloudFormation wire formats.
export const GATE_ZIP_VERSION_PATTERN = /^[!-~]{1,1024}$/;

export function isGateZipVersion(value: unknown): value is string {
  return typeof value === "string" && value !== "null" && GATE_ZIP_VERSION_PATTERN.test(value);
}

// An S3 object version id is an opaque URL-ready string, and AWS's own documented examples carry '+', '/' and '='
// (3/L4kqtJlcpXroDVBH40Nr8X8gdRQBpUMLUo).
export const S3_OBJECT_VERSION_PATTERN = /^[A-Za-z0-9._+/=@~-]{1,1024}$/;

/** An immutable S3 version is opaque. Preserve it verbatim and encode it only in a URL. */
export function isPinnedS3Version(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > 1024 || value === "null") return false;
  const bytes = Buffer.from(value, "utf8");
  return bytes.length <= 1024 && bytes.toString("utf8") === value && !/\p{Cc}/u.test(value);
}

const SHA256_HEX = /^[0-9a-f]{64}$/;
const BUCKET_NAME = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const REGION_NAME = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;

/** A release file's one key in the release bucket, `sha256/<hex>`: A03 puts here and every reader builds it here. */
export function releaseObjectKey(sha256Hex: string): string {
  if (!SHA256_HEX.test(sha256Hex)) throw new Error("releaseObjectKey: not a SHA-256 hex digest");
  return `sha256/${sha256Hex}`;
}

export function releaseObjectUrl(p: { bucket: string; region: string; sha256: string }): string {
  if (!BUCKET_NAME.test(p.bucket)) throw new Error("releaseObjectUrl: not a bucket name");
  if (!REGION_NAME.test(p.region)) throw new Error("releaseObjectUrl: not a region");
  return `https://${p.bucket}.s3.${p.region}.amazonaws.com/${releaseObjectKey(p.sha256)}`;
}

export const LAMBDA_BUILD = {
  runtime: "nodejs22.x",
  architecture: "arm64",
  bundle: "index.js",
  /** The licence texts of the packages a bundle carries, which the bundle itself ships without. */
  notices: "THIRD_PARTY_NOTICES",
  handler: "index.handler",
  external: ["@aws-sdk/*"],
} as const;

export const LAMBDA_ENTRIES = {
  helper: {
    entry: "src/launch/handler.ts",
    export: "handler",
    zip: "wardensec-helper.zip",
    files: [LAMBDA_BUILD.bundle, LAMBDA_BUILD.notices, PSL_FILE],
  },
  responder: {
    entry: "src/install/handler.ts",
    export: "handler",
    zip: "wardensec-install.zip",
    files: [LAMBDA_BUILD.bundle, LAMBDA_BUILD.notices, PSL_FILE, "capabilities.json"],
  },
} as const;

// The functions on the trust paths that an install template launches but the install does not build as one of its own
// their code is an independent bundle (tools/build-lambda.ts BUNDLE_ENTRIES).
export const TRUST_FUNCTIONS = {
  signer: { name: "wardensec-signer", template: "edge", timeout_s: 10 },
  // the Defend verifier, launched by wardensec-defend.yaml; arm64, 512 MB, 120 s.
  verifier: { name: "wardensec-defend", template: "defend", timeout_s: 120 },
  // the verifier's intake, the same zip under its own entry, woken every minute; 60 s.
  verifier_intake: { name: "wardensec-defend-intake", template: "defend", timeout_s: 60 },
  // verifier-plan, the plan rebuilder, the same zip under its own entry and concurrency; 60 s.
  verifier_plan: { name: "wardensec-defend-plan", template: "defend", timeout_s: 60 },
  // the standing orders' direct wake, the same zip under its own entry, woken by the order rule; the sweep's 120 s.
  verifier_orders: { name: "wardensec-defend-orders", template: "defend", timeout_s: 120 },
} as const;

export const RESPONDER_ENV = [
  "WARDEN_EDGE_STACK_NAME",
  "WARDEN_ALB_ARN",
  "WARDEN_USER_POOL_ID",
  "WARDEN_CLIENT_ID",
  "WARDEN_COGNITO_DOMAIN",
  "WARDEN_CONSOLE_HOSTNAME",
  "WARDEN_SIGNING_HOSTNAME",
  "WARDEN_FOUNDER_EMAIL",
  "WARDEN_CLUSTER_NAME",
  "WARDEN_PASSKEY_SIGN_IN",
  "WARDEN_PSL_PATH",
] as const;
export type ResponderEnvName = (typeof RESPONDER_ENV)[number];

// The launch helpers' IAM actions. The template scopes each to its resources; edgeSetupOnly exists only while
// SetupOpen=yes.
const EDGE_READ_ACTIONS = [
  "eks:DescribeCluster",
  "ec2:DescribeVpcs",
  "ec2:DescribeSubnets",
  "ec2:DescribeRouteTables",
  "ec2:DescribeNatGateways",
  "ec2:DescribeInternetGateways",
  "ec2:DescribeSecurityGroups",
  "ec2:DescribeNetworkInterfaces",
  "ec2:DescribeInstances",
  "route53:GetHostedZone",
  "cloudtrail:DescribeTrails",
  "cloudtrail:GetTrailStatus",
] as const;

export const HELPER_ACTIONS = {
  address: [
    "route53:ListHostedZones",
    "route53:GetHostedZone",
    "route53:ListResourceRecordSets",
    "eks:DescribeCluster",
    "eks:ListPodIdentityAssociations",
    "ec2:DescribeVpcs",
    "ec2:DescribeSubnets",
    "ec2:DescribeRouteTables",
    "ec2:DescribeNatGateways",
    "ec2:DescribeInternetGateways",
    "ec2:DescribeSecurityGroups",
    "iam:ListRoles",
    "sns:ListTopics",
  ],
  edgeRead: EDGE_READ_ACTIONS,
  edgeSetupOnly: [
    "cognito-idp:AdminCreateUser",
    "cognito-idp:AdminDeleteUser",
    "cognito-idp:AdminGetUser",
    "secretsmanager:PutSecretValue",
    "secretsmanager:DescribeSecret",
  ],
} as const;

// The values file's keys for the console. The Connect tool writes CONNECT_KEYS and nothing else; the Cloudflare keys
// stay while cloudflare-access remains behind the identity seam; the derived keys are computed by the renderer and
// never typed.
export const CONSOLE_PLACEHOLDERS = {
  common: ["CONSOLE_ENABLED", "CONSOLE_PROVIDER", "CONSOLE_HOSTNAME", "CONSOLE_SIGNING_HOSTNAME"],
  albCognito: [
    "CONSOLE_ALB_ARN",
    "CONSOLE_USER_POOL_ID",
    "CONSOLE_CLIENT_ID",
    "CONSOLE_COGNITO_DOMAIN",
    "CONSOLE_ZONE",
    "CONSOLE_ZONE_NAME_SERVERS",
    "CONSOLE_SETUP_SECRET_NAME",
    "CONSOLE_TG_CONSOLE_ARN",
    "CONSOLE_TG_SIGNER_ARN",
    "EDGE_SUBNET_CIDRS",
    "CONSOLE_LB_CONTROLLER_SA",
  ],
  cloudflareAccess: [],
  derived: ["CONSOLE_TARGET_GROUP_ARNS", "CONSOLE_PROXY_HOST"],
} as const;

export const CONNECT_KEYS = [...CONSOLE_PLACEHOLDERS.common, ...CONSOLE_PLACEHOLDERS.albCognito] as const;
export type ConnectKey = (typeof CONNECT_KEYS)[number];

// The scanner's edge self codes (item 5), in src/rules/selfcodes.ts's shape.
export const EDGE_SELF_CODES = {
  CONSOLE_EDGE_BINDING: {
    band: ["critical", "critical"],
    degrades: true,
    title: "A console target group is bound outside the two pinned bindings",
  },
  CONSOLE_EDGE_SUBNET: {
    band: ["high", "high"],
    degrades: true,
    title: "Something other than the Warden load balancer is in a console endpoint subnet",
  },
  EDGE_DELEGATION_DRIFT: {
    band: ["high", "high"],
    degrades: true,
    title: "Public DNS for the console zone no longer names its Route 53 name servers",
  },
  SETUP_PLANE_OPEN: {
    band: ["info", "medium"],
    degrades: true,
    title: "Setup is still open: the install page and the one-time sign-in code exist",
    medium_from_day: 7,
  },
} as const satisfies Record<
  string,
  { band: readonly [Sev, Sev]; title: string; degrades: boolean; medium_from_day?: number }
>;
export type EdgeSelfCode = keyof typeof EDGE_SELF_CODES;

// The install checklist, with only the dependencies enforces.
export const INSTALL_ROWS = [
  { id: "R1", slug: "address", needs: [], phase: 1 },
  { id: "R3", slug: "capabilities", needs: [], phase: 1 },
  { id: "R4", slug: "roles", needs: [], phase: 1 },
  { id: "R5", slug: "endpoints", needs: [], phase: 1 },
  { id: "R6", slug: "hub", needs: ["R4", "R5"], phase: 1 },
  { id: "R7", slug: "accounts", needs: ["R6"], phase: 1 },
  { id: "R8", slug: "org", needs: ["R6"], phase: 1 },
  { id: "R9", slug: "cluster", needs: [], phase: 1 },
  { id: "R10", slug: "slack", needs: [], phase: 1 },
  { id: "R11", slug: "deploy", needs: ["R6", "R9"], phase: 1 },
  { id: "R12", slug: "people", needs: ["R11"], phase: 1 },
  { id: "R13", slug: "first-run", needs: ["R10", "R11"], phase: 1 },
] as const satisfies readonly { id: string; slug: string; needs: readonly string[]; phase: 1 | 2 }[];
export type InstallRowSlug = (typeof INSTALL_ROWS)[number]["slug"];
