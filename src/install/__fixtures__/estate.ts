import { readFileSync } from "node:fs";
import type { ZodType } from "zod";
import {
  ALB_ACCOUNT,
  ALB_ARN,
  ALB_CLIENT_ID,
  ALB_EMAIL,
  ALB_ISSUER,
  ALB_NOW,
  ALB_REGION,
  ALB_SUB,
  ALB_USER_POOL_ID,
} from "../../console/__fixtures__/alb.js";
import { type CapabilityManifest, type CapabilityManifestBody, capabilitiesSha256 } from "../../model/capabilities.js";
import { type ApprovalQuorum, SOLO_APPROVALS } from "../../model/config.js";
import { loadPinnedPsl } from "../../model/psl.js";
import { AwsCallError, type AwsCallOptions } from "../aws-call.js";
import type { BundleFiles } from "../bundle.js";
import type {
  CheckResult,
  DnsAnswer,
  EdgeProbe,
  InstallContext,
  ProbeResult,
  PublicDns,
  ReadOnlyAws,
  ResponderAction,
  ResponderService,
} from "../checks/types.js";
import {
  edgeStackFacts,
  type ResponderSettings,
  type RowDeps,
  type SigningPasskeys,
  type StackRecord,
} from "../context.js";
import { controllerDenyStatement } from "../controller-deny.js";
import type { ClusterApiReader } from "../kube/prerequisites.js";
import { ProbeError } from "../probe.js";
import { s3EndpointPolicy } from "../s3-endpoint-policy.js";
import { onTheWire } from "./aws-wire.js";

// One generic estate for the setup responder's tests, built from the install plan's example responses with every name
// rewritten: account 111111111111 in eu-central-1, zone wardensec.example.com, cluster example-cluster, operator
// operator@example.com. Every read answers as a finished install does, so each row's default is done; a test overrides
// one answer to see each other state.

export const REGION = ALB_REGION;
export const GLOBAL_REGION = "us-east-1";
export const ACCOUNT = ALB_ACCOUNT;
export const MEMBER_ACCOUNT = "222222222222";
export const MANAGEMENT_ACCOUNT = "333333333333";
export const NOW = new Date(ALB_NOW);
const DAY_MS = 86_400_000;

export function daysBefore(days: number, from: Date = NOW): Date {
  return new Date(from.getTime() - days * DAY_MS);
}

export const INSTANCE = "wardensec";
// The hub's InstallId. There is no environment: every edge name below is fixed.
export const INSTALL_ID = "abcdefgh";
export const ZONE = "wardensec.example.com";
export const ZONE_ID = "Z0123456789EXAMPLE";
export const CONSOLE = "console.wardensec.example.com";
export const SIGNER = "sign.wardensec.example.com";
export const COGNITO_DOMAIN = `wardensec-edge-abcdefgh.auth.${REGION}.amazoncognito.com`;
export const CLIENT_ID = ALB_CLIENT_ID;
export const USER_POOL_ID = ALB_USER_POOL_ID;
export const USER_POOL_NAME = "wardensec-edge";
export const POOL_ARN = `arn:aws:cognito-idp:${REGION}:${ACCOUNT}:userpool/${USER_POOL_ID}`;
export const EDGE_STACK = "wardensec-edge";
export const EDGE_STACK_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${EDGE_STACK}/3f9a1c2e-1111-4222-8333-444455556666`;
export const HUB_STACK_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-hub/9a8b7c6d-1111-4222-8333-444455556666`;
export const GLOBAL_STACK_ID = `arn:aws:cloudformation:${GLOBAL_REGION}:${ACCOUNT}:stack/wardensec-hub-global/5e6f7a8b-1111-4222-8333-444455556666`;
export const CLUSTER_STACK_ID = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-cluster/0b1c2d3e-1111-4222-8333-444455556666`;
export const CLUSTER = "example-cluster";
export const CLUSTER_ARN = `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/${CLUSTER}`;
export const CLUSTER_ENDPOINT = `https://0123456789ABCDEF0123456789ABCDEF.gr7.${REGION}.eks.amazonaws.com`;
export const CLUSTER_CA = Buffer.from("-----BEGIN CERTIFICATE-----\nQ0E=\n-----END CERTIFICATE-----\n").toString(
  "base64",
);
// A second cluster in the same region, watched from AWS with nothing installed in it: the estate screen's whole point
// is that it is counted and that the checks it cannot run there are named.
export const WATCHED_CLUSTER = "example-other";
export const ACCOUNT_ROLES = 412;
export const ACCOUNT_USERS = 6;
export const TRAIL_NAME = "example-trail";
export const TRAIL_ARN = `arn:aws:cloudtrail:${REGION}:${ACCOUNT}:trail/${TRAIL_NAME}`;
export const TRAIL_BUCKET = `example-cloudtrail-${ACCOUNT}`;
// 2.9 GiB a day: a trail carrying S3 data events, which is the case that makes this line hundreds of dollars.
export const TRAIL_BUCKET_DAILY_GROWTH = Math.round(2.9 * 1024 ** 3);
export const TRAIL_BUCKET_BYTES = 900 * 1024 ** 3;
export const VPC_ID = "vpc-0123456789abcdef0";
// Where the dedicated node group runs: a private subnet whose route table sends 0.0.0.0/0 to a NAT gateway and the
// S3 prefix list to a gateway endpoint, and no route at all to the internet gateway. R9 reads all of it, because a
// node group with the right label and the right taint in a PUBLIC subnet is exactly the estate that passed every
// check a weaker row would make and then produces a scan that reads almost nothing.
export const NODE_SUBNET = "subnet-0a1b2c3d4e5f60718";
export const NODE_ROUTE_TABLE = "rtb-0123456789abcdef0";
export const NODE_NAT_GATEWAY = "nat-0123456789abcdef0";
export const NODE_NAT_ADDRESS = "198.51.100.10";
export const PUBLIC_SUBNET = "subnet-0fedcba9876543210";
export const PUBLIC_ROUTE_TABLE = "rtb-0fedcba9876543210";
export const OPERATOR = ALB_EMAIL;
export const OPERATOR_SUB = ALB_SUB;
export const ALB_SECURITY_GROUP = "sg-0aaaaaaaaaaaaaaaa";
export const TG_CONSOLE = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:targetgroup/wardensec-edge-con/0123456789abcdef`;
// the signer target group holds the signer function's live alias, which the edge stack registers itself.
export const SIGNER_ALIAS = `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-signer:live`;
export const TG_SIGNER = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:targetgroup/wardensec-edge-sgn/fedcba9876543210`;
export const TG_INSTALL = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:targetgroup/wardensec-edge-ins/0a1b2c3d4e5f6a7b`;
const BALANCER_PATH = "app/wardensec-abcdefgh-e1/0123456789abcdef";
export const LISTENER_ARN = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:listener/${BALANCER_PATH}/1111111111111111`;
export const CERTIFICATE_ARN = `arn:aws:acm:${REGION}:${ACCOUNT}:certificate/12345678-1234-4234-8234-123456789abc`;
export const CONTROLLER_ROLE = "example-cluster-aws-lb-controller";
export const CONTROLLER_ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/${CONTROLLER_ROLE}`;
export const BOOTSTRAP_SECRET = `wardensec/${INSTALL_ID}/bootstrap-operator`;
export const PAGER_TOPIC = `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`;
export const RELEASE_BUCKET = "wardensec-releases-111111111111";
export const RELEASE = "r1";
export const ORG_ID = "o-exampleorg1";
export const ROOT_ID = "r-ab12";
export const OIDC_HOST = `oidc.eks.${REGION}.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE`;
export const REPOSITORY = { owner: "example-org", name: "warden" } as const;
export const REPOSITORY_URL = `https://github.com/${REPOSITORY.owner}/${REPOSITORY.name}`;
export const INSTALLER_ARN = `arn:aws:iam::${ACCOUNT}:user/installer`;
export const OTHER_ADMIN_ARN = `arn:aws:iam::${ACCOUNT}:user/alex`;
export const SIGN_IN_IP = "203.0.113.7";

// This zone's delegation set, and an older zone's, chosen so each sorts to the name the plan's sentence abbreviates.
export const ZONE_NAME_SERVERS = [
  "ns-1.awsdns-01.org",
  "ns-2.awsdns-02.co.uk",
  "ns-3.awsdns-03.com",
  "ns-4.awsdns-04.net",
] as const;
export const OLD_NAME_SERVERS = [
  "ns-5.awsdns-05.com",
  "ns-6.awsdns-06.net",
  "ns-7.awsdns-07.org",
  "ns-8.awsdns-08.co.uk",
] as const;
export const PARENT_NAME_SERVERS = ["amy.ns.cloudflare.com", "bob.ns.cloudflare.com"] as const;

export const EDGE_CREATED = daysBefore(2);
export const BOOTSTRAP_CREATED = new Date(EDGE_CREATED.getTime() + 19 * 60_000);
export const USER_CREATED = new Date(EDGE_CREATED.getTime() + 20 * 60_000);
export const INSTALLER_READ = new Date("2026-09-11T09:57:00Z");
export const OTHER_READ = new Date("2026-09-11T09:58:00Z");
export const SIGNED_IN = new Date("2026-09-11T10:04:00Z");
export const PASSWORD_CHANGED = new Date("2026-09-11T10:05:00Z");
export const RAN = new Date("2026-09-12T06:03:00Z");

export function ruleArn(id: string): string {
  return `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:listener-rule/${BALANCER_PATH}/1111111111111111/${id}`;
}

export const EDGE_TEMPLATE_SHA256 = "1".repeat(64);
export const HUB_TEMPLATE_SHA256 = "2".repeat(64);
const templatePlan = (template: string, template_sha256: string) => ({
  template,
  template_sha256,
  creates: [],
  modifies: [],
  retains: [],
  actions: [],
  cost: [],
  monthly_usd: 0,
  irreversible: [],
  failure: [],
  blockers: [],
  will_not: [],
});

const MANIFEST_BODY: CapabilityManifestBody = {
  v: 1,
  release: RELEASE,
  instance: INSTANCE,
  read: {
    aws_roles: [
      { role: "Wardensec-Hub-ReadOnly", accounts: "hub" },
      { role: "Wardensec-Spoke-ReadOnly", accounts: [ACCOUNT, MEMBER_ACCOUNT] },
    ],
    kubernetes: { "wardensec/wardensec-reader": ["jobs get,list"] },
  },
  // A released manifest is built against the chart's own charts/wardensec/values.yaml and the repository's fictional
  // estate (tools/capabilities/index.ts `RELEASE_ESTATE`), so its bindings name the all-zero account and example
  // hostnames rather than the estate that will run it, and its
  // receive entries name the service behind each address. This carries the same shape: a manifest bound to the
  // account reading it is one the build never produces, and the row that renders these lines must never
  // print them as though they had been read from the operator's estate.
  write: [
    { who: "console", where: "s3://wardensec-state-000000000000-abcdefgh/wardensec/wardensec/console/*" },
    { who: "scanner", where: "logs:/wardensec/ledger" },
    { who: "scanner", where: "s3://wardensec-state-000000000000-abcdefgh/wardensec/wardensec/*" },
  ],
  dial: {
    scanner_proxy: [`sts.${REGION}.amazonaws.com`],
    sink: [],
    console_proxy: [`public-keys.auth.elb.${REGION}.amazonaws.com`],
    install_responder: [
      `aws-apis:${REGION}`,
      `aws-apis:${GLOBAL_REGION}`,
      CONSOLE,
      "dns:1.1.1.1",
      "dns:8.8.8.8",
      `public-keys.auth.elb.${REGION}.amazonaws.com`,
      SIGNER,
    ],
  },
  receive: [
    { host: CONSOLE, auth: "alb-cognito", to: "wardensec-console:8080" },
    { host: SIGNER, auth: "alb-cognito", to: "wardensec-signer:8080" },
    {
      host: CONSOLE,
      path: "/install*",
      auth: "alb-cognito",
      to: `lambda:wardensec-install`,
      until: "finish-setup",
    },
  ],
  secrets: [],
  plan: [templatePlan("edge", EDGE_TEMPLATE_SHA256), templatePlan("hub", HUB_TEMPLATE_SHA256)],
};
export const MANIFEST: CapabilityManifest = { ...MANIFEST_BODY, sha256: capabilitiesSha256(MANIFEST_BODY) };

// The fictional estate a release's manifest is bound to is not the estate reading it, and this fixture could not show
// that while it built both from the same constants: every binding R3 rendered happened to be a name the reader's own
// settings already carried, so printing a declaration as a read looked identical to printing a read. These are the
// names of a different fictional estate — another reserved domain, another region — so a row
// that leaks one is a row printing something nobody here read.
export const FOREIGN = {
  account: "000000000000",
  console: "console.example.net",
  signer: "sign.example.net",
  region: "ap-southeast-2",
  bucket: "wardensec-elsewhere-000000000000",
} as const;

export function foreignManifest(): CapabilityManifest {
  const body: CapabilityManifestBody = {
    ...MANIFEST_BODY,
    write: [{ who: "scanner", where: `s3://${FOREIGN.bucket}/wardensec/wardensec/runs/*` }],
    dial: {
      scanner_proxy: [`sts.${FOREIGN.region}.amazonaws.com`],
      sink: [],
      console_proxy: [`public-keys.auth.elb.${FOREIGN.region}.amazonaws.com`],
      install_responder: [
        `aws-apis:${FOREIGN.region}`,
        FOREIGN.console,
        "dns:1.1.1.1",
        `public-keys.auth.elb.${FOREIGN.region}.amazonaws.com`,
        FOREIGN.signer,
      ],
    },
    receive: [
      { host: FOREIGN.console, auth: "alb-cognito", to: "wardensec-console:8080" },
      { host: FOREIGN.signer, auth: "alb-cognito", to: "wardensec-signer:8080" },
      {
        host: FOREIGN.console,
        path: "/install*",
        auth: "alb-cognito",
        to: `lambda:wardensec-install`,
        until: "finish-setup",
      },
    ],
  };
  return { ...body, sha256: capabilitiesSha256(body) };
}

export function settings(overrides: Partial<ResponderSettings> = {}): ResponderSettings {
  return {
    edgeStackName: EDGE_STACK,
    albArn: ALB_ARN,
    region: REGION,
    account: ACCOUNT,
    userPoolId: USER_POOL_ID,
    clientId: CLIENT_ID,
    cognitoDomain: COGNITO_DOMAIN,
    consoleHostname: CONSOLE,
    signingHostname: SIGNER,
    setupOperators: [OPERATOR],
    clusterName: CLUSTER,
    passkeySignIn: false,
    pslPath: "/var/task/public-suffix-list.dat",
    ...overrides,
  };
}

export function responderEnv(
  overrides: Readonly<Record<string, string | undefined>> = {},
): Record<string, string | undefined> {
  return {
    WARDEN_EDGE_STACK_NAME: EDGE_STACK,
    WARDEN_ALB_ARN: ALB_ARN,
    WARDEN_USER_POOL_ID: USER_POOL_ID,
    WARDEN_CLIENT_ID: CLIENT_ID,
    WARDEN_COGNITO_DOMAIN: COGNITO_DOMAIN,
    WARDEN_CONSOLE_HOSTNAME: CONSOLE,
    WARDEN_SIGNING_HOSTNAME: SIGNER,
    WARDEN_FOUNDER_EMAIL: OPERATOR,
    WARDEN_CLUSTER_NAME: CLUSTER,
    WARDEN_PASSKEY_SIGN_IN: "off",
    WARDEN_PSL_PATH: "/var/task/public-suffix-list.dat",
    ...overrides,
  };
}

export function valuesForRender(): Record<string, unknown> {
  return {
    v: 1,
    region: REGION,
    account: ACCOUNT,
    zone: ZONE,
    zone_name_servers: [...ZONE_NAME_SERVERS],
    console_hostname: CONSOLE,
    signing_hostname: SIGNER,
    alb_arn: ALB_ARN,
    user_pool_id: USER_POOL_ID,
    client_id: CLIENT_ID,
    cognito_domain: COGNITO_DOMAIN,
    tg_console_arn: TG_CONSOLE,
    tg_signer_arn: TG_SIGNER,
    edge_subnet_cidrs: ["10.0.192.0/26", "10.0.192.64/26"],
    setup_secret_name: BOOTSTRAP_SECRET,
    first_operator: OPERATOR,
    stack_id: EDGE_STACK_ID,
    lb_controller_service_account: "system:serviceaccount:kube-system:aws-load-balancer-controller",
  };
}

export function edgeParameters(): Record<string, string> {
  return {
    InstallId: INSTALL_ID,
    ZoneName: ZONE,
    ZoneId: ZONE_ID,
    WhereDnsLives: "elsewhere",
    ConsoleHostname: CONSOLE,
    SigningHostname: SIGNER,
    ClusterName: CLUSTER,
    VpcId: VPC_ID,
    ClusterSecurityGroupId: "sg-0bbbbbbbbbbbbbbbb",
    EdgeSubnetCidrs: "10.0.192.0/26,10.0.192.64/26",
    EdgeAvailabilityZones: "euc1-az1,euc1-az2",
    InternetGatewayId: "igw-0123456789abcdef0",
    ResponderSubnetIds: "subnet-0123456789abcdef0,subnet-0fedcba9876543210",
    NatEgressCidrs: "198.51.100.10/32",
    ControllerRoleArn: CONTROLLER_ROLE_ARN,
    ControllerServiceAccount: "system:serviceaccount:kube-system:aws-load-balancer-controller",
    PagerTopicArn: PAGER_TOPIC,
    ReleaseBucket: RELEASE_BUCKET,
    Release: RELEASE,
    HelperCodeVersion: "Qx1ExampleHelperVersion",
    ResponderCodeVersion: "Qx1ExampleResponderVersion",
    ReviewedCapabilities: MANIFEST.sha256,
    FirstOperatorEmail: OPERATOR,
    AlertEmail: "",
    EdgeEnabled: "yes",
    SetupOpen: "yes",
    BootstrapNonce: "1",
    SetupOperators: "",
    SigningHostnameChange: "",
    ControllerDenyWaiver: "",
    SessionHours: "8",
    PasskeySignIn: "off",
    RepositoryUrl: REPOSITORY_URL,
  };
}

export function edgeOutputs(): Record<string, string> {
  return {
    "1OpenWardensec": `https://${CONSOLE}/install`,
    "2YourOneTimeCode": `https://${REGION}.console.aws.amazon.com/secretsmanager/secret?name=${encodeURIComponent(BOOTSTRAP_SECRET)}`,
    "3WhatIsExposed": "Port 443 on one load balancer and an AWS-hosted sign-in page",
    "4PermissionsAdded": "wardensec-install, wardensec-edge-helper",
    ValuesForRender: JSON.stringify(valuesForRender()),
    AlbArn: ALB_ARN,
    AlbSecurityGroupId: ALB_SECURITY_GROUP,
    ConsoleTargetGroupArn: TG_CONSOLE,
    SignerTargetGroupArn: TG_SIGNER,
    UserPoolId: USER_POOL_ID,
    UserPoolClientId: CLIENT_ID,
    CognitoIssuer: ALB_ISSUER,
    CognitoDomain: COGNITO_DOMAIN,
    EdgeSubnetCidrs: "10.0.192.0/26,10.0.192.64/26",
    ZoneNameServers: ZONE_NAME_SERVERS.join(","),
    // Launch 1 found the hub's pager topic, so the edge publishes to the same one the hub pages.
    AlertTopicArn: PAGER_TOPIC,
    ControllerDenyStatement: controllerDenyStatement({
      region: REGION,
      account: ACCOUNT,
      albSecurityGroupId: ALB_SECURITY_GROUP,
      userPoolArn: POOL_ARN,
    }),
  };
}

export function hubParameters(): Record<string, string> {
  return {
    ClusterName: CLUSTER,
    GlobalRegion: GLOBAL_REGION,
    SpokeRoleName: "Wardensec-Spoke-ReadOnly",
    ExternalId: "****",
    OrgId: ORG_ID,
    IacDeployRoleName: "wardensec-iac-deploy",
    PolicyCheckRoleName: "wardensec-policy-check",
    AnalystRoleName: "wardensec-analyst",
    OperatorRoleName: "wardensec-operator",
    VpcId: VPC_ID,
    // What GDenyOffEstateUse pins. R9 holds the node group's own NAT against it: a private subnet behind a NAT the
    // hub does not pin is denied exactly as a public subnet is.
    NatEgressCidrs: `${NODE_NAT_ADDRESS}/32`,
    ConsoleEnabled: "true",
    ConsoleProvider: "alb-cognito",
    ReviewedCapabilities: MANIFEST.sha256,
    DnsAlarmsPage: "true",
    LogProfile: "true",
  };
}

export function hubOutputs(): Record<string, string> {
  return { PagerTopicArn: PAGER_TOPIC, VpceIds: "vpce-0123456789abcdef0" };
}

export const MFA_TRUST = encodeURIComponent(
  JSON.stringify({
    Version: "2012-10-17",
    Statement: [
      {
        Effect: "Allow",
        Principal: { AWS: `arn:aws:iam::${ACCOUNT}:root` },
        Action: "sts:AssumeRole",
        Condition: { Bool: { "aws:MultiFactorAuthPresent": "true" } },
      },
    ],
  }),
);

export function identityCenterTrust(
  patterns: string | string[] = `arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/*`,
  principal = `arn:aws:iam::${ACCOUNT}:root`,
): string {
  return encodeURIComponent(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: { AWS: principal },
          Action: "sts:AssumeRole",
          Condition: { ArnLike: { "aws:PrincipalArn": patterns } },
        },
      ],
    }),
  );
}

export function githubTrust(subject: string, operator: "StringEquals" | "StringLike" = "StringEquals"): string {
  return encodeURIComponent(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: { Federated: `arn:aws:iam::${ACCOUNT}:oidc-provider/token.actions.githubusercontent.com` },
          Action: "sts:AssumeRoleWithWebIdentity",
          Condition: {
            StringEquals: { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" },
            [operator === "StringEquals" ? "ForAnyValue:StringEquals" : "StringLike"]: {
              "token.actions.githubusercontent.com:sub": subject,
            },
          },
        },
      ],
    }),
  );
}

export const INTERFACE_ENDPOINT_SERVICES = [
  "sts",
  "logs",
  "kms",
  "ec2",
  "eks",
  "rds",
  "cloudtrail",
  "guardduty",
  "monitoring",
  "sns",
  "access-analyzer",
  "events",
  "secretsmanager",
] as const;

export const STS_POLICY_WITH_WEB_IDENTITY = JSON.stringify({
  Version: "2012-10-17",
  Statement: [
    {
      Effect: "Allow",
      Principal: "*",
      Action: "*",
      Resource: "*",
      Condition: { StringEquals: { "aws:PrincipalOrgID": ORG_ID } },
    },
    {
      Sid: "WebIdentityIntoOrgRoles",
      Effect: "Allow",
      Principal: "*",
      Action: "sts:AssumeRoleWithWebIdentity",
      Resource: "*",
      Condition: { StringEquals: { "aws:ResourceOrgID": ORG_ID } },
    },
  ],
});

export const STS_POLICY_ORG_ONLY = JSON.stringify({
  Version: "2012-10-17",
  Statement: [
    {
      Effect: "Allow",
      Principal: "*",
      Action: "*",
      Resource: "*",
      Condition: { StringEquals: { "aws:PrincipalOrgID": ORG_ID } },
    },
  ],
});

export function vpcEndpoints(overrides: Readonly<Record<string, Record<string, unknown> | null>> = {}): unknown[] {
  const interfaces = INTERFACE_ENDPOINT_SERVICES.map((service, i) => ({
    VpcEndpointId: `vpce-0${String(i).padStart(16, "0")}`,
    VpcEndpointType: "Interface",
    ServiceName: `com.amazonaws.${REGION}.${service}`,
    State: "available",
    PrivateDnsEnabled: true,
    PolicyDocument: service === "sts" ? STS_POLICY_WITH_WEB_IDENTITY : STS_POLICY_ORG_ONLY,
    ...overrides[service],
    ...(overrides[service] === null ? { ServiceName: "removed" } : {}),
  }));
  const gateway = {
    VpcEndpointId: "vpce-0s3gateway000000",
    VpcEndpointType: "Gateway",
    ServiceName: `com.amazonaws.${REGION}.s3`,
    State: "available",
    RouteTableIds: ["rtb-0abcdef012345678a"],
    // The hub's own policy: the organisation pin plus the AWS-owned regional buckets.
    PolicyDocument: JSON.stringify(s3EndpointPolicy({ orgId: ORG_ID }, "aws", REGION, "Wardensec-Spoke-ReadOnly")),
    ...overrides.s3,
    ...(overrides.s3 === null ? { ServiceName: "removed" } : {}),
  };
  return [...interfaces, gateway];
}

export const SCP_CONTENT = readFileSync(
  new URL("../../../infra/org/scp-wardensec-guard.json", import.meta.url),
  "utf8",
);
export const RCP_CONTENT = readFileSync(
  new URL("../../../infra/org/rcp-wardensec-nodata.json", import.meta.url),
  "utf8",
);
export const INSTALL_GUARD_CONTENT = readFileSync(
  new URL("../../../infra/org/scp-wardensec-install.json", import.meta.url),
  "utf8",
);
// The guard's two copies as wardensec-org renders them (tools/policy-docs.ts guardCopy): R8 compares statement Sids,
// effects and actions only. Each copy is the guard with ProtectRoles' four deploy-window calls split out into the
// window's statements, and the member copy adds DeployWindowHubOnly and NoStackSetOnDefend.
const WINDOW_CALLS = ["iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:TagRole", "iam:UntagRole"];
function guardCopyOf(copy: "hub" | "member"): string {
  const doc = JSON.parse(SCP_CONTENT) as {
    Statement: { Sid?: string; Effect?: string; Action?: string | string[]; Resource?: string }[];
  };
  const at = doc.Statement.findIndex((s) => s.Sid === "ProtectRoles");
  const protect = doc.Statement[at] as { Action: string[] };
  const versions = ["iam:CreatePolicyVersion", "iam:DeletePolicyVersion"];
  protect.Action = protect.Action.filter((a) => !WINDOW_CALLS.includes(a) && !versions.includes(a));
  const deny = (Sid: string, Action: string[]) => ({ Sid, Effect: "Deny", Action, Resource: "*" });
  doc.Statement.splice(
    at + 1,
    0,
    deny("ProtectDeployWindow", WINDOW_CALLS),
    ...(copy === "member" ? [deny("DeployWindowHubOnly", [...WINDOW_CALLS, ...versions])] : []),
    deny("DeployWindowPolicies", WINDOW_CALLS.slice(0, 2)),
    deny("DeployWindowTags", WINDOW_CALLS.slice(2)),
    deny("DeployPoliciesOnDeployOnly", WINDOW_CALLS.slice(0, 2)),
    deny("WindowTagsOnDeployOnly", WINDOW_CALLS.slice(2)),
    deny("ProtectPolicyVersions", versions),
    deny("ProtectFuseVersions", versions),
    deny("OnlyFuseVersions", versions),
  );
  if (copy === "member")
    doc.Statement.push({
      Sid: "NoStackSetOnDefend",
      Effect: "Deny",
      Action: "*",
      Resource: "arn:<P>:iam::*:*Wardensec-*Defend-*",
    });
  return JSON.stringify(doc);
}
export const GUARD_HUB_CONTENT = guardCopyOf("hub");
export const GUARD_MEMBER_CONTENT = guardCopyOf("member");
/** A target OU, as the keepers' signed targetOus would name it. */
export const TARGET_OU = "ou-ab12-cdefgh34";

// ---- the fake AWS ----------------------------------------------------------------------------------------------------

export type Route = (input: Readonly<Record<string, unknown>>, region: string | undefined) => unknown;
export type Routes = Record<string, Route>;

export interface AwsCallRecord {
  service: string;
  action: string;
  input: Readonly<Record<string, unknown>>;
  region: string | undefined;
}

export interface FakeAws extends ReadOnlyAws {
  readonly calls: AwsCallRecord[];
}

export function awsError(service: string, action: string, code: string, status = 400): AwsCallError {
  return new AwsCallError(service, action, code, status);
}

export function fakeAws(routes: Readonly<Routes>): FakeAws {
  const calls: AwsCallRecord[] = [];
  return {
    calls,
    async call<S extends ResponderService, T>(
      service: S,
      action: ResponderAction<S>,
      input: Readonly<Record<string, unknown>>,
      output: ZodType<T>,
      opts?: AwsCallOptions,
    ): Promise<T> {
      calls.push({ service, action, input, region: opts?.region });
      const route = routes[`${service}:${action}`];
      if (route === undefined) throw awsError(service, action, "NoFixture");
      const raw = onTheWire(service, action, await route(input, opts?.region));
      const parsed = output.safeParse(raw);
      if (!parsed.success) throw awsError(service, action, "InvalidResponse");
      return parsed.data;
    },
  };
}

export interface TrailEntry {
  name: string;
  at: Date;
  principal?: string;
  ip?: string;
  request?: Record<string, unknown>;
  additional?: Record<string, unknown>;
}

function trailEvent(entry: TrailEntry): Record<string, unknown> {
  return {
    EventName: entry.name,
    EventTime: entry.at,
    CloudTrailEvent: JSON.stringify({
      eventVersion: "1.09",
      eventName: entry.name,
      eventTime: entry.at.toISOString(),
      sourceIPAddress: entry.ip ?? "198.51.100.20",
      userIdentity: entry.principal === undefined ? { type: "Unknown" } : { type: "IAMUser", arn: entry.principal },
      requestParameters: entry.request ?? null,
      additionalEventData: entry.additional ?? null,
    }),
  };
}

export interface MetricOverrides {
  ran?: readonly { at: Date; value: number }[];
  errors?: readonly { at: Date; value: number }[];
}

export interface StackOverrides {
  parameters?: Readonly<Record<string, string | undefined>>;
  outputs?: Readonly<Record<string, string | undefined>>;
  status?: string;
  createdAt?: Date;
  lastUpdatedAt?: Date | null;
}

export interface EstateOptions {
  routes?: Readonly<Routes>;
  // R8's target OUs; [TARGET_OU] unless given, null for a caller that names none.
  targetOus?: readonly string[] | null;
  edge?: StackOverrides;
  // null: there is no such stack.
  hub?: StackOverrides | null;
  hubGlobal?: StackOverrides | null;
  // The cluster act's stack. Absent by default, which is every install that predates that act: R9 then falls back to
  // the reference node group name rather than reading one.
  cluster?: StackOverrides | null;
  trail?: Readonly<Record<string, readonly TrailEntry[]>>;
  metrics?: MetricOverrides;
  bootstrapCreated?: Date | null;
  dns?: Readonly<Record<string, DnsAnswer>>;
  probe?: Readonly<Record<string, ProbeResult | Error>>;
  now?: Date;
  settings?: Partial<ResponderSettings>;
  signing?: SigningPasskeys;
  bundle?: Partial<BundleFiles>;
  // R9's cluster API reader. Absent, the row has none, as on the hosted page.
  clusterApis?: ClusterApiReader;
  // R11's reader of the gate's cluster record. Absent, the row has none, as on the hosted page.
  controllers?: RowDeps["controllers"];
  // R13's reader of the install's pods. Absent, the row has none, as on the hosted page.
  workloads?: RowDeps["workloads"];
  // R11's release to hold the pods to (setup, before the first signature). Absent, R11 compares no images.
  chartRelease?: RowDeps["chartRelease"];
  // R11's read of the live images policy through the install service. Absent, R11 never reads A11 done.
  imagesPolicy?: RowDeps["imagesPolicy"];
  // R11's read of whether position 0 exists. Absent, R11 holds the console to the hub's setup code.
  genesis?: RowDeps["genesis"];
}

function merged(base: Readonly<Record<string, string>>, over: StackOverrides["parameters"]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries({ ...base, ...over })) if (v !== undefined) out[k] = v;
  return out;
}

function stackRecord(
  base: { id: string; name: string; status: string; createdAt: Date; lastUpdatedAt: Date | null },
  parameters: Readonly<Record<string, string>>,
  outputs: Readonly<Record<string, string>>,
  over: StackOverrides | undefined,
): StackRecord {
  return {
    id: base.id,
    name: base.name,
    status: over?.status ?? base.status,
    createdAt: over?.createdAt ?? base.createdAt,
    lastUpdatedAt: over?.lastUpdatedAt === undefined ? base.lastUpdatedAt : over.lastUpdatedAt,
    parameters: merged(parameters, over?.parameters),
    outputs: merged(outputs, over?.outputs),
  };
}

function described(record: StackRecord): Record<string, unknown> {
  return {
    Stacks: [
      {
        StackId: record.id,
        StackName: record.name,
        StackStatus: record.status,
        CreationTime: record.createdAt,
        ...(record.lastUpdatedAt === null ? {} : { LastUpdatedTime: record.lastUpdatedAt }),
        Parameters: Object.entries(record.parameters).map(([ParameterKey, ParameterValue]) => ({
          ParameterKey,
          ParameterValue,
        })),
        Outputs: Object.entries(record.outputs).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue })),
      },
    ],
  };
}

export const answer = (values: readonly string[], rcode: DnsAnswer["rcode"] = "NOERROR"): DnsAnswer => ({
  rcode,
  authoritative: false,
  values: [...values].map((v) => v.toLowerCase()).sort(),
});

export function fakeDns(
  overrides: Readonly<Record<string, DnsAnswer>> = {},
): PublicDns & { readonly queries: string[] } {
  const queries: string[] = [];
  const defaults: Record<string, DnsAnswer> = {
    [`${ZONE}|NS|1.1.1.1`]: answer(ZONE_NAME_SERVERS),
    [`${ZONE}|NS|8.8.8.8`]: answer(ZONE_NAME_SERVERS),
    "example.com|NS|1.1.1.1": answer(PARENT_NAME_SERVERS),
    "aws.amazon.com|A|1.1.1.1": answer(["192.0.2.1"]),
    "aws.amazon.com|A|8.8.8.8": answer(["192.0.2.1"]),
  };
  return {
    queries,
    query: (name, type, server) => {
      const key = `${name}|${type}|${server}`;
      queries.push(key);
      return Promise.resolve(overrides[key] ?? defaults[key] ?? answer([], "NXDOMAIN"));
    },
  };
}

export function authorizeLocation(clientId: string = CLIENT_ID, domain: string = COGNITO_DOMAIN): string {
  return `https://${domain}/oauth2/authorize?client_id=${clientId}&redirect_uri=https%3A%2F%2F${CONSOLE}%2Foauth2%2Fidpresponse&response_type=code&scope=openid%20email&state=Zm9v`;
}

export function fakeProbe(
  overrides: Readonly<Record<string, ProbeResult | Error>> = {},
): EdgeProbe & { readonly requests: string[] } {
  const requests: string[] = [];
  const defaults: Record<string, ProbeResult> = {
    [`https://${CONSOLE}/|`]: { status: 302, location: authorizeLocation() },
    [`https://${SIGNER}/sign|`]: { status: 302, location: authorizeLocation() },
    [`https://${CONSOLE}/|unknown.invalid`]: { status: 404, location: null },
    [`https://${CONSOLE}/signed-out|`]: { status: 200, location: null },
  };
  return {
    requests,
    get: (url, opts) => {
      const key = `${url}|${opts?.host ?? ""}`;
      requests.push(key);
      const found = overrides[key] ?? defaults[key];
      if (found === undefined) return Promise.reject(new ProbeError("ENOTFOUND"));
      return found instanceof Error ? Promise.reject(found) : Promise.resolve(found);
    },
  };
}

function metricResult(id: string, points: readonly { at: Date; value: number }[]) {
  return { Id: id, Timestamps: points.map((p) => p.at), Values: points.map((p) => p.value), StatusCode: "Complete" };
}

export function estateRoutes(opts: EstateOptions = {}): Routes {
  const edge = stackRecord(
    { id: EDGE_STACK_ID, name: EDGE_STACK, status: "CREATE_COMPLETE", createdAt: EDGE_CREATED, lastUpdatedAt: null },
    edgeParameters(),
    edgeOutputs(),
    opts.edge,
  );
  const hub =
    opts.hub === null
      ? null
      : stackRecord(
          {
            id: HUB_STACK_ID,
            name: "wardensec-hub",
            status: "UPDATE_COMPLETE",
            createdAt: daysBefore(30),
            lastUpdatedAt: daysBefore(3),
          },
          hubParameters(),
          hubOutputs(),
          opts.hub,
        );
  const hubGlobal =
    opts.hubGlobal === null
      ? null
      : stackRecord(
          {
            id: GLOBAL_STACK_ID,
            name: "wardensec-hub-global",
            status: "UPDATE_COMPLETE",
            createdAt: daysBefore(30),
            lastUpdatedAt: daysBefore(3),
          },
          { GlobalRegion: GLOBAL_REGION, SpokeRoleName: "Wardensec-Spoke-ReadOnly", EdgeZoneIds: ZONE_ID },
          {},
          opts.hubGlobal,
        );
  const cluster =
    opts.cluster === undefined || opts.cluster === null
      ? null
      : stackRecord(
          {
            id: CLUSTER_STACK_ID,
            name: "wardensec-cluster",
            status: "CREATE_COMPLETE",
            createdAt: daysBefore(20),
            lastUpdatedAt: null,
          },
          { ClusterName: CLUSTER, NodeGroupName: "wardensec", NodeSubnetIds: NODE_SUBNET },
          { NodeSubnetIds: NODE_SUBNET, NodeEgressCidrs: `${NODE_NAT_ADDRESS}/32` },
          opts.cluster,
        );
  const base = stackRecord(
    {
      id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-base/01234567-0000-4000-8000-000000000000`,
      name: "wardensec-base",
      status: "CREATE_COMPLETE",
      createdAt: daysBefore(21),
      lastUpdatedAt: null,
    },
    { InstallId: INSTALL_ID },
    Object.fromEntries(
      ["LedgerKeyArn", "SecretsKeyArn", "SbomKeyArn"].map((name, i) => [
        name,
        `arn:aws:kms:${REGION}:${ACCOUNT}:key/01234567-0000-4000-8000-00000000000${i}`,
      ]),
    ),
    undefined,
  );
  const stacks = new Map<string, StackRecord>([
    [edge.name, edge],
    [base.name, base],
  ]);
  if (hub !== null) stacks.set(hub.name, hub);
  if (hubGlobal !== null) stacks.set(hubGlobal.name, hubGlobal);
  if (cluster !== null) stacks.set(cluster.name, cluster);

  const trail: Record<string, readonly TrailEntry[]> = {
    "EventName=GetSecretValue": [
      { name: "GetSecretValue", at: INSTALLER_READ, principal: INSTALLER_ARN, request: { secretId: BOOTSTRAP_SECRET } },
    ],
    "EventName=CreateStack": [
      { name: "CreateStack", at: EDGE_CREATED, principal: INSTALLER_ARN, request: { stackName: EDGE_STACK } },
    ],
    "EventSource=cognito-idp.amazonaws.com": [
      {
        name: "login_POST",
        at: SIGNED_IN,
        ip: SIGN_IN_IP,
        additional: { userPoolId: USER_POOL_ID, sub: OPERATOR_SUB, responseCode: 302 },
      },
    ],
    ...opts.trail,
  };
  const metrics = {
    ran: [{ at: RAN, value: 1 }],
    errors: [],
    ...opts.metrics,
  };
  const bootstrapCreated = opts.bootstrapCreated === undefined ? BOOTSTRAP_CREATED : opts.bootstrapCreated;
  const now = opts.now ?? NOW;

  const byName = <T>(input: Readonly<Record<string, unknown>>, key: string, table: Readonly<Record<string, T>>) => {
    const value = input[key];
    return typeof value === "string" ? table[value] : undefined;
  };

  const defaults: Routes = {
    "cloudformation:DescribeStacks": (input) => {
      const record = stacks.get(String(input.StackName));
      if (record === undefined) throw awsError("cloudformation", "DescribeStacks", "ValidationError");
      return described(record);
    },
    "cloudformation:GetTemplateSummary": (input) => {
      const record = stacks.get(String(input.StackName));
      if (record === undefined) throw awsError("cloudformation", "GetTemplateSummary", "ValidationError");
      return { Parameters: Object.keys(record.parameters).map((ParameterKey) => ({ ParameterKey })) };
    },
    "cloudformation:DescribeStackEvents": () => ({ StackEvents: [] }),
    "cloudformation:DescribeStackSet": () => ({ StackSet: { StackSetName: "wardensec-spoke", Status: "ACTIVE" } }),
    "cloudformation:ListStackInstances": () => ({
      Summaries: [
        { Account: ACCOUNT, Region: REGION, Status: "CURRENT" },
        { Account: MEMBER_ACCOUNT, Region: REGION, Status: "CURRENT" },
      ],
    }),
    "cloudtrail:LookupEvents": (input) => {
      const attribute = (input.LookupAttributes as readonly { AttributeKey: string; AttributeValue: string }[])[0];
      const entries = trail[`${attribute?.AttributeKey}=${attribute?.AttributeValue}`] ?? [];
      return { Events: entries.map(trailEvent) };
    },
    "route53:GetHostedZone": () => ({
      HostedZone: { Id: `/hostedzone/${ZONE_ID}`, Name: `${ZONE}.` },
      DelegationSet: { NameServers: [...ZONE_NAME_SERVERS] },
    }),
    "acm:DescribeCertificate": () => ({
      Certificate: {
        CertificateArn: CERTIFICATE_ARN,
        DomainName: CONSOLE,
        SubjectAlternativeNames: [CONSOLE, SIGNER],
        Status: "ISSUED",
        NotAfter: new Date(now.getTime() + 300 * DAY_MS),
      },
    }),
    "elasticloadbalancing:DescribeListeners": () => ({
      Listeners: [
        {
          ListenerArn: LISTENER_ARN,
          Port: 443,
          Protocol: "HTTPS",
          Certificates: [{ CertificateArn: CERTIFICATE_ARN }],
        },
        {
          ListenerArn: `${LISTENER_ARN.slice(0, -16)}2222222222222222`,
          Port: 80,
          Protocol: "HTTP",
        },
      ],
    }),
    "elasticloadbalancing:DescribeRules": () => ({ Rules: listenerRules() }),
    "elasticloadbalancing:DescribeTargetHealth": (input) => ({
      TargetHealthDescriptions:
        byName(input, "TargetGroupArn", {
          // the chart's two console replicas at standard size
          [TG_CONSOLE]: [
            { Target: { Id: "10.0.40.12", Port: 8080 }, TargetHealth: { State: "healthy" } },
            { Target: { Id: "10.0.40.13", Port: 8080 }, TargetHealth: { State: "healthy" } },
          ],
          [TG_SIGNER]: [{ Target: { Id: SIGNER_ALIAS }, TargetHealth: { State: "healthy" } }],
        }) ?? [],
    }),
    "wafv2:GetWebACLForResource": () => ({
      WebACL: {
        Name: "wardensec-edge",
        ARN: `arn:aws:wafv2:${REGION}:${ACCOUNT}:regional/webacl/wardensec-edge/1`,
      },
    }),
    "cognito-idp:AdminGetUser": (input) => {
      if (input.Username !== OPERATOR) throw awsError("cognito-idp", "AdminGetUser", "UserNotFoundException");
      return cognitoUserAnswer();
    },
    // The pool this release launches, which sets MfaConfiguration ON unconditionally (wardensec-edge.yaml UserPool).
    "cognito-idp:DescribeUserPool": (input) => {
      if (input.UserPoolId !== USER_POOL_ID)
        throw awsError("cognito-idp", "DescribeUserPool", "ResourceNotFoundException");
      return { UserPool: { Id: USER_POOL_ID, Name: USER_POOL_NAME, MfaConfiguration: "ON" } };
    },
    "secretsmanager:DescribeSecret": (input) => {
      if (input.SecretId === BOOTSTRAP_SECRET && bootstrapCreated !== null) {
        return { Name: BOOTSTRAP_SECRET, CreatedDate: bootstrapCreated };
      }
      throw awsError("secretsmanager", "DescribeSecret", "ResourceNotFoundException");
    },
    "sns:ListSubscriptionsByTopic": () => ({
      Subscriptions: [
        {
          SubscriptionArn: `${PAGER_TOPIC}:0a1b2c3d-1111-4222-8333-444455556666`,
          Protocol: "email",
          Endpoint: "pager@example.com",
        },
      ],
    }),
    // Two callers share this action: the run metrics R13 reads, and the estate screen's trail-bucket size. The
    // fixture answers by the query id it was asked for, the way CloudWatch does.
    "cloudwatch:GetMetricData": (input) => {
      const ids = (input.MetricDataQueries as { Id?: string }[] | undefined)?.map((q) => q.Id) ?? [];
      if (ids.includes("laneage")) {
        return {
          MetricDataResults: [
            {
              Id: "laneage",
              Timestamps: [new Date(NOW.getTime() - 60_000)],
              Values: [1],
              StatusCode: "Complete",
            },
          ],
        };
      }
      if (ids.includes("trailbucket")) {
        return {
          MetricDataResults: [
            {
              Id: "trailbucket",
              Timestamps: [daysBefore(1), daysBefore(2)],
              Values: [TRAIL_BUCKET_BYTES, TRAIL_BUCKET_BYTES - TRAIL_BUCKET_DAILY_GROWTH],
              StatusCode: "Complete",
            },
          ],
        };
      }
      return {
        MetricDataResults: [metricResult("ran", metrics.ran), metricResult("errors", metrics.errors)],
      };
    },
    "eks:DescribeCluster": () => ({
      cluster: {
        name: CLUSTER,
        arn: CLUSTER_ARN,
        version: "1.33",
        endpoint: CLUSTER_ENDPOINT,
        certificateAuthority: { data: CLUSTER_CA },
        resourcesVpcConfig: {
          vpcId: VPC_ID,
          clusterSecurityGroupId: "sg-0bbbbbbbbbbbbbbbb",
          subnetIds: [NODE_SUBNET, PUBLIC_SUBNET],
        },
        identity: { oidc: { issuer: `https://${OIDC_HOST}` } },
      },
    }),
    "eks:DescribeAddon": (input) => {
      const found = byName(input, "addonName", {
        "eks-pod-identity-agent": { addon: { addonName: "eks-pod-identity-agent", status: "ACTIVE" } },
        "vpc-cni": {
          addon: { addonName: "vpc-cni", status: "ACTIVE", configurationValues: '{"enableNetworkPolicy":"true"}' },
        },
      });
      if (found === undefined) throw awsError("eks", "DescribeAddon", "ResourceNotFoundException", 404);
      return found;
    },
    "eks:ListNodegroups": () => ({ nodegroups: ["system", "wardensec"] }),
    "eks:DescribeNodegroup": (input) =>
      byName(input, "nodegroupName", {
        system: { nodegroup: { nodegroupName: "system", labels: { role: "system" } } },
        wardensec: {
          nodegroup: {
            nodegroupName: "wardensec",
            subnets: [NODE_SUBNET],
            labels: { "node-group": "wardensec" },
            taints: [{ key: "dedicated", value: "wardensec", effect: "NO_SCHEDULE" }],
          },
        },
      }),
    "eks:ListPodIdentityAssociations": () => ({
      associations: [
        { associationId: "a-0123456789abcdef0", namespace: "wardensec-console", serviceAccount: "wardensec-console" },
      ],
    }),
    "iam:GetRole": (input) => {
      const roles: Record<string, string> = {
        "wardensec-iac-deploy": MFA_TRUST,
        "wardensec-analyst": MFA_TRUST,
        "wardensec-operator": MFA_TRUST,
        "wardensec-policy-check": githubTrust(`repo:${REPOSITORY.owner}/${REPOSITORY.name}:ref:refs/heads/main`),
        // The base stack's two roles, which the hub names by ARN.
        "Wardensec-Deploy": MFA_TRUST,
        "Wardensec-Installer": MFA_TRUST,
      };
      const name = String(input.RoleName);
      const document = roles[name];
      if (document === undefined) throw awsError("iam", "GetRole", "NoSuchEntityException", 404);
      return {
        Role: { RoleName: name, Arn: `arn:aws:iam::${ACCOUNT}:role/${name}`, AssumeRolePolicyDocument: document },
      };
    },
    "iam:GetOpenIDConnectProvider": () => ({ Url: OIDC_HOST }),
    "iam:SimulatePrincipalPolicy": (input) => {
      const action = String((input.ActionNames as readonly string[])[0]);
      return {
        EvaluationResults: [
          {
            EvalActionName: action,
            EvalDecision: action === "elasticloadbalancing:ModifyRule" ? "explicitDeny" : "allowed",
          },
        ],
      };
    },
    "organizations:DescribeOrganization": () => ({ Organization: { Id: ORG_ID, MasterAccountId: MANAGEMENT_ACCOUNT } }),
    "organizations:ListRoots": () => ({
      Roots: [
        {
          Id: ROOT_ID,
          PolicyTypes: [
            { Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" },
            { Type: "RESOURCE_CONTROL_POLICY", Status: "ENABLED" },
          ],
        },
      ],
    }),
    // What wardensec-org attaches, per target: the hub account carries the guard's hub copy and the install guard,
    // each target OU the member copy, and both the data-read RCP; the root only FullAWSAccess.
    "organizations:ListPoliciesForTarget": (input) =>
      byName(input, "Filter", {
        SERVICE_CONTROL_POLICY: {
          Policies: [
            { Id: "p-FullAWSAccess", Name: "FullAWSAccess" },
            ...(input.TargetId === ACCOUNT
              ? [
                  { Id: "p-guardhub001", Name: "Wardensec-Guard-Hub" },
                  { Id: "p-install0001", Name: "Wardensec-Install-Guard" },
                ]
              : String(input.TargetId).startsWith("ou-")
                ? [{ Id: "p-guardmem001", Name: "Wardensec-Guard-Member" }]
                : []),
          ],
        },
        RESOURCE_CONTROL_POLICY: {
          Policies:
            input.TargetId === ACCOUNT || String(input.TargetId).startsWith("ou-")
              ? [{ Id: "p-nodata0001", Name: "Wardensec-NoData" }]
              : [],
        },
      }),
    "organizations:DescribePolicy": (input) =>
      byName(input, "PolicyId", {
        "p-guardhub001": { Policy: { Content: GUARD_HUB_CONTENT } },
        "p-guardmem001": { Policy: { Content: GUARD_MEMBER_CONTENT } },
        "p-install0001": { Policy: { Content: INSTALL_GUARD_CONTENT } },
        "p-nodata0001": { Policy: { Content: RCP_CONTENT } },
      }),
    "organizations:ListAccounts": () => ({
      Accounts: [
        { Id: ACCOUNT, Name: "example-hub" },
        { Id: MEMBER_ACCOUNT, Name: "example-member" },
      ],
    }),
    "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: vpcEndpoints() }),
    // The estate screen's five reads (src/install/estate.ts). The defaults answer as a real, slightly untidy account
    // does: two clusters, a trail with data events, no analyzer yet.
    "eks:ListClusters": () => ({ clusters: [WATCHED_CLUSTER, CLUSTER] }),
    "iam:GetAccountSummary": () => ({ SummaryMap: { Roles: ACCOUNT_ROLES, Users: ACCOUNT_USERS } }),
    "accessanalyzer:ListAnalyzers": () => ({ analyzers: [] }),
    "cloudtrail:DescribeTrails": () => ({
      trailList: [
        {
          Name: TRAIL_NAME,
          TrailARN: TRAIL_ARN,
          S3BucketName: TRAIL_BUCKET,
          HomeRegion: REGION,
          IsMultiRegionTrail: true,
        },
      ],
    }),
    "cloudtrail:GetEventSelectors": () => ({
      EventSelectors: [{ DataResources: [{ Type: "AWS::S3::Object", Values: ["arn:aws:s3"] }] }],
    }),
    // The node's own subnet, and a public one beside it so a test can move the node group and watch R9 refuse. The
    // SubnetIds filter is honoured, because every caller passes one and a fake that ignores it would answer with a
    // subnet nobody asked about.
    "ec2:DescribeSubnets": (input) => {
      const all = [
        {
          SubnetId: NODE_SUBNET,
          VpcId: VPC_ID,
          CidrBlock: "10.0.128.0/20",
          AvailabilityZone: `${REGION}a`,
          MapPublicIpOnLaunch: false,
        },
        {
          SubnetId: PUBLIC_SUBNET,
          VpcId: VPC_ID,
          CidrBlock: "10.0.0.0/20",
          AvailabilityZone: `${REGION}a`,
          MapPublicIpOnLaunch: true,
        },
      ];
      const wanted = Array.isArray(input.SubnetIds) ? (input.SubnetIds as string[]) : null;
      return { Subnets: wanted === null ? all : all.filter((s) => wanted.includes(s.SubnetId)) };
    },
    "ec2:DescribeRouteTables": () => ({
      RouteTables: [
        {
          RouteTableId: NODE_ROUTE_TABLE,
          Associations: [{ SubnetId: NODE_SUBNET }],
          Routes: [
            { DestinationCidrBlock: "10.0.0.0/16", GatewayId: "local", State: "active" },
            { DestinationCidrBlock: "0.0.0.0/0", NatGatewayId: NODE_NAT_GATEWAY, State: "active" },
            { DestinationPrefixListId: "pl-0123456789abcdef0", GatewayId: "vpce-0123456789abcdef0", State: "active" },
          ],
        },
        {
          RouteTableId: PUBLIC_ROUTE_TABLE,
          Associations: [{ Main: true }, { SubnetId: PUBLIC_SUBNET }],
          Routes: [
            { DestinationCidrBlock: "10.0.0.0/16", GatewayId: "local", State: "active" },
            { DestinationCidrBlock: "0.0.0.0/0", GatewayId: "igw-0123456789abcdef0", State: "active" },
          ],
        },
      ],
    }),
    "ec2:DescribeNatGateways": () => ({
      NatGateways: [
        {
          NatGatewayId: NODE_NAT_GATEWAY,
          State: "available",
          NatGatewayAddresses: [{ PublicIp: NODE_NAT_ADDRESS }],
        },
      ],
    }),
    "ec2:DescribeVpcs": () => ({
      Vpcs: [
        {
          VpcId: VPC_ID,
          CidrBlock: "10.0.0.0/16",
          CidrBlockAssociationSet: [{ CidrBlock: "10.0.0.0/16", CidrBlockState: { State: "associated" } }],
        },
      ],
    }),
  };
  return { ...defaults, ...opts.routes };
}

// The two fields AdminGetUser carries only where an MFA preference was written, which SetUserMFAPreference and
// AdminSetUserMFAPreference are the only callers to do. A test that wants that case asks for it by name; the default
// answer below carries neither, because the recorded live response for an operator who enrolled through managed
// login's mandatory MFA_SETUP carries neither. A default that hard-coded both would make every assertion about the
// second factor an assertion about a shape AWS does not produce on this install path.
export const MFA_PREFERENCE = {
  PreferredMfaSetting: "SOFTWARE_TOKEN_MFA",
  UserMFASettingList: ["SOFTWARE_TOKEN_MFA"],
} as const;

export function cognitoUserAnswer(overrides: Readonly<Record<string, unknown>> = {}): Record<string, unknown> {
  return {
    Username: OPERATOR_SUB,
    UserAttributes: [
      { Name: "sub", Value: OPERATOR_SUB },
      { Name: "email", Value: OPERATOR },
      { Name: "email_verified", Value: "true" },
    ],
    UserCreateDate: USER_CREATED,
    UserLastModifiedDate: PASSWORD_CHANGED,
    Enabled: true,
    UserStatus: "CONFIRMED",
    ...overrides,
  };
}

export function listenerRules(): Record<string, unknown>[] {
  const signIn = {
    Type: "authenticate-cognito",
    Order: 1,
    AuthenticateCognitoConfig: {
      UserPoolArn: POOL_ARN,
      UserPoolClientId: CLIENT_ID,
      UserPoolDomain: "wardensec-edge-abcdefgh",
      OnUnauthenticatedRequest: "authenticate",
      SessionCookieName: "WardensecConsoleAuth",
    },
  };
  return [
    { RuleArn: ruleArn("0000000000000001"), Priority: "1", Actions: [{ Type: "fixed-response", Order: 1 }] },
    { RuleArn: ruleArn("0000000000000005"), Priority: "5", Actions: [signIn, { Type: "forward", Order: 2 }] },
    { RuleArn: ruleArn("0000000000000010"), Priority: "10", Actions: [signIn, { Type: "forward", Order: 2 }] },
    { RuleArn: ruleArn("0000000000000020"), Priority: "20", Actions: [signIn, { Type: "forward", Order: 2 }] },
    {
      RuleArn: ruleArn("default"),
      Priority: "default",
      IsDefault: true,
      Actions: [{ Type: "fixed-response", Order: 1 }],
    },
  ];
}

export function bundle(overrides: Partial<BundleFiles> = {}): BundleFiles {
  return { capabilities: () => MANIFEST, psl: () => loadPinnedPsl(), ...overrides };
}

// A visible source: the operators and the quorum the merged the roster asks for, solo unless a test says so.
export function visibleSigning(
  operators: readonly { email: string; credentials: number }[],
  approvals: ApprovalQuorum = { ...SOLO_APPROVALS },
): SigningPasskeys {
  return { visible: true, approvals, operators };
}

export const ONE_SIGNER: SigningPasskeys = visibleSigning([{ email: OPERATOR, credentials: 1 }]);

export interface Estate {
  ctx: InstallContext;
  aws: FakeAws;
  dns: ReturnType<typeof fakeDns>;
  probe: ReturnType<typeof fakeProbe>;
  deps: RowDeps;
}

export function estate(opts: EstateOptions = {}): Estate {
  const routes = estateRoutes(opts);
  const aws = fakeAws(routes);
  const dns = fakeDns(opts.dns);
  const probe = fakeProbe(opts.probe);
  const edge = stackRecord(
    { id: EDGE_STACK_ID, name: EDGE_STACK, status: "CREATE_COMPLETE", createdAt: EDGE_CREATED, lastUpdatedAt: null },
    edgeParameters(),
    edgeOutputs(),
    opts.edge,
  );
  const signing = opts.signing ?? ONE_SIGNER;
  const deps: RowDeps = {
    settings: settings(opts.settings),
    bundle: bundle(opts.bundle),
    signing: { read: () => Promise.resolve(signing) },
    ...(opts.targetOus === null ? {} : { targetOus: opts.targetOus ?? [TARGET_OU] }),
    ...(opts.clusterApis === undefined ? {} : { clusterApis: opts.clusterApis }),
    ...(opts.controllers === undefined ? {} : { controllers: opts.controllers }),
    ...(opts.workloads === undefined ? {} : { workloads: opts.workloads }),
    ...(opts.chartRelease === undefined ? {} : { chartRelease: opts.chartRelease }),
    ...(opts.imagesPolicy === undefined ? {} : { imagesPolicy: opts.imagesPolicy }),
    ...(opts.genesis === undefined ? {} : { genesis: opts.genesis }),
  };
  const ctx: InstallContext = {
    aws,
    dns,
    probe,
    release: {
      v: 1,
      release: RELEASE,
      commit: "",
      created: "",
      region: REGION,
      files: {},
      capabilities_sha256: MANIFEST.sha256,
    },
    stack: edgeStackFacts(edge),
    now: opts.now ?? NOW,
  };
  return { ctx, aws, dns, probe, deps };
}

// Everything a read in this fixture can legitimately put on the page beyond the estate in `settings`: the global
// region the hub-global stack lives in, the other accounts this organization lists, the zone and the name servers DNS
// answers with, and the vendors whose host names are release-wide rather than anybody's estate. A row may print these
// because in this fixture a row that printed one read it.
const READ_HERE: readonly string[] = [
  GLOBAL_REGION,
  MEMBER_ACCOUNT,
  MANAGEMENT_ACCOUNT,
  ZONE,
  COGNITO_DOMAIN,
  OIDC_HOST,
  TRAIL_BUCKET,
  RELEASE_BUCKET,
  ...ZONE_NAME_SERVERS,
  ...OLD_NAME_SERVERS,
  ...PARENT_NAME_SERVERS,
];

// Host suffixes that belong to a vendor rather than to an estate: AWS's own service and console endpoints, and the
// three third parties this release names in its own words. A region inside one of these is checked separately, so an
// AWS endpoint in a region nobody read is still caught.
const VENDOR_HOSTS =
  /(?:^|\.)(?:amazonaws\.com|amazoncognito\.com|aws\.amazon\.com|slack\.com|github\.com|cloudflare\.com)$/;

// Things that end in a dotted suffix without being a host name.
const NOT_A_HOST = /\.(?:md|ts|js|mjs|cjs|json|ya?ml|txt|zip|sh|html|css|png|dat|lock|log|example)$/;

// An e-mail address is a person the stack named, not an address this page read anything from, so its domain is not
// held to the rule below. Rows print operator addresses constantly and none of them is a claim about the estate.
const EMAIL = /[\w.+-]+@[\w.-]+/g;

const ACCOUNT_ID = /\d{12}/g;
const REGION_TOKEN = /\b(?:af|ap|ca|cn|eu|il|me|mx|sa|us)-[a-z]+-\d\b/g;
const HOST_TOKEN = /\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}\b/g;

// A label that says the line is this release's declaration rather than a read. R3's provenance line and its
// value-bearing labels carry the word, and nothing else on the page does.
const DECLARED = /declared|where these lines come from/i;

function provenanceIssues(result: CheckResult, s: ResponderSettings): string[] {
  const accounts = new Set([s.account, ...READ_HERE]);
  const regions = new Set([s.region, ...READ_HERE]);
  const hosts = [s.consoleHostname, s.signingHostname, s.cognitoDomain, ...READ_HERE];
  const issues: string[] = [];
  for (const item of result.evidence) {
    if (DECLARED.test(item.label)) continue;
    for (const id of item.value.match(ACCOUNT_ID) ?? []) {
      if (!accounts.has(id)) issues.push(`${item.label} names account ${id}, which nobody read`);
    }
    for (const region of item.value.match(REGION_TOKEN) ?? []) {
      if (!regions.has(region)) issues.push(`${item.label} names region ${region}, which nobody read`);
    }
    for (const host of item.value.toLowerCase().replace(EMAIL, " ").match(HOST_TOKEN) ?? []) {
      if (NOT_A_HOST.test(host) || VENDOR_HOSTS.test(host)) continue;
      if (!hosts.some((h) => host === h.toLowerCase() || host.endsWith(`.${h.toLowerCase()}`))) {
        issues.push(`${item.label} names host ${host}, which nobody read`);
      }
    }
  }
  return issues;
}

// What every row result must satisfy whatever its status: a problem carries a fix; a fix is at most 400 characters;
// only a waiting row asks to be checked again; no text looks like a secret; and no evidence value names an account, a
// region or a host that nobody read unless its label says the line is a declaration. That last one is the product's
// central rule as an assertion. R3 rendered the release's capability manifest — built against the repository's
// fictional estate on purpose — in the same grammar as every live-read row, under a page sentence saying everything
// below was read live, and no row test could see it, because the fixture built the manifest from the same constants as
// the estate. It is checked here rather than in R3's own test so that the whole page is held to it.
export function shapeIssues(result: CheckResult, s: ResponderSettings = settings()): string[] {
  const issues: string[] = [];
  if (result.status === "problem" && result.fix === undefined) issues.push("a problem without a fix");
  if (result.fix !== undefined && result.fix.text.length > 400) issues.push("a fix longer than 400 characters");
  if ((result.retryAfterSec !== undefined) !== (result.status === "waiting"))
    issues.push("retryAfterSec off a waiting row");
  const texts = [
    result.summary,
    ...result.evidence.flatMap((e) => [e.label, e.value]),
    result.fix?.text ?? "",
    result.fix?.copy ?? "",
  ];
  if (texts.some((t) => /xox[abprs]-|AKIA[0-9A-Z]{16}|sk-or-/.test(t))) issues.push("a secret-shaped value");
  issues.push(...provenanceIssues(result, s));
  return issues;
}
