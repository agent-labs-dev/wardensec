import type { ZodType } from "zod";
import { RELEASE_ORIGIN } from "../../awslite/publication-origin.js";
import {
  type AwsActionPair,
  type AwsCallOptions,
  type CredentialSnapshot,
  runtimeAwsCaller,
  type SdkLoader,
} from "../aws-call.js";
import type { EdgeOutputName, EdgeParameterName, INSTALL_ROWS } from "../contract.js";
import type { ReleaseManifest } from "../release.js";

// The install checklist's contract. Every row is recomputed on page load from AWS and the edge stack; a check only
// reads, within its front end's budget, and a timeout is a problem ("could not check"), never done. A problem always
// carries a fix. Evidence is AWS metadata and never a secret value.

export type RowId = (typeof INSTALL_ROWS)[number]["id"];

export const rowAvailableOn = (hosting: "ecs" | "eks" | undefined, row: string) => hosting !== "ecs" || row !== "R7";

export type CheckStatus = "done" | "waiting" | "needs_you" | "problem" | "not_needed" | "waived" | "unavailable";

export interface Fix {
  text: string;
  link?: string;
  // A command or a record value the operator copies.
  copy?: string;
}

// One observed fact, with the page it came from when the operator would want to open it. A link here is subject to
// exactly the rules a fix's link is: ALLOWED_ACTION_HOSTS, and the page says when it withheld one.
export interface EvidenceItem {
  label: string;
  value: string;
  link?: string;
}

export interface CheckResult {
  id: RowId;
  status: CheckStatus;
  summary: string;
  evidence: EvidenceItem[];
  fix?: Fix;
  observedAt: string;
  // Seconds until the page re-checks itself; only a waiting row carries one.
  retryAfterSec?: number;
}

export interface InstallCheck {
  id: RowId;
  needs: readonly RowId[];
  phase: 1 | 2;
  run(ctx: InstallContext): Promise<CheckResult>;
}

export interface InstallContext {
  // Only the calls.
  aws: ReadOnlyAws;
  dns: PublicDns;
  probe: EdgeProbe;
  release: ReleaseManifest;
  stack: EdgeStackFacts;
  now: Date;
}

// The RESPONDER's budget for one row: a browser is waiting on a page load, and the calls go to regional endpoints from
// inside the VPC.
export const CHECK_BUDGET_MS = 5000;

export const LIMITS = { evidence: 16, label: 80, value: 400, summary: 600, fix: 400, copy: 4000 } as const;

// How long the page waits before checking itself again, in seconds.
export const RECHECK_SOON_SEC = 15;
export const RECHECK_LATER_SEC = 300;
export const RECHECK_MAX_SEC = 900;

export function recheckSeconds(asked: number | undefined): number {
  if (asked === undefined || !Number.isFinite(asked)) return RECHECK_SOON_SEC;
  return Math.min(RECHECK_MAX_SEC, Math.max(RECHECK_SOON_SEC, Math.round(asked)));
}

// The product's website, where the install and its guided steps are documented; the one place its host is written.
export const SITE_HOST = new URL(RELEASE_ORIGIN).host;

export const ALLOWED_ACTION_HOSTS: readonly RegExp[] = [
  /^([a-z0-9-]+\.)?console\.aws\.amazon\.com$/,
  /^signin\.aws\.amazon\.com$/,
  /^github\.com$/,
  new RegExp(`^${SITE_HOST.replaceAll(".", "\\.")}$`),
  /^dash\.cloudflare\.com$/,
  /^wardensec-edge-[a-z2-7]{8}\.auth\.[a-z0-9-]+\.amazoncognito\.com$/,
];

export type DnsRecordType = "NS" | "A" | "AAAA" | "CNAME" | "CAA" | "SOA";

export interface DnsAnswer {
  ttl?: number;
  rcode: "NOERROR" | "NXDOMAIN" | "SERVFAIL" | "REFUSED" | "TIMEOUT";
  authoritative: boolean;
  values: string[];
}

// Public DNS only: 1.1.1.1, 8.8.8.8, or a zone's authoritative name server by host name; never the VPC resolver.
export interface PublicDns {
  query(name: string, type: DnsRecordType, server: string): Promise<DnsAnswer>;
}

export interface ProbeResult {
  status: number;
  location: string | null;
}

// One request from outside the edge: no cookies sent, no redirect followed, SNI and Host from the URL unless host says
// otherwise.
export interface EdgeProbe {
  get(url: string, opts?: { host?: string }): Promise<ProbeResult>;
  reachable?(): Promise<boolean>;
}

// The edge stack as DescribeStacks reports it.
export interface EdgeStackFacts {
  stackId: string;
  stackName: string;
  status: string;
  lastUpdatedTime: string | null;
  parameters: Readonly<Partial<Record<EdgeParameterName, string>>>;
  outputs: Readonly<Partial<Record<EdgeOutputName, string>>>;
}

// The setup responder's read scope, as (service, action) pairs: metadata reads only.
export const RESPONDER_ACTIONS = [
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "DescribeStackEvents"],
  ["cloudformation", "GetTemplateSummary"],
  ["cloudformation", "DescribeStackSet"],
  ["cloudformation", "ListStackInstances"],
  ["cloudtrail", "LookupEvents"],
  ["route53", "GetHostedZone"],
  ["route53", "ListResourceRecordSets"],
  ["route53domains", "ListDomains"],
  ["acm", "DescribeCertificate"],
  ["elasticloadbalancing", "DescribeLoadBalancers"],
  ["elasticloadbalancing", "DescribeLoadBalancerAttributes"],
  ["elasticloadbalancing", "DescribeListeners"],
  ["elasticloadbalancing", "DescribeListenerCertificates"],
  ["elasticloadbalancing", "DescribeRules"],
  ["elasticloadbalancing", "DescribeTargetGroups"],
  ["elasticloadbalancing", "DescribeTargetGroupAttributes"],
  ["elasticloadbalancing", "DescribeTargetHealth"],
  ["elasticloadbalancing", "DescribeTags"],
  ["wafv2", "GetWebACLForResource"],
  ["cognito-idp", "DescribeUserPool"],
  ["cognito-idp", "AdminGetUser"],
  ["secretsmanager", "DescribeSecret"],
  ["sns", "ListSubscriptionsByTopic"],
  ["cloudwatch", "GetMetricData"],
  // The five the estate screen adds (src/install/estate.ts). Each is here to replace a quoted number with a measured
  // one, or a claim with a count; none can be resource-scoped to a single name, so each statement in the edge template
  // is scoped as narrowly as its service allows and the widening is stated rather than slipped in:
  //   eks:ListClusters       - the estate's clusters in this region. Cannot be resource-scoped at all.
  //   iam:GetAccountSummary  - the two integers IAM Access Analyzer bills on. Returns counts and enumerates nothing,
  //                            which is why it is here instead of iam:ListRoles and iam:ListUsers.
  //   accessanalyzer:ListAnalyzers - whether an unused-access analyzer already exists, which decides $0 or a bill.
  //   cloudtrail:DescribeTrails / GetEventSelectors - which trail feeds the volume figure, and whether it carries data
  //                            events, which is the fact that separates a few dollars a month from a few hundred.
  ["eks", "ListClusters"],
  ["iam", "GetAccountSummary"],
  ["accessanalyzer", "ListAnalyzers"],
  ["cloudtrail", "DescribeTrails"],
  ["cloudtrail", "GetEventSelectors"],
  ["eks", "DescribeCluster"],
  ["eks", "ListAddons"],
  ["eks", "DescribeAddon"],
  ["eks", "ListNodegroups"],
  ["eks", "DescribeNodegroup"],
  ["eks", "ListPodIdentityAssociations"],
  ["iam", "GetRole"],
  ["iam", "ListAttachedRolePolicies"],
  ["iam", "ListRolePolicies"],
  ["iam", "GetOpenIDConnectProvider"],
  ["iam", "SimulatePrincipalPolicy"],
  ["organizations", "DescribeOrganization"],
  ["organizations", "ListRoots"],
  ["organizations", "ListAccounts"],
  ["organizations", "ListPoliciesForTarget"],
  ["organizations", "DescribePolicy"],
  ["ec2", "DescribeVpcs"],
  ["ec2", "DescribeSubnets"],
  ["ec2", "DescribeRouteTables"],
  ["ec2", "DescribeVpcEndpoints"],
  ["ec2", "DescribeNatGateways"],
  ["ec2", "DescribeNetworkInterfaces"],
  ["ec2", "DescribeSecurityGroups"],
  ["ec2", "DescribeManagedPrefixLists"],
  ["ec2", "GetManagedPrefixListEntries"],
  ["ecr", "DescribeImages"],
] as const satisfies readonly AwsActionPair[];

export type ResponderActionPair = (typeof RESPONDER_ACTIONS)[number];
export type ResponderService = ResponderActionPair[0];
export type ResponderAction<S extends ResponderService> = Extract<ResponderActionPair, readonly [S, string]>[1];

// An AwsCaller whose type admits only RESPONDER_ACTIONS; readOnlyAws() also refuses anything else at run time.
export interface ReadOnlyAws {
  call<S extends ResponderService, T>(
    service: S,
    action: ResponderAction<S>,
    input: Readonly<Record<string, unknown>>,
    output: ZodType<T>,
    opts?: AwsCallOptions,
  ): Promise<T>;
}

export function readOnlyAws(opts: {
  region: string;
  loader?: SdkLoader;
  timeoutMs?: number;
  credentials?: CredentialSnapshot | undefined;
}): ReadOnlyAws {
  return runtimeAwsCaller({
    region: opts.region,
    allow: RESPONDER_ACTIONS,
    loader: opts.loader,
    credentials: opts.credentials,
    timeoutMs: opts.timeoutMs,
  });
}
