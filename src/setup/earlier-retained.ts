import type { Transport } from "../awslite/http.js";
import { PLAIN_ARN } from "../cli/footprint-view.js";
import { wrapLine } from "../cli/terminal.js";
import { regionalPriceSource } from "../footprint/list-prices.js";
import { kindOfArn, type ParsedArn, parseArn } from "../footprint/live.js";
import { priceOf } from "../footprint/prices.js";
import { footprintReadReason } from "../footprint/read.js";
import { earlierBucketLock } from "../footprint/survivor-report.js";
import { type CredentialSnapshot, runtimeAwsCaller, type SdkLoader } from "../install/aws-call.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import { REINSTALL_RETENTION } from "../model/recovery-words.js";
import { displayNameOf } from "../normalise/handles.js";
import { displayName } from "../render/escape.js";
import { usd } from "./act.js";
import { INSTALL_TAG_KEYS, installTagged, readTaggedState, TAG_STATE_READS } from "./footprint.js";

// What earlier installs left in this account, found by the after-uninstall tag search and priced before approval.

/** The CloudFormation type of a tagged ARN, for the kinds the price list knows; any other keeps its ARN kind. */
const PRICED_KINDS: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  "access-analyzer": { analyzer: "AWS::AccessAnalyzer::Analyzer" },
  acm: { certificate: "AWS::CertificateManager::Certificate" },
  athena: { workgroup: "AWS::Athena::WorkGroup" },
  cloudwatch: { alarm: "AWS::CloudWatch::Alarm", dashboard: "AWS::CloudWatch::Dashboard" },
  "cognito-idp": { userpool: "AWS::Cognito::UserPool" },
  ec2: {
    "elastic-ip": "AWS::EC2::EIP",
    "internet-gateway": "AWS::EC2::InternetGateway",
    natgateway: "AWS::EC2::NatGateway",
    "route-table": "AWS::EC2::RouteTable",
    "security-group": "AWS::EC2::SecurityGroup",
    subnet: "AWS::EC2::Subnet",
    vpc: "AWS::EC2::VPC",
    "vpc-endpoint": "AWS::EC2::VPCEndpoint",
    "vpc-peering-connection": "AWS::EC2::VPCPeeringConnection",
  },
  ecr: { repository: "AWS::ECR::Repository" },
  ecs: { cluster: "AWS::ECS::Cluster", service: "AWS::ECS::Service" },
  eks: { nodegroup: "AWS::EKS::Nodegroup" },
  elasticloadbalancing: {
    loadbalancer: "AWS::ElasticLoadBalancingV2::LoadBalancer",
    targetgroup: "AWS::ElasticLoadBalancingV2::TargetGroup",
  },
  events: { "event-bus": "AWS::Events::EventBus", rule: "AWS::Events::Rule" },
  glue: { database: "AWS::Glue::Database", table: "AWS::Glue::Table" },
  iam: { policy: "AWS::IAM::ManagedPolicy", role: "AWS::IAM::Role" },
  kms: { key: "AWS::KMS::Key" },
  lambda: { function: "AWS::Lambda::Function" },
  logs: { "log-group": "AWS::Logs::LogGroup" },
  route53: { hostedzone: "AWS::Route53::HostedZone" },
  route53resolver: { "resolver-query-log-config": "AWS::Route53Resolver::ResolverQueryLoggingConfig" },
  scheduler: { schedule: "AWS::Scheduler::Schedule", "schedule-group": "AWS::Scheduler::ScheduleGroup" },
  secretsmanager: { secret: "AWS::SecretsManager::Secret" },
  servicediscovery: {
    namespace: "AWS::ServiceDiscovery::PrivateDnsNamespace",
    service: "AWS::ServiceDiscovery::Service",
  },
  ssm: { parameter: "AWS::SSM::Parameter" },
};
const UNTYPED: Readonly<Record<string, string>> = {
  s3: "AWS::S3::Bucket",
  sns: "AWS::SNS::Topic",
  sqs: "AWS::SQS::Queue",
};

function kindOf(parsed: ParsedArn): string {
  const { service, resource } = parsed;
  if (Object.hasOwn(UNTYPED, service) && !resource.includes("/")) return UNTYPED[service] as string;
  if (service === "signer" && resource.startsWith("/signing-profiles/")) return "AWS::Signer::SigningProfile";
  if (service === "wafv2" && resource.includes("/webacl/")) return "AWS::WAFv2::WebACL";
  if (service === "wafv2" && resource.includes("/ipset/")) return "AWS::WAFv2::IPSet";
  const type = /^([a-z][a-z0-9-]{0,40})[/:]/.exec(resource)?.[1];
  return (type === undefined ? undefined : PRICED_KINDS[service]?.[type]) ?? kindOfArn(parsed);
}

export interface EarlierRetainedResource {
  readonly arn: string;
  readonly kind: string;
  readonly installId?: string;
  readonly matchedTags?: readonly string[];
  readonly usd_month: number | null;
  readonly priceLine: string;
  readonly stateUnread?: true;
  readonly lock?: string;
}

export interface EarlierRetainedRead {
  readonly region: string;
  readonly items: readonly EarlierRetainedResource[];
  readonly unread?: string;
}

/** A tagged ARN's kind and its list price where it stands. */
export function priceEarlierResource(arn: string, region: string): Omit<EarlierRetainedResource, "arn" | "installId"> {
  const parsed = parseArn(arn);
  const kind = parsed === null ? "unknown" : kindOf(parsed);
  const price = priceOf(kind, {}, parsed?.region || region);
  if (price === null) return { kind, usd_month: null, priceLine: "no list price is known for this kind" };
  if (price.usd_month === null) return { kind, usd_month: null, priceLine: price.usd_basis };
  if (price.usd_month === 0) return { kind, usd_month: 0, priceLine: `no fixed charge (${price.usd_basis})` };
  return { kind, usd_month: price.usd_month, priceLine: `${usd(price.usd_month)} a month (${price.usd_basis})` };
}

export interface ReadEarlierRetainedInput {
  readonly account: string;
  readonly region: string;
  readonly partition: string;
  readonly credentials: CredentialSnapshot;
  /** The install this plan continues, whose resources are not earlier ones. */
  readonly currentInstallId?: string;
  readonly loader?: SdkLoader;
  readonly transport?: Transport;
  readonly now: () => number;
}

/**
 * The after-uninstall tag search in the planner's own session, in the plan's Region and the global one: every resource
 * an earlier install tagged that still stands, priced. It only reads: tag:GetResources, then each resource's own read.
 */
export async function readEarlierRetained(input: ReadEarlierRetainedInput): Promise<EarlierRetainedRead> {
  const found = new Map<string, { region: string; installId: string | undefined }>();
  const unread: string[] = [];
  const matchedTags = new Map<string, Set<string>>();
  const current = new Set<string>();
  for (const region of new Set([input.region, GLOBAL_REGION])) {
    for (const key of INSTALL_TAG_KEYS) {
      try {
        for (const [arn, installId] of await installTagged(region, input.credentials, input.transport, key)) {
          if (installId !== undefined && installId === input.currentInstallId) current.add(arn);
          const parsed = parseArn(arn);
          if (!parsed || parsed.partition !== input.partition || (parsed.account && parsed.account !== input.account))
            continue;
          const keys = matchedTags.get(arn) ?? new Set<string>();
          matchedTags.set(arn, keys.add(key));
          const prior = found.get(arn);
          if (!prior) found.set(arn, { region: parsed.region || region, installId });
          else if (prior.installId !== installId) found.set(arn, { ...prior, installId: undefined });
        }
      } catch (error) {
        unread.push(`${region} (${key}): ${footprintReadReason(error)}`);
      }
    }
  }
  const admin = runtimeAwsCaller({
    region: input.region,
    allow: [
      ...TAG_STATE_READS,
      ["s3", "ListObjectVersions"],
      ["s3", "GetObjectRetention"],
      ["s3", "GetObjectLegalHold"],
    ],
    ...(input.loader === undefined ? {} : { loader: input.loader }),
    credentials: input.credentials,
  });
  const items: EarlierRetainedResource[] = [];
  for (const arn of [...found.keys()].sort()) {
    const { region, installId } = found.get(arn) as { region: string; installId: string | undefined };
    if (current.has(arn)) continue;
    const state = await readTaggedState(
      admin,
      arn,
      { account: input.account, region, partition: input.partition },
      input,
    );
    // Gone, or only AWS's record of it (a key pending deletion): nothing stands to cost anything.
    if (state.is === "gone" || state.is === "record") continue;
    const tagged = {
      arn,
      matchedTags: [...(matchedTags.get(arn) ?? [])],
      ...(installId === undefined ? {} : { installId }),
    };
    if (state.is === "unread") {
      const parsed = parseArn(arn);
      items.push({
        ...tagged,
        kind: parsed === null ? "unknown" : kindOf(parsed),
        usd_month: null,
        priceLine: "cost not known: its state could not be read",
        stateUnread: true,
      });
      continue;
    }
    const priced = priceEarlierResource(arn, input.region);
    const bucket = parseArn(arn)?.resource ?? "";
    const scoped =
      installId !== undefined &&
      /^[a-z2-7]{8}$/.test(installId) &&
      (bucket === `wardensec-state-${input.account}-${installId}` ||
        (bucket.replace(/-g[0-9]{1,4}$/, "") === `wardensec-authority-${input.account}-${installId}` &&
          /-g[0-9]{1,4}$/.test(bucket)));
    const lock =
      priced.kind === "AWS::S3::Bucket" && scoped
        ? await earlierBucketLock(admin, input.account, bucket, region)
        : undefined;
    items.push({ ...tagged, ...priced, ...(lock === undefined ? {} : { lock }) });
  }
  return {
    region: input.region,
    items,
    ...(unread.length === 0 ? {} : { unread: `tag:GetResources failed (${unread.join("; ")})` }),
  };
}

const shown = (value: string): string => displayName(displayNameOf(value));
// An ARN AWS formed prints in full, as the after-uninstall search prints it; anything else is fenced as estate text.
const arnText = (arn: string): string => (PLAIN_ARN.test(arn) ? `‹${arn}›` : shown(arn));
const installText = (id: string): string => (/^[a-z2-7]{8}$/.test(id) ? id : shown(id));

/** What the priced resources come to a month, and how many of them that leaves out. */
function subtotalOf(items: readonly EarlierRetainedResource[]): string {
  const unread = items.filter((item) => item.stateUnread).length;
  const unpriced = items.filter((item) => !item.stateUnread && item.usd_month === null).length;
  const cents = items.reduce((n, item) => n + (item.stateUnread ? 0 : Math.round((item.usd_month ?? 0) * 100)), 0);
  const subtotal =
    unpriced + unread === items.length
      ? "no fixed monthly estimate available"
      : cents === 0
        ? "no fixed monthly charge plus usage"
        : `about ${usd(cents / 100)} a month plus usage`;
  const extra = unpriced === 0 ? "" : `; ${unpriced} without a fixed monthly estimate`;
  return `${subtotal}${extra}${unread === 0 ? "" : `; left out ${unread} whose state could not be read`}`;
}

/** What the search read as standing, apart from what it found by tag and could not read. */
export function earlierCounts(read: EarlierRetainedRead) {
  return {
    standing: read.items.filter((item) => !item.stateUnread),
    unchecked: read.items.filter((item) => item.stateUnread),
  };
}

/** The same on a crowded approval screen: how many and what they cost. The saved plan names each one. */
export function earlierRetainedBrief(read: EarlierRetainedRead | undefined): string[] {
  if (read === undefined || (read.items.length === 0 && read.unread === undefined)) return [];
  const { standing, unchecked } = earlierCounts(read);
  const found = [
    ...(standing.length === 0
      ? []
      : [`${standing.length} still ${standing.length === 1 ? "stands" : "stand"}, ${subtotalOf(standing)}`]),
    ...(unchecked.length === 0
      ? []
      : [
          `${unchecked.length} could not be checked, so ${unchecked.length === 1 ? "its" : "their"} state and cost are not known`,
        ]),
  ];
  return [
    ...(found.length === 0
      ? []
      : [`Earlier installation resources: ${found.join("; ")}. Names, prices and locks are in the full plan.`]),
    ...(read.unread === undefined
      ? []
      : ["The search for earlier installation resources did not finish (see the full plan)."]),
  ];
}

/** The brief on a screen with no room to spare: the same counts and whether the search finished. */
export function earlierRetainedCounts(read: EarlierRetainedRead | undefined): string[] {
  if (read === undefined || (read.items.length === 0 && read.unread === undefined)) return [];
  const { standing, unchecked } = earlierCounts(read);
  const found = [
    ...(standing.length === 0
      ? []
      : [`${standing.length} still ${standing.length === 1 ? "stands" : "stand"}, ${subtotalOf(standing)}`]),
    ...(unchecked.length === 0 ? [] : [`${unchecked.length} could not be checked`]),
    ...(read.unread === undefined ? [] : ["the search did not finish"]),
  ];
  return [`Earlier installs: ${found.join("; ")} (see the full plan).`];
}

/** The plan's lines for what earlier installs left: each resource with its price line, then the subtotal. */
export function earlierRetainedLines(read: EarlierRetainedRead | undefined, width?: number): string[] {
  if (read === undefined || (read.items.length === 0 && read.unread === undefined)) return [];
  const wrap = (text: string, indent = "    "): string[] =>
    width === undefined ? [text] : wrapLine(text, width, indent);
  const keys = INSTALL_TAG_KEYS.filter((key) => read.items.some((item) => item.matchedTags?.includes(key)));
  const lines = [
    "Earlier installation resources",
    keys.length
      ? `Resources tagged ${keys.join(" or ")}, read with your own session`
      : "Install tag search, read with your own session",
  ];
  for (const item of read.items) {
    const install = item.installId === undefined ? " (install unknown)" : ` (install ${installText(item.installId)})`;
    lines.push(...wrap(`  ${item.kind} ${arnText(item.arn)}${install} · ${item.priceLine}`));
    if (item.kind === "AWS::S3::Bucket") lines.push(...wrap(`    Object Lock: ${item.lock ?? "lock end unknown"}.`));
    if (item.kind === "AWS::KMS::Key")
      lines.push(...wrap("    No Object Lock deadline. Check ledger log use before scheduling key deletion."));
  }
  if (read.items.length > 0)
    lines.push(
      ...wrap(`  Tagged resource subtotal: ${subtotalOf(read.items)}. ${regionalPriceSource(read.region)}.`, "  "),
    );
  if (read.unread !== undefined) lines.push(...wrap(`  Not read: ${read.unread}.`, "  "));
  lines.push(...wrap(REINSTALL_RETENTION));
  return lines;
}
