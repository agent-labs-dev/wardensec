// What each footprint row costs a month (10). Every figure is a list price from src/footprint/list-prices.ts times a count
// the caller states, so the install card and the Footprint page read one table and never disagree.

import { z } from "zod";
import { FOOTPRINT_SIZES, type FootprintSize, LANE_FOOTPRINT_BUDGETS } from "../install/footprint-size.js";
import node from "../model/embedded-node.json" with { type: "json" };
import { EMBEDDED_NODE_RATE_TYPE, LANE_PRICE_SOURCE, PRICES, referenceRate, regionalRates } from "./list-prices.js";

export type Price = { usd_month: number | null; usd_basis: string };

/** Counts a price may need. Each rule reads only its own. */
export const PriceFacts = z.strictObject({
  zones: z.number().int().nonnegative().optional(),
  endpointType: z.enum(["Interface", "Gateway"]).optional(),
  nodes: z.number().int().nonnegative().optional(),
  nodeInstanceTypes: z.string().optional(),
  nodeCapacityType: z.string().optional(),
  diskGib: z.number().nonnegative().optional(),
  fargate: z
    .strictObject({
      tasks: z.number().int().nonnegative(),
      vcpu: z.number().positive(),
      gib: z.number().positive(),
    })
    .optional(),
  webAclRules: z.number().int().nonnegative().optional(),
  publicIpv4: z.number().int().nonnegative().optional(),
  schedule: z.string().max(120).optional(),
  analyzerType: z.string().max(80).optional(),
  principals: z.number().int().nonnegative().optional(),
});
export type PriceFacts = z.infer<typeof PriceFacts>;

/** Keep the release's shape and disks, replace only its reference count. An unread live size is never a default. */
export function withNodeCount(facts: PriceFacts, count: string | number | null): PriceFacts {
  const nodes = Number(count);
  return { ...facts, nodes: Number.isSafeInteger(nodes) && nodes > 0 ? nodes : undefined };
}

const cents = (n: number) => Math.round(n * 100) / 100;
const month = (hourly: number) => hourly * PRICES.hoursPerMonth;
const usd = (n: number) => `$${n.toFixed(2)}`;
const count = (n: number | undefined) => (n !== undefined && Number.isInteger(n) && n >= 0 ? n : undefined);

const fixed = (usd_month: number, usd_basis: string): Price => ({ usd_month: cents(usd_month), usd_basis });
const none = (usd_basis: string): Price => ({ usd_month: 0, usd_basis });
const unknown = (usd_basis: string): Price => ({ usd_month: null, usd_basis });

const NO_CHARGE = "no charge of its own";

type Rule = (f: PriceFacts) => Price;

const referenceRates = { ...PRICES, interfaceEndpointPerGb: referenceRate("interfaceEndpointPerGb") };
function rules(
  rates:
    | typeof referenceRates
    | {
        [K in keyof typeof referenceRates]: (typeof referenceRates)[K] extends number
          ? number
          : (typeof referenceRates)[K];
      },
): Readonly<Record<string, Rule>> {
  return {
    // ---- the lines the design names as the biggest ----
    "AWS::EC2::VPCEndpoint": (f) => {
      if (f.endpointType === "Gateway") return none("a gateway endpoint has no hourly or data charge");
      const perZone = month(rates.interfaceEndpointHourPerAz);
      const zones = count(f.zones);
      if (f.endpointType !== "Interface" || zones === undefined)
        return unknown(`${usd(perZone)} per zone a month for an interface endpoint; its zones are not known here`);
      return fixed(
        zones * perZone,
        `${usd(perZone)} per zone a month at ${zones} ${zones === 1 ? "zone" : "zones"}, plus ${usd(rates.interfaceEndpointPerGb)} per GB through it`,
      );
    },
    "AWS::EKS::Nodegroup": (f) => {
      const type = f.nodeInstanceTypes ?? node.instanceType;
      if (type !== EMBEDDED_NODE_RATE_TYPE || (f.nodeCapacityType ?? "ON_DEMAND") !== "ON_DEMAND")
        return unknown(`no on-demand list estimate for the configured node shape ${type}`);
      const each = month(rates.nodeHour);
      const nodes = count(f.nodes);
      if (nodes === undefined)
        return unknown(`${usd(each)} per ${type} node a month; the node count is not known here`);
      const disk = f.diskGib;
      const storage = disk === undefined ? "plus their volumes" : `including ${disk} GiB of gp3 per node`;
      return fixed(nodes * (each + (disk ?? 0) * rates.gp3GibMonth), `${nodes} ${type} on demand, ${storage}`);
    },
    "AWS::ElasticLoadBalancingV2::LoadBalancer": (f) => {
      const addresses = count(f.publicIpv4) ?? 0;
      const ipv4 = addresses > 0 ? ` and at least ${addresses} public IPv4 addresses` : "";
      return fixed(
        month(rates.albHour + addresses * rates.publicIpv4Hour),
        `the load balancer's hourly charge${ipv4}, plus capacity units for its traffic`,
      );
    },
    "AWS::WAFv2::WebACL": (f) => {
      const rules = count(f.webAclRules);
      const basis = `${usd(rates.wafWebAclMonth)} for the ACL and ${usd(rates.wafRuleMonth)} per rule a month, plus ${usd(rates.wafPerMillionRequests)} per million requests`;
      if (rules === undefined) return unknown(`${basis}; the rule count is not known here`);
      return fixed(rates.wafWebAclMonth + rules * rates.wafRuleMonth, `${basis}; ${rules} rules`);
    },
    "AWS::EC2::NatGateway": () =>
      fixed(month(rates.natGatewayHour), `the NAT gateway's hourly charge, plus ${usd(rates.natGatewayPerGb)} per GB`),
    "AWS::ECS::Service": ({ fargate }) =>
      fargate === undefined
        ? unknown("Fargate bills per vCPU-hour and per GB-hour; the service's task size and count are not known here")
        : fixed(
            month(fargate.tasks * (fargate.vcpu * rates.fargateVcpuHour + fargate.gib * rates.fargateGibHour)),
            `${fargate.tasks} Fargate tasks at ${fargate.vcpu} vCPU and ${fargate.gib} GiB each, running all month`,
          ),
    "AWS::ServiceDiscovery::PrivateDnsNamespace": () =>
      fixed(
        rates.hostedZoneMonth,
        "the private hosted zone AWS makes for a private name space, a month, plus its queries",
      ),
    "AWS::EC2::EIP": () => fixed(month(rates.publicIpv4Hour), "the public IPv4 address's hourly charge"),

    // ---- small fixed lines ----
    "AWS::KMS::Key": () => fixed(rates.kmsKeyMonth, "a customer managed key a month, plus its requests"),
    "AWS::SecretsManager::Secret": () => fixed(rates.secretMonth, "a secret a month, plus its API calls"),
    "AWS::CloudWatch::Alarm": () => fixed(rates.alarmMonth, "a standard-resolution metric alarm a month"),
    "AWS::CloudWatch::Dashboard": () => fixed(rates.dashboardMonth, "a dashboard a month"),
    "AWS::Logs::MetricFilter": () =>
      fixed(rates.customMetricMonth, "the custom metric it publishes, a month while it receives points"),
    "AWS::Route53::HostedZone": () => fixed(rates.hostedZoneMonth, "a hosted zone a month, plus its queries"),
    "AWS::AccessAnalyzer::Analyzer": (f) => {
      if (f.analyzerType === "ACCOUNT" || f.analyzerType === "ORGANIZATION")
        return none("an external-access analyzer has no charge of its own");
      const each = rates.unusedAccessPrincipalMonth;
      const principals = count(f.principals);
      if (f.analyzerType === undefined || principals === undefined)
        return unknown(`${usd(each)} per role or user a month for unused access; the count is not known here`);
      return fixed(principals * each, `${usd(each)} per role or user a month for unused access; ${principals} watched`);
    },

    // ---- priced by use: no recurring charge for existing ----
    "AWS::S3::Bucket": () => none(`${NO_CHARGE}; storage and requests are billed by use`),
    "AWS::ECR::Repository": () => none(`${NO_CHARGE}; the images it holds are billed per GB a month`),
    "AWS::ECR::PullThroughCacheRule": () => none(`${NO_CHARGE}; the images it caches are billed in their repository`),
    "AWS::Logs::LogGroup": () => none(`${NO_CHARGE}; ${usd(rates.logsPerGb)} per GB written to it, plus storage`),
    "AWS::Lambda::Function": () => none(`${NO_CHARGE}; billed per request and per GB-second it runs`),
    "AWS::SQS::Queue": () => none(`${NO_CHARGE}; billed per request`),
    "AWS::SNS::Topic": () => none(`${NO_CHARGE}; billed per message and per delivery`),
    "AWS::SNS::Subscription": () => none(`${NO_CHARGE}; each delivery is billed on its topic`),
    "AWS::Events::Rule": () =>
      none(`${NO_CHARGE}; AWS service events within the account carry no delivery charge, cross-account ones do`),
    "AWS::Cognito::UserPool": () => none(`${NO_CHARGE}; billed per monthly active user above the tier it starts in`),
    "AWS::Athena::WorkGroup": () => none(`${NO_CHARGE}; each query is billed per TB it scans`),
    "AWS::Glue::Database": () => none(`${NO_CHARGE} within the catalog's first million objects`),
    "AWS::Glue::Table": () => none(`${NO_CHARGE} within the catalog's first million objects`),
    "AWS::Route53::RecordSet": () => none(`${NO_CHARGE}; queries to it are billed on the zone`),
    "AWS::Route53Resolver::ResolverQueryLoggingConfig": () =>
      none(`${NO_CHARGE}; the queries it logs are billed as log ingestion`),
    "AWS::WAFv2::IPSet": () => none(`${NO_CHARGE}; a list only costs through the web ACL rule that uses it`),
    "AWS::WAFv2::LoggingConfiguration": () => none(`${NO_CHARGE}; the requests it logs are billed as log ingestion`),
    "AWS::EC2::VPCPeeringConnection": () => none(`${NO_CHARGE}; data across zones is billed per GB`),
    "AWS::CertificateManager::Certificate": () => none("a public certificate has no charge of its own"),
    "AWS::ServiceDiscovery::Service": () =>
      none(`${NO_CHARGE}; each task registered in it and each lookup are billed by use`),
    "AWS::Scheduler::Schedule": ({ fargate, schedule }) => {
      if (fargate === undefined) return none(`${NO_CHARGE} within the first 14 million invocations a month`);
      const hourly = fargate.tasks * (fargate.vcpu * rates.fargateVcpuHour + fargate.gib * rates.fargateGibHour);
      return none(
        `${fargate.tasks} Fargate tasks at ${schedule ?? "the configured cadence"}, $${hourly.toFixed(4)} per hour with all scheduled tasks running`,
      );
    },
    "AWS::Scheduler::ScheduleGroup": () => none(`${NO_CHARGE}; the schedules in it are billed per invocation`),
    "AWS::Events::EventBus": () =>
      none(`${NO_CHARGE}; events forwarded onto it from another account or region are billed per million`),
    "AWS::Signer::SigningProfile": () => none(`${NO_CHARGE}; signing Lambda code with it carries no charge either`),

    "AWS::SSM::Parameter": () =>
      none("Standard parameter storage has no fixed charge; high-throughput requests are billed separately"),

    // ---- configuration: no charge of its own ----
    ...Object.fromEntries(
      [
        "AWS::IAM::Role",
        "AWS::IAM::User",
        "AWS::IAM::ManagedPolicy",
        "AWS::IAM::OIDCProvider",
        "AWS::KMS::Alias",
        "AWS::S3::BucketPolicy",
        "AWS::SNS::TopicPolicy",
        "AWS::SQS::QueuePolicy",
        "AWS::SecretsManager::ResourcePolicy",
        "AWS::Events::EventBusPolicy",
        "AWS::Logs::ResourcePolicy",
        "AWS::Logs::QueryDefinition",
        "AWS::Lambda::Permission",
        "AWS::Lambda::EventInvokeConfig",
        "AWS::Lambda::Version",
        "AWS::Lambda::Alias",
        "AWS::Lambda::CodeSigningConfig",
        "AWS::EC2::VPC",
        "AWS::EC2::Subnet",
        "AWS::EC2::RouteTable",
        "AWS::EC2::Route",
        "AWS::EC2::SubnetRouteTableAssociation",
        "AWS::EC2::InternetGateway",
        "AWS::EC2::VPCGatewayAttachment",
        "AWS::EC2::SecurityGroup",
        "AWS::EC2::SecurityGroupIngress",
        "AWS::EC2::SecurityGroupEgress",
        "AWS::ECS::Cluster",
        "AWS::ECS::TaskDefinition",
        "AWS::EC2::LaunchTemplate",
        "AWS::EKS::AccessEntry",
        "AWS::EKS::PodIdentityAssociation",
        "AWS::EKS::Addon",
        "AWS::ElasticLoadBalancingV2::Listener",
        "AWS::ElasticLoadBalancingV2::ListenerRule",
        "AWS::ElasticLoadBalancingV2::TargetGroup",
        "AWS::WAFv2::WebACLAssociation",
        "AWS::Cognito::UserPoolDomain",
        "AWS::Cognito::UserPoolClient",
        "AWS::Cognito::UserPoolUser",
        "AWS::Cognito::ManagedLoginBranding",
        "AWS::Route53Resolver::ResolverQueryLoggingConfigAssociation",
        "AWS::CloudFormation::WaitConditionHandle",
        // organization policies and a StackSet carry no charge; what the StackSet rolls out is priced on the member
        // template, once per account.
        "AWS::Organizations::Policy",
        "AWS::Organizations::ResourcePolicy",
        "AWS::CloudFormation::StackSet",
      ].map((k): [string, Rule] => [k, () => none(`configuration with ${NO_CHARGE}`)]),
    ),
  };
}

const K8S_KIND = /^k8s:[a-z0-9.-]+(\/[a-z0-9]+)?\/[A-Z][A-Za-z]+$/;
const k8sPrice: Rule = () =>
  none("a Kubernetes object with no charge of its own; the nodes it runs on are priced on their own row");

/** Every CloudFormation kind this table prices. Kubernetes kinds (`k8s:<apiVersion>/<Kind>`) are priced by shape. */
const RULES = rules(referenceRates);

export const PRICED_KINDS: readonly string[] = Object.freeze(Object.keys(RULES));

/**
 * The monthly price of one resource of `kind` ("AWS::EC2::NatGateway", "k8s:apps/v1/Deployment"), or null when this
 * table has no rule for the kind. The kind is matched exactly; nothing inherited from Object is a rule.
 */
const RATE_KEYS: Readonly<Record<string, readonly string[]>> = {
  "AWS::EC2::VPCEndpoint": ["interfaceEndpointHourPerAz", "interfaceEndpointPerGb"],
  "AWS::EKS::Nodegroup": ["nodeHour", "gp3GibMonth"],
  "AWS::ElasticLoadBalancingV2::LoadBalancer": ["albHour"],
  "AWS::WAFv2::WebACL": ["wafWebAclMonth", "wafRuleMonth", "wafPerRequest"],
  "AWS::EC2::NatGateway": ["natGatewayHour", "natGatewayPerGb"],
  "AWS::ECS::Service": ["fargateVcpuHour", "fargateGibHour"],
  "AWS::Scheduler::Schedule": ["fargateVcpuHour", "fargateGibHour"],
  "AWS::ServiceDiscovery::PrivateDnsNamespace": ["hostedZoneMonth"],
  "AWS::EC2::EIP": ["publicIpv4Hour"],
  "AWS::KMS::Key": ["kmsKeyMonth"],
  "AWS::SecretsManager::Secret": ["secretMonth"],
  "AWS::CloudWatch::Alarm": ["alarmMonth"],
  "AWS::CloudWatch::Dashboard": ["dashboardMonth"],
  "AWS::Logs::MetricFilter": ["customMetricMonth"],
  "AWS::Logs::LogGroup": ["logsPerGb"],
  "AWS::Route53::HostedZone": ["hostedZoneMonth"],
  "AWS::AccessAnalyzer::Analyzer": ["unusedAccessPrincipalMonth"],
};

export function hasRegionalPrice(kind: string, facts: PriceFacts): boolean {
  return (
    Object.hasOwn(RATE_KEYS, kind) &&
    !(kind === "AWS::Scheduler::Schedule" && facts.fargate === undefined) &&
    !(kind === "AWS::EC2::VPCEndpoint" && facts.endpointType === "Gateway") &&
    !(kind === "AWS::AccessAnalyzer::Analyzer" && ["ACCOUNT", "ORGANIZATION"].includes(facts.analyzerType ?? ""))
  );
}

const regionRules = new Map<string, Readonly<Record<string, Rule>>>();

export function priceOf(kind: string, facts: PriceFacts = {}, region?: string): Price | null {
  if (K8S_KIND.test(kind)) return k8sPrice(facts);
  if (!Object.hasOwn(RULES, kind)) return null;
  if (region === undefined || !hasRegionalPrice(kind, facts)) return (RULES[kind] as Rule)(facts);
  const rate = regionalRates(region);
  if (
    !rate ||
    RATE_KEYS[kind]?.some((key) => rate[key] == null) ||
    (kind === "AWS::ElasticLoadBalancingV2::LoadBalancer" && (facts.publicIpv4 ?? 0) > 0 && rate.publicIpv4Hour == null)
  )
    return unknown(`no list price available in ${region}`);
  let selected = regionRules.get(region);
  if (!selected) {
    const present = Object.fromEntries(
      Object.entries(rate).filter((entry): entry is [string, number] => entry[1] !== null),
    );
    const wafPerMillionRequests = (rate.wafPerRequest ?? 0) * 1_000_000;
    selected = rules({ ...referenceRates, ...present, wafPerMillionRequests });
    regionRules.set(region, selected);
  }
  return (selected[kind] as Rule)(facts);
}

/** Days in the longest month: a ceiling's monthly figure is the most it can cost. */
const CEILING_DAYS = 31;

/** A ceiling on the agents' model calls at the stated daily limit. */
export function modelCeilingPrice(dailyCeilingUsd: number, caseReserveUsd?: number): Price {
  if ([dailyCeilingUsd, caseReserveUsd ?? 0].some((amount) => !Number.isFinite(amount) || amount < 0))
    throw new RangeError("a ceiling is a finite amount");
  const caseCap = dailyCeilingUsd + (caseReserveUsd ?? 0);
  return fixed(
    caseCap * CEILING_DAYS,
    caseReserveUsd === undefined
      ? `${CEILING_DAYS} days at the stated daily ceiling of ${usd(dailyCeilingUsd)}`
      : `${CEILING_DAYS} days at the open-case ceiling of ${usd(caseCap)} per day, including the reserve`,
  );
}

// ---- the event lane ----

/** The write-event counts the lane is priced at (10). */
export const LANE_PRICE_POINTS: readonly number[] = Object.freeze([2_000_000, 50_000_000, 200_000_000]);

/** Messages per receive, per delete batch and per write: the lane drain's batch (src/lane/drain.ts). */
const LANE_BATCH = 10;

export type LaneCostLine = { item: string; usd_month: number; basis: string };
export type LaneCost = { writeEvents: number; lines: readonly LaneCostLine[]; usd_month: number; basis: string };

export function laneCost(writeEvents: number): LaneCost {
  if (!Number.isSafeInteger(writeEvents) || writeEvents < 0)
    throw new RangeError("write events are a whole, non-negative count");
  const millions = writeEvents / 1_000_000;
  const batches = writeEvents / LANE_BATCH;
  const sqsRequests = writeEvents + 2 * batches;
  const lines: LaneCostLine[] = [
    {
      item: "EventBridge cross-account delivery",
      usd_month: cents(millions * PRICES.eventBridgeCrossAccountPerMillion),
      basis: `${usd(PRICES.eventBridgeCrossAccountPerMillion)} per million events delivered to the hub`,
    },
    {
      item: "SQS live-event queue",
      usd_month: cents((sqsRequests / 1_000_000) * PRICES.sqsPerMillionRequests),
      basis: `one send per event, one receive and one delete per ${LANE_BATCH} events, at ${usd(PRICES.sqsPerMillionRequests)} per million requests`,
    },
    {
      item: "S3 event objects",
      usd_month: cents((batches / 1000) * PRICES.s3PutPerThousand),
      basis: `one write per ${LANE_BATCH} events at $${PRICES.s3PutPerThousand} per thousand writes`,
    },
  ];
  return {
    writeEvents,
    lines,
    usd_month: cents(lines.reduce((n, l) => n + l.usd_month, 0)),
    basis: `batches of ten, as the live-event reader drains them; smaller batches cost more, and storage of the compressed objects and the empty polls of a quiet queue are extra. ${LANE_PRICE_SOURCE}.`,
  };
}

/** The lane at each of the three priced points. */
export function laneCostTable(): LaneCost[] {
  return LANE_PRICE_POINTS.map(laneCost);
}

export interface LaneCapacityRow {
  readonly size: FootprintSize;
  readonly memoryMib: number;
  readonly oldSpaceMib: number;
  readonly rssCeilingMib: number;
  readonly ratedEventsPerSec: number;
}

/** Sustained live-event lane capacity per footprint size, from the shared LANE_FOOTPRINT_BUDGETS table. */
export function laneCapacityTable(): readonly LaneCapacityRow[] {
  return FOOTPRINT_SIZES.map((size) => {
    const b = LANE_FOOTPRINT_BUDGETS[size];
    return {
      size,
      memoryMib: b.memoryMib,
      oldSpaceMib: b.oldSpaceMib,
      rssCeilingMib: b.rssCeilingMib,
      ratedEventsPerSec: b.ratedEventsPerSec,
    };
  });
}
