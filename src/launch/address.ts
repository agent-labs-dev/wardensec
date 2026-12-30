import { z } from "zod";
import { isAccessDenied } from "../install/aws.js";
import { AwsCallError, type AwsCaller, callAllListed } from "../install/aws-call.js";
import { AddressRecord, matchesEndpointAlias } from "../install/console-alias.js";
import { EDGE_NAME, EDGE_NAME_PREFIX, STACK_NAMES } from "../install/contract.js";
import type { AddressCheckData, AddressCheckProperties } from "../install/custom-resources.js";
import {
  type AccountHostedZone,
  type AuthoritativeCutRead,
  type ClosestPublicZoneCut,
  domainLabelChain,
  resolveClosestPublicZoneCut,
} from "../install/dns-cut.js";
import { listDnsRecords } from "../install/dns-records.js";
import {
  consoleHostnameFor,
  HOSTNAME_PATTERN,
  hostnameIssues,
  registrableDomain,
  sameNameServerSet,
  signingHostnameFor,
} from "../model/hostnames.js";
import { controllerVerdict, irsaControllers, LBC, podIdentityControllers, type RoleTrust } from "./controller-match.js";
import { askAuthoritative, askResolvers, type DnsEnv, normaliseName, parentZone, recordsAt } from "./dns.js";
import type { LaunchLog } from "./log.js";
import { defaultNatGateway, freeEdgeCidrs, moreEdgeRoom, type RouteTableFact, routeTableFor } from "./network.js";
import { Refusal, refuse } from "./respond.js";

// Launch 1's check, in order: the name, the domain's public DNS, the zone mode, then the cluster network Launch 2
// needs.

export interface CheckContext {
  aws: AwsCaller;
  dns: DnsEnv;
  region: string;
  account: string;
  stackId: string;
  // The Lambda function serving the request, from its ServiceToken: wardensec-<role>.
  functionName: string;
  now: () => number;
  sleep: (ms: number) => Promise<void>;
  // Epoch milliseconds by which the check must have answered.
  deadlineMs: number;
  log: LaunchLog;
  // Setup only: what this install's console endpoint stack already answers at its two names, or null when it has no
  // such stack. The launch helper builds that stack and never has one.
  ownAddress?: (zoneId: string) => Promise<OwnAddress | null>;
  // Setup only: the Route 53 zone this install's address stack made for a domain served elsewhere, or null.
  ownZoneId?: () => Promise<string | null>;
  // Setup only: the zone A02 bound to the scoped installer session.
  approvedZone?: (domain: string) => Promise<ApprovedDnsZone | null>;
}

export interface ApprovedDnsZone {
  readonly id: string;
  readonly where: "elsewhere" | "route53-here";
}

// The names the install's own edge stack holds an alias record at, as its resources say.
export interface OwnAddress {
  names: readonly string[];
  target: string;
  targetZone: string;
}

const PAGE_CAP = 50;

// ---- shared AWS reads ----

export interface ZoneFact {
  id: string;
  name: string;
}

const HostedZones = z.object({
  HostedZones: z.array(
    z.object({
      Id: z.string(),
      Name: z.string(),
      Config: z.object({ PrivateZone: z.boolean().optional() }).optional(),
    }),
  ),
  IsTruncated: z.boolean().optional(),
  NextMarker: z.string().optional(),
  NextDNSName: z.string().optional(),
  NextHostedZoneId: z.string().optional(),
});

export function zoneIdOf(id: string): string {
  return id.replace(/^\/hostedzone\//, "");
}

export interface PublicZoneRead {
  readonly id: string;
  readonly name: string;
  readonly privateZone: boolean;
}

export async function listAccountZones(aws: AwsCaller): Promise<PublicZoneRead[]> {
  const res = await callAllListed(aws, "route53", "ListHostedZones", {}, HostedZones, "HostedZones");
  return res.HostedZones.map((zone) => ({
    id: zoneIdOf(zone.Id),
    name: normaliseName(zone.Name),
    privateZone: zone.Config?.PrivateZone === true,
  }));
}

export async function listZonesByName(aws: AwsCaller, target: string): Promise<PublicZoneRead[]> {
  const chain = domainLabelChain(normaliseName(target));
  const apex = chain.at(-1) ?? normaliseName(target);
  const res = await callAllListed(
    aws,
    "route53",
    "ListHostedZonesByName",
    { DNSName: `${apex}.` },
    HostedZones,
    "HostedZones",
  );
  return res.HostedZones.map((zone) => ({
    id: zoneIdOf(zone.Id),
    name: normaliseName(zone.Name),
    privateZone: zone.Config?.PrivateZone === true,
  }));
}

export async function publicZones(aws: AwsCaller): Promise<ZoneFact[]> {
  return (await listAccountZones(aws)).filter((zone) => !zone.privateZone).map(({ id, name }) => ({ id, name }));
}

export interface CutReadResult {
  readonly cut: ClosestPublicZoneCut;
  readonly error?: unknown;
  readonly accountZones?: readonly PublicZoneRead[];
  /** Every private zone the account listed, whichever zone the approval is bound to. */
  readonly privateZones?: readonly PublicZoneRead[];
}

/**
 * Reads complete paginated Route 53 hosted zones and authoritative record sets for matching public ancestor zones,
 * then delegates classification to the single pure `resolveClosestPublicZoneCut` resolver.
 */
export async function readAccountZoneCut(
  aws: AwsCaller,
  zone: string,
  opts?: {
    readonly ownZoneId?: string | null | undefined;
    readonly resolveOwnZoneId?: (() => Promise<string | null>) | undefined;
    readonly listedZones?: readonly PublicZoneRead[] | undefined;
    readonly approvedZone?: ApprovedDnsZone | null | undefined;
  },
): Promise<CutReadResult> {
  const target = normaliseName(zone);
  const chainLabels = domainLabelChain(target);
  let rawZones: readonly PublicZoneRead[];
  try {
    rawZones = opts?.listedZones ?? (await listAccountZones(aws));
  } catch (error) {
    const why = error instanceof AwsCallError ? error.message : error instanceof Error ? error.message : String(error);
    return { cut: resolveClosestPublicZoneCut(target, { ok: false, why }, new Map()), error };
  }
  const privateZones = rawZones.filter((z) => z.privateZone);
  const approved = opts?.approvedZone;
  if (approved) {
    // ListHostedZones is available account-wide. Record reads are granted only on A02's zone.
    const bound = rawZones.find((z) => z.id === approved.id && !z.privateZone);
    const inScope =
      bound && (approved.where === "elsewhere" ? bound.name === target : chainLabels.includes(bound.name));
    if (!inScope) {
      const why = `A02 approved Route 53 zone ${approved.id}, but it is not listed as a public zone for ${target}.`;
      return { cut: resolveClosestPublicZoneCut(target, { ok: false, why }, new Map()), error: new Refusal(why) };
    }
    // In external DNS mode, exact-name zones can still conflict. Their names and ids suffice to detect them.
    rawZones = approved.where === "elsewhere" ? rawZones.filter((z) => z.name === target) : [bound];
  }
  const hasExactPublic = rawZones.some((z) => !z.privateZone && z.name === target);
  let ownId = approved ? (approved.where === "elsewhere" ? approved.id : null) : (opts?.ownZoneId ?? null);
  if (!approved && ownId === null && hasExactPublic && opts?.resolveOwnZoneId !== undefined) {
    try {
      ownId = await opts.resolveOwnZoneId();
    } catch (error) {
      const why =
        error instanceof AwsCallError ? error.message : error instanceof Error ? error.message : String(error);
      return { cut: resolveClosestPublicZoneCut(target, { ok: false, why }, new Map()), error, accountZones: rawZones };
    }
  }
  const normalOwnId = ownId ? zoneIdOf(ownId) : null;
  const chain = new Set(chainLabels);
  const zones: AccountHostedZone[] = rawZones.map((z) => ({
    id: z.id,
    name: z.name,
    privateZone: z.privateZone,
    ...(normalOwnId !== null && z.id === normalOwnId ? { ownCreated: true as const } : {}),
  }));
  const matchedPublic = zones.filter((z) => !z.privateZone && !z.ownCreated && chain.has(z.name));
  const ancestorPublic = matchedPublic.filter((z) => z.name !== target);
  const reads = new Map<string, AuthoritativeCutRead>();
  let firstError: unknown;
  for (const matched of ancestorPublic) {
    try {
      const records = await listDnsRecords(aws, matched.id);
      reads.set(matched.id, { ok: true, records, truncated: false });
    } catch (error) {
      firstError ??= error;
      const why =
        error instanceof AwsCallError ? error.message : error instanceof Error ? error.message : String(error);
      reads.set(matched.id, { ok: false, why });
    }
  }
  // If a parent zone delegates to an in-account child zone (including an exact-match target zone), ensure that child's NS are read.
  const enriched: AccountHostedZone[] = [];
  for (const z of zones) {
    if (!z.privateZone && !z.ownCreated && chain.has(z.name) && matchedPublic.length > 1) {
      const parentDelegatesHere = ancestorPublic.some((other) => {
        if (other.id === z.id || other.name === z.name || !z.name.endsWith(`.${other.name}`)) return false;
        const otherRead = reads.get(other.id);
        return (
          otherRead?.ok === true &&
          otherRead.records.some(
            (r) => r.Type === "NS" && normaliseName(r.Name) === z.name && (r.ResourceRecords?.length ?? 0) > 0,
          )
        );
      });
      if (parentDelegatesHere) {
        let read = reads.get(z.id);
        if (read === undefined) {
          try {
            const records = await listDnsRecords(aws, z.id);
            read = { ok: true, records, truncated: false };
            reads.set(z.id, read);
          } catch (error) {
            firstError ??= error;
            const why =
              error instanceof AwsCallError ? error.message : error instanceof Error ? error.message : String(error);
            read = { ok: false, why };
            reads.set(z.id, read);
          }
        }
        const hasApexNsValues =
          read.ok === true &&
          read.records.some(
            (r) => r.Type === "NS" && normaliseName(r.Name) === z.name && (r.ResourceRecords?.length ?? 0) > 0,
          );
        if (read.ok && !hasApexNsValues) {
          try {
            const info = await hostedZone(aws, z.id);
            enriched.push({ ...z, nameServers: info.nameServers });
            continue;
          } catch (error) {
            firstError ??= error;
            const why =
              error instanceof AwsCallError ? error.message : error instanceof Error ? error.message : String(error);
            reads.set(z.id, { ok: false, why });
          }
        }
      }
    }
    enriched.push(z);
  }
  const cut = resolveClosestPublicZoneCut(target, { ok: true, zones: enriched, truncated: false }, reads);
  return { cut, ...(firstError === undefined ? {} : { error: firstError }), accountZones: rawZones, privateZones };
}

// Closest public Route 53 hosted zone serving `zone` after checking intermediate NS delegation cuts.
export async function zonesAlong(aws: AwsCaller, zone: string): Promise<ZoneFact[]> {
  const { cut, error } = await readAccountZoneCut(aws, zone);
  if (cut.classification === "unread") throw error ?? new Error(cut.why);
  return cut.classification === "route53" ? [{ id: cut.zoneId, name: cut.zoneName }] : [];
}

// The same closest-cut read for the launch helper.
export const zonesAlongListing = zonesAlong;

const HostedZone = z.object({
  HostedZone: z.object({ Id: z.string(), Name: z.string() }),
  DelegationSet: z.object({ NameServers: z.array(z.string()) }).optional(),
});

export async function hostedZone(aws: AwsCaller, id: string): Promise<{ name: string; nameServers: string[] }> {
  const res = await aws.call("route53", "GetHostedZone", { Id: id }, HostedZone);
  return {
    name: normaliseName(res.HostedZone.Name),
    nameServers: (res.DelegationSet?.NameServers ?? []).map(normaliseName),
  };
}

const Cluster = z.object({
  cluster: z.object({
    name: z.string(),
    resourcesVpcConfig: z.object({
      vpcId: z.string(),
      subnetIds: z.array(z.string()).optional(),
      clusterSecurityGroupId: z.string().optional(),
    }),
    identity: z.object({ oidc: z.object({ issuer: z.string().optional() }).optional() }).optional(),
  }),
});
export type ClusterFact = z.infer<typeof Cluster>["cluster"];

export async function describeCluster(ctx: CheckContext, name: string): Promise<ClusterFact> {
  try {
    return (await ctx.aws.call("eks", "DescribeCluster", { name }, Cluster)).cluster;
  } catch (e) {
    if (e instanceof AwsCallError && e.code === "ResourceNotFoundException") {
      refuse(
        `Cluster ${name} was not found in ${ctx.region}. Check the name at EKS → Clusters and the Region at the top right of the AWS console.`,
      );
    }
    throw e;
  }
}

const Vpcs = z.object({
  Vpcs: z.array(
    z.object({
      VpcId: z.string(),
      CidrBlockAssociationSet: z
        .array(z.object({ CidrBlock: z.string(), CidrBlockState: z.object({ State: z.string() }).optional() }))
        .optional(),
    }),
  ),
});

export async function vpcCidrs(aws: AwsCaller, vpcId: string): Promise<string[]> {
  const res = await aws.call("ec2", "DescribeVpcs", { VpcIds: [vpcId] }, Vpcs);
  return (res.Vpcs[0]?.CidrBlockAssociationSet ?? [])
    .filter((a) => a.CidrBlockState?.State === "associated")
    .map((a) => a.CidrBlock);
}

const Tags = z.array(z.object({ Key: z.string(), Value: z.string() })).optional();

const Subnets = z.object({
  Subnets: z.array(
    z.object({
      SubnetId: z.string(),
      CidrBlock: z.string(),
      AvailabilityZoneId: z.string().optional(),
      AvailableIpAddressCount: z.number().optional(),
      Tags,
    }),
  ),
  NextToken: z.string().optional(),
});

export interface SubnetFact {
  id: string;
  cidr: string;
  azId: string;
  tags: Readonly<Record<string, string>>;
  /** Free addresses, when EC2 said. */
  free?: number;
}

/** Every subnet of the VPC. A listing AWS does not finish is refused, never judged as if it were the whole network. */
export async function vpcSubnets(aws: AwsCaller, vpcId: string): Promise<SubnetFact[]> {
  const input = { Filters: [{ Name: "vpc-id", Values: [vpcId] }] };
  const listed = await callAllListed(aws, "ec2", "DescribeSubnets", input, Subnets, "Subnets", { maxPages: PAGE_CAP });
  return listed.Subnets.map((s) => ({
    id: s.SubnetId,
    cidr: s.CidrBlock,
    azId: s.AvailabilityZoneId ?? "",
    tags: Object.fromEntries((s.Tags ?? []).map((t) => [t.Key, t.Value])),
    ...(s.AvailableIpAddressCount === undefined ? {} : { free: s.AvailableIpAddressCount }),
  }));
}

const RouteTables = z.object({
  RouteTables: z.array(
    z.object({
      RouteTableId: z.string(),
      Associations: z.array(z.object({ Main: z.boolean().optional(), SubnetId: z.string().optional() })).optional(),
      Routes: z
        .array(
          z.object({
            DestinationCidrBlock: z.string().optional(),
            NatGatewayId: z.string().optional(),
            GatewayId: z.string().optional(),
          }),
        )
        .optional(),
    }),
  ),
  NextToken: z.string().optional(),
});

export async function routeTables(aws: AwsCaller, vpcId: string): Promise<RouteTableFact[]> {
  const out: RouteTableFact[] = [];
  let token: string | undefined;
  for (let page = 0; page < PAGE_CAP; page++) {
    const input: Record<string, unknown> = { Filters: [{ Name: "vpc-id", Values: [vpcId] }] };
    if (token !== undefined) input.NextToken = token;
    const res = await aws.call("ec2", "DescribeRouteTables", input, RouteTables);
    for (const t of res.RouteTables) {
      const associations = t.Associations ?? [];
      out.push({
        id: t.RouteTableId,
        main: associations.some((a) => a.Main === true),
        subnetIds: associations.flatMap((a) => (a.SubnetId === undefined ? [] : [a.SubnetId])),
        routes: (t.Routes ?? []).map((r) => ({
          destination: r.DestinationCidrBlock ?? "",
          natGatewayId: r.NatGatewayId,
          gatewayId: r.GatewayId,
        })),
      });
    }
    if (res.NextToken === undefined) return out;
    token = res.NextToken;
  }
  throw new Error("The route table listing was incomplete.");
}

const NatGateways = z.object({
  NatGateways: z.array(
    z.object({
      NatGatewayId: z.string(),
      NatGatewayAddresses: z.array(z.object({ PublicIp: z.string().optional() })).optional(),
    }),
  ),
});

// Public addresses by NAT gateway id, for the gateways in `ids`.
export async function natAddresses(aws: AwsCaller, ids: readonly string[]): Promise<Map<string, string[]>> {
  const out = new Map<string, string[]>();
  if (ids.length === 0) return out;
  const res = await aws.call("ec2", "DescribeNatGateways", { NatGatewayIds: [...ids] }, NatGateways);
  for (const n of res.NatGateways) {
    out.set(
      n.NatGatewayId,
      (n.NatGatewayAddresses ?? []).flatMap((a) => (a.PublicIp === undefined ? [] : [a.PublicIp])),
    );
  }
  return out;
}

const InternetGateways = z.object({ InternetGateways: z.array(z.object({ InternetGatewayId: z.string() })) });

export async function internetGateway(aws: AwsCaller, vpcId: string): Promise<string | null> {
  const res = await aws.call(
    "ec2",
    "DescribeInternetGateways",
    { Filters: [{ Name: "attachment.vpc-id", Values: [vpcId] }] },
    InternetGateways,
  );
  return res.InternetGateways[0]?.InternetGatewayId ?? null;
}

// ---- DNS facts ----

export function providerName(nameServers: readonly string[]): string {
  if (nameServers.length > 0 && nameServers.every((n) => n.endsWith(".ns.cloudflare.com"))) return "Cloudflare";
  if (nameServers.length > 0 && nameServers.every((n) => /\.awsdns-[0-9]+\./.test(n))) return "Route 53";
  return `the name servers ${nameServers.slice(0, 2).join(" and ") || "it lists"}`;
}

export interface ZoneServing {
  zone: ZoneFact;
  delegation: string[];
  publicNs: string[];
  served: boolean;
}

// Whether public DNS asks this zone's own name servers for it: every public resolver that answers returns the zone's
// delegation set.
export async function zoneServing(ctx: Pick<CheckContext, "aws" | "dns">, zone: ZoneFact): Promise<ZoneServing> {
  const { nameServers } = await hostedZone(ctx.aws, zone.id);
  const answers = (await askResolvers(ctx.dns, zone.name, "NS")).filter((a) => a.answer.rcode === "NOERROR");
  const sets = answers.map((a) => recordsAt(a.answer, zone.name, "NS"));
  const publicNs = [...new Set(sets.flat())].sort();
  const served =
    nameServers.length > 0 && sets.length > 0 && sets.every((s) => s.length > 0 && sameNameServerSet(s, nameServers));
  return { zone, delegation: nameServers, publicNs, served };
}

// ---- the check ----

// One install per estate: the launch helper's name is fixed, wardensec-<role> (src/install/contract.ts edgeNames).
export function checkNames(ctx: CheckContext, suffix: string): void {
  const want = `${EDGE_NAME_PREFIX}${suffix}`;
  if (ctx.functionName !== want) {
    refuse(
      `The launch helper runs as ${ctx.functionName.slice(0, 64)}, not ${want}. Launch the stack from this release's template without renaming its resources.`,
    );
  }
}

function checkName(zone: string): void {
  if (zone === "") {
    refuse(
      "ZoneName is empty. Enter the name Warden gets, a subdomain of a domain your company owns, then delete this stack and launch again.",
    );
  }
  if (!HOSTNAME_PATTERN.test(zone)) {
    refuse(
      `ZoneName "${zone.slice(0, 64)}" is not a lower-case DNS name. Enter a lower-case subdomain of a domain your company owns, then delete this stack and launch again.`,
    );
  }
  const issue = hostnameIssues(consoleHostnameFor(zone), signingHostnameFor(zone), zone)[0];
  if (issue !== undefined) refuse(issue);
}

async function siteNameServers(ctx: CheckContext, site: string): Promise<string[]> {
  const answers = await askResolvers(ctx.dns, site, "NS");
  if (answers.some((a) => a.answer.rcode === "NXDOMAIN")) {
    refuse(
      `${site} does not exist in public DNS (NXDOMAIN at 1.1.1.1 or 8.8.8.8). Choose a name under a domain you own.`,
    );
  }
  for (const a of answers) {
    const ns = recordsAt(a.answer, site, "NS");
    if (a.answer.rcode === "NOERROR" && ns.length > 0) return [...new Set(ns)].sort();
  }
  refuse(
    `Neither 1.1.1.1 nor 8.8.8.8 returned name servers for ${site}. Check that ${site} is registered and resolves, then launch again.`,
  );
}

async function checkElsewhere(
  ctx: CheckContext,
  zone: string,
  site: string,
  siteNs: string[],
  approvedZone: ApprovedDnsZone | null,
): Promise<ServingZone> {
  const provider = providerName(siteNs);
  if (zone === site) {
    refuse(
      `With 'Another provider' Warden needs a name under ${site}, for example wardensec.${site}: ${site} itself is delegated by its registrar. Choose a subdomain, or host ${site} in Route 53 and choose route53-here.`,
    );
  }
  // The zone this install's address stack made for the name is the install's own, and so is the delegation to it.
  const mine = approvedZone?.id ?? (await ownZone(ctx));
  const listedZones = await listAccountZones(ctx.aws);
  const zones = listedZones.filter((z) => !z.privateZone).map(({ id, name }) => ({ id, name }));
  const exact = zones.filter((z) => z.name === zone);
  const others = exact.filter((z) => z.id !== mine);
  if (others.length > 0) {
    const [one] = others;
    const detail =
      others.length === 1 && one
        ? await hostedZone(ctx.aws, one.id).catch((error: unknown) => {
            if (!isAccessDenied(error)) throw error;
            return undefined;
          })
        : undefined;
    const nameServers = detail?.nameServers;
    const id = others.map((z) => z.id).join(", ");
    refuse(keptZoneWords({ zone, id, site, provider, nameServers, setup: ctx.ownZoneId !== undefined }));
  }
  const [held] = exact;
  const own = held === undefined ? null : { nameServers: (await hostedZone(ctx.aws, held.id)).nameServers };
  const { cut: accountCut, error } = await readAccountZoneCut(ctx.aws, zone, {
    ownZoneId: mine,
    listedZones,
    approvedZone,
  });
  if (accountCut.classification === "unread") throw error ?? new Error(accountCut.why);
  if (accountCut.classification === "route53" && accountCut.zoneName !== zone) {
    const parent = { id: accountCut.zoneId, name: accountCut.zoneName };
    if ((await zoneServing(ctx, parent)).served) {
      refuse(
        `${parent.name} is served by Route 53 in this account, so Warden can add its records itself. Delete this stack and launch again choosing route53-here.`,
      );
    }
  }

  const cut = await parentZone(ctx.dns, zone);
  if (cut === null) {
    refuse(
      `No public resolver named the zone above ${zone}. Check that ${site} resolves at 1.1.1.1, then launch again.`,
    );
  }
  const names = held ? [zone] : [zone, consoleHostnameFor(zone), signingHostnameFor(zone)];
  const questions = [
    { name: zone, type: "NS" as const },
    ...names.flatMap((name) => (["A", "AAAA", "CNAME"] as const).map((type) => ({ name, type }))),
  ];
  let answered = false;
  for (const q of questions) {
    for (const { answer } of await askAuthoritative(ctx.dns, cut.nameServers, q.name, q.type)) {
      if (answer.rcode === "TIMEOUT") continue;
      answered = true;
      if (q.type === "NS") {
        const ns = recordsAt(answer, zone, "NS");
        if (ns.length > 0 && !(own !== null && sameSet(ns, own.nameServers))) {
          refuse(
            `${zone} is already delegated by ${cut.zone} to ${[...new Set(ns)].slice(0, 4).join(", ")}. Remove those NS records at ${provider}, or choose another name, then delete this stack and launch again.`,
          );
        }
        continue;
      }
      const found = answer.answers.find((r) => r.name === q.name && (r.type === q.type || r.type === "CNAME"));
      if (found !== undefined) {
        const article = found.type === "A" ? "an" : "a";
        refuse(
          `${q.name} already has ${article} ${found.type} record at ${provider}. NS records cannot sit next to it. Remove that record, or choose another name, then delete this stack and launch again.`,
        );
      }
    }
  }
  if (!answered) {
    refuse(
      `None of ${cut.zone}'s name servers (${cut.nameServers.slice(0, 4).join(", ")}) answered for ${zone}. Wait a few minutes, then delete this stack and launch again.`,
    );
  }
  return existingChildRecords(ctx, zone, held);
}

async function existingChildRecords(ctx: CheckContext, zone: string, held: ZoneFact | undefined): Promise<ServingZone> {
  const child = held && (await checkRecordsFree(ctx, zone, held));
  return { id: "", name: "", ...(child?.owned ? { owned: child.owned } : {}) };
}

// A public zone for the name in this account (an earlier install keeps its zone) is used, not made again. The parent's
// provider is named as public DNS answers it; Route 53 there is another account's.
export function keptZoneWords(k: {
  zone: string;
  id: string;
  site: string;
  provider?: string;
  nameServers?: readonly string[];
  setup: boolean;
}): string {
  const at =
    k.provider === undefined
      ? `where ${k.site} is served`
      : k.provider === "Route 53"
        ? `in ${k.site}'s Route 53 zone, in the account that holds it`
        : `at ${k.provider}, which serves ${k.site}`;
  const next = k.setup
    ? "Run `warden setup answers --expert --where-dns-lives route53-here`, then `warden setup go`."
    : "Launch again choosing route53-here.";
  const head = `A public Route 53 zone for ${k.zone} already exists in this account (${k.id}); Warden can use it.`;
  const words = (ns: string) =>
    `${head} If public DNS does not delegate to it yet, add its four NS records${ns} ${at}. ${next}`;
  const full = k.nameServers?.length ? words(` (${k.nameServers.join(", ")})`) : "";
  return full !== "" && full.length <= 400 ? full : words("");
}

// The ids of public zones named exactly as the install's name other than the address stack's own, or null.
export function strangerZones(zones: readonly ZoneFact[], zone: string, own: string | null): string | null {
  const ids = zones.filter((z) => z.name === zone && z.id !== own).map((z) => z.id);
  return ids.length === 0 ? null : ids.join(", ");
}

const ownZone = (ctx: CheckContext): Promise<string | null> =>
  ctx.ownZoneId === undefined ? Promise.resolve(null) : ctx.ownZoneId().catch((): null => null);

const sameSet = (a: readonly string[], b: readonly string[]): boolean => {
  const left = new Set(a.map(normaliseName));
  const right = new Set(b.map(normaliseName));
  return left.size === right.size && [...left].every((x) => right.has(x));
};

const RecordSets = z.object({
  IsTruncated: z.boolean().optional(),
  NextRecordName: z.string().optional(),
  ResourceRecordSets: z.array(AddressRecord),
});

async function checkRoute53Here(
  ctx: CheckContext,
  zone: string,
  site: string,
  siteNs: string[],
  candidates: ZoneFact[],
  approvedZone: ApprovedDnsZone | null,
): Promise<ServingZone> {
  let stale: ZoneServing | undefined;
  let chosen: ZoneFact | undefined;
  for (const candidate of candidates) {
    const serving = await zoneServing(ctx, candidate);
    if (serving.served) {
      chosen = candidate;
      break;
    }
    stale ??= serving;
  }
  if (chosen === undefined) {
    if (approvedZone && stale) {
      refuse(
        `A02 approved ${stale.zone.name} (${stale.zone.id}), but public DNS asks ${providerName(stale.publicNs)} for it. Check its public delegation before continuing setup.`,
      );
    }
    // Only the sentence's list of names that do work needs the whole account, so a failure to list it costs the list.
    const zones = await publicZones(ctx.aws).catch((): ZoneFact[] => []);
    const working: string[] = [];
    for (const z of zones.filter((x) => !candidates.some((c) => c.id === x.id)).slice(0, 20)) {
      if (working.length >= 4) break;
      if ((await zoneServing(ctx, z)).served) working.push(z.name);
    }
    const names = working.length === 0 ? "none" : working.join(", ");
    if (stale !== undefined) {
      refuse(
        `${stale.zone.name} has a Route 53 zone here, but public DNS asks ${providerName(stale.publicNs)} for it, so a certificate would never validate. Names that work in this account today: ${names}.`,
      );
    }
    refuse(
      `${site} is not served by Route 53 in this account (its name servers are ${siteNs.slice(0, 2).join(" and ")}). Choose 'Another provider'.`,
    );
  }
  return checkRecordsFree(ctx, zone, chosen);
}

async function checkRecordsFree(ctx: CheckContext, zone: string, chosen: ZoneFact): Promise<ServingZone> {
  const owned: string[] = [];
  let own: OwnAddress | null | undefined;
  for (const name of [consoleHostnameFor(zone), signingHostnameFor(zone)]) {
    const res = await ctx.aws.call(
      "route53",
      "ListResourceRecordSets",
      { HostedZoneId: chosen.id, StartRecordName: name, MaxItems: "20" },
      RecordSets,
    );
    if (res.IsTruncated && (!res.NextRecordName || normaliseName(res.NextRecordName) === name))
      refuse(`Route 53 did not return all records at ${name}. Setup cannot verify ownership.`);
    const there = res.ResourceRecordSets.filter(
      (r) => normaliseName(r.Name) === name && ["A", "AAAA", "CNAME"].includes(r.Type),
    );
    if (there.length === 0) continue;
    // Only asked once a record is there: planning the console endpoint again meets the two records its stack made.
    if (own === undefined)
      own =
        (await ctx.ownAddress?.(chosen.id).catch((error) => {
          if (error instanceof Refusal) throw error;
          return null;
        })) ?? null;
    const claim = own;
    const taken = there.find(
      (r) => !claim?.names.some((n) => matchesEndpointAlias(r, n, claim.target, claim.targetZone)),
    );
    if (taken !== undefined) {
      refuse(
        `${name} already has a ${taken.Type} record in Route 53 zone ${chosen.name}. Remove it, or choose another zone name, then delete this stack and launch again.`,
      );
    }
    owned.push(name);
  }
  return owned.length ? { ...chosen, owned } : chosen;
}

// ---- cluster discovery ----

const Roles = z.object({
  Roles: z.array(z.object({ RoleName: z.string(), Arn: z.string(), AssumeRolePolicyDocument: z.string().optional() })),
  IsTruncated: z.boolean().optional(),
  Marker: z.string().optional(),
});

async function roleTrusts(aws: AwsCaller, complete: boolean): Promise<RoleTrust[]> {
  const out: RoleTrust[] = [];
  let marker: string | undefined;
  for (let page = 0; page < PAGE_CAP; page++) {
    const input: Record<string, unknown> = { MaxItems: 1000 };
    if (marker !== undefined) input.Marker = marker;
    const res = await aws.call("iam", "ListRoles", input, Roles);
    for (const role of res.Roles) {
      let doc: unknown;
      try {
        doc = JSON.parse(decodeURIComponent(role.AssumeRolePolicyDocument ?? "{}"));
      } catch {
        continue;
      }
      const raw = (doc as { Statement?: unknown }).Statement;
      const statements = (Array.isArray(raw) ? raw : [raw]).filter(
        (s): s is Record<string, unknown> => typeof s === "object" && s !== null,
      );
      out.push({ arn: role.Arn, name: role.RoleName, statements });
    }
    if (res.IsTruncated !== true) return out;
    if (res.Marker === undefined || res.Marker === marker) break;
    marker = res.Marker;
  }
  if (complete) refuse("A10 could not complete the IAM role trust read for ControllerServiceAccount.");
  return out;
}

const list = (v: unknown): string[] => (Array.isArray(v) ? v : [v]).filter((x): x is string => typeof x === "string");
const PodIdentityAssociations = z.object({
  associations: z.array(
    z.object({
      namespace: z.string(),
      serviceAccount: z.string(),
    }),
  ),
  nextToken: z.string().optional(),
});

export async function discoverController(
  ctx: Pick<CheckContext, "aws">,
  cluster: Pick<ClusterFact, "name" | "identity">,
  selected?: string,
  exactBinding = false,
): Promise<{ serviceAccount: string; roleArn: string }> {
  const trusts = await roleTrusts(ctx.aws, exactBinding);
  const issuerHost = (cluster.identity?.oidc?.issuer ?? "").replace(/^https:\/\//, "");
  const irsa = irsaControllers(trusts, issuerHost, selected);
  const irsaAccounts = [...new Set(irsa.map((m) => m.sa))];
  if (irsaAccounts.length === 1 && irsaAccounts[0] !== undefined) {
    const roles = [...new Set(irsa.map((m) => m.roleArn))];
    if (roles.length === 1 && roles[0] !== undefined) return { serviceAccount: irsaAccounts[0], roleArn: roles[0] };
    if (!exactBinding) return { serviceAccount: irsaAccounts[0], roleArn: "" };
    refuse(
      "More than one IAM role trusts ControllerServiceAccount. Check the running controller’s IAM binding before A10.",
    );
  }
  if (exactBinding) {
    if (irsaAccounts.length > 1) {
      refuse(
        `A10 needs one ControllerServiceAccount on ${cluster.name}. IAM trust names more than one: ${irsaAccounts.slice(0, 3).join(", ")}. Check the running controller and pass its subject with --parameter ControllerServiceAccount=<subject>.`,
      );
    }
    refuse(
      "A10 could not verify an IRSA role for ControllerServiceAccount. Use a controller with verified IRSA for embedded EKS, or choose ECS hosting.",
    );
  }
  const associations = [];
  let token: string | undefined;
  for (let page = 0; page < PAGE_CAP; page++) {
    const input: Record<string, unknown> = { clusterName: cluster.name, maxResults: 100 };
    if (token !== undefined) input.nextToken = token;
    const res = await ctx.aws.call("eks", "ListPodIdentityAssociations", input, PodIdentityAssociations);
    associations.push(...res.associations);
    token = res.nextToken;
    if (!token) break;
  }
  const verdict = controllerVerdict(irsaAccounts, podIdentityControllers(associations, selected));
  if (verdict.kind === "found" && verdict.how === "pod-identity") {
    const roles = trusts.filter(
      (r) =>
        LBC.test(r.name.toLowerCase()) &&
        r.statements.some((s) =>
          list((s.Principal as { Service?: unknown } | undefined)?.Service).includes("pods.eks.amazonaws.com"),
        ),
    );
    return {
      serviceAccount: verdict.serviceAccount,
      roleArn: roles.length === 1 ? (roles[0]?.arn ?? "") : "",
    };
  }
  const detail =
    verdict.kind === "absent"
      ? "no IAM role trusts one through the cluster's OIDC provider and no Pod Identity association names one"
      : `it found more than one (${(verdict as { seen: readonly string[] }).seen.slice(0, 3).join(", ")})`;
  refuse(
    `Warden could not tell which ServiceAccount runs the AWS Load Balancer Controller on ${cluster.name} (ControllerServiceAccount): ${detail}. Install the controller with IRSA or Pod Identity, then launch again.`,
  );
}

const Topics = z.object({ Topics: z.array(z.object({ TopicArn: z.string() })), NextToken: z.string().optional() });

async function pagerTopic(ctx: CheckContext): Promise<string> {
  const wanted = `arn:aws:sns:${ctx.region}:${ctx.account}:wardensec-pager`;
  let token: string | undefined;
  for (let page = 0; page < PAGE_CAP; page++) {
    const res = await ctx.aws.call("sns", "ListTopics", token === undefined ? {} : { NextToken: token }, Topics);
    if (res.Topics.some((t) => t.TopicArn === wanted)) return wanted;
    if (res.NextToken === undefined) break;
    token = res.NextToken;
  }
  return "";
}

// What the front door needs from the cluster's network: the VPC, the cluster's own security group, the internet
// gateway, and two free /26 ranges in two zones.
export interface EdgeNetwork {
  VpcId: string;
  ClusterSecurityGroupId: string;
  InternetGatewayId: string;
  EdgeSubnetCidrs: string;
  EdgeAvailabilityZones: string;
}

// The address facts without the setup page's network: everything the edge act takes, and the zone that already serves
// the name when Route 53 does.
export type AddressFacts = EdgeNetwork &
  Pick<AddressCheckData, "ControllerRoleArn" | "ControllerServiceAccount" | "PagerTopicArn" | "ExistingZoneId">;

interface NetworkReads {
  cluster: ClusterFact;
  subnets: SubnetFact[];
  tables: RouteTableFact[];
  clusterSubnets: SubnetFact[];
}

export async function discoverNetwork(
  ctx: Pick<CheckContext, "aws">,
  cluster: ClusterFact,
): Promise<EdgeNetwork & { reads: NetworkReads }> {
  const vpcId = cluster.resourcesVpcConfig.vpcId;
  const clusterSg = cluster.resourcesVpcConfig.clusterSecurityGroupId ?? "";
  if (clusterSg === "") {
    refuse(
      `Cluster ${cluster.name} reports no cluster security group. Warden needs an EKS-managed cluster security group.`,
    );
  }
  const [cidrs, subnets, tables, igw] = await Promise.all([
    vpcCidrs(ctx.aws, vpcId),
    vpcSubnets(ctx.aws, vpcId),
    routeTables(ctx.aws, vpcId),
    internetGateway(ctx.aws, vpcId),
  ]);
  if (igw === null) {
    refuse(
      `${vpcId} has no internet gateway attached, so an internet-facing load balancer cannot serve Warden there. Attach one, then launch again.`,
    );
  }
  const clusterSubnets = subnets
    .filter((s) => (cluster.resourcesVpcConfig.subnetIds ?? []).includes(s.id))
    .sort((a, b) => a.azId.localeCompare(b.azId) || a.id.localeCompare(b.id));

  const azs = [...new Set(clusterSubnets.map((s) => s.azId).filter((a) => a !== ""))].sort();
  if (azs.length < 2) {
    refuse(
      `Cluster ${cluster.name}'s subnets are in ${azs.length} Availability Zone, and a load balancer needs two. Add a subnet in a second zone, then launch again.`,
    );
  }
  const ours = subnets.filter((s) => s.tags["wardensec:edge"] === EDGE_NAME);
  let edge: { cidr: string; azId: string }[];
  if (ours.length === 2 && ours[0]?.azId !== ours[1]?.azId) {
    edge = ours.map((s) => ({ cidr: s.cidr, azId: s.azId })).sort((a, b) => a.cidr.localeCompare(b.cidr));
  } else {
    const free = freeEdgeCidrs(
      cidrs,
      subnets.map((s) => s.cidr),
    );
    if (free.length < 2) {
      refuse(
        `${vpcId} has no two free /26 ranges left in its private CIDR blocks (${cidrs.join(", ")}). ${moreEdgeRoom(cidrs)}`,
      );
    }
    edge = free.map((cidr, i) => ({ cidr, azId: azs[i] ?? "" }));
  }
  return {
    VpcId: vpcId,
    ClusterSecurityGroupId: clusterSg,
    InternetGatewayId: igw,
    EdgeSubnetCidrs: edge.map((e) => e.cidr).join(","),
    EdgeAvailabilityZones: edge.map((e) => e.azId).join(","),
    reads: { cluster, subnets, tables, clusterSubnets },
  };
}

// The setup page's network, which only a release that still builds the setup page needs: private cluster subnets routed
// to NAT, and the NAT gateways' public addresses its role was pinned to.
async function responderNetwork(
  ctx: CheckContext,
  reads: NetworkReads,
): Promise<Pick<AddressCheckData, "ResponderSubnetIds" | "NatEgressCidrs">> {
  const responder: SubnetFact[] = [];
  const nats: string[] = [];
  for (const s of reads.clusterSubnets) {
    const nat = defaultNatGateway(routeTableFor(s.id, reads.tables));
    if (nat === null || responder.some((r) => r.azId === s.azId) || responder.length >= 2) continue;
    responder.push(s);
    nats.push(nat);
  }
  if (responder.length === 0) {
    refuse(
      `None of cluster ${reads.cluster.name}'s subnets routes 0.0.0.0/0 to a NAT gateway, so the setup page could not reach AWS. Add a NAT route to a private cluster subnet, then launch again.`,
    );
  }
  const addresses = await natAddresses(ctx.aws, [...new Set(nats)]);
  const ips = new Set<string>();
  for (const nat of new Set(nats)) {
    const found = addresses.get(nat) ?? [];
    if (found.length === 0) {
      refuse(
        `NAT gateway ${nat} has no public address, so the setup page's calls could not be pinned to it. Route the cluster's private subnets through a public NAT gateway, then launch again.`,
      );
    }
    for (const ip of found) ips.add(`${ip}/32`);
  }
  return { ResponderSubnetIds: responder.map((s) => s.id).join(","), NatEgressCidrs: [...ips].sort().join(",") };
}

type AddressQuestion = Pick<AddressCheckProperties, "ClusterName" | "WhereDnsLives" | "ZoneName">;

// Without public DNS, only what Route 53 answers; the caller holds the delegation unread.
async function zoneWithoutDns(
  ctx: CheckContext,
  zone: string,
  site: string,
  where: "elsewhere" | "route53-here",
  approvedZone: ApprovedDnsZone | null,
  listedZones?: readonly PublicZoneRead[],
) {
  if (where === "elsewhere") {
    if (zone === site)
      refuse(`With 'Another provider' Warden needs a name under ${site}, for example wardensec.${site}.`);
    const zones = await publicZones(ctx.aws);
    const mine = approvedZone?.id ?? (await ownZone(ctx));
    const id = strangerZones(zones, zone, mine);
    if (id !== null) refuse(keptZoneWords({ zone, id, site, setup: ctx.ownZoneId !== undefined }));
    const held = zones.find((z) => z.name === zone && z.id === mine);
    if (approvedZone && !held)
      refuse(`A02 approved Route 53 zone ${approvedZone.id}, but it is not listed as a public zone for ${zone}.`);
    return existingChildRecords(ctx, zone, held);
  }
  const { cut, error } = await readAccountZoneCut(ctx.aws, zone, { listedZones, approvedZone });
  if (cut.classification === "unread") throw error ?? new Error(cut.why);
  if (cut.classification === "elsewhere") {
    if (cut.delegationState === "delegated-elsewhere" && cut.parentZone !== null) {
      refuse(
        `Route 53 zone ${cut.parentZone.name} (${cut.parentZone.id}) delegates ${cut.cutZone} outside this account. Choose 'Another provider'.`,
      );
    }
    refuse(`No Route 53 zone in this account holds ${zone}. Choose 'Another provider'.`);
  }
  return checkRecordsFree(ctx, zone, { id: cut.zoneId, name: cut.zoneName });
}

// The zone that serves the answered name, which is the closest public zone cut Route 53 holds for it.
// Empty when the domain is served elsewhere, and then the address stack makes its own.
export interface ServingZone {
  owned?: string[];
  id: string;
  name: string;
}

async function servingZone(
  ctx: CheckContext,
  props: Pick<AddressQuestion, "WhereDnsLives" | "ZoneName">,
  dnsUnread: string | undefined,
  listedZones?: readonly PublicZoneRead[],
): Promise<ServingZone> {
  // Taken as typed: the template builds both addresses and the zone from the raw parameter, so a name in upper case or
  // with a trailing dot is refused rather than quietly normalised here and not there.
  const zone = props.ZoneName;
  checkName(zone);
  const site = registrableDomain(zone) ?? zone;
  const none: ServingZone = { id: "", name: "" };
  const approvedZone = (await ctx.approvedZone?.(zone)) ?? null;
  if (approvedZone && approvedZone.where !== props.WhereDnsLives)
    refuse(
      `A02 approved ${approvedZone.where} for ${zone} using Route 53 zone ${approvedZone.id}. Use the approved DNS answers to resume setup.`,
    );
  if (dnsUnread !== undefined)
    return (await zoneWithoutDns(ctx, zone, site, props.WhereDnsLives, approvedZone, listedZones)) ?? none;
  const siteNs = await siteNameServers(ctx, site);
  if (props.WhereDnsLives === "elsewhere") {
    return checkElsewhere(ctx, zone, site, siteNs, approvedZone);
  }
  const { cut, error } = await readAccountZoneCut(ctx.aws, zone, { listedZones, approvedZone });
  if (cut.classification === "unread") throw error ?? new Error(cut.why);
  if (cut.classification === "elsewhere" && cut.delegationState === "delegated-elsewhere" && cut.parentZone !== null) {
    refuse(
      `Route 53 zone ${cut.parentZone.name} (${cut.parentZone.id}) delegates ${cut.cutZone} outside this account. Choose 'Another provider'.`,
    );
  }
  const candidates = cut.classification === "route53" ? [{ id: cut.zoneId, name: cut.zoneName }] : [];
  return checkRoute53Here(ctx, zone, site, siteNs, candidates, approvedZone);
}

async function addressDiscovery(
  ctx: CheckContext,
  props: AddressQuestion,
): Promise<AddressFacts & { reads: NetworkReads }> {
  const existingZone = await servingZone(ctx, props, undefined);
  const cluster = await describeCluster(ctx, props.ClusterName);
  const network = await discoverNetwork(ctx, cluster);
  const controller = await discoverController(ctx, cluster);
  return {
    ...network,
    ControllerRoleArn: controller.roleArn,
    ControllerServiceAccount: controller.serviceAccount,
    PagerTopicArn: await pagerTopic(ctx),
    ExistingZoneId: existingZone.id,
  };
}

// One read of the four an address act needs, as it came out: a value, or the error that stopped it.
export type GroupRead<T> = { ok: true; value: T } | { ok: false; error: unknown };

async function group<T>(read: () => Promise<T>): Promise<GroupRead<T>> {
  try {
    return { ok: true, value: await read() };
  } catch (error) {
    return { ok: false, error };
  }
}

export function addressZoneRead(
  ctx: CheckContext,
  props: Pick<AddressQuestion, "WhereDnsLives" | "ZoneName">,
  dnsUnread?: string,
): Promise<GroupRead<ServingZone>> {
  return group(async () => {
    checkName(props.ZoneName);
    const listedZones =
      props.WhereDnsLives === "route53-here" ? await listZonesByName(ctx.aws, props.ZoneName) : undefined;
    return servingZone(ctx, props, dnsUnread, listedZones);
  });
}

export interface AddressReads {
  zone: GroupRead<ServingZone>;
  network: GroupRead<EdgeNetwork>;
  controller: GroupRead<{ serviceAccount: string; roleArn: string }>;
  pager: GroupRead<string>;
}

// Act A08's reads, made by `warden setup` with the operator's own session: the same four reads the helper makes, but
// each stands alone. One failing leaves the others read, so the act can name exactly what it could not read and why.
export async function addressReads(
  ctx: CheckContext,
  props: AddressQuestion,
  dnsUnread?: string,
  // ECS: Warden's own network, read from its own stack. No cluster is described, and no load balancer controller
  // exists to keep off the edge, so the controller fields are empty.
  ownNetwork?: () => Promise<EdgeNetwork>,
  controllerServiceAccount?: string,
): Promise<AddressReads> {
  const zone = await addressZoneRead(ctx, props, dnsUnread);
  if (ownNetwork !== undefined) {
    const network = await group(ownNetwork);
    const pager = await group(() => pagerTopic(ctx));
    return { zone, network, controller: { ok: true, value: { serviceAccount: "", roleArn: "" } }, pager };
  }
  const cluster = await group(() => describeCluster(ctx, props.ClusterName));
  const network: GroupRead<EdgeNetwork> = cluster.ok
    ? await group(async () => {
        const { reads: _reads, ...edge } = await discoverNetwork(ctx, cluster.value);
        return edge;
      })
    : cluster;
  const controller = cluster.ok
    ? await group(() => discoverController(ctx, cluster.value, controllerServiceAccount, true))
    : cluster;
  const pager = await group(() => pagerTopic(ctx));
  return { zone, network, controller, pager };
}

// The launch helper's custom resource, for a stack from an older release: the same reads, plus the setup page's network
// that stack still builds.
export async function addressCheck(ctx: CheckContext, props: AddressCheckProperties): Promise<AddressCheckData> {
  checkNames(ctx, "address");
  const { reads, ...facts } = await addressDiscovery(ctx, props);
  return { ...facts, ...(await responderNetwork(ctx, reads)) };
}

// The stack a refusal sends the operator back to.
export function addressStackName(): string {
  return STACK_NAMES.address;
}
