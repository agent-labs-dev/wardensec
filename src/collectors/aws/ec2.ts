import {
  DescribeAddressesCommand,
  DescribeIamInstanceProfileAssociationsCommand,
  DescribeImageAttributeCommand,
  DescribeImagesCommand,
  DescribeInstancesCommand,
  DescribeKeyPairsCommand,
  DescribeManagedPrefixListsCommand,
  DescribeNatGatewaysCommand,
  DescribeNetworkInterfacesCommand,
  DescribeSecurityGroupsCommand,
  DescribeSnapshotAttributeCommand,
  DescribeSnapshotsCommand,
  DescribeSubnetsCommand,
  DescribeVolumesCommand,
  DescribeVpcEndpointsCommand,
  type EC2Client,
  GetEbsEncryptionByDefaultCommand,
  GetInstanceMetadataDefaultsCommand,
  GetSnapshotBlockPublicAccessStateCommand,
} from "@aws-sdk/client-ec2";
import { z } from "zod";
import { answersOnly, type EdgeEniFacts, type EdgeEniKind, edgeEniKind } from "../../model/edge-interface.js";
import {
  ENDPOINT_INTERFACE_TYPE,
  ENI_DESCRIPTION_FILTER_VALUES,
  ENI_DESCRIPTION_PREFIXES,
  type EniFacts,
  type EniRole,
  eksControlPlaneDescription,
  eniPinRole,
  eniRoleOf,
} from "../../model/eni-pins.js";
import { isRunningAttributedNode, NODE_PORT_NODE_MAX, nodePortGapCode } from "../../model/node-port.js";
import type { AccountId, ApiName, IamAction, Region } from "../../model/primitives.js";
import type { ReceiptReason } from "../../model/receipt.js";
import { isPrivateAddress } from "../../normalise/ipclass.js";
import { logId } from "../../obs/fields.js";
import { untrusted } from "../../obs/untrusted.js";
import { type PlatformRaw, platformRaw } from "../../vulns/inventory.js";
import { ReceiptBuilder } from "../receipt.js";
import { AMI_ID_CHUNK, AMI_PLATFORM_NAME, type AmiFacts, AmiImagesPage, amiFactsOf, amiIdOrNull } from "./ec2-amis.js";
import { jsonReady, pageBytes, pageDigest } from "./json.js";
import { collectNodePortNetwork, rememberNodeSubnets } from "./node-port-network.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  FANOUT_HALTING,
  type PageEnvelope,
  type PaginateOutcome,
  paginate,
  type RequestParams,
  rawPage,
  SCOPE_HALTING,
  STOP_REASON,
  type StopReason,
} from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// ec2 collector (catalog, per region): DescribeInstances, GetInstanceMetadataDefaults,
// DescribeIamInstanceProfileAssociations, DescribeAddresses, DescribeNatGateways, DescribeVpcEndpoints,
// DescribeNetworkInterfaces (all ENIs, with separate control-plane and endpoint pins), GetSnapshotBlockPublicAccessState, DescribeVolumes,
// GetEbsEncryptionByDefault, self-owned snapshots and images with their sharing attributes. On request, the interfaces of the S3 gateway path's subnets (owner fields
// only) and the policy documents of the named S3 endpoints.

export const EC2_PAGE_SIZE = 1000;
// Pages per API per scope; the cap is PARTIAL(PaginationIncomplete), never a silent truncation (stage 2).
export const DEFAULT_PAGE_BUDGET = 100;
export const SNAPSHOT_ATTRIBUTE = "createVolumePermission";
export const IMAGE_ATTRIBUTE = "launchPermission";

// The ENI pin rules live in a package-free leaf the install gate's zip reaches too.
export {
  answersOnly,
  type EdgeEniFacts,
  type EdgeEniKind,
  ENDPOINT_INTERFACE_TYPE,
  ENI_DESCRIPTION_FILTER_VALUES,
  ENI_DESCRIPTION_PREFIXES,
  type EniFacts,
  type EniRole,
  edgeEniKind,
  eksControlPlaneDescription,
  eniPinRole,
  eniRoleOf,
};

// The console's edge subnets (D8): two dedicated ranges that hold nothing but the Warden load balancer, which is
// what lets the console's NetworkPolicy admit them whole.
export interface EdgeSubnetPins {
  subnet_cidrs: readonly string[];
  // The description AWS writes on the load balancer's own interfaces: "ELB app/<name>/<id>" (albEniDescription).
  alb_eni_description: string;
}

// "ELB app/<name>/<id>" for an application load balancer ARN; null for anything else.
export function albEniDescription(albArn: string): string | null {
  const m = /^arn:aws:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:loadbalancer\/app\/([a-z0-9-]+)\/([0-9a-f]{16})$/.exec(
    albArn,
  );
  return m?.[1] === undefined || m[2] === undefined ? null : `ELB app/${m[1]}/${m[2]}`;
}

// The Warden load balancer's own interface: its exact description AND created by the service.
export function isWardenAlbEni(n: EdgeEniFacts, pins: Pick<EdgeSubnetPins, "alb_eni_description">): boolean {
  return n.Description === pins.alb_eni_description && n.RequesterManaged === true;
}

export interface ForeignEni {
  id: string;
  kind: EdgeEniKind;
  requester_managed: boolean;
  // As AWS states them; absent when not stated.
  type?: string;
  instance?: string;
}

// complete: both reads drained.
export type EdgeReadStatus = "complete" | "partial" | "unobserved";

export interface EdgeSubnetView {
  status: EdgeReadStatus;
  // The receipt reason the reads stopped on; absent when complete.
  reason?: ReceiptReason;
  subnets: number;
  enis: number;
  foreign: ForeignEni[];
}

// The S3 gateway path a run re-checks: the subnets the created S3 endpoint's route tables route, and the S3 endpoint
// ids (created or reused) whose policy the run judges. Only these subnets' interfaces and these endpoints' policies are
// kept; every other interface and policy stays out of the result.
export interface S3PathScope {
  subnet_ids: readonly string[];
  endpoint_ids: readonly string[];
}

// The owner fields of one interface in a named subnet, and nothing else of it.
export interface S3PathEni {
  id: string;
  subnet_id: string;
  interface_type: string;
  instance_id: string | null;
  group_ids: string[];
}

// complete: every interface of every named subnet, read whole. Otherwise enis is null: a list that is not whole is
// never offered as one.
export type S3PathInterfaces =
  | { status: "complete"; subnet_ids: string[]; enis: S3PathEni[] }
  | { status: "partial" | "unobserved"; reason: ReceiptReason; subnet_ids: string[]; enis: null };

// read: the listing returned the endpoint (policy_document null when AWS returned none, which is the default
// full-access policy). absent: a drained listing does not hold it. unobserved: the listing could not say.
export type S3EndpointPolicyRead =
  | {
      id: string;
      status: "read";
      endpoint_type: string | null;
      service_name: string | null;
      policy_document: string | null;
    }
  | { id: string; status: "absent" }
  | { id: string; status: "unobserved"; reason: ReceiptReason };

export interface S3PathView {
  interfaces: S3PathInterfaces;
  // One entry per named endpoint id, in the order named.
  endpoints: S3EndpointPolicyRead[];
}

// AWS id grammars: only an id of this shape is ever sent as a filter value or matched against a listing.
const SUBNET_ID = /^subnet-[0-9a-f]{8,17}$/;
const VPCE_ID = /^vpce-[0-9a-f]{8,17}$/;
const ENI_ID = /^eni-[0-9a-f]{8,17}$/;
const INSTANCE_ID = /^i-[0-9a-f]{8,17}$/;
const SG_ID = /^sg-[0-9a-f]{8,17}$/;

export const SNAPSHOT_BLOCK_PUBLIC_ACCESS_STATES = ["block-all-sharing", "block-new-sharing", "unblocked"] as const;
export type SnapshotBlockPublicAccessState = (typeof SNAPSHOT_BLOCK_PUBLIC_ACCESS_STATES)[number];

// The one client this collector needs, named structurally so a caller may pass anything that supplies it; the run's
// AwsClientFactory (types.ts) satisfies it.
export interface Ec2ClientFactory {
  ec2(account: AccountId, region: Region): EC2Client;
}

export interface Ec2Deps {
  clients: Ec2ClientFactory;
}

export interface Ec2Options {
  page_budget?: number;
  // The console's edge subnets, on the one scope that holds the load balancer; absent, nothing extra is read.
  edge?: EdgeSubnetPins;
  // The S3 gateway path the run re-checks; absent, nothing extra is read or kept.
  s3_path?: S3PathScope;
}

export interface Ec2Counts {
  instances: number;
  instances_without_metadata_options: number;
  security_groups: number;
  instance_profile_assocs: number;
  addresses: number;
  nat_gateways: number;
  vpc_endpoints: number;
  enis: number;
  snapshots: number;
  snapshot_attributes: number;
  volumes: number;
  images: number;
  image_attributes: number;
  // Distinct AMI ids instances run from, and how many of them DescribeImages answered for.
  amis_in_use: number;
  amis_described: number;
}

export interface ImdsDefaults {
  http_tokens: string | null;
  http_put_response_hop_limit: number | null;
  http_endpoint: string | null;
  instance_metadata_tags: string | null;
  managed_by: string | null;
}

export interface EniPin {
  id: string;
  role: EniRole;
  private_ip: string | null;
}

export interface Ec2Result extends CollectorResult {
  counts: Ec2Counts;
  imds_defaults: ImdsDefaults | null;
  snapshot_block_public_access: SnapshotBlockPublicAccessState | null;
  // org_egress inputs (network.org_egress_cidrs ∪ DescribeAddresses ∪ DescribeNatGateways; normalise/ipclass.ts).
  egress: { addresses: string[]; nat_gateway_ips: string[] };
  // Self-check inputs (1c): the Deny G endpoint pins and the ENI pins; <NAT_EIP> reads egress.nat_gateway_ips.
  pins: { vpc_endpoint_ids: string[]; enis: EniPin[]; suspect_enis: EniPin[]; edge?: EdgeSubnetView };
  // The machine images instances run from (owner class, age, deprecation, AWS release identity) and the sw.platform
  // rows built from them through platformRaw.
  amis: AmiFacts[];
  platforms: PlatformRaw[];
  // Verified instance id -> VPC id from DescribeInstances (in-memory only; checked against hashed VpcId_h).
  instance_vpcs?: Readonly<Record<string, string>>;
  // Present exactly when the s3_path input was given.
  s3_path?: S3PathView;
}

// Boundary schemas: loose so the page keeps every field, typed where the collector reads.
const Paged = { NextToken: z.string().optional() };
const Instance = z.looseObject({
  InstanceId: z.string().optional(),
  VpcId: z.string().optional(),
  ImageId: z.string().optional(),
  KeyName: z.string().optional(),
  LaunchTime: z.union([z.string(), z.date()]).optional(),
  MetadataOptions: z.looseObject({}).optional(),
  // The instance's own public addresses (org_egress): a node without a NAT calls AWS from these.
  PublicIpAddress: z.string().optional(),
  NetworkInterfaces: z
    .array(
      z.looseObject({
        Association: z.looseObject({ PublicIp: z.string().optional() }).optional(),
        Ipv6Addresses: z.array(z.looseObject({ Ipv6Address: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});
const InstancesPage = z.looseObject({
  Reservations: z.array(z.looseObject({ Instances: z.array(Instance).optional() })).optional(),
  ...Paged,
});
type InstancesPage = z.infer<typeof InstancesPage>;
const KeyPairsPage = z.looseObject({
  KeyPairs: z
    .array(
      z.looseObject({
        KeyName: z.string().optional(),
        KeyType: z.string().optional(),
        CreateTime: z.union([z.string(), z.date()]).optional(),
      }),
    )
    .optional(),
});
type KeyPairsPage = z.infer<typeof KeyPairsPage>;
const MetadataDefaults = z.looseObject({
  AccountLevel: z
    .looseObject({
      HttpTokens: z.string().optional(),
      HttpPutResponseHopLimit: z.number().optional(),
      HttpEndpoint: z.string().optional(),
      InstanceMetadataTags: z.string().optional(),
      ManagedBy: z.string().optional(),
    })
    .optional(),
});
const SecurityGroupsPage = z.looseObject({
  SecurityGroups: z
    .array(
      z.looseObject({
        GroupId: z.string().optional(),
        IpPermissions: z
          .array(
            z.looseObject({
              PrefixListIds: z.array(z.looseObject({ PrefixListId: z.string().optional() })).optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
  ...Paged,
});
type SecurityGroupsPage = z.infer<typeof SecurityGroupsPage>;
const PrefixListsPage = z.looseObject({
  PrefixLists: z
    .array(
      z.looseObject({
        PrefixListId: z.string().optional(),
        PrefixListName: z.string().optional(),
        AddressFamily: z.string().optional(),
        OwnerId: z.string().optional(),
      }),
    )
    .optional(),
});
type PrefixListsPage = z.infer<typeof PrefixListsPage>;
// AWS's own lists of the addresses CloudFront reaches an origin from. A list's id differs by Region and its name does
// not; only AWS owns a list under these names, and the owner is checked beside them.
const CLOUDFRONT_LISTS: ReadonlyMap<string, "IPv4" | "IPv6"> = new Map([
  ["com.amazonaws.global.cloudfront.origin-facing", "IPv4"],
  ["com.amazonaws.global.ipv6.cloudfront.origin-facing", "IPv6"],
]);
const listsNamed = (g: {
  IpPermissions?: { PrefixListIds?: { PrefixListId?: string | undefined }[] | undefined }[] | undefined;
}): string[] => (g.IpPermissions ?? []).flatMap((p) => (p.PrefixListIds ?? []).flatMap((l) => l.PrefixListId ?? []));
const AssociationsPage = z.looseObject({
  IamInstanceProfileAssociations: z.array(z.looseObject({})).optional(),
  ...Paged,
});
type AssociationsPage = z.infer<typeof AssociationsPage>;
const Addresses = z.looseObject({ Addresses: z.array(z.looseObject({ PublicIp: z.string().optional() })).optional() });
const NatGatewaysPage = z.looseObject({
  NatGateways: z
    .array(
      z.looseObject({
        NatGatewayAddresses: z.array(z.looseObject({ PublicIp: z.string().optional() })).optional(),
      }),
    )
    .optional(),
  ...Paged,
});
type NatGatewaysPage = z.infer<typeof NatGatewaysPage>;
const VpcEndpointsPage = z.looseObject({
  VpcEndpoints: z
    .array(
      z.looseObject({
        VpcEndpointId: z.string().optional(),
        NetworkInterfaceIds: z.array(z.string()).optional(),
        VpcEndpointType: z.string().optional(),
        ServiceName: z.string().optional(),
        PolicyDocument: z.string().optional(),
      }),
    )
    .optional(),
  ...Paged,
});
type VpcEndpointsPage = z.infer<typeof VpcEndpointsPage>;
const EnisPage = z.looseObject({
  NetworkInterfaces: z
    .array(
      z.looseObject({
        NetworkInterfaceId: z.string().optional(),
        Description: z.string().optional(),
        PrivateIpAddress: z.string().optional(),
        InterfaceType: z.string().optional(),
        RequesterManaged: z.boolean().optional(),
      }),
    )
    .optional(),
  ...Paged,
});
type EnisPage = z.infer<typeof EnisPage>;
const SubnetsPage = z.looseObject({
  Subnets: z.array(z.looseObject({ SubnetId: z.string().optional(), VpcId: z.string().optional() })).optional(),
  ...Paged,
});
type SubnetsPage = z.infer<typeof SubnetsPage>;
const EdgeEnisPage = z.looseObject({
  NetworkInterfaces: z
    .array(
      z.looseObject({
        NetworkInterfaceId: z.string().optional(),
        Description: z.string().optional(),
        InterfaceType: z.string().optional(),
        RequesterManaged: z.boolean().optional(),
        VpcId: z.string().optional(),
        Attachment: z.looseObject({ InstanceId: z.string().optional() }).optional(),
      }),
    )
    .optional(),
  ...Paged,
});
type EdgeEnisPage = z.infer<typeof EdgeEnisPage>;
type EdgeEni = NonNullable<EdgeEnisPage["NetworkInterfaces"]>[number];
const S3PathEnisPage = z.looseObject({
  NetworkInterfaces: z
    .array(
      z.looseObject({
        NetworkInterfaceId: z.string().optional(),
        SubnetId: z.string().optional(),
        InterfaceType: z.string().optional(),
        Attachment: z.looseObject({ InstanceId: z.string().optional() }).optional(),
        Groups: z.array(z.looseObject({ GroupId: z.string().optional() })).optional(),
      }),
    )
    .optional(),
  ...Paged,
});
type S3PathEnisPage = z.infer<typeof S3PathEnisPage>;
type S3PathEniRaw = NonNullable<S3PathEnisPage["NetworkInterfaces"]>[number];

// The owner fields of an interface, or null when any id it carries is outside its grammar.
function s3PathEniOf(n: S3PathEniRaw): S3PathEni | null {
  const id = n.NetworkInterfaceId ?? "";
  const subnet = n.SubnetId ?? "";
  const instance = n.Attachment?.InstanceId ?? null;
  const groups = (n.Groups ?? []).map((g) => g.GroupId ?? "");
  if (!ENI_ID.test(id) || !SUBNET_ID.test(subnet)) return null;
  if (instance !== null && !INSTANCE_ID.test(instance)) return null;
  if (groups.some((g) => !SG_ID.test(g))) return null;
  return { id, subnet_id: subnet, interface_type: n.InterfaceType ?? "", instance_id: instance, group_ids: groups };
}
const BlockPublicAccess = z.looseObject({ State: z.string().optional() });
const EbsDefault = z.looseObject({ EbsEncryptionByDefault: z.boolean().optional() });
const VolumesPage = z.looseObject({ Volumes: z.array(z.looseObject({})).optional(), ...Paged });
type VolumesPage = z.infer<typeof VolumesPage>;
const SnapshotsPage = z.looseObject({
  Snapshots: z.array(z.looseObject({ SnapshotId: z.string().optional() })).optional(),
  ...Paged,
});
type SnapshotsPage = z.infer<typeof SnapshotsPage>;
const SnapshotAttribute = z.looseObject({ SnapshotId: z.string().optional() });
const ImagesPage = z.looseObject({
  Images: z.array(z.looseObject({ ImageId: z.string().optional() })).optional(),
  ...Paged,
});
type ImagesPage = z.infer<typeof ImagesPage>;
const ImageAttribute = z.looseObject({ ImageId: z.string().optional() });

function instancesOf(page: InstancesPage): z.infer<typeof Instance>[] {
  return (page.Reservations ?? []).flatMap((r) => r.Instances ?? []);
}

// Every public address an instance calls from: its primary public IPv4, each interface's associated public IPv4 and
// each interface's IPv6 addresses — minus private space (an IPAM-assigned ULA is not an egress, and adding it would let
// a private source address through another party's VPC endpoint read as the estate's own).
function instanceAddresses(i: z.infer<typeof Instance>): string[] {
  const out: string[] = [];
  if (i.PublicIpAddress !== undefined) out.push(i.PublicIpAddress);
  for (const eni of i.NetworkInterfaces ?? []) {
    if (eni.Association?.PublicIp !== undefined) out.push(eni.Association.PublicIp);
    for (const a of eni.Ipv6Addresses ?? []) if (a.Ipv6Address !== undefined) out.push(a.Ipv6Address);
  }
  return out.filter((ip) => !isPrivateAddress(ip));
}

function blockPublicAccessOf(state: string | undefined): SnapshotBlockPublicAccessState | null {
  return SNAPSHOT_BLOCK_PUBLIC_ACCESS_STATES.find((s) => s === state) ?? null;
}

export async function collectEc2(
  ctx: ScopeContext,
  deps: Ec2Deps,
  sink: PageSink,
  opts: Ec2Options = {},
): Promise<Ec2Result> {
  if (ctx.region === "global") throw new RangeError("ec2 runs per region, never on the global scope");
  const region: Region = ctx.region;
  const client = deps.clients.ec2(ctx.account, region);
  const receipt = new ReceiptBuilder("ec2", { account: ctx.account, region }, ctx.clock);
  const bucket = `ec2/${ctx.account}/${region}`;
  const maxPages = opts.page_budget ?? DEFAULT_PAGE_BUDGET;
  const counts: Ec2Counts = {
    instances: 0,
    instances_without_metadata_options: 0,
    security_groups: 0,
    instance_profile_assocs: 0,
    addresses: 0,
    nat_gateways: 0,
    vpc_endpoints: 0,
    enis: 0,
    snapshots: 0,
    snapshot_attributes: 0,
    volumes: 0,
    images: 0,
    image_attributes: 0,
    amis_in_use: 0,
    amis_described: 0,
  };
  // instance id -> the AMI id it runs from (both AWS-written; an id outside its grammar is not followed).
  const instanceImages = new Map<string, string>();
  const instanceVpcs: Record<string, string> = {};
  const nodeSubnets = new Map<string, Set<string>>();
  let attributedNodes = 0;
  const amis: AmiFacts[] = [];
  const platforms: PlatformRaw[] = [];
  let imdsDefaults: ImdsDefaults | null = null;
  let blockPublicAccess: SnapshotBlockPublicAccessState | null = null;
  const egress: Ec2Result["egress"] = { addresses: [], nat_gateway_ips: [] };
  const egressSeen = new Set<string>();
  const pins: Ec2Result["pins"] = { vpc_endpoint_ids: [], enis: [], suspect_enis: [] };
  const endpointEnis = new Set<string>();
  // A scope-ending stop (SCOPE_HALTING); tailHalted ends the per-resource attribute tails only (FANOUT_HALTING).
  let halted: StopReason | undefined;
  let tailHalted: StopReason | undefined;

  const pageNo = new Map<ApiName, number>();
  // DescribeInstances pages are held until the optional key-pair read that follows the primary read has run, so
  // the primary read always spends the budget first and the held pages can still carry the launch key stamps.
  const bufferedInstances: { env: PageEnvelope<InstancesPage>; request: RequestParams }[] = [];
  let deferInstances = true;
  // The pages whose groups name a prefix list wait until it is known which of those lists are CloudFront's.
  const bufferedGroups: { env: PageEnvelope<SecurityGroupsPage>; request: RequestParams }[] = [];
  let deferGroups = true;
  const emit = async <O>(api: ApiName, request: RequestParams, env: PageEnvelope<O>): Promise<void> => {
    if (deferInstances && api === "ec2:DescribeInstances") {
      bufferedInstances.push({ env: env as PageEnvelope<InstancesPage>, request });
      return;
    }
    if (deferGroups && api === "ec2:DescribeSecurityGroups") {
      const page = env as PageEnvelope<SecurityGroupsPage>;
      if (page.out.SecurityGroups?.some((g) => listsNamed(g).length > 0)) {
        bufferedGroups.push({ env: page, request });
        return;
      }
    }
    const n = (pageNo.get(api) ?? 0) + 1;
    pageNo.set(api, n);
    await sink(rawPage("ec2", ctx, { api, request }, { ...env, page: n }));
  };
  const budgetLeft = (): boolean => {
    if (ctx.budget.api_calls.remaining > 0) return true;
    receipt.partial("BudgetExhausted");
    receipt.undrained();
    halted = "ApiBudget";
    return false;
  };

  // Paginated read; a scope-ending stop upstream leaves it unfetched (the receipt already names the cause).
  const list = async <O extends { NextToken?: string | undefined }>(
    api: ApiName,
    action: IamAction,
    request: RequestParams,
    send: (token: string | undefined) => Promise<O>,
    items: (o: O) => number,
    onPage: (o: O) => void,
    primary = false,
    body?: (o: O) => unknown,
  ): Promise<PaginateOutcome | undefined> => {
    if (halted !== undefined) return undefined;
    const outcome = await paginate<O>(
      ctx,
      receipt,
      {
        api,
        bucket,
        request,
        maxPages,
        send,
        nextToken: (o) => o.NextToken,
        items,
        ...(body === undefined ? {} : { body }),
      },
      async (env) => {
        onPage(env.out);
        await emit(api, request, env);
      },
    );
    absorb(receipt, outcome, { primary, action });
    if (outcome.stop !== undefined && SCOPE_HALTING.has(outcome.stop)) halted = outcome.stop;
    return outcome;
  };

  const single = async <O extends object>(
    api: ApiName,
    action: IamAction,
    send: () => Promise<O>,
    onOk: (o: O) => void,
  ): Promise<void> => {
    if (halted !== undefined) return;
    const r = await callOnce<O>(ctx, receipt, { api, bucket, request: {}, send });
    if (r.ok) {
      onOk(r.env.out);
      await emit(api, {}, r.env);
      return;
    }
    absorbSingle(receipt, r, { action });
    if (SCOPE_HALTING.has(r.stop)) halted = r.stop;
  };

  // Per-resource attribute reads, the volume tail of the scope.
  const readEach = async <O extends object>(
    ids: readonly string[],
    api: ApiName,
    action: IamAction,
    request: RequestParams,
    send: (id: string) => Promise<O>,
    onOk: () => void,
  ): Promise<void> => {
    let read = 0;
    for (const id of ids) {
      if (halted !== undefined || tailHalted !== undefined || !budgetLeft()) break;
      const r = await callOnce<O>(ctx, receipt, { api, bucket, request, send: () => send(id), expectNotFound: true });
      if (r.ok) {
        read += 1;
        onOk();
        await emit(api, request, r.env);
        continue;
      }
      if (r.stop === "NotFound") {
        receipt.error(api, r.code ?? "NotFound");
        read += 1;
        continue;
      }
      absorbSingle(receipt, r, { action });
      if (r.stop === "Error") {
        read += 1;
        continue;
      }
      if (SCOPE_HALTING.has(r.stop)) halted = r.stop;
      else if (FANOUT_HALTING.has(r.stop)) tailHalted = r.stop;
      break;
    }
    receipt.pagesSkipped(ids.length - read);
  };

  // A paginated read whose pages are counted on the receipt and not streamed (the edge reads).
  const quietList = async <O extends { NextToken?: string | undefined }>(
    api: ApiName,
    action: IamAction,
    request: RequestParams,
    send: (token: string | undefined) => Promise<O>,
    items: (o: O) => number,
    onPage: (o: O) => void,
  ): Promise<PaginateOutcome> => {
    const outcome = await paginate<O>(
      ctx,
      receipt,
      { api, bucket, request, maxPages, send, nextToken: (o) => o.NextToken, items },
      (env) => onPage(env.out),
    );
    absorb(receipt, outcome, { action });
    if (outcome.stop !== undefined && SCOPE_HALTING.has(outcome.stop)) halted = outcome.stop;
    return outcome;
  };

  // The edge subnets by their exact CIDR blocks, then every interface in them.
  const readEdge = async (edge: EdgeSubnetPins): Promise<EdgeSubnetView> => {
    const unread = (stop: StopReason): EdgeSubnetView => ({
      status: "unobserved",
      reason: STOP_REASON[stop],
      subnets: 0,
      enis: 0,
      foreign: [],
    });
    if (halted !== undefined) return unread(halted);
    const subnets = new Set<string>();
    const s = await quietList<SubnetsPage>(
      "ec2:DescribeSubnets",
      "ec2:DescribeSubnets",
      { Filter: "cidr-block", Scope: "edge", MaxResults: EC2_PAGE_SIZE },
      async (token) =>
        SubnetsPage.parse(
          await client.send(
            new DescribeSubnetsCommand({
              Filters: [{ Name: "cidr-block", Values: [...edge.subnet_cidrs] }],
              MaxResults: EC2_PAGE_SIZE,
              NextToken: token,
            }),
          ),
        ),
      (o) => o.Subnets?.length ?? 0,
      (o) => {
        for (const x of o.Subnets ?? []) if (x.SubnetId !== undefined) subnets.add(x.SubnetId);
      },
    );
    if (s.stop !== undefined && s.pages === 0) return unread(s.stop);
    const enis: EdgeEni[] = [];
    let n: PaginateOutcome = { pages: 0, items: 0, bytes: 0, exhausted: true };
    if (subnets.size > 0) {
      if (halted !== undefined) return unread(halted);
      n = await quietList<EdgeEnisPage>(
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeNetworkInterfaces",
        { Filter: "subnet-id", Scope: "edge", MaxResults: EC2_PAGE_SIZE },
        async (token) =>
          EdgeEnisPage.parse(
            await client.send(
              new DescribeNetworkInterfacesCommand({
                Filters: [{ Name: "subnet-id", Values: [...subnets].sort() }],
                MaxResults: EC2_PAGE_SIZE,
                NextToken: token,
              }),
            ),
          ),
        (o) => o.NetworkInterfaces?.length ?? 0,
        (o) => {
          enis.push(...(o.NetworkInterfaces ?? []));
        },
      );
      if (n.stop !== undefined && n.pages === 0) return { ...unread(n.stop), subnets: subnets.size };
    }
    const albVpcs = new Set(enis.flatMap((e) => (isWardenAlbEni(e, edge) && e.VpcId !== undefined ? [e.VpcId] : [])));
    const foreign = enis
      .filter((e) => !isWardenAlbEni(e, edge) && !answersOnly(e))
      .filter((e) => albVpcs.size === 0 || e.VpcId === undefined || albVpcs.has(e.VpcId))
      .flatMap((e): ForeignEni[] =>
        e.NetworkInterfaceId === undefined
          ? []
          : [
              {
                id: e.NetworkInterfaceId,
                kind: edgeEniKind(e),
                requester_managed: e.RequesterManaged === true,
                ...(e.InterfaceType === undefined ? {} : { type: e.InterfaceType }),
                ...(e.Attachment?.InstanceId === undefined ? {} : { instance: e.Attachment.InstanceId }),
              },
            ],
      )
      .sort((a, b) => (a.id < b.id ? -1 : 1));
    const stop = n.stop ?? s.stop;
    return {
      status: stop === undefined ? "complete" : "partial",
      ...(stop === undefined ? {} : { reason: STOP_REASON[stop] }),
      subnets: subnets.size,
      enis: enis.length,
      foreign,
    };
  };

  // The S3 path's named ids: deduplicated, grammar-checked once, before anything is read.
  const pathScope = opts.s3_path;
  const pathSubnets = [...new Set(pathScope?.subnet_ids ?? [])].sort();
  const pathSubnetsOk = pathSubnets.filter((id) => SUBNET_ID.test(id));
  const pathEndpointIds = [...new Set(pathScope?.endpoint_ids ?? [])];
  // id -> what the endpoint listing returned for it, for the named ids only.
  const pathPolicies = new Map<string, Extract<S3EndpointPolicyRead, { status: "read" }>>();
  let pathView: S3PathView | undefined;

  // Every interface of the named subnets, by subnet-id filter. Only an interface in a named subnet is kept (the
  // filter is the server's, the allowlist is ours); an interface whose ids fall outside their grammar makes the read
  // incomplete rather than shortening the list.
  const readPathInterfaces = async (): Promise<S3PathInterfaces> => {
    const unread = (status: "partial" | "unobserved", reason: ReceiptReason): S3PathInterfaces => ({
      status,
      reason,
      subnet_ids: pathSubnetsOk,
      enis: null,
    });
    if (pathSubnetsOk.length !== pathSubnets.length) {
      receipt.error("ec2:DescribeNetworkInterfaces", "SubnetIdRejected");
      receipt.partial("SchemaRejected");
      return unread("unobserved", "SchemaRejected");
    }
    if (halted !== undefined) return unread("unobserved", STOP_REASON[halted]);
    if (pathSubnetsOk.length === 0) return { status: "complete", subnet_ids: [], enis: [] };
    const named = new Set(pathSubnetsOk);
    const enis: S3PathEni[] = [];
    let rejected = false;
    const n = await quietList<S3PathEnisPage>(
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeNetworkInterfaces",
      { Filter: "subnet-id", Scope: "s3_path", MaxResults: EC2_PAGE_SIZE },
      async (token) =>
        S3PathEnisPage.parse(
          await client.send(
            new DescribeNetworkInterfacesCommand({
              Filters: [{ Name: "subnet-id", Values: pathSubnetsOk }],
              MaxResults: EC2_PAGE_SIZE,
              NextToken: token,
            }),
          ),
        ),
      (o) => o.NetworkInterfaces?.length ?? 0,
      (o) => {
        for (const raw of o.NetworkInterfaces ?? []) {
          const e = s3PathEniOf(raw);
          if (e === null) rejected = true;
          else if (named.has(e.subnet_id)) enis.push(e);
        }
      },
    );
    if (n.stop !== undefined) return unread(n.pages === 0 ? "unobserved" : "partial", STOP_REASON[n.stop]);
    if (rejected) {
      receipt.error("ec2:DescribeNetworkInterfaces", "InterfaceRejected");
      receipt.partial("SchemaRejected");
      return unread("partial", "SchemaRejected");
    }
    enis.sort((a, b) => (a.id < b.id ? -1 : 1));
    return { status: "complete", subnet_ids: pathSubnetsOk, enis };
  };

  // Each named endpoint's entry from the one endpoint listing: read, absent from a drained listing, or unobserved.
  const pathEndpoints = (listing: PaginateOutcome | undefined, haltedBefore: StopReason | undefined) => {
    let rejected = false;
    const out = pathEndpointIds.map((id): S3EndpointPolicyRead => {
      if (!VPCE_ID.test(id)) {
        rejected = true;
        return { id, status: "unobserved", reason: "SchemaRejected" };
      }
      const read = pathPolicies.get(id);
      if (read !== undefined) return read;
      if (listing === undefined) return { id, status: "unobserved", reason: STOP_REASON[haltedBefore ?? "Error"] };
      if (listing.stop !== undefined) return { id, status: "unobserved", reason: STOP_REASON[listing.stop] };
      return { id, status: "absent" };
    });
    if (rejected) {
      receipt.error("ec2:DescribeVpcEndpoints", "EndpointIdRejected");
      receipt.partial("SchemaRejected");
    }
    return out;
  };

  const finish = (): Ec2Result => ({
    receipt: receipt.finish(),
    counts,
    imds_defaults: imdsDefaults,
    snapshot_block_public_access: blockPublicAccess,
    egress,
    pins,
    amis,
    platforms,
    instance_vpcs: instanceVpcs,
    ...(pathView === undefined ? {} : { s3_path: pathView }),
  });

  // The launch key pair types are optional evidence, read only after the primary instance read below has spent
  // its budget, then stamped onto the held instance pages without the key name leaving untrusted storage. A
  // name can be reused: only a pair that already existed at launch can be the launch key, so a pair created
  // later, a duplicate entry, or a missing timestamp stamps the current entry separately, never the type.
  const timeOf = (v: string | Date | undefined): number | undefined => {
    const ms = v === undefined ? Number.NaN : v instanceof Date ? v.getTime() : Date.parse(v);
    return Number.isFinite(ms) ? ms : undefined;
  };
  const keyPairs = new Map<
    string,
    { type: "rsa" | "ed25519"; createMs?: number; ambiguous?: true; conflicting?: true }
  >();
  let keyPairsState: "read" | "denied" | "failed" | "skipped" = "skipped";
  let keyPairsEnv: PageEnvelope<KeyPairsPage> | undefined;
  const stampKeyPair = (i: z.infer<typeof Instance>): z.infer<typeof Instance> => {
    if (i.KeyName === undefined || i.KeyName === "") return i;
    const base = { ...i, KeyPairsRead: keyPairsState === "read", KeyPairsState: keyPairsState };
    if (keyPairsState !== "read") return base as z.infer<typeof Instance>;
    const pair = keyPairs.get(i.KeyName);
    if (pair === undefined) return { ...base, KeyPairMatch: "absent" } as z.infer<typeof Instance>;
    const created = pair.createMs === undefined ? {} : { KeyPairCreateTime: new Date(pair.createMs).toISOString() };
    const launchMs = timeOf(i.LaunchTime);
    // Same-name entries that disagree on type have no current type to name: the first entry seen is not it.
    if (pair.conflicting === true) {
      return { ...base, KeyPairMatch: "conflicting" } as z.infer<typeof Instance>;
    }
    if (pair.ambiguous === true || pair.createMs === undefined || launchMs === undefined) {
      return {
        ...base,
        KeyPairMatch: "ambiguous",
        CurrentKeyPairType: pair.type,
        ...(pair.ambiguous === true ? {} : created),
      } as z.infer<typeof Instance>;
    }
    if (pair.createMs > launchMs) {
      return { ...base, KeyPairMatch: "replaced", CurrentKeyPairType: pair.type, ...created } as z.infer<
        typeof Instance
      >;
    }
    return { ...base, KeyPairMatch: "matched", KeyPairType: pair.type, ...created } as z.infer<typeof Instance>;
  };
  const stampInstancesPage = (o: InstancesPage): InstancesPage => ({
    ...o,
    Reservations: o.Reservations?.map((r) => ({
      ...r,
      Instances: r.Instances?.map(stampKeyPair),
    })),
  });

  // 1. DescribeInstances: the primary read; nothing fetched ⇒ FAILED.
  const primary = await list<InstancesPage>(
    "ec2:DescribeInstances",
    "ec2:DescribeInstances",
    { MaxResults: EC2_PAGE_SIZE },
    async (token) =>
      InstancesPage.parse(
        await client.send(new DescribeInstancesCommand({ MaxResults: EC2_PAGE_SIZE, NextToken: token })),
      ),
    (o) => instancesOf(o).length,
    (o) => {
      for (const i of instancesOf(o)) {
        counts.instances += 1;
        if (
          isRunningAttributedNode(i) &&
          (++attributedNodes > NODE_PORT_NODE_MAX || rememberNodeSubnets(nodeSubnets, i))
        )
          receipt.error("ec2:DescribeRouteTables", nodePortGapCode("BudgetExhausted"));
        const imageId = amiIdOrNull(i.ImageId);
        if (i.InstanceId !== undefined && imageId !== null) instanceImages.set(i.InstanceId, imageId);
        if (i.InstanceId !== undefined && i.VpcId !== undefined && /^vpc-[0-9a-f]{8,17}$/.test(i.VpcId)) {
          instanceVpcs[i.InstanceId] = i.VpcId;
        }
        if (i.MetadataOptions === undefined) counts.instances_without_metadata_options += 1;
        for (const ip of instanceAddresses(i)) {
          if (!egressSeen.has(ip)) {
            egressSeen.add(ip);
            egress.addresses.push(ip);
          }
        }
      }
    },
    true,
    stampInstancesPage,
  );
  // The optional key-pair inventory runs only now, with whatever budget the primary read left. One call left
  // after the instances still leaves the instances collected; its retries can never starve them.
  if (!receipt.isFailed && halted === undefined && ctx.budget.api_calls.remaining > 0) {
    const r = await callOnce<KeyPairsPage>(ctx, receipt, {
      api: "ec2:DescribeKeyPairs",
      bucket,
      request: {},
      send: async () => KeyPairsPage.parse(await client.send(new DescribeKeyPairsCommand({}))),
    });
    if (r.ok) {
      keyPairsState = "read";
      keyPairsEnv = r.env;
      for (const pair of r.env.out.KeyPairs ?? []) {
        if (pair.KeyName === undefined || (pair.KeyType !== "rsa" && pair.KeyType !== "ed25519")) continue;
        const createMs = timeOf(pair.CreateTime);
        const seen = keyPairs.get(pair.KeyName);
        if (seen === undefined) {
          keyPairs.set(pair.KeyName, { type: pair.KeyType, ...(createMs === undefined ? {} : { createMs }) });
        } else if (seen.type !== pair.KeyType) {
          seen.conflicting = true;
          seen.ambiguous = true;
        } else if (seen.createMs !== createMs) {
          seen.ambiguous = true;
        }
      }
    } else {
      keyPairsState = r.stop === "AccessDenied" ? "denied" : "failed";
      absorbSingle(receipt, r, { action: "ec2:DescribeKeyPairs" });
    }
  }
  deferInstances = false;
  for (const held of bufferedInstances) {
    const out = stampInstancesPage(held.env.out);
    const body = jsonReady(out);
    await emit("ec2:DescribeInstances", held.request, {
      ...held.env,
      out,
      body,
      response_sha256: pageDigest(body),
      bytes: pageBytes(body),
    });
  }
  bufferedInstances.length = 0;
  if (keyPairsEnv !== undefined) await emit("ec2:DescribeKeyPairs", {}, keyPairsEnv);
  if (receipt.isFailed) {
    if (pathScope !== undefined) {
      const reason = STOP_REASON[primary?.stop ?? "Error"];
      pathView = {
        interfaces: { status: "unobserved", reason, subnet_ids: pathSubnetsOk, enis: null },
        endpoints: pathEndpointIds.map((id): S3EndpointPolicyRead => ({ id, status: "unobserved", reason })),
      };
    }
    return finish();
  }

  // 1b. Security groups with their ingress rules (V-014b): what an instance's own addresses let in, joined to
  //     the instance by group id. Every group of the region, the ones nothing uses included.
  await list<SecurityGroupsPage>(
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeSecurityGroups",
    { MaxResults: EC2_PAGE_SIZE },
    async (token) =>
      SecurityGroupsPage.parse(
        await client.send(new DescribeSecurityGroupsCommand({ MaxResults: EC2_PAGE_SIZE, NextToken: token })),
      ),
    (o) => o.SecurityGroups?.length ?? 0,
    (o) => {
      counts.security_groups += o.SecurityGroups?.length ?? 0;
    },
  );

  // 1c. Which prefix lists those groups name are CloudFront's, asked only when a group names one. A read that fails is
  //     an error on the receipt and leaves the lists unnamed; the groups themselves were read whole.
  deferGroups = false;
  if (bufferedGroups.length > 0) {
    const cloudFront = new Map<string, "IPv4" | "IPv6">();
    const api = "ec2:DescribeManagedPrefixLists";
    if (halted === undefined && ctx.budget.api_calls.remaining > 0) {
      const own = new ReceiptBuilder("ec2", { account: ctx.account, region: ctx.region }, ctx.clock);
      const r = await callOnce<PrefixListsPage>(ctx, own, {
        api,
        bucket,
        request: {},
        send: async () =>
          PrefixListsPage.parse(
            await client.send(
              new DescribeManagedPrefixListsCommand({
                Filters: [
                  { Name: "owner-id", Values: ["AWS"] },
                  { Name: "prefix-list-name", Values: [...CLOUDFRONT_LISTS.keys()] },
                ],
              }),
            ),
          ),
      });
      receipt.call(own.counts.api_calls);
      if (r.ok) {
        for (const l of r.env.out.PrefixLists ?? []) {
          const family = CLOUDFRONT_LISTS.get(l.PrefixListName ?? "");
          if (l.OwnerId === "AWS" && l.PrefixListId !== undefined && family !== undefined)
            cloudFront.set(l.PrefixListId, family);
        }
      } else receipt.error(api, r.code ?? r.stop);
    } else receipt.error(api, "BudgetExhausted");
    for (const held of bufferedGroups) {
      const out = {
        ...held.env.out,
        SecurityGroups: held.env.out.SecurityGroups?.map((g) => {
          const lists = [...new Set(listsNamed(g))].sort().flatMap((id) => {
            const family = cloudFront.get(id);
            return family === undefined ? [] : [{ PrefixListId: id, AddressFamily: family }];
          });
          return lists.length === 0 ? g : { ...g, CloudFrontPrefixLists: lists };
        }),
      };
      const body = jsonReady(out);
      await emit("ec2:DescribeSecurityGroups", held.request, {
        ...held.env,
        out,
        body,
        response_sha256: pageDigest(body),
        bytes: pageBytes(body),
      });
    }
    bufferedGroups.length = 0;
  }

  // 2. Account-level IMDS defaults (V-013a).
  await single(
    "ec2:GetInstanceMetadataDefaults",
    "ec2:GetInstanceMetadataDefaults",
    async () => MetadataDefaults.parse(await client.send(new GetInstanceMetadataDefaultsCommand({}))),
    (o) => {
      const a = o.AccountLevel;
      imdsDefaults = {
        http_tokens: a?.HttpTokens ?? null,
        http_put_response_hop_limit: a?.HttpPutResponseHopLimit ?? null,
        http_endpoint: a?.HttpEndpoint ?? null,
        instance_metadata_tags: a?.InstanceMetadataTags ?? null,
        managed_by: a?.ManagedBy ?? null,
      };
    },
  );

  // 3. Instance profile associations (I2 structural non-use).
  await list<AssociationsPage>(
    "ec2:DescribeIamInstanceProfileAssociations",
    "ec2:DescribeIamInstanceProfileAssociations",
    { MaxResults: EC2_PAGE_SIZE },
    async (token) =>
      AssociationsPage.parse(
        await client.send(
          new DescribeIamInstanceProfileAssociationsCommand({ MaxResults: EC2_PAGE_SIZE, NextToken: token }),
        ),
      ),
    (o) => o.IamInstanceProfileAssociations?.length ?? 0,
    (o) => {
      counts.instance_profile_assocs += o.IamInstanceProfileAssociations?.length ?? 0;
    },
  );

  // 4. Elastic IPs (org_egress, beside the instances' own addresses from step 1). DescribeAddresses does not paginate.
  await single(
    "ec2:DescribeAddresses",
    "ec2:DescribeAddresses",
    async () => Addresses.parse(await client.send(new DescribeAddressesCommand({}))),
    (o) => {
      for (const a of o.Addresses ?? []) {
        counts.addresses += 1;
        if (a.PublicIp !== undefined) egress.addresses.push(a.PublicIp);
      }
    },
  );

  // 5. NAT gateways (org_egress, the Deny G <NAT_EIP> pin).
  await list<NatGatewaysPage>(
    "ec2:DescribeNatGateways",
    "ec2:DescribeNatGateways",
    { MaxResults: EC2_PAGE_SIZE },
    async (token) =>
      NatGatewaysPage.parse(
        await client.send(new DescribeNatGatewaysCommand({ MaxResults: EC2_PAGE_SIZE, NextToken: token })),
      ),
    (o) => o.NatGateways?.length ?? 0,
    (o) => {
      for (const g of o.NatGateways ?? []) {
        counts.nat_gateways += 1;
        for (const a of g.NatGatewayAddresses ?? []) {
          if (a.PublicIp !== undefined) egress.nat_gateway_ips.push(a.PublicIp);
        }
      }
    },
  );

  // 6. VPC endpoints: their ids (the Deny G <VPCE_IDS> pins) and their interfaces. A policy document is kept only for
  //    an endpoint the s3_path input names.
  const haltedBeforeEndpoints = halted;
  const endpointListing = await list<VpcEndpointsPage>(
    "ec2:DescribeVpcEndpoints",
    "ec2:DescribeVpcEndpoints",
    { MaxResults: EC2_PAGE_SIZE },
    async (token) =>
      VpcEndpointsPage.parse(
        await client.send(new DescribeVpcEndpointsCommand({ MaxResults: EC2_PAGE_SIZE, NextToken: token })),
      ),
    (o) => o.VpcEndpoints?.length ?? 0,
    (o) => {
      for (const e of o.VpcEndpoints ?? []) {
        counts.vpc_endpoints += 1;
        if (e.VpcEndpointId !== undefined) pins.vpc_endpoint_ids.push(e.VpcEndpointId);
        for (const id of e.NetworkInterfaceIds ?? []) endpointEnis.add(id);
        const id = e.VpcEndpointId;
        if (id !== undefined && VPCE_ID.test(id) && pathEndpointIds.includes(id) && !pathPolicies.has(id)) {
          pathPolicies.set(id, {
            id,
            status: "read",
            endpoint_type: e.VpcEndpointType ?? null,
            service_name: e.ServiceName ?? null,
            policy_document: e.PolicyDocument ?? null,
          });
        }
      }
    },
  );

  // 7. Group usage needs every interface. Keep pin selection restricted to service-managed shapes.
  await list<EnisPage>(
    "ec2:DescribeNetworkInterfaces",
    "ec2:DescribeNetworkInterfaces",
    { Scope: "all_interfaces", MaxResults: EC2_PAGE_SIZE },
    async (token) =>
      EnisPage.parse(
        await client.send(
          new DescribeNetworkInterfacesCommand({
            MaxResults: EC2_PAGE_SIZE,
            NextToken: token,
          }),
        ),
      ),
    (o) => o.NetworkInterfaces?.length ?? 0,
    (o) => {
      for (const n of o.NetworkInterfaces ?? []) {
        counts.enis += 1;
        const shaped = eniRoleOf(n.Description);
        if (shaped === null || n.NetworkInterfaceId === undefined) continue;
        const pin: EniPin = { id: n.NetworkInterfaceId, role: shaped, private_ip: n.PrivateIpAddress ?? null };
        const role = eniPinRole(n, endpointEnis, n.NetworkInterfaceId);
        if (role !== null) pins.enis.push(pin);
        else {
          pins.suspect_enis.push(pin);
          ctx.log.warn("collect.ec2.pin_refused", {
            account: logId("account_id", ctx.account),
            region: logId("region", region),
            eni: untrusted(n.NetworkInterfaceId ?? ""),
            shaped,
          });
        }
      }
    },
  );

  // 7b. The console's edge subnets, only when console.edge names them. Self-check reads: counted
  //     and graded on this receipt, never streamed as evidence, so an estate's evidence is the same with or without
  //     the edge.
  if (opts.edge !== undefined) pins.edge = await readEdge(opts.edge);

  // 7c. The S3 gateway path, only when s3_path names it: the owner fields of the named subnets' interfaces (a
  //     self-check read, counted and graded on this receipt, never streamed) and the named endpoints' policies from
  //     step 6's listing.
  if (pathScope !== undefined) {
    pathView = {
      interfaces: await readPathInterfaces(),
      endpoints: pathEndpoints(endpointListing, haltedBeforeEndpoints),
    };
  }

  // 8. Region-level snapshot block-public-access state (V-008).
  await single(
    "ec2:GetSnapshotBlockPublicAccessState",
    "ec2:GetSnapshotBlockPublicAccessState",
    async () => BlockPublicAccess.parse(await client.send(new GetSnapshotBlockPublicAccessStateCommand({}))),
    (o) => {
      blockPublicAccess = blockPublicAccessOf(o.State);
    },
  );

  // 8b. Volumes and the region's default encryption (V-051).
  await single(
    "ec2:GetEbsEncryptionByDefault",
    "ec2:GetEbsEncryptionByDefault",
    async () => EbsDefault.parse(await client.send(new GetEbsEncryptionByDefaultCommand({}))),
    () => undefined,
  );
  await list<VolumesPage>(
    "ec2:DescribeVolumes",
    "ec2:DescribeVolumes",
    { MaxResults: EC2_PAGE_SIZE },
    async (token) =>
      VolumesPage.parse(await client.send(new DescribeVolumesCommand({ MaxResults: EC2_PAGE_SIZE, NextToken: token }))),
    (o) => o.Volumes?.length ?? 0,
    (o) => {
      counts.volumes += o.Volumes?.length ?? 0;
    },
  );

  // 9. Self-owned snapshots, then the createVolumePermission of each (V-008).
  const snapshotIds: string[] = [];
  await list<SnapshotsPage>(
    "ec2:DescribeSnapshots",
    "ec2:DescribeSnapshots",
    { OwnerIds: "self", MaxResults: EC2_PAGE_SIZE },
    async (token) =>
      SnapshotsPage.parse(
        await client.send(
          new DescribeSnapshotsCommand({ OwnerIds: ["self"], MaxResults: EC2_PAGE_SIZE, NextToken: token }),
        ),
      ),
    (o) => o.Snapshots?.length ?? 0,
    (o) => {
      for (const s of o.Snapshots ?? []) {
        counts.snapshots += 1;
        if (s.SnapshotId !== undefined) snapshotIds.push(s.SnapshotId);
      }
    },
  );
  await readEach<z.infer<typeof SnapshotAttribute>>(
    snapshotIds,
    "ec2:DescribeSnapshotAttribute",
    "ec2:DescribeSnapshotAttribute",
    { Attribute: SNAPSHOT_ATTRIBUTE },
    async (id) =>
      SnapshotAttribute.parse(
        await client.send(new DescribeSnapshotAttributeCommand({ SnapshotId: id, Attribute: SNAPSHOT_ATTRIBUTE })),
      ),
    () => {
      counts.snapshot_attributes += 1;
    },
  );

  // 10. Self-owned images, then the launchPermission of each (V-008).
  const imageIds: string[] = [];
  await list<ImagesPage>(
    "ec2:DescribeImages",
    "ec2:DescribeImages",
    { Owners: "self", MaxResults: EC2_PAGE_SIZE },
    async (token) =>
      ImagesPage.parse(
        await client.send(new DescribeImagesCommand({ Owners: ["self"], MaxResults: EC2_PAGE_SIZE, NextToken: token })),
      ),
    (o) => o.Images?.length ?? 0,
    (o) => {
      for (const i of o.Images ?? []) {
        counts.images += 1;
        if (i.ImageId !== undefined) imageIds.push(i.ImageId);
      }
    },
  );
  await readEach<z.infer<typeof ImageAttribute>>(
    imageIds,
    "ec2:DescribeImageAttribute",
    "ec2:DescribeImageAttribute",
    { Attribute: IMAGE_ATTRIBUTE },
    async (id) =>
      ImageAttribute.parse(
        await client.send(new DescribeImageAttributeCommand({ ImageId: id, Attribute: IMAGE_ATTRIBUTE })),
      ),
    () => {
      counts.image_attributes += 1;
    },
  );

  // 10b. The machine images instances run from, whoever owns them: DescribeImages by image-id filter, which
  //      (unlike ImageIds) answers for the ids that still exist when another was deregistered. The page carries a
  //      projection: a customer-written image Name never leaves the collector. EC2 leaves another owner's deprecated
  //      image out unless asked, and a deprecated image still in use is the one to report.
  const inUse = [...new Set(instanceImages.values())].sort();
  counts.amis_in_use = inUse.length;
  const facts = new Map<string, AmiFacts>();
  for (let at = 0; at < inUse.length; at += AMI_ID_CHUNK) {
    const chunk = inUse.slice(at, at + AMI_ID_CHUNK);
    const asked = new Set(chunk);
    await list<AmiImagesPage>(
      "ec2:DescribeImages",
      "ec2:DescribeImages",
      { Filter: "image-id", MaxResults: EC2_PAGE_SIZE },
      async (token) =>
        AmiImagesPage.parse(
          await client.send(
            new DescribeImagesCommand({
              Filters: [{ Name: "image-id", Values: chunk }],
              IncludeDeprecated: true,
              MaxResults: EC2_PAGE_SIZE,
              NextToken: token,
            }),
          ),
        ),
      (o) => o.Images?.length ?? 0,
      (o) => {
        for (const img of o.Images ?? []) {
          // Only an image that was asked for is a fact: the filter is the server's, the allowlist is ours.
          if (img.ImageId === undefined || !asked.has(img.ImageId)) continue;
          const f = amiFactsOf(img, ctx.account, ctx.clock.now());
          if (f === null) {
            receipt.error("ec2:DescribeImages", "ImageIdRejected");
            receipt.undrained();
          } else if (!facts.has(f.image_id)) {
            facts.set(f.image_id, f);
            amis.push(f);
            counts.amis_described += 1;
          }
        }
      },
      false,
      (o) => ({
        Images: (o.Images ?? []).flatMap((img) => {
          const f =
            img.ImageId !== undefined && asked.has(img.ImageId) ? amiFactsOf(img, ctx.account, ctx.clock.now()) : null;
          return f === null
            ? []
            : [
                {
                  ImageId: f.image_id,
                  owner_class: f.owner_class,
                  family: f.family,
                  release: f.release,
                  k8s_version: f.k8s_version,
                  CreationDate: f.created_at,
                  DeprecationTime: f.deprecation_time,
                },
              ];
        }),
      }),
    );
  }
  amis.sort((a, b) => (a.image_id < b.image_id ? -1 : 1));
  for (const [instanceId, imageId] of [...instanceImages].sort()) {
    const f = facts.get(imageId);
    if (f?.family == null || f.release === null) continue;
    const row = platformRaw({
      resource: instanceId,
      identity_class: "ami",
      name: AMI_PLATFORM_NAME[f.family],
      version: f.release,
      reported_by: "aws",
    });
    if (row !== null) platforms.push(row);
  }

  await collectNodePortNetwork(ctx, client, nodeSubnets, sink, receipt);
  return finish();
}
