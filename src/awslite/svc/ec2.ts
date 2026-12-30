import { AwsError, LIST_PAGE_MAX_RESPONSE_BYTES } from "../http.js";
import type { Page } from "../protocol.js";
import { ProtocolInputError } from "../protocol.js";
import { type QueryInput, type QueryValue, queryClient } from "../query.js";
import { bool, int, list, opt, req, str, struct } from "../shape.js";
import { XML_LIMITS } from "../xml.js";
import { taskAttachmentReader } from "./ecs-isolation.js";
import { accessEntryClient } from "./eks.js";
import { kubeApi } from "./eks-kube.js";
import { checkPattern, checkText, checkToken, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

// EC2 (the query protocol in EC2's form): the reads the Defend act role's `ReadEc2` statement allows and the writes its
// `IsolationPrepare` and `Isolate` statements allow; and the install gate's network-fact reads: VPC endpoints with
// their own interface lists and route tables (by id, or every endpoint of one VPC), subnets, the managed prefix lists
// and their entries, and an interface found by its private address.

const VERSION = "2016-11-15";
const SERVICE = "ec2";

const INSTANCE_ID = /^i-[0-9a-f]{8,17}$/;
const ENI_ID = /^eni-[0-9a-f]{8,17}$/;
const SG_ID = /^sg-[0-9a-f]{8,17}$/;
const SGR_ID = /^sgr-[0-9a-f]{8,17}$/;
const VPC_ID = /^vpc-[0-9a-f]{8,17}$/;
const SUBNET_ID = /^subnet-[0-9a-f]{8,17}$/;
const NAT_ID = /^nat-[0-9a-f]{8,17}$/;
const ALLOC_ID = /^eipalloc-[0-9a-f]{8,17}$/;
const VPCE_ID = /^vpce-[0-9a-f]{8,17}$/;
const PREFIX_LIST_ID = /^pl-[0-9a-f]{8,17}$/;
const AZ = /^[a-z]{2}(-[a-z]+)+-\d{1,2}[a-z]$/;
const AZ_ID = /^[a-z]{2,5}\d{1,2}-az\d{1,2}$/;
const SERVICE_NAME = /^[a-z0-9][a-z0-9.-]{0,253}[a-z0-9]$/;
// An IPv4 range: an address and a prefix length of 0 to 32.
const CIDR4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\/(3[0-2]|[12]?\d)$/;
// A prefix list's owner: AWS for the lists AWS maintains, or an account.
const LIST_OWNER = /^(AWS|\d{12})$/;
const RESOURCE_ID = /^(i|eni|sg|vpc|subnet|nat|eipalloc|snap|ami)-[0-9a-f]{8,17}$/;
const SNAPSHOT_ID = /^snap-[0-9a-f]{8,17}$/;
const IMAGE_ID = /^ami-[0-9a-f]{8,17}$/;
// An organisation or organisational unit an image may be shared with.
const ORG_ARN = /^arn:aws(-[a-z]+)*:organizations::\d{12}:organization\/o-[a-z0-9]{10,32}$/;
const OU_ARN = /^arn:aws(-[a-z]+)*:organizations::\d{12}:ou\/o-[a-z0-9]{10,32}\/ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}$/;
/** The most share entries one read or one write carries. */
const MAX_SHARES = 1000;
const ACCOUNT = /^\d{12}$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
// The ASCII part of what EC2 accepts in a tag; no wildcard.
const TAG_KEY = /^[A-Za-z0-9 _.:/=+@-]{1,128}$/;
const TAG_VALUE = /^[A-Za-z0-9 _.:/=+@-]{0,256}$/;
const FILTER_VALUE = /^[A-Za-z0-9 _.:/=+@,-]{1,255}$/;
const GROUP_NAME = /^[A-Za-z0-9 ._:/()#,@[\]+=&;{}!$-]{1,255}$/;
const GROUP_DESCRIPTION = GROUP_NAME;

const MAX_IDS = 200;
const MAX_TAGS = 50;
const MAX_GROUPS_PER_ENI = 16;
const MAX_RESULTS = 1000;
const LIST_PAGE = { maxResponseBytes: LIST_PAGE_MAX_RESPONSE_BYTES };
// Every endpoint carries its policy, up to 20,480 characters by AWS's quota, whether or not Warden made it.
const ENDPOINT_POLICIES = { xmlLimits: { ...XML_LIMITS, maxTextChars: 65_536 } };

export interface Tag {
  readonly key: string;
  readonly value: string;
}

// The filters a Defend read may use. `tag:<key>` names one tag key.
export type FilterName =
  | "vpc-id"
  | "subnet-id"
  | "group-id"
  | "instance-id"
  | "attachment.instance-id"
  | "network-interface-id"
  | "requester-managed"
  | "description"
  | "domain"
  | "state"
  | "tag-key"
  | "addresses.private-ip-address"
  | "prefix-list-name"
  | "owner-id"
  | `tag:${string}`;

const FILTER_NAMES: ReadonlySet<string> = new Set([
  "vpc-id",
  "subnet-id",
  "group-id",
  "instance-id",
  "attachment.instance-id",
  "network-interface-id",
  "requester-managed",
  "description",
  "domain",
  "state",
  "tag-key",
]);
// Filters only one read takes (the gate's fact reads): an interface by its private address, and a prefix list by its
// name and owner.
const ENI_FILTERS: ReadonlySet<string> = new Set(["addresses.private-ip-address"]);
const PREFIX_LIST_FILTERS: ReadonlySet<string> = new Set(["prefix-list-name", "owner-id"]);
const NO_FILTERS: ReadonlySet<string> = new Set();

export interface Filter {
  readonly name: FilterName;
  readonly values: readonly string[];
}

export interface GroupRef {
  readonly groupId: string;
  readonly groupName: string | null;
}

export interface MetadataOptions {
  readonly state: string | null;
  readonly httpTokens: "optional" | "required" | null;
  readonly httpPutResponseHopLimit: number | null;
  readonly httpEndpoint: "enabled" | "disabled" | null;
  readonly httpProtocolIpv6: "enabled" | "disabled" | null;
  readonly instanceMetadataTags: "enabled" | "disabled" | null;
}

export interface InstanceInterface {
  readonly networkInterfaceId: string;
  readonly attachmentId: string | null;
  readonly deviceIndex: number | null;
  readonly networkCardIndex: number | null;
  readonly groups: readonly GroupRef[];
}

export interface Instance {
  readonly instanceId: string;
  readonly ownerId: string;
  readonly state: string;
  readonly vpcId: string | null;
  readonly subnetId: string | null;
  readonly instanceProfileArn: string | null;
  readonly networkInterfaces: readonly InstanceInterface[];
  readonly metadataOptions: MetadataOptions | null;
  readonly tags: readonly Tag[];
}

export interface NetworkInterface {
  readonly networkInterfaceId: string;
  readonly ownerId: string | null;
  readonly vpcId: string | null;
  readonly subnetId: string | null;
  readonly status: string | null;
  readonly interfaceType: string | null;
  readonly requesterManaged: boolean;
  readonly description: string | null;
  readonly privateIpAddress: string | null;
  readonly sourceDestCheck: boolean | null;
  readonly attachment: {
    readonly attachmentId: string | null;
    readonly instanceId: string | null;
    readonly deviceIndex: number | null;
  } | null;
  readonly groups: readonly GroupRef[];
  readonly tags: readonly Tag[];
}

export interface SecurityGroup {
  readonly groupId: string;
  readonly groupName: string;
  readonly ownerId: string;
  readonly vpcId: string | null;
  // How many permission entries each direction holds. The rules themselves are read by DescribeSecurityGroupRules.
  readonly ingressEntries: number;
  readonly egressEntries: number;
  readonly tags: readonly Tag[];
}

export interface SecurityGroupRule {
  readonly tags?: readonly Tag[];
  readonly description?: string;
  readonly ruleId: string;
  readonly groupId: string;
  readonly isEgress: boolean;
  readonly ipProtocol: string;
  readonly fromPort: number | null;
  readonly toPort: number | null;
  readonly cidrIpv4: string | null;
  readonly cidrIpv6: string | null;
  readonly prefixListId: string | null;
  readonly referencedGroupId: string | null;
}

export interface Address {
  readonly publicIp: string;
  readonly allocationId: string | null;
  readonly associationId: string | null;
  readonly domain: string | null;
  readonly instanceId: string | null;
  readonly networkInterfaceId: string | null;
}

export interface NatGateway {
  readonly natGatewayId: string;
  readonly vpcId: string | null;
  readonly subnetId: string | null;
  readonly state: string;
  readonly addresses: readonly { readonly publicIp: string | null; readonly networkInterfaceId: string | null }[];
}

/** A VPC endpoint. `networkInterfaceIds` is the list AWS maintains; no principal can append to it. */
export interface VpcEndpoint {
  readonly vpcEndpointId: string;
  readonly vpcEndpointType: string | null;
  readonly vpcId: string | null;
  readonly serviceName: string | null;
  readonly state: string | null;
  readonly ownerId: string | null;
  readonly networkInterfaceIds: readonly string[];
  readonly subnetIds: readonly string[];
  readonly groups: readonly GroupRef[];
  /** The route tables a gateway endpoint routes; empty for an interface endpoint. */
  readonly routeTableIds: readonly string[];
}

export interface Subnet {
  readonly subnetId: string;
  readonly vpcId: string;
  readonly state: string | null;
  readonly ownerId: string | null;
  readonly cidrBlock: string | null;
  readonly availabilityZone: string | null;
  readonly availabilityZoneId: string | null;
}

/** A route table and its subnet associations (DescribeRouteTables); `main` marks the VPC's main table. */
export interface RouteTable {
  readonly routeTableId: string;
  readonly vpcId: string | null;
  readonly associations: readonly { readonly subnetId: string | null; readonly main: boolean }[];
  readonly routes?: readonly { readonly destination: string; readonly local: boolean }[];
}

export interface PrefixList {
  readonly prefixListId: string;
  readonly prefixListName: string | null;
  /** `AWS` for a list AWS maintains; the gate pins only such a list. */
  readonly ownerId: string | null;
  readonly state: string | null;
  readonly addressFamily: string | null;
}

export interface PrefixListEntry {
  readonly cidr: string;
  readonly description: string | null;
}

export type Toggle = "enabled" | "disabled";

// The metadata options a write sets. An absent member is left as it is.
export interface MetadataOptionsInput {
  readonly httpTokens?: "optional" | "required";
  readonly httpPutResponseHopLimit?: number;
  readonly httpEndpoint?: Toggle;
  readonly httpProtocolIpv6?: Toggle;
  readonly instanceMetadataTags?: Toggle;
}

export interface WriteOptions {
  readonly dryRun?: boolean;
}

// What a write returns. `done` carries the request id CloudTrail records; `passed` is a dry run EC2 says would have
// succeeded.
export type Ec2Written =
  | { readonly dryRun: "no"; readonly requestId: string | null }
  | { readonly dryRun: "passed"; readonly requestId: string | null };

/**
 * One entry of a snapshot's createVolumePermission or an image's launchPermission: an account, the `all` group, or
 * (images only) an organisation or an organisational unit. Exactly one member is set.
 */
export type SharePermission =
  | { readonly userId: string }
  | { readonly group: "all" }
  | { readonly organizationArn: string }
  | { readonly organizationalUnitArn: string };

export interface Ec2Client {
  describeInstances(instanceIds: readonly string[], token: string | null): Promise<Page<Instance>>;
  describeNetworkInterfaces(
    q: { readonly ids?: readonly string[]; readonly filters?: readonly Filter[] },
    token: string | null,
  ): Promise<Page<NetworkInterface>>;
  describeSecurityGroups(
    q: { readonly ids?: readonly string[]; readonly filters?: readonly Filter[] },
    token: string | null,
  ): Promise<Page<SecurityGroup>>;
  describeSecurityGroupRules(groupId: string, token: string | null): Promise<Page<SecurityGroupRule>>;
  describeAddresses(filters: readonly Filter[]): Promise<readonly Address[]>;
  describeNatGateways(
    q: { readonly ids?: readonly string[]; readonly filters?: readonly Filter[] },
    token: string | null,
  ): Promise<Page<NatGateway>>;
  /** The endpoints named, or every endpoint of one VPC. */
  describeVpcEndpoints(
    q: readonly string[] | { readonly vpcId: string },
    token: string | null,
  ): Promise<Page<VpcEndpoint>>;
  describeSubnets(
    q: { readonly ids?: readonly string[]; readonly filters?: readonly Filter[] },
    token: string | null,
  ): Promise<Page<Subnet>>;
  /** the route tables of one VPC, for the Defend stack's control-plane return routes. */
  describeRouteTables(vpcId: string, token: string | null): Promise<Page<RouteTable>>;
  describeManagedPrefixLists(
    q: { readonly ids?: readonly string[]; readonly filters?: readonly Filter[] },
    token: string | null,
  ): Promise<Page<PrefixList>>;
  getManagedPrefixListEntries(prefixListId: string, token: string | null): Promise<Page<PrefixListEntry>>;

  createSecurityGroup(
    g: {
      readonly vpcId: string;
      readonly groupName: string;
      readonly description: string;
      readonly tags: readonly Tag[];
    },
    o?: WriteOptions,
  ): Promise<Ec2Written & { readonly groupId: string | null }>;
  revokeSecurityGroupEgress(groupId: string, ruleIds: readonly string[], o?: WriteOptions): Promise<Ec2Written>;
  createTags(resourceIds: readonly string[], tags: readonly Tag[], o?: WriteOptions): Promise<Ec2Written>;
  // Deletes the named keys, whatever their values, unless a value is given: then only a tag holding that value.
  deleteTags(
    resourceIds: readonly string[],
    tags: readonly { readonly key: string; readonly value?: string }[],
    o?: WriteOptions,
  ): Promise<Ec2Written>;
  modifyNetworkInterfaceGroups(
    networkInterfaceId: string,
    groupIds: readonly string[],
    o?: WriteOptions,
  ): Promise<Ec2Written>;
  modifyInstanceMetadataOptions(
    instanceId: string,
    options: MetadataOptionsInput,
    o?: WriteOptions,
  ): Promise<Ec2Written & { readonly instanceId: string | null; readonly options: MetadataOptions | null }>;

  // who a snapshot or an image is shared with, and adding or removing exactly the entries named.
  describeSnapshotSharing(snapshotId: string): Promise<readonly SharePermission[]>;
  /** The tags on one snapshot or image (DescribeTags by its resource id). */
  describeResourceTags(resourceId: string): Promise<readonly Tag[]>;
  describeImageSharing(imageId: string): Promise<readonly SharePermission[]>;
  modifySnapshotSharing(
    snapshotId: string,
    change: "add" | "remove",
    entries: readonly SharePermission[],
    o?: WriteOptions,
  ): Promise<Ec2Written>;
  modifyImageSharing(
    imageId: string,
    change: "add" | "remove",
    entries: readonly SharePermission[],
    o?: WriteOptions,
  ): Promise<Ec2Written>;
}

// ---------------------------------------------------------------------------------------------------------------
//
// Shapes. EC2 answers in lower camel case, with list members named "item".

const items = <S extends Parameters<typeof list>[0]>(s: S, maxItems = MAX_RESULTS) =>
  list(s, { member: "item", maxItems });
const text = (max = 255) => str({ maxLength: max });
const Token = opt(str({ maxLength: 8192 }), { name: "nextToken" });

const TAG = struct({
  Key: req(str({ maxLength: 128 }), { name: "key" }),
  Value: opt(str({ maxLength: 256 }), { name: "value" }),
});
const TAGS = opt(items(TAG, 64), { name: "tagSet" });
const GROUP = struct({
  GroupId: req(str({ pattern: SG_ID }), { name: "groupId" }),
  GroupName: opt(text(), { name: "groupName" }),
});
const GROUPS = opt(items(GROUP, 64), { name: "groupSet" });

const METADATA = struct({
  State: opt(text(32), { name: "state" }),
  HttpTokens: opt(str({ pattern: /^(optional|required)$/ }), { name: "httpTokens" }),
  HttpPutResponseHopLimit: opt(int(), { name: "httpPutResponseHopLimit" }),
  HttpEndpoint: opt(str({ pattern: /^(enabled|disabled)$/ }), { name: "httpEndpoint" }),
  HttpProtocolIpv6: opt(str({ pattern: /^(enabled|disabled)$/ }), { name: "httpProtocolIpv6" }),
  InstanceMetadataTags: opt(str({ pattern: /^(enabled|disabled)$/ }), { name: "instanceMetadataTags" }),
});

const INSTANCE = struct({
  InstanceId: req(str({ pattern: INSTANCE_ID }), { name: "instanceId" }),
  State: req(struct({ Name: req(text(32), { name: "name" }) }), { name: "instanceState" }),
  VpcId: opt(str({ pattern: VPC_ID }), { name: "vpcId" }),
  SubnetId: opt(str({ pattern: SUBNET_ID }), { name: "subnetId" }),
  Profile: opt(struct({ Arn: opt(text(2048), { name: "arn" }) }), { name: "iamInstanceProfile" }),
  Interfaces: opt(
    items(
      struct({
        NetworkInterfaceId: req(str({ pattern: ENI_ID }), { name: "networkInterfaceId" }),
        Attachment: opt(
          struct({
            AttachmentId: opt(text(64), { name: "attachmentId" }),
            DeviceIndex: opt(int(), { name: "deviceIndex" }),
            NetworkCardIndex: opt(int(), { name: "networkCardIndex" }),
          }),
          { name: "attachment" },
        ),
        Groups: GROUPS,
      }),
      64,
    ),
    { name: "networkInterfaceSet" },
  ),
  Metadata: opt(METADATA, { name: "metadataOptions" }),
  Tags: TAGS,
});

const RESERVATION = struct({
  OwnerId: req(str({ pattern: ACCOUNT }), { name: "ownerId" }),
  Instances: opt(items(INSTANCE), { name: "instancesSet" }),
});

const ENI = struct({
  NetworkInterfaceId: req(str({ pattern: ENI_ID }), { name: "networkInterfaceId" }),
  OwnerId: opt(str({ pattern: ACCOUNT }), { name: "ownerId" }),
  VpcId: opt(str({ pattern: VPC_ID }), { name: "vpcId" }),
  SubnetId: opt(str({ pattern: SUBNET_ID }), { name: "subnetId" }),
  Status: opt(text(32), { name: "status" }),
  InterfaceType: opt(text(64), { name: "interfaceType" }),
  RequesterManaged: opt(bool(), { name: "requesterManaged" }),
  Description: opt(text(255), { name: "description" }),
  PrivateIpAddress: opt(str({ pattern: IPV4 }), { name: "privateIpAddress" }),
  SourceDestCheck: opt(bool(), { name: "sourceDestCheck" }),
  Attachment: opt(
    struct({
      AttachmentId: opt(text(64), { name: "attachmentId" }),
      InstanceId: opt(str({ pattern: INSTANCE_ID }), { name: "instanceId" }),
      DeviceIndex: opt(int(), { name: "deviceIndex" }),
    }),
    { name: "attachment" },
  ),
  Groups: GROUPS,
  Tags: TAGS,
});

// Only the presence of each permission entry is read.
const PERMISSIONS = items(struct({ IpProtocol: opt(text(32), { name: "ipProtocol" }) }), 1000);

const SECURITY_GROUP = struct({
  GroupId: req(str({ pattern: SG_ID }), { name: "groupId" }),
  GroupName: req(text(), { name: "groupName" }),
  OwnerId: req(str({ pattern: ACCOUNT }), { name: "ownerId" }),
  VpcId: opt(str({ pattern: VPC_ID }), { name: "vpcId" }),
  Ingress: opt(PERMISSIONS, { name: "ipPermissions" }),
  Egress: opt(PERMISSIONS, { name: "ipPermissionsEgress" }),
  Tags: TAGS,
});

const RULE = struct({
  Tags: TAGS,
  Description: opt(text(), { name: "description" }),
  RuleId: req(str({ pattern: SGR_ID }), { name: "securityGroupRuleId" }),
  GroupId: req(str({ pattern: SG_ID }), { name: "groupId" }),
  IsEgress: req(bool(), { name: "isEgress" }),
  IpProtocol: req(text(32), { name: "ipProtocol" }),
  FromPort: opt(int(), { name: "fromPort" }),
  ToPort: opt(int(), { name: "toPort" }),
  CidrIpv4: opt(text(64), { name: "cidrIpv4" }),
  CidrIpv6: opt(text(64), { name: "cidrIpv6" }),
  PrefixListId: opt(text(64), { name: "prefixListId" }),
  Referenced: opt(struct({ GroupId: opt(str({ pattern: SG_ID }), { name: "groupId" }) }), {
    name: "referencedGroupInfo",
  }),
});

const ADDRESS = struct({
  PublicIp: req(str({ pattern: IPV4 }), { name: "publicIp" }),
  AllocationId: opt(str({ pattern: ALLOC_ID }), { name: "allocationId" }),
  AssociationId: opt(text(64), { name: "associationId" }),
  Domain: opt(text(16), { name: "domain" }),
  InstanceId: opt(str({ pattern: INSTANCE_ID }), { name: "instanceId" }),
  NetworkInterfaceId: opt(str({ pattern: ENI_ID }), { name: "networkInterfaceId" }),
});

const NAT = struct({
  NatGatewayId: req(str({ pattern: NAT_ID }), { name: "natGatewayId" }),
  VpcId: opt(str({ pattern: VPC_ID }), { name: "vpcId" }),
  SubnetId: opt(str({ pattern: SUBNET_ID }), { name: "subnetId" }),
  State: req(text(32), { name: "state" }),
  Addresses: opt(
    items(
      struct({
        PublicIp: opt(str({ pattern: IPV4 }), { name: "publicIp" }),
        NetworkInterfaceId: opt(str({ pattern: ENI_ID }), { name: "networkInterfaceId" }),
      }),
      64,
    ),
    { name: "natGatewayAddressSet" },
  ),
});

const ID_ITEMS = (re: RegExp, name: string) => opt(items(str({ pattern: re }), 64), { name });

const RTB_ID = /^rtb-[0-9a-f]{8,17}$/;

const VPCE = struct({
  VpcEndpointId: req(str({ pattern: VPCE_ID }), { name: "vpcEndpointId" }),
  VpcEndpointType: opt(text(32), { name: "vpcEndpointType" }),
  VpcId: opt(str({ pattern: VPC_ID }), { name: "vpcId" }),
  ServiceName: opt(str({ pattern: SERVICE_NAME }), { name: "serviceName" }),
  State: opt(text(32), { name: "state" }),
  OwnerId: opt(str({ pattern: ACCOUNT }), { name: "ownerId" }),
  NetworkInterfaceIds: ID_ITEMS(ENI_ID, "networkInterfaceIdSet"),
  SubnetIds: ID_ITEMS(SUBNET_ID, "subnetIdSet"),
  Groups: GROUPS,
  // A gateway endpoint's route tables; an interface endpoint has none.
  RouteTableIds: opt(items(str({ pattern: RTB_ID }), MAX_IDS), { name: "routeTableIdSet" }),
});

const SUBNET = struct({
  SubnetId: req(str({ pattern: SUBNET_ID }), { name: "subnetId" }),
  VpcId: req(str({ pattern: VPC_ID }), { name: "vpcId" }),
  State: opt(text(32), { name: "state" }),
  OwnerId: opt(str({ pattern: ACCOUNT }), { name: "ownerId" }),
  CidrBlock: opt(str({ pattern: CIDR4 }), { name: "cidrBlock" }),
  AvailabilityZone: opt(str({ pattern: AZ }), { name: "availabilityZone" }),
  AvailabilityZoneId: opt(str({ pattern: AZ_ID }), { name: "availabilityZoneId" }),
});

const ROUTE_TABLE = struct({
  RouteTableId: req(str({ pattern: RTB_ID }), { name: "routeTableId" }),
  VpcId: opt(str({ pattern: VPC_ID }), { name: "vpcId" }),
  Associations: opt(
    items(
      struct({
        SubnetId: opt(str({ pattern: SUBNET_ID }), { name: "subnetId" }),
        Main: opt(bool(), { name: "main" }),
      }),
      200,
    ),
    { name: "associationSet" },
  ),
  Routes: opt(
    items(
      struct({
        DestinationCidrBlock: opt(str({ maxLength: 18 }), { name: "destinationCidrBlock" }),
        GatewayId: opt(str({ maxLength: 64 }), { name: "gatewayId" }),
      }),
      1000,
    ),
    { name: "routeSet" },
  ),
});

const PREFIX_LIST = struct({
  PrefixListId: req(str({ pattern: PREFIX_LIST_ID }), { name: "prefixListId" }),
  PrefixListName: opt(text(255), { name: "prefixListName" }),
  OwnerId: opt(str({ pattern: LIST_OWNER }), { name: "ownerId" }),
  State: opt(text(32), { name: "state" }),
  AddressFamily: opt(text(8), { name: "addressFamily" }),
});

const PREFIX_ENTRY = struct({
  Cidr: req(str({ pattern: CIDR4 }), { name: "cidr" }),
  Description: opt(text(255), { name: "description" }),
});

const RETURN = struct({ Return: req(bool(), { name: "return" }) });

const SHARE = struct({
  UserId: opt(str({ pattern: ACCOUNT }), { name: "userId" }),
  Group: opt(str({ pattern: /^all$/ }), { name: "group" }),
  OrganizationArn: opt(str({ pattern: ORG_ARN }), { name: "organizationArn" }),
  OrganizationalUnitArn: opt(str({ pattern: OU_ARN }), { name: "organizationalUnitArn" }),
});
type ShareShape = {
  readonly UserId: string | null;
  readonly Group: string | null;
  readonly OrganizationArn: string | null;
  readonly OrganizationalUnitArn: string | null;
};

/** One answered share entry; null when it sets other than exactly one member. */
function shareOf(x: ShareShape): SharePermission | null {
  const set = [x.UserId, x.Group, x.OrganizationArn, x.OrganizationalUnitArn].filter((v) => v !== null);
  if (set.length !== 1) return null;
  if (x.UserId !== null) return { userId: x.UserId };
  if (x.Group !== null) return { group: "all" };
  if (x.OrganizationArn !== null) return { organizationArn: x.OrganizationArn };
  return { organizationalUnitArn: x.OrganizationalUnitArn as string };
}

/** The entries a write sends, checked: one member each, from the closed patterns, none repeated. */
function sharesIn(entries: readonly SharePermission[], image: boolean): QueryValue {
  if (!Array.isArray(entries) || entries.length < 1 || entries.length > MAX_SHARES) {
    throw new ProtocolInputError("share entries are empty or too many");
  }
  const seen = new Set<string>();
  return entries.map((e) => {
    const keys = Object.keys(e);
    if (keys.length !== 1) throw new ProtocolInputError("a share entry names one member");
    const v = (e as Record<string, unknown>)[keys[0] as string];
    let out: QueryInput;
    if ("userId" in e) out = { UserId: checkPattern(e.userId, ACCOUNT, "account id") };
    else if ("group" in e && v === "all") out = { Group: "all" };
    else if (image && "organizationArn" in e) {
      out = { OrganizationArn: checkPattern(e.organizationArn, ORG_ARN, "organization ARN") };
    } else if (image && "organizationalUnitArn" in e) {
      out = { OrganizationalUnitArn: checkPattern(e.organizationalUnitArn, OU_ARN, "organizational unit ARN") };
    } else throw new ProtocolInputError("a share entry is not one this resource takes");
    const k = JSON.stringify(out);
    if (seen.has(k)) throw new ProtocolInputError("a share entry is repeated");
    seen.add(k);
    return out;
  });
}

// ---------------------------------------------------------------------------------------------------------------
//
// The client.

type TagValue = { readonly Key: string; readonly Value: string | null };
const tagsOf = (t: readonly TagValue[] | null): Tag[] => (t ?? []).map((x) => ({ key: x.Key, value: x.Value ?? "" }));

type GroupValue = { readonly GroupId: string; readonly GroupName: string | null };
const groupsOf = (g: readonly GroupValue[] | null): GroupRef[] =>
  (g ?? []).map((x) => ({ groupId: x.GroupId, groupName: x.GroupName }));

type MetadataValue = {
  readonly State: string | null;
  readonly HttpTokens: string | null;
  readonly HttpPutResponseHopLimit: number | null;
  readonly HttpEndpoint: string | null;
  readonly HttpProtocolIpv6: string | null;
  readonly InstanceMetadataTags: string | null;
};
function metadataOf(m: MetadataValue | null): MetadataOptions | null {
  if (m === null) return null;
  return {
    state: m.State,
    httpTokens: m.HttpTokens as MetadataOptions["httpTokens"],
    httpPutResponseHopLimit: m.HttpPutResponseHopLimit,
    httpEndpoint: m.HttpEndpoint as MetadataOptions["httpEndpoint"],
    httpProtocolIpv6: m.HttpProtocolIpv6 as MetadataOptions["httpProtocolIpv6"],
    instanceMetadataTags: m.InstanceMetadataTags as MetadataOptions["instanceMetadataTags"],
  };
}

function ids(v: readonly string[] | undefined, re: RegExp, what: string, min = 0): string[] | undefined {
  if (v === undefined) {
    if (min > 0) throw new ProtocolInputError(`${what} are required`);
    return undefined;
  }
  if (!Array.isArray(v) || v.length < min || v.length > MAX_IDS)
    throw new ProtocolInputError(`${what} are too few or too many`);
  const out = v.map((x) => checkPattern(x, re, what));
  if (new Set(out).size !== out.length) throw new ProtocolInputError(`${what} repeat`);
  return out;
}

function filtersIn(
  filters: readonly Filter[] | undefined,
  also: ReadonlySet<string> = NO_FILTERS,
): QueryValue[] | undefined {
  if (filters === undefined) return undefined;
  if (!Array.isArray(filters) || filters.length > 16) throw new ProtocolInputError("too many filters");
  return filters.map((f) => {
    const name = f.name;
    const isTag = typeof name === "string" && name.startsWith("tag:") && TAG_KEY.test(name.slice(4));
    if (!isTag && !FILTER_NAMES.has(name) && !also.has(name))
      throw new ProtocolInputError("a filter name is not one Defend reads by");
    if (!Array.isArray(f.values) || f.values.length < 1 || f.values.length > MAX_IDS) {
      throw new ProtocolInputError("a filter has no values or too many");
    }
    return { Name: name, Value: f.values.map((v: string) => checkPattern(v, FILTER_VALUE, "filter value")) };
  });
}

function tagsIn(tags: readonly Tag[]): QueryValue[] {
  if (!Array.isArray(tags) || tags.length < 1 || tags.length > MAX_TAGS)
    throw new ProtocolInputError("tags are empty or too many");
  const keys = new Set<string>();
  return tags.map((t) => {
    const key = checkPattern(t.key, TAG_KEY, "tag key");
    if (keys.has(key) || key.toLowerCase().startsWith("aws:"))
      throw new ProtocolInputError("a tag key is repeated or reserved");
    keys.add(key);
    return { Key: key, Value: checkPattern(t.value, TAG_VALUE, "tag value") };
  });
}

const toggle = (v: Toggle | undefined, what: string): Toggle | undefined => {
  if (v === undefined || v === "enabled" || v === "disabled") return v;
  throw new ProtocolInputError(`${what} is enabled or disabled`);
};

export function ec2Client(opts: ServiceOptions): Ec2Client {
  const client = queryClient({ ...clientOptions(SERVICE, opts), version: VERSION, flavor: "ec2" });

  // Explicit IDs and MaxResults are mutually exclusive. Route tables and prefix lists allow at most 100.
  // EC2's wire order varies by operation.
  function page(token: string | null, ids?: readonly string[], first: "token" | "limit" = "token"): QueryInput {
    const MaxResults = ids?.length ? undefined : 100;
    const NextToken = checkToken(token);
    return first === "limit" ? { MaxResults, NextToken } : { NextToken, MaxResults };
  }

  // A write, or its dry run. A dry run must come back as EC2's DryRunOperation refusal; anything else is not a pass.
  async function write<T>(
    operation: string,
    input: QueryInput,
    o: WriteOptions | undefined,
    read: (operation: string, i: QueryInput) => Promise<T & { readonly requestId: string | null }>,
    empty: T,
  ): Promise<T & Ec2Written> {
    const dryRun = o?.dryRun === true;
    if (o?.dryRun !== undefined && typeof o.dryRun !== "boolean")
      throw new ProtocolInputError("dryRun is true or false");
    if (!dryRun) {
      const r = await read(operation, input);
      return { ...r, dryRun: "no" };
    }
    try {
      // The input names DryRun where the SDK sends it; a key already present keeps its place.
      await read(operation, { ...input, DryRun: true });
    } catch (e) {
      if (e instanceof AwsError && e.code === "DryRunOperation")
        return { ...empty, dryRun: "passed", requestId: e.requestId };
      throw e;
    }
    // EC2 carried out a request marked as a dry run. Loud, never a pass.
    throw new AwsError(SERVICE, operation, "malformed", 200, "MalformedResponse", null);
  }

  async function returned(operation: string, input: QueryInput): Promise<{ requestId: string | null }> {
    const r = await client.call(operation, input, RETURN);
    if (r.value.Return !== true) throw malformedAnswer(SERVICE, operation, r);
    return { requestId: r.requestId };
  }

  return {
    async describeInstances(instanceIds, token) {
      const asked = ids(instanceIds, INSTANCE_ID, "instance ids", 1) as string[];
      const r = await client.call(
        "DescribeInstances",
        { InstanceId: asked, NextToken: checkToken(token) },
        struct({ Reservations: req(items(RESERVATION), { name: "reservationSet" }), Token }),
      );
      const wanted = new Set(asked);
      const out: Instance[] = [];
      for (const res of r.value.Reservations) {
        for (const i of res.Instances ?? []) {
          if (!wanted.has(i.InstanceId)) throw malformedAnswer(SERVICE, "DescribeInstances", r);
          out.push({
            instanceId: i.InstanceId,
            ownerId: res.OwnerId,
            state: i.State.Name,
            vpcId: i.VpcId,
            subnetId: i.SubnetId,
            instanceProfileArn: i.Profile?.Arn ?? null,
            networkInterfaces: (i.Interfaces ?? []).map((n) => ({
              networkInterfaceId: n.NetworkInterfaceId,
              attachmentId: n.Attachment?.AttachmentId ?? null,
              deviceIndex: n.Attachment?.DeviceIndex ?? null,
              networkCardIndex: n.Attachment?.NetworkCardIndex ?? null,
              groups: groupsOf(n.Groups),
            })),
            metadataOptions: metadataOf(i.Metadata),
            tags: tagsOf(i.Tags),
          });
        }
      }
      return { items: out, next: r.value.Token };
    },

    async describeNetworkInterfaces(q, token) {
      const asked = ids(q.ids, ENI_ID, "network interface ids");
      const r = await client.call(
        "DescribeNetworkInterfaces",
        { NetworkInterfaceId: asked, ...page(token, asked), Filter: filtersIn(q.filters, ENI_FILTERS) },
        struct({ Interfaces: req(items(ENI), { name: "networkInterfaceSet" }), Token }),
        asked?.length ? undefined : LIST_PAGE,
      );
      const wanted = asked === undefined ? null : new Set(asked);
      const out = r.value.Interfaces.map((n) => {
        if (wanted !== null && !wanted.has(n.NetworkInterfaceId)) {
          throw malformedAnswer(SERVICE, "DescribeNetworkInterfaces", r);
        }
        return {
          networkInterfaceId: n.NetworkInterfaceId,
          ownerId: n.OwnerId,
          vpcId: n.VpcId,
          subnetId: n.SubnetId,
          status: n.Status,
          interfaceType: n.InterfaceType,
          requesterManaged: n.RequesterManaged === true,
          description: n.Description,
          privateIpAddress: n.PrivateIpAddress,
          sourceDestCheck: n.SourceDestCheck,
          attachment:
            n.Attachment === null
              ? null
              : {
                  attachmentId: n.Attachment.AttachmentId,
                  instanceId: n.Attachment.InstanceId,
                  deviceIndex: n.Attachment.DeviceIndex,
                },
          groups: groupsOf(n.Groups),
          tags: tagsOf(n.Tags),
        };
      });
      return { items: out, next: r.value.Token };
    },

    async describeSecurityGroups(q, token) {
      const asked = ids(q.ids, SG_ID, "security group ids");
      const r = await client.call(
        "DescribeSecurityGroups",
        { GroupId: asked, ...page(token, asked), Filter: filtersIn(q.filters) },
        struct({ Groups: req(items(SECURITY_GROUP), { name: "securityGroupInfo" }), Token }),
        asked?.length ? undefined : LIST_PAGE,
      );
      const wanted = asked === undefined ? null : new Set(asked);
      const out = r.value.Groups.map((g) => {
        if (wanted !== null && !wanted.has(g.GroupId)) throw malformedAnswer(SERVICE, "DescribeSecurityGroups", r);
        return {
          groupId: g.GroupId,
          groupName: g.GroupName,
          ownerId: g.OwnerId,
          vpcId: g.VpcId,
          ingressEntries: (g.Ingress ?? []).length,
          egressEntries: (g.Egress ?? []).length,
          tags: tagsOf(g.Tags),
        };
      });
      return { items: out, next: r.value.Token };
    },

    async describeSecurityGroupRules(groupId, token) {
      const g = checkPattern(groupId, SG_ID, "security group id");
      const r = await client.call(
        "DescribeSecurityGroupRules",
        { Filter: [{ Name: "group-id", Value: [g] }], ...page(token) },
        struct({ Rules: req(items(RULE), { name: "securityGroupRuleSet" }), Token }),
        LIST_PAGE,
      );
      const out = r.value.Rules.map((x) => {
        if (x.GroupId !== g) throw malformedAnswer(SERVICE, "DescribeSecurityGroupRules", r);
        return {
          ...(x.Tags?.length ? { tags: tagsOf(x.Tags) } : {}),
          ...(x.Description === null ? {} : { description: x.Description }),
          ruleId: x.RuleId,
          groupId: x.GroupId,
          isEgress: x.IsEgress,
          ipProtocol: x.IpProtocol,
          fromPort: x.FromPort,
          toPort: x.ToPort,
          cidrIpv4: x.CidrIpv4,
          cidrIpv6: x.CidrIpv6,
          prefixListId: x.PrefixListId,
          referencedGroupId: x.Referenced?.GroupId ?? null,
        };
      });
      return { items: out, next: r.value.Token };
    },

    async describeAddresses(filters) {
      const f = filtersIn(filters);
      if (f === undefined || f.length === 0) throw new ProtocolInputError("an address read names what it is for");
      const r = await client.call(
        "DescribeAddresses",
        { Filter: f },
        struct({ Addresses: req(items(ADDRESS), { name: "addressesSet" }) }),
      );
      return r.value.Addresses.map((a) => ({
        publicIp: a.PublicIp,
        allocationId: a.AllocationId,
        associationId: a.AssociationId,
        domain: a.Domain,
        instanceId: a.InstanceId,
        networkInterfaceId: a.NetworkInterfaceId,
      }));
    },

    async describeNatGateways(q, token) {
      const asked = ids(q.ids, NAT_ID, "NAT gateway ids");
      const r = await client.call(
        "DescribeNatGateways",
        { Filter: filtersIn(q.filters), NatGatewayId: asked, ...page(token, asked, "limit") },
        struct({ Gateways: req(items(NAT), { name: "natGatewaySet" }), Token }),
        asked?.length ? undefined : LIST_PAGE,
      );
      const wanted = asked === undefined ? null : new Set(asked);
      const out = r.value.Gateways.map((n) => {
        if (wanted !== null && !wanted.has(n.NatGatewayId)) throw malformedAnswer(SERVICE, "DescribeNatGateways", r);
        return {
          natGatewayId: n.NatGatewayId,
          vpcId: n.VpcId,
          subnetId: n.SubnetId,
          state: n.State,
          addresses: (n.Addresses ?? []).map((a) => ({
            publicIp: a.PublicIp,
            networkInterfaceId: a.NetworkInterfaceId,
          })),
        };
      });
      return { items: out, next: r.value.Token };
    },

    async describeVpcEndpoints(q, token) {
      const byIds = Array.isArray(q);
      const asked = byIds ? (ids(q as readonly string[], VPCE_ID, "VPC endpoint ids", 1) as string[]) : [];
      const vpc = byIds ? null : checkPattern((q as { vpcId: string }).vpcId, VPC_ID, "VPC id");
      const r = await client.call(
        "DescribeVpcEndpoints",
        vpc === null
          ? { VpcEndpointId: asked, NextToken: checkToken(token) }
          : { Filter: filtersIn([{ name: "vpc-id", values: [vpc] }]), ...page(token, undefined, "limit") },
        struct({ Endpoints: req(items(VPCE), { name: "vpcEndpointSet" }), Token }),
        byIds ? ENDPOINT_POLICIES : { ...LIST_PAGE, ...ENDPOINT_POLICIES },
      );
      const wanted = new Set(asked);
      const out = r.value.Endpoints.map((e) => {
        // An endpoint not asked for, or of another VPC than the one asked about, is not this read's answer.
        if (vpc === null ? !wanted.has(e.VpcEndpointId) : e.VpcId !== vpc)
          throw malformedAnswer(SERVICE, "DescribeVpcEndpoints", r);
        return {
          vpcEndpointId: e.VpcEndpointId,
          vpcEndpointType: e.VpcEndpointType,
          vpcId: e.VpcId,
          serviceName: e.ServiceName,
          state: e.State,
          ownerId: e.OwnerId,
          networkInterfaceIds: [...(e.NetworkInterfaceIds ?? [])],
          subnetIds: [...(e.SubnetIds ?? [])],
          groups: groupsOf(e.Groups),
          routeTableIds: [...(e.RouteTableIds ?? [])],
        };
      });
      return { items: out, next: r.value.Token };
    },

    async describeSubnets(q, token) {
      const asked = ids(q.ids, SUBNET_ID, "subnet ids");
      const r = await client.call(
        "DescribeSubnets",
        { Filter: filtersIn(q.filters), SubnetId: asked, ...page(token, asked) },
        struct({ Subnets: req(items(SUBNET), { name: "subnetSet" }), Token }),
        asked?.length ? undefined : LIST_PAGE,
      );
      const wanted = asked === undefined ? null : new Set(asked);
      const out = r.value.Subnets.map((x) => {
        if (wanted !== null && !wanted.has(x.SubnetId)) throw malformedAnswer(SERVICE, "DescribeSubnets", r);
        return {
          subnetId: x.SubnetId,
          vpcId: x.VpcId,
          state: x.State,
          ownerId: x.OwnerId,
          cidrBlock: x.CidrBlock,
          availabilityZone: x.AvailabilityZone,
          availabilityZoneId: x.AvailabilityZoneId,
        };
      });
      return { items: out, next: r.value.Token };
    },

    async describeRouteTables(vpcId, token) {
      const vpc = checkPattern(vpcId, VPC_ID, "VPC id");
      const r = await client.call(
        "DescribeRouteTables",
        { ...page(token), Filter: filtersIn([{ name: "vpc-id", values: [vpc] }]) },
        struct({ Tables: req(items(ROUTE_TABLE), { name: "routeTableSet" }), Token }),
        LIST_PAGE,
      );
      const out = r.value.Tables.map((t) => {
        if (t.VpcId !== undefined && t.VpcId !== null && t.VpcId !== vpc)
          throw malformedAnswer(SERVICE, "DescribeRouteTables", r);
        return {
          routeTableId: t.RouteTableId,
          vpcId: t.VpcId ?? null,
          associations: (t.Associations ?? []).map((a) => ({ subnetId: a.SubnetId ?? null, main: a.Main === true })),
          routes: (t.Routes ?? []).flatMap((x) =>
            typeof x.DestinationCidrBlock === "string"
              ? [{ destination: x.DestinationCidrBlock, local: x.GatewayId === "local" }]
              : [],
          ),
        };
      });
      return { items: out, next: r.value.Token };
    },

    async describeManagedPrefixLists(q, token) {
      const asked = ids(q.ids, PREFIX_LIST_ID, "prefix list ids");
      const r = await client.call(
        "DescribeManagedPrefixLists",
        { Filter: filtersIn(q.filters, PREFIX_LIST_FILTERS), ...page(token, asked, "limit"), PrefixListId: asked },
        struct({ Lists: req(items(PREFIX_LIST), { name: "prefixListSet" }), Token }),
        asked?.length ? undefined : LIST_PAGE,
      );
      const wanted = asked === undefined ? null : new Set(asked);
      const out = r.value.Lists.map((l) => {
        if (wanted !== null && !wanted.has(l.PrefixListId)) {
          throw malformedAnswer(SERVICE, "DescribeManagedPrefixLists", r);
        }
        return {
          prefixListId: l.PrefixListId,
          prefixListName: l.PrefixListName,
          ownerId: l.OwnerId,
          state: l.State,
          addressFamily: l.AddressFamily,
        };
      });
      return { items: out, next: r.value.Token };
    },

    async getManagedPrefixListEntries(prefixListId, token) {
      const id = checkPattern(prefixListId, PREFIX_LIST_ID, "prefix list id");
      const r = await client.call(
        "GetManagedPrefixListEntries",
        { PrefixListId: id, NextToken: checkToken(token) },
        struct({ Entries: req(items(PREFIX_ENTRY), { name: "entrySet" }), Token }),
      );
      const out = r.value.Entries.map((e) => ({ cidr: e.Cidr, description: e.Description }));
      return { items: out, next: r.value.Token };
    },

    async createSecurityGroup(g, o) {
      const input: QueryInput = {
        GroupDescription: checkPattern(
          checkText(g.description, "group description", { max: 255 }),
          GROUP_DESCRIPTION,
          "group description",
        ),
        GroupName: checkPattern(g.groupName, GROUP_NAME, "group name"),
        VpcId: checkPattern(g.vpcId, VPC_ID, "VPC id"),
        TagSpecification: [{ ResourceType: "security-group", Tag: tagsIn(g.tags) }],
      };
      if (/^sg-/i.test(g.groupName)) throw new ProtocolInputError("a group name may not start sg-");
      return await write<{ groupId: string | null }>(
        "CreateSecurityGroup",
        input,
        o,
        async (op, i) => {
          const r = await client.call(op, i, struct({ GroupId: req(str({ pattern: SG_ID }), { name: "groupId" }) }));
          return { groupId: r.value.GroupId as string | null, requestId: r.requestId };
        },
        { groupId: null },
      );
    },

    async revokeSecurityGroupEgress(groupId, ruleIds, o) {
      const input: QueryInput = {
        GroupId: checkPattern(groupId, SG_ID, "security group id"),
        SecurityGroupRuleId: ids(ruleIds, SGR_ID, "security group rule ids", 1),
      };
      return await write("RevokeSecurityGroupEgress", input, o, returned, {});
    },

    async createTags(resourceIds, tags, o) {
      const input: QueryInput = { ResourceId: ids(resourceIds, RESOURCE_ID, "resource ids", 1), Tag: tagsIn(tags) };
      return await write("CreateTags", input, o, returned, {});
    },

    async deleteTags(resourceIds, tags, o) {
      if (!Array.isArray(tags) || tags.length < 1 || tags.length > MAX_TAGS)
        throw new ProtocolInputError("tags are empty or too many");
      const keys = new Set<string>();
      const input: QueryInput = {
        ResourceId: ids(resourceIds, RESOURCE_ID, "resource ids", 1),
        DryRun: undefined,
        // A key with no value would delete the tag whatever its value; an absent Tag list would delete every tag,
        // which this writer never sends.
        Tag: tags.map((t) => {
          const key = checkPattern(t.key, TAG_KEY, "tag key");
          if (keys.has(key)) throw new ProtocolInputError("a tag key is repeated");
          keys.add(key);
          return t.value === undefined
            ? { Key: key }
            : { Key: key, Value: checkPattern(t.value, TAG_VALUE, "tag value") };
        }),
      };
      return await write("DeleteTags", input, o, returned, {});
    },

    async describeSnapshotSharing(snapshotId) {
      const id = checkPattern(snapshotId, SNAPSHOT_ID, "snapshot id");
      const r = await client.call(
        "DescribeSnapshotAttribute",
        { Attribute: "createVolumePermission", SnapshotId: id },
        struct({
          SnapshotId: req(str({ pattern: SNAPSHOT_ID }), { name: "snapshotId" }),
          Shares: opt(items(SHARE, MAX_SHARES), { name: "createVolumePermission" }),
        }),
      );
      if (r.value.SnapshotId !== id) throw malformedAnswer(SERVICE, "DescribeSnapshotAttribute", r);
      const out = (r.value.Shares ?? []).map(shareOf);
      if (out.some((x) => x === null || "organizationArn" in x || "organizationalUnitArn" in x)) {
        throw malformedAnswer(SERVICE, "DescribeSnapshotAttribute", r);
      }
      return out as SharePermission[];
    },

    async describeResourceTags(resourceId) {
      const id = checkPattern(resourceId, /^(snap|ami)-[0-9a-f]{8,17}$/, "snapshot or image id");
      const r = await client.call(
        "DescribeTags",
        { Filter: [{ Name: "resource-id", Value: [id] }] },
        struct({
          Tags: opt(
            items(
              struct({
                ResourceId: req(str({ pattern: /^(snap|ami)-[0-9a-f]{8,17}$/ }), { name: "resourceId" }),
                Key: req(str({ maxLength: 128 }), { name: "key" }),
                Value: opt(str({ maxLength: 256 }), { name: "value" }),
              }),
              MAX_TAGS,
            ),
            { name: "tagSet" },
          ),
        }),
      );
      const tags = r.value.Tags ?? [];
      if (tags.some((t) => t.ResourceId !== id)) throw malformedAnswer(SERVICE, "DescribeTags", r);
      return tags.map((t) => ({ key: t.Key, value: t.Value ?? "" }));
    },

    async describeImageSharing(imageId) {
      const id = checkPattern(imageId, IMAGE_ID, "image id");
      const r = await client.call(
        "DescribeImageAttribute",
        { Attribute: "launchPermission", ImageId: id },
        struct({
          ImageId: req(str({ pattern: IMAGE_ID }), { name: "imageId" }),
          Shares: opt(items(SHARE, MAX_SHARES), { name: "launchPermission" }),
        }),
      );
      if (r.value.ImageId !== id) throw malformedAnswer(SERVICE, "DescribeImageAttribute", r);
      const out = (r.value.Shares ?? []).map(shareOf);
      if (out.some((x) => x === null)) throw malformedAnswer(SERVICE, "DescribeImageAttribute", r);
      return out as SharePermission[];
    },

    async modifySnapshotSharing(snapshotId, change, entries, o) {
      if (change !== "add" && change !== "remove") throw new ProtocolInputError("change is add or remove");
      // The SDK's member order: the snapshot, the attribute, the change, then DryRun.
      const input: QueryInput = {
        SnapshotId: checkPattern(snapshotId, SNAPSHOT_ID, "snapshot id"),
        Attribute: "createVolumePermission",
        CreateVolumePermission: { [change === "add" ? "Add" : "Remove"]: sharesIn(entries, false) },
        DryRun: undefined,
      };
      return await write("ModifySnapshotAttribute", input, o, returned, {});
    },

    async modifyImageSharing(imageId, change, entries, o) {
      if (change !== "add" && change !== "remove") throw new ProtocolInputError("change is add or remove");
      // The SDK's member order: the image, the attribute, the change, then DryRun.
      const input: QueryInput = {
        ImageId: checkPattern(imageId, IMAGE_ID, "image id"),
        Attribute: "launchPermission",
        LaunchPermission: { [change === "add" ? "Add" : "Remove"]: sharesIn(entries, true) },
        DryRun: undefined,
      };
      return await write("ModifyImageAttribute", input, o, returned, {});
    },

    async modifyNetworkInterfaceGroups(eni, groupIds, o) {
      const groups = ids(groupIds, SG_ID, "security group ids", 1) as string[];
      if (groups.length > MAX_GROUPS_PER_ENI)
        throw new ProtocolInputError("too many security groups for one interface");
      const input: QueryInput = {
        NetworkInterfaceId: checkPattern(eni, ENI_ID, "network interface id"),
        DryRun: undefined,
        SecurityGroupId: groups,
      };
      return await write("ModifyNetworkInterfaceAttribute", input, o, returned, {});
    },

    async modifyInstanceMetadataOptions(instanceId, m, o) {
      if (m.httpTokens !== undefined && m.httpTokens !== "optional" && m.httpTokens !== "required") {
        throw new ProtocolInputError("httpTokens is optional or required");
      }
      const hop = m.httpPutResponseHopLimit;
      if (hop !== undefined && (!Number.isSafeInteger(hop) || hop < 1 || hop > 64)) {
        throw new ProtocolInputError("the hop limit is out of range");
      }
      const input: QueryInput = {
        InstanceId: checkPattern(instanceId, INSTANCE_ID, "instance id"),
        HttpTokens: m.httpTokens,
        HttpPutResponseHopLimit: hop,
        HttpEndpoint: toggle(m.httpEndpoint, "httpEndpoint"),
        DryRun: undefined,
        HttpProtocolIpv6: toggle(m.httpProtocolIpv6, "httpProtocolIpv6"),
        InstanceMetadataTags: toggle(m.instanceMetadataTags, "instanceMetadataTags"),
      };
      if (Object.values(input).filter((v) => v !== undefined).length < 2) {
        throw new ProtocolInputError("a metadata change names at least one option");
      }
      return await write<{ instanceId: string | null; options: MetadataOptions | null }>(
        "ModifyInstanceMetadataOptions",
        input,
        o,
        async (op, i) => {
          const r = await client.call(
            op,
            i,
            struct({
              InstanceId: opt(str({ pattern: INSTANCE_ID }), { name: "instanceId" }),
              Options: opt(METADATA, { name: "instanceMetadataOptions" }),
            }),
          );
          if (r.value.InstanceId !== null && r.value.InstanceId !== input.InstanceId) {
            throw malformedAnswer(SERVICE, op, r);
          }
          return { instanceId: r.value.InstanceId, options: metadataOf(r.value.Options), requestId: r.requestId };
        },
        { instanceId: null, options: null },
      );
    },
  };
}

/** The task interface is service managed. Only its dedicated group's two existing rules may change. */
export function ecsIsolationClient(opts: ServiceOptions) {
  const api = queryClient({ ...clientOptions("ec2", opts), version: VERSION, flavor: "ec2" });
  const { describeNetworkInterfaces, describeSecurityGroups, describeSecurityGroupRules } = ec2Client(opts);
  return {
    describeNetworkInterfaces,
    describeSecurityGroups,
    describeSecurityGroupRules,
    ...taskAttachmentReader(opts),
    async modifyTaskRules(
      group: string,
      rules: readonly {
        SecurityGroupRuleId: string;
        SecurityGroupRule: { IpProtocol: string; CidrIpv4: string; FromPort?: number; ToPort?: number };
      }[],
    ) {
      const r = await api.call("ModifySecurityGroupRules", { GroupId: group, SecurityGroupRule: rules }, RETURN);
      if (!r.value.Return) throw malformedAnswer("ec2", "ModifySecurityGroupRules", r);
      return r.requestId;
    },
  };
}

/** The EKS control plane uses the cluster's EC2 network interfaces and the same scoped session throughout. */
export function eksDefendClient(opts: ServiceOptions) {
  return {
    kube: (arn: string, beforeSend?: () => Promise<void>) => kubeApi(arn, opts, ec2Client(opts), undefined, beforeSend),
    accessEntry: (name: string, principal: string, arn: string) => accessEntryClient(opts, name, principal, arn),
  };
}
