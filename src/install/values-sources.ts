import type { FoldState } from "../authority/kernel/fold.js";
import { type EniFacts, eksControlPlaneDescription, eniPinRole } from "../model/eni-pins.js";

// The estate reads the install gate turns into chart values, as pure functions over
// what AWS and the API server answered.

export { NOT_READ, type NotRead, notRead, type Read, read } from "../model/estate-read.js";

import { notRead, type Read, read } from "../model/estate-read.js";
import { endpointServiceOf } from "./endpoint-service.js";

const IPV4 = /^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/;
const CIDR4 =
  /^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}\/([0-9]|[12][0-9]|3[0-2])$/;
const VPCE_ID = /^vpce-[0-9a-f]{8,17}$/;
const ENI_ID = /^eni-[0-9a-f]{8,17}$/;
const PREFIX_LIST_ID = /^pl-[0-9a-f]{8,17}$/;
const SPKI_B64URL = /^[A-Za-z0-9_-]{40,400}$/;
/** More addresses than a control plane or an endpoint set ever has is not a pin, it is a flood. */
export const MAX_PINNED = 64;

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const sortedUnique = (xs: Iterable<string>): string[] => [...new Set(xs)].sort(byteOrder);

// ---- facts as AWS reports them ----

/** What `eks:DescribeCluster` said about the cluster. */
export interface ClusterFacts {
  readonly name: string;
  readonly vpcId: string;
  readonly subnetIds: readonly string[];
  readonly clusterSecurityGroupId: string;
}

/** One `DescribeNetworkInterfaces` item, the fields the pins read. */
export interface InterfaceFacts extends EniFacts {
  NetworkInterfaceId?: string | undefined;
  VpcId?: string | undefined;
  SubnetId?: string | undefined;
  Groups?: readonly { GroupId?: string | undefined }[] | undefined;
  PrivateIpAddresses?: readonly { PrivateIpAddress?: string | undefined }[] | undefined;
}

/** One `DescribeVpcEndpoints` item. */
export interface VpcEndpointFacts {
  VpcEndpointId?: string | undefined;
  VpcEndpointType?: string | undefined;
  ServiceName?: string | undefined;
  NetworkInterfaceIds?: readonly string[] | undefined;
}

const holds = (n: InterfaceFacts, ip: string): boolean =>
  (n.PrivateIpAddresses ?? []).some((a) => a.PrivateIpAddress === ip);

// ---- 3.10.6 step 1: what the API server says it is ----

/**
 * The addresses of the `kubernetes` Service's EndpointSlices in `default`, from `GET
 * /apis/discovery.k8s.io/v1/namespaces/default/endpointslices?labelSelector=kubernetes.io/service-name=kubernetes`.
 */
export function endpointSliceAddresses(list: unknown): Read<string[]> {
  const empty = notRead("control-plane endpoint list");
  if (!isObject(list) || !Array.isArray(list.items)) return empty;
  const out: string[] = [];
  for (const item of list.items) {
    if (!isObject(item) || !isObject(item.metadata)) return empty;
    const labels = item.metadata.labels;
    if (item.metadata.namespace !== "default") return empty;
    if (!isObject(labels) || labels["kubernetes.io/service-name"] !== "kubernetes") return empty;
    if (item.addressType !== "IPv4") return notRead("control-plane address unproven");
    for (const ep of Array.isArray(item.endpoints) ? item.endpoints : []) {
      const addresses = isObject(ep) && Array.isArray(ep.addresses) ? ep.addresses : [];
      for (const a of addresses) {
        if (typeof a !== "string" || !IPV4.test(a)) return notRead("control-plane address unproven");
        out.push(a);
      }
    }
  }
  const value = sortedUnique(out);
  if (value.length === 0 || value.length > MAX_PINNED) return empty;
  return read(value);
}

// ---- 3.10.6 step 2: what AWS says those addresses are ----

/** The filters for one address: the address itself, inside the cluster's VPC. Never a description filter. */
export function controlPlaneEniFilters(ip: string, vpcId: string): { Name: string; Values: string[] }[] {
  return [
    { Name: "addresses.private-ip-address", Values: [ip] },
    { Name: "vpc-id", Values: [vpcId] },
  ];
}

/**
 * Whether one interface proves an address is this cluster's control plane: it holds the address, it is service-managed
 * with the control-plane description (eniPinRole), the description names exactly this cluster, and it sits in the
 * cluster's VPC, in one of the cluster's subnets, with the cluster security group.
 */
function provesControlPlane(cluster: ClusterFacts, n: InterfaceFacts, ip: string): boolean {
  return (
    holds(n, ip) &&
    eniPinRole(n, new Set(), n.NetworkInterfaceId) === "control_plane" &&
    n.Description === eksControlPlaneDescription(cluster.name) &&
    n.VpcId === cluster.vpcId &&
    n.SubnetId !== undefined &&
    cluster.subnetIds.includes(n.SubnetId) &&
    (n.Groups ?? []).some((g) => g.GroupId === cluster.clusterSecurityGroupId)
  );
}

/**
 * 3.10.6 step 3: the pin is the endpoint list, as `/32`s, only if every address passed step 2. `interfacesByIp` holds
 * what `DescribeNetworkInterfaces` answered for each address (controlPlaneEniFilters); exactly one interface may
 * answer.
 */
export function attestControlPlaneIps(
  cluster: ClusterFacts,
  addresses: readonly string[],
  interfacesByIp: ReadonlyMap<string, readonly InterfaceFacts[]>,
): Read<string[]> {
  const list = sortedUnique(addresses);
  if (list.length === 0 || list.length > MAX_PINNED) return notRead("control-plane endpoint list");
  for (const ip of list) {
    if (!IPV4.test(ip)) return notRead("control-plane address unproven");
    const found = interfacesByIp.get(ip) ?? [];
    if (found.length !== 1 || !provesControlPlane(cluster, found[0] as InterfaceFacts, ip))
      return notRead(`control-plane address ${ip} unproven`);
  }
  return read(list.map((ip) => `${ip}/32`));
}

// ---- network.vpceIps ----

/** The hub's `VpceIds` output: the comma list of endpoint ids the hub stack itself created or was told to reuse. */
export function parseVpceIdsOutput(text: string): Read<string[]> {
  const ids = text.split(",");
  if (text === "" || ids.length > MAX_PINNED || !ids.every((id) => VPCE_ID.test(id)))
    return notRead("output hub VpceIds");
  return read(sortedUnique(ids));
}

/**
 * Each listed endpoint's own `NetworkInterfaceIds` (a list AWS maintains and no principal can append to), each
 * interface read by id and held to eniPinRole as `endpoint`, its private addresses as `/32`s.
 */
export function attestVpceIps(
  region: string,
  endpointIds: readonly string[],
  endpoints: readonly VpcEndpointFacts[],
  interfacesById: ReadonlyMap<string, InterfaceFacts>,
): Read<{ ips: string[]; services: string[] }> {
  const ips: string[] = [];
  const services: string[] = [];
  for (const id of sortedUnique(endpointIds)) {
    if (!VPCE_ID.test(id)) return notRead("output hub VpceIds");
    const matches = endpoints.filter((e) => e.VpcEndpointId === id);
    if (matches.length !== 1) return notRead(`vpc endpoint ${id}`);
    const ep = matches[0] as VpcEndpointFacts;
    const eniIds = ep.NetworkInterfaceIds ?? [];
    if (ep.VpcEndpointType === "Gateway" && eniIds.length === 0) continue;
    if (ep.VpcEndpointType !== "Interface" || eniIds.length === 0) return notRead(`vpc endpoint ${id}`);
    const service = endpointServiceOf(region, ep.ServiceName);
    if (!/^[a-z][a-z0-9-]{0,62}$/.test(service)) return notRead(`vpc endpoint ${id}`);
    // The signed runtime endpoint has private DNS off. Pin its interfaces without bypassing the public host.
    if (service !== "bedrock-runtime") services.push(service);
    const listed = new Set(eniIds);
    for (const eniId of eniIds) {
      if (!ENI_ID.test(eniId)) return notRead(`vpc endpoint ${id}`);
      const n = interfacesById.get(eniId);
      const addrs = (n?.PrivateIpAddresses ?? []).map((a) => a.PrivateIpAddress);
      if (
        n === undefined ||
        n.NetworkInterfaceId !== eniId ||
        eniPinRole(n, listed, eniId) !== "endpoint" ||
        addrs.length === 0 ||
        !addrs.every((a): a is string => typeof a === "string" && IPV4.test(a))
      )
        return notRead(`endpoint interface ${eniId} unproven`);
      ips.push(...addrs);
    }
  }
  const value = sortedUnique(ips);
  if (value.length === 0 || value.length > MAX_PINNED) return notRead("vpc endpoint interfaces");
  return read({ ips: value.map((ip) => `${ip}/32`), services: sortedUnique(services) });
}

// ---- network.s3PrefixCidrs ----

/** The AWS-owned `com.amazonaws.<region>.s3` list from `DescribeManagedPrefixLists`; owner checked equal to `AWS`. */
export function s3PrefixListId(
  region: string,
  lists: readonly {
    PrefixListId?: string | undefined;
    PrefixListName?: string | undefined;
    OwnerId?: string | undefined;
  }[],
): Read<string> {
  const name = `com.amazonaws.${region}.s3`;
  const owned = lists.filter((l) => l.PrefixListName === name && l.OwnerId === "AWS");
  const id = owned.length === 1 ? owned[0]?.PrefixListId : undefined;
  if (id === undefined || !PREFIX_LIST_ID.test(id)) return notRead("s3 prefix list");
  return read(id);
}

/** `GetManagedPrefixListEntries` of that list. */
export function s3PrefixCidrs(entries: readonly { Cidr?: string | undefined }[]): Read<string[]> {
  const cidrs = entries.map((e) => e.Cidr);
  if (cidrs.length === 0 || cidrs.length > 4 * MAX_PINNED) return notRead("s3 prefix list entries");
  if (!cidrs.every((c): c is string => typeof c === "string" && CIDR4.test(c)))
    return notRead("s3 prefix list entries");
  return read(sortedUnique(cidrs));
}

// ---- network.apiServerClusterIp ----

/** `GET /api/v1/namespaces/default/services/kubernetes` `.spec.clusterIP`. */
export function apiServerClusterIp(service: unknown): Read<string> {
  const ip = isObject(service) && isObject(service.spec) ? service.spec.clusterIP : undefined;
  if (typeof ip !== "string" || !IPV4.test(ip)) return notRead("kubernetes service clusterIP");
  return read(ip);
}

// ---- the Witness key (observability fit 1.3) ----

/**
 * The bound Witness checkpoint key's SPKI (base64url DER), for ConfigMap `wardensec-witness-key`, from the gate's own
 * kernel fold of the effective `witness.bind`.
 */
export function witnessKeySpki(state: Pick<FoldState, "witness">): Read<string> {
  const spki = state.witness?.checkpoint_spki;
  if (spki === undefined) return notRead("watchdog not bound");
  if (!SPKI_B64URL.test(spki)) return notRead("watchdog key");
  return read(spki);
}

// The agents' pinned models live in a leaf the install gate's bell reaches: gate/derived/agent-models.ts. One function
// derives both of the hub's invoke lists from the signed choice; the other two read one list each from it.
export {
  type AgentModelGrant,
  type AgentModelRelease,
  agentModelArns,
  agentModelGrant,
  agentRoutedModelArns,
  MAX_AGENT_MODEL_ARNS,
} from "../gate/derived/agent-models.js";

// The keeper-parameter snapshot genesis signs lives in params-snapshot.ts, which imports no package (the gate's zip).
export { installParamsSnapshot, MAX_SNAPSHOT_PARAMS } from "./params-snapshot.js";
