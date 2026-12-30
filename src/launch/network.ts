import { edgeCidrProblem } from "../model/config.js";

// IPv4 CIDR arithmetic and route reading for the launch checks: the two edge subnets are free, private, aligned /26
// blocks inside the cluster's VPC, and the setup page's subnets leave through NAT gateways whose addresses the
// responder's network Deny pins.

export interface Ipv4Cidr {
  base: number;
  prefix: number;
}

const CIDR = /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\/(0|[1-9][0-9]?)$/;
const RFC1918 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] as const;
export const EDGE_PREFIX = 26;

export function maskOf(prefix: number): number {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

export function parseCidr(text: string): Ipv4Cidr | null {
  const m = CIDR.exec(text);
  if (m === null) return null;
  const octets = [m[1], m[2], m[3], m[4]].map(Number);
  const prefix = Number(m[5]);
  if (octets.some((o) => o > 255) || prefix > 32) return null;
  const [a = 0, b = 0, c = 0, d = 0] = octets;
  return { base: (a * 16777216 + b * 65536 + c * 256 + d) >>> 0, prefix };
}

export function formatCidr(c: Ipv4Cidr): string {
  const b = c.base >>> 0;
  return `${b >>> 24}.${(b >>> 16) & 255}.${(b >>> 8) & 255}.${b & 255}/${c.prefix}`;
}

function network(c: Ipv4Cidr): number {
  return (c.base & maskOf(c.prefix)) >>> 0;
}

export function overlaps(a: Ipv4Cidr, b: Ipv4Cidr): boolean {
  const mask = maskOf(Math.min(a.prefix, b.prefix));
  return (a.base & mask) >>> 0 === (b.base & mask) >>> 0;
}

export function contains(outer: Ipv4Cidr, inner: Ipv4Cidr): boolean {
  return inner.prefix >= outer.prefix && (inner.base & maskOf(outer.prefix)) >>> 0 === network(outer);
}

export function isPrivate(c: Ipv4Cidr): boolean {
  return RFC1918.some((r) => contains(parseCidr(r) as Ipv4Cidr, c));
}

// Whether AWS could still associate a /25, room for both edge subnets, from `range` beside the VPC's own blocks.
function roomFor(range: Ipv4Cidr, blocks: readonly Ipv4Cidr[]): boolean {
  const step = 2 ** (32 - EDGE_PREFIX + 1);
  const end = network(range) + 2 ** (32 - range.prefix);
  for (let base = network(range); base < end; base += step) {
    if (!blocks.some((b) => overlaps(b, { base, prefix: EDGE_PREFIX - 1 }))) return true;
  }
  return false;
}

/**
 * What to do when the VPC has no room for the two edge subnets. They take only RFC 1918 addresses, and AWS adds an
 * RFC 1918 block to a VPC only from the private range the VPC already uses, where no block of the VPC overlaps it.
 */
export function moreEdgeRoom(vpcCidrs: readonly string[]): string {
  const elsewhere =
    "Use a cluster in another VPC with free private addresses, or choose Fargate hosting, which watches this one AWS account only.";
  const blocks = vpcCidrs.map(parseCidr).filter((c): c is Ipv4Cidr => c !== null);
  const used = RFC1918.filter((r) => blocks.some((b) => contains(parseCidr(r) as Ipv4Cidr, b)));
  if (used.length === 0)
    return `The console's subnets need a private range (10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16), and AWS does not add one to a VPC that has none. ${elsewhere}`;
  const ranges = used.filter((r) => roomFor(parseCidr(r) as Ipv4Cidr, blocks));
  return ranges.length === 0
    ? `The VPC already holds all of ${used.join(" and ")}, the only private range AWS lets it add a block from. ${elsewhere}`
    : `Add a secondary CIDR block from ${ranges.join(" or ")} to the VPC, then launch again. A /25 is enough. It must not overlap ${blocks.map(formatCidr).join(", ")} or a network this VPC connects to. A block from 100.64.0.0/10 does not help: the console's subnets take only private (RFC 1918) addresses.`;
}

// The first `count` aligned /26 blocks, lowest address first, inside the VPC's private CIDR blocks that overlap none of
// `taken`.
export function freeEdgeCidrs(vpcCidrs: readonly string[], taken: readonly string[], count = 2): string[] {
  const used = taken.map(parseCidr).filter((c): c is Ipv4Cidr => c !== null);
  const blocks = vpcCidrs
    .map(parseCidr)
    .filter((c): c is Ipv4Cidr => c !== null && c.prefix <= EDGE_PREFIX && isPrivate(c))
    .sort((a, b) => network(a) - network(b));
  const out: string[] = [];
  const step = 2 ** (32 - EDGE_PREFIX);
  for (const vpc of blocks) {
    const start = network(vpc);
    const end = start + 2 ** (32 - vpc.prefix);
    for (let base = start; base < end && out.length < count; base += step) {
      const candidate = { base, prefix: EDGE_PREFIX };
      if (!used.some((u) => overlaps(u, candidate))) {
        out.push(formatCidr(candidate));
        used.push(candidate);
      }
    }
    if (out.length >= count) break;
  }
  return out;
}

// Why the pair cannot be the edge subnets of this VPC, or null. `subnets` are the VPC's subnets minus the stack's own.
export function edgeCidrIssue(
  edgeCidrs: readonly string[],
  vpcCidrs: readonly string[],
  subnets: readonly { id: string; cidr: string }[],
  relaunch: string,
): string | null {
  if (edgeCidrs.length !== 2) {
    return `EdgeSubnetCidrs must name exactly two ranges, not ${edgeCidrs.length}. Relaunch ${relaunch} to pick free ranges.`;
  }
  const parsed: Ipv4Cidr[] = [];
  for (const cidr of edgeCidrs) {
    const problem = edgeCidrProblem(cidr);
    const c = parseCidr(cidr);
    if (problem !== null || c === null) {
      return `${cidr.slice(0, 40)} cannot be a console endpoint subnet: ${problem ?? "not a CIDR"}. Relaunch ${relaunch} to pick free ranges.`;
    }
    parsed.push(c);
  }
  const [a, b] = parsed as [Ipv4Cidr, Ipv4Cidr];
  if (overlaps(a, b))
    return `The two edge ranges ${edgeCidrs.join(" and ")} overlap. Relaunch ${relaunch} to pick free ranges.`;
  const vpc = vpcCidrs.map(parseCidr).filter((c): c is Ipv4Cidr => c !== null);
  for (const [i, c] of parsed.entries()) {
    if (!vpc.some((v) => contains(v, c))) {
      return `${edgeCidrs[i]} is not inside the cluster's VPC (${vpcCidrs.join(", ")}). Relaunch ${relaunch} to pick free ranges.`;
    }
    for (const s of subnets) {
      const sc = parseCidr(s.cidr);
      if (sc !== null && overlaps(sc, c)) {
        return `${edgeCidrs[i]} overlaps ${s.id} (${s.cidr}). Relaunch ${relaunch} to pick free ranges.`;
      }
    }
  }
  return null;
}

export interface RouteFact {
  destination: string;
  // A gateway endpoint writes its route against a managed prefix list rather than a CIDR, which is how a route table
  // says it reaches S3 privately.
  prefixListId?: string;
  natGatewayId?: string;
  gatewayId?: string;
  // "active" or "blackhole".
  state?: string;
}

export interface RouteTableFact {
  id: string;
  main: boolean;
  subnetIds: readonly string[];
  routes: readonly RouteFact[];
}

function live(route: RouteFact): boolean {
  return route.state !== "blackhole";
}

// The table a subnet uses: its explicit association, else the VPC's main table. The fall-back is to the main table,
// never to silence.
export function routeTableFor(subnetId: string, tables: readonly RouteTableFact[]): RouteTableFact | undefined {
  return tables.find((t) => t.subnetIds.includes(subnetId)) ?? tables.find((t) => t.main);
}

// The NAT gateway a table sends 0.0.0.0/0 to, or null.
export function defaultNatGateway(table: RouteTableFact | undefined): string | null {
  const route = table?.routes.find((r) => r.destination === "0.0.0.0/0" && live(r));
  return route?.natGatewayId?.startsWith("nat-") ? route.natGatewayId : null;
}

// The first active route this table sends to an internet gateway, or null.
export function internetGatewayRoute(table: RouteTableFact | undefined): RouteFact | null {
  return table?.routes.find((r) => live(r) && (r.gatewayId ?? "").startsWith("igw-")) ?? null;
}

// The VPC endpoint a table routes a managed prefix list to, or null: the S3 gateway endpoint, where there is one.
export function gatewayEndpointRoute(table: RouteTableFact | undefined): string | null {
  const route = table?.routes.find(
    (r) => live(r) && r.prefixListId !== undefined && (r.gatewayId ?? "").startsWith("vpce-"),
  );
  return route?.gatewayId ?? null;
}

export interface NodeSubnetFact {
  id: string;
  cidr: string;
  availabilityZone: string;
  // AWS's MapPublicIpOnLaunch. A subnet that hands out public addresses is a public subnet whatever its routes say.
  mapPublicIpOnLaunch: boolean;
}

export interface NatFact {
  id: string;
  state: string;
  publicIps: readonly string[];
}

export type NodeSubnetVerdict =
  | {
      ok: true;
      subnet: NodeSubnetFact;
      tableId: string;
      natId: string;
      natAddress: string;
      s3EndpointId: string | null;
    }
  | { ok: false; subnet: NodeSubnetFact; why: string };

// WHETHER WARDEN'S NODES MAY GO IN THIS SUBNET, and when they may not, the sentence that says why.
export function nodeSubnetVerdict(
  subnet: NodeSubnetFact,
  tables: readonly RouteTableFact[],
  nats: ReadonlyMap<string, NatFact>,
): NodeSubnetVerdict {
  const no = (why: string): NodeSubnetVerdict => ({ ok: false, subnet, why });
  const table = routeTableFor(subnet.id, tables);
  if (table === undefined) {
    return no(
      "no route table is associated with it and this VPC reports no main table, so where it sends traffic cannot be read",
    );
  }
  const igw = internetGatewayRoute(table);
  if (igw !== null) {
    const what = igw.destination !== "" ? igw.destination : (igw.prefixListId ?? "traffic");
    return no(`its route table ${table.id} sends ${what} to the internet gateway ${igw.gatewayId ?? ""}`);
  }
  if (subnet.mapPublicIpOnLaunch) {
    return no("it hands out public addresses on launch (MapPublicIpOnLaunch is true)");
  }
  const natId = defaultNatGateway(table);
  if (natId === null) {
    return no(`its route table ${table.id} has no active 0.0.0.0/0 route to a NAT gateway`);
  }
  const nat = nats.get(natId);
  if (nat === undefined || nat.state !== "available") {
    const state = nat === undefined ? "not readable" : nat.state;
    return no(`its route table ${table.id} routes 0.0.0.0/0 to ${natId}, which is ${state} rather than available`);
  }
  const address = nat.publicIps[0];
  if (address === undefined || address === "") {
    return no(`the NAT gateway ${natId} it leaves through has no public address`);
  }
  return {
    ok: true,
    subnet,
    tableId: table.id,
    natId,
    natAddress: address,
    s3EndpointId: gatewayEndpointRoute(table),
  };
}

// One subnet, deterministically: the lowest subnet id in the alphabetically first availability zone among those that
// passed.
export function chooseNodeSubnet(passed: readonly Extract<NodeSubnetVerdict, { ok: true }>[]): string {
  const zone = [...passed.map((p) => p.subnet.availabilityZone)].sort()[0] ?? "";
  const inZone = passed.filter((p) => p.subnet.availabilityZone === zone);
  return [...inZone.map((p) => p.subnet.id)].sort()[0] ?? "";
}

// The dotted prefix that contains every one of these subnets, at 24, 16 or 8 bits, or null when no single one does.
export function sourceAddressPrefix(cidrs: readonly string[]): string | null {
  const parsed = cidrs.map(parseCidr).filter((c): c is Ipv4Cidr => c !== null);
  if (parsed.length === 0 || parsed.length !== cidrs.length) return null;
  for (const bits of [24, 16, 8]) {
    if (parsed.some((c) => c.prefix < bits)) continue;
    const networks = new Set(parsed.map((c) => (c.base & maskOf(bits)) >>> 0));
    if (networks.size !== 1) continue;
    const base = [...networks][0] as number;
    const octets = [base >>> 24, (base >>> 16) & 255, (base >>> 8) & 255];
    return `${octets.slice(0, bits / 8).join(".")}.`;
  }
  return null;
}

// THE MANAGED CNI'S NETWORKPOLICY SETTING and the control plane's minor version, read the same way by the act that
// refuses a launch over them and by the checklist row that reports them afterwards. Two readers of one fact must not be
// able to disagree about whether an estate is ready.
// The minimum also applies when EKS lists an older version. If the list is unreadable, use both ends.
// Review the range each release. Tests hold it to the chart and the two kube-apiserver versions CI runs.
export const KUBERNETES_FALLBACK = { min: "1.32", max: "1.37" } as const;
export const MIN_KUBERNETES_MINOR = Number(KUBERNETES_FALLBACK.min.split(".")[1]);

export function enforcesNetworkPolicy(configurationValues: string | undefined): boolean {
  if (configurationValues === undefined || configurationValues.trim() === "") return false;
  try {
    const parsed: unknown = JSON.parse(configurationValues);
    const flag =
      typeof parsed === "object" && parsed !== null
        ? (parsed as { enableNetworkPolicy?: unknown }).enableNetworkPolicy
        : undefined;
    return flag === "true" || flag === true;
  } catch {
    return /(^|\s|\{|,)["']?enableNetworkPolicy["']?\s*:\s*["']?true\b/.test(configurationValues);
  }
}

// The Kubernetes minor a version string names, or null.
export function kubernetesMinor(version: string): number | null {
  const minor = /^1\.([0-9]+)$/.exec(version.trim())?.[1];
  return minor === undefined ? null : Number(minor);
}
