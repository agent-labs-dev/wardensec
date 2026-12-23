import { z } from "zod";
import { type EvidenceRecord, KeyedHash } from "../../model/index.js";

const Entry = z.looseObject({
  number: z.number().int(),
  egress: z.boolean(),
  protocol: z.string(),
  action: z.enum(["allow", "deny"]),
  world: z.boolean(),
  from: z.number().int().min(0).max(65535).optional(),
  to: z.number().int().min(0).max(65535).optional(),
});
const Network = z.looseObject({
  subnet_h: KeyedHash,
  vpc_h: KeyedHash,
  inventory_sha256: z.string().regex(/^[a-f0-9]{64}$/),
  route: z.enum(["direct", "blocked", "unknown"]),
  routeReason: z.string(),
  aclReason: z.string(),
  entries: z.array(Entry).default([]),
});
type Network = z.infer<typeof Network>;

export type PathStatus = "direct" | "blocked" | "unknown";
export interface NodePortPath {
  status: PathStatus;
  reason: string;
}

function aclDecision(entries: Network["entries"], egress: boolean, protocol: string, from: number, to: number) {
  for (const e of entries.filter((e) => e.egress === egress).sort((a, b) => a.number - b.number)) {
    if (e.protocol !== "-1" && Number(e.protocol) !== Number(protocol)) continue;
    if (e.protocol !== "-1" && (e.from === undefined || e.to === undefined || e.from > e.to)) return "unknown";
    const low = e.protocol === "-1" ? 0 : (e.from ?? 0);
    const high = e.protocol === "-1" ? 65535 : (e.to ?? 65535);
    if (low > to || high < from) continue;
    // A narrower source or port span can leave distinct outcomes. Treat the mixed set as unknown.
    if (!e.world || low > from || high < to) return "unknown";
    return e.action;
  }
  return "unknown";
}

export function nodePortPath(
  inventory: unknown,
  vpc: string,
  subnet: string | undefined,
  publicAddress: boolean,
  protocol: "TCP" | "UDP",
  port: number,
): NodePortPath {
  const read = Network.safeParse(inventory);
  if (!read.success || read.data.vpc_h !== vpc || read.data.subnet_h !== subnet)
    return { status: "unknown", reason: "SubnetNetworkInventoryNotRead" };
  const net = read.data;
  if (net.route !== "direct") return { status: net.route, reason: net.routeReason };
  if (!publicAddress) return { status: "unknown", reason: "InterfacePublicIpv4NotEstablished" };
  if (net.aclReason !== "Read") return { status: "unknown", reason: net.aclReason };
  const ipProtocol = protocol === "TCP" ? "6" : "17";
  const inbound = aclDecision(net.entries, false, ipProtocol, port, port);
  const outbound = aclDecision(net.entries, true, ipProtocol, 1024, 65535);
  if (inbound === "deny") return { status: "blocked", reason: "NetworkAclDeniesNodePort" };
  if (outbound === "deny" && aclDecision(net.entries, true, ipProtocol, 1, 65535) === "deny")
    return { status: "blocked", reason: "NetworkAclDeniesReturnPorts" };
  if (inbound === "unknown") return { status: "unknown", reason: "NetworkAclInboundScopeUnknown" };
  if (outbound !== "allow") return { status: "unknown", reason: "NetworkAclReturnScopeUnknown" };
  return { status: "direct", reason: "InternetGatewayAndNetworkAclAllow" };
}

const LoadBalancer = z.looseObject({
  dnsName_h: KeyedHash,
  vpc_h: KeyedHash,
  nodePortTargets: z.array(
    z.looseObject({
      group_h: KeyedHash,
      listener_h: KeyedHash,
      instance_h: KeyedHash,
      listenerPort: z.number().int(),
      port: z.number().int(),
      protocol: z.enum(["TCP", "UDP"]),
      preserveClientIp: z.boolean().optional(),
      attributeReason: z.string(),
    }),
  ),
});

export function loadBalancerNodePorts(record: EvidenceRecord) {
  const projected = LoadBalancer.safeParse(record.volatile);
  return projected.success ? projected.data : undefined;
}
