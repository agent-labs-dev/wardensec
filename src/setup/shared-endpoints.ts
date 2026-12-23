import { z } from "zod";
import { AwsCallError, type AwsCaller, callAllListed } from "../install/aws-call.js";
import { endpointServiceNames } from "../install/endpoint-service.js";
import { hubPrivateDnsServices } from "./cost.js";
import { raiseSetupRefusal } from "./refusal.js";

export const SHARED_ENDPOINTS = raiseSetupRefusal("SHARED_ENDPOINTS", "PREFLIGHT");
export const SHARED_ENDPOINT_NEXT = "Use Fargate hosting or have the VPC owner verify the existing endpoint path.";

interface InterfaceEndpoint {
  VpcEndpointId?: string | undefined;
  ServiceName?: string | undefined;
  VpcEndpointType?: string | undefined;
  State?: string | undefined;
  PrivateDnsEnabled?: boolean | undefined;
  PolicyDocument?: string | undefined;
  Groups?: readonly { GroupId?: string | undefined }[] | undefined;
}

/** One inbound rule of an endpoint's security group, as DescribeSecurityGroups reports it. */
export interface IngressRule {
  readonly protocol: string;
  readonly from?: number | undefined;
  readonly to?: number | undefined;
  readonly cidrs: readonly string[];
}

/**
 * What decides whether Warden's callers reach a reused endpoint: the VPC's IPv4 ranges, and the inbound rules of
 * every security group the endpoints carry. Warden's node and functions get addresses in those ranges and security
 * groups the customer's rules cannot name before install, so only address-range rules count.
 */
export interface EndpointReach {
  readonly vpcCidrs: readonly string[];
  readonly groups: ReadonlyMap<string, readonly IngressRule[]>;
}

export type SharedEndpointProof = { ids: string[]; services: string[] } | { problem: string };

// Accept a positively read, unconditional full-access endpoint policy. Scoped policies need a proof covering all
// Warden callers and actions, including unsigned STS web identity, which setup cannot establish from a list response.
function fullAccess(document: string | undefined): boolean {
  if (document === undefined) return false;
  try {
    const policy = JSON.parse(document);
    const statements = Array.isArray(policy?.Statement) ? policy.Statement : [policy?.Statement];
    if (statements.length !== 1) return false;
    const { Sid, Effect, Principal, Action, Resource, ...other } = statements[0] ?? {};
    return (
      Effect === "Allow" && Principal === "*" && Action === "*" && Resource === "*" && Object.keys(other).length === 0
    );
  } catch {
    return false;
  }
}

function ipv4(address: string): number | null {
  const parts = address.split(".");
  if (parts.length !== 4 || parts.some((p) => !/^[0-9]{1,3}$/.test(p) || Number(p) > 255)) return null;
  return parts.reduce((n, p) => n * 256 + Number(p), 0);
}

function range(cidr: string): { start: number; bits: number } | null {
  const [base, bitsText] = cidr.split("/");
  const start = ipv4(base ?? "");
  const bits = Number(bitsText);
  if (start === null || !/^[0-9]{1,2}$/.test(bitsText ?? "") || bits > 32) return null;
  return { start, bits };
}

/** True when every address of `inner` lies in `outer`. */
export function cidrCovers(outer: string, inner: string): boolean {
  const o = range(outer);
  const i = range(inner);
  if (o === null || i === null || o.bits > i.bits) return false;
  const span = 2 ** (32 - o.bits);
  return Math.floor(o.start / span) === Math.floor(i.start / span);
}

// The endpoint's groups admit HTTPS from every IPv4 range of the VPC, as the hub's own endpoint group did.
function reachable(endpoint: InterfaceEndpoint, reach: EndpointReach | undefined): boolean {
  if (reach === undefined || reach.vpcCidrs.length === 0) return false;
  const groups = (endpoint.Groups ?? []).map((g) => g.GroupId ?? "");
  if (groups.length === 0) return false;
  const https = groups
    .flatMap((g) => reach.groups.get(g) ?? [])
    .filter(
      (r) =>
        r.protocol === "-1" ||
        (["tcp", "6"].includes(r.protocol) &&
          r.from !== undefined &&
          r.from <= 443 &&
          r.to !== undefined &&
          r.to >= 443),
    );
  return reach.vpcCidrs.every((vpc) => https.some((r) => r.cidrs.some((c) => cidrCovers(c, vpc))));
}

export function sharedEndpointProof(
  region: string,
  endpoints: readonly InterfaceEndpoint[] | undefined,
  reach: EndpointReach | undefined,
): SharedEndpointProof {
  if (endpoints === undefined)
    return { problem: `The shared VPC's endpoints could not be read. ${SHARED_ENDPOINT_NEXT}` };
  const ids: string[] = [];
  const failures: string[] = [];
  const services = [...hubPrivateDnsServices(region)];
  for (const service of services) {
    const names = endpointServiceNames(region, service);
    const matching = endpoints.filter(
      (endpoint) => endpoint.VpcEndpointType === "Interface" && names.includes(endpoint.ServiceName ?? ""),
    );
    const candidates = matching.filter(
      (endpoint) =>
        endpoint.PrivateDnsEnabled === true && !/^(deleting|deleted|rejected|failed)$/i.test(endpoint.State ?? ""),
    );
    const candidate = candidates[0] ?? matching[0];
    if (!candidate) {
      failures.push(`${service}: interface endpoint not found`);
      continue;
    }
    const reasons: string[] = [];
    if (candidates.length > 1) reasons.push("multiple endpoints with private DNS");
    if (candidate.PrivateDnsEnabled !== true) reasons.push("private DNS disabled or unread");
    if (candidate.State !== "available")
      reasons.push(`state=${/^[a-zA-Z-]{1,32}$/.test(candidate.State ?? "") ? candidate.State : "unknown"}`);
    const id = candidate.VpcEndpointId ?? "";
    if (!/^vpce-(?:[0-9a-f]{8}|[0-9a-f]{17})$/.test(id) || ids.includes(id))
      reasons.push("invalid or repeated endpoint ID");
    if (!fullAccess(candidate.PolicyDocument)) reasons.push("endpoint policy is not confirmed full-access");
    if (!reachable(candidate, reach))
      reasons.push(
        reach === undefined
          ? "security groups or VPC ranges unread"
          : "needs a security group admitting HTTPS from every VPC address range (TCP 443)",
      );
    if (reasons.length > 0) failures.push(`${service}: ${reasons.join(", ")}`);
    else ids.push(id);
  }
  return failures.length === 0
    ? { ids, services }
    : { problem: ["Check these shared VPC interface endpoints:", ...failures, SHARED_ENDPOINT_NEXT].join("\n") };
}

const GROUP_ID = /^sg-(?:[0-9a-f]{8}|[0-9a-f]{17})$/;
const Groups = z.object({
  NextToken: z.string().optional(),
  SecurityGroups: z.array(
    z.object({
      GroupId: z.string(),
      IpPermissions: z
        .array(
          z.object({
            IpProtocol: z.string(),
            FromPort: z.number().int().optional(),
            ToPort: z.number().int().optional(),
            IpRanges: z.array(z.object({ CidrIp: z.string().optional() })).optional(),
          }),
        )
        .optional(),
    }),
  ),
});

/** Reads the inbound rules of the endpoints' security groups; undefined when any group could not be read whole. */
export async function readEndpointReach(
  aws: AwsCaller,
  endpoints: readonly InterfaceEndpoint[] | undefined,
  vpcCidrs: readonly string[] | undefined,
): Promise<EndpointReach | undefined> {
  if (endpoints === undefined || vpcCidrs === undefined) return undefined;
  const wanted = [...new Set(endpoints.flatMap((e) => (e.Groups ?? []).map((g) => g.GroupId ?? "")))];
  if (wanted.some((id) => !GROUP_ID.test(id))) return undefined;
  if (wanted.length === 0) return { vpcCidrs, groups: new Map() };
  try {
    const out = await callAllListed(
      aws,
      "ec2",
      "DescribeSecurityGroups",
      { GroupIds: wanted },
      Groups,
      "SecurityGroups",
    );
    const groups = new Map<string, IngressRule[]>(
      out.SecurityGroups.map((sg) => [
        sg.GroupId,
        (sg.IpPermissions ?? []).map((p) => ({
          protocol: p.IpProtocol,
          from: p.FromPort,
          to: p.ToPort,
          cidrs: (p.IpRanges ?? []).flatMap((r) => (r.CidrIp === undefined ? [] : [r.CidrIp])),
        })),
      ]),
    );
    return wanted.every((id) => groups.has(id)) ? { vpcCidrs, groups } : undefined;
  } catch (e) {
    if (!(e instanceof AwsCallError)) throw e;
    return undefined;
  }
}
