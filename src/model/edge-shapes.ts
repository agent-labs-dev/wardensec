// The edge stack's address and ARN shapes, without a package: config.ts's schemas and the install gate's reader of the
// edge stack's ValuesForRender line (src/install/edge-values.ts) both take them from here.

const RFC1918: readonly (readonly [number, number])[] = [
  [0x0a000000, 8],
  [0xac100000, 12],
  [0xc0a80000, 16],
];

export function parseIpv4Cidr(cidr: string): { base: number; prefix: number } | null {
  const m =
    /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\/(0|[1-9][0-9]?)$/.exec(cidr);
  if (m === null) return null;
  const octets = [m[1], m[2], m[3], m[4]].map(Number);
  const prefix = Number(m[5]);
  if (octets.some((o) => o > 255) || prefix > 32) return null;
  const [a = 0, b = 0, c = 0, d = 0] = octets;
  return { base: a * 16777216 + b * 65536 + c * 256 + d, prefix };
}

export function prefixMask(prefix: number): number {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

// Why a CIDR cannot be an edge subnet; null when it can. The console's NetworkPolicy admits exactly these ranges, so
// each is a private /26 or /27 written as its network address.
export function edgeCidrProblem(cidr: string): string | null {
  const net = parseIpv4Cidr(cidr);
  if (net === null) return "expected an IPv4 CIDR such as 10.0.192.0/26";
  if (net.prefix !== 26 && net.prefix !== 27)
    return `expected a /26 or /27 console endpoint subnet, not /${net.prefix}`;
  const isPrivate = RFC1918.some(
    ([base, prefix]) => net.prefix >= prefix && (net.base & prefixMask(prefix)) >>> 0 === base,
  );
  if (!isPrivate) return "expected a private (RFC 1918) range inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16";
  if ((net.base & ~prefixMask(net.prefix)) >>> 0 !== 0) {
    return `expected the network address of a /${net.prefix}, not an address inside one`;
  }
  return null;
}

const EDGE_ARN =
  /^arn:aws:([a-z0-9-]+):([a-z0-9-]+):([0-9]{12}):(?:loadbalancer\/app|targetgroup|stack)\/([^/\s]+)\/[^/\s]+$/;

// The region, account and resource name of a load balancer, target group or stack ARN; null for anything else.
export function edgeArnParts(arn: string): { service: string; region: string; account: string; name: string } | null {
  const m = EDGE_ARN.exec(arn);
  if (m?.[1] === undefined || m[2] === undefined || m[3] === undefined || m[4] === undefined) return null;
  return { service: m[1], region: m[2], account: m[3], name: m[4] };
}
