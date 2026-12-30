import type { EventRecord, IpClass } from "../model/index.js";

// ip_class (EventRecord.src): a P1 enum derived from the configured egress inventory and the baked lists, never from a
// name.

interface ParsedIp {
  v: 4 | 6;
  n: bigint;
}

export interface Cidr extends ParsedIp {
  bits: number;
}

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function parseV4(s: string): bigint | null {
  const m = V4.exec(s);
  if (m === null) return null;
  let n = 0n;
  for (let i = 1; i <= 4; i++) {
    const octet = Number(m[i]);
    if (octet > 255) return null;
    n = (n << 8n) | BigInt(octet);
  }
  return n;
}

function parseV6(s: string): bigint | null {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || s.split("::").length > 2) return null;
  let text = s;
  // Embedded IPv4 tail (::ffff:1.2.3.4).
  const v4tail = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(text);
  if (v4tail !== null) {
    const tail = parseV4(v4tail[1] as string);
    if (tail === null) return null;
    text = `${text.slice(0, -(v4tail[1] as string).length)}${(tail >> 16n).toString(16)}:${(tail & 0xffffn).toString(16)}`;
  }
  const [head, tail] = text.split("::") as [string, string | undefined];
  const headGroups = head === "" ? [] : head.split(":");
  const tailGroups = tail === undefined ? [] : tail === "" ? [] : tail.split(":");
  const missing = 8 - headGroups.length - tailGroups.length;
  if (tail === undefined ? missing !== 0 : missing < 1) return null;
  const groups = [...headGroups, ...new Array<string>(tail === undefined ? 0 : missing).fill("0"), ...tailGroups];
  if (groups.length !== 8) return null;
  let n = 0n;
  for (const g of groups) {
    if (g.length === 0 || g.length > 4 || !/^[0-9a-fA-F]+$/.test(g)) return null;
    n = (n << 16n) | BigInt(Number.parseInt(g, 16));
  }
  return n;
}

export function parseIp(s: string): ParsedIp | null {
  const v4 = parseV4(s);
  if (v4 !== null) return { v: 4, n: v4 };
  if (s.includes(":")) {
    const v6 = parseV6(s);
    if (v6 !== null) return { v: 6, n: v6 };
  }
  return null;
}

// Address space that is never a public egress: RFC 1918 and CGNAT, link-local, loopback, IPv6 ULA and link-local.
const PRIVATE_SPACE = [
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "100.64.0.0/10",
  "169.254.0.0/16",
  "127.0.0.0/8",
  "fc00::/7",
  "fe80::/10",
  "::1/128",
];

// True when the address cannot be a public egress: an inventory that adds it would let a private source address through
// another party's VPC endpoint read as the estate's own.
export function isPrivateAddress(s: string): boolean {
  const ip = parseIp(s.trim());
  if (ip === null) return false;
  return PRIVATE_SPACE.some((c) => {
    const cidr = parseCidr(c);
    return cidr !== null && inCidr(ip, cidr);
  });
}

// "10.0.0.0/8", "2600:1f18::/32" or a bare address (= /32, /128).
export function parseCidr(s: string): Cidr | null {
  const slash = s.indexOf("/");
  const ip = parseIp(slash === -1 ? s : s.slice(0, slash));
  if (ip === null) return null;
  const max = ip.v === 4 ? 32 : 128;
  const prefix = slash === -1 ? undefined : s.slice(slash + 1);
  if (prefix !== undefined && !/^(?:0|[1-9][0-9]{0,2})$/.test(prefix)) return null;
  const bits = prefix === undefined ? max : Number(prefix);
  if (bits > max) return null;
  const mask = bits === 0 ? 0n : ((1n << BigInt(bits)) - 1n) << BigInt(max - bits);
  return { v: ip.v, n: ip.n & mask, bits };
}

export function inCidr(ip: ParsedIp, cidr: Cidr): boolean {
  if (ip.v !== cidr.v) return false;
  const max = ip.v === 4 ? 32 : 128;
  const mask = cidr.bits === 0 ? 0n : ((1n << BigInt(cidr.bits)) - 1n) << BigInt(max - cidr.bits);
  return (ip.n & mask) === cidr.n;
}

// The /24 (v4) or /48 (v6) an address belongs to, as canonical text ("203.0.113.0/24", "2001:db8:1::/48"), or null when
// the value is not an address.
export function netPrefix(sourceIpAddress: string): string | null {
  const ip = parseIp(sourceIpAddress.trim());
  if (ip === null) return null;
  if (ip.v === 4) {
    const n = ip.n & 0xffffff00n;
    return `${n >> 24n}.${(n >> 16n) & 0xffn}.${(n >> 8n) & 0xffn}.0/24`;
  }
  const n = ip.n >> 80n;
  return `${(n >> 32n).toString(16)}:${((n >> 16n) & 0xffffn).toString(16)}:${(n & 0xffffn).toString(16)}::/48`;
}

// The network of an address behind a VPC endpoint no watched account owns. Its owner picks the addresses, so the endpoint
// is part of the name: a range copied there must not answer to, or teach, the history of the real one.
export function networkBehind(vpcEndpointId: string, prefix: string): string {
  return `${vpcEndpointId}|${prefix}`;
}

// CloudTrail sourceIPAddress values that are not addresses: a service principal or the console's internal path.
const SERVICE_SOURCE = /^([a-z0-9-]+\.)+amazonaws\.com$/;
const INTERNAL_SOURCE = new Set(["AWS Internal", "AWS Service", "AWS Internal Service"]);

// A set of prefixes answering "is this address inside one of them", bucketed on the first octet (v4) or the first
// sixteen bits (v6) so the thousands of AWS-published prefixes cost a few comparisons per event, not thousands.
export class CidrSet {
  readonly #buckets = new Map<string, Cidr[]>();
  #size = 0;

  static #key(v: 4 | 6, n: bigint): string {
    return v === 4 ? `4:${n >> 24n}` : `6:${n >> 112n}`;
  }

  add(cidr: Cidr): void {
    // A prefix shorter than the bucket width spans several buckets: file it under every one it covers.
    const width = cidr.v === 4 ? 8 : 16;
    const max = cidr.v === 4 ? 32 : 128;
    const span = cidr.bits >= width ? 1n : 1n << BigInt(width - cidr.bits);
    const first = cidr.n >> BigInt(max - width);
    for (let i = 0n; i < span; i++) {
      const key = `${cidr.v}:${first + i}`;
      const list = this.#buckets.get(key);
      if (list === undefined) this.#buckets.set(key, [cidr]);
      else list.push(cidr);
    }
    this.#size += 1;
  }

  has(ip: ParsedIp): boolean {
    const list = this.#buckets.get(CidrSet.#key(ip.v, ip.n));
    return list?.some((c) => inCidr(ip, c)) ?? false;
  }

  get size(): number {
    return this.#size;
  }
}

const ACCOUNT_ID = /^\d{12}$/;

export class IpClassifier {
  readonly #orgEgress = new CidrSet();
  readonly #policyEgress = new CidrSet();
  // AWS's own published ranges (data/ip-ranges.json): inside them and outside the estate's egress is `aws_cloud`.
  readonly #awsCloud = new CidrSet();
  // The baked threat feeds (data/threat-feeds): Tor exits, and the known-bad lists.
  readonly #torExits = new CidrSet();
  readonly #knownBad = new CidrSet();
  // The estate's own VPC endpoint ids: a call through one arrives with a private source address and vpcEndpointId.
  readonly #endpoints = new Set<string>();
  // The accounts this install watches: an endpoint CloudTrail names as owned by one of them is the estate's own, even one
  // replaced since the inventory was read.
  readonly #scoped = new Set<string>();
  // Inventory entries that did not parse: surfaced so a typo in policy is never a silent narrowing.
  readonly rejected: string[] = [];

  constructor(
    orgEgress: Iterable<string> = [],
    awsCloud: Iterable<string> = [],
    torExits: Iterable<string> = [],
    knownBad: Iterable<string> = [],
    scopedAccounts: Iterable<string> = [],
  ) {
    for (const id of scopedAccounts) if (ACCOUNT_ID.test(id)) this.#scoped.add(id);
    for (const entry of orgEgress) this.addFeed(this.#policyEgress, entry);
    for (const entry of awsCloud) this.addAwsCloud(entry);
    for (const entry of torExits) this.addFeed(this.#torExits, entry);
    for (const entry of knownBad) this.addFeed(this.#knownBad, entry);
  }

  // From policy CIDRs plus the raw public IPs the ec2 collector read off DescribeAddresses, DescribeNatGateways and the
  // instances' own addresses, the estate's VPC endpoint ids, AWS's published ranges, and the threat feeds.
  static from(
    policyCidrs: Iterable<string>,
    addresses: Iterable<string>,
    natGatewayIps: Iterable<string>,
    vpcEndpointIds: Iterable<string> = [],
    awsCloud: Iterable<string> = [],
    torExits: Iterable<string> = [],
    knownBad: Iterable<string> = [],
    scopedAccounts: Iterable<string> = [],
  ): IpClassifier {
    const c = new IpClassifier(policyCidrs, awsCloud, torExits, knownBad, scopedAccounts);
    for (const ip of addresses) c.add(ip);
    for (const ip of natGatewayIps) c.add(ip);
    for (const id of vpcEndpointIds) c.addEndpoint(id);
    return c;
  }

  addFeed(set: CidrSet, entry: string): boolean {
    const cidr = parseCidr(entry.trim());
    if (cidr === null) {
      this.rejected.push(entry);
      return false;
    }
    set.add(cidr);
    return true;
  }

  get torExitSize(): number {
    return this.#torExits.size;
  }

  get knownBadSize(): number {
    return this.#knownBad.size;
  }

  addAwsCloud(entry: string): boolean {
    const cidr = parseCidr(entry.trim());
    if (cidr === null) {
      this.rejected.push(entry);
      return false;
    }
    this.#awsCloud.add(cidr);
    return true;
  }

  get awsCloudSize(): number {
    return this.#awsCloud.size;
  }

  addEndpoint(id: string): void {
    const v = id.trim();
    if (v.length > 0) this.#endpoints.add(v);
  }

  get endpoints(): number {
    return this.#endpoints.size;
  }

  // Whether an endpoint is the estate's own: listed, or owned by a watched account, which is CloudTrail's word.
  ownsEndpoint(id: string, owner: string | undefined): boolean {
    return this.#endpoints.has(id.trim()) || (owner !== undefined && this.#scoped.has(owner));
  }

  add(entry: string): boolean {
    const cidr = parseCidr(entry.trim());
    if (cidr === null) {
      this.rejected.push(entry);
      return false;
    }
    this.#orgEgress.add(cidr);
    return true;
  }

  get size(): number {
    return this.#orgEgress.size + this.#policyEgress.size;
  }

  // Whether an endpoint's owner is a watched account. The owner is CloudTrail's word, which no caller can set, and only a
  // watched account's own people create an endpoint there. A record that names no owner leaves the endpoint unplaced.
  watchesOwner(vpcEndpointAccountId: string | undefined): boolean {
    return (
      vpcEndpointAccountId !== undefined &&
      ACCOUNT_ID.test(vpcEndpointAccountId) &&
      this.#scoped.has(vpcEndpointAccountId)
    );
  }

  // Whether a call came through a VPC endpoint that is not the estate's own, by its id or its owner.
  foreignEndpoint(vpcEndpointId: string | undefined, vpcEndpointAccountId: string | undefined): boolean {
    const endpoint = vpcEndpointId?.trim() ?? "";
    return endpoint !== "" && !this.#endpoints.has(endpoint) && !this.watchesOwner(vpcEndpointAccountId);
  }

  // A call through a VPC endpoint carries the caller's address inside that VPC, which whoever owns the VPC picks: a
  // private range that overlaps ours, or the very public range we egress from. So an endpoint is placed by its id or its
  // owner first, and only an address that came over the internet, or through the estate's own endpoint, is compared with
  // the estate's egress.
  classify(
    sourceIpAddress: string,
    invokedBy?: string,
    vpcEndpointId?: string,
    vpcEndpointAccountId?: string,
    includePolicy = true,
  ): IpClass {
    const src = sourceIpAddress.trim();
    if (invokedBy !== undefined && invokedBy !== "" && !parseIp(src)) return "aws_service";
    if (SERVICE_SOURCE.test(src) || INTERNAL_SOURCE.has(src)) return "aws_service";
    const endpoint = vpcEndpointId?.trim() ?? "";
    if (this.#endpoints.has(endpoint)) return "org_egress";
    const ip = parseIp(src);
    if (ip === null) return "unknown";
    const foreign = this.foreignEndpoint(vpcEndpointId, vpcEndpointAccountId);
    if (!foreign && (this.#orgEgress.has(ip) || (includePolicy && this.#policyEgress.has(ip)))) return "org_egress";
    // The feeds before AWS's ranges: a compromised host on EC2 is on the lists and is not "AWS-hosted compute".
    if (this.#torExits.has(ip)) return "tor_exit";
    if (this.#knownBad.has(ip)) return "known_bad";
    if (foreign) return "unknown";
    if (endpoint !== "") return "org_egress";
    // Inside AWS's published ranges but not the estate's own egress: AWS-hosted compute somewhere — a function, a node
    // booting from its auto-assigned address, or someone else's instance. Not a person somewhere.
    return this.#awsCloud.has(ip) ? "aws_cloud" : "unknown";
  }
}

// ---- origin inheritance (from_outside) ----

const STACK_SOURCE = "cloudformation.amazonaws.com";
// The calls that start a stack's writes. ExecuteChangeSet carries no role (CreateChangeSet did); linked by caller.
const STACK_STARTS: ReadonlySet<string> = new Set([
  "CreateStack",
  "UpdateStack",
  "CreateChangeSet",
  "ExecuteChangeSet",
  "CreateStackSet",
  "UpdateStackSet",
]);
// How far back a stack's write looks for the call that started it: the lookup window is 25 h, a stack runs for
// hours at most.
export const ORIGIN_WINDOW_MS = 6 * 60 * 60_000;

// The class a claim about where a call came from reads: the inherited origin when the trail carried it, else the
// call's own.
export function originClass(e: Pick<EventRecord, "src">): IpClass {
  return e.src.origin_class ?? e.src.ip_class;
}

function startsStack(e: EventRecord): boolean {
  return e.event_source === STACK_SOURCE && STACK_STARTS.has(e.event_name) && e.error_code === undefined;
}

// Whether stack-starting call `s` could have started CloudFormation's write `e`: same account, before it within
// ORIGIN_WINDOW_MS, and either passed the write's session role or, with no role passed, made by the same principal.
function mayStart(s: EventRecord, e: EventRecord): boolean {
  if (s.account !== e.account || s.tid === e.tid) return false;
  const sms = Date.parse(s.time);
  const ms = Date.parse(e.time);
  if (sms > ms || ms - sms > ORIGIN_WINDOW_MS) return false;
  const role = s.request.roleARN_h;
  return role !== undefined ? role === e.principal.session_issuer_h : s.principal.arn_h === e.principal.arn_h;
}

/** Every stack-starting call that could have started CloudFormation's write `e` (inheritOrigins takes the latest). */
export function stackStartsFor(e: EventRecord, events: Iterable<EventRecord>): EventRecord[] {
  if (e.invoked_by !== STACK_SOURCE) return [];
  return [...events].filter((s) => startsStack(s) && mayStart(s, e));
}

// A write CloudFormation made (invokedBy cloudformation) inherits the class and tid of the latest stack-starting call
// before it in the same account, within ORIGIN_WINDOW_MS, that either passed the write's session role
// (request.roleARN_h = the session issuer's keyed ARN) or, with no role passed, was made by the same principal (a stack
// run on the caller's own credentials).
export function inheritOrigins(events: readonly EventRecord[]): EventRecord[] {
  const starts = events
    .filter(startsStack)
    .map((e) => ({ e, ms: Date.parse(e.time) }))
    .sort((a, b) => b.ms - a.ms);
  if (starts.length === 0) return [...events];
  // Only a start in the write's own account can match, so a write never reads the other accounts' starts. Each list
  // keeps the order above: latest first.
  const byAccount = new Map<string, EventRecord[]>();
  for (const { e } of starts) {
    const held = byAccount.get(e.account);
    if (held === undefined) byAccount.set(e.account, [e]);
    else held.push(e);
  }
  return events.map((e) => {
    if (e.invoked_by !== STACK_SOURCE) return e;
    const origin = byAccount.get(e.account)?.find((s) => mayStart(s, e));
    if (origin === undefined) return e;
    return { ...e, src: { ...e.src, origin_class: originClass(origin), origin_tid: origin.tid } };
  });
}
