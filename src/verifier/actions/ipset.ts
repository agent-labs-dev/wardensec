// The block sets and the address guards, pure.
//
// **Block sets are opt-in** (`defend.settings.block_sets`, off unless signed true). With them on, the member-defend
// stack makes two empty WAF IP sets per region in scope, `wardensec-block-v4` and `wardensec-block-v6`; the act
// `aws.wafv2.ipset.block` adds one address to the set of its family. That stops the address reaching a web app whose
// web ACL references the set; it does not stop AWS API calls (no account-wide switch exists without an organisation
// policy edit, which Defend never makes). Warden never edits a web ACL.
//
// **The guards** apply to every block and refuse with a code:
//   own_address     the estate's own egress: every NAT gateway and Elastic IP in the cited inventory, the enclave
//                   address, the edge load balancer
//   keeper_address  an address a keeper signed in from in the last 30 days
//   aws_address     inside AWS's published ranges (a snapshot pinned in the release, data/aws-ranges.json)
//   shared_address  shared by many people: Tor exits, WARP, Private Relay, major mobile CGNAT ranges (a release-pinned
//                   list, data/shared-egress.json)
// An attacker cannot make Warden block the estate's own traffic, its keepers or a crowd by calling through them.
// A release whose snapshot is not pinned (no sync token) cannot show an address is outside it, so the guard refuses
// (`aws_address`, `shared_address`): proof or silence.

import type { Json } from "../../authority/kernel/strictjson.js";
import AWS_RANGES from "../data/aws-ranges.json" with { type: "json" };
import SHARED_EGRESS from "../data/shared-egress.json" with { type: "json" };
import { canonicalCidr, canonicalHost } from "./fence.js";

export const BLOCK_SET_V4 = "wardensec-block-v4";
export const BLOCK_SET_V6 = "wardensec-block-v6";
export const ADDRESS_REFUSALS = Object.freeze([
  "non_public_address",
  "own_address",
  "keeper_address",
  "aws_address",
  "shared_address",
] as const);
export type AddressRefusal = (typeof ADDRESS_REFUSALS)[number];

/** A release-pinned list of ranges: the source's own version (null when not pinned) and the CIDRs. */
export interface RangeSnapshot {
  readonly pinned: string | null;
  readonly ipv4: readonly string[];
  readonly ipv6: readonly string[];
}

export interface AddressGuardContext {
  /** The estate's own egress, the enclave address and the edge load balancer's addresses (single hosts or CIDRs). */
  readonly own: readonly string[];
  /** Addresses keepers signed in from in the last 30 days. */
  readonly keepers: readonly string[];
  /** Defaults to the release's snapshots. */
  readonly aws?: RangeSnapshot;
  readonly shared?: RangeSnapshot;
}

export const RELEASE_AWS_RANGES: RangeSnapshot = Object.freeze({
  pinned: AWS_RANGES.syncToken,
  ipv4: AWS_RANGES.ipv4,
  ipv6: AWS_RANGES.ipv6,
}) as RangeSnapshot;
export const RELEASE_SHARED_EGRESS: RangeSnapshot = Object.freeze({
  pinned: SHARED_EGRESS.pinned,
  ipv4: SHARED_EGRESS.ranges.flatMap((r) => r.ipv4),
  ipv6: SHARED_EGRESS.ranges.flatMap((r) => r.ipv6),
}) as RangeSnapshot;

// ---- CIDR arithmetic over BigInt, so one path serves both families.

interface Net {
  readonly v6: boolean;
  readonly base: bigint;
  readonly bits: number;
}

function v4Value(a: string): bigint | null {
  const p = a.split(".");
  if (p.length !== 4) return null;
  let n = 0n;
  for (const x of p) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(x) || Number(x) > 255) return null;
    n = (n << 8n) | BigInt(x);
  }
  return n;
}

function v6Value(a: string): bigint | null {
  if (!/^[0-9a-fA-F:]{2,39}$/.test(a)) return null;
  const halves = a.toLowerCase().split("::");
  if (halves.length > 2) return null;
  const part = (s: string): string[] | null => {
    if (s === "") return [];
    const g = s.split(":");
    return g.every((x) => /^[0-9a-f]{1,4}$/.test(x)) ? g : null;
  };
  const head = part(halves[0] ?? "");
  const tail = halves.length === 2 ? part(halves[1] ?? "") : [];
  if (head === null || tail === null) return null;
  const fill = 8 - head.length - tail.length;
  if ((halves.length === 1 && fill !== 0) || (halves.length === 2 && fill < 1)) return null;
  const groups = [...head, ...new Array<string>(Math.max(fill, 0)).fill("0"), ...tail];
  return groups.reduce((n, g) => (n << 16n) | BigInt(Number.parseInt(g, 16)), 0n);
}

/** A CIDR or a bare host as a network; null when it is neither. */
export function parseNet(text: string): Net | null {
  if (typeof text !== "string") return null;
  const [addr = "", len] = text.split("/");
  const v6 = addr.includes(":");
  const value = v6 ? v6Value(addr) : v4Value(addr);
  const max = v6 ? 128 : 32;
  const bits = len === undefined ? max : /^[0-9]{1,3}$/.test(len) ? Number(len) : -1;
  if (value === null || bits < 0 || bits > max) return null;
  const shift = BigInt(max - bits);
  return { v6, base: (value >> shift) << shift, bits };
}

function contains(net: Net, host: Net): boolean {
  if (net.v6 !== host.v6) return false;
  const max = net.v6 ? 128 : 32;
  const shift = BigInt(max - net.bits);
  return host.base >> shift === net.base >> shift;
}

const within = (host: Net, list: readonly string[]): boolean =>
  list.some((c) => {
    const n = parseNet(c);
    return n !== null && contains(n, host);
  });

// Match the relay's global unicast policy. The verifier uses its own parsed networks and never imports a dialer.
const V4_SPECIAL = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.31.196.0/24",
  "192.52.193.0/24",
  "192.88.99.0/24",
  "192.168.0.0/16",
  "192.175.48.0/24",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/4",
  "240.0.0.0/4",
];
const V6_ALLOCATED = [
  "2001:200::/23",
  "2001:400::/23",
  "2001:600::/23",
  "2001:800::/22",
  "2001:c00::/23",
  "2001:e00::/23",
  "2001:1200::/23",
  "2001:1400::/22",
  "2001:1800::/23",
  "2001:1a00::/23",
  "2001:1c00::/22",
  "2001:2000::/19",
  "2001:4000::/23",
  "2001:4200::/23",
  "2001:4400::/23",
  "2001:4600::/23",
  "2001:4800::/23",
  "2001:4a00::/23",
  "2001:4c00::/23",
  "2001:5000::/20",
  "2001:8000::/19",
  "2001:a000::/20",
  "2001:b000::/20",
  "2003::/18",
  "2400::/12",
  "2410::/12",
  "2600::/12",
  "2610::/23",
  "2620::/23",
  "2630::/12",
  "2800::/12",
  "2a00::/12",
  "2a10::/12",
  "2c00::/12",
];
function isPublic(host: Net) {
  if (!host.v6) return !within(host, V4_SPECIAL);
  // An ISATAP interface identifier embeds an IPv4 destination.
  const iid = (host.base >> 32n) & 0xffffffffn;
  return (
    iid !== 0x00005efen &&
    iid !== 0x02005efen &&
    within(host, V6_ALLOCATED) &&
    !within(host, ["2001:db8::/32", "2620:4f:8000::/48"])
  );
}

/** Why an address may not be blocked or fenced by source, or null. `host` is a canonical /32 or /128. */
export function addressGuard(host: string, ctx: AddressGuardContext): AddressRefusal | null {
  if (canonicalHost(host) === null) throw new RangeError("a guarded address is one canonical host");
  const h = parseNet(host) as Net;
  if (within(h, ctx.own)) return "own_address";
  if (within(h, ctx.keepers)) return "keeper_address";
  const aws = ctx.aws ?? RELEASE_AWS_RANGES;
  if (aws.pinned === null || within(h, h.v6 ? aws.ipv6 : aws.ipv4)) return "aws_address";
  const shared = ctx.shared ?? RELEASE_SHARED_EGRESS;
  if (shared.pinned === null || within(h, h.v6 ? shared.ipv6 : shared.ipv4)) return "shared_address";
  return isPublic(h) ? null : "non_public_address";
}

/** Block sets are on only when `defend.settings` signs `block_sets: true`. */
export function blockSetsOn(settings: Readonly<Record<string, Json>> | null | undefined): boolean {
  return settings?.block_sets === true;
}

/** The session cutoff stays on unless `defend.settings` signs `fence: false`. */
export function fenceOn(settings: Readonly<Record<string, Json>> | null | undefined): boolean {
  return settings?.fence !== false;
}

/** The block set an address belongs in. */
export function blockSetFor(host: string): typeof BLOCK_SET_V4 | typeof BLOCK_SET_V6 {
  const c = canonicalHost(host);
  if (c === null) throw new RangeError("one canonical host");
  return c.endsWith("/128") ? BLOCK_SET_V6 : BLOCK_SET_V4;
}

/** The new list a block or an unblock writes: the set's addresses with this one added or removed, in one order. */
export function blockSetAfter(before: readonly string[], host: string, add: boolean): string[] {
  const out = new Set(before.map(canonicalCidr));
  if (add) out.add(canonicalCidr(host));
  else out.delete(canonicalCidr(host));
  return [...out].sort();
}
