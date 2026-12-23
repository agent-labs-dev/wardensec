import { parseNet } from "../src/verifier/actions/ipset.js";

// The shared-address list generator (slice, wiring audit 2): turns the copies of public lists the release job fetched
// into the four categories of src/verifier/data/shared-egress.json, the addresses many people share that Defend's
// shared_address guard never blocks or fences.

export const SHARED_CATEGORIES = ["anonymity_exits", "consumer_vpn", "private_relay", "mobile_cgnat"] as const;
export type SharedCategory = (typeof SHARED_CATEGORIES)[number];

/** RFC 6598 shared address space, the carrier-grade NAT block every carrier may use. */
export const CGNAT_SHARED_SPACE = "100.64.0.0/10";

export class SharedEgressError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SharedEgressError";
  }
}

type Range = { lo: bigint; hi: bigint };

const width = (v6: boolean) => (v6 ? 128 : 32);

function rangeOf(text: string): { v6: boolean; r: Range } | null {
  const n = parseNet(text.includes("/") ? text : `${text}/${text.includes(":") ? 128 : 32}`);
  if (n === null) return null;
  const host = BigInt(width(n.v6) - n.bits);
  const lo = (n.base >> host) << host;
  return { v6: n.v6, r: { lo, hi: lo + (1n << host) - 1n } };
}

/** Merge overlapping and touching ranges. */
function merge(rs: Range[]): Range[] {
  const sorted = [...rs].sort((a, b) => (a.lo < b.lo ? -1 : a.lo > b.lo ? 1 : 0));
  const out: Range[] = [];
  for (const r of sorted) {
    const last = out[out.length - 1];
    if (last !== undefined && r.lo <= last.hi + 1n) {
      if (r.hi > last.hi) last.hi = r.hi;
    } else out.push({ ...r });
  }
  return out;
}

function ipText(v: bigint, v6: boolean): string {
  if (!v6) return [24n, 16n, 8n, 0n].map((k) => String((v >> k) & 255n)).join(".");
  const g = Array.from({ length: 8 }, (_, i) => Number((v >> BigInt(112 - 16 * i)) & 0xffffn));
  let best = -1;
  let len = 1;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > len) {
      best = i;
      len = j - i;
    }
    i = j;
  }
  const hex = (xs: number[]) => xs.map((x) => x.toString(16)).join(":");
  return best < 0 ? hex(g) : `${hex(g.slice(0, best))}::${hex(g.slice(best + len))}`;
}

/** The fewest CIDRs covering one range exactly. */
function cidrs(r: Range, v6: boolean): string[] {
  const out: string[] = [];
  const w = width(v6);
  let lo = r.lo;
  while (lo <= r.hi) {
    let size = 0;
    while (size < w && (lo & ((1n << BigInt(size + 1)) - 1n)) === 0n && lo + (1n << BigInt(size + 1)) - 1n <= r.hi) {
      size++;
    }
    out.push(`${ipText(lo, v6)}/${w - size}`);
    lo += 1n << BigInt(size);
  }
  return out;
}

const byteOrder = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** Every address of one list, merged and canonical, IPv4 and IPv6 apart. Refuses the list on its first bad line. */
export function parseAddressList(text: string, what: string): { ipv4: string[]; ipv6: string[] } {
  const v4: Range[] = [];
  const v6: Range[] = [];
  const lines = text.split(/\r?\n/);
  for (const [i, raw] of lines.entries()) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const field = (line.split(",")[0] as string).trim();
    const got = rangeOf(field);
    if (got === null) throw new SharedEgressError(`${what}: line ${i + 1} is not an address or CIDR`);
    (got.v6 ? v6 : v4).push(got.r);
  }
  return {
    ipv4: merge(v4)
      .flatMap((r) => cidrs(r, false))
      .sort(byteOrder),
    ipv6: merge(v6)
      .flatMap((r) => cidrs(r, true))
      .sort(byteOrder),
  };
}

export interface SharedSources {
  anonymity_exits: string;
  consumer_vpn: string;
  private_relay: string;
  /** Carrier ranges beyond RFC 6598; RFC 6598's block is always listed. */
  mobile_cgnat?: string;
}

export const SHARED_DESCRIPTION =
  "Addresses many people share, pinned by the release (tools/check-ip-ranges.ts --shared): anonymity network exits, consumer VPN and relay egress, major mobile carrier-grade NAT ranges. Until a release pins them, pinned is null and the shared_address guard refuses every address.";

/** The shared-egress.json body for these lists, pinned on `pinned` (YYYY-MM-DD). A source with no address is refused. */
export function sharedEgressFrom(pinned: string, s: SharedSources): Record<string, unknown> {
  if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(pinned)) throw new SharedEgressError("pinned is a date, YYYY-MM-DD");
  const text: Record<SharedCategory, string> = {
    anonymity_exits: s.anonymity_exits,
    consumer_vpn: s.consumer_vpn,
    private_relay: s.private_relay,
    mobile_cgnat: `${CGNAT_SHARED_SPACE}\n${s.mobile_cgnat ?? ""}`,
  };
  const ranges = SHARED_CATEGORIES.map((name) => {
    const l = parseAddressList(text[name], name);
    if (l.ipv4.length + l.ipv6.length === 0) throw new SharedEgressError(`${name}: the list names no address`);
    return { name, ipv4: l.ipv4, ipv6: l.ipv6 };
  });
  return { description: SHARED_DESCRIPTION, pinned, ranges };
}
