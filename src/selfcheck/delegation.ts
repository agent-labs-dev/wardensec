import { Resolver } from "node:dns/promises";
import { isPublicAddress } from "../egress/proxy.js";
import { type DnsAnswer, type DnsClient, type DnsRecord, normaliseName, udpDnsClient } from "../launch/dns.js";
import { sameNameServerSet } from "../model/hostnames.js";

export const EDGE_READ_TIMEOUT_MS = 3_000;
const PARENT_TIMEOUT_MS = 2_000;

export type DelegationRead =
  | { status: "answered"; servers: string[] }
  | { status: "nxdomain" }
  | { status: "nodata"; served_by: string[] }
  | { status: "recursive_match" }
  | { status: "unresolved" };

export type DelegationLookup = (zone: string, expected: readonly string[]) => Promise<DelegationRead>;

export interface DelegationDns extends DnsClient {
  resolveNs(name: string, signal: AbortSignal): Promise<string[]>;
  resolve4(name: string, signal: AbortSignal): Promise<string[]>;
}

const unread = { status: "unresolved" } as const;

async function findZone(dns: DelegationDns, zone: string, signal: AbortSignal, start: "parent" | "zone") {
  const labels = zone.split(".");
  for (let offset = start === "parent" ? 1 : 0; offset < labels.length; offset++) {
    signal.throwIfAborted();
    const name = labels.slice(offset).join(".");
    try {
      const servers = await dns.resolveNs(`${name}.`, signal);
      if (servers.length > 0) return { name, servers: [...new Set(servers.map(normaliseName))] };
    } catch (e) {
      const code = (e as NodeJS.ErrnoException | null)?.code;
      if (code !== "ENODATA" && !(code === "ENOTFOUND" && start === "parent")) throw e;
    }
  }
  return null;
}

type Parent = NonNullable<Awaited<ReturnType<typeof findZone>>>;
type Verdict = Extract<DelegationRead, { status: "answered" | "nxdomain" | "nodata" }>;

function parentVerdict(answer: DnsAnswer, zone: string, parent: Parent): Verdict | null {
  // A child apex can answer authoritatively even from a server shared with its parent. Only a parent-side referral
  // proves a delegation; negative answers must carry the parent zone's own SOA.
  const referral = answer.authority.filter((r) => r.type === "NS" && r.name === zone);
  if (answer.rcode === "NOERROR" && !answer.authoritative && answer.answers.length === 0 && referral.length > 0)
    return { status: "answered", servers: referral.map((r) => r.data) };
  const parentSoa = (r: DnsRecord) => r.type === "SOA" && r.name === parent.name;
  if (!answer.authoritative || answer.answers.length !== 0 || !answer.authority.some(parentSoa)) return null;
  if (answer.rcode === "NXDOMAIN") return { status: "nxdomain" };
  if (answer.rcode === "NOERROR") return { status: "nodata", served_by: parent.servers };
  return null;
}

export async function readDelegation(dns: DelegationDns, name: string, signal: AbortSignal): Promise<DelegationRead> {
  const zone = normaliseName(name);
  try {
    // Recursive DNS discovers the parent and its server addresses for the non-recursive query.
    const parent = await findZone(dns, zone, signal, "parent");
    if (parent === null || parent.servers.length > 16) return unread;
    const replies = await Promise.allSettled(
      parent.servers.map(async (server) => {
        signal.throwIfAborted();
        const host = (await dns.resolve4(`${server}.`, signal)).find(isPublicAddress);
        if (host === undefined || signal.aborted) return null;
        const answer = await dns.query(zone, "NS", { host }, { recursive: false, signal });
        return parentVerdict(answer, zone, parent);
      }),
    );
    const verdicts = replies.flatMap((r) => (r.status === "fulfilled" && r.value !== null ? [r.value] : []));
    const first = verdicts[0];
    if (first === undefined) return unread;
    return verdicts.every(
      (v) =>
        v.status === first.status &&
        (v.status !== "answered" || (first.status === "answered" && sameNameServerSet(v.servers, first.servers))),
    )
      ? first
      : unread;
  } catch {
    return unread;
  }
}

export async function checkDelegation(
  dns: DelegationDns,
  zone: string,
  expected: readonly string[],
  signal: AbortSignal,
): Promise<DelegationRead> {
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(EDGE_READ_TIMEOUT_MS)]);
  const parentDeadline = AbortSignal.any([deadline, AbortSignal.timeout(PARENT_TIMEOUT_MS)]);
  const direct = await readDelegation(dns, zone, parentDeadline);
  if (deadline.aborted) return unread;
  if (direct.status !== "unresolved") return direct;
  try {
    // A resolver may still cache NXDOMAIN from before delegation. Only positive NS answers are evidence.
    const resolved = await findZone(dns, normaliseName(zone), deadline, "zone");
    if (resolved === null || deadline.aborted) return unread;
    const { servers } = resolved;
    return sameNameServerSet(servers, expected) ? { status: "recursive_match" } : { status: "answered", servers };
  } catch {
    return unread;
  }
}

async function resolve(signal: AbortSignal, query: (resolver: Resolver) => Promise<string[]>): Promise<string[]> {
  signal.throwIfAborted();
  const resolver = new Resolver({ timeout: EDGE_READ_TIMEOUT_MS, tries: 1 });
  const cancel = () => resolver.cancel();
  signal.addEventListener("abort", cancel, { once: true });
  try {
    return await query(resolver);
  } finally {
    signal.removeEventListener("abort", cancel);
  }
}

export function parentDelegationLookup(signal: AbortSignal): DelegationLookup {
  const dns: DelegationDns = {
    ...udpDnsClient(),
    resolveNs: (name, signal) => resolve(signal, (resolver) => resolver.resolveNs(name)),
    resolve4: (name, signal) => resolve(signal, (resolver) => resolver.resolve4(name)),
  };
  return (zone, expected) => checkDelegation(dns, zone, expected, signal);
}
