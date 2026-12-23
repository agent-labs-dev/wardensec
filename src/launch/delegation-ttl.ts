import { askAuthoritative, type DnsEnv, parentZone, publicDnsEnv } from "./dns.js";

const ZONE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** A parent referral's configured TTL, as opposed to the remaining TTL in a resolver's cache. */
export async function parentDelegationTtl(zone: string, env: DnsEnv = publicDnsEnv()): Promise<number | null> {
  if (env.via === "https" || !ZONE.test(zone) || zone.length > 253) return null;
  const parent = await parentZone(env, zone);
  if (parent === null) return null;
  const ttl = (await askAuthoritative(env, parent.nameServers, zone, "NS")).flatMap(({ answer }) =>
    answer.rcode === "NOERROR"
      ? [...answer.answers, ...answer.authority].filter((r) => r.name === zone && r.type === "NS").map((r) => r.ttl)
      : [],
  );
  return ttl.length ? Math.max(...ttl) : null;
}
