import { effectiveCacheTtlSeconds, expectedParentZoneForRemoval } from "../../install/dns-cut.js";
import {
  askAuthoritative,
  type DnsAnswer,
  type DnsEnv,
  normaliseName,
  parentZone,
  systemDnsEnv,
} from "../../launch/dns.js";

export { effectiveCacheTtlSeconds, expectedParentZoneForRemoval };

const hostedZoneName = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function negativeFromParent(answer: DnsAnswer, parent: string): boolean {
  return (
    answer.authoritative &&
    (answer.rcode === "NXDOMAIN" || answer.rcode === "NOERROR") &&
    answer.answers.length === 0 &&
    answer.authority.length === 1 &&
    answer.authority[0]?.type === "SOA" &&
    answer.authority[0]?.name === parent
  );
}

export type DelegationRead =
  | { readonly state: "withdrawn" }
  | { readonly state: "still_delegated"; readonly ttl: number }
  | { readonly state: "unread_dns" };

/** Recursive DNS locates the parent servers. Only their direct answers establish the delegation state. */
export async function delegationWithdrawn(
  zone: string,
  env: DnsEnv = systemDnsEnv(),
  cut?: Parameters<typeof expectedParentZoneForRemoval>[1],
): Promise<DelegationRead> {
  if (env.via === "https" || !hostedZoneName.test(zone) || zone.length > 253) return { state: "unread_dns" };
  try {
    const expectedParent = expectedParentZoneForRemoval(zone, cut);
    const parent = await parentZone(env, zone, true);
    if (!parent?.nameServers.length || (expectedParent !== null && parent.zone !== expectedParent))
      return { state: "unread_dns" };
    const parentReads = await askAuthoritative(env, parent.nameServers, zone, "NS");
    const positiveTtls = parentReads.flatMap(({ answer }) =>
      answer.rcode === "NOERROR"
        ? [...(answer.authoritative ? answer.answers : []), ...answer.authority]
            .filter((record) => record.name === zone && record.type === "NS")
            .map(({ ttl }) => ttl)
        : [],
    );
    if (positiveTtls.length > 0) return { state: "still_delegated", ttl: Math.max(...positiveTtls) };
    return {
      state: parentReads.every(({ answer }) => negativeFromParent(answer, parent.zone)) ? "withdrawn" : "unread_dns",
    };
  } catch {
    return { state: "unread_dns" };
  }
}

export function delegationRecords(zone: string, servers: readonly string[]): string | null {
  if (!hostedZoneName.test(zone) || zone.length > 253) return null;
  const names = [...new Set(servers.map(normaliseName))];
  if (names.length !== 4 || names.some((name) => !hostedZoneName.test(name) || name.length > 253)) return null;
  return names.map((name) => `${zone}. NS ${name}.`).join(", ");
}
