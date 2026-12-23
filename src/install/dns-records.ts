import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import { type AwsCaller, callAllListed } from "./aws-call.js";

export const DELEGATION_TTL_SECONDS = 300;

export const DnsRecord = z.looseObject({
  Name: z.string(),
  Type: z.string(),
  TTL: z.number().int().nonnegative().optional(),
  ResourceRecords: z.array(z.looseObject({ Value: z.string() })).optional(),
});

const Records = z.object({
  ResourceRecordSets: z.array(DnsRecord),
  IsTruncated: z.boolean(),
  NextRecordName: z.string().optional(),
  NextRecordType: z.string().optional(),
  NextRecordIdentifier: z.string().optional(),
});

export const listDnsRecords = (aws: AwsCaller, zone: string) =>
  callAllListed(aws, "route53", "ListResourceRecordSets", { HostedZoneId: zone }, Records, "ResourceRecordSets").then(
    (result) => result.ResourceRecordSets,
  );

export type DnsRecordSet = Awaited<ReturnType<typeof listDnsRecords>>[number];

export const dnsRecordName = (name: string) => name.toLowerCase().replace(/\.$/, "");

export function sameMembers<T>(first: readonly T[], second: readonly T[], equal: (a: T, b: T) => boolean): boolean {
  if (first.length !== second.length) return false;
  const remaining = [...second];
  return first.every((a) => {
    const index = remaining.findIndex((b) => equal(a, b));
    if (index < 0) return false;
    remaining.splice(index, 1);
    return true;
  });
}

export function sameDnsRecord(first: DnsRecordSet, second: DnsRecordSet): boolean {
  const { Name, ResourceRecords: left, ...attributes } = first;
  const { Name: otherName, ResourceRecords: right, ...other } = second;
  if (dnsRecordName(Name) !== dnsRecordName(otherName) || !isDeepStrictEqual(attributes, other)) return false;
  if (!left || !right) return left === right;
  const nameValues = first.Type === "NS" || first.Type === "CNAME";
  return sameMembers(left, right, (a, b) =>
    nameValues
      ? isDeepStrictEqual({ ...a, Value: dnsRecordName(a.Value) }, { ...b, Value: dnsRecordName(b.Value) })
      : isDeepStrictEqual(a, b),
  );
}

export const hostedZoneId = (id: string) => id.replace(/^\/hostedzone\//, "");

export const DnsChangeId = z
  .string()
  .max(128)
  .regex(/^(?:\/change\/)?[A-Z0-9]+$/);
export class DnsChangeUnverified extends Error {}

export const MAX_DNS_WAIT_MS = 20 * 60_000;
export const propagationWaitMs = (...ttls: number[]) => Math.min(MAX_DNS_WAIT_MS, (Math.max(...ttls) + 30) * 1000);

export function negativeCacheTtl(soa: Pick<DnsRecordSet, "TTL" | "ResourceRecords"> | undefined) {
  const fields = soa?.ResourceRecords?.[0]?.Value.trim().split(/\s+/);
  if (soa?.TTL === undefined || fields?.length !== 7 || !/^\d+$/.test(fields[6] ?? "")) return null;
  return Math.min(soa.TTL, Number(fields[6]));
}
