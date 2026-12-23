import { z } from "zod";
import { parentDelegationTtl } from "../launch/delegation-ttl.js";
import { normaliseName } from "../launch/dns.js";
import { AwsCallError, type AwsCaller } from "./aws-call.js";
import { STACK_NAMES } from "./contract.js";
import { DELEGATION_TTL_SECONDS, hostedZoneId, listDnsRecords, sameDnsRecord } from "./dns-records.js";
import { type RemovalScope, type RemovalTargets, removalRegion } from "./removal-target.js";
import { readRemovalStack, removalResources } from "./stack-removal.js";

const NAME = /^_[a-z0-9]{1,64}\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,126}$/i;
const VALUE = /^_[a-z0-9]{1,64}\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)?acm-validations\.aws\.$/i;
const ZONE = /^Z[A-Z0-9]{1,32}$/;

const ValidationRecord = z.object({
  name: z.string().max(254).regex(NAME),
  type: z.literal("CNAME"),
  zone: z.string().regex(ZONE),
  value: z.string().regex(VALUE),
});
export const ValidationSnapshot = z
  .object({
    owned: z.boolean(),
    records: z.tuple([ValidationRecord, ValidationRecord]),
  })
  .refine(({ records: [a, b] }) => a.zone === b.zone && a.name.toLowerCase() !== b.name.toLowerCase());
export type ValidationSnapshot = z.infer<typeof ValidationSnapshot>;

export const VALIDATION_TTL_SECONDS = 300;
export function validationDnsRecord(record: ValidationSnapshot["records"][number]) {
  return {
    Name: record.name,
    Type: record.type,
    TTL: VALIDATION_TTL_SECONDS,
    ResourceRecords: [{ Value: record.value }],
  };
}

const Certificate = z.object({
  Certificate: z.object({
    CertificateArn: z.string(),
    DomainValidationOptions: z.array(
      z.object({ ResourceRecord: z.object({ Name: z.string(), Type: z.string(), Value: z.string() }) }),
    ),
  }),
});

async function ownZone(aws: AwsCaller, scope: RemovalScope, targets: RemovalTargets) {
  for (const [name, logical, parameter] of [
    [STACK_NAMES.base, "PublicZone", "PublicZoneName"],
    [STACK_NAMES.address, "Zone", "WhereDnsLives"],
  ] as const) {
    const id = targets[name];
    if (!id) continue;
    const stack = await readRemovalStack(aws, scope, name, id);
    const value = stack?.Parameters?.find((entry) => entry.ParameterKey === parameter)?.ParameterValue;
    if (!value || (parameter === "WhereDnsLives" && value !== "elsewhere")) continue;
    const rows = await removalResources(aws, scope, id);
    const matches = rows.StackResourceSummaries?.filter(
      (r) => r.LogicalResourceId === logical && r.ResourceType === "AWS::Route53::HostedZone",
    );
    const physical = matches?.length === 1 ? hostedZoneId(matches[0]?.PhysicalResourceId ?? "") : "";
    if (ZONE.test(physical)) return physical;
  }
  return null;
}

/** Capture the certificate and its zone from the exact stacks before deleting the certificate. */
export async function readValidationRecords(
  aws: AwsCaller,
  scope: RemovalScope,
  targets: RemovalTargets,
): Promise<ValidationSnapshot | null> {
  const edge = targets[STACK_NAMES.edge];
  if (!edge) return null;
  const stack = await readRemovalStack(aws, scope, STACK_NAMES.edge, edge);
  const zone = stack?.Parameters?.find((p) => p.ParameterKey === "ZoneId")?.ParameterValue;
  if (!zone || !ZONE.test(zone)) return null;
  const rows = await removalResources(aws, scope, edge);
  const certs = rows.StackResourceSummaries?.filter(
    (r) => r.LogicalResourceId === "Certificate" && r.ResourceType === "AWS::CertificateManager::Certificate",
  );
  const cert = certs?.length === 1 ? certs[0]?.PhysicalResourceId : undefined;
  if (!cert) return null;
  const out = await aws.call("acm", "DescribeCertificate", { CertificateArn: cert }, Certificate, {
    region: removalRegion(STACK_NAMES.edge, scope.region),
  });
  if (out.Certificate.CertificateArn !== cert) return null;
  const records = out.Certificate.DomainValidationOptions.map(({ ResourceRecord: r }) => ({
    name: r.Name.endsWith(".") ? r.Name : `${r.Name}.`,
    type: r.Type,
    value: r.Value.endsWith(".") ? r.Value : `${r.Value}.`,
    zone,
  })).sort((a, b) => a.name.localeCompare(b.name));
  const parsed = ValidationSnapshot.safeParse({
    owned: zone === (await ownZone(aws, scope, targets).catch(() => null)),
    records,
  });
  return parsed.success ? parsed.data : null;
}

export async function validationSurvivors(aws: AwsCaller, snapshot: ValidationSnapshot) {
  if (!snapshot.owned) return snapshot.records;
  try {
    const live = await listDnsRecords(aws, snapshot.records[0].zone);
    return snapshot.records.filter((r) => live.some((item) => sameDnsRecord(item, validationDnsRecord(r))));
  } catch (error) {
    return error instanceof AwsCallError && error.code === "NoSuchHostedZone" ? [] : snapshot.records;
  }
}

export async function removalDelegationNotice(
  aws: AwsCaller,
  scope: RemovalScope,
  targets: RemovalTargets,
  now: number,
  recordTtl?: (zone: string, ttl: number) => void,
): Promise<string[]> {
  const zone = await ownZone(aws, scope, targets);
  if (zone === null) return [];
  const rows = await listDnsRecords(aws, zone);
  const apex = rows.find((r) => r.Type === "SOA")?.Name;
  if (!apex) return [];
  const apexTtl = rows.find((r) => r.Type === "NS" && r.Name === apex)?.TTL;
  const parentTtl = await parentDelegationTtl(normaliseName(apex)).catch(() => null);
  if (parentTtl !== null) recordTtl?.(zone, parentTtl);
  const ttl = Math.max(apexTtl ?? 0, parentTtl ?? 0);
  if (ttl <= DELEGATION_TTL_SECONDS) return [];
  return [
    `At ${new Date(now).toISOString()}, the longest observed NS TTL for ${apex} was ${ttl} seconds. Keep the zone for at least that long after withdrawing the parent delegation.`,
  ];
}
