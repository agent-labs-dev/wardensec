import { z } from "zod";
import { type EventRequest, type EvidenceRecord, IsoDateTime, KeyedHash } from "../model/index.js";
import type { KeyedHasher } from "./handles.js";

const DESTINATIONS = {
  s3BucketName: "S3BucketName",
  s3KeyPrefix: "S3KeyPrefix",
  snsTopicName: "SnsTopicName",
  kmsKeyId: "KmsKeyId",
  cloudWatchLogsLogGroupArn: "CloudWatchLogsLogGroupArn",
  cloudWatchLogsRoleArn: "CloudWatchLogsRoleArn",
} as const;
const SWITCHES = {
  isMultiRegionTrail: "IsMultiRegionTrail",
  enableLogFileValidation: "LogFileValidationEnabled",
  includeGlobalServiceEvents: "IncludeGlobalServiceEvents",
  isOrganizationTrail: "IsOrganizationTrail",
} as const;
const GROUP = "cloudWatchLogsLogGroupArn";
const ROLE = "cloudWatchLogsRoleArn";

export const TrailRead = z.strictObject({
  trail_h: KeyedHash,
  at: IsoDateTime,
  s3BucketName: KeyedHash,
  s3KeyPrefix: KeyedHash.nullable(),
  snsTopicName: KeyedHash.nullable(),
  snsTopicArn: KeyedHash.nullable(),
  kmsKeyId: KeyedHash.nullable(),
  cloudWatchLogsLogGroupArn: KeyedHash.nullable(),
  cloudWatchLogsRoleArn: KeyedHash.nullable(),
  isMultiRegionTrail: z.boolean(),
  enableLogFileValidation: z.boolean(),
  includeGlobalServiceEvents: z.boolean(),
  isOrganizationTrail: z.boolean(),
});
export type TrailRead = z.infer<typeof TrailRead>;

// Only the owner's home-Region read with a positive logging status can witness delivery.
// Explicit nulls distinguish an absent optional destination from an older, partial projection.
export function trailRead(
  raw: Record<string, unknown>,
  account: string,
  region: string,
  at: string,
  keyed: KeyedHasher,
): TrailRead | undefined {
  const status = raw.Status;
  if (
    typeof raw.TrailARN !== "string" ||
    !raw.TrailARN.startsWith(`arn:aws:cloudtrail:${region}:${account}:trail/`) ||
    raw.HomeRegion !== region ||
    !status ||
    typeof status !== "object" ||
    !("IsLogging" in status) ||
    status.IsLogging !== true
  )
    return undefined;
  const row: Record<string, unknown> = { trail_h: keyed(raw.TrailARN), at };
  for (const [name, key] of Object.entries({ ...DESTINATIONS, snsTopicArn: "SnsTopicARN" })) {
    const v = raw[key];
    if (v !== undefined && (typeof v !== "string" || !v)) return undefined;
    row[name] = v === undefined ? null : keyed(v);
  }
  for (const [name, key] of Object.entries(SWITCHES)) row[name] = raw[key];
  return TrailRead.safeParse(row).data;
}

export function priorTrails(records: Iterable<EvidenceRecord>): TrailRead[] {
  const out: TrailRead[] = [];
  for (const r of records) {
    if (r.kind !== "cloudtrail.trail") continue;
    const read = TrailRead.safeParse(r.volatile.delivery).data;
    if (read && read.trail_h === r.resource.stable_id_h && read.at === r.observed_at) out.push(read);
  }
  return out;
}

// Project only complete, strictly additive requests. A named empty destination,
// disabled switch, unknown option or malformed value never enters this proof.
export function trailAttachmentFields(params: unknown, keyed: KeyedHasher): EventRequest {
  if (!params || typeof params !== "object" || Array.isArray(params)) return {};
  const p = params as Record<string, unknown>;
  if (typeof p.name !== "string" || !p.name || !p[GROUP] || !p[ROLE]) return {};
  const facts: EventRequest = {};
  for (const [key, value] of Object.entries(p)) {
    if (key === "name") continue;
    if (Object.hasOwn(DESTINATIONS, key) && typeof value === "string" && value.length > 0)
      facts[`attach.${key}_h`] = keyed(value);
    else if (Object.hasOwn(SWITCHES, key) && value === true) facts[`attach.${key}`] = true;
    else return {};
  }
  return facts;
}

export interface TrailProof {
  before: TrailRead;
  after: TrailRead;
  time: string;
}
export function firstTrailStream(request: EventRequest, proof: TrailProof): boolean {
  const { before, after, time } = proof;
  if (
    !(Date.parse(before.at) < Date.parse(time) && Date.parse(time) < Date.parse(after.at)) ||
    request.trail_h !== before.trail_h ||
    after.trail_h !== before.trail_h ||
    before[GROUP] !== null ||
    before[ROLE] !== null ||
    !after[GROUP] ||
    !after[ROLE] ||
    before.snsTopicArn !== after.snsTopicArn
  )
    return false;
  for (const key of Object.keys(DESTINATIONS) as (keyof typeof DESTINATIONS)[]) {
    const sent = request[`attach.${key}_h`];
    if (key === GROUP || key === ROLE) {
      if (sent !== after[key]) return false;
    } else if (before[key] !== after[key] || (sent !== undefined && sent !== after[key])) return false;
  }
  for (const key of Object.keys(SWITCHES) as (keyof typeof SWITCHES)[]) {
    if (before[key] !== after[key] || (request[`attach.${key}`] === true && !after[key])) return false;
  }
  return true;
}
