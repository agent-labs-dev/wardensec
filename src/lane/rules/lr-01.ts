import type { CloudTrailClient } from "../../awslite/svc/cloudtrail.js";
import type { EventRequest, EvidenceRecord } from "../../model/index.js";
import type { KeyedHasher } from "../../normalise/handles.js";
import { priorTrails, type TrailProof, trailAttachmentFields, trailRead } from "../../normalise/trail.js";
// LR-01 (critical): trail, detector, recorder or flow-log tamper.

import { requestDirection } from "../../normalise/direction.js";
import { plainRequest } from "../../normalise/events.js";
import type { TrailEvent } from "../event.js";
import { hit, type LaneHit, type LaneReason } from "./lr-shared.js";

const TAMPER: ReadonlyMap<string, { readonly source: string; readonly reason: LaneReason<"LR-01"> }> = new Map([
  ["StopLogging", { source: "cloudtrail.amazonaws.com", reason: "trail_tamper" }],
  ["DeleteTrail", { source: "cloudtrail.amazonaws.com", reason: "trail_tamper" }],
  ["UpdateTrail", { source: "cloudtrail.amazonaws.com", reason: "trail_tamper" }],
  ["PutEventSelectors", { source: "cloudtrail.amazonaws.com", reason: "trail_tamper" }],
  ["DeleteDetector", { source: "guardduty.amazonaws.com", reason: "detector_tamper" }],
  ["UpdateDetector", { source: "guardduty.amazonaws.com", reason: "detector_tamper" }],
  ["DisableSecurityHub", { source: "securityhub.amazonaws.com", reason: "hub_tamper" }],
  ["DeleteFlowLogs", { source: "ec2.amazonaws.com", reason: "flow_log_tamper" }],
  ["DeleteConfigurationRecorder", { source: "config.amazonaws.com", reason: "recorder_tamper" }],
  ["StopConfigurationRecorder", { source: "config.amazonaws.com", reason: "recorder_tamper" }],
]);

export const LR01_NAMES: readonly string[] = Object.freeze([...TAMPER.keys()]);

// Which way the call went, read from its request by the scanner's own table (normalise/direction.ts). Only the plain
// fields are read (switches, states, counts), compared and dropped: nothing an attacker wrote leaves this function.
export interface LaneTrailProof {
  readonly event: TrailEvent;
  readonly request: EventRequest;
  readonly proof: TrailProof;
}

// Only an additive candidate incurs a read. The sealed sweep must predate this
// event and the live owner read must follow it. A gap leaves the critical handoff.
export async function readLaneTrail(
  e: TrailEvent,
  keyed: KeyedHasher,
  baseline: () => Promise<readonly EvidenceRecord[]>,
  client: Pick<CloudTrailClient, "describeTrails" | "getTrailStatus">,
  clock: () => number,
): Promise<LaneTrailProof | undefined> {
  if (
    e.eventName !== "UpdateTrail" ||
    e.eventSource !== "cloudtrail.amazonaws.com" ||
    e.errorCode !== null ||
    !e.eventTime ||
    e.awsRegion !== e.region ||
    e.omitted.length > 0
  )
    return undefined;
  const params = e.requestParameters?.structure();
  const request = trailAttachmentFields(params, keyed);
  if (
    !request["attach.cloudWatchLogsLogGroupArn_h"] ||
    !params ||
    typeof params !== "object" ||
    !("name" in params) ||
    typeof params.name !== "string"
  )
    return undefined;
  const prefix = `arn:aws:cloudtrail:${e.region}:${e.account}:trail/`;
  const arn = params.name.startsWith("arn:") ? params.name : prefix + params.name;
  if (!arn.startsWith(prefix)) return undefined;
  request.trail_h = keyed(arn);
  const reads = priorTrails(await baseline()).filter((t) => t.trail_h === request.trail_h);
  const before = reads[0];
  if (
    reads.length !== 1 ||
    !before ||
    before.cloudWatchLogsLogGroupArn !== null ||
    Date.parse(before.at) >= Date.parse(e.eventTime)
  )
    return undefined;
  const at = clock();
  const trails = await client.describeTrails([arn], false);
  const t = trails[0];
  if (trails.length !== 1 || !t || t.trailArn !== arn) return undefined;
  const status = await client.getTrailStatus(arn);
  const after = trailRead(
    {
      TrailARN: t.trailArn,
      HomeRegion: t.homeRegion,
      Status: { IsLogging: status.isLogging },
      S3BucketName: t.s3BucketName,
      S3KeyPrefix: t.s3KeyPrefix ?? undefined,
      SnsTopicName: t.snsTopicName ?? undefined,
      SnsTopicARN: t.snsTopicArn ?? undefined,
      KmsKeyId: t.kmsKeyId ?? undefined,
      CloudWatchLogsLogGroupArn: t.cloudWatchLogsLogGroupArn,
      CloudWatchLogsRoleArn: t.cloudWatchLogsRoleArn,
      IsMultiRegionTrail: t.isMultiRegionTrail,
      IsOrganizationTrail: t.isOrganizationTrail,
      LogFileValidationEnabled: t.logFileValidationEnabled,
      IncludeGlobalServiceEvents: t.includeGlobalServiceEvents,
    },
    e.account,
    e.region,
    new Date(at).toISOString(),
    keyed,
  );
  return after ? { event: e, request, proof: { before, after, time: e.eventTime } } : undefined;
}

function switchedOnOnly(e: TrailEvent, read?: LaneTrailProof): boolean {
  const request = plainRequest({
    eventSource: e.eventSource,
    eventName: e.eventName,
    requestParameters: e.requestParameters?.structure(),
  });
  const verified = read?.event === e ? read : undefined;
  return (
    requestDirection(
      { event_source: e.eventSource, event_name: e.eventName, request: { ...request, ...verified?.request } },
      verified?.proof,
    ) === "not_cut"
  );
}

// A call that only switched a trail setting or the detector on hands nothing off, refused or not; one that cuts, or
// whose request does not say which way it went (its parameters omitted, a destination named), is handed off as tamper,
// refused or not.
export function lr01(e: TrailEvent, read?: LaneTrailProof): readonly LaneHit[] {
  const t = TAMPER.get(e.eventName);
  if (t === undefined || t.source !== e.eventSource) return [];
  if (switchedOnOnly(e, read)) return [];
  return [hit("LR-01", "critical", e, e.errorCode === null ? t.reason : "logging_change_refused")];
}
