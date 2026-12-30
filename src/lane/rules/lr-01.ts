import type { Json } from "../../authority/kernel/strictjson.js";
import type { CloudTrailClient } from "../../awslite/svc/cloudtrail.js";
import { type EventKey, type EventRequest, type EvidenceRecord, eventKey } from "../../model/index.js";
import type { KeyedHasher } from "../../normalise/handles.js";
import { priorTrails, type TrailProof, trailAttachmentFields, trailRead } from "../../normalise/trail.js";
// LR-01 (critical): trail, cluster audit log, detector, finding feed, recorder or flow-log tamper.

import { type CutDirection, requestDirection } from "../../normalise/direction.js";
import { plainRequest } from "../../normalise/events.js";
import type { TrailEvent } from "../event.js";
import { attested, hit, type InstallDeploy, type LaneHit, type LaneReason } from "./lr-shared.js";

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

/** The names handed off unless the call only switched things on. The priority queue carries every one. */
export const LR01_NAMES: readonly string[] = Object.freeze([...TAMPER.keys()]);

// Calls that ordinary administration makes too, so they are handed off only when the request itself says something was
// cut. Left out are the calls an analyst makes all day (archiving, suppressing or re-rating single findings).
const cuts = (
  service: string,
  reason: LaneReason<"LR-01">,
  names: readonly string[],
): [EventKey, LaneReason<"LR-01">][] => names.map((n) => [eventKey(`${service}.amazonaws.com`, n), reason]);
const CUT_ONLY: ReadonlyMap<EventKey, LaneReason<"LR-01">> = new Map([
  ...cuts("cloudtrail", "trail_tamper", ["PutInsightSelectors"]),
  ...cuts("eks", "trail_tamper", ["UpdateClusterConfig"]),
  ...cuts("guardduty", "detector_tamper", [
    "UpdateDetectorFeatures",
    "UpdateMemberDetectors",
    "CreateFilter",
    "UpdateFilter",
    "CreateIPSet",
    "UpdateIPSet",
    "DeleteThreatIntelSet",
    "DeletePublishingDestination",
    "DisassociateFromAdministratorAccount",
    "DisassociateMembers",
    "DeleteMembers",
    "StopMonitoringMembers",
    "UpdateOrganizationConfiguration",
    "DisableOrganizationAdminAccount",
  ]),
  ...cuts("inspector2", "detector_tamper", ["Disable", "DisableDelegatedAdminAccount"]),
  ...cuts("access-analyzer", "detector_tamper", ["DeleteAnalyzer"]),
  ...cuts("config", "recorder_tamper", ["DeleteDeliveryChannel"]),
  ...cuts("securityhub", "hub_tamper", [
    "BatchDisableStandards",
    "DisableImportFindingsForProduct",
    "DeleteFindingAggregator",
  ]),
]);

/** The calls handed off only on a definite cut, as `<source>|<name>`. They ride the ordinary queue. */
export const LR01_CUT_KEYS: readonly EventKey[] = Object.freeze([...CUT_ONLY.keys()]);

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

function directionOf(e: TrailEvent, read?: LaneTrailProof): CutDirection | undefined {
  const request = plainRequest({
    eventSource: e.eventSource,
    eventName: e.eventName,
    requestParameters: e.requestParameters?.structure(),
  });
  const verified = read?.event === e ? read : undefined;
  return requestDirection(
    { event_source: e.eventSource, event_name: e.eventName, request: { ...request, ...verified?.request } },
    verified?.proof,
  );
}

const isObj = (v: Json | undefined): v is { readonly [k: string]: Json } =>
  v !== undefined && v !== null && typeof v === "object" && !Array.isArray(v);

// Whether a cluster update names the audit log among the types it switches off. Tools that manage a cluster send every
// type each time, the unwanted ones as off, so an entry switched off is a cut only when the audit log is in it.
function auditLogOff(e: TrailEvent): boolean {
  const entries = e.requestParameters?.structure("logging", "clusterLogging");
  return (
    Array.isArray(entries) &&
    entries.some(
      (x: Json) =>
        isObj(x) &&
        (x.enabled === false || x.enabled === "false") &&
        Array.isArray(x.types) &&
        x.types.includes("audit"),
    )
  );
}

// The install's own optional analyzer, deleted by CloudFormation as the install's deploy role: the option turned off, or
// the uninstall. Anyone else deleting it, or that role deleting another, is judged.
function ownAnalyzer(e: TrailEvent, d: InstallDeploy | undefined): boolean {
  return (
    d !== undefined &&
    e.eventSource === "access-analyzer.amazonaws.com" &&
    e.eventName === "DeleteAnalyzer" &&
    e.account === d.account &&
    e.requestParameters?.structure("analyzerName") === "wardensec-unused-access" &&
    attested(e, d)
  );
}

function tamperOf(e: TrailEvent, read?: LaneTrailProof): LaneReason<"LR-01"> | undefined {
  const t = TAMPER.get(e.eventName);
  if (t?.source === e.eventSource) return directionOf(e, read) === "not_cut" ? undefined : t.reason;
  const reason = CUT_ONLY.get(eventKey(e.eventSource, e.eventName));
  if (reason === undefined || directionOf(e) !== "cut") return undefined;
  return e.eventSource === "eks.amazonaws.com" && !auditLogOff(e) ? undefined : reason;
}

// A call that only switched a trail setting or the detector on hands nothing off, refused or not; one that cuts, or
// whose request does not say which way it went (its parameters omitted, a destination named), is handed off as tamper,
// refused or not. The wider set (CUT_ONLY) is handed off only when the request says it cut.
export function lr01(e: TrailEvent, read?: LaneTrailProof, install?: InstallDeploy): readonly LaneHit[] {
  if (ownAnalyzer(e, install)) return [];
  const reason = tamperOf(e, read);
  if (reason === undefined) return [];
  return [hit("LR-01", "critical", e, e.errorCode === null ? reason : "logging_change_refused")];
}
