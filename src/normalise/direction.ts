import { type EventKey, type EventRecord, eventKey } from "../model/event.js";
import { DIRECTION_FIELDS } from "./events.js";
import { firstTrailStream, type TrailProof } from "./trail.js";

// Which way a tamper or alert-cut call moved what records or alerts, read from the call's own request fields alone.
//   cut:        it stopped, deleted, disabled, narrowed or slowed a recorder, a trail, a detector, a finding feed or an
//               alarm, or did so in part (a call that switches one thing on and another off is a cut).
//   not_cut:    it only created, started, enabled or widened one, or touched nothing that records or alerts.
//   unresolved: the call's fields do not say which way it went.
// The rules (V-002, V-024) title and rate a call by it, the lane's critical rule hands a call off by it, and the case
// checks (intel/check/cut.ts) read it, with what the store holds of the state before the call where a name needs that.
export type CutDirection = "cut" | "not_cut" | "unresolved";

export type DirectedCall = Pick<EventRecord, "event_source" | "event_name" | "request">;
type Reader = (e: DirectedCall) => CutDirection;

const bool = (e: DirectedCall, k: string): boolean | undefined => {
  const v = e.request[k];
  return typeof v === "boolean" ? v : undefined;
};
const num = (e: DirectedCall, k: string): number | undefined => {
  const v = e.request[k];
  return typeof v === "number" ? v : undefined;
};
const str = (e: DirectedCall, k: string): string | undefined => {
  const v = e.request[k];
  return typeof v === "string" ? v : undefined;
};
// Whether the call was normalised with every field these readers need: a call stored before they were carried may have
// changed what it does not name.
const whole = (e: DirectedCall): boolean => e.request[DIRECTION_FIELDS] === true;

const cut: Reader = () => "cut";
const notCut: Reader = () => "not_cut";

// A list of settings, each switched on or off: "off" when any element is switched off, "on" when every element is
// carried and switched on, "open" when an element's state is not carried, "none" when the call names no list.
type ListState = "on" | "off" | "open" | "none";
function listState(e: DirectedCall, count: string, stated: string, on: string): ListState {
  const n = num(e, count);
  const s = num(e, stated) ?? 0;
  const o = num(e, on) ?? 0;
  if (s > o) return "off";
  if (n === undefined || n === 0) return "none";
  return o === n ? "on" : "open";
}

// A trail updated. A switch turned off, or its notification topic or log-group delivery removed, is a cut. A call that
// only turns switches on, and names no destination, is no cut; one that names a destination (bucket, prefix, topic,
// log group, its role, the key) may carry the logs away from the owner, and which way is not carried.
const TRAIL_SWITCHES = [
  "isMultiRegionTrail",
  "enableLogFileValidation",
  "includeGlobalServiceEvents",
  "isOrganizationTrail",
] as const;
const TRAIL_DESTINATIONS = [
  "s3BucketName",
  "s3KeyPrefix",
  "snsTopicName",
  "cloudWatchLogsLogGroupArn",
  "cloudWatchLogsRoleArn",
  "kmsKeyId",
] as const;
const TRAIL_REMOVABLE = ["snsTopicName", "cloudWatchLogsLogGroupArn", "cloudWatchLogsRoleArn"] as const;
const updateTrail: Reader = (e) => {
  if (TRAIL_SWITCHES.some((k) => bool(e, k) === false)) return "cut";
  if (TRAIL_REMOVABLE.some((k) => bool(e, `cleared.${k}`) === true)) return "cut";
  if (!whole(e) || TRAIL_DESTINATIONS.some((k) => e.request[`dest.${k}`] !== undefined)) return "unresolved";
  return TRAIL_SWITCHES.some((k) => bool(e, k) === true) ? "not_cut" : "unresolved";
};

// Basic event selectors: none at all, every selector dropping management events, management event sources excluded,
// or a single selector keeping only reads or only writes, is a cut. Anything else replaces the trail's data and
// management scope with one whose loss against the scope before it is not carried.
const putEventSelectors: Reader = (e) => {
  const count = num(e, "eventSelectors.count");
  const advanced = num(e, "advancedEventSelectors.count") ?? 0;
  if (count === 0 && advanced === 0) return "cut";
  if ((num(e, "eventSelectors.excluded.count") ?? 0) > 0) return "cut";
  if (count !== undefined && count > 0 && num(e, "eventSelectors.mgmtOff.count") === count) return "cut";
  if (count !== 1) return "unresolved";
  const rw = str(e, "eventSelectors.readWriteType");
  if (bool(e, "eventSelectors.includeManagementEvents") === false || (rw !== undefined && rw !== "All")) return "cut";
  return "unresolved";
};

// Insight selectors: none is insights switched off; both kinds named is every insight on; one kind may have dropped the
// other.
const putInsightSelectors: Reader = (e) => {
  if (num(e, "insightSelectors.count") === 0) return "cut";
  return bool(e, "insight.callRate") === true && bool(e, "insight.errorRate") === true ? "not_cut" : "unresolved";
};

// A cluster's settings. Logging entries: any entry switching its types off is a cut, every entry switching them on is
// none; a network endpoint change with no logging is none; a request that carries neither may have lost its fields.
const updateClusterConfig: Reader = (e) => {
  const n = num(e, "logging.count");
  if (n === undefined) {
    return Object.keys(e.request).some((k) => k.startsWith("resourcesVpcConfig.")) ? "not_cut" : "unresolved";
  }
  if ((num(e, "logging.off.count") ?? 0) > 0) return "cut";
  return n > 0 && num(e, "logging.on.count") === n ? "not_cut" : "unresolved";
};

// GuardDuty's detector, its members' detectors or its features. Disabled, a data source or a feature (or a feature's
// part) switched off is a cut, whatever else the call switches on. It is no cut when everything it names is switched on
// and its publishing interval, if named, is the fastest; a slower interval may be a slowing from one the call does not
// carry.
const DATA_SOURCES = ["ds.s3Logs", "ds.eksAudit", "ds.ebs"] as const;
const FASTEST = "FIFTEEN_MINUTES";
const detector: Reader = (e) => {
  const enable = bool(e, "enable");
  const sources = DATA_SOURCES.map((k) => bool(e, k));
  const features = listState(e, "features.count", "features.status.count", "features.on.count");
  const parts = listState(e, "features.extra.count", "features.extra.status.count", "features.extra.on.count");
  if (enable === false || sources.includes(false) || features === "off" || parts === "off") return "cut";
  const interval = str(e, "findingPublishingFrequency");
  if (!whole(e) || features === "open" || parts === "open" || (interval !== undefined && interval !== FASTEST)) {
    return "unresolved";
  }
  const on = enable === true || sources.includes(true) || features === "on" || parts === "on" || interval === FASTEST;
  return on ? "not_cut" : "unresolved";
};

// GuardDuty's organisation configuration: whether accounts and their features are enrolled automatically. Enrolment
// switched off (NONE, or false) for the members, a data source or a feature is a cut; NEW or ALL everywhere it names is
// none.
const AUTO_SOURCES = ["ds.s3Logs.auto", "ds.eksAudit.auto", "ds.ebs.auto"] as const;
const organisationConfiguration: Reader = (e) => {
  const flags = [bool(e, "autoEnable"), ...AUTO_SOURCES.map((k) => bool(e, k))];
  const members = str(e, "autoEnableOrganizationMembers");
  const features = listState(e, "features.count", "features.auto.count", "features.auto.on.count");
  const parts = listState(e, "features.extra.count", "features.extra.auto.count", "features.extra.auto.on.count");
  if (flags.includes(false) || members === "NONE" || features === "off" || parts === "off") return "cut";
  if (!whole(e) || features === "open" || parts === "open") return "unresolved";
  return flags.includes(true) || members !== undefined || features === "on" || parts === "on"
    ? "not_cut"
    : "unresolved";
};

// A findings filter: ARCHIVE (GuardDuty) or SUPPRESS (Inspector) hides findings; NOOP or NONE only labels them. One with
// no action carried may be editing a hiding filter's criteria, or may not have reached the engine whole.
const filter =
  (hides: string, labels: string): Reader =>
  (e) => {
    const action = str(e, "action");
    return action === hides ? "cut" : action === labels ? "not_cut" : "unresolved";
  };

// A trusted IP list: findings for its addresses are not raised while it is active. Activating one narrows alerting;
// deactivating or deleting one widens it.
const ipSet: Reader = (e) => {
  const activate = bool(e, "activate");
  return activate === true ? "cut" : activate === false ? "not_cut" : "unresolved";
};

// Security Hub automation: suppressing or re-rating findings is read as a cut (the new rating is not carried; this errs
// toward telling); notes or fields only are left open.
const automationRule: Reader = (e) =>
  e.request["rule.suppress"] === true || (num(e, "rule.severity.count") ?? 0) > 0 ? "cut" : "unresolved";

// Security Hub findings: suppressed or rated LOW or below hides them; CRITICAL, NEW or NOTIFIED widens. A middle
// rating may lower one from a rating not carried, and RESOLVED may close a live alert: both stay open.
const LOW_SEVERITIES: ReadonlySet<string> = new Set(["INFORMATIONAL", "LOW"]);
const OPEN_WORKFLOWS: ReadonlySet<string> = new Set(["NEW", "NOTIFIED"]);
const batchUpdateFindings: Reader = (e) => {
  const severity = str(e, "severity.label");
  const workflow = str(e, "workflow.status");
  if (workflow === "SUPPRESSED" || (severity !== undefined && LOW_SEVERITIES.has(severity))) return "cut";
  if (workflow === "RESOLVED" || (severity !== undefined && severity !== "CRITICAL")) return "unresolved";
  return severity === "CRITICAL" || (workflow !== undefined && OPEN_WORKFLOWS.has(workflow)) ? "not_cut" : "unresolved";
};

// A Security Hub control switched on or off.
const standardsControl: Reader = (e) => {
  const status = str(e, "controlStatus");
  return status === "DISABLED" ? "cut" : status === "ENABLED" ? "not_cut" : "unresolved";
};

// Access Analyzer's findings: archived hides them, active brings them back.
const analyzerFindings: Reader = (e) => {
  const status = str(e, "status");
  return status === "ARCHIVED" ? "cut" : status === "ACTIVE" ? "not_cut" : "unresolved";
};

const svc = (service: string, entries: Record<string, Reader>): [EventKey, Reader][] =>
  Object.entries(entries).map(([name, r]) => [eventKey(`${service}.amazonaws.com`, name), r]);

// Every name of the tamper and alert_cut families whose direction its request alone says. The others (a bucket's
// lifecycle or policy, Config's recorder) need the state before the call (intel/check/cut.ts).
export const REQUEST_READERS: ReadonlyMap<EventKey, Reader> = new Map([
  ...svc("cloudtrail", {
    StopLogging: cut,
    DeleteTrail: cut,
    UpdateTrail: updateTrail,
    PutEventSelectors: putEventSelectors,
    PutInsightSelectors: putInsightSelectors,
  }),
  // A key disabled or scheduled for deletion: whatever it encrypted, a trail's logs or a log group, stops being written
  // or read.
  ...svc("kms", { DisableKey: cut, ScheduleKeyDeletion: cut }),
  ...svc("eks", { UpdateClusterConfig: updateClusterConfig }),
  ...svc("guardduty", {
    UpdateDetector: detector,
    UpdateDetectorFeatures: detector,
    CreateFilter: filter("ARCHIVE", "NOOP"),
    UpdateFilter: filter("ARCHIVE", "NOOP"),
    CreateIPSet: ipSet,
    UpdateIPSet: ipSet,
    CreateTrustedEntitySet: ipSet,
    UpdateTrustedEntitySet: ipSet,
    DeleteThreatIntelSet: cut,
    DeletePublishingDestination: cut,
    DisassociateFromAdministratorAccount: cut,
    DisassociateFromMasterAccount: cut,
    ArchiveFindings: cut,
    DeleteDetector: cut,
    DisassociateMembers: cut,
    DeleteMembers: cut,
    UpdateOrganizationConfiguration: organisationConfiguration,
    DisableOrganizationAdminAccount: cut,
    DeleteIPSet: notCut,
    UpdateMemberDetectors: detector,
    StopMonitoringMembers: cut,
  }),
  ...svc("config", {
    StopConfigurationRecorder: cut,
    DeleteConfigurationRecorder: cut,
    DeleteDeliveryChannel: cut,
    DeleteConfigRule: cut,
  }),
  ...svc("securityhub", {
    DisableSecurityHub: cut,
    BatchDisableStandards: cut,
    UpdateStandardsControl: standardsControl,
    DisableImportFindingsForProduct: cut,
    CreateAutomationRule: automationRule,
    BatchUpdateAutomationRules: automationRule,
    BatchUpdateFindings: batchUpdateFindings,
    DeleteFindingAggregator: cut,
  }),
  ...svc("inspector2", {
    Disable: cut,
    CreateFilter: filter("SUPPRESS", "NONE"),
    UpdateFilter: filter("SUPPRESS", "NONE"),
    DisableDelegatedAdminAccount: cut,
  }),
  ...svc("access-analyzer", {
    DeleteAnalyzer: cut,
    CreateArchiveRule: cut,
    UpdateArchiveRule: cut,
    ApplyArchiveRule: cut,
    UpdateFindings: analyzerFindings,
  }),
  ...svc("ec2", { DeleteFlowLogs: cut }),
]);

// The direction of one call from its request alone; undefined for a name this table does not read.
export function requestDirection(e: DirectedCall, proof?: TrailProof): CutDirection | undefined {
  const direction = REQUEST_READERS.get(eventKey(e.event_source, e.event_name))?.(e);
  if (
    direction === "unresolved" &&
    whole(e) &&
    proof &&
    e.event_source === "cloudtrail.amazonaws.com" &&
    e.event_name === "UpdateTrail" &&
    firstTrailStream(e.request, proof)
  )
    return "not_cut";
  return direction;
}
