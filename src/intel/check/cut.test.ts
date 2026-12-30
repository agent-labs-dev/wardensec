import { describe, expect, it } from "vitest";
import { ACCOUNT, event, evidence, finding, RUN_ID } from "../../model/__fixtures__/samples.js";
import { EVENT_FAMILY_KEYS, type EventRecord, eventKey } from "../../model/event.js";
import { type EvidenceRecord, eidFor } from "../../model/evidence.js";
import type { Finding } from "../../model/finding.js";
import { keyedHasher } from "../../normalise/__fixtures__/ctx.js";
import { normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { buildEvidenceStore, type EvidenceStore } from "../store.js";
import { CUT_FAMILY_KEYS, CUT_READERS, type CutDirection, cutDirection } from "./cut.js";

// Which way each tamper or alert-cut call moved what records or alerts.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
let serial = 0;
function call(source: string, name: string, request: EventRecord["request"] = {}, at = "2026-09-08T06:30:00Z") {
  const base = event();
  return { ...base, tid: tid(++serial), time: at, event_source: source, event_name: name, request } as EventRecord;
}
function storeOf(events: EventRecord[] = [], evidenceRecords: EvidenceRecord[] = [], findings: Finding[] = []) {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T09:10:00Z",
    horizon: "2026-09-08T09:00:00Z",
    evidence: evidenceRecords,
    events,
    findings,
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: {}, clusters: [] },
  } as never);
}
const dir = (e: EventRecord, store: EvidenceStore = storeOf([e])): CutDirection | undefined => cutDirection(e, store);

const CT = "cloudtrail.amazonaws.com";
const GD = "guardduty.amazonaws.com";
const CFG = "config.amazonaws.com";
const SH = "securityhub.amazonaws.com";
const S3 = "s3.amazonaws.com";
const EKS = "eks.amazonaws.com";
const INSP = "inspector2.amazonaws.com";
const AA = "access-analyzer.amazonaws.com";

describe("the direction table", () => {
  it("reads every name of the tamper and alert_cut families, and no other", () => {
    expect([...CUT_READERS.keys()].sort()).toEqual([...new Set(CUT_FAMILY_KEYS)].sort());
    expect(CUT_FAMILY_KEYS).toEqual([...EVENT_FAMILY_KEYS.tamper, ...EVENT_FAMILY_KEYS.alert_cut]);
  });

  it("does not read a name of neither family", () => {
    expect(dir(call(CFG, "StartConfigurationRecorder"))).toBeUndefined();
    expect(dir(call(GD, "CreateDetector", { enable: true }))).toBeUndefined();
    expect(dir(call("monitoring.amazonaws.com", "DeleteAlarms"))).toBeUndefined();
  });

  it("calls a stop, a delete or a disable a cut", () => {
    const cuts: [string, string][] = [
      [CT, "StopLogging"],
      [CT, "DeleteTrail"],
      [CFG, "StopConfigurationRecorder"],
      [CFG, "DeleteConfigurationRecorder"],
      [CFG, "DeleteDeliveryChannel"],
      [GD, "DeleteDetector"],
      [SH, "DisableSecurityHub"],
      [INSP, "Disable"],
      [AA, "DeleteAnalyzer"],
      ["ec2.amazonaws.com", "DeleteFlowLogs"],
      ["kms.amazonaws.com", "DisableKey"],
    ];
    for (const [s, n] of cuts) expect({ n, d: dir(call(s, n)) }).toEqual({ n, d: "cut" });
  });
});

// [source, name, request, direction]: every branch of every reader that needs no state before the call.
type Row = [string, string, EventRecord["request"], CutDirection];
// What a call normalised with the direction fields carries beside them.
const W = { dir_fields: true };
// A feature list (count, states given, states ENABLED), its parts, and its automatic enrolment (count, given, NEW/ALL).
const FEATURES = (n: number, stated: number, on: number) => ({
  "features.count": n,
  "features.status.count": stated,
  "features.on.count": on,
});
const EXTRA = (n: number, stated: number, on: number) => ({
  "features.extra.count": n,
  "features.extra.status.count": stated,
  "features.extra.on.count": on,
});
const AUTO = (n: number, stated: number, on: number) => ({
  "features.count": n,
  "features.auto.count": stated,
  "features.auto.on.count": on,
});
const ROWS: Row[] = [
  // A trail: any switch turned off narrows it. Switches only turned on still leave it open, because the call's log
  // prefix, notification topic and log-delivery role are not carried and any of them can send the logs elsewhere.
  [CT, "UpdateTrail", { isMultiRegionTrail: false }, "cut"],
  [CT, "UpdateTrail", { enableLogFileValidation: false }, "cut"],
  [CT, "UpdateTrail", { includeGlobalServiceEvents: false, enableLogFileValidation: true }, "cut"],
  [CT, "UpdateTrail", { isOrganizationTrail: false }, "cut"],
  // A call normalised with the direction fields (W) that only turns switches on and names no destination switches on;
  // naming a destination may send the logs elsewhere; removing a topic or a log group's delivery is a cut. A call stored
  // before those fields were read is left open whatever it names.
  [CT, "UpdateTrail", { ...W, isMultiRegionTrail: true, enableLogFileValidation: true }, "not_cut"],
  [CT, "UpdateTrail", { ...W, isOrganizationTrail: true }, "not_cut"],
  [CT, "UpdateTrail", { ...W, enableLogFileValidation: true, "dest.s3KeyPrefix": 1 }, "unresolved"],
  [CT, "UpdateTrail", { ...W, enableLogFileValidation: true, "dest.kmsKeyId": 1 }, "unresolved"],
  [CT, "UpdateTrail", { ...W, "dest.snsTopicName": 1, "cleared.snsTopicName": true }, "cut"],
  [CT, "UpdateTrail", { ...W, "cleared.cloudWatchLogsLogGroupArn": true, enableLogFileValidation: true }, "cut"],
  [CT, "UpdateTrail", { ...W, "cleared.cloudWatchLogsRoleArn": true }, "cut"],
  [CT, "UpdateTrail", { ...W, "dest.snsTopicName": 1, "cleared.snsTopicName": false }, "unresolved"],
  [CT, "UpdateTrail", W, "unresolved"],
  [CT, "UpdateTrail", { isMultiRegionTrail: true, enableLogFileValidation: true }, "unresolved"],
  [CT, "UpdateTrail", { enableLogFileValidation: true, s3BucketName: "res-9" }, "unresolved"],
  [CT, "UpdateTrail", {}, "unresolved"],
  // Basic event selectors.
  [CT, "PutEventSelectors", { "eventSelectors.count": 0 }, "cut"],
  [CT, "PutEventSelectors", { "eventSelectors.count": 1, "eventSelectors.includeManagementEvents": false }, "cut"],
  [CT, "PutEventSelectors", { "eventSelectors.count": 1, "eventSelectors.readWriteType": "ReadOnly" }, "cut"],
  [
    CT,
    "PutEventSelectors",
    {
      "eventSelectors.count": 1,
      "eventSelectors.readWriteType": "WriteOnly",
      "eventSelectors.includeManagementEvents": true,
    },
    "cut",
  ],
  [
    CT,
    "PutEventSelectors",
    {
      "eventSelectors.count": 1,
      "eventSelectors.readWriteType": "All",
      "eventSelectors.includeManagementEvents": true,
    },
    "unresolved",
  ],
  [
    CT,
    "PutEventSelectors",
    { "eventSelectors.count": 2, "eventSelectors.includeManagementEvents": false },
    "unresolved",
  ],
  [CT, "PutEventSelectors", {}, "unresolved"],
  // Every selector dropping management events, or management event sources excluded, is a cut; an empty basic list
  // beside advanced selectors replaces the scope with one not read here.
  [CT, "PutEventSelectors", { ...W, "eventSelectors.count": 2, "eventSelectors.mgmtOff.count": 2 }, "cut"],
  [CT, "PutEventSelectors", { ...W, "eventSelectors.count": 2, "eventSelectors.mgmtOff.count": 1 }, "unresolved"],
  [CT, "PutEventSelectors", { ...W, "eventSelectors.count": 1, "eventSelectors.excluded.count": 1 }, "cut"],
  [CT, "PutEventSelectors", { ...W, "eventSelectors.count": 0, "advancedEventSelectors.count": 2 }, "unresolved"],
  [CT, "PutEventSelectors", { ...W, "advancedEventSelectors.count": 2 }, "unresolved"],
  [
    CT,
    "PutEventSelectors",
    {
      ...W,
      "eventSelectors.count": 1,
      "eventSelectors.readWriteType": "All",
      "eventSelectors.includeManagementEvents": true,
    },
    "unresolved",
  ],
  // Insight selectors: none is insights off, both kinds is all of them on, one kind may have dropped the other.
  [CT, "PutInsightSelectors", { ...W, "insightSelectors.count": 0 }, "cut"],
  [
    CT,
    "PutInsightSelectors",
    { ...W, "insightSelectors.count": 2, "insight.callRate": true, "insight.errorRate": true },
    "not_cut",
  ],
  [
    CT,
    "PutInsightSelectors",
    { ...W, "insightSelectors.count": 1, "insight.callRate": true, "insight.errorRate": false },
    "unresolved",
  ],
  [CT, "PutInsightSelectors", {}, "unresolved"],
  // A cluster's settings: logging named is left open; a network change alone is no cut; nothing carried is open.
  [EKS, "UpdateClusterConfig", { "logging.count": 1 }, "unresolved"],
  [EKS, "UpdateClusterConfig", { "logging.count": 1, "resourcesVpcConfig.endpointPublicAccess": false }, "unresolved"],
  [EKS, "UpdateClusterConfig", { "resourcesVpcConfig.endpointPublicAccess": false }, "not_cut"],
  [EKS, "UpdateClusterConfig", { "resourcesVpcConfig.publicAccessCidrs.count": 2 }, "not_cut"],
  [EKS, "UpdateClusterConfig", {}, "unresolved"],
  // Logging entries that say which way they went: every one on is none, any one off is a cut.
  [EKS, "UpdateClusterConfig", { "logging.count": 1, "logging.on.count": 1 }, "not_cut"],
  [EKS, "UpdateClusterConfig", { "logging.count": 2, "logging.on.count": 1, "logging.off.count": 1 }, "cut"],
  [EKS, "UpdateClusterConfig", { "logging.count": 2, "logging.on.count": 1 }, "unresolved"],
  // GuardDuty's detector stored before its data sources and features were carried: only a disable is read. An enable
  // may have switched S3 or EKS protection off in the same call.
  [GD, "UpdateDetector", { enable: false }, "cut"],
  [GD, "UpdateDetector", { enable: false, findingPublishingFrequency: "FIFTEEN_MINUTES" }, "cut"],
  [GD, "UpdateDetector", { enable: true }, "unresolved"],
  [GD, "UpdateDetector", { enable: true, findingPublishingFrequency: "FIFTEEN_MINUTES" }, "unresolved"],
  [GD, "UpdateDetector", { findingPublishingFrequency: "FIFTEEN_MINUTES" }, "unresolved"],
  [GD, "UpdateDetector", { findingPublishingFrequency: "SIX_HOURS" }, "unresolved"],
  [GD, "UpdateDetector", { enable: true, "features.count": 2 }, "unresolved"],
  [GD, "UpdateDetector", {}, "unresolved"],
  [GD, "UpdateDetectorFeatures", {}, "unresolved"],
  [GD, "UpdateMemberDetectors", {}, "unresolved"],
  [GD, "UpdateOrganizationConfiguration", {}, "unresolved"],
  // With them carried: everything named switched on, at the fastest interval if one is named, is none; anything
  // switched off is a cut, whatever is switched on beside it (an enable cannot dress a cut); a slower interval, or a
  // feature whose state is not given, is open.
  [GD, "UpdateDetector", { ...W, enable: true }, "not_cut"],
  [GD, "UpdateDetector", { ...W, enable: true, findingPublishingFrequency: "FIFTEEN_MINUTES" }, "not_cut"],
  [GD, "UpdateDetector", { ...W, findingPublishingFrequency: "FIFTEEN_MINUTES" }, "not_cut"],
  [GD, "UpdateDetector", { ...W, enable: true, "ds.s3Logs": true, "ds.eksAudit": true, "ds.ebs": true }, "not_cut"],
  [GD, "UpdateDetector", { ...W, enable: true, "ds.s3Logs": false }, "cut"],
  [GD, "UpdateDetector", { ...W, enable: true, "ds.eksAudit": false }, "cut"],
  [GD, "UpdateDetector", { ...W, enable: true, "ds.ebs": false }, "cut"],
  [GD, "UpdateDetector", { ...W, enable: true, ...FEATURES(2, 2, 1) }, "cut"],
  [GD, "UpdateDetector", { ...W, enable: true, ...FEATURES(2, 2, 2) }, "not_cut"],
  [GD, "UpdateDetector", { ...W, enable: true, ...FEATURES(2, 1, 1) }, "unresolved"],
  [GD, "UpdateDetector", { ...W, enable: true, ...FEATURES(1, 1, 1), ...EXTRA(1, 1, 0) }, "cut"],
  [GD, "UpdateDetector", { ...W, enable: true, ...FEATURES(1, 1, 1), ...EXTRA(2, 2, 2) }, "not_cut"],
  [GD, "UpdateDetector", { ...W, enable: true, ...FEATURES(1, 1, 1), ...EXTRA(2, 0, 0) }, "unresolved"],
  [GD, "UpdateDetector", { ...W, enable: true, findingPublishingFrequency: "ONE_HOUR" }, "unresolved"],
  [GD, "UpdateDetector", { ...W, enable: true, findingPublishingFrequency: "SIX_HOURS" }, "unresolved"],
  [GD, "UpdateDetector", { ...W, enable: false, "ds.s3Logs": true }, "cut"],
  [GD, "UpdateDetector", W, "unresolved"],
  [GD, "UpdateDetectorFeatures", { ...W, ...FEATURES(1, 1, 1) }, "not_cut"],
  [GD, "UpdateDetectorFeatures", { ...W, ...FEATURES(1, 1, 0) }, "cut"],
  [GD, "UpdateMemberDetectors", { ...W, ...FEATURES(2, 2, 2) }, "not_cut"],
  [GD, "UpdateMemberDetectors", { ...W, "ds.s3Logs": true, ...FEATURES(2, 2, 1) }, "cut"],
  [
    GD,
    "UpdateMemberDetectors",
    { "features.count": 2, "features.status.count": 2, "features.on.count": 2 },
    "unresolved",
  ],
  // The organisation's automatic enrolment: NONE or false anywhere is a cut; NEW or ALL everywhere it names is none.
  [GD, "UpdateOrganizationConfiguration", { ...W, autoEnableOrganizationMembers: "ALL" }, "not_cut"],
  [GD, "UpdateOrganizationConfiguration", { ...W, autoEnableOrganizationMembers: "NEW", ...AUTO(2, 2, 2) }, "not_cut"],
  [GD, "UpdateOrganizationConfiguration", { ...W, autoEnable: true, "ds.s3Logs.auto": true }, "not_cut"],
  [GD, "UpdateOrganizationConfiguration", { ...W, autoEnableOrganizationMembers: "NONE" }, "cut"],
  [GD, "UpdateOrganizationConfiguration", { ...W, autoEnable: false }, "cut"],
  [GD, "UpdateOrganizationConfiguration", { ...W, autoEnable: true, "ds.eksAudit.auto": false }, "cut"],
  [GD, "UpdateOrganizationConfiguration", { ...W, autoEnable: true, "ds.ebs.auto": false }, "cut"],
  [GD, "UpdateOrganizationConfiguration", { ...W, autoEnableOrganizationMembers: "ALL", ...AUTO(2, 2, 1) }, "cut"],
  [
    GD,
    "UpdateOrganizationConfiguration",
    { ...W, autoEnableOrganizationMembers: "ALL", ...AUTO(2, 1, 1) },
    "unresolved",
  ],
  [
    GD,
    "UpdateOrganizationConfiguration",
    {
      ...W,
      ...AUTO(1, 1, 1),
      "features.extra.count": 1,
      "features.extra.auto.count": 1,
      "features.extra.auto.on.count": 0,
    },
    "cut",
  ],
  [GD, "UpdateOrganizationConfiguration", W, "unresolved"],
  [GD, "UpdateOrganizationConfiguration", { autoEnableOrganizationMembers: "ALL" }, "unresolved"],
  // Findings filters: the action named decides; none named is open (the request may not have reached the engine whole).
  [GD, "CreateFilter", { action: "ARCHIVE" }, "cut"],
  [GD, "CreateFilter", { action: "NOOP" }, "not_cut"],
  [GD, "CreateFilter", {}, "unresolved"],
  [GD, "UpdateFilter", { action: "ARCHIVE" }, "cut"],
  [GD, "UpdateFilter", { action: "NOOP" }, "not_cut"],
  [GD, "UpdateFilter", {}, "unresolved"],
  [INSP, "CreateFilter", { action: "SUPPRESS" }, "cut"],
  [INSP, "CreateFilter", { action: "NONE" }, "not_cut"],
  [INSP, "CreateFilter", {}, "unresolved"],
  [INSP, "UpdateFilter", { action: "SUPPRESS" }, "cut"],
  [INSP, "UpdateFilter", { action: "NONE" }, "not_cut"],
  [INSP, "UpdateFilter", {}, "unresolved"],
  // Trusted IP lists: activating one silences findings for its addresses.
  [GD, "CreateIPSet", { activate: true }, "cut"],
  [GD, "CreateIPSet", { activate: false }, "not_cut"],
  [GD, "CreateIPSet", {}, "unresolved"],
  [GD, "UpdateIPSet", { activate: true }, "cut"],
  [GD, "UpdateIPSet", { activate: false }, "not_cut"],
  [GD, "UpdateIPSet", {}, "unresolved"],
  // Trusted entity sets, the lists that also hold domains, read the same way.
  [GD, "CreateTrustedEntitySet", { activate: true }, "cut"],
  [GD, "CreateTrustedEntitySet", { activate: false }, "not_cut"],
  [GD, "CreateTrustedEntitySet", {}, "unresolved"],
  [GD, "UpdateTrustedEntitySet", { activate: true }, "cut"],
  [GD, "UpdateTrustedEntitySet", { activate: false }, "not_cut"],
  [GD, "UpdateTrustedEntitySet", {}, "unresolved"],
  [GD, "DisassociateFromMasterAccount", {}, "cut"],
  [GD, "DeleteIPSet", {}, "not_cut"],
  [GD, "DeleteThreatIntelSet", {}, "cut"],
  // Access Analyzer's findings.
  [AA, "UpdateFindings", { status: "ARCHIVED" }, "cut"],
  [AA, "UpdateFindings", { status: "ACTIVE" }, "not_cut"],
  [AA, "UpdateFindings", {}, "unresolved"],
  // Security Hub automation rules: suppressing or re-rating findings hides them; anything else is open.
  [SH, "CreateAutomationRule", { "rule.suppress": true }, "cut"],
  [SH, "CreateAutomationRule", { "rule.severity.count": 1 }, "cut"],
  [SH, "CreateAutomationRule", {}, "unresolved"],
  [SH, "BatchUpdateAutomationRules", { "rule.suppress": true }, "cut"],
  [SH, "BatchUpdateAutomationRules", { "rule.severity.count": 2 }, "cut"],
  [SH, "BatchUpdateAutomationRules", {}, "unresolved"],
  // Security Hub findings updated: suppressed or lowered to the bottom is a cut; raised to the top or reopened is not;
  // a middle rating may be a lowering from a rating the call does not carry, and resolved may close a live alert.
  [SH, "BatchUpdateFindings", { "workflow.status": "SUPPRESSED" }, "cut"],
  [SH, "BatchUpdateFindings", { "severity.label": "LOW" }, "cut"],
  [SH, "BatchUpdateFindings", { "severity.label": "INFORMATIONAL" }, "cut"],
  [SH, "BatchUpdateFindings", { "severity.label": "LOW", "workflow.status": "NEW" }, "cut"],
  [SH, "BatchUpdateFindings", { "workflow.status": "RESOLVED" }, "unresolved"],
  [SH, "BatchUpdateFindings", { "severity.label": "CRITICAL", "workflow.status": "RESOLVED" }, "unresolved"],
  [SH, "BatchUpdateFindings", { "severity.label": "MEDIUM" }, "unresolved"],
  [SH, "BatchUpdateFindings", { "severity.label": "HIGH" }, "unresolved"],
  [SH, "BatchUpdateFindings", { "severity.label": "HIGH", "workflow.status": "NEW" }, "unresolved"],
  [SH, "BatchUpdateFindings", { "severity.label": "CRITICAL" }, "not_cut"],
  [SH, "BatchUpdateFindings", { "workflow.status": "NEW" }, "not_cut"],
  [SH, "BatchUpdateFindings", { "workflow.status": "NOTIFIED" }, "not_cut"],
  [SH, "BatchUpdateFindings", {}, "unresolved"],
  [SH, "UpdateStandardsControl", {}, "unresolved"],
  [SH, "UpdateStandardsControl", { controlStatus: "DISABLED" }, "cut"],
  [SH, "UpdateStandardsControl", { controlStatus: "ENABLED" }, "not_cut"],
  // Config's recorder with nothing known of one before: recording everything makes the account's first recorder;
  // recording less may have made a narrow first one; a request that carries none of the three fields cannot say.
  [CFG, "PutConfigurationRecorder", { "recorder.allSupported": true }, "not_cut"],
  [
    CFG,
    "PutConfigurationRecorder",
    { "recorder.allSupported": true, "recorder.useOnly": "ALL_SUPPORTED_RESOURCE_TYPES" },
    "not_cut",
  ],
  [CFG, "PutConfigurationRecorder", {}, "unresolved"],
  [CFG, "PutConfigurationRecorder", { "recorder.allSupported": false }, "unresolved"],
  [CFG, "PutConfigurationRecorder", { "recorder.useOnly": "ALL_SUPPORTED_RESOURCE_TYPES" }, "unresolved"],
  [CFG, "PutConfigurationRecorder", { "recorder.allSupported": true, "recorder.excluded.count": 2 }, "unresolved"],
  [
    CFG,
    "PutConfigurationRecorder",
    { "recorder.allSupported": true, "recorder.useOnly": "INCLUSION_BY_RESOURCE_TYPES" },
    "unresolved",
  ],
];

describe("a call read by its own fields", () => {
  it.each(ROWS.map((r) => [`${r[1]} ${JSON.stringify(r[2])}`, ...r] as const))("%s", (_, s, n, request, want) => {
    expect(dir(call(s, n, request))).toBe(want);
  });

  it("reads both directions of every call that has two", () => {
    const named = new Map<string, Set<CutDirection>>();
    for (const [s, n, , d] of ROWS) {
      const k = `${s}|${n}`;
      named.set(k, (named.get(k) ?? new Set()).add(d));
    }
    const both = [...named].filter(([, d]) => d.has("cut") && d.has("not_cut")).map(([k]) => k);
    expect(both.sort()).toEqual(
      [
        `${CT}|UpdateTrail`,
        `${CT}|PutInsightSelectors`,
        `${EKS}|UpdateClusterConfig`,
        `${GD}|UpdateDetector`,
        `${GD}|UpdateDetectorFeatures`,
        `${GD}|UpdateMemberDetectors`,
        `${GD}|UpdateOrganizationConfiguration`,
        `${SH}|UpdateStandardsControl`,
        `${GD}|CreateFilter`,
        `${GD}|UpdateFilter`,
        `${GD}|CreateIPSet`,
        `${GD}|UpdateIPSet`,
        `${GD}|CreateTrustedEntitySet`,
        `${GD}|UpdateTrustedEntitySet`,
        `${INSP}|CreateFilter`,
        `${INSP}|UpdateFilter`,
        `${AA}|UpdateFindings`,
        `${SH}|BatchUpdateFindings`,
      ].sort(),
    );
  });
});

describe("the state before the call", () => {
  const recorder = (request: EventRecord["request"], at = "2026-09-08T06:30:00Z") =>
    call(CFG, "PutConfigurationRecorder", request, at);
  const readOf = (e: EventRecord, over: Partial<EvidenceRecord["source"]> = {}, at = "2026-09-08T06:00:00Z") =>
    ({
      ...evidence(),
      eid: eidFor("config.recorder", ACCOUNT, e.region as never, "default"),
      kind: "config.recorder",
      observed_at: at,
      source: { ...evidence().source, account: e.account, region: e.region, ...over },
    }) as EvidenceRecord;

  it("cuts a narrowed recorder where one already recorded, and leaves it open where none is known to have", () => {
    const narrowings: EventRecord["request"][] = [
      { "recorder.allSupported": false },
      { "recorder.excluded.count": 3 },
      { "recorder.useOnly": "INCLUSION_BY_RESOURCE_TYPES" },
      {
        "recorder.allSupported": true,
        "recorder.useOnly": "EXCLUSION_BY_RESOURCE_TYPES",
        "recorder.excluded.count": 2,
      },
    ];
    for (const narrowing of narrowings) {
      const e = recorder(narrowing);
      expect({ narrowing, d: dir(e) }).toEqual({ narrowing, d: "unresolved" });
      expect({ narrowing, d: dir(e, storeOf([e], [readOf(e)])) }).toEqual({ narrowing, d: "cut" });
      const earlier = recorder({ "recorder.allSupported": true }, "2026-09-08T05:00:00Z");
      expect({ narrowing, d: dir(e, storeOf([earlier, e])) }).toEqual({ narrowing, d: "cut" });
    }
  });

  it("never reads a rewrite of a known recorder as no cut: what it drops may not be carried", () => {
    // The resource-type list the CLI sends by itself, and a group that records everything but may leave out the global
    // types, change how often it records or swap its role: none of these is carried.
    const rewrites: EventRecord["request"][] = [{}, { "recorder.allSupported": true }];
    for (const request of rewrites) {
      const e = recorder(request);
      expect({ request, d: dir(e, storeOf([e], [readOf(e)])) }).toEqual({ request, d: "unresolved" });
      const earlier = recorder({ "recorder.allSupported": true }, "2026-09-08T05:00:00Z");
      expect({ request, d: dir(e, storeOf([earlier, e])) }).toEqual({ request, d: "unresolved" });
    }
  });

  it("knows a recorder before the call only from its own scope and time, and only from a write that succeeded", () => {
    const e = recorder({ "recorder.allSupported": false });
    const elsewhere = (over: Partial<EventRecord>) =>
      ({ ...recorder({ "recorder.allSupported": true }, "2026-09-08T05:00:00Z"), ...over }) as EventRecord;
    const unknown: [string, EvidenceStore][] = [
      ["a read after the call", storeOf([e], [readOf(e, {}, "2026-09-08T07:00:00Z")])],
      ["a read in another region", storeOf([e], [readOf(e, { region: "eu-west-1" })])],
      ["a read in another account", storeOf([e], [readOf(e, { account: "222233334444" as never })])],
      ["a write in another region", storeOf([elsewhere({ region: "eu-west-1" }), e])],
      ["a write in another account", storeOf([elsewhere({ account: "222233334444" as never }), e])],
      ["a refused write", storeOf([elsewhere({ error_code: "AccessDenied" }), e])],
      ["a write after the call", storeOf([elsewhere({ time: "2026-09-08T07:00:00Z" }), e])],
      ["a write by another service", storeOf([elsewhere({ event_source: "s3.amazonaws.com" }), e])],
    ];
    for (const [what, store] of unknown) expect({ what, d: dir(e, store) }).toEqual({ what, d: "unresolved" });
    // The call itself is no recorder before it.
    expect(dir(e, storeOf([e]))).toBe("unresolved");
  });

  it("cuts a trail bucket's expiry or policy removed, leaves another bucket's open, and a rule that expires nothing", () => {
    const row = (e: EventRecord, target: string, keyed_by = "event", rule = "V-002"): Finding =>
      ({
        ...finding(),
        rule_id: rule,
        facts: { keyed_by, target, check: target === "trail_bucket" ? "ev_bucket" : "ev_bucket_unresolved" },
        evidence: [{ ref: e.tid, fields: ["event_name"], ahash_at_eval: "0".repeat(64) }],
      }) as Finding;
    const expiries: EventRecord["request"][] = [
      { "lifecycle.rules": 1, "lifecycle.expirations": 1 },
      { "lifecycle.rules": 1, "lifecycle.noncurrentExpirations": 1 },
      { "lifecycle.rules": 1, "lifecycle.expirationDays": 7 },
    ];
    for (const request of expiries) {
      for (const name of ["PutBucketLifecycle", "PutBucketLifecycleConfiguration"]) {
        const e = call(S3, name, request);
        expect({ name, request, d: dir(e) }).toEqual({ name, request, d: "unresolved" });
        expect({ name, request, d: dir(e, storeOf([e], [], [row(e, "unresolved")])) }).toEqual({
          name,
          request,
          d: "unresolved",
        });
        expect({ name, request, d: dir(e, storeOf([e], [], [row(e, "trail_bucket")])) }).toEqual({
          name,
          request,
          d: "cut",
        });
      }
    }
    const expiry = call(S3, "PutBucketLifecycle", { "lifecycle.rules": 1, "lifecycle.expirations": 1 });
    // Only V-002's row keyed by this very call says the bucket is the trail's.
    expect(dir(expiry, storeOf([expiry], [], [row(expiry, "trail_bucket", "resource")]))).toBe("unresolved");
    expect(dir(expiry, storeOf([expiry], [], [row(expiry, "trail_bucket", "event", "V-027")]))).toBe("unresolved");
    const other = call(S3, "PutBucketLifecycle", { "lifecycle.rules": 1, "lifecycle.expirations": 1 });
    expect(dir(expiry, storeOf([expiry, other], [], [row(other, "trail_bucket")]))).toBe("unresolved");
    const policy = call(S3, "DeleteBucketPolicy");
    expect(dir(policy)).toBe("unresolved");
    expect(dir(policy, storeOf([policy], [], [row(policy, "trail_bucket")]))).toBe("cut");
    const transition = call(S3, "PutBucketLifecycle", { "lifecycle.rules": 1 });
    expect(dir(transition, storeOf([transition], [], [row(transition, "trail_bucket")]))).toBe("not_cut");
    expect(dir(call(S3, "PutBucketLifecycle", {}))).toBe("unresolved");
  });
});

// The calls as CloudTrail records them, through the normaliser: what an administrator switching tools on sends reads as
// no cut, and the same call with anything switched off in it reads as a cut.
describe("a call read from its CloudTrail record", () => {
  const keyed = keyedHasher();
  const ctx = () => ({
    keyed,
    handles: new HandleTable(),
    ipClass: IpClassifier.from([], [], [], [], []),
    orgAccounts: new Set([ACCOUNT]),
  });
  let n = 0;
  const read = (eventSource: string, eventName: string, requestParameters: unknown): CutDirection | undefined => {
    n += 1;
    const r = normaliseCloudTrailRecord(
      {
        eventVersion: "1.08",
        eventID: `5c2d0b1a-1234-4abc-8def-${String(n).padStart(12, "0")}`,
        eventTime: "2026-09-08T06:30:00Z",
        eventSource,
        eventName,
        awsRegion: "us-east-1",
        sourceIPAddress: "198.51.100.7",
        recipientAccountId: ACCOUNT,
        userIdentity: { type: "IAMUser", arn: `arn:aws:iam::${ACCOUNT}:user/admin`, accountId: ACCOUNT },
        requestParameters,
        responseElements: null,
      },
      ctx(),
    );
    if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
    return dir(r.record);
  };
  const DETECTOR = { detectorId: "12abc34d567e8fa901bc2d34e56789f0" };
  const RECORDS: [string, string, string, unknown, CutDirection][] = [
    [
      "detector on at the fastest interval",
      GD,
      "UpdateDetector",
      { ...DETECTOR, enable: true, findingPublishingFrequency: "FIFTEEN_MINUTES" },
      "not_cut",
    ],
    [
      "detector on with every protection on",
      GD,
      "UpdateDetector",
      {
        ...DETECTOR,
        enable: true,
        dataSources: {
          s3Logs: { enable: true },
          kubernetes: { auditLogs: { enable: true } },
          malwareProtection: { scanEc2InstanceWithFindings: { ebsVolumes: true } },
        },
        features: [
          { name: "S3_DATA_EVENTS", status: "ENABLED" },
          {
            name: "RUNTIME_MONITORING",
            status: "ENABLED",
            additionalConfiguration: [{ name: "EKS_ADDON_MANAGEMENT", status: "ENABLED" }],
          },
        ],
      },
      "not_cut",
    ],
    [
      "detector 'on' with S3 protection off",
      GD,
      "UpdateDetector",
      { ...DETECTOR, enable: true, dataSources: { s3Logs: { enable: false } } },
      "cut",
    ],
    [
      "detector 'on' with EBS scanning off",
      GD,
      "UpdateDetector",
      {
        ...DETECTOR,
        enable: true,
        dataSources: { malwareProtection: { scanEc2InstanceWithFindings: { ebsVolumes: false } } },
      },
      "cut",
    ],
    [
      "detector 'on' with a feature off",
      GD,
      "UpdateDetector",
      {
        ...DETECTOR,
        enable: true,
        features: [
          { name: "S3_DATA_EVENTS", status: "ENABLED" },
          { name: "EKS_AUDIT_LOGS", status: "DISABLED" },
        ],
      },
      "cut",
    ],
    [
      "detector 'on' with a feature's part off",
      GD,
      "UpdateDetector",
      {
        ...DETECTOR,
        enable: true,
        features: [
          {
            name: "RUNTIME_MONITORING",
            status: "ENABLED",
            additionalConfiguration: [{ name: "EKS_ADDON_MANAGEMENT", status: "DISABLED" }],
          },
        ],
      },
      "cut",
    ],
    [
      "detector on with a feature whose state is not given",
      GD,
      "UpdateDetector",
      { ...DETECTOR, enable: true, features: [{ name: "S3_DATA_EVENTS" }] },
      "unresolved",
    ],
    [
      "detector on at the slowest interval",
      GD,
      "UpdateDetector",
      { ...DETECTOR, enable: true, findingPublishingFrequency: "SIX_HOURS" },
      "unresolved",
    ],
    ["detector off", GD, "UpdateDetector", { ...DETECTOR, enable: false }, "cut"],
    [
      "members' features on",
      GD,
      "UpdateMemberDetectors",
      { ...DETECTOR, accountIds: ["111122223333"], features: [{ name: "S3_DATA_EVENTS", status: "ENABLED" }] },
      "not_cut",
    ],
    [
      "members' features off",
      GD,
      "UpdateMemberDetectors",
      { ...DETECTOR, accountIds: ["111122223333"], features: [{ name: "S3_DATA_EVENTS", status: "DISABLED" }] },
      "cut",
    ],
    [
      "every account enrolled",
      GD,
      "UpdateOrganizationConfiguration",
      { ...DETECTOR, autoEnableOrganizationMembers: "ALL", features: [{ name: "S3_DATA_EVENTS", autoEnable: "NEW" }] },
      "not_cut",
    ],
    [
      "enrolment stopped",
      GD,
      "UpdateOrganizationConfiguration",
      { ...DETECTOR, autoEnableOrganizationMembers: "NONE" },
      "cut",
    ],
    [
      "a feature's enrolment stopped",
      GD,
      "UpdateOrganizationConfiguration",
      { ...DETECTOR, autoEnableOrganizationMembers: "ALL", features: [{ name: "S3_DATA_EVENTS", autoEnable: "NONE" }] },
      "cut",
    ],
    ["a trail's validation on", CT, "UpdateTrail", { name: "main", enableLogFileValidation: true }, "not_cut"],
    [
      "a trail made multi-region and given a new bucket",
      CT,
      "UpdateTrail",
      { name: "main", isMultiRegionTrail: true, s3BucketName: "elsewhere" },
      "unresolved",
    ],
    [
      "a trail's log-group delivery removed",
      CT,
      "UpdateTrail",
      { name: "main", cloudWatchLogsLogGroupArn: "", cloudWatchLogsRoleArn: "" },
      "cut",
    ],
    ["a trail made single-region", CT, "UpdateTrail", { name: "main", isMultiRegionTrail: false }, "cut"],
    [
      "both insights on",
      CT,
      "PutInsightSelectors",
      {
        trailName: "main",
        insightSelectors: [{ insightType: "ApiCallRateInsight" }, { insightType: "ApiErrorRateInsight" }],
      },
      "not_cut",
    ],
    ["insights off", CT, "PutInsightSelectors", { trailName: "main", insightSelectors: [] }, "cut"],
    [
      "one insight",
      CT,
      "PutInsightSelectors",
      { trailName: "main", insightSelectors: [{ insightType: "ApiCallRateInsight" }] },
      "unresolved",
    ],
    ["no basic selector", CT, "PutEventSelectors", { trailName: "main", eventSelectors: [] }, "cut"],
    [
      "management event sources excluded",
      CT,
      "PutEventSelectors",
      {
        trailName: "main",
        eventSelectors: [
          { readWriteType: "All", includeManagementEvents: true, excludeManagementEventSources: ["kms.amazonaws.com"] },
        ],
      },
      "cut",
    ],
    [
      "every selector without management events",
      CT,
      "PutEventSelectors",
      {
        trailName: "main",
        eventSelectors: [
          { includeManagementEvents: false, dataResources: [{ type: "AWS::S3::Object", values: ["arn:aws:s3"] }] },
          { includeManagementEvents: false },
        ],
      },
      "cut",
    ],
    [
      "advanced selectors",
      CT,
      "PutEventSelectors",
      {
        trailName: "main",
        advancedEventSelectors: [{ fieldSelectors: [{ field: "eventCategory", equals: ["Management"] }] }],
      },
      "unresolved",
    ],
    [
      "a control on",
      SH,
      "UpdateStandardsControl",
      { standardsControlArn: "arn:aws:securityhub:us-east-1:123456789012:control/x", controlStatus: "ENABLED" },
      "not_cut",
    ],
    [
      "a control off",
      SH,
      "UpdateStandardsControl",
      {
        standardsControlArn: "arn:aws:securityhub:us-east-1:123456789012:control/x",
        controlStatus: "DISABLED",
        disabledReason: "x",
      },
      "cut",
    ],
    [
      "a cluster's audit log on",
      EKS,
      "UpdateClusterConfig",
      { name: "c", logging: { clusterLogging: [{ types: ["audit", "api"], enabled: true }] } },
      "not_cut",
    ],
    [
      "a cluster's audit log on and its authenticator log off",
      EKS,
      "UpdateClusterConfig",
      {
        name: "c",
        logging: {
          clusterLogging: [
            { types: ["audit"], enabled: true },
            { types: ["authenticator"], enabled: false },
          ],
        },
      },
      "cut",
    ],
  ];
  it.each(RECORDS)("%s", (_, source, name, params, want) => {
    expect(read(source, name, params)).toBe(want);
  });
});

it("keys the table by source and name, as the families are", () => {
  expect(CUT_READERS.has(eventKey(GD, "CreateFilter"))).toBe(true);
  expect(CUT_READERS.has(eventKey(INSP, "CreateFilter"))).toBe(true);
});
