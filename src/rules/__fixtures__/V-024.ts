// V-024 scenarios for src/rules/core/V-024.test.ts and the generated fixtures/rules/V-024/* files. Events are shaped
// as normalise/events.ts emits them: suppressor actions as closed tokens, alarm-path targets as keyed hashes of their
// bare names, deployer sessions with `deployer_via`, a service-linked role's event with `caused_by`. Every id is a
// keyed hash derived from a label. Nothing here names a real estate.
import type { z } from "zod";
import { diffEvidence } from "../../diff/evidence.js";
import type { EventRecord, EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  nextHandle,
  REGION,
  REGION2,
  RUN_ID,
  receipt,
} from "./estate.js";
import { inspectorStatusRecord, okCells } from "./vulns.js";

export function h(label: string): KeyedHash {
  return sha256Hex(label).slice(0, 32);
}
export const OPERATOR_H = h("arn:operator");
export const OUTSIDER_H = h("arn:outsider");
export const DEPLOYER_H = h("arn:deployer");
export const SLR_H = h("arn:config-slr");
export const FLOODER_H = h("arn:flooder");
export const INSTALL_ROLE_H = h("arn:role/wardensec-install");

// The install's alarm path as the run keys it (run/self.ts installAlarmPath and keyedAlarmPath).
export const OWN = {
  alarm: h("wardensec-deadman"),
  topic: h("wardensec-pager"),
  rule: h("wardensec-lane-in"),
  log_group: h("/wardensec/gate"),
} as const;
export const CUSTOMER_ALARM_H = h("payments-latency");
export const SELF_ALARM_PATH: NonNullable<RuleCtxInput["run"]["self_alarm_path_h"]> = {
  alarms: [OWN.alarm],
  topics: [OWN.topic],
  rules: [OWN.rule],
  log_groups: [OWN.log_group],
};

const NOW_MS = Date.parse(NOW);
export const minutesAgo = (m: number): string => new Date(NOW_MS - m * 60_000).toISOString();

export type CallOpts = EventOpts &
  Pick<Partial<EventRecord>, "deployer_via" | "caused_by"> & { slr?: boolean; wd_own?: boolean };

export function call(source: string, name: string, at: string, opts: CallOpts = {}): EventRecord {
  const { deployer_via, caused_by, slr, wd_own, ...rest } = opts;
  const e = event({ time: at, source, name, principal_h: OPERATOR_H, type: "AssumedRole", mfa: true, ...rest });
  if (deployer_via !== undefined) e.deployer_via = deployer_via;
  if (caused_by !== undefined) e.caused_by = caused_by;
  if (slr === true) e.principal = { ...e.principal, slr: true };
  if (wd_own === true) e.principal = { ...e.principal, wd_own: true };
  return e;
}

export const stopRecorder = (at: string, opts: CallOpts = {}): EventRecord =>
  call("config.amazonaws.com", "StopConfigurationRecorder", at, opts);
export const deleteFlowLogs = (at: string, opts: CallOpts = {}): EventRecord =>
  call("ec2.amazonaws.com", "DeleteFlowLogs", at, opts);
export const gdFilter = (at: string, action: "ARCHIVE" | "NOOP", opts: CallOpts = {}): EventRecord =>
  call("guardduty.amazonaws.com", "CreateFilter", at, { request: { action, filterName: "res-41" }, ...opts });
export const inspectorFilter = (at: string, action: "SUPPRESS" | "NONE", opts: CallOpts = {}): EventRecord =>
  call("inspector2.amazonaws.com", "CreateFilter", at, { request: { action }, ...opts });
export const archiveRule = (at: string, opts: CallOpts = {}): EventRecord =>
  call("access-analyzer.amazonaws.com", "CreateArchiveRule", at, opts);
export const automationRule = (at: string, request: EventRecord["request"], opts: CallOpts = {}): EventRecord =>
  call("securityhub.amazonaws.com", "CreateAutomationRule", at, { request, ...opts });
export const batchUpdateFindings = (at: string, request: EventRecord["request"], opts: CallOpts = {}): EventRecord =>
  call("securityhub.amazonaws.com", "BatchUpdateFindings", at, { request, ...opts });
export const deleteConfigRuleBySlr = (at: string, cause?: string): EventRecord =>
  call("config.amazonaws.com", "DeleteConfigRule", at, {
    principal_h: SLR_H,
    slr: true,
    ...(cause === undefined ? {} : { caused_by: cause }),
  });
export const deleteAlarms = (at: string, names: readonly KeyedHash[], opts: CallOpts = {}): EventRecord =>
  call("monitoring.amazonaws.com", "DeleteAlarms", at, {
    request: Object.fromEntries([
      ["alarmNames_h.count", names.length],
      ...names.map((n, i) => [`alarmNames_h.${i}`, n] as const),
    ]),
    ...opts,
  });
export const unsubscribe = (at: string, topic: KeyedHash, opts: CallOpts = {}): EventRecord =>
  call("sns.amazonaws.com", "Unsubscribe", at, { request: { "subscriptionArn.topic_h": topic }, ...opts });
export const disableRule = (at: string, rule: KeyedHash, opts: CallOpts = {}): EventRecord =>
  call("events.amazonaws.com", "DisableRule", at, { request: { rule_h: rule }, ...opts });
export const retention = (at: string, group: KeyedHash, opts: CallOpts = {}): EventRecord =>
  call("logs.amazonaws.com", "PutRetentionPolicy", at, { request: { logGroupName_h: group }, ...opts });
export const deployerCall = (at: string, via: "iac" | "direct" | "iac_tainted", opts: CallOpts = {}): EventRecord =>
  call("cloudformation.amazonaws.com", "UpdateStack", at, {
    principal_h: DEPLOYER_H,
    is_deployer: true,
    deployer_via: via,
    ...(via === "iac" ? { invoked_by: "cloudformation.amazonaws.com" } : {}),
    ...opts,
  });

// An operator stops a recorder and deletes flow logs, an outsider adds an archive filter, the pipeline adds an
// Inspector suppression, a Security Hub rule suppresses, and a person's standards change makes Config's
// service-linked role delete a rule.
export function alertCutDay(): EventRecord[] {
  const cause = call("securityhub.amazonaws.com", "BatchDisableStandards", minutesAgo(61), {});
  return [
    stopRecorder(minutesAgo(120)),
    deleteFlowLogs(minutesAgo(110)),
    gdFilter(minutesAgo(100), "ARCHIVE", { principal_h: OUTSIDER_H, in_org: false, principal_account: "999988887777" }),
    inspectorFilter(minutesAgo(90), "SUPPRESS", {
      principal_h: DEPLOYER_H,
      is_deployer: true,
      deployer_via: "iac",
      invoked_by: "cloudformation.amazonaws.com",
    }),
    automationRule(minutesAgo(80), { "rule.suppress": true }),
    cause,
    deleteConfigRuleBySlr(minutesAgo(60), cause.tid),
  ];
}

// Warden's own alarm deleted beside a customer's, its pager unsubscribed, the deployer role used by hand.
export function selfCutDay(): EventRecord[] {
  return [
    deleteAlarms(minutesAgo(50), [CUSTOMER_ALARM_H, OWN.alarm]),
    unsubscribe(minutesAgo(40), OWN.topic),
    deployerCall(minutesAgo(30), "direct"),
    // One of the flood's rows: the trail update the flooding principal hid among its no-ops.
    call("cloudtrail.amazonaws.com", "UpdateTrail", minutesAgo(20), { principal_h: FLOODER_H }),
  ];
}

export function floodSignal(subject = "tamper"): NonNullable<NonNullable<RuleCtxInput["self"]>["signals"]>[number] {
  return {
    code: "EVENT_READ_FLOODED",
    account: ACCOUNT,
    region: REGION,
    subject,
    facts: {
      names_flooded: 1,
      top_name: "UpdateTrail",
      top_name_rows: 5000,
      top_principal_h: FLOODER_H,
      top_principal_rows: 4990,
    },
  };
}

// Nothing to judge: the pipeline's own alert-cut writes through CloudFormation, the install upgrading its own alarm,
// a customer's alarm deleted, an unsuppressing filter, a refused cut, a finding re-opened and one marked resolved.
export function quietDay(): EventRecord[] {
  return [
    stopRecorder(minutesAgo(120), {
      principal_h: DEPLOYER_H,
      is_deployer: true,
      deployer_via: "iac",
      invoked_by: "cloudformation.amazonaws.com",
    }),
    deployerCall(minutesAgo(115), "iac"),
    call("monitoring.amazonaws.com", "PutMetricAlarm", minutesAgo(110), {
      request: { alarmName_h: OWN.alarm },
      session_issuer_h: INSTALL_ROLE_H,
      invoked_by: "cloudformation.amazonaws.com",
      wd_own: true,
    }),
    deleteAlarms(minutesAgo(100), [CUSTOMER_ALARM_H]),
    inspectorFilter(minutesAgo(90), "NONE"),
    gdFilter(minutesAgo(85), "NOOP"),
    stopRecorder(minutesAgo(80), { error_code: "AccessDenied" }),
    call("access-analyzer.amazonaws.com", "UpdateFindings", minutesAgo(70), { request: { status: "ACTIVE" } }),
    batchUpdateFindings(minutesAgo(60), { "workflow.status": "RESOLVED" }),
  ];
}

export function selfInput(events: EventRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  const base = baseInput({ events, ...over });
  // The posture half's receipt, unless the scenario sets its own receipts.
  const receipts =
    over.receipts === undefined
      ? [...(base.receipts ?? []), receipt("config"), receipt("config", { region: REGION2 })]
      : base.receipts;
  return {
    ...base,
    receipts,
    // A scanner result with every source read: INSPECTOR_OFF is judged, and finds nothing without a change to judge.
    vulns: { items: [], code: [], cells: okCells() },
    run: {
      ...base.run,
      self_principals_h: [INSTALL_ROLE_H],
      self_alarm_path_h: SELF_ALARM_PATH,
    },
  } as RuleCtxInput;
}

// ---- the posture half ---------------------------------------------------------------------------------

export interface RecorderOpts {
  // undefined: the status was not read (no StatusRead).
  recording?: boolean;
  lastStatus?: "PENDING" | "SUCCESS" | "FAILURE" | "NOT_APPLICABLE";
  region?: string;
}

// A config.recorder record as the normaliser leaves it: the name an untrusted handle, the status closed fields.
export function recorderRecord(name: string, o: RecorderOpts = {}): EvidenceRecord {
  const region = o.region ?? REGION;
  const material: Record<string, JsonValue> = {
    roleARN_h: sha256Hex(`role|${name}`).slice(0, 32),
    recordingGroup: { allSupported: true, includeGlobalResourceTypes: true, resourceTypesCount: 0, exclusionsCount: 0 },
    recordingFrequency: "CONTINUOUS",
  };
  if (o.recording !== undefined) {
    material.StatusRead = "present";
    material.recording = o.recording;
    if (o.lastStatus !== undefined) material.lastStatus = o.lastStatus;
  }
  const stable = sha256Hex(`recorder|${region}|${name}`).slice(0, 32);
  return {
    eid: eidFor("config.recorder", ACCOUNT, region as never, name),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${name}|${region}`),
    kind: "config.recorder",
    source: {
      api: "config:DescribeConfigurationRecorders",
      account: ACCOUNT,
      region: region as never,
      page: 1,
      response_sha256: sha256Hex(`page|${name}|${region}`),
      request: {},
    },
    resource: { type: "AWS::Config::ConfigurationRecorder", stable_id_h: stable, handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.name": "STR#2401" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function postureInput(records: EvidenceRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return selfInput([], { evidence: records, ...over });
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

// ---- INSPECTOR_OFF: two runs of insp.status through the real normaliser and the real differ ----

const INSPECTOR_ON = {
  state: "ENABLED",
  ec2: "ENABLED",
  ecr: "ENABLED",
  lambda: "ENABLED",
  lambda_code: "DISABLED",
} as const;

function inspectorDay(
  after: Parameters<typeof inspectorStatusRecord>[0],
  before: Parameters<typeof inspectorStatusRecord>[0],
) {
  const baseline = [inspectorStatusRecord(before)];
  const current = [inspectorStatusRecord(after)];
  const diff = diffEvidence({
    current,
    baseline,
    receipts: healthyReceipts(),
    now: Date.parse(NOW),
    hubAccount: ACCOUNT,
  });
  return selfInput([], { evidence: current, changes: diff.changes });
}

export const V024_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-024/pos/alert-cut-and-suppressors.json",
    fixture: {
      name: "a recorder stopped, flow logs deleted, suppressors in three tools, a service-linked role acting for a person",
      rule_id: "V-024",
      kind: "positive",
      input: selfInput(alertCutDay()),
      expect: {
        findings: 6,
        severities: { "check=ALERT_CUT_EVENT": "high", [`principal_h=${OUTSIDER_H}`]: "critical" },
        facts: [{ check: "ALERT_CUT_EVENT", calls: 2, attributed: 1, per_call: true }],
        titles: [
          "Another security tool's alarm switched off or told to look away",
          "Suppression rule written into a security tool",
        ],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-024/pos/self-alarm-path-flood-and-direct-use.json",
    fixture: {
      name: "Warden's own alarm and pager cut, a tamper read flooded, the deployer role used by hand",
      rule_id: "V-024",
      kind: "positive",
      input: selfInput(selfCutDay(), { self: { signals: [floodSignal()], learning_families: [] } }),
      expect: {
        findings: 4,
        severities: {
          "check=SELF_ALARM_PATH_CUT": "critical",
          "check=ALERT_CUT_FLOOD": "high",
          "check=DEPLOY_ROLE_DIRECT_USE": "medium",
        },
        facts: [{ check: "SELF_ALARM_PATH_CUT", calls: 1, targets: 1, alarms: 1, topics: 0, per_call: true }],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-024/neg/pipeline-reads-and-customer-alarms.json",
    fixture: {
      name: "the pipeline, the install's own upgrade, a customer's alarm, non-suppressing filters and refused calls",
      rule_id: "V-024",
      kind: "negative",
      input: selfInput(quietDay()),
      expect: { findings: 0, unobserved: false },
    },
  },
  {
    path: "fixtures/rules/V-024/pos/recorder-stopped-and-failing.json",
    fixture: {
      name: "a Config recorder that is stopped, and one that says it records while its last start failed",
      rule_id: "V-024",
      kind: "positive",
      input: postureInput([
        recorderRecord("default", { recording: false, lastStatus: "SUCCESS" }),
        recorderRecord("second", { recording: true, lastStatus: "FAILURE", region: REGION2 }),
      ]),
      expect: {
        findings: 2,
        severities: { "check=RECORDER_OFF": "medium" },
        facts: [{ check: "RECORDER_OFF", reason: "stopped" }],
        titles: ["AWS Config recorder is not recording"],
      },
    },
  },
  {
    path: "fixtures/rules/V-024/neg/recorder-recording-or-unread.json",
    fixture: {
      name: "a recorder that records, one whose status was not read",
      rule_id: "V-024",
      kind: "negative",
      input: postureInput([
        recorderRecord("default", { recording: true, lastStatus: "SUCCESS" }),
        recorderRecord("unread", { region: REGION2 }),
      ]),
      expect: { findings: 0, unobserved: false },
    },
  },
  {
    path: "fixtures/rules/V-024/pos/inspector-turned-off.json",
    fixture: {
      name: "Inspector's EC2 scanning was enabled at the last run and is disabled now",
      rule_id: "V-024",
      kind: "positive",
      input: inspectorDay({ ...INSPECTOR_ON, ec2: "DISABLED" }, INSPECTOR_ON),
      expect: {
        findings: 1,
        severities: { "check=INSPECTOR_OFF": "medium" },
        facts: [{ check: "INSPECTOR_OFF", off_ec2: true, off_account: false, services: 1 }],
        titles: ["Amazon Inspector was turned off"],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-024/neg/inspector-on-or-never-on.json",
    fixture: {
      name: "Inspector unchanged, and a scan type that was never on",
      rule_id: "V-024",
      kind: "negative",
      input: inspectorDay(INSPECTOR_ON, INSPECTOR_ON),
      expect: { findings: 0, unobserved: false },
    },
  },
  {
    path: "fixtures/rules/V-024/empty/events-receipt-failed.json",
    fixture: {
      name: "the cloudtrail-events receipt failed",
      rule_id: "V-024",
      kind: "empty",
      input: selfInput(alertCutDay(), {
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
          receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true },
    },
  },
];
