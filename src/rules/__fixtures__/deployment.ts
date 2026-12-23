// A fresh install's own deployment as the run reads it, in the shapes a live install's trail holds: CloudFormation
// building the stacks as the deploy role (alarms, roles, policies, bucket lifecycles), the gate opening and closing the
// deploy window on that role, and an administrator's teardown of an earlier install hours before. Every id is a keyed
// hash derived from a label. Nothing here names a real estate.
import type { EventRecord, EvidenceRecord, KeyedHash } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import { roleKey } from "../../normalise/lineage.js";
import { keyedDeploymentWriters, keyedDeployRoles } from "../../run/self.js";
import type { RuleCtxInput } from "../ctx.js";
import { ACCOUNT, accessKeyRecord, ahashOf, baseInput, event, NOW } from "./estate.js";

export const keyed = (v: string): KeyedHash => sha256Hex(`k|${v}`).slice(0, 32);
const role = (name: string): string => `arn:aws:iam::${ACCOUNT}:role/${name}`;
const session = (name: string, s: string): string => `arn:aws:sts::${ACCOUNT}:assumed-role/${name}/${s}`;

export const SELF_DEPLOY = keyedDeployRoles({ partition: "aws", hub_account: ACCOUNT }, keyed, roleKey, "1");
export const DEPLOY_H = keyed(role("Wardensec-Deploy"));
export const GATE_H = keyed(role("Wardensec-Gate"));
export const INSTALLER_H = keyed(role("Wardensec-Installer"));
export const ADMIN_H = keyed(role("AWSReservedSSO_AdministratorAccess_0a1b2c3d4e5f6a7b"));
export const OTHER_ROLE_NAME_H = keyed(roleKey(ACCOUNT, "payments-api"));
export const OWN_ALARM_H = keyed("wardensec-deadman");

const NOW_MS = Date.parse(NOW);
export const at = (minutes: number): string => new Date(NOW_MS + minutes * 60_000).toISOString();

let n = 0;
const tid = (): string => `t/0f214000-0000-4000-8000-${String(++n).padStart(12, "0")}`;

interface Call {
  readonly name: string;
  readonly source?: string;
  readonly min: number;
  readonly request?: EventRecord["request"];
  readonly roleName_h?: KeyedHash;
  readonly error?: string;
  // The service that made the call for the session (CloudTrail's invokedBy).
  readonly via?: string;
}

function as(issuer: string, issuerH: KeyedHash, sess: string, c: Call, own: boolean): EventRecord {
  const e = event({
    tid: tid(),
    time: at(c.min),
    name: c.name,
    source: c.source ?? "iam.amazonaws.com",
    principal_h: keyed(session(issuer, sess)),
    session_issuer_h: issuerH,
    access_key_h: keyed(`ASIA|${issuer}|${sess}`),
    type: "AssumedRole",
    ...(own ? { invoked_by: "cloudformation.amazonaws.com" } : c.via === undefined ? {} : { invoked_by: c.via }),
    ...(c.error === undefined ? {} : { error_code: c.error }),
    ...(c.request === undefined ? {} : { request: c.request }),
  });
  e.principal = { ...e.principal, session_issuer_type: "Role", ...(own && { wd_own: true }) };
  if (c.roleName_h !== undefined) e.lineage = { role_h: c.roleName_h };
  return e;
}

/** The deploy role as CloudFormation invokes it (the normaliser's `wd_own`). */
export const cfn = (c: Call): EventRecord => as("Wardensec-Deploy", DEPLOY_H, "AWSCloudFormation", c, true);
/** The deploy role's session used directly: no CloudFormation behind it. */
export const direct = (c: Call): EventRecord => as("Wardensec-Deploy", DEPLOY_H, "borrowed", c, false);
export const gate = (c: Call): EventRecord => as("Wardensec-Gate", GATE_H, "reconcile", c, false);
export const installer = (c: Call): EventRecord => as("Wardensec-Installer", INSTALLER_H, "setup", c, false);
export const admin = (c: Call): EventRecord =>
  as("AWSReservedSSO_AdministratorAccess_0a1b2c3d4e5f6a7b", ADMIN_H, "ops", c, false);

// Wardensec-Deploy-1..6 as a call names them: the run's handle for each policy ARN.
const approved = { "deployWindow.approved": true };
const marker = { ...approved, "deployWindow.keys": 1, "deployWindow.key_h.0": keyed("lease") };
const lease = (min: number) => ({
  ...marker,
  "deployWindow.lease_h": keyed("lease"),
  "deployWindow.expires": Date.parse(at(min + 20)),
});
const policy = (i: number): EventRecord["request"] => ({
  ...approved,
  policyArn: `res-${9101 + i}`,
  policyArn_h: keyed(`arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${i + 1}`),
});

/** The window calls naming the deploy role, by `who`: a lease write and six attaches, then the reverse. */
export function windowOpen(min: number, who: (c: Call) => EventRecord = gate): EventRecord[] {
  return [
    who({ name: "TagRole", min, roleName_h: SELF_DEPLOY.name_h, request: lease(min) }),
    ...Array.from({ length: 6 }, (_, i) =>
      who({ name: "AttachRolePolicy", min: min + 0.1 * (i + 1), roleName_h: SELF_DEPLOY.name_h, request: policy(i) }),
    ),
  ];
}
export function windowClose(min: number, who: (c: Call) => EventRecord = gate, count = 6): EventRecord[] {
  return [
    who({ name: "UntagRole", min, roleName_h: SELF_DEPLOY.name_h, request: marker }),
    ...Array.from({ length: count }, (_, i) =>
      who({ name: "DetachRolePolicy", min: min + 0.1 * (i + 1), roleName_h: SELF_DEPLOY.name_h, request: policy(i) }),
    ),
  ];
}
/** The lease written again, as an opener that waits for its stack does. */
export const renew = (min: number): EventRecord =>
  gate({ name: "TagRole", min, roleName_h: SELF_DEPLOY.name_h, request: lease(min) });

/** What CloudFormation does as the deploy role while the stacks are built, at `min` on. */
export function stackBuild(min: number, by: (c: Call) => EventRecord = cfn): EventRecord[] {
  return [
    by({ name: "CreateRole", min, roleName_h: OTHER_ROLE_NAME_H }),
    by({ name: "AttachRolePolicy", min: min + 0.5, roleName_h: OTHER_ROLE_NAME_H }),
    by({
      name: "PutMetricAlarm",
      source: "monitoring.amazonaws.com",
      min: min + 1,
      request: { alarmName_h: OWN_ALARM_H },
    }),
    by({ name: "PutBucketLifecycle", source: "s3.amazonaws.com", min: min + 1.5 }),
  ];
}

/** An earlier install's teardown by an administrator: its own alarms and metric filters deleted. */
export function teardown(min: number): EventRecord[] {
  return [
    admin({
      name: "DeleteAlarms",
      source: "monitoring.amazonaws.com",
      min,
      request: { "alarmNames_h.count": 1, "alarmNames_h.0": OWN_ALARM_H },
    }),
    admin({ name: "DeleteMetricFilter", source: "logs.amazonaws.com", min: min + 1 }),
  ];
}

/** A role the run read, created `daysAgo` days before NOW: the install's own roles are young on its first day. */
export function roleRecord(arnH: KeyedHash, daysAgo: number, account = ACCOUNT): EvidenceRecord {
  const base = accessKeyRecord(`role-${arnH}`, arnH, "Active", account);
  const material = { Arn_h: arnH, CreateDate: new Date(NOW_MS - daysAgo * 86_400_000).toISOString() };
  return {
    ...base,
    kind: "iam.role",
    resource: { ...base.resource, type: "AWS::IAM::Role", stable_id_h: arnH },
    material,
    ahash: ahashOf(material, {}),
  };
}

/** A run over `events` on an install whose deploy and gate roles are a day old. */
export function deployInput(
  events: EventRecord[],
  o: { readonly watching?: string; readonly read_end?: string } = {},
): RuleCtxInput {
  const base = baseInput({ events, evidence: [roleRecord(DEPLOY_H, 1), roleRecord(GATE_H, 1)] });
  return {
    ...base,
    run: {
      ...base.run,
      self_principals_h: [GATE_H],
      self_deployment_writers_h: keyedDeploymentWriters({ partition: "aws", hub_account: ACCOUNT }, keyed),
      self_setup_h: [DEPLOY_H, INSTALLER_H],
      self_alarm_path_h: { alarms: [OWN_ALARM_H], topics: [], rules: [], log_groups: [] },
      self_deploy: SELF_DEPLOY,
      ...(o.watching === undefined ? {} : { watching_since: o.watching }),
      ...(o.read_end === undefined ? {} : { read_end: o.read_end }),
    },
  } as RuleCtxInput;
}
