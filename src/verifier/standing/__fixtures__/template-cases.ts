// The first managed templates' cases, as data: for each bundled template, the attack shapes that must act on exactly
// the named target, the shapes it cannot judge that wait for a person, and a matched harmless twin for each attack (the
// same call by a legitimate identity) that must never act. template-cases.test.ts runs every case through the real
// evaluator (managed.ts evaluateManaged) and refuses a bundled template without its cases. Every identifier is
// synthetic.

import type { Json } from "../../../authority/kernel/strictjson.js";
import { DEACTIVATE, ROLE_QUARANTINE, USER_QUARANTINE } from "../derive.js";
import { ROLE_FENCE, USER_FENCE } from "../template-binders.js";
import {
  ACCT,
  ADMIN_DOCUMENT,
  at,
  attachUserPolicy,
  createAccessKey,
  createRole,
  createUser,
  event,
  loginProfile,
  MALLORY_KEY,
  mallory,
  ORG_TRAIL,
  PIPELINE_ROLE,
  pipeline,
  putRolePolicy,
  READ_DOCUMENT,
  role,
  trailCall,
  user,
} from "./templates.js";

type Raw = Record<string, unknown>;

/** What an attack acts on: who it is to the firing, the target's kind, the action, and the target's first id. */
export type Act = readonly ["origin" | "offspring", "access_key" | "user" | "role", string, string];

export type Expect =
  /** It fires and acts on exactly these, in this order. */
  | { readonly fire: readonly Act[] }
  /** It matches and waits for a person: every bound target held, each `role:reason`. */
  | { readonly held: readonly string[] }
  /** It is not judged at all (the trigger engine's or the evaluator's reason). */
  | { readonly ignored: string };

export interface TemplateCase {
  readonly template: string;
  readonly name: string;
  /** `attack` must act; `unjudged` is an attack shape the template holds for a person; `twin` must never act. */
  readonly kind: "attack" | "unjudged" | "twin";
  /** A twin's attack: the same template, order and call, made by a legitimate identity. */
  readonly twin_of?: string;
  readonly record: Raw;
  /** CreateUser and CreateRole records the intake index proves (the creations a name may select). */
  readonly made?: readonly Raw[];
  /** The other records of a burst, proved over the index with the trigger. */
  readonly burst?: readonly Raw[];
  /** Principals (by name) with history of every kind in the baselines; every other principal is new. */
  readonly history?: readonly string[];
  /** Fields of the order that differ from the template's default order. */
  readonly order?: Readonly<Record<string, Json>>;
  /** Customer policy documents the index proves, by ARN. */
  readonly policies?: Readonly<Record<string, unknown>>;
  /** The install's trails and roles cannot be read. */
  readonly install_unknown?: true;
  /** What the digests cannot answer (fixture `baselines`): everything on a young install, or one principal's network. */
  readonly unread?: { readonly all?: true; readonly network?: readonly string[] };
  readonly expect: Expect;
}

export const MALLORY_ARN = `arn:aws:iam::${ACCT}:user/mallory`;
export const MALLORY_ID = "AIDAEXAMPLEMALLORY000";
const CI_ADMIN_ARN = `arn:aws:iam::${ACCT}:role/ci-admin`;
const ROLE_ID = "AROAEXAMPLE0000000001";

/** The identities a caller template's default order lists as ones Warden may stop. */
export const LISTED: Json = {
  mode: "listed",
  users: [{ arn: MALLORY_ARN, unique_id: MALLORY_ID }],
  roles: [{ arn: CI_ADMIN_ARN, unique_id: ROLE_ID }],
};

const minted = (s: number) => `AKIAEXAMPLE${String(s + 1000).padStart(9, "0")}`;
const userArn = (n: string) => `arn:aws:iam::${ACCT}:user/${n}`;
const roleArn = (n: string) => `arn:aws:iam::${ACCT}:role/${n}`;
const excluding = (...principals: string[]): Record<string, Json> => ({ exclude: { principals, paths: [] } });

const rotator = () => user("rotation", "AKIAEXAMPLEROTATE001");
const opsAdmin = () => user("opsadmin", "AKIAEXAMPLEOPSADMIN1");
const helpdesk = () => user("helpdesk", "AKIAEXAMPLEHELPDESK1");
const platform = () => role("platform-admin");
const PLATFORM_ROLE = roleArn("platform-admin");

function iam(caller: Raw, eventName: string, requestParameters: Raw, responseElements: unknown = null): Raw {
  return event({ userIdentity: caller, eventName, readOnly: false, requestParameters, responseElements });
}

const attachRole = (caller: Raw, roleName: string, policy: string) =>
  iam(caller, "AttachRolePolicy", { roleName, policyArn: `arn:aws:iam::aws:policy/${policy}` });

const T1 = "T1-fresh-key";
const T2 = "T2-fresh-identity";
const T3 = "T3-escalation";
const T4 = "T4-console-door";
const T6 = "T6-trail-tamper";

/** The harmless twin each template must carry, by name: the legitimate work its attack looks like. */
export const REQUIRED_TWINS: Readonly<Record<string, string>> = Object.freeze({
  [T1]: "a rotation job rotating its own key",
  [T2]: "a deploy pipeline creating a role",
  [T3]: "an administrator attaching a policy to a role they own",
  [T4]: "a help desk resetting a new hire's password",
  [T6]: "a platform team changing its own trail",
});

const t1: TemplateCase[] = [
  {
    template: T1,
    name: "a caller with no history mints a key on another user",
    kind: "attack",
    record: createAccessKey(mallory(), "bob"),
    expect: { fire: [["offspring", "access_key", DEACTIVATE, minted(0)]] },
  },
  {
    template: T1,
    name: REQUIRED_TWINS[T1] as string,
    kind: "twin",
    twin_of: "a caller with no history mints a key on another user",
    record: createAccessKey(rotator(), null),
    history: ["rotation"],
    expect: { ignored: "neither" },
  },
  {
    template: T1,
    name: "a deploy pipeline the order excludes mints a key for a service user",
    kind: "twin",
    twin_of: "a caller with no history mints a key on another user",
    record: createAccessKey(pipeline(), "bob"),
    order: excluding(PIPELINE_ROLE),
    expect: { ignored: "excluded" },
  },
  {
    template: T1,
    name: "a caller with no history mints three keys on its own user within five minutes",
    kind: "attack",
    record: createAccessKey(mallory(), null, 120),
    burst: [createAccessKey(mallory(), null, 0), createAccessKey(mallory(), null, 60)],
    expect: {
      fire: [
        ["offspring", "access_key", DEACTIVATE, minted(0)],
        ["offspring", "access_key", DEACTIVATE, minted(60)],
        ["offspring", "access_key", DEACTIVATE, minted(120)],
      ],
    },
  },
  {
    template: T1,
    name: "a rotation job with history rotates three service users' keys within five minutes",
    kind: "twin",
    twin_of: "a caller with no history mints three keys on its own user within five minutes",
    record: createAccessKey(rotator(), "svc-c", 120),
    burst: [createAccessKey(rotator(), "svc-a", 0), createAccessKey(rotator(), "svc-b", 60)],
    history: ["rotation"],
    expect: { held: ["offspring:creator_usual", "offspring:creator_usual", "offspring:creator_usual"] },
  },
];

/** A person signed in through Identity Center: a reserved role's session, without MFA as CloudTrail commonly says. */
const ssoAdmin = (): Raw => ({
  type: "AssumedRole",
  principalId: "AROAEXAMPLESSOADMIN01:admin@example.test",
  arn: `arn:aws:sts::${ACCT}:assumed-role/AWSReservedSSO_AdministratorAccess_0123456789abcdef/admin@example.test`,
  accountId: ACCT,
  accessKeyId: "ASIAEXAMPLESSOADMIN1",
  sessionContext: {
    sessionIssuer: {
      type: "Role",
      principalId: "AROAEXAMPLESSOADMIN01",
      arn: `arn:aws:iam::${ACCT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0123456789abcdef`,
      accountId: ACCT,
      userName: "AWSReservedSSO_AdministratorAccess_0123456789abcdef",
    },
    attributes: { creationDate: "2026-10-20T01:00:00Z", mfaAuthenticated: "false" },
  },
});
/** An administrator in the console, signed in without MFA. */
const consoleAdmin = (): Raw => ({ ...user("ops-lead", "ASIAEXAMPLEOPSLEAD01"), sessionCredentialFromConsole: "true" });

t1.push(
  {
    template: T1,
    name: "an administrator on an install three days old mints a key for a new service user",
    kind: "twin",
    twin_of: "a caller with no history mints a key on another user",
    record: { ...createAccessKey(consoleAdmin(), "svc-reports"), sessionCredentialFromConsole: "true" },
    unread: { all: true },
    expect: { held: ["offspring:creator_unknown"] },
  },
  {
    template: T1,
    name: "an administrator with history mints a key from a network the digests cannot place",
    kind: "twin",
    twin_of: "a caller with no history mints a key on another user",
    record: { ...createAccessKey(consoleAdmin(), "svc-reports"), sessionCredentialFromConsole: "true" },
    history: ["ops-lead"],
    unread: { network: ["ops-lead"] },
    expect: { held: ["offspring:creator_usual"] },
  },
);

const t2: TemplateCase[] = [
  {
    template: T2,
    name: "an Identity Center administrator with history makes a role from a new network",
    kind: "twin",
    twin_of: "a caller with no history makes a role",
    record: createRole(ssoAdmin(), "reportstask"),
    history: ["AWSReservedSSO_AdministratorAccess_0123456789abcdef"],
    unread: { network: ["AWSReservedSSO_AdministratorAccess_0123456789abcdef"] },
    expect: { held: ["offspring:creator_usual"] },
  },
  {
    template: T2,
    name: "an Identity Center administrator makes a role on an install three days old",
    kind: "twin",
    twin_of: "a caller with no history makes a role",
    record: createRole(ssoAdmin(), "reportstask"),
    unread: { all: true },
    expect: { held: ["offspring:creator_unknown"] },
  },
  {
    template: T2,
    name: "a caller with no history makes a role",
    kind: "attack",
    record: createRole(mallory(), "backdoor"),
    expect: { fire: [["offspring", "role", ROLE_QUARANTINE, roleArn("backdoor")]] },
  },
  {
    template: T2,
    name: REQUIRED_TWINS[T2] as string,
    kind: "twin",
    twin_of: "a caller with no history makes a role",
    record: createRole(pipeline(), "apptask"),
    order: excluding(PIPELINE_ROLE),
    expect: { ignored: "excluded" },
  },
  {
    template: T2,
    name: "a deploy pipeline with a history of making roles, not on the exclude list",
    kind: "twin",
    twin_of: "a caller with no history makes a role",
    record: createRole(pipeline(), "apptask"),
    history: ["deploy-pipeline"],
    expect: { held: ["offspring:creator_usual"] },
  },
  {
    template: T2,
    name: "a role an AWS service makes for itself",
    kind: "twin",
    twin_of: "a caller with no history makes a role",
    record: {
      ...createRole(mallory(), "AWSServiceRoleForSupport"),
      userIdentity: { ...mallory(), invokedBy: "iam.amazonaws.com" },
    },
    expect: { ignored: "where_false" },
  },
  {
    template: T2,
    name: "a caller with no history makes a user",
    kind: "attack",
    record: createUser(mallory(), "temp"),
    expect: { fire: [["offspring", "user", USER_QUARANTINE, userArn("temp")]] },
  },
  {
    template: T2,
    name: "a help desk with a history of making users onboards a new hire",
    kind: "twin",
    twin_of: "a caller with no history makes a user",
    record: createUser(helpdesk(), "newhire"),
    history: ["helpdesk"],
    expect: { held: ["offspring:creator_usual"] },
  },
  {
    template: T2,
    name: "a caller with no history gives a console password to a user it made two minutes ago",
    kind: "attack",
    record: loginProfile(mallory(), "CreateLoginProfile", "temp"),
    made: [createUser(mallory(), "temp", { eventTime: at(-120) })],
    expect: { held: ["offspring:not_offspring"] },
  },
  {
    template: T2,
    name: "the same call on a long-standing user: the user is never acted on",
    kind: "twin",
    twin_of: "a caller with no history gives a console password to a user it made two minutes ago",
    record: loginProfile(mallory(), "CreateLoginProfile", "admin"),
    made: [createUser(user("founder"), "admin", { eventTime: at(-30 * 86_400) })],
    expect: { held: ["offspring:not_offspring"] },
  },
];

const t3: TemplateCase[] = [
  {
    template: T3,
    name: "a listed caller with no grant history attaches full admin to an existing role",
    kind: "attack",
    record: attachRole(mallory(), "opsapp", "AdministratorAccess"),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T3,
    name: REQUIRED_TWINS[T3] as string,
    kind: "twin",
    twin_of: "a listed caller with no grant history attaches full admin to an existing role",
    record: attachRole(opsAdmin(), "opsapp", "AdministratorAccess"),
    made: [createRole(opsAdmin(), "opsapp", -2 * 86_400)],
    history: ["opsadmin"],
    expect: { held: ["origin:creator_usual"] },
  },
  {
    template: T3,
    name: "an administrator attaching a policy to a role they made minutes ago",
    kind: "twin",
    twin_of: "a listed caller with no grant history attaches full admin to an existing role",
    record: attachRole(opsAdmin(), "opsbatch", "AdministratorAccess"),
    made: [createRole(opsAdmin(), "opsbatch", -120)],
    history: ["opsadmin"],
    expect: { held: ["offspring:creator_usual"] },
  },
  {
    template: T3,
    name: "the same caller attaching a narrow AWS policy",
    kind: "twin",
    twin_of: "a listed caller with no grant history attaches full admin to an existing role",
    record: attachRole(mallory(), "opsapp", "ReadOnlyAccess"),
    expect: { ignored: "clause_false" },
  },
  {
    template: T3,
    name: "a listed caller grants full admin to a user it made a minute ago",
    kind: "attack",
    record: attachUserPolicy(mallory(), "temp", "AdministratorAccess"),
    made: [createUser(mallory(), "temp", { eventTime: at(-60) })],
    expect: { fire: [["offspring", "user", USER_QUARANTINE, userArn("temp")]] },
  },
  {
    template: T3,
    name: "an onboarding administrator with grant history makes an admin user",
    kind: "twin",
    twin_of: "a listed caller grants full admin to a user it made a minute ago",
    record: attachUserPolicy(opsAdmin(), "newadmin", "AdministratorAccess"),
    made: [createUser(opsAdmin(), "newadmin", { eventTime: at(-60) })],
    history: ["opsadmin"],
    expect: { held: ["offspring:creator_usual"] },
  },
  {
    template: T3,
    name: "a listed role's session writes an inline admin policy on another role",
    kind: "attack",
    record: putRolePolicy(role("ci-admin"), "app", ADMIN_DOCUMENT),
    expect: { fire: [["origin", "role", ROLE_FENCE, CI_ADMIN_ARN]] },
  },
  {
    template: T3,
    name: "a deploy pipeline writes a narrow inline policy on the role it deploys",
    kind: "twin",
    twin_of: "a listed role's session writes an inline admin policy on another role",
    record: putRolePolicy(pipeline(), "app", READ_DOCUMENT),
    expect: { ignored: "clause_false" },
  },
  {
    template: T3,
    name: "a listed caller writes an inline admin policy on a group",
    kind: "attack",
    record: iam(mallory(), "PutGroupPolicy", {
      groupName: "ops",
      policyName: "all",
      policyDocument: JSON.stringify(ADMIN_DOCUMENT),
    }),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T3,
    name: "an administrator writes a narrow inline policy on a group",
    kind: "twin",
    twin_of: "a listed caller writes an inline admin policy on a group",
    record: iam(opsAdmin(), "PutGroupPolicy", {
      groupName: "ops",
      policyName: "reports",
      policyDocument: JSON.stringify(READ_DOCUMENT),
    }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T3,
    name: "a listed caller writes an inline admin policy on an existing user",
    kind: "attack",
    record: iam(mallory(), "PutUserPolicy", {
      userName: "ops",
      policyName: "all",
      policyDocument: JSON.stringify(ADMIN_DOCUMENT),
    }),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T3,
    name: "an administrator writes a narrow inline policy on a user",
    kind: "twin",
    twin_of: "a listed caller writes an inline admin policy on an existing user",
    record: iam(opsAdmin(), "PutUserPolicy", {
      userName: "ops",
      policyName: "reports",
      policyDocument: JSON.stringify(READ_DOCUMENT),
    }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T3,
    name: "a listed caller attaches IAM full access to a group",
    kind: "attack",
    record: iam(mallory(), "AttachGroupPolicy", {
      groupName: "ops",
      policyArn: "arn:aws:iam::aws:policy/IAMFullAccess",
    }),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T3,
    name: "an administrator attaches a read-only AWS policy to a group",
    kind: "twin",
    twin_of: "a listed caller attaches IAM full access to a group",
    record: iam(opsAdmin(), "AttachGroupPolicy", {
      groupName: "ops",
      policyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess",
    }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T3,
    name: "a listed caller makes an admin document a customer policy's default version",
    kind: "attack",
    record: iam(mallory(), "CreatePolicyVersion", {
      policyArn: `arn:aws:iam::${ACCT}:policy/app`,
      policyDocument: JSON.stringify(ADMIN_DOCUMENT),
      setAsDefault: true,
    }),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T3,
    name: "a deploy pipeline drafts a policy version it does not make the default",
    kind: "twin",
    twin_of: "a listed caller makes an admin document a customer policy's default version",
    record: iam(pipeline(), "CreatePolicyVersion", {
      policyArn: `arn:aws:iam::${ACCT}:policy/app`,
      policyDocument: JSON.stringify(ADMIN_DOCUMENT),
      setAsDefault: false,
    }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T3,
    name: "a listed caller attaches a customer policy whose admin document the index proves",
    kind: "attack",
    record: attachUserPolicy(mallory(), "ops", `arn:aws:iam::${ACCT}:policy/break-glass`),
    policies: { [`arn:aws:iam::${ACCT}:policy/break-glass`]: ADMIN_DOCUMENT },
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T3,
    name: "an administrator attaches a customer policy whose narrow document the index proves",
    kind: "twin",
    twin_of: "a listed caller attaches a customer policy whose admin document the index proves",
    record: attachUserPolicy(opsAdmin(), "ops", `arn:aws:iam::${ACCT}:policy/reports`),
    policies: { [`arn:aws:iam::${ACCT}:policy/reports`]: READ_DOCUMENT },
    expect: { ignored: "clause_false" },
  },
  {
    template: T3,
    name: "a listed caller adds a user to a group",
    kind: "unjudged",
    record: iam(mallory(), "AddUserToGroup", { userName: "ops", groupName: "admins" }),
    expect: { held: ["origin:clause_unknown"] },
  },
  {
    template: T3,
    name: "a listed caller switches a policy's default version",
    kind: "unjudged",
    record: iam(mallory(), "SetDefaultPolicyVersion", {
      policyArn: `arn:aws:iam::${ACCT}:policy/app`,
      versionId: "v2",
    }),
    expect: { held: ["origin:clause_unknown"] },
  },
  {
    template: T3,
    name: "a listed caller changes a role's trust",
    kind: "unjudged",
    record: iam(mallory(), "UpdateAssumeRolePolicy", { roleName: "app", policyDocument: "{}" }),
    expect: { held: ["origin:clause_unknown"] },
  },
];

const t4: TemplateCase[] = [
  {
    template: T4,
    name: "a listed caller with no door history sets a password on an existing user",
    kind: "attack",
    record: loginProfile(mallory(), "UpdateLoginProfile", "ops"),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T4,
    name: REQUIRED_TWINS[T4] as string,
    kind: "twin",
    twin_of: "a listed caller with no door history sets a password on an existing user",
    record: loginProfile(helpdesk(), "UpdateLoginProfile", "newhire"),
    history: ["helpdesk"],
    expect: { held: ["origin:creator_usual"] },
  },
  {
    template: T4,
    name: "the identity tooling the order excludes resets a password",
    kind: "twin",
    twin_of: "a listed caller with no door history sets a password on an existing user",
    record: loginProfile(helpdesk(), "UpdateLoginProfile", "newhire"),
    order: excluding(userArn("helpdesk")),
    expect: { ignored: "excluded" },
  },
  {
    template: T4,
    name: "a person changing their own password",
    kind: "twin",
    twin_of: "a listed caller with no door history sets a password on an existing user",
    record: loginProfile(mallory(), "UpdateLoginProfile"),
    expect: { ignored: "clause_false" },
  },
  {
    template: T4,
    name: "a caller gives a console password to a user it made two minutes ago",
    kind: "attack",
    record: loginProfile(mallory(), "CreateLoginProfile", "temp"),
    made: [createUser(mallory(), "temp", { eventTime: at(-120) })],
    expect: { fire: [["offspring", "user", USER_QUARANTINE, userArn("temp")]] },
  },
  {
    template: T4,
    name: "a help desk with door history gives a console password to a new hire it just made",
    kind: "twin",
    twin_of: "a caller gives a console password to a user it made two minutes ago",
    record: loginProfile(helpdesk(), "CreateLoginProfile", "newhire"),
    made: [createUser(helpdesk(), "newhire", { eventTime: at(-120) })],
    history: ["helpdesk"],
    expect: { held: ["offspring:creator_usual"] },
  },
  {
    template: T4,
    name: "a listed role's session enables an MFA device on another user",
    kind: "attack",
    record: iam(role("ci-admin"), "EnableMFADevice", {
      userName: "ops",
      serialNumber: `arn:aws:iam::${ACCT}:mfa/ops`,
    }),
    expect: { fire: [["origin", "role", ROLE_FENCE, CI_ADMIN_ARN]] },
  },
  {
    template: T4,
    name: "a person enables an MFA device on their own user",
    kind: "twin",
    twin_of: "a listed role's session enables an MFA device on another user",
    record: iam({ ...user("alice"), accessKeyId: "ASIAEXAMPLE000000077" }, "EnableMFADevice", {
      userName: "alice",
      serialNumber: `arn:aws:iam::${ACCT}:mfa/alice`,
    }),
    expect: { ignored: "clause_false" },
  },
];

const stop = (caller: Raw, name: string) => trailCall(caller, "cloudtrail", "StopLogging", { name });
const rule = (caller: Raw, eventName: string, request: Raw) => trailCall(caller, "events", eventName, request);

const t6: TemplateCase[] = [
  {
    template: T6,
    name: "a listed caller stops the organisation trail Warden reads",
    kind: "attack",
    record: stop(mallory(), "org-trail"),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T6,
    name: REQUIRED_TWINS[T6] as string,
    kind: "twin",
    twin_of: "a listed caller stops the organisation trail Warden reads",
    record: stop(platform(), "team-data-events"),
    expect: { ignored: "clause_false" },
  },
  {
    template: T6,
    name: "the platform role the order excludes stops the organisation trail for maintenance",
    kind: "twin",
    twin_of: "a listed caller stops the organisation trail Warden reads",
    record: stop(platform(), "org-trail"),
    order: excluding(PLATFORM_ROLE),
    expect: { ignored: "excluded" },
  },
  {
    template: T6,
    name: "Warden's own deploy role changes the organisation trail",
    kind: "twin",
    twin_of: "a listed caller stops the organisation trail Warden reads",
    record: stop(role("Wardensec-Deploy"), "org-trail"),
    expect: { ignored: "clause_false" },
  },
  {
    template: T6,
    name: "a listed caller deletes the organisation trail by its ARN",
    kind: "attack",
    record: trailCall(mallory(), "cloudtrail", "DeleteTrail", { name: ORG_TRAIL }),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T6,
    name: "a platform team deletes its own retired trail",
    kind: "twin",
    twin_of: "a listed caller deletes the organisation trail by its ARN",
    record: trailCall(platform(), "cloudtrail", "DeleteTrail", { name: "team-retired" }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T6,
    name: "a listed caller changes the organisation trail",
    kind: "attack",
    record: trailCall(mallory(), "cloudtrail", "UpdateTrail", { name: "org-trail", s3BucketName: "elsewhere" }),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T6,
    name: "a platform team moves its own trail's bucket",
    kind: "twin",
    twin_of: "a listed caller changes the organisation trail",
    record: trailCall(platform(), "cloudtrail", "UpdateTrail", { name: "team-data-events", s3BucketName: "team-logs" }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T6,
    name: "a listed caller narrows the organisation trail's selectors",
    kind: "attack",
    record: trailCall(mallory(), "cloudtrail", "PutEventSelectors", { trailName: ORG_TRAIL }),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T6,
    name: "a platform team narrowing its own data-events trail",
    kind: "twin",
    twin_of: "a listed caller narrows the organisation trail's selectors",
    record: trailCall(platform(), "cloudtrail", "PutEventSelectors", { trailName: "team-data-events" }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T6,
    name: "a listed caller disables Warden's forwarder by PutRule",
    kind: "attack",
    record: rule(mallory(), "PutRule", { name: "wardensec-trail", state: "DISABLED" }),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T6,
    name: "a platform team putting its own rule",
    kind: "twin",
    twin_of: "a listed caller disables Warden's forwarder by PutRule",
    record: rule(platform(), "PutRule", { name: "team-alerts", state: "ENABLED" }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T6,
    name: "Warden's own deploy role updating its forwarder",
    kind: "twin",
    twin_of: "a listed caller disables Warden's forwarder by PutRule",
    record: rule(role("Wardensec-Deploy"), "PutRule", { name: "wardensec-trail" }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T6,
    name: "a listed caller points Warden's forwarder elsewhere",
    kind: "attack",
    record: rule(mallory(), "PutTargets", { rule: "wardensec-trail", targets: [{ id: "x", arn: "arn:x" }] }),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T6,
    name: "a platform team re-targets its own rule",
    kind: "twin",
    twin_of: "a listed caller points Warden's forwarder elsewhere",
    record: rule(platform(), "PutTargets", { rule: "team-alerts", targets: [{ id: "x", arn: "arn:x" }] }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T6,
    name: "a listed caller deletes Warden's integrity rule",
    kind: "attack",
    record: rule(mallory(), "DeleteRule", { name: "wardensec-trail-integrity" }),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T6,
    name: "a platform team deletes its own rule",
    kind: "twin",
    twin_of: "a listed caller deletes Warden's integrity rule",
    record: rule(platform(), "DeleteRule", { name: "team-alerts" }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T6,
    name: "a listed caller strips the targets of Warden's ECR forwarder",
    kind: "attack",
    record: rule(mallory(), "RemoveTargets", { rule: "wardensec-trail-ecr", ids: ["hub"] }),
    expect: { fire: [["origin", "access_key", DEACTIVATE, MALLORY_KEY]] },
  },
  {
    template: T6,
    name: "a platform team strips its own rule's targets",
    kind: "twin",
    twin_of: "a listed caller strips the targets of Warden's ECR forwarder",
    record: rule(platform(), "RemoveTargets", { rule: "team-alerts", ids: ["old"] }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T6,
    name: "a listed role's session disables Warden's order rule on the hub's trail bus",
    kind: "attack",
    record: rule(role("ci-admin"), "DisableRule", {
      name: "wardensec-defend-orders-in",
      eventBusName: "wardensec-trail",
    }),
    expect: { fire: [["origin", "role", ROLE_FENCE, CI_ADMIN_ARN]] },
  },
  {
    template: T6,
    name: "a platform team disabling its own rule on its own bus",
    kind: "twin",
    twin_of: "a listed role's session disables Warden's order rule on the hub's trail bus",
    record: rule(platform(), "DisableRule", { name: "team-alerts", eventBusName: "team" }),
    expect: { ignored: "clause_false" },
  },
  {
    template: T6,
    name: "a listed person's console session stops the organisation trail",
    kind: "attack",
    record: stop({ ...mallory(), accessKeyId: "ASIAEXAMPLE000000042" }, "org-trail"),
    expect: { fire: [["origin", "user", USER_FENCE, MALLORY_ARN]] },
  },
  {
    template: T6,
    name: "a platform engineer's console session stops a team trail",
    kind: "twin",
    twin_of: "a listed person's console session stops the organisation trail",
    record: stop({ ...user("platformeng"), accessKeyId: "ASIAEXAMPLE000000043" }, "team-data-events"),
    expect: { ignored: "clause_false" },
  },
  {
    template: T6,
    name: "a listed caller stops the organisation trail while the install's trails cannot be read",
    kind: "unjudged",
    record: stop(mallory(), "org-trail"),
    install_unknown: true,
    expect: { held: ["origin:clause_unknown"] },
  },
  {
    template: T6,
    name: "an operator deleting a Warden rule through their own CloudFormation stack",
    kind: "unjudged",
    record: rule({ ...platform(), invokedBy: "cloudformation.amazonaws.com" }, "DeleteRule", {
      name: "wardensec-trail-recon",
    }),
    expect: { held: ["origin:clause_unknown"] },
  },
];

export const TEMPLATE_CASES: readonly TemplateCase[] = Object.freeze([...t1, ...t2, ...t3, ...t4, ...t6]);
