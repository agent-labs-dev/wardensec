// V-022 scenarios: builders for credential-report rows, IAM users, SAML providers and identity-family events, and
// the fixtures/rules/V-022/* files tools/gen-rule-fixtures.ts writes from V022_FIXTURES. Nothing here names a real
// estate; ids are 123456789012-style.
import type { z } from "zod";
import type { EventRecord, EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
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
  OTHER_ACCOUNT,
  RUN_ID,
  receipt,
} from "./estate.js";

const h = (s: string): KeyedHash => sha256Hex(s).slice(0, 32);

export const ROOT_ARN_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:root`);
export const ALICE_ARN_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/alice`);
export const BOB_ARN_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/bob`);
export const CARA_ARN_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/cara`);
export const ADMIN_ARN_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:user/admin`);
export const SSO_ROLE_H: KeyedHash = h(`arn:aws:sts::${ACCOUNT}:assumed-role/sso-admin/alice`);
export const DEPLOYER_H: KeyedHash = h(`arn:aws:sts::${ACCOUNT}:assumed-role/iac-deployer/run`);
export const DEPLOYER_ISSUER_H: KeyedHash = h(`arn:aws:iam::${ACCOUNT}:role/iac-deployer`);
// Identity Center's provider and the role that trusts it; a second provider nothing trusts (a leftover).
export const SSO_PROVIDER_ARN = `arn:aws:iam::${ACCOUNT}:saml-provider/sso`;
export const LEFTOVER_PROVIDER_ARN = `arn:aws:iam::${ACCOUNT}:saml-provider/leftover`;
export const SSO_ROLE_ID = "AROAEXAMPLE0000000001";

let userHandleCounter = 100;
export function nextUserHandle(): `user-${number}` {
  userHandleCounter += 1;
  return `user-${userHandleCounter}`;
}

const minutes = (n: number, from: string = NOW): string => new Date(Date.parse(from) + n * 60_000).toISOString();
export const T_MINUS = (n: number): string => minutes(-n);

export interface ReportRowOpts {
  account?: string;
  is_root?: boolean;
  password_enabled?: boolean;
  mfa_active?: boolean;
  key_1_active?: boolean;
  key_2_active?: boolean;
  root_access_keys_present?: boolean;
}

// An iam.credential_report record as run/pages + normalise/kinds emit it: `arn` → `arn_h`, `is_root` from the join,
// booleans coerced; root's `password_enabled` ("not_supported") is dropped. The user name is a side-table handle.
export function credentialReportRecord(arn: string, arnH: KeyedHash, opts: ReportRowOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const material: Record<string, JsonValue> = {
    arn_h: arnH,
    user_creation_time: "2021-01-01T00:00:00.000Z",
    mfa_active: opts.mfa_active ?? true,
    access_key_1_active: opts.key_1_active ?? false,
    access_key_2_active: opts.key_2_active ?? false,
    cert_1_active: false,
    cert_2_active: false,
    is_root: opts.is_root ?? false,
  };
  if (opts.password_enabled !== undefined) material.password_enabled = opts.password_enabled;
  if (opts.root_access_keys_present !== undefined) material.root_access_keys_present = opts.root_access_keys_present;
  return {
    eid: eidFor("iam.credential_report", account, "global", arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: "iam.credential_report",
    source: {
      api: "iam:GetCredentialReport",
      account,
      region: "global",
      page: 1,
      response_sha256: sha256Hex("credential-report"),
      request: {},
    },
    resource: { type: "AWS::IAM::CredentialReportRow", stable_id_h: arnH, handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: { password_last_used: "2026-09-07T00:00:00.000Z" },
    untrusted: { "material.user": "STR#0007" },
    fingerprints: {},
    asset_class: "identity",
    collector_run_id: RUN_ID,
  };
}

// An iam.user record (GetAccountAuthorizationDetails): the ARN keyed-hashes to `Arn_h`.
export function iamUserRecord(userId: string, arnH: KeyedHash, account = ACCOUNT): EvidenceRecord {
  const material = { Arn_h: arnH, CreateDate: "2021-01-01T00:00:00.000Z" };
  return {
    eid: eidFor("iam.user", account, "global", userId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${userId}`),
    kind: "iam.user",
    source: {
      api: "iam:GetAccountAuthorizationDetails",
      account,
      region: "global",
      page: 1,
      response_sha256: sha256Hex("gaad"),
      request: { MaxItems: 1000 },
    },
    resource: { type: "AWS::IAM::User", stable_id_h: h(userId), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.UserName": "STR#0008", "material.Path": "STR#0009" },
    fingerprints: {},
    asset_class: "identity",
    collector_run_id: RUN_ID,
  };
}

// An iam.saml_provider record (GetSAMLProvider): the ARN keys to `Arn_h` and `resource.stable_id_h` alike, and the
// metadata document lands only as the collector's digest, keyed, and its size.
export function samlProviderRecord(arn: string, account = ACCOUNT): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    Arn_h: h(arn),
    CreateDate: "2022-01-01T00:00:00.000Z",
    SAMLMetadataDocumentSha256_h: h(sha256Hex(`metadata|${arn}`)),
    SAMLMetadataDocumentBytes: 2048,
  };
  return {
    eid: eidFor("iam.saml_provider", account, "global", arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: "iam.saml_provider",
    source: {
      api: "iam:GetSAMLProvider",
      account,
      region: "global",
      page: 1,
      response_sha256: sha256Hex(`saml|${arn}`),
      request: {},
    },
    resource: { type: "AWS::IAM::SAMLProvider", stable_id_h: h(arn), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: "identity",
    collector_run_id: RUN_ID,
  };
}

export interface SamlRoleOpts {
  account?: string;
  // Deny names the provider without trusting it.
  effect?: "Allow" | "Deny";
}

// An iam.role record (GetAccountAuthorizationDetails) of the Identity Center shape: one statement naming a SAML
// provider as normalisePolicyDocument leaves it, the provider ARN keyed to the hash its own record carries and the
// audience value keyed; the reserved path survives only as `RoleClass`.
export function samlRoleRecord(roleId: string, providerArn: string, opts: SamlRoleOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const material: Record<string, JsonValue> = {
    Arn_h: h(`arn:aws:iam::${account}:role/aws-reserved/sso.amazonaws.com/${roleId}`),
    CreateDate: "2022-01-01T00:00:00.000Z",
    AssumeRolePolicyDocument: {
      Version: "2012-10-17",
      Statement: [
        {
          Effect: opts.effect ?? "Allow",
          Action: ["sts:AssumeRoleWithSAML", "sts:TagSession"],
          Principal: { Federated: [{ h: h(providerArn), kind: "saml" }] },
          Condition: [{ op: "StringEquals", key: "SAML:aud", values: [h("https://signin.aws.amazon.com/saml")] }],
        },
      ],
    },
    AttachedManagedPolicies: [],
    RolePolicyList: [],
    InstanceProfileList: [],
    RoleLastUsedRead: true,
    RoleClass: "sso_reserved",
  };
  return {
    eid: eidFor("iam.role", account, "global", roleId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${roleId}`),
    kind: "iam.role",
    source: {
      api: "iam:GetAccountAuthorizationDetails",
      account,
      region: "global",
      page: 1,
      response_sha256: sha256Hex("gaad"),
      request: { MaxItems: 1000 },
    },
    resource: { type: "AWS::IAM::Role", stable_id_h: h(roleId), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: { RoleLastUsed: { LastUsedDate: "2026-09-07T00:00:00.000Z", Region: "us-east-1" } },
    untrusted: { "material.RoleName": "STR#0010", "material.Path": "STR#0011" },
    fingerprints: {},
    asset_class: "identity",
    collector_run_id: RUN_ID,
  };
}

export interface IdentityEventOpts extends EventOpts {
  mfa?: boolean;
  read_only?: boolean;
  request?: EventRecord["request"];
  handle?: `user-${number}`;
  in_org?: boolean;
  resources?: EventRecord["resources"];
}

// estate.event() with the principal, request and resource fields the identity family carries.
export function identityEvent(opts: IdentityEventOpts = {}): EventRecord {
  const { mfa, read_only, request, handle, in_org, resources, ...base } = opts;
  const e = event(base);
  return {
    ...e,
    read_only: read_only ?? e.read_only,
    request: request ?? {},
    resources: resources ?? e.resources,
    principal: {
      ...e.principal,
      handle: handle ?? nextUserHandle(),
      mfa: mfa ?? false,
      in_org: in_org ?? true,
    },
  };
}

export interface ConsoleLoginOpts {
  principal_h: KeyedHash;
  type?: EventRecord["principal"]["type"];
  mfa?: boolean;
  result?: "Success" | "Failure";
  time?: string;
  account?: string;
  region?: string;
  handle?: `user-${number}`;
}

// signin.amazonaws.com ConsoleLogin: MFAUsed and the response verdict as normalise/events keeps them.
export function consoleLogin(opts: ConsoleLoginOpts): EventRecord {
  const mfa = opts.mfa ?? false;
  return identityEvent({
    name: "ConsoleLogin",
    source: "signin.amazonaws.com",
    principal_h: opts.principal_h,
    type: opts.type ?? "IAMUser",
    mfa,
    read_only: false,
    request: { MFAUsed: mfa ? "Yes" : "No", ConsoleLogin: opts.result ?? "Success" },
    ua_class: "console",
    ...(opts.time !== undefined ? { time: opts.time } : {}),
    ...(opts.account !== undefined ? { account: opts.account } : {}),
    ...(opts.region !== undefined ? { region: opts.region } : {}),
    ...(opts.handle !== undefined ? { handle: opts.handle } : {}),
  });
}

export interface RootEventOpts {
  name?: string;
  source?: string;
  time?: string;
  region?: string;
  read_only?: boolean;
  invoked_by?: string;
  error_code?: string;
  account?: string;
  handle?: `user-${number}`;
}

export function rootEvent(opts: RootEventOpts = {}): EventRecord {
  return identityEvent({
    name: opts.name ?? "CreateAccessKey",
    source: opts.source ?? "iam.amazonaws.com",
    principal_h: ROOT_ARN_H,
    type: "Root",
    read_only: opts.read_only ?? false,
    ...(opts.time !== undefined ? { time: opts.time } : {}),
    ...(opts.region !== undefined ? { region: opts.region } : {}),
    ...(opts.invoked_by !== undefined ? { invoked_by: opts.invoked_by } : {}),
    ...(opts.error_code !== undefined ? { error_code: opts.error_code } : {}),
    ...(opts.account !== undefined ? { account: opts.account } : {}),
    ...(opts.handle !== undefined ? { handle: opts.handle } : {}),
  });
}

export interface TargetedEventOpts {
  name: string;
  actor_h: KeyedHash;
  // The AWS::IAM::User resource the record names; absent = the event carries no resource.
  target_h?: KeyedHash;
  time?: string;
  error_code?: string;
  is_deployer?: boolean;
  type?: EventRecord["principal"]["type"];
  session_issuer_h?: KeyedHash;
  account?: string;
  region?: string;
  handle?: `user-${number}`;
  target_handle?: `res-${number}`;
}

// CreateUser / CreateLoginProfile / UpdateLoginProfile / DeactivateMFADevice / DeleteVirtualMFADevice.
export function targetedEvent(opts: TargetedEventOpts): EventRecord {
  return identityEvent({
    name: opts.name,
    principal_h: opts.actor_h,
    type: opts.type ?? "IAMUser",
    read_only: false,
    resources:
      opts.target_h === undefined
        ? []
        : [{ type: "AWS::IAM::User", arn_h: opts.target_h, handle: opts.target_handle ?? nextHandle() }],
    ...(opts.time !== undefined ? { time: opts.time } : {}),
    ...(opts.error_code !== undefined ? { error_code: opts.error_code } : {}),
    ...(opts.is_deployer !== undefined ? { is_deployer: opts.is_deployer } : {}),
    ...(opts.session_issuer_h !== undefined ? { session_issuer_h: opts.session_issuer_h } : {}),
    ...(opts.account !== undefined ? { account: opts.account } : {}),
    ...(opts.region !== undefined ? { region: opts.region } : {}),
    ...(opts.handle !== undefined ? { handle: opts.handle } : {}),
  });
}

// ---- scenarios ----------------------------------------------------------------------------------------------

// Root with two keys and no MFA, alice with a password and no MFA, bob with a password and MFA, an SSO provider
// and the Identity Center role that trusts it.
export function v022PostureEstate(): { evidence: EvidenceRecord[] } {
  return {
    evidence: [
      credentialReportRecord(`arn:aws:iam::${ACCOUNT}:root`, ROOT_ARN_H, {
        is_root: true,
        mfa_active: false,
        key_1_active: true,
        key_2_active: true,
      }),
      credentialReportRecord(`arn:aws:iam::${ACCOUNT}:user/alice`, ALICE_ARN_H, {
        password_enabled: true,
        mfa_active: false,
      }),
      credentialReportRecord(`arn:aws:iam::${ACCOUNT}:user/bob`, BOB_ARN_H, {
        password_enabled: true,
        mfa_active: true,
      }),
      iamUserRecord("AIDAEXAMPLE0000000001", ALICE_ARN_H),
      iamUserRecord("AIDAEXAMPLE0000000002", BOB_ARN_H),
      samlProviderRecord(SSO_PROVIDER_ARN),
      samlRoleRecord(SSO_ROLE_ID, SSO_PROVIDER_ARN),
    ],
  };
}

// A healthy report and a federated estate, then: root signs in without MFA and mints a key; alice (IAM user)
// signs in without MFA; admin adds a login profile to bob; admin deactivates cara's MFA device.
export function v022ActivityEstate(): { evidence: EvidenceRecord[]; events: EventRecord[] } {
  return {
    evidence: [
      credentialReportRecord(`arn:aws:iam::${ACCOUNT}:root`, ROOT_ARN_H, { is_root: true, mfa_active: true }),
      credentialReportRecord(`arn:aws:iam::${ACCOUNT}:user/alice`, ALICE_ARN_H, {
        password_enabled: true,
        mfa_active: true,
      }),
      credentialReportRecord(`arn:aws:iam::${ACCOUNT}:user/bob`, BOB_ARN_H, { password_enabled: false }),
      iamUserRecord("AIDAEXAMPLE0000000001", ALICE_ARN_H),
      iamUserRecord("AIDAEXAMPLE0000000002", BOB_ARN_H),
      iamUserRecord("AIDAEXAMPLE0000000003", CARA_ARN_H),
      iamUserRecord("AIDAEXAMPLE0000000004", ADMIN_ARN_H),
      samlProviderRecord(SSO_PROVIDER_ARN),
      samlRoleRecord(SSO_ROLE_ID, SSO_PROVIDER_ARN),
    ],
    events: [
      consoleLogin({ principal_h: ROOT_ARN_H, type: "Root", mfa: false, time: T_MINUS(600), handle: "user-1" }),
      rootEvent({ name: "CreateAccessKey", time: T_MINUS(598), handle: "user-1" }),
      consoleLogin({ principal_h: ALICE_ARN_H, mfa: false, time: T_MINUS(300), handle: "user-2" }),
      targetedEvent({
        name: "CreateLoginProfile",
        actor_h: ADMIN_ARN_H,
        target_h: BOB_ARN_H,
        time: T_MINUS(120),
        handle: "user-3",
      }),
      targetedEvent({
        name: "DeactivateMFADevice",
        actor_h: ADMIN_ARN_H,
        target_h: CARA_ARN_H,
        time: T_MINUS(90),
        handle: "user-3",
      }),
    ],
  };
}

// Everything the rule must stay silent on: a clean report, federated sign-ins without MFAUsed, a V-003 chain, a
// service acting for root, an IAM-user sign-in with MFA where console passwords are the baseline, a
// denied deactivation, and a sign-in from another account's federated role.
export function v022QuietEstate(): { evidence: EvidenceRecord[]; events: EventRecord[] } {
  return {
    evidence: [
      credentialReportRecord(`arn:aws:iam::${ACCOUNT}:root`, ROOT_ARN_H, { is_root: true, mfa_active: true }),
      credentialReportRecord(`arn:aws:iam::${ACCOUNT}:user/alice`, ALICE_ARN_H, {
        password_enabled: true,
        mfa_active: true,
      }),
      credentialReportRecord(`arn:aws:iam::${ACCOUNT}:user/bob`, BOB_ARN_H, {
        password_enabled: false,
        mfa_active: false,
        key_1_active: true,
      }),
      iamUserRecord("AIDAEXAMPLE0000000001", ALICE_ARN_H),
      iamUserRecord("AIDAEXAMPLE0000000002", BOB_ARN_H),
    ],
    events: [
      consoleLogin({ principal_h: SSO_ROLE_H, type: "AssumedRole", mfa: false, time: T_MINUS(700) }),
      consoleLogin({ principal_h: SSO_ROLE_H, type: "FederatedUser", mfa: false, time: T_MINUS(690) }),
      consoleLogin({ principal_h: ALICE_ARN_H, mfa: true, time: T_MINUS(500) }),
      targetedEvent({ name: "CreateUser", actor_h: ALICE_ARN_H, target_h: CARA_ARN_H, time: T_MINUS(200) }),
      targetedEvent({
        name: "CreateLoginProfile",
        actor_h: ALICE_ARN_H,
        target_h: CARA_ARN_H,
        time: T_MINUS(199),
      }),
      targetedEvent({ name: "CreateUser", actor_h: ALICE_ARN_H, time: T_MINUS(150) }),
      targetedEvent({ name: "CreateLoginProfile", actor_h: ALICE_ARN_H, time: T_MINUS(140) }),
      targetedEvent({
        name: "DeactivateMFADevice",
        actor_h: ALICE_ARN_H,
        target_h: BOB_ARN_H,
        time: T_MINUS(100),
        error_code: "AccessDenied",
      }),
      rootEvent({ name: "CreateAccessKey", invoked_by: "AWS Internal", time: T_MINUS(50) }),
      rootEvent({ name: "ConsoleLogin", source: "signin.amazonaws.com", invoked_by: "signin.amazonaws.com" }),
      identityEvent({
        name: "ConsoleLogin",
        source: "signin.amazonaws.com",
        type: "AssumedRole",
        account: OTHER_ACCOUNT,
        in_org: false,
      }),
    ],
  };
}

// A report with one console user who has MFA, one SAML provider, and that user signing in with MFA. `trusted` adds
// the Identity Center role naming the provider: only then is federation the baseline and the sign-in off it.
export function v022FederationEstate(trusted: boolean): { evidence: EvidenceRecord[]; events: EventRecord[] } {
  return {
    evidence: [
      credentialReportRecord(`arn:aws:iam::${ACCOUNT}:root`, ROOT_ARN_H, { is_root: true, mfa_active: true }),
      credentialReportRecord(`arn:aws:iam::${ACCOUNT}:user/alice`, ALICE_ARN_H, {
        password_enabled: true,
        mfa_active: true,
      }),
      iamUserRecord("AIDAEXAMPLE0000000001", ALICE_ARN_H),
      samlProviderRecord(trusted ? SSO_PROVIDER_ARN : LEFTOVER_PROVIDER_ARN),
      ...(trusted ? [samlRoleRecord(SSO_ROLE_ID, SSO_PROVIDER_ARN)] : []),
    ],
    events: [consoleLogin({ principal_h: ALICE_ARN_H, mfa: true, time: T_MINUS(300), handle: "user-2" })],
  };
}

type FixtureInput = z.input<typeof RuleFixture>;

export interface NamedFixture {
  path: string;
  fixture: FixtureInput;
}

// With iam failed, root activity is still read off the events (its check reads them alone), so the iam-failed estate
// carries no root event: it holds only what the checks that read iam would have judged.
const failedCollector = (collector: "iam" | "cloudtrail-events") =>
  baseInput({
    ...v022ActivityEstate(),
    ...(collector === "iam"
      ? { events: (v022ActivityEstate().events ?? []).filter((e) => e.principal.type !== "Root") }
      : {}),
    receipts: [
      ...healthyReceipts().filter((r) => r.collector !== collector),
      receipt(collector, { status: "FAILED", reason: "AccessDenied" }),
    ],
  });

// fixtures/rules/V-022/{pos,neg,empty}: what tools/gen-rule-fixtures.ts writes (write(f.path, f.fixture)).
export const V022_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-022/pos/root-keys-mfa-off-console-user.json",
    fixture: {
      name: "root holds two keys without MFA and a console user has a password without MFA",
      rule_id: "V-022",
      kind: "positive",
      input: baseInput({ ...v022PostureEstate() }),
      expect: {
        findings: 3,
        codes: ["ROOT_ACCESS_KEY", "ROOT_MFA_OFF", "CONSOLE_USER_NO_MFA"],
        severities: { ROOT_ACCESS_KEY: "critical", ROOT_MFA_OFF: "critical", CONSOLE_USER_NO_MFA: "medium" },
        facts: [
          { code: "ROOT_ACCESS_KEY", keys_active: 2, key_1_active: true, key_2_active: true, mfa_active: false },
          { code: "ROOT_MFA_OFF", mfa_active: false, keys_active: 2 },
          { code: "CONSOLE_USER_NO_MFA", password_enabled: true, mfa_active: false, keys_active: 0 },
        ],
        titles: [
          "Root account holds an access key",
          "Root account has no MFA",
          "Console user with a password and no MFA",
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-022/pos/root-activity-and-console-events.json",
    fixture: {
      name: "root signs in and mints a key, an IAM user signs in without MFA, a login profile and an MFA device change",
      rule_id: "V-022",
      kind: "positive",
      input: baseInput({ ...v022ActivityEstate() }),
      expect: {
        findings: 5,
        codes: [
          "ROOT_ACTIVITY",
          "IAM_USER_CONSOLE_LOGIN",
          "CONSOLE_LOGIN_NO_MFA",
          "LOGIN_PROFILE_EXISTING_USER",
          "MFA_DEVICE_DEACTIVATED",
        ],
        severities: {
          ROOT_ACTIVITY: "critical",
          IAM_USER_CONSOLE_LOGIN: "high",
          CONSOLE_LOGIN_NO_MFA: "high",
          LOGIN_PROFILE_EXISTING_USER: "high",
          MFA_DEVICE_DEACTIVATED: "high",
        },
        facts: [
          { code: "ROOT_ACTIVITY", events: 2, writes: 2, console_logins: 1, logins_without_mfa: 1, denied: 0 },
          {
            code: "IAM_USER_CONSOLE_LOGIN",
            federation_baseline: true,
            saml_providers: 1,
            saml_providers_trusted: 1,
            logins: 1,
          },
          { code: "CONSOLE_LOGIN_NO_MFA", logins: 1 },
          { code: "LOGIN_PROFILE_EXISTING_USER", target_known: true, in_snapshot: true, created: 1, updated: 0 },
          { code: "MFA_DEVICE_DEACTIVATED", target_known: true, deactivated: 1, deleted: 0, by_root: false },
        ],
        titles: ["Root credentials used in the last 24 h", "Console login without MFA"],
      },
    },
  },
  {
    path: "fixtures/rules/V-022/pos/trusted-saml-provider-login.json",
    fixture: {
      name: "a role trusts the account's SAML provider, so an IAM-user sign-in with MFA is off the federation baseline",
      rule_id: "V-022",
      kind: "positive",
      input: baseInput({ ...v022FederationEstate(true) }),
      expect: {
        findings: 1,
        codes: ["IAM_USER_CONSOLE_LOGIN"],
        severities: { IAM_USER_CONSOLE_LOGIN: "high" },
        facts: [
          {
            code: "IAM_USER_CONSOLE_LOGIN",
            federation_baseline: true,
            saml_providers: 1,
            saml_providers_trusted: 1,
            console_users: 1,
            logins: 1,
            logins_without_mfa: 0,
          },
        ],
        titles: ["IAM-user console login where federation is the baseline"],
      },
    },
  },
  {
    path: "fixtures/rules/V-022/neg/federated-estate-quiet.json",
    fixture: {
      name: "clean report, federated sign-ins, a V-003 chain, service-invoked root and denied attempts produce nothing",
      rule_id: "V-022",
      kind: "negative",
      input: baseInput({ ...v022QuietEstate() }),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-022/neg/untrusted-saml-provider-login.json",
    fixture: {
      name: "a SAML provider no role trusts is no federation baseline: an IAM-user sign-in with MFA produces nothing",
      rule_id: "V-022",
      kind: "negative",
      input: baseInput({ ...v022FederationEstate(false) }),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-022/empty/iam-receipt-failed.json",
    fixture: {
      name: "iam collector FAILED: credential report and SAML providers unread, every check reading them UNOBSERVED",
      rule_id: "V-022",
      kind: "empty",
      input: failedCollector("iam"),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    path: "fixtures/rules/V-022/empty/events-receipt-failed.json",
    fixture: {
      name: "cloudtrail-events FAILED: the identity family unread, the rule is UNOBSERVED",
      rule_id: "V-022",
      kind: "empty",
      input: failedCollector("cloudtrail-events"),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
