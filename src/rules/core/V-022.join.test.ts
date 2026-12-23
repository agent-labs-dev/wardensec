import { describe, expect, it } from "vitest";
import { ROOT_REPORT_USER } from "../../collectors/aws/iam.js";
import type { EventRecord, EvidenceRecord } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "../../normalise/events.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { ACCOUNT, baseInput, NOW, RUN_ID } from "../__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V022 } from "./V-022.js";

// The producer → consumer join V-022 depends on: the credential-report row as run/pages splits it (`is_root`
// set, root's `password_enabled` = "not_supported"), the GetAccountAuthorizationDetails user, the SAML provider
// and the CloudTrail records of the identity family, each through the real normaliser, then the rule.

const keyed = keyedHasher();
const handles = new HandleTable({ rng: seededRng(22) });
const ROOT_ARN = `arn:aws:iam::${ACCOUNT}:root`;
const ALICE_ARN = `arn:aws:iam::${ACCOUNT}:user/alice`;
const BOB_ARN = `arn:aws:iam::${ACCOUNT}:user/bob`;
const ADMIN_ARN = `arn:aws:iam::${ACCOUNT}:user/admin`;
const SSO_ARN = `arn:aws:sts::${ACCOUNT}:assumed-role/AWSReservedSSO_admin_0123456789abcdef/alice`;
const SAML_ARN = `arn:aws:iam::${ACCOUNT}:saml-provider/AWSSSO_0123456789abcdef_DO_NOT_DELETE`;
const LEFTOVER_SAML_ARN = `arn:aws:iam::${ACCOUNT}:saml-provider/Google`;
const SSO_ROLE_NAME = "AWSReservedSSO_admin_0123456789abcdef";
const MFA_SERIAL = `arn:aws:iam::${ACCOUNT}:mfa/cara`;
const IP = "198.51.100.7";

function evidenceCtx(api: NormaliseContext["source"]["api"]): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: "global",
    observed_at: NOW,
    source: { api, page: 1, response_sha256: sha256Hex(api) },
    keyed,
    handles,
  };
}

function record(
  kind: Parameters<typeof normaliseEvidence>[0],
  raw: Record<string, unknown>,
  api: string,
): EvidenceRecord {
  const r = normaliseEvidence(kind, raw, evidenceCtx(api));
  if (!r.ok) throw new Error(`${kind}: ${r.reason} ${r.detail}`);
  return r.record;
}

function reportRow(user: string, arn: string, over: Record<string, string>): Record<string, unknown> {
  return {
    user,
    arn,
    user_creation_time: "2021-01-01T00:00:00+00:00",
    password_enabled: "false",
    password_last_used: "no_information",
    password_last_changed: "N/A",
    password_next_rotation: "N/A",
    mfa_active: "false",
    access_key_1_active: "false",
    access_key_1_last_rotated: "N/A",
    access_key_2_active: "false",
    access_key_2_last_rotated: "N/A",
    cert_1_active: "false",
    cert_2_active: "false",
    is_root: user === ROOT_REPORT_USER,
    ...over,
  };
}

const eventCtx: EventContext = {
  keyed,
  handles,
  ipClass: new IpClassifier(["198.51.100.0/24"]),
  orgAccounts: new Set([ACCOUNT]),
  deployerPrincipals: [],
};

let seq = 0;
function uuid(): string {
  seq += 1;
  return `aaaaaaaa-0000-4000-8000-${String(seq).padStart(12, "0")}`;
}

function trail(over: Record<string, unknown>): EventRecord {
  const raw = {
    eventVersion: "1.08",
    eventTime: "2026-09-08T03:12:08Z",
    eventSource: "iam.amazonaws.com",
    awsRegion: "us-east-1",
    sourceIPAddress: IP,
    userAgent: "aws-cli/2.15.0 Python/3.11.6 Linux/5.15.0 exe/x86_64.ubuntu.22 prompt/off",
    requestID: "11111111-2222-3333-4444-555555555555",
    eventID: uuid(),
    readOnly: false,
    eventType: "AwsApiCall",
    managementEvent: true,
    recipientAccountId: ACCOUNT,
    ...over,
  };
  const r = normaliseCloudTrailRecord(raw, eventCtx);
  if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
  return r.record;
}

const iamUser = (arn: string, userName: string, principalId: string) => ({
  type: "IAMUser",
  principalId,
  arn,
  accountId: ACCOUNT,
  accessKeyId: "AKIAEXAMPLE000000001",
  userName,
});

function signIn(identity: Record<string, unknown>, mfaUsed: "Yes" | "No", result = "Success"): EventRecord {
  return trail({
    userIdentity: identity,
    eventSource: "signin.amazonaws.com",
    eventName: "ConsoleLogin",
    eventType: "AwsConsoleSignIn",
    userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    requestParameters: null,
    responseElements: { ConsoleLogin: result },
    additionalEventData: {
      LoginTo: "https://console.aws.amazon.com/console/home",
      MobileVersion: "No",
      MFAUsed: mfaUsed,
    },
  });
}

// A GetAccountAuthorizationDetails RoleDetail as Identity Center leaves it: the reserved path, and a trust naming
// the account's SAML provider, URL-encoded as the API returns it.
function ssoRole(): Record<string, unknown> {
  return {
    Path: "/aws-reserved/sso.amazonaws.com/",
    RoleName: SSO_ROLE_NAME,
    RoleId: "AROAEXAMPLE0000000005",
    Arn: `arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/${SSO_ROLE_NAME}`,
    CreateDate: "2022-01-01T00:00:00Z",
    AssumeRolePolicyDocument: encodeURIComponent(
      JSON.stringify({
        Version: "2012-10-17",
        Statement: [
          {
            Effect: "Allow",
            Principal: { Federated: SAML_ARN },
            Action: ["sts:AssumeRoleWithSAML", "sts:TagSession"],
            Condition: { StringEquals: { "SAML:aud": "https://signin.aws.amazon.com/saml" } },
          },
        ],
      }),
    ),
    InstanceProfileList: [],
    RolePolicyList: [],
    AttachedManagedPolicies: [],
    RoleLastUsed: { LastUsedDate: "2026-09-07T00:00:00Z", Region: "us-east-1" },
  };
}

describe("V-022 on normalised collector output", () => {
  it("credential report + GAAD + SAML + identity-family CloudTrail records → every clause, no raw string anywhere", () => {
    const evidence: EvidenceRecord[] = [
      record(
        "iam.credential_report",
        reportRow(ROOT_REPORT_USER, ROOT_ARN, {
          password_enabled: "not_supported",
          mfa_active: "false",
          access_key_1_active: "true",
        }),
        "iam:GetCredentialReport",
      ),
      record(
        "iam.credential_report",
        reportRow("alice", ALICE_ARN, { password_enabled: "true", mfa_active: "false" }),
        "iam:GetCredentialReport",
      ),
      record(
        "iam.credential_report",
        reportRow("bob", BOB_ARN, { password_enabled: "true", mfa_active: "true" }),
        "iam:GetCredentialReport",
      ),
      record(
        "iam.user",
        {
          UserId: "AIDAEXAMPLE0000000002",
          Arn: BOB_ARN,
          UserName: "bob",
          Path: "/",
          CreateDate: "2021-01-01T00:00:00Z",
        },
        "iam:GetAccountAuthorizationDetails",
      ),
      record("iam.saml_provider", { Arn: SAML_ARN, CreateDate: "2022-01-01T00:00:00Z" }, "iam:GetSAMLProvider"),
      // Identity Center's role trusts the provider above; the leftover beside it is trusted by nothing.
      record(
        "iam.saml_provider",
        { Arn: LEFTOVER_SAML_ARN, CreateDate: "2021-01-01T00:00:00Z" },
        "iam:GetSAMLProvider",
      ),
      record("iam.role", ssoRole(), "iam:GetAccountAuthorizationDetails"),
    ];
    const root = evidence[0] as EvidenceRecord;
    expect(root.material).toMatchObject({ is_root: true, mfa_active: false, access_key_1_active: true });
    expect(root.material.password_enabled).toBeUndefined();
    expect(root.material.arn_h).toBe(keyed(ROOT_ARN));
    expect((evidence[3] as EvidenceRecord).material.Arn_h).toBe(keyed(BOB_ARN));

    const events: EventRecord[] = [
      signIn({ type: "Root", principalId: ACCOUNT, arn: ROOT_ARN, accountId: ACCOUNT, accessKeyId: "" }, "No"),
      trail({
        userIdentity: {
          type: "Root",
          principalId: ACCOUNT,
          arn: ROOT_ARN,
          accountId: ACCOUNT,
          accessKeyId: "ASIAEXAMPLE000000002",
        },
        eventName: "CreateAccessKey",
        requestParameters: { userName: "backdoor" },
        responseElements: {
          accessKey: { accessKeyId: "AKIAEXAMPLE000000003", status: "Active", userName: "backdoor" },
        },
      }),
      signIn(iamUser(ALICE_ARN, "alice", "AIDAEXAMPLE0000000001"), "No"),
      signIn(
        {
          type: "AssumedRole",
          principalId: "AROAEXAMPLE0000000001:alice",
          arn: SSO_ARN,
          accountId: ACCOUNT,
          sessionContext: {
            sessionIssuer: {
              type: "Role",
              arn: `arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_admin_0123456789abcdef`,
            },
            attributes: { mfaAuthenticated: "false", creationDate: "2026-09-08T03:00:00Z" },
          },
        },
        "No",
      ),
      trail({
        userIdentity: iamUser(ADMIN_ARN, "admin", "AIDAEXAMPLE0000000004"),
        eventName: "CreateLoginProfile",
        requestParameters: { userName: "bob", passwordResetRequired: true },
        responseElements: {
          loginProfile: { userName: "bob", createDate: "Sep 8, 2026 3:12:08 AM", passwordResetRequired: true },
        },
      }),
      trail({
        userIdentity: iamUser(ADMIN_ARN, "admin", "AIDAEXAMPLE0000000004"),
        eventName: "DeactivateMFADevice",
        requestParameters: { userName: "cara", serialNumber: MFA_SERIAL },
        responseElements: null,
      }),
    ];
    expect(events[2]?.request).toMatchObject({ MFAUsed: "No", ConsoleLogin: "Success" });
    expect(events[2]?.principal.mfa).toBe(false);
    expect(events[3]?.principal.type).toBe("AssumedRole");
    expect(events[4]?.resources).toEqual([]);

    const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence, events })));
    const out = runEngine([V022], ctx, "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    expect(out.findings.map((f) => String(f.facts.code)).sort()).toEqual([
      "CONSOLE_LOGIN_NO_MFA",
      "CONSOLE_USER_NO_MFA",
      "IAM_USER_CONSOLE_LOGIN",
      "LOGIN_PROFILE_EXISTING_USER",
      "MFA_DEVICE_DEACTIVATED",
      "ROOT_ACCESS_KEY",
      "ROOT_ACTIVITY",
      "ROOT_MFA_OFF",
    ]);
    const by = (code: string) => out.findings.find((f) => f.facts.code === code);
    expect(by("ROOT_ACTIVITY")).toMatchObject({
      severity: { assigned: "critical" },
      facts: { principal_h: keyed(ROOT_ARN), events: 2, console_logins: 1, logins_without_mfa: 1, writes: 2 },
    });
    // The join the baseline rides: the trust names the provider by the keyed ARN its record carries as a stable id.
    const sso = evidence.find((r) => r.kind === "iam.role") as EvidenceRecord;
    expect(sso.material).toMatchObject({
      RoleClass: "sso_reserved",
      AssumeRolePolicyDocument: {
        Statement: [{ Effect: "Allow", Principal: { Federated: [{ h: keyed(SAML_ARN), kind: "saml" }] } }],
      },
    });
    expect((evidence[4] as EvidenceRecord).resource.stable_id_h).toBe(keyed(SAML_ARN));
    expect(by("IAM_USER_CONSOLE_LOGIN")?.facts).toMatchObject({
      principal_h: keyed(ALICE_ARN),
      saml_providers: 2,
      saml_providers_trusted: 1,
      console_users: 2,
      federation_baseline: true,
    });
    // Real IAM records name no resource: the target is unknown and the finding keys on the event.
    expect(by("LOGIN_PROFILE_EXISTING_USER")?.facts).toMatchObject({
      principal_h: keyed(ADMIN_ARN),
      target_known: false,
      created: 1,
    });
    expect(by("MFA_DEVICE_DEACTIVATED")?.facts).toMatchObject({ principal_h: keyed(ADMIN_ARN), target_known: false });
    expect(by("CONSOLE_USER_NO_MFA")?.evidence[0]?.ref).toBe((evidence[1] as EvidenceRecord).eid);
    for (const f of out.findings) expect(V022.fingerprint(f)).toBe(f.fingerprint);

    const serialised = JSON.stringify([...evidence, ...events, ...out.findings]);
    for (const raw of [
      "alice",
      "bob",
      "cara",
      "admin",
      "backdoor",
      ROOT_ARN,
      SAML_ARN,
      LEFTOVER_SAML_ARN,
      SSO_ROLE_NAME,
      MFA_SERIAL,
      IP,
      "AKIA",
      "ASIA",
    ]) {
      expect(serialised).not.toContain(raw);
    }
  });

  it("a SAML provider no role trusts is no federation baseline: an IAM-user sign-in with MFA is quiet", () => {
    const evidence: EvidenceRecord[] = [
      record(
        "iam.credential_report",
        reportRow(ROOT_REPORT_USER, ROOT_ARN, { password_enabled: "not_supported", mfa_active: "true" }),
        "iam:GetCredentialReport",
      ),
      record(
        "iam.credential_report",
        reportRow("alice", ALICE_ARN, { password_enabled: "true", mfa_active: "true" }),
        "iam:GetCredentialReport",
      ),
      record(
        "iam.saml_provider",
        { Arn: LEFTOVER_SAML_ARN, CreateDate: "2021-01-01T00:00:00Z" },
        "iam:GetSAMLProvider",
      ),
    ];
    const detect = (mfaUsed: "Yes" | "No") => {
      const events = [signIn(iamUser(ALICE_ARN, "alice", "AIDAEXAMPLE0000000001"), mfaUsed)];
      const out = runEngine([V022], buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence, events }))), "detect");
      expect(out.errors).toEqual([]);
      expect(out.rejected).toEqual([]);
      return out.findings;
    };
    expect(detect("Yes")).toEqual([]);
    // Without MFA the sign-in is judged on that alone: CONSOLE_LOGIN_NO_MFA, never the baseline clause.
    const noMfa = detect("No");
    expect(noMfa.map((f) => f.facts.code)).toEqual(["CONSOLE_LOGIN_NO_MFA"]);
    expect(noMfa[0]?.facts).toMatchObject({
      federation_baseline: false,
      saml_providers: 1,
      saml_providers_trusted: 0,
      console_users: 1,
    });
  });
});
