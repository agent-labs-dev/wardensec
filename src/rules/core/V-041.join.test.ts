import { describe, expect, it } from "vitest";
import { type EvidenceKind, type EvidenceRecord, type Finding, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { ACCOUNT, NOW, OTHER_ACCOUNT, REGION, RUN_ID } from "../__fixtures__/estate.js";
import { daysAgo, v041Input } from "../__fixtures__/V-041.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { V041 } from "./V-041.js";

// The producer → consumer joins V-041 stands on, with both sides from normaliseEvidence over raw API answers: a trust's
// Federated `h` against a provider's `Arn_h` in the same account only, an absent provider's issuer family carried by
// the trust itself, an instance profile against its role and the association naming it, a credential report's N/A and
// a key's empty last-use answer as reads, and GAAD's `RoleLastUsed: {}` as an answer. The rule's own tests build
// records by hand; this holds them to the normaliser's shapes and keying.

const keyed = keyedHasher();

function normalise(kind: EvidenceKind, raw: unknown, over: Partial<NormaliseContext> = {}): EvidenceRecord {
  const r = normaliseEvidence(kind, raw, {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: "global",
    observed_at: NOW,
    source: { api: "iam:GetAccountAuthorizationDetails", page: 1, response_sha256: sha256Hex(`page|${kind}`) },
    keyed,
    handles: new HandleTable({ rng: seededRng(41) }),
    ...over,
  });
  if (!r.ok) throw new Error(`${kind}: ${r.reason} ${r.detail}`);
  return r.record;
}

// GetAccountAuthorizationDetails returns policy documents URL-encoded.
const encoded = (document: unknown): string => encodeURIComponent(JSON.stringify(document));

function roleRaw(name: string, account: string, trust: unknown): Record<string, unknown> {
  return {
    Path: "/",
    RoleName: name,
    RoleId: `AROA${sha256Hex(`${account}|${name}`).slice(0, 17).toUpperCase()}`,
    Arn: `arn:aws:iam::${account}:role/${name}`,
    CreateDate: "2024-01-02T03:04:05Z",
    AssumeRolePolicyDocument: encoded(trust),
    InstanceProfileList: [],
    RolePolicyList: [],
    AttachedManagedPolicies: [],
    RoleLastUsed: {},
  };
}

const role = (name: string, account: string, trust: unknown, over: Record<string, unknown> = {}): EvidenceRecord =>
  normalise("iam.role", { ...roleRaw(name, account, trust), ...over }, { account });

const allow = (principal: unknown, action: string, condition?: unknown) => ({
  Version: "2012-10-17",
  Statement: [
    {
      Effect: "Allow",
      Principal: principal,
      Action: action,
      ...(condition === undefined ? {} : { Condition: condition }),
    },
  ],
});

function detect(evidence: EvidenceRecord[]): Finding[] {
  const out = runEngine([V041], buildRuleCtx(RuleCtxInput.parse(v041Input({ evidence }))), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

describe("V-041 on normaliser output", () => {
  it("a trust names a provider in its own account: another account's trust neither satisfies nor trusts it", () => {
    const googleArn = `arn:aws:iam::${ACCOUNT}:saml-provider/Google`;
    const provider = normalise(
      "iam.saml_provider",
      {
        Arn: googleArn,
        CreateDate: "2024-03-01T00:00:00Z",
        ValidUntil: "2034-03-01T00:00:00Z",
        SAMLMetadataDocumentSha256: "a".repeat(64),
        SAMLMetadataDocumentBytes: 2048,
      },
      { source: { api: "iam:GetSAMLProvider", page: 1, response_sha256: sha256Hex("saml") } },
    );
    expect(provider.material.Arn_h).toBe(provider.resource.stable_id_h);
    const samlTrust = allow({ Federated: googleArn }, "sts:AssumeRoleWithSAML");
    // STS federates only with a provider in the role's own account: this trust names one the other account never had.
    const foreign = role("quicksight-b", OTHER_ACCOUNT, samlTrust);
    expect(
      detect([provider, foreign])
        .map((f) => `${String(f.facts.check)}@${f.account}`)
        .sort(),
    ).toEqual([`provider_untrusted@${ACCOUNT}`, `role_trusts_missing_provider@${OTHER_ACCOUNT}`]);
    const own = role("quicksight-a", ACCOUNT, samlTrust, {
      RoleLastUsed: { LastUsedDate: daysAgo(2), Region: REGION },
    });
    expect(detect([provider, own])).toEqual([]);
  });

  it("an absent provider's issuer family comes from the trust itself: an EKS issuer MEDIUM, a third-party issuer HIGH", () => {
    const webTrust = (host: string) =>
      allow({ Federated: `arn:aws:iam::${ACCOUNT}:oidc-provider/${host}` }, "sts:AssumeRoleWithWebIdentity", {
        StringEquals: { [`${host}:sub`]: "system:serviceaccount:apps:api", [`${host}:aud`]: "sts.amazonaws.com" },
      });
    const findings = detect([
      role("irsa-gone", ACCOUNT, webTrust("oidc.eks.us-east-1.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF")),
      role("ci-gone", ACCOUNT, webTrust("token.actions.githubusercontent.com")),
    ]);
    expect(Object.fromEntries(findings.map((f) => [String(f.facts.provider_kind), f.severity.floor]))).toEqual({
      oidc_eks: "medium",
      oidc_other: "high",
    });
  });

  it("an instance profile joins its role and the association naming it by keyed ARN: the idle role is still attached", () => {
    const profileArn = `arn:aws:iam::${ACCOUNT}:instance-profile/worker`;
    const roleArn = `arn:aws:iam::${ACCOUNT}:role/worker`;
    const ec2Trust = allow({ Service: "ec2.amazonaws.com" }, "sts:AssumeRole");
    const profileRaw = {
      InstanceProfileName: "worker",
      InstanceProfileId: "AIPAEXAMPLE0000000001",
      Arn: profileArn,
      Path: "/",
      CreateDate: "2024-01-02T03:04:05Z",
    };
    const worker = role("worker", ACCOUNT, ec2Trust, {
      InstanceProfileList: [{ ...profileRaw, Roles: [] }],
      RoleLastUsed: { LastUsedDate: daysAgo(200), Region: REGION },
    });
    const profile = normalise(
      "iam.instance_profile",
      {
        ...profileRaw,
        Roles: [
          {
            RoleName: "worker",
            RoleId: "AROAEXAMPLE0000000001",
            Arn: roleArn,
            Path: "/",
            CreateDate: "2024-01-02T03:04:05Z",
          },
        ],
      },
      { source: { api: "iam:ListInstanceProfiles", page: 1, response_sha256: sha256Hex("profiles") } },
    );
    const association = normalise(
      "ec2.instance_profile_assoc",
      {
        AssociationId: "iip-assoc-0123456789abcdef0",
        InstanceId: "i-0123456789abcdef0",
        IamInstanceProfile: { Arn: profileArn, Id: "AIPAEXAMPLE0000000001" },
        State: "associated",
        Timestamp: "2024-01-03T00:00:00Z",
      },
      {
        region: REGION,
        source: { api: "ec2:DescribeIamInstanceProfileAssociations", page: 1, response_sha256: sha256Hex("assoc") },
      },
    );
    expect(profile.material).toMatchObject({ Roles: [{ Arn_h: worker.material.Arn_h }] });
    const findings = detect([worker, profile, association]);
    expect(findings.map((f) => f.facts)).toEqual([
      expect.objectContaining({
        check: "role_idle_consumer_attached",
        consumer_instances: 1,
        consumer_instance_profiles: 1,
      }),
    ]);
  });

  it("GAAD's RoleLastUsed: {} is an answer, never used; a record without the key is unread", () => {
    const rootTrust = allow({ AWS: `arn:aws:iam::${ACCOUNT}:root` }, "sts:AssumeRole");
    expect(detect([role("answered", ACCOUNT, rootTrust)]).map((f) => f.facts.check)).toEqual([
      "role_idle_consumer_unknown",
    ]);
    const { RoleLastUsed: _unread, ...raw } = roleRaw("unread", ACCOUNT, rootTrust);
    const unread = normalise("iam.role", raw);
    expect(detect([unread]).map((f) => f.facts.check)).toEqual(["role_use_unobserved"]);
  });

  it("a never-used password's no_information and a key's empty last-use answer are judged: an old password and key", () => {
    const userId = "AIDAEXAMPLE0000000041";
    const userArn = `arn:aws:iam::${ACCOUNT}:user/carol`;
    const user = normalise("iam.user", {
      UserName: "carol",
      UserId: userId,
      Arn: userArn,
      Path: "/",
      CreateDate: "2025-01-01T00:00:00Z",
      GroupList: [],
      AttachedManagedPolicies: [],
      UserPolicyList: [],
      LoginProfile: { CreateDate: "2025-01-01T00:00:00Z", PasswordResetRequired: false },
    });
    const row = normalise(
      "iam.credential_report",
      {
        user: "carol",
        arn: userArn,
        user_creation_time: "2025-01-01T00:00:00+00:00",
        password_enabled: "true",
        // AWS writes no_information for a password never used; N/A in this column means the user has no password.
        password_last_used: "no_information",
        password_last_changed: "2025-01-01T00:00:00+00:00",
        mfa_active: "false",
        access_key_1_active: "true",
        access_key_1_last_used_date: "N/A",
        access_key_2_active: "false",
        access_key_2_last_used_date: "N/A",
      },
      { source: { api: "iam:GetCredentialReport", page: 1, response_sha256: sha256Hex("report") } },
    );
    const key = normalise(
      "iam.access_key",
      {
        AccessKeyId: "AKIAIOSFODNN7EXAMPLE",
        Status: "Active",
        CreateDate: "2025-01-01T00:00:00Z",
        UserId: userId,
        UserName: "carol",
        AccessKeyLastUsed: { ServiceName: "N/A", Region: "N/A" },
      },
      { source: { api: "iam:ListAccessKeys", page: 1, response_sha256: sha256Hex("keys") } },
    );
    expect(key.material.UserId_h).toBe(user.resource.stable_id_h);
    const findings = detect([user, row, key]);
    expect(findings.map((f) => f.facts.check).sort()).toEqual(["user_access_key_idle", "user_password_idle"]);
    expect(findings.find((f) => f.facts.check === "user_password_idle")?.facts).toMatchObject({
      password_use_state: "no_information",
      mfa_active: false,
    });
    expect(findings.find((f) => f.facts.check === "user_access_key_idle")?.facts).toMatchObject({
      key_use_state: "never",
    });
  });
});
