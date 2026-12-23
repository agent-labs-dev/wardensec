import {
  GenerateCredentialReportCommand,
  GetAccessKeyLastUsedCommand,
  GetAccountAuthorizationDetailsCommand,
  type GetAccountAuthorizationDetailsCommandInput,
  GetAccountPasswordPolicyCommand,
  GetAccountSummaryCommand,
  GetCredentialReportCommand,
  GetOpenIDConnectProviderCommand,
  GetSAMLProviderCommand,
  IAMClient,
  ListAccessKeysCommand,
  type ListAccessKeysCommandInput,
  ListInstanceProfilesCommand,
  ListOpenIDConnectProvidersCommand,
  ListPolicyVersionsCommand,
  ListSAMLProvidersCommand,
  ListVirtualMFADevicesCommand,
} from "@aws-sdk/client-iam";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EvidenceSource } from "../../model/evidence.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { ScopeJoin } from "../../run/pages.js";
import { ACCOUNT, accessDenied, makeCtx, notFound, offlineClients, RUN_ID, throttled } from "./__fixtures__/context.js";
import { expectVanishedRead, vanishedRef } from "./__fixtures__/vanished.js";
import { collectIam, parseCsv, ROOT_REPORT_USER } from "./iam.js";
import { ApiCallBudget, type RawPage } from "./types.js";

const iam = mockClient(IAMClient);
const LOCAL_POLICY = `arn:aws:iam::${ACCOUNT}:policy/local-no-versions`;
const CSV = [
  "user,arn,user_creation_time,password_enabled,mfa_active,access_key_1_active",
  `${ROOT_REPORT_USER},arn:aws:iam::${ACCOUNT}:root,2020-01-01T00:00:00+00:00,not_supported,true,false`,
  `u1,arn:aws:iam::${ACCOUNT}:user/u1,2021-01-01T00:00:00+00:00,true,false,true`,
  `"u,2",arn:aws:iam::${ACCOUNT}:user/u2,2021-01-01T00:00:00+00:00,false,false,false`,
  `u3,arn:aws:iam::${ACCOUNT}:user/u3,2021-01-01T00:00:00+00:00,true,true,true`,
  "",
].join("\n");

function happyMocks(csv = CSV) {
  iam.on(GetAccountAuthorizationDetailsCommand).callsFake((input: GetAccountAuthorizationDetailsCommandInput) =>
    input.Marker === undefined
      ? {
          UserDetailList: [{ UserName: "u1", Arn: `arn:aws:iam::${ACCOUNT}:user/u1` }, { UserName: "u,2" }],
          RoleDetailList: [{ RoleName: "r1", AssumeRolePolicyDocument: "%7B%7D" }],
          Policies: [{ Arn: LOCAL_POLICY, PolicyName: "local-no-versions" }],
          IsTruncated: true,
          Marker: "m2",
        }
      : {
          UserDetailList: [{ UserName: "u3" }],
          GroupDetailList: [{ GroupName: "g1" }],
          Policies: [{ Arn: "arn:aws:iam::aws:policy/ReadOnlyAccess", PolicyVersionList: [{ VersionId: "v1" }] }],
          IsTruncated: false,
        },
  );
  iam.on(GenerateCredentialReportCommand).resolvesOnce({ State: "INPROGRESS" }).resolves({ State: "COMPLETE" });
  iam.on(GetCredentialReportCommand).resolves({
    Content: new TextEncoder().encode(csv),
    ReportFormat: "text/csv",
    GeneratedTime: new Date("2026-09-08T05:00:00Z"),
  });
  iam.on(ListAccessKeysCommand).callsFake((input: ListAccessKeysCommandInput) => ({
    AccessKeyMetadata:
      input.UserName === "u1"
        ? [
            {
              UserName: "u1",
              AccessKeyId: "AKIAEXAMPLE000000001",
              Status: "Active",
              CreateDate: new Date("2026-01-01T00:00:00Z"),
            },
            {
              UserName: "u1",
              AccessKeyId: "AKIAEXAMPLE000000002",
              Status: "Inactive",
              CreateDate: new Date("2025-01-01T00:00:00Z"),
            },
          ]
        : input.UserName === "u3"
          ? [
              {
                UserName: "u3",
                AccessKeyId: "AKIAEXAMPLE000000003",
                Status: "Active",
                CreateDate: new Date("2026-06-01T00:00:00Z"),
              },
            ]
          : [],
    IsTruncated: false,
  }));
  iam.on(GetAccessKeyLastUsedCommand).resolves({
    UserName: "u1",
    AccessKeyLastUsed: { LastUsedDate: new Date("2026-09-07T12:00:00Z"), ServiceName: "sts", Region: "us-east-1" },
  });
  iam
    .on(GetAccountSummaryCommand)
    .resolves({ SummaryMap: { AccountMFAEnabled: 1, AccountAccessKeysPresent: 0, Users: 3 } });
  iam.on(ListVirtualMFADevicesCommand).resolves({
    VirtualMFADevices: [
      {
        SerialNumber: `arn:aws:iam::${ACCOUNT}:mfa/u3`,
        Base32StringSeed: new Uint8Array([1, 2, 3]),
        QRCodePNG: new Uint8Array([4, 5]),
        User: {
          UserName: "u3",
          Arn: `arn:aws:iam::${ACCOUNT}:user/u3`,
          Path: "/",
          UserId: "AIDAEXAMPLE000000003",
          CreateDate: new Date("2021-01-01T00:00:00Z"),
        },
        EnableDate: new Date("2026-02-01T00:00:00Z"),
      },
    ],
    IsTruncated: false,
  });
  iam.on(ListOpenIDConnectProvidersCommand).resolves({
    OpenIDConnectProviderList: [{ Arn: `arn:aws:iam::${ACCOUNT}:oidc-provider/oidc.example.test/id/ABC` }],
  });
  iam.on(GetOpenIDConnectProviderCommand).resolves({
    Url: "oidc.example.test/id/ABC",
    ClientIDList: ["sts.amazonaws.com"],
    ThumbprintList: ["9e99a48a9960b14926bb7f3b02e22da2b0ab7280"],
  });
  iam
    .on(ListSAMLProvidersCommand)
    .resolves({ SAMLProviderList: [{ Arn: `arn:aws:iam::${ACCOUNT}:saml-provider/idp` }] });
  iam.on(GetSAMLProviderCommand).resolves({
    SAMLMetadataDocument: "<EntityDescriptor entityID='https://idp.example.test'/>",
    ValidUntil: new Date("2027-01-01T00:00:00Z"),
  });
  iam.on(ListInstanceProfilesCommand).resolves({
    InstanceProfiles: [
      {
        Path: "/",
        InstanceProfileName: "p1",
        InstanceProfileId: "AIPAEXAMPLE000000001",
        Arn: `arn:aws:iam::${ACCOUNT}:instance-profile/p1`,
        CreateDate: new Date("2022-01-01T00:00:00Z"),
        Roles: [],
      },
    ],
    IsTruncated: false,
  });
  iam
    .on(ListPolicyVersionsCommand)
    .resolves({ Versions: [{ VersionId: "v1", IsDefaultVersion: true }], IsTruncated: false });
  iam.on(GetAccountPasswordPolicyCommand).rejects(notFound("NoSuchEntityException"));
}

function apisOf(pages: RawPage[]): string[] {
  return pages.map((p) => p.source.api);
}

describe("iam collector", () => {
  beforeEach(() => iam.reset());
  afterEach(() => iam.reset());

  it("names a listed access key that vanishes before the last-used read", async () => {
    happyMocks();
    iam.on(GetAccessKeyLastUsedCommand, { AccessKeyId: "AKIAEXAMPLE000000001" }).rejects(notFound());
    const { ctx, sink } = makeCtx();
    ctx.keyed = () => vanishedRef;
    const r = await collectIam(ctx, { clients: offlineClients() }, sink);
    expectVanishedRead(r.receipt, "iam:GetAccessKeyLastUsed");
  });

  it("names the user who disappears before ListAccessKeys", async () => {
    happyMocks();
    iam.on(ListAccessKeysCommand, { UserName: "u1" }).rejects(notFound("NoSuchEntityException"));
    const { ctx, sink } = makeCtx();
    const keyed = keyedHasher();
    ctx.keyed = keyed;
    const r = await collectIam(ctx, { clients: offlineClients() }, sink);
    expectVanishedRead(r.receipt, "iam:ListAccessKeys", keyed(`arn:aws:iam::${ACCOUNT}:user/u1`));
  });

  it("names the policy that disappears before ListPolicyVersions", async () => {
    happyMocks();
    iam.on(ListPolicyVersionsCommand, { PolicyArn: LOCAL_POLICY }).rejects(notFound("NoSuchEntityException"));
    const { ctx, sink } = makeCtx();
    const keyed = keyedHasher();
    ctx.keyed = keyed;
    const r = await collectIam(ctx, { clients: offlineClients() }, sink);
    expectVanishedRead(r.receipt, "iam:ListPolicyVersions", keyed(LOCAL_POLICY));
  });

  it("refuses to run outside the global scope", async () => {
    const { ctx, sink } = makeCtx({ region: "us-east-1" });
    await expect(collectIam(ctx, { clients: offlineClients() }, sink)).rejects.toThrow(/global/);
  });

  it("collects every catalog API, scrubs content-bearing fields, and passes C3", async () => {
    happyMocks();
    const { ctx, sink, pages, clock } = makeCtx();
    const r = await collectIam(ctx, { clients: offlineClients() }, sink, {
      credential_report_poll: { attempts: 3, interval_ms: 250 },
    });
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "iam",
      region: "global",
      status: "OK",
      next_token_exhausted: true,
      errors: [],
    });
    expect(r.c3).toMatchObject({
      control_id: "C3",
      status: "PASS",
      observed: { credential_report_users: 3, authorization_details_users: 3 },
    });
    expect(r.counts).toEqual({
      users: 3,
      groups: 1,
      roles: 1,
      instance_profiles: 1,
      policies: 2,
      access_keys: 3,
      credential_report_rows: 4,
      virtual_mfa_devices: 1,
      oidc_providers: 1,
      saml_providers: 1,
    });
    expect(clock.sleeps).toContain(250);

    for (const p of pages) {
      expect(EvidenceSource.parse(p.source)).toEqual(p.source);
      expect(p.collector).toBe("iam");
      expect(p.source.region).toBe("global");
    }
    const apis = apisOf(pages);
    for (const api of [
      "iam:GetAccountAuthorizationDetails",
      "iam:ListInstanceProfiles",
      "iam:GetCredentialReport",
      "iam:ListAccessKeys",
      "iam:GetAccessKeyLastUsed",
      "iam:GetAccountSummary",
      "iam:ListVirtualMFADevices",
      "iam:ListOpenIDConnectProviders",
      "iam:GetOpenIDConnectProvider",
      "iam:ListSAMLProviders",
      "iam:GetSAMLProvider",
      "iam:ListPolicyVersions",
      "iam:GetAccountPasswordPolicy",
    ]) {
      expect(apis).toContain(api);
    }
    expect(apis).not.toContain("iam:GenerateCredentialReport");
    expect(apis.filter((a) => a === "iam:GetAccountAuthorizationDetails")).toHaveLength(2);
    expect(pages.filter((p) => p.source.api === "iam:GetAccessKeyLastUsed").map((p) => p.source.page)).toEqual([
      1, 2, 3,
    ]);
    expect(
      pages
        .filter((p) => p.source.api === "iam:GetAccessKeyLastUsed")
        .map((p) => (p.body as { AccessKeyId: string }).AccessKeyId),
    ).toEqual(["AKIAEXAMPLE000000001", "AKIAEXAMPLE000000002", "AKIAEXAMPLE000000003"]);

    const report = pages.find((p) => p.source.api === "iam:GetCredentialReport")?.body as {
      Rows: Record<string, string>[];
    };
    expect(report.Rows).toHaveLength(4);
    expect(report.Rows[2]?.user).toBe("u,2");
    const mfa = JSON.stringify(pages.find((p) => p.source.api === "iam:ListVirtualMFADevices")?.body);
    expect(mfa).not.toContain("Base32StringSeed");
    expect(mfa).not.toContain("QRCodePNG");
    const saml = pages.find((p) => p.source.api === "iam:GetSAMLProvider")?.body as Record<string, unknown>;
    expect(saml.SAMLMetadataDocument).toBeUndefined();
    expect(saml.SAMLMetadataDocumentSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(saml.SAMLMetadataDocumentBytes).toBeGreaterThan(0);
    expect(pages.find((p) => p.source.api === "iam:GetAccountPasswordPolicy")?.body).toEqual({
      PasswordPolicy: null,
      Exists: false,
    });
    expect(pages.find((p) => p.source.api === "iam:ListPolicyVersions")?.body).toMatchObject({
      PolicyArn: LOCAL_POLICY,
    });
    expect(iam.commandCalls(ListPolicyVersionsCommand)).toHaveLength(1);
    expect(iam.commandCalls(GetAccountAuthorizationDetailsCommand)[0]?.args[0].input).toEqual({
      MaxItems: 1000,
      Marker: undefined,
    });
    // Every page is one call, plus the two GenerateCredentialReport polls; the synthetic password-policy
    // page replaces the NotFound call one-for-one.
    expect(r.receipt.api_calls).toBe(pages.length + 2);
  });

  it("FAILS with AccessDenied when GetAccountAuthorizationDetails is denied and calls nothing else", async () => {
    happyMocks();
    iam.on(GetAccountAuthorizationDetailsCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx();
    const r = await collectIam(ctx, { clients: offlineClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      pages: 0,
      api_calls: 1,
      next_token_exhausted: false,
      expected_actions_denied: ["iam:GetAccountAuthorizationDetails"],
      errors: [{ api: "iam:GetAccountAuthorizationDetails", code: "AccessDeniedException", count: 1 }],
    });
    expect(r.c3.status).toBe("NA");
    expect(pages).toHaveLength(0);
    expect(iam.commandCalls(GenerateCredentialReportCommand)).toHaveLength(0);
  });

  it("a denied secondary read is PARTIAL(AccessDenied) with the action named, everything else still collected", async () => {
    happyMocks();
    iam.on(ListAccessKeysCommand).rejects(accessDenied("AccessDenied"));
    const { ctx, sink, pages } = makeCtx();
    const r = await collectIam(ctx, { clients: offlineClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      next_token_exhausted: false,
      expected_actions_denied: ["iam:ListAccessKeys"],
    });
    expect(iam.commandCalls(ListAccessKeysCommand)).toHaveLength(1);
    expect(apisOf(pages)).toContain("iam:GetAccountSummary");
    expect(apisOf(pages)).toContain("iam:GetAccountPasswordPolicy");
    expect(r.c3.status).toBe("PASS");
  });

  it.each(["Expired", "Unsupported"] as const)("keeps the Active sibling when a key status is %s", async (status) => {
    happyMocks();
    iam.on(ListAccessKeysCommand, { UserName: "u1" }).callsFake(() => ({
      AccessKeyMetadata: [
        { UserName: "u1", AccessKeyId: "AKIAEXAMPLE000000001", Status: "Active" },
        { UserName: "u1", AccessKeyId: "AKIAEXAMPLE000000002", Status: status },
      ],
    }));
    const { ctx, sink, pages } = makeCtx();
    const r = await collectIam(ctx, { clients: offlineClients() }, sink);
    expect(r.receipt).toMatchObject({ status: "OK", next_token_exhausted: true });
    const keys = keyMaterialOf(pages);
    expect(keys.AKIAEXAMPLE000000001?.Status).toBe("Active");
    expect(keys.AKIAEXAMPLE000000002).toBeDefined();
    if (status === "Expired") expect(keys.AKIAEXAMPLE000000002?.Status).toBe("Expired");
    else expect(keys.AKIAEXAMPLE000000002).not.toHaveProperty("Status");
  });

  it("leaves the access-key listing unread when its continuation marker is missing", async () => {
    happyMocks();
    iam.on(ListAccessKeysCommand, { UserName: "u1" }).resolves({ AccessKeyMetadata: [], IsTruncated: true });
    const { ctx, sink } = makeCtx();
    const result = await collectIam(ctx, { clients: offlineClients() }, sink);
    expect(result.receipt).toMatchObject({ status: "PARTIAL", reason: "ReadFailed", next_token_exhausted: false });
    expect(result.receipt.errors).toContainEqual(expect.objectContaining({ api: "iam:ListAccessKeys" }));
  });

  it("persistent throttling on a later page is PARTIAL(Throttled); C3 cannot conclude", async () => {
    happyMocks();
    iam.on(GetAccountAuthorizationDetailsCommand, { Marker: "m2" }).rejects(throttled());
    const { ctx, sink, clock } = makeCtx();
    const r = await collectIam(ctx, { clients: offlineClients() }, sink);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "Throttled", next_token_exhausted: false });
    expect(r.receipt.errors).toContainEqual({
      api: "iam:GetAccountAuthorizationDetails",
      code: "ThrottlingException",
      count: 3,
    });
    expect(clock.sleeps.length).toBeGreaterThanOrEqual(2);
    expect(r.c3.status).toBe("NA");
    expect(ctx.limiters.bucket(`iam/${ACCOUNT}`).currentRate).toBe(1);
  });

  it("a credential-report user count that disagrees with the authorization details is SUSPECT_ZERO", async () => {
    happyMocks(`${CSV}u4,arn:aws:iam::${ACCOUNT}:user/u4,2021-01-01T00:00:00+00:00,true,true,true\n`);
    const { ctx, sink } = makeCtx();
    const r = await collectIam(ctx, { clients: offlineClients() }, sink);
    expect(r.c3).toMatchObject({
      status: "FAIL",
      observed: { credential_report_users: 4, authorization_details_users: 3 },
    });
    expect(r.receipt).toMatchObject({ status: "SUSPECT_ZERO", reason: "ControlFailed" });
  });

  it("a report that never completes is PARTIAL(Timeout) with the wait recorded as an error", async () => {
    happyMocks();
    iam.on(GenerateCredentialReportCommand).resolves({ State: "INPROGRESS" });
    const { ctx, sink, pages } = makeCtx();
    const r = await collectIam(ctx, { clients: offlineClients() }, sink, {
      credential_report_poll: { attempts: 2, interval_ms: 10 },
    });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "Timeout" });
    expect(r.receipt.errors).toContainEqual({
      api: "iam:GenerateCredentialReport",
      code: "CredentialReportNotReady",
      count: 1,
    });
    expect(iam.commandCalls(GenerateCredentialReportCommand)).toHaveLength(2);
    expect(apisOf(pages)).not.toContain("iam:GetCredentialReport");
    expect(r.c3.status).toBe("NA");
  });

  it("stops with BudgetExhausted when the account's call budget runs out", async () => {
    happyMocks();
    const { ctx, sink } = makeCtx({ budget: { api_calls: new ApiCallBudget(3) } });
    const r = await collectIam(ctx, { clients: offlineClients() }, sink);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted", api_calls: 3 });
  });

  it("a denied ListInstanceProfiles is PARTIAL(AccessDenied) naming the action; every other kind is still emitted", async () => {
    happyMocks();
    iam.on(ListInstanceProfilesCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx();
    const r = await collectIam(ctx, { clients: offlineClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: ["iam:ListInstanceProfiles"],
    });
    expect(r.receipt.errors).toContainEqual({
      api: "iam:ListInstanceProfiles",
      code: "AccessDeniedException",
      count: 1,
    });
    expect(r.counts.instance_profiles).toBe(0);
    expect(r.c3.status).toBe("PASS");
    expect(kindsOf(pages)).toEqual([
      "iam.access_key",
      "iam.credential_report",
      "iam.group",
      "iam.oidc_provider",
      "iam.password_policy",
      "iam.policy",
      "iam.role",
      "iam.saml_provider",
      "iam.user",
    ]);
    happyMocks();
    const whole = makeCtx();
    await collectIam(whole.ctx, { clients: offlineClients() }, whole.sink);
    expect(kindsOf(whole.pages)).toContain("iam.instance_profile");
  });

  // ReadOnlyAccess arrived with 190 versions and 8 MB of documents, and every version AWS published shifted every
  // leaf of it: fourteen seconds of the diff step, every run, over a history this account cannot act on.
  it("a policy this account does not own keeps its default version alone; its own keep every version", async () => {
    happyMocks();
    const version = (id: string, def: boolean) => ({ VersionId: id, IsDefaultVersion: def, Document: "%7B%7D" });
    iam.on(GetAccountAuthorizationDetailsCommand).resolves({
      Policies: [
        {
          Arn: "arn:aws:iam::aws:policy/ReadOnlyAccess",
          PolicyVersionList: [version("v3", false), version("v2", true), version("v1", false)],
        },
        // The default named by DefaultVersionId alone (no flag on the versions).
        {
          Arn: "arn:aws:iam::aws:policy/SecurityAudit",
          DefaultVersionId: "v2",
          PolicyVersionList: [{ VersionId: "v3" }, { VersionId: "v2" }, { VersionId: "v1" }],
        },
        // No default identifiable: kept whole, never emptied.
        {
          Arn: "arn:aws:iam::aws:policy/ViewOnlyAccess",
          PolicyVersionList: [{ VersionId: "v2" }, { VersionId: "v1" }],
        },
        { Arn: LOCAL_POLICY, PolicyVersionList: [version("v2", true), version("v1", false)] },
      ],
      IsTruncated: false,
    });
    const { ctx, sink, pages } = makeCtx();
    await collectIam(ctx, { clients: offlineClients() }, sink);
    const gaad = pages.find((p) => p.source.api === "iam:GetAccountAuthorizationDetails")?.body as {
      Policies: { Arn: string; PolicyVersionList: { VersionId: string }[] }[];
    };
    const versionsOf = (arn: string) =>
      gaad.Policies.find((p) => p.Arn === arn)?.PolicyVersionList.map((v) => v.VersionId);
    expect(versionsOf("arn:aws:iam::aws:policy/ReadOnlyAccess")).toEqual(["v2"]);
    expect(versionsOf("arn:aws:iam::aws:policy/SecurityAudit")).toEqual(["v2"]);
    expect(versionsOf("arn:aws:iam::aws:policy/ViewOnlyAccess")).toEqual(["v2", "v1"]);
    expect(versionsOf(LOCAL_POLICY)).toEqual(["v2", "v1"]);
  });

  it("a failed last-used read leaves only its own key unread; the user's next key is still asked", async () => {
    happyMocks();
    iam.on(GetAccessKeyLastUsedCommand, { AccessKeyId: "AKIAEXAMPLE000000001" }).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx();
    const r = await collectIam(ctx, { clients: offlineClients() }, sink);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "AccessDenied" });
    expect(r.receipt.errors).toContainEqual({
      api: "iam:GetAccessKeyLastUsed",
      code: "AccessDeniedException",
      count: 1,
    });
    expect(r.receipt.pages_skipped).toBeUndefined();
    expect(lastUseReadOf(pages)).toEqual({
      AKIAEXAMPLE000000001: false,
      AKIAEXAMPLE000000002: true,
      AKIAEXAMPLE000000003: true,
    });
  });

  it("a persistent throttle on last-used halts the rest of that tail, counted as skipped, while the key lists go on", async () => {
    happyMocks();
    iam.on(GetAccessKeyLastUsedCommand, { AccessKeyId: "AKIAEXAMPLE000000001" }).rejects(throttled());
    const { ctx, sink, pages } = makeCtx();
    const r = await collectIam(ctx, { clients: offlineClients() }, sink);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "Throttled", pages_skipped: 3 });
    expect(
      iam
        .commandCalls(GetAccessKeyLastUsedCommand)
        .every((c) => c.args[0].input.AccessKeyId === "AKIAEXAMPLE000000001"),
    ).toBe(true);
    expect(iam.commandCalls(ListAccessKeysCommand)).toHaveLength(3);
    expect(lastUseReadOf(pages)).toEqual({
      AKIAEXAMPLE000000001: false,
      AKIAEXAMPLE000000002: false,
      AKIAEXAMPLE000000003: false,
    });
  });
});

// The kinds a scope's pages become through the run's join (run/pages.ts), sorted and distinct.
function kindsOf(pages: RawPage[]): string[] {
  const join = new ScopeJoin("iam");
  const items = [...pages.flatMap((p) => join.absorb(p)), ...join.finish()];
  return [...new Set(items.map((i) => i.kind))].sort();
}

function lastUseReadOf(pages: RawPage[]): Record<string, unknown> {
  return Object.fromEntries(Object.entries(keyMaterialOf(pages)).map(([id, key]) => [id, key.AccessKeyLastUsedRead]));
}

function keyMaterialOf(pages: RawPage[]): Record<string, Record<string, unknown>> {
  const join = new ScopeJoin("iam");
  const items = [...pages.flatMap((p) => join.absorb(p)), ...join.finish()];
  const out: Record<string, Record<string, unknown>> = {};
  for (const item of items.filter((i) => i.kind === "iam.access_key")) {
    const r = normaliseEvidence(item.kind, item.raw, {
      run_id: RUN_ID,
      account: ACCOUNT,
      region: "global",
      observed_at: item.observed_at,
      source: { api: item.source.api, page: item.source.page, response_sha256: item.source.response_sha256 },
      keyed: keyedHasher(),
      handles: new HandleTable({ rng: seededRng(1) }),
    });
    if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
    out[String(item.raw.AccessKeyId)] = r.record.material;
  }
  return out;
}

describe("parseCsv", () => {
  it("handles quoted commas, doubled quotes and CRLF", () => {
    const rows = parseCsv('a,b\r\n"x,1","say ""hi"""\r\nplain,2\r\n');
    expect(rows).toEqual([
      { a: "x,1", b: 'say "hi"' },
      { a: "plain", b: "2" },
    ]);
    expect(parseCsv("")).toEqual([]);
    expect(parseCsv("only,header\n")).toEqual([]);
  });
});
