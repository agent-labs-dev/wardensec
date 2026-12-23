import { ListPoliciesCommand, OrganizationsClient } from "@aws-sdk/client-organizations";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { accessDenied, HUB_ACCOUNT, makeCtx } from "../../collectors/aws/__fixtures__/context.js";
import {
  DELEGATED_ADMIN,
  FULL_ACCESS_ID,
  happyOrgsMocks,
  MEMBER_B,
  MEMBER_C,
  ORG_ID,
  OU_ID,
  offlineOrgsClients,
  RCP_ID,
  ROOT_ID,
  SCP_ID,
} from "../../collectors/aws/__fixtures__/orgs.js";
import { collectOrgs, ORGS_APIS } from "../../collectors/aws/orgs.js";
import type { RawPage } from "../../collectors/aws/types.js";
import { EvidenceRecord, type EvidenceSource, eidFor } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import type { KindItem } from "../pages.js";
import { finishOrgs, isOrgsApi, ORGS_PAGE_HANDLERS, type OrgsJoinState, orgsJoinState } from "./orgs.js";

const orgs = mockClient(OrganizationsClient);
const SHA = "a".repeat(64);
const AT = "2026-09-08T06:00:00.000Z";

function page(api: string, body: RawPage["body"], n = 1): RawPage {
  return {
    collector: "orgs",
    source: { api, account: HUB_ACCOUNT, region: "global", page: n, response_sha256: SHA, request: {} },
    observed_at: AT,
    items: 1,
    body,
  };
}

// The dispatch ScopeJoin's orgs arm performs (run/pages.ts): by API name, into one join state, then finish.
function absorb(state: OrgsJoinState, p: RawPage): KindItem[] {
  const body = p.body;
  if (typeof body !== "object" || body === null || Array.isArray(body)) return [];
  return isOrgsApi(p.source.api) ? ORGS_PAGE_HANDLERS[p.source.api](state, body, p) : [];
}

function normaliseCtx(item: KindItem, handles: HandleTable): NormaliseContext {
  const source: EvidenceSource = item.source;
  return {
    run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
    account: source.account,
    region: source.region,
    observed_at: item.observed_at,
    source: { api: source.api, page: source.page, response_sha256: source.response_sha256, request: source.request },
    keyed: keyedHasher(),
    handles,
  };
}

async function collectedItems() {
  happyOrgsMocks(orgs);
  const { ctx, sink, pages } = makeCtx({ account: HUB_ACCOUNT });
  const r = await collectOrgs(ctx, { clients: offlineOrgsClients() }, sink, { mode: "management" });
  expect(r.receipt.status).toBe("OK");
  const state = orgsJoinState();
  const immediate = pages.flatMap((p) => absorb(state, p));
  const joined = finishOrgs(state);
  return { immediate, joined, state };
}

describe("orgs page handlers", () => {
  beforeEach(() => orgs.reset());
  afterEach(() => orgs.reset());

  it("covers exactly the collector's API names", () => {
    expect(Object.keys(ORGS_PAGE_HANDLERS).sort()).toEqual([...ORGS_APIS].sort());
    for (const api of ORGS_APIS) expect(isOrgsApi(api)).toBe(true);
    expect(isOrgsApi("iam:GetAccountAuthorizationDetails")).toBe(false);
  });

  it("accounts leave on their page (Status aliased from State); the organization and the policies leave at finish, once", async () => {
    const { immediate, joined, state } = await collectedItems();
    expect(immediate.map((i) => i.kind)).toEqual(["orgs.account", "orgs.account", "orgs.account", "orgs.account"]);
    const security = immediate.find((i) => i.raw.Id === MEMBER_B);
    expect(security?.raw).toMatchObject({ Status: "ACTIVE", State: "ACTIVE", JoinedMethod: "CREATED" });
    expect(immediate.find((i) => i.raw.Id === MEMBER_C)?.raw).toMatchObject({ Status: "SUSPENDED" });
    expect(immediate.find((i) => i.raw.Id === HUB_ACCOUNT)?.raw).toMatchObject({ JoinedMethod: "INVITED" });
    expect(immediate[0]?.source.api).toBe("organizations:ListAccounts");

    expect(joined.map((i) => i.kind)).toEqual(["orgs.organization", "orgs.policy", "orgs.policy", "orgs.policy"]);
    const org = joined[0];
    expect(org?.source.api).toBe("organizations:DescribeOrganization");
    expect(org?.raw).toEqual({
      Id: ORG_ID,
      Arn: `arn:aws:organizations::${HUB_ACCOUNT}:organization/${ORG_ID}`,
      FeatureSet: "ALL",
      MasterAccountArn: `arn:aws:organizations::${HUB_ACCOUNT}:account/${ORG_ID}/${HUB_ACCOUNT}`,
      MasterAccountId: HUB_ACCOUNT,
      PolicyRootsRead: true,
      RootId: ROOT_ID,
      RootPolicyTypes: [
        { Type: "RESOURCE_CONTROL_POLICY", Status: "ENABLED" },
        { Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" },
      ],
      ScpInventoryRead: true,
      ListedScps: 2,
      // The roots' view, not DescribeOrganization's deprecated SCP-only list.
      AvailablePolicyTypes: [
        { Type: "RESOURCE_CONTROL_POLICY", Status: "ENABLED" },
        { Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" },
      ],
      DelegatedAdministrators: [
        expect.objectContaining({ Id: DELEGATED_ADMIN, DelegationEnabledDate: "2024-04-02T00:00:00.000Z" }),
      ],
      EnabledServicePrincipals: ["cloudtrail.amazonaws.com", "guardduty.amazonaws.com"],
    });
    expect(JSON.stringify(org?.raw)).not.toContain("Email");

    const byId = new Map(joined.slice(1).map((i) => [(i.raw.PolicySummary as { Id: string }).Id, i]));
    expect([...byId.keys()]).toEqual([FULL_ACCESS_ID, SCP_ID, RCP_ID]);
    const full = byId.get(FULL_ACCESS_ID);
    if (full === undefined) throw new Error("FullAWSAccess missing");
    expect(full.source.api).toBe("organizations:DescribePolicy");
    expect(full.raw).toMatchObject({ PolicySummary: { AwsManaged: true, Type: "SERVICE_CONTROL_POLICY" } });
    expect(typeof full.raw.Content).toBe("string");
    // Targets across two pages, sorted by id.
    expect((full.raw.Targets as { TargetId: string }[]).map((t) => t.TargetId)).toEqual([
      "123456789012",
      OU_ID,
      ROOT_ID,
    ]);
    expect(byId.get(RCP_ID)?.raw).toMatchObject({
      PolicySummary: { Type: "RESOURCE_CONTROL_POLICY", AwsManaged: false },
      Targets: [{ TargetId: ROOT_ID, Type: "ROOT" }],
    });
    expect(byId.get(SCP_ID)?.raw).toMatchObject({ Targets: [{ TargetId: OU_ID, Type: "ORGANIZATIONAL_UNIT" }] });

    expect(finishOrgs(state)).toEqual([]);
  });

  it("the joined items normalise against KIND_SPECS into schema-valid records", async () => {
    const { immediate, joined } = await collectedItems();
    const handles = new HandleTable({ rng: seededRng(7) });
    const records = [...immediate, ...joined].map((i) => {
      const r = normaliseEvidence(i.kind, i.raw, normaliseCtx(i, handles));
      if (!r.ok) throw new Error(`${i.kind}: ${r.reason} ${r.detail}`);
      expect(EvidenceRecord.safeParse(r.record).success).toBe(true);
      return r.record;
    });

    const org = records.find((r) => r.kind === "orgs.organization");
    expect(org?.eid).toBe(eidFor("orgs.organization", HUB_ACCOUNT, "global", ORG_ID));
    expect(org?.resource.type).toBe("AWS::Organizations::Organization");
    expect(org?.material).toMatchObject({
      MasterAccountId: HUB_ACCOUNT,
      FeatureSet: "ALL",
      AvailablePolicyTypes: [
        { Type: "RESOURCE_CONTROL_POLICY", Status: "ENABLED" },
        { Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" },
      ],
      DelegatedAdministrators: [{ Id: DELEGATED_ADMIN, DelegationEnabledDate: "2024-04-02T00:00:00.000Z" }],
      EnabledServicePrincipals: ["cloudtrail.amazonaws.com", "guardduty.amazonaws.com"],
    });
    expect(org?.material.Id).toBeUndefined();
    expect(org?.material.Id_h).toMatch(/^[0-9a-f]{32}$/);
    expect(JSON.stringify(org)).not.toContain(ORG_ID);

    const rcp = records.find((r) => r.eid === eidFor("orgs.policy", HUB_ACCOUNT, "global", RCP_ID));
    expect(rcp?.kind).toBe("orgs.policy");
    expect(rcp?.material.PolicySummary).toEqual({ Type: "RESOURCE_CONTROL_POLICY", AwsManaged: false });
    expect(rcp?.material.Content).toMatchObject({
      Version: "2012-10-17",
      Statement: [{ Effect: "Deny", Action: ["s3:*", "sts:AssumeRole"] }],
    });
    expect(rcp?.material.Targets).toEqual([{ TargetId_h: expect.stringMatching(/^[0-9a-f]{32}$/), Type: "ROOT" }]);
    expect(Object.keys(rcp?.untrusted ?? {})).toEqual(
      expect.arrayContaining([
        "material.PolicySummary.Name",
        "material.PolicySummary.Description",
        "material.Content.Statement[0].Sid",
      ]),
    );
    expect(JSON.stringify(rcp?.material)).not.toContain("EnforceOrgIdentities");

    const scp = records.find((r) => r.eid === eidFor("orgs.policy", HUB_ACCOUNT, "global", SCP_ID));
    expect(scp?.material.Content).toMatchObject({
      Statement: [
        {
          Effect: "Deny",
          Action: ["cloudtrail:StopLogging", "kms:DisableKey", "kms:PutKeyPolicy", "organizations:LeaveOrganization"],
        },
      ],
    });

    const account = records.find((r) => r.eid === eidFor("orgs.account", HUB_ACCOUNT, "global", MEMBER_B));
    expect(account?.resource.type).toBe("AWS::Organizations::Account");
    expect(account?.material).toEqual({
      Id: MEMBER_B,
      Status: "ACTIVE",
      JoinedMethod: "CREATED",
      JoinedTimestamp: "2024-03-01T00:00:00.000Z",
    });
    // The collector strips Email at the boundary; only the name reaches the side table.
    expect(Object.keys(account?.untrusted ?? {}).sort()).toEqual(["material.Name"]);
    expect(JSON.stringify(account)).not.toContain("example.test");
    expect(records).toHaveLength(8);
  });

  it("without a ListRoots page the organization keeps its own policy-type list", () => {
    const state = orgsJoinState();
    absorb(
      state,
      page("organizations:DescribeOrganization", {
        Organization: {
          Id: ORG_ID,
          MasterAccountId: HUB_ACCOUNT,
          AvailablePolicyTypes: [{ Type: "SERVICE_CONTROL_POLICY", Status: "PENDING_ENABLE" }],
        },
      }),
    );
    expect(finishOrgs(state)[0]?.raw).toMatchObject({
      AvailablePolicyTypes: [{ Type: "SERVICE_CONTROL_POLICY", Status: "PENDING_ENABLE" }],
      DelegatedAdministrators: [],
      EnabledServicePrincipals: [],
    });
  });

  it.each(["roots", "targets"] as const)(
    "tracks root and attachment completeness independently when %s has another page",
    (pending) => {
      const state = orgsJoinState();
      absorb(
        state,
        page("organizations:DescribeOrganization", {
          Organization: { Id: ORG_ID, MasterAccountId: HUB_ACCOUNT, FeatureSet: "ALL" },
        }),
      );
      absorb(
        state,
        page("organizations:ListRoots", {
          Roots: [{ Id: ROOT_ID, PolicyTypes: [{ Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" }] }],
          ...(pending === "roots" ? { NextToken: "next" } : {}),
        }),
      );
      const policies = page("organizations:ListPolicies", { Policies: [{ Id: SCP_ID }] });
      absorb(state, { ...policies, source: { ...policies.source, request: { Filter: "SERVICE_CONTROL_POLICY" } } });
      absorb(
        state,
        page("organizations:DescribePolicy", {
          Policy: { PolicySummary: { Id: SCP_ID, Type: "SERVICE_CONTROL_POLICY" }, Content: "{}" },
        }),
      );
      absorb(
        state,
        page("organizations:ListTargetsForPolicy", {
          PolicyId: SCP_ID,
          Targets: [{ Type: "ROOT", TargetId: ROOT_ID }],
          ...(pending === "targets" ? { NextToken: "next" } : {}),
        }),
      );

      const [organization, policy] = finishOrgs(state);
      expect(organization?.raw).toMatchObject({
        PolicyRootsRead: pending === "targets",
        ScpInventoryRead: pending === "roots",
      });
      expect(policy?.raw).toMatchObject({ TargetsRead: pending === "roots" });
    },
  );

  it.each([
    ["remaining token", 2, "next", false],
    ["terminal page", 2, undefined, true],
    ["missing page", 3, undefined, false],
  ] as const)("reports an SCP inventory with a %s", (_case, number, token, complete) => {
    const state = orgsJoinState();
    absorb(
      state,
      page("organizations:DescribeOrganization", {
        Organization: { Id: ORG_ID, MasterAccountId: HUB_ACCOUNT, FeatureSet: "ALL" },
      }),
    );
    const listing = (n: number, token?: string) => {
      const p = page(
        "organizations:ListPolicies",
        { Policies: [], ...(token === undefined ? {} : { NextToken: token }) },
        n,
      );
      absorb(state, { ...p, items: 0, source: { ...p.source, request: { Filter: "SERVICE_CONTROL_POLICY" } } });
    };
    listing(1, "next");
    listing(number, token);
    expect(finishOrgs(state)[0]?.raw).toMatchObject({ ScpInventoryRead: complete });
  });

  it("leaves the SCP inventory unread when the collector cannot read its second page", async () => {
    happyOrgsMocks(orgs);
    orgs.on(ListPoliciesCommand, { Filter: "SERVICE_CONTROL_POLICY", NextToken: "scp-2" }).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ account: HUB_ACCOUNT });
    const result = await collectOrgs(ctx, { clients: offlineOrgsClients() }, sink, { mode: "management" });
    expect(result.receipt).toMatchObject({ status: "PARTIAL", next_token_exhausted: false });
    const state = orgsJoinState();
    for (const p of pages) absorb(state, p);
    expect(finishOrgs(state)[0]?.raw).toMatchObject({ ScpInventoryRead: false, ListedScps: 1 });
  });

  it("targets without a described policy are dropped; a described policy without targets carries none; summaries alone yield nothing", () => {
    const state = orgsJoinState();
    expect(absorb(state, page("organizations:ListPolicies", { Policies: [{ Id: SCP_ID }] }))).toEqual([]);
    absorb(
      state,
      page("organizations:ListTargetsForPolicy", { PolicyId: "p-orphan00", Targets: [{ TargetId: ROOT_ID }] }),
    );
    absorb(
      state,
      page("organizations:DescribePolicy", {
        Policy: { PolicySummary: { Id: SCP_ID, Type: "SERVICE_CONTROL_POLICY" }, Content: "{}" },
      }),
    );
    absorb(state, page("organizations:DescribePolicy", { Policy: { Content: "{}" } }));
    expect(finishOrgs(state)).toEqual([
      expect.objectContaining({
        kind: "orgs.policy",
        raw: {
          PolicySummary: { Id: SCP_ID, Type: "SERVICE_CONTROL_POLICY" },
          Content: "{}",
          TargetsRead: false,
          Targets: [],
        },
      }),
    ]);
  });

  it("normalizes modern states ahead of legacy status, including closed and unknown", () => {
    const rows = absorb(
      orgsJoinState(),
      page("organizations:ListAccounts", {
        Accounts: [
          { Id: MEMBER_B, State: "CLOSED", Status: "ACTIVE" },
          { Id: MEMBER_C, State: "PENDING_ACTIVATION" },
          { Id: HUB_ACCOUNT, State: "FUTURE", Status: "ACTIVE" },
        ],
      }),
    );
    expect(rows.map((r) => r.raw.Status)).toEqual(["CLOSED", "PENDING_ACTIVATION", "UNKNOWN"]);
  });

  it("an account row without an id is not an item; a page with a non-object body yields nothing", () => {
    const state = orgsJoinState();
    expect(
      absorb(state, page("organizations:ListAccounts", { Accounts: [{ Name: "no-id" }, { Id: MEMBER_C }] })),
    ).toEqual([expect.objectContaining({ kind: "orgs.account", raw: { Id: MEMBER_C, Status: "UNKNOWN" } })]);
    expect(absorb(state, page("organizations:ListAccounts", null))).toEqual([]);
  });
});
