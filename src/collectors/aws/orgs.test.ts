import {
  DescribeOrganizationCommand,
  DescribePolicyCommand,
  ListAccountsCommand,
  ListAWSServiceAccessForOrganizationCommand,
  ListDelegatedAdministratorsCommand,
  ListParentsCommand,
  ListPoliciesCommand,
  ListRootsCommand,
  ListTargetsForPolicyCommand,
  OrganizationsClient,
} from "@aws-sdk/client-organizations";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EvidenceSource } from "../../model/evidence.js";
import { CollectorReceipt, ORG_ADMIN_ONLY } from "../../model/receipt.js";
import { ACCOUNT, accessDenied, HUB_ACCOUNT, makeCtx, throttled } from "./__fixtures__/context.js";
import {
  ACCOUNT_PAGES,
  FULL_ACCESS_ID,
  HAPPY_PAGE_COUNT,
  happyOrgsMocks,
  ORG_ID,
  OU_ID,
  offlineOrgsClients,
  RCP_ID,
  ROOT_ID,
  SCP_ID,
} from "./__fixtures__/orgs.js";
import { expectGapWords, expectVanishedRead, vanishedRef } from "./__fixtures__/vanished.js";
import { collectOrgs, LIST_PAGE_SIZE, NOT_IN_USE_CODE, ORGS_APIS } from "./orgs.js";
import { ApiCallBudget, type RawPage } from "./types.js";

const orgs = mockClient(OrganizationsClient);
const deps = { clients: offlineOrgsClients() };

function apisOf(pages: RawPage[]): string[] {
  return pages.map((p) => p.source.api);
}

function bodyOf(pages: RawPage[], api: string, page = 1): Record<string, unknown> {
  const found = pages.find((p) => p.source.api === api && p.source.page === page);
  if (found === undefined) throw new Error(`no page ${page} for ${api}`);
  return found.body as Record<string, unknown>;
}

function notInUse(): Error {
  const e = new Error("not in use");
  e.name = NOT_IN_USE_CODE;
  Object.assign(e, { $metadata: { httpStatusCode: 400 }, $fault: "client" });
  return e;
}

describe("orgs collector", () => {
  beforeEach(() => orgs.reset());
  afterEach(() => orgs.reset());

  it("refuses to run outside the global scope", async () => {
    const { ctx, sink } = makeCtx({ region: "us-east-1" });
    await expect(collectOrgs(ctx, deps, sink, { mode: "management" })).rejects.toThrow(/global/);
  });

  it("org.mode none is SKIPPED(NoOrganization) before any call", async () => {
    happyOrgsMocks(orgs);
    const { ctx, sink, pages } = makeCtx({ account: HUB_ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "none" });
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "orgs",
      account: HUB_ACCOUNT,
      region: "global",
      status: "SKIPPED",
      reason: "NoOrganization",
      pages: 0,
      api_calls: 0,
      next_token_exhausted: false,
      errors: [],
    });
    expect(r).toMatchObject({ mode: "none", org_id: null, management_account: null, is_management: null });
    expect(pages).toHaveLength(0);
    expect(orgs.calls()).toHaveLength(0);
  });

  it("keeps only the observed ancestor chain when a parent read is refused", async () => {
    for (const refused of [false, true]) {
      happyOrgsMocks(orgs);
      orgs
        .on(ListParentsCommand, { ChildId: ACCOUNT })
        .resolves({ Parents: [{ Type: "ORGANIZATIONAL_UNIT", Id: OU_ID }] });
      const parent = orgs.on(ListParentsCommand, { ChildId: OU_ID });
      if (refused) parent.rejects(accessDenied());
      else parent.resolves({ Parents: [{ Type: "ROOT", Id: ROOT_ID }] });
      const { ctx, sink } = makeCtx({ account: HUB_ACCOUNT });
      const r = await collectOrgs(ctx, deps, sink, { mode: "management", postureAccounts: [ACCOUNT] });
      expect(r.paths?.get(ACCOUNT)).toEqual(
        refused
          ? { units: [OU_ID], inventoryComplete: true }
          : { units: [OU_ID], root: ROOT_ID, inventoryComplete: true },
      );
      expect(r.receipt.errors.map((e) => e.api)).toEqual(refused ? ["organizations:ListParents"] : []);
    }
  });

  it.each(["complete", "denied"] as const)(
    "follows an empty parent page with a continuation token (%s)",
    async (result) => {
      happyOrgsMocks(orgs);
      orgs.on(ListParentsCommand, { ChildId: ACCOUNT, NextToken: undefined }).resolves({
        Parents: [],
        NextToken: "parents-2",
      });
      const second = orgs.on(ListParentsCommand, { ChildId: ACCOUNT, NextToken: "parents-2" });
      if (result === "denied") second.rejects(accessDenied());
      else second.resolves({ Parents: [{ Type: "ROOT", Id: ROOT_ID }] });
      const { ctx, sink } = makeCtx({ account: HUB_ACCOUNT });
      const scan = await collectOrgs(ctx, deps, sink, { mode: "management", postureAccounts: [ACCOUNT] });
      expect(orgs.commandCalls(ListParentsCommand).map((call) => call.args[0].input.NextToken)).toEqual([
        undefined,
        "parents-2",
      ]);
      expect(scan.paths?.get(ACCOUNT)?.root).toBe(result === "denied" ? undefined : ROOT_ID);
      expect(scan.receipt.next_token_exhausted).toBe(result === "complete");
    },
  );

  it.each(["complete", "partial", "failed"] as const)(
    "checks root membership without ListRoots (%s parents)",
    async (chain) => {
      happyOrgsMocks(orgs);
      orgs.on(ListRootsCommand).rejects(accessDenied());
      // Only root/account SCPs, so the root proof drives the ancestry read.
      orgs.on(ListTargetsForPolicyCommand, { PolicyId: FULL_ACCESS_ID }).resolves({
        Targets: [{ Type: "ACCOUNT", TargetId: ACCOUNT }],
      });
      orgs.on(ListTargetsForPolicyCommand, { PolicyId: SCP_ID }).resolves({
        Targets: [{ Type: "ROOT", TargetId: ROOT_ID }],
      });
      const first = orgs.on(ListParentsCommand, { ChildId: ACCOUNT });
      if (chain === "failed") first.rejects(accessDenied());
      else if (chain === "partial") {
        first.resolves({ Parents: [{ Type: "ORGANIZATIONAL_UNIT", Id: OU_ID }] });
        orgs.on(ListParentsCommand, { ChildId: OU_ID }).rejects(accessDenied());
      } else first.resolves({ Parents: [{ Type: "ROOT", Id: ROOT_ID }] });
      const { ctx, sink } = makeCtx({ account: HUB_ACCOUNT });
      const r = await collectOrgs(ctx, deps, sink, { mode: "management", postureAccounts: [ACCOUNT] });
      expect(r.paths?.get(ACCOUNT)).toEqual({
        units: chain === "partial" ? [OU_ID] : [],
        inventoryComplete: false,
        ...(chain === "complete" ? { root: ROOT_ID } : {}),
      });
    },
  );

  it("counts only confirmed active members with State ahead of Status", async () => {
    happyOrgsMocks(orgs);
    orgs.on(ListAccountsCommand).resolves({
      Accounts: [
        { Id: HUB_ACCOUNT, State: "ACTIVE", Status: "SUSPENDED" },
        { Id: "222222222222", State: "CLOSED", Status: "ACTIVE" },
        { Id: "333333333333", State: "SUSPENDED", Status: "ACTIVE" },
        { Id: "444444444444" },
      ],
    });
    const { ctx, sink } = makeCtx({ account: HUB_ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "management" });
    expect(r.counts).toMatchObject({ accounts: 4, accounts_active: 1 });
  });

  it("management: drains every catalog API to exhaustion and passes the pages through with their provenance", async () => {
    happyOrgsMocks(orgs);
    const { ctx, sink, pages } = makeCtx({ account: HUB_ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "management" });
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "orgs",
      account: HUB_ACCOUNT,
      region: "global",
      status: "OK",
      next_token_exhausted: true,
      errors: [],
      expected_actions_denied: [],
      controls: [],
    });
    expect(r).toMatchObject({
      mode: "management",
      org_id: ORG_ID,
      management_account: HUB_ACCOUNT,
      is_management: true,
    });
    expect(r.counts).toEqual({
      accounts: 4,
      accounts_active: 3,
      roots: 1,
      policies: 3,
      policies_by_type: { SERVICE_CONTROL_POLICY: 2, RESOURCE_CONTROL_POLICY: 1 },
      policies_described: 3,
      policy_targets: 5,
      enabled_service_principals: 2,
      delegated_administrators: 1,
    });

    // Every page is one call; provenance is schema-valid and pinned to the global scope.
    expect(pages).toHaveLength(HAPPY_PAGE_COUNT);
    expect(r.receipt).toMatchObject({ pages: HAPPY_PAGE_COUNT, api_calls: HAPPY_PAGE_COUNT });
    for (const p of pages) {
      expect(EvidenceSource.parse(p.source)).toEqual(p.source);
      expect(p.collector).toBe("orgs");
      expect(p.source.region).toBe("global");
      expect(p.source.account).toBe(HUB_ACCOUNT);
      expect(ORGS_APIS).toContain(p.source.api);
    }
    const apis = apisOf(pages);
    for (const api of ORGS_APIS) expect(apis).toContain(api);

    // Pagination: every list drained by NextToken, pages numbered per API.
    const numbered = (api: string) => pages.filter((p) => p.source.api === api).map((p) => p.source.page);
    expect(numbered("organizations:ListAccounts")).toEqual([1, 2]);
    expect(numbered("organizations:ListPolicies")).toEqual([1, 2, 3]);
    expect(numbered("organizations:DescribePolicy")).toEqual([1, 2, 3]);
    expect(numbered("organizations:ListTargetsForPolicy")).toEqual([1, 2, 3, 4]);
    expect(numbered("organizations:ListAWSServiceAccessForOrganization")).toEqual([1, 2]);
    expect(orgs.commandCalls(ListAccountsCommand).map((c) => c.args[0].input)).toEqual([
      { MaxResults: LIST_PAGE_SIZE, NextToken: undefined },
      { MaxResults: LIST_PAGE_SIZE, NextToken: "accounts-2" },
    ]);
    expect(orgs.commandCalls(ListPoliciesCommand).map((c) => c.args[0].input)).toEqual([
      { Filter: "SERVICE_CONTROL_POLICY", MaxResults: LIST_PAGE_SIZE, NextToken: undefined },
      { Filter: "SERVICE_CONTROL_POLICY", MaxResults: LIST_PAGE_SIZE, NextToken: "scp-2" },
      { Filter: "RESOURCE_CONTROL_POLICY", MaxResults: LIST_PAGE_SIZE, NextToken: undefined },
    ]);
    expect(orgs.commandCalls(DescribePolicyCommand).map((c) => c.args[0].input.PolicyId)).toEqual([
      FULL_ACCESS_ID,
      SCP_ID,
      RCP_ID,
    ]);
    expect(orgs.commandCalls(ListTargetsForPolicyCommand).map((c) => c.args[0].input.NextToken)).toEqual([
      undefined,
      "t-2",
      undefined,
      undefined,
    ]);

    // Request parameters recorded in source.request: tokens and numbers only; ids travel in the body.
    expect(pages.find((p) => p.source.api === "organizations:ListPolicies")?.source.request).toEqual({
      Filter: "SERVICE_CONTROL_POLICY",
      MaxResults: LIST_PAGE_SIZE,
    });
    expect(pages.find((p) => p.source.api === "organizations:DescribePolicy")?.source.request).toEqual({});
    expect(bodyOf(pages, "organizations:ListTargetsForPolicy", 3)).toMatchObject({ PolicyId: SCP_ID });

    // Page bodies: the organization without its email, delegated administrators without theirs, policy content
    // untouched, dates as ISO strings.
    const org = bodyOf(pages, "organizations:DescribeOrganization").Organization as Record<string, unknown>;
    expect(org).toMatchObject({ Id: ORG_ID, MasterAccountId: HUB_ACCOUNT, FeatureSet: "ALL" });
    expect(org).not.toHaveProperty("MasterAccountEmail");
    const delegated = bodyOf(pages, "organizations:ListDelegatedAdministrators").DelegatedAdministrators as Record<
      string,
      unknown
    >[];
    expect(delegated[0]).toMatchObject({ Id: "345678901234", DelegationEnabledDate: "2024-04-02T00:00:00.000Z" });
    expect(delegated[0]).not.toHaveProperty("Email");
    // No page carries an e-mail address: the accounts' are stripped like the organization's and the delegates'.
    expect(JSON.stringify(pages)).not.toContain("@example.test");
    expect(JSON.stringify(pages)).not.toContain('"Email"');
    const rcp = bodyOf(pages, "organizations:DescribePolicy", 3).Policy as { Content: string };
    expect(JSON.parse(rcp.Content)).toMatchObject({ Statement: [{ Effect: "Deny" }] });
    const accounts = bodyOf(pages, "organizations:ListAccounts", 1).Accounts as Record<string, unknown>[];
    expect(accounts[0]).toMatchObject({ Id: HUB_ACCOUNT, JoinedTimestamp: "2024-03-01T00:00:00.000Z" });
    expect(accounts).toHaveLength(ACCOUNT_PAGES[0]?.Accounts.length ?? -1);
    expect(ctx.limiters.bucket(`organizations/${HUB_ACCOUNT}`).currentRate).toBe(5);
  });

  it("delegated: the same reads under the delegated administrator's session; a narrower delegation is PARTIAL(AccessDenied) naming the action", async () => {
    happyOrgsMocks(orgs, { management: HUB_ACCOUNT });
    orgs.on(ListDelegatedAdministratorsCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ account: ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "delegated" });
    expect(r).toMatchObject({
      mode: "delegated",
      org_id: ORG_ID,
      management_account: HUB_ACCOUNT,
      is_management: false,
    });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      next_token_exhausted: false,
      expected_actions_denied: ["organizations:ListDelegatedAdministrators"],
      errors: [{ api: "organizations:ListDelegatedAdministrators", code: "AccessDeniedException", count: 1 }],
    });
    expect(pages).toHaveLength(HAPPY_PAGE_COUNT - 1);
    expect(apisOf(pages)).not.toContain("organizations:ListDelegatedAdministrators");
    expect(r.counts).toMatchObject({ accounts: 4, policies_described: 3, delegated_administrators: 0 });
    for (const p of pages) expect(p.source.account).toBe(ACCOUNT);
  });

  it("member: DescribeOrganization answers, every delegated-only read is refused, and each is declared not applicable here on an OK receipt", async () => {
    happyOrgsMocks(orgs);
    orgs.on(ListAccountsCommand).rejects(accessDenied());
    orgs.on(ListRootsCommand).rejects(accessDenied());
    orgs.on(ListPoliciesCommand).rejects(accessDenied());
    orgs.on(ListAWSServiceAccessForOrganizationCommand).rejects(accessDenied());
    orgs.on(ListDelegatedAdministratorsCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ account: ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "member" });
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    // Only the management account or a delegated administrator can make these reads: from a plain member AWS's refusal
    // is the estate's shape, not a read that failed. The receipt stays OK, names no expected action, keeps every
    // refusal in errors[] and lists each unread subject with its reason.
    expect(r.receipt).toMatchObject({
      status: "OK",
      pages: 1,
      api_calls: 6,
      next_token_exhausted: true,
      expected_actions_denied: [],
    });
    expect(r.receipt.reason).toBeUndefined();
    expect(r.receipt.errors.map((e) => e.api).sort()).toEqual([
      "organizations:ListAWSServiceAccessForOrganization",
      "organizations:ListAccounts",
      "organizations:ListDelegatedAdministrators",
      "organizations:ListPolicies",
      "organizations:ListRoots",
    ]);
    expect((r.receipt.declared ?? []).map((d) => [d.subject, d.code, d.counted, d.total])).toEqual([
      ["org_accounts", ORG_ADMIN_ONLY, 1, 1],
      ["org_delegated_admins", ORG_ADMIN_ONLY, 1, 1],
      ["org_policies", ORG_ADMIN_ONLY, 1, 1],
      ["org_roots", ORG_ADMIN_ONLY, 1, 1],
      ["org_service_access", ORG_ADMIN_ONLY, 1, 1],
    ]);
    expect(apisOf(pages)).toEqual(["organizations:DescribeOrganization"]);
    // ListPolicies is asked once: a denied action is not retried for the second policy type.
    expect(orgs.commandCalls(ListPoliciesCommand)).toHaveLength(1);
    expect(orgs.commandCalls(DescribePolicyCommand)).toHaveLength(0);
    expect(orgs.commandCalls(ListTargetsForPolicyCommand)).toHaveLength(0);
    expect(r.is_management).toBe(false);
  });

  it("member: a refusal that names a policy layer is a real denial on a read that could be made, PARTIAL(AccessDenied) as before", async () => {
    happyOrgsMocks(orgs);
    orgs.on(ListAccountsCommand).rejects(accessDenied());
    orgs
      .on(ListRootsCommand)
      .rejects(
        accessDenied("AccessDeniedException", "not authorized with an explicit deny in a service control policy"),
      );
    const { ctx, sink } = makeCtx({ account: ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "member" });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "AccessDenied" });
    expect((r.receipt.declared ?? []).map((d) => d.subject)).toEqual(["org_accounts"]);
  });

  it("member: a list refused after its first page is a read cut short, PARTIAL(AccessDenied), not declared away", async () => {
    happyOrgsMocks(orgs);
    orgs
      .on(ListAccountsCommand)
      .callsFake((input: { NextToken?: string }) =>
        input.NextToken === undefined ? ACCOUNT_PAGES[0] : Promise.reject(accessDenied()),
      );
    const { ctx, sink } = makeCtx({ account: ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "member" });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "AccessDenied" });
    expect((r.receipt.declared ?? []).map((d) => d.subject)).not.toContain("org_accounts");
  });

  it("member: a throttled organization-wide read is not declared away, PARTIAL(Throttled)", async () => {
    happyOrgsMocks(orgs);
    orgs.on(ListAccountsCommand).rejects(throttled());
    const { ctx, sink } = makeCtx({ account: ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "member" });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "Throttled" });
    expect(r.receipt.declared).toBeUndefined();
  });

  it("management: the same refusals stay real denials, PARTIAL(AccessDenied) naming the expected actions", async () => {
    happyOrgsMocks(orgs);
    orgs.on(ListAccountsCommand).rejects(accessDenied());
    orgs.on(ListAWSServiceAccessForOrganizationCommand).rejects(accessDenied());
    const { ctx, sink } = makeCtx({ account: HUB_ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "management" });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: ["organizations:ListAWSServiceAccessForOrganization", "organizations:ListAccounts"],
    });
    expect(r.receipt.declared).toBeUndefined();
  });

  it("FAILS with AccessDenied when DescribeOrganization is denied and calls nothing else", async () => {
    happyOrgsMocks(orgs);
    orgs.on(DescribeOrganizationCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ account: HUB_ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "management" });
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      pages: 0,
      api_calls: 1,
      next_token_exhausted: false,
      expected_actions_denied: ["organizations:DescribeOrganization"],
      errors: [{ api: "organizations:DescribeOrganization", code: "AccessDeniedException", count: 1 }],
    });
    expect(r).toMatchObject({ org_id: null, management_account: null, is_management: null });
    expect(pages).toHaveLength(0);
    expect(orgs.calls()).toHaveLength(1);
  });

  it("an account outside any organization is SKIPPED(NoOrganization) with the answer recorded, never an error", async () => {
    happyOrgsMocks(orgs);
    orgs.on(DescribeOrganizationCommand).rejects(notInUse());
    const { ctx, sink, pages } = makeCtx({ account: HUB_ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "management" });
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      status: "SKIPPED",
      reason: "NoOrganization",
      pages: 0,
      api_calls: 1,
      expected_actions_denied: [],
      errors: [{ api: "organizations:DescribeOrganization", code: NOT_IN_USE_CODE, count: 1 }],
    });
    expect(pages).toHaveLength(0);
    expect(orgs.calls()).toHaveLength(1);
  });

  it("persistent throttling on a later page is PARTIAL(Throttled): the rate backs off and the other reads still run", async () => {
    happyOrgsMocks(orgs);
    orgs.on(ListAccountsCommand, { NextToken: "accounts-2" }).rejects(throttled("TooManyRequestsException"));
    const { ctx, sink, pages, clock } = makeCtx({ account: HUB_ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "management" });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "Throttled", next_token_exhausted: false });
    expect(r.receipt.errors).toEqual([
      { api: "organizations:ListAccounts", code: "TooManyRequestsException", count: 3 },
    ]);
    expect(r.receipt.expected_actions_denied).toEqual([]);
    expect(clock.sleeps.length).toBeGreaterThanOrEqual(2);
    expect(ctx.limiters.bucket(`organizations/${HUB_ACCOUNT}`).currentRate).toBe(5 / 8);
    expect(pages.filter((p) => p.source.api === "organizations:ListAccounts")).toHaveLength(1);
    expect(r.counts).toMatchObject({ accounts: 2, policies_described: 3, delegated_administrators: 1 });
    expect(pages).toHaveLength(HAPPY_PAGE_COUNT - 1);
  });

  it("a denied DescribePolicy is asked once; the targets of every policy are still listed", async () => {
    happyOrgsMocks(orgs);
    orgs.on(DescribePolicyCommand).rejects(accessDenied("AccessDenied"));
    const { ctx, sink, pages } = makeCtx({ account: HUB_ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "management" });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: ["organizations:DescribePolicy"],
      errors: [{ api: "organizations:DescribePolicy", code: "AccessDenied", count: 1 }],
    });
    expect(orgs.commandCalls(DescribePolicyCommand)).toHaveLength(1);
    expect(orgs.commandCalls(ListTargetsForPolicyCommand)).toHaveLength(4);
    expect(apisOf(pages)).not.toContain("organizations:DescribePolicy");
    expect(r.counts).toMatchObject({ policies: 3, policies_described: 0, policy_targets: 5 });
  });

  it("counts an empty DescribePolicy response as a named unread policy", async () => {
    happyOrgsMocks(orgs);
    orgs.on(DescribePolicyCommand, { PolicyId: SCP_ID }).resolves({});
    const { ctx, sink } = makeCtx({ account: HUB_ACCOUNT });
    ctx.keyed = () => vanishedRef;
    const { receipt, counts } = await collectOrgs(ctx, deps, sink, { mode: "management" });
    expect(receipt).toMatchObject({ status: "PARTIAL", reason: "ReadFailed" });
    expect(receipt.errors).toContainEqual({
      api: "organizations:DescribePolicy",
      code: `ListedResourceUnread.${vanishedRef}`,
      count: 1,
    });
    expectGapWords(receipt, `1 resource left unread by organizations:DescribePolicy (resource ${vanishedRef})`);
    expect(counts.policies_described).toBe(2);
  });

  it("a policy deleted between the listing and its describe makes the receipt partial; the rest is read", async () => {
    happyOrgsMocks(orgs);
    const gone = new Error("gone");
    gone.name = "PolicyNotFoundException";
    Object.assign(gone, { $metadata: { httpStatusCode: 400 }, $fault: "client" });
    orgs.on(DescribePolicyCommand, { PolicyId: SCP_ID }).rejects(gone);
    orgs.on(ListTargetsForPolicyCommand, { PolicyId: SCP_ID }).rejects(gone);
    const { ctx, sink } = makeCtx({ account: HUB_ACCOUNT });
    ctx.keyed = () => vanishedRef;
    const r = await collectOrgs(ctx, deps, sink, { mode: "management" });
    expectVanishedRead(r.receipt, "organizations:DescribePolicy");
    expectVanishedRead(r.receipt, "organizations:ListTargetsForPolicy");
    expectGapWords(
      {
        ...r.receipt,
        status: "OK",
        reason: undefined,
        errors: [{ api: "organizations:DescribePolicy", code: "PolicyNotFoundException", count: 1 }],
      },
      "1 resource vanished after listing before organizations:DescribePolicy",
    );
    expect(r.receipt.pages_skipped).toBeUndefined();
    expect(r.counts).toMatchObject({ policies: 3, policies_described: 2, policy_targets: 4 });
    expect(orgs.commandCalls(DescribePolicyCommand)).toHaveLength(3);
  });

  it("a persistent throttle on a per-policy read halts the policy loop: PARTIAL(Throttled), the rest pages_skipped, later lists still run", async () => {
    happyOrgsMocks(orgs);
    orgs.on(DescribePolicyCommand, { PolicyId: FULL_ACCESS_ID }).rejects(throttled());
    const { ctx, sink, pages } = makeCtx({ account: HUB_ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "management" });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "Throttled",
      next_token_exhausted: false,
      pages_skipped: 2,
      expected_actions_denied: [],
      errors: [{ api: "organizations:DescribePolicy", code: "ThrottlingException", count: 3 }],
    });
    expect(orgs.commandCalls(DescribePolicyCommand)).toHaveLength(3);
    expect(orgs.commandCalls(ListTargetsForPolicyCommand)).toHaveLength(0);
    expect(r.counts).toMatchObject({ policies: 3, policies_described: 0, policy_targets: 0 });
    expect(apisOf(pages)).toContain("organizations:ListAWSServiceAccessForOrganization");
    expect(apisOf(pages)).toContain("organizations:ListDelegatedAdministrators");
  });

  it("stops with BudgetExhausted when the account's call budget runs out", async () => {
    happyOrgsMocks(orgs);
    const { ctx, sink, pages } = makeCtx({ account: HUB_ACCOUNT, budget: { api_calls: new ApiCallBudget(4) } });
    const r = await collectOrgs(ctx, deps, sink, { mode: "management" });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "BudgetExhausted",
      api_calls: 4,
      pages: 4,
      next_token_exhausted: false,
    });
    expect(apisOf(pages)).toEqual([
      "organizations:DescribeOrganization",
      "organizations:ListAccounts",
      "organizations:ListAccounts",
      "organizations:ListRoots",
    ]);
    expect(orgs.commandCalls(ListPoliciesCommand)).toHaveLength(0);
  });

  it("reports when DescribeOrganization disagrees with the planner's mode, and still collects", async () => {
    happyOrgsMocks(orgs, { management: "999999999999" });
    const { ctx, sink } = makeCtx({ account: HUB_ACCOUNT });
    const r = await collectOrgs(ctx, deps, sink, { mode: "management" });
    expect(r).toMatchObject({ mode: "management", management_account: "999999999999", is_management: false });
    expect(r.receipt.status).toBe("OK");
  });
});
