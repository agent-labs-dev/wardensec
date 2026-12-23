import {
  DescribeOrganizationCommand,
  DescribePolicyCommand,
  ListAccountsCommand,
  ListAWSServiceAccessForOrganizationCommand,
  ListDelegatedAdministratorsCommand,
  ListPoliciesCommand,
  ListRootsCommand,
  ListTargetsForPolicyCommand,
  type OrganizationsClient,
} from "@aws-sdk/client-organizations";
import { z } from "zod";
import type { OrgModeResolved } from "../../model/manifest.js";
import { orgAccountState } from "../../model/org-account.js";
import { AccountId, type ApiName, type IamAction } from "../../model/primitives.js";
import { ORG_ADMIN_ONLY } from "../../model/receipt.js";
import { logId } from "../../obs/fields.js";
import { ReceiptBuilder, skippedReceipt } from "../receipt.js";
import { withoutMetadata } from "./json.js";
import { type OrgPath, orgPaths } from "./org-parents.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  FANOUT_HALTING,
  type PageEnvelope,
  type PaginateOutcome,
  paginate,
  type RequestParams,
  rawPage,
  type StopReason,
  unnamedDenial,
} from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// orgs collector (catalog; Organizations is a global service read in <GLOBAL_REGION> [I4]): DescribeOrganization,
// ListAccounts, ListRoots, ListPolicies(SCP, RCP), DescribePolicy, ListTargetsForPolicy,
// ListAWSServiceAccessForOrganization, ListDelegatedAdministrators.

export const ORGS_APIS = [
  "organizations:DescribeOrganization",
  "organizations:ListAccounts",
  "organizations:ListRoots",
  "organizations:ListPolicies",
  "organizations:DescribePolicy",
  "organizations:ListTargetsForPolicy",
  "organizations:ListAWSServiceAccessForOrganization",
  "organizations:ListDelegatedAdministrators",
] as const;
export type OrgsApi = (typeof ORGS_APIS)[number];

// What each organization-wide read leaves unread when a plain member account cannot make it (model/evidence.ts
// DECLARED_SUBJECT_KINDS): the subject a refusal declares not applicable here.
export const ORG_ADMIN_SUBJECT: Readonly<Partial<Record<OrgsApi, string>>> = {
  "organizations:ListAccounts": "org_accounts",
  "organizations:ListRoots": "org_roots",
  "organizations:ListPolicies": "org_policies",
  "organizations:DescribePolicy": "org_policies",
  "organizations:ListTargetsForPolicy": "org_policies",
  "organizations:ListAWSServiceAccessForOrganization": "org_service_access",
  "organizations:ListDelegatedAdministrators": "org_delegated_admins",
};

// Every Organizations list API caps MaxResults at 20.
export const LIST_PAGE_SIZE = 20;
export const ORGS_POLICY_TYPES = ["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"] as const;
export type OrgsPolicyType = (typeof ORGS_POLICY_TYPES)[number];
// DescribeOrganization's answer for an account outside any organization: the scope is SKIPPED, not failed.
export const NOT_IN_USE_CODE = "AWSOrganizationsNotInUseException";

export interface OrgsOptions {
  // The planner's resolution of org.mode (run/scope.ts resolveOrg).
  mode: OrgModeResolved;
  postureAccounts?: readonly AccountId[];
}

// The Organizations client from the credential broker; pinned to <GLOBAL_REGION> by aws/clients.ts.
export interface OrgsClientFactory {
  organizations(account: AccountId): OrganizationsClient;
}

export interface OrgsDeps {
  clients: OrgsClientFactory;
}

export interface OrgsCounts {
  accounts: number;
  accounts_active: number;
  roots: number;
  policies: number;
  policies_by_type: Record<OrgsPolicyType, number>;
  policies_described: number;
  policy_targets: number;
  enabled_service_principals: number;
  delegated_administrators: number;
}

export interface OrgsResult extends CollectorResult {
  mode: OrgModeResolved;
  org_id: string | null;
  management_account: AccountId | null;
  // DescribeOrganization names this account as the management account; null when it did not answer.
  is_management: boolean | null;
  counts: OrgsCounts;
  paths?: Map<AccountId, OrgPath>;
}

// Boundary schemas: loose so the page keeps every field, typed where the collector reads.
const Paged = { NextToken: z.string().optional() };
interface Paged {
  NextToken?: string | undefined;
}
const Organization = z.looseObject({ Id: z.string().min(1), MasterAccountId: AccountId });
const DescribeOrganization = z.looseObject({ Organization });
const AccountsPage = z.looseObject({
  Accounts: z
    .array(z.looseObject({ Id: z.string().optional(), Status: z.string().optional(), State: z.string().optional() }))
    .optional(),
  ...Paged,
});
type AccountsPage = z.infer<typeof AccountsPage>;
const RootsPage = z.looseObject({ Roots: z.array(z.looseObject({})).optional(), ...Paged });
type RootsPage = z.infer<typeof RootsPage>;
const PoliciesPage = z.looseObject({
  Policies: z.array(z.looseObject({ Id: z.string().optional() })).optional(),
  ...Paged,
});
type PoliciesPage = z.infer<typeof PoliciesPage>;
const DescribePolicy = z.looseObject({
  Policy: z
    .looseObject({ Content: z.string().optional(), PolicySummary: z.looseObject({ Id: z.string() }).optional() })
    .optional(),
});
const TargetsPage = z.looseObject({ Targets: z.array(z.looseObject({})).optional(), ...Paged });
type TargetsPage = z.infer<typeof TargetsPage>;
const ServiceAccessPage = z.looseObject({
  EnabledServicePrincipals: z.array(z.looseObject({})).optional(),
  ...Paged,
});
type ServiceAccessPage = z.infer<typeof ServiceAccessPage>;
const DelegatedPage = z.looseObject({ DelegatedAdministrators: z.array(z.looseObject({})).optional(), ...Paged });
type DelegatedPage = z.infer<typeof DelegatedPage>;

// E-mail addresses are personal data with no consumer (no rule reads them): removed at the boundary, never on a page —
// the organization's, the delegated administrators' and every account's alike.
function withoutEmail(o: Record<string, unknown>, field: string): Record<string, unknown> {
  const copy = { ...o };
  delete copy[field];
  return copy;
}

function zeroCounts(): OrgsCounts {
  return {
    accounts: 0,
    accounts_active: 0,
    roots: 0,
    policies: 0,
    policies_by_type: { SERVICE_CONTROL_POLICY: 0, RESOURCE_CONTROL_POLICY: 0 },
    policies_described: 0,
    policy_targets: 0,
    enabled_service_principals: 0,
    delegated_administrators: 0,
  };
}

class Emitter {
  private readonly pageNo = new Map<ApiName, number>();
  constructor(
    private readonly ctx: ScopeContext,
    private readonly sink: PageSink,
  ) {}

  // Pages are numbered per API within the scope so per-policy single calls stay distinguishable.
  async emit<O>(api: OrgsApi, request: RequestParams, env: PageEnvelope<O>): Promise<void> {
    const n = (this.pageNo.get(api) ?? 0) + 1;
    this.pageNo.set(api, n);
    await this.sink(rawPage("orgs", this.ctx, { api, request }, { ...env, page: n }));
  }
}

export async function collectOrgs(
  ctx: ScopeContext,
  deps: OrgsDeps,
  sink: PageSink,
  opts: OrgsOptions,
): Promise<OrgsResult> {
  if (ctx.region !== "global") throw new RangeError("orgs collector runs on the global scope only (I4)");
  const scope = { account: ctx.account, region: "global" } as const;
  const counts = zeroCounts();
  const base: Omit<OrgsResult, "receipt"> = {
    mode: opts.mode,
    org_id: null,
    management_account: null,
    is_management: null,
    counts,
  };
  if (opts.mode === "none") {
    return { ...base, receipt: skippedReceipt("orgs", scope, "NoOrganization", ctx.clock) };
  }

  const client = deps.clients.organizations(ctx.account);
  const receipt = new ReceiptBuilder("orgs", scope, ctx.clock);
  const emitter = new Emitter(ctx, sink);
  const bucket = `organizations/${ctx.account}`;
  // A denied action is denied for every entity: it is not asked again, and the receipt names it once — as an expected
  // action only where the allow set was meant to grant it (never under `member`).
  const denied = new Set<IamAction>();
  const expected = (api: OrgsApi): { action?: IamAction } => (opts.mode === "member" ? {} : { action: api });
  // From an account the planner resolved as a plain member, an organization-wide read is one only the management account
  // or a delegated administrator can make: AWS refusing it without naming a policy layer is the estate's shape, declared
  // not applicable here. Under management or delegated, or with a layer named, the refusal stays a denial.
  const notApplicable = (api: OrgsApi, outcome: { stop?: StopReason; cause?: PaginateOutcome["cause"] }): boolean => {
    const subject = ORG_ADMIN_SUBJECT[api];
    if (opts.mode !== "member" || subject === undefined || !unnamedDenial(outcome)) return false;
    receipt.notApplicable(ORG_ADMIN_ONLY, subject);
    return true;
  };
  // A halt (the budget, or a persistent throttle on a per-policy read — FANOUT_HALTING) ends the per-policy loop.
  let halted: StopReason | undefined;
  const budgetLeft = (): boolean => {
    if (ctx.budget.api_calls.remaining > 0) return true;
    receipt.partial("BudgetExhausted");
    receipt.undrained();
    halted = "ApiBudget";
    return false;
  };
  // The Organizations API name is its IAM action, so one string serves both.
  const listAll = async <O extends object & Paged>(
    api: OrgsApi,
    request: RequestParams,
    send: (token: string | undefined) => Promise<O>,
    items: (out: O) => number,
    onPage: (env: PageEnvelope<O>) => Promise<void> | void,
    body?: (out: O) => unknown,
    policyId?: string,
  ): Promise<PaginateOutcome | null> => {
    const perPolicy = policyId !== undefined;
    if (denied.has(api) || (perPolicy && halted !== undefined) || !budgetLeft()) return null;
    const outcome = await paginate<O>(
      ctx,
      receipt,
      {
        api,
        bucket,
        request,
        send,
        rejectRepeatedTokens: true,
        nextToken: (o) => o.NextToken,
        items,
        ...(body ? { body } : {}),
        ...(policyId === undefined ? {} : { listedResource: policyId }),
      },
      onPage,
    );
    if (outcome.stop !== "NotFound" && (outcome.pages > 0 || !notApplicable(api, outcome)))
      absorb(receipt, outcome, expected(api));
    if (outcome.stop === "AccessDenied") denied.add(api);
    if (perPolicy && outcome.stop !== undefined && FANOUT_HALTING.has(outcome.stop)) halted = outcome.stop;
    return outcome;
  };
  const pageRequest: RequestParams = { MaxResults: LIST_PAGE_SIZE };

  // 1. DescribeOrganization: the primary read; denied ⇒ FAILED(AccessDenied); not in use ⇒ SKIPPED(NoOrganization).
  const described = await callOnce(ctx, receipt, {
    api: "organizations:DescribeOrganization",
    bucket,
    request: {},
    send: async () => DescribeOrganization.parse(await client.send(new DescribeOrganizationCommand({}))),
    body: (o) => {
      const { Organization: org, ...rest } = withoutMetadata(o);
      return {
        ...rest,
        Organization: org === undefined ? null : withoutEmail(org as Record<string, unknown>, "MasterAccountEmail"),
      };
    },
  });
  if (!described.ok) {
    if (described.code === NOT_IN_USE_CODE) receipt.skip("NoOrganization");
    else absorbSingle(receipt, described, { primary: true, action: "organizations:DescribeOrganization" });
    return { ...base, receipt: receipt.finish() };
  }
  await emitter.emit("organizations:DescribeOrganization", {}, described.env);
  const org = described.env.out.Organization;
  base.org_id = org?.Id ?? null;
  const management = AccountId.safeParse(org?.MasterAccountId);
  base.management_account = management.success ? management.data : null;
  base.is_management = management.success ? management.data === ctx.account : null;
  if (base.is_management !== null && base.is_management !== (opts.mode === "management")) {
    ctx.log.warn("collect.orgs.mode_stale", {
      account: logId("account_id", ctx.account),
      mode: opts.mode,
      is_management: base.is_management,
    });
  }

  // 2. ListAccounts: orgs.account, and the coverage planner's account set.
  await listAll<AccountsPage>(
    "organizations:ListAccounts",
    pageRequest,
    async (token) =>
      AccountsPage.parse(await client.send(new ListAccountsCommand({ MaxResults: LIST_PAGE_SIZE, NextToken: token }))),
    (o) => o.Accounts?.length ?? 0,
    async (env) => {
      for (const a of env.out.Accounts ?? []) {
        counts.accounts += 1;
        if (orgAccountState(a) === "ACTIVE") counts.accounts_active += 1;
      }
      await emitter.emit("organizations:ListAccounts", pageRequest, env);
    },
    (o) => ({ ...withoutMetadata(o), Accounts: (o.Accounts ?? []).map((a) => withoutEmail(a, "Email")) }),
  );

  // 3. ListRoots: the enabled policy types per root (DescribeOrganization's own list is deprecated and SCP-only).
  const roots = await listAll<RootsPage>(
    "organizations:ListRoots",
    pageRequest,
    async (token) =>
      RootsPage.parse(await client.send(new ListRootsCommand({ MaxResults: LIST_PAGE_SIZE, NextToken: token }))),
    (o) => o.Roots?.length ?? 0,
    async (env) => {
      counts.roots += env.out.Roots?.length ?? 0;
      await emitter.emit("organizations:ListRoots", pageRequest, env);
    },
  );

  // 4. ListPolicies per type: summaries only; the content and the targets come per policy below.
  const scpIds = new Set<string>();
  let needsParents = false;
  const policyIds: string[] = [];
  for (const type of ORGS_POLICY_TYPES) {
    const request: RequestParams = { Filter: type, MaxResults: LIST_PAGE_SIZE };
    await listAll<PoliciesPage>(
      "organizations:ListPolicies",
      request,
      async (token) =>
        PoliciesPage.parse(
          await client.send(new ListPoliciesCommand({ Filter: type, MaxResults: LIST_PAGE_SIZE, NextToken: token })),
        ),
      (o) => o.Policies?.length ?? 0,
      async (env) => {
        for (const p of env.out.Policies ?? []) {
          counts.policies += 1;
          counts.policies_by_type[type] += 1;
          if (p.Id !== undefined) {
            policyIds.push(p.Id);
            if (type === "SERVICE_CONTROL_POLICY") scpIds.add(p.Id);
          }
        }
        await emitter.emit("organizations:ListPolicies", request, env);
      },
    );
  }

  // 5. Per policy: DescribePolicy (summary + content) and ListTargetsForPolicy (keyed to the policy in the body).
  //    A policy gone between the listing and here is an error entry on that policy alone; a halt leaves the rest
  //    of the policies counted in pages_skipped.
  for (const [i, id] of policyIds.entries()) {
    if (halted !== undefined || !budgetLeft()) {
      receipt.pagesSkipped(policyIds.length - i);
      break;
    }
    if (!denied.has("organizations:DescribePolicy")) {
      const policy = await callOnce(ctx, receipt, {
        api: "organizations:DescribePolicy",
        bucket,
        request: {},
        send: async () => DescribePolicy.parse(await client.send(new DescribePolicyCommand({ PolicyId: id }))),
        listedResource: id,
      });
      if (policy.ok) {
        const result = policy.env.out.Policy;
        if (result?.PolicySummary?.Id !== id || !result.Content) {
          receipt.listedReadGap("organizations:DescribePolicy", "unread", ctx.keyed?.(id));
        } else {
          counts.policies_described += 1;
          await emitter.emit("organizations:DescribePolicy", {}, policy.env);
        }
      } else if (policy.stop !== "NotFound") {
        if (!notApplicable("organizations:DescribePolicy", policy))
          absorbSingle(receipt, policy, expected("organizations:DescribePolicy"));
        if (policy.stop === "AccessDenied") denied.add("organizations:DescribePolicy");
        if (FANOUT_HALTING.has(policy.stop)) halted = policy.stop;
      }
    }
    await listAll<TargetsPage>(
      "organizations:ListTargetsForPolicy",
      pageRequest,
      async (token) =>
        TargetsPage.parse(
          await client.send(
            new ListTargetsForPolicyCommand({ PolicyId: id, MaxResults: LIST_PAGE_SIZE, NextToken: token }),
          ),
        ),
      (o) => o.Targets?.length ?? 0,
      async (env) => {
        needsParents ||=
          scpIds.has(id) &&
          env.out.Targets?.some(
            (target) =>
              target.Type === "ORGANIZATIONAL_UNIT" ||
              (target.Type === "ROOT" && (roots?.exhausted !== true || counts.roots !== 1)),
          ) === true;
        counts.policy_targets += env.out.Targets?.length ?? 0;
        await emitter.emit("organizations:ListTargetsForPolicy", pageRequest, env);
      },
      (o) => ({ ...withoutMetadata(o), PolicyId: id }),
      id,
    );
  }

  // 6. ListAWSServiceAccessForOrganization: the trusted-access set (delegated-admin surface, V-011a context).
  await listAll<ServiceAccessPage>(
    "organizations:ListAWSServiceAccessForOrganization",
    pageRequest,
    async (token) =>
      ServiceAccessPage.parse(
        await client.send(
          new ListAWSServiceAccessForOrganizationCommand({ MaxResults: LIST_PAGE_SIZE, NextToken: token }),
        ),
      ),
    (o) => o.EnabledServicePrincipals?.length ?? 0,
    async (env) => {
      counts.enabled_service_principals += env.out.EnabledServicePrincipals?.length ?? 0;
      await emitter.emit("organizations:ListAWSServiceAccessForOrganization", pageRequest, env);
    },
  );

  // 7. ListDelegatedAdministrators, every service.
  await listAll<DelegatedPage>(
    "organizations:ListDelegatedAdministrators",
    pageRequest,
    async (token) =>
      DelegatedPage.parse(
        await client.send(new ListDelegatedAdministratorsCommand({ MaxResults: LIST_PAGE_SIZE, NextToken: token })),
      ),
    (o) => o.DelegatedAdministrators?.length ?? 0,
    async (env) => {
      counts.delegated_administrators += env.out.DelegatedAdministrators?.length ?? 0;
      await emitter.emit("organizations:ListDelegatedAdministrators", pageRequest, env);
    },
    (o) => ({
      ...withoutMetadata(o),
      DelegatedAdministrators: (o.DelegatedAdministrators ?? []).map((d) => withoutEmail(d, "Email")),
    }),
  );

  if (needsParents && opts.postureAccounts?.length && opts.mode !== "member" && halted === undefined)
    base.paths = await orgPaths(opts.postureAccounts, client, ctx, receipt);
  return { ...base, receipt: receipt.finish() };
}
