import { AwsError } from "../http.js";
import { jsonClient } from "../json.js";
import { type Page, ProtocolInputError } from "../protocol.js";
import { bool, list, opt, req, str, struct, time } from "../shape.js";
import { ARN, checkPattern, checkToken, clientOptionsAt, partitionEndpoint, type ServiceOptions } from "./service.js";

// Organizations (JSON 1.1): the reads of the reader role's `Org` statement and the lock checks: which policies are
// attached to a target and what they say, an account's parents, the delegated administrators and what each is
// delegated, the organisation's resource policy, and the account list.

const TARGET = "AWSOrganizationsV20161128";
const SERVICE = "organizations";

const TARGET_ID = /^(r-[0-9a-z]{4,32}|\d{12}|ou-[0-9a-z]{4,32}-[a-z0-9]{8,32})$/;
const CHILD_ID = /^(\d{12}|ou-[0-9a-z]{4,32}-[a-z0-9]{8,32})$/;
const POLICY_ID = /^p-[0-9A-Za-z_]{8,128}$/;
const ACCOUNT_ID = /^\d{12}$/;
const SERVICE_PRINCIPAL = /^[\w+=,.@-]{1,128}$/;
const WORD = /^[A-Z_0-9]{1,64}$/;
// Organizations allows up to 5,120 characters in a control policy and 1 MB in some other policy types.
const MAX_CONTENT = 1_000_000;

export type PolicyType =
  | "SERVICE_CONTROL_POLICY"
  | "RESOURCE_CONTROL_POLICY"
  | "DECLARATIVE_POLICY_EC2"
  | "BACKUP_POLICY"
  | "TAG_POLICY"
  | "CHATBOT_POLICY"
  | "AISERVICES_OPT_OUT_POLICY";
const POLICY_TYPES: ReadonlySet<string> = new Set<PolicyType>([
  "SERVICE_CONTROL_POLICY",
  "RESOURCE_CONTROL_POLICY",
  "DECLARATIVE_POLICY_EC2",
  "BACKUP_POLICY",
  "TAG_POLICY",
  "CHATBOT_POLICY",
  "AISERVICES_OPT_OUT_POLICY",
]);

export interface PolicySummary {
  readonly id: string;
  readonly arn: string;
  readonly name: string;
  readonly type: string;
  readonly awsManaged: boolean;
}

export interface Policy extends PolicySummary {
  readonly content: string;
}

export interface Parent {
  readonly id: string;
  readonly type: "ROOT" | "ORGANIZATIONAL_UNIT";
}

export interface DelegatedAdministrator {
  readonly id: string;
  readonly arn: string;
  readonly status: string | null;
  readonly delegationEnabledDate: Date | null;
}

export interface DelegatedService {
  readonly servicePrincipal: string;
  readonly delegationEnabledDate: Date | null;
}

export interface ResourcePolicy {
  readonly id: string;
  readonly arn: string;
  readonly content: string;
}

export interface Account {
  readonly id: string;
  readonly arn: string;
  readonly status: string | null;
  readonly state: string | null;
  readonly joinedMethod: string | null;
  readonly joinedTimestamp: Date | null;
}

export interface Organization {
  readonly id: string;
  readonly managementAccountId: string;
}

export interface ServiceAccess {
  readonly servicePrincipal: string;
  readonly dateEnabled: Date | null;
}

export interface OrganizationsClient {
  // The caller's organisation, or null when the account is in none (AWSOrganizationsNotInUseException).
  describeOrganization(): Promise<Organization | null>;
  // The services with trusted access to the organisation (management account or delegated administrator only).
  listAwsServiceAccess(token: string | null): Promise<Page<ServiceAccess>>;

  listPoliciesForTarget(targetId: string, filter: PolicyType, token: string | null): Promise<Page<PolicySummary>>;
  listPolicies(filter: PolicyType, token: string | null): Promise<Page<PolicySummary>>;
  describePolicy(policyId: string): Promise<Policy>;
  listParents(childId: string, token: string | null): Promise<Page<Parent>>;
  listDelegatedAdministrators(
    servicePrincipal: string | null,
    token: string | null,
  ): Promise<Page<DelegatedAdministrator>>;
  listDelegatedServicesForAccount(accountId: string, token: string | null): Promise<Page<DelegatedService>>;
  describeResourcePolicy(): Promise<ResourcePolicy | null>;
  listAccounts(token: string | null): Promise<Page<Account>>;
}

const Arn = str({ pattern: ARN });
const Word = str({ pattern: WORD });
const Token = opt(str({ maxLength: 100_000 }));

const SUMMARY = struct({
  Id: req(str({ pattern: POLICY_ID })),
  Arn: req(Arn),
  Name: req(str({ maxLength: 128 })),
  Type: req(Word),
  AwsManaged: opt(bool()),
});

type SummaryValue = {
  readonly Id: string;
  readonly Arn: string;
  readonly Name: string;
  readonly Type: string;
  readonly AwsManaged: boolean | null;
};
function summaryOf(s: SummaryValue): PolicySummary {
  return { id: s.Id, arn: s.Arn, name: s.Name, type: s.Type, awsManaged: s.AwsManaged ?? false };
}

function policyType(v: PolicyType): PolicyType {
  if (typeof v !== "string" || !POLICY_TYPES.has(v)) {
    throw new ProtocolInputError("policy type is not one Organizations has");
  }
  return v;
}

export function organizationsClient(opts: ServiceOptions): OrganizationsClient {
  const endpoint = partitionEndpoint(
    SERVICE,
    { host: "organizations.us-east-1.amazonaws.com", signingRegion: "us-east-1" },
    opts,
  );
  const client = jsonClient({ ...clientOptionsAt(endpoint, opts), version: "1.1", targetPrefix: TARGET });

  return {
    async describeOrganization() {
      try {
        const r = await client.call(
          "DescribeOrganization",
          {},
          struct({
            Organization: req(
              struct({
                Id: req(str({ pattern: /^o-[a-z0-9]{10,32}$/ })),
                MasterAccountId: req(str({ pattern: ACCOUNT_ID })),
              }),
            ),
          }),
        );
        return { id: r.value.Organization.Id, managementAccountId: r.value.Organization.MasterAccountId };
      } catch (e) {
        if (e instanceof AwsError && e.code === "AWSOrganizationsNotInUseException" && e.kind === "client") return null;
        throw e;
      }
    },

    async listAwsServiceAccess(token) {
      const r = await client.call(
        "ListAWSServiceAccessForOrganization",
        { NextToken: checkToken(token, 100_000) },
        struct({
          EnabledServicePrincipals: opt(
            list(struct({ ServicePrincipal: req(str({ pattern: SERVICE_PRINCIPAL })), DateEnabled: opt(time()) }), {
              maxItems: 1000,
            }),
          ),
          NextToken: Token,
        }),
      );
      return {
        items: (r.value.EnabledServicePrincipals ?? []).map((p) => ({
          servicePrincipal: p.ServicePrincipal,
          dateEnabled: p.DateEnabled ?? null,
        })),
        next: r.value.NextToken ?? null,
      };
    },

    async listPoliciesForTarget(targetId, filter, token) {
      const r = await client.call(
        "ListPoliciesForTarget",
        {
          TargetId: checkPattern(targetId, TARGET_ID, "target id"),
          Filter: policyType(filter),
          NextToken: checkToken(token, 100_000),
        },
        struct({ Policies: opt(list(SUMMARY, { maxItems: 1000 })), NextToken: Token }),
      );
      return { items: (r.value.Policies ?? []).map(summaryOf), next: r.value.NextToken };
    },

    async listPolicies(filter, token) {
      const r = await client.call(
        "ListPolicies",
        { Filter: policyType(filter), NextToken: checkToken(token, 100_000) },
        struct({ Policies: opt(list(SUMMARY, { maxItems: 1000 })), NextToken: Token }),
      );
      return { items: (r.value.Policies ?? []).map(summaryOf), next: r.value.NextToken };
    },

    async describePolicy(policyId) {
      const r = await client.call(
        "DescribePolicy",
        { PolicyId: checkPattern(policyId, POLICY_ID, "policy id") },
        struct({
          Policy: req(struct({ PolicySummary: req(SUMMARY), Content: req(str({ maxLength: MAX_CONTENT })) })),
        }),
        { maxResponseBytes: 4 * 1024 * 1024 },
      );
      return { ...summaryOf(r.value.Policy.PolicySummary), content: r.value.Policy.Content };
    },

    async listParents(childId, token) {
      const r = await client.call(
        "ListParents",
        { ChildId: checkPattern(childId, CHILD_ID, "child id"), NextToken: checkToken(token, 100_000) },
        struct({
          Parents: opt(
            list(
              struct({
                Id: req(str({ pattern: /^(r-[0-9a-z]{4,32}|ou-[0-9a-z]{4,32}-[a-z0-9]{8,32})$/ })),
                Type: req(str({ pattern: /^(ROOT|ORGANIZATIONAL_UNIT)$/ })),
              }),
              { maxItems: 1000 },
            ),
          ),
          NextToken: Token,
        }),
      );
      return {
        items: (r.value.Parents ?? []).map((p) => ({ id: p.Id, type: p.Type as Parent["type"] })),
        next: r.value.NextToken,
      };
    },

    async listDelegatedAdministrators(servicePrincipal, token) {
      const r = await client.call(
        "ListDelegatedAdministrators",
        {
          ServicePrincipal:
            servicePrincipal === null ? undefined : checkPattern(servicePrincipal, SERVICE_PRINCIPAL, "principal"),
          NextToken: checkToken(token, 100_000),
        },
        struct({
          DelegatedAdministrators: opt(
            list(
              struct({
                Id: req(str({ pattern: ACCOUNT_ID })),
                Arn: req(Arn),
                Status: opt(Word),
                DelegationEnabledDate: opt(time()),
              }),
              { maxItems: 1000 },
            ),
          ),
          NextToken: Token,
        }),
      );
      return {
        items: (r.value.DelegatedAdministrators ?? []).map((a) => ({
          id: a.Id,
          arn: a.Arn,
          status: a.Status,
          delegationEnabledDate: a.DelegationEnabledDate,
        })),
        next: r.value.NextToken,
      };
    },

    async listDelegatedServicesForAccount(accountId, token) {
      const r = await client.call(
        "ListDelegatedServicesForAccount",
        { AccountId: checkPattern(accountId, ACCOUNT_ID, "account id"), NextToken: checkToken(token, 100_000) },
        struct({
          DelegatedServices: opt(
            list(
              struct({
                ServicePrincipal: req(str({ pattern: SERVICE_PRINCIPAL })),
                DelegationEnabledDate: opt(time()),
              }),
              { maxItems: 1000 },
            ),
          ),
          NextToken: Token,
        }),
      );
      return {
        items: (r.value.DelegatedServices ?? []).map((s) => ({
          servicePrincipal: s.ServicePrincipal,
          delegationEnabledDate: s.DelegationEnabledDate,
        })),
        next: r.value.NextToken,
      };
    },

    async describeResourcePolicy() {
      try {
        const r = await client.call(
          "DescribeResourcePolicy",
          {},
          struct({
            ResourcePolicy: req(
              struct({
                ResourcePolicySummary: req(
                  struct({ Id: req(str({ pattern: /^rp-[0-9a-zA-Z_]{4,128}$/ })), Arn: req(Arn) }),
                ),
                Content: req(str({ maxLength: 40_000 })),
              }),
            ),
          }),
        );
        const p = r.value.ResourcePolicy;
        return { id: p.ResourcePolicySummary.Id, arn: p.ResourcePolicySummary.Arn, content: p.Content };
      } catch (e) {
        if (e instanceof AwsError && e.code === "ResourcePolicyNotFoundException" && e.kind === "client") return null;
        throw e;
      }
    },

    async listAccounts(token) {
      const r = await client.call(
        "ListAccounts",
        { NextToken: checkToken(token, 100_000) },
        struct({
          Accounts: opt(
            list(
              struct({
                Id: req(str({ pattern: ACCOUNT_ID })),
                Arn: req(Arn),
                Status: opt(Word),
                State: opt(Word),
                JoinedMethod: opt(Word),
                JoinedTimestamp: opt(time()),
              }),
              { maxItems: 1000 },
            ),
          ),
          NextToken: Token,
        }),
      );
      return {
        items: (r.value.Accounts ?? []).map((a) => ({
          id: a.Id,
          arn: a.Arn,
          status: a.Status,
          state: a.State,
          joinedMethod: a.JoinedMethod,
          joinedTimestamp: a.JoinedTimestamp,
        })),
        next: r.value.NextToken,
      };
    },
  };
}
