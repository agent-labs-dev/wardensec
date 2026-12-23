import {
  DescribeOrganizationCommand,
  DescribePolicyCommand,
  type DescribePolicyCommandInput,
  ListAccountsCommand,
  type ListAccountsCommandInput,
  ListAWSServiceAccessForOrganizationCommand,
  type ListAWSServiceAccessForOrganizationCommandInput,
  ListDelegatedAdministratorsCommand,
  ListPoliciesCommand,
  type ListPoliciesCommandInput,
  ListRootsCommand,
  ListTargetsForPolicyCommand,
  type ListTargetsForPolicyCommandInput,
  OrganizationsClient,
  type OrganizationsClientResolvedConfig,
  type ServiceInputTypes,
  type ServiceOutputTypes,
} from "@aws-sdk/client-organizations";
import type { AwsStub } from "aws-sdk-client-mock";
import { type AccountId, GLOBAL_REGION } from "../../../model/primitives.js";
import type { OrgsClientFactory } from "../orgs.js";
import { ACCOUNT, HUB_ACCOUNT } from "./context.js";

// An example-shaped organization: the hub (HUB_ACCOUNT) manages it, three members, one root, one OU, the
// AWS-managed FullAWSAccess SCP, one customer SCP and one RCP pinned to the org at the root, two trusted
// services, one delegated administrator. Every list API answers in two pages where the collector must drain.

export type OrgsStub = AwsStub<ServiceInputTypes, ServiceOutputTypes, OrganizationsClientResolvedConfig>;

export const ORG_ID = "o-exampleorg1";
export const ROOT_ID = "r-exmp";
export const OU_ID = "ou-exmp-example1";
export const MEMBER_A: AccountId = ACCOUNT;
export const MEMBER_B: AccountId = "345678901234";
export const MEMBER_C: AccountId = "456789012345";
export const FULL_ACCESS_ID = "p-FullAWSAccess";
export const SCP_ID = "p-examplescp1";
export const RCP_ID = "p-examplercp1";
export const DELEGATED_ADMIN: AccountId = MEMBER_B;

export const SCP_CONTENT = JSON.stringify({
  Version: "2012-10-17",
  Statement: [
    {
      Sid: "DenyDetectionTamper",
      Effect: "Deny",
      Action: ["kms:DisableKey", "kms:PutKeyPolicy", "cloudtrail:StopLogging", "organizations:LeaveOrganization"],
      Resource: "*",
    },
  ],
});

export const RCP_CONTENT = JSON.stringify({
  Version: "2012-10-17",
  Statement: [
    {
      Sid: "EnforceOrgIdentities",
      Effect: "Deny",
      Principal: "*",
      Action: ["s3:*", "sts:AssumeRole"],
      Resource: "*",
      Condition: { StringNotEqualsIfExists: { "aws:PrincipalOrgID": ORG_ID } },
    },
  ],
});

export const FULL_ACCESS_CONTENT = JSON.stringify({
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
});

export function organization(management: AccountId = HUB_ACCOUNT) {
  return {
    Id: ORG_ID,
    Arn: `arn:aws:organizations::${management}:organization/${ORG_ID}`,
    FeatureSet: "ALL" as const,
    MasterAccountArn: `arn:aws:organizations::${management}:account/${ORG_ID}/${management}`,
    MasterAccountId: management,
    MasterAccountEmail: "management@example.test",
    AvailablePolicyTypes: [{ Type: "SERVICE_CONTROL_POLICY" as const, Status: "ENABLED" as const }],
  };
}

function account(id: AccountId, name: string, over: Record<string, unknown> = {}) {
  return {
    Id: id,
    Arn: `arn:aws:organizations::${HUB_ACCOUNT}:account/${ORG_ID}/${id}`,
    Email: `${name}@example.test`,
    Name: name,
    Status: "ACTIVE" as const,
    State: "ACTIVE" as const,
    JoinedMethod: "CREATED" as const,
    JoinedTimestamp: new Date("2024-03-01T00:00:00Z"),
    ...over,
  };
}

type AccountRow = ReturnType<typeof account>;
export interface AccountsPage {
  Accounts: AccountRow[];
  NextToken?: string;
}

// Page 2 carries a member that only reports the new State field, and a suspended one.
export const ACCOUNT_PAGES: readonly AccountsPage[] = [
  {
    Accounts: [account(HUB_ACCOUNT, "management", { JoinedMethod: "INVITED" }), account(MEMBER_A, "workloads")],
    NextToken: "accounts-2",
  },
  {
    Accounts: [
      account(MEMBER_B, "security", { Status: undefined }),
      account(MEMBER_C, "sandbox", { Status: "SUSPENDED", State: "SUSPENDED" }),
    ],
  },
];

export const ROOTS = {
  Roots: [
    {
      Id: ROOT_ID,
      Arn: `arn:aws:organizations::${HUB_ACCOUNT}:root/${ORG_ID}/${ROOT_ID}`,
      Name: "Root",
      PolicyTypes: [
        { Type: "SERVICE_CONTROL_POLICY" as const, Status: "ENABLED" as const },
        { Type: "RESOURCE_CONTROL_POLICY" as const, Status: "ENABLED" as const },
      ],
    },
  ],
};

function summary(
  id: string,
  name: string,
  type: "SERVICE_CONTROL_POLICY" | "RESOURCE_CONTROL_POLICY",
  managed: boolean,
) {
  const owner = managed ? "aws" : HUB_ACCOUNT;
  return {
    Id: id,
    Arn: `arn:aws:organizations::${owner}:policy/${managed ? "" : `${ORG_ID}/`}service_control_policy/${id}`,
    Name: name,
    Description: managed ? "Allows access to every operation" : `${name} for the example organization`,
    Type: type,
    AwsManaged: managed,
  };
}

type Summary = ReturnType<typeof summary>;
export interface PoliciesPage {
  Policies: Summary[];
  NextToken?: string;
}

export const SCP_PAGES: readonly PoliciesPage[] = [
  { Policies: [summary(FULL_ACCESS_ID, "FullAWSAccess", "SERVICE_CONTROL_POLICY", true)], NextToken: "scp-2" },
  { Policies: [summary(SCP_ID, "DenyDetectionTamper", "SERVICE_CONTROL_POLICY", false)] },
];
export const RCP_PAGES: readonly PoliciesPage[] = [
  { Policies: [summary(RCP_ID, "EnforceOrgIdentities", "RESOURCE_CONTROL_POLICY", false)] },
];

export const POLICIES: Record<string, { PolicySummary: Summary; Content: string }> = {
  [FULL_ACCESS_ID]: {
    PolicySummary: summary(FULL_ACCESS_ID, "FullAWSAccess", "SERVICE_CONTROL_POLICY", true),
    Content: FULL_ACCESS_CONTENT,
  },
  [SCP_ID]: {
    PolicySummary: summary(SCP_ID, "DenyDetectionTamper", "SERVICE_CONTROL_POLICY", false),
    Content: SCP_CONTENT,
  },
  [RCP_ID]: {
    PolicySummary: summary(RCP_ID, "EnforceOrgIdentities", "RESOURCE_CONTROL_POLICY", false),
    Content: RCP_CONTENT,
  },
};

function target(id: string, type: "ROOT" | "ORGANIZATIONAL_UNIT" | "ACCOUNT", name: string) {
  const kind = type === "ROOT" ? "root" : type === "ORGANIZATIONAL_UNIT" ? "ou" : "account";
  return { TargetId: id, Arn: `arn:aws:organizations::${HUB_ACCOUNT}:${kind}/${ORG_ID}/${id}`, Name: name, Type: type };
}

// FullAWSAccess is attached everywhere (two pages); the SCP at the OU; the RCP at the root.
export const TARGET_PAGES: Record<string, readonly { Targets: ReturnType<typeof target>[]; NextToken?: string }[]> = {
  [FULL_ACCESS_ID]: [
    { Targets: [target(ROOT_ID, "ROOT", "Root"), target(OU_ID, "ORGANIZATIONAL_UNIT", "Workloads")], NextToken: "t-2" },
    { Targets: [target(MEMBER_A, "ACCOUNT", "workloads")] },
  ],
  [SCP_ID]: [{ Targets: [target(OU_ID, "ORGANIZATIONAL_UNIT", "Workloads")] }],
  [RCP_ID]: [{ Targets: [target(ROOT_ID, "ROOT", "Root")] }],
};

export interface ServiceAccessPage {
  EnabledServicePrincipals: { ServicePrincipal: string; DateEnabled: Date }[];
  NextToken?: string;
}

export const SERVICE_ACCESS_PAGES: readonly ServiceAccessPage[] = [
  {
    EnabledServicePrincipals: [
      { ServicePrincipal: "guardduty.amazonaws.com", DateEnabled: new Date("2024-04-01T00:00:00Z") },
    ],
    NextToken: "sa-2",
  },
  {
    EnabledServicePrincipals: [
      { ServicePrincipal: "cloudtrail.amazonaws.com", DateEnabled: new Date("2024-03-15T00:00:00Z") },
    ],
  },
];

export const DELEGATED_ADMINISTRATORS = {
  DelegatedAdministrators: [
    {
      Id: DELEGATED_ADMIN,
      Arn: `arn:aws:organizations::${HUB_ACCOUNT}:account/${ORG_ID}/${DELEGATED_ADMIN}`,
      Email: "security@example.test",
      Name: "security",
      Status: "ACTIVE" as const,
      JoinedMethod: "CREATED" as const,
      JoinedTimestamp: new Date("2024-03-01T00:00:00Z"),
      DelegationEnabledDate: new Date("2024-04-02T00:00:00Z"),
    },
  ],
};

export const HAPPY_PAGE_COUNT =
  1 +
  ACCOUNT_PAGES.length +
  1 +
  SCP_PAGES.length +
  RCP_PAGES.length +
  Object.keys(POLICIES).length +
  Object.values(TARGET_PAGES).reduce((n, pages) => n + pages.length, 0) +
  SERVICE_ACCESS_PAGES.length +
  1;

function byToken<P extends { NextToken?: string }>(pages: readonly P[], token: string | undefined): P {
  if (token === undefined) {
    const first = pages[0];
    if (first === undefined) throw new Error("no pages");
    return first;
  }
  const i = pages.findIndex((p) => p.NextToken === token);
  const next = pages[i + 1];
  if (i < 0 || next === undefined) throw new Error(`bad token ${token}`);
  return next;
}

export interface HappyOptions {
  management?: AccountId;
}

export function happyOrgsMocks(orgs: OrgsStub, opts: HappyOptions = {}): void {
  orgs.on(DescribeOrganizationCommand).resolves({ Organization: organization(opts.management) });
  orgs.on(ListAccountsCommand).callsFake((input: ListAccountsCommandInput) => byToken(ACCOUNT_PAGES, input.NextToken));
  orgs.on(ListRootsCommand).resolves(ROOTS);
  orgs
    .on(ListPoliciesCommand)
    .callsFake((input: ListPoliciesCommandInput) =>
      byToken(input.Filter === "SERVICE_CONTROL_POLICY" ? SCP_PAGES : RCP_PAGES, input.NextToken),
    );
  orgs.on(DescribePolicyCommand).callsFake((input: DescribePolicyCommandInput) => {
    const policy = POLICIES[input.PolicyId ?? ""];
    if (policy === undefined) throw new Error(`unknown policy ${input.PolicyId}`);
    return { Policy: policy };
  });
  orgs.on(ListTargetsForPolicyCommand).callsFake((input: ListTargetsForPolicyCommandInput) => {
    const pages = TARGET_PAGES[input.PolicyId ?? ""];
    if (pages === undefined) throw new Error(`unknown policy ${input.PolicyId}`);
    return byToken(pages, input.NextToken);
  });
  orgs
    .on(ListAWSServiceAccessForOrganizationCommand)
    .callsFake((input: ListAWSServiceAccessForOrganizationCommandInput) =>
      byToken(SERVICE_ACCESS_PAGES, input.NextToken),
    );
  orgs.on(ListDelegatedAdministratorsCommand).resolves(DELEGATED_ADMINISTRATORS);
}

// Offline client: aws-sdk-client-mock stubs send() on the class, so no request ever leaves the process.
const DUMMY_CREDENTIALS = { accessKeyId: "WDKYIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" };

export function offlineOrgsClients(): OrgsClientFactory {
  return { organizations: () => new OrganizationsClient({ region: GLOBAL_REGION, credentials: DUMMY_CREDENTIALS }) };
}
