import { jsonClient } from "../json.js";
import type { Page } from "../protocol.js";
import { list, opt, req, str, struct } from "../shape.js";
import { ARN, checkPattern, checkToken, clientOptions, type ServiceOptions } from "./service.js";

// IAM Identity Center administration (JSON 1.1, target SWBExternalService, host sso.<region>, signed as `sso`): the
// eight reads of the identity-center collector (collectors/aws/identity-center.ts).

const TARGET = "SWBExternalService";

const INSTANCE_ARN = /^arn:aws(-[a-z]+)*:sso:::instance\/(sso)?ins-[a-zA-Z0-9-.]{16}$/;
const PERMISSION_SET_ARN =
  /^arn:aws(-[a-z]+)*:sso:::permissionSet\/(sso)?ins-[a-zA-Z0-9-.]{16}\/ps-[a-zA-Z0-9-./]{16}$/;
const ACCOUNT_ID = /^\d{12}$/;
const WORD = /^[A-Za-z0-9_]{1,64}$/;
const DURATION = /^P[0-9DTHMS]{1,32}$/;
const PRINCIPAL_ID = /^[A-Za-z0-9-]{1,47}$/;
const NAME = { maxLength: 128 } as const;
const TOKEN = 4096;

export interface SsoInstance {
  readonly instanceArn: string;
  readonly ownerAccountId: string | null;
  readonly status: string | null;
}

export interface SsoPermissionSet {
  readonly permissionSetArn: string;
  readonly name: string | null;
  readonly sessionDuration: string | null;
  readonly hasRelayState: boolean;
}

export interface SsoAccountAssignment {
  readonly accountId: string | null;
  readonly permissionSetArn: string | null;
  readonly principalType: string | null;
  readonly principalId: string | null;
}

export interface SsoAdminClient {
  listInstances(token: string | null): Promise<Page<SsoInstance>>;
  listPermissionSets(instanceArn: string, token: string | null): Promise<Page<string>>;
  describePermissionSet(instanceArn: string, permissionSetArn: string): Promise<SsoPermissionSet | null>;
  listManagedPoliciesInPermissionSet(
    instanceArn: string,
    permissionSetArn: string,
    token: string | null,
  ): Promise<Page<string>>;
  // Each reference counts once; its name and path are not read back.
  listCustomerManagedPolicyReferencesInPermissionSet(
    instanceArn: string,
    permissionSetArn: string,
    token: string | null,
  ): Promise<Page<true>>;
  // The inline policy document, or null when the permission set has none.
  getInlinePolicyForPermissionSet(instanceArn: string, permissionSetArn: string): Promise<string | null>;
  listAccountsForProvisionedPermissionSet(
    instanceArn: string,
    permissionSetArn: string,
    token: string | null,
  ): Promise<Page<string>>;
  listAccountAssignments(
    instanceArn: string,
    accountId: string,
    permissionSetArn: string,
    token: string | null,
  ): Promise<Page<SsoAccountAssignment>>;
}

const Token = opt(str({ maxLength: TOKEN }));
const LIST = { maxResponseBytes: 4 * 1024 * 1024 } as const;

export function ssoAdminClient(opts: ServiceOptions): SsoAdminClient {
  const client = jsonClient({ ...clientOptions("sso", opts), version: "1.1", targetPrefix: TARGET });
  const instance = (v: string): string => checkPattern(v, INSTANCE_ARN, "instance ARN");
  const set = (v: string): string => checkPattern(v, PERMISSION_SET_ARN, "permission set ARN");
  const scoped = (i: string, p: string, token: string | null) => ({
    InstanceArn: instance(i),
    PermissionSetArn: set(p),
    NextToken: checkToken(token, TOKEN),
  });

  return {
    async listInstances(token) {
      const r = await client.call(
        "ListInstances",
        { NextToken: checkToken(token, TOKEN) },
        struct({
          Instances: opt(
            list(
              struct({
                InstanceArn: req(str({ pattern: INSTANCE_ARN })),
                OwnerAccountId: opt(str({ pattern: ACCOUNT_ID })),
                Status: opt(str({ pattern: WORD })),
              }),
              { maxItems: 100 },
            ),
          ),
          NextToken: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.Instances ?? []).map((i) => ({
          instanceArn: i.InstanceArn,
          ownerAccountId: i.OwnerAccountId,
          status: i.Status,
        })),
        next: r.value.NextToken,
      };
    },

    async listPermissionSets(i, token) {
      const r = await client.call(
        "ListPermissionSets",
        { InstanceArn: instance(i), NextToken: checkToken(token, TOKEN) },
        struct({
          PermissionSets: opt(list(str({ pattern: PERMISSION_SET_ARN }), { maxItems: 100 })),
          NextToken: Token,
        }),
        LIST,
      );
      return { items: r.value.PermissionSets ?? [], next: r.value.NextToken };
    },

    async describePermissionSet(i, p) {
      const r = await client.call(
        "DescribePermissionSet",
        { InstanceArn: instance(i), PermissionSetArn: set(p) },
        struct({
          PermissionSet: opt(
            struct({
              Name: opt(str(NAME)),
              PermissionSetArn: req(str({ pattern: PERMISSION_SET_ARN })),
              SessionDuration: opt(str({ pattern: DURATION })),
              RelayState: opt(str({ maxLength: 240 })),
            }),
          ),
        }),
      );
      const ps = r.value.PermissionSet;
      if (ps === null) return null;
      return {
        permissionSetArn: ps.PermissionSetArn,
        name: ps.Name,
        sessionDuration: ps.SessionDuration,
        hasRelayState: ps.RelayState !== null && ps.RelayState !== "",
      };
    },

    async listManagedPoliciesInPermissionSet(i, p, token) {
      const r = await client.call(
        "ListManagedPoliciesInPermissionSet",
        scoped(i, p, token),
        struct({
          AttachedManagedPolicies: opt(list(struct({ Arn: req(str({ pattern: ARN })) }), { maxItems: 100 })),
          NextToken: Token,
        }),
        LIST,
      );
      return { items: (r.value.AttachedManagedPolicies ?? []).map((m) => m.Arn), next: r.value.NextToken };
    },

    async listCustomerManagedPolicyReferencesInPermissionSet(i, p, token) {
      const r = await client.call(
        "ListCustomerManagedPolicyReferencesInPermissionSet",
        scoped(i, p, token),
        struct({
          CustomerManagedPolicyReferences: opt(list(struct({ Name: opt(str(NAME)) }), { maxItems: 100 })),
          NextToken: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.CustomerManagedPolicyReferences ?? []).map(() => true as const),
        next: r.value.NextToken,
      };
    },

    async getInlinePolicyForPermissionSet(i, p) {
      const r = await client.call(
        "GetInlinePolicyForPermissionSet",
        { InstanceArn: instance(i), PermissionSetArn: set(p) },
        // The service caps an inline policy at 32,768 characters.
        struct({ InlinePolicy: opt(str({ maxLength: 32_768 })) }),
        { maxResponseBytes: 256 * 1024 },
      );
      const text = r.value.InlinePolicy;
      return text === null || text === "" ? null : text;
    },

    async listAccountsForProvisionedPermissionSet(i, p, token) {
      const r = await client.call(
        "ListAccountsForProvisionedPermissionSet",
        scoped(i, p, token),
        struct({
          AccountIds: opt(list(str({ pattern: ACCOUNT_ID }), { maxItems: 100 })),
          NextToken: Token,
        }),
        LIST,
      );
      return { items: r.value.AccountIds ?? [], next: r.value.NextToken };
    },

    async listAccountAssignments(i, accountId, p, token) {
      const r = await client.call(
        "ListAccountAssignments",
        {
          InstanceArn: instance(i),
          AccountId: checkPattern(accountId, ACCOUNT_ID, "account id"),
          PermissionSetArn: set(p),
          NextToken: checkToken(token, TOKEN),
        },
        struct({
          AccountAssignments: opt(
            list(
              struct({
                AccountId: opt(str({ pattern: ACCOUNT_ID })),
                PermissionSetArn: opt(str({ pattern: PERMISSION_SET_ARN })),
                PrincipalType: opt(str({ pattern: WORD })),
                PrincipalId: opt(str({ pattern: PRINCIPAL_ID })),
              }),
              { maxItems: 100 },
            ),
          ),
          NextToken: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.AccountAssignments ?? []).map((a) => ({
          accountId: a.AccountId,
          permissionSetArn: a.PermissionSetArn,
          principalType: a.PrincipalType,
          principalId: a.PrincipalId,
        })),
        next: r.value.NextToken,
      };
    },
  };
}
