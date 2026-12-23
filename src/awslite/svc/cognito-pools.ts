import { jsonClient } from "../json.js";
import type { Page } from "../protocol.js";
import { bool, int, list, opt, str, struct } from "../shape.js";
import { checkPattern, checkToken, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

// Cognito user pools, the pool-level reads of the cognito collector (collectors/aws/cognito-pools.ts): the four calls
// V-020 judges a pool by.

const POOL_ID = /^[a-z]{2}(-[a-z]+)+-\d_[0-9A-Za-z]{1,32}$/;
const CLIENT_ID = /^[0-9A-Za-z]{1,128}$/;
const PAGE = 60;
const TOKEN = 2048;
const WORD = /^[A-Za-z0-9_.:-]{1,128}$/;

export interface UserPoolSummary {
  readonly id: string;
}

export interface UserPoolDetail {
  readonly id: string | null;
  readonly name: string | null;
  readonly arn: string | null;
  readonly mfaConfiguration: string | null;
  readonly deletionProtection: string | null;
  readonly autoVerifiedAttributes: readonly string[];
  // null: the pool does not say (Cognito's default then is that anyone may sign up).
  readonly allowAdminCreateUserOnly: boolean | null;
  readonly passwordPolicy: {
    readonly minimumLength: number | null;
    readonly requireUppercase: boolean | null;
    readonly requireLowercase: boolean | null;
    readonly requireNumbers: boolean | null;
    readonly requireSymbols: boolean | null;
  } | null;
}

export interface UserPoolClientDetail {
  // Whether the client holds a secret. The secret itself is never returned.
  readonly secretSet: boolean;
  readonly explicitAuthFlows: readonly string[];
  readonly preventUserExistenceErrors: string | null;
}

export interface CognitoPoolClient {
  listUserPools(token: string | null): Promise<Page<UserPoolSummary>>;
  describeUserPool(poolId: string): Promise<UserPoolDetail>;
  listUserPoolClients(poolId: string, token: string | null): Promise<Page<string>>;
  describeUserPoolClient(poolId: string, clientId: string): Promise<UserPoolClientDetail>;
}

const TARGET = "AWSCognitoIdentityProviderService";

export function cognitoPoolClient(opts: ServiceOptions): CognitoPoolClient {
  const client = jsonClient({ ...clientOptions("cognito-idp", opts), version: "1.1", targetPrefix: TARGET });
  const pool = (p: string) => checkPattern(p, POOL_ID, "user pool id");
  const clientId = (c: string) => checkPattern(c, CLIENT_ID, "app client id");

  return {
    async listUserPools(token) {
      const r = await client.call(
        "ListUserPools",
        { MaxResults: PAGE, NextToken: checkToken(token, TOKEN) },
        struct({
          UserPools: opt(list(struct({ Id: opt(str({ pattern: POOL_ID })) }), { maxItems: PAGE })),
          NextToken: opt(str({ maxLength: TOKEN })),
        }),
      );
      const items: UserPoolSummary[] = [];
      for (const p of r.value.UserPools ?? []) if (p.Id !== null) items.push({ id: p.Id });
      return { items, next: r.value.NextToken };
    },

    async describeUserPool(poolId) {
      const r = await client.call(
        "DescribeUserPool",
        { UserPoolId: pool(poolId) },
        struct({
          UserPool: opt(
            struct({
              Id: opt(str({ pattern: POOL_ID })),
              Name: opt(str({ maxLength: 128 })),
              Arn: opt(str({ maxLength: 2048 })),
              MfaConfiguration: opt(str({ pattern: WORD })),
              DeletionProtection: opt(str({ pattern: WORD })),
              AutoVerifiedAttributes: opt(list(str({ pattern: WORD }), { maxItems: 8 })),
              AdminCreateUserConfig: opt(struct({ AllowAdminCreateUserOnly: opt(bool()) })),
              Policies: opt(
                struct({
                  PasswordPolicy: opt(
                    struct({
                      MinimumLength: opt(int()),
                      RequireUppercase: opt(bool()),
                      RequireLowercase: opt(bool()),
                      RequireNumbers: opt(bool()),
                      RequireSymbols: opt(bool()),
                    }),
                  ),
                }),
              ),
            }),
          ),
        }),
      );
      const u = r.value.UserPool;
      const pw = u?.Policies?.PasswordPolicy ?? null;
      return {
        id: u?.Id ?? null,
        name: u?.Name ?? null,
        arn: u?.Arn ?? null,
        mfaConfiguration: u?.MfaConfiguration ?? null,
        deletionProtection: u?.DeletionProtection ?? null,
        autoVerifiedAttributes: u?.AutoVerifiedAttributes ?? [],
        allowAdminCreateUserOnly: u?.AdminCreateUserConfig?.AllowAdminCreateUserOnly ?? null,
        passwordPolicy:
          pw === null
            ? null
            : {
                minimumLength: pw.MinimumLength,
                requireUppercase: pw.RequireUppercase,
                requireLowercase: pw.RequireLowercase,
                requireNumbers: pw.RequireNumbers,
                requireSymbols: pw.RequireSymbols,
              },
      };
    },

    async listUserPoolClients(poolId, token) {
      const r = await client.call(
        "ListUserPoolClients",
        { UserPoolId: pool(poolId), MaxResults: PAGE, NextToken: checkToken(token, TOKEN) },
        struct({
          UserPoolClients: opt(list(struct({ ClientId: opt(str({ pattern: CLIENT_ID })) }), { maxItems: PAGE })),
          NextToken: opt(str({ maxLength: TOKEN })),
        }),
      );
      const items: string[] = [];
      for (const c of r.value.UserPoolClients ?? []) if (c.ClientId !== null) items.push(c.ClientId);
      return { items, next: r.value.NextToken };
    },

    async describeUserPoolClient(poolId, id) {
      const r = await client.call(
        "DescribeUserPoolClient",
        { UserPoolId: pool(poolId), ClientId: clientId(id) },
        struct({
          UserPoolClient: opt(
            struct({
              ClientSecret: opt(str({ maxLength: 512 })),
              ExplicitAuthFlows: opt(list(str({ pattern: WORD }), { maxItems: 32 })),
              PreventUserExistenceErrors: opt(str({ pattern: WORD })),
            }),
          ),
        }),
      );
      const c = r.value.UserPoolClient;
      if (c === null) throw malformedAnswer("cognito-idp", "DescribeUserPoolClient", r);
      return {
        secretSet: c.ClientSecret !== null && c.ClientSecret !== "",
        explicitAuthFlows: c.ExplicitAuthFlows ?? [],
        preventUserExistenceErrors: c.PreventUserExistenceErrors,
      };
    },
  };
}
