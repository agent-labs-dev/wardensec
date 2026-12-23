import { z } from "zod";
import type { AccountId, Region } from "../../model/primitives.js";
import { ReceiptBuilder } from "../receipt.js";
import { absorb, absorbSingle, callOnce, paginate, rawPage } from "./paginate.js";
import type { CollectorResult, PageSink, RawPage, ScopeContext } from "./types.js";

// cognito collector (per region): the user pools an account keeps in Cognito and the settings V-020 judges. What leaves
// the collector is a projection, never the SDK answer. A refused or failed describe is PARTIAL and names the action;
// that pool, and any left after it, are not judged.

export const COGNITO_APIS = {
  list: "cognito-idp:ListUserPools",
  describe: "cognito-idp:DescribeUserPool",
  clients: "cognito-idp:ListUserPoolClients",
  client: "cognito-idp:DescribeUserPoolClient",
} as const;

// Both listings take at most 60 a page; the collector reads at most two pages of clients a pool.
export const POOL_PAGE = 60;
export const CLIENT_PAGES = 2;

export interface CognitoReads {
  listUserPools(nextToken?: string): Promise<unknown>;
  describeUserPool(poolId: string): Promise<unknown>;
  listUserPoolClients(poolId: string, nextToken?: string): Promise<unknown>;
  describeUserPoolClient(poolId: string, clientId: string): Promise<unknown>;
}

export interface CognitoClientFactory {
  // null: this build or route has no Cognito client; the scope is not read and leaves no receipt.
  cognito(account: AccountId, region: Region): CognitoReads | null;
}

export interface CognitoDeps {
  clients: CognitoClientFactory;
}

export interface CognitoCounts {
  pools: number;
  clients: number;
}

export interface CognitoResult extends CollectorResult {
  counts: CognitoCounts;
}

const opt = z.string().optional();
const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);

const Pools = loose({ UserPools: z.array(loose({ Id: opt })).optional(), NextToken: opt });
type Pools = z.infer<typeof Pools>;
const Pool = loose({
  UserPool: loose({
    Id: opt,
    Name: opt,
    Arn: opt,
    MfaConfiguration: opt,
    DeletionProtection: opt,
    AutoVerifiedAttributes: z.array(z.string()).optional(),
    AdminCreateUserConfig: loose({ AllowAdminCreateUserOnly: z.boolean().optional() }).optional(),
    Policies: loose({
      PasswordPolicy: loose({
        MinimumLength: z.number().optional(),
        RequireUppercase: z.boolean().optional(),
        RequireLowercase: z.boolean().optional(),
        RequireNumbers: z.boolean().optional(),
        RequireSymbols: z.boolean().optional(),
      }).optional(),
    }).optional(),
  }).optional(),
});
type Pool = z.infer<typeof Pool>;
const ClientList = loose({ UserPoolClients: z.array(loose({ ClientId: opt })).optional(), NextToken: opt });
type ClientList = z.infer<typeof ClientList>;
const Client = loose({
  UserPoolClient: loose({
    ClientSecret: opt,
    ExplicitAuthFlows: z.array(z.string()).optional(),
    PreventUserExistenceErrors: opt,
  }).optional(),
});
type Client = z.infer<typeof Client>;

const defined = <T extends Record<string, unknown>>(o: T): Partial<T> =>
  Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>;

const oneOf = <const T extends readonly string[]>(list: T, v: string | undefined): T[number] | undefined =>
  v !== undefined && (list as readonly string[]).includes(v) ? (v as T[number]) : undefined;

// Preserve the exact password grant, including the legacy names, without recording any client identifiers.
const PASSWORD_FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_ADMIN_USER_PASSWORD_AUTH"] as const;

// The pool page's body. `arn` is the stable id; the collector builds it from the scope when the answer lacks one.
function poolBody(p: Pool, arn: string, clientsRead: boolean): Record<string, unknown> {
  const u = p.UserPool ?? {};
  const pw = u.Policies?.PasswordPolicy;
  return defined({
    arn,
    name: u.Name,
    mfaConfiguration: oneOf(["OFF", "ON", "OPTIONAL"] as const, u.MfaConfiguration),
    // Cognito's default, with no admin-create setting, is that anyone may sign up.
    selfSignup: u.AdminCreateUserConfig?.AllowAdminCreateUserOnly !== true,
    autoVerifiedAttributes: (u.AutoVerifiedAttributes ?? []).length,
    passwordMinLength: pw?.MinimumLength,
    passwordRequiredClasses:
      pw === undefined
        ? undefined
        : [pw.RequireUppercase, pw.RequireLowercase, pw.RequireNumbers, pw.RequireSymbols].filter((x) => x === true)
            .length,
    deletionProtection: oneOf(["ACTIVE", "INACTIVE"] as const, u.DeletionProtection),
    clientsRead,
  });
}

function clientBody(c: Client): Record<string, unknown> {
  const u = c.UserPoolClient ?? {};
  const flows = new Set(u.ExplicitAuthFlows);
  if (flows.has("USER_PASSWORD_AUTH")) flows.add("ALLOW_USER_PASSWORD_AUTH");
  if (flows.has("ADMIN_NO_SRP_AUTH")) flows.add("ALLOW_ADMIN_USER_PASSWORD_AUTH");
  const passwordFlows = PASSWORD_FLOWS.filter((flow) => flows.has(flow));
  return {
    secretSet: u.ClientSecret !== undefined && u.ClientSecret !== "",
    passwordFlow: passwordFlows.length > 0,
    ...(passwordFlows.length ? { passwordFlows } : {}),
    preventUserExistenceErrors: oneOf(["ENABLED", "LEGACY"] as const, u.PreventUserExistenceErrors) ?? "UNSET",
  };
}

// The pages' bodies for raw SDK answers, for a caller that builds pages without a client (the self-play estate,
// src/selfplay/estate.ts): the same projection the collector puts on every page, so the replay cannot be kinder than a
// run.
export function projectionOfPool(
  pool: unknown,
  arn: string,
  clients: readonly unknown[],
): { pool: Record<string, unknown>; clients: Record<string, unknown>[] } {
  return {
    pool: poolBody(Pool.parse(pool), arn, true),
    clients: clients.map((c) => ({ poolArn: arn, client: clientBody(Client.parse(c)) })),
  };
}

const poolArn = (region: Region, account: AccountId, id: string): string =>
  `arn:aws:cognito-idp:${region}:${account}:userpool/${id}`;

export async function collectCognito(ctx: ScopeContext, deps: CognitoDeps, sink: PageSink): Promise<CognitoResult> {
  if (ctx.region === "global") throw new RangeError("cognito collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const reads = deps.clients.cognito(ctx.account, region);
  if (reads === null) throw new RangeError("cognito collector was given no client for this scope");
  const receipt = new ReceiptBuilder("cognito", { account: ctx.account, region }, ctx.clock);
  const bucket = `cognito-idp/${ctx.account}/${region}`;
  const counts: CognitoCounts = { pools: 0, clients: 0 };

  const ids: string[] = [];
  const listed = await paginate<Pools>(
    ctx,
    receipt,
    {
      api: COGNITO_APIS.list,
      bucket,
      request: { max: POOL_PAGE },
      send: async (token) => Pools.parse(await reads.listUserPools(token)),
      nextToken: (o) => o.NextToken,
      items: (o) => o.UserPools?.length ?? 0,
      // Ids are customer text: the page this call leaves in the receipt trail carries a count alone.
      body: (o) => ({ poolCount: o.UserPools?.length ?? 0 }),
    },
    (env) => {
      for (const p of env.out.UserPools ?? []) if (p.Id !== undefined && p.Id !== "") ids.push(p.Id);
    },
  );
  absorb(receipt, listed, { primary: true, action: COGNITO_APIS.list });
  if (receipt.isFailed) return { receipt: receipt.finish(), counts };

  for (const id of ids) {
    // Always built from the scope, so a client page and its pool name the same ARN whatever the answer says.
    const arn = poolArn(region, ctx.account, id);
    const clientIds: string[] = [];
    const clientList = await paginate<ClientList>(
      ctx,
      receipt,
      {
        api: COGNITO_APIS.clients,
        bucket,
        request: { max: POOL_PAGE },
        send: async (token) => ClientList.parse(await reads.listUserPoolClients(id, token)),
        nextToken: (o) => o.NextToken,
        items: (o) => o.UserPoolClients?.length ?? 0,
        body: (o) => ({ clientCount: o.UserPoolClients?.length ?? 0 }),
        maxPages: CLIENT_PAGES,
      },
      (env) => {
        for (const c of env.out.UserPoolClients ?? []) if (c.ClientId !== undefined) clientIds.push(c.ClientId);
      },
    );
    absorb(receipt, clientList, { action: COGNITO_APIS.clients });
    // A pool's clients are all read only when the listing ended and every one of them was described.
    let clientsRead = clientList.exhausted && clientList.stop === undefined;
    const clientPages: RawPage[] = [];
    for (const clientId of clientIds) {
      const c = await callOnce<Client>(ctx, receipt, {
        api: COGNITO_APIS.client,
        bucket,
        request: {},
        send: async () => Client.parse(await reads.describeUserPoolClient(id, clientId)),
        body: (o) => ({ poolArn: arn, client: clientBody(o) }),
        items: () => 1,
      });
      if (!c.ok) {
        absorbSingle(receipt, c, { action: COGNITO_APIS.client });
        clientsRead = false;
        break;
      }
      clientPages.push(rawPage("cognito", ctx, { api: COGNITO_APIS.client, request: {} }, c.env));
    }

    const described = await callOnce<Pool>(ctx, receipt, {
      api: COGNITO_APIS.describe,
      bucket,
      request: {},
      send: async () => Pool.parse(await reads.describeUserPool(id)),
      body: (o) => poolBody(o, arn, clientsRead),
      items: () => 1,
    });
    if (!described.ok) {
      absorbSingle(receipt, described, { action: COGNITO_APIS.describe });
      break;
    }
    counts.pools += 1;
    counts.clients += clientPages.length;
    await sink(rawPage("cognito", ctx, { api: COGNITO_APIS.describe, request: {} }, described.env));
    for (const page of clientPages) await sink(page);
  }
  return { receipt: receipt.finish(), counts };
}
