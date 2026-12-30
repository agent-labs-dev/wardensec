import { z } from "zod";
import type { AccountId, ApiName, IamAction, Region } from "../../model/primitives.js";
import { ReceiptBuilder } from "../receipt.js";
import { jsonReady, pageBytes, pageDigest } from "./json.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  FANOUT_HALTING,
  type PageEnvelope,
  paginate,
  rawPage,
  type SingleSpec,
} from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// apigateway collector (per region): the REST and HTTP APIs an account keeps, reduced to what decides whether the
// internet reaches a backend through them: whether the API has a deployed stage and a default endpoint, and which
// functions and load balancer listeners a method or route with no authorizer hands traffic to. What leaves the collector
// is a projection: names, descriptions, keys, stage variables and backend URLs are not read into it.

const GET = "apigateway:GET" as IamAction;
export const APIGATEWAY_APIS = {
  restApis: "apigateway:GetRestApis",
  restStages: "apigateway:GetStages",
  restResources: "apigateway:GetResources",
  restMethod: "apigateway:GetMethod",
  httpApis: "apigateway:GetApis",
  httpStages: "apigateway:GetStages",
  httpRoutes: "apigateway:GetRoutes",
  httpIntegrations: "apigateway:GetIntegrations",
  domainNames: "apigateway:GetDomainNames",
  basePathMappings: "apigateway:GetBasePathMappings",
  apiMappings: "apigateway:GetApiMappings",
} as const;

export interface ApiGatewayReads {
  restApis(position?: string): Promise<unknown>;
  restStages(apiId: string): Promise<unknown>;
  restResources(apiId: string, position?: string): Promise<unknown>;
  restMethod(apiId: string, resourceId: string, method: string): Promise<unknown>;
  httpApis(token?: string): Promise<unknown>;
  httpStages(apiId: string, token?: string): Promise<unknown>;
  httpRoutes(apiId: string, token?: string): Promise<unknown>;
  httpIntegrations(apiId: string, token?: string): Promise<unknown>;
  // Custom domains and the APIs they map to. Absent: no domain rows are collected.
  restDomainNames?(position?: string): Promise<unknown>;
  restBasePathMappings?(domainName: string, position?: string): Promise<unknown>;
  httpDomainNames?(token?: string): Promise<unknown>;
  httpApiMappings?(domainName: string, token?: string): Promise<unknown>;
}

export interface ApiGatewayClientFactory {
  // null: this build or route has no API Gateway client; the scope is not read and leaves no receipt.
  apigateway(account: AccountId, region: Region): ApiGatewayReads | null;
}

export interface ApiGatewayDeps {
  clients: ApiGatewayClientFactory;
}

export interface ApiGatewayCounts {
  apis: number;
  methods: number;
  routes: number;
  cut: number;
}

export interface ApiGatewayResult extends CollectorResult {
  counts: ApiGatewayCounts;
}

export const APIS_MAX = 500;
export const METHOD_READS_MAX = 2000;
export const LIST_PAGES = 4;
export const PAGE_APIS = 100;

export const API_TYPES = ["rest", "http", "websocket"] as const;
export const ENDPOINT_TYPES = ["EDGE", "REGIONAL", "PRIVATE"] as const;

const API_ID = /^[A-Za-z0-9]{1,20}$/;
const LISTENER_ARN =
  /^arn:aws(-[a-z]+)*:elasticloadbalancing:[a-z0-9-]{1,32}:\d{12}:listener\/(app|net)\/[A-Za-z0-9-]{1,32}\/[0-9a-f]{16}\/[0-9a-f]{16}$/;
const BALANCER_ARN =
  /^arn:aws(-[a-z]+)*:elasticloadbalancing:[a-z0-9-]{1,32}:\d{12}:loadbalancer\/(app|net)\/[A-Za-z0-9-]{1,32}\/[0-9a-f]{16}$/;
const DISCOVERY_ARN = /^arn:aws(-[a-z]+)*:servicediscovery:[a-z0-9-]{1,32}:\d{12}:service\//;
// The name ends the ARN, or a version, an alias or the rest of the path follows it: a name a stage variable finishes is
// no function's name.
const FUNCTION_ARN = /arn:aws(?:-[a-z]+)*:lambda:[a-z0-9-]{1,32}:\d{12}:function:[A-Za-z0-9_-]{1,64}(?=$|[:/])/;
const STAGE_VARIABLE = /\$\{stageVariables\./;
// A stage variable in one of these names a web address or another AWS service, never a function.
const NOT_FUNCTION = /^(?:https?:|arn:aws(?:-[a-z]+)*:apigateway:[^:]*:(?!lambda:))/i;
const INTEGRATION_TARGET = /^integrations\/([A-Za-z0-9]{1,20})$/;

const opt = z.string().optional();
const loose = <T extends z.ZodRawShape>(shape: T) => z.looseObject(shape);

const RestApis = loose({
  item: z
    .array(
      loose({
        id: opt,
        securityPolicy: opt,
        endpointConfiguration: loose({ types: z.array(z.string()).optional() }).optional(),
        disableExecuteApiEndpoint: z.boolean().optional(),
      }),
    )
    .optional(),
  position: opt,
});
const RestStages = loose({ item: z.array(loose({ stageName: opt })).optional() });
const RestResources = loose({
  item: z.array(loose({ id: opt, resourceMethods: z.record(z.string(), z.unknown()).optional() })).optional(),
  position: opt,
});
const RestMethod = loose({
  authorizationType: opt,
  methodIntegration: loose({ type: opt, uri: opt, connectionType: opt, integrationTarget: opt }).optional(),
});
const HttpApis = loose({
  Items: z
    .array(loose({ ApiId: opt, ProtocolType: opt, DisableExecuteApiEndpoint: z.boolean().optional() }))
    .optional(),
  NextToken: opt,
});
const HttpStages = loose({ Items: z.array(loose({ StageName: opt })).optional(), NextToken: opt });
const HttpRoutes = loose({
  Items: z.array(loose({ AuthorizationType: opt, Target: opt })).optional(),
  NextToken: opt,
});
const HttpIntegrations = loose({
  Items: z.array(loose({ IntegrationId: opt, IntegrationUri: opt })).optional(),
  NextToken: opt,
});
const RestDomains = loose({
  item: z
    .array(
      loose({
        domainName: opt,
        securityPolicy: opt,
        certificateArn: opt,
        regionalCertificateArn: opt,
        endpointConfiguration: loose({ types: z.array(z.string()).optional() }).optional(),
      }),
    )
    .optional(),
  position: opt,
});
const RestMappings = loose({ item: z.array(loose({ restApiId: opt })).optional(), position: opt });
const HttpDomains = loose({
  items: z
    .array(
      loose({
        domainName: opt,
        domainNameConfigurations: z
          .array(loose({ certificateArn: opt, endpointType: opt, securityPolicy: opt }))
          .optional(),
      }),
    )
    .optional(),
  nextToken: opt,
});
const HttpMappings = loose({ items: z.array(loose({ apiId: opt })).optional(), nextToken: opt });
const DOMAIN_NAME = /^[A-Za-z0-9.*-]{1,253}$/;
const CERT_ARN =
  /^arn:aws(-[a-z]+)*:(?:acm:[a-z0-9-]{1,32}:\d{12}:certificate\/[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}|iam::\d{12}:server-certificate\/[A-Za-z0-9+=,.@_/-]{1,640})$/;

const oneOf = <const T extends readonly string[]>(list: T, v: string | undefined): T[number] | undefined =>
  v !== undefined && (list as readonly string[]).includes(v) ? (v as T[number]) : undefined;
const next = (v: string | undefined): string | undefined => (v === undefined || v === "" ? undefined : v);

/** The code of a function an open method or route runs: what is deployed now, one published version, or an alias. */
interface LambdaRoute {
  function: string;
  qualifier: "latest" | "version" | "alias";
  /** The function's ARN with its version or alias; absent for an alias a stage variable names. */
  target?: string;
}

interface Api {
  key: string;
  id: string;
  apiType: (typeof API_TYPES)[number];
  securityPolicy?: string;
  endpointType?: (typeof ENDPOINT_TYPES)[number];
  executeApiDisabled?: boolean;
  stageCount: number;
  stagesRead: boolean;
  targetsRead: boolean;
  openLambdaTargets: Set<string>;
  openLambdaRoutes: Map<string, LambdaRoute>;
  openListenerTargets: Set<string>;
  openBalancerTargets: Set<string>;
  openRestVpcLink?: true;
  openDiscoveryTarget?: true;
  customDomains: {
    domain: string;
    securityPolicy?: string;
    certificateArn?: string;
    endpointType?: "EDGE" | "REGIONAL";
  }[];
  domainRead?: "ok" | "failed" | "truncated" | "skipped";
}

function bodyOf(a: Api): Record<string, unknown> {
  const sorted = (s: ReadonlySet<string>): string[] => [...s].sort();
  return {
    key: a.key,
    apiType: a.apiType,
    ...(a.securityPolicy ? { securityPolicy: a.securityPolicy } : {}),
    ...(a.endpointType === undefined ? {} : { endpointType: a.endpointType }),
    ...(a.executeApiDisabled === undefined ? {} : { executeApiDisabled: a.executeApiDisabled }),
    stageCount: a.stageCount,
    stagesRead: a.stagesRead,
    targetsRead: a.targetsRead,
    openLambdaTargets: sorted(a.openLambdaTargets),
    ...(a.openLambdaRoutes.size === 0
      ? {}
      : { openLambdaRoutes: sorted(new Set(a.openLambdaRoutes.keys())).map((k) => a.openLambdaRoutes.get(k)) }),
    openListenerTargets: sorted(a.openListenerTargets),
    ...(a.openBalancerTargets.size === 0 ? {} : { openBalancerTargets: sorted(a.openBalancerTargets) }),
    ...(a.openRestVpcLink === true ? { openRestVpcLink: true } : {}),
    ...(a.openDiscoveryTarget === true ? { openDiscoveryTarget: true } : {}),
    ...(a.customDomains.length === 0
      ? {}
      : {
          customDomains: [...a.customDomains].sort((x, y) => (x.domain < y.domain ? -1 : x.domain > y.domain ? 1 : 0)),
        }),
    ...(a.domainRead === undefined || a.domainRead === "ok" ? {} : { domainRead: a.domainRead }),
  };
}

// The function a REST integration's target text names (".../functions/<arn>/invocations") or an HTTP API's names whole,
// by its ARN alone: without the version or alias, as the function's own record names it (lambdaRouteOf reads those).
export function functionOf(uri: string | null | undefined): string | undefined {
  return uri == null || uri.length > 2048 ? undefined : FUNCTION_ARN.exec(uri)?.[0];
}

// What follows a function's name up to the end or the rest of the path: a version, an alias, or `$LATEST`, whose dollar
// sign a URI may carry encoded.
const QUALIFIER = /^:([^:/?]+)/;
const VERSION = /^[1-9][0-9]{0,17}$/;
const ALIAS = /^[A-Za-z0-9_-]{1,128}$/;
export function lambdaRouteOf(uri: string | null | undefined): LambdaRoute | undefined {
  const fn = functionOf(uri);
  if (fn === undefined || uri == null) return undefined;
  const text = QUALIFIER.exec(uri.slice(uri.indexOf(fn) + fn.length))?.[1];
  if (text === undefined || /^(?:\$|%24)LATEST$/i.test(text)) return { function: fn, qualifier: "latest", target: fn };
  if (VERSION.test(text)) return { function: fn, qualifier: "version", target: `${fn}:${text}` };
  return { function: fn, qualifier: "alias", ...(ALIAS.test(text) ? { target: `${fn}:${text}` } : {}) };
}

function openLambda(a: Api, uri: string | null | undefined): boolean {
  const route = lambdaRouteOf(uri);
  if (route === undefined) return false;
  a.openLambdaTargets.add(route.function);
  a.openLambdaRoutes.set(`${route.function} ${route.qualifier} ${route.target ?? ""}`, route);
  return true;
}

// Whether the text leaves a function to a stage variable: each stage may name another, and none is read here.
const functionByStage = (uri: string | undefined): boolean =>
  uri !== undefined && functionOf(uri) === undefined && STAGE_VARIABLE.test(uri) && !NOT_FUNCTION.test(uri);

function aggregate(chunk: { apis: unknown[] }, page: number): PageEnvelope<unknown> {
  const body = jsonReady(chunk);
  return {
    page,
    out: chunk,
    body,
    response_sha256: pageDigest(body),
    bytes: pageBytes(body),
    items: chunk.apis.length,
  };
}

export async function collectApiGateway(
  ctx: ScopeContext,
  deps: ApiGatewayDeps,
  sink: PageSink,
): Promise<ApiGatewayResult> {
  if (ctx.region === "global") throw new RangeError("apigateway collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const reads = deps.clients.apigateway(ctx.account, region);
  if (reads === null) throw new RangeError("apigateway collector was given no client for this scope");
  const receipt = new ReceiptBuilder("apigateway", { account: ctx.account, region }, ctx.clock);
  const bucket = `apigateway/${ctx.account}/${region}`;
  const counts: ApiGatewayCounts = { apis: 0, methods: 0, routes: 0, cut: 0 };
  const done = (): ApiGatewayResult => ({ receipt: receipt.finish(), counts });
  const apis = new Map<string, Api>();
  const add = (a: Api): void => {
    if (apis.size >= APIS_MAX) counts.cut += 1;
    else apis.set(a.key, a);
  };

  const rest = await paginate(
    ctx,
    receipt,
    {
      api: APIGATEWAY_APIS.restApis,
      bucket,
      request: {},
      send: async (token) => RestApis.parse(await reads.restApis(token)),
      nextToken: (o) => next(o.position),
      capReached: () => apis.size >= APIS_MAX,
      items: (o) => o.item?.length ?? 0,
      body: (o) => ({ items: o.item?.length ?? 0 }),
    },
    (env) => {
      for (const raw of env.out.item ?? []) {
        if (raw.id === undefined || !API_ID.test(raw.id)) continue;
        const endpointType = oneOf(ENDPOINT_TYPES, raw.endpointConfiguration?.types?.[0]);
        add({
          key: `rest/${raw.id}`,
          id: raw.id,
          apiType: "rest",
          ...(raw.securityPolicy && /^(?:SecurityPolicy_TLS|TLS_)[0-9A-Za-z_]{1,96}$/.test(raw.securityPolicy)
            ? { securityPolicy: raw.securityPolicy }
            : {}),
          ...(endpointType === undefined ? {} : { endpointType }),
          ...(raw.disableExecuteApiEndpoint === undefined ? {} : { executeApiDisabled: raw.disableExecuteApiEndpoint }),
          stageCount: 0,
          stagesRead: false,
          targetsRead: true,
          openLambdaTargets: new Set(),
          openLambdaRoutes: new Map(),
          openListenerTargets: new Set(),
          openBalancerTargets: new Set(),
          customDomains: [],
        });
      }
    },
  );
  absorb(receipt, rest, { action: GET });
  const http = await paginate(
    ctx,
    receipt,
    {
      api: APIGATEWAY_APIS.httpApis,
      bucket,
      request: {},
      send: async (token) => HttpApis.parse(await reads.httpApis(token)),
      nextToken: (o) => next(o.NextToken),
      capReached: () => apis.size >= APIS_MAX,
      items: (o) => o.Items?.length ?? 0,
      body: (o) => ({ items: o.Items?.length ?? 0 }),
    },
    (env) => {
      for (const raw of env.out.Items ?? []) {
        if (raw.ApiId === undefined || !API_ID.test(raw.ApiId)) continue;
        const apiType =
          raw.ProtocolType === "WEBSOCKET" ? "websocket" : raw.ProtocolType === "HTTP" ? "http" : undefined;
        if (apiType === undefined) continue;
        add({
          key: `http/${raw.ApiId}`,
          id: raw.ApiId,
          apiType,
          endpointType: "REGIONAL",
          ...(raw.DisableExecuteApiEndpoint === undefined ? {} : { executeApiDisabled: raw.DisableExecuteApiEndpoint }),
          stageCount: 0,
          stagesRead: false,
          targetsRead: true,
          openLambdaTargets: new Set(),
          openLambdaRoutes: new Map(),
          openListenerTargets: new Set(),
          openBalancerTargets: new Set(),
          customDomains: [],
        });
      }
    },
  );
  // Neither listing read: the scope is failed; one read: the receipt names what the other lacked.
  absorb(receipt, http, { primary: rest.pages === 0, action: GET });
  if (counts.cut > 0) {
    receipt.partial("BudgetExhausted");
    receipt.undrained();
  }
  if (receipt.isFailed) return done();
  counts.apis = apis.size;
  const ordered = [...apis.values()].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));

  // Reading stops at the first refusal or exhausted budget; the APIs not reached say their targets are unread.
  let halted = false;
  const unread = (a: Api): void => {
    a.targetsRead = false;
  };
  const one = async <O extends object>(
    api: ApiName,
    parse: (raw: unknown) => O,
    send: () => Promise<unknown>,
    spec: Pick<SingleSpec<O>, "items">,
  ): Promise<O | undefined> => {
    if (halted) return undefined;
    if (ctx.budget.api_calls.remaining === 0) {
      halted = true;
      receipt.partial("BudgetExhausted");
      receipt.undrained();
      return undefined;
    }
    const r = await callOnce(ctx, receipt, {
      api,
      bucket,
      request: {},
      send: async () => parse(await send()),
      body: () => ({}),
      ...spec,
    });
    if (r.ok) return r.env.out;
    absorbSingle(receipt, r, { action: GET });
    if (FANOUT_HALTING.has(r.stop) || r.stop === "AccessDenied") halted = true;
    return undefined;
  };
  // Every page of a listing (at most LIST_PAGES), or undefined when any page was not read.
  const all = async <O extends object, T>(
    api: ApiName,
    parse: (raw: unknown) => O,
    send: (token: string | undefined) => Promise<unknown>,
    page: (o: O) => { items: readonly T[]; next: string | undefined },
  ): Promise<T[] | undefined> => {
    const out: T[] = [];
    let token: string | undefined;
    for (let n = 0; n < LIST_PAGES; n += 1) {
      const o = await one(api, parse, () => send(token), { items: (x) => page(x).items.length });
      if (o === undefined) return undefined;
      const p = page(o);
      out.push(...p.items);
      token = p.next;
      if (token === undefined) return out;
    }
    receipt.partial("PaginationIncomplete");
    receipt.undrained();
    return undefined;
  };

  for (const a of ordered) {
    if (a.apiType === "rest") {
      const stages = await all(
        APIGATEWAY_APIS.restStages,
        (r) => RestStages.parse(r),
        () => reads.restStages(a.id),
        (o) => ({ items: o.item ?? [], next: undefined }),
      );
      if (stages === undefined) {
        a.stagesRead = false;
        unread(a);
        continue;
      }
      a.stagesRead = true;
      a.stageCount = stages.filter((s) => s.stageName !== undefined).length;
      // An API with no stage serves nothing; a private one is reached from a VPC only.
      if (a.stageCount === 0 || a.endpointType === "PRIVATE") continue;
      const resources = await all(
        APIGATEWAY_APIS.restResources,
        (r) => RestResources.parse(r),
        (t) => reads.restResources(a.id, t),
        (o) => ({ items: o.item ?? [], next: next(o.position) }),
      );
      if (resources === undefined) {
        unread(a);
        continue;
      }
      for (const res of resources) {
        if (res.id === undefined) continue;
        for (const method of Object.keys(res.resourceMethods ?? {})) {
          if (counts.methods >= METHOD_READS_MAX) {
            counts.cut += 1;
            unread(a);
            receipt.partial("BudgetExhausted");
            receipt.undrained();
            continue;
          }
          counts.methods += 1;
          const m = await one(
            APIGATEWAY_APIS.restMethod,
            (r) => RestMethod.parse(r),
            () => reads.restMethod(a.id, res.id as string, method),
            { items: () => 1 },
          );
          if (m === undefined) {
            unread(a);
            continue;
          }
          if (m.authorizationType !== "NONE") continue;
          if (m.methodIntegration?.connectionType === "VPC_LINK") {
            // The integration URI supplies a Host header, so only the target beside it says where the link leads. A
            // link to a network balancer alone carries none.
            const into = m.methodIntegration.integrationTarget;
            if (into !== undefined && BALANCER_ARN.test(into)) a.openBalancerTargets.add(into);
            else if (into !== undefined && LISTENER_ARN.test(into)) a.openListenerTargets.add(into);
            else a.openRestVpcLink = true;
            continue;
          }
          if (openLambda(a, m.methodIntegration?.uri)) continue;
          if (functionByStage(m.methodIntegration?.uri)) unread(a);
        }
      }
      continue;
    }
    const stages = await all(
      APIGATEWAY_APIS.httpStages,
      (r) => HttpStages.parse(r),
      (t) => reads.httpStages(a.id, t),
      (o) => ({ items: o.Items ?? [], next: next(o.NextToken) }),
    );
    if (stages === undefined) {
      unread(a);
      continue;
    }
    a.stagesRead = true;
    a.stageCount = stages.filter((s) => s.StageName !== undefined).length;
    if (a.stageCount === 0) continue;
    const routes = await all(
      APIGATEWAY_APIS.httpRoutes,
      (r) => HttpRoutes.parse(r),
      (t) => reads.httpRoutes(a.id, t),
      (o) => ({ items: o.Items ?? [], next: next(o.NextToken) }),
    );
    const integrations = await all(
      APIGATEWAY_APIS.httpIntegrations,
      (r) => HttpIntegrations.parse(r),
      (t) => reads.httpIntegrations(a.id, t),
      (o) => ({ items: o.Items ?? [], next: next(o.NextToken) }),
    );
    if (routes === undefined || integrations === undefined) {
      unread(a);
      continue;
    }
    counts.routes += routes.length;
    const uris = new Map(
      integrations.flatMap((i) => (i.IntegrationId === undefined ? [] : [[i.IntegrationId, i.IntegrationUri]])),
    );
    for (const route of routes) {
      if (route.AuthorizationType !== "NONE") continue;
      const id = route.Target === undefined ? undefined : INTEGRATION_TARGET.exec(route.Target)?.[1];
      const uri = id === undefined ? undefined : uris.get(id);
      if (uri === undefined) continue;
      if (openLambda(a, uri)) continue;
      if (LISTENER_ARN.test(uri)) a.openListenerTargets.add(uri);
      // A Cloud Map service: what is registered in it is not read.
      else if (DISCOVERY_ARN.test(uri)) a.openDiscoveryTarget = true;
      else if (functionByStage(uri)) unread(a);
    }
  }

  // Custom domains and the APIs they map to: the TLS policy and certificate of the name a client actually uses.
  // Coverage is kept beside the mapped rows: a failed, cut or skipped domain read stays visible on every API it
  // could have mapped to, even when no row survives, and a cut is counted on the receipt, never sliced silently.
  const DOMAINS_MAX = 200;
  type DomainRead = NonNullable<Api["domainRead"]>;
  const rank: Record<DomainRead, number> = { ok: 0, skipped: 1, truncated: 2, failed: 3 };
  const worst = (a: DomainRead, b: DomainRead): DomainRead => (rank[a] >= rank[b] ? a : b);
  const policyOf = (v: string | undefined): string | undefined =>
    v !== undefined && /^(?:SecurityPolicy_TLS|TLS_)[0-9A-Za-z_]{1,96}$/.test(v) ? v : undefined;
  const certOf = (v: string | undefined): string | undefined => (v !== undefined && CERT_ARN.test(v) ? v : undefined);
  let restDomainRead: DomainRead = "ok";
  let httpDomainRead: DomainRead = "ok";
  // One row per domain and connection setting on an API; a second, different setting for the same domain is a
  // conflict the API's coverage must name, not a second silent row.
  const pushDomain = (api: Api, row: Api["customDomains"][number]): boolean => {
    const same = api.customDomains.filter((d) => d.domain === row.domain);
    if (
      same.some(
        (d) =>
          d.securityPolicy === row.securityPolicy &&
          d.certificateArn === row.certificateArn &&
          d.endpointType === row.endpointType,
      )
    )
      return false;
    if (same.length > 0) return true;
    api.customDomains.push(row);
    return false;
  };
  const capped = <T>(rows: T[] | undefined): { rows: T[]; state: DomainRead } => {
    if (rows === undefined) return { rows: [], state: "failed" };
    if (rows.length > DOMAINS_MAX) {
      counts.cut += rows.length - DOMAINS_MAX;
      receipt.partial("BudgetExhausted");
      receipt.undrained();
      return { rows: rows.slice(0, DOMAINS_MAX), state: "truncated" };
    }
    return { rows, state: "ok" };
  };
  if (reads.restDomainNames !== undefined && reads.restBasePathMappings !== undefined) {
    const listed = capped(
      await all(
        APIGATEWAY_APIS.domainNames,
        (r) => RestDomains.parse(r),
        (t) => reads.restDomainNames?.(t) as Promise<unknown>,
        (o) => ({ items: o.item ?? [], next: next(o.position) }),
      ),
    );
    restDomainRead = worst(restDomainRead, listed.state);
    for (const d of listed.rows) {
      if (d.domainName === undefined || !DOMAIN_NAME.test(d.domainName)) continue;
      const mappings = await all(
        APIGATEWAY_APIS.basePathMappings,
        (r) => RestMappings.parse(r),
        (t) => reads.restBasePathMappings?.(d.domainName as string, t) as Promise<unknown>,
        (o) => ({ items: o.item ?? [], next: next(o.position) }),
      );
      if (mappings === undefined) {
        restDomainRead = "failed";
        continue;
      }
      const endpointType = oneOf(ENDPOINT_TYPES, d.endpointConfiguration?.types?.[0]);
      for (const m of mappings) {
        const api =
          m.restApiId === undefined ? undefined : (apis.get(`rest/${m.restApiId}`) ?? apis.get(`http/${m.restApiId}`));
        if (api === undefined) {
          if (m.restApiId !== undefined) restDomainRead = "failed";
          continue;
        }
        const securityPolicy = policyOf(d.securityPolicy);
        const certificateArn = certOf(d.regionalCertificateArn) ?? certOf(d.certificateArn);
        const conflict = pushDomain(api, {
          domain: d.domainName,
          ...(securityPolicy === undefined ? {} : { securityPolicy }),
          ...(certificateArn === undefined ? {} : { certificateArn }),
          ...(endpointType === "EDGE" || endpointType === "REGIONAL" ? { endpointType } : {}),
        });
        if (conflict) api.domainRead = "failed";
      }
    }
  } else {
    restDomainRead = "skipped";
  }
  if (reads.httpDomainNames !== undefined && reads.httpApiMappings !== undefined) {
    const listed = capped(
      await all(
        APIGATEWAY_APIS.domainNames,
        (r) => HttpDomains.parse(r),
        (t) => reads.httpDomainNames?.(t) as Promise<unknown>,
        (o) => ({ items: o.items ?? [], next: next(o.nextToken) }),
      ),
    );
    httpDomainRead = worst(httpDomainRead, listed.state);
    for (const d of listed.rows) {
      if (d.domainName === undefined || !DOMAIN_NAME.test(d.domainName)) continue;
      const mappings = await all(
        APIGATEWAY_APIS.apiMappings,
        (r) => HttpMappings.parse(r),
        (t) => reads.httpApiMappings?.(d.domainName as string, t) as Promise<unknown>,
        (o) => ({ items: o.items ?? [], next: next(o.nextToken) }),
      );
      if (mappings === undefined) {
        httpDomainRead = "failed";
        continue;
      }
      const config = d.domainNameConfigurations?.[0];
      const endpointType = oneOf(ENDPOINT_TYPES, config?.endpointType);
      for (const m of mappings) {
        // A v2 mapping can target a REST API (multi-level base paths) as well as an HTTP or WebSocket API.
        const api = m.apiId === undefined ? undefined : (apis.get(`http/${m.apiId}`) ?? apis.get(`rest/${m.apiId}`));
        if (api === undefined) {
          if (m.apiId !== undefined) httpDomainRead = "failed";
          continue;
        }
        const securityPolicy = policyOf(config?.securityPolicy);
        const certificateArn = certOf(config?.certificateArn);
        const conflict = pushDomain(api, {
          domain: d.domainName,
          ...(securityPolicy === undefined ? {} : { securityPolicy }),
          ...(certificateArn === undefined ? {} : { certificateArn }),
          ...(endpointType === "EDGE" || endpointType === "REGIONAL" ? { endpointType } : {}),
        });
        if (conflict) api.domainRead = "failed";
      }
    }
  } else {
    httpDomainRead = "skipped";
  }
  // The failed scope is named on the receipt itself, beside the per-API stamps: a scope whose inventory left
  // no API row at all has nowhere else for its domain gap to ride, and the readiness report reads it there.
  for (const branch of [restDomainRead, httpDomainRead]) {
    if (branch === "failed") receipt.error(APIGATEWAY_APIS.domainNames, "DomainReadFailed");
    else if (branch === "truncated") receipt.error(APIGATEWAY_APIS.domainNames, "DomainReadTruncated");
  }
  for (const a of ordered) {
    const branch = a.apiType === "rest" ? worst(restDomainRead, httpDomainRead) : httpDomainRead;
    a.domainRead = a.domainRead === undefined ? branch : worst(a.domainRead, branch);
  }

  for (let at = 0; at < ordered.length; at += PAGE_APIS) {
    const chunk = { apis: ordered.slice(at, at + PAGE_APIS).map(bodyOf) };
    await sink(
      rawPage("apigateway", ctx, { api: APIGATEWAY_APIS.restApis, request: {} }, aggregate(chunk, at / PAGE_APIS + 1)),
    );
  }
  return done();
}
