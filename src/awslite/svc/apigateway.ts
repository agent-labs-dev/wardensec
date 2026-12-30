import type { Page } from "../protocol.js";
import { restJsonClient, restPath } from "../restjson.js";
import { bool, list, map, opt, req, str, struct } from "../shape.js";
import { checkPattern, checkToken, clientOptions, type ServiceOptions } from "./service.js";

// Amazon API Gateway, REST APIs (v1, REST-JSON, host apigateway.<region>) and HTTP APIs (v2, the same host under /v2):
// the reads of the API stage collector (collectors/aws/apigateway.ts). Names, descriptions, keys, stage variables and
// URLs of backends never come back; an integration is its type, its connection and its target text, which the collector
// reduces to a function or listener ARN or drops.

const API_ID = /^[A-Za-z0-9]{1,20}$/;
const RESOURCE_ID = /^[A-Za-z0-9]{1,20}$/;
const WORD = /^[A-Za-z0-9_.-]{1,64}$/;
const STAGE = /^[A-Za-z0-9_$.-]{1,128}$/;
const HTTP_METHOD = /^[A-Z]{3,10}$/;
const DOMAIN = /^[A-Za-z0-9.*-]{1,253}$/;
const CERT_ARN =
  /^arn:aws(-[a-z]+)*:(?:acm:[a-z0-9-]{1,32}:\d{12}:certificate\/[a-f0-9-]{36}|iam::\d{12}:server-certificate\/[A-Za-z0-9+=,.@_/-]{1,640})$/;
const TOKEN = 2048;
const TARGET = 2048;
const PAGE = "500";
// REST API collections use top-level item and position only in the plain JSON representation.
const REST_HEADERS = { Accept: "application/json" } as const;
const LIST = { maxResponseBytes: 8 * 1024 * 1024 } as const;
const Token = opt(str({ maxLength: TOKEN }));

export interface RestApiRead {
  readonly id: string;
  readonly securityPolicy?: string;
  readonly endpointTypes: readonly string[];
  readonly executeApiDisabled: boolean | null;
}

export interface RestMethodRead {
  readonly authorizationType: string | null;
  readonly integrationType: string | null;
  readonly integrationUri: string | null;
  readonly connectionType: string | null;
  /** The load balancer (or its listener) a VPC link sends the request to; absent on a link that names none. */
  readonly integrationTarget?: string;
}

export interface RestDomainRead {
  readonly domainName: string;
  readonly securityPolicy: string | null;
  readonly certificateArn: string | null;
  readonly endpointTypes: readonly string[];
}

export interface ApiGatewayClient {
  getRestApis(token: string | null): Promise<Page<RestApiRead>>;
  getStages(apiId: string): Promise<readonly string[]>;
  /** The resources of an API: each id with the HTTP methods it serves. */
  getResources(
    apiId: string,
    token: string | null,
  ): Promise<Page<{ readonly id: string; readonly methods: readonly string[] }>>;
  getMethod(apiId: string, resourceId: string, method: string): Promise<RestMethodRead>;
  getDomainNames(token: string | null): Promise<Page<RestDomainRead>>;
  getBasePathMappings(domainName: string, token: string | null): Promise<Page<string>>;
}

export interface HttpApiRead {
  readonly id: string;
  readonly protocolType: string | null;
  readonly executeApiDisabled: boolean | null;
}

export interface HttpRouteRead {
  readonly authorizationType: string | null;
  readonly target: string | null;
}

export interface HttpIntegrationRead {
  readonly id: string;
  readonly type: string | null;
  readonly uri: string | null;
  readonly connectionType: string | null;
}

export interface HttpDomainRead {
  readonly domainName: string;
  readonly securityPolicy: string | null;
  readonly certificateArn: string | null;
  readonly endpointType: string | null;
}

export interface ApiGatewayV2Client {
  getApis(token: string | null): Promise<Page<HttpApiRead>>;
  getStages(apiId: string, token: string | null): Promise<Page<string>>;
  getRoutes(apiId: string, token: string | null): Promise<Page<HttpRouteRead>>;
  getIntegrations(apiId: string, token: string | null): Promise<Page<HttpIntegrationRead>>;
  getDomainNames(token: string | null): Promise<Page<HttpDomainRead>>;
  getApiMappings(domainName: string, token: string | null): Promise<Page<string>>;
}

function paging(token: string | null, limitName: string): Array<readonly [string, string]> {
  const t = checkToken(token, TOKEN);
  return t === undefined
    ? [[limitName, PAGE]]
    : [
        [limitName, PAGE],
        ["position", t],
      ];
}

export function apiGatewayClient(opts: ServiceOptions): ApiGatewayClient {
  const client = restJsonClient(clientOptions("apigateway", opts));
  const api = (v: string): string => checkPattern(v, API_ID, "API id");
  return {
    async getRestApis(token) {
      const r = await client.call(
        "GetRestApis",
        { method: "GET", headers: REST_HEADERS, path: "/restapis", query: paging(token, "limit") },
        struct({
          item: opt(
            list(
              struct({
                id: req(str({ pattern: API_ID })),
                securityPolicy: opt(str({ maxLength: 128 })),
                endpointConfiguration: opt(struct({ types: opt(list(str({ pattern: WORD }), { maxItems: 3 })) })),
                disableExecuteApiEndpoint: opt(bool()),
              }),
              { maxItems: 500 },
            ),
          ),
          position: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.item ?? []).map((a) => ({
          id: a.id,
          ...(a.securityPolicy && WORD.test(a.securityPolicy) ? { securityPolicy: a.securityPolicy } : {}),
          endpointTypes: [...(a.endpointConfiguration?.types ?? [])],
          executeApiDisabled: a.disableExecuteApiEndpoint,
        })),
        next: r.value.position,
      };
    },

    async getStages(apiId) {
      const r = await client.call(
        "GetStages",
        { method: "GET", headers: REST_HEADERS, path: restPath("/restapis/{id}/stages", { id: api(apiId) }) },
        struct({ item: opt(list(struct({ stageName: opt(str({ pattern: STAGE })) }), { maxItems: 100 })) }),
        LIST,
      );
      return (r.value.item ?? []).flatMap((s) => (s.stageName === null ? [] : [s.stageName]));
    },

    async getResources(apiId, token) {
      const r = await client.call(
        "GetResources",
        {
          method: "GET",
          headers: REST_HEADERS,
          path: restPath("/restapis/{id}/resources", { id: api(apiId) }),
          query: [...paging(token, "limit"), ["embed", "methods"]],
        },
        struct({
          item: opt(
            list(
              struct({
                id: req(str({ pattern: RESOURCE_ID })),
                // The methods are the keys of an object whose values this read does not need.
                resourceMethods: opt(map(struct({}), { maxEntries: 20 })),
              }),
              { maxItems: 500 },
            ),
          ),
          position: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.item ?? []).map((x) => ({
          id: x.id,
          methods: Object.keys(x.resourceMethods ?? {}).filter((m) => HTTP_METHOD.test(m)),
        })),
        next: r.value.position,
      };
    },

    async getMethod(apiId, resourceId, method) {
      const path = restPath("/restapis/{id}/resources/{rid}/methods/{method}", {
        id: api(apiId),
        rid: checkPattern(resourceId, RESOURCE_ID, "resource id"),
        method: checkPattern(method, HTTP_METHOD, "HTTP method"),
      });
      const r = await client.call(
        "GetMethod",
        { method: "GET", headers: REST_HEADERS, path },
        struct({
          authorizationType: opt(str({ pattern: WORD })),
          methodIntegration: opt(
            struct({
              type: opt(str({ pattern: WORD })),
              uri: opt(str({ maxLength: TARGET })),
              connectionType: opt(str({ pattern: WORD })),
              integrationTarget: opt(str({ maxLength: TARGET })),
            }),
          ),
        }),
      );
      const i = r.value.methodIntegration;
      return {
        authorizationType: r.value.authorizationType,
        integrationType: i?.type ?? null,
        integrationUri: i?.uri ?? null,
        connectionType: i?.connectionType ?? null,
        ...(typeof i?.integrationTarget === "string" ? { integrationTarget: i.integrationTarget } : {}),
      };
    },

    async getDomainNames(token) {
      const r = await client.call(
        "GetDomainNames",
        { method: "GET", headers: REST_HEADERS, path: "/domainnames", query: paging(token, "limit") },
        struct({
          item: opt(
            list(
              struct({
                domainName: req(str({ pattern: DOMAIN })),
                securityPolicy: opt(str({ maxLength: 128 })),
                certificateArn: opt(str({ pattern: CERT_ARN })),
                regionalCertificateArn: opt(str({ pattern: CERT_ARN })),
                endpointConfiguration: opt(struct({ types: opt(list(str({ pattern: WORD }), { maxItems: 3 })) })),
              }),
              { maxItems: 500 },
            ),
          ),
          position: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.item ?? []).map((d) => ({
          domainName: d.domainName,
          securityPolicy: d.securityPolicy && WORD.test(d.securityPolicy) ? d.securityPolicy : null,
          certificateArn: d.regionalCertificateArn ?? d.certificateArn ?? null,
          endpointTypes: [...(d.endpointConfiguration?.types ?? [])],
        })),
        next: r.value.position,
      };
    },

    async getBasePathMappings(domainName, token) {
      const r = await client.call(
        "GetBasePathMappings",
        {
          method: "GET",
          headers: REST_HEADERS,
          path: restPath("/domainnames/{domain}/basepathmappings", {
            domain: checkPattern(domainName, DOMAIN, "domain name"),
          }),
          query: paging(token, "limit"),
        },
        struct({
          item: opt(list(struct({ restApiId: opt(str({ pattern: API_ID })) }), { maxItems: 500 })),
          position: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.item ?? []).flatMap((m) => (m.restApiId === null ? [] : [m.restApiId])),
        next: r.value.position,
      };
    },
  };
}

export function apiGatewayV2Client(opts: ServiceOptions): ApiGatewayV2Client {
  const client = restJsonClient(clientOptions("apigateway", opts));
  const api = (v: string): string => checkPattern(v, API_ID, "API id");
  const next = (token: string | null): Array<readonly [string, string]> => {
    const t = checkToken(token, TOKEN);
    return t === undefined
      ? [["maxResults", PAGE]]
      : [
          ["maxResults", PAGE],
          ["nextToken", t],
        ];
  };
  return {
    async getApis(token) {
      const r = await client.call(
        "GetApis",
        { method: "GET", path: "/v2/apis", query: next(token) },
        struct({
          items: opt(
            list(
              struct({
                apiId: req(str({ pattern: API_ID })),
                protocolType: opt(str({ pattern: WORD })),
                disableExecuteApiEndpoint: opt(bool()),
              }),
              { maxItems: 500 },
            ),
          ),
          nextToken: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.items ?? []).map((a) => ({
          id: a.apiId,
          protocolType: a.protocolType,
          executeApiDisabled: a.disableExecuteApiEndpoint,
        })),
        next: r.value.nextToken,
      };
    },

    async getStages(apiId, token) {
      const r = await client.call(
        "GetStages",
        { method: "GET", path: restPath("/v2/apis/{id}/stages", { id: api(apiId) }), query: next(token) },
        struct({
          items: opt(list(struct({ stageName: opt(str({ pattern: STAGE })) }), { maxItems: 500 })),
          nextToken: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.items ?? []).flatMap((s) => (s.stageName === null ? [] : [s.stageName])),
        next: r.value.nextToken,
      };
    },

    async getRoutes(apiId, token) {
      const r = await client.call(
        "GetRoutes",
        { method: "GET", path: restPath("/v2/apis/{id}/routes", { id: api(apiId) }), query: next(token) },
        struct({
          items: opt(
            list(
              struct({
                authorizationType: opt(str({ pattern: WORD })),
                target: opt(str({ maxLength: TARGET })),
              }),
              { maxItems: 500 },
            ),
          ),
          nextToken: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.items ?? []).map((x) => ({ authorizationType: x.authorizationType, target: x.target })),
        next: r.value.nextToken,
      };
    },

    async getIntegrations(apiId, token) {
      const r = await client.call(
        "GetIntegrations",
        { method: "GET", path: restPath("/v2/apis/{id}/integrations", { id: api(apiId) }), query: next(token) },
        struct({
          items: opt(
            list(
              struct({
                integrationId: req(str({ pattern: RESOURCE_ID })),
                integrationType: opt(str({ pattern: WORD })),
                integrationUri: opt(str({ maxLength: TARGET })),
                connectionType: opt(str({ pattern: WORD })),
              }),
              { maxItems: 500 },
            ),
          ),
          nextToken: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.items ?? []).map((x) => ({
          id: x.integrationId,
          type: x.integrationType,
          uri: x.integrationUri,
          connectionType: x.connectionType,
        })),
        next: r.value.nextToken,
      };
    },

    async getDomainNames(token) {
      const r = await client.call(
        "GetDomainNames",
        { method: "GET", path: "/v2/domainnames", query: next(token) },
        struct({
          items: opt(
            list(
              struct({
                domainName: req(str({ pattern: DOMAIN })),
                domainNameConfigurations: opt(
                  list(
                    struct({
                      certificateArn: opt(str({ pattern: CERT_ARN })),
                      endpointType: opt(str({ pattern: WORD })),
                      securityPolicy: opt(str({ maxLength: 128 })),
                    }),
                    { maxItems: 3 },
                  ),
                ),
              }),
              { maxItems: 500 },
            ),
          ),
          nextToken: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.items ?? []).map((d) => {
          const config = (d.domainNameConfigurations ?? [])[0] ?? null;
          return {
            domainName: d.domainName,
            securityPolicy: config?.securityPolicy && WORD.test(config.securityPolicy) ? config.securityPolicy : null,
            certificateArn: config?.certificateArn ?? null,
            endpointType: config?.endpointType ?? null,
          };
        }),
        next: r.value.nextToken,
      };
    },

    async getApiMappings(domainName, token) {
      const r = await client.call(
        "GetApiMappings",
        {
          method: "GET",
          path: restPath("/v2/domainnames/{domain}/apimappings", {
            domain: checkPattern(domainName, DOMAIN, "domain name"),
          }),
          query: next(token),
        },
        struct({
          items: opt(list(struct({ apiId: opt(str({ pattern: API_ID })) }), { maxItems: 500 })),
          nextToken: Token,
        }),
        LIST,
      );
      return {
        items: (r.value.items ?? []).flatMap((m) => (m.apiId === null ? [] : [m.apiId])),
        next: r.value.nextToken,
      };
    },
  };
}
