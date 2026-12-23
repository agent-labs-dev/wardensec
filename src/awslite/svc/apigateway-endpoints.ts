import { JsonError, type JsonValue, readJson } from "../json.js";
import type { Page, Reply } from "../protocol.js";
import { restJsonClient, restPath } from "../restjson.js";
import {
  bool,
  type DocumentValue,
  doc,
  type Infer,
  list,
  opt,
  req,
  ShapeError,
  type StructShape,
  str,
  struct,
} from "../shape.js";
import { checkPattern, checkToken, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

// The post-quantum report's own API Gateway reads: endpoint TLS settings, custom domains and their mappings. Names,
// descriptions, resource policies, tags and stage variables are never projected. The API stage collector's client
// (apigateway.ts) is a separate file the gate reads.

const API_ID = /^[A-Za-z0-9]{1,20}$/;
const DOMAIN = /^(\*\.)?[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63}){1,126}$/;
const DOMAIN_ID = /^[A-Za-z0-9-]{1,64}$/;
const WORD = /^[A-Za-z0-9_.-]{1,128}$/;
const STAGE = /^[A-Za-z0-9_$.-]{1,128}$/;
const TOKEN = 2048;
const PAGE = "500";
// REST API collections use top-level item and position only in the plain JSON representation.
const REST_HEADERS = { Accept: "application/json" } as const;
const LIST = { maxResponseBytes: 8 * 1024 * 1024 } as const;
const text = str({ maxLength: 2048 });
const word = str({ pattern: WORD });
const words = (maxItems: number) => list(word, { maxItems });

// A first-version collection names its records under item, or under _embedded.item in the provider's embedded form,
// where one record is an object and several are an array; the embedded form carries its continuation in _links.next.
function hal<S extends StructShape>(shape: S, maxItems: number) {
  return struct({
    item: opt(list(shape, { maxItems })),
    _embedded: opt(struct({ item: opt(doc()) })),
    _links: opt(struct({ next: opt(struct({ href: opt(str({ maxLength: 8192 })) })) })),
    position: opt(str({ maxLength: TOKEN })),
  });
}

function firstVersion<S extends StructShape>(
  operation: string,
  r: Reply<{
    readonly item: readonly Infer<S>[] | null;
    readonly _embedded: { readonly item: DocumentValue | null } | null;
    readonly _links: { readonly next: { readonly href: string | null } | null } | null;
    readonly position: string | null;
  }>,
  shape: S,
  maxItems: number,
): Page<Infer<S>> {
  const refuse = () => malformedAnswer("apigateway", operation, r);
  const raw = r.value._embedded?.item ?? null;
  let embedded: Infer<S>[] | null = null;
  if (raw !== null) {
    const rows = Array.isArray(raw) ? raw : [raw];
    if (rows.length > maxItems) throw refuse();
    try {
      embedded = rows.map((row) => readJson(row as JsonValue, shape));
    } catch (error) {
      if (error instanceof ShapeError || error instanceof JsonError) throw refuse();
      throw error;
    }
  }
  const items = records(operation, r, r.value.item, embedded);
  // A next link that names no position is a continuation this read cannot follow: never read as the last page.
  const link = r.value._links?.next ?? null;
  let linked: string | null = null;
  if (link !== null) {
    try {
      linked = new URL(link.href ?? "", "https://apigateway.invalid").searchParams.get("position");
    } catch {
      linked = null;
    }
    if (!linked) throw refuse();
  }
  if (linked !== null && r.value.position !== null && linked !== r.value.position) throw refuse();
  return { items, next: r.value.position ?? linked };
}

// A listing names its collection even when it is empty: a 200 answer without it, or with both forms, is not an answer.
function records<T>(
  operation: string,
  r: Reply<unknown>,
  direct: readonly T[] | null,
  embedded: readonly T[] | null = null,
): readonly T[] {
  if ((direct === null) === (embedded === null)) throw malformedAnswer("apigateway", operation, r);
  return direct ?? embedded ?? [];
}
const trust = struct({
  truststoreUri: opt(text),
  truststoreVersion: opt(text),
  truststoreWarnings: opt(list(text, { maxItems: 1000 })),
});

export interface MutualTlsRead {
  readonly truststoreUri: string | null;
  readonly truststoreVersion: string | null;
  readonly warnings: number;
}

export interface RestEndpointRead {
  readonly id: string;
  readonly endpointTypes: readonly string[];
  readonly executeApiDisabled: boolean | null;
  readonly securityPolicy: string | null;
  readonly endpointAccessMode: string | null;
  readonly apiStatus: string | null;
}

export interface RestDomainRead {
  readonly domainName: string;
  readonly domainNameId: string | null;
  readonly domainNameArn: string | null;
  readonly endpointTypes: readonly string[];
  readonly securityPolicy: string | null;
  readonly endpointAccessMode: string | null;
  readonly status: string | null;
  readonly edgeCertificateArn: string | null;
  readonly regionalCertificateArn: string | null;
  readonly distributionDomainName: string | null;
  readonly regionalDomainName: string | null;
  readonly routingMode: string | null;
  readonly mutualTls: MutualTlsRead | null;
}

export interface MappingRead {
  readonly apiId: string;
  readonly stage: string | null;
  readonly path: string;
}

export interface HttpEndpointRead {
  readonly id: string;
  readonly protocolType: string | null;
  readonly apiEndpoint: string | null;
  readonly executeApiDisabled: boolean | null;
}

export interface HttpDomainRead {
  readonly domainName: string;
  readonly domainNameArn: string | null;
  readonly configurations: readonly {
    readonly endpointType: string | null;
    readonly securityPolicy: string | null;
    readonly certificateArn: string | null;
    readonly apiGatewayDomainName: string | null;
    readonly status: string | null;
  }[];
  readonly routingMode: string | null;
  readonly mutualTls: MutualTlsRead | null;
}

function mutualTls(
  value: {
    truststoreUri: string | null;
    truststoreVersion: string | null;
    truststoreWarnings: readonly string[] | null;
  } | null,
): MutualTlsRead | null {
  if (!value || (!value.truststoreUri && !value.truststoreVersion)) return null;
  return {
    truststoreUri: value.truststoreUri || null,
    truststoreVersion: value.truststoreVersion || null,
    warnings: value.truststoreWarnings?.length ?? 0,
  };
}

// The default path of a mapping is spelled "(none)" by the first API version and "" by the second.
function mappingPath(value: string | null): string {
  return value === null || value === "(none)" ? "" : value;
}

export function apiGatewayEndpointsClient(opts: ServiceOptions) {
  const client = restJsonClient(clientOptions("apigateway", opts));
  const position = (token: string | null): Array<readonly [string, string]> => {
    const t = checkToken(token, TOKEN);
    return t === undefined
      ? [["limit", PAGE]]
      : [
          ["limit", PAGE],
          ["position", t],
        ];
  };
  const next = (token: string | null): Array<readonly [string, string]> => {
    const t = checkToken(token, TOKEN);
    return t === undefined
      ? [["maxResults", PAGE]]
      : [
          ["maxResults", PAGE],
          ["nextToken", t],
        ];
  };
  const domain = (name: string) => checkPattern(name, DOMAIN, "domain name");
  return {
    async getRestApis(token: string | null): Promise<Page<RestEndpointRead>> {
      const shape = struct({
        id: req(str({ pattern: API_ID })),
        endpointConfiguration: opt(struct({ types: opt(words(3)) })),
        disableExecuteApiEndpoint: opt(bool()),
        securityPolicy: opt(word),
        endpointAccessMode: opt(word),
        apiStatus: opt(word),
      });
      const r = await client.call(
        "GetRestApis",
        { method: "GET", headers: REST_HEADERS, path: "/restapis", query: position(token) },
        hal(shape, 500),
        LIST,
      );
      const page = firstVersion("GetRestApis", r, shape, 500);
      return {
        items: page.items.map((a) => ({
          id: a.id,
          endpointTypes: [...(a.endpointConfiguration?.types ?? [])],
          executeApiDisabled: a.disableExecuteApiEndpoint,
          securityPolicy: a.securityPolicy || null,
          endpointAccessMode: a.endpointAccessMode || null,
          apiStatus: a.apiStatus || null,
        })),
        next: page.next,
      };
    },

    async getStages(
      apiId: string,
    ): Promise<readonly { readonly name: string; readonly deploymentId: string | null }[]> {
      const shape = struct({ stageName: req(str({ pattern: STAGE })), deploymentId: opt(word) });
      const r = await client.call(
        "GetStages",
        {
          method: "GET",
          headers: REST_HEADERS,
          path: restPath("/restapis/{id}/stages", { id: checkPattern(apiId, API_ID, "API id") }),
        },
        hal(shape, 100),
        LIST,
      );
      // The stage listing has no pages: an answer that names a next page is not one this read can complete.
      const page = firstVersion("GetStages", r, shape, 100);
      if (page.next !== null) throw malformedAnswer("apigateway", "GetStages", r);
      return page.items.map((s) => ({ name: s.stageName, deploymentId: s.deploymentId || null }));
    },

    async getDomainNames(token: string | null): Promise<Page<RestDomainRead>> {
      const shape = struct({
        domainName: req(str({ pattern: DOMAIN })),
        domainNameId: opt(str({ pattern: DOMAIN_ID })),
        domainNameArn: opt(text),
        endpointConfiguration: opt(struct({ types: opt(words(3)) })),
        securityPolicy: opt(word),
        endpointAccessMode: opt(word),
        domainNameStatus: opt(word),
        certificateArn: opt(text),
        regionalCertificateArn: opt(text),
        distributionDomainName: opt(text),
        regionalDomainName: opt(text),
        routingMode: opt(word),
        mutualTlsAuthentication: opt(trust),
      });
      const r = await client.call(
        "GetDomainNames",
        { method: "GET", headers: REST_HEADERS, path: "/domainnames", query: position(token) },
        hal(shape, 500),
        LIST,
      );
      const page = firstVersion("GetDomainNames", r, shape, 500);
      return {
        items: page.items.map((d) => ({
          domainName: d.domainName,
          domainNameId: d.domainNameId || null,
          domainNameArn: d.domainNameArn || null,
          endpointTypes: [...(d.endpointConfiguration?.types ?? [])],
          securityPolicy: d.securityPolicy || null,
          endpointAccessMode: d.endpointAccessMode || null,
          status: d.domainNameStatus || null,
          edgeCertificateArn: d.certificateArn || null,
          regionalCertificateArn: d.regionalCertificateArn || null,
          distributionDomainName: d.distributionDomainName || null,
          regionalDomainName: d.regionalDomainName || null,
          routingMode: d.routingMode || null,
          mutualTls: mutualTls(d.mutualTlsAuthentication),
        })),
        next: page.next,
      };
    },

    async getBasePathMappings(
      domainName: string,
      domainNameId: string | null,
      token: string | null,
    ): Promise<Page<MappingRead>> {
      const query = position(token);
      if (domainNameId !== null) query.push(["domainNameId", checkPattern(domainNameId, DOMAIN_ID, "domain id")]);
      // The embedded form spells the path basepath; a record carrying both spellings with different values is refused.
      const shape = struct({
        basePath: opt(str({ maxLength: 1024 })),
        basepath: opt(str({ maxLength: 1024 })),
        restApiId: req(str({ pattern: API_ID })),
        stage: opt(str({ pattern: STAGE })),
      });
      const r = await client.call(
        "GetBasePathMappings",
        {
          method: "GET",
          headers: REST_HEADERS,
          path: restPath("/domainnames/{name}/basepathmappings", { name: domain(domainName) }),
          query,
        },
        hal(shape, 500),
        LIST,
      );
      const page = firstVersion("GetBasePathMappings", r, shape, 500);
      return {
        items: page.items.map((m) => {
          if (m.basePath !== null && m.basepath !== null && m.basePath !== m.basepath) {
            throw malformedAnswer("apigateway", "GetBasePathMappings", r);
          }
          return { apiId: m.restApiId, stage: m.stage, path: mappingPath(m.basePath ?? m.basepath) };
        }),
        next: page.next,
      };
    },

    async getApis(token: string | null): Promise<Page<HttpEndpointRead>> {
      const r = await client.call(
        "GetApis",
        { method: "GET", path: "/v2/apis", query: next(token) },
        struct({
          items: opt(
            list(
              struct({
                apiId: req(str({ pattern: API_ID })),
                protocolType: opt(word),
                apiEndpoint: opt(text),
                disableExecuteApiEndpoint: opt(bool()),
              }),
              { maxItems: 500 },
            ),
          ),
          nextToken: opt(str({ maxLength: TOKEN })),
        }),
        LIST,
      );
      return {
        items: records("GetApis", r, r.value.items).map((a) => ({
          id: a.apiId,
          protocolType: a.protocolType || null,
          apiEndpoint: a.apiEndpoint || null,
          executeApiDisabled: a.disableExecuteApiEndpoint,
        })),
        next: r.value.nextToken,
      };
    },

    async getV2DomainNames(token: string | null): Promise<Page<HttpDomainRead>> {
      const r = await client.call(
        "GetDomainNames",
        { method: "GET", path: "/v2/domainnames", query: next(token) },
        struct({
          items: opt(
            list(
              struct({
                domainName: req(str({ pattern: DOMAIN })),
                domainNameArn: opt(text),
                domainNameConfigurations: opt(
                  list(
                    struct({
                      endpointType: opt(word),
                      securityPolicy: opt(word),
                      certificateArn: opt(text),
                      apiGatewayDomainName: opt(text),
                      domainNameStatus: opt(word),
                    }),
                    { maxItems: 10 },
                  ),
                ),
                routingMode: opt(word),
                mutualTlsAuthentication: opt(trust),
              }),
              { maxItems: 500 },
            ),
          ),
          nextToken: opt(str({ maxLength: TOKEN })),
        }),
        LIST,
      );
      return {
        items: records("GetDomainNames", r, r.value.items).map((d) => ({
          domainName: d.domainName,
          domainNameArn: d.domainNameArn || null,
          configurations: (d.domainNameConfigurations ?? []).map((c) => ({
            endpointType: c.endpointType || null,
            securityPolicy: c.securityPolicy || null,
            certificateArn: c.certificateArn || null,
            apiGatewayDomainName: c.apiGatewayDomainName || null,
            status: c.domainNameStatus || null,
          })),
          routingMode: d.routingMode || null,
          mutualTls: mutualTls(d.mutualTlsAuthentication),
        })),
        next: r.value.nextToken,
      };
    },

    async getApiMappings(domainName: string, token: string | null): Promise<Page<MappingRead>> {
      const r = await client.call(
        "GetApiMappings",
        {
          method: "GET",
          path: restPath("/v2/domainnames/{name}/apimappings", { name: domain(domainName) }),
          query: next(token),
        },
        struct({
          items: opt(
            list(
              struct({
                apiId: req(str({ pattern: API_ID })),
                apiMappingKey: opt(str({ maxLength: 1024 })),
                stage: opt(str({ pattern: STAGE })),
              }),
              { maxItems: 500 },
            ),
          ),
          nextToken: opt(str({ maxLength: TOKEN })),
        }),
        LIST,
      );
      return {
        items: records("GetApiMappings", r, r.value.items).map((m) => ({
          apiId: m.apiId,
          stage: m.stage,
          path: mappingPath(m.apiMappingKey),
        })),
        next: r.value.nextToken,
      };
    },
  };
}

export type ApiGatewayEndpointsClient = ReturnType<typeof apiGatewayEndpointsClient>;
