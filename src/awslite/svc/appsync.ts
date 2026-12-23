import { AwsError } from "../http.js";
import type { Page, Reply } from "../protocol.js";
import { restJsonClient, restPath } from "../restjson.js";
import { list, map, opt, req, str, struct } from "../shape.js";
import { checkPattern, checkToken, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

// AppSync custom domains, their API association and the default endpoints of GraphQL and Event APIs, for the
// post-quantum report. Descriptions, tags, authorization settings and schemas are never projected.

const API_ID = /^[A-Za-z0-9]{1,64}$/;
const DOMAIN = /^(\*[\w-]*\.)?([\w-]+\.)+[\w-]+$/;
const WORD = /^[A-Za-z0-9_.-]{1,128}$/;
const TOKEN = 65_536;
const PAGE = "25";
const LIST = { maxResponseBytes: 8 * 1024 * 1024 } as const;
const text = str({ maxLength: 2048 });
const word = str({ pattern: WORD });
const endpoints = map(text, { maxEntries: 10 });

// A listing names its collection even when it is empty: a 200 answer without it is not an answer.
function records<T>(operation: string, r: Reply<unknown>, rows: readonly T[] | null): readonly T[] {
  if (rows === null) throw malformedAnswer("appsync", operation, r);
  return rows;
}

export interface AppSyncDomainRead {
  readonly domainName: string;
  readonly domainNameArn: string | null;
  readonly certificateArn: string | null;
  readonly appsyncDomainName: string | null;
}

export interface AppSyncApiRead {
  readonly id: string;
  readonly arn: string | null;
  readonly kind: "graphql" | "event";
  readonly apiType: string | null;
  readonly visibility: string | null;
  readonly endpoints: Readonly<Record<string, string>>;
}

export function appSyncClient(opts: ServiceOptions) {
  const client = restJsonClient(clientOptions("appsync", opts));
  const next = (token: string | null): Array<readonly [string, string]> => {
    const t = checkToken(token, TOKEN);
    return t === undefined
      ? [["maxResults", PAGE]]
      : [
          ["maxResults", PAGE],
          ["nextToken", t],
        ];
  };
  const nextToken = opt(str({ maxLength: TOKEN }));
  return {
    async listDomainNames(token: string | null): Promise<Page<AppSyncDomainRead>> {
      const r = await client.call(
        "ListDomainNames",
        { method: "GET", path: "/v1/domainnames", query: next(token) },
        struct({
          domainNameConfigs: opt(
            list(
              struct({
                domainName: req(str({ pattern: DOMAIN, maxLength: 253 })),
                domainNameArn: opt(text),
                certificateArn: opt(text),
                appsyncDomainName: opt(text),
              }),
              { maxItems: 25 },
            ),
          ),
          nextToken,
        }),
        LIST,
      );
      return {
        items: records("ListDomainNames", r, r.value.domainNameConfigs).map((d) => ({
          domainName: d.domainName,
          domainNameArn: d.domainNameArn || null,
          certificateArn: d.certificateArn || null,
          appsyncDomainName: d.appsyncDomainName || null,
        })),
        next: r.value.nextToken,
      };
    },

    /** The API associated with a custom domain; null when the provider has no association for it. */
    async getApiAssociation(
      domainName: string,
    ): Promise<{ readonly apiId: string | null; readonly status: string | null } | null> {
      try {
        const r = await client.call(
          "GetApiAssociation",
          {
            method: "GET",
            path: restPath("/v1/domainnames/{name}/apiassociation", {
              name: checkPattern(domainName, DOMAIN, "domain name"),
            }),
          },
          struct({
            apiAssociation: opt(struct({ apiId: opt(str({ pattern: API_ID })), associationStatus: opt(word) })),
          }),
        );
        // A found association names its API; an answer without one is malformed, never "no association".
        const association = r.value.apiAssociation;
        if (!association?.apiId) throw malformedAnswer("appsync", "GetApiAssociation", r);
        return { apiId: association.apiId, status: association.associationStatus };
      } catch (error) {
        if (error instanceof AwsError && error.code === "NotFoundException") return null;
        throw error;
      }
    },

    async listGraphqlApis(token: string | null): Promise<Page<AppSyncApiRead>> {
      const r = await client.call(
        "ListGraphqlApis",
        { method: "GET", path: "/v1/apis", query: next(token) },
        struct({
          graphqlApis: opt(
            list(
              struct({
                apiId: req(str({ pattern: API_ID })),
                arn: opt(text),
                apiType: opt(word),
                visibility: opt(word),
                uris: opt(endpoints),
              }),
              { maxItems: 25 },
            ),
          ),
          nextToken,
        }),
        LIST,
      );
      return {
        items: records("ListGraphqlApis", r, r.value.graphqlApis).map((a) => ({
          id: a.apiId,
          arn: a.arn || null,
          kind: "graphql",
          apiType: a.apiType || null,
          visibility: a.visibility || null,
          endpoints: a.uris ?? {},
        })),
        next: r.value.nextToken,
      };
    },

    async listApis(token: string | null): Promise<Page<AppSyncApiRead>> {
      const r = await client.call(
        "ListApis",
        { method: "GET", path: "/v2/apis", query: next(token) },
        struct({
          apis: opt(
            list(struct({ apiId: req(str({ pattern: API_ID })), apiArn: opt(text), dns: opt(endpoints) }), {
              maxItems: 25,
            }),
          ),
          nextToken,
        }),
        LIST,
      );
      return {
        items: records("ListApis", r, r.value.apis).map((a) => ({
          id: a.apiId,
          arn: a.apiArn || null,
          kind: "event",
          apiType: null,
          visibility: null,
          endpoints: a.dns ?? {},
        })),
        next: r.value.nextToken,
      };
    },
  };
}

export type AppSyncClient = ReturnType<typeof appSyncClient>;
