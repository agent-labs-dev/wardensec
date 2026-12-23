import type { AlbListing, AlbReadOutcome } from "./pq-alb.js";

export type ApiService = "APIGW" | "APIGWv2" | "AppSync";

interface MutualTls {
  readonly truststoreUri: string | null;
  readonly truststoreVersion: string | null;
  readonly warnings: number;
}

export interface RestApi {
  readonly id: string;
  readonly endpointTypes: readonly string[];
  readonly executeApiDisabled: boolean | null;
  readonly securityPolicy: string | null;
  readonly endpointAccessMode: string | null;
  readonly apiStatus: string | null;
}

export interface RestDomain {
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
  readonly mutualTls: MutualTls | null;
}

export interface HttpApi {
  readonly id: string;
  readonly protocolType: string | null;
  readonly apiEndpoint: string | null;
  readonly executeApiDisabled: boolean | null;
}

export interface HttpDomain {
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
  readonly mutualTls: MutualTls | null;
}

interface Mapping {
  readonly apiId: string;
  readonly stage: string | null;
  readonly path: string;
}

export interface AppSyncDomain {
  readonly domainName: string;
  readonly domainNameArn: string | null;
  readonly certificateArn: string | null;
  readonly appsyncDomainName: string | null;
}

export interface AppSyncApi {
  readonly id: string;
  readonly arn: string | null;
  readonly kind: "graphql" | "event";
  readonly apiType: string | null;
  readonly visibility: string | null;
  readonly endpoints: Readonly<Record<string, string>>;
}

type Detail<T> = { readonly value: T } | { readonly outcome: AlbReadOutcome };

export interface ApiEndpointReads {
  getRestApis(): Promise<AlbListing<RestApi>>;
  getStages(apiId: string): Promise<Detail<readonly { readonly name: string; readonly deploymentId: string | null }[]>>;
  getDomainNames(): Promise<AlbListing<RestDomain>>;
  getBasePathMappings(domainName: string, domainNameId: string | null): Promise<AlbListing<Mapping>>;
  getApis(): Promise<AlbListing<HttpApi>>;
  getV2DomainNames(): Promise<AlbListing<HttpDomain>>;
  getApiMappings(domainName: string): Promise<AlbListing<Mapping>>;
  listAppSyncDomainNames(): Promise<AlbListing<AppSyncDomain>>;
  getApiAssociation(
    domainName: string,
  ): Promise<Detail<{ readonly apiId: string | null; readonly status: string | null } | null>>;
  listGraphqlApis(): Promise<AlbListing<AppSyncApi>>;
  listEventApis(): Promise<AlbListing<AppSyncApi>>;
}

export interface ApiEndpointOutcome extends AlbReadOutcome {
  readonly service: ApiService;
  readonly operation: string;
}

// The mapping-only routing modes: the first version names it BASE_PATH_MAPPING_ONLY, the second API_MAPPING_ONLY.
const MAPPING_ONLY: ReadonlySet<string> = new Set(["BASE_PATH_MAPPING_ONLY", "API_MAPPING_ONLY"]);

export type MappedApiKind = "REST" | "HTTP" | "WEBSOCKET" | "unknown";

export interface JoinedMapping extends Mapping {
  readonly kind: MappedApiKind;
  readonly via: readonly ("base path mapping" | "API mapping")[];
}

/** The first of each identity: a page that repeats an item does not count it twice. */
function unique<T>(items: readonly T[], key: (item: T) => string): T[] {
  const seen = new Map<string, T>();
  for (const item of items) if (!seen.has(key(item))) seen.set(key(item), item);
  return [...seen.values()];
}

function listed(
  outcomes: ApiEndpointOutcome[],
  service: ApiService,
  operation: string,
  result: AlbListing<unknown>,
  none: string,
) {
  outcomes.push({
    service,
    operation,
    ...(result.complete && result.items.length === 0
      ? { status: "not-applicable", reason: none }
      : (result.outcome ?? { status: "partial", reason: "Listing incomplete", unreadInputs: 1 })),
  });
}

/** Reads every child of a parent listing, recording a gap for a parent listing that was cut short. */
function children(
  outcomes: ApiEndpointOutcome[],
  service: ApiService,
  operation: string,
  parent: AlbListing<unknown>,
  none: string,
) {
  if (!parent.complete) {
    outcomes.push({ service, operation, status: "partial", reason: "Parent listing incomplete", unreadInputs: 1 });
  } else if (parent.items.length === 0) {
    outcomes.push({ service, operation, status: "not-applicable", reason: none });
  }
}

export async function collectApiEndpointInventory(client: ApiEndpointReads) {
  const outcomes: ApiEndpointOutcome[] = [];
  const restListing = await client.getRestApis();
  const httpListing = await client.getApis();
  const restDomains = await client.getDomainNames();
  const httpDomains = await client.getV2DomainNames();
  // A REST API whose default endpoint is disabled serves no default endpoint: discovery of it alone is not coverage.
  const restItems = unique(restListing.items, ({ id }) => id);
  const served = { ...restListing, items: restItems.filter((api) => api.executeApiDisabled !== true) };
  const noneServed = restItems.length ? "Every REST API's default endpoint is disabled" : "No REST APIs returned";
  listed(outcomes, "APIGW", "GetRestApis", served, noneServed);
  listed(outcomes, "APIGWv2", "GetApis", httpListing, "No HTTP or WebSocket APIs returned");
  listed(outcomes, "APIGW", "GetDomainNames", restDomains, "No custom domains returned");
  listed(outcomes, "APIGWv2", "GetDomainNames", httpDomains, "No custom domains returned");

  const restApis = [];
  for (const api of restItems) {
    if (api.executeApiDisabled === true) {
      restApis.push({ api, stages: null });
      continue;
    }
    const stages = await client.getStages(api.id);
    outcomes.push({
      service: "APIGW",
      operation: "GetStages",
      ...("outcome" in stages ? stages.outcome : { status: "covered" }),
    });
    restApis.push({ api, stages: "value" in stages ? stages.value : null });
  }
  children(outcomes, "APIGW", "GetStages", served, noneServed);
  const httpApis = unique(httpListing.items, ({ id }) => id);
  const kinds = new Map<string, MappedApiKind>(restApis.map(({ api }) => [api.id, "REST"]));
  for (const api of httpApis) {
    kinds.set(api.id, api.protocolType === "HTTP" || api.protocolType === "WEBSOCKET" ? api.protocolType : "unknown");
  }

  const domains = new Map<
    string,
    {
      name: string;
      id: string | null;
      rest: RestDomain | null;
      v2: HttpDomain | null;
      mappings: JoinedMapping[];
      unread: number;
      routingMode: string | null;
    }
  >();
  const keyOf = (name: string, id: string | null) => JSON.stringify([name.toLowerCase(), id]);
  for (const rest of restDomains.items) {
    const key = keyOf(rest.domainName, rest.domainNameId);
    if (!domains.has(key))
      domains.set(key, {
        name: rest.domainName,
        id: rest.domainNameId,
        rest,
        v2: null,
        mappings: [],
        unread: 0,
        routingMode: null,
      });
  }
  for (const v2 of httpDomains.items) {
    const key = keyOf(v2.domainName, null);
    const known = domains.get(key);
    if (!known)
      domains.set(key, { name: v2.domainName, id: null, rest: null, v2, mappings: [], unread: 0, routingMode: null });
    else if (!known.v2) known.v2 = v2;
  }

  function join(
    domain: { mappings: JoinedMapping[]; unread: number },
    listing: AlbListing<Mapping>,
    via: JoinedMapping["via"][number],
  ) {
    if (!listing.complete) domain.unread++;
    for (const mapping of listing.items) {
      const known = domain.mappings.find(
        (row) => row.apiId === mapping.apiId && row.stage === mapping.stage && row.path === mapping.path,
      );
      if (known) {
        if (!known.via.includes(via))
          domain.mappings.splice(domain.mappings.indexOf(known), 1, { ...known, via: [...known.via, via] });
        continue;
      }
      domain.mappings.push({ ...mapping, kind: kinds.get(mapping.apiId) ?? "unknown", via: [via] });
    }
  }
  for (const domain of domains.values()) {
    if (domain.rest) {
      const result = await client.getBasePathMappings(domain.rest.domainName, domain.rest.domainNameId);
      outcomes.push({
        service: "APIGW",
        operation: "GetBasePathMappings",
        ...(result.outcome ?? { status: "covered" }),
      });
      join(domain, result, "base path mapping");
    }
    if (domain.v2) {
      const result = await client.getApiMappings(domain.v2.domainName);
      outcomes.push({ service: "APIGWv2", operation: "GetApiMappings", ...(result.outcome ?? { status: "covered" }) });
      join(domain, result, "API mapping");
    }
    const gap = (reason: string, cells: readonly (readonly [ApiService, string])[]) => {
      domain.unread++;
      for (const [service, operation] of cells) {
        outcomes.push({ service, operation, status: "partial", reason, unreadInputs: 1 });
      }
    };
    const mappingCells = [
      ...(domain.rest ? [["APIGW", "GetBasePathMappings"] as const] : []),
      ...(domain.v2 ? [["APIGWv2", "GetApiMappings"] as const] : []),
    ];
    // Either version may carry the routing mode; a rule-driven mode sends traffic by rules this report does not read.
    const modes = [domain.rest?.routingMode ?? null, domain.v2?.routingMode ?? null];
    domain.routingMode = modes.find((mode) => mode !== null && !MAPPING_ONLY.has(mode)) ?? modes.find(Boolean) ?? null;
    if (domain.routingMode !== null && !MAPPING_ONLY.has(domain.routingMode)) {
      gap("Routing rules decide where this domain sends traffic and were not read", mappingCells);
    }
    // A public domain appears in both versions' listings; a cut counterpart listing leaves its other mappings unread.
    const privateOnly = domain.rest !== null && domain.rest.endpointTypes.every((type) => type === "PRIVATE");
    if (!privateOnly && domain.rest && !domain.v2 && !httpDomains.complete) {
      gap("The second version's domain listing was incomplete, so this domain's API mappings were not read", [
        ["APIGWv2", "GetApiMappings"],
      ]);
    }
    if (!domain.rest && domain.v2 && !restDomains.complete) {
      gap("The first version's domain listing was incomplete, so this domain's base path mappings were not read", [
        ["APIGW", "GetBasePathMappings"],
      ]);
    }
    const unresolved = domain.mappings.filter(({ kind }) => kind === "unknown");
    domain.unread += unresolved.length;
    for (const [service, operation, via] of [
      ["APIGW", "GetBasePathMappings", "base path mapping"],
      ["APIGWv2", "GetApiMappings", "API mapping"],
    ] as const) {
      const count = unresolved.filter((mapping) => mapping.via.includes(via)).length;
      if (count === 0) continue;
      outcomes.push({
        service,
        operation,
        status: "partial",
        reason: "A mapped API was not returned by either API listing",
        unreadInputs: count,
      });
    }
  }
  children(outcomes, "APIGW", "GetBasePathMappings", restDomains, "No custom domains returned");
  children(outcomes, "APIGWv2", "GetApiMappings", httpDomains, "No custom domains returned");

  const appSyncListing = await client.listAppSyncDomainNames();
  const graphqlListing = await client.listGraphqlApis();
  const eventListing = await client.listEventApis();
  listed(outcomes, "AppSync", "ListDomainNames", appSyncListing, "No AppSync custom domains returned");
  listed(outcomes, "AppSync", "ListGraphqlApis", graphqlListing, "No GraphQL APIs returned");
  listed(outcomes, "AppSync", "ListApis", eventListing, "No Event APIs returned");
  const appSyncApis = unique([...graphqlListing.items, ...eventListing.items], ({ kind, id }) => `${kind}/${id}`);
  const appSyncDomains = [];
  for (const domain of unique(appSyncListing.items, ({ domainName }) => domainName.toLowerCase())) {
    const result = await client.getApiAssociation(domain.domainName);
    if ("outcome" in result) {
      outcomes.push({ service: "AppSync", operation: "GetApiAssociation", ...result.outcome });
      appSyncDomains.push({ domain, association: undefined, api: undefined });
      continue;
    }
    outcomes.push({ service: "AppSync", operation: "GetApiAssociation", status: "covered" });
    const apiId = result.value?.apiId ?? null;
    const api = apiId === null ? null : (appSyncApis.find(({ id }) => id === apiId) ?? undefined);
    if (apiId !== null && api === undefined) {
      outcomes.push({
        service: "AppSync",
        operation: "GetApiAssociation",
        status: "partial",
        reason: "The associated API was not returned by either AppSync listing",
        unreadInputs: 1,
      });
    }
    appSyncDomains.push({ domain, association: result.value, api });
  }
  children(outcomes, "AppSync", "GetApiAssociation", appSyncListing, "No AppSync custom domains returned");

  return {
    outcomes,
    restApis,
    httpApis,
    domains: [...domains.values()],
    appSyncDomains,
    appSyncApis,
  };
}

export type ApiEndpointInventory = Awaited<ReturnType<typeof collectApiEndpointInventory>>;
