import { expect, it, vi } from "vitest";
import type { HttpRequest, HttpResponse } from "../../awslite/http.js";
import { apiGatewayEndpointsClient } from "../../awslite/svc/apigateway-endpoints.js";
import { appSyncClient } from "../../awslite/svc/appsync.js";
import { assessCoverage, coverageSurfaces } from "../../pq/coverage.js";
import { renderPostQuantumReport } from "../../render/post-quantum.js";
import { addApiEndpointSurfaces, apiEndpointReadsFrom } from "../../run/pq-api-endpoints.js";
import type { CloudFrontPostQuantumReport } from "../../run/pq-cloudfront.js";
import { answer, Fake, jsonAnswer, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";

const account = "111122223333";
const timestamp = "2026-12-07T12:00:00Z";
const SURFACES = ["08", "09", "10", "39"];

function base(regions: readonly string[]): CloudFrontPostQuantumReport {
  const scope = { account, regions, requestedSurfaceIds: [], eligibility: [], clustersRequested: [], outcomes: [] };
  return {
    account,
    regions: [...regions],
    timestamp,
    coverage: assessCoverage(scope),
    outcomes: [],
    listeners: [],
    classicListeners: [],
    passthrough: [],
    excluded: [],
    cloudFrontViewers: [],
    cloudFrontOrigins: [],
    cloudFrontTenants: [],
  } as unknown as CloudFrontPostQuantumReport;
}

const failure = (status: number, code: string): HttpResponse =>
  answer(status, JSON.stringify({ message: "fixture" }), {
    "x-amzn-ErrorType": code,
    "content-type": "application/json",
  });
const DENIED = failure(403, "AccessDeniedException");
const json = (body: unknown) => jsonAnswer(body, 200, "application/json");

const certificate = (id: string) => `arn:aws:acm:eu-west-1:${account}:certificate/${id}`;

// One account with every subtype the register rows name: REST regional, private and edge APIs (one with its
// default endpoint disabled), HTTP and WebSocket APIs, a domain both API versions list, a domain with two endpoint
// types, a domain with mutual TLS, a private domain, an AppSync domain with and without an association, and GraphQL
// and Event APIs. The first REST page repeats an item on the second page.
const FIXTURE: Record<string, (url: URL) => unknown> = {
  "apigateway GET /restapis": (url) =>
    url.searchParams.get("position") === "p2"
      ? {
          item: [
            {
              id: "rest1",
              name: "never read",
              endpointConfiguration: { types: ["REGIONAL"] },
              securityPolicy: "TLS_1_0",
              apiStatus: "AVAILABLE",
            },
            {
              id: "edge1",
              endpointConfiguration: { types: ["EDGE"] },
              securityPolicy: "TLS_1_2",
              disableExecuteApiEndpoint: false,
            },
            {
              id: "off1",
              endpointConfiguration: { types: ["REGIONAL"] },
              securityPolicy: "TLS_1_2",
              disableExecuteApiEndpoint: true,
            },
            {
              id: "ext1",
              endpointConfiguration: { types: ["REGIONAL"] },
              securityPolicy: "SecurityPolicy_TLS13_1_2_Ext2_PQ_2025_09",
              endpointAccessMode: "STRICT",
            },
          ],
        }
      : {
          item: [
            {
              id: "rest1",
              policy: '{"Statement":[]}',
              endpointConfiguration: { types: ["REGIONAL"] },
              securityPolicy: "TLS_1_0",
              disableExecuteApiEndpoint: false,
              apiStatus: "AVAILABLE",
            },
            {
              id: "priv1",
              endpointConfiguration: { types: ["PRIVATE"] },
              securityPolicy: "SecurityPolicy_TLS13_1_2_PQ_2025_09",
              endpointAccessMode: "STRICT",
              apiStatus: "UPDATING",
            },
          ],
          position: "p2",
        },
  "apigateway GET /restapis/rest1/stages": () => ({
    item: [{ stageName: "prod", deploymentId: "dep1", variables: { key: "never read" } }],
  }),
  "apigateway GET /restapis/priv1/stages": () => ({ item: [] }),
  "apigateway GET /restapis/edge1/stages": () => ({ item: [{ stageName: "live", deploymentId: "dep2" }] }),
  "apigateway GET /restapis/off1/stages": () => ({ item: [] }),
  "apigateway GET /restapis/ext1/stages": () => ({ item: [] }),
  "apigateway GET /domainnames": () => ({
    item: [
      {
        domainName: "api.example.com",
        domainNameArn: "arn:aws:apigateway:eu-west-1::/domainnames/api.example.com",
        endpointConfiguration: { types: ["REGIONAL"] },
        securityPolicy: "TLS_1_2",
        domainNameStatus: "AVAILABLE",
        regionalCertificateArn: certificate("regional"),
        regionalDomainName: "d-abc.execute-api.eu-west-1.amazonaws.com",
        routingMode: "BASE_PATH_MAPPING_ONLY",
        policy: '{"Statement":[]}',
      },
      {
        domainName: "mixed.example.com",
        endpointConfiguration: { types: ["EDGE", "REGIONAL"] },
        securityPolicy: "TLS_1_2",
        certificateArn: certificate("edge"),
        regionalCertificateArn: certificate("mixed"),
        distributionDomainName: "d111.cloudfront.net",
      },
      {
        domainName: "mtls.example.com",
        endpointConfiguration: { types: ["REGIONAL"] },
        securityPolicy: "TLS_1_2",
        regionalCertificateArn: certificate("mtls"),
        mutualTlsAuthentication: {
          truststoreUri: "s3://trust-fixture/store.pem",
          truststoreVersion: "v1",
          truststoreWarnings: ["fixture"],
        },
      },
      {
        domainName: "private.example.com",
        domainNameId: "abcd1234",
        endpointConfiguration: { types: ["PRIVATE"] },
        securityPolicy: "SecurityPolicy_TLS13_1_3_2025_09",
        endpointAccessMode: "STRICT",
        certificateArn: certificate("private"),
        managementPolicy: '{"Statement":[]}',
      },
    ],
  }),
  "apigateway GET /domainnames/api.example.com/basepathmappings": () => ({
    item: [
      { basePath: "(none)", restApiId: "rest1", stage: "prod" },
      { basePath: "chat", restApiId: "ws1", stage: "live" },
    ],
  }),
  "apigateway GET /domainnames/mixed.example.com/basepathmappings": () => ({
    item: [{ basePath: "v1", restApiId: "rest1", stage: "prod" }],
  }),
  "apigateway GET /domainnames/mtls.example.com/basepathmappings": () => ({ item: [] }),
  "apigateway GET /domainnames/private.example.com/basepathmappings": (url) => {
    expect(url.searchParams.get("domainNameId")).toBe("abcd1234");
    return { item: [{ basePath: "(none)", restApiId: "priv1", stage: "prod" }] };
  },
  "apigateway GET /v2/apis": () => ({
    items: [
      {
        apiId: "http1",
        protocolType: "HTTP",
        apiEndpoint: "https://http1.execute-api.eu-west-1.amazonaws.com",
        name: "never read",
      },
      {
        apiId: "ws1",
        protocolType: "WEBSOCKET",
        apiEndpoint: "wss://ws1.execute-api.eu-west-1.amazonaws.com",
        disableExecuteApiEndpoint: false,
      },
    ],
  }),
  "apigateway GET /v2/domainnames": () => ({
    items: [
      {
        domainName: "api.example.com",
        domainNameConfigurations: [
          {
            endpointType: "REGIONAL",
            securityPolicy: "TLS_1_2",
            certificateArn: certificate("regional"),
            domainNameStatus: "AVAILABLE",
          },
        ],
      },
      {
        domainName: "mixed.example.com",
        domainNameConfigurations: [
          { endpointType: "EDGE", securityPolicy: "TLS_1_2" },
          { endpointType: "REGIONAL", securityPolicy: "TLS_1_2" },
        ],
      },
      {
        domainName: "mtls.example.com",
        domainNameConfigurations: [{ endpointType: "REGIONAL", securityPolicy: "TLS_1_2" }],
      },
    ],
  }),
  "apigateway GET /v2/domainnames/api.example.com/apimappings": () => ({
    items: [
      { apiId: "rest1", apiMappingKey: "", stage: "prod" },
      { apiId: "http1", apiMappingKey: "orders", stage: "$default" },
    ],
  }),
  "apigateway GET /v2/domainnames/mixed.example.com/apimappings": () => ({ items: [] }),
  "apigateway GET /v2/domainnames/mtls.example.com/apimappings": () => ({ items: [] }),
  "appsync GET /v1/domainnames": () => ({
    domainNameConfigs: [
      {
        domainName: "graph.example.com",
        certificateArn: certificate("graph"),
        appsyncDomainName: "d222.cloudfront.net",
        description: "never read",
      },
      { domainName: "spare.example.com", certificateArn: certificate("spare") },
    ],
  }),
  "appsync GET /v1/domainnames/graph.example.com/apiassociation": () => ({
    apiAssociation: { domainName: "graph.example.com", apiId: "gql1", associationStatus: "SUCCESS" },
  }),
  "appsync GET /v1/domainnames/spare.example.com/apiassociation": () => failure(404, "NotFoundException"),
  "appsync GET /v1/apis": () => ({
    graphqlApis: [
      {
        apiId: "gql1",
        arn: `arn:aws:appsync:eu-west-1:${account}:apis/gql1`,
        apiType: "GRAPHQL",
        visibility: "GLOBAL",
        uris: { GRAPHQL: "https://gql1.appsync-api.eu-west-1.amazonaws.com/graphql" },
        authenticationType: "API_KEY",
      },
    ],
  }),
  "appsync GET /v2/apis": () => ({
    apis: [
      {
        apiId: "evt1",
        apiArn: `arn:aws:appsync:eu-west-1:${account}:apis/evt1`,
        dns: { HTTP: "evt1.appsync-api.eu-west-1.amazonaws.com" },
      },
    ],
  }),
};

const EMPTY: Record<string, unknown> = {
  "apigateway GET /restapis": { item: [] },
  "apigateway GET /domainnames": { item: [] },
  "apigateway GET /v2/apis": { items: [] },
  "apigateway GET /v2/domainnames": { items: [] },
  "appsync GET /v1/domainnames": { domainNameConfigs: [] },
  "appsync GET /v1/apis": { graphqlApis: [] },
  "appsync GET /v2/apis": { apis: [] },
};

type Routes = Record<string, (url: URL) => unknown>;

function key(request: HttpRequest): { key: string; url: URL } {
  const url = new URL(`${request.path}?${request.queryString}`, `https://${request.host}`);
  const service = request.host.split(".")[0] ?? "";
  return { key: `${service} ${request.method} ${decodeURIComponent(url.pathname)}`, url };
}

function fake(routes: (region: string) => Routes) {
  return new Fake((request) => {
    const region = request.host.split(".")[1] ?? "";
    const { key: route, url } = key(request);
    const handler = routes(region)[route];
    if (!handler) throw new Error(`unexpected request ${route} in ${region}`);
    const body = handler(url);
    return body && typeof body === "object" && "status" in body && "headers" in body
      ? (body as HttpResponse)
      : json(body);
  });
}

async function scan(regions: readonly string[], routes: (region: string) => Routes) {
  const transport = fake(routes);
  const ready = vi.fn(() => Promise.resolve());
  const report = await addApiEndpointSurfaces(base(regions), (region) =>
    apiEndpointReadsFrom(
      apiGatewayEndpointsClient({ ...serviceOptions(transport.transport), region }),
      appSyncClient({ ...serviceOptions(transport.transport), region }),
      ready,
    ),
  );
  return { report, transport, ready };
}

const empty = (): Routes => Object.fromEntries(Object.entries(EMPTY).map(([route, body]) => [route, () => body]));

function cell(
  report: Awaited<ReturnType<typeof scan>>["report"],
  surface: string,
  service: string,
  operation: string,
  region = "eu-west-1",
) {
  const row = report.coverage.surfaces.find(({ surface: s }) => s.id === surface);
  return row?.cells.find(
    (c) =>
      c.service === service &&
      c.operation === operation &&
      c.location.scope === "regional" &&
      c.location.region === region,
  );
}

it("reads REST, HTTP and WebSocket endpoints apart, joins each domain to the APIs behind it, and counts a repeated item once", async () => {
  const { report, transport, ready } = await scan(["eu-west-1"], () => FIXTURE);
  expect(ready.mock.calls.length).toBe(transport.requests.length);
  expect(transport.requests.every(({ method }) => method === "GET")).toBe(true);
  expect(report.apiDefaultEndpoints.map(({ id, kind, state }) => [id, kind, state])).toEqual([
    ["rest1", "REST", "enabled"],
    ["priv1", "REST", "enablement not returned"],
    ["edge1", "REST", "enabled"],
    ["off1", "REST", "disabled"],
    ["ext1", "REST", "enablement not returned"],
    ["http1", "HTTP", "enablement not returned"],
    ["ws1", "WEBSOCKET", "enabled"],
  ]);
  const [rest1, priv1, edge1, off1, ext1, http1] = report.apiDefaultEndpoints;
  expect(rest1?.finding?.exposure).toBe("internet-facing");
  expect(rest1?.protocols).toEqual(["TLS1.3", "TLS1.2", "TLS1.1", "TLS1.0"]);
  expect(rest1?.stages).toEqual([{ name: "prod", deploymentId: "dep1" }]);
  expect(rest1?.finding?.evidence.configured).toMatchObject({
    policyName: "TLS_1_0",
    confidence: "documented",
    source: "provider's published policy table",
    complete: false,
  });
  expect(rest1?.remedy).toMatchObject({
    kind: "guided",
    policies: expect.arrayContaining(["SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09"]),
  });
  expect(priv1?.finding?.exposure).toBe("private");
  expect(priv1?.configurationScope).toBe("a change is still being applied");
  expect(priv1?.hybridKeyExchangeDocumented).toBe(true);
  expect(priv1?.remedy?.kind).toBe("none-yet");
  // The edge table lists TLS_1_2 for custom domains only, so an edge-optimized API with it stays unknown.
  expect(edge1?.protocols).toEqual([]);
  expect(edge1?.remedy).toMatchObject({ kind: "none-yet", policies: [] });
  expect(off1?.finding).toBeUndefined();
  expect(http1?.finding?.evidence.configured).toMatchObject({
    policyName: "TLS_1_2",
    confidence: "documented",
    source: "provider's published policy statement",
  });
  expect(http1?.remedy?.kind).toBe("none-yet");
  // A policy name the API accepts but the published table does not list stays unknown, never inferred from its name.
  expect(ext1?.protocols).toEqual([]);
  expect(ext1?.limitation).toBe("Policy not in the provider's published table for this endpoint type");
  expect(ext1?.finding?.evidence.configured).toMatchObject({ confidence: "direct", protocolVersion: "unknown" });

  const domains = report.apiCustomDomains.map(({ domainName, endpointType, listedBy }) => [
    domainName,
    endpointType,
    listedBy.length,
  ]);
  expect(domains).toEqual([
    ["api.example.com", "REGIONAL", 2],
    ["mixed.example.com", "EDGE", 2],
    ["mixed.example.com", "REGIONAL", 2],
    ["mtls.example.com", "REGIONAL", 2],
    ["private.example.com", "PRIVATE", 1],
  ]);
  const [api, mixedEdge, mixedRegional, mtls, privateDomain] = report.apiCustomDomains;
  expect(api?.apis.map(({ apiId, kind, path, via }) => [apiId, kind, path, via])).toEqual([
    ["rest1", "REST", "", ["base path mapping", "API mapping"]],
    ["ws1", "WEBSOCKET", "chat", ["base path mapping"]],
    ["http1", "HTTP", "orders", ["API mapping"]],
  ]);
  expect(api?.remedy.notes).toContain(
    "An enhanced policy cannot be set while an HTTP or WebSocket API is mapped to this domain",
  );
  expect(api?.certificateFindings.map(({ component }) => component?.id)).toEqual([certificate("regional")]);
  expect(mixedEdge?.certificate).toBe(certificate("edge"));
  expect(mixedEdge?.host).toBe("d111.cloudfront.net");
  expect(mixedRegional?.certificate).toBe(certificate("mixed"));
  expect(mixedRegional?.remedy).toMatchObject({ kind: "none-yet" });
  expect(mixedRegional?.remedy.notes).toContain(
    "The provider does not change the policy of a domain with two endpoint types",
  );
  expect(mtls?.mutualTls).toEqual({
    truststoreUri: "s3://trust-fixture/store.pem",
    truststoreVersion: "v1",
    warnings: 1,
  });
  expect(mtls?.trustStoreFindings.map(({ component }) => component?.kind)).toEqual(["mtls-anchor"]);
  expect(privateDomain?.finding.exposure).toBe("private");
  expect(privateDomain?.remedy.notes[0]).toContain("hybrid key exchange");

  expect(report.appSyncDomains.map(({ domainName, association }) => [domainName, association])).toEqual([
    ["graph.example.com", { apiId: "gql1", status: "SUCCESS", kind: "graphql" }],
    ["spare.example.com", "none"],
  ]);
  expect(report.appSyncDomains[0]?.finding.exposure).toBe("internet-facing");
  expect(report.appSyncEndpoints.map(({ id, kind }) => [id, kind])).toEqual([
    ["gql1", "graphql"],
    ["evt1", "event"],
  ]);

  // No row claims a known algorithm: the provider publishes no group for these endpoints.
  for (const row of [
    ...report.apiDefaultEndpoints.flatMap(({ classification }) => (classification ? [classification] : [])),
    ...report.apiCustomDomains.map(({ classification }) => classification),
    ...report.appSyncDomains.map(({ classification }) => classification),
    ...report.appSyncEndpoints.map(({ classification }) => classification),
  ]) {
    expect(row.configured.choices.every(({ match }) => match === "unknown")).toBe(true);
    expect(row.observed.status).toBe("unknown");
  }
  for (const surface of SURFACES) {
    expect(report.coverage.surfaces.find(({ surface: s }) => s.id === surface)?.status).toBe(
      "visible-but-algorithm-unknown",
    );
  }
  expect(report.coverage.unmatchedOutcomes).toEqual([]);
  expect(JSON.stringify(report)).not.toContain("never read");
  expect(JSON.stringify(report)).not.toContain("Statement");

  const html = renderPostQuantumReport(report);
  expect(html.match(/<caption>[^<]*<\/caption>/g)?.slice(-3)).toEqual([
    "<caption>Default endpoint security policies</caption>",
    "<caption>Custom domain policies and the APIs behind them</caption>",
    "<caption>AppSync custom domains and default endpoints</caption>",
  ]);
  expect(html).toContain('<th scope="row"><code>api.example.com</code>');
  expect(html).toContain("Fixed by the provider, from its published documentation");
  expect(html).toContain("Handshake not observed");
  expect(html).not.toContain("undefined");
  expect(html).not.toMatch(/negotiates|is safe/);
});

it("records a region whose reads are denied apart from a region that answered, and never counts it as empty", async () => {
  const { report } = await scan(["eu-west-1", "us-west-2"], (region) =>
    region === "us-west-2" ? Object.fromEntries(Object.keys(EMPTY).map((route) => [route, () => DENIED])) : empty(),
  );
  for (const [surface, service, operation] of [
    ["08", "APIGW", "GetRestApis"],
    ["09", "APIGW", "GetDomainNames"],
    ["10", "APIGWv2", "GetApis"],
    ["39", "AppSync", "ListDomainNames"],
  ] as const) {
    expect(cell(report, surface, service, operation, "us-west-2")?.status).toBe("access-denied");
    expect(cell(report, surface, service, operation, "eu-west-1")?.status).toBe("not-applicable");
  }
  for (const surface of SURFACES) {
    expect(report.coverage.surfaces.find(({ surface: s }) => s.id === surface)?.status).toBe("access-denied");
  }
});

it("leaves every surface out of the denominator when an account has none of these endpoints", async () => {
  const { report } = await scan(["eu-west-1"], empty);
  expect(report.apiDefaultEndpoints).toEqual([]);
  for (const surface of SURFACES) {
    const row = report.coverage.surfaces.find(({ surface: s }) => s.id === surface);
    expect(row?.status, surface).toBe("not-applicable");
    expect(row?.cells.every(({ outcomes }) => outcomes.every(({ reason }) => reason))).toBe(true);
  }
  expect(report.coverage.denominator).toBe(0);
});

it("marks a cut listing partial with at least one unread input and still shows the items it read", async () => {
  const { report } = await scan(["eu-west-1"], () => ({
    ...FIXTURE,
    "apigateway GET /restapis": (url) =>
      url.searchParams.get("position") ? failure(500, "InternalFailure") : FIXTURE["apigateway GET /restapis"]?.(url),
  }));
  expect(report.apiDefaultEndpoints.filter(({ kind }) => kind === "REST").map(({ id }) => id)).toEqual([
    "rest1",
    "priv1",
  ]);
  const listing = cell(report, "08", "APIGW", "GetRestApis");
  expect(listing?.status).toBe("not-looked-at");
  expect(listing?.unreadInputs).toBeGreaterThan(0);
  expect(cell(report, "08", "APIGW", "GetStages")?.outcomes.map(({ reason }) => reason)).toContain(
    "Parent listing incomplete",
  );
});

it("keeps routing rules, unresolved mappings and two disagreeing policy values as gaps or unknowns", async () => {
  const { report } = await scan(["eu-west-1"], () => ({
    ...FIXTURE,
    "apigateway GET /domainnames": () => ({
      item: [
        {
          domainName: "rules.example.com",
          endpointConfiguration: { types: ["REGIONAL"] },
          securityPolicy: "TLS_1_2",
          routingMode: "ROUTING_RULE_ONLY",
        },
        {
          domainName: "api.example.com",
          endpointConfiguration: { types: ["REGIONAL"] },
          securityPolicy: "SecurityPolicy_TLS13_1_3_2025_09",
        },
      ],
    }),
    "apigateway GET /domainnames/rules.example.com/basepathmappings": () => ({
      item: [{ restApiId: "gone1", stage: "prod" }],
    }),
    "apigateway GET /domainnames/api.example.com/basepathmappings": () => ({ item: [] }),
    "apigateway GET /v2/domainnames": () => ({
      items: [
        {
          domainName: "api.example.com",
          domainNameConfigurations: [{ endpointType: "REGIONAL", securityPolicy: "TLS_1_2" }],
        },
      ],
    }),
    "apigateway GET /v2/domainnames/api.example.com/apimappings": () => ({ items: [] }),
  }));
  const [rules, api] = report.apiCustomDomains;
  expect(rules?.mappingsComplete).toBe(false);
  expect(rules?.apis).toEqual([
    { apiId: "gone1", stage: "prod", path: "", kind: "unknown", via: ["base path mapping"] },
  ]);
  const mappings = cell(report, "09", "APIGW", "GetBasePathMappings");
  expect(mappings?.status).toBe("not-looked-at");
  expect(mappings?.unreadInputs).toBe(2);
  expect(mappings?.outcomes.map(({ reason }) => reason)).toEqual(
    expect.arrayContaining([
      "Routing rules decide where this domain sends traffic and were not read",
      "A mapped API was not returned by either API listing",
    ]),
  );
  expect(api?.policy).toBeNull();
  expect(api?.restPolicy).toBe("SecurityPolicy_TLS13_1_3_2025_09");
  expect(api?.v2Policy).toBe("TLS_1_2");
  expect(api?.finding.evidence.configured).toBeUndefined();
  expect(api?.limitation).toBe("The two API versions return different policies for this domain");
});

it("takes a page-limited listing to every page and reads each private domain with its identifier", async () => {
  const { transport } = await scan(["eu-west-1"], () => FIXTURE);
  const pages = transport.requests.filter(({ host, path }) => host.startsWith("apigateway.") && path === "/restapis");
  expect(pages.map(({ queryString }) => new URLSearchParams(queryString).get("position"))).toEqual([null, "p2"]);
  expect(pages.every(({ queryString }) => new URLSearchParams(queryString).get("limit") === "500")).toBe(true);
  const appSync = transport.requests.filter(({ host, path }) => host.startsWith("appsync.") && path === "/v1/apis");
  expect(new URLSearchParams(appSync[0]?.queryString).get("maxResults")).toBe("25");
});

// Every read the four register rows name fails alone in turn: its own cell shows the failure, and no cell anywhere
// says covered for what that read would have fed.
const READS = coverageSurfaces
  .filter(({ id }) => SURFACES.includes(id))
  .flatMap(({ id, inputs }) => inputs.map(({ service, operation }) => ({ surface: id, service, operation })));

const ROUTE_OF: Record<string, string> = {
  "APIGW GetRestApis": "apigateway GET /restapis",
  "APIGW GetStages": "apigateway GET /restapis/rest1/stages",
  "APIGW GetDomainNames": "apigateway GET /domainnames",
  "APIGW GetBasePathMappings": "apigateway GET /domainnames/api.example.com/basepathmappings",
  "APIGWv2 GetApis": "apigateway GET /v2/apis",
  "APIGWv2 GetDomainNames": "apigateway GET /v2/domainnames",
  "APIGWv2 GetApiMappings": "apigateway GET /v2/domainnames/api.example.com/apimappings",
  "AppSync ListDomainNames": "appsync GET /v1/domainnames",
  "AppSync GetApiAssociation": "appsync GET /v1/domainnames/graph.example.com/apiassociation",
  "AppSync ListGraphqlApis": "appsync GET /v1/apis",
  "AppSync ListApis": "appsync GET /v2/apis",
};

it.each([
  ["denied", DENIED, "access-denied"],
  ["throttled past the retries", failure(429, "TooManyRequestsException"), "not-looked-at"],
  ["malformed", answer(200, "{not json", { "content-type": "application/json" }), "not-looked-at"],
] as const)(
  "each register read %s alone becomes that read's gap",
  async (_, response, expected) => {
    expect(READS.length).toBe(14);
    for (const { surface, service, operation } of READS) {
      const route = ROUTE_OF[`${service} ${operation}`];
      expect(route, `${service} ${operation}`).toBeDefined();
      const { report } = await scan(["eu-west-1"], () => ({ ...FIXTURE, [route as string]: () => response }));
      const failed = cell(report, surface, service, operation);
      expect(failed?.status, `${service} ${operation}`).toBe(expected);
      expect(failed?.unreadInputs, `${service} ${operation}`).toBeGreaterThan(0);
    }
  },
  120_000,
);

// A 200 answer that does not name its collection, or names both forms, is a gap; only a named empty collection is
// an affirmative absence. The first API version's embedded form is read like the direct one.
it.each(Object.keys(EMPTY))("a 200 answer to %s without its collection is a gap, never an absence", async (route) => {
  const { report } = await scan(["eu-west-1"], () => ({ ...empty(), [route]: () => ({ unexpected: [] }) }));
  const operation = {
    "apigateway GET /restapis": ["08", "APIGW", "GetRestApis"],
    "apigateway GET /domainnames": ["09", "APIGW", "GetDomainNames"],
    "apigateway GET /v2/apis": ["10", "APIGWv2", "GetApis"],
    "apigateway GET /v2/domainnames": ["10", "APIGWv2", "GetDomainNames"],
    "appsync GET /v1/domainnames": ["39", "AppSync", "ListDomainNames"],
    "appsync GET /v1/apis": ["39", "AppSync", "ListGraphqlApis"],
    "appsync GET /v2/apis": ["39", "AppSync", "ListApis"],
  }[route] as [string, string, string];
  const read = cell(report, ...operation);
  expect(read?.status, route).toBe("not-looked-at");
  expect(read?.unreadInputs, route).toBeGreaterThan(0);
  expect(report.coverage.surfaces.find(({ surface }) => surface.id === operation[0])?.status).toBe("not-looked-at");
});

it("reads the embedded first-version collection and refuses an answer that carries both forms", async () => {
  const api = { id: "emb1", endpointConfiguration: { types: ["REGIONAL"] }, securityPolicy: "TLS_1_2" };
  const embedded = await scan(["eu-west-1"], () => ({
    ...empty(),
    "apigateway GET /restapis": () => ({ _embedded: { item: [api] } }),
    "apigateway GET /restapis/emb1/stages": () => ({ _embedded: { item: [{ stageName: "prod" }] } }),
  }));
  expect(embedded.report.apiDefaultEndpoints.map(({ id, stages }) => [id, stages])).toEqual([
    ["emb1", [{ name: "prod", deploymentId: null }]],
  ]);
  const both = await scan(["eu-west-1"], () => ({
    ...empty(),
    "apigateway GET /restapis": () => ({ item: [], _embedded: { item: [api] } }),
  }));
  expect(cell(both.report, "08", "APIGW", "GetRestApis")?.status).toBe("not-looked-at");
});

it("reads an association answer without its API as a gap, never as no association", async () => {
  const { report } = await scan(["eu-west-1"], () => ({
    ...FIXTURE,
    "appsync GET /v1/domainnames/graph.example.com/apiassociation": () => ({
      apiAssociation: { associationStatus: "SUCCESS" },
    }),
  }));
  const graph = report.appSyncDomains.find(({ domainName }) => domainName === "graph.example.com");
  expect(graph?.association).toBe("not read");
  expect(cell(report, "39", "AppSync", "GetApiAssociation")?.status).toBe("not-looked-at");
  expect(renderPostQuantumReport(report)).toContain("Association not read");
});

it("takes the routing mode from either API version and a cut counterpart listing as unread mappings", async () => {
  const ruled = await scan(["eu-west-1"], () => ({
    ...empty(),
    "apigateway GET /v2/domainnames": () => ({
      items: [
        {
          domainName: "rules.example.com",
          routingMode: "ROUTING_RULE_ONLY",
          domainNameConfigurations: [{ endpointType: "REGIONAL", securityPolicy: "TLS_1_2" }],
        },
        {
          domainName: "both.example.com",
          routingMode: "ROUTING_RULE_THEN_BASE_PATH_MAPPING",
          domainNameConfigurations: [{ endpointType: "REGIONAL", securityPolicy: "TLS_1_2" }],
        },
      ],
    }),
    "apigateway GET /domainnames": () => ({
      item: [
        { domainName: "both.example.com", endpointConfiguration: { types: ["REGIONAL"] }, securityPolicy: "TLS_1_2" },
      ],
    }),
    "apigateway GET /domainnames/both.example.com/basepathmappings": () => ({ item: [] }),
    "apigateway GET /v2/domainnames/rules.example.com/apimappings": () => ({ items: [] }),
    "apigateway GET /v2/domainnames/both.example.com/apimappings": () => ({ items: [] }),
  }));
  expect(
    ruled.report.apiCustomDomains.map(({ domainName, mappingsComplete, routingMode }) => [
      domainName,
      mappingsComplete,
      routingMode,
    ]),
  ).toEqual([
    ["both.example.com", false, "ROUTING_RULE_THEN_BASE_PATH_MAPPING"],
    ["rules.example.com", false, "ROUTING_RULE_ONLY"],
  ]);
  expect(cell(ruled.report, "10", "APIGWv2", "GetApiMappings")?.status).toBe("not-looked-at");
  expect(cell(ruled.report, "09", "APIGW", "GetBasePathMappings")?.status).toBe("not-looked-at");

  const denied = await scan(["eu-west-1"], () => ({
    ...empty(),
    "apigateway GET /domainnames": () => ({
      item: [
        { domainName: "api.example.com", endpointConfiguration: { types: ["REGIONAL"] }, securityPolicy: "TLS_1_2" },
      ],
    }),
    "apigateway GET /domainnames/api.example.com/basepathmappings": () => ({ item: [] }),
    "apigateway GET /v2/domainnames": () => DENIED,
  }));
  expect(denied.report.apiCustomDomains[0]?.mappingsComplete).toBe(false);
  expect(denied.report.apiCustomDomains[0]?.remedy.kind).toBe("none-yet");

  const cut = await scan(["eu-west-1"], () => ({
    ...empty(),
    "apigateway GET /domainnames": (url) =>
      url.searchParams.get("position") ? failure(500, "InternalFailure") : { item: [], position: "p2" },
    "apigateway GET /v2/domainnames": () => ({
      items: [
        {
          domainName: "v2.example.com",
          domainNameConfigurations: [{ endpointType: "REGIONAL", securityPolicy: "TLS_1_2" }],
        },
      ],
    }),
    "apigateway GET /v2/domainnames/v2.example.com/apimappings": () => ({ items: [] }),
  }));
  expect(cut.report.apiCustomDomains[0]?.mappingsComplete).toBe(false);
  expect(cell(cut.report, "09", "APIGW", "GetBasePathMappings")?.outcomes.map(({ reason }) => reason)).toContain(
    "The first version's domain listing was incomplete, so this domain's base path mappings were not read",
  );
});

it("guides a policy change only from a known listed policy with every input read, and keeps a BASIC endpoint's mode valid", async () => {
  const domain = (name: string, extra: Record<string, unknown> = {}) => ({
    domainName: name,
    endpointConfiguration: { types: ["REGIONAL"] },
    securityPolicy: "TLS_1_2",
    ...extra,
  });
  const { report } = await scan(["eu-west-1"], () => ({
    ...empty(),
    "apigateway GET /domainnames": () => ({
      item: [
        domain("basic.example.com", { endpointAccessMode: "BASIC" }),
        domain("strict.example.com", { endpointAccessMode: "STRICT" }),
        domain("odd.example.com", { securityPolicy: "SecurityPolicy_TLS13_1_2_Ext2_PQ_2025_09" }),
        domain("none.example.com", { securityPolicy: undefined }),
      ],
    }),
    "apigateway GET /domainnames/basic.example.com/basepathmappings": () => ({ item: [] }),
    "apigateway GET /domainnames/strict.example.com/basepathmappings": () => ({ item: [] }),
    "apigateway GET /domainnames/odd.example.com/basepathmappings": () => ({ item: [] }),
    "apigateway GET /domainnames/none.example.com/basepathmappings": () => ({ item: [] }),
    "apigateway GET /v2/domainnames": () => ({
      items: [
        {
          domainName: "v2only.example.com",
          domainNameConfigurations: [{ endpointType: "REGIONAL", securityPolicy: "TLS_1_2" }],
        },
      ],
    }),
    "apigateway GET /v2/domainnames/v2only.example.com/apimappings": () => ({ items: [] }),
  }));
  const remedy = (name: string) => report.apiCustomDomains.find(({ domainName }) => domainName === name)?.remedy;
  expect(remedy("basic.example.com")?.kind).toBe("guided");
  expect(remedy("basic.example.com")?.notes.join(" ")).toContain("BASIC remains valid");
  expect(remedy("strict.example.com")?.notes).toContain("Keep the endpoint access mode STRICT");
  expect(remedy("odd.example.com")).toMatchObject({ kind: "none-yet" });
  expect(remedy("none.example.com")?.notes).toEqual(["The current policy is not known, so no change can be judged"]);
  expect(remedy("v2only.example.com")?.kind).toBe("none-yet");
  for (const row of report.apiCustomDomains) expect(row.remedy.notes.join(" ")).not.toMatch(/needs the strict/i);
});

it.each([
  ["401", failure(401, "UnauthorizedException")],
  ["403", DENIED],
] as const)("records AppSync's %s refusal of an API listing as access denied", async (_, response) => {
  for (const [route, operation] of [
    ["appsync GET /v1/apis", "ListGraphqlApis"],
    ["appsync GET /v2/apis", "ListApis"],
  ] as const) {
    const { report } = await scan(["eu-west-1"], () => ({ ...empty(), [route]: () => response }));
    expect(cell(report, "39", "AppSync", operation)?.status, operation).toBe("access-denied");
  }
});

it("leaves a region whose REST APIs all have their default endpoint disabled out of the denominator", async () => {
  const { report, transport } = await scan(["eu-west-1"], () => ({
    ...empty(),
    "apigateway GET /restapis": () => ({
      item: [{ id: "off1", endpointConfiguration: { types: ["REGIONAL"] }, disableExecuteApiEndpoint: true }],
    }),
  }));
  expect(transport.requests.some(({ path }) => path.endsWith("/stages"))).toBe(false);
  expect(report.coverage.surfaces.find(({ surface }) => surface.id === "08")?.status).toBe("not-applicable");
  expect(report.coverage.denominator).toBe(0);
  expect(report.apiDefaultEndpoints.map(({ id, state }) => [id, state])).toEqual([["off1", "disabled"]]);
});

it("reads one embedded record, follows the embedded next link, and reads the embedded basepath spelling", async () => {
  const api = (id: string) => ({ id, endpointConfiguration: { types: ["REGIONAL"] }, securityPolicy: "TLS_1_2" });
  const { report, transport } = await scan(["eu-west-1"], () => ({
    ...empty(),
    "apigateway GET /restapis": (url) =>
      url.searchParams.get("position") === "pos2"
        ? { _embedded: { item: api("two2") } }
        : { _links: { next: { href: "/restapis?limit=500&position=pos2" } }, _embedded: { item: [api("one1")] } },
    "apigateway GET /restapis/one1/stages": () => ({ item: [] }),
    "apigateway GET /restapis/two2/stages": () => ({ item: [] }),
    "apigateway GET /domainnames": () => ({
      _embedded: {
        item: {
          domainName: "api.example.com",
          endpointConfiguration: { types: ["REGIONAL"] },
          securityPolicy: "TLS_1_2",
          routingMode: "BASE_PATH_MAPPING_ONLY",
        },
      },
    }),
    "apigateway GET /domainnames/api.example.com/basepathmappings": () => ({
      _embedded: { item: { basepath: "orders", restApiId: "one1", stage: "prod" } },
    }),
  }));
  expect(report.apiDefaultEndpoints.map(({ id }) => id)).toEqual(["one1", "two2"]);
  expect(transport.requests.filter(({ path }) => path === "/restapis")).toHaveLength(2);
  expect(cell(report, "08", "APIGW", "GetRestApis")?.unreadInputs).toBe(0);
  expect(report.apiCustomDomains[0]?.apis.map(({ apiId, path }) => [apiId, path])).toEqual([["one1", "orders"]]);
});

it("treats a next link without a position as an unread page, never the last one", async () => {
  const { report } = await scan(["eu-west-1"], () => ({
    ...empty(),
    "apigateway GET /restapis": () => ({ _links: { next: { href: "/restapis?limit=500" } }, _embedded: { item: [] } }),
  }));
  const listing = cell(report, "08", "APIGW", "GetRestApis");
  expect(listing?.status).toBe("not-looked-at");
  expect(listing?.unreadInputs).toBeGreaterThan(0);
});

it("reads a domain whose two versions both name their mapping-only mode as complete, with its guidance kept", async () => {
  const { report } = await scan(["eu-west-1"], () => ({
    ...empty(),
    "apigateway GET /restapis": () => ({
      item: [
        {
          id: "rest1",
          endpointConfiguration: { types: ["REGIONAL"] },
          securityPolicy: "TLS_1_2",
          apiStatus: "AVAILABLE",
        },
      ],
    }),
    "apigateway GET /restapis/rest1/stages": () => ({ item: [{ stageName: "prod", deploymentId: "dep1" }] }),
    "apigateway GET /domainnames": () => ({
      item: [
        {
          domainName: "api.example.com",
          endpointConfiguration: { types: ["REGIONAL"] },
          securityPolicy: "TLS_1_2",
          endpointAccessMode: "BASIC",
          routingMode: "BASE_PATH_MAPPING_ONLY",
        },
      ],
    }),
    "apigateway GET /domainnames/api.example.com/basepathmappings": () => ({
      item: [{ basePath: "(none)", restApiId: "rest1", stage: "prod" }],
    }),
    "apigateway GET /v2/domainnames": () => ({
      items: [
        {
          domainName: "api.example.com",
          routingMode: "API_MAPPING_ONLY",
          domainNameConfigurations: [{ endpointType: "REGIONAL", securityPolicy: "TLS_1_2" }],
        },
      ],
    }),
    "apigateway GET /v2/domainnames/api.example.com/apimappings": () => ({
      items: [{ apiId: "rest1", apiMappingKey: "", stage: "prod" }],
    }),
  }));
  const [domain] = report.apiCustomDomains;
  expect(domain?.mappingsComplete).toBe(true);
  expect(domain?.remedy.kind).toBe("guided");
  for (const [surface, service, operation] of [
    ["09", "APIGW", "GetBasePathMappings"],
    ["10", "APIGWv2", "GetApiMappings"],
  ] as const) {
    expect(cell(report, surface, service, operation)?.status).toBe("covered");
  }
});
