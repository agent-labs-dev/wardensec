import type { Page } from "../awslite/protocol.js";
import type { ApiGatewayEndpointsClient } from "../awslite/svc/apigateway-endpoints.js";
import type { AppSyncClient } from "../awslite/svc/appsync.js";
import {
  type ApiEndpointInventory,
  type ApiEndpointReads,
  type ApiService,
  collectApiEndpointInventory,
} from "../collectors/aws/pq-api-endpoints.js";
import { documentedApiGatewayPolicy, documentedHybridPolicies, fixedHttpPolicy } from "../pq/apigateway-policies.js";
import { classifyEvidence } from "../pq/classify.js";
import { assessCoverage, type CollectorOutcome } from "../pq/coverage.js";
import {
  type ConfiguredOffer,
  canonicalEffectiveResource,
  type EffectiveReference,
  type FindingParent,
  type PostQuantumFinding,
} from "../pq/evidence.js";
import { denied, listing, read } from "./pq-alb-reads.js";
import type { CloudFrontPostQuantumReport } from "./pq-cloudfront.js";
import { scanReadPass } from "./scan-read.js";

export const REST_DEFAULT_SURFACE = "08";
export const REST_DOMAIN_SURFACE = "09";
export const HTTP_SURFACE = "10";
export const APPSYNC_SURFACE = "39";
const SURFACES = [REST_DEFAULT_SURFACE, REST_DOMAIN_SURFACE, HTTP_SURFACE, APPSYNC_SURFACE];
const UNPUBLISHED = "The provider does not publish the key exchange groups of this policy";

function surfacesOf(service: ApiService, operation: string): readonly string[] {
  if (service === "AppSync") return [APPSYNC_SURFACE];
  if (service === "APIGWv2") return [HTTP_SURFACE, APPSYNC_SURFACE];
  return operation === "GetRestApis" || operation === "GetStages" ? [REST_DEFAULT_SURFACE] : [REST_DOMAIN_SURFACE];
}

export function apiEndpointReadsFrom(
  apiGateway: ApiGatewayEndpointsClient,
  appSync: AppSyncClient,
  ready: () => Promise<void>,
): ApiEndpointReads {
  async function detail<T>(operation: () => Promise<T>, reason: string) {
    try {
      return { value: await read(ready, operation) };
    } catch (error) {
      const status = denied(error) ? "access-denied" : "unavailable";
      return { outcome: { status, reason, unreadInputs: 1 } } as const;
    }
  }
  const scan = <T>(fetch: (token: string | null) => Promise<Page<T>>) => listing(ready, fetch);
  return {
    getRestApis: () => scan((token) => scanReadPass("aws_collector", () => apiGateway.getRestApis(token))),
    getStages: (id) =>
      detail(() => scanReadPass("aws_collector", () => apiGateway.getStages(id)), "Stages could not be read"),
    getDomainNames: () => scan((token) => scanReadPass("aws_collector", () => apiGateway.getDomainNames(token))),
    getBasePathMappings: (name, id) =>
      scan((token) => scanReadPass("aws_collector", () => apiGateway.getBasePathMappings(name, id, token))),
    getApis: () => scan((token) => scanReadPass("aws_collector", () => apiGateway.getApis(token))),
    getV2DomainNames: () => scan((token) => scanReadPass("aws_collector", () => apiGateway.getV2DomainNames(token))),
    getApiMappings: (name) =>
      scan((token) => scanReadPass("aws_collector", () => apiGateway.getApiMappings(name, token))),
    listAppSyncDomainNames: () => scan((token) => scanReadPass("aws_collector", () => appSync.listDomainNames(token))),
    getApiAssociation: (name) =>
      detail(
        () => scanReadPass("aws_collector", () => appSync.getApiAssociation(name)),
        "API association could not be read",
      ),
    listGraphqlApis: () => scan((token) => scanReadPass("aws_collector", () => appSync.listGraphqlApis(token))),
    listEventApis: () => scan((token) => scanReadPass("aws_collector", () => appSync.listApis(token))),
  };
}

function exposureOf(endpointType: string | null): PostQuantumFinding["exposure"] {
  return endpointType === "EDGE" || endpointType === "REGIONAL"
    ? "internet-facing"
    : endpointType === "PRIVATE"
      ? "private"
      : "unknown";
}

function changeState(status: string | null): string {
  if (status === "AVAILABLE") return "configuration in effect";
  if (status === "UPDATING" || status === "PENDING") return "a change is still being applied";
  if (status === null) return "status not returned";
  return `status ${status}`;
}

interface Remedy {
  readonly kind: "guided" | "none-yet";
  readonly policies: readonly string[];
  readonly notes: readonly string[];
}

function accessModeNote(mode: string | null): string {
  if (mode === "STRICT") return "Keep the endpoint access mode STRICT";
  if (mode === "BASIC") {
    return "An enhanced policy also takes an endpoint access mode. BASIC remains valid: change it to STRICT only where the provider's guidance for this architecture calls for it";
  }
  return "An enhanced policy also takes an endpoint access mode: choose BASIC or STRICT as the provider's guidance for this architecture says";
}

/**
 * A guided change is offered only for a known current policy the provider's table lists for this endpoint type, with
 * every compatibility input read; anything unknown or blocking leaves "none yet" with the reason.
 */
function policyRemedy(input: {
  readonly policy: string | null;
  readonly endpointType: string | null;
  readonly customDomain: boolean;
  readonly accessMode: string | null;
  readonly blockers: readonly string[];
  readonly extra: readonly string[];
}): Remedy {
  const { policy, endpointType, customDomain, accessMode, blockers, extra } = input;
  const none = (notes: readonly string[], policies: readonly string[] = []): Remedy => ({
    kind: "none-yet",
    policies,
    notes,
  });
  if (endpointType === null) return none(["The endpoint type is not known"]);
  if (policy === null) return none(["The current policy is not known, so no change can be judged"]);
  const current = documentedApiGatewayPolicy(policy, endpointType, customDomain);
  if (!current) return none(["The current policy is not in the provider's published table for this endpoint type"]);
  if (current.hybridKeyExchangeDocumented) {
    return none(["The provider describes this policy with hybrid key exchange. Its exact groups are not published"]);
  }
  const policies = documentedHybridPolicies(endpointType);
  if (!policies.length) return none(["No published policy for this endpoint type offers hybrid key exchange"]);
  if (blockers.length) return none(blockers, policies);
  return {
    kind: "guided",
    policies,
    notes: [
      "The provider describes these policies with hybrid key exchange. Their exact groups are not published",
      accessModeNote(accessMode),
      ...extra,
      "Test clients before the change: clients that need older protocols or ciphers may lose access",
    ],
  };
}

const FIXED_REMEDY: Remedy = {
  kind: "none-yet",
  policies: [],
  notes: ["HTTP and WebSocket APIs accept only the provider's fixed policy"],
};

export async function addApiEndpointSurfaces<
  R extends {
    readonly account: string;
    readonly timestamp: string;
    readonly regions: readonly string[];
    readonly outcomes: readonly CollectorOutcome[];
    readonly coverage: ReturnType<typeof assessCoverage>;
  },
>(report: R, readsFor: (region: string) => ApiEndpointReads) {
  const { account, timestamp } = report;
  const outcomes = [...report.outcomes];
  const apiDefaultEndpoints = [];
  const apiCustomDomains = [];
  const appSyncDomains = [];
  const appSyncEndpoints = [];
  for (const region of report.regions) {
    const inventory: ApiEndpointInventory = await collectApiEndpointInventory(readsFor(region));
    const receipt = (
      surfaceIds: readonly string[],
      service: ApiService,
      outcome: Omit<CollectorOutcome, "account" | "location" | "service" | "surfaceId">,
    ) => {
      for (const surfaceId of surfaceIds) {
        outcomes.push({ account, service, location: { scope: "regional", region }, surfaceId, ...outcome });
      }
    };
    for (const { service, ...outcome } of inventory.outcomes)
      receipt(surfacesOf(service, outcome.operation), service, outcome);

    const parentOf = (reference: EffectiveReference, leg: string): FindingParent | undefined => {
      const resource = canonicalEffectiveResource(reference);
      return resource
        ? { account, region, resource, leg, use: "key-establishment", purpose: "key-establishment" }
        : undefined;
    };
    const offer = (
      policyName: string | null,
      source: string,
      documented: ReturnType<typeof documentedApiGatewayPolicy>,
      fixed = false,
    ): ConfiguredOffer | undefined =>
      policyName
        ? {
            scope: "configuration",
            protocol: "TLS",
            protocolVersion: documented ? documented.protocols.join(", ") : "unknown",
            role: "server",
            timestamp,
            source: fixed
              ? "provider's published policy statement"
              : documented
                ? "provider's published policy table"
                : source,
            confidence: fixed || documented ? "documented" : "direct",
            policyName,
            complete: false,
            ...(fixed
              ? { documentation: fixedHttpPolicy.documentation }
              : documented
                ? { documentation: documented.documentation }
                : {}),
          }
        : undefined;
    const certificateFinding = (finding: PostQuantumFinding, id: string, operation: string, service: string) =>
      ({
        ...finding,
        parent: { ...finding.parent, use: "signature", purpose: "certificate-subject-key" },
        component: { kind: "sni-certificate", id },
        evidence: {
          use: "signature",
          providerLimitation: { operation, source: service, reason: "Only the certificate reference was read" },
        },
      }) satisfies PostQuantumFinding;

    for (const { api, stages } of inventory.restApis) {
      const endpointType = api.endpointTypes.length === 1 ? (api.endpointTypes[0] ?? null) : null;
      const disabled = api.executeApiDisabled === true;
      const parent = parentOf({ kind: "service-id", namespace: "apigateway-rest-api", id: api.id }, "default-endpoint");
      if (!parent) {
        receipt([REST_DEFAULT_SURFACE], "APIGW", {
          operation: "GetRestApis",
          status: "partial",
          reason: "API identity unavailable",
          unreadInputs: 1,
        });
        continue;
      }
      const documented =
        api.securityPolicy && endpointType
          ? documentedApiGatewayPolicy(api.securityPolicy, endpointType, false)
          : undefined;
      const limitation = !endpointType
        ? "The endpoint type is not a single known type"
        : !api.securityPolicy
          ? "Security policy not returned"
          : !documented
            ? "Policy not in the provider's published table for this endpoint type"
            : UNPUBLISHED;
      receipt([REST_DEFAULT_SURFACE], "APIGW", {
        operation: "GetRestApis",
        ...(disabled
          ? { status: "not-applicable", reason: "Default endpoint disabled" }
          : { status: "visible-but-algorithm-unknown", reason: limitation }),
      });
      const finding: PostQuantumFinding | undefined = disabled
        ? undefined
        : {
            parent,
            exposure: exposureOf(endpointType),
            retention: "unknown",
            evidence: {
              use: "key-establishment",
              configured: offer(api.securityPolicy, "GetRestApis", documented),
              providerLimitation: { operation: "GetRestApis", source: "API Gateway", reason: limitation },
            },
          };
      apiDefaultEndpoints.push({
        surfaceId: REST_DEFAULT_SURFACE,
        region,
        id: api.id,
        kind: "REST" as const,
        endpointType,
        endpoint: null,
        state: disabled ? "disabled" : api.executeApiDisabled === false ? "enabled" : "enablement not returned",
        configurationScope: changeState(api.apiStatus),
        endpointAccessMode: api.endpointAccessMode,
        returnedPolicy: api.securityPolicy,
        policySource: "configured" as const,
        protocols: documented?.protocols ?? [],
        ciphers: documented?.ciphers ?? {},
        hybridKeyExchangeDocumented: documented?.hybridKeyExchangeDocumented ?? false,
        stages,
        limitation: disabled ? "Default endpoint disabled" : limitation,
        remedy: disabled
          ? null
          : policyRemedy({
              policy: api.securityPolicy,
              endpointType,
              customDomain: false,
              accessMode: api.endpointAccessMode,
              blockers: [
                ...(stages === null ? ["The API's deployed stages were not read"] : []),
                ...(api.apiStatus !== null && api.apiStatus !== "AVAILABLE"
                  ? ["A change to this API is still being applied or failed"]
                  : []),
              ],
              extra: [
                "Redeploy the API for the change to take effect",
                "Traffic through a custom domain uses the domain's policy, not the API's",
              ],
            }),
        finding,
        classification: finding ? classifyEvidence(finding.evidence) : null,
      });
    }

    const fixed = documentedApiGatewayPolicy(fixedHttpPolicy.policyName, "REGIONAL", false);
    for (const api of inventory.httpApis) {
      const kind: "HTTP" | "WEBSOCKET" | null =
        api.protocolType === "HTTP" ? "HTTP" : api.protocolType === "WEBSOCKET" ? "WEBSOCKET" : null;
      const disabled = api.executeApiDisabled === true;
      const parent = parentOf({ kind: "service-id", namespace: "apigateway-api", id: api.id }, "default-endpoint");
      const limitation = kind
        ? "The provider fixes this policy and does not publish its key exchange groups"
        : "API protocol type not returned";
      receipt([HTTP_SURFACE, APPSYNC_SURFACE], "APIGWv2", {
        operation: "GetApis",
        ...(disabled
          ? { status: "not-applicable", reason: "Default endpoint disabled" }
          : parent && kind
            ? { status: "visible-but-algorithm-unknown", reason: limitation }
            : { status: "partial", reason: limitation, unreadInputs: 1 }),
      });
      if (!parent) continue;
      const finding: PostQuantumFinding | undefined = disabled
        ? undefined
        : {
            parent,
            exposure: "internet-facing",
            retention: "unknown",
            evidence: {
              use: "key-establishment",
              configured: kind ? offer(fixedHttpPolicy.policyName, "GetApis", fixed, true) : undefined,
              providerLimitation: { operation: "GetApis", source: "API Gateway", reason: limitation },
            },
          };
      apiDefaultEndpoints.push({
        surfaceId: HTTP_SURFACE,
        region,
        id: api.id,
        kind: kind ?? ("unknown" as const),
        endpointType: "REGIONAL",
        endpoint: api.apiEndpoint,
        state: disabled ? "disabled" : api.executeApiDisabled === false ? "enabled" : "enablement not returned",
        configurationScope: "provider-fixed policy",
        endpointAccessMode: null,
        returnedPolicy: null,
        policySource: kind ? ("provider-fixed" as const) : ("unknown" as const),
        protocols: kind ? (fixed?.protocols ?? []) : [],
        ciphers: kind ? (fixed?.ciphers ?? {}) : {},
        hybridKeyExchangeDocumented: false,
        stages: null,
        limitation: disabled ? "Default endpoint disabled" : limitation,
        remedy: disabled ? null : FIXED_REMEDY,
        finding,
        classification: finding ? classifyEvidence(finding.evidence) : null,
      });
    }

    for (const domain of inventory.domains) {
      const types = domain.rest
        ? domain.rest.endpointTypes
        : [...new Set(domain.v2?.configurations.flatMap(({ endpointType }) => (endpointType ? [endpointType] : [])))];
      const mutualTls = domain.rest?.mutualTls ?? domain.v2?.mutualTls ?? null;
      const apis = domain.mappings;
      const httpMapped = apis.some(({ kind }) => kind === "HTTP" || kind === "WEBSOCKET");
      const surfaces = [
        ...(domain.rest ? [REST_DOMAIN_SURFACE] : []),
        ...(domain.v2 ? [HTTP_SURFACE, APPSYNC_SURFACE] : []),
      ];
      if (types.length === 0) {
        const gap = {
          operation: "GetDomainNames",
          status: "partial",
          reason: "Domain endpoint type not returned",
          unreadInputs: 1,
        } as const;
        if (domain.rest) receipt([REST_DOMAIN_SURFACE], "APIGW", gap);
        if (domain.v2) receipt([HTTP_SURFACE, APPSYNC_SURFACE], "APIGWv2", gap);
      }
      for (const endpointType of types) {
        const v2 = domain.v2?.configurations.find((row) => row.endpointType === endpointType) ?? null;
        const restPolicy = domain.rest?.securityPolicy ?? null;
        const v2Policy = v2?.securityPolicy ?? null;
        const disagree = restPolicy !== null && v2Policy !== null && restPolicy !== v2Policy;
        const policy = disagree ? null : (restPolicy ?? v2Policy);
        const documented = policy ? documentedApiGatewayPolicy(policy, endpointType, true) : undefined;
        const limitation = disagree
          ? "The two API versions return different policies for this domain"
          : !policy
            ? "Security policy not returned"
            : !documented
              ? "Policy not in the provider's published table for this endpoint type"
              : UNPUBLISHED;
        const certificate =
          endpointType === "REGIONAL"
            ? (domain.rest?.regionalCertificateArn ?? v2?.certificateArn ?? null)
            : (domain.rest?.edgeCertificateArn ?? v2?.certificateArn ?? null);
        const host =
          endpointType === "EDGE"
            ? (domain.rest?.distributionDomainName ?? v2?.apiGatewayDomainName ?? null)
            : endpointType === "REGIONAL"
              ? (domain.rest?.regionalDomainName ?? v2?.apiGatewayDomainName ?? null)
              : null;
        const status = domain.rest?.status ?? v2?.status ?? null;
        const parent = parentOf(
          {
            kind: "service-id",
            namespace: "apigateway-domain",
            id: domain.id ? `${domain.name}+${domain.id}` : domain.name,
          },
          `custom-domain:${endpointType}`,
        );
        for (const surfaceId of surfaces) {
          receipt([surfaceId], surfaceId === REST_DOMAIN_SURFACE ? "APIGW" : "APIGWv2", {
            operation: "GetDomainNames",
            ...(parent
              ? { status: "visible-but-algorithm-unknown", reason: limitation }
              : { status: "partial", reason: "Domain identity unavailable", unreadInputs: 1 }),
          });
        }
        if (!parent) continue;
        const operation = domain.rest ? "GetDomainNames" : "GetDomainNames (second version)";
        const finding: PostQuantumFinding = {
          parent,
          exposure: exposureOf(endpointType),
          retention: "unknown",
          evidence: {
            use: "key-establishment",
            configured: offer(policy, operation, documented),
            providerLimitation: { operation, source: "API Gateway", reason: limitation },
          },
        };
        const blockers = [
          ...(types.length > 1 ? ["The provider does not change the policy of a domain with two endpoint types"] : []),
          ...(mutualTls ? ["An enhanced policy cannot be combined with mutual TLS on this domain"] : []),
          ...(httpMapped
            ? ["An enhanced policy cannot be set while an HTTP or WebSocket API is mapped to this domain"]
            : []),
          ...(domain.unread > 0 ? ["The mappings or routing behind this domain were not fully read"] : []),
          ...(disagree ? ["The two API versions return different policies for this domain"] : []),
          ...(domain.rest
            ? []
            : [
                "Only the second API version lists this domain; enhanced policies are set on the first version's domains",
              ]),
        ];
        apiCustomDomains.push({
          region,
          domainName: domain.name,
          domainNameId: domain.id,
          endpointType,
          host,
          listedBy: [...(domain.rest ? ["first API version"] : []), ...(domain.v2 ? ["second API version"] : [])],
          configurationScope: changeState(status),
          endpointAccessMode: domain.rest?.endpointAccessMode ?? null,
          routingMode: domain.routingMode,
          restPolicy,
          v2Policy,
          policy,
          protocols: documented?.protocols ?? [],
          ciphers: documented?.ciphers ?? {},
          hybridKeyExchangeDocumented: documented?.hybridKeyExchangeDocumented ?? false,
          certificate,
          mutualTls,
          apis,
          mappingsComplete: domain.unread === 0,
          limitation,
          remedy: policyRemedy({
            policy,
            endpointType,
            customDomain: true,
            accessMode: domain.rest?.endpointAccessMode ?? null,
            blockers,
            extra: [],
          }),
          finding,
          certificateFindings: certificate ? [certificateFinding(finding, certificate, operation, "API Gateway")] : [],
          trustStoreFindings: mutualTls?.truststoreUri
            ? [
                {
                  ...finding,
                  parent: { ...finding.parent, use: "signature", purpose: "chain-or-root" },
                  component: {
                    kind: "mtls-anchor",
                    id: `${mutualTls.truststoreUri}#${mutualTls.truststoreVersion ?? "latest"}`,
                  },
                  evidence: {
                    use: "signature",
                    providerLimitation: {
                      operation,
                      source: "API Gateway",
                      reason: "Trust store contents are not read",
                    },
                  },
                } satisfies PostQuantumFinding,
              ]
            : [],
          classification: classifyEvidence(finding.evidence),
        });
      }
    }

    const reachable = new Map(inventory.appSyncApis.map((api) => [api.id, api]));
    for (const { domain, association, api } of inventory.appSyncDomains) {
      const parent = parentOf(
        { kind: "service-id", namespace: "appsync-domain", id: domain.domainName },
        "custom-domain",
      );
      const limitation = "No selectable TLS policy is returned or published for AppSync custom domains";
      receipt([APPSYNC_SURFACE], "AppSync", {
        operation: "ListDomainNames",
        ...(parent
          ? { status: "visible-but-algorithm-unknown", reason: limitation }
          : { status: "partial", reason: "Domain identity unavailable", unreadInputs: 1 }),
      });
      if (!parent) continue;
      const finding: PostQuantumFinding = {
        parent,
        exposure: api?.kind === "graphql" && api.visibility === "GLOBAL" ? "internet-facing" : "unknown",
        retention: "unknown",
        evidence: {
          use: "key-establishment",
          providerLimitation: { operation: "ListDomainNames", source: "AppSync", reason: limitation },
        },
      };
      appSyncDomains.push({
        region,
        domainName: domain.domainName,
        appsyncDomainName: domain.appsyncDomainName,
        certificate: domain.certificateArn,
        association:
          association === undefined
            ? ("not read" as const)
            : association === null || association.apiId === null
              ? ("none" as const)
              : { apiId: association.apiId, status: association.status, kind: api?.kind ?? ("not listed" as const) },
        limitation,
        remedy: { kind: "none-yet", policies: [], notes: [limitation] } satisfies Remedy,
        finding,
        certificateFindings: domain.certificateArn
          ? [certificateFinding(finding, domain.certificateArn, "ListDomainNames", "AppSync")]
          : [],
        classification: classifyEvidence(finding.evidence),
      });
    }
    for (const api of reachable.values()) {
      const operation = api.kind === "graphql" ? "ListGraphqlApis" : "ListApis";
      const parent = parentOf(
        api.arn
          ? { kind: "arn", arn: api.arn }
          : { kind: "service-id", namespace: `appsync-${api.kind}-api`, id: api.id },
        "default-endpoint",
      );
      const limitation = "No selectable TLS policy is returned or published for AppSync endpoints";
      receipt([APPSYNC_SURFACE], "AppSync", {
        operation,
        ...(parent
          ? { status: "visible-but-algorithm-unknown", reason: limitation }
          : { status: "partial", reason: "API identity unavailable", unreadInputs: 1 }),
      });
      if (!parent) continue;
      const finding: PostQuantumFinding = {
        parent,
        exposure:
          api.kind === "graphql" && api.visibility === "GLOBAL"
            ? "internet-facing"
            : api.kind === "graphql" && api.visibility === "PRIVATE"
              ? "private"
              : "unknown",
        retention: "unknown",
        evidence: {
          use: "key-establishment",
          providerLimitation: { operation, source: "AppSync", reason: limitation },
        },
      };
      appSyncEndpoints.push({
        region,
        id: api.id,
        kind: api.kind,
        apiType: api.apiType,
        visibility: api.visibility,
        endpoints: Object.entries(api.endpoints)
          .filter(([, value]) => value)
          .sort(([a], [b]) => a.localeCompare(b)),
        limitation,
        finding,
        classification: classifyEvidence(finding.evidence),
      });
    }
  }

  return {
    ...report,
    apiDefaultEndpoints,
    apiCustomDomains,
    appSyncDomains,
    appSyncEndpoints,
    outcomes,
    coverage: assessCoverage({
      account,
      regions: report.regions,
      requestedSurfaceIds: [...new Set([...report.coverage.surfaces.map(({ surface }) => surface.id), ...SURFACES])],
      clustersRequested: [],
      eligibility: [],
      outcomes,
    }),
  };
}

export type ApiEndpointPostQuantumReport = Awaited<
  ReturnType<typeof addApiEndpointSurfaces<CloudFrontPostQuantumReport>>
>;
