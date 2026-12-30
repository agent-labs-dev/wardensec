import type { Transport } from "../awslite/http.js";
import { list, opt, req, str, struct } from "../awslite/shape.js";
import { amzDate, canonicalRequest } from "../awslite/sigv4.js";
import { albPolicyClient } from "../awslite/svc/alb-policy.js";
import { cloudFrontInventoryClient } from "../awslite/svc/cloudfront-inventory.js";
import { classicElbClient } from "../awslite/svc/elb-classic.js";
import type { ServiceOptions } from "../awslite/svc/service.js";
import { parseXmlBody, readXml } from "../awslite/xml.js";
import type { AuthorityTable, ManifestLimits, Operation, Scope } from "./contract.js";
import { type OriginHandleField, projectDistribution, validateProjection } from "./projections.js";
import { classicPolicyNames, classifyResponse, constructRequest, validateHeaders } from "./wire.js";

type Authority = AuthorityTable["authorities"][number];
type Inputs = Parameters<typeof constructRequest>[3];

interface Ports {
  readonly limits: ManifestLimits;
  readonly credentials: ServiceOptions["credentials"];
  readonly transport: Transport;
  readonly now?: ServiceOptions["now"];
  readonly handle: (consumer: string, values: Readonly<Record<string, unknown>>) => string;
}

// The shared listener decoder omits default actions. Read just these fields
// from the same bounded response, in the same order. No rule or target data leaves the broker.
const listenerActions = struct({
  DescribeListenersResult: req(
    struct({
      Listeners: opt(
        list(
          struct({
            ListenerArn: req(str({ maxLength: 2048 })),
            DefaultActions: opt(
              list(
                struct({
                  Type: opt(str({ maxLength: 64 })),
                  RedirectConfig: opt(struct({ Protocol: opt(str({ maxLength: 64 })) })),
                }),
                { maxItems: 100 },
              ),
            ),
          }),
          { maxItems: 400 },
        ),
      ),
    }),
  ),
});

function listenerRedirects(body: Buffer) {
  const { Listeners } = readXml(parseXmlBody(body), listenerActions).DescribeListenersResult;
  return (Listeners ?? []).map(({ ListenerArn, DefaultActions }) => ({
    arn: ListenerArn,
    redirectsToHttps: !DefaultActions?.length
      ? null
      : DefaultActions.length === 1 &&
        DefaultActions[0]?.Type === "redirect" &&
        DefaultActions[0].RedirectConfig?.Protocol === "HTTPS",
  }));
}

class ClassifiedResponse extends Error {
  constructor(readonly outcome: ReturnType<typeof classifyResponse>) {
    super(outcome);
  }
}

// The broker supplies the admitted operation, credentials and transport. There
// is no fallback socket. Reuse the deployed AWS response decoders while
// comparing the actual signed request against the frozen wire constructor.
export async function readInventory(
  operation: Operation,
  authority: Authority,
  scope: Scope,
  inputs: Inputs,
  page: string | null,
  ports: Ports,
) {
  if (operation.phase !== "inventory") throw new Error("inventory operation required");
  const expected = constructRequest(operation, authority, scope, inputs, page, ports.limits);
  if (expected === null) return { kind: "skipped" as const };
  const request = canonicalRequest(
    {
      method: expected.method,
      host: expected.signing.host,
      path: expected.path,
      query: expected.query,
      headers: expected.headers,
      body: expected.body,
    },
    {
      amzDate: amzDate((ports.now ?? (() => new Date()))()),
    },
  );
  let redirects: ReturnType<typeof listenerRedirects> = [];
  const transport: Transport = async (actual) => {
    validateHeaders(actual.headers, ports.limits, true);
    if (
      actual.host !== expected.signing.host ||
      actual.method !== expected.method ||
      actual.path !== expected.path ||
      actual.queryString !== request.queryString ||
      !actual.body.equals(expected.body) ||
      Object.entries(expected.headers).some(([key, value]) => actual.headers[key] !== value) ||
      !actual.headers.authorization?.includes(`/${expected.signing.region}/${expected.signing.service}/aws4_request`)
    ) {
      throw new Error("request disagrees with the frozen wire shape");
    }
    const result = await ports.transport({
      ...actual,
      maxResponseBytes: Math.min(actual.maxResponseBytes, ports.limits.wireBytes),
    });
    const outcome = classifyResponse(operation, result, ports.limits);
    if (outcome !== "success") throw new ClassifiedResponse(outcome);
    if (operation.id === "pq.elbv2.listeners") redirects = listenerRedirects(result.body);
    return result;
  };
  const client: ServiceOptions = {
    transport,
    deadlineMs: ports.limits.attemptMs,
    host: authority.tlsName,
    region: authority.signingRegion,
    credentials: ports.credentials,
    now: ports.now,
  };
  function text(slot: string, key: string): string {
    const value = inputs[slot]?.[key];
    if (typeof value !== "string") throw new Error("missing validated input");
    return value;
  }
  const projection = (value: unknown, next: string | null = null) => ({
    kind: "complete" as const,
    projection: validateProjection(operation.id, value, ports.limits),
    next,
  });
  try {
    switch (operation.id) {
      case "pq.elbv2.load-balancers": {
        const result = await albPolicyClient(client).describeLoadBalancers(page);
        return projection(
          result.items.map((row) => ({
            ...row,
            loadBalancer: ports.handle("pq.elbv2.listeners", { arn: row.arn }),
            tagSource: ports.handle("pq.elbv2.tag-keys", { arn: row.arn }),
          })),
          result.next,
        );
      }
      case "pq.elbv2.listeners": {
        const result = await albPolicyClient(client).describeListenerConfigurations(text("loadBalancer", "arn"), page);
        return projection(
          result.items.map(({ mutualAuthentication: tls, ...row }, index) => ({
            ...row,
            redirectsToHttps: redirects[index]?.arn === row.arn ? redirects[index].redirectsToHttps : null,
            listener: ports.handle("pq.elbv2.certificates", { arn: row.arn }),
            policySource:
              row.sslPolicy === null ? null : ports.handle("pq.elbv2.ssl-policies", { sslPolicy: row.sslPolicy }),
            mutualAuthentication: tls && {
              mode: tls.Mode,
              trustStoreArn: tls.TrustStoreArn,
              ignoreClientCertificateExpiry: tls.IgnoreClientCertificateExpiry ?? null,
              advertiseTrustStoreCaNames: tls.AdvertiseTrustStoreCaNames ?? null,
              trustStoreAssociationStatus: tls.TrustStoreAssociationStatus ?? null,
            },
          })),
          result.next,
        );
      }
      case "pq.elbv2.tag-keys":
        return projection(await albPolicyClient(client).describeLoadBalancerTagKeys(text("loadBalancer", "arn")));
      case "pq.elbv2.ssl-policies": {
        const result = await albPolicyClient(client).describeSslPolicies(text("listener", "sslPolicy"), page);
        return projection(
          result.items.map((row) => ({
            name: row.Name,
            sslProtocols: row.SslProtocols,
            cipherNames: row.Ciphers?.map(({ Name }) => Name) ?? null,
          })),
          result.next,
        );
      }
      case "pq.elbv2.certificates": {
        const result = await albPolicyClient(client).describeListenerCertificates(text("listener", "arn"), page);
        return projection(
          result.items.map((row) => ({
            certificateArn: row.CertificateArn,
            isDefault: row.IsDefault,
          })),
          result.next,
        );
      }
      case "pq.classic.load-balancers": {
        const result = await classicElbClient(client).describeLoadBalancers(page);
        return projection(
          result.items.map((row) => {
            const listeners =
              row.ListenerDescriptions?.map(({ Listener, PolicyNames }) => ({
                protocol: Listener.Protocol,
                port: Listener.LoadBalancerPort,
                certificateId: Listener.SSLCertificateId,
                policyNames: PolicyNames ?? [],
              })) ?? null;
            return {
              loadBalancer: ports.handle("pq.classic.policies", { name: row.LoadBalancerName, listeners }),
              name: row.LoadBalancerName,
              dnsName: row.DNSName,
              scheme: row.Scheme,
              listeners,
            };
          }),
          result.next,
        );
      }
      case "pq.classic.policies": {
        const result = await classicElbClient(client).describeLoadBalancerPolicies(
          text("loadBalancer", "name"),
          classicPolicyNames(inputs.loadBalancer?.listeners, ports.limits),
        );
        return projection(
          result.items.map((row) => ({
            name: row.PolicyName,
            type: row.PolicyTypeName,
            attributes:
              row.PolicyAttributeDescriptions?.map((attribute) => ({
                name: attribute.AttributeName,
                value: attribute.AttributeValue,
              })) ?? [],
          })),
        );
      }
      case "pq.cloudfront.distributions": {
        const result = await cloudFrontInventoryClient(client).listDistributions(page);
        return projection(
          result.items.map((id) => ({
            distribution: ports.handle("pq.cloudfront.distribution", { id }),
          })),
          result.next,
        );
      }
      case "pq.cloudfront.tenants": {
        const result = await cloudFrontInventoryClient(client).listDistributionTenants(page);
        return projection(
          result.items.map((row) => ({
            id: row.Id,
            distributionId: row.DistributionId,
            connectionGroupId: row.ConnectionGroupId,
            enabled: row.Enabled,
            status: row.Status,
            domains:
              row.Domains?.map(({ Domain, Status, ServeOn }) => ({
                domain: Domain,
                status: Status,
                serveOn: ServeOn,
              })) ?? [],
            customCertificateArn: row.Customizations?.Certificate?.Arn ?? null,
          })),
          result.next,
        );
      }
      case "pq.cloudfront.groups": {
        const result = await cloudFrontInventoryClient(client).listConnectionGroups(page);
        return projection(
          result.items.map((row) => ({
            id: row.Id,
            routingEndpoint: row.RoutingEndpoint,
            enabled: row.Enabled,
            status: row.Status,
          })),
          result.next,
        );
      }
      case "pq.cloudfront.distribution": {
        const row = await cloudFrontInventoryClient(client).getDistribution(text("parent", "id"));
        const handle = (field: OriginHandleField, id: string) =>
          ports.handle(
            field === "accessControlId" ? "pq.cloudfront.origin-access-control" : "pq.cloudfront.vpc-origin",
            { [field]: id },
          );
        return projection(projectDistribution(row, handle, ports.limits));
      }
      case "pq.cloudfront.origin-access-control":
        return projection(
          await cloudFrontInventoryClient(client).getOriginAccessControl(text("parent", "accessControlId")),
        );
      case "pq.cloudfront.vpc-origin":
        return projection(await cloudFrontInventoryClient(client).getVpcOrigin(text("parent", "vpcOriginId")));
      default:
        throw new Error("unsupported inventory projection");
    }
  } catch (error) {
    if (error instanceof ClassifiedResponse) {
      return error.outcome === "absent"
        ? { kind: "absent" as const }
        : { kind: "failed" as const, reason: error.outcome };
    }
    throw error;
  }
}
