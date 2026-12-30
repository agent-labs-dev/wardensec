import { describe, expect, it, vi } from "vitest";
import type { HttpRequest, HttpResponse } from "../awslite/http.js";
import { albPolicyClient } from "../awslite/svc/alb-policy.js";
import { cloudFrontInventoryClient } from "../awslite/svc/cloudfront-inventory.js";
import { classicElbClient } from "../awslite/svc/elb-classic.js";
import type { AlbReadClient } from "../collectors/aws/pq-alb.js";
import type { CloudFrontReads } from "../collectors/aws/pq-cloudfront.js";
import { assessCoverage } from "../pq/coverage.js";
import { collectAlbPostQuantum } from "../run/pq-alb.js";
import { albPolicyReadsFrom } from "../run/pq-alb-reads.js";
import { addCloudFrontSurfaces } from "../run/pq-cloudfront.js";
import {
  addLoadBalancerSurfaces,
  classicElbReadsFrom,
  type LoadBalancerPostQuantumReport,
} from "../run/pq-load-balancers.js";
import { authorityFor } from "./admission.js";
import { productionAuthorities, productionManifest } from "./artifacts.js";
import { TRY_READ_ACTIONS } from "./operations.js";
import { distributionReportInput, validateProjection } from "./projections.js";
import { readInventory } from "./reader.js";
import { classifyResponse, constructRequest, validateResponse } from "./wire.js";

const scope = { account: "000000000001", partition: "aws", region: "us-east-1" } as const;
const limits = productionManifest.limits;
const credentials = () => ({ accessKeyId: "FixtureKey", secretAccessKey: "fixture-signing-word" });
const now = () => new Date("2026-01-01T00:00:00.000Z");
const handle = (consumer: string) => consumer.padStart(48, "x").replaceAll(".", "_");

function operation(id: string) {
  const operation = productionManifest.operations.find((item) => item.id === id);
  const authority = operation && authorityFor(productionAuthorities, operation, scope);
  if (!operation || !authority) throw new Error("missing fixture operation");
  return { operation, authority };
}

const response = (xml: string, status = 200): HttpResponse => ({ status, headers: {}, body: Buffer.from(xml) });
const classicResponse = response(
  "<DescribeLoadBalancerPoliciesResponse><DescribeLoadBalancerPoliciesResult>" +
    "<PolicyDescriptions><member><PolicyName>shared</PolicyName><PolicyTypeName>TLS</PolicyTypeName></member></PolicyDescriptions>" +
    "</DescribeLoadBalancerPoliciesResult></DescribeLoadBalancerPoliciesResponse>",
);
const distribution = response(
  "<Distribution><Id>D001</Id><DomainName>edge.example.test</DomainName><Status>Deployed</Status>" +
    "<DistributionConfig><Enabled>true</Enabled><Origins><Quantity>2</Quantity><Items>" +
    "<Origin><Id>bucket</Id><DomainName>bucket.example.test</DomainName><OriginAccessControlId>OAC001</OriginAccessControlId><S3OriginConfig/></Origin>" +
    "<Origin><Id>vpc</Id><DomainName>private.example.test</DomainName><VpcOriginConfig><VpcOriginId>VPC001</VpcOriginId></VpcOriginConfig></Origin>" +
    "</Items></Origins><DefaultCacheBehavior><TargetOriginId>bucket</TargetOriginId>" +
    "<ViewerProtocolPolicy>https-only</ViewerProtocolPolicy></DefaultCacheBehavior></DistributionConfig></Distribution>",
);

describe("broker wire contract", () => {
  it("matches exact form and signing scope, deduplicates ordered secure Classic policies, and skips an empty list", async () => {
    const { operation: op, authority } = operation("pq.classic.policies");
    const mk = (protocol: string, policyNames: string[]) => ({ protocol, certificateId: null, port: 443, policyNames });
    const listeners = [
      mk("HTTP", ["ignore"]),
      mk("HTTPS", ["shared", "second policy"]),
      mk("SSL", ["shared", "third"]),
    ];
    const transport = vi.fn((request: HttpRequest) => {
      expect(request).toMatchObject({
        host: "elasticloadbalancing.us-east-1.amazonaws.com",
        method: "POST",
        path: "/",
        queryString: "",
        headers: { "content-type": "application/x-www-form-urlencoded" },
      });
      expect(request.headers.authorization).toContain("/20260101/us-east-1/elasticloadbalancing/aws4_request");
      expect(request.body.toString()).toBe(
        "Action=DescribeLoadBalancerPolicies&Version=2012-06-01&LoadBalancerName=example" +
          "&PolicyNames.member.1=shared&PolicyNames.member.2=second%20policy&PolicyNames.member.3=third",
      );
      return Promise.resolve(classicResponse);
    });
    const ports = { transport, credentials, now, handle, limits };
    await expect(
      readInventory(op, authority, scope, { loadBalancer: { name: "example", listeners } }, null, ports),
    ).resolves.toMatchObject({ kind: "complete", projection: [{ name: "shared", type: "TLS", attributes: [] }] });
    const deployed = await classicElbClient({ ...ports, region: scope.region }).describeLoadBalancerPolicies(
      "example",
      ["shared", "second policy", "third"],
    );
    expect(deployed.items.map(({ PolicyName }) => PolicyName)).toEqual(["shared"]);
    await expect(
      readInventory(
        op,
        authority,
        scope,
        { loadBalancer: { name: "example", listeners: [listeners[0]] } },
        null,
        ports,
      ),
    ).resolves.toEqual({ kind: "skipped" });
    expect(transport).toHaveBeenCalledTimes(2);
    expect(() => constructRequest(op, authority, scope, {}, "cursor", limits)).toThrow("unpaged");
  });

  it("preserves shipped Classic report rows through the frozen list and policy requests", async () => {
    const listing = response(
      "<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancerDescriptions><member>" +
        "<LoadBalancerName>classic</LoadBalancerName><ListenerDescriptions><member><Listener>" +
        "<Protocol>SSL</Protocol><LoadBalancerPort>443</LoadBalancerPort></Listener>" +
        "<PolicyNames><member>shared</member></PolicyNames></member></ListenerDescriptions>" +
        "</member></LoadBalancerDescriptions></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>",
    );
    const transport = (request: HttpRequest) =>
      Promise.resolve(
        new URLSearchParams(request.body.toString()).get("Action") === "DescribeLoadBalancers"
          ? listing
          : classicResponse,
      );
    const ports = { credentials, now, handle, transport, limits };
    const deployed = classicElbReadsFrom(classicElbClient({ ...ports, region: scope.region }), () => Promise.resolve());
    const loaded = operation("pq.classic.load-balancers");
    const policies = operation("pq.classic.policies");
    const inventory = await readInventory(loaded.operation, loaded.authority, scope, {}, null, ports);
    if (inventory.kind !== "complete") throw Error("fixture did not list Classic");
    const rows = inventory.projection as {
      name: string;
      dnsName: string | null;
      scheme: string | null;
      listeners: { protocol: string; port: number; certificateId: string | null; policyNames: string[] }[];
    }[];
    const result = await readInventory(
      policies.operation,
      policies.authority,
      scope,
      { loadBalancer: { name: rows[0]?.name, listeners: rows[0]?.listeners } },
      null,
      ports,
    );
    if (result.kind !== "complete") throw Error("fixture did not read Classic policies");
    const policyRows = result.projection as {
      name: string;
      type: string;
      attributes: { name: string; value: string | null }[];
    }[];
    const alb = await collectAlbPostQuantum({
      account: scope.account,
      timestamp: now().toISOString(),
      regions: [scope.region],
      client: () => null,
    });
    const shipped = await addLoadBalancerSurfaces(alb, alb, () => deployed);
    const report = await addLoadBalancerSurfaces(alb, alb, () => ({
      describeLoadBalancers: () =>
        Promise.resolve({
          items: rows.map((row) => ({
            LoadBalancerName: row.name,
            DNSName: row.dnsName,
            Scheme: row.scheme,
            ListenerDescriptions: row.listeners.map((listener) => ({
              Listener: {
                Protocol: listener.protocol,
                LoadBalancerPort: listener.port,
                SSLCertificateId: listener.certificateId,
              },
              PolicyNames: listener.policyNames,
            })),
          })),
          complete: true,
          outcome: { status: "covered" },
        }),
      describeLoadBalancerPolicies: () =>
        Promise.resolve({
          items: policyRows.map(({ name, type, attributes }) => ({
            PolicyName: name,
            PolicyTypeName: type,
            PolicyAttributeDescriptions: attributes.map((attribute) => ({
              AttributeName: attribute.name,
              AttributeValue: attribute.value,
            })),
          })),
          complete: true,
          outcome: { status: "covered" },
        }),
    }));
    expect(report.classicListeners).toEqual(shipped.classicListeners);
    expect(report.classicListeners).toMatchObject([{ loadBalancer: "classic", port: 443, policyNames: ["shared"] }]);
  });

  it("checks REST XML bytes, signed headers, raw paging and service-specific absence", async () => {
    const { operation: op, authority } = operation("pq.cloudfront.tenants");
    const transport = vi.fn((req: HttpRequest) => {
      expect(req).toMatchObject({
        host: "cloudfront.amazonaws.com",
        method: "POST",
        path: "/2020-05-31/distribution-tenants",
        headers: { "content-type": "application/xml" },
      });
      expect(req.body.toString()).toBe(
        '<ListDistributionTenantsRequest xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/">' +
          "<Marker>a&amp;b</Marker><MaxItems>100</MaxItems></ListDistributionTenantsRequest>",
      );
      return Promise.resolve(
        response("<ListDistributionTenantsResult><NextMarker>new-marker</NextMarker></ListDistributionTenantsResult>"),
      );
    });
    await expect(
      readInventory(op, authority, scope, {}, "a&b", { credentials, now, handle, transport, limits }),
    ).resolves.toEqual({ kind: "complete", projection: [], next: "new-marker" });
    const ssl = operation("pq.elbv2.ssl-policies");
    const absent = response("<ErrorResponse><Error><Code>SSLPolicyNotFound</Code></Error></ErrorResponse>", 400);
    await expect(
      readInventory(ssl.operation, ssl.authority, scope, { listener: { sslPolicy: "fixture" } }, null, {
        credentials,
        limits,
        now,
        handle,
        transport: async () => Promise.resolve(absent),
      }),
    ).resolves.toEqual({ kind: "absent" });
    expect(classifyResponse(ssl.operation, response("<Error><Code>AccessDenied</Code></Error>", 403), limits)).toBe(
      "denied",
    );
  });

  it.each(["ExpiredToken", "SignatureDoesNotMatch", "RequestExpired", "InvalidClientTokenId", "RequestTimeTooSkewed"])(
    "tells a rejected session from a missing permission on every read: %s",
    (code) => {
      const answer = (name: string) =>
        response(`<ErrorResponse><Error><Code>${name}</Code></Error></ErrorResponse>`, 403);
      for (const { id } of TRY_READ_ACTIONS) {
        const read = operation(id).operation;
        expect(classifyResponse(read, answer(code), limits), id).toBe("expired");
        expect(classifyResponse(read, answer("AccessDenied"), limits), id).toBe("denied");
      }
    },
  );

  it("refuses oversized headers, extra projected fields and nested collection overflow", () => {
    expect(() => validateResponse({ ...distribution, headers: { date: "x".repeat(4097) } }, limits)).toThrow("framing");
    expect(() =>
      validateResponse(
        {
          ...distribution,
          headers: Object.fromEntries(Array.from({ length: 65 }, (_, i) => [`h-${i}`, "v"])),
        },
        limits,
      ),
    ).toThrow("framing");
    expect(() =>
      validateProjection(
        "pq.cloudfront.groups",
        [
          {
            id: "fixture",
            routingEndpoint: null,
            enabled: null,
            status: null,
            unexpected: "leak",
          },
        ],
        limits,
      ),
    ).toThrow();
    expect(() =>
      validateProjection(
        "pq.cloudfront.tenants",
        [
          {
            id: "t",
            distributionId: "d",
            connectionGroupId: null,
            enabled: null,
            status: null,
            customCertificateArn: null,
            domains: Array.from({ length: 1001 }, () => ({ domain: "example.test", status: null, serveOn: null })),
          },
        ],
        limits,
      ),
    ).toThrow();
  });

  it("keeps the deployed ELBv2 regional passthrough report rows when replaying the frozen wire", async () => {
    const arn = "arn:aws:elasticloadbalancing:us-east-1:000000000001:loadbalancer/net/example/0123456789abcdef";
    const listenerArn = `${arn.replace("loadbalancer/", "listener/")}/0123456789abcdef`;
    const wrapped = (action: string, body: string) =>
      response(`<${action}Response><${action}Result>${body}</${action}Result></${action}Response>`);
    const transport = (request: HttpRequest) => {
      const action = new URLSearchParams(request.body.toString()).get("Action");
      if (action === "DescribeLoadBalancers")
        return Promise.resolve(
          wrapped(
            action,
            `<LoadBalancers><member><LoadBalancerArn>${arn}</LoadBalancerArn><Type>network</Type></member></LoadBalancers>`,
          ),
        );
      if (action === "DescribeListeners")
        return Promise.resolve(
          wrapped(
            action,
            `<Listeners><member><ListenerArn>${listenerArn}</ListenerArn><LoadBalancerArn>${arn}</LoadBalancerArn>` +
              "<Port>443</Port><Protocol>TCP</Protocol></member></Listeners>",
          ),
        );
      throw Error("unexpected fixture operation");
    };
    const ports = { credentials, now, handle, transport, limits };
    const original = albPolicyReadsFrom(albPolicyClient({ region: scope.region, ...ports }), () => Promise.resolve());
    async function page(id: string, values: Parameters<typeof readInventory>[3]) {
      const { operation: op, authority } = operation(id);
      const reply = await readInventory(op, authority, scope, values, null, ports);
      if (reply.kind !== "complete" || reply.next !== null) throw Error("fixture required a complete singleton page");
      return reply.projection;
    }
    const contract: AlbReadClient = {
      ...original,
      describeLoadBalancers: async () => {
        const rows = (await page("pq.elbv2.load-balancers", {})) as {
          arn: string;
          type: string | null;
          scheme: string | null;
          dnsName: string | null;
        }[];
        return {
          items: rows.map(({ arn, type, scheme, dnsName }) => ({ arn, type, scheme, dnsName })),
          complete: true,
          outcome: { status: "covered" },
        };
      },
      describeListenerConfigurations: async (arn) => {
        const rows = (await page("pq.elbv2.listeners", { loadBalancer: { arn } })) as {
          arn: string;
          loadBalancerArn: string;
          port: number | null;
          protocol: string | null;
          sslPolicy: string | null;
          certificates: string[];
        }[];
        return {
          items: rows.map(({ arn, loadBalancerArn, port, protocol, sslPolicy, certificates }) => ({
            arn,
            loadBalancerArn,
            port,
            protocol,
            sslPolicy,
            certificates,
            mutualAuthentication: null,
          })),
          complete: true,
          outcome: { status: "covered" },
        };
      },
    };
    const input = {
      account: scope.account,
      timestamp: now().toISOString(),
      regions: [scope.region],
      kind: "network" as const,
    };
    const report = await collectAlbPostQuantum({ ...input, client: () => contract });
    expect(report).toEqual(await collectAlbPostQuantum({ ...input, client: () => original }));
    expect(report.passthrough).toMatchObject([{ balancer: arn, listener: listenerArn, protocol: "TCP" }]);
  });

  it("replays the same CloudFront fixture into the shipped report input and keeps separately validated display IDs", async () => {
    const { operation: op, authority } = operation("pq.cloudfront.distribution");
    const transport = vi.fn((req: HttpRequest) => {
      expect(req.path).toBe("/2020-05-31/distribution/D001");
      return Promise.resolve(distribution);
    });
    const ports = { transport, credentials, now, handle, limits };
    const result = await readInventory(op, authority, scope, { parent: { id: "D001" } }, null, ports);
    if (result.kind !== "complete") throw Error("incomplete distribution fixture");
    const projected = distributionReportInput(result.projection, limits);
    const shipped = await cloudFrontInventoryClient({ region: scope.region, ...ports }).getDistribution("D001");
    expect(projected).toEqual(shipped);
    expect(result.projection).toMatchObject({
      origins: [
        { accessControlId: "OAC001", accessControl: handle("pq.cloudfront.origin-access-control") },
        { vpcOriginId: "VPC001", vpcOrigin: handle("pq.cloudfront.vpc-origin") },
      ],
    });
    const reportInput = (row: typeof shipped): CloudFrontReads => ({
      partition: "commercial",
      listDistributions: () => Promise.resolve({ items: ["D001"], complete: true }),
      listDistributionTenants: () => Promise.resolve({ items: [], complete: true }),
      listConnectionGroups: () => Promise.resolve({ items: [], complete: true }),
      getDistribution: () => Promise.resolve({ value: row }),
      getVpcOrigin: (id) => Promise.resolve({ value: { arn: id, policy: "https-only", protocols: ["TLSv1.2"] } }),
      getOriginAccessControl: (id) => Promise.resolve({ value: { signingBehavior: id, originType: "s3" } }),
    });
    const base: LoadBalancerPostQuantumReport = {
      account: scope.account,
      timestamp: now().toISOString(),
      regions: [scope.region],
      listeners: [],
      passthrough: [],
      excluded: [],
      classicListeners: [],
      outcomes: [],
      coverage: assessCoverage({
        account: scope.account,
        regions: [scope.region],
        requestedSurfaceIds: [],
        clustersRequested: [],
        eligibility: [],
        outcomes: [],
      }),
    };
    const originalReport = await addCloudFrontSurfaces(base, reportInput(shipped));
    const contractReport = await addCloudFrontSurfaces(base, reportInput(projected));
    expect(contractReport).toEqual(originalReport);
    expect(contractReport.cloudFrontOrigins).toMatchObject([{ accessControlId: "OAC001" }, { vpcOriginId: "VPC001" }]);
  });
});
