import { expect, it, vi } from "vitest";
import { cloudFrontInventoryClient } from "../../awslite/svc/cloudfront-inventory.js";
import { assessCoverage } from "../../pq/coverage.js";
import { renderPostQuantumReport } from "../../render/post-quantum.js";
import { addCloudFrontSurfaces, cloudFrontReadsFrom } from "../../run/pq-cloudfront.js";
import { Fake, serviceOptions, xmlAnswer } from "../../testing/__fixtures__/awslite-fake.js";

const regions = ["eu-west-1", "us-west-2"];
const account = "111122223333";
const timestamp = "2026-12-05T12:00:00Z";
const scope = { account, regions, requestedSurfaceIds: [], eligibility: [], clustersRequested: [], outcomes: [] };
const report = {
  account,
  regions,
  timestamp,
  coverage: assessCoverage(scope),
  outcomes: [],
  listeners: [],
  classicListeners: [],
  passthrough: [],
  excluded: [],
};

function counted(name: string, entries: string[]) {
  return `<${name}><Quantity>${entries.length}</Quantity>${entries.length ? `<Items>${entries.join("")}</Items>` : ""}</${name}>`;
}

function page(ids: string[], truncated = false, marker = "") {
  return `<DistributionList><Quantity>${ids.length}</Quantity><IsTruncated>${truncated}</IsTruncated>${marker ? `<NextMarker>${marker}</NextMarker>` : ""}${ids.length ? `<Items>${ids.map((id) => `<DistributionSummary><Id>${id}</Id></DistributionSummary>`).join("")}</Items>` : ""}</DistributionList>`;
}

const protocols = counted("OriginSslProtocols", ["<SslProtocol>TLSv1.2</SslProtocol>"]);
const secureTransport = `<OriginProtocolPolicy>https-only</OriginProtocolPolicy>${protocols}`;
const customPorts = "<HTTPPort>80</HTTPPort><HTTPSPort>443</HTTPSPort>";
const behavior =
  "<ViewerProtocolPolicy>redirect-to-https</ViewerProtocolPolicy><CachePolicyId>fixture-policy</CachePolicyId>";
const failover = `<FailoverCriteria>${counted("StatusCodes", ["<StatusCode>500</StatusCode>"])}</FailoverCriteria>`;

function origin(id: string, config: string) {
  return `<Origin><Id>${id}</Id><DomainName>${id}.example</DomainName>${config}</Origin>`;
}

function distribution(id: string, cert: string, alias = "", mode = "direct", target = "pair") {
  const origins = counted("Origins", [
    origin("custom", `<CustomOriginConfig>${customPorts}${secureTransport}</CustomOriginConfig>`),
    origin("bucket", "<S3OriginConfig><OriginAccessIdentity/></S3OriginConfig>"),
    origin("private", "<VpcOriginConfig><VpcOriginId>vo-fixture</VpcOriginId></VpcOriginConfig>"),
    origin(
      "http",
      `<CustomOriginConfig>${customPorts}<OriginProtocolPolicy>http-only</OriginProtocolPolicy>${protocols}</CustomOriginConfig>`,
    ),
  ]);
  const members = counted(
    "Members",
    ["custom", "bucket"].map((id) => `<OriginGroupMember><OriginId>${id}</OriginId></OriginGroupMember>`),
  );
  return `<Distribution xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/"><Id>${id}</Id>
<DomainName>${id}.cloudfront.net</DomainName><Status>Deployed</Status><DistributionConfig>
<ConnectionMode>${mode}</ConnectionMode><CallerReference>fixture-${id}</CallerReference><Comment/><Enabled>true</Enabled><Staging>false</Staging>${counted("Aliases", alias ? [`<CNAME>${alias}</CNAME>`] : [])}
<ViewerCertificate>${cert}</ViewerCertificate>${origins}
${counted("OriginGroups", [`<OriginGroup><Id>pair</Id>${failover}${members}</OriginGroup>`])}
<DefaultCacheBehavior><TargetOriginId>${target}</TargetOriginId>${behavior}</DefaultCacheBehavior>
${counted("CacheBehaviors", [`<CacheBehavior><PathPattern>/private/*</PathPattern><TargetOriginId>private</TargetOriginId>${behavior}</CacheBehavior>`])}
</DistributionConfig></Distribution>`;
}

const defaultCert =
  "<CloudFrontDefaultCertificate>true</CloudFrontDefaultCertificate><MinimumProtocolVersion>TLSv1</MinimumProtocolVersion>";
const acmCert =
  "<ACMCertificateArn>arn:aws:acm:us-east-1:111122223333:certificate/fixture</ACMCertificateArn><SSLSupportMethod>sni-only</SSLSupportMethod><MinimumProtocolVersion>TLSv1.3_2025</MinimumProtocolVersion>";
const iamCert =
  "<IAMCertificateId>sample</IAMCertificateId><SSLSupportMethod>sni-only</SSLSupportMethod><MinimumProtocolVersion>TLSv1.2_2021</MinimumProtocolVersion>";
const endpoint = `<VpcOrigin><Id>vo-fixture</Id><VpcOriginEndpointConfig><Arn>arn:aws:elasticloadbalancing:us-west-2:111122223333:loadbalancer/app/example/1234567890123456</Arn><Name>fixture</Name>${customPorts}${secureTransport}</VpcOriginEndpointConfig></VpcOrigin>`;

function scan(fake: Fake, ready = vi.fn(() => Promise.resolve()), region = "eu-west-1") {
  const client = cloudFrontInventoryClient({ ...serviceOptions(fake.transport), region });
  return addCloudFrontSurfaces(report, cloudFrontReadsFrom(client, ready));
}

function fixture(handler: ConstructorParameters<typeof Fake>[0]) {
  return new Fake((request, index) => {
    if (request.path.endsWith("/distribution-tenants")) {
      expect(request.method).toBe("POST");
      expect(request.body.toString()).toContain("<MaxItems>100</MaxItems>");
      return xmlAnswer("<ListDistributionTenantsResult><DistributionTenantList/></ListDistributionTenantsResult>");
    }
    if (request.path.endsWith("/connection-groups")) {
      expect(request.method).toBe("POST");
      return xmlAnswer("<ListConnectionGroupsResult><ConnectionGroups/></ListConnectionGroupsResult>");
    }
    return handler(request, index);
  });
}

it("reads CloudFront globally once, deduplicates pages and VPC references, and separates viewer and origin evidence", async () => {
  const ready = vi.fn(() => Promise.resolve());
  const fake = fixture((request) => {
    expect(request.method).toBe("GET");
    expect(request.host).toBe("cloudfront.amazonaws.com");
    expect(request.headers.authorization).toContain("/us-east-1/cloudfront/aws4_request");
    const url = new URL(`${request.path}?${request.queryString}`, "https://cloudfront.amazonaws.com");
    switch (url.pathname) {
      case "/2020-05-31/distribution":
        return xmlAnswer(
          url.searchParams.has("Marker") ? page(["EONE", "ETWO", "ETHREE"]) : page(["EONE"], true, "EONE"),
        );
      case "/2020-05-31/distribution/EONE":
        return xmlAnswer(distribution("EONE", defaultCert));
      case "/2020-05-31/distribution/ETWO":
        return xmlAnswer(distribution("ETWO", acmCert, "viewer.example"));
      case "/2020-05-31/distribution/ETHREE":
        return xmlAnswer(distribution("ETHREE", iamCert, "iam.example"));
      case "/2020-05-31/vpc-origin/vo-fixture":
        return xmlAnswer(endpoint);
      default:
        throw new Error("Unexpected fixture request");
    }
  });
  const result = await scan(fake, ready);
  expect(ready).toHaveBeenCalledTimes(8);
  expect(result.coverage.denominator).toBe(2);
  expect(result.coverage.surfaces.map(({ cells, status }) => [cells.length, status])).toEqual([
    [4, "visible-but-algorithm-unknown"],
    [6, "visible-but-algorithm-unknown"],
  ]);
  expect(result.coverage.unmatchedOutcomes).toEqual([]);
  expect(result.cloudFrontViewers).toMatchObject([
    {
      id: "EONE",
      policy: "TLSv1",
      minimumProtocol: "TLSv1",
      returnedPolicy: "TLSv1",
      certificateSource: "provider default",
    },
    {
      id: "ETWO",
      policy: "TLSv1.3_2025",
      minimumProtocol: "TLSv1.3",
      certificateSource: "ACM",
      aliases: ["viewer.example"],
    },
    { id: "ETHREE", policy: "TLSv1.2_2021", certificateSource: "IAM" },
  ]);
  const viewer = result.cloudFrontViewers[1];
  expect(viewer?.finding.evidence.configured?.confidence).toBe("direct");
  expect(viewer?.classification.configured.choices).toEqual([]);
  expect(viewer?.serviceGroupEvidence?.groups).toContain("X25519MLKEM768");
  expect(viewer?.classification.configured.targetOnly).toBe(false);
  expect(viewer?.finding.evidence.observed).toBeUndefined();
  const legs = result.cloudFrontOrigins.filter(({ distributionId }) => distributionId === "EONE");
  expect(legs).toMatchObject([
    {
      kind: "custom",
      groups: ["pair"],
      routes: [{ path: null, target: "pair" }],
      policy: "https-only",
      protocols: ["TLSv1.2"],
    },
    { kind: "bucket", groups: ["pair"], policy: null },
    { kind: "vpc", routes: [{ path: "/private/*", target: "private" }], protocols: ["TLSv1.2"] },
    { kind: "custom", policy: "http-only", routes: [] },
  ]);
  expect(new Set(legs.map(({ finding }) => finding.parent.leg)).size).toBe(4);
  expect(legs.every(({ classification }) => classification.configured.choices.length === 0)).toBe(true);

  const html = renderPostQuantumReport(result);
  expect(html.match(/<caption>[^<]*<\/caption>/g)?.slice(-2)).toMatchInlineSnapshot(`
    [
      "<caption>Viewer policy and certificate configuration</caption>",
      "<caption>Origin transport and declared routes</caption>",
    ]
  `);
  expect(html).toContain('<th scope="row"><code>EONE</code>');
  expect(html).toContain('<th scope="col">Declared routes</th>');
  expect(html).toContain("Groups offered by the service under TLS 1.3");
  expect(html).toContain("Handshake not observed");
  expect(html).not.toContain("undefined");
});

it.each(["empty", "access-denied", "malformed", "partial"])(
  "records a %s global listing in both surfaces",
  async (kind) => {
    const fake = fixture((request) => {
      const url = new URL(`${request.path}?${request.queryString}`, "https://cloudfront.amazonaws.com");
      if (url.pathname.endsWith("/EONE")) return xmlAnswer(distribution("EONE", defaultCert));
      if (url.pathname.includes("vpc-origin")) return xmlAnswer(endpoint);
      if (kind === "empty") return xmlAnswer(page([]));
      if (kind === "access-denied")
        return xmlAnswer("<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>", 403);
      if (kind === "malformed") return xmlAnswer(page([], true));
      if (url.searchParams.has("Marker")) return xmlAnswer("<ErrorResponse/>", 500);
      return xmlAnswer(page(["EONE"], true, "EONE"));
    });
    const result = await scan(fake);
    expect(result.coverage.denominator).toBe(kind === "empty" ? 0 : 2);
    const wanted = kind === "empty" ? "not-applicable" : kind === "access-denied" ? kind : "not-looked-at";
    expect(result.coverage.surfaces.map(({ status }) => status)).toEqual([wanted, wanted]);
    expect(result.cloudFrontViewers).toHaveLength(kind === "partial" ? 1 : 0);
    if (kind !== "empty") {
      expect(result.coverage.surfaces.every(({ unreadInputs }) => unreadInputs > 0)).toBe(true);
      expect(
        result.coverage.surfaces.every(({ cells }) =>
          cells
            .filter(({ operation }) => !["ListDistributionTenants", "ListConnectionGroups"].includes(operation))
            .every(({ status }) => status !== "covered"),
        ),
      ).toBe(true);
    }
  },
);

it("reports tenant settings, unresolved routes, and unread VPC origins as gaps", async () => {
  const fake = fixture((request) => {
    if (request.path.includes("vpc-origin")) return xmlAnswer("<ErrorResponse/>", 403);
    if (request.path.includes("/EONE")) return xmlAnswer(distribution("EONE", acmCert, "", "tenant-only", "missing"));
    if (request.path.includes("/ETWO")) return xmlAnswer("<ErrorResponse/>", 403);
    return xmlAnswer(page(["EONE", "ETWO"]));
  });
  const result = await scan(fake);
  expect(result.coverage.denominator).toBe(2);
  expect(result.cloudFrontViewers[0]?.serviceGroupEvidence).toBeNull();
  expect(result.outcomes).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        surfaceId: "06",
        operation: "GetDistribution",
        status: "visible-but-algorithm-unknown",
      }),
      expect.objectContaining({ surfaceId: "07", operation: "GetDistribution", status: "partial", unreadInputs: 1 }),
      expect.objectContaining({ surfaceId: "07", operation: "GetVpcOrigin", status: "access-denied", unreadInputs: 1 }),
    ]),
  );
});

function oneDistribution(xml: string, readControl?: (id: string) => string) {
  return fixture((request) => {
    if (request.path.endsWith("/EONE")) return xmlAnswer(xml);
    if (request.path.endsWith("/vo-fixture")) return xmlAnswer(endpoint);
    if (request.path.includes("/origin-access-control/")) {
      if (!readControl) return xmlAnswer("<ErrorResponse/>", 403);
      const control = request.path.split("/").at(-1) ?? "";
      return xmlAnswer(
        `<OriginAccessControl><Id>${control}</Id><OriginAccessControlConfig><Name>fixture</Name><OriginAccessControlOriginType>s3</OriginAccessControlOriginType><SigningBehavior>${readControl(control)}</SigningBehavior><SigningProtocol>sigv4</SigningProtocol></OriginAccessControlConfig></OriginAccessControl>`,
      );
    }
    return xmlAnswer(page(["EONE"]));
  });
}

it.each([
  ["redirect-to-https", "TLS", "redirect-to-https"],
  ["allow-all", "follows the viewer: plain HTTP possible", "redirect-to-https"],
  ["", "follows the viewer: plain HTTP possible", "allow-all"],
  ["", "unknown", "redirect-to-https"],
  ["future", "unknown", "redirect-to-https"],
])(
  "binds group origin transport to default and ordered viewer policies (%s)",
  async (viewerPolicy, wanted, defaultPolicy) => {
    const xml = distribution("EONE", defaultCert)
      .replace("<ViewerProtocolPolicy>redirect-to-https", `<ViewerProtocolPolicy>${defaultPolicy}`)
      .replace("<OriginProtocolPolicy>https-only", "<OriginProtocolPolicy>match-viewer")
      .replace("<Quantity>1</Quantity><Items><CacheBehavior>", "<Quantity>2</Quantity><Items><CacheBehavior>")
      .replace(
        "</CacheBehavior></Items>",
        `</CacheBehavior><CacheBehavior><PathPattern>/both/*</PathPattern><TargetOriginId>pair</TargetOriginId>${viewerPolicy ? `<ViewerProtocolPolicy>${viewerPolicy}</ViewerProtocolPolicy>` : ""}<CachePolicyId>fixture-policy</CachePolicyId></CacheBehavior></Items>`,
      );
    const result = await scan(oneDistribution(xml));
    const legs = result.cloudFrontOrigins.filter((row) => row.groups.includes("pair"));
    expect(legs).toHaveLength(2);
    for (const leg of legs) {
      expect(leg.transport).toBe(wanted);
      expect(leg.finding.evidence.configured?.protocol ?? "unknown").toBe(wanted);
      expect(leg.routes.map(({ viewerProtocolPolicy }) => viewerProtocolPolicy)).toEqual([
        defaultPolicy,
        viewerPolicy || null,
      ]);
    }
  },
);

it.each([
  ["missing source", "<MinimumProtocolVersion>TLSv1.3_2025</MinimumProtocolVersion>", "example.net"],
  ["conflicting sources", `${acmCert}<IAMCertificateId>conflict</IAMCertificateId>`, "example.net"],
  ["default with alias", defaultCert, "example.net"],
  ["dedicated IP", acmCert.replace("sni-only", "vip"), "example.net"],
  ["missing support method", acmCert.replace("<SSLSupportMethod>sni-only</SSLSupportMethod>", ""), "example.net"],
  ["unfamiliar policy", acmCert.replace("TLSv1.3_2025", "custom-policy"), "example.net"],
])("keeps ambiguous viewer groups unknown (%s)", async (_name, cert, alias) => {
  const result = await scan(oneDistribution(distribution("EONE", cert, alias)));
  expect(result.cloudFrontViewers[0]?.serviceGroupEvidence).toBeNull();
  expect(result.cloudFrontViewers[0]?.classification.configured.choices).toEqual([]);
  expect(result.cloudFrontViewers[0]?.viewerLimitation).toBeTruthy();
});

it.each(["always", "never", "no-override", "denied"])("uses bucket OAC signing behavior (%s)", async (signing) => {
  const xml = distribution("EONE", defaultCert)
    .replace("<S3OriginConfig>", "<OriginAccessControlId>OACONE</OriginAccessControlId><S3OriginConfig>")
    .replace("<ViewerProtocolPolicy>redirect-to-https", "<ViewerProtocolPolicy>allow-all");
  const result = await scan(oneDistribution(xml, signing === "denied" ? undefined : () => signing));
  const bucket = result.cloudFrontOrigins.find(({ kind }) => kind === "bucket");
  expect(bucket).toMatchObject({
    accessControlId: "OACONE",
    signingBehavior: signing === "denied" ? null : signing,
    transport:
      signing === "always" ? "TLS" : signing === "denied" ? "unknown" : "follows the viewer: plain HTTP possible",
  });
  if (signing === "denied") expect(result.coverage.surfaces[1]?.status).toBe("access-denied");
});

it("shows disabled, staging and desired configuration separately", async () => {
  const xml = distribution("EONE", defaultCert)
    .replace("<Enabled>true", "<Enabled>false")
    .replace("<Status>Deployed", "<Status>InProgress")
    .replace("<Staging>false", "<Staging>true");
  const result = await scan(oneDistribution(xml));
  expect(result.cloudFrontViewers[0]).toMatchObject({
    enabled: false,
    staging: true,
    configurationScope: "desired configuration",
  });
  expect(result.cloudFrontViewers[0]?.serviceGroupEvidence).toBeNull();
  expect(result.cloudFrontViewers[0]?.viewerLimitation).toContain("Staging receives viewer traffic");
  expect(
    result.cloudFrontOrigins.every(({ configurationScope }) => configurationScope === "desired configuration"),
  ).toBe(true);
  const primary = await scan(
    oneDistribution(
      distribution("EONE", acmCert, "example.net")
        .replace("<Enabled>true", "<Enabled>false")
        .replace(
          "<Staging>false</Staging>",
          "<Staging>false</Staging><ContinuousDeploymentPolicyId>CDONE</ContinuousDeploymentPolicyId>",
        ),
    ),
  );
  expect(primary.cloudFrontViewers[0]).toMatchObject({
    status: "Deployed",
    enabled: false,
    staging: false,
    continuousDeploymentPolicyId: "CDONE",
    configurationScope: "deployed configuration",
  });
  expect(renderPostQuantumReport(primary)).toContain("Continuous deployment policy <code>CDONE</code>");
});

it("does not promote unknown origin protocol strings to configured evidence", async () => {
  const xml = distribution("EONE", defaultCert).replace("<SslProtocol>TLSv1.2", "<SslProtocol>TLSvFuture");
  const result = await scan(oneDistribution(xml));
  expect(result.cloudFrontOrigins[0]).toMatchObject({ transport: "unknown", protocols: [] });
  expect(result.cloudFrontOrigins[0]?.finding.evidence.configured).toBeUndefined();
  expect(renderPostQuantumReport(result)).not.toContain("TLSvFuture");
});

it.each([false, true])("enumerates tenant-only accounts or records denied enumeration (%s)", async (denied) => {
  const tenants = `<ListDistributionTenantsResult><DistributionTenantList>
<DistributionTenantSummary><Id>dt-one</Id><DistributionId>EONE</DistributionId><ConnectionGroupId>cg-one</ConnectionGroupId><Enabled>true</Enabled><Status>Deployed</Status>
<Domains><DomainResult><Domain>tenant.example</Domain><Status>active</Status></DomainResult></Domains></DistributionTenantSummary>
<DistributionTenantSummary><Id>dt-two</Id><DistributionId>EONE</DistributionId><ConnectionGroupId>cg-one</ConnectionGroupId><Enabled>false</Enabled><Status>Deployed</Status></DistributionTenantSummary>
</DistributionTenantList></ListDistributionTenantsResult>`;
  const groups =
    "<ListConnectionGroupsResult><ConnectionGroups><ConnectionGroupSummary><Id>cg-one</Id><RoutingEndpoint>edge.example</RoutingEndpoint><Enabled>true</Enabled><Status>Deployed</Status></ConnectionGroupSummary></ConnectionGroups></ListConnectionGroupsResult>";
  const fake = new Fake((request) => {
    if (request.path.endsWith("/distribution-tenants"))
      return denied ? xmlAnswer("<ErrorResponse/>", 403) : xmlAnswer(tenants);
    if (request.path.endsWith("/connection-groups")) return xmlAnswer(groups);
    if (request.path.endsWith("/EONE")) return xmlAnswer(distribution("EONE", "", "", "tenant-only"));
    if (request.path.endsWith("/vo-fixture")) return xmlAnswer(endpoint);
    return xmlAnswer(page([]));
  });
  const result = await scan(fake);
  expect(result.coverage.denominator).toBe(2);
  expect(result.outcomes).not.toContainEqual(expect.objectContaining({ reason: "No distributions returned" }));
  if (denied) {
    expect(result.outcomes).toContainEqual(
      expect.objectContaining({ operation: "ListDistributionTenants", status: "access-denied" }),
    );
    return;
  }
  expect(result.cloudFrontTenants).toMatchObject([
    { id: "dt-one", effectiveTls: "unknown", connectionGroup: { RoutingEndpoint: "edge.example" } },
    { id: "dt-two", effectiveTls: "unknown", enabled: false },
  ]);
  expect(result.cloudFrontOrigins.length).toBeGreaterThan(0);
  expect(
    result.cloudFrontOrigins.every(
      ({ configurationScope, finding }) =>
        configurationScope === "tenant template" && finding.evidence.configured === undefined,
    ),
  ).toBe(true);
  expect(renderPostQuantumReport(result)).toContain("CloudFront distribution tenants");
});

it("uses the China endpoint and signing region without applying commercial policy groups", async () => {
  const fake = oneDistribution(distribution("EONE", acmCert, "example.cn"));
  const result = await scan(fake, undefined, "cn-north-1");
  expect(fake.requests.length).toBeGreaterThan(0);
  for (const request of fake.requests) {
    expect(request.host).toBe("cloudfront.cn-northwest-1.amazonaws.com.cn");
    expect(request.headers.authorization).toContain("/cn-northwest-1/cloudfront/aws4_request");
  }
  expect(result.cloudFrontViewers[0]?.serviceGroupEvidence).toBeNull();
});

it("explains unsupported CloudFront partition coverage before making a request", async () => {
  const fake = oneDistribution(distribution("EONE", defaultCert));
  const result = await scan(fake, undefined, "us-gov-west-1");
  expect(fake.requests).toEqual([]);
  expect(renderPostQuantumReport(result)).toContain("CloudFront in this partition is not covered");
});

it("uses the fixed default policy even when the response contains a contradictory setting", async () => {
  const xml = distribution("EONE", defaultCert.replace("TLSv1<", "TLSv1.3_2025<"));
  const result = await scan(oneDistribution(xml));
  expect(result.cloudFrontViewers[0]).toMatchObject({
    policy: "TLSv1",
    returnedPolicy: "TLSv1.3_2025",
    minimumProtocol: "TLSv1",
  });
});

it("does not treat conflicting origin subtypes as configured transport", async () => {
  const xml = distribution("EONE", defaultCert).replace(
    "</CustomOriginConfig>",
    "</CustomOriginConfig><S3OriginConfig><OriginAccessIdentity/></S3OriginConfig>",
  );
  const result = await scan(oneDistribution(xml));
  expect(result.cloudFrontOrigins[0]).toMatchObject({ kind: "unknown", transport: "unknown" });
  expect(result.cloudFrontOrigins[0]?.finding.evidence.configured).toBeUndefined();
});
