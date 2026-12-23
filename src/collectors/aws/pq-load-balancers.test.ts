import { expect, it, vi } from "vitest";
import { classicElbClient } from "../../awslite/svc/elb-classic.js";
import { parentKey } from "../../pq/evidence.js";
import { renderPostQuantumReport } from "../../render/post-quantum.js";
import { collectAlbPostQuantum } from "../../run/pq-alb.js";
import { addLoadBalancerSurfaces, classicElbReadsFrom } from "../../run/pq-load-balancers.js";
import { Fake, serviceOptions, xmlAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import classicAttributeNames from "./__fixtures__/classic-policy-attribute-names.json" with { type: "json" };
import type { AlbListing, AlbReadClient } from "./pq-alb.js";
import type { ClassicReadClient } from "./pq-classic.js";

const region = "eu-west-1";
const account = "111122223333";
const timestamp = "2026-12-05T00:00:00Z";
const prefix = `arn:aws:elasticloadbalancing:${region}:${account}`;
const arn = `${prefix}:loadbalancer/net/example/50dc6c495c0c9188`;
const publishedPolicy = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09";

function complete<T>(...items: T[]): AlbListing<T> {
  return { items, complete: true, outcome: { status: "covered" } };
}

function networkClient(protocols: string[], policy = publishedPolicy): AlbReadClient {
  return {
    describeLoadBalancers: async () => complete({ arn, type: "network", scheme: "internal", dnsName: null }),
    describeListenerConfigurations: async () =>
      complete(
        ...protocols.map((protocol) => ({
          arn: `${prefix}:listener/net/example/50dc6c495c0c9188/${protocol}`,
          loadBalancerArn: arn,
          port: 443,
          protocol,
          sslPolicy: protocol === "TLS" ? policy : null,
          certificates: [],
          mutualAuthentication: protocol === "TLS" ? { Mode: "verify", TrustStoreArn: "fixture-trust-store" } : null,
        })),
      ),
    describeSslPolicies: vi.fn(async () =>
      complete({ Name: policy, SslProtocols: ["TLSv1.3"], Ciphers: [{ Name: "TLS_AES_256_GCM_SHA384" }] }),
    ),
    describeListenerCertificates: async () => complete({ CertificateArn: "fixture-certificate" }),
    describeLoadBalancerTagKeys: vi.fn(async () => ({ keys: [] })),
  };
}

function scan(client: (target: string) => AlbReadClient, regions = [region]) {
  return collectAlbPostQuantum({ account, timestamp, regions, kind: "network", client });
}

function classicClient(partial = false, missingListeners: "only" | "mixed" | null = null) {
  const fake = new Fake((request) => {
    const query = new URLSearchParams(request.body.toString());
    const operation = query.get("Action");
    const response = (body: string) =>
      xmlAnswer(`<${operation}Response><${operation}Result>${body}</${operation}Result></${operation}Response>`);
    expect(query.get("Version")).toBe("2012-06-01");
    if (operation === "DescribeLoadBalancers") {
      const marker = query.get("Marker");
      if (marker && partial)
        return xmlAnswer("<ErrorResponse><Error><Code>InternalFailure</Code></Error></ErrorResponse>", 500);
      const listener = (protocol: string, port: number, policy: string) =>
        `<member><Listener><Protocol>${protocol}</Protocol><LoadBalancerPort>${port}</LoadBalancerPort></Listener><PolicyNames><member>${policy}</member></PolicyNames></member>`;
      const missing = missingListeners ? "<member><LoadBalancerName>unread-classic</LoadBalancerName></member>" : "";
      if (missingListeners === "only")
        return response(`<LoadBalancerDescriptions>${missing}</LoadBalancerDescriptions>`);
      return response(
        `<LoadBalancerDescriptions>${missing}<member><LoadBalancerName>classic-example</LoadBalancerName><Scheme>internal</Scheme><ListenerDescriptions>${listener("HTTPS", 443, "custom-policy")}${listener("SSL", 8443, "sample-policy")}</ListenerDescriptions></member></LoadBalancerDescriptions>${marker ? "" : "<NextMarker>second-page</NextMarker>"}`,
      );
    }
    expect(operation).toBe("DescribeLoadBalancerPolicies");
    expect(query.get("LoadBalancerName")).toBe("classic-example");
    expect(query.get("PolicyNames.member.1")).toBe("custom-policy");
    expect(query.get("PolicyNames.member.2")).toBe("sample-policy");
    const policy = (name: string, attribute: string, value: string) =>
      `<member><PolicyName>${name}</PolicyName><PolicyTypeName>SSLNegotiationPolicyType</PolicyTypeName><PolicyAttributeDescriptions><member><AttributeName>${attribute}</AttributeName><AttributeValue>${value}</AttributeValue></member></PolicyAttributeDescriptions></member>`;
    return response(
      `<PolicyDescriptions>${policy("custom-policy", "Protocol-TLSv1.2", "true")}${policy("sample-policy", "Reference-Security-Policy", "ELBSecurityPolicy-2016-08")}</PolicyDescriptions>`,
    );
  });
  return classicElbReadsFrom(classicElbClient(serviceOptions(fake.transport)), () => Promise.resolve());
}

it("deduplicates TLS listeners and distinguishes TCP passthrough from UDP", async () => {
  const client = networkClient(["TLS", "TLS", "TCP", "UDP"]);
  const report = await scan(() => client);
  expect(report.listeners).toHaveLength(1);
  expect(report.listeners[0]).toMatchObject({
    groups: [],
    mutualAuthentication: { Mode: "verify", TrustStoreArn: "fixture-trust-store" },
    documentedPolicyName: { keyExchangeGroups: "unknown" },
  });
  expect(report.listeners[0]?.finding.evidence.observed).toBeUndefined();
  expect(report.passthrough).toMatchObject([{ protocol: "TCP", outcome: "not-terminated-here" }]);
  expect(client.describeSslPolicies).toHaveBeenCalledTimes(1);
  expect(client.describeLoadBalancerTagKeys).not.toHaveBeenCalled();
});

it("recognizes a documented hybrid NLB policy outside the proposed list without claiming a handshake", async () => {
  const report = await scan(() => networkClient(["TLS"], "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09"));
  const html = renderPostQuantumReport(report);
  expect(html).toContain("A documented hybrid policy is configured");
  expect(html).not.toContain("open Change a listener TLS policy");
  expect(report.listeners[0]?.groups).toEqual([]);
  expect(report.listeners[0]?.finding.evidence.observed).toBeUndefined();
});

it("keeps undocumented names and the ALB-only policy unknown in network evidence", async () => {
  for (const name of ["fixture-policy", "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07"]) {
    const report = await scan(() => networkClient(["TLS"], name));
    expect(report.listeners[0]?.documentedPolicyName).toBeUndefined();
    expect(report.listeners[0]?.groups).toEqual([]);
  }
});

it("excludes empty and passthrough-only regions from the applicable denominator", async () => {
  const report = await scan(() => networkClient(["TCP", "UDP"]));
  expect(report.coverage.denominator).toBe(0);
  const empty = await scan(() => ({ ...networkClient([]), describeLoadBalancers: async () => complete() }));
  expect(empty.coverage.denominator).toBe(0);
});

it("retains a configured listener when another region denies discovery", async () => {
  const denied = {
    ...networkClient([]),
    describeLoadBalancers: async () => ({
      items: [],
      complete: false,
      outcome: { status: "access-denied", unreadInputs: 1 } as const,
    }),
  };
  const report = await scan((target) => (target === region ? networkClient(["TLS"]) : denied), [region, "us-east-1"]);
  expect(report.listeners).toHaveLength(1);
  expect(report.coverage.surfaces[0]).toMatchObject({ status: "access-denied", unreadInputs: 4 });
});

it("joins Classic attributes to the right listeners and renders the mixed account accessibly", async () => {
  const client = networkClient(["TLS", "TCP"]);
  const alb = await collectAlbPostQuantum({ account, timestamp, regions: [region], client: () => client });
  const nlb = await scan(() => client);
  const report = await addLoadBalancerSurfaces(alb, nlb, () => classicClient());
  expect(report.classicListeners.map((listener) => [listener.port, listener.policies])).toEqual([
    [443, [{ name: "custom-policy", attributes: [{ AttributeName: "Protocol-TLSv1.2", AttributeValue: "true" }] }]],
    [
      8443,
      [
        {
          name: "sample-policy",
          attributes: [{ AttributeName: "Reference-Security-Policy", AttributeValue: "ELBSecurityPolicy-2016-08" }],
        },
      ],
    ],
  ]);
  const page = renderPostQuantumReport(report);
  expect(page).not.toContain("undefined");
  expect(page).toContain('<th scope="row"><code>classic-example</code>');
  expect(page).toContain("<caption>Classic listener policy configuration</caption>");
  expect(page.match(/<h2>[^<]+<\/h2>/g)).toMatchInlineSnapshot(`
    [
      "<h2>Coverage</h2>",
      "<h2>Application HTTPS and Network TLS listeners</h2>",
      "<h2>Network listeners that pass traffic through</h2>",
      "<h2>Classic HTTPS and SSL listeners</h2>",
    ]
  `);
  expect(page).toContain("TLS not terminated here");
});

it("retains Classic listeners from a partial page and accounts for unread dependencies", async () => {
  const client = networkClient([]);
  const alb = await collectAlbPostQuantum({ account, timestamp, regions: [region], client: () => client });
  const nlb = await scan(() => client);
  const report = await addLoadBalancerSurfaces(alb, nlb, () => classicClient(true));
  expect(report.classicListeners).toHaveLength(2);
  expect(report.coverage.surfaces.find(({ surface }) => surface.id === "03")).toMatchObject({
    status: "not-looked-at",
    unreadInputs: 2,
  });
});

async function reportWithClassic(classic: ClassicReadClient, network = networkClient([])) {
  const alb = await collectAlbPostQuantum({ account, timestamp, regions: [region], client: () => network });
  const nlb = await scan(() => network);
  return addLoadBalancerSurfaces(alb, nlb, () => classic);
}

it.each(["only", "mixed"] as const)(
  "treats omitted Classic listener descriptions as partial in a region with %s discovery",
  async (scenario) => {
    const report = await reportWithClassic(classicClient(false, scenario));
    const coverage = report.coverage.surfaces.find(({ surface }) => surface.id === "03");
    expect(coverage?.cells.map(({ operation, status, unreadInputs }) => [operation, status, unreadInputs])).toEqual([
      ["DescribeLoadBalancers", "not-looked-at", 1],
      ["DescribeLoadBalancerPolicies", "not-looked-at", 1],
    ]);
    expect(report.classicListeners).toHaveLength(scenario === "only" ? 0 : 2);
  },
);

const attr = (AttributeName: string, AttributeValue: string) => ({ AttributeName, AttributeValue });
type Attribute = ReturnType<typeof attr>;

function classicPolicies(...policies: Attribute[][]): ClassicReadClient {
  const names = policies.map((_, index) => `fixture-policy-${index}`);
  return {
    describeLoadBalancers: async () =>
      complete({
        LoadBalancerName: "classic",
        DNSName: null,
        Scheme: "internal",
        ListenerDescriptions: [
          { Listener: { Protocol: "HTTPS", LoadBalancerPort: 443, SSLCertificateId: null }, PolicyNames: names },
        ],
      }),
    describeLoadBalancerPolicies: async () =>
      complete(
        ...policies.map((attributes, index) => ({
          PolicyName: names[index] ?? "",
          PolicyTypeName: "SSLNegotiationPolicyType",
          PolicyAttributeDescriptions: attributes,
        })),
      ),
  };
}

it("keeps effective protocols and ciphers unknown for multiple attached negotiation policies", async () => {
  const report = await reportWithClassic(
    classicPolicies(
      [attr("Protocol-TLSv1.1", "true"), attr("AES128-SHA", "true")],
      [attr("Protocol-TLSv1.2", "true"), attr("DHE-RSA-AES256-SHA256", "true")],
    ),
  );
  const row = report.classicListeners[0];
  expect(row?.finding.evidence.configured?.protocolVersion).toBe("unknown");
  expect(row?.offer).toMatchObject({
    protocols: "unknown",
    ciphers: "unknown",
    reason: "Multiple attached negotiation policies",
  });
  expect(row?.policyNames).toEqual(["fixture-policy-0", "fixture-policy-1"]);
  expect(renderPostQuantumReport(report)).toContain("Multiple attached negotiation policies");
});

it("keeps contradictory Classic protocol attributes unknown and identifies unrecognised attributes", async () => {
  const conflict = await reportWithClassic(
    classicPolicies([
      attr("Protocol-TLSv1.2", "true"),
      attr("Protocol-TLSv1.2", "false"),
      attr("Protocol-TLSv1.1", "true"),
    ]),
  );
  expect(conflict.classicListeners[0]?.finding.evidence.configured?.protocolVersion).toBe("unknown");
  expect(conflict.classicListeners[0]?.offer.reason).toBe("Conflicting or invalid policy attributes");
  expect(conflict.classicListeners[0]?.policies[0]?.attributes).toHaveLength(3);

  const direct = await reportWithClassic(
    classicPolicies([
      attr("Protocol-TLSv1.2", "true"),
      attr("Protocol-TLSv1.1", "false"),
      attr("Protocol-Fixture", "true"),
      attr("DHE-RSA-AES256-SHA256", "true"),
      attr("Server-Defined-Cipher-Order", "true"),
    ]),
  );
  expect(direct.classicListeners[0]?.offer).toMatchObject({
    protocols: ["TLSv1.2"],
    ciphers: ["DHE-RSA-AES256-SHA256"],
    unrecognisedProtocolAttributes: ["Protocol-Fixture"],
  });
  const page = renderPostQuantumReport(direct);
  expect(page).toContain("Protocols <code>TLSv1.2</code>");
  expect(page).toContain("Ciphers <code>DHE-RSA-AES256-SHA256</code>");
  expect(page).toContain("Unrecognised protocol attributes <code>Protocol-Fixture</code>");
});

it.each(["ELBSecurityPolicy-2016-08", "fixture-missing-reference"])(
  "shows unresolved reference %s and unknown protocols and ciphers in both formats",
  async (ref) => {
    const report = await reportWithClassic(classicPolicies([attr("Reference-Security-Policy", ref)]));
    expect(report.classicListeners[0]?.offer).toMatchObject({
      protocols: "unknown",
      ciphers: "unknown",
      references: [ref],
    });
    const page = renderPostQuantumReport(report);
    expect(page).toContain(`Predefined policy reference <code>${ref}</code>`);
    expect(page).toContain("Protocols unknown");
    expect(page).toContain("Ciphers unknown");
    expect(page).toContain("Predefined policy reference unresolved");
  },
);

it("keeps the certificate cell partial when one of two NLB TLS listeners returns no references", async () => {
  const network = networkClient(["TLS"]);
  const base = await network.describeListenerConfigurations(arn);
  const first = base.items[0];
  if (!first) throw new Error("Expected a TLS listener fixture");
  network.describeListenerConfigurations = async () =>
    complete(first, { ...first, arn: `${first.arn}-second`, port: 8443 });
  network.describeListenerCertificates = async (listener) =>
    listener === first.arn ? complete() : complete({ CertificateArn: "fixture-certificate" });
  const report = await scan(() => network);
  expect(
    report.coverage.surfaces[0]?.cells.find(({ operation }) => operation === "DescribeListenerCertificates"),
  ).toMatchObject({ status: "not-looked-at", unreadInputs: 1 });
  expect(report.listeners.map(({ certificatesComplete }) => certificatesComplete)).toEqual([false, true]);
  expect(report.listeners[0]?.noCertificateReferences).toBe(true);
  expect(renderPostQuantumReport(report)).toContain("Provider returned no certificate references");
});

it.each([
  [false, "active", "on"],
  [true, "removed", "off"],
] as const)(
  "renders all returned NLB mutual TLS settings including expiry behavior %s",
  async (expiry, association, advertise) => {
    const network = networkClient(["TLS"]);
    const base = await network.describeListenerConfigurations(arn);
    const first = base.items[0];
    if (!first) throw new Error("Expected a TLS listener fixture");
    network.describeListenerConfigurations = async () =>
      complete({
        ...first,
        mutualAuthentication: {
          Mode: "verify",
          TrustStoreArn: "fixture-trust-store",
          IgnoreClientCertificateExpiry: expiry,
          TrustStoreAssociationStatus: association,
          AdvertiseTrustStoreCaNames: advertise,
        },
      });
    const page = renderPostQuantumReport(await scan(() => network));
    expect(page).toContain("<dt>Mode</dt><dd><code>verify</code></dd>");
    expect(page).toContain("<dt>Trust store</dt><dd><code>fixture-trust-store</code></dd>");
    expect(page).toContain(`<dt>Ignore expired client certificates</dt><dd><code>${expiry}</code></dd>`);
    expect(page).toContain(`<dt>Advertise trust store CA names</dt><dd><code>${advertise}</code></dd>`);
    expect(page).toContain(`<dt>Trust store association status</dt><dd><code>${association}</code></dd>`);
    expect(renderPostQuantumReport(await scan(() => networkClient(["TLS"])))).toContain(
      "<dt>Ignore expired client certificates</dt><dd>Not returned</dd>",
    );
  },
);

it.each(["ADH-RC4-MD5", "FIXTURE-FUTURE-CIPHER"])(
  "lists the provider cipher %s in JSON and HTML without a name filter",
  async (cipher) => {
    const attributes = [...new Set([...classicAttributeNames, cipher])].map((name) =>
      attr(name, name === cipher || name === "Protocol-TLSv1.2" ? "true" : "false"),
    );
    const report = await reportWithClassic(classicPolicies(attributes));
    const json = JSON.parse(JSON.stringify(report));
    expect(json.classicListeners[0].offer.ciphers).toEqual([cipher]);
    expect(json.classicListeners[0].offer.serverDefinedCipherOrder).toBe(false);
    const html = renderPostQuantumReport(report);
    expect(html).toContain(`<p>Ciphers <code>${cipher}</code></p>`);
    expect(html).toContain("<p>Server-defined cipher order <code>false</code></p>");
  },
);

it("keeps the Classic offer unknown when a provider cipher has an invalid value", async () => {
  const report = await reportWithClassic(
    classicPolicies([
      attr("Protocol-TLSv1.2", "true"),
      attr("ADH-RC4-MD5", "true"),
      attr("FIXTURE-FUTURE-CIPHER", "enabled"),
      attr("Server-Defined-Cipher-Order", "true"),
    ]),
  );
  expect(report.classicListeners[0]?.offer).toMatchObject({
    protocols: "unknown",
    ciphers: "unknown",
    reason: "Conflicting or invalid policy attributes",
  });
  expect(renderPostQuantumReport(report)).toContain("<p>Server-defined cipher order <code>true</code></p>");
});

it("names the uncovered ALB surface when only the network listener surface was requested", async () => {
  const html = renderPostQuantumReport(await scan(() => networkClient(["TLS"])));
  expect(html).toContain("<li>ALB HTTPS listener</li>");
  expect(html).not.toContain("<li>NLB TLS listener</li>");
});

it("re-reads the same listener finding before showing a configured remedy", async () => {
  const before = await scan(() => networkClient(["TLS"], "ELBSecurityPolicy-2016-08"));
  const after = await scan(() => networkClient(["TLS"], "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"));
  const unread = await scan(() => ({
    ...networkClient(["TLS"], "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"),
    describeSslPolicies: () => Promise.resolve(complete()),
  }));
  const keyOf = (report: typeof before) => report.listeners.map(({ finding }) => parentKey(finding.parent));
  expect(keyOf(after)).toEqual(keyOf(before));
  expect(keyOf(unread)).toEqual(keyOf(before));
  expect(renderPostQuantumReport(before)).not.toContain("The proposed policy is configured.");
  expect(renderPostQuantumReport(after)).toContain(
    "The proposed policy is configured. Check handshake evidence separately.",
  );
  expect(renderPostQuantumReport(unread)).toContain("The policy could not be read back. This finding stays open.");
});
