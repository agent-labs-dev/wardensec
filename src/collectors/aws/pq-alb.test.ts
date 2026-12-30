import { writeFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { albPolicyClient } from "../../awslite/svc/alb-policy.js";
import { loadAlbPolicyTable } from "../../pq/alb-policy-groups.js";
import { renderPostQuantumReport } from "../../render/post-quantum.js";
import { collectAlbPostQuantum } from "../../run/pq-alb.js";
import { albPolicyReadsFrom, inventoryReadOptions } from "../../run/pq-alb-reads.js";
import { Fake, serviceOptions, xmlAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import published from "./alb-policy-groups.json" with { type: "json" };

const account = "111122223333";
const region = "eu-west-1";
const timestamp = "2026-12-05T00:00:00Z";
const prefix = `arn:aws:elasticloadbalancing:${region}:${account}`;
const balancer = (label: string) => `${prefix}:loadbalancer/app/${label}/50dc6c495c0c9188`;
const listener = (label: string) => `${prefix}:listener/app/${label}/50dc6c495c0c9188/f2f7dc8efc522ab2`;
const cert = (label: string) => `arn:aws:acm:${region}:${account}:certificate/${label}`;
const legacyPolicy = "ELBSecurityPolicy-Fixture-Unknown-2026-12";
const samplePolicies = {
  public: "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07",
  internal: "ELBSecurityPolicy-TLS13-1-3-RFC9151-FIPS-2023-07",
  hybrid: "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
  target: "ELBSecurityPolicy-Fixture-Target-2026-12",
  unknown: legacyPolicy,
} as const;
const sampleTable = loadAlbPolicyTable({
  ...published,
  policies: { ...published.policies, [samplePolicies.target]: ["MLKEM1024"] },
});

interface FixtureOptions {
  deny?: boolean;
  partial?: boolean;
  throttle?: "once" | "always";
  missingPolicy?: boolean;
  unknownPolicy?: boolean;
  denyPolicy?: boolean;
  mixed?: boolean;
  unreadTag?: boolean;
  partialListeners?: boolean;
}

function setup(flags: FixtureOptions = {}) {
  const labels = flags.mixed ? [...Object.keys(samplePolicies), "managed"] : ["public", "internal", "managed"];
  const response = (op: string, body: string) =>
    xmlAnswer(
      `<${op}Response xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/"><${op}Result>${body}</${op}Result></${op}Response>`,
    );
  const error = (code: string, status: number) =>
    xmlAnswer(`<ErrorResponse><Error><Code>${code}</Code></Error></ErrorResponse>`, status);
  let throttled = false;
  const fake = new Fake((req) => {
    const query = new URLSearchParams(req.body.toString());
    const op = query.get("Action") ?? "";
    const marker = query.get("Marker");
    switch (op) {
      case "DescribeLoadBalancers":
        if (flags.deny || (marker && flags.partial))
          return error(flags.deny ? "AccessDenied" : "InternalFailure", flags.deny ? 403 : 500);
        if (flags.throttle === "always" || (flags.throttle === "once" && !throttled)) {
          throttled = true;
          return error("Throttling", 400);
        }
        return response(
          op,
          `<LoadBalancers>${labels
            .map(
              (label) =>
                `<member><LoadBalancerArn>${balancer(label)}</LoadBalancerArn><Scheme>${label === "public" ? "internet-facing" : "internal"}</Scheme><Type>application</Type><DNSName>${label}.example.invalid</DNSName></member>`,
            )
            .join("")}</LoadBalancers>${flags.partial ? "<NextMarker>load-balancers-2</NextMarker>" : ""}`,
        );
      case "DescribeTags": {
        const arn = query.get("ResourceArns.member.1");
        if (flags.unreadTag && arn === balancer("internal")) return response(op, "<TagDescriptions/>");
        const tags =
          arn === balancer("managed")
            ? "<Tags><member><Key>ingress.k8s.aws/stack</Key><Value>example</Value></member></Tags>"
            : "<Tags/>";
        return response(
          op,
          `<TagDescriptions><member><ResourceArn>${arn}</ResourceArn>${tags}</member></TagDescriptions>`,
        );
      }
      case "DescribeListeners": {
        const arn = query.get("LoadBalancerArn");
        const label = labels.find((item) => arn === balancer(item)) ?? "";
        if (flags.partialListeners && marker) return error("InternalFailure", 500);
        const policyName = flags.mixed ? samplePolicies[label as keyof typeof samplePolicies] : legacyPolicy;
        return response(
          op,
          `<Listeners><member><ListenerArn>${listener(label)}</ListenerArn><LoadBalancerArn>${arn}</LoadBalancerArn><Protocol>HTTPS</Protocol><Port>443</Port><SslPolicy>${policyName}</SslPolicy><Certificates><member><CertificateArn>${cert("first")}</CertificateArn></member></Certificates><MutualAuthentication><Mode>off</Mode></MutualAuthentication></member></Listeners>${label === "public" && !marker ? "<NextMarker>listeners-2</NextMarker>" : ""}`,
        );
      }
      case "DescribeSSLPolicies": {
        const policyName = query.get("Names.member.1");
        expect(flags.mixed ? Object.values(samplePolicies) : [legacyPolicy]).toContain(policyName);
        if (flags.denyPolicy) return error("AccessDenied", 403);
        if (flags.unknownPolicy) return error("SSLPolicyNotFound", 400);
        return response(
          op,
          flags.missingPolicy
            ? "<SslPolicies/>"
            : `<SslPolicies><member><Name>${policyName}</Name><SslProtocols>${policyName === legacyPolicy || policyName === samplePolicies.internal ? "<member>TLSv1.2</member>" : ""}<member>TLSv1.3</member></SslProtocols><Ciphers><member><Name>TLS_AES_256_GCM_SHA384</Name><Priority>1</Priority></member></Ciphers><SupportedLoadBalancerTypes><member>application</member></SupportedLoadBalancerTypes></member></SslPolicies>`,
        );
      }
      case "DescribeListenerCertificates":
        return response(
          op,
          marker
            ? `<Certificates><member><CertificateArn>${cert("second")}</CertificateArn><IsDefault>false</IsDefault></member></Certificates>`
            : `<Certificates><member><CertificateArn>${cert("first")}</CertificateArn><IsDefault>true</IsDefault></member></Certificates><NextMarker>certificates-2</NextMarker>`,
        );
      default:
        throw new Error(`Unexpected operation ${op}`);
    }
  });
  const ready = vi.fn(() => Promise.resolve());
  const client = albPolicyClient(inventoryReadOptions(serviceOptions(fake.transport)));
  return { client: albPolicyReadsFrom(client, ready), fake, ready };
}

function scan(flags?: Parameters<typeof setup>[0]) {
  const { client, fake, ready } = setup(flags);
  return {
    report: collectAlbPostQuantum({ account, timestamp, regions: [region], client: () => client }),
    fake,
    ready,
  };
}

describe("unmanaged HTTPS listener coverage", () => {
  it("deduplicates a repeated listener and reads the same named policy once", async () => {
    const { report, fake } = scan();
    expect((await report).listeners).toHaveLength(2);
    expect(fake.operations().filter((op) => op === "DescribeSSLPolicies")).toHaveLength(1);
    expect(fake.operations().filter((op) => op === "DescribeListeners")).toHaveLength(3);
  });

  it("retains two certificate references without claiming their algorithms", async () => {
    const { listeners } = await scan().report;
    expect(listeners[0]?.certificateFindings.map(({ component }) => component?.id)).toEqual([
      cert("first"),
      cert("second"),
    ]);
    expect(listeners[0]?.certificateFindings[0]?.evidence.configured).toBeUndefined();
  });

  it("excludes a controller-managed load balancer and retains the internal listener", async () => {
    const report = await scan().report;
    expect(report.excluded).toEqual([{ arn: balancer("managed"), region, reason: "Controller-managed load balancer" }]);
    expect(report.listeners.map(({ finding }) => finding.exposure)).toEqual(["internet-facing", "private"]);
  });

  it("keeps the configured TLS 1.2 offer but makes no group claim from the policy name or cipher", async () => {
    const result = await scan().report;
    expect(result.listeners[0]?.policy?.SslProtocols).toEqual(["TLSv1.2", "TLSv1.3"]);
    expect(result.listeners[0]?.classification.configured).toMatchObject({
      choices: [],
      fallback: "unknown",
      targetOnly: false,
    });
    expect(result.coverage.surfaces[0]?.status).toBe("visible-but-algorithm-unknown");
  });

  it("retains a listener whose referenced policy was missing or denied", async () => {
    for (const flags of [{ missingPolicy: true }, { unknownPolicy: true }, { denyPolicy: true }]) {
      const report = await scan(flags).report;
      expect(report.listeners[0]?.policy).toBeNull();
      expect(report.listeners[0]?.finding.evidence.configured?.policyName).toBe(legacyPolicy);
      expect(report.coverage.surfaces[0]?.status).toBe(
        flags.denyPolicy ? "access-denied" : "visible-but-algorithm-unknown",
      );
    }
  });

  it("retains earlier pages without counting a partial region as covered", async () => {
    const report = await scan({ partial: true }).report;
    expect(report.listeners).toHaveLength(2);
    expect(report.coverage.surfaces[0]?.status).toBe("not-looked-at");
    expect(report.outcomes).toContainEqual(
      expect.objectContaining({ operation: "DescribeLoadBalancers", status: "partial" }),
    );
  });

  it.each([
    [
      "a skipped balancer after an unread tag result",
      { unreadTag: true },
      ["DescribeListeners", "DescribeSSLPolicies", "DescribeListenerCertificates"],
    ],
    [
      "an unread listener page",
      { partialListeners: true },
      ["DescribeListeners", "DescribeSSLPolicies", "DescribeListenerCertificates"],
    ],
    [
      "an incomplete inventory with successful downstream reads",
      { partial: true },
      ["DescribeTags", "DescribeListeners", "DescribeSSLPolicies", "DescribeListenerCertificates"],
    ],
  ] as const)("reports incomplete scope for %s despite successful reads", async (_label, flags, operations) => {
    const report = await scan(flags).report;
    expect(report.listeners.length).toBeGreaterThan(0);
    const surface = report.coverage.surfaces[0];
    expect(surface?.status).toBe("not-looked-at");
    expect(surface?.unreadInputs).toBeGreaterThanOrEqual(operations.length);
    for (const operation of operations) {
      const cell = report.coverage.surfaces[0]?.cells.find((entry) => entry.operation === operation);
      expect(cell?.status).toBe("not-looked-at");
      expect(cell?.unreadInputs).toBeGreaterThanOrEqual(1);
      expect(cell?.outcomes).toContainEqual(expect.objectContaining({ status: "partial", unreadInputs: 1 }));
    }
    expect(renderPostQuantumReport(report)).toContain("At least 1 input");
  });

  it("covers the recovered page after throttling", async () => {
    const { fake, ready, report } = scan({ throttle: "once" });
    expect((await report).outcomes).toContainEqual(
      expect.objectContaining({ operation: "DescribeLoadBalancers", status: "covered" }),
    );
    expect(fake.operations().slice(0, 2)).toEqual(["DescribeLoadBalancers", "DescribeLoadBalancers"]);
    expect(ready).toHaveBeenCalledTimes(fake.operations().length);
  });

  it("stops after three credential checks and three requests when throttling persists", async () => {
    const { fake, ready, report } = scan({ throttle: "always" });
    expect((await report).outcomes).toContainEqual(
      expect.objectContaining({ operation: "DescribeLoadBalancers", status: "unavailable", unreadInputs: 1 }),
    );
    expect(fake.operations()).toEqual(["DescribeLoadBalancers", "DescribeLoadBalancers", "DescribeLoadBalancers"]);
    expect(ready).toHaveBeenCalledTimes(3);
  });

  it("reports asked, read, denied, unread and excluded totals and limits mixed-protocol extrema", async () => {
    const visible = setup({ mixed: true });
    const denied = setup({ deny: true });
    const report = await collectAlbPostQuantum({
      account,
      timestamp,
      regions: [region, "eu-west-2", "eu-west-3"],
      policyTable: sampleTable,
      client: (target) => (target === region ? visible.client : target === "eu-west-2" ? denied.client : null),
    });
    expect(report.coverage.denominator).toBe(1);
    expect(report.coverage.surfaces[0]?.status).toBe("access-denied");
    expect(
      report.coverage.surfaces[0]?.cells
        .filter(({ operation }) => operation === "DescribeLoadBalancers")
        .map(({ status }) => status),
    ).toEqual(["covered", "access-denied", "not-looked-at"]);
    const byName = new Map(report.listeners.map((row) => [row.policy?.Name, row]));
    const targetOnly = byName.get(samplePolicies.target);
    expect(targetOnly?.classification.configured.targetOnly).toBe(true);
    expect(targetOnly?.groupFindings[0]?.component?.id).toBe("MLKEM1024");
    const withFallback = byName.get(samplePolicies.public);
    expect(withFallback?.classification.configured).toMatchObject({ targetOnly: false, fallback: "present" });
    expect(withFallback?.finding.evidence.configured).toMatchObject({
      source: "provider's published policy table",
      confidence: "documented",
      documentation: { dateRead: published.dateRead },
    });
    expect(withFallback?.finding.evidence.observed).toBeUndefined();
    expect(byName.get(samplePolicies.hybrid)?.classification.configured.choices).toContainEqual(
      expect.objectContaining({ match: "below-target", construction: "hybrid" }),
    );
    expect(byName.get(samplePolicies.internal)?.classification.configured.choices).toEqual([
      expect.objectContaining({ construction: "classical" }),
    ]);
    expect(byName.get(samplePolicies.unknown)?.groups).toEqual([]);
    const html = renderPostQuantumReport(report);
    expect(html).toContain(
      `From the provider's published policy table, read ${published.dateRead}. Not observed in a handshake.`,
    );
    expect(html.match(/From the provider's published policy table/g)).toHaveLength(4);
    expect(html).toContain("Among documented groups, best target and weakest interim.</p><p>Fallback present");
    expect(html).toContain("Among documented groups, best target and weakest target.</p><p>Fallback absent");
    expect(html).toContain("3 regions asked · 1 read · 1 denied · 1 unread · excluded load balancers 1");
    expect(html).toContain("Among documented groups, best interim and weakest interim");
    expect(html).toContain("The overall offer is incomplete.");
    expect(byName.get(samplePolicies.internal)?.finding.evidence.configured?.complete).toBe(false);
    expect(html).toContain("Key establishment groups unknown");
    expect(html.match(/Target only yes/g)).toHaveLength(1);
    expect(html.match(/Target only no/g)).toHaveLength(3);
    expect(html.match(/Target only unknown/g)).toHaveLength(1);
    expect(html).toContain('<html lang="en">');
    expect(html).toContain('<th scope="col">Configured offer</th>');
    expect(html).toContain("<caption>Read outcomes by region</caption>");
    expect(html).not.toMatch(/undefined|<script|<link/);
    expect(html.indexOf("public.example.invalid")).toBeLessThan(html.indexOf("internal.example.invalid"));
    const [findings, guidance] = html.split("<details><summary>Remedies by surface</summary>");
    expect(guidance).toContain("For an unmanaged HTTPS listener");
    expect(
      findings?.match(/<(?:h[1-3]|caption|summary|dt)>[^<]+<\/(?:h[1-3]|caption|summary|dt)>/g),
    ).toMatchInlineSnapshot(`
      [
        "<h1>Watch post-quantum readiness</h1>",
        "<dt>Assets with documented off-profile key establishment groups</dt>",
        "<dt>Assets with listener evidence to review</dt>",
        "<dt>Findings with a proven reversible policy change</dt>",
        "<dt>Listeners with a guided policy change</dt>",
        "<dt>Listeners with no documented remedy from available evidence</dt>",
        "<dt>Certificate references awaiting algorithm evidence</dt>",
        "<dt>Assets with observed off-profile use</dt>",
        "<dt>Coverage gaps</dt>",
        "<h2>Coverage</h2>",
        "<caption>Read outcomes by region</caption>",
        "<h3>Excluded load balancers</h3>",
        "<summary>57 surfaces not yet covered</summary>",
        "<h2>HTTPS listeners</h2>",
        "<caption>Configured listener findings</caption>",
        "<summary>Ciphers</summary>",
        "<summary>Ciphers</summary>",
        "<summary>Ciphers</summary>",
        "<summary>Ciphers</summary>",
        "<summary>Ciphers</summary>",
      ]
    `);
    expect(html).toContain("1 of 58 surfaces in this build.");
    const samplePath = process.env.WARDEN_PQ_SAMPLE_OUT;
    if (samplePath) writeFileSync(samplePath, html, { mode: 0o600 });
  });
});
