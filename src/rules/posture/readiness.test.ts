import { expect, it } from "vitest";
import { acmClient } from "../../awslite/svc/acm.js";
import { apiGatewayClient, apiGatewayV2Client } from "../../awslite/svc/apigateway.js";
import { elbV2Client } from "../../awslite/svc/elbv2.js";
import { makeCtx } from "../../collectors/aws/__fixtures__/context.js";
import { collectApiGateway } from "../../collectors/aws/apigateway.js";
import { collectElb } from "../../collectors/aws/elb.js";
import type { EvidenceKind, EvidenceRecord } from "../../model/index.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { apiGatewayReadsFrom, elbReadsFrom } from "../../run/lite-reads.js";
import { Fake, jsonAnswer, serviceOptions, xmlAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { ACCOUNT, baseInput, healthyReceipts, REGION, receipt } from "../__fixtures__/estate.js";
import { detailBucket, READS_NONE, SITE_BUCKET, SITE_BUCKET_H, statement } from "../__fixtures__/V-015.js";
import { keyed, normaliseCtx } from "../__fixtures__/vulns.js";
import { RuleCtxInput } from "../ctx.js";
import { runDetection } from "../index.js";
import {
  buildReadinessReport,
  READINESS,
  readinessCopyViolations,
  readinessProse,
  renderReadinessReportText,
} from "./readiness.js";

function record(kind: EvidenceKind, raw: unknown) {
  const r = normaliseEvidence(kind, raw, normaliseCtx());
  if (!r.ok) throw new Error(r.reason);
  return r.record;
}
const items = (...evidence: EvidenceRecord[]) =>
  runDetection({ ctx: RuleCtxInput.parse(baseInput({ evidence })) }).readiness;
const ready = () => Promise.resolve();
it("carries scheduled listener policies and ACM and IAM references through the query client", async () => {
  const lb = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/web/50dc6c495c0c9188`;
  const listener = lb.replace("loadbalancer/", "listener/") + "/f2f7dc8efc522ab2";
  const refs = [
    `arn:aws:acm:${REGION}:${ACCOUNT}:certificate/12345678-abcd-4000-8000-123456789abc`,
    `arn:aws:iam::${ACCOUNT}:server-certificate/web`,
  ];
  const policy = "ELBSecurityPolicy-2016-08";
  const fake: Fake = new Fake(() => {
    const op = fake.operations().at(-1);
    const data =
      op === "DescribeLoadBalancers"
        ? `<LoadBalancers><member><LoadBalancerArn>${lb}</LoadBalancerArn><Type>application</Type></member></LoadBalancers>`
        : op === "DescribeListeners"
          ? `<Listeners><member><ListenerArn>${listener}</ListenerArn><LoadBalancerArn>${lb}</LoadBalancerArn><Protocol>HTTPS</Protocol><Port>443</Port><SslPolicy>${policy}</SslPolicy><Certificates>${refs.map((ref) => `<member><CertificateArn>${ref}</CertificateArn></member>`).join("")}</Certificates></member></Listeners>`
          : "<TargetGroups/>";
    return xmlAnswer(`<${op}Response><${op}Result>${data}</${op}Result></${op}Response>`);
  });
  const t = makeCtx({ region: REGION });
  const reads = elbReadsFrom(elbV2Client(serviceOptions(fake.transport, { region: REGION })), ready);
  await collectElb(t.ctx, { clients: { elb: () => reads } }, t.sink);
  const rows = items(
    ...t.pages.flatMap((p) =>
      (p.body as { loadBalancers: object[] }).loadBalancers.map((row) => record("elb.load_balancer", row)),
    ),
  );
  expect(rows).toContainEqual(expect.objectContaining({ resource: keyed(listener), algorithm: policy }));
  for (const ref of refs)
    expect(rows).toContainEqual(expect.objectContaining({ resource: keyed(ref), algorithm: "unknown" }));
});
it("matches a scheduled REST policy on its endpoint type and keeps disabled endpoints out", async () => {
  const name = "SecurityPolicy_TLS13_1_2_PQ_2025_09";
  const fake = new Fake(({ path }) => {
    if (path === "/restapis")
      return jsonAnswer(
        {
          item: ["REGIONAL", "EDGE", "PRIVATE"].map((type, i) => ({
            id: "api" + i,
            securityPolicy: name,
            endpointConfiguration: { types: [type] },
            disableExecuteApiEndpoint: i === 2,
          })),
        },
        200,
        "application/json",
      );
    if (path === "/v2/apis")
      return jsonAnswer({ items: [{ apiId: "http1", protocolType: "HTTP" }] }, 200, "application/json");
    return jsonAnswer({ item: [], items: [] }, 200, "application/json");
  });
  const opts = serviceOptions(fake.transport, { region: REGION });
  const t = makeCtx({ region: REGION });
  const reads = apiGatewayReadsFrom(apiGatewayClient(opts), apiGatewayV2Client(opts), ready);
  await collectApiGateway(t.ctx, { clients: { apigateway: () => reads } }, t.sink);
  const rows = items(
    ...t.pages.flatMap((p) => (p.body as { apis: object[] }).apis.map((row) => record("apigw.api", row))),
  );
  expect(rows).toHaveLength(3);
  expect(rows).toContainEqual(
    expect.objectContaining({
      resource: keyed("rest/api0"),
      status: "observed",
      algorithm: name,
      remedy: expect.stringContaining("supports hybrid"),
    }),
  );
  expect(rows).toContainEqual(expect.objectContaining({ resource: keyed("rest/api1"), algorithm: "unknown" }));
  expect(rows).toContainEqual(
    expect.objectContaining({
      resource: keyed("http/http1"),
      algorithm: "TLS_1_2",
      remedy: expect.stringContaining("provider"),
    }),
  );
});
it("keeps launch key names out of readiness and never guesses a type", () => {
  const raw = { InstanceId: "i-0123456789abcdef0", KeyName: "private-label" };
  const instance = record("ec2.instance", raw);
  expect(JSON.stringify(instance.material)).not.toContain(raw.KeyName);
  expect(items(instance)).toEqual([
    expect.objectContaining({ rule: "pq-launch", resource: instance.resource.stable_id_h, algorithm: "unknown" }),
  ]);
  const without = record("ec2.instance", { InstanceId: raw.InstanceId });
  expect(items(without)).toEqual([]);
  expect(instance.ahash).toBe(without.ahash);
  expect(instance.vhash).toBe(without.vhash);
});
it.each(["aws:SecureTransport", "s3:TlsVersion"])(
  "reports %s as a policy condition only after a successful read",
  (key) => {
    const statements = [
      statement({
        effect: "Deny",
        conditions: [
          {
            op: key.startsWith("aws") ? "Bool" : "NumericLessThan",
            key,
            values: key.startsWith("aws") ? ["false"] : [1.2],
          },
        ],
      }),
    ];
    const bucket = (unread: boolean) =>
      detailBucket(
        SITE_BUCKET,
        SITE_BUCKET_H,
        { statements, ...(unread ? { reads: READS_NONE } : {}) },
        { handle: "res-1", str: "STR#1" },
      );
    expect(items(bucket(false))).toEqual([
      expect.objectContaining({
        status: "not-collected",
        algorithm: "unknown",
        remedy: expect.stringContaining("TLS conditions"),
      }),
    ]);
    expect(items(bucket(true))).toEqual([
      expect.objectContaining({
        status: "unavailable",
        algorithm: "unknown",
        remedy: expect.stringContaining("Read the bucket policy"),
      }),
    ]);
  },
);

it("labels scheduled observations separately from unavailable key material without offline inputs", () => {
  const ref = `arn:aws:acm:${REGION}:${ACCOUNT}:certificate/12345678-abcd-4000-8000-123456789abc`;
  const lb = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/web/50dc6c495c0c9188`;
  const listener = lb.replace("loadbalancer/", "listener/") + "/f2f7dc8efc522ab2";
  const tls = { arn: listener, protocol: "HTTPS", sslPolicy: "ELBSecurityPolicy-2016-08", certificateArns: [ref] };
  const key = record("kms.key", { KeyId: "key-1", KeySpec: "RSA_2048", KeyUsage: "SIGN_VERIFY" });
  const instance = record("ec2.instance", { InstanceId: "i-0123456789abcdef0", KeyName: "rsa-private" });
  const api = record("apigw.api", { key: "websocket/api", apiType: "websocket" });
  const rest = record("apigw.api", { key: "rest/api", apiType: "rest", endpointType: "EDGE" });
  const elb = record("elb.load_balancer", { arn: lb, type: "application", listenersRead: true, listeners: [tls] });
  const rows = items(elb, instance, key, api, rest);
  expect(rows).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        rule: "pq-listener",
        resource: keyed(listener),
        status: "observed",
        algorithm: tls.sslPolicy,
      }),
      expect.objectContaining({
        rule: "pq-key",
        resource: key.resource.stable_id_h,
        status: "observed",
        algorithm: "RSA_2048",
        remedy: expect.stringContaining("signing"),
      }),
      expect.objectContaining({
        rule: "pq-certificate",
        resource: keyed(ref),
        status: "not-collected",
        algorithm: "unknown",
        remedy: expect.stringContaining("expiry"),
      }),
      expect.objectContaining({
        rule: "pq-launch",
        status: "not-collected",
        algorithm: "unknown",
        remedy: expect.stringContaining("ED25519"),
      }),
      expect.objectContaining({ rule: "pq-http", status: "provider-fixed", algorithm: "TLS_1_2" }),
      expect.objectContaining({ rule: "pq-rest", status: "unavailable", algorithm: "unknown" }),
    ]),
  );
  expect(JSON.stringify(rows)).not.toMatch(/rsa-private|arn:aws/);
  const ctx = RuleCtxInput.parse(baseInput({ evidence: [elb] }));
  const cert = { CertificateArn_h: keyed(ref), KeyAlgorithm: "EC_secp384r1" };
  expect(runDetection({ ctx, certificates: [cert] }).readiness).toContainEqual(
    expect.objectContaining({ rule: "pq-certificate", status: "offline", algorithm: cert.KeyAlgorithm }),
  );
  expect(runDetection({ ctx, certificates: [cert, { ...cert, KeyAlgorithm: "RSA_4096" }] }).readiness).toContainEqual(
    expect.objectContaining({ rule: "pq-certificate", status: "unavailable", algorithm: "unknown" }),
  );
});

it.each([undefined, false])("reports an incomplete listener inventory when listenersRead is %s", (listenersRead) => {
  const arn = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/web/50dc6c495c0c9188`;
  const lb = record("elb.load_balancer", { arn, type: "application", listenersRead, listeners: [] });
  expect(items(lb)).toEqual([
    expect.objectContaining({
      resource: keyed(arn),
      rule: "pq-listener",
      status: "unavailable",
      algorithm: "unknown",
      remedy: expect.stringContaining("listener inventory"),
    }),
  ]);
  expect(items(record("elb.load_balancer", { arn, type: "application", listenersRead: true, listeners: [] }))).toEqual(
    [],
  );
});

it("names scheduled coverage gaps even when there are no inventory items", () => {
  expect(READINESS.unread).toMatchObject({
    "IAM server certificate algorithms": expect.stringMatching(/ACM/),
    "Host keys": expect.stringMatching(/launch key pair type/),
  });
  for (const collected of [
    "CloudFront",
    "Certificate algorithms",
    "Certificate expiry",
    "EC2 key types",
    "API Gateway domains",
  ]) {
    expect(READINESS.unread).not.toHaveProperty(collected);
  }
  expect(READINESS.rules.map((r) => r.id)).toEqual(
    expect.arrayContaining([
      "pq-certificate",
      "pq-launch",
      "pq-domain",
      "pq-cloudfront-viewer",
      "pq-cloudfront-origin",
    ]),
  );
});

it("observes scheduled certificate algorithms and expiry from the elb collector", async () => {
  const lb = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/web/50dc6c495c0c9188`;
  const listener = lb.replace("loadbalancer/", "listener/") + "/f2f7dc8efc522ab2";
  const ref = `arn:aws:acm:${REGION}:${ACCOUNT}:certificate/12345678-abcd-4000-8000-123456789abc`;
  const fake: Fake = new Fake(() => {
    const op = fake.operations().at(-1);
    const data =
      op === "DescribeLoadBalancers"
        ? `<LoadBalancers><member><LoadBalancerArn>${lb}</LoadBalancerArn><Type>application</Type></member></LoadBalancers>`
        : op === "DescribeListeners"
          ? `<Listeners><member><ListenerArn>${listener}</ListenerArn><LoadBalancerArn>${lb}</LoadBalancerArn><Protocol>HTTPS</Protocol><Port>443</Port><SslPolicy>ELBSecurityPolicy-2016-08</SslPolicy><Certificates><member><CertificateArn>${ref}</CertificateArn></member></Certificates></member></Listeners>`
          : "<TargetGroups/>";
    return xmlAnswer(`<${op}Response><${op}Result>${data}</${op}Result></${op}Response>`);
  });
  const t = makeCtx({ region: REGION });
  const base = elbReadsFrom(elbV2Client(serviceOptions(fake.transport, { region: REGION })), ready);
  const reads = {
    ...base,
    describeCertificate: async () => ({ keyAlgorithm: "RSA_2048", notAfter: "2030-01-01T00:00:00.000Z" }),
  };
  await collectElb(t.ctx, { clients: { elb: () => reads } }, t.sink);
  const rows = items(
    ...t.pages.flatMap((p) =>
      (p.body as { loadBalancers: object[] }).loadBalancers.map((row) => record("elb.load_balancer", row)),
    ),
  );
  expect(rows).toContainEqual(
    expect.objectContaining({
      rule: "pq-certificate",
      resource: keyed(ref),
      status: "observed",
      algorithm: "RSA_2048",
      detail: expect.stringContaining("2030-01-01"),
      remedy: expect.stringContaining("renewal"),
    }),
  );
});

it.each([
  ["algorithm only", () => jsonAnswer({ Certificate: { KeyAlgorithm: "RSA_2048" } }), "RSA_2048", "Expiry unavailable"],
  ["empty certificate", () => jsonAnswer({ Certificate: {} }), "unknown", "Key algorithm and expiry unavailable"],
  [
    "denied",
    () => jsonAnswer({ __type: "AccessDeniedException", message: "not authorized" }, 403),
    "unknown",
    undefined,
  ],
])(
  "runs a %s ACM answer through the adapter and collector to an unavailable row",
  async (_name, acmAnswer, algorithm, missing) => {
    const lb = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/web/50dc6c495c0c9188`;
    const listener = lb.replace("loadbalancer/", "listener/") + "/f2f7dc8efc522ab2";
    const ref = `arn:aws:acm:${REGION}:${ACCOUNT}:certificate/12345678-abcd-4000-8000-123456789abc`;
    const fake: Fake = new Fake(() => {
      const op = fake.operations().at(-1);
      const data =
        op === "DescribeLoadBalancers"
          ? `<LoadBalancers><member><LoadBalancerArn>${lb}</LoadBalancerArn><Type>application</Type></member></LoadBalancers>`
          : op === "DescribeListeners"
            ? `<Listeners><member><ListenerArn>${listener}</ListenerArn><LoadBalancerArn>${lb}</LoadBalancerArn><Protocol>HTTPS</Protocol><Port>443</Port><SslPolicy>ELBSecurityPolicy-2016-08</SslPolicy><Certificates><member><CertificateArn>${ref}</CertificateArn></member></Certificates></member></Listeners>`
            : "<TargetGroups/>";
      return xmlAnswer(`<${op}Response><${op}Result>${data}</${op}Result></${op}Response>`);
    });
    const acmFake = new Fake(acmAnswer);
    const t = makeCtx({ region: REGION });
    const reads = elbReadsFrom(
      elbV2Client(serviceOptions(fake.transport, { region: REGION })),
      ready,
      acmClient(serviceOptions(acmFake.transport, { region: REGION })),
    );
    await collectElb(t.ctx, { clients: { elb: () => reads } }, t.sink);
    const rows = items(
      ...t.pages.flatMap((p) =>
        (p.body as { loadBalancers: object[] }).loadBalancers.map((row) => record("elb.load_balancer", row)),
      ),
    );
    expect(rows).toContainEqual(
      expect.objectContaining({
        rule: "pq-certificate",
        status: "unavailable",
        algorithm,
        ...(missing === undefined ? {} : { detail: expect.stringContaining(missing) }),
      }),
    );
  },
);

it("reads hyphenated ACM KeyAlgorithm values like EC-secp384r1 with an OK receipt and renewal guidance", async () => {
  const lb = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/web/50dc6c495c0c9188`;
  const listener = lb.replace("loadbalancer/", "listener/") + "/f2f7dc8efc522ab2";
  const ref = `arn:aws:acm:${REGION}:${ACCOUNT}:certificate/12345678-abcd-4000-8000-123456789abc`;
  const fake: Fake = new Fake(() => {
    const op = fake.operations().at(-1);
    const data =
      op === "DescribeLoadBalancers"
        ? `<LoadBalancers><member><LoadBalancerArn>${lb}</LoadBalancerArn><Type>application</Type></member></LoadBalancers>`
        : op === "DescribeListeners"
          ? `<Listeners><member><ListenerArn>${listener}</ListenerArn><LoadBalancerArn>${lb}</LoadBalancerArn><Protocol>HTTPS</Protocol><Port>443</Port><SslPolicy>ELBSecurityPolicy-2016-08</SslPolicy><Certificates><member><CertificateArn>${ref}</CertificateArn></member></Certificates></member></Listeners>`
          : "<TargetGroups/>";
    return xmlAnswer(`<${op}Response><${op}Result>${data}</${op}Result></${op}Response>`);
  });
  const acmFake = new Fake(() => jsonAnswer({ Certificate: { KeyAlgorithm: "EC-secp384r1", NotAfter: 1830297599 } }));
  const t = makeCtx({ region: REGION });
  const reads = elbReadsFrom(
    elbV2Client(serviceOptions(fake.transport, { region: REGION })),
    ready,
    acmClient(serviceOptions(acmFake.transport, { region: REGION })),
  );
  const out = await collectElb(t.ctx, { clients: { elb: () => reads } }, t.sink);
  expect(out.receipt.status).toBe("OK");
  const rows = items(
    ...t.pages.flatMap((p) =>
      (p.body as { loadBalancers: object[] }).loadBalancers.map((row) => record("elb.load_balancer", row)),
    ),
  );
  expect(rows).toContainEqual(
    expect.objectContaining({
      rule: "pq-certificate",
      resource: keyed(ref),
      status: "observed",
      algorithm: "EC-secp384r1",
      remedy: expect.stringContaining("renewal"),
    }),
  );
});

it("marks a certificate unavailable when its scheduled describe failed, never guessed", () => {
  const ref = `arn:aws:acm:${REGION}:${ACCOUNT}:certificate/12345678-abcd-4000-8000-123456789abc`;
  const lb = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/web/50dc6c495c0c9188`;
  const listener = lb.replace("loadbalancer/", "listener/") + "/f2f7dc8efc522ab2";
  const elb = record("elb.load_balancer", {
    arn: lb,
    type: "application",
    listenersRead: true,
    listeners: [{ arn: listener, protocol: "HTTPS", sslPolicy: "ELBSecurityPolicy-2016-08", certificateArns: [ref] }],
    certificates: [{ arn: ref, read: false }],
  });
  expect(items(elb)).toContainEqual(
    expect.objectContaining({ rule: "pq-certificate", status: "unavailable", algorithm: "unknown" }),
  );
});

it.each([
  ["algorithm without expiry", { keyAlgorithm: "RSA_2048", read: true }, "RSA_2048", "Expiry unavailable"],
  [
    "expiry without algorithm",
    { notAfter: "2031-01-01T00:00:00.000Z", read: true },
    "unknown",
    "Key algorithm unavailable",
  ],
  ["neither field", { read: true }, "unknown", "Key algorithm and expiry unavailable"],
])("keeps a partial certificate read (%s) unavailable with the known field kept", (_name, cert, algorithm, missing) => {
  const ref = `arn:aws:acm:${REGION}:${ACCOUNT}:certificate/12345678-abcd-4000-8000-123456789abc`;
  const lb = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/web/50dc6c495c0c9188`;
  const listener = lb.replace("loadbalancer/", "listener/") + "/f2f7dc8efc522ab2";
  const elb = record("elb.load_balancer", {
    arn: lb,
    type: "application",
    listenersRead: true,
    listeners: [{ arn: listener, protocol: "HTTPS", sslPolicy: "ELBSecurityPolicy-2016-08", certificateArns: [ref] }],
    certificates: [{ arn: ref, ...cert }],
  });
  expect(items(elb)).toContainEqual(
    expect.objectContaining({
      rule: "pq-certificate",
      status: "unavailable",
      algorithm,
      detail: expect.stringContaining(missing),
    }),
  );
});

it.each([
  ["rsa", "RSA", "ED25519 key"],
  ["ed25519", "ED25519", "None yet"],
])("observes a %s launch key pair type from scheduled evidence", (type, algorithm, remedyPart) => {
  const instance = record("ec2.instance", {
    InstanceId: "i-0123456789abcdef0",
    KeyName: "private-label",
    KeyPairType: type,
    KeyPairsRead: true,
  });
  expect(items(instance)).toEqual([
    expect.objectContaining({
      rule: "pq-launch",
      status: "observed",
      algorithm,
      remedy: expect.stringContaining(remedyPart),
    }),
  ]);
  expect(JSON.stringify(items(instance))).not.toContain("private-label");
});

it("keeps a launch key unavailable when the pair listing was read and the pair is absent", () => {
  const instance = record("ec2.instance", {
    InstanceId: "i-0123456789abcdef0",
    KeyName: "gone",
    KeyPairsRead: true,
  });
  expect(items(instance)).toEqual([
    expect.objectContaining({ rule: "pq-launch", status: "unavailable", algorithm: "unknown" }),
  ]);
});

it("never calls a key pair created after launch the launch key, and keeps the material hash fixed", () => {
  const base = {
    InstanceId: "i-0123456789abcdef0",
    KeyName: "reused",
    LaunchTime: "2026-08-01T00:00:00.000Z",
  };
  const replaced = record("ec2.instance", {
    ...base,
    KeyPairType: "ed25519",
    KeyPairsRead: true,
    KeyPairCreateTime: "2026-09-01T00:00:00.000Z",
    CurrentKeyPairType: "ed25519",
  });
  expect(items(replaced)).toEqual([
    expect.objectContaining({
      rule: "pq-launch",
      status: "unavailable",
      algorithm: "unknown",
      detail: expect.stringContaining("Current account entry is ED25519"),
    }),
  ]);
  const plain = record("ec2.instance", base);
  const stamped = record("ec2.instance", {
    ...base,
    KeyPairType: "rsa",
    KeyPairsRead: true,
    KeyPairsState: "read",
    KeyPairMatch: "matched",
    KeyPairCreateTime: "2026-07-01T00:00:00.000Z",
  });
  expect(stamped.ahash).toBe(plain.ahash);
  expect(stamped.vhash).not.toBe(plain.vhash);
});

it("reads a denied key listing as unavailable and a legacy unstamped record as not collected", () => {
  const denied = record("ec2.instance", {
    InstanceId: "i-0123456789abcdef0",
    KeyName: "k",
    KeyPairsRead: false,
    KeyPairsState: "denied",
  });
  expect(items(denied)).toEqual([
    expect.objectContaining({ rule: "pq-launch", status: "unavailable", algorithm: "unknown" }),
  ]);
  const legacy = record("ec2.instance", { InstanceId: "i-0123456789abcdef0", KeyName: "k" });
  expect(items(legacy)).toEqual([
    expect.objectContaining({ rule: "pq-launch", status: "not-collected", algorithm: "unknown" }),
  ]);
  const skipped = record("ec2.instance", {
    InstanceId: "i-0123456789abcdef0",
    KeyName: "k",
    KeyPairsState: "skipped",
  });
  expect(items(skipped)).toEqual([expect.objectContaining({ rule: "pq-launch", status: "not-collected" })]);
});

it.each([
  ["failed", "unavailable", "Custom domain read failed"],
  ["truncated", "unavailable", "Custom domain read truncated"],
  ["skipped", "not-collected", "Custom domain read skipped"],
])("surfaces a %s domain read as a gap row even with no mapped domains", (domainRead, status, detail) => {
  const api = record("apigw.api", {
    key: "rest/api0",
    apiType: "rest",
    endpointType: "REGIONAL",
    executeApiDisabled: true,
    domainRead,
  });
  expect(items(api).filter((i) => i.rule === "pq-domain")).toEqual([
    expect.objectContaining({ status, algorithm: "unknown", detail }),
  ]);
});

it("surfaces no domain gap on the empty successful control and deduplicates repeated mappings", () => {
  const name = "SecurityPolicy_TLS13_1_2_2021_06";
  const cert = `arn:aws:acm:${REGION}:${ACCOUNT}:certificate/12345678-abcd-4000-8000-123456789abc`;
  const row = { domain: "api.example.com", securityPolicy: name, certificateArn: cert, endpointType: "REGIONAL" };
  const empty = record("apigw.api", { key: "rest/api0", apiType: "rest", executeApiDisabled: true, domainRead: "ok" });
  expect(items(empty).filter((i) => i.rule === "pq-domain")).toEqual([]);
  const repeated = record("apigw.api", {
    key: "rest/api0",
    apiType: "rest",
    executeApiDisabled: true,
    customDomains: [row, row],
  });
  expect(items(repeated).filter((i) => i.rule === "pq-domain")).toHaveLength(1);
});

it("observes custom domain TLS policies and certificates from the apigateway collector", async () => {
  const name = "SecurityPolicy_TLS13_1_2_2021_06";
  const cert = `arn:aws:acm:${REGION}:${ACCOUNT}:certificate/12345678-abcd-4000-8000-123456789abc`;
  const fake = new Fake(({ path }) => {
    if (path === "/restapis")
      return jsonAnswer(
        { item: [{ id: "api0", endpointConfiguration: { types: ["REGIONAL"] } }] },
        200,
        "application/json",
      );
    if (path === "/domainnames")
      return jsonAnswer(
        {
          item: [
            {
              domainName: "api.example.com",
              securityPolicy: name,
              regionalCertificateArn: cert,
              endpointConfiguration: { types: ["REGIONAL"] },
            },
          ],
        },
        200,
        "application/json",
      );
    if (path.includes("/basepathmappings"))
      return jsonAnswer({ item: [{ restApiId: "api0" }] }, 200, "application/json");
    return jsonAnswer({ item: [], items: [] }, 200, "application/json");
  });
  const opts = serviceOptions(fake.transport, { region: REGION });
  const t = makeCtx({ region: REGION });
  const reads = apiGatewayReadsFrom(apiGatewayClient(opts), apiGatewayV2Client(opts), ready);
  await collectApiGateway(t.ctx, { clients: { apigateway: () => reads } }, t.sink);
  const rows = items(
    ...t.pages.flatMap((p) => (p.body as { apis: object[] }).apis.map((row) => record("apigw.api", row))),
  );
  expect(rows).toContainEqual(
    expect.objectContaining({
      rule: "pq-domain",
      resource: keyed("api.example.com"),
      status: "observed",
      algorithm: name,
      detail: expect.stringContaining(keyed(cert)),
    }),
  );
  expect(JSON.stringify(rows)).not.toContain("api.example.com");
  expect(JSON.stringify(rows)).not.toContain("arn:aws");
});

it("renders the full report with every resource, setting and remedy, and clean copy", () => {
  const key = record("kms.key", { KeyId: "key-1", KeySpec: "RSA_2048", KeyUsage: "SIGN_VERIFY" });
  const api = record("apigw.api", { key: "websocket/api", apiType: "websocket" });
  const instance = record("ec2.instance", {
    InstanceId: "i-0123456789abcdef0",
    KeyName: "k",
    KeyPairType: "ed25519",
    KeyPairsRead: true,
  });
  const report = buildReadinessReport(items(key, api, instance));
  const text = renderReadinessReportText(report);
  expect(report.counts).toMatchObject({ total: 3, observed: 2, providerFixed: 1 });
  for (const item of report.items) {
    expect(text).toContain(item.resource);
    expect(text).toContain(item.algorithm);
    expect(text).toContain(item.remedy);
  }
  expect(text).toContain("None yet. The provider sets this policy.");
  expect(text).toContain("Outside scheduled Watch coverage");
  expect(readinessCopyViolations(readinessProse(report))).toEqual([]);
  expect(readinessCopyViolations([PQ_AGENCY_SENTINEL])).not.toEqual([]);
});

it.each([
  "Complete before 2035",
  "2030",
  "2035",
  "Migrate by 2031",
  "Follow the Microsoft guidance",
  "Follow the NSA guidance",
])("flags injected copy the guard must never pass: %s", (line) => {
  expect(readinessCopyViolations([line])).not.toEqual([]);
});

const PQ_AGENCY_SENTINEL = ["Follow the", "NIST", "deadline by 2030"].join(" ");

it("guards the rendered detail lines and the counts line, never provider dates or hashes", () => {
  const base = {
    rule: "pq-domain",
    resource: "a".repeat(32),
    status: "unavailable" as const,
    algorithm: "unknown",
    remedy: "Complete the custom domain inventory before assessing the TLS policy of the names clients use.",
  };
  const poisoned = buildReadinessReport([{ ...base, detail: "Custom domain read failed. Complete before 2035" }]);
  expect(readinessCopyViolations(readinessProse(poisoned))).not.toEqual([]);
  const dated = buildReadinessReport([{ ...base, detail: "Expires 2030-01-01; Certificate " + "b".repeat(32) }]);
  expect(readinessCopyViolations(readinessProse(dated))).toEqual([]);
  expect(readinessProse(dated)).toContain(
    "Items 1 · observed 0 · provider-fixed 0 · offline evidence 0 · not collected 0 · unavailable 1",
  );
  expect(readinessProse(dated)).toContain("Expires ; Certificate");
});

it("never explains ambiguous or conflicting launch key evidence as a replacement", () => {
  const launch = (over: Record<string, unknown>) =>
    items(
      record("ec2.instance", {
        InstanceId: "i-0123456789abcdef0",
        KeyName: "reused",
        LaunchTime: "2026-08-01T00:00:00.000Z",
        KeyPairsRead: true,
        KeyPairsState: "read",
        ...over,
      }),
    )[0];
  const noCreate = launch({ KeyPairMatch: "ambiguous", CurrentKeyPairType: "rsa" });
  expect(noCreate).toMatchObject({ status: "unavailable", detail: "Current account entry is RSA" });
  expect(noCreate?.remedy).toContain("timestamp is unavailable");
  expect(noCreate?.remedy).not.toContain("created after");
  const noLaunch = launch({
    LaunchTime: undefined,
    KeyPairMatch: "ambiguous",
    CurrentKeyPairType: "ed25519",
    KeyPairCreateTime: "2026-07-01T00:00:00.000Z",
  });
  expect(noLaunch?.remedy).toContain("timestamp is unavailable");
  expect(noLaunch?.remedy).not.toContain("created after");
  const conflicting = launch({ KeyPairMatch: "conflicting", CurrentKeyPairType: "rsa" });
  expect(conflicting).toMatchObject({ status: "unavailable" });
  expect(conflicting?.detail).toBeUndefined();
  expect(conflicting?.remedy).toContain("Multiple conflicting key pair entries");
  expect(conflicting?.remedy).not.toContain("created after");
  const replaced = launch({
    KeyPairMatch: "replaced",
    CurrentKeyPairType: "ed25519",
    KeyPairCreateTime: "2026-09-01T00:00:00.000Z",
  });
  expect(replaced?.remedy).toContain("created after this instance launched");
  expect(replaced?.detail).toBe("Current account entry is ED25519");
});

it("names a denied domain scope from the receipt when no API record survives, unlike the empty control", () => {
  const withReceipt = (errors: { api: string; code: string; count: number }[], ...evidence: EvidenceRecord[]) =>
    runDetection({
      ctx: RuleCtxInput.parse(
        baseInput({
          evidence,
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "apigateway"),
            { ...receipt("apigateway", { status: "PARTIAL", reason: "AccessDenied" }), errors: errors as never },
          ],
        }),
      ),
    }).readiness;
  const denied = (api: string) => ({ api, code: "AccessDenied", count: 1 });
  for (const errors of [
    [denied("apigateway:GetRestApis"), denied("apigateway:GetDomainNames")],
    [denied("apigateway:GetApis"), denied("apigateway:GetDomainNames")],
    [denied("apigateway:GetDomainNames")],
    [{ api: "apigateway:GetDomainNames", code: "DomainReadFailed", count: 1 }],
  ]) {
    const rows = withReceipt(errors).filter((i) => i.rule === "pq-domain");
    expect(rows).toEqual([
      expect.objectContaining({ status: "unavailable", algorithm: "unknown", detail: "Custom domain read failed" }),
    ]);
    const text = renderReadinessReportText(buildReadinessReport(withReceipt(errors)));
    expect(text).toContain("unavailable 1");
    expect(text).not.toContain("unavailable 0");
  }
  const control = runDetection({ ctx: RuleCtxInput.parse(baseInput({ evidence: [] })) }).readiness;
  expect(control.filter((i) => i.rule === "pq-domain")).toEqual([]);
  expect(renderReadinessReportText(buildReadinessReport(control))).toContain("unavailable 0");
  // A scope an API row already disclosed is not counted a second time from its receipt.
  const api = record("apigw.api", {
    key: "rest/api0",
    apiType: "rest",
    endpointType: "REGIONAL",
    executeApiDisabled: true,
    domainRead: "failed",
  });
  expect(withReceipt([denied("apigateway:GetDomainNames")], api).filter((i) => i.rule === "pq-domain")).toHaveLength(1);
});

it("preserves observed listeners alongside a gap without treating cleartext listeners as missing", () => {
  const arn = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/web/50dc6c495c0c9188`;
  const listener = arn.replace("loadbalancer/", "listener/") + "/f2f7dc8efc522ab2";
  const observed = { arn: listener, protocol: "HTTPS", sslPolicy: "ELBSecurityPolicy-2016-08" };
  const lb = (listeners: object[]) =>
    record("elb.load_balancer", { arn, type: "application", listenersRead: true, listeners });
  expect(items(lb([{ ...observed, protocol: "HTTP" }]))).toEqual([]);
  expect(items(lb([observed, { arn: listener.slice(0, -1) + "3" }]))).toEqual([
    expect.objectContaining({ resource: keyed(listener), status: "observed" }),
    expect.objectContaining({ resource: keyed(arn), status: "unavailable" }),
  ]);
  expect(items(record("elb.load_balancer", { arn, type: "gateway", listenersRead: false }))).toEqual([]);
});

it("labels unrecognized key specifications and policies unavailable", () => {
  const arn = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/web/50dc6c495c0c9188`;
  const listener = arn.replace("loadbalancer/", "listener/") + "/f2f7dc8efc522ab2";
  const lb = record("elb.load_balancer", {
    arn,
    type: "application",
    listenersRead: true,
    listeners: [{ arn: listener, protocol: "HTTPS", sslPolicy: "ELBSecurityPolicy-Unknown" }],
  });
  const key = record("kms.key", { KeyId: "key-2", KeySpec: "UNKNOWN", KeyUsage: "SIGN_VERIFY" });
  expect(items(lb, key)).toEqual(
    ["pq-listener", "pq-key"].map((rule) =>
      expect.objectContaining({ rule, status: "unavailable", algorithm: "unknown" }),
    ),
  );
});
