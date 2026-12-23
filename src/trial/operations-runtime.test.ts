// biome-ignore lint/style/noRestrictedImports: test only. Generates a temporary certificate for the local HTTPS server.
import { execFileSync } from "node:child_process";
import { lstatSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { localReadChecks } from "../cli/local-read.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  ACCOUNT,
  action,
  balancersAnswer,
  type Certificate,
  cloudFrontAnswer,
  defaultAnswer,
  denied,
  Harness,
  NAMES,
  SECRET,
} from "./__fixtures__/wire.js";
import { productionManifest } from "./artifacts.js";
import { runRegions, walkPostQuantum, writeExclusive } from "./operations-runtime.js";

function certificate(): Certificate {
  const dir = makeTempDir("wd-trial-tls-");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-subj",
      "/CN=fixture",
      "-days",
      "1",
      "-addext",
      `subjectAltName=${NAMES.map((name) => `DNS:${name}`).join(",")}`,
      "-keyout",
      "key.pem",
      "-out",
      "cert.pem",
    ],
    { cwd: dir, stdio: "ignore" },
  );
  return { key: readFileSync(join(dir, "key.pem"), "utf8"), cert: readFileSync(join(dir, "cert.pem"), "utf8") };
}

const tls = certificate();
const open: Harness[] = [];
afterEach(async () => {
  await Promise.all(open.splice(0).map((harness) => harness.close()));
});

describe("post-quantum reads through the broker", () => {
  it("reads each explicit Region once, CloudFront once in the first, and every chained read by handle", async () => {
    const h = new Harness(tls, { regions: ["us-east-1", "us-west-2"] });
    open.push(h);
    await h.start();
    const report = await walkPostQuantum(h.worker, { region: "us-east-1" }, ["us-west-2", "us-east-1"]);
    expect(report.regions).toEqual(["us-east-1", "us-west-2"]);
    const reads = h.requests
      .filter((request) => !request.host.startsWith("sts."))
      .map(
        (request) => `${request.host.split(".")[0]} ${request.host.split(".")[1]} ${action(request) ?? request.path}`,
      );
    expect(reads).toEqual([
      ...["us-east-1", "us-west-2"].flatMap((region) => [
        `elasticloadbalancing ${region} DescribeLoadBalancers`,
        `elasticloadbalancing ${region} DescribeListeners`,
        `elasticloadbalancing ${region} DescribeTags`,
        `elasticloadbalancing ${region} DescribeListenerCertificates`,
        `elasticloadbalancing ${region} DescribeSSLPolicies`,
        `elasticloadbalancing ${region} DescribeLoadBalancers`,
      ]),
      "cloudfront amazonaws /2020-05-31/distribution?MaxItems=100",
      "cloudfront amazonaws /2020-05-31/distribution-tenants",
      "cloudfront amazonaws /2020-05-31/connection-groups",
    ]);
    expect(report.gaps).toEqual([]);
    expect(report.regional["us-west-2"]).toMatchObject({
      loadBalancers: { complete: true, balancers: [{ tagKeys: ["team"], listeners: { complete: true } }] },
    });
    expect(JSON.stringify(report)).not.toContain(SECRET);
  });

  it("reports a denied read as a gap with its reason, never as an empty answer", async () => {
    const h = new Harness(tls);
    open.push(h);
    await h.start();
    h.respond = (request) => (action(request) === "DescribeListeners" ? denied : defaultAnswer(request));
    const report = await walkPostQuantum(h.worker, { region: "us-east-1" }, []);
    expect(report.gaps).toEqual([{ operation: "pq.elbv2.listeners", region: "us-east-1", reason: "denied" }]);
    expect(report.regional["us-east-1"]).toMatchObject({
      loadBalancers: { balancers: [{ listeners: { complete: false, items: [] } }] },
    });
  });

  it("names the first Region as the scope and refuses an empty list", () => {
    expect(runRegions(["eu-west-1", "us-east-1", "eu-west-1"])).toEqual({
      primary: "eu-west-1",
      regions: ["eu-west-1", "us-east-1"],
    });
    expect(() => runRegions([])).toThrow("REGION_MISSING");
  });
});

describe("the report writer", () => {
  it("creates the file exclusively at 0600, refuses an existing file or a symlink, and bounds the size", async () => {
    const dir = makeTempDir("wd-trial-out-");
    const path = join(dir, "report.html");
    await writeExclusive(path, "<p>report</p>", 1024);
    expect(readFileSync(path, "utf8")).toBe("<p>report</p>");
    expect(lstatSync(path).mode & 0o777).toBe(0o600);
    await expect(writeExclusive(path, "again", 1024)).rejects.toMatchObject({ code: "EEXIST" });
    const target = join(dir, "target");
    writeFileSync(target, "kept");
    const link = join(dir, "link.html");
    symlinkSync(target, link);
    await expect(writeExclusive(link, "through", 1024)).rejects.toMatchObject({ code: "EEXIST" });
    expect(readFileSync(target, "utf8")).toBe("kept");
    await expect(writeExclusive(join(dir, "big.html"), "x".repeat(2048), 1024)).rejects.toThrow("REPORT_BYTES_LIMIT");
    expect(() => lstatSync(join(dir, "big.html"))).toThrow();
    for (const limit of [Number.NaN, -1, 1.5, Number.POSITIVE_INFINITY]) {
      const path = join(dir, `limit-${String(limit)}.html`);
      await expect(writeExclusive(path, "x", limit)).rejects.toThrow("REPORT_BYTES_LIMIT");
      expect(() => lstatSync(path)).toThrow();
    }
  });
});

describe("the production local scan", () => {
  it.each(["try", "post-quantum"] as const)(
    "executes every published inventory read over the %s broker and refuses other operations before sending",
    async (command) => {
      const h = new Harness(tls, { command });
      open.push(h);
      await h.start();
      h.respond = (request) => {
        if (action(request) === "DescribeLoadBalancers" && request.body.includes("2012-06-01")) {
          const base = defaultAnswer(request);
          return {
            body: String(base.body).replace(
              "<LoadBalancerDescriptions/>",
              "<LoadBalancerDescriptions><member><LoadBalancerName>classic</LoadBalancerName><ListenerDescriptions><member>" +
                "<Listener><Protocol>HTTPS</Protocol><LoadBalancerPort>443</LoadBalancerPort><InstanceProtocol>HTTP</InstanceProtocol><InstancePort>80</InstancePort></Listener>" +
                "<PolicyNames><member>tls-policy</member></PolicyNames></member></ListenerDescriptions></member></LoadBalancerDescriptions>",
            ),
          };
        }
        if (request.path.endsWith("/origin-access-control/OAC001"))
          return {
            body: '<OriginAccessControl xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/"><Id>OAC001</Id><OriginAccessControlConfig><SigningBehavior>always</SigningBehavior><OriginAccessControlOriginType>s3</OriginAccessControlOriginType></OriginAccessControlConfig></OriginAccessControl>',
          };
        const cf = cloudFrontAnswer(request);
        if (cf?.body && request.path.includes("/distribution/"))
          return {
            body: String(cf.body).replace(
              "<Origins><Quantity>1</Quantity><Items>",
              "<Origins><Quantity>2</Quantity><Items><Origin><Id>bucket</Id><DomainName>bucket.example.test</DomainName><OriginAccessControlId>OAC001</OriginAccessControlId><S3OriginConfig/></Origin>",
            ),
          };
        return cf ?? defaultAnswer(request);
      };
      const scope = { account: ACCOUNT, partition: "aws", region: "us-east-1" } as const;
      const checks = await localReadChecks(h.worker, { version: 1, command, scope, release: h.release });
      const expected = productionManifest.operations.filter(
        (op) => op.phase === "inventory" && op.commands.includes(command),
      );
      expect(checks.filter((row) => row.status !== "complete")).toEqual([]);
      expect(checks.map((row) => row.id)).toEqual(expected.map((op) => op.id));
      expect(
        h.broker.records
          .filter((r) => r.outcome === "complete")
          .map((r) => r.operation)
          .sort(),
      ).toEqual(["sts.identity", ...expected.map((op) => op.id)].sort());
      expect(checks.find((row) => row.id === "pq.elbv2.listeners")).toMatchObject({
        items: [
          {
            port: 443,
            protocol: "HTTPS",
            policy: "ELBSecurityPolicy-TLS13-1-2-2021-06",
            detailKind: "review",
            attention: "review",
          },
        ],
        counts: { listed: 1, examined: 1, denied: 0, skipped: 0 },
        fact: "1 successful read.",
      });
      expect(JSON.stringify(checks)).toContain("1 distribution configuration read.");
      expect(JSON.stringify(checks)).toContain("1 load balancer seen.");
      expect(JSON.stringify(checks)).toContain("ELBSecurityPolicy");
      expect(JSON.stringify(checks)).not.toContain(SECRET);
      const count = h.requests.length;
      for (const id of [
        ...expected.map((op) => op.id + ".extra"),
        "getobject",
        "listbuckets",
        "deletebucket",
        "putobject",
        "startquery",
        "sts.mfa",
        "sts.identity",
      ]) {
        expect(await h.worker.read(id, scope.region, {}, null), id).toMatchObject({ kind: "refused" });
      }
      expect(h.requests).toHaveLength(count);
    },
  );

  it.each(["empty", "denied", "partial"])("propagates %s ancestors through every dependent read", async (mode) => {
    const h = new Harness(tls, { command: "try" });
    open.push(h);
    await h.start();
    h.respond = (request) => {
      if (action(request) === "DescribeLoadBalancers" && !request.body.includes("2012-06-01")) {
        if (mode === "denied" || request.body.includes("Marker=")) return denied;
        return balancersAnswer("us-east-1", [], mode === "partial" ? "next" : null);
      }
      return defaultAnswer(request);
    };
    const checks = await localReadChecks(h.worker, {
      version: 1,
      command: "try",
      release: h.release,
      scope: { account: ACCOUNT, partition: "aws", region: "us-east-1" },
    });
    for (const op of productionManifest.operations.filter((row) => Object.keys(row.dependencies).length)) {
      const child = checks.find((row) => row.id === op.id);
      expect(child?.status, op.id).toBe(mode !== "empty" && op.family === "elbv2" ? "gap" : "not-applicable");
    }
  });

  it("distinguishes listed distributions from denied configuration reads", async () => {
    const h = new Harness(tls, { command: "try" });
    open.push(h);
    await h.start();
    h.respond = (request) =>
      request.path.includes("/distribution/") ? denied : (cloudFrontAnswer(request) ?? defaultAnswer(request));
    const checks = await localReadChecks(h.worker, {
      version: 1,
      command: "try",
      release: h.release,
      scope: { account: ACCOUNT, partition: "aws", region: "us-east-1" },
    });
    expect(checks.find((row) => row.id === "pq.cloudfront.distributions")).toMatchObject({
      status: "complete",
      counts: { listed: 1 },
    });
    expect(checks.find((row) => row.id === "pq.cloudfront.distribution")).toMatchObject({
      status: "gap",
      counts: { listed: 1, examined: 0, denied: 1, skipped: 0 },
    });
    expect(JSON.stringify(checks)).not.toContain("0 distribution configurations");
  });

  it("reports denied inventory as gaps and never stores a zero-resource finding", async () => {
    const h = new Harness(tls, { command: "try" });
    open.push(h);
    await h.start();
    h.respond = () => denied;
    const checks = await localReadChecks(h.worker, {
      version: 1,
      command: "try",
      release: h.release,
      scope: { account: ACCOUNT, partition: "aws", region: "us-east-1" },
    });
    expect(checks.length).toBeGreaterThan(0);
    expect(checks.every((row) => row.status === "gap")).toBe(true);
    expect(checks).toContainEqual(
      expect.objectContaining({
        id: "pq.elbv2.load-balancers",
        status: "gap",
        reason: "denied",
        counts: { listed: 0, examined: 0, skipped: 0, denied: 1 },
      }),
    );
    expect(JSON.stringify(checks)).not.toContain("0 load balancers");
  });
});
