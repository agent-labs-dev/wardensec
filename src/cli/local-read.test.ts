import { describe, expect, it } from "vitest";
import { emptyFixture, release, scope } from "../trial/__fixtures__/snapshot.js";
import { authorityFor } from "../trial/admission.js";
import { productionAuthorities, productionManifest } from "../trial/artifacts.js";
import type { AttemptRecord, LocalRefusal, WorkerBinding } from "../trial/contract.js";
import type { BrokeredReader } from "../trial/operations-runtime.js";
import { readInventory } from "../trial/reader.js";
import { deriveReceipt } from "../trial/receipts.js";
import { quietVerdict } from "../trial/viewer-verdict.js";
import { localReadChecks } from "./local-read.js";

const binding: WorkerBinding = { version: 1, command: "try", scope, release };
const list = "pq.elbv2.load-balancers";
const listeners = "pq.elbv2.listeners";
const distribution = "pq.cloudfront.distribution";

// Apply the production attempt ceilings to an offline inventory in provider order.
function inventory(
  bound: WorkerBinding,
  project: (operation: string, input: Readonly<Record<string, string>>) => unknown,
) {
  const attempts: AttemptRecord[] = [];
  const refusals: LocalRefusal[] = [];
  const {
    scope,
    release: { manifestSha256 },
  } = bound;
  const count = new Map<string, number>();
  const reader: BrokeredReader = {
    read(operation, _region, input) {
      const op = productionManifest.operations.find((row) => row.id === operation);
      if (!op) throw new Error("unexpected operation");
      const common = { operation, scope, manifestSha256, run: "test" };
      const receipt = () => deriveReceipt(operation, scope, manifestSha256, attempts, attempts, refusals);
      const previous = count.get(op.family) ?? 0;
      if (
        previous >= productionManifest.familyLimits[op.family].regional ||
        attempts.length >= productionManifest.limits.attemptStarts
      ) {
        refusals.push({ ...common, reason: "budget" });
        return Promise.resolve({ kind: "refused", reason: "budget", receipt: receipt() });
      }
      count.set(op.family, previous + 1);
      const attempt: AttemptRecord = {
        ...common,
        ordinal: attempts.length + 1,
        parent: Object.values(input)[0] ?? "root",
        generation: 1,
        page: 1,
        outcome: "complete",
      };
      attempts.push(attempt);
      return Promise.resolve({
        kind: "completed",
        projection: project(operation, input),
        next: null,
        attempt,
        receipt: receipt(),
      });
    },
  };
  return { reader, attempts, refusals };
}

it("leaves an empty account with nothing to check, never with a clean result", async () => {
  const { reader } = inventory(binding, () => []);
  const checks = await localReadChecks(reader, binding);
  const { report } = emptyFixture();
  // The page and terminal tests use this fixture, so it holds exactly what the scanner returns.
  expect(checks).toEqual(report.checks);
  expect(quietVerdict({ ...report, checks }).kind).toBe("empty");
});

it("does not call a Region empty when its Classic Load Balancer has only an HTTP listener", async () => {
  const { reader } = inventory(binding, (operation) =>
    operation === "pq.classic.load-balancers"
      ? [{ name: "old-web", listeners: [{ protocol: "HTTP", port: 80, policyNames: [] }] }]
      : [],
  );
  const checks = await localReadChecks(reader, binding);
  expect(quietVerdict({ ...emptyFixture().report, checks }).kind).toBe("unassessed");
});

describe("local listener results", () => {
  const arn = `arn:aws:elasticloadbalancing:us-east-1:${scope.account}:loadbalancer/app/web/0123456789abcdef`;
  const listenerArn = `${arn.replace("loadbalancer/", "listener/")}/0123456789abcdef`;
  const redirect =
    "<member><Type>redirect</Type><RedirectConfig><Protocol>HTTPS</Protocol><StatusCode>HTTP_301</StatusCode></RedirectConfig></member>";
  const forward = "<member><Type>forward</Type></member>";

  it.each([
    [redirect, "ok"],
    [forward, "review"],
    ["<member><Type>fixed-response</Type></member>", "review"],
    [redirect.replace("HTTPS", "HTTP"), "review"],
    [redirect + forward, "review"],
    ["", "review"],
  ])("checks only an unambiguous HTTPS default redirect (%s)", async (actions, attention) => {
    const operation = productionManifest.operations.find(({ id }) => id === listeners);
    const authority = operation && authorityFor(productionAuthorities, operation, scope);
    if (!operation || !authority) throw new Error("missing listener operation");
    const body = Buffer.from(`<DescribeListenersResponse><DescribeListenersResult><Listeners><member>
      <ListenerArn>${listenerArn}</ListenerArn><LoadBalancerArn>${arn}</LoadBalancerArn>
      <Protocol>HTTP</Protocol><Port>80</Port>${actions ? `<DefaultActions>${actions}</DefaultActions>` : ""}
      </member></Listeners></DescribeListenersResult></DescribeListenersResponse>`);
    const answer = await readInventory(operation, authority, scope, { loadBalancer: { arn } }, null, {
      limits: productionManifest.limits,
      credentials: () => ({ accessKeyId: "FixtureKey", secretAccessKey: "fixture-signing-word" }),
      transport: () => Promise.resolve({ status: 200, headers: {}, body }),
      handle: () => "x".repeat(48),
    });
    if (answer.kind !== "complete") throw new Error("expected a listener projection");
    expect(answer.projection).toMatchObject([{ redirectsToHttps: actions ? attention === "ok" : null }]);
    const { reader, attempts } = inventory(binding, (id) =>
      id === list ? [{ arn, loadBalancer: "web", tagSource: "tags" }] : id === listeners ? answer.projection : [],
    );
    const checks = await localReadChecks(reader, binding);
    const check = checks.find((row) => row.id === listeners);
    expect(check).toMatchObject({ status: "complete", items: [{ protocol: "HTTP", port: 80, attention }] });
    if (attention === "ok")
      expect(check).toMatchObject({ fact: expect.stringContaining("redirects to HTTPS by default") });
    expect(attempts.some(({ operation }) => operation === "pq.elbv2.certificates")).toBe(false);
  });
});

it("examines 30 dual-listener load balancers before certificates or tags and gives exact distribution counts", async () => {
  const { reader, attempts, refusals } = inventory(binding, (id, input) => {
    if (id === list)
      return Array.from({ length: 30 }, (_, i) => ({ arn: `lb-${i}`, loadBalancer: `lb-${i}`, tagSource: `tag-${i}` }));
    if (id === listeners)
      return [
        { protocol: "HTTP", listener: "plain", policySource: null, sslPolicy: null, redirectsToHttps: true },
        { protocol: "HTTPS", listener: `tls-${input.loadBalancer}`, policySource: "policy", sslPolicy: "shared" },
      ];
    if (id === "pq.cloudfront.distributions") return Array.from({ length: 42 }, (_, i) => ({ distribution: `D${i}` }));
    if (id === distribution)
      return {
        id: input.parent,
        routes: [],
        origins: [{ accessControl: input.parent, accessControlId: input.parent }],
      };
    return [];
  });
  const checks = await localReadChecks(reader, binding);
  const check = (id: string) => checks.find((row) => row.id === id);
  expect(check(listeners)).toMatchObject({ status: "complete", counts: { listed: 30, examined: 30 } });
  expect(attempts.filter(({ operation }) => operation === "pq.elbv2.ssl-policies")).toHaveLength(1);
  expect(attempts.some(({ parent }) => parent === "plain")).toBe(false);
  expect(check("pq.elbv2.tag-keys")).toMatchObject({ status: "gap", counts: { listed: 30, examined: 0, skipped: 30 } });
  expect(refusals.map(({ operation }) => operation)).toEqual([
    "pq.elbv2.certificates",
    "pq.elbv2.tag-keys",
    distribution,
    "pq.cloudfront.origin-access-control",
  ]);
  expect(check("pq.cloudfront.tenants")?.status).toBe("complete");
  expect(check("pq.cloudfront.groups")?.status).toBe("complete");
  expect(check(distribution)).toMatchObject({
    status: "partial",
    counts: { listed: 42, examined: 37, skipped: 5 },
    gap: expect.stringMatching(/40 attempts.*AWS listing order.*warden help setup/),
  });
  expect(attempts.filter(({ operation }) => operation === distribution).map(({ parent }) => parent)).toEqual(
    Array.from({ length: 37 }, (_, i) => `D${i}`),
  );
});

it("reports CloudFront as outside GovCloud without requesting any global operation", async () => {
  const gov: WorkerBinding = { ...binding, scope: { ...scope, partition: "aws-us-gov", region: "us-gov-west-1" } };
  const { reader, attempts, refusals } = inventory(gov, () => []);
  const checks = await localReadChecks(reader, gov);
  expect(attempts.some(({ operation }) => operation.startsWith("pq.cloudfront."))).toBe(false);
  expect(refusals).toEqual([]);
  expect(checks.some(({ status }) => status === "gap" || status === "partial")).toBe(false);
  const global = checks.filter(({ id }) => id.startsWith("pq.cloudfront."));
  expect(global.length).toBeGreaterThan(0);
  for (const row of global)
    expect(row).toMatchObject({ status: "out-of-scope", reason: "CloudFront is not offered in this partition." });
});
