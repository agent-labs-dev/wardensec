import { describe, expect, it } from "vitest";
import { AWS_SDK_CLIENTS } from "../install/aws-call.js";
import { HELPER_ACTIONS } from "../install/contract.js";
import { CUSTOM_RESOURCE_TYPES } from "../install/custom-resources.js";
import { ACCOUNT, EDGE_STACK, fakeAws, REGION } from "./__fixtures__/aws.js";
import type { DnsEnv } from "./dns.js";
import { createHandler, type HandlerDeps, helperActionPairs, RESPONSE_MARGIN_MS, runtimeDeps } from "./handler.js";
import { launchLog } from "./log.js";

const TOKEN = `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-edge-helper`;
const NO_DNS: DnsEnv = { client: { query: () => Promise.reject(new Error("no DNS here")) }, resolvers: [] };

function event(type: string, requestType: "Create" | "Update" | "Delete", props: Record<string, unknown> = {}) {
  return {
    RequestType: requestType,
    ServiceToken: TOKEN,
    ResponseURL:
      "https://cloudformation-custom-resource-response-eucentral1.s3.eu-central-1.amazonaws.com/r?X-Amz-Signature=0",
    StackId: EDGE_STACK,
    RequestId: "5f1e2d3c-4b5a-4968-8776-655443322110",
    LogicalResourceId: "EdgeChecks",
    ResourceType: type,
    ResourceProperties: { ServiceToken: TOKEN, ...props },
    ...(requestType === "Create" ? {} : { PhysicalResourceId: "wardensec-edge-checks" }),
    ...(requestType === "Update" ? { OldResourceProperties: { ServiceToken: TOKEN, ...props } } : {}),
  };
}

function harness(over: Partial<HandlerDeps> = {}) {
  const bodies: Record<string, unknown>[] = [];
  const lines: string[] = [];
  const aws = fakeAws();
  const deps: HandlerDeps = {
    aws: aws.aws,
    dns: NO_DNS,
    put: (_url, body) => {
      bodies.push(JSON.parse(body) as Record<string, unknown>);
      return Promise.resolve({ status: 200 });
    },
    sleep: () => Promise.resolve(),
    log: launchLog((l) => lines.push(l)),
    now: () => Date.UTC(2026, 8, 12, 10, 0, 0),
    ...over,
  };
  return { aws, bodies, lines, handle: createHandler(deps) };
}

const EDGE_PROPS = {
  ConsoleHostname: "console.wardensec.example.com",
  SigningHostname: "sign.wardensec.example.com",
  SigningHostnameChange: "",
  ZoneName: "wardensec.example.com",
  ZoneId: "Z0PRODUCTZONE0000001",
  WhereDnsLives: "elsewhere",
  VpcId: "vpc-0123456789abcdef0",
  ClusterName: "example-cluster",
  ClusterSecurityGroupId: "sg-0123456789abcdef0",
  EdgeSubnetCidrs: ["10.0.80.0/26", "10.0.80.64/26"],
  ResponderSubnetIds: ["subnet-0aaaaaaaaaaaaaaa1"],
  NatEgressCidrs: ["203.0.113.10/32"],
};

describe("Delete", () => {
  it.each([...Object.values(CUSTOM_RESOURCE_TYPES), "Custom::Retired"])(
    "answers SUCCESS for %s and changes nothing, even when AWS, the log and the properties are broken",
    async (type) => {
      const throwing = launchLog(() => {
        throw new Error("log sink gone");
      });
      const { aws, bodies, handle } = harness({ log: throwing });
      await handle(event(type, "Delete", { Garbage: { nested: true } }));
      expect(bodies).toEqual([
        {
          Status: "SUCCESS",
          PhysicalResourceId: "wardensec-edge-checks",
          StackId: EDGE_STACK,
          RequestId: "5f1e2d3c-4b5a-4968-8776-655443322110",
          LogicalResourceId: "EdgeChecks",
        },
      ]);
      expect(aws.calls).toEqual([]);
    },
  );

  it("retries its answer when the first PUT fails", async () => {
    const statuses = [503, 200];
    const { bodies, handle } = harness({
      put: (_url, body) => {
        bodies.push(JSON.parse(body) as Record<string, unknown>);
        return Promise.resolve({ status: statuses.shift() ?? 200 });
      },
    });
    await handle(event(CUSTOM_RESOURCE_TYPES.edgeChecks, "Delete"));
    expect(bodies).toHaveLength(2);
  });
});

describe("Create and Update failures", () => {
  it("ignores an event that is not a custom resource request", async () => {
    const { bodies, lines, handle } = harness();
    await handle({ hello: "world" });
    expect(bodies).toEqual([]);
    expect(JSON.parse(lines[0] ?? "{}")).toMatchObject({
      msg: "launch.request.refused",
      component: "helper",
      issues: expect.any(Number),
    });
  });

  it("refuses an unknown type in one sentence", async () => {
    const { bodies, handle } = harness();
    await handle(event("Custom::Retired", "Create"));
    expect(bodies[0]).toMatchObject({ Status: "FAILED", PhysicalResourceId: "EdgeChecks" });
    expect(String(bodies[0]?.Reason)).toMatch(
      /^The launch helper serves Custom::WardensecAddressCheck, .* not Custom::Retired\./,
    );
  });

  it("refuses properties outside the schema without echoing their values", async () => {
    const { bodies, handle } = harness();
    await handle(
      event(CUSTOM_RESOURCE_TYPES.bootstrapOperator, "Create", {
        UserPoolId: "eu-central-1_Example123",
        Email: "operator@example.com",
        SecretArn: "value-that-must-not-echo",
        Nonce: "1",
      }),
    );
    const reason = String(bodies[0]?.Reason);
    expect(reason).toMatch(
      /^Custom::WardensecBootstrapOperator received properties this helper does not accept \(ResourceProperties\.SecretArn: /,
    );
    expect(reason).not.toContain("value-that-must-not-echo");
    expect(reason.length).toBeLessThanOrEqual(400);
  });

  it("turns a denied read into a sentence naming the call and the role", async () => {
    const { bodies, lines, handle } = harness();
    await handle(event(CUSTOM_RESOURCE_TYPES.edgeChecks, "Create", EDGE_PROPS));
    expect(bodies[0]).toMatchObject({
      Status: "FAILED",
      Reason:
        "The launch helper could not call route53:GetHostedZone (AccessDeniedException). Its role wardensec-edge-helper must allow it: relaunch with this release's template, or choose Retry if AWS was briefly unavailable.",
    });
    expect(lines.map((l) => JSON.parse(l).msg)).toEqual([
      "launch.request.received",
      "launch.aws.failed",
      "launch.response",
    ]);
    // Codes and closed members only: the sentence goes to CloudFormation, and the role and the hosts never reach the
    // log, not even as a hash.
    expect(JSON.parse(lines[1] ?? "{}")).toMatchObject({
      aws_call: "route53:GetHostedZone",
      error_class: "access_denied",
    });
    expect(JSON.parse(lines[2] ?? "{}")).toMatchObject({
      request_type: "Create",
      resource_type: CUSTOM_RESOURCE_TYPES.edgeChecks,
      status: "FAILED",
      failure: "aws",
    });
    const text = lines.join("");
    for (const estate of ["wardensec-edge-helper", "wardensec.example.com", '"EdgeChecks"', ACCOUNT]) {
      expect(text).not.toContain(estate);
    }
  });

  it("answers before Lambda's time runs out", async () => {
    const { aws, bodies, handle } = harness();
    aws.set("route53:GetHostedZone", () => new Promise(() => undefined));
    await handle(event(CUSTOM_RESOURCE_TYPES.edgeChecks, "Create", EDGE_PROPS), {
      getRemainingTimeInMillis: () => RESPONSE_MARGIN_MS + 5,
    });
    expect(bodies[0]).toMatchObject({ Status: "FAILED" });
    expect(String(bodies[0]?.Reason)).toMatch(/^The launch check did not finish before the helper's time ran out\./);
  });
});

describe("the helper's reach", () => {
  it("allows exactly HELPER_ACTIONS, each through a known SDK client", () => {
    const pairs = helperActionPairs().map(([s, a]) => `${s}:${a}`);
    const expected = [
      ...new Set([...HELPER_ACTIONS.address, ...HELPER_ACTIONS.edgeRead, ...HELPER_ACTIONS.edgeSetupOnly]),
    ];
    expect(pairs.sort()).toEqual(expected.sort());
    for (const [service] of helperActionPairs()) expect(Object.hasOwn(AWS_SDK_CLIENTS, service), service).toBe(true);
  });

  it("builds without a Region, failing each call instead of the whole function", async () => {
    const deps = runtimeDeps({});
    await expect(
      deps.aws.call("eks", "DescribeCluster", {}, { safeParse: () => ({ success: true }) } as never),
    ).rejects.toMatchObject({
      code: "InvalidRegion",
    });
  });
});
