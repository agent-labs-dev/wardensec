import { describe, expect, it } from "vitest";
import { QUALIFIED_ENDPOINT_GROUP, qualifiedVpcEndpoints } from "./__fixtures__/go-eks.js";
import { cidrCovers, type EndpointReach, sharedEndpointProof } from "./shared-endpoints.js";

const REGION = "eu-central-1";
const REACH: EndpointReach = {
  vpcCidrs: ["10.0.0.0/16", "100.64.0.0/16"],
  groups: new Map([
    [
      QUALIFIED_ENDPOINT_GROUP,
      [
        { protocol: "tcp", from: 443, to: 443, cidrs: ["10.0.0.0/8"] },
        { protocol: "-1", cidrs: ["100.64.0.0/10"] },
      ],
    ],
  ]),
};

describe("the shared endpoint path", () => {
  it("uses the VPC's existing private DNS for each required service", () => {
    const endpoints = qualifiedVpcEndpoints(REGION);
    expect(sharedEndpointProof(REGION, [...endpoints].reverse(), REACH)).toEqual({
      ids: endpoints.map((endpoint) => endpoint.VpcEndpointId),
      services: expect.arrayContaining(["sts", "logs", "secretsmanager"]),
    });
    expect(endpoints).toHaveLength(13);
    expect(qualifiedVpcEndpoints("us-east-1")).toHaveLength(16);
  });

  it("identifies the failed checks for each service without changing the reuse requirements", () => {
    const [, logs, kms, ec2, eks, ...rest] = qualifiedVpcEndpoints(REGION);
    const report = sharedEndpointProof(
      REGION,
      [
        { ...logs, State: "pending" },
        { ...kms, PrivateDnsEnabled: false },
        { ...ec2, PolicyDocument: "{}" },
        { ...eks, Groups: [] },
        ...rest,
      ],
      REACH,
    );
    expect(report).toHaveProperty("problem");
    if ("problem" in report) {
      expect(report.problem).toContain("com.amazonaws.eu-central-1.sts");
      expect(report.problem).toContain("state=pending");
      expect(report.problem).toContain("enable private DNS");
      expect(report.problem).toContain("Full access endpoint policy");
      expect(report.problem).toContain("allow inbound TCP 443");
    }
  });

  it("names every missing interface service and how to create the endpoints", () => {
    const report = sharedEndpointProof("us-east-1", [], REACH);
    expect(report).toHaveProperty("problem");
    if (!("problem" in report)) throw new Error("expected a refusal");
    for (const endpoint of qualifiedVpcEndpoints("us-east-1")) {
      const name = endpoint.ServiceName === "com.amazonaws.us-east-1.iam" ? "com.amazonaws.iam" : endpoint.ServiceName;
      expect(report.problem).toContain(name);
    }
    expect(report.problem).toContain("create-vpc-endpoint --region us-east-1");
    expect(report.problem).toContain("--private-dns-enabled");
    expect(report.problem).toContain("inbound TCP 443");
    expect(report.problem).toContain("/month");
  });

  it("accepts an unconditional AWS wildcard principal", () => {
    const [sts, ...rest] = qualifiedVpcEndpoints(REGION);
    const policy = { Statement: [{ Effect: "Allow", Principal: { AWS: "*" }, Action: "*", Resource: "*" }] };
    expect(
      sharedEndpointProof(REGION, [{ ...sts, PolicyDocument: JSON.stringify(policy) }, ...rest], REACH),
    ).toHaveProperty("ids");
    const conditional = { ...policy.Statement[0], Condition: { StringEquals: { "aws:PrincipalOrgID": "o-example" } } };
    expect(
      sharedEndpointProof(
        REGION,
        [{ ...sts, PolicyDocument: JSON.stringify({ Statement: [conditional] }) }, ...rest],
        REACH,
      ),
    ).toHaveProperty("problem", expect.stringContaining("Full access endpoint policy"));
  });

  it.each([
    { PrivateDnsEnabled: false },
    { VpcEndpointId: "vpce-012345678" },
    { Groups: [] },
    { Groups: [{ GroupId: "sg-0f0f0f0f0f0f0f0f0" }] },
    { State: "pending" },
    { PolicyDocument: "" },
    {
      PolicyDocument: JSON.stringify({
        Statement: [{ Effect: "Allow", Principal: "*", Action: "*", Resource: "*", Condition: {} }],
      }),
    },
  ])("refuses an endpoint with unproved DNS, availability or policy (%j)", (difference) => {
    const endpoints = qualifiedVpcEndpoints(REGION);
    const [sts, ...remaining] = endpoints;
    expect(sharedEndpointProof(REGION, [{ ...sts, ...difference }, ...remaining], REACH)).toMatchObject({
      problem: expect.stringContaining("sts"),
    });
    expect(sharedEndpointProof(REGION, undefined, REACH)).toHaveProperty("problem");
  });

  it("needs every VPC address range admitted on HTTPS, and a read of the groups", () => {
    const endpoints = qualifiedVpcEndpoints(REGION);
    const narrow: EndpointReach = { ...REACH, vpcCidrs: [...REACH.vpcCidrs, "172.16.0.0/16"] };
    expect(sharedEndpointProof(REGION, endpoints, narrow)).toHaveProperty("problem");
    expect(sharedEndpointProof(REGION, endpoints, undefined)).toHaveProperty("problem");
    expect(sharedEndpointProof(REGION, endpoints, { ...REACH, vpcCidrs: [] })).toHaveProperty("problem");
    expect(
      sharedEndpointProof(REGION, endpoints, {
        ...REACH,
        groups: new Map([[QUALIFIED_ENDPOINT_GROUP, [{ protocol: "tcp", cidrs: ["0.0.0.0/0"] }]]]),
      }),
    ).toHaveProperty("problem");
    expect(cidrCovers("10.0.0.0/8", "10.96.0.0/20")).toBe(true);
    expect(cidrCovers("10.0.1.0/24", "10.0.0.0/16")).toBe(false);
    expect(cidrCovers("0.0.0.0/0", "192.168.0.0/16")).toBe(true);
  });
});
