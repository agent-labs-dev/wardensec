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
      expect(report.problem).toContain("sts: interface endpoint not found");
      expect(report.problem).toContain("logs: state=pending");
      expect(report.problem).toContain("kms: private DNS disabled");
      expect(report.problem).toContain("ec2: endpoint policy is not confirmed full-access");
      expect(report.problem).toContain("eks: needs a security group admitting HTTPS");
    }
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
