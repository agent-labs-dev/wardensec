import { describe, expect, it } from "vitest";
import { PRICES } from "../setup/cost.js";
import { LISTING_PRICE_FACTS } from "./configured-prices.generated.js";
import { expectedFromListing, expectedFromTemplate } from "./expected.js";

// The counts a price reads from the template itself: an interface endpoint is priced at the zones its subnets
// span, from the value the stack was launched with or the parameter's default; a node group at its desired size.

const PER_ZONE = PRICES.interfaceEndpointHourPerAz * PRICES.hoursPerMonth;
const NODE = PRICES.nodeHour * PRICES.hoursPerMonth;
const place = { account: "123456789012", region: "us-east-1" } as const;

const body = {
  Parameters: {
    EndpointSubnetIds: { Type: "List<AWS::EC2::Subnet::Id>" },
    OneSubnet: { Type: "CommaDelimitedList", Default: "subnet-a" },
    NodeCount: { Type: "Number", Default: 1 },
  },
  Resources: {
    Sts: {
      Type: "AWS::EC2::VPCEndpoint",
      Properties: { VpcEndpointType: "Interface", SubnetIds: { Ref: "EndpointSubnetIds" } },
    },
    Logs: { Type: "AWS::EC2::VPCEndpoint", Properties: { VpcEndpointType: "Interface", SubnetIds: ["a", "b", "c"] } },
    Kms: {
      Type: "AWS::EC2::VPCEndpoint",
      Properties: { VpcEndpointType: "Interface", SubnetIds: { Ref: "OneSubnet" } },
    },
    S3: { Type: "AWS::EC2::VPCEndpoint", Properties: { VpcEndpointType: "Gateway" } },
    Nodes: { Type: "AWS::EKS::Nodegroup", Properties: { ScalingConfig: { DesiredSize: { Ref: "NodeCount" } } } },
    Waf: { Type: "AWS::WAFv2::WebACL", Properties: { Rules: [{ Name: "a" }, { Name: "b" }, { Name: "c" }] } },
  },
};

const rows = (parameters?: Record<string, string>) =>
  new Map(
    expectedFromTemplate({
      template: "hub",
      stack: "wardensec-hub",
      place,
      body,
      ...(parameters === undefined ? {} : { parameters }),
    }).map((r) => [r.match.by === "stack" ? r.match.logical_id : "", r]),
  );

describe("prices read from the template and its launch values", () => {
  it("prices an interface endpoint at the zones its subnets span, from the launch values", () => {
    const r = rows({ EndpointSubnetIds: "subnet-a,subnet-b" });
    expect(r.get("Sts")?.usd_month).toBeCloseTo(2 * PER_ZONE, 2);
    expect(r.get("Sts")?.usd_basis).toContain("at 2 zones");
    // A literal list, and a parameter's default, are counted the same way.
    expect(r.get("Logs")?.usd_month).toBeCloseTo(3 * PER_ZONE, 2);
    expect(r.get("Kms")?.usd_month).toBeCloseTo(PER_ZONE, 2);
    expect(r.get("S3")?.usd_month).toBe(0);
  });

  it("leaves an endpoint unpriced, and says so, when nothing names its subnets", () => {
    const r = rows();
    expect(r.get("Sts")?.usd_month).toBeNull();
    expect(r.get("Sts")?.usd_basis).toContain("its zones are not known here");
    expect(rows({ EndpointSubnetIds: "" }).get("Sts")?.usd_month).toBeNull();
  });

  it("prices a node group at its desired size, the launch value over the default", () => {
    expect(rows().get("Nodes")?.usd_month).toBeCloseTo(NODE, 2);
    expect(rows({ NodeCount: "3" }).get("Nodes")?.usd_month).toBeCloseTo(3 * NODE, 2);
    // A launch value that is not a count is never silently replaced by the default: the row stays unpriced.
    expect(rows({ NodeCount: "two" }).get("Nodes")?.usd_month).toBeNull();
  });

  it("uses an explicit count before the reference facts for both a template and a stack listing", () => {
    const group = body.Resources.Nodes;
    const template = "cluster";
    const stack = "wardensec-cluster";
    const facts = LISTING_PRICE_FACTS["cluster/NodeGroup"];
    if (!facts) throw new Error("Missing node group price facts");
    const [planned] = expectedFromTemplate({
      template,
      stack,
      place,
      body: { Resources: { NodeGroup: group } },
      parameters: { NodeCount: "1" },
      facts: { NodeGroup: facts },
    });
    const listed = (nodeCount: string | null) =>
      expectedFromListing({
        template,
        stack,
        place,
        nodeCount,
        resources: [{ logical_id: "NodeGroup", type: group.Type }],
      })[0];
    for (const row of [planned, listed("1")]) {
      expect(row?.usd_month).toBe(71.84);
      expect(row?.usd_basis).toContain("1 m5.large");
    }
    expect(listed(null)?.usd_month).toBeNull();
    expect(listed("unknown")?.usd_month).toBeNull();
    expect(facts.nodes).toBe(2);
  });

  it("prices a web ACL at the rules its template lists", () => {
    const waf = rows().get("Waf");
    expect(waf?.usd_month).toBeCloseTo(PRICES.wafWebAclMonth + 3 * PRICES.wafRuleMonth, 2);
  });
});
