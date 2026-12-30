import { describe, expect, it } from "vitest";
import {
  chooseNodeSubnet,
  contains,
  defaultNatGateway,
  edgeCidrIssue,
  enforcesNetworkPolicy,
  formatCidr,
  freeEdgeCidrs,
  isPrivate,
  kubernetesMinor,
  moreEdgeRoom,
  type NatFact,
  type NodeSubnetFact,
  type NodeSubnetVerdict,
  nodeSubnetVerdict,
  overlaps,
  parseCidr,
  type RouteTableFact,
  routeTableFor,
  sourceAddressPrefix,
} from "./network.js";

const c = (s: string) => {
  const parsed = parseCidr(s);
  if (parsed === null) throw new Error(s);
  return parsed;
};

describe("CIDR arithmetic", () => {
  it("parses, formats, compares and refuses malformed ranges", () => {
    expect(formatCidr(c("10.0.192.64/26"))).toBe("10.0.192.64/26");
    expect(parseCidr("10.0.256.0/26")).toBeNull();
    expect(parseCidr("10.0.0.0/33")).toBeNull();
    expect(parseCidr("010.0.0.0/8")).toBeNull();
    expect(overlaps(c("10.0.0.0/19"), c("10.0.31.192/26"))).toBe(true);
    expect(overlaps(c("10.0.0.0/19"), c("10.0.32.0/26"))).toBe(false);
    expect(contains(c("10.0.0.0/16"), c("10.0.192.0/26"))).toBe(true);
    expect(contains(c("10.0.192.0/26"), c("10.0.0.0/16"))).toBe(false);
    expect(isPrivate(c("172.31.0.0/16"))).toBe(true);
    expect(isPrivate(c("100.64.0.0/16"))).toBe(false);
  });

  it("offers the lowest two free aligned /26 blocks in private VPC ranges, deterministically", () => {
    const taken = ["10.0.0.0/19", "10.0.32.0/19", "10.0.64.0/19", "10.0.96.0/27"];
    expect(freeEdgeCidrs(["10.0.0.0/16"], taken)).toEqual(["10.0.96.64/26", "10.0.96.128/26"]);
    expect(freeEdgeCidrs(["10.0.0.0/16"], taken)).toEqual(freeEdgeCidrs(["10.0.0.0/16"], [...taken].reverse()));
    expect(freeEdgeCidrs(["100.64.0.0/16", "192.168.4.0/24"], ["192.168.4.0/26"])).toEqual([
      "192.168.4.64/26",
      "192.168.4.128/26",
    ]);
    expect(freeEdgeCidrs(["10.9.0.0/26"], [])).toEqual(["10.9.0.0/26"]);
    expect(freeEdgeCidrs(["10.9.0.0/26"], ["10.9.0.0/28"])).toEqual([]);
  });

  it("asks for a secondary block only from the private range the VPC already uses, never from 100.64.0.0/10", () => {
    const ten = moreEdgeRoom(["10.9.0.0/26", "100.64.0.0/16"]);
    expect(ten).toContain("Add a secondary CIDR block from 10.0.0.0/8 to the VPC");
    expect(ten).toContain("A block from 100.64.0.0/10 does not help");
    expect(moreEdgeRoom(["172.20.0.0/24"])).toContain("from 172.16.0.0/12 to the VPC");
    // AWS adds no private block to a VPC that has only other ranges, so that VPC can never hold the console's subnets.
    const none = moreEdgeRoom(["100.64.0.0/16"]);
    expect(none).not.toContain("Add a secondary CIDR block");
    expect(none).toContain("Use a cluster in another VPC with free private addresses");
    expect(none).toContain("Fargate hosting, which watches this one AWS account only");
  });

  it("asks for no block from a private range the VPC already holds whole, and names what the block must not overlap", () => {
    for (const whole of [
      ["192.168.0.0/16"],
      ["192.168.0.0/17", "192.168.128.0/17"],
      ["192.168.0.0/16", "100.64.0.0/16"],
    ]) {
      const text = moreEdgeRoom(whole);
      expect(text).not.toContain("Add a secondary CIDR block");
      expect(text).toContain("The VPC already holds all of 192.168.0.0/16");
      expect(text).toContain("Use a cluster in another VPC with free private addresses");
      expect(text).toContain("which watches this one AWS account only");
    }
    const half = moreEdgeRoom(["192.168.0.0/17"]);
    expect(half).toContain("Add a secondary CIDR block from 192.168.0.0/16");
    expect(half).toContain("must not overlap 192.168.0.0/17 or a network this VPC connects to");
    // One range is full and the other is not: only the one with room is offered.
    expect(moreEdgeRoom(["192.168.0.0/16", "10.0.0.0/16"])).toContain("block from 10.0.0.0/8 to the VPC");
  });
});

describe("edgeCidrIssue", () => {
  const vpc = ["10.0.0.0/16"];
  const subnets = [{ id: "subnet-0a1b2c3d4e5f60718", cidr: "10.0.0.0/19" }];

  it("accepts a free private pair inside the VPC", () => {
    expect(edgeCidrIssue(["10.0.192.0/26", "10.0.192.64/26"], vpc, subnets, "wardensec-address")).toBeNull();
  });

  it.each([
    [
      ["10.0.0.0/26", "10.0.192.64/26"],
      "10.0.0.0/26 overlaps subnet-0a1b2c3d4e5f60718 (10.0.0.0/19). Relaunch wardensec-address to pick free ranges.",
    ],
    [
      ["10.1.192.0/26", "10.0.192.64/26"],
      "10.1.192.0/26 is not inside the cluster's VPC (10.0.0.0/16). Relaunch wardensec-address to pick free ranges.",
    ],
    [
      ["10.0.192.0/26", "10.0.192.0/27"],
      "The two edge ranges 10.0.192.0/26 and 10.0.192.0/27 overlap. Relaunch wardensec-address to pick free ranges.",
    ],
    [
      ["10.0.192.0/24", "10.0.193.0/26"],
      /^10\.0\.192\.0\/24 cannot be a console endpoint subnet: expected a \/26 or \/27/,
    ],
    [["10.0.192.0/26"], /^EdgeSubnetCidrs must name exactly two ranges, not 1\./],
  ] as const)("refuses %j with one sentence", (pair, expected) => {
    const issue = edgeCidrIssue(pair, vpc, subnets, "wardensec-address");
    if (typeof expected === "string") expect(issue).toBe(expected);
    else expect(issue).toMatch(expected);
    expect(issue?.length ?? 0).toBeLessThanOrEqual(400);
  });
});

describe("routes", () => {
  const tables: RouteTableFact[] = [
    { id: "rtb-main", main: true, subnetIds: [], routes: [{ destination: "0.0.0.0/0", gatewayId: "igw-1" }] },
    {
      id: "rtb-private",
      main: false,
      subnetIds: ["subnet-private"],
      routes: [
        { destination: "10.0.0.0/16", gatewayId: "local" },
        { destination: "0.0.0.0/0", natGatewayId: "nat-0a1b2c3d4e5f60719" },
      ],
    },
  ];

  it("reads a subnet's table, falling back to the main table, and its NAT default route", () => {
    expect(routeTableFor("subnet-private", tables)?.id).toBe("rtb-private");
    expect(routeTableFor("subnet-other", tables)?.id).toBe("rtb-main");
    expect(defaultNatGateway(routeTableFor("subnet-private", tables))).toBe("nat-0a1b2c3d4e5f60719");
    expect(defaultNatGateway(routeTableFor("subnet-other", tables))).toBeNull();
    expect(defaultNatGateway(undefined)).toBeNull();
  });
});

// WHERE WARDEN'S NODES MAY GO. The act that refuses a launch over this and the checklist row that reports it
// afterwards call the same function, so these are the only assertions either of them needs to agree about.
describe("whether a subnet may hold Warden's nodes", () => {
  const NAT_ID = "nat-0a1b2c3d4e5f60719";
  const nats = new Map<string, NatFact>([[NAT_ID, { id: NAT_ID, state: "available", publicIps: ["198.51.100.10"] }]]);
  const subnet = (id: string, over: Partial<NodeSubnetFact> = {}): NodeSubnetFact => ({
    id,
    cidr: "10.0.128.0/20",
    availabilityZone: "eu-central-1a",
    mapPublicIpOnLaunch: false,
    ...over,
  });
  const publicMain: RouteTableFact = {
    id: "rtb-0main",
    main: true,
    subnetIds: [],
    routes: [{ destination: "0.0.0.0/0", gatewayId: "igw-1", state: "active" }],
  };
  const privateTable: RouteTableFact = {
    id: "rtb-0private",
    main: false,
    subnetIds: ["subnet-private"],
    routes: [
      { destination: "10.0.0.0/16", gatewayId: "local", state: "active" },
      { destination: "0.0.0.0/0", natGatewayId: NAT_ID, state: "active" },
      { destination: "", prefixListId: "pl-1", gatewayId: "vpce-0a1b2c3d", state: "active" },
    ],
  };
  const both = [publicMain, privateTable];
  const why = (v: NodeSubnetVerdict): string => (v.ok ? "" : v.why);

  it("passes a private subnet behind an available NAT, and reports its table, NAT and S3 endpoint", () => {
    const v = nodeSubnetVerdict(subnet("subnet-private"), both, nats);
    expect(v.ok).toBe(true);
    if (!v.ok) return;
    expect(v.tableId).toBe("rtb-0private");
    expect(v.natId).toBe(NAT_ID);
    expect(v.natAddress).toBe("198.51.100.10");
    expect(v.s3EndpointId).toBe("vpce-0a1b2c3d");
  });

  // THE TRAP. A subnet with no association of its own is served by the VPC's main table, and AWS reports no
  // association for it at all. A check that filters DescribeRouteTables per subnet sees nothing, reads the silence as
  // "no internet-gateway route", and passes the public subnet this predicate exists to catch.
  it("refuses a subnet that is public only through the main table it inherits", () => {
    const said = why(nodeSubnetVerdict(subnet("subnet-implicit"), both, nats));
    expect(said).toContain("rtb-0main");
    expect(said).toContain("igw-1");
  });

  it("refuses a subnet that hands out public addresses, whatever its routes say", () => {
    const v = nodeSubnetVerdict(subnet("subnet-private", { mapPublicIpOnLaunch: true }), both, nats);
    expect(why(v)).toContain("MapPublicIpOnLaunch is true");
  });

  it("refuses a blackholed NAT route: a route whose target has gone carries nothing", () => {
    const dead: RouteTableFact = {
      ...privateTable,
      routes: [{ destination: "0.0.0.0/0", natGatewayId: NAT_ID, state: "blackhole" }],
    };
    expect(why(nodeSubnetVerdict(subnet("subnet-private"), [publicMain, dead], nats))).toContain(
      "no active 0.0.0.0/0 route to a NAT gateway",
    );
  });

  it("refuses a NAT that is not available, and one with no public address", () => {
    const pending = new Map<string, NatFact>([[NAT_ID, { id: NAT_ID, state: "pending", publicIps: ["1.2.3.4"] }]]);
    expect(why(nodeSubnetVerdict(subnet("subnet-private"), both, pending))).toContain("pending rather than available");
    const bare = new Map<string, NatFact>([[NAT_ID, { id: NAT_ID, state: "available", publicIps: [] }]]);
    expect(why(nodeSubnetVerdict(subnet("subnet-private"), both, bare))).toContain("no public address");
  });

  it("refuses when there is no table at all to read, rather than assuming one", () => {
    expect(why(nodeSubnetVerdict(subnet("subnet-private"), [], nats))).toContain("no main table");
  });

  it("chooses the lowest subnet id in the alphabetically first zone, and only that one", () => {
    const zones = ["eu-central-1b", "eu-central-1b", "eu-central-1a"];
    const ids = ["subnet-b", "subnet-a", "subnet-c"];
    const shared: RouteTableFact = { ...privateTable, subnetIds: ids };
    const passed = ids.map((id, i) => nodeSubnetVerdict(subnet(id, { availabilityZone: zones[i] }), [shared], nats));
    const ok = passed.filter((v): v is Extract<NodeSubnetVerdict, { ok: true }> => v.ok);
    expect(ok).toHaveLength(3);
    expect(chooseNodeSubnet(ok)).toBe("subnet-c");
    expect(chooseNodeSubnet([])).toBe("");
  });
});

describe("the node's address prefix, and the two facts the cluster act refuses over", () => {
  it("rounds down to 24, 16 or 8 bits, so the prefix always contains the subnet", () => {
    expect(sourceAddressPrefix(["10.42.7.0/24"])).toBe("10.42.7.");
    expect(sourceAddressPrefix(["10.0.128.0/20"])).toBe("10.0.");
    expect(sourceAddressPrefix(["10.0.128.0/20", "10.0.160.0/20"])).toBe("10.0.");
    expect(sourceAddressPrefix(["10.0.0.0/12"])).toBe("10.");
    // Two /24s in different /16s share only a /8.
    expect(sourceAddressPrefix(["10.1.1.0/24", "10.2.1.0/24"])).toBe("10.");
    // Nothing at 8 bits contains both, so there is no honest answer and it says so rather than under-matching.
    expect(sourceAddressPrefix(["10.1.1.0/24", "172.16.1.0/24"])).toBeNull();
    expect(sourceAddressPrefix(["not a cidr"])).toBeNull();
    expect(sourceAddressPrefix([])).toBeNull();
  });

  it("reads the managed CNI's NetworkPolicy flag as JSON, and as text when it is not JSON", () => {
    expect(enforcesNetworkPolicy('{"enableNetworkPolicy":"true"}')).toBe(true);
    expect(enforcesNetworkPolicy('{"enableNetworkPolicy":true}')).toBe(true);
    expect(enforcesNetworkPolicy('enableNetworkPolicy: "true"\n')).toBe(true);
    expect(enforcesNetworkPolicy('{"enableNetworkPolicy":"false"}')).toBe(false);
    expect(enforcesNetworkPolicy("notEnableNetworkPolicy: true")).toBe(false);
    expect(enforcesNetworkPolicy(undefined)).toBe(false);
  });

  it("reads a Kubernetes minor, and nothing else", () => {
    expect(kubernetesMinor("1.33")).toBe(33);
    expect(kubernetesMinor(" 1.30 ")).toBe(30);
    expect(kubernetesMinor("1.29")).toBe(29);
    expect(kubernetesMinor("")).toBeNull();
    expect(kubernetesMinor("2.1")).toBeNull();
  });
});
