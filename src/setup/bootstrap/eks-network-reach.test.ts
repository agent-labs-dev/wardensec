import { describe, expect, it, vi } from "vitest";
import type { AwsCaller, CredentialSnapshot } from "../../install/aws-call.js";
import { parseCidr } from "../../launch/network.js";
import { aclAllows, confirmAdministratorPaths, localRoute } from "../network/reach.js";

const source = parseCidr("10.0.1.0/24") as NonNullable<ReturnType<typeof parseCidr>>;
const destination = parseCidr("10.0.2.84/32") as NonNullable<ReturnType<typeof parseCidr>>;
const local = { DestinationCidrBlock: "10.0.0.0/16", GatewayId: "local", State: "active" };

describe("embedded API routes and subnet ACLs", () => {
  it("requires an active local route for the endpoint and source subnet", () => {
    expect(localRoute([local], destination)).toBe(true);
    expect(localRoute([local], source)).toBe(true);
    expect(localRoute([{ ...local, State: "blackhole" }], destination)).toBe(false);
    expect(
      localRoute(
        [
          local,
          {
            DestinationCidrBlock: "10.0.1.32/28",
            GatewayId: "igw-abcdefab",
            State: "active",
          },
        ],
        source,
      ),
    ).toBe(false);
    expect(localRoute([], destination)).toBe(false);
  });

  it("requires the first matching ingress or egress ACL rule to cover the flow", () => {
    const acl = {
      RuleNumber: 100,
      Egress: false,
      RuleAction: "allow" as const,
      Protocol: "6",
      CidrBlock: "10.0.0.0/16",
    };
    const request = { ...acl, PortRange: { From: 443, To: 443 } };
    const reply = { ...acl, Egress: true, PortRange: { From: 1024, To: 65535 } };
    expect(aclAllows([request, reply], false, source, 443, 443)).toBe(true);
    expect(aclAllows([request, reply], true, destination, 1024, 65535)).toBe(true);
    expect(aclAllows([reply], false, source, 443, 443)).toBe(false);
    expect(
      aclAllows(
        [request, { ...request, RuleNumber: 90, RuleAction: "deny", CidrBlock: "10.0.1.32/28" }],
        false,
        source,
        443,
        443,
      ),
    ).toBe(false);
    expect(aclAllows([{ ...reply, PortRange: { From: 32768, To: 65535 } }], true, destination, 1024, 65535)).toBe(
      false,
    );
  });
});

// A cluster with public and private endpoint access, read from outside its VPC: the host's resolver answers with the
// public endpoint addresses. The private path is the cluster's own endpoint interfaces in the VPC.
const fixture = vi.hoisted(() => {
  const account = "111122223333";
  const eksAccount = "999999999999";
  const vpc = "vpc-0123456789abcdef0";
  const apiGroup = "sg-0123456789abcdef0";
  const groups = {
    NodeSecurityGroupId: "sg-00000000000000002",
    HandsSecurityGroupId: "sg-00000000000000003",
    ConsoleSecurityGroupId: "sg-00000000000000004",
    AlbSecurityGroupId: "sg-00000000000000005",
    ChecksSecurityGroupId: "sg-00000000000000006",
  };
  const subnets = [
    { SubnetId: "subnet-0123456789abcdef0", CidrBlock: "10.0.1.0/24" },
    { SubnetId: "subnet-0123456789abcdef1", CidrBlock: "10.0.2.0/24" },
  ];
  type Eni = {
    NetworkInterfaceId: string;
    PrivateIpAddress: string;
    PrivateIpAddresses: { PrivateIpAddress: string }[];
    SubnetId: string;
    VpcId: string;
    OwnerId: string;
    Status: string;
    Description: string;
    RequesterManaged: boolean;
    RequesterId?: string;
    Attachment: { InstanceOwnerId: string };
    Groups: { GroupId: string }[];
  };
  const eni = (id: string, address: string, subnet: number, over: Partial<Eni> = {}): Eni => ({
    NetworkInterfaceId: id,
    PrivateIpAddress: address,
    PrivateIpAddresses: [{ PrivateIpAddress: address }],
    SubnetId: subnets[subnet]?.SubnetId ?? "",
    VpcId: vpc,
    OwnerId: account,
    Status: "in-use",
    Description: "Amazon EKS demo",
    RequesterManaged: true,
    RequesterId: eksAccount,
    Attachment: { InstanceOwnerId: eksAccount },
    Groups: [{ GroupId: apiGroup }],
    ...over,
  });
  const endpointInterfaces = [
    eni("eni-0000000000000000a", "10.0.1.9", 0),
    eni("eni-0000000000000000b", "10.0.2.18", 1),
  ];
  const node = eni("eni-0000000000000000c", "10.0.1.30", 0, {
    PrivateIpAddresses: [{ PrivateIpAddress: "10.0.1.30" }, { PrivateIpAddress: "10.0.1.40" }],
    Description: "aws-K8S-i-0123456789abcdef0",
    RequesterManaged: false,
    Attachment: { InstanceOwnerId: account },
  });
  // A customer-made interface that copies the EKS description: not requester-managed, attached in the account.
  const lookalike = eni("eni-0000000000000000d", "10.0.1.50", 0, {
    RequesterManaged: false,
    Attachment: { InstanceOwnerId: account },
  });
  const rule = (ruleId: string, source: string, ipProtocol = "tcp", port: number | null = 443) => ({
    ruleId,
    groupId: apiGroup,
    isEgress: false,
    ipProtocol,
    fromPort: port,
    toPort: port,
    cidrIpv4: null,
    cidrIpv6: null,
    prefixListId: null,
    referencedGroupId: source,
  });
  const defaultRules = () => [
    rule("sgr-00000000000000001", groups.NodeSecurityGroupId),
    rule("sgr-00000000000000002", groups.HandsSecurityGroupId),
    rule("sgr-00000000000000003", groups.NodeSecurityGroupId, "-1", null),
  ];
  const state = {
    interfaces: [] as Eni[],
    vpcCidrs: [] as string[],
    rules: [] as ReturnType<typeof rule>[],
    publicAnswers: [
      { address: "52.206.25.151", family: 4 },
      { address: "54.225.242.153", family: 4 },
    ],
  };
  const reset = () => {
    state.interfaces = [...endpointInterfaces, node, lookalike];
    state.vpcCidrs = ["10.0.0.0/16"];
    state.rules = defaultRules();
  };
  reset();
  const ec2 = {
    describeSecurityGroups: (q: { ids: string[] }) =>
      Promise.resolve({
        items: q.ids.map((groupId) => ({
          groupId,
          groupName: groupId,
          ownerId: account,
          vpcId: vpc,
          ingressEntries: 0,
          egressEntries: 0,
          tags:
            groupId === apiGroup
              ? []
              : [
                  { key: "wardensec:install", value: "abcdefgh" },
                  { key: "wardensec:network-owner", value: "administrator" },
                ],
        })),
        next: null,
      }),
    describeNetworkInterfaces: () => Promise.resolve({ items: [], next: null }),
    describeSecurityGroupRules: () => Promise.resolve({ items: state.rules, next: null }),
  };
  return { account, vpc, apiGroup, groups, subnets, state, reset, rule, ec2 };
});

vi.mock("node:dns/promises", () => ({ lookup: () => Promise.resolve(fixture.state.publicAnswers) }));
vi.mock("../../awslite/svc/ec2.js", async (original) => ({
  ...(await original<typeof import("../../awslite/svc/ec2.js")>()),
  ec2Client: () => fixture.ec2,
}));

type Filter = { Name: string; Values: string[] };
const matches = (item: (typeof fixture.state.interfaces)[number], { Name, Values }: Filter) => {
  switch (Name) {
    case "vpc-id":
      return Values.includes(item.VpcId);
    case "group-id":
      return item.Groups.some(({ GroupId }) => Values.includes(GroupId));
    case "description":
      return Values.includes(item.Description);
    case "requester-managed":
      return Values.includes(String(item.RequesterManaged));
    case "status":
      return Values.includes(item.Status);
    case "addresses.private-ip-address":
      return item.PrivateIpAddresses.some(({ PrivateIpAddress }) => Values.includes(PrivateIpAddress));
    default:
      throw new Error(`unexpected filter ${Name}`);
  }
};
const admin: AwsCaller = {
  call: (_service, action, input, output) => {
    const answers: Record<string, () => unknown> = {
      DescribeNetworkInterfaces: () => ({
        NetworkInterfaces: fixture.state.interfaces.filter((item) =>
          ((input.Filters ?? []) as Filter[]).every((filter) => matches(item, filter)),
        ),
      }),
      DescribeSubnets: () => ({
        Subnets: fixture.subnets
          .filter(({ SubnetId }) => (input.SubnetIds as string[]).includes(SubnetId))
          .map((subnet) => ({ ...subnet, VpcId: fixture.vpc, OwnerId: fixture.account, State: "available" })),
      }),
      DescribeRouteTables: () => ({
        RouteTables: [
          {
            RouteTableId: "rtb-0123456789abcdef0",
            VpcId: fixture.vpc,
            Associations: [{ Main: true }],
            Routes: fixture.state.vpcCidrs.map((DestinationCidrBlock) => ({
              DestinationCidrBlock,
              GatewayId: "local",
              State: "active",
            })),
          },
        ],
      }),
      DescribeNetworkAcls: () => ({
        NetworkAcls: [
          {
            NetworkAclId: "acl-0123456789abcdef0",
            VpcId: fixture.vpc,
            Associations: fixture.subnets.map(({ SubnetId }) => ({ SubnetId })),
            Entries: [false, true].flatMap((Egress) =>
              fixture.state.vpcCidrs.map((CidrBlock, index) => ({
                CidrBlock,
                Egress,
                Protocol: "-1",
                RuleNumber: 100 + index,
                RuleAction: "allow",
              })),
            ),
          },
        ],
      }),
    };
    return Promise.resolve(output.parse(answers[action]?.()));
  },
};
const confirm = () =>
  confirmAdministratorPaths(
    admin,
    {} as CredentialSnapshot,
    {
      region: "us-east-1",
      account: fixture.account,
      vpc: fixture.vpc,
      cluster: "demo",
      endpoint: "https://0123456789ABCDEF0123456789ABCDEF.gr7.us-east-1.eks.amazonaws.com",
      apiGroup: fixture.apiGroup,
      install: "abcdefgh",
      subnets: fixture.subnets.map(({ SubnetId }) => SubnetId),
      dnsAddresses: ["10.0.1.40"],
      expectDetached: true,
    },
    fixture.groups,
  );

describe("the private cluster API path from outside the cluster VPC", () => {
  it("proves the path from the cluster's endpoint interfaces when the host resolves public addresses", async () => {
    fixture.reset();
    const proof = await confirm();
    expect(proof.missing).toEqual([]);
    expect(proof.dnsMissing).toEqual([]);
    expect(proof.rules.map(({ caller }) => caller)).toEqual(["node", "hands"]);
    expect(proof.endpoints).toEqual([
      { interface: "eni-0000000000000000a", address: "10.0.1.9", subnet: "subnet-0123456789abcdef0" },
      { interface: "eni-0000000000000000b", address: "10.0.2.18", subnet: "subnet-0123456789abcdef1" },
    ]);
  });

  it("proves a private API interface in 100.64.0.0/10 and explains an out-of-range address", async () => {
    fixture.reset();
    const [endpoint, ...rest] = fixture.state.interfaces;
    if (endpoint === undefined) throw new Error("missing fixture interface");
    const subnet = { SubnetId: "subnet-0123456789abcdef2", CidrBlock: "100.64.1.0/24" };
    fixture.subnets.push(subnet);
    fixture.state.vpcCidrs.push("100.64.0.0/16");
    try {
      const address = "100.64.1.9";
      fixture.state.interfaces = [
        {
          ...endpoint,
          SubnetId: subnet.SubnetId,
          PrivateIpAddress: address,
          PrivateIpAddresses: [{ PrivateIpAddress: address }],
        },
        ...rest,
      ];
      expect((await confirm()).endpoints).toContainEqual({
        interface: endpoint.NetworkInterfaceId,
        address,
        subnet: subnet.SubnetId,
      });
      fixture.state.interfaces = [{ ...endpoint, PrivateIpAddress: "100.128.1.9" }, ...rest];
      await expect(confirm()).rejects.toThrow("100.128.1.9 is outside RFC 1918 and 100.64.0.0/10");
    } finally {
      fixture.subnets.pop();
      fixture.reset();
    }
  });

  it("returns the same proof when EC2 lists the endpoint interfaces in another order", async () => {
    fixture.reset();
    const first = await confirm();
    fixture.state.interfaces = [...fixture.state.interfaces].reverse();
    const second = await confirm();
    expect(second).toEqual(first);
    expect(JSON.stringify(second.endpoints)).toBe(JSON.stringify(first.endpoints));
  });

  it("lists the DNS rules a default cluster security group lacks beside its missing API rules", async () => {
    fixture.reset();
    // A default EKS cluster security group admits only itself.
    fixture.state.rules = [fixture.rule("sgr-00000000000000009", fixture.apiGroup, "-1", null)];
    const proof = await confirm();
    expect(proof.missing.map(({ caller }) => caller)).toEqual(["node", "hands"]);
    const dns = { port: 53, destination: fixture.apiGroup, source: fixture.groups.NodeSecurityGroupId };
    expect(proof.dnsMissing).toEqual([
      { protocol: "tcp", ...dns },
      { protocol: "udp", ...dns },
    ]);
  });

  it("lists only the DNS protocol no rule admits", async () => {
    fixture.reset();
    fixture.state.rules = [
      ...fixture.state.rules.slice(0, 2),
      fixture.rule("sgr-00000000000000004", fixture.groups.NodeSecurityGroupId, "tcp", 53),
    ];
    const proof = await confirm();
    expect(proof.missing).toEqual([]);
    expect(proof.dnsMissing).toEqual([
      { protocol: "udp", port: 53, destination: fixture.apiGroup, source: fixture.groups.NodeSecurityGroupId },
    ]);
  });

  it("refuses a cluster with no private endpoint interface, even beside a lookalike interface", async () => {
    fixture.reset();
    fixture.state.interfaces = fixture.state.interfaces.filter(({ NetworkInterfaceId }) =>
      ["eni-0000000000000000c", "eni-0000000000000000d"].includes(NetworkInterfaceId),
    );
    await expect(confirm()).rejects.toThrow(
      "No network interface of the cluster's private API endpoint was found in its VPC.",
    );
  });
});
