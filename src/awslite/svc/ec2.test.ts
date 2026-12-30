import {
  DescribeManagedPrefixListsCommand,
  DescribeNetworkInterfacesCommand,
  DescribeSubnetsCommand,
  DescribeVpcEndpointsCommand,
  EC2Client,
  GetManagedPrefixListEntriesCommand,
} from "@aws-sdk/client-ec2";
import { describe, expect, it } from "vitest";
import {
  awsliteRequest,
  Fake,
  holdRequests,
  REQUEST_ID,
  rejection,
  sdkConfig,
  sdkRequest,
  sdkSend,
  serviceOptions,
  xmlAnswer,
} from "../../testing/__fixtures__/awslite-fake.js";
import { DEFAULT_MAX_RESPONSE_BYTES, LIST_PAGE_MAX_RESPONSE_BYTES, type Transport } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { ec2Client } from "./ec2.js";

// The gate's EC2 fact reads (role `Wardensec-Gate`): the VPC endpoints the
// hub stack created and their own interface lists, the cluster's subnets, the AWS-owned S3 prefix list and its entries,
// and an interface found by its private address in one VPC. Contract tests: the request bytes are what the SDK sends
// (recorded), and the answers parse as the SDK parses them. An answer about something not asked for is malformed; a
// value outside its shape is malformed; nothing an answer says becomes a filter or a label.

const VPC = "vpc-0123abcd4567ef890";
const VPCE = "vpce-0a1b2c3d4e5f60718";
const ENI = "eni-0a1b2c3d4e5f60718";
const ENI2 = "eni-0b1b2c3d4e5f60718";
const SUBNET = "subnet-0123456789abcdef0";
const SUBNET2 = "subnet-0fedcba9876543210";
const SG = "sg-0123456789abcdef0";
const PL = "pl-63a5400a";
const S3_LIST = "com.amazonaws.eu-west-1.s3";

const ec2 = (t: Transport) => ec2Client(serviceOptions(t));
const ec2Sdk = (res?: Parameters<typeof sdkConfig>[0]) => new EC2Client(sdkConfig(res));
const ec2Xml = (op: string, inner: string) =>
  `<${op}Response xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>${REQUEST_ID}</requestId>${inner}</${op}Response>`;
const fake = (op: string, inner: string) => {
  const res = xmlAnswer(ec2Xml(op, inner));
  return { res, client: ec2(new Fake(() => res).transport) };
};

describe("request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  await holdRequests(new URL("./__fixtures__/ec2.requests.json", import.meta.url), [
    {
      name: "ec2 DescribeVpcEndpoints by id",
      sdk: () => sdkRequest(ec2Sdk(), new DescribeVpcEndpointsCommand({ VpcEndpointIds: [VPCE] })),
      awslite: () => awsliteRequest((t) => ec2(t).describeVpcEndpoints([VPCE], null)),
    },
    {
      name: "ec2 DescribeVpcEndpoints in one VPC",
      sdk: () =>
        sdkRequest(
          ec2Sdk(),
          new DescribeVpcEndpointsCommand({ MaxResults: 100, Filters: [{ Name: "vpc-id", Values: [VPC] }] }),
        ),
      awslite: () => awsliteRequest((t) => ec2(t).describeVpcEndpoints({ vpcId: VPC }, null)),
    },
    {
      name: "ec2 DescribeSubnets by id",
      sdk: () => sdkRequest(ec2Sdk(), new DescribeSubnetsCommand({ SubnetIds: [SUBNET, SUBNET2] })),
      awslite: () => awsliteRequest((t) => ec2(t).describeSubnets({ ids: [SUBNET, SUBNET2] }, null)),
    },
    {
      name: "ec2 DescribeManagedPrefixLists by name and owner",
      sdk: () =>
        sdkRequest(
          ec2Sdk(),
          new DescribeManagedPrefixListsCommand({
            MaxResults: 100,
            Filters: [
              { Name: "prefix-list-name", Values: [S3_LIST] },
              { Name: "owner-id", Values: ["AWS"] },
            ],
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          ec2(t).describeManagedPrefixLists(
            {
              filters: [
                { name: "prefix-list-name", values: [S3_LIST] },
                { name: "owner-id", values: ["AWS"] },
              ],
            },
            null,
          ),
        ),
    },
    {
      name: "ec2 GetManagedPrefixListEntries",
      sdk: () => sdkRequest(ec2Sdk(), new GetManagedPrefixListEntriesCommand({ PrefixListId: PL, NextToken: "t1" })),
      awslite: () => awsliteRequest((t) => ec2(t).getManagedPrefixListEntries(PL, "t1")),
    },
    {
      name: "ec2 DescribeNetworkInterfaces by private address in one VPC",
      sdk: () =>
        sdkRequest(
          ec2Sdk(),
          new DescribeNetworkInterfacesCommand({
            MaxResults: 100,
            Filters: [
              { Name: "addresses.private-ip-address", Values: ["10.0.1.5"] },
              { Name: "vpc-id", Values: [VPC] },
            ],
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          ec2(t).describeNetworkInterfaces(
            {
              filters: [
                { name: "addresses.private-ip-address", values: ["10.0.1.5"] },
                { name: "vpc-id", values: [VPC] },
              ],
            },
            null,
          ),
        ),
    },
  ]);
});

const ENDPOINT = `<vpcEndpointSet><item><vpcEndpointId>${VPCE}</vpcEndpointId><vpcEndpointType>Interface</vpcEndpointType>
<vpcId>${VPC}</vpcId><serviceName>com.amazonaws.eu-west-1.sts</serviceName><state>available</state><ownerId>111122223333</ownerId>
<networkInterfaceIdSet><item>${ENI}</item><item>${ENI2}</item></networkInterfaceIdSet>
<subnetIdSet><item>${SUBNET}</item></subnetIdSet>
<groupSet><item><groupId>${SG}</groupId><groupName>wardensec-endpoints</groupName></item></groupSet>
<privateDnsEnabled>true</privateDnsEnabled><tagSet/></item></vpcEndpointSet>`;

describe("EC2 query page bounds", () => {
  const sets: Record<string, string> = {
    DescribeInstances: "reservationSet",
    DescribeNetworkInterfaces: "networkInterfaceSet",
    DescribeSecurityGroups: "securityGroupInfo",
    DescribeSecurityGroupRules: "securityGroupRuleSet",
    DescribeNatGateways: "natGatewaySet",
    DescribeVpcEndpoints: "vpcEndpointSet",
    DescribeSubnets: "subnetSet",
    DescribeRouteTables: "routeTableSet",
    DescribeManagedPrefixLists: "prefixListSet",
  };
  const pages = () =>
    new Fake((req) => {
      const form = new URLSearchParams(req.body.toString());
      const op = form.get("Action") ?? "";
      const token = form.has("NextToken") ? "" : "<nextToken>second</nextToken>";
      return xmlAnswer(ec2Xml(op, `<${sets[op]}/>${token}`));
    });

  it("limits each filtered page, including requests with a continuation token", async () => {
    const wire = pages();
    const c = ec2(wire.transport);
    const q = { filters: [{ name: "vpc-id", values: [VPC] }] } as const;
    const first = await c.describeNetworkInterfaces(q, null);
    expect(first.next).toBe("second");
    expect((await c.describeNetworkInterfaces(q, first.next)).next).toBeNull();
    await c.describeSecurityGroups(q, null);
    await c.describeSecurityGroupRules(SG, null);
    await c.describeNatGateways(q, null);
    await c.describeVpcEndpoints({ vpcId: VPC }, null);
    await c.describeSubnets(q, null);
    await c.describeRouteTables(VPC, null);
    await c.describeManagedPrefixLists({ filters: [{ name: "owner-id", values: ["AWS"] }] }, null);
    expect(wire.form(1).get("NextToken")).toBe("second");
    for (const [i, request] of wire.requests.entries()) {
      expect(wire.form(i).get("MaxResults")).toBe("100");
      expect(request.maxResponseBytes).toBe(LIST_PAGE_MAX_RESPONSE_BYTES);
    }
  });

  it("omits MaxResults on explicit resource IDs even alongside filters", async () => {
    const wire = pages();
    const c = ec2(wire.transport);
    await c.describeInstances(["i-01234567"], null);
    await c.describeNetworkInterfaces({ ids: [ENI] }, null);
    await c.describeSecurityGroups({ ids: [SG], filters: [{ name: "vpc-id", values: [VPC] }] }, "second");
    await c.describeNatGateways({ ids: ["nat-01234567"] }, null);
    await c.describeVpcEndpoints([VPCE], null);
    await c.describeSubnets({ ids: [SUBNET] }, null);
    await c.describeManagedPrefixLists({ ids: [PL] }, null);
    for (const [i, request] of wire.requests.entries()) {
      expect(wire.form(i).has("MaxResults")).toBe(false);
      expect(request.maxResponseBytes).toBe(DEFAULT_MAX_RESPONSE_BYTES);
    }
  });
});

describe("DescribeVpcEndpoints", () => {
  it("reads each endpoint's own interface list, subnets and groups as the SDK does", async () => {
    const { res, client } = fake("DescribeVpcEndpoints", ENDPOINT);
    const ours = await client.describeVpcEndpoints([VPCE], null);
    expect(ours).toEqual({
      items: [
        {
          vpcEndpointId: VPCE,
          vpcEndpointType: "Interface",
          vpcId: VPC,
          serviceName: "com.amazonaws.eu-west-1.sts",
          state: "available",
          ownerId: "111122223333",
          networkInterfaceIds: [ENI, ENI2],
          subnetIds: [SUBNET],
          groups: [{ groupId: SG, groupName: "wardensec-endpoints" }],
          routeTableIds: [],
        },
      ],
      next: null,
    });
    const theirs = (await sdkSend(ec2Sdk(res), new DescribeVpcEndpointsCommand({ VpcEndpointIds: [VPCE] }))) as {
      VpcEndpoints: Array<{ NetworkInterfaceIds: string[]; SubnetIds: string[]; State: string }>;
    };
    const e = theirs.VpcEndpoints[0];
    expect([e?.NetworkInterfaceIds, e?.SubnetIds, e?.State]).toEqual([[ENI, ENI2], [SUBNET], "available"]);
  });

  it("is malformed when it answers about an endpoint not asked for, or names a foreign interface id shape", async () => {
    const other = fake(
      "DescribeVpcEndpoints",
      ENDPOINT.replace(`<vpcEndpointId>${VPCE}`, "<vpcEndpointId>vpce-0fffffffffffffff0"),
    );
    expect(await rejection(other.client.describeVpcEndpoints([VPCE], null))).toMatchObject({ kind: "malformed" });
    const bad = fake("DescribeVpcEndpoints", ENDPOINT.replace(`<item>${ENI2}</item>`, "<item>10.0.0.1</item>"));
    expect(await rejection(bad.client.describeVpcEndpoints([VPCE], null))).toMatchObject({ kind: "malformed" });
  });

  it("asks for at least one endpoint id, each well formed and once", async () => {
    const { client } = fake("DescribeVpcEndpoints", ENDPOINT);
    await expect(client.describeVpcEndpoints([], null)).rejects.toBeInstanceOf(ProtocolInputError);
    await expect(client.describeVpcEndpoints(["vpce-*"], null)).rejects.toBeInstanceOf(ProtocolInputError);
    await expect(client.describeVpcEndpoints([VPCE, VPCE], null)).rejects.toBeInstanceOf(ProtocolInputError);
  });

  // Every endpoint of one VPC, for the S3 path's proof: a gateway endpoint names the route tables it routes.
  const GATEWAY = `<vpcEndpointSet><item><vpcEndpointId>vpce-0c1b2c3d4e5f60718</vpcEndpointId><vpcEndpointType>Gateway</vpcEndpointType>
<vpcId>${VPC}</vpcId><serviceName>com.amazonaws.eu-west-1.s3</serviceName><state>available</state><ownerId>111122223333</ownerId>
<routeTableIdSet><item>rtb-0123456789abcdef0</item><item>rtb-0fedcba9876543210</item></routeTableIdSet>
<networkInterfaceIdSet/><subnetIdSet/><groupSet/><policyDocument>{}</policyDocument><tagSet/></item></vpcEndpointSet>`;

  it("reads every endpoint of one VPC, each gateway with the route tables it routes, as the SDK does", async () => {
    const { res, client } = fake("DescribeVpcEndpoints", GATEWAY);
    const ours = await client.describeVpcEndpoints({ vpcId: VPC }, null);
    expect(ours.items.map((e) => [e.vpcEndpointId, e.vpcEndpointType, e.serviceName, e.routeTableIds])).toEqual([
      [
        "vpce-0c1b2c3d4e5f60718",
        "Gateway",
        "com.amazonaws.eu-west-1.s3",
        ["rtb-0123456789abcdef0", "rtb-0fedcba9876543210"],
      ],
    ]);
    const theirs = (await sdkSend(
      ec2Sdk(res),
      new DescribeVpcEndpointsCommand({ MaxResults: 100, Filters: [{ Name: "vpc-id", Values: [VPC] }] }),
    )) as { VpcEndpoints: Array<{ RouteTableIds: string[] }> };
    expect(theirs.VpcEndpoints[0]?.RouteTableIds).toEqual(["rtb-0123456789abcdef0", "rtb-0fedcba9876543210"]);
  });

  it("reads every endpoint when another endpoint carries a policy at AWS's 20,480-character quota", async () => {
    const long = `{"Id":"${"x".repeat(20_480 - 9)}"}`;
    expect(long).toHaveLength(20_480);
    const escaped = long.replaceAll('"', "&quot;");
    const theirs = GATEWAY.replace("vpce-0c1b2c3d4e5f60718", "vpce-0fedcba9876543210")
      .replace("<policyDocument>{}", `<policyDocument>${escaped}`)
      .replace(/^<vpcEndpointSet>|<\/vpcEndpointSet>$/g, "");
    const { client } = fake("DescribeVpcEndpoints", GATEWAY.replace("</vpcEndpointSet>", `${theirs}</vpcEndpointSet>`));
    const both = ["vpce-0c1b2c3d4e5f60718", "vpce-0fedcba9876543210"];
    for (const asked of [{ vpcId: VPC }, both]) {
      const { items } = await client.describeVpcEndpoints(asked, null);
      expect(items.map((e) => e.vpcEndpointId)).toEqual(both);
    }
  });

  it("is malformed when it answers about another VPC's endpoint or a route table outside its shape", async () => {
    const other = fake("DescribeVpcEndpoints", GATEWAY.replace(`<vpcId>${VPC}`, "<vpcId>vpc-0fffffffffffffff0"));
    expect(await rejection(other.client.describeVpcEndpoints({ vpcId: VPC }, null))).toMatchObject({
      kind: "malformed",
    });
    const unnamed = fake("DescribeVpcEndpoints", GATEWAY.replace(`<vpcId>${VPC}</vpcId>`, ""));
    expect(await rejection(unnamed.client.describeVpcEndpoints({ vpcId: VPC }, null))).toMatchObject({
      kind: "malformed",
    });
    const bad = fake(
      "DescribeVpcEndpoints",
      GATEWAY.replace("<item>rtb-0fedcba9876543210</item>", "<item>main</item>"),
    );
    expect(await rejection(bad.client.describeVpcEndpoints({ vpcId: VPC }, null))).toMatchObject({
      kind: "malformed",
    });
  });

  it("asks for one well-formed VPC id", async () => {
    const { client } = fake("DescribeVpcEndpoints", GATEWAY);
    for (const v of ["", "vpc-*", "subnet-0123456789abcdef0"]) {
      await expect(client.describeVpcEndpoints({ vpcId: v }, null)).rejects.toBeInstanceOf(ProtocolInputError);
    }
  });
});

const SUBNETS = `<subnetSet><item><subnetId>${SUBNET}</subnetId><state>available</state><vpcId>${VPC}</vpcId>
<ownerId>111122223333</ownerId><cidrBlock>10.0.1.0/24</cidrBlock><availabilityZone>eu-west-1a</availabilityZone>
<availabilityZoneId>euw1-az1</availabilityZoneId><mapPublicIpOnLaunch>false</mapPublicIpOnLaunch><tagSet/></item></subnetSet>`;

describe("DescribeSubnets", () => {
  it("reads each subnet's VPC, zone and range as the SDK does", async () => {
    const { res, client } = fake("DescribeSubnets", SUBNETS);
    const ours = await client.describeSubnets({ ids: [SUBNET] }, null);
    expect(ours.items).toEqual([
      {
        subnetId: SUBNET,
        vpcId: VPC,
        state: "available",
        ownerId: "111122223333",
        cidrBlock: "10.0.1.0/24",
        availabilityZone: "eu-west-1a",
        availabilityZoneId: "euw1-az1",
      },
    ]);
    const theirs = (await sdkSend(ec2Sdk(res), new DescribeSubnetsCommand({ SubnetIds: [SUBNET] }))) as {
      Subnets: Array<{ VpcId: string; CidrBlock: string }>;
    };
    expect([theirs.Subnets[0]?.VpcId, theirs.Subnets[0]?.CidrBlock]).toEqual([VPC, "10.0.1.0/24"]);
  });

  it("is malformed when it answers about a subnet not asked for, or a range that is not one", async () => {
    const other = fake("DescribeSubnets", SUBNETS.replace(`<subnetId>${SUBNET}`, `<subnetId>${SUBNET2}`));
    expect(await rejection(other.client.describeSubnets({ ids: [SUBNET] }, null))).toMatchObject({ kind: "malformed" });
    const bad = fake("DescribeSubnets", SUBNETS.replace("10.0.1.0/24", "10.0.1.0/99"));
    expect(await rejection(bad.client.describeSubnets({ ids: [SUBNET] }, null))).toMatchObject({ kind: "malformed" });
  });
});

const LISTS = `<prefixListSet><item><prefixListId>${PL}</prefixListId><addressFamily>IPv4</addressFamily>
<state>create-complete</state><prefixListArn>arn:aws:ec2:eu-west-1:aws:prefix-list/${PL}</prefixListArn>
<prefixListName>${S3_LIST}</prefixListName><version>1</version><ownerId>AWS</ownerId><tagSet/></item></prefixListSet>`;

describe("DescribeManagedPrefixLists and GetManagedPrefixListEntries", () => {
  it("read the AWS-owned list's id, name and owner, and its entries, as the SDK does", async () => {
    const lists = fake("DescribeManagedPrefixLists", LISTS);
    const filters = [
      { name: "prefix-list-name", values: [S3_LIST] },
      { name: "owner-id", values: ["AWS"] },
    ] as const;
    expect((await lists.client.describeManagedPrefixLists({ filters }, null)).items).toEqual([
      { prefixListId: PL, prefixListName: S3_LIST, ownerId: "AWS", state: "create-complete", addressFamily: "IPv4" },
    ]);
    const theirs = (await sdkSend(ec2Sdk(lists.res), new DescribeManagedPrefixListsCommand({}))) as {
      PrefixLists: Array<{ OwnerId: string; PrefixListName: string }>;
    };
    expect([theirs.PrefixLists[0]?.OwnerId, theirs.PrefixLists[0]?.PrefixListName]).toEqual(["AWS", S3_LIST]);

    const entries = fake(
      "GetManagedPrefixListEntries",
      `<entrySet><item><cidr>52.218.0.0/17</cidr></item><item><cidr>3.5.64.0/21</cidr><description>s3</description></item></entrySet><nextToken>t2</nextToken>`,
    );
    expect(await entries.client.getManagedPrefixListEntries(PL, null)).toEqual({
      items: [
        { cidr: "52.218.0.0/17", description: null },
        { cidr: "3.5.64.0/21", description: "s3" },
      ],
      next: "t2",
    });
  });

  it("an entry that is not an IPv4 range, or an owner that is neither AWS nor an account, is malformed", async () => {
    const entries = fake("GetManagedPrefixListEntries", `<entrySet><item><cidr>0.0.0.0/0 </cidr></item></entrySet>`);
    expect(await rejection(entries.client.getManagedPrefixListEntries(PL, null))).toMatchObject({ kind: "malformed" });
    const lists = fake(
      "DescribeManagedPrefixLists",
      LISTS.replace("<ownerId>AWS</ownerId>", "<ownerId>aws </ownerId>"),
    );
    expect(await rejection(lists.client.describeManagedPrefixLists({}, null))).toMatchObject({ kind: "malformed" });
  });

  it("asks by a well-formed prefix list id, and refuses a wildcard filter value", async () => {
    const { client } = fake("GetManagedPrefixListEntries", "<entrySet/>");
    await expect(client.getManagedPrefixListEntries("pl-*", null)).rejects.toBeInstanceOf(ProtocolInputError);
    await expect(
      client.describeManagedPrefixLists({ filters: [{ name: "prefix-list-name", values: ["com.amazonaws.*"] }] }, null),
    ).rejects.toBeInstanceOf(ProtocolInputError);
  });
});

describe("the gate's filters belong to their own reads", () => {
  it("an interface is found by address only through DescribeNetworkInterfaces; owner and list name only on prefix lists", async () => {
    const { client } = fake("DescribeSubnets", "<subnetSet/>");
    const byAddress = [{ name: "addresses.private-ip-address", values: ["10.0.1.5"] }] as const;
    const byOwner = [{ name: "owner-id", values: ["AWS"] }] as const;
    await expect(client.describeSubnets({ filters: byAddress }, null)).rejects.toBeInstanceOf(ProtocolInputError);
    await expect(client.describeSubnets({ filters: byOwner }, null)).rejects.toBeInstanceOf(ProtocolInputError);
    await expect(client.describeNetworkInterfaces({ filters: byOwner }, null)).rejects.toBeInstanceOf(
      ProtocolInputError,
    );
    await expect(client.describeManagedPrefixLists({ filters: byAddress }, null)).rejects.toBeInstanceOf(
      ProtocolInputError,
    );
  });
});
