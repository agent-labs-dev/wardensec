import { afterEach, describe, expect, it } from "vitest";
import { guardDutyEndpointEni } from "../collectors/aws/__fixtures__/ec2.js";
import { EdgeChecksData, type EdgeChecksProperties } from "../install/custom-resources.js";
import {
  ACCOUNT,
  CLUSTER_SG,
  checkContext,
  DELEGATION,
  dnsEnvFor,
  EDGE_STACK,
  type EstateZone,
  estateAws,
  type FakeClock,
  fakeClock,
  PARENT_ZONE_ID,
  PRIVATE_A,
  PRIVATE_B,
  PRODUCT_ZONE,
  PRODUCT_ZONE_ID,
  PUBLIC_A,
  parentWorld,
  REGION,
} from "./__fixtures__/aws.js";
import { type FakeDnsServer, type FakeTable, rr, splitWorld, startFakeDns } from "./__fixtures__/dns-server.js";
import { DELEGATION_POLL_MS, DELEGATION_WINDOW_MS, edgeChecks } from "./edge-checks.js";
import { Refusal } from "./respond.js";

const servers: FakeDnsServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

const PROPS: EdgeChecksProperties = {
  ServiceToken: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-edge-helper`,
  ConsoleHostname: "console.wardensec.example.com",
  SigningHostname: "sign.wardensec.example.com",
  SigningHostnameChange: "",
  ZoneName: "wardensec.example.com",
  ZoneId: PRODUCT_ZONE_ID,
  WhereDnsLives: "elsewhere",
  VpcId: "vpc-0123456789abcdef0",
  ClusterName: "example-cluster",
  ClusterSecurityGroupId: CLUSTER_SG,
  EdgeSubnetCidrs: ["10.0.80.0/26", "10.0.80.64/26"],
  ResponderSubnetIds: [PRIVATE_A, PRIVATE_B],
  NatEgressCidrs: ["203.0.113.10/32"],
};

async function run(
  opts: {
    props?: Partial<EdgeChecksProperties>;
    old?: Record<string, unknown>;
    world?: { recursive: FakeTable; authoritative: FakeTable };
    zones?: EstateZone[];
    tweak?: (aws: ReturnType<typeof estateAws>) => void;
    clock?: FakeClock;
    functionName?: string;
  } = {},
) {
  const world = opts.world ?? parentWorld();
  const server = await startFakeDns({}, splitWorld(world.recursive, world.authoritative));
  servers.push(server);
  const aws = estateAws({ zones: opts.zones ?? [PRODUCT_ZONE] });
  opts.tweak?.(aws);
  const clock = opts.clock ?? fakeClock();
  const ctx = checkContext(aws, dnsEnvFor(server), {
    stackId: EDGE_STACK,
    functionName: opts.functionName ?? "wardensec-edge-helper",
    clock,
  });
  return { aws, clock, server, result: edgeChecks(ctx, { ...PROPS, ...opts.props }, opts.old) };
}

async function refusal(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof Refusal) {
      expect(e.sentence.length).toBeLessThanOrEqual(400);
      return e.sentence;
    }
    throw e;
  }
  throw new Error("the check passed");
}

describe("EdgeChecks", () => {
  it("passes a delegated zone, reading the parent's referral, and returns the delegation set", async () => {
    const { aws, clock, server, result } = await run();
    const data = await result;
    expect(data).toEqual({ Checked: "true", ZoneNameServers: DELEGATION.join(",") });
    expect(EdgeChecksData.parse(data)).toEqual(data);
    expect(clock.sleeps).toEqual([]);
    expect(server.questions).toContainEqual({ name: "wardensec.example.com", type: "NS", recursive: false });
    for (const call of aws.calls) expect(call.action, call.action).toMatch(/^(List|Get|Describe)/);
  });

  it("counts a delegation in the answer section of an authoritative reply too", async () => {
    const world = parentWorld();
    world.authoritative["wardensec.example.com NS"] = {
      aa: true,
      answers: DELEGATION.map((ns) => rr("wardensec.example.com", "NS", ns)),
    };
    await expect((await run({ world })).result).resolves.toMatchObject({ Checked: "true" });
  });

  it("polls every 20 seconds for up to 10 minutes, then refuses NXDOMAIN at the parent", async () => {
    const { clock, result } = await run({ world: parentWorld({ delegation: null }) });
    const start = clock.now();
    expect(await refusal(result)).toBe(
      "console.wardensec.example.com cannot be validated yet: example.com's name servers answer NXDOMAIN for wardensec.example.com. Add the four NS records from wardensec-address → Outputs, wait two minutes, then choose Retry, or delete this stack and launch again from 4Continue.",
    );
    expect(DELEGATION_POLL_MS).toBe(20_000);
    expect(DELEGATION_WINDOW_MS).toBe(600_000);
    expect(clock.sleeps).toHaveLength(30);
    expect(new Set(clock.sleeps)).toEqual(new Set([20_000]));
    expect(clock.now() - start).toBe(600_000);
  });

  it("goes on as soon as the records appear", async () => {
    const world = parentWorld({ delegation: null });
    const clock = fakeClock(undefined, (count) => {
      if (count === 3) {
        world.authoritative["wardensec.example.com NS"] = {
          aa: false,
          authority: DELEGATION.map((ns) => rr("wardensec.example.com", "NS", ns)),
        };
      }
    });
    await expect((await run({ world, clock })).result).resolves.toMatchObject({ Checked: "true" });
    expect(clock.sleeps).toEqual([20_000, 20_000, 20_000]);
  });

  it("names the missing name servers of a partial delegation", async () => {
    const { result } = await run({ world: parentWorld({ delegation: DELEGATION.slice(0, 2) }) });
    expect(await refusal(result)).toBe(
      "Cloudflare answers for wardensec.example.com with 2 of the 4 name servers. Add the missing ones: ns-3.awsdns-03.com, ns-4.awsdns-04.net. Then choose Retry, or delete this stack and launch again from 4Continue.",
    );
  });

  it("refuses a delegation to other name servers", async () => {
    const { result } = await run({
      world: parentWorld({ delegation: ["ns1.elsewhere.example", "ns2.elsewhere.example"] }),
    });
    expect(await refusal(result)).toBe(
      "example.com's name servers delegate wardensec.example.com to ns1.elsewhere.example, ns2.elsewhere.example, not to this zone's name servers. Replace those NS records at Cloudflare with the four from wardensec-address → Outputs, then choose Retry, or delete this stack and launch again from 4Continue.",
    );
  });

  it("passes a zone Route 53 serves here, under its parent zone", async () => {
    const world = parentWorld({ delegation: null });
    world.recursive["example.com NS"] = { answers: DELEGATION.map((ns) => rr("example.com", "NS", ns)) };
    const { result } = await run({
      world,
      props: { WhereDnsLives: "route53-here", ZoneId: PARENT_ZONE_ID },
      zones: [{ Id: `/hostedzone/${PARENT_ZONE_ID}`, Name: "example.com.", nameServers: DELEGATION }],
    });
    await expect(result).resolves.toEqual({ Checked: "true", ZoneNameServers: DELEGATION.join(",") });
  });
});

describe("EdgeChecks refusals before any AWS call", () => {
  it("refuses a console under the signer", async () => {
    const { aws, result } = await run({ props: { SigningHostname: "wardensec.example.com" } });
    expect(await refusal(result)).toBe(
      "The console address cannot sit under the signing address: the console could then ask your passkeys to sign.",
    );
    expect(aws.calls).toEqual([]);
  });

  it("refuses addresses in different registrable domains", async () => {
    const { result } = await run({
      props: {
        ConsoleHostname: "x.example.co.uk",
        SigningHostname: "sign.x.other-example.co.uk",
        ZoneName: "example.co.uk",
      },
      functionName: "wardensec-wardensec-x-edge-helper",
    });
    expect(await refusal(result)).toMatch(
      /^Both addresses must share one registrable domain .*example\.co\.uk.*other-example\.co\.uk\.$/,
    );
  });

  it("refuses a changed signing address on Update unless the exact phrase is set", async () => {
    const old = { ...PROPS, SigningHostname: "sign.old.wardensec.example.com" };
    const refused = await run({ old });
    expect(await refusal(refused.result)).toBe(
      "The signing address would change from sign.old.wardensec.example.com. Every recorded decision is signed for that address and would stop applying for good. To do it anyway, set SigningHostnameChange to discard-every-decision.",
    );
    expect(refused.aws.calls).toEqual([]);
    await expect(
      (await run({ old, props: { SigningHostnameChange: "discard-every-decision" } })).result,
    ).resolves.toMatchObject({
      Checked: "true",
    });
    await expect((await run({ old: { ...PROPS } })).result).resolves.toMatchObject({ Checked: "true" });
  });
});

describe("EdgeChecks network and trail", () => {
  it("refuses an edge range that overlaps a subnet", async () => {
    const { result } = await run({ props: { EdgeSubnetCidrs: ["10.0.0.0/26", "10.0.80.64/26"] } });
    expect(await refusal(result)).toBe(
      `10.0.0.0/26 overlaps ${PRIVATE_A} (10.0.0.0/19). Relaunch wardensec-address to pick free ranges.`,
    );
  });

  it("refuses a security group the nodes do not carry", async () => {
    const { result } = await run({ props: { ClusterSecurityGroupId: "sg-0fffffffffffffff0" } });
    expect(await refusal(result)).toBe(
      "sg-0fffffffffffffff0 is not the security group on the Warden nodes' network interfaces (they carry sg-0123456789abcdef0). Relaunch wardensec-address and use its 4Continue link.",
    );
  });

  it("refuses NAT addresses that are not the responder subnets' way out", async () => {
    const { result } = await run({ props: { NatEgressCidrs: ["198.51.100.7/32"] } });
    expect(await refusal(result)).toBe(
      "NatEgressCidrs lists 198.51.100.7/32, but the setup page's subnets leave through 203.0.113.10/32. Relaunch wardensec-address and use its 4Continue link.",
    );
    const publicSubnet = await run({ props: { ResponderSubnetIds: [PUBLIC_A] } });
    expect(await refusal(publicSubnet.result)).toMatch(
      /^subnet-0bbbbbbbbbbbbbbb1 does not route 0\.0\.0\.0\/0 to a NAT gateway/,
    );
  });

  it("refuses without a logging trail in the Region", async () => {
    const none = await run({ tweak: (aws) => aws.set("cloudtrail:DescribeTrails", () => ({ trailList: [] })) });
    const sentence =
      "No CloudTrail trail is logging management events in eu-central-1. Warden's change alerts need one. Turn a trail on in CloudTrail → Trails, then choose Retry, or delete this stack and launch again from 4Continue.";
    expect(await refusal(none.result)).toBe(sentence);
    const stopped = await run({ tweak: (aws) => aws.set("cloudtrail:GetTrailStatus", () => ({ IsLogging: false })) });
    expect(await refusal(stopped.result)).toBe(sentence);
  });

  it("on Update, exempts its own console endpoint subnets and refuses anything but the load balancer in them", async () => {
    const own = (id: string, cidr: string, az: string) => ({
      SubnetId: id,
      CidrBlock: cidr,
      AvailabilityZoneId: az,
      Tags: [{ Key: "aws:cloudformation:stack-id", Value: EDGE_STACK }],
    });
    const subnets = (
      aws: ReturnType<typeof estateAws>,
      enis: { NetworkInterfaceId: string; Description: string }[],
    ) => {
      aws.set("ec2:DescribeSubnets", () => ({
        Subnets: [
          { SubnetId: PRIVATE_A, CidrBlock: "10.0.0.0/19", AvailabilityZoneId: "euc1-az1" },
          { SubnetId: PRIVATE_B, CidrBlock: "10.0.32.0/19", AvailabilityZoneId: "euc1-az2" },
          own("subnet-0edge00000000000a", "10.0.80.0/26", "euc1-az1"),
          own("subnet-0edge00000000000b", "10.0.80.64/26", "euc1-az2"),
        ],
      }));
      aws.set("ec2:DescribeNetworkInterfaces", () => ({ NetworkInterfaces: enis }));
    };
    const alb = {
      NetworkInterfaceId: "eni-0a1b2c3d4e5f60001",
      Description: "ELB app/wardensec-edge/0123456789abcdef",
    };
    await expect((await run({ old: { ...PROPS }, tweak: (aws) => subnets(aws, [alb]) })).result).resolves.toMatchObject(
      {
        Checked: "true",
      },
    );
    const intruder = { NetworkInterfaceId: "eni-0a1b2c3d4e5f60002", Description: "AWS Lambda VPC ENI-example" };
    const refused = await run({ old: { ...PROPS }, tweak: (aws) => subnets(aws, [alb, intruder]) });
    expect(await refusal(refused.result)).toBe(
      "A network interface described as a Lambda function's sits in a console endpoint subnet. It is eni-0a1b2c3d4e5f60002, not load balancer wardensec-edge. Remove it: nothing but the Warden load balancer and interface endpoints may sit in the console endpoint subnets.",
    );
  });

  it("on Update, lets an AWS-managed interface endpoint's interface stand beside the load balancer and names every other", async () => {
    const own = (id: string, cidr: string, az: string) => ({
      SubnetId: id,
      CidrBlock: cidr,
      AvailabilityZoneId: az,
      Tags: [{ Key: "aws:cloudformation:stack-id", Value: EDGE_STACK }],
    });
    const inSubnets = (enis: object[]) =>
      run({
        old: { ...PROPS },
        tweak: (aws) => {
          aws.set("ec2:DescribeSubnets", () => ({
            Subnets: [
              { SubnetId: PRIVATE_A, CidrBlock: "10.0.0.0/19", AvailabilityZoneId: "euc1-az1" },
              { SubnetId: PRIVATE_B, CidrBlock: "10.0.32.0/19", AvailabilityZoneId: "euc1-az2" },
              own("subnet-0edge00000000000a", "10.0.80.0/26", "euc1-az1"),
              own("subnet-0edge00000000000b", "10.0.80.64/26", "euc1-az2"),
            ],
          }));
          aws.set("ec2:DescribeNetworkInterfaces", () => ({ NetworkInterfaces: enis }));
        },
      });
    const alb = (id: string) => ({
      NetworkInterfaceId: id,
      Description: "ELB app/wardensec-edge/0123456789abcdef",
      InterfaceType: "interface",
      RequesterManaged: true,
    });
    const albs = [alb("eni-0a1b2c3d4e5f60001"), alb("eni-0a1b2c3d4e5f60003")];
    // GuardDuty's own endpoint, made by itself when its runtime monitoring is switched on.
    const guardDuty = guardDutyEndpointEni("eni-0a1b2c3d4e5f60004");
    await expect((await inSubnets([...albs, guardDuty])).result).resolves.toMatchObject({ Checked: "true" });
    const instance = {
      NetworkInterfaceId: "eni-0a1b2c3d4e5f60005",
      Description: "",
      InterfaceType: "interface",
      RequesterManaged: false,
      Attachment: { InstanceId: "i-0e0e0e0e0e0e0e0e1" },
    };
    expect(await refusal((await inSubnets([...albs, guardDuty, instance])).result)).toBe(
      "An EC2 instance's network interface (instance i-0e0e0e0e0e0e0e0e1) sits in a console endpoint subnet. It is eni-0a1b2c3d4e5f60005, not load balancer wardensec-edge. Remove it: nothing but the Warden load balancer and interface endpoints may sit in the console endpoint subnets.",
    );
    // GuardDuty's tag and an endpoint's description on an interface anyone can create prove nothing.
    const forged = guardDutyEndpointEni("eni-0a1b2c3d4e5f60006", {
      InterfaceType: "interface",
      RequesterManaged: false,
      Attachment: undefined,
    });
    // The endpoint type, managed by AWS, under another description: refused.
    const otherDescription = guardDutyEndpointEni("eni-0a1b2c3d4e5f60008", {
      Description: "Resource Gateway Interface rgw-0d0d0d0d0d0d0d0d0",
    });
    expect(await refusal((await inSubnets([...albs, otherDescription])).result)).toContain(
      "A VPC endpoint's network interface sits in a console endpoint subnet. It is eni-0a1b2c3d4e5f60008,",
    );
    // The endpoint type on an interface AWS does not manage is not a shape AWS makes: refused too.
    const unmanaged = guardDutyEndpointEni("eni-0a1b2c3d4e5f60007", { RequesterManaged: false });
    expect(await refusal((await inSubnets([...albs, unmanaged])).result)).toContain(
      "It is eni-0a1b2c3d4e5f60007, not load balancer wardensec-edge.",
    );
    expect(await refusal((await inSubnets([...albs, forged])).result)).toBe(
      "A network interface described as a VPC endpoint's sits in a console endpoint subnet. It is eni-0a1b2c3d4e5f60006, not load balancer wardensec-edge. Remove it: nothing but the Warden load balancer and interface endpoints may sit in the console endpoint subnets.",
    );
  });

  it("reads every page of the interfaces in its console endpoint subnets: an intruder on the second page is refused", async () => {
    const own = (id: string, cidr: string, az: string) => ({
      SubnetId: id,
      CidrBlock: cidr,
      AvailabilityZoneId: az,
      Tags: [{ Key: "aws:cloudformation:stack-id", Value: EDGE_STACK }],
    });
    const alb = {
      NetworkInterfaceId: "eni-0a1b2c3d4e5f60001",
      Description: "ELB app/wardensec-edge/0123456789abcdef",
    };
    const intruder = { NetworkInterfaceId: "eni-0a1b2c3d4e5f60002", Description: "AWS Lambda VPC ENI-example" };
    const refused = await run({
      old: { ...PROPS },
      tweak: (aws) => {
        aws.set("ec2:DescribeSubnets", () => ({
          Subnets: [
            { SubnetId: PRIVATE_A, CidrBlock: "10.0.0.0/19", AvailabilityZoneId: "euc1-az1" },
            { SubnetId: PRIVATE_B, CidrBlock: "10.0.32.0/19", AvailabilityZoneId: "euc1-az2" },
            own("subnet-0edge00000000000a", "10.0.80.0/26", "euc1-az1"),
            own("subnet-0edge00000000000b", "10.0.80.64/26", "euc1-az2"),
          ],
        }));
        aws.set("ec2:DescribeNetworkInterfaces", (input: Record<string, unknown>) =>
          input.NextToken === undefined
            ? { NetworkInterfaces: [alb], NextToken: "page-2" }
            : { NetworkInterfaces: [intruder] },
        );
      },
    });
    expect(await refusal(refused.result)).toContain("It is eni-0a1b2c3d4e5f60002, not load balancer wardensec-edge.");
  });

  it("refuses a zone id that belongs to another name", async () => {
    const { result } = await run({
      props: { ZoneId: PARENT_ZONE_ID },
      zones: [PRODUCT_ZONE, { Id: `/hostedzone/${PARENT_ZONE_ID}`, Name: "example.com.", nameServers: DELEGATION }],
    });
    expect(await refusal(result)).toBe(
      "ZoneId Z0EXAMPLECOM00000001 is the Route 53 zone for example.com, not for wardensec.example.com. Relaunch wardensec-address and use its 4Continue link.",
    );
  });
});
