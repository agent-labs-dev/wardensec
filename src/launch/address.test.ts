import { afterEach, describe, expect, it } from "vitest";
import { AddressCheckData, type AddressCheckProperties } from "../install/custom-resources.js";
import {
  ACCOUNT,
  awsFails,
  CONTROLLER_ROLE,
  CONTROLLER_SA,
  checkContext,
  DELEGATION,
  dnsEnvFor,
  type EstateOptions,
  estateAws,
  irsaTrust,
  NAT,
  PARENT_ZONE_ID,
  POD_IDENTITY_TRUST,
  PRIVATE_A,
  PRIVATE_B,
  PRODUCT_ZONE,
  PRODUCT_ZONE_ID,
  parentWorld,
  REGION,
} from "./__fixtures__/aws.js";
import { type FakeDnsServer, type FakeTable, rr, splitWorld, startFakeDns } from "./__fixtures__/dns-server.js";
import { addressCheck, keptZoneWords, providerName } from "./address.js";
import { Refusal } from "./respond.js";

const servers: FakeDnsServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

const PROPS: AddressCheckProperties = {
  ServiceToken: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-address`,
  ClusterName: "example-cluster",
  WhereDnsLives: "elsewhere",
  ZoneName: "wardensec.example.com",
};

async function run(
  opts: {
    props?: Partial<AddressCheckProperties>;
    estate?: EstateOptions;
    world?: { recursive: FakeTable; authoritative: FakeTable };
    functionName?: string;
    ownZoneId?: string;
    tweak?: (aws: ReturnType<typeof estateAws>) => void;
  } = {},
) {
  const world = opts.world ?? parentWorld({ delegation: null });
  const server = await startFakeDns({}, splitWorld(world.recursive, world.authoritative));
  servers.push(server);
  const aws = estateAws({ zones: [], ...opts.estate });
  opts.tweak?.(aws);
  const ctx = checkContext(aws, dnsEnvFor(server), { functionName: opts.functionName });
  if (opts.ownZoneId) ctx.ownZoneId = () => Promise.resolve(opts.ownZoneId ?? null);
  return { aws, result: addressCheck(ctx, { ...PROPS, ...opts.props }) };
}

async function refusal(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof Refusal) {
      expect(e.sentence.length).toBeLessThanOrEqual(400);
      expect(e.sentence).toMatch(/^\S.*[.]$/);
      return e.sentence;
    }
    throw e;
  }
  throw new Error("the check passed");
}

describe("AddressCheck, a domain served elsewhere", () => {
  it("discovers everything Launch 2 needs, reading only", async () => {
    const { aws, result } = await run();
    const data = await result;
    expect(data).toEqual({
      VpcId: "vpc-0123456789abcdef0",
      ClusterSecurityGroupId: "sg-0123456789abcdef0",
      ResponderSubnetIds: `${PRIVATE_A},${PRIVATE_B}`,
      NatEgressCidrs: "203.0.113.10/32",
      InternetGatewayId: "igw-0123456789abcdef0",
      EdgeSubnetCidrs: "10.0.80.0/26,10.0.80.64/26",
      EdgeAvailabilityZones: "euc1-az1,euc1-az2",
      ControllerRoleArn: CONTROLLER_ROLE,
      ControllerServiceAccount: CONTROLLER_SA,
      PagerTopicArn: "",
      ExistingZoneId: "",
    });
    expect(AddressCheckData.parse(data)).toEqual(data);
    expect(Buffer.byteLength(JSON.stringify(data))).toBeLessThanOrEqual(4096);
    for (const call of aws.calls) expect(call.action, call.action).toMatch(/^(List|Get|Describe)/);
    expect(aws.calls.find((c) => c.action === "DescribeNatGateways")?.input).toEqual({ NatGatewayIds: [NAT] });
  });

  it("reads occupancy through Route 53 when the delegated child zone already exists in this account", async () => {
    const world = parentWorld({ delegation: [...DELEGATION] });
    const { aws, result } = await run({ world, estate: { zones: [PRODUCT_ZONE] }, ownZoneId: PRODUCT_ZONE_ID });
    await result;
    expect(
      servers.flatMap((s) => s.questions).filter((q) => q.name.startsWith("console.") || q.name.startsWith("sign.")),
    ).toEqual([]);
    expect(aws.calls.filter((c) => c.action === "ListResourceRecordSets").map((c) => c.input.StartRecordName)).toEqual([
      "console.wardensec.example.com",
      "sign.wardensec.example.com",
    ]);
  });

  it("finds the pager topic when the hub has one", async () => {
    const pager = `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`;
    const { result } = await run({ estate: { topics: [`arn:aws:sns:${REGION}:${ACCOUNT}:other`, pager] } });
    expect((await result).PagerTopicArn).toBe(pager);
  });

  it("refuses a name that already has a record at the provider", async () => {
    const world = parentWorld({ delegation: null });
    world.authoritative["wardensec.example.com A"] = { answers: [rr("wardensec.example.com", "A", "192.0.2.1")] };
    const { result } = await run({ world });
    expect(await refusal(result)).toBe(
      "wardensec.example.com already has an A record at Cloudflare. NS records cannot sit next to it. Remove that record, or choose another name, then delete this stack and launch again.",
    );
  });

  // The edge act writes a CAA set at each of Warden's own names, so the CA reads those and never the parent's: a parent
  // that names another CA is no reason to stop, and is never asked about.
  it("passes a parent whose CAA record names another CA, and asks no resolver for CAA", async () => {
    const world = parentWorld({ delegation: null });
    world.recursive["example.com CAA"] = { answers: [rr("example.com", "CAA", '0 issue "letsencrypt.org"')] };
    await expect((await run({ world })).result).resolves.toMatchObject({ ExistingZoneId: "" });
    const asked = servers.flatMap((s) => s.questions);
    expect(asked.some((q) => q.type === "A" && q.name === "console.wardensec.example.com")).toBe(true);
    expect(asked.some((q) => q.type === "NS")).toBe(true);
    expect(asked.filter((q) => q.type === "CAA")).toEqual([]);
  });

  it("refuses when the name is already delegated or already has a zone here", async () => {
    const delegated = parentWorld({ delegation: ["ns1.elsewhere.example", "ns2.elsewhere.example"] });
    expect(await refusal((await run({ world: delegated })).result)).toMatch(
      /^wardensec\.example\.com is already delegated by example\.com to ns1\.elsewhere\.example, ns2\.elsewhere\.example\. Remove those NS records at Cloudflare/,
    );
    const { result } = await run({ estate: { zones: [PRODUCT_ZONE] } });
    expect(await refusal(result)).toBe(
      `A public Route 53 zone for wardensec.example.com already exists in this account (Z0PRODUCTZONE0000001); Warden can use it. If public DNS does not delegate to it yet, add its four NS records (ns-1.awsdns-01.org, ns-2.awsdns-02.co.uk, ns-3.awsdns-03.com, ns-4.awsdns-04.net) at Cloudflare, which serves example.com. Launch again choosing route53-here.`,
    );
  });

  it("takes the zone this install's address stack made, and the delegation to exactly its name servers, as its own", async () => {
    const delegated = parentWorld({ delegation: DELEGATION });
    const server = await startFakeDns({}, splitWorld(delegated.recursive, delegated.authoritative));
    servers.push(server);
    const ctxFor = (zoneId: string | null) => ({
      ...checkContext(estateAws({ zones: [PRODUCT_ZONE] }), dnsEnvFor(server)),
      ownZoneId: () => Promise.resolve(zoneId),
    });
    await expect(addressCheck(ctxFor(PRODUCT_ZONE_ID), PROPS)).resolves.toMatchObject({ ExistingZoneId: "" });
    // Not its zone: the same words as before. Its zone, delegated somewhere else: the delegation is the stranger's.
    expect(await refusal(addressCheck(ctxFor("Z0SOMEOTHERZONE00001"), PROPS))).toContain(
      "already exists in this account",
    );
    const moved = parentWorld({ delegation: ["ns1.elsewhere.example", "ns2.elsewhere.example"] });
    const other = await startFakeDns({}, splitWorld(moved.recursive, moved.authoritative));
    servers.push(other);
    const ctx = { ...ctxFor(PRODUCT_ZONE_ID), dns: dnsEnvFor(other) };
    expect(await refusal(addressCheck(ctx, PROPS))).toContain(
      "is already delegated by example.com to ns1.elsewhere.example",
    );
  });

  it("points a domain Route 53 already serves here at route53-here", async () => {
    const world = parentWorld({ delegation: null });
    world.recursive["example.com NS"] = { answers: DELEGATION.map((ns) => rr("example.com", "NS", ns)) };
    const { result } = await run({
      world,
      estate: { zones: [{ Id: `/hostedzone/${PARENT_ZONE_ID}`, Name: "example.com.", nameServers: DELEGATION }] },
    });
    expect(await refusal(result)).toBe(
      "example.com is served by Route 53 in this account, so Warden can add its records itself. Delete this stack and launch again choosing route53-here.",
    );
  });
});

describe("AddressCheck, a domain Route 53 serves here", () => {
  const PARENT = { Id: `/hostedzone/${PARENT_ZONE_ID}`, Name: "example.com.", nameServers: DELEGATION };

  it("under a parent zone: uses that zone and creates none", async () => {
    const world = parentWorld({ delegation: null });
    world.recursive["example.com NS"] = { answers: DELEGATION.map((ns) => rr("example.com", "NS", ns)) };
    const { aws, result } = await run({ world, props: { WhereDnsLives: "route53-here" }, estate: { zones: [PARENT] } });
    expect((await result).ExistingZoneId).toBe(PARENT_ZONE_ID);
    expect(
      servers.flatMap((s) => s.questions).filter((q) => q.name.startsWith("console.") || q.name.startsWith("sign.")),
    ).toEqual([]);
    expect(aws.calls.filter((c) => c.service === "route53").map((c) => c.action)).toEqual([
      "ListHostedZones",
      "ListResourceRecordSets",
      "GetHostedZone",
      "ListResourceRecordSets",
      "ListResourceRecordSets",
    ]);
  });

  it("refuses a stale zone served elsewhere and lists the zones that work", async () => {
    const other = ["ns-9.awsdns-09.org", "ns-10.awsdns-10.co.uk", "ns-11.awsdns-11.com", "ns-12.awsdns-12.net"];
    const world = parentWorld({ delegation: null });
    world.recursive["working.example.net NS"] = { answers: other.map((ns) => rr("working.example.net", "NS", ns)) };
    const { result } = await run({
      world,
      props: { WhereDnsLives: "route53-here" },
      estate: {
        zones: [PARENT, { Id: "/hostedzone/Z0WORKING0000000001", Name: "working.example.net.", nameServers: other }],
      },
    });
    expect(await refusal(result)).toBe(
      "example.com has a Route 53 zone here, but public DNS asks Cloudflare for it, so a certificate would never validate. Names that work in this account today: working.example.net.",
    );
  });

  it("refuses a domain Route 53 does not serve here", async () => {
    const { result } = await run({ props: { WhereDnsLives: "route53-here" } });
    expect(await refusal(result)).toBe(
      "example.com is not served by Route 53 in this account (its name servers are ada.ns.cloudflare.com and bob.ns.cloudflare.com). Choose 'Another provider'.",
    );
  });

  it("refuses an address that already has a record in the zone", async () => {
    const world = parentWorld({ delegation: null });
    world.recursive["example.com NS"] = { answers: DELEGATION.map((ns) => rr("example.com", "NS", ns)) };
    const { result } = await run({
      world,
      props: { WhereDnsLives: "route53-here" },
      estate: { zones: [PARENT] },
      tweak: (aws) =>
        aws.set("route53:ListResourceRecordSets", () => ({
          ResourceRecordSets: [{ Name: "console.wardensec.example.com.", Type: "CNAME" }],
        })),
    });
    expect(await refusal(result)).toBe(
      "console.wardensec.example.com already has a CNAME record in Route 53 zone example.com. Remove it, or choose another zone name, then delete this stack and launch again.",
    );
  });
});

describe("AddressCheck names and cluster", () => {
  it("refuses a missing cluster with the Region to check", async () => {
    const { result } = await run({
      tweak: (aws) => aws.set("eks:DescribeCluster", () => awsFails("ResourceNotFoundException", 404)),
    });
    expect(await refusal(result)).toBe(
      "Cluster example-cluster was not found in eu-central-1. Check the name at EKS → Clusters and the Region at the top right of the AWS console.",
    );
  });

  it.each([
    [{ ZoneName: "" }, /^ZoneName is empty\./],
    [{ ZoneName: "Wardensec.Example.com" }, /is not a lower-case DNS name/],
    [{ ZoneName: "co.uk" }, /co\.uk is a public suffix/],
  ] as const)("refuses %j before touching DNS or the cluster", async (props, pattern) => {
    const { aws, result } = await run({ props, functionName: "wardensec-address" });
    expect(await refusal(result)).toMatch(pattern);
    expect(aws.calls).toEqual([]);
  });

  // One install per estate: the helper's name is fixed, and a renamed one means the stack was not launched from
  // this release's template.
  it("refuses a launch helper that does not carry the fixed name", async () => {
    const { aws, result } = await run({ functionName: "wardensec-wardensec-dev-address" });
    expect(await refusal(result)).toBe(
      "The launch helper runs as wardensec-wardensec-dev-address, not wardensec-address. Launch the stack from this release's template without renaming its resources.",
    );
    expect(aws.calls).toEqual([]);
  });
});

describe("the controller's ServiceAccount", () => {
  it("comes from a Pod Identity association when no IRSA trust names it", async () => {
    const role = `arn:aws:iam::${ACCOUNT}:role/example-load-balancer-controller`;
    const { result } = await run({
      estate: {
        roles: [
          { RoleName: "example-load-balancer-controller", Arn: role, AssumeRolePolicyDocument: POD_IDENTITY_TRUST },
          {
            RoleName: "unrelated",
            Arn: `arn:aws:iam::${ACCOUNT}:role/unrelated`,
            AssumeRolePolicyDocument: POD_IDENTITY_TRUST,
          },
        ],
        podIdentity: [
          { namespace: "kube-system", serviceAccount: "aws-load-balancer-controller" },
          { namespace: "wardensec", serviceAccount: "wardensec" },
        ],
      },
    });
    expect(await result).toMatchObject({ ControllerServiceAccount: CONTROLLER_SA, ControllerRoleArn: role });
  });

  it("refuses, naming ControllerServiceAccount, when neither source is conclusive", async () => {
    const none = await run({ estate: { roles: [], podIdentity: [] } });
    expect(await refusal(none.result)).toBe(
      "Warden could not tell which ServiceAccount runs the AWS Load Balancer Controller on example-cluster (ControllerServiceAccount): no IAM role trusts one through the cluster's OIDC provider and no Pod Identity association names one. Install the controller with IRSA or Pod Identity, then launch again.",
    );
    const two = await run({
      estate: {
        roles: [
          { RoleName: "a", Arn: `arn:aws:iam::${ACCOUNT}:role/a`, AssumeRolePolicyDocument: irsaTrust(CONTROLLER_SA) },
          {
            RoleName: "b",
            Arn: `arn:aws:iam::${ACCOUNT}:role/b`,
            AssumeRolePolicyDocument: irsaTrust("system:serviceaccount:ops:lb-controller"),
          },
        ],
      },
    });
    expect(await refusal(two.result)).toMatch(/\(ControllerServiceAccount\): it found more than one/);
  });
});

describe("keptZoneWords", () => {
  const k = { zone: "wardensec.proof.example-sandbox-a.click", id: "Z0KEPTZONE00000001A", site: "example.com" };
  it("says the zone is in this account, names the parent's Route 53 as another account's, and gives setup's command", () => {
    const words = keptZoneWords({ ...k, provider: "Route 53", setup: true });
    expect(
      keptZoneWords({ ...k, site: "example-sandbox-a.click", provider: "Route 53", setup: true }).length,
    ).toBeLessThan(400);
    expect(words).toContain("already exists in this account (Z0KEPTZONE00000001A)");
    expect(words).toContain("in example.com's Route 53 zone, in the account that holds it");
    expect(words).not.toContain("at Route 53");
    expect(words).toMatch(
      /Run `warden setup answers --expert --where-dns-lives route53-here`, then `warden setup go`\.$/,
    );
  });
  it("names another provider by its name, and the launch helper's own next step", () => {
    const words = keptZoneWords({ ...k, provider: "Cloudflare", setup: false });
    expect(words).toContain("at Cloudflare, which serves example.com");
    expect(words).toMatch(/Launch again choosing route53-here\.$/);
    expect(keptZoneWords({ ...k, setup: true })).toContain("records where example.com is served.");
    // The name servers are said when the words stay under the limit, and dropped when they would not.
    const ns = ["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk", "ns-3.awsdns-03.com", "ns-4.awsdns-04.net"];
    expect(keptZoneWords({ ...k, nameServers: ns, setup: false })).toContain(`records (${ns.join(", ")}) where`);
    const long = keptZoneWords({
      ...k,
      provider: "Route 53",
      site: "example-sandbox-a.click",
      nameServers: ns,
      setup: true,
    });
    expect(long.length).toBeLessThanOrEqual(400);
  });
});

describe("providerName", () => {
  it("names Cloudflare and Route 53, and lists anything else", () => {
    expect(providerName(["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"])).toBe("Cloudflare");
    expect(providerName(DELEGATION)).toBe("Route 53");
    expect(providerName(["ns1.example.net", "ns2.example.net", "ns3.example.net"])).toBe(
      "the name servers ns1.example.net and ns2.example.net",
    );
  });
});
