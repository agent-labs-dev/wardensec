import { afterEach, describe, expect, it, vi } from "vitest";
import * as endpoint from "../install/console-alias.js";
import {
  ACCOUNT,
  awsFails,
  DELEGATION,
  dnsEnvFor,
  estateAws,
  PARENT_ZONE_ID,
  PRODUCT_ZONE,
  PRODUCT_ZONE_ID,
  REGION,
  VPC,
} from "../launch/__fixtures__/aws.js";
import { type FakeDnsServer, startFakeDns } from "../launch/__fixtures__/dns-server.js";
import { changedAliasFields } from "./__fixtures__/alias-changes.js";
import { addressReader } from "./address.js";

// A08 and A10 read four independent things: the zone that serves the name (Route 53 alone), the cluster's network, the
// load balancer controller and the hub's pager topic. One of them failing says which call failed and why, and leaves
// the other three read.

const servers: FakeDnsServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

async function blind() {
  const server = await startFakeDns({}, () => ({ drop: true }));
  servers.push(server);
  return dnsEnvFor(server);
}

const INSTALL = "abcd2345";
const PARENT = { Id: `/hostedzone/${PARENT_ZONE_ID}`, Name: "example.com.", nameServers: DELEGATION };
const Q = { zone: "wardensec.example.com", whereDnsLives: "route53-here", cluster: "example-cluster" } as const;

async function facts(
  aws: ReturnType<typeof estateAws>,
  q: Parameters<ReturnType<typeof addressReader>["facts"]>[0] = Q,
) {
  const reader = addressReader({
    aws: aws.aws,
    region: REGION,
    account: ACCOUNT,
    installId: INSTALL,
    dns: await blind(),
  });
  const read = await reader.facts(q);
  if (!read.ok) throw new Error(`the whole read refused: ${read.why}`);
  return read.value;
}

describe("ExistingZoneId is Route 53's answer alone", () => {
  it("reads ListHostedZonesByName and ListResourceRecordSets to resolve the closest public zone cut", async () => {
    const aws = estateAws({ zones: [PARENT] });
    const f = await facts(aws);
    expect(f.ExistingZoneId).toBe(PARENT_ZONE_ID);
    expect(f.zoneName).toBe("example.com");
    expect(f.dnsUnread).toContain("this machine cannot read public DNS");
    expect(f.failed ?? {}).toEqual({});
    const asked = aws.calls.filter((c) => c.service === "route53").map((c) => c.action);
    expect(asked).toContain("ListHostedZonesByName");
    expect(asked).toContain("ListResourceRecordSets");
  });

  it("prefers the zone that is named exactly like the answer over its parent", async () => {
    const f = await facts(estateAws({ zones: [PARENT, PRODUCT_ZONE] }));
    expect(f.ExistingZoneId).toBe(PRODUCT_ZONE_ID);
    expect(f.zoneName).toBe("wardensec.example.com");
  });

  it("is empty only when the domain is served elsewhere", async () => {
    const f = await facts(estateAws({ zones: [PARENT] }), { ...Q, whereDnsLives: "elsewhere" });
    expect(f.ExistingZoneId).toBe("");
    expect(f.failed ?? {}).toEqual({});
  });

  it("is not voided by a public DNS read that failed: the other reads are made too", async () => {
    const f = await facts(estateAws({ zones: [PARENT] }));
    expect(f.dnsUnread).not.toBeNull();
    expect(f.VpcId).toBe(VPC);
    expect(f.ControllerServiceAccount).toBe("system:serviceaccount:kube-system:aws-load-balancer-controller");
  });
});

describe("a read that fails names its call and its error, and voids only its own values", () => {
  it("route53:ListHostedZonesByName denied: the zone is unread, the network, the controller and the topic are read", async () => {
    const aws = estateAws({ zones: [PARENT] });
    aws.set("route53:ListHostedZonesByName", () => awsFails("AccessDenied", 403));
    const f = await facts(aws);
    expect(f.failed?.zone).toContain("route53:ListHostedZonesByName");
    expect(f.failed?.zone).toContain("AccessDenied");
    expect(f.failed?.zone).not.toContain("a read failed");
    expect(Object.keys(f.failed ?? {})).toEqual(["zone"]);
    expect(f.ExistingZoneId).toBe("");
    expect(f.VpcId).toBe(VPC);
    expect(f.ControllerRoleArn).not.toBe("");
  });

  it("iam:ListRoles denied: only the controller is unread", async () => {
    const aws = estateAws({ zones: [PARENT] });
    aws.set("iam:ListRoles", () => awsFails("AccessDenied", 403));
    const f = await facts(aws);
    expect(Object.keys(f.failed ?? {})).toEqual(["controller"]);
    expect(f.failed?.controller).toContain("iam:ListRoles");
    expect(f.failed?.controller).toContain("AccessDenied");
    expect(f.ExistingZoneId).toBe(PARENT_ZONE_ID);
    expect(f.VpcId).toBe(VPC);
  });

  it("ec2:DescribeSubnets denied: only the network is unread", async () => {
    const aws = estateAws({ zones: [PARENT] });
    aws.set("ec2:DescribeSubnets", () => awsFails("UnauthorizedOperation", 403));
    const f = await facts(aws);
    expect(Object.keys(f.failed ?? {})).toEqual(["network"]);
    expect(f.failed?.network).toContain("ec2:DescribeSubnets");
    expect(f.failed?.network).toContain("UnauthorizedOperation");
    expect(f.ExistingZoneId).toBe(PARENT_ZONE_ID);
    expect(f.ControllerRoleArn).not.toBe("");
  });

  it("eks:DescribeCluster denied: the network and the controller, which both start there, are unread; the zone and the topic are not", async () => {
    const aws = estateAws({ zones: [PARENT] });
    aws.set("eks:DescribeCluster", () => awsFails("AccessDeniedException", 403));
    const f = await facts(aws);
    expect(Object.keys(f.failed ?? {}).sort()).toEqual(["controller", "network"]);
    expect(f.failed?.network).toContain("eks:DescribeCluster");
    expect(f.failed?.controller).toContain("eks:DescribeCluster");
    expect(f.ExistingZoneId).toBe(PARENT_ZONE_ID);
  });

  it("sns:ListTopics denied: only the pager topic is unread", async () => {
    const aws = estateAws({ zones: [PARENT] });
    aws.set("sns:ListTopics", () => awsFails("AuthorizationError", 403));
    const f = await facts(aws);
    expect(Object.keys(f.failed ?? {})).toEqual(["pager"]);
    expect(f.failed?.pager).toContain("sns:ListTopics");
    expect(f.VpcId).toBe(VPC);
  });

  it("an error that is not an AWS answer is named by its kind, code and message, never 'a read failed'", async () => {
    const aws = estateAws({ zones: [PARENT] });
    aws.set("ec2:DescribeVpcs", () => {
      throw Object.assign(new Error("Access to this API has been restricted"), { code: "ERR_ACCESS_DENIED" });
    });
    const f = await facts(aws);
    expect(f.failed?.network).toContain("Error");
    expect(f.failed?.network).toContain("ERR_ACCESS_DENIED");
    expect(f.failed?.network).toContain("Access to this API has been restricted");
    expect(f.failed?.network).not.toContain("a read failed");
  });

  it("A09's delegation read names a plain error the same way", async () => {
    const aws = estateAws({ zones: [PARENT] });
    aws.set("route53:GetHostedZone", () => {
      throw Object.assign(new Error("socket hang up"), { code: "ECONNRESET" });
    });
    const reader = addressReader({
      aws: aws.aws,
      region: REGION,
      account: ACCOUNT,
      installId: INSTALL,
      dns: await blind(),
    });
    const read = await reader.delegation({ zone: Q.zone, whereDnsLives: "route53-here", zoneId: PARENT_ZONE_ID });
    expect(read.ok).toBe(false);
    if (read.ok) return;
    expect(read.why).toContain("ECONNRESET");
    expect(read.why).toContain("socket hang up");
    expect(read.why).not.toContain("a read failed");
  });
});

// The console endpoint stack (A10) creates the two A records the name reader looks for. Planning that step again,
// on an install whose edge stack exists, meets its own records: they are the install's, not a stranger's.
describe("the name is free, or its records are this install's own", () => {
  const ALB_DNS = `wardensec-abcd2345-e1-1234567890.${REGION}.elb.amazonaws.com`;
  const ALB_ZONE = "Z215JYRZR1TBD5";
  const CONSOLE = "console.wardensec.example.com.";
  const SIGNER = "sign.wardensec.example.com.";

  const alias = (name: string, dns: string, zone = ALB_ZONE) => ({
    Name: name,
    Type: "A",
    AliasTarget: { HostedZoneId: zone, DNSName: dns, EvaluateTargetHealth: false },
  });

  // The zone holds what the edge stack made, and the stack (when it exists) holds its two names.
  function installed(
    o: { records?: unknown[]; stack?: boolean; status?: string; install?: string; stackStatus?: string } = {},
  ) {
    const aws = estateAws({ zones: [PARENT] });
    const records = o.records ?? [alias(CONSOLE, `${ALB_DNS}.`), alias(SIGNER, `${ALB_DNS}.`)];
    aws.set("route53:ListResourceRecordSets", (input) => ({
      ResourceRecordSets:
        input.StartRecordName === undefined
          ? records
          : (records as { Name: string }[]).filter((r) => r.Name === `${String(input.StartRecordName)}.`),
      IsTruncated: false,
    }));
    const id = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-edge/0b1c2d3e-1111-4222-8333-444455556666`;
    const arn = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/wardensec-abcd2345-e1/0123456789abcdef`;
    aws.set("cloudformation:DescribeStacks", () => ({
      Stacks:
        o.stack === false
          ? []
          : [
              {
                StackName: "wardensec-edge",
                StackId: id,
                CreationTime: new Date(),
                StackStatus: o.stackStatus ?? "CREATE_COMPLETE",
                Parameters: [
                  { ParameterKey: "InstallId", ParameterValue: o.install ?? INSTALL },
                  { ParameterKey: "ZoneId", ParameterValue: PARENT_ZONE_ID },
                ],
                Outputs: [{ OutputKey: "AlbArn", OutputValue: arn }],
              },
            ],
    }));
    aws.set("elasticloadbalancing:DescribeLoadBalancers", (input) => {
      expect(input.LoadBalancerArns).toEqual([arn]);
      return { LoadBalancers: [{ LoadBalancerArn: arn, DNSName: ALB_DNS, CanonicalHostedZoneId: ALB_ZONE }] };
    });
    // The stack's two address resources are read one by their logical ids; their physical ids are the record names.
    aws.set("cloudformation:DescribeStackResources", (input) => {
      if (o.stack === false || input.StackName !== id) awsFails("ValidationError", 400);
      const name = input.LogicalResourceId === "ConsoleAddress" ? CONSOLE : SIGNER;
      return {
        StackResources: [
          {
            ResourceType: "AWS::Route53::RecordSet",
            ResourceStatus: o.status ?? "UPDATE_COMPLETE",
            PhysicalResourceId: name.replace(/\.$/, ""),
          },
        ],
      };
    });
    return aws;
  }

  const readRefused = async (aws: ReturnType<typeof estateAws>) => {
    const reader = addressReader({
      aws: aws.aws,
      region: REGION,
      account: ACCOUNT,
      installId: INSTALL,
      dns: await blind(),
    });
    return reader.facts(Q);
  };
  const REFUSAL = (name: string) =>
    `${name} already has a A record in Route 53 zone example.com. Remove it, or choose another zone name, then delete this stack and launch again.`;

  it("accepts the console and signing records its own edge stack holds, aimed at its load balancer", async () => {
    const f = await facts(installed());
    expect(f.owned).toEqual([CONSOLE.slice(0, -1), SIGNER.slice(0, -1)]);
    expect(f.failed ?? {}).toEqual({});
    expect(f.ExistingZoneId).toBe(PARENT_ZONE_ID);
    expect(f.VpcId).toBe(VPC);
    expect(f.ControllerRoleArn).not.toBe("");
  });

  it("takes Route 53's spelling of the target (upper case, trailing dot)", async () => {
    const dns = `${ALB_DNS.toUpperCase()}.`;
    const f = await facts(installed({ records: [alias(CONSOLE, dns), alias(SIGNER, dns)] }));
    expect(f.failed ?? {}).toEqual({});
  });

  it("never claims another name", async () => {
    const f = await facts(installed({ records: [alias("elsewhere.example.com.", ALB_DNS)] }));
    expect(f.owned ?? []).toEqual([]);
  });
  it.each([
    ...changedAliasFields,
    { AliasTarget: { ...alias(CONSOLE, ALB_DNS).AliasTarget, EvaluateTargetHealth: true } },
    { AliasTarget: { ...alias(CONSOLE, ALB_DNS).AliasTarget, DNSName: `dualstack.${ALB_DNS}` } },
  ])("refuses every changed alias property %j", async (change) => {
    expect(await readRefused(installed({ records: [{ ...alias(CONSOLE, ALB_DNS), ...change }] }))).toMatchObject({
      ok: false,
      refused: true,
    });
  });
  it("uses the endpoint alias comparison for ownership", async () => {
    const match = vi.spyOn(endpoint, "matchesEndpointAlias").mockReturnValue(false);
    try {
      expect(await readRefused(installed())).toMatchObject({ ok: false, refused: true });
    } finally {
      match.mockRestore();
    }
  });
  it("refuses, in the same words, a record its stack holds that has been moved to any other target", async () => {
    const read = await readRefused(
      installed({
        records: [alias(CONSOLE, "someone-elses-1.eu-central-1.elb.amazonaws.com."), alias(SIGNER, ALB_DNS)],
      }),
    );
    expect(read).toEqual({ ok: false, why: REFUSAL("console.wardensec.example.com"), refused: true });
  });

  it("refuses a completed edge from another install and names a failed own stack", async () => {
    expect(await readRefused(installed({ install: "bbbb2222" }))).toMatchObject({ ok: false, refused: true });
    expect(await readRefused(installed({ stackStatus: "UPDATE_ROLLBACK_COMPLETE" }))).toMatchObject({
      ok: false,
      why: expect.stringContaining("UPDATE_ROLLBACK_COMPLETE"),
    });
  });

  it("refuses an alias with the right name in the wrong target zone", async () => {
    expect(await readRefused(installed({ records: [alias(CONSOLE, ALB_DNS, "ZOTHER")] }))).toMatchObject({
      ok: false,
      refused: true,
    });
  });

  it("refuses a CNAME at the name, and a name whose stack resource is deleted or failed", async () => {
    const cname = await readRefused(installed({ records: [{ Name: CONSOLE, Type: "CNAME" }, alias(SIGNER, ALB_DNS)] }));
    expect(cname).toEqual({ ok: false, why: expect.stringContaining("has a CNAME record"), refused: true });
    for (const status of ["DELETE_COMPLETE", "CREATE_FAILED", "DELETE_FAILED"]) {
      const read = await readRefused(installed({ status }));
      expect(read, status).toEqual({ ok: false, why: REFUSAL("console.wardensec.example.com"), refused: true });
    }
  });

  it("refuses a second record at the name even when one of them is the install's own", async () => {
    const read = await readRefused(
      installed({
        records: [
          alias(CONSOLE, ALB_DNS),
          {
            Name: CONSOLE,
            Type: "AAAA",
            AliasTarget: { HostedZoneId: "Z0X", DNSName: "x.example.net.", EvaluateTargetHealth: false },
          },
          alias(SIGNER, ALB_DNS),
        ],
      }),
    );
    expect(read.ok).toBe(false);
  });

  it("refuses when there is no edge stack to own the record (a first install, or a stack that never completed)", async () => {
    const read = await readRefused(installed({ stack: false }));
    expect(read).toEqual({ ok: false, why: REFUSAL("console.wardensec.example.com"), refused: true });
  });

  it("refuses, in the same words, when the stack cannot be read", async () => {
    const aws = installed();
    aws.set("cloudformation:DescribeStackResources", () => awsFails("AccessDenied", 403));
    expect(await readRefused(aws)).toEqual({ ok: false, why: REFUSAL("console.wardensec.example.com"), refused: true });
  });
});

describe("a domain served elsewhere: the zone its own address stack made is not a stranger's", () => {
  const E = { ...Q, whereDnsLives: "elsewhere" } as const;
  const stack = (where: string, zoneId: string) => ({
    Stacks: [
      {
        StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-address/0b1c2d3e-1111-4222-8333-444455556666`,
        StackName: "wardensec-address",
        StackStatus: "CREATE_COMPLETE",
        CreationTime: new Date("2026-10-31T17:00:00Z"),
        Parameters: [{ ParameterKey: "WhereDnsLives", ParameterValue: where }],
        Outputs: [{ OutputKey: "ZoneId", OutputValue: zoneId }],
      },
    ],
  });
  const readE = async (aws: ReturnType<typeof estateAws>) =>
    addressReader({ aws: aws.aws, region: REGION, account: ACCOUNT, installId: INSTALL, dns: await blind() }).facts(E);

  it("accepts the zone the address stack made for the name, and still creates none", async () => {
    const aws = estateAws({ zones: [PARENT, PRODUCT_ZONE] });
    aws.set("cloudformation:DescribeStacks", () => stack("elsewhere", PRODUCT_ZONE_ID));
    const f = await readE(aws);
    expect(f.ok).toBe(true);
    if (f.ok) expect(f.value.ExistingZoneId).toBe("");
  });

  it("refuses, in the same words, a zone for the name that is not that stack's", async () => {
    const withoutStack = estateAws({ zones: [PARENT, PRODUCT_ZONE] });
    const other = estateAws({ zones: [PARENT, PRODUCT_ZONE] });
    other.set("cloudformation:DescribeStacks", () => stack("elsewhere", "Z0SOMEOTHERZONE00001"));
    const named = estateAws({ zones: [PARENT, PRODUCT_ZONE] });
    named.set("cloudformation:DescribeStacks", () => stack("route53-here", PRODUCT_ZONE_ID));
    for (const aws of [withoutStack, other, named]) {
      const f = await readE(aws);
      expect(f).toEqual({
        ok: false,
        why: expect.stringContaining(
          `A public Route 53 zone for ${Q.zone} already exists in this account (${PRODUCT_ZONE_ID}`,
        ),
        refused: true,
      });
    }
  });
});
