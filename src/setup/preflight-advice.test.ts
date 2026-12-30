import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { readServedApis } from "../install/kube/prerequisites.js";
import type { SetupAws } from "./aws.js";
import { approvalPreflight, preflightScreen, readPreflight } from "./preflight.js";

// Two things about the customer's network that setup can see and that fail only after the approval: a private zone
// that hides the console's names, and private subnets too full for a node. Both advise; neither stops setup.

type Route = (input: Readonly<Record<string, unknown>>) => unknown;
const zone = (Id: string, Name: string, PrivateZone: boolean) => ({
  Id: `/hostedzone/${Id}`,
  Name,
  Config: { PrivateZone },
});
const PUBLIC = zone("ZPUBLIC", "example.com.", false);
const subnet = (n: number, free?: number) => ({
  SubnetId: `subnet-0000000${n}`,
  CidrBlock: `10.0.${n}.0/24`,
  AvailabilityZoneId: `euc1-az${n}`,
  ...(free === undefined ? {} : { AvailableIpAddressCount: free }),
});
const table = (n: number, route: object) => ({
  RouteTableId: `rtb-${n}`,
  Associations: [{ SubnetId: `subnet-0000000${n}` }],
  Routes: [{ DestinationCidrBlock: "0.0.0.0/0", ...route }],
});

interface Estate {
  zones?: object[];
  subnets?: object[] | Route;
  vpc?: string;
  tables?: object[];
  /** NodeSubnetIds of a standing cluster stack, or a refused read of it. */
  nodes?: string | "refused";
}

function estate(over: Estate = {}): SetupAws {
  const vpc = over.vpc ?? "10.0.0.0/16";
  const routes: Record<string, Route> = {
    "sts:GetCallerIdentity": () => ({ Account: "111122223333", Arn: "arn:aws:iam::111122223333:role/Admin" }),
    "cloudformation:DescribeStacks": ({ StackName }) => {
      if (StackName === "wardensec-cluster" && over.nodes === "refused")
        throw new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403);
      if (StackName === "wardensec-cluster" && over.nodes !== undefined)
        return {
          Stacks: [
            {
              StackName,
              StackStatus: "CREATE_COMPLETE",
              Parameters: [{ ParameterKey: "NodeSubnetIds", ParameterValue: over.nodes }],
            },
          ],
        };
      throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
    },
    "eks:DescribeCluster": () => ({
      cluster: {
        name: "prod",
        version: "1.32",
        accessConfig: { authenticationMode: "API" },
        resourcesVpcConfig: {
          endpointPrivateAccess: true,
          vpcId: "vpc-1",
          clusterSecurityGroupId: "sg-1",
          subnetIds: ["subnet-00000001", "subnet-00000002"],
        },
        logging: { clusterLogging: [{ types: ["audit"], enabled: true }] },
      },
    }),
    "ec2:DescribeVpcs": () => ({
      Vpcs: [
        {
          VpcId: "vpc-1",
          CidrBlock: vpc,
          CidrBlockAssociationSet: [{ CidrBlock: vpc, CidrBlockState: { State: "associated" } }],
        },
      ],
    }),
    "ec2:DescribeSubnets": (input) =>
      typeof over.subnets === "function"
        ? over.subnets(input)
        : { Subnets: over.subnets ?? [subnet(1, 200), subnet(2, 200)] },
    "ec2:DescribeRouteTables": () => ({
      RouteTables: over.tables ?? [table(1, { NatGatewayId: "nat-1" }), table(2, { NatGatewayId: "nat-1" })],
    }),
    "ec2:DescribeInternetGateways": () => ({ InternetGateways: [{ InternetGatewayId: "igw-1" }] }),
    "route53:ListHostedZones": () => ({ HostedZones: over.zones ?? [PUBLIC], IsTruncated: false }),
    "route53:ListResourceRecordSets": () => ({ ResourceRecordSets: [], IsTruncated: false }),
  };
  return {
    call: (service, action, input, output) => {
      const route = routes[`${service}:${action}`];
      if (route === undefined) return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
      try {
        return Promise.resolve(output.parse(route(input)));
      } catch (e) {
        return Promise.reject(e);
      }
    },
  };
}

const screenOf = async (over?: Estate, nodeSubnetIds?: string) =>
  preflightScreen(
    await readPreflight(estate(over), {
      region: "eu-central-1",
      cluster: "prod",
      zone: "warden.example.com",
      ...(nodeSubnetIds === undefined ? {} : { nodeSubnetIds }),
      controller: {
        serviceAccount: "aws-load-balancer-controller",
        roleArn: "arn:aws:iam::111122223333:role/controller",
      },
    }),
  );
const rowOf = async (id: string, over?: Estate, nodeSubnetIds?: string) =>
  (await screenOf(over, nodeSubnetIds)).rows.find((r) => r.id === id);

describe("a private zone that hides the console's names", () => {
  const BOTH = ["console.warden.example.com", "sign.warden.example.com"];
  // The last two are the names themselves, each shadowed on its own.
  it.each([
    ["example.com", BOTH],
    ["warden.example.com", BOTH],
    ["console.warden.example.com", BOTH.slice(0, 1)],
    ["sign.warden.example.com", BOTH.slice(1)],
  ])("is named with the names %s covers and no other", async (name, covered) => {
    const row = await rowOf("PRIVATE_ZONE_SHADOW", { zones: [PUBLIC, zone("ZPRIVATE", `${name}.`, true)] });
    expect(row?.status).toBe("posture");
    expect(row?.sentence).toContain(`${name} (ZPRIVATE) covers ${covered.join(" and ")}. `);
    for (const other of BOTH.filter((n) => !covered.includes(n))) expect(row?.sentence).not.toContain(other);
    // No record of the zone was read, so what it answers is checked before anything is added.
    expect(row?.sentence).toContain("may hide the console's public names");
    expect(row?.sentence).toContain("Their records were not read");
    expect(row?.sentence.indexOf("look up each covered name")).toBeLessThan(
      row?.sentence.indexOf("add an alias of that load balancer for that name to the zone that covers it") ?? -1,
    );
  });

  it("says which name each of two zones covers", async () => {
    const row = await rowOf("PRIVATE_ZONE_SHADOW", {
      zones: [PUBLIC, zone("ZC", `${BOTH[0]}.`, true), zone("ZS", `${BOTH[1]}.`, true)],
    });
    expect(row?.sentence).toContain(`${BOTH[0]} (ZC) covers ${BOTH[0]}; ${BOTH[1]} (ZS) covers ${BOTH[1]}.`);
  });

  it("is not claimed for a public zone, or a private one beside the names", async () => {
    const beside = ["other.test.", "den.example.com.", "arden.example.com.", "staging.example.com."];
    expect(await rowOf("PRIVATE_ZONE_SHADOW")).toBeUndefined();
    expect(
      await rowOf("PRIVATE_ZONE_SHADOW", { zones: [PUBLIC, ...beside.map((n, i) => zone(`ZP${i}`, n, true))] }),
    ).toBeUndefined();
  });
});

describe("the cluster's subnets", () => {
  it("are named when a private one has few free addresses", async () => {
    const row = await rowOf("SUBNET_ADDRESSES_LOW", { subnets: [subnet(1, 31), subnet(2, 32)] });
    expect(row?.status).toBe("posture");
    expect(row?.sentence).toContain("subnet-00000001 (31 free)");
    expect(row?.sentence).not.toContain("subnet-00000002");
  });

  it("are not named when no node of Warden's runs there, or EC2 gave no count", async () => {
    const tables = [table(1, { GatewayId: "igw-1" }), table(2, { NatGatewayId: "nat-1" })];
    expect(await rowOf("SUBNET_ADDRESSES_LOW", { subnets: [subnet(1, 3), subnet(2, 200)], tables })).toBeUndefined();
    expect(await rowOf("SUBNET_ADDRESSES_LOW", { subnets: [subnet(1), subnet(2)] })).toBeUndefined();
  });

  it.each(["stack", "typed"] as const)(
    "are the ones named for Warden's nodes when they are not the control plane's (%s)",
    async (from) => {
      const named = "subnet-00000003, subnet-00000004";
      const at = (subnets: object[]) =>
        rowOf(
          "SUBNET_ADDRESSES_LOW",
          { subnets, ...(from === "stack" ? { nodes: named } : {}) },
          from === "typed" ? named : undefined,
        );
      const row = await at([subnet(1, 5), subnet(2, 200), subnet(3, 5), subnet(4, 200)]);
      expect(row?.sentence).toContain("subnet-00000003 (5 free)");
      expect(row?.sentence).toContain("the private subnets named for it");
      // The control plane's own subnet is as full, and no node runs in it.
      expect(row?.sentence).not.toContain("subnet-00000001");
      expect(await at([subnet(1, 5), subnet(2, 200), subnet(3, 32), subnet(4, 32)])).toBeUndefined();
      const uncounted = await at([subnet(1, 200), subnet(2, 200), subnet(3, 200)]);
      expect(uncounted?.sentence).toContain("The free addresses of subnet-00000004");
      expect(uncounted?.sentence).toContain("were not read");
    },
  );

  it("say the nodes' own were not checked when the cluster stack could not be read", async () => {
    const row = await rowOf("SUBNET_ADDRESSES_LOW", { nodes: "refused" });
    expect(row?.status).toBe("posture");
    expect(row?.sentence).toContain("Stack wardensec-cluster was not read");
    expect(row?.sentence).toContain("were not checked");
  });

  it.each([
    [50, false, "go"],
    [50, true, "refused"],
    [2, "repeated", "refused"],
  ] as const)("are read to the end: %i pages, more after them: %s", async (pages, more, verdict) => {
    let read = 0;
    const screen = await screenOf({
      subnets: () => {
        read += 1;
        const last = read >= pages;
        return {
          Subnets: [
            { ...subnet(1, 200), SubnetId: `subnet-0000000${read % 10}`, AvailabilityZoneId: `euc1-az${read % 2}` },
          ],
          ...(last && more === false ? {} : { NextToken: more === "repeated" ? "same" : `page-${read}` }),
        };
      },
    });
    expect(read).toBe(pages);
    expect(screen.rows.some((r) => r.id === "EDGE_NETWORK")).toBe(verdict === "refused");
  });

  it("with no room left for the console's own, get the one block AWS lets this VPC add", async () => {
    const full = {
      vpc: "10.0.0.0/25",
      subnets: [
        { ...subnet(1, 50), CidrBlock: "10.0.0.0/26" },
        { ...subnet(2, 50), CidrBlock: "10.0.0.64/26" },
      ],
    };
    const row = await rowOf("EDGE_NETWORK", full);
    expect(row?.status).toBe("refuse");
    expect(row?.sentence).toContain(
      "Add a secondary CIDR block from 10.0.0.0/8 to the VPC, then run warden setup again.",
    );
    expect(row?.sentence).toContain("100.64.0.0/10 does not help");
  });
});

it("leaves an approval as it was when only this advice changes", async () => {
  const quiet = await screenOf();
  const advised = await screenOf({
    zones: [PUBLIC, zone("ZPRIVATE", "example.com.", true)],
    subnets: [subnet(1, 5), subnet(2, 200)],
  });
  const added = advised.rows.filter((r) => !quiet.rows.some((q) => q.id === r.id)).map((r) => r.id);
  expect(added.sort()).toEqual(["PRIVATE_ZONE_SHADOW", "SUBNET_ADDRESSES_LOW"]);
  expect(advised.verdict).toBe(quiet.verdict);
  expect(approvalPreflight(advised)).toEqual(approvalPreflight(quiet));
});

it("tells a version the cluster does not serve from a check that was not made", async () => {
  const said = (await rowOf("CLUSTER_APIS"))?.sentence ?? "";
  expect(said).not.toMatch(/An error means/);
  const [absent = "", unread = ""] = said.slice(said.indexOf("If either answers")).split("Any other error");
  expect(absent).toContain("Error from server (NotFound), the cluster does not serve that version");
  for (const cause of ["Forbidden", "Unauthorized", "timeout"]) {
    expect(absent).not.toContain(cause);
    expect(unread).toContain(cause);
  }
  expect(unread).toContain("the check was not made and says nothing about the version");
});

it("gives checks that pass only on a cluster whose discovery serves everything Warden applies", async () => {
  const row = await rowOf("CLUSTER_APIS");
  expect(row?.status).toBe("unread");
  const checks = [
    ...(row?.sentence ?? "").matchAll(
      /`kubectl get --raw \/apis\/(\S+)` must list (?:both )?([a-z]+)(?: and ([a-z]+))?/g,
    ),
  ].map(([, groupVersion = "", ...names]) => ({ groupVersion, names: names.filter((n) => n !== undefined) }));
  const all = {
    "external-secrets.io/v1": ["externalsecrets", "externalsecrets/status", "secretstores"],
    "elbv2.k8s.aws/v1beta1": ["targetgroupbindings"],
  };
  const clusters: Readonly<Record<string, readonly string[]>>[] = [
    all,
    // One resource missing, then each version not served.
    { ...all, "external-secrets.io/v1": ["externalsecrets"] },
    { "external-secrets.io/v1beta1": all["external-secrets.io/v1"], "elbv2.k8s.aws/v1beta1": ["targetgroupbindings"] },
    { ...all, "elbv2.k8s.aws/v1beta1": [], "elbv2.k8s.aws/v1alpha1": ["targetgroupbindings"] },
  ];
  const verdicts = await Promise.all(
    clusters.map(async (cluster) => {
      const byHand = checks.every(({ groupVersion, names }) => names.every((n) => cluster[groupVersion]?.includes(n)));
      const served = await readServedApis({ servedResources: (gv) => Promise.resolve(cluster[gv] ?? null) });
      expect(byHand).toBe(Object.values(served).every(Boolean));
      return byHand;
    }),
  );
  expect(checks).toHaveLength(2);
  expect(verdicts).toEqual([true, false, false, false]);
});
