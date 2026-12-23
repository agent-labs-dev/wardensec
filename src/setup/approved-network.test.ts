import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { shippedTemplate } from "../../tools/release/shipped.js";
import {
  type ApprovedNetwork,
  networkCapacity,
  networkSlots,
  packApprovedNetwork,
} from "../install/approved-network.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { approveDefendRoutes, approvedEksNetwork } from "./approved-network.js";

const region = "us-east-1",
  account = "111122223333";
const caps = networkCapacity(shippedTemplate(readFileSync("infra/cloudformation/wardensec-base-deploy.yaml"))) ?? [];
function selection(size: number): ApprovedNetwork {
  const ids = Array.from({ length: size }, (_, i) => i.toString(16).padStart(17, "0"));
  return {
    vpcId: "vpc-0123456789abcdef0",
    securityGroupId: "sg-0123456789abcdef0",
    subnets: ids.filter((_, i) => i % 2 === 0).map((n) => "subnet-" + n),
    routes: ids.filter((_, i) => i % 2 === 1).map((n) => "rtb-" + n),
  };
}
it("packs exactly the selected network on both sides of the six-document boundary", () => {
  expect(caps).toHaveLength(6);
  let n = 2;
  while (packApprovedNetwork(selection(n), account, region, caps).ok) n++;
  const net = selection(n - 1),
    last = packApprovedNetwork(net, account, region, caps);
  expect(last.ok).toBe(true);
  if (!last.ok) throw new Error(last.detail);
  const seen = networkSlots.flatMap((k) => (last.parameters[k] ?? "").split(",").filter(Boolean));
  expect(seen.map((arn) => arn.split("/")[1]).sort()).toEqual([...net.routes, ...net.subnets].sort());
  for (const [i, k] of networkSlots.entries()) {
    const group = (last.parameters[k] ?? "").split(",").filter(Boolean);
    expect(group.reduce((sum, v) => sum + v.length + 3, 0)).toBeLessThanOrEqual(caps[i] as number);
  }
  const tooBig = selection(n),
    refusal = packApprovedNetwork(tooBig, account, region, caps);
  expect(refusal.ok).toBe(false);
  if (!refusal.ok)
    expect(refusal.detail).toMatch(
      new RegExp(
        `fit \\d+ of ${tooBig.subnets.length} selected subnets and \\d+ of ${tooBig.routes.length} selected route tables, so select fewer or use the default Fargate hosting`,
      ),
    );
});

it("reads the physical subnet associations and main route before approval without tagging the VPC", async () => {
  const vpcId = "vpc-0123456789abcdef0",
    securityGroupId = "sg-0123456789abcdef0";
  const [a, b, c] = ["subnet-00000001", "subnet-00000002", "subnet-00000003"] as const;
  const main = "rtb-00000001",
    dedicated = "rtb-00000002",
    foreign = "rtb-00000003";
  const aws = recordingAws({
    "eks:DescribeCluster": () => ({
      cluster: {
        name: "shared",
        resourcesVpcConfig: { vpcId, clusterSecurityGroupId: securityGroupId, subnetIds: [a, b, c] },
      },
    }),
    "ec2:DescribeSubnets": (input) => ({
      Subnets: (input.SubnetIds as string[]).map((SubnetId) => ({ SubnetId, VpcId: vpcId })),
    }),
    "ec2:DescribeRouteTables": () => ({
      RouteTables: [
        { RouteTableId: main, VpcId: vpcId, Associations: [{ Main: true }] },
        { RouteTableId: dedicated, VpcId: vpcId, Associations: [{ SubnetId: b }] },
        { RouteTableId: foreign, VpcId: vpcId, Associations: [{ SubnetId: c }] },
      ],
    }),
  });
  const watch = await approvedEksNetwork(aws, "shared", region, [a, b], [], false);
  expect(await approveDefendRoutes(aws, "shared", region, watch)).toEqual({
    ...watch,
    routes: [main, dedicated, foreign],
  });
  for (const change of [{ vpcId: "vpc-ffffffff" }, { securityGroupId: "sg-ffffffff" }])
    await expect(approveDefendRoutes(aws, "shared", region, { ...watch, ...change })).rejects.toThrow(
      "approved Watch network",
    );
  expect(watch).toEqual({
    vpcId,
    securityGroupId,
    subnets: [a, b],
    routes: [main, dedicated],
  });
  await expect(approvedEksNetwork(aws, "shared", region, [a], ["rtb-ffffffff"], false)).rejects.toThrow(
    "could not be verified",
  );
  expect(new Set(aws.calls.map((c) => c.action))).toEqual(
    new Set(["DescribeCluster", "DescribeSubnets", "DescribeRouteTables"]),
  );
});
