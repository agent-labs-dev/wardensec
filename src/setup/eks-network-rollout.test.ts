import { describe, expect, it } from "vitest";
import type { SetupAws } from "./aws.js";
import { embeddedConsoleHealthy, embeddedNodesRegistered } from "./eks-network-rollout.js";
import type { EmbeddedNetworkReceipt } from "./network/administrator.js";

const account = "123456789012";
const subnet = "subnet-00000000000000001";
const node = "sg-00000000000000001";
const console = "sg-00000000000000002";
const alb = "sg-00000000000000004";
const albArn = `arn:aws:elasticloadbalancing:eu-west-1:${account}:loadbalancer/app/wardensec-edge/0123456789abcdef`;
const foreign = "sg-00000000000000003";
const network = {
  clusterArn: `arn:aws:eks:eu-west-1:${account}:cluster/shared`,
  installId: "abcdefgh",
  vpcId: "vpc-00000000000000001",
  subnets: [subnet],
  groups: { NodeSecurityGroupId: node, ConsoleSecurityGroupId: console, AlbSecurityGroupId: alb },
} as EmbeddedNetworkReceipt;
const fake = (answers: Record<string, unknown>): SetupAws => ({
  call: (_service, action, input, schema) => {
    const answer = answers[action];
    return Promise.resolve(schema.parse(typeof answer === "function" ? answer(input) : answer));
  },
});
const groupIds = (ids: string[]) => ids.map((GroupId) => ({ GroupId }));

describe("embedded EKS rollout network proof", () => {
  it("requires registered dedicated nodes with the approved group on each interface", async () => {
    const group = {
      clusterName: "shared",
      nodegroupName: "warden",
      status: "ACTIVE",
      subnets: [subnet],
      resources: { autoScalingGroups: [{ name: "expected" }] },
    };
    const instance = (ids: string[]) => ({
      InstanceId: "i-00000000000000001",
      PrivateDnsName: "ip-10-0-0-23.eu-west-1.compute.internal",
      VpcId: network.vpcId,
      SubnetId: subnet,
      State: { Name: "running" },
      NetworkInterfaces: [{ Groups: groupIds(ids) }],
      Tags: [{ Key: "aws:autoscaling:groupName", Value: "expected" }],
    });
    const aws = (ids: string[], status = group.status) =>
      fake({
        DescribeNodegroup: { nodegroup: { ...group, status } },
        DescribeInstances: { Reservations: [{ OwnerId: account, Instances: [instance(ids)] }] },
      });
    const renewed = (nodes: readonly string[]) => Promise.resolve(nodes.length === 1);
    await expect(embeddedNodesRegistered(aws([node]), network, "shared", "warden", renewed)).resolves.toBe(true);
    await expect(
      embeddedNodesRegistered(aws([node]), network, "shared", "warden", () => Promise.resolve(false)),
    ).resolves.toBe(false);
    await expect(embeddedNodesRegistered(aws([node, foreign]), network, "shared", "warden", renewed)).resolves.toBe(
      false,
    );
    await expect(embeddedNodesRegistered(aws([console]), network, "shared", "warden", renewed)).resolves.toBe(false);
    await expect(
      embeddedNodesRegistered(aws([node], "CREATE_FAILED"), network, "shared", "warden", renewed),
    ).rejects.toThrow();
  });

  it("requires healthy targets to be exactly the console Pods and the only destination group attachments", async () => {
    const ip = "10.0.0.182";
    const pod = {
      metadata: {
        namespace: "wardensec",
        labels: { app: "wardensec-console", "wardensec.ai/install-id": network.installId },
      },
      status: { phase: "Running", podIP: ip },
    };
    const eni = (PrivateIpAddress: string, ids: string[]) => ({
      PrivateIpAddress,
      OwnerId: account,
      VpcId: network.vpcId,
      SubnetId: subnet,
      Groups: groupIds(ids),
    });
    const request = (interfaces: unknown[], state = "healthy", albId = alb) =>
      embeddedConsoleHealthy(
        fake({
          DescribeTargetHealth: {
            TargetHealthDescriptions: [{ Target: { Id: ip, Port: 8080 }, TargetHealth: { State: state } }],
          },
          DescribeNetworkInterfaces: (input: { Filters: { Name: string }[] }) => ({
            NetworkInterfaces: input.Filters.some(({ Name }) => Name === "description")
              ? [{ ...eni("10.0.0.201", [albId]), Description: "ELB app/wardensec-edge/0123456789abcdef" }]
              : interfaces,
          }),
        }),
        network,
        "target",
        albArn,
        [pod],
      );
    await expect(request([eni(ip, [node, console])])).resolves.toBe(true);
    for (const extra of [
      { PrivateIpAddresses: [{ PrivateIpAddress: ip }, { PrivateIpAddress: "10.0.0.183" }] },
      { Ipv4Prefixes: [{}] },
      { Ipv6Addresses: [{}] },
      { Ipv6Prefixes: [{}] },
    ]) {
      await expect(request([{ ...eni(ip, [node, console]), ...extra }])).resolves.toBe(false);
    }
    await expect(request([eni(ip, [node, console])], "healthy", foreign)).resolves.toBe(false);
    await expect(request([eni(ip, [node, console]), eni("10.0.0.183", [node, console])])).resolves.toBe(false);
    await expect(request([eni(ip, [node, console, foreign])])).resolves.toBe(false);
    await expect(request([eni(ip, [node, console])], "unhealthy")).rejects.toThrow();
  });
});
