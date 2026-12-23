import { z } from "zod";
import { callAllListed } from "../install/aws-call.js";
import type { SetupAws } from "./aws.js";
import type { EmbeddedNetworkReceipt } from "./network/administrator.js";

const Id = z.string().min(1);
const Groups = z.array(z.object({ GroupId: Id })).min(1);
const Nodegroup = z.object({
  nodegroup: z.object({
    clusterName: Id,
    nodegroupName: Id,
    status: z.literal("ACTIVE"),
    subnets: z.array(Id).min(1),
    resources: z.object({ autoScalingGroups: z.array(z.object({ name: Id })).min(1) }),
  }),
});
const Instances = z.object({
  Reservations: z.array(
    z.object({
      OwnerId: Id,
      Instances: z.array(
        z.object({
          InstanceId: Id,
          PrivateDnsName: Id,
          VpcId: Id,
          SubnetId: Id,
          State: z.object({ Name: Id }),
          NetworkInterfaces: z.array(z.object({ Groups })).min(1),
          Tags: z.array(z.object({ Key: Id, Value: Id })),
        }),
      ),
    }),
  ),
});
const Interfaces = z.object({
  NetworkInterfaces: z.array(
    z.object({
      VpcId: Id,
      SubnetId: Id,
      OwnerId: Id,
      PrivateIpAddresses: z.array(z.object({ PrivateIpAddress: Id })).optional(),
      PrivateIpAddress: Id,
      Ipv4Prefixes: z.array(z.unknown()).optional(),
      Ipv6Addresses: z.array(z.unknown()).optional(),
      Ipv6Prefixes: z.array(z.unknown()).optional(),
      Description: z.string().optional(),
      Groups,
    }),
  ),
});
const TargetHealth = z.object({
  TargetHealthDescriptions: z
    .array(
      z.object({
        Target: z.object({ Id, Port: z.literal(8080) }),
        TargetHealth: z.object({ State: z.literal("healthy") }),
      }),
    )
    .min(1),
});
const ConsolePod = z.object({
  metadata: z.object({
    namespace: z.literal("wardensec"),
    labels: z.object({ app: Id.optional(), "wardensec.ai/install-id": Id }),
    deletionTimestamp: z.string().optional(),
  }),
  status: z.object({ phase: z.literal("Running"), podIP: Id }),
});

function exactGroups(groups: readonly { GroupId: string }[], expected: readonly string[]): boolean {
  return groups.length === expected.length && expected.every((id) => groups.some(({ GroupId }) => GroupId === id));
}

export async function embeddedNodesRegistered(
  aws: SetupAws,
  network: EmbeddedNetworkReceipt,
  clusterName: string,
  nodegroupName: string,
  renewals: (nodes: readonly string[]) => Promise<boolean>,
): Promise<boolean> {
  const { nodegroup } = await aws.call("eks", "DescribeNodegroup", { clusterName, nodegroupName }, Nodegroup);
  if (
    nodegroup.clusterName !== clusterName ||
    nodegroup.nodegroupName !== nodegroupName ||
    !nodegroup.subnets.every((subnet) => network.subnets.includes(subnet))
  )
    return false;
  const asgs = nodegroup.resources.autoScalingGroups.map(({ name }) => name);
  const asgTag = "aws:autoscaling:groupName";
  const { Reservations } = await callAllListed(
    aws,
    "ec2",
    "DescribeInstances",
    {
      Filters: [
        { Name: `tag:${asgTag}`, Values: asgs },
        { Name: "instance-state-name", Values: ["running"] },
      ],
    },
    Instances,
    "Reservations",
  );
  const owner = network.clusterArn.split(":")[4];
  const nodes = Reservations.flatMap(({ Instances }) => Instances);
  return (
    nodes.length > 0 &&
    Reservations.every(({ OwnerId }) => OwnerId === owner) &&
    nodes.every(
      (node) =>
        node.State.Name === "running" &&
        node.VpcId === network.vpcId &&
        network.subnets.includes(node.SubnetId) &&
        node.Tags.some(({ Key, Value }) => Key === asgTag && asgs.includes(Value)) &&
        node.NetworkInterfaces.every(({ Groups }) => exactGroups(Groups, [network.groups.NodeSecurityGroupId])),
    ) &&
    (await renewals(nodes.map((entry) => entry.PrivateDnsName)))
  );
}

export async function embeddedConsoleHealthy(
  aws: SetupAws,
  network: EmbeddedNetworkReceipt,
  targetArn: string,
  albArn: string,
  pods: readonly unknown[],
): Promise<boolean> {
  const livePods = pods.flatMap((value) => {
    const pod = ConsolePod.safeParse(value);
    return pod.success &&
      pod.data.metadata.labels["wardensec.ai/install-id"] === network.installId &&
      !pod.data.metadata.deletionTimestamp
      ? [pod.data]
      : [];
  });
  const expected = livePods
    .filter(
      ({
        metadata: {
          labels: { app },
        },
      }) => app === "wardensec-console",
    )
    .map(({ status }) => status.podIP);
  if (!expected.length || new Set(expected).size !== expected.length) return false;
  const albName = albArn.split(":loadbalancer/")[1];
  if (!albName) return false;
  const description = `ELB ${albName}`;
  const [
    { TargetHealthDescriptions: targets },
    { NetworkInterfaces: interfaces },
    { NetworkInterfaces: loadBalancer },
  ] = await Promise.all([
    aws.call("elasticloadbalancing", "DescribeTargetHealth", { TargetGroupArn: targetArn }, TargetHealth),
    callAllListed(
      aws,
      "ec2",
      "DescribeNetworkInterfaces",
      { Filters: [{ Name: "group-id", Values: [network.groups.ConsoleSecurityGroupId] }] },
      Interfaces,
      "NetworkInterfaces",
    ),
    callAllListed(
      aws,
      "ec2",
      "DescribeNetworkInterfaces",
      {
        Filters: [
          { Name: "description", Values: [description] },
          { Name: "vpc-id", Values: [network.vpcId] },
        ],
      },
      Interfaces,
      "NetworkInterfaces",
    ),
  ]);
  const unique = (addresses: readonly string[]) =>
    addresses.length === expected.length &&
    expected.every((address) => addresses.filter((ip) => ip === address).length === 1);
  const owner = network.clusterArn.split(":")[4];
  const applicationIps = livePods
    .filter(
      ({
        metadata: {
          labels: { app },
        },
      }) => app !== "wardensec-console",
    )
    .map(({ status }) => status.podIP);
  if (applicationIps.length) {
    const { NetworkInterfaces } = await callAllListed(
      aws,
      "ec2",
      "DescribeNetworkInterfaces",
      { Filters: [{ Name: "addresses.private-ip-address", Values: applicationIps }] },
      Interfaces,
      "NetworkInterfaces",
    );
    for (const ip of applicationIps) {
      const matches = NetworkInterfaces.filter(
        (eni) =>
          eni.PrivateIpAddress === ip || eni.PrivateIpAddresses?.some((address) => address.PrivateIpAddress === ip),
      );
      const eni = matches[0];
      if (
        matches.length !== 1 ||
        !eni ||
        eni.VpcId !== network.vpcId ||
        eni.OwnerId !== owner ||
        !network.subnets.includes(eni.SubnetId) ||
        !exactGroups(eni.Groups, [network.groups.NodeSecurityGroupId])
      )
        return false;
    }
  }

  return (
    loadBalancer.length !== 0 &&
    loadBalancer.every(
      (eni) =>
        eni.Description === description &&
        eni.VpcId === network.vpcId &&
        eni.OwnerId === owner &&
        exactGroups(eni.Groups, [network.groups.AlbSecurityGroupId]),
    ) &&
    unique(targets.map(({ Target }) => Target.Id)) &&
    unique(interfaces.map(({ PrivateIpAddress }) => PrivateIpAddress)) &&
    interfaces.every(
      (eni) =>
        eni.VpcId === network.vpcId &&
        eni.OwnerId === owner &&
        network.subnets.includes(eni.SubnetId) &&
        !eni.Ipv4Prefixes?.length &&
        !eni.Ipv6Addresses?.length &&
        !eni.Ipv6Prefixes?.length &&
        (eni.PrivateIpAddresses ?? []).every((entry) => entry.PrivateIpAddress === eni.PrivateIpAddress) &&
        exactGroups(eni.Groups, [network.groups.NodeSecurityGroupId, network.groups.ConsoleSecurityGroupId]),
    )
  );
}
