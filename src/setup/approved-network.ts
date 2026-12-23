import { z } from "zod";
import type { ApprovedNetwork } from "../install/approved-network.js";
import { type AwsCaller, callAllListed } from "../install/aws-call.js";

const subnet = z.object({ SubnetId: z.string(), VpcId: z.string() });
const table = z.object({
  RouteTableId: z.string(),
  VpcId: z.string(),
  Associations: z.array(z.object({ SubnetId: z.string().optional(), Main: z.boolean().optional() })),
});
const Subnets = z.object({ Subnets: z.array(subnet), NextToken: z.string().optional() });
const Tables = z.object({ RouteTables: z.array(table), NextToken: z.string().optional() });
const Cluster = z.object({
  cluster: z.object({
    name: z.string(),
    resourcesVpcConfig: z.object({
      vpcId: z.string(),
      clusterSecurityGroupId: z.string(),
      subnetIds: z.array(z.string()).min(1),
    }),
  }),
});

/** Verify only the selected subnets and the tables used by them, including implicit main-table associations. */
export async function approvedEksNetwork(
  aws: AwsCaller,
  clusterName: string,
  region: string,
  additionalSubnets: readonly string[],
  endpointRoutes: readonly string[],
  includeClusterSubnets = true,
): Promise<ApprovedNetwork> {
  const { cluster } = await aws.call("eks", "DescribeCluster", { name: clusterName }, Cluster, { region });
  if (cluster.name !== clusterName) throw new Error("The selected EKS cluster could not be verified.");
  const v = cluster.resourcesVpcConfig;
  const subnets = [...new Set([...(includeClusterSubnets ? v.subnetIds : []), ...additionalSubnets])].sort();
  if (!subnets.length) throw new Error("Select at least one verified subnet for embedded EKS.");
  const [actual, network] = await Promise.all([
    callAllListed(aws, "ec2", "DescribeSubnets", { SubnetIds: subnets }, Subnets, "Subnets", { region }),
    callAllListed(
      aws,
      "ec2",
      "DescribeRouteTables",
      { Filters: [{ Name: "vpc-id", Values: [v.vpcId] }] },
      Tables,
      "RouteTables",
      { region },
    ),
  ]);
  if (
    actual.Subnets.length !== subnets.length ||
    !subnets.every((id) => actual.Subnets.filter((s) => s.SubnetId === id && s.VpcId === v.vpcId).length === 1) ||
    network.RouteTables.some((t) => t.VpcId !== v.vpcId)
  )
    throw new Error("The selected EKS subnets and route tables must belong to the approved VPC.");
  const routes = new Set<string>(endpointRoutes);
  for (const id of subnets) {
    const associated = network.RouteTables.filter((t) => t.Associations.some((a) => a.SubnetId === id));
    const applicable = associated.length
      ? associated
      : network.RouteTables.filter((t) => t.Associations.some((a) => a.Main));
    if (applicable.length !== 1 || !applicable[0])
      throw new Error(`The route table for selected subnet ${id} could not be verified.`);
    routes.add(applicable[0].RouteTableId);
  }
  if ([...routes].some((id) => network.RouteTables.filter((t) => t.RouteTableId === id).length !== 1))
    throw new Error("An approved EKS route table could not be verified in the cluster VPC.");
  return { vpcId: v.vpcId, securityGroupId: v.clusterSecurityGroupId, subnets, routes: [...routes].sort() };
}

/** A Watch installation may have selected endpoint subnets outside the control plane. Defend needs
 * return routes, but no new permission to launch instances in those control-plane subnets. */
export async function approveDefendRoutes(
  aws: AwsCaller,
  cluster: string,
  region: string,
  previous: ApprovedNetwork,
): Promise<ApprovedNetwork> {
  const control = await approvedEksNetwork(aws, cluster, region, [], previous.routes);
  if (control.vpcId !== previous.vpcId || control.securityGroupId !== previous.securityGroupId)
    throw new Error("The resident cluster differs from the approved Watch network.");
  return { ...previous, routes: control.routes };
}
