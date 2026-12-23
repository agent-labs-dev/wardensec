export const MAX_DEFEND_CONTROL_PLANE_SUBNETS = 4;

/** Parameters for the optional link from the Defend enclave to a resident EKS control plane. */
export const DEFEND_CLUSTER_NETWORK: ReadonlySet<string> = new Set([
  "HubVpcId",
  "ClusterSubnetCidr1",
  "ClusterSubnetCidr2",
  "ClusterSubnetCidr3",
  "ClusterSubnetCidr4",
  "ClusterRouteTable1",
  "ClusterRouteTable2",
  "ClusterRouteTable3",
  "ClusterRouteTable4",
]);

export { clusterScopeRefusal } from "../defend/cluster-scope.js";
