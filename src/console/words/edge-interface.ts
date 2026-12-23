// An interface in a console endpoint subnet, named by what AWS states of it, on Install and in the launch check.

const EDGE_KIND_WORDS: Readonly<Record<string, string>> = {
  instance: "An EC2 instance's network interface",
  k8s_node: "An EC2 instance's network interface described as a cluster node's",
  lambda: "A Lambda function's network interface",
  vpc_endpoint: "A VPC endpoint's network interface",
  nat_gateway: "A NAT gateway's network interface",
  load_balancer: "Another load balancer's network interface",
  described_k8s_node: "A network interface described as a cluster node's",
  described_lambda: "A network interface described as a Lambda function's",
  described_vpc_endpoint: "A network interface described as a VPC endpoint's",
  described_nat_gateway: "A network interface described as a NAT gateway's",
  described_load_balancer: "A network interface described as a load balancer's",
};
// The interface types AWS lists that no kind above names.
const EDGE_TYPE_WORDS: Readonly<Record<string, string>> = {
  api_gateway_managed: "An API Gateway VPC link's network interface",
  aws_codestar_connections_managed: "A CodeStar connection's network interface",
  branch: "A container's network interface",
  ec2_instance_connect_endpoint: "An EC2 Instance Connect endpoint's network interface",
  efa: "An EFA network interface",
  "efa-only": "An EFA network interface",
  efs: "An EFS mount target's network interface",
  evs: "An Elastic VMware Service network interface",
  gateway_load_balancer_endpoint: "A Gateway Load Balancer endpoint's network interface",
  global_accelerator_managed: "A Global Accelerator network interface",
  iot_rules_managed: "An IoT rule destination's network interface",
  quicksight: "A QuickSight VPC connection's network interface",
  transit_gateway: "A transit gateway attachment's network interface",
  trunk: "A trunk network interface for containers",
  interface: "A network interface whose owner AWS does not state",
};

export const EDGE_INTERFACE_WORDS = Object.freeze({
  /** One sentence for the interfaces beside the load balancer: the first named, the rest counted. */
  sentence: (n: { kind: string; type: string | null; instance: string | null; count: number }): string => {
    const what =
      EDGE_KIND_WORDS[n.kind] ??
      (n.type === null
        ? "A network interface of no stated type"
        : (EDGE_TYPE_WORDS[n.type] ?? `A network interface of a type Warden does not know (${n.type})`));
    const owner = n.instance === null ? "" : ` (instance ${n.instance})`;
    const more = n.count - 1;
    return more < 1
      ? `${what}${owner} sits in a console endpoint subnet.`
      : `${what}${owner} and ${more} other ${more === 1 ? "interface" : "interfaces"} sit in a console endpoint subnet.`;
  },
});
