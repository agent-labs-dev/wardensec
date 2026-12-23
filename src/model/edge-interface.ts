import { ENDPOINT_INTERFACE_TYPE, ENI_DESCRIPTION_PREFIXES, type EniFacts } from "./eni-pins.js";

// What sits in the console's endpoint subnets, for the scanner and the edge stack's launch check alike.

export type EdgeEniKind =
  | "instance"
  | "k8s_node"
  | "lambda"
  | "vpc_endpoint"
  | "nat_gateway"
  | "load_balancer"
  | "described_k8s_node"
  | "described_lambda"
  | "described_vpc_endpoint"
  | "described_nat_gateway"
  | "described_load_balancer"
  | "other";

// Worst first.
export const EDGE_KIND_ORDER: readonly EdgeEniKind[] = [
  "instance",
  "k8s_node",
  "other",
  "described_vpc_endpoint",
  "described_lambda",
  "described_nat_gateway",
  "described_load_balancer",
  "described_k8s_node",
  "lambda",
  "nat_gateway",
  "load_balancer",
  "vpc_endpoint",
];

export interface EdgeEniFacts extends EniFacts {
  VpcId?: string | undefined;
  Attachment?: { InstanceId?: string | undefined } | undefined;
}

// Endpoint descriptions come as "VPC Endpoint Interface vpce-…" and "VPC Endpoint Interface: vpce-…".
const ENDPOINT_STEM = ENI_DESCRIPTION_PREFIXES.endpoint.trimEnd();

const DESCRIBED: readonly (readonly [string, "vpc_endpoint" | "lambda" | "nat_gateway" | "load_balancer"])[] = [
  [ENDPOINT_STEM, "vpc_endpoint"],
  ["AWS Lambda VPC ENI", "lambda"],
  ["Interface for NAT Gateway", "nat_gateway"],
  ["ELB ", "load_balancer"],
];

// Type and instance are AWS's word; a description is AWS's word only on an interface AWS manages.
export function edgeEniKind(n: EdgeEniFacts): EdgeEniKind {
  const d = n.Description ?? "";
  if (n.InterfaceType === ENDPOINT_INTERFACE_TYPE) return "vpc_endpoint";
  if (n.InterfaceType === "lambda") return "lambda";
  if (n.InterfaceType === "nat_gateway") return "nat_gateway";
  if (n.InterfaceType === "network_load_balancer" || n.InterfaceType === "gateway_load_balancer")
    return "load_balancer";
  if (n.Attachment?.InstanceId !== undefined) return d.startsWith("aws-K8S-") ? "k8s_node" : "instance";
  const managed = n.RequesterManaged === true;
  for (const [stem, kind] of DESCRIBED) if (d.startsWith(stem)) return managed ? kind : `described_${kind}`;
  if (d.startsWith("aws-K8S-")) return "described_k8s_node";
  return "other";
}

// An endpoint's own interface (PrivateLink) answers and opens none: its type, AWS's management and AWS's description.
export function answersOnly(n: EdgeEniFacts): boolean {
  return (
    n.InterfaceType === ENDPOINT_INTERFACE_TYPE &&
    n.RequesterManaged === true &&
    (n.Description ?? "").startsWith(ENDPOINT_STEM)
  );
}
