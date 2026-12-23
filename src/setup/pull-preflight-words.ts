export const PULL_LIMIT =
  "Setup verifies the signed image on the running workloads. Before they start, it cannot prove registry access from their subnets with their pull roles.";

export type PullBlock = "missingRole" | "noPolicies" | "noHttps";
export const PULL_BLOCK_WORDS: Record<PullBlock, string> = {
  missingRole:
    "IAM cannot find the EKS node role selected for this install. Set the node role for the selected node group and rerun warden setup plan.",
  noPolicies:
    "The selected EKS node role cannot obtain the ECR token because it has no attached or inline policies. Ask the cluster administrator to grant ECR read access to that role, then rerun warden setup plan.",
  noHttps:
    "The ECS console task security group permits no outbound TCP connection on port 443. Ask the network administrator to allow HTTPS to ECR from that group, then rerun warden setup plan.",
};

export const PULL_UNREAD_WORDS = {
  roleUnread: "Setup could not check the policies on the selected EKS node role.",
  groupUnread: "Setup could not check outbound HTTPS on the ECS console task security group.",
} as const;
export type PullCheck = PullBlock | keyof typeof PULL_UNREAD_WORDS;
