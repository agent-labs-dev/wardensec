// What only an EKS install gives, said in this product's own words for EKS. A page of an ECS install must not say any
// of it: there is no admission policy, no per-pod network policy, no Kubernetes audit log, no node group of Warden's,
// no CronJob and no External Secrets controller on Fargate. Each sentence is the product's own, taken from the rows
// and the status lines an EKS install reads today; src/console/pages/ecs-hosting.test.ts checks that the EKS pages still
// say the first of them, so the list cannot drift from the words it guards.
export const EKS_ONLY_SENTENCES = [
  "A deleted admission policy is seen in minutes",
  "every Kubernetes act has the API server's own record",
  "A cluster administrator who deletes an admission policy is caught by the hourly install check",
  "Kubernetes acts are proven by read-back only",
  "The scanner runs on its own nodes.",
  "The scanner shares nodes with your workloads.",
  "Give Warden a private node group",
  "Turn it on (the cost is shown first)",
  "wardensec-admission-changed",
  "wardensec-namespace-deleted",
  "wardensec-namespace-entered",
  "wardensec-audit-silent",
  "There is no CronJob named wardensec in the wardensec namespace",
  "console-reads in the wardensec namespace",
  "This console has no Kubernetes reader",
  "Un-suspend the wardensec CronJob",
  "Placement (node group)",
  "External Secrets controller account",
  "Your pipeline applies the workloads",
  "NetworkPolicy",
  "default deny",
  "admitted by signed digest",
  "confidential",
  // What a live ECS install said that only EKS has: the cluster's prerequisites, the node role and node group parameters,
  // the access-entry check, the hub's EKS endpoints in the price basis, the cluster's pods and its node role.
  "Relied on in your cluster",
  "Node role ARN",
  "Node group name",
  "Clusters accept access entries",
  "New EKS hub endpoints",
  "pods not read by this scan",
  "the cluster's node role",
  // The deploy role's residual as EKS says it (footprint/identities.ts DEPLOY_STAYS_WIDER): ECS says it of its own network.
  "the cluster's own VPC, subnets, route tables and security group",
] as const;

export const EKS_OPERATOR_STEPS =
  /\b(?:kubectl|selfheal|chronyc|cronjobs?|pods?|cluster administrator|kube-system|validatingadmissionpolicy|networkpolicy|targetgroupbinding|clusterrolebindings?|kubernetes secret|gitops|coredns|external secrets)\b/i;
