import { type ActSpec, MINUTE } from "./spec.js";

export const A11: ActSpec = {
  id: "A11",
  title: "Deploy the scanner",
  kind: "local",
  purpose:
    "The install service renders this release's chart with its own reads and its executor applies it once you approve it: A11 typed at setup, or the plan hash on setup do. Once R11 reads it done, A11 closes the install service's bootstrap window (GateBootstrap=no) the same way, through the install service's own plan.",
  cardNotes: [
    "When the cluster has an admission policy or webhook that requires a signature on every image, this release carries no signature in the OCI referrers form: add a namespace exemption for wardensec to that policy, or the pods are refused.",
    'A new release before the first signature needs the install window reopened first, as runbooks/R-upkeep.md describes under "A new release before the first signature".',
  ],
  actions: [
    ["cloudformation", "DeleteChangeSet"],
    ["cloudformation", "DescribeEvents"],
    ["cloudformation", "SetStackPolicy"],
    ["cloudformation", "UpdateTerminationProtection"],
    ["s3", "PutObject"],
    ["cloudformation", "CreateChangeSet"],
    ["cloudformation", "ExecuteChangeSet"],
    ["ec2", "DescribeInstances"],
    ["ec2", "DescribeNetworkInterfaces"],
    ["lambda", "InvokeFunction"],
    ["s3", "GetObject"],
    ["s3", "HeadObject"],
    ["cloudformation", "DescribeStackResources"],
    ["cloudformation", "DescribeStacks"],
    ["cloudformation", "DescribeChangeSet"],
    ["cloudformation", "GetTemplate"],
    ["cloudformation", "DescribeStackEvents"],
  ],
  needs: ["A05", "A07", "A10b"],
  because: [
    "the pods need the node group and the Pod Identity agent the cluster step puts in place",
    "the scanner's Pod Identity association and its read-only role are made by the hub stack",
    "the chart's console values (its host names, the load balancer, the user pool and the target groups) are the console endpoint stack's ValuesForRender output, so the install service cannot render it before the console endpoint stack is up",
  ],
  optional: false,
  verifiedBy: "R11",
  typicalMs: 5 * MINUTE,
};
