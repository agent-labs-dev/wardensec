import { z } from "zod";
import { AwsCallError, type AwsCaller, callAllListed } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import type { RemovalScope } from "../../install/removal-target.js";
import { readRemovalStack, removalResources } from "../../install/stack-removal.js";
import { PASSED, type SharedCheck, unreadCheck } from "./private-dns.js";

const NodeGroup = z.object({
  nodegroup: z.object({
    nodegroupArn: z.string(),
    tags: z.record(z.string(), z.string()).optional(),
    resources: z.object({ autoScalingGroups: z.array(z.object({ name: z.string() })).optional() }).optional(),
  }),
});
const Instances = z.object({
  Reservations: z.array(
    z.object({
      Instances: z.array(
        z.object({
          InstanceId: z.string().regex(/^i-[0-9a-f]+$/),
          VpcId: z.string().optional(),
          PrivateDnsName: z.string().optional(),
          NetworkInterfaces: z
            .array(
              z.object({
                PrivateIpAddresses: z.array(z.object({ PrivateIpAddress: z.string().optional() })).optional(),
              }),
            )
            .optional(),
        }),
      ),
    }),
  ),
  NextToken: z.string().optional(),
});
const Groups = z.object({
  TargetGroups: z.array(z.object({ TargetGroupArn: z.string(), TargetType: z.string(), VpcId: z.string().optional() })),
  NextMarker: z.string().optional(),
});
const Targets = z.object({
  TargetHealthDescriptions: z.array(
    z.object({ Target: z.object({ Id: z.string() }), TargetHealth: z.object({ State: z.string() }).optional() }),
  ),
});

const EXCLUDE = "node.kubernetes.io/exclude-from-external-load-balancers=true";

/**
 * Before the cluster stack goes: none of the node group's instances, or their addresses, may be a target of any load
 * balancer target group in their VPC. Ownership is the exact approved cluster stack's NodeGroup record matched to the
 * live node group's ARN and install tag, and the instances to its Auto Scaling groups. Target groups are only read:
 * they are the customer's, and their registrations are the customer's controller's to withdraw, which it does over the
 * group's own deregistration delay, so no open connection is cut by the node shutting down. A draining target is
 * still a target.
 */
export async function nodeTraffic(aws: AwsCaller, scope: RemovalScope, clusterStack: string): Promise<SharedCheck> {
  const what = `the node group of stack ${clusterStack} and the target groups in its VPC`;
  try {
    const live = await readRemovalStack(aws, scope, STACK_NAMES.cluster, clusterStack);
    if (!live) return unreadCheck("SharedNodeTrafficUnread", what, null);
    if (live.StackStatus === "DELETE_COMPLETE" || live.StackStatus === "DELETE_IN_PROGRESS") return PASSED;
    const { StackResourceSummaries } = await removalResources(aws, scope, clusterStack);
    if (StackResourceSummaries === undefined) return unreadCheck("SharedNodeTrafficUnread", what, null);
    const members = StackResourceSummaries.filter(
      (row) => row.ResourceType === "AWS::EKS::Nodegroup" && row.ResourceStatus !== "DELETE_COMPLETE",
    );
    if (members.length === 0) return PASSED;
    const param = (key: string) => live.Parameters?.find((p) => p.ParameterKey === key)?.ParameterValue;
    const cluster = param("ClusterName");
    const group = param("NodeGroupName");
    const physical = members[0]?.PhysicalResourceId;
    if (!cluster || !group || members.length !== 1 || physical !== `${cluster}/${group}`)
      return unverified(clusterStack);

    const opts = { region: scope.region };
    let nodegroup: z.infer<typeof NodeGroup>["nodegroup"];
    try {
      ({ nodegroup } = await aws.call(
        "eks",
        "DescribeNodegroup",
        { clusterName: cluster, nodegroupName: group },
        NodeGroup,
        opts,
      ));
    } catch (e) {
      // Gone already: it has no instances left to carry traffic.
      if (e instanceof AwsCallError && e.code === "ResourceNotFoundException") return PASSED;
      throw e;
    }
    const arnPrefix = `arn:${scope.partition}:eks:${scope.region}:${scope.account}:nodegroup/${physical}/`;
    if (!nodegroup.nodegroupArn.startsWith(arnPrefix) || nodegroup.tags?.["wardensec:install"] !== scope.install)
      return unverified(clusterStack);
    const asgs = (nodegroup.resources?.autoScalingGroups ?? []).map(({ name }) => name);
    if (asgs.length === 0) return PASSED;

    const { Reservations } = await callAllListed(
      aws,
      "ec2",
      "DescribeInstances",
      {
        Filters: [
          { Name: "tag:aws:autoscaling:groupName", Values: asgs },
          { Name: "instance-state-name", Values: ["pending", "running", "stopping", "stopped", "shutting-down"] },
        ],
      },
      Instances,
      "Reservations",
      opts,
    );
    const nodes = Reservations.flatMap(({ Instances }) => Instances);
    if (nodes.length === 0) return PASSED;
    const vpcs = new Set(nodes.map((n) => n.VpcId ?? ""));
    const byId = new Map(nodes.map((n) => [n.InstanceId, n]));
    const byIp = new Map(
      nodes.flatMap((n) =>
        (n.NetworkInterfaces ?? []).flatMap((ni) =>
          (ni.PrivateIpAddresses ?? []).flatMap((ip) =>
            ip.PrivateIpAddress ? [[ip.PrivateIpAddress, n] as const] : [],
          ),
        ),
      ),
    );
    const { TargetGroups } = await callAllListed(
      aws,
      "elasticloadbalancing",
      "DescribeTargetGroups",
      {},
      Groups,
      "TargetGroups",
      opts,
    );
    const found: { group: string; node: (typeof nodes)[number]; state: string }[] = [];
    for (const tg of TargetGroups) {
      const index = tg.TargetType === "instance" ? byId : tg.TargetType === "ip" ? byIp : null;
      if (index === null || (tg.VpcId !== undefined && !vpcs.has(tg.VpcId))) continue;
      const { TargetHealthDescriptions } = await aws.call(
        "elasticloadbalancing",
        "DescribeTargetHealth",
        { TargetGroupArn: tg.TargetGroupArn },
        Targets,
        opts,
      );
      for (const d of TargetHealthDescriptions) {
        const node = index.get(d.Target.Id);
        if (node) found.push({ group: tg.TargetGroupArn, node, state: d.TargetHealth?.State ?? "unread" });
      }
    }
    if (found.length === 0) return PASSED;
    const registered = [...new Map(found.map((f) => [f.node.InstanceId, f.node])).values()];
    const groups = [...new Set(found.map((f) => f.group))];
    return {
      ok: false,
      code: "SharedNodeTrafficRegistered",
      lines: [
        `${registered.length} Warden node(s) are still targets of ${groups.length} of your load balancer target group(s), so Warden kept its node group and deleted nothing.`,
        ...found.map((f) => `  ${f.node.InstanceId} in ${f.group} (${f.state})`),
        `So your load balancer drains them over its own deregistration delay, label each node in cluster ${cluster}:`,
        ...registered.map((n) => `  kubectl label node ${n.PrivateDnsName || `<node of ${n.InstanceId}>`} ${EXCLUDE}`),
        `Watch each group until they are gone: \`aws elbv2 describe-target-health --region ${scope.region} --target-group-arn <arn>\`. A target you registered by hand is yours to deregister. Then run warden uninstall again.`,
      ],
    };
  } catch (e) {
    return unreadCheck("SharedNodeTrafficUnread", what, e);
  }
}

function unverified(clusterStack: string): SharedCheck {
  return {
    ok: false,
    code: "NodeGroupUnverified",
    lines: [
      `The node group recorded in ${clusterStack} does not match the live one, so Warden deleted nothing. Compare \`aws cloudformation list-stack-resources --stack-name ${clusterStack}\` with \`aws eks describe-nodegroup --cluster-name <cluster> --nodegroup-name <nodegroup>\`.`,
    ],
  };
}
