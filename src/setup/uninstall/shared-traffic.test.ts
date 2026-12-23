import { expect, it } from "vitest";
import { fakeAws } from "../../install/__fixtures__/estate.js";
import { AwsCallError } from "../../install/aws-call.js";
import { nodeTraffic } from "./node-traffic.js";
import { sharedPrivateDns } from "./private-dns.js";

const scope = { account: "111111111111", region: "us-east-1", install: "a2b3c4d5", partition: "aws" };
const stackId = (name: string) =>
  `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${name}/01234567-89ab-cdef-0123-456789abcdef`;
const instance = "i-0123456789abcdef0";
const targetGroup = "arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/customer/0123456789abcdef";

function stack(name: string, parameters: Record<string, string>, resources: Record<string, [string, string]>) {
  return {
    "cloudformation:DescribeStacks": () => ({
      Stacks: [
        {
          StackName: name,
          StackId: stackId(name),
          StackStatus: "CREATE_COMPLETE",
          Parameters: Object.entries({ InstallId: scope.install, ...parameters }).map(
            ([ParameterKey, ParameterValue]) => ({
              ParameterKey,
              ParameterValue,
            }),
          ),
        },
      ],
    }),
    "cloudformation:ListStackResources": () => ({
      StackResourceSummaries: Object.entries(resources).map(
        ([LogicalResourceId, [ResourceType, PhysicalResourceId]]) => ({
          LogicalResourceId,
          ResourceType,
          PhysicalResourceId,
          ResourceStatus: "CREATE_COMPLETE",
        }),
      ),
    }),
  };
}

const nodeGroupRead = (o: { tag?: string } = {}) => ({
  "eks:DescribeNodegroup": () => ({
    nodegroup: {
      nodegroupArn: "arn:aws:eks:us-east-1:111111111111:nodegroup/prod/warden/fedcba98",
      status: "DEGRADED",
      tags: { "wardensec:install": o.tag ?? scope.install },
      resources: { autoScalingGroups: [{ name: "eks-warden" }] },
    },
  }),
});
const clusterStack = () =>
  stack(
    "wardensec-cluster",
    { ClusterName: "prod", NodeGroupName: "warden" },
    { NodeGroup: ["AWS::EKS::Nodegroup", "prod/warden"] },
  );
const node = {
  InstanceId: instance,
  VpcId: "vpc-01",
  PrivateDnsName: "ip-10-0-1-5.ec2.internal",
  NetworkInterfaces: [{ PrivateIpAddresses: [{ PrivateIpAddress: "10.0.1.5" }] }],
};

it("keep the node group while a customer group still targets its node", async () => {
  const health = [{ Target: { Id: instance }, TargetHealth: { State: "draining" } }];
  const aws = fakeAws({
    ...clusterStack(),
    ...nodeGroupRead(),
    "ec2:DescribeInstances": () => ({ Reservations: [{ Instances: [node] }] }),
    "elasticloadbalancing:DescribeTargetGroups": (input) =>
      input.Marker
        ? { TargetGroups: [{ TargetGroupArn: targetGroup, TargetType: "instance", VpcId: "vpc-01" }] }
        : { TargetGroups: [], NextMarker: "next" },
    "elasticloadbalancing:DescribeTargetHealth": () => ({ TargetHealthDescriptions: health }),
  });
  const refused = await nodeTraffic(aws, scope, stackId("wardensec-cluster"));
  expect(refused).toMatchObject({ ok: false, code: "SharedNodeTrafficRegistered" });
  const text = refused.ok ? "" : refused.lines.join("\n");
  expect(text).toContain(`${instance} in ${targetGroup} (draining)`);
  expect(text).toContain(
    "kubectl label node ip-10-0-1-5.ec2.internal node.kubernetes.io/exclude-from-external-load-balancers=true",
  );
  // Read only: the customer's target groups are never written.
  expect(aws.calls.every(({ action }) => /^(Describe|List)/.test(action))).toBe(true);
  health[0] = { Target: { Id: "i-0123456789abcdef1" }, TargetHealth: { State: "healthy" } };
  await expect(nodeTraffic(aws, scope, stackId("wardensec-cluster"))).resolves.toEqual({ ok: true });
});

it("finds the node's address as an IP target, and skips groups in other VPCs", async () => {
  const groups = [
    { TargetGroupArn: `${targetGroup}1`, TargetType: "ip", VpcId: "vpc-01" },
    { TargetGroupArn: `${targetGroup}2`, TargetType: "instance", VpcId: "vpc-99" },
  ];
  const aws = fakeAws({
    ...clusterStack(),
    ...nodeGroupRead(),
    "ec2:DescribeInstances": () => ({ Reservations: [{ Instances: [node] }] }),
    "elasticloadbalancing:DescribeTargetGroups": () => ({ TargetGroups: groups }),
    "elasticloadbalancing:DescribeTargetHealth": (input) => ({
      TargetHealthDescriptions: [
        { Target: { Id: input.TargetGroupArn === `${targetGroup}1` ? "10.0.1.5" : instance } },
      ],
    }),
  });
  await expect(nodeTraffic(aws, scope, stackId("wardensec-cluster"))).resolves.toMatchObject({
    ok: false,
    code: "SharedNodeTrafficRegistered",
  });
  expect(aws.calls.filter(({ action }) => action === "DescribeTargetHealth")).toHaveLength(1);
});

it("a node group with no instances, or one already gone, has no traffic to drain", async () => {
  const empty = fakeAws({
    ...clusterStack(),
    ...nodeGroupRead(),
    "ec2:DescribeInstances": () => ({ Reservations: [] }),
  });
  await expect(nodeTraffic(empty, scope, stackId("wardensec-cluster"))).resolves.toEqual({ ok: true });
  const gone = fakeAws({
    ...clusterStack(),
    "eks:DescribeNodegroup": () => {
      throw new AwsCallError("eks", "DescribeNodegroup", "ResourceNotFoundException", 404);
    },
  });
  await expect(nodeTraffic(gone, scope, stackId("wardensec-cluster"))).resolves.toEqual({ ok: true });
});

it("a node group of another install, or an unreadable target group, refuses with its own code", async () => {
  const foreign = fakeAws({ ...clusterStack(), ...nodeGroupRead({ tag: "ffffffff" }) });
  const unverified = await nodeTraffic(foreign, scope, stackId("wardensec-cluster"));
  expect(unverified).toMatchObject({ ok: false, code: "NodeGroupUnverified" });
  expect(unverified.ok ? "" : unverified.lines.join("\n")).toContain(
    "`aws eks describe-nodegroup --cluster-name <cluster> --nodegroup-name <nodegroup>`",
  );
  const denied = fakeAws({
    ...clusterStack(),
    ...nodeGroupRead(),
    "ec2:DescribeInstances": () => ({ Reservations: [{ Instances: [node] }] }),
    "elasticloadbalancing:DescribeTargetGroups": () => {
      throw new AwsCallError("elasticloadbalancing", "DescribeTargetGroups", "AccessDenied", 403);
    },
  });
  const r = await nodeTraffic(denied, scope, stackId("wardensec-cluster"));
  expect(r).toMatchObject({ ok: false, code: "SharedNodeTrafficUnread" });
  expect(r.ok ? "" : r.lines[0]).toContain("elasticloadbalancing DescribeTargetGroups: AccessDenied");
});

it("refuses while an endpoint the hub created serves private DNS, and names each exact step", async () => {
  const name = "wardensec-hub";
  const id = "vpce-0123456789abcdef0";
  const endpoint = {
    VpcEndpointId: id,
    VpcId: "vpc-0123456789abcdef0",
    VpcEndpointType: "Interface",
    ServiceName: "com.amazonaws.us-east-1.sts",
    State: "available",
    PrivateDnsEnabled: true,
  };
  const aws = fakeAws({
    ...stack(name, { VpcId: "vpc-0123456789abcdef0" }, { StsEndpoint: ["AWS::EC2::VPCEndpoint", id] }),
    "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: [endpoint] }),
  });
  const refused = await sharedPrivateDns(aws, scope, stackId(name));
  expect(refused).toMatchObject({ ok: false, code: "SharedPrivateDnsOn" });
  const lines = refused.ok ? [] : refused.lines;
  expect(lines).toContain("  Endpoint for com.amazonaws.us-east-1.sts:");
  expect(lines).toContain(
    `  aws ec2 --region us-east-1 modify-vpc-endpoint --vpc-endpoint-id ${id} --no-private-dns-enabled`,
  );
  expect(aws.calls.every(({ action }) => action.startsWith("Describe") || action.startsWith("List"))).toBe(true);
  endpoint.PrivateDnsEnabled = false;
  await expect(sharedPrivateDns(aws, scope, stackId(name))).resolves.toEqual({ ok: true });
  endpoint.VpcId = "vpc-0123456789abcdef9";
  await expect(sharedPrivateDns(aws, scope, stackId(name))).resolves.toMatchObject({
    ok: false,
    code: "SharedEndpointsUnverified",
  });
  expect(aws.calls.at(-1)?.input).toEqual({ Filters: [{ Name: "vpc-endpoint-id", Values: [id] }] });
});

it("leaves reused endpoints outside the hub's checks, and an endpoint already gone is no refusal", async () => {
  const name = "wardensec-hub";
  const reused = fakeAws({
    ...stack(name, { VpcId: "vpc-0123456789abcdef0", ReuseEndpointIds: "vpce-0123456789abcdef0" }, {}),
  });
  await expect(sharedPrivateDns(reused, scope, stackId(name))).resolves.toEqual({ ok: true });
  expect(reused.calls.every(({ service }) => service === "cloudformation")).toBe(true);
  const gone = fakeAws({
    ...stack(
      name,
      { VpcId: "vpc-0123456789abcdef0" },
      { StsEndpoint: ["AWS::EC2::VPCEndpoint", "vpce-0123456789abcdef0"] },
    ),
    "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: [] }),
  });
  await expect(sharedPrivateDns(gone, scope, stackId(name))).resolves.toEqual({ ok: true });
});
