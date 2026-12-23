import { describe, expect, it } from "vitest";
import { AwsError } from "../awslite/http.js";
import type { Page } from "../awslite/protocol.js";
import type { Stack, StackResourceSummary } from "../awslite/svc/cloudformation.js";
import type { Instance, NetworkInterface, RouteTable, VpcEndpoint } from "../awslite/svc/ec2.js";
import { pinReads, type RouteTableReadPorts, routeTableIdsDerived, routeTableReads } from "./value-reads.js";

// The hub plan's RouteTableIds, judged by the gate on its own reads with the one S3 path judge setup uses: the hub
// stack's tables while the proof holds for them, none (the endpoint goes) when it fails, and not read when any read the
// proof rests on is refused. The live value is never carried forward unjudged.

const REGION = "eu-west-1";
const ACCOUNT = "111122223333";
const CLUSTER_ARN = `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/prod-eks`;
const VPC = "vpc-0123456789abcdef0";
const N1 = "subnet-0aaaaaaaaaaaaaaa1";
const N2 = "subnet-0aaaaaaaaaaaaaaa2";
const OTHER = "subnet-0bbbbbbbbbbbbbbb1";
const T1 = "rtb-0aaaaaaaaaaaaaaa1";
const T2 = "rtb-0aaaaaaaaaaaaaaa2";
const T_OTHER = "rtb-0bbbbbbbbbbbbbbb1";
const T_MAIN = "rtb-0aaaaaaaaaaaaaaa9";
const STS_VPCE = "vpce-0e00000000000000a";
const S3_VPCE = "vpce-0e00000000000000b";
const SG_HANDS = "sg-0a0000000000000a1";
const SG_CHECKS = "sg-0a0000000000000a2";
const SG_ENDPOINTS = "sg-0a0000000000000a3";
const NODE1 = "i-0aaaaaaaaaaaaaaa1";
const NODE2 = "i-0aaaaaaaaaaaaaaa2";
const NODE_TAGS = { "eks:cluster-name": "prod-eks", "eks:nodegroup-name": "wardensec" };

const denied = (service: string, op: string) => new AwsError(service, op, "denied", 403, "AccessDenied", null);
const absent = (op: string) => new AwsError("cloudformation", op, "client", 400, "ValidationError", null);

const eni = (
  id: string,
  subnetId: string,
  interfaceType: string,
  o: { instance?: string; groups?: readonly string[] } = {},
): NetworkInterface => ({
  networkInterfaceId: id,
  ownerId: ACCOUNT,
  vpcId: VPC,
  subnetId,
  status: "in-use",
  interfaceType,
  requesterManaged: false,
  description: null,
  privateIpAddress: "10.0.1.10",
  sourceDestCheck: true,
  attachment: o.instance === undefined ? null : { attachmentId: null, instanceId: o.instance, deviceIndex: 0 },
  groups: (o.groups ?? []).map((groupId) => ({ groupId, groupName: null })),
  tags: [],
});

const endpoint = (
  id: string,
  type: "Interface" | "Gateway",
  service: string,
  o: { tables?: readonly string[]; enis?: readonly string[] } = {},
): VpcEndpoint => ({
  vpcEndpointId: id,
  vpcEndpointType: type,
  vpcId: VPC,
  serviceName: `com.amazonaws.${REGION}.${service}`,
  state: "available",
  ownerId: ACCOUNT,
  networkInterfaceIds: o.enis ?? [],
  subnetIds: [],
  groups: [],
  routeTableIds: o.tables ?? [],
});

const stack = (name: string, params: Record<string, string>, outputs: Record<string, string> = {}): Stack => ({
  stackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/2f1c5a80-0000-4000-8000-000000000001`,
  stackName: name,
  stackStatus: "UPDATE_COMPLETE",
  creationTime: new Date("2026-09-01T10:00:00Z"),
  lastUpdatedTime: null,
  changeSetId: null,
  roleArn: null,
  enableTerminationProtection: false,
  driftStatus: null,
  capabilities: [],
  parameters: Object.entries({ InstallId: "abcdefgh", ...params }).map(([key, value]) => ({ key, value })),
  outputs: Object.entries(outputs).map(([key, value]) => ({ key, value, exportName: null })),
  tags: [{ key: "wardensec:install", value: "abcdefgh" }],
});

/** A VPC whose two node route tables carry nothing but Warden's own interfaces, and the stacks that say so. */
function world() {
  const w = {
    stacks: new Map<string, Stack>([
      [
        "wardensec-hub",
        stack(
          "wardensec-hub",
          { RouteTableIds: `${T1},${T2}`, ReuseS3EndpointId: "" },
          { VpceIds: `${STS_VPCE},${S3_VPCE}` },
        ),
      ],
      ["wardensec-cluster", stack("wardensec-cluster", { NodeSubnetIds: `${N1},${N2}`, NodeGroupName: "wardensec" })],
    ]),
    tables: [
      { routeTableId: T1, vpcId: VPC, associations: [{ subnetId: N1, main: false }] },
      { routeTableId: T2, vpcId: VPC, associations: [{ subnetId: N2, main: false }] },
      { routeTableId: T_OTHER, vpcId: VPC, associations: [{ subnetId: OTHER, main: false }] },
      { routeTableId: T_MAIN, vpcId: VPC, associations: [{ subnetId: null, main: true }] },
    ] as RouteTable[],
    endpoints: [
      endpoint(STS_VPCE, "Interface", "sts", { enis: ["eni-0e0000000000000e1"] }),
      endpoint(S3_VPCE, "Gateway", "s3", { tables: [T1, T2] }),
    ],
    enis: [
      eni("eni-0c0000000000000n1", N1, "interface", { instance: NODE1 }),
      eni("eni-0c0000000000000n2", N2, "interface", { instance: NODE2 }),
      eni("eni-0e0000000000000e1", N1, "vpc_endpoint", { groups: [SG_ENDPOINTS] }),
      eni("eni-0f0000000000000l1", N2, "lambda", { groups: [SG_HANDS] }),
      eni("eni-0d0000000000000x1", OTHER, "interface", { instance: "i-0ddddddddddddddd1" }),
    ],
    instances: new Map<string, Record<string, string>>([
      [NODE1, NODE_TAGS],
      [NODE2, NODE_TAGS],
      ["i-0ddddddddddddddd1", { Name: "orders" }],
    ]),
    resources: new Map<string, string>([
      ["wardensec-gate/HandsSecurityGroup", SG_HANDS],
      ["wardensec-hub/ChecksSecurityGroup", SG_CHECKS],
      ["wardensec-hub/EndpointSecurityGroup", SG_ENDPOINTS],
    ]),
    /** Operations to refuse, as `service:Operation`. */
    refuse: new Set<string>(),
    calls: [] as string[],
  };
  const page = <T>(items: readonly T[]): Page<T> => ({ items, next: null });
  const call = (service: string, op: string): Promise<void> => {
    w.calls.push(`${service}:${op}`);
    return w.refuse.has(`${service}:${op}`) ? Promise.reject(denied(service, op)) : Promise.resolve();
  };
  const ports: RouteTableReadPorts = {
    scope: { account: ACCOUNT, region: REGION, partition: "aws", install: "abcdefgh" },
    clusterArn: CLUSTER_ARN,
    eks: {
      async describeCluster(name) {
        await call("eks", "DescribeCluster");
        return {
          name,
          arn: `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/${name}`,
          vpcId: VPC,
          subnetIds: [N1, N2],
          clusterSecurityGroupId: "sg-0123456789abcdef0",
        } as never;
      },
    },
    cfn: {
      async describeStacks(name) {
        await call("cloudformation", "DescribeStacks");
        const s = w.stacks.get(String(name));
        if (s === undefined) throw absent("DescribeStacks");
        return page([s]);
      },
      async describeStackResources(name, logical) {
        await call("cloudformation", `DescribeStackResources ${name}/${logical}`);
        if (w.refuse.has("cloudformation:DescribeStackResources")) throw denied("cloudformation", "x");
        if (!w.stacks.has(name) && name !== "wardensec-gate") throw absent("DescribeStackResources");
        const physical = w.resources.get(`${name}/${logical}`);
        const out: StackResourceSummary[] =
          physical === undefined
            ? []
            : [
                {
                  logicalResourceId: String(logical),
                  physicalResourceId: physical,
                  resourceType: "AWS::EC2::SecurityGroup",
                  resourceStatus: "CREATE_COMPLETE",
                },
              ];
        return out;
      },
    },
    ec2: {
      async describeRouteTables(vpcId) {
        await call("ec2", "DescribeRouteTables");
        return page(w.tables.filter((t) => t.vpcId === vpcId));
      },
      async describeVpcEndpoints(q) {
        await call("ec2", "DescribeVpcEndpoints");
        expect(q).toEqual({ vpcId: VPC });
        return page(w.endpoints);
      },
      async describeNetworkInterfaces(q) {
        await call("ec2", "DescribeNetworkInterfaces");
        const subnets = q.filters?.find((f) => f.name === "subnet-id")?.values ?? [];
        return page(w.enis.filter((n) => subnets.includes(n.subnetId as string)));
      },
      async describeInstances(ids) {
        await call("ec2", "DescribeInstances");
        return page(
          ids.flatMap((id): Instance[] => {
            const tags = w.instances.get(id);
            if (tags === undefined) return [];
            return [
              {
                instanceId: id,
                ownerId: ACCOUNT,
                state: "running",
                vpcId: VPC,
                subnetId: N1,
                instanceProfileArn: null,
                networkInterfaces: [],
                metadataOptions: null,
                tags: Object.entries(tags).map(([key, value]) => ({ key, value })),
              },
            ];
          }),
        );
      },
    },
  };
  return { w, ports };
}

describe("the gate's producer for the hub's RouteTableIds (estate ec2.routeTableIds)", () => {
  it("proof holds: the hub stack's tables, read through the same facts setup reads", async () => {
    const { w, ports } = world();
    expect(await routeTableReads(ports)).toEqual({ ok: true, value: [T1, T2] });
    // Warden's own groups, each named by its stack and logical id.
    expect(w.calls.filter((c) => c.startsWith("cloudformation:DescribeStackResources")).sort()).toEqual([
      "cloudformation:DescribeStackResources wardensec-gate/HandsSecurityGroup",
      "cloudformation:DescribeStackResources wardensec-hub/ChecksSecurityGroup",
      "cloudformation:DescribeStackResources wardensec-hub/EndpointSecurityGroup",
    ]);
    // Only the node subnets' interfaces are asked for, and only their instances.
    expect(w.calls).toContain("ec2:DescribeInstances");
  });

  it("proof fails: an interface that is not Warden's in a node subnet gives the removal setup would plan", async () => {
    const stranger = world();
    stranger.w.enis.push(eni("eni-0d0000000000000x2", N1, "interface", { instance: "i-0ddddddddddddddd1" }));
    expect(await routeTableReads(stranger.ports)).toEqual({ ok: true, value: [] });
    const lambda = world();
    lambda.w.enis.push(eni("eni-0d0000000000000x3", N2, "lambda", { groups: ["sg-0ddddddddddddddd1"] }));
    expect(await routeTableReads(lambda.ports)).toEqual({ ok: true, value: [] });
    // A node subnet that shares its table with another workload's subnet.
    const shared = world();
    shared.w.tables[0] = {
      routeTableId: T1,
      vpcId: VPC,
      associations: [N1, OTHER].map((subnetId) => ({ subnetId, main: false })),
    };
    expect(await routeTableReads(shared.ports)).toEqual({ ok: true, value: [] });
  });

  it("proof fails: another S3 gateway already routing the node tables is the customer's path, and the hub's goes", async () => {
    const { w, ports } = world();
    w.endpoints.push(endpoint("vpce-0c00000000000000c", "Gateway", "s3", { tables: [T1] }));
    expect(await routeTableReads(ports)).toEqual({ ok: true, value: [] });
    // Two such gateways: setup refuses to plan, and so does the gate.
    w.endpoints.push(endpoint("vpce-0c00000000000000d", "Gateway", "s3", { tables: [T2] }));
    const got = await routeTableReads(ports);
    expect(got.ok).toBe(false);
  });

  it("read refused: any read the proof rests on gives not read, never the stack's live value", async () => {
    for (const op of [
      "ec2:DescribeInstances",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeRouteTables",
      "ec2:DescribeVpcEndpoints",
      "eks:DescribeCluster",
      "cloudformation:DescribeStacks",
      "cloudformation:DescribeStackResources",
    ]) {
      const { w, ports } = world();
      w.refuse.add(op);
      const got = await routeTableReads(ports);
      expect(got, op).toMatchObject({ ok: false, notRead: expect.stringMatching(/^not read: /) });
    }
  });

  it("is not read when the hub or cluster stack is absent or names its subnets or tables out of shape", async () => {
    for (const change of [
      (w: ReturnType<typeof world>["w"]) => w.stacks.delete("wardensec-hub"),
      (w: ReturnType<typeof world>["w"]) => w.stacks.delete("wardensec-cluster"),
      (w: ReturnType<typeof world>["w"]) =>
        w.stacks.set(
          "wardensec-cluster",
          stack("wardensec-cluster", { NodeSubnetIds: "subnet-x", NodeGroupName: "wardensec" }),
        ),
      (w: ReturnType<typeof world>["w"]) =>
        w.stacks.set(
          "wardensec-cluster",
          stack("wardensec-cluster", { NodeSubnetIds: `${N1},${N2}`, NodeGroupName: "" }),
        ),
      (w: ReturnType<typeof world>["w"]) =>
        w.stacks.set("wardensec-hub", stack("wardensec-hub", { RouteTableIds: "main", ReuseS3EndpointId: "" })),
    ]) {
      const { w, ports } = world();
      change(w);
      expect((await routeTableReads(ports)).ok).toBe(false);
    }
  });

  it("keeps only the hub's tables the proof holds for: a table it never proved is dropped, never added", async () => {
    const extra = world();
    extra.w.stacks.set(
      "wardensec-hub",
      stack(
        "wardensec-hub",
        { RouteTableIds: `${T1},${T_OTHER}`, ReuseS3EndpointId: "" },
        { VpceIds: `${STS_VPCE},${S3_VPCE}` },
      ),
    );
    expect(await routeTableReads(extra.ports)).toEqual({ ok: true, value: [T1] });
    // A hub that names none keeps none, whatever the VPC would allow, and reads nothing for it.
    const none = world();
    none.w.stacks.set("wardensec-hub", stack("wardensec-hub", { RouteTableIds: "", ReuseS3EndpointId: "" }));
    expect(await routeTableReads(none.ports)).toEqual({ ok: true, value: [] });
    expect(none.w.calls.filter((c) => c.startsWith("ec2:"))).toEqual([]);
  });

  it("counts a group as Warden's only when its own stack holds it: a stack that is not there holds none", async () => {
    const { w, ports } = world();
    w.resources.delete("wardensec-gate/HandsSecurityGroup");
    expect(await routeTableReads(ports)).toEqual({ ok: true, value: [] });
  });
});

describe("the judged value, through the hub's registered source (param-sources RouteTableIds)", () => {
  const ctx = { region: REGION, accountId: ACCOUNT };
  it("is the tables as CloudFormation takes them, empty for the removal, and not read when unread", () => {
    expect(routeTableIdsDerived({ ok: true, value: [T1, T2] }, ctx)).toEqual({ ok: true, value: `${T1},${T2}` });
    expect(routeTableIdsDerived({ ok: true, value: [] }, ctx)).toEqual({ ok: true, value: "" });
    expect(routeTableIdsDerived({ ok: false, notRead: "not read: the instances" }, ctx)).toEqual({
      ok: false,
      notRead: "not read: the instances",
    });
    expect(routeTableIdsDerived({ ok: true, value: ["main"] }, ctx)).toEqual({
      ok: false,
      notRead: "refused: RouteTableIds",
    });
  });
});

describe("the gate's own pin reads", () => {
  const unread = (): Promise<never> => Promise.reject(absent("Describe"));
  const ports = (arn: string) => ({
    region: REGION,
    clusterArn: CLUSTER_ARN,
    eks: {
      describeCluster: async (name: string) =>
        ({
          name,
          arn,
          version: "1.35",
          vpcId: VPC,
          subnetIds: [N1],
          clusterSecurityGroupId: "sg-0123456789abcdef0",
        }) as never,
    },
    ec2: {
      describeNetworkInterfaces: unread,
      describeVpcEndpoints: unread,
      describeManagedPrefixLists: unread,
      getManagedPrefixListEntries: unread,
    },
    handsRead: unread,
    vpceIds: null,
  });

  // Live: kube.plan stopped on "not read: vpc endpoint vpce-066337012b46537ba", the hub's available iam endpoint.
  it("pins the hub's iam endpoint, named com.amazonaws.iam, with the regional ones", async () => {
    const IAM = "vpce-066337012b46537ba";
    const STS = "vpce-0123456789abcdef1";
    const nic = (id: string, vpce: string, ip: string): NetworkInterface => ({
      ...eni(id, N1, "vpc_endpoint"),
      requesterManaged: true,
      description: `VPC Endpoint Interface ${vpce}`,
      privateIpAddress: ip,
    });
    const rows = [
      {
        ...endpoint(IAM, "Interface", "x", { enis: ["eni-0a000000000000001"] }),
        serviceName: "com.amazonaws.iam",
      },
      endpoint(STS, "Interface", "sts", { enis: ["eni-0a000000000000002"] }),
    ];
    const runtime = "vpce-0123456789abcdef2";
    rows.push(endpoint(runtime, "Interface", "bedrock-runtime", { enis: ["eni-0a000000000000003"] }));
    const enis = [
      nic("eni-0a000000000000001", IAM, "10.0.1.31"),
      nic("eni-0a000000000000002", STS, "10.0.1.32"),
      nic("eni-0a000000000000003", runtime, "10.0.1.33"),
    ];
    const page = <T>(items: readonly T[]) => ({ items, next: null });
    const base = ports(CLUSTER_ARN);
    const estate = await pinReads({
      ...base,
      ec2: {
        ...base.ec2,
        describeVpcEndpoints: async () => page(rows),
        describeNetworkInterfaces: async (q: { ids?: readonly string[] }) =>
          page(enis.filter((n) => (q.ids ?? []).includes(n.networkInterfaceId))),
      },
      vpceIds: `${IAM},${STS},${runtime}`,
    } as never);
    expect(estate["network.endpointServices"]).toEqual({ ok: true, value: ["iam", "sts"] });
    expect(estate["network.vpceIps"]).toEqual({ ok: true, value: ["10.0.1.31/32", "10.0.1.32/32", "10.0.1.33/32"] });
  });

  it("reads the cluster's VPC, which the console's TargetGroupBinding names, from the cluster it is pointed at alone", async () => {
    const estate = await pinReads(ports(CLUSTER_ARN));
    expect(estate["eks.vpcId"]).toEqual({ ok: true, value: VPC });
    expect(estate["eks.kubernetesMinor"]).toEqual({ ok: true, value: "v1.35" });
    const other = await pinReads(ports(`arn:aws:eks:${REGION}:${ACCOUNT}:cluster/other`));
    expect(other["eks.vpcId"]).toMatchObject({ ok: false });
  });
});
