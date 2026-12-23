import { describe, expect, it } from "vitest";
import { AwsError } from "../awslite/http.js";
import type { StackResourceSummary } from "../awslite/svc/cloudformation.js";
import { accessDenied, makeCtx } from "../collectors/aws/__fixtures__/context.js";
import { s3EndpointPolicy } from "../install/s3-endpoint-policy.js";
import type { AccountId } from "../model/index.js";
import { checkS3Path, type S3PathCheckInput, type S3PathClients } from "./s3-path-check.js";

// The run's own re-check of the S3 gateway path, over recorded EC2 and CloudFormation shapes: the interfaces behind an
// endpoint the hub created, judged by the one judge setup uses, and the policy of an endpoint the hub reuses, judged as
// R5 judges it. Every refused or missing read is a gap on the receipt, never a pass and never a code.

const HUB = "111122223333" as AccountId;
const REGION = "eu-west-1";
const CLUSTER = "prod";
const GROUP = "wardensec";
const ORG = "o-abcdefghij";

const TABLE = "rtb-0aaaaaaaaaaaaaaa1";
const OTHER_TABLE = "rtb-0bbbbbbbbbbbbbbb1";
const SUBNET_A = "subnet-0aaaaaaaaaaaaaaa1";
const SUBNET_B = "subnet-0bbbbbbbbbbbbbbb1";
const CREATED_S3 = "vpce-0aaaaaaaaaaaaaaa1";
const HUB_STS = "vpce-0bbbbbbbbbbbbbbb1";
const REUSED_S3 = "vpce-0ccccccccccccccc1";
const HANDS_SG = "sg-0aaaaaaaaaaaaaaa1";
const CHECKS_SG = "sg-0bbbbbbbbbbbbbbb1";
const ENDPOINT_SG = "sg-0ccccccccccccccc1";
const CUSTOMER_SG = "sg-0ddddddddddddddd1";
const NODE = "i-0aaaaaaaaaaaaaaa1";
const STRANGER = "i-0bbbbbbbbbbbbbbb1";

const eniId = (n: number) => `eni-0${String(n).padStart(16, "0")}`;

interface RawEni {
  NetworkInterfaceId: string;
  SubnetId: string;
  InterfaceType: string;
  Attachment?: { InstanceId?: string };
  Groups: { GroupId: string }[];
}

const eni = (n: number, subnet: string, type: string, o: { instance?: string; groups?: string[] } = {}): RawEni => ({
  NetworkInterfaceId: eniId(n),
  SubnetId: subnet,
  InterfaceType: type,
  ...(o.instance === undefined ? {} : { Attachment: { InstanceId: o.instance } }),
  Groups: (o.groups ?? []).map((g) => ({ GroupId: g })),
});

// Warden's own: its node's interface, the gate's hands Lambda and an interface endpoint the hub created.
const OWN_NODE = eni(1, SUBNET_A, "interface", { instance: NODE, groups: [CUSTOMER_SG] });
const GATE_LAMBDA = eni(2, SUBNET_A, "lambda", { groups: [HANDS_SG] });
const HUB_ENDPOINT = eni(3, SUBNET_B, "vpc_endpoint", { groups: [CUSTOMER_SG] });
// Another workload's: an instance that is no node of Warden's, a Lambda, an interface endpoint and a trunk
// interface riding Warden's own node.
const STRANGER_INSTANCE = eni(11, SUBNET_A, "interface", { instance: STRANGER, groups: [CUSTOMER_SG] });
const STRANGER_LAMBDA = eni(12, SUBNET_B, "lambda", { groups: [CUSTOMER_SG] });
const STRANGER_ENDPOINT = eni(13, SUBNET_B, "vpc_endpoint", { groups: [CUSTOMER_SG, ENDPOINT_SG] });
const STRANGER_TRUNK = eni(14, SUBNET_A, "trunk", { instance: NODE, groups: [CUSTOMER_SG] });

type Refusal = Error | AwsError;

interface Estate {
  parameters: Record<string, string>;
  outputs: Record<string, string>;
  hubAbsent?: boolean;
  tables: { RouteTableId: string; Associations: { SubnetId?: string; Main?: boolean }[] }[];
  enis: RawEni[];
  instances: { InstanceId: string; Tags: { Key: string; Value: string }[] }[];
  endpoints: {
    VpcEndpointId: string;
    VpcEndpointType: string;
    ServiceName: string;
    State: string;
    PolicyDocument?: string;
    RouteTableIds?: string[];
    NetworkInterfaceIds?: string[];
  }[];
  resources: Record<string, Record<string, string>>;
  refuse: Partial<Record<string, Refusal>>;
  nodeGroup: string | null;
}

function createdEstate(enis: RawEni[], over: Partial<Estate> = {}): Estate {
  return {
    parameters: {
      ClusterName: CLUSTER,
      RouteTableIds: TABLE,
      ReuseS3EndpointId: "",
      ReuseEndpointIds: "",
      OrgId: ORG,
      SpokeRoleName: "Wardensec-Spoke-ReadOnly",
    },
    outputs: { VpceIds: `${HUB_STS},${CREATED_S3}` },
    tables: [{ RouteTableId: TABLE, Associations: [{ SubnetId: SUBNET_A }, { SubnetId: SUBNET_B }] }],
    enis,
    instances: [
      {
        InstanceId: NODE,
        Tags: [
          { Key: "eks:cluster-name", Value: CLUSTER },
          { Key: "eks:nodegroup-name", Value: GROUP },
          { Key: "Name", Value: "a customer tag value that is never carried" },
        ],
      },
      { InstanceId: STRANGER, Tags: [{ Key: "eks:cluster-name", Value: "batch" }] },
    ],
    endpoints: [
      {
        VpcEndpointId: HUB_STS,
        VpcEndpointType: "Interface",
        ServiceName: `com.amazonaws.${REGION}.sts`,
        State: "available",
        NetworkInterfaceIds: [eniId(3)],
      },
      {
        VpcEndpointId: CREATED_S3,
        VpcEndpointType: "Gateway",
        ServiceName: `com.amazonaws.${REGION}.s3`,
        State: "available",
        RouteTableIds: [TABLE],
      },
    ],
    resources: {
      "wardensec-gate": { HandsSecurityGroup: HANDS_SG },
      "wardensec-hub": { ChecksSecurityGroup: CHECKS_SG, EndpointSecurityGroup: ENDPOINT_SG },
    },
    refuse: {},
    nodeGroup: GROUP,
    ...over,
  };
}

const PINNED = JSON.stringify(s3EndpointPolicy({ orgId: ORG }, "aws", REGION, "Wardensec-Spoke-ReadOnly"));
// The same policy with the organisation pin taken off its broad statement: any principal, any bucket.
const UNPINNED = JSON.stringify({
  ...JSON.parse(PINNED),
  Statement: (JSON.parse(PINNED).Statement as Record<string, unknown>[]).map((s, i) =>
    i === 0 ? { Effect: "Allow", Principal: "*", Action: "*", Resource: "*" } : s,
  ),
});

function reusedEstate(policy: string | undefined, over: Partial<Estate> = {}): Estate {
  return createdEstate([STRANGER_INSTANCE, STRANGER_LAMBDA], {
    parameters: {
      ClusterName: CLUSTER,
      RouteTableIds: "",
      ReuseS3EndpointId: REUSED_S3,
      ReuseEndpointIds: "",
      OrgId: ORG,
      SpokeRoleName: "Wardensec-Spoke-ReadOnly",
    },
    outputs: { VpceIds: `${HUB_STS},${REUSED_S3}` },
    endpoints: [
      {
        VpcEndpointId: REUSED_S3,
        VpcEndpointType: "Gateway",
        ServiceName: `com.amazonaws.${REGION}.s3`,
        State: "available",
        ...(policy === undefined ? {} : { PolicyDocument: policy }),
      },
    ],
    ...over,
  });
}

const cfnRefusal = (code: string, status: number) =>
  new AwsError("cloudformation", "DescribeStacks", status === 403 ? "denied" : "precondition", status, code, null);

function filterValues(input: { Filters?: { Name?: string; Values?: string[] }[] }, name: string): string[] {
  return input.Filters?.find((f) => f.Name === name)?.Values ?? [];
}

// An answer as a promise, a throw as its rejection: the fakes answer at once, as a recording would.
const settle = <T>(answer: () => T): Promise<T> => new Promise((resolve) => resolve(answer()));

function clientsOf(e: Estate): { clients: S3PathClients; calls: string[] } {
  const calls: string[] = [];
  const refuse = (op: string) => {
    calls.push(op);
    const r = e.refuse[op];
    if (r !== undefined) throw r;
  };
  const clients: S3PathClients = {
    ec2: {
      send: (command: object) =>
        settle(() => {
          const op = command.constructor.name.replace(/Command$/, "");
          refuse(op);
          const input = (command as { input: { Filters?: { Name?: string; Values?: string[] }[] } }).input;
          switch (op) {
            case "DescribeRouteTables": {
              const ids = filterValues(input, "route-table-id");
              return { RouteTables: e.tables.filter((t) => ids.includes(t.RouteTableId)) };
            }
            case "DescribeNetworkInterfaces": {
              const ids = filterValues(input, "subnet-id");
              return { NetworkInterfaces: e.enis.filter((n) => ids.includes(n.SubnetId)) };
            }
            case "DescribeInstances": {
              const ids = filterValues(input, "instance-id");
              return { Reservations: [{ Instances: e.instances.filter((x) => ids.includes(x.InstanceId)) }] };
            }
            case "DescribeVpcEndpoints": {
              const ids = filterValues(input, "vpc-endpoint-id");
              return { VpcEndpoints: e.endpoints.filter((x) => ids.includes(x.VpcEndpointId)) };
            }
            default:
              throw new Error(`unexpected EC2 call ${op}`);
          }
        }),
    },
    cfn: {
      describeStacks: (name) =>
        settle(() => {
          refuse("DescribeStacks");
          if (name !== "wardensec-hub") throw new Error(`the run reads only the hub stack, not ${name}`);
          if (e.hubAbsent === true) throw cfnRefusal("ValidationError", 400);
          const pairs = (r: Record<string, string>) => Object.entries(r).map(([key, value]) => ({ key, value }));
          return {
            items: [
              {
                stackName: "wardensec-hub",
                parameters: pairs(e.parameters),
                outputs: pairs(e.outputs).map((o) => ({ ...o, exportName: null })),
              } as never,
            ],
            next: null,
          };
        }),
      describeStackResources: (stack, logical) =>
        settle(() => {
          refuse(`DescribeStackResources:${stack}`);
          const physical = e.resources[stack]?.[logical];
          if (physical === undefined) throw cfnRefusal("ValidationError", 400);
          const r: StackResourceSummary = {
            logicalResourceId: logical,
            physicalResourceId: physical,
            resourceType: "AWS::EC2::SecurityGroup",
            resourceStatus: "CREATE_COMPLETE",
          };
          return [r];
        }),
    },
  };
  return { clients, calls };
}

async function check(e: Estate) {
  const { ctx } = makeCtx({ account: HUB, region: REGION });
  const { clients, calls } = clientsOf(e);
  const nodeGroupReads: number[] = [];
  const input: S3PathCheckInput = {
    ctx,
    clients,
    partition: "aws",
    nodeGroup: () => {
      nodeGroupReads.push(1);
      return Promise.resolve(e.nodeGroup);
    },
  };
  const result = await checkS3Path(input);
  return { result, calls, nodeGroupReads: nodeGroupReads.length };
}

describe("the S3 path behind an endpoint the install created (VPCE_PATH_FOREIGN_INTERFACE)", () => {
  it("raises the code once for each foreign instance, Lambda, endpoint and trunk interface, with the owner fields read", async () => {
    const { result } = await check(
      createdEstate([OWN_NODE, STRANGER_INSTANCE, STRANGER_LAMBDA, STRANGER_ENDPOINT, STRANGER_TRUNK]),
    );
    expect(result.path).toBe("created");
    expect(result.gaps).toEqual([]);
    expect(result.receipt.status).toBe("OK");
    expect(result.signals.map((s) => [s.code, s.subject])).toEqual([
      ["VPCE_PATH_FOREIGN_INTERFACE", eniId(11)],
      ["VPCE_PATH_FOREIGN_INTERFACE", eniId(12)],
      ["VPCE_PATH_FOREIGN_INTERFACE", eniId(13)],
      ["VPCE_PATH_FOREIGN_INTERFACE", eniId(14)],
    ]);
    for (const s of result.signals) {
      expect(s.account).toBe(HUB);
      expect(s.region).toBe(REGION);
    }
    const [instance, lambda, endpoint, trunk] = result.signals;
    expect(instance?.facts).toEqual({
      interface: eniId(11),
      subnet: SUBNET_A,
      route_table: TABLE,
      interface_type: "interface",
      attached_instance: STRANGER,
      eks_cluster: "batch",
      eks_nodegroup: "none",
      groups: 1,
      group_1: CUSTOMER_SG,
      basis: "instance_not_node",
      estate_callers: "unchanged",
      unsigned_or_outside_callers: "aws_owned_buckets_only",
      next_step: "move_the_interface_or_rerun_a06",
    });
    expect(lambda?.facts).toMatchObject({
      interface: eniId(12),
      subnet: SUBNET_B,
      interface_type: "lambda",
      attached_instance: "none",
      groups: 1,
      group_1: CUSTOMER_SG,
      basis: "groups_not_own",
    });
    expect(lambda?.facts).not.toHaveProperty("eks_cluster");
    // One group of Warden's beside a customer's is not Warden's interface.
    expect(endpoint?.facts).toMatchObject({ interface_type: "vpc_endpoint", groups: 2, basis: "groups_not_own" });
    expect(trunk?.facts).toMatchObject({
      interface_type: "trunk",
      attached_instance: NODE,
      eks_cluster: CLUSTER,
      eks_nodegroup: GROUP,
      basis: "instance_not_node",
    });
    // No customer tag value is carried: only the two EKS tags are read off an instance.
    expect(JSON.stringify(result.signals)).not.toContain("customer tag value");
  });

  it("raises nothing for Warden's own node, gate Lambda and hub endpoint interfaces", async () => {
    const { result, calls } = await check(createdEstate([OWN_NODE, GATE_LAMBDA, HUB_ENDPOINT]));
    expect(result.signals).toEqual([]);
    expect(result.gaps).toEqual([]);
    expect(result.receipt.status).toBe("OK");
    expect(calls).toEqual([
      "DescribeStacks",
      "DescribeVpcEndpoints",
      "DescribeRouteTables",
      "DescribeNetworkInterfaces",
      "DescribeInstances",
      "DescribeStackResources:wardensec-gate",
      "DescribeStackResources:wardensec-hub",
      "DescribeStackResources:wardensec-hub",
    ]);
  });

  it("reads only the interfaces of the subnets the hub's route tables route, and nothing it does not need", async () => {
    const { result, calls, nodeGroupReads } = await check(
      createdEstate([OWN_NODE], {
        tables: [{ RouteTableId: TABLE, Associations: [{ SubnetId: SUBNET_A }] }],
        enis: [OWN_NODE, STRANGER_LAMBDA],
      }),
    );
    // The stranger sits in a subnet no table of the hub's routes: not this check's.
    expect(result.signals).toEqual([]);
    expect(result.gaps).toEqual([]);
    expect(calls).toEqual([
      "DescribeStacks",
      "DescribeVpcEndpoints",
      "DescribeRouteTables",
      "DescribeNetworkInterfaces",
      "DescribeInstances",
    ]);
    expect(nodeGroupReads).toBe(1);
  });

  // The hub creates its S3 gateway only when it creates the endpoints itself (ReuseEndpointIds empty) on route tables
  // it proved; the tables it carries are not the endpoint. Only an available S3 gateway among the hub's endpoints is.
  it("judges nothing behind the tables when the hub reuses the estate's interface endpoints and created no S3 gateway", async () => {
    const reusedInterfaces = createdEstate([STRANGER_INSTANCE, STRANGER_LAMBDA], {
      outputs: { VpceIds: HUB_STS },
      endpoints: [
        {
          VpcEndpointId: HUB_STS,
          VpcEndpointType: "Interface",
          ServiceName: `com.amazonaws.${REGION}.sts`,
          State: "available",
          NetworkInterfaceIds: [eniId(3)],
        },
      ],
    });
    reusedInterfaces.parameters.ReuseEndpointIds = HUB_STS;
    const { result, calls } = await check(reusedInterfaces);
    expect(result.path).toBe("none");
    expect(result.signals).toEqual([]);
    expect(result.gaps).toEqual([]);
    expect(calls).toEqual(["DescribeStacks"]);
  });

  it("judges nothing when no available S3 gateway is among the hub's endpoints, whatever tables it carries", async () => {
    for (const gone of [[], [{ State: "deleted" }], [{ ServiceName: `com.amazonaws.${REGION}.s3express` }]]) {
      const base = createdEstate([STRANGER_INSTANCE]);
      const endpoints = [
        ...base.endpoints.filter((x) => x.VpcEndpointId !== CREATED_S3),
        ...gone.map((g) => ({ ...(base.endpoints[1] as Estate["endpoints"][number]), ...g })),
      ];
      const { result, calls } = await check({ ...base, endpoints });
      expect(result.path, JSON.stringify(gone)).toBe("none");
      expect(result.signals).toEqual([]);
      expect(result.gaps).toEqual([]);
      expect(calls).toEqual(["DescribeStacks", "DescribeVpcEndpoints"]);
    }
  });

  it("judges the interfaces behind the gateway's own route tables, not the tables the parameter names", async () => {
    const e = createdEstate([STRANGER_INSTANCE, STRANGER_LAMBDA], {
      tables: [
        { RouteTableId: TABLE, Associations: [{ SubnetId: SUBNET_A }] },
        { RouteTableId: OTHER_TABLE, Associations: [{ SubnetId: SUBNET_B }] },
      ],
    });
    e.endpoints = e.endpoints.map((x) => (x.VpcEndpointId === CREATED_S3 ? { ...x, RouteTableIds: [OTHER_TABLE] } : x));
    const { result } = await check(e);
    expect(result.path).toBe("created");
    expect(result.signals.map((s) => [s.subject, s.facts?.route_table])).toEqual([[eniId(12), OTHER_TABLE]]);
  });

  it("holds the path unread when the hub's endpoints cannot be read", async () => {
    const { result, calls } = await check(
      createdEstate([STRANGER_INSTANCE], { refuse: { DescribeVpcEndpoints: accessDenied("UnauthorizedOperation") } }),
    );
    expect(result.path).toBe("unread");
    expect(result.signals).toEqual([]);
    expect(result.gaps[0]).toMatch(/could not read the endpoints the hub created/);
    expect(result.receipt.expected_actions_denied).toContain("ec2:DescribeVpcEndpoints");
    expect(calls).toEqual(["DescribeStacks", "DescribeVpcEndpoints"]);
  });

  it("checks nothing when the hub created no S3 endpoint and reuses none", async () => {
    const e = createdEstate([STRANGER_INSTANCE]);
    e.parameters.RouteTableIds = "";
    const { result, calls } = await check(e);
    expect(result.path).toBe("none");
    expect(result.signals).toEqual([]);
    expect(result.gaps).toEqual([]);
    expect(result.receipt.status).toBe("OK");
    expect(calls).toEqual(["DescribeStacks"]);
  });
});

describe("a refused or missing read is a gap, never a pass and never the code", () => {
  it("holds the interfaces unread when DescribeNetworkInterfaces is refused, and names the action", async () => {
    const { result } = await check(
      createdEstate([STRANGER_INSTANCE], {
        refuse: { DescribeNetworkInterfaces: accessDenied("UnauthorizedOperation") },
      }),
    );
    expect(result.signals).toEqual([]);
    expect(result.gaps).toHaveLength(1);
    expect(result.gaps[0]).toMatch(/could not read the network interfaces/);
    expect(result.receipt.status).toBe("PARTIAL");
    expect(result.receipt.reason).toBe("AccessDenied");
    expect(result.receipt.expected_actions_denied).toContain("ec2:DescribeNetworkInterfaces");
  });

  it("is unread when the hub stack cannot be read or does not exist", async () => {
    const refused = await check(
      createdEstate([STRANGER_INSTANCE], { refuse: { DescribeStacks: cfnRefusal("AccessDenied", 403) } }),
    );
    expect(refused.result.path).toBe("unread");
    expect(refused.result.signals).toEqual([]);
    expect(refused.result.receipt.status).toBe("PARTIAL");
    expect(refused.result.receipt.expected_actions_denied).toContain("cloudformation:DescribeStacks");
    expect(refused.calls).toEqual(["DescribeStacks"]);
    const absent = await check(createdEstate([STRANGER_INSTANCE], { hubAbsent: true }));
    expect(absent.result.path).toBe("unread");
    expect(absent.result.gaps[0]).toMatch(/wardensec-hub/);
    expect(absent.result.receipt.status).toBe("PARTIAL");
  });

  it("holds the route tables unread when DescribeRouteTables is refused, and a main table as a gap", async () => {
    const refused = await check(
      createdEstate([STRANGER_INSTANCE], { refuse: { DescribeRouteTables: accessDenied("UnauthorizedOperation") } }),
    );
    expect(refused.result.signals).toEqual([]);
    expect(refused.result.receipt.status).toBe("PARTIAL");
    expect(refused.calls).not.toContain("DescribeNetworkInterfaces");
    const main = await check(
      createdEstate([STRANGER_INSTANCE], {
        tables: [{ RouteTableId: TABLE, Associations: [{ Main: true }, { SubnetId: SUBNET_A }] }],
      }),
    );
    expect(main.result.signals).toEqual([]);
    expect(main.result.gaps[0]).toMatch(/main route table/);
    expect(main.result.receipt.status).toBe("PARTIAL");
  });

  it("judges no instance interface when the instances, or the node group the scan runs on, could not be read", async () => {
    const instances = await check(
      createdEstate([OWN_NODE, STRANGER_INSTANCE], {
        refuse: { DescribeInstances: accessDenied("UnauthorizedOperation") },
      }),
    );
    expect(instances.result.signals).toEqual([]);
    expect(instances.result.gaps).toHaveLength(1);
    expect(instances.result.receipt.expected_actions_denied).toContain("ec2:DescribeInstances");
    const group = await check(createdEstate([OWN_NODE, STRANGER_INSTANCE], { nodeGroup: null }));
    expect(group.result.signals).toEqual([]);
    expect(group.result.gaps[0]).toMatch(/node group/);
    expect(group.result.receipt.status).toBe("PARTIAL");
    expect(group.calls).not.toContain("DescribeInstances");
  });

  it("still names a measured stranger beside an interface it could not judge", async () => {
    const { result } = await check(
      createdEstate([OWN_NODE, STRANGER_LAMBDA], {
        refuse: { DescribeInstances: accessDenied("UnauthorizedOperation") },
      }),
    );
    expect(result.signals.map((s) => s.subject)).toEqual([eniId(12)]);
    expect(result.gaps).toHaveLength(1);
    expect(result.receipt.status).toBe("PARTIAL");
  });

  it("judges no Lambda or endpoint interface when Warden's own security groups could not be read", async () => {
    const { result } = await check(
      createdEstate([GATE_LAMBDA, STRANGER_LAMBDA], {
        refuse: { "DescribeStackResources:wardensec-gate": cfnRefusal("AccessDenied", 403) },
      }),
    );
    expect(result.signals).toEqual([]);
    expect(result.gaps[0]).toMatch(/security groups/);
    expect(result.receipt.status).toBe("PARTIAL");
    expect(result.receipt.expected_actions_denied).toContain("cloudformation:DescribeStackResources");
  });

  it("counts a stack or group that does not exist as holding none, which is a measured answer", async () => {
    const e = createdEstate([GATE_LAMBDA]);
    e.resources = { "wardensec-hub": { ChecksSecurityGroup: CHECKS_SG, EndpointSecurityGroup: ENDPOINT_SG } };
    const { result } = await check(e);
    expect(result.signals.map((s) => [s.subject, s.facts?.basis])).toEqual([[eniId(2), "groups_not_own"]]);
    expect(result.gaps).toEqual([]);
  });
});

describe("an endpoint the install reuses: its policy is judged as R5 judges it (VPCE_POLICY_UNPINNED)", () => {
  it("raises VPCE_POLICY_UNPINNED when the reused endpoint's policy lost the organization pin", async () => {
    const { result, calls } = await check(reusedEstate(UNPINNED));
    expect(result.path).toBe("reused");
    expect(result.gaps).toEqual([]);
    expect(result.signals).toEqual([
      {
        code: "VPCE_POLICY_UNPINNED",
        account: HUB,
        region: REGION,
        subject: REUSED_S3,
        facts: { endpoint: REUSED_S3, reused: true, why: "unpinned", pin: "organization" },
      },
    ]);
    // A reused endpoint's routes are the customer's: no interface is read behind it.
    expect(calls).toEqual(["DescribeStacks", "DescribeVpcEndpoints"]);
  });

  it("raises nothing for a reused endpoint that keeps the pin", async () => {
    const { result } = await check(reusedEstate(PINNED));
    expect(result.signals).toEqual([]);
    expect(result.gaps).toEqual([]);
    expect(result.receipt.status).toBe("OK");
  });

  it("calls the default full-access policy unpinned, and judges a single-account install against its accounts", async () => {
    const none = await check(reusedEstate(undefined));
    expect(none.result.signals.map((s) => s.facts?.why)).toEqual(["unpinned"]);
    const accounts = JSON.stringify(
      s3EndpointPolicy({ accounts: [HUB, "444455556666"] }, "aws", REGION, "Wardensec-Spoke-ReadOnly"),
    );
    const e = reusedEstate(accounts);
    e.parameters.OrgId = "";
    e.parameters.WitnessAccountId = "444455556666";
    const single = await check(e);
    expect(single.result.signals).toEqual([]);
    expect(single.result.gaps).toEqual([]);
  });

  it("holds the policy unread when the endpoint read is refused, the endpoint is gone, or the pin cannot be known", async () => {
    const refused = await check(
      reusedEstate(UNPINNED, { refuse: { DescribeVpcEndpoints: accessDenied("UnauthorizedOperation") } }),
    );
    expect(refused.result.signals).toEqual([]);
    expect(refused.result.receipt.status).toBe("PARTIAL");
    expect(refused.result.receipt.expected_actions_denied).toContain("ec2:DescribeVpcEndpoints");
    const gone = await check(reusedEstate(UNPINNED, { endpoints: [] }));
    expect(gone.result.signals).toEqual([]);
    expect(gone.result.gaps[0]).toMatch(/no longer exists/);
    expect(gone.result.receipt.status).toBe("PARTIAL");
    const badOrg = reusedEstate(UNPINNED);
    badOrg.parameters.OrgId = "not-an-org";
    const unknown = await check(badOrg);
    expect(unknown.result.signals).toEqual([]);
    expect(unknown.result.receipt.status).toBe("PARTIAL");
  });
});
