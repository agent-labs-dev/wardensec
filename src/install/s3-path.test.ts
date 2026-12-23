import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { awsOwnedStatement, estateCallersStatement, s3EndpointPolicy } from "./s3-endpoint-policy.js";
import {
  AWS_OWNED_ACTION,
  AWS_OWNED_BUCKET_PATHS,
  AWS_OWNED_SID,
  awsOwnedBucketArns,
  candidateTables,
  classifyS3Endpoints,
  type EniFact,
  hubEndpointJudgement,
  judgeInterfaces,
  judgeS3EndpointPolicy,
  nodeTablesOf,
  planS3Path,
  proofOf,
  type S3PathFacts,
  type S3Proof,
  wardenOnlyTables,
  wardenRoleArnPatterns,
} from "./s3-path.js";

// The one judge of Warden's S3 gateway path, over facts alone: setup's proof, the per-interface judgement the run
// names strangers by, the plan setup and the gate's producer reach, and the endpoint-policy judgement.

const WD_SUBNET = "subnet-0aaaaaaaaaaaaaaa1";
const OTHER_SUBNET = "subnet-0ccccccccccccccc1";
const SECOND_SUBNET = "subnet-0ddddddddddddddd1";
const WD_TABLE = "rtb-0abcdef012345678a";
const MAIN_TABLE = "rtb-0abcdef012345678b";
const SECOND_TABLE = "rtb-0abcdef012345678c";
const NODE = "i-0123456789abcdef0";
const STRANGER = "i-0fedcba9876543210";
const OTHER_CLUSTER_NODE = "i-0aaaabbbbccccdddd";
const GATE_GROUP = "sg-0aaaaaaaaaaaaaaa1";
const CUSTOMER_GROUP = "sg-0bbbbbbbbbbbbbbb1";
const HUB_ENDPOINT_ENI = "eni-0123456789abcdef9";
const NODE_GATEWAY = "vpce-0123456789abcdef7";
const OTHER_GATEWAY = "vpce-0123456789abcdef9";

const eni = (n: number, more: Partial<EniFact> = {}): EniFact => ({
  id: `eni-0123456789abcdef${n}`,
  subnetId: WD_SUBNET,
  interfaceType: "interface",
  instanceId: null,
  groupIds: [],
  ...more,
});
const nodeEni = eni(0, { instanceId: NODE });

const TAGS = new Map<string, Record<string, string>>([
  [NODE, { "eks:cluster-name": "demo-cluster", "eks:nodegroup-name": "wardensec", Name: "node" }],
  [OTHER_CLUSTER_NODE, { "eks:cluster-name": "other-cluster", "eks:nodegroup-name": "wardensec" }],
  [STRANGER, { Name: "web" }],
]);

function facts(over: Partial<S3PathFacts> = {}): S3PathFacts {
  return {
    tables: [
      { id: MAIN_TABLE, main: true, subnetIds: [] },
      { id: WD_TABLE, main: false, subnetIds: [WD_SUBNET] },
    ],
    nodeSubnetIds: [WD_SUBNET],
    foreignRoutedTables: new Set(),
    enis: [nodeEni],
    ownEndpointEnis: new Set(),
    instanceTags: TAGS,
    wardenGroups: new Set([GATE_GROUP]),
    cluster: "demo-cluster",
    nodeGroup: "wardensec",
    ...over,
  };
}

describe("setup's proof that a route table carries only Warden's interfaces", () => {
  it("proves the node table when it carries only Warden's node", () => {
    expect(wardenOnlyTables(facts())).toEqual({ tables: [WD_TABLE] });
  });

  it("refuses a table that also routes another subnet", () => {
    const shared = facts({
      tables: [
        { id: MAIN_TABLE, main: true, subnetIds: [] },
        { id: WD_TABLE, main: false, subnetIds: [WD_SUBNET, OTHER_SUBNET] },
      ],
    });
    expect(wardenOnlyTables(shared)).toEqual({
      tables: [],
      why: `${WD_TABLE} also routes ${OTHER_SUBNET}, which is not a Warden node subnet`,
    });
  });

  it("refuses a node subnet that uses the main table, explicitly or by having no association", () => {
    const explicit = facts({
      tables: [
        { id: MAIN_TABLE, main: true, subnetIds: [WD_SUBNET] },
        { id: WD_TABLE, main: false, subnetIds: [] },
      ],
    });
    expect(wardenOnlyTables(explicit)).toEqual({ tables: [], why: `${MAIN_TABLE} is the VPC's main route table` });
    const implicit = facts({ tables: [{ id: MAIN_TABLE, main: true, subnetIds: [] }] });
    expect(wardenOnlyTables(implicit)).toEqual({
      tables: [],
      why: "a Warden node subnet uses the VPC's main route table, which every unassociated subnet shares",
    });
  });

  it("refuses when the cluster stack names no node subnet", () => {
    expect(wardenOnlyTables(facts({ nodeSubnetIds: [] }))).toEqual({
      tables: [],
      why: "the cluster stack names no Warden node subnet",
    });
  });

  it("refuses the node table when another gateway endpoint already routes it", () => {
    expect(wardenOnlyTables(facts({ foreignRoutedTables: new Set([WD_TABLE]) }))).toEqual({
      tables: [],
      why: `${WD_TABLE} already routes S3 through another gateway endpoint`,
    });
    expect(wardenOnlyTables(facts({ foreignRoutedTables: new Set([MAIN_TABLE]) }))).toEqual({ tables: [WD_TABLE] });
  });

  it("refuses another instance, a node of another cluster and the control plane's interface", () => {
    const stranger = wardenOnlyTables(facts({ enis: [nodeEni, eni(1, { instanceId: STRANGER })] }));
    expect(stranger).toEqual({
      tables: [],
      why: `${WD_SUBNET} carries eni-0123456789abcdef1 (interface), which is not one of Warden's`,
    });
    const other = wardenOnlyTables(facts({ enis: [nodeEni, eni(2, { instanceId: OTHER_CLUSTER_NODE })] }));
    expect("why" in other && other.why).toContain("eni-0123456789abcdef2 (interface), which is not one of");
    const controlPlane = wardenOnlyTables(facts({ enis: [nodeEni, eni(4)] }));
    expect("why" in controlPlane && controlPlane.why).toContain("eni-0123456789abcdef4 (interface), which is not one");
  });

  it("counts the gate's Lambda interface and the hub's own endpoint interfaces as Warden's, a customer's as not", () => {
    const gate = eni(3, { interfaceType: "lambda", groupIds: [GATE_GROUP] });
    const hubEndpoint = {
      ...eni(5, { interfaceType: "vpc_endpoint", groupIds: [CUSTOMER_GROUP] }),
      id: HUB_ENDPOINT_ENI,
    };
    expect(
      wardenOnlyTables(facts({ enis: [nodeEni, gate, hubEndpoint], ownEndpointEnis: new Set([HUB_ENDPOINT_ENI]) })),
    ).toEqual({ tables: [WD_TABLE] });
    const customer = wardenOnlyTables(
      facts({ enis: [nodeEni, eni(3, { interfaceType: "lambda", groupIds: [CUSTOMER_GROUP] })] }),
    );
    expect("why" in customer && customer.why).toContain("eni-0123456789abcdef3 (lambda)");
    const noGroups = wardenOnlyTables(facts({ enis: [nodeEni, eni(3, { interfaceType: "lambda" })] }));
    expect(noGroups.tables).toEqual([]);
  });

  it("leaves the verdict unread when an interface could not be judged, and refuses a measured stranger all the same", () => {
    expect(wardenOnlyTables(facts({ enis: null }))).toEqual({
      tables: [],
      why: "the network interfaces in Warden's node subnets could not all be read",
      unread: true,
    });
    expect(wardenOnlyTables(facts({ instanceTags: null }))).toEqual({
      tables: [],
      why: "the instances in Warden's node subnets could not be read",
      unread: true,
    });
    const lambda = eni(3, { interfaceType: "lambda", groupIds: [GATE_GROUP] });
    expect(wardenOnlyTables(facts({ enis: [nodeEni, lambda], wardenGroups: null }))).toEqual({
      tables: [],
      why: "Warden's own security groups could not be read",
      unread: true,
    });
    const both = wardenOnlyTables(
      facts({
        enis: [nodeEni, eni(3, { interfaceType: "lambda", groupIds: [GATE_GROUP] }), eni(4)],
        wardenGroups: null,
      }),
    );
    expect(both).toEqual({
      tables: [],
      why: `${WD_SUBNET} carries eni-0123456789abcdef4 (interface), which is not one of Warden's`,
    });
  });

  it("finds the candidate tables and the table each node subnet uses", () => {
    const tables = [
      { id: MAIN_TABLE, main: true, subnetIds: [OTHER_SUBNET] },
      { id: WD_TABLE, main: false, subnetIds: [WD_SUBNET] },
    ];
    expect(candidateTables(tables, [WD_SUBNET]).map((t) => t.id)).toEqual([WD_TABLE]);
    expect(nodeTablesOf(tables, [WD_SUBNET, SECOND_SUBNET])).toEqual([WD_TABLE, MAIN_TABLE].sort());
    expect(nodeTablesOf([{ id: WD_TABLE, main: false, subnetIds: [WD_SUBNET] }], [SECOND_SUBNET])).toBeNull();
  });
});

describe("the per-interface judgement", () => {
  const interfaceFacts = (enis: EniFact[], over: Partial<S3PathFacts> = {}) => ({ ...facts(over), enis });

  it("names every foreign interface with the owner fields read, not only the first", () => {
    const enis = [
      nodeEni,
      eni(1, { instanceId: STRANGER }),
      eni(3, { interfaceType: "lambda", groupIds: [CUSTOMER_GROUP] }),
      eni(5, { interfaceType: "vpc_endpoint", groupIds: [CUSTOMER_GROUP] }),
      eni(6, { interfaceType: "trunk", instanceId: NODE }),
    ];
    const judged = judgeInterfaces(interfaceFacts(enis));
    expect(judged.map((j) => [j.id, j.verdict])).toEqual([
      ["eni-0123456789abcdef0", "ours"],
      ["eni-0123456789abcdef1", "foreign"],
      ["eni-0123456789abcdef3", "foreign"],
      ["eni-0123456789abcdef5", "foreign"],
      ["eni-0123456789abcdef6", "foreign"],
    ]);
    expect(judged[1]).toEqual({
      id: "eni-0123456789abcdef1",
      subnetId: WD_SUBNET,
      verdict: "foreign",
      basis: "instance_not_node",
      owner: {
        instanceId: STRANGER,
        eks: { cluster: null, nodeGroup: null },
        interfaceType: "interface",
        groupIds: [],
      },
    });
    expect(judged[2]?.basis).toBe("groups_not_own");
    expect(judged[2]?.owner.groupIds).toEqual([CUSTOMER_GROUP]);
    // A trunk interface rides a node of Warden's but is not the node's own interface.
    expect(judged[4]?.owner.eks).toEqual({ cluster: "demo-cluster", nodeGroup: "wardensec" });
    expect(judged[4]?.basis).toBe("instance_not_node");
  });

  it("counts Warden's node, the gate's Lambda and the hub's endpoint interfaces as ours", () => {
    const enis = [
      nodeEni,
      eni(3, { interfaceType: "lambda", groupIds: [GATE_GROUP] }),
      { ...eni(5, { interfaceType: "vpc_endpoint", groupIds: [CUSTOMER_GROUP] }), id: HUB_ENDPOINT_ENI },
    ];
    const judged = judgeInterfaces(interfaceFacts(enis, { ownEndpointEnis: new Set([HUB_ENDPOINT_ENI]) }));
    expect(judged.map((j) => [j.verdict, j.basis])).toEqual([
      ["ours", "node"],
      ["ours", "own_groups"],
      ["ours", "hub_endpoint"],
    ]);
  });

  it("leaves an interface undecided when what decides it could not be read", () => {
    const enis = [nodeEni, eni(3, { interfaceType: "lambda", groupIds: [GATE_GROUP] })];
    const judged = judgeInterfaces(interfaceFacts(enis, { instanceTags: null, wardenGroups: null }));
    expect(judged.map((j) => [j.verdict, j.basis])).toEqual([
      ["undecided", "instances_unread"],
      ["undecided", "groups_unread"],
    ]);
    expect(judged[0]?.owner.eks).toBeNull();
  });

  it("judges only the interfaces in the given subnets", () => {
    const enis = [nodeEni, eni(1, { instanceId: STRANGER, subnetId: OTHER_SUBNET })];
    expect(judgeInterfaces(interfaceFacts(enis), [WD_SUBNET]).map((j) => j.id)).toEqual(["eni-0123456789abcdef0"]);
    expect(judgeInterfaces(interfaceFacts(enis)).map((j) => j.id)).toHaveLength(2);
  });
});

describe("the S3 path plan setup and the gate reach", () => {
  const proved: S3Proof = { kind: "proved", tables: [WD_TABLE] };
  const refused: S3Proof = { kind: "refused", why: "a stranger", nodeTables: [WD_TABLE] };
  const unreadKnown: S3Proof = { kind: "unread", why: "tags", nodeTables: [WD_TABLE] };
  const unreadBlind: S3Proof = { kind: "unread", why: "tables", nodeTables: null };
  const hub = { routeTableIds: ` ${WD_TABLE} `, reuseS3EndpointId: "" };

  it("plans the proved tables and no reuse", () => {
    expect(planS3Path(proved, hub, [])).toEqual({
      kind: "create",
      tables: [WD_TABLE],
      routeTableIds: WD_TABLE,
      reuseS3EndpointId: "",
    });
  });

  it("plans no table on a refusal, reusing the one gateway that routes the node tables, or none", () => {
    const gateways = [
      { id: OTHER_GATEWAY, routeTableIds: [MAIN_TABLE] },
      { id: NODE_GATEWAY, routeTableIds: [WD_TABLE] },
    ];
    expect(planS3Path(refused, hub, gateways)).toEqual({
      kind: "none",
      why: "a stranger",
      nodeTables: [WD_TABLE],
      routeTableIds: "",
      reuseS3EndpointId: NODE_GATEWAY,
    });
    expect(planS3Path(refused, null, [{ id: OTHER_GATEWAY, routeTableIds: [MAIN_TABLE] }])).toMatchObject({
      kind: "none",
      routeTableIds: "",
      reuseS3EndpointId: "",
    });
  });

  it("refuses to choose when more than one gateway routes the node tables", () => {
    const two: S3Proof = { kind: "refused", why: "x", nodeTables: [WD_TABLE, SECOND_TABLE] };
    expect(
      planS3Path(two, null, [
        { id: OTHER_GATEWAY, routeTableIds: [SECOND_TABLE] },
        { id: NODE_GATEWAY, routeTableIds: [WD_TABLE] },
      ]),
    ).toEqual({ kind: "several_gateways", endpointIds: [NODE_GATEWAY, OTHER_GATEWAY] });
  });

  it("keeps what the hub has when the proof could not be read, and never reads past it otherwise", () => {
    expect(planS3Path(unreadKnown, hub, [])).toEqual({
      kind: "keep",
      why: "tags",
      routeTableIds: WD_TABLE,
      reuseS3EndpointId: "",
    });
    expect(planS3Path(unreadBlind, { routeTableIds: "", reuseS3EndpointId: NODE_GATEWAY }, [])).toEqual({
      kind: "keep",
      why: "tables",
      routeTableIds: "",
      reuseS3EndpointId: NODE_GATEWAY,
    });
    expect(planS3Path(unreadBlind, null, [])).toEqual({ kind: "not_read", why: "tables" });
    expect(planS3Path(unreadBlind, { routeTableIds: undefined, reuseS3EndpointId: "" }, [])).toEqual({
      kind: "not_read",
      why: "tables",
    });
    // Node tables known and the hub created none: the reuse is decided from what was read.
    expect(
      planS3Path(unreadKnown, { routeTableIds: "", reuseS3EndpointId: "" }, [
        { id: NODE_GATEWAY, routeTableIds: [WD_TABLE] },
      ]),
    ).toMatchObject({ kind: "none", reuseS3EndpointId: NODE_GATEWAY });
  });

  it("turns the tables verdict into a proof beside the node tables", () => {
    expect(proofOf({ tables: [WD_TABLE] }, [WD_TABLE])).toEqual({ kind: "proved", tables: [WD_TABLE] });
    expect(proofOf({ tables: [], why: "w" }, [WD_TABLE])).toEqual({
      kind: "refused",
      why: "w",
      nodeTables: [WD_TABLE],
    });
    expect(proofOf({ tables: [], why: "w", unread: true }, [WD_TABLE])).toEqual({
      kind: "unread",
      why: "w",
      nodeTables: [WD_TABLE],
    });
  });

  it("tells the hub's own endpoints from every other S3 gateway", () => {
    const endpoints = [
      {
        id: "vpce-0000000000000000a",
        type: "Gateway",
        serviceName: "com.amazonaws.eu-central-1.s3",
        state: "available",
        routeTableIds: [WD_TABLE],
        networkInterfaceIds: [],
      },
      {
        id: NODE_GATEWAY,
        type: "Gateway",
        serviceName: "com.amazonaws.eu-central-1.s3",
        state: "available",
        routeTableIds: [MAIN_TABLE],
        networkInterfaceIds: [],
      },
      {
        id: "vpce-0000000000000000b",
        type: "Interface",
        serviceName: "com.amazonaws.eu-central-1.sts",
        state: "available",
        routeTableIds: [],
        networkInterfaceIds: [HUB_ENDPOINT_ENI],
      },
      {
        id: "vpce-0000000000000000c",
        type: "Gateway",
        serviceName: "com.amazonaws.eu-central-1.dynamodb",
        state: "available",
        routeTableIds: [WD_TABLE],
        networkInterfaceIds: [],
      },
    ];
    const own = new Set(["vpce-0000000000000000a", "vpce-0000000000000000b", NODE_GATEWAY]);
    // The hub's reused endpoint is named in VpceIds but is the customer's.
    const c = classifyS3Endpoints(endpoints, own, NODE_GATEWAY);
    expect(c.foreign).toEqual([{ id: NODE_GATEWAY, routeTableIds: [MAIN_TABLE] }]);
    expect([...c.ownEndpointEnis]).toEqual([HUB_ENDPOINT_ENI]);
    expect(classifyS3Endpoints(endpoints, new Set(), "").foreign.map((g) => g.id)).toEqual([
      "vpce-0000000000000000a",
      NODE_GATEWAY,
    ]);
  });
});

describe("the S3 gateway endpoint policy judgement", () => {
  const REGION = "eu-central-1";
  const SPOKE = "WardensecSpoke";
  const ORG = { orgId: "o-abcdefghij" };
  const pinned = s3EndpointPolicy(ORG, "aws", REGION, SPOKE) as { Statement: Record<string, unknown>[] };
  const judge = (
    doc: unknown,
    region = REGION,
    spoke = SPOKE,
    pin: Parameters<typeof judgeS3EndpointPolicy>[1] = ORG,
  ) => judgeS3EndpointPolicy(typeof doc === "string" ? doc : JSON.stringify(doc), pin, "aws", region, spoke);

  it("accepts the policy the hub ships, in both pin forms", () => {
    expect(judge(pinned)).toEqual({ pinned: true });
    const accounts = { accounts: ["111122223333", "222233334444"] };
    expect(judge(s3EndpointPolicy(accounts, "aws", REGION, SPOKE), REGION, SPOKE, accounts)).toEqual({ pinned: true });
    expect(
      judge(s3EndpointPolicy(accounts, "aws", REGION, SPOKE), REGION, SPOKE, { accounts: ["111122223333"] }).pinned,
    ).toBe(false);
  });

  it("reads no document as the default full-access policy, and a document it cannot parse as unreadable", () => {
    expect(judgeS3EndpointPolicy(undefined, ORG, "aws", REGION, SPOKE)).toEqual({ pinned: false, why: "unpinned" });
    expect(judgeS3EndpointPolicy("", ORG, "aws", REGION, SPOKE)).toEqual({ pinned: false, why: "unpinned" });
    expect(judge("{not json")).toEqual({ pinned: false, why: "unreadable" });
  });

  it("refuses a lost pin, a widened exception, a missing exception and a missing estate-callers statement", () => {
    expect(judge(pinned, "us-east-1")).toEqual({ pinned: false, why: "unpinned" });
    expect(judge({ ...pinned, Statement: [{ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }] })).toEqual({
      pinned: false,
      why: "unpinned",
    });
    const widened = {
      ...pinned,
      Statement: [
        ...pinned.Statement.slice(0, 2),
        { ...awsOwnedStatement("aws", REGION), Action: "s3:*" },
        pinned.Statement[3],
      ],
    };
    expect(judge(widened).pinned).toBe(false);
    const noException = { ...pinned, Statement: [pinned.Statement[0], pinned.Statement[1], pinned.Statement[3]] };
    expect(judge(noException)).toEqual({ pinned: false, why: "no_exception" });
    expect(judge({ ...pinned, Statement: pinned.Statement.slice(0, 3) })).toEqual({
      pinned: false,
      why: "no_estate_callers",
    });
    expect(judge(pinned, REGION, "Another-Spoke").pinned).toBe(false);
    const callers = estateCallersStatement(ORG, "aws", SPOKE) as {
      Condition: { ArnNotLike: Record<string, string[]> };
    };
    const leaky = {
      ...pinned,
      Statement: [
        ...pinned.Statement.slice(0, 3),
        {
          ...callers,
          Condition: {
            ...callers.Condition,
            ArnNotLike: { "aws:PrincipalArn": callers.Condition.ArnNotLike["aws:PrincipalArn"]?.slice(0, 3) },
          },
        },
      ],
    };
    expect(judge(leaky).pinned).toBe(false);
  });

  it("lets a Deny narrow and refuses every negated element", () => {
    const deny = { Effect: "Deny", Principal: "*", Action: "s3:DeleteObject", Resource: "*" };
    expect(judge({ ...pinned, Statement: [...pinned.Statement, deny] })).toEqual({ pinned: true });
    const negated = { ...pinned.Statement[0], NotResource: "arn:aws:s3:::x" };
    expect(judge({ ...pinned, Statement: [...pinned.Statement, negated] })).toEqual({ pinned: false, why: "unpinned" });
  });

  it("spells the AWS-owned buckets per region and the Warden roles by every name they can carry", () => {
    expect(awsOwnedBucketArns("aws", REGION)).toHaveLength(AWS_OWNED_BUCKET_PATHS.length);
    expect(awsOwnedBucketArns("aws", REGION)[0]).toBe(`arn:aws:s3:::prod-${REGION}-starport-layer-bucket/*`);
    expect(awsOwnedBucketArns("aws", REGION).every((a) => !a.includes("{region}"))).toBe(true);
    const exception = awsOwnedStatement("aws", REGION);
    expect(exception.Sid).toBe(AWS_OWNED_SID);
    expect(exception.Action).toBe(AWS_OWNED_ACTION);
    expect(wardenRoleArnPatterns("aws", SPOKE)).toEqual([
      "arn:aws:iam::*:role/Wardensec-*",
      "arn:aws:iam::*:role/wardensec-*",
      "arn:aws:iam::*:role/wardensec/*",
      `arn:aws:iam::*:role/${SPOKE}`,
    ]);
  });
});

describe("the judge's place", () => {
  const root = new URL("../../", import.meta.url);
  it("sits in the lowest layer and imports only the one JSON parser, so setup, the gate and the run can all reach it", () => {
    const layers = JSON.parse(readFileSync(new URL("tools/layers.json", root), "utf8")) as {
      layers: Record<string, string[]>;
    };
    expect(layers.layers.L0).toContain("src/install/s3-path.ts");
    const inL0 = (path: string) => layers.layers.L0?.some((e) => (e.endsWith("/") ? path.startsWith(e) : path === e));
    expect(inL0("src/json/parse.ts")).toBe(true);
    const text = readFileSync(new URL("src/install/s3-path.ts", root), "utf8");
    expect(text.match(/^import\b[^\n]*$/gm)).toEqual(['import { parseUnknown } from "../json/parse.js";']);
    expect(text).not.toMatch(/^export\s[^\n]*\sfrom\s+"/m);
    expect(text).not.toMatch(/\bimport\(/);
  });
});

describe("the pin and spoke role an S3 endpoint policy is judged against, from the hub stack's parameters", () => {
  const ACCOUNT = "111122223333";
  it("pins to the organization the hub names, and to this account and the Witness account when it names none", () => {
    expect(hubEndpointJudgement({ OrgId: "o-abcdefghij", SpokeRoleName: "Example-Spoke" }, ACCOUNT)).toEqual({
      pin: { orgId: "o-abcdefghij" },
      spokeRoleName: "Example-Spoke",
    });
    expect(hubEndpointJudgement({ OrgId: " ", WitnessAccountId: "444455556666" }, ACCOUNT)).toEqual({
      pin: { accounts: [ACCOUNT, "444455556666"] },
      spokeRoleName: "Wardensec-Spoke-ReadOnly",
    });
    expect(hubEndpointJudgement({ OrgId: "", WitnessAccountId: "not-an-account" }, ACCOUNT).pin).toEqual({
      accounts: [ACCOUNT],
    });
  });

  it("has no pin for an organization id outside its grammar, and takes the template's spoke role when none is named", () => {
    expect(hubEndpointJudgement({ OrgId: "org-1" }, ACCOUNT)).toEqual({
      pin: null,
      spokeRoleName: "Wardensec-Spoke-ReadOnly",
    });
    expect(hubEndpointJudgement({}, ACCOUNT).pin).toEqual({ accounts: [ACCOUNT] });
  });
});
