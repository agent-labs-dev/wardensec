import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { CONFIRM_SUBSCRIBE_AGENT } from "../src/gate/derived/defend.js";
import { TRUST_FUNCTIONS } from "../src/install/contract.js";
import { CONFIRM_OUTCOMES } from "../src/verifier/confirm.js";
import { HEARTBEAT_STALE_S, SWEEP_INTERVAL_S, SWEEP_TIMEOUT_S } from "../src/verifier/heartbeat.js";
import { readEnv, VERIFIER_ENV, VERIFIER_HOSTING_ENV } from "../src/verifier/inputs.js";
import { type CfnObject, type CfnValue, extractPolicyDocuments, findPolicyDoc } from "./cfn.js";
import { evaluate, type Policy, type Statement, statementsOf } from "./defend-iam.js";
import { lambdaCodeSha256, VERIFIER_ROLE_ACTIONS } from "./defend-stack.js";
import { type EventPattern, matchesEvent } from "./event-match.js";
import { API_CALL } from "./forward-pattern.js";
import { grantEquality } from "./lambda-grants.js";
import {
  INSTALL_VALUES,
  loadTemplate,
  placeholderDoc,
  sizedTemplateDocs,
  sizeIssues,
  TEMPLATES,
  type Template,
} from "./policy-docs.js";
import { renderJson } from "./render-placeholders.js";
import { legacyDeployArns, renderDigest, renderStack } from "./stack-render.js";

// The Defend hub stack, wardensec-defend.yaml. Part 1: the enclave. Every taggable resource carries
// wardensec:defend-net; the two endpoint policies limit the verifier and its action sessions, rendered and evaluated
// offline; the STS endpoint has private DNS off; the peering connection is routed only to the resident cluster's
// control-plane subnets and back only to the enclave's private subnets; the NAT's Elastic IP is the output the act
// guard and the verifier's environment name.

const SPEC = TEMPLATES.find((t) => t.name === "defend") as Template;
const FOUNDATION = TEMPLATES.find((t) => t.name === "boundaries") as Template;
const FOUNDATION_DOC = loadTemplate(FOUNDATION);
const T = (SPEC === undefined ? {} : loadTemplate(SPEC)) as CfnObject;
const resources = (): Record<string, CfnObject> => (T.Resources ?? {}) as Record<string, CfnObject>;
const props = (id: string): CfnObject => {
  const r = resources()[id];
  if (r === undefined) throw new Error(`no resource ${id}`);
  return (r.Properties ?? {}) as CfnObject;
};
const ofType = (type: string): string[] =>
  Object.entries(resources())
    .filter(([, r]) => r.Type === type)
    .map(([id]) => id)
    .sort();
const ref = (name: string): CfnValue => ({ Ref: name });

const P = INSTALL_VALUES.P as string;
const HUB = INSTALL_VALUES.HUB_ACCT as string;
const STATE = INSTALL_VALUES.STATE_BUCKET as string;
const AUTHORITY = INSTALL_VALUES.AUTHORITY_BUCKET as string;
const VERIFIER = `arn:${P}:iam::${HUB}:role/Wardensec-Defend-Verifier`;
const MEMBER = "444455556666";

const rendered = (logicalId: string): Policy =>
  renderJson(placeholderDoc(findPolicyDoc(extractPolicyDocuments(T), logicalId), SPEC.map), INSTALL_VALUES, {
    strict: true,
  }) as Policy;

// An endpoint policy is a gate every request through the endpoint must pass, with Principal "*": the evaluator's RCP
// level is exactly that shape. The identity side allows everything, so the verdict is the endpoint's alone.
const ALLOW_ALL: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
// Across accounts the target's own policy (a role's trust) must admit the caller too; it admits everyone here.
const OPEN: Policy = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Principal: { AWS: "*" }, Action: "*", Resource: "*" }],
};
const through = (
  endpoint: Policy,
  principal: string,
  action: string,
  resource: string,
  resourceAccount?: string,
  context: Record<string, string> = {},
) =>
  evaluate(
    { identity: [ALLOW_ALL], rcps: [[endpoint]], resource: resourceAccount === undefined ? null : OPEN },
    { principal, action, resource, context, ...(resourceAccount === undefined ? {} : { resourceAccount }) },
  ).verdict;

// Fn::Cidr for an IPv4 block: `count` subnets of /(32 - bits), in order.
function cidr(block: string, count: number, bits: number): string[] {
  const [addr, len] = block.split("/") as [string, string];
  const base = addr.split(".").reduce((n, o) => n * 256 + Number(o), 0);
  expect(32 - bits).toBeGreaterThanOrEqual(Number(len));
  const size = 2 ** bits;
  const dotted = (n: number) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
  return Array.from({ length: count }, (_, i) => `${dotted(base + i * size)}/${32 - bits}`);
}
function evalCidr(v: CfnValue | undefined, enclave: string): string {
  const sel = (v as CfnObject)["Fn::Select"] as [number, CfnObject];
  const [, count, bits] = sel[1]["Fn::Cidr"] as [CfnValue, number, number];
  expect(sel[1]["Fn::Cidr"]).toEqual([ref("EnclaveCidr"), count, bits]);
  return cidr(enclave, count, bits)[sel[0]] as string;
}
const contains = (outer: string, inner: string): boolean => {
  const toN = (c: string) =>
    c
      .split("/")[0]
      ?.split(".")
      .reduce((n, o) => n * 256 + Number(o), 0) as number;
  const lo = Number(outer.split("/")[1]);
  const li = Number(inner.split("/")[1]);
  return li >= lo && Math.floor(toN(inner) / 2 ** (32 - lo)) === Math.floor(toN(outer) / 2 ** (32 - lo));
};

const TAG = { Key: "wardensec:defend-net", Value: "true" };
// Every EC2 type here carries tags in CloudFormation and so carries the enclave tag; the closed second list holds the
// types that have none of their own and are written through a tagged parent (a route through its table, an
// association through its table, an attachment through its gateway). A type in neither list fails: a new resource
// in the enclave is a decision, not a default.
const NETWORK_TAGGED = new Set([
  "AWS::EC2::VPC",
  "AWS::EC2::Subnet",
  "AWS::EC2::InternetGateway",
  "AWS::EC2::EIP",
  "AWS::EC2::NatGateway",
  "AWS::EC2::RouteTable",
  "AWS::EC2::SecurityGroup",
  "AWS::EC2::VPCEndpoint",
  "AWS::EC2::VPCPeeringConnection",
]);
const NETWORK_UNTAGGABLE = new Set([
  "AWS::EC2::Route",
  "AWS::EC2::SubnetRouteTableAssociation",
  "AWS::EC2::VPCGatewayAttachment",
]);

describe("wardensec-defend.yaml part 1: the enclave (defend 3.2; S31)", () => {
  const first = {
    HubVpcId: "vpc-0123456789abcdef0",
    ClusterSubnetCidr1: "10.0.1.0/24",
    ClusterRouteTable1: "rtb-0123456789abcdef0",
  };
  const all = {
    ...first,
    ClusterSubnetCidr2: "10.0.2.0/24",
    ClusterSubnetCidr3: "10.0.3.0/24",
    ClusterSubnetCidr4: "10.0.4.0/24",
    ClusterRouteTable2: "rtb-0123456789abcdef1",
    ClusterRouteTable3: "rtb-0123456789abcdef2",
    ClusterRouteTable4: "rtb-0123456789abcdef3",
    ReserveConcurrency: "yes",
    OrgId: "o-abcdefghij",
  };

  // The three watchers that mail straight from the bus leave out refused calls, two of them name function calls by a
  // shared prefix, and the enclave watcher names its groups and endpoints in both request shapes, its endpoints'
  // deletion and their tags; nothing else moves these renders.
  it("pins EKS resources and outputs with one or four routes and the administrator confirmation key", () => {
    expect(Buffer.from(renderDigest(renderStack(legacyDeployArns(T), first, {})), "hex").toString("base64")).toBe(
      "aHg2P2OMQ6p08b5+QqVBwR3aUSCDqxrVar0D4LKtQX0=",
    );
    expect(Buffer.from(renderDigest(renderStack(legacyDeployArns(T), all, {})), "hex").toString("base64")).toBe(
      "1VoFI5tgqFsB/4nbP5KsonitJcWinr/jcUREgGyAFaI=",
    );
  });

  it("pins all 256 valid EKS renders after signed activation", () => {
    const optional = Object.entries(all).filter(([name]) => !Object.hasOwn(first, name));
    const digest = createHash("sha256");
    for (let mask = 0; mask < 2 ** optional.length; mask++) {
      const selected = optional.filter((_, index) => (mask & (1 << index)) !== 0);
      digest.update(
        renderDigest(
          renderStack(
            legacyDeployArns(T),
            { Hosting: "eks", DeploymentStage: "active", ...first, ...Object.fromEntries(selected) },
            {},
          ),
        ),
      );
    }
    expect(digest.digest("base64")).toBe("8VX0aNx3/a9NOTob12AWlXCrTd6jmDIdiUs3v+RZOxI=");
  });

  it("renders a standalone ECS enclave with only default routes", () => {
    const eks = renderStack(T, { ...all, DeploymentStage: "active" }, {}).resources;
    const ecs = renderStack(T, { Hosting: "ecs" }, {}).resources as Record<string, CfnObject>;
    for (const logicalId of ["StsEndpoint", "VerifierRole"]) {
      expect(JSON.stringify(ecs[logicalId]), logicalId).toContain("role/Wardensec-Defend-Act");
      expect(JSON.stringify(ecs[logicalId]), logicalId).not.toContain("role/Wardensec-Defend-K8s");
      expect(JSON.stringify(eks[logicalId]), logicalId).toContain("role/Wardensec-Defend-K8s");
    }
    const routes = Object.values(ecs).filter((r) => r.Type === "AWS::EC2::Route");
    expect(routes).toHaveLength(2);
    for (const route of routes) {
      expect((route.Properties as CfnObject).DestinationCidrBlock).toBe("0.0.0.0/0");
      expect(route.Properties).not.toHaveProperty("VpcPeeringConnectionId");
    }
    expect(Object.values(ecs).map((r) => r.Type)).not.toContain("AWS::EC2::VPCPeeringConnection");
    for (const [id, resource] of Object.entries(ecs)) {
      if (String(resource.Type).startsWith("AWS::EC2::") && id !== "StsEndpoint") expect(resource, id).toEqual(eks[id]);
    }
  });

  it("is one of the templates the size gate and the name rules read", () => {
    expect(SPEC?.file).toBe("infra/cloudformation/wardensec-defend.yaml");
    const docs = sizedTemplateDocs().filter((d) => d.template === "defend");
    expect(docs.map((d) => `${d.logicalId}.${d.path}`)).toEqual(
      expect.arrayContaining(["StsEndpoint.PolicyDocument", "S3Endpoint.PolicyDocument"]),
    );
    expect(sizeIssues(docs)).toEqual([]);
  });

  it("tags every network resource wardensec:defend-net=true, and leaves no EC2 type undecided", () => {
    const ec2 = Object.entries(resources()).filter(([, r]) => String(r.Type).startsWith("AWS::EC2::"));
    expect(ec2.length).toBeGreaterThan(20);
    for (const [id, r] of ec2) {
      const type = String(r.Type);
      if (NETWORK_UNTAGGABLE.has(type)) {
        expect((r.Properties as CfnObject).Tags, id).toBeUndefined();
        continue;
      }
      expect(NETWORK_TAGGED.has(type), `${id} ${type} is in neither list`).toBe(true);
      const tags = ((r.Properties as CfnObject).Tags ?? []) as CfnObject[];
      expect(tags, id).toContainEqual(TAG);
      // The exact key, once: EC2 tag keys are case-sensitive and only the exact key is ever trusted.
      expect(
        tags.filter((t) => String(t.Key).toLowerCase() === TAG.Key).map((t) => t.Key),
        id,
      ).toEqual([TAG.Key]);
    }
  });

  it("is two private subnets in two zones, one public subnet with one NAT gateway and one Elastic IP", () => {
    expect(ofType("AWS::EC2::VPC")).toEqual(["DefendVpc"]);
    expect(ofType("AWS::EC2::Subnet")).toEqual(["PrivateSubnetA", "PrivateSubnetB", "PublicSubnet"]);
    expect(ofType("AWS::EC2::NatGateway")).toEqual(["NatGateway"]);
    expect(ofType("AWS::EC2::EIP")).toEqual(["NatAddress"]);
    expect(ofType("AWS::EC2::InternetGateway")).toEqual(["InternetGateway"]);
    const az = (id: string) => props(id).AvailabilityZone;
    expect(az("PrivateSubnetA")).toEqual({ "Fn::Select": [0, { "Fn::GetAZs": "" }] });
    expect(az("PrivateSubnetB")).toEqual({ "Fn::Select": [1, { "Fn::GetAZs": "" }] });
    for (const id of ofType("AWS::EC2::Subnet")) {
      expect(props(id).MapPublicIpOnLaunch, id).toBe(false);
      expect(props(id).VpcId, id).toEqual(ref("DefendVpc"));
    }
    expect(props("NatGateway").SubnetId).toEqual(ref("PublicSubnet"));
    expect(props("NatGateway").AllocationId).toEqual({ "Fn::GetAtt": ["NatAddress", "AllocationId"] });
    // The subnets do not overlap: the first three /26 of the enclave's /24.
    const enclave = "10.255.0.0/24";
    const blocks = ["PrivateSubnetA", "PrivateSubnetB", "PublicSubnet"].map((id) =>
      evalCidr(props(id).CidrBlock, enclave),
    );
    expect(blocks).toEqual(["10.255.0.0/26", "10.255.0.64/26", "10.255.0.128/26"]);
    const params = T.Parameters as Record<string, CfnObject>;
    expect(params.EnclaveCidr?.Default).toBe(enclave);
    const shape = new RegExp(String(params.EnclaveCidr?.AllowedPattern));
    expect(shape.test(enclave)).toBe(true);
    for (const bad of ["10.255.0.0/16", "10.255.0.1/24", "10.255.0.0/25", "300.1.1.0/24"])
      expect(shape.test(bad), bad).toBe(false);
  });

  it("routes the private subnets out only through the NAT, and the public subnet only through the gateway", () => {
    const routes = ofType("AWS::EC2::Route").map((id) => [id, props(id)] as const);
    const inTable = (table: string) =>
      routes.filter(([, p]) => JSON.stringify(p.RouteTableId) === JSON.stringify(ref(table)));
    expect(inTable("PublicRouteTable").map(([, p]) => [p.DestinationCidrBlock, p.GatewayId])).toEqual([
      ["0.0.0.0/0", ref("InternetGateway")],
    ]);
    const priv = inTable("PrivateRouteTable");
    expect(priv.filter(([, p]) => p.DestinationCidrBlock === "0.0.0.0/0").map(([, p]) => p.NatGatewayId)).toEqual([
      ref("NatGateway"),
    ]);
    const assoc = ofType("AWS::EC2::SubnetRouteTableAssociation").map((id) => [
      props(id).SubnetId,
      props(id).RouteTableId,
    ]);
    expect(assoc).toEqual(
      expect.arrayContaining([
        [ref("PrivateSubnetA"), ref("PrivateRouteTable")],
        [ref("PrivateSubnetB"), ref("PrivateRouteTable")],
        [ref("PublicSubnet"), ref("PublicRouteTable")],
      ]),
    );
    expect(assoc).toHaveLength(3);
  });

  it("scopes the peering routes to the control-plane subnets, and the return routes to the private subnets", () => {
    expect(ofType("AWS::EC2::VPCPeeringConnection")).toEqual(["HubPeering"]);
    expect(resources().HubPeering?.Condition).toBe("HasClusterNetwork");
    expect(props("HubPeering").VpcId).toEqual(ref("DefendVpc"));
    expect(props("HubPeering").PeerVpcId).toEqual(ref("HubVpcId"));
    const peered = ofType("AWS::EC2::Route").filter((id) => props(id).VpcPeeringConnectionId !== undefined);
    expect(
      peered.every((id) => JSON.stringify(props(id).VpcPeeringConnectionId) === JSON.stringify(ref("HubPeering"))),
    ).toBe(true);
    const enclaveSide = peered.filter(
      (id) => JSON.stringify(props(id).RouteTableId) === JSON.stringify(ref("PrivateRouteTable")),
    );
    // One route per declared control-plane subnet, each exactly that subnet, and nothing wider into the hub VPC.
    expect(enclaveSide.map((id) => props(id).DestinationCidrBlock)).toEqual(
      [1, 2, 3, 4].map((n) => ref(`ClusterSubnetCidr${n}`)),
    );
    expect(enclaveSide.map((id) => resources()[id]?.Condition)).toEqual([
      "HasClusterNetwork",
      "HasClusterSubnet2",
      "HasClusterSubnet3",
      "HasClusterSubnet4",
    ]);
    // The return side: one route per hub route table, to the enclave's first /25, which is exactly its two private
    // subnets: the public subnet and its NAT are unreachable from the hub VPC.
    const hubSide = peered.filter((id) => !enclaveSide.includes(id));
    expect(hubSide.map((id) => props(id).RouteTableId)).toEqual([1, 2, 3, 4].map((n) => ref(`ClusterRouteTable${n}`)));
    expect(hubSide.map((id) => resources()[id]?.Condition)).toEqual([
      "HasClusterNetwork",
      "HasClusterRouteTable2",
      "HasClusterRouteTable3",
      "HasClusterRouteTable4",
    ]);
    const enclave = "10.255.0.0/24";
    const privates = ["PrivateSubnetA", "PrivateSubnetB"].map((id) => evalCidr(props(id).CidrBlock, enclave));
    const pub = evalCidr(props("PublicSubnet").CidrBlock, enclave);
    for (const id of hubSide) {
      const dest = evalCidr(props(id).DestinationCidrBlock, enclave);
      expect(dest, id).toBe("10.255.0.0/25");
      for (const p of privates) expect(contains(dest, p), `${id} covers ${p}`).toBe(true);
      expect(contains(dest, pub), `${id} reaches the public subnet`).toBe(false);
    }
    // No default route, and no route to the whole hub VPC, ever goes through the peering connection.
    for (const id of peered) expect(props(id).DestinationCidrBlock, id).not.toBe("0.0.0.0/0");
    const conditions = T.Conditions as Record<string, CfnValue>;
    expect(conditions.DefendActive).toEqual({ "Fn::Equals": [ref("DeploymentStage"), "active"] });
    expect(conditions.HasClusterNetwork).toEqual({ "Fn::Equals": [ref("Hosting"), "eks"] });
    expect(conditions.PrivateRoutes).toEqual({
      "Fn::Or": [{ "Fn::Condition": "HasClusterNetwork" }, { "Fn::Condition": "DefendActive" }],
    });
    for (const n of [2, 3, 4]) {
      for (const [condition, parameter] of [
        [`HasClusterSubnet${n}`, `ClusterSubnetCidr${n}`],
        [`HasClusterRouteTable${n}`, `ClusterRouteTable${n}`],
      ] as const) {
        expect(conditions[condition]).toEqual({
          "Fn::And": [
            { "Fn::Condition": "HasClusterNetwork" },
            { "Fn::Not": [{ "Fn::Equals": [ref(parameter), ""] }] },
          ],
        });
      }
    }
  });

  it("turns private DNS off on the STS endpoint and admits only the verifier's security group to it", () => {
    expect(ofType("AWS::EC2::VPCEndpoint")).toEqual(["S3Endpoint", "StsEndpoint"]);
    const sts = props("StsEndpoint");
    expect(sts.VpcEndpointType).toBe("Interface");
    expect(sts.PrivateDnsEnabled).toBe(false);
    // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
    expect(sts.ServiceName).toEqual({ "Fn::Sub": "com.amazonaws.${AWS::Region}.sts" });
    // One zone, the NAT gateway's: the verifier's other calls leave through that gateway alone.
    expect(sts.SubnetIds).toEqual([ref("PrivateSubnetA")]);
    expect(props("PrivateSubnetA").AvailabilityZone).toEqual(props("PublicSubnet").AvailabilityZone);
    expect(sts.SecurityGroupIds).toEqual([ref("StsEndpointSecurityGroup")]);
    const epSg = props("StsEndpointSecurityGroup");
    expect(epSg.SecurityGroupIngress).toEqual([
      expect.objectContaining({
        IpProtocol: "tcp",
        FromPort: 443,
        ToPort: 443,
        SourceSecurityGroupId: ref("VerifierSecurityGroup"),
      }),
    ]);
    // The default allow-all egress is replaced by one rule to loopback.
    expect((epSg.SecurityGroupEgress as CfnObject[]).map((r) => r.CidrIp)).toEqual(["127.0.0.1/32"]);
    const vSg = props("VerifierSecurityGroup");
    expect(vSg.SecurityGroupIngress).toBeUndefined();
    expect((vSg.SecurityGroupEgress as CfnObject[]).map((r) => [r.IpProtocol, r.FromPort, r.ToPort])).toEqual([
      ["tcp", 443, 443],
    ]);
    const s3 = props("S3Endpoint");
    expect(s3.VpcEndpointType).toBe("Gateway");
    expect(s3.RouteTableIds).toEqual([ref("PrivateRouteTable")]);
  });

  it("admits the verifier role through the STS endpoint, only to the two Defend roles", () => {
    const ep = rendered("StsEndpoint");
    const org = { "aws:ResourceOrgID": String(INSTALL_VALUES.ORG_ID) };
    const act = `arn:${P}:iam::${MEMBER}:role/Wardensec-Defend-Act`;
    const k8s = `arn:${P}:iam::${MEMBER}:role/Wardensec-Defend-K8s`;
    for (const action of ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"]) {
      expect(through(ep, VERIFIER, action, act, MEMBER, org), action).toBe("allow");
      expect(through(ep, VERIFIER, action, act, MEMBER), action).toBe("implicit deny");
      expect(through(ep, VERIFIER, action, act, MEMBER, { "aws:ResourceOrgID": "o-zzzzzzzzzz" }), action).toBe(
        "implicit deny",
      );
      expect(through(ep, VERIFIER, action, k8s, MEMBER, org), action).toBe("allow");
    }
    // Any other role in the hub, or the verifier's own name in another account, gets nothing here.
    for (const other of [
      `arn:${P}:iam::${HUB}:role/Wardensec-Hub-ReadOnly`,
      `arn:${P}:iam::${HUB}:role/Wardensec-Deploy`,
      `arn:${P}:iam::${MEMBER}:role/Wardensec-Defend-Verifier`,
    ])
      expect(through(ep, other, "sts:AssumeRole", act, MEMBER, org), other).toBe("implicit deny");
    // The verifier itself reaches no other role and no other STS call through it.
    expect(through(ep, VERIFIER, "sts:AssumeRole", `arn:${P}:iam::${MEMBER}:role/Admin`, MEMBER, org)).toBe(
      "implicit deny",
    );
    expect(through(ep, VERIFIER, "sts:GetSessionToken", "*")).toBe("implicit deny");
    expect(through(ep, VERIFIER, "sts:GetFederationToken", `arn:${P}:sts::${HUB}:federated-user/x`)).toBe(
      "implicit deny",
    );
  });

  it("admits the verifier role through the S3 endpoint, only to the state and authority buckets", () => {
    const ep = rendered("S3Endpoint");
    expect(through(ep, VERIFIER, "s3:GetObject", `arn:${P}:s3:::${STATE}/defend/head.json`)).toBe("allow");
    expect(through(ep, VERIFIER, "s3:PutObject", `arn:${P}:s3:::${STATE}/defend/ledger/000000000001.json`)).toBe(
      "allow",
    );
    expect(through(ep, VERIFIER, "s3:GetObjectVersion", `arn:${P}:s3:::${AUTHORITY}/r/x.json`)).toBe("allow");
    expect(through(ep, VERIFIER, "s3:ListBucketVersions", `arn:${P}:s3:::${STATE}`)).toBe("allow");
    // Nowhere else: the gateway carries every S3 request from these subnets, so this is the enclave's S3 egress.
    expect(through(ep, VERIFIER, "s3:PutObject", `arn:${P}:s3:::attacker-bucket/x`)).toBe("implicit deny");
    expect(through(ep, VERIFIER, "s3:PutBucketPolicy", `arn:${P}:s3:::${STATE}`)).toBe("implicit deny");
    expect(through(ep, VERIFIER, "s3:DeleteObject", `arn:${P}:s3:::${STATE}/defend/head.json`)).toBe("implicit deny");
    for (const other of [
      `arn:${P}:iam::${HUB}:role/Wardensec-Hub-ReadOnly`,
      `arn:${P}:iam::${MEMBER}:role/Wardensec-Defend-Verifier`,
    ])
      expect(through(ep, other, "s3:GetObject", `arn:${P}:s3:::${STATE}/defend/head.json`), other).toBe(
        "implicit deny",
      );
  });

  it("limits the S3 endpoint to the selected account, action, install, session mode and bucket", () => {
    const ep = rendered("S3Endpoint");
    const context = {
      "aws:PrincipalTag/wd-instance": String(INSTALL_VALUES.INSTALL_ID),
      "aws:PrincipalTag/wd-action": "aws.s3.bucket.block_public",
      "aws:PrincipalTag/wd-target": "customer-logs",
      "s3:ResourceAccount": HUB,
    };
    const principal = `arn:${P}:iam::${HUB}:role/Wardensec-Defend-Act`;
    const bucket = `arn:${P}:s3:::customer-logs`;
    const check = (
      mode: string,
      action: string,
      extra: Record<string, string> = {},
      resource = bucket,
      caller = principal,
    ) =>
      evaluate(
        { identity: [ALLOW_ALL], rcps: [[ep]], resource: OPEN },
        {
          principal: caller,
          action,
          resource,
          context: { ...context, "aws:PrincipalTag/wd-mode": mode, ...extra },
        },
      ).verdict;
    const reads = ["s3:GetBucketPublicAccessBlock", "s3:GetBucketPolicyStatus"];
    const write = "s3:PutBucketPublicAccessBlock";
    for (const mode of ["observe", "act", "revert", "dryrun", "prepare", "confirm"]) {
      for (const read of reads) expect(check(mode, read), read).toBe(mode === "observe" ? "allow" : "implicit deny");
      expect(check(mode, write)).toBe(mode === "act" || mode === "revert" ? "allow" : "implicit deny");
      for (const other of ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"])
        expect(check(mode, other, {}, bucket + "/key")).toBe("implicit deny");
      for (const other of ["s3:GetBucketPolicy", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:ListBucket"])
        expect(check(mode, other)).toBe("implicit deny");
    }
    for (const [mode, op] of [
      ...reads.map((read) => ["observe", read] as const),
      ["act", write],
      ["revert", write],
    ] as const) {
      for (const key of Object.keys(context)) expect(check(mode, op, { [key]: "other" }), key).toBe("implicit deny");
      expect(check(mode, op, {}, bucket + "-other")).toBe("implicit deny");
      expect(check(mode, op, {}, bucket, VERIFIER)).toBe("implicit deny");
      expect(
        check(mode, op, { "s3:ResourceAccount": "999999999999" }, bucket, principal.replace(HUB, "999999999999")),
      ).toBe("implicit deny");
    }
  });

  it("outputs the NAT's Elastic IP as WD_DEFEND_EIP, and the endpoint ids the fences name", () => {
    const out = T.Outputs as Record<string, CfnObject>;
    expect(out.DefendEip?.Value).toEqual(ref("NatAddress"));
    expect(props("NatAddress").Domain).toBe("vpc");
    expect(out.DefendVpcId?.Value).toEqual(ref("DefendVpc"));
    expect(out.DefendStsVpce?.Value).toEqual(ref("StsEndpoint"));
    expect(out.DefendS3Vpce?.Value).toEqual(ref("S3Endpoint"));
    expect(out.VerifierSecurityGroupId?.Value).toEqual(ref("VerifierSecurityGroup"));
    // The endpoint-specific regional name is the second field of the first DNS entry ("<zone>:<name>").
    expect(out.DefendStsVpceDns?.Value).toEqual({
      "Fn::Select": [1, { "Fn::Split": [":", { "Fn::Select": [0, { "Fn::GetAtt": ["StsEndpoint", "DnsEntries"] }] }] }],
    });
  });
});

// ---- part 2: the verifier, its version, alias and role, the wake sources, the queue, the watcher -------

const fn = (): CfnObject => props("VerifierFunction");
const statementsIn = (p: Policy): Statement[] => [...statementsOf(p)];
const verifierPolicy = (): Policy =>
  renderJson(
    placeholderDoc(findPolicyDoc(extractPolicyDocuments(T), "VerifierRole", "Policies[0].PolicyDocument"), SPEC.map),
    INSTALL_VALUES,
    { strict: true },
  ) as Policy;
const EIP = INSTALL_VALUES.DEFEND_EIP as string;
const REGION = INSTALL_VALUES.REGION as string;

describe("wardensec-defend.yaml part 2: the verifier (defend 3.9, 3.10; S32)", () => {
  it("runs the verifier as the contract names it: Node 22, arm64, 512 MB, its timeout, in the enclave, no layers", () => {
    const p = fn();
    expect(p.FunctionName).toBe(TRUST_FUNCTIONS.verifier.name);
    expect(p.Timeout).toBe(TRUST_FUNCTIONS.verifier.timeout_s);
    expect([p.Runtime, p.Architectures, p.MemorySize, p.Handler]).toEqual([
      "nodejs22.x",
      ["arm64"],
      512,
      "index.handler",
    ]);
    expect(p.Layers).toBeUndefined();
    expect(p.VpcConfig).toEqual({
      SubnetIds: [ref("PrivateSubnetA"), ref("PrivateSubnetB")],
      SecurityGroupIds: [ref("VerifierSecurityGroup")],
    });
    expect(p.RuntimeManagementConfig).toEqual({
      UpdateRuntimeOn: "Manual",
      RuntimeVersionArn: ref("VerifierRuntimeVersionArn"),
    });
    expect(p.ReservedConcurrentExecutions).toEqual({ "Fn::If": ["Reserved", 1, ref("AWS::NoValue")] });
    // The checked Signer output is pinned by both its protected content address and immutable version.
    expect(p.Code).toEqual({
      S3Bucket: { "Fn::Sub": `wardensec-templates-\${AWS::AccountId}-\${AWS::Region}-\${InstallId}` },
      S3Key: ref("VerifierSignedKey"),
      S3ObjectVersion: ref("VerifierSignedVersion"),
    });
    expect(p.CodeSigningConfigArn).toEqual(ref("CodeSigningConfigArn"));
    const signedKey = (T.Parameters as Record<string, CfnObject>).VerifierSignedKey;
    expect(signedKey?.AllowedPattern).toBe("^(|code/[0-9a-f]{64})$");
    for (const type of ["AWS::Lambda::Url", "AWS::Lambda::EventSourceMapping", "AWS::Lambda::LayerVersion"])
      expect(ofType(type), type).toEqual([]);
  });

  it("sets exactly the environment the verifier reads, and nothing it would refuse", () => {
    const vars = (fn().Environment as CfnObject).Variables as Record<string, CfnValue>;
    expect(Object.keys(vars).sort()).toEqual([...VERIFIER_ENV, VERIFIER_HOSTING_ENV, "NODE_OPTIONS"].sort());
    expect(vars[VERIFIER_HOSTING_ENV]).toEqual({
      "Fn::If": ["HasClusterNetwork", ref("AWS::NoValue"), ref("Hosting")],
    });
    expect(vars.NODE_OPTIONS).toBe("--disallow-code-generation-from-strings");
    // the instance is the hub's install id: its state prefix, its session tag and the requests it answers.
    expect(vars.WD_INSTALL_ID).toEqual(ref("InstallId"));
    expect(vars.WD_DEFEND_EIP).toEqual(ref("NatAddress"));
    expect(vars.WD_STS_VPCE_DNS).toEqual((T.Outputs as Record<string, CfnObject>).DefendStsVpceDns?.Value);
    expect(vars.WD_TRAIL_QUEUE).toEqual({ "Fn::GetAtt": ["TrailQueue", "Arn"] });
    expect(vars.WD_INTAKE_QUEUE).toEqual({ "Fn::GetAtt": ["IntakeQueue", "Arn"] });
    expect(vars.WD_ORDER_QUEUE).toEqual({ "Fn::GetAtt": ["OrderQueue", "Arn"] });
    expect(vars.WD_ORDER_WIDE_QUEUE).toEqual({ "Fn::GetAtt": ["OrderWideQueue", "Arn"] });
    // the intake runs the same code under the same environment, so it refuses exactly what the verifier does.
    expect((props("IntakeFunction").Environment as CfnObject).Variables).toEqual(vars);
    expect(props("TrailQueue").QueueName).toBe("wardensec-defend-trail");
    // The parameters' shapes are the verifier's own, so a value the stack accepts is one the verifier accepts.
    const params = T.Parameters as Record<string, CfnObject>;
    const env = {
      WD_INSTALL_ID: "abcdefgh",
      WD_STATE_BUCKET: STATE,
      WD_AUTHORITY_BUCKET: `wardensec-authority-${HUB}-abcdefgh-g01`,
      WD_HUB_ACCOUNT: HUB,
      WD_SIGNING_HOST: "sign.wardensec.example.com",
      WD_GENESIS_SHA256: "a".repeat(64),
      WD_RELEASE: "v1.2.3-rc.1",
      WD_DEFEND_EIP: EIP,
      WD_STS_VPCE_DNS: `vpce-0123456789abcdef0-abcdefgh.sts.${REGION}.vpce.amazonaws.com`,
      WD_TRAIL_QUEUE: `arn:aws:sqs:${REGION}:${HUB}:wardensec-defend-trail`,
      WD_INTAKE_QUEUE: `arn:aws:sqs:${REGION}:${HUB}:wardensec-defend-intake`,
      WD_ORDER_QUEUE: `arn:aws:sqs:${REGION}:${HUB}:wardensec-defend-orders`,
      WD_ORDER_WIDE_QUEUE: `arn:aws:sqs:${REGION}:${HUB}:wardensec-defend-orders-wide`,
      WD_PAGER_TOPIC: `arn:aws:sns:${REGION}:${HUB}:wardensec-pager`,
      WD_CONFIRM_MAC_ARN: `arn:aws:kms:${REGION}:${HUB}:key/1234abcd-12ab-34cd-56ef-1234567890ab`,
    };
    expect(readEnv(env).ok).toBe(true);
    // The confirm key by its ARN from the stack itself, never the alias.
    expect(vars.WD_CONFIRM_MAC_ARN).toEqual({ Ref: "ConfirmKeyArn" });
    for (const [param, value] of [
      ["SigningHost", env.WD_SIGNING_HOST],
      ["GenesisSha256", env.WD_GENESIS_SHA256],
      ["Release", env.WD_RELEASE],
      ["StateBucket", env.WD_STATE_BUCKET],
      ["AuthorityBucket", env.WD_AUTHORITY_BUCKET],
    ] as const)
      expect(new RegExp(String(params[param]?.AllowedPattern)).test(value), param).toBe(true);
  });

  it("publishes the version only for the adopted digest, in Lambda's base64 form, and every source targets the alias", () => {
    const v = props("VerifierVersion");
    expect(v.CodeSha256).toEqual(ref("VerifierCodeSha256"));
    const shape = new RegExp(String((T.Parameters as Record<string, CfnObject>).VerifierCodeSha256?.AllowedPattern));
    const hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    expect(lambdaCodeSha256(hex)).toBe("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=");
    expect(shape.test(lambdaCodeSha256(hex))).toBe(true);
    expect(shape.test(hex)).toBe(false);
    expect(() => lambdaCodeSha256(hex.toUpperCase())).toThrow();
    expect(props("VerifierAlias")).toMatchObject({
      Name: "live",
      FunctionVersion: { "Fn::GetAtt": ["VerifierVersion", "Version"] },
    });
    // Seven invoke grants, each to an alias, each pinned to its source (adds the intake's schedule; moves the trail wake
    // to the intake, adds verifier-plan's schedule; the order rule wakes the orders function and the intake, U7).
    const perms = ofType("AWS::Lambda::Permission").map((id) => props(id));
    expect(perms.map((p) => [p.Principal, p.SourceArn])).toEqual(
      expect.arrayContaining([
        // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
        ["s3.amazonaws.com", { "Fn::Sub": "arn:${AWS::Partition}:s3:::${StateBucket}" }],
        ["events.amazonaws.com", { "Fn::GetAtt": ["SweepRule", "Arn"] }],
        ["events.amazonaws.com", { "Fn::GetAtt": ["TrailRule", "Arn"] }],
        ["events.amazonaws.com", { "Fn::GetAtt": ["IntakeScheduleRule", "Arn"] }],
        ["events.amazonaws.com", { "Fn::GetAtt": ["PlanScheduleRule", "Arn"] }],
        ["events.amazonaws.com", { "Fn::GetAtt": ["OrderRule", "Arn"] }],
      ]),
    );
    expect(perms).toHaveLength(7);
    expect(
      ofType("AWS::Lambda::Permission")
        .filter((id) => JSON.stringify(props(id).SourceArn).includes("OrderRule"))
        .map((id) => props(id).FunctionName),
    ).toEqual([ref("IntakeAlias"), ref("OrdersAlias")]);
    for (const p of perms) {
      const intake = /IntakeScheduleRule|TrailRule/.test(JSON.stringify(p.SourceArn));
      const plan = /PlanScheduleRule/.test(JSON.stringify(p.SourceArn));
      const order = /OrderRule/.test(JSON.stringify(p.SourceArn));
      if (!order) expect(p.FunctionName).toEqual(ref(intake ? "IntakeAlias" : plan ? "PlanAlias" : "VerifierAlias"));
      expect(p.SourceAccount).toEqual(ref("AWS::AccountId"));
    }
    // intake rule fills the verifier's intake queue and wakes nothing: intake reads that queue.
    expect(props("IntakeRule").Targets).toEqual([{ Arn: { "Fn::GetAtt": ["IntakeQueue", "Arn"] }, Id: "intake" }]);
    expect(props("IntakeScheduleRule").Targets).toEqual([{ Arn: ref("IntakeAlias"), Id: "intake" }]);
    expect(props("TrailRule").Targets).toContainEqual({ Arn: ref("IntakeAlias"), Id: "intake" });
    expect(props("IntakeScheduleRule").ScheduleExpression).toBe("rate(1 minute)");
    // the order rules fill the order queues; the named one also wakes the orders function and the intake, never the
    // verifier (tools/order-wake.test.ts), and the one-minute sweep drains both.
    expect((props("OrderRule").Targets as CfnObject[]).map((t) => t.Arn)).toEqual([
      { "Fn::GetAtt": ["OrderQueue", "Arn"] },
      ref("OrdersAlias"),
      ref("IntakeAlias"),
    ]);
    expect(props("OrderWideRule").Targets).toEqual([
      { Arn: { "Fn::GetAtt": ["OrderWideQueue", "Arn"] }, Id: "orders-wide" },
    ]);
    const notVerifierTargets = new Set([
      "IntakeRule",
      "OrderRule",
      "OrderWideRule",
      "IntakeScheduleRule",
      "TrailRule",
      "PlanScheduleRule",
      // Defend's acted pages go to the pager, from the trail bus.
      "ActedPageRule",
    ]);
    for (const id of ofType("AWS::Events::Rule").filter((r) => !/WatcherRule$/.test(r) && !notVerifierTargets.has(r))) {
      const targets = (props(id).Targets as CfnObject[]).map((t) => t.Arn);
      expect(targets, id).toContainEqual(ref("VerifierAlias"));
      expect(
        targets.filter((a) => JSON.stringify(a).includes("VerifierFunction")),
        id,
      ).toEqual([]);
    }
    expect(props("SweepRule").ScheduleExpression).toBe("rate(1 minute)");
  });

  it("gives the check-in's stale bound the template's own sweep interval and timeout", () => {
    // Each check-in is written at its sweep's end: two are at most one interval and one whole sweep apart.
    expect(props("SweepRule").ScheduleExpression).toBe(`rate(${SWEEP_INTERVAL_S / 60} minute)`);
    expect(props("VerifierFunction").Timeout).toBe(SWEEP_TIMEOUT_S);
    expect(HEARTBEAT_STALE_S).toBe(SWEEP_INTERVAL_S + SWEEP_TIMEOUT_S);
  });

  it("allows the verifier role exactly what its code calls (equality), under a boundary of exactly that and its placement", () => {
    const own = statementsIn(verifierPolicy()).filter((s) => s.Sid !== "DecryptOwnEnvironment");
    // The function's placement and its own log lines are Lambda's calls, not the code's.
    const placement = new Set(["LambdaPlacement", "OwnLog"]);
    expect(
      grantEquality(
        own.filter((s) => !placement.has(s.Sid ?? "")) as never,
        [...VERIFIER_ROLE_ACTIONS, "ec2:DescribeNetworkInterfaces"],
        (action): Record<string, string> =>
          action.startsWith("sts:") ? { "aws:ResourceOrgID": String(INSTALL_VALUES.ORG_ID) } : {},
      ),
    ).toEqual([]);
    const allows = statementsIn(verifierPolicy())
      .filter((s) => s.Effect === "Allow")
      .flatMap((s) => [s.Action ?? []].flat() as string[]);
    const boundary = renderJson(
      placeholderDoc(
        findPolicyDoc(
          extractPolicyDocuments(loadTemplate(TEMPLATES.find((t) => t.name === "boundaries") as Template)),
          "VerifierBoundary",
        ),
        FOUNDATION.map,
      ),
      INSTALL_VALUES,
    ) as Policy;
    const ceiling = statementsIn(boundary).flatMap((s) => [s.Action ?? []].flat() as string[]);
    expect(ceiling.sort()).toEqual([...new Set(allows)].sort());
    expect(props("VerifierRole").PermissionsBoundary).toEqual({
      "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/Wardensec-Boundary-Defend-Verifier",
    });
    expect(props("VerifierRole").ManagedPolicyArns).toBeUndefined();
    expect(props("VerifierRole").RoleName).toBe("Wardensec-Defend-Verifier");
    // tools/lambda-grants.test.ts "reports nothing" holds the function's environment, log group and calls to this role.
  });

  it("trusts Lambda in this account, and holds the role to the verifier's three functions by its own deny", () => {
    const trust = renderJson(
      placeholderDoc(findPolicyDoc(extractPolicyDocuments(T), "VerifierRole", "AssumeRolePolicyDocument"), SPEC.map),
      INSTALL_VALUES,
    ) as Policy;
    // the verifier's functions (adds verifier-plan and the orders function), and no other.
    const fnArn = [
      TRUST_FUNCTIONS.verifier.name,
      TRUST_FUNCTIONS.verifier_intake.name,
      TRUST_FUNCTIONS.verifier_plan.name,
      TRUST_FUNCTIONS.verifier_orders.name,
    ].map((n) => `arn:${P}:lambda:${REGION}:${HUB}:function:${n}`);
    const [only, ...rest] = statementsIn(trust);
    expect(rest).toEqual([]);
    expect(only?.Principal).toEqual({ Service: "lambda.amazonaws.com" });
    expect(only?.Action).toBe("sts:AssumeRole");
    expect(only?.Condition).toEqual({ StringEquals: { "aws:SourceAccount": HUB } });
    const deny = statementsIn(verifierPolicy()).find((s) => s.Sid === "OnlyOwnFunction");
    expect(deny?.Effect).toBe("Deny");
    expect(deny?.Condition).toEqual({
      Null: { "lambda:SourceFunctionArn": "false" },
      ArnNotEquals: { "lambda:SourceFunctionArn": fnArn },
    });
  });

  it("refuses every call the verifier role makes from outside the enclave, but Lambda's own", () => {
    const docs = { identity: [verifierPolicy()], resource: null };
    const head = `arn:${P}:s3:::${STATE}/wardensec/abcdefgh/defend/head.json`;
    const call = (action: string, resource: string, context: Record<string, string>) =>
      evaluate(docs, { principal: VERIFIER, action, resource, context }).verdict;
    const viaS3Endpoint = { "aws:SourceVpce": "vpce-0123456789abcdef0" };
    expect(call("s3:PutObject", head, viaS3Endpoint)).toBe("allow");
    expect(call("s3:PutObject", head, { "aws:SourceIp": EIP })).toBe("allow");
    expect(call("s3:PutObject", head, { "aws:SourceIp": "198.51.100.99" })).toBe("explicit deny");
    expect(call("s3:PutObject", head, { "aws:SourceVpce": "vpce-0fffffffffffffff0" })).toBe("explicit deny");
    const ledger = `arn:${P}:logs:${REGION}:${HUB}:log-group:/wardensec/ledger-defend:log-stream:defend`;
    expect(call("logs:PutLogEvents", ledger, { "aws:SourceIp": EIP })).toBe("allow");
    expect(call("logs:PutLogEvents", ledger, { "aws:SourceIp": "198.51.100.99" })).toBe("explicit deny");
    // Lambda's own log lines and interfaces are written by the service, from outside.
    const own = `arn:${P}:logs:${REGION}:${HUB}:log-group:/aws/lambda/wardensec-defend:log-stream:x`;
    expect(call("logs:PutLogEvents", own, { "aws:SourceIp": "198.51.100.99" })).toBe("allow");
    // It writes defend/* and nothing else in the state bucket; it never writes a console request.
    expect(
      call("s3:PutObject", `arn:${P}:s3:::${STATE}/wardensec/abcdefgh/console/defend/acts/x.json`, viaS3Endpoint),
    ).toBe("implicit deny");
    expect(call("s3:DeleteObject", head, viaS3Endpoint)).toBe("implicit deny");
    // It assumes the two Defend roles in the estate, and no other role.
    const inOrg = { "aws:SourceVpce": "vpce-0123456789abcdef0", "aws:ResourceOrgID": INSTALL_VALUES.ORG_ID as string };
    const act = `arn:${P}:iam::${MEMBER}:role/Wardensec-Defend-Act`;
    expect(
      evaluate(docs, { principal: VERIFIER, action: "sts:AssumeRole", resource: act, context: inOrg }).verdict,
    ).toBe("allow");
    expect(
      evaluate(docs, {
        principal: VERIFIER,
        action: "sts:AssumeRole",
        resource: act,
        context: { ...inOrg, "aws:ResourceOrgID": "o-zzzzzzzzzz" },
      }).verdict,
    ).toBe("explicit deny");
    expect(
      evaluate(docs, {
        principal: VERIFIER,
        action: "sts:AssumeRole",
        resource: `arn:${P}:iam::${MEMBER}:role/Admin`,
        context: inOrg,
      }).verdict,
    ).toBe("implicit deny");
  });

  it("lets only the hub rule send to the trail queue and only the verifier take from it", () => {
    const q = renderJson(
      placeholderDoc(findPolicyDoc(extractPolicyDocuments(T), "TrailQueuePolicy"), SPEC.map),
      INSTALL_VALUES,
    ) as Policy;
    const queue = `arn:${P}:sqs:${REGION}:${HUB}:wardensec-defend-trail`;
    const rule = `arn:${P}:events:${REGION}:${HUB}:rule/wardensec-trail/wardensec-defend-trail-in`;
    const ask = (principal: string, action: string, context: Record<string, string> = {}) =>
      evaluate({ identity: [ALLOW_ALL], resource: q }, { principal, action, resource: queue, context }).verdict;
    const admin = `arn:${P}:iam::${HUB}:role/Admin`;
    expect(ask(admin, "sqs:SendMessage")).toBe("explicit deny");
    expect(ask(admin, "sqs:SendMessage", { "aws:SourceArn": `arn:${P}:events:${REGION}:${HUB}:rule/other` })).toBe(
      "explicit deny",
    );
    expect(ask(admin, "sqs:ReceiveMessage")).toBe("explicit deny");
    expect(ask(admin, "sqs:PurgeQueue")).toBe("explicit deny");
    expect(ask(VERIFIER, "sqs:ReceiveMessage")).toBe("allow");
    expect(ask(VERIFIER, "sqs:DeleteMessage")).toBe("allow");
    expect(statementsIn(q).find((s) => s.Sid === "TheHubRule")?.Condition).toEqual({
      ArnEquals: { "aws:SourceArn": rule },
    });
    const tq = props("TrailQueue");
    expect([tq.MessageRetentionPeriod, tq.SqsManagedSseEnabled]).toEqual([3600, true]);
    expect(props("TrailRule").EventBusName).toBe("wardensec-trail");
    expect(props("TrailRule").Name).toBe("wardensec-defend-trail-in");
  });

  it("wakes the fast path only on a successful call of the closed follow-trigger list", () => {
    // The hub bus carries every write and sign-in of the estate, refused calls included: a rule that matched them all
    // would let any key, even one with no permissions, buy a verifier sweep per call and bury the triggers.
    const p = props("TrailRule").EventPattern as Record<string, unknown>;
    expect(p).toEqual({
      source: [{ prefix: "aws." }],
      "detail-type": ["AWS API Call via CloudTrail"],
      detail: { eventName: expect.any(Array), errorCode: [{ exists: false }] },
    });
    const names = (p.detail as { eventName: unknown[] }).eventName;
    // Lambda's CloudTrail names carry the API date (CreateFunction20150331): matched by the name and that suffix only.
    const dated = ["CreateFunction", "UpdateFunctionConfiguration", "CreateEventSourceMapping"];
    const closed = [
      "CreateUser",
      "CreateAccessKey",
      "CreateRole",
      "CreateLoginProfile",
      "RunInstances",
      "CreateOpenIDConnectProvider",
      "CreateSAMLProvider",
      "UpdateAssumeRolePolicy",
      ...dated,
      "CreateServiceSpecificCredential",
      "CreateAccessEntry",
      "AttachRolePolicy",
      "PutRolePolicy",
      "CreateVirtualMFADevice",
      "EnableMFADevice",
      "AssumeRole",
      "AssumeRoleWithWebIdentity",
      "GetSessionToken",
      "GetFederationToken",
    ];
    expect([...names].sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)))).toEqual(
      [...closed, ...dated.map((n) => ({ prefix: `${n}20` }))].sort((a, b) =>
        JSON.stringify(a).localeCompare(JSON.stringify(b)),
      ),
    );
  });

  it("matches rule edits by name and target edits by rule, including the watcher itself", () => {
    const pattern = props("DefendWatcherRule").EventPattern as EventPattern;
    const match = (eventName: string, requestParameters: Record<string, string>) =>
      matchesEvent(pattern, {
        source: "aws.events",
        "detail-type": API_CALL,
        detail: { eventName, requestParameters },
      });
    for (const name of ["wardensec-defend-sweep", "wardensec-watch-defend"]) {
      for (const op of ["PutRule", "DeleteRule", "DisableRule", "EnableRule"]) {
        expect(match(op, { name })).toBe(true);
        expect(match(op, { rule: name })).toBe(false);
      }
      for (const op of ["PutTargets", "RemoveTargets"]) {
        expect(match(op, { rule: name })).toBe(true);
        expect(match(op, { name })).toBe(false);
        expect(match(op, { rule: "unrelated" })).toBe(false);
      }
    }
  });

  it("matches enclave resources through each EC2 request shape", () => {
    const pattern = placeholderDoc(props("DefendWatcherRule").EventPattern as CfnValue, SPEC.map) as EventPattern;
    const matches = (requestParameters: unknown) =>
      matchesEvent(pattern, {
        source: "aws.ec2",
        "detail-type": API_CALL,
        detail: { requestParameters },
      });
    for (const request of [
      { vpcId: SPEC.map.refs.DefendVpc },
      { routeTableId: SPEC.map.refs.PrivateRouteTable },
      { groupId: SPEC.map.refs.VerifierSecurityGroup },
      ...["VerifierSecurityGroup", "StsEndpointSecurityGroup"].map((id) => ({
        ModifySecurityGroupRulesRequest: { GroupId: SPEC.map.refs[id] },
      })),
      ...["StsEndpoint", "S3Endpoint"].flatMap((id) => [
        { vpcEndpointId: SPEC.map.refs[id] },
        { ModifyVpcEndpointRequest: { VpcEndpointId: SPEC.map.refs[id] } },
        { DeleteVpcEndpointsRequest: { VpcEndpointId: ["vpce-unrelated", SPEC.map.refs[id]] } },
        { DeleteVpcEndpointsRequest: { VpcEndpointId: { content: SPEC.map.refs[id], tag: 1 } } },
      ]),
    ])
      expect(matches(request), JSON.stringify(request)).toBe(true);
    expect(matches({ vpcId: "vpc-unrelated" })).toBe(false);
    expect(matches({ ModifySecurityGroupRulesRequest: { GroupId: "sg-unrelated" } })).toBe(false);
    expect(matches({ ModifyVpcEndpointRequest: { VpcEndpointId: "vpce-unrelated" } })).toBe(false);
    expect(matches({ DeleteVpcEndpointsRequest: { VpcEndpointId: { content: "vpce-unrelated", tag: 1 } } })).toBe(
      false,
    );
  });

  // The organisation guard knows Defend's network by this tag. The pattern has no room for the last three that carry it.
  it("matches a tag deleted from the network's resources, both endpoints included", () => {
    const unwatched = ["InternetGateway", "NatAddress", "HubPeering"];
    const carriers = Object.entries(resources())
      .filter(([, r]) => JSON.stringify((r.Properties as CfnObject)?.Tags ?? "").includes('"wardensec:defend-net"'))
      .map(([id]) => id);
    expect(carriers).toEqual(expect.arrayContaining(unwatched));
    const tagged = carriers.filter((id) => !unwatched.includes(id));
    expect(tagged).toHaveLength(11);
    expect(tagged).toEqual(expect.arrayContaining(["StsEndpoint", "S3Endpoint"]));
    const ids = Object.fromEntries(tagged.map((id) => [id, `id-of-${id}`]));
    const pattern = placeholderDoc(props("DefendWatcherRule").EventPattern as CfnValue, {
      ...SPEC.map,
      refs: { ...SPEC.map.refs, ...ids },
    }) as EventPattern;
    const untag = (resourceId: string, errorCode?: string) =>
      matchesEvent(pattern, {
        source: "aws.ec2",
        "detail-type": API_CALL,
        detail: {
          eventName: "DeleteTags",
          requestParameters: {
            resourcesSet: { items: [{ resourceId: "vpc-unrelated" }, { resourceId }] },
            tagSet: { items: [{ key: "wardensec:defend-net" }] },
          },
          ...(errorCode === undefined ? {} : { errorCode }),
        },
      });
    for (const [id, physical] of Object.entries(ids)) {
      expect(untag(physical), id).toBe(true);
      expect(untag(physical, "Client.UnauthorizedOperation"), id).toBe(false);
    }
    expect(untag("vpce-unrelated")).toBe(false);
  });

  it("watches the verifier, its rules, the bucket's notifications and the enclave, to the pager", () => {
    const w = props("DefendWatcherRule");
    expect(w.Name).toBe("wardensec-watch-defend");
    const text = JSON.stringify(w.EventPattern);
    for (const want of [
      "aws.lambda",
      "wardensec-defend",
      "aws.events",
      "PutBucketNotification",
      "aws.ec2",
      "DefendVpc",
    ])
      expect(text, want).toContain(want);
    expect((w.Targets as CfnObject[]).map((t) => t.Arn)).toEqual([
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
      { "Fn::Sub": "arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:wardensec-pager" },
    ]);
  });
});

// The order queues' fast path is never a page on a healthy install: the rules start routing only once the one-minute
// sweep can invoke the verifier and the queue admits the rule, and the verifier drains both queues on every sweep
// whether or not an order is in force (src/verifier/orders-idle.e2e.test.ts). So an event older than fifteen minutes
// means the verifier is not sweeping, or more is routed than it drains, and that still pages, from a metric only AWS
// writes.
describe("wardensec-defend.yaml: the order queues and their stall alarm", () => {
  const dependsOn = (id: string): string[] => {
    const d = resources()[id]?.DependsOn;
    return d === undefined ? [] : Array.isArray(d) ? (d as string[]) : [d as string];
  };

  it("routes to an order queue only once the sweep's invoke permission and that queue's policy exist", () => {
    expect(dependsOn("OrderRule").sort()).toEqual(["InvokeBySweep", "OrderQueuePolicy"]);
    expect(dependsOn("OrderWideRule").sort()).toEqual(["InvokeBySweep", "OrderWideQueuePolicy"]);
    expect(props("InvokeBySweep").SourceArn).toEqual({ "Fn::GetAtt": ["SweepRule", "Arn"] });
    expect(props("SweepRule").Targets).toEqual([{ Arn: ref("VerifierAlias"), Id: "verifier" }]);
  });

  it("pages for creation history gaps and late coverage recorded by the scanner", () => {
    const hub = loadTemplate(TEMPLATES.find((t) => t.name === "hub") as Template) as CfnObject;
    const filter = (hub.Resources as Record<string, CfnObject>).CreatorHistoryGapFilter;
    expect(filter?.Properties).toEqual({
      LogGroupName: ref("LedgerLogGroup"),
      FilterPattern: "{ $.creator_history_gap = true }",
      MetricTransformations: [
        { MetricNamespace: "Wardensec", MetricName: "DefendCreatorHistoryGap", MetricValue: "1" },
      ],
    });
    const a = props("CreatorHistoryGapAlarm");
    expect(a).toMatchObject({
      AlarmName: "wardensec-defend-creator-history",
      Namespace: "Wardensec",
      MetricName: "DefendCreatorHistoryGap",
      Threshold: 1,
      TreatMissingData: "notBreaching",
      AlarmActions: [{ "Fn::Sub": `arn:\${AWS::Partition}:sns:\${AWS::Region}:\${AWS::AccountId}:wardensec-pager` }],
    });
  });

  it("pages when either queue's oldest event passes fifteen minutes, read from AWS's own metric", () => {
    const a = props("OrderQueueStalledAlarm");
    expect(a.AlarmName).toBe("wardensec-defend-orders-stalled");
    const metrics = a.Metrics as CfnObject[];
    const queues = metrics
      .filter((m) => m.MetricStat !== undefined)
      .map((m) => {
        const stat = m.MetricStat as CfnObject;
        const metric = stat.Metric as CfnObject;
        expect(metric.Namespace).toBe("AWS/SQS");
        expect(metric.MetricName).toBe("ApproximateAgeOfOldestMessage");
        expect(stat.Stat).toBe("Maximum");
        expect(stat.Period).toBe(300);
        return ((metric.Dimensions as CfnObject[])[0] as CfnObject).Value;
      });
    expect(queues.sort()).toEqual([props("OrderQueue").QueueName, props("OrderWideQueue").QueueName].sort());
    expect(metrics.find((m) => m.ReturnData === true)?.Expression).toBe("MAX([named, wide])");
    expect(a.Threshold).toBe(900);
    expect(a.EvaluationPeriods).toBe(1);
    expect(a.ComparisonOperator).toBe("GreaterThanThreshold");
    const pager = {
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
      "Fn::Sub": "arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:wardensec-pager",
    };
    expect(a.AlarmActions).toEqual([pager]);
    // The words the pager mail carries: an old event is a verifier that is not draining, never an install with no order.
    expect(String(a.AlarmDescription)).toContain("whether or not an order is in force");
  });
});

describe("wardensec-defend.yaml part 3: the mailed confirmation", () => {
  const REGION = INSTALL_VALUES.REGION as string;
  const KEY = `arn:${P}:kms:${REGION}:${HUB}:key/${INSTALL_VALUES.UUID as string}`;
  const TOPIC = `arn:${P}:sns:${REGION}:${HUB}:wardensec-defend-confirm`;
  const keyPolicy = (): Policy =>
    renderJson(
      placeholderDoc(findPolicyDoc(extractPolicyDocuments(FOUNDATION_DOC), "ConfirmKey", "KeyPolicy"), FOUNDATION.map),
      INSTALL_VALUES,
      {
        strict: true,
      },
    ) as Policy;
  const keyProps = (id: string) =>
    ((FOUNDATION_DOC.Resources as Record<string, CfnObject>)[id]?.Properties ?? {}) as CfnObject;
  const DEPLOY = `arn:${P}:iam::${HUB}:role/Wardensec-Deploy`;
  const ADMIN = `arn:${P}:iam::${HUB}:role/an-administrator`;
  const onKey = (principal: string, action: string, context: Record<string, string> = {}) =>
    evaluate({ identity: [ALLOW_ALL], resource: keyPolicy() }, { principal, action, resource: KEY, context }).verdict;
  const onTopic = (principal: string, action: string) =>
    evaluate(
      { identity: [ALLOW_ALL], resource: rendered("ConfirmTopicPolicy") },
      { principal, action, resource: TOPIC },
    ).verdict;

  it("makes an HMAC_256 key under alias/wardensec-defend-confirm", () => {
    expect(keyProps("ConfirmKey").KeySpec).toBe("HMAC_256");
    expect(keyProps("ConfirmKey").KeyUsage).toBe("GENERATE_VERIFY_MAC");
    expect(keyProps("ConfirmKeyAlias").AliasName).toBe("alias/wardensec-defend-confirm");
    expect(keyProps("ConfirmKeyAlias").TargetKeyId).toEqual(ref("ConfirmKey"));
  });

  it("lets only the verifier compute a MAC, nobody verify one, and delegates key retirement through administrator IAM", () => {
    const sha = { "kms:MacAlgorithm": "HMAC_SHA_256" };
    expect(onKey(VERIFIER, "kms:GenerateMac", sha)).toBe("allow");
    expect(onKey(ADMIN, "kms:GenerateMac", sha)).toBe("explicit deny");
    expect(onKey(DEPLOY, "kms:GenerateMac", sha)).toBe("explicit deny");
    for (const p of [VERIFIER, ADMIN, DEPLOY]) expect(onKey(p, "kms:VerifyMac", sha)).toBe("explicit deny");
    for (const a of [
      "kms:PutKeyPolicy",
      "kms:ScheduleKeyDeletion",
      // review: the alias is held by the key it names now, so moving or deleting it needs this key's leave.
      "kms:UpdateAlias",
      "kms:DeleteAlias",
      "kms:CreateGrant",
      "kms:DisableKey",
      "kms:UpdateKeyDescription",
    ]) {
      expect(onKey(ADMIN, a), a).toBe("allow");
      expect(onKey(VERIFIER, a)).toBe("explicit deny");
      expect(onKey(DEPLOY, a)).toBe("explicit deny");
    }
  });

  it("pages on any write to the confirm key, its alias or the confirm topic", () => {
    // Its own rule: the enclave watcher's pattern is near EventBridge's default 2,048-character quota.
    const w = props("ConfirmWatcherRule");
    expect(w.Name).toBe("wardensec-defend-watch-confirm");
    expect(w.State).toBe("ENABLED");
    // Every reference resolves to an id or ARN at most ~60 characters longer than its intrinsic, so 1,800 leaves room.
    expect(JSON.stringify(w.EventPattern).length).toBeLessThan(1800);
    // The enclave watcher is past that, so it is measured with each reference at the longest value it can have.
    const id17 = "0".repeat(17);
    const longest = (name: string): string => {
      const type = String(resources()[name]?.Type).replace("AWS::EC2::", "");
      const prefix = { VPC: "vpc", Subnet: "subnet", RouteTable: "rtb", SecurityGroup: "sg", NatGateway: "nat" }[type];
      if (name === "StateBucket") return "b".repeat(63);
      if (type === "VPCEndpoint") return `vpce-${id17}`;
      if (prefix === undefined) throw new Error(`no longest value for ${name}`);
      return `${prefix}-${id17}`;
    };
    const enclave = JSON.stringify(props("DefendWatcherRule").EventPattern).replace(
      /\{"Ref":"(\w+)"\}/g,
      (_, name: string) => JSON.stringify(longest(name)),
    );
    expect(enclave).not.toMatch(/"(?:Ref|Fn::\w+)"/);
    expect(enclave.length).toBeLessThanOrEqual(2000);
    expect((w.Targets as CfnObject[]).map((t) => t.Arn)).toEqual([
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
      { "Fn::Sub": "arn:${AWS::Partition}:sns:${AWS::Region}:${AWS::AccountId}:wardensec-pager" },
    ]);
    const any = (w.EventPattern as CfnObject).$or as CfnObject[];
    const of = (source: string) =>
      any.filter((p) => (p.source as string[])[0] === source).map((p) => p.detail as CfnObject);
    const kms = of("aws.kms");
    const byKey = kms.find((d) => JSON.stringify(d.resources) === JSON.stringify({ ARN: [{ Ref: "ConfirmKeyArn" }] }));
    expect(byKey?.eventName).toEqual(
      expect.arrayContaining([
        "PutKeyPolicy",
        "UpdateAlias",
        "DeleteAlias",
        "CreateGrant",
        "DisableKey",
        "ScheduleKeyDeletion",
      ]),
    );
    const byAlias = kms.find((d) =>
      (JSON.stringify(d.requestParameters) ?? "").includes("alias/wardensec-defend-confirm"),
    );
    expect(byAlias?.eventName).toEqual(expect.arrayContaining(["CreateAlias", "UpdateAlias", "DeleteAlias"]));
    const sns = of("aws.sns");
    const byTopic = sns.find(
      (d) => JSON.stringify(d.requestParameters) === JSON.stringify({ topicArn: [ref("ConfirmTopic")] }),
    );
    expect(byTopic?.eventName).toEqual(expect.arrayContaining(["SetTopicAttributes", "AddPermission", "DeleteTopic"]));
    // This test's subject changed: a Subscribe pages unless the install gate's role made it naming the record it
    // applies (derived/defend.ts CONFIRM_SUBSCRIBE_AGENT). Four branches, so any one failing condition pages: another
    // caller, no caller ARN, another agent, no agent.
    const subs = sns.filter((d) => JSON.stringify(d.eventName) === JSON.stringify(["Subscribe"]));
    for (const d of subs) expect(d.requestParameters).toEqual({ topicArn: [ref("ConfirmTopic")] });
    const GATE_SESSION = {
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
      "Fn::Sub": "arn:${AWS::Partition}:sts::${AWS::AccountId}:assumed-role/Wardensec-Gate/",
    };
    expect(subs.map((d) => ({ userIdentity: d.userIdentity, userAgent: d.userAgent }))).toEqual([
      { userIdentity: { arn: [{ "anything-but": { prefix: GATE_SESSION } }] }, userAgent: undefined },
      { userIdentity: { arn: [{ exists: false }] }, userAgent: undefined },
      { userIdentity: undefined, userAgent: [{ "anything-but": { prefix: CONFIRM_SUBSCRIBE_AGENT } }] },
      { userIdentity: undefined, userAgent: [{ exists: false }] },
    ]);
    const bySub = sns.find((d) => (JSON.stringify(d.requestParameters) ?? "").includes("subscriptionArn"));
    expect(bySub?.eventName).toEqual(expect.arrayContaining(["SetSubscriptionAttributes"]));
    // biome-ignore lint/suspicious/noTemplateCurlyInString: a CloudFormation Sub, not JavaScript
    expect(JSON.stringify(bySub?.requestParameters)).toContain("${ConfirmTopic}:");
  });

  it("lets only the verifier publish to the confirm topic and only Wardensec-Deploy subscribe or change it", () => {
    expect(props("ConfirmTopic").TopicName).toBe("wardensec-defend-confirm");
    expect(onTopic(VERIFIER, "sns:Publish")).toBe("allow");
    expect(onTopic(ADMIN, "sns:Publish")).toBe("explicit deny");
    for (const a of ["sns:Subscribe", "sns:SetTopicAttributes", "sns:AddPermission", "sns:DeleteTopic"]) {
      expect(onTopic(ADMIN, a), a).toBe("explicit deny");
      expect(onTopic(VERIFIER, a), a).toBe("explicit deny");
      expect(onTopic(DEPLOY, a), a).toBe("allow");
    }
  });

  // (-8): after a signed defend.enable the install gate subscribes each keeper's confirmation address itself; it may
  // subscribe and nothing else, and the console may do none of it.
  it("lets the install gate subscribe to the confirm topic, never change it, and the console do neither", () => {
    const GATE = `arn:${P}:iam::${HUB}:role/Wardensec-Gate`;
    const CONSOLE = `arn:${P}:iam::${HUB}:role/Wardensec-Console`;
    expect(onTopic(GATE, "sns:Subscribe")).toBe("allow");
    for (const a of [
      "sns:Publish",
      "sns:SetTopicAttributes",
      "sns:AddPermission",
      "sns:RemovePermission",
      "sns:DeleteTopic",
    ]) {
      expect(onTopic(GATE, a), a).toBe("explicit deny");
    }
    for (const a of [
      "sns:Subscribe",
      "sns:Publish",
      "sns:SetTopicAttributes",
      "sns:AddPermission",
      "sns:DeleteTopic",
    ]) {
      expect(onTopic(CONSOLE, a), a).toBe("explicit deny");
    }
  });

  it("counts confirmation latency and failures from the guarded echo group, by closed outcomes only", () => {
    const lat = props("ConfirmLatencyFilter");
    const failed = props("ConfirmFailedFilter");
    for (const f of [lat, failed]) expect(f.LogGroupName).toEqual(ref("LedgerDefendLogGroup"));
    expect(lat.FilterPattern).toContain('$.outcome = "accepted"');
    for (const o of ["send_failed", "wrong_words", "voided"]) expect(failed.FilterPattern).toContain(`"${o}"`);
    const named = `${String(lat.FilterPattern)} ${String(failed.FilterPattern)}`.match(/"[a-z_]+"/g) ?? [];
    for (const n of named) expect([...CONFIRM_OUTCOMES, "confirm"]).toContain(n.slice(1, -1));
  });

  it("draws the held acts still waiting from the tick's holds_pending, on the guarded echo group", () => {
    const f = props("HoldsPendingFilter");
    expect(f.FilterName).toBe("wardensec-defend-holds-pending");
    expect(f.LogGroupName).toEqual(ref("LedgerDefendLogGroup"));
    expect(f.FilterPattern).toBe('{ $.kind = "tick" && $.holds_pending >= 0 }');
    expect(f.MetricTransformations).toEqual([
      {
        MetricNamespace: "Wardensec/Defend",
        MetricName: "WardensecDefendHoldsPending",
        MetricValue: "$.holds_pending",
      },
    ]);
  });

  it("grants the verifier GenerateMac on that key and Publish on that topic, and nothing wider", () => {
    const st = statementsIn(verifierPolicy());
    expect(st.find((s) => s.Sid === "ConfirmWords")).toMatchObject({
      Effect: "Allow",
      Action: "kms:GenerateMac",
      Resource: KEY,
    });
    expect(st.find((s) => s.Sid === "ConfirmMail")).toMatchObject({
      Effect: "Allow",
      Action: "sns:Publish",
      Resource: TOPIC,
    });
  });
});

// ---- (5.): the verifier's intake -------------------------------------------

describe("wardensec-defend.yaml: the verifier intake", () => {
  const intake = (): CfnObject => props("IntakeFunction");

  it("runs the verifier's own signed zip under its intake entry, with the verifier's role, reserved 1, in the enclave", () => {
    const p = intake();
    const v = fn();
    expect(p.FunctionName).toBe(TRUST_FUNCTIONS.verifier_intake.name);
    expect(p.Timeout).toBe(TRUST_FUNCTIONS.verifier_intake.timeout_s);
    expect(p.Handler).toBe("index.intake");
    for (const k of [
      "Runtime",
      "RuntimeManagementConfig",
      "Architectures",
      "MemorySize",
      "Role",
      "CodeSigningConfigArn",
      "ReservedConcurrentExecutions",
      "VpcConfig",
      "Code",
    ])
      expect(p[k], k).toEqual(v[k]);
    expect(p.Layers).toBeUndefined();
    // Published only for the adopted digest, and woken only through its alias, by its own schedule.
    expect(props("IntakeVersion").CodeSha256).toEqual(ref("VerifierCodeSha256"));
    expect(props("IntakeAlias")).toMatchObject({
      Name: "live",
      FunctionVersion: { "Fn::GetAtt": ["IntakeVersion", "Version"] },
    });
  });

  it("reads the intake queue, which only the verifier role may read, and lists only the state bucket", () => {
    const st = statementsIn(verifierPolicy());
    const queue = st.find((s) => s.Sid === "TrailQueue");
    expect(JSON.stringify(queue?.Resource)).toContain(":wardensec-defend-intake");
    const list = st.filter((s) => [s.Action].flat().includes("s3:ListBucket"));
    expect(list.map((s) => s.Resource)).toEqual([`arn:aws:s3:::${STATE}`]);
    // The index is written under defend/, which the role already writes and the scanner never may.
    const reads = JSON.stringify(st.find((s) => s.Sid === "ReadInputs")?.Resource);
    expect(reads).toContain(`${STATE}/wardensec/abcdefgh/events/*`);
    expect(reads).toContain(`${STATE}/wardensec/abcdefgh/lane/rejects/*`);
    // The lane's cycle receipts: a lane failing to receive is its own fault, never a suppression.
    expect(reads).toContain(`${STATE}/wardensec/abcdefgh/lane/receipts/*`);
  });

  it("copies exactly the events the lane receives, so an absence in the lane is a suppression, never a filter", () => {
    const hub = loadTemplate(TEMPLATES.find((t) => t.name === "hub") as Template) as CfnObject;
    const laneRule = (hub.Resources as Record<string, CfnObject>).LaneInRule as CfnObject;
    const lane = (laneRule.Properties as CfnObject).EventPattern;
    expect(props("IntakeRule").EventPattern).toEqual(lane);
  });

  it("pages when the intake falls behind, from a metric only AWS writes", () => {
    const r = resources().IntakeBacklogAlarm as CfnObject;
    expect((r.Metadata as CfnObject).Wardensec).toMatchObject({ TrustClass: "aws" });
    expect(props("IntakeBacklogAlarm")).toMatchObject({
      AlarmName: "wardensec-defend-intake-backlog",
      Namespace: "AWS/SQS",
      MetricName: "ApproximateAgeOfOldestMessage",
      Dimensions: [{ Name: "QueueName", Value: props("IntakeQueue").QueueName }],
      TreatMissingData: "notBreaching",
    });
    expect(Number(props("IntakeBacklogAlarm").Threshold)).toBeLessThanOrEqual(900);
  });
});

// ---- (items 1 and 3): verifier-plan, the plan rebuilder ---------------------------------------

describe("wardensec-defend.yaml: verifier-plan", () => {
  it("runs the verifier's own signed zip under its plan entry, with the verifier's role and environment, in the enclave", () => {
    const p = props("PlanFunction");
    const v = props("VerifierFunction");
    expect(p.FunctionName).toBe(TRUST_FUNCTIONS.verifier_plan.name);
    expect(p.Timeout).toBe(TRUST_FUNCTIONS.verifier_plan.timeout_s);
    expect(p.Handler).toBe("index.plan");
    for (const k of [
      "Runtime",
      "RuntimeManagementConfig",
      "Architectures",
      "Role",
      "CodeSigningConfigArn",
      "VpcConfig",
      "Code",
    ])
      expect(p[k], k).toEqual(v[k]);
    expect((p.Environment as CfnObject).Variables).toEqual((v.Environment as CfnObject).Variables);
    expect(p.Layers).toBeUndefined();
    expect(props("PlanVersion").CodeSha256).toEqual(ref("VerifierCodeSha256"));
    expect(props("PlanAlias")).toMatchObject({
      Name: "live",
      FunctionVersion: { "Fn::GetAtt": ["PlanVersion", "Version"] },
    });
  });

  it("has a concurrency of its own, so rebuilding plans for many cases never takes the act function's", () => {
    // A function of its own: Lambda never runs verifier-plan's invocations in wardensec-defend's reserved slot, and
    // with ReserveConcurrency=yes each holds its own reservation of one.
    expect(props("PlanFunction").ReservedConcurrentExecutions).toEqual(
      props("VerifierFunction").ReservedConcurrentExecutions,
    );
    expect(props("PlanFunction").FunctionName).not.toBe(props("VerifierFunction").FunctionName);
    // Nothing that wakes the act function wakes verifier-plan, and its own schedule wakes only it.
    expect(props("PlanScheduleRule").Targets).toEqual([{ Arn: ref("PlanAlias"), Id: "plan" }]);
    expect(props("PlanScheduleRule").ScheduleExpression).toBe("rate(1 minute)");
    for (const id of ofType("AWS::Events::Rule").filter((r) => r !== "PlanScheduleRule")) {
      expect(JSON.stringify(props(id).Targets ?? []), id).not.toContain("PlanAlias");
    }
    const perms = ofType("AWS::Lambda::Permission").map((id) => props(id));
    expect(perms.filter((x) => JSON.stringify(x.FunctionName).includes("PlanAlias"))).toEqual([
      {
        FunctionName: ref("PlanAlias"),
        Action: "lambda:InvokeFunction",
        Principal: "events.amazonaws.com",
        SourceAccount: ref("AWS::AccountId"),
        SourceArn: { "Fn::GetAtt": ["PlanScheduleRule", "Arn"] },
      },
    ]);
    expect(props("PlanLogGroup").LogGroupName).toBe("/aws/lambda/wardensec-defend-plan");
  });
});

// The Defend stack's trail-bus pieces depend on nothing a person or the gate sets: the hub makes the bus, and the gate's
// Defend plan refuses without the hub, so no Defend deploy can reach a state where the bus is missing. A stack an
// older release left without them (its bus name empty) gains them on its next Defend update: CloudFormation creates
// every resource the new template declares that the stack does not hold, and these five are all that differ.
describe("wardensec-defend.yaml: the trail-bus rules exist from the first install", () => {
  const TRAIL_PIECES = ["TrailRule", "InvokeByTrail", "IntakeRule", "OrderRule", "OrderWideRule"];

  it("takes no bus name and makes the five pieces when Defend is active, on wardensec-trail", () => {
    expect(Object.keys((T.Parameters ?? {}) as object)).not.toContain("TrailBus");
    expect(Object.keys((T.Conditions ?? {}) as object)).not.toContain("HasTrailBus");
    expect(JSON.stringify(T)).not.toMatch(/TrailBus/);
    for (const id of TRAIL_PIECES) expect(resources()[id]?.Condition, id).toBe("DefendActive");
    for (const id of TRAIL_PIECES.filter((i) => i !== "InvokeByTrail")) {
      expect(props(id).EventBusName, id).toBe("wardensec-trail");
    }
    expect(props("InvokeByTrail").SourceArn).toEqual({ "Fn::GetAtt": ["TrailRule", "Arn"] });
  });

  it("adds exactly those five, and nothing else, to a stack an older release left with an empty bus name", () => {
    // Every rule on the trail bus and its one permission: what an empty bus name left out.
    const onBus = Object.entries(resources())
      .filter(([, r]) => (r.Properties as CfnObject | undefined)?.EventBusName === "wardensec-trail")
      .map(([id]) => id);
    const permissions = Object.entries(resources())
      .filter(([, r]) => JSON.stringify((r.Properties as CfnObject | undefined)?.SourceArn ?? "").includes("TrailRule"))
      .map(([id]) => id);
    const added = [...onBus, ...permissions].sort();
    // ActedPageRule was always made on the bus by name; the older template conditioned only the five.
    expect(added.filter((id) => id !== "ActedPageRule" && id !== "SpokeWatcherRule")).toEqual([...TRAIL_PIECES].sort());
    // Their queues and the function they wake were always made, so the update creates rules and a permission only.
    for (const q of ["TrailQueue", "IntakeQueue", "OrderQueue", "OrderWideQueue"]) {
      expect(resources()[q]?.Condition, q).toBe("DefendActive");
    }
  });
});
