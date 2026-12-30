import type { EC2Client } from "@aws-sdk/client-ec2";
import { describe, expect, it } from "vitest";
import { hardenCandidates } from "../../agent/jobs/harden.js";
import { accessDenied, makeCtx } from "../../collectors/aws/__fixtures__/context.js";
import { collectEc2 } from "../../collectors/aws/ec2.js";
import { collectElb } from "../../collectors/aws/elb.js";
import { collectNodePortNetwork, rememberNodeSubnets } from "../../collectors/aws/node-port-network.js";
import type { RawPage } from "../../collectors/aws/types.js";
import { node, policy, SCOPE } from "../../collectors/k8s/__fixtures__/cluster.js";
import { buildItem, type KindSpec, type RunCtx } from "../../collectors/k8s/collect.js";
import { nodesSpec } from "../../collectors/k8s/namespaces.js";
import { servicesSpecFor } from "../../collectors/k8s/services.js";
import { DEFAULT_SELF } from "../../collectors/k8s/types.js";
import { ReceiptBuilder } from "../../collectors/receipt.js";
import { renderFinding } from "../../console/pages/finding.js";
import { renderFindings } from "../../console/pages/findings.js";
import { buildEvidenceStore } from "../../intel/store.js";
import { type EvidenceRecord, type Finding, sha256Hex } from "../../model/index.js";
import { nodePortReadGaps } from "../../model/node-port.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import { type NormaliseContext, normaliseEvidence, normaliseK8sItem } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { buildAgentPrompt } from "../../render/agent-prompt.js";
import { renderItem } from "../../render/layouts.js";
import { copyFor } from "../../render/templates.js";
import { dashboardFinding, isOpen } from "../../run/digest.js";
import { ScopeJoin } from "../../run/pages.js";
import {
  ACCOUNT,
  baseInput,
  CLUSTER,
  NOW,
  OTHER_ACCOUNT,
  REGION,
  REGION2,
  RUN_ID,
  receipt,
} from "../__fixtures__/estate.js";
import { flowInboundRecord } from "../__fixtures__/flow.js";
import { securityGroupRecord } from "../__fixtures__/V-014b.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { projectEvidence } from "../evidence-view.js";
import { TITLES, V014B } from "./V-014b.js";

const PORT = 30081;
const INSTANCE = "i-00000000000000000";
const GROUP = "sg-00000000000000001";
const VPC = "vpc-00000000000000001";
const SUBNET = "subnet-00000000000000001";
const TABLE = "rtb-00000000000000001";
const ACL = "acl-00000000000000001";
const IGW = "igw-00000000000000001";
const LB = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/net/sample-web/0000000000000001`;
const LISTENER = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:listener/net/sample-web/0000000000000001/0000000000000002`;
const TG = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:targetgroup/sample-web/0000000000000003`;
const page = { page: 1, sha256: sha256Hex("node port fixture"), observed_at: NOW };

function fixture(
  opts: {
    privateNode?: boolean;
    attach?: boolean;
    attachOnPrivateInterface?: boolean;
    loadBalancer?: boolean;
    protocol?: string;
    fromPort?: number;
    toPort?: number;
    cidr?: string;
  } = {},
) {
  const fieldPolicy = policy();
  const handles = new HandleTable();
  const common: NormaliseContext = {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: REGION,
    clusters: [CLUSTER],
    observed_at: NOW,
    source: { api: "ec2:DescribeInstances", page: 1, response_sha256: page.sha256 },
    keyed: (value) => fieldPolicy.keyring.hash(value),
    handles,
  };
  const reduceCtx = { policy: fieldPolicy, scope: SCOPE, self: DEFAULT_SELF, page_limit: 100 } as RunCtx;
  function k8s<T>(spec: KindSpec<T>, raw: unknown): EvidenceRecord {
    const draft = spec.reduce(spec.schema.parse(raw), page, reduceCtx);
    if (draft === undefined || Array.isArray(draft)) throw new Error("Expected a collected record");
    const item = buildItem(spec, page, reduceCtx, draft);
    const r = normaliseK8sItem(item, { ...common, cluster: CLUSTER });
    if (!r.ok) throw new Error(r.detail);
    return r.record;
  }
  const worker = k8s(nodesSpec, {
    ...node("worker"),
    spec: { providerID: `aws:///us-east-1a/${INSTANCE}` },
  });
  const service = k8s(servicesSpecFor(new Map()), {
    apiVersion: "v1",
    kind: "Service",
    metadata: { name: "sample-web", namespace: "default" },
    spec: {
      type: opts.loadBalancer ? "LoadBalancer" : "NodePort",
      externalTrafficPolicy: "Local",
      ports: [{ port: 8443, nodePort: PORT, protocol: "TCP" }],
    },
    status: opts.loadBalancer ? { loadBalancer: { ingress: [{ hostname: "example.invalid" }] } } : {},
  });
  const rawInstance = {
    InstanceId: INSTANCE,
    State: { Name: "running" },
    VpcId: VPC,
    ...(opts.privateNode ? {} : { PublicIpAddress: "198.51.100.20" }),
    SecurityGroups: opts.attach === false ? [] : [{ GroupId: GROUP }],
    NetworkInterfaces: [
      {
        NetworkInterfaceId: "eni-00000000000000001",
        SubnetId: SUBNET,
        Attachment: { DeviceIndex: 0 },
        ...(opts.privateNode ? {} : { Association: { PublicIp: "198.51.100.20" } }),
        Groups: opts.attach === false || opts.attachOnPrivateInterface ? [] : [{ GroupId: GROUP }],
      },
      ...(opts.attachOnPrivateInterface
        ? [{ NetworkInterfaceId: "eni-00000000000000002", Groups: [{ GroupId: GROUP }] }]
        : []),
    ],
    Tags: [{ Key: `kubernetes.io/cluster/${CLUSTER}`, Value: "owned" }],
  };
  const rawGroup = {
    GroupId: GROUP,
    VpcId: VPC,
    IpPermissions: [
      {
        IpProtocol: opts.protocol ?? "tcp",
        FromPort: opts.fromPort ?? PORT,
        ToPort: opts.toPort ?? PORT,
        IpRanges: [{ CidrIp: opts.cidr ?? "0.0.0.0/0" }],
      },
    ],
  };
  const instance = normaliseEvidence("ec2.instance", rawInstance, common);
  const group = normaliseEvidence("ec2.security_group", rawGroup, {
    ...common,
    source: { ...common.source, api: "ec2:DescribeSecurityGroups" },
  });
  if (!instance.ok || !group.ok) throw new Error("Expected normalized AWS records");
  return { worker, service, instance: instance.record, group: group.record, handles, common, rawInstance, rawGroup };
}

function evaluate(evidence: EvidenceRecord[]) {
  const input = baseInput({
    evidence,
    receipts: [...(baseInput().receipts ?? []), receipt("elb")],
    clusters: [{ account: ACCOUNT, region: REGION, name: CLUSTER, resident: true }],
  });
  const out = runEngine([V014B], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

describe("direct NodePort evidence on the normal finding path", () => {
  it("joins a real normalized Service, Ready node, instance and attached rule and renders the unknown path", () => {
    const { service, worker, instance, group, handles } = fixture();
    const [finding] = evaluate([service, worker, instance, group]);
    if (finding === undefined) throw new Error("Expected the NodePort assessment");
    expect(finding).toMatchObject({
      title: TITLES.node_port_unobserved,
      state: "UNOBSERVED",
      cluster: CLUSTER,
      facts: {
        node_port: PORT,
        node_port_protocol: "TCP",
        matching_public_nodes: 1,
        decidable: false,
        world_ipv4: true,
      },
      exposure: { internet: false, external_principal: false },
    });
    expect(finding.evidence.map((e) => e.ref)).toEqual([service.eid, worker.eid, instance.eid, group.eid]);
    expect(finding.evidence[2]?.fields).toContain("volatile.NetworkInterfaces[0].Association.PublicIp_h");
    expect(finding.evidence[2]?.fields).toContain("volatile.NetworkInterfaces[0].Groups[].GroupId_h");
    expect(isOpen(finding)).toBe(false);
    expect(V014B.fingerprint?.(finding)).toBe(finding.fingerprint);

    const board = dashboardInput();
    const row = dashboardFinding(finding, {
      handles,
      verdicts: null,
      suppressions: [],
      accounts: [{ id: ACCOUNT }],
      coverage: {
        accounts: [ACCOUNT],
        regions_by_account: { [ACCOUNT]: [REGION] },
        clusters: [{ account: ACCOUNT, region: REGION, name: CLUSTER, resident: true }],
        receipts: [receipt("ec2"), receipt("k8s", { cluster: CLUSTER })],
        controls: { pass: 0, fail: 0, na: 0 },
        org_mode: "none",
        planned_collectors: [],
        cluster_reads: {},
      },
    });
    const { body } = renderFinding({
      board,
      finding: row,
      evidence: projectEvidence(finding, { records: [service, worker, instance, group] }),
      now: new Date(NOW),
      role: "viewer",
      intent: null,
      runs: [],
    });
    expect(body).toContain("Direct NodePort reachability unknown");
    expect(body).toContain(`TCP port ${PORT} matches IPv4 ingress rules on 1 public node`);
    expect(body).toContain("Effective route and network ACL inventory is unavailable for the interface subnet.");
    expect(body).toContain("For any load balancer, check its targets and whether it preserves client IP addresses.");
    const index = renderFindings({ ...board, findings: [row] }, new URLSearchParams("state=unobserved"));
    expect(index.body).toContain("Not checked by this release");
    expect(index.body).toContain('data-state="UNOBSERVED"');
  });

  it.each([
    ["an unattached group", { attach: false }],
    ["a group attached only to a private interface", { attachOnPrivateInterface: true }],
    ["a different port", { fromPort: PORT + 1, toPort: PORT + 1 }],
    ["a different protocol", { protocol: "udp" }],
    ["a restricted source", { cidr: "198.51.100.0/24" }],
  ] as const)("creates no NodePort assessment from %s", (_, opts) => {
    const { service, worker, instance, group } = fixture(opts);
    expect(evaluate([service, worker, instance, group])).toEqual([]);
  });

  it("requires current records and exact account, Region, cluster, node and VPC identity", () => {
    const { service, worker, instance, group } = fixture();
    const wrongSources = [
      { ...group, source: { ...group.source, account: OTHER_ACCOUNT } },
      { ...group, source: { ...group.source, region: REGION2 } },
      { ...group, material: { ...group.material, VpcId_h: "0".repeat(32) } },
      { ...group, collector_run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMP" },
    ];
    for (const wrong of wrongSources)
      expect(evaluate([service, worker, instance, wrong]).map((f) => f.title)).not.toContain(
        TITLES.node_port_unobserved,
      );
    for (const wrong of [
      { ...worker, source: { ...worker.source, cluster: "other-cluster" } },
      { ...worker, volatile: { ...worker.volatile, ec2_instance_id_h: "0".repeat(32) } },
      { ...worker, volatile: { ...worker.volatile, ready: false } },
    ]) {
      expect(evaluate([service, wrong, instance, group])).toEqual([]);
    }
  });

  it("preserves the existing load-balancer finding when its targets are private", () => {
    const { service, worker, instance, group } = fixture({ privateNode: true, loadBalancer: true });
    const prior = evaluate([service, instance, group]);
    expect(prior.map((f) => f.title)).toEqual([TITLES.lb_other]);
    expect(evaluate([service, worker, instance, group])).toEqual(prior);
  });

  it("leaves matching accepted flow traffic unattributed to either path", () => {
    const { service, worker, instance, group } = fixture({ loadBalancer: true });
    const eni = instance.volatile.NetworkInterfaces;
    if (!Array.isArray(eni) || eni.length === 0) throw new Error("Expected a normalized interface");
    const flow = flowInboundRecord("worker", PORT, "ACCEPT", { flows: 2 });
    flow.material.interface_id_h = (eni[0] as Record<string, string>).NetworkInterfaceId_h ?? "";
    const evidence = [service, worker, instance, group];
    const withoutFlow = evaluate(evidence);
    expect(withoutFlow.map((f) => f.title)).toEqual([TITLES.lb_other, TITLES.node_port_unobserved]);
    expect(evaluate([...evidence, flow])).toEqual(withoutFlow);
  });

  it("retains the legacy finding and fingerprint beside the new unranked result", () => {
    const { service, worker, instance, group } = fixture();
    const admin = securityGroupRecord("admin", [{ from: 22, v4: true }]);
    instance.material.SecurityGroups = [
      { GroupId_h: group.resource.stable_id_h },
      { GroupId_h: admin.resource.stable_id_h },
    ];
    const prior = evaluate([instance, admin, group]);
    expect(prior).toHaveLength(1);
    expect(prior[0]?.title).toBe(TITLES.admin);
    const evidence = [service, worker, instance, group, admin];
    const findings = evaluate(evidence);
    expect(findings.filter(isOpen)).toEqual(prior);
    expect(findings.filter((f) => f.title === TITLES.node_port_unobserved)).toHaveLength(1);
    expect(evaluate([group, admin, instance, service, worker])).toEqual(findings);
    const store = buildEvidenceStore({
      run_id: RUN_ID,
      profile: "full",
      aws_now: NOW,
      horizon: NOW,
      evidence,
      events: [],
      findings,
      history: { baseline: [], resolved: [] },
      aggregates: null,
      coverage: { receipts: [], controls: [], clusters: [], regions_by_account: { [ACCOUNT]: [REGION] } },
    });
    expect(hardenCandidates(store, { exploited: [] })).toEqual(prior);
  });
});

type Side =
  | "direct"
  | "direct-with-target"
  | "blocked"
  | "mediated"
  | "mixed"
  | "denied"
  | "capped"
  | "attributes-denied"
  | "wrong-dns"
  | "gateway-route"
  | "bpa-unknown";

function recordsOf(collector: "ec2" | "elb", pages: RawPage[], common: NormaliseContext) {
  const join = new ScopeJoin(collector);
  return [...pages.flatMap((p) => join.absorb(p)), ...join.finish()].map((item) => {
    const record = normaliseEvidence(item.kind, item.raw, {
      ...common,
      source: item.source,
      observed_at: item.observed_at,
    });
    if (!record.ok) throw new Error(record.detail);
    return record.record;
  });
}

async function ordinaryInventory(side: Side) {
  const mediated = side === "mediated" || side === "attributes-denied" || side === "wrong-dns";
  const f = fixture({ loadBalancer: mediated || side === "direct-with-target", privateNode: mediated });
  const t = makeCtx({ region: REGION });
  const operations: { name: string; token?: string }[] = [];
  const table = {
    VpcId: VPC,
    OwnerId: ACCOUNT,
    RouteTableId: TABLE,
    Associations: [
      { SubnetId: SUBNET, AssociationState: { State: "associated" } },
      ...(side === "gateway-route" ? [{ GatewayId: IGW, AssociationState: { State: "associated" } }] : []),
    ],
    Routes: [
      { DestinationCidrBlock: "10.0.0.0/16", State: "active", GatewayId: "local" },
      mediated
        ? { DestinationCidrBlock: "0.0.0.0/0", State: "active", NatGatewayId: "nat-00000000000000001" }
        : { DestinationCidrBlock: "0.0.0.0/0", State: "active", GatewayId: IGW },
    ],
  };
  const inbound = {
    Egress: false,
    RuleNumber: 100,
    Protocol: "6",
    RuleAction: "allow",
    CidrBlock: "0.0.0.0/0",
    PortRange: { From: PORT, To: PORT },
  };
  // The first matching rule is deliberately returned last by the API.
  const first =
    side === "blocked" || side === "mixed"
      ? [
          {
            ...inbound,
            RuleNumber: 80,
            RuleAction: "deny",
            CidrBlock: side === "mixed" ? "198.51.100.0/24" : "0.0.0.0/0",
          },
        ]
      : [];
  const client = {
    send(command: { constructor: { name: string }; input?: { NextToken?: string } }) {
      const name = command.constructor.name;
      const token = command.input?.NextToken;
      operations.push(token === undefined ? { name } : { name, token });
      switch (name) {
        case "DescribeInstancesCommand":
          return { Reservations: [{ Instances: [f.rawInstance] }] };
        case "DescribeSecurityGroupsCommand":
          return { SecurityGroups: [f.rawGroup] };
        case "DescribeRouteTablesCommand":
          if (side === "capped") return { RouteTables: [], NextToken: `${token ?? "next"}+` };
          return token === undefined ? { RouteTables: [], NextToken: "route-page-2" } : { RouteTables: [table] };
        case "DescribeInternetGatewaysCommand":
          return {
            InternetGateways: [
              { InternetGatewayId: IGW, OwnerId: ACCOUNT, Attachments: [{ VpcId: VPC, State: "available" }] },
            ],
          };
        case "DescribeNetworkAclsCommand":
          if (side === "denied") throw accessDenied();
          return {
            NetworkAcls: [
              {
                VpcId: VPC,
                OwnerId: ACCOUNT,
                NetworkAclId: ACL,
                Associations: [{ SubnetId: SUBNET }],
                Entries: [
                  { Egress: false, RuleNumber: 32768, Protocol: "-1", RuleAction: "deny", Ipv6CidrBlock: "::/0" },
                  inbound,
                  {
                    Egress: true,
                    RuleNumber: 100,
                    Protocol: "6",
                    RuleAction: "allow",
                    CidrBlock: "0.0.0.0/0",
                    PortRange: { From: 1024, To: 65535 },
                  },
                  ...first,
                ],
              },
            ],
          };
        case "DescribeVpcBlockPublicAccessOptionsCommand":
          return {
            VpcBlockPublicAccessOptions: {
              AwsAccountId: ACCOUNT,
              AwsRegion: REGION,
              InternetGatewayBlockMode: side === "bpa-unknown" ? "block-ingress" : "off",
              State: "default-state",
            },
          };
        default:
          return {};
      }
    },
  } as unknown as EC2Client;
  const ec2 = await collectEc2(t.ctx, { clients: { ec2: () => client } }, t.sink);
  expect(ec2.receipt.status).toBe("OK");
  const evidence = [...recordsOf("ec2", t.pages, f.common), f.worker, f.service];
  const receipts = [ec2.receipt, receipt("k8s", { cluster: CLUSTER })];
  if (mediated || side === "direct-with-target") {
    const elb = makeCtx({ region: REGION });
    const result = await collectElb(
      elb.ctx,
      {
        clients: {
          elb: () => ({
            describeLoadBalancers: async () => ({
              LoadBalancers: [
                {
                  LoadBalancerArn: LB,
                  State: { Code: "active" },
                  Type: "network",
                  Scheme: "internet-facing",
                  VpcId: VPC,
                  DNSName: side === "wrong-dns" ? "different.example.invalid" : "example.invalid",
                  IpAddressType: "ipv4",
                },
              ],
            }),
            describeListeners: async () => ({
              Listeners: [
                {
                  ListenerArn: LISTENER,
                  LoadBalancerArn: LB,
                  Port: 8443,
                  Protocol: "TCP",
                  TargetGroupArn: TG,
                },
              ],
            }),
            describeTargetGroups: async () => ({
              TargetGroups: [
                {
                  TargetGroupArn: TG,
                  Protocol: "TCP",
                  VpcId: VPC,
                  TargetType: "instance",
                  LoadBalancerArns: [LB],
                },
              ],
            }),
            describeTargetHealth: async () => ({
              TargetHealthDescriptions: [
                {
                  Target: { Id: INSTANCE, Port: PORT },
                  TargetHealth: { State: "healthy" },
                },
              ],
            }),
            describeTargetGroupClientIp: () =>
              side === "attributes-denied" ? Promise.reject(accessDenied()) : Promise.resolve(true),
          }),
        },
      },
      elb.sink,
    );
    expect(result.receipt.status).toBe("OK");
    receipts.push(result.receipt);
    evidence.push(...recordsOf("elb", elb.pages, f.common));
  }
  return { ...f, evidence, operations, receipts };
}

function report(finding: Finding, handles: HandleTable, receipts: CollectorReceipt[], records: EvidenceRecord[]) {
  const row = dashboardFinding(finding, {
    handles,
    verdicts: null,
    suppressions: [],
    accounts: [{ id: ACCOUNT }],
    coverage: {
      accounts: [ACCOUNT],
      regions_by_account: { [ACCOUNT]: [REGION] },
      clusters: [{ account: ACCOUNT, region: REGION, name: CLUSTER, resident: true }],
      receipts,
      controls: { pass: 0, fail: 0, na: 0 },
      org_mode: "none",
      planned_collectors: [],
      cluster_reads: {},
    },
  });
  const board = { ...dashboardInput(), findings: [row] };
  return {
    cause: row.cause,
    brief: buildAgentPrompt({
      finding,
      copy: copyFor(finding),
      evidence: projectEvidence(finding, { records }),
      resources: row.resources,
      resources_total: row.resources_total ?? row.resources.length,
      standing_rules: [],
    }),
    detail: renderFinding({
      finding: row,
      board,
      evidence: projectEvidence(finding, { records }),
      now: new Date(NOW),
      role: "viewer",
      intent: null,
      runs: [],
    }).body,
    listing: renderFindings(board, new URLSearchParams("view=all")).body,
  };
}

describe("passive NodePort inventory through collector, normalizer, rule and dashboard", () => {
  it.each([
    ["direct", "direct", "The internet gateway route and ordered network ACL allow the scoped path."],
    ["direct-with-target", "direct", "The matched load balancer target group preserves the client IP."],
    ["blocked", "blocked", "The ordered network ACL denies the NodePort."],
    ["mediated", "load_balancer_target_configured", "The matched load balancer target group preserves the client IP."],
    ["mixed", "unknown", "The ordered network ACL has incomplete or mixed inbound permissions."],
    ["denied", "unknown", "Describe Network Acls Access Denied"],
    ["capped", "unknown", "Describe Route Tables Pagination Incomplete"],
    ["attributes-denied", "blocked", "Target Group Attributes Access Denied"],
    ["wrong-dns", "blocked", "No exact load balancer listener and healthy instance target could be joined."],
    ["gateway-route", "unknown", "An internet gateway route table can redirect inbound traffic."],
    ["bpa-unknown", "unknown", "VPC Block Public Access or its exclusions prevent a direct decision."],
  ] as const)("qualifies %s inventory as %s", async (scenario, status, copy) => {
    const { worker, service, instance, group, evidence, handles, operations, receipts } =
      await ordinaryInventory(scenario);
    const finding = evaluate(evidence).find((x) => x.facts.node_port === PORT);
    if (finding === undefined) throw new Error("Expected an assessment");
    expect(finding.facts.node_port_path).toBe(status);
    expect(finding.exposure.internet).toBe(status === "direct");
    expect(isOpen(finding)).toBe(status === "direct");
    expect(finding.fingerprint).toBe(V014B.fingerprint?.(finding));
    const prior = evaluate([worker, service, instance, group]).find((x) => x.facts.node_port === PORT);
    if (prior !== undefined) expect(finding.finding_id).toBe(prior.finding_id);
    expect(evidence.find((record) => record.kind === "ec2.instance")).toMatchObject({
      eid: instance.eid,
      ahash: instance.ahash,
    });
    const { cause, detail, listing, brief } = report(finding, handles, receipts, evidence);
    const digest = renderItem(
      { finding, what: [{ kind: "text", text: finding.title }] },
      { table: {}, accounts: {}, packs: [], detector_packs: [] },
    );
    const ingressCheck = "First, check whether a load balancer or ingress controller uses this NodePort.";
    const restrict = "restrict only the cited direct path";
    for (const surface of [detail, brief ?? ""]) {
      expect(surface).toContain(ingressCheck);
      if (status === "direct") {
        expect(surface).toContain(restrict);
        expect(surface.indexOf(ingressCheck)).toBeLessThan(surface.indexOf(restrict));
        expect(surface).toContain("before and after the change");
      } else {
        expect(surface).not.toContain(restrict);
      }
    }
    expect(brief).not.toContain("the rule should still name only the ranges that need it");
    for (const message of [digest.full, digest.compact]) {
      expect(message).toContain(ingressCheck);
      expect(message).not.toContain("narrow the world-open rule");
    }
    if (scenario === "denied" || scenario === "capped") expect(cause).toBe("failure");
    if (scenario === "mixed" || scenario === "bpa-unknown" || scenario === "gateway-route") expect(cause).toBe("build");
    if (scenario === "attributes-denied") {
      expect(cause).toBeUndefined();
      expect(detail).toContain(">Assessed<");
      expect(receipts.flatMap(nodePortReadGaps)).toEqual([
        { api: "elasticloadbalancing:DescribeTargetGroupAttributes", reason: "AccessDenied" },
      ]);
    }
    expect(detail).toContain(copy);
    expect(listing).toContain(finding.title);
    if (scenario === "mediated") expect(detail).toContain("Target health alone does not establish");
    if (scenario === "mediated" || scenario === "blocked") {
      expect(detail).toContain(">Assessed<");
      expect(report({ ...finding, title: "Network control verified" }, handles, receipts, evidence).detail).toContain(
        ">Assessed<",
      );
    }
    if (scenario === "mixed") {
      const sameTitle = report({ ...finding, title: TITLES.node_port_blocked }, handles, receipts, evidence);
      expect(sameTitle.detail).not.toContain(">Assessed<");
    }
    if (scenario === "capped")
      expect(operations.filter((c) => c.name === "DescribeRouteTablesCommand")).toHaveLength(5);
    if (scenario === "direct")
      expect(operations).toContainEqual({ name: "DescribeRouteTablesCommand", token: "route-page-2" });
  });
});

it("bounds optional EC2 reads to five VPC-filtered pages per API and one regional BPA read", async () => {
  const scope = makeCtx({ region: REGION });
  const base = new ReceiptBuilder("ec2", { account: ACCOUNT, region: REGION }, scope.ctx.clock);
  const scopes = new Map<string, Set<string>>();
  const rid = (prefix: string, n: number) => `${prefix}-${n.toString(16).padStart(8, "0")}`;
  let omitted = 0;
  for (let vpc = 1; vpc <= 9; vpc++) {
    for (let subnet = 1; subnet <= 65; subnet++) {
      if (
        rememberNodeSubnets(scopes, {
          VpcId: rid("vpc", vpc),
          NetworkInterfaces: [{ SubnetId: rid("subnet", subnet) }],
        })
      )
        omitted++;
    }
  }
  expect([...scopes.values()].map((subnets) => subnets.size)).toEqual(Array(8).fill(64));
  expect(omitted).toBe(8 + 65);

  const replies = {
    DescribeRouteTablesCommand: ["RouteTables", "vpc-id"],
    DescribeInternetGatewaysCommand: ["InternetGateways", "attachment.vpc-id"],
    DescribeNetworkAclsCommand: ["NetworkAcls", "vpc-id"],
  } as const;
  const calls = new Map<string, number>();
  const client = {
    send(command: {
      constructor: { name: string };
      input: { NextToken?: string; Filters?: { Name: string; Values: string[] }[]; MaxResults?: number };
    }) {
      const { name } = command.constructor;
      calls.set(name, (calls.get(name) ?? 0) + 1);
      if (name === "DescribeVpcBlockPublicAccessOptionsCommand") {
        expect(command.input).toEqual({});
        return {
          VpcBlockPublicAccessOptions: {
            AwsAccountId: ACCOUNT,
            AwsRegion: REGION,
            InternetGatewayBlockMode: "off",
            State: "default-state",
          },
        };
      }
      const [field, filter] = replies[name as keyof typeof replies];
      const next = Number(command.input.NextToken ?? "0") + 1;
      expect(command.input.MaxResults).toBe(100);
      expect(command.input.Filters).toEqual([{ Name: filter, Values: [expect.stringMatching(/^vpc-0000000[1-8]$/)] }]);
      return { [field]: [], ...(next < 5 ? { NextToken: String(next) } : {}) };
    },
  } as unknown as EC2Client;
  await collectNodePortNetwork(scope.ctx, client, scopes, scope.sink, base);
  expect([...calls.values()]).toEqual([1, 40, 40, 40]);
  expect(scope.pages).toHaveLength(8);
  expect(base.finish()).toMatchObject({ status: "OK", api_calls: 121, errors: [] });
});

it("reuses ELB topology reads and caps optional attributes at 100 named target groups", async () => {
  const scope = makeCtx({ region: REGION });
  const prefix = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}`;
  const paths = Array.from({ length: 101 }, (_, n) => {
    const id = n.toString(16).padStart(16, "0");
    return {
      lb: `${prefix}:loadbalancer/net/sample-web/${id}`,
      listener: `${prefix}:listener/net/sample-web/${id}/0000000000000000`,
      group: `${prefix}:targetgroup/sample-web/${id}`,
    };
  });
  const attrs: string[] = [];
  const result = await collectElb(
    scope.ctx,
    {
      clients: {
        elb: () => ({
          describeLoadBalancers: async () => ({
            LoadBalancers: paths.map(({ lb }) => ({
              LoadBalancerArn: lb,
              State: { Code: "active" },
              Type: "network",
              Scheme: "internet-facing",
              VpcId: VPC,
              DNSName: "example.invalid",
              IpAddressType: "ipv4",
            })),
          }),
          describeListeners: async (arn) => ({
            Listeners: paths
              .filter(({ lb }) => lb === arn)
              .map(({ lb, listener, group }) => ({
                ListenerArn: listener,
                LoadBalancerArn: lb,
                TargetGroupArn: group,
                Protocol: "TCP",
                Port: 8443,
              })),
          }),
          describeTargetGroups: async () => ({
            TargetGroups: paths.map(({ lb, group }) => ({
              TargetGroupArn: group,
              LoadBalancerArns: [lb],
              TargetType: "instance",
              Protocol: "TCP",
              VpcId: VPC,
            })),
          }),
          describeTargetHealth: async () => ({
            TargetHealthDescriptions: [{ Target: { Id: INSTANCE, Port: PORT }, TargetHealth: { State: "healthy" } }],
          }),
          describeTargetGroupClientIp: (arn) => {
            attrs.push(arn);
            return Promise.resolve(true);
          },
        }),
      },
    },
    scope.sink,
  );
  expect(attrs).toEqual(paths.slice(0, 100).map(({ group }) => group));
  expect(result.receipt).toMatchObject({ status: "OK", api_calls: 304 });
  expect(nodePortReadGaps(result.receipt)).toEqual([
    { api: "elasticloadbalancing:DescribeTargetGroupAttributes", reason: "BudgetExhausted" },
  ]);
});
