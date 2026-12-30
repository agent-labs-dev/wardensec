import { describe, expect, it } from "vitest";
import { type EvidenceRecord, eidFor, type Finding, type KeyedHash } from "../../model/index.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import { ACCOUNT, baseInput, CLUSTER, healthyReceipts, receipt } from "../__fixtures__/estate.js";
import {
  ADMIN_H,
  BASTION_IP_H,
  BASTION_ROLE_H,
  CONTROL_PLANE_IP_H,
  dailyEstate,
  ec2Estate,
  h,
  hourlyEstate,
  INTRUDER_H,
  MANAGER_H,
  NODE_H,
  NODE_IP_H,
  NODE_ROLE_H,
  nodeClaim,
  plainRecord,
  quietEstate,
  ROGUE_IP_H,
  ROGUE_NODE_H,
  request,
  runWithManagers,
  V029_FIXTURES,
} from "../__fixtures__/V-029.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { handedOffTo } from "../profile.js";
import { CODES, DENIED_BURST_REQUESTS, POD_TUNNEL_TITLE, TITLES, V029 } from "./V-029.js";

// V-029: cluster audit behaviours over the eks-audit rows, identity by the boundary's authenticator-decided class, the
// deployer by the keyed admission.managers, never by a name.

function run(input: Partial<Input> = {}) {
  const ctx = buildRuleCtx(RuleCtxInput.parse(baseInput({ run: runWithManagers(), ...input })));
  const out = runEngine([V029], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

function only(findings: readonly Finding[], code: string): Finding[] {
  return findings.filter((f) => f.facts.code === code);
}

function one(findings: readonly Finding[], code: string): Finding {
  const all = only(findings, code);
  expect(all, code).toHaveLength(1);
  return all[0] as Finding;
}

describe("V-029 hourly checks", () => {
  it("files the impersonated admission manager CRITICAL with no exemption, on the cluster, citing the row", () => {
    const out = run({ evidence: hourlyEstate() });
    const f = one(out.findings, CODES.ADMISSION_MANAGER_IMPERSONATED);
    expect(f).toMatchObject({
      title: TITLES.ADMISSION_MANAGER_IMPERSONATED,
      mode: "log",
      account: ACCOUNT,
      cluster: CLUSTER,
    });
    expect(f.severity.assigned).toBe("critical");
    expect(f.facts).toMatchObject({ principal_h: INTRUDER_H, target_h: MANAGER_H, target_is_wardensec: false });
    expect(f.evidence[0]?.fields).toEqual(expect.arrayContaining(["material.impersonated_user_h"]));
    // The deployer itself being impersonated is still the finding: the class says who authenticated, not the target.
    const asDeployer = run({
      evidence: [
        request("eksaudit.self_admission", {
          user: MANAGER_H,
          identity: "service_account",
          verb: "get",
          resource: "pods",
          impersonated: true,
          impersonated_user_h: h("system:serviceaccount:wardensec:keeper"),
          impersonates_wardensec: true,
        }),
      ],
    });
    expect(one(asDeployer.findings, CODES.ADMISSION_MANAGER_IMPERSONATED).facts.target_is_wardensec).toBe(true);
  });

  it("RBAC and aws-auth writes: the deployer and the control plane are exempt from RBAC; aws-auth by the deployer is HIGH", () => {
    const out = run({ evidence: hourlyEstate() });
    const rbac = only(out.findings, CODES.RBAC_WRITE_BY_NON_DEPLOYER);
    expect(rbac.map((f) => [f.facts.resource, f.severity.assigned]).sort()).toEqual([
      ["clusterrolebindings", "critical"],
      ["rolebindings", "high"],
    ]);
    expect(one(out.findings, CODES.AWSAUTH_WRITE).severity.assigned).toBe("critical");
    const deployer = run({
      evidence: [
        request("eksaudit.awsauth_write", {
          user: MANAGER_H,
          identity: "service_account",
          verb: "patch",
          resource: "configmaps",
          namespace: "kube-system",
        }),
        request("eksaudit.rbac_write", {
          user: MANAGER_H,
          identity: "service_account",
          verb: "create",
          resource: "clusterrolebindings",
        }),
      ],
    });
    expect(deployer.findings.map((f) => [f.facts.code, f.severity.assigned])).toEqual([[CODES.AWSAUTH_WRITE, "high"]]);
  });

  it("the deployer is the configured identity only: the same service account with no managers configured is not exempt", () => {
    const evidence = [
      request("eksaudit.rbac_write", {
        user: MANAGER_H,
        identity: "service_account",
        verb: "create",
        resource: "clusterrolebindings",
      }),
    ];
    expect(run({ evidence }).findings).toHaveLength(0);
    const unconfigured = run({ evidence, run: { ...runWithManagers(), admission_managers_h: [] } });
    expect(one(unconfigured.findings, CODES.RBAC_WRITE_BY_NON_DEPLOYER).facts.identity).toBe("service_account");
    // A name like the deployer's that is not pod-bound is not the deployer either.
    const unbound = run({
      evidence: [
        request("eksaudit.rbac_write", { user: MANAGER_H, identity: "other", verb: "create", resource: "roles" }),
      ],
    });
    expect(only(unbound.findings, CODES.RBAC_WRITE_BY_NON_DEPLOYER)).toHaveLength(1);
  });

  it("cites a repeated namespace write once, keeps history at info and judges later writes", () => {
    const requestFor = (resource: string) =>
      request("eksaudit.self_admission", {
        user: h("sample-install-writer"),
        identity: "iam_mapped",
        verb: "patch",
        resource,
        namespace: "wardensec",
      });
    const first = requestFor("configmaps");
    const second = requestFor("secrets");
    const duplicate = { ...first, eid: eidFor(first.kind, ACCOUNT, first.source.region, "duplicate") };
    const watched = new Date(Date.parse(String(first.volatile.last)) + 500).toISOString();
    const later = {
      ...second,
      eid: eidFor(second.kind, ACCOUNT, second.source.region, "later"),
      volatile: { ...second.volatile, last: new Date(Date.parse(watched) + 500).toISOString() },
    };
    const { findings } = run({
      evidence: [first, duplicate, second, later],
      run: { ...runWithManagers(), watching_since: watched },
    });
    const rows = only(findings, CODES.SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER);
    expect(rows).toHaveLength(2);
    const historical = rows.find((f) => f.facts.before_install === true);
    expect(historical?.severity.assigned).toBe("info");
    expect(historical?.evidence).toHaveLength(1);
    expect(rows.find((f) => f.facts.before_install !== true)?.severity.assigned).toBe("high");
  });

  it("anonymous answered, TokenRequests for kube-system and the deployer, own-namespace writes", () => {
    const out = run({ evidence: hourlyEstate() });
    expect(one(out.findings, CODES.ANONYMOUS_ALLOWED).severity.assigned).toBe("high");
    expect(one(out.findings, CODES.TOKEN_FOR_SYSTEM_SA).facts).toMatchObject({ kube_system: true });
    expect(one(out.findings, CODES.SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER).severity.assigned).toBe("high");
    const forManager = run({
      evidence: [
        request("eksaudit.self_admission", {
          user: ADMIN_H,
          identity: "iam_mapped",
          verb: "create",
          resource: "serviceaccounts",
          subresource: "token",
          namespace: "gitops",
          token_subject_h: MANAGER_H,
        }),
      ],
    });
    expect(one(forManager.findings, CODES.TOKEN_FOR_SYSTEM_SA).facts).toMatchObject({
      subject_h: MANAGER_H,
      kube_system: false,
    });
    const anonymousSecret = run({
      evidence: [
        request("eksaudit.anonymous", {
          user: h("system:anonymous"),
          identity: "anonymous",
          verb: "get",
          resource: "secrets",
        }),
      ],
    });
    expect(one(anonymousSecret.findings, CODES.ANONYMOUS_ALLOWED).severity.assigned).toBe("critical");
  });

  it.each([
    ["exec", "critical"],
    ["attach", "critical"],
    ["portforward", "critical"],
    ["proxy", "critical"],
    ["log", "high"],
  ])("an anonymous GET of pods/%s that was answered is %s", (subresource, severity) => {
    const into = request("eksaudit.anonymous", {
      user: h("system:anonymous"),
      identity: "anonymous",
      verb: "get",
      resource: "pods",
      subresource,
      namespace: "app",
    });
    const f = one(run({ evidence: [into] }).findings, CODES.ANONYMOUS_ALLOWED);
    expect(f.severity.assigned).toBe(severity);
  });
});

describe("V-029 daily checks", () => {
  it("exec and attach, Secret lists by a person, legacy tokens, bursts and an off-node node claim", () => {
    const out = run({ evidence: dailyEstate() });
    expect(
      only(out.findings, CODES.EXEC_OR_ATTACH)
        .map((f) => [f.facts.subresource, f.severity.assigned])
        .sort(),
    ).toEqual([
      ["attach", "critical"],
      ["exec", "high"],
    ]);
    expect(one(out.findings, CODES.SECRET_LIST_BY_NON_CONTROL_PLANE).facts.cluster_wide).toBe(true);
    expect(one(out.findings, CODES.LEGACY_TOKEN_USE).facts.requests).toBe(40);
    expect(one(out.findings, CODES.DENIED_BURST).facts).toMatchObject({
      principal_h: INTRUDER_H,
      requests: 60,
      rows: 5,
    });
    expect(one(out.findings, CODES.DELETE_BURST)).toMatchObject({ severity: { assigned: "critical" } });
    const node = one(out.findings, CODES.NODE_IDENTITY_OFF_NODE);
    expect(node.facts).toMatchObject({ reason: "address_not_a_node" });
    expect(node.evidence[0]?.fields).toEqual(expect.arrayContaining(["material.source_h", "material.iam_arn_h"]));
  });

  it.each(["portforward", "proxy"])("%s into a pod is filed under its own words, as grave as exec", (subresource) => {
    const into = (namespace: string, code = 200) =>
      request("eksaudit.sensitive_verb", {
        user: INTRUDER_H,
        identity: "iam_mapped",
        verb: "create",
        resource: "pods",
        subresource,
        namespace,
        ...(code === 200 ? {} : { decision: "forbid" as const, code }),
      });
    const f = one(run({ evidence: [into("app")] }).findings, CODES.EXEC_OR_ATTACH);
    expect(f).toMatchObject({ title: POD_TUNNEL_TITLE, severity: { assigned: "high" }, facts: { subresource } });
    expect(CHECK_COPY[`V-029::${f.title}`]?.what).toMatch(/port-forward/);
    const system = one(run({ evidence: [into("kube-system")] }).findings, CODES.EXEC_OR_ATTACH);
    expect(system.severity.assigned).toBe("critical");
    expect(run({ evidence: [into("app", 403)] }).findings).toEqual([]);
  });

  it.each(["portforward", "proxy", "exec", "attach"])(
    "%s with no recorded outcome is filed, and its words claim none",
    (subresource) => {
      const asked = request("eksaudit.sensitive_verb", {
        user: INTRUDER_H,
        identity: "iam_mapped",
        verb: "create",
        resource: "pods",
        subresource,
        namespace: "app",
      });
      const { decision: _decision, code: _code, ...material } = asked.material;
      const f = one(run({ evidence: [{ ...asked, material }] }).findings, CODES.EXEC_OR_ATTACH);
      const copy = CHECK_COPY[`V-029::${f.title}`];
      expect(copy?.label).toMatch(/requested/);
      expect(copy?.label).not.toMatch(/opened|attached to|used/);
      expect(copy?.what).toContain("the audit log records no refusal");
      expect(copy?.what).not.toMatch(/allowed|succeeded|reached|\bran\b/);
    },
  );

  it("a node claim is held to the address of an instance whose profile carries the claimed role, and a claim without IAM is never a node", () => {
    const claims = (r: ReturnType<typeof nodeClaim>[]) =>
      only(run({ evidence: [...r, ...ec2Estate()] }).findings, CODES.NODE_IDENTITY_OFF_NODE).map((f) => f.facts.reason);
    // The kubelet on its own instance, which holds its address on the instance, not on an interface the ec2 read lists.
    expect(claims([nodeClaim(NODE_H, NODE_IP_H, NODE_ROLE_H)])).toEqual([]);
    expect(claims([nodeClaim(NODE_H, NODE_IP_H, h("arn:role/admin"))])).toEqual(["role_not_a_node_role"]);
    expect(claims([nodeClaim(NODE_H, ROGUE_IP_H, NODE_ROLE_H)])).toEqual(["address_not_a_node"]);
    expect(claims([nodeClaim(NODE_H, NODE_IP_H, undefined, false)])).toEqual(["not_through_iam"]);
    // The node role from the cluster's own control-plane interface: an address in the VPC, held by no node.
    expect(claims([nodeClaim(NODE_H, CONTROL_PLANE_IP_H, NODE_ROLE_H)])).toEqual(["address_not_a_node"]);
    // The node role from another instance of the estate, whose profile does not carry it.
    expect(claims([nodeClaim(NODE_H, BASTION_IP_H, NODE_ROLE_H)])).toEqual(["address_not_a_node"]);
    // The bastion's role from the node's address: the role is an instance's, not that node's.
    expect(claims([nodeClaim(NODE_H, NODE_IP_H, BASTION_ROLE_H)])).toEqual(["address_not_a_node"]);
    // With no EC2 evidence read, the check is not evaluated at all: an unread estate never clears a claim.
    const unread = run({
      evidence: [nodeClaim(NODE_H, ROGUE_IP_H, NODE_ROLE_H)],
      receipts: healthyReceipts().filter((r) => r.collector !== "ec2"),
    });
    expect(only(unread.findings, CODES.NODE_IDENTITY_OFF_NODE)).toHaveLength(0);
    expect(unread.skipped.some((s) => s.rule_id === "V-029")).toBe(true);
  });

  // The cluster's own network, another network in the same Region, and what each holds.
  const VPC_H = h("vpc:web");
  const OTHER_VPC_H = h("vpc:other");
  const NAT_IP_H = h("ip:198.51.100.7");
  const OTHER_NAT_IP_H = h("ip:198.51.100.8");
  const NODE_PUBLIC_H = h("ip:198.51.100.20");
  const OTHER_PUBLIC_H = h("ip:198.51.100.21");
  const FARGATE_ROLE_H = h("arn:role/fargate-pods");
  const receipts = [...healthyReceipts(), receipt("ec2", { region: "us-west-2" })];
  const nat = (id: string, vpc: KeyedHash, ip: KeyedHash) =>
    plainRecord("ec2.nat_gateway", "AWS::EC2::NatGateway", id, "us-west-2", {
      VpcId_h: vpc,
      NatGatewayAddresses: [{ PublicIp_h: ip }],
    });
  const instance = (id: string, vpc: KeyedHash, pub: KeyedHash, ip: KeyedHash | undefined) =>
    plainRecord(
      "ec2.instance",
      "AWS::EC2::Instance",
      id,
      "us-west-2",
      {
        "State.Name": "running",
        IamInstanceProfile: { Arn_h: h("arn:instance-profile/web-nodes") },
        VpcId_h: vpc,
        PublicIpAddress_h: pub,
      },
      ip === undefined ? {} : { PrivateIpAddress_h: ip },
    );
  const cluster = (priv: boolean, vpc: KeyedHash | null = VPC_H, name?: string) => {
    const r = plainRecord("eks.cluster", "AWS::EKS::Cluster", `web-${String(priv)}`, "us-west-2", {
      resourcesVpcConfig: {
        endpointPublicAccess: true,
        endpointPrivateAccess: priv,
        ...(vpc === null ? {} : { vpcId_h: vpc }),
      },
    });
    return name === undefined ? r : { ...r, source: { ...r.source, cluster: name } };
  };
  const estate = [
    nat("nat-web", VPC_H, NAT_IP_H),
    nat("nat-other", OTHER_VPC_H, OTHER_NAT_IP_H),
    instance("i-web-2", VPC_H, NODE_PUBLIC_H, h("ip:10.0.1.6")),
    instance("i-other-1", OTHER_VPC_H, OTHER_PUBLIC_H, h("ip:10.9.0.1")),
  ];
  const reasons = (r: EvidenceRecord[], rs = receipts) =>
    only(run({ evidence: [...r, ...ec2Estate()], receipts: rs }).findings, CODES.NODE_IDENTITY_OFF_NODE).map(
      (f) => f.facts.reason,
    );

  it("a node's name proves the address it calls from: replaced nodes and Fargate are nodes; another node's address is not", () => {
    const fargateEntry = plainRecord("eks.access_entry", "AWS::EKS::AccessEntry", "ae-fargate", "us-west-2", {
      principalArn_h: FARGATE_ROLE_H,
      type: "FARGATE_LINUX",
    });
    // A node replaced since its calls: no instance holds its address, its name does.
    expect(reasons([nodeClaim(ROGUE_NODE_H, h("ip:10.0.4.4"), NODE_ROLE_H, true, true)])).toEqual([]);
    // A Fargate pod's kubelet: its name carries the interface's address, its role is a Fargate access entry's.
    expect(reasons([nodeClaim(ROGUE_NODE_H, h("ip:10.0.5.5"), FARGATE_ROLE_H, true, true), fargateEntry])).toEqual([]);
    // Any other access entry's principal is no node role.
    const standard = { ...fargateEntry, material: { ...fargateEntry.material, type: "STANDARD" } };
    expect(reasons([nodeClaim(ROGUE_NODE_H, h("ip:10.0.5.5"), FARGATE_ROLE_H, true, true), standard])).toEqual([
      "role_not_a_node_role",
    ]);
    // Node A's identity from node B's address: B is a node, but not the one named.
    expect(reasons([nodeClaim(ROGUE_NODE_H, NODE_IP_H, NODE_ROLE_H, true, false), cluster(true)])).toEqual([
      "not_the_named_node",
    ]);
    // On an IPv6 cluster a node calls from its IPv6 address: the mismatch is unproven, never a High or a pass.
    const ipv6 = {
      ...cluster(true),
      material: { ...cluster(true).material, kubernetesNetworkConfig: { ipFamily: "ipv6" } },
    };
    const v6 = run({
      evidence: [nodeClaim(NODE_H, h("ip:fd00::5"), NODE_ROLE_H, true, false), ipv6, ...ec2Estate()],
      receipts,
    });
    expect(only(v6.findings, CODES.NODE_IDENTITY_OFF_NODE)).toEqual([]);
    expect(v6.unobserved.some((u) => u.rule_id === "V-029" && u.check === CODES.NODE_IDENTITY_OFF_NODE)).toBe(true);
    // With no cluster record the endpoint may be public only: the mismatch is unproven.
    expect(reasons([nodeClaim(ROGUE_NODE_H, NODE_IP_H, NODE_ROLE_H, true, false)])).toEqual([]);
    // A resource-name host is held to the instance, in the claim's own region and the cluster's network.
    expect(reasons([nodeClaim(NODE_H, NODE_IP_H, NODE_ROLE_H, true, undefined, "eu-west-1")])).toEqual([
      "address_not_a_node",
    ]);
    const elsewhere = instance("i-web-3", OTHER_VPC_H, OTHER_PUBLIC_H, h("ip:10.0.1.7"));
    expect(reasons([nodeClaim(NODE_H, h("ip:10.0.1.7"), NODE_ROLE_H), elsewhere, cluster(true)])).toEqual([
      "address_not_a_node",
    ]);
    expect(reasons([nodeClaim(NODE_H, h("ip:10.0.1.7"), NODE_ROLE_H), elsewhere])).toEqual([]);
  });

  it("on a public-only endpoint a node calls from its own network's NAT or its own public address, nowhere else", () => {
    // Healthy: the node's requests leave through the cluster network's NAT gateway, or from its own public address.
    expect(reasons([nodeClaim(NODE_H, NAT_IP_H, NODE_ROLE_H, true, false), cluster(false), ...estate])).toEqual([]);
    expect(reasons([nodeClaim(NODE_H, NODE_PUBLIC_H, NODE_ROLE_H, true, false), cluster(false), ...estate])).toEqual(
      [],
    );
    // P1: another network's NAT gateway in the same Region. P2: another network's instance's public address.
    expect(reasons([nodeClaim(NODE_H, OTHER_NAT_IP_H, NODE_ROLE_H, true, false), cluster(false), ...estate])).toEqual([
      "address_not_a_node",
    ]);
    expect(reasons([nodeClaim(NODE_H, OTHER_PUBLIC_H, NODE_ROLE_H, true, false), cluster(false), ...estate])).toEqual([
      "address_not_a_node",
    ]);
    // The cluster's network unknown, or the Region's addresses unread: unproven.
    expect(
      reasons([nodeClaim(NODE_H, OTHER_NAT_IP_H, NODE_ROLE_H, true, false), cluster(false, null), ...estate]),
    ).toEqual([]);
    expect(
      reasons([nodeClaim(NODE_H, ROGUE_IP_H, NODE_ROLE_H, true, false), cluster(false), ...estate], healthyReceipts()),
    ).toEqual([]);
    // With private access the NAT address proves nothing.
    expect(reasons([nodeClaim(NODE_H, NAT_IP_H, NODE_ROLE_H, true, false), cluster(true), ...estate])).toEqual([
      "not_the_named_node",
    ]);
    // An instance in the cluster's network whose profile does not carry the node role proves nothing.
    const bastionHost = {
      ...instance("i-bastion-2", VPC_H, h("ip:198.51.100.30"), h("ip:10.0.1.30")),
    };
    const bastionMaterial = {
      ...bastionHost.material,
      IamInstanceProfile: { Arn_h: h("arn:instance-profile/bastion") },
    };
    expect(
      reasons([
        nodeClaim(NODE_H, h("ip:198.51.100.30"), NODE_ROLE_H, true, false),
        { ...bastionHost, material: bastionMaterial },
        cluster(false),
        ...estate,
      ]),
    ).toEqual(["address_not_a_node"]);
    // The claim's cluster is read in its own Region: a public-only cluster of that name elsewhere proves nothing.
    const away = {
      ...cluster(false, VPC_H, CLUSTER),
      source: { ...cluster(false).source, region: "eu-west-1", cluster: CLUSTER },
    };
    expect(
      reasons([nodeClaim(NODE_H, NAT_IP_H, NODE_ROLE_H, true, false), cluster(true, VPC_H, CLUSTER), away, ...estate]),
    ).toEqual(["not_the_named_node"]);
    // The claim's cluster is read by its name when the Region holds two.
    const two = [cluster(true, VPC_H, CLUSTER), cluster(false, VPC_H, "other")];
    expect(reasons([nodeClaim(NODE_H, NAT_IP_H, NODE_ROLE_H, true, false), ...two, ...estate])).toEqual([
      "not_the_named_node",
    ]);
  });

  it("a node named by its instance id is held to that instance's address; only that instance gone is unproven", () => {
    const NAMED_H = h("i-web-2");
    const claim = (from: KeyedHash, instance: KeyedHash = NAMED_H) =>
      nodeClaim(NODE_H, from, NODE_ROLE_H, true, undefined, "us-west-2", instance);
    expect(reasons([claim(h("ip:10.0.1.6")), ...estate])).toEqual([]);
    // The named instance found at the address, but its profile does not carry the claimed node role.
    const other = instance("i-web-9", VPC_H, OTHER_PUBLIC_H, h("ip:10.0.1.9"));
    const otherMaterial = { ...other.material, IamInstanceProfile: { Arn_h: h("arn:instance-profile/bastion") } };
    expect(reasons([claim(h("ip:10.0.1.9"), h("i-web-9")), { ...other, material: otherMaterial }, ...estate])).toEqual([
      "role_not_a_node_role",
    ]);
    expect(reasons([claim(ROGUE_IP_H), ...estate])).toEqual(["not_the_named_node"]);
    // The named instance replaced (gone from the read, or read without its address): that claim is unproven.
    const out = run({ evidence: [claim(ROGUE_IP_H, h("i-gone")), ...estate, ...ec2Estate()], receipts });
    expect(only(out.findings, CODES.NODE_IDENTITY_OFF_NODE)).toEqual([]);
    expect(out.unobserved).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ rule_id: "V-029", check: CODES.NODE_IDENTITY_OFF_NODE, status: "PARTIAL" }),
      ]),
    );
    const bare = instance("i-bare", VPC_H, OTHER_PUBLIC_H, undefined);
    expect(reasons([claim(ROGUE_IP_H, h("i-bare")), bare, ...estate])).toEqual([]);
    // Another instance gone in the Region changes nothing for a claim that names a live one, or none.
    expect(reasons([claim(ROGUE_IP_H), bare, ...estate])).toEqual(["not_the_named_node"]);
    expect(reasons([nodeClaim(NODE_H, ROGUE_IP_H, NODE_ROLE_H), bare, ...estate])).toEqual(["address_not_a_node"]);
  });

  it("node roles are those instances carry, node access entries and aws-auth's node templates; hybrid names stay unproven", () => {
    const PODS_ROLE_H = h("arn:role/fargate-pods-mapped");
    const auth = (template: boolean) => ({
      ...plainRecord("k8s.aws_auth", "K8s::AwsAuth", "aws-auth", "us-west-2", {
        parse_ok: true,
        map_roles: [{ arn_h: PODS_ROLE_H, groups: [], masters: false }],
        map_users: [],
      }),
      volatile: { node_template: { map_roles: template ? [0] : [], map_users: [] } },
    });
    // A Fargate pod-execution role mapped only in aws-auth, under a node's own template: a node.
    expect(reasons([nodeClaim(ROGUE_NODE_H, h("ip:10.0.5.5"), PODS_ROLE_H, true, true), auth(true)])).toEqual([]);
    // N1: the same role mapped by hand to a fixed node name is no node role.
    expect(reasons([nodeClaim(ROGUE_NODE_H, h("ip:10.0.5.5"), PODS_ROLE_H, true, true), auth(false)])).toEqual([
      "role_not_a_node_role",
    ]);
    // A profile's role that no instance carries is no node role.
    const loose = plainRecord("iam.instance_profile", "AWS::IAM::InstanceProfile", "ip-loose", "global", {
      Arn_h: h("arn:instance-profile/loose"),
      Roles: [{ Arn_h: h("arn:role/loose") }],
    });
    expect(reasons([nodeClaim(ROGUE_NODE_H, h("ip:10.0.5.5"), h("arn:role/loose"), true, true), loose])).toEqual([
      "role_not_a_node_role",
    ]);
    // A hybrid node's name is any host name: its claim is proven by the name, else unproven.
    const hybrid = plainRecord("eks.access_entry", "AWS::EKS::AccessEntry", "ae-hybrid", "us-west-2", {
      principalArn_h: h("arn:role/hybrid"),
      type: "HYBRID_LINUX",
    });
    expect(reasons([nodeClaim(ROGUE_NODE_H, ROGUE_IP_H, h("arn:role/hybrid")), hybrid])).toEqual([]);
    expect(reasons([nodeClaim(ROGUE_NODE_H, h("ip:10.0.8.8"), h("arn:role/hybrid"), true, true), hybrid])).toEqual([]);
  });

  it("bursts need volume and breadth; anonymous refusals and the deployer's prunes never count", () => {
    const denied = (count: number, shapes: number) =>
      Array.from({ length: shapes }, (_, i) =>
        request("eksaudit.denied", {
          user: ADMIN_H,
          identity: "iam_mapped",
          verb: "get",
          resource: `r${i}`,
          decision: "forbid",
          count: Math.ceil(count / shapes),
        }),
      );
    expect(only(run({ evidence: denied(DENIED_BURST_REQUESTS, 5) }).findings, CODES.DENIED_BURST)).toHaveLength(1);
    expect(only(run({ evidence: denied(DENIED_BURST_REQUESTS, 4) }).findings, CODES.DENIED_BURST)).toHaveLength(0);
    expect(only(run({ evidence: denied(40, 5) }).findings, CODES.DENIED_BURST)).toHaveLength(0);
    expect(run({ evidence: quietEstate() }).findings).toEqual([]);
  });

  describe("deletions by volume", () => {
    const SA_H = h("system:serviceaccount:ci:runner-controller");
    const deleted = (resource: string, count: number, over: Partial<Parameters<typeof request>[1]> = {}) =>
      request("eksaudit.delete", {
        user: SA_H,
        identity: "service_account",
        verb: "delete",
        resource,
        count,
        ...(resource === "namespaces" || resource === "nodeclaims" ? {} : { namespace: "ci" }),
        ...over,
      });
    const person = { user: ADMIN_H, identity: "iam_mapped" } as const;
    const bursts = (evidence: EvidenceRecord[]) =>
      only(run({ evidence }).findings, CODES.DELETE_BURST).map((f) => [
        f.severity.assigned,
        f.facts.requests,
        f.facts.namespaces_deleted,
      ]);

    it.each(["pods", "jobs", "events", "leases", "nodeclaims"])(
      "a service account clearing its finished %s is not a burst at any volume",
      (resource) => {
        expect(bursts([deleted(resource, 400)])).toEqual([]);
      },
    );

    it("a service account's other deletions are judged on their own count", () => {
      expect(bursts([deleted("pods", 400), deleted("deployments", 30)])).toEqual([["high", 30, 0]]);
      expect(bursts([deleted("pods", 400), deleted("deployments", 24)])).toEqual([]);
      expect(bursts([deleted("pods", 400), deleted("secrets", 200)])).toEqual([["critical", 200, 0]]);
      expect(bursts([deleted("namespaces", 3), deleted("secrets", 30)])).toEqual([["critical", 33, 3]]);
    });

    it.each(["deployments", "statefulsets", "secrets", "configmaps", "persistentvolumeclaims"])(
      "a service account deleting %s in bulk is still a burst",
      (resource) => {
        expect(bursts([deleted(resource, 25)])).toEqual([["high", 25, 0]]);
      },
    );

    it("only an unimpersonated service account is a controller: a person or a borrowed identity still counts", () => {
      expect(bursts([deleted("pods", 25, person)])).toEqual([["high", 25, 0]]);
      expect(bursts([deleted("pods", 400, person)])).toEqual([["critical", 400, 0]]);
      expect(bursts([deleted("deployments", 30, person)])).toEqual([["high", 30, 0]]);
      expect(bursts([deleted("pods", 400, { identity: "other" })])).toEqual([["critical", 400, 0]]);
      expect(bursts([deleted("pods", 400, { impersonated: true })])).toEqual([["critical", 400, 0]]);
    });
  });
});

describe("V-029 in the hourly run", () => {
  it("evaluates the hourly checks only; the daily checks are unwired there and stay the daily run's items", () => {
    const hourly = run({
      evidence: [...hourlyEstate(), ...dailyEstate()],
      run: { ...runWithManagers(), profile: "log" },
    });
    const codes = new Set(hourly.findings.map((f) => String(f.facts.code)));
    expect([...codes].sort()).toEqual(
      [
        CODES.ADMISSION_MANAGER_IMPERSONATED,
        CODES.ANONYMOUS_ALLOWED,
        CODES.AWSAUTH_WRITE,
        CODES.RBAC_WRITE_BY_NON_DEPLOYER,
        CODES.SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER,
        CODES.TOKEN_FOR_SYSTEM_SA,
      ].sort(),
    );
    expect(hourly.unobserved.filter((u) => u.rule_id === "V-029").map((u) => u.check)).toEqual(
      expect.arrayContaining([CODES.EXEC_OR_ATTACH, CODES.NODE_IDENTITY_OFF_NODE]),
    );
    // The daily digest hands the hourly checks to the hourly run and keeps the daily ones.
    const daily = run({ evidence: [...hourlyEstate(), ...dailyEstate()] });
    const handed = handedOffTo(["log"]);
    for (const f of daily.findings) {
      const code = String(f.facts.code);
      expect(handed(f), code).toBe(codes.has(code));
    }
  });
});

describe("V-029 registration", () => {
  it("is registered, matches its catalog row and the rule contract, and is the rule this build introduces", () => {
    expect(RULES).toContain(V029);
    expect(ruleContractViolations(V029)).toEqual([]);
    expect(catalogMismatches(V029, catalogEntry(loadCatalog(), "V-029"))).toEqual([]);
    expect(RULES_INTRODUCED_HERE).toContain("V-029");
    expect(V029.checks?.map((c) => c.id)).toEqual(Object.values(CODES));
  });

  it("runs its fixtures, and the recorded files are the generated ones", () => {
    for (const { path, fixture } of V029_FIXTURES) {
      const r = runFixture(V029, RuleFixture.parse(fixture));
      expect(r.failures, fixture.name).toEqual([]);
      expect(loadRuleFixture(path).name).toBe(fixture.name);
    }
    expect(V029_FIXTURES.map((f) => f.path).sort()).toEqual(
      [...V029.fixtures.positive, ...V029.fixtures.negative, ...V029.fixtures.empty].sort(),
    );
  });
});

describe("Warden Defend grant", () => {
  it.each(["clusterroles", "clusterrolebindings"])(
    "requires a current exact live %s for this cluster and verb",
    (resource) => {
      const create = (name: string, verb = "create") =>
        request("eksaudit.rbac_write", {
          user: ADMIN_H,
          identity: "iam_mapped",
          verb,
          resource,
          apiGroup: "rbac.authorization.k8s.io",
          name_h: h(name),
          code: 201,
        });
      const name = "wardensec-defend";
      const row = create(name);
      const kind = resource === "clusterroles" ? "k8s.rbac_role" : "k8s.rbac_binding";
      const live: EvidenceRecord = {
        ...row,
        kind,
        eid: eidFor(kind, ACCOUNT, row.source.region, name),
        volatile: { defend_access_h: h(name) },
      };
      const others = [create("elsewhere"), create(name, "patch"), create(name, "delete")];
      const rows = only(run({ evidence: [row, live, ...others] }).findings, CODES.RBAC_WRITE_BY_NON_DEPLOYER);
      expect(rows).toHaveLength(4);
      expect(rows.filter((f) => f.facts.install_own)).toMatchObject([{ severity: { assigned: "info" } }]);
      const severity = resource === "clusterroles" ? "high" : "critical";
      expect(rows.filter((f) => f.severity.assigned === severity)).toHaveLength(3);
      for (const evidence of [
        [row],
        [row, { ...live, volatile: {} }],
        [row, { ...live, source: { ...live.source, cluster: "other" } }],
        [row, { ...live, observed_at: "2026-09-08T05:00:00Z" }],
      ])
        expect(one(run({ evidence }).findings, CODES.RBAC_WRITE_BY_NON_DEPLOYER).severity.assigned).toBe(severity);
    },
  );
});
