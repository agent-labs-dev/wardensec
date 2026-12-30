import { describe, expect, it } from "vitest";
import { fuseDocumentText } from "../../install/deploy-window-fuse.js";
import { WINDOW_OPENER_ROLES } from "../../run/self.js";
import { ACCT, context, type Ev, event, OTHER, ROLE, T0 } from "./__fixtures__/lane.js";
import { lr11 } from "./lr-11.js";

const roleArn = (name: string) => `arn:aws:iam::${ACCT}:role/${name}`;
const policyArn = (name: string, account = ACCT) => `arn:aws:iam::${account}:policy/${name}`;
const DEPLOY_ROLE = "Wardensec-DeployV2";

describe.each([
  { hosting: "eks" as const, stem: "Wardensec-Deploy", other: "Wardensec-Deploy-Ecs", lastDefend: 2 },
  { hosting: "ecs" as const, stem: "Wardensec-Deploy-Ecs", other: "Wardensec-Deploy", lastDefend: 1 },
])("LR-11 $hosting deploy-window writes", ({ hosting, stem, other, lastDefend }) => {
  const ctx = context({
    installDeploy: {
      partition: "aws",
      account: ACCT,
      role: new Set([roleArn(DEPLOY_ROLE)]),
      openers: new Set(WINDOW_OPENER_ROLES.map(roleArn)),
      hosting,
    },
  });
  const severity = (e: Ev) => lr11(event(e), ctx)[0]?.severity;

  it.each(["Wardensec-Applier", "Wardensec-BootstrapDeployment"])("recognizes approved writes from %s", (name) => {
    const who = ROLE(name);
    const key = "wardensec:window:stack:0123456789abcdef";
    expect(severity({ name: "TagRole", who, rp: { roleName: DEPLOY_ROLE, tags: [{ key, value: "42" }] } })).toBe(
      "info",
    );
    expect(severity({ name: "UntagRole", who, rp: { roleName: DEPLOY_ROLE, tagKeys: [key] } })).toBe("info");
    expect(severity({ name: "UntagRole", who, rp: { roleName: DEPLOY_ROLE, tagKeys: [key, "wardensec:owner"] } })).toBe(
      "critical",
    );
    for (const action of ["AttachRolePolicy", "DetachRolePolicy"]) {
      const attach = (policy: string, actor = who) =>
        severity({ name: action, who: actor, rp: { roleName: DEPLOY_ROLE, policyArn: policy } });
      expect(attach(policyArn(`${stem}-Defend-${lastDefend}`))).toBe("info");
      expect(attach(policyArn(`${stem}-Defend-${lastDefend + 1}`))).toBe("critical");
      expect(attach(policyArn(`${other}-Defend-1`))).toBe("critical");
      expect(attach(policyArn(`${stem}-Defend-1`, OTHER))).toBe("critical");
      expect(attach(policyArn(`${stem}-Defend-1`), ROLE(name, OTHER))).toBe("critical");
      expect(attach(policyArn(`${stem}-Defend-1`), ROLE(`other/${name}`))).toBe("critical");
    }
  });

  it("accepts only the exact fuse issuer, policy, default switch and bounded document", () => {
    const clock = ROLE("Wardensec-Applier-Fuse");
    const rp = {
      policyArn: policyArn(`${stem}-Fuse`),
      policyDocument: fuseDocumentText(T0 / 1000 + 3600),
      setAsDefault: true,
    };
    const rotate = (request = rp, who = clock) => severity({ name: "CreatePolicyVersion", who, rp: request });
    expect(rotate()).toBe("info");
    expect(rotate({ ...rp, setAsDefault: false })).toBe("critical");
    expect(rotate({ ...rp, policyArn: policyArn(`${other}-Fuse`) })).toBe("critical");
    expect(rotate({ ...rp, policyDocument: rp.policyDocument.replace('"Deny"', '"Allow"') })).toBe("critical");
    expect(rotate(rp, ROLE("other/Wardensec-Applier-Fuse"))).toBe("critical");
  });
});

describe("LR-11 network, load balancer, certificate and DNS targets", () => {
  const SG = "sg-0a1b2c3d4e5f60718";
  const VPCE = "vpce-0a1b2c3d4e5f60718";
  const VPC = "vpc-0a1b2c3d4e5f60718";
  const SUBNET = "subnet-0a1b2c3d4e5f60718";
  const ZONE = "Z0123456789ABCDEFGHIJ";
  const TARGETS = `arn:aws:elasticloadbalancing:us-east-1:${ACCT}:targetgroup/wardensec-edge-console/0123456789abcdef`;
  const ctx = context({ ownResourceArns: new Set([SG, VPCE, VPC, SUBNET, ZONE, TARGETS, "console.example.com"]) });
  const reason = (service: string, name: string, rp: unknown, error?: string) =>
    lr11(event({ name, source: `${service}.amazonaws.com`, rp, ...(error === undefined ? {} : { error }) }), ctx)[0]
      ?.reason;
  const DENIED = ["AccessDenied", "AccessDeniedException", "Client.UnauthorizedOperation"];

  it.each([
    ["RevokeSecurityGroupEgress", { groupId: SG }],
    ["ModifySecurityGroupRules", { ModifySecurityGroupRulesRequest: { GroupId: SG } }],
    ["ModifyVpcEndpoint", { vpcEndpointId: VPCE }],
    ["ModifyVpcEndpoint", { ModifyVpcEndpointRequest: { VpcEndpointId: VPCE } }],
    ["DeleteVpcEndpoints", { DeleteVpcEndpointsRequest: { VpcEndpointId: { content: VPCE, tag: 1 } } }],
    ["DeleteVpcEndpoints", { DeleteVpcEndpointsRequest: { VpcEndpointId: ["vpce-0ffffffffffffffff", VPCE] } }],
  ])("reports %s in each request shape, refused or not", (name, rp) => {
    expect(reason("ec2", name, rp)).toBe("own_resource_write");
    for (const error of DENIED) expect(reason("ec2", name, rp, error)).toBe("own_resource_write_refused");
    expect(reason("rds", name, rp), "another service's field").toBeUndefined();
    const other = JSON.parse(JSON.stringify(rp).replaceAll(SG, "sg-0ffffffffffffffff").replaceAll(VPCE, "vpce-0ee"));
    expect(reason("ec2", name, other, "AccessDenied")).toBeUndefined();
  });

  // On EKS the console's load balancer reaches the cluster through a rule Warden adds to the customer's own group. The
  // inventory lists the rule and not the group, so an edit in place is known by the rule's id alone.
  describe("a rule of Warden's in a group of the customer's, edited in place", () => {
    const SGR = "sgr-0a1b2c3d4e5f60718";
    const own = context({ ownResourceArns: new Set([SGR, SG]) });
    const edit = (id: string) => ({
      SecurityGroupRuleId: id,
      SecurityGroupRule: { CidrIpv4: "0.0.0.0/0", IpProtocol: "tcp", FromPort: 8080, ToPort: 8080 },
    });
    const judge = (rules: Record<string, unknown>, error?: string) =>
      lr11(
        event({
          name: "ModifySecurityGroupRules",
          source: "ec2.amazonaws.com",
          rp: { ModifySecurityGroupRulesRequest: { GroupId: "sg-0ffffffffffffffff", ...rules } },
          ...(error === undefined ? {} : { error }),
        }),
        own,
      );
    const other = "sgr-0ffffffffffffffff";
    const shapes = (id: string): readonly (readonly [string, Record<string, unknown>])[] =>
      ["SecurityGroupRule", "SecurityGroupRules"].flatMap((list) => [
        [`${list} as an object`, { [list]: { ...edit(id), tag: 1 } }],
        [`${list} as a list`, { [list]: [edit(other), edit(id)] }],
        [`${list}.item as an object`, { [list]: { item: edit(id) } }],
        [`${list}.item as a list`, { [list]: { item: [edit(other), edit(id)] } }],
        [`${list}.items as a list`, { [list]: { items: [edit(other), edit(id)] } }],
      ]);

    it.each(shapes(SGR))("is reported from %s, refused or not", (_, rules) => {
      expect(judge(rules)).toEqual([expect.objectContaining({ severity: "critical", reason: "own_resource_write" })]);
      for (const error of DENIED)
        expect(judge(rules, error)).toEqual([
          expect.objectContaining({ severity: "critical", reason: "own_resource_write_refused" }),
        ]);
    });

    it.each(shapes(other))("is not reported from %s when no rule is Warden's", (_, rules) => {
      expect(judge(rules)).toEqual([]);
      expect(judge(rules, "Client.UnauthorizedOperation")).toEqual([]);
    });

    it("reads a hostile rule list as nothing", () => {
      for (const SecurityGroupRule of [null, SGR, [SGR], [[edit(SGR)]], { SecurityGroupRuleId: 1 }, { item: null }])
        expect(judge({ SecurityGroupRule }, "AccessDenied"), JSON.stringify(SecurityGroupRule)).toEqual([]);
    });
  });

  it.each([
    ["ec2", "CreateNetworkInterface", { subnetId: SUBNET }],
    ["ec2", "CreateSecurityGroup", { vpcId: VPC }],
    ["ec2", "CreateTags", { resourcesSet: { items: [{ resourceId: SG }] }, tagSet: { items: [{ key: "team" }] } }],
    ["elasticloadbalancing", "RegisterTargets", { targetGroupArn: TARGETS }],
    ["elasticloadbalancing", "AddTags", { resourceArns: [TARGETS] }],
    ["route53", "ChangeResourceRecordSets", { hostedZoneId: ZONE }],
    ["route53", "ChangeResourceRecordSets", { hostedZoneId: `/hostedzone/${ZONE}` }],
  ])("reports %s %s only when AWS denied it", (service, name, rp) => {
    expect(reason(service, name, rp)).toBeUndefined();
    expect(reason(service, name, rp, "ThrottlingException")).toBeUndefined();
    for (const error of DENIED) expect(reason(service, name, rp, error)).toBe("own_resource_write_refused");
  });

  it("reports a denied change of the console's record by its name only where Warden did not make the zone", () => {
    const customers = context({ ownResourceArns: new Set(["console.example.com"]) });
    const change = (name: string, zone: string, own = customers, error = "AccessDenied") => {
      const rp = { hostedZoneId: zone, changeBatch: { changes: [{ resourceRecordSet: { name } }] } };
      return lr11(event({ name: "ChangeResourceRecordSets", source: "route53.amazonaws.com", rp, error }), own)[0]
        ?.reason;
    };
    for (const name of ["Console.Example.com.", "\\143onsole.example.com", "\\103ons\\157le.example.com."]) {
      expect(change(name, "ZOTHER"), name).toBe("own_resource_write_refused");
      expect(change(name, "ZOTHER", customers, "ThrottlingException"), name).toBeUndefined();
      // The inventory holds Warden's zone, so a record of that name in another zone is not Warden's.
      expect(change(name, "ZOTHER", ctx), name).toBeUndefined();
      expect(change(name, ZONE, ctx), name).toBe("own_resource_write_refused");
    }
    for (const name of ["\\144onsole.example.com", "\\443onsole.example.com", "\\14", "onsole.example.com"])
      expect(change(name, "ZOTHER"), name).toBeUndefined();
  });

  it("reports a denied call on the ledger's log group, which the ledger mail leaves out", () => {
    const group = "/wardensec/ledger/q2r3s4t5";
    const groupArn = `arn:aws:logs:us-east-1:${ACCT}:log-group:${group}`;
    const calls = [
      ["DeleteLogGroup", { logGroupName: group }],
      ...[group, groupArn, `${groupArn}:*`].map((logGroupIdentifier) => [
        "PutLogGroupDeletionProtection",
        { logGroupIdentifier, deletionProtectionEnabled: false },
      ]),
    ] as const;
    for (const [name, rp] of calls as readonly (readonly [string, Record<string, unknown>])[]) {
      for (const error of ["AccessDenied", "AccessDeniedException"])
        expect(reason("logs", name, rp, error), JSON.stringify(rp)).toBe("own_resource_write_refused");
      expect(reason("logs", name, rp), "the mail rule takes this one").toBeUndefined();
      const others = JSON.parse(JSON.stringify(rp).replaceAll(group, `${group}-other`));
      expect(reason("logs", name, others, "AccessDenied")).toBeUndefined();
    }
    expect(reason("logs", "CreateLogStream", { logGroupName: group }, "AccessDenied")).toBeUndefined();
  });

  it.each(["CreateService", "UpdateService", "CreateTaskSet"])(
    "reports a denied %s that points a service at the console's targets, first or alternate",
    (name) => {
      const theirs = `arn:aws:elasticloadbalancing:us-east-1:${ACCT}:targetgroup/shop-web/0123456789abcdef`;
      const group = (targetGroupArn: string, alternateTargetGroupArn?: string) => ({
        targetGroupArn,
        containerName: "web",
        containerPort: 8080,
        ...(alternateTargetGroupArn === undefined ? {} : { advancedConfiguration: { alternateTargetGroupArn } }),
      });
      const pointed = (...loadBalancers: unknown[]) => ({ cluster: "shop", loadBalancers });
      for (const rp of [
        pointed(group(TARGETS)),
        pointed(group(theirs), group(TARGETS)),
        pointed(group(theirs, TARGETS)),
        pointed(group(theirs), group(theirs, TARGETS)),
      ]) {
        for (const error of DENIED)
          expect(reason("ecs", name, rp, error), JSON.stringify(rp)).toBe("own_resource_write_refused");
        expect(reason("ecs", name, rp), "the mail rule takes this one").toBeUndefined();
        expect(reason("ecs", name, rp, "ThrottlingException")).toBeUndefined();
        expect(reason("rds", name, rp, "AccessDenied"), "another service's field").toBeUndefined();
      }
      for (const rp of [pointed(), pointed(group(theirs)), pointed(group(theirs, theirs)), { cluster: "shop" }])
        expect(reason("ecs", name, rp, "AccessDenied"), JSON.stringify(rp)).toBeUndefined();
      for (const loadBalancers of [
        null,
        TARGETS,
        [TARGETS],
        [[group(TARGETS)]],
        [{ targetGroupArn: 1 }],
        { item: null },
      ])
        expect(reason("ecs", name, { loadBalancers }, "AccessDenied"), JSON.stringify(loadBalancers)).toBeUndefined();
    },
  );

  it("reports a changed target group whether or not it worked", () => {
    expect(reason("elasticloadbalancing", "ModifyTargetGroup", { targetGroupArn: TARGETS })).toBe("own_resource_write");
  });

  it("reads hostile request shapes as nothing", () => {
    for (const groupId of [null, 1, {}, [], [[SG]], { content: 1 }])
      expect(reason("ec2", "RevokeSecurityGroupEgress", { groupId }, "AccessDenied")).toBeUndefined();
  });
});
