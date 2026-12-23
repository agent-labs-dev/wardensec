import { describe, expect, it } from "vitest";
import { evaluate, type Policy } from "../../../tools/defend-iam.js";
import { DEFEND_VALUES, renderDefendOrg } from "../../../tools/defend-scp.js";
import { AwsError } from "../../awslite/http.js";
import { autoScalingClient } from "../../awslite/svc/autoscaling.js";
import { ec2Client } from "../../awslite/svc/ec2.js";
import { iamClient } from "../../awslite/svc/iam.js";
import { isRefusal } from "../../awslite/svc/service.js";
import { type Caller, FakeAws } from "./fake-aws.js";

// The fake estate: the real awslite clients against an in-memory AWS that authorises every request through the offline
// evaluator, over identity policies written here in the shape the Defend act roles take and the generated hold SCP
// The generated act-role documents replace the hand-written ones when they are wired.

const ACCOUNT = "111122223333";
const EIP = "203.0.113.7";
const DENY_ALL = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAll`;
const DENY_BOUNDARY = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAllBoundary`;
const ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess";
const ACT_ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`;
const ADMIN_ROLE = `arn:aws:iam::${ACCOUNT}:role/MemberAdmin`;
const VPC = "vpc-0123abcd4567ef890";

const doc = (...Statement: Policy["Statement"][]): Policy => ({
  Version: "2012-10-17",
  Statement: Statement.flat() as Policy["Statement"],
});

const ACT_POLICY = doc([
  {
    Sid: "Quarantine",
    Effect: "Allow",
    Action: ["iam:AttachRolePolicy", "iam:DetachRolePolicy"],
    Resource: "arn:aws:iam::*:role/${aws:PrincipalTag/wd-target}",
    Condition: {
      ArnEquals: { "iam:PolicyARN": DENY_ALL },
      StringEquals: { "aws:PrincipalTag/wd-mode": ["act", "revert"] },
    },
  },
  {
    Sid: "QuarantineBoundary",
    Effect: "Allow",
    Action: ["iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary", "iam:TagRole", "iam:UntagRole"],
    Resource: "arn:aws:iam::*:role/${aws:PrincipalTag/wd-target}",
    Condition: { "ForAllValues:StringEquals": { "aws:TagKeys": ["wardensec-held"] } },
  },
  {
    Sid: "ReadTarget",
    Effect: "Allow",
    Action: [
      "iam:GetRole",
      "iam:GetUser",
      "iam:ListAttachedRolePolicies",
      "iam:ListAccessKeys",
      "iam:ListRoleTags",
      "iam:ListUserTags",
    ],
    Resource: [
      "arn:aws:iam::*:role/${aws:PrincipalTag/wd-target}",
      "arn:aws:iam::*:user/${aws:PrincipalTag/wd-target}",
    ],
  },
  {
    Sid: "Deactivate",
    Effect: "Allow",
    Action: ["iam:UpdateAccessKey", "iam:TagUser", "iam:UntagUser"],
    Resource: "arn:aws:iam::*:user/${aws:PrincipalTag/wd-target}",
    Condition: { "ForAllValues:StringEquals": { "aws:TagKeys": ["wardensec-key-held"] } },
  },
  {
    Sid: "ReadEc2",
    Effect: "Allow",
    Action: ["ec2:Describe*", "autoscaling:Describe*"],
    Resource: "*",
  },
  {
    Sid: "IsolationPrepare",
    Effect: "Allow",
    Action: ["ec2:CreateSecurityGroup", "ec2:CreateTags", "ec2:RevokeSecurityGroupEgress"],
    Resource: [`arn:aws:ec2:*:*:vpc/${VPC}`, "arn:aws:ec2:*:*:security-group/*"],
    Condition: { StringEquals: { "aws:PrincipalTag/wd-mode": "prepare" } },
  },
  {
    Sid: "Isolate",
    Effect: "Allow",
    Action: [
      "ec2:CreateTags",
      "ec2:DeleteTags",
      "ec2:ModifyNetworkInterfaceAttribute",
      "ec2:ModifyInstanceMetadataOptions",
    ],
    Resource: ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:network-interface/*", "arn:aws:ec2:*:*:security-group/*"],
    Condition: {
      StringEquals: { "aws:PrincipalTag/wd-mode": ["dryrun", "act", "revert"], "aws:RequestedRegion": "eu-west-1" },
    },
  },
  {
    Sid: "Standby",
    Effect: "Allow",
    Action: ["autoscaling:EnterStandby", "autoscaling:ExitStandby"],
    Resource: "arn:aws:autoscaling:*:*:autoScalingGroup:*:autoScalingGroupName/${aws:PrincipalTag/wd-asg}",
  },
]);

const ACT_GUARD = doc([
  {
    Sid: "NoUntaggedSession",
    Effect: "Deny",
    Action: "*",
    Resource: "*",
    Condition: { Null: { "aws:PrincipalTag/wd-action": "true" } },
  },
  {
    Sid: "OnlyFromTheEnclave",
    Effect: "Deny",
    Action: "*",
    Resource: "*",
    Condition: {
      NotIpAddress: { "aws:SourceIp": `${EIP}/32` },
      StringNotEquals: { "aws:SourceVpce": "vpce-0a1b2c3d4e5f60718" },
    },
  },
]);

const ADMIN_POLICY = doc([{ Effect: "Allow", Action: "*", Resource: "*" }]);

// The hold SCP is the generated Wardensec-Defend-Hold, attached beside FullAWSAccess, with no break-glass identity and
// no node group: only the act role and the deploy role may undo a hold.
const FULL_ACCESS = doc([{ Sid: "FullAWSAccess", Effect: "Allow", Action: "*", Resource: "*" }]);
const HOLD_SCP = renderDefendOrg("hold", { ...DEFEND_VALUES, BREAKGLASS_USERIDS: [], WARDEN_NODE_GROUPS: [] });

function estate() {
  const fake = new FakeAws({
    account: ACCOUNT,
    authorise: (r) => {
      const identity = r.caller.principal === ACT_ROLE ? [ACT_POLICY, ACT_GUARD] : [ADMIN_POLICY];
      return evaluate(
        { identity, scps: [[FULL_ACCESS, HOLD_SCP]] },
        { principal: r.caller.principal, action: r.action, resource: r.resource, context: r.context },
      ).verdict;
    },
  });
  fake.addPolicy(
    DENY_ALL,
    '{"Version":"2012-10-17","Statement":[{"Sid":"WardensecDefendContained","Effect":"Deny","Action":"*","Resource":"*"}]}',
  );
  fake.addPolicy(
    DENY_BOUNDARY,
    '{"Version":"2012-10-17","Statement":[{"Sid":"WardensecDefendBoundaryContained","Effect":"Deny","Action":"*","Resource":"*"}]}',
  );
  fake.addPolicy(ADMIN, '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}');
  const role = fake.addRole("app-backend");
  const user = fake.addUser("ci-deployer", { keys: { AKIAIOSFODNN7EXAMPLE: "Active" } });
  const web = fake.addSecurityGroup(VPC, "web");
  const instance = fake.addInstance({
    vpcId: VPC,
    subnetId: "subnet-0123456789abcdef0",
    interfaces: [[web.id], [web.id]],
  });
  const asg = fake.addAsg("web-asg", { min: 1, max: 4, instances: [instance.id, "i-0fff1234def567890"] });
  return { fake, role, user, web, instance, asg };
}

const act = (tags: Record<string, string>, source: Partial<Caller> = {}): Caller => ({
  name: `act:${tags["wd-mode"] ?? "?"}`,
  principal: ACT_ROLE,
  principalTags: { "wd-action": "act", ...tags },
  sourceIp: EIP,
  ...source,
});
const admin: Caller = { name: "member-admin", principal: ADMIN_ROLE, sourceIp: "198.51.100.10" };

function clients(fake: FakeAws, caller: Caller) {
  const o = { region: fake.region, credentials: fake.credentialsFor(caller), transport: fake.transport };
  return { iam: iamClient(o), ec2: ec2Client(o), asg: autoScalingClient(o) };
}

async function refusal(p: Promise<unknown>): Promise<AwsError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof AwsError) return e;
    throw e;
  }
  throw new Error("expected AWS to refuse");
}

describe("the fake estate answers the real clients and enforces the documents through the evaluator", () => {
  it("quarantine: DenyAll attaches; any other policy is refused and changes nothing; every call is recorded", async () => {
    const { fake, role } = estate();
    const c = clients(fake, act({ "wd-mode": "act", "wd-target": "app-backend" }));
    await c.iam.attachRolePolicy("app-backend", DENY_ALL);
    expect(role.attached).toEqual([DENY_ALL]);
    expect(isRefusal(await refusal(c.iam.attachRolePolicy("app-backend", ADMIN)))).toBe(true);
    expect(role.attached).toEqual([DENY_ALL]);
    // Another role than the one the session is for.
    fake.addRole("other");
    expect(isRefusal(await refusal(c.iam.attachRolePolicy("other", DENY_ALL)))).toBe(true);
    expect(fake.calls.map((x) => [x.operation, x.outcome, x.params.PolicyArn])).toEqual([
      ["AttachRolePolicy", "ok", DENY_ALL],
      ["AttachRolePolicy", "refused", ADMIN],
      ["AttachRolePolicy", "refused", DENY_ALL],
    ]);
  });

  it("the boundary form, at the managed-policy quota: tag, then boundary; the revert puts both back", async () => {
    const { fake, role } = estate();
    for (let n = 0; n < 10; n++) {
      const arn = `arn:aws:iam::${ACCOUNT}:policy/filler-${n}`;
      fake.addPolicy(arn, "{}");
      role.attached.push(arn);
    }
    const c = clients(fake, act({ "wd-mode": "act", "wd-target": "app-backend" }));
    expect(await refusal(c.iam.attachRolePolicy("app-backend", DENY_ALL))).toMatchObject({ code: "LimitExceeded" });
    await c.iam.tagRole("app-backend", [{ key: "wardensec-held", value: "0123456789ab" }]);
    await c.iam.putRolePermissionsBoundary("app-backend", DENY_BOUNDARY);
    expect([role.boundary, role.tags.get("wardensec-held")]).toEqual([DENY_BOUNDARY, "0123456789ab"]);
    // A tag key other than the hold's is refused by the act role's own policy.
    expect(isRefusal(await refusal(c.iam.tagRole("app-backend", [{ key: "owner", value: "x" }])))).toBe(true);

    const revert = clients(fake, act({ "wd-mode": "revert", "wd-target": "app-backend" }));
    await revert.iam.deleteRolePermissionsBoundary("app-backend");
    await revert.iam.untagRole("app-backend", ["wardensec-held"]);
    expect([role.boundary, role.tags.has("wardensec-held")]).toEqual([null, false]);
  });

  it("the hold SCP refuses a member admin every undo, with the tag key in any case; the act role is not refused", async () => {
    const { fake, role } = estate();
    await clients(fake, act({ "wd-mode": "act", "wd-target": "app-backend" })).iam.attachRolePolicy(
      "app-backend",
      DENY_ALL,
    );
    role.tags.set("wardensec-held", "0123456789ab");
    const a = clients(fake, admin);
    for (const key of ["wardensec-held", "WARDENSEC-HELD", "Wardensec-Held"]) {
      expect(isRefusal(await refusal(a.iam.untagRole("app-backend", [key])))).toBe(true);
    }
    expect(isRefusal(await refusal(a.iam.detachRolePolicy("app-backend", DENY_ALL)))).toBe(true);
    expect(role.attached).toEqual([DENY_ALL]);
    // The admin's other work is untouched.
    fake.addRole("unrelated");
    await a.iam.tagRole("unrelated", [{ key: "team", value: "web" }]);
    // The act role reverts.
    await clients(fake, act({ "wd-mode": "revert", "wd-target": "app-backend" })).iam.detachRolePolicy(
      "app-backend",
      DENY_ALL,
    );
    expect(role.attached).toEqual([]);
  });

  it("refuses the act role from off the enclave, and a session with no action tag", async () => {
    const { fake, role } = estate();
    const off = clients(fake, act({ "wd-mode": "act", "wd-target": "app-backend" }, { sourceIp: "198.51.100.10" }));
    expect(isRefusal(await refusal(off.iam.attachRolePolicy("app-backend", DENY_ALL)))).toBe(true);
    const viaEndpoint = clients(
      fake,
      act(
        { "wd-mode": "act", "wd-target": "app-backend" },
        { sourceIp: "10.0.0.5", sourceVpce: "vpce-0a1b2c3d4e5f60718" },
      ),
    );
    await viaEndpoint.iam.attachRolePolicy("app-backend", DENY_ALL);
    const untagged = clients(fake, {
      name: "untagged",
      principal: ACT_ROLE,
      sourceIp: EIP,
      principalTags: { "wd-mode": "act", "wd-target": "app-backend" },
    });
    expect(isRefusal(await refusal(untagged.iam.detachRolePolicy("app-backend", DENY_ALL)))).toBe(true);
    expect(role.attached).toEqual([DENY_ALL]);
  });

  it("key deactivation: tag the user, set the key Inactive, and back", async () => {
    const { fake, user } = estate();
    const c = clients(fake, act({ "wd-mode": "act", "wd-target": "ci-deployer" }));
    await c.iam.tagUser("ci-deployer", [{ key: "wardensec-key-held", value: "0123456789ab" }]);
    await c.iam.updateAccessKey("ci-deployer", "AKIAIOSFODNN7EXAMPLE", "Inactive");
    expect(user.keys.get("AKIAIOSFODNN7EXAMPLE")).toBe("Inactive");
    const keys = await c.iam.listAccessKeys("ci-deployer", null);
    expect(keys.items.map((k) => k.status)).toEqual(["Inactive"]);
    expect(await refusal(c.iam.updateAccessKey("ci-deployer", "AKIAI44QH8DHBEXAMPLE", "Inactive"))).toMatchObject({
      code: "NoSuchEntity",
    });
  });

  it("isolation: prepare the group, tag, move every interface, turn metadata off; the inverse restores each prior", async () => {
    const { fake, instance, web } = estate();
    const prep = clients(fake, act({ "wd-mode": "prepare", "wd-action": "isolate" }));
    const made = await prep.ec2.createSecurityGroup({
      vpcId: VPC,
      groupName: "wardensec-isolation",
      description: "Warden isolation group",
      tags: [{ key: "wardensec:isolation", value: VPC }],
    });
    const iso = made.groupId as string;
    const rules = await prep.ec2.describeSecurityGroupRules(iso, null);
    expect(rules.items.map((r) => [r.isEgress, r.cidrIpv4])).toEqual([[true, "0.0.0.0/0"]]);
    await prep.ec2.revokeSecurityGroupEgress(
      iso,
      rules.items.map((r) => r.ruleId),
    );
    expect((await prep.ec2.describeSecurityGroupRules(iso, null)).items).toEqual([]);

    const c = clients(fake, act({ "wd-mode": "act", "wd-action": "isolate", "wd-asg": "web-asg" }));
    const held = [{ key: "wardensec:isolated", value: "0123456789ab" }];
    await c.ec2.createTags([instance.id], held);
    const read = (await c.ec2.describeInstances([instance.id], null)).items[0];
    const prior =
      read?.networkInterfaces.map((n) => [n.networkInterfaceId, n.groups.map((g) => g.groupId)] as const) ?? [];
    expect(prior.map(([, g]) => g)).toEqual([[web.id], [web.id]]);
    for (const [eni] of prior) {
      await c.ec2.createTags([eni], held);
      await c.ec2.modifyNetworkInterfaceGroups(eni, [iso]);
    }
    await c.ec2.modifyInstanceMetadataOptions(instance.id, { httpEndpoint: "disabled" });
    expect(instance.enis.map((e) => fake.enis.get(e)?.groups)).toEqual([[iso], [iso]]);
    expect(instance.metadata.httpEndpoint).toBe("disabled");

    // While held, a member admin cannot move the interfaces back.
    const a = clients(fake, admin);
    expect(isRefusal(await refusal(a.ec2.modifyNetworkInterfaceGroups(instance.enis[0] as string, [web.id])))).toBe(
      true,
    );

    const revert = clients(fake, act({ "wd-mode": "revert", "wd-action": "isolate" }));
    for (const [eni, groups] of prior) await revert.ec2.modifyNetworkInterfaceGroups(eni, groups);
    await revert.ec2.modifyInstanceMetadataOptions(instance.id, { httpEndpoint: "enabled" });
    await revert.ec2.deleteTags([instance.id, ...prior.map(([eni]) => eni)], held);
    expect(instance.enis.map((e) => fake.enis.get(e)?.groups)).toEqual([[web.id], [web.id]]);
    expect([instance.metadata.httpEndpoint, instance.tags.size]).toEqual(["enabled", 0]);
  });

  it("dry runs under the dryrun credential pass and change nothing; one the documents refuse is UnauthorizedOperation", async () => {
    const { fake, instance, web } = estate();
    const iso = fake.addSecurityGroup(VPC, "wardensec-isolation", { tags: { "wardensec:isolation": VPC } });
    const dry = clients(fake, act({ "wd-mode": "dryrun", "wd-action": "isolate" }));
    expect(
      await dry.ec2.createTags([instance.id], [{ key: "wardensec:isolated", value: "x" }], { dryRun: true }),
    ).toMatchObject({
      dryRun: "passed",
    });
    expect(
      await dry.ec2.modifyNetworkInterfaceGroups(instance.enis[0] as string, [iso.id], { dryRun: true }),
    ).toMatchObject({
      dryRun: "passed",
    });
    expect([instance.tags.size, fake.enis.get(instance.enis[0] as string)?.groups]).toEqual([0, [web.id]]);
    const observe = clients(fake, act({ "wd-mode": "observe", "wd-action": "isolate" }));
    const e = await refusal(
      observe.ec2.createTags([instance.id], [{ key: "wardensec:isolated", value: "x" }], { dryRun: true }),
    );
    expect([e.code, isRefusal(e)]).toEqual(["UnauthorizedOperation", true]);
    expect(fake.calls.map((x) => x.outcome)).toEqual(["dry_run_passed", "dry_run_passed", "dry_run_refused"]);
  });

  it("standby: above the minimum it decrements; at the minimum it launches a replacement; exit puts it back", async () => {
    const { fake, instance, asg } = estate();
    const c = clients(fake, act({ "wd-mode": "act", "wd-action": "isolate", "wd-asg": "web-asg" }));
    const where = await c.asg.describeAutoScalingInstances([instance.id], null);
    expect(where.items.map((i) => [i.groupName, i.lifecycleState])).toEqual([["web-asg", "InService"]]);
    await c.asg.enterStandby("web-asg", instance.id, true);
    expect([asg.instances.get(instance.id), asg.desired]).toEqual(["Standby", 1]);
    await c.asg.exitStandby("web-asg", instance.id);
    expect([asg.instances.get(instance.id), asg.desired]).toEqual(["InService", 2]);
    asg.min = 2;
    expect(await refusal(c.asg.enterStandby("web-asg", instance.id, true))).toMatchObject({ code: "ValidationError" });
    await c.asg.enterStandby("web-asg", instance.id, false);
    expect([asg.desired, asg.replacementsLaunched]).toEqual([2, 1]);
    fake.addAsg("other-asg", { min: 0, max: 2, instances: ["i-0eee1234def567890"] });
    expect(isRefusal(await refusal(c.asg.enterStandby("other-asg", "i-0eee1234def567890", true)))).toBe(true);
  });

  it("refuses an unknown key id, answers an unmodelled call as AWS would, and lets a test lose an answer", async () => {
    const { fake, role } = estate();
    const stranger = iamClient({
      region: fake.region,
      credentials: () => ({ accessKeyId: "ASIAUNKNOWN000000000", secretAccessKey: "x".repeat(40) }),
      transport: fake.transport,
    });
    expect(await refusal(stranger.getRole("app-backend"))).toMatchObject({ code: "InvalidClientTokenId" });
    const c = clients(fake, act({ "wd-mode": "act", "wd-target": "app-backend" }));
    expect(await refusal(c.iam.listRoles(null, null))).toMatchObject({ code: "InvalidAction" });
    // The change lands, the answer is lost: the estate holds the change and the call is recorded.
    fake.intercept = (_call, run) => {
      run();
      throw new Error("deadline");
    };
    await expect(c.iam.attachRolePolicy("app-backend", DENY_ALL)).rejects.toThrow();
    expect(role.attached).toEqual([DENY_ALL]);
  });
});
