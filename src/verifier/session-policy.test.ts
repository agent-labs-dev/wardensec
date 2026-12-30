import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { type ContextValue, checkPolicy, evaluate, type Policy } from "../../tools/defend-iam.js";
import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { perimeterPolicyArn } from "./actions/perimeter.js";
import { DEFEND_ACTIONS, LISTENER_POLICIES, STEP_OP_IDS, STEP_OPS } from "./actions/table.js";
import { actHash } from "./challenge.js";
import { type TrailRecord, transportHands } from "./hands/transport.js";
import type { DefendEntry } from "./ledger.js";
import type { CallDraft } from "./reconcile.js";
import {
  DENY_ALL,
  DENY_ALL_BOUNDARY,
  MAX_SESSION_POLICY_CHARS,
  packedSizeOk,
  sessionPolicyFor,
} from "./session-policy.js";
import { tagsFor } from "./tags.js";
import { arn, id, net, region, target } from "./testing/__fixtures__/ecs-network.js";
import { undoneByOf } from "./undone-by.js";

// Each call's literal session policy: an Allow of the step's one op on the step's one resource, with every condition
// the action can express, and nothing else. Held by the offline evaluator (tools/defend-iam.ts): under an identity that
// allows everything, the session admits the intended request and refuses its neighbours.

type Obj = { [k: string]: Json };
const ACCT = "444455556666";
const vector = JSON.parse(readFileSync(join(import.meta.dirname, "__vectors__", "records", "00.json"), "utf8")) as {
  text: string;
};
const BODY = (JSON.parse(vector.text) as Obj).body as Obj;
const ADMIN: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };

function bodyWith(action: string, target: Obj, forward: Obj[]): Obj {
  const b = structuredClone(BODY);
  const item = ((b.plan as Obj).items as Obj[])[0] as Obj;
  item.action = action;
  item.target = target;
  (item.binding as Obj).forward = forward.map((s, i) => ({ ...s, i }));
  return b;
}
const step = (op: string, resource_arn: string, region = "global", params: Obj = {}): Obj => ({
  i: 0,
  op,
  account: ACCT,
  region,
  resource_arn,
  params,
});
function intentFor(body: Obj, s: Obj, prior: Obj): Obj {
  const h = actHash(canon(body));
  return {
    kind: "intent",
    act: h.slice(0, 12),
    act_hash: h,
    call: { item: 0, step: 0, op: s.op as string, resource_arn: s.resource_arn as string, recorded_prior: prior },
  };
}

const ROLE_ARN = `arn:aws:iam::${ACCT}:role/ops/ci-deployer`;
const role: Obj = {
  cloud: "aws",
  account: ACCT,
  region: "global",
  type: "iam.role",
  arn: ROLE_ARN,
  unique_id: "AROAEXAMPLEEXAMPLE01",
};
const DENY = DENY_ALL(ACCT, "aws");
const BOUNDARY = DENY_ALL_BOUNDARY(ACCT, "aws");

function policyOf(r: ReturnType<typeof sessionPolicyFor>): Policy {
  if (!r.ok) throw new Error(r.reason);
  return r.policy as unknown as Policy;
}
function allows(p: Policy, action: string, resource: string, context: Record<string, ContextValue> = {}): boolean {
  checkPolicy(p, "identity");
  return (
    evaluate(
      { identity: [ADMIN], session: [p] },
      {
        principal: `arn:aws:iam::${ACCT}:role/Wardensec-Defend-Act`,
        action,
        resource,
        resourceAccount: ACCT,
        context,
      },
    ).verdict === "allow"
  );
}

describe("ECS task isolation", () => {
  const isolate = step("isolate_task_rules", arn, region, net);
  const body = bodyWith("aws.ecs.task.isolate", target, [isolate]);
  const intent = intentFor(body, isolate, net);
  const restore = step("restore_task_rules", arn, region, net);
  const revert = { body, item: 0, mode: "revert", step: restore, intent } as const;

  it("requires the task tag on the group and both rules in each session policy", () => {
    const tag = "aws:ResourceTag/wardensec:ecs-task";
    for (const result of [sessionPolicyFor({ body, item: 0, step: isolate, mode: "act" }), sessionPolicyFor(revert)]) {
      const policy = policyOf(result);
      for (const resource of [
        "security-group/" + net.GroupId,
        "security-group-rule/" + net.IngressId,
        "security-group-rule/" + net.EgressId,
      ]) {
        const permits = (tags: Record<string, string>) =>
          allows(policy, "ec2:ModifySecurityGroupRules", `arn:aws:ec2:${region}:${ACCT}:${resource}`, {
            "aws:RequestedRegion": region,
            ...tags,
          });
        expect(permits({ [tag]: id }), resource).toBe(true);
        expect(permits({}), resource).toBe(false);
        expect(permits({ [tag]: "b".repeat(32) }), resource).toBe(false);
      }
    }
  });

  it("refuses a restore session when the ports differ from the recorded prior", () => {
    expect(sessionPolicyFor(revert).ok).toBe(true);
    const changed = { ...restore, params: { ...net, ToPort: 444 } };
    expect(sessionPolicyFor({ ...revert, step: changed })).toEqual({ ok: false, reason: "intent" });
  });
});

describe("role quarantine", () => {
  const forward = [step("attach_role_policy", ROLE_ARN)];
  const body = bodyWith("aws.iam.role.quarantine", role, forward);

  it("admits attaching DenyAll to the one role, and nothing else", () => {
    const p = policyOf(sessionPolicyFor({ body, item: 0, step: forward[0] as Obj, mode: "act" }));
    expect(allows(p, "iam:AttachRolePolicy", ROLE_ARN, { "iam:PolicyARN": DENY })).toBe(true);
    expect(
      allows(p, "iam:AttachRolePolicy", ROLE_ARN, { "iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess" }),
    ).toBe(false);
    expect(allows(p, "iam:AttachRolePolicy", `arn:aws:iam::${ACCT}:role/other`, { "iam:PolicyARN": DENY })).toBe(false);
    expect(allows(p, "iam:AttachRolePolicy", ROLE_ARN)).toBe(false);
    expect(allows(p, "iam:DetachRolePolicy", ROLE_ARN, { "iam:PolicyARN": DENY })).toBe(false);
    expect(allows(p, "iam:PutRolePolicy", ROLE_ARN)).toBe(false);
    expect(JSON.stringify(p)).not.toContain("${");
  });

  it("admits detaching DenyAll on revert only", () => {
    const detach = step("detach_role_policy", ROLE_ARN);
    const intent = intentFor(body, forward[0] as Obj, {});
    const p = policyOf(sessionPolicyFor({ body, item: 0, step: detach, mode: "revert", intent }));
    expect(allows(p, "iam:DetachRolePolicy", ROLE_ARN, { "iam:PolicyARN": DENY })).toBe(true);
    expect(allows(p, "iam:DetachRolePolicy", ROLE_ARN, { "iam:PolicyARN": BOUNDARY })).toBe(false);
    expect(allows(p, "iam:AttachRolePolicy", ROLE_ARN, { "iam:PolicyARN": DENY })).toBe(false);
  });

  it("sets the boundary form to DenyAllBoundary, and restores exactly the recorded boundary", () => {
    const fwd = [step("tag_role", ROLE_ARN), step("put_role_permissions_boundary", ROLE_ARN)];
    const b = bodyWith("aws.iam.role.quarantine", role, fwd);
    const a12 = actHash(canon(b)).slice(0, 12);
    const tag = policyOf(sessionPolicyFor({ body: b, item: 0, step: fwd[0] as Obj, mode: "act" }));
    const held = { "aws:TagKeys": ["wardensec-held"], "aws:RequestTag/wardensec-held": a12 };
    expect(allows(tag, "iam:TagRole", ROLE_ARN, held)).toBe(true);
    expect(allows(tag, "iam:TagRole", ROLE_ARN, { ...held, "aws:RequestTag/wardensec-held": "000000000000" })).toBe(
      false,
    );
    expect(allows(tag, "iam:TagRole", ROLE_ARN, { ...held, "aws:TagKeys": ["wardensec-held", "owner"] })).toBe(false);
    const put = policyOf(sessionPolicyFor({ body: b, item: 0, step: { ...(fwd[1] as Obj), i: 1 }, mode: "act" }));
    expect(allows(put, "iam:PutRolePermissionsBoundary", ROLE_ARN, { "iam:PermissionsBoundary": BOUNDARY })).toBe(true);
    expect(allows(put, "iam:PutRolePermissionsBoundary", ROLE_ARN, { "iam:PermissionsBoundary": DENY })).toBe(false);
    expect(allows(put, "iam:DeleteRolePermissionsBoundary", ROLE_ARN)).toBe(false);

    const restore = step("restore_role_permissions_boundary", ROLE_ARN);
    const recorded = `arn:aws:iam::${ACCT}:policy/team-boundary`;
    const was = intentFor(b, { ...(fwd[1] as Obj), i: 1 }, { PermissionsBoundary: recorded });
    const back = policyOf(sessionPolicyFor({ body: b, item: 0, step: restore, mode: "revert", intent: was }));
    expect(allows(back, "iam:PutRolePermissionsBoundary", ROLE_ARN, { "iam:PermissionsBoundary": recorded })).toBe(
      true,
    );
    expect(allows(back, "iam:PutRolePermissionsBoundary", ROLE_ARN, { "iam:PermissionsBoundary": BOUNDARY })).toBe(
      false,
    );
    expect(allows(back, "iam:DeleteRolePermissionsBoundary", ROLE_ARN)).toBe(false);
    const none = intentFor(b, { ...(fwd[1] as Obj), i: 1 }, { PermissionsBoundary: null });
    const del = policyOf(sessionPolicyFor({ body: b, item: 0, step: restore, mode: "revert", intent: none }));
    expect(allows(del, "iam:DeleteRolePermissionsBoundary", ROLE_ARN)).toBe(true);
    expect(allows(del, "iam:PutRolePermissionsBoundary", ROLE_ARN, { "iam:PermissionsBoundary": recorded })).toBe(
      false,
    );
  });
});

describe("instance isolation", () => {
  const INSTANCE = "i-0123456789abcdef0";
  const ENI = `arn:aws:ec2:eu-west-1:${ACCT}:network-interface/eni-0123456789abcdef0`;
  const SG = (id: string) => `arn:aws:ec2:eu-west-1:${ACCT}:security-group/${id}`;
  const target: Obj = {
    cloud: "aws",
    account: ACCT,
    region: "eu-west-1",
    type: "ec2.instance",
    arn: `arn:aws:ec2:eu-west-1:${ACCT}:instance/${INSTANCE}`,
    instance_id: INSTANCE,
  };
  const vpc = "vpc-0123abcd";
  const iso = "sg-0aaaaaaaaaaaaaaaa";
  const forward = [step("isolate_enis", ENI, "eu-west-1", { Isolation: `wardensec:isolation=${vpc}`, MaxEnis: 16 })];
  const body = bodyWith("aws.ec2.instance.isolate", target, forward);
  const region = { "aws:RequestedRegion": "eu-west-1" };

  it("attributes isolation writes across pinned interfaces and standby, or reports incomplete history", async () => {
    const enis = ["eni-0123456789abcdef0", "eni-0123456789abcdef1"];
    const asg = "web-scale";
    const asgArn = `arn:aws:autoscaling:eu-west-1:${ACCT}:autoScalingGroup:example:autoScalingGroupName/${asg}`;
    const steps = [
      ...enis.map((id) => ({ ...forward[0], resource_arn: ENI.replace(enis[0] as string, id) })),
      step("enter_standby", asgArn, "eu-west-1"),
    ];
    const plan = bodyWith("aws.ec2.instance.isolate", target, steps);
    const hash = actHash(canon(plan));
    const entries = [
      { kind: "accepted", act_hash: hash, request: { body: plan } },
      ...steps.map((s, i) => ({
        kind: "intent",
        act_hash: hash,
        call: {
          ...s,
          item: 0,
          step: i,
          recorded_prior:
            i < 2
              ? { IsolationGroupId: iso, Enis: [{ NetworkInterfaceId: enis[i], Groups: ["sg-00000001"] }] }
              : { AutoScalingGroupName: asg, LifecycleState: "InService" },
        },
      })),
      {
        kind: "intent",
        act_hash: hash,
        call: { ...steps[2], item: 1, step: 0, params: { AutoScalingGroupName: "other" } },
      },
    ] as unknown as DefendEntry[];
    const event = (eventId: string, eventName: string, seconds: number): TrailRecord => ({
      eventId,
      eventName,
      eventSource: "ec2.amazonaws.com",
      eventTime: new Date(seconds * 1000),
      accessKeyId: null,
      readOnly: "false",
      cloudTrailEvent: JSON.stringify({
        eventID: eventId,
        userIdentity: { type: "Root", arn: `arn:aws:iam::${ACCT}:root` },
      }),
    });
    const early = event("1", "DeleteTags", 1);
    const latest = event("2", "ModifyNetworkInterfaceAttribute", 3);
    const standby = event("3", "ExitStandby", 2);
    const history = new Map([
      [enis[0] as string, [early, latest]],
      [enis[1] as string, [latest]],
      [asg, [standby]],
    ]);
    const since = new Date(0);
    const names: string[] = [];
    let unavailable = "";
    const unused = (): never => {
      throw Error("unexpected client");
    };
    const hands = transportHands({
      entries: () => entries,
      inScope: () => true,
      iam: unused,
      assume: vi.fn().mockResolvedValue({ packed: 30, keys: { accessKeyId: "example", expiration: new Date() } }),
      tags: { instance: "demo", iam_region: "us-east-1" },
      lookup: (_keys, r, a, start) => {
        expect([r, a.key, start]).toEqual(["eu-west-1", "ResourceName", since]);
        names.push(a.value);
        return Promise.resolve(a.value === unavailable ? null : (history.get(a.value) ?? []));
      },
      partition: "aws",
      protectedIds: () => new Set([INSTANCE]),
      now: Date.now,
      sleep: unused,
    });
    const { onTarget } = hands.trailOf;
    expect(await onTarget(hash, 0, since)).toEqual([latest, standby, early]);
    expect(names).toEqual([INSTANCE, ...enis, asg]);
    expect(await hands.call(hash, { item: 0, ...steps[0] })).toEqual({ outcome: "ProtectedTarget" });
    const who = undoneByOf({ onTarget, owner: hands.trailOf.owner, now: Date.now, waiting: new Map() });
    expect(await who(hash, 0, since)).toMatchObject({ unique_id: ACCT });
    expect(await hands.foreignWrites(hash, 0, since)).toBe("some");
    history.clear();
    const issuer = {
      type: "Role",
      accountId: ACCT,
      arn: `arn:aws:iam::${ACCT}:role/Wardensec-Defend-Act`,
      userName: "Wardensec-Defend-Act",
    };
    const record = (sessionIssuer: Obj) =>
      JSON.stringify({ userIdentity: { type: "AssumedRole", sessionContext: { sessionIssuer } } });
    for (const [role, expected] of [
      [issuer, "none"],
      [{ ...issuer, arn: `arn:aws:iam::${ACCT}:role/team/Wardensec-Defend-Act` }, "some"],
      [{ ...issuer, accountId: "000000000007" }, "some"],
      [{ ...issuer, arn: "arn:aws:iam::000000000007:role/Wardensec-Defend-Act", accountId: "000000000007" }, "some"],
    ] as const) {
      history.set(asg, [{ ...standby, readOnly: null, cloudTrailEvent: record(role) }]);
      expect(await hands.foreignWrites(hash, 0, since)).toBe(expected);
    }
    // Found by the group's name alone, a write counts only when it can move this instance, or cannot be read.
    const write = (eventName: string, requestParameters: Json) => ({
      ...standby,
      eventName,
      cloudTrailEvent: JSON.stringify({ requestParameters }),
    });
    const other = "i-0fedcba9876543210";
    for (const [e, expected] of [
      [write("SetDesiredCapacity", { autoScalingGroupName: asg, desiredCapacity: 5 }), "none"],
      [write("UpdateAutoScalingGroup", { autoScalingGroupName: asg, maxSize: 9 }), "none"],
      [write("SetDesiredCapacity", null), "some"],
      [{ ...write("SetDesiredCapacity", {}), cloudTrailEvent: "{" }, "some"],
      [write("DeleteAutoScalingGroup", { autoScalingGroupName: asg }), "some"],
      ...["EnterStandby", "ExitStandby", "DetachInstances", "AttachInstances"].flatMap(
        (name) =>
          [
            [write(name, { autoScalingGroupName: asg, instanceIds: [other, INSTANCE] }), "some"],
            [write(name, { autoScalingGroupName: asg, instanceIds: [other] }), "none"],
            [write(name, { autoScalingGroupName: asg, instanceIds: "?" }), "some"],
          ] as const,
      ),
      ...["SetInstanceHealth", "TerminateInstanceInAutoScalingGroup"].flatMap(
        (name) =>
          [
            [write(name, { instanceId: INSTANCE }), "some"],
            [write(name, { instanceId: other }), "none"],
            [write(name, {}), "some"],
          ] as const,
      ),
    ] as const) {
      history.set(asg, [e]);
      expect(await hands.foreignWrites(hash, 0, since), `${e.eventName} ${e.cloudTrailEvent}`).toBe(expected);
      // Attribution still sees every write on the group.
      expect(await onTarget(hash, 0, since)).toEqual([e]);
      // The same write found under the instance itself always counts.
      history.set(INSTANCE, [e]);
      expect(await hands.foreignWrites(hash, 0, since)).toBe("some");
      history.delete(INSTANCE);
    }
    history.set(asg, [{ ...standby, readOnly: "true" }]);
    expect(await hands.foreignWrites(hash, 0, since)).toBe("none");
    for (const name of [INSTANCE, ...enis, asg]) {
      unavailable = name;
      expect(await onTarget(hash, 0, since)).toBeNull();
      expect(await hands.foreignWrites(hash, 0, since)).toBe("unknown");
    }
  });

  it("admits the one interface and the VPC-tagged isolation group, in the one region", () => {
    const p = policyOf(sessionPolicyFor({ body, item: 0, step: forward[0] as Obj, mode: "act", isolation_group: iso }));
    const tagged = { ...region, "aws:ResourceTag/wardensec:isolation": vpc };
    expect(allows(p, "ec2:ModifyNetworkInterfaceAttribute", ENI, region)).toBe(true);
    expect(allows(p, "ec2:ModifyNetworkInterfaceAttribute", SG(iso), tagged)).toBe(true);
    expect(allows(p, "ec2:ModifyNetworkInterfaceAttribute", SG(iso), region)).toBe(false);
    expect(allows(p, "ec2:ModifyNetworkInterfaceAttribute", SG("sg-0bbbbbbbbbbbbbbbb"), tagged)).toBe(false);
    expect(allows(p, "ec2:ModifyNetworkInterfaceAttribute", ENI, { "aws:RequestedRegion": "us-east-1" })).toBe(false);
    expect(allows(p, "ec2:ModifyNetworkInterfaceAttribute", ENI.replace("abcdef0", "abcdef1"), region)).toBe(false);
    const a12 = actHash(canon(body)).slice(0, 12);
    const tag = { ...region, "aws:TagKeys": ["wardensec:isolated"], "aws:RequestTag/wardensec:isolated": a12 };
    expect(allows(p, "ec2:CreateTags", ENI, tag)).toBe(true);
    expect(allows(p, "ec2:CreateTags", ENI, { ...tag, "aws:RequestTag/wardensec:isolated": "000000000000" })).toBe(
      false,
    );
    expect(allows(p, "ec2:CreateTags", ENI, { ...tag, "aws:TagKeys": ["Name"] })).toBe(false);
  });

  it("refuses caller-specified params.Groups on forward isolate_enis with or without isolation_group", () => {
    const callerGroups = [step("isolate_enis", ENI, "eu-west-1", { Groups: [iso] })];
    const b = bodyWith("aws.ec2.instance.isolate", target, callerGroups);
    expect(sessionPolicyFor({ body: b, item: 0, step: callerGroups[0] as Obj, mode: "act" }).ok).toBe(false);
    expect(
      sessionPolicyFor({ body: b, item: 0, step: callerGroups[0] as Obj, mode: "act", isolation_group: iso }).ok,
    ).toBe(false);
  });

  it("separates VPC authorization from tagged SG creation on prepare, and binds exact SG ARN when sealing", () => {
    const vpcArn = `arn:aws:ec2:eu-west-1:${ACCT}:vpc/${vpc}`;
    const prep = [step("prepare_isolation_group", vpcArn, "eu-west-1", { VpcId: vpc })];
    const b = bodyWith("aws.ec2.instance.isolate", target, prep);
    const fresh = policyOf(sessionPolicyFor({ body: b, item: 0, step: prep[0] as Obj, mode: "prepare" }));
    const req = { ...region, "aws:TagKeys": ["wardensec:isolation"], "aws:RequestTag/wardensec:isolation": vpc };
    // AWS evaluates the VPC resource without request-tag context, and the new SG resource with it.
    expect(allows(fresh, "ec2:CreateSecurityGroup", vpcArn, region)).toBe(true);
    expect(allows(fresh, "ec2:CreateSecurityGroup", vpcArn.replace("abcd", "abce"), region)).toBe(false);
    expect(allows(fresh, "ec2:CreateSecurityGroup", SG("*"), req)).toBe(true);
    expect(allows(fresh, "ec2:CreateSecurityGroup", SG("*"), region)).toBe(false);
    expect(allows(fresh, "ec2:CreateTags", SG("*"), { ...req, "ec2:CreateAction": "CreateSecurityGroup" })).toBe(true);
    expect(
      allows(fresh, "ec2:RevokeSecurityGroupEgress", SG(iso), {
        ...region,
        "aws:ResourceTag/wardensec:isolation": vpc,
      }),
    ).toBe(true);
    // When an existing group id is known, sealing binds strictly to that group ARN with no create permission.
    const sealOnly = policyOf(
      sessionPolicyFor({ body: b, item: 0, step: prep[0] as Obj, mode: "prepare", isolation_group: iso }),
    );
    expect(allows(sealOnly, "ec2:CreateSecurityGroup", vpcArn, region)).toBe(false);
    expect(allows(sealOnly, "ec2:CreateSecurityGroup", SG("*"), req)).toBe(false);
    expect(
      allows(sealOnly, "ec2:RevokeSecurityGroupEgress", SG(iso), {
        ...region,
        "aws:ResourceTag/wardensec:isolation": vpc,
      }),
    ).toBe(true);
    expect(
      allows(sealOnly, "ec2:RevokeSecurityGroupEgress", SG("sg-0bbbbbbbbbbbbbbbb"), {
        ...region,
        "aws:ResourceTag/wardensec:isolation": vpc,
      }),
    ).toBe(false);
  });

  // One interface per credential. An instance-wide step, the shape the plan binds today, must mint no
  // credential at all rather than one widened to every interface of the instance.
  it("mints nothing for an instance-wide interface step", () => {
    const wide = [
      step("isolate_enis", String(target.arn), "eu-west-1", {
        Isolation: "wardensec:isolation=vpc-0123abcd",
        MaxEnis: 16,
      }),
    ];
    const b = bodyWith("aws.ec2.instance.isolate", target, wide);
    expect(sessionPolicyFor({ body: b, item: 0, step: wide[0] as Obj, mode: "act" }).ok).toBe(false);
  });

  it("binds a per-interface isolation step to that ENI and the VPC's verified isolation group only", () => {
    const vpc = "vpc-0123abcd";
    const iso = "sg-0aaaaaaaaaaaaaaaa";
    const eniStep = [step("isolate_enis", ENI, "eu-west-1", { Isolation: `wardensec:isolation=${vpc}`, MaxEnis: 16 })];
    const b = bodyWith("aws.ec2.instance.isolate", target, eniStep);
    expect(sessionPolicyFor({ body: b, item: 0, step: eniStep[0] as Obj, mode: "act" }).ok).toBe(false);
    const p = policyOf(
      sessionPolicyFor({ body: b, item: 0, step: eniStep[0] as Obj, mode: "act", isolation_group: iso }),
    );
    expect(allows(p, "ec2:ModifyNetworkInterfaceAttribute", ENI, region)).toBe(true);
    expect(allows(p, "ec2:ModifyNetworkInterfaceAttribute", ENI.replace("abcdef0", "abcdef1"), region)).toBe(false);
    expect(
      allows(p, "ec2:ModifyNetworkInterfaceAttribute", SG(iso), {
        ...region,
        "aws:ResourceTag/wardensec:isolation": vpc,
      }),
    ).toBe(true);
    expect(allows(p, "ec2:ModifyNetworkInterfaceAttribute", SG(iso), region)).toBe(false);
    expect(
      allows(p, "ec2:ModifyNetworkInterfaceAttribute", SG("sg-0bbbbbbbbbbbbbbbb"), {
        ...region,
        "aws:ResourceTag/wardensec:isolation": vpc,
      }),
    ).toBe(false);
    // An instance-wide step still mints nothing even if an isolation group or Groups param is supplied.
    const wideWithGroups = [step("isolate_enis", String(target.arn), "eu-west-1", { Groups: [iso] })];
    const bw = bodyWith("aws.ec2.instance.isolate", target, wideWithGroups);
    expect(
      sessionPolicyFor({ body: bw, item: 0, step: wideWithGroups[0] as Obj, mode: "act", isolation_group: iso }).ok,
    ).toBe(false);
  });

  it.each([
    [16, 30],
    [2, 91],
    [2, null],
  ] as const)("preflights %i interface groups and packed size %s before isolation", async (size, packed) => {
    const Groups = Array.from({ length: size }, (_, i) => `sg-${i.toString(16).padStart(17, "0")}`);
    const h = actHash(canon(body));
    const assume = vi.fn().mockResolvedValue({ packed, keys: { accessKeyId: "example", expiration: new Date() } });
    const unused = (): never => {
      throw Error("unexpected client");
    };
    const hands = transportHands({
      entries: () => [{ kind: "accepted", act_hash: h, request: { body } } as unknown as DefendEntry],
      inScope: (candidate) => canon(candidate) === canon(target),
      assume,
      clients: { ec2: unused, asg: unused, waf: unused, invoke: unused, estate: unused, egress: unused },
      iam: unused,
      tags: { instance: "demo", iam_region: "us-east-1" },
      lookup: unused,
      partition: "aws",
      protectedIds: () => new Set(),
      now: Date.now,
      sleep: unused,
    });
    await expect(
      hands.session(
        h,
        {
          item: 0,
          step: 0,
          op: "isolate_enis",
          account: ACCT,
          region: "eu-west-1",
          resource_arn: ENI,
          params: forward[0]?.params as Obj,
          recorded_prior: { Groups, IsolationGroupId: iso },
        },
        "act",
      ),
    ).rejects.toThrow("RevertSessionTooLarge");
    expect(assume).toHaveBeenCalledTimes(size === 16 ? 0 : 1);
    if (size === 2) {
      const probe = assume.mock.calls[0]?.[0];
      expect(probe.policy).toContain('"Effect":"Deny"');
      expect(probe.tags).toContainEqual({ key: "wd-sg-2", value: Groups[1] });
    }
  });
  it("restores the groups recorded in the intent, not the ones the revert step names", () => {
    const recorded = ["sg-0ccccccccccccccc1", "sg-0ccccccccccccccc2"];
    const intent = intentFor(body, forward[0] as Obj, { Groups: recorded });
    const decoy = step("restore_eni_groups", ENI, "eu-west-1", { Groups: ["sg-0ddddddddddddddd1"] });
    const p = policyOf(sessionPolicyFor({ body, item: 0, step: decoy, mode: "revert", intent }));
    for (const g of recorded) expect(allows(p, "ec2:ModifyNetworkInterfaceAttribute", SG(g), region)).toBe(true);
    expect(allows(p, "ec2:ModifyNetworkInterfaceAttribute", SG("sg-0ddddddddddddddd1"), region)).toBe(false);
    expect(allows(p, "ec2:ModifyNetworkInterfaceAttribute", ENI, region)).toBe(true);
  });
});

describe("access-entry suspension", () => {
  const ENTRY = `arn:aws:eks:eu-west-1:${ACCT}:access-entry/prod/role/${ACCT}/ci-deployer/1ac5f2d0-1111-2222-3333-444455556666`;
  const target: Obj = {
    cloud: "aws",
    account: ACCT,
    region: "eu-west-1",
    type: "eks.access_entry",
    arn: ENTRY,
    cluster: "prod",
    principal_arn: `arn:aws:iam::${ACCT}:role/ci-deployer`,
  };
  const forward = [step("suspend_access_entry", ENTRY, "eu-west-1")];
  const body = bodyWith("aws.eks.access_entry.suspend", target, forward);
  const a12 = actHash(canon(body)).slice(0, 12);

  it("never emits empty EKS condition arrays and binds absent groups with Null", () => {
    const grant = (username: string, groups: string[]) => ({
      StringEquals: { "eks:username": username },
      ...(groups.length
        ? { "ForAllValues:StringEquals": { "eks:kubernetesGroups": groups } }
        : { Null: { "eks:kubernetesGroups": "true" } }),
    });
    const f = forward[0] as Obj;
    const suspend = policyOf(sessionPolicyFor({ body, item: 0, step: f, mode: "act" }));
    expect([suspend.Statement].flat()[0]?.Condition).toEqual(grant(`wardensec-suspended:${a12}`, []));
    expect(JSON.stringify(suspend)).not.toContain("[]");
    for (const groups of [[], ["readers", "operators"]]) {
      const intent = intentFor(body, f, { Username: "app", KubernetesGroups: groups });
      const restore = policyOf(
        sessionPolicyFor({
          body,
          item: 0,
          step: step("restore_access_entry", ENTRY, "eu-west-1"),
          mode: "revert",
          intent,
        }),
      );
      expect(JSON.stringify(restore)).not.toContain("[]");
      expect([restore.Statement].flat()[0]?.Condition).toEqual(grant("app", groups));
      expect(
        allows(restore, "eks:UpdateAccessEntry", ENTRY, { "eks:username": "app", "eks:kubernetesGroups": ["extra"] }),
      ).toBe(false);
    }
  });

  it("suspends to the act's own username with no groups", () => {
    const p = policyOf(sessionPolicyFor({ body, item: 0, step: forward[0] as Obj, mode: "act" }));
    const ok = { "eks:username": `wardensec-suspended:${a12}`, "eks:kubernetesGroups": [] as string[] };
    expect(allows(p, "eks:UpdateAccessEntry", ENTRY, ok)).toBe(true);
    expect(allows(p, "eks:UpdateAccessEntry", ENTRY, { ...ok, "eks:username": "admin" })).toBe(false);
    expect(allows(p, "eks:UpdateAccessEntry", ENTRY, { ...ok, "eks:kubernetesGroups": ["system:masters"] })).toBe(
      false,
    );
  });

  it("restores exactly the recorded username and groups, and re-associates only the recorded policies", () => {
    const restore = step("restore_access_entry", ENTRY, "eu-west-1");
    const intent = intentFor(body, forward[0] as Obj, { Username: "ci", KubernetesGroups: ["deployers"] });
    const p = policyOf(sessionPolicyFor({ body, item: 0, step: restore, mode: "revert", intent }));
    const ok = { "eks:username": "ci", "eks:kubernetesGroups": ["deployers"] };
    expect(allows(p, "eks:UpdateAccessEntry", ENTRY, ok)).toBe(true);
    expect(
      allows(p, "eks:UpdateAccessEntry", ENTRY, { ...ok, "eks:kubernetesGroups": ["deployers", "system:masters"] }),
    ).toBe(false);
    expect(allows(p, "eks:UpdateAccessEntry", ENTRY, { ...ok, "eks:username": "root" })).toBe(false);

    const view = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy";
    const fwd2 = [step("disassociate_access_policies", ENTRY, "eu-west-1", { policyArn: view })];
    const b2 = bodyWith("aws.eks.access_entry.suspend", target, fwd2);
    const was = intentFor(b2, fwd2[0] as Obj, { PolicyArns: [view] });
    const assoc = step("associate_access_policies", ENTRY, "eu-west-1");
    const q = policyOf(sessionPolicyFor({ body: b2, item: 0, step: assoc, mode: "revert", intent: was }));
    expect(allows(q, "eks:AssociateAccessPolicy", ENTRY, { "eks:policyArn": view })).toBe(true);
    expect(
      allows(q, "eks:AssociateAccessPolicy", ENTRY, { "eks:policyArn": view.replace("View", "ClusterAdmin") }),
    ).toBe(false);
  });
});

describe("every op and mode", () => {
  it("confirm reads CloudTrail only; observe reads only the action's observe calls", () => {
    const body = bodyWith("aws.iam.role.quarantine", role, [step("attach_role_policy", ROLE_ARN)]);
    const c = policyOf(sessionPolicyFor({ body, item: 0, step: null, mode: "confirm" }));
    expect(allows(c, "cloudtrail:LookupEvents", "*")).toBe(true);
    expect(allows(c, "iam:GetRole", ROLE_ARN)).toBe(false);
    const o = policyOf(sessionPolicyFor({ body, item: 0, step: null, mode: "observe" }));
    expect(allows(o, "iam:GetRole", ROLE_ARN)).toBe(true);
    expect(allows(o, "iam:GetRole", `arn:aws:iam::${ACCT}:role/other`)).toBe(false);
    expect(allows(o, "iam:AttachRolePolicy", ROLE_ARN, { "iam:PolicyARN": DENY })).toBe(false);
    // Re-assertion reads the two fixed policies a quarantine holds with, and no other policy.
    for (const p of [DENY, BOUNDARY]) {
      expect(allows(o, "iam:GetPolicy", p), p).toBe(true);
      expect(allows(o, "iam:GetPolicyVersion", p), p).toBe(true);
    }
    expect(allows(o, "iam:GetPolicy", perimeterPolicyArn("aws", ACCT))).toBe(false);
    expect(allows(o, "iam:GetPolicyVersion", `arn:aws:iam::${ACCT}:policy/team-admin`)).toBe(false);
    // The perimeter's observe session reads its own fixed policy only.
    const per = bodyWith("aws.iam.role.perimeter", role, [
      step("attach_perimeter", ROLE_ARN, "global", { PolicyArn: perimeterPolicyArn("aws", ACCT) }),
    ]);
    const po = policyOf(sessionPolicyFor({ body: per, item: 0, step: null, mode: "observe" }));
    expect(allows(po, "iam:GetPolicyVersion", perimeterPolicyArn("aws", ACCT))).toBe(true);
    expect(allows(po, "iam:GetPolicyVersion", DENY)).toBe(false);
  });

  it("gives every AWS op a bounded policy and refuses every forward path outside the current scope", async () => {
    const user = `arn:aws:iam::${ACCT}:user/ops/alice`;
    const inst = `arn:aws:ec2:eu-west-1:${ACCT}:instance/i-0123456789abcdef0`;
    const eni = `arn:aws:ec2:eu-west-1:${ACCT}:network-interface/eni-0123456789abcdef0`;
    const entry = `arn:aws:eks:eu-west-1:${ACCT}:access-entry/prod/role/${ACCT}/ci/1ac5f2d0-1111-2222-3333-444455556666`;
    const view = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy";
    const tlsBefore = "ELBSecurityPolicy-TLS13-1-2-2021-06";
    const tlsAfter = LISTENER_POLICIES.application[0] as string;
    const targets: Record<string, Obj> = {
      "iam.role": role,
      "iam.user": {
        cloud: "aws",
        account: ACCT,
        region: "global",
        type: "iam.user",
        arn: user,
        unique_id: "AIDAEXAMPLEEXAMPLE01",
      },
      "iam.access_key": {
        cloud: "aws",
        account: ACCT,
        region: "global",
        type: "iam.access_key",
        arn: user,
        unique_id: "AIDAEXAMPLEEXAMPLE01",
        key_id: "AKIAEXAMPLEEXAMPLE01",
      },
      "ecs.task": {
        cloud: "aws",
        type: "ecs.task",
        account: ACCT,
        region: "eu-west-1",
        arn: `arn:aws:ecs:eu-west-1:${ACCT}:task/app/${"a".repeat(32)}`,
      },
      "ec2.instance": {
        cloud: "aws",
        account: ACCT,
        region: "eu-west-1",
        type: "ec2.instance",
        arn: inst,
        instance_id: "i-0123456789abcdef0",
      },
      "s3.bucket": {
        cloud: "aws",
        account: ACCT,
        region: "global",
        type: "s3.bucket",
        arn: "arn:aws:s3:::wd-data",
        bucket: "wd-data",
      },
      "eks.access_entry": {
        cloud: "aws",
        account: ACCT,
        region: "eu-west-1",
        type: "eks.access_entry",
        arn: entry,
        cluster: "prod",
        principal_arn: `arn:aws:iam::${ACCT}:role/ci`,
      },
      // One address in Warden's v4 block set.
      "wafv2.ipset": {
        cloud: "aws",
        account: ACCT,
        region: "eu-west-1",
        type: "wafv2.ipset",
        arn: `arn:aws:wafv2:eu-west-1:${ACCT}:regional/ipset/wardensec-block-v4/0f0e0d0c-0b0a-4908-8706-050403020100`,
        ipset_id: "0f0e0d0c-0b0a-4908-8706-050403020100",
        address: "203.0.113.7/32",
      },
      // A snapshot and an image shared outside.
      "ec2.snapshot": {
        cloud: "aws",
        account: ACCT,
        region: "eu-west-1",
        type: "ec2.snapshot",
        arn: "arn:aws:ec2:eu-west-1::snapshot/snap-0123456789abcdef0",
        snapshot_id: "snap-0123456789abcdef0",
      },
      "elbv2.listener": {
        cloud: "aws",
        account: ACCT,
        region: "eu-west-1",
        type: "elbv2.listener",
        arn: `arn:aws:elasticloadbalancing:eu-west-1:${ACCT}:listener/app/sample/0123456789abcdef/0123456789abcdef`,
        tls_before: tlsBefore,
        tls_policy: tlsAfter,
        tls_clients: ["TLSv1.3/TLS_AES_256_GCM_SHA384"],
      },
      "ec2.image": {
        cloud: "aws",
        account: ACCT,
        region: "eu-west-1",
        type: "ec2.image",
        arn: "arn:aws:ec2:eu-west-1::image/ami-0123456789abcdef0",
        image_id: "ami-0123456789abcdef0",
      },
    };
    const resource = (type: string, op: string): string => {
      if (op === "prepare_isolation_group") return `arn:aws:ec2:eu-west-1:${ACCT}:vpc/vpc-0123abcd4567ef890`;
      if (/eni/.test(op)) return eni;
      if (/standby/.test(op))
        return `arn:aws:autoscaling:eu-west-1:${ACCT}:autoScalingGroup:6b8a2c1e-1111-2222-3333-444455556666:autoScalingGroupName/web`;
      return String((targets[type] as Obj).arn);
    };
    const params = (op: string): Obj => {
      switch (op) {
        case "isolate_task_rules":
        case "restore_task_rules":
          return {
            InterfaceId: "eni-0123456789abcdef0",
            GroupId: "sg-0123456789abcdef0",
            Address: "10.0.0.4",
            IngressId: "sgr-0123456789abcdef0",
            FromPort: 443,
            ToPort: 443,
            EgressId: null,
          };
        case "set_listener_policy":
          return { Before: tlsBefore, SslPolicy: tlsAfter };
        case "restore_listener_policy":
          return { Before: tlsAfter, SslPolicy: tlsBefore };
        case "isolate_enis":
          return { Isolation: "wardensec:isolation=vpc-0123abcd4567ef890", MaxEnis: 16 };
        case "disassociate_access_policies":
          return { policyArn: view };
        default:
          return {};
      }
    };
    const prior = {
      SslPolicy: tlsBefore,
      PermissionsBoundary: null,
      Groups: ["sg-0aaaaaaaaaaaaaaaa"],
      Username: "ci",
      KubernetesGroups: ["deployers"],
      PolicyArns: [view],
    };
    let checked = 0;
    for (const action of DEFEND_ACTIONS) {
      const { cloud } = action;
      if (cloud !== "aws") continue;
      const target = targets[action.target] as Obj;
      for (const path of [action.apply, action.alternate]) {
        if (path === null) continue;
        const region = String(target.region);
        const fwd = path.steps.map((op, i) => ({
          ...step(
            op,
            resource(action.target, op),
            op === "prepare_isolation_group" || /eni|standby|metadata|instance/.test(op) ? "eu-west-1" : region,
            params(op),
          ),
          i,
        })) as Obj[];
        const body = bodyWith(action.id, target, fwd);
        const hash = actHash(canon(body));
        const unused = (): never => {
          throw Error("unexpected service");
        };
        const hands = transportHands({
          entries: () => [{ kind: "accepted", act_hash: hash, request: { body } } as unknown as DefendEntry],
          inScope: () => false,
          protectedIds: () => new Set(),
          assume: unused,
          iam: unused,
          lookup: unused,
          sleep: unused,
          partition: "aws",
          now: Date.now,
          clients: {
            ec2: unused,
            asg: unused,
            waf: unused,
            invoke: unused,
            estate: unused,
            egress: unused,
            ecs: unused,
            listener: unused,
            entry: unused,
            bucket: unused,
          },
          tags: { instance: "prod", iam_region: "us-east-1" },
        });
        const { i: _i, ...first } = fwd[0] as Obj;
        const draft = { ...first, item: 0, step: 0 } as unknown as CallDraft;
        await expect(hands.session(hash, draft, "act"), action.id).rejects.toThrow("out of scope");
        const runs: { s: Obj; mode: "act" | "prepare" | "revert"; intent?: Obj }[] = fwd.map((s) => ({
          s,
          mode: s.op === "prepare_isolation_group" ? "prepare" : "act",
        }));
        path.inverse.forEach((op, k) => {
          const forward =
            fwd.find(
              (f) =>
                f.resource_arn === resource(action.target, op) &&
                path.steps.indexOf(f.op as never) === path.steps.length - 1 - k,
            ) ?? fwd.find((f) => f.resource_arn === resource(action.target, op));
          const s = { ...step(op, resource(action.target, op), String(forward?.region), params(op)), i: k };
          runs.push({
            s,
            mode: "revert",
            intent: intentFor(body, forward as Obj, op === "restore_task_rules" ? params(op) : prior),
          });
        });
        for (const run of runs) {
          const r = sessionPolicyFor({
            body,
            item: 0,
            step: run.s,
            mode: run.mode,
            ...(run.s.op === "isolate_enis" ? { isolation_group: "sg-0aaaaaaaaaaaaaaaa" } : {}),
            ...(run.intent ? { intent: run.intent } : {}),
          });
          expect(r.ok, `${action.id} ${String(run.s.op)} ${run.mode} ${r.ok ? "" : r.reason}`).toBe(true);
          const t = tagsFor(
            { instance: "prod", iam_region: "us-east-1" },
            { body, item: 0, step: run.s, mode: run.mode, ...(run.intent ? { intent: run.intent } : {}) },
          );
          expect(t.ok, `${action.id} ${String(run.s.op)} tags`).toBe(true);
          const p = policyOf(r);
          checkPolicy(p, "identity");
          const text = JSON.stringify(p);
          expect(text.length).toBeLessThanOrEqual(MAX_SESSION_POLICY_CHARS);
          expect(text).not.toContain("${");
          for (const st of p.Statement as unknown as readonly Obj[]) {
            expect(st.Effect).toBe("Allow");
            expect(st).not.toHaveProperty("NotAction");
            expect(([] as Json[]).concat(st.Action as Json)).not.toContain("*");
            expect(
              ([] as Json[])
                .concat(st.Resource as Json)
                .filter((x) => String(x).endsWith("*") && !String(x).endsWith(":security-group/*")),
            ).toEqual([]);
          }
          checked++;
        }
      }
    }
    expect(checked).toBeGreaterThan(30);
    expect(STEP_OP_IDS.length).toBeGreaterThan(0);
    expect(STEP_OPS.attach_role_policy.api).toEqual(["iam:AttachRolePolicy"]);
    expect(MAX_SESSION_POLICY_CHARS).toBe(2048);
    expect(packedSizeOk(90)).toBe(true);
    expect(packedSizeOk(91)).toBe(false);
  });
});
