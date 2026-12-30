import { describe, expect, it } from "vitest";
import type { Json } from "../authority/kernel/strictjson.js";
import { AwsError } from "../awslite/http.js";
import { iamClient } from "../awslite/svc/iam.js";
import { FENCE_RECOVERY_TAG, FENCE_TAG } from "./actions/fence.js";
import type { Hand } from "./hands/common.js";
import { iamHand } from "./hands/iam.js";
import { ACT12_MARK } from "./judge/plan.js";
import { executeAccepted } from "./reconcile.js";
import { revertNow } from "./revert.js";
import { ACT_START, actLedger } from "./testing/__fixtures__/act-ledger.js";
import { FakeAws } from "./testing/fake-aws.js";
import {
  CONFIRM_AFTER_MS,
  CONFIRMS_PER_SWEEP,
  type ConfirmCall,
  confirm,
  DELIVERY_MS,
  DRY_RUN_CODE,
  judgeCall,
  NO_WRITE_WINDOW_MS,
  pendingCalls,
  type TrailEvent,
  type TrailRead,
  UNCONFIRMED_AFTER_MS,
} from "./trail-confirm.js";

// CloudTrail confirmation by each call's own act or revert key. Read-only and dry-run events are ignored; every other
// event must be one of the op's APIs, error-free, from `wd-defend-<act32>`, with exactly the residual parameters the
// call may send. A deviation reverts the act at once and pauses Defend; nothing found by 60 minutes is `unconfirmed`; a
// throttled lookup only delays. A dry-run key's write without DryRunOperation is DEFEND_UNLEDGERED_WRITE.

type Obj = { [k: string]: Json };
const ACCOUNT = "444455556666";
const ACT = "0123456789ab".padEnd(64, "c");
const ACT12 = ACT.slice(0, 12);
const KEY = "ASIAEXAMPLEEXAMPLE02";
const IDENTITY = `wd-defend-${ACT.slice(0, 32)}`;
const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/ci-deployer`;
const DENY_ALL = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAll`;
const INSTANCE_ARN = `arn:aws:ec2:eu-west-1:${ACCOUNT}:instance/i-0123456789abcdef0`;
const ENI = "eni-0123456789abcdef0";
const ISO = "sg-0aaaaaaaaaaaaaaaa";
const WEB = "sg-0bbbbbbbbbbbbbbbb";
const session = (mode = "act"): Obj => ({
  role_arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
  session_name: `wd-a-${ACT.slice(0, 32)}`,
  source_identity: IDENTITY,
  access_key_id: KEY,
  mode,
  expires: "2026-10-19T12:15:00Z",
});

function ev(source: string, name: string, params: Obj, more: Obj = {}): TrailEvent {
  const rec: Obj = {
    eventSource: `${source}.amazonaws.com`,
    eventName: name,
    readOnly: false,
    userIdentity: { accessKeyId: KEY, sessionContext: { sourceIdentity: IDENTITY } },
    requestParameters: params,
    ...more,
  };
  return {
    eventName: name,
    eventSource: `${source}.amazonaws.com`,
    readOnly: rec.readOnly === true ? "true" : "false",
    accessKeyId: KEY,
    cloudTrailEvent: JSON.stringify(rec),
  };
}

const callOf = (
  op: string,
  params: Obj,
  o: { outcome?: string; arn?: string; region?: string; mode?: string } = {},
) => ({
  item: 0,
  step: 0,
  op,
  account: ACCOUNT,
  region: o.region ?? "global",
  resource_arn: o.arn ?? ROLE_ARN,
  params,
  session: session(o.mode),
  outcome: o.outcome ?? "ok",
});
const applied = (call: Obj, prior?: Json, kind: ConfirmCall["kind"] = "applied"): ConfirmCall => ({
  act_hash: ACT,
  kind,
  call,
  intent: prior === undefined ? null : { ...call, recorded_prior: prior },
});

describe("judging one call's events", () => {
  it.each(["block_address", "unblock_address"])(
    "compares the complete WAF IPv6 list by address and prefix on %s",
    (op) => {
      const host = "2001:db8::9/128";
      const expanded = "2001:0db8:0000:0000:0000:0000:0000:0009/128";
      const network = "2001:db8:1::/64";
      const block = op === "block_address";
      const call = callOf(op, { Address: host }, { region: "eu-west-1", mode: block ? "act" : "revert" });
      const c = applied(call, { Addresses: block ? [network] : [network, expanded] });
      const addresses = block ? [expanded, network] : [network];
      expect(judgeCall(c, [ev("wafv2", "UpdateIPSet", { addresses })])).toBe("confirmed");
      expect(judgeCall(c, [ev("wafv2", "UpdateIPSet", { addresses: [...addresses, "2001:db8::9/127"] })])).toBe(
        "deviation",
      );
    },
  );

  it.each(["unshare_image", "reshare_image"])("accepts only the matching launch permission attribute on %s", (op) => {
    const imageId = "ami-0123456789abcdef0";
    const arn = `arn:aws:ec2:eu-west-1:${ACCOUNT}:image/${imageId}`;
    const removed = [{ userId: "111122223333" }];
    const undo = op === "reshare_image";
    const c = applied(callOf(op, {}, { arn, region: "eu-west-1", mode: undo ? "revert" : "act" }), {
      Removed: removed,
    });
    const event = (attribute: string) =>
      ev("ec2", "ModifyImageAttribute", {
        imageId,
        attribute,
        launchPermission: { [undo ? "add" : "remove"]: { items: removed } },
      });
    expect(judgeCall(c, [event("launchPermission")])).toBe("confirmed");
    expect(judgeCall(c, [event("description")])).toBe("deviation");
  });
  it("confirms task isolation and restoration only for the recorded rules and exact CIDRs", () => {
    const n = {
      GroupId: WEB,
      InterfaceId: ENI,
      Address: "10.0.0.2",
      IngressId: "sgr-0123456789abcdef0",
      FromPort: 443,
      ToPort: 443,
      EgressId: null,
    };
    for (const undo of [false, true]) {
      const c = applied(
        callOf(undo ? "restore_task_rules" : "isolate_task_rules", n, { mode: undo ? "revert" : "act" }),
        n,
      );
      const rules = { IpProtocol: "tcp", FromPort: 443, ToPort: 443, CidrIpv4: undo ? "0.0.0.0/0" : "10.0.0.2/32" };
      const record = (over: Obj = {}, group = WEB) =>
        ev("ec2", "ModifySecurityGroupRules", {
          ModifySecurityGroupRulesRequest: {
            GroupId: group,
            SecurityGroupRule: [{ SecurityGroupRuleId: n.IngressId, SecurityGroupRule: { ...rules, ...over } }],
          },
        });
      expect(judgeCall(c, [record()])).toBe("confirmed");
      const row = { SecurityGroupRuleId: n.IngressId, SecurityGroupRule: rules };
      const event = (name: string, shape: Json, extra: Obj = {}) =>
        ev("ec2", "ModifySecurityGroupRules", {
          ModifySecurityGroupRulesRequest: {
            xmlns: "http://ec2.amazonaws.com/doc/2016-11-15/",
            groupId: WEB,
            [name]: shape,
            ...extra,
          },
        });
      for (const key of ["securityGroupRule", "securityGroupRules"]) {
        const accepted: Json[] = [
          row,
          [row],
          { item: row },
          { items: row },
          { items: [row] },
          { item: [row] },
          { items: { item: row } },
          { xmlns: "urn:example", items: { item: row } },
        ];
        for (const shape of accepted) expect(judgeCall(c, [event(key, shape)])).toBe("confirmed");
        const rejected: Json[] = [
          { ...row, SecurityGroupRuleId: "sgr-0123456789abcdef1" },
          { ...row, SecurityGroupRule: { ...rules, FromPort: 444 } },
          { ...row, SecurityGroupRule: { ...rules, CidrIpv4: "10.0.0.0/8" } },
          { item: row, extra: "unexpected" },
          { item: row, xmlns: 1 },
          { item: row, items: row },
          [row, row],
        ];
        for (const bad of rejected) expect(judgeCall(c, [event(key, bad)])).toBe("deviation");
      }
      expect(judgeCall(c, [event("securityGroupRule", row, { securityGroupRules: [row] })])).toBe("deviation");
      expect(judgeCall(c, [event("securityGroupRule", row, { GroupId: WEB })])).toBe("deviation");
      expect(judgeCall(c, [event("securityGroupRule", row, { extra: true })])).toBe("deviation");
      expect(judgeCall(c, [event("securityGroupRule", row, { xmlns: { rule: "unexpected" } })])).toBe("deviation");
      expect(judgeCall(c, [record({}, ISO)])).toBe("deviation");
      const changes: Obj[] = [{ CidrIpv4: "10.0.0.0/8" }, { ToPort: 444 }, { Description: "extra" }];
      for (const change of changes) expect(judgeCall(c, [record(change)])).toBe("deviation");
    }
  });
  it("confirms an EKS policy path only when the raw or once-decoded ARN is exactly the recorded one", () => {
    const arn = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy";
    const encoded = encodeURIComponent(arn);
    const call = applied(callOf("disassociate_access_policies", { All: true }), { PolicyArns: [arn] });
    const check = (policyArn: string) => judgeCall(call, [ev("eks", "DisassociateAccessPolicy", { policyArn })]);
    expect(check(arn)).toBe("confirmed");
    expect(check(encoded)).toBe("confirmed");
    for (const wrong of [encodeURIComponent(encoded), `${encoded}%`, `${encoded}Other`, "%ff"]) {
      expect(check(wrong)).toBe("deviation");
    }
  });

  it("admits omitted or null access groups only when the expected list is empty", () => {
    for (const undo of [false, true]) {
      const name = undo ? "app" : `wardensec-suspended:${ACT12}`;
      const call = callOf(
        undo ? "restore_access_entry" : "suspend_access_entry",
        { Username: "wardensec-suspended:@act12", KubernetesGroups: [] },
        { mode: undo ? "revert" : "act" },
      );
      const check = (params: Obj, groups: string[] = []) =>
        judgeCall(applied(call, { Username: name, KubernetesGroups: groups }), [
          ev("eks", "UpdateAccessEntry", { username: name, ...params }),
        ]);
      for (const empty of [{}, { kubernetesGroups: null }, { kubernetesGroups: [] }] as Obj[]) {
        expect(check(empty)).toBe("confirmed");
        if (undo) expect(check(empty, ["operator"])).toBe("deviation");
      }
      for (const bad of [false, "", ["admin"], {}]) expect(check({ kubernetesGroups: bad })).toBe("deviation");
      expect(check({ username: "different" })).toBe("deviation");
    }
  });
  const attach = applied(callOf("attach_role_policy", { PolicyArn: DENY_ALL }));
  const write = ev("iam", "AttachRolePolicy", { roleName: "ci-deployer", policyArn: DENY_ALL });

  it.each(["role", "user"])("checks the %s release marker separately from evidence of detachment", (kind) => {
    const name = "example";
    const arn = `arn:aws:iam::${ACCOUNT}:${kind}/${name}`;
    const target = { [kind + "Name"]: name };
    const suffix = kind === "role" ? "Role" : "User";
    const release = applied(callOf(`remove_${kind}_fence`, {}, { arn, mode: "revert" }));
    const marker = { key: FENCE_RECOVERY_TAG, value: ACT.slice(0, 12) };
    const tag = (params: Obj) => ev("iam", "Tag" + suffix, params);
    expect(judgeCall(release, [tag({ ...target, tags: [marker] })])).toBe("missing");
    expect(judgeCall(release, [tag({ [kind + "Name"]: "other", tags: [marker] })])).toBe("deviation");
    expect(judgeCall(release, [tag({ ...target, tags: [{ ...marker, value: "other" }] })])).toBe("deviation");
    const cleanup = applied(callOf(`untag_${kind}`, { Key: FENCE_TAG }, { arn, mode: "revert" }));
    const untag = (...tagKeys: string[]) => ev("iam", "Untag" + suffix, { ...target, tagKeys });
    expect(judgeCall(cleanup, [untag(FENCE_TAG, FENCE_RECOVERY_TAG)])).toBe("confirmed");
    expect(judgeCall(cleanup, [untag(FENCE_TAG, "other")])).toBe("deviation");
  });

  it("confirms the planned write, ignoring read-only and dry-run events", () => {
    const read = ev("iam", "GetRole", { roleName: "ci-deployer" }, { readOnly: true });
    const dry = ev(
      "iam",
      "AttachRolePolicy",
      { policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" },
      {
        errorCode: DRY_RUN_CODE,
      },
    );
    expect(judgeCall(attach, [read, dry, write])).toBe("confirmed");
    expect(judgeCall(attach, [read, dry])).toBe("missing");
  });

  // `confirmed` needs a write (principle 7). The hands' `already` that wrote nothing is its own verdict,
  // `no_write`; an `unknown` with nothing found is not proven; a lost-answer `already` that did land shows its write
  // and is confirmed by it.
  it("never confirms a call that shows no write", () => {
    const read = ev("iam", "GetRole", { roleName: "ci-deployer" }, { readOnly: true });
    expect(judgeCall(applied({ ...attach.call, outcome: "already" }), [read])).toBe("no_write");
    expect(judgeCall(applied({ ...attach.call, outcome: "unknown" }), [read])).toBe("missing");
    expect(judgeCall(applied({ ...attach.call, outcome: "already" }), [write])).toBe("confirmed");
    expect(judgeCall(applied({ ...attach.call, outcome: "unknown" }), [write])).toBe("confirmed");
  });

  it("calls anything off the plan a deviation", () => {
    const cases: [string, TrailEvent][] = [
      ["another API", ev("iam", "PutRolePolicy", { roleName: "ci-deployer", policyName: "x" })],
      ["another policy", ev("iam", "AttachRolePolicy", { roleName: "ci-deployer", policyArn: `${DENY_ALL}2` })],
      ["an error", ev("iam", "AttachRolePolicy", { policyArn: DENY_ALL }, { errorCode: "AccessDenied" })],
      [
        "another source identity",
        ev(
          "iam",
          "AttachRolePolicy",
          { policyArn: DENY_ALL },
          {
            userIdentity: { sessionContext: { sourceIdentity: "wd-defend-ffff" } },
          },
        ),
      ],
      ["an unreadable record", { ...write, cloudTrailEvent: '{"a":1,"a":2}' }],
    ];
    for (const [why, e] of cases) expect(judgeCall(attach, [write, e]), why).toBe("deviation");
    expect(judgeCall(applied({ ...attach.call, outcome: "already" }), [cases[0]?.[1] as TrailEvent])).toBe("deviation");
  });

  it("a step that answered an error may show that error, and nothing off the plan", () => {
    const failed = applied({ ...attach.call, outcome: "LimitExceeded" }, undefined, "step_failed");
    const refused = ev("iam", "AttachRolePolicy", { policyArn: DENY_ALL }, { errorCode: "LimitExceeded" });
    expect(judgeCall(failed, [refused])).toBe("no_write");
    expect(judgeCall(failed, [refused, ev("iam", "DetachRolePolicy", { policyArn: DENY_ALL })])).toBe("deviation");
  });

  it("a hold-tag retry on the key is not a deviation", () => {
    const id = "AKIAEXAMPLEEXAMPLE01";
    const key = applied(callOf("deactivate_access_key", { AccessKeyId: id, Status: "Inactive" }));
    const p = { userName: "ci", accessKeyId: id, status: "Inactive" };
    const denied = ev("iam", "UpdateAccessKey", p, { errorCode: "AccessDenied" });
    const done = ev("iam", "UpdateAccessKey", p);
    expect(judgeCall(key, [denied, done])).toBe("confirmed");
    expect(judgeCall(key, [denied])).toBe("missing");
    // CloudTrail may leave a denied call's parameters out.
    const bare = ev("iam", "UpdateAccessKey", p, { errorCode: "AccessDenied", requestParameters: null });
    expect(judgeCall(key, [bare, done])).toBe("confirmed");
    // A write that landed on Active, another error and another identity stay deviations.
    const on = ev("iam", "UpdateAccessKey", { ...p, status: "Active" });
    expect(judgeCall(key, [denied, on])).toBe("deviation");
    expect(judgeCall(key, [done, ev("iam", "UpdateAccessKey", p, { errorCode: "NoSuchEntity" })])).toBe("deviation");
    const other = { userIdentity: { sessionContext: { sourceIdentity: "wd-defend-ffff" } } };
    expect(judgeCall(key, [done, ev("iam", "UpdateAccessKey", p, { errorCode: "AccessDenied", ...other })])).toBe(
      "deviation",
    );
    // The way back on has no such retry.
    const back = applied(callOf("reactivate_access_key", { AccessKeyId: id }));
    expect(judgeCall(back, [denied])).toBe("deviation");
  });

  it("checks each residual exactly: key and status, boundary from the recorded prior, tags with act12", () => {
    const key = applied(callOf("deactivate_access_key", { AccessKeyId: "AKIAEXAMPLEEXAMPLE01", Status: "Inactive" }));
    const upd = (status: string, id = "AKIAEXAMPLEEXAMPLE01") =>
      ev("iam", "UpdateAccessKey", { userName: "ci", accessKeyId: id, status });
    expect(judgeCall(key, [upd("Inactive")])).toBe("confirmed");
    expect(judgeCall(key, [upd("Active")])).toBe("deviation");
    expect(judgeCall(key, [upd("Inactive", "AKIAEXAMPLEEXAMPLE09")])).toBe("deviation");

    const dev = `arn:aws:iam::${ACCOUNT}:policy/dev-boundary`;
    const restore = applied(callOf("restore_role_permissions_boundary", {}), { PermissionsBoundary: dev });
    expect(judgeCall(restore, [ev("iam", "PutRolePermissionsBoundary", { permissionsBoundary: dev })])).toBe(
      "confirmed",
    );
    expect(judgeCall(restore, [ev("iam", "PutRolePermissionsBoundary", { permissionsBoundary: DENY_ALL })])).toBe(
      "deviation",
    );
    expect(judgeCall(restore, [ev("iam", "DeleteRolePermissionsBoundary", { roleName: "ci-deployer" })])).toBe(
      "deviation",
    );

    const tag = applied(callOf("tag_role", { Key: "wardensec-held", Value: "@act12" }));
    const tagged = (value: string, key = "wardensec-held") =>
      ev("iam", "TagRole", { roleName: "ci-deployer", tags: [{ key, value }] });
    expect(judgeCall(tag, [tagged(ACT12)])).toBe("confirmed");
    expect(judgeCall(tag, [tagged("ffffffffffff")])).toBe("deviation");
    expect(judgeCall(tag, [tagged(ACT12, "owner")])).toBe("deviation");
  });

  it("interfaces: only groupSet, to the isolation group forward and to the recorded groups back", () => {
    const prior = { IsolationGroupId: ISO, Enis: [{ NetworkInterfaceId: ENI, Groups: [WEB] }] };
    const opts = { arn: INSTANCE_ARN, region: "eu-west-1" };
    const iso = applied(
      callOf("isolate_enis", { Isolation: "wardensec:isolation=vpc-0123abcd", MaxEnis: 16 }, opts),
      prior,
    );
    const swap = (groups: string[], more: Obj = {}) =>
      ev("ec2", "ModifyNetworkInterfaceAttribute", {
        networkInterfaceId: ENI,
        groupSet: { items: groups.map((groupId) => ({ groupId })) },
        ...more,
      });
    const tagEni = ev("ec2", "CreateTags", {
      resourcesSet: { items: [{ resourceId: ENI }] },
      tagSet: { items: [{ key: "wardensec:isolated", value: ACT12 }] },
    });
    expect(judgeCall(iso, [tagEni, swap([ISO])])).toBe("confirmed");
    expect(judgeCall(iso, [swap([ISO, WEB])])).toBe("deviation");
    expect(judgeCall(iso, [swap([ISO], { sourceDestCheck: { value: false } })])).toBe("deviation");
    expect(
      judgeCall(iso, [
        { ...swap([ISO]), cloudTrailEvent: swap([ISO]).cloudTrailEvent.replace(ENI, "eni-0ffffffffffffffff") },
      ]),
    ).toBe("deviation");
    const back = applied(callOf("restore_eni_groups", { Key: "wardensec:isolated" }, opts), prior);
    expect(judgeCall(back, [swap([WEB])])).toBe("confirmed");
    expect(judgeCall(back, [swap([ISO])])).toBe("deviation");
  });

  it("interfaces: a restore without a deleted group is held to the list its own intent recorded", () => {
    const LEGACY = "sg-0cccccccccccccccc";
    const opts = { arn: INSTANCE_ARN, region: "eu-west-1", mode: "revert" };
    const prior = {
      IsolationGroupId: ISO,
      Enis: [{ NetworkInterfaceId: ENI, Groups: [WEB] }],
      MissingGroups: [LEGACY],
    };
    const back = applied(callOf("restore_eni_groups", { Key: "wardensec:isolated" }, opts), prior);
    const swap = (groups: string[]) =>
      ev("ec2", "ModifyNetworkInterfaceAttribute", {
        networkInterfaceId: ENI,
        groupSet: { items: groups.map((groupId) => ({ groupId })) },
      });
    expect(judgeCall(back, [swap([WEB])])).toBe("confirmed");
    expect(judgeCall(back, [swap([WEB, LEGACY])])).toBe("deviation");
  });

  it("an interface move shows one write per interface the intent recorded, or it is not confirmed", () => {
    const ENI2 = "eni-0222222222222222f";
    const ENI3 = "eni-0333333333333333f";
    const prior = {
      IsolationGroupId: ISO,
      Enis: [
        { NetworkInterfaceId: ENI, Groups: [WEB] },
        { NetworkInterfaceId: ENI2, Groups: [WEB] },
        { NetworkInterfaceId: ENI3, Groups: [ISO] },
      ],
    };
    const opts = { arn: INSTANCE_ARN, region: "eu-west-1" };
    const iso = applied(
      callOf("isolate_enis", { Isolation: "wardensec:isolation=vpc-0123abcd", MaxEnis: 16 }, opts),
      prior,
    );
    const swap = (eni: string) =>
      ev("ec2", "ModifyNetworkInterfaceAttribute", {
        networkInterfaceId: eni,
        groupSet: { items: [{ groupId: ISO }] },
      });
    expect(judgeCall(iso, [swap(ENI)])).toBe("missing");
    expect(judgeCall(iso, [swap(ENI), swap(ENI)])).toBe("missing");
    // The third was already in the isolation group alone: there is nothing to move.
    expect(judgeCall(iso, [swap(ENI), swap(ENI2)])).toBe("confirmed");
    expect(judgeCall(applied({ ...iso.call, outcome: "already" }, prior), [swap(ENI)])).toBe("missing");
  });

  it("metadata: only httpEndpoint, off forward and on back", () => {
    const opts = { arn: INSTANCE_ARN, region: "eu-west-1" };
    const off = applied(callOf("disable_metadata", { HttpEndpoint: "disabled" }, opts), { HttpEndpoint: "enabled" });
    const mod = (p: Obj) => ev("ec2", "ModifyInstanceMetadataOptions", { ModifyInstanceMetadataOptionsRequest: p });
    expect(judgeCall(off, [mod({ InstanceId: "i-0123456789abcdef0", HttpEndpoint: "disabled" })])).toBe("confirmed");
    expect(
      judgeCall(off, [mod({ InstanceId: "i-0123456789abcdef0", HttpEndpoint: "disabled", HttpTokens: "optional" })]),
    ).toBe("deviation");
    const on = applied(callOf("restore_metadata", {}, opts), { HttpEndpoint: "enabled" });
    expect(judgeCall(on, [mod({ InstanceId: "i-0123456789abcdef0", HttpEndpoint: "enabled" })])).toBe("confirmed");
  });

  it("standby: confirms only the exact bound Auto Scaling group and single signed instance id", () => {
    const asgArn = `arn:aws:autoscaling:eu-west-1:${ACCOUNT}:autoScalingGroup:11111111-1111-1111-1111-111111111111:autoScalingGroupName/web-asg`;
    const hostId = "i-0123456789abcdef0";
    const otherId = "i-0fedcba9876543210";
    const prior = { AutoScalingGroupName: "web-asg", LifecycleState: "InService", InstanceId: hostId };
    const enter = applied(callOf("enter_standby", {}, { arn: asgArn, region: "eu-west-1" }), prior);
    const exit = applied(callOf("exit_standby", {}, { arn: asgArn, region: "eu-west-1", mode: "revert" }), prior);
    const asgEv = (name: "EnterStandby" | "ExitStandby", params: Obj) => ev("autoscaling", name, params);

    expect(
      judgeCall(enter, [
        asgEv("EnterStandby", {
          autoScalingGroupName: "web-asg",
          instanceIds: [hostId],
          shouldDecrementDesiredCapacity: true,
        }),
      ]),
    ).toBe("confirmed");
    expect(judgeCall(exit, [asgEv("ExitStandby", { autoScalingGroupName: "web-asg", instanceIds: [hostId] })])).toBe(
      "confirmed",
    );

    for (const [why, params] of [
      ["wrong group", { autoScalingGroupName: "other-asg", instanceIds: [hostId] }],
      ["extra instance", { autoScalingGroupName: "web-asg", instanceIds: [hostId, otherId] }],
      ["wrong instance", { autoScalingGroupName: "web-asg", instanceIds: [otherId] }],
      ["missing instanceIds", { autoScalingGroupName: "web-asg" }],
      ["empty instanceIds", { autoScalingGroupName: "web-asg", instanceIds: [] }],
    ] as const) {
      expect(judgeCall(enter, [asgEv("EnterStandby", params)]), `enter: ${why}`).toBe("deviation");
      expect(judgeCall(exit, [asgEv("ExitStandby", params)]), `exit: ${why}`).toBe("deviation");
    }
    // Without a signed instance identity on an ASG-ARN step, standby fails closed.
    const noInstance = applied(callOf("enter_standby", {}, { arn: asgArn, region: "eu-west-1" }), {
      AutoScalingGroupName: "web-asg",
      LifecycleState: "InService",
    });
    expect(
      judgeCall(noInstance, [asgEv("EnterStandby", { autoScalingGroupName: "web-asg", instanceIds: [hostId] })]),
    ).toBe("deviation");

    // When recorded_prior omits InstanceId, pendingCalls extracts target_instance from the accepted act body.
    const at = new Date(ACT_START).toISOString();
    const standbyCall = callOf("enter_standby", {}, { arn: asgArn, region: "eu-west-1" });
    const [fromAccepted] = pendingCalls([
      {
        kind: "accepted",
        act_hash: ACT,
        at,
        request: { body: { plan: { items: [{ target: { instance_id: hostId } }] } } },
      },
      {
        kind: "intent",
        act_hash: ACT,
        at,
        call: { ...standbyCall, recorded_prior: { AutoScalingGroupName: "web-asg", LifecycleState: "InService" } },
      },
      { kind: "applied", act_hash: ACT, at, call: { ...standbyCall, outcome: "ok" } },
    ] as never);
    expect(fromAccepted?.c.target_instance).toBe(hostId);
    if (fromAccepted === undefined) throw new Error("pending call missing");
    expect(
      judgeCall(fromAccepted.c, [asgEv("EnterStandby", { autoScalingGroupName: "web-asg", instanceIds: [hostId] })]),
    ).toBe("confirmed");
    expect(
      judgeCall(fromAccepted.c, [asgEv("EnterStandby", { autoScalingGroupName: "web-asg", instanceIds: [otherId] })]),
    ).toBe("deviation");
  });

  it("a dry-run key: every write must be a dry run, or it is an unledgered write", () => {
    const dry = applied(callOf("isolate_enis", {}, { arn: INSTANCE_ARN, region: "eu-west-1", mode: "dryrun" }));
    const swap = ev("ec2", "ModifyNetworkInterfaceAttribute", { networkInterfaceId: ENI, groupSet: { items: [] } });
    const dryRun = ev(
      "ec2",
      "ModifyNetworkInterfaceAttribute",
      { networkInterfaceId: ENI },
      { errorCode: DRY_RUN_CODE },
    );
    expect(judgeCall(dry, [dryRun])).toBe("no_write");
    expect(judgeCall(dry, [dryRun, swap])).toBe("unledgered_write");
    // A drill changes nothing, whatever its key's mode says.
    const drilled = { ...applied(callOf("isolate_enis", {}, { arn: INSTANCE_ARN, region: "eu-west-1" })), drill: true };
    expect(judgeCall(drilled, [swap])).toBe("unledgered_write");
  });
});

describe("the sweep step", () => {
  // The fixture's key expires at 12:15, a quarter hour after the act: the first lookup waits for CloudTrail's delivery.
  const DUE = Date.parse("2026-10-19T12:15:00Z") + DELIVERY_MS;
  const stub: Hand = {
    prior: () => Promise.resolve(undefined),
    call: () => Promise.resolve({ outcome: "ok" }),
    observe: () => Promise.resolve("effect"),
    inverse: () => null,
    readBack: () => Promise.resolve(true),
  };

  async function setup() {
    const forward = [
      {
        i: 0,
        op: "attach_role_policy",
        account: ACCOUNT,
        region: "global",
        resource_arn: ROLE_ARN,
        params: { PolicyArn: DENY_ALL },
      },
    ];
    const L = await actLedger(forward, () => stub, { inverse_rule: "detach_denyall", session: session() });
    const ledger = await L.open();
    await executeAccepted({ ledger, hands: L.hands, now: L.clock.now, mayStartEffect: () => true }, L.accepted);
    const done = (L.entries().find((e) => e.kind === "applied") as Obj).call as Obj;
    const key = String((done.session as Obj).access_key_id);
    const identity = `wd-defend-${L.act_hash.slice(0, 32)}`;
    const good: TrailEvent = {
      ...ev(
        "iam",
        "AttachRolePolicy",
        { roleName: "ci-deployer", policyArn: DENY_ALL },
        {
          userIdentity: { sessionContext: { sourceIdentity: identity } },
        },
      ),
      accessKeyId: key,
    };
    const lookups: { access_key_id: string; region: string }[] = [];
    let answer: TrailRead = { outcome: "read", events: [] };
    const reverts: string[] = [];
    const ctx = async () => ({
      ledger: await L.open(),
      now: L.clock.now,
      iam_region: "us-east-1",
      lookup: (q: { access_key_id: string; region: string }) => {
        lookups.push(q);
        return Promise.resolve(answer);
      },
      revert: (h: string) => {
        reverts.push(h);
        return Promise.resolve();
      },
    });
    const set = (a: TrailRead) => {
      answer = a;
    };
    return { L, key, good, lookups, reverts, ctx, set };
  }

  // The first lookup waits for the key's expiry plus CloudTrail's delivery bound, not only fifteen
  // minutes after the outcome, so no event the key could still make is missed.
  it("waits for the key to expire and CloudTrail to deliver, then confirms by the call's own key in the IAM region", async () => {
    const s = await setup();
    expect(DUE).toBeGreaterThan(ACT_START + CONFIRM_AFTER_MS);
    s.L.clock.set(DUE - 1);
    expect((await confirm(await s.ctx(), s.L.entries() as never)).looked_up).toBe(0);
    s.L.clock.set(DUE);
    s.set({ outcome: "read", events: [s.good] });
    const r = await confirm(await s.ctx(), s.L.entries() as never);
    expect(r).toMatchObject({ looked_up: 1, confirmed: 1, deviation: 0 });
    expect(s.lookups).toEqual([expect.objectContaining({ access_key_id: s.key, region: "us-east-1" })]);
    expect(s.L.kinds().at(-1)).toBe("confirmed:attach_role_policy");
    expect((await confirm(await s.ctx(), s.L.entries() as never)).looked_up).toBe(0);
  });

  it("a throttled lookup only delays; nothing found by 60 minutes is unconfirmed once, and a later find confirms", async () => {
    const s = await setup();
    s.L.clock.set(DUE);
    expect(await confirm(await s.ctx(), s.L.entries() as never)).toMatchObject({ looked_up: 1, unconfirmed: 0 });
    expect(s.L.kinds().at(-1)).toBe("read_back_ok:attach_role_policy");
    s.L.clock.set(ACT_START + UNCONFIRMED_AFTER_MS);
    s.set({ outcome: "throttled" });
    expect(await confirm(await s.ctx(), s.L.entries() as never)).toMatchObject({ delayed: 1, unconfirmed: 0 });
    s.set({ outcome: "read", events: [] });
    const r = await confirm(await s.ctx(), s.L.entries() as never);
    expect(r).toMatchObject({ unconfirmed: 1, findings: [{ code: "DEFEND_UNCONFIRMED" }] });
    expect((await confirm(await s.ctx(), s.L.entries() as never)).unconfirmed).toBe(0);
    s.set({ outcome: "read", events: [s.good] });
    expect((await confirm(await s.ctx(), s.L.entries() as never)).confirmed).toBe(1);
    expect(s.L.kinds().slice(-2)).toEqual(["unconfirmed:attach_role_policy", "confirmed:attach_role_policy"]);
  });

  it("a warm process looks a key up at most once per 15 minutes, and not at all after 24 hours", async () => {
    const s = await setup();
    const attempts = new Map<string, number>();
    s.L.clock.set(DUE);
    expect((await confirm({ ...(await s.ctx()), attempts }, s.L.entries() as never)).looked_up).toBe(1);
    s.L.clock.advance(CONFIRM_AFTER_MS - 1);
    expect((await confirm({ ...(await s.ctx()), attempts }, s.L.entries() as never)).looked_up).toBe(0);
    s.L.clock.advance(1);
    expect((await confirm({ ...(await s.ctx()), attempts }, s.L.entries() as never)).looked_up).toBe(1);
    s.L.clock.set(ACT_START + 24 * 3_600_000 + 60_000);
    expect((await confirm(await s.ctx(), s.L.entries() as never)).looked_up).toBe(0);
  });

  it("a deviation is recorded, reverts the act at once and pauses Defend", async () => {
    const s = await setup();
    s.L.clock.set(DUE);
    const extra = {
      ...s.good,
      eventName: "PutRolePolicy",
      cloudTrailEvent: s.good.cloudTrailEvent.replace("AttachRolePolicy", "PutRolePolicy"),
    };
    s.set({ outcome: "read", events: [s.good, extra] });
    const r = await confirm(await s.ctx(), s.L.entries() as never);
    expect(r).toMatchObject({ deviation: 1, findings: [{ code: "DEFEND_DEVIATION", act_hash: s.L.act_hash }] });
    expect(s.reverts).toEqual([s.L.act_hash]);
    expect(s.L.kinds().slice(-2)).toEqual(["deviation:attach_role_policy", "paused"]);
    expect((await s.L.open()).state.paused).toEqual({ by: "deviation" });
    expect((await confirm(await s.ctx(), s.L.entries() as never)).looked_up).toBe(0);
  });

  it("a key change denied once while its hold tag settles stays off, and Defend is not paused", async () => {
    const id = "AKIAEXAMPLEEXAMPLE01";
    const arn = `arn:aws:iam::${ACCOUNT}:user/ci`;
    const fake = new FakeAws({ account: ACCOUNT, authorise: () => "allow" });
    const user = fake.addUser("ci", { keys: { [id]: "Active" } });
    const api = iamClient({
      region: fake.region,
      credentials: fake.credentialsFor({ name: "act", principal: ROLE_ARN }),
      transport: fake.transport,
    });
    const tried: (string | null)[] = [];
    const lagging = {
      ...api,
      updateAccessKey: (...a: Parameters<typeof api.updateAccessKey>) => {
        tried.push(tried.length === 0 ? "AccessDenied" : null);
        return tried.length === 1
          ? Promise.reject(new AwsError("iam", "UpdateAccessKey", "denied", 403, "AccessDenied", null))
          : api.updateAccessKey(...a);
      },
    };
    const bound = { account: ACCOUNT, region: "global", resource_arn: arn };
    const L = await actLedger(
      [
        { i: 0, op: "tag_user", ...bound, params: { Key: "wardensec-key-held", Value: ACT12_MARK } },
        { i: 1, op: "deactivate_access_key", ...bound, params: { AccessKeyId: id, Status: "Inactive" } },
      ],
      (clock) => iamHand({ reader: api, writer: () => lagging, ...clock }),
      { inverse_rule: "reactivate_if_ours", session: session() },
    );
    const rctx = {
      ledger: await L.open(),
      hands: L.hands,
      now: L.clock.now,
      mayStartEffect: () => true,
      renewalPending: () => Promise.resolve(false),
      foreignWrites: () => Promise.resolve("none" as const),
    };
    await executeAccepted(rctx, L.accepted);
    expect([tried, user.keys.get(id)]).toEqual([["AccessDenied", null], "Inactive"]);

    // The trail as the acts' keys left it: the tag, then the key change denied once and done once.
    const identity = `wd-defend-${L.act_hash.slice(0, 32)}`;
    const keyOf = (op: string) => {
      const e = L.entries().find((x) => x.kind === "applied" && (x.call as Obj).op === op);
      return String(((e?.call as Obj | undefined)?.session as Obj | undefined)?.access_key_id);
    };
    const seen = (key: string, name: string, params: Obj, more: Obj = {}): TrailEvent => ({
      ...ev("iam", name, params, { userIdentity: { sessionContext: { sourceIdentity: identity } }, ...more }),
      accessKeyId: key,
    });
    const change = { userName: "ci", accessKeyId: id, status: "Inactive" };
    const events = [
      seen(keyOf("tag_user"), "TagUser", {
        userName: "ci",
        tags: [{ key: "wardensec-key-held", value: L.act_hash.slice(0, 12) }],
      }),
      ...tried.map((errorCode) =>
        seen(keyOf("deactivate_access_key"), "UpdateAccessKey", change, errorCode === null ? {} : { errorCode }),
      ),
    ];
    L.clock.set(DUE + 60_000);
    const entries = L.entries() as never;
    const r = await confirm(
      {
        ledger: rctx.ledger,
        now: L.clock.now,
        iam_region: "us-east-1",
        lookup: () => Promise.resolve({ outcome: "read", events }),
        revert: (h) => revertNow(rctx, entries, h),
      },
      entries,
    );
    expect(r).toMatchObject({ confirmed: 2, deviation: 0 });
    expect(user.keys.get(id)).toBe("Inactive");
    expect((await L.open()).state.paused).toBeNull();
  });

  // Drills are the producers of dry-run sessions, so their keys are looked up too. A drill's key that
  // wrote without DryRunOperation is DEFEND_UNLEDGERED_WRITE, through the sweep, not only through judgeCall.
  it("looks up a drill's dry-run key and calls its real write an unledgered write", async () => {
    const s = await setup();
    const drillKey = "ASIADRILLDRILLDRILL1";
    const call = {
      item: 0,
      step: 2,
      op: "isolate_enis",
      account: ACCOUNT,
      region: "eu-west-1",
      resource_arn: INSTANCE_ARN,
      params: { Isolation: "wardensec:isolation=vpc-0123abcd", MaxEnis: 16 },
      session: { ...session("dryrun"), access_key_id: drillKey },
    };
    const at = new Date(ACT_START).toISOString();
    const drill = [
      { kind: "intent", act_hash: s.L.act_hash, at, drill: true, call },
      { kind: "applied", act_hash: s.L.act_hash, at, drill: true, call: { ...call, outcome: "ok" } },
    ];
    const swap = {
      ...ev("ec2", "ModifyNetworkInterfaceAttribute", {
        networkInterfaceId: ENI,
        groupSet: { items: [{ groupId: ISO }] },
      }),
      accessKeyId: drillKey,
    };
    s.L.clock.set(DUE);
    s.set({ outcome: "read", events: [swap] });
    const r = await confirm(await s.ctx(), [...s.L.entries(), ...drill] as never);
    expect(s.lookups.map((q) => q.access_key_id)).toContain(drillKey);
    expect(r.findings).toContainEqual({ code: "DEFEND_UNLEDGERED_WRITE", act_hash: s.L.act_hash });
  });

  it("a call that rightly wrote nothing is never confirmed, records nothing, and is not looked up after its window", async () => {
    const s = await setup();
    const done = (s.L.entries().find((e) => e.kind === "applied") as Obj).call as Obj;
    const entries = s.L.entries().map((e) =>
      e.kind === "applied" ? { ...e, call: { ...done, outcome: "already" } } : e,
    );
    s.L.clock.set(DUE);
    const before = s.L.kinds().length;
    const r = await confirm(await s.ctx(), entries as never);
    expect(r).toMatchObject({ looked_up: 1, no_write: 1, confirmed: 0, unconfirmed: 0 });
    expect(s.L.kinds()).toHaveLength(before);
    s.L.clock.set(ACT_START + NO_WRITE_WINDOW_MS + 1);
    expect((await confirm(await s.ctx(), entries as never)).looked_up).toBe(0);
  });
});

// (step 8): the confirmations step looks up at most ten calls per sweep, oldest first; the rest wait for the next
// sweep. Each lookup names the act and item whose `confirm` session reads it.
describe("confirmations per sweep", () => {
  it("looks up at most ten due calls, oldest first, and the rest in the next sweep", async () => {
    const T = Date.parse("2026-10-19T12:00:00Z");
    const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
    const entries: Obj[] = [];
    for (let n = 0; n < 12; n++) {
      const call: Obj = {
        item: 0,
        step: 0,
        op: "attach_role_policy",
        region: "global",
        outcome: "ok",
        session: { access_key_id: `ASIAKEY${String(n).padStart(13, "0")}`, mode: "act", expires: at(T + 15 * 60_000) },
      };
      entries.push({ seq: 2 * n, kind: "intent", act_hash: ACT, at: at(T + n * 1000), call });
      entries.push({ seq: 2 * n + 1, kind: "applied", act_hash: ACT, at: at(T + n * 1000), call });
    }
    const asked: { access_key_id: string; act_hash: string; item: number }[] = [];
    const attempts = new Map<string, number>();
    const ctx = {
      ledger: {} as never,
      now: () => T + 31 * 60_000,
      iam_region: "us-east-1",
      lookup: (q: { access_key_id: string; act_hash: string; item: number }) => {
        asked.push(q);
        return Promise.resolve({ outcome: "read" as const, events: [] });
      },
      revert: () => Promise.resolve(),
      attempts,
    };
    expect(CONFIRMS_PER_SWEEP).toBe(10);
    expect((await confirm(ctx, entries as never)).looked_up).toBe(10);
    expect(asked.map((q) => q.access_key_id)).toEqual(
      Array.from({ length: 10 }, (_, n) => `ASIAKEY${String(n).padStart(13, "0")}`),
    );
    expect(asked.every((q) => q.act_hash === ACT && q.item === 0)).toBe(true);
    expect((await confirm(ctx, entries as never)).looked_up).toBe(2);
    expect(asked.slice(10).map((q) => q.access_key_id)).toEqual(["ASIAKEY0000000000010", "ASIAKEY0000000000011"]);
  });
});
