import * as fence from "./actions/fence.js";
import * as actions from "./actions/table.js";
import * as tags from "./tags.js";
// Literal session policies.
//
// The fourth fence on every credential, after the judge, the role policy with tag substitution, and the boundary: one
// literal Allow of the step's one op on the step's one resource, with every condition the action can express. No
// policy variable, no `NotAction`, no account-wide wildcard on a write: the only `*` a write admits is
// `security-group/*` for the isolation group `prepare` creates, whose id is not known before the call, and that create
// is held by its request tag. Reads that IAM cannot scope to a resource (EC2 and Auto Scaling describes, CloudTrail
// lookups) are admitted on `*`, in the one region where the API takes it.
//
// For a revert, what is restored comes from the verifier's own `intent` entry (tags.ts `tags.bindStep`): the recorded
// boundary, groups, username, Kubernetes groups and access policies. A recorded value off its shape refuses the call.
//
// Residuals IAM cannot confine: the key id and status within its one user, the other attributes of the same EC2 APIs,
// and the four block values on its one bucket have no IAM condition key; they are confined to the one user, interface,
// instance or bucket here and checked exactly in CloudTrail (confirm.ts).

import type { Json } from "../authority/kernel/strictjson.js";
import { perimeterPolicyArn } from "./actions/perimeter.js";

type Obj = { readonly [key: string]: Json };

export const DENY_ALL = (account: string, partition = "aws"): string =>
  `arn:${partition}:iam::${account}:policy/wardensec/Wardensec-Defend-DenyAll`;
export const DENY_ALL_BOUNDARY = (account: string, partition = "aws"): string =>
  `arn:${partition}:iam::${account}:policy/wardensec/Wardensec-Defend-DenyAllBoundary`;

/** AWS's plaintext limit for an inline session policy. */
export const MAX_SESSION_POLICY_CHARS = 2048;
/** STS answers `PackedPolicySize` as a percentage of the packed limit; the verifier refuses the session above this. */
export const MAX_PACKED_PERCENT = 90;
export function packedSizeOk(packedPolicySize: number): boolean {
  return Number.isInteger(packedPolicySize) && packedPolicySize >= 0 && packedPolicySize <= MAX_PACKED_PERCENT;
}

export interface SessionPolicy {
  readonly Version: "2012-10-17";
  readonly Statement: readonly Obj[];
}

export type PolicyResult =
  | { readonly ok: true; readonly policy: SessionPolicy }
  | { readonly ok: false; readonly reason: tags.Refusal | "policy_too_large" };

const SG_ID = /^sg-[0-9a-f]{8,17}$/;
const IAM_POLICY = /^arn:aws(-[a-z]+)*:iam::([0-9]{12}|aws):policy\/[A-Za-z0-9_+=,.@/-]{1,512}$/;
export const K8S_NAME = /^[a-z0-9:._@/-]{1,256}$/i;
export const EKS_USERNAME = /^[a-z0-9:._@/+=,-]{1,256}(?:\{\{SessionName(?:Raw)?\}\})?$/i;

function clusterReads(arn: string): Obj[] {
  return [
    allow("Cluster", "eks:DescribeCluster", arn),
    allow("Interfaces", "ec2:DescribeNetworkInterfaces", "*", {
      StringEquals: { "aws:RequestedRegion": arn.split(":")[3] ?? "" },
    }),
  ];
}

class Off extends Error {}
const off = (): never => {
  throw new Off();
};

const allow = (Sid: string, Action: string | string[], Resource: string | string[], Condition?: Obj): Obj => ({
  Sid,
  Effect: "Allow",
  Action,
  Resource,
  ...(Condition === undefined ? {} : { Condition }),
});

function strings(v: Json | undefined, re: RegExp, lo: number, hi: number): string[] {
  if (!Array.isArray(v) || v.length < lo || v.length > hi) return off();
  return v.map((x) => (typeof x === "string" && re.test(x) ? x : off()));
}

/** The statements for one step: one Allow per API of its op, on its one resource, with its conditions. */
function stepStatements(b: tags.Bound): Obj[] {
  const s = b.step as Obj;
  const op = b.op as keyof typeof actions.STEP_OPS;
  const arn = String(s.resource_arn);
  const [, partition = "aws", , regionPart = ""] = arn.split(":");
  const account = String(s.account);
  const act12 = b.act_hash.slice(0, 12);
  // The hold tag key; an op that tags runs only for an action that holds by tag.
  const tagged = b.action.hold.by === "scp_tag" || b.action.hold.by === "reassert_tag";
  const key = tagged && b.action.hold.key !== null ? b.action.hold.key : "";
  if (/tag|isolate_enis|restore_eni_groups/.test(op) && key === "") return off();
  const prior = b.prior ?? {};
  const params = (s.params ?? {}) as Obj;
  const region = { "aws:RequestedRegion": String(s.region) };
  const sg = (id: string) => `arn:${partition}:ec2:${regionPart}:${account}:security-group/${id}`;
  const tagOnly = { "ForAllValues:StringEquals": { "aws:TagKeys": [key] }, Null: { "aws:TagKeys": "false" } };
  const tagSet = { ...tagOnly, StringEquals: { [`aws:RequestTag/${key}`]: act12 } };
  const api = actions.STEP_OPS[op].api as readonly string[];
  const onTarget = (condition?: Obj) => [allow("Step", [...api], arn, condition)];
  const fenceAlias = (alias: string) =>
    `arn:${partition}:lambda:*:${account}:function:${fence.FENCE_WRITER_FUNCTION}:${alias}`;
  switch (op) {
    case "attach_role_policy":
    case "detach_role_policy":
    case "attach_user_policy":
    case "detach_user_policy":
      return onTarget({ ArnEquals: { "iam:PolicyARN": DENY_ALL(account, partition) } });
    case "put_role_permissions_boundary":
    case "put_user_permissions_boundary":
      return onTarget({
        ArnEquals: { "iam:PermissionsBoundary": DENY_ALL_BOUNDARY(account, partition) },
      });
    case "restore_role_permissions_boundary":
    case "restore_user_permissions_boundary": {
      if (!Object.hasOwn(prior, "PermissionsBoundary")) return off();
      const was = prior.PermissionsBoundary;
      const [put, del] = api as [string, string];
      if (was === null) return [allow("Step", del, arn)];
      if (typeof was !== "string" || !IAM_POLICY.test(was)) return off();
      return [allow("Step", put, arn, { ArnEquals: { "iam:PermissionsBoundary": was } })];
    }
    // The block set: the one WAF write, on the one Warden set the step names; the list is checked exactly in
    // CloudTrail against the prior the intent recorded.
    case "isolate_task_rules":
    case "restore_task_rules": {
      const t = actions.taskOf(b.target);
      const n = actions.taskNetwork(params);
      if (
        !t ||
        arn !== t.arn ||
        !n ||
        account !== b.target.account ||
        s.region !== b.target.region ||
        (op === "restore_task_rules" && !actions.sameNetwork(n, prior))
      )
        return off();
      const ids = n.EgressId === null ? [n.IngressId] : [n.IngressId, n.EgressId];
      const condition = { StringEquals: { ...region, [`aws:ResourceTag/${actions.ECS_GROUP_TAG}`]: t.id } };
      const rules = ids.map((id) => `arn:${partition}:ec2:${regionPart}:${account}:security-group-rule/${id}`);
      return [allow("Group", [...api], sg(n.GroupId), condition), allow("Rules", [...api], rules, condition)];
    }
    case "set_listener_policy":
    case "restore_listener_policy": {
      const config = actions.listenerConfig(b.target);
      const undo = op === "restore_listener_policy";
      if (
        !config ||
        arn !== config.arn ||
        s.account !== b.target.account ||
        s.region !== b.target.region ||
        Object.keys(params).length !== 2 ||
        params.Before !== (undo ? config.after : config.before) ||
        params.SslPolicy !== (undo ? config.before : config.after) ||
        (undo && prior.SslPolicy !== config.before)
      )
        return off();
      return onTarget({
        StringEquals: { ...region, [`aws:ResourceTag/${actions.UNMANAGED_LISTENER_TAG}`]: "unmanaged" },
        "ForAllValues:StringEquals": { "elasticloadbalancing:SecurityPolicy": params.SslPolicy },
        Null: { "elasticloadbalancing:SecurityPolicy": "false" },
      });
    }
    case "block_address":
    case "unblock_address":
      return onTarget();
    // The perimeter: only the account's fixed perimeter policy, by its ARN.
    case "attach_perimeter":
    case "detach_perimeter":
      return onTarget({ ArnEquals: { "iam:PolicyARN": perimeterPolicyArn(partition, account) } });
    // The session cutoff invokes the account writer to attach or detach the fixed policy. Its region is the account's IAM region, which this step does not carry; the function exists once per
    // account, so the name and the account are the confinement.
    case "write_role_fence":
    case "write_user_fence":
      return [allow("Step", [...api], fenceAlias(fence.FENCE_WRITER_ALIAS))];
    case "remove_role_fence":
    case "remove_user_fence":
      return [
        allow("Step", [...api], fenceAlias(fence.FENCE_RECOVERY_ALIAS)),
        allow("FenceRecoveryMarker", op === "remove_role_fence" ? "iam:TagRole" : "iam:TagUser", arn, {
          "ForAllValues:StringEquals": { "aws:TagKeys": [fence.FENCE_RECOVERY_TAG] },
          StringEquals: { [`aws:RequestTag/${fence.FENCE_RECOVERY_TAG}`]: act12 },
          Null: { "aws:TagKeys": "false" },
        }),
      ];
    case "tag_role":
    case "tag_user":
    case "tag_access_entry":
      return [
        allow("Step", [...api], arn, tagSet),
        ...(key === fence.FENCE_TAG
          ? [allow("FenceReady", "lambda:InvokeFunction", fenceAlias(fence.FENCE_READY_ALIAS))]
          : []),
      ];
    case "untag_role":
    case "untag_user":
    case "untag_access_entry":
      return onTarget(
        key === fence.FENCE_TAG
          ? { ...tagOnly, "ForAllValues:StringEquals": { "aws:TagKeys": [key, fence.FENCE_RECOVERY_TAG] } }
          : tagOnly,
      );
    case "deactivate_access_key":
    case "reactivate_access_key":
      return onTarget();
    case "block_public_access":
    case "restore_public_access":
      return onTarget({ StringEquals: { "s3:ResourceAccount": account } });
    case "prepare_isolation_group": {
      const vpc = /:vpc\/(vpc-[0-9a-f]{8,17})$/.exec(arn)?.[1] ?? off();
      const iso = "wardensec:isolation";
      if (b.isolation_group !== undefined) {
        const existing = SG_ID.test(b.isolation_group) ? b.isolation_group : off();
        return [
          allow("Seal", "ec2:RevokeSecurityGroupEgress", sg(existing), {
            StringEquals: { ...region, [`aws:ResourceTag/${iso}`]: vpc },
          }),
        ];
      }
      const group = sg("*");
      return [
        allow("CreateVpc", "ec2:CreateSecurityGroup", arn, { StringEquals: region }),
        allow("CreateGroup", "ec2:CreateSecurityGroup", group, {
          StringEquals: { ...region, [`aws:RequestTag/${iso}`]: vpc },
          "ForAllValues:StringEquals": { "aws:TagKeys": [iso] },
        }),
        allow("TagOnCreate", "ec2:CreateTags", group, {
          StringEquals: { ...region, "ec2:CreateAction": "CreateSecurityGroup", [`aws:RequestTag/${iso}`]: vpc },
        }),
        allow("Seal", "ec2:RevokeSecurityGroupEgress", group, {
          StringEquals: { ...region, [`aws:ResourceTag/${iso}`]: vpc },
        }),
      ];
    }
    case "isolate_enis":
    case "restore_eni_groups": {
      if (!/:network-interface\/eni-[0-9a-f]{8,17}$/.test(arn)) return off();
      const tagApi = op === "isolate_enis" ? "ec2:CreateTags" : "ec2:DeleteTags";
      const tagCond = op === "isolate_enis" ? tagSet : tagOnly;
      const tagStmt = allow("Tag", tagApi, arn, {
        ...tagCond,
        StringEquals: { ...((tagCond as Obj).StringEquals as Obj), ...region },
      });
      if (op === "isolate_enis") {
        if (params.Groups !== undefined) return off();
        const vpc = /^wardensec:isolation=(vpc-[0-9a-f]{8,17})$/.exec(String(params.Isolation ?? ""))?.[1] ?? off();
        const iso = typeof b.isolation_group === "string" && SG_ID.test(b.isolation_group) ? b.isolation_group : off();
        return [
          allow("Interface", "ec2:ModifyNetworkInterfaceAttribute", arn, { StringEquals: region }),
          allow("Group", "ec2:ModifyNetworkInterfaceAttribute", sg(iso), {
            StringEquals: { ...region, "aws:ResourceTag/wardensec:isolation": vpc },
          }),
          tagStmt,
        ];
      }
      const groups = strings(prior.Groups, SG_ID, 1, 16);
      return [
        allow("Groups", "ec2:ModifyNetworkInterfaceAttribute", [arn, ...groups.map(sg)], { StringEquals: region }),
        tagStmt,
      ];
    }
    case "disable_metadata":
    case "restore_metadata":
    // AWS Auto Scaling authorises EnterStandby and ExitStandby on the group ARN with no instance-id IAM condition key:
    // approval class follows judge raises, and CloudTrail's single-instance confirmation (trail-confirm.ts) detects a
    // mismatch after the fact, then reverts and pauses.
    case "enter_standby":
    case "exit_standby":
      return onTarget({ StringEquals: region });
    // The hold tag first, then the share change on the one snapshot or image, only while it carries this act's tag.
    // Which accounts the change names has no IAM condition key: CloudTrail checks the list exactly.
    case "tag_instance":
    case "tag_snapshot":
    case "tag_image":
      return [allow("Step", "ec2:CreateTags", arn, { ...tagSet, StringEquals: { ...tagSet.StringEquals, ...region } })];
    case "untag_instance":
    case "untag_snapshot":
    case "untag_image":
      return [allow("Step", "ec2:DeleteTags", arn, { ...tagOnly, StringEquals: region })];
    case "unshare_snapshot":
    case "reshare_snapshot":
    case "unshare_image":
    case "reshare_image":
      return onTarget({ StringEquals: { ...region, [`aws:ResourceTag/${key}`]: act12 } });
    case "suspend_access_entry":
    case "restore_access_entry": {
      const restore = op === "restore_access_entry";
      const user = restore ? prior.Username : `wardensec-suspended:${act12}`;
      if (typeof user !== "string" || !EKS_USERNAME.test(user)) return off();
      const groups = restore ? strings(prior.KubernetesGroups, K8S_NAME, 0, 32) : [];
      const key = "eks:kubernetesGroups";
      return onTarget({
        StringEquals: { "eks:username": user },
        ...(groups.length ? { "ForAllValues:StringEquals": { [key]: groups } } : { Null: { [key]: "true" } }),
      });
    }
    case "disassociate_access_policies": {
      if (params.All === true) {
        const policies = strings(b.disassociate, tags.EKS_POLICY, 0, tags.MAX_EKS_POLICIES);
        return policies.length
          ? [allow("Step", [...api], arn, { StringEquals: { "eks:policyArn": policies } })]
          : [allow("Entry", "eks:DescribeAccessEntry", arn)];
      }
      const policy =
        typeof params.policyArn === "string" && tags.EKS_POLICY.test(params.policyArn) ? params.policyArn : off();
      return onTarget({ StringEquals: { "eks:policyArn": policy } });
    }
    case "associate_access_policies":
      return onTarget({
        StringEquals: { "eks:policyArn": strings(prior.PolicyArns, tags.EKS_POLICY, 1, tags.MAX_EKS_POLICIES) },
      });
    default: {
      // A Kubernetes step: the Kubernetes role only describes its one cluster; admission confines the rest.
      const { cloud, cluster_arn } = b.target;
      if (cloud !== "k8s" || typeof cluster_arn !== "string") return off();
      return clusterReads(cluster_arn);
    }
  }
}

/** Observe: the action's reads, on the target where IAM can scope them, otherwise on `*` in the target's region. */
function observeStatements(b: tags.Bound, install: string): Obj[] {
  const t = b.target;
  const aws = b.action.observe.filter((x) => !x.startsWith("k8s:"));
  if (t.cloud === "k8s") return clusterReads(String(t.cluster_arn));
  // The perimeter reads its one fixed policy's document by that policy's ARN, a quarantine DenyAll's and
  // DenyAllBoundary's by theirs (re-assertion compares them, actions/held-docs.ts).
  const policyReads = aws.filter((x) => /^iam:GetPolicy(Version)?$/.test(x));
  const scoped = aws.filter(
    (x) =>
      !policyReads.includes(x) &&
      (x.startsWith("iam:") ||
        x === "ecs:DescribeTasks" ||
        x.startsWith("s3:") ||
        /^eks:(Describe|ListAssociated)/.test(x)),
  );
  const open = aws.filter((x) => !scoped.includes(x) && !policyReads.includes(x));
  const resource = String(t.arn);
  const out: Obj[] = [];
  if (scoped.length > 0) {
    const r =
      t.type === "eks.access_entry"
        ? [resource, `${resource.split(":access-entry/")[0]}:cluster/${String(t.cluster)}`]
        : resource;
    out.push(allow("Target", scoped, r));
  }
  if (policyReads.length > 0) {
    const [, partition = "aws", , , account = ""] = resource.split(":");
    const fixed = b.action.apply.steps.includes("attach_perimeter")
      ? perimeterPolicyArn(partition, account)
      : b.action.id.endsWith(".fence")
        ? fence.fencePolicyArn(resource, install)
        : [DENY_ALL(account, partition), DENY_ALL_BOUNDARY(account, partition)];
    out.push(allow("Policy", policyReads, fixed));
  }
  if (open.length > 0) {
    const region = String(t.region);
    const condition = region === "global" ? undefined : { StringEquals: { "aws:RequestedRegion": region } };
    out.push(allow("Describe", open, "*", condition));
  }
  return out;
}

/**
 * The literal session policy for one call. A dryrun-mode step gets the same statements as its act: IAM has no DryRun
 * condition key, so neither this policy nor the guard can make a dryrun EC2 write fail. A dryrun credential's EC2
 * writes stay dry only because the hands set DryRun:true, and the confirm step calls any write from a wd-d-* session without
 * errorCode Client.DryRunOperation DEFEND_UNLEDGERED_WRITE (critical).
 */
export function sessionPolicyFor(input: tags.StepInput): PolicyResult {
  const r = tags.bindStep(input);
  if (!r.ok) return r;
  const b = r.bound;
  let Statement: Obj[];
  try {
    if (b.mode === "confirm") Statement = [allow("Confirm", "cloudtrail:LookupEvents", "*")];
    else if (b.mode === "observe") Statement = observeStatements(b, String(input.body.instance_id ?? ""));
    else Statement = stepStatements(b);
  } catch (e) {
    if (e instanceof Off) return { ok: false, reason: b.mode === "revert" ? "intent" : "not_bound" };
    throw e;
  }
  return literal(Statement);
}

/** Size the actual inverse and its tags. An overriding deny makes the STS measurement unusable for writes. */
export function revertProbe(
  ctx: tags.TagContext,
  input: tags.StepInput,
  op: "restore_eni_groups" | "restore_access_entry" | "associate_access_policies",
  prior: Obj,
) {
  const r = tags.bindStep(input);
  if (!r.ok || !r.bound.step || !r.bound.action.apply.inverse.includes(op)) return off();
  const b: tags.Bound = { ...r.bound, op, mode: "revert", prior };
  const t = tags.boundTags(ctx, b);
  const p = literal([...stepStatements(b), { Effect: "Deny", Action: "*", Resource: "*" }]);
  if (!t.ok || !p.ok) throw new RangeError("RevertSessionTooLarge");
  const policy = JSON.stringify(p.policy);
  // Conservative local admission, followed by the provider's actual packing check.
  if (t.session.Tags.reduce((n, x) => n + x.Key.length + x.Value.length, policy.length) > MAX_SESSION_POLICY_CHARS)
    throw new RangeError("RevertSessionTooLarge");
  return { session: t.session, policy };
}

/**
 * The observe policy for a read made while planning, before any body exists (tags.ts `observeTagsFor`): the action's
 * own reads on the target, exactly as an observe call on a signed act would get them.
 */
export function planObservePolicy(action: actions.DefendAction, target: Obj, install: string): PolicyResult {
  try {
    return literal(observeStatements({ action, target } as tags.Bound, install));
  } catch (e) {
    if (e instanceof Off) return { ok: false, reason: "not_bound" };
    throw e;
  }
}

function literal(Statement: Obj[]): PolicyResult {
  const policy: SessionPolicy = { Version: "2012-10-17", Statement };
  const text = JSON.stringify(policy);
  // Literal means literal: a policy variable could only arrive through a value, and is refused with its call.
  if (text.includes("${")) return { ok: false, reason: "not_bound" };
  if (text.length > MAX_SESSION_POLICY_CHARS) return { ok: false, reason: "policy_too_large" };
  return { ok: true, policy };
}
