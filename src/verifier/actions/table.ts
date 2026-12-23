import type { Json } from "../../authority/kernel/strictjson.js";

// The closed action catalogue: the single source for what Defend can do. Each entry names how its target is observed,
// the forward steps in order (one credential per call), the inverse that restores what was recorded at execution, the
// CloudTrail shape that confirms it, its class, its boxes, its caveats, the residual IAM cannot confine, and how the
// target is held. The act-role policy, the hold SCP, the words and the console's options are generated from this table
// or tested against it (src/verifier/actions/catalog.test.ts).
//
// The admission rule: one object per target, a confined direction, an inverse that restores the recorded state, no
// delete, terminate, stop or scale of anything Warden did not create for that action, and a first effecting step
// that stops the target undoing the rest. The catalogue test lists the candidates kept out on purpose.
//
// Also here: the closed enums the ledger, the analytics and the observability contract count by (DefendEntryKind,
// DefendActionId, RefusalCode, ActEnd, Source).

export const ECS_ISOLATE = "aws.ecs.task.isolate";
export const ECS_GROUP_TAG = "wardensec:ecs-task";
export const ECS_TASK =
  /^arn:(aws(?:-[a-z]+)*):ecs:([a-z]{2}(?:-[a-z]+)+-[0-9]):([0-9]{12}):task\/([A-Za-z0-9_-]{1,128})\/([a-f0-9]{32})$/;
export const ECS_NETWORK_READS = [
  "ec2:DescribeNetworkInterfaces",
  "ec2:DescribeSecurityGroups",
  "ec2:DescribeSecurityGroupRules",
] as const;
export const LISTENER_POLICY_ACTION = "aws.elbv2.listener.set_tls_policy";
export const LISTENER_CLIENT_STATEMENT =
  "I tested the listed client profiles against both listener policies, including certificate validation and key exchange.";
export const LISTENER_ARN =
  /^arn:aws(?:-[a-z]+)*:elasticloadbalancing:[a-z0-9-]{1,32}:[0-9]{12}:listener\/(app|net)\/([A-Za-z0-9-]{1,32})\/[0-9a-f]{16}\/[0-9a-f]{16}$/;
export const SSL_POLICY = /^ELBSecurityPolicy-[A-Za-z0-9-]{1,110}$/;
export const TLS_CLIENT = /^TLSv1(?:\.[0-3])?\/[A-Za-z0-9_-]{1,80}$/;
export const UNMANAGED_LISTENER_TAG = "wardensec:tls-policy";
export const LISTENER_DESCRIBE = [
  "elasticloadbalancing:DescribeListeners",
  "elasticloadbalancing:DescribeTags",
  "elasticloadbalancing:DescribeSSLPolicies",
  "elasticloadbalancing:DescribeTargetGroups",
  "elasticloadbalancing:DescribeTargetHealth",
] as const;
export const LISTENER_POLICIES = Object.freeze({
  application: ["ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07", "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"],
  network: ["ELBSecurityPolicy-TLS13-1-3-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"],
});

export type ListenerKind = keyof typeof LISTENER_POLICIES;
export type Obj = { readonly [key: string]: Json };

export function taskOf(t: Obj) {
  const m = typeof t.arn === "string" && ECS_TASK.exec(t.arn);
  if (
    !m ||
    t.type !== "ecs.task" ||
    t.cloud !== "aws" ||
    m[2] !== t.region ||
    m[3] !== t.account ||
    /:task\/warden/i.test(m[0]) ||
    Object.keys(t).length !== 5
  )
    return null;
  const cluster = m[4] as string;
  return { arn: m[0], cluster, id: m[5] as string, prefix: m[0].split(":task/")[0] as string };
}

export const TASK_KEYS = ["GroupId", "InterfaceId", "Address", "IngressId", "FromPort", "ToPort", "EgressId"] as const;
const rule = /^sgr-[0-9a-f]{17}$/;
const ip = /^(?:10|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\./;
export function taskNetwork(value: Json | undefined) {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length !== TASK_KEYS.length)
    return null;
  const { GroupId, InterfaceId, Address, IngressId, FromPort, ToPort, EgressId } = value as Obj;
  if (
    typeof GroupId !== "string" ||
    !/^sg-[0-9a-f]{17}$/.test(GroupId) ||
    typeof InterfaceId !== "string" ||
    !/^eni-[0-9a-f]{17}$/.test(InterfaceId) ||
    typeof Address !== "string" ||
    !ip.test(Address) ||
    Address.split(".").length !== 4 ||
    !Address.split(".").every((x) => /^(0|[1-9][0-9]{0,2})$/.test(x) && Number(x) <= 255) ||
    typeof IngressId !== "string" ||
    !rule.test(IngressId) ||
    (EgressId !== null && (typeof EgressId !== "string" || !rule.test(EgressId) || EgressId === IngressId)) ||
    typeof FromPort !== "number" ||
    !Number.isInteger(FromPort) ||
    FromPort < 1 ||
    typeof ToPort !== "number" ||
    !Number.isInteger(ToPort) ||
    ToPort < FromPort ||
    ToPort > 65535
  )
    return null;
  return { GroupId, InterfaceId, Address, IngressId, FromPort, ToPort, EgressId };
}
export type TaskNetwork = NonNullable<ReturnType<typeof taskNetwork>>;
export function sameNetwork(a: TaskNetwork, b: Json | undefined) {
  const other = taskNetwork(b);
  return other !== null && TASK_KEYS.every((k) => a[k] === other[k]);
}

export function listenerKind(arn: string): ListenerKind | undefined {
  const kind = LISTENER_ARN.exec(arn)?.[1];
  return kind === "app" ? "application" : kind === "net" ? "network" : undefined;
}

export function validListenerPolicy(arn: string, value: string): boolean {
  const kind = listenerKind(arn);
  return kind !== undefined && LISTENER_POLICIES[kind].includes(value);
}

export function listenerConfig(target: Obj) {
  const { arn, tls_before, tls_policy, tls_clients } = target;
  if (
    typeof arn !== "string" ||
    typeof tls_before !== "string" ||
    !SSL_POLICY.test(tls_before) ||
    typeof tls_policy !== "string" ||
    !validListenerPolicy(arn, tls_policy) ||
    tls_before === tls_policy ||
    !Array.isArray(tls_clients) ||
    tls_clients.length === 0 ||
    tls_clients.length > 16 ||
    !tls_clients.every((client): client is string => typeof client === "string" && TLS_CLIENT.test(client)) ||
    new Set(tls_clients).size !== tls_clients.length
  )
    return null;
  return { arn, before: tls_before, after: tls_policy, clients: tls_clients };
}

interface ParentIdentity {
  readonly account: string;
  readonly region: string;
  readonly resource: string;
  readonly leg: string;
  readonly use: string;
  readonly purpose: string;
}

export function parentKey(parent: ParentIdentity): string {
  return JSON.stringify([parent.account, parent.region, parent.resource, parent.leg, parent.use, parent.purpose]);
}

export function listenerFindingKey(arn: string): string {
  const [, , , region = "", account = ""] = arn.split(":");
  return parentKey({
    account,
    region,
    resource: arn,
    leg: "frontend",
    use: "key-establishment",
    purpose: "key-establishment",
  });
}

/** What a plan says the act will not do, or may provoke. Every renderer shows the same sentence for each. */
export const CAVEATS = Object.freeze([
  "existing_connections_persist",
  "other_policies_admit",
  "link_local_unfiltered",
  "workload_sessions_fail",
  "asg_replacement_launched",
  "liveness_may_restart",
  "node_may_be_reclaimed",
  "pods_will_be_rescheduled",
  "kubernetes_access_persists",
  "configmap_auth_enabled",
  "tokens_valid_briefly",
  "derived_sessions_persist",
  "sessions_outlive_box",
  "boundary_resource_policies",
  "iac_reconciler_may_revert",
  "counter_unsupported",
  "cluster_audit_off",
  "role_used_last_hour",
  "quota_near",
  "enforcement_unproven",
  // What the outside accounts already copied or launched from a share is theirs, and stays.
  "copies_persist",
  "listener_policy_client_impact",
] as const);
export type Caveat = (typeof CAVEATS)[number];

// ---- The steps. An op is one call; `api` names every API it may make (a restore makes a Put or, when nothing was
// recorded, the Delete of what Warden itself set). `owned` marks an op whose removal touches only what Warden
// created for the act (its own tag, label, annotation or boundary, or its own isolation group).

export interface StepOpSpec {
  readonly api: readonly string[];
  readonly owned: boolean;
  /** An op that runs only when the target has this fact (an instance in an Auto Scaling group). */
  readonly when?: "in_asg";
  /**
   * An inverse that runs only under a keeper's signed early revert, never at a box's end or on any revert Defend
   * starts itself. Re-sharing a snapshot or an image with outside accounts is one.
   */
  readonly signed_only?: true;
  /**
   * The calls the per-account fence writer makes for this op under its own role: the act role only invokes the writer,
   * so these, not `api`, are what CloudTrail shows as the effect.
   */
  readonly writer?: readonly string[];
}

const op = (api: string[], owned = false, when?: "in_asg"): StepOpSpec =>
  Object.freeze({ api: Object.freeze(api), owned, ...(when === undefined ? {} : { when }) });
const signedOnly = (api: string[]): StepOpSpec =>
  Object.freeze({ api: Object.freeze(api), owned: false, signed_only: true });
const viaWriter = (effect: string, owned = false): StepOpSpec =>
  Object.freeze({ api: Object.freeze(["lambda:InvokeFunction"]), owned, writer: Object.freeze([effect]) });

export const STEP_OPS = Object.freeze({
  // IAM roles and users.
  attach_role_policy: op(["iam:AttachRolePolicy"]),
  detach_role_policy: op(["iam:DetachRolePolicy"], true),
  tag_role: op(["iam:TagRole"]),
  untag_role: op(["iam:UntagRole"], true),
  put_role_permissions_boundary: op(["iam:PutRolePermissionsBoundary"]),
  restore_role_permissions_boundary: op(["iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary"], true),
  attach_user_policy: op(["iam:AttachUserPolicy"]),
  detach_user_policy: op(["iam:DetachUserPolicy"], true),
  tag_user: op(["iam:TagUser"]),
  untag_user: op(["iam:UntagUser"], true),
  put_user_permissions_boundary: op(["iam:PutUserPermissionsBoundary"]),
  restore_user_permissions_boundary: op(["iam:PutUserPermissionsBoundary", "iam:DeleteUserPermissionsBoundary"], true),
  // The block sets: one address added to, or taken out of, one of Warden's two WAF IP sets. The set is Warden's
  // own and stays; the unblock removes only this act's address, and only when no other live act holds it.
  block_address: op(["wafv2:UpdateIPSet"]),
  unblock_address: op(["wafv2:UpdateIPSet"], true),
  // The perimeter: attach and detach the account's fixed Wardensec-Defend-Perimeter, by that ARN only.
  attach_perimeter: op(["iam:AttachRolePolicy"]),
  detach_perimeter: op(["iam:DetachRolePolicy"], true),
  // The act role invokes the writer to attach or detach the fixed deny policy.
  write_role_fence: viaWriter("iam:AttachRolePolicy"),
  remove_role_fence: viaWriter("iam:DetachRolePolicy", true),
  write_user_fence: viaWriter("iam:AttachUserPolicy"),
  remove_user_fence: viaWriter("iam:DetachUserPolicy", true),
  deactivate_access_key: op(["iam:UpdateAccessKey"]),
  reactivate_access_key: op(["iam:UpdateAccessKey"]),
  // EC2 and Auto Scaling. The isolation group is created once per VPC by `prepare` and never deleted.
  prepare_isolation_group: op(["ec2:CreateSecurityGroup", "ec2:RevokeSecurityGroupEgress"], true),
  tag_instance: op(["ec2:CreateTags"]),
  isolate_enis: op(["ec2:CreateTags", "ec2:ModifyNetworkInterfaceAttribute"]),
  disable_metadata: op(["ec2:ModifyInstanceMetadataOptions"]),
  enter_standby: op(["autoscaling:EnterStandby"], false, "in_asg"),
  exit_standby: op(["autoscaling:ExitStandby"], false, "in_asg"),
  restore_eni_groups: op(["ec2:ModifyNetworkInterfaceAttribute", "ec2:DeleteTags"], true),
  restore_metadata: op(["ec2:ModifyInstanceMetadataOptions"]),
  untag_instance: op(["ec2:DeleteTags"], true),
  // S3.
  block_public_access: op(["s3:PutBucketPublicAccessBlock"]),
  restore_public_access: op(["s3:PutBucketPublicAccessBlock"]),
  // EKS access entries.
  tag_access_entry: op(["eks:TagResource"]),
  suspend_access_entry: op(["eks:UpdateAccessEntry"]),
  disassociate_access_policies: op(["eks:DisassociateAccessPolicy"]),
  associate_access_policies: op(["eks:AssociateAccessPolicy"]),
  restore_access_entry: op(["eks:UpdateAccessEntry"]),
  untag_access_entry: op(["eks:UntagResource"], true),
  // Kubernetes. Undo removes only the act's own pod policy after the label is gone.
  ensure_quarantine_policy: op(["k8s:create:networkpolicies"], true),
  label_pod: op(["k8s:patch:pods"]),
  unlabel_pod: op(["k8s:patch:pods", "k8s:delete:networkpolicies"], true),
  cordon_node: op(["k8s:patch:nodes"]),
  restore_node: op(["k8s:patch:nodes"], true),
  suspend_cronjob: op(["k8s:patch:cronjobs"]),
  restore_cronjob: op(["k8s:patch:cronjobs"], true),
  // EBS snapshots and AMIs: the hold tag first, then the outside part of the share removed. The re-share puts back
  // exactly what was removed, and runs only under a signed early revert; the tag is Warden's own.
  tag_snapshot: op(["ec2:CreateTags"]),
  unshare_snapshot: op(["ec2:ModifySnapshotAttribute"]),
  reshare_snapshot: signedOnly(["ec2:ModifySnapshotAttribute"]),
  untag_snapshot: op(["ec2:DeleteTags"], true),
  tag_image: op(["ec2:CreateTags"]),
  unshare_image: op(["ec2:ModifyImageAttribute"]),
  reshare_image: signedOnly(["ec2:ModifyImageAttribute"]),
  isolate_task_rules: op(["ec2:ModifySecurityGroupRules"]),
  restore_task_rules: op(["ec2:ModifySecurityGroupRules"]),
  set_listener_policy: op(["elasticloadbalancing:ModifyListener"]),
  restore_listener_policy: op(["elasticloadbalancing:ModifyListener"]),
  untag_image: op(["ec2:DeleteTags"], true),
} as const satisfies Record<string, StepOpSpec>);

export type StepOp = keyof typeof STEP_OPS;
export const STEP_OP_IDS = Object.freeze(Object.keys(STEP_OPS) as StepOp[]);

// ---- The class: every action starts standard; these frozen facts raise it to critical, never lower it.
export const CLASS_RAISES = Object.freeze([
  "raised_by_settings",
  "crown_jewel_account",
  "not_a_subject",
  "keeper_statement",
  "live_cap",
  "cluster_node",
  "node_may_be_reclaimed",
  "console_signin",
  "multi_key_24h",
  "workload_consumer",
  // The role was used from outside the estate's egress in the last 30 days (a CI runner, a partner), so the perimeter
  // would cut someone off.
  "used_outside_estate",
] as const);
export type ClassRaise = (typeof CLASS_RAISES)[number];
const EVERY_ACT: readonly ClassRaise[] = ["crown_jewel_account", "not_a_subject", "keeper_statement", "live_cap"];

export const RESIDUALS = Object.freeze([
  "key_status_within_user",
  "other_instance_attributes",
  "public_access_values",
  "restored_username_groups",
  "fence_document",
  "ipset_addresses",
  "share_permissions",
  "task_rule_values",
  "other_listener_attributes",
] as const);
export type Residual = (typeof RESIDUALS)[number];

export const INVERSE_RULES = Object.freeze([
  "detach_denyall",
  "restore_recorded_boundary",
  "reactivate_if_ours",
  "restore_recorded_groups",
  "restore_recorded_public_access",
  "restore_recorded_entry",
  "remove_quarantine_label",
  "restore_recorded_schedulable",
  "restore_recorded_suspend",
  "remove_fence",
  "detach_perimeter",
  "unblock_if_unheld",
  "reshare_signed_only",
  "restore_recorded_task_rules",
  "restore_recorded_listener_policy",
] as const);
export type InverseRule = (typeof INVERSE_RULES)[number];

export interface StepPath {
  readonly steps: readonly StepOp[];
  readonly inverse: readonly StepOp[];
  readonly inverse_rule: InverseRule;
}

export interface DefendAction {
  readonly id: string;
  readonly cloud: "aws" | "k8s";
  /** DefendTarget.type for AWS, DefendTarget.kind for Kubernetes. */
  readonly target: string;
  /** The reads that observe the target and record its prior state. */
  readonly observe: readonly string[];
  /** The plan: the default path, and the alternate the planner takes when its fact holds. */
  readonly plan: { readonly alternate_when: "managed_policy_quota" | null };
  readonly apply: StepPath;
  readonly alternate: StepPath | null;
  /** How the effect is confirmed: CloudTrail events by source and name, or the cluster audit log. */
  readonly confirmShape: { readonly via: "cloudtrail" | "k8s_audit"; readonly events: readonly string[] };
  readonly class: { readonly base: "standard"; readonly raises: readonly ClassRaise[] };
  /** Seconds. */
  readonly boxes: { readonly default_s: number; readonly max_s: number };
  readonly caveats: readonly Caveat[];
  readonly residual: Residual | null;
  /**
   * How the target is held against undoing: the hold SCP keyed on a tag, admission on a label or annotation, or
   * (`reassert_tag`) re-assertion alone, keyed on a tag the act still sets and owns. The fences hold this way because
   * the organisation's Hold SCP has no room for another statement under its 5,120-character cap.
   */
  readonly hold: { readonly by: "scp_tag" | "reassert_tag" | "admission" | "none"; readonly key: string | null };
  /**
   * What the box's end does: `revert` runs the inverse; `keeper_task` runs only Warden's own inverses (its tag)
   * and leaves the effect in place, as the keeper task "re-share yourself if it was intended".
   */
  readonly box_end: "revert" | "keeper_task";
}

const H = 3600;

/** The APIs CloudTrail shows for one op: the writer's calls for a fence op, else the op's own. */
export function effectApis(s: StepOp): readonly string[] {
  const spec: StepOpSpec = STEP_OPS[s];
  return spec.writer ?? spec.api;
}

function cloudtrail(...paths: (readonly StepOp[])[]): DefendAction["confirmShape"] {
  const events = new Set<string>();
  for (const p of paths) for (const s of p) for (const a of effectApis(s)) events.add(a);
  return Object.freeze({ via: "cloudtrail", events: Object.freeze([...events]) });
}

function path(steps: StepOp[], inverse: StepOp[], inverse_rule: InverseRule): StepPath {
  return Object.freeze({ steps: Object.freeze(steps), inverse: Object.freeze(inverse), inverse_rule });
}

function principal(kind: "role" | "user"): Pick<DefendAction, "plan" | "apply" | "alternate" | "confirmShape"> {
  const role = kind === "role";
  const apply = role
    ? path(["attach_role_policy"], ["detach_role_policy"], "detach_denyall")
    : path(["attach_user_policy"], ["detach_user_policy"], "detach_denyall");
  const alternate = role
    ? path(
        ["tag_role", "put_role_permissions_boundary"],
        ["restore_role_permissions_boundary", "untag_role"],
        "restore_recorded_boundary",
      )
    : path(
        ["tag_user", "put_user_permissions_boundary"],
        ["restore_user_permissions_boundary", "untag_user"],
        "restore_recorded_boundary",
      );
  return {
    plan: { alternate_when: "managed_policy_quota" },
    apply,
    alternate,
    confirmShape: cloudtrail(apply.steps, alternate.steps),
  };
}

const PRINCIPAL_CAVEATS: readonly Caveat[] = [
  "existing_connections_persist",
  "kubernetes_access_persists",
  "derived_sessions_persist",
  "sessions_outlive_box",
  "boundary_resource_policies",
  "iac_reconciler_may_revert",
  "role_used_last_hour",
  "quota_near",
];

export const DEFEND_ACTIONS = Object.freeze([
  {
    id: "aws.iam.role.quarantine",
    cloud: "aws",
    target: "iam.role",
    // The two policy reads are re-assertion's: the default version of DenyAll and DenyAllBoundary (held-docs.ts).
    observe: [
      "iam:GetRole",
      "iam:ListAttachedRolePolicies",
      "iam:ListRoleTags",
      "eks:ListAccessEntries",
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
    ],
    ...principal("role"),
    class: { base: "standard", raises: [...EVERY_ACT, "workload_consumer"] },
    boxes: { default_s: 1 * H, max_s: 24 * H },
    caveats: PRINCIPAL_CAVEATS,
    residual: null,
    hold: { by: "scp_tag", key: "wardensec-held" },
    box_end: "revert",
  },
  {
    id: "aws.iam.user.quarantine",
    cloud: "aws",
    target: "iam.user",
    observe: [
      "iam:GetUser",
      "iam:GetLoginProfile",
      "iam:ListAttachedUserPolicies",
      "iam:ListAccessKeys",
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
    ],
    ...principal("user"),
    class: { base: "standard", raises: [...EVERY_ACT, "console_signin", "multi_key_24h", "workload_consumer"] },
    boxes: { default_s: 4 * H, max_s: 72 * H },
    caveats: PRINCIPAL_CAVEATS,
    residual: null,
    hold: { by: "scp_tag", key: "wardensec-held" },
    box_end: "revert",
  },
  {
    id: "aws.iam.access_key.deactivate",
    cloud: "aws",
    target: "iam.access_key",
    // GetUser: the hold tag is read on the user before it is set or lifted (hands/iam.ts, under this session).
    observe: ["iam:GetUser", "iam:ListAccessKeys", "iam:GetAccessKeyLastUsed", "iam:ListUserTags"],
    plan: { alternate_when: null },
    apply: path(["tag_user", "deactivate_access_key"], ["reactivate_access_key", "untag_user"], "reactivate_if_ours"),
    alternate: null,
    confirmShape: cloudtrail(["tag_user", "deactivate_access_key"]),
    class: { base: "standard", raises: [...EVERY_ACT, "workload_consumer"] },
    boxes: { default_s: 24 * H, max_s: 72 * H },
    caveats: ["derived_sessions_persist", "iac_reconciler_may_revert"],
    residual: "key_status_within_user",
    hold: { by: "scp_tag", key: "wardensec-key-held" },
    box_end: "revert",
  },
  {
    id: "aws.ec2.instance.isolate",
    cloud: "aws",
    target: "ec2.instance",
    // The isolation group's reads and the group's size are made under this session too (hands/ec2.ts, asg.ts).
    observe: [
      "ec2:DescribeInstances",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeSecurityGroupRules",
      "autoscaling:DescribeAutoScalingInstances",
      "autoscaling:DescribeAutoScalingGroups",
    ],
    plan: { alternate_when: null },
    apply: path(
      ["prepare_isolation_group", "tag_instance", "isolate_enis", "disable_metadata", "enter_standby"],
      ["restore_eni_groups", "restore_metadata", "exit_standby", "untag_instance"],
      "restore_recorded_groups",
    ),
    alternate: null,
    confirmShape: cloudtrail([
      "prepare_isolation_group",
      "tag_instance",
      "isolate_enis",
      "disable_metadata",
      "enter_standby",
    ]),
    class: { base: "standard", raises: [...EVERY_ACT, "cluster_node", "node_may_be_reclaimed"] },
    boxes: { default_s: 1 * H, max_s: 24 * H },
    caveats: [
      "existing_connections_persist",
      "link_local_unfiltered",
      "workload_sessions_fail",
      "asg_replacement_launched",
      "node_may_be_reclaimed",
      "pods_will_be_rescheduled",
      "iac_reconciler_may_revert",
    ],
    residual: "other_instance_attributes",
    hold: { by: "scp_tag", key: "wardensec:isolated" },
    box_end: "revert",
  },
  {
    id: "aws.s3.bucket.block_public",
    cloud: "aws",
    target: "s3.bucket",
    observe: ["s3:GetBucketPublicAccessBlock", "s3:GetBucketPolicyStatus"],
    plan: { alternate_when: null },
    apply: path(["block_public_access"], ["restore_public_access"], "restore_recorded_public_access"),
    alternate: null,
    confirmShape: cloudtrail(["block_public_access"]),
    class: { base: "standard", raises: EVERY_ACT },
    boxes: { default_s: 24 * H, max_s: 72 * H },
    caveats: ["other_policies_admit", "iac_reconciler_may_revert"],
    residual: "public_access_values",
    hold: { by: "none", key: null },
    box_end: "revert",
  },
  {
    id: "aws.eks.access_entry.suspend",
    cloud: "aws",
    target: "eks.access_entry",
    observe: ["eks:DescribeAccessEntry", "eks:ListAssociatedAccessPolicies", "eks:DescribeCluster"],
    plan: { alternate_when: null },
    apply: path(
      ["tag_access_entry", "suspend_access_entry", "disassociate_access_policies"],
      ["associate_access_policies", "restore_access_entry", "untag_access_entry"],
      "restore_recorded_entry",
    ),
    alternate: null,
    confirmShape: cloudtrail(["tag_access_entry", "suspend_access_entry", "disassociate_access_policies"]),
    class: { base: "standard", raises: EVERY_ACT },
    boxes: { default_s: 1 * H, max_s: 24 * H },
    caveats: ["tokens_valid_briefly", "configmap_auth_enabled", "iac_reconciler_may_revert"],
    residual: "restored_username_groups",
    hold: { by: "scp_tag", key: "wardensec:suspended" },
    box_end: "revert",
  },
  {
    id: "k8s.pod.isolate",
    cloud: "k8s",
    target: "Pod",
    observe: ["k8s:get:pods", "k8s:get:networkpolicies"],
    plan: { alternate_when: null },
    apply: path(["ensure_quarantine_policy", "label_pod"], ["unlabel_pod"], "remove_quarantine_label"),
    alternate: null,
    confirmShape: { via: "k8s_audit", events: ["k8s:patch:pods"] },
    class: { base: "standard", raises: EVERY_ACT },
    boxes: { default_s: 1 * H, max_s: 24 * H },
    caveats: [
      "existing_connections_persist",
      "liveness_may_restart",
      "enforcement_unproven",
      "cluster_audit_off",
      "iac_reconciler_may_revert",
    ],
    residual: null,
    hold: { by: "admission", key: "wardensec.ai/quarantine" },
    box_end: "revert",
  },
  {
    id: "k8s.node.cordon",
    cloud: "k8s",
    target: "Node",
    observe: ["k8s:get:nodes"],
    plan: { alternate_when: null },
    apply: path(["cordon_node"], ["restore_node"], "restore_recorded_schedulable"),
    alternate: null,
    confirmShape: { via: "k8s_audit", events: ["k8s:patch:nodes"] },
    class: { base: "standard", raises: EVERY_ACT },
    boxes: { default_s: 24 * H, max_s: 72 * H },
    caveats: ["cluster_audit_off", "iac_reconciler_may_revert"],
    residual: null,
    hold: { by: "admission", key: "wardensec.ai/cordon" },
    box_end: "revert",
  },
  {
    id: "k8s.cronjob.suspend",
    cloud: "k8s",
    target: "CronJob",
    observe: ["k8s:get:cronjobs"],
    plan: { alternate_when: null },
    apply: path(["suspend_cronjob"], ["restore_cronjob"], "restore_recorded_suspend"),
    alternate: null,
    confirmShape: { via: "k8s_audit", events: ["k8s:patch:cronjobs"] },
    class: { base: "standard", raises: EVERY_ACT },
    boxes: { default_s: 24 * H, max_s: 72 * H },
    caveats: ["cluster_audit_off", "iac_reconciler_may_revert"],
    residual: null,
    hold: { by: "admission", key: "wardensec.ai/suspend" },
    box_end: "revert",
  },
  // The account writer attaches the static deny policy. The box is the longest session plus five minutes
  // (actions/fence.ts fenceBoxSeconds), at least an hour. The inverse verifies policy removal before lifting the tag.
  {
    id: "aws.iam.role.fence",
    cloud: "aws",
    target: "iam.role",
    observe: [
      "iam:GetRole",
      "iam:ListRoleTags",
      "iam:ListAttachedRolePolicies",
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
    ],
    plan: { alternate_when: null },
    apply: path(["tag_role", "write_role_fence"], ["untag_role", "remove_role_fence"], "remove_fence"),
    alternate: null,
    confirmShape: cloudtrail(["tag_role", "write_role_fence"]),
    class: { base: "standard", raises: [...EVERY_ACT, "workload_consumer"] },
    boxes: { default_s: 1 * H, max_s: 72 * H },
    caveats: [
      "kubernetes_access_persists",
      "workload_sessions_fail",
      "sessions_outlive_box",
      "iac_reconciler_may_revert",
    ],
    residual: "fence_document",
    hold: { by: "reassert_tag", key: "wardensec-fenced" },
    box_end: "revert",
  },
  {
    id: "aws.iam.user.fence",
    cloud: "aws",
    target: "iam.user",
    observe: [
      "iam:GetUser",
      "iam:ListUserTags",
      "iam:ListAttachedUserPolicies",
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
    ],
    plan: { alternate_when: null },
    apply: path(["tag_user", "write_user_fence"], ["untag_user", "remove_user_fence"], "remove_fence"),
    alternate: null,
    confirmShape: cloudtrail(["tag_user", "write_user_fence"]),
    class: { base: "standard", raises: [...EVERY_ACT, "console_signin", "workload_consumer"] },
    boxes: { default_s: 36 * H, max_s: 72 * H },
    caveats: [
      "kubernetes_access_persists",
      "workload_sessions_fail",
      "sessions_outlive_box",
      "iac_reconciler_may_revert",
    ],
    residual: "fence_document",
    hold: { by: "reassert_tag", key: "wardensec-fenced" },
    box_end: "revert",
  },
  // The perimeter. Standard, so it can run in the now tranche, unless the role was used from outside the estate in the
  // last 30 days. Its content is the deploy role's; the attachment is also held by the Hold SCP's HoldPolicies
  // (Wardensec-Defend-* by ARN), the tag by re-assertion.
  {
    id: "aws.iam.role.perimeter",
    cloud: "aws",
    target: "iam.role",
    observe: [
      "iam:GetRole",
      "iam:ListRoleTags",
      "iam:ListAttachedRolePolicies",
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
    ],
    plan: { alternate_when: null },
    apply: path(["tag_role", "attach_perimeter"], ["detach_perimeter", "untag_role"], "detach_perimeter"),
    alternate: null,
    confirmShape: cloudtrail(["tag_role", "attach_perimeter"]),
    class: { base: "standard", raises: [...EVERY_ACT, "used_outside_estate"] },
    boxes: { default_s: 24 * H, max_s: 72 * H },
    caveats: ["kubernetes_access_persists", "iac_reconciler_may_revert", "quota_near"],
    residual: null,
    hold: { by: "reassert_tag", key: "wardensec-perimeter" },
    box_end: "revert",
  },
  // The block set, opt-in (`defend.settings.block_sets`), behind the address guards (actions/ipset.ts). It stops the
  // address reaching a web app whose web ACL references the set, not AWS API calls. No tag holds an IP set; the Hold
  // SCP has no room, so the address is held by re-assertion.
  {
    id: "aws.wafv2.ipset.block",
    cloud: "aws",
    target: "wafv2.ipset",
    observe: ["wafv2:GetIPSet", "wafv2:ListWebACLs", "wafv2:GetWebACL"],
    plan: { alternate_when: null },
    apply: path(["block_address"], ["unblock_address"], "unblock_if_unheld"),
    alternate: null,
    confirmShape: cloudtrail(["block_address"]),
    class: { base: "standard", raises: EVERY_ACT },
    boxes: { default_s: 24 * H, max_s: 72 * H },
    caveats: ["existing_connections_persist", "other_policies_admit"],
    residual: "ipset_addresses",
    hold: { by: "none", key: null },
    box_end: "revert",
  },
  // An EBS snapshot's createVolumePermission and an AMI's launchPermission lose every outside account and the `all`
  // group (an image also outside organisations and units). Tag first, so re-assertion knows the target is held; the
  // box's end never re-shares: it leaves the keeper task "re-share yourself if it was intended", and re-sharing early
  // is a keeper's signed critical revert. The session policy cannot confine the share list a Modify call sends, so
  // CloudTrail checks it exactly (`share_permissions`).
  {
    id: "aws.ec2.snapshot.unshare",
    cloud: "aws",
    target: "ec2.snapshot",
    observe: ["ec2:DescribeSnapshotAttribute", "ec2:DescribeSnapshots", "ec2:DescribeTags"],
    plan: { alternate_when: null },
    apply: path(["tag_snapshot", "unshare_snapshot"], ["reshare_snapshot", "untag_snapshot"], "reshare_signed_only"),
    alternate: null,
    confirmShape: cloudtrail(["tag_snapshot", "unshare_snapshot"]),
    class: { base: "standard", raises: EVERY_ACT },
    boxes: { default_s: 24 * H, max_s: 72 * H },
    caveats: ["copies_persist"],
    residual: "share_permissions",
    hold: { by: "reassert_tag", key: "wardensec-unshared" },
    box_end: "keeper_task",
  },
  {
    id: "aws.ec2.image.unshare",
    cloud: "aws",
    target: "ec2.image",
    observe: ["ec2:DescribeImageAttribute", "ec2:DescribeImages", "ec2:DescribeTags"],
    plan: { alternate_when: null },
    apply: path(["tag_image", "unshare_image"], ["reshare_image", "untag_image"], "reshare_signed_only"),
    alternate: null,
    confirmShape: cloudtrail(["tag_image", "unshare_image"]),
    class: { base: "standard", raises: EVERY_ACT },
    boxes: { default_s: 24 * H, max_s: 72 * H },
    caveats: ["copies_persist"],
    residual: "share_permissions",
    hold: { by: "reassert_tag", key: "wardensec-unshared" },
    box_end: "keeper_task",
  },
  {
    id: LISTENER_POLICY_ACTION,
    cloud: "aws",
    target: "elbv2.listener",
    observe: LISTENER_DESCRIBE,
    plan: { alternate_when: null },
    apply: path(["set_listener_policy"], ["restore_listener_policy"], "restore_recorded_listener_policy"),
    alternate: null,
    confirmShape: cloudtrail(["set_listener_policy"]),
    class: { base: "standard", raises: EVERY_ACT },
    boxes: { default_s: H, max_s: 24 * H },
    caveats: ["listener_policy_client_impact"],
    residual: "other_listener_attributes",
    hold: { by: "none", key: null },
    box_end: "revert",
  },
  {
    id: ECS_ISOLATE,
    cloud: "aws",
    target: "ecs.task",
    observe: ["ecs:DescribeTasks", ...ECS_NETWORK_READS],
    plan: { alternate_when: null },
    apply: path(["isolate_task_rules"], ["restore_task_rules"], "restore_recorded_task_rules"),
    alternate: null,
    confirmShape: cloudtrail(["isolate_task_rules"]),
    class: { base: "standard", raises: [...EVERY_ACT, "workload_consumer"] },
    boxes: { default_s: 900, max_s: H },
    caveats: [
      "existing_connections_persist",
      "link_local_unfiltered",
      "workload_sessions_fail",
      "iac_reconciler_may_revert",
    ],
    residual: "task_rule_values",
    hold: { by: "none", key: null },
    box_end: "revert",
  },
] as const satisfies readonly DefendAction[]);

export type DefendActionId = (typeof DEFEND_ACTIONS)[number]["id"];
export const DEFEND_ACTION_IDS: readonly DefendActionId[] = Object.freeze(DEFEND_ACTIONS.map((a) => a.id));

export function actionOf(id: string): DefendAction | null {
  return (DEFEND_ACTIONS as readonly DefendAction[]).find((a) => a.id === id) ?? null;
}

// ---- The closed enums.

/** A ledger entry's kind. */
export const DEFEND_ENTRY_KINDS = Object.freeze([
  "plan",
  "pending_quorum",
  "accepted",
  "refused",
  "drill_passed",
  "intent",
  "applied",
  "step_failed",
  "compensated",
  "read_back_ok",
  "read_back_failed",
  "confirmed",
  "deviation",
  "unconfirmed",
  "renewed",
  "revert_accepted",
  "expiring",
  "revert_intent",
  "reverted",
  "revert_failed",
  "revert_held",
  "moot",
  "undone_externally",
  "standing_fired",
  "held_firing",
  "rehearsal_match",
  "firing_confirmed",
  "firing_contradicted",
  "paused",
  "resumed",
  "disabled",
  "trail_throttled",
  "tampered",
  // A forward step put back after a foreign undo, the act given up on after three, and a fixed policy an act holds
  // with found changed.
  "reasserted",
  "held_contested",
  "policy_tampered",
  // A plan tranche taken for execution, the step about to start (write-ahead), one step's outcome, and the tranche at
  // rest.
  "plan_accepted",
  "plan_cursor",
  "plan_step_outcome",
  "plan_done",
  // A follow firing of a signed plan's clause, and a keeper task a revert left.
  "follow_fired",
  "keeper_task",
] as const);
export type DefendEntryKind = (typeof DEFEND_ENTRY_KINDS)[number];

/** Why the verifier refused an act or a plan: the ACT_CHECKS refusals and the named refusals of the act and plan checks. */
export const REFUSAL_CODES = Object.freeze([
  "unlicensed",
  "class_disabled",
  "paused",
  "disabled",
  "schema",
  "future",
  "expired",
  "stale",
  "replay",
  "ledger_broken",
  "anchor_rollback",
  "tampered",
  "signature",
  "not_keeper",
  "frozen",
  "key_class_changed",
  "counter_regression",
  "class_mismatch",
  "terminal_required",
  "not_allowed",
  "guard_absent",
  "protected_target",
  "squatted_name",
  "plan_unknown",
  "plan_stale",
  "bad_evidence",
  "target_busy",
  "bad_ref",
  "rate_limited",
  "blast_cap",
  "target_identity_changed",
  "listener_policy_changed",
  "listener_ownership_unproven",
  "listener_client_incompatible",
  "listener_backend_unproven",
  "plan_mismatch",
  "defend_policy_tampered",
  "isolation_group_tampered",
  "quarantine_policy_tampered",
  "too_many_enis",
  "host_network",
  "partial_effect",
  "cancelled",
  "confirm_failed",
  // A new standard act under the solo-keeper hold reached its `not_after` without its second keeper (or, with one keeper,
  // without the keeper's confirmation). So did a standard act past its keeper's daily cap.
  "second_keeper_missing",
  // The address guards on every block.
  "non_public_address",
  "own_address",
  "aws_address",
  "keeper_address",
  "shared_address",
  // A console request to undo or renew an act that has ended: at its box end, or by an earlier undo; and a renewal past
  // the longest life Defend may hold one act (limits.renewal_lifetime_s).
  "act_ended",
  "act_reverted",
  "renewal_cap",
] as const);
export type RefusalCode = (typeof REFUSAL_CODES)[number];

/** How an act ended. */
export const ACT_ENDS = Object.freeze([
  "reverted_early",
  "expired",
  "renewed_live",
  "held",
  "revert_failed",
  "undone_externally",
  "live",
  "refused",
] as const);
export type ActEnd = (typeof ACT_ENDS)[number];

/**
 * The closed findings the verifier's confirmation and revert engine raise: each is a declared signal
 * (src/defend/obs.contract.ts), never a free-text label.
 */
export const DEFEND_FINDINGS = Object.freeze([
  "DEFEND_DEVIATION",
  "DEFEND_UNCONFIRMED",
  "DEFEND_UNLEDGERED_WRITE",
  "DEFEND_REVERT_HELD",
  "DEFEND_REVERT_STUCK",
  // Someone outside the never-fought identities undid a live effect (re-assertion, reassert.ts).
  "DEFEND_HOLD_UNDONE",
  // A fence policy whose read-back or CloudTrail document is not the rendered fence; deleted, Defend paused.
  "DEFEND_FENCE_MISMATCH",
  // A fixed policy a live act holds with (DenyAll, DenyAllBoundary, the perimeter) is not the template's document
  // (re-assertion, reassert.ts).
  "DEFEND_POLICY_TAMPERED",
] as const);
export type DefendFinding = (typeof DEFEND_FINDINGS)[number];

/** Where an act came from: a keeper, a standing order, or a drill. */
export const SOURCES = Object.freeze(["manual", "standing", "drill"] as const);
export type Source = (typeof SOURCES)[number];
