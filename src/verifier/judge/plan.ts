// The plan builder: `plan(action, target, observed)`, a pure function.
//
// What a keeper signs is the binding: the target's identity, the forward steps, the inverse rule (a closed code) and
// the digest of the class inputs. The forward steps are a function of the action, the target's identity and nothing a
// target can churn: attach this fixed policy, tag with this act's marker, set this ENI's groups to the isolation group,
// block all four. Two observed facts may select the path, both AWS facts a target cannot flip under the hold: a role or
// user at its managed-policy quota takes the boundary path, and an instance's VPC names its isolation group. An Auto
// Scaling standby is always bound and runs only when the instance is in a group (`when: in_asg`). Interfaces,
// associated access policies and the like are enumerated at execution under the hold, so the recorded inverse is the
// state under the hold.
//
// Everything else the observation holds (the prior state, blast, caveats, whether the effect is complete) is info:
// shown on every renderer, never bound, so check 14 recomputes the same binding however the target churns.
//
// The act's hold value is its `act12`, which a plan cannot know (the act hash covers the plan): every step that
// writes it carries ACT12_MARK, which the hands substitute with the executing act's own `act12`. Step params and each
// action's prior are closed per op and per action (STEP_PARAMS, PRIOR_KEYS).

import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { fencePolicyArn } from "../actions/fence.js";
import { type AddressGuardContext, addressGuard } from "../actions/ipset.js";
import { PERIMETER_POLICY_NAME } from "../actions/perimeter.js";
import type { Caveat, DefendAction, RefusalCode, StepOp, StepPath } from "../actions/table.js";
import { listenerConfig, TASK_KEYS, taskNetwork, taskOf } from "../actions/table.js";
import { blockAll, protectedTarget } from "../hands/containment.js";
import type { BLAST_KEYS, DefendClass, DefendTarget } from "../parse.js";
import type { FrozenClass } from "./class.js";

export const ACT12_MARK = "@act12";
const DENY = "wardensec/Wardensec-Defend-DenyAll";
const BOUNDARY = "wardensec/Wardensec-Defend-DenyAllBoundary";

type Params = Record<string, Json>;
type Obj = { readonly [key: string]: Json };

/** The closed params of every forward op. */
export const STEP_PARAMS = Object.freeze({
  attach_role_policy: ["PolicyArn"],
  attach_user_policy: ["PolicyArn"],
  tag_role: ["Key", "Value"],
  tag_user: ["Key", "Value"],
  put_role_permissions_boundary: ["PermissionsBoundary"],
  put_user_permissions_boundary: ["PermissionsBoundary"],
  block_address: ["Address"],
  attach_perimeter: ["PolicyArn"],
  write_role_fence: ["PolicyArn"],
  write_user_fence: ["PolicyArn"],
  deactivate_access_key: ["AccessKeyId", "Status"],
  prepare_isolation_group: ["VpcId"],
  tag_instance: ["Key", "Value"],
  isolate_enis: ["Isolation", "MaxEnis"],
  disable_metadata: ["HttpEndpoint"],
  enter_standby: [],
  isolate_task_rules: TASK_KEYS,
  set_listener_policy: ["Before", "SslPolicy"],
  block_public_access: ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"],
  tag_access_entry: ["Key", "Value"],
  suspend_access_entry: ["Username", "KubernetesGroups"],
  disassociate_access_policies: ["All"],
  ensure_quarantine_policy: ["Namespace", "Name"],
  label_pod: ["Key", "Value"],
  cordon_node: ["Unschedulable"],
  suspend_cronjob: ["Suspend"],
  // The hold tag, then the outside part of the share; the hand reads which entries are outside at execution.
  tag_snapshot: ["Key", "Value"],
  unshare_snapshot: ["Attribute", "Remove"],
  tag_image: ["Key", "Value"],
  unshare_image: ["Attribute", "Remove"],
} as const satisfies Partial<Record<StepOp, readonly string[]>>);
type ForwardOp = keyof typeof STEP_PARAMS;

/** The closed prior each action shows (as of the plan's time). */
export const PRIOR_KEYS = Object.freeze({
  "aws.iam.role.quarantine": ["attached", "boundary"],
  "aws.iam.user.quarantine": ["attached", "boundary"],
  "aws.iam.access_key.deactivate": ["status"],
  "aws.ecs.task.isolate": TASK_KEYS,
  "aws.ec2.instance.isolate": ["enis", "groups", "http_endpoint", "asg"],
  "aws.s3.bucket.block_public": [
    "block_public_acls",
    "ignore_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
  ],
  "aws.eks.access_entry.suspend": ["username", "groups", "policies"],
  "k8s.pod.isolate": ["quarantine_label"],
  "k8s.node.cordon": ["unschedulable"],
  "k8s.cronjob.suspend": ["suspend"],
  "aws.iam.role.fence": ["attached", "max_session_s"],
  "aws.iam.role.perimeter": ["attached"],
  "aws.wafv2.ipset.block": ["addresses", "referenced_by"],
  "aws.iam.user.fence": ["attached"],
  "aws.ec2.snapshot.unshare": ["outside_accounts", "public"],
  "aws.ec2.image.unshare": ["outside_accounts", "public"],
  "aws.elbv2.listener.set_tls_policy": ["SslPolicy"],
} as const);

export interface Observed {
  /** The identity re-read now: unique id, key id, instance id, bucket, access-entry ARN or uid. */
  readonly identity: string;
  readonly managed_policy_quota_full?: boolean;
  readonly vpc_id?: string;
  readonly eni_ids?: readonly string[];
  readonly asg_arn?: string | null;
  readonly prior: Readonly<Record<string, Json>>;
  readonly blast: Readonly<Partial<Record<(typeof BLAST_KEYS)[number], number>>>;
  readonly caveats: readonly Caveat[];
  readonly partial: boolean;
}

// ---- The principal blast.

/** The actions whose target is an IAM principal or one of its keys. */
const PRINCIPAL_ACTIONS = ["aws.iam.role.quarantine", "aws.iam.user.quarantine", "aws.iam.access_key.deactivate"];

/** What the plan read about a principal, in `observe` mode and from the cited inventory and trail. */
export interface PrincipalFacts {
  /** EKS access entries naming the principal, in every observed cluster. */
  readonly access_entries: readonly string[];
  /** Clusters whose aws-auth map (in the cited inventory) maps the principal. */
  readonly aws_auth_clusters: readonly string[];
  /** Sessions CloudTrail shows were chained from the principal in the last 36 hours. */
  readonly derived_sessions: number;
  /** The roles those sessions assumed. */
  readonly derived_roles: readonly string[];
  /** The role's MaxSessionDuration, seconds; null for a user or a key. */
  readonly max_session_s: number | null;
}

export interface PrincipalBlast {
  readonly blast: {
    readonly access_entries: number;
    readonly aws_auth_mappings: number;
    readonly derived_sessions: number;
  };
  readonly caveats: readonly Caveat[];
  /** An aws-auth mapping cannot be confined: the effect is partial. */
  readonly partial: boolean;
  /** "Not contained in cluster X (mapped by the aws-auth map)". */
  readonly not_contained: readonly string[];
  /** What the console offers beside the act: the entries' suspension in the same body, each role's quarantine apart. */
  readonly offers: { readonly suspend_access_entries: readonly string[]; readonly quarantine_roles: readonly string[] };
}

const sortedSet = (xs: readonly string[]): string[] => [...new Set(xs)].sort();

/**
 * The blast and caveats of quarantining a principal or deactivating its key. A deny does not stop a login that
 * authenticates by a presigned GetCallerIdentity, so a principal's EKS access persists (access entries can be
 * suspended in the same body; an aws-auth mapping cannot be confined and makes the effect partial). Sessions chained
 * from it persist past the act. A box shorter than the role's maximum session lets a stolen session outlive it. A
 * deactivated key signs nothing more, so its Kubernetes access ends with it; sessions minted from it do not.
 */
export function principalBlast(action: string, f: PrincipalFacts, time_box_s: number): PrincipalBlast {
  if (!PRINCIPAL_ACTIONS.includes(action)) throw new RangeError("not a principal action");
  const key = action === "aws.iam.access_key.deactivate";
  const entries = sortedSet(f.access_entries);
  const mapped = sortedSet(f.aws_auth_clusters);
  const derived = Number.isSafeInteger(f.derived_sessions) && f.derived_sessions > 0 ? f.derived_sessions : 0;
  const caveats: Caveat[] = [];
  if (!key && (entries.length > 0 || mapped.length > 0)) caveats.push("kubernetes_access_persists");
  if (key || derived > 0) caveats.push("derived_sessions_persist");
  if (!key && f.max_session_s !== null && f.max_session_s > time_box_s) caveats.push("sessions_outlive_box");
  return {
    blast: { access_entries: entries.length, aws_auth_mappings: mapped.length, derived_sessions: derived },
    caveats,
    partial: !key && mapped.length > 0,
    not_contained: key ? [] : mapped,
    offers: { suspend_access_entries: key ? [] : entries, quarantine_roles: sortedSet(f.derived_roles) },
  };
}

export interface PlanItemInput {
  readonly action: DefendAction;
  readonly target: DefendTarget;
  readonly time_box_s: number;
  readonly observed: Observed;
  readonly cls: FrozenClass;
}

export interface PlanInput {
  readonly plan_id: string;
  readonly request_sha256: string;
  readonly at: string;
  readonly verifier_build: string;
  readonly intent: "apply" | "renew" | "revert";
  readonly evidence_check: string;
  /** Keepers at the critical floor. */
  readonly census: number;
  readonly second_path: "mail" | "terminal";
  readonly items: readonly PlanItemInput[];
  readonly install?: string;
  /**
   * What the address guards read (the estate's own addresses, keepers' sign-in addresses, the release-pinned lists)
   * and whether block sets are on (`defend.settings.block_sets`). Absent, no block plans.
   */
  readonly addresses?: { readonly guards: AddressGuardContext; readonly block_sets: boolean };
}

export type PlanOutcome = { readonly ok: true; readonly plan: Obj } | { readonly ok: false; readonly why: RefusalCode };

/** The identity a target is bound by: never a name a caller chose. */
export function identityOf(t: DefendTarget): string {
  if (t.cloud === "k8s") return String(t.uid);
  // One address in one block set: two blocks in the same set are two targets.
  if (t.type === "wafv2.ipset") return `${String(t.arn)}@${String(t.address)}`;
  const pin = {
    "iam.access_key": t.key_id,
    "ec2.instance": t.instance_id,
    "s3.bucket": t.bucket,
    "ec2.snapshot": t.snapshot_id,
    "ec2.image": t.image_id,
  }[String(t.type)];
  // A role or user a request named by ARN alone is known by that ARN until the verifier resolves its id.
  return String(pin ?? (t.type === "eks.access_entry" ? t.arn : (t.unique_id ?? t.arn)));
}

function where(t: DefendTarget): { account: string; region: string; resource_arn: string } {
  if (t.cloud === "k8s") {
    const [, , , region, account] = String(t.cluster_arn).split(":");
    return { account: account ?? "", region: region ?? "", resource_arn: String(t.cluster_arn) };
  }
  return { account: String(t.account), region: String(t.region), resource_arn: String(t.arn) };
}

function params(op: ForwardOp, a: DefendAction, t: DefendTarget, o: Observed, install: string): Params {
  const partition = String(where(t).resource_arn).split(":")[1];
  const policy = (name: string) => `arn:${partition}:iam::${where(t).account}:policy/${name}`;
  const hold = { Key: a.hold.key ?? "", Value: ACT12_MARK };

  switch (op) {
    case "attach_role_policy":
    case "attach_user_policy":
      return { PolicyArn: policy(DENY) };
    case "put_role_permissions_boundary":
    case "put_user_permissions_boundary":
      return { PermissionsBoundary: policy(BOUNDARY) };
    case "tag_role":
    case "tag_user":
    case "tag_instance":
    case "tag_access_entry":
      return hold;
    case "label_pod":
      return { ...hold, Value: `${String(t.uid)}-${ACT12_MARK}` };
    case "deactivate_access_key":
      return { AccessKeyId: String(t.key_id), Status: "Inactive" };
    case "block_address":
      return { Address: String(t.address) };
    case "attach_perimeter":
      return { PolicyArn: policy(`wardensec/${PERIMETER_POLICY_NAME}`) };
    case "write_role_fence":
    case "write_user_fence":
      return { PolicyArn: fencePolicyArn(String(t.arn), install) };
    case "prepare_isolation_group":
      return { VpcId: o.vpc_id ?? "" };
    case "isolate_enis":
      return { Isolation: `wardensec:isolation=${o.vpc_id ?? ""}`, MaxEnis: 16 };
    case "disable_metadata":
      return { HttpEndpoint: "disabled" };
    case "enter_standby":
      return {};
    case "isolate_task_rules":
      return { ...o.prior };
    case "set_listener_policy":
      return { Before: t.tls_before ?? null, SslPolicy: t.tls_policy ?? null };
    case "block_public_access":
      return blockAll;
    case "suspend_access_entry":
      return { Username: `wardensec-suspended:${ACT12_MARK}`, KubernetesGroups: [] };
    case "disassociate_access_policies":
      return { All: true };
    case "ensure_quarantine_policy":
      return { Namespace: String(t.namespace), Name: `wardensec-quarantine-${String(t.uid)}-${ACT12_MARK}` };
    case "cordon_node":
      return { Unschedulable: true };
    case "suspend_cronjob":
      return { Suspend: true };
    case "tag_snapshot":
    case "tag_image":
      return hold;
    case "unshare_snapshot":
      return { Attribute: "createVolumePermission", Remove: "outside" };
    case "unshare_image":
      return { Attribute: "launchPermission", Remove: "outside" };
  }
}

/** Rebuild the complete fixed sequence, including location and field values, at the response-plan boundary. */
export function bindsContainment(
  a: DefendAction,
  t: DefendTarget,
  binding: { target_identity: string; forward: readonly Json[]; inverse_rule: string },
): boolean {
  if (
    a.cloud !== "k8s" &&
    !["eks.access_entry", "s3.bucket", "iam.access_key", "ec2.snapshot", "ec2.image", "wafv2.ipset"].includes(a.target)
  )
    return true;
  if (
    !fits(a, t) ||
    protectedTarget(t) ||
    binding.target_identity !== identityOf(t) ||
    binding.inverse_rule !== a.apply.inverse_rule
  )
    return false;
  if (
    t.cloud === "k8s" &&
    !/^arn:aws(-[a-z]+)*:eks:[a-z]{2}(-[a-z]+)+-[0-9]:[0-9]{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(
      String(t.cluster_arn),
    )
  )
    return false;
  if (
    t.type === "eks.access_entry" &&
    !String(t.arn).includes(`:eks:${t.region}:${t.account}:access-entry/${t.cluster}/`)
  )
    return false;
  const obs = { identity: identityOf(t), prior: {}, blast: {}, caveats: [], partial: false };
  const forward = a.apply.steps.map((op, i) => ({
    i,
    op,
    ...where(t),
    params: params(op as ForwardOp, a, t, obs, ""),
  }));
  return canon(binding.forward) === canon(forward);
}

function fits(a: DefendAction, t: DefendTarget): boolean {
  return a.cloud === t.cloud && a.target === (t.cloud === "k8s" ? t.kind : t.type);
}

/** Which of an item's own fields its action refuses: the target's kind, or a box outside 60 s..max; null when both fit. */
export function misfit(a: DefendAction, t: DefendTarget, time_box_s: number): "target" | "time_box_s" | null {
  if (!fits(a, t) || (a.target === "elbv2.listener" && listenerConfig(t) === null)) return "target";
  return time_box_s < 60 || time_box_s > a.boxes.max_s ? "time_box_s" : null;
}

function item(x: PlanItemInput, addresses: PlanInput["addresses"], install: string): Obj | RefusalCode {
  const { action: a, target: t, observed: o } = x;
  if (misfit(a, t, x.time_box_s) !== null || (a.id.endsWith(".fence") && !install)) return "not_allowed";
  // Block sets are opt-in, and every address a block names passes the guards (10).
  if (a.target === "wafv2.ipset") {
    if (addresses === undefined || !addresses.block_sets) return "class_disabled";
    const why = addressGuard(String(t.address), addresses.guards);
    if (why !== null) return why;
  }
  if (o.identity !== identityOf(t)) return "target_identity_changed";
  if (a.target === "ecs.task" && (!taskOf(t) || !taskNetwork(o.prior))) return "not_allowed";
  if (a.target === "elbv2.listener" && o.prior.SslPolicy !== t.tls_before) return "listener_policy_changed";
  if (a.target === "ec2.instance") {
    if (!/^vpc-[0-9a-f]{8,17}$/.test(o.vpc_id ?? "")) return "not_allowed";
    if (
      o.eni_ids !== undefined &&
      (o.eni_ids.length < 1 ||
        o.eni_ids.length > 16 ||
        new Set(o.eni_ids).size !== o.eni_ids.length ||
        !o.eni_ids.every((id) => /^eni-[0-9a-f]{8,17}$/.test(id)))
    )
      return "not_allowed";
    if (typeof o.asg_arn === "string") {
      const at = where(t);
      const part = String(at.resource_arn).split(":")[1];
      if (
        !o.asg_arn.startsWith(`arn:${part}:autoscaling:${at.region}:${at.account}:autoScalingGroup:`) ||
        !/:autoScalingGroupName\/[A-Za-z0-9_.:/=+@-]{1,255}$/.test(o.asg_arn)
      )
        return "not_allowed";
    }
  }
  for (const c of o.caveats)
    if (!a.caveats.includes(c)) throw new RangeError("a caveat the action's row does not name");
  const allowed: readonly string[] = PRIOR_KEYS[a.id as keyof typeof PRIOR_KEYS] ?? [];
  for (const k of Object.keys(o.prior))
    if (!allowed.includes(k)) throw new RangeError("a prior the action does not show");
  const path: StepPath = a.alternate !== null && o.managed_policy_quota_full === true ? a.alternate : a.apply;
  const at = where(t);
  const partition = String(at.resource_arn).split(":")[1];
  const forward: Obj[] = [];
  for (const op of path.steps) {
    const p = params(op as ForwardOp, a, t, o, install);
    if (op === "prepare_isolation_group") {
      forward.push({
        i: forward.length,
        op,
        ...at,
        resource_arn: `arn:${partition}:ec2:${at.region}:${at.account}:vpc/${String(o.vpc_id)}`,
        params: p,
      });
    } else if (op === "isolate_enis" && o.eni_ids !== undefined) {
      for (const eni of o.eni_ids) {
        forward.push({
          i: forward.length,
          op,
          ...at,
          resource_arn: `arn:${partition}:ec2:${at.region}:${at.account}:network-interface/${eni}`,
          params: p,
        });
      }
    } else if (op === "enter_standby" && o.asg_arn !== undefined) {
      if (o.asg_arn !== null) forward.push({ i: forward.length, op, ...at, resource_arn: o.asg_arn, params: p });
    } else {
      forward.push({ i: forward.length, op, ...at, params: p });
    }
  }
  return {
    action: a.id,
    target: t,
    time_box_s: x.time_box_s,
    binding: {
      target_identity: identityOf(t),
      forward,
      inverse_rule: path.inverse_rule,
      class_inputs_sha256: x.cls.class_inputs_sha256,
    },
    info: {
      prior: { ...o.prior },
      inverse_preview: path.inverse.map((op, i) => ({ i, op, params: {} })),
      blast: { ...o.blast },
      caveats: a.caveats.filter((c) => o.caveats.includes(c)),
    },
    effective: o.partial ? "partial" : "complete",
  };
}

/** One bound item on its own: a night watch firing's act carries exactly one, built as a plan's are. */
export function planItem(x: PlanItemInput, install = ""): Obj | RefusalCode {
  return item(x, undefined, install);
}

export function buildPlan(p: PlanInput): PlanOutcome {
  if (p.items.length < 1 || p.items.length > 3) return { ok: false, why: "not_allowed" };
  if (!Number.isSafeInteger(p.census) || p.census < 1) throw new RangeError("a plan needs an approver at the floor");
  const items: Obj[] = [];
  for (const x of p.items) {
    const r = item(x, p.addresses, p.install ?? "");
    if (typeof r === "string") return { ok: false, why: r };
    items.push(r);
  }
  const cls: DefendClass = p.items.some((x) => x.cls.cls === "critical") ? "critical" : "standard";
  const critical = cls === "critical";
  return {
    ok: true,
    plan: {
      v: 1,
      plan_id: p.plan_id,
      request_sha256: p.request_sha256,
      at: p.at,
      verifier_build: p.verifier_build,
      intent: p.intent,
      evidence_check: p.evidence_check,
      class: cls,
      quorum: critical ? Math.min(2, p.census) : 1,
      terminal_required: critical && p.second_path === "terminal",
      items,
    },
  };
}
