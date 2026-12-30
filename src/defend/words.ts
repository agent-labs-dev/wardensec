import { isObject } from "../authority/kernel/kinds/read.js";
import { seal } from "../authority/kernel/seal.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { Mail } from "../verifier/echo.js";
// Defend's words: one sentence for each action, caveat, residual, refusal, act end and source. No sentence calls
// anything safe, verified or cleared: Defend contains and undoes, it never vouches (principle 1).

import { holdSeconds } from "../authority/kernel/classes.js";
import type {
  ActEnd,
  Caveat,
  DefendActionId,
  InverseRule,
  RefusalCode,
  Residual,
  Source,
  StepOp,
} from "../verifier/actions/table.js";
import type { BLAST_KEYS, PlanState } from "../verifier/parse.js";

export const SESSION_CUTOFF_WORDS = Object.freeze({
  role: "Attaches Warden's deny policy to this role. AWS access as the role stops, including already-issued sessions, until release.",
  user: "Attaches Warden's deny policy to this user. AWS access as the user stops, including already-issued sessions and long-lived keys, until release.",
  undo: "Detaches Warden's deny policy and removes its tag.",
  attach: (principal: "role" | "user") => `Attach Warden's deny policy to this ${principal}.`,
  detach: (principal: "role" | "user") => `Detach Warden's deny policy from this ${principal}.`,
  readback: "Warden reads back the attachment and the policy, and checks the change in CloudTrail.",
  workload: "Workloads using this role lose AWS access until release.",
  policy: (arn: string) => `Warden attaches the deny policy ${arn}.`,
  FencePolicyQuota:
    "Session cutoff was not applied. This identity has no free managed policy slot. Free a slot or raise the applicable quota, then sign a new plan.",
  FenceAttachDenied:
    "Session cutoff was not applied. AWS refused to attach Warden's deny policy. Ask your AWS administrator to check the permissions boundary and organization policy, then sign a new plan.",
  FencePolicyChanged:
    "Session cutoff was not applied because Warden’s deny policy has a different default version. Ask your AWS administrator to check the base stack.",
  FencePolicyUnavailable:
    "Session cutoff was not applied. Warden's deny policy is missing. Ask your AWS administrator to check this account's installation.",
  holdMissing:
    "Warden could not verify this action’s hold on the identity. Ask your AWS administrator to check the policy attachment and hold tag.",
  FenceAlreadyAttached: "Warden's deny policy is already attached. Check who holds it before releasing this identity.",
  FenceProtocolUnavailable: "Install the current release to use a session cutoff that attaches Warden's deny policy.",
});

export function cutoffPolicyWords(forward: readonly Json[]): string | null {
  const step = forward.find((f) => isObject(f) && (f.op === "write_role_fence" || f.op === "write_user_fence"));
  if (!isObject(step) || !isObject(step.params) || typeof step.params.PolicyArn !== "string") return null;
  return SESSION_CUTOFF_WORDS.policy(step.params.PolicyArn);
}

function waitWords(seconds: number): string {
  const n = seconds % 3600 === 0 ? seconds / 3600 : Math.ceil(seconds / 60);
  const unit = seconds % 3600 === 0 ? "hour" : "minute";
  return `${n} ${unit}${n === 1 ? "" : "s"}`;
}

/** What undoing early takes, from the kernel's hold row `defend.act.early_revert`; every page and mail says the same. */
export function earlyUndoWords(solo: boolean): string {
  return solo
    ? `With one approver, undoing early takes the four words from the Warden email and then ${waitWords(holdSeconds("defend.act.early_revert"))}.`
    : "Undoing early takes a signature by another approver.";
}

/**
 * How an applied act is undone before its box ends: Undo now on its console page, a request the verifier answers and
 * approvers sign like any act; and, without the console, the printed undo a person runs with their own session.
 */
export const undoTodayWords = (act12: string, signedPlanOnly = false): string =>
  `To undo it sooner, use Undo now on its page in the console; it is checked and signed like any action.${
    signedPlanOnly
      ? ""
      : ` Without the console, print its undo with warden defend undo --print ${act12} and run what it prints with your own session.`
  }`;

export const KEY_HOLD_WORDS =
  "Turning off a key puts Warden's hold tag on its user until undo removes it. The user's other keys and sign-in keep working. Where the organization hold policy applies, only Warden and the break-glass identities can create keys, turn any key on or off, or change tags on that user while the tag is there. Without that policy the tag itself blocks none of those changes.";

export const STANDING_TARGET_WORDS = `This order targets only keys, users and roles created by its trigger events. ${KEY_HOLD_WORDS} A protected identity or a key belonging to one waits for an approver.`;

export const MANAGED_TARGET_WORDS = `A managed order may stop an existing caller only when the signed order lists its ARN and unique ID. Confirm that another administrator can still sign in and undo the action. ${KEY_HOLD_WORDS} Protected identities and their keys wait for an approver.`;

export const RECOVERY_WARNING =
  "Warden could not establish an independent way back for the targets in this proposal. Before signing, confirm that an approver can still sign in to Warden and sign an undo, and that an administrator can still reach the account without using any target in the proposal.";

export interface ActionWords {
  /** A short name for lists and buttons. */
  readonly name: string;
  /** What the act does, in one sentence. */
  readonly does: string;
  /** How it is undone, in one sentence. */
  readonly undo: string;
}

// Unlike an AWS hold, a Kubernetes one is never re-applied (verifier/reassert.ts).
const LIFTED_K8S_HOLD = "If someone lifts it early, Warden does not put it back.";

export const ACTION_WORDS: Readonly<Record<DefendActionId, ActionWords>> = Object.freeze({
  "aws.iam.role.quarantine": {
    name: "Contain role",
    does: "Attaches a deny-all policy to this role, or a deny boundary at its policy limit. New calls from its sessions are refused while it is in place; a boundary cannot limit a resource policy.",
    undo: "Detaches that policy, or restores the boundary recorded before the act.",
  },
  "aws.iam.user.quarantine": {
    name: "Contain user",
    does: "Attaches a policy that denies every action to this user, including its console and federated sessions.",
    undo: "Detaches that policy, or restores the boundary recorded before the act.",
  },
  "aws.iam.access_key.deactivate": {
    name: "Turn off access key",
    does: "Marks the key's user as held and sets this one access key to inactive.",
    undo: "Turns the key back on only if it is still inactive and Warden turned it off; deleting it is the permanent fix.",
  },
  "aws.ec2.instance.isolate": {
    name: "Isolate instance",
    does: "Moves every network interface of this instance into an empty security group and turns off its metadata endpoint.",
    undo: "Restores the recorded security groups and metadata options, and returns it to its Auto Scaling group.",
  },
  "aws.s3.bucket.block_public": {
    name: "Block public access",
    does: "Sets all four public access block settings on this bucket.",
    undo: "Restores the four settings recorded before the act.",
  },
  "aws.eks.access_entry.suspend": {
    name: "Suspend cluster access",
    does: "Empties this access entry's Kubernetes groups, renames its user and removes its access policies.",
    undo: "Restores the recorded user name, groups and access policies.",
  },
  "k8s.pod.isolate": {
    name: "Isolate pod",
    does: `Adds a network policy that allows this pod no new traffic. A policy someone adds later can still allow some. ${LIFTED_K8S_HOLD}`,
    undo: "Removes the label and the policy, so the pod's own network policies apply again.",
  },
  "k8s.node.cordon": {
    name: "Cordon node",
    does: `Marks this node unschedulable, so no new pod lands on it. ${LIFTED_K8S_HOLD}`,
    undo: "Restores the node's recorded schedulable setting.",
  },
  "k8s.cronjob.suspend": {
    name: "Suspend cron job",
    does: `Suspends this cron job, so it starts no new job. ${LIFTED_K8S_HOLD}`,
    undo: "Restores the cron job's recorded suspend setting.",
  },
  "aws.iam.role.fence": {
    name: "Cut off role sessions",
    does: SESSION_CUTOFF_WORDS.role,
    undo: SESSION_CUTOFF_WORDS.undo,
  },
  "aws.iam.user.fence": {
    name: "Cut off user sessions",
    does: SESSION_CUTOFF_WORDS.user,
    undo: SESSION_CUTOFF_WORDS.undo,
  },
  // the perimeter, whose content the deploy role renders.
  "aws.iam.role.perimeter": {
    name: "Perimeter on role",
    does: "Attaches the fixed perimeter policy, so this role's credentials are refused when used outside your network; the workload keeps working.",
    undo: "Detaches the perimeter policy and its tag.",
  },
  "aws.wafv2.ipset.block": {
    name: "Block address",
    does: "Adds this address to Warden's web firewall block set, so it cannot reach a web app whose firewall uses the set; it does not stop AWS API calls from the address.",
    undo: "Removes the address from the block set unless another live act holds it.",
  },
  "aws.ec2.snapshot.unshare": {
    name: "Unshare snapshot",
    does: "Removes the outside accounts' permission to create volumes from this snapshot.",
    undo: "The share does not come back by itself; re-sharing early is a signed revert.",
  },
  "aws.ec2.image.unshare": {
    name: "Unshare image",
    does: "Removes the outside accounts' permission to launch this image.",
    undo: "The share does not come back by itself; re-sharing early is a signed revert.",
  },
  "aws.elbv2.listener.set_tls_policy": {
    name: "Change listener TLS policy",
    does: "Changes the configured policy on one listener and checks target health and the current setting.",
    undo: "Restores the recorded policy if the listener still has the policy Warden applied.",
  },
  "aws.ecs.task.isolate": {
    name: "Isolate ECS task",
    does: "Restricts new connections to the running task's own address. Its dedicated group and each rule must carry the task ID in the wardensec:ecs-task tag.",
    undo: "Restores the recorded rules while the task and its dedicated group still match. If either changes, check the group before restoring access.",
  },
});

export const CAVEAT_WORDS: Readonly<Record<Caveat, string>> = Object.freeze({
  existing_connections_persist: "Connections already open may stay open until they close.",
  other_policies_admit: "Another policy may still admit what this act blocks.",
  link_local_unfiltered: "DNS still resolves; pair with role quarantine.",
  workload_sessions_fail: "Workloads using this target will fail their calls while the act lasts.",
  asg_replacement_launched: "The Auto Scaling group will launch a replacement instance.",
  liveness_may_restart: "A failing liveness probe may restart the pod while it is isolated.",
  node_may_be_reclaimed: "A node manager may replace this instance while it is isolated.",
  pods_will_be_rescheduled: "The node goes NotReady and its pods are rescheduled elsewhere.",
  kubernetes_access_persists: "Cluster access through this principal is not contained by this act.",
  configmap_auth_enabled: "The cluster also admits users through the aws-auth map, which this act cannot change.",
  tokens_valid_briefly: "Cluster tokens already issued may keep working for up to 15 minutes.",
  derived_sessions_persist: "Sessions already obtained from this principal are not ended.",
  sessions_outlive_box: "A session issued before the act may be valid again after the revert.",
  boundary_resource_policies: "A resource policy that names the session directly is not limited by the boundary.",
  iac_reconciler_may_revert: "A stack or GitOps controller manages this target and may undo the act.",
  counter_unsupported: "This passkey reports no signature counter, so a copy of it cannot be detected.",
  cluster_audit_off: "The cluster's audit log is off, so the change cannot be confirmed from it.",
  role_used_last_hour: "This principal was used in the last hour.",
  quota_near: "This principal is near its attached-policy limit, so a boundary is used instead.",
  enforcement_unproven: "Network policy enforcement in this cluster is not proven.",
  copies_persist: "An outside account that already copied it keeps its copy.",
  listener_policy_client_impact:
    "Clients can lose access while the policy is in effect. Restoring the setting cannot recover failed connections. Other writers can change the listener between the final read and the write.",
});

export const RESIDUAL_WORDS: Readonly<Record<Residual, string>> = Object.freeze({
  key_status_within_user:
    "IAM limits the session to the tagged user. It can turn another key on that user on or off, even if the user was protected after the hold began. Warden checks the key and status in CloudTrail.",
  other_instance_attributes:
    "Other attributes of the same calls are held by the session policy and checked in CloudTrail.",
  public_access_values: "The four values on this one bucket are held by the session policy and checked in CloudTrail.",
  restored_username_groups:
    "The restored user name and groups are held by the session policy and checked in CloudTrail.",
  fence_document: SESSION_CUTOFF_WORDS.readback,
  ipset_addresses:
    "The address list is confined to Warden's two block sets by the session policy and checked exactly in CloudTrail and by read-back.",
  share_permissions:
    "The accounts a share names are not limited by the session policy; each removal is checked exactly in CloudTrail and by read-back.",
  task_rule_values:
    "AWS limits the session to these rule IDs. Warden checks the address and ports. Another writer can change the group between the last read and the write.",
  other_listener_attributes:
    "The session is confined to the listener and policy. Warden sends only the policy field and checks the write in CloudTrail.",
});

export const REFUSAL_WORDS: Readonly<Record<RefusalCode, string>> = Object.freeze({
  unlicensed: "The license does not cover Defend now; renewals and undo still work.",
  class_disabled: "Defend is not enabled for this kind of act or this scope.",
  paused: "Defend is paused.",
  disabled: "Defend is off.",
  schema: "The request is not in the exact form Warden accepts.",
  future: "The request was written before its own creation time allows.",
  expired: "The request ran past its time limit before it was decided.",
  stale: "The request asks for a longer signing window than its class allows.",
  replay: "This act was already decided.",
  ledger_broken: "The authority ledger does not read as one chain.",
  anchor_rollback: "The authority ledger is older than the last one Defend saw.",
  tampered: "A Defend record was deleted or overwritten.",
  signature: "A signature does not verify.",
  not_keeper: "A signature is not from a current keeper's passkey of the required class.",
  frozen: "A signature is from a frozen passkey, which counts only for renewals.",
  key_class_changed: "A passkey's backup setting changed after it was enrolled.",
  counter_regression: "A passkey's counter went backwards, so it may have been copied.",
  class_mismatch: "The act's class differs from the class Warden computed.",
  terminal_required: "This act needs a signature from the terminal.",
  not_allowed: "This action is not in the catalog, or does not fit this target.",
  guard_absent: "The account's guard is not in place.",
  protected_target: "This target is protected and Defend never acts on it.",
  squatted_name: "This target's name is reserved for Warden.",
  plan_unknown: "The plan was not written by this verifier.",
  plan_stale: "The plan is too old, or from an earlier release.",
  bad_evidence: "The cited finding does not hold what the act says it does.",
  target_busy: "Another live act already holds this target.",
  bad_ref: "The act it names is not live.",
  rate_limited: "The rate limit for acts is reached.",
  blast_cap: "The cap on live acts is reached.",
  target_identity_changed: "The target was deleted and recreated since the plan.",
  listener_policy_changed: "This listener's policy changed. Read its current setting and request a new plan.",
  listener_ownership_unproven:
    "Defend needs an unmanaged listener with an explicit ownership marker. Change a managed listener in its owning configuration.",
  listener_client_incompatible:
    "The current or proposed policy cannot serve every listed client profile, or the listener uses mutual TLS. Check both policies with your clients before requesting a new plan.",
  listener_backend_unproven:
    "Defend could not establish healthy HTTP or TCP targets. Check backend health and verify encrypted backends through a guided change.",
  plan_mismatch: "The target changed since the plan, so the signed steps no longer match.",
  defend_policy_tampered: "A Defend policy document was changed.",
  isolation_group_tampered: "The isolation security group was changed.",
  quarantine_policy_tampered: "The quarantine network policy was changed.",
  too_many_enis: "The instance has more network interfaces than Defend isolates.",
  host_network: "The pod uses the host network, so it cannot be isolated by network policy.",
  partial_effect: "The act would only partly take effect, which a standing order may not do.",
  cancelled: "A keeper canceled the act before it ran.",
  confirm_failed: "Three wrong confirmations; the act was voided.",
  second_keeper_missing:
    "No open incident suggested this target, and the second keeper or the confirmation did not arrive in time.",
  non_public_address: "Defend can only block a public unicast address.",
  own_address: "The address is one of your own network's.",
  aws_address: "The address is in AWS's published ranges, or this release carries no pinned list to show it is not.",
  keeper_address: "A keeper signed in from this address in the last 30 days.",
  shared_address:
    "The address is shared by many people, such as a VPN, a relay or a mobile network, or this release carries no pinned list to show it is not.",
  act_ended: "This action has already ended by itself, so there is nothing to undo or renew.",
  act_reverted: "This action was already undone, so there is nothing to undo or renew.",
  renewal_cap:
    "Renewing would keep this action past the longest time Defend may hold one action. Plan a new action instead.",
});

export const ACT_END_WORDS: Readonly<Record<ActEnd, string>> = Object.freeze({
  reverted_early: "Undone before its time ran out.",
  expired: "Undone when its time ran out.",
  renewed_live: "Renewed and still in effect.",
  held: "Waiting out its waiting period before it runs.",
  revert_failed: "The undo failed and needs a person.",
  undone_externally: "Someone else undid it.",
  live: "In effect.",
  refused: "Refused.",
});

// what the act timeline says for a keeper task whose op has no step words of its own.
export const STEP_UNKNOWN_WORDS = "A step Warden does not run by itself.";

// The lead line of the act mail kinds the sweep added.
export const STANDING_NOTICE_WORDS = Object.freeze({
  pending: "A standing order fired. The target is being frozen.",
  frozen: "A standing order fired. Warden read back that the target was frozen.",
  unverified:
    "A standing order fired. Warden could not verify whether the target was frozen. Check the action in Defend.",
  failed: "A standing order fired, but the target could not be frozen. Check the action in Defend.",
  held: "A standing order matched and the target was held for a person to review.",
});

// Between a release's adoption and its stack step Defend starts nothing: what a person has to know meanwhile.
export const UPGRADE_GAP_WORDS = Object.freeze({
  hold_undone:
    "Someone else undid an action Warden holds while Defend is being upgraded. Warden puts it back once the upgrade finishes, so the target may be free until then. Finish the upgrade, or contain the target yourself.",
  orders_waiting:
    "Defend is not running the release you approved, so standing orders judge nothing until its upgrade finishes. An event that waits longer than an hour is never judged. Finish the upgrade, then review what happened since it began.",
});

/** The page for the triggers one drain discarded while Defend was paused. */
export const DISCARDED_WORDS = (n: number): string =>
  `Defend is paused, so it discarded ${n === 1 ? "1 event" : `${n} events`} that a standing order watches for. No order will act on ${n === 1 ? "it" : "them"}, even after you resume. Review what happened during the pause, and contain by hand what needs it.`;

// What a `held_contested` entry's outcome says of a hold that is not in place as signed, or that could not be read.
export const HOLD_LOST_WORDS = Object.freeze({
  InterfaceAdded:
    "A network interface was attached to a host after Warden isolated it. That interface is not isolated, and Warden changes only what an approver signed; it needs a person.",
  IsolationGroupOpened:
    "The security group that isolates a host was opened or replaced, so the host may not be isolated; it needs a person.",
  LeftUndone: "Part of an action Warden holds was undone, and Warden did not put it back; it needs a person.",
  HoldUnread:
    "Warden has not been able to check an action it holds for ten minutes, so it may no longer be in place. Warden keeps trying; it needs a person.",
});

// What a `revert_held` entry's outcome says of an undo that is late and still being tried.
export const LATE_UNDO_WORDS = Object.freeze({
  UndoDeferred:
    "An undo is late, because Warden has not been able to start it. What it undoes may still be in place. Warden runs it as soon as it can.",
  UndoUnread:
    "An undo is late, because Warden could not check that it is safe to run. What it undoes may still be in place. Warden tries again for a few minutes before it leaves the undo to a person.",
  InterfaceRetained:
    "A host Warden isolated is gone, but a network interface it had may still be isolated. Warden does not change an interface that may have a new owner; it needs a person.",
});

export const ACT_ALERT_WORDS = Object.freeze({ ...HOLD_LOST_WORDS, ...LATE_UNDO_WORDS });

export const ACT_MAIL_WORDS = Object.freeze({
  accepted: "This action was approved. Warden is applying it.",
  verified_item: "Warden changed your environment. Warden checked the result for one item.",
  never_started:
    "An approved action, or one item of it, did not start within ten minutes, so Warden made no change for it. Defend was paused, being upgraded or could not reach AWS. Sign it again if you still need it.",
  bridge_renewal: "Warden renewed a critical action for up to 4 hours under the one-approver rule.",
  reasserted: "Someone else undid an action Warden holds, and Warden put it back.",
  held_contested:
    "Someone keeps undoing an action Warden holds. After three tries Warden stopped putting it back; it needs a person.",
  policy_tampered:
    "A policy Warden attaches to hold an action is not the one Warden shipped, so the action may not hold. Warden does not put a changed policy back; it needs a person.",
  revert_held:
    "Warden did not undo an action at its end, because someone else changed the target since; it needs a person.",
  ending:
    "An action ends soon. When it ends, Warden undoes it by itself and what it held is released. To keep it in force, an approver renews it before then.",
  plan_ending:
    "Steps of a signed plan end soon. When they end, Warden undoes them by itself. To keep them in force, an approver renews the plan before then.",
  acted: Object.freeze({
    complete: "A plan ran. Warden confirmed every step in this batch.",
    partial: "A plan ran. Warden confirmed some steps. The remaining steps are listed below.",
    failed: "A plan ran. No step of this batch was confirmed in place.",
    expired_unexecuted: "A plan expired before any step started. Nothing was changed.",
  } satisfies Record<PlanState, string>),
  acted_drill: "A dry run plan ran. Nothing was changed.",
  // the keeper task a revert left, and what a signed plan's follow clause did.
  keeper_task:
    "One step of this undo needs a person. Warden will not restore outside sharing automatically. If that sharing was intended, share it again yourself.",
  followed: Object.freeze({
    contained: "The signed plan's follow clause matched new activity.",
    held: "The signed plan's follow clause matched what the attacker made next, and it waits for an approver. Nothing was changed.",
    cap: "The signed plan's follow clause reached its signed count. Later matches are counted, not acted on. Plan the remainder in the console.",
    contradicted:
      "A follow firing's event could not be confirmed from CloudTrail. The follow clause is paused. Warden requested undo for the affected items.",
  }),
});

export const SOURCE_WORDS: Readonly<Record<Source, string>> = Object.freeze({
  manual: "Signed by an approver.",
  standing: "Fired by a standing order.",
  drill: "A dry run; nothing was changed.",
});

// the step, inverse and blast words every renderer of an act body shows, so the signer, the terminal and the verifier's
// e-mail never print a code where a keeper reads a step.

/** One sentence per forward or inverse step op (actions/table.ts STEP_OPS). */
export const STEP_WORDS: Readonly<Record<StepOp, string>> = Object.freeze({
  attach_role_policy: "Attach Warden's deny-all policy to the role.",
  detach_role_policy: "Detach Warden's deny-all policy from the role.",
  tag_role: "Tag the role as held by Warden.",
  untag_role: "Remove Warden's hold tag from the role.",
  put_role_permissions_boundary: "Set Warden's deny-all boundary on the role.",
  restore_role_permissions_boundary: "Restore the role's recorded boundary, or remove Warden's.",
  attach_user_policy: "Attach Warden's deny-all policy to the user.",
  detach_user_policy: "Detach Warden's deny-all policy from the user.",
  tag_user: "Tag the user as held by Warden.",
  untag_user: "Remove Warden's hold tag from the user.",
  put_user_permissions_boundary: "Set Warden's deny-all boundary on the user.",
  restore_user_permissions_boundary: "Restore the user's recorded boundary, or remove Warden's.",
  block_address: "Add the address to Warden's web firewall block set of its family.",
  unblock_address: "Take the address out of the block set, unless another live action holds it.",
  attach_perimeter: "Attach the account's fixed perimeter policy to the role.",
  detach_perimeter: "Detach the account's perimeter policy from the role.",
  write_role_fence: SESSION_CUTOFF_WORDS.attach("role"),
  remove_role_fence: SESSION_CUTOFF_WORDS.detach("role"),
  write_user_fence: SESSION_CUTOFF_WORDS.attach("user"),
  remove_user_fence: SESSION_CUTOFF_WORDS.detach("user"),
  deactivate_access_key: "Set the access key to inactive.",
  reactivate_access_key: "Set the access key back to active.",
  prepare_isolation_group: "Make sure the VPC has Warden's empty isolation security group.",
  tag_instance: "Tag the instance as held by Warden.",
  isolate_enis: "Move every network interface of the instance into the isolation group.",
  disable_metadata: "Turn off the instance's metadata endpoint.",
  enter_standby: "Put the instance in standby in its Auto Scaling group.",
  exit_standby: "Return the instance from standby to its Auto Scaling group.",
  restore_eni_groups: "Restore each network interface's recorded security groups.",
  restore_metadata: "Restore the instance's recorded metadata options.",
  untag_instance: "Remove Warden's hold tag from the instance.",
  block_public_access: "Turn on all four public access block settings of the bucket.",
  restore_public_access: "Restore the bucket's four recorded public access block settings.",
  tag_access_entry: "Tag the access entry as held by Warden.",
  suspend_access_entry: "Empty the access entry's Kubernetes groups and rename its user.",
  disassociate_access_policies: "Remove every access policy from the access entry.",
  associate_access_policies: "Give the access entry back its recorded access policies.",
  restore_access_entry: "Restore the access entry's recorded user name and groups.",
  untag_access_entry: "Remove Warden's hold tag from the access entry.",
  ensure_quarantine_policy: "Make sure the namespace has Warden's quarantine network policy.",
  label_pod: "Label the pod for quarantine.",
  unlabel_pod: "Remove the quarantine label from the pod.",
  cordon_node: "Mark the node unschedulable.",
  restore_node: "Restore the node's recorded schedulable setting.",
  suspend_cronjob: "Suspend the cron job.",
  restore_cronjob: "Restore the cron job's recorded suspend setting.",
  tag_snapshot: "Tag the snapshot as held by Warden.",
  unshare_snapshot: "Remove the outside accounts from the snapshot's volume permission.",
  reshare_snapshot: "Give the outside accounts the volume permission Warden removed, only on a signed revert.",
  untag_snapshot: "Remove Warden's hold tag from the snapshot.",
  tag_image: "Tag the image as held by Warden.",
  unshare_image: "Remove the outside accounts from the image's launch permission.",
  reshare_image: "Give the outside accounts the launch permission Warden removed, only on a signed revert.",
  isolate_task_rules: "Limit the dedicated group to the task's own address.",
  restore_task_rules: "Restore the original address on each recorded rule.",
  set_listener_policy: "Set the signed TLS policy on the listener.",
  restore_listener_policy: "Restore the exact TLS policy recorded before the write.",
  untag_image: "Remove Warden's hold tag from the image.",
});

/** One sentence per inverse rule: how the act is undone, from what was recorded when it ran. */
export const INVERSE_RULE_WORDS: Readonly<Record<InverseRule, string>> = Object.freeze({
  detach_denyall: "Detach Warden's deny-all policy.",
  restore_recorded_boundary: "Put back the boundary recorded when the action ran, or remove Warden's.",
  reactivate_if_ours: "Turn the key back on only if it is still inactive and Warden turned it off.",
  restore_recorded_groups: "Put back the security groups and metadata options recorded when the action ran.",
  restore_recorded_public_access: "Put back the four public access settings recorded when the action ran.",
  restore_recorded_entry: "Put back the user name, groups and access policies recorded when the action ran.",
  remove_quarantine_label: "Remove the quarantine label.",
  restore_recorded_schedulable: "Put back the schedulable setting recorded when the action ran.",
  restore_recorded_suspend: "Put back the suspend setting recorded when the action ran.",
  remove_fence: SESSION_CUTOFF_WORDS.undo,
  detach_perimeter: "Detach the perimeter policy and remove its tag.",
  unblock_if_unheld: "Take the address out of the block set unless another live action holds it.",
  reshare_signed_only:
    "Leave the share removed when the box ends; only a signed early revert gives back exactly what was removed.",
  restore_recorded_task_rules: "Restore the recorded rules only if the task still has the isolated group and rules.",
  restore_recorded_listener_policy:
    "Put back the exact recorded listener policy if the applied policy is still current.",
});

/** A label per blast figure, shown with its number. */
export const BLAST_LABELS: Readonly<Record<(typeof BLAST_KEYS)[number], string>> = Object.freeze({
  sessions_24h: "Sessions in the last 24 hours",
  instances_using_role: "Instances using this role",
  functions_using_role: "Functions using this role",
  pods_using_role: "Pods using this role",
  keys_active: "Active access keys",
  enis: "Network interfaces",
  pods_on_node: "Pods on this node",
  other_policies_selecting: "Other network policies selecting this pod",
  asg_capacity_change: "Change in Auto Scaling capacity",
  access_entries: "Cluster access entries",
  aws_auth_mappings: "Mappings in the aws-auth map",
  derived_sessions: "Sessions derived from this principal",
});

/** Why a Defend step stopped on its target, by the verifier's outcome code (pages/defend-act.ts). */
export const IDENTITY_WORDS: Readonly<Record<string, string>> = Object.freeze({
  TargetIdentityChanged: "The target identity changed.",
  TargetIdentityMissing:
    "The signed identity no longer exists. If a replacement needs containment, sign a new plan for it.",
  TargetIdentityUnread: "The signed target identity could not be verified.",
  TargetKeyMissing: "The access key no longer exists.",
  ForwardWindowClosed: "The time allowed to apply the action ended.",
  FenceProtocolUnavailable: SESSION_CUTOFF_WORDS.FenceProtocolUnavailable,
  FencePolicyQuota: SESSION_CUTOFF_WORDS.FencePolicyQuota,
  FenceAttachDenied: SESSION_CUTOFF_WORDS.FenceAttachDenied,
  FencePolicyUnavailable: SESSION_CUTOFF_WORDS.FencePolicyUnavailable,
  FencePolicyChanged: SESSION_CUTOFF_WORDS.FencePolicyChanged,
  FenceAlreadyAttached: SESSION_CUTOFF_WORDS.FenceAlreadyAttached,
  "not.held": SESSION_CUTOFF_WORDS.holdMissing,
  HostNetwork: REFUSAL_WORDS.host_network,
  OtherPoliciesSelecting:
    "Another network policy allows this pod's traffic, so a quarantine policy would not isolate it. Isolate its node instead.",
  OtherPoliciesUnread:
    "Warden could not read the namespace's other network policies, so it cannot tell whether a quarantine would hold.",
});

export function undoFailureWords(step: string, reason: string): string {
  const why = Object.hasOwn(IDENTITY_WORDS, reason)
    ? IDENTITY_WORDS[reason]
    : "Warden could not verify the restoration.";
  return `Undo needs a person. Remaining step: ${step} ${why}`;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;

/** A UTC day in words: "2 Oct 2027". "an unknown date" for anything that is not a time. */
export function dayInWords(ms: number): string {
  if (!Number.isFinite(ms)) return "an unknown date";
  const d = new Date(ms);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()] ?? "?"} ${d.getUTCFullYear()}`;
}

export function isoSecondWords(iso: string): string {
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? `${dayInWords(ms)}, ${iso.slice(11, 19)} UTC` : "an unknown time";
}

export const SEAL_PREFIX = "Install check words: ";
export const SEAL_COMPARE_LINE = "Your console's Ledger shows the same words on its first record.";
export const MAIL_RULE_LINES: readonly string[] = Object.freeze([
  "Paste unopened subscription links into warden alerts confirm",
  "in an AWS session. Ignore the unsubscribe link AWS adds below.",
]);
export const MAIL_RULE = MAIL_RULE_LINES.join(" ");

export function installMailWords(words: string | null, installId?: string): string[] {
  if (words !== null) return [`${SEAL_PREFIX}${words}`, SEAL_COMPARE_LINE];
  return [
    installId === undefined
      ? "Install check words not read."
      : `Install check words not read. Install ID: ${installId}.`,
  ];
}

export const MAIL_SUBJECT_MAX_CHARS = 99;

export function framedSubject(subject: string, account: string | undefined): string {
  const where = account !== undefined && /^[0-9]{12}$/.test(account) ? ` (account ending ${account.slice(-4)})` : "";
  const room = MAIL_SUBJECT_MAX_CHARS - where.length;
  const what = subject.length <= room ? subject : `${subject.slice(0, room - 3).trimEnd()}...`;
  return `${what}${where}`;
}

export function framedPagerMail(mail: Mail, genesisHash?: string | null, account?: string): Mail {
  const install = seal(genesisHash)?.words.join(" ") ?? null;
  return {
    subject: framedSubject(mail.subject, account),
    text: [mail.text, "", ...installMailWords(install), "", ...MAIL_RULE_LINES].join("\n"),
  };
}
