import type { ConsumerKind, PlanActionId } from "../verifier/plan/records.js";

// What a plan's steps cost the account they run in, in the words a person reads before signing. The console and the
// passkey page draw the same ones. None of it is signed, and none of it says that a step is safe.

/** What the customer loses while the step is in place: one sentence for each action, never how it is done. */
export const IMPACT_WORDS: Readonly<Record<PlanActionId, string>> = Object.freeze({
  "aws.iam.access_key.deactivate": "Programs using this key fail their AWS calls until it is turned back on.",
  "aws.iam.user.quarantine": "This user loses all AWS access: console, keys and sessions.",
  "aws.iam.user.fence": "This user's sessions and keys stop working at once.",
  "aws.iam.role.quarantine": "Everything running as this role has its AWS calls refused.",
  "aws.iam.role.fence": "This role's sessions stop at once; workloads on it fail until release and a restart.",
  "aws.iam.role.perimeter": "The role keeps working inside your network; calls from outside it are refused.",
  "aws.ec2.instance.isolate": "The instance drops off the network and loses its metadata credentials.",
  "aws.s3.bucket.block_public": "Anonymous readers of this bucket get Access Denied; signed-in access is unchanged.",
  "aws.eks.access_entry.suspend": "This identity loses its access to the cluster.",
  "aws.ecs.task.isolate": "The task accepts no new connections except from its own address.",
  "aws.wafv2.ipset.block": "This address can no longer reach web apps behind your firewall.",
  "aws.ec2.snapshot.unshare": "Outside accounts can no longer use this snapshot. It does not come back by itself.",
  "aws.ec2.image.unshare": "Outside accounts can no longer launch this image. It does not come back by itself.",
  "aws.elbv2.listener.set_tls_policy": "Clients that cannot use the new TLS policy fail to connect.",
  "k8s.pod.isolate": "The pod loses all network traffic; it keeps running.",
  "k8s.node.cordon": "No new pod lands on this node; running pods stay.",
  "k8s.cronjob.suspend": "The cron job starts no new run; a run in progress continues.",
});

export const CONSUMER_WORDS: Readonly<Record<ConsumerKind, string>> = Object.freeze({
  instance_profile: "EC2 instances",
  irsa: "pods",
  pod_identity: "pods",
  lambda: "Lambda functions",
  ecs_task: "ECS tasks",
  node_role: "cluster nodes",
});

/** What each action works on, one and more, for a count of a plan's targets. */
export const TARGET_NOUNS: Readonly<Record<PlanActionId, readonly [string, string]>> = Object.freeze({
  "aws.iam.access_key.deactivate": ["key", "keys"],
  "aws.iam.user.quarantine": ["user", "users"],
  "aws.iam.user.fence": ["user", "users"],
  "aws.iam.role.quarantine": ["role", "roles"],
  "aws.iam.role.fence": ["role", "roles"],
  "aws.iam.role.perimeter": ["role", "roles"],
  "aws.ec2.instance.isolate": ["instance", "instances"],
  "aws.s3.bucket.block_public": ["bucket", "buckets"],
  "aws.eks.access_entry.suspend": ["cluster identity", "cluster identities"],
  "aws.ecs.task.isolate": ["task", "tasks"],
  "aws.wafv2.ipset.block": ["address", "addresses"],
  "aws.ec2.snapshot.unshare": ["snapshot", "snapshots"],
  "aws.ec2.image.unshare": ["image", "images"],
  "aws.elbv2.listener.set_tls_policy": ["listener", "listeners"],
  "k8s.pod.isolate": ["pod", "pods"],
  "k8s.node.cordon": ["node", "nodes"],
  "k8s.cronjob.suspend": ["cron job", "cron jobs"],
});

/** The steps after which a user or a role can administer nothing: the judge's own list (response-plan.ts). */
export const STOPS_IDENTITY: readonly PlanActionId[] = Object.freeze([
  "aws.iam.role.quarantine",
  "aws.iam.user.quarantine",
  "aws.iam.role.fence",
  "aws.iam.user.fence",
] as const);

/** The steps whose end puts nothing back. */
export const NOT_SELF_UNDONE: readonly PlanActionId[] = Object.freeze([
  "aws.ec2.snapshot.unshare",
  "aws.ec2.image.unshare",
] as const);

/** Whether somebody can still administer the account. `{accounts}` is filled by the page that draws it. */
export const ADMIN_WORDS = Object.freeze({
  found:
    "This plan cuts off every verified administrator of account {accounts}. If it runs, nobody can administer that account until it is undone. Those steps wait for one more check. Before you sign, make sure an administrator who is not a target here can sign in.",
  not_confirmed:
    "Not confirmed. This plan does not record whether another administrator remains in {accounts}. Before you sign, check that one who is not a target here can sign in, and that an approver can sign in to Warden to sign an undo.",
  checked: "This plan stops no user or role, so it cannot lock an administrator out.",
  keys: "A person or program that signs in only with one of these keys loses access.",
  /** The same for one action, which is signed by itself. */
  action:
    "Not confirmed. This action does not record whether another administrator remains in {accounts}. Before you sign, check that one who is not a target here can sign in, and that an approver can sign in to Warden to sign an undo.",
  /** A renewal whose plan carries one step's item only, so it cannot tell which accounts its other steps are in. */
  action_accounts: "the accounts it acts in",
  action_key: "A person or program that signs in only with this key loses access.",
});
